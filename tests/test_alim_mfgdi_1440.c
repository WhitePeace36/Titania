/*
 * Regression test for w1440-alim-mf-gdi:
 *  - SIB-ALIM-8: Remove artificial size/count/buffer caps in DirectShow, MF (mfdxgi/mfsource/mf_dxva_ifaces),
 *                GDI+ (image/path/brush/draw), WIC (convert/codecs), and D2D1 effect.
 *  - SIB-H17IB-1: mfsource ByteStreamIStream::CopyTo guest-VM staging buffer (no host malloc passed to guest COM).
 *  - SIB-H17IB-2: dshow_classes AMStreamPin::{Connect,ReceiveConnection} guest-VM AM_MEDIA_TYPE & stack IID.
 *  - H17C-9: mfsession Session::SetTopology SEH unwind guards (zero COM leaks on guest unwind).
 *  - SIB-H17AE-14 / SIB-H17AE-16: mfsource worker_unref_unwind & mfsession PresentationClock::poll_unwound split.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static int is_guest_vm_ptr(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!p) return 0;
#if !defined(_WIN64)
    if ((uintptr_t)p > 0x7FFEFFFFu) return 0;
#endif
    memset(&mbi, 0, sizeof(mbi));
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    return mbi.State == MEM_COMMIT;
}

/* ================================================================== VEH helper */
static volatile LONG g_veh_armed = 0;
static DWORD g_veh_code = 0;
static jmp_buf g_veh_jb;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (InterlockedCompareExchange(&g_veh_armed, 0, 1) == 1) {
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_veh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ================================================================== 1. DirectShow (SIB-ALIM-8 + SIB-H17IB-2) */
static const GUID T_CLSID_AMAudioData = { 0xf2468580, 0xaf8a, 0x11d0, { 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45 } };
static const GUID T_IID_IAudioData = { 0x54c719c0, 0xaf60, 0x11d0, { 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45 } };
static const GUID T_CLSID_AMMultiMediaStream = { 0x49c47ce5, 0x9ba4, 0x11d0, { 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45 } };
static const GUID T_IID_IAMMultiMediaStream = { 0xbebe595c, 0x9a6f, 0x11d0, { 0x8f, 0xde, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d } };
static const GUID T_MSPID_PrimaryVideo = { 0xa35ff56a, 0x9fda, 0x11d0, { 0x8f, 0xdf, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d } };
static const GUID T_IID_IBaseFilter = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_IID_IPin = { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_IID_IMemInputPin = { 0x56a8689d, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_MEDIATYPE_Video = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID T_MEDIASUBTYPE_RGB32 = { 0xe436eb7e, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_FORMAT_VideoInfo = { 0x05589f80, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };

typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} T_AM_MEDIA_TYPE;

typedef struct {
    RECT rcSource, rcTarget;
    DWORD dwBitRate, dwBitErrorRate;
    LONGLONG AvgTimePerFrame;
    BITMAPINFOHEADER bmiHeader;
} T_VIDEOINFOHEADER;

typedef struct {
    void **vt;
    LONG refs;
    int recv_called;
    int recv_mt_guest_vm;
    int qi_mip_called;
    int qi_iid_guest_vm;
    int qa_called;
    int qa_mt_guest_vm;
} GuestPin;

static HRESULT WINAPI gp_qi(GuestPin *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &T_IID_IMemInputPin)) {
        self->qi_mip_called++;
        self->qi_iid_guest_vm = is_guest_vm_ptr(iid);
        *out = NULL;
        return E_NOINTERFACE;
    }
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &T_IID_IPin)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gp_ar(GuestPin *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI gp_rl(GuestPin *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI gp_connect(GuestPin *self, void *p, const T_AM_MEDIA_TYPE *mt) { (void)self; (void)p; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI gp_recv_conn(GuestPin *self, void *p, const T_AM_MEDIA_TYPE *mt)
{
    (void)p;
    self->recv_called++;
    self->recv_mt_guest_vm = is_guest_vm_ptr(mt);
    return S_OK;
}
static HRESULT WINAPI gp_disconn(GuestPin *self) { (void)self; return S_OK; }
static HRESULT WINAPI gp_conn_to(GuestPin *self, void **p) { (void)self; if (p) *p = NULL; return E_FAIL; }
static HRESULT WINAPI gp_conn_mt(GuestPin *self, T_AM_MEDIA_TYPE *mt) { (void)self; (void)mt; return E_FAIL; }
static HRESULT WINAPI gp_qinfo(GuestPin *self, void *info) { (void)self; (void)info; return E_NOTIMPL; }
static HRESULT WINAPI gp_qdir(GuestPin *self, int *dir) { (void)self; if (dir) *dir = 0; return S_OK; }
static HRESULT WINAPI gp_qid(GuestPin *self, WCHAR **id) { (void)self; if (id) *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI gp_qaccept(GuestPin *self, const T_AM_MEDIA_TYPE *mt)
{
    self->qa_called++;
    self->qa_mt_guest_vm = is_guest_vm_ptr(mt);
    return S_OK;
}
static HRESULT WINAPI gp_enum(GuestPin *self, void **e) { (void)self; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI gp_qint(GuestPin *self, void **a, ULONG *n) { (void)self; (void)a; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI gp_eos(GuestPin *self) { (void)self; return S_OK; }
static HRESULT WINAPI gp_bf(GuestPin *self) { (void)self; return S_OK; }
static HRESULT WINAPI gp_ef(GuestPin *self) { (void)self; return S_OK; }
static HRESULT WINAPI gp_ns(GuestPin *self, LONGLONG a, LONGLONG b, double c) { (void)self; (void)a; (void)b; (void)c; return S_OK; }

static void *g_guest_pin_vt[] = {
    gp_qi, gp_ar, gp_rl, gp_connect, gp_recv_conn, gp_disconn, gp_conn_to, gp_conn_mt,
    gp_qinfo, gp_qdir, gp_qid, gp_qaccept, gp_enum, gp_qint, gp_eos, gp_bf, gp_ef, gp_ns
};

static void test_dshow(void)
{
    /* 1a. IAudioData::SetBuffer > 64 MiB (SIB-ALIM-8) */
    IUnknown *ad = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_AMAudioData, NULL, CLSCTX_INPROC_SERVER, &T_IID_IAudioData, (void **)&ad);
    CHECK(hr == S_OK && ad != NULL, "CoCreateInstance(AMAudioData) hr=%#lx", (unsigned long)hr);
    if (ad) {
        typedef HRESULT (WINAPI *setbuf_fn)(void *, DWORD, BYTE *, DWORD);
        typedef HRESULT (WINAPI *getinfo_fn)(void *, DWORD *, BYTE **, DWORD *);
        void **vt = *(void ***)ad;
        DWORD big = 65u * 1024u * 1024u;
        hr = ((setbuf_fn)vt[3])(ad, big, NULL, 0);
        CHECK(hr == S_OK, "IAudioData::SetBuffer(65 MiB) hr=%#lx (want S_OK)", (unsigned long)hr);
        if (hr == S_OK) {
            DWORD len = 0, act = 1;
            BYTE *ptr = NULL;
            hr = ((getinfo_fn)vt[4])(ad, &len, &ptr, &act);
            CHECK(hr == S_OK && len == big && ptr != NULL && act == 0,
                  "IAudioData::GetInfo len=%lu ptr=%p", (unsigned long)len, (void *)ptr);
            if (ptr) {
                ptr[0] = 0x5A;
                ptr[big - 1] = 0xA5;
            }
        }
        IUnknown_Release(ad);
    }

    /* 1b. AMStreamPin::Connect (STREAMTYPE_WRITE) & ReceiveConnection (STREAMTYPE_READ) (SIB-H17IB-2) */
    for (int mode = 0; mode < 2; mode++) {
        IUnknown *mm = NULL;
        hr = CoCreateInstance(&T_CLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER, &T_IID_IAMMultiMediaStream, (void **)&mm);
        CHECK(hr == S_OK && mm != NULL, "AMMultiMediaStream[%d] hr=%#lx", mode, (unsigned long)hr);
        if (!mm) continue;
        void **mvt = *(void ***)mm;
        /* IAMMultiMediaStream: 0..2 IUnk, 3..11 IMultiMediaStream, 12 Initialize, 13 GetFilterGraph, 14 GetFilter, 15 AddMediaStream */
        typedef HRESULT (WINAPI *init_fn)(void *, DWORD, DWORD, void *);
        typedef HRESULT (WINAPI *getflt_fn)(void *, void **);
        typedef HRESULT (WINAPI *addms_fn)(void *, void *, const GUID *, DWORD, void **);
        hr = ((init_fn)mvt[12])(mm, mode == 0 ? 1u /* STREAMTYPE_WRITE */ : 0u /* STREAMTYPE_READ */, 0, NULL);
        CHECK(hr == S_OK, "IAMMultiMediaStream::Initialize[%d] hr=%#lx", mode, (unsigned long)hr);
        IUnknown *ms = NULL;
        hr = ((addms_fn)mvt[15])(mm, NULL, &T_MSPID_PrimaryVideo, 0, (void **)&ms);
        CHECK(hr == S_OK && ms != NULL, "AddMediaStream[%d] hr=%#lx", mode, (unsigned long)hr);
        IUnknown *flt = NULL;
        hr = ((getflt_fn)mvt[14])(mm, (void **)&flt);
        CHECK(hr == S_OK && flt != NULL, "GetFilter[%d] hr=%#lx", mode, (unsigned long)hr);
        if (flt) {
            IUnknown *bf = NULL;
            hr = IUnknown_QueryInterface(flt, &T_IID_IBaseFilter, (void **)&bf);
            CHECK(hr == S_OK && bf != NULL, "QI IBaseFilter[%d] hr=%#lx", mode, (unsigned long)hr);
            if (bf) {
                /* IBaseFilter: 0..2 IUnk, 3 IPersist, 4..8 IMediaFilter, 9 EnumPins */
                typedef HRESULT (WINAPI *enumpins_fn)(void *, void **);
                typedef HRESULT (WINAPI *next_fn)(void *, ULONG, void **, ULONG *);
                IUnknown *ep = NULL;
                hr = ((enumpins_fn)(*(void ***)bf)[9])(bf, (void **)&ep);
                if (hr == S_OK && ep) {
                    IUnknown *pin = NULL;
                    ULONG got = 0;
                    hr = ((next_fn)(*(void ***)ep)[3])(ep, 1, (void **)&pin, &got);
                    if (hr == S_OK && pin) {
                        GuestPin gp = { g_guest_pin_vt, 1, 0, 0, 0, 0, 0, 0 };
                        void **pvt = *(void ***)pin;
                        if (mode == 0) {
                            typedef HRESULT (WINAPI *conn_fn)(void *, void *, const T_AM_MEDIA_TYPE *);
                            hr = ((conn_fn)pvt[3])(pin, &gp, NULL);
                            CHECK(hr == S_OK, "AMStreamPin::Connect hr=%#lx", (unsigned long)hr);
                            CHECK(gp.recv_called == 1 && gp.recv_mt_guest_vm == 1,
                                  "SIB-H17IB-2 Connect mt_box guest_vm=%d (called=%d)", gp.recv_mt_guest_vm, gp.recv_called);
                            CHECK(gp.qi_mip_called == 1 && gp.qi_iid_guest_vm == 1,
                                  "SIB-H17IB-2 Connect IID_IMemInputPin guest_vm=%d (called=%d)", gp.qi_iid_guest_vm, gp.qi_mip_called);
                        } else {
                            typedef HRESULT (WINAPI *rc_fn)(void *, void *, const T_AM_MEDIA_TYPE *);
                            T_VIDEOINFOHEADER vih;
                            memset(&vih, 0, sizeof(vih));
                            vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                            vih.bmiHeader.biWidth = 16;
                            vih.bmiHeader.biHeight = 16; /* bottom-up -> calls conn->QueryAccept(mt_box) */
                            vih.bmiHeader.biPlanes = 1;
                            vih.bmiHeader.biBitCount = 32;
                            vih.bmiHeader.biSizeImage = 16 * 16 * 4;
                            T_AM_MEDIA_TYPE mt;
                            memset(&mt, 0, sizeof(mt));
                            mt.majortype = T_MEDIATYPE_Video;
                            mt.subtype = T_MEDIASUBTYPE_RGB32;
                            mt.bFixedSizeSamples = TRUE;
                            mt.lSampleSize = vih.bmiHeader.biSizeImage;
                            mt.formattype = T_FORMAT_VideoInfo;
                            mt.cbFormat = sizeof(vih);
                            mt.pbFormat = (BYTE *)&vih;
                            hr = ((rc_fn)pvt[4])(pin, &gp, &mt);
                            CHECK(hr == S_OK, "AMStreamPin::ReceiveConnection hr=%#lx", (unsigned long)hr);
                            CHECK(gp.qa_called == 1 && gp.qa_mt_guest_vm == 1,
                                  "SIB-H17IB-2 ReceiveConnection mt_box guest_vm=%d (called=%d)", gp.qa_mt_guest_vm, gp.qa_called);
                        }
                        typedef HRESULT (WINAPI *dis_fn)(void *);
                        ((dis_fn)pvt[5])(pin);
                        IUnknown_Release(pin);
                    }
                    IUnknown_Release(ep);
                }
                IUnknown_Release(bf);
            }
            IUnknown_Release(flt);
        }
        if (ms) IUnknown_Release(ms);
        IUnknown_Release(mm);
    }
}

/* ================================================================== 2. mfsource (SIB-H17IB-1) */
static const GUID T_IID_IMFByteStream = { 0xad4c1b00, 0x4bf7, 0x422f, { 0x91, 0x75, 0x75, 0x66, 0x93, 0xd9, 0x13, 0x0d } };

typedef struct {
    void **vt;
    LONG refs;
    ULONGLONG total_len;
    ULONGLONG pos;
    ULONGLONG total_read;
    int read_calls;
    int all_bufs_guest_vm;
} GuestByteStream;

static HRESULT WINAPI gbs_qi(GuestByteStream *s, REFIID iid, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &T_IID_IMFByteStream)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gbs_ar(GuestByteStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI gbs_rl(GuestByteStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI gbs_caps(GuestByteStream *s, DWORD *c) { (void)s; *c = 1 | 4; return S_OK; }
static HRESULT WINAPI gbs_getlen(GuestByteStream *s, ULONGLONG *l) { *l = s->total_len; return S_OK; }
static HRESULT WINAPI gbs_setlen(GuestByteStream *s, ULONGLONG l) { s->total_len = l; return S_OK; }
static HRESULT WINAPI gbs_getpos(GuestByteStream *s, ULONGLONG *p) { *p = s->pos; return S_OK; }
static HRESULT WINAPI gbs_setpos(GuestByteStream *s, ULONGLONG p) { s->pos = p; return S_OK; }
static HRESULT WINAPI gbs_eos(GuestByteStream *s, BOOL *e) { *e = s->pos >= s->total_len; return S_OK; }
static HRESULT WINAPI gbs_read(GuestByteStream *s, BYTE *pb, ULONG cb, ULONG *got)
{
    s->read_calls++;
    if (!is_guest_vm_ptr(pb)) s->all_bufs_guest_vm = 0;
    ULONGLONG rem = s->pos < s->total_len ? s->total_len - s->pos : 0;
    ULONG n = (ULONG)(rem < cb ? rem : cb);
    if (n) memset(pb, 0x42, n);
    s->pos += n;
    s->total_read += n;
    if (got) *got = n;
    return S_OK;
}
static HRESULT WINAPI gbs_stub(GuestByteStream *s) { (void)s; return E_NOTIMPL; }

static void *g_gbs_vt[] = {
    gbs_qi, gbs_ar, gbs_rl,
    gbs_caps, gbs_getlen, gbs_setlen, gbs_getpos, gbs_setpos, gbs_eos,
    gbs_read, gbs_stub, gbs_stub, gbs_stub, gbs_stub, gbs_stub, gbs_stub, gbs_stub, gbs_stub
};

typedef struct {
    void **vt;
    LONG refs;
    int write_calls;
    int all_bufs_guest_vm;
    ULONGLONG total_written;
} GuestSinkStream;

static HRESULT WINAPI gss_qi(GuestSinkStream *s, REFIID iid, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IStream)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gss_ar(GuestSinkStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI gss_rl(GuestSinkStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI gss_read(GuestSinkStream *s, void *p, ULONG cb, ULONG *r) { (void)s; (void)p; (void)cb; if (r) *r = 0; return E_NOTIMPL; }
static HRESULT WINAPI gss_write(GuestSinkStream *s, const void *p, ULONG cb, ULONG *w)
{
    s->write_calls++;
    if (cb && !is_guest_vm_ptr(p)) s->all_bufs_guest_vm = 0;
    s->total_written += cb;
    if (w) *w = cb;
    return S_OK;
}
static HRESULT WINAPI gss_stub(GuestSinkStream *s) { (void)s; return E_NOTIMPL; }
static void *g_gss_vt[] = {
    gss_qi, gss_ar, gss_rl, gss_read, gss_write,
    gss_stub, gss_stub, gss_stub, gss_stub, gss_stub, gss_stub, gss_stub, gss_stub, gss_stub
};

static void test_mfsource(HMODULE mfplat)
{
    typedef HRESULT (WINAPI *mk_fn)(void *, IStream **);
    mk_fn pCreate = (mk_fn)(void *)GetProcAddress(mfplat, "MFCreateStreamOnMFByteStream");
    CHECK(pCreate != NULL, "MFCreateStreamOnMFByteStream lookup");
    if (!pCreate) return;
    GuestByteStream bs = { g_gbs_vt, 1, 2048, 0, 0, 0, 1 };
    GuestSinkStream dst = { g_gss_vt, 1, 0, 1, 0 };
    IStream *stm = NULL;
    HRESULT hr = pCreate(&bs, &stm);
    CHECK(hr == S_OK && stm != NULL, "MFCreateStreamOnMFByteStream hr=%#lx", (unsigned long)hr);
    if (stm) {
        ULARGE_INTEGER cb, rd, wr;
        cb.QuadPart = 2048; rd.QuadPart = 0; wr.QuadPart = 0;
        hr = IStream_CopyTo(stm, (IStream *)&dst, cb, &rd, &wr);
        CHECK(hr == S_OK && rd.QuadPart == 2048 && wr.QuadPart == 2048,
              "ByteStreamIStream::CopyTo hr=%#lx rd=%llu wr=%llu",
              (unsigned long)hr, (unsigned long long)rd.QuadPart, (unsigned long long)wr.QuadPart);
        CHECK(bs.read_calls > 0 && bs.all_bufs_guest_vm == 1,
              "SIB-H17IB-1 CopyTo bs->Read buf guest_vm=%d", bs.all_bufs_guest_vm);
        CHECK(dst.write_calls > 0 && dst.all_bufs_guest_vm == 1,
              "SIB-H17IB-1 CopyTo dst->Write buf guest_vm=%d", dst.all_bufs_guest_vm);
        IStream_Release(stm);
    }
    CHECK(bs.refs == 1, "GuestByteStream refs=%ld (want 1)", (long)bs.refs);
}

/* ================================================================== 3. mfsession (H17C-9 + SIB-H17AE-16) */
static const GUID T_IID_IMFMediaSource = { 0x279a808d, 0xaec7, 0x40c8, { 0x9c, 0x6b, 0xa6, 0xb4, 0x92, 0xc7, 0x8a, 0x66 } };
static const GUID T_IID_IMFPresentationDescriptor = { 0x03cb2711, 0x24d7, 0x4db6, { 0xa1, 0x7f, 0xf3, 0xa7, 0xa4, 0x79, 0xa5, 0x36 } };
static const GUID T_IID_IMFStreamDescriptor = { 0x56c03d9c, 0x9dbb, 0x45f5, { 0xab, 0x4b, 0xd8, 0x0f, 0x47, 0xc0, 0x59, 0x38 } };
static const GUID T_MF_TOPONODE_SOURCE = { 0x835c58ec, 0xe075, 0x4bc7, { 0xbc, 0xba, 0x4d, 0xe0, 0x00, 0xdf, 0x9a, 0xe6 } };
static const GUID T_MF_TOPONODE_PRESENTATION_DESCRIPTOR = { 0x835c58ed, 0xe075, 0x4bc7, { 0xbc, 0xba, 0x4d, 0xe0, 0x00, 0xdf, 0x9a, 0xe6 } };
static const GUID T_MF_TOPONODE_STREAM_DESCRIPTOR = { 0x835c58ee, 0xe075, 0x4bc7, { 0xbc, 0xba, 0x4d, 0xe0, 0x00, 0xdf, 0x9a, 0xe6 } };
static const GUID T_IID_IMFPresentationTimeSource = { 0x7ff12cce, 0x7dd3, 0x4d2c, { 0xa1, 0x0b, 0x0a, 0x11, 0xb2, 0x59, 0x34, 0x5d } };

typedef struct {
    void **vt;
    LONG refs;
    int raise_in_get_id;
    DWORD stream_id;
} GuestSD;

typedef struct {
    void **vt;
    LONG refs;
    GuestSD *child_sd;
} GuestPD;

typedef struct {
    void **vt;
    LONG refs;
} GuestMS;

static HRESULT WINAPI gstub_ok(void *s) { (void)s; return S_OK; }

static HRESULT WINAPI gsd_qi(GuestSD *s, REFIID iid, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &T_IID_IMFStreamDescriptor)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gsd_ar(GuestSD *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI gsd_rl(GuestSD *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI gsd_getid(GuestSD *s, DWORD *id)
{
    if (s->raise_in_get_id) RaiseException(0xE0001440u, 0, 0, NULL);
    if (id) *id = s->stream_id;
    return S_OK;
}
static void *g_gsd_vt[36];

static HRESULT WINAPI gpd_qi(GuestPD *s, REFIID iid, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &T_IID_IMFPresentationDescriptor)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gpd_ar(GuestPD *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI gpd_rl(GuestPD *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI gpd_getcnt(GuestPD *s, DWORD *cnt) { (void)s; if (cnt) *cnt = 1; return S_OK; }
static HRESULT WINAPI gpd_getbyidx(GuestPD *s, DWORD idx, BOOL *sel, void **out)
{
    (void)idx;
    if (sel) *sel = TRUE;
    if (out) { InterlockedIncrement(&s->child_sd->refs); *out = s->child_sd; }
    return S_OK;
}
static void *g_gpd_vt[40];

static HRESULT WINAPI gms_qi(GuestMS *s, REFIID iid, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &T_IID_IMFMediaSource)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gms_ar(GuestMS *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI gms_rl(GuestMS *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static void *g_gms_vt[16];

static const GUID T_IID_IMFTimer = { 0xe56e4cbd, 0x8f70, 0x49d8, { 0xa0, 0xf8, 0xed, 0xb3, 0xd6, 0xab, 0x9b, 0xf2 } };
static const GUID T_IID_IMFClockStateSink = { 0xf6696e82, 0x74f7, 0x4f3d, { 0xa1, 0x78, 0x8a, 0x5e, 0x09, 0xc3, 0x65, 0x9f } };
typedef struct { void **vt; LONG refs; DWORD main_tid; LONG released_on_main; } DummyClockSink;
static HRESULT WINAPI dcs_qi(DummyClockSink *s, REFIID iid, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &T_IID_IMFClockStateSink)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dcs_ar(DummyClockSink *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI dcs_rl(DummyClockSink *s)
{
    if (GetCurrentThreadId() == s->main_tid) InterlockedIncrement(&s->released_on_main);
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI dcs_st(DummyClockSink *s, LONGLONG a, LONGLONG b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI dcs_1(DummyClockSink *s, LONGLONG a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI dcs_rt(DummyClockSink *s, LONGLONG a, float r) { (void)s; (void)a; (void)r; return S_OK; }
static void *g_dcs_vt[] = { dcs_qi, dcs_ar, dcs_rl, dcs_st, dcs_1, dcs_1, dcs_1, dcs_rt };
typedef struct { void **vt; LONG refs; } DummyAsyncCb;
static HRESULT WINAPI dac_qi(DummyAsyncCb *s, REFIID iid, void **o) { (void)iid; InterlockedIncrement(&s->refs); *o = s; return S_OK; }
static ULONG WINAPI dac_ar(DummyAsyncCb *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI dac_rl(DummyAsyncCb *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI dac_getp(DummyAsyncCb *s, DWORD *f, DWORD *q) { (void)s; if (f) *f = 0; if (q) *q = 0; return S_OK; }
static HRESULT WINAPI dac_inv(DummyAsyncCb *s, void *r) { (void)s; (void)r; return S_OK; }
static void *g_dac_vt[] = { dac_qi, dac_ar, dac_rl, dac_getp, dac_inv };

typedef struct {
    void **vt;
    LONG refs;
    DWORD main_tid;
    int exit_on_poll;
    HANDLE entered_ev;
    LONG poll_exited;
    LONG released_on_main;
} GuestTimeSource;
static HRESULT WINAPI gts_qi(GuestTimeSource *s, REFIID iid, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &T_IID_IMFPresentationTimeSource)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gts_ar(GuestTimeSource *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI gts_rl(GuestTimeSource *s)
{
    if (GetCurrentThreadId() == s->main_tid) InterlockedIncrement(&s->released_on_main);
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI gts_chars(GuestTimeSource *s, DWORD *c) { (void)s; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI gts_corr(GuestTimeSource *s, DWORD r, LONGLONG *ct, LONGLONG *st)
{
    (void)r;
    if (s->exit_on_poll && GetCurrentThreadId() != s->main_tid) {
        if (s->entered_ev) SetEvent(s->entered_ev);
        Sleep(20);
        InterlockedExchange(&s->poll_exited, 1);
        ExitThread(0);
    }
    if (ct) *ct = 1000;
    if (st) *st = 1000;
    return S_OK;
}
static HRESULT WINAPI gts_key(GuestTimeSource *s, DWORD *k) { (void)s; if (k) *k = 0; return S_OK; }
static HRESULT WINAPI gts_state(GuestTimeSource *s, DWORD r, DWORD *st) { (void)s; (void)r; if (st) *st = 1; return S_OK; }
static HRESULT WINAPI gts_props(GuestTimeSource *s, void *p) { (void)s; if (p) memset(p, 0, 48); return S_OK; }
static HRESULT WINAPI gts_underlying(GuestTimeSource *s, void **u) { (void)s; if (u) *u = NULL; return E_NOTIMPL; }
static void *g_gts_vt[] = { gts_qi, gts_ar, gts_rl, gts_chars, gts_corr, gts_key, gts_state, gts_props, gts_underlying };

static void test_mfsession(HMODULE mf)
{
    for (int i = 0; i < 36; i++) g_gsd_vt[i] = gstub_ok;
    g_gsd_vt[0] = gsd_qi; g_gsd_vt[1] = gsd_ar; g_gsd_vt[2] = gsd_rl;
    g_gsd_vt[33] = gsd_getid; /* IMFAttributes: 33 slots (0..32), IMFStreamDescriptor::GetStreamIdentifier = 33 */

    for (int i = 0; i < 40; i++) g_gpd_vt[i] = gstub_ok;
    g_gpd_vt[0] = gpd_qi; g_gpd_vt[1] = gpd_ar; g_gpd_vt[2] = gpd_rl;
    g_gpd_vt[33] = gpd_getcnt;   /* GetStreamDescriptorCount */
    g_gpd_vt[34] = gpd_getbyidx; /* GetStreamDescriptorByIndex */

    for (int i = 0; i < 16; i++) g_gms_vt[i] = gstub_ok;
    g_gms_vt[0] = gms_qi; g_gms_vt[1] = gms_ar; g_gms_vt[2] = gms_rl;

    typedef HRESULT (WINAPI *mk_sess_fn)(void *, void **);
    typedef HRESULT (WINAPI *mk_topo_fn)(void **);
    typedef HRESULT (WINAPI *mk_node_fn)(DWORD, void **);
    typedef HRESULT (WINAPI *mk_clk_fn)(void **);
    mk_sess_fn pSess = (mk_sess_fn)(void *)GetProcAddress(mf, "MFCreateMediaSession");
    mk_topo_fn pTopo = (mk_topo_fn)(void *)GetProcAddress(mf, "MFCreateTopology");
    mk_node_fn pNode = (mk_node_fn)(void *)GetProcAddress(mf, "MFCreateTopologyNode");
    mk_clk_fn  pClk  = (mk_clk_fn)(void *)GetProcAddress(mf, "MFCreatePresentationClock");
    CHECK(pSess && pTopo && pNode && pClk, "MF session/topology/clock exports");
    if (!pSess || !pTopo || !pNode || !pClk) return;

    IUnknown *sess = NULL;
    HRESULT hr = pSess(NULL, (void **)&sess);
    CHECK(hr == S_OK && sess != NULL, "MFCreateMediaSession hr=%#lx", (unsigned long)hr);
    if (sess) {
        /* Test both unwind points in Session::SetTopology (H17C-9):
         * case 0: sd->GetStreamIdentifier raises -> pd, sd, topo, node must not leak
         * case 1: x->GetStreamIdentifier (from pd->GetStreamDescriptorByIndex) raises -> pd, x, topo, node must not leak */
        for (int tc = 0; tc < 2; tc++) {
            GuestMS ms = { g_gms_vt, 1 };
            GuestSD sd = { g_gsd_vt, 1, tc == 0 ? 1 : 0, 7 };
            GuestSD xsd = { g_gsd_vt, 1, tc == 1 ? 1 : 0, 7 };
            GuestPD pd = { g_gpd_vt, 1, &xsd };
            IUnknown *topo = NULL, *node = NULL;
            hr = pTopo((void **)&topo);
            CHECK(hr == S_OK && topo, "MFCreateTopology[%d] hr=%#lx", tc, (unsigned long)hr);
            hr = pNode(1 /* MF_TOPOLOGY_SOURCESTREAM_NODE */, (void **)&node);
            CHECK(hr == S_OK && node, "MFCreateTopologyNode[%d] hr=%#lx", tc, (unsigned long)hr);
            if (topo && node) {
                /* IMFAttributes::SetUnknown is slot 27; IMFTopology::AddNode is slot 34 */
                typedef HRESULT (WINAPI *setunk_fn)(void *, REFGUID, void *);
                typedef HRESULT (WINAPI *addnode_fn)(void *, void *);
                typedef HRESULT (WINAPI *settopo_fn)(void *, DWORD, void *);
                setunk_fn pSetUnk = (setunk_fn)(*(void ***)node)[27];
                CHECK(pSetUnk(node, &T_MF_TOPONODE_SOURCE, &ms) == S_OK, "SetUnknown SOURCE");
                CHECK(pSetUnk(node, &T_MF_TOPONODE_PRESENTATION_DESCRIPTOR, &pd) == S_OK, "SetUnknown PD");
                CHECK(pSetUnk(node, &T_MF_TOPONODE_STREAM_DESCRIPTOR, &sd) == S_OK, "SetUnknown SD");
                CHECK(((addnode_fn)(*(void ***)topo)[34])(topo, node) == S_OK, "AddNode");

                LONG pd_before = pd.refs, sd_before = sd.refs, xsd_before = xsd.refs, ms_before = ms.refs;
                /* IMFMediaSession: 0..2 IUnk, 3..6 IMFMediaEventGenerator, 7 SetTopology */
                settopo_fn pSetTopo = (settopo_fn)(*(void ***)sess)[7];
                int caught = 0;
                if (setjmp(g_veh_jb) == 0) {
                    InterlockedExchange(&g_veh_armed, 1);
                    (void)pSetTopo(sess, 0, topo);
                    InterlockedExchange(&g_veh_armed, 0);
                } else {
                    caught = 1;
                }
                CHECK(caught == 1 && g_veh_code == 0xE0001440u, "H17C-9[%d] caught SEH=%d code=%#lx", tc, caught, (unsigned long)g_veh_code);
                CHECK(pd.refs == pd_before, "H17C-9[%d] pd leaked: refs=%ld (before=%ld)", tc, (long)pd.refs, (long)pd_before);
                CHECK(sd.refs == sd_before, "H17C-9[%d] sd leaked: refs=%ld (before=%ld)", tc, (long)sd.refs, (long)sd_before);
                CHECK(xsd.refs == xsd_before, "H17C-9[%d] xsd leaked: refs=%ld (before=%ld)", tc, (long)xsd.refs, (long)xsd_before);
                CHECK(ms.refs == ms_before, "H17C-9[%d] ms leaked: refs=%ld (before=%ld)", tc, (long)ms.refs, (long)ms_before);
                /* Release our refs on node & topo: they must hit 0 so guest refs drop back to 1 */
                IUnknown_Release(node);
                IUnknown_Release(topo);
                CHECK(pd.refs == 1 && sd.refs == 1 && xsd.refs == 1 && ms.refs == 1,
                      "H17C-9[%d] topo/node leaked: pd=%ld sd=%ld xsd=%ld ms=%ld",
                      tc, (long)pd.refs, (long)sd.refs, (long)xsd.refs, (long)ms.refs);
            }
        }
        /* IMFMediaSession::Shutdown is slot 13 */
        typedef HRESULT (WINAPI *shut_fn)(void *);
        ((shut_fn)(*(void ***)sess)[13])(sess);
        IUnknown_Release(sess);
    }

    /* SIB-H17AE-16: PresentationClock poll thread unwinds while caller Release() waits in stop_poll() ->
     * poll_unwound_end must drop poll ref before waking stop_poll() so source_->Release() completes before clock->Release() returns. */
    IUnknown *clk = NULL;
    hr = pClk((void **)&clk);
    CHECK(hr == S_OK && clk != NULL, "MFCreatePresentationClock hr=%#lx", (unsigned long)hr);
    if (clk) {
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        GuestTimeSource gts = { g_gts_vt, 1, GetCurrentThreadId(), 1, ev, 0, 0 };
        DummyClockSink dcs = { g_dcs_vt, 1, GetCurrentThreadId(), 0 };
        DummyAsyncCb dac = { g_dac_vt, 1 };
        /* IMFPresentationClock: 0..2 IUnk, 3..7 IMFClock, 8 SetTimeSource, 9 GetTimeSource, 10 GetTime, 11 AddClockStateSink, 12 RemoveClockStateSink, 13 Start, 14 Stop */
        typedef HRESULT (WINAPI *setts_fn)(void *, void *);
        typedef HRESULT (WINAPI *addsink_fn)(void *, void *);
        typedef HRESULT (WINAPI *start_fn)(void *, LONGLONG);
        typedef HRESULT (WINAPI *settimer_fn)(void *, DWORD, LONGLONG, void *, void *, IUnknown **);
        void **cvt = *(void ***)clk;
        CHECK(((setts_fn)cvt[8])(clk, &gts) == S_OK, "PresentationClock::SetTimeSource");
        CHECK(((addsink_fn)cvt[11])(clk, &dcs) == S_OK, "PresentationClock::AddClockStateSink");
        CHECK(((start_fn)cvt[13])(clk, 0) == S_OK, "PresentationClock::Start");
        IUnknown *tmr = NULL, *key = NULL;
        hr = IUnknown_QueryInterface(clk, &T_IID_IMFTimer, (void **)&tmr);
        CHECK(hr == S_OK && tmr != NULL, "QI IMFTimer hr=%#lx", (unsigned long)hr);
        if (tmr) {
            hr = ((settimer_fn)(*(void ***)tmr)[3])(tmr, 0, 100000000LL /* 10s */, &dac, NULL, &key);
            CHECK(hr == S_OK, "IMFTimer::SetTimer hr=%#lx", (unsigned long)hr);
            IUnknown_Release(tmr);
        }
        if (ev) {
            DWORD w = WaitForSingleObject(ev, 5000);
            CHECK(w == WAIT_OBJECT_0, "PresentationClock poll thread entered gts_corr w=%lu", (unsigned long)w);
        }
        if (key) IUnknown_Release(key);
        /* Release clock while poll thread unwinds via ExitThread(0): clock MUST destroy & release sink synchronously on main before Release returns */
        InterlockedExchange(&dcs.released_on_main, 0);
        IUnknown_Release(clk);
        CHECK(gts.poll_exited == 1, "PresentationClock poll thread exited=%ld", (long)gts.poll_exited);
        CHECK(dcs.refs == 1 && dcs.released_on_main >= 1,
              "SIB-H17AE-16 PresentationClock destroyed synchronously on Release: sink refs=%ld rel_main=%ld",
              (long)dcs.refs, (long)dcs.released_on_main);
        if (ev) CloseHandle(ev);
    }
}

/* ================================================================== 4. mf_dxva_ifaces (SIB-ALIM-8) */
static const GUID T_CLSID_MFMediaEngineClassFactory = { 0xb44392da, 0x499b, 0x446b, { 0xa4, 0xcb, 0x00, 0x5f, 0xea, 0xd0, 0xe6, 0xd5 } };
static const GUID T_IID_IMFMediaEngineClassFactoryEx = { 0xc56156c6, 0xea5b, 0x48a5, { 0x9d, 0xf8, 0xfb, 0xe0, 0x35, 0xd0, 0x92, 0x9e } };
static const GUID T_IID_IMFMediaEngineClassFactory2 = { 0x09083cef, 0x867f, 0x4bf6, { 0x87, 0x76, 0xde, 0xe3, 0xa7, 0xb4, 0x2f, 0xca } };
static const GUID T_IID_IMFMediaEngine = { 0x98a1b0bb, 0x03eb, 0x4935, { 0xae, 0x7c, 0x93, 0xc1, 0xfa, 0x0e, 0x1c, 0x93 } };
static const GUID T_IID_IMFMediaEngineNotify = { 0xfee7c112, 0xe776, 0x42b5, { 0x9b, 0xbf, 0x00, 0x48, 0x52, 0x4e, 0x2b, 0xd5 } };
static const GUID T_IID_IMFMediaEngineProtectedContent = { 0x9f8021e8, 0x9c8c, 0x487e, { 0xbb, 0x5c, 0x79, 0xaa, 0x47, 0x79, 0x93, 0x8c } };
static const GUID T_IID_IMFTimedText = { 0x1f2a94c9, 0xa3df, 0x430d, { 0x9d, 0x0f, 0xac, 0xd8, 0x5d, 0xdc, 0x29, 0xaf } };
static const GUID T_IID_IMFGetService = { 0xfa993888, 0x4383, 0x415a, { 0xa9, 0x30, 0xdd, 0x47, 0x2a, 0x8c, 0xf6, 0xf7 } };
static const GUID T_MF_MEDIA_ENGINE_CALLBACK = { 0xc60381b8, 0x83a4, 0x41f8, { 0xa3, 0xd0, 0xde, 0x05, 0x07, 0x68, 0x49, 0xa9 } };
static const GUID T_MF_MEDIA_ENGINE_TIMEDTEXT = { 0x805ea411, 0x92e0, 0x4e59, { 0x9b, 0x6e, 0x5c, 0x7d, 0x79, 0x15, 0xe6, 0x4f } };

typedef struct { void **vt; LONG refs; } SimpleNotify;
static HRESULT WINAPI sn_qi(SimpleNotify *s, REFIID iid, void **o)
{
    if (!o) return E_POINTER;
    InterlockedIncrement(&s->refs); *o = s; return S_OK;
}
static ULONG WINAPI sn_ar(SimpleNotify *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI sn_rl(SimpleNotify *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI sn_cb(SimpleNotify *s) { (void)s; return S_OK; }
static void *g_sn_vt[] = { sn_qi, sn_ar, sn_rl, sn_cb, sn_cb, sn_cb, sn_cb, sn_cb };

static void test_mf_dxva(HMODULE mfplat)
{
    typedef HRESULT (WINAPI *mk_attr_fn)(void **, UINT32);
    mk_attr_fn pAttr = (mk_attr_fn)(void *)GetProcAddress(mfplat, "MFCreateAttributes");
    IUnknown *cfx = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMFMediaEngineClassFactoryEx, (void **)&cfx);
    CHECK(hr == S_OK && cfx != NULL, "CoCreateInstance(MFMediaEngineClassFactoryEx) hr=%#lx", (unsigned long)hr);
    if (!cfx || !pAttr) return;

    /* 4a. MSE: >32 SourceBuffers, >64 MiB Append, >64 MiB AppendByteStream */
    SimpleNotify msen = { g_sn_vt, 1 };
    IUnknown *attr = NULL;
    hr = pAttr((void **)&attr, 1);
    if (hr == S_OK && attr) {
        typedef HRESULT (WINAPI *setunk_fn)(void *, REFGUID, void *);
        ((setunk_fn)(*(void ***)attr)[27])(attr, &T_MF_MEDIA_ENGINE_CALLBACK, &msen);
        /* IMFMediaEngineClassFactoryEx: 0..2 IUnk, 3 CreateInstance, 4 CreateTimeRange, 5 CreateError, 6 CreateMediaSourceExtension, 7 CreateMediaKeys */
        typedef HRESULT (WINAPI *mk_mse_fn)(void *, DWORD, void *, void **);
        IUnknown *mse = NULL;
        hr = ((mk_mse_fn)(*(void ***)cfx)[6])(cfx, 0, attr, (void **)&mse);
        CHECK(hr == S_OK && mse != NULL, "CreateMediaSourceExtension hr=%#lx", (unsigned long)hr);
        if (mse) {
            BSTR mime = SysAllocString(L"video/mp4");
            /* IMFMediaSourceExtension: 0..2 IUnk, 3 GetSourceBuffers, 4 GetActiveSourceBuffers, 5 GetReadyState, 6 GetDuration, 7 SetDuration, 8 AddSourceBuffer */
            typedef HRESULT (WINAPI *addsb_fn)(void *, BSTR, void *, void **);
            IUnknown *sbs[40];
            memset(sbs, 0, sizeof(sbs));
            int ok_sbs = 0;
            for (int i = 0; i < 40; i++) {
                hr = ((addsb_fn)(*(void ***)mse)[8])(mse, mime, NULL, (void **)&sbs[i]);
                if (hr == S_OK && sbs[i]) ok_sbs++;
            }
            CHECK(ok_sbs == 40, "SIB-ALIM-8 MSE AddSourceBuffer x40: got %d (old cap=32)", ok_sbs);

            if (sbs[0]) {
                /* IMFSourceBuffer: 0..2 IUnk, 3..10 props, 11 Append, 12 AppendByteStream */
                typedef HRESULT (WINAPI *app_fn)(void *, const BYTE *, DWORD);
                typedef HRESULT (WINAPI *appbs_fn)(void *, void *, ULONGLONG *);
                DWORD big = 65u * 1024u * 1024u;
                BYTE *buf = (BYTE *)VirtualAlloc(NULL, big, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                CHECK(buf != NULL, "VirtualAlloc 65 MiB");
                if (buf) {
                    hr = ((app_fn)(*(void ***)sbs[0])[11])(sbs[0], buf, big);
                    CHECK(hr == S_OK, "SIB-ALIM-8 SourceBuffer::Append(65 MiB) hr=%#lx", (unsigned long)hr);
                    VirtualFree(buf, 0, MEM_RELEASE);
                }
                GuestByteStream gbs = { g_gbs_vt, 1, big, 0, 0, 0, 1 };
                hr = ((appbs_fn)(*(void ***)sbs[0])[12])(sbs[0], &gbs, NULL);
                CHECK(hr == S_OK && gbs.total_read == big,
                      "SIB-ALIM-8 SourceBuffer::AppendByteStream(65 MiB) hr=%#lx read=%llu",
                      (unsigned long)hr, (unsigned long long)gbs.total_read);
            }
            for (int i = 0; i < 40; i++) if (sbs[i]) IUnknown_Release(sbs[i]);
            SysFreeString(mime);
            IUnknown_Release(mse);
        }
        IUnknown_Release(attr);
    }

    /* 4b. EME MediaKeySession::Update > 1 MiB (2 MiB) */
    {
        typedef HRESULT (WINAPI *mkmk_fn)(void *, BSTR, BSTR, void **);
        IUnknown *cf2 = NULL;
        if (IUnknown_QueryInterface(cfx, &T_IID_IMFMediaEngineClassFactory2, (void **)&cf2) == S_OK && cf2) {
            /* IMFMediaEngineClassFactory2: 0..2 IUnk, 3 CreateMediaKeys2 */
            typedef HRESULT (WINAPI *mkmk2_fn)(void *, BSTR, BSTR, BSTR, void **);
            BSTR ks = SysAllocString(L"org.w3.clearkey");
            IUnknown *mk = NULL;
            hr = ((mkmk2_fn)(*(void ***)cf2)[3])(cf2, ks, NULL, NULL, (void **)&mk);
            CHECK(hr == S_OK && mk != NULL, "CreateMediaKeys2 hr=%#lx", (unsigned long)hr);
            if (mk) {
                /* IMFMediaKeys: 0..2 IUnk, 3 CreateSession */
                typedef HRESULT (WINAPI *mksess_fn)(void *, BSTR, const BYTE *, DWORD, const BYTE *, DWORD, void *, void **);
                BSTR mt = SysAllocString(L"video/mp4");
                DWORD klen = 2u * 1024u * 1024u;
                BYTE *kbuf = (BYTE *)VirtualAlloc(NULL, klen, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                IUnknown *mks = NULL;
                hr = ((mksess_fn)(*(void ***)mk)[3])(mk, mt, kbuf, klen, NULL, 0, NULL, (void **)&mks);
                CHECK(hr == S_OK && mks != NULL, "SIB-ALIM-8 MediaKeys::CreateSession(2 MiB init_data) hr=%#lx", (unsigned long)hr);
                if (mks) {
                    /* IMFMediaKeySession: 0..2 IUnk, 3 GetError, 4 get_KeySystem, 5 get_SessionId, 6 Update */
                    typedef HRESULT (WINAPI *upd_fn)(void *, const BYTE *, DWORD);
                    hr = ((upd_fn)(*(void ***)mks)[6])(mks, kbuf, klen);
                    CHECK(hr == S_OK, "SIB-ALIM-8 MediaKeySession::Update(2 MiB) hr=%#lx", (unsigned long)hr);
                    IUnknown_Release(mks);
                }
                if (kbuf) VirtualFree(kbuf, 0, MEM_RELEASE);
                SysFreeString(mt);
                IUnknown_Release(mk);
            }
            SysFreeString(ks);
            IUnknown_Release(cf2);
        }
    }

    /* 4c. IMFTimedText::AddTrack > 256 (260 tracks) */
    {
        SimpleNotify men = { g_sn_vt, 1 };
        IUnknown *ea = NULL;
        if (pAttr((void **)&ea, 1) == S_OK && ea) {
            typedef HRESULT (WINAPI *setunk_fn)(void *, REFGUID, void *);
            ((setunk_fn)(*(void ***)ea)[27])(ea, &T_MF_MEDIA_ENGINE_CALLBACK, &men);
            typedef HRESULT (WINAPI *mk_me_fn)(void *, DWORD, void *, void **);
            IUnknown *me = NULL;
            hr = ((mk_me_fn)(*(void ***)cfx)[3])(cfx, 0, ea, (void **)&me);
            if (hr == S_OK && me) {
                IUnknown *tt = NULL;
                hr = IUnknown_QueryInterface(me, &T_IID_IMFTimedText, (void **)&tt);
                CHECK(hr == S_OK && tt != NULL, "QI(IMFTimedText) hr=%#lx", (unsigned long)hr);
                if (tt) {
                    /* IMFTimedText: 0..2 IUnk, 3 RegisterNotifications, 4 SelectTrack, 5 AddDataSource, 6 AddDataSourceFromUrl, 7 AddTrack */
                    typedef HRESULT (WINAPI *addtrk_fn)(void *, const WCHAR *, const WCHAR *, DWORD, void **);
                    int ok_trks = 0;
                    for (int i = 0; i < 260; i++) {
                        IUnknown *trk = NULL;
                        if (((addtrk_fn)(*(void ***)tt)[7])(tt, L"lbl", L"en", 0, (void **)&trk) == S_OK && trk) {
                            ok_trks++;
                            IUnknown_Release(trk);
                        }
                    }
                    CHECK(ok_trks == 260, "SIB-ALIM-8 IMFTimedText::AddTrack x260: got %d (old cap=256)", ok_trks);
                    IUnknown_Release(tt);
                }
                IUnknown_Release(me);
            }
            IUnknown_Release(ea);
        }
    }

    IUnknown_Release(cfx);
}

/* ================================================================== 5. GDI+ (SIB-ALIM-8) */
typedef struct { UINT32 ver; void *cb; BOOL supBg; BOOL supExt; } GpStartupIn;
typedef struct { float X, Y; } GpPtF;
typedef struct { UINT id; ULONG length; WORD type; void *value; } GpPropItem;

static void test_gdiplus(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibrary(gdiplus)");
    if (!gp) return;

    typedef int (WINAPI *startup_fn)(ULONG_PTR *, const GpStartupIn *, void *);
    typedef void (WINAPI *shutdown_fn)(ULONG_PTR);
    typedef int (WINAPI *mkpath2_fn)(const GpPtF *, const BYTE *, INT, INT, void **);
    typedef int (WINAPI *getcnt_fn)(void *, INT *);
    typedef int (WINAPI *delpath_fn)(void *);
    typedef int (WINAPI *mkpen_fn)(DWORD, float, INT, void **);
    typedef int (WINAPI *delpen_fn)(void *);
    typedef int (WINAPI *setdash_fn)(void *, const float *, INT);
    typedef int (WINAPI *setcomp_fn)(void *, const float *, INT);
    typedef int (WINAPI *mkmat_fn)(void **);
    typedef int (WINAPI *delmat_fn)(void *);
    typedef int (WINAPI *xfpts_fn)(void *, GpPtF *, INT);
    typedef int (WINAPI *mkia_fn)(void **);
    typedef int (WINAPI *delia_fn)(void *);
    typedef int (WINAPI *setremap_fn)(void *, INT, BOOL, UINT, const DWORD *);
    typedef int (WINAPI *mkdib_fn)(const BITMAPINFOHEADER *, void *, void **);
    typedef int (WINAPI *dispimg_fn)(void *);
    typedef int (WINAPI *setprop_fn)(void *, const GpPropItem *);

    startup_fn  pStartup = (startup_fn)(void *)GetProcAddress(gp, "GdiplusStartup");
    shutdown_fn pShut    = (shutdown_fn)(void *)GetProcAddress(gp, "GdiplusShutdown");
    mkpath2_fn  pPath2   = (mkpath2_fn)(void *)GetProcAddress(gp, "GdipCreatePath2");
    getcnt_fn   pPtCnt   = (getcnt_fn)(void *)GetProcAddress(gp, "GdipGetPointCount");
    delpath_fn  pDelPath = (delpath_fn)(void *)GetProcAddress(gp, "GdipDeletePath");
    mkpen_fn    pMkPen   = (mkpen_fn)(void *)GetProcAddress(gp, "GdipCreatePen1");
    delpen_fn   pDelPen  = (delpen_fn)(void *)GetProcAddress(gp, "GdipDeletePen");
    setdash_fn  pSetDash = (setdash_fn)(void *)GetProcAddress(gp, "GdipSetPenDashArray");
    setcomp_fn  pSetComp = (setcomp_fn)(void *)GetProcAddress(gp, "GdipSetPenCompoundArray");
    mkmat_fn    pMkMat   = (mkmat_fn)(void *)GetProcAddress(gp, "GdipCreateMatrix");
    delmat_fn   pDelMat  = (delmat_fn)(void *)GetProcAddress(gp, "GdipDeleteMatrix");
    xfpts_fn    pXfPts   = (xfpts_fn)(void *)GetProcAddress(gp, "GdipTransformMatrixPoints");
    mkia_fn     pMkIa    = (mkia_fn)(void *)GetProcAddress(gp, "GdipCreateImageAttributes");
    delia_fn    pDelIa   = (delia_fn)(void *)GetProcAddress(gp, "GdipDisposeImageAttributes");
    setremap_fn pRemap   = (setremap_fn)(void *)GetProcAddress(gp, "GdipSetImageAttributesRemapTable");
    mkdib_fn    pMkDib   = (mkdib_fn)(void *)GetProcAddress(gp, "GdipCreateBitmapFromGdiDib");
    dispimg_fn  pDispImg = (dispimg_fn)(void *)GetProcAddress(gp, "GdipDisposeImage");
    setprop_fn  pSetProp = (setprop_fn)(void *)GetProcAddress(gp, "GdipSetPropertyItem");

    ULONG_PTR tok = 0;
    GpStartupIn in = { 1, NULL, FALSE, FALSE };
    CHECK(pStartup && pStartup(&tok, &in, NULL) == 0, "GdiplusStartup");

    const INT N = (1 << 20) + 16; /* > old 1 << 20 cap */
    GpPtF *pts = (GpPtF *)VirtualAlloc(NULL, (size_t)N * sizeof(GpPtF), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    BYTE *types = (BYTE *)VirtualAlloc(NULL, (size_t)N, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pts && types, "alloc GDI+ >1M arrays");
    if (pts && types) {
        types[0] = 0; /* Start */
        memset(types + 1, 1 /* Line */, (size_t)(N - 1));
        void *path = NULL;
        int st = pPath2(pts, types, N, 0, &path);
        CHECK(st == 0 && path != NULL, "SIB-ALIM-8 GdipCreatePath2(1M+16) st=%d", st);
        if (path) {
            INT cnt = 0;
            CHECK(pPtCnt(path, &cnt) == 0 && cnt == N, "GdipGetPointCount=%d (want %d)", cnt, N);
            pDelPath(path);
        }

        void *mat = NULL;
        if (pMkMat(&mat) == 0 && mat) {
            st = pXfPts(mat, pts, N);
            CHECK(st == 0, "SIB-ALIM-8 GdipTransformMatrixPoints(1M+16) st=%d", st);
            pDelMat(mat);
        }

        /* Reuse pts memory as float array for dash & compound arrays */
        float *fa = (float *)pts;
        for (INT i = 0; i < N; i++) fa[i] = 1.0f;
        void *pen = NULL;
        if (pMkPen(0xff000000u, 1.0f, 2, &pen) == 0 && pen) {
            st = pSetDash(pen, fa, N);
            CHECK(st == 0, "SIB-ALIM-8 GdipSetPenDashArray(1M+16) st=%d", st);
            for (INT i = 0; i < N; i++) fa[i] = (float)i / (float)(N - 1);
            st = pSetComp(pen, fa, N);
            CHECK(st == 0, "SIB-ALIM-8 GdipSetPenCompoundArray(1M+16) st=%d", st);
            pDelPen(pen);
        }

        void *ia = NULL;
        if (pMkIa(&ia) == 0 && ia) {
            st = pRemap(ia, 0, TRUE, (UINT)N, (const DWORD *)pts);
            CHECK(st == 0, "SIB-ALIM-8 GdipSetImageAttributesRemapTable(1M+16) st=%d", st);
            pDelIa(ia);
        }

        VirtualFree(pts, 0, MEM_RELEASE);
        VirtualFree(types, 0, MEM_RELEASE);
    }

    /* GdipCreateBitmapFromGdiDib with biSize = 17 MiB (> old 16 MiB cap) */
    {
        DWORD bi_sz = 17u * 1024u * 1024u;
        BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)VirtualAlloc(NULL, bi_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        DWORD px = 0x11223344u;
        if (bih) {
            bih->biSize = bi_sz;
            bih->biWidth = 1;
            bih->biHeight = 1;
            bih->biPlanes = 1;
            bih->biBitCount = 32;
            void *bmp = NULL;
            int st = pMkDib(bih, &px, &bmp);
            CHECK(st == 0 && bmp != NULL, "SIB-ALIM-8 GdipCreateBitmapFromGdiDib(biSize=17 MiB) st=%d", st);
            if (bmp) {
#if defined(_WIN64)
                /* GdipSetPropertyItem > 256 MiB (257 MiB) on x64 */
                DWORD prop_sz = 257u * 1024u * 1024u;
                BYTE *pbuf = (BYTE *)VirtualAlloc(NULL, prop_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                if (pbuf) {
                    GpPropItem item = { 0x10e, prop_sz, 1, pbuf };
                    st = pSetProp(bmp, &item);
                    CHECK(st == 0, "SIB-ALIM-8 GdipSetPropertyItem(257 MiB) st=%d", st);
                    VirtualFree(pbuf, 0, MEM_RELEASE);
                }
#else
                (void)pSetProp;
#endif
                pDispImg(bmp);
            }
            VirtualFree(bih, 0, MEM_RELEASE);
        }
    }

    pShut(tok);
    FreeLibrary(gp);
}

/* ================================================================== 6. D2D1 Effect (SIB-ALIM-8) */
static const GUID T_IID_ID2D1Factory1 = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID T_IID_ID2D1DeviceContext = { 0xe8f7fe7a, 0x191c, 0x466d, { 0xad, 0x95, 0x97, 0x56, 0x78, 0xbd, 0xa9, 0x98 } };
static const GUID T_CLSID_WICImagingFactory = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID T_IID_IWICImagingFactory = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const GUID T_GUID_WICPixelFormat32bppPBGRA = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x10 } };
static const GUID T_CLSID_TestAlimEffect = { 0x1440a111, 0x1440, 0x4440, { 0x80, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77 } };
static const GUID T_GUID_TestShader = { 0x1440b222, 0x1440, 0x4440, { 0x80, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x88 } };

typedef struct {
    const UINT32 *extents;
    UINT32 dimensions;
    UINT32 bufferPrecision;
    UINT32 channelDepth;
    UINT32 filter;
    const UINT32 *extendModes;
} T_RES_TEX_PROPS;

typedef struct {
    UINT32 inputCount;
    UINT32 usage;
    const BYTE *data;
    UINT32 byteWidth;
} T_VB_PROPS;

static int g_d2d_init_called = 0;

typedef struct { void **vt; LONG refs; } CustomFxImpl;
static HRESULT WINAPI cfx_qi(CustomFxImpl *s, REFIID iid, void **o) { (void)iid; InterlockedIncrement(&s->refs); *o = s; return S_OK; }
static ULONG WINAPI cfx_ar(CustomFxImpl *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI cfx_rl(CustomFxImpl *s)
{
    LONG r = InterlockedDecrement(&s->refs);
    if (!r) free(s);
    return (ULONG)r;
}
static HRESULT WINAPI cfx_init(CustomFxImpl *s, void *ectx, void *graph)
{
    (void)s; (void)graph;
    g_d2d_init_called++;
    void **vt = *(void ***)ectx;
    /* 11=LoadPixelShader, 15=CreateResourceTexture, 17=CreateVertexBuffer */
    typedef HRESULT (WINAPI *loadps_fn)(void *, const GUID *, const BYTE *, UINT32);
    typedef HRESULT (WINAPI *mkrt_fn)(void *, const GUID *, const T_RES_TEX_PROPS *, const BYTE *, const UINT32 *, UINT32, IUnknown **);
    typedef HRESULT (WINAPI *mkvb_fn)(void *, const T_VB_PROPS *, const GUID *, const void *, IUnknown **);

    /* 65 MiB VertexBuffer */
    {
        T_VB_PROPS vp = { 1, 0, NULL, 65u * 1024u * 1024u };
        IUnknown *vb = NULL;
        HRESULT hr = ((mkvb_fn)vt[17])(ectx, &vp, NULL, NULL, &vb);
        CHECK(hr == S_OK && vb != NULL, "SIB-ALIM-8 D2D1 CreateVertexBuffer(65 MiB) hr=%#lx", (unsigned long)hr);
        if (vb) IUnknown_Release(vb);
    }
    /* >64 MiB ResourceTexture (4096 x 4160 x 4 = 68,157,440 bytes) */
    {
        UINT32 ext[2] = { 4096u, 4160u };
        UINT32 em[2] = { 0u, 0u };
        T_RES_TEX_PROPS rp = { ext, 2, 1 /* 8BPC */, 4, 0, em };
        IUnknown *rt = NULL;
        HRESULT hr = ((mkrt_fn)vt[15])(ectx, NULL, &rp, NULL, NULL, 0, &rt);
        CHECK(hr == S_OK && rt != NULL, "SIB-ALIM-8 D2D1 CreateResourceTexture(65 MiB) hr=%#lx", (unsigned long)hr);
        if (rt) IUnknown_Release(rt);
    }
    /* 65 MiB LoadPixelShader (valid minimal DXBC header + SHDR chunk padded to 65 MiB) */
    {
        UINT32 sz = 65u * 1024u * 1024u;
        BYTE *dxbc = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (dxbc) {
            memcpy(dxbc, "DXBC", 4);
            UINT32 one = 1, off = 36, clen = 4, ver = 0x00000040u; /* stage 0 (PS) in high 16 bits */
            memcpy(dxbc + 28, &one, 4);
            memcpy(dxbc + 32, &off, 4);
            memcpy(dxbc + 36, "SHDR", 4);
            memcpy(dxbc + 40, &clen, 4);
            memcpy(dxbc + 44, &ver, 4);
            HRESULT hr = ((loadps_fn)vt[11])(ectx, &T_GUID_TestShader, dxbc, sz);
            CHECK(hr == S_OK, "SIB-ALIM-8 D2D1 LoadPixelShader(65 MiB) hr=%#lx", (unsigned long)hr);
            VirtualFree(dxbc, 0, MEM_RELEASE);
        }
    }
    return S_OK;
}
static HRESULT WINAPI cfx_prep(CustomFxImpl *s, UINT32 t) { (void)s; (void)t; return S_OK; }
static HRESULT WINAPI cfx_setg(CustomFxImpl *s, void *g) { (void)s; (void)g; return S_OK; }
static void *g_cfx_vt[] = { cfx_qi, cfx_ar, cfx_rl, cfx_init, cfx_prep, cfx_setg };

static HRESULT WINAPI cfx_factory(IUnknown **out)
{
    CustomFxImpl *c = (CustomFxImpl *)calloc(1, sizeof(*c));
    if (!c) return E_OUTOFMEMORY;
    c->vt = g_cfx_vt;
    c->refs = 1;
    *out = (IUnknown *)c;
    return S_OK;
}

static void test_d2d1_effect(void)
{
    HMODULE d2d1 = LoadLibraryA("d2d1.dll");
    CHECK(d2d1 != NULL, "LoadLibrary(d2d1)");
    if (!d2d1) return;
    typedef HRESULT (WINAPI *mkfac_fn)(UINT32, REFIID, const void *, void **);
    mkfac_fn pMkFac = (mkfac_fn)(void *)GetProcAddress(d2d1, "D2D1CreateFactory");
    IUnknown *fac = NULL;
    HRESULT hr = pMkFac ? pMkFac(0, &T_IID_ID2D1Factory1, NULL, (void **)&fac) : E_FAIL;
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) { FreeLibrary(d2d1); return; }

    static const WCHAR kXml[] =
        L"<?xml version='1.0'?><Effect>"
        L"<Property name='DisplayName' type='string' value='Alim'/>"
        L"<Property name='Author' type='string' value='Alim'/>"
        L"<Property name='Category' type='string' value='Alim'/>"
        L"<Property name='Description' type='string' value='Alim'/>"
        L"<Inputs/>"
        L"</Effect>";
    void **fvt = *(void ***)fac;
    typedef HRESULT (WINAPI *reg_fn)(void *, const GUID *, const WCHAR *, const void *, UINT32, void *);
    typedef HRESULT (WINAPI *unreg_fn)(void *, const GUID *);
    hr = ((reg_fn)fvt[23])(fac, &T_CLSID_TestAlimEffect, kXml, NULL, 0, (void *)cfx_factory);
    CHECK(hr == S_OK, "RegisterEffectFromString hr=%#lx", (unsigned long)hr);

    /* Create WIC bitmap render target -> QI ID2D1DeviceContext -> CreateEffect */
    IUnknown *wic = NULL;
    hr = CoCreateInstance(&T_CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &T_IID_IWICImagingFactory, (void **)&wic);
    CHECK(hr == S_OK && wic != NULL, "WICImagingFactory hr=%#lx", (unsigned long)hr);
    if (wic) {
        /* IWICImagingFactory::CreateBitmap is slot 17 */
        typedef HRESULT (WINAPI *mkbmp_fn)(void *, UINT, UINT, REFGUID, UINT, IUnknown **);
        IUnknown *wbmp = NULL;
        hr = ((mkbmp_fn)(*(void ***)wic)[17])(wic, 8, 8, &T_GUID_WICPixelFormat32bppPBGRA, 2 /* OnLoad */, &wbmp);
        CHECK(hr == S_OK && wbmp != NULL, "WIC CreateBitmap hr=%#lx", (unsigned long)hr);
        if (wbmp) {
            /* ID2D1Factory::CreateWicBitmapRenderTarget is slot 13 */
            typedef struct { UINT32 type; UINT32 fmt; UINT32 alpha; float dx, dy; UINT32 usage, minLvl; } T_RTP;
            T_RTP rtp = { 0, 87 /* B8G8R8A8_UNORM */, 1 /* PREMULTIPLIED */, 96.0f, 96.0f, 0, 0 };
            typedef HRESULT (WINAPI *mkrt_fn)(void *, void *, const T_RTP *, IUnknown **);
            IUnknown *rt = NULL;
            hr = ((mkrt_fn)fvt[13])(fac, wbmp, &rtp, &rt);
            CHECK(hr == S_OK && rt != NULL, "CreateWicBitmapRenderTarget hr=%#lx", (unsigned long)hr);
            if (rt) {
                IUnknown *dc = NULL;
                hr = IUnknown_QueryInterface(rt, &T_IID_ID2D1DeviceContext, (void **)&dc);
                CHECK(hr == S_OK && dc != NULL, "QI ID2D1DeviceContext hr=%#lx", (unsigned long)hr);
                if (dc) {
                    /* ID2D1RenderTarget has 57 slots (0..56), ID2D1DeviceContext adds:
                     * 57 CreateBitmap, 58 CreateBitmapFromWicBitmap, 59 CreateColorContext, 60 FromFilename,
                     * 61 FromWicColorContext, 62 CreateBitmapFromDxgiSurface, 63 CreateEffect */
                    typedef HRESULT (WINAPI *mkfx_fn)(void *, const GUID *, IUnknown **);
                    IUnknown *fx = NULL;
                    hr = ((mkfx_fn)(*(void ***)dc)[63])(dc, &T_CLSID_TestAlimEffect, &fx);
                    CHECK(hr == S_OK && fx != NULL && g_d2d_init_called == 1,
                          "CreateEffect(custom) hr=%#lx init=%d", (unsigned long)hr, g_d2d_init_called);
                    if (fx) IUnknown_Release(fx);
                    IUnknown_Release(dc);
                }
                IUnknown_Release(rt);
            }
            IUnknown_Release(wbmp);
        }
        IUnknown_Release(wic);
    }

    ((unreg_fn)fvt[24])(fac, &T_CLSID_TestAlimEffect);
    IUnknown_Release(fac);
    FreeLibrary(d2d1);
}

/* ================================================================== 7. WIC PNG iCCP > 4 MiB (SIB-ALIM-8) */
static uint32_t crc32_buf(const BYTE *p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++) c = (c >> 1) ^ (0xEDB88320u & (uint32_t)-(int)(c & 1));
    }
    return ~c;
}
static void put_be32(BYTE *p, uint32_t v)
{
    p[0] = (BYTE)(v >> 24); p[1] = (BYTE)(v >> 16); p[2] = (BYTE)(v >> 8); p[3] = (BYTE)v;
}

/* Emit a minimal valid zlib fixed-Huffman stream decompressing to `total_zeros` zero bytes.
 * Fixed Huffman: literal 0 -> 8 bits 00110000 (LSB-first 0x0C); len 258 = code 285 (8 bits 11000101 -> LSB 0xA3) + dist 1 = code 0 (5 bits 00000);
 * end-of-block = code 256 (7 bits 0000000). */
static size_t emit_zlib_zeros(BYTE *out, size_t total_zeros)
{
    size_t pos = 0;
    out[pos++] = 0x78; out[pos++] = 0x01; /* zlib header (CM=8, CINFO=7, FCHECK) */
    uint32_t bitbuf = 0;
    int bitcnt = 0;
    #define PUT_BITS(val, nb) do { \
        bitbuf |= ((uint32_t)(val)) << bitcnt; \
        bitcnt += (nb); \
        while (bitcnt >= 8) { out[pos++] = (BYTE)(bitbuf & 0xFFu); bitbuf >>= 8; bitcnt -= 8; } \
    } while (0)
    /* BFINAL=1, BTYPE=01 (fixed Huffman) */
    PUT_BITS(1, 1);
    PUT_BITS(1, 2);
    /* First literal 0: code 48 (00110000 MSB-first -> 00001100 LSB-first = 0x0C) */
    PUT_BITS(0x0Cu, 8);
    size_t rem = total_zeros - 1;
    /* Repeat match (length 258, distance 1): code 285 = 11000101 MSB-first -> 10100011 LSB-first = 0xA3, dist 0 = 5 zero bits */
    while (rem >= 258) {
        PUT_BITS(0xA3u, 8);
        PUT_BITS(0u, 5);
        rem -= 258;
    }
    while (rem > 0) {
        PUT_BITS(0x0Cu, 8);
        rem--;
    }
    /* End-of-block (256 = 7 zero bits) */
    PUT_BITS(0u, 7);
    if (bitcnt > 0) out[pos++] = (BYTE)(bitbuf & 0xFFu);
    #undef PUT_BITS
    /* Adler-32 of N zeros: s1 = 1, s2 = (N % 65521) */
    uint32_t adler = ((uint32_t)(total_zeros % 65521u) << 16) | 1u;
    put_be32(out + pos, adler);
    pos += 4;
    return pos;
}

static size_t append_png_chunk(BYTE *dst, const char type[4], const BYTE *data, uint32_t len)
{
    put_be32(dst, len);
    memcpy(dst + 4, type, 4);
    if (len) memcpy(dst + 8, data, len);
    uint32_t crc = crc32_buf(dst + 4, 4 + len);
    put_be32(dst + 8 + len, crc);
    return 12 + len;
}

static void test_wic_iccp(void)
{
    /* Build 1x1 RGB PNG with a 5 MiB zero iCCP profile (> old 4 MiB kMaxIcc cap) */
    const size_t icc_raw_len = 5u * 1024u * 1024u;
    BYTE *zbuf = (BYTE *)malloc(64 * 1024);
    BYTE *png = (BYTE *)malloc(128 * 1024);
    CHECK(zbuf && png, "alloc PNG buffers");
    if (!zbuf || !png) { free(zbuf); free(png); return; }

    /* iCCP payload: "p\0\0" + zlib stream */
    zbuf[0] = 'p'; zbuf[1] = 0; zbuf[2] = 0;
    size_t zlen = emit_zlib_zeros(zbuf + 3, icc_raw_len);
    size_t iccp_len = 3 + zlen;

    size_t p = 0;
    static const BYTE sig[8] = { 137, 80, 78, 71, 13, 10, 26, 10 };
    memcpy(png + p, sig, 8); p += 8;
    BYTE ihdr[13] = { 0,0,0,1, 0,0,0,1, 8, 2, 0, 0, 0 }; /* 1x1, 8-bit RGB */
    p += append_png_chunk(png + p, "IHDR", ihdr, 13);
    p += append_png_chunk(png + p, "iCCP", zbuf, (uint32_t)iccp_len);
    BYTE idat[16];
    size_t idat_len = emit_zlib_zeros(idat, 4); /* filter byte 0 + 3 RGB zero bytes */
    p += append_png_chunk(png + p, "IDAT", idat, (uint32_t)idat_len);
    p += append_png_chunk(png + p, "IEND", NULL, 0);

    IUnknown *wic = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &T_IID_IWICImagingFactory, (void **)&wic);
    CHECK(hr == S_OK && wic != NULL, "WIC factory for iCCP hr=%#lx", (unsigned long)hr);
    if (wic) {
        /* IWICImagingFactory: 14 CreateStream, 4 CreateDecoderFromStream, 13 CreateColorContext */
        typedef HRESULT (WINAPI *mkstm_fn)(void *, IUnknown **);
        typedef HRESULT (WINAPI *mkdec_fn)(void *, void *, const GUID *, DWORD, IUnknown **);
        typedef HRESULT (WINAPI *mkcc_fn)(void *, IUnknown **);
        void **wvt = *(void ***)wic;
        IUnknown *wstm = NULL;
        hr = ((mkstm_fn)wvt[14])(wic, &wstm);
        if (hr == S_OK && wstm) {
            /* IWICStream: 0..2 IUnk, 3..13 IStream, 14 InitFromFilename, 15 InitFromIStream, 16 InitFromMemory */
            typedef HRESULT (WINAPI *initmem_fn)(void *, BYTE *, DWORD);
            hr = ((initmem_fn)(*(void ***)wstm)[16])(wstm, png, (DWORD)p);
            CHECK(hr == S_OK, "IWICStream::InitializeFromMemory hr=%#lx", (unsigned long)hr);
            IUnknown *dec = NULL;
            hr = ((mkdec_fn)wvt[4])(wic, wstm, NULL, 1 /* CacheOnLoad */, &dec);
            CHECK(hr == S_OK && dec != NULL, "CreateDecoderFromStream(PNG 5 MiB iCCP) hr=%#lx", (unsigned long)hr);
            if (dec) {
                /* IWICBitmapDecoder::GetFrame is slot 13 */
                typedef HRESULT (WINAPI *getfr_fn)(void *, UINT, IUnknown **);
                IUnknown *fr = NULL;
                hr = ((getfr_fn)(*(void ***)dec)[13])(dec, 0, &fr);
                CHECK(hr == S_OK && fr != NULL, "GetFrame hr=%#lx", (unsigned long)hr);
                if (fr) {
                    /* IWICBitmapFrameDecode::GetColorContexts is slot 9 */
                    typedef HRESULT (WINAPI *getcc_fn)(void *, UINT, IUnknown **, UINT *);
                    UINT ncc = 0;
                    hr = ((getcc_fn)(*(void ***)fr)[9])(fr, 0, NULL, &ncc);
                    CHECK(hr == S_OK && ncc == 1,
                          "SIB-ALIM-8 PNG 5 MiB iCCP GetColorContexts hr=%#lx count=%u (want 1)", (unsigned long)hr, ncc);
                    if (ncc == 1) {
                        IUnknown *cc = NULL;
                        /* IWICImagingFactory::CreateColorContext is slot 15 */
                        if (((mkcc_fn)wvt[15])(wic, &cc) == S_OK && cc) {
                            hr = ((getcc_fn)(*(void ***)fr)[9])(fr, 1, &cc, &ncc);
                            /* IWICColorContext::GetProfileBytes is slot 7 */
                            typedef HRESULT (WINAPI *getpb_fn)(void *, UINT, BYTE *, UINT *);
                            UINT plen = 0;
                            if (hr == S_OK) ((getpb_fn)(*(void ***)cc)[7])(cc, 0, NULL, &plen);
                            CHECK(plen == icc_raw_len, "SIB-ALIM-8 PNG iCCP profile len=%u (want %u)", plen, (UINT)icc_raw_len);
                            IUnknown_Release(cc);
                        }
                    }
                    IUnknown_Release(fr);
                }
                IUnknown_Release(dec);
            }
            IUnknown_Release(wstm);
        }
        IUnknown_Release(wic);
    }
    free(zbuf);
    free(png);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    HMODULE mf = LoadLibraryA("mf.dll");
    typedef HRESULT (WINAPI *mfstart_fn)(ULONG, DWORD);
    typedef HRESULT (WINAPI *mfshut_fn)(void);
    mfstart_fn pStart = mfplat ? (mfstart_fn)(void *)GetProcAddress(mfplat, "MFStartup") : NULL;
    mfshut_fn  pShut  = mfplat ? (mfshut_fn)(void *)GetProcAddress(mfplat, "MFShutdown") : NULL;
    CHECK(pStart && pStart(0x00020070u, 0) == S_OK, "MFStartup");

    test_dshow();
    if (mfplat) test_mfsource(mfplat);
    if (mf) test_mfsession(mf);
    if (mfplat) test_mf_dxva(mfplat);
    test_gdiplus();
    test_d2d1_effect();
    test_wic_iccp();

    if (pShut) pShut();
    if (mf) FreeLibrary(mf);
    if (mfplat) FreeLibrary(mfplat);
    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail) {
        fprintf(stderr, "TEST_ALIM_MFGDI_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_ALIM_MFGDI_1440 OK\n");
    return 0;
}
