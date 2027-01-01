/*
 * Focused dual-arch regression test for Bug Hunt 81 Domain-4 Part B (w-h81-p1-wsi2):
 *   - H81-WSI-01 (mfreader.cpp): WavSourceReader IMFSourceReaderEx + MF_SOURCE_READER_ASYNC_CALLBACK
 *     (IMFSourceReaderCallback2::OnTransformChange), SetNativeMediaType, Add/Get/RemoveAll transforms,
 *     and destroy() cleanup of callback2_ & stored transforms.
 *   - H81-WSI-07 (mfreader.cpp): GenericSourceReader per-stream transforms + callback2_ +
 *     GetTransformForStream fault-safe category poke without ComRef/AddRef leak.
 *   - H81-WSI-05 (dwrite.cpp, dwrite_fallback.cpp, d2d1_ink.cpp, mfsinks.cpp,
 *     xaudio2_internal.h, xaudio2_voice.cpp, dshow_render.cpp):
 *     fault-safe guest peek/poke preventing post-probe SEH leaks and TOCTOU.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <evr.h>
#include <dwrite_3.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <wincodec.h>
#include <strmif.h>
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
static void *g_na_page = NULL;

DEFINE_GUID(T_CLSID_CResamplerMediaObject, 0xf447b69e, 0x1884, 0x4a7e, 0x80, 0x55, 0x34, 0x6f, 0x74, 0xd6, 0xed, 0xb3);
DEFINE_GUID(T_MFT_CATEGORY_AUDIO_EFFECT,   0x11064c48, 0x3648, 0x4ed0, 0x93, 0x2e, 0x05, 0xce, 0x8a, 0xc8, 0x11, 0xb7);
DEFINE_GUID(T_MR_VIDEO_RENDER_SERVICE,     0x1092a86c, 0xab1a, 0x459a, 0xa3, 0x36, 0x83, 0x1f, 0xbc, 0x4d, 0x11, 0xff);
DEFINE_GUID(T_IID_IDWriteFactory2,         0x0439fc60, 0xca44, 0x4994, 0x8d, 0xee, 0x3a, 0x9a, 0xf7, 0xb7, 0x32, 0xec);
DEFINE_GUID(T_IID_DC3,                     0x235a7496, 0x8351, 0x414c, 0xbc, 0xd4, 0x66, 0x72, 0xab, 0x2d, 0x8e, 0x00);
DEFINE_GUID(T_IID_IOverlay,                0x56a868a1, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_CLSID_VideoRenderer,         0x70e102b0, 0x5556, 0x11ce, 0x97, 0xc0, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
DEFINE_GUID(T_IID_IXAPO,                   0xa410b984, 0x9839, 0x4819, 0xa0, 0xbe, 0x28, 0x56, 0xae, 0x6b, 0x3a, 0xdb);

static size_t build_tiny_wav(unsigned char *buf, size_t cap)
{
    const uint32_t rate = 44100, samples = 441;
    const uint16_t ch = 1, bits = 16, align = ch * (bits / 8);
    const uint32_t data_sz = samples * align;
    const uint32_t total = 44 + data_sz;
    if (cap < total) return 0;
    memset(buf, 0, total);
    memcpy(buf + 0, "RIFF", 4);
    uint32_t riff_sz = total - 8;
    memcpy(buf + 4, &riff_sz, 4);
    memcpy(buf + 8, "WAVEfmt ", 8);
    uint32_t fmt_sz = 16;
    uint16_t tag = 1;
    uint32_t avg = rate * align;
    memcpy(buf + 16, &fmt_sz, 4);
    memcpy(buf + 20, &tag, 2);
    memcpy(buf + 22, &ch, 2);
    memcpy(buf + 24, &rate, 4);
    memcpy(buf + 28, &avg, 4);
    memcpy(buf + 32, &align, 2);
    memcpy(buf + 34, &bits, 2);
    memcpy(buf + 36, "data", 4);
    memcpy(buf + 40, &data_sz, 4);
    return total;
}

static IMFByteStream *make_wav_bytestream(void)
{
    unsigned char wav[1024];
    size_t sz = build_tiny_wav(wav, sizeof(wav));
    if (!sz) return NULL;
    WCHAR tmp_dir[MAX_PATH], tmp_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"h81", 0, tmp_path);
    HANDLE hf = CreateFileW(tmp_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (hf == INVALID_HANDLE_VALUE) return NULL;
    DWORD wr = 0;
    WriteFile(hf, wav, (DWORD)sz, &wr, NULL);
    SetFilePointer(hf, 0, NULL, FILE_BEGIN);
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    typedef HRESULT (WINAPI *fn_from_handle)(DWORD, DWORD, DWORD, HANDLE, void *, IMFByteStream **);
    fn_from_handle pFromHandle = hmf ? (fn_from_handle)(void *)GetProcAddress(hmf, "MFCreateFileFromHandle") : NULL;
    IMFByteStream *bs = NULL;
    if (pFromHandle) {
        if (FAILED(pFromHandle(1 /* READ */, 0, 0, hf, NULL, &bs))) bs = NULL;
    }
    if (!bs) CloseHandle(hf);
    return bs;
}

/* ---- Shared IMFSourceReaderCallback2 stub ---- */
typedef struct {
    IMFSourceReaderCallback2 iface;
    LONG refs;
    LONG xform_changes;
    LONG stream_errs;
} ReaderCb2;

static HRESULT WINAPI rcb2_qi(IMFSourceReaderCallback2 *i, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFSourceReaderCallback) || IsEqualGUID(iid, &IID_IMFSourceReaderCallback2)) {
        InterlockedIncrement(&((ReaderCb2 *)i)->refs);
        *o = i;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rcb2_ar(IMFSourceReaderCallback2 *i) { return (ULONG)InterlockedIncrement(&((ReaderCb2 *)i)->refs); }
static ULONG WINAPI rcb2_rl(IMFSourceReaderCallback2 *i) { return (ULONG)InterlockedDecrement(&((ReaderCb2 *)i)->refs); }
static HRESULT WINAPI rcb2_read(IMFSourceReaderCallback2 *i, HRESULT hr, DWORD s, DWORD f, LONGLONG ts, IMFSample *smp)
{ (void)i; (void)hr; (void)s; (void)f; (void)ts; (void)smp; return S_OK; }
static HRESULT WINAPI rcb2_flush(IMFSourceReaderCallback2 *i, DWORD s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI rcb2_ev(IMFSourceReaderCallback2 *i, DWORD s, IMFMediaEvent *e) { (void)i; (void)s; (void)e; return S_OK; }
static HRESULT WINAPI rcb2_xform(IMFSourceReaderCallback2 *i) { InterlockedIncrement(&((ReaderCb2 *)i)->xform_changes); return S_OK; }
static HRESULT WINAPI rcb2_serr(IMFSourceReaderCallback2 *i, DWORD s, HRESULT hr)
{ (void)s; (void)hr; InterlockedIncrement(&((ReaderCb2 *)i)->stream_errs); return S_OK; }

static IMFSourceReaderCallback2Vtbl g_rcb2_vtbl = {
    rcb2_qi, rcb2_ar, rcb2_rl, rcb2_read, rcb2_flush, rcb2_ev, rcb2_xform, rcb2_serr
};

/* ---- Custom minimal IMFTransform (tracks exact refcounts!) ---- */
typedef struct {
    IMFTransform iface;
    LONG refs;
} DummyMft;

static HRESULT WINAPI dmft_qi(IMFTransform *i, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFTransform)) {
        InterlockedIncrement(&((DummyMft *)i)->refs);
        *o = i;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dmft_ar(IMFTransform *i) { return (ULONG)InterlockedIncrement(&((DummyMft *)i)->refs); }
static ULONG WINAPI dmft_rl(IMFTransform *i) { return (ULONG)InterlockedDecrement(&((DummyMft *)i)->refs); }
static HRESULT WINAPI dmft_stub0(IMFTransform *i) { (void)i; return E_NOTIMPL; }

static IMFTransformVtbl g_dmft_vtbl = {
    dmft_qi, dmft_ar, dmft_rl,
    (void *)dmft_stub0, (void *)dmft_stub0, (void *)dmft_stub0, (void *)dmft_stub0,
    (void *)dmft_stub0, (void *)dmft_stub0, (void *)dmft_stub0, (void *)dmft_stub0,
    (void *)dmft_stub0, (void *)dmft_stub0, (void *)dmft_stub0, (void *)dmft_stub0,
    (void *)dmft_stub0, (void *)dmft_stub0, (void *)dmft_stub0, (void *)dmft_stub0,
    (void *)dmft_stub0, (void *)dmft_stub0, (void *)dmft_stub0, (void *)dmft_stub0,
    (void *)dmft_stub0, (void *)dmft_stub0, (void *)dmft_stub0
};

/* ---- Custom minimal IMFMediaSource to exercise GenericSourceReader ---- */
typedef struct {
    IMFMediaSource iface;
    LONG refs;
    IMFPresentationDescriptor *pd;
} DummySource;

static HRESULT WINAPI dsrc_qi(IMFMediaSource *i, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFMediaEventGenerator) || IsEqualGUID(iid, &IID_IMFMediaSource)) {
        InterlockedIncrement(&((DummySource *)i)->refs);
        *o = i;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dsrc_ar(IMFMediaSource *i) { return (ULONG)InterlockedIncrement(&((DummySource *)i)->refs); }
static ULONG WINAPI dsrc_rl(IMFMediaSource *i) { return (ULONG)InterlockedDecrement(&((DummySource *)i)->refs); }
static HRESULT WINAPI dsrc_getev(IMFMediaSource *i, DWORD f, IMFMediaEvent **ev) { (void)i; (void)f; if (ev) *ev = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dsrc_bgetev(IMFMediaSource *i, IMFAsyncCallback *cb, IUnknown *st) { (void)i; (void)cb; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI dsrc_egetev(IMFMediaSource *i, IMFAsyncResult *r, IMFMediaEvent **ev) { (void)i; (void)r; if (ev) *ev = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dsrc_qev(IMFMediaSource *i, MediaEventType t, REFGUID g, HRESULT hr, const PROPVARIANT *v) { (void)i; (void)t; (void)g; (void)hr; (void)v; return S_OK; }
static HRESULT WINAPI dsrc_caps(IMFMediaSource *i, DWORD *caps) { (void)i; if (caps) *caps = 0; return S_OK; }
static HRESULT WINAPI dsrc_pd(IMFMediaSource *i, IMFPresentationDescriptor **out)
{
    DummySource *s = (DummySource *)i;
    return IMFPresentationDescriptor_Clone(s->pd, out);
}
static HRESULT WINAPI dsrc_start(IMFMediaSource *i, IMFPresentationDescriptor *pd, const GUID *fmt, const PROPVARIANT *pos) { (void)i; (void)pd; (void)fmt; (void)pos; return S_OK; }
static HRESULT WINAPI dsrc_stop(IMFMediaSource *i) { (void)i; return S_OK; }
static HRESULT WINAPI dsrc_pause(IMFMediaSource *i) { (void)i; return S_OK; }
static HRESULT WINAPI dsrc_shut(IMFMediaSource *i) { (void)i; return S_OK; }

static IMFMediaSourceVtbl g_dsrc_vtbl = {
    dsrc_qi, dsrc_ar, dsrc_rl,
    dsrc_getev, dsrc_bgetev, dsrc_egetev, dsrc_qev,
    dsrc_caps, dsrc_pd, dsrc_start, dsrc_stop, dsrc_pause, dsrc_shut
};

/* ---- 1. H81-WSI-01 + H81-WSI-07: WavSourceReader & GenericSourceReader ---- */
static void test_reader_ex(IMFSourceReader *sr, ReaderCb2 *rcb, const char *label)
{
    IMFSourceReaderEx *srx = NULL;
    HRESULT hr = IMFSourceReader_QueryInterface(sr, &IID_IMFSourceReaderEx, (void **)&srx);
    CHECK(hr == S_OK && srx != NULL, "%s: QI IMFSourceReaderEx hr=0x%08lx", label, (unsigned long)hr);
    if (!srx) return;

    IMFMediaType *nat = NULL;
    hr = IMFSourceReaderEx_GetNativeMediaType(srx, 0, 0, &nat);
    CHECK(hr == S_OK && nat != NULL, "%s: GetNativeMediaType hr=0x%08lx", label, (unsigned long)hr);
    if (nat) {
        DWORD sflags = 77;
        hr = IMFSourceReaderEx_SetNativeMediaType(srx, 0, nat, &sflags);
        CHECK(hr == S_OK && sflags == 0, "%s: SetNativeMediaType hr=0x%08lx flags=%lu", label, (unsigned long)hr, (unsigned long)sflags);
        CHECK(IMFSourceReaderEx_SetNativeMediaType(srx, 0, nat, (DWORD *)g_ro_page) == E_POINTER, "%s: SetNativeMediaType RO flags", label);
        IMFMediaType_Release(nat);
    }

    DummyMft mft = { { &g_dmft_vtbl }, 1 };
    CHECK(IMFSourceReaderEx_AddTransformForStream(srx, 99, (IUnknown *)&mft.iface) == MF_E_INVALIDSTREAMNUMBER,
          "%s: AddTransform invalid stream", label);
    CHECK(mft.refs == 1, "%s: mft refs unchanged on invalid stream (%ld)", label, (long)mft.refs);

    hr = IMFSourceReaderEx_AddTransformForStream(srx, 0, (IUnknown *)&mft.iface);
    CHECK(hr == S_OK, "%s: AddTransformForStream hr=0x%08lx", label, (unsigned long)hr);
    CHECK(rcb->xform_changes == 1, "%s: OnTransformChange after add (%ld)", label, (long)rcb->xform_changes);
    CHECK(mft.refs == 2, "%s: mft held by reader (%ld)", label, (long)mft.refs);

    GUID cat = { 0 };
    IMFTransform *got = NULL;
    hr = IMFSourceReaderEx_GetTransformForStream(srx, 0, 0, &cat, &got);
    CHECK(hr == S_OK && got == &mft.iface, "%s: GetTransformForStream hr=0x%08lx got=%p", label, (unsigned long)hr, (void *)got);
    CHECK(IsEqualGUID(&cat, &T_MFT_CATEGORY_AUDIO_EFFECT), "%s: category is AUDIO_EFFECT", label);
    if (got) IMFTransform_Release(got);
    CHECK(mft.refs == 2, "%s: mft refs after release (%ld)", label, (long)mft.refs);

    /* H81-WSI-07: RO category must return E_POINTER without leaking mft ref */
    got = (IMFTransform *)(uintptr_t)0x1234;
    hr = IMFSourceReaderEx_GetTransformForStream(srx, 0, 0, (GUID *)g_ro_page, &got);
    CHECK(hr == E_POINTER && got == NULL, "%s: GetTransformForStream RO category hr=0x%08lx", label, (unsigned long)hr);
    CHECK(mft.refs == 2, "%s: mft refs not leaked on RO category (%ld)", label, (long)mft.refs);

    CHECK(IMFSourceReaderEx_GetTransformForStream(srx, 0, 1, &cat, &got) == MF_E_INVALIDINDEX, "%s: GetTransform OOB", label);

    hr = IMFSourceReaderEx_RemoveAllTransformsForStream(srx, 0);
    CHECK(hr == S_OK, "%s: RemoveAllTransformsForStream hr=0x%08lx", label, (unsigned long)hr);
    CHECK(rcb->xform_changes == 2, "%s: OnTransformChange after remove (%ld)", label, (long)rcb->xform_changes);
    CHECK(mft.refs == 1, "%s: mft released on remove (%ld)", label, (long)mft.refs);
    CHECK(IMFSourceReaderEx_GetTransformForStream(srx, 0, 0, &cat, &got) == MF_E_INVALIDINDEX, "%s: GetTransform empty after remove", label);

    /* Leave one transform attached so reader destroy() must release both mft and callback2 */
    hr = IMFSourceReaderEx_AddTransformForStream(srx, 0, (IUnknown *)&mft.iface);
    CHECK(hr == S_OK && mft.refs == 2, "%s: re-add transform for destroy check", label);
    IMFSourceReaderEx_Release(srx);
    IMFSourceReader_Release(sr);
    CHECK(mft.refs == 1, "%s: mft released by reader destroy (%ld)", label, (long)mft.refs);
    CHECK(rcb->refs == 1, "%s: callback2 released by reader destroy (%ld)", label, (long)rcb->refs);
}

static void test_mf_readers(void)
{
    /* A) WavSourceReader / SourceReader via MFCreateSourceReaderFromByteStream */
    IMFByteStream *bs = make_wav_bytestream();
    CHECK(bs != NULL, "make_wav_bytestream");
    if (bs) {
        ReaderCb2 rcb = { { &g_rcb2_vtbl }, 1, 0, 0 };
        IMFAttributes *ra = NULL;
        CHECK(MFCreateAttributes(&ra, 1) == S_OK && ra != NULL, "MFCreateAttributes");
        if (ra) {
            CHECK(IMFAttributes_SetUnknown(ra, &MF_SOURCE_READER_ASYNC_CALLBACK, (IUnknown *)&rcb.iface) == S_OK, "SetUnknown async cb");
            IMFSourceReader *sr = NULL;
            HRESULT hr = MFCreateSourceReaderFromByteStream(bs, ra, &sr);
            IMFAttributes_Release(ra);
            CHECK(hr == S_OK && sr != NULL, "MFCreateSourceReaderFromByteStream hr=0x%08lx", (unsigned long)hr);
            if (sr) test_reader_ex(sr, &rcb, "WavOrFFmpegReader");
        }
        IMFByteStream_Release(bs);
    }

    /* B) GenericSourceReader via custom guest IMFMediaSource */
    IMFMediaType *mt = NULL;
    CHECK(MFCreateMediaType(&mt) == S_OK && mt != NULL, "MFCreateMediaType");
    if (mt) {
        IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 1);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 2);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 88200);
        IMFStreamDescriptor *sd = NULL;
        CHECK(MFCreateStreamDescriptor(0, 1, &mt, &sd) == S_OK && sd != NULL, "MFCreateStreamDescriptor");
        if (sd) {
            IMFMediaTypeHandler *mth = NULL;
            if (SUCCEEDED(IMFStreamDescriptor_GetMediaTypeHandler(sd, &mth)) && mth) {
                IMFMediaTypeHandler_SetCurrentMediaType(mth, mt);
                IMFMediaTypeHandler_Release(mth);
            }
            IMFPresentationDescriptor *pd = NULL;
            CHECK(MFCreatePresentationDescriptor(1, &sd, &pd) == S_OK && pd != NULL, "MFCreatePresentationDescriptor");
            if (pd) {
                IMFPresentationDescriptor_SelectStream(pd, 0);
                DummySource dsrc = { { &g_dsrc_vtbl }, 1, pd };
                ReaderCb2 rcb = { { &g_rcb2_vtbl }, 1, 0, 0 };
                IMFAttributes *ra = NULL;
                CHECK(MFCreateAttributes(&ra, 1) == S_OK && ra != NULL, "MFCreateAttributes gsr");
                if (ra) {
                    IMFAttributes_SetUnknown(ra, &MF_SOURCE_READER_ASYNC_CALLBACK, (IUnknown *)&rcb.iface);
                    IMFSourceReader *gsr = NULL;
                    HRESULT hr = MFCreateSourceReaderFromMediaSource((IMFMediaSource *)&dsrc.iface, ra, &gsr);
                    IMFAttributes_Release(ra);
                    CHECK(hr == S_OK && gsr != NULL, "MFCreateSourceReaderFromMediaSource hr=0x%08lx", (unsigned long)hr);
                    if (gsr) test_reader_ex(gsr, &rcb, "GenericSourceReader");
                }
                CHECK(dsrc.refs == 1, "DummySource refs back to 1 (%ld)", (long)dsrc.refs);
                IMFPresentationDescriptor_Release(pd);
            }
            IMFStreamDescriptor_Release(sd);
        }
        IMFMediaType_Release(mt);
    }
}

/* ---- 2. H81-WSI-05: DWrite open_custom_stream_face & FallbackBuilder::AddMapping ---- */
typedef struct {
    IDWriteFontFileLoader iface;
    LONG refs;
    int calls;
    unsigned char seen_key[16];
    UINT32 seen_size;
} CustomLoader;

static HRESULT WINAPI cldr_qi(IDWriteFontFileLoader *i, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDWriteFontFileLoader)) {
        InterlockedIncrement(&((CustomLoader *)i)->refs);
        *o = i;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cldr_ar(IDWriteFontFileLoader *i) { return (ULONG)InterlockedIncrement(&((CustomLoader *)i)->refs); }
static ULONG WINAPI cldr_rl(IDWriteFontFileLoader *i) { return (ULONG)InterlockedDecrement(&((CustomLoader *)i)->refs); }
static HRESULT WINAPI cldr_create(IDWriteFontFileLoader *i, const void *key, UINT32 key_size, IDWriteFontFileStream **stream)
{
    CustomLoader *l = (CustomLoader *)i;
    l->calls++;
    l->seen_size = key_size;
    if (key && key_size <= sizeof(l->seen_key)) memcpy(l->seen_key, key, key_size);
    if (stream) *stream = NULL;
    return DWRITE_E_FILENOTFOUND;
}
static IDWriteFontFileLoaderVtbl g_cldr_vtbl = { cldr_qi, cldr_ar, cldr_rl, cldr_create };

static void test_dwrite(void)
{
    typedef HRESULT (WINAPI *fn_dw_create)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "LoadLibrary(dwrite.dll)");
    if (!hdw) return;
    fn_dw_create pCreate = (fn_dw_create)(void *)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory");
    if (!pCreate) return;

    IDWriteFactory *fac = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&fac);
    CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    /* open_custom_stream_face: snapshot key once + reject bad key */
    CustomLoader ldr = { { &g_cldr_vtbl }, 1, 0, { 0 }, 0 };
    CHECK(IDWriteFactory_RegisterFontFileLoader(fac, &ldr.iface) == S_OK, "RegisterFontFileLoader");
    const unsigned char key_bytes[8] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    IDWriteFontFile *ff = NULL;
    hr = IDWriteFactory_CreateCustomFontFileReference(fac, key_bytes, sizeof(key_bytes), &ldr.iface, &ff);
    CHECK(hr == S_OK && ff != NULL, "CreateCustomFontFileReference hr=0x%08lx", (unsigned long)hr);
    if (ff) {
        IDWriteFontFace *face = NULL;
        hr = IDWriteFactory_CreateFontFace(fac, DWRITE_FONT_FACE_TYPE_TRUETYPE, 1, &ff, 0, DWRITE_FONT_SIMULATIONS_NONE, &face);
        CHECK(FAILED(hr) && face == NULL, "CreateFontFace custom loader returns failure cleanly");
        CHECK(ldr.calls >= 1 && ldr.seen_size == sizeof(key_bytes) && memcmp(ldr.seen_key, key_bytes, sizeof(key_bytes)) == 0,
              "CreateStreamFromKey received snapshotted key (calls=%d sz=%u)", ldr.calls, (unsigned)ldr.seen_size);
        IDWriteFontFile_Release(ff);
    }
    IDWriteFactory_UnregisterFontFileLoader(fac, &ldr.iface);

    /* FallbackBuilder::AddMapping */
    IDWriteFactory2 *fac2 = NULL;
    hr = IDWriteFactory_QueryInterface(fac, &T_IID_IDWriteFactory2, (void **)&fac2);
    CHECK(hr == S_OK && fac2 != NULL, "QI IDWriteFactory2 hr=0x%08lx", (unsigned long)hr);
    if (fac2) {
        IDWriteFontFallbackBuilder *fb = NULL;
        hr = IDWriteFactory2_CreateFontFallbackBuilder(fac2, &fb);
        CHECK(hr == S_OK && fb != NULL, "CreateFontFallbackBuilder hr=0x%08lx", (unsigned long)hr);
        if (fb) {
            DWRITE_UNICODE_RANGE rng = { 0x0020, 0x007F };
            const WCHAR *fam_ok[1] = { L"Arial" };
            const WCHAR *fam_na[1] = { (const WCHAR *)g_na_page };
            CHECK(IDWriteFontFallbackBuilder_AddMapping(fb, &rng, 1, fam_ok, 1, NULL, NULL, NULL, 1.0f) == S_OK, "AddMapping valid");
            CHECK(IDWriteFontFallbackBuilder_AddMapping(fb, (const DWRITE_UNICODE_RANGE *)g_na_page, 1, fam_ok, 1, NULL, NULL, NULL, 1.0f) == E_INVALIDARG,
                  "AddMapping NA ranges");
            CHECK(IDWriteFontFallbackBuilder_AddMapping(fb, &rng, 1, (const WCHAR **)g_na_page, 1, NULL, NULL, NULL, 1.0f) == E_INVALIDARG,
                  "AddMapping NA families array");
            CHECK(IDWriteFontFallbackBuilder_AddMapping(fb, &rng, 1, fam_na, 1, NULL, NULL, NULL, 1.0f) == E_INVALIDARG,
                  "AddMapping NA family string");
            IDWriteFontFallbackBuilder_Release(fb);
        }
        IDWriteFactory2_Release(fac2);
    }
    IDWriteFactory_Release(fac);
}

/* ---- 3. H81-WSI-05: D2D1 SpriteBatch Add/Set/GetSprites ---- */
static void test_d2d1_sprite_batch(void)
{
    typedef HRESULT (WINAPI *fn_d2d_create)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    if (!hd2d) return;
    fn_d2d_create pCreate = (fn_d2d_create)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    if (!pCreate) return;
    ID2D1Factory *fac = NULL;
    if (FAILED(pCreate(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory, NULL, (void **)&fac)) || !fac) return;
    IWICImagingFactory *wf = NULL;
    IWICBitmap *wb = NULL;
    ID2D1RenderTarget *rt = NULL;
    void *dc = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wf)) && wf &&
        SUCCEEDED(IWICImagingFactory_CreateBitmap(wf, 16, 16, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnLoad, &wb)) && wb) {
        D2D1_RENDER_TARGET_PROPERTIES props = { D2D1_RENDER_TARGET_TYPE_DEFAULT, { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, 0, 0 };
        if (SUCCEEDED(ID2D1Factory_CreateWicBitmapRenderTarget(fac, wb, &props, &rt)) && rt &&
            SUCCEEDED(ID2D1RenderTarget_QueryInterface(rt, &T_IID_DC3, &dc)) && dc) {
            int create_slot = (int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)) + 3 + 11;
            typedef HRESULT (WINAPI *fn_cb)(void *, void **);
            typedef HRESULT (WINAPI *fn_add)(void *, UINT32, const D2D1_RECT_F *, const D2D1_RECT_U *, const D2D1_COLOR_F *, const D2D1_MATRIX_3X2_F *, UINT32, UINT32, UINT32, UINT32);
            typedef HRESULT (WINAPI *fn_set)(void *, UINT32, UINT32, const D2D1_RECT_F *, const D2D1_RECT_U *, const D2D1_COLOR_F *, const D2D1_MATRIX_3X2_F *, UINT32, UINT32, UINT32, UINT32);
            typedef HRESULT (WINAPI *fn_get)(void *, UINT32, UINT32, D2D1_RECT_F *, D2D1_RECT_U *, D2D1_COLOR_F *, D2D1_MATRIX_3X2_F *);
            void *b = NULL;
            HRESULT hr = ((fn_cb)(*(void ***)dc)[create_slot])(dc, &b);
            CHECK(hr == S_OK && b != NULL, "CreateSpriteBatch hr=0x%08lx", (unsigned long)hr);
            if (b) {
                fn_add pAdd = (fn_add)(*(void ***)b)[4];
                fn_set pSet = (fn_set)(*(void ***)b)[5];
                fn_get pGet = (fn_get)(*(void ***)b)[6];
                D2D1_RECT_F d[2] = { { 1, 2, 3, 4 }, { 5, 6, 7, 8 } };
                D2D1_RECT_F out[2];
                CHECK(pAdd(b, 2, d, NULL, NULL, NULL, sizeof *d, 0, 0, 0) == S_OK, "AddSprites valid");
                CHECK(pAdd(b, 2, (const D2D1_RECT_F *)g_na_page, NULL, NULL, NULL, sizeof *d, 0, 0, 0) == E_INVALIDARG, "AddSprites NA");
                CHECK(pSet(b, 0, 1, (const D2D1_RECT_F *)g_na_page, NULL, NULL, NULL, sizeof *d, 0, 0, 0) == E_INVALIDARG, "SetSprites NA");
                CHECK(pSet(b, 0, 1, &d[1], NULL, NULL, NULL, sizeof *d, 0, 0, 0) == S_OK, "SetSprites valid");
                CHECK(pGet(b, 0, 2, out, NULL, NULL, NULL) == S_OK && out[0].left == 5.0f && out[1].left == 5.0f, "GetSprites valid");
                CHECK(pGet(b, 0, 1, (D2D1_RECT_F *)g_ro_page, NULL, NULL, NULL) == E_INVALIDARG, "GetSprites RO");
                IUnknown_Release((IUnknown *)b);
            }
        }
    }
    if (dc) IUnknown_Release((IUnknown *)dc);
    if (rt) ID2D1RenderTarget_Release(rt);
    if (wb) IWICBitmap_Release(wb);
    if (wf) IWICImagingFactory_Release(wf);
    ID2D1Factory_Release(fac);
}

/* ---- 4. H81-WSI-05: MFSinks EVR DisplayControl::GetCurrentImage ---- */
static void test_evr_get_current_image(void)
{
    typedef HRESULT (WINAPI *fn_evr)(REFIID, void **);
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hmf != NULL, "LoadLibrary(mf.dll)");
    if (!hmf) return;
    fn_evr pCreateEvr = (fn_evr)(void *)GetProcAddress(hmf, "MFCreateVideoRenderer");
    CHECK(pCreateEvr != NULL, "MFCreateVideoRenderer");
    if (!pCreateEvr) return;

    IMFMediaSink *sink = NULL;
    HRESULT hr = pCreateEvr(&IID_IMFMediaSink, (void **)&sink);
    CHECK(hr == S_OK && sink != NULL, "MFCreateVideoRenderer hr=0x%08lx", (unsigned long)hr);
    if (!sink) return;

    IMFPresentationClock *clock = NULL;
    IMFPresentationTimeSource *ts = NULL;
    IMFStreamSink *ss = NULL;
    hr = IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss);
    CHECK(hr == S_OK && ss != NULL, "EVR GetStreamSinkByIndex hr=0x%08lx", (unsigned long)hr);
    if (ss) {
        IMFMediaTypeHandler *mth = NULL;
        if (SUCCEEDED(IMFStreamSink_GetMediaTypeHandler(ss, &mth)) && mth) {
            IMFMediaType *mt = NULL;
            if (SUCCEEDED(MFCreateMediaType(&mt)) && mt) {
                IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
                IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
                IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)4 << 32) | 4);
                IMFMediaTypeHandler_SetCurrentMediaType(mth, mt);
                IMFMediaType_Release(mt);
            }
            IMFMediaTypeHandler_Release(mth);
        }
        if (SUCCEEDED(MFCreatePresentationClock(&clock)) && SUCCEEDED(MFCreateSystemTimeSource(&ts))) {
            IMFPresentationClock_SetTimeSource(clock, ts);
            IMFMediaSink_SetPresentationClock(sink, clock);
            IMFPresentationClock_Start(clock, 0);
        }
        IMFSample *smp = NULL;
        IMFMediaBuffer *mb = NULL;
        if (SUCCEEDED(MFCreateSample(&smp)) && SUCCEEDED(MFCreateMemoryBuffer(4 * 4 * 4, &mb))) {
            BYTE *p = NULL;
            if (SUCCEEDED(IMFMediaBuffer_Lock(mb, &p, NULL, NULL)) && p) {
                memset(p, 0xAB, 4 * 4 * 4);
                IMFMediaBuffer_Unlock(mb);
            }
            IMFMediaBuffer_SetCurrentLength(mb, 4 * 4 * 4);
            IMFSample_AddBuffer(smp, mb);
            IMFSample_SetSampleTime(smp, 0);
            IMFSample_SetSampleDuration(smp, 333333);
            IMFStreamSink_ProcessSample(ss, smp);
            IMFMediaBuffer_Release(mb);
            IMFSample_Release(smp);
        }
        IMFStreamSink_Release(ss);
    }

    IMFGetService *gs = NULL;
    hr = IMFMediaSink_QueryInterface(sink, &IID_IMFGetService, (void **)&gs);
    CHECK(hr == S_OK && gs != NULL, "EVR QI IMFGetService");
    if (gs) {
        IMFVideoDisplayControl *dc = NULL;
        hr = IMFGetService_GetService(gs, &T_MR_VIDEO_RENDER_SERVICE, &IID_IMFVideoDisplayControl, (void **)&dc);
        CHECK(hr == S_OK && dc != NULL, "EVR GetService IMFVideoDisplayControl hr=0x%08lx", (unsigned long)hr);
        if (dc) {
            BITMAPINFOHEADER bih;
            BYTE *dib = NULL;
            DWORD sz = 0;
            LONGLONG ft = -1;
            hr = MF_E_NO_VIDEO_SAMPLE_AVAILABLE;
            for (int i = 0; i < 100; i++) {
                memset(&bih, 0, sizeof(bih));
                bih.biSize = sizeof(bih);
                hr = IMFVideoDisplayControl_GetCurrentImage(dc, &bih, &dib, &sz, &ft);
                if (hr == S_OK) break;
                Sleep(10);
            }
            CHECK(hr == S_OK && dib != NULL && sz == 4 * 4 * 4 && ft == 0 && bih.biWidth == 4 && bih.biHeight == 4 && dib[0] == 0xAB,
                  "GetCurrentImage valid hr=0x%08lx sz=%lu ft=%lld", (unsigned long)hr, (unsigned long)sz, (long long)ft);
            if (dib) CoTaskMemFree(dib);

            /* RO out-params must return E_POINTER cleanly */
            memset(&bih, 0, sizeof(bih));
            bih.biSize = sizeof(bih);
            dib = NULL; sz = 0;
            CHECK(IMFVideoDisplayControl_GetCurrentImage(dc, &bih, &dib, &sz, (LONGLONG *)g_ro_page) == E_POINTER && dib == NULL,
                  "GetCurrentImage RO time -> E_POINTER");
            CHECK(IMFVideoDisplayControl_GetCurrentImage(dc, &bih, (BYTE **)g_ro_page, &sz, &ft) == E_POINTER,
                  "GetCurrentImage RO dib -> E_POINTER");
            IMFVideoDisplayControl_Release(dc);
        }
        IMFGetService_Release(gs);
    }
    if (clock) { IMFPresentationClock_Stop(clock); IMFPresentationClock_Release(clock); }
    if (ts) IMFPresentationTimeSource_Release(ts);
    IMFMediaSink_Shutdown(sink);
    IMFMediaSink_Release(sink);
}

/* ---- 5. H81-WSI-05: XAudio2 DpdsBuf::assign_copy & build_and_lock_fx ---- */
#pragma pack(push, 1)
typedef struct {
    GUID clsid;
    WCHAR friendly[256];
    WCHAR copyright[256];
    UINT32 major, minor, flags, min_in, max_in, min_out, max_out;
} T_XAPO_REG_PROPS;

typedef struct {
    IUnknown *pEffect;
    BOOL InitialState;
    UINT32 OutputChannels;
} T_XA2_EFF_DESC;

typedef struct {
    UINT32 EffectCount;
    T_XA2_EFF_DESC *pEffectDescriptors;
} T_XA2_EFF_CHAIN;

typedef struct {
    UINT32 Flags, AudioBytes;
    const BYTE *pAudioData;
    UINT32 PlayBegin, PlayLength, LoopBegin, LoopLength, LoopCount;
    void *pContext;
} T_XA2_BUF;

typedef struct {
    const UINT32 *pDecodedPacketCumulativeBytes;
    UINT32 PacketCount;
} T_XA2_BUF_WMA;
#pragma pack(pop)

typedef struct DummyXapo DummyXapo;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(DummyXapo *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(DummyXapo *);
    ULONG (STDMETHODCALLTYPE *Release)(DummyXapo *);
    HRESULT (STDMETHODCALLTYPE *GetRegistrationProperties)(DummyXapo *, T_XAPO_REG_PROPS **);
    HRESULT (STDMETHODCALLTYPE *IsInputFormatSupported)(DummyXapo *, const WAVEFORMATEX *, const WAVEFORMATEX *, WAVEFORMATEX **);
    HRESULT (STDMETHODCALLTYPE *IsOutputFormatSupported)(DummyXapo *, const WAVEFORMATEX *, const WAVEFORMATEX *, WAVEFORMATEX **);
    HRESULT (STDMETHODCALLTYPE *Initialize)(DummyXapo *, const void *, UINT32);
    void (STDMETHODCALLTYPE *Reset)(DummyXapo *);
    HRESULT (STDMETHODCALLTYPE *LockForProcess)(DummyXapo *, UINT32, const void *, UINT32, const void *);
    void (STDMETHODCALLTYPE *UnlockForProcess)(DummyXapo *);
    void (STDMETHODCALLTYPE *Process)(DummyXapo *, UINT32, const void *, UINT32, void *, BOOL);
    UINT32 (STDMETHODCALLTYPE *CalcInputFrames)(DummyXapo *, UINT32);
    UINT32 (STDMETHODCALLTYPE *CalcOutputFrames)(DummyXapo *, UINT32);
} DummyXapoVtbl;
struct DummyXapo {
    DummyXapoVtbl *lpVtbl;
    LONG refs;
};

static HRESULT WINAPI dxapo_qi(DummyXapo *i, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &T_IID_IXAPO)) {
        InterlockedIncrement(&i->refs);
        *o = i;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dxapo_ar(DummyXapo *i) { return (ULONG)InterlockedIncrement(&i->refs); }
static ULONG WINAPI dxapo_rl(DummyXapo *i) { return (ULONG)InterlockedDecrement(&i->refs); }
static HRESULT WINAPI dxapo_reg(DummyXapo *i, T_XAPO_REG_PROPS **pp)
{
    (void)i;
    T_XAPO_REG_PROPS *rp = (T_XAPO_REG_PROPS *)CoTaskMemAlloc(sizeof(*rp));
    if (!rp) return E_OUTOFMEMORY;
    memset(rp, 0, sizeof(*rp));
    rp->flags = 0x10 /* INPLACE_SUPPORTED */;
    rp->min_in = rp->max_in = rp->min_out = rp->max_out = 1;
    *pp = rp;
    return S_OK;
}
static HRESULT WINAPI dxapo_sup(DummyXapo *i, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **c)
{ (void)i; (void)a; (void)b; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI dxapo_init(DummyXapo *i, const void *d, UINT32 s) { (void)i; (void)d; (void)s; return S_OK; }
static void WINAPI dxapo_reset(DummyXapo *i) { (void)i; }
static HRESULT WINAPI dxapo_lock(DummyXapo *i, UINT32 a, const void *b, UINT32 c, const void *d)
{ (void)i; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static void WINAPI dxapo_unlock(DummyXapo *i) { (void)i; }
static void WINAPI dxapo_proc(DummyXapo *i, UINT32 a, const void *b, UINT32 c, void *d, BOOL e)
{ (void)i; (void)a; (void)b; (void)c; (void)d; (void)e; }
static UINT32 WINAPI dxapo_calc(DummyXapo *i, UINT32 f) { (void)i; return f; }

static DummyXapoVtbl g_dxapo_vtbl = {
    dxapo_qi, dxapo_ar, dxapo_rl, dxapo_reg, dxapo_sup, dxapo_sup, dxapo_init,
    dxapo_reset, dxapo_lock, dxapo_unlock, dxapo_proc, dxapo_calc, dxapo_calc
};

static void test_xaudio2(void)
{
    typedef HRESULT (WINAPI *fn_xa2)(void **, UINT32, UINT32);
    HMODULE hxa = LoadLibraryA("xaudio2_9.dll");
    CHECK(hxa != NULL, "LoadLibrary(xaudio2_9.dll)");
    if (!hxa) return;
    fn_xa2 pCreate = (fn_xa2)(void *)GetProcAddress(hxa, "XAudio2Create");
    CHECK(pCreate != NULL, "XAudio2Create");
    if (!pCreate) return;

    void *xa = NULL;
    HRESULT hr = pCreate(&xa, 0, 1);
    CHECK(hr == S_OK && xa != NULL, "XAudio2Create hr=0x%08lx", (unsigned long)hr);
    if (!xa) return;

    /* IXAudio2 slots: 5=CreateSourceVoice, 7=CreateMasteringVoice */
    typedef HRESULT (WINAPI *fn_cmv)(void *, void **, UINT32, UINT32, UINT32, const WCHAR *, const void *, UINT32);
    typedef HRESULT (WINAPI *fn_csv)(void *, void **, const WAVEFORMATEX *, UINT32, float, void *, const void *, const T_XA2_EFF_CHAIN *);
    void *mv = NULL;
    hr = ((fn_cmv)(*(void ***)xa)[7])(xa, &mv, 2, 44100, 0, NULL, NULL, 0);
    CHECK(hr == S_OK && mv != NULL, "CreateMasteringVoice hr=0x%08lx", (unsigned long)hr);
    if (mv) {
        /* A) SetEffectChain with custom IXAPO (exercises rp_snap peek_copy + CoTaskMemFree) */
        WAVEFORMATEX pcm = { WAVE_FORMAT_PCM, 2, 44100, 44100 * 4, 4, 16, 0 };
        void *sv = NULL;
        hr = ((fn_csv)(*(void ***)xa)[5])(xa, &sv, &pcm, 0, 2.0f, NULL, NULL, NULL);
        CHECK(hr == S_OK && sv != NULL, "CreateSourceVoice PCM hr=0x%08lx", (unsigned long)hr);
        if (sv) {
            /* IXAudio2Voice: slot 2=SetEffectChain, slot 18=DestroyVoice */
            typedef HRESULT (WINAPI *fn_setfx)(void *, const T_XA2_EFF_CHAIN *);
            typedef void (WINAPI *fn_dv)(void *);
            DummyXapo xapo = { &g_dxapo_vtbl, 1 };
            T_XA2_EFF_DESC desc = { (IUnknown *)&xapo, TRUE, 2 };
            T_XA2_EFF_CHAIN chain = { 1, &desc };
            CHECK(((fn_setfx)(*(void ***)sv)[2])(sv, &chain) == S_OK, "SetEffectChain valid XAPO");
            CHECK(((fn_setfx)(*(void ***)sv)[2])(sv, (const T_XA2_EFF_CHAIN *)g_na_page) == (HRESULT)0x88960001u,
                  "SetEffectChain NA chain -> XAUDIO2_E_INVALID_CALL");
            CHECK(((fn_setfx)(*(void ***)sv)[2])(sv, NULL) == S_OK, "SetEffectChain clear");
            ((fn_dv)(*(void ***)sv)[18])(sv);
            CHECK(xapo.refs == 1, "DummyXapo refs back to 1 (%ld)", (long)xapo.refs);
        }

        /* B) xWMA SubmitSourceBuffer with bad pDecodedPacketCumulativeBytes -> XAUDIO2_E_INVALID_CALL */
        struct { WAVEFORMATEX w; DWORD a; WORD b; WORD c; } wma_wf = {
            { 0x0161 /* WAVE_FORMAT_WMAUDIO2 */, 2, 44100, 16000, 1024, 16, 10 }, 0, 1, 0
        };
        void *wsv = NULL;
        hr = ((fn_csv)(*(void ***)xa)[5])(xa, &wsv, &wma_wf.w, 0, 2.0f, NULL, NULL, NULL);
        CHECK(hr == S_OK || hr == (HRESULT)0x88960001u, "CreateSourceVoice xWMA hr=0x%08lx", (unsigned long)hr);
        if (wsv) {
            /* IXAudio2SourceVoice: slot 21=SubmitSourceBuffer, slot 18=DestroyVoice */
            typedef HRESULT (WINAPI *fn_sub)(void *, const T_XA2_BUF *, const T_XA2_BUF_WMA *);
            typedef void (WINAPI *fn_dv)(void *);
            BYTE audio[1024];
            memset(audio, 0, sizeof(audio));
            T_XA2_BUF b = { 0, sizeof(audio), audio, 0, 0, 0, 0, 0, NULL };
            T_XA2_BUF_WMA bad_wma = { (const UINT32 *)g_na_page, 1 };
            CHECK(((fn_sub)(*(void ***)wsv)[21])(wsv, &b, (const T_XA2_BUF_WMA *)g_na_page) == (HRESULT)0x88960001u,
                  "SubmitSourceBuffer NA wma -> XAUDIO2_E_INVALID_CALL");
            CHECK(((fn_sub)(*(void ***)wsv)[21])(wsv, &b, &bad_wma) == (HRESULT)0x88960001u,
                  "SubmitSourceBuffer NA dpds -> XAUDIO2_E_INVALID_CALL");
            UINT32 dpds_ok[1] = { 4096 };
            T_XA2_BUF_WMA ok_wma = { dpds_ok, 1 };
            CHECK(((fn_sub)(*(void ***)wsv)[21])(wsv, &b, &ok_wma) == S_OK, "SubmitSourceBuffer valid xWMA");
            ((fn_dv)(*(void ***)wsv)[18])(wsv);
        }
        typedef void (WINAPI *fn_dv)(void *);
        ((fn_dv)(*(void ***)mv)[18])(mv);
    }
    IUnknown_Release((IUnknown *)xa);
}

/* ---- 6. H81-WSI-05: DShow OverlayImpl::SetPalette ---- */
typedef struct T_IOverlay T_IOverlay;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_IOverlay *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_IOverlay *);
    ULONG (STDMETHODCALLTYPE *Release)(T_IOverlay *);
    HRESULT (STDMETHODCALLTYPE *GetPalette)(T_IOverlay *, DWORD *, PALETTEENTRY **);
    HRESULT (STDMETHODCALLTYPE *SetPalette)(T_IOverlay *, DWORD, PALETTEENTRY *);
} T_IOverlayVtbl;
struct T_IOverlay { T_IOverlayVtbl *lpVtbl; };

static void test_dshow_overlay_palette(void)
{
    IBaseFilter *vr = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vr);
    CHECK(hr == S_OK && vr != NULL, "CoCreateInstance VideoRenderer hr=0x%08lx", (unsigned long)hr);
    if (!vr) return;

    IEnumPins *ep = NULL;
    if (SUCCEEDED(IBaseFilter_EnumPins(vr, &ep)) && ep) {
        IPin *pin = NULL;
        ULONG got = 0;
        if (IEnumPins_Next(ep, 1, &pin, &got) == S_OK && pin) {
            T_IOverlay *ov = NULL;
            hr = IPin_QueryInterface(pin, &T_IID_IOverlay, (void **)&ov);
            CHECK(hr == S_OK && ov != NULL, "Pin QI IOverlay hr=0x%08lx", (unsigned long)hr);
            if (ov) {
                PALETTEENTRY pal[4];
                memset(pal, 0, sizeof(pal));
                pal[0].peRed = 0xAA; pal[3].peBlue = 0x55;
                CHECK(ov->lpVtbl->SetPalette(ov, 257, pal) == E_INVALIDARG, "SetPalette n>256 -> E_INVALIDARG");
                CHECK(ov->lpVtbl->SetPalette(ov, 4, (PALETTEENTRY *)g_na_page) == E_POINTER, "SetPalette NA -> E_POINTER");
                CHECK(ov->lpVtbl->SetPalette(ov, 4, pal) == S_OK, "SetPalette valid");
                DWORD cnt = 0;
                PALETTEENTRY *out_pal = NULL;
                hr = ov->lpVtbl->GetPalette(ov, &cnt, &out_pal);
                CHECK(hr == S_OK && cnt == 4 && out_pal != NULL && out_pal[0].peRed == 0xAA && out_pal[3].peBlue == 0x55,
                      "GetPalette round-trip hr=0x%08lx cnt=%lu", (unsigned long)hr, (unsigned long)cnt);
                if (out_pal) CoTaskMemFree(out_pal);
                ov->lpVtbl->Release(ov);
            }
            IPin_Release(pin);
        }
        IEnumPins_Release(ep);
    }
    IBaseFilter_Release(vr);
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc guard pages");

    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(co), "CoInitializeEx");
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK, "MFStartup");

    test_mf_readers();
    test_dwrite();
    test_d2d1_sprite_batch();
    test_evr_get_current_image();
    test_xaudio2();
    test_dshow_overlay_palette();

    MFShutdown();
    if (SUCCEEDED(co)) CoUninitialize();
    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_na_page) VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H81_P1_WSI2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H81_P1_WSI2_1440 OK\n");
    return 0;
}
