/*
 * Push 132 Media Foundation & Audio Regression Tests:
 *   - H17C-6 (src/mfplat.cpp): MFCreateWaveFormatExFromMFMediaType inverted GUID !memcmp
 *   - SIB-ALIM-8 (src/mfplat.cpp, src/mf_ext.cpp, src/mfreader.cpp, src/mftransform.cpp,
 *                 src/mfengine.cpp, src/mfav.cpp, src/dshow_render.cpp): remove artificial caps
 *   - SIB-H17IB-1 (src/mf_ext.cpp, src/mfreader.cpp, src/mftransform.cpp, src/mfengine.cpp):
 *                 guest-accessible SEH boxes, buffers & IIDs passed to guest COM
 *   - SIB-ALIM-16 & SIB-H17IB-8 (src/audio.cpp, src/dsound.cpp):
 *                 remove WASAPI 64 MiB ring & DirectSoundBufferConfig 16 MiB caps + guest-staged Save
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <mmreg.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mftransform.h>
#include <mfmediaengine.h>
#include <mferror.h>
#include <propsys.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- Cross-arch real SEH unwind helper ---- */
#define P132_SEH_CODE 0xE0132440u
struct seh_ctx { DWORD code; };

#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    struct seh_frame32 f;
    int caught = 0;
    f.handler = (void *)seh_call_handler;
    f.ctx = ctx;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(f.prev));
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&f) : "memory");
    if (setjmp(f.jb) == 0) fn(arg);
    else caught = 1;
    __asm__ volatile("movl %0, %%fs:0" : : "r"(f.prev) : "memory");
    return caught;
}
#endif

static int is_guest_addr(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!p) return 0;
#ifndef _WIN64
    if ((uintptr_t)p > 0x7FFEFFFFu) return 0;
#else
    if ((uintptr_t)p >= 0x0000800000000000ULL) return 0;
#endif
    memset(&mbi, 0, sizeof(mbi));
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    return mbi.State == MEM_COMMIT;
}

/* ---- Local GUIDs ---- */
static const GUID L_MFAudioFormat_Vorbis    = { 0x8d2fd10b, 0x5841, 0x4a6b, { 0x89,0x05,0x58,0x8f,0xec,0x1a,0xde,0xd9 } };
static const GUID L_MFAudioFormat_Dolby_AC3 = { 0xe06d802c, 0xdb46, 0x11cf, { 0xb4,0xd1,0x00,0x80,0x5f,0x6c,0xbb,0xea } };
static const GUID L_MFAudioFormat_BigD1     = { 0x00010001, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID L_MFAudioFormat_PCM       = { 0x00000001, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID L_CLSID_VideoProcessorMFT = { 0x88753b26, 0x5b24, 0x49bd, { 0xb2,0xe7,0x0c,0x44,0x5c,0x78,0xc9,0x82 } };
static const GUID L_IID_IMFDXGIDeviceManager= { 0xeb533d5d, 0x2db6, 0x40f8, { 0x97,0xa9,0x49,0x46,0x92,0x01,0x4f,0x07 } };
static const GUID L_CLSID_MFMediaEngineCF   = { 0xb44392da, 0x499b, 0x446b, { 0xa4,0xcb,0x00,0x5f,0xea,0xd0,0xe6,0xd5 } };
static const GUID L_IID_IMFMediaEngineCF    = { 0x4d645ace, 0x26aa, 0x4688, { 0x9b,0xe1,0xdf,0x35,0x16,0x99,0x0b,0x93 } };
static const GUID L_IID_IMFMediaEngineNotify= { 0xfee7c112, 0xe776, 0x42b5, { 0x9b,0xbf,0x00,0x48,0x52,0x4e,0x2b,0xd5 } };
static const GUID L_MF_MEDIA_ENGINE_CALLBACK= { 0xc60381b8, 0x83a4, 0x41f8, { 0xa3,0xd0,0xde,0x05,0x07,0x68,0x49,0xa9 } };
static const GUID L_MF_MEDIA_ENGINE_AUD_CAT = { 0xc8d4c51d, 0x350e, 0x41f2, { 0xba,0x46,0xfa,0xeb,0xbb,0x08,0x57,0xf6 } };
static const GUID L_MF_MEDIA_ENGINE_AUD_ROLE= { 0xd2cb93d1, 0x116a, 0x44f2, { 0x93,0x85,0xf7,0xd0,0xfd,0xa2,0xfb,0x46 } };
static const GUID L_CLSID_DsBufCfg          = { 0xb2f586d4, 0x5558, 0x49d1, { 0xa0,0x7b,0x32,0x49,0xdb,0xbb,0x33,0xc2 } };
static const GUID L_KSDATAFORMAT_IEEE_FLOAT = { 0x00000003, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID L_CLSID_MMDeviceEnum      = { 0xbcde0395, 0xe52f, 0x467c, { 0x8e,0x3d,0xc4,0x57,0x92,0x91,0x69,0x2e } };
static const GUID L_IID_IMMDeviceEnum       = { 0xa95664d2, 0x9614, 0x4f35, { 0xa7,0x46,0xde,0x8d,0xb6,0x36,0x17,0xe6 } };
static const GUID L_IID_IAudioClient        = { 0x1cb9ad4c, 0xdbfa, 0x4c32, { 0xb1,0x78,0xc2,0xf5,0x68,0xa7,0x03,0xb2 } };
static const GUID L_MF_SR_D3D_MANAGER       = { 0xec822da2, 0xe1e9, 0x4b29, { 0xa0,0xd8,0x56,0x3c,0x71,0x9f,0x52,0x69 } };

typedef HRESULT (WINAPI *pMFStartup_t)(ULONG, DWORD);
typedef HRESULT (WINAPI *pMFShutdown_t)(void);
typedef HRESULT (WINAPI *pMFCreateMediaType_t)(IMFMediaType **);
typedef HRESULT (WINAPI *pMFCreateWfx_t)(IMFMediaType *, WAVEFORMATEX **, UINT32 *, UINT32);
typedef HRESULT (WINAPI *pMFCreateAttributes_t)(IMFAttributes **, UINT32);
typedef HRESULT (WINAPI *pMFCreateSample_t)(IMFSample **);
typedef HRESULT (WINAPI *pMFCreateMemoryBuffer_t)(DWORD, IMFMediaBuffer **);
typedef HRESULT (WINAPI *pMFSerAttrs_t)(IMFAttributes *, DWORD, IStream *);
typedef HRESULT (WINAPI *pMFDeserAttrs_t)(IMFAttributes *, DWORD, IStream *);
typedef HRESULT (WINAPI *pMFSerEvent_t)(IMFMediaEvent *, DWORD *, BYTE **);
typedef HRESULT (WINAPI *pCopyPropStore_t)(IPropertyStore *, IPropertyStore *, DWORD);
typedef HRESULT (WINAPI *pPvToStream_t)(const PROPVARIANT *, IStream *);
typedef HRESULT (WINAPI *pPvFromStream_t)(IStream *, PROPVARIANT *);
typedef HRESULT (WINAPI *pCreatePv_t)(VARTYPE, DWORD, const BYTE *, PROPVARIANT *);
typedef HRESULT (WINAPI *pAppendPv_t)(PROPVARIANT *, const PROPVARIANT *);
typedef HRESULT (WINAPI *pExtractPv_t)(const PROPVARIANT *, ULONG, PROPVARIANT *);
typedef HRESULT (WINAPI *pDestroyPv_t)(PROPVARIANT *);
typedef HRESULT (WINAPI *pMFCreateSRFromSource_t)(IMFMediaSource *, IMFAttributes *, IMFSourceReader **);
typedef HRESULT (WINAPI *pMFCreateSRFromUrl_t)(LPCWSTR, IMFAttributes *, IMFSourceReader **);
typedef HRESULT (WINAPI *pMFCreateSRFromBs_t)(IMFByteStream *, IMFAttributes *, IMFSourceReader **);
typedef HRESULT (WINAPI *pMFCreateStreamDesc_t)(DWORD, DWORD, IMFMediaType **, IMFStreamDescriptor **);
typedef HRESULT (WINAPI *pMFCreatePresDesc_t)(DWORD, IMFStreamDescriptor **, IMFPresentationDescriptor **);
typedef HRESULT (WINAPI *pMFReadSeqSegOff_t)(const PROPVARIANT *, DWORD *, LONGLONG *);
typedef HRESULT (WINAPI *pMFCreateTranscodeTopo_t)(IMFMediaSource *, LPCWSTR, void *, IMFTopology **);

static pMFCreateMediaType_t    g_MFCreateMediaType;
static pMFCreateWfx_t          g_MFCreateWfx;
static pMFCreateAttributes_t   g_MFCreateAttributes;
static pMFCreateSample_t       g_MFCreateSample;
static pMFCreateMemoryBuffer_t g_MFCreateMemoryBuffer;
static pMFSerAttrs_t           g_MFSerAttrs;
static pMFDeserAttrs_t         g_MFDeserAttrs;
static pMFSerEvent_t           g_MFSerEvent;
static pCopyPropStore_t        g_CopyPropStore;
static pCopyPropStore_t        g_MergePropStore;
static pPvToStream_t           g_PvToStream;
static pPvFromStream_t         g_PvFromStream;
static pCreatePv_t             g_CreatePv;
static pAppendPv_t             g_AppendPv;
static pExtractPv_t            g_ExtractPv;
static pDestroyPv_t            g_DestroyPv;
static pMFCreateSRFromSource_t g_MFCreateSRFromSource;
static pMFCreateSRFromUrl_t    g_MFCreateSRFromUrl;
static pMFCreateSRFromBs_t     g_MFCreateSRFromBs;
static pMFCreateStreamDesc_t   g_MFCreateStreamDesc;
static pMFCreatePresDesc_t     g_MFCreatePresDesc;
static pMFReadSeqSegOff_t      g_MFReadSeqSegOff;
static pMFCreateTranscodeTopo_t g_MFCreateTranscodeTopo;

/* ============================================================================
 * 1. H17C-6: MFCreateWaveFormatExFromMFMediaType inverted GUID !memcmp
 * ============================================================================ */
static void test_h17c6_wfx_subtypes(void)
{
    const GUID *ext_subs[] = { &L_MFAudioFormat_Vorbis, &L_MFAudioFormat_Dolby_AC3, &L_MFAudioFormat_BigD1 };
    const char *names[]    = { "Vorbis", "Dolby_AC3", "BigD1" };
    for (int i = 0; i < 3; i++) {
        IMFMediaType *mt = NULL;
        CHECK(g_MFCreateMediaType(&mt) == S_OK && mt, "H17C-6 create mt %s", names[i]);
        if (!mt) continue;
        IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, ext_subs[i]);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 192000);
        WAVEFORMATEX *w = NULL;
        UINT32 sz = 0;
        HRESULT hr = g_MFCreateWfx(mt, &w, &sz, 0);
        CHECK(hr == S_OK && w && sz == sizeof(WAVEFORMATEXTENSIBLE),
              "H17C-6 %s hr=0x%lx sz=%u (want %u)", names[i], (unsigned long)hr, sz, (unsigned)sizeof(WAVEFORMATEXTENSIBLE));
        if (w) {
            CHECK(w->wFormatTag == WAVE_FORMAT_EXTENSIBLE && w->cbSize == 22,
                  "H17C-6 %s tag=0x%x cb=%u", names[i], w->wFormatTag, w->cbSize);
            if (sz >= sizeof(WAVEFORMATEXTENSIBLE)) {
                WAVEFORMATEXTENSIBLE *x = (WAVEFORMATEXTENSIBLE *)w;
                CHECK(IsEqualGUID(&x->SubFormat, ext_subs[i]), "H17C-6 %s SubFormat mismatch", names[i]);
            }
            CoTaskMemFree(w);
        }
        IMFMediaType_Release(mt);
    }
    /* Plain stereo PCM must remain WAVEFORMATEX (non-extensible) */
    IMFMediaType *pcm = NULL;
    if (g_MFCreateMediaType(&pcm) == S_OK && pcm) {
        IMFMediaType_SetGUID(pcm, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(pcm, &MF_MT_SUBTYPE, &L_MFAudioFormat_PCM);
        IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_NUM_CHANNELS, 2);
        IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
        IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        WAVEFORMATEX *w = NULL; UINT32 sz = 0;
        HRESULT hr = g_MFCreateWfx(pcm, &w, &sz, 0);
        CHECK(hr == S_OK && w && sz == sizeof(WAVEFORMATEX) && w->wFormatTag == WAVE_FORMAT_PCM,
              "H17C-6 PCM non-extensible hr=0x%lx sz=%u tag=0x%x", (unsigned long)hr, sz, w ? w->wFormatTag : 0);
        if (w) CoTaskMemFree(w);
        IMFMediaType_Release(pcm);
    }
}

/* ============================================================================
 * 2. SIB-ALIM-8 (mfplat.cpp): >64 MiB attribute blob serialize/deserialize
 * ============================================================================ */
static void test_mfplat_ser_attrs_over_64m(void)
{
    const DWORD big_sz = (65u << 20);
    BYTE *blob = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(blob != NULL, "VirtualAlloc 65 MiB");
    if (!blob) return;
    blob[0] = 0xA5;
    blob[big_sz / 2] = 0x5A;
    blob[big_sz - 1] = 0x3C;

    IMFAttributes *src = NULL, *dst = NULL;
    IStream *stm = NULL;
    CHECK(g_MFCreateAttributes(&src, 1) == S_OK && src, "create src attrs");
    CHECK(g_MFCreateAttributes(&dst, 1) == S_OK && dst, "create dst attrs");
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal");
    if (src && dst && stm) {
        static const GUID kBig = { 0x13200001, 0x1440, 0x4000, { 0x80,0,0,0,0,0,0,1 } };
        CHECK(IMFAttributes_SetBlob(src, &kBig, blob, big_sz) == S_OK, "SetBlob 65 MiB");
        HRESULT shr = g_MFSerAttrs(src, 0, stm);
        CHECK(shr == S_OK, "SIB-ALIM-8 MFSerializeAttributesToStream 65 MiB hr=0x%lx", (unsigned long)shr);
        if (shr == S_OK) {
            LARGE_INTEGER zero = {{ 0, 0 }};
            IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
            HRESULT dhr = g_MFDeserAttrs(dst, 0, stm);
            CHECK(dhr == S_OK, "SIB-ALIM-8 MFDeserializeAttributesFromStream 65 MiB hr=0x%lx", (unsigned long)dhr);
            if (dhr == S_OK) {
                UINT32 got_sz = 0;
                CHECK(IMFAttributes_GetBlobSize(dst, &kBig, &got_sz) == S_OK && got_sz == big_sz,
                      "GetBlobSize=%u want=%u", got_sz, big_sz);
                BYTE *out_b = NULL; UINT32 out_n = 0;
                if (IMFAttributes_GetAllocatedBlob(dst, &kBig, &out_b, &out_n) == S_OK && out_b) {
                    CHECK(out_n == big_sz && out_b[0] == 0xA5 && out_b[big_sz / 2] == 0x5A && out_b[big_sz - 1] == 0x3C,
                          "65 MiB blob content verified");
                    CoTaskMemFree(out_b);
                } else {
                    CHECK(0, "GetAllocatedBlob 65 MiB");
                }
            }
        }
        /* Truncated stream claiming 1 GiB blob must fail cleanly without OOM */
        IStream *tr = NULL;
        if (CreateStreamOnHGlobal(NULL, TRUE, &tr) == S_OK && tr) {
            DWORD hdr[2] = { 0x41464D54u, 1 };
            DWORD vt = VT_VECTOR | VT_UI1, fake_cb = 0x40000000u;
            ULONG wr = 0;
            IStream_Write(tr, hdr, sizeof hdr, &wr);
            IStream_Write(tr, &kBig, sizeof kBig, &wr);
            IStream_Write(tr, &vt, sizeof vt, &wr);
            IStream_Write(tr, &fake_cb, sizeof fake_cb, &wr);
            LARGE_INTEGER zero = {{ 0, 0 }};
            IStream_Seek(tr, zero, STREAM_SEEK_SET, NULL);
            IMFAttributes *dst2 = NULL;
            if (g_MFCreateAttributes(&dst2, 1) == S_OK && dst2) {
                HRESULT thr = g_MFDeserAttrs(dst2, 0, tr);
                CHECK(FAILED(thr), "truncated 1 GiB claim rejected hr=0x%lx", (unsigned long)thr);
                IMFAttributes_Release(dst2);
            }
            IStream_Release(tr);
        }
    }
    if (stm) IStream_Release(stm);
    if (src) IMFAttributes_Release(src);
    if (dst) IMFAttributes_Release(dst);
    VirtualFree(blob, 0, MEM_RELEASE);
}

/* ============================================================================
 * 3. SIB-H17IB-1 & SIB-ALIM-8 (mf_ext.cpp):
 *    MFSerializeEvent, CopyPropertyStore, MergePropertyStore,
 *    PropVariantToStream, PropVariantFromStream, CreatePropVariant, Append/Extract
 * ============================================================================ */

/* Mock guest IStream checking is_guest_addr on Read & Write + optional SEH raise */
typedef struct {
    IStream iface;
    LONG refs;
    BYTE *buf;
    size_t len, cap, pos;
    int bad_read_ptr;
    int bad_write_ptr;
    int read_calls, write_calls;
    int raise_on_write;
    int raise_on_read_at;
} GuestCheckStream;

static HRESULT WINAPI gcs_qi(IStream *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        InterlockedIncrement(&((GuestCheckStream *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI gcs_addref(IStream *This) { return (ULONG)InterlockedIncrement(&((GuestCheckStream *)This)->refs); }
static ULONG WINAPI gcs_release(IStream *This) { return (ULONG)InterlockedDecrement(&((GuestCheckStream *)This)->refs); }
static HRESULT WINAPI gcs_read(IStream *This, void *pv, ULONG cb, ULONG *pcbRead)
{
    GuestCheckStream *s = (GuestCheckStream *)This;
    s->read_calls++;
    if (cb && !is_guest_addr(pv)) s->bad_read_ptr++;
    if (pcbRead && !is_guest_addr(pcbRead)) s->bad_read_ptr++;
    if (s->raise_on_read_at && s->read_calls >= s->raise_on_read_at) RaiseException(P132_SEH_CODE, 0, 0, NULL);
    size_t avail = s->pos < s->len ? s->len - s->pos : 0;
    ULONG take = cb < avail ? cb : (ULONG)avail;
    if (take) memcpy(pv, s->buf + s->pos, take);
    s->pos += take;
    if (pcbRead) *pcbRead = take;
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI gcs_write(IStream *This, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    GuestCheckStream *s = (GuestCheckStream *)This;
    s->write_calls++;
    if (cb && !is_guest_addr(pv)) s->bad_write_ptr++;
    if (pcbWritten && !is_guest_addr(pcbWritten)) s->bad_write_ptr++;
    if (s->raise_on_write) RaiseException(P132_SEH_CODE, 0, 0, NULL);
    if (s->pos + cb > s->cap) return STG_E_MEDIUMFULL;
    if (cb) memcpy(s->buf + s->pos, pv, cb);
    s->pos += cb;
    if (s->pos > s->len) s->len = s->pos;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI gcs_seek(IStream *This, LARGE_INTEGER dlibMove, DWORD dwOrigin, ULARGE_INTEGER *plibNew)
{
    GuestCheckStream *s = (GuestCheckStream *)This;
    LONGLONG base = dwOrigin == STREAM_SEEK_SET ? 0 : dwOrigin == STREAM_SEEK_CUR ? (LONGLONG)s->pos : (LONGLONG)s->len;
    LONGLONG np = base + dlibMove.QuadPart;
    if (np < 0 || (size_t)np > s->cap) return STG_E_INVALIDFUNCTION;
    s->pos = (size_t)np;
    if (plibNew) plibNew->QuadPart = s->pos;
    return S_OK;
}
static HRESULT WINAPI gcs_stub_u(IStream *T, ULARGE_INTEGER a) { (void)T; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI gcs_copyto(IStream *T, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)T; (void)p; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI gcs_commit(IStream *T, DWORD f) { (void)T; (void)f; return S_OK; }
static HRESULT WINAPI gcs_revert(IStream *T) { (void)T; return E_NOTIMPL; }
static HRESULT WINAPI gcs_lock(IStream *T, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)T; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI gcs_stat(IStream *T, STATSTG *p, DWORD f) { (void)T; (void)p; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI gcs_clone(IStream *T, IStream **p) { (void)T; (void)p; return E_NOTIMPL; }

static IStreamVtbl g_gcs_vtbl = {
    gcs_qi, gcs_addref, gcs_release, gcs_read, gcs_write, gcs_seek,
    gcs_stub_u, gcs_copyto, gcs_commit, gcs_revert, gcs_lock, gcs_lock, gcs_stat, gcs_clone
};

/* Mock guest IMFMediaEvent checking is_guest_addr in GetValue */
typedef struct {
    IMFMediaEvent iface;
    LONG refs;
    int bad_pv_ptr;
    int getvalue_calls;
    int raise_on_getvalue;
} GuestEvent;

static HRESULT WINAPI gev_qi(IMFMediaEvent *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAttributes) || IsEqualIID(riid, &IID_IMFMediaEvent)) {
        InterlockedIncrement(&((GuestEvent *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI gev_addref(IMFMediaEvent *This) { return (ULONG)InterlockedIncrement(&((GuestEvent *)This)->refs); }
static ULONG WINAPI gev_release(IMFMediaEvent *This) { return (ULONG)InterlockedDecrement(&((GuestEvent *)This)->refs); }
static HRESULT WINAPI gev_stub1(IMFMediaEvent *T, REFGUID k, PROPVARIANT *v) { (void)T; (void)k; (void)v; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI gev_stub_t(IMFMediaEvent *T, REFGUID k, MF_ATTRIBUTE_TYPE *t) { (void)T; (void)k; (void)t; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI gev_cmpi(IMFMediaEvent *T, REFGUID k, REFPROPVARIANT v, BOOL *r) { (void)T; (void)k; (void)v; if (r) *r = FALSE; return S_OK; }
static HRESULT WINAPI gev_cmp(IMFMediaEvent *T, IMFAttributes *a, MF_ATTRIBUTES_MATCH_TYPE m, BOOL *r) { (void)T; (void)a; (void)m; if (r) *r = FALSE; return S_OK; }
static HRESULT WINAPI gev_u32(IMFMediaEvent *T, REFGUID k, UINT32 *v) { (void)T; (void)k; (void)v; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI gev_u64(IMFMediaEvent *T, REFGUID k, UINT64 *v) { (void)T; (void)k; (void)v; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI gev_dbl(IMFMediaEvent *T, REFGUID k, double *v) { (void)T; (void)k; (void)v; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI gev_guid(IMFMediaEvent *T, REFGUID k, GUID *v) { (void)T; (void)k; (void)v; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI gev_slen(IMFMediaEvent *T, REFGUID k, UINT32 *v) { (void)T; (void)k; (void)v; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI gev_str(IMFMediaEvent *T, REFGUID k, LPWSTR p, UINT32 c, UINT32 *l) { (void)T; (void)k; (void)p; (void)c; (void)l; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI gev_astr(IMFMediaEvent *T, REFGUID k, LPWSTR *p, UINT32 *l) { (void)T; (void)k; (void)p; (void)l; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI gev_blen(IMFMediaEvent *T, REFGUID k, UINT32 *v) { (void)T; (void)k; (void)v; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI gev_blob(IMFMediaEvent *T, REFGUID k, UINT8 *p, UINT32 c, UINT32 *l) { (void)T; (void)k; (void)p; (void)c; (void)l; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI gev_ablob(IMFMediaEvent *T, REFGUID k, UINT8 **p, UINT32 *l) { (void)T; (void)k; (void)p; (void)l; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI gev_unk(IMFMediaEvent *T, REFGUID k, REFIID r, LPVOID *p) { (void)T; (void)k; (void)r; (void)p; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI gev_seti(IMFMediaEvent *T, REFGUID k, REFPROPVARIANT v) { (void)T; (void)k; (void)v; return S_OK; }
static HRESULT WINAPI gev_del(IMFMediaEvent *T, REFGUID k) { (void)T; (void)k; return S_OK; }
static HRESULT WINAPI gev_delall(IMFMediaEvent *T) { (void)T; return S_OK; }
static HRESULT WINAPI gev_su32(IMFMediaEvent *T, REFGUID k, UINT32 v) { (void)T; (void)k; (void)v; return S_OK; }
static HRESULT WINAPI gev_su64(IMFMediaEvent *T, REFGUID k, UINT64 v) { (void)T; (void)k; (void)v; return S_OK; }
static HRESULT WINAPI gev_sdbl(IMFMediaEvent *T, REFGUID k, double v) { (void)T; (void)k; (void)v; return S_OK; }
static HRESULT WINAPI gev_sguid(IMFMediaEvent *T, REFGUID k, REFGUID v) { (void)T; (void)k; (void)v; return S_OK; }
static HRESULT WINAPI gev_sstr(IMFMediaEvent *T, REFGUID k, LPCWSTR v) { (void)T; (void)k; (void)v; return S_OK; }
static HRESULT WINAPI gev_sblob(IMFMediaEvent *T, REFGUID k, const UINT8 *v, UINT32 c) { (void)T; (void)k; (void)v; (void)c; return S_OK; }
static HRESULT WINAPI gev_sunk(IMFMediaEvent *T, REFGUID k, IUnknown *v) { (void)T; (void)k; (void)v; return S_OK; }
static HRESULT WINAPI gev_lock(IMFMediaEvent *T) { (void)T; return S_OK; }
static HRESULT WINAPI gev_cnt(IMFMediaEvent *T, UINT32 *c) { (void)T; *c = 0; return S_OK; }
static HRESULT WINAPI gev_idx(IMFMediaEvent *T, UINT32 i, GUID *k, PROPVARIANT *v) { (void)T; (void)i; (void)k; (void)v; return E_INVALIDARG; }
static HRESULT WINAPI gev_copy(IMFMediaEvent *T, IMFAttributes *d) { (void)T; (void)d; return S_OK; }
static HRESULT WINAPI gev_gettype(IMFMediaEvent *T, MediaEventType *m) { (void)T; *m = 100; return S_OK; }
static HRESULT WINAPI gev_getext(IMFMediaEvent *T, GUID *g) { (void)T; memset(g, 0, sizeof *g); return S_OK; }
static HRESULT WINAPI gev_getst(IMFMediaEvent *T, HRESULT *s) { (void)T; *s = S_OK; return S_OK; }
static HRESULT WINAPI gev_getval(IMFMediaEvent *This, PROPVARIANT *pv)
{
    GuestEvent *e = (GuestEvent *)This;
    e->getvalue_calls++;
    if (!is_guest_addr(pv)) e->bad_pv_ptr++;
    if (e->raise_on_getvalue) RaiseException(P132_SEH_CODE, 0, 0, NULL);
    pv->vt = VT_UI4;
    pv->ulVal = 0x12345678u;
    return S_OK;
}

static IMFMediaEventVtbl g_gev_vtbl = {
    gev_qi, gev_addref, gev_release,
    gev_stub1, gev_stub_t, gev_cmpi, gev_cmp,
    gev_u32, gev_u64, gev_dbl, gev_guid,
    gev_slen, gev_str, gev_astr, gev_blen, gev_blob, gev_ablob, gev_unk,
    gev_seti, gev_del, gev_delall, gev_su32, gev_su64, gev_sdbl, gev_sguid, gev_sstr, gev_sblob, gev_sunk,
    gev_lock, gev_lock, gev_cnt, gev_idx, gev_copy,
    gev_gettype, gev_getext, gev_getst, gev_getval
};

struct ev_seh_arg { GuestEvent *ev; };
static void call_ser_ev_seh(void *p)
{
    struct ev_seh_arg *a = (struct ev_seh_arg *)p;
    DWORD cb = 0; BYTE *data = NULL;
    g_MFSerEvent(&a->ev->iface, &cb, &data);
}

/* Mock guest IPropertyStore checking is_guest_addr on GetValue/SetValue */
typedef struct {
    IPropertyStore iface;
    LONG refs;
    int bad_get_ptr;
    int bad_set_ptr;
    int get_calls, set_calls;
    int has_val;
    DWORD val;
} GuestPropStore;

static const PROPERTYKEY kTestPKey = { { 0x13200002, 0x1440, 0x4000, { 0x80,0,0,0,0,0,0,2 } }, 7 };

static HRESULT WINAPI gps_qi(IPropertyStore *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPropertyStore)) {
        InterlockedIncrement(&((GuestPropStore *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI gps_addref(IPropertyStore *This) { return (ULONG)InterlockedIncrement(&((GuestPropStore *)This)->refs); }
static ULONG WINAPI gps_release(IPropertyStore *This) { return (ULONG)InterlockedDecrement(&((GuestPropStore *)This)->refs); }
static HRESULT WINAPI gps_getcount(IPropertyStore *This, DWORD *c) { *c = ((GuestPropStore *)This)->has_val ? 1 : 0; return S_OK; }
static HRESULT WINAPI gps_getat(IPropertyStore *This, DWORD i, PROPERTYKEY *k) { (void)This; if (i) return E_INVALIDARG; *k = kTestPKey; return S_OK; }
static HRESULT WINAPI gps_getvalue(IPropertyStore *This, REFPROPERTYKEY k, PROPVARIANT *pv)
{
    GuestPropStore *s = (GuestPropStore *)This;
    (void)k;
    s->get_calls++;
    if (!is_guest_addr(pv)) s->bad_get_ptr++;
    memset(pv, 0, sizeof *pv);
    if (s->has_val) { pv->vt = VT_UI4; pv->ulVal = s->val; }
    return S_OK;
}
static HRESULT WINAPI gps_setvalue(IPropertyStore *This, REFPROPERTYKEY k, REFPROPVARIANT pv)
{
    GuestPropStore *s = (GuestPropStore *)This;
    (void)k;
    s->set_calls++;
    if (!is_guest_addr(pv)) s->bad_set_ptr++;
    if (pv->vt == VT_UI4) { s->has_val = 1; s->val = pv->ulVal; }
    return S_OK;
}
static HRESULT WINAPI gps_commit(IPropertyStore *This) { (void)This; return S_OK; }
static IPropertyStoreVtbl g_gps_vtbl = { gps_qi, gps_addref, gps_release, gps_getcount, gps_getat, gps_getvalue, gps_setvalue, gps_commit };

static void test_mf_ext_hostbox_and_limits(void)
{
    /* 1. MFSerializeEvent guest PROPVARIANT + SEH */
    if (g_MFSerEvent) {
        GuestEvent ev;
        memset(&ev, 0, sizeof ev);
        ev.iface.lpVtbl = &g_gev_vtbl;
        ev.refs = 1;
        DWORD cb = 0; BYTE *data = NULL;
        HRESULT hr = g_MFSerEvent(&ev.iface, &cb, &data);
        CHECK(hr == S_OK && data && cb > 0, "MFSerializeEvent hr=0x%lx", (unsigned long)hr);
        CHECK(ev.getvalue_calls == 1 && ev.bad_pv_ptr == 0,
              "SIB-H17IB-1 MFSerializeEvent GetValue calls=%d bad_pv_ptr=%d", ev.getvalue_calls, ev.bad_pv_ptr);
        if (data) CoTaskMemFree(data);

        ev.raise_on_getvalue = 1;
        struct seh_ctx ctx = { 0 };
        struct ev_seh_arg arg = { &ev };
        int caught = seh_call(call_ser_ev_seh, &arg, &ctx);
        CHECK(caught && ctx.code == P132_SEH_CODE, "MFSerializeEvent SEH unwind caught=%d code=0x%lx", caught, (unsigned long)ctx.code);
    }

    /* 2. CopyPropertyStore / MergePropertyStore guest PROPVARIANT */
    if (g_CopyPropStore && g_MergePropStore) {
        GuestPropStore src = { { &g_gps_vtbl }, 1, 0, 0, 0, 0, 1, 0xCAFE1440u };
        GuestPropStore dst = { { &g_gps_vtbl }, 1, 0, 0, 0, 0, 0, 0 };
        HRESULT hr = g_CopyPropStore(&src.iface, &dst.iface, 0);
        CHECK(hr == S_OK && dst.has_val && dst.val == 0xCAFE1440u, "CopyPropertyStore hr=0x%lx", (unsigned long)hr);
        CHECK(src.get_calls == 1 && src.bad_get_ptr == 0 && dst.set_calls == 1 && dst.bad_set_ptr == 0,
              "SIB-H17IB-1 CopyPropertyStore bad_get=%d bad_set=%d", src.bad_get_ptr, dst.bad_set_ptr);

        GuestPropStore dst2 = { { &g_gps_vtbl }, 1, 0, 0, 0, 0, 0, 0 };
        hr = g_MergePropStore(&src.iface, &dst2.iface, 0);
        CHECK(hr == S_OK && dst2.has_val && dst2.val == 0xCAFE1440u, "MergePropertyStore hr=0x%lx", (unsigned long)hr);
        CHECK(src.bad_get_ptr == 0 && dst2.bad_get_ptr == 0 && dst2.bad_set_ptr == 0,
              "SIB-H17IB-1 MergePropertyStore bad_get=%d/%d bad_set=%d", src.bad_get_ptr, dst2.bad_get_ptr, dst2.bad_set_ptr);
    }

    /* 3. PropVariantToStream / PropVariantFromStream (VT_BSTR) guest-staged stream buffers */
    if (g_PvToStream && g_PvFromStream) {
        BYTE sbuf[4096];
        GuestCheckStream st = { { &g_gcs_vtbl }, 1, sbuf, 0, sizeof sbuf, 0, 0, 0, 0, 0, 0, 0 };
        PROPVARIANT in_pv, out_pv;
        memset(&in_pv, 0, sizeof in_pv);
        memset(&out_pv, 0, sizeof out_pv);
        in_pv.vt = VT_BSTR;
        in_pv.bstrVal = SysAllocString(L"hello_guest_bstr");
        HRESULT hr = g_PvToStream(&in_pv, &st.iface);
        CHECK(hr == S_OK && st.write_calls > 0 && st.bad_write_ptr == 0,
              "SIB-H17IB-1 PropVariantToStream hr=0x%lx writes=%d bad=%d", (unsigned long)hr, st.write_calls, st.bad_write_ptr);
        st.pos = 0;
        hr = g_PvFromStream(&st.iface, &out_pv);
        CHECK(hr == S_OK && out_pv.vt == VT_BSTR && out_pv.bstrVal && wcscmp(out_pv.bstrVal, L"hello_guest_bstr") == 0,
              "SIB-H17IB-1 PropVariantFromStream BSTR hr=0x%lx", (unsigned long)hr);
        CHECK(st.read_calls > 0 && st.bad_read_ptr == 0,
              "SIB-H17IB-1 PropVariantFromStream reads=%d bad=%d", st.read_calls, st.bad_read_ptr);
        SysFreeString(in_pv.bstrVal);
        if (out_pv.vt == VT_BSTR && out_pv.bstrVal) SysFreeString(out_pv.bstrVal);
    }

    /* 4. SIB-ALIM-8: CreatePropVariant >64 MiB & AppendPropVariant/ExtractPropVariant >1M elems */
    if (g_CreatePv && g_DestroyPv) {
        const DWORD sz65 = 65u << 20;
        BYTE *b = (BYTE *)VirtualAlloc(NULL, sz65, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (b) {
            b[0] = 0x11; b[sz65 - 1] = 0x99;
            PROPVARIANT pv;
            memset(&pv, 0, sizeof pv);
            HRESULT hr = g_CreatePv(VT_BLOB, sz65, b, &pv);
            CHECK(hr == S_OK && pv.vt == VT_BLOB && pv.blob.cbSize == sz65 &&
                  pv.blob.pBlobData && pv.blob.pBlobData[0] == 0x11 && pv.blob.pBlobData[sz65 - 1] == 0x99,
                  "SIB-ALIM-8 CreatePropVariant 65 MiB hr=0x%lx", (unsigned long)hr);
            g_DestroyPv(&pv);
            VirtualFree(b, 0, MEM_RELEASE);
        }
    }
    if (g_AppendPv && g_ExtractPv && g_DestroyPv) {
        const ULONG n_over = (1u << 20) + 16u;
        BYTE *vbuf = (BYTE *)CoTaskMemAlloc(n_over);
        if (vbuf) {
            memset(vbuf, 0x42, n_over);
            vbuf[n_over - 1] = 0x77;
            PROPVARIANT dst, add, ext;
            memset(&dst, 0, sizeof dst);
            memset(&add, 0, sizeof add);
            memset(&ext, 0, sizeof ext);
            dst.vt = VT_VECTOR | VT_UI1;
            dst.caub.cElems = n_over;
            dst.caub.pElems = vbuf;
            add.vt = VT_UI1;
            add.bVal = 0x88;
            HRESULT hr = g_AppendPv(&dst, &add);
            CHECK(hr == S_OK && dst.caub.cElems == n_over + 1,
                  "SIB-ALIM-8 AppendPropVariant >1M elems hr=0x%lx n=%lu", (unsigned long)hr, (unsigned long)dst.caub.cElems);
            if (hr == S_OK) {
                HRESULT ehr = g_ExtractPv(&dst, n_over, &ext);
                CHECK(ehr == S_OK && ext.vt == VT_UI1 && ext.bVal == 0x88,
                      "SIB-ALIM-8 ExtractPropVariant >1M index hr=0x%lx val=0x%x", (unsigned long)ehr, ext.bVal);
            }
            g_DestroyPv(&dst);
        }
    }
}

/* ============================================================================
 * 4 & 5. SIB-H17IB-1 (mftransform.cpp & mfreader.cpp):
 *        IMFDXGIDeviceManager OpenDeviceHandle/LockDevice/GetVideoService host-box & .rodata IID
 * ============================================================================ */
typedef struct MockDxgiMgr MockDxgiMgr;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockDxgiMgr *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockDxgiMgr *);
    ULONG   (WINAPI *Release)(MockDxgiMgr *);
    HRESULT (WINAPI *CloseDeviceHandle)(MockDxgiMgr *, HANDLE);
    HRESULT (WINAPI *GetVideoService)(MockDxgiMgr *, HANDLE, REFIID, void **);
    HRESULT (WINAPI *LockDevice)(MockDxgiMgr *, HANDLE, REFIID, void **, BOOL);
    HRESULT (WINAPI *OpenDeviceHandle)(MockDxgiMgr *, HANDLE *);
    HRESULT (WINAPI *ResetDevice)(MockDxgiMgr *, IUnknown *, UINT);
    HRESULT (WINAPI *TestDevice)(MockDxgiMgr *, HANDLE);
    HRESULT (WINAPI *UnlockDevice)(MockDxgiMgr *, HANDLE, BOOL);
} MockDxgiMgrVtbl;
struct MockDxgiMgr {
    const MockDxgiMgrVtbl *lpVtbl;
    LONG refs;
    int open_calls, lock_calls, gvs_calls;
    int bad_open_ptr, bad_lock_ptr, bad_lock_iid, bad_gvs_ptr, bad_gvs_iid, bad_qi_iid;
};

static HRESULT WINAPI mdm_qi(MockDxgiMgr *This, REFIID riid, void **ppv)
{
    if (!is_guest_addr(riid)) This->bad_qi_iid++;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &L_IID_IMFDXGIDeviceManager)) {
        InterlockedIncrement(&This->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mdm_addref(MockDxgiMgr *This) { return (ULONG)InterlockedIncrement(&This->refs); }
static ULONG WINAPI mdm_release(MockDxgiMgr *This) { return (ULONG)InterlockedDecrement(&This->refs); }
static HRESULT WINAPI mdm_close(MockDxgiMgr *This, HANDLE h) { (void)This; (void)h; return S_OK; }
static HRESULT WINAPI mdm_gvs(MockDxgiMgr *This, HANDLE h, REFIID riid, void **ppv)
{
    (void)h;
    This->gvs_calls++;
    if (!is_guest_addr(riid)) This->bad_gvs_iid++;
    if (!is_guest_addr(ppv)) This->bad_gvs_ptr++;
    *ppv = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI mdm_lock(MockDxgiMgr *This, HANDLE h, REFIID riid, void **ppv, BOOL block)
{
    (void)h; (void)block;
    This->lock_calls++;
    if (!is_guest_addr(riid)) This->bad_lock_iid++;
    if (!is_guest_addr(ppv)) This->bad_lock_ptr++;
    *ppv = NULL;
    return S_OK;
}
static HRESULT WINAPI mdm_open(MockDxgiMgr *This, HANDLE *ph)
{
    This->open_calls++;
    if (!is_guest_addr(ph)) This->bad_open_ptr++;
    *ph = (HANDLE)(uintptr_t)0x1440;
    return S_OK;
}
static HRESULT WINAPI mdm_reset(MockDxgiMgr *This, IUnknown *u, UINT t) { (void)This; (void)u; (void)t; return S_OK; }
static HRESULT WINAPI mdm_test(MockDxgiMgr *This, HANDLE h) { (void)This; (void)h; return S_OK; }
static HRESULT WINAPI mdm_unlock(MockDxgiMgr *This, HANDLE h, BOOL s) { (void)This; (void)h; (void)s; return S_OK; }

static const MockDxgiMgrVtbl g_mdm_vtbl = {
    mdm_qi, mdm_addref, mdm_release, mdm_close, mdm_gvs, mdm_lock, mdm_open, mdm_reset, mdm_test, mdm_unlock
};

static void test_mftransform_dxgi_hostbox(void)
{
    IMFTransform *vp = NULL;
    HRESULT hr = CoCreateInstance(&L_CLSID_VideoProcessorMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&vp);
    CHECK(hr == S_OK && vp, "create VideoProcessorMFT hr=0x%lx", (unsigned long)hr);
    if (!vp) return;

    MockDxgiMgr mgr = { &g_mdm_vtbl, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    CHECK(IMFTransform_ProcessMessage(vp, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)&mgr) == S_OK, "SET_D3D_MANAGER");

    IMFMediaType *mt = NULL;
    g_MFCreateMediaType(&mt);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)16 << 32) | 16);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_RATE, ((UINT64)30 << 32) | 1);
    CHECK(IMFTransform_SetInputType(vp, 0, mt, 0) == S_OK, "VP SetInputType");
    CHECK(IMFTransform_SetOutputType(vp, 0, mt, 0) == S_OK, "VP SetOutputType");
    IMFMediaType_Release(mt);

    IMFSample *in_s = NULL; IMFMediaBuffer *in_b = NULL;
    g_MFCreateSample(&in_s);
    g_MFCreateMemoryBuffer(16 * 16 * 4, &in_b);
    IMFMediaBuffer_SetCurrentLength(in_b, 16 * 16 * 4);
    IMFSample_AddBuffer(in_s, in_b);
    IMFMediaBuffer_Release(in_b);
    IMFSample_SetSampleTime(in_s, 0);
    IMFSample_SetSampleDuration(in_s, 333333);
    CHECK(IMFTransform_ProcessInput(vp, 0, in_s, 0) == S_OK, "VP ProcessInput");
    IMFSample_Release(in_s);

    MFT_OUTPUT_DATA_BUFFER odb = { 0, NULL, 0, NULL };
    DWORD st = 0;
    IMFTransform_ProcessOutput(vp, 0, 1, &odb, &st);
    if (odb.pSample) IMFSample_Release(odb.pSample);
    if (odb.pEvents) IMFCollection_Release(odb.pEvents);

    CHECK(mgr.open_calls >= 1 && mgr.lock_calls >= 1 && mgr.gvs_calls >= 1,
          "VP DXGI mgr called open=%d lock=%d gvs=%d", mgr.open_calls, mgr.lock_calls, mgr.gvs_calls);
    CHECK(mgr.bad_open_ptr == 0 && mgr.bad_lock_ptr == 0 && mgr.bad_lock_iid == 0 &&
          mgr.bad_gvs_ptr == 0 && mgr.bad_gvs_iid == 0 && mgr.bad_qi_iid == 0,
          "SIB-H17IB-1 mftransform bad open=%d lock_p=%d lock_iid=%d gvs_p=%d gvs_iid=%d qi_iid=%d",
          mgr.bad_open_ptr, mgr.bad_lock_ptr, mgr.bad_lock_iid, mgr.bad_gvs_ptr, mgr.bad_gvs_iid, mgr.bad_qi_iid);

    IMFTransform_ProcessMessage(vp, MFT_MESSAGE_SET_D3D_MANAGER, 0);
    IMFTransform_Release(vp);
}

/* Minimal mock IMFMediaSource + IMFMediaStream to exercise GenericSourceReader::make_out_sample */
typedef struct {
    IMFMediaStream iface;
    LONG refs;
    IMFMediaSource *src;
    IMFStreamDescriptor *sd;
    IMFMediaEventQueue *q;
} MockStream;

typedef struct {
    IMFMediaSource iface;
    LONG refs;
    IMFPresentationDescriptor *pd;
    MockStream *stream;
    IMFMediaEventQueue *q;
} MockSource;

static HRESULT WINAPI mstr_qi(IMFMediaStream *T, REFIID r, void **p)
{
    if (!p) return E_POINTER; *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFMediaStream)) {
        InterlockedIncrement(&((MockStream *)T)->refs); *p = T; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mstr_addref(IMFMediaStream *T) { return (ULONG)InterlockedIncrement(&((MockStream *)T)->refs); }
static ULONG WINAPI mstr_release(IMFMediaStream *T) { return (ULONG)InterlockedDecrement(&((MockStream *)T)->refs); }
static HRESULT WINAPI mstr_getev(IMFMediaStream *T, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((MockStream *)T)->q, f, e); }
static HRESULT WINAPI mstr_bgetev(IMFMediaStream *T, IMFAsyncCallback *c, IUnknown *s) { return IMFMediaEventQueue_BeginGetEvent(((MockStream *)T)->q, c, s); }
static HRESULT WINAPI mstr_egetev(IMFMediaStream *T, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((MockStream *)T)->q, r, e); }
static HRESULT WINAPI mstr_qev(IMFMediaStream *T, MediaEventType m, REFGUID g, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MockStream *)T)->q, m, g, hr, v); }
static HRESULT WINAPI mstr_getsrc(IMFMediaStream *T, IMFMediaSource **s) { *s = ((MockStream *)T)->src; IMFMediaSource_AddRef(*s); return S_OK; }
static HRESULT WINAPI mstr_getsd(IMFMediaStream *T, IMFStreamDescriptor **sd) { *sd = ((MockStream *)T)->sd; IMFStreamDescriptor_AddRef(*sd); return S_OK; }
static HRESULT WINAPI mstr_req(IMFMediaStream *T, IUnknown *tok)
{
    (void)tok;
    MockStream *ms = (MockStream *)T;
    IMFSample *smp = NULL; IMFMediaBuffer *buf = NULL;
    g_MFCreateSample(&smp);
    g_MFCreateMemoryBuffer(16 * 16 * 4, &buf);
    IMFMediaBuffer_SetCurrentLength(buf, 16 * 16 * 4);
    IMFSample_AddBuffer(smp, buf);
    IMFMediaBuffer_Release(buf);
    IMFSample_SetSampleTime(smp, 0);
    IMFSample_SetSampleDuration(smp, 333333);
    HRESULT hr = IMFMediaEventQueue_QueueEventParamUnk(ms->q, MEMediaSample, &GUID_NULL, S_OK, (IUnknown *)smp);
    IMFSample_Release(smp);
    return hr;
}
static IMFMediaStreamVtbl g_mstr_vtbl = {
    mstr_qi, mstr_addref, mstr_release, mstr_getev, mstr_bgetev, mstr_egetev, mstr_qev,
    mstr_getsrc, mstr_getsd, mstr_req
};

static HRESULT WINAPI msrc_qi(IMFMediaSource *T, REFIID r, void **p)
{
    if (!p) return E_POINTER; *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFMediaSource)) {
        InterlockedIncrement(&((MockSource *)T)->refs); *p = T; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI msrc_addref(IMFMediaSource *T) { return (ULONG)InterlockedIncrement(&((MockSource *)T)->refs); }
static ULONG WINAPI msrc_release(IMFMediaSource *T) { return (ULONG)InterlockedDecrement(&((MockSource *)T)->refs); }
static HRESULT WINAPI msrc_getev(IMFMediaSource *T, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((MockSource *)T)->q, f, e); }
static HRESULT WINAPI msrc_bgetev(IMFMediaSource *T, IMFAsyncCallback *c, IUnknown *s) { return IMFMediaEventQueue_BeginGetEvent(((MockSource *)T)->q, c, s); }
static HRESULT WINAPI msrc_egetev(IMFMediaSource *T, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((MockSource *)T)->q, r, e); }
static HRESULT WINAPI msrc_qev(IMFMediaSource *T, MediaEventType m, REFGUID g, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MockSource *)T)->q, m, g, hr, v); }
static HRESULT WINAPI msrc_chars(IMFMediaSource *T, DWORD *c) { (void)T; *c = MFMEDIASOURCE_CAN_SEEK; return S_OK; }
static HRESULT WINAPI msrc_cpd(IMFMediaSource *T, IMFPresentationDescriptor **pd) { return IMFPresentationDescriptor_Clone(((MockSource *)T)->pd, pd); }
static HRESULT WINAPI msrc_start(IMFMediaSource *T, IMFPresentationDescriptor *pd, const GUID *tf, const PROPVARIANT *pos)
{
    (void)pd; (void)tf; (void)pos;
    MockSource *ms = (MockSource *)T;
    IMFMediaEventQueue_QueueEventParamUnk(ms->q, MENewStream, &GUID_NULL, S_OK, (IUnknown *)&ms->stream->iface);
    IMFMediaEventQueue_QueueEventParamVar(ms->q, MESourceStarted, &GUID_NULL, S_OK, NULL);
    IMFMediaEventQueue_QueueEventParamVar(ms->stream->q, MEStreamStarted, &GUID_NULL, S_OK, NULL);
    return S_OK;
}
static HRESULT WINAPI msrc_stop(IMFMediaSource *T) { (void)T; return S_OK; }
static HRESULT WINAPI msrc_pause(IMFMediaSource *T) { (void)T; return S_OK; }
static HRESULT WINAPI msrc_shut(IMFMediaSource *T) { (void)T; return S_OK; }
static IMFMediaSourceVtbl g_msrc_vtbl = {
    msrc_qi, msrc_addref, msrc_release, msrc_getev, msrc_bgetev, msrc_egetev, msrc_qev,
    msrc_chars, msrc_cpd, msrc_start, msrc_stop, msrc_pause, msrc_shut
};

typedef HRESULT (WINAPI *pMFCreateEventQueue_t)(IMFMediaEventQueue **);
static void test_mfreader_dxgi_hostbox(HMODULE mfplat)
{
    pMFCreateEventQueue_t pCreateEq = (pMFCreateEventQueue_t)GetProcAddress(mfplat, "MFCreateEventQueue");
    if (!pCreateEq || !g_MFCreateSRFromSource || !g_MFCreateStreamDesc || !g_MFCreatePresDesc) return;

    IMFMediaType *in_mt = NULL, *out_mt = NULL;
    g_MFCreateMediaType(&in_mt);
    IMFMediaType_SetGUID(in_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(in_mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    IMFMediaType_SetUINT64(in_mt, &MF_MT_FRAME_SIZE, ((UINT64)16 << 32) | 16);
    IMFMediaType_SetUINT64(in_mt, &MF_MT_FRAME_RATE, ((UINT64)30 << 32) | 1);

    IMFStreamDescriptor *sd = NULL;
    IMFPresentationDescriptor *pd = NULL;
    g_MFCreateStreamDesc(0, 1, &in_mt, &sd);
    IMFMediaTypeHandler *mth = NULL;
    if (IMFStreamDescriptor_GetMediaTypeHandler(sd, &mth) == S_OK && mth) {
        IMFMediaTypeHandler_SetCurrentMediaType(mth, in_mt);
        IMFMediaTypeHandler_Release(mth);
    }
    g_MFCreatePresDesc(1, &sd, &pd);
    IMFPresentationDescriptor_SelectStream(pd, 0);

    MockStream mstr = { { &g_mstr_vtbl }, 1, NULL, sd, NULL };
    MockSource msrc = { { &g_msrc_vtbl }, 1, pd, &mstr, NULL };
    mstr.src = &msrc.iface;
    pCreateEq(&msrc.q);
    pCreateEq(&mstr.q);

    MockDxgiMgr mgr = { &g_mdm_vtbl, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    IMFAttributes *attrs = NULL;
    g_MFCreateAttributes(&attrs, 2);
    IMFAttributes_SetUnknown(attrs, &L_MF_SR_D3D_MANAGER, (IUnknown *)&mgr);
    static const GUID L_MF_SR_ENABLE_ADV_VP = { 0x0f81da2c, 0xb537, 0x4672, { 0xa8,0xb2,0xa6,0x81,0xb1,0x73,0x07,0xa3 } };
    IMFAttributes_SetUINT32(attrs, &L_MF_SR_ENABLE_ADV_VP, 1);

    IMFSourceReader *sr = NULL;
    HRESULT hr = g_MFCreateSRFromSource(&msrc.iface, attrs, &sr);
    CHECK(hr == S_OK && sr, "MFCreateSourceReaderFromMediaSource hr=0x%lx", (unsigned long)hr);
    if (sr) {
        /* Set a different output subtype (ARGB32) so GenericSourceReader inserts vp_mft and calls make_out_sample */
        g_MFCreateMediaType(&out_mt);
        IMFMediaType_SetGUID(out_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(out_mt, &MF_MT_SUBTYPE, &MFVideoFormat_ARGB32);
        IMFMediaType_SetUINT64(out_mt, &MF_MT_FRAME_SIZE, ((UINT64)16 << 32) | 16);
        IMFMediaType_SetUINT64(out_mt, &MF_MT_FRAME_RATE, ((UINT64)30 << 32) | 1);
        IMFSourceReader_SetCurrentMediaType(sr, 0, NULL, out_mt);
        IMFMediaType_Release(out_mt);

        DWORD aidx = 0, sflags = 0; LONGLONG ts = 0; IMFSample *os = NULL;
        IMFSourceReader_ReadSample(sr, 0, 0, &aidx, &sflags, &ts, &os);
        if (os) IMFSample_Release(os);

        CHECK(mgr.open_calls >= 1 && mgr.lock_calls >= 1,
              "GenericSourceReader DXGI mgr called open=%d lock=%d", mgr.open_calls, mgr.lock_calls);
        CHECK(mgr.bad_open_ptr == 0 && mgr.bad_lock_ptr == 0 && mgr.bad_lock_iid == 0 && mgr.bad_qi_iid == 0,
              "SIB-H17IB-1 mfreader bad open=%d lock_p=%d lock_iid=%d qi_iid=%d",
              mgr.bad_open_ptr, mgr.bad_lock_ptr, mgr.bad_lock_iid, mgr.bad_qi_iid);
        IMFSourceReader_Release(sr);
    }

    IMFAttributes_Release(attrs);
    IMFMediaEventQueue_Shutdown(mstr.q); IMFMediaEventQueue_Release(mstr.q);
    IMFMediaEventQueue_Shutdown(msrc.q); IMFMediaEventQueue_Release(msrc.q);
    IMFPresentationDescriptor_Release(pd);
    IMFStreamDescriptor_Release(sd);
    IMFMediaType_Release(in_mt);
}

/* ============================================================================
 * 6. SIB-H17IB-1 (mfengine.cpp): CreateInstance host-heap &e->category_/&e->role_ + .rodata GUIDs
 * ============================================================================ */
typedef struct {
    IMFMediaEngineNotify iface;
    LONG refs;
} DummyNotify;
static HRESULT WINAPI dn_qi(IMFMediaEngineNotify *T, REFIID r, void **p)
{
    if (!p) return E_POINTER; *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &L_IID_IMFMediaEngineNotify)) {
        InterlockedIncrement(&((DummyNotify *)T)->refs); *p = T; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dn_addref(IMFMediaEngineNotify *T) { return (ULONG)InterlockedIncrement(&((DummyNotify *)T)->refs); }
static ULONG WINAPI dn_release(IMFMediaEngineNotify *T) { return (ULONG)InterlockedDecrement(&((DummyNotify *)T)->refs); }
static HRESULT WINAPI dn_ev(IMFMediaEngineNotify *T, DWORD e, DWORD_PTR a, DWORD b) { (void)T; (void)e; (void)a; (void)b; return S_OK; }
static IMFMediaEngineNotifyVtbl g_dn_vtbl = { dn_qi, dn_addref, dn_release, dn_ev };

typedef struct {
    IMFAttributes iface;
    LONG refs;
    DummyNotify *cb;
    int u32_calls, unk_calls, u64_calls;
    int bad_u32_key, bad_u32_out, bad_unk_key, bad_unk_iid, bad_u64_key;
} GuestEngineAttrs;

static HRESULT WINAPI gea_qi(IMFAttributes *T, REFIID r, void **p)
{
    if (!p) return E_POINTER; *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFAttributes)) {
        InterlockedIncrement(&((GuestEngineAttrs *)T)->refs); *p = T; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI gea_addref(IMFAttributes *T) { return (ULONG)InterlockedIncrement(&((GuestEngineAttrs *)T)->refs); }
static ULONG WINAPI gea_release(IMFAttributes *T) { return (ULONG)InterlockedDecrement(&((GuestEngineAttrs *)T)->refs); }
static HRESULT WINAPI gea_u32(IMFAttributes *T, REFGUID k, UINT32 *v)
{
    GuestEngineAttrs *a = (GuestEngineAttrs *)T;
    a->u32_calls++;
    if (!is_guest_addr(k)) a->bad_u32_key++;
    if (!is_guest_addr(v)) a->bad_u32_out++;
    if (IsEqualGUID(k, &L_MF_MEDIA_ENGINE_AUD_CAT)) { *v = 3; return S_OK; }
    if (IsEqualGUID(k, &L_MF_MEDIA_ENGINE_AUD_ROLE)) { *v = 0; return S_OK; }
    return MF_E_ATTRIBUTENOTFOUND;
}
static HRESULT WINAPI gea_u64(IMFAttributes *T, REFGUID k, UINT64 *v)
{
    GuestEngineAttrs *a = (GuestEngineAttrs *)T;
    (void)v;
    a->u64_calls++;
    if (!is_guest_addr(k)) a->bad_u64_key++;
    return MF_E_ATTRIBUTENOTFOUND;
}
static HRESULT WINAPI gea_unk(IMFAttributes *T, REFGUID k, REFIID r, LPVOID *p)
{
    GuestEngineAttrs *a = (GuestEngineAttrs *)T;
    a->unk_calls++;
    if (!is_guest_addr(k)) a->bad_unk_key++;
    if (!is_guest_addr(r)) a->bad_unk_iid++;
    *p = NULL;
    if (IsEqualGUID(k, &L_MF_MEDIA_ENGINE_CALLBACK)) {
        InterlockedIncrement(&a->cb->refs);
        *p = &a->cb->iface;
        return S_OK;
    }
    return MF_E_ATTRIBUTENOTFOUND;
}
static IMFAttributesVtbl g_gea_vtbl = {
    gea_qi, gea_addref, gea_release,
    (void *)gev_stub1, (void *)gev_stub_t, (void *)gev_cmpi, (void *)gev_cmp,
    gea_u32, gea_u64, (void *)gev_dbl, (void *)gev_guid,
    (void *)gev_slen, (void *)gev_str, (void *)gev_astr, (void *)gev_blen, (void *)gev_blob, (void *)gev_ablob, gea_unk,
    (void *)gev_seti, (void *)gev_del, (void *)gev_delall, (void *)gev_su32, (void *)gev_su64, (void *)gev_sdbl, (void *)gev_sguid, (void *)gev_sstr, (void *)gev_sblob, (void *)gev_sunk,
    (void *)gev_lock, (void *)gev_lock, (void *)gev_cnt, (void *)gev_idx, (void *)gev_copy
};

static void test_mfengine_create_hostbox(void)
{
    IMFMediaEngineClassFactory *cf = NULL;
    HRESULT hr = CoCreateInstance(&L_CLSID_MFMediaEngineCF, NULL, CLSCTX_INPROC_SERVER, &L_IID_IMFMediaEngineCF, (void **)&cf);
    CHECK(hr == S_OK && cf, "create IMFMediaEngineClassFactory hr=0x%lx", (unsigned long)hr);
    if (!cf) return;

    DummyNotify dn = { { &g_dn_vtbl }, 1 };
    GuestEngineAttrs ga;
    memset(&ga, 0, sizeof ga);
    ga.iface.lpVtbl = &g_gea_vtbl;
    ga.refs = 1;
    ga.cb = &dn;

    IMFMediaEngine *eng = NULL;
    hr = IMFMediaEngineClassFactory_CreateInstance(cf, MF_MEDIA_ENGINE_AUDIOONLY, &ga.iface, &eng);
    CHECK(hr == S_OK && eng, "MediaEngine CreateInstance hr=0x%lx", (unsigned long)hr);
    CHECK(ga.u32_calls >= 2 && ga.unk_calls >= 1, "attrs called u32=%d unk=%d", ga.u32_calls, ga.unk_calls);
    CHECK(ga.bad_u32_out == 0 && ga.bad_u32_key == 0 && ga.bad_unk_key == 0 && ga.bad_unk_iid == 0 && ga.bad_u64_key == 0,
          "SIB-H17IB-1 mfengine bad u32_out=%d u32_key=%d unk_key=%d unk_iid=%d u64_key=%d",
          ga.bad_u32_out, ga.bad_u32_key, ga.bad_unk_key, ga.bad_unk_iid, ga.bad_u64_key);
    if (eng) {
        IMFMediaEngine_Shutdown(eng);
        IMFMediaEngine_Release(eng);
    }
    IMFMediaEngineClassFactory_Release(cf);
}

/* ============================================================================
 * 7. SIB-ALIM-16 (audio.cpp): WASAPI IAudioClient::Initialize >64 MiB ring buffer
 * ============================================================================ */
static void test_audio_ring_over_64m(void)
{
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&L_CLSID_MMDeviceEnum, NULL, CLSCTX_ALL, &L_IID_IMMDeviceEnum, (void **)&en);
    CHECK(hr == S_OK && en, "CoCreateInstance MMDeviceEnumerator hr=0x%lx", (unsigned long)hr);
    if (!en) return;
    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(hr == S_OK && dev, "GetDefaultAudioEndpoint hr=0x%lx", (unsigned long)hr);
    if (dev) {
        IAudioClient *ac = NULL;
        hr = IMMDevice_Activate(dev, &L_IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
        CHECK(hr == S_OK && ac, "Activate IAudioClient hr=0x%lx", (unsigned long)hr);
        if (ac) {
            WAVEFORMATEXTENSIBLE wf;
            memset(&wf, 0, sizeof wf);
            wf.Format.wFormatTag = WAVE_FORMAT_EXTENSIBLE;
            wf.Format.nChannels = 8;
            wf.Format.nSamplesPerSec = 192000;
            wf.Format.wBitsPerSample = 32;
            wf.Format.nBlockAlign = 32;
            wf.Format.nAvgBytesPerSec = 192000 * 32;
            wf.Format.cbSize = 22;
            wf.Samples.wValidBitsPerSample = 32;
            wf.dwChannelMask = 0x63F;
            wf.SubFormat = L_KSDATAFORMAT_IEEE_FLOAT;
            /* 12s * 192000 * 32 = 73,728,000 bytes (~70.3 MiB > 64 MiB) */
            hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0x80000000u /* AUTOCONVERTPCM */,
                                         120000000LL, 0, &wf.Format, NULL);
            CHECK(hr == S_OK, "SIB-ALIM-16 IAudioClient::Initialize >64 MiB ring hr=0x%lx", (unsigned long)hr);
            if (hr == S_OK) {
                UINT32 frames = 0;
                CHECK(IAudioClient_GetBufferSize(ac, &frames) == S_OK && frames == 12u * 192000u,
                      "GetBufferSize=%u want=%u", frames, 12u * 192000u);
            }
            IAudioClient_Release(ac);
        }
        IMMDevice_Release(dev);
    }
    IMMDeviceEnumerator_Release(en);
}

/* ============================================================================
 * 8. SIB-ALIM-16 & SIB-H17IB-8 (dsound.cpp): BufferConfig::Load (>16 MiB) & Save (guest-staged + SEH)
 * ============================================================================ */
struct ds_save_arg { IPersistStream *ps; IStream *stm; };
static void call_ds_save_seh(void *p)
{
    struct ds_save_arg *a = (struct ds_save_arg *)p;
    IPersistStream_Save(a->ps, a->stm, TRUE);
}

static void test_dsound_bufcfg_hostbox_and_17m(void)
{
    IPersistStream *ps = NULL;
    HRESULT hr = CoCreateInstance(&L_CLSID_DsBufCfg, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&ps);
    CHECK(hr == S_OK && ps, "create DirectSoundBufferConfig hr=0x%lx", (unsigned long)hr);
    if (!ps) return;

    const size_t sz17 = 17u << 20;
    BYTE *src_buf = (BYTE *)VirtualAlloc(NULL, sz17, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *dst_buf = (BYTE *)VirtualAlloc(NULL, sz17, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(src_buf && dst_buf, "VirtualAlloc 17 MiB x2");
    if (src_buf && dst_buf) {
        src_buf[0] = 0xDE;
        src_buf[sz17 / 2] = 0xAD;
        src_buf[sz17 - 1] = 0xBE;

        GuestCheckStream rstm = { { &g_gcs_vtbl }, 1, src_buf, sz17, sz17, 0, 0, 0, 0, 0, 0, 0 };
        hr = IPersistStream_Load(ps, &rstm.iface);
        CHECK(hr == S_OK, "SIB-ALIM-16 BufferConfig::Load 17 MiB hr=0x%lx", (unsigned long)hr);
        CHECK(rstm.read_calls > 0 && rstm.bad_read_ptr == 0,
              "BufferConfig::Load reads=%d bad_read=%d", rstm.read_calls, rstm.bad_read_ptr);

        if (hr == S_OK) {
            GuestCheckStream wstm = { { &g_gcs_vtbl }, 1, dst_buf, 0, sz17, 0, 0, 0, 0, 0, 0, 0 };
            hr = IPersistStream_Save(ps, &wstm.iface, TRUE);
            CHECK(hr == S_OK && wstm.len == sz17, "BufferConfig::Save 17 MiB hr=0x%lx len=%zu", (unsigned long)hr, wstm.len);
            CHECK(wstm.write_calls > 0 && wstm.bad_write_ptr == 0,
                  "SIB-H17IB-8 BufferConfig::Save writes=%d bad_write=%d", wstm.write_calls, wstm.bad_write_ptr);
            CHECK(dst_buf[0] == 0xDE && dst_buf[sz17 / 2] == 0xAD && dst_buf[sz17 - 1] == 0xBE,
                  "BufferConfig 17 MiB round-trip bytes match");

            /* SEH unwind inside Save::Write must not crash or deadlock */
            GuestCheckStream seh_stm = { { &g_gcs_vtbl }, 1, dst_buf, 0, sz17, 0, 0, 0, 0, 0, 1, 0 };
            struct ds_save_arg sa = { ps, &seh_stm.iface };
            struct seh_ctx ctx = { 0 };
            int caught = seh_call(call_ds_save_seh, &sa, &ctx);
            CHECK(caught && ctx.code == P132_SEH_CODE, "BufferConfig::Save SEH unwind caught=%d", caught);
            /* Object lock still usable after SEH unwind */
            ULARGE_INTEGER sz_out = {{ 0, 0 }};
            CHECK(IPersistStream_GetSizeMax(ps, &sz_out) == S_OK && sz_out.QuadPart == sz17,
                  "BufferConfig::GetSizeMax after SEH unwind");
        }
    }
    if (src_buf) VirtualFree(src_buf, 0, MEM_RELEASE);
    if (dst_buf) VirtualFree(dst_buf, 0, MEM_RELEASE);
    IPersistStream_Release(ps);
}

/* ============================================================================
 * 9. R1 Review Regression Tests (Findings 1-4):
 *    - R1-1: pv_read_chunked SEH unwind in PropVariantFromStream
 *    - R1-2: SourceReader::open guest-addr check for MF_SA_D3D11_BINDFLAGS & ASYNC_CALLBACK
 *    - R1-3: MFReadSequencerSegmentOffset & MFCreateTranscodeTopology guest-addr checks
 *    - R1-4: WavSourceReader::open SEH unwind in MFCreateSourceReaderFromByteStream
 * ============================================================================ */
struct pv_seh_arg { IStream *stm; };
static void call_pv_from_seh(void *p)
{
    struct pv_seh_arg *a = (struct pv_seh_arg *)p;
    PROPVARIANT out;
    memset(&out, 0, sizeof out);
    g_PvFromStream(a->stm, &out);
}

typedef struct {
    IMFAttributes iface;
    LONG refs;
    int qi_calls, u32_calls, u64_calls, guid_calls;
    int bad_qi_iid, bad_u32_key, bad_u32_out, bad_u64_key, bad_u64_out, bad_guid_key, bad_guid_out;
} R1GuestAttrs;

static HRESULT WINAPI r1a_qi(IMFAttributes *T, REFIID r, void **p)
{
    R1GuestAttrs *a = (R1GuestAttrs *)T;
    a->qi_calls++;
    if (!is_guest_addr(r)) a->bad_qi_iid++;
    if (!p) return E_POINTER; *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFAttributes)) {
        InterlockedIncrement(&a->refs); *p = T; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI r1a_ar(IMFAttributes *T) { return (ULONG)InterlockedIncrement(&((R1GuestAttrs *)T)->refs); }
static ULONG WINAPI r1a_rel(IMFAttributes *T) { return (ULONG)InterlockedDecrement(&((R1GuestAttrs *)T)->refs); }
static HRESULT WINAPI r1a_u32(IMFAttributes *T, REFGUID k, UINT32 *v)
{
    R1GuestAttrs *a = (R1GuestAttrs *)T;
    a->u32_calls++;
    if (!is_guest_addr(k)) a->bad_u32_key++;
    if (!is_guest_addr(v)) a->bad_u32_out++;
    *v = 77;
    return S_OK;
}
static HRESULT WINAPI r1a_u64(IMFAttributes *T, REFGUID k, UINT64 *v)
{
    R1GuestAttrs *a = (R1GuestAttrs *)T;
    a->u64_calls++;
    if (!is_guest_addr(k)) a->bad_u64_key++;
    if (!is_guest_addr(v)) a->bad_u64_out++;
    *v = 123456ULL;
    return S_OK;
}
static HRESULT WINAPI r1a_guid(IMFAttributes *T, REFGUID k, GUID *v)
{
    R1GuestAttrs *a = (R1GuestAttrs *)T;
    a->guid_calls++;
    if (!is_guest_addr(k)) a->bad_guid_key++;
    if (!is_guest_addr(v)) a->bad_guid_out++;
    *v = L_MFAudioFormat_PCM;
    return S_OK;
}
static IMFAttributesVtbl g_r1a_vtbl = {
    r1a_qi, r1a_ar, r1a_rel,
    (void *)gev_stub1, (void *)gev_stub_t, (void *)gev_cmpi, (void *)gev_cmp,
    r1a_u32, r1a_u64, (void *)gev_dbl, r1a_guid,
    (void *)gev_slen, (void *)gev_str, (void *)gev_astr, (void *)gev_blen, (void *)gev_blob, (void *)gev_ablob, (void *)gev_unk,
    (void *)gev_seti, (void *)gev_del, (void *)gev_delall, (void *)gev_su32, (void *)gev_su64, (void *)gev_sdbl, (void *)gev_sguid, (void *)gev_sstr, (void *)gev_sblob, (void *)gev_sunk,
    (void *)gev_lock, (void *)gev_lock, (void *)gev_cnt, (void *)gev_idx, (void *)gev_copy
};

typedef struct R1TransProf R1TransProf;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(R1TransProf *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(R1TransProf *);
    ULONG   (WINAPI *Release)(R1TransProf *);
    HRESULT (WINAPI *SetAudioAttributes)(R1TransProf *, IMFAttributes *);
    HRESULT (WINAPI *GetAudioAttributes)(R1TransProf *, IMFAttributes **);
    HRESULT (WINAPI *SetVideoAttributes)(R1TransProf *, IMFAttributes *);
    HRESULT (WINAPI *GetVideoAttributes)(R1TransProf *, IMFAttributes **);
    HRESULT (WINAPI *SetContainerAttributes)(R1TransProf *, IMFAttributes *);
    HRESULT (WINAPI *GetContainerAttributes)(R1TransProf *, IMFAttributes **);
} R1TransProfVtbl;
struct R1TransProf { const R1TransProfVtbl *lpVtbl; LONG refs; R1GuestAttrs *cont; };
static HRESULT WINAPI r1tp_qi(R1TransProf *T, REFIID r, void **p) { (void)r; *p = T; InterlockedIncrement(&T->refs); return S_OK; }
static ULONG WINAPI r1tp_ar(R1TransProf *T) { return (ULONG)InterlockedIncrement(&T->refs); }
static ULONG WINAPI r1tp_rel(R1TransProf *T) { return (ULONG)InterlockedDecrement(&T->refs); }
static HRESULT WINAPI r1tp_sa(R1TransProf *T, IMFAttributes *a) { (void)T; (void)a; return S_OK; }
static HRESULT WINAPI r1tp_ga(R1TransProf *T, IMFAttributes **a) { (void)T; *a = NULL; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI r1tp_gc(R1TransProf *T, IMFAttributes **a) { InterlockedIncrement(&T->cont->refs); *a = &T->cont->iface; return S_OK; }
static const R1TransProfVtbl g_r1tp_vtbl = { r1tp_qi, r1tp_ar, r1tp_rel, r1tp_sa, r1tp_ga, r1tp_sa, r1tp_ga, r1tp_sa, r1tp_gc };

typedef struct R1SehBs R1SehBs;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(R1SehBs *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(R1SehBs *);
    ULONG   (WINAPI *Release)(R1SehBs *);
    HRESULT (WINAPI *GetCapabilities)(R1SehBs *, DWORD *);
    HRESULT (WINAPI *GetLength)(R1SehBs *, QWORD *);
    HRESULT (WINAPI *SetLength)(R1SehBs *, QWORD);
    HRESULT (WINAPI *GetCurrentPosition)(R1SehBs *, QWORD *);
    HRESULT (WINAPI *SetCurrentPosition)(R1SehBs *, QWORD);
    HRESULT (WINAPI *IsEndOfStream)(R1SehBs *, BOOL *);
    HRESULT (WINAPI *Read)(R1SehBs *, BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginRead)(R1SehBs *, BYTE *, ULONG, IMFAsyncCallback *, IUnknown *);
    HRESULT (WINAPI *EndRead)(R1SehBs *, IMFAsyncResult *, ULONG *);
    HRESULT (WINAPI *Write)(R1SehBs *, const BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginWrite)(R1SehBs *, const BYTE *, ULONG, IMFAsyncCallback *, IUnknown *);
    HRESULT (WINAPI *EndWrite)(R1SehBs *, IMFAsyncResult *, ULONG *);
    HRESULT (WINAPI *Seek)(R1SehBs *, MFBYTESTREAM_SEEK_ORIGIN, LONGLONG, DWORD, QWORD *);
    HRESULT (WINAPI *Flush)(R1SehBs *);
    HRESULT (WINAPI *Close)(R1SehBs *);
} R1SehBsVtbl;
struct R1SehBs { const R1SehBsVtbl *lpVtbl; LONG refs; int reads; };
static HRESULT WINAPI r1bs_qi(R1SehBs *T, REFIID r, void **p) { (void)r; *p = T; InterlockedIncrement(&T->refs); return S_OK; }
static ULONG WINAPI r1bs_ar(R1SehBs *T) { return (ULONG)InterlockedIncrement(&T->refs); }
static ULONG WINAPI r1bs_rel(R1SehBs *T) { return (ULONG)InterlockedDecrement(&T->refs); }
static HRESULT WINAPI r1bs_caps(R1SehBs *T, DWORD *c) { (void)T; *c = 1; return S_OK; }
static HRESULT WINAPI r1bs_len(R1SehBs *T, QWORD *l) { (void)T; *l = 16384; return S_OK; }
static HRESULT WINAPI r1bs_slen(R1SehBs *T, QWORD l) { (void)T; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI r1bs_gpos(R1SehBs *T, QWORD *p) { (void)T; *p = 0; return S_OK; }
static HRESULT WINAPI r1bs_spos(R1SehBs *T, QWORD p) { (void)T; (void)p; return S_OK; }
static HRESULT WINAPI r1bs_eos(R1SehBs *T, BOOL *e) { (void)T; *e = FALSE; return S_OK; }
static HRESULT WINAPI r1bs_read(R1SehBs *T, BYTE *pb, ULONG cb, ULONG *got)
{
    T->reads++;
    if (T->reads == 1) {
        memset(pb, 0, cb);
        if (cb >= 12) { memcpy(pb, "RIFF", 4); memcpy(pb + 8, "WAVE", 4); }
        *got = cb;
        return S_OK;
    }
    RaiseException(P132_SEH_CODE, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI r1bs_br(R1SehBs *T, BYTE *b, ULONG c, IMFAsyncCallback *cb, IUnknown *u) { (void)T; (void)b; (void)c; (void)cb; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI r1bs_er(R1SehBs *T, IMFAsyncResult *r, ULONG *c) { (void)T; (void)r; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI r1bs_wr(R1SehBs *T, const BYTE *b, ULONG c, ULONG *w) { (void)T; (void)b; (void)c; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI r1bs_bwr(R1SehBs *T, const BYTE *b, ULONG c, IMFAsyncCallback *cb, IUnknown *u) { (void)T; (void)b; (void)c; (void)cb; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI r1bs_seek(R1SehBs *T, MFBYTESTREAM_SEEK_ORIGIN o, LONGLONG d, DWORD f, QWORD *p) { (void)T; (void)o; (void)d; (void)f; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI r1bs_ok(R1SehBs *T) { (void)T; return S_OK; }
static const R1SehBsVtbl g_r1bs_vtbl = {
    r1bs_qi, r1bs_ar, r1bs_rel, r1bs_caps, r1bs_len, r1bs_slen, r1bs_gpos, r1bs_spos, r1bs_eos,
    r1bs_read, r1bs_br, r1bs_er, r1bs_wr, r1bs_bwr, r1bs_er, r1bs_seek, r1bs_ok, r1bs_ok
};
struct bs_seh_arg { R1SehBs *bs; };
static void call_sr_bs_seh(void *p)
{
    struct bs_seh_arg *a = (struct bs_seh_arg *)p;
    IMFSourceReader *sr = NULL;
    g_MFCreateSRFromBs((IMFByteStream *)a->bs, NULL, &sr);
    if (sr) IMFSourceReader_Release(sr);
}

static void test_r1_review_regressions(void)
{
    /* R1-1: pv_read_chunked SEH unwind after >=1 chunk must not crash/leak */
    if (g_PvFromStream) {
        BYTE buf[16384];
        memset(buf, 0x55, sizeof buf);
        WORD hdr[2] = { VT_BLOB, 0 };
        DWORD cb = 12000;
        memcpy(buf, hdr, 4);
        memcpy(buf + 4, &cb, 4);
        /* reads 1=hdr(4), 2=cb(4), 3=chunk1(4096), 4=chunk2 -> raise SEH */
        GuestCheckStream st = { { &g_gcs_vtbl }, 1, buf, sizeof buf, sizeof buf, 0, 0, 0, 0, 0, 0, 4 };
        struct pv_seh_arg pa = { &st.iface };
        struct seh_ctx ctx = { 0 };
        int caught = seh_call(call_pv_from_seh, &pa, &ctx);
        CHECK(caught && ctx.code == P132_SEH_CODE && st.read_calls >= 4,
              "R1-1 pv_read_chunked SEH unwind caught=%d reads=%d", caught, st.read_calls);
    }

    /* R1-2: SourceReader::open guest-addr check on MF_SA_D3D11_BINDFLAGS & ASYNC_CALLBACK */
    if (g_MFCreateSRFromUrl) {
        WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tdir);
        GetTempFileNameW(tdir, L"r12", 0, tfile);
        HANDLE hf = CreateFileW(tfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD bw = 0;
            WriteFile(hf, "not_a_real_media_file", 21, &bw, NULL);
            CloseHandle(hf);
        }
        DummyNotify dn = { { &g_dn_vtbl }, 1 };
        GuestEngineAttrs ga;
        memset(&ga, 0, sizeof ga);
        ga.iface.lpVtbl = &g_gea_vtbl;
        ga.refs = 1;
        ga.cb = &dn;
        IMFSourceReader *sr = NULL;
        g_MFCreateSRFromUrl(tfile, &ga.iface, &sr);
        if (sr) IMFSourceReader_Release(sr);
        DeleteFileW(tfile);
        CHECK(ga.u32_calls >= 1 && ga.unk_calls >= 2,
              "R1-2 SourceReader::open attrs u32=%d unk=%d", ga.u32_calls, ga.unk_calls);
        CHECK(ga.bad_u32_key == 0 && ga.bad_u32_out == 0 && ga.bad_unk_key == 0 && ga.bad_unk_iid == 0,
              "R1-2 SourceReader::open bad u32_k=%d u32_o=%d unk_k=%d unk_i=%d",
              ga.bad_u32_key, ga.bad_u32_out, ga.bad_unk_key, ga.bad_unk_iid);
    }

    /* R1-3a: MFReadSequencerSegmentOffset guest-addr check on IID + attribute keys */
    if (g_MFReadSeqSegOff) {
        R1GuestAttrs ra;
        memset(&ra, 0, sizeof ra);
        ra.iface.lpVtbl = &g_r1a_vtbl;
        ra.refs = 1;
        PROPVARIANT pv;
        memset(&pv, 0, sizeof pv);
        pv.vt = VT_UNKNOWN;
        pv.punkVal = (IUnknown *)&ra.iface;
        DWORD sid = 0; LONGLONG off = 0;
        HRESULT hr = g_MFReadSeqSegOff(&pv, &sid, &off);
        CHECK(hr == S_OK && sid == 77 && off == 123456LL, "R1-3a MFReadSequencerSegmentOffset hr=0x%lx", (unsigned long)hr);
        CHECK(ra.qi_calls >= 1 && ra.u32_calls >= 1 && ra.u64_calls >= 1 &&
              ra.bad_qi_iid == 0 && ra.bad_u32_key == 0 && ra.bad_u32_out == 0 && ra.bad_u64_key == 0 && ra.bad_u64_out == 0,
              "R1-3a bad qi=%d u32=%d/%d u64=%d/%d",
              ra.bad_qi_iid, ra.bad_u32_key, ra.bad_u32_out, ra.bad_u64_key, ra.bad_u64_out);
    }

    /* R1-3b: MFCreateTranscodeTopology guest-addr check on MF_TRANSCODE_CONTAINERTYPE & &t->container */
    if (g_MFCreateTranscodeTopo) {
        R1GuestAttrs ca;
        memset(&ca, 0, sizeof ca);
        ca.iface.lpVtbl = &g_r1a_vtbl;
        ca.refs = 1;
        R1TransProf prof = { &g_r1tp_vtbl, 1, &ca };
        IMFTopology *topo = NULL;
        g_MFCreateTranscodeTopo((IMFMediaSource *)(uintptr_t)0x1, L"C:\\r1.mp4", &prof, &topo);
        if (topo) IMFTopology_Release(topo);
        /* Also invoke with valid mock source so container GetGUID runs */
        MockSource msrc = { { &g_msrc_vtbl }, 1, NULL, NULL, NULL };
        g_MFCreateTranscodeTopo(&msrc.iface, L"C:\\r1.mp4", &prof, &topo);
        if (topo) IMFTopology_Release(topo);
        CHECK(ca.guid_calls >= 1 && ca.bad_guid_key == 0 && ca.bad_guid_out == 0,
              "R1-3b MFCreateTranscodeTopology calls=%d bad_key=%d bad_out=%d",
              ca.guid_calls, ca.bad_guid_key, ca.bad_guid_out);
    }
}

int main(int argc, char **argv)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HMODULE mfplat = LoadLibraryW(L"mfplat.dll");
    HMODULE mf     = LoadLibraryW(L"mf.dll");
    HMODULE mfrw   = LoadLibraryW(L"mfreadwrite.dll");
    CHECK(mfplat && mf && mfrw, "LoadLibrary mfplat/mf/mfreadwrite");
    if (!mfplat || !mf || !mfrw) return 1;

    pMFStartup_t  pStartup  = (pMFStartup_t)GetProcAddress(mfplat, "MFStartup");
    pMFShutdown_t pShutdown = (pMFShutdown_t)GetProcAddress(mfplat, "MFShutdown");
    CHECK(pStartup && pStartup(MF_VERSION, 0) == S_OK, "MFStartup");

    if (argc >= 2 && strcmp(argv[1], "--wav-seh") == 0) {
        g_MFCreateSRFromBs = (pMFCreateSRFromBs_t)GetProcAddress(mfrw, "MFCreateSourceReaderFromByteStream");
        int ok = 0;
        if (g_MFCreateSRFromBs) {
            R1SehBs bs = { &g_r1bs_vtbl, 1, 0 };
            struct bs_seh_arg ba = { &bs };
            struct seh_ctx ctx = { 0 };
            int caught = seh_call(call_sr_bs_seh, &ba, &ctx);
            ok = (caught && ctx.code == P132_SEH_CODE && bs.reads >= 2);
            CHECK(ok, "R1-4 WavSourceReader SEH unwind caught=%d reads=%d", caught, bs.reads);
        }
        if (pShutdown) pShutdown();
        CoUninitialize();
        return ok ? 0 : 2;
    }

    g_MFCreateMediaType    = (pMFCreateMediaType_t)GetProcAddress(mfplat, "MFCreateMediaType");
    g_MFCreateWfx          = (pMFCreateWfx_t)GetProcAddress(mfplat, "MFCreateWaveFormatExFromMFMediaType");
    g_MFCreateAttributes   = (pMFCreateAttributes_t)GetProcAddress(mfplat, "MFCreateAttributes");
    g_MFCreateSample       = (pMFCreateSample_t)GetProcAddress(mfplat, "MFCreateSample");
    g_MFCreateMemoryBuffer = (pMFCreateMemoryBuffer_t)GetProcAddress(mfplat, "MFCreateMemoryBuffer");
    g_MFSerAttrs           = (pMFSerAttrs_t)GetProcAddress(mfplat, "MFSerializeAttributesToStream");
    g_MFDeserAttrs         = (pMFDeserAttrs_t)GetProcAddress(mfplat, "MFDeserializeAttributesFromStream");
    g_MFSerEvent           = (pMFSerEvent_t)GetProcAddress(mfplat, "MFSerializeEvent");
    g_CopyPropStore        = (pCopyPropStore_t)GetProcAddress(mf, "CopyPropertyStore");
    g_MergePropStore       = (pCopyPropStore_t)GetProcAddress(mf, "MergePropertyStore");
    g_PvToStream           = (pPvToStream_t)GetProcAddress(mfplat, "PropVariantToStream");
    g_PvFromStream         = (pPvFromStream_t)GetProcAddress(mfplat, "PropVariantFromStream");
    g_CreatePv             = (pCreatePv_t)GetProcAddress(mfplat, "CreatePropVariant");
    g_AppendPv             = (pAppendPv_t)GetProcAddress(mf, "AppendPropVariant");
    g_ExtractPv            = (pExtractPv_t)GetProcAddress(mf, "ExtractPropVariant");
    g_DestroyPv            = (pDestroyPv_t)GetProcAddress(mfplat, "DestroyPropVariant");
    g_MFCreateSRFromSource = (pMFCreateSRFromSource_t)GetProcAddress(mfrw, "MFCreateSourceReaderFromMediaSource");
    g_MFCreateSRFromUrl    = (pMFCreateSRFromUrl_t)GetProcAddress(mfrw, "MFCreateSourceReaderFromURL");
    g_MFCreateSRFromBs     = (pMFCreateSRFromBs_t)GetProcAddress(mfrw, "MFCreateSourceReaderFromByteStream");
    g_MFCreateStreamDesc   = (pMFCreateStreamDesc_t)GetProcAddress(mfplat, "MFCreateStreamDescriptor");
    g_MFCreatePresDesc     = (pMFCreatePresDesc_t)GetProcAddress(mfplat, "MFCreatePresentationDescriptor");
    g_MFReadSeqSegOff      = (pMFReadSeqSegOff_t)GetProcAddress(mf, "MFReadSequencerSegmentOffset");
    g_MFCreateTranscodeTopo= (pMFCreateTranscodeTopo_t)GetProcAddress(mf, "MFCreateTranscodeTopology");

    test_h17c6_wfx_subtypes();
    test_mfplat_ser_attrs_over_64m();
    test_mf_ext_hostbox_and_limits();
    test_mftransform_dxgi_hostbox();
    test_mfreader_dxgi_hostbox(mfplat);
    test_mfengine_create_hostbox();
    test_audio_ring_over_64m();
    test_dsound_bufcfg_hostbox_and_17m();
    test_r1_review_regressions();

    if (pShutdown) pShutdown();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_P132_MFAUD_1440 FAILED (%ld failed, %ld passed)\n", (long)g_fail, (long)g_pass);
        return 1;
    }
    printf("TEST_P132_MFAUD_1440 OK (%ld checks)\n", (long)g_pass);
    return 0;
}
