/*
 * Focused dual-arch regression tests for Bug Hunt 32 wave w1440-h32-p0-mf-wmv:
 *   1. H32-AV-01 [P0] (mf_ext_asf.cpp): ContentInfo::ParseHeader pins `this` across
 *      guest IMFMediaBuffer::Lock/Unlock AppCalls; GetHeaderSize/GenerateHeader probe
 *      `size` and guard buf->Lock with CallRefs on SEH unwind; Multiplexer::ProcessSample
 *      pins `this` and heap-boxes ExtractWork across guest IMFSample AppCalls.
 *   2. H32-AV-06 [P1] (mf_ext_asf.cpp, mf_ext.cpp, p2_launcher_ui_classes.cpp):
 *      SEH unwind inside guest IMFSample::GetBlobSize, TranscodeSinkActivate byte-stream
 *      ActivateObject, and NameSpaceTreeControl OnItemDeleted (RemoveRoot/RemoveAllRoots)
 *      must unwind cleanly without leaking stack STL or crashing.
 *   3. H32-AV-07 [P1] (wmvcore.cpp, p2_launcher_ui_classes.cpp):
 *      IWMStreamPrioritization::SetPriorityRecords/GetPriorityRecords OOM-safe copy &
 *      invalid-pointer rejection; UIAnimationManager2::CreateAnimationVectorVariable &
 *      GetVectorValue/GetVectorCurve validation & OOM-safe paths.
 *   4. H32-UNIFY-03 [P1] (xmllite.cpp, dnsapi.cpp):
 *      OOM-guarded guest string reads in IXmlWriter and DnsValidateName_W/DnsQuery_W
 *      plus unmapped pointer rejection.
 *   5. H32-UNIFY-04 [P1] (webservices_channel.cpp):
 *      WritePin at_end=true UnwindUndo releases ch->onWire[WRITE] on TerminateThread
 *      during HTTP keep-alive idle-close retry resend, preventing permanent channel deadlock.
 *   6. H32-SC-09 [P2] (wmvcore.cpp, mfformat.cpp, setupapi_inf.cpp):
 *      Uncapped (>1 MiB) WMVCore media type format, uncapped (>16 MiB) WaveFormatEx in
 *      MFInitMediaTypeFromAMMediaType, uncapped (>64 MiB) MFVIDEOFORMAT in
 *      MFCreateMediaTypeFromRepresentation, and uncapped (>64 MiB) ReadAsciiOrUnicodeTextFile.
 *   7. H32-SC-13 [P3] (setupapi_inf.cpp):
 *      O(1) tail-pointer append_inf across many SetupOpenAppendInfFileW appends.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <shobjidl.h>
#include <mfapi.h>
#include <mfidl.h>
#include <wmcontainer.h>
#include <wmsdk.h>
#include <xmllite.h>
#include <windns.h>
#include <setupapi.h>
#include <webservices.h>
#include <math.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define TEST_EXC_CODE 0xE0003240u

/* ---- Dual-arch SEH harness ---- */
struct seh_node { volatile LONG asked; DWORD code; };
#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static void *g_noaccess_page;
static void *g_ro_page;

/* ===================================================================== 1. MF ASF (H32-AV-01 P0 & H32-AV-06 P1) */

/* Minimal valid ASF Header Object + Data Object header built via ContentInfo::GenerateHeader */
static BYTE *g_asf_hdr_bytes;
static DWORD g_asf_hdr_len;

typedef struct GuestMediaBuf {
    IMFMediaBuffer iface;
    LONG refs;
    BYTE *data;
    DWORD max_len;
    DWORD cur_len;
    IUnknown *release_on_lock;
    int throw_on_unlock;
    int throw_on_setlen;
    volatile LONG lock_calls;
    volatile LONG unlock_calls;
} GuestMediaBuf;

static HRESULT WINAPI gmb_qi(IMFMediaBuffer *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaBuffer)) {
        InterlockedIncrement(&((GuestMediaBuf *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gmb_addref(IMFMediaBuffer *This) { return (ULONG)InterlockedIncrement(&((GuestMediaBuf *)This)->refs); }
static ULONG WINAPI gmb_release(IMFMediaBuffer *This) { return (ULONG)InterlockedDecrement(&((GuestMediaBuf *)This)->refs); }
static HRESULT WINAPI gmb_lock(IMFMediaBuffer *This, BYTE **ppbuf, DWORD *pmax, DWORD *pcur)
{
    GuestMediaBuf *b = (GuestMediaBuf *)This;
    InterlockedIncrement(&b->lock_calls);
    if (b->release_on_lock) {
        IUnknown *u = b->release_on_lock;
        b->release_on_lock = NULL;
        IUnknown_Release(u);
    }
    if (ppbuf) *ppbuf = b->data;
    if (pmax) *pmax = b->max_len;
    if (pcur) *pcur = b->cur_len;
    return S_OK;
}
static HRESULT WINAPI gmb_unlock(IMFMediaBuffer *This)
{
    GuestMediaBuf *b = (GuestMediaBuf *)This;
    InterlockedIncrement(&b->unlock_calls);
    if (b->throw_on_unlock) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI gmb_getcur(IMFMediaBuffer *This, DWORD *p) { *p = ((GuestMediaBuf *)This)->cur_len; return S_OK; }
static HRESULT WINAPI gmb_setcur(IMFMediaBuffer *This, DWORD n)
{
    GuestMediaBuf *b = (GuestMediaBuf *)This;
    b->cur_len = n;
    if (b->throw_on_setlen) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI gmb_getmax(IMFMediaBuffer *This, DWORD *p) { *p = ((GuestMediaBuf *)This)->max_len; return S_OK; }
static IMFMediaBufferVtbl g_gmb_vtbl = {
    gmb_qi, gmb_addref, gmb_release, gmb_lock, gmb_unlock, gmb_getcur, gmb_setcur, gmb_getmax
};

/* Custom IMFSample for Multiplexer::ProcessSample pin & SEH unwind */
typedef struct GuestSample {
    IMFSample iface;
    LONG refs;
    IUnknown *release_on_time;
    int throw_on_blobsize;
    IMFMediaBuffer *buf;
} GuestSample;

static HRESULT WINAPI gs_qi(IMFSample *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAttributes) || IsEqualIID(riid, &IID_IMFSample)) {
        InterlockedIncrement(&((GuestSample *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gs_addref(IMFSample *This) { return (ULONG)InterlockedIncrement(&((GuestSample *)This)->refs); }
static ULONG WINAPI gs_release(IMFSample *This) { return (ULONG)InterlockedDecrement(&((GuestSample *)This)->refs); }
static HRESULT WINAPI gs_e_notimpl(void) { return E_NOTIMPL; }
static HRESULT WINAPI gs_get_u32(IMFSample *This, REFGUID k, UINT32 *v) { (void)This; (void)k; if (v) *v = 1; return S_OK; }
static HRESULT WINAPI gs_get_blobsize(IMFSample *This, REFGUID k, UINT32 *sz)
{
    (void)k;
    GuestSample *s = (GuestSample *)This;
    if (s->throw_on_blobsize) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (sz) *sz = 0;
    return (HRESULT)0xC00D36E6u; /* MF_E_ATTRIBUTENOTFOUND */
}
static HRESULT WINAPI gs_get_time(IMFSample *This, LONGLONG *t)
{
    GuestSample *s = (GuestSample *)This;
    if (s->release_on_time) {
        IUnknown *u = s->release_on_time;
        s->release_on_time = NULL;
        IUnknown_Release(u);
    }
    if (t) *t = 10000;
    return S_OK;
}
static HRESULT WINAPI gs_get_dur(IMFSample *This, LONGLONG *d) { (void)This; if (d) *d = 10000; return S_OK; }
static HRESULT WINAPI gs_to_contig(IMFSample *This, IMFMediaBuffer **out)
{
    GuestSample *s = (GuestSample *)This;
    IMFMediaBuffer_AddRef(s->buf);
    *out = s->buf;
    return S_OK;
}

static IMFSampleVtbl g_gs_vtbl;
static void init_gs_vtbl(void)
{
    void **p = (void **)&g_gs_vtbl;
    for (size_t i = 0; i < sizeof(g_gs_vtbl) / sizeof(void *); i++) p[i] = (void *)gs_e_notimpl;
    g_gs_vtbl.QueryInterface = gs_qi;
    g_gs_vtbl.AddRef = gs_addref;
    g_gs_vtbl.Release = gs_release;
    g_gs_vtbl.GetUINT32 = gs_get_u32;
    g_gs_vtbl.GetBlobSize = gs_get_blobsize;
    g_gs_vtbl.GetSampleTime = gs_get_time;
    g_gs_vtbl.GetSampleDuration = gs_get_dur;
    g_gs_vtbl.ConvertToContiguousBuffer = gs_to_contig;
}

struct asf_seh_ctx {
    IMFASFContentInfo *ci;
    IMFASFMultiplexer *mux;
    IMFMediaBuffer *buf;
    IMFSample *sample;
    int which;
};
static void asf_seh_runner(void *p)
{
    struct asf_seh_ctx *c = (struct asf_seh_ctx *)p;
    DWORD sz = 0;
    if (c->which == 0) IMFASFContentInfo_GenerateHeader(c->ci, c->buf, &sz);
    else if (c->which == 1) IMFASFMultiplexer_ProcessSample(c->mux, 1, c->sample, 0);
}

static void test_mf_asf(void)
{
    HMODULE hmf = LoadLibraryA("mf.dll");
    HMODULE hmfplat = LoadLibraryA("mfplat.dll");
    CHECK(hmf && hmfplat, "load mf.dll/mfplat.dll");
    if (!hmf || !hmfplat) return;

    HRESULT (WINAPI *pMFStartup)(ULONG, DWORD) = (void *)GetProcAddress(hmfplat, "MFStartup");
    HRESULT (WINAPI *pMFCreateMediaType)(IMFMediaType **) = (void *)GetProcAddress(hmfplat, "MFCreateMediaType");
    HRESULT (WINAPI *pMFCreateMemoryBuffer)(DWORD, IMFMediaBuffer **) = (void *)GetProcAddress(hmfplat, "MFCreateMemoryBuffer");
    HRESULT (WINAPI *pMFCreateASFContentInfo)(IMFASFContentInfo **) = (void *)GetProcAddress(hmf, "MFCreateASFContentInfo");
    HRESULT (WINAPI *pMFCreateASFProfile)(IMFASFProfile **) = (void *)GetProcAddress(hmf, "MFCreateASFProfile");
    HRESULT (WINAPI *pMFCreateASFMultiplexer)(IMFASFMultiplexer **) = (void *)GetProcAddress(hmf, "MFCreateASFMultiplexer");
    CHECK(pMFStartup && pMFCreateMediaType && pMFCreateMemoryBuffer &&
          pMFCreateASFContentInfo && pMFCreateASFProfile && pMFCreateASFMultiplexer, "resolve MF exports");
    if (!pMFStartup || !pMFCreateASFContentInfo || !pMFCreateASFProfile || !pMFCreateASFMultiplexer) return;

    pMFStartup(MF_VERSION, 0);

    /* Build a valid ASF ContentInfo with 1 audio stream + 1 payload extension */
    IMFASFContentInfo *ci0 = NULL;
    IMFASFProfile *prof = NULL;
    IMFMediaType *mt = NULL;
    IMFASFStreamConfig *sc = NULL;
    CHECK(SUCCEEDED(pMFCreateASFContentInfo(&ci0)) && ci0, "MFCreateASFContentInfo");
    CHECK(SUCCEEDED(pMFCreateASFProfile(&prof)) && prof, "MFCreateASFProfile");
    CHECK(SUCCEEDED(pMFCreateMediaType(&mt)) && mt, "MFCreateMediaType");
    if (mt && prof && ci0) {
        IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 1);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 8000);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 2);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16000);
        CHECK(SUCCEEDED(IMFASFProfile_CreateStream(prof, mt, &sc)) && sc, "CreateStream");
        if (sc) {
            IMFASFStreamConfig_SetStreamNumber(sc, 1);
            GUID ext_id = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
            IMFASFStreamConfig_AddPayloadExtension(sc, ext_id, 4, NULL, 0);
            CHECK(SUCCEEDED(IMFASFProfile_SetStream(prof, sc)), "SetStream");
            IMFASFStreamConfig_Release(sc);
        }
        CHECK(SUCCEEDED(IMFASFContentInfo_SetProfile(ci0, prof)), "SetProfile");

        /* Probe size on read-only & noaccess pages */
        HRESULT hr = IMFASFContentInfo_GenerateHeader(ci0, NULL, (DWORD *)g_ro_page);
        CHECK(hr == E_POINTER, "GenerateHeader RO size = 0x%08lX", (unsigned long)hr);
        hr = IMFASFContentInfo_GenerateHeader(ci0, NULL, (DWORD *)g_noaccess_page);
        CHECK(hr == E_POINTER, "GenerateHeader NOACCESS size = 0x%08lX", (unsigned long)hr);

        DWORD hsz = 0;
        CHECK(SUCCEEDED(IMFASFContentInfo_GenerateHeader(ci0, NULL, &hsz)) && hsz > 50, "GenerateHeader query sz=%lu", (unsigned long)hsz);
        g_asf_hdr_bytes = (BYTE *)calloc(1, hsz + 64);
        g_asf_hdr_len = hsz;

        IMFMediaBuffer *mb = NULL;
        CHECK(SUCCEEDED(pMFCreateMemoryBuffer(hsz, &mb)) && mb, "MFCreateMemoryBuffer");
        if (mb) {
            CHECK(SUCCEEDED(IMFASFContentInfo_GenerateHeader(ci0, mb, &hsz)), "GenerateHeader fill");
            BYTE *p = NULL; DWORD mx = 0, cur = 0;
            if (SUCCEEDED(IMFMediaBuffer_Lock(mb, &p, &mx, &cur))) {
                memcpy(g_asf_hdr_bytes, p, cur);
                g_asf_hdr_len = cur;
                IMFMediaBuffer_Unlock(mb);
            }
            /* GetHeaderSize with RO/NOACCESS size ptr */
            hr = IMFASFContentInfo_GetHeaderSize(ci0, mb, (QWORD *)g_ro_page);
            CHECK(hr == E_POINTER, "GetHeaderSize RO size = 0x%08lX", (unsigned long)hr);
            hr = IMFASFContentInfo_GetHeaderSize(ci0, mb, (QWORD *)g_noaccess_page);
            CHECK(hr == E_POINTER, "GetHeaderSize NOACCESS size = 0x%08lX", (unsigned long)hr);
            QWORD qsz = 0;
            CHECK(SUCCEEDED(IMFASFContentInfo_GetHeaderSize(ci0, mb, &qsz)) && qsz == g_asf_hdr_len,
                  "GetHeaderSize ok (%llu vs %lu)", (unsigned long long)qsz, (unsigned long)g_asf_hdr_len);
            IMFMediaBuffer_Release(mb);
        }

        /* H32-AV-01 [P0]: ParseHeader self-pin when guest buf->Lock drops caller's last ref on ci */
        IMFASFContentInfo *ci_pin = NULL;
        CHECK(SUCCEEDED(pMFCreateASFContentInfo(&ci_pin)) && ci_pin, "MFCreateASFContentInfo (pin)");
        if (ci_pin) {
            GuestMediaBuf gb;
            memset(&gb, 0, sizeof gb);
            gb.iface.lpVtbl = &g_gmb_vtbl;
            gb.refs = 1;
            gb.data = g_asf_hdr_bytes;
            gb.max_len = g_asf_hdr_len;
            gb.cur_len = g_asf_hdr_len;
            gb.release_on_lock = (IUnknown *)ci_pin; /* drops last external ref inside Lock()! */
            hr = IMFASFContentInfo_ParseHeader(ci_pin, &gb.iface, 0);
            CHECK(SUCCEEDED(hr) && gb.lock_calls == 1 && gb.unlock_calls == 1 && gb.release_on_lock == NULL,
                  "H32-AV-01 ParseHeader self-pin (hr=0x%08lX lock=%ld unlock=%ld)",
                  (unsigned long)hr, (long)gb.lock_calls, (long)gb.unlock_calls);
        }

        /* GenerateHeader with SEH inside SetCurrentLength must have already unlocked buf */
        {
            GuestMediaBuf gb;
            memset(&gb, 0, sizeof gb);
            gb.iface.lpVtbl = &g_gmb_vtbl;
            gb.refs = 1;
            BYTE *tmp = (BYTE *)calloc(1, g_asf_hdr_len + 64);
            gb.data = tmp;
            gb.max_len = g_asf_hdr_len + 64;
            gb.throw_on_setlen = 1;
            struct asf_seh_ctx ctx = { ci0, NULL, &gb.iface, NULL, 0 };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(asf_seh_runner, &ctx, &sn);
            CHECK(caught && sn.code == TEST_EXC_CODE && gb.lock_calls == 1 && gb.unlock_calls == 1,
                  "GenerateHeader SEH unlock balance (caught=%d lock=%ld unlock=%ld)",
                  caught, (long)gb.lock_calls, (long)gb.unlock_calls);
            free(tmp);
        }

        /* Multiplexer::ProcessSample self-pin + H32-AV-06 SEH unwind in GetBlobSize */
        init_gs_vtbl();
        {
            IMFASFMultiplexer *mux = NULL;
            CHECK(SUCCEEDED(pMFCreateASFMultiplexer(&mux)) && mux, "MFCreateASFMultiplexer (pin)");
            if (mux) {
                CHECK(SUCCEEDED(IMFASFMultiplexer_Initialize(mux, ci0)), "Mux Initialize");
                BYTE payload[64];
                memset(payload, 0x5A, sizeof payload);
                GuestMediaBuf gb;
                memset(&gb, 0, sizeof gb);
                gb.iface.lpVtbl = &g_gmb_vtbl;
                gb.refs = 1;
                gb.data = payload;
                gb.max_len = sizeof payload;
                gb.cur_len = sizeof payload;
                GuestSample gs;
                memset(&gs, 0, sizeof gs);
                gs.iface.lpVtbl = &g_gs_vtbl;
                gs.refs = 1;
                gs.buf = &gb.iface;
                gs.release_on_time = (IUnknown *)mux; /* drops last external ref inside GetSampleTime! */
                hr = IMFASFMultiplexer_ProcessSample(mux, 1, &gs.iface, 0);
                CHECK(SUCCEEDED(hr) && gs.release_on_time == NULL && gb.unlock_calls == 1,
                      "ProcessSample self-pin (hr=0x%08lX unlock=%ld)", (unsigned long)hr, (long)gb.unlock_calls);
            }
        }
        {
            IMFASFMultiplexer *mux = NULL;
            CHECK(SUCCEEDED(pMFCreateASFMultiplexer(&mux)) && mux, "MFCreateASFMultiplexer (SEH)");
            if (mux) {
                CHECK(SUCCEEDED(IMFASFMultiplexer_Initialize(mux, ci0)), "Mux Initialize SEH");
                BYTE payload[32] = { 0 };
                GuestMediaBuf gb;
                memset(&gb, 0, sizeof gb);
                gb.iface.lpVtbl = &g_gmb_vtbl;
                gb.refs = 1;
                gb.data = payload;
                gb.max_len = sizeof payload;
                gb.cur_len = sizeof payload;
                GuestSample gs;
                memset(&gs, 0, sizeof gs);
                gs.iface.lpVtbl = &g_gs_vtbl;
                gs.refs = 1;
                gs.buf = &gb.iface;
                gs.throw_on_blobsize = 1;
                struct asf_seh_ctx ctx = { NULL, mux, NULL, &gs.iface, 1 };
                struct seh_node sn = { 0, 0 };
                int caught = seh_call(asf_seh_runner, &ctx, &sn);
                CHECK(caught && sn.code == TEST_EXC_CODE, "H32-AV-06 ProcessSample GetBlobSize SEH unwind (caught=%d)", caught);
                IMFASFMultiplexer_Release(mux);
            }
        }
    }
    if (mt) IMFMediaType_Release(mt);
    if (prof) IMFASFProfile_Release(prof);
    if (ci0) IMFASFContentInfo_Release(ci0);
    free(g_asf_hdr_bytes);
}

/* ===================================================================== 2. MF Ext TranscodeSinkActivate SEH (H32-AV-06) */

typedef struct ThrowActivate {
    IMFActivate iface;
    LONG refs;
} ThrowActivate;

static HRESULT WINAPI ta_qi(IMFActivate *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAttributes) || IsEqualIID(riid, &IID_IMFActivate)) {
        InterlockedIncrement(&((ThrowActivate *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ta_addref(IMFActivate *This) { return (ULONG)InterlockedIncrement(&((ThrowActivate *)This)->refs); }
static ULONG WINAPI ta_release(IMFActivate *This) { return (ULONG)InterlockedDecrement(&((ThrowActivate *)This)->refs); }
static HRESULT WINAPI ta_activate(IMFActivate *This, REFIID riid, void **ppv)
{
    (void)This; (void)riid; (void)ppv;
    RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI ta_shutdown(IMFActivate *This) { (void)This; return S_OK; }
static HRESULT WINAPI ta_detach(IMFActivate *This) { (void)This; return S_OK; }

static IMFActivateVtbl g_ta_vtbl;
static void transcode_seh_runner(void *p)
{
    IMFActivate *act = (IMFActivate *)p;
    void *sink = NULL;
    IMFActivate_ActivateObject(act, &IID_IMFMediaSink, &sink);
}

static const GUID IID_IMFTranscodeSinkInfoProvider_t = { 0x8cffcd2e, 0x5a03, 0x4a3a, { 0xaf, 0xf7, 0xed, 0xcd, 0x10, 0x7c, 0x62, 0x0e } };
typedef struct IMFTsp_t IMFTsp_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFTsp_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IMFTsp_t *);
    ULONG (WINAPI *Release)(IMFTsp_t *);
    HRESULT (WINAPI *SetOutputFile)(IMFTsp_t *, const WCHAR *);
    HRESULT (WINAPI *SetOutputByteStream)(IMFTsp_t *, IMFActivate *);
    HRESULT (WINAPI *SetProfile)(IMFTsp_t *, IUnknown *);
    HRESULT (WINAPI *GetSinkInfo)(IMFTsp_t *, void *);
} IMFTsp_vtbl;
struct IMFTsp_t { const IMFTsp_vtbl *lpVtbl; };

typedef struct IMFTp_t IMFTp_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFTp_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IMFTp_t *);
    ULONG (WINAPI *Release)(IMFTp_t *);
    HRESULT (WINAPI *SetAudioAttributes)(IMFTp_t *, IMFAttributes *);
    HRESULT (WINAPI *GetAudioAttributes)(IMFTp_t *, IMFAttributes **);
    HRESULT (WINAPI *SetVideoAttributes)(IMFTp_t *, IMFAttributes *);
    HRESULT (WINAPI *GetVideoAttributes)(IMFTp_t *, IMFAttributes **);
    HRESULT (WINAPI *SetContainerAttributes)(IMFTp_t *, IMFAttributes *);
    HRESULT (WINAPI *GetContainerAttributes)(IMFTp_t *, IMFAttributes **);
} IMFTp_vtbl;
struct IMFTp_t { const IMFTp_vtbl *lpVtbl; };

static void test_mf_ext_transcode(void)
{
    HMODULE hmf = LoadLibraryA("mf.dll");
    HMODULE hmfplat = LoadLibraryA("mfplat.dll");
    if (!hmf || !hmfplat) return;
    HRESULT (WINAPI *pCreateTSA)(IMFActivate **) = (void *)GetProcAddress(hmf, "MFCreateTranscodeSinkActivate");
    HRESULT (WINAPI *pCreateTP)(IMFTp_t **) = (void *)GetProcAddress(hmf, "MFCreateTranscodeProfile");
    HRESULT (WINAPI *pCreateAttrs)(IMFAttributes **, UINT32) = (void *)GetProcAddress(hmfplat, "MFCreateAttributes");
    if (!pCreateTSA || !pCreateTP || !pCreateAttrs) { CHECK(0, "resolve MFCreateTranscodeSinkActivate"); return; }

    void **p = (void **)&g_ta_vtbl;
    for (size_t i = 0; i < sizeof(g_ta_vtbl) / sizeof(void *); i++) p[i] = (void *)gs_e_notimpl;
    g_ta_vtbl.QueryInterface = ta_qi;
    g_ta_vtbl.AddRef = ta_addref;
    g_ta_vtbl.Release = ta_release;
    g_ta_vtbl.ActivateObject = ta_activate;
    g_ta_vtbl.ShutdownObject = ta_shutdown;
    g_ta_vtbl.DetachObject = ta_detach;

    IMFActivate *tsa = NULL;
    IMFTp_t *tp = NULL;
    IMFAttributes *ca = NULL, *aa = NULL;
    CHECK(SUCCEEDED(pCreateTSA(&tsa)) && tsa, "MFCreateTranscodeSinkActivate");
    CHECK(SUCCEEDED(pCreateTP(&tp)) && tp, "MFCreateTranscodeProfile");
    CHECK(SUCCEEDED(pCreateAttrs(&ca, 2)) && ca, "MFCreateAttributes container");
    CHECK(SUCCEEDED(pCreateAttrs(&aa, 4)) && aa, "MFCreateAttributes audio");
    if (tsa && tp && ca && aa) {
        static const GUID k_ct = { 0x150ff23f, 0x4abc, 0x478b, { 0xac, 0x4f, 0xe1, 0x91, 0x6f, 0xba, 0x1c, 0xca } };
        static const GUID k_asf = { 0x430f6f6e, 0xb6bf, 0x4fc1, { 0xa0, 0xbd, 0x9e, 0xe4, 0x6e, 0xee, 0x2a, 0xfb } };
        IMFAttributes_SetGUID(ca, &k_ct, &k_asf);
        IMFAttributes_SetGUID(aa, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
        IMFAttributes_SetUINT32(aa, &MF_MT_AUDIO_NUM_CHANNELS, 1);
        IMFAttributes_SetUINT32(aa, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 8000);
        IMFAttributes_SetUINT32(aa, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        tp->lpVtbl->SetContainerAttributes(tp, ca);
        tp->lpVtbl->SetAudioAttributes(tp, aa);
        IMFTsp_t *prov = NULL;
        HRESULT hr = IMFActivate_QueryInterface(tsa, &IID_IMFTranscodeSinkInfoProvider_t, (void **)&prov);
        CHECK(SUCCEEDED(hr) && prov, "QI IMFTranscodeSinkInfoProvider");
        if (prov) {
            ThrowActivate ta;
            memset(&ta, 0, sizeof ta);
            ta.iface.lpVtbl = &g_ta_vtbl;
            ta.refs = 1;
            prov->lpVtbl->SetProfile(prov, (IUnknown *)tp);
            prov->lpVtbl->SetOutputFile(prov, L"C:\\temp\\h32_test_path.asf");
            prov->lpVtbl->SetOutputByteStream(prov, &ta.iface);
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(transcode_seh_runner, tsa, &sn);
            CHECK(caught && sn.code == TEST_EXC_CODE, "H32-AV-06 TranscodeSinkActivate SEH unwind (caught=%d)", caught);
            prov->lpVtbl->Release(prov);
        }
    }
    if (aa) IMFAttributes_Release(aa);
    if (ca) IMFAttributes_Release(ca);
    if (tp) tp->lpVtbl->Release(tp);
    if (tsa) IMFActivate_Release(tsa);
}

/* ===================================================================== 3. WMVCore (H32-AV-07 & H32-SC-09) */

static void test_wmvcore(void)
{
    HMODULE hwmv = LoadLibraryA("wmvcore.dll");
    CHECK(hwmv != NULL, "load wmvcore.dll");
    if (!hwmv) return;

    HRESULT (WINAPI *pWMCreateProfileManager)(IWMProfileManager **) = (void *)GetProcAddress(hwmv, "WMCreateProfileManager");
    CHECK(pWMCreateProfileManager != NULL, "resolve WMCreateProfileManager");
    if (!pWMCreateProfileManager) return;

    IWMProfileManager *pm = NULL;
    IWMProfile *prof = NULL;
    IWMProfile3 *prof3 = NULL;
    CHECK(SUCCEEDED(pWMCreateProfileManager(&pm)) && pm, "WMCreateProfileManager");
    if (!pm) return;
    CHECK(SUCCEEDED(IWMProfileManager_CreateEmptyProfile(pm, WMT_VER_9_0, &prof)) && prof, "CreateEmptyProfile");
    if (prof) {
        CHECK(SUCCEEDED(IWMProfile_QueryInterface(prof, &IID_IWMProfile3, (void **)&prof3)) && prof3, "QI IWMProfile3");
        if (prof3) {
            IWMStreamPrioritization *sp = NULL;
            CHECK(SUCCEEDED(IWMProfile3_CreateNewStreamPrioritization(prof3, &sp)) && sp, "CreateNewStreamPrioritization");
            if (sp) {
                WM_STREAM_PRIORITY_RECORD recs[32], got[32];
                for (WORD i = 0; i < 32; i++) {
                    recs[i].wStreamNumber = (WORD)(i + 1);
                    recs[i].fMandatory = (i & 1) ? TRUE : FALSE;
                }
                CHECK(IWMStreamPrioritization_SetPriorityRecords(sp, (WM_STREAM_PRIORITY_RECORD *)g_noaccess_page, 4) == E_INVALIDARG,
                      "SetPriorityRecords NOACCESS -> E_INVALIDARG");
                CHECK(SUCCEEDED(IWMStreamPrioritization_SetPriorityRecords(sp, recs, 32)), "SetPriorityRecords(32)");
                WORD cnt = 32;
                memset(got, 0, sizeof got);
                CHECK(SUCCEEDED(IWMStreamPrioritization_GetPriorityRecords(sp, got, &cnt)) && cnt == 32 &&
                      got[0].wStreamNumber == 1 && got[31].wStreamNumber == 32 && got[31].fMandatory == TRUE,
                      "GetPriorityRecords(32) roundtrip");
                IWMStreamPrioritization_Release(sp);
            }

            /* Uncapped >1 MiB format block in IWMMediaProps::SetMediaType / GetMediaType */
            IWMStreamConfig *sc = NULL;
            GUID g_audio = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
            if (SUCCEEDED(IWMProfile3_CreateNewStream(prof3, &g_audio, &sc)) && sc) {
                IWMMediaProps *mp = NULL;
                if (SUCCEEDED(IWMStreamConfig_QueryInterface(sc, &IID_IWMMediaProps, (void **)&mp)) && mp) {
                    DWORD big_fmt = (1u << 20) + 4096u;
                    BYTE *fmt = (BYTE *)calloc(1, big_fmt);
                    CHECK(fmt != NULL, "alloc >1MiB WMV format");
                    if (fmt) {
                        WAVEFORMATEX *wfx = (WAVEFORMATEX *)fmt;
                        wfx->wFormatTag = WAVE_FORMAT_PCM;
                        wfx->nChannels = 2;
                        wfx->nSamplesPerSec = 44100;
                        wfx->wBitsPerSample = 16;
                        wfx->nBlockAlign = 4;
                        wfx->nAvgBytesPerSec = 176400;
                        WM_MEDIA_TYPE mt;
                        memset(&mt, 0, sizeof mt);
                        mt.majortype = g_audio;
                        mt.cbFormat = big_fmt;
                        mt.pbFormat = fmt;
                        HRESULT hr = IWMMediaProps_SetMediaType(mp, &mt);
                        CHECK(SUCCEEDED(hr), "WMVCore SetMediaType >1MiB (hr=0x%08lX)", (unsigned long)hr);
                        DWORD need = 0;
                        hr = IWMMediaProps_GetMediaType(mp, NULL, &need);
                        CHECK(SUCCEEDED(hr) && need == sizeof(WM_MEDIA_TYPE) + big_fmt,
                              "WMVCore GetMediaType >1MiB need=%lu", (unsigned long)need);
                        free(fmt);
                    }
                    IWMMediaProps_Release(mp);
                }
                IWMStreamConfig_Release(sc);
            }
            IWMProfile3_Release(prof3);
        }
        IWMProfile_Release(prof);
    }
    IWMProfileManager_Release(pm);
}

/* ===================================================================== 4. p2_launcher_ui_classes (H32-AV-06 & H32-AV-07) */

static const GUID CLSID_UIAnimationManager_t = { 0x4c1fc63a, 0x695c, 0x47e8, { 0xa3, 0x39, 0x1a, 0x19, 0x4b, 0xe3, 0xd0, 0xb8 } };
static const GUID IID_IUIAnimationManager2_t = { 0xd8b6f7d4, 0x4109, 0x4d3f, { 0xac, 0xee, 0x87, 0x99, 0x26, 0x96, 0x8c, 0xb1 } };
static const GUID CLSID_NamespaceTreeControl_t = { 0xae054212, 0x3535, 0x4430, { 0x83, 0xed, 0xd5, 0x01, 0xaa, 0x66, 0x80, 0xe6 } };
static const GUID IID_INameSpaceTreeControl_t  = { 0x028212a3, 0xb627, 0x47e9, { 0x88, 0x56, 0xc1, 0x42, 0x65, 0x55, 0x4e, 0x4f } };
static const GUID IID_INameSpaceTreeControlEvents_t = { 0x93d77985, 0xb3d8, 0x4484, { 0x83, 0x18, 0x67, 0x2c, 0xdd, 0xa0, 0x02, 0xce } };

typedef struct IUIAnimVar2_t IUIAnimVar2_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUIAnimVar2_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IUIAnimVar2_t *);
    ULONG (WINAPI *Release)(IUIAnimVar2_t *);
    HRESULT (WINAPI *GetDimension)(IUIAnimVar2_t *, UINT *);
    HRESULT (WINAPI *GetValue)(IUIAnimVar2_t *, double *);
    HRESULT (WINAPI *GetVectorValue)(IUIAnimVar2_t *, double *, UINT);
} IUIAnimVar2_vtbl;
struct IUIAnimVar2_t { const IUIAnimVar2_vtbl *lpVtbl; };

typedef struct IUIAnimMgr2_t IUIAnimMgr2_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUIAnimMgr2_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IUIAnimMgr2_t *);
    ULONG (WINAPI *Release)(IUIAnimMgr2_t *);
    HRESULT (WINAPI *CreateAnimationVectorVariable)(IUIAnimMgr2_t *, double *, UINT, IUIAnimVar2_t **);
} IUIAnimMgr2_vtbl;
struct IUIAnimMgr2_t { const IUIAnimMgr2_vtbl *lpVtbl; };

/* Minimal INameSpaceTreeControlEvents whose OnItemDeleted raises SEH */
typedef struct NstcEv {
    void **lpVtbl;
    LONG refs;
    int throw_on_del;
    volatile LONG del_calls;
} NstcEv;
static HRESULT WINAPI nstc_ev_qi(NstcEv *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_INameSpaceTreeControlEvents_t)) {
        InterlockedIncrement(&This->refs);
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI nstc_ev_addref(NstcEv *This) { return (ULONG)InterlockedIncrement(&This->refs); }
static ULONG WINAPI nstc_ev_release(NstcEv *This) { return (ULONG)InterlockedDecrement(&This->refs); }
static HRESULT WINAPI nstc_ev_ok(void) { return S_OK; }
static HRESULT WINAPI nstc_ev_on_deleted(NstcEv *This, void *psi, BOOL isRoot)
{
    (void)psi; (void)isRoot;
    InterlockedIncrement(&This->del_calls);
    if (This->throw_on_del) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static void *g_nstc_ev_vtbl[20];

struct nstc_seh_ctx {
    INameSpaceTreeControl *nstc;
    IShellItem *item;
    int all;
};
static void nstc_seh_runner(void *p)
{
    struct nstc_seh_ctx *c = (struct nstc_seh_ctx *)p;
    if (c->all) INameSpaceTreeControl_RemoveAllRoots(c->nstc);
    else INameSpaceTreeControl_RemoveRoot(c->nstc, c->item);
}

static void test_p2_ui(void)
{
    /* UIAnimationManager2::CreateAnimationVectorVariable */
    IUIAnimMgr2_t *mgr2 = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_UIAnimationManager_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUIAnimationManager2_t, (void **)&mgr2);
    CHECK(SUCCEEDED(hr) && mgr2, "CoCreateInstance UIAnimationManager2 (hr=0x%08lX)", (unsigned long)hr);
    if (mgr2) {
        double init[4] = { 1.5, -2.25, 3.0, 4.75 };
        IUIAnimVar2_t *var2 = NULL;
        hr = mgr2->lpVtbl->CreateAnimationVectorVariable(mgr2, (double *)g_noaccess_page, 4, &var2);
        CHECK(hr == E_INVALIDARG && var2 == NULL, "CreateAnimationVectorVariable NOACCESS -> E_INVALIDARG");
        double nan_v = NAN;
        hr = mgr2->lpVtbl->CreateAnimationVectorVariable(mgr2, &nan_v, 1, &var2);
        CHECK(hr == E_INVALIDARG && var2 == NULL, "CreateAnimationVectorVariable NaN -> E_INVALIDARG");
        hr = mgr2->lpVtbl->CreateAnimationVectorVariable(mgr2, init, 4, &var2);
        CHECK(SUCCEEDED(hr) && var2, "CreateAnimationVectorVariable(4) ok");
        if (var2) {
            UINT dim = 0;
            double out[4] = { 0 };
            CHECK(SUCCEEDED(var2->lpVtbl->GetDimension(var2, &dim)) && dim == 4, "GetDimension == 4");
            CHECK(SUCCEEDED(var2->lpVtbl->GetVectorValue(var2, out, 4)) &&
                  out[0] == 1.5 && out[1] == -2.25 && out[2] == 3.0 && out[3] == 4.75, "GetVectorValue exact");
            var2->lpVtbl->Release(var2);
        }
        mgr2->lpVtbl->Release(mgr2);
    }

    /* NameSpaceTreeControl RemoveRoot / RemoveAllRoots SEH unwind */
    INameSpaceTreeControl *nstc = NULL;
    hr = CoCreateInstance(&CLSID_NamespaceTreeControl_t, NULL, CLSCTX_INPROC_SERVER, &IID_INameSpaceTreeControl_t, (void **)&nstc);
    CHECK(SUCCEEDED(hr) && nstc, "CoCreateInstance NamespaceTreeControl (hr=0x%08lX)", (unsigned long)hr);
    if (nstc) {
        HWND hwnd = CreateWindowExW(0, L"STATIC", L"h32_nstc", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
        RECT rc = { 0, 0, 200, 200 };
        CHECK(hwnd && SUCCEEDED(INameSpaceTreeControl_Initialize(nstc, hwnd, &rc, 0)), "NSTC Initialize");
        for (int i = 0; i < 20; i++) g_nstc_ev_vtbl[i] = (void *)nstc_ev_ok;
        g_nstc_ev_vtbl[0] = (void *)nstc_ev_qi;
        g_nstc_ev_vtbl[1] = (void *)nstc_ev_addref;
        g_nstc_ev_vtbl[2] = (void *)nstc_ev_release;
        g_nstc_ev_vtbl[16] = (void *)nstc_ev_on_deleted; /* OnItemDeleted = slot 16 */
        NstcEv ev = { g_nstc_ev_vtbl, 1, 1, 0 };
        DWORD cookie = 0;
        CHECK(SUCCEEDED(INameSpaceTreeControl_TreeAdvise(nstc, (IUnknown *)&ev, &cookie)), "NSTC TreeAdvise");

        HMODULE hsh = LoadLibraryA("shell32.dll");
        HRESULT (WINAPI *pSHCreateItem)(LPCWSTR, IBindCtx *, REFIID, void **) =
            hsh ? (void *)GetProcAddress(hsh, "SHCreateItemFromParsingName") : NULL;
        IShellItem *si1 = NULL, *si2 = NULL;
        if (pSHCreateItem) {
            WCHAR tmpdir[MAX_PATH];
            GetTempPathW(MAX_PATH, tmpdir);
            pSHCreateItem(tmpdir, NULL, &IID_IShellItem, (void **)&si1);
            pSHCreateItem(L"C:\\Windows", NULL, &IID_IShellItem, (void **)&si2);
        }
        if (si1 && si2) {
            CHECK(SUCCEEDED(INameSpaceTreeControl_AppendRoot(nstc, si1, 0, 0, NULL)), "AppendRoot 1");
            CHECK(SUCCEEDED(INameSpaceTreeControl_AppendRoot(nstc, si2, 0, 0, NULL)), "AppendRoot 2");
            struct nstc_seh_ctx ctx = { nstc, si1, 0 };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(nstc_seh_runner, &ctx, &sn);
            CHECK(caught && sn.code == TEST_EXC_CODE, "H32-AV-06 NSTC RemoveRoot SEH unwind (caught=%d)", caught);

            struct nstc_seh_ctx ctx2 = { nstc, NULL, 1 };
            struct seh_node sn2 = { 0, 0 };
            int caught2 = seh_call(nstc_seh_runner, &ctx2, &sn2);
            CHECK(caught2 && sn2.code == TEST_EXC_CODE, "H32-AV-06 NSTC RemoveAllRoots SEH unwind (caught=%d)", caught2);
        }
        if (si1) IShellItem_Release(si1);
        if (si2) IShellItem_Release(si2);
        INameSpaceTreeControl_TreeUnadvise(nstc, cookie);
        INameSpaceTreeControl_Release(nstc);
        if (hwnd) DestroyWindow(hwnd);
    }
}

/* ===================================================================== 5. xmllite & dnsapi (H32-UNIFY-03) */

typedef struct DNS_SERVICE_INSTANCE_t {
    WCHAR *pszInstanceName;
    WCHAR *pszHostName;
    DWORD *ip4Address;
    BYTE *ip6Address;
    WORD wPort;
    WORD wPriority;
    WORD wWeight;
    DWORD dwPropertyCount;
    WCHAR **keys;
    WCHAR **values;
    DWORD dwInterfaceIndex;
} DNS_SERVICE_INSTANCE_t;

typedef void (WINAPI *dns_svc_reg_cb_t)(DWORD, void *, DNS_SERVICE_INSTANCE_t *);
typedef struct DNS_SERVICE_REGISTER_REQUEST_t {
    ULONG Version;
    ULONG InterfaceIndex;
    DNS_SERVICE_INSTANCE_t *pServiceInstance;
    dns_svc_reg_cb_t pRegisterCompletionCallback;
    void *pQueryContext;
    HANDLE hCredentials;
    BOOL unicastEnabled;
} DNS_SERVICE_REGISTER_REQUEST_t;

static void WINAPI dummy_dns_reg_cb(DWORD st, void *ctx, DNS_SERVICE_INSTANCE_t *inst)
{
    (void)st; (void)ctx; (void)inst;
}

static void test_xmllite_and_dnsapi(void)
{
    HMODULE hxml = LoadLibraryA("xmllite.dll");
    CHECK(hxml != NULL, "load xmllite.dll");
    if (hxml) {
        HRESULT (WINAPI *pCreateXmlWriter)(REFIID, void **, IMalloc *) = (void *)GetProcAddress(hxml, "CreateXmlWriter");
        IXmlWriter *w = NULL;
        IStream *stm = NULL;
        if (pCreateXmlWriter && SUCCEEDED(pCreateXmlWriter(&IID_IXmlWriter, (void **)&w, NULL)) && w) {
            CreateStreamOnHGlobal(NULL, TRUE, &stm);
            IXmlWriter_SetOutput(w, (IUnknown *)stm);
            CHECK(SUCCEEDED(IXmlWriter_WriteStartDocument(w, XmlStandalone_Omit)), "XmlWriter StartDocument");
            CHECK(IXmlWriter_WriteStartElement(w, NULL, (LPCWSTR)g_noaccess_page, NULL) == E_INVALIDARG,
                  "XmlWriter WriteStartElement NOACCESS -> E_INVALIDARG");
            CHECK(SUCCEEDED(IXmlWriter_WriteStartElement(w, NULL, L"root", NULL)), "XmlWriter WriteStartElement ok");
            CHECK(SUCCEEDED(IXmlWriter_WriteAttributeString(w, NULL, L"k", NULL, L"v")), "XmlWriter WriteAttributeString ok");
            CHECK(SUCCEEDED(IXmlWriter_WriteEndDocument(w)), "XmlWriter WriteEndDocument ok");
            IXmlWriter_Release(w);
            if (stm) IStream_Release(stm);
        }
    }

    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    CHECK(hdns != NULL, "load dnsapi.dll");
    if (hdns) {
        DNS_SERVICE_INSTANCE_t *(WINAPI *pCopyInst)(DNS_SERVICE_INSTANCE_t *) =
            (void *)GetProcAddress(hdns, "DnsServiceCopyInstance");
        void (WINAPI *pFreeInst)(DNS_SERVICE_INSTANCE_t *) =
            (void *)GetProcAddress(hdns, "DnsServiceFreeInstance");
        DWORD (WINAPI *pRegSvc)(DNS_SERVICE_REGISTER_REQUEST_t *, void *) =
            (void *)GetProcAddress(hdns, "DnsServiceRegister");
        CHECK(pCopyInst && pFreeInst && pRegSvc, "resolve DnsService* exports");

        /* Exercise safe_read_wstr(max_chars=1024) via DnsServiceCopyInstance */
        if (pCopyInst && pFreeInst) {
            DNS_SERVICE_INSTANCE_t orig;
            memset(&orig, 0, sizeof orig);
            orig.pszInstanceName = (WCHAR *)L"svc._http._tcp.local";
            orig.pszHostName = (WCHAR *)L"host.local";
            orig.wPort = 8080;
            DNS_SERVICE_INSTANCE_t *cp = pCopyInst(&orig);
            CHECK(cp != NULL && cp->pszInstanceName && wcscmp(cp->pszInstanceName, L"svc._http._tcp.local") == 0 &&
                  cp->pszHostName && wcscmp(cp->pszHostName, L"host.local") == 0 && cp->wPort == 8080,
                  "DnsServiceCopyInstance valid strings");
            if (cp) pFreeInst(cp);

            /* Empty instance name rejected by DnsServiceConstructInstance; empty host name accepted */
            orig.pszInstanceName = (WCHAR *)L"";
            orig.pszHostName = (WCHAR *)L"";
            CHECK(pCopyInst(&orig) == NULL, "DnsServiceCopyInstance empty instance -> NULL");
            orig.pszInstanceName = (WCHAR *)L"svc._http._tcp.local";
            orig.pszHostName = (WCHAR *)L"";
            cp = pCopyInst(&orig);
            CHECK(cp != NULL && cp->pszHostName && cp->pszHostName[0] == 0,
                  "DnsServiceCopyInstance empty host string ok");
            if (cp) pFreeInst(cp);

            /* Unmapped instance / host pointers */
            orig.pszInstanceName = (WCHAR *)g_noaccess_page;
            orig.pszHostName = (WCHAR *)L"host.local";
            CHECK(pCopyInst(&orig) == NULL, "DnsServiceCopyInstance NOACCESS instance -> NULL");
            orig.pszInstanceName = (WCHAR *)L"svc._http._tcp.local";
            orig.pszHostName = (WCHAR *)g_noaccess_page;
            CHECK(pCopyInst(&orig) == NULL, "DnsServiceCopyInstance NOACCESS host -> NULL");

            /* Exact boundary: 1023 WCHARs + NUL accepted; 1024 WCHARs (no NUL in 1024) rejected */
            WCHAR buf1024[1025];
            for (int i = 0; i < 1024; i++) buf1024[i] = L'a';
            buf1024[1024] = 0;
            orig.pszInstanceName = buf1024;
            orig.pszHostName = (WCHAR *)L"host.local";
            CHECK(pCopyInst(&orig) == NULL, "DnsServiceCopyInstance 1024-WCHAR unterminated -> NULL");
            buf1024[1023] = 0;
            cp = pCopyInst(&orig);
            CHECK(cp != NULL && cp->pszInstanceName && wcslen(cp->pszInstanceName) == 1023,
                  "DnsServiceCopyInstance 1023-WCHAR NUL-terminated ok");
            if (cp) pFreeInst(cp);
        }

        /* Exercise safe_read_wstr(max_chars=0) via DnsServiceRegister property keys/values */
        if (pRegSvc) {
            WCHAR *k_bad[1] = { (WCHAR *)g_noaccess_page };
            WCHAR *v_ok[1] = { (WCHAR *)L"val" };
            DNS_SERVICE_INSTANCE_t inst;
            memset(&inst, 0, sizeof inst);
            inst.pszInstanceName = (WCHAR *)L"h32._http._tcp.local";
            inst.pszHostName = (WCHAR *)L"host.local";
            inst.wPort = 8080;
            inst.dwPropertyCount = 1;
            inst.keys = k_bad;
            inst.values = v_ok;
            DNS_SERVICE_REGISTER_REQUEST_t req;
            memset(&req, 0, sizeof req);
            req.Version = 1; /* DNS_QUERY_REQUEST_VERSION1 */
            req.pServiceInstance = &inst;
            req.pRegisterCompletionCallback = dummy_dns_reg_cb;
            DWORD rc = pRegSvc(&req, NULL);
            CHECK(rc == ERROR_INVALID_PARAMETER, "DnsServiceRegister NOACCESS key (max_chars=0) -> ERROR_INVALID_PARAMETER (got %lu)", (unsigned long)rc);

            WCHAR *k_ok[1] = { (WCHAR *)L"key" };
            WCHAR *v_bad[1] = { (WCHAR *)g_noaccess_page };
            inst.keys = k_ok;
            inst.values = v_bad;
            rc = pRegSvc(&req, NULL);
            CHECK(rc == ERROR_INVALID_PARAMETER, "DnsServiceRegister NOACCESS val (max_chars=0) -> ERROR_INVALID_PARAMETER (got %lu)", (unsigned long)rc);

            /* Unterminated string crossing into a PAGE_NOACCESS guard page */
            BYTE *pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (pair) {
                DWORD oldp = 0;
                VirtualProtect(pair + 4096, 4096, PAGE_NOACCESS, &oldp);
                WCHAR *edge = (WCHAR *)(pair + 4096 - 16);
                for (int i = 0; i < 8; i++) edge[i] = L'x';
                WCHAR *v_edge[1] = { edge };
                inst.values = v_edge;
                rc = pRegSvc(&req, NULL);
                CHECK(rc == ERROR_INVALID_PARAMETER, "DnsServiceRegister guard-page val (max_chars=0) -> ERROR_INVALID_PARAMETER (got %lu)", (unsigned long)rc);
                VirtualFree(pair, 0, MEM_RELEASE);
            }
        }
    }
}

/* ===================================================================== 6. webservices WritePin TerminateThread (H32-UNIFY-04) */

struct ws_srv_ctx {
    SOCKET ls;
    HANDLE accepted2;
    HANDLE stop_ev;
};

static DWORD WINAPI ws_srv_thread(void *arg)
{
    struct ws_srv_ctx *ctx = (struct ws_srv_ctx *)arg;
    /* Connection 1: handle first SOAP request, reply 200 OK keep-alive, then close immediately so 2nd request triggers idle-close retry */
    SOCKET c1 = accept(ctx->ls, NULL, NULL);
    if (c1 != INVALID_SOCKET) {
        char buf[8192];
        int total = 0;
        char *hdr_end = NULL;
        int content_len = 0;
        while (total < (int)sizeof(buf) - 1) {
            int n = recv(c1, buf + total, (int)sizeof(buf) - 1 - total, 0);
            if (n <= 0) break;
            total += n;
            buf[total] = 0;
            if (!hdr_end && (hdr_end = strstr(buf, "\r\n\r\n")) != NULL) {
                char *cl = strstr(buf, "Content-Length:");
                if (!cl) cl = strstr(buf, "content-length:");
                if (cl) content_len = atoi(cl + 15);
            }
            if (hdr_end && (total - (int)((hdr_end + 4) - buf)) >= content_len) break;
        }
        const char *soap =
            "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:a=\"http://www.w3.org/2005/08/addressing\">"
            "<s:Header><a:Action s:mustUnderstand=\"1\">urn:h32</a:Action></s:Header>"
            "<s:Body><Val xmlns=\"urn:h32\">42</Val></s:Body></s:Envelope>";
        char resp[1024];
        int rlen = snprintf(resp, sizeof resp,
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/soap+xml; charset=utf-8\r\n"
            "Content-Length: %u\r\n"
            "Connection: keep-alive\r\n\r\n%s",
            (unsigned)strlen(soap), soap);
        send(c1, resp, rlen, 0);
        /* Drain Request #2 on the kept-alive socket c1, then close c1 WITHOUT replying so client
         * hits channel_http_read_with_auth_and_retry's wasReused reconnect + WritePin resend! */
        {
            char *hdr = (char *)malloc(8192);
            int htot = 0, cl2 = 0, body_got = 0;
            char *he = NULL;
            while (hdr && htot < 8191) {
                int n = recv(c1, hdr + htot, 8191 - htot, 0);
                if (n <= 0) break;
                htot += n;
                hdr[htot] = 0;
                if ((he = strstr(hdr, "\r\n\r\n")) != NULL) {
                    char *cl = strstr(hdr, "Content-Length:");
                    if (!cl) cl = strstr(hdr, "content-length:");
                    if (cl) cl2 = atoi(cl + 15);
                    body_got = htot - (int)((he + 4) - hdr);
                    break;
                }
            }
            free(hdr);
            char drain[16384];
            while (body_got < cl2) {
                int n = recv(c1, drain, sizeof drain, 0);
                if (n <= 0) break;
                body_got += n;
            }
        }
        closesocket(c1);
    }

    /* Connection 2: accept reconnect, shrink RCVBUF, signal accepted2, and stall without reading so client blocks in http_send_post_raw */
    SOCKET c2 = accept(ctx->ls, NULL, NULL);
    if (c2 != INVALID_SOCKET) {
        int rcv = 4096;
        setsockopt(c2, SOL_SOCKET, SO_RCVBUF, (const char *)&rcv, sizeof rcv);
        SetEvent(ctx->accepted2);
        WaitForSingleObject(ctx->stop_ev, 5000);
        closesocket(c2);
    }
    return 0;
}

struct ws_cli_ctx {
    HMODULE hws;
    WS_CHANNEL *ch;
    WS_MESSAGE *req;
    WS_MESSAGE *rep;
    WS_MESSAGE_DESCRIPTION *md_req;
    WS_MESSAGE_DESCRIPTION *md_rep;
    char *big_str;
};

static DWORD WINAPI ws_cli_retry_thread(void *arg)
{
    struct ws_cli_ctx *c = (struct ws_cli_ctx *)arg;
    HRESULT (WINAPI *pWsRequestReply)(WS_CHANNEL *, WS_MESSAGE *, const WS_MESSAGE_DESCRIPTION *, WS_WRITE_OPTION,
                                      const void *, ULONG, WS_MESSAGE *, const WS_MESSAGE_DESCRIPTION *,
                                      WS_READ_OPTION, WS_HEAP *, void *, ULONG, const WS_ASYNC_CONTEXT *, WS_ERROR *) =
        (void *)GetProcAddress(c->hws, "WsRequestReply");
    WS_STRING inS = { (ULONG)strlen(c->big_str), NULL };
    WCHAR *wbuf = (WCHAR *)malloc((inS.length + 1) * sizeof(WCHAR));
    if (!wbuf || !pWsRequestReply) return 1;
    for (ULONG i = 0; i < inS.length; i++) wbuf[i] = (WCHAR)c->big_str[i];
    inS.chars = wbuf;
    int outV = 0;
    pWsRequestReply(c->ch, c->req, c->md_req, WS_WRITE_REQUIRED_VALUE, &inS, sizeof inS,
                    c->rep, c->md_rep, WS_READ_REQUIRED_VALUE, NULL, &outV, sizeof outV, NULL, NULL);
    free(wbuf);
    return 0;
}

static void test_webservices_writepin(void)
{
    HMODULE hws = LoadLibraryA("webservices.dll");
    CHECK(hws != NULL, "load webservices.dll");
    if (!hws) return;

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { CHECK(0, "WSAStartup"); return; }

    HRESULT (WINAPI *pWsCreateChannel)(WS_CHANNEL_TYPE, WS_CHANNEL_BINDING, const WS_CHANNEL_PROPERTY *, ULONG, const WS_SECURITY_DESCRIPTION *, WS_CHANNEL **, WS_ERROR *) =
        (void *)GetProcAddress(hws, "WsCreateChannel");
    HRESULT (WINAPI *pWsOpenChannel)(WS_CHANNEL *, const WS_ENDPOINT_ADDRESS *, const WS_ASYNC_CONTEXT *, WS_ERROR *) =
        (void *)GetProcAddress(hws, "WsOpenChannel");
    HRESULT (WINAPI *pWsCloseChannel)(WS_CHANNEL *, const WS_ASYNC_CONTEXT *, WS_ERROR *) =
        (void *)GetProcAddress(hws, "WsCloseChannel");
    HRESULT (WINAPI *pWsAbortChannel)(WS_CHANNEL *, WS_ERROR *) =
        (void *)GetProcAddress(hws, "WsAbortChannel");
    void (WINAPI *pWsFreeChannel)(WS_CHANNEL *) = (void *)GetProcAddress(hws, "WsFreeChannel");
    HRESULT (WINAPI *pWsCreateMessageForChannel)(WS_CHANNEL *, const WS_MESSAGE_PROPERTY *, ULONG, WS_MESSAGE **, WS_ERROR *) =
        (void *)GetProcAddress(hws, "WsCreateMessageForChannel");
    void (WINAPI *pWsFreeMessage)(WS_MESSAGE *) = (void *)GetProcAddress(hws, "WsFreeMessage");
    HRESULT (WINAPI *pWsRequestReply)(WS_CHANNEL *, WS_MESSAGE *, const WS_MESSAGE_DESCRIPTION *, WS_WRITE_OPTION,
                                      const void *, ULONG, WS_MESSAGE *, const WS_MESSAGE_DESCRIPTION *,
                                      WS_READ_OPTION, WS_HEAP *, void *, ULONG, const WS_ASYNC_CONTEXT *, WS_ERROR *) =
        (void *)GetProcAddress(hws, "WsRequestReply");
    if (!pWsCreateChannel || !pWsOpenChannel || !pWsCloseChannel || !pWsAbortChannel ||
        !pWsFreeChannel || !pWsCreateMessageForChannel || !pWsFreeMessage || !pWsRequestReply) {
        CHECK(0, "resolve webservices exports");
        return;
    }

    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(ls != INVALID_SOCKET && bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(ls, 4) == 0, "ws loopback listen");
    int slen = sizeof sa;
    getsockname(ls, (struct sockaddr *)&sa, &slen);
    unsigned short port = ntohs(sa.sin_port);

    struct ws_srv_ctx sctx = { ls, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE sth = CreateThread(NULL, 0, ws_srv_thread, &sctx, 0, NULL);

    WS_CHANNEL *ch = NULL;
    ULONG maxMsg = 8u << 20;
    WS_CHANNEL_PROPERTY cprops[1] = {
        { WS_CHANNEL_PROPERTY_MAX_BUFFERED_MESSAGE_SIZE, &maxMsg, sizeof maxMsg }
    };
    CHECK(SUCCEEDED(pWsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, cprops, 1, NULL, &ch, NULL)) && ch, "WsCreateChannel HTTP");
    WCHAR url[128];
    swprintf(url, 128, L"http://127.0.0.1:%u/h32", port);
    WS_ENDPOINT_ADDRESS ep;
    memset(&ep, 0, sizeof ep);
    ep.url.chars = url;
    ep.url.length = (ULONG)wcslen(url);
    CHECK(SUCCEEDED(pWsOpenChannel(ch, &ep, NULL, NULL)), "WsOpenChannel");

    WS_MESSAGE *req1 = NULL, *rep1 = NULL;
    pWsCreateMessageForChannel(ch, NULL, 0, &req1, NULL);
    pWsCreateMessageForChannel(ch, NULL, 0, &rep1, NULL);

    WS_XML_STRING act = WS_XML_STRING_VALUE("urn:h32");
    WS_XML_STRING loc = WS_XML_STRING_VALUE("Val");
    WS_XML_STRING ns = WS_XML_STRING_VALUE("urn:h32");
    WS_ELEMENT_DESCRIPTION bd_int = { &loc, &ns, WS_INT32_TYPE, NULL };
    WS_MESSAGE_DESCRIPTION md_int = { &act, &bd_int };
    int inV = 1, outV = 0;
    HRESULT hr = pWsRequestReply(ch, req1, &md_int, WS_WRITE_REQUIRED_VALUE, &inV, sizeof inV,
                                 rep1, &md_int, WS_READ_REQUIRED_VALUE, NULL, &outV, sizeof outV, NULL, NULL);
    CHECK(SUCCEEDED(hr) && outV == 42, "WS request #1 keep-alive (hr=0x%08lX out=%d)", (unsigned long)hr, outV);
    pWsFreeMessage(req1);
    pWsFreeMessage(rep1);

    /* Do NOT sleep before req2; server keeps c1 open to drain req2 and then drops c1 to trigger wasReused retry */

    WS_MESSAGE *req2 = NULL, *rep2 = NULL;
    pWsCreateMessageForChannel(ch, NULL, 0, &req2, NULL);
    pWsCreateMessageForChannel(ch, NULL, 0, &rep2, NULL);
    WS_STRING_DESCRIPTION sdesc = { 0, 4u << 20 };
    WS_ELEMENT_DESCRIPTION bd_str = { &loc, &ns, WS_STRING_TYPE, &sdesc };
    WS_MESSAGE_DESCRIPTION md_str = { &act, &bd_str };
    size_t big_len = 48u * 1024u; /* fits in default 64 KiB XML writer buffer */
    char *big_str = (char *)malloc(big_len + 1);
    memset(big_str, 'A', big_len);
    big_str[big_len] = 0;
    struct ws_cli_ctx cctx = { hws, ch, req2, rep2, &md_str, &md_int, big_str };
    HANDLE cth = CreateThread(NULL, 0, ws_cli_retry_thread, &cctx, 0, NULL);
    DWORD w = WaitForSingleObject(sctx.accepted2, 3000);
    CHECK(w == WAIT_OBJECT_0, "WS reconnect accepted2 (w=%lu)", (unsigned long)w);
    if (w == WAIT_OBJECT_0) {
        Sleep(100); /* let worker enter blocking send() inside http_send_post_raw under WritePin */
        CHECK(TerminateThread(cth, 1), "TerminateThread during WritePin");
        WaitForSingleObject(cth, 2000);
    }
    CloseHandle(cth);
    SetEvent(sctx.stop_ev);
    WaitForSingleObject(sth, 2000);
    CloseHandle(sth);

    /* If WritePin's at_end=true UnwindUndo failed to clear ch->onWire[WRITE], close/abort would stall */
    DWORD t0 = GetTickCount();
    pWsAbortChannel(ch, NULL);
    pWsCloseChannel(ch, NULL, NULL);
    pWsFreeMessage(req2);
    pWsFreeMessage(rep2);
    pWsFreeChannel(ch);
    DWORD elapsed = GetTickCount() - t0;
    CHECK(elapsed < 2000, "H32-UNIFY-04 channel teardown after TerminateThread not wedged (%lums)", (unsigned long)elapsed);

    free(big_str);
    CloseHandle(sctx.accepted2);
    CloseHandle(sctx.stop_ev);
    closesocket(ls);
}

/* ===================================================================== 7. mfformat uncapped (H32-SC-09) */

typedef struct AM_MEDIA_TYPE_t {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} AM_MEDIA_TYPE_t;

static void test_mfformat_uncapped(void)
{
    HMODULE hmfplat = LoadLibraryA("mfplat.dll");
    if (!hmfplat) return;
    HRESULT (WINAPI *pMFCreateMediaType)(IMFMediaType **) = (void *)GetProcAddress(hmfplat, "MFCreateMediaType");
    HRESULT (WINAPI *pMFInitFromAM)(IMFMediaType *, const AM_MEDIA_TYPE_t *) = (void *)GetProcAddress(hmfplat, "MFInitMediaTypeFromAMMediaType");
    HRESULT (WINAPI *pMFCreateFromRepr)(GUID, void *, IMFMediaType **) = (void *)GetProcAddress(hmfplat, "MFCreateMediaTypeFromRepresentation");
    CHECK(pMFCreateMediaType && pMFInitFromAM && pMFCreateFromRepr, "resolve mfformat exports");
    if (!pMFCreateMediaType || !pMFInitFromAM || !pMFCreateFromRepr) return;

    /* 7a. FORMAT_WaveFormatEx > 16 MiB (old artificial cap: 16u << 20) */
    const DWORD wfx_sz = (16u << 20) + 4096u;
    BYTE *wfx_buf = (BYTE *)VirtualAlloc(NULL, wfx_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(wfx_buf != NULL, "VirtualAlloc >16MiB wfx_buf");
    if (wfx_buf) {
        WAVEFORMATEX *wfx = (WAVEFORMATEX *)wfx_buf;
        wfx->wFormatTag = WAVE_FORMAT_PCM;
        wfx->nChannels = 2;
        wfx->nSamplesPerSec = 48000;
        wfx->wBitsPerSample = 16;
        wfx->nBlockAlign = 4;
        wfx->nAvgBytesPerSec = 192000;
        wfx->cbSize = 0;

        GUID g_wfx = { 0x05589f81, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
        AM_MEDIA_TYPE_t am;
        memset(&am, 0, sizeof am);
        am.majortype = MFMediaType_Audio;
        am.subtype = MFAudioFormat_PCM;
        am.bFixedSizeSamples = TRUE;
        am.formattype = g_wfx;
        am.cbFormat = wfx_sz;
        am.pbFormat = wfx_buf;

        IMFMediaType *mt = NULL;
        CHECK(SUCCEEDED(pMFCreateMediaType(&mt)) && mt, "MFCreateMediaType for AM");
        if (mt) {
            HRESULT hr = pMFInitFromAM(mt, &am);
            CHECK(SUCCEEDED(hr), "H32-SC-09 MFInitMediaTypeFromAMMediaType >16MiB (hr=0x%08lX)", (unsigned long)hr);
            IMFMediaType_Release(mt);
        }
        VirtualFree(wfx_buf, 0, MEM_RELEASE);
    }

    /* 7b. FORMAT_MFVideoFormat > 64 MiB (old artificial cap: 64u << 20) */
    const DWORD vf_sz = (64u << 20) + 4096u;
    BYTE *vf_buf = (BYTE *)VirtualAlloc(NULL, vf_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(vf_buf != NULL, "VirtualAlloc >64MiB vf_buf");
    if (vf_buf) {
        /* MFVIDEOFORMAT header: first DWORD is size, followed by MFVideoInfo (width=64, height=48 at offset 4,8) */
        DWORD *dw = (DWORD *)vf_buf;
        dw[0] = vf_sz;
        dw[1] = 64; /* dwWidth */
        dw[2] = 48; /* dwHeight */
        GUID g_mfvf = { 0xaefb74c0, 0x6280, 0x4560, { 0x80, 0x76, 0x88, 0x62, 0xb2, 0x01, 0x3b, 0x81 } };
        /* Note: FORMAT_MFVideoFormat GUID in mfapi.h */
        IMFMediaType *mt = NULL;
        HRESULT hr = pMFCreateFromRepr(FORMAT_MFVideoFormat, vf_buf, &mt);
        (void)g_mfvf;
        CHECK(SUCCEEDED(hr) && mt != NULL, "H32-SC-09 MFCreateMediaTypeFromRepresentation >64MiB (hr=0x%08lX)", (unsigned long)hr);
        if (mt) IMFMediaType_Release(mt);
        VirtualFree(vf_buf, 0, MEM_RELEASE);
    }
}

/* ===================================================================== 8. setupapi_inf uncapped & O(1) append (H32-SC-09 & H32-SC-13) */

typedef struct TEXTFILE_READ_BUFFER_t {
    const WCHAR *TextBuffer;
    DWORD TextBufferSize;
    HANDLE FileHandle;
} TEXTFILE_READ_BUFFER_t;

static void test_setupapi_inf(void)
{
    HMODULE hsetup = LoadLibraryA("setupapi.dll");
    CHECK(hsetup != NULL, "load setupapi.dll");
    if (!hsetup) return;

    DWORD (WINAPI *pReadText)(HANDLE, TEXTFILE_READ_BUFFER_t *) = (void *)GetProcAddress(hsetup, "ReadAsciiOrUnicodeTextFile");
    BOOL (WINAPI *pDestroyText)(TEXTFILE_READ_BUFFER_t *) = (void *)GetProcAddress(hsetup, "DestroyTextFileReadBuffer");
    CHECK(pReadText && pDestroyText, "resolve ReadAsciiOrUnicodeTextFile / DestroyTextFileReadBuffer");

    WCHAR tmpdir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);

    /* 8a. ReadAsciiOrUnicodeTextFile > 64 MiB (old artificial cap: 64 MiB) */
    if (pReadText && pDestroyText) {
        WCHAR bigpath[MAX_PATH];
        swprintf(bigpath, MAX_PATH, L"%sh32_big_%lu.txt", tmpdir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(bigpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW >64MiB text file");
        if (hf != INVALID_HANDLE_VALUE) {
            const DWORD total_bytes = (64u << 20) + 4096u;
            const DWORD chunk_bytes = 1u << 20;
            BYTE *chunk = (BYTE *)malloc(chunk_bytes);
            if (chunk) {
                for (DWORD i = 0; i < chunk_bytes; i += 2) { chunk[i] = 'A'; chunk[i + 1] = 0; }
                DWORD wr = 0;
                /* First 2 bytes: UTF-16LE BOM 0xFF 0xFE */
                BYTE bom[2] = { 0xFF, 0xFE };
                WriteFile(hf, bom, 2, &wr, NULL);
                DWORD rem = total_bytes - 2;
                while (rem > 2) {
                    DWORD step = rem - 2 < chunk_bytes ? rem - 2 : chunk_bytes;
                    WriteFile(hf, chunk, step, &wr, NULL);
                    rem -= step;
                }
                BYTE last_ch[2] = { 'Z', 0 };
                WriteFile(hf, last_ch, 2, &wr, NULL);
                free(chunk);

                SetFilePointer(hf, 0, NULL, FILE_BEGIN);
                TEXTFILE_READ_BUFFER_t rb;
                memset(&rb, 0, sizeof rb);
                DWORD rc = pReadText(hf, &rb);
                DWORD want_wchars = (total_bytes - 2) / 2;
                CHECK(rc == 0 && rb.TextBuffer != NULL && rb.TextBufferSize == want_wchars &&
                      rb.TextBuffer[0] == L'A' && rb.TextBuffer[want_wchars - 1] == L'Z',
                      "H32-SC-09 ReadAsciiOrUnicodeTextFile >64MiB (rc=%lu sz=%lu want=%lu)",
                      (unsigned long)rc, (unsigned long)rb.TextBufferSize, (unsigned long)want_wchars);
                if (rc == 0) pDestroyText(&rb);
            }
            CloseHandle(hf);
            DeleteFileW(bigpath);
        }
    }

    /* 8b. H32-SC-13: append 80 INFs via SetupOpenAppendInfFileW and verify head/mid/tail lookup */
    WCHAR base_inf[MAX_PATH];
    swprintf(base_inf, MAX_PATH, L"%sh32_base_%lu.inf", tmpdir, (unsigned long)GetCurrentProcessId());
    {
        HANDLE hf = CreateFileW(base_inf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        const char *txt = "[Version]\r\nSignature=\"$Windows NT$\"\r\n[BaseSec]\r\nKey0=Val0\r\n";
        DWORD wr = 0;
        if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, txt, (DWORD)strlen(txt), &wr, NULL); CloseHandle(hf); }
    }
    HINF hinf = SetupOpenInfFileW(base_inf, NULL, INF_STYLE_WIN4, NULL);
    CHECK(hinf != INVALID_HANDLE_VALUE, "SetupOpenInfFileW base");
    if (hinf != INVALID_HANDLE_VALUE) {
        WCHAR app_path[MAX_PATH];
        for (int i = 0; i < 80; i++) {
            swprintf(app_path, MAX_PATH, L"%sh32_app_%lu_%d.inf", tmpdir, (unsigned long)GetCurrentProcessId(), i);
            HANDLE hf = CreateFileW(app_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            char txt[128];
            int len = snprintf(txt, sizeof txt, "[Version]\r\nSignature=\"$Windows NT$\"\r\n[AppSec%d]\r\nK%d=V%d\r\n", i, i, i);
            DWORD wr = 0;
            if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, txt, (DWORD)len, &wr, NULL); CloseHandle(hf); }
            CHECK(SetupOpenAppendInfFileW(app_path, hinf, NULL), "SetupOpenAppendInfFileW %d", i);
            DeleteFileW(app_path);
        }
        INFCONTEXT ic;
        CHECK(SetupFindFirstLineW(hinf, L"AppSec0", L"K0", &ic), "find first appended INF");
        CHECK(SetupFindFirstLineW(hinf, L"AppSec40", L"K40", &ic), "find middle appended INF");
        CHECK(SetupFindFirstLineW(hinf, L"AppSec79", L"K79", &ic), "find last appended INF");
        SetupCloseInfFile(hinf);
    }
    DeleteFileW(base_inf);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    g_noaccess_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_noaccess_page && g_ro_page, "alloc guard pages");

    test_mf_asf();
    test_mf_ext_transcode();
    test_wmvcore();
    test_p2_ui();
    test_xmllite_and_dnsapi();
    test_webservices_writepin();
    test_mfformat_uncapped();
    test_setupapi_inf();

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H32_P0_MF_WMV_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H32_P0_MF_WMV_1440 OK\n");
    return 0;
}
