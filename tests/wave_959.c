/*
 * Wave 959: Deep Codebase Audit #3 Media / COM P0/P1 regression test
 * Covers all 12 findings (+ siblings):
 *  1. ole32_lockbytes: GetHGlobalFromILockBytes UAF when QI's ref is the sole ref
 *  2. metafile: WMF META_POLYPOLYGON negative count/overflow; EMF SET/MODIFYWORLDTRANSFORM
 *     truncated size; EMR_EXTCREATEPEN unbounded style alloc / underflow; EMR_POLYLINE16 &
 *     EMR_POLYPOLYGON16 16-bit point DWORD count sibling bug
 *  3. mmio: concurrent mmioClose + mmioRead/Seek/GetInfo; mmioDescend cksize=0xFFFFFFF7
 *     wrap infinite loop + mmioAscend overflow sibling
 *  4. dshow_base: IMemAllocator::SetProperties cbAlign=INT32_MIN & alignment overflow
 *  5. oleaut32: SafeArrayRedim shrink on pvData==NULL
 *  6. dsound_capture: CaptureBuffer::Lock 32-bit offset+bytes wrap check
 *  7. dsound: Buffer::Play & Buffer::SetFX re-entrant guest DMO callbacks (fx_lock)
 *  8. winmm_wave: waveOutWrite / waveInAddBuffer locked WHDR_INQUEUE race
 *  9. audio: WASAPI shared-mode huge/negative dur cap without std::terminate
 * 10. wic & wic_formats: Clipper::CopyPixels 32-bit wrap; IcoBackend::parse negative/zero
 *     height/width; CreateDecoderFromFileHandle; re-entrant IWICBitmapSource in
 *     Converter::Initialize, Scaler::CopyPixels, FlipRotator::CopyPixels
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <mmsystem.h>
#include <dsound.h>
#include <dmo.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <strmif.h>
#include <uuids.h>
#include <vfwmsgs.h>
#include <wincodec.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKHR(expr, exp) do { HRESULT _hr = (expr); if (_hr != (exp)) { printf("FAIL line %d: %s -> 0x%08lx (expected 0x%08lx)\n", __LINE__, #expr, (unsigned long)_hr, (unsigned long)(exp)); fails++; } } while (0)

/* ===================================================================== 1. ole32_lockbytes */
typedef struct {
    ILockBytes iface;
    ILockBytes *inner;
    LONG refs;
} HandOffLockBytes;

static HRESULT WINAPI holb_qi(ILockBytes *iface, REFIID riid, void **out)
{
    HandOffLockBytes *self = (HandOffLockBytes *)iface;
    if (IsEqualIID(riid, &IID_ILockBytes) && self->inner) {
        /* hands off the sole reference to inner: a caller of this would destroy it */
        *out = self->inner;
        self->inner = NULL;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI holb_addref(ILockBytes *iface) { return InterlockedIncrement(&((HandOffLockBytes *)iface)->refs); }
static ULONG WINAPI holb_release(ILockBytes *iface) { return InterlockedDecrement(&((HandOffLockBytes *)iface)->refs); }
static HRESULT WINAPI holb_read(ILockBytes *i, ULARGE_INTEGER o, void *b, ULONG n, ULONG *g) { (void)i; (void)o; (void)b; (void)n; (void)g; return E_NOTIMPL; }
static HRESULT WINAPI holb_write(ILockBytes *i, ULARGE_INTEGER o, const void *b, ULONG n, ULONG *p) { (void)i; (void)o; (void)b; (void)n; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI holb_flush(ILockBytes *i) { (void)i; return S_OK; }
static HRESULT WINAPI holb_setsize(ILockBytes *i, ULARGE_INTEGER n) { (void)i; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI holb_lock(ILockBytes *i, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD t) { (void)i; (void)o; (void)n; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI holb_unlock(ILockBytes *i, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD t) { (void)i; (void)o; (void)n; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI holb_stat(ILockBytes *i, STATSTG *s, DWORD f) { (void)i; (void)s; (void)f; return E_NOTIMPL; }

static ILockBytesVtbl holb_vtbl = {
    holb_qi, holb_addref, holb_release, holb_read, holb_write,
    holb_flush, holb_setsize, holb_lock, holb_unlock, holb_stat
};

static void test_ole32_lockbytes(void)
{
    HGLOBAL orig = GlobalAlloc(GMEM_MOVEABLE, 16);
    CHECK(orig != NULL);
    ILockBytes *lb = NULL;
    CHECKHR(CreateILockBytesOnHGlobal(orig, FALSE, &lb), S_OK);
    HGLOBAL got = NULL;
    CHECKHR(GetHGlobalFromILockBytes(lb, &got), S_OK);
    CHECK(got == orig);

    /* a program's wrapper is refused without a QueryInterface (Windows 11, wave_959:93-95: got stays NULL) */
    HandOffLockBytes wrap = { { &holb_vtbl }, lb, 1 };
    got = NULL;
    CHECKHR(GetHGlobalFromILockBytes(&wrap.iface, &got), E_INVALIDARG);
    CHECK(got == NULL);
    CHECK(wrap.inner == lb && wrap.refs == 1);
    CHECK(ILockBytes_Release(lb) == 0);
    GlobalFree(orig);
}

/* ===================================================================== 2. metafile */
static void test_metafile(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL);
    if (!dc) return;

    /* 2a. WMF META_POLYPOLYGON (0x0538) with negative counts[0] = -1 */
    {
        WORD rec[16];
        memset(rec, 0, sizeof(rec));
        *(DWORD *)(rec + 0) = 8;      /* words = 8 -> np = 5 */
        rec[2] = 0x0538;              /* META_POLYPOLYGON */
        rec[3] = 1;                   /* npoly = 1 */
        rec[4] = (WORD)(int16_t)-1;   /* counts[0] = -1 */
        CHECK(PlayMetaFileRecord(dc, NULL, (LPMETARECORD)rec, 0) == FALSE);
    }

    /* 2b. WMF META_POLYPOLYGON with sum exceeding record words */
    {
        WORD rec[16];
        memset(rec, 0, sizeof(rec));
        *(DWORD *)(rec + 0) = 6;      /* words = 6 -> np = 3 */
        rec[2] = 0x0538;
        rec[3] = 1;                   /* npoly = 1 */
        rec[4] = 100;                 /* needs 1 + 1 + 200 words */
        CHECK(PlayMetaFileRecord(dc, NULL, (LPMETARECORD)rec, 0) == FALSE);
    }

    /* 2c. EMR_SETWORLDTRANSFORM (35) truncated (< 8 + sizeof(XFORM) = 32) */
    {
        DWORD rec[4] = { 35, 16, 0, 0 };
        CHECK(PlayEnhMetaFileRecord(dc, NULL, (const ENHMETARECORD *)rec, 0) == FALSE);
    }

    /* 2d. EMR_MODIFYWORLDTRANSFORM (36) truncated (size = 32 -> np = 6 < 7) */
    {
        DWORD rec[8] = { 36, 32, 0x3f800000, 0, 0, 0x3f800000, 0, 0 };
        CHECK(PlayEnhMetaFileRecord(dc, NULL, (const ENHMETARECORD *)rec, 0) == FALSE);
    }

    /* 2e. EMR_EXTCREATEPEN (95) unbounded cStyleEntries = 0x7FFFFFFF */
    {
        HANDLETABLE ht;
        memset(&ht, 0, sizeof(ht));
        DWORD rec[13];
        memset(rec, 0, sizeof(rec));
        rec[0] = 95;
        rec[1] = sizeof(rec); /* 52 bytes -> np = 11 */
        rec[2] = 0;           /* ihPen = 0 */
        rec[12] = 0x7FFFFFFFu;/* ns = 0x7FFFFFFF > np - 11 = 0 */
        CHECK(PlayEnhMetaFileRecord(dc, &ht, (const ENHMETARECORD *)rec, 1) == FALSE);
    }

    /* 2f. EMR_EXTCREATEPEN (95) short record (np = 4 < 11 -> underflow check) */
    {
        HANDLETABLE ht;
        memset(&ht, 0, sizeof(ht));
        DWORD rec[6] = { 95, sizeof(rec), 0, 0, 0, 0 };
        CHECK(PlayEnhMetaFileRecord(dc, &ht, (const ENHMETARECORD *)rec, 1) == FALSE);
    }

    /* 2g. Sibling: EMR_POLYLINE16 (87) with n=10 in np=10 (old buggy check 5+(n+1)/2=10 passed!) */
    {
        DWORD rec[12];
        memset(rec, 0, sizeof(rec));
        rec[0] = 87;          /* EMR_POLYLINE16 */
        rec[1] = sizeof(rec); /* 48 bytes -> np = 10 */
        rec[6] = 10;          /* L(4) = 10 points -> needs 5 + 10 = 15 DWORDs */
        CHECK(PlayEnhMetaFileRecord(dc, NULL, (const ENHMETARECORD *)rec, 0) == FALSE);
    }

    /* 2h. Sibling: EMR_POLYPOLYGON16 (91) with npoly=1, total=10 in np=12 (old 6+1+5=12 passed!) */
    {
        DWORD rec[14];
        memset(rec, 0, sizeof(rec));
        rec[0] = 91;          /* EMR_POLYPOLYGON16 */
        rec[1] = sizeof(rec); /* 56 bytes -> np = 12 */
        rec[6] = 1;           /* npoly = 1 */
        rec[7] = 10;          /* total = 10 -> needs 6 + 1 + 10 = 17 DWORDs */
        rec[8] = 10;          /* counts[0] = 10 */
        CHECK(PlayEnhMetaFileRecord(dc, NULL, (const ENHMETARECORD *)rec, 0) == FALSE);
    }

    DeleteDC(dc);
}

/* ===================================================================== 3. mmio */
typedef struct {
    HMMIO hm;
    volatile LONG *go;
    volatile LONG *closed_ok;
    int is_closer;
} MmioRaceArg;

static DWORD WINAPI mmio_race_thread(void *p)
{
    MmioRaceArg *a = (MmioRaceArg *)p;
    while (!InterlockedCompareExchange(a->go, 0, 0)) Sleep(0);
    if (a->is_closer) {
        if (mmioClose(a->hm, 0) == 0) InterlockedIncrement(a->closed_ok);
    } else {
        char buf[16];
        MMIOINFO info;
        for (int i = 0; i < 16; i++) {
            mmioSeek(a->hm, 0, SEEK_SET);
            mmioRead(a->hm, buf, sizeof(buf));
            mmioGetInfo(a->hm, &info, 0);
        }
    }
    return 0;
}

static UINT g_reentrant_close_rc;
static LRESULT CALLBACK reentrant_close_ioproc(LPSTR lpmmioinfo, UINT msg, LPARAM a, LPARAM b)
{
    MMIOINFO *info = (MMIOINFO *)lpmmioinfo;
    (void)a; (void)b;
    switch (msg) {
    case MMIOM_OPEN:
    case MMIOM_CLOSE:
        return 0;
    case MMIOM_READ:
        g_reentrant_close_rc = mmioClose(info->hmmio, 0);
        return 0;
    case MMIOM_SEEK:
        return 0;
    default:
        return MMSYSERR_NOTSUPPORTED;
    }
}

static void test_mmio(void)
{
    /* 3a. Crafted RIFF chunk with cksize = 0xFFFFFFF7 (8 + 0xFFFFFFF8 wraps to 0!) */
    {
        DWORD data[8];
        memset(data, 0, sizeof(data));
        data[0] = mmioFOURCC('J', 'U', 'N', 'K');
        data[1] = 0xFFFFFFF7u;
        MMIOINFO mi;
        memset(&mi, 0, sizeof(mi));
        mi.fccIOProc = FOURCC_MEM;
        mi.pchBuffer = (HPSTR)data;
        mi.cchBuffer = sizeof(data);
        HMMIO hm = mmioOpenA(NULL, &mi, MMIO_READ);
        CHECK(hm != NULL);
        if (hm) {
            MMCKINFO ck;
            memset(&ck, 0, sizeof(ck));
            ck.ckid = mmioFOURCC('d', 'a', 't', 'a');
            CHECK(mmioDescend(hm, &ck, NULL, MMIO_FINDCHUNK) == MMIOERR_CHUNKNOTFOUND);
            CHECK(mmioSeek(hm, 0, SEEK_CUR) == 8);   /* stopped after the header (Win11 keeps the position) */
            mmioSeek(hm, 0, SEEK_SET);

            /* Also cksize = 0xFFFFFFFF */
            data[1] = 0xFFFFFFFFu;
            memset(&ck, 0, sizeof(ck));
            ck.ckid = mmioFOURCC('d', 'a', 't', 'a');
            CHECK(mmioDescend(hm, &ck, NULL, MMIO_FINDCHUNK) == MMIOERR_CHUNKNOTFOUND);

            /* Sibling: mmioAscend with wrapping cksize */
            ck.dwDataOffset = 8;
            ck.cksize = 0xFFFFFFF7u;
            ck.dwFlags = 0;
            CHECK(mmioAscend(hm, &ck, 0) == MMIOERR_CANNOTSEEK);
            CHECK(mmioClose(hm, 0) == 0);
        }
    }

    /* 3b. Concurrent mmioClose + mmioRead/Seek/GetInfo race */
    for (int iter = 0; iter < 32; iter++) {
        char mem[64];
        memset(mem, 'A', sizeof(mem));
        MMIOINFO mi;
        memset(&mi, 0, sizeof(mi));
        mi.fccIOProc = FOURCC_MEM;
        mi.pchBuffer = mem;
        mi.cchBuffer = sizeof(mem);
        HMMIO hm = mmioOpenA(NULL, &mi, MMIO_READ);
        CHECK(hm != NULL);
        if (!hm) break;

        volatile LONG go = 0, closed_ok = 0;
        MmioRaceArg args[4];
        HANDLE th[4];
        for (int i = 0; i < 4; i++) {
            args[i].hm = hm;
            args[i].go = &go;
            args[i].closed_ok = &closed_ok;
            args[i].is_closer = (i < 2);
            th[i] = CreateThread(NULL, 0, mmio_race_thread, &args[i], 0, NULL);
        }
        InterlockedExchange(&go, 1);
        WaitForMultipleObjects(4, th, TRUE, 5000);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
        CHECK(closed_ok == 1);
    }

    /* 3c. Re-entrant mmioClose from inside custom MMIOPROC closes the file (recorded on Windows 11: 0, then 5) */
    {
        MMIOINFO mi;
        memset(&mi, 0, sizeof(mi));
        mi.pIOProc = reentrant_close_ioproc;
        HMMIO hm = mmioOpenA(NULL, &mi, MMIO_READ);
        CHECK(hm != NULL);
        if (hm) {
            char buf[8];
            g_reentrant_close_rc = 99;
            CHECK(mmioRead(hm, buf, sizeof(buf)) == 0);
            CHECK(g_reentrant_close_rc == 0);
            CHECK(mmioClose(hm, 0) == MMSYSERR_INVALHANDLE);
        }
    }
}

/* ===================================================================== 4. dshow_base */
static void test_dshow_allocator(void)
{
    IMemAllocator *alloc = NULL;
    CHECKHR(CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&alloc), S_OK);
    if (!alloc) return;

    ALLOCATOR_PROPERTIES req, act;
    /* Signed INT32_MIN previously passed (cbAlign & (cbAlign - 1)) == 0! */
    memset(&req, 0, sizeof(req));
    req.cBuffers = 1; req.cbBuffer = 64; req.cbAlign = (LONG)0x80000000u; req.cbPrefix = 0;
    CHECKHR(IMemAllocator_SetProperties(alloc, &req, &act), VFW_E_BADALIGN);

    req.cbAlign = -16;
    CHECKHR(IMemAllocator_SetProperties(alloc, &req, &act), VFW_E_BADALIGN);

    /* Alignment overflow past INT32_MAX */
    req.cBuffers = 1; req.cbBuffer = 0x70000000; req.cbAlign = 0x40000000; req.cbPrefix = 0;
    CHECK(FAILED(IMemAllocator_SetProperties(alloc, &req, &act)));

    /* Normal valid properties still work */
    req.cBuffers = 2; req.cbBuffer = 100; req.cbAlign = 16; req.cbPrefix = 0;
    CHECKHR(IMemAllocator_SetProperties(alloc, &req, &act), S_OK);
    CHECK(act.cbBuffer == 112 && act.cbAlign == 16);
    CHECKHR(IMemAllocator_Commit(alloc), S_OK);
    IMediaSample *smp = NULL;
    CHECKHR(IMemAllocator_GetBuffer(alloc, &smp, NULL, NULL, 0), S_OK);
    if (smp) IMediaSample_Release(smp);
    CHECKHR(IMemAllocator_Decommit(alloc), S_OK);

    IMemAllocator_Release(alloc);
}

/* ===================================================================== 5. oleaut32 */
static void test_safearray_redim(void)
{
    SAFEARRAY *psa = NULL;
    CHECKHR(SafeArrayAllocDescriptor(1, &psa), S_OK);
    if (!psa) return;
    psa->cbElements = sizeof(BSTR);
    psa->fFeatures = FADF_BSTR;
    psa->rgsabound[0].cElements = 5;
    psa->rgsabound[0].lLbound = 0;
    psa->pvData = NULL;

    SAFEARRAYBOUND nb = { 2, 0 };
    CHECKHR(SafeArrayRedim(psa, &nb), E_INVALIDARG);   /* no data to resize (Windows 11, wave_959:361-363) */
    CHECK(psa->rgsabound[0].cElements == 5);
    CHECK(psa->pvData == NULL);
    CHECKHR(SafeArrayDestroy(psa), S_OK);
}

/* ===================================================================== 6 & 7. dsound */
static const GUID CLSID_TestReentrantDmo = { 0x95909590, 0x1234, 0x4567, { 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67 } };

static IDirectSoundBuffer8 *g_dmo_buf;
static int g_dmo_discont_reentered;
static int g_dmo_release_reentered;

typedef struct {
    IMediaObject mo;
    IMediaObjectInPlace ip;
    LONG refs;
    int in_discont;
} TestDmo;

static TestDmo *dmo_from_ip(IMediaObjectInPlace *p) { return (TestDmo *)((BYTE *)p - offsetof(TestDmo, ip)); }

static HRESULT WINAPI dmo_qi(IMediaObject *iface, REFIID riid, void **out)
{
    TestDmo *self = (TestDmo *)iface;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMediaObject)) {
        InterlockedIncrement(&self->refs);
        *out = &self->mo;
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMediaObjectInPlace)) {
        InterlockedIncrement(&self->refs);
        *out = &self->ip;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dmo_addref(IMediaObject *iface) { return InterlockedIncrement(&((TestDmo *)iface)->refs); }
static ULONG WINAPI dmo_release(IMediaObject *iface)
{
    TestDmo *self = (TestDmo *)iface;
    LONG r = InterlockedDecrement(&self->refs);
    if (r == 0) {
        if (g_dmo_buf) {
            /* Re-enter Play during SetFX(0) teardown: previously deadlocked on fx_lock! */
            IDirectSoundBuffer8_Play(g_dmo_buf, 0, 0, 0);
            IDirectSoundBuffer8_Stop(g_dmo_buf);
            g_dmo_release_reentered++;
        }
        HeapFree(GetProcessHeap(), 0, self);
    }
    return (ULONG)r;
}
static HRESULT WINAPI dmo_get_stream_count(IMediaObject *i, DWORD *a, DWORD *b) { (void)i; *a = 1; *b = 1; return S_OK; }
static HRESULT WINAPI dmo_get_in_info(IMediaObject *i, DWORD s, DWORD *f) { (void)i; (void)s; *f = 0; return S_OK; }
static HRESULT WINAPI dmo_get_out_info(IMediaObject *i, DWORD s, DWORD *f) { (void)i; (void)s; *f = 0; return S_OK; }
static HRESULT WINAPI dmo_get_in_type(IMediaObject *i, DWORD s, DWORD idx, DMO_MEDIA_TYPE *mt) { (void)i; (void)s; (void)idx; (void)mt; return DMO_E_NO_MORE_ITEMS; }
static HRESULT WINAPI dmo_get_out_type(IMediaObject *i, DWORD s, DWORD idx, DMO_MEDIA_TYPE *mt) { (void)i; (void)s; (void)idx; (void)mt; return DMO_E_NO_MORE_ITEMS; }
static HRESULT WINAPI dmo_set_in_type(IMediaObject *i, DWORD s, const DMO_MEDIA_TYPE *mt, DWORD f) { (void)i; (void)s; (void)mt; (void)f; return S_OK; }
static HRESULT WINAPI dmo_set_out_type(IMediaObject *i, DWORD s, const DMO_MEDIA_TYPE *mt, DWORD f) { (void)i; (void)s; (void)mt; (void)f; return S_OK; }
static HRESULT WINAPI dmo_get_in_cur(IMediaObject *i, DWORD s, DMO_MEDIA_TYPE *mt) { (void)i; (void)s; (void)mt; return DMO_E_TYPE_NOT_SET; }
static HRESULT WINAPI dmo_get_out_cur(IMediaObject *i, DWORD s, DMO_MEDIA_TYPE *mt) { (void)i; (void)s; (void)mt; return DMO_E_TYPE_NOT_SET; }
static HRESULT WINAPI dmo_get_in_size(IMediaObject *i, DWORD s, DWORD *a, DWORD *b, DWORD *c) { (void)i; (void)s; *a = 4; *b = 0; *c = 4; return S_OK; }
static HRESULT WINAPI dmo_get_out_size(IMediaObject *i, DWORD s, DWORD *a, DWORD *b) { (void)i; (void)s; *a = 4; *b = 4; return S_OK; }
static HRESULT WINAPI dmo_get_in_max_lat(IMediaObject *i, DWORD s, REFERENCE_TIME *t) { (void)i; (void)s; *t = 0; return S_OK; }
static HRESULT WINAPI dmo_set_in_max_lat(IMediaObject *i, DWORD s, REFERENCE_TIME t) { (void)i; (void)s; (void)t; return S_OK; }
static HRESULT WINAPI dmo_flush(IMediaObject *i) { (void)i; return S_OK; }
static HRESULT WINAPI dmo_discontinuity(IMediaObject *iface, DWORD s)
{
    TestDmo *self = (TestDmo *)iface;
    (void)s;
    if (!self->in_discont && g_dmo_buf) {
        self->in_discont = 1;
        /* Re-enter Buffer::Play while Buffer::Play is invoking Discontinuity: previously deadlocked on fx_lock! */
        IDirectSoundBuffer8_Play(g_dmo_buf, 0, 0, DSBPLAY_LOOPING);
        g_dmo_discont_reentered++;
        self->in_discont = 0;
    }
    return S_OK;
}
static HRESULT WINAPI dmo_alloc_res(IMediaObject *i) { (void)i; return S_OK; }
static HRESULT WINAPI dmo_free_res(IMediaObject *i) { (void)i; return S_OK; }
static HRESULT WINAPI dmo_get_in_status(IMediaObject *i, DWORD s, DWORD *f) { (void)i; (void)s; *f = 0; return S_OK; }
static HRESULT WINAPI dmo_proc_in(IMediaObject *i, DWORD s, IMediaBuffer *b, DWORD f, REFERENCE_TIME t, REFERENCE_TIME l) { (void)i; (void)s; (void)b; (void)f; (void)t; (void)l; return S_OK; }
static HRESULT WINAPI dmo_proc_out(IMediaObject *i, DWORD f, DWORD n, DMO_OUTPUT_DATA_BUFFER *b, DWORD *st) { (void)i; (void)f; (void)n; (void)b; (void)st; return S_OK; }
static HRESULT WINAPI dmo_lock(IMediaObject *i, LONG l) { (void)i; (void)l; return S_OK; }

static IMediaObjectVtbl g_dmo_mo_vtbl = {
    dmo_qi, dmo_addref, dmo_release,
    dmo_get_stream_count, dmo_get_in_info, dmo_get_out_info,
    dmo_get_in_type, dmo_get_out_type, dmo_set_in_type, dmo_set_out_type,
    dmo_get_in_cur, dmo_get_out_cur, dmo_get_in_size, dmo_get_out_size,
    dmo_get_in_max_lat, dmo_set_in_max_lat, dmo_flush, dmo_discontinuity,
    dmo_alloc_res, dmo_free_res, dmo_get_in_status, dmo_proc_in, dmo_proc_out, dmo_lock
};

static HRESULT WINAPI dmo_ip_qi(IMediaObjectInPlace *p, REFIID r, void **o) { return dmo_qi(&dmo_from_ip(p)->mo, r, o); }
static ULONG WINAPI dmo_ip_addref(IMediaObjectInPlace *p) { return dmo_addref(&dmo_from_ip(p)->mo); }
static ULONG WINAPI dmo_ip_release(IMediaObjectInPlace *p) { return dmo_release(&dmo_from_ip(p)->mo); }
static HRESULT WINAPI dmo_ip_process(IMediaObjectInPlace *p, ULONG sz, BYTE *d, REFERENCE_TIME t, DWORD f) { (void)p; (void)sz; (void)d; (void)t; (void)f; return S_OK; }
static HRESULT WINAPI dmo_ip_clone(IMediaObjectInPlace *p, IMediaObjectInPlace **o) { (void)p; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dmo_ip_latency(IMediaObjectInPlace *p, REFERENCE_TIME *t) { (void)p; *t = 0; return S_OK; }

static IMediaObjectInPlaceVtbl g_dmo_ip_vtbl = {
    dmo_ip_qi, dmo_ip_addref, dmo_ip_release, dmo_ip_process, dmo_ip_clone, dmo_ip_latency
};

typedef struct { IClassFactory cf; LONG refs; } TestDmoCF;
static HRESULT WINAPI cf_qi(IClassFactory *i, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { IClassFactory_AddRef(i); *o = i; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IClassFactory *i) { return InterlockedIncrement(&((TestDmoCF *)i)->refs); }
static ULONG WINAPI cf_release(IClassFactory *i) { return InterlockedDecrement(&((TestDmoCF *)i)->refs); }
static HRESULT WINAPI cf_create(IClassFactory *i, IUnknown *outer, REFIID r, void **o)
{
    (void)i;
    if (outer) return CLASS_E_NOAGGREGATION;
    TestDmo *d = (TestDmo *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*d));
    if (!d) return E_OUTOFMEMORY;
    d->mo.lpVtbl = &g_dmo_mo_vtbl;
    d->ip.lpVtbl = &g_dmo_ip_vtbl;
    d->refs = 1;
    HRESULT hr = dmo_qi(&d->mo, r, o);
    dmo_release(&d->mo);
    return hr;
}
static HRESULT WINAPI cf_lock(IClassFactory *i, BOOL f) { (void)i; (void)f; return S_OK; }
static IClassFactoryVtbl g_cf_vtbl = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };

static void test_dsound(void)
{
    /* 6. CaptureBuffer::Lock wrap & overflow check (runs when a capture device is present) */
    {
        IDirectSoundCapture8 *dsc = NULL;
        HRESULT hr = DirectSoundCaptureCreate8(NULL, &dsc, NULL);
        CHECK(hr == DS_OK || hr == DSERR_NODRIVER);
        if (hr == DS_OK && dsc) {
            WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
            DSCBUFFERDESC bd;
            memset(&bd, 0, sizeof(bd));
            bd.dwSize = sizeof(bd);
            bd.dwBufferBytes = 4096;
            bd.lpwfxFormat = &wf;
            IDirectSoundCaptureBuffer *cb = NULL;
            CHECKHR(IDirectSoundCapture_CreateCaptureBuffer(dsc, &bd, &cb, NULL), DS_OK);
            if (cb) {
                void *p1 = NULL, *p2 = NULL;
                DWORD n1 = 0, n2 = 0;
                /* Wrap-around lock */
                CHECKHR(IDirectSoundCaptureBuffer_Lock(cb, 3072, 2048, &p1, &n1, &p2, &n2, 0), DS_OK);
                CHECK(n1 == 1024 && n2 == 1024 && p1 && p2);
                CHECKHR(IDirectSoundCaptureBuffer_Unlock(cb, p1, n1, p2, n2), DS_OK);
                /* Overflow / out-of-range lock rejected */
                CHECKHR(IDirectSoundCaptureBuffer_Lock(cb, 2048, 0xFFFFFC00u, &p1, &n1, &p2, &n2, 0), DSERR_INVALIDPARAM);
                CHECKHR(IDirectSoundCaptureBuffer_Lock(cb, 0xFFFFFFFFu, 1, &p1, &n1, &p2, &n2, 0), DSERR_INVALIDPARAM);
                IDirectSoundCaptureBuffer_Release(cb);
            }
            IDirectSoundCapture_Release(dsc);
        }
    }

    /* 7. Buffer::Play & Buffer::SetFX re-entrant guest DMO callbacks (no fx_lock deadlock) */
    {
        TestDmoCF cf = { { &g_cf_vtbl }, 1 };
        DWORD cookie = 0;
        CHECKHR(CoRegisterClassObject(&CLSID_TestReentrantDmo, (IUnknown *)&cf.cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie), S_OK);
        IDirectSound8 *ds = NULL;
        CHECKHR(DirectSoundCreate8(NULL, &ds, NULL), DS_OK);
        if (ds) {
            CHECKHR(IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY), DS_OK);
            WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
            DSBUFFERDESC bd;
            memset(&bd, 0, sizeof(bd));
            bd.dwSize = sizeof(bd);
            bd.dwFlags = DSBCAPS_CTRLFX | DSBCAPS_GLOBALFOCUS;
            bd.dwBufferBytes = 48000 * 4;
            bd.lpwfxFormat = &wf;
            IDirectSoundBuffer *b = NULL;
            CHECKHR(IDirectSound8_CreateSoundBuffer(ds, &bd, &b, NULL), DS_OK);
            if (b) {
                IDirectSoundBuffer8 *b8 = NULL;
                CHECKHR(IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundBuffer8, (void **)&b8), S_OK);
                if (b8) {
                    DSEFFECTDESC fx;
                    memset(&fx, 0, sizeof(fx));
                    fx.dwSize = sizeof(fx);
                    fx.guidDSFXClass = CLSID_TestReentrantDmo;
                    DWORD res = 0;
                    CHECKHR(IDirectSoundBuffer8_SetFX(b8, 1, &fx, &res), DS_OK);
                    g_dmo_buf = b8;
                    g_dmo_discont_reentered = 0;
                    g_dmo_release_reentered = 0;
                    /* Play triggers Discontinuity -> re-enters Play */
                    CHECKHR(IDirectSoundBuffer8_Play(b8, 0, 0, DSBPLAY_LOOPING), DS_OK);
                    CHECK(g_dmo_discont_reentered == 1);
                    CHECKHR(IDirectSoundBuffer8_Stop(b8), DS_OK);
                    /* SetFX(0) releases old DMO -> Release() re-enters Play */
                    CHECKHR(IDirectSoundBuffer8_SetFX(b8, 0, NULL, NULL), DS_OK);
                    CHECK(g_dmo_release_reentered == 1);
                    g_dmo_buf = NULL;
                    IDirectSoundBuffer8_Release(b8);
                }
                IDirectSoundBuffer_Release(b);
            }
            IDirectSound8_Release(ds);
        }
        CoRevokeClassObject(cookie);
    }
}

/* ===================================================================== 8. winmm_wave */
typedef struct {
    HWAVEOUT hwo;
    WAVEHDR *hdr;
    volatile LONG *go;
    volatile LONG *ok_cnt;
    volatile LONG *busy_cnt;
} WaveRaceArg;

static DWORD WINAPI wave_race_thread(void *p)
{
    WaveRaceArg *a = (WaveRaceArg *)p;
    while (!InterlockedCompareExchange(a->go, 0, 0)) Sleep(0);
    MMRESULT r = waveOutWrite(a->hwo, a->hdr, sizeof(WAVEHDR));
    if (r == MMSYSERR_NOERROR) InterlockedIncrement(a->ok_cnt);
    else if (r == WAVERR_STILLPLAYING) InterlockedIncrement(a->busy_cnt);
    return 0;
}

static void test_winmm_inqueue(void)
{
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
    HWAVEOUT hwo = NULL;
    CHECK(waveOutOpen(&hwo, WAVE_MAPPER, &wf, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR);
    if (!hwo) return;

    BYTE *pcm = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 48000 * 4);
    WAVEHDR hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.lpData = (LPSTR)pcm;
    hdr.dwBufferLength = 48000 * 4;
    CHECK(waveOutPrepareHeader(hwo, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR);

    /* Pause device so queued buffer stays WHDR_INQUEUE during the race */
    CHECK(waveOutPause(hwo) == MMSYSERR_NOERROR);
    for (int iter = 0; iter < 16; iter++) {
        volatile LONG go = 0, ok_cnt = 0, busy_cnt = 0;
        WaveRaceArg arg = { hwo, &hdr, &go, &ok_cnt, &busy_cnt };
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, wave_race_thread, &arg, 0, NULL);
        InterlockedExchange(&go, 1);
        WaitForMultipleObjects(4, th, TRUE, 5000);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
        CHECK(ok_cnt == 1 && busy_cnt == 3);
        CHECK(waveOutReset(hwo) == MMSYSERR_NOERROR);
        CHECK(waveOutPause(hwo) == MMSYSERR_NOERROR);
    }

    CHECK(waveOutReset(hwo) == MMSYSERR_NOERROR);
    CHECK(waveOutUnprepareHeader(hwo, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR);
    CHECK(waveOutClose(hwo) == MMSYSERR_NOERROR);
    HeapFree(GetProcessHeap(), 0, pcm);
}

/* ===================================================================== 9. audio */
static void test_wasapi_huge_dur(void)
{
    IMMDeviceEnumerator *en = NULL;
    CHECKHR(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_INPROC_SERVER, &IID_IMMDeviceEnumerator, (void **)&en), S_OK);
    if (!en) return;
    IMMDevice *dev = NULL;
    CHECKHR(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev), S_OK);
    if (dev) {
        IAudioClient *ac = NULL;
        CHECKHR(IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_INPROC_SERVER, NULL, (void **)&ac), S_OK);
        if (ac) {
            WAVEFORMATEX *mix = NULL;
            CHECKHR(IAudioClient_GetMixFormat(ac, &mix), S_OK);
            if (mix) {
                /* Huge shared-mode durations must fail cleanly, never std::terminate */
                CHECKHR(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 0x7FFFFFFFFFFFFFFFLL, 0, mix, NULL), AUDCLNT_E_BUFFER_SIZE_ERROR);
                CHECKHR(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 10000000000LL, 0, mix, NULL), AUDCLNT_E_BUFFER_SIZE_ERROR);
                CHECKHR(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, -1, 0, mix, NULL), AUDCLNT_E_BUFFER_SIZE_ERROR);
                /* Normal shared-mode Initialize still works */
                CHECKHR(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 1000000, 0, mix, NULL), S_OK);
                CoTaskMemFree(mix);
            }
            IAudioClient_Release(ac);
        }
        IMMDevice_Release(dev);
    }
    IMMDeviceEnumerator_Release(en);
}

/* ===================================================================== 10. wic & wic_formats */
typedef struct {
    IWICBitmapSource iface;
    LONG refs;
    IWICFormatConverter *conv;
    IWICBitmapScaler *scaler;
    IWICBitmapFlipRotator *rot;
    int depth;
    HRESULT inner_hr;
    int reentered;
} ReentrantSource;

static HRESULT WINAPI rs_qi(IWICBitmapSource *i, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IWICBitmapSource)) { IWICBitmapSource_AddRef(i); *o = i; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rs_addref(IWICBitmapSource *i) { return InterlockedIncrement(&((ReentrantSource *)i)->refs); }
static ULONG WINAPI rs_release(IWICBitmapSource *i) { return InterlockedDecrement(&((ReentrantSource *)i)->refs); }
static HRESULT WINAPI rs_get_size(IWICBitmapSource *i, UINT *w, UINT *h) { (void)i; *w = 4; *h = 4; return S_OK; }
static HRESULT WINAPI rs_get_fmt(IWICBitmapSource *i, WICPixelFormatGUID *f)
{
    ReentrantSource *s = (ReentrantSource *)i;
    *f = GUID_WICPixelFormat32bppBGRA;
    if (s->conv && !s->depth) {
        s->depth = 1;
        /* Re-enter Converter::Initialize while outer Initialize is in progress */
        s->inner_hr = IWICFormatConverter_Initialize(s->conv, i, &GUID_WICPixelFormat32bppRGBA,
            WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom);
        s->reentered++;
        s->depth = 0;
    }
    return S_OK;
}
static HRESULT WINAPI rs_get_res(IWICBitmapSource *i, double *x, double *y) { (void)i; *x = 96.0; *y = 96.0; return S_OK; }
static HRESULT WINAPI rs_copy_pal(IWICBitmapSource *i, IWICPalette *p) { (void)i; (void)p; return WINCODEC_ERR_PALETTEUNAVAILABLE; }
static HRESULT WINAPI rs_copy_px(IWICBitmapSource *i, const WICRect *rc, UINT stride, UINT sz, BYTE *buf)
{
    ReentrantSource *s = (ReentrantSource *)i;
    WICRect r = rc ? *rc : (WICRect){ 0, 0, 4, 4 };
    if (s->scaler && !s->depth) {
        s->depth = 1;
        BYTE tmp[16];
        s->inner_hr = IWICBitmapScaler_CopyPixels(s->scaler, NULL, 8, sizeof(tmp), tmp);
        s->reentered++;
        s->depth = 0;
    } else if (s->rot && !s->depth) {
        s->depth = 1;
        BYTE tmp[64];
        s->inner_hr = IWICBitmapFlipRotator_CopyPixels(s->rot, NULL, 16, sizeof(tmp), tmp);
        s->reentered++;
        s->depth = 0;
    }
    if (buf && sz >= (UINT)r.Height * stride) {
        for (INT y = 0; y < r.Height; y++)
            memset(buf + (size_t)y * stride, 0x5A, (size_t)r.Width * 4);
    }
    return S_OK;
}

static IWICBitmapSourceVtbl g_rs_vtbl = {
    rs_qi, rs_addref, rs_release, rs_get_size, rs_get_fmt, rs_get_res, rs_copy_pal, rs_copy_px
};

static void test_wic_hardening(void)
{
    IWICImagingFactory *fac = NULL;
    CHECKHR(CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac), S_OK);
    if (!fac) return;

    /* 10a. Clipper::CopyPixels signed 32-bit wrap */
    {
        IWICBitmap *bmp = NULL;
        CHECKHR(IWICImagingFactory_CreateBitmap(fac, 4, 4, &GUID_WICPixelFormat32bppBGRA, WICBitmapCacheOnLoad, &bmp), S_OK);
        IWICBitmapClipper *clip = NULL;
        CHECKHR(IWICImagingFactory_CreateBitmapClipper(fac, &clip), S_OK);
        if (bmp && clip) {
            WICRect init_rc = { 0, 0, 4, 4 };
            CHECKHR(IWICBitmapClipper_Initialize(clip, (IWICBitmapSource *)bmp, &init_rc), S_OK);
            WICRect wrap_rc = { 0x7FFFFFF0, 0, 0x100, 1 };
            BYTE buf[64];
            CHECKHR(IWICBitmapClipper_CopyPixels(clip, &wrap_rc, 16, sizeof(buf), buf), E_INVALIDARG);
        }
        if (clip) IWICBitmapClipper_Release(clip);
        if (bmp) IWICBitmap_Release(bmp);
    }

    /* 10b. IcoBackend::parse negative biHeight & zero biWidth */
    {
        BYTE ico[6 + 16 + 40];
        memset(ico, 0, sizeof(ico));
        ico[2] = 1; /* icon type */
        ico[4] = 1; /* 1 entry */
        *(DWORD *)(ico + 6 + 8) = 40;       /* len */
        *(DWORD *)(ico + 6 + 12) = 22;      /* off */
        *(DWORD *)(ico + 22 + 0) = 40;      /* biSize */
        *(int32_t *)(ico + 22 + 4) = 4;     /* biWidth = 4 */
        *(int32_t *)(ico + 22 + 8) = -2;    /* biHeight = -2 -> previously wrapped to 0xFFFFFFFF! */
        *(WORD *)(ico + 22 + 12) = 1;
        *(WORD *)(ico + 22 + 14) = 32;

        IWICStream *stm = NULL;
        CHECKHR(IWICImagingFactory_CreateStream(fac, &stm), S_OK);
        if (stm) {
            CHECKHR(IWICStream_InitializeFromMemory(stm, ico, sizeof(ico)), S_OK);
            IWICBitmapDecoder *dec = NULL;
            CHECKHR(IWICImagingFactory_CreateDecoderFromStream(fac, (IStream *)stm, NULL, WICDecodeMetadataCacheOnLoad, &dec), WINCODEC_ERR_BADIMAGE);
            CHECK(dec == NULL);
            IWICStream_Release(stm);
        }

        /* Also biWidth = 0 */
        *(int32_t *)(ico + 22 + 4) = 0;
        *(int32_t *)(ico + 22 + 8) = 4;
        stm = NULL;
        CHECKHR(IWICImagingFactory_CreateStream(fac, &stm), S_OK);
        if (stm) {
            CHECKHR(IWICStream_InitializeFromMemory(stm, ico, sizeof(ico)), S_OK);
            IWICBitmapDecoder *dec = NULL;
            CHECKHR(IWICImagingFactory_CreateDecoderFromStream(fac, (IStream *)stm, NULL, WICDecodeMetadataCacheOnLoad, &dec), WINCODEC_ERR_BADIMAGE);
            CHECK(dec == NULL);
            IWICStream_Release(stm);
        }
    }

    /* 10c. Re-entrant Converter::Initialize (preserves Wave 955 latch & no deadlock) */
    {
        IWICFormatConverter *fc = NULL;
        CHECKHR(IWICImagingFactory_CreateFormatConverter(fac, &fc), S_OK);
        if (fc) {
            ReentrantSource src;
            memset(&src, 0, sizeof(src));
            src.iface.lpVtbl = &g_rs_vtbl;
            src.refs = 1;
            src.conv = fc;
            CHECKHR(IWICFormatConverter_Initialize(fc, &src.iface, &GUID_WICPixelFormat32bppRGBA,
                WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom), S_OK);
            CHECK(src.reentered == 1);
            CHECKHR(src.inner_hr, WINCODEC_ERR_WRONGSTATE);
            BYTE out[64];
            CHECKHR(IWICFormatConverter_CopyPixels(fc, NULL, 16, sizeof(out), out), S_OK);
            CHECK(out[0] == 0x5A);
            IWICFormatConverter_Release(fc);
            CHECK(src.refs == 1);
        }
    }

    /* 10d. Re-entrant Scaler::CopyPixels */
    {
        IWICBitmapScaler *sc = NULL;
        CHECKHR(IWICImagingFactory_CreateBitmapScaler(fac, &sc), S_OK);
        if (sc) {
            ReentrantSource src;
            memset(&src, 0, sizeof(src));
            src.iface.lpVtbl = &g_rs_vtbl;
            src.refs = 1;
            src.scaler = sc;
            CHECKHR(IWICBitmapScaler_Initialize(sc, &src.iface, 2, 2, WICBitmapInterpolationModeNearestNeighbor), S_OK);
            BYTE out[16] = {0};
            CHECKHR(IWICBitmapScaler_CopyPixels(sc, NULL, 8, sizeof(out), out), S_OK);
            CHECK(src.reentered == 1);
            CHECKHR(src.inner_hr, S_OK);
            CHECK(out[0] == 0x5A);
            IWICBitmapScaler_Release(sc);
            CHECK(src.refs == 1);
        }
    }

    /* 10e. Re-entrant FlipRotator::CopyPixels */
    {
        IWICBitmapFlipRotator *fr = NULL;
        CHECKHR(IWICImagingFactory_CreateBitmapFlipRotator(fac, &fr), S_OK);
        if (fr) {
            ReentrantSource src;
            memset(&src, 0, sizeof(src));
            src.iface.lpVtbl = &g_rs_vtbl;
            src.refs = 1;
            src.rot = fr;
            CHECKHR(IWICBitmapFlipRotator_Initialize(fr, &src.iface, WICBitmapTransformFlipHorizontal), S_OK);
            BYTE out[64] = {0};
            CHECKHR(IWICBitmapFlipRotator_CopyPixels(fr, NULL, 16, sizeof(out), out), S_OK);
            CHECK(src.reentered == 1);
            CHECKHR(src.inner_hr, S_OK);
            CHECK(out[0] == 0x5A);
            IWICBitmapFlipRotator_Release(fr);
            CHECK(src.refs == 1);
        }
    }

    /* 10f. CreateDecoderFromFileHandle: valid 1x1 BMP file */
    {
        WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
        if (GetTempPathW(MAX_PATH, tmpdir) && GetTempFileNameW(tmpdir, L"w95", 0, path)) {
            static const BYTE bmp1x1[58] = {
                'B','M', 58,0,0,0, 0,0,0,0, 54,0,0,0,
                40,0,0,0, 1,0,0,0, 1,0,0,0, 1,0, 32,0,
                0,0,0,0, 4,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
                0x11, 0x22, 0x33, 0xFF
            };
            HANDLE fh = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(fh != INVALID_HANDLE_VALUE);
            if (fh != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                CHECK(WriteFile(fh, bmp1x1, sizeof(bmp1x1), &wr, NULL) && wr == sizeof(bmp1x1));
                IWICBitmapDecoder *dec = NULL;
                CHECKHR(IWICImagingFactory_CreateDecoderFromFileHandle(fac, (ULONG_PTR)fh, NULL, WICDecodeMetadataCacheOnLoad, &dec), S_OK);
                if (dec) {
                    UINT nframes = 0;
                    CHECKHR(IWICBitmapDecoder_GetFrameCount(dec, &nframes), S_OK);
                    CHECK(nframes == 1);
                    IWICBitmapDecoder_Release(dec);
                }
                CloseHandle(fh);
            }
            DeleteFileW(path);
        }
    }

    IWICImagingFactory_Release(fac);
}

int main(void)
{
    CHECKHR(CoInitializeEx(NULL, COINIT_MULTITHREADED), S_OK);
    test_ole32_lockbytes();
    test_metafile();
    test_mmio();
    test_dshow_allocator();
    test_safearray_redim();
    test_dsound();
    test_winmm_inqueue();
    test_wasapi_huge_dur();
    test_wic_hardening();
    CoUninitialize();
    if (fails) {
        printf("WAVE_959 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_959 OK\n");
    return 0;
}
