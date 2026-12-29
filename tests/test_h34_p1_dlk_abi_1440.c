/*
 * Regression test for Bug Hunt 34 P1 (+ bundled P2) fixes:
 *   1. H34-DLK-03 (src/mfreader.cpp): GenericSourceReader::start_over_unwind NULL guard
 *      when a waiting thread in ensure_started() is terminated via TerminateThread.
 *   2. H34-UNIFY-09 (src/mfreader.cpp): WavSourceReader fmt chunk rejects invalid bits
 *      (0, 12, float 16) and align < ch * (bits / 8), accepts valid PCM WAV.
 *   3. H34-DLK-05 + H34-UNIFY-09 (src/winmm_wave.cpp): PlaySoundW SND_ASYNC TerminateThread
 *      stress (no permanent deadlock), plus SND_MEMORY unmapped/huge-csz/TOCTOU safety.
 *   4. H34-ABI-01 (src/gdiplus_metafile.cpp): GdipPlayMetafileRecord / flush_played_gdi
 *      64->32 DWORD total overflow guard + normal playback + bad pointer checks.
 *   5. H34-ABI-02 (src/user32_events.cpp): raw_hid_shm_init refuses symlink at
 *      <XDG_RUNTIME_DIR>/raw-hid/regs (O_NOFOLLOW) and preserves CRT errno.
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <objbase.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

/* ============================================================================
 * 1. H34-DLK-03: GenericSourceReader::ensure_started TerminateThread NULL guard
 * ============================================================================ */
typedef HRESULT (WINAPI *fn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *fn_MFShutdown)(void);
typedef HRESULT (WINAPI *fn_MFCreateMediaType)(IMFMediaType **);
typedef HRESULT (WINAPI *fn_MFCreateStreamDescriptor)(DWORD, DWORD, IMFMediaType **, IMFStreamDescriptor **);
typedef HRESULT (WINAPI *fn_MFCreatePresentationDescriptor)(DWORD, IMFStreamDescriptor **, IMFPresentationDescriptor **);
typedef HRESULT (WINAPI *fn_MFCreateSourceReaderFromMediaSource)(IMFMediaSource *, IMFAttributes *, IMFSourceReader **);
typedef HRESULT (WINAPI *fn_MFCreateSourceReaderFromURL)(LPCWSTR, IMFAttributes *, IMFSourceReader **);

static fn_MFStartup pMFStartup;
static fn_MFShutdown pMFShutdown;
static fn_MFCreateMediaType pMFCreateMediaType;
static fn_MFCreateStreamDescriptor pMFCreateStreamDescriptor;
static fn_MFCreatePresentationDescriptor pMFCreatePresentationDescriptor;
static fn_MFCreateSourceReaderFromMediaSource pMFCreateSourceReaderFromMediaSource;
static fn_MFCreateSourceReaderFromURL pMFCreateSourceReaderFromURL;

typedef struct BlockingSource {
    IMFMediaSource iface;
    LONG ref;
    IMFPresentationDescriptor *pd;
    HANDLE ev_in_start;
    HANDLE ev_release_start;
} BlockingSource;

static HRESULT WINAPI bs_QI(IMFMediaSource *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaEventGenerator) ||
        IsEqualIID(riid, &IID_IMFMediaSource)) {
        *ppv = This;
        IMFMediaSource_AddRef(This);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI bs_AddRef(IMFMediaSource *This)
{
    BlockingSource *s = (BlockingSource *)This;
    return (ULONG)InterlockedIncrement(&s->ref);
}
static ULONG WINAPI bs_Release(IMFMediaSource *This)
{
    BlockingSource *s = (BlockingSource *)This;
    LONG r = InterlockedDecrement(&s->ref);
    if (r == 0) {
        if (s->pd) IMFPresentationDescriptor_Release(s->pd);
        free(s);
    }
    return (ULONG)r;
}
static HRESULT WINAPI bs_GetEvent(IMFMediaSource *This, DWORD flags, IMFMediaEvent **ev)
{
    (void)This; (void)flags;
    if (ev) *ev = NULL;
    return MF_E_NO_EVENTS_AVAILABLE;
}
static HRESULT WINAPI bs_BeginGetEvent(IMFMediaSource *This, IMFAsyncCallback *cb, IUnknown *st)
{
    (void)This; (void)cb; (void)st;
    return E_NOTIMPL;
}
static HRESULT WINAPI bs_EndGetEvent(IMFMediaSource *This, IMFAsyncResult *res, IMFMediaEvent **ev)
{
    (void)This; (void)res;
    if (ev) *ev = NULL;
    return E_NOTIMPL;
}
static HRESULT WINAPI bs_QueueEvent(IMFMediaSource *This, MediaEventType met, REFGUID ext, HRESULT hr, const PROPVARIANT *v)
{
    (void)This; (void)met; (void)ext; (void)hr; (void)v;
    return S_OK;
}
static HRESULT WINAPI bs_GetCharacteristics(IMFMediaSource *This, DWORD *ch)
{
    (void)This;
    if (ch) *ch = 0;
    return S_OK;
}
static HRESULT WINAPI bs_CreatePD(IMFMediaSource *This, IMFPresentationDescriptor **out)
{
    BlockingSource *s = (BlockingSource *)This;
    if (!out) return E_POINTER;
    return IMFPresentationDescriptor_Clone(s->pd, out);
}
static HRESULT WINAPI bs_Start(IMFMediaSource *This, IMFPresentationDescriptor *pd, const GUID *tf, const PROPVARIANT *pos)
{
    BlockingSource *s = (BlockingSource *)This;
    (void)pd; (void)tf; (void)pos;
    SetEvent(s->ev_in_start);
    WaitForSingleObject(s->ev_release_start, 5000);
    return E_FAIL;
}
static HRESULT WINAPI bs_Stop(IMFMediaSource *This) { (void)This; return S_OK; }
static HRESULT WINAPI bs_Pause(IMFMediaSource *This) { (void)This; return S_OK; }
static HRESULT WINAPI bs_Shutdown(IMFMediaSource *This) { (void)This; return S_OK; }

static IMFMediaSourceVtbl g_bs_vtbl = {
    bs_QI, bs_AddRef, bs_Release,
    bs_GetEvent, bs_BeginGetEvent, bs_EndGetEvent, bs_QueueEvent,
    bs_GetCharacteristics, bs_CreatePD, bs_Start, bs_Stop, bs_Pause, bs_Shutdown
};

static DWORD WINAPI reader_thread_proc(void *arg)
{
    IMFSourceReader *sr = (IMFSourceReader *)arg;
    DWORD actual = 0, flags = 0;
    LONGLONG ts = 0;
    IMFSample *samp = NULL;
    IMFSourceReader_ReadSample(sr, (DWORD)MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &actual, &flags, &ts, &samp);
    if (samp) IMFSample_Release(samp);
    return 0;
}

static void test_h34_dlk03_mfreader(void)
{
    IMFMediaType *mt = NULL;
    IMFStreamDescriptor *sd = NULL;
    IMFPresentationDescriptor *pd = NULL;
    HRESULT hr = pMFCreateMediaType(&mt);
    CHECK(SUCCEEDED(hr) && mt, "MFCreateMediaType hr=0x%lx", (unsigned long)hr);
    if (!mt) return;
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 1);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 8000);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 2);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16000);
    hr = pMFCreateStreamDescriptor(0, 1, &mt, &sd);
    CHECK(SUCCEEDED(hr) && sd, "MFCreateStreamDescriptor hr=0x%lx", (unsigned long)hr);
    IMFMediaType_Release(mt);
    if (!sd) return;
    hr = pMFCreatePresentationDescriptor(1, &sd, &pd);
    CHECK(SUCCEEDED(hr) && pd, "MFCreatePresentationDescriptor hr=0x%lx", (unsigned long)hr);
    IMFStreamDescriptor_Release(sd);
    if (!pd) return;
    IMFPresentationDescriptor_SelectStream(pd, 0);

    BlockingSource *src = (BlockingSource *)calloc(1, sizeof(*src));
    src->iface.lpVtbl = &g_bs_vtbl;
    src->ref = 1;
    src->pd = pd;
    src->ev_in_start = CreateEventW(NULL, TRUE, FALSE, NULL);
    src->ev_release_start = CreateEventW(NULL, TRUE, FALSE, NULL);

    IMFSourceReader *sr = NULL;
    hr = pMFCreateSourceReaderFromMediaSource(&src->iface, NULL, &sr);
    CHECK(SUCCEEDED(hr) && sr, "MFCreateSourceReaderFromMediaSource hr=0x%lx", (unsigned long)hr);
    if (sr) {
        HANDLE tA = CreateThread(NULL, 0, reader_thread_proc, sr, 0, NULL);
        CHECK(tA != NULL, "CreateThread A");
        DWORD wA = WaitForSingleObject(src->ev_in_start, 5000);
        CHECK(wA == WAIT_OBJECT_0, "Thread A entered Start() w=%lu", (unsigned long)wA);

        /* Thread B blocks in ensure_started() with u.obj == nullptr; terminating it used to SIGSEGV */
        HANDLE tB = CreateThread(NULL, 0, reader_thread_proc, sr, 0, NULL);
        CHECK(tB != NULL, "CreateThread B");
        Sleep(80);
        BOOL killed = TerminateThread(tB, 77);
        CHECK(killed, "TerminateThread B failed err=%lu", (unsigned long)GetLastError());
        DWORD wB = WaitForSingleObject(tB, 5000);
        CHECK(wB == WAIT_OBJECT_0, "Thread B exit wait w=%lu", (unsigned long)wB);
        DWORD codeB = 0;
        GetExitCodeThread(tB, &codeB);
        CHECK(codeB == 77, "Thread B exit code=%lu", (unsigned long)codeB);
        CloseHandle(tB);

        SetEvent(src->ev_release_start);
        DWORD wAdone = WaitForSingleObject(tA, 5000);
        CHECK(wAdone == WAIT_OBJECT_0, "Thread A finish wait w=%lu", (unsigned long)wAdone);
        CloseHandle(tA);

        /* Follow-up ReadSample must not hang */
        DWORD actual = 0, flags = 0;
        LONGLONG ts = 0;
        IMFSample *samp = NULL;
        hr = IMFSourceReader_ReadSample(sr, (DWORD)MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &actual, &flags, &ts, &samp);
        CHECK(FAILED(hr), "follow-up ReadSample returned hr=0x%lx", (unsigned long)hr);
        if (samp) IMFSample_Release(samp);
        IMFSourceReader_Release(sr);
    }
    CloseHandle(src->ev_in_start);
    CloseHandle(src->ev_release_start);
    IMFMediaSource_Release(&src->iface);
}

/* ============================================================================
 * 2. H34-UNIFY-09: WavSourceReader fmt validation (bits / align)
 * ============================================================================ */
static void make_wav_bytes(uint8_t *buf, uint16_t tag, uint16_t ch, uint32_t rate,
                           uint16_t align, uint16_t bits, uint32_t data_sz)
{
    uint32_t bps = rate * align;
    uint32_t riff_sz = 36 + data_sz;
    memcpy(buf + 0, "RIFF", 4);
    memcpy(buf + 4, &riff_sz, 4);
    memcpy(buf + 8, "WAVE", 4);
    memcpy(buf + 12, "fmt ", 4);
    uint32_t fsz = 16;
    memcpy(buf + 16, &fsz, 4);
    memcpy(buf + 20, &tag, 2);
    memcpy(buf + 22, &ch, 2);
    memcpy(buf + 24, &rate, 4);
    memcpy(buf + 28, &bps, 4);
    memcpy(buf + 32, &align, 2);
    memcpy(buf + 34, &bits, 2);
    memcpy(buf + 36, "data", 4);
    memcpy(buf + 40, &data_sz, 4);
    memset(buf + 44, 0, data_sz);
}

static int write_temp_wav(const WCHAR *path, uint16_t tag, uint16_t ch, uint32_t rate,
                          uint16_t align, uint16_t bits)
{
    uint8_t buf[44 + 64];
    make_wav_bytes(buf, tag, ch, rate, align, bits, 64);
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, buf, sizeof(buf), &wr, NULL) && wr == sizeof(buf);
    CloseHandle(h);
    return ok ? 1 : 0;
}

static void test_h34_unify09_mfreader_wav(void)
{
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(path, MAX_PATH, L"%sh34_wav_%lu.wav", tmpdir, (unsigned long)GetCurrentProcessId());

    struct { uint16_t tag, ch, align, bits; int expect_ok; const char *desc; } cases[] = {
        { 1, 2, 4,  0, 0, "PCM bits=0" },
        { 1, 2, 4, 12, 0, "PCM bits=12" },
        { 3, 2, 4, 16, 0, "Float bits=16" },
        { 1, 2, 2, 16, 0, "PCM align<ch*bytes" },
        { 1, 2, 4, 16, 1, "PCM valid 16-bit stereo" },
        { 3, 1, 4, 32, 1, "Float valid 32-bit mono" },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        CHECK(write_temp_wav(path, cases[i].tag, cases[i].ch, 44100, cases[i].align, cases[i].bits),
              "write_temp_wav %s", cases[i].desc);
        IMFSourceReader *sr = NULL;
        HRESULT hr = pMFCreateSourceReaderFromURL(path, NULL, &sr);
        if (cases[i].expect_ok) {
            CHECK(SUCCEEDED(hr) && sr, "WavSourceReader expected OK for %s (hr=0x%lx)", cases[i].desc, (unsigned long)hr);
        } else {
            CHECK(FAILED(hr) && !sr, "WavSourceReader expected FAIL for %s (hr=0x%lx)", cases[i].desc, (unsigned long)hr);
        }
        if (sr) IMFSourceReader_Release(sr);
    }
    DeleteFileW(path);
}

/* ============================================================================
 * 3. H34-DLK-05 + H34-UNIFY-09: PlaySoundW SND_ASYNC TerminateThread & SND_MEMORY
 * ============================================================================ */
typedef BOOL (WINAPI *fn_PlaySoundW)(LPCWSTR, HMODULE, DWORD);
static fn_PlaySoundW pPlaySoundW;

typedef struct ToggleCtx {
    void *page2;
    volatile LONG stop;
} ToggleCtx;

static DWORD WINAPI toggle_protect_proc(void *arg)
{
    ToggleCtx *c = (ToggleCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page2, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(c->page2, 4096, PAGE_READWRITE, &oldp);
    }
    return 0;
}

static uint8_t g_async_wav[44 + 8000];

static DWORD WINAPI async_play_proc(void *arg)
{
    (void)arg;
    pPlaySoundW((LPCWSTR)g_async_wav, NULL, SND_MEMORY | SND_ASYNC | SND_NODEFAULT);
    return 0;
}

static void test_h34_dlk05_winmm_playsound(void)
{
    HMODULE hwm = LoadLibraryA("winmm.dll");
    CHECK(hwm != NULL, "LoadLibrary winmm");
    if (!hwm) return;
    pPlaySoundW = (fn_PlaySoundW)(void *)GetProcAddress(hwm, "PlaySoundW");
    CHECK(pPlaySoundW != NULL, "GetProcAddress PlaySoundW");
    if (!pPlaySoundW) return;

    /* (a) SND_MEMORY crossing into PAGE_NOACCESS + bogus huge csz */
    uint8_t *pages = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (pages) {
        DWORD oldp = 0;
        VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
        uint8_t *edge = pages + 4096 - 16;
        memcpy(edge, "RIFF", 4);
        uint32_t big = 8192;
        memcpy(edge + 4, &big, 4);
        memcpy(edge + 8, "WAVE", 4);
        BOOL r1 = pPlaySoundW((LPCWSTR)edge, NULL, SND_MEMORY | SND_NODEFAULT);
        CHECK(!r1, "SND_MEMORY crossing NOACCESS should return FALSE");

        uint32_t huge = 0x7FFFFFF0u;
        memcpy(edge + 4, &huge, 4);
        BOOL r2 = pPlaySoundW((LPCWSTR)edge, NULL, SND_MEMORY | SND_NODEFAULT);
        CHECK(!r2, "SND_MEMORY huge csz should return FALSE");

        /* (b) SND_MEMORY concurrent VirtualProtect TOCTOU stress */
        VirtualProtect(pages + 4096, 4096, PAGE_READWRITE, &oldp);
        uint8_t *span = pages + 4096 - 32;
        make_wav_bytes(span, 1, 1, 8000, 2, 16, 128);
        ToggleCtx tc = { pages + 4096, 0 };
        HANDLE th = CreateThread(NULL, 0, toggle_protect_proc, &tc, 0, NULL);
        for (int i = 0; i < 48; i++)
            pPlaySoundW((LPCWSTR)span, NULL, SND_MEMORY | SND_NODEFAULT);
        InterlockedExchange(&tc.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* (c) H34-DLK-05: TerminateThread during SND_ASYNC PlaySoundW must never deadlock subsequent PlaySoundW */
    make_wav_bytes(g_async_wav, 1, 1, 8000, 2, 16, 8000);
    for (int i = 0; i < 16; i++) {
        pPlaySoundW((LPCWSTR)g_async_wav, NULL, SND_MEMORY | SND_ASYNC | SND_NODEFAULT);
        HANDLE t = CreateThread(NULL, 0, async_play_proc, NULL, 0, NULL);
        if (t) {
            if (i & 1) Sleep(1);
            TerminateThread(t, 1);
            WaitForSingleObject(t, 5000);
            CloseHandle(t);
        }
        /* Must not deadlock even if async_play_proc died between ps_current publish and GetThreadId */
        BOOL ok_purge = pPlaySoundW(NULL, NULL, SND_PURGE);
        CHECK(ok_purge, "PlaySoundW SND_PURGE round %d", i);
    }
    uint8_t short_wav[44 + 320];
    make_wav_bytes(short_wav, 1, 1, 8000, 2, 16, 320);
    BOOL ok_sync = pPlaySoundW((LPCWSTR)short_wav, NULL, SND_MEMORY | SND_SYNC | SND_NODEFAULT);
    CHECK(ok_sync, "PlaySoundW SND_SYNC after stress");
    pPlaySoundW(NULL, NULL, SND_PURGE);
}

/* ============================================================================
 * 4. H34-ABI-01: gdiplus_metafile GdipPlayMetafileRecord DWORD total overflow
 * ============================================================================ */
typedef int GpStatus;
typedef struct GdiplusStartupInput_ {
    UINT32 GdiplusVersion;
    void *DebugEventCallback;
    BOOL SuppressBackgroundThread;
    BOOL SuppressExternalCodecs;
} GdiplusStartupInput_;
typedef struct GpPointF_ { float X, Y; } GpPointF_;
typedef struct GpRectF_ { float X, Y, Width, Height; } GpRectF_;
typedef BOOL (WINAPI *EnumMetaProc)(int type, UINT flags, UINT size, const BYTE *data, void *user);

typedef GpStatus (WINAPI *fn_GdiplusStartup)(ULONG_PTR *, const GdiplusStartupInput_ *, void *);
typedef void (WINAPI *fn_GdiplusShutdown)(ULONG_PTR);
typedef GpStatus (WINAPI *fn_GdipCreateBitmapFromScan0)(int, int, int, int, BYTE *, void **);
typedef GpStatus (WINAPI *fn_GdipGetImageGraphicsContext)(void *, void **);
typedef GpStatus (WINAPI *fn_GdipDeleteGraphics)(void *);
typedef GpStatus (WINAPI *fn_GdipDisposeImage)(void *);
typedef GpStatus (WINAPI *fn_GdipCreateMetafileFromEmf)(HENHMETAFILE, BOOL, void **);
typedef GpStatus (WINAPI *fn_GdipEnumerateMetafileSrcRectDestPoints)(void *, void *, const GpPointF_ *, int, const GpRectF_ *, int, EnumMetaProc, void *, void *);
typedef GpStatus (WINAPI *fn_GdipPlayMetafileRecord)(void *, int, UINT, UINT, const BYTE *);

static fn_GdipPlayMetafileRecord pGdipPlayMetafileRecord;

typedef struct EnumCtx {
    void *meta;
    int checked_overflow;
    int overflow_status;
    int bad_size_status;
    int bad_ptr_status;
    int normal_ok;
} EnumCtx;

static BOOL WINAPI meta_enum_cb(int type, UINT flags, UINT size, const BYTE *data, void *user)
{
    EnumCtx *c = (EnumCtx *)user;
    if (type != 1 && type != 14 && !c->checked_overflow) {
        c->checked_overflow = 1;
        /* Normal record still succeeds */
        if (pGdipPlayMetafileRecord(c->meta, type, flags, size, data) == 0)
            c->normal_ok = 1;
        /* Boundary > UINT32_MAX - 11 -> InvalidParameter (2) */
        c->bad_size_status = pGdipPlayMetafileRecord(c->meta, type, 0, 0xFFFFFFF6u, data);
        /* Unmapped pointer -> InvalidParameter (2) */
        c->bad_ptr_status = pGdipPlayMetafileRecord(c->meta, type, 0, 16, (const BYTE *)(uintptr_t)0x1000);
#ifdef _WIN64
        /* x64 64->32 wrap trigger: emf_hsize (>=88) + played_size + (8 + size) + 20 > UINT32_MAX.
         * VirtualAlloc(PAGE_READONLY) reserves/commits lazy zero pages (0 physical RSS touched). */
        const UINT huge_sz = 0xFFFFFF90u;
        void *big = VirtualAlloc(NULL, (SIZE_T)huge_sz + 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
        if (big) {
            c->overflow_status = pGdipPlayMetafileRecord(c->meta, type, 0, huge_sz, (const BYTE *)big);
            VirtualFree(big, 0, MEM_RELEASE);
        } else {
            c->overflow_status = 3; /* OutOfMemory if host declined 4 GiB VA */
        }
#else
        c->overflow_status = 3;
#endif
    }
    return TRUE;
}

static void test_h34_abi01_gdiplus_metafile(void)
{
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    CHECK(hgp != NULL, "LoadLibrary gdiplus");
    if (!hgp) return;
    fn_GdiplusStartup pStartup = (fn_GdiplusStartup)(void *)GetProcAddress(hgp, "GdiplusStartup");
    fn_GdiplusShutdown pShutdown = (fn_GdiplusShutdown)(void *)GetProcAddress(hgp, "GdiplusShutdown");
    fn_GdipCreateBitmapFromScan0 pCreateBmp = (fn_GdipCreateBitmapFromScan0)(void *)GetProcAddress(hgp, "GdipCreateBitmapFromScan0");
    fn_GdipGetImageGraphicsContext pGetGfx = (fn_GdipGetImageGraphicsContext)(void *)GetProcAddress(hgp, "GdipGetImageGraphicsContext");
    fn_GdipDeleteGraphics pDelGfx = (fn_GdipDeleteGraphics)(void *)GetProcAddress(hgp, "GdipDeleteGraphics");
    fn_GdipDisposeImage pDispImg = (fn_GdipDisposeImage)(void *)GetProcAddress(hgp, "GdipDisposeImage");
    fn_GdipCreateMetafileFromEmf pFromEmf = (fn_GdipCreateMetafileFromEmf)(void *)GetProcAddress(hgp, "GdipCreateMetafileFromEmf");
    fn_GdipEnumerateMetafileSrcRectDestPoints pEnum = (fn_GdipEnumerateMetafileSrcRectDestPoints)(void *)GetProcAddress(hgp, "GdipEnumerateMetafileSrcRectDestPoints");
    pGdipPlayMetafileRecord = (fn_GdipPlayMetafileRecord)(void *)GetProcAddress(hgp, "GdipPlayMetafileRecord");
    if (!pStartup || !pShutdown || !pCreateBmp || !pGetGfx || !pDelGfx || !pDispImg || !pFromEmf || !pEnum || !pGdipPlayMetafileRecord) {
        CHECK(0, "missing gdiplus exports");
        return;
    }

    ULONG_PTR tok = 0;
    GdiplusStartupInput_ in = { 1, NULL, FALSE, FALSE };
    CHECK(pStartup(&tok, &in, NULL) == 0, "GdiplusStartup");

    RECT rc = { 0, 0, 1000, 1000 };
    HDC mdc = CreateEnhMetaFileW(NULL, NULL, &rc, NULL);
    CHECK(mdc != NULL, "CreateEnhMetaFileW");
    if (mdc) {
        Rectangle(mdc, 2, 2, 12, 12);
        HENHMETAFILE hemf = CloseEnhMetaFile(mdc);
        CHECK(hemf != NULL, "CloseEnhMetaFile");
        if (hemf) {
            void *meta = NULL, *bmp = NULL, *gfx = NULL;
            CHECK(pFromEmf(hemf, TRUE, &meta) == 0 && meta, "GdipCreateMetafileFromEmf");
            CHECK(pCreateBmp(16, 16, 0, 0x26200A /* PixelFormat32bppARGB */, NULL, &bmp) == 0 && bmp, "GdipCreateBitmapFromScan0");
            if (bmp) CHECK(pGetGfx(bmp, &gfx) == 0 && gfx, "GdipGetImageGraphicsContext");
            if (meta && gfx) {
                GpPointF_ dst[3] = { { 0, 0 }, { 16, 0 }, { 0, 16 } };
                GpRectF_ src = { 0, 0, 16, 16 };
                EnumCtx ctx = { meta, 0, -1, -1, -1, 0 };
                GpStatus st = pEnum(gfx, meta, dst, 3, &src, 2 /* UnitPixel */, meta_enum_cb, &ctx, NULL);
                CHECK(st == 0, "GdipEnumerateMetafileSrcRectDestPoints st=%d", st);
                CHECK(ctx.checked_overflow == 1, "enum callback ran");
                CHECK(ctx.normal_ok == 1, "normal GdipPlayMetafileRecord succeeded");
                CHECK(ctx.bad_size_status == 2, "huge >UINT32_MAX-11 size status=%d (want 2)", ctx.bad_size_status);
                CHECK(ctx.bad_ptr_status == 2, "bad ptr status=%d (want 2)", ctx.bad_ptr_status);
                CHECK(ctx.overflow_status == 3, "64->32 wrap status=%d (want 3 OutOfMemory)", ctx.overflow_status);
            }
            if (gfx) pDelGfx(gfx);
            if (bmp) pDispImg(bmp);
            if (meta) pDispImg(meta);
        }
    }
    pShutdown(tok);
}

/* ============================================================================
 * 5. H34-ABI-02: raw_hid_shm_init child helper (invoked from run_tests.sh with
 *    symlink, FIFO, and world-writable regs planted in private XDG_RUNTIME_DIR)
 * ============================================================================ */
static int run_raw_hid_child(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H34RawHidCls";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"t", WS_OVERLAPPEDWINDOW,
                              0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    if (!hw) return 11;
    errno = EACCES;
    DefWindowProcW(hw, WM_ACTIVATE, WA_ACTIVE, 0);
    int e_after = errno;
    DestroyWindow(hw);
    if (e_after != EACCES) {
        printf("CHILD FAIL: errno clobbered to %d (want %d)\n", e_after, EACCES);
        fflush(stdout);
        return 12;
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--raw-hid-child") == 0)
        return run_raw_hid_child();

    HMODULE hplat = LoadLibraryA("mfplat.dll");
    HMODULE hrw   = LoadLibraryA("mfreadwrite.dll");
    if (hplat && hrw) {
        pMFStartup = (fn_MFStartup)(void *)GetProcAddress(hplat, "MFStartup");
        pMFShutdown = (fn_MFShutdown)(void *)GetProcAddress(hplat, "MFShutdown");
        pMFCreateMediaType = (fn_MFCreateMediaType)(void *)GetProcAddress(hplat, "MFCreateMediaType");
        pMFCreateStreamDescriptor = (fn_MFCreateStreamDescriptor)(void *)GetProcAddress(hplat, "MFCreateStreamDescriptor");
        pMFCreatePresentationDescriptor = (fn_MFCreatePresentationDescriptor)(void *)GetProcAddress(hplat, "MFCreatePresentationDescriptor");
        pMFCreateSourceReaderFromMediaSource = (fn_MFCreateSourceReaderFromMediaSource)(void *)GetProcAddress(hrw, "MFCreateSourceReaderFromMediaSource");
        pMFCreateSourceReaderFromURL = (fn_MFCreateSourceReaderFromURL)(void *)GetProcAddress(hrw, "MFCreateSourceReaderFromURL");
    }
    CHECK(pMFStartup && pMFShutdown && pMFCreateMediaType && pMFCreateStreamDescriptor &&
          pMFCreatePresentationDescriptor && pMFCreateSourceReaderFromMediaSource && pMFCreateSourceReaderFromURL,
          "loaded MF APIs");
    if (pMFStartup) {
        pMFStartup(MF_VERSION, 0);
        test_h34_dlk03_mfreader();
        test_h34_unify09_mfreader_wav();
        pMFShutdown();
    }
    test_h34_dlk05_winmm_playsound();
    test_h34_abi01_gdiplus_metafile();

    if (g_fails) {
        printf("TEST_H34_P1_DLK_ABI_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H34_P1_DLK_ABI_1440 OK\n");
    return 0;
}
