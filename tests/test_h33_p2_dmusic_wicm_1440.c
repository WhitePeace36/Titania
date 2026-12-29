/*
 * Bug Hunt 33 P2:
 *   1) H33-DLK-06 (src/dmusic.cpp): DirectMusicPerformanceObj::enqueue_segment_playback
 *      must guard player_spawning_ with an at_end=true UnwindUndo so TerminateThread
 *      during player thread spawn or stale-thread join never leaves player_spawning_
 *      stuck forever or deadlocks subsequent CloseDown/PlaySegment/Release calls.
 *   2) WicMetaCom cleanup (src/wic_meta.cpp): all 7 WIC metadata COM classes migrated
 *      directly onto tt::Com preserve exact QueryInterface / E_POINTER / E_NOINTERFACE
 *      semantics (including NULL/PAGE_NOACCESS riid and ppv).
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <wincodec.h>
#include <wincodecsdk.h>
#include <dmusicc.h>
#include <dmusici.h>
#include <dmerror.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static const GUID kIID_Bogus = {
    0xdeadbeef, 0x3306, 0x4444, { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x33, 0x06 }
};

/* ================================================================ Part 1: H33-DLK-06 (dmusic) */

typedef struct {
    IDirectMusicPerformance8 *perf;
    IDirectMusicSegment8 *seg;
    HANDLE ev_go;
    volatile LONG entered;
} DmPlayCtx;

static DWORD WINAPI dm_play_worker(void *arg)
{
    DmPlayCtx *c = (DmPlayCtx *)arg;
    IDirectMusicSegmentState *st = NULL;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    InterlockedExchange(&c->entered, 1);
    SetEvent(c->ev_go);
    if (IDirectMusicPerformance8_PlaySegment(c->perf, (IDirectMusicSegment *)c->seg, 0, 0, &st) == S_OK && st)
        IDirectMusicSegmentState_Release(st);
    /* Park here so TerminateThread never catches DLL_THREAD_DETACH holding tt_loader_lock. */
    Sleep(INFINITE);
    return 0;
}

typedef struct {
    IDirectMusicPerformance8 *perf;
    HANDLE ev_go;
    HRESULT hr;
} DmCloseCtx;

static DWORD WINAPI dm_close_worker(void *arg)
{
    DmCloseCtx *c = (DmCloseCtx *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    WaitForSingleObject(c->ev_go, 5000);
    c->hr = IDirectMusicPerformance8_CloseDown(c->perf);
    CoUninitialize();
    return 0;
}

static void test_dmusic_terminate_spawn(void)
{
    IDirectMusicPerformance8 *perf = NULL;
    IDirectMusicSegment8 *seg = NULL;
    IDirectMusicSegmentState *st = NULL;
    HRESULT hr;

    hr = CoCreateInstance(&CLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IDirectMusicPerformance8, (void **)&perf);
#ifdef _WIN64
    /* dmime.dll (DirectMusicPerformance) is 32-bit-only on Windows 11 26100. */
    CHECK(hr == REGDB_E_CLASSNOTREG && perf == NULL,
          "x64 dmime absent parity hr=0x%lx", (unsigned long)hr);
    (void)seg; (void)st;
    return;
#else
    CHECK(hr == S_OK && perf != NULL, "CoCreate Performance8 hr=0x%lx", (unsigned long)hr);
    hr = CoCreateInstance(&CLSID_DirectMusicSegment, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IDirectMusicSegment8, (void **)&seg);
    CHECK(hr == S_OK && seg != NULL, "CoCreate Segment8 hr=0x%lx", (unsigned long)hr);
    if (!perf || !seg) {
        if (seg) IDirectMusicSegment8_Release(seg);
        if (perf) IDirectMusicPerformance8_Release(perf);
        return;
    }

    IDirectMusicSegment8_SetLength(seg, 768 * 16);

    /* Smoke: InitAudio -> PlaySegment -> IsPlaying -> Stop -> PlaySegmentEx -> CloseDown */
    hr = IDirectMusicPerformance8_InitAudio(perf, NULL, NULL, NULL,
                                            DMUS_APATH_SHARED_STEREOPLUSREVERB, 16, DMUS_AUDIOF_ALL, NULL);
    CHECK(hr == S_OK, "InitAudio smoke hr=0x%lx", (unsigned long)hr);
    hr = IDirectMusicPerformance8_PlaySegment(perf, (IDirectMusicSegment *)seg, 0, 0, &st);
    CHECK(hr == S_OK && st != NULL, "PlaySegment smoke hr=0x%lx", (unsigned long)hr);
    if (st) {
        CHECK(IDirectMusicPerformance8_IsPlaying(perf, (IDirectMusicSegment *)seg, st) == S_OK,
              "IsPlaying smoke");
        IDirectMusicPerformance8_Stop(perf, (IDirectMusicSegment *)seg, st, 0, 0);
        IDirectMusicSegmentState_Release(st);
        st = NULL;
    }
    hr = IDirectMusicPerformance8_PlaySegmentEx(perf, (IUnknown *)seg, NULL, NULL, 0, 0, &st, NULL, NULL);
    CHECK(hr == S_OK && st != NULL, "PlaySegmentEx smoke hr=0x%lx", (unsigned long)hr);
    if (st) { IDirectMusicSegmentState_Release(st); st = NULL; }
    hr = IDirectMusicPerformance8_CloseDown(perf);
    CHECK(hr == S_OK, "CloseDown smoke hr=0x%lx", (unsigned long)hr);

    /* Stress 1a: TerminateThread during PlaySegment spawn must not deadlock CloseDown or later PlaySegment */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEvent");
    for (int i = 0; i < 24 && ev; i++) {
        hr = IDirectMusicPerformance8_InitAudio(perf, NULL, NULL, NULL,
                                                DMUS_APATH_SHARED_STEREOPLUSREVERB, 16, DMUS_AUDIOF_ALL, NULL);
        CHECK(hr == S_OK, "1a[%d] InitAudio hr=0x%lx", i, (unsigned long)hr);
        ResetEvent(ev);
        DmPlayCtx pctx = { perf, seg, ev, 0 };
        HANDLE th = CreateThread(NULL, 0, dm_play_worker, &pctx, 0, NULL);
        CHECK(th != NULL, "1a[%d] CreateThread", i);
        if (th) {
            WaitForSingleObject(ev, 5000);
            for (volatile int spin = 0; spin < (i & 7) * 400; spin++) {}
            if ((i & 3) == 3) SwitchToThread();
            BOOL term_ok = TerminateThread(th, 0xDEADu);
            CHECK(term_ok, "1a[%d] TerminateThread", i);
            DWORD wr = WaitForSingleObject(th, 5000);
            CHECK(wr == WAIT_OBJECT_0, "1a[%d] WaitForSingleObject terminated wr=%lu", i, (unsigned long)wr);
            CloseHandle(th);
        }
        /* Must NOT deadlock in stop_player_thread() waiting on player_spawning_. */
        DmCloseCtx cctx = { perf, ev, E_FAIL };
        SetEvent(ev);
        HANDLE cth = CreateThread(NULL, 0, dm_close_worker, &cctx, 0, NULL);
        CHECK(cth != NULL, "1a[%d] CreateThread close", i);
        if (cth) {
            DWORD wr = WaitForSingleObject(cth, 5000);
            CHECK(wr == WAIT_OBJECT_0, "1a[%d] CloseDown deadlocked wr=%lu", i, (unsigned long)wr);
            CHECK(cctx.hr == S_OK, "1a[%d] CloseDown hr=0x%lx", i, (unsigned long)cctx.hr);
            CloseHandle(cth);
        }
    }

    /* Stress 1b: Concurrent PlaySegment + CloseDown race with TerminateThread on spawner */
    for (int i = 0; i < 24 && ev; i++) {
        hr = IDirectMusicPerformance8_InitAudio(perf, NULL, NULL, NULL,
                                                DMUS_APATH_SHARED_STEREOPLUSREVERB, 16, DMUS_AUDIOF_ALL, NULL);
        CHECK(hr == S_OK, "1b[%d] InitAudio hr=0x%lx", i, (unsigned long)hr);
        ResetEvent(ev);
        DmPlayCtx pctx = { perf, seg, ev, 0 };
        DmCloseCtx cctx = { perf, ev, E_FAIL };
        HANDLE cth = CreateThread(NULL, 0, dm_close_worker, &cctx, 0, NULL);
        HANDLE pth = CreateThread(NULL, 0, dm_play_worker, &pctx, 0, NULL);
        CHECK(pth != NULL && cth != NULL, "1b[%d] CreateThread pair", i);
        if (pth) {
            WaitForSingleObject(ev, 5000);
            for (volatile int spin = 0; spin < (i & 7) * 250; spin++) {}
            if (i & 1) SwitchToThread();
            TerminateThread(pth, 0xBEEFu);
            DWORD wr = WaitForSingleObject(pth, 5000);
            CHECK(wr == WAIT_OBJECT_0, "1b[%d] WaitForSingleObject pth wr=%lu", i, (unsigned long)wr);
            CloseHandle(pth);
        }
        if (cth) {
            DWORD wr = WaitForSingleObject(cth, 5000);
            CHECK(wr == WAIT_OBJECT_0, "1b[%d] concurrent CloseDown deadlocked wr=%lu", i, (unsigned long)wr);
            CHECK(cctx.hr == S_OK, "1b[%d] concurrent CloseDown hr=0x%lx", i, (unsigned long)cctx.hr);
            CloseHandle(cth);
        }
    }
    if (ev) CloseHandle(ev);

    /* Post-stress sanity: performance still initializes, plays, stops, closes, and releases cleanly. */
    hr = IDirectMusicPerformance8_InitAudio(perf, NULL, NULL, NULL,
                                            DMUS_APATH_SHARED_STEREOPLUSREVERB, 16, DMUS_AUDIOF_ALL, NULL);
    CHECK(hr == S_OK, "post-stress InitAudio hr=0x%lx", (unsigned long)hr);
    hr = IDirectMusicPerformance8_PlaySegment(perf, (IDirectMusicSegment *)seg, 0, 0, &st);
    CHECK(hr == S_OK && st != NULL, "post-stress PlaySegment hr=0x%lx", (unsigned long)hr);
    if (st) {
        IDirectMusicPerformance8_Stop(perf, (IDirectMusicSegment *)seg, st, 0, 0);
        IDirectMusicSegmentState_Release(st);
    }
    hr = IDirectMusicPerformance8_CloseDown(perf);
    CHECK(hr == S_OK, "post-stress CloseDown hr=0x%lx", (unsigned long)hr);

    IDirectMusicSegment8_Release(seg);
    IDirectMusicPerformance8_Release(perf);
#endif
}

/* ================================================================ Part 2: WicMetaCom -> tt::Com QI */

static const BYTE kTinyGif[] = {
    'G','I','F','8','9','a',
    1,0, 1,0, 0x80,0,0,
    0,0,0, 255,255,255,
    0x21,0xFE, 3,'h','i','!', 0,
    0x2C, 0,0, 0,0, 1,0, 1,0, 0,
    2, 2, 0x4C, 0x01, 0,
    0x3B
};

static void check_wic_qi_contract(IUnknown *unk, const GUID *good_iid, const GUID *no_iid,
                                  void *noaccess_page, int probe_noaccess, const char *tag)
{
    void *out = (void *)(uintptr_t)0x12345;
    IUnknown *u1 = NULL, *u2 = NULL;

    /* NULL ppv -> E_POINTER */
    CHECK(IUnknown_QueryInterface(unk, &IID_IUnknown, NULL) == E_POINTER, "%s NULL ppv", tag);
    /* NULL riid -> E_POINTER and *ppv == NULL */
    out = (void *)(uintptr_t)0x12345;
    CHECK(IUnknown_QueryInterface(unk, NULL, &out) == E_POINTER && out == NULL, "%s NULL riid", tag);
    if (probe_noaccess && noaccess_page) {
        /* Unwritable ppv -> E_POINTER */
        CHECK(IUnknown_QueryInterface(unk, &IID_IUnknown, (void **)noaccess_page) == E_POINTER,
              "%s noaccess ppv", tag);
        /* Unreadable riid -> E_POINTER and *ppv == NULL */
        out = (void *)(uintptr_t)0x12345;
        CHECK(IUnknown_QueryInterface(unk, (const GUID *)noaccess_page, &out) == E_POINTER && out == NULL,
              "%s noaccess riid", tag);
    }
    /* Bogus IID -> E_NOINTERFACE and *ppv == NULL */
    out = (void *)(uintptr_t)0x12345;
    CHECK(IUnknown_QueryInterface(unk, &kIID_Bogus, &out) == E_NOINTERFACE && out == NULL,
          "%s bogus iid", tag);
    if (no_iid) {
        out = (void *)(uintptr_t)0x12345;
        CHECK(IUnknown_QueryInterface(unk, no_iid, &out) == E_NOINTERFACE && out == NULL,
              "%s rejected iid", tag);
    }
    /* IUnknown identity */
    CHECK(IUnknown_QueryInterface(unk, &IID_IUnknown, (void **)&u1) == S_OK && u1 != NULL,
          "%s QI IUnknown", tag);
    /* Expected interface + identity round-trip */
    if (good_iid) {
        IUnknown *g = NULL;
        CHECK(IUnknown_QueryInterface(unk, good_iid, (void **)&g) == S_OK && g != NULL,
              "%s QI good_iid", tag);
        if (g) {
            CHECK(IUnknown_QueryInterface(g, &IID_IUnknown, (void **)&u2) == S_OK && u2 == u1,
                  "%s QI identity", tag);
            if (u2) IUnknown_Release(u2);
            IUnknown_Release(g);
        }
    }
    if (u1) IUnknown_Release(u1);
}

static void test_wic_meta_com_qi(void)
{
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!noaccess) return;

    IWICImagingFactory *fac = NULL;
    IWICComponentFactory *cf = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreate WICImagingFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) { VirtualFree(noaccess, 0, MEM_RELEASE); return; }

    hr = IWICImagingFactory_QueryInterface(fac, &IID_IWICComponentFactory, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "QI IWICComponentFactory hr=0x%lx", (unsigned long)hr);

    /* 1. MetaReader (reader mode) + EnumItems */
    IWICMetadataReader *mr = NULL;
    hr = CoCreateInstance(&CLSID_WICPngTextMetadataReader, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IWICMetadataReader, (void **)&mr);
    CHECK(hr == S_OK && mr != NULL, "CoCreate PngTextMetadataReader hr=0x%lx", (unsigned long)hr);
    if (mr) {
        check_wic_qi_contract((IUnknown *)mr, &IID_IWICMetadataReader, &IID_IWICMetadataWriter, noaccess, 1, "MetaReader");
        IWICPersistStream *ps = NULL;
        IWICStreamProvider *sp = NULL;
        CHECK(IWICMetadataReader_QueryInterface(mr, &IID_IWICPersistStream, (void **)&ps) == S_OK && ps,
              "MetaReader QI PersistStream");
        CHECK(IWICMetadataReader_QueryInterface(mr, &IID_IWICStreamProvider, (void **)&sp) == S_OK && sp,
              "MetaReader QI StreamProvider");
        if (ps) IWICPersistStream_Release(ps);
        if (sp) IWICStreamProvider_Release(sp);

        IWICEnumMetadataItem *ei = NULL;
        hr = IWICMetadataReader_GetEnumerator(mr, &ei);
        CHECK(hr == S_OK && ei != NULL, "MetaReader GetEnumerator hr=0x%lx", (unsigned long)hr);
        if (ei) {
            check_wic_qi_contract((IUnknown *)ei, &IID_IWICEnumMetadataItem, &IID_IEnumString, noaccess, 0, "EnumItems");
            IWICEnumMetadataItem_Release(ei);
        }
        IWICMetadataReader_Release(mr);
    }

    /* 2. MetaReader (writer mode) */
    IWICMetadataWriter *mw = NULL;
    hr = CoCreateInstance(&CLSID_WICPngTextMetadataWriter, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IWICMetadataWriter, (void **)&mw);
    CHECK(hr == S_OK && mw != NULL, "CoCreate PngTextMetadataWriter hr=0x%lx", (unsigned long)hr);
    if (mw) {
        check_wic_qi_contract((IUnknown *)mw, &IID_IWICMetadataWriter, &IID_IWICMetadataQueryWriter, noaccess, 1, "MetaWriter");
        IWICMetadataReader *as_r = NULL;
        CHECK(IWICMetadataWriter_QueryInterface(mw, &IID_IWICMetadataReader, (void **)&as_r) == S_OK && as_r,
              "MetaWriter QI MetadataReader");
        if (as_r) IWICMetadataReader_Release(as_r);
        IWICMetadataWriter_Release(mw);
    }

    /* 3. QueryWriter + EnumStrings */
    if (cf) {
        IWICMetadataQueryWriter *qw = NULL;
        hr = IWICComponentFactory_CreateQueryWriter(cf, &GUID_MetadataFormatIfd, NULL, &qw);
        CHECK(hr == S_OK && qw != NULL, "CreateQueryWriter hr=0x%lx", (unsigned long)hr);
        if (qw) {
            check_wic_qi_contract((IUnknown *)qw, &IID_IWICMetadataQueryWriter, &IID_IWICMetadataReader, noaccess, 0, "QueryWriter");
            IWICMetadataQueryReader *as_qr = NULL;
            CHECK(IWICMetadataQueryWriter_QueryInterface(qw, &IID_IWICMetadataQueryReader, (void **)&as_qr) == S_OK && as_qr,
                  "QueryWriter QI QueryReader");
            if (as_qr) IWICMetadataQueryReader_Release(as_qr);

            IEnumString *es = NULL;
            hr = IWICMetadataQueryWriter_GetEnumerator(qw, &es);
            CHECK(hr == S_OK && es != NULL, "QueryWriter GetEnumerator hr=0x%lx", (unsigned long)hr);
            if (es) {
                check_wic_qi_contract((IUnknown *)es, &IID_IEnumString, &IID_IWICEnumMetadataItem, noaccess, 0, "EnumStrings");
                IEnumString_Release(es);
            }
            IWICMetadataQueryWriter_Release(qw);
        }
    }

    /* 4. BlockReader + QueryReader via 1x1 GIF stream */
    IWICStream *wstm = NULL;
    hr = IWICImagingFactory_CreateStream(fac, &wstm);
    CHECK(hr == S_OK && wstm != NULL, "CreateStream hr=0x%lx", (unsigned long)hr);
    if (wstm) {
        hr = IWICStream_InitializeFromMemory(wstm, (BYTE *)kTinyGif, sizeof(kTinyGif));
        CHECK(hr == S_OK, "InitializeFromMemory hr=0x%lx", (unsigned long)hr);
        IWICBitmapDecoder *dec = NULL;
        hr = IWICImagingFactory_CreateDecoderFromStream(fac, (IStream *)wstm, NULL,
                                                        WICDecodeMetadataCacheOnDemand, &dec);
        CHECK(hr == S_OK && dec != NULL, "CreateDecoderFromStream GIF hr=0x%lx", (unsigned long)hr);
        if (dec) {
            IWICMetadataQueryReader *dqr = NULL;
            hr = IWICBitmapDecoder_GetMetadataQueryReader(dec, &dqr);
            CHECK(hr == S_OK && dqr != NULL, "Decoder GetMetadataQueryReader hr=0x%lx", (unsigned long)hr);
            if (dqr) {
                check_wic_qi_contract((IUnknown *)dqr, &IID_IWICMetadataQueryReader, &IID_IWICMetadataQueryWriter, noaccess, 0, "QueryReader");
                IWICMetadataQueryReader_Release(dqr);
            }
            IWICBitmapFrameDecode *fr = NULL;
            hr = IWICBitmapDecoder_GetFrame(dec, 0, &fr);
            CHECK(hr == S_OK && fr != NULL, "Decoder GetFrame(0) hr=0x%lx", (unsigned long)hr);
            if (fr) {
                IWICMetadataBlockReader *br = NULL;
                hr = IWICBitmapFrameDecode_QueryInterface(fr, &IID_IWICMetadataBlockReader, (void **)&br);
                CHECK(hr == S_OK && br != NULL, "Frame QI BlockReader hr=0x%lx", (unsigned long)hr);
                if (br) {
                    /* BlockReader is a tear-off whose identity is the owning frame */
                    check_wic_qi_contract((IUnknown *)br, &IID_IWICMetadataBlockReader, &IID_IWICMetadataQueryWriter, noaccess, 1, "BlockReader");
                    IWICMetadataBlockReader_Release(br);
                }
                IWICBitmapFrameDecode_Release(fr);
            }
            IWICBitmapDecoder_Release(dec);
        }
        IWICStream_Release(wstm);
    }

    /* 5. MetadataReaderInfo & MetadataWriterInfo (MetaInfoBase) */
    IWICComponentInfo *ci = NULL;
    hr = IWICImagingFactory_CreateComponentInfo(fac, &CLSID_WICPngTextMetadataReader, &ci);
    CHECK(hr == S_OK && ci != NULL, "CreateComponentInfo PngTextReader hr=0x%lx", (unsigned long)hr);
    if (ci) {
        check_wic_qi_contract((IUnknown *)ci, &IID_IWICMetadataReaderInfo, &IID_IWICMetadataWriterInfo, noaccess, 0, "MetadataReaderInfo");
        IWICMetadataHandlerInfo *hi = NULL;
        CHECK(IWICComponentInfo_QueryInterface(ci, &IID_IWICMetadataHandlerInfo, (void **)&hi) == S_OK && hi,
              "MetadataReaderInfo QI HandlerInfo");
        if (hi) IWICMetadataHandlerInfo_Release(hi);
        IWICComponentInfo_Release(ci);
        ci = NULL;
    }

    hr = IWICImagingFactory_CreateComponentInfo(fac, &CLSID_WICPngTextMetadataWriter, &ci);
    CHECK(hr == S_OK && ci != NULL, "CreateComponentInfo PngTextWriter hr=0x%lx", (unsigned long)hr);
    if (ci) {
        check_wic_qi_contract((IUnknown *)ci, &IID_IWICMetadataWriterInfo, &IID_IWICMetadataReaderInfo, noaccess, 0, "MetadataWriterInfo");
        IWICMetadataHandlerInfo *hi = NULL;
        CHECK(IWICComponentInfo_QueryInterface(ci, &IID_IWICMetadataHandlerInfo, (void **)&hi) == S_OK && hi,
              "MetadataWriterInfo QI HandlerInfo");
        if (hi) IWICMetadataHandlerInfo_Release(hi);
        IWICComponentInfo_Release(ci);
    }

    if (cf) IWICComponentFactory_Release(cf);
    IWICImagingFactory_Release(fac);
    VirtualFree(noaccess, 0, MEM_RELEASE);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_dmusic_terminate_spawn();
    test_wic_meta_com_qi();

    CoUninitialize();
    if (g_fail != 0) {
        fprintf(stderr, "TEST_H33_P2_DMUSIC_WICM_1440 FAILED (%ld passed, %ld failed)\n",
                (long)g_pass, (long)g_fail);
        return 1;
    }
    printf("TEST_H33_P2_DMUSIC_WICM_1440 OK (%ld checks)\n", (long)g_pass);
    return 0;
}
