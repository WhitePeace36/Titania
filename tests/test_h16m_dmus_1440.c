/*
 * Regression tests for Hunt-16 P5C (dmusic, d3drm, dplay, avifil32, msvfw32):
 *   1. H16M-1  : dmusic missing DmSelfPin across retain/com_addref_safe/tt_VariantCopy +
 *                GetLatencyClock unlocked clock_ race + SetDirectSound COM slot probe +
 *                DirectMusicScriptObj VarHolder SEH unwind balance
 *   2. H16M-11 : dmusic SEH unwind leaks (SetSynthSink, ~DirectMusicSynthObj,
 *                DirectMusicSegmentStateObj ctor, Segment::GetTrack, Performance::GetTime,
 *                save_stream)
 *   3. H16M-2  : d3drm missing self-pin across retain_com/SurfHolder +
 *                D3DRMViewport::Init & D3DRMShadow::Init unwind balance + get_d3d safety
 *   4. H16M-8  : d3drm getters unprobed AddRef & unwrapped ComBox SEH unwind leaks +
 *                InitFromSurface old_* sequential release SEH unwind leak
 *   5. H16M-9  : dplay host-heap pointers passed to guest DirectPlay4/8 callbacks (<2GiB on i386)
 *   6. H16M-10 : avifil32 SetFormat & msvfw32 DrawDibDraw/Begin host-heap pointers to guest callbacks
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <oleauto.h>
#include <vfw.h>
#include <initguid.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

/* ================================================================== VEH / SEH unwind harness */

#define EX_H16_UNWIND 0xE0001616u

static jmp_buf g_jb;
static volatile LONG g_armed = 0;
static volatile DWORD g_exc_code = 0;
static DWORD g_main_tid = 0;

static LONG CALLBACK h16_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (GetCurrentThreadId() != g_main_tid || !g_armed)
        return EXCEPTION_CONTINUE_SEARCH;
    if (code == EX_H16_UNWIND || code == EXCEPTION_ACCESS_VIOLATION) {
        g_armed = 0;
        g_exc_code = code;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void check_guest_ptr(const void *p, size_t len, int writable, const char *label)
{
    CHECK(p != NULL, "%s: non-NULL", label);
    if (!p) return;
#if !defined(_WIN64)
    CHECK((uintptr_t)p < 0x80000000u, "%s: i386 non-LAA ptr %p >= 0x80000000", label, p);
#endif
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    SIZE_T vq = VirtualQuery(p, &mbi, sizeof(mbi));
    CHECK(vq >= sizeof(mbi) && mbi.State == MEM_COMMIT,
          "%s: ptr %p must be in guest committed VM (vq=%u state=0x%lx)",
          label, p, (unsigned)vq, (unsigned long)mbi.State);
    if (writable)
        CHECK(!IsBadWritePtr((void *)p, len), "%s: IsBadWritePtr(%p, %u)", label, p, (unsigned)len);
    else
        CHECK(!IsBadReadPtr(p, len), "%s: IsBadReadPtr(%p, %u)", label, p, (unsigned)len);
}

/* ================================================================== Generic mock COM object */

typedef HRESULT (WINAPI *fn_qi_t)(void *, const GUID *, void **);
typedef ULONG   (WINAPI *fn_ul_t)(void *);

typedef struct MockObj {
    void **vtbl;
    LONG addrefs;
    LONG releases;
    void *reent_release_target;   /* if set, AddRef calls Release() on this COM object once */
    ULONG reent_rel_ret;          /* return value of target->Release(); >= 1 means self-pinned */
    int   reent_fired;
    int   throw_on_addref_at;     /* 1-based AddRef count on which to RaiseException */
    int   throw_on_release_at;    /* 1-based Release count on which to RaiseException */
    int   throw_on_slot3;
    int   throw_on_slot5;
    int   throw_on_qi;
    int   slot5_hits;
    void *qi_return_obj;
} MockObj;

static HRESULT WINAPI mock_qi(void *self, const GUID *riid, void **ppv)
{
    MockObj *m = (MockObj *)self;
    (void)riid;
    if (m->throw_on_qi) {
        m->throw_on_qi = 0;
        RaiseException(EX_H16_UNWIND, 0, 0, NULL);
    }
    if (!ppv) return E_POINTER;
    if (m->qi_return_obj) {
        *ppv = m->qi_return_obj;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI mock_addref(void *self)
{
    MockObj *m = (MockObj *)self;
    LONG n = InterlockedIncrement(&m->addrefs);
    if (m->reent_release_target) {
        void *tgt = m->reent_release_target;
        m->reent_release_target = NULL;
        m->reent_fired = 1;
        fn_ul_t pRel = (fn_ul_t)(*(void ***)tgt)[2];
        m->reent_rel_ret = pRel(tgt);
        /* If tgt was NOT self-pinned (reent_rel_ret == 0), tgt is already freed;
         * unwind cleanly so we record the deterministic failure without UAF-aborting later tests. */
        if (m->reent_rel_ret == 0 && g_armed)
            RaiseException(EX_H16_UNWIND, 0, 0, NULL);
    }
    if (m->throw_on_addref_at > 0 && n == m->throw_on_addref_at) {
        m->throw_on_addref_at = 0;
        RaiseException(EX_H16_UNWIND, 0, 0, NULL);
    }
    return (ULONG)n;
}

static ULONG WINAPI mock_release(void *self)
{
    MockObj *m = (MockObj *)self;
    LONG n = InterlockedIncrement(&m->releases);
    if (m->throw_on_release_at > 0 && n == m->throw_on_release_at) {
        m->throw_on_release_at = 0;
        RaiseException(EX_H16_UNWIND, 0, 0, NULL);
    }
    return (ULONG)n;
}

static HRESULT WINAPI mock_slot3(void *self, void *a1)
{
    MockObj *m = (MockObj *)self;
    (void)a1;
    if (m->throw_on_slot3) {
        m->throw_on_slot3 = 0;
        RaiseException(EX_H16_UNWIND, 0, 0, NULL);
    }
    return S_OK;
}

static HRESULT WINAPI mock_slot4(void *self, void *a1)
{
    (void)self; (void)a1;
    return S_OK;
}

static HRESULT WINAPI mock_slot5(void *self, void *a1)
{
    MockObj *m = (MockObj *)self;
    m->slot5_hits++;
    if (m->throw_on_slot5) {
        m->throw_on_slot5 = 0;
        RaiseException(EX_H16_UNWIND, 0, 0, NULL);
    }
    if (a1) *(DWORD *)a1 = 0;
    return S_OK;
}

static HRESULT WINAPI mock_slot_noop(void *self)
{
    (void)self;
    return S_OK;
}

static HRESULT WINAPI mock_slot_get_time(void *self, LONGLONG *pt)
{
    MockObj *m = (MockObj *)self;
    if (m->throw_on_slot3) {
        m->throw_on_slot3 = 0;
        RaiseException(EX_H16_UNWIND, 0, 0, NULL);
    }
    if (pt) *pt = 12345678LL;
    return S_OK;
}

static void *g_mock_vtbl[32] = {
    (void *)mock_qi,
    (void *)mock_addref,
    (void *)mock_release,
    (void *)mock_slot3,
    (void *)mock_slot4,
    (void *)mock_slot5,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot5,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
};

static void *g_clock_vtbl[8] = {
    (void *)mock_qi,
    (void *)mock_addref,
    (void *)mock_release,
    (void *)mock_slot_get_time,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
    (void *)mock_slot_noop,
};

static void mock_init(MockObj *m, void **vt)
{
    memset(m, 0, sizeof(*m));
    m->vtbl = vt ? vt : g_mock_vtbl;
}

static ULONG com_release(void *obj)
{
    return ((fn_ul_t)(*(void ***)obj)[2])(obj);
}

/* ================================================================== 1 & 2. DirectMusic (H16M-1, H16M-11) */

static const GUID kCLSID_DirectMusic            = { 0x636b9f10, 0x0c7d, 0x11d1, { 0x95,0xb2,0x00,0x20,0xaf,0xdc,0x74,0x21 } };
static const GUID kCLSID_DirectMusicSynth       = { 0x58c2b4d0, 0x46e7, 0x11d1, { 0x89,0xac,0x00,0xa0,0xc9,0x05,0x41,0x29 } };
static const GUID kCLSID_DirectMusicSynthSink   = { 0xaec17ce3, 0xa514, 0x11d1, { 0xaf,0xa6,0x00,0xaa,0x00,0x24,0xd8,0xb6 } };
static const GUID kCLSID_DirectMusicSegment     = { 0xd2ac2882, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID kCLSID_DirectMusicPerformance = { 0xd2ac2881, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID kCLSID_DirectMusicBandTrack   = { 0xd2ac2894, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID kCLSID_DirectMusicScript      = { 0x810b5013, 0xe88d, 0x11d2, { 0x8b,0xc1,0x00,0x60,0x08,0x93,0xb1,0xb6 } };

static const GUID kIID_IDirectMusic8            = { 0x2d3629f7, 0x813d, 0x4939, { 0x85,0x08,0xf0,0x5c,0x6b,0x75,0xfd,0x97 } };
static const GUID kIID_IDirectMusicSynth        = { 0x09823661, 0x5c85, 0x11d2, { 0xaf,0xa6,0x00,0xaa,0x00,0x24,0xd8,0xb6 } };
static const GUID kIID_IDirectMusicSynthSink    = { 0x09823663, 0x5c85, 0x11d2, { 0xaf,0xa6,0x00,0xaa,0x00,0x24,0xd8,0xb6 } };
static const GUID kIID_IDirectMusicSegment8     = { 0xc6784488, 0x41a3, 0x418f, { 0xaa,0x15,0xb3,0x50,0x93,0xba,0x42,0xd4 } };
static const GUID kIID_IDirectMusicPerformance8 = { 0x679c4137, 0xc62e, 0x4147, { 0xb2,0xb4,0x9d,0x56,0x9a,0xcb,0x25,0x4c } };
static const GUID kIID_IDirectMusicTrack        = { 0xf96029a1, 0x4282, 0x11d2, { 0x87,0x17,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID kIID_IDirectMusicScript       = { 0x2252373a, 0x5814, 0x489b, { 0x82,0x09,0x31,0xfe,0xde,0xba,0xf1,0x37 } };
static const GUID kGUID_IDirectMusicBand        = { 0xd2ac28ac, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID kCLSID_DirectMusicTempoTrack  = { 0xd2ac2885, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };

typedef HRESULT (WINAPI *fn_hr_1p)(void *, void *);
typedef HRESULT (WINAPI *fn_hr_2p)(void *, void *, void *);

/* Helper: invoke a 1-arg COM method with a re-entrant-releasing mock and verify self-pin */
static void test_dm_selfpin_1p(const char *label, void *obj, int slot, MockObj *m)
{
    m->reent_release_target = obj;
    m->reent_rel_ret = 0;
    m->reent_fired = 0;
    g_exc_code = 0;
    g_armed = 1;
    if (setjmp(g_jb) == 0) {
        fn_hr_1p fn = (fn_hr_1p)(*(void ***)obj)[slot];
        (void)fn(obj, m);
    }
    g_armed = 0;
    CHECK(m->reent_fired == 1, "H16M-1 %s: mock AddRef fired", label);
    CHECK(m->reent_rel_ret >= 1, "H16M-1 %s: self-pin held during AddRef (rel_ret=%lu)", label, (unsigned long)m->reent_rel_ret);
    CHECK(g_exc_code == 0, "H16M-1 %s: no abort/unwind (exc=0x%08lx)", label, (unsigned long)g_exc_code);
    CHECK(m->addrefs == m->releases, "H16M-1 %s: mock refcount balanced (%ld/%ld)", label, (long)m->addrefs, (long)m->releases);
}

static void test_dmusic(void)
{
    void *obj = NULL;
    MockObj m;

    /* 1. DirectMusicSynthObj::SetMasterClock (slot 11) */
    CHECK(CoCreateInstance(&kCLSID_DirectMusicSynth, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicSynth, &obj) == S_OK && obj, "dmusic: create synth");
    if (obj) {
        mock_init(&m, g_clock_vtbl);
        test_dm_selfpin_1p("Synth::SetMasterClock", obj, 11, &m);
    }

    /* 2. DirectMusicSynthSinkObj::SetMasterClock (slot 4) & SetDirectSound (slot 9) */
    obj = NULL;
    CHECK(CoCreateInstance(&kCLSID_DirectMusicSynthSink, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicSynthSink, &obj) == S_OK && obj, "dmusic: create sink");
    if (obj) {
        mock_init(&m, g_clock_vtbl);
        test_dm_selfpin_1p("SynthSink::SetMasterClock", obj, 4, &m);
    }
    obj = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusicSynthSink, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicSynthSink, &obj) == S_OK && obj) {
        mock_init(&m, g_mock_vtbl);
        m.reent_release_target = obj;
        g_exc_code = 0; g_armed = 1;
        if (setjmp(g_jb) == 0) {
            fn_hr_2p fn = (fn_hr_2p)(*(void ***)obj)[9];
            (void)fn(obj, &m, NULL);
        }
        g_armed = 0;
        CHECK(m.reent_fired && m.reent_rel_ret >= 1 && g_exc_code == 0 && m.addrefs == m.releases,
              "H16M-1 SynthSink::SetDirectSound self-pin (fired=%d ret=%lu exc=0x%lx refs=%ld/%ld)",
              m.reent_fired, (unsigned long)m.reent_rel_ret, (unsigned long)g_exc_code, (long)m.addrefs, (long)m.releases);
    }
    /* Review fix #4: SynthSink::SetDirectSound unwind in ~old_buf must still release old_ds */
    obj = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusicSynthSink, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicSynthSink, &obj) == S_OK && obj) {
        MockObj ds1, buf1, ds2, buf2;
        mock_init(&ds1, g_mock_vtbl); mock_init(&buf1, g_mock_vtbl);
        mock_init(&ds2, g_mock_vtbl); mock_init(&buf2, g_mock_vtbl);
        ((fn_hr_2p)(*(void ***)obj)[9])(obj, &ds1, &buf1);
        buf1.throw_on_release_at = 1;
        g_exc_code = 0; g_armed = 1;
        if (setjmp(g_jb) == 0) ((fn_hr_2p)(*(void ***)obj)[9])(obj, &ds2, &buf2);
        g_armed = 0;
        CHECK(g_exc_code == EX_H16_UNWIND && ds1.releases == 1,
              "REV-4 SynthSink::SetDirectSound unwind old_ds released (exc=0x%lx ds1=%ld/%ld)",
              (unsigned long)g_exc_code, (long)ds1.addrefs, (long)ds1.releases);
        com_release(obj);
        CHECK(ds2.addrefs == ds2.releases && buf2.addrefs == buf2.releases,
              "REV-4 SynthSink::SetDirectSound new refs balanced");
    }

    /* 3. DirectMusicObj::SetDirectSound (slot 11) + COM slot probe + SetExternalMasterClock (slot 12) */
    obj = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusic, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusic8, &obj) == S_OK && obj) {
        DWORD bogus[4] = { 0x1234, 0, 0, 0 };
        HRESULT hr_bad = ((fn_hr_2p)(*(void ***)obj)[11])(obj, bogus, NULL);
        CHECK(hr_bad == E_POINTER, "H16M-1 DirectMusic::SetDirectSound rejects non-COM ptr (hr=0x%08lx)", (unsigned long)hr_bad);
        mock_init(&m, g_mock_vtbl);
        m.reent_release_target = obj;
        g_exc_code = 0; g_armed = 1;
        if (setjmp(g_jb) == 0) {
            ((fn_hr_2p)(*(void ***)obj)[11])(obj, &m, NULL);
        }
        g_armed = 0;
        CHECK(m.reent_fired && m.reent_rel_ret >= 1 && g_exc_code == 0 && m.addrefs == m.releases,
              "H16M-1 DirectMusic::SetDirectSound self-pin (fired=%d ret=%lu refs=%ld/%ld)",
              m.reent_fired, (unsigned long)m.reent_rel_ret, (long)m.addrefs, (long)m.releases);
    }
    obj = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusic, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusic8, &obj) == S_OK && obj) {
        mock_init(&m, g_clock_vtbl);
        test_dm_selfpin_1p("DirectMusic::SetExternalMasterClock", obj, 12, &m);
    }

    /* 4. DirectMusicPortObj::GetLatencyClock (slot 8) + SetDirectSound (slot 18) */
    obj = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusic, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusic8, &obj) == S_OK && obj) {
        ((fn_hr_2p)(*(void ***)obj)[11])(obj, NULL, NULL); /* SetDirectSound(NULL, NULL) */
        MockObj clk;
        mock_init(&clk, g_clock_vtbl);
        ((fn_hr_1p)(*(void ***)obj)[12])(obj, &clk); /* SetExternalMasterClock */

        /* CreatePort(GUID_EmulatedMidiPort so synth_ == NULL and port uses clock_ directly!) */
        static const GUID kGUID_Emulated = { 0x79873b20, 0x7d3a, 0x4f35, { 0x9a,0x1c,0x53,0x2a,0x9f,0x11,0x60,0x01 } };
        struct { DWORD dwSize, dwValidParams, dwVoices, dwChannelGroups, dwAudioChannels, dwSampleRate, dwEffectFlags, fShare, dwFeatures; } pp;
        memset(&pp, 0, sizeof(pp));
        pp.dwSize = sizeof(pp);
        void *port = NULL;
        typedef HRESULT (WINAPI *fn_cp)(void *, const GUID *, void *, void **, void *);
        HRESULT cphr = ((fn_cp)(*(void ***)obj)[5])(obj, &kGUID_Emulated, &pp, &port, NULL);
        CHECK(cphr == S_OK && port != NULL, "dmusic: CreatePort emulated (hr=0x%08lx)", (unsigned long)cphr);
        if (port) {
            void *got_clk = NULL;
            clk.reent_release_target = port;
            g_exc_code = 0; g_armed = 1;
            if (setjmp(g_jb) == 0) {
                ((fn_hr_1p)(*(void ***)port)[8])(port, &got_clk); /* GetLatencyClock */
            }
            g_armed = 0;
            if (got_clk) com_release(got_clk);
            CHECK(clk.reent_fired && clk.reent_rel_ret >= 1 && g_exc_code == 0,
                  "H16M-1 Port::GetLatencyClock self-pin (fired=%d ret=%lu exc=0x%lx)",
                  clk.reent_fired, (unsigned long)clk.reent_rel_ret, (unsigned long)g_exc_code);
        }
        /* Also test Port::SetDirectSound self-pin */
        port = NULL;
        if (((fn_cp)(*(void ***)obj)[5])(obj, &kGUID_Emulated, &pp, &port, NULL) == S_OK && port) {
            mock_init(&m, g_mock_vtbl);
            m.reent_release_target = port;
            g_exc_code = 0; g_armed = 1;
            if (setjmp(g_jb) == 0) {
                ((fn_hr_2p)(*(void ***)port)[18])(port, &m, NULL);
            }
            g_armed = 0;
            CHECK(m.reent_fired && m.reent_rel_ret >= 1 && g_exc_code == 0 && m.addrefs == m.releases,
                  "H16M-1 Port::SetDirectSound self-pin (fired=%d ret=%lu refs=%ld/%ld)",
                  m.reent_fired, (unsigned long)m.reent_rel_ret, (long)m.addrefs, (long)m.releases);
        }
        /* Review fix #4: Port::SetDirectSound unwind in ~old_parent must still release old_port */
        port = NULL;
        if (((fn_cp)(*(void ***)obj)[5])(obj, &kGUID_Emulated, &pp, &port, NULL) == S_OK && port) {
            MockObj ds1, ds2;
            mock_init(&ds1, g_mock_vtbl); mock_init(&ds2, g_mock_vtbl);
            ((fn_hr_2p)(*(void ***)port)[18])(port, &ds1, NULL); /* first SetDirectSound sets port_ds_set_ */
            ((fn_hr_2p)(*(void ***)port)[18])(port, &ds1, NULL); /* second puts ds1 in parent & port */
            ds1.throw_on_release_at = ds1.releases + 1;
            g_exc_code = 0; g_armed = 1;
            if (setjmp(g_jb) == 0) ((fn_hr_2p)(*(void ***)port)[18])(port, &ds2, NULL);
            g_armed = 0;
            com_release(port);
            ((fn_hr_2p)(*(void ***)obj)[11])(obj, NULL, NULL);
            CHECK(g_exc_code == EX_H16_UNWIND && ds1.addrefs == ds1.releases,
                  "REV-4 Port::SetDirectSound unwind old_port released (exc=0x%lx ds1=%ld/%ld)",
                  (unsigned long)g_exc_code, (long)ds1.addrefs, (long)ds1.releases);
            CHECK(ds2.addrefs == ds2.releases, "REV-4 Port::SetDirectSound ds2 balanced (%ld/%ld)",
                  (long)ds2.addrefs, (long)ds2.releases);
        }
        com_release(obj);
        CHECK(clk.addrefs == clk.releases, "H16M-1 Port::GetLatencyClock clock ref balance (%ld/%ld)", (long)clk.addrefs, (long)clk.releases);
    }

    /* 5. BandTrack::SetParam (slot 8) */
    obj = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusicBandTrack, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicTrack, &obj) == S_OK && obj) {
        mock_init(&m, g_mock_vtbl);
        m.reent_release_target = obj;
        g_exc_code = 0; g_armed = 1;
        if (setjmp(g_jb) == 0) {
            typedef HRESULT (WINAPI *fn_sp)(void *, const GUID *, LONG, void *);
            ((fn_sp)(*(void ***)obj)[8])(obj, &kGUID_IDirectMusicBand, 0, &m);
        }
        g_armed = 0;
        CHECK(m.reent_fired && m.reent_rel_ret >= 1 && g_exc_code == 0 && m.addrefs == m.releases,
              "H16M-1 BandTrack::SetParam self-pin (fired=%d ret=%lu refs=%ld/%ld)",
              m.reent_fired, (unsigned long)m.reent_rel_ret, (long)m.addrefs, (long)m.releases);
    }

    /* 6. Segment::SetGraph (slot 15) */
    obj = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusicSegment, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicSegment8, &obj) == S_OK && obj) {
        mock_init(&m, g_mock_vtbl);
        test_dm_selfpin_1p("Segment::SetGraph", obj, 15, &m);
    }

    /* 7. Performance::SetGraph (slot 19), AssignPChannel (slot 27), SetDefaultAudioPath (slot 50) */
    obj = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicPerformance8, &obj) == S_OK && obj) {
        mock_init(&m, g_mock_vtbl);
        test_dm_selfpin_1p("Perf::SetGraph", obj, 19, &m);
    }
    obj = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicPerformance8, &obj) == S_OK && obj) {
        mock_init(&m, g_mock_vtbl);
        m.reent_release_target = obj;
        g_exc_code = 0; g_armed = 1;
        if (setjmp(g_jb) == 0) {
            typedef HRESULT (WINAPI *fn_ap)(void *, DWORD, void *, DWORD, DWORD);
            ((fn_ap)(*(void ***)obj)[27])(obj, 0, &m, 1, 0);
        }
        g_armed = 0;
        CHECK(m.reent_fired && m.reent_rel_ret >= 1 && g_exc_code == 0 && m.addrefs == m.releases,
              "H16M-1 Perf::AssignPChannel self-pin (fired=%d ret=%lu refs=%ld/%ld)",
              m.reent_fired, (unsigned long)m.reent_rel_ret, (long)m.addrefs, (long)m.releases);
    }
    obj = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicPerformance8, &obj) == S_OK && obj) {
        mock_init(&m, g_mock_vtbl);
        test_dm_selfpin_1p("Perf::SetDefaultAudioPath", obj, 50, &m);
    }

    /* 8. Script::Init (slot 3), SetVariableVariant (slot 5), SetVariableObject (slot 9) */
    obj = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusicScript, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicScript, &obj) == S_OK && obj) {
        mock_init(&m, g_mock_vtbl);
        m.reent_release_target = obj;
        g_exc_code = 0; g_armed = 1;
        if (setjmp(g_jb) == 0) {
            ((fn_hr_2p)(*(void ***)obj)[3])(obj, &m, NULL);
        }
        g_armed = 0;
        CHECK(m.reent_fired && m.reent_rel_ret >= 1 && g_exc_code == 0 && m.addrefs == m.releases,
              "H16M-1 Script::Init self-pin (fired=%d ret=%lu refs=%ld/%ld)",
              m.reent_fired, (unsigned long)m.reent_rel_ret, (long)m.addrefs, (long)m.releases);
    }
    obj = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusicScript, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicScript, &obj) == S_OK && obj) {
        mock_init(&m, g_mock_vtbl);
        m.reent_release_target = obj;
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_UNKNOWN;
        v.punkVal = (IUnknown *)&m;
        g_exc_code = 0; g_armed = 1;
        if (setjmp(g_jb) == 0) {
            typedef HRESULT (WINAPI *fn_svv)(void *, WCHAR *, VARIANT, BOOL, void *);
            ((fn_svv)(*(void ***)obj)[5])(obj, (WCHAR *)L"long_script_var_name_for_heap_alloc", v, FALSE, NULL);
        }
        g_armed = 0;
        CHECK(m.reent_fired && m.reent_rel_ret >= 1 && g_exc_code == 0 && m.addrefs == m.releases,
              "H16M-1 Script::SetVariableVariant self-pin (fired=%d ret=%lu refs=%ld/%ld)",
              m.reent_fired, (unsigned long)m.reent_rel_ret, (long)m.addrefs, (long)m.releases);
    }
    obj = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusicScript, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicScript, &obj) == S_OK && obj) {
        mock_init(&m, g_mock_vtbl);
        m.reent_release_target = obj;
        g_exc_code = 0; g_armed = 1;
        if (setjmp(g_jb) == 0) {
            typedef HRESULT (WINAPI *fn_svo)(void *, WCHAR *, void *, void *);
            ((fn_svo)(*(void ***)obj)[9])(obj, (WCHAR *)L"long_script_obj_name_for_heap_alloc", &m, NULL);
        }
        g_armed = 0;
        CHECK(m.reent_fired && m.reent_rel_ret >= 1 && g_exc_code == 0 && m.addrefs == m.releases,
              "H16M-1 Script::SetVariableObject self-pin (fired=%d ret=%lu refs=%ld/%ld)",
              m.reent_fired, (unsigned long)m.reent_rel_ret, (long)m.addrefs, (long)m.releases);
    }
    /* H16M-1: Script VarHolder SEH unwind balance on SetVariableVariant / GetVariableVariant */
    obj = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusicScript, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicScript, &obj) == S_OK && obj) {
        typedef HRESULT (WINAPI *fn_svv)(void *, WCHAR *, VARIANT, BOOL, void *);
        typedef HRESULT (WINAPI *fn_gvv)(void *, WCHAR *, VARIANT *, void *);
        MockObj vm;
        mock_init(&vm, g_mock_vtbl);
        VARIANT v, vout;
        VariantInit(&v); VariantInit(&vout);
        v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)&vm;
        CHECK(((fn_svv)(*(void ***)obj)[5])(obj, (WCHAR *)L"long_unwind_var_name_for_heap_alloc", v, FALSE, NULL) == S_OK,
              "H16M-1 Script::SetVariableVariant ok");
        vm.throw_on_addref_at = vm.addrefs + 1;
        g_exc_code = 0; g_armed = 1;
        if (setjmp(g_jb) == 0)
            ((fn_gvv)(*(void ***)obj)[6])(obj, (WCHAR *)L"long_unwind_var_name_for_heap_alloc", &vout, NULL);
        g_armed = 0;
        CHECK(g_exc_code == EX_H16_UNWIND, "H16M-1 Script::GetVariableVariant threw");
        com_release(obj);
        CHECK(vm.releases == 1, "H16M-1 Script VarHolder unwind ref balance (releases=%ld want 1)", (long)vm.releases);
    }
    /* Review fix #3: Script SetVariableVariant/Number/Object overwrite >7-char key with throwing ~old */
    obj = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusicScript, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicScript, &obj) == S_OK && obj) {
        typedef HRESULT (WINAPI *fn_svv)(void *, WCHAR *, VARIANT, BOOL, void *);
        typedef HRESULT (WINAPI *fn_svn)(void *, WCHAR *, LONG, void *);
        typedef HRESULT (WINAPI *fn_svo)(void *, WCHAR *, void *, void *);
        WCHAR *long_k = (WCHAR *)L"long_overwrite_var_name_for_heap_alloc";
        MockObj om1, om2, om3, nm;
        mock_init(&om1, g_mock_vtbl); mock_init(&om2, g_mock_vtbl);
        mock_init(&om3, g_mock_vtbl); mock_init(&nm, g_mock_vtbl);
        ((fn_svo)(*(void ***)obj)[9])(obj, long_k, &om1, NULL);
        om1.throw_on_release_at = 1;
        VARIANT v; VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)&om2;
        g_exc_code = 0; g_armed = 1;
        if (setjmp(g_jb) == 0) ((fn_svv)(*(void ***)obj)[5])(obj, long_k, v, FALSE, NULL);
        g_armed = 0;
        CHECK(g_exc_code == EX_H16_UNWIND && om1.releases == 1, "REV-3 SetVariableVariant ~old unwind");
        om2.throw_on_release_at = 1;
        g_exc_code = 0; g_armed = 1;
        if (setjmp(g_jb) == 0) ((fn_svn)(*(void ***)obj)[7])(obj, long_k, 42, NULL);
        g_armed = 0;
        CHECK(g_exc_code == EX_H16_UNWIND && om2.releases == 1, "REV-3 SetVariableNumber ~old unwind");
        ((fn_svo)(*(void ***)obj)[9])(obj, long_k, &om3, NULL);
        om3.throw_on_release_at = 1;
        g_exc_code = 0; g_armed = 1;
        if (setjmp(g_jb) == 0) ((fn_svo)(*(void ***)obj)[9])(obj, long_k, &nm, NULL);
        g_armed = 0;
        CHECK(g_exc_code == EX_H16_UNWIND && om3.releases == 1, "REV-3 SetVariableObject ~old unwind");
        com_release(obj);
        CHECK(nm.addrefs == nm.releases, "REV-3 Script final var ref balance (%ld/%ld)", (long)nm.addrefs, (long)nm.releases);
    }

    /* 9. H16M-11 SEH unwind leaks in DirectMusic */
    /* 9a. Synth::SetSynthSink unwind in old->Init(nullptr) leaks old & next */
    obj = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusicSynth, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicSynth, &obj) == S_OK && obj) {
        MockObj sk1, sk2;
        mock_init(&sk1, g_mock_vtbl);
        mock_init(&sk2, g_mock_vtbl);
        ((fn_hr_1p)(*(void ***)obj)[14])(obj, &sk1); /* SetSynthSink(sk1) */
        sk1.throw_on_slot3 = 1;
        g_exc_code = 0; g_armed = 1;
        if (setjmp(g_jb) == 0) {
            ((fn_hr_1p)(*(void ***)obj)[14])(obj, &sk2); /* SetSynthSink(sk2) -> sk1->Init(NULL) throws */
        }
        g_armed = 0;
        CHECK(g_exc_code == EX_H16_UNWIND, "H16M-11 SetSynthSink threw");
        com_release(obj);
        CHECK(sk1.addrefs == sk1.releases, "H16M-11 SetSynthSink old sink ref balance (%ld/%ld)", (long)sk1.addrefs, (long)sk1.releases);
        CHECK(sk2.addrefs == sk2.releases, "H16M-11 SetSynthSink next sink ref balance (%ld/%ld)", (long)sk2.addrefs, (long)sk2.releases);
    }

    /* 9b. ~DirectMusicSynthObj unwind in sk->Init(nullptr) leaks sk */
    obj = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusicSynth, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicSynth, &obj) == S_OK && obj) {
        MockObj sk;
        mock_init(&sk, g_mock_vtbl);
        ((fn_hr_1p)(*(void ***)obj)[14])(obj, &sk);
        sk.throw_on_slot3 = 1;
        g_exc_code = 0; g_armed = 1;
        if (setjmp(g_jb) == 0) {
            com_release(obj);
        }
        g_armed = 0;
        CHECK(g_exc_code == EX_H16_UNWIND, "H16M-11 ~Synth threw");
        CHECK(sk.addrefs == sk.releases, "H16M-11 ~Synth sink ref balance (%ld/%ld)", (long)sk.addrefs, (long)sk.releases);
    }

    /* 9c. DirectMusicSegmentStateObj ctor unwind in GetRepeats via PlaySegment leaks state + segment */
    obj = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicPerformance8, &obj) == S_OK && obj) {
        typedef HRESULT (WINAPI *fn_pinit)(void *, void **, void *, HWND);
        typedef HRESULT (WINAPI *fn_pseg)(void *, void *, DWORD, LONGLONG, void **);
        void *dm = NULL;
        if (((fn_pinit)(*(void ***)obj)[3])(obj, &dm, NULL, NULL) == S_OK) {
            MockObj seg;
            mock_init(&seg, g_mock_vtbl);
            seg.throw_on_slot5 = 1; /* GetRepeats is slot 5 */
            g_exc_code = 0; g_armed = 1;
            if (setjmp(g_jb) == 0) {
                ((fn_pseg)(*(void ***)obj)[4])(obj, &seg, 0, 0, NULL);
            }
            g_armed = 0;
            CHECK(g_exc_code == EX_H16_UNWIND, "H16M-11 PlaySegment GetRepeats threw");
            CHECK(seg.addrefs == seg.releases, "H16M-11 SegmentStateObj unwind segment ref balance (%ld/%ld)", (long)seg.addrefs, (long)seg.releases);

            /* Review fix #2: SegmentStateObj::init must NOT call GetRepeats when ComRef::retain(seg) fails */
            void *bad_vtbl[32];
            memcpy(bad_vtbl, g_mock_vtbl, sizeof(bad_vtbl));
            bad_vtbl[1] = NULL; /* non-callable AddRef -> com_addref_safe returns false */
            MockObj src, bad_seg;
            mock_init(&src, g_mock_vtbl);
            mock_init(&bad_seg, bad_vtbl);
            src.qi_return_obj = &bad_seg;
            typedef HRESULT (WINAPI *fn_psegex)(void *, void *, WCHAR *, void *, DWORD, LONGLONG, void **, void *, void *);
            void *st_out = NULL;
            HRESULT hr_ex = ((fn_psegex)(*(void ***)obj)[45])(obj, &src, NULL, NULL, 0, 0, &st_out, NULL, NULL);
            CHECK(hr_ex == S_OK && bad_seg.slot5_hits == 0,
                  "REV-2 SegmentStateObj::init skips GetRepeats on unretained seg (hr=0x%lx hits=%d)",
                  (unsigned long)hr_ex, bad_seg.slot5_hits);
            if (st_out) com_release(st_out);
            if (dm) com_release(dm);
        }
        com_release(obj);
    }

    /* 9d. Segment::GetTrack unwind in QueryInterface leaks snap ComRefs */
    obj = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusicSegment, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicSegment8, &obj) == S_OK && obj) {
        typedef HRESULT (WINAPI *fn_ins)(void *, void *, DWORD);
        typedef HRESULT (WINAPI *fn_gt)(void *, const GUID *, DWORD, DWORD, void **);
        MockObj trk;
        mock_init(&trk, g_mock_vtbl);
        ((fn_ins)(*(void ***)obj)[11])(obj, &trk, 1); /* InsertTrack */
        trk.throw_on_qi = 1;
        void *out_t = NULL;
        g_exc_code = 0; g_armed = 1;
        if (setjmp(g_jb) == 0) {
            ((fn_gt)(*(void ***)obj)[9])(obj, &kCLSID_DirectMusicTempoTrack, 1, 0, &out_t);
        }
        g_armed = 0;
        CHECK(g_exc_code == EX_H16_UNWIND, "H16M-11 Segment::GetTrack threw");
        com_release(obj);
        CHECK(trk.addrefs == trk.releases, "H16M-11 Segment::GetTrack snap ref balance (%ld/%ld)", (long)trk.addrefs, (long)trk.releases);
    }

    /* 9e. Performance::GetTime unwind in clock->GetTime leaks clk ComRef */
    obj = NULL;
    if (CoCreateInstance(&kCLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicPerformance8, &obj) == S_OK && obj) {
        void *dm = NULL;
        if (CoCreateInstance(&kCLSID_DirectMusic, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusic8, &dm) == S_OK && dm) {
            MockObj clk;
            mock_init(&clk, g_clock_vtbl);
            ((fn_hr_1p)(*(void ***)dm)[12])(dm, &clk); /* SetExternalMasterClock */
            typedef HRESULT (WINAPI *fn_pinit)(void *, void **, void *, HWND);
            void *dm_arg = dm;
            if (((fn_pinit)(*(void ***)obj)[3])(obj, &dm_arg, NULL, NULL) == S_OK) {
                clk.throw_on_slot3 = 1;
                LONGLONG rt = 0;
                g_exc_code = 0; g_armed = 1;
                if (setjmp(g_jb) == 0) {
                    typedef HRESULT (WINAPI *fn_gtime)(void *, LONGLONG *, LONG *);
                    ((fn_gtime)(*(void ***)obj)[15])(obj, &rt, NULL);
                }
                g_armed = 0;
                CHECK(g_exc_code == EX_H16_UNWIND, "H16M-11 Performance::GetTime threw");
            }
            com_release(obj);
            com_release(dm);
            CHECK(clk.addrefs == clk.releases, "H16M-11 Performance::GetTime clock ref balance (%ld/%ld)", (long)clk.addrefs, (long)clk.releases);
        } else {
            com_release(obj);
        }
    }
}

/* ================================================================== 3 & 4. D3DRM (H16M-2, H16M-8) */

static void test_d3drm(void)
{
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    HMODULE hrm = LoadLibraryA("d3drm.dll");
    CHECK(hdd != NULL && hrm != NULL, "d3drm: LoadLibrary ddraw/d3drm");
    if (!hdd || !hrm) return;

    typedef HRESULT (WINAPI *fn_ddc)(GUID *, void **, IUnknown *);
    typedef HRESULT (WINAPI *fn_rmc)(void **);
    fn_ddc pDDC = (fn_ddc)GetProcAddress(hdd, "DirectDrawCreate");
    fn_rmc pRMC = (fn_rmc)GetProcAddress(hrm, "Direct3DRMCreate");
    CHECK(pDDC && pRMC, "d3drm: exports");
    if (!pDDC || !pRMC) return;

    void *dd = NULL, *rm = NULL;
    CHECK(pDDC(NULL, &dd, NULL) == S_OK && dd, "d3drm: DirectDrawCreate");
    CHECK(pRMC(&rm) == S_OK && rm, "d3drm: Direct3DRMCreate");
    if (!dd || !rm) return;

    /* Create DDraw surface with DDSCAPS_3DDEVICE */
    typedef HRESULT (WINAPI *fn_scl)(void *, HWND, DWORD);
    typedef HRESULT (WINAPI *fn_cs)(void *, void *, void **, void *);
    ((fn_scl)(*(void ***)dd)[20])(dd, NULL, 8);
    struct {
        DWORD dwSize, dwFlags, dwHeight, dwWidth;
        LONG lPitch;
        DWORD dwBackBufferCount, dwMipMapCount, dwAlphaBitDepth, dwReserved;
        void *lpSurface;
        DWORD ck[8];
        DWORD pf[8];
        DWORD ddsCaps;
    } sd;
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    sd.dwFlags = 1u | 2u | 4u;
    sd.dwWidth = 64;
    sd.dwHeight = 64;
    sd.ddsCaps = 0x00000840u | 0x00002000u; /* OFFSCREENPLAIN | SYSTEMMEMORY | 3DDEVICE */
    void *surf = NULL;
    CHECK(((fn_cs)(*(void ***)dd)[6])(dd, &sd, &surf, NULL) == S_OK && surf, "d3drm: CreateSurface");
    if (!surf) return;

    /* Helper to create fresh D3DRM_D3DDevice1::V3 via CreateDeviceFromSurface + QI(ID3DDevice3) */
    static const GUID kIID_ID3DDevice3 = { 0xb0ab3b60, 0x33d7, 0x11d1, { 0xa9,0x81,0x00,0xc0,0x4f,0xd7,0xb1,0x74 } };
    typedef HRESULT (WINAPI *fn_cdfs)(void *, GUID *, void *, void *, void **);
    typedef HRESULT (WINAPI *fn_cshad)(void *, void *, void *, float, float, float, float, float, float, void **);
    typedef HRESULT (WINAPI *fn_cvp)(void *, void *, void *, DWORD, DWORD, DWORD, DWORD, void **);

    /* 1. H16M-2: D3DRM_D3DDevice1::AddViewport (V3 slot 5), SetCurrentViewport (slot 12), SetRenderTarget (slot 14) self-pin */
    for (int which = 0; which < 3; which++) {
        void *rmdev = NULL, *d3d1 = NULL, *d3d3 = NULL;
        if (((fn_cdfs)(*(void ***)rm)[15])(rm, NULL, dd, surf, &rmdev) == S_OK && rmdev) {
            if (((fn_hr_1p)(*(void ***)rmdev)[33])(rmdev, &d3d1) == S_OK && d3d1) {
                ((fn_qi_t)(*(void ***)d3d1)[0])(d3d1, &kIID_ID3DDevice3, &d3d3);
                com_release(d3d1);
            }
            com_release(rmdev);
        }
        CHECK(d3d3 != NULL, "d3drm: got ID3DDevice3 (%d)", which);
        if (!d3d3) continue;
        MockObj m;
        mock_init(&m, g_mock_vtbl);
        m.reent_release_target = d3d3;
        g_exc_code = 0; g_armed = 1;
        if (setjmp(g_jb) == 0) {
            if (which == 0) ((fn_hr_1p)(*(void ***)d3d3)[5])(d3d3, &m);
            else if (which == 1) ((fn_hr_1p)(*(void ***)d3d3)[12])(d3d3, &m);
            else {
                typedef HRESULT (WINAPI *fn_srt)(void *, void *, DWORD);
                ((fn_srt)(*(void ***)d3d3)[14])(d3d3, &m, 0);
            }
        }
        g_armed = 0;
        CHECK(m.reent_fired && m.reent_rel_ret >= 1 && g_exc_code == 0 && m.addrefs == m.releases,
              "H16M-2 D3DDevice3[%d] self-pin (fired=%d ret=%lu exc=0x%lx refs=%ld/%ld)",
              which, m.reent_fired, (unsigned long)m.reent_rel_ret, (unsigned long)g_exc_code, (long)m.addrefs, (long)m.releases);
    }

    /* 2. H16M-2 + H16M-8: D3DRM_D3DDevice1 NextViewport / GetCurrentViewport / GetDirect3D */
    {
        void *rmdev = NULL, *d3d1 = NULL, *d3d3 = NULL;
        if (((fn_cdfs)(*(void ***)rm)[15])(rm, NULL, dd, surf, &rmdev) == S_OK && rmdev) {
            if (((fn_hr_1p)(*(void ***)rmdev)[33])(rmdev, &d3d1) == S_OK && d3d1) {
                ((fn_qi_t)(*(void ***)d3d1)[0])(d3d1, &kIID_ID3DDevice3, &d3d3);
                com_release(d3d1);
            }
            com_release(rmdev);
        }
        if (d3d3) {
            void *got_d3d = NULL;
            HRESULT gdhr = ((fn_hr_1p)(*(void ***)d3d3)[11])(d3d3, &got_d3d);
            CHECK(gdhr == S_OK && got_d3d != NULL, "H16M-2 get_d3d ok (hr=0x%08lx)", (unsigned long)gdhr);
            if (got_d3d) com_release(got_d3d);

            MockObj vp;
            mock_init(&vp, g_mock_vtbl);
            ((fn_hr_1p)(*(void ***)d3d3)[5])(d3d3, &vp);  /* AddViewport */
            ((fn_hr_1p)(*(void ***)d3d3)[12])(d3d3, &vp); /* SetCurrentViewport */

            /* H16M-8: corrupt vtable -> NextViewport & GetCurrentViewport must return E_POINTER without crashing */
            void **saved_vt = vp.vtbl;
            vp.vtbl = (void **)0x1000;
            void *outp = NULL;
            typedef HRESULT (WINAPI *fn_nvp)(void *, void *, void **, DWORD);
            g_exc_code = 0; g_armed = 1;
            HRESULT hr_nv = E_FAIL, hr_gc = E_FAIL;
            if (setjmp(g_jb) == 0) {
                hr_nv = ((fn_nvp)(*(void ***)d3d3)[7])(d3d3, NULL, &outp, 2 /* HEAD */);
                hr_gc = ((fn_hr_1p)(*(void ***)d3d3)[13])(d3d3, &outp);
            }
            g_armed = 0;
            vp.vtbl = saved_vt;
            CHECK(g_exc_code == 0 && hr_nv == E_POINTER && hr_gc == E_POINTER,
                  "H16M-8 NextViewport/GetCurrentViewport bad vtbl safe (exc=0x%lx nv=0x%lx gc=0x%lx)",
                  (unsigned long)g_exc_code, (unsigned long)hr_nv, (unsigned long)hr_gc);

            /* H16M-8: SEH unwind in AddRef during NextViewport & GetCurrentViewport must not leak ComBox */
            vp.throw_on_addref_at = vp.addrefs + 1;
            g_exc_code = 0; g_armed = 1;
            if (setjmp(g_jb) == 0) ((fn_nvp)(*(void ***)d3d3)[7])(d3d3, NULL, &outp, 2);
            g_armed = 0;
            CHECK(g_exc_code == EX_H16_UNWIND, "H16M-8 NextViewport threw");

            vp.throw_on_addref_at = vp.addrefs + 1;
            g_exc_code = 0; g_armed = 1;
            if (setjmp(g_jb) == 0) ((fn_hr_1p)(*(void ***)d3d3)[13])(d3d3, &outp);
            g_armed = 0;
            CHECK(g_exc_code == EX_H16_UNWIND, "H16M-8 GetCurrentViewport threw");

            com_release(d3d3);
            /* Note: two throwing AddRefs incremented addrefs before throwing without returning an out-ref;
             * stored ComBox refs (2: vps_ + cur_vp_) must both be released -> releases == 2! */
            CHECK(vp.releases == 2, "H16M-8 D3DDevice3 ComBox unwind leak check (releases=%ld want 2)", (long)vp.releases);
        }
    }

    /* 3. H16M-2 + H16M-8: D3DRMShadow Init/SetVisual/SetLight self-pin + GetVisual/GetLight vtbl probe & unwind */
    {
        MockObj vis, lt;
        mock_init(&vis, g_mock_vtbl);
        mock_init(&lt, g_mock_vtbl);
        void *sh = NULL;
        CHECK(((fn_cshad)(*(void ***)rm)[19])(rm, &vis, &lt, 0,0,0, 0,1,0, &sh) == S_OK && sh, "d3drm: CreateShadow");
        if (sh) {
            /* Bad vtbl on GetVisual (slot 12) and GetLight (slot 14) */
            void **sv1 = vis.vtbl, **sv2 = lt.vtbl;
            vis.vtbl = (void **)0x1000;
            lt.vtbl = (void **)0x1000;
            void *outp = NULL;
            g_exc_code = 0; g_armed = 1;
            HRESULT hr_gv = E_FAIL, hr_gl = E_FAIL;
            if (setjmp(g_jb) == 0) {
                hr_gv = ((fn_hr_1p)(*(void ***)sh)[12])(sh, &outp);
                hr_gl = ((fn_hr_1p)(*(void ***)sh)[14])(sh, &outp);
            }
            g_armed = 0;
            vis.vtbl = sv1; lt.vtbl = sv2;
            CHECK(g_exc_code == 0 && hr_gv == E_POINTER && hr_gl == E_POINTER,
                  "H16M-8 Shadow GetVisual/GetLight bad vtbl safe (exc=0x%lx gv=0x%lx gl=0x%lx)",
                  (unsigned long)g_exc_code, (unsigned long)hr_gv, (unsigned long)hr_gl);

            /* SEH unwind in GetVisual / GetLight must not leak ComBox */
            vis.throw_on_addref_at = vis.addrefs + 1;
            g_exc_code = 0; g_armed = 1;
            if (setjmp(g_jb) == 0) ((fn_hr_1p)(*(void ***)sh)[12])(sh, &outp);
            g_armed = 0;
            lt.throw_on_addref_at = lt.addrefs + 1;
            g_exc_code = 0; g_armed = 1;
            if (setjmp(g_jb) == 0) ((fn_hr_1p)(*(void ***)sh)[14])(sh, &outp);
            g_armed = 0;

            /* SetVisual (slot 13) self-pin */
            MockObj vis2;
            mock_init(&vis2, g_mock_vtbl);
            vis2.reent_release_target = sh;
            g_exc_code = 0; g_armed = 1;
            if (setjmp(g_jb) == 0) {
                typedef HRESULT (WINAPI *fn_sv)(void *, void *, DWORD);
                ((fn_sv)(*(void ***)sh)[13])(sh, &vis2, 0);
            }
            g_armed = 0;
            CHECK(vis2.reent_fired && vis2.reent_rel_ret >= 1 && g_exc_code == 0 && vis2.addrefs == vis2.releases,
                  "H16M-2 Shadow::SetVisual self-pin (fired=%d ret=%lu refs=%ld/%ld)",
                  vis2.reent_fired, (unsigned long)vis2.reent_rel_ret, (long)vis2.addrefs, (long)vis2.releases);
            CHECK(vis.releases == 1 && lt.releases == 1,
                  "H16M-8 Shadow ComBox unwind leak check (vis=%ld lt=%ld want 1/1)", (long)vis.releases, (long)lt.releases);
        }

        /* Shadow::SetLight (slot 15) self-pin */
        mock_init(&vis, g_mock_vtbl);
        mock_init(&lt, g_mock_vtbl);
        sh = NULL;
        if (((fn_cshad)(*(void ***)rm)[19])(rm, &vis, &lt, 0,0,0, 0,1,0, &sh) == S_OK && sh) {
            MockObj lt2;
            mock_init(&lt2, g_mock_vtbl);
            lt2.reent_release_target = sh;
            g_exc_code = 0; g_armed = 1;
            if (setjmp(g_jb) == 0) {
                typedef HRESULT (WINAPI *fn_sl)(void *, void *, DWORD);
                ((fn_sl)(*(void ***)sh)[15])(sh, &lt2, 0);
            }
            g_armed = 0;
            CHECK(lt2.reent_fired && lt2.reent_rel_ret >= 1 && g_exc_code == 0 && lt2.addrefs == lt2.releases,
                  "H16M-2 Shadow::SetLight self-pin (fired=%d ret=%lu refs=%ld/%ld)",
                  lt2.reent_fired, (unsigned long)lt2.reent_rel_ret, (long)lt2.addrefs, (long)lt2.releases);
        }

        /* Shadow::Init (slot 11) self-pin + unwind leak of nv when lt AddRef throws */
        mock_init(&vis, g_mock_vtbl);
        mock_init(&lt, g_mock_vtbl);
        sh = NULL;
        if (((fn_cshad)(*(void ***)rm)[19])(rm, &vis, &lt, 0,0,0, 0,1,0, &sh) == S_OK && sh) {
            MockObj nv, nl;
            mock_init(&nv, g_mock_vtbl);
            mock_init(&nl, g_mock_vtbl);
            nl.throw_on_addref_at = 1;
            g_exc_code = 0; g_armed = 1;
            if (setjmp(g_jb) == 0) {
                typedef HRESULT (WINAPI *fn_si)(void *, void *, void *, float, float, float, float, float, float);
                ((fn_si)(*(void ***)sh)[11])(sh, &nv, &nl, 0,0,0, 0,1,0);
            }
            g_armed = 0;
            CHECK(g_exc_code == EX_H16_UNWIND && nv.addrefs == 1 && nv.releases == 1,
                  "H16M-2 Shadow::Init unwind nv balance (%ld/%ld)", (long)nv.addrefs, (long)nv.releases);

            /* Review fix #4: Shadow::Init unwind in ~ol must still release ov */
            mock_init(&nv, g_mock_vtbl);
            mock_init(&nl, g_mock_vtbl);
            lt.throw_on_release_at = 1;
            g_exc_code = 0; g_armed = 1;
            if (setjmp(g_jb) == 0) {
                typedef HRESULT (WINAPI *fn_si)(void *, void *, void *, float, float, float, float, float, float);
                ((fn_si)(*(void ***)sh)[11])(sh, &nv, &nl, 0,0,0, 0,1,0);
            }
            g_armed = 0;
            CHECK(g_exc_code == EX_H16_UNWIND && vis.releases == 1,
                  "REV-4 Shadow::Init unwind ov released (exc=0x%lx vis=%ld/%ld)",
                  (unsigned long)g_exc_code, (long)vis.addrefs, (long)vis.releases);

            MockObj nv2, nl2;
            mock_init(&nv2, g_mock_vtbl);
            mock_init(&nl2, g_mock_vtbl);
            nv2.reent_release_target = sh;
            g_exc_code = 0; g_armed = 1;
            if (setjmp(g_jb) == 0) {
                typedef HRESULT (WINAPI *fn_si)(void *, void *, void *, float, float, float, float, float, float);
                ((fn_si)(*(void ***)sh)[11])(sh, &nv2, &nl2, 0,0,0, 0,1,0);
            }
            g_armed = 0;
            CHECK(nv2.reent_fired && nv2.reent_rel_ret >= 1 && g_exc_code == 0 && nv2.addrefs == nv2.releases,
                  "H16M-2 Shadow::Init self-pin (fired=%d ret=%lu refs=%ld/%ld)",
                  nv2.reent_fired, (unsigned long)nv2.reent_rel_ret, (long)nv2.addrefs, (long)nv2.releases);
            CHECK(nv.addrefs == nv.releases && nl.addrefs == nl.releases,
                  "REV-4 Shadow::Init intermediate refs balanced");
        }
    }

    /* 4. H16M-2 + H16M-8: D3DRMViewport Init self-pin/unwind + GetDevice/GetCamera unwind + D3DViewportImpl NextLight */
    {
        MockObj dev, cam;
        mock_init(&dev, g_mock_vtbl);
        mock_init(&cam, g_mock_vtbl);
        void *vp = NULL;
        CHECK(((fn_cvp)(*(void ***)rm)[20])(rm, &dev, &cam, 0, 0, 64, 64, &vp) == S_OK && vp, "d3drm: CreateViewport");
        if (vp) {
            /* H16M-8: GetDevice (slot 26) & GetCamera (slot 25) unwind must not leak ComBox */
            void *outp = NULL;
            dev.throw_on_addref_at = dev.addrefs + 1;
            g_exc_code = 0; g_armed = 1;
            if (setjmp(g_jb) == 0) ((fn_hr_1p)(*(void ***)vp)[26])(vp, &outp);
            g_armed = 0;
            cam.throw_on_addref_at = cam.addrefs + 1;
            g_exc_code = 0; g_armed = 1;
            if (setjmp(g_jb) == 0) ((fn_hr_1p)(*(void ***)vp)[25])(vp, &outp);
            g_armed = 0;

            /* D3DViewportImpl::NextLight (slot 15) bad vtbl + unwind */
            MockObj lt;
            mock_init(&lt, g_mock_vtbl);
            int had_d3dvp = 0;
            void *d3dvp = NULL;
            if (((fn_hr_1p)(*(void ***)vp)[38])(vp, &d3dvp) == S_OK && d3dvp) {
                had_d3dvp = 1;
                ((fn_hr_1p)(*(void ***)d3dvp)[13])(d3dvp, &lt); /* AddLight */
                void **sv = lt.vtbl;
                lt.vtbl = (void **)0x1000;
                typedef HRESULT (WINAPI *fn_nl)(void *, void *, void **, DWORD);
                HRESULT hr_nl = E_FAIL;
                g_exc_code = 0; g_armed = 1;
                if (setjmp(g_jb) == 0) hr_nl = ((fn_nl)(*(void ***)d3dvp)[15])(d3dvp, NULL, &outp, 2);
                g_armed = 0;
                lt.vtbl = sv;
                CHECK(g_exc_code == 0 && hr_nl == E_POINTER, "H16M-8 NextLight bad vtbl safe (exc=0x%lx hr=0x%lx)", (unsigned long)g_exc_code, (unsigned long)hr_nl);

                lt.throw_on_addref_at = lt.addrefs + 1;
                g_exc_code = 0; g_armed = 1;
                if (setjmp(g_jb) == 0) ((fn_nl)(*(void ***)d3dvp)[15])(d3dvp, NULL, &outp, 2);
                g_armed = 0;
                com_release(d3dvp);
            }

            /* H16M-2: Viewport::Init unwind in retain_com(dev) must not leak nc */
            MockObj ndev, ncam;
            mock_init(&ndev, g_mock_vtbl);
            mock_init(&ncam, g_mock_vtbl);
            ndev.throw_on_addref_at = 1;
            g_exc_code = 0; g_armed = 1;
            if (setjmp(g_jb) == 0) {
                typedef HRESULT (WINAPI *fn_vi)(void *, void *, void *, DWORD, DWORD, DWORD, DWORD);
                ((fn_vi)(*(void ***)vp)[11])(vp, &ndev, &ncam, 0, 0, 32, 32);
            }
            g_armed = 0;
            CHECK(g_exc_code == EX_H16_UNWIND && ncam.addrefs == 1 && ncam.releases == 1,
                  "H16M-2 Viewport::Init unwind nc balance (%ld/%ld)", (long)ncam.addrefs, (long)ncam.releases);

            /* Review fix #4: Viewport::Init unwind in ~oc must still release od */
            mock_init(&ndev, g_mock_vtbl);
            mock_init(&ncam, g_mock_vtbl);
            cam.throw_on_release_at = 1;
            g_exc_code = 0; g_armed = 1;
            if (setjmp(g_jb) == 0) {
                typedef HRESULT (WINAPI *fn_vi)(void *, void *, void *, DWORD, DWORD, DWORD, DWORD);
                ((fn_vi)(*(void ***)vp)[11])(vp, &ndev, &ncam, 0, 0, 32, 32);
            }
            g_armed = 0;
            CHECK(g_exc_code == EX_H16_UNWIND && dev.releases == 1,
                  "REV-4 Viewport::Init unwind od released (exc=0x%lx dev=%ld/%ld)",
                  (unsigned long)g_exc_code, (long)dev.addrefs, (long)dev.releases);

            /* H16M-2: Viewport::Init self-pin during retain_com(cam) */
            MockObj ndev2, ncam2;
            mock_init(&ndev2, g_mock_vtbl);
            mock_init(&ncam2, g_mock_vtbl);
            ncam2.reent_release_target = vp;
            g_exc_code = 0; g_armed = 1;
            if (setjmp(g_jb) == 0) {
                typedef HRESULT (WINAPI *fn_vi)(void *, void *, void *, DWORD, DWORD, DWORD, DWORD);
                ((fn_vi)(*(void ***)vp)[11])(vp, &ndev2, &ncam2, 0, 0, 32, 32);
            }
            g_armed = 0;
            CHECK(ncam2.reent_fired && ncam2.reent_rel_ret >= 1 && g_exc_code == 0 && ncam2.addrefs == ncam2.releases,
                  "H16M-2 Viewport::Init self-pin (fired=%d ret=%lu refs=%ld/%ld)",
                  ncam2.reent_fired, (unsigned long)ncam2.reent_rel_ret, (long)ncam2.addrefs, (long)ncam2.releases);
            CHECK(ndev.addrefs == ndev.releases && ncam.addrefs == ncam.releases,
                  "REV-4 Viewport::Init intermediate refs balanced");
            if (had_d3dvp)
                CHECK(lt.releases == 1, "H16M-8 NextLight ComBox unwind leak check (releases=%ld want 1)", (long)lt.releases);
            CHECK(dev.releases == 1 && cam.releases == 1,
                  "H16M-8 Viewport GetDevice/GetCamera ComBox unwind leak check (dev=%ld cam=%ld want 1/1)",
                  (long)dev.releases, (long)cam.releases);
        }
    }

    /* 5. H16M-8: D3DRMDevice::InitFromSurface old_* sequential release unwind leak */
    {
        void *rmdev = NULL;
        MockObj mdd1, msurf1, mdd2, msurf2;
        mock_init(&mdd1, g_mock_vtbl);
        mock_init(&msurf1, g_mock_vtbl);
        mock_init(&mdd2, g_mock_vtbl);
        mock_init(&msurf2, g_mock_vtbl);
        if (((fn_cdfs)(*(void ***)rm)[15])(rm, NULL, &mdd1, &msurf1, &rmdev) == S_OK && rmdev) {
            /* Re-init with mdd2/msurf2; make msurf1's Release (old_rt) throw -> old_dd (mdd1) must STILL be released! */
            msurf1.throw_on_release_at = msurf1.releases + 1;
            g_exc_code = 0; g_armed = 1;
            if (setjmp(g_jb) == 0) {
                typedef HRESULT (WINAPI *fn_ifs)(void *, GUID *, void *, void *);
                ((fn_ifs)(*(void ***)rmdev)[35])(rmdev, NULL, &mdd2, &msurf2);
            }
            g_armed = 0;
            com_release(rmdev);
            CHECK(g_exc_code == EX_H16_UNWIND, "H16M-8 InitFromSurface old_rt release threw");
            CHECK(mdd1.addrefs == mdd1.releases, "H16M-8 InitFromSurface old_dd released on unwind (%ld/%ld)",
                  (long)mdd1.addrefs, (long)mdd1.releases);
        }
    }

    com_release(surf);
    com_release(rm);
    com_release(dd);
}

/* ================================================================== 5. DirectPlay (H16M-9) */

static const GUID kCLSID_DP8Peer    = { 0x286f484d, 0x375e, 0x4458, { 0xa2,0x72,0xb1,0x38,0xe2,0xf8,0x0a,0x6a } };
static const GUID kIID_IDP8Peer     = { 0x5102dacf, 0x241b, 0x11d3, { 0xae,0xa7,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID kCLSID_DP8Addr    = { 0x934a9523, 0xa3ca, 0x4bc5, { 0xad,0xa0,0xd6,0xd9,0x5d,0x97,0x94,0x21 } };
static const GUID kIID_IDP8Addr     = { 0x83783300, 0x4063, 0x4c8a, { 0x9d,0xb3,0x82,0x83,0x0a,0x7f,0xeb,0x31 } };
static const GUID kCLSID_DP8TCPIP   = { 0xebfe7ba0, 0x628d, 0x11d2, { 0xae,0x0f,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID kIID_IDP4W        = { 0x0ab1c530, 0x4745, 0x11d1, { 0xa7,0xa1,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID kIID_IDP4A        = { 0x0ab1c531, 0x4745, 0x11d1, { 0xa7,0xa1,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID kDPSPGUID_TCPIP   = { 0x36eed7e0, 0x7650, 0x11d0, { 0x9e,0xfb,0x00,0xaa,0x00,0x44,0x38,0x77 } };
static const GUID kTestAppGuid      = { 0x16161440, 0x2026, 0x4567, { 0x89,0xab,0xcd,0xef,0x01,0x23,0x45,0x67 } };

typedef struct {
    DWORD  dwSize, dwFlags;
    GUID   guidInstance, guidApplication;
    DWORD  dwMaxPlayers, dwCurrentPlayers;
    WCHAR *pwszSessionName, *pwszPassword;
    void  *pvReservedData;
    DWORD  dwReservedDataSize;
    void  *pvApplicationReservedData;
    DWORD  dwApplicationReservedDataSize;
} DP8_APP_DESC;

typedef struct {
    DWORD dwSize;
    void *pAddressSender;
    void *pAddressDevice;
    const DP8_APP_DESC *pApplicationDescription;
    void *pvResponseData;
    DWORD dwResponseDataSize;
    void *pvUserContext;
    DWORD dwRoundTripLatencyMS;
} DP8_ENUM_RESP;

typedef struct {
    DWORD dwSize, dwFlags;
    union { WCHAR *lpszShortName; char *lpszShortNameA; };
    union { WCHAR *lpszLongName;  char *lpszLongNameA; };
} DP4_NAME;

typedef struct {
    DWORD dwSize, dwFlags;
    GUID  guidInstance, guidApplication;
    DWORD dwMaxPlayers, dwCurrentPlayers;
    union { WCHAR *lpszSessionName; char *lpszSessionNameA; };
    union { WCHAR *lpszPassword;    char *lpszPasswordA; };
    DWORD dwReserved1, dwReserved2;
    DWORD dwUser1, dwUser2, dwUser3, dwUser4;
} DP4_SESS_DESC2;

static int g_dp8_enum_hits = 0;
static HRESULT WINAPI dp8_msg_handler(void *ctx, DWORD msgid, void *msg)
{
    (void)ctx;
    if (msgid == 0xFFFF000Bu /* DPN_MSGID_ENUM_HOSTS_RESPONSE */ && msg) {
        DP8_ENUM_RESP *r = (DP8_ENUM_RESP *)msg;
        g_dp8_enum_hits++;
        check_guest_ptr(r->pApplicationDescription, sizeof(DP8_APP_DESC), 0, "H16M-9 dp8 pApplicationDescription");
        if (r->pApplicationDescription) {
            check_guest_ptr(r->pApplicationDescription->pwszSessionName, 2, 0, "H16M-9 dp8 pwszSessionName");
            if (r->pApplicationDescription->pwszSessionName)
                CHECK(wcscmp(r->pApplicationDescription->pwszSessionName, L"H16M9_Session") == 0, "H16M-9 dp8 session name match");
            check_guest_ptr(r->pApplicationDescription->pvApplicationReservedData, 4, 0, "H16M-9 dp8 app_reserved");
        }
    }
    return S_OK;
}

static int g_dp4_player_hits = 0;
static BOOL WINAPI dp4_enum_players_cb_w(DWORD id, DWORD type, const DP4_NAME *dn, DWORD flags, void *ctx)
{
    (void)id; (void)type; (void)flags; (void)ctx;
    g_dp4_player_hits++;
    check_guest_ptr(dn, sizeof(*dn), 0, "H16M-9 dp4W DPNAME");
    if (dn) {
        check_guest_ptr(dn->lpszShortName, 2, 0, "H16M-9 dp4W short");
        check_guest_ptr(dn->lpszLongName, 2, 0, "H16M-9 dp4W long");
        if (dn->lpszShortName) CHECK(wcscmp(dn->lpszShortName, L"PShortNameW_1234567890") == 0, "H16M-9 dp4W short match");
        if (dn->lpszLongName)  CHECK(wcscmp(dn->lpszLongName, L"PLongNameW_1234567890") == 0, "H16M-9 dp4W long match");
    }
    return TRUE;
}

static BOOL WINAPI dp4_enum_players_cb_a(DWORD id, DWORD type, const DP4_NAME *dn, DWORD flags, void *ctx)
{
    (void)id; (void)type; (void)flags; (void)ctx;
    g_dp4_player_hits++;
    check_guest_ptr(dn, sizeof(*dn), 0, "H16M-9 dp4A DPNAME");
    if (dn) {
        check_guest_ptr(dn->lpszShortNameA, 1, 0, "H16M-9 dp4A short");
        check_guest_ptr(dn->lpszLongNameA, 1, 0, "H16M-9 dp4A long");
        if (dn->lpszShortNameA) CHECK(strcmp(dn->lpszShortNameA, "PShortNameW_1234567890") == 0, "H16M-9 dp4A short match");
        if (dn->lpszLongNameA)  CHECK(strcmp(dn->lpszLongNameA, "PLongNameW_1234567890") == 0, "H16M-9 dp4A long match");
    }
    return TRUE;
}

static void test_dplay(void)
{
    /* 1. DirectPlay8 EnumHosts */
    void *host = NULL, *cli = NULL, *haddr = NULL, *daddr = NULL;
    if (CoCreateInstance(&kCLSID_DP8Peer, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Peer, &host) == S_OK &&
        CoCreateInstance(&kCLSID_DP8Peer, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Peer, &cli) == S_OK &&
        CoCreateInstance(&kCLSID_DP8Addr, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Addr, &haddr) == S_OK &&
        CoCreateInstance(&kCLSID_DP8Addr, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Addr, &daddr) == S_OK) {
        typedef HRESULT (WINAPI *fn_dp8_init)(void *, void *, void *, DWORD);
        typedef HRESULT (WINAPI *fn_dp8_sp)(void *, const GUID *);
        typedef HRESULT (WINAPI *fn_dp8_host)(void *, const DP8_APP_DESC *, void **, DWORD, void *, void *, void *, DWORD);
        typedef HRESULT (WINAPI *fn_dp8_eh)(void *, DP8_APP_DESC *, void *, void *, void *, DWORD, DWORD, DWORD, DWORD, void *, DWORD *, DWORD);
        ((fn_dp8_init)(*(void ***)host)[3])(host, NULL, (void *)dp8_msg_handler, 0);
        ((fn_dp8_init)(*(void ***)cli)[3])(cli, NULL, (void *)dp8_msg_handler, 0);
        ((fn_dp8_sp)(*(void ***)haddr)[13])(haddr, &kCLSID_DP8TCPIP);
        ((fn_dp8_sp)(*(void ***)daddr)[13])(daddr, &kCLSID_DP8TCPIP);

        BYTE app_res[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        DP8_APP_DESC ad;
        memset(&ad, 0, sizeof(ad));
        ad.dwSize = sizeof(ad);
        ad.guidApplication = kTestAppGuid;
        ad.dwMaxPlayers = 4;
        ad.pwszSessionName = (WCHAR *)L"H16M9_Session";
        ad.pvApplicationReservedData = app_res;
        ad.dwApplicationReservedDataSize = sizeof(app_res);
        HRESULT hr_h = ((fn_dp8_host)(*(void ***)host)[9])(host, &ad, &haddr, 1, NULL, NULL, NULL, 0);
        CHECK(hr_h == S_OK, "dplay: dp8 Host (hr=0x%08lx)", (unsigned long)hr_h);

        DP8_APP_DESC qd;
        memset(&qd, 0, sizeof(qd));
        qd.dwSize = sizeof(qd);
        qd.guidApplication = kTestAppGuid;
        g_dp8_enum_hits = 0;
        HRESULT hr_e = ((fn_dp8_eh)(*(void ***)cli)[25])(cli, &qd, haddr, daddr, NULL, 0, 1, 0, 0, NULL, NULL, 0x80000000u /* DPNENUMHOSTS_SYNC */);
        CHECK(hr_e == S_OK && g_dp8_enum_hits >= 1, "H16M-9 dp8 EnumHosts hits=%d (hr=0x%08lx)", g_dp8_enum_hits, (unsigned long)hr_e);
    }
    if (daddr) com_release(daddr);
    if (haddr) com_release(haddr);
    if (cli) com_release(cli);
    if (host) com_release(host);

    /* 2. DirectPlay4 EnumPlayers & EnumGroupPlayers (W and A) */
    HMODULE hdp = LoadLibraryA("dplayx.dll");
    CHECK(hdp != NULL, "dplay: LoadLibrary dplayx");
    if (hdp) {
        typedef HRESULT (WINAPI *fn_dpc)(GUID *, void **, void *);
        fn_dpc pDPC = (fn_dpc)GetProcAddress(hdp, "DirectPlayCreate");
        void *dp1 = NULL, *dp4w = NULL, *dp4a = NULL;
        if (pDPC && pDPC((GUID *)&kDPSPGUID_TCPIP, &dp1, NULL) == S_OK && dp1) {
            ((fn_qi_t)(*(void ***)dp1)[0])(dp1, &kIID_IDP4W, &dp4w);
            ((fn_qi_t)(*(void ***)dp1)[0])(dp1, &kIID_IDP4A, &dp4a);
            com_release(dp1);
        }
        CHECK(dp4w != NULL && dp4a != NULL, "dplay: got IDirectPlay4W/A");
        if (dp4w && dp4a) {
            DP4_SESS_DESC2 sd;
            memset(&sd, 0, sizeof(sd));
            sd.dwSize = sizeof(sd);
            sd.guidApplication = kTestAppGuid;
            sd.dwMaxPlayers = 8;
            sd.lpszSessionName = (WCHAR *)L"H16M9_DP4_Session_LongName";
            typedef HRESULT (WINAPI *fn_open)(void *, const void *, DWORD);
            HRESULT hr_o = ((fn_open)(*(void ***)dp4w)[24])(dp4w, &sd, 2u /* DPOPEN_CREATE */);
            CHECK(hr_o == S_OK, "dplay: dp4 Open (hr=0x%08lx)", (unsigned long)hr_o);
            if (hr_o == S_OK) {
                DP4_NAME pn;
                memset(&pn, 0, sizeof(pn));
                pn.dwSize = sizeof(pn);
                pn.lpszShortName = (WCHAR *)L"PShortNameW_1234567890";
                pn.lpszLongName  = (WCHAR *)L"PLongNameW_1234567890";
                DWORD pid = 0, gid = 0;
                typedef HRESULT (WINAPI *fn_cp)(void *, DWORD *, void *, HANDLE, void *, DWORD, DWORD);
                typedef HRESULT (WINAPI *fn_cg)(void *, DWORD *, void *, void *, DWORD, DWORD);
                typedef HRESULT (WINAPI *fn_add)(void *, DWORD, DWORD);
                typedef HRESULT (WINAPI *fn_ep)(void *, GUID *, void *, void *, DWORD);
                typedef HRESULT (WINAPI *fn_egp)(void *, DWORD, GUID *, void *, void *, DWORD);
                CHECK(((fn_cp)(*(void ***)dp4w)[6])(dp4w, &pid, &pn, NULL, NULL, 0, 0) == S_OK, "dplay: CreatePlayer");
                CHECK(((fn_cg)(*(void ***)dp4w)[5])(dp4w, &gid, &pn, NULL, 0, 0) == S_OK, "dplay: CreateGroup");
                CHECK(((fn_add)(*(void ***)dp4w)[3])(dp4w, gid, pid) == S_OK, "dplay: AddPlayerToGroup");

                g_dp4_player_hits = 0;
                ((fn_ep)(*(void ***)dp4w)[12])(dp4w, NULL, (void *)dp4_enum_players_cb_w, NULL, 0);
                ((fn_egp)(*(void ***)dp4w)[10])(dp4w, gid, NULL, (void *)dp4_enum_players_cb_w, NULL, 0);
                CHECK(g_dp4_player_hits == 2, "H16M-9 dp4W EnumPlayers + EnumGroupPlayers hits=%d", g_dp4_player_hits);

                g_dp4_player_hits = 0;
                ((fn_ep)(*(void ***)dp4a)[12])(dp4a, NULL, (void *)dp4_enum_players_cb_a, NULL, 0);
                ((fn_egp)(*(void ***)dp4a)[10])(dp4a, gid, NULL, (void *)dp4_enum_players_cb_a, NULL, 0);
                CHECK(g_dp4_player_hits == 2, "H16M-9 dp4A EnumPlayers + EnumGroupPlayers hits=%d", g_dp4_player_hits);
            }
        }
        if (dp4a) com_release(dp4a);
        if (dp4w) com_release(dp4w);
        FreeLibrary(hdp);
    }
}

/* ================================================================== 6. avifil32 & msvfw32 (H16M-10) */

typedef struct {
    void **vtbl;
    LONG refs;
    int readfmt_hits;
    void *last_fmt_ptr;
} MockAviStm;

static HRESULT WINAPI avi_qi(void *s, const GUID *r, void **o) { (void)r; *o = s; ((MockAviStm *)s)->refs++; return S_OK; }
static ULONG   WINAPI avi_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockAviStm *)s)->refs); }
static ULONG   WINAPI avi_release(void *s) { return (ULONG)InterlockedDecrement(&((MockAviStm *)s)->refs); }
static HRESULT WINAPI avi_create(void *s, LPARAM a, LPARAM b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI avi_info(void *s, AVISTREAMINFOW *psi, LONG cb)
{
    (void)s;
    if (!psi || cb < (LONG)sizeof(*psi)) return AVIERR_BADSIZE;
    memset(psi, 0, sizeof(*psi));
    psi->fccType = streamtypeVIDEO;
    psi->dwScale = 1;
    psi->dwRate = 30;
    psi->dwStart = 0;
    psi->dwLength = 1;
    psi->rcFrame.right = 16;
    psi->rcFrame.bottom = 16;
    return S_OK;
}
static LONG WINAPI avi_find(void *s, LONG pos, LONG flags) { (void)s; (void)flags; return pos; }
static HRESULT WINAPI avi_readfmt(void *s, LONG pos, void *lpFormat, LONG *lpcb)
{
    MockAviStm *m = (MockAviStm *)s;
    (void)pos;
    if (!lpcb) return E_POINTER;
    /* >128 KiB forces glibc mmap (>=0x80000000 on i386) if caller erroneously uses host malloc */
    const LONG want_sz = (LONG)(sizeof(BITMAPINFOHEADER) + 200000u);
    if (!lpFormat) { *lpcb = want_sz; return S_OK; }
    m->readfmt_hits++;
    m->last_fmt_ptr = lpFormat;
    check_guest_ptr(lpFormat, (size_t)want_sz, 1, "H16M-10 avifil32 SetFormat lpFormat");
    BITMAPINFOHEADER *bh = (BITMAPINFOHEADER *)lpFormat;
    memset(bh, 0, sizeof(*bh));
    bh->biSize = sizeof(*bh);
    bh->biWidth = 16;
    bh->biHeight = 16;
    bh->biPlanes = 1;
    bh->biBitCount = 24;
    bh->biCompression = BI_RGB;
    bh->biSizeImage = 16 * 16 * 3;
    *lpcb = want_sz;
    return S_OK;
}
static HRESULT WINAPI avi_setfmt(void *s, LONG p, void *f, LONG cb) { (void)s; (void)p; (void)f; (void)cb; return S_OK; }
static HRESULT WINAPI avi_read(void *s, LONG st, LONG n, void *buf, LONG cb, LONG *pb, LONG *ps)
{
    (void)s; (void)st; (void)n; (void)cb;
    if (pb) *pb = 16 * 16 * 3;
    if (ps) *ps = 1;
    if (buf) memset(buf, 0x55, 16 * 16 * 3);
    return S_OK;
}
static HRESULT WINAPI avi_stub(void *s) { (void)s; return E_NOTIMPL; }

static void *g_avi_vtbl[14] = {
    (void *)avi_qi, (void *)avi_addref, (void *)avi_release,
    (void *)avi_create, (void *)avi_info, (void *)avi_find,
    (void *)avi_readfmt, (void *)avi_setfmt, (void *)avi_read,
    (void *)avi_stub, (void *)avi_stub, (void *)avi_stub,
    (void *)avi_stub, (void *)avi_stub,
};

#define H16_FCC mmioFOURCC('H','1','6','T')
static int g_vfw_begin_hits = 0;
static int g_vfw_decomp_hits = 0;

static LRESULT WINAPI h16_vfw_codec(DWORD_PTR id, HDRVR hdr, UINT msg, LPARAM lp1, LPARAM lp2)
{
    (void)id; (void)hdr;
    switch (msg) {
    case DRV_LOAD:
    case DRV_ENABLE:
    case DRV_DISABLE:
    case DRV_FREE:
    case DRV_CLOSE:
        return 1;
    case DRV_OPEN:
        return 1;
    case ICM_GETINFO: {
        ICINFO *info = (ICINFO *)lp1;
        if (!info || lp2 < (LPARAM)sizeof(ICINFO)) return sizeof(ICINFO);
        memset(info, 0, sizeof(*info));
        info->dwSize = sizeof(ICINFO);
        info->fccType = ICTYPE_VIDEO;
        info->fccHandler = H16_FCC;
        return sizeof(ICINFO);
    }
    case ICM_DECOMPRESS_QUERY: {
        const BITMAPINFOHEADER *in = (const BITMAPINFOHEADER *)lp1;
        const BITMAPINFOHEADER *out = (const BITMAPINFOHEADER *)lp2;
        if (!in || in->biCompression != H16_FCC) return ICERR_BADFORMAT;
        if (out && out->biCompression != BI_RGB) return ICERR_BADFORMAT;
        return ICERR_OK;
    }
    case ICM_DECOMPRESS_GET_FORMAT: {
        const BITMAPINFOHEADER *in = (const BITMAPINFOHEADER *)lp1;
        BITMAPINFOHEADER *out = (BITMAPINFOHEADER *)lp2;
        if (!out) return sizeof(BITMAPINFOHEADER);
        memset(out, 0, sizeof(*out));
        out->biSize = sizeof(*out);
        out->biWidth = in->biWidth;
        out->biHeight = in->biHeight;
        out->biPlanes = 1;
        out->biBitCount = 24;
        out->biCompression = BI_RGB;
        out->biSizeImage = (DWORD)(in->biWidth * in->biHeight * 3);
        return ICERR_OK;
    }
    case ICM_DECOMPRESS_BEGIN:
        g_vfw_begin_hits++;
        check_guest_ptr((const void *)lp1, sizeof(BITMAPINFOHEADER), 0, "H16M-10 msvfw32 BEGIN lpbiIn");
        check_guest_ptr((const void *)lp2, sizeof(BITMAPINFOHEADER), 0, "H16M-10 msvfw32 BEGIN lpbiOut");
        return ICERR_OK;
    case ICM_DECOMPRESS_END:
        return ICERR_OK;
    case ICM_DECOMPRESS: {
        ICDECOMPRESS *d = (ICDECOMPRESS *)lp1;
        g_vfw_decomp_hits++;
        check_guest_ptr(d, sizeof(*d), 0, "H16M-10 msvfw32 DECOMPRESS struct");
        if (d) {
            check_guest_ptr(d->lpbiInput, sizeof(BITMAPINFOHEADER), 0, "H16M-10 msvfw32 DECOMPRESS lpbiInput");
            check_guest_ptr(d->lpInput, 200000, 0, "H16M-10 msvfw32 DECOMPRESS lpInput");
            check_guest_ptr(d->lpbiOutput, sizeof(BITMAPINFOHEADER), 0, "H16M-10 msvfw32 DECOMPRESS lpbiOutput");
            check_guest_ptr(d->lpOutput, 512 * 512 * 3, 1, "H16M-10 msvfw32 DECOMPRESS lpOutput");
            if (d->lpOutput) memset(d->lpOutput, 0x77, 512 * 512 * 3);
        }
        return ICERR_OK;
    }
    default:
        return ICERR_UNSUPPORTED;
    }
}

static void test_avifil_msvfw(void)
{
    /* 1. avifil32 AviGetFrameImpl::SetFormat */
    HMODULE havi = LoadLibraryA("avifil32.dll");
    CHECK(havi != NULL, "avifil32: LoadLibrary");
    if (havi) {
        typedef PGETFRAME (WINAPI *fn_gfo)(PAVISTREAM, LPBITMAPINFOHEADER);
        typedef HRESULT   (WINAPI *fn_gfc)(PGETFRAME);
        fn_gfo pOpen = (fn_gfo)GetProcAddress(havi, "AVIStreamGetFrameOpen");
        fn_gfc pClose = (fn_gfc)GetProcAddress(havi, "AVIStreamGetFrameClose");
        CHECK(pOpen && pClose, "avifil32: exports");
        if (pOpen && pClose) {
            MockAviStm stm;
            memset(&stm, 0, sizeof(stm));
            stm.vtbl = g_avi_vtbl;
            stm.refs = 1;
            PGETFRAME pgf = pOpen((PAVISTREAM)&stm, NULL);
            CHECK(pgf != NULL && stm.readfmt_hits == 1, "H16M-10 avifil32 GetFrameOpen hits=%d", stm.readfmt_hits);
            if (pgf) pClose(pgf);
            CHECK(stm.refs == 1, "avifil32: mock stream ref balance (%ld)", (long)stm.refs);
        }
        FreeLibrary(havi);
    }

    /* 2. msvfw32 DrawDibBegin / DrawDibDraw */
    HMODULE hvfw = LoadLibraryA("msvfw32.dll");
    CHECK(hvfw != NULL, "msvfw32: LoadLibrary");
    if (hvfw) {
        typedef BOOL    (WINAPI *fn_ici)(DWORD, DWORD, LPARAM, LPSTR, UINT);
        typedef BOOL    (WINAPI *fn_icr)(DWORD, DWORD, UINT);
        typedef HDRAWDIB (WINAPI *fn_ddo)(void);
        typedef BOOL    (WINAPI *fn_ddd)(HDRAWDIB, HDC, int, int, int, int, LPBITMAPINFOHEADER, LPVOID, int, int, int, int, UINT);
        typedef BOOL    (WINAPI *fn_ddc)(HDRAWDIB);
        fn_ici pInst = (fn_ici)GetProcAddress(hvfw, "ICInstall");
        fn_icr pRem  = (fn_icr)GetProcAddress(hvfw, "ICRemove");
        fn_ddo pDDO  = (fn_ddo)GetProcAddress(hvfw, "DrawDibOpen");
        fn_ddd pDDD  = (fn_ddd)GetProcAddress(hvfw, "DrawDibDraw");
        fn_ddc pDDC  = (fn_ddc)GetProcAddress(hvfw, "DrawDibClose");
        CHECK(pInst && pRem && pDDO && pDDD && pDDC, "msvfw32: exports");
        if (pInst && pRem && pDDO && pDDD && pDDC) {
            CHECK(pInst(ICTYPE_VIDEO, H16_FCC, (LPARAM)(void *)h16_vfw_codec, NULL, ICINSTALL_FUNCTION), "msvfw32: ICInstall");
            HDRAWDIB hdd = pDDO();
            CHECK(hdd != NULL, "msvfw32: DrawDibOpen");
            if (hdd) {
                BITMAPINFOHEADER bih;
                memset(&bih, 0, sizeof(bih));
                bih.biSize = sizeof(bih);
                bih.biWidth = 512;
                bih.biHeight = 512;
                bih.biPlanes = 1;
                bih.biBitCount = 24;
                bih.biCompression = H16_FCC;
                bih.biSizeImage = 200000;
                BYTE *comp_data = (BYTE *)HeapAlloc(GetProcessHeap(), 0, 200000);
                CHECK(comp_data != NULL, "msvfw32: alloc comp_data");
                if (comp_data) {
                    memset(comp_data, 0xAB, 200000);
                    g_vfw_begin_hits = 0;
                    g_vfw_decomp_hits = 0;
                    BOOL ok = pDDD(hdd, NULL, 0, 0, 512, 512, &bih, comp_data, 0, 0, 512, 512, DDF_DONTDRAW);
                    CHECK(ok && g_vfw_begin_hits >= 1 && g_vfw_decomp_hits >= 1,
                          "H16M-10 msvfw32 DrawDibDraw ok=%d begin=%d decomp=%d", (int)ok, g_vfw_begin_hits, g_vfw_decomp_hits);
                    HeapFree(GetProcessHeap(), 0, comp_data);
                }
                pDDC(hdd);
            }
            pRem(ICTYPE_VIDEO, H16_FCC, 0);
        }
        FreeLibrary(hvfw);
    }
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, h16_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");

    test_dmusic();
    test_d3drm();
    test_dplay();
    test_avifil_msvfw();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails != 0) {
        printf("TEST_H16M_DMUS_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H16M_DMUS_1440 OK (%d checks)\n", g_checks);
    return 0;
}
