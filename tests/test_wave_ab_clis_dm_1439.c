/*
 * Wave AB (1439) dual-arch regression test:
 *   - i386 32-bit-only DirectMusic DLLs (dmband, dmcompos, dmstyle, dmime, dmscript):
 *     RIFF ParseDescriptor form/UNFO/catg/INFO rules, IPersistStream parity,
 *     BandTrack private IID & Play/GetParam, ChordMapTrack Set/GetParam,
 *     Template/AuditionTrack/AudioPathConfig QI exclusions, DirectMusicGraph
 *     duplicate InsertTool / negative index / StampPMsg pGraph preservation,
 *     Segment GetTrack dwGroupBits==0 -> DMUS_E_NOT_FOUND, Performance
 *     Init+AddPort(NULL), MusicToReferenceTime/ReferenceToMusicTime before & after Init,
 *     PChannelInfo last-block preservation, InitAudio PChannelCount round-up.
 *   - i386 32-bit-only msscript.ocx:
 *     put_Timeout/put_SitehWnd validation, pre-language E_FAIL guards,
 *     JScript AddCode/Eval/Run (1D/2D/0D SAFEARRAY), duplicate AddObject E_INVALIDARG,
 *     get_Procedures caching & NumArgs (including cParams + cParamsOpt on custom engine),
 *     get_Error clear/populated state, module invalidation on language clear,
 *     engine Close on IScriptControl_Release while IActiveScriptSiteWindow is still alive.
 *   - Dual-arch Phase 1.2 non-redistributable COM/WinRT & CLI smoke checks:
 *     mlang, opcservices, windows.gaming.ui.gamebar, timeout.exe.
 */
#define COBJMACROS
#define INITGUID
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <dmusicc.h>
#include <dmusici.h>
#include <dmusics.h>
#include <dmusicf.h>
#include <dmplugin.h>
#include <dmerror.h>

static int g_fails = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond); \
        g_fails++; \
    } \
} while (0)

#define DEF_GUID(name, a, b, c, d0, d1, d2, d3, d4, d5, d6, d7) \
    static const GUID name = { a, b, c, { d0, d1, d2, d3, d4, d5, d6, d7 } }

/* Dual-arch COM / WinRT GUIDs */
DEF_GUID(kCLSID_CMultiLanguage, 0x275c23e2, 0x3747, 0x11d0, 0x9f, 0xea, 0x00, 0xaa, 0x00, 0x3f, 0x86, 0x46);
DEF_GUID(kIID_IMultiLanguage,   0x275c23e1, 0x3747, 0x11d0, 0x9f, 0xea, 0x00, 0xaa, 0x00, 0x3f, 0x86, 0x46);
DEF_GUID(kCLSID_OpcFactory,     0x6b2d6ba0, 0x9f3e, 0x4f27, 0x92, 0x0b, 0x31, 0x3c, 0xc4, 0x26, 0xa3, 0x9e);
DEF_GUID(kIID_IOpcFactory,      0x6d0b4446, 0xcd73, 0x4ab3, 0x94, 0xf4, 0x8c, 0xcd, 0xf6, 0x11, 0x61, 0x54);

#if !defined(__x86_64__)

/* DirectMusic extra GUIDs */
DEF_GUID(kIID_IDirectMusicBandTrackPrivate, 0x53466056, 0x6dc4, 0x11d1, 0xbf, 0x7b, 0x00, 0xc0, 0x4f, 0xbf, 0x8f, 0xef);
#ifndef DMUS_E_INVALID_BAND
#define DMUS_E_INVALID_BAND     ((HRESULT)0x88781152u)
#endif
#ifndef DMUS_E_ALREADY_EXISTS
#define DMUS_E_ALREADY_EXISTS   ((HRESULT)0x88781201u)
#endif
#ifndef DMUS_E_NO_MASTER_CLOCK
#define DMUS_E_NO_MASTER_CLOCK  ((HRESULT)0x88781202u)
#endif

static IStream *make_mem_stream(const void *data, ULONG len)
{
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len ? len : 1);
    if (!hg) return NULL;
    if (len) {
        void *p = GlobalLock(hg);
        if (!p) { GlobalFree(hg); return NULL; }
        memcpy(p, data, len);
        GlobalUnlock(hg);
    }
    IStream *stm = NULL;
    if (FAILED(CreateStreamOnHGlobal(hg, TRUE, &stm))) {
        GlobalFree(hg);
        return NULL;
    }
    return stm;
}

static void put_u32(unsigned char *buf, ULONG *pos, uint32_t v)
{
    memcpy(buf + *pos, &v, 4);
    *pos += 4;
}

static void put_fourcc(unsigned char *buf, ULONG *pos, const char cc[4])
{
    memcpy(buf + *pos, cc, 4);
    *pos += 4;
}

/* Minimal IDirectMusicTool stub for DirectMusicGraph InsertTool / StampPMsg checks */
typedef struct TestDmTool {
    const IDirectMusicToolVtbl *lpVtbl;
    LONG refs;
} TestDmTool;

static HRESULT WINAPI test_tool_qi(IDirectMusicTool *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDirectMusicTool)) {
        iface->lpVtbl->AddRef(iface);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI test_tool_addref(IDirectMusicTool *iface)
{
    return (ULONG)InterlockedIncrement(&((TestDmTool *)iface)->refs);
}
static ULONG WINAPI test_tool_release(IDirectMusicTool *iface)
{
    return (ULONG)InterlockedDecrement(&((TestDmTool *)iface)->refs);
}
static HRESULT WINAPI test_tool_init(IDirectMusicTool *iface, IDirectMusicGraph *g) { (void)iface; (void)g; return S_OK; }
static HRESULT WINAPI test_tool_get_msg_deliv(IDirectMusicTool *iface, DWORD *t) { (void)iface; if (t) *t = DMUS_PMSGF_TOOL_IMMEDIATE; return S_OK; }
static HRESULT WINAPI test_tool_get_media_size(IDirectMusicTool *iface, DWORD *n) { (void)iface; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI test_tool_get_media_types(IDirectMusicTool *iface, DWORD **a, DWORD n) { (void)iface; (void)a; (void)n; return S_OK; }
static HRESULT WINAPI test_tool_process(IDirectMusicTool *iface, IDirectMusicPerformance *p, DMUS_PMSG *m) { (void)iface; (void)p; (void)m; return DMUS_S_REQUEUE; }
static HRESULT WINAPI test_tool_flush(IDirectMusicTool *iface, IDirectMusicPerformance *p, DMUS_PMSG *m, REFERENCE_TIME rt) { (void)iface; (void)p; (void)m; (void)rt; return S_OK; }

static const IDirectMusicToolVtbl g_test_tool_vtbl = {
    test_tool_qi, test_tool_addref, test_tool_release,
    test_tool_init, test_tool_get_msg_deliv, test_tool_get_media_size, test_tool_get_media_types,
    test_tool_process, test_tool_flush
};

static void test_dmusic_i386(void)
{
    /* 1. DirectMusicBand: RIFF DMBD + UNFO/INAM UTF-16LE + catg -> DATE, bad form -> DMUS_E_INVALID_BAND */
    {
        IDirectMusicObject *dmo = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_DirectMusicBand, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_IDirectMusicObject, (void **)&dmo);
        CHECK(hr == S_OK && dmo != NULL);
        if (dmo) {
            unsigned char bad[12];
            ULONG p = 0;
            put_fourcc(bad, &p, "RIFF");
            put_u32(bad, &p, 4);
            put_fourcc(bad, &p, "XXXX");
            IStream *stm = make_mem_stream(bad, p);
            DMUS_OBJECTDESC desc;
            memset(&desc, 0, sizeof(desc));
            desc.dwSize = sizeof(desc);
            CHECK(IDirectMusicObject_ParseDescriptor(dmo, stm, &desc) == DMUS_E_INVALID_BAND);
            IStream_Release(stm);

            /* Build RIFF DMBD with LIST UNFO -> INAM L"BandA" + catg L"Cat" */
            unsigned char good[128];
            p = 0;
            put_fourcc(good, &p, "RIFF");
            ULONG riff_sz_pos = p; put_u32(good, &p, 0);
            put_fourcc(good, &p, "DMBD");
            put_fourcc(good, &p, "LIST");
            ULONG unfo_sz_pos = p; put_u32(good, &p, 0);
            put_fourcc(good, &p, "UNFO");
            put_fourcc(good, &p, "INAM");
            const WCHAR nm[] = L"BandA";
            put_u32(good, &p, sizeof(nm));
            memcpy(good + p, nm, sizeof(nm)); p += sizeof(nm);
            uint32_t unfo_sz = p - (unfo_sz_pos + 4);
            memcpy(good + unfo_sz_pos, &unfo_sz, 4);
            put_fourcc(good, &p, "catg");
            const WCHAR cat[] = L"Cat";
            put_u32(good, &p, sizeof(cat));
            memcpy(good + p, cat, sizeof(cat)); p += sizeof(cat);
            uint32_t riff_sz = p - (riff_sz_pos + 4);
            memcpy(good + riff_sz_pos, &riff_sz, 4);

            stm = make_mem_stream(good, p);
            memset(&desc, 0, sizeof(desc));
            desc.dwSize = sizeof(desc);
            hr = IDirectMusicObject_ParseDescriptor(dmo, stm, &desc);
            CHECK(hr == S_OK);
            CHECK((desc.dwValidData & DMUS_OBJ_NAME) != 0);
            CHECK((desc.dwValidData & DMUS_OBJ_DATE) != 0);
            CHECK(lstrcmpW(desc.wszName, L"BandA") == 0);
            IStream_Release(stm);

            IPersistStream *ps = NULL;
            CHECK(IDirectMusicObject_QueryInterface(dmo, &IID_IPersistStream, (void **)&ps) == S_OK);
            if (ps) {
                ULARGE_INTEGER sz;
                CHECK(IPersistStream_GetSizeMax(ps, &sz) == E_NOTIMPL);
                IPersistStream_Release(ps);
            }
            IDirectMusicObject_Release(dmo);
        }
    }

    /* 2. DirectMusicBandTrack: private IID, PlayEx -> DMUS_S_END, GetParam(Band) -> DMUS_E_GET_UNSUPPORTED */
    {
        IDirectMusicTrack8 *trk = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_DirectMusicBandTrack, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_IDirectMusicTrack8, (void **)&trk);
        CHECK(hr == S_OK && trk != NULL);
        if (trk) {
            IUnknown *priv = NULL;
            CHECK(IDirectMusicTrack8_QueryInterface(trk, &kIID_IDirectMusicBandTrackPrivate, (void **)&priv) == S_OK);
            if (priv) IUnknown_Release(priv);
            CHECK(IDirectMusicTrack8_PlayEx(trk, NULL, 0, 100, 0, 0, NULL, NULL, 0) == DMUS_S_END);
            IDirectMusicBand *band = NULL;
            CHECK(IDirectMusicTrack8_GetParam(trk, &GUID_IDirectMusicBand, 0, NULL, &band) == DMUS_E_GET_UNSUPPORTED);
            IDirectMusicTrack8_Release(trk);
        }
    }

    /* 3. DirectMusicChordMap, Template (no IDirectMusicObject), ChordMapTrack Set/GetParam */
    {
        IUnknown *tmpl = NULL;
        CHECK(CoCreateInstance(&CLSID_DirectMusicTemplate, NULL, CLSCTX_INPROC_SERVER,
                               &IID_IUnknown, (void **)&tmpl) == S_OK);
        if (tmpl) {
            IDirectMusicObject *dmo = NULL;
            CHECK(IUnknown_QueryInterface(tmpl, &IID_IDirectMusicObject, (void **)&dmo) == E_NOINTERFACE);
            IUnknown_Release(tmpl);
        }

        IDirectMusicObject *cm_obj = NULL;
        CHECK(CoCreateInstance(&CLSID_DirectMusicChordMap, NULL, CLSCTX_INPROC_SERVER,
                               &IID_IDirectMusicObject, (void **)&cm_obj) == S_OK);
        if (cm_obj) {
            unsigned char buf[36];
            ULONG p = 0;
            put_fourcc(buf, &p, "RIFF"); put_u32(buf, &p, 28); put_fourcc(buf, &p, "DMPR");
            put_fourcc(buf, &p, "guid"); put_u32(buf, &p, 16);
            memcpy(buf + p, &CLSID_DirectMusicChordMap, 16); p += 16;
            IStream *stm = make_mem_stream(buf, p);
            DMUS_OBJECTDESC desc;
            memset(&desc, 0, sizeof(desc));
            desc.dwSize = sizeof(desc);
            CHECK(IDirectMusicObject_ParseDescriptor(cm_obj, stm, &desc) == S_OK);
            CHECK(desc.dwValidData == (DMUS_OBJ_OBJECT | DMUS_OBJ_CLASS));
            IStream_Release(stm);
            IDirectMusicObject_Release(cm_obj);
        }

        IDirectMusicTrack8 *ctrk = NULL;
        IDirectMusicChordMap *cmap = NULL;
        CHECK(CoCreateInstance(&CLSID_DirectMusicChordMapTrack, NULL, CLSCTX_INPROC_SERVER,
                               &IID_IDirectMusicTrack8, (void **)&ctrk) == S_OK);
        CHECK(CoCreateInstance(&CLSID_DirectMusicChordMap, NULL, CLSCTX_INPROC_SERVER,
                               &IID_IDirectMusicChordMap, (void **)&cmap) == S_OK);
        if (ctrk && cmap) {
            CHECK(IDirectMusicTrack8_SetParam(ctrk, &GUID_IDirectMusicChordMap, 0, cmap) == S_OK);
            IDirectMusicChordMap *got = NULL;
            CHECK(IDirectMusicTrack8_GetParam(ctrk, &GUID_IDirectMusicChordMap, 0, NULL, &got) == S_OK && got == cmap);
            if (got) IDirectMusicChordMap_Release(got);
        }
        if (cmap) IDirectMusicChordMap_Release(cmap);
        if (ctrk) IDirectMusicTrack8_Release(ctrk);
    }

    /* 4. DirectMusicStyle + DirectMusicAuditionTrack (no IDirectMusicObject) */
    {
        IUnknown *aud = NULL;
        CHECK(CoCreateInstance(&CLSID_DirectMusicAuditionTrack, NULL, CLSCTX_INPROC_SERVER,
                               &IID_IUnknown, (void **)&aud) == S_OK);
        if (aud) {
            IDirectMusicObject *dmo = NULL;
            CHECK(IUnknown_QueryInterface(aud, &IID_IDirectMusicObject, (void **)&dmo) == E_NOINTERFACE);
            IUnknown_Release(aud);
        }

        IDirectMusicObject *sty = NULL;
        CHECK(CoCreateInstance(&CLSID_DirectMusicStyle, NULL, CLSCTX_INPROC_SERVER,
                               &IID_IDirectMusicObject, (void **)&sty) == S_OK);
        if (sty) {
            unsigned char good[96];
            ULONG p = 0;
            put_fourcc(good, &p, "RIFF");
            ULONG riff_sz_pos = p; put_u32(good, &p, 0);
            put_fourcc(good, &p, "DMST");
            put_fourcc(good, &p, "LIST");
            ULONG unfo_sz_pos = p; put_u32(good, &p, 0);
            put_fourcc(good, &p, "UNFO");
            put_fourcc(good, &p, "INAM");
            const WCHAR nm[] = L"StyleX";
            put_u32(good, &p, sizeof(nm));
            memcpy(good + p, nm, sizeof(nm)); p += sizeof(nm);
            uint32_t unfo_sz = p - (unfo_sz_pos + 4);
            memcpy(good + unfo_sz_pos, &unfo_sz, 4);
            uint32_t riff_sz = p - (riff_sz_pos + 4);
            memcpy(good + riff_sz_pos, &riff_sz, 4);

            IStream *stm = make_mem_stream(good, p);
            DMUS_OBJECTDESC desc;
            memset(&desc, 0, sizeof(desc));
            desc.dwSize = sizeof(desc);
            CHECK(IDirectMusicObject_ParseDescriptor(sty, stm, &desc) == S_OK);
            CHECK((desc.dwValidData & DMUS_OBJ_NAME) != 0 && lstrcmpW(desc.wszName, L"StyleX") == 0);
            IStream_Release(stm);
            IDirectMusicObject_Release(sty);
        }
    }

    /* 5. DirectMusicAudioPathConfig (no IID_IDirectMusicAudioPath), Graph, Segment, Performance */
    {
        IUnknown *apc = NULL;
        CHECK(CoCreateInstance(&CLSID_DirectMusicAudioPathConfig, NULL, CLSCTX_INPROC_SERVER,
                               &IID_IUnknown, (void **)&apc) == S_OK);
        if (apc) {
            IDirectMusicAudioPath *ap = NULL;
            CHECK(IUnknown_QueryInterface(apc, &IID_IDirectMusicAudioPath, (void **)&ap) == E_NOINTERFACE);
            IDirectMusicObject *dmo = NULL;
            CHECK(IUnknown_QueryInterface(apc, &IID_IDirectMusicObject, (void **)&dmo) == S_OK);
            if (dmo) {
                DMUS_OBJECTDESC desc;
                memset(&desc, 0, sizeof(desc));
                desc.dwSize = sizeof(desc);
                CHECK(IDirectMusicObject_ParseDescriptor(dmo, NULL, &desc) == E_POINTER);
                unsigned char apbuf[12];
                ULONG ap_p = 0;
                put_fourcc(apbuf, &ap_p, "RIFF"); put_u32(apbuf, &ap_p, 4); put_fourcc(apbuf, &ap_p, "DMAP");
                IStream *apstm = make_mem_stream(apbuf, ap_p);
                CHECK(IDirectMusicObject_ParseDescriptor(dmo, apstm, NULL) == E_INVALIDARG);
                IStream_Release(apstm);
                IDirectMusicObject_Release(dmo);
            }
            IUnknown_Release(apc);
        }

        IDirectMusicGraph *gr = NULL;
        CHECK(CoCreateInstance(&CLSID_DirectMusicGraph, NULL, CLSCTX_INPROC_SERVER,
                               &IID_IDirectMusicGraph, (void **)&gr) == S_OK);
        if (gr) {
            TestDmTool t1 = { &g_test_tool_vtbl, 1 };
            TestDmTool t2 = { &g_test_tool_vtbl, 1 };
            CHECK(IDirectMusicGraph_InsertTool(gr, (IDirectMusicTool *)&t1, NULL, 0, 0) == S_OK);
            CHECK(IDirectMusicGraph_InsertTool(gr, (IDirectMusicTool *)&t1, NULL, 0, 0) == DMUS_E_ALREADY_EXISTS);
            CHECK(IDirectMusicGraph_InsertTool(gr, (IDirectMusicTool *)&t2, NULL, 0, -5) == S_OK);
            IDirectMusicTool *at0 = NULL;
            CHECK(IDirectMusicGraph_GetTool(gr, 0, &at0) == S_OK && at0 == (IDirectMusicTool *)&t2);
            if (at0) IDirectMusicTool_Release(at0);

            /* StampPMsg preserves existing non-NULL pGraph */
            DMUS_PMSG msg;
            memset(&msg, 0, sizeof(msg));
            msg.dwSize = sizeof(msg);
            msg.pGraph = gr;
            IDirectMusicGraph_AddRef(gr);
            CHECK(IDirectMusicGraph_StampPMsg(gr, &msg) == S_OK);
            CHECK(msg.pGraph == gr);
            CHECK(msg.pTool == (IDirectMusicTool *)&t2);
            if (msg.pTool) IDirectMusicTool_Release(msg.pTool);
            if (msg.pGraph) IDirectMusicGraph_Release(msg.pGraph);
            IDirectMusicGraph_Release(gr);
        }

        IDirectMusicSegment8 *seg = NULL;
        CHECK(CoCreateInstance(&CLSID_DirectMusicSegment, NULL, CLSCTX_INPROC_SERVER,
                               &IID_IDirectMusicSegment8, (void **)&seg) == S_OK);
        if (seg) {
            IDirectMusicTrack *trk = NULL;
            CHECK(IDirectMusicSegment8_GetTrack(seg, &GUID_DirectMusicAllTypes, 0, 0, &trk) == DMUS_E_NOT_FOUND);
            IDirectMusicSegment8_Release(seg);
        }

        IDirectMusicPerformance8 *perf = NULL;
        CHECK(CoCreateInstance(&CLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER,
                               &IID_IDirectMusicPerformance8, (void **)&perf) == S_OK);
        if (perf) {
            REFERENCE_TIME rt = 0;
            MUSIC_TIME mt = 0;
            CHECK(IDirectMusicPerformance8_MusicToReferenceTime(perf, 0, &rt) == DMUS_E_NO_MASTER_CLOCK);
            CHECK(IDirectMusicPerformance8_ReferenceToMusicTime(perf, 0, &mt) == DMUS_E_NO_MASTER_CLOCK);
            CHECK(IDirectMusicPerformance8_GetTime(perf, &rt, &mt) == DMUS_E_NOT_INIT);

            IDirectMusic *dm = NULL;
            CHECK(IDirectMusicPerformance8_Init(perf, &dm, NULL, NULL) == S_OK && dm != NULL);
            CHECK(IDirectMusicPerformance8_AddPort(perf, NULL) == S_OK);
            CHECK(IDirectMusicPerformance8_MusicToReferenceTime(perf, 0, &rt) == S_OK);
            CHECK(IDirectMusicPerformance8_ReferenceToMusicTime(perf, rt, &mt) == S_OK && mt == 0);

            IDirectMusicPort *sentinel = (IDirectMusicPort *)(uintptr_t)0xdeadbeef;
            CHECK(FAILED(IDirectMusicPerformance8_PChannelInfo(perf, 0xFFFFFFF0u, &sentinel, NULL, NULL)));
            CHECK(sentinel == (IDirectMusicPort *)(uintptr_t)0xdeadbeef);

            IDirectMusicPerformance8_CloseDown(perf);
            if (dm) IDirectMusic_Release(dm);
            IDirectMusicPerformance8_Release(perf);
        }

        /* InitAudio PChannelCount round-up to multiple of 16 (5 -> 16) */
        IDirectMusicPerformance8 *perf2 = NULL;
        CHECK(CoCreateInstance(&CLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER,
                               &IID_IDirectMusicPerformance8, (void **)&perf2) == S_OK);
        if (perf2) {
            CHECK(IDirectMusicPerformance8_InitAudio(perf2, NULL, NULL, NULL,
                                                     DMUS_APATH_SHARED_STEREOPLUSREVERB,
                                                     5, DMUS_AUDIOF_ALL, NULL) == S_OK);
            IDirectMusicAudioPath *ap = NULL;
            CHECK(IDirectMusicPerformance8_GetDefaultAudioPath(perf2, &ap) == S_OK && ap != NULL);
            if (ap) {
                DWORD out_pc = 0xdeadbeef;
                CHECK(IDirectMusicAudioPath_ConvertPChannel(ap, 15, &out_pc) == S_OK && out_pc == 15);
                CHECK(IDirectMusicAudioPath_ConvertPChannel(ap, 16, &out_pc) == DMUS_E_NOT_FOUND && out_pc == 15);
                IDirectMusicAudioPath_Release(ap);
            }
            IDirectMusicPerformance8_CloseDown(perf2);
            IDirectMusicPerformance8_Release(perf2);
        }
    }
}

/* --- msscript.ocx minimal C vtables for i386 regression test --- */
DEF_GUID(kCLSID_ScriptControl,           0x0E59F1D5, 0x1FBE, 0x11D0, 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC);
DEF_GUID(kIID_IScriptControl,            0x0E59F1D3, 0x1FBE, 0x11D0, 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC);
DEF_GUID(kIID_IActiveScript,             0xBB1A2AE1, 0xA4F9, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);
DEF_GUID(kIID_IActiveScriptParse32,      0xBB1A2AE2, 0xA4F9, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);
DEF_GUID(kIID_IActiveScriptSiteWindow,   0xD10F6761, 0x83E9, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);
DEF_GUID(kCLSID_WaveABCustomEngine,      0x77AB1439, 0x4C15, 0x4D39, 0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88);

typedef struct IScriptProcedure_T IScriptProcedure_T;
typedef struct IScriptProcedureCollection_T IScriptProcedureCollection_T;
typedef struct IScriptModule_T IScriptModule_T;
typedef struct IScriptModuleCollection_T IScriptModuleCollection_T;
typedef struct IScriptError_T IScriptError_T;
typedef struct IScriptControl_T IScriptControl_T;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IScriptProcedure_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IScriptProcedure_T *);
    ULONG   (WINAPI *Release)(IScriptProcedure_T *);
    HRESULT (WINAPI *GetTypeInfoCount)(IScriptProcedure_T *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IScriptProcedure_T *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IScriptProcedure_T *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IScriptProcedure_T *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Name)(IScriptProcedure_T *, BSTR *);
    HRESULT (WINAPI *get_NumArgs)(IScriptProcedure_T *, LONG *);
    HRESULT (WINAPI *get_HasReturnValue)(IScriptProcedure_T *, VARIANT_BOOL *);
} IScriptProcedure_Vtbl;
struct IScriptProcedure_T { const IScriptProcedure_Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IScriptProcedureCollection_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IScriptProcedureCollection_T *);
    ULONG   (WINAPI *Release)(IScriptProcedureCollection_T *);
    HRESULT (WINAPI *GetTypeInfoCount)(IScriptProcedureCollection_T *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IScriptProcedureCollection_T *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IScriptProcedureCollection_T *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IScriptProcedureCollection_T *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get__NewEnum)(IScriptProcedureCollection_T *, IUnknown **);
    HRESULT (WINAPI *get_Item)(IScriptProcedureCollection_T *, VARIANT, IScriptProcedure_T **);
    HRESULT (WINAPI *get_Count)(IScriptProcedureCollection_T *, LONG *);
} IScriptProcedureCollection_Vtbl;
struct IScriptProcedureCollection_T { const IScriptProcedureCollection_Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IScriptModule_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IScriptModule_T *);
    ULONG   (WINAPI *Release)(IScriptModule_T *);
    HRESULT (WINAPI *GetTypeInfoCount)(IScriptModule_T *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IScriptModule_T *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IScriptModule_T *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IScriptModule_T *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Name)(IScriptModule_T *, BSTR *);
    HRESULT (WINAPI *get_CodeObject)(IScriptModule_T *, IDispatch **);
    HRESULT (WINAPI *get_Procedures)(IScriptModule_T *, IScriptProcedureCollection_T **);
    HRESULT (WINAPI *AddCode)(IScriptModule_T *, BSTR);
    HRESULT (WINAPI *Eval)(IScriptModule_T *, BSTR, VARIANT *);
    HRESULT (WINAPI *ExecuteStatement)(IScriptModule_T *, BSTR);
    HRESULT (WINAPI *Run)(IScriptModule_T *, BSTR, SAFEARRAY **, VARIANT *);
} IScriptModule_Vtbl;
struct IScriptModule_T { const IScriptModule_Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IScriptModuleCollection_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IScriptModuleCollection_T *);
    ULONG   (WINAPI *Release)(IScriptModuleCollection_T *);
    HRESULT (WINAPI *GetTypeInfoCount)(IScriptModuleCollection_T *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IScriptModuleCollection_T *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IScriptModuleCollection_T *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IScriptModuleCollection_T *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get__NewEnum)(IScriptModuleCollection_T *, IUnknown **);
    HRESULT (WINAPI *get_Item)(IScriptModuleCollection_T *, VARIANT, IScriptModule_T **);
    HRESULT (WINAPI *get_Count)(IScriptModuleCollection_T *, LONG *);
    HRESULT (WINAPI *Add)(IScriptModuleCollection_T *, BSTR, VARIANT *, IScriptModule_T **);
} IScriptModuleCollection_Vtbl;
struct IScriptModuleCollection_T { const IScriptModuleCollection_Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IScriptError_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IScriptError_T *);
    ULONG   (WINAPI *Release)(IScriptError_T *);
    HRESULT (WINAPI *GetTypeInfoCount)(IScriptError_T *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IScriptError_T *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IScriptError_T *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IScriptError_T *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Number)(IScriptError_T *, LONG *);
    HRESULT (WINAPI *get_Source)(IScriptError_T *, BSTR *);
    HRESULT (WINAPI *get_Description)(IScriptError_T *, BSTR *);
    HRESULT (WINAPI *get_HelpFile)(IScriptError_T *, BSTR *);
    HRESULT (WINAPI *get_HelpContext)(IScriptError_T *, LONG *);
    HRESULT (WINAPI *get_Text)(IScriptError_T *, BSTR *);
    HRESULT (WINAPI *get_Line)(IScriptError_T *, LONG *);
    HRESULT (WINAPI *get_Column)(IScriptError_T *, LONG *);
    HRESULT (WINAPI *Clear)(IScriptError_T *);
} IScriptError_Vtbl;
struct IScriptError_T { const IScriptError_Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IScriptControl_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IScriptControl_T *);
    ULONG   (WINAPI *Release)(IScriptControl_T *);
    HRESULT (WINAPI *GetTypeInfoCount)(IScriptControl_T *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IScriptControl_T *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IScriptControl_T *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IScriptControl_T *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Language)(IScriptControl_T *, BSTR *);
    HRESULT (WINAPI *put_Language)(IScriptControl_T *, BSTR);
    HRESULT (WINAPI *get_State)(IScriptControl_T *, LONG *);
    HRESULT (WINAPI *put_State)(IScriptControl_T *, LONG);
    HRESULT (WINAPI *put_SitehWnd)(IScriptControl_T *, LONG);
    HRESULT (WINAPI *get_SitehWnd)(IScriptControl_T *, LONG *);
    HRESULT (WINAPI *get_Timeout)(IScriptControl_T *, LONG *);
    HRESULT (WINAPI *put_Timeout)(IScriptControl_T *, LONG);
    HRESULT (WINAPI *get_AllowUI)(IScriptControl_T *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_AllowUI)(IScriptControl_T *, VARIANT_BOOL);
    HRESULT (WINAPI *get_UseSafeSubset)(IScriptControl_T *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_UseSafeSubset)(IScriptControl_T *, VARIANT_BOOL);
    HRESULT (WINAPI *get_Modules)(IScriptControl_T *, IScriptModuleCollection_T **);
    HRESULT (WINAPI *get_Error)(IScriptControl_T *, IScriptError_T **);
    HRESULT (WINAPI *get_CodeObject)(IScriptControl_T *, IDispatch **);
    HRESULT (WINAPI *get_Procedures)(IScriptControl_T *, IScriptProcedureCollection_T **);
    HRESULT (WINAPI *_AboutBox)(IScriptControl_T *);
    HRESULT (WINAPI *AddObject)(IScriptControl_T *, BSTR, IDispatch *, VARIANT_BOOL);
    HRESULT (WINAPI *Reset)(IScriptControl_T *);
    HRESULT (WINAPI *AddCode)(IScriptControl_T *, BSTR);
    HRESULT (WINAPI *Eval)(IScriptControl_T *, BSTR, VARIANT *);
    HRESULT (WINAPI *ExecuteStatement)(IScriptControl_T *, BSTR);
    HRESULT (WINAPI *Run)(IScriptControl_T *, BSTR, SAFEARRAY **, VARIANT *);
} IScriptControl_Vtbl;
struct IScriptControl_T { const IScriptControl_Vtbl *lpVtbl; };

static void test_msscript_i386(void)
{
    IScriptControl_T *sc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IScriptControl, (void **)&sc);
    CHECK(hr == S_OK && sc != NULL);
    if (!sc) return;

    /* Property validation & pre-language E_FAIL guards */
    CHECK(sc->lpVtbl->put_Timeout(sc, -2) == (HRESULT)0x800A017Cu);
    CHECK(sc->lpVtbl->put_Timeout(sc, -1) == S_OK);
    CHECK(sc->lpVtbl->put_Timeout(sc, 1000) == S_OK);
    CHECK(sc->lpVtbl->put_SitehWnd(sc, 0x1234) == (HRESULT)0x800A017Cu);
    CHECK(sc->lpVtbl->put_SitehWnd(sc, 0) == S_OK);

    LONG st = 99;
    CHECK(sc->lpVtbl->get_State(sc, &st) == E_FAIL);
    CHECK(sc->lpVtbl->put_State(sc, 0) == E_FAIL);
    CHECK(sc->lpVtbl->Reset(sc) == E_FAIL);

    IScriptModuleCollection_T *mods = NULL;
    CHECK(sc->lpVtbl->get_Modules(sc, &mods) == E_FAIL && mods == NULL);

    /* Set JScript language and execute AddCode / Eval / Run */
    BSTR lang = SysAllocString(L"JScript");
    CHECK(sc->lpVtbl->put_Language(sc, lang) == S_OK);
    SysFreeString(lang);

    CHECK(sc->lpVtbl->get_Modules(sc, &mods) == S_OK && mods != NULL);

    BSTR code = SysAllocString(L"function add(a, b) { return a + b; }\nfunction nop() {}");
    CHECK(sc->lpVtbl->AddCode(sc, code) == S_OK);
    SysFreeString(code);

    BSTR expr = SysAllocString(L"add(19, 23)");
    VARIANT res;
    VariantInit(&res);
    CHECK(sc->lpVtbl->Eval(sc, expr, &res) == S_OK);
    CHECK(V_VT(&res) == VT_I4 && V_I4(&res) == 42);
    VariantClear(&res);
    SysFreeString(expr);

    /* Run with 1D, 2D, and 0D SAFEARRAY */
    {
        SAFEARRAYBOUND b1 = { 2, 0 };
        SAFEARRAY *sa1 = SafeArrayCreate(VT_VARIANT, 1, &b1);
        LONG i0 = 0, i1 = 1;
        VARIANT a0, a1;
        VariantInit(&a0); V_VT(&a0) = VT_I4; V_I4(&a0) = 10;
        VariantInit(&a1); V_VT(&a1) = VT_I4; V_I4(&a1) = 32;
        SafeArrayPutElement(sa1, &i0, &a0);
        SafeArrayPutElement(sa1, &i1, &a1);
        BSTR fn = SysAllocString(L"add");
        VariantInit(&res);
        CHECK(sc->lpVtbl->Run(sc, fn, &sa1, &res) == S_OK);
        CHECK(V_VT(&res) == VT_I4 && V_I4(&res) == 42);
        VariantClear(&res);
        SafeArrayDestroy(sa1);

        SAFEARRAYBOUND b2[2] = { { 2, 0 }, { 1, 0 } };
        SAFEARRAY *sa2 = SafeArrayCreate(VT_VARIANT, 2, b2);
        LONG idx20[2] = { 0, 0 }, idx21[2] = { 1, 0 };
        SafeArrayPutElement(sa2, idx20, &a0);
        SafeArrayPutElement(sa2, idx21, &a1);
        VariantInit(&res);
        CHECK(sc->lpVtbl->Run(sc, fn, &sa2, &res) == S_OK);
        CHECK(V_VT(&res) == VT_I4 && V_I4(&res) == 42);
        VariantClear(&res);
        SafeArrayDestroy(sa2);

        SAFEARRAY sa0;
        memset(&sa0, 0, sizeof(sa0));
        sa0.cDims = 0;
        sa0.fFeatures = FADF_VARIANT;
        SAFEARRAY *psa0 = &sa0;
        VariantInit(&res);
        CHECK(sc->lpVtbl->Run(sc, fn, &psa0, &res) == DISP_E_BADINDEX);
        SysFreeString(fn);

        /* Empty-2nd-dim 2D SAFEARRAY must not OOB-read or leak cLocks */
        BSTR fn_nop = SysAllocString(L"nop");
        SAFEARRAYBOUND b2e[2] = { { 2, 0 }, { 0, 0 } };
        SAFEARRAY *sa2e = SafeArrayCreate(VT_VARIANT, 2, b2e);
        CHECK(sa2e != NULL);
        if (sa2e) {
            VariantInit(&res);
            CHECK(sc->lpVtbl->Run(sc, fn_nop, &sa2e, &res) == E_INVALIDARG);
            CHECK(SafeArrayDestroy(sa2e) == S_OK);
        }
        /* 0-element dim-1 with lLbound == INT32_MIN must not wrap */
        SAFEARRAYBOUND bmin = { 0, (LONG)0x80000000u };
        SAFEARRAY *samin = SafeArrayCreate(VT_VARIANT, 1, &bmin);
        CHECK(samin != NULL);
        if (samin) {
            VariantInit(&res);
            CHECK(sc->lpVtbl->Run(sc, fn_nop, &samin, &res) == S_OK);
            VariantClear(&res);
            CHECK(SafeArrayDestroy(samin) == S_OK);
        }
        SysFreeString(fn_nop);
    }

    /* Duplicate AddObject -> E_INVALIDARG */
    {
        BSTR oname = SysAllocString(L"dupObj");
        CHECK(sc->lpVtbl->AddObject(sc, oname, (IDispatch *)sc, VARIANT_FALSE) == S_OK);
        CHECK(sc->lpVtbl->AddObject(sc, oname, (IDispatch *)sc, VARIANT_FALSE) == E_INVALIDARG);
        SysFreeString(oname);
    }

    /* get_Procedures caching + NumArgs + stale-cache invalidation after Reset() */
    {
        IScriptProcedureCollection_T *procs = NULL;
        CHECK(sc->lpVtbl->get_Procedures(sc, &procs) == S_OK && procs != NULL);
        if (procs) {
            LONG cnt = 0;
            CHECK(procs->lpVtbl->get_Count(procs, &cnt) == S_OK && cnt == 2);
            VARIANT key;
            VariantInit(&key);
            V_VT(&key) = VT_BSTR;
            V_BSTR(&key) = SysAllocString(L"add");
            IScriptProcedure_T *p1 = NULL, *p2 = NULL;
            CHECK(procs->lpVtbl->get_Item(procs, key, &p1) == S_OK && p1 != NULL);
            CHECK(procs->lpVtbl->get_Item(procs, key, &p2) == S_OK && p2 == p1);
            if (p1) {
                LONG nargs = -1;
                VARIANT_BOOL hret = VARIANT_FALSE;
                CHECK(p1->lpVtbl->get_NumArgs(p1, &nargs) == S_OK && nargs == 2);
                CHECK(p1->lpVtbl->get_HasReturnValue(p1, &hret) == S_OK && hret == VARIANT_TRUE);
            }
            if (p2) p2->lpVtbl->Release(p2);
            if (p1) p1->lpVtbl->Release(p1);
            VariantClear(&key);

            /* Win11 msscript.c:4124-4131: Reset() keeps cached get_Count until AddCode updates code_gen */
            CHECK(sc->lpVtbl->Reset(sc) == S_OK);
            cnt = 99;
            CHECK(procs->lpVtbl->get_Count(procs, &cnt) == S_OK && cnt == 2);
            BSTR c2 = SysAllocString(L"function add2(x) { return x + 1; }");
            CHECK(sc->lpVtbl->AddCode(sc, c2) == S_OK);
            SysFreeString(c2);
            cnt = 99;
            CHECK(procs->lpVtbl->get_Count(procs, &cnt) == S_OK && cnt == 1);
            procs->lpVtbl->Release(procs);
        }
    }

    /* Win11 msscript.c:2408-2415: put_State(1) after execution stays Connected across subsequent AddCode / Eval */
    {
        CHECK(sc->lpVtbl->put_State(sc, 1) == S_OK);
        LONG st_now = -1;
        CHECK(sc->lpVtbl->get_State(sc, &st_now) == S_OK && st_now == 1);
        BSTR c3 = SysAllocString(L"function add3(x) { return x + 2; }");
        CHECK(sc->lpVtbl->AddCode(sc, c3) == S_OK);
        SysFreeString(c3);
        BSTR e2 = SysAllocString(L"add2(41)");
        VariantInit(&res);
        CHECK(sc->lpVtbl->Eval(sc, e2, &res) == S_OK && V_VT(&res) == VT_I4 && V_I4(&res) == 42);
        VariantClear(&res);
        SysFreeString(e2);
        st_now = -1;
        CHECK(sc->lpVtbl->get_State(sc, &st_now) == S_OK && st_now == 1);
    }

    /* get_Error clear NULL BSTR + populated on syntax error */
    {
        IScriptError_T *err = NULL;
        CHECK(sc->lpVtbl->get_Error(sc, &err) == S_OK && err != NULL);
        if (err) {
            LONG num = -1;
            BSTR txt = (BSTR)(uintptr_t)0xdead;
            CHECK(err->lpVtbl->get_Number(err, &num) == S_OK && num == 0);
            CHECK(err->lpVtbl->get_Text(err, &txt) == S_OK && txt == NULL);

            BSTR bad = SysAllocString(L"function (");
            CHECK(FAILED(sc->lpVtbl->AddCode(sc, bad)));
            SysFreeString(bad);
            CHECK(err->lpVtbl->get_Number(err, &num) == S_OK && num != 0);
            CHECK(err->lpVtbl->Clear(err) == S_OK);
            CHECK(err->lpVtbl->get_Number(err, &num) == S_OK && num == 0);
            err->lpVtbl->Release(err);
        }
    }

    /* Module lookup, named-module procs invalidation & invalidation on language clear */
    if (mods) {
        VARIANT idx;
        VariantInit(&idx);
        V_VT(&idx) = VT_BSTR;
        V_BSTR(&idx) = SysAllocString(L"MissingMod");
        IScriptModule_T *m = NULL;
        CHECK(mods->lpVtbl->get_Item(mods, idx, &m) == (HRESULT)0x800A0005u);
        VariantClear(&idx);

        /* Add named module, populate proc, hold procs across put_Language(NULL) -> E_FAIL */
        BSTR mname = SysAllocString(L"NamedMod");
        VARIANT opt_missing;
        VariantInit(&opt_missing);
        V_VT(&opt_missing) = VT_ERROR;
        V_ERROR(&opt_missing) = DISP_E_PARAMNOTFOUND;
        IScriptModule_T *nmod = NULL;
        CHECK(mods->lpVtbl->Add(mods, mname, &opt_missing, &nmod) == S_OK && nmod != NULL);
        SysFreeString(mname);
        IScriptProcedureCollection_T *nprocs = NULL;
        if (nmod) {
            BSTR ncode = SysAllocString(L"function nf() { return 1; }");
            CHECK(nmod->lpVtbl->AddCode(nmod, ncode) == S_OK);
            SysFreeString(ncode);
            CHECK(nmod->lpVtbl->get_Procedures(nmod, &nprocs) == S_OK && nprocs != NULL);
            if (nprocs) {
                LONG ncnt = -1;
                CHECK(nprocs->lpVtbl->get_Count(nprocs, &ncnt) == S_OK && ncnt == 1);
            }
        }

        V_VT(&idx) = VT_I4;
        V_I4(&idx) = 1;
        CHECK(mods->lpVtbl->get_Item(mods, idx, &m) == S_OK && m != NULL);
        CHECK(sc->lpVtbl->put_Language(sc, NULL) == S_OK);
        LONG cnt_after = 99;
        CHECK(mods->lpVtbl->get_Count(mods, &cnt_after) == E_FAIL);
        if (nprocs) {
            LONG ncnt = 99;
            IScriptProcedure_T *np = NULL;
            IUnknown *nen = NULL;
            VARIANT nidx;
            VariantInit(&nidx); V_VT(&nidx) = VT_I4; V_I4(&nidx) = 1;
            CHECK(nprocs->lpVtbl->get_Count(nprocs, &ncnt) == E_FAIL);
            CHECK(nprocs->lpVtbl->get_Item(nprocs, nidx, &np) == E_FAIL);
            CHECK(nprocs->lpVtbl->get__NewEnum(nprocs, &nen) == E_FAIL);
            nprocs->lpVtbl->Release(nprocs);
        }
        if (nmod) nmod->lpVtbl->Release(nmod);
        if (m) {
            BSTR b = NULL;
            CHECK(m->lpVtbl->get_Name(m, &b) == E_FAIL);
            m->lpVtbl->Release(m);
        }
        mods->lpVtbl->Release(mods);
    }

    sc->lpVtbl->Release(sc);
}

/* --- Custom in-process IActiveScript engine for cParams+cParamsOpt & Close-while-SiteWindow-alive --- */
typedef struct IActiveScriptSiteWindow_T IActiveScriptSiteWindow_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScriptSiteWindow_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScriptSiteWindow_T *);
    ULONG   (WINAPI *Release)(IActiveScriptSiteWindow_T *);
    HRESULT (WINAPI *GetWindow)(IActiveScriptSiteWindow_T *, HWND *);
    HRESULT (WINAPI *EnableModeless)(IActiveScriptSiteWindow_T *, BOOL);
} IActiveScriptSiteWindow_Vtbl;
struct IActiveScriptSiteWindow_T { const IActiveScriptSiteWindow_Vtbl *lpVtbl; };

typedef struct IActiveScript_T IActiveScript_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScript_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScript_T *);
    ULONG   (WINAPI *Release)(IActiveScript_T *);
    HRESULT (WINAPI *SetScriptSite)(IActiveScript_T *, IUnknown *);
    HRESULT (WINAPI *GetScriptSite)(IActiveScript_T *, REFIID, void **);
    HRESULT (WINAPI *SetScriptState)(IActiveScript_T *, LONG);
    HRESULT (WINAPI *GetScriptState)(IActiveScript_T *, LONG *);
    HRESULT (WINAPI *Close)(IActiveScript_T *);
    HRESULT (WINAPI *AddNamedItem)(IActiveScript_T *, LPCOLESTR, DWORD);
    HRESULT (WINAPI *AddTypeLib)(IActiveScript_T *, REFGUID, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *GetScriptDispatch)(IActiveScript_T *, LPCOLESTR, IDispatch **);
    HRESULT (WINAPI *GetCurrentScriptThreadID)(IActiveScript_T *, DWORD *);
    HRESULT (WINAPI *GetScriptThreadID)(IActiveScript_T *, DWORD, DWORD *);
    HRESULT (WINAPI *GetScriptThreadState)(IActiveScript_T *, DWORD, LONG *);
    HRESULT (WINAPI *InterruptScriptThread)(IActiveScript_T *, DWORD, const EXCEPINFO *, DWORD);
    HRESULT (WINAPI *Clone)(IActiveScript_T *, IActiveScript_T **);
} IActiveScript_Vtbl;
struct IActiveScript_T { const IActiveScript_Vtbl *lpVtbl; };

typedef struct IActiveScriptParse_T IActiveScriptParse_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScriptParse_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScriptParse_T *);
    ULONG   (WINAPI *Release)(IActiveScriptParse_T *);
    HRESULT (WINAPI *InitNew)(IActiveScriptParse_T *);
    HRESULT (WINAPI *AddScriptlet)(IActiveScriptParse_T *, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, DWORD, ULONG, DWORD, BSTR *, EXCEPINFO *);
    HRESULT (WINAPI *ParseScriptText)(IActiveScriptParse_T *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD, ULONG, DWORD, VARIANT *, EXCEPINFO *);
} IActiveScriptParse_Vtbl;
struct IActiveScriptParse_T { const IActiveScriptParse_Vtbl *lpVtbl; };

static int g_custom_closed = 0;
static LONG g_custom_state = 5; /* SCRIPTSTATE_INITIALIZED */
static IActiveScriptSiteWindow_T *g_captured_site_win = NULL;

static HRESULT WINAPI cti_qi(ITypeInfo *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_ITypeInfo)) { *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cti_ar(ITypeInfo *i) { (void)i; return 2; }
static ULONG WINAPI cti_rel(ITypeInfo *i) { (void)i; return 1; }
static HRESULT WINAPI cti_get_ta(ITypeInfo *i, TYPEATTR **pp)
{
    (void)i;
    TYPEATTR *ta = (TYPEATTR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*ta));
    ta->cFuncs = 2;
    *pp = ta;
    return S_OK;
}
static HRESULT WINAPI cti_get_tc(ITypeInfo *i, ITypeComp **p) { (void)i; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI cti_get_fd(ITypeInfo *i, UINT idx, FUNCDESC **pp)
{
    (void)i;
    if (idx >= 2) return TYPE_E_ELEMENTNOTFOUND;
    FUNCDESC *fd = (FUNCDESC *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*fd));
    fd->memid = (MEMBERID)(0x100 + idx);
    fd->cParams = (idx == 0) ? 11 : 4;
    fd->cParamsOpt = (idx == 0) ? 2 : -1;
    fd->elemdescFunc.tdesc.vt = (idx == 0) ? VT_VOID : VT_I4;
    *pp = fd;
    return S_OK;
}
static HRESULT WINAPI cti_get_vd(ITypeInfo *i, UINT x, VARDESC **p) { (void)i; (void)x; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI cti_get_names(ITypeInfo *i, MEMBERID id, BSTR *rg, UINT mx, UINT *got)
{
    (void)i; (void)mx;
    rg[0] = SysAllocString(id == 0x100 ? L"optPlus" : L"varArgMinus");
    *got = 1;
    return S_OK;
}
static HRESULT WINAPI cti_get_rt(ITypeInfo *i, UINT x, HREFTYPE *p) { (void)i; (void)x; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI cti_get_itf(ITypeInfo *i, UINT x, INT *p) { (void)i; (void)x; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI cti_get_ids(ITypeInfo *i, LPOLESTR *a, UINT b, MEMBERID *c) { (void)i; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI cti_inv(ITypeInfo *i, PVOID a, MEMBERID b, WORD c, DISPPARAMS *d, VARIANT *e, EXCEPINFO *f, UINT *g) { (void)i;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; return E_NOTIMPL; }
static HRESULT WINAPI cti_doc(ITypeInfo *i, MEMBERID a, BSTR *b, BSTR *c, DWORD *d, BSTR *e) { (void)i;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI cti_dll(ITypeInfo *i, MEMBERID a, INVOKEKIND b, BSTR *c, BSTR *d, WORD *e) { (void)i;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI cti_rti(ITypeInfo *i, HREFTYPE a, ITypeInfo **b) { (void)i;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI cti_ao(ITypeInfo *i, MEMBERID a, INVOKEKIND b, PVOID *c) { (void)i;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI cti_ci(ITypeInfo *i, IUnknown *a, REFIID b, PVOID *c) { (void)i;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI cti_mops(ITypeInfo *i, MEMBERID a, BSTR *b) { (void)i;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI cti_ctl(ITypeInfo *i, ITypeLib **a, UINT *b) { (void)i;(void)a;(void)b; return E_NOTIMPL; }
static void WINAPI cti_rel_ta(ITypeInfo *i, TYPEATTR *p) { (void)i; HeapFree(GetProcessHeap(), 0, p); }
static void WINAPI cti_rel_fd(ITypeInfo *i, FUNCDESC *p) { (void)i; HeapFree(GetProcessHeap(), 0, p); }
static void WINAPI cti_rel_vd(ITypeInfo *i, VARDESC *p) { (void)i; HeapFree(GetProcessHeap(), 0, p); }

static const ITypeInfoVtbl g_cti_vtbl = {
    cti_qi, cti_ar, cti_rel, cti_get_ta, cti_get_tc, cti_get_fd, cti_get_vd, cti_get_names,
    cti_get_rt, cti_get_itf, cti_get_ids, cti_inv, cti_doc, cti_dll, cti_rti, cti_ao,
    cti_ci, cti_mops, cti_ctl, cti_rel_ta, cti_rel_fd, cti_rel_vd
};
static ITypeInfo g_custom_ti = { (ITypeInfoVtbl *)&g_cti_vtbl };

static HRESULT WINAPI cd_qi(IDispatch *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch)) { *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cd_ar(IDispatch *i) { (void)i; return 2; }
static ULONG WINAPI cd_rel(IDispatch *i) { (void)i; return 1; }
static HRESULT WINAPI cd_gtic(IDispatch *i, UINT *n) { (void)i; *n = 1; return S_OK; }
static HRESULT WINAPI cd_gti(IDispatch *i, UINT x, LCID l, ITypeInfo **pp) { (void)i; (void)x; (void)l; *pp = &g_custom_ti; return S_OK; }
static HRESULT WINAPI cd_gids(IDispatch *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)i;(void)r;(void)n;(void)c;(void)l;(void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI cd_inv(IDispatch *i, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) { (void)i;(void)id;(void)r;(void)l;(void)f;(void)dp;(void)res;(void)ei;(void)ae; return E_NOTIMPL; }
static const IDispatchVtbl g_cd_vtbl = { cd_qi, cd_ar, cd_rel, cd_gtic, cd_gti, cd_gids, cd_inv };
static IDispatch g_custom_disp = { (IDispatchVtbl *)&g_cd_vtbl };

static IActiveScriptParse_T g_custom_parse;
static IActiveScript_T g_custom_eng;

static HRESULT WINAPI cp_qi(IActiveScriptParse_T *i, REFIID r, void **p) { (void)i; return g_custom_eng.lpVtbl->QueryInterface(&g_custom_eng, r, p); }
static ULONG WINAPI cp_ar(IActiveScriptParse_T *i) { (void)i; return 2; }
static ULONG WINAPI cp_rel(IActiveScriptParse_T *i) { (void)i; return 1; }
static HRESULT WINAPI cp_init(IActiveScriptParse_T *i) { (void)i; return S_OK; }
static HRESULT WINAPI cp_add(IActiveScriptParse_T *i, LPCOLESTR a, LPCOLESTR b, LPCOLESTR c, LPCOLESTR d, LPCOLESTR e, LPCOLESTR f, DWORD g, ULONG h, DWORD j, BSTR *k, EXCEPINFO *l)
{ (void)i;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)j;(void)k;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI cp_parse(IActiveScriptParse_T *i, LPCOLESTR a, LPCOLESTR b, IUnknown *c, LPCOLESTR d, DWORD e, ULONG f, DWORD g, VARIANT *h, EXCEPINFO *j)
{ (void)i;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)j; return S_OK; }
static const IActiveScriptParse_Vtbl g_cp_vtbl = { cp_qi, cp_ar, cp_rel, cp_init, cp_add, cp_parse };
static IActiveScriptParse_T g_custom_parse = { &g_cp_vtbl };

static HRESULT WINAPI ce_qi(IActiveScript_T *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IActiveScript)) { *p = i; return S_OK; }
    if (IsEqualGUID(r, &kIID_IActiveScriptParse32)) { *p = &g_custom_parse; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ce_ar(IActiveScript_T *i) { (void)i; return 2; }
static ULONG WINAPI ce_rel(IActiveScript_T *i) { (void)i; return 1; }
static HRESULT WINAPI ce_set_site(IActiveScript_T *i, IUnknown *site)
{
    (void)i;
    if (site && !g_captured_site_win)
        IUnknown_QueryInterface(site, &kIID_IActiveScriptSiteWindow, (void **)&g_captured_site_win);
    return S_OK;
}
static HRESULT WINAPI ce_get_site(IActiveScript_T *i, REFIID r, void **p) { (void)i; (void)r; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ce_set_st(IActiveScript_T *i, LONG s) { (void)i; g_custom_state = s; return S_OK; }
static HRESULT WINAPI ce_get_st(IActiveScript_T *i, LONG *s) { (void)i; *s = g_custom_state; return S_OK; }
static HRESULT WINAPI ce_close(IActiveScript_T *i) { (void)i; g_custom_closed++; return S_OK; }
static HRESULT WINAPI ce_add_item(IActiveScript_T *i, LPCOLESTR n, DWORD f) { (void)i; (void)n; (void)f; return S_OK; }
static HRESULT WINAPI ce_add_tl(IActiveScript_T *i, REFGUID g, DWORD a, DWORD b, DWORD c) { (void)i;(void)g;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI ce_get_disp(IActiveScript_T *i, LPCOLESTR n, IDispatch **pp) { (void)i; (void)n; *pp = &g_custom_disp; return S_OK; }
static HRESULT WINAPI ce_gct(IActiveScript_T *i, DWORD *p) { (void)i; *p = 0; return E_NOTIMPL; }
static HRESULT WINAPI ce_gst(IActiveScript_T *i, DWORD a, DWORD *b) { (void)i;(void)a;*b = 0; return E_NOTIMPL; }
static HRESULT WINAPI ce_gsts(IActiveScript_T *i, DWORD a, LONG *b) { (void)i;(void)a;*b = 0; return E_NOTIMPL; }
static HRESULT WINAPI ce_int(IActiveScript_T *i, DWORD a, const EXCEPINFO *b, DWORD c) { (void)i;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI ce_clone(IActiveScript_T *i, IActiveScript_T **p) { (void)i; *p = NULL; return E_NOTIMPL; }
static const IActiveScript_Vtbl g_ce_vtbl = {
    ce_qi, ce_ar, ce_rel, ce_set_site, ce_get_site, ce_set_st, ce_get_st, ce_close,
    ce_add_item, ce_add_tl, ce_get_disp, ce_gct, ce_gst, ce_gsts, ce_int, ce_clone
};
static IActiveScript_T g_custom_eng = { &g_ce_vtbl };

static HRESULT WINAPI ccf_qi(IClassFactory *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IClassFactory)) { *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ccf_ar(IClassFactory *i) { (void)i; return 2; }
static ULONG WINAPI ccf_rel(IClassFactory *i) { (void)i; return 1; }
static HRESULT WINAPI ccf_ci(IClassFactory *i, IUnknown *o, REFIID r, void **p)
{
    (void)i;
    if (o) return CLASS_E_NOAGGREGATION;
    return g_custom_eng.lpVtbl->QueryInterface(&g_custom_eng, r, p);
}
static HRESULT WINAPI ccf_ls(IClassFactory *i, BOOL f) { (void)i; (void)f; return S_OK; }
static const IClassFactoryVtbl g_ccf_vtbl = { ccf_qi, ccf_ar, ccf_rel, ccf_ci, ccf_ls };
static IClassFactory g_custom_cf = { (IClassFactoryVtbl *)&g_ccf_vtbl };

static void test_msscript_custom_engine_i386(void)
{
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\WaveABTestScript1439\\CLSID",
                        0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) != ERROR_SUCCESS) {
        CHECK(0);
        return;
    }
    const WCHAR clsid_str[] = L"{77AB1439-4C15-4D39-9122-334455667788}";
    RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)clsid_str, sizeof(clsid_str));
    RegCloseKey(hk);

    DWORD cookie = 0;
    CHECK(CoRegisterClassObject(&kCLSID_WaveABCustomEngine, (IUnknown *)&g_custom_cf,
                                CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie) == S_OK);

    HWND hwnd = CreateWindowExW(0, L"Static", L"wave_ab", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL);

    g_custom_closed = 0;
    g_custom_state = 5;
    g_captured_site_win = NULL;

    IScriptControl_T *sc = NULL;
    CHECK(CoCreateInstance(&kCLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER,
                           &kIID_IScriptControl, (void **)&sc) == S_OK && sc != NULL);
    if (sc) {
        if (hwnd) CHECK(sc->lpVtbl->put_SitehWnd(sc, (LONG)(INT_PTR)hwnd) == S_OK);
        BSTR lang = SysAllocString(L"WaveABTestScript1439");
        CHECK(sc->lpVtbl->put_Language(sc, lang) == S_OK);
        SysFreeString(lang);

        /* Custom engine cParams + cParamsOpt NumArgs (11+2=13, 4+(-1)=3) */
        IScriptProcedureCollection_T *procs = NULL;
        CHECK(sc->lpVtbl->get_Procedures(sc, &procs) == S_OK && procs != NULL);
        if (procs) {
            LONG cnt = 0;
            CHECK(procs->lpVtbl->get_Count(procs, &cnt) == S_OK && cnt == 2);
            VARIANT idx;
            IScriptProcedure_T *p = NULL;
            LONG nargs = -1;
            VARIANT_BOOL hret = VARIANT_TRUE;

            VariantInit(&idx); V_VT(&idx) = VT_I4; V_I4(&idx) = 1;
            CHECK(procs->lpVtbl->get_Item(procs, idx, &p) == S_OK && p != NULL);
            if (p) {
                CHECK(p->lpVtbl->get_NumArgs(p, &nargs) == S_OK && nargs == 13);
                CHECK(p->lpVtbl->get_HasReturnValue(p, &hret) == S_OK && hret == VARIANT_FALSE);
                p->lpVtbl->Release(p);
            }
            p = NULL; nargs = -1; hret = VARIANT_FALSE;
            V_I4(&idx) = 2;
            CHECK(procs->lpVtbl->get_Item(procs, idx, &p) == S_OK && p != NULL);
            if (p) {
                CHECK(p->lpVtbl->get_NumArgs(p, &nargs) == S_OK && nargs == 3);
                CHECK(p->lpVtbl->get_HasReturnValue(p, &hret) == S_OK && hret == VARIANT_TRUE);
                p->lpVtbl->Release(p);
            }
            procs->lpVtbl->Release(procs);
        }

        /* Release IScriptControl while IActiveScriptSiteWindow is still held: Close MUST fire immediately */
        CHECK(g_captured_site_win != NULL);
        CHECK(g_custom_closed == 0);
        sc->lpVtbl->Release(sc);
        CHECK(g_custom_closed == 1);

        if (g_captured_site_win) {
            HWND got_w = NULL;
            CHECK(g_captured_site_win->lpVtbl->GetWindow(g_captured_site_win, &got_w) == S_OK && got_w == hwnd);
            g_captured_site_win->lpVtbl->Release(g_captured_site_win);
            g_captured_site_win = NULL;
        }
    }

    if (hwnd) DestroyWindow(hwnd);
    if (cookie) CoRevokeClassObject(cookie);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\WaveABTestScript1439\\CLSID");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\WaveABTestScript1439");
}
#endif /* !defined(__x86_64__) */

/* --- Dual-arch JScript SetScriptState(INITIALIZED) detached persistent-script regression --- */
DEF_GUID(kCLSID_JScript_AB,              0xF414C260, 0x6AC0, 0x11CF, 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58);
DEF_GUID(kIID_IActiveScript_AB,          0xBB1A2AE1, 0xA4F9, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);
DEF_GUID(kIID_IActiveScriptSite_AB,      0xDB01A1E3, 0xA42B, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);
#ifdef _WIN64
DEF_GUID(kIID_IActiveScriptParse_AB,     0xC7EF7658, 0xE1EE, 0x480E, 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17);
#else
DEF_GUID(kIID_IActiveScriptParse_AB,     0xBB1A2AE2, 0xA4F9, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);
#endif

typedef struct IActiveScript_AB IActiveScript_AB;
typedef struct IActiveScriptParse_AB IActiveScriptParse_AB;
typedef struct IActiveScriptSite_AB IActiveScriptSite_AB;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScript_AB *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScript_AB *);
    ULONG   (WINAPI *Release)(IActiveScript_AB *);
    HRESULT (WINAPI *SetScriptSite)(IActiveScript_AB *, IActiveScriptSite_AB *);
    HRESULT (WINAPI *GetScriptSite)(IActiveScript_AB *, REFIID, void **);
    HRESULT (WINAPI *SetScriptState)(IActiveScript_AB *, LONG);
    HRESULT (WINAPI *GetScriptState)(IActiveScript_AB *, LONG *);
    HRESULT (WINAPI *Close)(IActiveScript_AB *);
    HRESULT (WINAPI *AddNamedItem)(IActiveScript_AB *, LPCOLESTR, DWORD);
    HRESULT (WINAPI *AddTypeLib)(IActiveScript_AB *, REFGUID, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *GetScriptDispatch)(IActiveScript_AB *, LPCOLESTR, IDispatch **);
    HRESULT (WINAPI *GetCurrentScriptThreadID)(IActiveScript_AB *, DWORD *);
    HRESULT (WINAPI *GetScriptThreadID)(IActiveScript_AB *, DWORD, DWORD *);
    HRESULT (WINAPI *GetScriptThreadState)(IActiveScript_AB *, DWORD, LONG *);
    HRESULT (WINAPI *InterruptScriptThread)(IActiveScript_AB *, DWORD, const EXCEPINFO *, DWORD);
    HRESULT (WINAPI *Clone)(IActiveScript_AB *, IActiveScript_AB **);
} IActiveScript_AB_Vtbl;
struct IActiveScript_AB { const IActiveScript_AB_Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScriptParse_AB *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScriptParse_AB *);
    ULONG   (WINAPI *Release)(IActiveScriptParse_AB *);
    HRESULT (WINAPI *InitNew)(IActiveScriptParse_AB *);
    HRESULT (WINAPI *AddScriptlet)(IActiveScriptParse_AB *, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, DWORD_PTR, ULONG, DWORD, BSTR *, EXCEPINFO *);
    HRESULT (WINAPI *ParseScriptText)(IActiveScriptParse_AB *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
} IActiveScriptParse_AB_Vtbl;
struct IActiveScriptParse_AB { const IActiveScriptParse_AB_Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScriptSite_AB *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScriptSite_AB *);
    ULONG   (WINAPI *Release)(IActiveScriptSite_AB *);
    HRESULT (WINAPI *GetLCID)(IActiveScriptSite_AB *, LCID *);
    HRESULT (WINAPI *GetItemInfo)(IActiveScriptSite_AB *, LPCOLESTR, DWORD, IUnknown **, ITypeInfo **);
    HRESULT (WINAPI *GetDocVersionString)(IActiveScriptSite_AB *, BSTR *);
    HRESULT (WINAPI *OnScriptTerminate)(IActiveScriptSite_AB *, const VARIANT *, const EXCEPINFO *);
    HRESULT (WINAPI *OnStateChange)(IActiveScriptSite_AB *, LONG);
    HRESULT (WINAPI *OnScriptError)(IActiveScriptSite_AB *, IUnknown *);
    HRESULT (WINAPI *OnEnterScript)(IActiveScriptSite_AB *);
    HRESULT (WINAPI *OnLeaveScript)(IActiveScriptSite_AB *);
} IActiveScriptSite_AB_Vtbl;
struct IActiveScriptSite_AB { const IActiveScriptSite_AB_Vtbl *lpVtbl; };

static int g_det_ping_count = 0;

static HRESULT WINAPI det_disp_qi(IDispatch *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch)) { *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI det_disp_ar(IDispatch *i) { (void)i; return 2; }
static ULONG WINAPI det_disp_rel(IDispatch *i) { (void)i; return 1; }
static HRESULT WINAPI det_disp_gtic(IDispatch *i, UINT *n) { (void)i; *n = 0; return S_OK; }
static HRESULT WINAPI det_disp_gti(IDispatch *i, UINT x, LCID l, ITypeInfo **pp) { (void)i;(void)x;(void)l; *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI det_disp_gids(IDispatch *i, REFIID r, LPOLESTR *names, UINT c, LCID l, DISPID *ids)
{
    (void)i; (void)r; (void)l;
    if (c == 1 && names && names[0] && wcscmp(names[0], L"ping") == 0) { ids[0] = 1; return S_OK; }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI det_disp_inv(IDispatch *i, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)i; (void)r; (void)l; (void)f; (void)dp; (void)ei; (void)ae;
    if (id == 1) {
        g_det_ping_count++;
        if (res) { VariantInit(res); V_VT(res) = VT_I4; V_I4(res) = g_det_ping_count; }
        return S_OK;
    }
    return DISP_E_MEMBERNOTFOUND;
}
static const IDispatchVtbl g_det_disp_vtbl = { det_disp_qi, det_disp_ar, det_disp_rel, det_disp_gtic, det_disp_gti, det_disp_gids, det_disp_inv };
static IDispatch g_det_sink_disp = { (IDispatchVtbl *)&g_det_disp_vtbl };

static HRESULT WINAPI det_site_qi(IActiveScriptSite_AB *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IActiveScriptSite_AB)) { *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI det_site_ar(IActiveScriptSite_AB *i) { (void)i; return 2; }
static ULONG WINAPI det_site_rel(IActiveScriptSite_AB *i) { (void)i; return 1; }
static HRESULT WINAPI det_site_lcid(IActiveScriptSite_AB *i, LCID *l) { (void)i; *l = 0x0409; return S_OK; }
static HRESULT WINAPI det_site_info(IActiveScriptSite_AB *i, LPCOLESTR name, DWORD mask, IUnknown **unk, ITypeInfo **ti)
{
    (void)i;
    if (ti) *ti = NULL;
    if (unk) *unk = NULL;
    if (name && wcscmp(name, L"sink") == 0 && (mask & 1u) && unk) {
        *unk = (IUnknown *)&g_det_sink_disp;
        return S_OK;
    }
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI det_site_ver(IActiveScriptSite_AB *i, BSTR *v) { (void)i; *v = NULL; return E_NOTIMPL; }
static HRESULT WINAPI det_site_term(IActiveScriptSite_AB *i, const VARIANT *r, const EXCEPINFO *e) { (void)i;(void)r;(void)e; return S_OK; }
static HRESULT WINAPI det_site_st(IActiveScriptSite_AB *i, LONG s) { (void)i;(void)s; return S_OK; }
static HRESULT WINAPI det_site_err(IActiveScriptSite_AB *i, IUnknown *e) { (void)i;(void)e; return S_OK; }
static HRESULT WINAPI det_site_enter(IActiveScriptSite_AB *i) { (void)i; return S_OK; }
static HRESULT WINAPI det_site_leave(IActiveScriptSite_AB *i) { (void)i; return S_OK; }
static const IActiveScriptSite_AB_Vtbl g_det_site_vtbl = {
    det_site_qi, det_site_ar, det_site_rel, det_site_lcid, det_site_info,
    det_site_ver, det_site_term, det_site_st, det_site_err, det_site_enter, det_site_leave
};
static IActiveScriptSite_AB g_det_site = { &g_det_site_vtbl };

static void test_jscript_reset_detached_persistent(void)
{
    IActiveScript_AB *eng = NULL;
    IActiveScriptParse_AB *prs = NULL;
    g_det_ping_count = 0;
    CHECK(CoCreateInstance(&kCLSID_JScript_AB, NULL, CLSCTX_INPROC_SERVER,
                           &kIID_IActiveScript_AB, (void **)&eng) == S_OK && eng != NULL);
    if (!eng) return;
    CHECK(eng->lpVtbl->QueryInterface(eng, &kIID_IActiveScriptParse_AB, (void **)&prs) == S_OK && prs != NULL);
    if (prs) {
        CHECK(eng->lpVtbl->SetScriptSite(eng, &g_det_site) == S_OK);
        CHECK(prs->lpVtbl->InitNew(prs) == S_OK);
        /* Persistent global sink + non-persistent named item */
        CHECK(eng->lpVtbl->AddNamedItem(eng, L"sink", 0x42u /* SCRIPTITEM_ISVISIBLE | SCRIPTITEM_ISPERSISTENT */) == S_OK);
        CHECK(eng->lpVtbl->AddNamedItem(eng, L"tempItem", 0x202u /* SCRIPTITEM_ISVISIBLE | SCRIPTITEM_CODEONLY */) == S_OK);
        /* SCRIPTTEXT_ISPERSISTENT (0x40) parsed on non-persistent item must run in detached scope after INITIALIZED reset */
        CHECK(prs->lpVtbl->ParseScriptText(prs, L"sink.ping();", L"tempItem", NULL, NULL, 0, 1, 0x40u, NULL, NULL) == S_OK);
        CHECK(g_det_ping_count == 0);
        CHECK(eng->lpVtbl->SetScriptState(eng, 1 /* SCRIPTSTATE_STARTED */) == S_OK);
        CHECK(g_det_ping_count == 1);
        /* Reset to INITIALIZED drops tempItem and marks persistent script detached */
        CHECK(eng->lpVtbl->SetScriptState(eng, 5 /* SCRIPTSTATE_INITIALIZED */) == S_OK);
        CHECK(eng->lpVtbl->SetScriptState(eng, 1 /* SCRIPTSTATE_STARTED */) == S_OK);
        CHECK(g_det_ping_count == 2);
        /* Repeated INITIALIZED path also preserves detached execution */
        CHECK(eng->lpVtbl->SetScriptState(eng, 5 /* SCRIPTSTATE_INITIALIZED */) == S_OK);
        CHECK(eng->lpVtbl->SetScriptState(eng, 5 /* SCRIPTSTATE_INITIALIZED */) == S_OK);
        CHECK(eng->lpVtbl->SetScriptState(eng, 1 /* SCRIPTSTATE_STARTED */) == S_OK);
        CHECK(g_det_ping_count == 3);
        prs->lpVtbl->Release(prs);
    }
    CHECK(eng->lpVtbl->Close(eng) == S_OK);
    eng->lpVtbl->Release(eng);
}

static void test_dual_arch_phase12_smoke(void)
{
    test_jscript_reset_detached_persistent();
    /* mlang */
    IUnknown *ml = NULL;
    CHECK(CoCreateInstance(&kCLSID_CMultiLanguage, NULL, CLSCTX_INPROC_SERVER,
                           &kIID_IMultiLanguage, (void **)&ml) == S_OK && ml != NULL);
    if (ml) IUnknown_Release(ml);

    /* opcservices */
    IUnknown *opc = NULL;
    CHECK(CoCreateInstance(&kCLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER,
                           &kIID_IOpcFactory, (void **)&opc) == S_OK && opc != NULL);
    if (opc) IUnknown_Release(opc);

    /* windows.gaming.ui.gamebar */
    HMODULE gb = LoadLibraryW(L"windows.gaming.ui.gamebar.dll");
    CHECK(gb != NULL);
    if (gb) {
        CHECK(GetProcAddress(gb, "DllGetActivationFactory") != NULL);
        FreeLibrary(gb);
    }

    /* Standalone CLI smoke: timeout.exe /T 0 */
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    WCHAR cmd[] = L"timeout.exe /T 0";
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    CHECK(ok);
    if (ok) {
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0);
        DWORD ec = 99;
        CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

int main(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)));
    test_dual_arch_phase12_smoke();
#if !defined(__x86_64__)
    test_dmusic_i386();
    test_msscript_i386();
    test_msscript_custom_engine_i386();
#endif
    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_WAVE_AB_CLIS_DM_1439 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_WAVE_AB_CLIS_DM_1439 OK\n");
    return 0;
}
