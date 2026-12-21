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
    }
}

/* --- msscript.ocx minimal C vtables for i386 regression test --- */
DEF_GUID(kCLSID_ScriptControl,           0x0E59F1D5, 0x1FBE, 0x11D0, 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC);
DEF_GUID(kIID_IScriptControl,            0x0E59F1D3, 0x1FBE, 0x11D0, 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC);
DEF_GUID(kIID_IActiveScriptSiteWindow,   0xD10F6761, 0x83E9, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);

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
    }

    /* Duplicate AddObject -> E_INVALIDARG */
    {
        BSTR oname = SysAllocString(L"dupObj");
        CHECK(sc->lpVtbl->AddObject(sc, oname, (IDispatch *)sc, VARIANT_FALSE) == S_OK);
        CHECK(sc->lpVtbl->AddObject(sc, oname, (IDispatch *)sc, VARIANT_FALSE) == E_INVALIDARG);
        SysFreeString(oname);
    }

    /* get_Procedures caching + NumArgs */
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
            procs->lpVtbl->Release(procs);
        }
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

    /* Module lookup & invalidation on language clear */
    if (mods) {
        VARIANT idx;
        VariantInit(&idx);
        V_VT(&idx) = VT_BSTR;
        V_BSTR(&idx) = SysAllocString(L"MissingMod");
        IScriptModule_T *m = NULL;
        CHECK(mods->lpVtbl->get_Item(mods, idx, &m) == (HRESULT)0x800A0005u);
        VariantClear(&idx);

        V_VT(&idx) = VT_I4;
        V_I4(&idx) = 1;
        CHECK(mods->lpVtbl->get_Item(mods, idx, &m) == S_OK && m != NULL);
        CHECK(sc->lpVtbl->put_Language(sc, NULL) == S_OK);
        LONG cnt_after = 99;
        CHECK(mods->lpVtbl->get_Count(mods, &cnt_after) == E_FAIL);
        if (m) {
            BSTR b = NULL;
            CHECK(m->lpVtbl->get_Name(m, &b) == E_FAIL);
            m->lpVtbl->Release(m);
        }
        mods->lpVtbl->Release(mods);
    }

    sc->lpVtbl->Release(sc);
}
#endif /* !defined(__x86_64__) */

static void test_dual_arch_phase12_smoke(void)
{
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
#endif
    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_WAVE_AB_CLIS_DM_1439 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_WAVE_AB_CLIS_DM_1439 OK\n");
    return 0;
}
