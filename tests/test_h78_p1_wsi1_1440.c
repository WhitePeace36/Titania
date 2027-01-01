/*
 * Focused dual-arch regression test for Bug Hunt 78 Domain-4 (w-h78-p1-wsi1):
 *   - H78-WSI-01 (mf_ext_asf.cpp): MutualExclusion / StreamPrioritization / Profile::Clone /
 *     AsfContentInfo::GeneratePresentationDescriptor OOM-safe vector growth & fault-safe peek/poke.
 *   - H78-WSI-02 (mfformat.cpp): EvrVideoMixer ctor & AddInputStreams OOM/probe safety.
 *   - H78-WSI-03 (mfplat.cpp): MFSerializeAttributesToStream deferred_release & items growth +
 *     zero IUnknown::Release while LockStore() is held.
 *   - H78-WSI-04 (mfsession.cpp): Topology::collect (GetSourceNodeCollection / GetOutputNodeCollection),
 *     TopoLoader::Load, MFGetSupportedMimeTypes / MFGetSupportedSchemes.
 *   - H78-WSI-06 + H78-PRF-03 + H78-PRF-06:
 *     - mf_ext.cpp: ProxyLocator::GetCurrentProxy & Clone fault-safe peek/poke + Setup (no TT_NOSP).
 *     - audio.cpp: EndpointVolume SetMaster/SetChannel dB & scalar round-trip (1x spill collapse),
 *       ISpatialAudioClient fault-safe peek/poke on PAGE_NOACCESS / PAGE_READONLY.
 *     - xaudio2_hrtf.cpp + xaudio2_fx.cpp: CreateHrtfApo* / IXAPO format & lock probes + CreateFX/Reverb.
 *     - dinput.cpp: CreateDevice / GetDeviceStatus / GetDeviceInfo / GetObjectInfo / Initialize /
 *       JoyConfig8::GetConfig / GetUserValues / OpenAppStatusKey fault-safe peek/poke.
 *     - d3drm.cpp: Frame::Transform (incl. d==s aliasing & PAGE_READONLY/NOACCESS), GetBox, GetAxes.
 *     - dshow_render.cpp: EvrDisplay::GetRenderingPrefs / GetFullscreen fault-safe poke.
 *   - H78-WSI-07 (display.cpp, dshow_classes.cpp): EnumDisplayDevicesW adapter enumeration +
 *     DeviceMoniker ParseDisplayName (DirectSound/WaveOut/SW) & FilterMapper1 RegisterFilter.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define INITGUID
#include <initguid.h>
#include <windows.h>
#include <mmsystem.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <endpointvolume.h>
#include <oleauto.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mftransform.h>
#include <mferror.h>
#include <wmcontainer.h>
#include <xapo.h>
#include <dinput.h>
#include <d3drm.h>
#include <strmif.h>
#include <evr.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%lu)\n", (unsigned long)GetLastError()); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

/* ------------------------------------------------------------------ 1. H78-WSI-01: mf_ext_asf.cpp */
static void test_asf_profile_and_mutex(void)
{
    typedef HRESULT (WINAPI *fn_create_profile)(IMFASFProfile **);
    typedef HRESULT (WINAPI *fn_create_ci)(IMFASFContentInfo **);
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hmf != NULL, "LoadLibrary(mf.dll)");
    if (!hmf) return;
    fn_create_profile pCreateProfile = (fn_create_profile)(void *)GetProcAddress(hmf, "MFCreateASFProfile");
    fn_create_ci pCreateCI = (fn_create_ci)(void *)GetProcAddress(hmf, "MFCreateASFContentInfo");
    CHECK(pCreateProfile && pCreateCI, "ASF exports present");
    if (!pCreateProfile || !pCreateCI) return;

    IMFASFProfile *prof = NULL;
    HRESULT hr = pCreateProfile(&prof);
    CHECK(hr == S_OK && prof != NULL, "MFCreateASFProfile hr=0x%08lx", (unsigned long)hr);
    if (!prof) return;

    /* MutualExclusion: AddRecord, AddStreamForRecord, GetStreamsForRecord, Clone + fault-safe probes */
    IMFASFMutualExclusion *me = NULL;
    hr = IMFASFProfile_CreateMutualExclusion(prof, &me);
    CHECK(hr == S_OK && me != NULL, "CreateMutualExclusion hr=0x%08lx", (unsigned long)hr);
    CHECK(IMFASFProfile_CreateMutualExclusion(prof, (IMFASFMutualExclusion **)g_ro_page) == E_POINTER,
          "CreateMutualExclusion RO -> E_POINTER");
    if (me) {
        CHECK(IMFASFMutualExclusion_AddRecord(me, (DWORD *)g_ro_page) == E_POINTER,
              "MutualExclusion::AddRecord RO -> E_POINTER");
        DWORD rec0 = 99;
        CHECK(IMFASFMutualExclusion_AddRecord(me, &rec0) == S_OK && rec0 == 0,
              "MutualExclusion::AddRecord -> 0 (got %lu)", (unsigned long)rec0);
        CHECK(IMFASFMutualExclusion_AddStreamForRecord(me, 0, 1) == S_OK, "AddStreamForRecord(0, 1)");
        CHECK(IMFASFMutualExclusion_AddStreamForRecord(me, 0, 2) == S_OK, "AddStreamForRecord(0, 2)");
        CHECK(IMFASFMutualExclusion_GetRecordCount(me, (DWORD *)g_ro_page) == E_POINTER,
              "GetRecordCount RO -> E_POINTER");
        CHECK(IMFASFMutualExclusion_GetType(me, (GUID *)g_ro_page) == E_POINTER,
              "GetType RO -> E_POINTER");
        CHECK(IMFASFMutualExclusion_GetStreamsForRecord(me, 0, NULL, (DWORD *)g_na_page) == E_POINTER,
              "GetStreamsForRecord NA n -> E_POINTER");
        DWORD cnt = 0;
        CHECK(IMFASFMutualExclusion_GetStreamsForRecord(me, 0, NULL, &cnt) == S_OK && cnt == 2,
              "GetStreamsForRecord size query -> 2 (got %lu)", (unsigned long)cnt);
        CHECK(IMFASFMutualExclusion_GetStreamsForRecord(me, 0, (WORD *)g_ro_page, &cnt) == E_INVALIDARG,
              "GetStreamsForRecord RO buf -> E_INVALIDARG");
        WORD sbuf[4] = {0};
        cnt = 4;
        CHECK(IMFASFMutualExclusion_GetStreamsForRecord(me, 0, sbuf, &cnt) == S_OK &&
              cnt == 2 && sbuf[0] == 1 && sbuf[1] == 2,
              "GetStreamsForRecord values");
        IMFASFMutualExclusion *me_clone = NULL;
        CHECK(IMFASFMutualExclusion_Clone(me, (IMFASFMutualExclusion **)g_ro_page) == E_POINTER,
              "MutualExclusion::Clone RO -> E_POINTER");
        CHECK(IMFASFMutualExclusion_Clone(me, &me_clone) == S_OK && me_clone != NULL,
              "MutualExclusion::Clone ok");
        if (me_clone) {
            DWORD rcnt = 0;
            CHECK(IMFASFMutualExclusion_GetRecordCount(me_clone, &rcnt) == S_OK && rcnt == 1,
                  "MutualExclusion clone record count=1");
            IMFASFMutualExclusion_Release(me_clone);
        }
        CHECK(IMFASFProfile_AddMutualExclusion(prof, me) == S_OK, "Profile::AddMutualExclusion");
        IMFASFMutualExclusion_Release(me);
    }

    /* StreamPrioritization: AddStream, GetStream, Clone + fault-safe probes */
    IMFASFStreamPrioritization *sp = NULL;
    CHECK(IMFASFProfile_CreateStreamPrioritization(prof, (IMFASFStreamPrioritization **)g_ro_page) == E_POINTER,
          "CreateStreamPrioritization RO -> E_POINTER");
    hr = IMFASFProfile_CreateStreamPrioritization(prof, &sp);
    CHECK(hr == S_OK && sp != NULL, "CreateStreamPrioritization hr=0x%08lx", (unsigned long)hr);
    if (sp) {
        CHECK(IMFASFStreamPrioritization_AddStream(sp, 1, 1) == S_OK, "AddStream(1,1)");
        CHECK(IMFASFStreamPrioritization_AddStream(sp, 2, 0) == S_OK, "AddStream(2,0)");
        CHECK(IMFASFStreamPrioritization_GetStreamCount(sp, (DWORD *)g_ro_page) == E_POINTER,
              "GetStreamCount RO -> E_POINTER");
        CHECK(IMFASFStreamPrioritization_GetStream(sp, 0, (WORD *)g_ro_page, NULL) == E_POINTER,
              "GetStream RO num -> E_POINTER");
        WORD num = 0, fl = 99;
        CHECK(IMFASFStreamPrioritization_GetStream(sp, 0, &num, (WORD *)g_ro_page) == E_POINTER,
              "GetStream RO flags -> E_POINTER");
        CHECK(IMFASFStreamPrioritization_GetStream(sp, 0, &num, &fl) == S_OK && num == 1 && fl == 1,
              "GetStream(0) -> (1, 1)");
        IMFASFStreamPrioritization *sp_clone = NULL;
        CHECK(IMFASFStreamPrioritization_Clone(sp, &sp_clone) == S_OK && sp_clone != NULL,
              "StreamPrioritization::Clone ok");
        if (sp_clone) {
            DWORD sc = 0;
            CHECK(IMFASFStreamPrioritization_GetStreamCount(sp_clone, &sc) == S_OK && sc == 2,
                  "StreamPrioritization clone count=2");
            IMFASFStreamPrioritization_Release(sp_clone);
        }
        CHECK(IMFASFProfile_AddStreamPrioritization(prof, sp) == S_OK, "Profile::AddStreamPrioritization");
        IMFASFStreamPrioritization_Release(sp);
    }

    /* Add stream + Profile::Clone + ContentInfo::GeneratePresentationDescriptor */
    IMFMediaType *mt = NULL;
    hr = MFCreateMediaType(&mt);
    CHECK(hr == S_OK && mt != NULL, "MFCreateMediaType");
    if (mt) {
        IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 192000);

        IMFASFStreamConfig *sc = NULL;
        hr = IMFASFProfile_CreateStream(prof, mt, &sc);
        CHECK(hr == S_OK && sc != NULL, "Profile::CreateStream hr=0x%08lx", (unsigned long)hr);
        if (sc) {
            IMFASFStreamConfig_SetStreamNumber(sc, 1);
            CHECK(IMFASFProfile_SetStream(prof, sc) == S_OK, "Profile::SetStream");
            IMFASFStreamConfig_Release(sc);
        }
        IMFMediaType_Release(mt);
    }

    IMFASFProfile_SetUINT32(prof, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    CHECK(IMFASFProfile_Clone(prof, (IMFASFProfile **)g_ro_page) == E_POINTER,
          "Profile::Clone RO -> E_POINTER");
    IMFASFProfile *pclone = NULL;
    hr = IMFASFProfile_Clone(prof, &pclone);
    CHECK(hr == S_OK && pclone != NULL, "Profile::Clone ok hr=0x%08lx", (unsigned long)hr);
    if (pclone) {
        DWORD scnt = 0, mcnt = 0;
        CHECK(IMFASFProfile_GetStreamCount(pclone, &scnt) == S_OK && scnt == 1, "clone stream count=1");
        CHECK(IMFASFProfile_GetMutualExclusionCount(pclone, &mcnt) == S_OK && mcnt == 1, "clone mutex count=1");
        CHECK(IMFASFProfile_GetMutualExclusionCount(pclone, (DWORD *)g_ro_page) == E_POINTER,
              "GetMutualExclusionCount RO -> E_POINTER");
        CHECK(IMFASFProfile_GetMutualExclusion(pclone, 0, (IMFASFMutualExclusion **)g_ro_page) == E_POINTER,
              "GetMutualExclusion RO -> E_POINTER");
        CHECK(IMFASFProfile_GetStreamPrioritization(pclone, (IMFASFStreamPrioritization **)g_ro_page) == E_POINTER,
              "GetStreamPrioritization RO -> E_POINTER");
        IMFASFStreamPrioritization *sp2 = NULL;
        CHECK(IMFASFProfile_GetStreamPrioritization(pclone, &sp2) == S_OK && sp2 != NULL,
              "clone has StreamPrioritization");
        if (sp2) IMFASFStreamPrioritization_Release(sp2);
        IMFASFProfile_Release(pclone);
    }

    IMFASFContentInfo *ci = NULL;
    hr = pCreateCI(&ci);
    CHECK(hr == S_OK && ci != NULL, "MFCreateASFContentInfo hr=0x%08lx", (unsigned long)hr);
    if (ci) {
        CHECK(IMFASFContentInfo_SetProfile(ci, prof) == S_OK, "ContentInfo::SetProfile");
        CHECK(IMFASFContentInfo_GeneratePresentationDescriptor(ci, (IMFPresentationDescriptor **)g_ro_page) == E_POINTER,
              "GeneratePresentationDescriptor RO -> E_POINTER");
        IMFPresentationDescriptor *pd = NULL;
        hr = IMFASFContentInfo_GeneratePresentationDescriptor(ci, &pd);
        CHECK(hr == S_OK && pd != NULL, "GeneratePresentationDescriptor hr=0x%08lx", (unsigned long)hr);
        if (pd) {
            DWORD nsd = 0;
            CHECK(IMFPresentationDescriptor_GetStreamDescriptorCount(pd, &nsd) == S_OK && nsd == 1,
                  "PD stream count=1");
            IMFPresentationDescriptor_Release(pd);
        }
        IMFASFContentInfo_Release(ci);
    }
    /* StreamSelector::GetBandwidthStep (valid + PAGE_READONLY probes) */
    {
        typedef HRESULT (WINAPI *fn_create_sel)(IMFASFProfile *, IMFASFStreamSelector **);
        fn_create_sel pCreateSel = (fn_create_sel)(void *)GetProcAddress(hmf, "MFCreateASFStreamSelector");
        if (pCreateSel) {
            IMFASFStreamSelector *sel = NULL;
            if (pCreateSel(prof, &sel) == S_OK && sel) {
                DWORD br = 0;
                WORD snum = 0;
                ASF_SELECTION_STATUS sstat = ASF_STATUS_NOTSELECTED;
                CHECK(IMFASFStreamSelector_GetBandwidthStep(sel, 0, (DWORD *)g_ro_page, NULL, NULL) == E_POINTER,
                      "GetBandwidthStep RO bitrate -> E_POINTER");
                CHECK(IMFASFStreamSelector_GetBandwidthStep(sel, 0, &br, (WORD *)g_ro_page, NULL) == E_INVALIDARG,
                      "GetBandwidthStep RO nums -> E_INVALIDARG");
                CHECK(IMFASFStreamSelector_GetBandwidthStep(sel, 0, &br, &snum, (ASF_SELECTION_STATUS *)g_ro_page) == E_INVALIDARG,
                      "GetBandwidthStep RO sels -> E_INVALIDARG");
                CHECK(IMFASFStreamSelector_GetBandwidthStep(sel, 0, &br, &snum, &sstat) == S_OK &&
                      snum == 1 && sstat == ASF_STATUS_ALLDATAUNITS,
                      "GetBandwidthStep valid ok");
                IMFASFStreamSelector_Release(sel);
            }
        }
    }
    IMFASFProfile_Release(prof);
}

/* ------------------------------------------------------------------ 2. H78-WSI-02: mfformat.cpp (EvrVideoMixer) */
static void test_evr_video_mixer(void)
{
    typedef HRESULT (WINAPI *fn_create_mixer)(IUnknown *, REFIID, REFIID, void **);
    HMODULE hevr = LoadLibraryA("evr.dll");
    CHECK(hevr != NULL, "LoadLibrary(evr.dll)");
    if (!hevr) return;
    fn_create_mixer pCreateMixer = (fn_create_mixer)(void *)GetProcAddress(hevr, "MFCreateVideoMixer");
    CHECK(pCreateMixer != NULL, "MFCreateVideoMixer export present");
    if (!pCreateMixer) return;

    static const GUID kMR_VIDEO_MIXER_DEVICE = { 0x00000000, 0x0000, 0x0000, { 0, 0, 0, 0, 0, 0, 0, 0 } };
    IMFTransform *mft = NULL;
    HRESULT hr = pCreateMixer(NULL, &kMR_VIDEO_MIXER_DEVICE, &IID_IMFTransform, (void **)&mft);
    CHECK(hr == S_OK && mft != NULL, "MFCreateVideoMixer hr=0x%08lx", (unsigned long)hr);
    if (!mft) return;

    DWORD nin = 0, nout = 0;
    CHECK(IMFTransform_GetStreamCount(mft, &nin, &nout) == S_OK && nin == 1 && nout == 1,
          "initial stream count=(1,1)");
    CHECK(IMFTransform_AddInputStreams(mft, 1, (DWORD *)g_na_page) == E_POINTER,
          "AddInputStreams NA ids -> E_POINTER");
    DWORD ids[2] = { 1, 2 };
    CHECK(IMFTransform_AddInputStreams(mft, 2, ids) == S_OK, "AddInputStreams(1,2)");
    CHECK(IMFTransform_GetStreamCount(mft, &nin, &nout) == S_OK && nin == 3,
          "stream count after add=3 (got %lu)", (unsigned long)nin);
    CHECK(IMFTransform_AddInputStreams(mft, 1, &ids[0]) == E_INVALIDARG,
          "AddInputStreams duplicate -> E_INVALIDARG");
    CHECK(IMFTransform_DeleteInputStream(mft, 1) == S_OK, "DeleteInputStream(1)");
    CHECK(IMFTransform_DeleteInputStream(mft, 2) == S_OK, "DeleteInputStream(2)");
    IMFTransform_Release(mft);
}

/* ------------------------------------------------------------------ 3. H78-WSI-03: mfplat.cpp (MFSerializeAttributesToStream) */
typedef struct {
    IUnknown iface;
    LONG refs;
    volatile LONG *locked_flag;
    LONG released_while_locked;
} TrackUnk;
static HRESULT WINAPI tunk_qi(IUnknown *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = s; InterlockedIncrement(&((TrackUnk *)s)->refs); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tunk_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((TrackUnk *)s)->refs); }
static ULONG WINAPI tunk_release(IUnknown *s)
{
    TrackUnk *u = (TrackUnk *)s;
    if (u->locked_flag && InterlockedCompareExchange((LONG *)u->locked_flag, 0, 0) != 0)
        InterlockedIncrement(&u->released_while_locked);
    return (ULONG)InterlockedDecrement(&u->refs);
}
static IUnknownVtbl g_tunk_vtbl = { tunk_qi, tunk_addref, tunk_release };

static void test_mf_serialize_attrs(void)
{
    IMFAttributes *attrs = NULL;
    HRESULT hr = MFCreateAttributes(&attrs, 8);
    CHECK(hr == S_OK && attrs != NULL, "MFCreateAttributes");
    if (!attrs) return;

    static const GUID kKeyU32 = { 0x11111111, 0x2222, 0x3333, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    static const GUID kKeyStr = { 0x11111112, 0x2222, 0x3333, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    static const GUID kKeyUnk1 = { 0x11111113, 0x2222, 0x3333, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    static const GUID kKeyUnk2 = { 0x11111114, 0x2222, 0x3333, { 1, 2, 3, 4, 5, 6, 7, 8 } };

    TrackUnk u1 = { { &g_tunk_vtbl }, 1, NULL, 0 };
    TrackUnk u2 = { { &g_tunk_vtbl }, 1, NULL, 0 };
    IMFAttributes_SetUINT32(attrs, &kKeyU32, 0x12345678u);
    IMFAttributes_SetString(attrs, &kKeyStr, L"hunt78-serialize");
    IMFAttributes_SetUnknown(attrs, &kKeyUnk1, &u1.iface);
    IMFAttributes_SetUnknown(attrs, &kKeyUnk2, &u2.iface);

    /* Case A: default options (deferred_release drops VT_UNKNOWN after UnlockStore) */
    IStream *stm = NULL;
    hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHECK(hr == S_OK && stm != NULL, "CreateStreamOnHGlobal");
    if (stm) {
        hr = MFSerializeAttributesToStream(attrs, 0, stm);
        CHECK(hr == S_OK, "MFSerializeAttributesToStream(0) hr=0x%08lx", (unsigned long)hr);
        LARGE_INTEGER zero = {0};
        IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
        IMFAttributes *out = NULL;
        CHECK(MFCreateAttributes(&out, 4) == S_OK && out != NULL, "MFCreateAttributes(out)");
        if (out) {
            hr = MFDeserializeAttributesFromStream(out, 0, stm);
            CHECK(hr == S_OK, "MFDeserializeAttributesFromStream(0) hr=0x%08lx", (unsigned long)hr);
            UINT32 v = 0;
            CHECK(IMFAttributes_GetUINT32(out, &kKeyU32, &v) == S_OK && v == 0x12345678u,
                  "deserialized u32 matches");
            WCHAR sbuf[64] = {0};
            CHECK(IMFAttributes_GetString(out, &kKeyStr, sbuf, 64, NULL) == S_OK &&
                  wcscmp(sbuf, L"hunt78-serialize") == 0,
                  "deserialized string matches");
            IMFAttributes_Release(out);
        }
        IStream_Release(stm);
    }

    /* Case B: MF_ATTRIBUTE_SERIALIZE_UNKNOWN_BYREF */
    stm = NULL;
    hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    if (hr == S_OK && stm) {
        hr = MFSerializeAttributesToStream(attrs, MF_ATTRIBUTE_SERIALIZE_UNKNOWN_BYREF, stm);
        CHECK(hr == S_OK, "MFSerializeAttributesToStream(BYREF) hr=0x%08lx", (unsigned long)hr);
        LARGE_INTEGER zero = {0};
        IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
        IMFAttributes *out = NULL;
        if (MFCreateAttributes(&out, 4) == S_OK && out) {
            hr = MFDeserializeAttributesFromStream(out, MF_ATTRIBUTE_SERIALIZE_UNKNOWN_BYREF, stm);
            CHECK(hr == S_OK, "MFDeserializeAttributesFromStream(BYREF) hr=0x%08lx", (unsigned long)hr);
            IUnknown *got = NULL;
            CHECK(IMFAttributes_GetUnknown(out, &kKeyUnk1, &IID_IUnknown, (void **)&got) == S_OK && got != NULL,
                  "deserialized VT_UNKNOWN present");
            if (got) IUnknown_Release(got);
            IMFAttributes_Release(out);
        }
        IStream_Release(stm);
    }

    IMFAttributes_Release(attrs);
    CHECK(u1.refs == 1 && u2.refs == 1, "TrackUnk refcounts balanced (%ld, %ld)", (long)u1.refs, (long)u2.refs);
}

/* ------------------------------------------------------------------ 4. H78-WSI-04: mfsession.cpp */
static void test_mfsession_topology(void)
{
    IMFTopology *topo = NULL;
    HRESULT hr = MFCreateTopology(&topo);
    CHECK(hr == S_OK && topo != NULL, "MFCreateTopology hr=0x%08lx", (unsigned long)hr);
    if (!topo) return;

    IMFTopologyNode *src = NULL, *xform = NULL, *outn = NULL;
    CHECK(MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &src) == S_OK && src, "CreateNode SRC");
    CHECK(MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &xform) == S_OK && xform, "CreateNode XFORM");
    CHECK(MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &outn) == S_OK && outn, "CreateNode OUT");
    if (src && xform && outn) {
        CHECK(IMFTopology_AddNode(topo, src) == S_OK, "AddNode src");
        CHECK(IMFTopology_AddNode(topo, xform) == S_OK, "AddNode xform");
        CHECK(IMFTopology_AddNode(topo, outn) == S_OK, "AddNode outn");
        CHECK(IMFTopologyNode_ConnectOutput(src, 0, xform, 0) == S_OK, "ConnectOutput src->xform");
        CHECK(IMFTopologyNode_ConnectOutput(xform, 0, outn, 0) == S_OK, "ConnectOutput xform->out");

        CHECK(IMFTopology_GetSourceNodeCollection(topo, (IMFCollection **)g_ro_page) == E_POINTER,
              "GetSourceNodeCollection RO -> E_POINTER");
        CHECK(IMFTopology_GetOutputNodeCollection(topo, (IMFCollection **)g_ro_page) == E_POINTER,
              "GetOutputNodeCollection RO -> E_POINTER");
        IMFCollection *scol = NULL, *ocol = NULL;
        DWORD sc = 0, oc = 0;
        CHECK(IMFTopology_GetSourceNodeCollection(topo, &scol) == S_OK && scol != NULL,
              "GetSourceNodeCollection ok");
        CHECK(IMFTopology_GetOutputNodeCollection(topo, &ocol) == S_OK && ocol != NULL,
              "GetOutputNodeCollection ok");
        if (scol) {
            CHECK(IMFCollection_GetElementCount(scol, &sc) == S_OK && sc == 1, "source count=1");
            IMFCollection_Release(scol);
        }
        if (ocol) {
            CHECK(IMFCollection_GetElementCount(ocol, &oc) == S_OK && oc == 1, "output count=1");
            IMFCollection_Release(ocol);
        }

        IMFTopology *clone = NULL;
        CHECK(MFCreateTopology(&clone) == S_OK && clone != NULL, "MFCreateTopology(clone)");
        if (clone) {
            CHECK(IMFTopology_CloneFrom(clone, topo) == S_OK, "Topology::CloneFrom");
            WORD nc = 0;
            CHECK(IMFTopology_GetNodeCount(clone, &nc) == S_OK && nc == 3, "cloned node count=3");
            IMFTopology_Release(clone);
        }
    }
    if (src) IMFTopologyNode_Release(src);
    if (xform) IMFTopologyNode_Release(xform);
    if (outn) IMFTopologyNode_Release(outn);
    IMFTopology_Release(topo);

    /* MFGetSupportedMimeTypes / MFGetSupportedSchemes */
    typedef HRESULT (WINAPI *fn_get_pv)(PROPVARIANT *);
    HMODULE hmf = LoadLibraryA("mf.dll");
    if (hmf) {
        fn_get_pv pMimes = (fn_get_pv)(void *)GetProcAddress(hmf, "MFGetSupportedMimeTypes");
        fn_get_pv pSchemes = (fn_get_pv)(void *)GetProcAddress(hmf, "MFGetSupportedSchemes");
        if (pMimes) {
            PROPVARIANT pv;
            PropVariantInit(&pv);
            CHECK(pMimes(&pv) == S_OK && pv.vt == (VT_VECTOR | VT_LPWSTR) && pv.calpwstr.cElems > 0,
                  "MFGetSupportedMimeTypes ok");
            PropVariantClear(&pv);
        }
        if (pSchemes) {
            PROPVARIANT pv;
            PropVariantInit(&pv);
            CHECK(pSchemes(&pv) == S_OK && pv.vt == (VT_VECTOR | VT_LPWSTR) && pv.calpwstr.cElems > 0,
                  "MFGetSupportedSchemes ok");
            PropVariantClear(&pv);
        }
    }
}

/* ------------------------------------------------------------------ 5. H78-WSI-06 + PRF-03/06: mf_ext, audio, hrtf/fx, dinput, d3drm, dshow_render */
static void test_mf_proxy_locator(void)
{
    typedef struct IProxyLocator_m IProxyLocator_m;
    typedef struct IProxyLocator_mVtbl {
        HRESULT (WINAPI *QueryInterface)(IProxyLocator_m *, REFIID, void **);
        ULONG (WINAPI *AddRef)(IProxyLocator_m *);
        ULONG (WINAPI *Release)(IProxyLocator_m *);
        HRESULT (WINAPI *FindFirstProxy)(IProxyLocator_m *, LPCWSTR, LPCWSTR, BOOL);
        HRESULT (WINAPI *FindNextProxy)(IProxyLocator_m *);
        HRESULT (WINAPI *RegisterProxyResult)(IProxyLocator_m *, HRESULT);
        HRESULT (WINAPI *GetCurrentProxy)(IProxyLocator_m *, WCHAR *, DWORD *);
        HRESULT (WINAPI *Clone)(IProxyLocator_m *, IProxyLocator_m **);
    } IProxyLocator_mVtbl;
    struct IProxyLocator_m { const IProxyLocator_mVtbl *lpVtbl; };
    typedef HRESULT (WINAPI *fn_create_proxy)(LPCWSTR, IPropertyStore *, IProxyLocator_m **);
    HMODULE hmf = LoadLibraryA("mf.dll");
    if (!hmf) return;
    fn_create_proxy pCreateProxy = (fn_create_proxy)(void *)GetProcAddress(hmf, "MFCreateProxyLocator");
    CHECK(pCreateProxy != NULL, "MFCreateProxyLocator export");
    if (!pCreateProxy) return;

    IProxyLocator_m *pl = NULL;
    HRESULT hr = pCreateProxy(L"http", NULL, &pl);
    CHECK(hr == S_OK && pl != NULL, "MFCreateProxyLocator hr=0x%08lx", (unsigned long)hr);
    if (!pl) return;

    CHECK(pl->lpVtbl->GetCurrentProxy(pl, NULL, (DWORD *)g_ro_page) == E_INVALIDARG,
          "GetCurrentProxy RO cch -> E_INVALIDARG");
    CHECK(pl->lpVtbl->FindFirstProxy(pl, L"example.com", L"http://example.com/", FALSE) == S_OK,
          "FindFirstProxy ok");
    DWORD cch = 0;
    hr = pl->lpVtbl->GetCurrentProxy(pl, NULL, &cch);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && cch >= 1,
          "GetCurrentProxy size query hr=0x%08lx cch=%lu", (unsigned long)hr, (unsigned long)cch);
    CHECK(pl->lpVtbl->GetCurrentProxy(pl, (WCHAR *)g_ro_page, &cch) == E_INVALIDARG,
          "GetCurrentProxy RO buf -> E_INVALIDARG");
    WCHAR pbuf[128] = {0};
    DWORD cap = 128;
    CHECK(pl->lpVtbl->GetCurrentProxy(pl, pbuf, &cap) == S_OK && cap == cch,
          "GetCurrentProxy valid ok");
    IProxyLocator_m *cl = NULL;
    CHECK(pl->lpVtbl->Clone(pl, &cl) == S_OK && cl != NULL, "ProxyLocator::Clone ok");
    if (cl) cl->lpVtbl->Release(cl);
    pl->lpVtbl->Release(pl);
}

/* Minimal ISpatialAudioClient C interface */
DEFINE_GUID(kIID_ISpatialAudioClient, 0xbbf8e066, 0xaaaa, 0x49be, 0x9a, 0x4d, 0xfd, 0x2a, 0x85, 0x8e, 0xa2, 0x7f);
DEFINE_GUID(kIID_ISpatialAudioObjectRenderStream, 0xbab5f473, 0xb423, 0x477b, 0x85, 0xf5, 0xb5, 0xa3, 0x32, 0xa0, 0x41, 0x53);
typedef struct ISpatialAudioClient_m ISpatialAudioClient_m;
typedef struct ISpatialAudioClient_mVtbl {
    HRESULT (WINAPI *QueryInterface)(ISpatialAudioClient_m *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ISpatialAudioClient_m *);
    ULONG (WINAPI *Release)(ISpatialAudioClient_m *);
    HRESULT (WINAPI *GetStaticObjectPosition)(ISpatialAudioClient_m *, UINT32, float *, float *, float *);
    HRESULT (WINAPI *GetNativeStaticObjectTypeMask)(ISpatialAudioClient_m *, UINT32 *);
    HRESULT (WINAPI *GetMaxDynamicObjectCount)(ISpatialAudioClient_m *, UINT32 *);
    HRESULT (WINAPI *GetSupportedAudioObjectFormatEnumerator)(ISpatialAudioClient_m *, IUnknown **);
    HRESULT (WINAPI *GetMaxFrameCount)(ISpatialAudioClient_m *, const WAVEFORMATEX *, UINT32 *);
    HRESULT (WINAPI *IsAudioObjectFormatSupported)(ISpatialAudioClient_m *, const WAVEFORMATEX *);
    HRESULT (WINAPI *IsSpatialAudioStreamAvailable)(ISpatialAudioClient_m *, REFIID, const PROPVARIANT *);
    HRESULT (WINAPI *ActivateSpatialAudioStream)(ISpatialAudioClient_m *, const PROPVARIANT *, REFIID, void **);
} ISpatialAudioClient_mVtbl;
struct ISpatialAudioClient_m { const ISpatialAudioClient_mVtbl *lpVtbl; };

static void test_audio_volume_and_spatial(void)
{
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL,
                                  &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "MMDeviceEnumerator");
    if (!en) return;
    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(hr == S_OK && dev != NULL, "GetDefaultAudioEndpoint");
    if (!dev) { IMMDeviceEnumerator_Release(en); return; }

    /* H78-PRF-03: EndpointVolume SetMaster/SetChannel dB + scalar round-trip */
    IAudioEndpointVolume *ev = NULL;
    hr = IMMDevice_Activate(dev, &IID_IAudioEndpointVolume, CLSCTX_ALL, NULL, (void **)&ev);
    CHECK(hr == S_OK && ev != NULL, "Activate(IAudioEndpointVolume)");
    if (ev) {
        float sv = -1.0f, dbv = 0.0f;
        CHECK(IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, 0.5f, NULL) == S_OK, "SetMasterScalar(0.5)");
        CHECK(IAudioEndpointVolume_GetMasterVolumeLevelScalar(ev, &sv) == S_OK && fabsf(sv - 0.5f) < 0.02f,
              "GetMasterScalar=%.3f", sv);
        CHECK(IAudioEndpointVolume_SetMasterVolumeLevel(ev, -12.0f, NULL) == S_OK, "SetMasterDb(-12)");
        CHECK(IAudioEndpointVolume_GetMasterVolumeLevel(ev, &dbv) == S_OK && fabsf(dbv - (-12.0f)) < 0.5f,
              "GetMasterDb=%.2f", dbv);
        CHECK(IAudioEndpointVolume_SetChannelVolumeLevelScalar(ev, 0, 0.75f, NULL) == S_OK, "SetChanScalar(0, 0.75)");
        CHECK(IAudioEndpointVolume_GetChannelVolumeLevelScalar(ev, 0, &sv) == S_OK && fabsf(sv - 0.75f) < 0.02f,
              "GetChanScalar=%.3f", sv);
        CHECK(IAudioEndpointVolume_SetChannelVolumeLevel(ev, 0, -6.0f, NULL) == S_OK, "SetChanDb(0, -6)");
        CHECK(IAudioEndpointVolume_GetChannelVolumeLevel(ev, 0, &dbv) == S_OK && fabsf(dbv - (-6.0f)) < 0.5f,
              "GetChanDb=%.2f", dbv);
        CHECK(IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, 2.0f, NULL) == E_INVALIDARG, "SetMasterScalar OOB");
        CHECK(IAudioEndpointVolume_SetMasterVolumeLevel(ev, 10.0f, NULL) == E_INVALIDARG, "SetMasterDb OOB");
        IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, 1.0f, NULL);
        IAudioEndpointVolume_Release(ev);
    }

    /* H78-WSI-06: ISpatialAudioClient fault-safe peek/poke */
    ISpatialAudioClient_m *sac = NULL;
    hr = IMMDevice_Activate(dev, &kIID_ISpatialAudioClient, CLSCTX_ALL, NULL, (void **)&sac);
    CHECK(hr == S_OK && sac != NULL, "Activate(ISpatialAudioClient) hr=0x%08lx", (unsigned long)hr);
    if (sac) {
        WAVEFORMATEX wf = {0};
        wf.wFormatTag = WAVE_FORMAT_IEEE_FLOAT;
        wf.nChannels = 1;
        wf.nSamplesPerSec = 48000;
        wf.wBitsPerSample = 32;
        wf.nBlockAlign = 4;
        wf.nAvgBytesPerSec = 48000 * 4;

        CHECK(sac->lpVtbl->IsAudioObjectFormatSupported(sac, &wf) == S_OK, "Spatial fmt supported");
        CHECK(sac->lpVtbl->IsAudioObjectFormatSupported(sac, (const WAVEFORMATEX *)g_na_page) == E_POINTER,
              "Spatial fmt NA -> E_POINTER");
        UINT32 mf = 0;
        CHECK(sac->lpVtbl->GetMaxFrameCount(sac, &wf, &mf) == S_OK && mf == 480,
              "Spatial GetMaxFrameCount=%u", (unsigned)mf);
        CHECK(sac->lpVtbl->GetMaxFrameCount(sac, &wf, (UINT32 *)g_ro_page) == E_POINTER,
              "Spatial GetMaxFrameCount RO -> E_POINTER");
        CHECK(sac->lpVtbl->IsSpatialAudioStreamAvailable(sac, &kIID_ISpatialAudioObjectRenderStream, NULL) == S_OK,
              "Spatial stream available");
        CHECK(sac->lpVtbl->IsSpatialAudioStreamAvailable(sac, (REFIID)g_na_page, NULL) == E_POINTER,
              "Spatial IsStreamAvailable NA iid -> E_POINTER");
        CHECK(sac->lpVtbl->IsSpatialAudioStreamAvailable(sac, &kIID_ISpatialAudioObjectRenderStream, (const PROPVARIANT *)g_na_page) == E_POINTER,
              "Spatial IsStreamAvailable NA info -> E_POINTER");
        void *sout = NULL;
        CHECK(sac->lpVtbl->ActivateSpatialAudioStream(sac, (const PROPVARIANT *)g_na_page, &kIID_ISpatialAudioObjectRenderStream, &sout) == E_POINTER,
              "Spatial Activate NA params -> E_POINTER");
        CHECK(sac->lpVtbl->ActivateSpatialAudioStream(sac, (const PROPVARIANT *)g_na_page, &kIID_ISpatialAudioObjectRenderStream, (void **)g_ro_page) == E_POINTER,
              "Spatial Activate RO out -> E_POINTER");
        PROPVARIANT bad_pv;
        PropVariantInit(&bad_pv);
        bad_pv.vt = VT_BLOB;
        bad_pv.blob.cbSize = sizeof(void *) == 8 ? 48 : 32;
        bad_pv.blob.pBlobData = (BYTE *)g_na_page;
        hr = sac->lpVtbl->ActivateSpatialAudioStream(sac, &bad_pv, &kIID_ISpatialAudioObjectRenderStream, &sout);
        CHECK(hr == E_POINTER || hr == E_INVALIDARG, "Spatial Activate NA blob -> 0x%08lx", (unsigned long)hr);
        sac->lpVtbl->Release(sac);
    }

    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
}

static void test_hrtf_and_xaudio2_fx(void)
{
    typedef struct { const void *directivity; const void *distanceDecay; } HrtfInit_m;
    typedef HRESULT (WINAPI *fn_create_hrtf)(const HrtfInit_m *, IXAPO **);
    typedef HRESULT (WINAPI *fn_create_hrtf_ds)(const HrtfInit_m *, UINT32, IXAPO **);
    HMODULE hhrtf = LoadLibraryA("hrtfapo.dll");
    CHECK(hhrtf != NULL, "LoadLibrary(hrtfapo.dll)");
    if (hhrtf) {
        fn_create_hrtf pCreate = (fn_create_hrtf)(void *)GetProcAddress(hhrtf, "CreateHrtfApo");
        fn_create_hrtf_ds pCreateDs = (fn_create_hrtf_ds)(void *)GetProcAddress(hhrtf, "CreateHrtfApoWithDatasetType");
        CHECK(pCreate && pCreateDs, "CreateHrtfApo exports");
        if (pCreate && pCreateDs) {
            IXAPO *apo = NULL;
            CHECK(pCreate(NULL, (IXAPO **)g_ro_page) == E_POINTER, "CreateHrtfApo RO out -> E_POINTER");
            CHECK(pCreate((const HrtfInit_m *)g_na_page, &apo) == E_POINTER, "CreateHrtfApo NA init -> E_POINTER");
            HrtfInit_m bad_dd = { NULL, g_na_page };
            CHECK(pCreate(&bad_dd, &apo) == E_POINTER, "CreateHrtfApo NA decay -> E_POINTER");
            HrtfInit_m bad_dir = { g_na_page, NULL };
            CHECK(pCreate(&bad_dir, &apo) == E_POINTER, "CreateHrtfApo NA dir -> E_POINTER");
            CHECK(pCreateDs(NULL, 0, (IXAPO **)g_ro_page) == E_POINTER, "CreateHrtfApoWithDatasetType RO out -> E_POINTER");

            HRESULT hr = pCreate(NULL, &apo);
            CHECK(hr == S_OK && apo != NULL, "CreateHrtfApo(NULL) ok");
            if (apo) {
                WAVEFORMATEX in_wf = { WAVE_FORMAT_IEEE_FLOAT, 1, 48000, 48000 * 4, 4, 32, 0 };
                WAVEFORMATEX out_wf = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
                CHECK(IXAPO_IsInputFormatSupported(apo, &out_wf, &in_wf, NULL) == S_OK, "HrtfApo IsInputFormatSupported");
                CHECK(IXAPO_IsInputFormatSupported(apo, (const WAVEFORMATEX *)g_na_page, &in_wf, NULL) == E_POINTER,
                      "HrtfApo IsInputFormatSupported NA other -> E_POINTER");
                CHECK(IXAPO_IsInputFormatSupported(apo, &out_wf, &in_wf, (WAVEFORMATEX **)g_ro_page) == E_POINTER,
                      "HrtfApo IsInputFormatSupported RO supported -> E_POINTER");
                CHECK(IXAPO_LockForProcess(apo, 1, (const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *)g_na_page, 1,
                                           (const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *)g_na_page) == E_INVALIDARG,
                      "HrtfApo LockForProcess NA -> E_INVALIDARG");
                XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lin = { &in_wf, 256 };
                XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lout = { &out_wf, 256 };
                CHECK(IXAPO_LockForProcess(apo, 1, &lin, 1, &lout) == S_OK, "HrtfApo LockForProcess ok");
                float sin_buf[64] = { 0.5f, -0.5f }, sout_buf[128] = {0};
                XAPO_PROCESS_BUFFER_PARAMETERS pin = { sin_buf, XAPO_BUFFER_VALID, 64 };
                XAPO_PROCESS_BUFFER_PARAMETERS pout = { sout_buf, XAPO_BUFFER_VALID, 64 };
                IXAPO_Process(apo, 1, &pin, 1, &pout, TRUE);
                IXAPO_UnlockForProcess(apo);
                IXAPO_Release(apo);
            }
        }
    }

    /* xaudio2_fx.cpp: CreateFX & CreateAudioReverb (H78-PRF-06 TT_NOSP removal) */
    HMODULE hxa = LoadLibraryA("xaudio2_9.dll");
    if (hxa) {
        typedef HRESULT (__cdecl *fn_create_fx)(const GUID *, IUnknown **, const void *, UINT32);
        typedef HRESULT (WINAPI *fn_create_rev)(IUnknown **);
        fn_create_fx pFX = (fn_create_fx)(void *)GetProcAddress(hxa, "CreateFX");
        fn_create_rev pRev = (fn_create_rev)(void *)GetProcAddress(hxa, "CreateAudioReverb");
        static const GUID kCLSID_FXEcho = { 0x5039d740, 0xf736, 0x449a, { 0x84, 0xd3, 0xa5, 0x62, 0x02, 0x55, 0x7b, 0x87 } };
        if (pFX) {
            IUnknown *fx = NULL;
            CHECK(pFX((const GUID *)g_na_page, &fx, NULL, 0) == E_POINTER, "CreateFX NA clsid -> E_POINTER");
            CHECK(pFX(&kCLSID_FXEcho, &fx, NULL, 0) == S_OK && fx != NULL, "CreateFX(FXEcho) ok");
            if (fx) IUnknown_Release(fx);
        }
        if (pRev) {
            IUnknown *rv = NULL;
            CHECK(pRev(&rv) == S_OK && rv != NULL, "CreateAudioReverb ok");
            if (rv) IUnknown_Release(rv);
        }
    }
}

static void test_dinput_probes(void)
{
    typedef HRESULT (WINAPI *fn_di8_create)(HINSTANCE, DWORD, REFIID, void **, IUnknown *);
    HMODULE hdi = LoadLibraryA("dinput8.dll");
    CHECK(hdi != NULL, "LoadLibrary(dinput8.dll)");
    if (!hdi) return;
    fn_di8_create pCreate = (fn_di8_create)(void *)GetProcAddress(hdi, "DirectInput8Create");
    CHECK(pCreate != NULL, "DirectInput8Create export");
    if (!pCreate) return;

    IDirectInput8W *di = NULL;
    HRESULT hr = pCreate(GetModuleHandleW(NULL), 0x0800, &IID_IDirectInput8W, (void **)&di, NULL);
    CHECK(hr == DI_OK && di != NULL, "DirectInput8Create hr=0x%08lx", (unsigned long)hr);
    if (!di) return;

    IDirectInputDevice8W *dev = NULL;
    CHECK(IDirectInput8_CreateDevice(di, (REFGUID)g_na_page, &dev, NULL) == E_POINTER,
          "CreateDevice NA guid -> E_POINTER");
    CHECK(IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, (IDirectInputDevice8W **)g_ro_page, NULL) == E_POINTER,
          "CreateDevice RO out -> E_POINTER");
    CHECK(IDirectInput8_GetDeviceStatus(di, (REFGUID)g_na_page) == E_POINTER,
          "GetDeviceStatus NA guid -> E_POINTER");
    CHECK(IDirectInput8_GetDeviceStatus(di, &GUID_SysKeyboard) == DI_OK, "GetDeviceStatus(SysKeyboard)");

    hr = IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, &dev, NULL);
    CHECK(hr == DI_OK && dev != NULL, "CreateDevice(SysKeyboard) hr=0x%08lx", (unsigned long)hr);
    if (dev) {
        CHECK(IDirectInputDevice8_GetDeviceInfo(dev, (DIDEVICEINSTANCEW *)g_na_page) == E_POINTER,
              "GetDeviceInfo NA -> E_POINTER");
        DIDEVICEINSTANCEW info = {0};
        info.dwSize = sizeof(info);
        CHECK(IDirectInputDevice8_GetDeviceInfo(dev, &info) == DI_OK, "GetDeviceInfo valid");
        CHECK(IDirectInputDevice8_GetObjectInfo(dev, (DIDEVICEOBJECTINSTANCEW *)g_na_page, 0, DIPH_BYOFFSET) == E_POINTER,
              "GetObjectInfo NA -> E_POINTER");
        DIDEVICEOBJECTINSTANCEW oi = {0};
        oi.dwSize = sizeof(oi);
        CHECK(IDirectInputDevice8_GetObjectInfo(dev, &oi, DIDFT_MAKEINSTANCE(DIK_ESCAPE) | DIDFT_PSHBUTTON, DIPH_BYID) == DI_OK,
              "GetObjectInfo(DIK_ESCAPE) valid");
        CHECK(IDirectInputDevice8_Initialize(dev, GetModuleHandleW(NULL), 0x0800, (REFGUID)g_na_page) == E_POINTER,
              "Device::Initialize NA guid -> E_POINTER");
        CHECK(IDirectInputDevice8_Initialize(dev, GetModuleHandleW(NULL), 0x0800, &GUID_SysKeyboard) == DI_OK,
              "Device::Initialize valid");
        IDirectInputDevice8_Release(dev);
    }

    /* JoyConfig8: GetConfig, GetUserValues, OpenAppStatusKey (H78-PRF-06 TT_NOSP removal) */
    static const GUID kIID_IDirectInputJoyConfig8 = { 0xeb0d7dfa, 0x1990, 0x4f27, { 0xb4, 0xd6, 0xed, 0xf2, 0xee, 0xc4, 0xa4, 0x4c } };
    typedef struct JoyConfig8_m JoyConfig8_m;
    typedef struct JoyConfig8_mVtbl {
        HRESULT (WINAPI *QueryInterface)(JoyConfig8_m *, REFIID, void **);
        ULONG (WINAPI *AddRef)(JoyConfig8_m *);
        ULONG (WINAPI *Release)(JoyConfig8_m *);
        HRESULT (WINAPI *Acquire)(JoyConfig8_m *);
        HRESULT (WINAPI *Unacquire)(JoyConfig8_m *);
        HRESULT (WINAPI *SetCooperativeLevel)(JoyConfig8_m *, HWND, DWORD);
        HRESULT (WINAPI *SendNotify)(JoyConfig8_m *);
        HRESULT (WINAPI *EnumTypes)(JoyConfig8_m *, void *, void *);
        HRESULT (WINAPI *GetTypeInfo)(JoyConfig8_m *, LPCWSTR, void *, DWORD);
        HRESULT (WINAPI *SetTypeInfo)(JoyConfig8_m *, LPCWSTR, const void *, DWORD, LPWSTR);
        HRESULT (WINAPI *DeleteType)(JoyConfig8_m *, LPCWSTR);
        HRESULT (WINAPI *GetConfig)(JoyConfig8_m *, UINT, void *, DWORD);
        HRESULT (WINAPI *SetConfig)(JoyConfig8_m *, UINT, const void *, DWORD);
        HRESULT (WINAPI *DeleteConfig)(JoyConfig8_m *, UINT);
        HRESULT (WINAPI *GetUserValues)(JoyConfig8_m *, void *, DWORD);
        HRESULT (WINAPI *SetUserValues)(JoyConfig8_m *, const void *, DWORD);
        HRESULT (WINAPI *AddNewHardware)(JoyConfig8_m *, HWND, REFGUID);
        HRESULT (WINAPI *OpenTypeKey)(JoyConfig8_m *, LPCWSTR, DWORD, HKEY *);
        HRESULT (WINAPI *OpenAppStatusKey)(JoyConfig8_m *, HKEY *);
    } JoyConfig8_mVtbl;
    struct JoyConfig8_m { const JoyConfig8_mVtbl *lpVtbl; };

    JoyConfig8_m *jc = NULL;
    hr = IDirectInput8_QueryInterface(di, &kIID_IDirectInputJoyConfig8, (void **)&jc);
    CHECK(hr == S_OK && jc != NULL, "QI(IDirectInputJoyConfig8) hr=0x%08lx", (unsigned long)hr);
    if (jc) {
        CHECK(jc->lpVtbl->GetConfig(jc, 0, g_na_page, 1) == E_POINTER, "JoyConfig::GetConfig NA -> E_POINTER");
        CHECK(jc->lpVtbl->GetUserValues(jc, g_na_page, 1) == E_POINTER, "JoyConfig::GetUserValues NA -> E_POINTER");
        CHECK(jc->lpVtbl->OpenAppStatusKey(jc, (HKEY *)g_ro_page) == E_POINTER,
              "JoyConfig::OpenAppStatusKey RO -> E_POINTER");
        HKEY hk = NULL;
        hr = jc->lpVtbl->OpenAppStatusKey(jc, &hk);
        CHECK(hr == DI_OK && hk != NULL, "JoyConfig::OpenAppStatusKey valid hr=0x%08lx", (unsigned long)hr);
        if (hk) RegCloseKey(hk);
        jc->lpVtbl->Release(jc);
    }

    IDirectInput8_Release(di);
}

static void test_d3drm_and_evr_display(void)
{
    /* d3drm.cpp: Frame::Transform, GetBox, GetAxes */
    typedef HRESULT (WINAPI *fn_d3drm_create)(IDirect3DRM **);
    HMODULE hrm = LoadLibraryA("d3drm.dll");
    CHECK(hrm != NULL, "LoadLibrary(d3drm.dll)");
    if (hrm) {
        fn_d3drm_create pCreate = (fn_d3drm_create)(void *)GetProcAddress(hrm, "Direct3DRMCreate");
        IDirect3DRM *drm = NULL;
        if (pCreate && pCreate(&drm) == D3DRM_OK && drm) {
            IDirect3DRMFrame *frame = NULL;
            CHECK(IDirect3DRM_CreateFrame(drm, NULL, &frame) == D3DRM_OK && frame != NULL,
                  "D3DRM::CreateFrame");
            if (frame) {
                IDirect3DRMFrame_SetPosition(frame, NULL, 10.0f, 20.0f, 30.0f);
                D3DVECTOR in = { 1.0f, 2.0f, 3.0f }, out = {0};
                CHECK(IDirect3DRMFrame_Transform(frame, &out, &in) == D3DRM_OK &&
                      fabsf(out.x - 11.0f) < 1e-4f && fabsf(out.y - 22.0f) < 1e-4f && fabsf(out.z - 33.0f) < 1e-4f,
                      "Frame::Transform valid (%.1f,%.1f,%.1f)", out.x, out.y, out.z);
                /* Aliasing d == s */
                CHECK(IDirect3DRMFrame_Transform(frame, &in, &in) == D3DRM_OK &&
                      fabsf(in.x - 11.0f) < 1e-4f,
                      "Frame::Transform aliasing d==s");
                CHECK(IDirect3DRMFrame_Transform(frame, (D3DVECTOR *)g_ro_page, &in) == E_INVALIDARG,
                      "Frame::Transform RO dst -> E_INVALIDARG");
                CHECK(IDirect3DRMFrame_Transform(frame, &out, (D3DVECTOR *)g_na_page) == E_INVALIDARG,
                      "Frame::Transform NA src -> E_INVALIDARG");
                IDirect3DRMFrame_Release(frame);
            }
            IDirect3DRM_Release(drm);
        }
    }

    /* dshow_render.cpp: EvrDisplay::GetRenderingPrefs / GetFullscreen */
    static const GUID kCLSID_EnhancedVideoRenderer = { 0xfa10746c, 0x9b63, 0x4b6c, { 0xbc, 0x49, 0xfc, 0x30, 0x0e, 0xa5, 0xf2, 0x56 } };
    IBaseFilter *evr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_EnhancedVideoRenderer, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IBaseFilter, (void **)&evr);
    CHECK(hr == S_OK && evr != NULL, "CoCreateInstance(EVR) hr=0x%08lx", (unsigned long)hr);
    if (evr) {
        IMFGetService *gs = NULL;
        hr = IBaseFilter_QueryInterface(evr, &IID_IMFGetService, (void **)&gs);
        CHECK(hr == S_OK && gs != NULL, "EVR QI(IMFGetService)");
        if (gs) {
            IMFVideoDisplayControl *dc = NULL;
            hr = IMFGetService_GetService(gs, &MR_VIDEO_RENDER_SERVICE, &IID_IMFVideoDisplayControl, (void **)&dc);
            CHECK(hr == S_OK && dc != NULL, "EVR GetService(IMFVideoDisplayControl)");
            if (dc) {
                CHECK(IMFVideoDisplayControl_SetRenderingPrefs(dc, 0x3) == S_OK, "SetRenderingPrefs");
                DWORD prefs = 0;
                CHECK(IMFVideoDisplayControl_GetRenderingPrefs(dc, &prefs) == S_OK && prefs == 0x3,
                      "GetRenderingPrefs=0x%lx", (unsigned long)prefs);
                CHECK(IMFVideoDisplayControl_GetRenderingPrefs(dc, (DWORD *)g_ro_page) == E_POINTER,
                      "GetRenderingPrefs RO -> E_POINTER");
                CHECK(IMFVideoDisplayControl_SetFullscreen(dc, TRUE) == S_OK, "SetFullscreen");
                BOOL fs = FALSE;
                CHECK(IMFVideoDisplayControl_GetFullscreen(dc, &fs) == S_OK && fs == TRUE,
                      "GetFullscreen=TRUE");
                CHECK(IMFVideoDisplayControl_GetFullscreen(dc, (BOOL *)g_ro_page) == E_POINTER,
                      "GetFullscreen RO -> E_POINTER");
                IMFVideoDisplayControl_Release(dc);
            }
            IMFGetService_Release(gs);
        }
        IBaseFilter_Release(evr);
    }
}

/* ------------------------------------------------------------------ 6. H78-WSI-07: display.cpp & dshow_classes.cpp */
static void test_display_and_dshow_moniker(void)
{
    DISPLAY_DEVICEW dd;
    memset(&dd, 0, sizeof(dd));
    dd.cb = sizeof(dd);
    CHECK(EnumDisplayDevicesW(NULL, 0, &dd, 0) != 0, "EnumDisplayDevicesW(0) succeeded");

    /* dshow_classes.cpp: CLSID_DeviceMoniker -> IParseDisplayName / IMoniker::ParseDisplayName */
    static const GUID kCLSID_DeviceMoniker = { 0x4315d437, 0x5b8c, 0x11d0, { 0xbd, 0x3b, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86 } };
    IParseDisplayName *pdn = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DeviceMoniker, NULL, CLSCTX_INPROC_SERVER, &IID_IParseDisplayName, (void **)&pdn);
    CHECK(hr == S_OK && pdn != NULL, "CoCreateInstance(CLSID_DeviceMoniker) hr=0x%08lx", (unsigned long)hr);
    if (pdn) {
        static const WCHAR *const names[] = {
            L"@device:cm:{E0F158E1-CB04-11D0-BD4E-00A0C911CE86}\\Default DirectSound Device",
            L"@device:cm:{E0F158E1-CB04-11D0-BD4E-00A0C911CE86}\\Default WaveOut Device",
            L"@device:cm:{E0F158E1-CB04-11D0-BD4E-00A0C911CE86}\\DirectSound: {00000000-0000-0000-0000-000000000000}",
        };
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            ULONG eaten = 0;
            IMoniker *mk = NULL;
            hr = IParseDisplayName_ParseDisplayName(pdn, NULL, (LPOLESTR)names[i], &eaten, &mk);
            CHECK(hr == S_OK && mk != NULL && eaten > 0,
                  "DeviceMoniker::ParseDisplayName[%u] hr=0x%08lx eaten=%lu", (unsigned)i, (unsigned long)hr, (unsigned long)eaten);
            if (mk) {
                IMoniker *mk2 = NULL;
                CHECK(IMoniker_ParseDisplayName(mk, NULL, NULL, (LPOLESTR)names[i], (ULONG *)g_ro_page, &mk2) == E_POINTER,
                      "ParseDisplayName RO eaten -> E_POINTER");
                CHECK(IMoniker_ParseDisplayName(mk, NULL, NULL, (LPOLESTR)names[i], &eaten, (IMoniker **)g_ro_page) == E_POINTER,
                      "ParseDisplayName RO out -> E_POINTER");
                IMoniker_Release(mk);
            }
        }
        IParseDisplayName_Release(pdn);
    }

    /* FilterMapper1::RegisterFilter (H78-PRF-06 TT_NOSP removal) */
    static const GUID kCLSID_FilterMapper = { 0xe436ebb2, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
    IFilterMapper *fm = NULL;
    hr = CoCreateInstance(&kCLSID_FilterMapper, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterMapper, (void **)&fm);
    CHECK(hr == S_OK && fm != NULL, "CoCreateInstance(CLSID_FilterMapper) hr=0x%08lx", (unsigned long)hr);
    if (fm) {
        static const GUID kTestFilter = { 0x78787801, 0x1440, 0x4000, { 0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 } };
        hr = IFilterMapper_RegisterFilter(fm, kTestFilter, L"Hunt78TestFilter", MERIT_DO_NOT_USE);
        CHECK(hr == S_OK, "IFilterMapper::RegisterFilter hr=0x%08lx", (unsigned long)hr);
        IFilterMapper_UnregisterFilter(fm, kTestFilter);
        IFilterMapper_Release(fm);
    }
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc RO/NA pages");
    if (!g_ro_page || !g_na_page) return 1;

    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");
    CHECK(SUCCEEDED(MFStartup(MF_VERSION, MFSTARTUP_FULL)), "MFStartup");

    test_asf_profile_and_mutex();
    test_evr_video_mixer();
    test_mf_serialize_attrs();
    test_mfsession_topology();
    test_mf_proxy_locator();
    test_audio_volume_and_spatial();
    test_hrtf_and_xaudio2_fx();
    test_dinput_probes();
    test_d3drm_and_evr_display();
    test_display_and_dshow_moniker();

    MFShutdown();
    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H78_P1_WSI1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H78_P1_WSI1_1440 OK\n");
    return 0;
}
