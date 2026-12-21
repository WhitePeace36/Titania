/*
 * Topic 480: DirectMusic & DirectSoundWave (9 isolated DLLs, all 48 COM classes).
 * Tests DllGetClassObject/DllCanUnloadNow/DllRegisterServer/DllUnregisterServer,
 * per-DLL isolation, CoCreateInstance + QI identity/symmetry/NULL-safety across all 48 CLSIDs,
 * and full DirectMusic8 / Performance8 / Segment8 / Loader8 / Synth8 / SynthSink / Script / Wave lifecycle.
 */
#define COBJMACROS
#define INITGUID
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>
#include <ole2.h>
#include <dmusicc.h>
#include <dmusici.h>
#include <dmusics.h>
#include <dmusicf.h>
#include <dmplugin.h>
#include <dmusbuff.h>
#include <dmksctrl.h>
#include <dmerror.h>

static int g_fails = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
        g_fails++; \
    } \
} while (0)

/* IID_IDirectMusicSong {a862b2ec-3676-4982-850a-7842775e1d86} */
static const GUID kIID_IDirectMusicSong = { 0xa862b2ec, 0x3676, 0x4982, { 0x85,0x0a,0x78,0x42,0x77,0x5e,0x1d,0x86 } };
/* Non-existent test IID */
static const GUID kIID_Bogus = { 0xdeadbeef, 0x1234, 0x5678, { 0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00,0x11 } };
static const GUID kGUID_Null = { 0, 0, 0, { 0,0,0,0,0,0,0,0 } };

typedef HRESULT (WINAPI *PFN_DllGetClassObject)(REFCLSID, REFIID, void **);
typedef HRESULT (WINAPI *PFN_DllNoArg)(void);

typedef struct {
    const char *name;
    const char *dll;
    const GUID *clsid;
    const GUID *primary_iid;
    int has_dmobj;
    int has_persist;
} DmClassSpec;

static void check_qi_rules(IUnknown *unk, const GUID *primary_iid, int has_dmobj, int has_persist, const char *label)
{
    void *p = (void *)(uintptr_t)0x1234;
    IUnknown *u1 = NULL, *u2 = NULL, *prim = NULL;

    /* NULL ppv -> E_POINTER */
    CHECK(IUnknown_QueryInterface(unk, &IID_IUnknown, NULL) == E_POINTER, label);
    /* NULL riid -> E_POINTER */
    CHECK(IUnknown_QueryInterface(unk, NULL, &p) == E_POINTER && p == NULL, label);
    /* Unknown IID -> E_NOINTERFACE and *ppv == NULL */
    p = (void *)(uintptr_t)0x5678;
    CHECK(IUnknown_QueryInterface(unk, &kIID_Bogus, &p) == E_NOINTERFACE && p == NULL, label);

    /* Canonical IUnknown identity */
    CHECK(IUnknown_QueryInterface(unk, &IID_IUnknown, (void **)&u1) == S_OK && u1 != NULL, label);

    if (primary_iid) {
        CHECK(IUnknown_QueryInterface(unk, primary_iid, (void **)&prim) == S_OK && prim != NULL, label);
        if (prim) {
            CHECK(IUnknown_QueryInterface(prim, &IID_IUnknown, (void **)&u2) == S_OK && u2 == u1, label);
            if (u2) IUnknown_Release(u2);
            u2 = NULL;
        }
    }

    if (has_dmobj) {
        IDirectMusicObject *dmo = NULL;
        CHECK(IUnknown_QueryInterface(unk, &IID_IDirectMusicObject, (void **)&dmo) == S_OK && dmo != NULL, label);
        if (dmo) {
            /* Identity from tear-off */
            CHECK(IDirectMusicObject_QueryInterface(dmo, &IID_IUnknown, (void **)&u2) == S_OK && u2 == u1, label);
            if (u2) IUnknown_Release(u2);
            u2 = NULL;
            /* Symmetry back to primary */
            if (primary_iid) {
                void *back = NULL;
                CHECK(IDirectMusicObject_QueryInterface(dmo, primary_iid, &back) == S_OK && back == prim, label);
                if (back) IUnknown_Release((IUnknown *)back);
            }
            /* Descriptor check */
            DMUS_OBJECTDESC desc;
            memset(&desc, 0, sizeof(desc));
            desc.dwSize = sizeof(desc);
            CHECK(IDirectMusicObject_GetDescriptor(dmo, &desc) == S_OK, label);
            CHECK((desc.dwValidData & DMUS_OBJ_CLASS) != 0, label);
            IDirectMusicObject_Release(dmo);
        }
    } else {
        /* Strict Win11 check (e.g. dmcompos.c:144-147, dmstyle.c:181-184): non-object classes reject IID_IDirectMusicObject */
        p = (void *)(uintptr_t)0x5678;
        CHECK(IUnknown_QueryInterface(unk, &IID_IDirectMusicObject, &p) == E_NOINTERFACE && p == NULL, label);
    }
    if (strcmp(label, "DirectMusicAudioPath") == 0) {
        /* Strict Win11 dmime.c:1020-1023: CLSID_DirectMusicAudioPathConfig rejects IID_IDirectMusicAudioPath */
        p = (void *)(uintptr_t)0x5678;
        CHECK(IUnknown_QueryInterface(unk, &IID_IDirectMusicAudioPath, &p) == E_NOINTERFACE && p == NULL, label);
    }

    if (has_persist) {
        IPersistStream *ps = NULL;
        CHECK(IUnknown_QueryInterface(unk, &IID_IPersistStream, (void **)&ps) == S_OK && ps != NULL, label);
        if (ps) {
            CHECK(IPersistStream_QueryInterface(ps, &IID_IUnknown, (void **)&u2) == S_OK && u2 == u1, label);
            if (u2) IUnknown_Release(u2);
            u2 = NULL;
            GUID cid;
            memset(&cid, 0, sizeof(cid));
            HRESULT gcid_hr = IPersistStream_GetClassID(ps, &cid);
            /* Win11: dmband.c:165-166 (DirectMusicBand), dmscript.c / dmusic.c (Script/Collection) return E_NOTIMPL */
            HRESULT exp_gcid = (strcmp(label, "DirectMusicScript") == 0 ||
                                strcmp(label, "DirectMusicCollection") == 0 ||
                                strcmp(label, "DirectMusicBand") == 0) ? E_NOTIMPL : S_OK;
            CHECK(gcid_hr == exp_gcid, label);
            IPersistStream_Release(ps);
        }
    }

    if (prim) IUnknown_Release(prim);
    if (u1) IUnknown_Release(u1);
}

static int is_wow64_only_dm_dll(const char *dll)
{
    return strcmp(dll, "dmime.dll") == 0 || strcmp(dll, "dmband.dll") == 0 ||
           strcmp(dll, "dmcompos.dll") == 0 || strcmp(dll, "dmstyle.dll") == 0 ||
           strcmp(dll, "dmscript.dll") == 0;
}

static void test_all_48_classes_and_9_dlls(void)
{
    static const char *const k_dlls[9] = {
        "dmusic.dll", "dmime.dll", "dmloader.dll", "dmsynth.dll",
        "dmband.dll", "dmcompos.dll", "dmstyle.dll", "dmscript.dll", "dswave.dll"
    };

    /* Verify DLL presence matches Win11 26100 (sweep101 d4_dll: dmime/dmband/dmcompos/dmstyle/dmscript are 32-bit-only) */
    for (int i = 0; i < 9; i++) {
        HMODULE hm = LoadLibraryA(k_dlls[i]);
#ifdef _WIN64
        if (is_wow64_only_dm_dll(k_dlls[i])) {
            CHECK(hm == NULL, k_dlls[i]);
            continue;
        }
#endif
        CHECK(hm != NULL, k_dlls[i]);
        if (!hm) continue;
        PFN_DllGetClassObject pGCO = (PFN_DllGetClassObject)(void *)GetProcAddress(hm, "DllGetClassObject");
        PFN_DllNoArg pCUN = (PFN_DllNoArg)(void *)GetProcAddress(hm, "DllCanUnloadNow");
        PFN_DllNoArg pReg = (PFN_DllNoArg)(void *)GetProcAddress(hm, "DllRegisterServer");
        PFN_DllNoArg pUnreg = (PFN_DllNoArg)(void *)GetProcAddress(hm, "DllUnregisterServer");
        CHECK(pGCO && pCUN && pReg && pUnreg, k_dlls[i]);
        if (pCUN) CHECK(pCUN() == S_FALSE, k_dlls[i]);
        if (pReg) CHECK(pReg() == S_OK, k_dlls[i]);
        if (pUnreg) CHECK(pUnreg() == S_OK, k_dlls[i]);
        if (pGCO) {
            void *p = (void *)(uintptr_t)0x1234;
            CHECK(pGCO(&CLSID_DirectMusic, &IID_IClassFactory, NULL) == E_POINTER, "DllGetClassObject NULL ppv");
            CHECK(pGCO(NULL, &IID_IClassFactory, &p) == E_INVALIDARG && p == NULL, "DllGetClassObject NULL clsid");
            CHECK(pGCO(&kIID_Bogus, &IID_IClassFactory, &p) == CLASS_E_CLASSNOTAVAILABLE && p == NULL, "DllGetClassObject unknown clsid");
            /* Cross-DLL isolation check */
            const GUID *foreign = (strcmp(k_dlls[i], "dmusic.dll") == 0) ? &CLSID_DirectSoundWave : &CLSID_DirectMusic;
            CHECK(pGCO(foreign, &IID_IClassFactory, &p) == CLASS_E_CLASSNOTAVAILABLE && p == NULL, "DllGetClassObject isolation");
        }
    }

    const DmClassSpec specs[48] = {
        /* dmusic (2) */
        { "DirectMusic",                     "dmusic.dll",   &CLSID_DirectMusic,                     &IID_IDirectMusic8,            0, 0 },
        { "DirectMusicCollection",           "dmusic.dll",   &CLSID_DirectMusicCollection,           &IID_IDirectMusicCollection,   1, 1 },
        /* dmime (15) — Win11 dmime.c:1020-1032: AudioPathConfig exposes IDirectMusicObject + IPersistStream (not IDirectMusicAudioPath) */
        { "DirectMusicAudioPath",            "dmime.dll",    &CLSID_DirectMusicAudioPathConfig,      &IID_IDirectMusicObject,       1, 1 },
        { "DirectMusicGraph",                "dmime.dll",    &CLSID_DirectMusicGraph,                &IID_IDirectMusicGraph,        1, 1 },
        { "DirectMusicLyricsTrack",          "dmime.dll",    &CLSID_DirectMusicLyricsTrack,          &IID_IDirectMusicTrack8,       0, 1 },
        { "DirectMusicMarkerTrack",          "dmime.dll",    &CLSID_DirectMusicMarkerTrack,          &IID_IDirectMusicTrack,        0, 1 },
        { "DirectMusicParamControlTrack",    "dmime.dll",    &CLSID_DirectMusicParamControlTrack,    &IID_IDirectMusicTrack8,       0, 1 },
        { "DirectMusicPerformance",          "dmime.dll",    &CLSID_DirectMusicPerformance,          &IID_IDirectMusicPerformance8, 0, 0 },
        { "DirectMusicSegTriggerTrack",      "dmime.dll",    &CLSID_DirectMusicSegTriggerTrack,      &IID_IDirectMusicTrack8,       0, 1 },
        { "DirectMusicSegment",              "dmime.dll",    &CLSID_DirectMusicSegment,              &IID_IDirectMusicSegment8,     1, 1 },
        { "DirectMusicSegmentState",         "dmime.dll",    &CLSID_DirectMusicSegmentState,         &IID_IDirectMusicSegmentState8,0, 0 },
        { "DirectMusicSeqTrack",             "dmime.dll",    &CLSID_DirectMusicSeqTrack,             &IID_IDirectMusicTrack8,       0, 1 },
        { "DirectMusicSong",                 "dmime.dll",    &CLSID_DirectMusicSong,                 &kIID_IDirectMusicSong,        1, 1 },
        { "DirectMusicSysExTrack",           "dmime.dll",    &CLSID_DirectMusicSysExTrack,           &IID_IDirectMusicTrack8,       0, 1 },
        { "DirectMusicTempoTrack",           "dmime.dll",    &CLSID_DirectMusicTempoTrack,           &IID_IDirectMusicTrack8,       0, 1 },
        { "DirectMusicTimeSigTrack",         "dmime.dll",    &CLSID_DirectMusicTimeSigTrack,         &IID_IDirectMusicTrack,        0, 1 },
        { "DirectMusicWaveTrack",            "dmime.dll",    &CLSID_DirectMusicWaveTrack,            &IID_IDirectMusicTrack8,       0, 1 },
        /* dmloader (2) */
        { "DirectMusicContainer",            "dmloader.dll", &CLSID_DirectMusicContainer,            &IID_IDirectMusicContainer,    1, 1 },
        { "DirectMusicLoader",               "dmloader.dll", &CLSID_DirectMusicLoader,               &IID_IDirectMusicLoader8,      0, 0 },
        /* dmsynth (2) */
        { "DirectMusicSynth",                "dmsynth.dll",  &CLSID_DirectMusicSynth,                &IID_IDirectMusicSynth8,       0, 0 },
        { "DirectMusicSynthSink",            "dmsynth.dll",  &CLSID_DirectMusicSynthSink,            &IID_IDirectMusicSynthSink,    0, 0 },
        /* dmband (2) */
        { "DirectMusicBand",                 "dmband.dll",   &CLSID_DirectMusicBand,                 &IID_IDirectMusicBand,         1, 1 },
        { "DirectMusicBandTrack",            "dmband.dll",   &CLSID_DirectMusicBandTrack,            &IID_IDirectMusicTrack8,       0, 1 },
        /* dmcompos (5) */
        { "DirectMusicChordMap",             "dmcompos.dll", &CLSID_DirectMusicChordMap,             &IID_IDirectMusicChordMap,     1, 1 },
        { "DirectMusicChordMapTrack",        "dmcompos.dll", &CLSID_DirectMusicChordMapTrack,        &IID_IDirectMusicTrack8,       0, 1 },
        { "DirectMusicComposer",             "dmcompos.dll", &CLSID_DirectMusicComposer,             &IID_IDirectMusicComposer8,    0, 0 },
        { "DirectMusicSignPostTrack",        "dmcompos.dll", &CLSID_DirectMusicSignPostTrack,        &IID_IDirectMusicTrack8,       0, 1 },
        /* Win11 dmcompos.c:144-147: DirectMusicTemplate returns E_NOINTERFACE for IDirectMusicObject */
        { "DirectMusicTemplate",             "dmcompos.dll", &CLSID_DirectMusicTemplate,             &IID_IDirectMusicSegment8,     0, 1 },
        /* dmstyle (9) — Win11 dmstyle.c:181-184: DirectMusicAuditionTrack returns E_NOINTERFACE for IDirectMusicObject */
        { "DirectMusicAuditionTrack",        "dmstyle.dll",  &CLSID_DirectMusicAuditionTrack,        &IID_IDirectMusicPatternTrack, 0, 1 },
        { "DirectMusicChordTrack",           "dmstyle.dll",  &CLSID_DirectMusicChordTrack,           &IID_IDirectMusicTrack8,       0, 1 },
        { "DirectMusicCommandTrack",         "dmstyle.dll",  &CLSID_DirectMusicCommandTrack,         &IID_IDirectMusicTrack8,       0, 1 },
        { "DirectMusicMelodyFormulationTrack","dmstyle.dll", &CLSID_DirectMusicMelodyFormulationTrack,&IID_IDirectMusicTrack8,      0, 1 },
        { "DirectMusicMotifTrack",           "dmstyle.dll",  &CLSID_DirectMusicMotifTrack,           &IID_IDirectMusicTrack8,       0, 1 },
        { "DirectMusicMuteTrack",            "dmstyle.dll",  &CLSID_DirectMusicMuteTrack,            &IID_IDirectMusicTrack8,       0, 1 },
        { "DirectMusicSection",              "dmstyle.dll",  &CLSID_DirectMusicSection,              &IID_IDirectMusicObject,       1, 1 },
        { "DirectMusicStyle",                "dmstyle.dll",  &CLSID_DirectMusicStyle,                &IID_IDirectMusicStyle8,       1, 1 },
        { "DirectMusicStyleTrack",           "dmstyle.dll",  &CLSID_DirectMusicStyleTrack,           &IID_IDirectMusicTrack8,       0, 1 },
        /* dmscript (10) */
        { "AudioVBScript",                          "dmscript.dll", &CLSID_AudioVBScript,                         &IID_IDispatch,          1, 1 },
        { "DirectMusicScript",                      "dmscript.dll", &CLSID_DirectMusicScript,                     &IID_IDirectMusicScript, 1, 1 },
        { "DirectMusicScriptAutoImpAudioPath",      "dmscript.dll", &CLSID_DirectMusicScriptAutoImpAudioPath,     &IID_IDispatch,          1, 1 },
        { "DirectMusicScriptAutoImpAudioPathConfig","dmscript.dll", &CLSID_DirectMusicScriptAutoImpAudioPathConfig,&IID_IDispatch,         1, 1 },
        { "DirectMusicScriptAutoImpPerformance",    "dmscript.dll", &CLSID_DirectMusicScriptAutoImpPerformance,   &IID_IDispatch,          1, 1 },
        { "DirectMusicScriptAutoImpSegment",        "dmscript.dll", &CLSID_DirectMusicScriptAutoImpSegment,       &IID_IDispatch,          1, 1 },
        { "DirectMusicScriptAutoImpSegmentState",   "dmscript.dll", &CLSID_DirectMusicScriptAutoImpSegmentState,  &IID_IDispatch,          1, 1 },
        { "DirectMusicScriptAutoImpSong",           "dmscript.dll", &CLSID_DirectMusicScriptAutoImpSong,          &IID_IDispatch,          1, 1 },
        { "DirectMusicScriptSourceCodeLoader",      "dmscript.dll", &CLSID_DirectMusicScriptSourceCodeLoader,     &IID_IDispatch,          1, 1 },
        { "DirectMusicScriptTrack",                 "dmscript.dll", &CLSID_DirectMusicScriptTrack,                &IID_IDirectMusicTrack8, 0, 1 },
        /* dswave (1) */
        { "DirectSoundWave",                 "dswave.dll",   &CLSID_DirectSoundWave,                 &IID_IDirectMusicObject,       1, 1 },
    };

    for (int i = 0; i < 48; i++) {
        const DmClassSpec *s = &specs[i];

        /* 1. CoCreateInstance */
        IUnknown *unk = NULL;
        HRESULT hr = CoCreateInstance(s->clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&unk);
#ifdef _WIN64
        if (is_wow64_only_dm_dll(s->dll)) {
            CHECK(hr == REGDB_E_CLASSNOTREG && unk == NULL, s->name);
            continue;
        }
#endif
        CHECK(hr == S_OK && unk != NULL, s->name);
        if (unk) {
            check_qi_rules(unk, s->primary_iid, s->has_dmobj, s->has_persist, s->name);
            IUnknown_Release(unk);
        }

        /* 2. Direct DllGetClassObject -> IClassFactory::CreateInstance */
        HMODULE hm = GetModuleHandleA(s->dll);
        CHECK(hm != NULL, s->dll);
        if (!hm) continue;
        PFN_DllGetClassObject pGCO = (PFN_DllGetClassObject)(void *)GetProcAddress(hm, "DllGetClassObject");
        IClassFactory *cf = NULL;
        hr = pGCO(s->clsid, &IID_IClassFactory, (void **)&cf);
        CHECK(hr == S_OK && cf != NULL, s->name);
        if (cf) {
            IUnknown *obj = NULL;
            /* Aggregation rejected */
            CHECK(IClassFactory_CreateInstance(cf, (IUnknown *)cf, &IID_IUnknown, (void **)&obj) == CLASS_E_NOAGGREGATION && obj == NULL, s->name);
            CHECK(IClassFactory_CreateInstance(cf, NULL, s->primary_iid, (void **)&obj) == S_OK && obj != NULL, s->name);
            if (obj) IUnknown_Release(obj);
            CHECK(IClassFactory_LockServer(cf, TRUE) == S_OK, s->name);
            CHECK(IClassFactory_LockServer(cf, FALSE) == S_OK, s->name);
            IClassFactory_Release(cf);
        }
    }
}

static void test_dmusic_and_collection(void)
{
    IDirectMusic8 *dm = NULL;
    CHECK(CoCreateInstance(&CLSID_DirectMusic, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusic8, (void **)&dm) == S_OK && dm, "CoCreate DirectMusic8");
    if (!dm) return;

    /* EnumPort */
    DMUS_PORTCAPS caps;
    memset(&caps, 0, sizeof(caps));
    caps.dwSize = sizeof(caps);
    CHECK(IDirectMusic8_EnumPort(dm, 0, &caps) == S_OK, "EnumPort 0");
    CHECK(IsEqualGUID(&caps.guidPort, &CLSID_DirectMusicSynth), "Port 0 is SW synth");
    CHECK((caps.dwFlags & DMUS_PC_SOFTWARESYNTH) != 0, "Port 0 SOFTWARESYNTH flag");
    CHECK(IDirectMusic8_EnumPort(dm, 1, &caps) == S_OK, "EnumPort 1");
    CHECK(IDirectMusic8_EnumPort(dm, 2, &caps) == S_FALSE, "EnumPort 2 S_FALSE");
    CHECK(IDirectMusic8_EnumPort(dm, 0, NULL) == E_POINTER, "EnumPort NULL");

    /* GetDefaultPort */
    GUID def_port;
    memset(&def_port, 0, sizeof(def_port));
    CHECK(IDirectMusic8_GetDefaultPort(dm, &def_port) == S_OK, "GetDefaultPort");
    CHECK(IsEqualGUID(&def_port, &CLSID_DirectMusicSynth), "DefaultPort is DirectMusicSynth");

    /* Master Clock */
    DMUS_CLOCKINFO8 ci;
    memset(&ci, 0, sizeof(ci));
    ci.dwSize = sizeof(ci);
    CHECK(IDirectMusic8_EnumMasterClock(dm, 0, &ci) == S_OK, "EnumMasterClock 0");
    CHECK(IDirectMusic8_EnumMasterClock(dm, 1, &ci) == S_OK, "EnumMasterClock 1");
    CHECK(IDirectMusic8_EnumMasterClock(dm, 2, &ci) == S_FALSE, "EnumMasterClock 2 S_FALSE");
    GUID cg;
    IReferenceClock *clk = NULL;
    CHECK(IDirectMusic8_GetMasterClock(dm, &cg, &clk) == S_OK && clk != NULL, "GetMasterClock");
    if (clk) {
        REFERENCE_TIME t1 = 0, t2 = 0;
        CHECK(IReferenceClock_GetTime(clk, &t1) == S_OK && t1 > 0, "MasterClock GetTime 1");
        CHECK(IReferenceClock_GetTime(clk, &t2) == S_OK && t2 >= t1, "MasterClock monotonic");
        IReferenceClock_Release(clk);
    }

    /* MusicBuffer */
    DMUS_BUFFERDESC bdesc;
    memset(&bdesc, 0, sizeof(bdesc));
    bdesc.dwSize = sizeof(bdesc);
    bdesc.cbBuffer = 1024;
    IDirectMusicBuffer *buf = NULL;
    CHECK(IDirectMusic8_CreateMusicBuffer(dm, &bdesc, &buf, NULL) == S_OK && buf != NULL, "CreateMusicBuffer");
    if (buf) {
        CHECK(IDirectMusicBuffer_PackStructured(buf, 100000, 1, 0x007F3C90) == S_OK, "PackStructured note-on");
        DWORD used = 0;
        CHECK(IDirectMusicBuffer_GetUsedBytes(buf, &used) == S_OK && used > 0, "GetUsedBytes > 0");
        CHECK(IDirectMusicBuffer_ResetReadPtr(buf) == S_OK, "ResetReadPtr");
        REFERENCE_TIME rt = 0;
        DWORD grp = 0, len = 0;
        BYTE *pdata = NULL;
        CHECK(IDirectMusicBuffer_GetNextEvent(buf, &rt, &grp, &len, &pdata) == S_OK && rt == 100000 && grp == 1 && len == 3, "GetNextEvent 1");
        CHECK(IDirectMusicBuffer_GetNextEvent(buf, &rt, &grp, &len, &pdata) == S_FALSE, "GetNextEvent end");
        CHECK(IDirectMusicBuffer_Flush(buf) == S_OK, "Flush");
        CHECK(IDirectMusicBuffer_GetUsedBytes(buf, &used) == S_OK && used == 0, "GetUsedBytes == 0 after Flush");
    }

    /* CreatePort */
    DMUS_PORTPARAMS8 pp;
    memset(&pp, 0, sizeof(pp));
    pp.dwSize = sizeof(pp);
    pp.dwValidParams = DMUS_PORTPARAMS_CHANNELGROUPS | DMUS_PORTPARAMS_AUDIOCHANNELS | DMUS_PORTPARAMS_SAMPLERATE;
    pp.dwChannelGroups = 2;
    pp.dwAudioChannels = 2;
    pp.dwSampleRate = 44100;
    CHECK(IDirectMusic8_SetDirectSound(dm, NULL, NULL) == S_OK, "SetDirectSound(NULL)");
    IDirectMusicPort *port = NULL;
    CHECK(IDirectMusic8_CreatePort(dm, &CLSID_DirectMusicSynth, &pp, &port, NULL) == S_OK && port != NULL, "CreatePort");
    if (port) {
        CHECK(IDirectMusicPort_Activate(port, TRUE) == S_OK, "Port Activate(TRUE)");
        DWORD cg_out = 0;
        CHECK(IDirectMusicPort_GetNumChannelGroups(port, &cg_out) == S_OK && cg_out == 2, "Port GetNumChannelGroups");
        if (buf) {
            CHECK(IDirectMusicBuffer_PackStructured(buf, 0, 1, 0x007F3C90) == S_OK, "PackStructured for port");
            CHECK(IDirectMusicPort_PlayBuffer(port, buf) == S_OK, "Port PlayBuffer");
        }
        WAVEFORMATEX wf;
        DWORD wf_sz = sizeof(wf), buf_sz = 0;
        CHECK(IDirectMusicPort_GetFormat(port, &wf, &wf_sz, &buf_sz) == S_OK && wf.nSamplesPerSec == 44100 && wf.nChannels == 2, "Port GetFormat");
        IKsControl *ks = NULL;
        CHECK(IDirectMusicPort_QueryInterface(port, &IID_IKsControl, (void **)&ks) == S_OK && ks != NULL, "Port QI IKsControl");
        if (ks) {
            KSPROPERTY prop;
            memset(&prop, 0, sizeof(prop));
            prop.Set = GUID_DMUS_PROP_GM_Hardware;
            prop.Flags = KSPROPERTY_TYPE_GET;
            DWORD val = 0;
            ULONG ret = 0;
            CHECK(ks->lpVtbl->KsProperty(ks, &prop, sizeof(prop), &val, sizeof(val), &ret) == S_OK && val == 1 && ret == 4, "Port KsProperty GM");
            ks->lpVtbl->Release(ks);
        }
        CHECK(IDirectMusicPort_Activate(port, FALSE) == S_OK, "Port Activate(FALSE)");
        IDirectMusicPort_Release(port);
    }
    if (buf) IDirectMusicBuffer_Release(buf);
    IDirectMusic8_Release(dm);

    /* Collection & Instrument */
    IDirectMusicCollection *col = NULL;
    CHECK(CoCreateInstance(&CLSID_DirectMusicCollection, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicCollection, (void **)&col) == S_OK && col, "CoCreate Collection");
    if (col) {
        DWORD patch = 0xFFFFFFFF;
        WCHAR nm[64];
        CHECK(IDirectMusicCollection_EnumInstrument(col, 0, &patch, nm, 64) == S_OK && patch == 0 && wcscmp(nm, L"Acoustic Grand Piano") == 0, "EnumInstrument 0");
        CHECK(IDirectMusicCollection_EnumInstrument(col, 235, &patch, nm, 64) == S_FALSE, "EnumInstrument 235 S_FALSE");
        IDirectMusicInstrument *inst = NULL;
        CHECK(IDirectMusicCollection_GetInstrument(col, 0, &inst) == S_OK && inst != NULL, "GetInstrument 0");
        if (inst) {
            DWORD p = 99;
            CHECK(IDirectMusicInstrument_GetPatch(inst, &p) == S_OK && p == 0, "Instrument GetPatch");
            CHECK(IDirectMusicInstrument_SetPatch(inst, 42) == S_OK, "Instrument SetPatch");
            CHECK(IDirectMusicInstrument_GetPatch(inst, &p) == S_OK && p == 42, "Instrument GetPatch updated");
            IDirectMusicInstrument_Release(inst);
        }
        IDirectMusicCollection_Release(col);
    }
}

static void test_synth_and_sink(void)
{
    IDirectMusicSynth8 *synth = NULL;
    CHECK(CoCreateInstance(&CLSID_DirectMusicSynth, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicSynth8, (void **)&synth) == S_OK && synth, "CoCreate Synth8");
    if (!synth) return;

    /* Render before Open fails */
    short pcm[256 * 2];
    CHECK(IDirectMusicSynth8_Render(synth, pcm, 256, 0) == DMUS_E_SYNTHNOTCONFIGURED, "Render before Open fails");

    DMUS_PORTPARAMS8 pp;
    memset(&pp, 0, sizeof(pp));
    pp.dwSize = sizeof(pp);
    pp.dwValidParams = DMUS_PORTPARAMS_AUDIOCHANNELS | DMUS_PORTPARAMS_SAMPLERATE | DMUS_PORTPARAMS_VOICES;
    pp.dwAudioChannels = 2;
    pp.dwSampleRate = 44100;
    pp.dwVoices = 32;
    CHECK(IDirectMusicSynth8_Open(synth, &pp) == S_OK, "Synth Open");
    CHECK(IDirectMusicSynth8_Open(synth, &pp) == DMUS_E_ALREADYOPEN, "Synth double Open fails");

    /* Format size query + fetch */
    DWORD fsz = 0;
    CHECK(IDirectMusicSynth8_GetFormat(synth, NULL, &fsz) == S_OK && fsz == sizeof(WAVEFORMATEX), "Synth GetFormat NULL query");
    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof(wf));
    CHECK(IDirectMusicSynth8_GetFormat(synth, &wf, &fsz) == S_OK && wf.wFormatTag == WAVE_FORMAT_PCM && wf.nSamplesPerSec == 44100 && wf.nChannels == 2 && wf.wBitsPerSample == 16, "Synth GetFormat filled");

    /* Render before Activate fails; Activate without sink returns DMUS_E_NOSYNTHSINK on Windows */
    CHECK(IDirectMusicSynth8_Render(synth, pcm, 256, 0) == DMUS_E_SYNTHINACTIVE, "Render before Activate fails");
    CHECK(IDirectMusicSynth8_Activate(synth, TRUE) == DMUS_E_NOSYNTHSINK, "Synth Activate(TRUE) without sink");
    IDirectMusicSynthSink *sink = NULL;
    CHECK(CoCreateInstance(&CLSID_DirectMusicSynthSink, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicSynthSink, (void **)&sink) == S_OK && sink, "CoCreate SynthSink");
    if (sink) {
        CHECK(IDirectMusicSynth8_SetSynthSink(synth, sink) == S_OK, "Synth SetSynthSink");
    }
    CHECK(IDirectMusicSynth8_Activate(synth, TRUE) == S_OK, "Synth Activate(TRUE)");

    /* Feed structured MIDI note-on event and render real PCM audio! */
    BYTE evbuf[32];
    memset(evbuf, 0, sizeof(evbuf));
    DMUS_EVENTHEADER *hdr = (DMUS_EVENTHEADER *)evbuf;
    hdr->cbEvent = 4;
    hdr->dwChannelGroup = 1;
    hdr->rtDelta = 0;
    hdr->dwFlags = DMUS_EVENT_STRUCTURED;
    DWORD note_on = 0x007F3C90; /* Ch0 Note 60 (Middle C) vel 127 */
    memcpy(evbuf + sizeof(DMUS_EVENTHEADER), &note_on, 4);
    CHECK(IDirectMusicSynth8_PlayBuffer(synth, 0, evbuf, sizeof(evbuf)) == S_OK, "Synth PlayBuffer");

    memset(pcm, 0, sizeof(pcm));
    CHECK(IDirectMusicSynth8_Render(synth, pcm, 256, 0) == S_OK, "Synth Render 256 frames");
    int nonzero = 0;
    for (int i = 0; i < 512; i++) if (pcm[i] != 0) nonzero++;
    CHECK(nonzero > 0, "Synth Render produced non-silent PCM waveform");

    /* Voice tracking */
    CHECK(IDirectMusicSynth8_PlayVoice(synth, 0, 7, 1, 0, 1, 0, 0, 100, 0, 0) == S_OK, "PlayVoice");
    DWORD vid = 7;
    DMUS_VOICE_STATE vs;
    memset(&vs, 0, sizeof(vs));
    CHECK(IDirectMusicSynth8_GetVoiceState(synth, &vid, 1, &vs) == S_OK && vs.bExists == TRUE && vs.spPosition == 100, "GetVoiceState active");
    CHECK(IDirectMusicSynth8_StopVoice(synth, 0, 7) == S_OK, "StopVoice");
    CHECK(IDirectMusicSynth8_GetVoiceState(synth, &vid, 1, &vs) == S_OK && vs.bExists == FALSE, "GetVoiceState stopped");

    /* SynthSink conversions */
    if (sink) {
        REFERENCE_TIME rt = 0;
        LONGLONG samp = 0;
        CHECK(IDirectMusicSynthSink_SampleToRefTime(sink, 44100, &rt) == S_OK && rt == 10000000, "SampleToRefTime 1s");
        CHECK(IDirectMusicSynthSink_RefTimeToSample(sink, 10000000, &samp) == S_OK && samp == 44100, "RefTimeToSample 1s");
        DWORD dbsz = 0;
        CHECK(IDirectMusicSynthSink_GetDesiredBufferSize(sink, &dbsz) == S_OK && dbsz > 0, "GetDesiredBufferSize");
        CHECK(IDirectMusicSynth8_SetSynthSink(synth, NULL) == S_OK, "Synth detach sink");
        IDirectMusicSynthSink_Release(sink);
    }

    CHECK(IDirectMusicSynth8_Close(synth) == S_OK, "Synth Close");
    CHECK(IDirectMusicSynth8_Close(synth) == DMUS_E_ALREADYCLOSED, "Synth double Close fails");
    IDirectMusicSynth8_Release(synth);
}

static void test_performance_segment_loader_script(void)
{
#ifndef _WIN64
    /* Performance8 + Segment8 + Tracks + AudioPath (dmime/dmscript are 32-bit-only on Win11 26100, sweep101 dmusic/dm_seg) */
    IDirectMusicPerformance8 *perf = NULL;
    CHECK(CoCreateInstance(&CLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicPerformance8, (void **)&perf) == S_OK && perf, "CoCreate Performance8");
    if (!perf) return;

    IDirectMusic *dm = NULL;
    CHECK(IDirectMusicPerformance8_InitAudio(perf, &dm, NULL, NULL, DMUS_APATH_SHARED_STEREOPLUSREVERB, 64, DMUS_AUDIOF_ALL, NULL) == S_OK && dm != NULL, "Perf InitAudio");
    if (dm) IDirectMusic_Release(dm);

    /* Global params */
    float tempo = 1.5f, got_tempo = 0.0f;
    CHECK(IDirectMusicPerformance8_SetGlobalParam(perf, &GUID_PerfMasterTempo, &tempo, sizeof(tempo)) == S_OK, "SetGlobalParam MasterTempo");
    CHECK(IDirectMusicPerformance8_GetGlobalParam(perf, &GUID_PerfMasterTempo, &got_tempo, sizeof(got_tempo)) == S_OK && got_tempo == 1.5f, "GetGlobalParam MasterTempo");

    /* Time conversion & rhythm (Win11 dmime.c:3575-3578: mt=0 maps to master-clock base time, not 0) */
    REFERENCE_TIME rt0 = 0, rt = 0;
    MUSIC_TIME mt = 0;
    CHECK(IDirectMusicPerformance8_MusicToReferenceTime(perf, 0, &rt0) == S_OK && rt0 > 0, "MusicToReferenceTime base");
    CHECK(IDirectMusicPerformance8_MusicToReferenceTime(perf, DMUS_PPQ, &rt) == S_OK && rt == rt0 + 5000000, "MusicToReferenceTime 1 beat");
    CHECK(IDirectMusicPerformance8_ReferenceToMusicTime(perf, rt0 + 5000000, &mt) == S_OK && mt == DMUS_PPQ, "ReferenceToMusicTime 1 beat");

    /* PMsg alloc / clone / free */
    DMUS_PMSG *pmsg = NULL, *copy = NULL;
    CHECK(IDirectMusicPerformance8_AllocPMsg(perf, sizeof(DMUS_PMSG), &pmsg) == S_OK && pmsg && pmsg->dwSize == sizeof(DMUS_PMSG), "AllocPMsg");
    if (pmsg) {
        pmsg->dwPChannel = 5;
        CHECK(IDirectMusicPerformance8_ClonePMsg(perf, pmsg, &copy) == S_OK && copy && copy->dwPChannel == 5, "ClonePMsg");
        CHECK(IDirectMusicPerformance8_FreePMsg(perf, pmsg) == S_OK, "FreePMsg orig");
        if (copy) CHECK(IDirectMusicPerformance8_FreePMsg(perf, copy) == S_OK, "FreePMsg copy");
    }

    /* Default AudioPath */
    IDirectMusicAudioPath *ap = NULL;
    CHECK(IDirectMusicPerformance8_GetDefaultAudioPath(perf, &ap) == S_OK && ap != NULL, "GetDefaultAudioPath");
    if (ap) {
        DWORD pc = 0;
        CHECK(IDirectMusicAudioPath_SetVolume(ap, -500, 0) == S_OK, "AudioPath SetVolume");
        CHECK(IDirectMusicAudioPath_ConvertPChannel(ap, 3, &pc) == S_OK && pc == 3, "AudioPath ConvertPChannel");
        IDirectMusicGraph *gr = NULL;
        CHECK(IDirectMusicAudioPath_GetObjectInPath(ap, 0, DMUS_PATH_AUDIOPATH_GRAPH, 0, &kGUID_Null, 0, &IID_IDirectMusicGraph, (void **)&gr) == S_OK && gr != NULL, "AudioPath GetObjectInPath Graph");
        if (gr) IDirectMusicGraph_Release(gr);
        IDirectMusicAudioPath_Release(ap);
    }

    /* Segment8 + TempoTrack */
    IDirectMusicSegment8 *seg = NULL;
    CHECK(CoCreateInstance(&CLSID_DirectMusicSegment, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicSegment8, (void **)&seg) == S_OK && seg, "CoCreate Segment8");
    if (seg) {
        CHECK(IDirectMusicSegment8_SetLength(seg, DMUS_PPQ * 8) == S_OK, "Segment SetLength");
        MUSIC_TIME len = 0;
        CHECK(IDirectMusicSegment8_GetLength(seg, &len) == S_OK && len == DMUS_PPQ * 8, "Segment GetLength");

        IDirectMusicTrack8 *ttrack = NULL;
        CHECK(CoCreateInstance(&CLSID_DirectMusicTempoTrack, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicTrack8, (void **)&ttrack) == S_OK && ttrack, "CoCreate TempoTrack");
        if (ttrack) {
            CHECK(IDirectMusicSegment8_InsertTrack(seg, (IDirectMusicTrack *)ttrack, 1) == S_OK, "Segment InsertTrack");
            DMUS_TEMPO_PARAM tp_set = { 0, 140.0 }, tp_get = { 0, 0.0 };
            CHECK(IDirectMusicSegment8_SetParam(seg, &GUID_TempoParam, 0xFFFFFFFF, 0, 0, &tp_set) == S_OK, "Segment SetParam Tempo");
            CHECK(IDirectMusicSegment8_GetParam(seg, &GUID_TempoParam, 0xFFFFFFFF, 0, 0, NULL, &tp_get) == S_OK && tp_get.dblTempo == 140.0, "Segment GetParam Tempo");
            IDirectMusicTrack8_Release(ttrack);
        }

        /* PlaySegmentEx -> IsPlaying -> StopEx */
        IDirectMusicSegmentState *state = NULL;
        CHECK(IDirectMusicPerformance8_PlaySegmentEx(perf, (IUnknown *)seg, NULL, NULL, 0, 0, &state, NULL, NULL) == S_OK && state != NULL, "PlaySegmentEx");
        CHECK(IDirectMusicPerformance8_IsPlaying(perf, (IDirectMusicSegment *)seg, state) == S_OK, "IsPlaying == S_OK");
        if (state) {
            IDirectMusicSegment *got_seg = NULL;
            CHECK(IDirectMusicSegmentState_GetSegment(state, &got_seg) == S_OK && got_seg == (IDirectMusicSegment *)seg, "SegmentState GetSegment");
            if (got_seg) IDirectMusicSegment_Release(got_seg);
        }
        CHECK(IDirectMusicPerformance8_StopEx(perf, (IUnknown *)seg, 0, 0) == S_OK, "StopEx");
        CHECK(IDirectMusicPerformance8_IsPlaying(perf, (IDirectMusicSegment *)seg, state) == S_FALSE, "IsPlaying == S_FALSE after Stop");
        if (state) IDirectMusicSegmentState_Release(state);
        IDirectMusicSegment8_Release(seg);
    }

    /* Script variable round-trip */
    IDirectMusicScript *scr = NULL;
    CHECK(CoCreateInstance(&CLSID_DirectMusicScript, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicScript, (void **)&scr) == S_OK && scr, "CoCreate Script");
    if (scr) {
        CHECK(scr->lpVtbl->Init(scr, (IDirectMusicPerformance *)perf, NULL) == S_OK, "Script Init");
        CHECK(scr->lpVtbl->SetVariableNumber(scr, L"Score", 1234, NULL) == S_OK, "Script SetVariableNumber");
        LONG v = 0;
        CHECK(scr->lpVtbl->GetVariableNumber(scr, L"score", &v, NULL) == S_OK && v == 1234, "Script GetVariableNumber case-insensitive");
        WCHAR vname[64];
        CHECK(scr->lpVtbl->EnumVariable(scr, 0, vname) == S_OK && wcscmp(vname, L"score") == 0, "Script EnumVariable");
        scr->lpVtbl->Release(scr);
    }

    /* Loader8: default GM collection, in-memory RIFF load + caching (dmloader + dswave exist on both x64 and x86) */
#else
    /* dmime/dmscript are 32-bit-only on Win11 26100 */
#endif
    IDirectMusicLoader8 *loader = NULL;
    CHECK(CoCreateInstance(&CLSID_DirectMusicLoader, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicLoader8, (void **)&loader) == S_OK && loader, "CoCreate Loader8");
    if (loader) {
        CHECK(IDirectMusicLoader8_EnableCache(loader, &GUID_DirectMusicAllTypes, TRUE) == S_FALSE, "Loader EnableCache already enabled");
        DMUS_OBJECTDESC desc;
        memset(&desc, 0, sizeof(desc));
        desc.dwSize = sizeof(desc);
        desc.dwValidData = DMUS_OBJ_CLASS | DMUS_OBJ_OBJECT;
        desc.guidClass = CLSID_DirectMusicCollection;
        desc.guidObject = GUID_DefaultGMCollection;
        IDirectMusicCollection *gm = NULL;
        CHECK(IDirectMusicLoader8_GetObject(loader, &desc, &IID_IDirectMusicCollection, (void **)&gm) == S_OK && gm != NULL, "Loader GetObject DefaultGMCollection");
        if (gm) IDirectMusicCollection_Release(gm);

        /* Minimal RIFF WAVE in memory -> load DirectSoundWave */
        BYTE wav[44] = {
            'R','I','F','F', 36,0,0,0, 'W','A','V','E',
            'f','m','t',' ', 16,0,0,0, 1,0, 1,0, 0x44,0xAC,0,0, 0x88,0x58,1,0, 2,0, 16,0,
            'd','a','t','a', 0,0,0,0
        };
        memset(&desc, 0, sizeof(desc));
        desc.dwSize = sizeof(desc);
        desc.dwValidData = DMUS_OBJ_CLASS | DMUS_OBJ_MEMORY | DMUS_OBJ_NAME;
        desc.guidClass = CLSID_DirectSoundWave;
        wcscpy(desc.wszName, L"TestWave");
        desc.llMemLength = sizeof(wav);
        desc.pbMemData = wav;
        IDirectMusicObject *wobj = NULL;
        CHECK(IDirectMusicLoader8_GetObject(loader, &desc, &IID_IDirectMusicObject, (void **)&wobj) == S_OK && wobj != NULL, "Loader GetObject DirectSoundWave from memory");
        if (wobj) {
            DMUS_OBJECTDESC got;
            memset(&got, 0, sizeof(got));
            got.dwSize = sizeof(got);
            CHECK(IDirectMusicObject_GetDescriptor(wobj, &got) == S_OK && wcscmp(got.wszName, L"TestWave") == 0, "Wave GetDescriptor");
            CHECK((got.dwValidData & DMUS_OBJ_LOADED) != 0, "Wave marked LOADED");
            /* Cache hit check */
            IDirectMusicObject *wobj2 = NULL;
            DMUS_OBJECTDESC q;
            memset(&q, 0, sizeof(q));
            q.dwSize = sizeof(q);
            q.dwValidData = DMUS_OBJ_CLASS | DMUS_OBJ_NAME;
            q.guidClass = CLSID_DirectSoundWave;
            wcscpy(q.wszName, L"TestWave");
            CHECK(IDirectMusicLoader8_GetObject(loader, &q, &IID_IDirectMusicObject, (void **)&wobj2) == S_OK && wobj2 == wobj, "Loader cache hit returns same object");
            if (wobj2) IDirectMusicObject_Release(wobj2);
            IDirectMusicObject_Release(wobj);
        }
        CHECK(IDirectMusicLoader8_ClearCache(loader, &GUID_DirectMusicAllTypes) == S_OK, "Loader ClearCache");
        IDirectMusicLoader8_Release(loader);
    }

#ifndef _WIN64
    CHECK(IDirectMusicPerformance8_CloseDown(perf) == S_OK, "Perf CloseDown");
    IDirectMusicPerformance8_Release(perf);
#endif
}

static void test_band_compos_style_graph_dispatch_wave_negative(void)
{
#ifndef _WIN64
    /* Band::CreateSegment (dmband/dmcompos/dmstyle/dmscript are 32-bit-only on Win11 26100, sweep101 d4_dll) */
    IDirectMusicBand *band = NULL;
    CHECK(CoCreateInstance(&CLSID_DirectMusicBand, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicBand, (void **)&band) == S_OK && band, "CoCreate Band");
    if (band) {
        IDirectMusicSegment *bseg = NULL;
        CHECK(IDirectMusicBand_CreateSegment(band, &bseg) == S_OK && bseg != NULL, "Band CreateSegment");
        if (bseg) {
            IDirectMusicTrack *bt = NULL;
            CHECK(IDirectMusicSegment_GetTrack(bseg, &CLSID_DirectMusicBandTrack, 0xFFFFFFFF, 0, &bt) == S_OK && bt != NULL, "Band segment has BandTrack");
            if (bt) IDirectMusicTrack_Release(bt);
            IDirectMusicSegment_Release(bseg);
        }
        IDirectMusicBand_Release(band);
    }

    /* ChordMap + Style8 + Composer + PatternTrack */
    IDirectMusicChordMap *cmap = NULL;
    IDirectMusicStyle8 *style = NULL;
    IDirectMusicComposer8 *comp = NULL;
    IDirectMusicPatternTrack *pt = NULL;
    CHECK(CoCreateInstance(&CLSID_DirectMusicChordMap, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicChordMap, (void **)&cmap) == S_OK && cmap, "CoCreate ChordMap");
    CHECK(CoCreateInstance(&CLSID_DirectMusicStyle, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicStyle8, (void **)&style) == S_OK && style, "CoCreate Style8");
    CHECK(CoCreateInstance(&CLSID_DirectMusicComposer, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicComposer8, (void **)&comp) == S_OK && comp, "CoCreate Composer8");
    CHECK(CoCreateInstance(&CLSID_DirectMusicAuditionTrack, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicPatternTrack, (void **)&pt) == S_OK && pt, "CoCreate PatternTrack");
    if (cmap) {
        DWORD scale = 0;
        CHECK(IDirectMusicChordMap_GetScale(cmap, &scale) == S_OK && scale != 0, "ChordMap GetScale");
        CHECK(IDirectMusicChordMap_GetScale(cmap, NULL) == E_POINTER, "ChordMap GetScale NULL");
    }
    if (style) {
        double tempo = 0.0;
        DMUS_TIMESIGNATURE ts;
        memset(&ts, 0, sizeof(ts));
        CHECK(IDirectMusicStyle8_GetTempo(style, &tempo) == S_OK && tempo == 120.0, "Style GetTempo");
        CHECK(IDirectMusicStyle8_GetTimeSignature(style, &ts) == S_OK && ts.bBeatsPerMeasure == 4 && ts.bBeat == 4, "Style GetTimeSignature");
    }
    if (comp && style) {
        IDirectMusicSegment *cseg = NULL;
        CHECK(IDirectMusicComposer_ComposeSegmentFromShape(comp, (IDirectMusicStyle *)style, 4, 0, 0, FALSE, FALSE, cmap, &cseg) == S_OK && cseg != NULL, "Composer ComposeSegmentFromShape");
        if (cseg) {
            MUSIC_TIME len = 0;
            CHECK(IDirectMusicSegment_GetLength(cseg, &len) == S_OK && len == DMUS_PPQ * 16, "Composed segment length");
            IDirectMusicSegment_Release(cseg);
        }
    }
    if (pt && style) {
        IDirectMusicSegment *pseg = NULL;
        CHECK(IDirectMusicPatternTrack_CreateSegment(pt, (IDirectMusicStyle *)style, &pseg) == S_OK && pseg != NULL, "PatternTrack CreateSegment");
        if (pseg) IDirectMusicSegment_Release(pseg);
    }
    if (pt) IDirectMusicPatternTrack_Release(pt);
    if (comp) IDirectMusicComposer_Release(comp);
    if (style) IDirectMusicStyle8_Release(style);
    if (cmap) IDirectMusicChordMap_Release(cmap);

    /* IDispatch on AudioVBScript & AutoImpPerformance */
    IDispatch *disp = NULL;
    CHECK(CoCreateInstance(&CLSID_AudioVBScript, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&disp) == S_OK && disp, "CoCreate AudioVBScript IDispatch");
    if (disp) {
        UINT tic = 99;
        CHECK(IDispatch_GetTypeInfoCount(disp, &tic) == S_OK && tic == 0, "AudioVBScript GetTypeInfoCount");
        LPOLESTR nm = L"Play";
        DISPID did = -1;
        CHECK(IDispatch_GetIDsOfNames(disp, &kGUID_Null, &nm, 1, 0, &did) == S_OK && did == 1, "AudioVBScript GetIDsOfNames Play");
        DISPPARAMS dp;
        memset(&dp, 0, sizeof(dp));
        VARIANT vr;
        VariantInit(&vr);
        CHECK(IDispatch_Invoke(disp, did, &kGUID_Null, 0, DISPATCH_METHOD, &dp, &vr, NULL, NULL) == S_OK, "AudioVBScript Invoke Play");
        VariantClear(&vr);
        IDispatch_Release(disp);
    }
#endif

    /* DirectSoundWave IPersistStream Load/Save + ParseDescriptor + Loader LoadObjectFromFile */
    {
        WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
        DWORD n = GetTempPathW(MAX_PATH, tmpdir);
        CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
        if (n > 0) {
            swprintf(tmpfile, MAX_PATH, L"%sdmusic_test_480.wav", tmpdir);
            BYTE wav[44] = {
                'R','I','F','F', 36,0,0,0, 'W','A','V','E',
                'f','m','t',' ', 16,0,0,0, 1,0, 2,0, 0x44,0xAC,0,0, 0x10,0xB1,2,0, 4,0, 16,0,
                'd','a','t','a', 0,0,0,0
            };
            HANDLE hf = CreateFileW(tmpfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp wav");
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD bw = 0;
                WriteFile(hf, wav, sizeof(wav), &bw, NULL);
                CloseHandle(hf);

                IDirectMusicLoader8 *loader = NULL;
                if (CoCreateInstance(&CLSID_DirectMusicLoader, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicLoader8, (void **)&loader) == S_OK && loader) {
                    IDirectMusicObject *wobj = NULL;
                    CHECK(IDirectMusicLoader8_LoadObjectFromFile(loader, &CLSID_DirectSoundWave, &IID_IDirectMusicObject, tmpfile, (void **)&wobj) == S_OK && wobj != NULL, "Loader LoadObjectFromFile wav");
                    if (wobj) {
                        IPersistStream *ps = NULL;
                        CHECK(IDirectMusicObject_QueryInterface(wobj, &IID_IPersistStream, (void **)&ps) == S_OK && ps != NULL, "Wave QI IPersistStream");
                        if (ps) {
                            ULARGE_INTEGER szmax;
                            szmax.QuadPart = 0;
                            CHECK(IPersistStream_GetSizeMax(ps, &szmax) == E_NOTIMPL, "Wave GetSizeMax == E_NOTIMPL");
                            IStream *out_stm = NULL;
                            if (CreateStreamOnHGlobal(NULL, TRUE, &out_stm) == S_OK && out_stm) {
                                CHECK(IPersistStream_Save(ps, out_stm, TRUE) == E_NOTIMPL, "Wave Save == E_NOTIMPL");
                                ULONG wr = 0;
                                IStream_Write(out_stm, wav, sizeof(wav), &wr);
                                LARGE_INTEGER zero = {{ 0 }};
                                IStream_Seek(out_stm, zero, STREAM_SEEK_SET, NULL);
                                DMUS_OBJECTDESC pd;
                                memset(&pd, 0, sizeof(pd));
                                pd.dwSize = sizeof(pd);
                                CHECK(IDirectMusicObject_ParseDescriptor(wobj, out_stm, &pd) == S_OK && IsEqualGUID(&pd.guidClass, &CLSID_DirectSoundWave), "Wave ParseDescriptor");
                                IStream_Release(out_stm);
                            }
                            IPersistStream_Release(ps);
                        }
                        IDirectMusicObject_Release(wobj);
                    }
                    IDirectMusicLoader8_Release(loader);
                }
                DeleteFileW(tmpfile);
            }
        }
    }

    /* Negative pointer & double-free checks */
    {
        IDirectMusicPerformance8 *perf = NULL;
        if (CoCreateInstance(&CLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicPerformance8, (void **)&perf) == S_OK && perf) {
            DMUS_PMSG *m = NULL;
            CHECK(IDirectMusicPerformance8_AllocPMsg(perf, 4, &m) == E_INVALIDARG && m == NULL, "AllocPMsg tiny size rejected");
            CHECK(IDirectMusicPerformance8_AllocPMsg(perf, sizeof(DMUS_PMSG), &m) == S_OK && m != NULL, "AllocPMsg valid");
            if (m) {
                CHECK(IDirectMusicPerformance8_FreePMsg(perf, m) == S_OK, "FreePMsg first");
                CHECK(IDirectMusicPerformance8_FreePMsg(perf, m) == E_INVALIDARG, "FreePMsg double-free rejected");
            }
            CHECK(IDirectMusicPerformance8_FreePMsg(perf, (DMUS_PMSG *)(uintptr_t)0x10) == E_POINTER, "FreePMsg bad pointer");
            CHECK(IDirectMusicPerformance8_AssignPChannelBlock(perf, 0x20000000u, NULL, 1) == E_INVALIDARG, "AssignPChannelBlock overflow rejected");
            IDirectMusicPerformance8_Release(perf);
        }
    }
}

typedef struct {
    IDirectMusicSynth8 *synth;
    IDirectMusicSynthSink *sink;
    IReferenceClock *clkA;
    IReferenceClock *clkB;
    volatile LONG ok;
} ClockRaceCtx;

static DWORD WINAPI clock_setter_thread(void *arg)
{
    ClockRaceCtx *c = (ClockRaceCtx *)arg;
    for (int i = 0; i < 400; i++) {
        IReferenceClock *clk = (i & 1) ? c->clkA : c->clkB;
        IDirectMusicSynth8_SetMasterClock(c->synth, clk);
        IDirectMusicSynthSink_SetMasterClock(c->sink, clk);
    }
    return 0;
}

static DWORD WINAPI synth_open_thread(void *arg)
{
    volatile LONG *ok = (volatile LONG *)arg;
    IDirectMusicSynth8 *s = NULL;
    if (CoCreateInstance(&CLSID_DirectMusicSynth, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicSynth8, (void **)&s) == S_OK && s) {
        DMUS_PORTPARAMS8 pp;
        memset(&pp, 0, sizeof(pp));
        pp.dwSize = sizeof(pp);
        if (IDirectMusicSynth8_Open(s, &pp) == S_OK) {
            IDirectMusicSynth8_Close(s);
            InterlockedIncrement(ok);
        }
        IDirectMusicSynth8_Release(s);
    }
    return 0;
}

static void test_review_regressions_r1(void)
{
    /* C1: IDirectMusicPerformance2 aliases v1 prefix on Windows/Wine; IDirectMusicSegment2 does NOT */
    {
        IUnknown *p = NULL;
#ifndef _WIN64
        void *bad = (void *)(uintptr_t)0x1234;
        CHECK(CoCreateInstance(&CLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&p) == S_OK && p, "C1 CoCreate Perf");
        if (p) {
            IUnknown *p1 = NULL, *p2 = NULL, *p8 = NULL;
            CHECK(IUnknown_QueryInterface(p, &IID_IDirectMusicPerformance2, (void **)&p2) == S_OK && p2, "C1 Perf QI IID_IDirectMusicPerformance2 == S_OK");
            CHECK(IUnknown_QueryInterface(p, &IID_IDirectMusicPerformance, (void **)&p1) == S_OK && p1, "C1 Perf QI v1");
            CHECK(IUnknown_QueryInterface(p, &IID_IDirectMusicPerformance8, (void **)&p8) == S_OK && p8, "C1 Perf QI v8");
            if (p2) IUnknown_Release(p2);
            if (p1) IUnknown_Release(p1);
            if (p8) IUnknown_Release(p8);
            IUnknown_Release(p);
        }
        p = NULL; bad = (void *)(uintptr_t)0x5678;
        CHECK(CoCreateInstance(&CLSID_DirectMusicSegment, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&p) == S_OK && p, "C1 CoCreate Seg");
        if (p) {
            CHECK(IUnknown_QueryInterface(p, &IID_IDirectMusicSegment2, &bad) == E_NOINTERFACE && bad == NULL, "C1 Seg QI IID_IDirectMusicSegment2 == E_NOINTERFACE");
            IUnknown *s1 = NULL, *s8 = NULL;
            CHECK(IUnknown_QueryInterface(p, &IID_IDirectMusicSegment, (void **)&s1) == S_OK && s1, "C1 Seg QI v1");
            CHECK(IUnknown_QueryInterface(p, &IID_IDirectMusicSegment8, (void **)&s8) == S_OK && s8, "C1 Seg QI v8");
            if (s1) IUnknown_Release(s1);
            if (s8) IUnknown_Release(s8);
            IUnknown_Release(p);
        }
#endif
        /* DirectMusic2 shares identical vtable prefix with DirectMusic8 */
        p = NULL;
        CHECK(CoCreateInstance(&CLSID_DirectMusic, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusic2, (void **)&p) == S_OK && p, "C1 DirectMusic QI v2 OK");
        if (p) IUnknown_Release(p);
    }

    /* H1 & M6: Concurrent SetMasterClock/GetLatencyClock + concurrent Synth::Open */
    {
        IDirectMusic8 *dm1 = NULL, *dm2 = NULL;
        IReferenceClock *cA = NULL, *cB = NULL;
        IDirectMusicSynth8 *s = NULL;
        IDirectMusicSynthSink *sk = NULL;
        CoCreateInstance(&CLSID_DirectMusic, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusic8, (void **)&dm1);
        CoCreateInstance(&CLSID_DirectMusic, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusic8, (void **)&dm2);
        if (dm1) IDirectMusic8_GetMasterClock(dm1, NULL, &cA);
        if (dm2) IDirectMusic8_GetMasterClock(dm2, NULL, &cB);
        CoCreateInstance(&CLSID_DirectMusicSynth, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicSynth8, (void **)&s);
        CoCreateInstance(&CLSID_DirectMusicSynthSink, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicSynthSink, (void **)&sk);
        CHECK(cA && cB && s && sk, "H1 race setup");
        if (cA && cB && s && sk) {
            ClockRaceCtx ctx = { s, sk, cA, cB, 1 };
            HANDLE th = CreateThread(NULL, 0, clock_setter_thread, &ctx, 0, NULL);
            CHECK(th != NULL, "H1 CreateThread");
            for (int i = 0; i < 400; i++) {
                IReferenceClock *lc1 = NULL, *lc2 = NULL;
                REFERENCE_TIME t = 0;
                if (IDirectMusicSynth8_GetLatencyClock(s, &lc1) == S_OK && lc1) {
                    IReferenceClock_GetTime(lc1, &t);
                    IReferenceClock_Release(lc1);
                }
                if (IDirectMusicSynthSink_GetLatencyClock(sk, &lc2) == S_OK && lc2) {
                    IReferenceClock_GetTime(lc2, &t);
                    IReferenceClock_Release(lc2);
                }
            }
            if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
        }
        if (sk) IDirectMusicSynthSink_Release(sk);
        if (s) IDirectMusicSynth8_Release(s);
        if (cA) IReferenceClock_Release(cA);
        if (cB) IReferenceClock_Release(cB);
        if (dm1) IDirectMusic8_Release(dm1);
        if (dm2) IDirectMusic8_Release(dm2);

        volatile LONG open_ok = 0;
        HANDLE t1 = CreateThread(NULL, 0, synth_open_thread, (void *)&open_ok, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, synth_open_thread, (void *)&open_ok, 0, NULL);
        if (t1) { WaitForSingleObject(t1, 10000); CloseHandle(t1); }
        if (t2) { WaitForSingleObject(t2, 10000); CloseHandle(t2); }
        CHECK(open_ok == 2, "M6 concurrent Synth::Open succeeded");
    }

    /* H2 & L2: Script GetVariableVariant + GetVariableObject on VT_UNKNOWN + PlaySegmentEx uninit/invalid (32-bit-only on Win11) */
#ifndef _WIN64
    {
        IDirectMusicScript *scr = NULL;
        IUnknown *dummy = NULL;
        CoCreateInstance(&CLSID_DirectMusicScript, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicScript, (void **)&scr);
        CoCreateInstance(&CLSID_DirectMusicGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&dummy);
        CHECK(scr && dummy, "H2 script setup");
        if (scr && dummy) {
            VARIANT vin, vout;
            VariantInit(&vin); VariantInit(&vout);
            vin.vt = VT_UNKNOWN;
            vin.punkVal = dummy;
            IUnknown_AddRef(dummy);
            CHECK(scr->lpVtbl->SetVariableVariant(scr, L"ObjVar", vin, TRUE, NULL) == S_OK, "H2 SetVariableVariant VT_UNKNOWN");
            VariantClear(&vin);
            CHECK(scr->lpVtbl->GetVariableVariant(scr, L"objvar", &vout, NULL) == S_OK && vout.vt == VT_UNKNOWN && vout.punkVal == dummy, "H2 GetVariableVariant VT_UNKNOWN");
            VariantClear(&vout);
            IDirectMusicGraph *got_gr = NULL;
            CHECK(scr->lpVtbl->GetVariableObject(scr, L"objvar", &IID_IDirectMusicGraph, (void **)&got_gr, NULL) == S_OK && got_gr != NULL, "L2 GetVariableObject from VT_UNKNOWN");
            if (got_gr) IDirectMusicGraph_Release(got_gr);
        }
        if (scr) scr->lpVtbl->Release(scr);
        if (dummy) {
            ULONG rem = IUnknown_Release(dummy);
            CHECK(rem == 0, "H2 dummy refcount returned to 0 after script release");
        }

        /* PlaySegmentEx uninit + bad pAudioPath */
        IDirectMusicPerformance8 *perf = NULL;
        IDirectMusicSegment8 *seg = NULL;
        CoCreateInstance(&CLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicPerformance8, (void **)&perf);
        CoCreateInstance(&CLSID_DirectMusicSegment, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicSegment8, (void **)&seg);
        if (perf && seg) {
            CHECK(IDirectMusicPerformance8_PlaySegmentEx(perf, (IUnknown *)seg, NULL, NULL, 0, 0, NULL, NULL, (IUnknown *)(uintptr_t)0x10) == E_POINTER, "M5 PlaySegmentEx invalid pAudioPath -> E_POINTER");
            CHECK(IDirectMusicPerformance8_PlaySegmentEx(perf, (IUnknown *)seg, NULL, NULL, 0, 0, NULL, NULL, NULL) == DMUS_E_NOT_INIT, "H2 PlaySegmentEx uninit -> DMUS_E_NOT_INIT");
        }
        if (perf) IDirectMusicPerformance8_Release(perf);
        if (seg) CHECK(IDirectMusicSegment8_Release(seg) == 0, "H2 PlaySegmentEx did not leak seg ref");
    }
#endif

    /* H3: ClonePMsg tampered dwSize & ~DirectMusicPerformanceObj live_pmsgs_ cleanup */
    {
        IDirectMusicPerformance8 *perf = NULL;
        IUnknown *tag = NULL;
        CoCreateInstance(&CLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicPerformance8, (void **)&perf);
        CoCreateInstance(&CLSID_DirectMusicGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&tag);
        if (perf && tag) {
            DMUS_PMSG *m = NULL, *copy = NULL;
            CHECK(IDirectMusicPerformance8_AllocPMsg(perf, sizeof(DMUS_PMSG), &m) == S_OK && m, "H3 AllocPMsg");
            if (m) {
                /* Tamper dwSize larger than allocation -> MUST reject */
                m->dwSize = 65536;
                CHECK(IDirectMusicPerformance8_ClonePMsg(perf, m, &copy) == E_INVALIDARG && copy == NULL, "H3 ClonePMsg tampered dwSize rejected");
                m->dwSize = sizeof(DMUS_PMSG);
                /* Valid clone */
                CHECK(IDirectMusicPerformance8_ClonePMsg(perf, m, &copy) == S_OK && copy && copy->dwSize == sizeof(DMUS_PMSG), "H3 ClonePMsg valid");
                if (copy) CHECK(IDirectMusicPerformance8_FreePMsg(perf, copy) == S_OK, "H3 FreePMsg copy");
                /* Attach punkUser to unfreed PMsg and let ~DirectMusicPerformanceObj clean it up */
                IUnknown_AddRef(tag);
                m->punkUser = tag;
            }
            /* Stack/unallocated PMsg clone rejected */
            DMUS_PMSG fake;
            memset(&fake, 0, sizeof(fake));
            fake.dwSize = sizeof(fake);
            CHECK(IDirectMusicPerformance8_ClonePMsg(perf, &fake, &copy) == E_INVALIDARG && copy == NULL, "H3 ClonePMsg unallocated rejected");
            IDirectMusicPerformance8_Release(perf);
            CHECK(IUnknown_Release(tag) == 0, "H3 ~DirectMusicPerformanceObj freed live PMsg and released punkUser");
        } else {
            if (perf) IDirectMusicPerformance8_Release(perf);
            if (tag) IUnknown_Release(tag);
        }
    }

    /* H4 & M2: InitAudio creates *ppDirectSound when NULL, guards dwPChannelCount overflow, doesn't mutate pParams on double init; CreatePort propagates S_FALSE/errors */
    {
        IDirectMusicPerformance8 *perf = NULL;
        CoCreateInstance(&CLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicPerformance8, (void **)&perf);
        if (perf) {
            IDirectMusic *dm = NULL;
            IDirectSound *ds = NULL;
            DMUS_AUDIOPARAMS ap;
            memset(&ap, 0, sizeof(ap));
            ap.dwSize = sizeof(ap);
            ap.dwVoices = 32;
            ap.dwSampleRate = 44100;
            CHECK(IDirectMusicPerformance8_InitAudio(perf, &dm, &ds, NULL, DMUS_APATH_SHARED_STEREOPLUSREVERB, 0xFFFFFFFFu, DMUS_AUDIOF_ALL, &ap) == S_OK, "H4 InitAudio with pDS==NULL and huge dwPChannelCount");
            CHECK(dm != NULL && ds != NULL, "H4 InitAudio populated both *ppDirectMusic and *ppDirectSound");
            CHECK(ap.dwSampleRate == 44100 && IsEqualGUID(&ap.clsidDefaultSynth, &CLSID_DirectMusicSynth), "H4 InitAudio params populated");

            /* Double init must fail and NOT mutate pParams */
            DMUS_AUDIOPARAMS ap2;
            memset(&ap2, 0, sizeof(ap2));
            ap2.dwSize = sizeof(ap2);
            ap2.dwVoices = 0;
            ap2.dwSampleRate = 0;
            CHECK(IDirectMusicPerformance8_InitAudio(perf, NULL, NULL, NULL, 0, 16, 0, &ap2) == DMUS_E_ALREADY_INITED, "H4 InitAudio double-init fails");
            CHECK(ap2.dwVoices == 0 && ap2.dwSampleRate == 0, "H4 double-init left pParams untouched");

            /* M2: CreatePort propagates S_FALSE on clamped params and E_POINTER on unwritable */
            if (dm) {
                DMUS_PORTPARAMS8 clamp_pp;
                memset(&clamp_pp, 0, sizeof(clamp_pp));
                clamp_pp.dwSize = sizeof(clamp_pp);
                clamp_pp.dwValidParams = DMUS_PORTPARAMS_SAMPLERATE;
                clamp_pp.dwSampleRate = 100; /* below 11025 -> clamped -> S_FALSE */
                IDirectMusicPort *cp = NULL;
                CHECK(IDirectMusic_CreatePort(dm, &CLSID_DirectMusicSynth, &clamp_pp, &cp, NULL) == S_FALSE && cp != NULL && clamp_pp.dwSampleRate == 22050, "M2 CreatePort propagates S_FALSE");
                if (cp) IDirectMusicPort_Release(cp);
                IDirectMusic_Release(dm);
            }
            if (ds) IUnknown_Release((IUnknown *)ds);
            IDirectMusicPerformance8_CloseDown(perf);
            IDirectMusicPerformance8_Release(perf);
        }
    }

    /* M1: Loader8 ScanDirectory / SetObject -> GetObject & sanitized EnumObject */
    {
        WCHAR tmpbase[MAX_PATH], subdir[MAX_PATH], wavpath[MAX_PATH];
        DWORD n = GetTempPathW(MAX_PATH, tmpbase);
        if (n > 0 && n < MAX_PATH - 64) {
            swprintf(subdir, MAX_PATH, L"%sdm480_scan", tmpbase);
            CreateDirectoryW(subdir, NULL);
            swprintf(wavpath, MAX_PATH, L"%s\\scan_item.wav", subdir);
            BYTE wav[44] = {
                'R','I','F','F', 36,0,0,0, 'W','A','V','E',
                'f','m','t',' ', 16,0,0,0, 1,0, 1,0, 0x44,0xAC,0,0, 0x88,0x58,1,0, 2,0, 16,0,
                'd','a','t','a', 0,0,0,0
            };
            HANDLE hf = CreateFileW(wavpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD bw = 0;
                WriteFile(hf, wav, sizeof(wav), &bw, NULL);
                CloseHandle(hf);

                IDirectMusicLoader8 *loader = NULL;
                if (CoCreateInstance(&CLSID_DirectMusicLoader, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicLoader8, (void **)&loader) == S_OK && loader) {
                    CHECK(IDirectMusicLoader8_SetSearchDirectory(loader, &CLSID_DirectSoundWave, subdir, TRUE) == S_OK, "M1 SetSearchDirectory");
                    CHECK(IDirectMusicLoader8_ScanDirectory(loader, &CLSID_DirectSoundWave, L"wav", NULL) == S_OK, "M1 ScanDirectory");

                    /* Lookup by DMUS_OBJ_NAME only (from ScanDirectory metadata-only cache entry) */
                    DMUS_OBJECTDESC q;
                    memset(&q, 0, sizeof(q));
                    q.dwSize = sizeof(q);
                    q.dwValidData = DMUS_OBJ_CLASS | DMUS_OBJ_NAME;
                    q.guidClass = CLSID_DirectSoundWave;
                    wcscpy(q.wszName, L"scan_item.wav");
                    IDirectMusicObject *w1 = NULL;
                    CHECK(IDirectMusicLoader8_GetObject(loader, &q, &IID_IDirectMusicObject, (void **)&w1) == S_OK && w1 != NULL, "M1 ScanDirectory -> GetObject by NAME");

                    /* EnumObject must NOT have duplicate entries and must sanitize pbMemData/llMemLength/pStream */
                    DMUS_OBJECTDESC e0, e1;
                    memset(&e0, 0, sizeof(e0)); e0.dwSize = sizeof(e0);
                    memset(&e1, 0, sizeof(e1)); e1.dwSize = sizeof(e1);
                    CHECK(IDirectMusicLoader8_EnumObject(loader, &CLSID_DirectSoundWave, 0, &e0) == S_OK && e0.pbMemData == NULL && e0.llMemLength == 0 && e0.pStream == NULL, "M1 EnumObject 0 sanitized");
                    CHECK(IDirectMusicLoader8_EnumObject(loader, &CLSID_DirectSoundWave, 1, &e1) == S_FALSE, "M1 no duplicate cache entry after load");
                    if (w1) IDirectMusicObject_Release(w1);

                    /* SetObject -> GetObject by GUID */
                    GUID custom_id = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
                    DMUS_OBJECTDESC so;
                    memset(&so, 0, sizeof(so));
                    so.dwSize = sizeof(so);
                    so.dwValidData = DMUS_OBJ_CLASS | DMUS_OBJ_OBJECT | DMUS_OBJ_FILENAME;
                    so.guidClass = CLSID_DirectSoundWave;
                    so.guidObject = custom_id;
                    wcscpy(so.wszFileName, L"scan_item.wav");
                    CHECK(IDirectMusicLoader8_SetObject(loader, &so) == S_OK, "M1 SetObject");
                    memset(&q, 0, sizeof(q));
                    q.dwSize = sizeof(q);
                    q.dwValidData = DMUS_OBJ_CLASS | DMUS_OBJ_OBJECT;
                    q.guidClass = CLSID_DirectSoundWave;
                    q.guidObject = custom_id;
                    IDirectMusicObject *w2 = NULL;
                    CHECK(IDirectMusicLoader8_GetObject(loader, &q, &IID_IDirectMusicObject, (void **)&w2) == S_OK && w2 != NULL, "M1 SetObject -> GetObject by GUID");
                    if (w2) IDirectMusicObject_Release(w2);

                    IDirectMusicLoader8_Release(loader);
                }
                DeleteFileW(wavpath);
            }
            RemoveDirectoryW(subdir);
        }
    }

    /* M5: Bad optional output pointers return E_POINTER */
    {
        IDirectMusicPerformance8 *perf = NULL;
        CoCreateInstance(&CLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicPerformance8, (void **)&perf);
        if (perf) {
            DMUS_TIMESIGNATURE ts = { 0, 4, 4, 4 };
            CHECK(IDirectMusicPerformance8_TimeToRhythm(perf, 768, &ts, (WORD *)(uintptr_t)0x10, NULL, NULL, NULL) == E_POINTER, "M5 TimeToRhythm bad pwMeasure -> E_POINTER");
            CHECK(IDirectMusicPerformance8_GetParam(perf, &GUID_TempoParam, 0xFFFFFFFF, 0, 0, (MUSIC_TIME *)(uintptr_t)0x10, NULL) == E_POINTER, "M5 GetParam bad pmtNext -> E_POINTER");
            CHECK(IDirectMusicPerformance8_SendPMsg(perf, (DMUS_PMSG *)(uintptr_t)0x10) == E_POINTER, "M5 SendPMsg bad ptr -> E_POINTER");
            IDirectMusicPerformance8_Release(perf);
        }
    }
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");
    test_all_48_classes_and_9_dlls();
    test_dmusic_and_collection();
    test_synth_and_sink();
    test_performance_segment_loader_script();
    test_band_compos_style_graph_dispatch_wave_negative();
    test_review_regressions_r1();
    CoUninitialize();

    if (g_fails == 0) {
        printf("P1_2_AUDIO_DMUSIC_480 OK\n");
        return 0;
    }
    fprintf(stderr, "P1_2_AUDIO_DMUSIC_480 FAILED (%d failures)\n", g_fails);
    return 1;
}
