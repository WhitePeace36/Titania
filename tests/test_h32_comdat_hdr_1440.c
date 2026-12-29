/* Bug Hunt 32 (H32-AV-05) regression test:
 * Exercises RO and NOACCESS guest-pointer fault recovery through all 4 multi-TU headers
 * whose inline/template helpers previously emitted COMDAT tt_peek_table relocations:
 *   1. src/snap_enum.h            (netprofm IEnumVARIANT / IEnumConnectionPoints SnapEnum)
 *   2. src/shell32_ns.h           (shell32 IShellFolder / IEnumIDList / PIDL can_read & can_write)
 *   3. src/webservices_internal.h (webservices ws_take / ws_take_at / take_xml_string)
 *   4. src/xaudio2_internal.h     (xaudio2 VoiceImpl / SourceVoice / XAPO::Process probe_r & probe_w)
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define _WIN32_IE    0x0A00
#include <windows.h>
#include <initguid.h>
#include <ole2.h>
#include <olectl.h>
#include <netlistmgr.h>
#include <shlobj.h>
#include <knownfolders.h>
#include <webservices.h>
#include <mmreg.h>
#include <xaudio2.h>
#include <xaudio2fx.h>
#include <xapo.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail;
static int g_checks;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fail++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

static void *g_ro;
static void *g_na;

static void init_guard_pages(void)
{
    g_ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (g_ro) {
        DWORD old = 0;
        memset(g_ro, 0x5A, 4096);
        VirtualProtect(g_ro, 4096, PAGE_READONLY, &old);
    }
    CHECK(g_ro != NULL && g_na != NULL, "VirtualAlloc RO/NOACCESS");
}

/* ---- 1. src/snap_enum.h (netprofm SnapEnum<VARIANT> & SnapEnum<IUnknown*>) ---- */
static void test_snap_enum(void)
{
    INetworkListManager *nlm = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NetworkListManager, NULL, CLSCTX_ALL,
                                  &IID_INetworkListManager, (void **)&nlm);
    CHECK(SUCCEEDED(hr) && nlm != NULL, "CoCreateInstance NLM hr=0x%lx", (unsigned long)hr);
    if (!nlm) return;

    /* SnapEnum<IUnknown *> via IConnectionPointContainer::EnumConnectionPoints */
    IConnectionPointContainer *cpc = NULL;
    hr = INetworkListManager_QueryInterface(nlm, &IID_IConnectionPointContainer, (void **)&cpc);
    CHECK(SUCCEEDED(hr) && cpc != NULL, "QI IConnectionPointContainer hr=0x%lx", (unsigned long)hr);
    if (cpc) {
        IEnumConnectionPoints *ecp = NULL;
        hr = IConnectionPointContainer_EnumConnectionPoints(cpc, &ecp);
        CHECK(SUCCEEDED(hr) && ecp != NULL, "EnumConnectionPoints hr=0x%lx", (unsigned long)hr);
        if (ecp) {
            IConnectionPoint *cp = NULL;
            ULONG got = 0;
            CHECK(IEnumConnectionPoints_Next(ecp, 1, (IConnectionPoint **)g_ro, &got) == E_POINTER,
                  "SnapEnum<IUnknown*>::Next(RO out)");
            CHECK(IEnumConnectionPoints_Next(ecp, 1, (IConnectionPoint **)g_na, &got) == E_POINTER,
                  "SnapEnum<IUnknown*>::Next(NOACCESS out)");
            CHECK(IEnumConnectionPoints_Next(ecp, 1, &cp, (ULONG *)g_ro) == E_POINTER,
                  "SnapEnum<IUnknown*>::Next(RO got)");
            CHECK(IEnumConnectionPoints_Next(ecp, 1, &cp, (ULONG *)g_na) == E_POINTER,
                  "SnapEnum<IUnknown*>::Next(NOACCESS got)");
            CHECK(IEnumConnectionPoints_Clone(ecp, (IEnumConnectionPoints **)g_ro) == E_POINTER,
                  "SnapEnum<IUnknown*>::Clone(RO)");
            CHECK(IEnumConnectionPoints_Clone(ecp, (IEnumConnectionPoints **)g_na) == E_POINTER,
                  "SnapEnum<IUnknown*>::Clone(NOACCESS)");

            /* Valid Next & Clone still succeed after fault recovery */
            got = 0;
            hr = IEnumConnectionPoints_Next(ecp, 1, &cp, &got);
            CHECK(hr == S_OK && got == 1 && cp != NULL, "SnapEnum<IUnknown*>::Next valid hr=0x%lx got=%lu",
                  (unsigned long)hr, (unsigned long)got);
            if (cp) IConnectionPoint_Release(cp);

            IEnumConnectionPoints *cloned = NULL;
            hr = IEnumConnectionPoints_Clone(ecp, &cloned);
            CHECK(SUCCEEDED(hr) && cloned != NULL, "SnapEnum<IUnknown*>::Clone valid hr=0x%lx", (unsigned long)hr);
            if (cloned) IEnumConnectionPoints_Release(cloned);

            IEnumConnectionPoints_Release(ecp);
        }
        IConnectionPointContainer_Release(cpc);
    }

    /* SnapEnum<VARIANT> via IEnumNetworks::get__NewEnum */
    IEnumNetworks *en = NULL;
    hr = INetworkListManager_GetNetworks(nlm, NLM_ENUM_NETWORK_ALL, &en);
    CHECK(SUCCEEDED(hr) && en != NULL, "GetNetworks hr=0x%lx", (unsigned long)hr);
    if (en) {
        IEnumVARIANT *ev = NULL;
        hr = IEnumNetworks_get__NewEnum(en, &ev);
        CHECK(SUCCEEDED(hr) && ev != NULL, "get__NewEnum hr=0x%lx", (unsigned long)hr);
        if (ev) {
            VARIANT v;
            ULONG got = 0;
            VariantInit(&v);
            CHECK(IEnumVARIANT_Next(ev, 1, &v, (ULONG *)g_ro) == E_POINTER,
                  "SnapEnum<VARIANT>::Next(RO got)");
            CHECK(IEnumVARIANT_Next(ev, 1, &v, (ULONG *)g_na) == E_POINTER,
                  "SnapEnum<VARIANT>::Next(NOACCESS got)");
            CHECK(IEnumVARIANT_Clone(ev, (IEnumVARIANT **)g_ro) == E_POINTER,
                  "SnapEnum<VARIANT>::Clone(RO)");
            CHECK(IEnumVARIANT_Clone(ev, (IEnumVARIANT **)g_na) == E_POINTER,
                  "SnapEnum<VARIANT>::Clone(NOACCESS)");

            /* If there is at least one network, Next(RO/NOACCESS out) must return E_POINTER */
            IEnumVARIANT *ev2 = NULL;
            hr = IEnumVARIANT_Clone(ev, &ev2);
            CHECK(SUCCEEDED(hr) && ev2 != NULL, "SnapEnum<VARIANT>::Clone valid hr=0x%lx", (unsigned long)hr);
            if (ev2) {
                HRESULT hr_ro = IEnumVARIANT_Next(ev2, 1, (VARIANT *)g_ro, &got);
                HRESULT hr_na = IEnumVARIANT_Next(ev2, 1, (VARIANT *)g_na, &got);
                CHECK(hr_ro == E_POINTER || hr_ro == S_FALSE, "SnapEnum<VARIANT>::Next(RO out) hr=0x%lx",
                      (unsigned long)hr_ro);
                CHECK(hr_na == E_POINTER || hr_na == S_FALSE, "SnapEnum<VARIANT>::Next(NOACCESS out) hr=0x%lx",
                      (unsigned long)hr_na);
                IEnumVARIANT_Release(ev2);
            }
            IEnumVARIANT_Release(ev);
        }
        IEnumNetworks_Release(en);
    }

    INetworkListManager_Release(nlm);
}

/* ---- 2. src/shell32_ns.h (can_read / can_write across shell32_folder & shell32_pidl) ---- */
static void test_shell32_ns(void)
{
    IShellFolder *desk = NULL;
    HRESULT hr = SHGetDesktopFolder(&desk);
    CHECK(SUCCEEDED(hr) && desk != NULL, "SHGetDesktopFolder hr=0x%lx", (unsigned long)hr);
    if (!desk) return;

    CHECK(IShellFolder_EnumObjects(desk, NULL, SHCONTF_FOLDERS, (IEnumIDList **)g_ro) == E_POINTER,
          "IShellFolder::EnumObjects(RO)");
    CHECK(IShellFolder_EnumObjects(desk, NULL, SHCONTF_FOLDERS, (IEnumIDList **)g_na) == E_POINTER,
          "IShellFolder::EnumObjects(NOACCESS)");

    /* This PC folder -> IEnumIDList::Next RO/NOACCESS recovery */
    LPITEMIDLIST comp = NULL;
    hr = SHGetKnownFolderIDList(&FOLDERID_ComputerFolder, 0, NULL, &comp);
    CHECK(SUCCEEDED(hr) && comp != NULL, "SHGetKnownFolderIDList ComputerFolder hr=0x%lx", (unsigned long)hr);
    if (comp) {
        IShellFolder *pc = NULL;
        hr = SHBindToObject(NULL, comp, NULL, &IID_IShellFolder, (void **)&pc);
        CHECK(SUCCEEDED(hr) && pc != NULL, "SHBindToObject ComputerFolder hr=0x%lx", (unsigned long)hr);
        if (pc) {
            IEnumIDList *el = NULL;
            hr = IShellFolder_EnumObjects(pc, NULL, SHCONTF_FOLDERS, &el);
            CHECK(SUCCEEDED(hr) && el != NULL, "PC EnumObjects hr=0x%lx", (unsigned long)hr);
            if (el) {
                LPITEMIDLIST item = NULL;
                ULONG got = 0;
                CHECK(IEnumIDList_Next(el, 1, (LPITEMIDLIST *)g_ro, &got) == E_POINTER,
                      "IEnumIDList::Next(RO out)");
                CHECK(IEnumIDList_Next(el, 1, (LPITEMIDLIST *)g_na, &got) == E_POINTER,
                      "IEnumIDList::Next(NOACCESS out)");
                CHECK(IEnumIDList_Next(el, 1, &item, (ULONG *)g_ro) == E_POINTER,
                      "IEnumIDList::Next(RO fetched)");
                CHECK(IEnumIDList_Next(el, 1, &item, (ULONG *)g_na) == E_POINTER,
                      "IEnumIDList::Next(NOACCESS fetched)");

                /* Valid Next still works after fault recovery */
                got = 0;
                hr = IEnumIDList_Next(el, 1, &item, &got);
                CHECK(hr == S_OK && got == 1 && item != NULL, "IEnumIDList::Next valid hr=0x%lx", (unsigned long)hr);
                if (item) {
                    STRRET sr;
                    CHECK(IShellFolder_GetDisplayNameOf(pc, (LPCITEMIDLIST)g_na, SHGDN_FORPARSING, &sr) != S_OK,
                          "GetDisplayNameOf(NOACCESS pidl)");
                    CHECK(IShellFolder_GetDisplayNameOf(pc, item, SHGDN_FORPARSING, (STRRET *)g_ro) == E_INVALIDARG ||
                          IShellFolder_GetDisplayNameOf(pc, item, SHGDN_FORPARSING, (STRRET *)g_ro) == E_POINTER,
                          "GetDisplayNameOf(RO STRRET)");
                    CHECK(IShellFolder_GetDisplayNameOf(pc, item, SHGDN_FORPARSING, &sr) == S_OK,
                          "GetDisplayNameOf valid");
                    ILFree(item);
                }
                IEnumIDList_Release(el);
            }
            IShellFolder_Release(pc);
        }
        ILFree(comp);
    }

    WCHAR path[MAX_PATH];
    CHECK(!SHGetPathFromIDListW((LPCITEMIDLIST)g_na, path), "SHGetPathFromIDListW(NOACCESS pidl)");
    CHECK(ILGetSize((LPCITEMIDLIST)g_na) == 0, "ILGetSize(NOACCESS pidl)");

    IShellFolder_Release(desk);
}

/* ---- 3. src/webservices_internal.h (ws_take / ws_take_at / take_xml_string) ---- */
static void test_webservices_internal(void)
{
    WS_ERROR *err = NULL;
    WS_MESSAGE *msg = NULL;
    WS_HEAP *heap = NULL;
    HRESULT hr = WsCreateError(NULL, 0, &err);
    CHECK(SUCCEEDED(hr) && err != NULL, "WsCreateError hr=0x%lx", (unsigned long)hr);
    hr = WsCreateHeap(65536, 0, NULL, 0, &heap, err);
    CHECK(SUCCEEDED(hr) && heap != NULL, "WsCreateHeap hr=0x%lx", (unsigned long)hr);
    hr = WsCreateMessage(WS_ENVELOPE_VERSION_SOAP_1_2, WS_ADDRESSING_VERSION_TRANSPORT, NULL, 0, &msg, err);
    CHECK(SUCCEEDED(hr) && msg != NULL, "WsCreateMessage hr=0x%lx", (unsigned long)hr);
    if (msg) {
        hr = WsInitializeMessage(msg, WS_BLANK_MESSAGE, NULL, err);
        CHECK(SUCCEEDED(hr), "WsInitializeMessage hr=0x%lx", (unsigned long)hr);

        /* take_xml_string -> ws_take(NOACCESS) */
        hr = WsSetHeader(msg, WS_ACTION_HEADER, WS_XML_STRING_TYPE, WS_WRITE_REQUIRED_VALUE,
                         g_na, sizeof(WS_XML_STRING), err);
        CHECK(hr == E_INVALIDARG, "WsSetHeader(ACTION, NOACCESS) hr=0x%lx", (unsigned long)hr);

        WS_XML_STRING bad_xs;
        bad_xs.length = 16;
        bad_xs.bytes = (BYTE *)g_na;
        hr = WsSetHeader(msg, WS_ACTION_HEADER, WS_XML_STRING_TYPE, WS_WRITE_REQUIRED_VALUE,
                         &bad_xs, sizeof(bad_xs), err);
        CHECK(hr == E_INVALIDARG, "WsSetHeader(ACTION, NOACCESS bytes) hr=0x%lx", (unsigned long)hr);

        /* ws_take(NOACCESS endpointAddress) */
        hr = WsAddressMessage(msg, (const WS_ENDPOINT_ADDRESS *)g_na, err);
        CHECK(FAILED(hr), "WsAddressMessage(NOACCESS) hr=0x%lx", (unsigned long)hr);

        /* take_xml_string on custom header name */
        hr = WsRemoveCustomHeader(msg, (const WS_XML_STRING *)g_na, &bad_xs, err);
        CHECK(hr == E_INVALIDARG, "WsRemoveCustomHeader(NOACCESS) hr=0x%lx", (unsigned long)hr);

        /* Valid action still succeeds after fault recovery */
        WS_XML_STRING ok_xs = WS_XML_STRING_VALUE("urn:test:action");
        hr = WsSetHeader(msg, WS_ACTION_HEADER, WS_XML_STRING_TYPE, WS_WRITE_REQUIRED_VALUE,
                         &ok_xs, sizeof(ok_xs), err);
        CHECK(SUCCEEDED(hr), "WsSetHeader(ACTION, valid) hr=0x%lx", (unsigned long)hr);

        WsFreeMessage(msg);
    }

    /* ws_take_at on WS_STRUCT_DESCRIPTION::fields pointing to NOACCESS */
    WS_XML_WRITER *writer = NULL;
    hr = WsCreateWriter(NULL, 0, &writer, err);
    CHECK(SUCCEEDED(hr) && writer != NULL, "WsCreateWriter hr=0x%lx", (unsigned long)hr);
    if (writer) {
        WS_XML_WRITER_TEXT_ENCODING enc = { { WS_XML_WRITER_ENCODING_TYPE_TEXT }, WS_CHARSET_UTF8 };
        WS_XML_WRITER_BUFFER_OUTPUT out = { { WS_XML_WRITER_OUTPUT_TYPE_BUFFER } };
        hr = WsSetOutput(writer, &enc.encoding, &out.output, NULL, 0, err);
        CHECK(SUCCEEDED(hr), "WsSetOutput hr=0x%lx", (unsigned long)hr);

        WS_FIELD_DESCRIPTION *bad_fields[1] = { (WS_FIELD_DESCRIPTION *)g_na };
        WS_STRUCT_DESCRIPTION sd;
        memset(&sd, 0, sizeof(sd));
        sd.size = sizeof(int);
        sd.alignment = sizeof(int);
        sd.fields = bad_fields;
        sd.fieldCount = 1;
        int val = 42;
        hr = WsWriteType(writer, WS_ELEMENT_TYPE_MAPPING, WS_STRUCT_TYPE, &sd,
                         WS_WRITE_REQUIRED_VALUE, &val, sizeof(val), err);
        CHECK(FAILED(hr), "WsWriteType(WS_STRUCT_TYPE with NOACCESS field) hr=0x%lx", (unsigned long)hr);

        /* Valid scalar write still succeeds */
        WS_XML_STRING elem = WS_XML_STRING_VALUE("v");
        WS_XML_STRING ns = WS_XML_STRING_VALUE("");
        hr = WsWriteStartElement(writer, NULL, &elem, &ns, err);
        CHECK(SUCCEEDED(hr), "WsWriteStartElement valid hr=0x%lx", (unsigned long)hr);
        WsFreeWriter(writer);
    }

    if (heap) WsFreeHeap(heap);
    if (err) WsFreeError(err);
}

/* ---- 4. src/xaudio2_internal.h (probe_r / probe_w in VoiceImpl, SourceVoice, XAPO::Process) ---- */
typedef HRESULT (WINAPI *PFN_XAudio2Create)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
typedef HRESULT (WINAPI *PFN_CreateAudioReverb)(IUnknown **);
typedef HRESULT (WINAPI *PFN_CreateAudioVolumeMeter)(IUnknown **);

static void test_xaudio2_internal(void)
{
    HMODULE hxa = LoadLibraryA("xaudio2_9.dll");
    CHECK(hxa != NULL, "LoadLibraryA(xaudio2_9.dll)");
    if (!hxa) return;

    PFN_XAudio2Create pCreate = (PFN_XAudio2Create)GetProcAddress(hxa, "XAudio2Create");
    PFN_CreateAudioReverb pReverb = (PFN_CreateAudioReverb)GetProcAddress(hxa, "CreateAudioReverb");
    PFN_CreateAudioVolumeMeter pMeter = (PFN_CreateAudioVolumeMeter)GetProcAddress(hxa, "CreateAudioVolumeMeter");
    CHECK(pCreate && pReverb && pMeter, "XAudio2 exports present");
    if (!pCreate) { FreeLibrary(hxa); return; }

    IXAudio2 *xa = NULL;
    HRESULT hr = pCreate(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(SUCCEEDED(hr) && xa != NULL, "XAudio2Create hr=0x%lx", (unsigned long)hr);
    if (xa) {
        IXAudio2MasteringVoice *mv = NULL;
        hr = IXAudio2_CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects);
        CHECK(SUCCEEDED(hr) && mv != NULL, "CreateMasteringVoice hr=0x%lx", (unsigned long)hr);
        if (mv) {
            /* VoiceImpl::GetVolume / GetChannelVolumes / SetChannelVolumes / FilterParameters probe_r/probe_w */
            IXAudio2MasteringVoice_GetVolume(mv, (float *)g_ro);
            IXAudio2MasteringVoice_GetVolume(mv, (float *)g_na);
            IXAudio2MasteringVoice_GetChannelVolumes(mv, 2, (float *)g_ro);
            IXAudio2MasteringVoice_GetChannelVolumes(mv, 2, (float *)g_na);
            CHECK(IXAudio2MasteringVoice_SetChannelVolumes(mv, 2, (const float *)g_na, 0) == XAUDIO2_E_INVALID_CALL,
                  "MasteringVoice::SetChannelVolumes(NOACCESS)");
            CHECK(IXAudio2MasteringVoice_SetFilterParameters(mv, (const XAUDIO2_FILTER_PARAMETERS *)g_na, 0) == XAUDIO2_E_INVALID_CALL,
                  "MasteringVoice::SetFilterParameters(NOACCESS)");
            IXAudio2MasteringVoice_GetFilterParameters(mv, (XAUDIO2_FILTER_PARAMETERS *)g_ro);
            IXAudio2MasteringVoice_GetFilterParameters(mv, (XAUDIO2_FILTER_PARAMETERS *)g_na);

            float vol = -1.0f;
            IXAudio2MasteringVoice_GetVolume(mv, &vol);
            CHECK(vol == 1.0f, "MasteringVoice::GetVolume valid vol=%f", vol);

            /* SourceVoice::GetState / SubmitSourceBuffer / GetFrequencyRatio */
            WAVEFORMATEX wf;
            memset(&wf, 0, sizeof(wf));
            wf.wFormatTag = WAVE_FORMAT_PCM;
            wf.nChannels = 1;
            wf.nSamplesPerSec = 48000;
            wf.wBitsPerSample = 16;
            wf.nBlockAlign = 2;
            wf.nAvgBytesPerSec = 96000;

            IXAudio2SourceVoice *sv = NULL;
            hr = IXAudio2_CreateSourceVoice(xa, &sv, &wf, 0, XAUDIO2_DEFAULT_FREQ_RATIO, NULL, NULL, NULL);
            CHECK(SUCCEEDED(hr) && sv != NULL, "CreateSourceVoice hr=0x%lx", (unsigned long)hr);
            if (sv) {
                IXAudio2SourceVoice_GetState(sv, (XAUDIO2_VOICE_STATE *)g_ro, 0);
                IXAudio2SourceVoice_GetState(sv, (XAUDIO2_VOICE_STATE *)g_na, 0);
                IXAudio2SourceVoice_GetFrequencyRatio(sv, (float *)g_ro);
                IXAudio2SourceVoice_GetFrequencyRatio(sv, (float *)g_na);
                CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(sv, (const XAUDIO2_BUFFER *)g_na, NULL) == XAUDIO2_E_INVALID_CALL,
                      "SourceVoice::SubmitSourceBuffer(NOACCESS hdr)");

                XAUDIO2_BUFFER bad_buf;
                memset(&bad_buf, 0, sizeof(bad_buf));
                bad_buf.AudioBytes = 64;
                bad_buf.pAudioData = (const BYTE *)g_na;
                CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(sv, &bad_buf, NULL) == XAUDIO2_E_INVALID_CALL,
                      "SourceVoice::SubmitSourceBuffer(NOACCESS pAudioData)");

                XAUDIO2_VOICE_STATE st;
                st.BuffersQueued = 99;
                IXAudio2SourceVoice_GetState(sv, &st, 0);
                CHECK(st.BuffersQueued == 0, "SourceVoice::GetState valid queued=%u", st.BuffersQueued);

                IXAudio2SourceVoice_DestroyVoice(sv);
            }
            IXAudio2MasteringVoice_DestroyVoice(mv);
        }
        IXAudio2_Release(xa);
    }

    /* XAPO::Process (VolumeMeter & Reverb) probe_r / probe_w */
    IUnknown *apos[2] = { NULL, NULL };
    if (pMeter) pMeter(&apos[0]);
    if (pReverb) pReverb(&apos[1]);
    for (int i = 0; i < 2; i++) {
        CHECK(apos[i] != NULL, "create XAPO[%d]", i);
        if (!apos[i]) continue;
        IXAPO *xapo = NULL;
        hr = IUnknown_QueryInterface(apos[i], &IID_IXAPO, (void **)&xapo);
        CHECK(SUCCEEDED(hr) && xapo != NULL, "QI IXAPO[%d] hr=0x%lx", i, (unsigned long)hr);
        if (xapo) {
            WAVEFORMATEX fmt;
            memset(&fmt, 0, sizeof(fmt));
            fmt.wFormatTag = WAVE_FORMAT_IEEE_FLOAT;
            fmt.nChannels = 2;
            fmt.nSamplesPerSec = 48000;
            fmt.wBitsPerSample = 32;
            fmt.nBlockAlign = 8;
            fmt.nAvgBytesPerSec = 384000;
            XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lp = { &fmt, 256 };
            hr = IXAPO_LockForProcess(xapo, 1, &lp, 1, &lp);
            CHECK(SUCCEEDED(hr), "LockForProcess[%d] hr=0x%lx", i, (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                float in_pcm[128], out_pcm[128];
                for (int j = 0; j < 128; j++) { in_pcm[j] = 0.25f; out_pcm[j] = 0.0f; }
                XAPO_PROCESS_BUFFER_PARAMETERS pin  = { in_pcm, XAPO_BUFFER_VALID, 64 };
                XAPO_PROCESS_BUFFER_PARAMETERS pout = { out_pcm, XAPO_BUFFER_VALID, 64 };
                XAPO_PROCESS_BUFFER_PARAMETERS pin_na  = { g_na, XAPO_BUFFER_VALID, 64 };
                XAPO_PROCESS_BUFFER_PARAMETERS pout_ro = { g_ro, XAPO_BUFFER_VALID, 64 };

                /* Faulting descriptor & data pointers must recover cleanly via probe_r/probe_w */
                IXAPO_Process(xapo, 1, (const XAPO_PROCESS_BUFFER_PARAMETERS *)g_na, 1, &pout, TRUE);
                IXAPO_Process(xapo, 1, &pin, 1, (XAPO_PROCESS_BUFFER_PARAMETERS *)g_ro, TRUE);
                IXAPO_Process(xapo, 1, &pin, 1, (XAPO_PROCESS_BUFFER_PARAMETERS *)g_na, TRUE);
                IXAPO_Process(xapo, 1, &pin_na, 1, &pout, TRUE);
                IXAPO_Process(xapo, 1, &pin, 1, &pout_ro, TRUE);

                /* Valid Process still succeeds */
                out_pcm[0] = -123.0f;
                IXAPO_Process(xapo, 1, &pin, 1, &pout, TRUE);
                CHECK(out_pcm[0] != -123.0f, "XAPO[%d]::Process valid wrote output (%f)", i, out_pcm[0]);

                IXAPO_UnlockForProcess(xapo);
            }
            IXAPO_Release(xapo);
        }
        IUnknown_Release(apos[i]);
    }

    FreeLibrary(hxa);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);
    init_guard_pages();
    test_snap_enum();
    test_shell32_ns();
    test_webservices_internal();
    test_xaudio2_internal();
    if (g_ro) VirtualFree(g_ro, 0, MEM_RELEASE);
    if (g_na) VirtualFree(g_na, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_H32_COMDAT_HDR_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H32_COMDAT_HDR_1440 FAILED (%d/%d)\n", g_fail, g_checks);
    return 1;
}
