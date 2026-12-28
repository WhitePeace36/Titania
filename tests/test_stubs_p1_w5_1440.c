/*
 * Regression test for P1 Unimplemented Stubs Wave 5 (Media & DbgHelp) + S138-OPEN-6 + S139-OPEN-2/6/13:
 *  1. dshow_render.cpp : IVideoWindow::get_FullScreenMode/put_FullScreenMode (unconnected Win11 + connected toggle)
 *  2. wmvcore.cpp      : IWMProfileManager::CreateEmptyProfile (4 versions), IWMMetadataEditor Open/Close/Flush + ASF writeback
 *  3. mm_drivers.cpp   : EmulatedDMusicPort DownloadInstrument/UnloadInstrument/GetLatencyClock/SetDirectSound/GetFormat
 *  4. winmm_mci.cpp    : waveaudio MCI_SAVE/MCI_WAVE_STATUS_LEVEL/MCI_RECORD, MCI_DGV_SETAUDIO treble/bass/source
 *  5. qedit.cpp        : ISampleGrabber::GetCurrentSample (retains cloned sample after Receive with SetBufferSamples(TRUE))
 *  6. mfsinks.cpp      : IMFActivate::DetachObject on renderer activate (preserves Grabber E_NOTIMPL)
 *  7. mf_ext.cpp       : MFCreateWICDecoderProxy, MFCreateStagingSurfaceWrapper, MFWrapSocket
 *  8. dbghelp.cpp      : S138-OPEN-6 / S139-OPEN-2 parity + SymSrvStoreFile(POINTER/COMPRESS), Supplement, DiaSession, SymGetOmaps
 */
#define COBJMACROS
#define INITGUID
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <dshow.h>
#include <wmsdk.h>
#include <nserror.h>
#include <mmsystem.h>
#include <mfapi.h>
#include <mfidl.h>
#include <dbghelp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#ifndef NS_E_FILE_OPEN_FAILED
#define NS_E_FILE_OPEN_FAILED ((HRESULT)0xC00D001DL)
#endif
#ifndef NS_E_INVALID_DATA
#define NS_E_INVALID_DATA ((HRESULT)0xC00D002FL)
#endif
#ifndef VFW_E_NOT_CONNECTED
#define VFW_E_NOT_CONNECTED ((HRESULT)0x80040209L)
#endif
#ifndef SLMFLAG_VIRTUAL
#define SLMFLAG_VIRTUAL 0x1
#endif
#ifndef SLMFLAG_NO_SYMBOLS
#define SLMFLAG_NO_SYMBOLS 0x2
#endif

static void wr16_le(BYTE *p, uint16_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32_le(BYTE *p, uint32_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }
static void wr64_le(BYTE *p, uint64_t v) { wr32_le(p, (uint32_t)v); wr32_le(p + 4, (uint32_t)(v >> 32)); }

/* ================================================================== 1. dshow_render: IVideoWindow FullScreenMode */

static const GUID kMEDIASUBTYPE_RGB32 = { 0xe436eb7e, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kMEDIATYPE_Video    = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kFORMAT_VideoInfo   = { 0x05589f80, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
static const GUID kCLSID_SampleGrabber = { 0xc1f400a0, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };
static const GUID kIID_ISampleGrabber  = { 0x6b652fff, 0x11fe, 0x4fce, { 0x92, 0xad, 0x02, 0x66, 0xb5, 0xd7, 0xc7, 0x8f } };

typedef struct {
    RECT rcSource, rcTarget;
    DWORD dwBitRate, dwBitErrorRate;
    LONGLONG AvgTimePerFrame;
    BITMAPINFOHEADER bmiHeader;
} MY_VIH;

typedef struct {
    IPin iface;
    LONG ref;
    IPin *peer;
} DummyOutPin;

static HRESULT WINAPI dpin_QI(IPin *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPin)) {
        *ppv = This;
        IPin_AddRef(This);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dpin_AddRef(IPin *This) { return (ULONG)InterlockedIncrement(&((DummyOutPin *)This)->ref); }
static ULONG WINAPI dpin_Release(IPin *This) { return (ULONG)InterlockedDecrement(&((DummyOutPin *)This)->ref); }
static HRESULT WINAPI dpin_Connect(IPin *This, IPin *p, const AM_MEDIA_TYPE *mt) { (void)This; (void)p; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI dpin_ReceiveConnection(IPin *This, IPin *p, const AM_MEDIA_TYPE *mt) { (void)This; (void)p; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI dpin_Disconnect(IPin *This) { ((DummyOutPin *)This)->peer = NULL; return S_OK; }
static HRESULT WINAPI dpin_ConnectedTo(IPin *This, IPin **p)
{
    DummyOutPin *d = (DummyOutPin *)This;
    if (!p) return E_POINTER;
    *p = d->peer;
    if (d->peer) { IPin_AddRef(d->peer); return S_OK; }
    return VFW_E_NOT_CONNECTED;
}
static HRESULT WINAPI dpin_ConnectionMediaType(IPin *This, AM_MEDIA_TYPE *mt) { (void)This; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI dpin_QueryPinInfo(IPin *This, PIN_INFO *info)
{
    (void)This;
    memset(info, 0, sizeof(*info));
    info->dir = PINDIR_OUTPUT;
    wcscpy(info->achName, L"Out");
    return S_OK;
}
static HRESULT WINAPI dpin_QueryDirection(IPin *This, PIN_DIRECTION *dir) { (void)This; *dir = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI dpin_QueryId(IPin *This, LPWSTR *id) { (void)This; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dpin_QueryAccept(IPin *This, const AM_MEDIA_TYPE *mt) { (void)This; (void)mt; return S_OK; }
static HRESULT WINAPI dpin_EnumMediaTypes(IPin *This, IEnumMediaTypes **e) { (void)This; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dpin_QueryInternalConnections(IPin *This, IPin **p, ULONG *n) { (void)This; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI dpin_EndOfStream(IPin *This) { (void)This; return S_OK; }
static HRESULT WINAPI dpin_BeginFlush(IPin *This) { (void)This; return S_OK; }
static HRESULT WINAPI dpin_EndFlush(IPin *This) { (void)This; return S_OK; }
static HRESULT WINAPI dpin_NewSegment(IPin *This, REFERENCE_TIME s, REFERENCE_TIME e, double r) { (void)This; (void)s; (void)e; (void)r; return S_OK; }

static IPinVtbl g_dpin_vtbl = {
    dpin_QI, dpin_AddRef, dpin_Release, dpin_Connect, dpin_ReceiveConnection,
    dpin_Disconnect, dpin_ConnectedTo, dpin_ConnectionMediaType, dpin_QueryPinInfo,
    dpin_QueryDirection, dpin_QueryId, dpin_QueryAccept, dpin_EnumMediaTypes,
    dpin_QueryInternalConnections, dpin_EndOfStream, dpin_BeginFlush, dpin_EndFlush, dpin_NewSegment
};

static void test_dshow_fullscreen(void)
{
    static const CLSID clsids[3] = {
        { 0x70e102b0, 0x5556, 0x11ce, { 0x97, 0xc0, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } }, /* VideoRenderer */
        { 0xb87beb7b, 0x8d29, 0x423f, { 0xae, 0x4d, 0x65, 0x82, 0xc1, 0x01, 0x75, 0xac } }, /* VMR7 */
        { 0x51b4abf3, 0x748f, 0x4e3b, { 0xa2, 0x76, 0xc8, 0x28, 0x33, 0x0e, 0x92, 0x6a } }  /* VMR9 */
    };
    for (int i = 0; i < 3; i++) {
        IBaseFilter *f = NULL;
        HRESULT hr = CoCreateInstance(&clsids[i], NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&f);
        CHECK(hr == S_OK && f != NULL, "CoCreateInstance renderer %d hr=0x%lx", i, (unsigned long)hr);
        if (!f) continue;
        IVideoWindow *vw = NULL;
        hr = IBaseFilter_QueryInterface(f, &IID_IVideoWindow, (void **)&vw);
        CHECK(hr == S_OK && vw != NULL, "QI IVideoWindow %d hr=0x%lx", i, (unsigned long)hr);
        if (vw) {
            LONG v = 99;
            CHECK(IVideoWindow_get_FullScreenMode(vw, NULL) == VFW_E_NOT_CONNECTED,
                  "unconnected renderer %d get_FullScreenMode(NULL)", i);
            CHECK(IVideoWindow_get_FullScreenMode(vw, &v) == VFW_E_NOT_CONNECTED && v == 99,
                  "unconnected renderer %d get_FullScreenMode(&v) v=%ld", i, (long)v);
            CHECK(IVideoWindow_put_FullScreenMode(vw, 0) == E_NOTIMPL,
                  "unconnected renderer %d put_FullScreenMode(0)", i);
            CHECK(IVideoWindow_put_FullScreenMode(vw, -1) == E_NOTIMPL,
                  "unconnected renderer %d put_FullScreenMode(-1)", i);

            if (i == 0) {
                /* Connect VR input pin and test connected fullscreen toggle */
                IEnumPins *ep = NULL;
                IPin *inpin = NULL;
                if (SUCCEEDED(IBaseFilter_EnumPins(f, &ep)) && ep) {
                    IEnumPins_Next(ep, 1, &inpin, NULL);
                    IEnumPins_Release(ep);
                }
                CHECK(inpin != NULL, "VR input pin");
                if (inpin) {
                    DummyOutPin dpin = { { &g_dpin_vtbl }, 1, inpin };
                    MY_VIH vih;
                    memset(&vih, 0, sizeof(vih));
                    vih.rcSource.right = vih.rcTarget.right = 64;
                    vih.rcSource.bottom = vih.rcTarget.bottom = 48;
                    vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                    vih.bmiHeader.biWidth = 64;
                    vih.bmiHeader.biHeight = 48;
                    vih.bmiHeader.biPlanes = 1;
                    vih.bmiHeader.biBitCount = 32;
                    vih.bmiHeader.biSizeImage = 64 * 48 * 4;
                    AM_MEDIA_TYPE mt;
                    memset(&mt, 0, sizeof(mt));
                    mt.majortype = kMEDIATYPE_Video;
                    mt.subtype = kMEDIASUBTYPE_RGB32;
                    mt.bFixedSizeSamples = TRUE;
                    mt.lSampleSize = 64 * 48 * 4;
                    mt.formattype = kFORMAT_VideoInfo;
                    mt.cbFormat = sizeof(vih);
                    mt.pbFormat = (BYTE *)&vih;
                    hr = IPin_ReceiveConnection(inpin, &dpin.iface, &mt);
                    CHECK(hr == S_OK, "VR ReceiveConnection hr=0x%lx", (unsigned long)hr);
                    if (SUCCEEDED(hr)) {
                        v = 99;
                        CHECK(IVideoWindow_get_FullScreenMode(vw, NULL) == E_POINTER, "connected get_FullScreenMode(NULL)");
                        CHECK(IVideoWindow_get_FullScreenMode(vw, &v) == S_OK && v == OAFALSE,
                              "connected initial get_FullScreenMode v=%ld", (long)v);
                        /* Win11 26100 (Wave F9 / #39b): standalone VideoRenderer put_FullScreenMode -> E_NOTIMPL */
                        CHECK(IVideoWindow_put_FullScreenMode(vw, 7) == E_NOTIMPL, "connected put_FullScreenMode(7) -> E_NOTIMPL");
                        CHECK(IVideoWindow_put_FullScreenMode(vw, OATRUE) == E_NOTIMPL, "connected put_FullScreenMode(OATRUE) -> E_NOTIMPL");
                        CHECK(IVideoWindow_put_FullScreenMode(vw, OAFALSE) == E_NOTIMPL, "connected put_FullScreenMode(OAFALSE) -> E_NOTIMPL");
                        CHECK(IVideoWindow_get_FullScreenMode(vw, &v) == S_OK && v == OAFALSE,
                              "connected get_FullScreenMode stays OAFALSE v=%ld", (long)v);
                        IPin_Disconnect(inpin);
                    }
                    IPin_Release(inpin);
                }
            }
            IVideoWindow_Release(vw);
        }
        IBaseFilter_Release(f);
    }
}

/* ================================================================== 2. wmvcore: CreateEmptyProfile & MetadataEditor::Flush */

static BOOL write_minimal_asf(const WCHAR *path, const WCHAR *title, const BYTE *payload, DWORD payload_len)
{
    /* ASF GUIDs */
    static const BYTE g_hdr[16]     = { 0x30,0x26,0xB2,0x75,0x8E,0x66,0xCF,0x11,0xA6,0xD9,0x00,0xAA,0x00,0x62,0xCE,0x6C };
    static const BYTE g_fprop[16]   = { 0xA1,0xDC,0xAB,0x8C,0x47,0xA9,0xCF,0x11,0x8E,0xE4,0x00,0xC0,0x0C,0x20,0x53,0x65 };
    static const BYTE g_cdesc[16]   = { 0x33,0x26,0xB2,0x75,0x8E,0x66,0xCF,0x11,0xA6,0xD9,0x00,0xAA,0x00,0x62,0xCE,0x6C };
    static const BYTE g_data[16]    = { 0x36,0x26,0xB2,0x75,0x8E,0x66,0xCF,0x11,0xA6,0xD9,0x00,0xAA,0x00,0x62,0xCE,0x6C };

    DWORD title_bytes = (DWORD)((wcslen(title) + 1) * sizeof(WCHAR));
    DWORD fprop_sz = 104;
    DWORD cdesc_sz = 24 + 10 + title_bytes;
    DWORD hdr_sz = 30 + fprop_sz + cdesc_sz;
    DWORD data_sz = 50 + payload_len;
    DWORD total_sz = hdr_sz + data_sz;

    BYTE *buf = (BYTE *)calloc(1, total_sz);
    if (!buf) return FALSE;
    BYTE *p = buf;
    /* Header Object (30 bytes) */
    memcpy(p, g_hdr, 16); wr64_le(p + 16, hdr_sz); wr32_le(p + 24, 2); p[28] = 1; p[29] = 2;
    p += 30;
    /* File Properties Object (104 bytes) */
    memcpy(p, g_fprop, 16); wr64_le(p + 16, fprop_sz);
    wr64_le(p + 40, total_sz);     /* File Size */
    wr64_le(p + 64, 10000000ULL);  /* Play Duration (1s) */
    wr32_le(p + 92, 1024);         /* Min Data Packet Size */
    wr32_le(p + 96, 1024);         /* Max Data Packet Size */
    wr32_le(p + 100, 64000);       /* Max Bitrate */
    p += fprop_sz;
    /* Content Description Object */
    memcpy(p, g_cdesc, 16); wr64_le(p + 16, cdesc_sz);
    wr16_le(p + 24, (uint16_t)title_bytes);
    memcpy(p + 34, title, title_bytes);
    p += cdesc_sz;
    /* Data Object (50 byte header + payload) */
    memcpy(p, g_data, 16); wr64_le(p + 16, data_sz);
    wr64_le(p + 40, 1); /* Total Data Packets */
    p[48] = 1; p[49] = 1;
    memcpy(p + 50, payload, payload_len);

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) { free(buf); return FALSE; }
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, buf, total_sz, &wr, NULL) && wr == total_sz;
    CloseHandle(hf);
    free(buf);
    return ok;
}

static void test_wmvcore(void)
{
    HMODULE hm = LoadLibraryW(L"wmvcore.dll");
    CHECK(hm != NULL, "load wmvcore.dll");
    if (!hm) return;
    typedef HRESULT (WINAPI *fn_PM)(IWMProfileManager **);
    typedef HRESULT (WINAPI *fn_Ed)(IWMMetadataEditor **);
    fn_PM pPM = (fn_PM)GetProcAddress(hm, "WMCreateProfileManager");
    fn_Ed pEd = (fn_Ed)GetProcAddress(hm, "WMCreateEditor");
    CHECK(pPM && pEd, "wmvcore exports");
    if (!pPM || !pEd) { FreeLibrary(hm); return; }

    /* CreateEmptyProfile for all 4 versions + bad/NULL */
    IWMProfileManager *pm = NULL;
    CHECK(pPM(&pm) == S_OK && pm != NULL, "WMCreateProfileManager");
    if (pm) {
        static const WMT_VERSION vers[4] = { WMT_VER_4_0, WMT_VER_7_0, WMT_VER_8_0, WMT_VER_9_0 };
        for (int i = 0; i < 4; i++) {
            IWMProfile *prof = NULL;
            HRESULT hr = IWMProfileManager_CreateEmptyProfile(pm, vers[i], &prof);
            CHECK(hr == S_OK && prof != NULL, "CreateEmptyProfile ver=0x%x hr=0x%lx", (unsigned)vers[i], (unsigned long)hr);
            if (prof) {
                WMT_VERSION gotv = 0;
                CHECK(IWMProfile_GetVersion(prof, &gotv) == S_OK && gotv == vers[i],
                      "IWMProfile::GetVersion got=0x%x want=0x%x", (unsigned)gotv, (unsigned)vers[i]);
                IWMProfile_Release(prof);
            }
        }
        IWMProfile *badp = (IWMProfile *)(uintptr_t)0xdeadbeef;
        CHECK(IWMProfileManager_CreateEmptyProfile(pm, (WMT_VERSION)0x12345, &badp) == E_INVALIDARG && badp == NULL,
              "CreateEmptyProfile bad version");
        CHECK(IWMProfileManager_CreateEmptyProfile(pm, WMT_VER_9_0, NULL) == E_INVALIDARG,
              "CreateEmptyProfile NULL out");
        IWMProfileManager_Release(pm);
    }

    /* IWMMetadataEditor Win11 26100 HRESULTs + Flush round-trip */
    WCHAR tmpdir[MAX_PATH], asf_path[MAX_PATH], nonasf_path[MAX_PATH], miss_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(asf_path, MAX_PATH, L"%ls\\p1w5_meta_%lu.asf", tmpdir, GetCurrentProcessId());
    swprintf(nonasf_path, MAX_PATH, L"%ls\\p1w5_nonasf_%lu.txt", tmpdir, GetCurrentProcessId());
    swprintf(miss_path, MAX_PATH, L"%ls\\p1w5_missing_%lu.asf", tmpdir, GetCurrentProcessId());
    DeleteFileW(miss_path);

    HANDLE hn = CreateFileW(nonasf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hn != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hn, "not an asf file at all", 22, &wr, NULL);
        CloseHandle(hn);
    }

    static const BYTE kPayload[64] = {
        0xDE,0xAD,0xBE,0xEF,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,
        0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,0x10,
        0xFE,0xDC,0xBA,0x98,0x76,0x54,0x32,0x10,0xAA,0x55,0xAA,0x55,0xCC,0x33,0xCC,0x33,
        0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4A,0x4B,0x4C,0x4D,0x4E,0x4F,0x50,0x51
    };
    CHECK(write_minimal_asf(asf_path, L"Original Title", kPayload, sizeof(kPayload)), "write minimal ASF");

    IWMMetadataEditor *ed = NULL;
    CHECK(pEd(&ed) == S_OK && ed != NULL, "WMCreateEditor");
    if (ed) {
        CHECK(IWMMetadataEditor_Open(ed, NULL) == E_POINTER, "Editor::Open(NULL) -> E_POINTER");
        CHECK(IWMMetadataEditor_Flush(ed) == S_OK, "Editor::Flush before open -> S_OK");
        CHECK(IWMMetadataEditor_Close(ed) == S_OK, "Editor::Close before open -> S_OK");
        CHECK(IWMMetadataEditor_Open(ed, miss_path) == NS_E_FILE_OPEN_FAILED,
              "Editor::Open(missing) -> 0xC00D001D");
        CHECK(IWMMetadataEditor_Open(ed, nonasf_path) == (HRESULT)0xC00D0026L,
              "Editor::Open(non-ASF) -> NS_E_UNRECOGNIZED_STREAM_TYPE (0xC00D0026)");

        HRESULT hr = IWMMetadataEditor_Open(ed, asf_path);
        CHECK(hr == S_OK, "Editor::Open(asf) hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            IWMHeaderInfo3 *hi = NULL;
            CHECK(IWMMetadataEditor_QueryInterface(ed, &IID_IWMHeaderInfo3, (void **)&hi) == S_OK && hi != NULL,
                  "QI IWMHeaderInfo3");
            if (hi) {
                WCHAR val[128] = {0};
                WORD stream = 0, len = sizeof(val);
                WMT_ATTR_DATATYPE dt = 0;
                CHECK(IWMHeaderInfo3_GetAttributeByName(hi, &stream, L"Title", &dt, (BYTE *)val, &len) == S_OK &&
                      wcscmp(val, L"Original Title") == 0, "initial Title");
                const WCHAR *new_title = L"Updated Title P1W5";
                const WCHAR *new_author = L"Titania Author";
                const WCHAR *new_genre = L"Synthwave";
                DWORD track = 7;
                CHECK(IWMHeaderInfo3_SetAttribute(hi, 0, L"Title", WMT_TYPE_STRING,
                      (const BYTE *)new_title, (WORD)((wcslen(new_title) + 1) * sizeof(WCHAR))) == S_OK, "SetAttribute Title");
                CHECK(IWMHeaderInfo3_SetAttribute(hi, 0, L"Author", WMT_TYPE_STRING,
                      (const BYTE *)new_author, (WORD)((wcslen(new_author) + 1) * sizeof(WCHAR))) == S_OK, "SetAttribute Author");
                CHECK(IWMHeaderInfo3_SetAttribute(hi, 0, L"WM/Genre", WMT_TYPE_STRING,
                      (const BYTE *)new_genre, (WORD)((wcslen(new_genre) + 1) * sizeof(WCHAR))) == S_OK, "SetAttribute WM/Genre");
                CHECK(IWMHeaderInfo3_SetAttribute(hi, 0, L"WM/TrackNumber", WMT_TYPE_DWORD,
                      (const BYTE *)&track, sizeof(track)) == S_OK, "SetAttribute WM/TrackNumber");
                IWMHeaderInfo3_Release(hi);
            }
            CHECK(IWMMetadataEditor_Flush(ed) == S_OK, "Editor::Flush() after edits");
            CHECK(IWMMetadataEditor_Close(ed) == S_OK, "Editor::Close()");
        }
        IWMMetadataEditor_Release(ed);
    }

    /* Re-open and verify persisted tags + intact Data Object payload */
    ed = NULL;
    if (SUCCEEDED(pEd(&ed)) && ed) {
        HRESULT hr = IWMMetadataEditor_Open(ed, asf_path);
        CHECK(hr == S_OK, "re-open flushed ASF hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            IWMHeaderInfo3 *hi = NULL;
            if (SUCCEEDED(IWMMetadataEditor_QueryInterface(ed, &IID_IWMHeaderInfo3, (void **)&hi)) && hi) {
                WCHAR val[128] = {0};
                WORD stream = 0, len = sizeof(val);
                WMT_ATTR_DATATYPE dt = 0;
                CHECK(IWMHeaderInfo3_GetAttributeByName(hi, &stream, L"Title", &dt, (BYTE *)val, &len) == S_OK &&
                      wcscmp(val, L"Updated Title P1W5") == 0, "persisted Title");
                len = sizeof(val);
                CHECK(IWMHeaderInfo3_GetAttributeByName(hi, &stream, L"Author", &dt, (BYTE *)val, &len) == S_OK &&
                      wcscmp(val, L"Titania Author") == 0, "persisted Author");
                len = sizeof(val);
                CHECK(IWMHeaderInfo3_GetAttributeByName(hi, &stream, L"WM/Genre", &dt, (BYTE *)val, &len) == S_OK &&
                      wcscmp(val, L"Synthwave") == 0, "persisted WM/Genre");
                DWORD tr = 0;
                len = sizeof(tr);
                CHECK(IWMHeaderInfo3_GetAttributeByName(hi, &stream, L"WM/TrackNumber", &dt, (BYTE *)&tr, &len) == S_OK &&
                      tr == 7, "persisted WM/TrackNumber=%lu", (unsigned long)tr);
                IWMHeaderInfo3_Release(hi);
            }
            IWMMetadataEditor_Close(ed);
        }
        IWMMetadataEditor_Release(ed);
    }

    /* Verify Data Object payload at end of flushed ASF is 100% intact */
    HANDLE hf = CreateFileW(asf_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD fsz = GetFileSize(hf, NULL);
        BYTE *fbuf = (BYTE *)malloc(fsz > 0 ? fsz : 1);
        DWORD got = 0;
        if (fbuf && ReadFile(hf, fbuf, fsz, &got, NULL) && got >= sizeof(kPayload)) {
            CHECK(memcmp(fbuf + got - sizeof(kPayload), kPayload, sizeof(kPayload)) == 0,
                  "flushed ASF Data Object payload intact (fsz=%lu)", (unsigned long)got);
        }
        free(fbuf);
        CloseHandle(hf);
    }

    DeleteFileW(asf_path);
    DeleteFileW(nonasf_path);
    FreeLibrary(hm);
}

/* ================================================================== 3. mm_drivers: EmulatedDMusicPort */

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *PlayBuffer)(void *, void *);
    HRESULT (WINAPI *SetReadNotificationHandle)(void *, HANDLE);
    HRESULT (WINAPI *Read)(void *, void *);
    HRESULT (WINAPI *DownloadInstrument)(void *, void *, void **, void *, DWORD);
    HRESULT (WINAPI *UnloadInstrument)(void *, void *);
    HRESULT (WINAPI *GetLatencyClock)(void *, IReferenceClock **);
    HRESULT (WINAPI *GetRunningStats)(void *, void *);
    HRESULT (WINAPI *Compact)(void *);
    HRESULT (WINAPI *GetCaps)(void *, void *);
    HRESULT (WINAPI *DeviceIoControl)(void *, DWORD, void *, DWORD, void *, DWORD, DWORD *, void *);
    HRESULT (WINAPI *SetNumChannelGroups)(void *, DWORD);
    HRESULT (WINAPI *GetNumChannelGroups)(void *, DWORD *);
    HRESULT (WINAPI *Activate)(void *, BOOL);
    HRESULT (WINAPI *SetChannelPriority)(void *, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *GetChannelPriority)(void *, DWORD, DWORD, DWORD *);
    HRESULT (WINAPI *SetDirectSound)(void *, void *, void *);
    HRESULT (WINAPI *GetFormat)(void *, WAVEFORMATEX *, DWORD *, DWORD *);
} MyDMPortVtbl;
typedef struct { const MyDMPortVtbl *v; } MyDMPort;

static void test_mm_drivers(void)
{
    HMODULE hm = LoadLibraryW(L"dmusic32.dll");
    CHECK(hm != NULL, "load dmusic32.dll");
    if (!hm) return;
    typedef HRESULT (WINAPI *fn_CreatePort)(void *, void *, void **);
    fn_CreatePort pCreate = (fn_CreatePort)GetProcAddress(hm, "CreateCDirectMusicEmulatePort");
    CHECK(pCreate != NULL, "CreateCDirectMusicEmulatePort export");
    if (!pCreate) { FreeLibrary(hm); return; }

    DWORD desc[16] = { sizeof(desc) };
    MyDMPort *port = NULL;
    CHECK(pCreate(desc, NULL, (void **)&port) == S_OK && port != NULL, "CreateCDirectMusicEmulatePort");
    if (port) {
        IReferenceClock *clk = NULL;
        HRESULT hr = port->v->GetLatencyClock(port, &clk);
        CHECK(hr == S_OK && clk != NULL, "EmulatedDMusicPort::GetLatencyClock hr=0x%lx", (unsigned long)hr);
        if (clk) {
            REFERENCE_TIME rt = 0;
            CHECK(IReferenceClock_GetTime(clk, &rt) == S_OK && rt > 0, "LatencyClock::GetTime rt=%lld", (long long)rt);
            IReferenceClock_Release(clk);
        }
        DWORD fsz = 0, bsz = 0;
        CHECK(port->v->GetFormat(port, NULL, &fsz, &bsz) == S_OK && fsz >= sizeof(WAVEFORMATEX) && bsz > 0,
              "EmulatedDMusicPort::GetFormat size query fsz=%lu bsz=%lu", (unsigned long)fsz, (unsigned long)bsz);
        WAVEFORMATEX wfx;
        memset(&wfx, 0, sizeof(wfx));
        CHECK(port->v->GetFormat(port, &wfx, &fsz, &bsz) == S_OK && wfx.wFormatTag == WAVE_FORMAT_PCM && wfx.nSamplesPerSec > 0,
              "EmulatedDMusicPort::GetFormat data");
        CHECK(port->v->SetDirectSound(port, NULL, NULL) == S_OK, "EmulatedDMusicPort::SetDirectSound(NULL,NULL)");

        /* DownloadInstrument / UnloadInstrument */
        int dummy_inst = 42;
        void *down = NULL;
        CHECK(port->v->DownloadInstrument(port, &dummy_inst, &down, NULL, 0) == S_OK && down != NULL,
              "EmulatedDMusicPort::DownloadInstrument");
        if (down) {
            CHECK(port->v->UnloadInstrument(port, down) == S_OK, "EmulatedDMusicPort::UnloadInstrument");
            CHECK(port->v->UnloadInstrument(port, down) == (HRESULT)0x88781131L,
                  "EmulatedDMusicPort::UnloadInstrument twice -> DMUS_E_NOT_DOWNLOADED_TO_PORT");
            ((IUnknown *)down)->lpVtbl->Release((IUnknown *)down);
        }
        port->v->Release(port);
    }
    FreeLibrary(hm);
}

/* ================================================================== 4. winmm_mci: waveaudio save/level + DGV setaudio */

static void test_winmm_mci(void)
{
    char ret[256], cmd[512], tmpdir[MAX_PATH], wav1[MAX_PATH], wav2[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(wav1, sizeof(wav1), "%s\\p1w5_mci1_%lu.wav", tmpdir, GetCurrentProcessId());
    snprintf(wav2, sizeof(wav2), "%s\\p1w5_mci2_%lu.wav", tmpdir, GetCurrentProcessId());
    DeleteFileA(wav1);
    DeleteFileA(wav2);

    /* Open new waveaudio, query level, save empty WAV */
    MCIERROR e = mciSendStringA("open new type waveaudio alias p1w5rec", ret, sizeof(ret), NULL);
    CHECK(e == 0, "mci open new waveaudio err=%lu", (unsigned long)e);
    if (e == 0) {
        ret[0] = 0;
        e = mciSendStringA("status p1w5rec level", ret, sizeof(ret), NULL);
        if (waveInGetNumDevs() == 0) {
            CHECK(e == MCIERR_WAVE_INPUTSUNSUITABLE, "mci status level no-mic -> 328 (got %lu)", (unsigned long)e);
        } else {
            CHECK(e == 0 && ret[0] != 0, "mci status level err=%lu ret=%s", (unsigned long)e, ret);
        }

        snprintf(cmd, sizeof(cmd), "save p1w5rec \"%s\"", wav1);
        e = mciSendStringA(cmd, ret, sizeof(ret), NULL);
        CHECK(e == 0, "mci save new waveaudio err=%lu", (unsigned long)e);
        if (e == 0) {
            HANDLE hf = CreateFileA(wav1, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "saved wav1 exists");
            if (hf != INVALID_HANDLE_VALUE) {
                BYTE hdr[44] = {0};
                DWORD got = 0;
                CHECK(ReadFile(hf, hdr, sizeof(hdr), &got, NULL) && got == 44 &&
                      memcmp(hdr, "RIFF", 4) == 0 && memcmp(hdr + 8, "WAVEfmt ", 8) == 0 &&
                      memcmp(hdr + 36, "data", 4) == 0, "saved wav1 valid RIFF/WAV header");
                CloseHandle(hf);
            }
        }
        mciSendStringA("close p1w5rec", NULL, 0, NULL);
    }

    /* Write a WAV with known PCM samples, open via MCI, save to wav2, verify PCM preserved */
    {
        BYTE raw[44 + 32];
        memset(raw, 0, sizeof(raw));
        memcpy(raw, "RIFF", 4); wr32_le(raw + 4, 36 + 32);
        memcpy(raw + 8, "WAVEfmt ", 8); wr32_le(raw + 16, 16);
        wr16_le(raw + 20, 1); wr16_le(raw + 22, 1); wr32_le(raw + 24, 8000);
        wr32_le(raw + 28, 16000); wr16_le(raw + 32, 2); wr16_le(raw + 34, 16);
        memcpy(raw + 36, "data", 4); wr32_le(raw + 40, 32);
        for (int i = 0; i < 32; i++) raw[44 + i] = (BYTE)(i * 7 + 1);
        HANDLE hf = CreateFileA(wav1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD wr = 0;
        if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, raw, sizeof(raw), &wr, NULL); CloseHandle(hf); }

        snprintf(cmd, sizeof(cmd), "open \"%s\" type waveaudio alias p1w5w", wav1);
        e = mciSendStringA(cmd, ret, sizeof(ret), NULL);
        CHECK(e == 0, "mci open existing wav err=%lu", (unsigned long)e);
        if (e == 0) {
            snprintf(cmd, sizeof(cmd), "save p1w5w \"%s\"", wav2);
            e = mciSendStringA(cmd, ret, sizeof(ret), NULL);
            CHECK(e == 0, "mci save existing wav err=%lu", (unsigned long)e);
            mciSendStringA("close p1w5w", NULL, 0, NULL);
            HANDLE h2 = CreateFileA(wav2, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            if (h2 != INVALID_HANDLE_VALUE) {
                BYTE out[128] = {0};
                DWORD got = 0;
                CHECK(ReadFile(h2, out, sizeof(out), &got, NULL) && got == sizeof(raw) &&
                      memcmp(out + 44, raw + 44, 32) == 0, "saved wav2 PCM matches");
                CloseHandle(h2);
            }
        }
    }

    /* MCI_DGV_SETAUDIO treble/bass/source */
    snprintf(cmd, sizeof(cmd), "open \"%s\" type mpegvideo alias p1w5dgv", wav1);
    e = mciSendStringA(cmd, ret, sizeof(ret), NULL);
    CHECK(e == 0, "mci open mpegvideo err=%lu", (unsigned long)e);
    if (e == 0) {
        CHECK(mciSendStringA("setaudio p1w5dgv treble to 600", ret, sizeof(ret), NULL) == 0, "setaudio treble");
        CHECK(mciSendStringA("status p1w5dgv treble", ret, sizeof(ret), NULL) == 0 && strcmp(ret, "600") == 0, "status treble=%s", ret);
        CHECK(mciSendStringA("setaudio p1w5dgv bass to 400", ret, sizeof(ret), NULL) == 0, "setaudio bass");
        CHECK(mciSendStringA("status p1w5dgv bass", ret, sizeof(ret), NULL) == 0 && strcmp(ret, "400") == 0, "status bass=%s", ret);
        CHECK(mciSendStringA("setaudio p1w5dgv source to left", ret, sizeof(ret), NULL) == 0, "setaudio source left");
        CHECK(mciSendStringA("status p1w5dgv audio source", ret, sizeof(ret), NULL) == 0 && strcmp(ret, "16385") == 0, "status audio source=%s", ret);
        CHECK(mciSendStringA("setaudio p1w5dgv source to stereo", ret, sizeof(ret), NULL) == 0, "setaudio source stereo");
        CHECK(mciSendStringA("status p1w5dgv audio source", ret, sizeof(ret), NULL) == 0 && strcmp(ret, "16384") == 0, "status audio source stereo=%s", ret);
        CHECK(mciSendStringA("setaudio p1w5dgv stream to 2", ret, sizeof(ret), NULL) == 0, "setaudio stream");
        CHECK(mciSendStringA("status p1w5dgv audio stream", ret, sizeof(ret), NULL) == 0 && strcmp(ret, "2") == 0, "status audio stream=%s", ret);
        mciSendStringA("close p1w5dgv", NULL, 0, NULL);
    }

    DeleteFileA(wav1);
    DeleteFileA(wav2);
}

/* ================================================================== 5. qedit: ISampleGrabber::GetCurrentSample */

typedef struct T_ISampleGrabber T_ISampleGrabber;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ISampleGrabber *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ISampleGrabber *);
    ULONG   (WINAPI *Release)(T_ISampleGrabber *);
    HRESULT (WINAPI *SetOneShot)(T_ISampleGrabber *, BOOL);
    HRESULT (WINAPI *SetMediaType)(T_ISampleGrabber *, const AM_MEDIA_TYPE *);
    HRESULT (WINAPI *GetConnectedMediaType)(T_ISampleGrabber *, AM_MEDIA_TYPE *);
    HRESULT (WINAPI *SetBufferSamples)(T_ISampleGrabber *, BOOL);
    HRESULT (WINAPI *GetCurrentBuffer)(T_ISampleGrabber *, LONG *, LONG *);
    HRESULT (WINAPI *GetCurrentSample)(T_ISampleGrabber *, IMediaSample **);
    HRESULT (WINAPI *SetCallback)(T_ISampleGrabber *, void *, LONG);
} T_ISampleGrabberVtbl;
struct T_ISampleGrabber { const T_ISampleGrabberVtbl *v; };

typedef struct {
    IMediaSample iface;
    LONG ref;
    BYTE data[16];
    LONG actual;
    REFERENCE_TIME t0, t1;
    BOOL sync;
} FakeSample;

static HRESULT WINAPI fs_QI(IMediaSample *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMediaSample)) {
        *ppv = This; IMediaSample_AddRef(This); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fs_AddRef(IMediaSample *This) { return (ULONG)InterlockedIncrement(&((FakeSample *)This)->ref); }
static ULONG WINAPI fs_Release(IMediaSample *This) { return (ULONG)InterlockedDecrement(&((FakeSample *)This)->ref); }
static HRESULT WINAPI fs_GetPointer(IMediaSample *This, BYTE **p) { *p = ((FakeSample *)This)->data; return S_OK; }
static LONG WINAPI fs_GetSize(IMediaSample *This) { (void)This; return 16; }
static HRESULT WINAPI fs_GetTime(IMediaSample *This, REFERENCE_TIME *s, REFERENCE_TIME *e)
{ *s = ((FakeSample *)This)->t0; *e = ((FakeSample *)This)->t1; return S_OK; }
static HRESULT WINAPI fs_SetTime(IMediaSample *This, REFERENCE_TIME *s, REFERENCE_TIME *e) { (void)This; (void)s; (void)e; return S_OK; }
static HRESULT WINAPI fs_IsSyncPoint(IMediaSample *This) { return ((FakeSample *)This)->sync ? S_OK : S_FALSE; }
static HRESULT WINAPI fs_SetSyncPoint(IMediaSample *This, BOOL v) { ((FakeSample *)This)->sync = v; return S_OK; }
static HRESULT WINAPI fs_IsPreroll(IMediaSample *This) { (void)This; return S_FALSE; }
static HRESULT WINAPI fs_SetPreroll(IMediaSample *This, BOOL v) { (void)This; (void)v; return S_OK; }
static LONG WINAPI fs_GetActualDataLength(IMediaSample *This) { return ((FakeSample *)This)->actual; }
static HRESULT WINAPI fs_SetActualDataLength(IMediaSample *This, LONG n) { ((FakeSample *)This)->actual = n; return S_OK; }
static HRESULT WINAPI fs_GetMediaType(IMediaSample *This, AM_MEDIA_TYPE **mt) { (void)This; *mt = NULL; return S_FALSE; }
static HRESULT WINAPI fs_SetMediaType(IMediaSample *This, AM_MEDIA_TYPE *mt) { (void)This; (void)mt; return S_OK; }
static HRESULT WINAPI fs_IsDiscontinuity(IMediaSample *This) { (void)This; return S_FALSE; }
static HRESULT WINAPI fs_SetDiscontinuity(IMediaSample *This, BOOL v) { (void)This; (void)v; return S_OK; }
static HRESULT WINAPI fs_GetMediaTime(IMediaSample *This, LONGLONG *s, LONGLONG *e) { (void)This; (void)s; (void)e; return VFW_E_MEDIA_TIME_NOT_SET; }
static HRESULT WINAPI fs_SetMediaTime(IMediaSample *This, LONGLONG *s, LONGLONG *e) { (void)This; (void)s; (void)e; return S_OK; }

static IMediaSampleVtbl g_fs_vtbl = {
    fs_QI, fs_AddRef, fs_Release, fs_GetPointer, fs_GetSize, fs_GetTime, fs_SetTime,
    fs_IsSyncPoint, fs_SetSyncPoint, fs_IsPreroll, fs_SetPreroll, fs_GetActualDataLength,
    fs_SetActualDataLength, fs_GetMediaType, fs_SetMediaType, fs_IsDiscontinuity,
    fs_SetDiscontinuity, fs_GetMediaTime, fs_SetMediaTime
};

static void test_qedit(void)
{
    IBaseFilter *gf = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SampleGrabber, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&gf);
    CHECK(hr == S_OK && gf != NULL, "create SampleGrabber hr=0x%lx", (unsigned long)hr);
    if (!gf) return;
    T_ISampleGrabber *sg = NULL;
    CHECK(IBaseFilter_QueryInterface(gf, &kIID_ISampleGrabber, (void **)&sg) == S_OK && sg != NULL, "QI ISampleGrabber");
    if (sg) {
        CHECK(sg->v->SetBufferSamples(sg, TRUE) == S_OK, "SetBufferSamples(TRUE)");
        IMediaSample *cur = (IMediaSample *)(uintptr_t)1;
        CHECK(sg->v->GetCurrentSample(sg, &cur) == E_NOTIMPL, "GetCurrentSample before Receive keeps Win11 E_NOTIMPL");

        IPin *inpin = NULL;
        CHECK(IBaseFilter_FindPin(gf, L"In", &inpin) == S_OK && inpin != NULL, "FindPin(In)");
        if (inpin) {
            IMemInputPin *mip = NULL;
            CHECK(IPin_QueryInterface(inpin, &IID_IMemInputPin, (void **)&mip) == S_OK && mip != NULL, "QI IMemInputPin");
            if (mip) {
                FakeSample fs;
                memset(&fs, 0, sizeof(fs));
                fs.iface.lpVtbl = &g_fs_vtbl;
                fs.ref = 1;
                memcpy(fs.data, "P1W5GRAB1234", 12);
                fs.actual = 12;
                fs.t0 = 10000; fs.t1 = 20000;
                fs.sync = TRUE;
                CHECK(IMemInputPin_Receive(mip, &fs.iface) == S_OK, "Receive sample");
                /* Mutate original buffer to prove sample was cloned independently */
                memset(fs.data, 0xAA, 12);

                cur = (IMediaSample *)(uintptr_t)1;
                hr = sg->v->GetCurrentSample(sg, &cur);
                /* Win11 26100 (Wave F9 / #39a): ISampleGrabber::GetCurrentSample -> E_NOTIMPL even after Receive */
                CHECK(hr == E_NOTIMPL && cur == NULL, "GetCurrentSample after Receive -> E_NOTIMPL hr=0x%lx", (unsigned long)hr);
                LONG blen = 0;
                BYTE bdata[32] = {0};
                CHECK(sg->v->GetCurrentBuffer(sg, &blen, NULL) == S_OK && blen == 12, "GetCurrentBuffer size=12");
                CHECK(sg->v->GetCurrentBuffer(sg, &blen, (LONG *)bdata) == S_OK && memcmp(bdata, "P1W5GRAB1234", 12) == 0,
                      "GetCurrentBuffer payload preserved");
                IMemInputPin_Release(mip);
            }
            IPin_Release(inpin);
        }
        sg->v->Release(sg);
    }
    IBaseFilter_Release(gf);
}

/* ================================================================== 6. mfsinks: IMFActivate::DetachObject */

static void test_mfsinks_detach(void)
{
    IMFActivate *act = NULL;
    HRESULT hr = MFCreateAudioRendererActivate(&act);
    CHECK(hr == S_OK && act != NULL, "MFCreateAudioRendererActivate hr=0x%lx", (unsigned long)hr);
    if (!act) return;

    IMFMediaSink *sink1 = NULL, *sink2 = NULL;
    hr = IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink1);
    CHECK(hr == S_OK && sink1 != NULL, "AudioRenderer ActivateObject #1 hr=0x%lx", (unsigned long)hr);
    CHECK(IMFActivate_DetachObject(act) == S_OK, "AudioRenderer Activate DetachObject -> S_OK");
    if (sink1) {
        DWORD ch = 0;
        CHECK(IMFMediaSink_GetCharacteristics(sink1, &ch) == S_OK,
              "detached sink still alive (not Shutdown)");
        /* Second ActivateObject after DetachObject creates a fresh sink */
        hr = IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink2);
        CHECK(hr == S_OK && sink2 != NULL && sink2 != sink1, "ActivateObject after DetachObject creates fresh sink");
        if (sink2) { IMFMediaSink_Shutdown(sink2); IMFMediaSink_Release(sink2); }
        IMFMediaSink_Shutdown(sink1);
        IMFMediaSink_Release(sink1);
    }
    IMFActivate_ShutdownObject(act);
    IMFActivate_Release(act);
}

/* ================================================================== 7. mf_ext: WICDecoderProxy / StagingSurface / WrapSocket */

static const GUID kIID_IWICImagingFactory = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const GUID kIID_ID3D11Texture2D    = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c } };
static const GUID kIID_IMFDXGIBuffer      = { 0xe7174cfa, 0x1c9e, 0x48b1, { 0x88, 0x66, 0x62, 0x62, 0x26, 0xbf, 0xc2, 0x58 } };
static const GUID kIID_IMFNetProxyLocator = { 0xe9cd0383, 0xa268, 0x4bb4, { 0x82, 0xde, 0x65, 0x8d, 0x53, 0x57, 0x4d, 0x41 } };

typedef struct {
    UINT Width, Height, MipLevels, ArraySize, Format;
    UINT SampleCount, SampleQuality;
    UINT Usage, BindFlags, CPUAccessFlags, MiscFlags;
} MY_TEX2D_DESC;

typedef struct FakeTex2D FakeTex2D;
typedef struct {
    HRESULT (WINAPI *QI)(FakeTex2D *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeTex2D *);
    ULONG   (WINAPI *Release)(FakeTex2D *);
    void    (WINAPI *GetDevice)(FakeTex2D *, void **);
    HRESULT (WINAPI *GetPrivateData)(FakeTex2D *, REFGUID, UINT *, void *);
    HRESULT (WINAPI *SetPrivateData)(FakeTex2D *, REFGUID, UINT, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(FakeTex2D *, REFGUID, const IUnknown *);
    void    (WINAPI *GetType)(FakeTex2D *, UINT *);
    void    (WINAPI *SetEvictionPriority)(FakeTex2D *, UINT);
    UINT    (WINAPI *GetEvictionPriority)(FakeTex2D *);
    void    (WINAPI *GetDesc)(FakeTex2D *, MY_TEX2D_DESC *);
} FakeTex2DVtbl;
struct FakeTex2D { const FakeTex2DVtbl *v; LONG ref; MY_TEX2D_DESC desc; };

static const GUID kIID_IDXGISurface_w5 = { 0xcafcb56c, 0x6ac3, 0x4889, { 0xbf,0x47,0x9e,0x23,0xbb,0xd2,0x60,0xec } };
static HRESULT WINAPI ft2d_QI(FakeTex2D *t, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_ID3D11Texture2D) || IsEqualIID(r, &kIID_IDXGISurface_w5)) {
        *o = t; InterlockedIncrement(&t->ref); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ft2d_AddRef(FakeTex2D *t) { return (ULONG)InterlockedIncrement(&t->ref); }
static ULONG WINAPI ft2d_Release(FakeTex2D *t) { return (ULONG)InterlockedDecrement(&t->ref); }
static void WINAPI ft2d_GetDevice(FakeTex2D *t, void **d) { (void)t; if (d) *d = NULL; }
static HRESULT WINAPI ft2d_GetPD(FakeTex2D *t, REFGUID g, UINT *s, void *d) { (void)t; (void)g; (void)s; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI ft2d_SetPD(FakeTex2D *t, REFGUID g, UINT s, const void *d) { (void)t; (void)g; (void)s; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI ft2d_SetPDI(FakeTex2D *t, REFGUID g, const IUnknown *u) { (void)t; (void)g; (void)u; return E_NOTIMPL; }
static void WINAPI ft2d_GetType(FakeTex2D *t, UINT *ty) { (void)t; if (ty) *ty = 3; }
static void WINAPI ft2d_SetEP(FakeTex2D *t, UINT p) { (void)t; (void)p; }
static UINT WINAPI ft2d_GetEP(FakeTex2D *t) { (void)t; return 0; }
static void WINAPI ft2d_GetDesc(FakeTex2D *t, MY_TEX2D_DESC *d) { if (d) *d = t->desc; }

static const FakeTex2DVtbl g_ft2d_vtbl = {
    ft2d_QI, ft2d_AddRef, ft2d_Release, ft2d_GetDevice, ft2d_GetPD, ft2d_SetPD,
    ft2d_SetPDI, ft2d_GetType, ft2d_SetEP, ft2d_GetEP, ft2d_GetDesc
};

typedef struct T_IMFDXGIBuffer T_IMFDXGIBuffer;
typedef struct {
    HRESULT (WINAPI *QI)(T_IMFDXGIBuffer *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMFDXGIBuffer *);
    ULONG   (WINAPI *Release)(T_IMFDXGIBuffer *);
    HRESULT (WINAPI *GetResource)(T_IMFDXGIBuffer *, REFIID, void **);
    HRESULT (WINAPI *GetSubresourceIndex)(T_IMFDXGIBuffer *, UINT *);
    HRESULT (WINAPI *GetUnknown)(T_IMFDXGIBuffer *, REFIID, REFIID, void **);
    HRESULT (WINAPI *SetUnknown)(T_IMFDXGIBuffer *, REFIID, IUnknown *);
} T_IMFDXGIBufferVtbl;
struct T_IMFDXGIBuffer { const T_IMFDXGIBufferVtbl *v; };

static void test_mf_ext(void)
{
    HMODULE hm = LoadLibraryW(L"mfplat.dll");
    CHECK(hm != NULL, "load mfplat.dll");
    if (!hm) return;

    typedef HRESULT (WINAPI *fn_WICProxy)(void *, void *, void *, void *, void *, void **);
    typedef HRESULT (WINAPI *fn_Staging)(void *, void *, void **);
    typedef HRESULT (WINAPI *fn_WrapSock)(void *, void *, void *, void *, void *, void *, void **);
    fn_WICProxy pWIC = (fn_WICProxy)GetProcAddress(hm, "MFCreateWICDecoderProxy");
    fn_Staging pStg  = (fn_Staging)GetProcAddress(hm, "MFCreateStagingSurfaceWrapper");
    fn_WrapSock pWS  = (fn_WrapSock)GetProcAddress(hm, "MFWrapSocket");
    CHECK(pWIC && pStg && pWS, "mfplat P1 #29 exports");

    if (pWIC) {
        CHECK(pWIC(NULL, NULL, NULL, NULL, NULL, NULL) == E_POINTER, "MFCreateWICDecoderProxy(NULL)");
        IUnknown *proxy = NULL;
        HRESULT hr = pWIC(NULL, NULL, NULL, NULL, NULL, (void **)&proxy);
        CHECK(hr == S_OK && proxy != NULL, "MFCreateWICDecoderProxy hr=0x%lx", (unsigned long)hr);
        if (proxy) {
            IUnknown *fac = NULL;
            CHECK(IUnknown_QueryInterface(proxy, &kIID_IWICImagingFactory, (void **)&fac) == S_OK && fac != NULL,
                  "WICDecoderProxy QI IWICImagingFactory");
            if (fac) IUnknown_Release(fac);
            IUnknown_Release(proxy);
        }
    }

    if (pStg) {
        CHECK(pStg(NULL, NULL, NULL) == E_POINTER, "MFCreateStagingSurfaceWrapper(NULL out)");
        void *outp = (void *)(uintptr_t)1;
        CHECK(FAILED(pStg(NULL, NULL, &outp)) && outp == NULL, "MFCreateStagingSurfaceWrapper(NULL tex)");

        FakeTex2D tex;
        memset(&tex, 0, sizeof(tex));
        tex.v = &g_ft2d_vtbl;
        tex.ref = 1;
        tex.desc.Width = 16; tex.desc.Height = 8; tex.desc.MipLevels = 1; tex.desc.ArraySize = 1;
        tex.desc.Format = 87; /* DXGI_FORMAT_B8G8R8A8_UNORM */
        tex.desc.Usage = 3;   /* D3D11_USAGE_STAGING */
        IMFMediaBuffer *mb = NULL;
        HRESULT hr = pStg(&tex, NULL, (void **)&mb);
        CHECK(hr == S_OK && mb != NULL, "MFCreateStagingSurfaceWrapper hr=0x%lx", (unsigned long)hr);
        if (mb) {
            DWORD maxl = 0;
            CHECK(IMFMediaBuffer_GetMaxLength(mb, &maxl) == S_OK && maxl >= 16 * 8 * 4, "StagingSurface GetMaxLength=%lu", (unsigned long)maxl);
            T_IMFDXGIBuffer *dx = NULL;
            CHECK(IMFMediaBuffer_QueryInterface(mb, &kIID_IMFDXGIBuffer, (void **)&dx) == S_OK && dx != NULL,
                  "StagingSurface QI IMFDXGIBuffer");
            if (dx) {
                void *res = NULL;
                CHECK(dx->v->GetResource(dx, &kIID_ID3D11Texture2D, &res) == S_OK && res == &tex,
                      "StagingSurface GetResource returns wrapped texture");
                if (res) ((IUnknown *)res)->lpVtbl->Release((IUnknown *)res);
                dx->v->Release(dx);
            }
            IMFMediaBuffer_Release(mb);
        }
        CHECK(tex.ref == 1, "StagingSurface released texture ref (%ld)", (long)tex.ref);
    }

    if (pWS) {
        /* Win11 26100 (Wave F9 / #40a): under MFSTARTUP_NOSOCKET, MFWrapSocket returns MF_E_PLATFORM_NOT_INITIALIZED (0xC00D36B0) */
        CHECK(pWS(NULL, NULL, NULL, NULL, NULL, NULL, NULL) == (HRESULT)0xC00D36B0L,
              "MFWrapSocket(NOSOCKET) -> MF_E_PLATFORM_NOT_INITIALIZED");
        MFStartup(MF_VERSION, MFSTARTUP_FULL);
        CHECK(pWS(NULL, NULL, NULL, NULL, NULL, NULL, NULL) == E_POINTER, "MFWrapSocket(NULL out)");
        void *outp = (void *)(uintptr_t)1;
        CHECK(FAILED(pWS((void *)(uintptr_t)INVALID_SOCKET, NULL, NULL, NULL, NULL, NULL, &outp)) && outp == NULL,
              "MFWrapSocket(INVALID_SOCKET)");

        WSADATA wd;
        WSAStartup(MAKEWORD(2, 2), &wd);
        SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        int slen = sizeof(sa);
        if (srv != INVALID_SOCKET && bind(srv, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
            getsockname(srv, (struct sockaddr *)&sa, &slen) == 0 && listen(srv, 1) == 0) {
            SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (cli != INVALID_SOCKET && connect(cli, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
                SOCKET acc = accept(srv, NULL, NULL);
                if (acc != INVALID_SOCKET) {
                    IMFByteStream *bs = NULL;
                    HRESULT hr = pWS((void *)(uintptr_t)cli, NULL, NULL, NULL, NULL, NULL, (void **)&bs);
                    CHECK(hr == S_OK && bs != NULL, "MFWrapSocket hr=0x%lx", (unsigned long)hr);
                    if (bs) {
                        DWORD caps = 0;
                        CHECK(IMFByteStream_GetCapabilities(bs, &caps) == S_OK &&
                              (caps & (MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_WRITABLE)) == (MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_WRITABLE),
                              "MFWrapSocket caps=0x%lx", (unsigned long)caps);
                        ULONG wr = 0, rd = 0;
                        const char msg[] = "HELLO_MFWRAP";
                        CHECK(IMFByteStream_Write(bs, (const BYTE *)msg, 12, &wr) == S_OK && wr == 12, "MFWrapSocket Write");
                        char peerbuf[32] = {0};
                        int got = recv(acc, peerbuf, 12, 0);
                        CHECK(got == 12 && memcmp(peerbuf, msg, 12) == 0, "peer recv matches MFWrapSocket Write");
                        send(acc, "REPLY_OK", 8, 0);
                        BYTE rbuf[16] = {0};
                        CHECK(IMFByteStream_Read(bs, rbuf, 8, &rd) == S_OK && rd == 8 && memcmp(rbuf, "REPLY_OK", 8) == 0,
                              "MFWrapSocket Read matches peer send");
                        IUnknown *pl = NULL;
                        CHECK(IMFByteStream_QueryInterface(bs, &kIID_IMFNetProxyLocator, (void **)&pl) == S_OK && pl != NULL,
                              "MFWrapSocket QI IMFNetProxyLocator");
                        if (pl) {
                            /* COM identity: QI back to IMFByteStream and canonical IUnknown must match */
                            IMFByteStream *bs2 = NULL;
                            IUnknown *u1 = NULL, *u2 = NULL;
                            CHECK(IUnknown_QueryInterface(pl, &IID_IMFByteStream, (void **)&bs2) == S_OK && bs2 != NULL,
                                  "MFWrapSocket ProxyLocator QI back to IMFByteStream");
                            CHECK(IMFByteStream_QueryInterface(bs, &IID_IUnknown, (void **)&u1) == S_OK &&
                                  IUnknown_QueryInterface(pl, &IID_IUnknown, (void **)&u2) == S_OK && u1 == u2,
                                  "MFWrapSocket COM identity matches");
                            if (u1) IUnknown_Release(u1);
                            if (u2) IUnknown_Release(u2);
                            if (bs2) IMFByteStream_Release(bs2);
                            IUnknown_Release(pl);
                        }
                        CHECK(IMFByteStream_Close(bs) == S_OK, "MFWrapSocket Close");
                        IMFByteStream_Release(bs);
                    }
                    closesocket(acc);
                }
                closesocket(cli);
            }
        }
        if (srv != INVALID_SOCKET) closesocket(srv);
        WSACleanup();
        MFShutdown();
    }
    FreeLibrary(hm);
}

/* ================================================================== 8. dbghelp: S138-OPEN-6, S139-OPEN-2, P1 #31 */

typedef struct FakeDia {
    const IUnknownVtbl *v;
    LONG ref;
} FakeDia;
static HRESULT WINAPI fdia_QI(IUnknown *u, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { *o = u; InterlockedIncrement(&((FakeDia *)u)->ref); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fdia_AddRef(IUnknown *u) { return (ULONG)InterlockedIncrement(&((FakeDia *)u)->ref); }
static ULONG WINAPI fdia_Release(IUnknown *u) { return (ULONG)InterlockedDecrement(&((FakeDia *)u)->ref); }
static const IUnknownVtbl g_fdia_vtbl = { fdia_QI, fdia_AddRef, fdia_Release };

/* Minimal valid MSF 7.00 PDB containing a DBI stream (stream 3) with OMAP_TO_SRC (stream 4) and OMAP_FROM_SRC (stream 5) */
static BOOL write_omap_pdb(const char *path)
{
    /* Block size 4096. Blocks:
     * 0: SuperBlock
     * 1: Free Block Map 1
     * 2: Free Block Map 2
     * 3: Block map (lists block 4 for stream directory)
     * 4: Stream Directory
     * 5: Stream 3 (DBI stream: 64B header + 12B opt dbg header pointing OMAP_TO=4, OMAP_FROM=5)
     * 6: Stream 4 (OMAP_TO_SRC: 2 entries = 16 bytes)
     * 7: Stream 5 (OMAP_FROM_SRC: 1 entry = 8 bytes)
     * 8: Stream 1 (PDB info stream: 28 bytes matching RSDS Age=1, GUID=0)
     */
    const DWORD B = 4096;
    const DWORD NB = 10;
    BYTE *buf = (BYTE *)calloc(NB, B);
    if (!buf) return FALSE;

    static const char magic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1A" "DS\0\0\0";
    memcpy(buf, magic, 32);
    wr32_le(buf + 32, B);      /* BlockSize */
    wr32_le(buf + 36, 1);      /* FreeBlockMapBlock */
    wr32_le(buf + 40, NB);     /* NumBlocks */
    /* Stream Directory: 6 streams (0..5):
     * count(4) + 6 sizes(24) + block lists: s0(0), s1(1 blk=8), s2(1 blk=9), s3(1 blk=5), s4(1 blk=6), s5(1 blk=7) => 4 + 24 + 20 = 48 bytes */
    wr32_le(buf + 44, 48);     /* NumDirectoryBytes */
    wr32_le(buf + 48, 0);      /* Unknown */
    wr32_le(buf + 52, 3);      /* BlockMapAddr = block 3 */

    /* Block 3: BlockMap -> stream directory is at block 4 */
    wr32_le(buf + 3 * B, 4);

    /* Block 4: Stream Directory */
    BYTE *sd = buf + 4 * B;
    wr32_le(sd + 0, 6);        /* NumStreams = 6 */
    wr32_le(sd + 4, 0);        /* stream 0 size */
    wr32_le(sd + 8, 48);       /* stream 1 (PDB info + empty Named Stream Map): 48 bytes */
    wr32_le(sd + 12, 56);      /* stream 2 (TPI header): 56 bytes */
    wr32_le(sd + 16, 76);      /* stream 3 (DBI): 64 + 12 = 76 bytes */
    wr32_le(sd + 20, 16);      /* stream 4 (OMAP_TO_SRC): 2 * 8 = 16 bytes */
    wr32_le(sd + 24, 8);       /* stream 5 (OMAP_FROM_SRC): 1 * 8 = 8 bytes */
    wr32_le(sd + 28, 8);       /* stream 1 block = 8 */
    wr32_le(sd + 32, 9);       /* stream 2 block = 9 */
    wr32_le(sd + 36, 5);       /* stream 3 block = 5 */
    wr32_le(sd + 40, 6);       /* stream 4 block = 6 */
    wr32_le(sd + 44, 7);       /* stream 5 block = 7 */

    /* Block 8: Stream 1 (PDB info stream + empty Named Stream Map) */
    BYTE *s1 = buf + 8 * B;
    wr32_le(s1 + 0, 20000404u); /* Version = VC70 */
    wr32_le(s1 + 4, 0x65000001u); /* Signature */
    wr32_le(s1 + 8, 1);         /* Age = 1 */
    /* GUID at s1 + 12..27 = all zero, matching write_pe_with_pdb RSDS; bytes 28..47 = 0 (empty named stream map) */

    /* Block 9: Stream 2 (valid 56-byte TPI header, 0 type records) */
    BYTE *s2 = buf + 9 * B;
    wr32_le(s2 + 0, 20040203u); /* Version = V80 */
    wr32_le(s2 + 4, 56u);       /* HeaderSize = 56 */
    wr32_le(s2 + 8, 0x1000u);   /* TypeIndexBegin */
    wr32_le(s2 + 12, 0x1000u);  /* TypeIndexEnd */

    /* Block 5: Stream 3 (DBI) */
    BYTE *dbi = buf + 5 * B;
    wr32_le(dbi + 0, 0xFFFFFFFFu); /* VersionSignature */
    wr32_le(dbi + 4, 19990903u);   /* VersionHeader */
    wr32_le(dbi + 8, 1);           /* Age */
    wr16_le(dbi + 20, 0xFFFFu);    /* SymRecordStream */
    wr32_le(dbi + 48, 12);         /* OptionalDbgHeaderSize = 12 bytes (6 uint16s) */
    /* Optional debug header at offset 64: [0]=FPO, [1]=Exc, [2]=Fixup, [3]=OMAP_TO(4), [4]=OMAP_FROM(5), [5]=SecHdr */
    wr16_le(dbi + 64 + 0, 0xFFFFu);
    wr16_le(dbi + 64 + 2, 0xFFFFu);
    wr16_le(dbi + 64 + 4, 0xFFFFu);
    wr16_le(dbi + 64 + 6, 4);      /* OMAP_TO_SRC = stream 4 */
    wr16_le(dbi + 64 + 8, 5);      /* OMAP_FROM_SRC = stream 5 */
    wr16_le(dbi + 64 + 10, 0xFFFFu);

    /* Block 6: Stream 4 (OMAP_TO_SRC: 2 entries) */
    BYTE *ot = buf + 6 * B;
    wr32_le(ot + 0, 0x1000); wr32_le(ot + 4, 0x2000);
    wr32_le(ot + 8, 0x1100); wr32_le(ot + 12, 0x2200);

    /* Block 7: Stream 5 (OMAP_FROM_SRC: 1 entry) */
    BYTE *of = buf + 7 * B;
    wr32_le(of + 0, 0x2000); wr32_le(of + 4, 0x1000);

    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) { free(buf); return FALSE; }
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, buf, NB * B, &wr, NULL) && wr == NB * B;
    CloseHandle(hf);
    free(buf);
    return ok;
}

static BOOL write_pe_with_pdb(const char *exe_path, const char *pdb_path)
{
    BYTE pe[1024];
    memset(pe, 0, sizeof(pe));
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)pe;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(pe + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.TimeDateStamp = 0x65000001u;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = 0x140000000ULL;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.SizeOfImage = 0x2000;
    nt->OptionalHeader.SizeOfHeaders = 0x200;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress = 0x1000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size = sizeof(IMAGE_DEBUG_DIRECTORY);

    IMAGE_SECTION_HEADER *sec = (IMAGE_SECTION_HEADER *)(pe + 0x80 + sizeof(IMAGE_NT_HEADERS64));
    memcpy(sec->Name, ".rdata", 6);
    sec->Misc.VirtualSize = 0x200;
    sec->VirtualAddress = 0x1000;
    sec->SizeOfRawData = 0x200;
    sec->PointerToRawData = 0x200;
    sec->Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    IMAGE_DEBUG_DIRECTORY *dd = (IMAGE_DEBUG_DIRECTORY *)(pe + 0x200);
    dd->Type = IMAGE_DEBUG_TYPE_CODEVIEW;
    size_t plen = strlen(pdb_path) + 1;
    dd->SizeOfData = (DWORD)(24 + plen);
    dd->AddressOfRawData = 0x1040;
    dd->PointerToRawData = 0x240;

    BYTE *cv = pe + 0x240;
    memcpy(cv, "RSDS", 4);
    wr32_le(cv + 20, 1); /* age = 1 */
    memcpy(cv + 24, pdb_path, plen);

    HANDLE hf = CreateFileA(exe_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, pe, sizeof(pe), &wr, NULL) && wr == sizeof(pe);
    CloseHandle(hf);
    return ok;
}

static void test_dbghelp(void)
{
    HMODULE dh = LoadLibraryA("dbghelp.dll");
    CHECK(dh != NULL, "load dbghelp.dll");
    if (!dh) return;

    HANDLE proc = (HANDLE)(ULONG_PTR)0x144055u;
    CHECK(SymInitialize(proc, NULL, FALSE), "SymInitialize");

    /* S138-OPEN-6, S139-OPEN-2, & S143-OPEN-1: SymLoadModuleEx missing/virtual/deferred/real matrix */
    SetLastError(99);
    DWORD64 b_virt = SymLoadModuleEx(proc, NULL, "C:\\no_such_p1w5_v.dll", NULL, 0x20000000ULL, 0x10000, NULL, SLMFLAG_VIRTUAL);
    CHECK(b_virt == 0x20000000ULL && GetLastError() == 0, "SLMFLAG_VIRTUAL load ok (gle=%lu)", GetLastError());
    SetLastError(99);
    DWORD64 b_nosym = SymLoadModuleEx(proc, NULL, "C:\\no_such_p1w5_n.dll", NULL, 0x21000000ULL, 0x10000, NULL, SLMFLAG_NO_SYMBOLS);
    CHECK(b_nosym == 0 && GetLastError() == ERROR_NO_MORE_FILES, "SLMFLAG_NO_SYMBOLS missing -> 0/18 (got 0x%llx/%lu)", (unsigned long long)b_nosym, GetLastError());
    SetLastError(99);
    DWORD64 b_zero = SymLoadModuleEx(proc, NULL, "C:\\no_such_p1w5_z.dll", NULL, 0x22000000ULL, 0x10000, NULL, 0);
    CHECK(b_zero == 0 && GetLastError() == ERROR_NO_MORE_FILES, "flags=0 missing -> 0/18 (got 0x%llx/%lu)", (unsigned long long)b_zero, GetLastError());
    SetLastError(99);
    DWORD64 b_hi = SymLoadModuleEx(proc, NULL, "C:\\no_such_p1w5_hi.dll", NULL, 0x100000000ULL, 0x1000, NULL, 0);
    CHECK(b_hi == 0 && GetLastError() == ERROR_NO_MORE_FILES, "hi base missing -> 0/18 (got 0x%llx/%lu)", (unsigned long long)b_hi, GetLastError());

    /* S143-OPEN-1: SYMOPT_DEFERRED_LOADS succeeds with base + LastError=0 on fake & self (even size=0);
     * non-deferred missing file at self_exe_base on GetCurrentProcess() still fails 0/18 */
    {
        HANDLE self = GetCurrentProcess();
        DWORD64 self_base = (DWORD64)(ULONG_PTR)GetModuleHandleA(NULL);
        char self_path[MAX_PATH] = {0};
        GetModuleFileNameA(NULL, self_path, MAX_PATH);
        DWORD saved_opts = SymGetOptions();

        CHECK(SymInitialize(self, NULL, FALSE), "SymInitialize(self)");
        SymSetOptions(saved_opts & ~SYMOPT_DEFERRED_LOADS);
        SetLastError(99);
        DWORD64 me = SymLoadModuleEx(self, NULL, "C:\\no_such_p1w5_me.dll", NULL, self_base, 0x1000, NULL, 0);
        CHECK(me == 0 && GetLastError() == ERROR_NO_MORE_FILES,
              "S143-OPEN-1 self missing@self_base -> 0/18 (got 0x%llx/%lu)", (unsigned long long)me, GetLastError());
        SetLastError(99);
        DWORD64 re = SymLoadModuleEx(self, NULL, self_path, NULL, self_base, 0x1000, NULL, 0);
        CHECK(re == self_base && GetLastError() == ERROR_FILE_NOT_FOUND,
              "S143-OPEN-1 self real@self_base no-pdb -> base/2 (got 0x%llx/%lu)", (unsigned long long)re, GetLastError());
        if (re) SymUnloadModule64(self, re);

        SymSetOptions(saved_opts | SYMOPT_DEFERRED_LOADS);
        SetLastError(99);
        DWORD64 df_self = SymLoadModuleEx(self, NULL, "C:\\no_such_p1w5_df.dll", NULL, 0x23000000ULL, 0x1000, NULL, 0);
        CHECK(df_self == 0x23000000ULL && GetLastError() == 0,
              "S143-OPEN-1 self deferred missing -> base/0 (got 0x%llx/%lu)", (unsigned long long)df_self, GetLastError());
        SetLastError(99);
        DWORD64 df_fake = SymLoadModuleEx(proc, NULL, "C:\\no_such_p1w5_df2.dll", NULL, 0x23100000ULL, 0, NULL, 0);
        CHECK(df_fake == 0x23100000ULL && GetLastError() == 0,
              "S143-OPEN-1 fake deferred missing size=0 -> base/0 (got 0x%llx/%lu)", (unsigned long long)df_fake, GetLastError());
        if (df_fake) SymUnloadModule64(proc, df_fake);

        SymSetOptions(saved_opts);
        SymCleanup(self);
    }

    /* SymAddSymbol LastError=0 on success & 126 on missing */
    SetLastError(6);
    CHECK(SymAddSymbol(proc, b_virt, "S139_TestSym", b_virt + 0x100, 0x40, 0) && GetLastError() == 0,
          "SymAddSymbol clears LastError=0 (gle=%lu)", GetLastError());
    SetLastError(6);
    CHECK(!SymAddSymbol(proc, 0x21000000ULL, "S139_NoSym", 0x21000100ULL, 0x40, 0) && GetLastError() == ERROR_MOD_NOT_FOUND,
          "SymAddSymbol missing mod -> 126 (gle=%lu)", GetLastError());

    /* SymFromAddr MaxNameLen clamping & LastError=0 */
    {
        BYTE buf[sizeof(SYMBOL_INFO) + 64];
        SYMBOL_INFO *si = (SYMBOL_INFO *)buf;
        DWORD64 disp = 0;

        memset(buf, 0, sizeof(buf)); si->SizeOfStruct = sizeof(SYMBOL_INFO); si->MaxNameLen = 0;
        SetLastError(99);
        CHECK(SymFromAddr(proc, b_virt + 0x120, &disp, si) && GetLastError() == 0 && si->NameLen == 0,
              "SymFromAddr MaxNameLen=0 NameLen=%lu gle=%lu", si->NameLen, GetLastError());

        memset(buf, 0, sizeof(buf)); si->SizeOfStruct = sizeof(SYMBOL_INFO); si->MaxNameLen = 1;
        SetLastError(99);
        CHECK(SymFromAddr(proc, b_virt + 0x120, &disp, si) && GetLastError() == 0 && si->NameLen == 1,
              "SymFromAddr MaxNameLen=1 NameLen=%lu gle=%lu", si->NameLen, GetLastError());

        memset(buf, 0, sizeof(buf)); si->SizeOfStruct = sizeof(SYMBOL_INFO); si->MaxNameLen = 5;
        SetLastError(99);
        CHECK(SymFromAddr(proc, b_virt + 0x120, &disp, si) && GetLastError() == 0 &&
              si->NameLen == 5 && strcmp(si->Name, "S139_") == 0,
              "SymFromAddr MaxNameLen=5 NameLen=%lu Name=[%s] gle=%lu", si->NameLen, si->Name, GetLastError());
    }

    /* S139-RP-03: SymGetLineFromAddr64 / W64 exact precedence */
    {
        DWORD ld = 0;
        IMAGEHLP_LINE64 l64;
        IMAGEHLP_LINEW64 lw64;
        memset(&l64, 0, sizeof(l64));
        CHECK(!SymGetLineFromAddr64(proc, 0x33330000ULL, &ld, &l64) && GetLastError() == ERROR_MOD_NOT_FOUND,
              "Line64 unowned+badsize -> 126 (gle=%lu)", GetLastError());
        l64.SizeOfStruct = sizeof(l64);
        CHECK(!SymGetLineFromAddr64(proc, 0x33330000ULL, &ld, &l64) && GetLastError() == ERROR_MOD_NOT_FOUND,
              "Line64 unowned+ok -> 126 (gle=%lu)", GetLastError());
        l64.SizeOfStruct = 0;
        CHECK(!SymGetLineFromAddr64(proc, b_virt + 0x100, &ld, &l64) && GetLastError() == ERROR_INVALID_ADDRESS,
              "Line64 owned+badsize -> 487 (gle=%lu)", GetLastError());
        CHECK(!SymGetLineFromAddr64(proc, b_virt + 0x100, &ld, NULL) && GetLastError() == ERROR_INVALID_ADDRESS,
              "Line64 owned+NULL -> 487 (gle=%lu)", GetLastError());

        memset(&lw64, 0, sizeof(lw64));
        CHECK(!SymGetLineFromAddrW64(proc, 0x33330000ULL, &ld, &lw64) && GetLastError() == ERROR_INVALID_PARAMETER,
              "LineW64 unowned+badsize -> 87 (gle=%lu)", GetLastError());
        lw64.SizeOfStruct = sizeof(lw64);
        CHECK(!SymGetLineFromAddrW64(proc, 0x33330000ULL, &ld, &lw64) && GetLastError() == ERROR_MOD_NOT_FOUND,
              "LineW64 unowned+ok -> 126 (gle=%lu)", GetLastError());
        lw64.SizeOfStruct = 0;
        CHECK(!SymGetLineFromAddrW64(proc, b_virt + 0x100, &ld, &lw64) && GetLastError() == ERROR_INVALID_PARAMETER,
              "LineW64 owned+badsize -> 87 (gle=%lu)", GetLastError());
        lw64.SizeOfStruct = sizeof(lw64);
        CHECK(!SymGetLineFromAddrW64(proc, b_virt + 0x100, &ld, &lw64) && GetLastError() == ERROR_INVALID_ADDRESS,
              "LineW64 owned+ok -> 487 (gle=%lu)", GetLastError());
#ifndef _WIN64
        {
            typedef BOOL (WINAPI *fn_LineW32)(HANDLE, DWORD, DWORD *, PIMAGEHLP_LINEW);
            fn_LineW32 pLineW32 = (fn_LineW32)GetProcAddress(dh, "SymGetLineFromAddrW");
            if (pLineW32) {
                IMAGEHLP_LINEW lw32;
                memset(&lw32, 0, sizeof(lw32));
                CHECK(!pLineW32(proc, 0x33330000u, &ld, &lw32) && GetLastError() == ERROR_INVALID_PARAMETER,
                      "i386 LineW unowned+badsize -> 87 (gle=%lu)", GetLastError());
                lw32.SizeOfStruct = sizeof(lw32);
                CHECK(!pLineW32(proc, 0x33330000u, &ld, &lw32) && GetLastError() == ERROR_MOD_NOT_FOUND,
                      "i386 LineW unowned+ok -> 126 (gle=%lu)", GetLastError());
            }
        }
#endif
    }

    /* P1 #31: SymSetDiaSession / SymGetDiaSession */
    {
        typedef BOOL (WINAPI *fn_SetDia)(HANDLE, DWORD64, void *);
        typedef BOOL (WINAPI *fn_GetDia)(HANDLE, DWORD64, void **);
        fn_SetDia pSetDia = (fn_SetDia)GetProcAddress(dh, "SymSetDiaSession");
        fn_GetDia pGetDia = (fn_GetDia)GetProcAddress(dh, "SymGetDiaSession");
        CHECK(pSetDia && pGetDia, "DiaSession exports");
        if (pSetDia && pGetDia) {
            FakeDia dia = { &g_fdia_vtbl, 1 };
            void *got = NULL;
            CHECK(!pSetDia((HANDLE)(ULONG_PTR)0xBADF00Du, b_virt, &dia) && GetLastError() == 0x80070057u && dia.ref == 1,
                  "SetDiaSession bad proc -> E_INVALIDARG & releases COM (%ld, gle=0x%lx)", (long)dia.ref, (unsigned long)GetLastError());
            CHECK(!pSetDia(proc, 0x77770000ULL, &dia) && GetLastError() == ERROR_MOD_NOT_FOUND && dia.ref == 1,
                  "SetDiaSession missing mod -> 126 & releases COM (%ld, gle=%lu)", (long)dia.ref, GetLastError());
            CHECK(!pGetDia(proc, b_virt, &got), "GetDiaSession before set");
            CHECK(pSetDia(proc, b_virt, &dia), "SetDiaSession ok (gle=%lu)", GetLastError());
            CHECK(dia.ref == 2, "SetDiaSession AddRef'd (%ld)", (long)dia.ref);
            CHECK(pGetDia(proc, b_virt, &got) && got == &dia && dia.ref == 3,
                  "GetDiaSession returns AddRef'd session (%ld)", (long)dia.ref);
            if (got) ((IUnknown *)got)->lpVtbl->Release((IUnknown *)got);
            CHECK(pSetDia(proc, b_virt, NULL) && dia.ref == 1, "SetDiaSession(NULL) clears (%ld)", (long)dia.ref);
        }
    }

    /* P1 #31: SymGetOmaps from real synthetic PDB */
    {
        typedef struct { ULONG rva, rvaTo; } MY_OMAP;
        typedef BOOL (WINAPI *fn_GetOmaps)(HANDLE, DWORD64, MY_OMAP **, DWORD64 *, MY_OMAP **, DWORD64 *);
        fn_GetOmaps pOmaps = (fn_GetOmaps)GetProcAddress(dh, "SymGetOmaps");
        CHECK(pOmaps != NULL, "SymGetOmaps export");

        char tmpdir[MAX_PATH], exe[MAX_PATH], pdb[MAX_PATH];
        GetTempPathA(MAX_PATH, tmpdir);
        snprintf(pdb, sizeof(pdb), "%s\\p1w5_omap_%lu.pdb", tmpdir, GetCurrentProcessId());
        snprintf(exe, sizeof(exe), "%s\\p1w5_omap_%lu.exe", tmpdir, GetCurrentProcessId());
        CHECK(write_omap_pdb(pdb) && write_pe_with_pdb(exe, pdb), "write omap PE+PDB");
        DWORD64 ob = SymLoadModuleEx(proc, NULL, exe, NULL, 0x25000000ULL, 0x2000, NULL, 0);
        CHECK(ob == 0x25000000ULL, "load omap PE (gle=%lu)", GetLastError());
        if (pOmaps && ob) {
            MY_OMAP *to = NULL, *from = NULL;
            DWORD64 cto = 0, cfrom = 0;
            CHECK(pOmaps(proc, ob, &to, &cto, &from, &cfrom), "SymGetOmaps ok (gle=%lu)", GetLastError());
            CHECK(cto == 2 && to && to[0].rva == 0x1000 && to[0].rvaTo == 0x2000 && to[1].rva == 0x1100 && to[1].rvaTo == 0x2200,
                  "SymGetOmaps omapTo cto=%llu", (unsigned long long)cto);
            CHECK(cfrom == 1 && from && from[0].rva == 0x2000 && from[0].rvaTo == 0x1000,
                  "SymGetOmaps omapFrom cfrom=%llu", (unsigned long long)cfrom);
        }

        /* P1 #31: SymSrvStoreFile(POINTER & COMPRESS) + SymSrvStoreSupplement / GetSupplement */
        typedef PCSTR (WINAPI *fn_StoreA)(HANDLE, PCSTR, PCSTR, DWORD);
        typedef PCSTR (WINAPI *fn_StoreSupA)(HANDLE, PCSTR, PCSTR, PCSTR, DWORD);
        typedef PCSTR (WINAPI *fn_GetSupA)(HANDLE, PCSTR, PCSTR, PCSTR);
        fn_StoreA pStore = (fn_StoreA)GetProcAddress(dh, "SymSrvStoreFile");
        fn_StoreSupA pSSup = (fn_StoreSupA)GetProcAddress(dh, "SymSrvStoreSupplement");
        fn_GetSupA pGSup = (fn_GetSupA)GetProcAddress(dh, "SymSrvGetSupplement");
        CHECK(pStore && pSSup && pGSup, "SymSrv exports");
        if (pStore && pSSup && pGSup) {
            char store_ptr[MAX_PATH], store_cab[MAX_PATH], sup_src[MAX_PATH];
            snprintf(store_ptr, sizeof(store_ptr), "%s\\p1w5_ptr_%lu", tmpdir, GetCurrentProcessId());
            snprintf(store_cab, sizeof(store_cab), "%s\\p1w5_cab_%lu", tmpdir, GetCurrentProcessId());
            snprintf(sup_src, sizeof(sup_src), "%s\\p1w5_sup_%lu.txt", tmpdir, GetCurrentProcessId());
            HANDLE hs = CreateFileA(sup_src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hs != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hs, "SUPP_DATA_P1W5", 14, &wr, NULL); CloseHandle(hs); }

            PCSTR rp = pStore(proc, store_ptr, exe, 0x08 /* SYMSTOREOPT_POINTER */);
            CHECK(rp != NULL && strstr(rp, "file.ptr") != NULL, "SymSrvStoreFile POINTER rp=%s gle=%lu", rp ? rp : "(null)", GetLastError());
            if (rp) {
                HANDLE hf = CreateFileA(rp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                char pbuf[MAX_PATH + 16] = {0};
                DWORD got = 0;
                CHECK(hf != INVALID_HANDLE_VALUE && ReadFile(hf, pbuf, sizeof(pbuf) - 1, &got, NULL) && strstr(pbuf, exe) != NULL,
                      "file.ptr points to exe");
                if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
                DeleteFileA(rp);
            }

            PCSTR rc = pStore(proc, store_cab, exe, 0x01 /* SYMSTOREOPT_COMPRESS */);
            CHECK(rc != NULL && rc[strlen(rc) - 1] == '_', "SymSrvStoreFile COMPRESS rc=%s gle=%lu", rc ? rc : "(null)", GetLastError());
            if (rc) {
                HANDLE hf = CreateFileA(rc, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                BYTE mag[4] = {0};
                DWORD got = 0;
                CHECK(hf != INVALID_HANDLE_VALUE && ReadFile(hf, mag, 4, &got, NULL) && got == 4 && memcmp(mag, "MSCF", 4) == 0,
                      "compressed symstore entry is valid MSCF CAB");
                if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
                DeleteFileA(rc);
            }

            PCSTR rs = pSSup(proc, store_ptr, exe, sup_src, 0x02 /* OVERWRITE */);
            CHECK(rs != NULL && GetFileAttributesA(rs) != INVALID_FILE_ATTRIBUTES,
                  "SymSrvStoreSupplement rs=%s gle=%lu", rs ? rs : "(null)", GetLastError());
            PCSTR rg = pGSup(proc, store_ptr, exe, sup_src);
            CHECK(rg != NULL && rs != NULL && lstrcmpiA(rg, rs) == 0,
                  "SymSrvGetSupplement rg=%s", rg ? rg : "(null)");
            if (rs) DeleteFileA(rs);
            DeleteFileA(sup_src);
        }

        SymUnloadModule64(proc, ob);
        DeleteFileA(exe);
        DeleteFileA(pdb);
    }

    SymCleanup(proc);
    FreeLibrary(dh);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);

    test_dshow_fullscreen();
    test_wmvcore();
    test_mm_drivers();
    test_winmm_mci();
    test_qedit();
    {
        HMODULE hdmo = LoadLibraryW(L"msdmo.dll");
        if (hdmo) {
            typedef HRESULT (WINAPI *fn_Reg)(LPCWSTR, REFCLSID, REFGUID, DWORD, DWORD, const void *, DWORD, const void *);
            fn_Reg pReg = (fn_Reg)GetProcAddress(hdmo, "DMORegister");
            if (pReg) {
                static const GUID z_guid = { 0 };
                CHECK(pReg(NULL, &kIID_ISampleGrabber, &z_guid, 0, 0, NULL, 0, NULL) == E_INVALIDARG,
                      "DMORegister(NULL, valid, GUID_NULL) -> E_INVALIDARG (S140-RP-08)");
                CHECK(pReg(NULL, &kIID_ISampleGrabber, &kIID_ISampleGrabber, 0, 0, NULL, 0, NULL) == E_FAIL,
                      "DMORegister(NULL, valid, valid) -> E_FAIL (S147-RP-23)");
            }
            FreeLibrary(hdmo);
        }
    }
    test_mfsinks_detach();
    test_mf_ext();
    test_dbghelp();

    MFShutdown();
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_STUBS_P1_W5_1440 OK\n");
        return 0;
    }
    printf("TEST_STUBS_P1_W5_1440 FAILED (%d)\n", g_fails);
    return 1;
}
