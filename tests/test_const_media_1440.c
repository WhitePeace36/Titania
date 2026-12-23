/* Wave 1440: numbers, ids and layouts of Microsoft's headers that Titania had wrong (titania-patches scans/scan-constants.md, CONST-*;
 * not recorded on Windows). The expected values are literals from Microsoft's headers, not MinGW's names: MinGW has some of them wrong
 * too. Rows that need the objects of another test stand there: crypt32 (9), wave_1333 (6), p7a_gpu_compute (22), dxva2 (69),
 * p2_com_mf_wmv (73, 75), gdi_ddi_local_561 (103), p1_closure_434 (112). */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <mmsystem.h>
#include <dshow.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <richedit.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define ROW(what, got, want) do { DWORD g_ = (DWORD)(got), w_ = (DWORD)(want); \
    if (g_ != w_) { printf("FAIL line %d: %s gives 0x%lX, not 0x%lX\n", __LINE__, what, g_, w_); fflush(stdout); g_fail++; } } while (0)
/* the method in a slot of a COM object's table; the other arguments are its parameter types */
#define VT(o, slot, ...) ((HRESULT (WINAPI *)(void *, ##__VA_ARGS__))(*(void ***)(o))[slot])
static void *fn(const char *dll, const char *name)
{
    void *p = (void *)GetProcAddress(LoadLibraryA(dll), name);
    if (!p) { printf("FAIL: no %s!%s\n", dll, name); g_fail++; }
    return p;
}

/* stands in for an IDirect3DDevice9, an IDirectDraw, an IDirectDrawSurface and the output pin of a filter */
static HRESULT WINAPI m_qi(void *o, const GUID *iid, void **out) { (void)o; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI m_ref(void *o) { (void)o; return 2; }
static HRESULT WINAPI m_dir(void *o, DWORD *dir) { (void)o; *dir = 1; /* PINDIR_OUTPUT */ return S_OK; }
static HRESULT WINAPI m_att(void *o, void *caps, void **out) { (void)o; (void)caps; (void)out; return E_FAIL; }
static HRESULT WINAPI m_no(void *o, void *p) { (void)o; (void)p; return E_FAIL; }
static void *g_vt[64];
static struct { void **vt; } g_mock = { g_vt };

/* ==== rows of weight P2 ==== */
static void test_dxva2(void)   /* CONST-1: DXVA2_ConfigPictureDecode has 100 bytes (MinGW: 104) */
{
    static const GUID iid_service = { 0xfc51a551, 0xd5e7, 0x11d9, { 0xaf, 0x55, 0x00, 0x05, 0x4e, 0x43, 0xff, 0x02 } };
    HRESULT (WINAPI *create)(void *, const GUID *, void **) = fn("dxva2.dll", "DXVA2CreateVideoService");
    BYTE *mem = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE), out[128];
    UINT desc[10] = { 320, 240, 0, 0x3231564E /* NV12 */ };
    void *service = NULL, *dec = NULL, *target = &g_mock;
    DWORD old;
    for (int i = 0; i < 4096; i++) mem[i] = (BYTE)(i % 251);
    VirtualProtect(mem + 4096, 4096, PAGE_NOACCESS, &old);
    ROW("DXVA2CreateVideoService", create(&g_mock, &iid_service, &service), S_OK);
    if (!service) return;
    ROW("CreateVideoDecoder", VT(service, 7, const GUID *, void *, void *, void **, UINT, void **)(service, &iid_service, desc, mem, &target, 1, &dec), S_OK);
    if (dec) {
        memset(out, 0xCC, sizeof out);
        ROW("GetCreationParameters", VT(dec, 4, GUID *, void *, void *, void ***, UINT *)(dec, NULL, NULL, out, NULL, NULL), S_OK);
        ROW("GetCreationParameters, bytes 0 to 99 differ", memcmp(out, mem, 100) != 0, 0);
        ROW("GetCreationParameters, the 4 bytes behind the structure", *(DWORD *)(out + 100), 0xCCCCCCCC);
        IUnknown_Release((IUnknown *)dec);
        dec = NULL;
    }
    ROW("CreateVideoDecoder, 100 bytes in front of a page without access",
        VT(service, 7, const GUID *, void *, void *, void **, UINT, void **)(service, &iid_service, desc, mem + 4096 - 100, &target, 1, &dec), S_OK);
    if (dec) IUnknown_Release((IUnknown *)dec);
    IUnknown_Release((IUnknown *)service);
    VirtualFree(mem, 0, MEM_RELEASE);
}

static void test_connectivity(void)   /* CONST-3: 4 is "constrained": behind a login page */
{
    DWORD hint[3] = { 99, 99, 99 };
    DWORD (WINAPI *get)(void *) = fn("iphlpapi.dll", "GetNetworkConnectivityHint");
    ROW("GetNetworkConnectivityHint", get(hint), 0);
    if (hint[0] != 1) ROW("GetNetworkConnectivityHint, level (or 1 without a network)", hint[0], 3);
}

static void write_file(const char *name, const void *data, DWORD size)
{
    DWORD n;
    HANDLE h = CreateFileA(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(h, data, size, &n, NULL);
    CloseHandle(h);
}
static void test_mci_tempo(void)   /* CONST-5: MCI_SEQ_SET_TEMPO 0x10000, MCI_SEQ_SET_PORT 0x20000 */
{
    static const BYTE mid[] = { 'M', 'T', 'h', 'd', 0, 0, 0, 6, 0, 0, 0, 1, 0, 96, 'M', 'T', 'r', 'k', 0, 0, 0, 18,
        0, 0xFF, 0x51, 3, 0x09, 0x27, 0xC0 /* 100 beats per minute */, 0, 0x90, 0x45, 0x60, 0x60, 0x45, 0, 0, 0xFF, 0x2F, 0 };
    struct { DWORD_PTR cb; DWORD format, audio, tempo, port, slave, master, offset; } set = { 0 };
    char buf[64] = "";
    write_file("constmedia.mid", mid, sizeof mid);
    ROW("open type sequencer", mciSendStringA("open constmedia.mid type sequencer alias cm", NULL, 0, NULL), 0);
    MCIDEVICEID id = mciGetDeviceIDA("cm");
    set.port = 0xFFFFFFFF;   /* MIDI_MAPPER */
    ROW("MCI_SET with MCI_SEQ_SET_PORT", mciSendCommandA(id, 0x80D, 0x20000, (DWORD_PTR)&set), 0);
    set.tempo = 200;
    ROW("MCI_SET with MCI_SEQ_SET_TEMPO", mciSendCommandA(id, 0x80D, 0x10000, (DWORD_PTR)&set), 0);
    mciSendStringA("status cm tempo", buf, sizeof buf, NULL);
    ROW("status tempo after MCI_SEQ_SET_TEMPO", atoi(buf), 200);
    ROW("set tempo 150", mciSendStringA("set cm tempo 150", NULL, 0, NULL), 0);
    mciSendStringA("status cm tempo", buf, sizeof buf, NULL);
    ROW("status tempo after the command string", atoi(buf), 150);
    mciSendStringA("close cm", NULL, 0, NULL);
    DeleteFileA("constmedia.mid");
}

static int starts(const char *name, const char *with)   /* does the file start with this text? */
{
    char buf[16] = "";
    DWORD n;
    HANDLE h = CreateFileA(name, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    ReadFile(h, buf, sizeof buf - 1, &n, NULL);
    CloseHandle(h);
    return !strncmp(buf, with, strlen(with));
}
static void test_tom(void)   /* CONST-8: tomRTF 1, tomText 2 */
{
    static const GUID iid_doc = { 0x8CC497C0, 0xA1DF, 0x11CE, { 0x80, 0x98, 0x00, 0xAA, 0x00, 0x47, 0xBE, 0x5D } };
    LoadLibraryA("msftedit.dll");
    HWND h = CreateWindowExA(0, "RICHEDIT50W", "", WS_POPUP | ES_MULTILINE, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    IUnknown *ole = NULL;
    void *doc = NULL;
    char buf[64] = "";
    SendMessageA(h, EM_GETOLEINTERFACE, 0, (LPARAM)&ole);
    ROW("QueryInterface(ITextDocument)", ole ? IUnknown_QueryInterface(ole, &iid_doc, &doc) : E_FAIL, S_OK);
    if (!doc) return;
    VARIANT rtf, text;
    rtf.vt = text.vt = VT_BSTR;
    rtf.bstrVal = SysAllocString(L"constmedia.rtf"); text.bstrVal = SysAllocString(L"constmedia.txt");
    SetWindowTextA(h, "abc");
    ROW("Save(tomCreateAlways | tomRTF)", VT(doc, 17, VARIANT *, LONG, LONG)(doc, &rtf, 0x21, 0), S_OK);
    ROW("Save(tomRTF) writes RTF", starts("constmedia.rtf", "{\\rtf"), 1);
    ROW("Save(tomCreateAlways | tomText)", VT(doc, 17, VARIANT *, LONG, LONG)(doc, &text, 0x22, 0), S_OK);
    ROW("Save(tomText) writes text", starts("constmedia.txt", "abc"), 1);
    ROW("Open(tomOpenExisting | tomText) of an RTF file", VT(doc, 16, VARIANT *, LONG, LONG)(doc, &rtf, 0x32, 0), S_OK);
    GetWindowTextA(h, buf, sizeof buf);
    ROW("Open(tomText) shows the source", !strncmp(buf, "{\\rtf", 5), 1);
    ROW("Open(tomOpenExisting | tomRTF)", VT(doc, 16, VARIANT *, LONG, LONG)(doc, &rtf, 0x31, 0), S_OK);
    GetWindowTextA(h, buf, sizeof buf);
    ROW("Open(tomRTF) reads the RTF", !strncmp(buf, "abc", 3), 1);
    SysFreeString(rtf.bstrVal); SysFreeString(text.bstrVal);
    IUnknown_Release((IUnknown *)doc);
    IUnknown_Release(ole);
    DestroyWindow(h);
    DeleteFileA("constmedia.rtf"); DeleteFileA("constmedia.txt");
}

/* ==== the other rows ==== */
static DWORD g_open_size, g_open_mode;
static LRESULT CALLBACK acm_proc(DWORD_PTR id, HDRVR h, UINT msg, LPARAM a, LPARAM b)   /* refuses to open: acmDriverAdd takes it back */
{
    (void)id; (void)h; (void)a;
    if (msg == 3 /* DRV_OPEN */) { g_open_size = *(DWORD *)b; return 0; }
    return 1;
}
static LRESULT CALLBACK icm_proc(DWORD_PTR id, HDRVR h, UINT msg, LPARAM a, LPARAM b)   /* a compressor "cm44" */
{
    (void)id; (void)h;
    if (msg == 3 /* DRV_OPEN */) { g_open_mode = ((DWORD *)b)[4]; /* ICOPEN.dwFlags */ return 1; }
    if (msg == 0x5002 /* ICM_GETINFO */) { ((DWORD *)a)[1] = 0x63646976; ((DWORD *)a)[2] = 0x34346D63; return b; }
    return 1;
}
static LRESULT CALLBACK io_proc(LPSTR info, UINT msg, LPARAM a, LPARAM b) { (void)info; (void)msg; (void)a; (void)b; return 0; }

static void test_mm(void)
{
    void *(WINAPI *install)(DWORD, void *, DWORD) = fn("winmm.dll", "mmioInstallIOProc16");
    ROW("mmioInstallIOProc16(MMIO_INSTALLPROC | MMIO_GLOBALPROC) refused", install(0x34346D63, (void *)io_proc, 0x10010000) != (void *)io_proc, 0);   /* 24 */
    install(0x34346D63, NULL, 0x20000 /* MMIO_REMOVEPROC */);

    UINT (WINAPI *task)(void *, HANDLE *, DWORD_PTR) = fn("winmm.dll", "mmTaskCreate");
    ROW("mmTaskCreate(NULL): TASKERR_OUTOFMEMORY", task(NULL, NULL, 0), 2);   /* 76: the refusal is Titania's own, the number Microsoft's */

    DWORD_PTR status[4] = { 0 };   /* MCI_STATUS_PARMS */
    static const char *drivers[] = { "mciwave.dll", "mciseq.dll", "mciavi32.dll" };
    for (int i = 0; i < 3; i++) {   /* 110: MCIERR_INVALID_DEVICE_ID */
        LRESULT (WINAPI *driver)(DWORD_PTR, HDRVR, UINT, LPARAM, LPARAM) = fn(drivers[i], "DriverProc");
        ROW(drivers[i], driver(0x7777, NULL, 0x814 /* MCI_STATUS */, 0x100 /* MCI_STATUS_ITEM */, (LPARAM)status), 257);
    }

    HRESULT (WINAPI *port)(void *, void *, void **) = fn("dmusic32.dll", "CreateCDirectMusicEmulatePort");
    DWORD caps[77] = { sizeof caps };   /* DMUS_PORTCAPS */
    void *p = NULL;
    ROW("CreateCDirectMusicEmulatePort", port(&status, &status, &p), S_OK);
    if (p) {   /* 111 */
        ROW("IDirectMusicPort::GetCaps", VT(p, 11, void *)(p, caps), S_OK);
        ROW("GetCaps, dwFlags: DMUS_PC_SHAREABLE", caps[1], 0x100);
        ROW("GetCaps, dwClass: DMUS_PC_OUTPUTCLASS", caps[6], 1);
        ROW("GetCaps, dwType: DMUS_PORT_WINMM_DRIVER", caps[7], 0);
        IUnknown_Release((IUnknown *)p);
    }

    MMRESULT (WINAPI *add)(HANDLE *, HMODULE, LPARAM, DWORD, DWORD) = fn("msacm32.dll", "acmDriverAddW");
    HANDLE drv = NULL;
    ROW("acmDriverAdd of a driver that does not open: succeeded", !add(&drv, GetModuleHandleA(NULL), (LPARAM)acm_proc, 0, 3 /* FUNCTION */), 0);
    ROW("ACMDRVOPENDESC.cbStruct", g_open_size, sizeof(void *) == 8 ? 44 : 36);   /* 112 */

    DWORD (WINAPI *mid)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR) = fn("wdmaud.drv", "midMessage");
    ROW("midMessage(MIDM_GETNUMDEVS)", mid(0, 53, 0, 0, 0), 0);   /* 113 */

    ULONG (WINAPI *xform)(void *, void *) = fn("gdi32.dll", "XFORMOBJ_iGetXform");
    float m[6] = { 0 };
    ROW("XFORMOBJ_iGetXform: GX_IDENTITY", xform(&g_mock, m), 0);   /* 103 */

    BOOL (WINAPI *bits)(HANDLE, void *, DWORD, DWORD, DWORD, DWORD, void *, DWORD, DWORD, void *, LPARAM) = fn("mscms.dll", "TranslateBitmapBits");
    BYTE px[16] = { 0 };
    SetLastError(0);   /* 114: the format is known, only the transform is not */
    bits((HANDLE)(ULONG_PTR)0xDEAD0, px, 0x505 /* BM_16b_GRAY */, 1, 1, 0, px + 8, 0x505, 0, NULL, 0);
    ROW("TranslateBitmapBits(BM_16b_GRAY) refused as ERROR_INVALID_PARAMETER", GetLastError() == 87, 0);
}

static void test_d3drm(void)   /* CONST-65 */
{
    static const GUID iid_dev2 = { 0x93281501, 0x8cf8, 0x11d0, { 0x89, 0xab, 0x00, 0xa0, 0xc9, 0x05, 0x41, 0x29 } };
    HRESULT (WINAPI *create)(void **) = fn("d3drm.dll", "Direct3DRMCreate");
    void *rm = NULL, *dev = NULL, *d3d = NULL, *d3d2 = NULL, *vp = NULL;
    create(&rm);
    ROW("CreateDeviceFromSurface", VT(rm, 15, void *, void *, void *, void **)(rm, NULL, &g_mock, &g_mock, &dev), S_OK);
    if (!dev) return;
    ROW("GetDirect3DDevice", VT(dev, 33, void **)(dev, &d3d), S_OK);
    if (d3d) {
        ROW("NextViewport without one: D3DERR_NOVIEWPORTS", VT(d3d, 11, void *, void **, DWORD)(d3d, NULL, &vp, 2 /* D3DNEXT_HEAD */), 0x88760304);
        ROW("DeleteViewport of a strange one", VT(d3d, 10, void *)(d3d, &g_mock), 0x88760304);
        ROW("QueryInterface(IDirect3DDevice2)", IUnknown_QueryInterface((IUnknown *)d3d, &iid_dev2, &d3d2), S_OK);
        if (d3d2) {
            ROW("GetCurrentViewport without one: D3DERR_NOCURRENTVIEWPORT", VT(d3d2, 14, void **)(d3d2, &vp), 0x88760307);
            IUnknown_Release((IUnknown *)d3d2);
        }
        IUnknown_Release((IUnknown *)d3d);
    }
    IUnknown_Release((IUnknown *)dev);
    IUnknown_Release((IUnknown *)rm);
}

static void test_dshow(void)
{
    static const GUID iid_ddv = { 0x36d39eb0, 0xdd75, 0x11ce, { 0xbf, 0x0e, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
    BOOL (WINAPI *ic_install)(DWORD, DWORD, LPARAM, char *, UINT) = fn("msvfw32.dll", "ICInstall");
    BOOL (WINAPI *ic_remove)(DWORD, DWORD, UINT) = fn("msvfw32.dll", "ICRemove");
    ICreateDevEnum *de = NULL;
    IEnumMoniker *en = NULL;
    ic_install(0x63646976 /* vidc */, 0x34346D63 /* cm44 */, (LPARAM)icm_proc, NULL, 1 /* ICINSTALL_FUNCTION */);
    CoCreateInstance(&CLSID_SystemDeviceEnum, NULL, CLSCTX_INPROC_SERVER, &IID_ICreateDevEnum, (void **)&de);
    ROW("CreateClassEnumerator(video compressors)", de ? ICreateDevEnum_CreateClassEnumerator(de, &CLSID_VideoCompressorCategory, &en, 0) : E_FAIL, S_OK);
    ROW("the driver is opened with ICMODE_QUERY", g_open_mode, 4);   /* 66 */
    if (en) IEnumMoniker_Release(en);
    if (de) ICreateDevEnum_Release(de);
    ic_remove(0x63646976, 0x34346D63, 0);

    void *dvd = NULL, *cmd = NULL, *vol = NULL, *ddv = NULL;   /* 67 */
    DWORD st[8] = { 0 };   /* AM_DVD_RENDERSTATUS */
    ROW("DVDNavigator", CoCreateInstance(&CLSID_DVDNavigator, NULL, CLSCTX_INPROC_SERVER, &IID_IDvdControl2, &dvd), S_OK);
    if (dvd) {
        ROW("PlayTitle without a disc: VFW_E_DVD_INVALIDDOMAIN", VT(dvd, 3, ULONG, DWORD, void **)(dvd, 1, 0, &cmd), 0x80040277);
        ROW("SelectRelativeButton: VFW_E_DVD_NO_BUTTON", VT(dvd, 17, DWORD)(dvd, 1), 0x80040278);
        IUnknown_Release((IUnknown *)dvd);
    }
    ROW("DvdGraphBuilder", CoCreateInstance(&CLSID_DvdGraphBuilder, NULL, CLSCTX_INPROC_SERVER, &IID_IDvdGraphBuilder, &vol), S_OK);
    if (vol) {
        ROW("RenderDvdVideoVolume without a disc: VFW_E_DVD_RENDERFAIL", VT(vol, 5, const WCHAR *, DWORD, void *)(vol, NULL, 0, st), 0x8004027A);
        IUnknown_Release((IUnknown *)vol);
    }

    IBaseFilter *vr = NULL;   /* 68 */
    IPin *in = NULL;
    CoCreateInstance(&CLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vr);
    if (vr) IBaseFilter_FindPin(vr, L"In", &in);
    ROW("VideoRenderer, pin \"In\"", in != NULL, 1);
    if (!in) return;
    VIDEOINFOHEADER vih = { .bmiHeader = { sizeof(BITMAPINFOHEADER), 64, 64, 1, 32, BI_RGB, 64 * 64 * 4 } };
    AM_MEDIA_TYPE mt = { MEDIATYPE_Video, MEDIASUBTYPE_RGB32, TRUE, FALSE, 64 * 64 * 4, FORMAT_VideoInfo, NULL, sizeof vih, (BYTE *)&vih };
    ROW("ReceiveConnection", IPin_ReceiveConnection(in, (IPin *)&g_mock, &mt), S_OK);
    ROW("QueryInterface(IDirectDrawVideo)", IBaseFilter_QueryInterface(vr, &iid_ddv, &ddv), S_OK);
    if (ddv) {
        DWORD type = 99;
        ROW("GetSurfaceType", VT(ddv, 11, DWORD *)(ddv, &type), S_OK);
        ROW("GetSurfaceType of a connected renderer: AMDDS_RGBOFF", type, 0x10);
        IUnknown_Release((IUnknown *)ddv);
    }
    IPin_Disconnect(in);
    IPin_Release(in);
    IBaseFilter_Release(vr);
}

static void test_mf(void)
{
    static const GUID mime = { 0x6c990d37, 0xbb8e, 0x477a, { 0x85, 0x98, 0x0d, 0x5d, 0x96, 0xfc, 0xd8, 0x8a } };
    static const GUID iid_scheme = { 0x6d4c7b74, 0x52a0, 0x4bb7, { 0xb0, 0xdb, 0x55, 0xf2, 0x9f, 0x47, 0xa6, 0x68 } };   /* IMFSchemeHandler */
    static const GUID app_context = { 0x6c990d32, 0xbb8e, 0x477a, { 0x85, 0x98, 0x0d, 0x5d, 0x96, 0xfc, 0xd8, 0x8a } };
    ROW("MFStartup", MFStartup(0x20070, 0), S_OK);

    static BYTE mp3[60 * 417];   /* silent frames: MPEG 1 layer III, 128 kbit/s, 44100 Hz */
    for (int i = 0; i < 60; i++) memcpy(mp3 + i * 417, "\xFF\xFB\x90\x00", 4);
    write_file("constmedia.mp3", mp3, sizeof mp3);
    IMFSourceResolver *res = NULL;
    IMFMediaSource *src = NULL;
    IMFPresentationDescriptor *pd = NULL;
    IUnknown *unk = NULL;
    MF_OBJECT_TYPE type;
    WCHAR path[MAX_PATH], text[64] = L"";
    GetFullPathNameW(L"constmedia.mp3", MAX_PATH, path, NULL);
    MFCreateSourceResolver(&res);
    ROW("CreateObjectFromURL", IMFSourceResolver_CreateObjectFromURL(res, path, 1 /* MF_RESOLUTION_MEDIASOURCE */, NULL, &type, &unk), S_OK);
    if (unk) {   /* 23 */
        IUnknown_QueryInterface(unk, &IID_IMFMediaSource, (void **)&src);
        IMFMediaSource_CreatePresentationDescriptor(src, &pd);
        ROW("MF_PD_MIME_TYPE of an MP3 file", IMFPresentationDescriptor_GetString(pd, &mime, text, 64, NULL), S_OK);
        ROW("MF_PD_MIME_TYPE starts with audio/", !wcsncmp(text, L"audio/", 6), 1);
        ROW("MF_PD_APP_CONTEXT", IMFPresentationDescriptor_GetItem(pd, &app_context, NULL), 0xC00D36E6 /* MF_E_ATTRIBUTENOTFOUND */);
        IMFPresentationDescriptor_Release(pd);
        IMFMediaSource_Shutdown(src);
        IMFMediaSource_Release(src);
        IUnknown_Release(unk);
    }
    IMFSourceResolver_Release(res);
    DeleteFileA("constmedia.mp3");

    HRESULT (WINAPI *plugin)(const GUID *, void **) = fn("mf.dll", "MFCreateSoundEventSchemePlugin");
    void *sh = NULL;
    IMFAsyncResult *ar = NULL;
    MFCreateAsyncResult(NULL, NULL, NULL, &ar);
    ROW("MFCreateSoundEventSchemePlugin", plugin(&iid_scheme, &sh), S_OK);
    if (sh && ar) {   /* 72 */
        type = 99;
        IMFAsyncResult_SetStatus(ar, E_FAIL);
        ROW("EndCreateObject", VT(sh, 4, IMFAsyncResult *, MF_OBJECT_TYPE *, IUnknown **)(sh, ar, &type, &unk), E_FAIL);
        ROW("EndCreateObject without an object: MF_OBJECT_INVALID", type, 2);
    }
    if (sh) IUnknown_Release((IUnknown *)sh);
    if (ar) IMFAsyncResult_Release(ar);

    IMFPresentationTimeSource *ts = NULL;
    MFCLOCK_PROPERTIES prop = { 0 };
    MFCreateSystemTimeSource(&ts);
    ROW("IMFClock::GetProperties", IMFPresentationTimeSource_GetProperties(ts, &prop), S_OK);
    ROW("dwClockTolerance: MFCLOCK_TOLERANCE_UNKNOWN", prop.dwClockTolerance, 50000);   /* 74 */
    IMFPresentationTimeSource_Release(ts);
    MFShutdown();
}

int main(void)
{
    for (int i = 0; i < 64; i++) g_vt[i] = (void *)m_no;
    g_vt[0] = (void *)m_qi; g_vt[1] = g_vt[2] = (void *)m_ref;
    g_vt[9] = (void *)m_dir;    /* IPin::QueryDirection */
    g_vt[12] = (void *)m_att;   /* IDirectDrawSurface::GetAttachedSurface */
    CoInitialize(NULL);
    test_dxva2(); test_connectivity(); test_mci_tempo(); test_tom();
    test_mm(); test_d3drm(); test_dshow(); test_mf();
    CoUninitialize();
    printf(g_fail ? "test_const_media_1440: %d failed\n" : "test_const_media_1440: all OK\n", g_fail);
    return g_fail != 0;
}
