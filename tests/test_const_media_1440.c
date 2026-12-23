/* Wave 1440: numbers, ids and layouts of Microsoft's headers that Titania had wrong (titania-patches scans/scan-constants.md, CONST-*;
 * not recorded on Windows). The expected values are literals from Microsoft's headers, not MinGW's names: MinGW has some of them wrong
 * too. Rows that need the objects of another test stand there: crypt32 (9), wave_1333 (6). */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <mmsystem.h>
#include <ole2.h>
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

/* stands in for an IDirect3DDevice9 and a render target */
static HRESULT WINAPI m_qi(void *o, const GUID *iid, void **out) { (void)o; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI m_ref(void *o) { (void)o; return 2; }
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

int main(void)
{
    for (int i = 0; i < 64; i++) g_vt[i] = (void *)m_no;
    g_vt[0] = (void *)m_qi; g_vt[1] = g_vt[2] = (void *)m_ref;
    CoInitialize(NULL);
    test_dxva2(); test_connectivity(); test_mci_tempo(); test_tom();
    CoUninitialize();
    printf(g_fail ? "test_const_media_1440: %d failed\n" : "test_const_media_1440: all OK\n", g_fail);
    return g_fail != 0;
}
