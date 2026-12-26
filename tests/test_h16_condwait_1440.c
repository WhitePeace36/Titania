/*
 * Hunt-16 Condwait & Pure-Leaf Regression Test:
 *   - SIB-H16IO-7  (comctl32): subclass chain waits & installer UnwindUndo on TerminateThread / ExitProcess
 *   - SIB-H16IO-10 (winmm_wave, winmm_midi): waveOutOpen/Close, waveInOpen/Close, midiOutOpen in DLL_PROCESS_DETACH
 *   - SIB-H16IO-11 (rpc_rt, cfgmgr32_ext): RpcMgmtWaitServerListen & DevCloseObjectQuery in DLL_PROCESS_DETACH
 *   - SIB-H16IO-14 (schannel, crypt32_ext, ws2_32_dns): GetAddrInfoExCancel & I_CryptUninstallAsn1Module in DLL_PROCESS_DETACH
 *   - SIB-H16IO-15 (msacm, audio): acmStreamClose & IAudioEndpointVolume in DLL_PROCESS_DETACH
 *   - NW-PERF TT_LEAF() parity: __std_type_info_compare, IAudioClock::GetFrequency/GetCharacteristics
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <endpointvolume.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <commctrl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

/* ---- DLL_PROCESS_DETACH child modes ---- */
enum DetachMode {
    MODE_NONE = 0,
    MODE_DNS_CANCEL = 1,
    MODE_DEVQUERY_CLOSE = 2,
    MODE_RPC_WAIT = 3,
    MODE_WAVE_MIDI_EXIT = 4,
    MODE_ACM_CRYPT_AUDIO_EXIT = 5,
};

static volatile LONG g_detach_mode = MODE_NONE;
static HANDLE g_dns_cancel_h = NULL;
static HANDLE g_dq_h = NULL;
static HANDLE g_acm_h = NULL;
static DWORD g_asn1_h = 0;
static IAudioEndpointVolume *g_ep_vol = NULL;
static HWND g_sub_hwnd = NULL;

typedef int (WINAPI *fn_GetAddrInfoExW)(PCWSTR, PCWSTR, DWORD, LPGUID, const void *, void **, struct timeval *, LPOVERLAPPED, void *, LPHANDLE);
typedef int (WINAPI *fn_GetAddrInfoExCancel)(LPHANDLE);
typedef void (WINAPI *fn_FreeAddrInfoExW)(void *);
typedef void (WINAPI *fn_DQCallback)(HANDLE, void *, const void *);
typedef HRESULT (WINAPI *fn_DevCreateObjectQuery)(DWORD, ULONG, ULONG, const void *, ULONG, const void *, fn_DQCallback, void *, HANDLE *);
typedef void (WINAPI *fn_DevCloseObjectQuery)(HANDLE);
typedef LONG (WINAPI *fn_RpcServerUseProtseqW)(const WCHAR *, unsigned, void *);
typedef LONG (WINAPI *fn_RpcServerListen)(unsigned, unsigned, unsigned);
typedef LONG (WINAPI *fn_RpcMgmtWaitServerListen)(void);
typedef LONG (WINAPI *fn_RpcMgmtStopServerListening)(void *);
typedef DWORD (WINAPI *fn_I_CryptInstallAsn1Module)(void *, DWORD, void *);
typedef BOOL (WINAPI *fn_I_CryptUninstallAsn1Module)(DWORD);
typedef MMRESULT (WINAPI *fn_acmStreamOpen)(HANDLE *, HANDLE, LPWAVEFORMATEX, LPWAVEFORMATEX, void *, DWORD_PTR, DWORD_PTR, DWORD);
typedef MMRESULT (WINAPI *fn_acmStreamClose)(HANDLE, DWORD);
typedef BOOL (WINAPI *fn_SetWindowSubclass)(HWND, SUBCLASSPROC, UINT_PTR, DWORD_PTR);
typedef BOOL (WINAPI *fn_GetWindowSubclass)(HWND, SUBCLASSPROC, UINT_PTR, DWORD_PTR *);
typedef BOOL (WINAPI *fn_RemoveWindowSubclass)(HWND, SUBCLASSPROC, UINT_PTR);
typedef LRESULT (WINAPI *fn_DefSubclassProc)(HWND, UINT, WPARAM, LPARAM);

static fn_GetAddrInfoExCancel pGetAddrInfoExCancel = NULL;
static fn_DevCloseObjectQuery pDevCloseObjectQuery = NULL;
static fn_RpcMgmtWaitServerListen pRpcMgmtWaitServerListen = NULL;
static fn_I_CryptUninstallAsn1Module pI_CryptUninstallAsn1Module = NULL;
static fn_acmStreamClose pAcmStreamClose = NULL;
static fn_RemoveWindowSubclass pRemoveWindowSubclass = NULL;

static LRESULT CALLBACK dummy_subclass(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    (void)id; (void)ref;
    HMODULE cc = GetModuleHandleA("comctl32.dll");
    fn_DefSubclassProc def = cc ? (fn_DefSubclassProc)GetProcAddress(cc, "DefSubclassProc") : NULL;
    if (!def && cc) def = (fn_DefSubclassProc)GetProcAddress(cc, MAKEINTRESOURCEA(413));
    return def ? def(h, m, w, l) : DefWindowProcW(h, m, w, l);
}

static void WINAPI detach_tls_callback(PVOID dll, DWORD reason, PVOID reserved)
{
    (void)dll; (void)reserved;
    if (reason != DLL_PROCESS_DETACH) return;
    LONG mode = g_detach_mode;
    if (mode == MODE_DNS_CANCEL && pGetAddrInfoExCancel && g_dns_cancel_h) {
        pGetAddrInfoExCancel(&g_dns_cancel_h);
    } else if (mode == MODE_DEVQUERY_CLOSE && pDevCloseObjectQuery && g_dq_h) {
        pDevCloseObjectQuery(g_dq_h);
    } else if (mode == MODE_RPC_WAIT && pRpcMgmtWaitServerListen) {
        pRpcMgmtWaitServerListen();
    } else if (mode == MODE_WAVE_MIDI_EXIT) {
        WAVEFORMATEX wfx;
        memset(&wfx, 0, sizeof wfx);
        wfx.wFormatTag = WAVE_FORMAT_PCM;
        wfx.nChannels = 2;
        wfx.nSamplesPerSec = 44100;
        wfx.wBitsPerSample = 16;
        wfx.nBlockAlign = 4;
        wfx.nAvgBytesPerSec = 44100 * 4;
        HWAVEOUT hwo = NULL;
        MMRESULT r1 = waveOutOpen(&hwo, WAVE_MAPPER, &wfx, 0, 0, CALLBACK_NULL);
        if (r1 != MMSYSERR_NODRIVER || hwo != NULL) TerminateProcess(GetCurrentProcess(), 61);
        HWAVEIN hwi = NULL;
        MMRESULT r2 = waveInOpen(&hwi, WAVE_MAPPER, &wfx, 0, 0, CALLBACK_NULL);
        if (r2 != MMSYSERR_NODRIVER || hwi != NULL) TerminateProcess(GetCurrentProcess(), 62);
        HMIDIOUT hmo = NULL;
        MMRESULT r3 = midiOutOpen(&hmo, MIDI_MAPPER, 0, 0, CALLBACK_NULL);
        if (r3 != MMSYSERR_NODRIVER || hmo != NULL) TerminateProcess(GetCurrentProcess(), 63);
        MMRESULT r4 = midiOutOpen(&hmo, MIDI_MAPPER, 0, 0, CALLBACK_NULL);
        if (r4 != MMSYSERR_NODRIVER || hmo != NULL) TerminateProcess(GetCurrentProcess(), 64);
    } else if (mode == MODE_ACM_CRYPT_AUDIO_EXIT) {
        if (pAcmStreamClose && g_acm_h) pAcmStreamClose(g_acm_h, 0);
        if (pI_CryptUninstallAsn1Module && g_asn1_h) pI_CryptUninstallAsn1Module(g_asn1_h);
        if (g_ep_vol) {
            IAudioEndpointVolume_SetMute(g_ep_vol, TRUE, NULL);
            IAudioEndpointVolume_Release(g_ep_vol);
            g_ep_vol = NULL;
        }
        if (pRemoveWindowSubclass && g_sub_hwnd)
            pRemoveWindowSubclass(g_sub_hwnd, dummy_subclass, 77);
    }
}

__attribute__((used, section(".CRT$XLB")))
static const PIMAGE_TLS_CALLBACK g_detach_tls_cb = detach_tls_callback;

static HANDLE g_dq_entered = NULL;
static HANDLE g_dq_block = NULL;

static void WINAPI blocking_dq_cb(HANDLE q, void *ctx, const void *data)
{
    (void)q; (void)ctx; (void)data;
    if (g_dq_entered) SetEvent(g_dq_entered);
    if (g_dq_block) WaitForSingleObject(g_dq_block, 15000);
}

static int run_child(const char *arg, DWORD timeout_ms, DWORD *out_code)
{
    char self[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, arg);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        printf("FAIL: CreateProcess(%s) err=%lu\n", arg, (unsigned long)GetLastError());
        g_fails++;
        return 0;
    }
    DWORD w = WaitForSingleObject(pi.hProcess, timeout_ms);
    DWORD code = 99;
    if (w == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 124);
        WaitForSingleObject(pi.hProcess, 1000);
        code = 124;
    } else {
        GetExitCodeProcess(pi.hProcess, &code);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (out_code) *out_code = code;
    return w == WAIT_OBJECT_0;
}

static int child_dns_cancel(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return 10;
    HMODULE ws = LoadLibraryA("ws2_32.dll");
    fn_GetAddrInfoExW pGai = ws ? (fn_GetAddrInfoExW)GetProcAddress(ws, "GetAddrInfoExW") : NULL;
    pGetAddrInfoExCancel = ws ? (fn_GetAddrInfoExCancel)GetProcAddress(ws, "GetAddrInfoExCancel") : NULL;
    if (!pGai || !pGetAddrInfoExCancel) return 11;
    static OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    static void *res = NULL;
    int r = pGai(L"slow.titania.invalid", NULL, 12 /* NS_DNS */, NULL, NULL, &res, NULL, &ov, NULL, &g_dns_cancel_h);
    if (r != WSA_IO_PENDING || !g_dns_cancel_h) return 12;
    g_detach_mode = MODE_DNS_CANCEL;
    ExitProcess(42);
    return 13;
}

static int child_devquery_close(void)
{
    HMODULE cm = LoadLibraryA("cfgmgr32.dll");
    fn_DevCreateObjectQuery pCreate = cm ? (fn_DevCreateObjectQuery)GetProcAddress(cm, "DevCreateObjectQuery") : NULL;
    pDevCloseObjectQuery = cm ? (fn_DevCloseObjectQuery)GetProcAddress(cm, "DevCloseObjectQuery") : NULL;
    if (!pCreate || !pDevCloseObjectQuery) return 20;
    g_dq_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_dq_block = CreateEventW(NULL, TRUE, FALSE, NULL);
    HRESULT hr = pCreate(1 /* DevObjectTypeDeviceInterface */, 0, 0, NULL, 0, NULL, blocking_dq_cb, NULL, &g_dq_h);
    if (FAILED(hr) || !g_dq_h) return 21;
    if (WaitForSingleObject(g_dq_entered, 2000) != WAIT_OBJECT_0) return 22;
    g_detach_mode = MODE_DEVQUERY_CLOSE;
    ExitProcess(42);
    return 23;
}

static int child_rpc_wait(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    fn_RpcServerUseProtseqW pProt = rpc ? (fn_RpcServerUseProtseqW)GetProcAddress(rpc, "RpcServerUseProtseqW") : NULL;
    fn_RpcServerListen pListen = rpc ? (fn_RpcServerListen)GetProcAddress(rpc, "RpcServerListen") : NULL;
    pRpcMgmtWaitServerListen = rpc ? (fn_RpcMgmtWaitServerListen)GetProcAddress(rpc, "RpcMgmtWaitServerListen") : NULL;
    if (!pProt || !pListen || !pRpcMgmtWaitServerListen) return 30;
    if (pProt(L"ncalrpc", 10, NULL) != 0) return 31;
    if (pListen(1, 10, 1 /* dontwait */) != 0) return 32;
    g_detach_mode = MODE_RPC_WAIT;
    ExitProcess(42);
    return 33;
}

static int child_wave_midi_exit(void)
{
    g_detach_mode = MODE_WAVE_MIDI_EXIT;
    ExitProcess(42);
    return 43;
}

static int child_acm_crypt_audio_exit(void)
{
    HMODULE acm = LoadLibraryA("msacm32.dll");
    fn_acmStreamOpen pOpen = acm ? (fn_acmStreamOpen)GetProcAddress(acm, "acmStreamOpen") : NULL;
    pAcmStreamClose = acm ? (fn_acmStreamClose)GetProcAddress(acm, "acmStreamClose") : NULL;
    if (pOpen && pAcmStreamClose) {
        WAVEFORMATEX src, dst;
        memset(&src, 0, sizeof src);
        src.wFormatTag = WAVE_FORMAT_PCM; src.nChannels = 1; src.nSamplesPerSec = 44100;
        src.wBitsPerSample = 16; src.nBlockAlign = 2; src.nAvgBytesPerSec = 88200;
        dst = src; dst.nSamplesPerSec = 22050; dst.nAvgBytesPerSec = 44100;
        pOpen(&g_acm_h, NULL, &src, &dst, NULL, 0, 0, 0);
    }
    HMODULE c32 = LoadLibraryA("crypt32.dll");
    fn_I_CryptInstallAsn1Module pInst = c32 ? (fn_I_CryptInstallAsn1Module)GetProcAddress(c32, "I_CryptInstallAsn1Module") : NULL;
    pI_CryptUninstallAsn1Module = c32 ? (fn_I_CryptUninstallAsn1Module)GetProcAddress(c32, "I_CryptUninstallAsn1Module") : NULL;
    static BYTE dummy_mod[64];
    if (pInst && pI_CryptUninstallAsn1Module)
        g_asn1_h = pInst(dummy_mod, 0, NULL);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IMMDeviceEnumerator *en = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en)) && en) {
        IMMDevice *dev = NULL;
        if (SUCCEEDED(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev)) && dev) {
            IMMDevice_Activate(dev, &IID_IAudioEndpointVolume, CLSCTX_ALL, NULL, (void **)&g_ep_vol);
            IMMDevice_Release(dev);
        }
        IMMDeviceEnumerator_Release(en);
    }

    HMODULE cc = LoadLibraryA("comctl32.dll");
    fn_SetWindowSubclass pSet = cc ? (fn_SetWindowSubclass)GetProcAddress(cc, "SetWindowSubclass") : NULL;
    if (!pSet && cc) pSet = (fn_SetWindowSubclass)GetProcAddress(cc, MAKEINTRESOURCEA(410));
    pRemoveWindowSubclass = cc ? (fn_RemoveWindowSubclass)GetProcAddress(cc, "RemoveWindowSubclass") : NULL;
    if (!pRemoveWindowSubclass && cc) pRemoveWindowSubclass = (fn_RemoveWindowSubclass)GetProcAddress(cc, MAKEINTRESOURCEA(412));
    g_sub_hwnd = CreateWindowExW(0, L"STATIC", L"h16", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    if (pSet && g_sub_hwnd) pSet(g_sub_hwnd, dummy_subclass, 77, 123);

    g_detach_mode = MODE_ACM_CRYPT_AUDIO_EXIT;
    ExitProcess(42);
    return 53;
}

/* ---- Direct functional checks for TT_LEAF() targets & comctl32 subclass ---- */
typedef struct {
    void *undecorated;
    char decorated[64];
} TypeInfoData;

typedef int (__cdecl *fn_type_info_compare)(const TypeInfoData *, const TypeInfoData *);

static void test_leaf_exports(void)
{
    HMODULE vc = LoadLibraryA("msvcrt.dll");
    fn_type_info_compare pCmp = vc ? (fn_type_info_compare)GetProcAddress(vc, "__std_type_info_compare") : NULL;
    CHECK(pCmp != NULL, "msvcrt.__std_type_info_compare missing");
    if (pCmp) {
        TypeInfoData a, b, c;
        memset(&a, 0, sizeof a); memset(&b, 0, sizeof b); memset(&c, 0, sizeof c);
        strcpy(a.decorated, ".H");
        strcpy(b.decorated, ".H");
        strcpy(c.decorated, ".N");
        CHECK(pCmp(&a, &a) == 0, "type_info_compare same ptr");
        CHECK(pCmp(&a, &b) == 0, "type_info_compare equal name");
        CHECK(pCmp(&a, &c) < 0, "type_info_compare less");
        CHECK(pCmp(&c, &a) > 0, "type_info_compare greater");
    }

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx hr=0x%lx", (unsigned long)hr);
    IMMDeviceEnumerator *en = NULL;
    hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(SUCCEEDED(hr) && en, "CoCreateInstance MMDeviceEnumerator hr=0x%lx", (unsigned long)hr);
    if (en) {
        IMMDevice *dev = NULL;
        hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
        CHECK(SUCCEEDED(hr) && dev, "GetDefaultAudioEndpoint hr=0x%lx", (unsigned long)hr);
        if (dev) {
            IAudioClient *ac = NULL;
            hr = IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
            CHECK(SUCCEEDED(hr) && ac, "Activate IAudioClient hr=0x%lx", (unsigned long)hr);
            if (ac) {
                WAVEFORMATEX *mix = NULL;
                hr = IAudioClient_GetMixFormat(ac, &mix);
                CHECK(SUCCEEDED(hr) && mix, "GetMixFormat hr=0x%lx", (unsigned long)hr);
                if (mix) {
                    hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 1000000, 0, mix, NULL);
                    CHECK(SUCCEEDED(hr), "IAudioClient::Initialize hr=0x%lx", (unsigned long)hr);
                    if (SUCCEEDED(hr)) {
                        IAudioClock *clk = NULL;
                        hr = IAudioClient_GetService(ac, &IID_IAudioClock, (void **)&clk);
                        CHECK(SUCCEEDED(hr) && clk, "GetService IAudioClock hr=0x%lx", (unsigned long)hr);
                        if (clk) {
                            UINT64 freq = 0;
                            DWORD chars = 0;
                            CHECK(IAudioClock_GetFrequency(clk, NULL) == E_POINTER, "GetFrequency(NULL)");
                            CHECK(IAudioClock_GetFrequency(clk, &freq) == S_OK && freq > 0, "GetFrequency freq=%llu", (unsigned long long)freq);
                            CHECK(IAudioClock_GetCharacteristics(clk, NULL) == E_POINTER, "GetCharacteristics(NULL)");
                            CHECK(IAudioClock_GetCharacteristics(clk, &chars) == S_OK && chars == 1, "GetCharacteristics=%lu", (unsigned long)chars);
                            IAudioClock_Release(clk);
                        }
                    }
                    CoTaskMemFree(mix);
                }
                IAudioClient_Release(ac);
            }
            IMMDevice_Release(dev);
        }
        IMMDeviceEnumerator_Release(en);
    }

    HMODULE cc = LoadLibraryA("comctl32.dll");
    fn_SetWindowSubclass pSet = cc ? (fn_SetWindowSubclass)GetProcAddress(cc, "SetWindowSubclass") : NULL;
    if (!pSet && cc) pSet = (fn_SetWindowSubclass)GetProcAddress(cc, MAKEINTRESOURCEA(410));
    fn_GetWindowSubclass pGet = cc ? (fn_GetWindowSubclass)GetProcAddress(cc, "GetWindowSubclass") : NULL;
    if (!pGet && cc) pGet = (fn_GetWindowSubclass)GetProcAddress(cc, MAKEINTRESOURCEA(411));
    fn_RemoveWindowSubclass pRem = cc ? (fn_RemoveWindowSubclass)GetProcAddress(cc, "RemoveWindowSubclass") : NULL;
    if (!pRem && cc) pRem = (fn_RemoveWindowSubclass)GetProcAddress(cc, MAKEINTRESOURCEA(412));
    CHECK(pSet && pGet && pRem, "comctl32 subclass exports missing");
    if (pSet && pGet && pRem) {
        HWND hw = CreateWindowExW(0, L"STATIC", L"sub", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(hw != NULL, "CreateWindowExW STATIC failed");
        if (hw) {
            DWORD_PTR ref = 0;
            CHECK(pSet(hw, dummy_subclass, 1, 0x1234), "SetWindowSubclass failed");
            CHECK(pGet(hw, dummy_subclass, 1, &ref) && ref == 0x1234, "GetWindowSubclass ref=%Ix", (size_t)ref);
            CHECK(pRem(hw, dummy_subclass, 1), "RemoveWindowSubclass failed");
            CHECK(!pGet(hw, dummy_subclass, 1, &ref), "GetWindowSubclass after remove");
            DestroyWindow(hw);
        }
    }

    /* Normal waveOutOpen/Close round-trip (regression check: worker thread handle finished check must not false-trigger) */
    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof wfx);
    wfx.wFormatTag = WAVE_FORMAT_PCM; wfx.nChannels = 2; wfx.nSamplesPerSec = 44100;
    wfx.wBitsPerSample = 16; wfx.nBlockAlign = 4; wfx.nAvgBytesPerSec = 44100 * 4;
    HWAVEOUT hwo = NULL;
    MMRESULT mr = waveOutOpen(&hwo, WAVE_MAPPER, &wfx, 0, 0, CALLBACK_NULL);
    CHECK(mr == MMSYSERR_NOERROR && hwo != NULL, "normal waveOutOpen failed mr=%u", (unsigned)mr);
    if (hwo) CHECK(waveOutClose(hwo) == MMSYSERR_NOERROR, "normal waveOutClose failed");
}

int main(int argc, char **argv)
{
    if (argc > 1) {
        if (!strcmp(argv[1], "dns_cancel")) return child_dns_cancel();
        if (!strcmp(argv[1], "devquery_close")) return child_devquery_close();
        if (!strcmp(argv[1], "rpc_wait")) return child_rpc_wait();
        if (!strcmp(argv[1], "wave_midi_exit")) return child_wave_midi_exit();
        if (!strcmp(argv[1], "acm_crypt_audio_exit")) return child_acm_crypt_audio_exit();
        return 90;
    }

    test_leaf_exports();

    const char *modes[] = { "dns_cancel", "devquery_close", "rpc_wait", "wave_midi_exit", "acm_crypt_audio_exit" };
    for (int i = 0; i < (int)(sizeof(modes) / sizeof(modes[0])); i++) {
        DWORD code = 0;
        int ok = run_child(modes[i], 1800, &code);
        CHECK(ok && code == 42, "child %s hung or bad exit: ok=%d code=%lu", modes[i], ok, (unsigned long)code);
    }

    if (g_fails == 0) {
        printf("TEST_H16_CONDWAIT_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    printf("TEST_H16_CONDWAIT_1440 FAILED (%d)\n", g_fails);
    fflush(stdout);
    return 1;
}
