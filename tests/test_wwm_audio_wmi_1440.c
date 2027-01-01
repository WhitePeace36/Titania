/* Regression test for Where Winds Meet log bugs (#6953):
 *   1. WMI CIMV2 Win32_InstalledWin32Program (+ Win32_InstalledStoreProgram, Win32_Product):
 *      known-empty classes return S_OK with 0 rows and appear in CreateClassEnum.
 *   2. Winsock getaddrinfo(..., AI_NUMERICHOST) preserves WSAHOST_NOT_FOUND parity on hostnames
 *      while suppressing noisy trace_gai failure logs under TITANIA_DEBUG=2.
 *   3. waveOutOpen / midiOutOpen + self-TerminateProcess(GetCurrentProcess(), 0) exits cleanly
 *      without spawning audio reopen threads or logging spurious device-lost/disconnected errors. */
#define COBJMACROS
#define INITGUID
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <mmsystem.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>
#include <stdio.h>
#include <string.h>

static volatile LONG g_fails = 0;
#define CHECK(c, fmt, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

static int check_wmi_empty_class(IWbemServices *svc, const WCHAR *query_str, const char *label)
{
    BSTR wql = SysAllocString(L"WQL");
    BSTR q = SysAllocString(query_str);
    IEnumWbemClassObject *en = NULL;
    HRESULT hr = IWbemServices_ExecQuery(svc, wql, q,
        WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
    CHECK(hr == S_OK && en != NULL, "ExecQuery(%s) hr=0x%08lx", label, (unsigned long)hr);
    if (en) {
        IWbemClassObject *obj = NULL;
        ULONG got = 99;
        HRESULT nhr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &got);
        CHECK(nhr == (HRESULT)WBEM_S_FALSE && got == 0 && obj == NULL,
              "Next(%s) nhr=0x%08lx got=%lu", label, (unsigned long)nhr, (unsigned long)got);
        if (obj) IWbemClassObject_Release(obj);
        IEnumWbemClassObject_Release(en);
    }
    SysFreeString(q);
    SysFreeString(wql);
    return 1;
}

static void test_wmi_classes(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    IWbemLocator *loc = NULL;
    hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance(WbemLocator) hr=0x%08lx", (unsigned long)hr);
    if (!loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices *svc = NULL;
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc != NULL, "ConnectServer(ROOT\\CIMV2) hr=0x%08lx", (unsigned long)hr);
    if (!svc) { IWbemLocator_Release(loc); return; }

    check_wmi_empty_class(svc, L"SELECT Name,ProgramId,Vendor,Version FROM Win32_InstalledWin32Program",
                          "Win32_InstalledWin32Program");
    check_wmi_empty_class(svc, L"SELECT Name,Version FROM Win32_InstalledStoreProgram",
                          "Win32_InstalledStoreProgram");
    check_wmi_empty_class(svc, L"SELECT Name,Version FROM Win32_Product",
                          "Win32_Product");

    /* Genuinely unknown class must still return WBEM_E_INVALID_CLASS */
    {
        BSTR wql = SysAllocString(L"WQL");
        BSTR q = SysAllocString(L"SELECT Name FROM Win32_NoSuchClass_1440");
        IEnumWbemClassObject *en = NULL;
        HRESULT bhr = IWbemServices_ExecQuery(svc, wql, q, WBEM_FLAG_FORWARD_ONLY, NULL, &en);
        if (bhr == S_OK && en) {
            IWbemClassObject *obj = NULL;
            ULONG got = 0;
            bhr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &got);
            if (obj) IWbemClassObject_Release(obj);
            IEnumWbemClassObject_Release(en);
        }
        CHECK(bhr == (HRESULT)WBEM_E_INVALID_CLASS, "unknown class hr=0x%08lx", (unsigned long)bhr);
        SysFreeString(q);
        SysFreeString(wql);
    }

    /* All 3 classes must appear in ROOT\CIMV2 CreateClassEnum */
    IEnumWbemClassObject *cen = NULL;
    hr = IWbemServices_CreateClassEnum(svc, NULL, WBEM_FLAG_DEEP, NULL, &cen);
    CHECK(hr == S_OK && cen != NULL, "CreateClassEnum hr=0x%08lx", (unsigned long)hr);
    if (cen) {
        int found_win32 = 0, found_store = 0, found_prod = 0;
        for (;;) {
            IWbemClassObject *co = NULL;
            ULONG got = 0;
            HRESULT nhr = IEnumWbemClassObject_Next(cen, WBEM_INFINITE, 1, &co, &got);
            if (nhr != S_OK || got == 0 || !co) break;
            VARIANT v;
            VariantInit(&v);
            if (IWbemClassObject_Get(co, L"__CLASS", 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_BSTR && V_BSTR(&v)) {
                if (!lstrcmpiW(V_BSTR(&v), L"Win32_InstalledWin32Program")) found_win32 = 1;
                else if (!lstrcmpiW(V_BSTR(&v), L"Win32_InstalledStoreProgram")) found_store = 1;
                else if (!lstrcmpiW(V_BSTR(&v), L"Win32_Product")) found_prod = 1;
            }
            VariantClear(&v);
            IWbemClassObject_Release(co);
        }
        CHECK(found_win32, "CreateClassEnum missing Win32_InstalledWin32Program");
        CHECK(found_store, "CreateClassEnum missing Win32_InstalledStoreProgram");
        CHECK(found_prod, "CreateClassEnum missing Win32_Product");
        IEnumWbemClassObject_Release(cen);
    }

    /* GetObject on all 3 known-empty class paths returns WBEM_GENUS_CLASS with canonical __CLASS */
    {
        static const struct { const WCHAR *path; const WCHAR *canon; } cases[] = {
            { L"win32_installedwin32program", L"Win32_InstalledWin32Program" },
            { L"Win32_InstalledStoreProgram", L"Win32_InstalledStoreProgram" },
            { L"Win32_Product",               L"Win32_Product" },
        };
        for (int i = 0; i < 3; i++) {
            BSTR path = SysAllocString(cases[i].path);
            IWbemClassObject *co = NULL;
            HRESULT ghr = IWbemServices_GetObject(svc, path, 0, NULL, &co, NULL);
            CHECK(ghr == S_OK && co != NULL, "GetObject(%ls) hr=0x%08lx", cases[i].path, (unsigned long)ghr);
            if (co) {
                VARIANT vg, vc;
                VariantInit(&vg);
                VariantInit(&vc);
                CHECK(IWbemClassObject_Get(co, L"__GENUS", 0, &vg, NULL, NULL) == S_OK &&
                      V_VT(&vg) == VT_I4 && V_I4(&vg) == WBEM_GENUS_CLASS,
                      "GetObject(%ls) __GENUS vt=%u val=%ld", cases[i].path, (unsigned)V_VT(&vg), (long)V_I4(&vg));
                CHECK(IWbemClassObject_Get(co, L"__CLASS", 0, &vc, NULL, NULL) == S_OK &&
                      V_VT(&vc) == VT_BSTR && V_BSTR(&vc) && !wcscmp(V_BSTR(&vc), cases[i].canon),
                      "GetObject(%ls) __CLASS mismatch", cases[i].path);
                VariantClear(&vg);
                VariantClear(&vc);
                IWbemClassObject_Release(co);
            }
            SysFreeString(path);
        }
        /* Unknown class and missing instance path must still return WBEM_E_NOT_FOUND */
        static const WCHAR *const missing[] = {
            L"Win32_NoSuchClass_1440",
            L"Win32_Product.Name=\"x\"",
        };
        for (int i = 0; i < 2; i++) {
            BSTR path = SysAllocString(missing[i]);
            IWbemClassObject *co = (IWbemClassObject *)(uintptr_t)0xdeadbeef;
            HRESULT ghr = IWbemServices_GetObject(svc, path, 0, NULL, &co, NULL);
            CHECK(ghr == (HRESULT)WBEM_E_NOT_FOUND && co == NULL,
                  "GetObject(%ls) hr=0x%08lx co=%p", missing[i], (unsigned long)ghr, (void *)co);
            SysFreeString(path);
        }
    }

    IWbemServices_Release(svc);
    IWbemLocator_Release(loc);
    CoUninitialize();
}

static void test_dns_numerichost(void)
{
    WSADATA wsa;
    int sr = WSAStartup(MAKEWORD(2, 2), &wsa);
    CHECK(sr == 0, "WSAStartup rc=%d", sr);
    if (sr != 0) return;

    struct addrinfo hints;
    memset(&hints, 0, sizeof hints);
    hints.ai_flags = AI_NUMERICHOST;
    hints.ai_family = AF_UNSPEC;

    struct addrinfo *res = (struct addrinfo *)(uintptr_t)0xdeadbeef;
    int r = getaddrinfo("example.com", NULL, &hints, &res);
    CHECK(r == WSAHOST_NOT_FOUND && res == NULL,
          "getaddrinfo(example.com, AI_NUMERICHOST) r=%d res=%p", r, (void *)res);
    if (res) freeaddrinfo(res);

    res = NULL;
    r = getaddrinfo("127.0.0.1", NULL, &hints, &res);
    CHECK(r == 0 && res != NULL, "getaddrinfo(127.0.0.1, AI_NUMERICHOST) r=%d res=%p", r, (void *)res);
    if (res) freeaddrinfo(res);

    WSACleanup();
}

static int run_child(const char *arg)
{
    WCHAR exe[MAX_PATH];
    if (!GetModuleFileNameW(NULL, exe, MAX_PATH)) {
        CHECK(0, "GetModuleFileNameW err=%lu", GetLastError());
        return 0;
    }
    WCHAR warg[64];
    MultiByteToWideChar(CP_UTF8, 0, arg, -1, warg, 64);
    WCHAR cmd[MAX_PATH + 96];
    wsprintfW(cmd, L"\"%s\" %s", exe, warg);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        CHECK(0, "CreateProcessW(%s) err=%lu", arg, GetLastError());
        return 0;
    }
    DWORD w = WaitForSingleObject(pi.hProcess, 5000);
    DWORD ec = 999;
    if (w != WAIT_OBJECT_0) {
        CHECK(0, "child %s timed out", arg);
        TerminateProcess(pi.hProcess, 99);
    } else if (!GetExitCodeProcess(pi.hProcess, &ec) || ec != 0) {
        CHECK(0, "child %s exit code=%lu", arg, (unsigned long)ec);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return w == WAIT_OBJECT_0 && ec == 0;
}

static int child_waveout_terminate(void)
{
    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof wfx);
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 2;
    wfx.nSamplesPerSec = 48000;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 4;
    wfx.nAvgBytesPerSec = 48000 * 4;

    HWAVEOUT hwo = NULL;
    MMRESULT mr = waveOutOpen(&hwo, WAVE_MAPPER, &wfx, 0, 0, CALLBACK_NULL);
    if (mr != MMSYSERR_NOERROR || !hwo) {
        printf("FAIL: waveOutOpen mr=%u\n", (unsigned)mr);
        return 2;
    }

    static char silence[48000 * 4 / 2]; /* 500 ms silent PCM */
    WAVEHDR hdrs[2];
    for (int i = 0; i < 2; i++) {
        memset(&hdrs[i], 0, sizeof hdrs[i]);
        hdrs[i].lpData = silence;
        hdrs[i].dwBufferLength = (DWORD)sizeof silence;
        waveOutPrepareHeader(hwo, &hdrs[i], sizeof hdrs[i]);
        waveOutWrite(hwo, &hdrs[i], sizeof hdrs[i]);
    }
    /* Let worker pump a few PipeWire quanta, then self-TerminateProcess while live */
    Sleep(40);
    TerminateProcess(GetCurrentProcess(), 0);
    return 3;
}

static int child_midi_terminate(void)
{
    HMIDIOUT hmo = NULL;
    MMRESULT mr = midiOutOpen(&hmo, MIDI_MAPPER, 0, 0, CALLBACK_NULL);
    if (mr == MMSYSERR_NOERROR && hmo) {
        midiOutShortMsg(hmo, 0x00403C90); /* note on */
        Sleep(40);
    }
    TerminateProcess(GetCurrentProcess(), 0);
    return 3;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "--child-waveout"))
        return child_waveout_terminate();
    if (argc >= 2 && !strcmp(argv[1], "--child-midi"))
        return child_midi_terminate();

    test_wmi_classes();
    test_dns_numerichost();
    for (int i = 0; i < 3; i++)
        run_child("--child-waveout");
    run_child("--child-midi");

    if (g_fails != 0) {
        printf("TEST_WWM_AUDIO_WMI_1440 FAIL (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_WWM_AUDIO_WMI_1440 OK\n");
    return 0;
}
