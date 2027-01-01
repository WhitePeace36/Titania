/* Regression test for PipeWire system-wide audio cutout on Titania process exit:
 * verifies clean, fast, deadlock-free PipeWire stream/core teardown before _exit()/exit_mm()
 * across TerminateProcess, ExitProcess, NtTerminateProcess, concurrent WASAPI calls, and SIGTERM. */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG (NTAPI *pNtTerminateProcess)(HANDLE, LONG);

typedef struct {
    IMMDeviceEnumerator *en;
    IMMDevice *dev;
    IAudioClient *ac;
    IAudioRenderClient *rc;
    WAVEFORMATEX *wf;
    HANDLE ev;
    UINT32 buf_frames;
} ActiveStream;

static int open_and_start_stream(ActiveStream *st)
{
    memset(st, 0, sizeof *st);
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) {
        printf("FAIL: CoInitializeEx hr=0x%lx\n", (unsigned long)hr);
        return 0;
    }
    hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL,
                          &IID_IMMDeviceEnumerator, (void **)&st->en);
    if (FAILED(hr) || !st->en) {
        printf("FAIL: CoCreateInstance(MMDeviceEnumerator) hr=0x%lx\n", (unsigned long)hr);
        return 0;
    }
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(st->en, eRender, eConsole, &st->dev);
    if (FAILED(hr) || !st->dev) {
        printf("FAIL: GetDefaultAudioEndpoint hr=0x%lx\n", (unsigned long)hr);
        return 0;
    }
    hr = IMMDevice_Activate(st->dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&st->ac);
    if (FAILED(hr) || !st->ac) {
        printf("FAIL: IMMDevice::Activate hr=0x%lx\n", (unsigned long)hr);
        return 0;
    }
    hr = IAudioClient_GetMixFormat(st->ac, &st->wf);
    if (FAILED(hr) || !st->wf) {
        printf("FAIL: GetMixFormat hr=0x%lx\n", (unsigned long)hr);
        return 0;
    }
    st->ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!st->ev) {
        printf("FAIL: CreateEventW err=%lu\n", GetLastError());
        return 0;
    }
    hr = IAudioClient_Initialize(st->ac, AUDCLNT_SHAREMODE_SHARED,
                                 AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
                                 400000, 0, st->wf, NULL);
    if (FAILED(hr)) {
        printf("FAIL: IAudioClient::Initialize hr=0x%lx\n", (unsigned long)hr);
        return 0;
    }
    hr = IAudioClient_SetEventHandle(st->ac, st->ev);
    if (FAILED(hr)) {
        printf("FAIL: SetEventHandle hr=0x%lx\n", (unsigned long)hr);
        return 0;
    }
    hr = IAudioClient_GetBufferSize(st->ac, &st->buf_frames);
    if (FAILED(hr) || !st->buf_frames) {
        printf("FAIL: GetBufferSize hr=0x%lx\n", (unsigned long)hr);
        return 0;
    }
    hr = IAudioClient_GetService(st->ac, &IID_IAudioRenderClient, (void **)&st->rc);
    if (FAILED(hr) || !st->rc) {
        printf("FAIL: GetService(IAudioRenderClient) hr=0x%lx\n", (unsigned long)hr);
        return 0;
    }
    BYTE *data = NULL;
    hr = IAudioRenderClient_GetBuffer(st->rc, st->buf_frames, &data);
    if (SUCCEEDED(hr) && data)
        IAudioRenderClient_ReleaseBuffer(st->rc, st->buf_frames, AUDCLNT_BUFFERFLAGS_SILENT);
    hr = IAudioClient_Start(st->ac);
    if (FAILED(hr)) {
        printf("FAIL: IAudioClient::Start hr=0x%lx\n", (unsigned long)hr);
        return 0;
    }
    return 1;
}

static void pump_quanta(ActiveStream *st, int count)
{
    for (int i = 0; i < count; i++) {
        DWORD w = WaitForSingleObject(st->ev, 250);
        if (w != WAIT_OBJECT_0) break;
        UINT32 pad = 0;
        if (SUCCEEDED(IAudioClient_GetCurrentPadding(st->ac, &pad)) && pad < st->buf_frames) {
            UINT32 avail = st->buf_frames - pad;
            BYTE *data = NULL;
            if (SUCCEEDED(IAudioRenderClient_GetBuffer(st->rc, avail, &data)) && data)
                IAudioRenderClient_ReleaseBuffer(st->rc, avail, AUDCLNT_BUFFERFLAGS_SILENT);
        }
    }
}

static volatile LONG g_worker_started = 0;

static DWORD WINAPI hold_lock_worker(LPVOID param)
{
    ActiveStream *st = (ActiveStream *)param;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IAudioClient_Stop(st->ac);
    InterlockedExchange(&g_worker_started, 1);
    /* With TITANIA_TEST_HOOKS=1 TITANIA_TEST_PW_HOLD_LOCK_MS=3000, Reset()->flush() holds LoopLock for 3 s. */
    IAudioClient_Reset(st->ac);
    return 0;
}

static DWORD WINAPI concurrent_audio_worker(LPVOID param)
{
    ActiveStream *main_st = (ActiveStream *)param;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    InterlockedExchange(&g_worker_started, 1);
    for (int iter = 0; iter < 500; iter++) {
        UINT32 pad = 0;
        IAudioClient_GetCurrentPadding(main_st->ac, &pad);
        IMMDevice *dev = NULL;
        if (SUCCEEDED(IMMDeviceEnumerator_GetDefaultAudioEndpoint(main_st->en, eRender, eConsole, &dev)) && dev) {
            IAudioClient *ac2 = NULL;
            if (SUCCEEDED(IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac2)) && ac2) {
                WAVEFORMATEX *wf2 = NULL;
                if (SUCCEEDED(IAudioClient_GetMixFormat(ac2, &wf2)) && wf2) {
                    if (SUCCEEDED(IAudioClient_Initialize(ac2, AUDCLNT_SHAREMODE_SHARED, 0, 200000, 0, wf2, NULL))) {
                        IAudioClient_Start(ac2);
                        Sleep(1);
                        IAudioClient_Stop(ac2);
                    }
                    CoTaskMemFree(wf2);
                }
                IAudioClient_Release(ac2);
            }
            IMMDevice_Release(dev);
        }
    }
    return 0;
}

static void touch_big_vma(void)
{
    /* Fault in enough anonymous pages that kernel exit_mm() spans multiple PipeWire quanta
     * if PipeWire were not cleanly disconnected before _exit(). */
    SIZE_T sz = sizeof(void *) == 8 ? (512u * 1024u * 1024u) : (128u * 1024u * 1024u);
    BYTE *p = (BYTE *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return;
    for (SIZE_T off = 0; off < sz; off += 4096u) p[off] = (BYTE)(off >> 12);
}

static int run_child(const char *arg, DWORD want_code)
{
    WCHAR exe[MAX_PATH];
    if (!GetModuleFileNameW(NULL, exe, MAX_PATH)) {
        printf("FAIL: GetModuleFileNameW err=%lu\n", GetLastError());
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
        printf("FAIL: CreateProcessW(%s) err=%lu\n", arg, GetLastError());
        return 0;
    }
    DWORD t0 = GetTickCount();
    DWORD w = WaitForSingleObject(pi.hProcess, 5000);
    DWORD elapsed = GetTickCount() - t0;
    DWORD ec = 0;
    int ok = 1;
    if (w != WAIT_OBJECT_0) {
        printf("FAIL: child %s timed out after %lu ms\n", arg, (unsigned long)elapsed);
        TerminateProcess(pi.hProcess, 99);
        ok = 0;
    } else if (!GetExitCodeProcess(pi.hProcess, &ec) || ec != want_code) {
        printf("FAIL: child %s exit code=%lu want=%lu (elapsed=%lu ms)\n",
               arg, (unsigned long)ec, (unsigned long)want_code, (unsigned long)elapsed);
        ok = 0;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return ok;
}

int main(int argc, char **argv)
{
    if (argc >= 2) {
        if (!strcmp(argv[1], "--no-audio")) {
            TerminateProcess(GetCurrentProcess(), 46);
            return 1;
        }
        ActiveStream st;
        if (!open_and_start_stream(&st)) return 2;
        pump_quanta(&st, 4);
        if (!strcmp(argv[1], "--terminate")) {
            TerminateProcess(GetCurrentProcess(), 42);
            return 1;
        }
        if (!strcmp(argv[1], "--exit")) {
            ExitProcess(43);
            return 1;
        }
        if (!strcmp(argv[1], "--nt-terminate")) {
            HMODULE nt = GetModuleHandleA("ntdll.dll");
            pNtTerminateProcess fn = nt ? (pNtTerminateProcess)GetProcAddress(nt, "NtTerminateProcess") : NULL;
            if (!fn) { printf("FAIL: NtTerminateProcess missing\n"); return 3; }
            fn((HANDLE)(LONG_PTR)-1, 44);
            return 1;
        }
        if (!strcmp(argv[1], "--concurrent-terminate")) {
            HANDLE th = CreateThread(NULL, 0, concurrent_audio_worker, &st, 0, NULL);
            if (!th) { printf("FAIL: CreateThread err=%lu\n", GetLastError()); return 4; }
            while (!InterlockedCompareExchange(&g_worker_started, 0, 0)) Sleep(1);
            Sleep(30);
            TerminateProcess(GetCurrentProcess(), 45);
            return 1;
        }
        if (!strcmp(argv[1], "--contended-lock")) {
            HANDLE th = CreateThread(NULL, 0, hold_lock_worker, &st, 0, NULL);
            if (!th) { printf("FAIL: CreateThread err=%lu\n", GetLastError()); return 4; }
            while (!InterlockedCompareExchange(&g_worker_started, 0, 0)) Sleep(1);
            Sleep(80);
            TerminateProcess(GetCurrentProcess(), 48);
            return 1;
        }
        if (!strcmp(argv[1], "--terminate-big")) {
            touch_big_vma();
            pump_quanta(&st, 4);
            TerminateProcess(GetCurrentProcess(), 47);
            return 1;
        }
        if (!strcmp(argv[1], "--sigterm-wait")) {
            touch_big_vma();
            pump_quanta(&st, 4);
            printf("READY\n");
            fflush(stdout);
            for (int i = 0; i < 400; i++) pump_quanta(&st, 1);
            return 5;
        }
        printf("FAIL: unknown mode %s\n", argv[1]);
        return 6;
    }

    int ok = 1;
    ok &= run_child("--terminate", 42);
    ok &= run_child("--exit", 43);
    ok &= run_child("--nt-terminate", 44);
    ok &= run_child("--concurrent-terminate", 45);
    ok &= run_child("--no-audio", 46);
    if (!ok) return 1;
    printf("TEST_AUDIO_EXIT_CUTOUT_1440 OK\n");
    return 0;
}
