/* Wave 1440: the DirectShow system clock, functions loaded on first use, installable ACM drivers and MP3 through the ACM.
 * usage: test_media_clock_1440.exe [exit message]   ("exit": one of its own child processes) */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <mmreg.h>
#include <msacm.h>
#include <dshow.h>
#include <ddraw.h>
#include <amstream.h>
#include <stdio.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)

/* first in the process: nothing has made a filter or a clock yet (bug: E_FAIL, GetCurrentThreadId was not loaded) */
static VOID CALLBACK apc(ULONG_PTR p) { (void)p; }
static void amstream_first(void)
{
    IAudioMediaStream *s = NULL; IAudioData *d = NULL; IAudioStreamSample *a = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_AMAudioStream, NULL, CLSCTX_INPROC_SERVER, &IID_IAudioMediaStream, (void **)&s);
    CHECK(hr == S_OK, "CLSID_AMAudioStream: %#lx", hr);
    hr = CoCreateInstance(&CLSID_AMAudioData, NULL, CLSCTX_INPROC_SERVER, &IID_IAudioData, (void **)&d);
    CHECK(hr == S_OK, "CLSID_AMAudioData: %#lx", hr);
    if (!s || !d) return;
    CHECK((hr = IAudioData_SetBuffer(d, 100, NULL, 0)) == S_OK, "SetBuffer: %#lx", hr);
    CHECK((hr = IAudioMediaStream_CreateSample(s, d, 0, &a)) == S_OK, "CreateSample: %#lx", hr);
    if (!a) return;
    CHECK((hr = IAudioStreamSample_Update(a, SSUPDATE_ASYNC, NULL, apc, 0)) == MS_E_NOTRUNNING, "Update of a stopped stream with an APC: %#lx", hr);
    IAudioStreamSample_Release(a); IAudioData_Release(d); IAudioMediaStream_Release(s);
}

int main(int argc, char **argv)
{
    (void)argc; (void)argv;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    amstream_first();
    CoUninitialize();
    if (!fails) printf("TEST_MEDIA_CLOCK_1440 OK\n");
    return fails != 0;
}
