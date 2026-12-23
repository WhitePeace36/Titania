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

/* the threads of this process (Linux ids) */
static int threads(DWORD *t, int max)
{
    WCHAR p[64]; WIN32_FIND_DATAW fd; int n = 0;
    swprintf(p, 64, L"Z:\\proc\\%lu\\task\\*", GetCurrentProcessId());
    HANDLE f = FindFirstFileW(p, &fd);
    CHECK(f != INVALID_HANDLE_VALUE, "%ls", p);
    if (f == INVALID_HANDLE_VALUE) return 0;
    do if (fd.cFileName[0] != '.' && n < max) t[n++] = wcstoul(fd.cFileName, NULL, 10); while (FindNextFileW(f, &fd));
    FindClose(f);
    return n;
}
/* the thread is in futex() without a time limit: number and arguments of its system call, as Linux shows them */
static BOOL waits_for_good(DWORD tid, char *call, DWORD size)
{
    char p[80]; unsigned nr = 0; ULONGLONG a[4] = { 0 };
    DWORD n = 0;
    snprintf(p, sizeof p, "Z:\\proc\\%lu\\task\\%lu\\syscall", GetCurrentProcessId(), tid);
    HANDLE f = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) { snprintf(call, size, "%s: error %lu", p, GetLastError()); return FALSE; }
    ReadFile(f, call, size - 1, &n, NULL);
    call[n] = 0;
    CloseHandle(f);
    if (sscanf(call, "%u %llx %llx %llx %llx", &nr, &a[0], &a[1], &a[2], &a[3]) != 5) return FALSE;   /* "running" */
    return (sizeof(void *) == 8 ? nr == 202 : nr == 240 || nr == 422) && !a[3];
}
/* bug: once an AdviseTime had started the clock's thread, it woke up every second for ever */
static void clock_idle(void)
{
    DWORD before[256], after[256], tid = 0;
    IReferenceClock *c = NULL; REFERENCE_TIME now; DWORD_PTR id;
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    HRESULT hr = CoCreateInstance(&CLSID_SystemClock, NULL, CLSCTX_INPROC_SERVER, &IID_IReferenceClock, (void **)&c);
    CHECK(hr == S_OK, "CLSID_SystemClock: %#lx", hr);
    if (!c) return;
    int nb = threads(before, 256);
    IReferenceClock_GetTime(c, &now);
    CHECK((hr = IReferenceClock_AdviseTime(c, now, 2000000, (HEVENT)ev, &id)) == S_OK, "AdviseTime: %#lx", hr);
    int na = threads(after, 256), news = 0;
    for (int i = 0, k; i < na; i++) { for (k = 0; k < nb && before[k] != after[i]; k++) { } if (k == nb) { tid = after[i]; news++; } }
    CHECK(news == 1, "%d new threads after AdviseTime", news);
    IReferenceClock_Unadvise(c, id);
    ResetEvent(ev);   /* (on a loaded PC it may have been due before) */
    for (int round = 0; round < 2; round++) {   /* after an Unadvise, after an event */
        char call[200] = "";
        BOOL quiet = FALSE;
        for (int i = 0; i < 1000 && !(quiet = waits_for_good(tid, call, sizeof call)); i++) Sleep(5);
        CHECK(quiet, "%s: the clock's thread waits with a time limit: %s", round ? "after the event" : "after Unadvise", call);
        IReferenceClock_GetTime(c, &now);
        CHECK(IReferenceClock_AdviseTime(c, now, 100000, (HEVENT)ev, &id) == S_OK, "AdviseTime");
        CHECK(!WaitForSingleObject(ev, 10000), "no event from the clock after it was idle");
    }
    IReferenceClock_Release(c);   /* ends the waiting thread */
    CloseHandle(ev);
}

int main(int argc, char **argv)
{
    (void)argc; (void)argv;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    amstream_first();
    clock_idle();
    CoUninitialize();
    if (!fails) printf("TEST_MEDIA_CLOCK_1440 OK\n");
    return fails != 0;
}
