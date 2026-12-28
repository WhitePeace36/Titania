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
#include <stddef.h>
#include <stdio.h>
#include <wchar.h>
#include "linux_id.h"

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
    swprintf(p, 64, L"Z:\\proc\\%lu\\task\\*", linux_id(GetCurrentProcessId()));
    HANDLE f = FindFirstFileW(p, &fd);
    CHECK(f != INVALID_HANDLE_VALUE, "%ls", p);
    if (f == INVALID_HANDLE_VALUE) return 0;
    do if (fd.cFileName[0] != '.' && n < max) t[n++] = wcstoul(fd.cFileName, NULL, 10); while (FindNextFileW(f, &fd));
    FindClose(f);
    return n;
}
/* the thread is in futex()/futex_waitv() without a time limit: number and arguments of its system call, as Linux shows them */
static BOOL waits_for_good(DWORD tid, char *call, DWORD size)
{
    char p[80]; unsigned nr = 0; ULONGLONG a[4] = { 0 };
    DWORD n = 0;
    snprintf(p, sizeof p, "Z:\\proc\\%lu\\task\\%lu\\syscall", linux_id(GetCurrentProcessId()), tid);
    HANDLE f = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) { snprintf(call, size, "%s: error %lu", p, GetLastError()); return FALSE; }
    ReadFile(f, call, size - 1, &n, NULL);
    call[n] = 0;
    CloseHandle(f);
    if (sscanf(call, "%u %llx %llx %llx %llx", &nr, &a[0], &a[1], &a[2], &a[3]) != 5) return FALSE;   /* "running" */
    return (nr == 449 || (sizeof(void *) == 8 ? nr == 202 : nr == 240 || nr == 422)) && !a[3];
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

/* ---- a driver of the program (recorded on Windows 11, run16 p5_sweep169, q1440.acm.steps.*, x64 = x86) */
static char said[300];
static UINT stay_at; static HANDLE inside;
static LRESULT CALLBACK driver(DWORD_PTR id, HDRVR h, UINT m, LPARAM a, LPARAM b)
{
    (void)id; (void)h;
    sprintf(said + strlen(said), " %x", m);
    if (m == stay_at) { stay_at = 0; SetEvent(inside); Sleep(INFINITE); }
    if (m == 0x600A) {   /* ACMDM_DRIVER_DETAILS */
        ACMDRIVERDETAILSW d = { .cbStruct = sizeof d, .fccType = ACMDRIVERDETAILS_FCCTYPE_AUDIOCODEC, .wMid = 1, .wPid = 1, .vdwACM = 0x04000000, .fdwSupport = ACMDRIVERDETAILS_SUPPORTF_CODEC, .cFormatTags = 1 };
        memcpy((void *)a, &d, sizeof d);
        return 0;
    }
    if (m == 0x6019) {   /* ACMDM_FORMATTAG_DETAILS */
        ACMFORMATTAGDETAILSW *t = (void *)a, d = { .cbStruct = sizeof d, .dwFormatTag = WAVE_FORMAT_PCM, .cbFormatSize = 16, .fdwSupport = ACMDRIVERDETAILS_SUPPORTF_CODEC, .cStandardFormats = 1 };
        CHECK(t->cbStruct == sizeof d && !t->dwFormatTagIndex && b == ACM_FORMATTAGDETAILSF_INDEX, "ACMDM_FORMATTAG_DETAILS: size %lu, index %lu, flags %ld", t->cbStruct, t->dwFormatTagIndex, (long)b);
        *t = d;
        return 0;
    }
    if (m == 0x600B) CHECK(a == -1, "ACMDM_DRIVER_ABOUT asks for a window: %ld", (long)a);   /* -1: only the question whether there is one */
    return m <= 6 ? 1 : MMSYSERR_NOTSUPPORTED;
}
/* a driver added with acmDriverAddA that fills the Unicode structures whatever cbStruct says (bug: it wrote over Titania's stack): behind
 * the A structure there is room for them, all zero */
static BOOL room(const char *what, const void *p, DWORD a, DWORD w)
{
    DWORD cb = *(const DWORD *)p, i = a;
    while (i < w && !((const BYTE *)p)[i]) i++;
    CHECK(cb == a && i == w, "%s: cbStruct %lu (the A structure: %lu), first used byte behind it: %lu", what, cb, a, i);
    return i == w;
}
static LRESULT CALLBACK driver_a(DWORD_PTR id, HDRVR h, UINT m, LPARAM a, LPARAM b)
{
    if (m != 0x600A && m != 0x6019) return driver(id, h, m, a, b);
    sprintf(said + strlen(said), " %x", m);
    if (m == 0x600A) {
        ACMDRIVERDETAILSW d = { .fccType = ACMDRIVERDETAILS_FCCTYPE_AUDIOCODEC, .fdwSupport = ACMDRIVERDETAILS_SUPPORTF_CODEC, .cFormatTags = 1 };
        d.cbStruct = sizeof(ACMDRIVERDETAILSA);
        wmemset(d.szShortName, 'x', (sizeof d - offsetof(ACMDRIVERDETAILSW, szShortName)) / sizeof(WCHAR));
        memcpy((void *)a, &d, room("ACMDM_DRIVER_DETAILS", (void *)a, sizeof(ACMDRIVERDETAILSA), sizeof d) ? sizeof d : sizeof(ACMDRIVERDETAILSA));
    } else {
        ACMFORMATTAGDETAILSW d = { .cbStruct = sizeof(ACMFORMATTAGDETAILSA), .dwFormatTag = WAVE_FORMAT_PCM, .cbFormatSize = 16, .cStandardFormats = 1 };
        wmemset(d.szFormatTag, 'x', 47);
        memcpy((void *)a, &d, room("ACMDM_FORMATTAG_DETAILS", (void *)a, sizeof(ACMFORMATTAGDETAILSA), sizeof d) ? sizeof d : sizeof(ACMFORMATTAGDETAILSA));
    }
    return 0;
}
static void acm_driver_a(void)
{
    HACMDRIVERID id = NULL;
    ACMDRIVERDETAILSA d = { .cbStruct = sizeof d };
    said[0] = 0;
    MMRESULT r = acmDriverAddA(&id, GetModuleHandleW(NULL), (LPARAM)driver_a, 0, ACM_DRIVERADDF_FUNCTION);
    CHECK(!r && !strcmp(said, " 1 2 3 600a 6019 8 600b"), "acmDriverAddA: %u, sends%s", r, said);
    r = acmDriverDetailsA(id, &d, 0);
    CHECK(!r && d.cbStruct == sizeof d && d.cFormatTags == 1 && !strcmp(d.szShortName, "x"), "acmDriverDetailsA: %u, %lu tags, %s", r, d.cFormatTags, d.szShortName);
    CHECK(!(r = acmDriverRemove(id, 0)), "acmDriverRemove: %u", r);
}
static struct { HACMDRIVERID ours; int all, found; DWORD support; } seen;
static BOOL CALLBACK count_driver(HACMDRIVERID id, DWORD_PTR stop, DWORD support)
{
    seen.all++;
    if (id == seen.ours) { seen.found++; seen.support = support; }
    return !stop;
}
static void enumerate(HACMDRIVERID ours, DWORD_PTR stop, DWORD flags)
{
    memset(&seen, 0, sizeof seen);
    seen.ours = ours;
    MMRESULT r = acmDriverEnum(count_driver, stop, flags);
    CHECK(!r, "acmDriverEnum: %u", r);
}
static BOOL CALLBACK remove_it(HACMDRIVERID id, DWORD_PTR ours, DWORD support)
{
    (void)support;
    if (id == (HACMDRIVERID)ours) CHECK(!acmDriverRemove(id, 0), "acmDriverRemove inside acmDriverEnum");
    seen.all++;
    return TRUE;
}
static void acm_driver(void)
{
    HACMDRIVERID id = NULL; HACMDRIVER had = NULL;
    MMRESULT r;
    enumerate(NULL, 0, 0);
    int built_in = seen.all;
    SetLastError(0xDEADBEEF);
    r = acmDriverAddW(&id, GetModuleHandleW(NULL), (LPARAM)driver, 0, ACM_DRIVERADDF_FUNCTION);
    CHECK(!r && GetLastError() == 0, "acmDriverAdd: %u, last error %#lx", r, GetLastError());
    CHECK(!strcmp(said, " 1 2 3 600a 6019 8 600b"), "acmDriverAdd sends%s", said);
    enumerate(id, 0, 0);
    CHECK(seen.found == 1 && seen.all == built_in + 1 && seen.support == (ACMDRIVERDETAILS_SUPPORTF_CODEC | ACMDRIVERDETAILS_SUPPORTF_LOCAL),
          "acmDriverEnum: %d drivers, ours %d times with %#lx", seen.all, seen.found, seen.support);
    enumerate(id, 0, ACM_DRIVERENUMF_NOLOCAL);
    CHECK(!seen.found && seen.all == built_in, "acmDriverEnum without local drivers: %d, ours %d times", seen.all, seen.found);
    enumerate(id, 1, 0);
    CHECK(seen.all == 1, "acmDriverEnum went on to %d after FALSE", seen.all);
    said[0] = 0;
    r = acmDriverOpen(&had, id, 0);
    CHECK(!r, "acmDriverOpen: %u", r);
    SetLastError(0xDEADBEEF);
    r = acmDriverRemove(id, 0);
    CHECK(r == MMSYSERR_ALLOCATED && GetLastError() == 0, "acmDriverRemove of an open driver: %u, last error %#lx", r, GetLastError());
    CHECK(!(r = acmDriverClose(had, 0)), "acmDriverClose: %u", r);
    seen.all = 0;
    CHECK(!acmDriverEnum(remove_it, (DWORD_PTR)id, 0) && seen.all == built_in + 1, "a driver removed in the enumeration: %d", seen.all);
    CHECK(!strcmp(said, " 3 4 4 5 6"), "open, close and remove send%s", said);
    enumerate(id, 0, 0);
    CHECK(!seen.found && seen.all == built_in, "after acmDriverRemove: %d, ours %d times", seen.all, seen.found);
}

/* acmDriverRemove while the process ends (in DllMain, here in a TLS callback): the other threads are stopped already, one of them
 * inside the driver (bug: it waited for that thread until the process was ended by force) */
static HACMDRIVERID at_exit;
static void NTAPI on_tls(void *h, DWORD why, void *p)
{
    (void)h; (void)p;
    if (why == DLL_PROCESS_DETACH && at_exit) TerminateProcess(GetCurrentProcess(), 1000 + acmDriverRemove(at_exit, 0));
}
__attribute__((section(".CRT$XLB"), used)) PIMAGE_TLS_CALLBACK media_clock_tls = on_tls;
static DWORD WINAPI asks(void *p) { static ACMDRIVERDETAILSW d; (void)p; d.cbStruct = sizeof d; return acmDriverDetailsW(at_exit, &d, 0); }
static DWORD WINAPI removes(void *p) { (void)p; return acmDriverRemove(at_exit, 0); }
static int exit_child(UINT message)
{
    MMRESULT r = acmDriverAddW(&at_exit, GetModuleHandleW(NULL), (LPARAM)driver, 0, ACM_DRIVERADDF_FUNCTION);
    CHECK(!r, "acmDriverAdd: %u", r);
    inside = CreateEventW(NULL, FALSE, FALSE, NULL);
    stay_at = message;
    CreateThread(NULL, 0, message == 0x600A ? asks : removes, NULL, 0, NULL);
    CHECK(!WaitForSingleObject(inside, 10000), "the driver was not called");
    return fails;
}
static void at_process_end(const char *self)
{
    static const UINT in[] = { 0x600A, 5 };   /* acmDriverDetails goes on; another acmDriverRemove goes on */
    for (int i = 0; i < 2; i++) {
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
        char cmd[MAX_PATH + 40]; DWORD code = 0;
        snprintf(cmd, sizeof cmd, "\"%s\" exit %u", self, in[i]);
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcess: %lu", GetLastError());
        if (!ok) continue;
        WaitForSingleObject(pi.hProcess, INFINITE);
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 1000, "acmDriverRemove at the process end while a thread is in %x: exit code %lu", in[i], code);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
}

/* ---- MP3 (recorded on Windows 11, run14 p3_sweep151, q1440.mp3.*, x64 = x86): the whole input is used, the codec keeps the rest;
 * a frame after a gap needs the header of the next one; no flag changes that (bug: whole frames only, and END gave a cut frame) */
static BYTE mp3[20000], pcm[200000];
static HACMSTREAM mp3_open(void)
{
    MPEGLAYER3WAVEFORMAT m = { { WAVE_FORMAT_MPEGLAYER3, 1, 44100, 16000, 1, 0, MPEGLAYER3_WFX_EXTRA_BYTES }, MPEGLAYER3_ID_MPEG, MPEGLAYER3_FLAG_PADDING_OFF, 417, 1, 1393 };
    WAVEFORMATEX w = { WAVE_FORMAT_PCM, 1, 44100, 88200, 2, 16, 0 };
    HACMSTREAM h = NULL;
    MMRESULT r = acmStreamOpen(&h, NULL, &m.wfx, &w, NULL, 0, 0, 0);
    CHECK(!r, "acmStreamOpen: %u", r);
    return h;
}
static void mp3_pieces(void)
{
    static const struct { DWORD in, out[4]; } w[] = {
        { 100, { 0, 0, 0, 0 } }, { 417, { 0, 4608, 2304, 2304 } }, { 418, { 0, 0, 0, 0 } }, { 500, { 2304, 2304, 2304, 2304 } }, { 834, { 4608, 4608, 4608, 4608 } },
        { 1000, { 4608, 4608, 4608, 4608 } }, { 1251, { 6912, 6912, 6912, 6912 } }, { 4170, { 23040, 23040, 23040, 23040 } }, { 9000, { 48384, 48384 } } };
    static const DWORD flags[] = { 0, ACM_STREAMCONVERTF_START, ACM_STREAMCONVERTF_BLOCKALIGN, ACM_STREAMCONVERTF_START | ACM_STREAMCONVERTF_BLOCKALIGN, ACM_STREAMCONVERTF_END, ACM_STREAMCONVERTF_BLOCKALIGN | ACM_STREAMCONVERTF_END };
    for (int i = 0; i + 417 < (int)sizeof mp3; i += 417) memcpy(mp3 + i, "\xFF\xFB\x90\xC4", 4);   /* silent frames, 128 kbit/s */
    for (int f = 0; f < 6; f++) for (int i = 0; i < 9; i++) {
        HACMSTREAM h = mp3_open();
        if (!h) return;
        ACMSTREAMHEADER a = { .cbStruct = sizeof a, .pbSrc = mp3, .cbSrcLength = w[i].in, .pbDst = pcm, .cbDstLength = sizeof pcm };
        CHECK(!acmStreamPrepareHeader(h, &a, 0), "acmStreamPrepareHeader");
        for (int k = 0; k < (w[i].in == 9000 ? 2 : 4); k++) {
            MMRESULT r = acmStreamConvert(h, &a, k ? flags[f] & ~ACM_STREAMCONVERTF_START : flags[f]);
            CHECK(!r && a.cbSrcLengthUsed == w[i].in && a.cbDstLengthUsed == w[i].out[k], "flags %#lx, piece %d of %lu bytes: %u, %lu used, %lu written, not %lu", flags[f], k, w[i].in, r, a.cbSrcLengthUsed, a.cbDstLengthUsed, w[i].out[k]);
        }
        acmStreamUnprepareHeader(h, &a, 0); acmStreamClose(h, 0);
    }
    /* our own: with room for less than the input gives, nothing gets lost and the call always gets on */
    HACMSTREAM h = mp3_open();
    DWORD at = 0, out = 0, calls = 0;
    if (!h) return;
    while (at < 4170 && calls++ < 100) {
        ACMSTREAMHEADER a = { .cbStruct = sizeof a, .pbSrc = mp3 + at, .cbSrcLength = min(1000, 4170 - at), .pbDst = pcm, .cbDstLength = 1000 };
        CHECK(!acmStreamPrepareHeader(h, &a, 0) && !acmStreamConvert(h, &a, 0) && a.cbDstLengthUsed <= 1000, "call %lu", calls);
        at += a.cbSrcLengthUsed; out += a.cbDstLengthUsed;
        CHECK(a.cbSrcLengthUsed || a.cbDstLengthUsed, "call %lu did nothing at %lu", calls, at);
        acmStreamUnprepareHeader(h, &a, 0);
    }
    for (DWORD made = 1; made && calls++ < 200; out += made) {   /* what the codec still has */
        static BYTE none[4];
        ACMSTREAMHEADER a = { .cbStruct = sizeof a, .pbSrc = none, .cbSrcLength = 4, .pbDst = pcm, .cbDstLength = 1000 };
        CHECK(!acmStreamPrepareHeader(h, &a, 0) && !acmStreamConvert(h, &a, 0), "call %lu", calls);
        made = a.cbDstLengthUsed;
        acmStreamUnprepareHeader(h, &a, 0);
    }
    CHECK(at == 4170 && out == 23040, "a small output: %lu bytes used, %lu written, not 23040", at, out);
    acmStreamClose(h, 0);
}

int main(int argc, char **argv)
{
    if (argc > 2) return exit_child(atoi(argv[2]));
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    amstream_first();
    clock_idle();
    acm_driver();
    acm_driver_a();
    at_process_end(argv[0]);
    mp3_pieces();
    CoUninitialize();
    if (!fails) printf("TEST_MEDIA_CLOCK_1440 OK\n");
    return fails != 0;
}
