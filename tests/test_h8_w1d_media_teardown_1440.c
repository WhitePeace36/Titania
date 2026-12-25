/*
 * Hunt-8 Wave 1 Batch 1D Regression Test (H8-C-3, H8E-6, H8-C-4, H8P-13, H8P-14, H8E-4, H8P-18, H8-C-9, H8-C-6):
 *   1. H8-C-3 / H8-C-4 : Teardown under LdrLockLoaderLock (simulating DllMain DLL_PROCESS_DETACH during FreeLibrary)
 *                        must not AB-BA deadlock for DirectMusic, DirectSound, DirectSoundCapture, DirectStorage,
 *                        WinMM waveOut/waveIn, WinMM midiStream/synth, WinMM MCI, and UPnP; plus DirectMusic ExitProcess.
 *   2. H8E-6 / H8P-18  : DirectMusic parked default empty segment sleeps unbounded (no 83 Hz spin) & MUSIC_TIME
 *                        note-off addition near INT32_MAX does not overflow/wrap.
 *   3. H8P-13          : PlaySoundW rejects >= 4 GiB sparse file (uses GetFileSizeEx, not 32-bit GetFileSize)
 *                        and plays valid WAV via TryBuf.
 *   4. H8P-14          : MCI video renderer decodes/replays valid AVI with TryBuf + reusable scratch and rejects huge dims cleanly.
 *   5. H8E-4           : wmvcore IReferenceClock::AdvisePeriodic advances on fixed grid (no cumulative drift).
 *   6. H8P-18 / H8-C-9 : wmvcore Writer::Advanced AddSink probes COM vtable cleanly & EndWriting/GetSink SEH/longjmp
 *                        unwind does not strand sink_readers_.
 *   7. H8-C-9          : ntdll RtlTraceDatabaseDestroy vs concurrent Add/Find (custom hash callback) and Lock/Unlock
 *                        does not UAF db->Lock or deadlock.
 *   8. H8-C-6          : dshow DSoundRender GetDirectSoundInterface/GetSecondaryBufferInterface + SuspendThread/close
 *                        does not hang in sched_yield.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <stdint.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

typedef LONG (WINAPI *fn_LdrLockLoaderLock)(ULONG, ULONG *, ULONG_PTR *);
typedef LONG (WINAPI *fn_LdrUnlockLoaderLock)(ULONG, ULONG_PTR);

static fn_LdrLockLoaderLock pLdrLock = NULL;
static fn_LdrUnlockLoaderLock pLdrUnlock = NULL;

static void init_ldr_lock(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pLdrLock = (fn_LdrLockLoaderLock)GetProcAddress(nt, "LdrLockLoaderLock");
    pLdrUnlock = (fn_LdrUnlockLoaderLock)GetProcAddress(nt, "LdrUnlockLoaderLock");
}

static int run_subproc(const char *arg, DWORD timeout_ms, DWORD *out_code)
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

/* Write a tiny valid 8-bit mono 8000 Hz PCM WAV file (0.1s silence) */
static int write_tiny_wav(const wchar_t *path, DWORD extra_pcm_bytes)
{
    DWORD pcm_len = 800 + extra_pcm_bytes;
    DWORD riff_len = 36 + pcm_len;
    BYTE hdr[44];
    memcpy(hdr + 0, "RIFF", 4);
    memcpy(hdr + 4, &riff_len, 4);
    memcpy(hdr + 8, "WAVEfmt ", 8);
    DWORD fmt_sz = 16; WORD tag = 1, ch = 1; DWORD rate = 8000, avg = 8000; WORD align = 1, bps = 8;
    memcpy(hdr + 16, &fmt_sz, 4);
    memcpy(hdr + 20, &tag, 2);
    memcpy(hdr + 22, &ch, 2);
    memcpy(hdr + 24, &rate, 4);
    memcpy(hdr + 28, &avg, 4);
    memcpy(hdr + 32, &align, 2);
    memcpy(hdr + 34, &bps, 2);
    memcpy(hdr + 36, "data", 4);
    memcpy(hdr + 40, &pcm_len, 4);
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = WriteFile(f, hdr, sizeof hdr, &wr, NULL) && wr == sizeof hdr;
    BYTE *buf = (BYTE *)malloc(pcm_len);
    if (!buf) { CloseHandle(f); return 0; }
    memset(buf, 0x80, pcm_len);
    if (ok) ok = WriteFile(f, buf, pcm_len, &wr, NULL) && wr == pcm_len;
    free(buf);
    CloseHandle(f);
    return ok ? 1 : 0;
}

/* =========================================================================
 * Minimal COM vtable declarations for dmusic, dsound, dstorage, upnp, wmvcore, dshow
 * ========================================================================= */

DEFINE_GUID(T_CLSID_DMPerf,    0xd2ac2881, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
DEFINE_GUID(T_CLSID_DMSeg,     0xd2ac2882, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
DEFINE_GUID(T_IID_DMPerf8,     0x679c4137, 0xc62e, 0x4147, 0xb2, 0xb4, 0x9d, 0x56, 0x9a, 0xcb, 0x25, 0x4c);
DEFINE_GUID(T_IID_DMSeg8,      0xc6784488, 0x41a3, 0x418f, 0xaa, 0x15, 0xb3, 0x50, 0x93, 0xba, 0x42, 0xd4);
DEFINE_GUID(T_IID_IPersistStm, 0x00000109, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

typedef struct T_DMPerf8 T_DMPerf8;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_DMPerf8 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_DMPerf8 *);
    ULONG   (WINAPI *Release)(T_DMPerf8 *);
    void   *pad1[35]; /* Init .. AdjustTime (35 slots: 3..37) */
    HRESULT (WINAPI *CloseDown)(T_DMPerf8 *); /* slot 38 */
    void   *pad2[5];  /* GetResolvedTime .. RhythmToTime (slots 39..43) */
    HRESULT (WINAPI *InitAudio)(T_DMPerf8 *, void **, void **, HWND, DWORD, DWORD, DWORD, void *); /* slot 44 */
    HRESULT (WINAPI *PlaySegmentEx)(T_DMPerf8 *, void *, WCHAR *, void *, DWORD, INT64, void **, void *, void *); /* slot 45 */
    HRESULT (WINAPI *StopEx)(T_DMPerf8 *, void *, INT64, DWORD); /* slot 46 */
} T_DMPerf8Vtbl;
struct T_DMPerf8 { T_DMPerf8Vtbl *v; };

typedef struct T_DMSeg8 T_DMSeg8;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_DMSeg8 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_DMSeg8 *);
    ULONG   (WINAPI *Release)(T_DMSeg8 *);
    HRESULT (WINAPI *GetLength)(T_DMSeg8 *, LONG *);
    HRESULT (WINAPI *SetLength)(T_DMSeg8 *, LONG);
} T_DMSeg8Vtbl;
struct T_DMSeg8 { T_DMSeg8Vtbl *v; };

/* DirectSound minimal */
typedef struct {
    DWORD dwSize, dwFlags, dwBufferBytes, dwReserved;
    WAVEFORMATEX *lpwfxFormat;
    GUID guid3DAlgorithm;
} T_DSBUFFERDESC;

typedef struct {
    DWORD dwSize, dwFlags, dwBufferBytes, dwReserved;
    WAVEFORMATEX *lpwfxFormat;
    DWORD dwFXCount;
    void *lpDSCFXDesc;
} T_DSCBUFFERDESC;

typedef struct T_DSBuf T_DSBuf;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_DSBuf *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_DSBuf *);
    ULONG   (WINAPI *Release)(T_DSBuf *);
    void   *pad1[9]; /* GetCaps..Lock */
    HRESULT (WINAPI *Play)(T_DSBuf *, DWORD, DWORD, DWORD); /* slot 12 */
} T_DSBufVtbl;
struct T_DSBuf { T_DSBufVtbl *v; };

typedef struct T_DS T_DS;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_DS *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_DS *);
    ULONG   (WINAPI *Release)(T_DS *);
    HRESULT (WINAPI *CreateSoundBuffer)(T_DS *, const T_DSBUFFERDESC *, T_DSBuf **, IUnknown *);
    void   *pad1[2];
    HRESULT (WINAPI *SetCooperativeLevel)(T_DS *, HWND, DWORD);
} T_DSVtbl;
struct T_DS { T_DSVtbl *v; };

typedef struct T_DSC T_DSC;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_DSC *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_DSC *);
    ULONG   (WINAPI *Release)(T_DSC *);
    HRESULT (WINAPI *CreateCaptureBuffer)(T_DSC *, const T_DSCBUFFERDESC *, IUnknown **, IUnknown *);
} T_DSCVtbl;
struct T_DSC { T_DSCVtbl *v; };

/* DirectStorage minimal */
DEFINE_GUID(T_IID_DSFactory, 0x6924ea0c, 0xc3cd, 0x4826, 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1);
DEFINE_GUID(T_IID_DSQueue,   0xcfdbd83f, 0x9e06, 0x4fda, 0x8e, 0xa5, 0x69, 0x04, 0x21, 0x37, 0xf4, 0x9b);

typedef struct {
    UINT64 SourceType;
    UINT16 Capacity;
    INT8   Priority;
    const char *Name;
    IUnknown *Device;
} T_DSTORAGE_QUEUE_DESC;

typedef struct T_DSQueue T_DSQueue;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_DSQueue *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_DSQueue *);
    ULONG   (WINAPI *Release)(T_DSQueue *);
    void   *pad1[5]; /* EnqueueRequest..CancelRequestsWithTag */
    void    (WINAPI *Close)(T_DSQueue *); /* slot 8 */
} T_DSQueueVtbl;
struct T_DSQueue { T_DSQueueVtbl *v; };

typedef struct T_DSFactory T_DSFactory;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_DSFactory *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_DSFactory *);
    ULONG   (WINAPI *Release)(T_DSFactory *);
    HRESULT (WINAPI *CreateQueue)(T_DSFactory *, const T_DSTORAGE_QUEUE_DESC *, REFIID, void **);
} T_DSFactoryVtbl;
struct T_DSFactory { T_DSFactoryVtbl *v; };

/* UPnP minimal */
DEFINE_GUID(T_CLSID_UPnPFinder, 0xe2085f28, 0xfeb7, 0x404a, 0xb8, 0xe7, 0xe6, 0x59, 0xbd, 0xea, 0xaa, 0x02);
DEFINE_GUID(T_IID_UPnPFinder,   0xadda3d55, 0x6f72, 0x4319, 0xbf, 0xf9, 0x18, 0x60, 0x0a, 0x53, 0x9b, 0x10);
DEFINE_GUID(T_IID_UPnPCb,       0x415a984a, 0x88b3, 0x49f3, 0x92, 0xaf, 0x05, 0x08, 0xbe, 0xdf, 0x0d, 0x6c);

typedef struct T_UPnPFinder T_UPnPFinder;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_UPnPFinder *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_UPnPFinder *);
    ULONG   (WINAPI *Release)(T_UPnPFinder *);
    void   *disp[4];
    HRESULT (WINAPI *FindByType)(T_UPnPFinder *, BSTR, DWORD, void **);
    HRESULT (WINAPI *CreateAsyncFind)(T_UPnPFinder *, BSTR, DWORD, IUnknown *, LONG *);
    HRESULT (WINAPI *StartAsyncFind)(T_UPnPFinder *, LONG);
    HRESULT (WINAPI *CancelAsyncFind)(T_UPnPFinder *, LONG);
} T_UPnPFinderVtbl;
struct T_UPnPFinder { T_UPnPFinderVtbl *v; };

typedef struct {
    void *vtbl;
    LONG refs;
} MockUPnPCb;
static HRESULT WINAPI mock_upnp_qi(IUnknown *self, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &T_IID_UPnPCb)) {
        self->lpVtbl->AddRef(self); *ppv = self; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mock_upnp_ar(IUnknown *self) { return (ULONG)InterlockedIncrement(&((MockUPnPCb *)self)->refs); }
static ULONG WINAPI mock_upnp_rel(IUnknown *self) { return (ULONG)InterlockedDecrement(&((MockUPnPCb *)self)->refs); }
static HRESULT WINAPI mock_upnp_added(IUnknown *self, LONG id, void *dev) { (void)self; (void)id; (void)dev; return S_OK; }
static HRESULT WINAPI mock_upnp_removed(IUnknown *self, LONG id, BSTR udn) { (void)self; (void)id; (void)udn; return S_OK; }
static HANDLE g_upnp_in_cb = NULL, g_upnp_go = NULL;
static HRESULT WINAPI mock_upnp_complete(IUnknown *self, LONG id)
{
    (void)self; (void)id;
    if (g_upnp_in_cb) SetEvent(g_upnp_in_cb);
    if (g_upnp_go) WaitForSingleObject(g_upnp_go, 5000);
    return S_OK;
}
static void *g_mock_upnp_vtbl[6] = {
    (void *)mock_upnp_qi, (void *)mock_upnp_ar, (void *)mock_upnp_rel,
    (void *)mock_upnp_added, (void *)mock_upnp_removed, (void *)mock_upnp_complete
};

/* =========================================================================
 * Subprocess workers for LdrLockLoaderLock teardown deadlock checks (H8-C-3, H8-C-4)
 * ========================================================================= */

static int sub_ldr_dmusic(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    T_DMPerf8 *perf = NULL;
    T_DMSeg8 *seg = NULL;
    if (CoCreateInstance(&T_CLSID_DMPerf, NULL, CLSCTX_INPROC_SERVER, &T_IID_DMPerf8, (void **)&perf) != S_OK || !perf) return 10;
    if (perf->v->InitAudio(perf, NULL, NULL, NULL, 1, 16, 0x3F, NULL) < 0) return 11;
    if (CoCreateInstance(&T_CLSID_DMSeg, NULL, CLSCTX_INPROC_SERVER, &T_IID_DMSeg8, (void **)&seg) != S_OK || !seg) return 12;
    seg->v->SetLength(seg, 76800);
    if (perf->v->PlaySegmentEx(perf, seg, NULL, NULL, 0, 0, NULL, NULL, NULL) < 0) return 13;
    Sleep(20);
    ULONG_PTR cookie = 0;
    if (pLdrLock(0, NULL, &cookie) != 0) return 14;
    perf->v->CloseDown(perf);
    perf->v->Release(perf);
    pLdrUnlock(0, cookie);
    seg->v->Release(seg);
    CoUninitialize();
    return 0;
}

static int sub_dmusic_exit(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    T_DMPerf8 *perf = NULL;
    T_DMSeg8 *seg = NULL;
    if (CoCreateInstance(&T_CLSID_DMPerf, NULL, CLSCTX_INPROC_SERVER, &T_IID_DMPerf8, (void **)&perf) != S_OK || !perf) return 10;
    if (perf->v->InitAudio(perf, NULL, NULL, NULL, 1, 16, 0x3F, NULL) < 0) return 11;
    if (CoCreateInstance(&T_CLSID_DMSeg, NULL, CLSCTX_INPROC_SERVER, &T_IID_DMSeg8, (void **)&seg) != S_OK || !seg) return 12;
    seg->v->SetLength(seg, 76800);
    perf->v->PlaySegmentEx(perf, seg, NULL, NULL, 0, 0, NULL, NULL, NULL);
    Sleep(20);
    /* ExitProcess without CloseDown/Release -> tests clean process exit with active worker */
    ExitProcess(0);
}

static int sub_ldr_dsound(void)
{
    HMODULE hm = LoadLibraryA("dsound.dll");
    if (!hm) return 20;
    HRESULT (WINAPI *dscreate)(const GUID *, T_DS **, IUnknown *) = (void *)GetProcAddress(hm, "DirectSoundCreate");
    if (!dscreate) return 21;
    T_DS *ds = NULL;
    if (dscreate(NULL, &ds, NULL) < 0 || !ds) return 22;
    ds->v->SetCooperativeLevel(ds, GetDesktopWindow(), 1);
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 1, 44100, 88200, 2, 16, 0 };
    T_DSBUFFERDESC bd;
    memset(&bd, 0, sizeof bd);
    bd.dwSize = sizeof bd;
    bd.dwBufferBytes = 8820;
    bd.lpwfxFormat = &wf;
    T_DSBuf *buf = NULL;
    if (ds->v->CreateSoundBuffer(ds, &bd, &buf, NULL) < 0 || !buf) return 23;
    buf->v->Play(buf, 0, 0, 1);
    Sleep(20);
    ULONG_PTR cookie = 0;
    if (pLdrLock(0, NULL, &cookie) != 0) return 24;
    buf->v->Release(buf);
    ds->v->Release(ds);
    pLdrUnlock(0, cookie);
    return 0;
}

static int sub_ldr_dsound_cap(void)
{
    HMODULE hm = LoadLibraryA("dsound.dll");
    if (!hm) return 30;
    HRESULT (WINAPI *capcreate)(const GUID *, T_DSC **, IUnknown *) = (void *)GetProcAddress(hm, "DirectSoundCaptureCreate");
    if (!capcreate) return 31;
    T_DSC *dsc = NULL;
    HRESULT hr = capcreate(NULL, &dsc, NULL);
    if (hr == (HRESULT)0x88780078u /* DSERR_NODRIVER */) return 0; /* headless: no capture device */
    if (hr < 0 || !dsc) return 32;
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 1, 44100, 88200, 2, 16, 0 };
    T_DSCBUFFERDESC bd;
    memset(&bd, 0, sizeof bd);
    bd.dwSize = sizeof bd;
    bd.dwBufferBytes = 8820;
    bd.lpwfxFormat = &wf;
    IUnknown *cbuf = NULL;
    if (dsc->v->CreateCaptureBuffer(dsc, &bd, &cbuf, NULL) < 0 || !cbuf) return 33;
    Sleep(20);
    ULONG_PTR cookie = 0;
    if (pLdrLock(0, NULL, &cookie) != 0) return 34;
    cbuf->lpVtbl->Release(cbuf);
    dsc->v->Release(dsc);
    pLdrUnlock(0, cookie);
    return 0;
}

static int sub_ldr_dstorage(void)
{
    HMODULE hm = LoadLibraryA("dstorage.dll");
    if (!hm) return 40;
    HRESULT (WINAPI *getfac)(REFIID, void **) = (void *)GetProcAddress(hm, "DStorageGetFactory");
    if (!getfac) return 41;
    T_DSFactory *fac = NULL;
    if (getfac(&T_IID_DSFactory, (void **)&fac) < 0 || !fac) return 42;
    T_DSTORAGE_QUEUE_DESC qd;
    memset(&qd, 0, sizeof qd);
    qd.SourceType = 1; /* DSTORAGE_REQUEST_SOURCE_MEMORY */
    qd.Capacity = 128; /* DSTORAGE_MIN_QUEUE_CAPACITY */
    qd.Priority = 0;
    T_DSQueue *q = NULL;
    if (fac->v->CreateQueue(fac, &qd, &T_IID_DSQueue, (void **)&q) < 0 || !q) return 43;
    Sleep(20);
    ULONG_PTR cookie = 0;
    if (pLdrLock(0, NULL, &cookie) != 0) return 44;
    q->v->Close(q);
    q->v->Release(q);
    pLdrUnlock(0, cookie);
    fac->v->Release(fac);
    return 0;
}

static int sub_ldr_winmm_wave(void)
{
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 1, 44100, 88200, 2, 16, 0 };
    HWAVEOUT wo = NULL;
    HWAVEIN wi = NULL;
    if (waveOutOpen(&wo, WAVE_MAPPER, &wf, 0, 0, CALLBACK_NULL) != MMSYSERR_NOERROR) return 50;
    MMRESULT ir = waveInOpen(&wi, WAVE_MAPPER, &wf, 0, 0, CALLBACK_NULL);
    Sleep(20);
    ULONG_PTR cookie = 0;
    if (pLdrLock(0, NULL, &cookie) != 0) return 51;
    waveOutClose(wo);
    if (ir == MMSYSERR_NOERROR && wi) waveInClose(wi);
    pLdrUnlock(0, cookie);
    return 0;
}

static int sub_ldr_winmm_midi(void)
{
    HMIDISTRM ms = NULL;
    UINT dev = MIDI_MAPPER;
    if (midiStreamOpen(&ms, &dev, 1, 0, 0, CALLBACK_NULL) != MMSYSERR_NOERROR || !ms) return 60;
    Sleep(20);
    ULONG_PTR cookie = 0;
    if (pLdrLock(0, NULL, &cookie) != 0) return 61;
    midiStreamClose(ms);
    pLdrUnlock(0, cookie);
    return 0;
}

static int sub_ldr_winmm_mci(void)
{
    wchar_t dir[MAX_PATH], wav[MAX_PATH], cmd[MAX_PATH + 128];
    GetTempPathW(MAX_PATH, dir);
    swprintf(wav, MAX_PATH, L"%sh8_w1d_mci_%lu.wav", dir, (unsigned long)GetCurrentProcessId());
    if (!write_tiny_wav(wav, 32000)) return 70;
    swprintf(cmd, MAX_PATH + 128, L"open \"%ls\" type waveaudio alias m1", wav);
    if (mciSendStringW(cmd, NULL, 0, NULL) != 0) { DeleteFileW(wav); return 71; }
    if (mciSendStringW(L"play m1", NULL, 0, NULL) != 0) { mciSendStringW(L"close m1", NULL, 0, NULL); DeleteFileW(wav); return 72; }
    Sleep(20);
    ULONG_PTR cookie = 0;
    if (pLdrLock(0, NULL, &cookie) != 0) { mciSendStringW(L"close m1", NULL, 0, NULL); DeleteFileW(wav); return 73; }
    mciSendStringW(L"close m1", NULL, 0, NULL);
    pLdrUnlock(0, cookie);
    DeleteFileW(wav);
    return 0;
}

static int sub_ldr_upnp(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    T_UPnPFinder *f = NULL;
    if (CoCreateInstance(&T_CLSID_UPnPFinder, NULL, CLSCTX_INPROC_SERVER, &T_IID_UPnPFinder, (void **)&f) != S_OK || !f) return 80;
    MockUPnPCb cb = { g_mock_upnp_vtbl, 1 };
    BSTR uri = SysAllocString(L"upnp:rootdevice");
    LONG find_id = 0;
    if (f->v->CreateAsyncFind(f, uri, 0, (IUnknown *)&cb, &find_id) != S_OK) { SysFreeString(uri); return 81; }
    SysFreeString(uri);
    g_upnp_in_cb = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_upnp_go = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (f->v->StartAsyncFind(f, find_id) != S_OK) return 82;
    if (WaitForSingleObject(g_upnp_in_cb, 2000) != WAIT_OBJECT_0) return 84;
    ULONG_PTR cookie = 0;
    if (pLdrLock(0, NULL, &cookie) != 0) return 83;
    SetEvent(g_upnp_go);
    f->v->CancelAsyncFind(f, find_id);
    f->v->Release(f);
    pLdrUnlock(0, cookie);
    CloseHandle(g_upnp_in_cb);
    CloseHandle(g_upnp_go);
    CoUninitialize();
    return 0;
}

/* =========================================================================
 * 2. H8E-6 (DirectMusic parked empty segment 83 Hz spin) + H8P-18 (MUSIC_TIME overflow)
 * ========================================================================= */

static int list_task_tids(unsigned long *out, int max_n)
{
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA("Z:\\proc\\self\\task\\*", &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int n = 0;
    do {
        if (fd.cFileName[0] < '0' || fd.cFileName[0] > '9') continue;
        if (n < max_n) out[n++] = strtoul(fd.cFileName, NULL, 10);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return n;
}

static unsigned long long read_tid_vol_csw(unsigned long tid)
{
    char path[128];
    snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%lu\\status", tid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[256];
    unsigned long long val = 0;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, "voluntary_ctxt_switches:", 24) == 0) {
            val = strtoull(line + 24, NULL, 10);
            break;
        }
    }
    fclose(f);
    return val;
}

static void test_dmusic_idle_and_overflow(void)
{
    /* H8E-6: default empty segment (len == 1, no events -> !finite_auto_end) must park without 83 Hz wakeups */
    T_DMPerf8 *perf = NULL;
    T_DMSeg8 *seg = NULL;
    CHECK(CoCreateInstance(&T_CLSID_DMPerf, NULL, CLSCTX_INPROC_SERVER, &T_IID_DMPerf8, (void **)&perf) == S_OK && perf, "dmusic perf");
    if (perf) {
        CHECK(perf->v->InitAudio(perf, NULL, NULL, NULL, 1, 16, 0x3F, NULL) >= 0, "dmusic InitAudio");
        /* Pre-open MIDI_MAPPER so winmm_midi's render_thread already exists before we snapshot TIDs;
         * that way the only new thread spawned by PlaySegmentEx is DirectMusicPerformanceObj::player_loop. */
        HMIDIOUT pre_mo = NULL;
        midiOutOpen(&pre_mo, MIDI_MAPPER, 0, 0, CALLBACK_NULL);
        Sleep(20);
        unsigned long before_tids[64];
        int n_before = list_task_tids(before_tids, 64);

        CHECK(CoCreateInstance(&T_CLSID_DMSeg, NULL, CLSCTX_INPROC_SERVER, &T_IID_DMSeg8, (void **)&seg) == S_OK && seg, "dmusic seg");
        if (seg) {
            /* Default empty segment: len=1, 0 events */
            CHECK(perf->v->PlaySegmentEx(perf, seg, NULL, NULL, 0, 0, NULL, NULL, NULL) >= 0, "dmusic play empty");
            Sleep(60); /* let player_loop reach length=1 and park */
            unsigned long after_tids[64];
            int n_after = list_task_tids(after_tids, 64);
            unsigned long player_tid = 0;
            for (int i = 0; i < n_after; i++) {
                int seen = 0;
                for (int j = 0; j < n_before; j++) if (before_tids[j] == after_tids[i]) { seen = 1; break; }
                if (!seen) { player_tid = after_tids[i]; break; }
            }
            CHECK(player_tid != 0, "H8E-6 found dmusic player_loop tid");
            if (player_tid) {
                unsigned long long c1 = read_tid_vol_csw(player_tid);
                Sleep(240);
                unsigned long long c2 = read_tid_vol_csw(player_tid);
                unsigned long long delta = (c2 >= c1) ? (c2 - c1) : 0;
                /* On 83 Hz spin: ~20 voluntary csw in 240 ms; when parked on player_cv_: 0 */
                CHECK(delta <= 2, "H8E-6 parked empty segment spun (%llu voluntary csw in 240ms)", delta);
            }
            seg->v->Release(seg);
        }
        if (pre_mo) midiOutClose(pre_mo);

        /* H8P-18: SMF with note at mt near INT32_MAX must not overflow signed 32-bit MUSIC_TIME_ */
        T_DMSeg8 *seg2 = NULL;
        if (CoCreateInstance(&T_CLSID_DMSeg, NULL, CLSCTX_INPROC_SERVER, &T_IID_DMSeg8, (void **)&seg2) == S_OK && seg2) {
            /* Build tiny SMF (format 0, 1 track, 768 PPQ) with huge delta near INT32_MAX + NoteOn + NoteOff */
            static const BYTE smf[] = {
                'M','T','h','d', 0,0,0,6, 0,0, 0,1, 0x03,0x00,
                'M','T','r','k', 0,0,0,18,
                0x87,0xFF,0xFF,0xFF,0x70, 0x90, 0x3C, 0x64, /* delta=0x7FFFFFF0, NoteOn ch0 C4 */
                0x81,0x00,                0x80, 0x3C, 0x00, /* delta=128 (off_mt would overflow!), NoteOff */
                0x00, 0xFF, 0x2F, 0x00, 0x00 /* End of track */
            };
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof smf);
            if (hg) {
                void *p = GlobalLock(hg);
                memcpy(p, smf, sizeof smf);
                GlobalUnlock(hg);
                IStream *stm = NULL;
                if (CreateStreamOnHGlobal(hg, TRUE, &stm) == S_OK && stm) {
                    IPersistStream *ps = NULL;
                    if (seg2->v->QueryInterface(seg2, &T_IID_IPersistStm, (void **)&ps) == S_OK && ps) {
                        IPersistStream_Load(ps, stm);
                        IPersistStream_Release(ps);
                    }
                    IStream_Release(stm);
                } else {
                    GlobalFree(hg);
                }
            }
            CHECK(perf->v->PlaySegmentEx(perf, seg2, NULL, NULL, 0, 0, NULL, NULL, NULL) >= 0, "H8P-18 play near INT32_MAX");
            perf->v->StopEx(perf, seg2, 0, 0);
            seg2->v->Release(seg2);
        }
        perf->v->CloseDown(perf);
        perf->v->Release(perf);
    }
}

/* =========================================================================
 * 3. H8P-13: PlaySoundW rejects >= 4 GiB sparse file (GetFileSizeEx) & plays valid WAV
 * ========================================================================= */

/* Review pin #2: concurrent UPnP StartAsyncFind + CancelAsyncFind must never invoke callback after CancelAsyncFind returns */
typedef struct {
    void *vtbl;
    LONG refs;
    volatile LONG cancelled;
    volatile LONG cb_after_cancel;
} RaceUPnPCb;
static HRESULT WINAPI race_upnp_qi(IUnknown *self, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &T_IID_UPnPCb)) {
        self->lpVtbl->AddRef(self); *ppv = self; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI race_upnp_ar(IUnknown *self) { return (ULONG)InterlockedIncrement(&((RaceUPnPCb *)self)->refs); }
static ULONG WINAPI race_upnp_rel(IUnknown *self) { return (ULONG)InterlockedDecrement(&((RaceUPnPCb *)self)->refs); }
static HRESULT WINAPI race_upnp_added(IUnknown *self, LONG id, void *dev)
{
    RaceUPnPCb *c = (RaceUPnPCb *)self; (void)id; (void)dev;
    if (InterlockedCompareExchange(&c->cancelled, 0, 0)) InterlockedIncrement(&c->cb_after_cancel);
    return S_OK;
}
static HRESULT WINAPI race_upnp_removed(IUnknown *self, LONG id, BSTR udn) { (void)self; (void)id; (void)udn; return S_OK; }
static HRESULT WINAPI race_upnp_complete(IUnknown *self, LONG id)
{
    RaceUPnPCb *c = (RaceUPnPCb *)self; (void)id;
    Sleep(2);
    if (InterlockedCompareExchange(&c->cancelled, 0, 0)) InterlockedIncrement(&c->cb_after_cancel);
    return S_OK;
}
static void *g_race_upnp_vtbl[6] = {
    (void *)race_upnp_qi, (void *)race_upnp_ar, (void *)race_upnp_rel,
    (void *)race_upnp_added, (void *)race_upnp_removed, (void *)race_upnp_complete
};

typedef struct { T_UPnPFinder *f; LONG id; HANDLE go; } UpnpStartArg;
static DWORD WINAPI upnp_starter_thread(void *arg)
{
    UpnpStartArg *a = (UpnpStartArg *)arg;
    WaitForSingleObject(a->go, 2000);
    a->f->v->StartAsyncFind(a->f, a->id);
    return 0;
}

static void test_upnp_start_cancel_race(void)
{
    T_UPnPFinder *f = NULL;
    CHECK(CoCreateInstance(&T_CLSID_UPnPFinder, NULL, CLSCTX_INPROC_SERVER, &T_IID_UPnPFinder, (void **)&f) == S_OK && f, "upnp race finder");
    if (!f) return;
    BSTR uri = SysAllocString(L"upnp:rootdevice");
    HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 16; i++) {
        RaceUPnPCb cb = { g_race_upnp_vtbl, 1, 0, 0 };
        LONG fid = 0;
        if (f->v->CreateAsyncFind(f, uri, 0, (IUnknown *)&cb, &fid) != S_OK) { CHECK(0, "CreateAsyncFind race"); break; }
        ResetEvent(go);
        UpnpStartArg sa = { f, fid, go };
        HANDLE th = CreateThread(NULL, 0, upnp_starter_thread, &sa, 0, NULL);
        SetEvent(go);
        if (i & 1) Sleep(0);
        HRESULT chr = f->v->CancelAsyncFind(f, fid);
        InterlockedExchange(&cb.cancelled, 1);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        CHECK(chr == S_OK, "upnp race CancelAsyncFind hr=0x%lx", (unsigned long)chr);
        CHECK(cb.cb_after_cancel == 0, "upnp callback fired after CancelAsyncFind returned (%ld)", (long)cb.cb_after_cancel);
    }
    CloseHandle(go);
    SysFreeString(uri);
    f->v->Release(f);
}

/* Review pin #1: concurrent DirectMusic PlaySegmentEx (spawning player_thr_) + CloseDown */
typedef struct { T_DMPerf8 *perf; T_DMSeg8 *seg; HANDLE go; } DmSpawnRaceArg;
static DWORD WINAPI dm_play_racer(void *arg)
{
    DmSpawnRaceArg *a = (DmSpawnRaceArg *)arg;
    WaitForSingleObject(a->go, 2000);
    a->perf->v->PlaySegmentEx(a->perf, a->seg, NULL, NULL, 0, 0, NULL, NULL, NULL);
    return 0;
}

static void test_dmusic_spawn_closedown_race(void)
{
    T_DMPerf8 *perf = NULL;
    T_DMSeg8 *seg = NULL;
    if (CoCreateInstance(&T_CLSID_DMPerf, NULL, CLSCTX_INPROC_SERVER, &T_IID_DMPerf8, (void **)&perf) != S_OK || !perf) return;
    if (CoCreateInstance(&T_CLSID_DMSeg, NULL, CLSCTX_INPROC_SERVER, &T_IID_DMSeg8, (void **)&seg) != S_OK || !seg) {
        perf->v->Release(perf); return;
    }
    seg->v->SetLength(seg, 76800);
    HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 8; i++) {
        CHECK(perf->v->InitAudio(perf, NULL, NULL, NULL, 1, 16, 0x3F, NULL) >= 0, "dmusic race InitAudio %d", i);
        ResetEvent(go);
        DmSpawnRaceArg ra = { perf, seg, go };
        HANDLE th = CreateThread(NULL, 0, dm_play_racer, &ra, 0, NULL);
        SetEvent(go);
        if (i & 1) Sleep(0);
        perf->v->CloseDown(perf);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
    }
    CloseHandle(go);
    seg->v->Release(seg);
    perf->v->Release(perf);
}

static void test_playsound_4gb(void)
{
    wchar_t dir[MAX_PATH], small_wav[MAX_PATH], big_wav[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf(small_wav, MAX_PATH, L"%sh8_w1d_small_%lu.wav", dir, (unsigned long)GetCurrentProcessId());
    swprintf(big_wav, MAX_PATH, L"%sh8_w1d_big4g_%lu.wav", dir, (unsigned long)GetCurrentProcessId());

    CHECK(write_tiny_wav(small_wav, 0), "write small wav");
    CHECK(PlaySoundW(small_wav, NULL, SND_FILENAME | SND_SYNC | SND_NODEFAULT), "PlaySoundW valid small wav");

    /* Write valid WAV header into a sparse file extended to 4 GiB + 64 KiB */
    CHECK(write_tiny_wav(big_wav, 0), "write big wav prefix");
    HANDLE f = CreateFileW(big_wav, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "reopen big wav");
    if (f != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER sz;
        sz.QuadPart = (1LL << 32) + 65536LL;
        CHECK(SetFilePointerEx(f, sz, NULL, FILE_BEGIN) && SetEndOfFile(f), "extend sparse file to 4GiB+64KiB");
        CloseHandle(f);
        BOOL played = PlaySoundW(big_wav, NULL, SND_FILENAME | SND_SYNC | SND_NODEFAULT);
        CHECK(!played, "H8P-13 PlaySoundW must reject >= 4 GiB file instead of truncating to 64 KiB");
    }
    DeleteFileW(small_wav);
    DeleteFileW(big_wav);
}

/* =========================================================================
 * 4. H8P-14: MCI video renderer valid AVI playback & oversized header clean failure
 * ========================================================================= */

static void wr32(BYTE *p, DWORD v) { memcpy(p, &v, 4); }
static void wr16(BYTE *p, WORD v)  { memcpy(p, &v, 2); }

static int write_tiny_avi(const wchar_t *path, DWORD w, DWORD h, int nframes)
{
    DWORD row = (w * 3u + 3u) & ~3u;
    DWORD frame_sz = nframes > 0 ? row * h : 0;
    if (frame_sz > 65536) frame_sz = 0; /* for crafted oversized-header test */
    DWORD avih_sz = 56, strh_sz = 56, strf_sz = 40;
    DWORD strl_sz = 4 + (8 + strh_sz) + (8 + strf_sz);
    DWORD hdrl_sz = 4 + (8 + avih_sz) + (8 + strl_sz);
    DWORD movi_sz = 4 + (DWORD)nframes * (8 + frame_sz);
    DWORD riff_sz = 4 + (8 + hdrl_sz) + (8 + movi_sz);
    size_t total = 8 + riff_sz;
    BYTE *b = (BYTE *)calloc(1, total);
    if (!b) return 0;
    BYTE *p = b;
    memcpy(p, "RIFF", 4); wr32(p + 4, riff_sz); memcpy(p + 8, "AVI ", 4); p += 12;
    memcpy(p, "LIST", 4); wr32(p + 4, hdrl_sz); memcpy(p + 8, "hdrl", 4); p += 12;
    memcpy(p, "avih", 4); wr32(p + 4, avih_sz); p += 8;
    wr32(p + 0, 33333); wr32(p + 16, (DWORD)nframes); wr32(p + 24, 1); wr32(p + 32, w); wr32(p + 36, h); p += avih_sz;
    memcpy(p, "LIST", 4); wr32(p + 4, strl_sz); memcpy(p + 8, "strl", 4); p += 12;
    memcpy(p, "strh", 4); wr32(p + 4, strh_sz); p += 8;
    memcpy(p + 0, "vids", 4); memcpy(p + 4, "DIB ", 4); wr32(p + 20, 1); wr32(p + 24, 30); wr32(p + 32, (DWORD)nframes); p += strh_sz;
    memcpy(p, "strf", 4); wr32(p + 4, strf_sz); p += 8;
    wr32(p + 0, 40); wr32(p + 4, w); wr32(p + 8, h); wr16(p + 12, 1); wr16(p + 14, 24); wr32(p + 20, row * h); p += strf_sz;
    memcpy(p, "LIST", 4); wr32(p + 4, movi_sz); memcpy(p + 8, "movi", 4); p += 12;
    for (int i = 0; i < nframes; i++) {
        memcpy(p, "00db", 4); wr32(p + 4, frame_sz); p += 8;
        memset(p, (BYTE)(0x40 + i * 0x20), frame_sz);
        p += frame_sz;
    }
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) { free(b); return 0; }
    DWORD wr = 0;
    BOOL ok = WriteFile(f, b, (DWORD)total, &wr, NULL) && wr == total;
    CloseHandle(f);
    free(b);
    return ok ? 1 : 0;
}

static void test_mci_video(void)
{
    wchar_t dir[MAX_PATH], avi[MAX_PATH], cmd[MAX_PATH + 128];
    GetTempPathW(MAX_PATH, dir);
    swprintf(avi, MAX_PATH, L"%sh8_w1d_vid_%lu.avi", dir, (unsigned long)GetCurrentProcessId());
    CHECK(write_tiny_avi(avi, 16, 16, 2), "write tiny avi");
    swprintf(cmd, MAX_PATH + 128, L"open \"%ls\" type avivideo alias v1", avi);
    MCIERROR e = mciSendStringW(cmd, NULL, 0, NULL);
    CHECK(e == 0, "H8P-14 MCI open tiny avi err=%lu", (unsigned long)e);
    if (e == 0) {
        mciSendStringW(L"play v1 wait", NULL, 0, NULL);
        mciSendStringW(L"close v1", NULL, 0, NULL);
    }
    DeleteFileW(avi);

    /* Crafted oversized 8192x8192 header (256 MiB > 64 MiB cap): must not abort/crash */
    swprintf(avi, MAX_PATH, L"%sh8_w1d_huge_%lu.avi", dir, (unsigned long)GetCurrentProcessId());
    if (write_tiny_avi(avi, 8192, 8192, 0)) {
        swprintf(cmd, MAX_PATH + 128, L"open \"%ls\" type avivideo alias v2", avi);
        if (mciSendStringW(cmd, NULL, 0, NULL) == 0) mciSendStringW(L"close v2", NULL, 0, NULL);
        DeleteFileW(avi);
    }
}

/* =========================================================================
 * 5. H8E-4: wmvcore RefClockStub::AdvisePeriodic fixed grid (no cumulative drift)
 * 6. H8P-18 / H8-C-9: wmvcore Writer::Advanced AddSink probe + EndWriting/GetSink unwind
 * ========================================================================= */

DEFINE_GUID(T_IID_RefClock,  0x56a86897, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_IID_WMWriterAdv, 0x96406be3, 0x2b2b, 0x11d3, 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff);

typedef struct T_RefClock T_RefClock;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_RefClock *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_RefClock *);
    ULONG   (WINAPI *Release)(T_RefClock *);
    HRESULT (WINAPI *GetTime)(T_RefClock *, LONGLONG *);
    HRESULT (WINAPI *AdviseTime)(T_RefClock *, LONGLONG, LONGLONG, HANDLE, DWORD_PTR *);
    HRESULT (WINAPI *AdvisePeriodic)(T_RefClock *, LONGLONG, LONGLONG, HANDLE, DWORD_PTR *);
    HRESULT (WINAPI *Unadvise)(T_RefClock *, DWORD_PTR);
} T_RefClockVtbl;
struct T_RefClock { T_RefClockVtbl *v; };

typedef struct T_WMWriter T_WMWriter;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_WMWriter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_WMWriter *);
    ULONG   (WINAPI *Release)(T_WMWriter *);
    void   *pad1[8];
    HRESULT (WINAPI *BeginWriting)(T_WMWriter *);
    HRESULT (WINAPI *EndWriting)(T_WMWriter *);
} T_WMWriterVtbl;
struct T_WMWriter { T_WMWriterVtbl *v; };

typedef struct T_WMWriterAdv T_WMWriterAdv;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_WMWriterAdv *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_WMWriterAdv *);
    ULONG   (WINAPI *Release)(T_WMWriterAdv *);
    HRESULT (WINAPI *GetSinkCount)(T_WMWriterAdv *, DWORD *);
    HRESULT (WINAPI *GetSink)(T_WMWriterAdv *, DWORD, IUnknown **);
    HRESULT (WINAPI *AddSink)(T_WMWriterAdv *, IUnknown *);
    HRESULT (WINAPI *RemoveSink)(T_WMWriterAdv *, IUnknown *);
} T_WMWriterAdvVtbl;
struct T_WMWriterAdv { T_WMWriterAdvVtbl *v; };

static jmp_buf g_wmv_jb;
static volatile int g_wmv_throw_on_addref = 0;

typedef struct {
    void *vtbl;
    LONG addrefs;
    LONG releases;
    int  can_throw;
} MockSink;

static HRESULT WINAPI mock_sink_qi(IUnknown *self, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown)) { self->lpVtbl->AddRef(self); *ppv = self; return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mock_sink_ar(IUnknown *self)
{
    MockSink *s = (MockSink *)self;
    LONG n = InterlockedIncrement(&s->addrefs);
    if (s->can_throw && g_wmv_throw_on_addref) {
        g_wmv_throw_on_addref = 0;
        longjmp(g_wmv_jb, 1);
    }
    return (ULONG)n;
}
static ULONG WINAPI mock_sink_rel(IUnknown *self)
{
    MockSink *s = (MockSink *)self;
    return (ULONG)InterlockedIncrement(&s->releases);
}
static void *g_mock_sink_vtbl[3] = { (void *)mock_sink_qi, (void *)mock_sink_ar, (void *)mock_sink_rel };

static void test_wmvcore(void)
{
    HMODULE hm = LoadLibraryA("wmvcore.dll");
    CHECK(hm != NULL, "LoadLibrary(wmvcore)");
    if (!hm) return;

    /* H8E-4: AdvisePeriodic fixed grid */
    HRESULT (WINAPI *create_reader)(IUnknown *, DWORD, IUnknown **) = (void *)GetProcAddress(hm, "WMCreateReader");
    CHECK(create_reader != NULL, "WMCreateReader");
    if (create_reader) {
        IUnknown *rdr = NULL;
        T_RefClock *clk = NULL;
        CHECK(create_reader(NULL, 0, &rdr) == S_OK && rdr, "WMCreateReader");
        if (rdr) {
            CHECK(rdr->lpVtbl->QueryInterface(rdr, &T_IID_RefClock, (void **)&clk) == S_OK && clk, "Reader QI IReferenceClock");
            if (clk) {
                HANDLE sem = CreateSemaphoreA(NULL, 0, 100, NULL);
                LONGLONG t0 = 0;
                clk->v->GetTime(clk, &t0);
                /* Start 35 ms in the past with 40 ms period:
                 * Fire 1 occurs immediately at ~t0.
                 * Fixed grid: Fire 2 occurs at t0 - 35ms + 40ms = t0 + 5ms (< 20 ms after Fire 1).
                 * Buggy sat_add(now, period): Fire 2 occurs at t0 + 40ms (>= 35 ms after Fire 1). */
                DWORD_PTR cookie = 0;
                CHECK(clk->v->AdvisePeriodic(clk, t0 - 350000LL, 400000LL, sem, &cookie) == S_OK, "AdvisePeriodic");
                CHECK(WaitForSingleObject(sem, 1000) == WAIT_OBJECT_0, "AdvisePeriodic tick 1");
                LONGLONG t1 = 0, t2 = 0;
                clk->v->GetTime(clk, &t1);
                CHECK(WaitForSingleObject(sem, 1000) == WAIT_OBJECT_0, "AdvisePeriodic tick 2");
                clk->v->GetTime(clk, &t2);
                LONGLONG gap_ms = (t2 - t1) / 10000LL;
                CHECK(gap_ms < 22, "H8E-4 AdvisePeriodic drifted off fixed grid (gap=%lld ms, want <22 ms)", (long long)gap_ms);
                clk->v->Unadvise(clk, cookie);
                CloseHandle(sem);
                clk->v->Release(clk);
            }
            rdr->lpVtbl->Release(rdr);
        }
    }

    /* H8P-18 + H8-C-9: Writer::Advanced AddSink probe & EndWriting/GetSink unwind */
    HRESULT (WINAPI *create_writer)(IUnknown *, T_WMWriter **) = (void *)GetProcAddress(hm, "WMCreateWriter");
    CHECK(create_writer != NULL, "WMCreateWriter");
    if (create_writer) {
        T_WMWriter *wr = NULL;
        T_WMWriterAdv *adv = NULL;
        CHECK(create_writer(NULL, &wr) == S_OK && wr, "WMCreateWriter");
        if (wr) {
            CHECK(wr->v->QueryInterface(wr, &T_IID_WMWriterAdv, (void **)&adv) == S_OK && adv, "Writer QI Advanced");
            if (adv) {
                /* H8P-18: bogus vtable pointer must return E_INVALIDARG, not crash */
                void *bogus_obj = (void *)(uintptr_t)0x1234;
                HRESULT bhr = adv->v->AddSink(adv, (IUnknown *)&bogus_obj);
                CHECK(bhr == E_INVALIDARG, "H8P-18 AddSink bogus vtable hr=0x%lx", (unsigned long)bhr);

                /* H8-C-9: EndWriting unwind in guest s->AddRef() must not strand sink_readers_ */
                MockSink s_throw = { g_mock_sink_vtbl, 0, 0, 1 };
                MockSink s_ok1   = { g_mock_sink_vtbl, 0, 0, 0 };
                MockSink s_ok2   = { g_mock_sink_vtbl, 0, 0, 0 };
                CHECK(adv->v->AddSink(adv, (IUnknown *)&s_throw) == S_OK, "AddSink s_throw");
                CHECK(adv->v->AddSink(adv, (IUnknown *)&s_ok1) == S_OK, "AddSink s_ok1");
                CHECK(adv->v->AddSink(adv, (IUnknown *)&s_ok2) == S_OK, "AddSink s_ok2");
                CHECK(wr->v->BeginWriting(wr) == S_OK, "BeginWriting");

                g_wmv_throw_on_addref = 1;
                if (setjmp(g_wmv_jb) == 0) {
                    wr->v->EndWriting(wr);
                    CHECK(0, "EndWriting should have unwound via longjmp");
                }
                /* If sink_readers_ was stranded > 0, RemoveSink defers Release into sink_retired_ -> releases == 0 */
                CHECK(adv->v->RemoveSink(adv, (IUnknown *)&s_ok1) == S_OK, "RemoveSink s_ok1 after EndWriting unwind");
                CHECK(s_ok1.releases == 1, "H8-C-9 EndWriting unwind stranded sink_readers_ (s_ok1.releases=%ld)", (long)s_ok1.releases);

                /* Sibling: GetSink unwind in guest s->AddRef() must also not strand sink_readers_ */
                IUnknown *got_sink = NULL;
                g_wmv_throw_on_addref = 1;
                if (setjmp(g_wmv_jb) == 0) {
                    adv->v->GetSink(adv, 0, &got_sink);
                    CHECK(0, "GetSink should have unwound via longjmp");
                }
                CHECK(adv->v->RemoveSink(adv, (IUnknown *)&s_ok2) == S_OK, "RemoveSink s_ok2 after GetSink unwind");
                CHECK(s_ok2.releases == 1, "H8-C-9 GetSink unwind stranded sink_readers_ (s_ok2.releases=%ld)", (long)s_ok2.releases);

                adv->v->RemoveSink(adv, (IUnknown *)&s_throw);
                adv->v->Release(adv);
            }
            wr->v->Release(wr);
        }
    }
}

/* =========================================================================
 * 7. H8-C-9: ntdll RtlTraceDatabaseDestroy vs concurrent Add/Find & Lock/Unlock
 * ========================================================================= */

typedef ULONG (WINAPI *fn_TraceHash)(ULONG, void **);
typedef void *(WINAPI *fn_TraceCreate)(ULONG, SIZE_T, ULONG, ULONG, fn_TraceHash);
typedef BOOLEAN (WINAPI *fn_TraceDestroy)(void *);
typedef BOOLEAN (WINAPI *fn_TraceAdd)(void *, ULONG, void **, void **);
typedef BOOLEAN (WINAPI *fn_TraceFind)(void *, ULONG, void **, void **);
typedef BOOLEAN (WINAPI *fn_TraceLock)(void *);
typedef BOOLEAN (WINAPI *fn_TraceUnlock)(void *);

static fn_TraceCreate  pTraceCreate;
static fn_TraceDestroy pTraceDestroy;
static fn_TraceAdd     pTraceAdd;
static fn_TraceFind    pTraceFind;
static fn_TraceLock    pTraceLock;
static fn_TraceUnlock  pTraceUnlock;

static HANDLE g_tdb_in_hash, g_tdb_go;
static ULONG WINAPI stalling_hash(ULONG count, void **trace)
{
    (void)count; (void)trace;
    SetEvent(g_tdb_in_hash);
    WaitForSingleObject(g_tdb_go, 5000);
    return 0x12345u;
}

typedef struct { void *db; int is_find; BOOLEAN ret; } TdbWork;
static DWORD WINAPI tdb_worker(void *arg)
{
    TdbWork *w = (TdbWork *)arg;
    void *frames[2] = { (void *)(uintptr_t)0x1000, (void *)(uintptr_t)0x2000 };
    void *blk = NULL;
    w->ret = w->is_find ? pTraceFind(w->db, 2, frames, &blk) : pTraceAdd(w->db, 2, frames, &blk);
    return 0;
}

typedef struct { void *db; HANDLE locked_ev; HANDLE unlock_ev; BOOLEAN lock_ok, unlock_ok; } TdbLockWork;
static DWORD WINAPI tdb_lock_worker(void *arg)
{
    TdbLockWork *w = (TdbLockWork *)arg;
    w->lock_ok = pTraceLock(w->db);
    SetEvent(w->locked_ev);
    WaitForSingleObject(w->unlock_ev, 5000);
    w->unlock_ok = pTraceUnlock(w->db);
    return 0;
}

static int sub_tracedb_race(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pTraceCreate  = (fn_TraceCreate)GetProcAddress(nt, "RtlTraceDatabaseCreate");
    pTraceDestroy = (fn_TraceDestroy)GetProcAddress(nt, "RtlTraceDatabaseDestroy");
    pTraceAdd     = (fn_TraceAdd)GetProcAddress(nt, "RtlTraceDatabaseAdd");
    pTraceFind    = (fn_TraceFind)GetProcAddress(nt, "RtlTraceDatabaseFind");
    pTraceLock    = (fn_TraceLock)GetProcAddress(nt, "RtlTraceDatabaseLock");
    pTraceUnlock  = (fn_TraceUnlock)GetProcAddress(nt, "RtlTraceDatabaseUnlock");
    if (!pTraceCreate || !pTraceDestroy || !pTraceAdd || !pTraceFind || !pTraceLock || !pTraceUnlock) return 90;

    g_tdb_in_hash = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_tdb_go = CreateEventA(NULL, FALSE, FALSE, NULL);

    /* Race 1 & 2: Destroy while Add and Find are paused in HashFunction (after valid_trace_db, before db->Lock) */
    for (int mode = 0; mode < 2; mode++) {
        void *db = pTraceCreate(16, 0, 0, 0, stalling_hash);
        if (!db) return 91;
        TdbWork w = { db, mode, TRUE };
        HANDLE th = CreateThread(NULL, 0, tdb_worker, &w, 0, NULL);
        if (WaitForSingleObject(g_tdb_in_hash, 2000) != WAIT_OBJECT_0) return 92;
        if (!pTraceDestroy(db)) return 93;
        /* Poison freed heap slots if db was prematurely freed (triggers immediate hang/crash on UAF db->Lock) */
        void *spray[32];
        for (int i = 0; i < 32; i++) { spray[i] = malloc(128); if (spray[i]) memset(spray[i], 0xDD, 128); }
        SetEvent(g_tdb_go);
        if (WaitForSingleObject(th, 1500) != WAIT_OBJECT_0) return 94;
        CloseHandle(th);
        for (int i = 0; i < 32; i++) free(spray[i]);
        if (w.ret != FALSE) return 95;
    }

    /* Race 3: Destroy while another thread holds RtlTraceDatabaseLock -> Unlock must succeed and Destroy finish */
    {
        void *db = pTraceCreate(16, 0, 0, 0, NULL);
        if (!db) return 96;
        TdbLockWork lw = { db, CreateEventA(NULL, FALSE, FALSE, NULL), CreateEventA(NULL, FALSE, FALSE, NULL), FALSE, FALSE };
        HANDLE th = CreateThread(NULL, 0, tdb_lock_worker, &lw, 0, NULL);
        if (WaitForSingleObject(lw.locked_ev, 2000) != WAIT_OBJECT_0) return 97;
        /* Signal unlock after brief delay on helper thread so Destroy enters pthread_mutex_lock(&db->Lock) */
        SetEvent(lw.unlock_ev);
        BOOLEAN dok = pTraceDestroy(db);
        if (WaitForSingleObject(th, 2000) != WAIT_OBJECT_0) return 98;
        CloseHandle(th);
        CloseHandle(lw.locked_ev);
        CloseHandle(lw.unlock_ev);
        if (!dok || !lw.lock_ok || !lw.unlock_ok) return 99;
    }

    CloseHandle(g_tdb_in_hash);
    CloseHandle(g_tdb_go);
    return 0;
}

/* =========================================================================
 * 8. H8-C-6: dshow DSoundRender GetDirectSoundInterface + SuspendThread/close
 * ========================================================================= */

DEFINE_GUID(T_CLSID_DSoundRender, 0x79376820, 0x07d0, 0x11cf, 0xa2, 0x4d, 0x00, 0x20, 0xaf, 0xd7, 0x97, 0x67);
DEFINE_GUID(T_IID_IBaseFilter,    0x56a86895, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_IID_IPin,           0x56a86891, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_IID_IAMDirectSound, 0x546f4260, 0xd53e, 0x11cf, 0xb3, 0xf0, 0x00, 0xaa, 0x00, 0x37, 0x61, 0xc5);
DEFINE_GUID(T_MEDIATYPE_Audio,    0x73647561, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(T_MEDIASUBTYPE_PCM,   0x00000001, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(T_FORMAT_WaveFormatEx,0x05589f81, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);

typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} T_AM_MEDIA_TYPE;

typedef struct T_IPin T_IPin;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IPin *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IPin *);
    ULONG   (WINAPI *Release)(T_IPin *);
    HRESULT (WINAPI *Connect)(T_IPin *, T_IPin *, const T_AM_MEDIA_TYPE *);
    HRESULT (WINAPI *ReceiveConnection)(T_IPin *, T_IPin *, const T_AM_MEDIA_TYPE *);
    HRESULT (WINAPI *Disconnect)(T_IPin *);
} T_IPinVtbl;
struct T_IPin { T_IPinVtbl *v; };

typedef struct T_IEnumPins T_IEnumPins;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IEnumPins *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IEnumPins *);
    ULONG   (WINAPI *Release)(T_IEnumPins *);
    HRESULT (WINAPI *Next)(T_IEnumPins *, ULONG, T_IPin **, ULONG *);
} T_IEnumPinsVtbl;
struct T_IEnumPins { T_IEnumPinsVtbl *v; };

typedef struct T_IBaseFilter T_IBaseFilter;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IBaseFilter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IBaseFilter *);
    ULONG   (WINAPI *Release)(T_IBaseFilter *);
    void   *pad1[7]; /* GetClassID..GetSyncSource */
    HRESULT (WINAPI *EnumPins)(T_IBaseFilter *, T_IEnumPins **);
} T_IBaseFilterVtbl;
struct T_IBaseFilter { T_IBaseFilterVtbl *v; };

typedef struct T_IAMDS T_IAMDS;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IAMDS *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IAMDS *);
    ULONG   (WINAPI *Release)(T_IAMDS *);
    HRESULT (WINAPI *GetDirectSoundInterface)(T_IAMDS *, void **);
    HRESULT (WINAPI *GetPrimaryBufferInterface)(T_IAMDS *, void **);
    HRESULT (WINAPI *GetSecondaryBufferInterface)(T_IAMDS *, void **);
    HRESULT (WINAPI *ReleaseDirectSoundInterface)(T_IAMDS *, void *);
    HRESULT (WINAPI *ReleasePrimaryBufferInterface)(T_IAMDS *, void *);
    HRESULT (WINAPI *ReleaseSecondaryBufferInterface)(T_IAMDS *, void *);
} T_IAMDSVtbl;
struct T_IAMDS { T_IAMDSVtbl *v; };

typedef struct { void *vtbl; LONG refs; } MockPin;
static HRESULT WINAPI mpin_qi(IUnknown *s, REFIID r, void **p) {
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IPin)) { s->lpVtbl->AddRef(s); *p = s; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mpin_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockPin *)s)->refs); }
static ULONG WINAPI mpin_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockPin *)s)->refs); }
static HRESULT WINAPI mpin_stub(void) { return E_NOTIMPL; }
static void *g_mpin_vtbl[18] = {
    (void *)mpin_qi, (void *)mpin_ar, (void *)mpin_rel,
    (void *)mpin_stub, (void *)mpin_stub, (void *)mpin_stub, (void *)mpin_stub, (void *)mpin_stub,
    (void *)mpin_stub, (void *)mpin_stub, (void *)mpin_stub, (void *)mpin_stub, (void *)mpin_stub,
    (void *)mpin_stub, (void *)mpin_stub, (void *)mpin_stub, (void *)mpin_stub, (void *)mpin_stub
};

typedef struct { T_IAMDS *amds; volatile LONG stop; volatile LONG got; } DsGetterCtx;
static DWORD WINAPI ds_getter_thread(void *arg)
{
    DsGetterCtx *c = (DsGetterCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        void *p = NULL;
        if (c->amds->v->GetDirectSoundInterface(c->amds, &p) == S_OK && p) {
            InterlockedIncrement(&c->got);
            c->amds->v->ReleaseDirectSoundInterface(c->amds, p);
        }
        if (c->amds->v->GetSecondaryBufferInterface(c->amds, &p) == S_OK && p) {
            InterlockedIncrement(&c->got);
            c->amds->v->ReleaseSecondaryBufferInterface(c->amds, p);
        }
    }
    return 0;
}

static int sub_dshow_inflight(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    T_IBaseFilter *flt = NULL;
    if (CoCreateInstance(&T_CLSID_DSoundRender, NULL, CLSCTX_INPROC_SERVER, &T_IID_IBaseFilter, (void **)&flt) != S_OK || !flt) return 100;
    T_IEnumPins *ep = NULL;
    T_IPin *pin = NULL;
    ULONG fetched = 0;
    if (flt->v->EnumPins(flt, &ep) != S_OK || !ep) return 101;
    ep->v->Next(ep, 1, &pin, &fetched);
    ep->v->Release(ep);
    if (!pin) return 102;
    T_IAMDS *amds = NULL;
    if (flt->v->QueryInterface(flt, &T_IID_IAMDirectSound, (void **)&amds) != S_OK || !amds) return 103;

    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 44100, 176400, 4, 16, 0 };
    T_AM_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof mt);
    mt.majortype = T_MEDIATYPE_Audio;
    mt.subtype = T_MEDIASUBTYPE_PCM;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = 4;
    mt.formattype = T_FORMAT_WaveFormatEx;
    mt.cbFormat = sizeof wf;
    mt.pbFormat = (BYTE *)&wf;
    MockPin mp = { g_mpin_vtbl, 1 };

    for (int iter = 0; iter < 8; iter++) {
        if (pin->v->ReceiveConnection(pin, (T_IPin *)&mp, &mt) != S_OK) return 104;
        DsGetterCtx ctx = { amds, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, ds_getter_thread, &ctx, 0, NULL);
        Sleep(10);
        /* Suspend getter while calling Disconnect() (close()): must never deadlock on ds_inflight_ */
        SuspendThread(th);
        pin->v->Disconnect(pin);
        ResumeThread(th);
        InterlockedExchange(&ctx.stop, 1);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        if (ctx.got == 0) return 105;
    }

    amds->v->Release(amds);
    pin->v->Release(pin);
    flt->v->Release(flt);
    CoUninitialize();
    return 0;
}

int main(int argc, char **argv)
{
    init_ldr_lock();
    if (argc >= 2) {
        if (strcmp(argv[1], "ldr-dmusic") == 0)     return sub_ldr_dmusic();
        if (strcmp(argv[1], "dmusic-exit") == 0)    return sub_dmusic_exit();
        if (strcmp(argv[1], "ldr-dsound") == 0)     return sub_ldr_dsound();
        if (strcmp(argv[1], "ldr-dsound-cap") == 0) return sub_ldr_dsound_cap();
        if (strcmp(argv[1], "ldr-dstorage") == 0)   return sub_ldr_dstorage();
        if (strcmp(argv[1], "ldr-winmm-wave") == 0) return sub_ldr_winmm_wave();
        if (strcmp(argv[1], "ldr-winmm-midi") == 0) return sub_ldr_winmm_midi();
        if (strcmp(argv[1], "ldr-winmm-mci") == 0)  return sub_ldr_winmm_mci();
        if (strcmp(argv[1], "ldr-upnp") == 0)       return sub_ldr_upnp();
        if (strcmp(argv[1], "tracedb-race") == 0)   return sub_tracedb_race();
        if (strcmp(argv[1], "dshow-inflight") == 0) return sub_dshow_inflight();
        return 2;
    }

    CHECK(pLdrLock && pLdrUnlock, "LdrLockLoaderLock/LdrUnlockLoaderLock resolved");

    const char *subs[] = {
#ifndef _WIN64
        "ldr-dmusic", "dmusic-exit",
#endif
        "ldr-dsound", "ldr-dsound-cap",
        "ldr-dstorage", "ldr-winmm-wave", "ldr-winmm-midi", "ldr-winmm-mci",
        "ldr-upnp", "tracedb-race", "dshow-inflight"
    };
    for (size_t i = 0; i < sizeof(subs) / sizeof(subs[0]); i++) {
        DWORD code = 99;
        int finished = run_subproc(subs[i], 2000, &code);
        CHECK(finished && code == 0, "subproc %s: finished=%d code=%lu", subs[i], finished, (unsigned long)code);
    }

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
#ifndef _WIN64
    test_dmusic_idle_and_overflow();
    test_dmusic_spawn_closedown_race();
#endif
    test_upnp_start_cancel_race();
    test_playsound_4gb();
    test_mci_video();
    test_wmvcore();
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H8_W1D_MEDIA_TEARDOWN_1440 OK\n");
        return 0;
    }
    printf("TEST_H8_W1D_MEDIA_TEARDOWN_1440 FAILED (%d)\n", g_fails);
    return 1;
}
