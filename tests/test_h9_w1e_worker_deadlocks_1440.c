/*
 * Hunt-9 Wave 1 Batch 1E Regression Test (H9C-1, H9C-2, H9C-3):
 *   1. H9C-1 : Teardown / cross-thread call under LdrLockLoaderLock (simulating DllMain DLL_PROCESS_DETACH
 *              during FreeLibrary) must not AB-BA deadlock across all 9 internal worker sites:
 *              XAudio2 Engine, DirectShow ds::thread_start, MF tt_mf_thread (AudioRenderer),
 *              SAPI SpVoice async worker, CoreMessaging DispatcherQueueController (dedicated),
 *              WinRT DeviceWatcher, WinRT Direct3D11CaptureFramePool, URLMON ProtocolObj,
 *              and ORPC STA->MTA mta_call_thread.
 *   2. H9C-2 : Direct3D11CaptureFramePoolImpl lifetime refcounting across concurrent StartCapture /
 *              Close / Release and worker-thread FrameArrived callback dropping the final reference.
 *   3. H9C-3 : SpVoiceObj worker-thread final Release(), worker-thread re-entrant WaitUntilDone/Speak,
 *              and SEH unwind out of ISpTTSEngine::Speak (sync & async) without stranding speaking_/joining_.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <mmreg.h>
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

static void *read_teb_tls_ptr(void)
{
#if defined(__x86_64__)
    void *p;
    __asm__ volatile("movq %%gs:0x58, %0" : "=r"(p));
    return p;
#else
    void *p;
    __asm__ volatile("movl %%fs:0x2c, %0" : "=r"(p));
    return p;
#endif
}

typedef struct {
    DWORD dwSize;
    int threadType;
    int apartmentType;
} T_DQ_OPTIONS;

static volatile LONG g_test_dq_on_exit = 0;
static HRESULT (WINAPI *g_pCreateDQ)(T_DQ_OPTIONS, IUnknown **) = NULL;

static void WINAPI h9_tls_callback(PVOID dll, DWORD reason, PVOID res)
{
    (void)dll; (void)res;
    if (reason == DLL_PROCESS_DETACH && g_test_dq_on_exit && g_pCreateDQ) {
        T_DQ_OPTIONS opts = { sizeof(opts), 1 /* DQTYPE_THREAD_DEDICATED */, 0 /* DQTAT_COM_NONE */ };
        IUnknown *ctrl = NULL;
        HRESULT hr = g_pCreateDQ(opts, &ctrl);
        if (ctrl) ctrl->lpVtbl->Release(ctrl);
        /* Must fail cleanly under tt_process_only_exiter() without spawning stack-UAF worker */
        if (SUCCEEDED(hr)) TerminateProcess(GetCurrentProcess(), 201);
    }
}

#if defined(__MINGW32__) || defined(__GNUC__)
__attribute__((used, section(".CRT$XLB")))
static const PIMAGE_TLS_CALLBACK g_h9_tls_cb = h9_tls_callback;
#endif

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

static int write_tiny_wav(const wchar_t *path)
{
    DWORD pcm_len = 800;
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
    BYTE buf[800];
    memset(buf, 0x80, sizeof buf);
    if (ok) ok = WriteFile(f, buf, sizeof buf, &wr, NULL) && wr == sizeof buf;
    CloseHandle(f);
    return ok ? 1 : 0;
}

/* =========================================================================
 * Minimal COM / WinRT vtable definitions
 * ========================================================================= */

/* XAudio2 */
typedef struct T_IXAudio2 T_IXAudio2;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IXAudio2 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IXAudio2 *);
    ULONG   (WINAPI *Release)(T_IXAudio2 *);
    void   *pad1[4]; /* RegisterForCallbacks..CreateSubmixVoice */
    HRESULT (WINAPI *CreateMasteringVoice)(T_IXAudio2 *, void **, UINT32, UINT32, UINT32, const WCHAR *, void *, int);
} T_IXAudio2Vtbl;
struct T_IXAudio2 { T_IXAudio2Vtbl *v; };

/* DirectShow */
DEFINE_GUID(T_CLSID_FilterGraph, 0xe436ebb3, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_IID_IGraphBuilder, 0x56a868a9, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_IID_IMediaControl, 0x56a868b1, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);

typedef struct T_IGraphBuilder T_IGraphBuilder;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IGraphBuilder *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IGraphBuilder *);
    ULONG   (WINAPI *Release)(T_IGraphBuilder *);
    void   *pad_fg[8]; /* IFilterGraph: AddFilter..SetDefaultSyncSource (8 slots) */
    void   *pad_gb[2]; /* Connect, Render */
    HRESULT (WINAPI *RenderFile)(T_IGraphBuilder *, const WCHAR *, const WCHAR *); /* slot 13 */
} T_IGraphBuilderVtbl;
struct T_IGraphBuilder { T_IGraphBuilderVtbl *v; };

typedef struct T_IMediaControl T_IMediaControl;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMediaControl *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMediaControl *);
    ULONG   (WINAPI *Release)(T_IMediaControl *);
    void   *disp[4];
    HRESULT (WINAPI *Run)(T_IMediaControl *);
    HRESULT (WINAPI *Pause)(T_IMediaControl *);
    HRESULT (WINAPI *Stop)(T_IMediaControl *);
} T_IMediaControlVtbl;
struct T_IMediaControl { T_IMediaControlVtbl *v; };

/* Media Foundation IMFMediaSink */
typedef struct T_IMFMediaSink T_IMFMediaSink;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMFMediaSink *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMFMediaSink *);
    ULONG   (WINAPI *Release)(T_IMFMediaSink *);
    void   *pad[8]; /* GetCharacteristics..GetPresentationClock (8 slots) */
    HRESULT (WINAPI *Shutdown)(T_IMFMediaSink *); /* slot 11 */
} T_IMFMediaSinkVtbl;
struct T_IMFMediaSink { T_IMFMediaSinkVtbl *v; };

/* CoreMessaging (T_DQ_OPTIONS declared above for TLS detach callback) */

/* SAPI SpVoice / ISpObjectToken / ISpTTSEngine */
DEFINE_GUID(T_CLSID_SpVoice,       0x96749377, 0x3391, 0x11d2, 0x9e, 0xe3, 0x00, 0xc0, 0x4f, 0x79, 0x73, 0x96);
DEFINE_GUID(T_IID_ISpVoice,        0x6c44df74, 0x72b9, 0x4992, 0xa1, 0xec, 0xef, 0x99, 0x6e, 0x04, 0x22, 0xd4);
DEFINE_GUID(T_IID_ISpObjectToken,  0x14056589, 0xe16c, 0x11d2, 0xbb, 0x90, 0x00, 0xc0, 0x4f, 0x8e, 0xe6, 0xc0);
DEFINE_GUID(T_IID_ISpTTSEngine,    0xa74d7c8e, 0x4cc5, 0x4f2f, 0xa6, 0xeb, 0x80, 0x4d, 0xee, 0x18, 0x50, 0x0e);

typedef struct T_ISpVoice T_ISpVoice;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ISpVoice *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ISpVoice *);
    ULONG   (WINAPI *Release)(T_ISpVoice *);
    void   *pad_ns[7]; /* ISpNotifySource */
    void   *pad_es[3]; /* ISpEventSource */
    /* ISpVoice starts at slot 13 */
    HRESULT (WINAPI *SetOutput)(T_ISpVoice *, IUnknown *, BOOL);
    HRESULT (WINAPI *GetOutputObjectToken)(T_ISpVoice *, void **);
    HRESULT (WINAPI *GetOutputStream)(T_ISpVoice *, void **);
    HRESULT (WINAPI *Pause)(T_ISpVoice *);
    HRESULT (WINAPI *Resume)(T_ISpVoice *);
    HRESULT (WINAPI *SetVoice)(T_ISpVoice *, void *);             /* slot 18 */
    HRESULT (WINAPI *GetVoice)(T_ISpVoice *, void **);            /* slot 19 */
    HRESULT (WINAPI *Speak)(T_ISpVoice *, const WCHAR *, DWORD, ULONG *); /* slot 20 */
    HRESULT (WINAPI *SpeakStream)(T_ISpVoice *, void *, DWORD, ULONG *);
    HRESULT (WINAPI *GetStatus)(T_ISpVoice *, void *, WCHAR **);
    HRESULT (WINAPI *Skip)(T_ISpVoice *, const WCHAR *, LONG, ULONG *);
    void   *pad_prop[8]; /* Set/Get Priority, AlertBoundary, Rate, Volume */
    HRESULT (WINAPI *WaitUntilDone)(T_ISpVoice *, ULONG);         /* slot 32 */
} T_ISpVoiceVtbl;
struct T_ISpVoice { T_ISpVoiceVtbl *v; };

typedef struct T_ISpTTSEngineSite T_ISpTTSEngineSite;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ISpTTSEngineSite *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ISpTTSEngineSite *);
    ULONG   (WINAPI *Release)(T_ISpTTSEngineSite *);
    HRESULT (WINAPI *AddEvents)(T_ISpTTSEngineSite *, const void *, ULONG);
    HRESULT (WINAPI *GetEventInterest)(T_ISpTTSEngineSite *, ULONGLONG *);
    DWORD   (WINAPI *GetActions)(T_ISpTTSEngineSite *);
} T_ISpTTSEngineSiteVtbl;
struct T_ISpTTSEngineSite { T_ISpTTSEngineSiteVtbl *v; };

/* Mock ISpTTSEngine + ISpObjectToken for SAPI tests */
enum {
    TTS_MODE_BLOCK_UNTIL_ABORT = 0,
    TTS_MODE_SELF_RELEASE = 1,
    TTS_MODE_REENTER = 2,
    TTS_MODE_RAISE_SEH = 3,
    TTS_MODE_EXIT_THREAD = 4,
    TTS_MODE_NOOP = 5,
};

typedef struct {
    void **vtbl;
    LONG refs;
    int mode;
    T_ISpVoice *voice;
    HANDLE ev_in;
    HANDLE ev_go;
    HANDLE ev_done;
    volatile LONG reenter_wait_hr;
    volatile LONG reenter_speak_hr;
    volatile LONG speak_count;
    volatile LONG tls_ok;
} MockTtsEngine;

static HRESULT WINAPI mock_eng_qi(IUnknown *s, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &T_IID_ISpTTSEngine)) {
        s->lpVtbl->AddRef(s); *ppv = s; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mock_eng_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockTtsEngine *)s)->refs); }
static ULONG WINAPI mock_eng_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockTtsEngine *)s)->refs); }
static HRESULT WINAPI mock_eng_speak(IUnknown *s, DWORD flags, const GUID *fmt, const WAVEFORMATEX *wfx,
                                     const void *frags, T_ISpTTSEngineSite *site)
{
    MockTtsEngine *e = (MockTtsEngine *)s;
    (void)flags; (void)fmt; (void)wfx; (void)frags;
    {
        void **tp = (void **)read_teb_tls_ptr();
        if (tp && tp[0]) InterlockedExchange(&e->tls_ok, 1);
    }
    InterlockedIncrement(&e->speak_count);
    if (e->ev_in) SetEvent(e->ev_in);
    if (e->mode == TTS_MODE_BLOCK_UNTIL_ABORT) {
        for (int i = 0; i < 400; i++) {
            if (site && (site->v->GetActions(site) & 1u /* SPVES_ABORT */)) break;
            Sleep(5);
        }
    } else if (e->mode == TTS_MODE_SELF_RELEASE) {
        if (e->ev_go) WaitForSingleObject(e->ev_go, 3000);
        if (e->voice) {
            T_ISpVoice *v = e->voice;
            e->voice = NULL;
            v->v->Release(v);
        }
        if (e->ev_done) SetEvent(e->ev_done);
    } else if (e->mode == TTS_MODE_REENTER) {
        if (e->voice) {
            e->reenter_wait_hr = (LONG)e->voice->v->WaitUntilDone(e->voice, INFINITE);
            e->reenter_speak_hr = (LONG)e->voice->v->Speak(e->voice, L"inner", 0, NULL);
        }
    } else if (e->mode == TTS_MODE_RAISE_SEH) {
        RaiseException(0xE0009C03u, 0, 0, NULL);
    } else if (e->mode == TTS_MODE_EXIT_THREAD) {
        ExitThread(0);
    }
    return S_OK;
}
static HRESULT WINAPI mock_eng_getfmt(IUnknown *s, const GUID *tfmt, const WAVEFORMATEX *twfx,
                                      GUID *ofmt, WAVEFORMATEX **owfx)
{
    (void)s; (void)tfmt; (void)twfx; (void)ofmt;
    if (owfx) *owfx = NULL;
    return E_NOTIMPL;
}
static void *g_mock_eng_vtbl[5] = {
    (void *)mock_eng_qi, (void *)mock_eng_ar, (void *)mock_eng_rel,
    (void *)mock_eng_speak, (void *)mock_eng_getfmt
};

typedef struct {
    void **vtbl;
    LONG refs;
    MockTtsEngine *eng;
} MockSpToken;

static HRESULT WINAPI mock_tok_qi(IUnknown *s, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &T_IID_ISpObjectToken)) {
        s->lpVtbl->AddRef(s); *ppv = s; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mock_tok_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockSpToken *)s)->refs); }
static ULONG WINAPI mock_tok_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockSpToken *)s)->refs); }
static HRESULT WINAPI mock_tok_stub(void) { return E_NOTIMPL; }
static HRESULT WINAPI mock_tok_create_inst(IUnknown *s, IUnknown *outer, DWORD ctx, REFIID riid, void **ppv)
{
    MockSpToken *t = (MockSpToken *)s;
    (void)outer; (void)ctx;
    if (!ppv) return E_POINTER;
    if (t->eng && (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &T_IID_ISpTTSEngine))) {
        mock_eng_ar((IUnknown *)t->eng);
        *ppv = t->eng;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
/* ISpDataKey (12 slots after IUnknown) + ISpObjectToken (10 slots) = 25 slots; CreateInstance is slot 18 */
static void *g_mock_tok_vtbl[25] = {
    (void *)mock_tok_qi, (void *)mock_tok_ar, (void *)mock_tok_rel,
    (void *)mock_tok_stub, (void *)mock_tok_stub, (void *)mock_tok_stub, (void *)mock_tok_stub,
    (void *)mock_tok_stub, (void *)mock_tok_stub, (void *)mock_tok_stub, (void *)mock_tok_stub,
    (void *)mock_tok_stub, (void *)mock_tok_stub, (void *)mock_tok_stub, (void *)mock_tok_stub,
    (void *)mock_tok_stub, (void *)mock_tok_stub, (void *)mock_tok_stub,
    (void *)mock_tok_create_inst,
    (void *)mock_tok_stub, (void *)mock_tok_stub, (void *)mock_tok_stub,
    (void *)mock_tok_stub, (void *)mock_tok_stub, (void *)mock_tok_stub
};

/* WinRT HSTRING + Ro* */
typedef void *T_HSTRING;
typedef HRESULT (WINAPI *fn_RoInitialize)(int);
typedef void    (WINAPI *fn_RoUninitialize)(void);
typedef HRESULT (WINAPI *fn_RoGetActivationFactory)(T_HSTRING, REFIID, void **);
typedef HRESULT (WINAPI *fn_WindowsCreateString)(const WCHAR *, UINT32, T_HSTRING *);
typedef HRESULT (WINAPI *fn_WindowsDeleteString)(T_HSTRING);

DEFINE_GUID(T_IID_IDevInfoStatics,     0xc17f100e, 0x3a46, 0x4a78, 0x80, 0x13, 0x76, 0x9d, 0xc9, 0xb9, 0x73, 0x90);
DEFINE_GUID(T_IID_IClosable,           0x30d5a829, 0x7fa4, 0x4026, 0x83, 0xbb, 0xd7, 0x5b, 0xae, 0x4e, 0xa9, 0x9e);
DEFINE_GUID(T_IID_IWgcPoolStatics,     0x7784056a, 0x67aa, 0x4d53, 0xae, 0x54, 0x10, 0x88, 0xd5, 0xa8, 0xca, 0x21);
DEFINE_GUID(T_IID_IWgcItem,            0x79c3f95b, 0x31f7, 0x4ec2, 0xa4, 0x64, 0x63, 0x2e, 0xf5, 0xd3, 0x07, 0x60);

typedef struct T_IDevWatcher T_IDevWatcher;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDevWatcher *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDevWatcher *);
    ULONG   (WINAPI *Release)(T_IDevWatcher *);
    void   *insp[3];
    void   *events[10]; /* add/remove Added..Stopped */
    HRESULT (WINAPI *get_Status)(T_IDevWatcher *, int32_t *);
    HRESULT (WINAPI *Start)(T_IDevWatcher *);
    HRESULT (WINAPI *Stop)(T_IDevWatcher *);
} T_IDevWatcherVtbl;
struct T_IDevWatcher { T_IDevWatcherVtbl *v; };

typedef struct T_IDevInfoStatics T_IDevInfoStatics;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDevInfoStatics *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDevInfoStatics *);
    ULONG   (WINAPI *Release)(T_IDevInfoStatics *);
    void   *insp[3];
    void   *find[6]; /* CreateFromId..FindAllAsyncAqsFilterAndAdditionalProperties */
    HRESULT (WINAPI *CreateWatcher)(T_IDevInfoStatics *, T_IDevWatcher **);
} T_IDevInfoStaticsVtbl;
struct T_IDevInfoStatics { T_IDevInfoStaticsVtbl *v; };

typedef struct { int32_t Width; int32_t Height; } T_WgcSize;
typedef struct { int64_t value; } T_EvtToken;

typedef struct T_IClosable T_IClosable;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IClosable *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IClosable *);
    ULONG   (WINAPI *Release)(T_IClosable *);
    void   *insp[3];
    HRESULT (WINAPI *Close)(T_IClosable *);
} T_IClosableVtbl;
struct T_IClosable { T_IClosableVtbl *v; };

typedef struct T_IWgcSession T_IWgcSession;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IWgcSession *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWgcSession *);
    ULONG   (WINAPI *Release)(T_IWgcSession *);
    void   *insp[3];
    HRESULT (WINAPI *StartCapture)(T_IWgcSession *);
} T_IWgcSessionVtbl;
struct T_IWgcSession { T_IWgcSessionVtbl *v; };

typedef struct T_IWgcPool T_IWgcPool;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IWgcPool *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWgcPool *);
    ULONG   (WINAPI *Release)(T_IWgcPool *);
    void   *insp[3];
    HRESULT (WINAPI *Recreate)(T_IWgcPool *, void *, int32_t, int32_t, T_WgcSize);
    HRESULT (WINAPI *TryGetNextFrame)(T_IWgcPool *, void **);
    HRESULT (WINAPI *add_FrameArrived)(T_IWgcPool *, IUnknown *, T_EvtToken *);
    HRESULT (WINAPI *remove_FrameArrived)(T_IWgcPool *, T_EvtToken);
    HRESULT (WINAPI *CreateCaptureSession)(T_IWgcPool *, void *, T_IWgcSession **);
} T_IWgcPoolVtbl;
struct T_IWgcPool { T_IWgcPoolVtbl *v; };

typedef struct T_IWgcPoolStatics T_IWgcPoolStatics;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IWgcPoolStatics *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWgcPoolStatics *);
    ULONG   (WINAPI *Release)(T_IWgcPoolStatics *);
    void   *insp[3];
    HRESULT (WINAPI *Create)(T_IWgcPoolStatics *, void *, int32_t, int32_t, T_WgcSize, T_IWgcPool **);
} T_IWgcPoolStaticsVtbl;
struct T_IWgcPoolStatics { T_IWgcPoolStaticsVtbl *v; };

/* Mock WGC Item */
typedef struct { void **vtbl; LONG refs; } MockWgcItem;
static HRESULT WINAPI mwgc_qi(IUnknown *s, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IWgcItem)) { s->lpVtbl->AddRef(s); *p = s; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mwgc_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockWgcItem *)s)->refs); }
static ULONG WINAPI mwgc_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockWgcItem *)s)->refs); }
static HRESULT WINAPI mwgc_stub(void) { return E_NOTIMPL; }
static HRESULT WINAPI mwgc_get_size(IUnknown *s, T_WgcSize *sz) { (void)s; sz->Width = 64; sz->Height = 64; return S_OK; }
static void *g_mock_wgc_item_vtbl[10] = {
    (void *)mwgc_qi, (void *)mwgc_ar, (void *)mwgc_rel,
    (void *)mwgc_stub, (void *)mwgc_stub, (void *)mwgc_stub,
    (void *)mwgc_stub, (void *)mwgc_get_size, (void *)mwgc_stub, (void *)mwgc_stub
};

/* Mock WGC FrameArrived handler */
typedef struct {
    void **vtbl;
    LONG refs;
    T_IWgcPool *drop_pool;
    HANDLE ev_fired;
    volatile LONG tls_ok;
} MockWgcHandler;
static HRESULT WINAPI mwgch_qi(IUnknown *s, REFIID r, void **p)
{
    (void)r; s->lpVtbl->AddRef(s); *p = s; return S_OK;
}
static ULONG WINAPI mwgch_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockWgcHandler *)s)->refs); }
static ULONG WINAPI mwgch_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockWgcHandler *)s)->refs); }
static HRESULT WINAPI mwgch_invoke(IUnknown *s, void *sender, void *args)
{
    MockWgcHandler *h = (MockWgcHandler *)s;
    (void)sender; (void)args;
    {
        void **tp = (void **)read_teb_tls_ptr();
        if (tp && tp[0]) InterlockedExchange(&h->tls_ok, 1);
    }
    T_IWgcPool *p = (T_IWgcPool *)InterlockedExchangePointer((PVOID *)&h->drop_pool, NULL);
    if (p) p->v->Release(p);
    if (h->ev_fired) SetEvent(h->ev_fired);
    return S_OK;
}
static void *g_mock_wgc_handler_vtbl[4] = {
    (void *)mwgch_qi, (void *)mwgch_ar, (void *)mwgch_rel, (void *)mwgch_invoke
};

/* URLMON HttpProtocol */
DEFINE_GUID(T_CLSID_HttpProtocol,     0x79eac9e2, 0xbaf9, 0x11ce, 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b);
DEFINE_GUID(T_IID_IInternetProtocol,  0x79eac9e4, 0xbaf9, 0x11ce, 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b);

typedef struct T_IProto T_IProto;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IProto *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IProto *);
    ULONG   (WINAPI *Release)(T_IProto *);
    HRESULT (WINAPI *Start)(T_IProto *, const WCHAR *, IUnknown *, IUnknown *, DWORD, ULONG_PTR);
    HRESULT (WINAPI *Continue)(T_IProto *, void *);
    HRESULT (WINAPI *Abort)(T_IProto *, HRESULT, DWORD);
    HRESULT (WINAPI *Terminate)(T_IProto *, DWORD);
} T_IProtoVtbl;
struct T_IProto { T_IProtoVtbl *v; };

typedef struct { void **vtbl; LONG refs; } MockProtoSink;
static HRESULT WINAPI mps_qi(IUnknown *s, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown)) { s->lpVtbl->AddRef(s); *p = s; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mps_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockProtoSink *)s)->refs); }
static ULONG WINAPI mps_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockProtoSink *)s)->refs); }
static HRESULT WINAPI mps_ok(void) { return S_OK; }
static void *g_mock_proto_sink_vtbl[7] = {
    (void *)mps_qi, (void *)mps_ar, (void *)mps_rel,
    (void *)mps_ok, (void *)mps_ok, (void *)mps_ok, (void *)mps_ok
};

typedef struct { void **vtbl; LONG refs; } MockBindInfo;
static HRESULT WINAPI mbi_qi(IUnknown *s, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown)) { s->lpVtbl->AddRef(s); *p = s; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mbi_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockBindInfo *)s)->refs); }
static ULONG WINAPI mbi_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockBindInfo *)s)->refs); }
static HRESULT WINAPI mbi_get_bind_info(IUnknown *s, DWORD *grf, void *bi)
{
    (void)s;
    if (grf) *grf = 0x00000001u /* BINDF_ASYNCHRONOUS */;
    if (bi) { DWORD cb = *(DWORD *)bi; if (cb >= sizeof(DWORD)) memset((char *)bi + sizeof(DWORD), 0, cb - sizeof(DWORD)); }
    return S_OK;
}
static HRESULT WINAPI mbi_get_bind_string(IUnknown *s, ULONG stype, LPOLESTR *pp, ULONG c, ULONG *fetched)
{
    (void)s; (void)stype; (void)pp; (void)c;
    if (fetched) *fetched = 0;
    return E_NOTIMPL;
}
static void *g_mock_bindinfo_vtbl[5] = {
    (void *)mbi_qi, (void *)mbi_ar, (void *)mbi_rel,
    (void *)mbi_get_bind_info, (void *)mbi_get_bind_string
};

/* Custom non-IMarshal IClassFactory object for ORPC STA->MTA call (routes via orpc::call_sta(0, ...)) */
typedef struct { void **vtbl; LONG refs; volatile LONG called; volatile LONG tls_ok; } MockMtaCF;
static HRESULT WINAPI mmcf_qi(IUnknown *s, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { s->lpVtbl->AddRef(s); *p = s; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mmcf_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockMtaCF *)s)->refs); }
static ULONG WINAPI mmcf_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockMtaCF *)s)->refs); }
static HRESULT WINAPI mmcf_create(IUnknown *s, IUnknown *outer, REFIID r, void **p)
{
    (void)s; (void)outer; (void)r;
    if (p) *p = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI mmcf_lock(IUnknown *s, BOOL fLock)
{
    MockMtaCF *cf = (MockMtaCF *)s;
    (void)fLock;
    InterlockedIncrement(&cf->called);
    void **tp = (void **)read_teb_tls_ptr();
    if (tp && tp[0]) InterlockedExchange(&cf->tls_ok, 1);
    return S_OK;
}
static void *g_mock_mta_cf_vtbl[5] = {
    (void *)mmcf_qi, (void *)mmcf_ar, (void *)mmcf_rel, (void *)mmcf_create, (void *)mmcf_lock
};

/* =========================================================================
 * Subprocess tests for H9C-1 LdrLockLoaderLock teardown deadlocks
 * ========================================================================= */

static int sub_ldr_xaudio2(void)
{
    HMODULE hm = LoadLibraryA("xaudio2_9.dll");
    if (!hm) return 10;
    HRESULT (WINAPI *fn)(T_IXAudio2 **, UINT32, UINT32) = (void *)GetProcAddress(hm, "XAudio2Create");
    if (!fn) return 11;
    T_IXAudio2 *xa = NULL;
    if (fn(&xa, 0, 1) < 0 || !xa) return 12;
    void *mv = NULL;
    if (xa->v->CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, 0) < 0) return 13;
    Sleep(15);
    ULONG_PTR cookie = 0;
    if (pLdrLock(0, NULL, &cookie) != 0) return 14;
    xa->v->Release(xa);
    pLdrUnlock(0, cookie);
    return 0;
}

static int sub_ldr_dshow(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    wchar_t tmp[MAX_PATH], wav[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(wav, MAX_PATH, L"%sh9_w1e_%lu.wav", tmp, (unsigned long)GetCurrentProcessId());
    if (!write_tiny_wav(wav)) return 20;
    T_IGraphBuilder *gb = NULL;
    if (CoCreateInstance(&T_CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &T_IID_IGraphBuilder, (void **)&gb) < 0 || !gb) return 21;
    HRESULT hr = gb->v->RenderFile(gb, wav, NULL);
    if (hr < 0) { gb->v->Release(gb); DeleteFileW(wav); return 22; }
    T_IMediaControl *mc = NULL;
    if (gb->v->QueryInterface(gb, &T_IID_IMediaControl, (void **)&mc) < 0 || !mc) { gb->v->Release(gb); DeleteFileW(wav); return 23; }
    mc->v->Run(mc);
    Sleep(20);
    ULONG_PTR cookie = 0;
    if (pLdrLock(0, NULL, &cookie) != 0) return 24;
    mc->v->Stop(mc);
    mc->v->Release(mc);
    gb->v->Release(gb);
    pLdrUnlock(0, cookie);
    DeleteFileW(wav);
    CoUninitialize();
    return 0;
}

static int sub_ldr_mf(void)
{
    HMODULE hm_plat = LoadLibraryA("mfplat.dll");
    HMODULE hm_mf = LoadLibraryA("mf.dll");
    if (!hm_plat || !hm_mf) return 30;
    HRESULT (WINAPI *mf_start)(ULONG, DWORD) = (void *)GetProcAddress(hm_plat, "MFStartup");
    HRESULT (WINAPI *mf_shut)(void) = (void *)GetProcAddress(hm_plat, "MFShutdown");
    HRESULT (WINAPI *mf_ar)(void *, T_IMFMediaSink **) = (void *)GetProcAddress(hm_mf, "MFCreateAudioRenderer");
    if (!mf_start || !mf_shut || !mf_ar) return 31;
    if (mf_start(0x00020070u, 0) < 0) return 32;
    ULONG_PTR cookie = 0;
    if (pLdrLock(0, NULL, &cookie) != 0) return 34;
    T_IMFMediaSink *sink = NULL;
    HRESULT hr = mf_ar(NULL, &sink);
    if (hr < 0 || !sink) { pLdrUnlock(0, cookie); return 33; }
    sink->v->Shutdown(sink);
    sink->v->Release(sink);
    pLdrUnlock(0, cookie);
    mf_shut();
    return 0;
}

static int sub_ldr_sapi(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    T_ISpVoice *voice = NULL;
    if (CoCreateInstance(&T_CLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &T_IID_ISpVoice, (void **)&voice) < 0 || !voice) return 40;
    MockTtsEngine eng = { g_mock_eng_vtbl, 1, TTS_MODE_BLOCK_UNTIL_ABORT, NULL, CreateEventA(NULL, TRUE, FALSE, NULL), NULL, NULL, 0, 0, 0, 0 };
    MockSpToken tok = { g_mock_tok_vtbl, 1, &eng };
    if (voice->v->SetVoice(voice, &tok) < 0) return 41;
    if (voice->v->Speak(voice, L"hello", 1 /* SPF_ASYNC */, NULL) < 0) return 42;
    if (WaitForSingleObject(eng.ev_in, 2000) != WAIT_OBJECT_0) return 43;
    if (!eng.tls_ok) return 45;
    ULONG_PTR cookie = 0;
    if (pLdrLock(0, NULL, &cookie) != 0) return 44;
    voice->v->Release(voice);
    pLdrUnlock(0, cookie);
    CloseHandle(eng.ev_in);
    CoUninitialize();
    return 0;
}

static int sub_ldr_coremsg(void)
{
    HMODULE hm = LoadLibraryA("coremessaging.dll");
    if (!hm) return 50;
    HRESULT (WINAPI *fn)(T_DQ_OPTIONS, IUnknown **) = (void *)GetProcAddress(hm, "CreateDispatcherQueueController");
    if (!fn) return 51;
    T_DQ_OPTIONS opts = { sizeof(opts), 1 /* DQTYPE_THREAD_DEDICATED */, 0 /* DQTAT_COM_NONE */ };
    IUnknown *ctrl = NULL;
    if (fn(opts, &ctrl) < 0 || !ctrl) return 52;
    Sleep(15);
    ULONG_PTR cookie = 0;
    if (pLdrLock(0, NULL, &cookie) != 0) return 53;
    ctrl->lpVtbl->Release(ctrl);
    pLdrUnlock(0, cookie);
    return 0;
}

static int sub_ldr_devwatcher(void)
{
    HMODULE hm = LoadLibraryA("combase.dll");
    if (!hm) return 60;
    fn_RoInitialize pRoInit = (fn_RoInitialize)GetProcAddress(hm, "RoInitialize");
    fn_RoUninitialize pRoUninit = (fn_RoUninitialize)GetProcAddress(hm, "RoUninitialize");
    fn_RoGetActivationFactory pRoFact = (fn_RoGetActivationFactory)GetProcAddress(hm, "RoGetActivationFactory");
    fn_WindowsCreateString pWcs = (fn_WindowsCreateString)GetProcAddress(hm, "WindowsCreateString");
    fn_WindowsDeleteString pWds = (fn_WindowsDeleteString)GetProcAddress(hm, "WindowsDeleteString");
    if (!pRoInit || !pRoFact || !pWcs || !pWds) return 61;
    pRoInit(1);
    const WCHAR *cls = L"Windows.Devices.Enumeration.DeviceInformation";
    T_HSTRING hs = NULL;
    pWcs(cls, (UINT32)wcslen(cls), &hs);
    T_IDevInfoStatics *st = NULL;
    HRESULT hr = pRoFact(hs, &T_IID_IDevInfoStatics, (void **)&st);
    pWds(hs);
    if (hr < 0 || !st) return 62;
    T_IDevWatcher *w = NULL;
    hr = st->v->CreateWatcher(st, &w);
    st->v->Release(st);
    if (hr < 0 || !w) return 63;
    if (w->v->Start(w) < 0) return 64;
    Sleep(10);
    ULONG_PTR cookie = 0;
    if (pLdrLock(0, NULL, &cookie) != 0) return 65;
    w->v->Release(w);
    pLdrUnlock(0, cookie);
    if (pRoUninit) pRoUninit();
    return 0;
}

static int sub_ldr_wgc(void)
{
    SetEnvironmentVariableA("TITANIA_TEST_HOOKS", "1");
    SetEnvironmentVariableA("TITANIA_TEST_WGC", "1");
    HMODULE hm = LoadLibraryA("combase.dll");
    if (!hm) return 70;
    fn_RoInitialize pRoInit = (fn_RoInitialize)GetProcAddress(hm, "RoInitialize");
    fn_RoUninitialize pRoUninit = (fn_RoUninitialize)GetProcAddress(hm, "RoUninitialize");
    fn_RoGetActivationFactory pRoFact = (fn_RoGetActivationFactory)GetProcAddress(hm, "RoGetActivationFactory");
    fn_WindowsCreateString pWcs = (fn_WindowsCreateString)GetProcAddress(hm, "WindowsCreateString");
    fn_WindowsDeleteString pWds = (fn_WindowsDeleteString)GetProcAddress(hm, "WindowsDeleteString");
    if (!pRoInit || !pRoFact || !pWcs || !pWds) return 71;
    pRoInit(1);
    const WCHAR *cls = L"Windows.Graphics.Capture.Direct3D11CaptureFramePool";
    T_HSTRING hs = NULL;
    pWcs(cls, (UINT32)wcslen(cls), &hs);
    T_IWgcPoolStatics *st = NULL;
    HRESULT hr = pRoFact(hs, &T_IID_IWgcPoolStatics, (void **)&st);
    pWds(hs);
    if (hr < 0 || !st) return 72;
    T_IWgcPool *pool = NULL;
    T_WgcSize sz = { 64, 64 };
    hr = st->v->Create(st, NULL, 87, 2, sz, &pool);
    st->v->Release(st);
    if (hr < 0 || !pool) return 73;
    MockWgcItem item = { g_mock_wgc_item_vtbl, 1 };
    T_IWgcSession *sess = NULL;
    hr = pool->v->CreateCaptureSession(pool, &item, &sess);
    if (hr < 0 || !sess) { pool->v->Release(pool); return 74; }
    sess->v->StartCapture(sess);
    Sleep(15);
    T_IClosable *cl = NULL;
    pool->v->QueryInterface(pool, &T_IID_IClosable, (void **)&cl);
    ULONG_PTR cookie = 0;
    if (pLdrLock(0, NULL, &cookie) != 0) return 75;
    if (cl) { cl->v->Close(cl); cl->v->Release(cl); }
    sess->v->Release(sess);
    pool->v->Release(pool);
    pLdrUnlock(0, cookie);
    if (pRoUninit) pRoUninit();
    return 0;
}

/* ORPC STA -> MTA cross-apartment call under LdrLockLoaderLock */
typedef struct {
    IStream *stm;
    HANDLE ev_ready;
    HANDLE ev_done;
    MockMtaCF obj;
} OrpcMtaCtx;

static DWORD WINAPI orpc_mta_thread(void *arg)
{
    OrpcMtaCtx *c = (OrpcMtaCtx *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&c->obj, &c->stm);
    SetEvent(c->ev_ready);
    WaitForSingleObject(c->ev_done, 5000);
    CoUninitialize();
    return 0;
}

static int sub_ldr_orpc(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    OrpcMtaCtx ctx = {
        NULL, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL),
        { g_mock_mta_cf_vtbl, 1, 0, 0 }
    };
    HANDLE th = CreateThread(NULL, 0, orpc_mta_thread, &ctx, 0, NULL);
    if (!th) return 80;
    WaitForSingleObject(ctx.ev_ready, 2000);
    if (!ctx.stm) { SetEvent(ctx.ev_done); WaitForSingleObject(th, 2000); CloseHandle(th); return 81; }
    IClassFactory *proxy = NULL;
    HRESULT hr = CoGetInterfaceAndReleaseStream(ctx.stm, &IID_IClassFactory, (void **)&proxy);
    if (hr < 0 || !proxy) { SetEvent(ctx.ev_done); WaitForSingleObject(th, 2000); CloseHandle(th); return 82; }
    ULONG_PTR cookie = 0;
    if (pLdrLock(0, NULL, &cookie) != 0) return 83;
    hr = proxy->lpVtbl->LockServer(proxy, TRUE);
    pLdrUnlock(0, cookie);
    proxy->lpVtbl->Release(proxy);
    SetEvent(ctx.ev_done);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    CloseHandle(ctx.ev_ready);
    CloseHandle(ctx.ev_done);
    CoUninitialize();
    return (hr == S_OK && ctx.obj.called == 1 && ctx.obj.tls_ok == 1) ? 0 : 84;
}

static int sub_ldr_urlmon(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    T_IProto *proto = NULL;
    if (CoCreateInstance(&T_CLSID_HttpProtocol, NULL, CLSCTX_INPROC_SERVER, &T_IID_IInternetProtocol, (void **)&proto) < 0 || !proto)
        return 90;
    MockProtoSink sink = { g_mock_proto_sink_vtbl, 1 };
    MockBindInfo bi = { g_mock_bindinfo_vtbl, 1 };
    ULONG_PTR cookie = 0;
    if (pLdrLock(0, NULL, &cookie) != 0) return 92;
    HRESULT hr = proto->v->Start(proto, L"http://127.0.0.1:1/test", (IUnknown *)&sink, (IUnknown *)&bi, 0x00000004u /* PI_FORCE_ASYNC */, 0);
    if (hr < 0) { proto->v->Release(proto); pLdrUnlock(0, cookie); CoUninitialize(); return 91; }
    proto->v->Abort(proto, E_ABORT, 0);
    proto->v->Terminate(proto, 0);
    proto->v->Release(proto);
    pLdrUnlock(0, cookie);
    CoUninitialize();
    return 0;
}

static int sub_coremsg_exit(void)
{
    HMODULE hm = LoadLibraryA("coremessaging.dll");
    if (!hm) return 95;
    g_pCreateDQ = (HRESULT (WINAPI *)(T_DQ_OPTIONS, IUnknown **))GetProcAddress(hm, "CreateDispatcherQueueController");
    if (!g_pCreateDQ) return 96;
    g_test_dq_on_exit = 1;
    ExitProcess(0);
}

/* =========================================================================
 * Subprocess tests for H9C-2 (CaptureFramePool UAF / concurrent Close+Release)
 * ========================================================================= */

typedef struct {
    T_IWgcSession *sess;
    HANDLE go;
} WgcRaceCtx;

static DWORD WINAPI wgc_start_thread(void *arg)
{
    WgcRaceCtx *c = (WgcRaceCtx *)arg;
    WaitForSingleObject(c->go, 2000);
    c->sess->v->StartCapture(c->sess);
    return 0;
}

static int sub_wgc_race(void)
{
    SetEnvironmentVariableA("TITANIA_TEST_HOOKS", "1");
    SetEnvironmentVariableA("TITANIA_TEST_WGC", "1");
    HMODULE hm = LoadLibraryA("combase.dll");
    if (!hm) return 100;
    fn_RoInitialize pRoInit = (fn_RoInitialize)GetProcAddress(hm, "RoInitialize");
    fn_RoUninitialize pRoUninit = (fn_RoUninitialize)GetProcAddress(hm, "RoUninitialize");
    fn_RoGetActivationFactory pRoFact = (fn_RoGetActivationFactory)GetProcAddress(hm, "RoGetActivationFactory");
    fn_WindowsCreateString pWcs = (fn_WindowsCreateString)GetProcAddress(hm, "WindowsCreateString");
    fn_WindowsDeleteString pWds = (fn_WindowsDeleteString)GetProcAddress(hm, "WindowsDeleteString");
    if (!pRoInit || !pRoFact || !pWcs || !pWds) return 101;
    pRoInit(1);
    const WCHAR *cls = L"Windows.Graphics.Capture.Direct3D11CaptureFramePool";
    T_HSTRING hs = NULL;
    pWcs(cls, (UINT32)wcslen(cls), &hs);
    T_IWgcPoolStatics *st = NULL;
    HRESULT hr = pRoFact(hs, &T_IID_IWgcPoolStatics, (void **)&st);
    pWds(hs);
    if (hr < 0 || !st) return 102;

    /* 1. Worker-thread FrameArrived callback drops the last reference to pool */
    {
        T_IWgcPool *pool = NULL;
        T_WgcSize sz = { 64, 64 };
        if (st->v->Create(st, NULL, 87, 2, sz, &pool) < 0 || !pool) return 103;
        MockWgcHandler handler = { g_mock_wgc_handler_vtbl, 1, pool, CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
        T_EvtToken tok = { 0 };
        if (pool->v->add_FrameArrived(pool, (IUnknown *)&handler, &tok) < 0) return 104;
        MockWgcItem item = { g_mock_wgc_item_vtbl, 1 };
        T_IWgcSession *sess = NULL;
        if (pool->v->CreateCaptureSession(pool, &item, &sess) < 0 || !sess) return 105;
        sess->v->StartCapture(sess);
        sess->v->Release(sess); /* pool now only owned by handler.drop_pool */
        if (WaitForSingleObject(handler.ev_fired, 2000) != WAIT_OBJECT_0) return 106;
        if (!handler.tls_ok) return 109;
        Sleep(15); /* let worker finish drop_life_ref() */
        CloseHandle(handler.ev_fired);
    }

    /* 2. Concurrent StartCapture() racing Close() + final Release() across 24 iterations */
    for (int i = 0; i < 24; i++) {
        T_IWgcPool *pool = NULL;
        T_WgcSize sz = { 32, 32 };
        if (st->v->Create(st, NULL, 87, 2, sz, &pool) < 0 || !pool) return 107;
        MockWgcItem item = { g_mock_wgc_item_vtbl, 1 };
        T_IWgcSession *sess = NULL;
        if (pool->v->CreateCaptureSession(pool, &item, &sess) < 0 || !sess) { pool->v->Release(pool); return 108; }
        T_IClosable *cl = NULL;
        pool->v->QueryInterface(pool, &T_IID_IClosable, (void **)&cl);
        HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
        WgcRaceCtx ctx = { sess, go };
        HANDLE th = CreateThread(NULL, 0, wgc_start_thread, &ctx, 0, NULL);
        SetEvent(go);
        if (i & 1) {
            if (cl) { cl->v->Close(cl); cl->v->Release(cl); cl = NULL; }
            pool->v->Release(pool);
        } else {
            if (cl) { cl->v->Release(cl); cl = NULL; }
            pool->v->Release(pool);
        }
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        CloseHandle(go);
        sess->v->Release(sess);
    }

    st->v->Release(st);
    if (pRoUninit) pRoUninit();
    return 0;
}

/* =========================================================================
 * Subprocess tests for H9C-3 (SpVoiceObj self-deadlock & SEH unwind)
 * ========================================================================= */

static int sub_sapi_self_rel(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    T_ISpVoice *voice = NULL;
    if (CoCreateInstance(&T_CLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &T_IID_ISpVoice, (void **)&voice) < 0 || !voice) return 110;
    MockTtsEngine eng = {
        g_mock_eng_vtbl, 1, TTS_MODE_SELF_RELEASE, voice,
        CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL),
        CreateEventA(NULL, TRUE, FALSE, NULL), 0, 0, 0, 0
    };
    MockSpToken tok = { g_mock_tok_vtbl, 1, &eng };
    voice->v->AddRef(voice); /* extra ref held by mock_eng_speak for worker-thread final Release */
    if (voice->v->SetVoice(voice, &tok) < 0) return 111;
    if (voice->v->Speak(voice, L"drop me", 1 /* SPF_ASYNC */, NULL) < 0) return 112;
    if (WaitForSingleObject(eng.ev_in, 2000) != WAIT_OBJECT_0) return 113;
    voice->v->Release(voice); /* main thread drops its ref; worker now holds the LAST COM ref */
    SetEvent(eng.ev_go);      /* worker now runs final Release() on itself */
    if (WaitForSingleObject(eng.ev_done, 1500) != WAIT_OBJECT_0) return 114;
    Sleep(30);
    CloseHandle(eng.ev_in);
    CloseHandle(eng.ev_go);
    CloseHandle(eng.ev_done);
    CoUninitialize();
    return 0;
}

static int sub_sapi_reenter(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    T_ISpVoice *voice = NULL;
    if (CoCreateInstance(&T_CLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &T_IID_ISpVoice, (void **)&voice) < 0 || !voice) return 120;
    MockTtsEngine eng = { g_mock_eng_vtbl, 1, TTS_MODE_REENTER, voice, NULL, NULL, NULL, 0x1234, 0x1234, 0, 0 };
    MockSpToken tok = { g_mock_tok_vtbl, 1, &eng };
    if (voice->v->SetVoice(voice, &tok) < 0) return 121;
    if (voice->v->Speak(voice, L"outer", 1 /* SPF_ASYNC */, NULL) < 0) return 122;
    if (voice->v->WaitUntilDone(voice, 2000) != S_OK) return 123;
    if (eng.reenter_wait_hr != (LONG)S_FALSE) return 124;
    if (eng.reenter_speak_hr >= 0) return 125;
    voice->v->Release(voice);
    CoUninitialize();
    return 0;
}

static jmp_buf g_seh_jb;
static volatile LONG g_seh_caught = 0;
static LONG CALLBACK seh_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0009C03u) {
        g_seh_caught = 1;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int sub_sapi_seh(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    T_ISpVoice *voice = NULL;
    if (CoCreateInstance(&T_CLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &T_IID_ISpVoice, (void **)&voice) < 0 || !voice) return 130;
    MockTtsEngine eng = { g_mock_eng_vtbl, 1, TTS_MODE_RAISE_SEH, NULL, NULL, NULL, NULL, 0, 0, 0, 0 };
    MockSpToken tok = { g_mock_tok_vtbl, 1, &eng };
    if (voice->v->SetVoice(voice, &tok) < 0) return 131;

    /* 1. Sync Speak() unwinds via SEH/longjmp -> must not strand speaking_ */
    PVOID vh = AddVectoredExceptionHandler(1, seh_veh);
    g_seh_caught = 0;
    if (setjmp(g_seh_jb) == 0) {
        voice->v->Speak(voice, L"boom", 0, NULL);
    }
    RemoveVectoredExceptionHandler(vh);
    if (!g_seh_caught) return 132;

    /* 2. WaitUntilDone must return S_OK immediately (not hang), and subsequent Speak must work */
    if (voice->v->WaitUntilDone(voice, 500) != S_OK) return 133;
    eng.mode = TTS_MODE_NOOP;
    eng.speak_count = 0;
    if (voice->v->Speak(voice, L"recover", 0, NULL) != S_OK) return 134;
    if (eng.speak_count != 1) return 135;

    /* 3. Async Speak() whose worker terminates via ExitThread -> UnwindUndo(at_end=true) must clear speaking_ */
    eng.mode = TTS_MODE_EXIT_THREAD;
    if (voice->v->Speak(voice, L"exit", 1 /* SPF_ASYNC */, NULL) != S_OK) return 136;
    if (voice->v->WaitUntilDone(voice, 1500) != S_OK) return 137;
    eng.mode = TTS_MODE_NOOP;
    eng.speak_count = 0;
    if (voice->v->Speak(voice, L"recover2", 0, NULL) != S_OK) return 138;
    if (eng.speak_count != 1) return 139;

    voice->v->Release(voice);
    CoUninitialize();
    return 0;
}

int main(int argc, char **argv)
{
    init_ldr_lock();
    if (argc >= 2) {
        if (!strcmp(argv[1], "ldr_xaudio2"))    return sub_ldr_xaudio2();
        if (!strcmp(argv[1], "ldr_dshow"))      return sub_ldr_dshow();
        if (!strcmp(argv[1], "ldr_mf"))         return sub_ldr_mf();
        if (!strcmp(argv[1], "ldr_sapi"))       return sub_ldr_sapi();
        if (!strcmp(argv[1], "ldr_coremsg"))    return sub_ldr_coremsg();
        if (!strcmp(argv[1], "ldr_devwatcher")) return sub_ldr_devwatcher();
        if (!strcmp(argv[1], "ldr_wgc"))        return sub_ldr_wgc();
        if (!strcmp(argv[1], "ldr_orpc"))       return sub_ldr_orpc();
        if (!strcmp(argv[1], "ldr_urlmon"))     return sub_ldr_urlmon();
        if (!strcmp(argv[1], "coremsg_exit"))   return sub_coremsg_exit();
        if (!strcmp(argv[1], "wgc_race"))       return sub_wgc_race();
        if (!strcmp(argv[1], "sapi_self_rel"))  return sub_sapi_self_rel();
        if (!strcmp(argv[1], "sapi_reenter"))   return sub_sapi_reenter();
        if (!strcmp(argv[1], "sapi_seh"))       return sub_sapi_seh();
        return 2;
    }

    SetEnvironmentVariableA("TITANIA_TEST_HOOKS", "1");
    SetEnvironmentVariableA("TITANIA_TEST_WGC", "1");
    static const struct { const char *name; DWORD ms; } cases[] = {
        { "ldr_xaudio2",    2000 },
        { "ldr_dshow",      2500 },
        { "ldr_mf",         2000 },
        { "ldr_sapi",       2000 },
        { "ldr_coremsg",    2000 },
        { "ldr_devwatcher", 2000 },
        { "ldr_wgc",        2000 },
        { "ldr_orpc",       2000 },
        { "ldr_urlmon",     2000 },
        { "coremsg_exit",   2000 },
        { "wgc_race",       3000 },
        { "sapi_self_rel",  2000 },
        { "sapi_reenter",   2000 },
        { "sapi_seh",       2000 },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        DWORD code = 99;
        int ok = run_subproc(cases[i].name, cases[i].ms, &code);
        CHECK(ok && code == 0, "%s: ok=%d code=%lu", cases[i].name, ok, (unsigned long)code);
    }

    if (g_fails == 0) {
        printf("TEST_H9_W1E_WORKER_DEADLOCKS_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    printf("TEST_H9_W1E_WORKER_DEADLOCKS_1440 FAIL (%d)\n", g_fails);
    fflush(stdout);
    return 1;
}
