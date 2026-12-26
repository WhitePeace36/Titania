/* Bug Hunt 18 Gaming-First P1 Input & XAudio2 regression tests:
 *   H18C-1 (P1): GetRawInputBuffer non-8B-aligned HID starvation (DualSense BT 78B / Switch Pro 49B),
 *                unzeroed alignment padding leak, and QINPUT_MAX * 48 artificial batch cap
 *   H18C-2 (P1): XAudio2 OP_FX_PARAMS UnwindUndo at_end=false (thread exit inside SetParameters)
 *   H18C-3 (P1): XAudio2 Engine::wait_idle wakes on engine thread exit / SEH unwind (no permanent hang)
 *   H18C-4 (P1): XAudio2 set_sends off-lock fault-safe snapshot (bad pointers, concurrent VirtualProtect, >8 sends)
 *   H18C-8 (P2): WinMM MIDI >16 MiB SysEx (while preserving 64 KiB stream cap) & LoadImageW >128 MiB BMP
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <mmreg.h>
#include <mmsystem.h>
#include <xaudio2.h>
#include <xapo.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "thread_wakes.h"

static int g_fail;
static int g_checks;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fail++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu)\n", GetLastError()); \
        fflush(stdout); \
    } \
} while (0)
#define NEED(c, ...) do { int ok_ = !!(c); CHECK(ok_, __VA_ARGS__); if (!ok_) return; } while (0)

typedef HRESULT (WINAPI *XAudio2Create_fn)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
static XAudio2Create_fn pXAudio2Create;

/* ================================================================
 * H18C-1: GetRawInputBuffer non-8B HID reports, padding, no cap
 * ================================================================ */
static const char *g_hid_dir;

static const char *hid_host(const char *name)
{
    static char p[MAX_PATH];
    snprintf(p, sizeof p, "Z:%s%s", g_hid_dir, name);
    for (char *q = p; *q; q++) if (*q == '/') *q = '\\';
    return p;
}

static void hid_cmd(const char *fmt, ...)
{
    char line[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof line - 3, fmt, ap);
    va_end(ap);
    strcpy(line + n, " .");
    HANDLE f = CreateFileA(hid_host("/cmd"), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w = 0;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, line, (DWORD)strlen(line), &w, NULL), "%s", line);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    for (int t = 0; t < 3000 && GetFileAttributesA(hid_host("/cmd")) != INVALID_FILE_ATTRIBUTES; t++) Sleep(1);
}

static int hid_conns(int pad)
{
    char b[16] = "";
    DWORD got = 0;
    hid_cmd("conns %d", pad);
    HANDLE f = CreateFileA(hid_host("/got"), GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) { ReadFile(f, b, sizeof b - 1, &got, NULL); CloseHandle(f); }
    return atoi(b);
}

static BOOL hid_conns_become(int pad, int want)
{
    for (int t = 0; t < 300; t++) {
        if (hid_conns(pad) == want) return TRUE;
        Sleep(5);
    }
    return FALSE;
}

static BOOL hid_reader_idle(void)
{
    static struct thread_wakes a[256], b[256];
    for (int t = 0; t < 400; t++) {
        int na = thread_wakes_now(a, 256), still = 0;
        Sleep(10);
        int nb = thread_wakes_now(b, 256);
        for (int i = 0; i < na; i++)
            for (int j = 0; j < nb; j++)
                if (!strcmp(a[i].name, "tt-rawpads") && a[i].tid == b[j].tid)
                    still = (a[i].n == b[j].n && b[j].state == 'S');
        if (still) return TRUE;
    }
    return FALSE;
}

static BOOL wait_rib_first_size(UINT want)
{
    for (int t = 0; t < 400; t++) {
        UINT z = 0;
        if (GetRawInputBuffer(NULL, &z, sizeof(RAWINPUTHEADER)) == 0 && z == want)
            return TRUE;
        Sleep(5);
    }
    return FALSE;
}

static LRESULT CALLBACK raw_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcA(h, m, w, l);
}

static void test_h18c1_rawinput(const char *dir)
{
    g_hid_dir = dir;
    WNDCLASSA wc = { 0, raw_wndproc, 0, 0, GetModuleHandleA(NULL), NULL, NULL, NULL, NULL, "h18raw" };
    RegisterClassA(&wc);
    HWND w = CreateWindowExA(0, "h18raw", "h18", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    NEED(w != NULL, "CreateWindowExA");

    /* Wait for all 3 fake HID pads (DualSense BT 78B, Switch Pro 49B, 512B pad) */
    int found_hid = 0;
    for (int t = 0; t < 400; t++) {
        RAWINPUTDEVICELIST list[32];
        UINT n = 32;
        n = GetRawInputDeviceList(list, &n, sizeof *list);
        found_hid = 0;
        for (UINT i = 0; i < n && n != (UINT)-1; i++)
            if (list[i].dwType == RIM_TYPEHID) found_hid++;
        if (found_hid >= 3) break;
        Sleep(5);
    }
    NEED(found_hid >= 3, "expected 3 fake HID pads, got %d", found_hid);

    RAWINPUTDEVICE rid = { 1, 5, RIDEV_INPUTSINK, w };
    NEED(RegisterRawInputDevices(&rid, 1, sizeof rid), "RegisterRawInputDevices");
    NEED(hid_conns_become(1, 1) && hid_conns_become(2, 1) && hid_conns_become(3, 1), "hidraw reader connected");

    const UINT hs = sizeof(RAWINPUTHEADER);
    static _Alignas(8) BYTE buf[1024];

    /* 1. DualSense BT 78-byte report -> 64-bit block size = 24 + 8 + 78 = 110 (not 8B-aligned!)
     *    With sz = 111 (bsize + 1), old code had room = 111 & ~7 = 104 < 110 -> count=0, next=110,
     *    max <= next (111 <= 110) false -> returned 0 with NO error and starved forever! */
    hid_cmd("send 1 31 11");
    hid_cmd("send 1 31 22");
    NEED(wait_rib_first_size(110) && hid_reader_idle(), "DualSense BT 110B report queued");

    UINT sz = 111;
    memset(buf, 0x55, sizeof buf);
    SetLastError(0);
    UINT n = GetRawInputBuffer((RAWINPUT *)buf, &sz, hs);
    CHECK(n == 1 && *(DWORD *)buf == RIM_TYPEHID && *(DWORD *)(buf + 4) == 110 &&
          *(DWORD *)(buf + 24) == 78 && *(DWORD *)(buf + 28) == 1 &&
          buf[32] == 0x31 && buf[33] == 0x11 && buf[32 + 77] == 0x11 && buf[110] == 0x55,
          "DualSense BT sz=111 starved/corrupt: n=%u sz=%u type=%lu dwSize=%lu b0=%02x b1=%02x guard=%02x",
          n, sz, (unsigned long)*(DWORD *)buf, (unsigned long)*(DWORD *)(buf + 4), buf[32], buf[33], buf[110]);

    /* Too small (109 < 110) must fail with ERROR_INSUFFICIENT_BUFFER and report 110, leaving report 2 queued */
    sz = 109;
    SetLastError(0);
    n = GetRawInputBuffer((RAWINPUT *)buf, &sz, hs);
    CHECK(n == (UINT)-1 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz == 110,
          "DualSense BT sz=109: n=%u sz=%u", n, sz);

    /* Read second DualSense BT report with sz = 111 */
    sz = 111;
    memset(buf, 0x55, sizeof buf);
    n = GetRawInputBuffer((RAWINPUT *)buf, &sz, hs);
    CHECK(n == 1 && buf[32] == 0x31 && buf[33] == 0x22 && buf[32 + 77] == 0x22,
          "DualSense BT #2 sz=111: n=%u b1=%02x", n, buf[33]);

    /* 2. Switch Pro 49-byte report -> bsize = 24 + 8 + 49 = 81 (7 trailing alignment padding bytes!)
     *    First dirty rib_buf with 0xAA bytes via DualSense reports so stale heap leak is detectable. */
    hid_cmd("send 1 31 aa");
    hid_cmd("send 1 31 aa");
    NEED(wait_rib_first_size(110) && hid_reader_idle(), "dirty rib_buf queued");
    sz = sizeof buf;
    n = GetRawInputBuffer((RAWINPUT *)buf, &sz, hs);
    CHECK(n == 2, "drain dirty reports: n=%u", n);

    /* Send 2 Switch Pro reports (49B each -> bsize=81) */
    hid_cmd("send 2 30 33");
    hid_cmd("send 2 30 44");
    NEED(wait_rib_first_size(81) && hid_reader_idle(), "Switch Pro 81B queued");

    /* Single read with sz = 82 (82 & ~7 = 80 < 81 -> starved on old code!) */
    sz = 82;
    memset(buf, 0x55, sizeof buf);
    n = GetRawInputBuffer((RAWINPUT *)buf, &sz, hs);
    CHECK(n == 1 && *(DWORD *)(buf + 4) == 81 && *(DWORD *)(buf + 24) == 49 &&
          buf[32] == 0x30 && buf[33] == 0x33 && buf[32 + 48] == 0x33 && buf[81] == 0x55,
          "Switch Pro sz=82: n=%u dwSize=%lu b1=%02x", n, (unsigned long)*(DWORD *)(buf + 4), buf[33]);

    /* Queue one more Switch Pro report so 2 are read in one batch (offset 0 and offset 88) */
    hid_cmd("send 2 30 55");
    NEED(hid_reader_idle(), "Switch Pro #3 idle");
    sz = sizeof buf;
    memset(buf, 0xcc, sizeof buf);
    n = GetRawInputBuffer((RAWINPUT *)buf, &sz, hs);
    int pad_nonzero = 0;
    for (int i = 81; i < 88; i++) if (buf[i] != 0) pad_nonzero++;
    CHECK(n == 2 && *(DWORD *)(buf + 4) == 81 && buf[33] == 0x44 &&
          *(DWORD *)(buf + 88 + 4) == 81 && buf[88 + 33] == 0x55 && pad_nonzero == 0,
          "Switch Pro batch+padding: n=%u b0=%02x b1=%02x pad_nonzero=%d", n, buf[33], buf[88 + 33], pad_nonzero);

    /* 3. Uncapped batch > QINPUT_MAX * 48 (480,000 bytes): 1000 x 512B HID reports (bsize=544 -> 544,000 bytes) */
    const UINT BATCH = 1000;
    const UINT BIG_BSIZE = 24 + 8 + 512; /* 544, already 8B-aligned */
    hid_cmd("burst 3 %u", BATCH);
    NEED(wait_rib_first_size(BIG_BSIZE) && hid_reader_idle(), "1000x512B HID burst queued");
    UINT big_cap = 1024 * 1024;
    BYTE *big = (BYTE *)VirtualAlloc(NULL, big_cap, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    NEED(big != NULL, "VirtualAlloc 1MiB");
    sz = big_cap;
    n = GetRawInputBuffer((RAWINPUT *)big, &sz, hs);
    CHECK(n == BATCH, "uncapped HID batch: got %u want %u (old QINPUT_MAX*48 cap gave 882)", n, BATCH);
    if (n == BATCH) {
        BYTE *last = big + (size_t)(BATCH - 1) * BIG_BSIZE;
        CHECK(*(DWORD *)big == RIM_TYPEHID && *(DWORD *)(big + 4) == BIG_BSIZE && big[32] == 0x01 && big[33] == 0x00 &&
              *(DWORD *)last == RIM_TYPEHID && *(DWORD *)(last + 4) == BIG_BSIZE && last[32] == 0x01 && last[33] == (BYTE)((BATCH - 1) & 0xFF),
              "batch endpoints mismatch");
    }
    VirtualFree(big, 0, MEM_RELEASE);

    rid.dwFlags = RIDEV_REMOVE;
    rid.hwndTarget = NULL;
    RegisterRawInputDevices(&rid, 1, sizeof rid);
    DestroyWindow(w);
}

/* ================================================================
 * H18C-2: OP_FX_PARAMS UnwindUndo at_end=false (ExitThread in SetParameters)
 * ================================================================ */
typedef struct ExitXapo {
    IXAPO x;
    IXAPOParameters p;
    volatile LONG refs;
    volatile LONG exit_in_setparams;
    HANDLE entered;
} ExitXapo;

#define EX_FROM_P(tp) ((ExitXapo *)((char *)(tp) - offsetof(ExitXapo, p)))

static HRESULT WINAPI ex_qi(IXAPO *t, REFIID iid, void **out)
{
    ExitXapo *ex = (ExitXapo *)t;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IXAPO)) {
        InterlockedIncrement(&ex->refs); *out = &ex->x; return S_OK;
    }
    if (IsEqualIID(iid, &IID_IXAPOParameters)) {
        InterlockedIncrement(&ex->refs); *out = &ex->p; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ex_addref(IXAPO *t) { return (ULONG)InterlockedIncrement(&((ExitXapo *)t)->refs); }
static ULONG WINAPI ex_release(IXAPO *t) { return (ULONG)InterlockedDecrement(&((ExitXapo *)t)->refs); }
static HRESULT WINAPI ex_props(IXAPO *t, XAPO_REGISTRATION_PROPERTIES **pp)
{
    (void)t;
    *pp = (XAPO_REGISTRATION_PROPERTIES *)CoTaskMemAlloc(sizeof(**pp));
    if (!*pp) return E_OUTOFMEMORY;
    memset(*pp, 0, sizeof(**pp));
    (*pp)->Flags = XAPO_FLAG_CHANNELS_MUST_MATCH | XAPO_FLAG_INPLACE_SUPPORTED;
    (*pp)->MinInputBufferCount = (*pp)->MaxInputBufferCount = 1;
    (*pp)->MinOutputBufferCount = (*pp)->MaxOutputBufferCount = 1;
    return S_OK;
}
static HRESULT WINAPI ex_fmt(IXAPO *t, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **c)
{ (void)t; (void)a; (void)b; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI ex_init(IXAPO *t, const void *d, UINT32 n) { (void)t; (void)d; (void)n; return S_OK; }
static void WINAPI ex_reset(IXAPO *t) { (void)t; }
static HRESULT WINAPI ex_lock(IXAPO *t, UINT32 a, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *b,
                              UINT32 c, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *d)
{ (void)t; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static void WINAPI ex_unlock(IXAPO *t) { (void)t; }
static void WINAPI ex_process(IXAPO *t, UINT32 a, const XAPO_PROCESS_BUFFER_PARAMETERS *b,
                              UINT32 c, XAPO_PROCESS_BUFFER_PARAMETERS *d, BOOL e)
{ (void)t; (void)a; (void)b; (void)c; (void)d; (void)e; }
static UINT32 WINAPI ex_in_frames(IXAPO *t, UINT32 n) { (void)t; return n; }
static UINT32 WINAPI ex_out_frames(IXAPO *t, UINT32 n) { (void)t; return n; }

static HRESULT WINAPI exp_qi(IXAPOParameters *t, REFIID iid, void **out) { return ex_qi(&EX_FROM_P(t)->x, iid, out); }
static ULONG WINAPI exp_addref(IXAPOParameters *t) { return ex_addref(&EX_FROM_P(t)->x); }
static ULONG WINAPI exp_release(IXAPOParameters *t) { return ex_release(&EX_FROM_P(t)->x); }
static void WINAPI exp_set(IXAPOParameters *t, const void *data, UINT32 sz)
{
    ExitXapo *ex = EX_FROM_P(t);
    (void)data; (void)sz;
    if (ex->entered) SetEvent(ex->entered);
    if (InterlockedCompareExchange(&ex->exit_in_setparams, 0, 1) == 1)
        ExitThread(0x42);
}
static void WINAPI exp_get(IXAPOParameters *t, void *data, UINT32 sz) { (void)t; if (data && sz) memset(data, 0, sz); }

static IXAPOVtbl g_ex_vtbl = { ex_qi, ex_addref, ex_release, ex_props, ex_fmt, ex_fmt, ex_init, ex_reset, ex_lock, ex_unlock, ex_process, ex_in_frames, ex_out_frames };
static IXAPOParametersVtbl g_exp_vtbl = { exp_qi, exp_addref, exp_release, exp_set, exp_get };

typedef struct { IXAudio2 *xa; IXAudio2SourceVoice *sv; } CommitArg;
static DWORD WINAPI commit_fx_thread(void *p)
{
    CommitArg *a = (CommitArg *)p;
    DWORD param = 0x12345678;
    IXAudio2SourceVoice_SetEffectParameters(a->sv, 0, &param, sizeof param, 1);
    IXAudio2_CommitChanges(a->xa, 1);
    return 0;
}

static void test_h18c2_fx_params_exit(void)
{
    IXAudio2 *xa = NULL;
    NEED(pXAudio2Create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa, "XAudio2Create H18C-2");
    IXAudio2MasteringVoice *mv = NULL;
    NEED(IXAudio2_CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK && mv, "CreateMasteringVoice");

    ExitXapo ex = { { &g_ex_vtbl }, { &g_exp_vtbl }, 1, 1, CreateEventA(NULL, TRUE, FALSE, NULL) };
    XAUDIO2_EFFECT_DESCRIPTOR desc = { (IUnknown *)&ex.x, TRUE, 2 };
    XAUDIO2_EFFECT_CHAIN chain = { 1, &desc };
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
    IXAudio2SourceVoice *sv = NULL;
    NEED(IXAudio2_CreateSourceVoice(xa, &sv, &wf, 0, 2.0f, NULL, NULL, &chain) == S_OK && sv, "CreateSourceVoice with ExitXapo");

    CommitArg arg = { xa, sv };
    HANDLE th = CreateThread(NULL, 0, commit_fx_thread, &arg, 0, NULL);
    NEED(th != NULL, "CreateThread commit_fx_thread");
    DWORD wr = WaitForSingleObject(th, 3000);
    DWORD ec = 0;
    GetExitCodeThread(th, &ec);
    CloseHandle(th);
    CHECK(wr == WAIT_OBJECT_0 && ec == 0x42 && WaitForSingleObject(ex.entered, 0) == WAIT_OBJECT_0,
          "OP_FX_PARAMS ExitThread: wr=%lu ec=%#lx", wr, ec);

    /* Engine lock & heap must remain completely healthy afterwards */
    DWORD param = 0x99;
    CHECK(IXAudio2SourceVoice_SetEffectParameters(sv, 0, &param, sizeof param, 0) == S_OK, "post-exit SetEffectParameters");
    IXAudio2SourceVoice_DestroyVoice(sv);
    IXAudio2MasteringVoice_DestroyVoice(mv);
    IXAudio2_Release(xa);
    CloseHandle(ex.entered);
}

/* ================================================================
 * H18C-3: Engine::wait_idle must not hang when engine thread exits
 * ================================================================ */
typedef struct ExitEngCb {
    IXAudio2EngineCallback cb;
    HANDLE in_cb;
    HANDLE go_exit;
    volatile LONG armed;
} ExitEngCb;

static void WINAPI ecb_start(IXAudio2EngineCallback *t)
{
    ExitEngCb *c = (ExitEngCb *)t;
    if (InterlockedCompareExchange(&c->armed, 0, 1) == 1) {
        SetEvent(c->in_cb);
        WaitForSingleObject(c->go_exit, 5000);
        ExitThread(0);
    }
}
static void WINAPI ecb_end(IXAudio2EngineCallback *t) { (void)t; }
static void WINAPI ecb_err(IXAudio2EngineCallback *t, HRESULT hr) { (void)t; (void)hr; }
static IXAudio2EngineCallbackVtbl g_ecb_vtbl = { ecb_start, ecb_end, ecb_err };

typedef struct { IXAudio2 *xa; IXAudio2EngineCallback *cb; } UnregArg;
static DWORD WINAPI unreg_thread(void *p)
{
    UnregArg *a = (UnregArg *)p;
    IXAudio2_UnregisterForCallbacks(a->xa, a->cb);
    return 0x11;
}

typedef struct ExitVoiceCb {
    IXAudio2VoiceCallback cb;
    HANDLE in_cb;
    HANDLE go_exit;
    volatile LONG armed;
} ExitVoiceCb;

static void WINAPI vcb_pass_start(IXAudio2VoiceCallback *t, UINT32 req)
{
    ExitVoiceCb *c = (ExitVoiceCb *)t;
    (void)req;
    if (InterlockedCompareExchange(&c->armed, 0, 1) == 1) {
        SetEvent(c->in_cb);
        WaitForSingleObject(c->go_exit, 5000);
        ExitThread(0);
    }
}
static void WINAPI vcb_pass_end(IXAudio2VoiceCallback *t) { (void)t; }
static void WINAPI vcb_stream_end(IXAudio2VoiceCallback *t) { (void)t; }
static void WINAPI vcb_buf_start(IXAudio2VoiceCallback *t, void *ctx) { (void)t; (void)ctx; }
static void WINAPI vcb_buf_end(IXAudio2VoiceCallback *t, void *ctx) { (void)t; (void)ctx; }
static void WINAPI vcb_loop_end(IXAudio2VoiceCallback *t, void *ctx) { (void)t; (void)ctx; }
static void WINAPI vcb_err(IXAudio2VoiceCallback *t, void *ctx, HRESULT hr) { (void)t; (void)ctx; (void)hr; }
static IXAudio2VoiceCallbackVtbl g_vcb_vtbl = {
    vcb_pass_start, vcb_pass_end, vcb_stream_end, vcb_buf_start, vcb_buf_end, vcb_loop_end, vcb_err
};

static DWORD WINAPI destroy_voice_thread(void *p)
{
    IXAudio2SourceVoice_DestroyVoice((IXAudio2SourceVoice *)p);
    return 0x22;
}

static void test_h18c3_wait_idle_exit(void)
{
    /* Case A: UnregisterForCallbacks parked in wait_idle while engine thread exits in OnProcessingPassStart */
    {
        IXAudio2 *xa = NULL;
        NEED(pXAudio2Create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa, "XAudio2Create H18C-3A");
        ExitEngCb ecb = { { &g_ecb_vtbl }, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), 1 };
        NEED(IXAudio2_RegisterForCallbacks(xa, &ecb.cb) == S_OK, "RegisterForCallbacks");
        IXAudio2MasteringVoice *mv = NULL;
        NEED(IXAudio2_CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK && mv, "CreateMasteringVoice");

        DWORD w1 = WaitForSingleObject(ecb.in_cb, 3000);
        CHECK(w1 == WAIT_OBJECT_0, "engine entered OnProcessingPassStart: wr=%lu", w1);
        if (w1 == WAIT_OBJECT_0) {
            UnregArg arg = { xa, &ecb.cb };
            HANDLE waiter = CreateThread(NULL, 0, unreg_thread, &arg, 0, NULL);
            NEED(waiter != NULL, "CreateThread unreg_thread");
            Sleep(40); /* ensure waiter is parked inside Engine::wait_idle */
            SetEvent(ecb.go_exit);
            DWORD w2 = WaitForSingleObject(waiter, 2000);
            DWORD ec = 0;
            GetExitCodeThread(waiter, &ec);
            CHECK(w2 == WAIT_OBJECT_0 && ec == 0x11, "wait_idle hung after engine ExitThread in engine cb: wr=%lu ec=%#lx", w2, ec);
            if (w2 != WAIT_OBJECT_0) TerminateThread(waiter, 1);
            CloseHandle(waiter);
        } else {
            SetEvent(ecb.go_exit);
        }
        IXAudio2MasteringVoice_DestroyVoice(mv);
        IXAudio2_Release(xa);
        CloseHandle(ecb.in_cb);
        CloseHandle(ecb.go_exit);
    }

    /* Case B: DestroyVoice parked in wait_idle while engine thread exits in OnVoiceProcessingPassStart */
    {
        IXAudio2 *xa = NULL;
        NEED(pXAudio2Create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa, "XAudio2Create H18C-3B");
        IXAudio2MasteringVoice *mv = NULL;
        NEED(IXAudio2_CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK && mv, "CreateMasteringVoice");
        ExitVoiceCb vcb = { { &g_vcb_vtbl }, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), 1 };
        WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
        IXAudio2SourceVoice *sv = NULL;
        NEED(IXAudio2_CreateSourceVoice(xa, &sv, &wf, 0, 2.0f, &vcb.cb, NULL, NULL) == S_OK && sv, "CreateSourceVoice");
        NEED(IXAudio2SourceVoice_Start(sv, 0, 0) == S_OK, "Start");

        DWORD w1 = WaitForSingleObject(vcb.in_cb, 3000);
        CHECK(w1 == WAIT_OBJECT_0, "engine entered OnVoiceProcessingPassStart: wr=%lu", w1);
        if (w1 == WAIT_OBJECT_0) {
            HANDLE waiter = CreateThread(NULL, 0, destroy_voice_thread, sv, 0, NULL);
            NEED(waiter != NULL, "CreateThread destroy_voice_thread");
            Sleep(40); /* ensure waiter is parked inside Engine::wait_idle */
            SetEvent(vcb.go_exit);
            DWORD w2 = WaitForSingleObject(waiter, 2000);
            DWORD ec = 0;
            GetExitCodeThread(waiter, &ec);
            CHECK(w2 == WAIT_OBJECT_0 && ec == 0x22, "DestroyVoice wait_idle hung after engine ExitThread in voice cb: wr=%lu ec=%#lx", w2, ec);
            if (w2 != WAIT_OBJECT_0) TerminateThread(waiter, 1);
            CloseHandle(waiter);
        } else {
            SetEvent(vcb.go_exit);
            IXAudio2SourceVoice_DestroyVoice(sv);
        }
        IXAudio2MasteringVoice_DestroyVoice(mv);
        IXAudio2_Release(xa);
        CloseHandle(vcb.in_cb);
        CloseHandle(vcb.go_exit);
    }
}

/* ================================================================
 * H18C-4: set_sends off-lock fault-safe snapshot (no TOCTOU crash)
 * ================================================================ */
typedef struct {
    void *page;
    volatile LONG stop;
} FlipArg;

static DWORD WINAPI protect_flipper(void *p)
{
    FlipArg *a = (FlipArg *)p;
    DWORD old = 0;
    int toggle = 0;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        VirtualProtect(a->page, 4096, (toggle++ & 1) ? PAGE_NOACCESS : PAGE_READWRITE, &old);
    }
    VirtualProtect(a->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

static void test_h18c4_set_sends(void)
{
    IXAudio2 *xa = NULL;
    NEED(pXAudio2Create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa, "XAudio2Create H18C-4");
    IXAudio2MasteringVoice *mv = NULL;
    NEED(IXAudio2_CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK && mv, "CreateMasteringVoice");

    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
    IXAudio2SourceVoice *sv = NULL;
    NEED(IXAudio2_CreateSourceVoice(xa, &sv, &wf, 0, 2.0f, NULL, NULL, NULL) == S_OK && sv, "CreateSourceVoice");

    /* 1. Invalid / unmapped pointers must cleanly return XAUDIO2_E_INVALID_CALL */
    XAUDIO2_VOICE_SENDS bad_arr = { 1, (XAUDIO2_SEND_DESCRIPTOR *)(uintptr_t)0x10 };
    XAUDIO2_VOICE_SENDS huge_bad = { 0x10000000u, (XAUDIO2_SEND_DESCRIPTOR *)(uintptr_t)0x10 };
    CHECK(IXAudio2SourceVoice_SetOutputVoices(sv, (const XAUDIO2_VOICE_SENDS *)(uintptr_t)0x10) == XAUDIO2_E_INVALID_CALL, "bad sends ptr");
    CHECK(IXAudio2SourceVoice_SetOutputVoices(sv, &bad_arr) == XAUDIO2_E_INVALID_CALL, "bad pSends ptr");
    CHECK(IXAudio2SourceVoice_SetOutputVoices(sv, &huge_bad) == XAUDIO2_E_INVALID_CALL, "huge SendCount with bad pSends");

    IXAudio2SubmixVoice *sub_bad = (IXAudio2SubmixVoice *)(uintptr_t)0x1234;
    CHECK(IXAudio2_CreateSubmixVoice(xa, &sub_bad, 2, 48000, 0, 0, &bad_arr, NULL) == XAUDIO2_E_INVALID_CALL && sub_bad == NULL,
          "CreateSubmixVoice bad pSends");

    /* 2. Heap fallback path (> 8 sends): 12 submix voices */
    IXAudio2SubmixVoice *subs[12] = { 0 };
    XAUDIO2_SEND_DESCRIPTOR descs[12];
    int sub_ok = 1;
    for (int i = 0; i < 12; i++) {
        if (IXAudio2_CreateSubmixVoice(xa, &subs[i], 2, 48000, 0, 1, NULL, NULL) != S_OK || !subs[i]) { sub_ok = 0; break; }
        descs[i].Flags = 0;
        descs[i].pOutputVoice = (IXAudio2Voice *)subs[i];
    }
    CHECK(sub_ok, "create 12 submix voices");
    if (sub_ok) {
        XAUDIO2_VOICE_SENDS many = { 12, descs };
        CHECK(IXAudio2SourceVoice_SetOutputVoices(sv, &many) == S_OK, "SetOutputVoices 12 sends (heap path)");
        CHECK(IXAudio2SourceVoice_SetOutputVoices(sv, NULL) == S_OK, "restore default send");
    }
    for (int i = 0; i < 12; i++) if (subs[i]) IXAudio2SubmixVoice_DestroyVoice(subs[i]);

    /* 3. Concurrent VirtualProtect race on sends + pSends (old code faulted under Engine::lock -> fatal abort!) */
    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    NEED(pg != NULL, "VirtualAlloc race page");
    XAUDIO2_VOICE_SENDS *rs = (XAUDIO2_VOICE_SENDS *)pg;
    XAUDIO2_SEND_DESCRIPTOR *rd = (XAUDIO2_SEND_DESCRIPTOR *)(pg + 4096);
    rd[0].Flags = 0;
    rd[0].pOutputVoice = (IXAudio2Voice *)mv;
    rs->SendCount = 1;
    rs->pSends = rd;

    FlipArg fa = { pg + 4096, 0 };
    HANDLE flipper = CreateThread(NULL, 0, protect_flipper, &fa, 0, NULL);
    NEED(flipper != NULL, "CreateThread protect_flipper");
    DWORD t0 = GetTickCount();
    int bad_hr = 0, iters = 0;
    while (GetTickCount() - t0 < 150) {
        HRESULT hr = IXAudio2SourceVoice_SetOutputVoices(sv, rs);
        if (hr != S_OK && hr != XAUDIO2_E_INVALID_CALL) bad_hr++;
        iters++;
    }
    InterlockedExchange(&fa.stop, 1);
    WaitForSingleObject(flipper, 2000);
    CloseHandle(flipper);
    CHECK(bad_hr == 0 && iters > 0, "TOCTOU pSends race: bad_hr=%d iters=%d", bad_hr, iters);

    /* Also race the XAUDIO2_VOICE_SENDS header page itself */
    fa.page = pg;
    fa.stop = 0;
    flipper = CreateThread(NULL, 0, protect_flipper, &fa, 0, NULL);
    NEED(flipper != NULL, "CreateThread protect_flipper header");
    t0 = GetTickCount();
    bad_hr = 0; iters = 0;
    while (GetTickCount() - t0 < 150) {
        HRESULT hr = IXAudio2SourceVoice_SetOutputVoices(sv, rs);
        if (hr != S_OK && hr != XAUDIO2_E_INVALID_CALL) bad_hr++;
        iters++;
    }
    InterlockedExchange(&fa.stop, 1);
    WaitForSingleObject(flipper, 2000);
    CloseHandle(flipper);
    CHECK(bad_hr == 0 && iters > 0, "TOCTOU sends-hdr race: bad_hr=%d iters=%d", bad_hr, iters);

    VirtualFree(pg, 0, MEM_RELEASE);
    IXAudio2SourceVoice_DestroyVoice(sv);
    IXAudio2MasteringVoice_DestroyVoice(mv);
    IXAudio2_Release(xa);
}

/* ================================================================
 * H18C-8: Remove artificial caps MAX_LONG_MSG (16 MiB) & MAX_BMP_BYTES (128 MiB)
 * ================================================================ */
static void test_h18c8_midi_and_bmp_caps(void)
{
    /* 1. WinMM MIDI > 16 MiB SysEx (17 MiB) */
    SetEnvironmentVariableA("TITANIA_VIRTUAL_MIDI", "1");
    const DWORD BIG_MIDI = (16u << 20) + 64u;
    BYTE *mbuf = (BYTE *)VirtualAlloc(NULL, BIG_MIDI, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    NEED(mbuf != NULL, "VirtualAlloc 16MiB+64 MIDI");
    mbuf[0] = 0xF0;
    mbuf[BIG_MIDI - 1] = 0xF7;

    HMIDIOUT mo = NULL;
    UINT nout = midiOutGetNumDevs();
    CHECK(nout >= 1 && midiOutOpen(&mo, nout - 1, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR, "midiOutOpen nout=%u", nout);
    if (mo) {
        MIDIHDR hdr;
        memset(&hdr, 0, sizeof hdr);
        hdr.lpData = (LPSTR)mbuf;
        hdr.dwBufferLength = BIG_MIDI;
        MMRESULT r1 = midiOutPrepareHeader(mo, &hdr, sizeof hdr);
        CHECK(r1 == MMSYSERR_NOERROR, "midiOutPrepareHeader >16MiB: %u", r1);
        if (r1 == MMSYSERR_NOERROR) {
            MMRESULT r2 = midiOutLongMsg(mo, &hdr, sizeof hdr);
            CHECK(r2 == MMSYSERR_NOERROR, "midiOutLongMsg >16MiB: %u", r2);
            MMRESULT r3 = midiOutUnprepareHeader(mo, &hdr, sizeof hdr);
            CHECK(r3 == MMSYSERR_NOERROR, "midiOutUnprepareHeader >16MiB: %u", r3);
        }
        midiOutClose(mo);
    }

    HMIDIIN mi = NULL;
    UINT nin = midiInGetNumDevs();
    CHECK(nin >= 1 && midiInOpen(&mi, 0, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR, "midiInOpen nin=%u", nin);
    if (mi) {
        MIDIHDR ihdr;
        memset(&ihdr, 0, sizeof ihdr);
        ihdr.lpData = (LPSTR)mbuf;
        ihdr.dwBufferLength = BIG_MIDI;
        MMRESULT r1 = midiInPrepareHeader(mi, &ihdr, sizeof ihdr);
        CHECK(r1 == MMSYSERR_NOERROR, "midiInPrepareHeader >16MiB: %u", r1);
        if (r1 == MMSYSERR_NOERROR) {
            MMRESULT r2 = midiInAddBuffer(mi, &ihdr, sizeof ihdr);
            CHECK(r2 == MMSYSERR_NOERROR, "midiInAddBuffer >16MiB: %u", r2);
            midiInReset(mi);
            MMRESULT r3 = midiInUnprepareHeader(mi, &ihdr, sizeof ihdr);
            CHECK(r3 == MMSYSERR_NOERROR, "midiInUnprepareHeader >16MiB: %u", r3);
        }
        midiInClose(mi);
    }

    /* Documented Win32 64 KiB stream buffer cap must remain enforced */
    HMIDISTRM ms = NULL;
    UINT dev = MIDI_MAPPER;
    if (midiStreamOpen(&ms, &dev, 1, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR && ms) {
        MIDIHDR shdr;
        memset(&shdr, 0, sizeof shdr);
        shdr.lpData = (LPSTR)mbuf;
        shdr.dwBufferLength = 0x10001u;
        MMRESULT rs = midiOutPrepareHeader((HMIDIOUT)ms, &shdr, sizeof shdr);
        CHECK(rs == MMSYSERR_INVALPARAM, "midiStream 64KiB+1 must stay MMSYSERR_INVALPARAM: %u", rs);
        midiStreamClose(ms);
    }
    VirtualFree(mbuf, 0, MEM_RELEASE);

    /* 2. LoadImageW(LR_LOADFROMFILE) > 128 MiB BMP (sparse 128 MiB + 64B file, valid 1x1 32bpp DIB) */
    WCHAR tdir[MAX_PATH], path[MAX_PATH];
    NEED(GetTempPathW(MAX_PATH, tdir) > 0 && GetTempFileNameW(tdir, L"h18", 0, path) != 0, "GetTempFileNameW");
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    NEED(f != INVALID_HANDLE_VALUE, "CreateFileW big bmp");

    const DWORD BIG_BMP = (128u * 1024u * 1024u) + 64u;
#pragma pack(push, 1)
    struct {
        BITMAPFILEHEADER bfh;
        BITMAPINFOHEADER bih;
        DWORD pixel;
    } bmp;
#pragma pack(pop)
    memset(&bmp, 0, sizeof bmp);
    bmp.bfh.bfType = 0x4D42; /* "BM" */
    bmp.bfh.bfSize = BIG_BMP;
    bmp.bfh.bfOffBits = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER);
    bmp.bih.biSize = sizeof(BITMAPINFOHEADER);
    bmp.bih.biWidth = 1;
    bmp.bih.biHeight = 1;
    bmp.bih.biPlanes = 1;
    bmp.bih.biBitCount = 32;
    bmp.bih.biCompression = BI_RGB;
    bmp.bih.biSizeImage = 4;
    bmp.pixel = 0x00112233u;

    DWORD bw = 0;
    LARGE_INTEGER li;
    li.QuadPart = (LONGLONG)BIG_BMP;
    CHECK(WriteFile(f, &bmp, sizeof bmp, &bw, NULL) && bw == sizeof bmp &&
          SetFilePointerEx(f, li, NULL, FILE_BEGIN) && SetEndOfFile(f), "write >128MiB sparse bmp");
    CloseHandle(f);

    HBITMAP hb = (HBITMAP)LoadImageW(NULL, path, IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE | LR_CREATEDIBSECTION);
    CHECK(hb != NULL, "LoadImageW >128MiB BMP failed");
    if (hb) {
        BITMAP bm;
        memset(&bm, 0, sizeof bm);
        CHECK(GetObjectW(hb, sizeof bm, &bm) == sizeof bm && bm.bmWidth == 1 && bm.bmHeight == 1,
              "GetObjectW >128MiB BMP: w=%ld h=%ld", bm.bmWidth, bm.bmHeight);
        DeleteObject(hb);
    }
    DeleteFileW(path);
}

int main(int argc, char **argv)
{
    HMODULE xa_mod = LoadLibraryA("xaudio2_9.dll");
    if (!xa_mod) { printf("FAIL: LoadLibrary xaudio2_9.dll\n"); return 1; }
    pXAudio2Create = (XAudio2Create_fn)GetProcAddress(xa_mod, "XAudio2Create");
    if (!pXAudio2Create) { printf("FAIL: GetProcAddress XAudio2Create\n"); return 1; }

    if (argc >= 3 && !strcmp(argv[1], "hid"))
        test_h18c1_rawinput(argv[2]);

    test_h18c2_fx_params_exit();
    test_h18c3_wait_idle_exit();
    test_h18c8_midi_and_bmp_caps();
    test_h18c4_set_sends();

    if (g_fail) {
        printf("FAIL: %d/%d checks failed\n", g_fail, g_checks);
        return 1;
    }
    printf("TEST_H18_INPXA_1440 OK (%d checks)\n", g_checks);
    return 0;
}
