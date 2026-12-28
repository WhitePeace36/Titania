/* Bug Hunt 24 — Recent Diff Audit fixes regression test:
 * 1. kernel32 HeapCreateTagsW > 256-WCHAR prefix / !prefix / tag names (no artificial 256 cap)
 * 2. gdiplus GdiplusStartup / GdiplusShutdown dynamic OOM-safe token table (no cap, concurrent, re-init)
 * 3. UnwindUndo at_end=false / tt_unwind_ending SEH unwind + TerminateThread safety across:
 *    - setupapi_inf (SetupCommitFileQueueW)
 *    - winmm_midi (midiInReset / midiOutReset / midiStreamStop / midiOutLongMsg virtual loopback)
 *    - winmm_wave (waveOutReset)
 *    - p2_inst_ext (WIMCopyFile)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

#define EXC_H24 0xE0240001u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;
static DWORD g_seh_code = 0;

static LONG CALLBACK h24_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXC_H24)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid || !InterlockedCompareExchange(&g_seh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    g_seh_code = code;
    InterlockedExchange(&g_seh_armed, 0);
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    g_seh_code = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

/* =========================================================================
 * 1. HeapCreateTagsW > 256-WCHAR tag prefix / inline !prefix / tag names
 * ========================================================================= */
typedef DWORD (WINAPI *pfn_HeapCreateTagsW)(HANDLE, DWORD, LPCWSTR, LPCWSTR);
typedef LPCWSTR (WINAPI *pfn_HeapQueryTagW)(HANDLE, DWORD, WORD, BOOL, LPVOID);

static void test_heap_create_tags_long(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    pfn_HeapCreateTagsW fn_create = (pfn_HeapCreateTagsW)GetProcAddress(k32, "HeapCreateTagsW");
    if (!fn_create && kb) fn_create = (pfn_HeapCreateTagsW)GetProcAddress(kb, "HeapCreateTagsW");
    pfn_HeapQueryTagW fn_query = (pfn_HeapQueryTagW)GetProcAddress(k32, "HeapQueryTagW");
    if (!fn_query && kb) fn_query = (pfn_HeapQueryTagW)GetProcAddress(kb, "HeapQueryTagW");
    CHECK(fn_create != NULL && fn_query != NULL, "HeapCreateTagsW/HeapQueryTagW missing");
    if (!fn_create || !fn_query) return;

    struct { ULONG NumberOfAllocations, NumberOfFrees; SIZE_T BytesAllocated; } ti;
    memset(&ti, 0, sizeof(ti));

    HANDLE heap = HeapCreate(0, 0, 0);
    CHECK(heap != NULL, "HeapCreate failed");
    if (!heap) return;

    /* 1a: >256-WCHAR lpTagPrefix (300 chars) + short tag name */
    WCHAR long_pfx[320];
    for (int i = 0; i < 10; i++) long_pfx[i] = L'P';
    for (int i = 10; i < 300; i++) long_pfx[i] = L'X';
    long_pfx[300] = 0;

    static const WCHAR short_name[] = L"Sub\0";
    SetLastError(0);
    DWORD tag1 = fn_create(heap, 0, long_pfx, short_name);
    DWORD err1 = GetLastError();
    CHECK(tag1 != 0, "HeapCreateTagsW failed for 300-WCHAR prefix: tag=%lu err=%lu", (unsigned long)tag1, (unsigned long)err1);
    if (tag1) {
        LPCWSTR q1 = fn_query(heap, 0, (WORD)(tag1 >> 18), FALSE, &ti);
        CHECK(q1 != NULL, "HeapQueryTagW returned NULL for tag1=0x%lx", (unsigned long)tag1);
        if (q1) {
            CHECK(wcslen(q1) == 24 && wcsncmp(q1, L"PPPPPPPPPPXXXXXXXXXXXXXX", 24) == 0,
                  "tag1 truncated name mismatch: got '%ls'", q1);
        }
    }

    /* 1b: inline !prefix > 256 WCHARs + >256 WCHAR tag name in lpTagNames */
    WCHAR multi[700];
    size_t pos = 0;
    multi[pos++] = L'!';
    for (int i = 0; i < 300; i++) multi[pos++] = L'Q';
    multi[pos++] = 0;
    for (int i = 0; i < 310; i++) multi[pos++] = L'R';
    multi[pos++] = 0;
    multi[pos++] = 0;

    SetLastError(0);
    DWORD tag2 = fn_create(heap, 0, NULL, multi);
    DWORD err2 = GetLastError();
    CHECK(tag2 != 0, "HeapCreateTagsW failed for >256 !prefix + tag: tag=%lu err=%lu", (unsigned long)tag2, (unsigned long)err2);
    if (tag2) {
        LPCWSTR q2 = fn_query(heap, 0, (WORD)(tag2 >> 18), FALSE, &ti);
        CHECK(q2 != NULL && wcslen(q2) == 24 && wcsncmp(q2, L"QQQQQQQQQQQQQQQQQQQQQQQQ", 24) == 0,
              "tag2 mismatch: got '%ls'", q2 ? q2 : L"(null)");
    }

    /* 1c: short prefix + two >256-WCHAR tag entries in multi-sz */
    pos = 0;
    for (int i = 0; i < 10; i++) multi[pos++] = L'A';
    for (int i = 10; i < 320; i++) multi[pos++] = L'B';
    multi[pos++] = 0;
    for (int i = 0; i < 300; i++) multi[pos++] = L'C';
    multi[pos++] = 0;
    multi[pos++] = 0;

    SetLastError(0);
    DWORD tag3 = fn_create(heap, 0, L"PFX_", multi);
    DWORD err3 = GetLastError();
    CHECK(tag3 != 0, "HeapCreateTagsW failed for two >256-WCHAR tags: err=%lu", (unsigned long)err3);
    if (tag3) {
        WORD idx3 = (WORD)(tag3 >> 18);
        LPCWSTR q3a = fn_query(heap, 0, idx3, FALSE, &ti);
        LPCWSTR q3b = fn_query(heap, 0, (WORD)(idx3 + 1), FALSE, &ti);
        CHECK(q3a != NULL && wcscmp(q3a, L"PFX_AAAAAAAAAABBBBBBBBBB") == 0,
              "tag3a mismatch: got '%ls'", q3a ? q3a : L"(null)");
        CHECK(q3b != NULL && wcscmp(q3b, L"PFX_CCCCCCCCCCCCCCCCCCCC") == 0,
              "tag3b mismatch: got '%ls'", q3b ? q3b : L"(null)");
    }

    /* 1d: invalid pointer still returns 0 with ERROR_NOACCESS (998) */
    SetLastError(0);
    DWORD tag_bad = fn_create(heap, 0, (LPCWSTR)(uintptr_t)0x1234, L"Ok\0");
    DWORD err_bad = GetLastError();
    CHECK(tag_bad == 0 && err_bad == ERROR_NOACCESS,
          "bad prefix expected 0/ERROR_NOACCESS, got tag=%lu err=%lu", (unsigned long)tag_bad, (unsigned long)err_bad);

    HeapDestroy(heap);
}

/* =========================================================================
 * 2. GdiplusStartup / GdiplusShutdown dynamic OOM-safe token tracking
 * ========================================================================= */
typedef struct {
    UINT32 GdiplusVersion;
    void *DebugEventCallback;
    BOOL SuppressBackgroundThread;
    BOOL SuppressExternalCodecs;
} GpStartupInput_;
typedef struct {
    void *NotificationHook;
    void *NotificationUnhook;
} GpStartupOutput_;

typedef int (WINAPI *pfn_GdiplusStartup)(ULONG_PTR *, const GpStartupInput_ *, GpStartupOutput_ *);
typedef void (WINAPI *pfn_GdiplusShutdown)(ULONG_PTR);
typedef void *(WINAPI *pfn_GdipAlloc)(SIZE_T);
typedef void (WINAPI *pfn_GdipFree)(void *);

typedef struct {
    pfn_GdiplusStartup startup;
    pfn_GdiplusShutdown shutdown;
    int fails;
} GpThreadCtx;

static DWORD WINAPI gp_stress_thread(LPVOID arg)
{
    GpThreadCtx *ctx = (GpThreadCtx *)arg;
    GpStartupInput_ in = { 1, NULL, FALSE, FALSE };
    for (int i = 0; i < 100; i++) {
        ULONG_PTR tok = 0;
        if (ctx->startup(&tok, &in, NULL) != 0 || tok == 0) {
            ctx->fails++;
            continue;
        }
        ctx->shutdown(tok);
    }
    return 0;
}

static void test_gdiplus_tokens(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibrary(gdiplus.dll) failed: %lu", (unsigned long)GetLastError());
    if (!gp) return;
    pfn_GdiplusStartup fn_start = (pfn_GdiplusStartup)GetProcAddress(gp, "GdiplusStartup");
    pfn_GdiplusShutdown fn_stop = (pfn_GdiplusShutdown)GetProcAddress(gp, "GdiplusShutdown");
    pfn_GdipAlloc fn_alloc = (pfn_GdipAlloc)GetProcAddress(gp, "GdipAlloc");
    pfn_GdipFree fn_free = (pfn_GdipFree)GetProcAddress(gp, "GdipFree");
    CHECK(fn_start && fn_stop && fn_alloc && fn_free, "gdiplus exports missing");
    if (!fn_start || !fn_stop || !fn_alloc || !fn_free) return;

    GpStartupInput_ in = { 1, NULL, FALSE, FALSE };

    /* Not initialized initially */
    CHECK(fn_alloc(16) == NULL, "GdipAlloc succeeded before GdiplusStartup");

    /* 2a: 512 concurrent tokens (exceeds any small fixed array) */
    enum { NTOK = 512 };
    ULONG_PTR toks[NTOK];
    memset(toks, 0, sizeof(toks));
    int ok_cnt = 0;
    for (int i = 0; i < NTOK; i++) {
        int st = fn_start(&toks[i], &in, NULL);
        if (st == 0 && toks[i] != 0) ok_cnt++;
    }
    CHECK(ok_cnt == NTOK, "GdiplusStartup succeeded %d/%d times", ok_cnt, NTOK);

    int dup = 0;
    for (int i = 0; i < NTOK && !dup; i++)
        for (int j = i + 1; j < NTOK; j++)
            if (toks[i] == toks[j]) { dup = 1; break; }
    CHECK(!dup, "duplicate GdiplusStartup tokens detected");

    void *p = fn_alloc(64);
    CHECK(p != NULL, "GdipAlloc failed while initialized");
    if (p) fn_free(p);

    /* 2b: shutdown odd tokens, double-shutdown, bogus tokens */
    for (int i = 1; i < NTOK; i += 2) fn_stop(toks[i]);
    fn_stop(toks[1]); /* double shutdown must be no-op */
    fn_stop(0);
    fn_stop((ULONG_PTR)0xDEAD1234u);

    p = fn_alloc(64);
    CHECK(p != NULL, "GdipAlloc failed while %d tokens still active", NTOK / 2);
    if (p) fn_free(p);

    /* 2c: shutdown remaining even tokens -> fully uninitialized */
    for (int i = 0; i < NTOK; i += 2) fn_stop(toks[i]);
    CHECK(fn_alloc(16) == NULL, "GdipAlloc succeeded after all tokens shut down");

    /* 2d: re-init after freeing empty dynamic buffer */
    ULONG_PTR tok = 0;
    CHECK(fn_start(&tok, &in, NULL) == 0 && tok != 0, "re-init GdiplusStartup failed");
    p = fn_alloc(32);
    CHECK(p != NULL, "GdipAlloc failed after re-init");
    if (p) fn_free(p);
    fn_stop(tok);
    CHECK(fn_alloc(16) == NULL, "GdipAlloc succeeded after re-init shutdown");

    /* 2e: concurrent multi-threaded startup/shutdown */
    HANDLE ths[4];
    GpThreadCtx ctxs[4];
    for (int i = 0; i < 4; i++) {
        ctxs[i].startup = fn_start;
        ctxs[i].shutdown = fn_stop;
        ctxs[i].fails = 0;
        ths[i] = CreateThread(NULL, 0, gp_stress_thread, &ctxs[i], 0, NULL);
    }
    WaitForMultipleObjects(4, ths, TRUE, 10000);
    int total_fails = 0;
    for (int i = 0; i < 4; i++) {
        CloseHandle(ths[i]);
        total_fails += ctxs[i].fails;
    }
    CHECK(total_fails == 0, "concurrent GdiplusStartup/Shutdown had %d failures", total_fails);
    CHECK(fn_alloc(16) == NULL, "GdipAlloc still active after threaded shutdowns");
}

/* =========================================================================
 * 3a. setupapi_inf.cpp: SetupCommitFileQueueW SEH unwind + TerminateThread
 * ========================================================================= */
typedef PVOID (WINAPI *pfn_SetupOpenFileQueue)(void);
typedef BOOL (WINAPI *pfn_SetupCloseFileQueue)(PVOID);
typedef BOOL (WINAPI *pfn_SetupQueueDeleteW)(PVOID, LPCWSTR, LPCWSTR);
typedef UINT (CALLBACK *PSP_FILE_CALLBACK_W_)(PVOID, UINT, UINT_PTR, UINT_PTR);
typedef BOOL (WINAPI *pfn_SetupCommitFileQueueW)(HWND, PVOID, PSP_FILE_CALLBACK_W_, PVOID);

#define SPFILENOTIFY_STARTQUEUE_    0x00000001u
#define SPFILENOTIFY_STARTSUBQUEUE_ 0x00000003u
#define SPFILENOTIFY_STARTDELETE_   0x00000005u
#define FILEOP_SKIP_                2u

typedef struct {
    int mode; /* 1 = throw SEH, 2 = signal & sleep for TerminateThread */
    HANDLE ev_ready;
    int calls;
} SetupCbCtx;

static UINT CALLBACK setup_file_cb(PVOID ctx, UINT notif, UINT_PTR p1, UINT_PTR p2)
{
    SetupCbCtx *c = (SetupCbCtx *)ctx;
    (void)p1; (void)p2;
    c->calls++;
    if (notif == SPFILENOTIFY_STARTQUEUE_ || notif == SPFILENOTIFY_STARTSUBQUEUE_)
        return TRUE;
    if (notif == SPFILENOTIFY_STARTDELETE_) {
        if (c->mode == 1) {
            RaiseException(EXC_H24, 0, 0, NULL);
        } else if (c->mode == 2) {
            SetEvent(c->ev_ready);
            /* Burn tiny malloc/free cycles while waiting to be terminated */
            for (;;) {
                void *m = malloc(128);
                if (m) free(m);
                Sleep(1);
            }
        }
        return FILEOP_SKIP_;
    }
    return 0;
}

typedef struct {
    pfn_SetupCommitFileQueueW fn_commit;
    PVOID queue;
    SetupCbCtx cb_ctx;
} SetupTermArg;

static DWORD WINAPI setup_term_thread(LPVOID arg)
{
    SetupTermArg *a = (SetupTermArg *)arg;
    a->fn_commit(NULL, a->queue, setup_file_cb, &a->cb_ctx);
    return 0;
}

static void test_setupapi_unwind_and_term(void)
{
    HMODULE sa = LoadLibraryA("setupapi.dll");
    CHECK(sa != NULL, "LoadLibrary(setupapi.dll) failed");
    if (!sa) return;
    pfn_SetupOpenFileQueue fn_open = (pfn_SetupOpenFileQueue)GetProcAddress(sa, "SetupOpenFileQueue");
    pfn_SetupCloseFileQueue fn_close = (pfn_SetupCloseFileQueue)GetProcAddress(sa, "SetupCloseFileQueue");
    pfn_SetupQueueDeleteW fn_qdel = (pfn_SetupQueueDeleteW)GetProcAddress(sa, "SetupQueueDeleteW");
    pfn_SetupCommitFileQueueW fn_commit = (pfn_SetupCommitFileQueueW)GetProcAddress(sa, "SetupCommitFileQueueW");
    CHECK(fn_open && fn_close && fn_qdel && fn_commit, "setupapi queue exports missing");
    if (!fn_open || !fn_close || !fn_qdel || !fn_commit) return;

    PVOID q = fn_open();
    CHECK(q != NULL && q != INVALID_HANDLE_VALUE, "SetupOpenFileQueue failed");
    if (!q || q == INVALID_HANDLE_VALUE) return;

    CHECK(fn_qdel(q, L"C:\\Windows\\Temp", L"h24_nonexistent_test.tmp"), "SetupQueueDeleteW failed");

    /* SEH unwind inside SetupCommitFileQueueW */
    SetupCbCtx cb = { 1, NULL, 0 };
    int caught = 0;
    RUN_CATCH(caught, fn_commit(NULL, q, setup_file_cb, &cb));
    CHECK(caught == 1 && g_seh_code == EXC_H24, "SetupCommitFileQueueW SEH unwind not caught");

    /* TerminateThread inside SetupCommitFileQueueW */
    SetupTermArg targ;
    targ.fn_commit = fn_commit;
    targ.queue = q;
    targ.cb_ctx.mode = 2;
    targ.cb_ctx.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    targ.cb_ctx.calls = 0;
    HANDLE th = CreateThread(NULL, 0, setup_term_thread, &targ, 0, NULL);
    CHECK(th != NULL, "CreateThread setup_term_thread failed");
    if (th) {
        DWORD wr = WaitForSingleObject(targ.cb_ctx.ev_ready, 5000);
        CHECK(wr == WAIT_OBJECT_0, "setup_term_thread did not enter callback");
        CHECK(TerminateThread(th, 0x24), "TerminateThread setup_term_thread failed");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "setup_term_thread did not exit");
        CloseHandle(th);
    }
    CloseHandle(targ.cb_ctx.ev_ready);

    /* Subsequent normal commit succeeds with no deadlock / heap corruption */
    SetupCbCtx cb_ok = { 0, NULL, 0 };
    CHECK(fn_commit(NULL, q, setup_file_cb, &cb_ok), "SetupCommitFileQueueW after term failed");
    CHECK(fn_close(q), "SetupCloseFileQueue failed");
}

/* =========================================================================
 * 3b. winmm_midi.cpp: midiInReset / midiStreamStop SEH + TerminateThread
 * ========================================================================= */
typedef UINT (WINAPI *pfn_midiInGetNumDevs)(void);
typedef MMRESULT (WINAPI *pfn_midiInOpen)(LPHMIDIIN, UINT, DWORD_PTR, DWORD_PTR, DWORD);
typedef MMRESULT (WINAPI *pfn_midiInClose)(HMIDIIN);
typedef MMRESULT (WINAPI *pfn_midiInPrepareHeader)(HMIDIIN, LPMIDIHDR, UINT);
typedef MMRESULT (WINAPI *pfn_midiInUnprepareHeader)(HMIDIIN, LPMIDIHDR, UINT);
typedef MMRESULT (WINAPI *pfn_midiInAddBuffer)(HMIDIIN, LPMIDIHDR, UINT);
typedef MMRESULT (WINAPI *pfn_midiInReset)(HMIDIIN);

typedef struct {
    int mode; /* 1 = SEH throw on MIM_LONGDATA, 2 = signal & sleep on MIM_LONGDATA */
    HANDLE ev_ready;
    int got_longdata;
} MidiCbCtx;

static void CALLBACK midi_in_cb(HMIDIIN h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    MidiCbCtx *c = (MidiCbCtx *)inst;
    (void)h; (void)p1; (void)p2;
    if (!c) return;
    if (msg == MIM_LONGDATA) {
        c->got_longdata++;
        if (c->mode == 1) {
            RaiseException(EXC_H24, 0, 0, NULL);
        } else if (c->mode == 2) {
            SetEvent(c->ev_ready);
            for (;;) {
                void *m = malloc(64);
                if (m) free(m);
                Sleep(1);
            }
        }
    }
}

typedef struct {
    pfn_midiInReset fn_reset;
    HMIDIIN h;
} MidiTermArg;

static DWORD WINAPI midi_reset_term_thread(LPVOID arg)
{
    MidiTermArg *a = (MidiTermArg *)arg;
    a->fn_reset(a->h);
    return 0;
}

static void test_winmm_midi_unwind_and_term(void)
{
    HMODULE wm = LoadLibraryA("winmm.dll");
    CHECK(wm != NULL, "LoadLibrary(winmm.dll) failed");
    if (!wm) return;
    pfn_midiInGetNumDevs fn_ndevs = (pfn_midiInGetNumDevs)GetProcAddress(wm, "midiInGetNumDevs");
    pfn_midiInOpen fn_open = (pfn_midiInOpen)GetProcAddress(wm, "midiInOpen");
    pfn_midiInClose fn_close = (pfn_midiInClose)GetProcAddress(wm, "midiInClose");
    pfn_midiInPrepareHeader fn_prep = (pfn_midiInPrepareHeader)GetProcAddress(wm, "midiInPrepareHeader");
    pfn_midiInUnprepareHeader fn_unprep = (pfn_midiInUnprepareHeader)GetProcAddress(wm, "midiInUnprepareHeader");
    pfn_midiInAddBuffer fn_add = (pfn_midiInAddBuffer)GetProcAddress(wm, "midiInAddBuffer");
    pfn_midiInReset fn_reset = (pfn_midiInReset)GetProcAddress(wm, "midiInReset");
    CHECK(fn_ndevs && fn_open && fn_close && fn_prep && fn_unprep && fn_add && fn_reset, "midiIn exports missing");
    if (!fn_ndevs || !fn_open || !fn_close || !fn_prep || !fn_unprep || !fn_add || !fn_reset) return;

    UINT n = fn_ndevs();
    if (n == 0) return;

    /* SEH unwind inside midiInReset */
    MidiCbCtx ctx = { 1, NULL, 0 };
    HMIDIIN hin = NULL;
    MMRESULT r = fn_open(&hin, 0, (DWORD_PTR)midi_in_cb, (DWORD_PTR)&ctx, CALLBACK_FUNCTION);
    CHECK(r == MMSYSERR_NOERROR && hin != NULL, "midiInOpen failed: %u", r);
    if (r != MMSYSERR_NOERROR || !hin) return;

    char buf[64];
    MIDIHDR hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.lpData = buf;
    hdr.dwBufferLength = sizeof(buf);
    CHECK(fn_prep(hin, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "midiInPrepareHeader failed");
    CHECK(fn_add(hin, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "midiInAddBuffer failed");

    int caught = 0;
    RUN_CATCH(caught, fn_reset(hin));
    CHECK(caught == 1 && g_seh_code == EXC_H24, "midiInReset SEH unwind not caught");

    /* TerminateThread inside midiInReset */
    ctx.mode = 2;
    ctx.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(fn_add(hin, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "midiInAddBuffer #2 failed");
    MidiTermArg marg = { fn_reset, hin };
    HANDLE th = CreateThread(NULL, 0, midi_reset_term_thread, &marg, 0, NULL);
    CHECK(th != NULL, "CreateThread midi_reset_term_thread failed");
    if (th) {
        CHECK(WaitForSingleObject(ctx.ev_ready, 5000) == WAIT_OBJECT_0, "midi_reset_term_thread did not hit MIM_LONGDATA");
        CHECK(TerminateThread(th, 0x25), "TerminateThread midi_reset_term_thread failed");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "midi_reset_term_thread did not exit");
        CloseHandle(th);
    }
    CloseHandle(ctx.ev_ready);

    ctx.mode = 0;
    CHECK(fn_unprep(hin, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "midiInUnprepareHeader failed");
    CHECK(fn_close(hin) == MMSYSERR_NOERROR, "midiInClose failed after TerminateThread");
}

/* =========================================================================
 * 3c. winmm_wave.cpp: waveOutReset SEH unwind + TerminateThread
 * ========================================================================= */
typedef MMRESULT (WINAPI *pfn_waveOutOpen)(LPHWAVEOUT, UINT, LPCWAVEFORMATEX, DWORD_PTR, DWORD_PTR, DWORD);
typedef MMRESULT (WINAPI *pfn_waveOutClose)(HWAVEOUT);
typedef MMRESULT (WINAPI *pfn_waveOutPause)(HWAVEOUT);
typedef MMRESULT (WINAPI *pfn_waveOutPrepareHeader)(HWAVEOUT, LPWAVEHDR, UINT);
typedef MMRESULT (WINAPI *pfn_waveOutUnprepareHeader)(HWAVEOUT, LPWAVEHDR, UINT);
typedef MMRESULT (WINAPI *pfn_waveOutWrite)(HWAVEOUT, LPWAVEHDR, UINT);
typedef MMRESULT (WINAPI *pfn_waveOutReset)(HWAVEOUT);

typedef struct {
    int mode; /* 1 = SEH throw on WOM_DONE, 2 = signal & sleep on WOM_DONE */
    HANDLE ev_ready;
    int got_done;
} WaveCbCtx;

static void CALLBACK wave_out_cb(HWAVEOUT h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    WaveCbCtx *c = (WaveCbCtx *)inst;
    (void)h; (void)p1; (void)p2;
    if (!c) return;
    if (msg == WOM_DONE) {
        c->got_done++;
        if (c->mode == 1) {
            RaiseException(EXC_H24, 0, 0, NULL);
        } else if (c->mode == 2) {
            SetEvent(c->ev_ready);
            for (;;) {
                void *m = malloc(64);
                if (m) free(m);
                Sleep(1);
            }
        }
    }
}

typedef struct {
    pfn_waveOutReset fn_reset;
    HWAVEOUT h;
} WaveTermArg;

static DWORD WINAPI wave_reset_term_thread(LPVOID arg)
{
    WaveTermArg *a = (WaveTermArg *)arg;
    a->fn_reset(a->h);
    return 0;
}

static void test_winmm_wave_unwind_and_term(void)
{
    HMODULE wm = LoadLibraryA("winmm.dll");
    if (!wm) return;
    pfn_waveOutOpen fn_open = (pfn_waveOutOpen)GetProcAddress(wm, "waveOutOpen");
    pfn_waveOutClose fn_close = (pfn_waveOutClose)GetProcAddress(wm, "waveOutClose");
    pfn_waveOutPause fn_pause = (pfn_waveOutPause)GetProcAddress(wm, "waveOutPause");
    pfn_waveOutPrepareHeader fn_prep = (pfn_waveOutPrepareHeader)GetProcAddress(wm, "waveOutPrepareHeader");
    pfn_waveOutUnprepareHeader fn_unprep = (pfn_waveOutUnprepareHeader)GetProcAddress(wm, "waveOutUnprepareHeader");
    pfn_waveOutWrite fn_write = (pfn_waveOutWrite)GetProcAddress(wm, "waveOutWrite");
    pfn_waveOutReset fn_reset = (pfn_waveOutReset)GetProcAddress(wm, "waveOutReset");
    CHECK(fn_open && fn_close && fn_pause && fn_prep && fn_unprep && fn_write && fn_reset, "waveOut exports missing");
    if (!fn_open || !fn_close || !fn_pause || !fn_prep || !fn_unprep || !fn_write || !fn_reset) return;

    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof(wfx));
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 2;
    wfx.nSamplesPerSec = 44100;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 4;
    wfx.nAvgBytesPerSec = 44100 * 4;

    WaveCbCtx ctx = { 1, NULL, 0 };
    HWAVEOUT hwo = NULL;
    MMRESULT r = fn_open(&hwo, WAVE_MAPPER, &wfx, (DWORD_PTR)wave_out_cb, (DWORD_PTR)&ctx, CALLBACK_FUNCTION);
    CHECK(r == MMSYSERR_NOERROR && hwo != NULL, "waveOutOpen failed: %u", r);
    if (r != MMSYSERR_NOERROR || !hwo) return;

    static char pcm[4096];
    WAVEHDR wh;
    memset(&wh, 0, sizeof(wh));
    wh.lpData = pcm;
    wh.dwBufferLength = sizeof(pcm);
    CHECK(fn_prep(hwo, &wh, sizeof(wh)) == MMSYSERR_NOERROR, "waveOutPrepareHeader failed");

    /* Pause so header stays queued until waveOutReset */
    CHECK(fn_pause(hwo) == MMSYSERR_NOERROR, "waveOutPause failed");
    CHECK(fn_write(hwo, &wh, sizeof(wh)) == MMSYSERR_NOERROR, "waveOutWrite failed");

    int caught = 0;
    RUN_CATCH(caught, fn_reset(hwo));
    CHECK(caught == 1 && g_seh_code == EXC_H24, "waveOutReset SEH unwind not caught");

    /* TerminateThread inside waveOutReset */
    ctx.mode = 2;
    ctx.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(fn_pause(hwo) == MMSYSERR_NOERROR, "waveOutPause #2 failed");
    CHECK(fn_write(hwo, &wh, sizeof(wh)) == MMSYSERR_NOERROR, "waveOutWrite #2 failed");
    WaveTermArg warg = { fn_reset, hwo };
    HANDLE th = CreateThread(NULL, 0, wave_reset_term_thread, &warg, 0, NULL);
    CHECK(th != NULL, "CreateThread wave_reset_term_thread failed");
    if (th) {
        CHECK(WaitForSingleObject(ctx.ev_ready, 5000) == WAIT_OBJECT_0, "wave_reset_term_thread did not hit WOM_DONE");
        CHECK(TerminateThread(th, 0x26), "TerminateThread wave_reset_term_thread failed");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "wave_reset_term_thread did not exit");
        CloseHandle(th);
    }
    CloseHandle(ctx.ev_ready);

    ctx.mode = 0;
    CHECK(fn_unprep(hwo, &wh, sizeof(wh)) == MMSYSERR_NOERROR, "waveOutUnprepareHeader failed");
    CHECK(fn_close(hwo) == MMSYSERR_NOERROR, "waveOutClose failed after TerminateThread");
}

/* =========================================================================
 * 3d. p2_inst_ext.cpp: WIMCopyFile SEH unwind + TerminateThread
 * ========================================================================= */
typedef DWORD (WINAPI *pfn_WimProgress)(LARGE_INTEGER, LARGE_INTEGER, LARGE_INTEGER, LARGE_INTEGER,
                                        DWORD, DWORD, HANDLE, HANDLE, LPVOID);
typedef BOOL (WINAPI *pfn_WIMCopyFile)(LPCWSTR, LPCWSTR, pfn_WimProgress, LPVOID, LPBOOL, DWORD);

typedef struct {
    int mode; /* 1 = SEH throw, 2 = signal & sleep for TerminateThread */
    HANDLE ev_ready;
    int calls;
} WimCbCtx;

static DWORD WINAPI wim_progress_cb(LARGE_INTEGER tot, LARGE_INTEGER xfer, LARGE_INTEGER stot, LARGE_INTEGER sxfer,
                                    DWORD snum, DWORD reason, HANDLE hsrc, HANDLE hdst, LPVOID data)
{
    WimCbCtx *c = (WimCbCtx *)data;
    (void)tot; (void)xfer; (void)stot; (void)sxfer; (void)snum; (void)reason; (void)hsrc; (void)hdst;
    c->calls++;
    if (c->mode == 1) {
        RaiseException(EXC_H24, 0, 0, NULL);
    } else if (c->mode == 2) {
        SetEvent(c->ev_ready);
        for (;;) {
            void *m = malloc(64);
            if (m) free(m);
            Sleep(1);
        }
    }
    return 0; /* PROGRESS_CONTINUE */
}

typedef struct {
    pfn_WIMCopyFile fn_copy;
    const WCHAR *src;
    const WCHAR *dst;
    WimCbCtx cb_ctx;
} WimTermArg;

static DWORD WINAPI wim_copy_term_thread(LPVOID arg)
{
    WimTermArg *a = (WimTermArg *)arg;
    a->fn_copy(a->src, a->dst, wim_progress_cb, &a->cb_ctx, NULL, 0);
    return 0;
}

static void test_wim_copy_unwind_and_term(void)
{
    HMODULE wim = LoadLibraryA("wimgapi.dll");
    CHECK(wim != NULL, "LoadLibrary(wimgapi.dll) failed");
    if (!wim) return;
    pfn_WIMCopyFile fn_copy = (pfn_WIMCopyFile)GetProcAddress(wim, "WIMCopyFile");
    CHECK(fn_copy != NULL, "WIMCopyFile export missing");
    if (!fn_copy) return;

    WCHAR tmp_dir[MAX_PATH], src_path[MAX_PATH], dst_seh[MAX_PATH], dst_term[MAX_PATH], dst_ok[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH - 64, "GetTempPathW failed");
    if (!n) return;
    DWORD pid = GetCurrentProcessId();
    swprintf(src_path, MAX_PATH, L"%lsh24_wim_src_%lu.bin", tmp_dir, (unsigned long)pid);
    swprintf(dst_seh, MAX_PATH, L"%lsh24_wim_seh_%lu.bin", tmp_dir, (unsigned long)pid);
    swprintf(dst_term, MAX_PATH, L"%lsh24_wim_term_%lu.bin", tmp_dir, (unsigned long)pid);
    swprintf(dst_ok, MAX_PATH, L"%lsh24_wim_ok_%lu.bin", tmp_dir, (unsigned long)pid);

    HANDLE hf = CreateFileW(src_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW src failed");
    if (hf == INVALID_HANDLE_VALUE) return;
    BYTE *data = (BYTE *)malloc(128 * 1024);
    for (size_t i = 0; i < 128 * 1024; i++) data[i] = (BYTE)(i * 31u + 7u);
    DWORD wr = 0;
    WriteFile(hf, data, 128 * 1024, &wr, NULL);
    CloseHandle(hf);
    free(data);

    /* SEH unwind in WIMCopyFile progress callback -> partial dest unlinked */
    WimCbCtx cb = { 1, NULL, 0 };
    int caught = 0;
    RUN_CATCH(caught, fn_copy(src_path, dst_seh, wim_progress_cb, &cb, NULL, 0));
    CHECK(caught == 1 && g_seh_code == EXC_H24, "WIMCopyFile SEH unwind not caught");
    CHECK(GetFileAttributesW(dst_seh) == INVALID_FILE_ATTRIBUTES,
          "WIMCopyFile did not unlink partial dst on SEH unwind");

    /* TerminateThread in WIMCopyFile progress callback -> no deadlock */
    WimTermArg targ;
    targ.fn_copy = fn_copy;
    targ.src = src_path;
    targ.dst = dst_term;
    targ.cb_ctx.mode = 2;
    targ.cb_ctx.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    targ.cb_ctx.calls = 0;
    HANDLE th = CreateThread(NULL, 0, wim_copy_term_thread, &targ, 0, NULL);
    CHECK(th != NULL, "CreateThread wim_copy_term_thread failed");
    if (th) {
        CHECK(WaitForSingleObject(targ.cb_ctx.ev_ready, 5000) == WAIT_OBJECT_0, "wim_copy_term_thread did not enter callback");
        CHECK(TerminateThread(th, 0x27), "TerminateThread wim_copy_term_thread failed");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "wim_copy_term_thread did not exit");
        CloseHandle(th);
    }
    CloseHandle(targ.cb_ctx.ev_ready);

    /* Subsequent normal copy succeeds */
    WimCbCtx cb_ok = { 0, NULL, 0 };
    CHECK(fn_copy(src_path, dst_ok, wim_progress_cb, &cb_ok, NULL, 0), "WIMCopyFile normal copy failed");
    CHECK(cb_ok.calls >= 2, "WIMCopyFile expected >=2 progress callbacks, got %d", cb_ok.calls);

    DeleteFileW(src_path);
    DeleteFileW(dst_seh);
    DeleteFileW(dst_term);
    DeleteFileW(dst_ok);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, h24_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler failed");

    test_heap_create_tags_long();
    test_gdiplus_tokens();
    test_setupapi_unwind_and_term();
    test_winmm_midi_unwind_and_term();
    test_winmm_wave_unwind_and_term();
    test_wim_copy_unwind_and_term();

    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails == 0) {
        printf("TEST_H24_RECENT_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H24_RECENT_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
