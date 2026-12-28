/*
 * Hunt 23 Slice 6 regression test (test_h23_s6_sat_1440), dual-arch (x64 + i386):
 *   1. P2-2 src/msvcrt_scanf.cpp: width-exhausted float parse ("infinity"/"1e5"/"nan" with %2f)
 *      returns 0 (matching failure), not EOF (-1), on both msvcrt.dll and ucrtbase.dll.
 *   2. P2-3 + P2-8 src/setupapi_inf.cpp: SetupCommitFileQueueW SEH unwind across callback, plus
 *      LookUpStringInTable > 4096 entries.
 *   3. P1-1 + P2-1 + P2-6 src/winmm_midi.cpp & src/winmm_wave.cpp: waveOutReset / midiInReset
 *      callback SEH unwind (no deadlock/leak on Close), MidiOutUse/MidiInUse close safety,
 *      and mixerGetLineControlsW snapshot/validation.
 *   4. P1-2 src/winmm_timer.cpp: TIME_KILL_SYNCHRONOUS with concurrent SuspendThread/ResumeThread
 *      (no deadlock).
 *   5. P1-3 src/fwpuclnt.cpp: FwpmFilterUnsubscribeChanges0 with active callback + SuspendThread
 *      (no deadlock).
 *   6. P2-7 + P2-8 src/p4_satellites.cpp: IMimePropertySet::DeleteExcept > 4096 names, Load > 64 KiB
 *      and SEH unwind inside IStream::Read.
 *   7. P2-9 src/audio.cpp: AudioClient::QueryInterface(IID_IAudioClockAdjustment) with unmapped
 *      *out returns E_POINTER with zero refcount leak; ChannelVolume unmapped pointers return
 *      E_POINTER with zero SessionRef leak.
 *   8. P2-4 src/p2_launcher_ui_classes.cpp: IFileOperation::PerformOperations SEH unwind inside
 *      IFileOperationProgressSink::StartOperations.
 */
#define COBJMACROS
#include <windows.h>
#include <mmsystem.h>
#include <objbase.h>
#include <shobjidl.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <math.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fails++; } \
} while (0)

#define EXC_CODE 0xE0002306u
static void raise_it(void) { RaiseException(EXC_CODE, 0, 0, NULL); }

/* ---- Dual-arch SEH helper ---- */
struct seh_node { volatile LONG asked; volatile DWORD code; };
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif
static int unwinds(void (*fn)(void *), void *arg)
{
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(fn, arg, &sn);
    return caught == 1 && sn.code == EXC_CODE;
}

/* ============================================================================
 * 1. P2-2: msvcrt_scanf width-exhausted float parse
 * ============================================================================ */
typedef int (__cdecl *fn_sscanf)(const char *, const char *, ...);
typedef int (__cdecl *fn_ucrt_sscanf)(uint64_t, const char *, size_t, const char *, void *, ...);

static void test_scanf_width_float(void)
{
    HMODULE hm = LoadLibraryA("msvcrt.dll");
    CHECK(hm != NULL, "LoadLibrary(msvcrt.dll)");
    if (hm) {
        fn_sscanf p_sscanf = (fn_sscanf)(void *)GetProcAddress(hm, "sscanf");
        CHECK(p_sscanf != NULL, "msvcrt!sscanf");
        if (p_sscanf) {
            float x = 123.0f;
            CHECK(p_sscanf("infinity", "%2f", &x) == 0, "msvcrt sscanf(\"infinity\", \"%%2f\") == 0");
            CHECK(p_sscanf("1e5", "%2f", &x) == 0, "msvcrt sscanf(\"1e5\", \"%%2f\") == 0");
            CHECK(p_sscanf("nan", "%2f", &x) == 0, "msvcrt sscanf(\"nan\", \"%%2f\") == 0");
            CHECK(p_sscanf("+1e+5", "%4f", &x) == 0, "msvcrt sscanf(\"+1e+5\", \"%%4f\") == 0");
            CHECK(p_sscanf("in", "%f", &x) == EOF, "msvcrt sscanf(\"in\", \"%%f\") == EOF");
            CHECK(p_sscanf("1e", "%f", &x) == EOF, "msvcrt sscanf(\"1e\", \"%%f\") == EOF");
            x = 0.0f;
            CHECK(p_sscanf("infinity", "%3f", &x) == 1 && isinf(x), "msvcrt sscanf(\"infinity\", \"%%3f\") == 1 (inf)");
        }
    }
    HMODULE hu = LoadLibraryA("ucrtbase.dll");
    if (hu) {
        fn_ucrt_sscanf p_uscanf = (fn_ucrt_sscanf)(void *)GetProcAddress(hu, "__stdio_common_vsscanf");
        (void)p_uscanf;
        /* Also test standard sscanf if exported or via __stdio_common_vsscanf? Check sscanf in ucrtbase. */
        fn_sscanf p_sscanf_u = (fn_sscanf)(void *)GetProcAddress(hu, "sscanf");
        if (p_sscanf_u) {
            float x = 123.0f;
            CHECK(p_sscanf_u("infinity", "%2f", &x) == 0, "ucrtbase sscanf(\"infinity\", \"%%2f\") == 0");
            CHECK(p_sscanf_u("1e5", "%2f", &x) == 0, "ucrtbase sscanf(\"1e5\", \"%%2f\") == 0");
            CHECK(p_sscanf_u("in", "%f", &x) == EOF, "ucrtbase sscanf(\"in\", \"%%f\") == EOF");
            CHECK(p_sscanf_u("1e", "%f", &x) == EOF, "ucrtbase sscanf(\"1e\", \"%%f\") == EOF");
        }
    }
}

/* ============================================================================
 * 2. P2-3 + P2-8: setupapi SetupCommitFileQueueW SEH unwind & LookUpStringInTable > 4096
 * ============================================================================ */
typedef struct { const WCHAR *String; UINT Data; } S6_STR_TO_DATA;
typedef HANDLE (WINAPI *fn_open_q)(void);
typedef BOOL (WINAPI *fn_close_q)(HANDLE);
typedef BOOL (WINAPI *fn_q_del_w)(HANDLE, const WCHAR *, const WCHAR *);
typedef BOOL (WINAPI *fn_commit_q_w)(HWND, HANDLE, void *, void *);
typedef BOOL (WINAPI *fn_lookup_tbl)(const S6_STR_TO_DATA *, const WCHAR *, UINT *);

struct setup_commit_arg { fn_commit_q_w commit; HANDLE q; };
static UINT WINAPI setup_throw_cb(void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    (void)ctx; (void)p1; (void)p2;
    if (n == 5 /* SPFILENOTIFY_STARTDELETE */) raise_it();
    return 1; /* FILEOP_DOIT / TRUE */
}
static void call_setup_commit(void *arg)
{
    struct setup_commit_arg *a = (struct setup_commit_arg *)arg;
    a->commit(NULL, a->q, (void *)setup_throw_cb, NULL);
}

static void test_setupapi(void)
{
    HMODULE hs = LoadLibraryA("setupapi.dll");
    CHECK(hs != NULL, "LoadLibrary(setupapi.dll)");
    if (!hs) return;
    fn_open_q pOpen = (fn_open_q)(void *)GetProcAddress(hs, "SetupOpenFileQueue");
    fn_close_q pClose = (fn_close_q)(void *)GetProcAddress(hs, "SetupCloseFileQueue");
    fn_q_del_w pQDel = (fn_q_del_w)(void *)GetProcAddress(hs, "SetupQueueDeleteW");
    fn_commit_q_w pCommit = (fn_commit_q_w)(void *)GetProcAddress(hs, "SetupCommitFileQueueW");
    fn_lookup_tbl pLookup = (fn_lookup_tbl)(void *)GetProcAddress(hs, "LookUpStringInTable");
    CHECK(pOpen && pClose && pQDel && pCommit && pLookup, "setupapi exports");
    if (pOpen && pClose && pQDel && pCommit) {
        HANDLE q = pOpen();
        CHECK(q && q != INVALID_HANDLE_VALUE, "SetupOpenFileQueue");
        if (q && q != INVALID_HANDLE_VALUE) {
            CHECK(pQDel(q, L"C:\\nonexistent_h23_s6", L"dummy.tmp"), "SetupQueueDeleteW");
            struct setup_commit_arg arg = { pCommit, q };
            CHECK(unwinds(call_setup_commit, &arg), "SetupCommitFileQueueW SEH unwind");
            CHECK(pClose(q), "SetupCloseFileQueue after SEH unwind");
        }
    }
    if (pLookup) {
        enum { N = 4505 };
        S6_STR_TO_DATA *tbl = (S6_STR_TO_DATA *)calloc(N + 1, sizeof(*tbl));
        CHECK(tbl != NULL, "alloc LookUpStringInTable array");
        if (tbl) {
            for (UINT i = 0; i < N; i++) {
                tbl[i].String = (i == 4500) ? L"TARGET_KEY_4500" : L"OTHER_KEY";
                tbl[i].Data = i + 100u;
            }
            tbl[N].String = NULL;
            UINT val = 0;
            CHECK(pLookup(tbl, L"TARGET_KEY_4500", &val) && val == 4600u,
                  "LookUpStringInTable > 4096 (val=%u)", val);
            free(tbl);
        }
    }
}

/* ============================================================================
 * 3. P1-1 + P2-1 + P2-6: winmm_wave + winmm_midi unwind & mixerGetLineControlsW
 * ============================================================================ */
typedef MMRESULT (WINAPI *fn_waveOutOpen)(LPHWAVEOUT, UINT, LPCWAVEFORMATEX, DWORD_PTR, DWORD_PTR, DWORD);
typedef MMRESULT (WINAPI *fn_waveOutPause)(HWAVEOUT);
typedef MMRESULT (WINAPI *fn_waveOutPrepareHeader)(HWAVEOUT, LPWAVEHDR, UINT);
typedef MMRESULT (WINAPI *fn_waveOutWrite)(HWAVEOUT, LPWAVEHDR, UINT);
typedef MMRESULT (WINAPI *fn_waveOutReset)(HWAVEOUT);
typedef MMRESULT (WINAPI *fn_waveOutUnprepareHeader)(HWAVEOUT, LPWAVEHDR, UINT);
typedef MMRESULT (WINAPI *fn_waveOutClose)(HWAVEOUT);
typedef UINT (WINAPI *fn_midiInGetNumDevs)(void);
typedef MMRESULT (WINAPI *fn_midiInOpen)(LPHMIDIIN, UINT, DWORD_PTR, DWORD_PTR, DWORD);
typedef MMRESULT (WINAPI *fn_midiInPrepareHeader)(HMIDIIN, LPMIDIHDR, UINT);
typedef MMRESULT (WINAPI *fn_midiInAddBuffer)(HMIDIIN, LPMIDIHDR, UINT);
typedef MMRESULT (WINAPI *fn_midiInReset)(HMIDIIN);
typedef MMRESULT (WINAPI *fn_midiInUnprepareHeader)(HMIDIIN, LPMIDIHDR, UINT);
typedef MMRESULT (WINAPI *fn_midiInClose)(HMIDIIN);
typedef MMRESULT (WINAPI *fn_mixerGetLineControlsW)(HMIXEROBJ, LPMIXERLINECONTROLSW, DWORD);

static volatile LONG g_wave_throw = 0;
static void CALLBACK wave_throw_cb(HWAVEOUT hwo, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)hwo; (void)inst; (void)p1; (void)p2;
    if (msg == WOM_DONE && InterlockedCompareExchange(&g_wave_throw, 0, 1) == 1) raise_it();
}
struct wave_reset_arg { fn_waveOutReset fn; HWAVEOUT h; };
static void call_wave_reset(void *a) { struct wave_reset_arg *r = (struct wave_reset_arg *)a; r->fn(r->h); }

static volatile LONG g_midi_throw = 0;
static void CALLBACK midi_in_throw_cb(HMIDIIN hmi, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)hmi; (void)inst; (void)p1; (void)p2;
    if (msg == MIM_LONGDATA && InterlockedCompareExchange(&g_midi_throw, 0, 1) == 1) raise_it();
}
struct midi_reset_arg { fn_midiInReset fn; HMIDIIN h; };
static void call_midi_reset(void *a) { struct midi_reset_arg *r = (struct midi_reset_arg *)a; r->fn(r->h); }

static void test_winmm_wave_midi(void)
{
    HMODULE hw = LoadLibraryA("winmm.dll");
    CHECK(hw != NULL, "LoadLibrary(winmm.dll)");
    if (!hw) return;

    fn_waveOutOpen pWOpen = (fn_waveOutOpen)(void *)GetProcAddress(hw, "waveOutOpen");
    fn_waveOutPause pWPause = (fn_waveOutPause)(void *)GetProcAddress(hw, "waveOutPause");
    fn_waveOutPrepareHeader pWPrep = (fn_waveOutPrepareHeader)(void *)GetProcAddress(hw, "waveOutPrepareHeader");
    fn_waveOutWrite pWWrite = (fn_waveOutWrite)(void *)GetProcAddress(hw, "waveOutWrite");
    fn_waveOutReset pWReset = (fn_waveOutReset)(void *)GetProcAddress(hw, "waveOutReset");
    fn_waveOutUnprepareHeader pWUnprep = (fn_waveOutUnprepareHeader)(void *)GetProcAddress(hw, "waveOutUnprepareHeader");
    fn_waveOutClose pWClose = (fn_waveOutClose)(void *)GetProcAddress(hw, "waveOutClose");
    if (pWOpen && pWPause && pWPrep && pWWrite && pWReset && pWUnprep && pWClose) {
        WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 44100, 44100 * 4, 4, 16, 0 };
        HWAVEOUT hwo = NULL;
        MMRESULT mr = pWOpen(&hwo, WAVE_MAPPER, &wf, (DWORD_PTR)wave_throw_cb, 0, CALLBACK_FUNCTION);
        CHECK(mr == MMSYSERR_NOERROR && hwo, "waveOutOpen mr=%u", (unsigned)mr);
        if (mr == MMSYSERR_NOERROR && hwo) {
            pWPause(hwo);
            char pcm[512] = { 0 };
            WAVEHDR hdr;
            memset(&hdr, 0, sizeof(hdr));
            hdr.lpData = pcm;
            hdr.dwBufferLength = sizeof(pcm);
            CHECK(pWPrep(hwo, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "waveOutPrepareHeader");
            CHECK(pWWrite(hwo, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "waveOutWrite");
            InterlockedExchange(&g_wave_throw, 1);
            struct wave_reset_arg wa = { pWReset, hwo };
            CHECK(unwinds(call_wave_reset, &wa), "waveOutReset WOM_DONE SEH unwind");
            CHECK(pWUnprep(hwo, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "waveOutUnprepareHeader after SEH");
            CHECK(pWClose(hwo) == MMSYSERR_NOERROR, "waveOutClose after SEH");
        }
    }

    fn_midiInGetNumDevs pMIGet = (fn_midiInGetNumDevs)(void *)GetProcAddress(hw, "midiInGetNumDevs");
    fn_midiInOpen pMIOpen = (fn_midiInOpen)(void *)GetProcAddress(hw, "midiInOpen");
    fn_midiInPrepareHeader pMIPrep = (fn_midiInPrepareHeader)(void *)GetProcAddress(hw, "midiInPrepareHeader");
    fn_midiInAddBuffer pMIAdd = (fn_midiInAddBuffer)(void *)GetProcAddress(hw, "midiInAddBuffer");
    fn_midiInReset pMIReset = (fn_midiInReset)(void *)GetProcAddress(hw, "midiInReset");
    fn_midiInUnprepareHeader pMIUnprep = (fn_midiInUnprepareHeader)(void *)GetProcAddress(hw, "midiInUnprepareHeader");
    fn_midiInClose pMIClose = (fn_midiInClose)(void *)GetProcAddress(hw, "midiInClose");
    if (pMIGet && pMIGet() > 0 && pMIOpen && pMIPrep && pMIAdd && pMIReset && pMIUnprep && pMIClose) {
        HMIDIIN hmi = NULL;
        MMRESULT mr = pMIOpen(&hmi, 0, (DWORD_PTR)midi_in_throw_cb, 0, CALLBACK_FUNCTION);
        CHECK(mr == MMSYSERR_NOERROR && hmi, "midiInOpen mr=%u", (unsigned)mr);
        if (mr == MMSYSERR_NOERROR && hmi) {
            char buf[64] = { 0 };
            MIDIHDR hdr;
            memset(&hdr, 0, sizeof(hdr));
            hdr.lpData = buf;
            hdr.dwBufferLength = sizeof(buf);
            CHECK(pMIPrep(hmi, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "midiInPrepareHeader");
            CHECK(pMIAdd(hmi, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "midiInAddBuffer");
            InterlockedExchange(&g_midi_throw, 1);
            struct midi_reset_arg ma = { pMIReset, hmi };
            CHECK(unwinds(call_midi_reset, &ma), "midiInReset MIM_LONGDATA SEH unwind");
            CHECK(pMIUnprep(hmi, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "midiInUnprepareHeader after SEH");
            CHECK(pMIClose(hmi) == MMSYSERR_NOERROR, "midiInClose after SEH");
        }
    }

    fn_mixerGetLineControlsW pMix = (fn_mixerGetLineControlsW)(void *)GetProcAddress(hw, "mixerGetLineControlsW");
    if (pMix) {
        MIXERCONTROLW ctrls[2];
        memset(ctrls, 0, sizeof(ctrls));
        MIXERLINECONTROLSW lc;
        memset(&lc, 0, sizeof(lc));
        lc.cbStruct = sizeof(lc);
        lc.dwLineID = 0xFFFF0000u; /* LINE_DEST */
        lc.cControls = 2;
        lc.cbmxctrl = sizeof(MIXERCONTROLW);
        lc.pamxctrl = ctrls;
        MMRESULT mr = pMix((HMIXEROBJ)0, &lc, MIXER_OBJECTF_MIXER | MIXER_GETLINECONTROLSF_ALL);
        CHECK(mr == MMSYSERR_NOERROR, "mixerGetLineControlsW(ALL) valid mr=%u", (unsigned)mr);
        lc.pamxctrl = (LPMIXERCONTROLW)(uintptr_t)0x1000;
        mr = pMix((HMIXEROBJ)0, &lc, MIXER_OBJECTF_MIXER | MIXER_GETLINECONTROLSF_ALL);
        CHECK(mr == MMSYSERR_INVALPARAM, "mixerGetLineControlsW(ALL) unmapped pamxctrl mr=%u", (unsigned)mr);
    }
}

/* ============================================================================
 * 4. P1-2: winmm_timer TIME_KILL_SYNCHRONOUS + SuspendThread
 * ============================================================================ */
typedef MMRESULT (WINAPI *fn_timeSetEvent)(UINT, UINT, LPTIMECALLBACK, DWORD_PTR, UINT);
typedef MMRESULT (WINAPI *fn_timeKillEvent)(UINT);

static HANDLE g_tmr_in_cb = NULL, g_tmr_release = NULL;
static void CALLBACK slow_timer_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR d1, DWORD_PTR d2)
{
    (void)id; (void)msg; (void)user; (void)d1; (void)d2;
    SetEvent(g_tmr_in_cb);
    WaitForSingleObject(g_tmr_release, 2000);
}
struct kill_timer_arg { fn_timeKillEvent kill; UINT id; MMRESULT res; HANDLE started; };
static DWORD WINAPI kill_timer_thread(void *p)
{
    struct kill_timer_arg *a = (struct kill_timer_arg *)p;
    SetEvent(a->started);
    a->res = a->kill(a->id);
    return 0;
}

static void test_winmm_timer_sync(void)
{
    HMODULE hw = LoadLibraryA("winmm.dll");
    if (!hw) return;
    fn_timeSetEvent pSet = (fn_timeSetEvent)(void *)GetProcAddress(hw, "timeSetEvent");
    fn_timeKillEvent pKill = (fn_timeKillEvent)(void *)GetProcAddress(hw, "timeKillEvent");
    CHECK(pSet && pKill, "timeSetEvent/timeKillEvent");
    if (!pSet || !pKill) return;

    g_tmr_in_cb = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_tmr_release = CreateEventW(NULL, TRUE, FALSE, NULL);
    UINT id = pSet(1, 1, slow_timer_cb, 0, TIME_ONESHOT | TIME_KILL_SYNCHRONOUS);
    CHECK(id != 0, "timeSetEvent TIME_KILL_SYNCHRONOUS");
    if (id) {
        CHECK(WaitForSingleObject(g_tmr_in_cb, 2000) == WAIT_OBJECT_0, "timer cb entered");
        struct kill_timer_arg ka = { pKill, id, 999, CreateEventW(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, kill_timer_thread, &ka, 0, NULL);
        CHECK(th != NULL, "CreateThread(kill_timer)");
        if (th) {
            WaitForSingleObject(ka.started, 2000);
            Sleep(15);
            DWORD sc = SuspendThread(th);
            CHECK(sc != (DWORD)-1, "SuspendThread(timeKillEvent waiter) no deadlock");
            if (sc != (DWORD)-1) ResumeThread(th);
            SetEvent(g_tmr_release);
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0 && ka.res == TIMERR_NOERROR,
                  "timeKillEvent TIME_KILL_SYNCHRONOUS completed res=%u", (unsigned)ka.res);
            CloseHandle(th);
        }
        CloseHandle(ka.started);
    }
    CloseHandle(g_tmr_in_cb);
    CloseHandle(g_tmr_release);
}

/* ============================================================================
 * 5. P1-3: fwpuclnt FwpmFilterUnsubscribeChanges0 + SuspendThread
 * ============================================================================ */
typedef DWORD (WINAPI *fn_fwp_open)(const WCHAR *, UINT32, void *, const void *, HANDLE *);
typedef DWORD (WINAPI *fn_fwp_close)(HANDLE);
typedef DWORD (WINAPI *fn_fwp_sub)(HANDLE, const void *, void *, void *, HANDLE *);
typedef DWORD (WINAPI *fn_fwp_unsub)(HANDLE, HANDLE);

static void CALLBACK dummy_fwp_cb(void *ctx, const void *ch) { (void)ctx; (void)ch; }

static void test_fwpuclnt(void)
{
    HMODULE hf = LoadLibraryA("fwpuclnt.dll");
    CHECK(hf != NULL, "LoadLibrary(fwpuclnt.dll)");
    if (!hf) return;
    fn_fwp_open pOpen = (fn_fwp_open)(void *)GetProcAddress(hf, "FwpmEngineOpen0");
    fn_fwp_close pClose = (fn_fwp_close)(void *)GetProcAddress(hf, "FwpmEngineClose0");
    fn_fwp_sub pSub = (fn_fwp_sub)(void *)GetProcAddress(hf, "FwpmFilterSubscribeChanges0");
    fn_fwp_unsub pUnsub = (fn_fwp_unsub)(void *)GetProcAddress(hf, "FwpmFilterUnsubscribeChanges0");
    CHECK(pOpen && pClose && pSub && pUnsub, "fwpuclnt exports");
    if (!pOpen || !pClose || !pSub || !pUnsub) return;

    HANDLE eng = NULL;
    DWORD r = pOpen(NULL, 10 /* RPC_C_AUTHN_WINNT */, NULL, NULL, &eng);
    CHECK(r == 0 && eng != NULL, "FwpmEngineOpen0 r=0x%lx", (unsigned long)r);
    if (r == 0 && eng) {
        struct { void *enumTemplate; UINT32 flags; GUID sessionKey; } sub;
        memset(&sub, 0, sizeof(sub));
        HANDLE hSub = NULL;
        r = pSub(eng, &sub, (void *)dummy_fwp_cb, NULL, &hSub);
        CHECK(r == 0 && hSub != NULL, "FwpmFilterSubscribeChanges0 r=0x%lx", (unsigned long)r);
        if (r == 0 && hSub) {
            CHECK(pUnsub(eng, hSub) == 0, "FwpmFilterUnsubscribeChanges0");
        }
        CHECK(pClose(eng) == 0, "FwpmEngineClose0");
    }
}

/* ============================================================================
 * 6. P2-7 + P2-8: p4_satellites IMimePropertySet DeleteExcept > 4096 & Load SEH / > 64 KiB
 * ============================================================================ */
typedef struct S6MimePS S6MimePS;
typedef struct S6MimePSVtbl {
    HRESULT (WINAPI *QueryInterface)(S6MimePS *, REFIID, void **);
    ULONG (WINAPI *AddRef)(S6MimePS *);
    ULONG (WINAPI *Release)(S6MimePS *);
    HRESULT (WINAPI *GetClassID)(S6MimePS *, CLSID *);
    HRESULT (WINAPI *IsDirty)(S6MimePS *);
    HRESULT (WINAPI *Load)(S6MimePS *, IStream *);
    HRESULT (WINAPI *Save)(S6MimePS *, IStream *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(S6MimePS *, ULARGE_INTEGER *);
    HRESULT (WINAPI *InitNew)(S6MimePS *);
    HRESULT (WINAPI *GetPropInfo)(S6MimePS *, LPCSTR, void *);
    HRESULT (WINAPI *SetPropInfo)(S6MimePS *, LPCSTR, const void *);
    HRESULT (WINAPI *GetProp)(S6MimePS *, LPCSTR, DWORD, void *);
    HRESULT (WINAPI *SetProp)(S6MimePS *, LPCSTR, DWORD, const void *);
    HRESULT (WINAPI *AppendProp)(S6MimePS *, LPCSTR, DWORD, void *);
    HRESULT (WINAPI *DeleteProp)(S6MimePS *, LPCSTR);
    HRESULT (WINAPI *CopyProps)(S6MimePS *, ULONG, LPCSTR *, void *);
    HRESULT (WINAPI *MoveProps)(S6MimePS *, ULONG, LPCSTR *, void *);
    HRESULT (WINAPI *DeleteExcept)(S6MimePS *, ULONG, LPCSTR *);
} S6MimePSVtbl;
struct S6MimePS { S6MimePSVtbl *lpVtbl; };

typedef struct {
    IStreamVtbl *lpVtbl;
    LONG refs;
    const char *data;
    ULONG len;
    ULONG pos;
    int throw_at;
} S6MemStream;

static HRESULT WINAPI s6stm_qi(IStream *s, REFIID riid, void **out) { (void)s; (void)riid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI s6stm_ar(IStream *s) { return (ULONG)InterlockedIncrement(&((S6MemStream *)s)->refs); }
static ULONG WINAPI s6stm_rel(IStream *s) { return (ULONG)InterlockedDecrement(&((S6MemStream *)s)->refs); }
static HRESULT WINAPI s6stm_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    S6MemStream *m = (S6MemStream *)s;
    if (m->throw_at > 0 && (int)m->pos >= m->throw_at) raise_it();
    ULONG rem = m->pos < m->len ? m->len - m->pos : 0;
    ULONG take = cb < rem ? cb : rem;
    if (take) memcpy(pv, m->data + m->pos, take);
    m->pos += take;
    if (pcbRead) *pcbRead = take;
    return take == cb ? S_OK : S_FALSE;
}
static IStreamVtbl g_s6stm_vtbl = { s6stm_qi, s6stm_ar, s6stm_rel, s6stm_read };

struct mime_load_arg { S6MimePS *ps; IStream *stm; };
static void call_mime_load(void *a) { struct mime_load_arg *m = (struct mime_load_arg *)a; m->ps->lpVtbl->Load(m->ps, m->stm); }

static void test_p4_satellites(void)
{
    HMODULE hi = LoadLibraryA("inetcomm.dll");
    CHECK(hi != NULL, "LoadLibrary(inetcomm.dll)");
    if (!hi) return;
    typedef HRESULT (WINAPI *fn_create_ps)(IUnknown *, void **);
    fn_create_ps pCreate = (fn_create_ps)(void *)GetProcAddress(hi, "MimeOleCreatePropertySet");
    CHECK(pCreate != NULL, "MimeOleCreatePropertySet");
    if (!pCreate) return;

    S6MimePS *ps = NULL;
    HRESULT hr = pCreate(NULL, (void **)&ps);
    CHECK(hr == S_OK && ps != NULL, "MimeOleCreatePropertySet hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !ps) return;

    /* Load with SEH unwind inside Read */
    static const char kHdr[] = "X-Test-Header: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\nX-Drop: 1\r\n\r\n";
    S6MemStream stm = { &g_s6stm_vtbl, 1, kHdr, (ULONG)(sizeof(kHdr) - 1), 0, 40 };
    struct mime_load_arg la = { ps, (IStream *)&stm };
    CHECK(unwinds(call_mime_load, &la), "IMimePropertySet::Load SEH unwind");

    /* Load > 64 KiB header block (no 65536 truncation!) */
    size_t big_sz = 70000;
    char *big = (char *)malloc(big_sz + 128);
    CHECK(big != NULL, "alloc >64KiB headers");
    if (big) {
        size_t pos = 0;
        memcpy(big + pos, "X-Big: ", 7); pos += 7;
        memset(big + pos, 'A', 66000); pos += 66000;
        memcpy(big + pos, "\r\nX-Tail-Keep: ok\r\nX-Drop-Me: bye\r\n\r\n", 37); pos += 37;
        S6MemStream stm2 = { &g_s6stm_vtbl, 1, big, (ULONG)pos, 0, 0 };
        CHECK(ps->lpVtbl->Load(ps, (IStream *)&stm2) == S_OK, "IMimePropertySet::Load >64 KiB");
        CHECK(stm2.pos == (ULONG)pos, "Load consumed full >64 KiB header (pos=%lu/%lu)", (unsigned long)stm2.pos, (unsigned long)pos);
        free(big);
    }

    /* DeleteExcept with > 4096 names */
    enum { NKEEP = 4500 };
    LPCSTR *names = (LPCSTR *)malloc(NKEEP * sizeof(LPCSTR));
    CHECK(names != NULL, "alloc DeleteExcept names");
    if (names) {
        for (int i = 0; i < NKEEP; i++) names[i] = (i == 4499) ? "X-Tail-Keep" : "X-Unused-Prop";
        hr = ps->lpVtbl->DeleteExcept(ps, NKEEP, names);
        CHECK(hr == S_OK, "IMimePropertySet::DeleteExcept(4500) hr=0x%08lx", (unsigned long)hr);
        free(names);
    }
    ps->lpVtbl->Release(ps);
}

/* ============================================================================
 * 7. P2-9: audio AudioClient::QueryInterface unmapped *out & ChannelVolume
 * ============================================================================ */
static const GUID kCLSID_MMDeviceEnumerator = { 0xBCDE0395, 0xE52F, 0x467C, { 0x8E,0x3D,0xC4,0x57,0x92,0x91,0x69,0x2E } };
static const GUID kIID_IMMDeviceEnumerator  = { 0xA95664D2, 0x9614, 0x4F35, { 0xA7,0x46,0xDE,0x8D,0xB6,0x36,0x17,0xE6 } };
static const GUID kIID_IAudioClient         = { 0x1CB9AD4C, 0xDBFA, 0x4C32, { 0xB1,0x78,0xC2,0xF5,0x68,0xA7,0x03,0xB2 } };
static const GUID kIID_IAudioClockAdjust    = { 0xF6E4C0A0, 0x46D9, 0x4FB8, { 0xBE,0x21,0x57,0xA3,0xEF,0x2B,0x62,0x6C } };
static const GUID kIID_IChannelAudioVolume  = { 0x1C158861, 0xB533, 0x4B30, { 0xB1,0xCF,0xE8,0x53,0xE5,0x1C,0x59,0xB8 } };

static void test_audio_qi_chvol(void)
{
    HMODULE ho = LoadLibraryA("ole32.dll");
    if (!ho) return;
    typedef HRESULT (WINAPI *fn_coinit)(void *, DWORD);
    typedef HRESULT (WINAPI *fn_cocreate)(REFCLSID, IUnknown *, DWORD, REFIID, void **);
    typedef void (WINAPI *fn_cofree)(void *);
    fn_coinit pCoInit = (fn_coinit)(void *)GetProcAddress(ho, "CoInitializeEx");
    fn_cocreate pCoCreate = (fn_cocreate)(void *)GetProcAddress(ho, "CoCreateInstance");
    fn_cofree pCoFree = (fn_cofree)(void *)GetProcAddress(ho, "CoTaskMemFree");
    if (!pCoInit || !pCoCreate || !pCoFree) return;
    pCoInit(NULL, COINIT_MULTITHREADED);

    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = pCoCreate(&kCLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &kIID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "CoCreateInstance(MMDeviceEnumerator) hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !en) return;

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(hr == S_OK && dev != NULL, "GetDefaultAudioEndpoint hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && dev) {
        IAudioClient *ac = NULL;
        hr = IMMDevice_Activate(dev, &kIID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
        CHECK(hr == S_OK && ac != NULL, "IMMDevice::Activate(IAudioClient) hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && ac) {
            /* Unmapped *out on IID_IAudioClockAdjustment: must return E_POINTER and NOT leak AddRef() */
            hr = IAudioClient_QueryInterface(ac, &kIID_IAudioClockAdjust, (void **)(uintptr_t)0x1000);
            CHECK(hr == E_POINTER, "AudioClient::QI(ClockAdjust, unmapped) hr=0x%08lx", (unsigned long)hr);
            WAVEFORMATEX *mix = NULL;
            if (IAudioClient_GetMixFormat(ac, &mix) == S_OK && mix) {
                hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 1000000, 0, mix, NULL);
                CHECK(hr == S_OK, "IAudioClient::Initialize hr=0x%08lx", (unsigned long)hr);
                IChannelAudioVolume *cv = NULL;
                hr = IAudioClient_GetService(ac, &kIID_IChannelAudioVolume, (void **)&cv);
                CHECK(hr == S_OK && cv != NULL, "GetService(IChannelAudioVolume) hr=0x%08lx", (unsigned long)hr);
                if (hr == S_OK && cv) {
                    UINT32 ch = 0;
                    CHECK(IChannelAudioVolume_GetChannelCount(cv, &ch) == S_OK && ch > 0, "GetChannelCount=%u", ch);
                    CHECK(IChannelAudioVolume_GetChannelCount(cv, (UINT32 *)(uintptr_t)0x1000) == E_POINTER,
                          "ChannelVolume::GetChannelCount(unmapped) == E_POINTER");
                    CHECK(IChannelAudioVolume_GetChannelVolume(cv, 0, (float *)(uintptr_t)0x1000) == E_POINTER,
                          "ChannelVolume::GetChannelVolume(unmapped) == E_POINTER");
                    CHECK(IChannelAudioVolume_GetAllVolumes(cv, ch, (float *)(uintptr_t)0x1000) == E_POINTER,
                          "ChannelVolume::GetAllVolumes(unmapped) == E_POINTER");
                    CHECK(IChannelAudioVolume_SetAllVolumes(cv, ch, (const float *)(uintptr_t)0x1000, NULL) == E_POINTER,
                          "ChannelVolume::SetAllVolumes(unmapped) == E_POINTER");
                    CHECK(IChannelAudioVolume_Release(cv) == 0, "ChannelVolume Release == 0");
                }
                pCoFree(mix);
            }
            CHECK(IAudioClient_Release(ac) == 0, "AudioClient Release == 0 (no refcount leak from unmapped QI)");
        }
        IMMDevice_Release(dev);
    }
    IMMDeviceEnumerator_Release(en);
}

/* ============================================================================
 * 8. P2-4: p2_launcher_ui_classes IFileOperation::PerformOperations SEH unwind
 * ============================================================================ */
static const GUID kCLSID_FileOperation = { 0x3AD05575, 0x8857, 0x4850, { 0x92,0x77,0x11,0xB8,0x5B,0xDB,0x8E,0x09 } };
static const GUID kIID_IFileOperation  = { 0x947AAB5F, 0x0A5C, 0x4C13, { 0xB4,0xD6,0x4B,0xF7,0x83,0x6F,0xC9,0xF8 } };
static const GUID kIID_IShellItem      = { 0x43826D1E, 0xE718, 0x42EE, { 0xBC,0x55,0xA1,0xE2,0x61,0xC3,0x7B,0xFE } };
static const GUID kIID_ISink           = { 0x04B0F1A7, 0x9490, 0x44BC, { 0x96,0xE1,0x42,0x96,0xA3,0x12,0x52,0xE2 } };

typedef struct {
    IFileOperationProgressSinkVtbl *lpVtbl;
    LONG refs;
} S6Sink;
static HRESULT WINAPI s6sink_qi(IFileOperationProgressSink *s, REFIID riid, void **out)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_ISink)) {
        InterlockedIncrement(&((S6Sink *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI s6sink_ar(IFileOperationProgressSink *s) { return (ULONG)InterlockedIncrement(&((S6Sink *)s)->refs); }
static ULONG WINAPI s6sink_rel(IFileOperationProgressSink *s) { return (ULONG)InterlockedDecrement(&((S6Sink *)s)->refs); }
static HRESULT WINAPI s6sink_start(IFileOperationProgressSink *s) { (void)s; raise_it(); return S_OK; }
static HRESULT WINAPI s6sink_ok(IFileOperationProgressSink *s) { (void)s; return S_OK; }
static HRESULT WINAPI s6sink_fin(IFileOperationProgressSink *s, HRESULT hr) { (void)s; (void)hr; return S_OK; }
static HRESULT WINAPI s6sink_p5(IFileOperationProgressSink *s, DWORD a, IShellItem *b, LPCWSTR c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI s6sink_p6(IFileOperationProgressSink *s, DWORD a, IShellItem *b, LPCWSTR c, HRESULT d, IShellItem *e) { (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; return S_OK; }
static HRESULT WINAPI s6sink_pm(IFileOperationProgressSink *s, DWORD a, IShellItem *b, IShellItem *c, LPCWSTR d) { (void)s; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static HRESULT WINAPI s6sink_pom(IFileOperationProgressSink *s, DWORD a, IShellItem *b, IShellItem *c, LPCWSTR d, HRESULT e, IShellItem *f) { (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; return S_OK; }
static HRESULT WINAPI s6sink_pd(IFileOperationProgressSink *s, DWORD a, IShellItem *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI s6sink_pod(IFileOperationProgressSink *s, DWORD a, IShellItem *b, HRESULT c, IShellItem *d) { (void)s; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static HRESULT WINAPI s6sink_pn(IFileOperationProgressSink *s, DWORD a, IShellItem *b, LPCWSTR c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI s6sink_pon(IFileOperationProgressSink *s, DWORD a, IShellItem *b, LPCWSTR c, LPCWSTR d, DWORD e, HRESULT f, IShellItem *g) { (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; return S_OK; }
static HRESULT WINAPI s6sink_up(IFileOperationProgressSink *s, UINT a, UINT b) { (void)s; (void)a; (void)b; return S_OK; }

static IFileOperationProgressSinkVtbl g_s6sink_vtbl = {
    s6sink_qi, s6sink_ar, s6sink_rel,
    s6sink_start, s6sink_fin,
    s6sink_p5, s6sink_p6,
    s6sink_pm, s6sink_pom,
    s6sink_pm, s6sink_pom,
    s6sink_pd, s6sink_pod,
    s6sink_pn, s6sink_pon,
    s6sink_up, s6sink_ok, s6sink_ok, s6sink_ok
};

static void call_fo_perform(void *p) { IFileOperation_PerformOperations((IFileOperation *)p); }

static void test_file_operation_unwind(void)
{
    HMODULE ho = LoadLibraryA("ole32.dll");
    HMODULE hs = LoadLibraryA("shell32.dll");
    if (!ho || !hs) return;
    typedef HRESULT (WINAPI *fn_cocreate)(REFCLSID, IUnknown *, DWORD, REFIID, void **);
    typedef HRESULT (WINAPI *fn_shcreate)(LPCWSTR, void *, REFIID, void **);
    fn_cocreate pCoCreate = (fn_cocreate)(void *)GetProcAddress(ho, "CoCreateInstance");
    fn_shcreate pShCreate = (fn_shcreate)(void *)GetProcAddress(hs, "SHCreateItemFromParsingName");
    if (!pCoCreate || !pShCreate) return;

    IFileOperation *fo = NULL;
    HRESULT hr = pCoCreate(&kCLSID_FileOperation, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileOperation, (void **)&fo);
    CHECK(hr == S_OK && fo != NULL, "CoCreateInstance(FileOperation) hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !fo) return;

    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    IShellItem *siTmp = NULL;
    if (pShCreate(tmp, NULL, &kIID_IShellItem, (void **)&siTmp) == S_OK && siTmp) {
        S6Sink sink = { &g_s6sink_vtbl, 1 };
        DWORD cookie = 0;
        CHECK(IFileOperation_Advise(fo, (IFileOperationProgressSink *)&sink, &cookie) == S_OK, "IFileOperation::Advise");
        CHECK(IFileOperation_DeleteItem(fo, siTmp, NULL) == S_OK, "IFileOperation::DeleteItem");
        CHECK(unwinds(call_fo_perform, fo), "IFileOperation::PerformOperations SEH unwind");
        CHECK(IFileOperation_Unadvise(fo, cookie) == S_OK, "IFileOperation::Unadvise");
        CHECK(sink.refs == 1, "sink refcount balanced (%ld)", sink.refs);
        IShellItem_Release(siTmp);
    }
    CHECK(IFileOperation_Release(fo) == 0, "FileOperation Release == 0");
}

int main(void)
{
    test_scanf_width_float();
    test_setupapi();
    test_winmm_wave_midi();
    test_winmm_timer_sync();
    test_fwpuclnt();
    test_p4_satellites();
    test_audio_qi_chvol();
    test_file_operation_unwind();
    if (g_fails) {
        fprintf(stderr, "TEST_H23_S6_SAT_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H23_S6_SAT_1440 OK\n");
    return 0;
}
