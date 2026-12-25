/*
 * Hunt-11 Wave 1E Regression Test (H11U-1, H11U-2, H11U-6, H11U-7, H11U-11, H11U-12):
 *   1. H11U-1  : Re-entrant midiOutClose inside MOM_DONE (midiOutLongMsg), MIM_DATA
 *                (midiOutShortMsg virtual loopback), and MIM_LONGDATA (midiOutLongMsg virtual
 *                loopback) must not self-deadlock on MidiOutUse.
 *   2. H11U-6  : midiOutLongMsg and midiStreamOut MEVT_LONGMSG use nothrow allocation
 *                (returns MMSYSERR_NOMEM on i386 VA exhaustion instead of std::terminate).
 *   3. H11U-7  : Unwind (longjmp / TerminateThread) out of installed IME callbacks
 *                (ImeEscape / ImeSelect) and ImmEnumInputContext must not leak
 *                ime_mod_guard::in_use or imc::refs.
 *   4. H11U-11 : CtfImmGetGlobalIMEStatus writes guest outputs off imm_lock so concurrent
 *                VirtualProtect(PAGE_NOACCESS) does not abort (tt_host_fault_fatal) or
 *                leak imm_lock.
 *   5. H11U-12 : TerminateThread during MCI_PLAY | MCI_WAIT must release d->waiters so
 *                MCI_CLOSE destroys Device and closes its WAV file handle instead of leaking.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <imm.h>
#include <setjmp.h>
#include <stdint.h>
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

#define WAIT_MS 2000

/* =========================================================================
 * Exported IME entry points (this .exe acts as a self-contained IME DLL)
 * ========================================================================= */
typedef struct {
    DWORD dwPrivateDataSize, fdwProperty, fdwConversionCaps, fdwSentenceCaps;
    DWORD fdwUICaps, fdwSCSCaps, fdwSelectCaps;
} H11_IMEINFO;

typedef struct {
    HWND hWnd;
    BOOL fOpen;
    POINT ptStatusWndPos;
    POINT ptSoftKbdPos;
    DWORD fdwConversion;
    DWORD fdwSentence;
    BYTE lfFont[92]; /* union { LOGFONTA; LOGFONTW } */
    COMPOSITIONFORM cfCompForm;
    CANDIDATEFORM cfCandForm[4];
    HIMCC hCompStr;
    HIMCC hCandInfo;
    HIMCC hGuideLine;
    HIMCC hPrivate;
    DWORD dwNumMsgBuf;
    HIMCC hMsgBuf;
    DWORD fdwInit;
    DWORD dwReserve[3];
} H11_INPUTCONTEXT;

#ifdef __i386__
#define EXP_SYM(n) "_" n
#else
#define EXP_SYM(n) n
#endif

static volatile LONG g_ime_destroy_count = 0;
static volatile LONG g_escape_mode = 0;       /* 0=normal, 1=longjmp, 2=unload+longjmp, 3=wait_for_terminate */
static volatile LONG g_select_false_jmp = 0;
static volatile LONG g_notify_destroy_jmp = 0;
static volatile LONG g_setcomp_destroy_jmp = 0;
static HKL g_escape_hkl = NULL;
static HANDLE g_escape_entered = NULL;
static HANDLE g_escape_gate = NULL;
static jmp_buf g_ime_jmp;

BOOL WINAPI h11_ImeInquire(H11_IMEINFO *info, WCHAR *cls, DWORD flags) __asm__(EXP_SYM("ImeInquire"));
BOOL WINAPI h11_ImeDestroy(UINT force) __asm__(EXP_SYM("ImeDestroy"));
LRESULT WINAPI h11_ImeEscape(HIMC himc, UINT esc, void *data) __asm__(EXP_SYM("ImeEscape"));
BOOL WINAPI h11_ImeSelect(HIMC himc, BOOL sel) __asm__(EXP_SYM("ImeSelect"));
BOOL WINAPI h11_NotifyIME(HIMC himc, DWORD action, DWORD index, DWORD value) __asm__(EXP_SYM("NotifyIME"));
BOOL WINAPI h11_ImeSetCompositionString(HIMC himc, DWORD index, const void *comp, DWORD clen, const void *read, DWORD rlen) __asm__(EXP_SYM("ImeSetCompositionString"));

__asm__(
    ".section .drectve\n"
    ".ascii \" -export:ImeInquire -export:ImeDestroy -export:ImeEscape -export:ImeSelect -export:NotifyIME -export:ImeSetCompositionString\"\n"
    ".text\n"
);

BOOL WINAPI h11_ImeInquire(H11_IMEINFO *info, WCHAR *cls, DWORD flags)
{
    (void)flags;
    memset(info, 0, sizeof *info);
    info->fdwProperty = IME_PROP_UNICODE;
    wcscpy(cls, L"H11W1E_ImeUI");
    return TRUE;
}

BOOL WINAPI h11_ImeDestroy(UINT force)
{
    (void)force;
    InterlockedIncrement(&g_ime_destroy_count);
    return TRUE;
}

LRESULT WINAPI h11_ImeEscape(HIMC himc, UINT esc, void *data)
{
    (void)himc; (void)esc; (void)data;
    LONG mode = g_escape_mode;
    if (mode == 1) {
        longjmp(g_ime_jmp, 1);
    } else if (mode == 2) {
        UnloadKeyboardLayout(g_escape_hkl);
        longjmp(g_ime_jmp, 2);
    } else if (mode == 3) {
        SetEvent(g_escape_entered);
        WaitForSingleObject(g_escape_gate, 5000);
    }
    return 1;
}

BOOL WINAPI h11_ImeSelect(HIMC himc, BOOL sel)
{
    (void)himc;
    if (!sel && g_select_false_jmp) {
        longjmp(g_ime_jmp, 3);
    }
    return TRUE;
}

BOOL WINAPI h11_NotifyIME(HIMC himc, DWORD action, DWORD index, DWORD value)
{
    (void)action; (void)index; (void)value;
    if (g_notify_destroy_jmp) {
        g_notify_destroy_jmp = 0;
        ImmDestroyContext(himc);
        longjmp(g_ime_jmp, 4);
    }
    return TRUE;
}

BOOL WINAPI h11_ImeSetCompositionString(HIMC himc, DWORD index, const void *comp, DWORD clen, const void *read, DWORD rlen)
{
    (void)index; (void)comp; (void)clen; (void)read; (void)rlen;
    if (g_setcomp_destroy_jmp) {
        g_setcomp_destroy_jmp = 0;
        ImmDestroyContext(himc);
        longjmp(g_ime_jmp, 5);
    }
    return TRUE;
}

/* =========================================================================
 * Subprocess helper
 * ========================================================================= */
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
        CHECK(0, "CreateProcess(%s) err=%lu", arg, (unsigned long)GetLastError());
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

/* =========================================================================
 * 1. H11U-1: Re-entrant midiOutClose inside MOM_DONE / MIM_DATA / MIM_LONGDATA
 * ========================================================================= */
static HMIDIOUT g_h11u1_out = NULL;
static volatile MMRESULT g_h11u1_close_res = 999;
static volatile LONG g_h11u1_cb_hit = 0;

static void CALLBACK h11u1_out_cb(HMIDIOUT hmo, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)inst; (void)p1; (void)p2;
    if (msg == MOM_DONE) {
        InterlockedIncrement(&g_h11u1_cb_hit);
        g_h11u1_close_res = midiOutClose(hmo);
    }
}

static DWORD WINAPI h11u1_mom_done_worker(void *arg)
{
    (void)arg;
    static BYTE sysex[] = { 0xF0, 0x7E, 0x7F, 0x09, 0x01, 0xF7 };
    MIDIHDR hdr;
    memset(&hdr, 0, sizeof hdr);
    hdr.lpData = (LPSTR)sysex;
    hdr.dwBufferLength = sizeof sysex;
    MMRESULT r = midiOutPrepareHeader(g_h11u1_out, &hdr, sizeof hdr);
    if (r != MMSYSERR_NOERROR) return 100 + r;
    r = midiOutLongMsg(g_h11u1_out, &hdr, sizeof hdr);
    return r;
}

static void CALLBACK h11u1_in_cb(HMIDIIN hmi, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)hmi; (void)inst; (void)p1; (void)p2;
    if (msg == MIM_DATA || msg == MIM_LONGDATA) {
        InterlockedIncrement(&g_h11u1_cb_hit);
        g_h11u1_close_res = midiOutClose(g_h11u1_out);
    }
}

static DWORD WINAPI h11u1_virt_short_worker(void *arg)
{
    (void)arg;
    return midiOutShortMsg(g_h11u1_out, 0x00403C90u);
}

static DWORD WINAPI h11u1_virt_long_worker(void *arg)
{
    (void)arg;
    static BYTE sysex[] = { 0xF0, 0x7E, 0x7F, 0x09, 0x01, 0xF7 };
    MIDIHDR hdr;
    memset(&hdr, 0, sizeof hdr);
    hdr.lpData = (LPSTR)sysex;
    hdr.dwBufferLength = sizeof sysex;
    MMRESULT r = midiOutPrepareHeader(g_h11u1_out, &hdr, sizeof hdr);
    if (r != MMSYSERR_NOERROR) return 100 + r;
    return midiOutLongMsg(g_h11u1_out, &hdr, sizeof hdr);
}

static void test_h11u1_reentrant_midiout_close(void)
{
    /* 1a: midiOutLongMsg -> MOM_DONE -> midiOutClose(h) */
    g_h11u1_out = NULL;
    g_h11u1_close_res = 999;
    g_h11u1_cb_hit = 0;
    MMRESULT r = midiOutOpen(&g_h11u1_out, MIDI_MAPPER, (DWORD_PTR)h11u1_out_cb, 0, CALLBACK_FUNCTION);
    CHECK(r == MMSYSERR_NOERROR, "H11U-1a midiOutOpen=%u", r);
    if (r == MMSYSERR_NOERROR) {
        HANDLE t = CreateThread(NULL, 0, h11u1_mom_done_worker, NULL, 0, NULL);
        DWORD w = WaitForSingleObject(t, WAIT_MS);
        CHECK(w == WAIT_OBJECT_0, "H11U-1a midiOutLongMsg MOM_DONE re-entrant midiOutClose deadlocked (w=%lu)", (unsigned long)w);
        if (w == WAIT_OBJECT_0) {
            DWORD ec = 99;
            GetExitCodeThread(t, &ec);
            CHECK(ec == MMSYSERR_NOERROR, "H11U-1a worker rc=%lu", (unsigned long)ec);
            CHECK(g_h11u1_cb_hit == 1, "H11U-1a MOM_DONE hit=%ld", g_h11u1_cb_hit);
            CHECK(g_h11u1_close_res == MMSYSERR_NOERROR, "H11U-1a re-entrant midiOutClose=%u", g_h11u1_close_res);
        } else {
            TerminateThread(t, 1);
            WaitForSingleObject(t, 1000);
        }
        CloseHandle(t);
    }

    /* 1b: midiOutShortMsg (virtual) -> MIM_DATA -> midiOutClose(hOut) */
    SetEnvironmentVariableA("TITANIA_VIRTUAL_MIDI", "1");
    UINT nout = midiOutGetNumDevs(), nin = midiInGetNumDevs();
    CHECK(nout >= 2 && nin >= 1, "H11U-1b virtual MIDI ports missing (out=%u in=%u)", nout, nin);
    if (nout >= 2 && nin >= 1) {
        HMIDIIN hin = NULL;
        g_h11u1_out = NULL;
        g_h11u1_close_res = 999;
        g_h11u1_cb_hit = 0;
        r = midiOutOpen(&g_h11u1_out, nout - 1, 0, 0, CALLBACK_NULL);
        MMRESULT ri = midiInOpen(&hin, nin - 1, (DWORD_PTR)h11u1_in_cb, 0, CALLBACK_FUNCTION);
        CHECK(r == MMSYSERR_NOERROR && ri == MMSYSERR_NOERROR, "H11U-1b open out=%u in=%u", r, ri);
        if (r == MMSYSERR_NOERROR && ri == MMSYSERR_NOERROR) {
            CHECK(midiInStart(hin) == MMSYSERR_NOERROR, "H11U-1b midiInStart");
            HANDLE t = CreateThread(NULL, 0, h11u1_virt_short_worker, NULL, 0, NULL);
            DWORD w = WaitForSingleObject(t, WAIT_MS);
            CHECK(w == WAIT_OBJECT_0, "H11U-1b midiOutShortMsg MIM_DATA re-entrant midiOutClose deadlocked (w=%lu)", (unsigned long)w);
            if (w == WAIT_OBJECT_0) {
                DWORD ec = 99;
                GetExitCodeThread(t, &ec);
                CHECK(ec == MMSYSERR_NOERROR, "H11U-1b worker rc=%lu", (unsigned long)ec);
                CHECK(g_h11u1_cb_hit == 1, "H11U-1b MIM_DATA hit=%ld", g_h11u1_cb_hit);
                CHECK(g_h11u1_close_res == MMSYSERR_NOERROR, "H11U-1b re-entrant midiOutClose=%u", g_h11u1_close_res);
            } else {
                TerminateThread(t, 1);
                WaitForSingleObject(t, 1000);
            }
            CloseHandle(t);
            midiInStop(hin);
            midiInClose(hin);
        }

        /* 1c: midiOutLongMsg (virtual) -> MIM_LONGDATA -> midiOutClose(hOut) */
        hin = NULL;
        g_h11u1_out = NULL;
        g_h11u1_close_res = 999;
        g_h11u1_cb_hit = 0;
        static BYTE in_buf[64];
        MIDIHDR ihdr;
        memset(&ihdr, 0, sizeof ihdr);
        ihdr.lpData = (LPSTR)in_buf;
        ihdr.dwBufferLength = sizeof in_buf;
        r = midiOutOpen(&g_h11u1_out, nout - 1, 0, 0, CALLBACK_NULL);
        ri = midiInOpen(&hin, nin - 1, (DWORD_PTR)h11u1_in_cb, 0, CALLBACK_FUNCTION);
        CHECK(r == MMSYSERR_NOERROR && ri == MMSYSERR_NOERROR, "H11U-1c open out=%u in=%u", r, ri);
        if (r == MMSYSERR_NOERROR && ri == MMSYSERR_NOERROR) {
            CHECK(midiInPrepareHeader(hin, &ihdr, sizeof ihdr) == MMSYSERR_NOERROR, "H11U-1c in prep");
            CHECK(midiInAddBuffer(hin, &ihdr, sizeof ihdr) == MMSYSERR_NOERROR, "H11U-1c in add");
            CHECK(midiInStart(hin) == MMSYSERR_NOERROR, "H11U-1c in start");
            HANDLE t = CreateThread(NULL, 0, h11u1_virt_long_worker, NULL, 0, NULL);
            DWORD w = WaitForSingleObject(t, WAIT_MS);
            CHECK(w == WAIT_OBJECT_0, "H11U-1c midiOutLongMsg MIM_LONGDATA re-entrant midiOutClose deadlocked (w=%lu)", (unsigned long)w);
            if (w == WAIT_OBJECT_0) {
                DWORD ec = 99;
                GetExitCodeThread(t, &ec);
                CHECK(ec == MMSYSERR_NOERROR, "H11U-1c worker rc=%lu", (unsigned long)ec);
                CHECK(g_h11u1_cb_hit == 1, "H11U-1c MIM_LONGDATA hit=%ld", g_h11u1_cb_hit);
                CHECK(g_h11u1_close_res == MMSYSERR_NOERROR, "H11U-1c re-entrant midiOutClose=%u", g_h11u1_close_res);
            } else {
                TerminateThread(t, 1);
                WaitForSingleObject(t, 1000);
            }
            CloseHandle(t);
            midiInReset(hin);
            midiInUnprepareHeader(hin, &ihdr, sizeof ihdr);
            midiInClose(hin);
        }
    }
}

/* =========================================================================
 * 2. H11U-6: midiOutLongMsg & midiStreamOut MEVT_LONGMSG nothrow alloc
 * ========================================================================= */
static int subproc_h11u6_oom(void)
{
    /* Exhaust 32-bit VA with MEM_RESERVE so a 16 MiB heap allocation fails cleanly with MMSYSERR_NOMEM */
    enum { BIG = 16u << 20 };
    BYTE *src = (BYTE *)VirtualAlloc(NULL, BIG, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!src) return 2;
    src[0] = 0xF0;
    src[BIG - 1] = 0xF7;
    HMIDIOUT h = NULL;
    MMRESULT r = midiOutOpen(&h, MIDI_MAPPER, 0, 0, CALLBACK_NULL);
    if (r != MMSYSERR_NOERROR) return 3;
    MIDIHDR hdr;
    memset(&hdr, 0, sizeof hdr);
    hdr.lpData = (LPSTR)src;
    hdr.dwBufferLength = BIG;
    r = midiOutPrepareHeader(h, &hdr, sizeof hdr);
    if (r != MMSYSERR_NOERROR) return 4;

    void *resv[512];
    int nresv = 0;
    SIZE_T chunk = 64u << 20;
    while (chunk >= (8u << 20) && nresv < 512) {
        void *p = VirtualAlloc(NULL, chunk, MEM_RESERVE, PAGE_NOACCESS);
        if (p) resv[nresv++] = p;
        else chunk >>= 1;
    }
    MMRESULT lr = midiOutLongMsg(h, &hdr, sizeof hdr);
    for (int i = 0; i < nresv; i++) VirtualFree(resv[i], 0, MEM_RELEASE);
    midiOutUnprepareHeader(h, &hdr, sizeof hdr);
    midiOutClose(h);
    VirtualFree(src, 0, MEM_RELEASE);
    /* Must return MMSYSERR_NOMEM (7) or succeed if host had >16 MiB free, never SIGABRT! */
    return (lr == MMSYSERR_NOMEM || lr == MMSYSERR_NOERROR) ? 0 : (10 + (int)lr);
}

static void test_h11u6_midi_alloc(void)
{
    /* Normal zero-length and non-empty midiOutLongMsg + midiStreamOut MEVT_LONGMSG */
    HMIDIOUT h = NULL;
    MMRESULT r = midiOutOpen(&h, MIDI_MAPPER, 0, 0, CALLBACK_NULL);
    CHECK(r == MMSYSERR_NOERROR, "H11U-6 midiOutOpen=%u", r);
    if (r == MMSYSERR_NOERROR) {
        BYTE sysex[6] = { 0xF0, 0x7E, 0x7F, 0x09, 0x01, 0xF7 };
        MIDIHDR hdr;
        memset(&hdr, 0, sizeof hdr);
        hdr.lpData = (LPSTR)sysex;
        hdr.dwBufferLength = 0;
        CHECK(midiOutPrepareHeader(h, &hdr, sizeof hdr) == MMSYSERR_NOERROR, "H11U-6 zero prep");
        CHECK(midiOutLongMsg(h, &hdr, sizeof hdr) == MMSYSERR_NOERROR, "H11U-6 zero longmsg");
        CHECK(midiOutUnprepareHeader(h, &hdr, sizeof hdr) == MMSYSERR_NOERROR, "H11U-6 zero unprep");

        hdr.dwBufferLength = sizeof sysex;
        CHECK(midiOutPrepareHeader(h, &hdr, sizeof hdr) == MMSYSERR_NOERROR, "H11U-6 sysex prep");
        CHECK(midiOutLongMsg(h, &hdr, sizeof hdr) == MMSYSERR_NOERROR, "H11U-6 sysex longmsg");
        CHECK(midiOutUnprepareHeader(h, &hdr, sizeof hdr) == MMSYSERR_NOERROR, "H11U-6 sysex unprep");
        midiOutClose(h);
    }

    /* Stream MEVT_LONGMSG smoke */
    HMIDISTRM hs = NULL;
    UINT dev = 0;
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    r = midiStreamOpen(&hs, &dev, 1, (DWORD_PTR)ev, 0, CALLBACK_EVENT);
    CHECK(r == MMSYSERR_NOERROR, "H11U-6 midiStreamOpen=%u", r);
    if (r == MMSYSERR_NOERROR) {
        /* 12-byte MIDIEVENT header + 8-byte padded SysEx (6 bytes) */
        DWORD evbuf[5];
        evbuf[0] = 0; /* delta */
        evbuf[1] = 0; /* stream id */
        evbuf[2] = ((DWORD)MEVT_LONGMSG << 24) | 6u;
        BYTE *pay = (BYTE *)&evbuf[3];
        pay[0] = 0xF0; pay[1] = 0x7E; pay[2] = 0x7F; pay[3] = 0x09; pay[4] = 0x01; pay[5] = 0xF7; pay[6] = 0; pay[7] = 0;
        MIDIHDR shdr;
        memset(&shdr, 0, sizeof shdr);
        shdr.lpData = (LPSTR)evbuf;
        shdr.dwBufferLength = sizeof evbuf;
        shdr.dwBytesRecorded = sizeof evbuf;
        ResetEvent(ev);
        CHECK(midiOutPrepareHeader((HMIDIOUT)hs, &shdr, sizeof shdr) == MMSYSERR_NOERROR, "H11U-6 stream prep");
        CHECK(midiStreamOut(hs, &shdr, sizeof shdr) == MMSYSERR_NOERROR, "H11U-6 stream out");
        CHECK(midiStreamRestart(hs) == MMSYSERR_NOERROR, "H11U-6 stream restart");
        DWORD deadline = GetTickCount() + WAIT_MS;
        while (!(shdr.dwFlags & MHDR_DONE) && (int)(deadline - GetTickCount()) > 0)
            WaitForSingleObject(ev, 50);
        CHECK((shdr.dwFlags & MHDR_DONE) != 0, "H11U-6 stream MEVT_LONGMSG done");
        midiStreamStop(hs);
        midiOutUnprepareHeader((HMIDIOUT)hs, &shdr, sizeof shdr);
        midiStreamClose(hs);
    }
    CloseHandle(ev);

#ifdef __i386__
    DWORD code = 99;
    int ok = run_subproc("h11u6_oom", 4000, &code);
    CHECK(ok && code == 0, "H11U-6 i386 OOM subprocess failed/aborted (ok=%d code=%lu)", ok, (unsigned long)code);
#endif
}

/* =========================================================================
 * 3. H11U-7: imm.cpp UnwindUndo on ime_mod_guard::in_use and imc::refs
 * ========================================================================= */
typedef H11_INPUTCONTEXT *(WINAPI *fn_ImmLockIMC)(HIMC);
typedef BOOL (WINAPI *fn_ImmUnlockIMC)(HIMC);
typedef BOOL (WINAPI *fn_ImmFreeLayout)(HKL);
typedef BOOL (WINAPI *fn_ImmActivateLayout)(HKL);

static HIMC g_enum_target = NULL;
static jmp_buf g_enum_jmp;
static BOOL CALLBACK h11u7_enum_cb(HIMC himc, LPARAM lparam)
{
    (void)lparam;
    if (himc == g_enum_target) {
        ImmDestroyContext(himc);
        longjmp(g_enum_jmp, 1);
    }
    return TRUE;
}

static DWORD WINAPI h11u7_term_worker(void *arg)
{
    HKL hkl = (HKL)arg;
    HIMC himc = ImmCreateContext();
    ImmEscapeW(hkl, himc, IME_ESC_QUERY_SUPPORT, NULL);
    ImmDestroyContext(himc);
    return 0;
}

static void test_h11u7_imm_unwind(void)
{
    HMODULE himm = GetModuleHandleA("imm32.dll");
    fn_ImmLockIMC pLockIMC = (fn_ImmLockIMC)GetProcAddress(himm, "ImmLockIMC");
    fn_ImmUnlockIMC pUnlockIMC = (fn_ImmUnlockIMC)GetProcAddress(himm, "ImmUnlockIMC");
    fn_ImmFreeLayout pFreeLayout = (fn_ImmFreeLayout)GetProcAddress(himm, "ImmFreeLayout");
    fn_ImmActivateLayout pActLayout = (fn_ImmActivateLayout)GetProcAddress(himm, "ImmActivateLayout");
    CHECK(pLockIMC && pUnlockIMC && pFreeLayout && pActLayout, "H11U-7 imm32 exports missing");
    if (!pLockIMC || !pUnlockIMC || !pFreeLayout || !pActLayout) return;

    /* Ensure this thread has a default IME window so ImmLockIMC works on custom IMCs */
    HWND hwnd = CreateWindowW(L"STATIC", L"h11u7", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "H11U-7 CreateWindowW");
    ImmGetDefaultIMEWnd(hwnd);

    /* 7b: ImmEnumInputContext longjmp unwind must not leak imc::refs */
    HIMC c_enum = ImmCreateContext();
    CHECK(c_enum != NULL, "H11U-7b ImmCreateContext");
    H11_INPUTCONTEXT *ic = pLockIMC(c_enum);
    CHECK(ic != NULL && ic->hCompStr != NULL, "H11U-7b ImmLockIMC");
    HIMCC hcomp_enum = ic ? ic->hCompStr : NULL;
    if (ic) pUnlockIMC(c_enum);
    CHECK(hcomp_enum && GlobalSize(hcomp_enum) > 0, "H11U-7b hCompStr alive before enum");
    g_enum_target = c_enum;
    if (setjmp(g_enum_jmp) == 0) {
        ImmEnumInputContext(0, h11u7_enum_cb, 0);
        CHECK(0, "H11U-7b enum callback did not longjmp");
    }
    /* Trigger any deferred IMC cleanup */
    HIMC probe = ImmCreateContext();
    if (probe) ImmDestroyContext(probe);
    CHECK(GlobalSize(hcomp_enum) == 0, "H11U-7b ImmEnumInputContext leaked imc::refs (hCompStr size=%lu)", (unsigned long)GlobalSize(hcomp_enum));

    /* 7a-1: ime_mod_guard::in_use longjmp unwind out of ImeEscape -> ImmFreeLayout must unload */
    WCHAR exe_path[MAX_PATH];
    GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    HKL hkl = ImmInstallIMEW(exe_path, L"H11U7_TestIME");
    CHECK(hkl != NULL, "H11U-7a ImmInstallIMEW");
    if (hkl) {
        HIMC c_esc = ImmCreateContext();
        LONG d0 = g_ime_destroy_count;
        g_escape_mode = 1;
        if (setjmp(g_ime_jmp) == 0) {
            ImmEscapeW(hkl, c_esc, IME_ESC_QUERY_SUPPORT, NULL);
            CHECK(0, "H11U-7a1 ImeEscape did not longjmp");
        }
        g_escape_mode = 0;
        CHECK(pFreeLayout(hkl), "H11U-7a1 ImmFreeLayout");
        CHECK(g_ime_destroy_count == d0 + 1, "H11U-7a1 ime_mod_guard::in_use leaked on longjmp (ImeDestroy=%ld expected %ld)", g_ime_destroy_count, d0 + 1);

        /* 7a-2: TerminateThread inside ImeEscape -> ImmFreeLayout must unload */
        g_escape_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_escape_gate = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_escape_mode = 3;
        d0 = g_ime_destroy_count;
        HANDLE wt = CreateThread(NULL, 0, h11u7_term_worker, (void *)hkl, 0, NULL);
        CHECK(WaitForSingleObject(g_escape_entered, WAIT_MS) == WAIT_OBJECT_0, "H11U-7a2 worker entered ImeEscape");
        CHECK(TerminateThread(wt, 0) && WaitForSingleObject(wt, WAIT_MS) == WAIT_OBJECT_0, "H11U-7a2 TerminateThread");
        CloseHandle(wt);
        g_escape_mode = 0;
        CloseHandle(g_escape_entered);
        CloseHandle(g_escape_gate);
        CHECK(pFreeLayout(hkl), "H11U-7a2 ImmFreeLayout after TerminateThread");
        CHECK(g_ime_destroy_count == d0 + 1, "H11U-7a2 ime_mod_guard::in_use leaked on TerminateThread (ImeDestroy=%ld expected %ld)", g_ime_destroy_count, d0 + 1);

        /* 7c: ImmDestroyContext longjmp unwind out of ImeSelect(FALSE) must not leak imc::refs */
        HIMC c_dest = ImmCreateContext();
        CHECK(c_dest != NULL, "H11U-7c ImmCreateContext");
        HKL prev_hkl = GetKeyboardLayout(0);
        pActLayout(hkl);
        ic = pLockIMC(c_dest);
        CHECK(ic != NULL && ic->hCompStr != NULL, "H11U-7c ImmLockIMC");
        HIMCC hcomp_dest = ic ? ic->hCompStr : NULL;
        if (ic) pUnlockIMC(c_dest);
        CHECK(hcomp_dest && GlobalSize(hcomp_dest) > 0, "H11U-7c hCompStr alive");
        g_select_false_jmp = 1;
        if (setjmp(g_ime_jmp) == 0) {
            ImmDestroyContext(c_dest);
            CHECK(0, "H11U-7c ImeSelect(FALSE) did not longjmp");
        }
        g_select_false_jmp = 0;
        CHECK(ImmDestroyContext(c_dest), "H11U-7c second ImmDestroyContext");
        probe = ImmCreateContext();
        if (probe) ImmDestroyContext(probe);
        CHECK(GlobalSize(hcomp_dest) == 0, "H11U-7c ImmDestroyContext leaked imc::refs (hCompStr size=%lu)", (unsigned long)GlobalSize(hcomp_dest));

        /* 7d: ImmNotifyIME -> NotifyIME calls ImmDestroyContext + longjmp -> must not leak imc_ref */
        HIMC c_notify = ImmCreateContext();
        CHECK(c_notify != NULL, "H11U-7d ImmCreateContext");
        ic = pLockIMC(c_notify);
        HIMCC hcomp_notify = ic ? ic->hCompStr : NULL;
        if (ic) pUnlockIMC(c_notify);
        CHECK(hcomp_notify && GlobalSize(hcomp_notify) > 0, "H11U-7d hCompStr alive");
        g_notify_destroy_jmp = 1;
        if (setjmp(g_ime_jmp) == 0) {
            ImmNotifyIME(c_notify, NI_COMPOSITIONSTR, CPS_CANCEL, 0);
            CHECK(0, "H11U-7d NotifyIME did not longjmp");
        }
        g_notify_destroy_jmp = 0;
        probe = ImmCreateContext();
        if (probe) ImmDestroyContext(probe);
        CHECK(GlobalSize(hcomp_notify) == 0, "H11U-7d ImmNotifyIME leaked imc_ref (hCompStr size=%lu)", (unsigned long)GlobalSize(hcomp_notify));

        /* 7e: ImmSetCompositionStringW -> ImeSetCompositionString calls ImmDestroyContext + longjmp -> must not leak imc_ref */
        HIMC c_setcomp = ImmCreateContext();
        CHECK(c_setcomp != NULL, "H11U-7e ImmCreateContext");
        ic = pLockIMC(c_setcomp);
        HIMCC hcomp_setcomp = ic ? ic->hCompStr : NULL;
        if (ic) pUnlockIMC(c_setcomp);
        CHECK(hcomp_setcomp && GlobalSize(hcomp_setcomp) > 0, "H11U-7e hCompStr alive");
        g_setcomp_destroy_jmp = 1;
        if (setjmp(g_ime_jmp) == 0) {
            ImmSetCompositionStringW(c_setcomp, SCS_SETSTR, L"a", 2, NULL, 0);
            CHECK(0, "H11U-7e ImeSetCompositionString did not longjmp");
        }
        g_setcomp_destroy_jmp = 0;
        probe = ImmCreateContext();
        if (probe) ImmDestroyContext(probe);
        CHECK(GlobalSize(hcomp_setcomp) == 0, "H11U-7e ImmSetCompositionStringW leaked imc_ref (hCompStr size=%lu)", (unsigned long)GlobalSize(hcomp_setcomp));

        pActLayout(prev_hkl);

        /* 7a-3: UnloadKeyboardLayout called INSIDE ImeEscape before longjmp -> next IMM call drains deferred unload */
        d0 = g_ime_destroy_count;
        g_escape_hkl = hkl;
        g_escape_mode = 2;
        if (setjmp(g_ime_jmp) == 0) {
            ImmEscapeW(hkl, c_esc, IME_ESC_QUERY_SUPPORT, NULL);
            CHECK(0, "H11U-7a3 ImeEscape did not longjmp");
        }
        g_escape_mode = 0;
        pFreeLayout(hkl);
        CHECK(g_ime_destroy_count == d0 + 1, "H11U-7a3 deferred IME unload did not drain (ImeDestroy=%ld expected %ld)", g_ime_destroy_count, d0 + 1);
        ImmDestroyContext(c_esc);
    }
    if (hwnd) DestroyWindow(hwnd);
}

/* =========================================================================
 * 4. H11U-11: CtfImmGetGlobalIMEStatus off-lock guest writes
 * ========================================================================= */
typedef LONG (WINAPI *fn_CtfImmGetGlobalIMEStatus)(DWORD *, DWORD *);
static volatile LONG g_h11u11_stop = 0;
static volatile LONG g_h11u11_faults = 0;
static BYTE *g_h11u11_page = NULL;
static volatile LONG g_h11u11_in_call = 0;
static jmp_buf g_h11u11_jmp;

static LONG CALLBACK h11u11_veh(EXCEPTION_POINTERS *ep)
{
    if (g_h11u11_in_call && ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        InterlockedIncrement(&g_h11u11_faults);
        g_h11u11_in_call = 0;
        longjmp(g_h11u11_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI h11u11_flipper(void *arg)
{
    (void)arg;
    DWORD oldp = 0;
    while (!g_h11u11_stop) {
        VirtualProtect(g_h11u11_page, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(g_h11u11_page, 4096, PAGE_READWRITE, &oldp);
    }
    return 0;
}

static DWORD WINAPI h11u11_lock_probe(void *arg)
{
    (void)arg;
    HIMC c = ImmCreateContext();
    if (!c) return 1;
    ImmDestroyContext(c);
    return 0;
}

static int subproc_h11u11_race(void)
{
    HMODULE himm = GetModuleHandleA("imm32.dll");
    fn_CtfImmGetGlobalIMEStatus pGetStatus = (fn_CtfImmGetGlobalIMEStatus)GetProcAddress(himm, "CtfImmGetGlobalIMEStatus");
    if (!pGetStatus) return 2;
    g_h11u11_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_h11u11_page) return 3;
    void *veh = AddVectoredExceptionHandler(1, h11u11_veh);
    HANDLE flip = CreateThread(NULL, 0, h11u11_flipper, NULL, 0, NULL);
    ULONGLONG end = GetTickCount64() + 180;
    while (GetTickCount64() < end) {
        if (setjmp(g_h11u11_jmp) == 0) {
            g_h11u11_in_call = 1;
            pGetStatus((DWORD *)g_h11u11_page, (DWORD *)(g_h11u11_page + 4));
            g_h11u11_in_call = 0;
        }
    }
    g_h11u11_stop = 1;
    WaitForSingleObject(flip, 1000);
    CloseHandle(flip);
    RemoveVectoredExceptionHandler(veh);
    VirtualFree(g_h11u11_page, 0, MEM_RELEASE);

    /* Verify imm_lock is NOT leaked: another thread can acquire it cleanly */
    HANDLE pt = CreateThread(NULL, 0, h11u11_lock_probe, NULL, 0, NULL);
    DWORD w = WaitForSingleObject(pt, 1500);
    DWORD ec = 99;
    if (w == WAIT_OBJECT_0) GetExitCodeThread(pt, &ec);
    else TerminateThread(pt, 1);
    CloseHandle(pt);
    return (w == WAIT_OBJECT_0 && ec == 0) ? 0 : 4;
}

static void test_h11u11_ctf_global_status(void)
{
    HMODULE himm = GetModuleHandleA("imm32.dll");
    fn_CtfImmGetGlobalIMEStatus pGetStatus = (fn_CtfImmGetGlobalIMEStatus)GetProcAddress(himm, "CtfImmGetGlobalIMEStatus");
    CHECK(pGetStatus != NULL, "H11U-11 CtfImmGetGlobalIMEStatus missing");
    if (!pGetStatus) return;

    DWORD st = 0xDEADBEEFu, conv = 0xDEADBEEFu;
    CHECK(pGetStatus(&st, &conv) == 0 && conv == 0, "H11U-11 normal CtfImmGetGlobalIMEStatus");

    DWORD code = 99;
    int ok = run_subproc("h11u11_race", 4000, &code);
    CHECK(ok && code == 0, "H11U-11 race subprocess crashed/deadlocked (ok=%d code=%lu)", ok, (unsigned long)code);
}

/* =========================================================================
 * 5. H11U-12: winmm_mci.cpp d->waiters leak on TerminateThread during MCI_PLAY|MCI_WAIT
 * ========================================================================= */
static int write_wav_seconds(const wchar_t *path, DWORD seconds)
{
    DWORD pcm_len = 8000u * seconds;
    DWORD riff_len = 36u + pcm_len;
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

static DWORD WINAPI h11u12_play_wait_worker(void *arg)
{
    const wchar_t *alias = (const wchar_t *)arg;
    wchar_t cmd[128];
    swprintf(cmd, 128, L"play %ls wait", alias);
    return mciSendStringW(cmd, NULL, 0, NULL);
}

static void test_h11u12_mci_waiters_terminate(void)
{
    wchar_t tmpdir[MAX_PATH], wav[MAX_PATH], cmd[MAX_PATH + 128], mode[64];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(wav, MAX_PATH, L"%lsh11u12_%lu.wav", tmpdir, (unsigned long)GetCurrentProcessId());
    CHECK(write_wav_seconds(wav, 3), "H11U-12 write wav");

    /* Ordering 1: TerminateThread while blocked in play...wait, THEN close -> Device & WAV handle must be freed */
    swprintf(cmd, MAX_PATH + 128, L"open \"%ls\" type waveaudio alias h11u12a", wav);
    MCIERROR me = mciSendStringW(cmd, NULL, 0, NULL);
    CHECK(me == 0, "H11U-12 open err=%lu", (unsigned long)me);
    if (me == 0) {
        HANDLE wt = CreateThread(NULL, 0, h11u12_play_wait_worker, (void *)L"h11u12a", 0, NULL);
        int playing = 0;
        ULONGLONG deadline = GetTickCount64() + WAIT_MS;
        while (GetTickCount64() < deadline) {
            mode[0] = 0;
            if (mciSendStringW(L"status h11u12a mode", mode, 64, NULL) == 0 && _wcsicmp(mode, L"playing") == 0) {
                playing = 1;
                break;
            }
            Sleep(5);
        }
        CHECK(playing, "H11U-12 device entered playing state");
        /* Brief settle so waiter thread is parked in pthread_cond_wait */
        Sleep(20);
        CHECK(TerminateThread(wt, 0) && WaitForSingleObject(wt, WAIT_MS) == WAIT_OBJECT_0, "H11U-12 TerminateThread");
        CloseHandle(wt);

        me = mciSendStringW(L"close h11u12a", NULL, 0, NULL);
        CHECK(me == 0, "H11U-12 close err=%lu", (unsigned long)me);

        /* If Device *d leaked (d->waiters stuck > 0), WavSource::f is STILL open so exclusive open fails with ERROR_SHARING_VIOLATION! */
        HANDLE excl = CreateFileW(wav, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD err = GetLastError();
        CHECK(excl != INVALID_HANDLE_VALUE, "H11U-12 Device/WavSource leaked after TerminateThread+close (excl open err=%lu)", (unsigned long)err);
        if (excl != INVALID_HANDLE_VALUE) CloseHandle(excl);
    }
    DeleteFileW(wav);
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "h11u6_oom") == 0) return subproc_h11u6_oom();
    if (argc == 2 && strcmp(argv[1], "h11u11_race") == 0) return subproc_h11u11_race();

    test_h11u1_reentrant_midiout_close();
    test_h11u6_midi_alloc();
    test_h11u7_imm_unwind();
    test_h11u11_ctf_global_status();
    test_h11u12_mci_waiters_terminate();

    if (g_fails == 0) {
        printf("TEST_H11_W1E_WINMM_IMM_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    printf("TEST_H11_W1E_WINMM_IMM_1440 FAILED (%d failures)\n", g_fails);
    fflush(stdout);
    return 1;
}
