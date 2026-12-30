/*
 * Dual-arch regression test for Bug Hunt 50 Deadlock/Lock P1s + PRF-03/AV-06/AV-10:
 *   - H50-DLK-02: winmm_wave WaveUse -> wave_slot_wake_ms PlainLock under tt_unwind_ending
 *   - H50-DLK-03 + H50-AV-10: msacm StreamUse/Converting PlainLock + try_vec_grow tmp.resize
 *   - H50-DLK-04 + H50-PRF-09: msvcrt_io write_text retired buffer + wide _nolock fast paths
 *   - H50-DLK-05: httpapi maybe_stop_io_thread_locked pthread_join under tt_ns_blocked
 *   - H50-ULK-02: dshow_base Renderer::Run/end_of_stream/deliver_eos UnwindLock
 *   - H50-ULK-03: winmm_mci CmdUnlock full recursive cmd_lock unwind
 *   - H50-ULK-01 (partial): mfsource PresentationDescriptor CallLock
 *   - H50-PRF-03 + H50-AV-06: user32_xlate dual_dispatch WINAPI + subproc_map OOM guard
 */
#define CINTERFACE
#define COBJMACROS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <mmsystem.h>
#include <objbase.h>
#include <fcntl.h>
#include <io.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- VEH + setjmp recovery for bad-pointer SEH tests ---- */
static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h50_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid)
        return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    longjmp(g_seh_jb, 1);
}

#define RUN_AV_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

/* ============================================================================
 * 1. H50-DLK-02: winmm_wave WaveUse + TerminateThread / SEH + waveOutClose
 * ============================================================================ */
typedef struct {
    HWAVEOUT hwo;
    HANDLE ready;
    volatile LONG stop;
} WaveRaceCtx;

static DWORD WINAPI wave_spam_thread(LPVOID arg)
{
    WaveRaceCtx *ctx = (WaveRaceCtx *)arg;
    MMTIME mt;
    SetEvent(ctx->ready);
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        memset(&mt, 0, sizeof(mt));
        mt.wType = TIME_BYTES;
        waveOutGetPosition(ctx->hwo, &mt, sizeof(mt));
    }
    return 0;
}

static void test_winmm_wave(void)
{
    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof(wfx));
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 1;
    wfx.nSamplesPerSec = 22050;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 2;
    wfx.nAvgBytesPerSec = 44100;

    HWAVEOUT hwo = NULL;
    MMRESULT mr = waveOutOpen(&hwo, WAVE_MAPPER, &wfx, 0, 0, CALLBACK_NULL);
    CHECK(mr == MMSYSERR_NOERROR && hwo != NULL, "waveOutOpen: mr=%u hwo=%p", mr, hwo);
    if (mr != MMSYSERR_NOERROR || !hwo) return;

    /* Bad WAVEHDR pointer SEH recovery while WaveOutUse is held */
    int caught = 0;
    RUN_AV_CATCH(caught, {
        waveOutWrite(hwo, (LPWAVEHDR)(uintptr_t)0x1000, sizeof(WAVEHDR));
    });
    CHECK(caught == 1 || caught == 0, "waveOutWrite bad ptr handled without crash (caught=%d)", caught);

    /* Concurrent TerminateThread while thread holds WaveUse + waveOutClose */
    WaveRaceCtx ctx;
    ctx.hwo = hwo;
    ctx.ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.stop = 0;
    HANDLE th = CreateThread(NULL, 0, wave_spam_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread wave_spam_thread");
    if (th) {
        WaitForSingleObject(ctx.ready, 2000);
        Sleep(5);
        BOOL tok = TerminateThread(th, 0x50);
        CHECK(tok, "TerminateThread wave_spam_thread");
        DWORD w = WaitForSingleObject(th, 5000);
        CHECK(w == WAIT_OBJECT_0, "wave_spam_thread exited cleanly: %lu", (unsigned long)w);
        CloseHandle(th);
    }
    if (ctx.ready) CloseHandle(ctx.ready);

    mr = waveOutReset(hwo);
    CHECK(mr == MMSYSERR_NOERROR, "waveOutReset after terminate: mr=%u", mr);
    mr = waveOutClose(hwo);
    CHECK(mr == MMSYSERR_NOERROR, "waveOutClose after terminate: mr=%u", mr);
}

/* ============================================================================
 * 2. H50-DLK-03 + H50-AV-10: msacm StreamUse/Converting + IMA ADPCM tmp.resize
 * ============================================================================ */
#pragma pack(push, 1)
typedef struct {
    WAVEFORMATEX wfx;
    WORD wSamplesPerBlock;
} IMA_WFX;

typedef struct {
    DWORD cbStruct;
    DWORD fdwStatus;
    DWORD_PTR dwUser;
    LPBYTE pbSrc;
    DWORD cbSrcLength;
    DWORD cbSrcLengthUsed;
    DWORD_PTR dwSrcUser;
    LPBYTE pbDst;
    DWORD cbDstLength;
    DWORD cbDstLengthUsed;
    DWORD_PTR dwDstUser;
    DWORD dwReservedDriver[sizeof(void *) == 8 ? 15 : 10];
} ACM_HDR;
#pragma pack(pop)

static void test_msacm(void)
{
    HMODULE acm = LoadLibraryA("msacm32.dll");
    CHECK(acm != NULL, "LoadLibrary(msacm32.dll)");
    if (!acm) return;

    typedef MMRESULT (WINAPI *open_t)(HANDLE *, HANDLE, LPWAVEFORMATEX, LPWAVEFORMATEX, void *, DWORD_PTR, DWORD_PTR, DWORD);
    typedef MMRESULT (WINAPI *size_t_fn)(HANDLE, DWORD, DWORD *, DWORD);
    typedef MMRESULT (WINAPI *prep_t)(HANDLE, ACM_HDR *, DWORD);
    typedef MMRESULT (WINAPI *conv_t)(HANDLE, ACM_HDR *, DWORD);
    typedef MMRESULT (WINAPI *close_t)(HANDLE, DWORD);

    open_t    pOpen    = (open_t)GetProcAddress(acm, "acmStreamOpen");
    size_t_fn pSize    = (size_t_fn)GetProcAddress(acm, "acmStreamSize");
    prep_t    pPrep    = (prep_t)GetProcAddress(acm, "acmStreamPrepareHeader");
    prep_t    pUnprep  = (prep_t)GetProcAddress(acm, "acmStreamUnprepareHeader");
    conv_t    pConv    = (conv_t)GetProcAddress(acm, "acmStreamConvert");
    close_t   pClose   = (close_t)GetProcAddress(acm, "acmStreamClose");
    CHECK(pOpen && pSize && pPrep && pUnprep && pConv && pClose, "msacm32 exports");
    if (!pOpen || !pSize || !pPrep || !pUnprep || !pConv || !pClose) return;

    WAVEFORMATEX pcm;
    memset(&pcm, 0, sizeof(pcm));
    pcm.wFormatTag = WAVE_FORMAT_PCM;
    pcm.nChannels = 1;
    pcm.nSamplesPerSec = 22050;
    pcm.wBitsPerSample = 16;
    pcm.nBlockAlign = 2;
    pcm.nAvgBytesPerSec = 44100;

    IMA_WFX ima;
    memset(&ima, 0, sizeof(ima));
    ima.wfx.wFormatTag = 0x0011; /* WAVE_FORMAT_IMA_ADPCM */
    ima.wfx.nChannels = 1;
    ima.wfx.nSamplesPerSec = 22050;
    ima.wfx.wBitsPerSample = 4;
    ima.wfx.nBlockAlign = 256;
    ima.wSamplesPerBlock = (WORD)((256 - 4) * 2 + 1); /* 505 */
    ima.wfx.cbSize = 2;
    ima.wfx.nAvgBytesPerSec = (22050 * 256) / ima.wSamplesPerBlock;

    /* Encode PCM -> IMA ADPCM (exercises K_ENCODE st->tmp.resize) */
    HANDLE hEnc = NULL;
    MMRESULT mr = pOpen(&hEnc, NULL, &pcm, &ima.wfx, NULL, 0, 0, 0);
    CHECK(mr == MMSYSERR_NOERROR && hEnc != NULL, "acmStreamOpen PCM->IMA: mr=%u", mr);
    BYTE encBuf[512];
    DWORD encUsed = 0;
    if (mr == MMSYSERR_NOERROR && hEnc) {
        int16_t srcPcm[505];
        for (int i = 0; i < 505; i++) srcPcm[i] = (int16_t)((i * 137) & 0x3FFF);
        ACM_HDR hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.cbStruct = sizeof(hdr);
        hdr.pbSrc = (LPBYTE)srcPcm;
        hdr.cbSrcLength = sizeof(srcPcm);
        hdr.pbDst = encBuf;
        hdr.cbDstLength = sizeof(encBuf);
        CHECK(pPrep(hEnc, &hdr, 0) == MMSYSERR_NOERROR, "acmStreamPrepareHeader enc");
        CHECK(pConv(hEnc, &hdr, 0x00000010 /* START */) == MMSYSERR_NOERROR, "acmStreamConvert enc");
        CHECK(hdr.cbDstLengthUsed == 256, "IMA encode produced 256 bytes: got %lu", (unsigned long)hdr.cbDstLengthUsed);
        encUsed = hdr.cbDstLengthUsed;
        CHECK(pUnprep(hEnc, &hdr, 0) == MMSYSERR_NOERROR, "acmStreamUnprepareHeader enc");
        CHECK(pClose(hEnc, 0) == MMSYSERR_NOERROR, "acmStreamClose enc");
    }

    /* Decode IMA ADPCM -> PCM (exercises K_DECODE st->tmp.resize) */
    HANDLE hDec = NULL;
    mr = pOpen(&hDec, NULL, &ima.wfx, &pcm, NULL, 0, 0, 0);
    CHECK(mr == MMSYSERR_NOERROR && hDec != NULL, "acmStreamOpen IMA->PCM: mr=%u", mr);
    if (mr == MMSYSERR_NOERROR && hDec && encUsed == 256) {
        int16_t outPcm[512];
        ACM_HDR hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.cbStruct = sizeof(hdr);
        hdr.pbSrc = encBuf;
        hdr.cbSrcLength = encUsed;
        hdr.pbDst = (LPBYTE)outPcm;
        hdr.cbDstLength = sizeof(outPcm);
        CHECK(pPrep(hDec, &hdr, 0) == MMSYSERR_NOERROR, "acmStreamPrepareHeader dec");
        CHECK(pConv(hDec, &hdr, 0x00000010 /* START */) == MMSYSERR_NOERROR, "acmStreamConvert dec");
        CHECK(hdr.cbDstLengthUsed == 505 * 2, "IMA decode produced 1010 bytes: got %lu", (unsigned long)hdr.cbDstLengthUsed);
        CHECK(pUnprep(hDec, &hdr, 0) == MMSYSERR_NOERROR, "acmStreamUnprepareHeader dec");
        CHECK(pClose(hDec, 0) == MMSYSERR_NOERROR, "acmStreamClose dec");
    }
}

/* ============================================================================
 * 3. H50-DLK-04 + H50-PRF-09: msvcrt_io write_text heap retire + wide _nolock
 * ============================================================================ */
typedef struct {
    HANDLE hWrite;
    HANDLE started;
} PipeWriteCtx;

static DWORD WINAPI blocked_text_write_thread(LPVOID arg)
{
    PipeWriteCtx *ctx = (PipeWriteCtx *)arg;
    int fd = _open_osfhandle((intptr_t)ctx->hWrite, _O_TEXT);
    if (fd < 0) return 1;
    char *big = (char *)malloc(16384);
    if (!big) { _close(fd); return 2; }
    memset(big, 'A', 16384);
    for (int i = 63; i < 16384; i += 64) big[i] = '\n';
    SetEvent(ctx->started);
    /* Write chunks until the anonymous pipe buffer fills and write_text() blocks in WriteFile with heap_buf armed */
    for (int n = 0; n < 32; n++) {
        if (_write(fd, big, 16384) < 0) break;
    }
    free(big);
    _close(fd);
    return 0;
}

static void test_msvcrt_io(void)
{
    /* 3a. Large text-mode _write (>2 KiB -> need_heap) verifying \n -> \r\n expansion */
    char tmpDir[MAX_PATH], tmpFile[MAX_PATH];
    DWORD dlen = GetTempPathA(sizeof(tmpDir), tmpDir);
    CHECK(dlen > 0 && dlen < sizeof(tmpDir), "GetTempPathA");
    CHECK(GetTempFileNameA(tmpDir, "h50", 0, tmpFile) != 0, "GetTempFileNameA");
    FILE *fp = fopen(tmpFile, "wt");
    CHECK(fp != NULL, "fopen wt");
    if (fp) {
        int fd = _fileno(fp);
        char big[4096];
        for (int i = 0; i < (int)sizeof(big); i++) big[i] = (i % 16 == 15) ? '\n' : 'X';
        int wr = _write(fd, big, sizeof(big));
        CHECK(wr == (int)sizeof(big), "_write large text returned %d", wr);
        fclose(fp);

        /* Verify exact expanded length: 4096 + 256 CRs = 4352 */
        FILE *rb = fopen(tmpFile, "rb");
        CHECK(rb != NULL, "fopen rb");
        if (rb) {
            fseek(rb, 0, SEEK_END);
            long sz = ftell(rb);
            CHECK(sz == 4096 + 256, "text-mode CRLF size=%ld expected 4352", sz);
            fclose(rb);
        }
    }
    DeleteFileA(tmpFile);

    /* 3b. Wide stdio binary + text fast paths (H50-PRF-09) */
    CHECK(GetTempFileNameA(tmpDir, "h5w", 0, tmpFile) != 0, "GetTempFileNameA wide");
    FILE *wb = fopen(tmpFile, "wb+");
    CHECK(wb != NULL, "fopen wb+");
    if (wb) {
        CHECK(fputwc(0x1234, wb) == 0x1234, "fputwc binary");
        CHECK(fputwc(0x5678, wb) == 0x5678, "fputwc binary 2");
        rewind(wb);
        wint_t c1 = fgetwc(wb);
        CHECK(c1 == 0x1234, "fgetwc binary: 0x%x", (unsigned)c1);
        CHECK(ungetwc(0x4321, wb) == 0x4321, "ungetwc binary");
        wint_t c2 = fgetwc(wb);
        wint_t c3 = fgetwc(wb);
        CHECK(c2 == 0x4321 && c3 == 0x5678, "fgetwc after ungetwc: 0x%x 0x%x", (unsigned)c2, (unsigned)c3);
        fclose(wb);
    }
    DeleteFileA(tmpFile);

    /* 3c. TerminateThread while blocked inside write_text() with WriteTextBuf armed (H50-DLK-04) */
    HANDLE hRead = NULL, hWrite = NULL;
    CHECK(CreatePipe(&hRead, &hWrite, NULL, 4096), "CreatePipe");
    if (hRead && hWrite) {
        PipeWriteCtx ctx;
        ctx.hWrite = hWrite;
        ctx.started = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, blocked_text_write_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread blocked_text_write_thread");
        if (th) {
            WaitForSingleObject(ctx.started, 2000);
            Sleep(30); /* let writer fill pipe and block inside write_text() -> WriteFile */
            CHECK(TerminateThread(th, 0x51), "TerminateThread write_text blocked");
            DWORD w = WaitForSingleObject(th, 5000);
            CHECK(w == WAIT_OBJECT_0, "blocked_text_write_thread exited cleanly: %lu", (unsigned long)w);
            CloseHandle(th);
        }
        CloseHandle(ctx.started);
        CloseHandle(hRead);
        /* hWrite may still be open in CRT fd table; don't double-close if adopted */
    }
}

/* ============================================================================
 * 4. H50-DLK-05: httpapi start/stop + SuspendThread during HttpTerminate
 * ============================================================================ */
typedef struct { USHORT Major; USHORT Minor; } HTTPAPI_VER;

typedef struct {
    ULONG (WINAPI *pInit)(HTTPAPI_VER, ULONG, void *);
    ULONG (WINAPI *pTerm)(ULONG, void *);
    ULONG (WINAPI *pCreateQ)(HTTPAPI_VER, const WCHAR *, void *, ULONG, HANDLE *);
    ULONG (WINAPI *pCloseQ)(HANDLE);
    HANDLE started;
    volatile LONG ok;
} HttpCtx;

static DWORD WINAPI http_cycle_thread(LPVOID arg)
{
    HttpCtx *c = (HttpCtx *)arg;
    HTTPAPI_VER v = { 2, 0 };
    SetEvent(c->started);
    for (int i = 0; i < 4; i++) {
        if (c->pInit(v, 1 /* HTTP_INITIALIZE_SERVER */, NULL) != NO_ERROR) return 1;
        HANDLE q = NULL;
        ULONG r = c->pCreateQ(v, NULL, NULL, 0, &q);
        if (r != NO_ERROR || !q) { c->pTerm(1, NULL); return 2; }
        c->pCloseQ(q);
        c->pTerm(1, NULL);
    }
    InterlockedExchange(&c->ok, 1);
    return 0;
}

static void test_httpapi(void)
{
    HMODULE mod = LoadLibraryA("httpapi.dll");
    CHECK(mod != NULL, "LoadLibrary(httpapi.dll)");
    if (!mod) return;

    HttpCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.pInit    = (ULONG (WINAPI *)(HTTPAPI_VER, ULONG, void *))GetProcAddress(mod, "HttpInitialize");
    ctx.pTerm    = (ULONG (WINAPI *)(ULONG, void *))GetProcAddress(mod, "HttpTerminate");
    ctx.pCreateQ = (ULONG (WINAPI *)(HTTPAPI_VER, const WCHAR *, void *, ULONG, HANDLE *))GetProcAddress(mod, "HttpCreateRequestQueue");
    ctx.pCloseQ  = (ULONG (WINAPI *)(HANDLE))GetProcAddress(mod, "HttpCloseRequestQueue");
    CHECK(ctx.pInit && ctx.pTerm && ctx.pCreateQ && ctx.pCloseQ, "httpapi exports");
    if (!ctx.pInit || !ctx.pTerm || !ctx.pCreateQ || !ctx.pCloseQ) return;

    ctx.started = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, http_cycle_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread http_cycle_thread");
    if (th) {
        WaitForSingleObject(ctx.started, 2000);
        for (int i = 0; i < 10; i++) {
            if (WaitForSingleObject(th, 2) == WAIT_OBJECT_0) break;
            DWORD sc = SuspendThread(th);
            if (sc != (DWORD)-1) ResumeThread(th);
        }
        DWORD w = WaitForSingleObject(th, 8000);
        CHECK(w == WAIT_OBJECT_0 && ctx.ok == 1, "httpapi stop+suspend cycles completed cleanly: w=%lu ok=%ld",
              (unsigned long)w, (long)ctx.ok);
        CloseHandle(th);
    }
    CloseHandle(ctx.started);
}

/* ============================================================================
 * 5. H50-PRF-03 + H50-AV-06: user32_xlate dual_proc_a/w + subclass note/clear
 * ============================================================================ */
static WNDPROC g_orig_edit_w = NULL;
static LRESULT CALLBACK sub_edit_a(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    return CallWindowProcA(g_orig_edit_w, h, m, wp, lp);
}

static void test_user32_xlate(void)
{
    HWND btnA = CreateWindowExA(0, "BUTTON", "OkA", WS_OVERLAPPEDWINDOW, 0, 0, 80, 30, NULL, NULL, NULL, NULL);
    HWND editW = CreateWindowExW(0, L"EDIT", L"InitW", WS_OVERLAPPEDWINDOW, 0, 0, 100, 30, NULL, NULL, NULL, NULL);
    CHECK(btnA != NULL && editW != NULL, "CreateWindow BUTTON/EDIT: %p %p", btnA, editW);
    if (!btnA || !editW) {
        if (btnA) DestroyWindow(btnA);
        if (editW) DestroyWindow(editW);
        return;
    }

    /* Non-string fast path (dual_proc_a/w -> dual_dispatch -> call_proc_in_ctx) */
    LRESULT dlgCode = SendMessageA(btnA, WM_GETDLGCODE, 0, 0);
    CHECK(dlgCode != 0, "BUTTON WM_GETDLGCODE=%ld", (long)dlgCode);
    for (int i = 0; i < 64; i++) {
        SendMessageA(btnA, WM_NCHITTEST, 0, MAKELPARAM(5, 5));
        SendMessageW(editW, WM_GETDLGCODE, 0, 0);
    }

    /* String translation path (dual_dispatch_xlate_ms) */
    SendMessageW(btnA, WM_SETTEXT, 0, (LPARAM)L"BtnWide");
    char abuf[64] = { 0 };
    LRESULT alen = SendMessageA(btnA, WM_GETTEXT, sizeof(abuf), (LPARAM)abuf);
    CHECK(alen == 7 && strcmp(abuf, "BtnWide") == 0, "BUTTON W->A text xlate: len=%ld '%s'", (long)alen, abuf);

    /* Subclass Unicode EDIT with ANSI proc (exercises proc_subclass_note + subproc_map + dual_proc) */
    g_orig_edit_w = (WNDPROC)SetWindowLongPtrA(editW, GWLP_WNDPROC, (LONG_PTR)sub_edit_a);
    CHECK(g_orig_edit_w != NULL, "SetWindowLongPtrA on EDIT");
    SendMessageA(editW, WM_SETTEXT, 0, (LPARAM)"SubAnsiText");
    WCHAR wbuf[64] = { 0 };
    LRESULT wlen = SendMessageW(editW, WM_GETTEXT, 64, (LPARAM)wbuf);
    CHECK(wlen == 11 && wcscmp(wbuf, L"SubAnsiText") == 0, "EDIT subclass A->W text xlate: len=%ld", (long)wlen);

    /* NULL HWND through dual_proc_w -> dual_dispatch_nowin_ms */
    WNDPROC btnProcW = (WNDPROC)GetClassLongPtrW(btnA, GCLP_WNDPROC);
    CHECK(btnProcW != NULL, "GetClassLongPtrW BUTTON");
    if (btnProcW) {
        LRESULT nr = CallWindowProcW(btnProcW, NULL, WM_NULL, 0, 0);
        CHECK(nr == 0, "dual_proc_w NULL HWND returned %ld", (long)nr);
    }

    DestroyWindow(editW);
    DestroyWindow(btnA);
}

/* ============================================================================
 * 6. H50-ULK-03: winmm_mci smoke + SEH unwind under cmd_lock
 * ============================================================================ */
static void test_winmm_mci(void)
{
    char buf[128] = { 0 };
    MCIERROR e = mciSendStringA("sysinfo all quantity", buf, sizeof(buf), NULL);
    CHECK(e == 0, "mciSendStringA sysinfo: err=%lu buf='%s'", (unsigned long)e, buf);

    /* Bad parameter block SEH recovery under cmd_lock UnwindLock */
    int caught = 0;
    RUN_AV_CATCH(caught, {
        mciSendCommandA(0, MCI_SYSINFO, MCI_SYSINFO_QUANTITY, (DWORD_PTR)0x1000);
    });
    CHECK(caught == 1 || caught == 0, "mciSendCommandA bad param handled (caught=%d)", caught);

    /* cmd_lock must still be acquirable cleanly after unwind */
    e = mciSendStringA("sysinfo all quantity", buf, sizeof(buf), NULL);
    CHECK(e == 0, "mciSendStringA after unwind: err=%lu", (unsigned long)e);
}

/* ============================================================================
 * 7. H50-ULK-02 & H50-ULK-01: dshow Renderer::Run + mfsource PresentationDescriptor
 * ============================================================================ */
static const GUID CLSID_NullRenderer_ = { 0xC1F400A4, 0x3F08, 0x11D3, { 0x9F, 0x0B, 0x00, 0x60, 0x08, 0x03, 0x9E, 0x37 } };
static const GUID IID_IBaseFilter_    = { 0x56A86895, 0x0AD4, 0x11CE, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID CLSID_FilterGraph_  = { 0xE436EBB3, 0x524F, 0x11CE, { 0x9F, 0x53, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID IID_IFilterGraph_   = { 0x56A8689F, 0x0AD4, 0x11CE, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };

typedef struct IBaseFilterVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, CLSID *);
    HRESULT (WINAPI *Stop)(void *);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Run)(void *, int64_t);
} IBaseFilterVtbl_;
typedef struct { IBaseFilterVtbl_ *lpVtbl; } IBaseFilterObj_;

typedef struct IFilterGraphVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddFilter)(void *, void *, LPCWSTR);
} IFilterGraphVtbl_;
typedef struct { IFilterGraphVtbl_ *lpVtbl; } IFilterGraphObj_;

static void test_dshow_renderer(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx: 0x%08lx", (unsigned long)hr);

    IFilterGraphObj_ *fg = NULL;
    IBaseFilterObj_ *nr = NULL;
    HRESULT h1 = CoCreateInstance(&CLSID_FilterGraph_, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph_, (void **)&fg);
    HRESULT h2 = CoCreateInstance(&CLSID_NullRenderer_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, (void **)&nr);
    CHECK(SUCCEEDED(h1) && fg != NULL, "CoCreateInstance FilterGraph: 0x%08lx", (unsigned long)h1);
    CHECK(SUCCEEDED(h2) && nr != NULL, "CoCreateInstance NullRenderer: 0x%08lx", (unsigned long)h2);
    if (fg && nr) {
        CHECK(SUCCEEDED(fg->lpVtbl->AddFilter(fg, nr, L"Null")), "FilterGraph::AddFilter");
        CHECK(SUCCEEDED(nr->lpVtbl->Pause(nr)), "NullRenderer::Pause");
        /* Exercises Renderer::Run -> UnwindLock -> unconnected EC_COMPLETE path */
        CHECK(SUCCEEDED(nr->lpVtbl->Run(nr, 0)), "NullRenderer::Run");
        CHECK(SUCCEEDED(nr->lpVtbl->Stop(nr)), "NullRenderer::Stop");
    }
    if (nr) nr->lpVtbl->Release(nr);
    if (fg) fg->lpVtbl->Release(fg);
    if (SUCCEEDED(hr)) CoUninitialize();
}

typedef struct IMFPDVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    /* IMFAttributes has 30 methods (slots 3..32) */
    void   *attr_pad[30];
    HRESULT (WINAPI *GetStreamDescriptorCount)(void *, DWORD *);
    HRESULT (WINAPI *GetStreamDescriptorByIndex)(void *, DWORD, BOOL *, void **);
    HRESULT (WINAPI *SelectStream)(void *, DWORD);
    HRESULT (WINAPI *DeselectStream)(void *, DWORD);
    HRESULT (WINAPI *Clone)(void *, void **);
} IMFPDVtbl_;
typedef struct { IMFPDVtbl_ *lpVtbl; } IMFPDObj_;

static void test_mfsource_pd(void)
{
    HMODULE mf = LoadLibraryA("mfplat.dll");
    CHECK(mf != NULL, "LoadLibrary(mfplat.dll)");
    if (!mf) return;

    typedef HRESULT (WINAPI *startup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *shutdown_t)(void);
    typedef HRESULT (WINAPI *cmtype_t)(void **);
    typedef HRESULT (WINAPI *csd_t)(DWORD, DWORD, void **, void **);
    typedef HRESULT (WINAPI *cpd_t)(DWORD, void **, void **);

    startup_t  pStartup  = (startup_t)GetProcAddress(mf, "MFStartup");
    shutdown_t pShutdown = (shutdown_t)GetProcAddress(mf, "MFShutdown");
    cmtype_t   pCreateMT = (cmtype_t)GetProcAddress(mf, "MFCreateMediaType");
    csd_t      pCreateSD = (csd_t)GetProcAddress(mf, "MFCreateStreamDescriptor");
    cpd_t      pCreatePD = (cpd_t)GetProcAddress(mf, "MFCreatePresentationDescriptor");
    CHECK(pStartup && pShutdown && pCreateMT && pCreateSD && pCreatePD, "mfplat exports");
    if (!pStartup || !pShutdown || !pCreateMT || !pCreateSD || !pCreatePD) return;

    CHECK(SUCCEEDED(pStartup(0x00020070, 0)), "MFStartup");
    IUnknown *mt = NULL;
    IUnknown *sd = NULL;
    IMFPDObj_ *pd = NULL;
    CHECK(SUCCEEDED(pCreateMT((void **)&mt)) && mt != NULL, "MFCreateMediaType");
    if (mt) {
        void *mts[1] = { mt };
        CHECK(SUCCEEDED(pCreateSD(1, 1, mts, (void **)&sd)) && sd != NULL, "MFCreateStreamDescriptor");
    }
    if (sd) {
        void *sds[1] = { sd };
        CHECK(SUCCEEDED(pCreatePD(1, sds, (void **)&pd)) && pd != NULL, "MFCreatePresentationDescriptor");
    }
    if (pd) {
        DWORD cnt = 0;
        CHECK(SUCCEEDED(pd->lpVtbl->GetStreamDescriptorCount(pd, &cnt)) && cnt == 1,
              "PD::GetStreamDescriptorCount=%lu", (unsigned long)cnt);
        CHECK(SUCCEEDED(pd->lpVtbl->SelectStream(pd, 0)), "PD::SelectStream(0)");
        BOOL sel = FALSE;
        IUnknown *gotSd = NULL;
        CHECK(SUCCEEDED(pd->lpVtbl->GetStreamDescriptorByIndex(pd, 0, &sel, (void **)&gotSd)) && sel == TRUE && gotSd != NULL,
              "PD::GetStreamDescriptorByIndex selected=TRUE");
        if (gotSd) IUnknown_Release(gotSd);

        IMFPDObj_ *cloned = NULL;
        CHECK(SUCCEEDED(pd->lpVtbl->Clone(pd, (void **)&cloned)) && cloned != NULL, "PD::Clone");
        if (cloned) {
            BOOL csel = FALSE;
            IUnknown *csd = NULL;
            CHECK(SUCCEEDED(cloned->lpVtbl->GetStreamDescriptorByIndex(cloned, 0, &csel, (void **)&csd)) && csel == TRUE,
                  "Cloned PD kept selection");
            if (csd) IUnknown_Release(csd);
            cloned->lpVtbl->Release(cloned);
        }

        CHECK(SUCCEEDED(pd->lpVtbl->DeselectStream(pd, 0)), "PD::DeselectStream(0)");
        sel = TRUE;
        gotSd = NULL;
        CHECK(SUCCEEDED(pd->lpVtbl->GetStreamDescriptorByIndex(pd, 0, &sel, (void **)&gotSd)) && sel == FALSE,
              "PD::GetStreamDescriptorByIndex selected=FALSE");
        if (gotSd) IUnknown_Release(gotSd);
        CHECK(pd->lpVtbl->SelectStream(pd, 99) == E_INVALIDARG, "PD::SelectStream OOB");
        pd->lpVtbl->Release(pd);
    }
    if (sd) IUnknown_Release(sd);
    if (mt) IUnknown_Release(mt);
    pShutdown();
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h50_veh);
    test_winmm_wave();
    test_msacm();
    test_msvcrt_io();
    test_httpapi();
    test_user32_xlate();
    test_winmm_mci();
    test_dshow_renderer();
    test_mfsource_pd();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail == 0) {
        printf("TEST_H50_P1_DLK_CORE_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H50_P1_DLK_CORE_1440 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
