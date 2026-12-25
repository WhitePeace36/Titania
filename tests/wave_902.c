/*
 * Wave 902 regression tests: winmm Win11 26100 Wine conformance parity
 *  1. MCI AVIVideo defaults to MCI_FORMAT_FRAMES (3), reports exact frame length/position,
 *     validates play/seek/step frame bounds, and supports MCI_STEP (forward/reverse/MCI_TEST).
 *  2. MCI MPEGVideo default video window creation/style/size/visibility on MCI_PLAY,
 *     MCI_WHERE (SOURCE/DESTINATION/WINDOW), MCI_PUT (DESTINATION), and MCI_WINDOW
 *     (HWND invalid/external/default, STATE SW_MINIMIZE, TEXT) without leaking windows.
 *  3. PlaySoundW/A decodes compressed RIFF WAV formats (MS GSM 6.10) via FFmpeg fallback
 *     and rejects hostile/unmapped string pointers safely without faulting.
 *  4. MCI_WHERE / MCI_PUT / MCI_WINDOW / MCI_STEP hostile/NULL parameter-block safety.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL [L%d]: %s\n", __LINE__, (msg)); g_fails++; } \
} while (0)

static jmp_buf w902_jb;
static volatile LONG w902_armed;
static LONG CALLBACK w902_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || !w902_armed) return EXCEPTION_CONTINUE_SEARCH;
    w902_armed = 0;
    longjmp(w902_jb, 1);
}
#define W902_EXPECT_AV(call, msg) do { \
    int av_ = 0; \
    if (!setjmp(w902_jb)) { w902_armed = 1; (void)(call); } else av_ = 1; \
    w902_armed = 0; \
    CHECK(av_ == 1, msg); \
} while (0)

#ifndef MCI_TEST
#define MCI_TEST                    0x00000020u
#endif
#ifndef MCI_FORMAT_FRAMES
#define MCI_FORMAT_FRAMES           3u
#endif
#ifndef MCI_DGV_OPEN_WS
#define MCI_DGV_OPEN_WS             0x00010000u
#define MCI_DGV_OPEN_PARENT         0x00020000u
#endif
#ifndef MCI_DGV_RECT
#define MCI_DGV_RECT                0x00010000u
#define MCI_DGV_PUT_DESTINATION     0x00040000u
#define MCI_DGV_WHERE_SOURCE        0x00020000u
#define MCI_DGV_WHERE_DESTINATION   0x00040000u
#define MCI_DGV_WHERE_WINDOW        0x00200000u
#define MCI_DGV_WINDOW_HWND         0x00010000u
#define MCI_DGV_WINDOW_STATE        0x00040000u
#define MCI_DGV_WINDOW_TEXT         0x00080000u
#define MCI_DGV_STEP_REVERSE        0x00010000u
#define MCI_DGV_STEP_FRAMES         0x00020000u
#define MCI_DGV_STATUS_HWND         0x00004001u
#endif
#ifndef MCIERR_NO_WINDOW
#define MCIERR_NO_WINDOW            346u
#endif

#pragma pack(push, 1)
typedef struct {
    DWORD_PTR dwCallback;
    MCIDEVICEID wDeviceID;
    LPCWSTR lpstrDeviceType;
    LPCWSTR lpstrElementName;
    LPCWSTR lpstrAlias;
    DWORD dwStyle;
    HWND hWndParent;
} W902_DGV_OPEN_PARMSW;

typedef struct {
    DWORD_PTR dwCallback;
    RECT rc;
} W902_DGV_RECT_PARMS;

typedef struct {
    DWORD_PTR dwCallback;
    HWND hWnd;
    UINT nCmdShow;
    LPCWSTR lpstrText;
} W902_DGV_WINDOW_PARMSW;

typedef struct {
    DWORD_PTR dwCallback;
    DWORD dwFrames;
} W902_DGV_STEP_PARMS;
#pragma pack(pop)

static void put_le16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

/* Synthesize a valid 4-frame 16x16 uncompressed RGB24 AVI at 24 fps */
static BOOL write_test_avi(const WCHAR *path)
{
    enum { W = 16, H = 16, NFRAMES = 4, FPS = 24, FRAME_SZ = W * H * 3 };
    uint32_t movi_data = NFRAMES * (8 + FRAME_SZ);
    uint32_t strl_data = 4 + (8 + 56) + (8 + 40);
    uint32_t hdrl_data = 4 + (8 + 56) + (8 + strl_data);
    uint32_t riff_data = 4 + (8 + hdrl_data) + (8 + movi_data);
    uint32_t total = 8 + riff_data;
    uint8_t *buf = (uint8_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, total);
    if (!buf) return FALSE;
    uint8_t *p = buf;

    memcpy(p, "RIFF", 4); put_le32(p + 4, riff_data); memcpy(p + 8, "AVI ", 4); p += 12;
    memcpy(p, "LIST", 4); put_le32(p + 4, hdrl_data); memcpy(p + 8, "hdrl", 4); p += 12;
    /* avih (56 bytes) */
    memcpy(p, "avih", 4); put_le32(p + 4, 56); p += 8;
    put_le32(p + 0, 1000000 / FPS);  /* dwMicroSecPerFrame */
    put_le32(p + 16, NFRAMES);       /* dwTotalFrames */
    put_le32(p + 24, 1);             /* dwStreams */
    put_le32(p + 28, FRAME_SZ);      /* dwSuggestedBufferSize */
    put_le32(p + 32, W);             /* dwWidth */
    put_le32(p + 36, H);             /* dwHeight */
    p += 56;
    /* LIST strl */
    memcpy(p, "LIST", 4); put_le32(p + 4, strl_data); memcpy(p + 8, "strl", 4); p += 12;
    /* strh (56 bytes) */
    memcpy(p, "strh", 4); put_le32(p + 4, 56); p += 8;
    memcpy(p + 0, "vids", 4);
    memcpy(p + 4, "DIB ", 4);
    put_le32(p + 20, 1);             /* dwScale */
    put_le32(p + 24, FPS);           /* dwRate */
    put_le32(p + 32, NFRAMES);       /* dwLength */
    put_le32(p + 36, FRAME_SZ);      /* dwSuggestedBufferSize */
    put_le16(p + 52, W);             /* rcFrame.right */
    put_le16(p + 54, H);             /* rcFrame.bottom */
    p += 56;
    /* strf: BITMAPINFOHEADER (40 bytes) */
    memcpy(p, "strf", 4); put_le32(p + 4, 40); p += 8;
    put_le32(p + 0, 40);             /* biSize */
    put_le32(p + 4, W);              /* biWidth */
    put_le32(p + 8, H);              /* biHeight */
    put_le16(p + 12, 1);             /* biPlanes */
    put_le16(p + 14, 24);            /* biBitCount */
    put_le32(p + 20, FRAME_SZ);      /* biSizeImage */
    p += 40;
    /* LIST movi */
    memcpy(p, "LIST", 4); put_le32(p + 4, movi_data); memcpy(p + 8, "movi", 4); p += 12;
    for (int i = 0; i < NFRAMES; i++) {
        memcpy(p, "00db", 4); put_le32(p + 4, FRAME_SZ); p += 8;
        memset(p, (uint8_t)(i * 32), FRAME_SZ);
        p += FRAME_SZ;
    }

    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    BOOL ok = FALSE;
    if (f != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        ok = WriteFile(f, buf, total, &wr, NULL) && wr == total;
        CloseHandle(f);
    }
    HeapFree(GetProcessHeap(), 0, buf);
    return ok;
}

static void test_mci_avi_frames_and_step(const WCHAR *avi_path)
{
    W902_DGV_OPEN_PARMSW op;
    memset(&op, 0, sizeof(op));
    op.lpstrDeviceType = L"AVIVideo";
    op.lpstrElementName = avi_path;
    MCIERROR err = mciSendCommandW(0, MCI_OPEN, MCI_OPEN_ELEMENT | MCI_OPEN_TYPE, (DWORD_PTR)&op);
    if (err == MCIERR_CANNOT_LOAD_DRIVER) {
        printf("wave_902: FFmpeg unavailable, skipping MCI video tests\n");
        return;
    }
    CHECK(err == 0, "MCI_OPEN AVIVideo");
    if (err) return;
    MCIDEVICEID id = op.wDeviceID;

    MCI_STATUS_PARMS st;
    memset(&st, 0, sizeof(st));
    st.dwItem = MCI_STATUS_TIME_FORMAT;
    CHECK(mciSendCommandW(id, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)&st) == 0, "AVIVideo status time format");
    CHECK(st.dwReturn == MCI_FORMAT_FRAMES, "AVIVideo default time format is MCI_FORMAT_FRAMES (3)");

    st.dwItem = MCI_STATUS_LENGTH;
    CHECK(mciSendCommandW(id, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)&st) == 0, "AVIVideo status length");
    CHECK(st.dwReturn == 4, "AVIVideo length is 4 frames");

    /* MCI_PLAY / MCI_SEEK range validation in frames */
    MCI_PLAY_PARMS pl;
    memset(&pl, 0, sizeof(pl));
    pl.dwTo = 5;
    CHECK(mciSendCommandW(id, MCI_PLAY, MCI_TO | MCI_WAIT, (DWORD_PTR)&pl) == MCIERR_OUTOFRANGE,
          "AVIVideo play to frames+1 -> MCIERR_OUTOFRANGE");
    pl.dwTo = 4;
    CHECK(mciSendCommandW(id, MCI_PLAY, MCI_TO | MCI_WAIT, (DWORD_PTR)&pl) == 0, "AVIVideo play to frames");

    st.dwItem = MCI_STATUS_POSITION;
    CHECK(mciSendCommandW(id, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)&st) == 0 && st.dwReturn == 4,
          "AVIVideo position after play == 4");

    MCI_SEEK_PARMS sk;
    memset(&sk, 0, sizeof(sk));
    sk.dwTo = 5;
    CHECK(mciSendCommandW(id, MCI_SEEK, MCI_TO, (DWORD_PTR)&sk) == MCIERR_OUTOFRANGE,
          "AVIVideo seek to frames+1 -> MCIERR_OUTOFRANGE");
    CHECK(mciSendCommandW(id, MCI_SEEK, MCI_SEEK_TO_START | MCI_WAIT, (DWORD_PTR)&sk) == 0, "AVIVideo seek to start");

    /* MCI_STEP with MCI_TEST and live forward/reverse stepping */
    W902_DGV_STEP_PARMS step;
    memset(&step, 0, sizeof(step));
    step.dwFrames = 4;
    CHECK(mciSendCommandW(id, MCI_STEP, MCI_DGV_STEP_FRAMES | MCI_TEST, (DWORD_PTR)&step) == 0,
          "AVIVideo MCI_STEP test frames == 0");
    step.dwFrames = 5;
    CHECK(mciSendCommandW(id, MCI_STEP, MCI_DGV_STEP_FRAMES | MCI_TEST, (DWORD_PTR)&step) == MCIERR_OUTOFRANGE,
          "AVIVideo MCI_STEP test frames+1 -> MCIERR_OUTOFRANGE");

    /* MCI_TEST must not move position */
    st.dwItem = MCI_STATUS_POSITION;
    CHECK(mciSendCommandW(id, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)&st) == 0 && st.dwReturn == 0,
          "AVIVideo MCI_TEST keeps position 0");

    step.dwFrames = 2;
    CHECK(mciSendCommandW(id, MCI_STEP, MCI_DGV_STEP_FRAMES, (DWORD_PTR)&step) == 0, "AVIVideo step +2");
    CHECK(mciSendCommandW(id, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)&st) == 0 && st.dwReturn == 2,
          "AVIVideo position == 2 after step +2");

    step.dwFrames = 1;
    CHECK(mciSendCommandW(id, MCI_STEP, MCI_DGV_STEP_FRAMES | MCI_DGV_STEP_REVERSE, (DWORD_PTR)&step) == 0,
          "AVIVideo step -1");
    CHECK(mciSendCommandW(id, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)&st) == 0 && st.dwReturn == 1,
          "AVIVideo position == 1 after step -1");

    step.dwFrames = 2;
    CHECK(mciSendCommandW(id, MCI_STEP, MCI_DGV_STEP_FRAMES | MCI_DGV_STEP_REVERSE, (DWORD_PTR)&step) == MCIERR_OUTOFRANGE,
          "AVIVideo step -2 from frame 1 -> MCIERR_OUTOFRANGE");

    /* Time format switch frames <-> milliseconds */
    MCI_SET_PARMS sp;
    memset(&sp, 0, sizeof(sp));
    sp.dwTimeFormat = MCI_FORMAT_MILLISECONDS;
    CHECK(mciSendCommandW(id, MCI_SET, MCI_SET_TIME_FORMAT, (DWORD_PTR)&sp) == 0, "AVIVideo set time format ms");
    st.dwItem = MCI_STATUS_TIME_FORMAT;
    CHECK(mciSendCommandW(id, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)&st) == 0 && st.dwReturn == MCI_FORMAT_MILLISECONDS,
          "AVIVideo status time format == ms");
    sp.dwTimeFormat = MCI_FORMAT_FRAMES;
    CHECK(mciSendCommandW(id, MCI_SET, MCI_SET_TIME_FORMAT, (DWORD_PTR)&sp) == 0, "AVIVideo set time format frames");

    /* Hostile/NULL parameter-block checks (recorded Win11 26100 own-tests wave_902.c:237-241:
     * MCI_WHERE/WINDOW/STEP NULL/unmapped raise C0000005 in mciavi32; MCI_PUT DEST without RECT NULL -> 0) */
    {
        PVOID vh = AddVectoredExceptionHandler(1, w902_veh);
        W902_EXPECT_AV(mciSendCommandW(id, MCI_WHERE, MCI_DGV_WHERE_SOURCE, 0), "MCI_WHERE NULL raises C0000005");
        CHECK(mciSendCommandW(id, MCI_PUT, MCI_DGV_PUT_DESTINATION, 0) == 0, "MCI_PUT NULL (no RECT) -> 0");
        W902_EXPECT_AV(mciSendCommandW(id, MCI_WINDOW, MCI_DGV_WINDOW_HWND, 0), "MCI_WINDOW NULL raises C0000005");
        W902_EXPECT_AV(mciSendCommandW(id, MCI_STEP, MCI_DGV_STEP_FRAMES, 0), "MCI_STEP NULL raises C0000005");
        W902_EXPECT_AV(mciSendCommandW(id, MCI_WHERE, MCI_DGV_WHERE_SOURCE, (DWORD_PTR)0xDEAD0001u),
                       "MCI_WHERE unmapped ptr raises C0000005");
        if (vh) RemoveVectoredExceptionHandler(vh);
    }

    CHECK(mciSendCommandW(id, MCI_CLOSE, 0, 0) == 0, "MCI_CLOSE AVIVideo");
}

static void test_mci_mpeg_window(const WCHAR *avi_path)
{
    HWND main_win = CreateWindowExW(0, L"STATIC", L"main", WS_POPUPWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(main_win != NULL, "CreateWindowExW main_win");
    if (!main_win) return;

    W902_DGV_OPEN_PARMSW op;
    memset(&op, 0, sizeof(op));
    op.lpstrDeviceType = L"MPEGVideo";
    op.lpstrElementName = avi_path;
    MCIERROR err = mciSendCommandW(0, MCI_OPEN, MCI_OPEN_ELEMENT | MCI_OPEN_TYPE, (DWORD_PTR)&op);
    if (err == MCIERR_CANNOT_LOAD_DRIVER) {
        DestroyWindow(main_win);
        return;
    }
    CHECK(err == 0, "MCI_OPEN MPEGVideo");
    if (err) { DestroyWindow(main_win); return; }
    MCIDEVICEID id = op.wDeviceID;

    MCI_STATUS_PARMS st;
    memset(&st, 0, sizeof(st));
    st.dwItem = MCI_DGV_STATUS_HWND;
    CHECK(mciSendCommandW(id, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)&st) == 0, "MPEGVideo status hwnd");
    HWND vid_win = (HWND)st.dwReturn;
    CHECK(vid_win != NULL && IsWindow(vid_win), "MPEGVideo default window created");
    CHECK(!IsWindowVisible(vid_win), "MPEGVideo default window hidden before play");

    CHECK(mciSendCommandW(id, MCI_PLAY, 0, 0) == 0, "MPEGVideo MCI_PLAY");
    CHECK(IsWindowVisible(vid_win), "MPEGVideo default window shown on MCI_PLAY");

    DWORD expected_style = ((WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_CLIPSIBLINGS) & ~WS_MAXIMIZEBOX) | WS_VISIBLE;
    CHECK((DWORD)GetWindowLongW(vid_win, GWL_STYLE) == expected_style, "MPEGVideo default window style");

    /* MCI_WHERE SOURCE / WINDOW */
    W902_DGV_RECT_PARMS rp;
    memset(&rp, 0, sizeof(rp));
    CHECK(mciSendCommandW(id, MCI_WHERE, MCI_DGV_WHERE_SOURCE, (DWORD_PTR)&rp) == 0, "MCI_WHERE SOURCE");
    CHECK(rp.rc.left == 0 && rp.rc.top == 0 && rp.rc.right == 16 && rp.rc.bottom == 16, "MCI_WHERE SOURCE == 16x16");

    RECT wr;
    GetWindowRect(vid_win, &wr);
    CHECK(mciSendCommandW(id, MCI_WHERE, MCI_DGV_WHERE_WINDOW, (DWORD_PTR)&rp) == 0, "MCI_WHERE WINDOW");
    CHECK(rp.rc.left == wr.left && rp.rc.top == wr.top &&
          rp.rc.right == wr.right - wr.left && rp.rc.bottom == wr.bottom - wr.top,
          "MCI_WHERE WINDOW matches (x,y,w,h)");

    /* MCI_WINDOW HWND invalid -> MCIERR_NO_WINDOW */
    W902_DGV_WINDOW_PARMSW wp;
    memset(&wp, 0, sizeof(wp));
    wp.hWnd = (HWND)(uintptr_t)0xdeadbeefu;
    CHECK(mciSendCommandW(id, MCI_WINDOW, MCI_DGV_WINDOW_HWND, (DWORD_PTR)&wp) == MCIERR_NO_WINDOW,
          "MCI_WINDOW invalid HWND -> MCIERR_NO_WINDOW");

    /* Switch to main_win */
    wp.hWnd = main_win;
    CHECK(mciSendCommandW(id, MCI_WINDOW, MCI_DGV_WINDOW_HWND, (DWORD_PTR)&wp) == 0, "MCI_WINDOW set main_win");
    CHECK(!IsWindowVisible(main_win), "main_win stays hidden on MCI_WINDOW HWND");
    CHECK(!IsWindowVisible(vid_win), "default vid_win hidden on switch to main_win");
    HWND child = GetWindow(main_win, GW_CHILD);
    CHECK(child != NULL && child != vid_win, "child window created inside main_win");
    CHECK((DWORD)GetWindowLongW(child, GWL_STYLE) == (WS_CHILD | WS_VISIBLE), "child style WS_CHILD|WS_VISIBLE");

    /* MCI_PUT DESTINATION + re-setting same HWND preserves destination */
    SetRect(&rp.rc, 0, 0, 64, 32);
    CHECK(mciSendCommandW(id, MCI_PUT, MCI_DGV_PUT_DESTINATION | MCI_DGV_RECT, (DWORD_PTR)&rp) == 0, "MCI_PUT DEST");
    CHECK(mciSendCommandW(id, MCI_WINDOW, MCI_DGV_WINDOW_HWND, (DWORD_PTR)&wp) == 0, "MCI_WINDOW same main_win");
    memset(&rp, 0, sizeof(rp));
    CHECK(mciSendCommandW(id, MCI_WHERE, MCI_DGV_WHERE_DESTINATION, (DWORD_PTR)&rp) == 0, "MCI_WHERE DEST after same HWND");
    CHECK(rp.rc.right == 64 && rp.rc.bottom == 32, "dest rect preserved when HWND unchanged");

    /* MCI_PLAY shows main_win; STATE SW_MINIMIZE + TEXT */
    CHECK(mciSendCommandW(id, MCI_PLAY, 0, 0) == 0, "MPEGVideo play on main_win");
    CHECK(IsWindowVisible(main_win), "main_win shown on MCI_PLAY");
    CHECK(!IsWindowVisible(vid_win), "default vid_win stays hidden");

    wp.nCmdShow = SW_MINIMIZE;
    CHECK(mciSendCommandW(id, MCI_WINDOW, MCI_DGV_WINDOW_STATE, (DWORD_PTR)&wp) == 0, "MCI_WINDOW STATE SW_MINIMIZE");
    CHECK(IsIconic(main_win), "main_win minimized");

    wp.lpstrText = L"wave902_ext";
    CHECK(mciSendCommandW(id, MCI_WINDOW, MCI_DGV_WINDOW_TEXT, (DWORD_PTR)&wp) == 0, "MCI_WINDOW TEXT main_win");
    WCHAR title[64];
    title[0] = 0;
    GetWindowTextW(main_win, title, 64);
    CHECK(wcscmp(title, L"wave902_ext") == 0, "main_win title updated");

    /* Reset to default window (hWnd = NULL) */
    wp.hWnd = NULL;
    CHECK(mciSendCommandW(id, MCI_WINDOW, MCI_DGV_WINDOW_HWND, (DWORD_PTR)&wp) == 0, "MCI_WINDOW reset default");
    CHECK(IsWindowVisible(vid_win), "default vid_win visible again");
    CHECK(mciSendCommandW(id, MCI_WHERE, MCI_DGV_WHERE_DESTINATION, (DWORD_PTR)&rp) == 0, "MCI_WHERE DEST reset");
    CHECK(rp.rc.right == 16 && rp.rc.bottom == 16, "dest rect reset to source on default switch");

    wp.lpstrText = L"wave902_def";
    CHECK(mciSendCommandW(id, MCI_WINDOW, MCI_DGV_WINDOW_TEXT, (DWORD_PTR)&wp) == 0, "MCI_WINDOW TEXT default");
    title[0] = 0;
    GetWindowTextW(vid_win, title, 64);
    CHECK(wcscmp(title, L"wave902_def") == 0, "default vid_win title updated");

    CHECK(mciSendCommandW(id, MCI_CLOSE, 0, 0) == 0, "MCI_CLOSE MPEGVideo");
    CHECK(!IsWindow(vid_win), "default vid_win destroyed on MCI_CLOSE");
    CHECK(IsWindow(main_win), "caller main_win preserved after MCI_CLOSE");
    DestroyWindow(main_win);
}

static void test_playsound_compressed_and_safety(void)
{
    /* Hostile unmapped string pointer must return FALSE cleanly without faulting */
    CHECK(!PlaySoundW((LPCWSTR)(uintptr_t)0xDEAD0001u, NULL, SND_FILENAME | SND_NODEFAULT),
          "PlaySoundW hostile unmapped filename returns FALSE cleanly");

    /* Synthesize a valid 2-block (130-byte) MS GSM 6.10 RIFF WAVE (tag 0x0031, 8000 Hz, mono) */
    uint8_t wav[12 + 28 + 8 + 130];
    memset(wav, 0, sizeof(wav));
    memcpy(wav + 0, "RIFF", 4);
    put_le32(wav + 4, (uint32_t)(sizeof(wav) - 8));
    memcpy(wav + 8, "WAVE", 4);
    memcpy(wav + 12, "fmt ", 4);
    put_le32(wav + 16, 20);
    put_le16(wav + 20, 0x0031);  /* WAVE_FORMAT_GSM610 */
    put_le16(wav + 22, 1);       /* nChannels */
    put_le32(wav + 24, 8000);    /* nSamplesPerSec */
    put_le32(wav + 28, 1625);    /* nAvgBytesPerSec */
    put_le16(wav + 32, 65);      /* nBlockAlign */
    put_le16(wav + 34, 0);       /* wBitsPerSample */
    put_le16(wav + 36, 2);       /* cbSize */
    put_le16(wav + 38, 320);     /* wSamplesPerBlock */
    memcpy(wav + 40, "data", 4);
    put_le32(wav + 44, 130);

    if (waveOutGetNumDevs() > 0) {
        /* Only assert TRUE when FFmpeg is available (probe via AVIVideo open check elsewhere) */
        BOOL br = PlaySoundA((LPCSTR)wav, NULL, SND_MEMORY | SND_NODEFAULT);
        /* Verify GSM 6.10 plays if FFmpeg is loaded; on builds/envs without 32-bit FFmpeg skip check */
        WCHAR tmp[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        wcscat(tmp, L"w902_probe.avi");
        write_test_avi(tmp);
        W902_DGV_OPEN_PARMSW op;
        memset(&op, 0, sizeof(op));
        op.lpstrDeviceType = L"AVIVideo";
        op.lpstrElementName = tmp;
        MCIERROR probe = mciSendCommandW(0, MCI_OPEN, MCI_OPEN_ELEMENT | MCI_OPEN_TYPE, (DWORD_PTR)&op);
        if (probe == 0) {
            mciSendCommandW(op.wDeviceID, MCI_CLOSE, 0, 0);
            CHECK(br == TRUE, "PlaySoundA(SND_MEMORY) decodes MS GSM 6.10 WAV");
        }
        DeleteFileW(tmp);
    }

    /* Corrupt GSM 6.10 WAV must fail cleanly with FALSE */
    uint8_t bad[48];
    memcpy(bad, wav, 48);
    put_le32(bad + 4, 40);
    put_le32(bad + 44, 0);
    CHECK(!PlaySoundA((LPCSTR)bad, NULL, SND_MEMORY | SND_NODEFAULT),
          "PlaySoundA empty GSM 6.10 WAV returns FALSE cleanly");
}

int main(void)
{
    WCHAR avi_path[MAX_PATH];
    GetTempPathW(MAX_PATH, avi_path);
    wcscat(avi_path, L"wave_902_test.avi");
    CHECK(write_test_avi(avi_path), "write_test_avi");

    test_mci_avi_frames_and_step(avi_path);
    test_mci_mpeg_window(avi_path);
    test_playsound_compressed_and_safety();

    DeleteFileW(avi_path);

    if (g_fails) { printf("WAVE_902 FAIL (%d)\n", g_fails); return 1; }
    printf("WAVE_902 OK\n");
    return 0;
}
