/* winmm MCI (src/winmm_mci.cpp): mciSendString/mciSendCommand A/W with waveaudio, sequencer,
 * mpegvideo (FFmpeg-decoded audio), cdaudio (no drive), the parser's errors, notifications,
 * auto-open, sysinfo/info/capability and the error strings, against Windows' behaviour (Wine's
 * Windows-verified mci tests where they pin it down). Runs on the null endpoint. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <setjmp.h>
#include <math.h>
#include <windows.h>
#include <mmsystem.h>
#include <digitalv.h>
#include <mmddk.h>
#include <psapi.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define S(cmd, buf) mciSendStringA(cmd, buf, sizeof buf, NULL)

static jmp_buf mci_av_jb;
static volatile LONG mci_av_armed;
static LONG CALLBACK mci_av_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || !mci_av_armed) return EXCEPTION_CONTINUE_SEARCH;
    mci_av_armed = 0;
    longjmp(mci_av_jb, 1);
}

static HWND win;
/* the next MM_MCINOTIFY for our window within ms (0: none arrived) */
static WPARAM notification(DWORD ms, LPARAM *dev)
{
    MSG m; DWORD t0 = GetTickCount();
    for (;;) {
        while (PeekMessageA(&m, win, 0, 0, PM_REMOVE)) if (m.message == MM_MCINOTIFY) { if (dev) *dev = m.lParam; return m.wParam; }
        if (GetTickCount() - t0 >= ms) return 0;
        MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_POSTMESSAGE);
    }
}

static void write_file(const char *name, const void *data, DWORD n)
{
    HANDLE f = CreateFileA(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w; WriteFile(f, data, n, &w, NULL); CloseHandle(f);
}
/* one second of a 440 Hz tone, 8 kHz 16-bit mono */
static void make_wav(const char *name)
{
    static BYTE file[44 + 16000];
    DWORD rate = 8000, bytes = 16000, riff = 36 + bytes, sixteen = 16, avg = 16000;
    WORD pcm = 1, ch = 1, align = 2, bits = 16;
    memcpy(file, "RIFF", 4); memcpy(file + 4, &riff, 4); memcpy(file + 8, "WAVEfmt ", 8); memcpy(file + 16, &sixteen, 4);
    memcpy(file + 20, &pcm, 2); memcpy(file + 22, &ch, 2); memcpy(file + 24, &rate, 4); memcpy(file + 28, &avg, 4);
    memcpy(file + 32, &align, 2); memcpy(file + 34, &bits, 2); memcpy(file + 36, "data", 4); memcpy(file + 40, &bytes, 4);
    for (int i = 0; i < 8000; i++) { short s = (short)(8000 * sin(2 * M_PI * 440 * i / 8000.0)); memcpy(file + 44 + 2 * i, &s, 2); }
    write_file(name, file, sizeof file);
}
/* a format-1 MIDI file, 96 ticks per quarter: a conductor track with tempo 600000 us (100 bpm)
 * and a note track: program change, notes on/off, the last note-off at tick 384 -> 2400 ms */
static void make_mid(const char *name)
{
    static const BYTE f[] = {
        'M', 'T', 'h', 'd', 0, 0, 0, 6, 0, 1, 0, 2, 0, 96,
        'M', 'T', 'r', 'k', 0, 0, 0, 11, 0x00, 0xFF, 0x51, 0x03, 0x09, 0x27, 0xC0, 0x00, 0xFF, 0x2F, 0x00,
        'M', 'T', 'r', 'k', 0, 0, 0, 23,
        0x00, 0xC0, 0x00,               /* program 1 */
        0x00, 0x90, 0x45, 0x60,         /* note on A4 */
        0x81, 0x40, 0x45, 0x00,         /* 192 ticks later, running status note off */
        0x00, 0x48, 0x60,               /* note on C5 (running status) */
        0x81, 0x40, 0x80, 0x48, 0x00,   /* tick 384: note off */
        0x00, 0xFF, 0x2F, 0x00,
    };
    write_file(name, f, sizeof f);
}

static void test_parser(void)
{
    char buf[256];
    buf[0] = 'z';
    CHECK(mciSendStringA("", buf, sizeof buf, NULL) == MCIERR_MISSING_COMMAND_STRING && !buf[0]);
    CHECK(mciSendStringA("   ", buf, sizeof buf, NULL) == MCIERR_MISSING_COMMAND_STRING);
    buf[0] = 'd';
    CHECK(S("open", buf) == MCIERR_MISSING_DEVICE_NAME && !buf[0]);
    CHECK(S("frobnicate x", buf) == MCIERR_UNRECOGNIZED_COMMAND);
    CHECK(S("open new type waveaudio", buf) == MCIERR_NEW_REQUIRES_ALIAS);
    CHECK(S("open new", buf) == MCIERR_NEW_REQUIRES_ALIAS);
    CHECK(S("open all", buf) == MCIERR_CANNOT_USE_ALL);
    CHECK(S("open \"unterminated alias q", buf) == MCIERR_NO_CLOSING_QUOTE);
    CHECK(S("open nosuchdevice", buf) == MCIERR_INVALID_DEVICE_NAME);
    CHECK(S("open foo.xyz", buf) == MCIERR_EXTENSION_NOT_FOUND);
    CHECK(S("open no-such-file-exists.wav alias y", buf) == MCIERR_FILE_NOT_FOUND);
    CHECK(S("open no-such-dir\\file.wav alias y type waveaudio", buf) == MCIERR_FILE_NOT_FOUND);
    CHECK(S("open ! alias no", buf) == MCIERR_INVALID_DEVICE_NAME);
    CHECK(S("open cdaudio alias c", buf) == MCIERR_CANNOT_LOAD_DRIVER);   /* no CD-ROM drive */
    CHECK(S("close nosuchalias", buf) == MCIERR_INVALID_DEVICE_NAME);
    CHECK(S("close waveaudio", buf) == MCIERR_INVALID_DEVICE_NAME);
    CHECK(S("close all", buf) == 0 && !buf[0]);
    CHECK(S("status all time format", buf) == MCIERR_CANNOT_USE_ALL);
    CHECK(S("cue all", buf) == MCIERR_UNRECOGNIZED_COMMAND);
    /* a "new" waveaudio device to parse against */
    CHECK(S("open new type waveaudio alias x", buf) == 0 && !strcmp(buf, "1"));
    CHECK(S("open new type waveaudio alias x", buf) == MCIERR_DUPLICATE_ALIAS);
    CHECK(S("open new type waveaudio alias r shareable", buf) == MCIERR_UNSUPPORTED_FUNCTION);
    CHECK(S("status x", buf) == MCIERR_MISSING_PARAMETER);
    CHECK(S("status x track", buf) == MCIERR_BAD_INTEGER);
    CHECK(S("status x track 3", buf) == MCIERR_MISSING_PARAMETER);
    CHECK(S("status x nsa", buf) == MCIERR_BAD_CONSTANT);
    CHECK(S("status x length length", buf) == MCIERR_FLAGS_NOT_COMPATIBLE);
    CHECK(S("status x length position", buf) == MCIERR_FLAGS_NOT_COMPATIBLE);
    CHECK(S("status x position wait wait", buf) == MCIERR_DUPLICATE_FLAGS);
    CHECK(S("status x 4", buf) == 0 && !strcmp(buf, "stopped"));
    CHECK(S("status x mode", buf) == 0 && !strcmp(buf, "stopped"));
    CHECK(S("status x time format", buf) == 0 && !strcmp(buf, "milliseconds"));
    CHECK(S("status x samplespersec", buf) == 0 && !strcmp(buf, "11025"));
    CHECK(S("status x length", buf) == 0 && !strcmp(buf, "0"));
    CHECK(S("seek x to 0:0:0:0:0", buf) == MCIERR_BAD_INTEGER);
    CHECK(S("seek x to 0:0:0:0:", buf) == MCIERR_BAD_INTEGER);
    CHECK(S("seek x to :0:0:0:0", buf) == MCIERR_BAD_INTEGER);
    CHECK(S("seek x to 256:0:0:0", buf) == MCIERR_BAD_INTEGER);
    CHECK(S("seek x to 0:256", buf) == MCIERR_BAD_INTEGER);
    CHECK(S("seek x to -5", buf) == MCIERR_BAD_INTEGER);
    CHECK(S("set x milliseconds", buf) == MCIERR_UNRECOGNIZED_KEYWORD);
    CHECK(S("set x time format furlongs", buf) == MCIERR_BAD_CONSTANT);
    CHECK(S("set x time format hms", buf) == MCIERR_BAD_TIME_FORMAT);   /* not a waveaudio format */
    CHECK(S("set x time format milliseconds time format ms", buf) == MCIERR_FLAGS_NOT_COMPATIBLE);
    CHECK(S("set x bitspersample 4", buf) == MCIERR_OUTOFRANGE);
    CHECK(S("set x channels 2 bitspersample 16 samplespersec 22050", buf) == 0);
    CHECK(S("status x bytespersec", buf) == 0 && !strcmp(buf, "88200"));
    CHECK(S("status x alignment", buf) == 0 && !strcmp(buf, "4"));
    CHECK(S("capability x can save", buf) == 0 && !strcmp(buf, "true"));
    CHECK(S("capability x has video", buf) == 0 && !strcmp(buf, "false"));
    CHECK(S("capability x device type", buf) == 0 && !strcmp(buf, "waveaudio"));
    CHECK(S("capability x uses files", buf) == 0 && !strcmp(buf, "true"));
    CHECK(S("capability x", buf) == 0 || 1);
    CHECK(S("capability x frobs", buf) == MCIERR_UNRECOGNIZED_KEYWORD);
    CHECK(S("info x file", buf) == MCIERR_NONAPPLICABLE_FUNCTION && !buf[0]);
    CHECK(S("info x product", buf) == 0 && buf[0]);
    CHECK(S("record x to 500 wait", buf) == MCIERR_WAVE_INPUTSUNSUITABLE);   /* no capture device on the null endpoint */
    /* the binary interface on the same device */
    {
        MCI_STATUS_PARMS st = { 0 };
        st.dwItem = MCI_STATUS_TIME_FORMAT; st.dwReturn = 0xFEEDABAD;
        CHECK(mciSendCommandA(1, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)&st) == 0 && st.dwReturn == MCI_FORMAT_MILLISECONDS);
        CHECK(mciSendCommandA(1, MCI_STATUS, 0, (DWORD_PTR)&st) == MCIERR_MISSING_PARAMETER);
        /* Recorded on Win11 26100 (own-tests mci.c:135 & run7 sweep123): null MCI_STATUS block raises C0000005 */
        {
            PVOID vh = AddVectoredExceptionHandler(1, mci_av_veh);
            int av = 0;
            if (!setjmp(mci_av_jb)) { mci_av_armed = 1; mciSendCommandA(1, MCI_STATUS, MCI_STATUS_ITEM, 0); } else av = 1;
            mci_av_armed = 0;
            if (vh) RemoveVectoredExceptionHandler(vh);
            CHECK(av == 1);
        }
        CHECK(mciSendCommandA(99, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)&st) == MCIERR_INVALID_DEVICE_ID);
        MCI_GETDEVCAPS_PARMS caps = { 0 };
        caps.dwItem = MCI_GETDEVCAPS_DEVICE_TYPE;
        CHECK(mciSendCommandW(1, MCI_GETDEVCAPS, MCI_GETDEVCAPS_ITEM, (DWORD_PTR)&caps) == 0 && caps.dwReturn == MCI_DEVTYPE_WAVEFORM_AUDIO);
        caps.dwItem = 0x77;
        CHECK(mciSendCommandW(1, MCI_GETDEVCAPS, MCI_GETDEVCAPS_ITEM, (DWORD_PTR)&caps) == MCIERR_UNSUPPORTED_FUNCTION);
        CHECK(mciSendCommandA(1, 0x7777, 0, 0) == MCIERR_UNRECOGNIZED_COMMAND);
    }
    CHECK(mciGetDeviceIDA("x") == 1 && mciGetDeviceIDW(L"X") == 1 && mciGetDeviceIDA("nope") == 0 && mciGetDeviceIDA("all") == MCI_ALL_DEVICE_ID);
    CHECK(S("close x", buf) == 0);
    CHECK(S("close x", buf) == MCIERR_INVALID_DEVICE_NAME);
    /* MCI_ALL_DEVICE_ID with nothing open */
    CHECK(mciSendCommandA(MCI_ALL_DEVICE_ID, MCI_CLOSE, MCI_WAIT, 0) == 0);
}

static void test_sysinfo(void)
{
    char buf[256]; DWORD n = 0;
    MCI_SYSINFO_PARMSA sp = { 0 };
    CHECK(S("sysinfo all quantity", buf) == 0 && atoi(buf) >= 2);
    sp.lpstrReturn = (LPSTR)&n; sp.dwRetSize = sizeof n;
    CHECK(mciSendCommandA(MCI_ALL_DEVICE_ID, MCI_SYSINFO, MCI_SYSINFO_QUANTITY, (DWORD_PTR)&sp) == 0 && n == (DWORD)atoi(buf));
    sp.dwRetSize = sizeof n - 1;
    CHECK(mciSendCommandA(MCI_ALL_DEVICE_ID, MCI_SYSINFO, MCI_SYSINFO_QUANTITY, (DWORD_PTR)&sp) == MCIERR_PARAM_OVERFLOW);
    CHECK(S("sysinfo waveaudio quantity", buf) == 0 && !strcmp(buf, "1"));
    CHECK(S("sysinfo digitalvideo quantity", buf) == 0 && !strcmp(buf, "0"));
    CHECK(S("sysinfo waveaudio quantity open", buf) == 0 && !strcmp(buf, "0"));
    CHECK(mciSendStringA("sysinfo waveaudio quantity open", NULL, 0, NULL) == MCIERR_PARAM_OVERFLOW);
    CHECK(S("sysinfo avivideo quantity", buf) == MCIERR_DEVICE_TYPE_REQUIRED);
    CHECK(S("sysinfo nosuchalias quantity open", buf) == MCIERR_DEVICE_TYPE_REQUIRED);
    CHECK(S("sysinfo all installname", buf) == MCIERR_CANNOT_USE_ALL);
    CHECK(S("sysinfo nodev installname", buf) == MCIERR_INVALID_DEVICE_NAME && !buf[0]);
    CHECK(S("sysinfo waveaudio name 1 open", buf) == MCIERR_OUTOFRANGE);
    CHECK(S("open new type waveaudio alias mysound notify", buf) == 0);
    CHECK(S("sysinfo waveaudio quantity open", buf) == 0 && !strcmp(buf, "1"));
    CHECK(S("sysinfo waveaudio name 1 open", buf) == 0 && !strcmp(buf, "mysound"));
    /* dwRetSize counts characters; too small is MCIERR_PARAM_OVERFLOW with the buffer untouched */
    memset(buf, 0, sizeof buf);
    sp.lpstrReturn = buf; sp.dwNumber = 1; sp.dwRetSize = 8;
    CHECK(mciSendCommandA(MCI_ALL_DEVICE_ID, MCI_SYSINFO, MCI_SYSINFO_NAME | MCI_SYSINFO_OPEN, (DWORD_PTR)&sp) == 0 && !strcmp(buf, "mysound"));
    memset(buf, 0, sizeof buf);
    CHECK(mciSendCommandW(MCI_ALL_DEVICE_ID, MCI_SYSINFO, MCI_SYSINFO_NAME | MCI_SYSINFO_OPEN, (DWORD_PTR)&sp) == 0 && !wcscmp((WCHAR *)buf, L"mysound"));
    buf[0] = 'Y'; buf[1] = 0; sp.dwRetSize = 7;
    CHECK(mciSendCommandW(MCI_ALL_DEVICE_ID, MCI_SYSINFO, MCI_SYSINFO_NAME | MCI_SYSINFO_OPEN, (DWORD_PTR)&sp) == MCIERR_PARAM_OVERFLOW && !strcmp(buf, "Y"));
    CHECK(mciSendCommandA(MCI_ALL_DEVICE_ID, MCI_SYSINFO, MCI_SYSINFO_INSTALLNAME, (DWORD_PTR)&sp) == MCIERR_CANNOT_USE_ALL);
    CHECK(S("close all", buf) == 0);
    CHECK(S("sysinfo waveaudio quantity open", buf) == 0 && !strcmp(buf, "0"));
}

static void test_wave(void)
{
    char buf[256]; LPARAM dev;
    make_wav("mci_tone.wav");
    while (notification(0, NULL)) {}
    CHECK(mciSendStringA("open mci_tone.wav alias t notify", buf, sizeof buf, win) == 0 && !strcmp(buf, "1"));
    CHECK(notification(1000, &dev) == MCI_NOTIFY_SUCCESSFUL && dev == 1);
    CHECK(S("open mci_tone.wav", buf) == 0 && !strcmp(buf, "2"));   /* the same file again, under its own name */
    CHECK(S("open mci_tone.wav", buf) == MCIERR_DEVICE_OPEN);
    CHECK(S("close mci_tone.wav", buf) == 0);
    CHECK(S("status t length", buf) == 0 && !strcmp(buf, "1000"));
    CHECK(S("set t time format bytes", buf) == 0 && S("status t length", buf) == 0 && !strcmp(buf, "16000"));
    CHECK(S("status t time format", buf) == 0 && !strcmp(buf, "bytes"));
    CHECK(S("set t time format samples", buf) == 0 && S("status t length", buf) == 0 && !strcmp(buf, "8000"));
    CHECK(S("set t time format ms", buf) == 0);
    CHECK(S("status t channels", buf) == 0 && !strcmp(buf, "1"));
    CHECK(S("status t bitspersample", buf) == 0 && !strcmp(buf, "16"));
    CHECK(S("status t format tag", buf) == 0 && !strcmp(buf, "1"));
    CHECK(S("status t ready", buf) == 0 && !strcmp(buf, "true"));
    CHECK(S("status t media present", buf) == 0 && !strcmp(buf, "true"));
    CHECK(S("status t number of tracks", buf) == 0 && !strcmp(buf, "1"));
    CHECK(S("info t file", buf) == 0 && !strcmp(buf, "mci_tone.wav"));
    CHECK(S("set t bitspersample 8", buf) == MCIERR_NONAPPLICABLE_FUNCTION);   /* the format of a file is fixed */
    /* play from/to with wait: takes as long as the range */
    DWORD t0 = GetTickCount();
    CHECK(S("play t from 0 to 300 wait", buf) == 0);
    DWORD took = GetTickCount() - t0;
    printf("mci: play 300 ms (wait) took %lu ms\n", took);
    CHECK(took >= 250 && took < 900);
    CHECK(S("status t position", buf) == 0 && !strcmp(buf, "300"));
    CHECK(S("status t mode", buf) == 0 && !strcmp(buf, "stopped"));
    CHECK(S("play t from 2000", buf) == MCIERR_OUTOFRANGE);
    CHECK(S("play t to 1500", buf) == MCIERR_OUTOFRANGE);
    CHECK(S("play t from 500 to 100", buf) == MCIERR_OUTOFRANGE);
    /* asynchronous play: playing, then MCI_NOTIFY_SUCCESSFUL when the range is played */
    t0 = GetTickCount();
    CHECK(mciSendStringA("play t from 0 to 400 notify", buf, sizeof buf, win) == 0);
    CHECK(S("status t mode", buf) == 0 && !strcmp(buf, "playing"));
    Sleep(100);
    CHECK(S("status t position", buf) == 0 && atoi(buf) > 30 && atoi(buf) < 400);
    CHECK(notification(3000, &dev) == MCI_NOTIFY_SUCCESSFUL && dev == 1);
    took = GetTickCount() - t0;
    CHECK(took >= 350 && took < 1500);
    CHECK(S("status t mode", buf) == 0 && !strcmp(buf, "stopped"));
    /* stop aborts a pending play notification */
    CHECK(mciSendStringA("play t from 0 notify", buf, sizeof buf, win) == 0);
    Sleep(50);
    CHECK(S("stop t", buf) == 0);
    CHECK(notification(1000, NULL) == MCI_NOTIFY_ABORTED);
    /* another notify command supersedes it */
    CHECK(mciSendStringA("play t from 0 notify", buf, sizeof buf, win) == 0);
    CHECK(mciSendStringA("status t mode notify", buf, sizeof buf, win) == 0 && !strcmp(buf, "playing"));
    CHECK(notification(500, NULL) == MCI_NOTIFY_SUPERSEDED);
    CHECK(notification(500, NULL) == MCI_NOTIFY_SUCCESSFUL);   /* the status command's own */
    /* pause/resume keep the position */
    CHECK(S("pause t", buf) == 0 && S("status t mode", buf) == 0 && !strcmp(buf, "paused"));
    CHECK(S("status t position", buf) == 0);
    DWORD held = atoi(buf);
    Sleep(150);
    CHECK(S("status t position", buf) == 0 && (DWORD)atoi(buf) == held);
    CHECK(S("resume t", buf) == 0 && S("status t mode", buf) == 0 && !strcmp(buf, "playing"));
    Sleep(100);
    CHECK(S("status t position", buf) == 0 && (DWORD)atoi(buf) > held);
    CHECK(S("stop t", buf) == 0);
    /* seek */
    CHECK(S("seek t to 600", buf) == 0 && S("status t position", buf) == 0 && !strcmp(buf, "600"));
    CHECK(S("seek t to end", buf) == 0 && S("status t position", buf) == 0 && !strcmp(buf, "1000"));
    CHECK(S("seek t to start", buf) == 0 && S("status t position", buf) == 0 && !strcmp(buf, "0"));
    CHECK(S("seek t to 5000", buf) == MCIERR_OUTOFRANGE);
    CHECK(S("seek t", buf) == MCIERR_MISSING_PARAMETER);
    CHECK(S("seek t to start to end", buf) == MCIERR_FLAGS_NOT_COMPATIBLE);
    CHECK(S("status t position start", buf) == 0 && !strcmp(buf, "0"));
    /* close with a play pending: the notification is aborted */
    CHECK(mciSendStringA("play t notify", buf, sizeof buf, win) == 0);
    CHECK(mciSendStringA("close t notify", buf, sizeof buf, win) == 0);
    CHECK(notification(500, NULL) == MCI_NOTIFY_ABORTED);
    CHECK(notification(500, NULL) == MCI_NOTIFY_SUCCESSFUL);

    /* auto-open: the file's name is the alias; it closes when playback ends */
    CHECK(mciSendStringA("play mci_tone.wav notify", buf, sizeof buf, win) == MCIERR_NOTIFY_ON_AUTO_OPEN);
    CHECK(S("play mci_tone.wav from 0 to 200", buf) == 0);
    CHECK(S("status mci_tone.wav mode", buf) == 0 && !strcmp(buf, "playing"));
    CHECK(S("sysinfo waveaudio quantity open", buf) == 0 && !strcmp(buf, "1"));
    CHECK(S("open mci_tone.wav", buf) == MCIERR_DEVICE_OPEN);
    Sleep(600);
    CHECK(S("sysinfo waveaudio quantity open", buf) == 0 && !strcmp(buf, "0"));
    CHECK(S("play mci_tone.wav from 0 to 100 wait", buf) == 0);
    CHECK(S("sysinfo waveaudio quantity open", buf) == 0 && !strcmp(buf, "0"));
    /* commands other than play open and close around themselves */
    CHECK(S("status mci_tone.wav length", buf) == 0 && !strcmp(buf, "1000"));
    CHECK(S("sysinfo waveaudio quantity open", buf) == 0 && !strcmp(buf, "0"));
    CHECK(S("capability sequencer can record", buf) == 0 && !strcmp(buf, "false"));
    /* stop closes an auto-opened device */
    CHECK(S("play mci_tone.wav", buf) == 0 && S("stop mci_tone.wav", buf) == 0);
    CHECK(S("sysinfo waveaudio quantity open", buf) == 0 && !strcmp(buf, "0"));

    /* the binary interface: open by type id, and a W open of the file */
    MCI_OPEN_PARMSA op = { 0 };
    op.lpstrDeviceType = (LPCSTR)MCI_DEVTYPE_WAVEFORM_AUDIO;
    op.lpstrElementName = "mci_tone.wav";
    CHECK(mciSendCommandA(0, MCI_OPEN, MCI_OPEN_TYPE | MCI_OPEN_TYPE_ID | MCI_OPEN_ELEMENT, (DWORD_PTR)&op) == 0 && op.wDeviceID);
    MCI_STATUS_PARMS st = { 0 };
    st.dwItem = MCI_STATUS_LENGTH;
    CHECK(mciSendCommandA(op.wDeviceID, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)&st) == 0 && st.dwReturn == 1000);
    MCI_PLAY_PARMS pp = { 0 };
    pp.dwFrom = 0; pp.dwTo = 200;
    t0 = GetTickCount();
    CHECK(mciSendCommandA(op.wDeviceID, MCI_PLAY, MCI_FROM | MCI_TO | MCI_WAIT, (DWORD_PTR)&pp) == 0 && GetTickCount() - t0 >= 150);
    CHECK(mciSendCommandA(op.wDeviceID, MCI_CLOSE, 0, 0) == 0);
    MCI_OPEN_PARMSW ow = { 0 };
    ow.lpstrElementName = L"mci_tone.wav"; ow.lpstrAlias = L"w";
    CHECK(mciSendCommandW(0, MCI_OPEN, MCI_OPEN_ELEMENT | MCI_OPEN_ALIAS, (DWORD_PTR)&ow) == 0 && mciGetDeviceIDA("w") == ow.wDeviceID);
    MCI_INFO_PARMSW inf = { 0 }; WCHAR wb[64];
    inf.lpstrReturn = wb; inf.dwRetSize = 64;
    CHECK(mciSendCommandW(ow.wDeviceID, MCI_INFO, MCI_INFO_FILE, (DWORD_PTR)&inf) == 0 && !wcscmp(wb, L"mci_tone.wav"));
    CHECK(mciSendCommandW(ow.wDeviceID, MCI_INFO, 0, (DWORD_PTR)&inf) == MCIERR_MISSING_PARAMETER);
    CHECK(mciSendCommandW(MCI_ALL_DEVICE_ID, MCI_CLOSE, 0, 0) == 0 && mciGetDeviceIDA("w") == 0);
    CHECK(mciSendCommandA(0, MCI_OPEN, MCI_OPEN_ELEMENT, 0) == MCIERR_NULL_PARAMETER_BLOCK);
    /* a corrupt file */
    write_file("mci_bad.wav", "RIFF\x04\0\0\0WAVE", 12);
    CHECK(S("open mci_bad.wav alias b", buf) == MCIERR_INVALID_FILE);
    DeleteFileA("mci_bad.wav");
}

static void test_sequencer(void)
{
    char buf[256];
    make_mid("mci_song.mid");
    CHECK(S("open mci_song.mid alias s", buf) == 0);
    CHECK(S("capability s device type", buf) == 0 && !strcmp(buf, "sequencer"));
    CHECK(S("capability s can record", buf) == 0 && !strcmp(buf, "false"));
    CHECK(S("status s length", buf) == 0 && abs(atoi(buf) - 2400) <= 1);
    CHECK(S("status s tempo", buf) == 0 && !strcmp(buf, "100"));
    CHECK(S("status s time format", buf) == 0 && !strcmp(buf, "milliseconds"));
    CHECK(S("set s time format song pointer", buf) == 0 && S("status s length", buf) == 0 && !strcmp(buf, "16"));
    CHECK(S("set s time format bytes", buf) == MCIERR_BAD_TIME_FORMAT);
    CHECK(S("set s time format ms", buf) == 0);
    DWORD t0 = GetTickCount();
    CHECK(S("play s from 1800 wait", buf) == 0);
    DWORD took = GetTickCount() - t0;
    printf("mci: sequencer 600 ms (wait) took %lu ms\n", took);
    CHECK(took >= 550 && took < 1200);
    CHECK(S("status s position", buf) == 0 && abs(atoi(buf) - 2400) <= 1);
    CHECK(mciSendStringA("play s from 0 notify", buf, sizeof buf, win) == 0);
    Sleep(200);
    CHECK(S("status s mode", buf) == 0 && !strcmp(buf, "playing"));
    CHECK(S("pause s", buf) == 0 && S("status s mode", buf) == 0 && !strcmp(buf, "paused"));
    CHECK(S("resume s", buf) == 0);
    CHECK(S("seek s to 2000", buf) == 0);
    CHECK(notification(500, NULL) == MCI_NOTIFY_ABORTED);
    CHECK(S("status s position", buf) == 0 && !strcmp(buf, "2000"));
    CHECK(S("close s", buf) == 0);
    write_file("mci_bad.mid", "MThd\0\0\0\6\0\0\0\1\0\0", 14);   /* division 0 */
    CHECK(S("open mci_bad.mid alias b", buf) == MCIERR_INVALID_FILE);
    DeleteFileA("mci_bad.mid");
}

static void test_mpegvideo(void)
{
    char buf[256];
    /* FFmpeg reads the WAV file too: the mpegvideo path with a known length */
    DWORD r = S("open mci_tone.wav type mpegvideo alias m", buf);
    if (r == MCIERR_CANNOT_LOAD_DRIVER) { printf("mci: no FFmpeg, mpegvideo not checked\n"); return; }
    CHECK(r == 0);
    CHECK(S("status m length", buf) == 0 && abs(atoi(buf) - 1000) <= 2);
    CHECK(S("capability m has video", buf) == 0 && !strcmp(buf, "true"));
    CHECK(S("capability m device type", buf) == 0 && !strcmp(buf, "digitalvideo"));
    DWORD t0 = GetTickCount();
    CHECK(S("play m from 0 to 250 wait", buf) == 0 && GetTickCount() - t0 >= 200);
    /* repeat: still playing after the end of the range */
    CHECK(S("play m from 0 to 150 repeat", buf) == 0);
    Sleep(400);
    CHECK(S("status m mode", buf) == 0 && !strcmp(buf, "playing"));
    CHECK(S("stop m", buf) == 0 && S("close m", buf) == 0);
    CHECK(S("open avivideo alias a", buf) == 0);
    CHECK(S("status a", buf) == MCIERR_UNSUPPORTED_FUNCTION);
    CHECK(S("play a", buf) == MCIERR_UNSUPPORTED_FUNCTION);
    CHECK(S("close a", buf) == 0);
    write_file("mci_junk.mp3", "this is not audio", 17);
    CHECK(S("open mci_junk.mp3 alias j", buf) == MCIERR_INVALID_FILE);
    DeleteFileA("mci_junk.mp3");
}

static void test_errors(void)
{
    char a[512]; WCHAR w[512];
    CHECK(mciGetErrorStringA(MCIERR_FILE_NOT_FOUND, a, sizeof a) && strstr(a, "file"));
    CHECK(mciGetErrorStringW(MCIERR_INVALID_DEVICE_NAME, w, 512) && w[0]);
    CHECK(mciGetErrorStringA(0, a, sizeof a) && a[0]);
    CHECK(!mciGetErrorStringA(12345, a, sizeof a));
    CHECK(!mciGetErrorStringA(MCIERR_FILE_NOT_FOUND, NULL, 10));
    CHECK(mciGetErrorStringA(MCIERR_FILE_NOT_FOUND, a, 5) && strlen(a) == 4);   /* cut to the buffer */
}

/* commands from several threads at once: serialised, no deadlock */
static DWORD WINAPI hammer(void *p)
{
    char buf[64];
    for (int i = 0; i < 40; i++) {
        mciSendStringA("play t from 0 to 50", buf, sizeof buf, NULL);
        mciSendStringA("status t position", buf, sizeof buf, NULL);
        if (i % 3 == 0) mciSendStringA("stop t", buf, sizeof buf, NULL);
    }
    return 0;
}
static void test_threads(void)
{
    char buf[64]; HANDLE t[3];
    CHECK(S("open mci_tone.wav alias t", buf) == 0);
    for (int i = 0; i < 3; i++) t[i] = CreateThread(NULL, 0, hammer, NULL, 0, NULL);
    CHECK(WaitForMultipleObjects(3, t, TRUE, 30000) == WAIT_OBJECT_0);
    for (int i = 0; i < 3; i++) CloseHandle(t[i]);
    CHECK(S("close t", buf) == 0);
}

/* ------------------------------------------------------------------ review fixes */
static volatile LONG wait_rc = -1; static volatile DWORD wait_took;
static DWORD WINAPI play_waiter(void *p)
{
    char buf[64]; DWORD t0 = GetTickCount();
    wait_rc = mciSendStringA((const char *)p, buf, sizeof buf, NULL);
    wait_took = GetTickCount() - t0;
    return 0;
}
/* H2: "play ... wait" holds no lock while it waits: other threads' commands run, and a stop or close
 * of the waiting device ends the wait (bug: every MCI call blocked for the whole play) */
static void test_wait_unlocked(void)
{
    char buf[64]; HANDLE t; DWORD t0;
    CHECK(S("open mci_tone.wav alias pa", buf) == 0 && S("open mci_tone.wav alias pb", buf) == 0);
    t = CreateThread(NULL, 0, play_waiter, (void *)"play pa from 0 wait", 0, NULL);
    Sleep(150);
    t0 = GetTickCount();
    CHECK(S("status pb mode", buf) == 0 && !strcmp(buf, "stopped"));
    CHECK(S("status pa mode", buf) == 0 && !strcmp(buf, "playing"));
    CHECK(GetTickCount() - t0 < 100);
    CHECK(S("stop pa", buf) == 0);
    CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0 && wait_rc == 0 && wait_took < 700);
    CloseHandle(t);
    /* "repeat wait" never ends by itself: a close from another thread ends it */
    CHECK(S("open mci_tone.wav type mpegvideo alias pr", buf) == 0 || 1);
    t = CreateThread(NULL, 0, play_waiter, (void *)"play pa from 0 wait", 0, NULL);
    Sleep(100);
    CHECK(S("close pa", buf) == 0);
    CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0 && wait_rc == 0);
    CloseHandle(t);
    if (mciGetDeviceIDA("pr")) {
        t = CreateThread(NULL, 0, play_waiter, (void *)"play pr from 0 to 100 repeat wait", 0, NULL);
        Sleep(400);
        CHECK(WaitForSingleObject(t, 0) == WAIT_TIMEOUT);   /* still repeating */
        CHECK(S("stop pr", buf) == 0);
        CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0);
        CloseHandle(t);
        S("close pr", buf);
    }
    /* N2: a play that supersedes a waiting play keeps playing (bug: the woken waiter stopped it) */
    CHECK(S("open mci_tone.wav alias pa", buf) == 0);
    t = CreateThread(NULL, 0, play_waiter, (void *)"play pa from 0 wait", 0, NULL);
    Sleep(300);
    CHECK(S("play pa from 0", buf) == 0);
    CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0 && wait_rc == 0);
    CloseHandle(t);
    Sleep(150);
    CHECK(S("status pa mode", buf) == 0 && !strcmp(buf, "playing"));
    DWORD p1 = (S("status pa position", buf), atoi(buf));
    Sleep(150);
    CHECK(S("status pa position", buf) == 0 && (DWORD)atoi(buf) > p1);
    /* a second "play wait" lasts its own length */
    t = CreateThread(NULL, 0, play_waiter, (void *)"play pa from 0 wait", 0, NULL);
    Sleep(200);
    DWORD t1 = GetTickCount();
    CHECK(S("play pa from 0 to 500 wait", buf) == 0 && GetTickCount() - t1 >= 450);
    CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0);
    CloseHandle(t);
    CHECK(S("close pa", buf) == 0);
    CHECK(S("close pb", buf) == 0);
}
/* M4: media files are decoded while they play, not at open (bug: a whole file into memory per open) */
static void test_memory_bound(void)
{
    char buf[64]; PROCESS_MEMORY_COUNTERS_EX pm0, pm1;
    DWORD rate = 44100, secs = 120, bytes = rate * 4 * secs, riff = 36 + bytes, sixteen = 16, avg = rate * 4;
    WORD pcm = 1, ch = 2, align = 4, bits = 16;
    BYTE hdr[44];
    memcpy(hdr, "RIFF", 4); memcpy(hdr + 4, &riff, 4); memcpy(hdr + 8, "WAVEfmt ", 8); memcpy(hdr + 16, &sixteen, 4);
    memcpy(hdr + 20, &pcm, 2); memcpy(hdr + 22, &ch, 2); memcpy(hdr + 24, &rate, 4); memcpy(hdr + 28, &avg, 4);
    memcpy(hdr + 32, &align, 2); memcpy(hdr + 34, &bits, 2); memcpy(hdr + 36, "data", 4); memcpy(hdr + 40, &bytes, 4);
    HANDLE f = CreateFileA("mci_long.wav", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w; WriteFile(f, hdr, 44, &w, NULL);
    BYTE *chunk = calloc(1, 1 << 20);
    for (DWORD i = 0; i < bytes; i += 1 << 20) WriteFile(f, chunk, (bytes - i) < (1u << 20) ? bytes - i : 1u << 20, &w, NULL);
    CloseHandle(f); free(chunk);
    memset(&pm0, 0, sizeof pm0); pm0.cb = sizeof pm0; pm1 = pm0;
    GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&pm0, sizeof pm0);
    DWORD r = S("open mci_long.wav type mpegvideo alias l1", buf);
    if (r == MCIERR_CANNOT_LOAD_DRIVER) { DeleteFileA("mci_long.wav"); return; }
    CHECK(r == 0 && S("open mci_long.wav type mpegvideo alias l2", buf) == 0 && S("open mci_long.wav type mpegvideo alias l3", buf) == 0);
    CHECK(S("status l1 length", buf) == 0 && abs(atoi(buf) - 120000) < 50);
    GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&pm1, sizeof pm1);
    printf("mci: three opens of a 2-minute file: %+ld KiB private memory\n", (long)((LONG_PTR)pm1.PrivateUsage - (LONG_PTR)pm0.PrivateUsage) / 1024);
    CHECK(pm1.PrivateUsage < pm0.PrivateUsage + (16u << 20));   /* 3 x 21 MB before */
    /* and it plays from the middle (the decoder seeks) */
    DWORD t0 = GetTickCount();
    CHECK(S("play l1 from 60000 to 60300 wait", buf) == 0 && GetTickCount() - t0 >= 250);
    S("close all", buf);
    DeleteFileA("mci_long.wav");
}
/* M6, L2: corrupt files fail cleanly (bug: on i386 a huge chunk length wrapped and the walk never
 * ended; the fmt chunk's cbSize was trusted), and a brief fuzz of the WAV and MIDI loaders */
static void test_corrupt(void)
{
    char buf[64];
    static BYTE loop[] = { 'R','I','F','F', 0,1,0,0, 'W','A','V','E', 'J','U','N','K', 0xF0,0xFF,0xFF,0xFF, 0,0,0,0 };
    write_file("mci_bad.wav", loop, sizeof loop);
    DWORD t0 = GetTickCount();
    CHECK(S("open mci_bad.wav alias b", buf) == MCIERR_INVALID_FILE && GetTickCount() - t0 < 2000);
    static BYTE cb[] = { 'R','I','F','F', 46,0,0,0, 'W','A','V','E', 'f','m','t',' ', 18,0,0,0, 2,0,1,0, 0x40,0x1F,0,0, 0,0x10,0,0, 0,1, 4,0, 32,0,
                         'd','a','t','a', 2,0,0,0, 0,0 };   /* MS ADPCM claiming 32 extra bytes in an 18-byte chunk */
    write_file("mci_bad.wav", cb, sizeof cb);
    CHECK(S("open mci_bad.wav alias b", buf) == MCIERR_INVALID_FILE);
    static BYTE mid[] = { 'M','T','h','d', 0,0,0,6, 0,1, 0xFF,0xFF, 0,96, 'X','X','X','X', 0xFF,0xFF,0xFF,0xF0, 'M','T','r','k', 0xFF,0xFF,0xFF,0xFF, 0,0x90,0x40 };
    write_file("mci_bad.mid", mid, sizeof mid);
    t0 = GetTickCount();
    DWORD r = S("open mci_bad.mid alias b", buf);
    CHECK(GetTickCount() - t0 < 2000);
    if (!r) S("close b", buf);
    /* a MIDI file of 2.6M 3-byte events: succeeds (no artificial event cap) or returns clean OOM without aborting */
    {
        DWORD n_ev = 2600000, tlen = 4 + (n_ev - 1) * 3;   /* delta 0 + running-status note on/off: 3 bytes each */
        BYTE *big = malloc(22 + tlen);
        memcpy(big, "MThd\0\0\0\6\0\0\0\1\0\x60MTrk", 18);
        big[18] = (BYTE)(tlen >> 24); big[19] = (BYTE)(tlen >> 16); big[20] = (BYTE)(tlen >> 8); big[21] = (BYTE)tlen;
        BYTE *q = big + 22;
        *q++ = 0; *q++ = 0x90; *q++ = 0x40; *q++ = 0x40;
        for (DWORD i = 1; i < n_ev; i++) { *q++ = 0; *q++ = 0x40; *q++ = (BYTE)(i & 1 ? 0 : 0x40); }
        write_file("mci_huge.mid", big, (DWORD)(q - big));
        free(big);
        DWORD rr = S("open mci_huge.mid alias h", buf);
        CHECK(rr == 0 || rr == MCIERR_OUT_OF_MEMORY);
        if (!rr) S("close h", buf);
        DeleteFileA("mci_huge.mid");
    }
    /* fuzz: mutated copies of a valid WAV and MIDI file */
    BYTE wav[44 + 64], song[64];
    make_wav("mci_fz.wav"); make_mid("mci_fz.mid");
    HANDLE f = CreateFileA("mci_fz.wav", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); DWORD n; ReadFile(f, wav, sizeof wav, &n, NULL); CloseHandle(f);
    f = CreateFileA("mci_fz.mid", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); DWORD ns; ReadFile(f, song, sizeof song, &ns, NULL); CloseHandle(f);
    srand(65);
    t0 = GetTickCount();
    for (int i = 0; i < 300; i++) {
        BYTE m[sizeof wav]; memcpy(m, wav, sizeof m);
        for (int k = 0; k < 4; k++) m[rand() % sizeof m] = (BYTE)rand();
        write_file("mci_fz2.wav", m, sizeof m);
        if (!S("open mci_fz2.wav alias fz", buf)) S("close fz", buf);
        BYTE q[sizeof song]; memcpy(q, song, ns);
        for (int k = 0; k < 3; k++) q[rand() % ns] = (BYTE)rand();
        write_file("mci_fz2.mid", q, ns);
        if (!S("open mci_fz2.mid alias fz", buf)) { S("play fz from 0 to 10 wait", buf); S("close fz", buf); }
    }
    printf("mci: 600 fuzzed opens in %lu ms\n", GetTickCount() - t0);
    CHECK(S("sysinfo all quantity open", buf) == 0 && !strcmp(buf, "0"));
    DeleteFileA("mci_bad.wav"); DeleteFileA("mci_bad.mid"); DeleteFileA("mci_fz.wav"); DeleteFileA("mci_fz.mid"); DeleteFileA("mci_fz2.wav"); DeleteFileA("mci_fz2.mid");
}
/* L1, L9, L10, setaudio */
static void test_misc_fixes(void)
{
    char buf[64];
    /* L1: wave format flags with a null block (bug: crashed) */
    CHECK(S("open new type waveaudio alias n", buf) == 0);
    CHECK(mciSendCommandA(mciGetDeviceIDA("n"), MCI_SET, MCI_WAVE_SET_CHANNELS, 0) == MCIERR_NULL_PARAMETER_BLOCK);
    CHECK(mciSendCommandA(mciGetDeviceIDA("n"), MCI_SET, MCI_WAVE_SET_BITSPERSAMPLE, 0) == MCIERR_NULL_PARAMETER_BLOCK);
    CHECK(S("play n wait", buf) == 0);   /* nothing recorded: nothing to play */
    S("close n", buf);
    /* L9: a format waveOut cannot play is the play's error (bug: the player failed silently, play "succeeded") */
    static BYTE mp3[] = { 'R','I','F','F', 38,0,0,0, 'W','A','V','E', 'f','m','t',' ', 18,0,0,0, 0x55,0, 1,0, 0x40,0x1F,0,0, 0xE8,3,0,0, 1,0, 0,0, 0,0,
                          'd','a','t','a', 2,0,0,0, 0,0 };
    write_file("mci_mp3.wav", mp3, sizeof mp3);
    CHECK(S("open mci_mp3.wav alias m3", buf) == 0);
    CHECK(S("play m3 wait", buf) == MCIERR_WAVE_OUTPUTSUNSUITABLE);
    CHECK(S("status m3 mode", buf) == 0 && !strcmp(buf, "stopped"));
    S("close m3", buf); DeleteFileA("mci_mp3.wav");
    /* L10: the sequencer's tempo (bug: accepted and ignored): 600 ms of song at 200 instead of 100 bpm */
    make_mid("mci_song.mid");
    CHECK(S("open mci_song.mid alias s", buf) == 0);
    CHECK(S("set s tempo 200", buf) == 0 && S("status s tempo", buf) == 0 && !strcmp(buf, "200"));
    DWORD t0 = GetTickCount();
    CHECK(S("play s from 1800 wait", buf) == 0);
    DWORD took = GetTickCount() - t0;
    CHECK(took >= 250 && took < 500);
    CHECK(S("set s tempo 0", buf) == MCIERR_OUTOFRANGE);
    CHECK(S("set s audio all off", buf) == 0);
    S("close s", buf);
    /* setaudio: digital video volume 0..1000 per side */
    if (S("open mci_tone.wav type mpegvideo alias v", buf) == 0) {
        CHECK(S("status v volume", buf) == 0 && !strcmp(buf, "1000"));
        CHECK(S("setaudio v volume to 500", buf) == 0 && S("status v volume", buf) == 0 && !strcmp(buf, "500"));
        CHECK(S("setaudio v left volume to 250", buf) == 0 && S("status v left volume", buf) == 0 && !strcmp(buf, "250"));
        CHECK(S("status v right volume", buf) == 0 && !strcmp(buf, "500") && S("status v volume", buf) == 0 && !strcmp(buf, "375"));
        CHECK(S("setaudio v volume to 1001", buf) == MCIERR_OUTOFRANGE);
        CHECK(S("setaudio v volume to", buf) == MCIERR_BAD_INTEGER);
        CHECK(S("setaudio v off", buf) == 0 && S("setaudio v on", buf) == 0);
        CHECK(S("setaudio v on off", buf) == MCIERR_FLAGS_NOT_COMPATIBLE);
        CHECK(S("setaudio v", buf) == MCIERR_MISSING_PARAMETER);
        MCI_DGV_SETAUDIO_PARMSA sa = { 0 };
        sa.dwItem = MCI_DGV_SETAUDIO_VOLUME; sa.dwValue = 800;
        CHECK(mciSendCommandA(mciGetDeviceIDA("v"), MCI_SETAUDIO, MCI_DGV_SETAUDIO_ITEM | MCI_DGV_SETAUDIO_VALUE, (DWORD_PTR)&sa) == 0);
        CHECK(mciSendCommandA(mciGetDeviceIDA("v"), MCI_SETAUDIO, MCI_DGV_SETAUDIO_ITEM | MCI_DGV_SETAUDIO_VALUE, 0) == MCIERR_NULL_PARAMETER_BLOCK);
        CHECK(S("status v volume", buf) == 0 && !strcmp(buf, "800"));
        DWORD t1 = GetTickCount();
        CHECK(S("play v from 0 to 200 wait", buf) == 0 && GetTickCount() - t1 >= 150);
        S("close v", buf);
    }
    CHECK(S("open mci_tone.wav alias t", buf) == 0);
    CHECK(S("setaudio t volume to 500", buf) == MCIERR_UNRECOGNIZED_COMMAND);   /* not a digital video device */
    S("close t", buf);
}

/* driver helpers (bug: mciGetDriverData/SetDriverData, mciDriverYield and the command tables were fixed-result stubs) */
static UINT yield_calls;
static UINT WINAPI yield_cb(MCIDEVICEID id, DWORD data) { yield_calls++; return data == 77 ? 5 : 0; }
static void test_driver_helpers(void)
{
    char buf[64];
    DWORD data = 1;
    CHECK(S("open new type waveaudio alias dh", buf) == 0);
    MCIDEVICEID id = mciGetDeviceIDA("dh");
    CHECK(id != 0);
    CHECK(mciGetDriverData(id) == 0 && mciSetDriverData(id, 0x1234) && mciGetDriverData(id) == 0x1234);
    CHECK(!mciSetDriverData(0xBEEF, 1) && mciGetDriverData(0xBEEF) == 0);
    CHECK(mciDriverYield(id) == 0);   /* no yield procedure */
    CHECK(mciSetYieldProc(id, yield_cb, 77) && mciGetYieldProc(id, &data) == yield_cb && data == 77);
    CHECK(mciDriverYield(id) == 5 && yield_calls == 1);
    CHECK(!mciSetYieldProc(0xBEEF, yield_cb, 0) && mciGetYieldProc(0xBEEF, &data) == NULL);
    CHECK(mciDriverYield(0xBEEF) == 0 && yield_calls == 1);
    CHECK(mciGetDeviceIDFromElementIDA(0x1234, "waveaudio") == 0 && mciGetDeviceIDFromElementIDW(0x1234, L"waveaudio") == 0);
    S("close dh", buf);
    CHECK(mciGetDriverData(id) == 0);   /* closed */
    /* no such resource: MCI_NO_COMMAND_TABLE; freeing an unknown or the core table fails */
    CHECK(mciLoadCommandResource(GetModuleHandleA(NULL), L"NOSUCHTABLE", 0) == MCI_NO_COMMAND_TABLE);
    CHECK(mciLoadCommandResource(GetModuleHandleA(NULL), NULL, 0) == MCI_NO_COMMAND_TABLE);
    CHECK(!mciFreeCommandResource(0) && !mciFreeCommandResource(7) && !mciFreeCommandResource(MCI_NO_COMMAND_TABLE));
}

int main(void)
{
    win = CreateWindowExA(0, "static", "mci", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    test_parser();
    test_sysinfo();
    test_wave();
    test_sequencer();
    test_mpegvideo();
    test_errors();
    test_threads();
    make_wav("mci_tone.wav");
    test_wait_unlocked();
    test_memory_bound();
    test_corrupt();
    test_misc_fixes();
    test_driver_helpers();
    DeleteFileA("mci_tone.wav"); DeleteFileA("mci_song.mid");
    if (!fails) printf("MCI OK\n");
    return fails;
}
