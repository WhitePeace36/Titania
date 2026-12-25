/* Regression tests for Pre-Hunt-9 P2 Batch 10b (MM-1 remainder) + Batch 13a (T-L remainder):
 *   mm1:       Win11 26100 bad-pointer AV-vs-error parity in src/winmm_wave.cpp & src/winmm_mci.cpp
 *              (run6 sweep121, run7 sweep123, own-tests wave_1346 & wave_902)
 *   tl_steam:  src/steam.cpp:602 — steam.exe launcher must sleep without 100 ms polling even when
 *              an adopted descendant is unknown to steam.exe's tt_proclist
 *   tl_comm:   src/comm.cpp:355,363 — serial port engine thread must not poll/usleep at 100 Hz when
 *              the device hangs up with a full input queue, and must still deliver all buffered bytes
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"
#include "thread_wakes.h"

static int g_fails = 0, g_checks = 0;
#define CHECK(c, ...) do { g_checks++; if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

/* ------------------------------------------------------------------ SEH AV trap */
static jmp_buf g_jb;
static volatile LONG g_armed = 0;
static DWORD g_main_tid = 0;
static DWORD g_last_exc = 0;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (GetCurrentThreadId() != g_main_tid || !g_armed) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    g_last_exc = ep->ExceptionRecord->ExceptionCode;
    g_armed = 0;
    longjmp(g_jb, 1);
}

#define EXPECT_AV(call, ...) do { \
    int av_ = 0; g_last_exc = 0; \
    if (!setjmp(g_jb)) { g_armed = 1; (void)(call); } else { av_ = 1; } \
    g_armed = 0; \
    CHECK(av_ && g_last_exc == EXCEPTION_ACCESS_VIOLATION, __VA_ARGS__); \
} while (0)

/* ------------------------------------------------------------------ minimal AVI builder */
static void put_u16(BYTE *p, WORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void put_u32(BYTE *p, DWORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

static int make_avi(const char *path)
{
    enum { W = 16, H = 16, FRAMES = 4, FSIZE = W * H * 3 };
    BYTE buf[8192];
    DWORD pos = 0;
    memset(buf, 0, sizeof buf);
    memcpy(buf + pos, "RIFF", 4); pos += 4;
    DWORD riff_sz = pos; pos += 4;
    memcpy(buf + pos, "AVI ", 4); pos += 4;
    memcpy(buf + pos, "LIST", 4); pos += 4;
    DWORD hdrl_sz = pos; pos += 4;
    DWORD hdrl_st = pos;
    memcpy(buf + pos, "hdrl", 4); pos += 4;
    memcpy(buf + pos, "avih", 4); pos += 4;
    put_u32(buf + pos, 56); pos += 4;
    put_u32(buf + pos + 0, 100000);
    put_u32(buf + pos + 4, FSIZE * 10);
    put_u32(buf + pos + 12, 0x10);
    put_u32(buf + pos + 16, FRAMES);
    put_u32(buf + pos + 24, 1);
    put_u32(buf + pos + 28, FSIZE);
    put_u32(buf + pos + 32, W);
    put_u32(buf + pos + 36, H);
    pos += 56;
    memcpy(buf + pos, "LIST", 4); pos += 4;
    DWORD strl_sz = pos; pos += 4;
    DWORD strl_st = pos;
    memcpy(buf + pos, "strl", 4); pos += 4;
    memcpy(buf + pos, "strh", 4); pos += 4;
    put_u32(buf + pos, 56); pos += 4;
    memcpy(buf + pos + 0, "vids", 4);
    memcpy(buf + pos + 4, "DIB ", 4);
    put_u32(buf + pos + 20, 1);
    put_u32(buf + pos + 24, 10);
    put_u32(buf + pos + 32, FRAMES);
    put_u32(buf + pos + 36, FSIZE);
    put_u16(buf + pos + 52, W);
    put_u16(buf + pos + 54, H);
    pos += 56;
    memcpy(buf + pos, "strf", 4); pos += 4;
    put_u32(buf + pos, 40); pos += 4;
    put_u32(buf + pos + 0, 40);
    put_u32(buf + pos + 4, W);
    put_u32(buf + pos + 8, H);
    put_u16(buf + pos + 12, 1);
    put_u16(buf + pos + 14, 24);
    put_u32(buf + pos + 20, FSIZE);
    pos += 40;
    put_u32(buf + strl_sz, pos - strl_st);
    put_u32(buf + hdrl_sz, pos - hdrl_st);
    memcpy(buf + pos, "LIST", 4); pos += 4;
    DWORD movi_sz = pos; pos += 4;
    DWORD movi_st = pos;
    memcpy(buf + pos, "movi", 4); pos += 4;
    DWORD offs[FRAMES];
    for (int i = 0; i < FRAMES; i++) {
        offs[i] = pos - movi_st;
        memcpy(buf + pos, "00db", 4); pos += 4;
        put_u32(buf + pos, FSIZE); pos += 4;
        memset(buf + pos, 0x33, FSIZE);
        pos += FSIZE;
    }
    put_u32(buf + movi_sz, pos - movi_st);
    memcpy(buf + pos, "idx1", 4); pos += 4;
    put_u32(buf + pos, FRAMES * 16); pos += 4;
    for (int i = 0; i < FRAMES; i++) {
        memcpy(buf + pos, "00db", 4); pos += 4;
        put_u32(buf + pos, 0x10); pos += 4;
        put_u32(buf + pos, offs[i]); pos += 4;
        put_u32(buf + pos, FSIZE); pos += 4;
    }
    put_u32(buf + riff_sz, pos - 8);
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD w = 0;
    BOOL ok = WriteFile(h, buf, pos, &w, NULL) && w == pos;
    CloseHandle(h);
    return ok;
}

/* ================================================================== MM-1 */
#ifndef MCI_WHERE
#define MCI_WHERE 0x0843
#define MCI_PUT   0x0842
#define MCI_WINDOW 0x0841
#endif
#ifndef MCI_DGV_WHERE_SOURCE
#define MCI_DGV_WHERE_SOURCE      0x00020000L
#define MCI_DGV_PUT_DESTINATION   0x00040000L
#define MCI_DGV_RECT              0x00010000L
#define MCI_DGV_WINDOW_HWND       0x00010000L
#define MCI_DGV_STEP_FRAMES       0x00020000L
#endif

static void test_mm1(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);

    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(noacc && ro, "VirtualAlloc");
    if (!noacc || !ro) { if (vh) RemoveVectoredExceptionHandler(vh); return; }

    MCI_OPEN_PARMSA *ro_cd = (MCI_OPEN_PARMSA *)ro;
    ro_cd->lpstrDeviceType = "cdaudio";
    ro_cd->lpstrAlias = "cd_ro_mm1";
    DWORD oldp = 0;
    VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);

    WAVEFORMATEX pcm = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
    HWAVEIN hwi = NULL;
    WAVEHDR good_hdr;
    memset(&good_hdr, 0, sizeof good_hdr);

    /* 1. waveOutGetDevCapsW/A: bad device ID takes precedence over unwritable caps (Win11 sweep121 & wave_1346:940-941) */
    UINT bad_wo_id = waveOutGetNumDevs() + 10;
    CHECK(waveOutGetDevCapsW(bad_wo_id, (WAVEOUTCAPSW *)noacc, sizeof(WAVEOUTCAPSW)) == MMSYSERR_BADDEVICEID,
          "waveOutGetDevCapsW(bad_id, noacc) != BADDEVICEID");
    CHECK(waveOutGetDevCapsA(bad_wo_id, (WAVEOUTCAPSA *)noacc, sizeof(WAVEOUTCAPSA)) == MMSYSERR_BADDEVICEID,
          "waveOutGetDevCapsA(bad_id, noacc) != BADDEVICEID");
    CHECK(waveOutGetDevCapsW(bad_wo_id, NULL, sizeof(WAVEOUTCAPSW)) == MMSYSERR_INVALPARAM,
          "waveOutGetDevCapsW(bad_id, NULL) != INVALPARAM");

    /* 2. waveInOpen: NULL -> INVALPARAM (11), unreadable handle/format -> C0000005 (Win11 wave_1346:944) */
    CHECK(waveInOpen(NULL, WAVE_MAPPER, &pcm, 0, 0, CALLBACK_NULL) == MMSYSERR_INVALPARAM,
          "waveInOpen(NULL, &pcm) != INVALPARAM");
    CHECK(waveInOpen(&hwi, WAVE_MAPPER, NULL, 0, 0, WAVE_FORMAT_QUERY) == MMSYSERR_INVALPARAM,
          "waveInOpen(&hwi, NULL) != INVALPARAM");
    EXPECT_AV(waveInOpen((LPHWAVEIN)noacc, WAVE_MAPPER, &pcm, 0, 0, CALLBACK_NULL),
              "waveInOpen(noacc handle) must raise C0000005");
    EXPECT_AV(waveInOpen(&hwi, WAVE_MAPPER, (LPCWAVEFORMATEX)noacc, 0, 0, WAVE_FORMAT_QUERY),
              "waveInOpen(noacc fmt) must raise C0000005");

    /* 3. waveInPrepareHeader: NULL hdr -> 11, valid hdr + NULL handle -> 5, noacc hdr -> C0000005 */
    CHECK(waveInPrepareHeader(NULL, NULL, sizeof(WAVEHDR)) == MMSYSERR_INVALPARAM,
          "waveInPrepareHeader(NULL, NULL) != INVALPARAM");
    CHECK(waveInPrepareHeader(NULL, &good_hdr, sizeof(WAVEHDR)) == MMSYSERR_INVALHANDLE,
          "waveInPrepareHeader(NULL, good) != INVALHANDLE");
    EXPECT_AV(waveInPrepareHeader(NULL, (LPWAVEHDR)noacc, sizeof(WAVEHDR)),
              "waveInPrepareHeader(NULL, noacc) must raise C0000005");

    /* 4. mixerGetDevCapsW/A: bad mixer ID takes precedence over unwritable caps (Win11 wave_1346:945-946) */
    UINT bad_mx_id = mixerGetNumDevs() + 10;
    CHECK(mixerGetDevCapsW(bad_mx_id, (MIXERCAPSW *)noacc, sizeof(MIXERCAPSW)) == MMSYSERR_BADDEVICEID,
          "mixerGetDevCapsW(bad_id, noacc) != BADDEVICEID");
    CHECK(mixerGetDevCapsA(bad_mx_id, (MIXERCAPSA *)noacc, sizeof(MIXERCAPSA)) == MMSYSERR_BADDEVICEID,
          "mixerGetDevCapsA(bad_id, noacc) != BADDEVICEID");

    /* 5. mixer*: NULL -> INVALPARAM (11), unreadable/unwritable parameter block -> C0000005 (Win11 wave_1346:947,948,972-975,998-1000) */
    CHECK(mixerOpen(NULL, 0, 0, 0, 0) == MMSYSERR_INVALPARAM, "mixerOpen(NULL)");
    CHECK(mixerGetID((HMIXEROBJ)0, NULL, MIXER_OBJECTF_MIXER) == MMSYSERR_INVALPARAM, "mixerGetID(NULL)");
    CHECK(mixerGetLineInfoW((HMIXEROBJ)0, NULL, MIXER_OBJECTF_MIXER) == MMSYSERR_INVALPARAM, "mixerGetLineInfoW(NULL)");
    CHECK(mixerGetLineInfoA((HMIXEROBJ)0, NULL, MIXER_OBJECTF_MIXER) == MMSYSERR_INVALPARAM, "mixerGetLineInfoA(NULL)");
    CHECK(mixerGetLineControlsW((HMIXEROBJ)0, NULL, MIXER_OBJECTF_MIXER) == MMSYSERR_INVALPARAM, "mixerGetLineControlsW(NULL)");
    CHECK(mixerGetLineControlsA((HMIXEROBJ)0, NULL, MIXER_OBJECTF_MIXER) == MMSYSERR_INVALPARAM, "mixerGetLineControlsA(NULL)");
    CHECK(mixerGetControlDetailsW((HMIXEROBJ)0, NULL, MIXER_OBJECTF_MIXER) == MMSYSERR_INVALPARAM, "mixerGetControlDetailsW(NULL)");
    CHECK(mixerGetControlDetailsA((HMIXEROBJ)0, NULL, MIXER_OBJECTF_MIXER) == MMSYSERR_INVALPARAM, "mixerGetControlDetailsA(NULL)");
    CHECK(mixerSetControlDetails((HMIXEROBJ)0, NULL, MIXER_OBJECTF_MIXER) == MMSYSERR_INVALPARAM, "mixerSetControlDetails(NULL)");

    EXPECT_AV(mixerOpen((LPHMIXER)noacc, 0, 0, 0, 0), "mixerOpen(noacc) must raise C0000005");
    EXPECT_AV(mixerGetID((HMIXEROBJ)0, (UINT *)noacc, MIXER_OBJECTF_MIXER), "mixerGetID(noacc) must raise C0000005");
    EXPECT_AV(mixerGetLineInfoW((HMIXEROBJ)0, (LPMIXERLINEW)noacc, MIXER_OBJECTF_MIXER | MIXER_GETLINEINFOF_DESTINATION),
              "mixerGetLineInfoW(noacc) must raise C0000005");
    EXPECT_AV(mixerGetLineInfoA((HMIXEROBJ)0, (LPMIXERLINEA)noacc, MIXER_OBJECTF_MIXER | MIXER_GETLINEINFOF_DESTINATION),
              "mixerGetLineInfoA(noacc) must raise C0000005");
    EXPECT_AV(mixerGetLineControlsW((HMIXEROBJ)0, (LPMIXERLINECONTROLSW)noacc, MIXER_OBJECTF_MIXER | MIXER_GETLINECONTROLSF_ALL),
              "mixerGetLineControlsW(noacc) must raise C0000005");
    EXPECT_AV(mixerGetLineControlsA((HMIXEROBJ)0, (LPMIXERLINECONTROLSA)noacc, MIXER_OBJECTF_MIXER | MIXER_GETLINECONTROLSF_ALL),
              "mixerGetLineControlsA(noacc) must raise C0000005");
    EXPECT_AV(mixerGetControlDetailsW((HMIXEROBJ)0, (LPMIXERCONTROLDETAILS)noacc, MIXER_OBJECTF_MIXER | MIXER_GETCONTROLDETAILSF_VALUE),
              "mixerGetControlDetailsW(noacc) must raise C0000005");
    EXPECT_AV(mixerGetControlDetailsA((HMIXEROBJ)0, (LPMIXERCONTROLDETAILS)noacc, MIXER_OBJECTF_MIXER | MIXER_GETCONTROLDETAILSF_VALUE),
              "mixerGetControlDetailsA(noacc) must raise C0000005");
    EXPECT_AV(mixerSetControlDetails((HMIXEROBJ)0, (LPMIXERCONTROLDETAILS)noacc, MIXER_OBJECTF_MIXER | MIXER_SETCONTROLDETAILSF_VALUE),
              "mixerSetControlDetails(noacc) must raise C0000005");

    /* 6. mciGetDeviceIDA/W: NULL -> 0 + LastError 87; noacc -> C0000005 (Win11 sweep121) */
    SetLastError(0);
    CHECK(mciGetDeviceIDA(NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "mciGetDeviceIDA(NULL): gle=%lu want 87", GetLastError());
    SetLastError(0);
    CHECK(mciGetDeviceIDW(NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "mciGetDeviceIDW(NULL): gle=%lu want 87", GetLastError());
    EXPECT_AV(mciGetDeviceIDA((const char *)noacc), "mciGetDeviceIDA(noacc) must raise C0000005");
    EXPECT_AV(mciGetDeviceIDW((const WCHAR *)noacc), "mciGetDeviceIDW(noacc) must raise C0000005");

    /* 7. MCI_OPEN cdaudio: noaccess_element -> 266 without AV; readonly/noaccess_alias -> C0000005 (Win11 sweep121) */
    MCI_OPEN_PARMSA cd = { 0 };
    cd.lpstrDeviceType = "cdaudio";
    cd.lpstrElementName = (LPCSTR)noacc;
    cd.lpstrAlias = "cd_elem_mm1";
    MCIERROR er = mciSendCommandA(0, MCI_OPEN, MCI_OPEN_TYPE | MCI_OPEN_ELEMENT | MCI_OPEN_ALIAS, (DWORD_PTR)&cd);
    CHECK(er == MCIERR_CANNOT_LOAD_DRIVER, "MCI_OPEN cdaudio noacc element = %lu want 266", (unsigned long)er);
    EXPECT_AV(mciSendCommandA(0, MCI_OPEN, MCI_OPEN_TYPE | MCI_OPEN_ALIAS, (DWORD_PTR)ro_cd),
              "MCI_OPEN cdaudio readonly must raise C0000005");
    cd.lpstrElementName = NULL;
    cd.lpstrAlias = (LPCSTR)noacc;
    EXPECT_AV(mciSendCommandA(0, MCI_OPEN, MCI_OPEN_TYPE | MCI_OPEN_ALIAS, (DWORD_PTR)&cd),
              "MCI_OPEN cdaudio noacc alias must raise C0000005");

    /* 8. avivideo MCI_WHERE / MCI_PUT / MCI_WINDOW / MCI_STEP (Win11 wave_902.c:237-241) */
    char tmp[MAX_PATH], avi[MAX_PATH], cmd[512], ret[128];
    GetTempPathA(sizeof tmp, tmp);
    snprintf(avi, sizeof avi, "%stt_mm1_tl_1440.avi", tmp);
    CHECK(make_avi(avi), "make_avi");
    snprintf(cmd, sizeof cmd, "open \"%s\" type avivideo alias av_mm1", avi);
    CHECK(mciSendStringA(cmd, ret, sizeof ret, NULL) == 0, "open avivideo");
    MCIDEVICEID av = mciGetDeviceIDA("av_mm1");
    CHECK(av != 0, "av id");
    if (av) {
        EXPECT_AV(mciSendCommandW(av, MCI_WHERE, MCI_DGV_WHERE_SOURCE, 0), "MCI_WHERE NULL -> AV");
        EXPECT_AV(mciSendCommandW(av, MCI_WHERE, MCI_DGV_WHERE_SOURCE, (DWORD_PTR)noacc), "MCI_WHERE noacc -> AV");
        EXPECT_AV(mciSendCommandW(av, MCI_WHERE, MCI_DGV_WHERE_SOURCE, (DWORD_PTR)ro), "MCI_WHERE readonly -> AV");
        CHECK(mciSendCommandW(av, MCI_PUT, MCI_DGV_PUT_DESTINATION, 0) == 0, "MCI_PUT dest NULL (no RECT) -> 0");
        EXPECT_AV(mciSendCommandW(av, MCI_PUT, MCI_DGV_PUT_DESTINATION | MCI_DGV_RECT, 0), "MCI_PUT RECT NULL -> AV");
        EXPECT_AV(mciSendCommandW(av, MCI_PUT, MCI_DGV_PUT_DESTINATION | MCI_DGV_RECT, (DWORD_PTR)noacc), "MCI_PUT RECT noacc -> AV");
        EXPECT_AV(mciSendCommandW(av, MCI_WINDOW, MCI_DGV_WINDOW_HWND, 0), "MCI_WINDOW HWND NULL -> AV");
        EXPECT_AV(mciSendCommandW(av, MCI_WINDOW, MCI_DGV_WINDOW_HWND, (DWORD_PTR)noacc), "MCI_WINDOW HWND noacc -> AV");
        EXPECT_AV(mciSendCommandW(av, MCI_STEP, MCI_DGV_STEP_FRAMES, 0), "MCI_STEP FRAMES NULL -> AV");
        EXPECT_AV(mciSendCommandW(av, MCI_STEP, MCI_DGV_STEP_FRAMES, (DWORD_PTR)noacc), "MCI_STEP FRAMES noacc -> AV");
        CHECK(mciSendStringA("status av_mm1 mode", ret, sizeof ret, NULL) == 0 && !strcmp(ret, "stopped"),
              "MCI lock clean after unwinds: %s", ret);
        CHECK(mciSendCommandW(av, MCI_CLOSE, 0, 0) == 0, "MCI_CLOSE");
    }
    DeleteFileA(avi);

    VirtualFree(noacc, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
    if (vh) RemoveVectoredExceptionHandler(vh);
}

/* ================================================================== T-L steam.cpp:602 */
static long number_in(const char *file, const char *key)
{
    char line[256];
    long v = -1;
    FILE *f = fopen(file, "r");
    if (!f) return -1;
    while (fgets(line, sizeof line, f)) if (!strncmp(line, key, strlen(key))) { v = atol(line + strlen(key)); break; }
    fclose(f);
    return v;
}
static DWORD parent_of(DWORD pid)
{
    char p[64];
    snprintf(p, sizeof p, "Z:\\proc\\%lu\\status", linux_id(pid));
    return windows_id(number_in(p, "PPid:"));
}
static long sleeps_of_thread(DWORD pid, DWORD tid)
{
    char p[96];
    snprintf(p, sizeof p, "Z:\\proc\\%lu\\task\\%lu\\status", linux_id(pid), tid);
    return number_in(p, "voluntary_ctxt_switches:");
}
static int is_clock_thread(DWORD pid, DWORD tid)
{
    char p[96], line[64] = "";
    snprintf(p, sizeof p, "Z:\\proc\\%lu\\task\\%lu\\status", linux_id(pid), tid);
    FILE *f = fopen(p, "r");
    if (f) { if (!fgets(line, sizeof line, f)) line[0] = 0; fclose(f); }
    return !strncmp(line, "Name:\ttt-kuser", 14);
}

static void test_tl_steam_boot(void)
{
    /* Spawn tl_steam_child; child removes its own proclist entry and signals ready so boot exits,
     * leaving steam.exe waiting on a live child unknown to tt_proclist (hits src/steam.cpp:602). */
    char exe[MAX_PATH], cmd[MAX_PATH + 96], evname[64];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(evname, sizeof evname, "Local\\tt_mm1tl_steam_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, evname);
    CHECK(ev != NULL, "CreateEventA");
    snprintf(cmd, sizeof cmd, "\"%s\" tl_steam_child %lu %s", exe, (unsigned long)GetCurrentProcessId(), evname);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn tl_steam_child err=%lu", GetLastError());
    if (pi.hProcess) {
        if (ev) WaitForSingleObject(ev, 3000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    if (ev) CloseHandle(ev);
}

static void remove_own_proclist_entry(char *saved_path, size_t path_cap, char *saved_data, size_t data_cap)
{
    if (saved_path && path_cap) saved_path[0] = 0;
    if (saved_data && data_cap) saved_data[0] = 0;
    char rtd[MAX_PATH] = "";
    if (!GetEnvironmentVariableA("TT_RTD", rtd, sizeof rtd)) return;
    char wrtd[MAX_PATH + 16];
    snprintf(wrtd, sizeof wrtd, "Z:%s", rtd);
    for (char *q = wrtd; *q; q++) if (*q == '/') *q = '\\';
    char pat[MAX_PATH + 32];
    snprintf(pat, sizeof pat, "%s\\*", wrtd);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    unsigned long my_lpid = linux_id(GetCurrentProcessId());
    do {
        if (fd.cFileName[0] == '.') continue;
        char ppat[MAX_PATH + 64];
        snprintf(ppat, sizeof ppat, "%s\\%s\\procs\\%lu-*", wrtd, fd.cFileName, my_lpid);
        WIN32_FIND_DATAA pfd;
        HANDLE ph = FindFirstFileA(ppat, &pfd);
        if (ph != INVALID_HANDLE_VALUE) {
            do {
                if (strstr(pfd.cFileName, ".t")) continue;
                char full[MAX_PATH + 96];
                snprintf(full, sizeof full, "%s\\%s\\procs\\%s", wrtd, fd.cFileName, pfd.cFileName);
                if (saved_path && path_cap && !saved_path[0]) {
                    snprintf(saved_path, path_cap, "%s", full);
                    if (saved_data && data_cap) {
                        FILE *fp = fopen(full, "rb");
                        if (fp) {
                            size_t nr = fread(saved_data, 1, data_cap - 1, fp);
                            saved_data[nr] = 0;
                            fclose(fp);
                        }
                    }
                }
                DeleteFileA(full);
            } while (FindNextFileA(ph, &pfd));
            FindClose(ph);
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
}

static void publish_session0_entry(const char *path, const char *orig)
{
    if (!path || !*path || !orig || !*orig) return;
    char buf[4096], tmp[MAX_PATH + 112];
    size_t out = 0;
    const char *p = orig;
    while (*p && out + 32 < sizeof buf) {
        if (!strncmp(p, "session=", 8)) {
            out += (size_t)snprintf(buf + out, sizeof buf - out, "session=0");
            while (*p && *p != '\n') p++;
        } else {
            buf[out++] = *p++;
        }
    }
    buf[out] = 0;
    snprintf(tmp, sizeof tmp, "%s.s0tmp", path);
    FILE *fp = fopen(tmp, "wb");
    if (fp) {
        fwrite(buf, 1, out, fp);
        fclose(fp);
        MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING);
    }
}

static void test_tl_steam_s0_boot(void)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 96], evname[64];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(evname, sizeof evname, "Local\\tt_mm1tl_s0_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, evname);
    CHECK(ev != NULL, "CreateEventA s0");
    snprintf(cmd, sizeof cmd, "\"%s\" tl_steam_s0_child %lu %s", exe, (unsigned long)GetCurrentProcessId(), evname);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn s0_child err=%lu", GetLastError());
    if (pi.hProcess) {
        if (ev) WaitForSingleObject(ev, 3000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    if (ev) CloseHandle(ev);
}

static void test_tl_steam_s0_child(DWORD boot_pid, const char *evname)
{
    char saved_path[MAX_PATH + 96] = "", saved_data[2048] = "";
    remove_own_proclist_entry(saved_path, sizeof saved_path, saved_data, sizeof saved_data);
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, evname);
    if (ev) { SetEvent(ev); CloseHandle(ev); }
    DWORD launcher = 0;
    for (int i = 0; i < 300 && ((launcher = parent_of(GetCurrentProcessId())) == boot_pid || !launcher); i++) Sleep(10);
    /* Stay unknown >250 ms (past any 150 ms grace), then publish session=0 while staying alive.
     * steam.exe must wake immediately via inotify and exit cleanly without waiting for us. */
    Sleep(280);
    publish_session0_entry(saved_path, saved_data);
    /* Stay alive up to 2.5 s while launcher is still our parent (catches deadlock under 2 s outer
     * timeout), and exit promptly once steam.exe exits and we are reparented. */
    for (int i = 0; i < 125; i++) {
        if (launcher && parent_of(GetCurrentProcessId()) != launcher) break;
        Sleep(20);
    }
}

static void test_tl_steam_child(DWORD boot_pid, const char *evname)
{
    remove_own_proclist_entry(NULL, 0, NULL, 0);
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, evname);
    if (ev) { SetEvent(ev); CloseHandle(ev); }
    DWORD launcher = 0;
    for (int i = 0; i < 300 && ((launcher = parent_of(GetCurrentProcessId())) == boot_pid || !launcher); i++) Sleep(10);
    CHECK(launcher && launcher != boot_pid, "launcher did not adopt child");
    Sleep(100);
    DWORD tid[64];
    long before[64], sum = 0;
    int n = 0;
    char dir[64];
    WIN32_FIND_DATAA fd;
    snprintf(dir, sizeof dir, "Z:\\proc\\%lu\\task\\*", linux_id(launcher));
    HANDLE h = FindFirstFileA(dir, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do if (n < 64 && (tid[n] = (DWORD)atoi(fd.cFileName))) { before[n] = sleeps_of_thread(launcher, tid[n]); n++; } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    CHECK(n > 0, "no threads of launcher %lu", (unsigned long)launcher);
    Sleep(600);
    for (int i = 0; i < n; i++) {
        long d = sleeps_of_thread(launcher, tid[i]) - before[i];
        if (d > 0 && !is_clock_thread(launcher, tid[i])) sum += d;
    }
    CHECK(sum <= 2, "steam.exe woke %ld times in 600 ms while waiting on unknown child", sum);
}

/* ================================================================== T-L comm.cpp:355,363 */
static void test_tl_comm(void)
{
    HANDLE h = CreateFileA("\\\\.\\COM7", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open COM7 err=%lu", GetLastError());
    if (h == INVALID_HANDLE_VALUE) return;

    COMMTIMEOUTS to = { MAXDWORD, 0, 0, 0, 0 };
    CHECK(SetCommTimeouts(h, &to), "SetCommTimeouts");
    CHECK(SetCommMask(h, EV_RXCHAR), "SetCommMask(EV_RXCHAR)");

    OVERLAPPED ov = { 0 };
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD n = 0;

    /* Review #3a: write under EV_RXCHAR (no EV_TXEMPTY), wait for drain, then SetCommMask(EV_TXEMPTY)
     * + WaitCommEvent must stay ERROR_IO_PENDING (no phantom EV_TXEMPTY from earlier drained write). */
    {
        char probe_tx[4] = "tx!", probe_rx[4] = { 0 };
        ResetEvent(ov.hEvent);
        BOOL wr = WriteFile(h, probe_tx, 3, &n, &ov);
        CHECK((wr || GetLastError() == ERROR_IO_PENDING) && GetOverlappedResult(h, &ov, &n, TRUE) && n == 3,
              "probe WriteFile");
        /* Wait for loopback echo and drain */
        COMSTAT pst = { 0 }; DWORD perr = 0;
        for (int i = 0; i < 100 && (!ClearCommError(h, &perr, &pst) || pst.cbInQue < 3); i++) Sleep(5);
        ResetEvent(ov.hEvent);
        BOOL rr = ReadFile(h, probe_rx, 3, &n, &ov);
        CHECK((rr || GetLastError() == ERROR_IO_PENDING) && GetOverlappedResult(h, &ov, &n, TRUE) && n == 3,
              "probe ReadFile");
        CHECK(SetCommMask(h, EV_TXEMPTY), "SetCommMask(EV_TXEMPTY)");
        DWORD evm = 0xdeadbeef;
        OVERLAPPED wov = { 0 };
        wov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        BOOL wce = WaitCommEvent(h, &evm, &wov);
        DWORD werr = GetLastError();
        CHECK(!wce && werr == ERROR_IO_PENDING, "phantom EV_TXEMPTY: wce=%d err=%lu evm=0x%lx", wce, werr, (unsigned long)evm);
        /* Cancelling via SetCommMask(EV_RXCHAR) completes the pending wait with mask 0 */
        CHECK(SetCommMask(h, EV_RXCHAR), "SetCommMask(EV_RXCHAR) restore");
        CHECK(GetOverlappedResult(h, &wov, &n, TRUE) && evm == 0, "cancel WaitCommEvent evm=0x%lx", (unsigned long)evm);
        CloseHandle(wov.hEvent);
    }

    /* Fill the 4096-byte default RX ring buffer completely via loopback echo */
    BYTE tx[4096];
    for (int i = 0; i < 4096; i++) tx[i] = (BYTE)((i * 37 + 13) & 0xFF);
    /* Write in 512-byte chunks so serial_loop.py echoes them without blocking */
    for (int off = 0; off < 4096; off += 512) {
        ResetEvent(ov.hEvent);
        BOOL r = WriteFile(h, tx + off, 512, &n, &ov);
        CHECK((r || GetLastError() == ERROR_IO_PENDING) && GetOverlappedResult(h, &ov, &n, TRUE) && n == 512,
              "WriteFile chunk %d n=%lu", off, (unsigned long)n);
    }
    /* Wait until the 4096-byte RX ring is completely full */
    COMSTAT st = { 0 };
    DWORD errs = 0;
    for (int i = 0; i < 200; i++) {
        if (ClearCommError(h, &errs, &st) && st.cbInQue >= 4096) break;
        Sleep(10);
    }
    CHECK(st.cbInQue >= 4096, "RX ring did not fill: cbInQue=%lu", (unsigned long)st.cbInQue);

    /* Now tell serial_loop.py to close the master PTY (POLLHUP while RX ring is FULL!) */
    ResetEvent(ov.hEvent);
    BOOL r = WriteFile(h, "\0HANG UP\0", 9, &n, &ov);
    CHECK((r || GetLastError() == ERROR_IO_PENDING) && GetOverlappedResult(h, &ov, &n, TRUE) && n == 9,
          "WriteFile HANG UP n=%lu", (unsigned long)n);
    DCB dcb = { sizeof dcb };
    for (int i = 0; i < 200 && GetCommState(h, &dcb); i++) Sleep(10);
    CHECK(!GetCommState(h, &dcb), "master PTY did not hang up");

    Sleep(100);
    /* Measure idle wakeups of the comm engine thread for 500 ms with full ring + POLLHUP */
    int wakes = thread_wakes_most(500);
    CHECK(wakes >= 0 && wakes <= 2, "comm engine woke %d times in 500 ms on POLLHUP with full RX ring", wakes);

    /* Review #1: pending WriteFile on hung-up port with full RX ring must NOT busy-spin at 100% CPU */
    {
        OVERLAPPED wov = { 0 };
        wov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD wn = 0;
        BOOL wr = WriteFile(h, "spin", 4, &wn, &wov);
        CHECK(!wr && GetLastError() == ERROR_IO_PENDING, "WriteFile on HUP+full ring pending");
        Sleep(50);
        int swakes = thread_wakes_most(300);
        CHECK(swakes >= 0 && swakes <= 2, "comm engine spun %d times in 300 ms on HUP+full ring+pending WriteFile", swakes);
        CHECK(CancelIoEx(h, &wov), "CancelIoEx pending write");
        BOOL gor = GetOverlappedResult(h, &wov, &wn, TRUE);
        CHECK(!gor && GetLastError() == ERROR_OPERATION_ABORTED, "cancelled write err=%lu", GetLastError());
        CloseHandle(wov.hEvent);
    }

    /* All 4096 buffered bytes must still be readable cleanly without data loss */
    BYTE rx[4096];
    memset(rx, 0, sizeof rx);
    DWORD got = 0;
    while (got < 4096) {
        ResetEvent(ov.hEvent);
        n = 0;
        r = ReadFile(h, rx + got, 4096 - got, &n, &ov);
        if (!r && GetLastError() == ERROR_IO_PENDING) CHECK(GetOverlappedResult(h, &ov, &n, TRUE), "GetOverlappedResult read");
        else CHECK(r, "ReadFile err=%lu", GetLastError());
        if (!n) break;
        got += n;
    }
    CHECK(got == 4096 && memcmp(rx, tx, 4096) == 0, "buffered RX mismatch: got=%lu", (unsigned long)got);

    /* After draining full ring on hung-up port, engine must still stay completely idle */
    Sleep(50);
    wakes = thread_wakes_most(300);
    CHECK(wakes >= 0 && wakes <= 2, "comm engine woke %d times in 300 ms after draining hung-up ring", wakes);

    CloseHandle(ov.hEvent);
    CloseHandle(h);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *mode = argc > 1 ? argv[1] : "mm1";
    if (!strcmp(mode, "mm1")) {
        test_mm1();
        printf("test_p2_mm1_tl_1440 mm1: %d checks, %d failed\n", g_checks, g_fails);
        if (!g_fails) printf("TEST_P2_MM1_TL_1440 mm1 OK\n");
    } else if (!strcmp(mode, "tl_steam_boot")) {
        test_tl_steam_boot();
        return g_fails ? 1 : 0;
    } else if (!strcmp(mode, "tl_steam_s0_boot")) {
        test_tl_steam_s0_boot();
        return g_fails ? 1 : 0;
    } else if (!strcmp(mode, "tl_steam_s0_child") && argc > 3) {
        test_tl_steam_s0_child((DWORD)strtoul(argv[2], NULL, 10), argv[3]);
        return 0;
    } else if (!strcmp(mode, "tl_steam_child") && argc > 3) {
        test_tl_steam_child((DWORD)strtoul(argv[2], NULL, 10), argv[3]);
        printf("test_p2_mm1_tl_1440 tl_steam: %d checks, %d failed\n", g_checks, g_fails);
        if (!g_fails) printf("TEST_P2_MM1_TL_1440 tl_steam OK\n");
    } else if (!strcmp(mode, "tl_comm")) {
        test_tl_comm();
        printf("test_p2_mm1_tl_1440 tl_comm: %d checks, %d failed\n", g_checks, g_fails);
        if (!g_fails) printf("TEST_P2_MM1_TL_1440 tl_comm OK\n");
    } else {
        printf("unknown mode: %s\n", mode);
        return 2;
    }
    return g_fails ? 1 : 0;
}
