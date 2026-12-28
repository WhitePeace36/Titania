/*
 * Slice 5-6 P2 Stubs Wave 5 Regression Tests (10 disjoint src/ files):
 *   1. p2_security_ext.cpp : DavGetDiskSpaceUsage, LsaApCallPackageUntrusted, Msv1_0ExportSubAuthenticationRoutine
 *   2. winmm_wave.cpp      : SND_LOOP thread-exit handle cleanup + Win11 wdmaud pitch/rate parity
 *   3. audio.cpp           : MMDevices\Audio registry hotplug & unplug refresh via notify thread
 *   4. qmgr.cpp            : BITS ranged download resume (Range: bytes=<off>-<end> + If-Range)
 *                            & notification command retry-delay relaunch
 *   5. tdh.cpp             : TdhEnumerateProviderFieldInformation / TdhQueryProviderFieldInformation
 *                            parsing WEVT_TEMPLATE (CRIM -> WEVT -> KEYW/LEVL/CHAN)
 *   6. winscard.cpp        : SCardGetReaderDeviceInstanceIdA/W & SCardControl (direct + pcscd fallback)
 *   7. wlanapi.cpp         : WlanHostedNetworkSet/QueryProperty, Set/QuerySecondaryKey, InitSettings,
 *                            WlanQuery/SetInterface opcodes
 *   8. cryptui.cpp         : CryptUIWiz*CertRequestNoDS lifecycle + LocalEnroll / LocalEnrollNoDS
 *   9. mpr.cpp             : I_MprSaveConn (HKCU\Network\<drive>), WNetDirectoryNotifyA/W,
 *                            WNetGetPropertyTextA/W, WNetPropertyDialogA/W
 *  10. powrprof.cpp        : DevicePowerSetDeviceState + DevicePowerEnumDevices(WAKEENABLED),
 *                            PowerGetAdaptiveStandbyDiagnostics, SetSuspendState still refuses
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <mmsystem.h>
#include <objbase.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* ============================================================================
 * Helper: --bits-notify-probe <counter-file> child mode for BITS retry test
 * ============================================================================ */
static int run_bits_notify_probe(const char *path, int always_fail)
{
    int count = 0;
    FILE *f = fopen(path, "rb");
    if (f) {
        if (fscanf(f, "%d", &count) != 1) count = 0;
        fclose(f);
    }
    count++;
    f = fopen(path, "wb");
    if (f) {
        fprintf(f, "%d\n", count);
        fclose(f);
    }
    if (always_fail) return 1;
    /* Exit non-zero on first attempt so BITS retries after min_retry_delay; succeed on 2nd */
    return (count >= 2) ? 0 : 1;
}

/* ============================================================================
 * 1. p2_security_ext.cpp (davclnt + msv1_0)
 * ============================================================================ */
static void test_p2_security_ext(void)
{
    HMODULE hDav = LoadLibraryA("davclnt.dll");
    CHECK(hDav != NULL, "LoadLibrary(davclnt.dll)");
    if (hDav) {
        typedef DWORD (WINAPI *pDavDisk_t)(HANDLE, uint64_t *, uint64_t *, uint64_t *);
        pDavDisk_t pDisk = (pDavDisk_t)(void *)GetProcAddress(hDav, "DavGetDiskSpaceUsage");
        CHECK(pDisk != NULL, "DavGetDiskSpaceUsage export");
        if (pDisk) {
            uint64_t f = 99, t = 99, tf = 99;
            CHECK(pDisk(INVALID_HANDLE_VALUE, &f, &t, &tf) == ERROR_INVALID_HANDLE,
                  "DavGetDiskSpaceUsage INVALID_HANDLE_VALUE");

            WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
            GetTempPathW(MAX_PATH, tmpdir);
            GetTempFileNameW(tmpdir, L"dav", 0, tmpfile);
            HANDLE hf = CreateFileW(tmpfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW dav tmp");
            if (hf != INVALID_HANDLE_VALUE) {
                f = t = tf = 0;
                DWORD rc = pDisk(hf, &f, &t, &tf);
                CHECK(rc == ERROR_SUCCESS && t > 0 && f <= t && tf <= t,
                      "DavGetDiskSpaceUsage valid handle rc=%lu f=%llu t=%llu tf=%llu",
                      (unsigned long)rc, (unsigned long long)f, (unsigned long long)t, (unsigned long long)tf);
                CloseHandle(hf);
            }
            DeleteFileW(tmpfile);
        }
        FreeLibrary(hDav);
    }

    HMODULE hMsv = LoadLibraryA("msv1_0.dll");
    CHECK(hMsv != NULL, "LoadLibrary(msv1_0.dll)");
    if (hMsv) {
        typedef LONG (WINAPI *pCallPkg_t)(void *, void *, void *, ULONG, void **, ULONG *, LONG *);
        typedef LONG (WINAPI *pSubAuth_t)(ULONG, void *, ULONG, void *, ULONG *, ULONG *, BOOLEAN *, void *, void *);
        pCallPkg_t pCallUntrusted = (pCallPkg_t)(void *)GetProcAddress(hMsv, "LsaApCallPackageUntrusted");
        pSubAuth_t pSubAuth = (pSubAuth_t)(void *)GetProcAddress(hMsv, "Msv1_0ExportSubAuthenticationRoutine");
        CHECK(pCallUntrusted != NULL && pSubAuth != NULL, "msv1_0 exports");

        if (pCallUntrusted) {
            /* MsV1_0Lm20ChallengeRequest (0) */
            ULONG req0 = 0;
            void *rbuf = NULL;
            ULONG rlen = 0;
            LONG pstat = -1;
            LONG st = pCallUntrusted(NULL, &req0, NULL, sizeof(req0), &rbuf, &rlen, &pstat);
            CHECK(st == 0 && pstat == 0 && rbuf != NULL && rlen == 12,
                  "LsaApCallPackageUntrusted Lm20Challenge st=0x%lx pstat=0x%lx rlen=%lu",
                  (unsigned long)st, (unsigned long)pstat, (unsigned long)rlen);
            if (rbuf && rlen == 12) {
                ULONG msg_t = 99;
                memcpy(&msg_t, rbuf, 4);
                CHECK(msg_t == 0, "Lm20Challenge MessageType=%lu", (unsigned long)msg_t);
            }

            /* MsV1_0GenericPassthroughMessage (7) */
            typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } UNI_STR_;
            typedef struct {
                ULONG MessageType;
                UNI_STR_ DomainName;
                UNI_STR_ PackageName;
                ULONG DataLength;
                BYTE *LogonData;
            } MSV_PT_REQ_;
            BYTE payload[4] = { 1, 2, 3, 4 };
            MSV_PT_REQ_ pt;
            memset(&pt, 0, sizeof(pt));
            pt.MessageType = 7;
            pt.DataLength = sizeof(payload);
            pt.LogonData = payload;
            rbuf = NULL; rlen = 0; pstat = 0;
            st = pCallUntrusted(NULL, &pt, NULL, sizeof(pt), &rbuf, &rlen, &pstat);
            CHECK(st == 0 && (ULONG)pstat == 0xC000005Eu,
                  "LsaApCallPackageUntrusted GenericPassthrough st=0x%lx pstat=0x%lx",
                  (unsigned long)st, (unsigned long)pstat);

            /* Unknown message type -> STATUS_INVALID_PARAMETER, proto_status=0 (Win11 S149-OPEN-16) */
            ULONG req_bad = 999;
            st = pCallUntrusted(NULL, &req_bad, NULL, sizeof(req_bad), &rbuf, &rlen, &pstat);
            CHECK((ULONG)st == 0xC000000Du && pstat == 0, "LsaApCallPackageUntrusted unknown st=0x%lx pstat=0x%lx", (unsigned long)st, (unsigned long)pstat);
        }

        if (pSubAuth) {
            BYTE dummy_logon[32] = { 0 };
            BYTE dummy_user[64] = { 0 };
            ULONG wf = 0xDEAD, uf = 0xBEEF;
            BYTE auth_guard[4] = { 0x5A, 0xA5, 0x5A, 0xA5 };
            int64_t lo = 0, ko = 0;
            LONG st_bad = pSubAuth(99, dummy_logon, 0, dummy_user, &wf, &uf, &auth_guard[0], &lo, &ko);
            CHECK((ULONG)st_bad == 0xC0000003u, "Msv1_0ExportSubAuthenticationRoutine bad level=0x%lx", (unsigned long)st_bad);

            LONG st_ok = pSubAuth(2, dummy_logon, 0, dummy_user, &wf, &uf, &auth_guard[0], &lo, &ko);
            CHECK(st_ok == 0 && wf == 0 && uf == 0 &&
                  auth_guard[0] == 1 && auth_guard[1] == 0xA5 && auth_guard[2] == 0x5A && auth_guard[3] == 0xA5 &&
                  lo == 0x7FFFFFFFFFFFFFFFLL && ko == 0x7FFFFFFFFFFFFFFFLL,
                  "Msv1_0ExportSubAuthenticationRoutine ok st=0x%lx auth=%u,%02x",
                  (unsigned long)st_ok, (unsigned)auth_guard[0], (unsigned)auth_guard[1]);
        }
        FreeLibrary(hMsv);
    }
}

/* ============================================================================
 * 2. winmm_wave.cpp (SND_LOOP thread-exit cleanup + pitch/rate parity)
 * ============================================================================ */
static void build_tiny_wav(BYTE *buf, size_t *out_len)
{
    /* Minimal 8-bit mono 8000 Hz PCM WAV with 800 silent samples (100 ms) */
    const uint32_t data_sz = 800;
    const uint32_t riff_sz = 36 + data_sz;
    memcpy(buf + 0, "RIFF", 4);
    memcpy(buf + 4, &riff_sz, 4);
    memcpy(buf + 8, "WAVEfmt ", 8);
    uint32_t fmt_sz = 16;
    uint16_t tag = 1, ch = 1, align = 1, bits = 8;
    uint32_t rate = 8000, avg = 8000;
    memcpy(buf + 16, &fmt_sz, 4);
    memcpy(buf + 20, &tag, 2);
    memcpy(buf + 22, &ch, 2);
    memcpy(buf + 24, &rate, 4);
    memcpy(buf + 28, &avg, 4);
    memcpy(buf + 32, &align, 2);
    memcpy(buf + 34, &bits, 2);
    memcpy(buf + 36, "data", 4);
    memcpy(buf + 40, &data_sz, 4);
    memset(buf + 44, 0x80, data_sz);
    *out_len = 44 + data_sz;
}

static DWORD WINAPI sync_play_worker(void *arg)
{
    PlaySoundW((LPCWSTR)arg, NULL, SND_MEMORY | SND_SYNC);
    return 0;
}

static DWORD WINAPI async_loop_starter(void *arg)
{
    PlaySoundW((LPCWSTR)arg, NULL, SND_MEMORY | SND_ASYNC | SND_LOOP);
    return 0; /* Caller thread exits immediately while SND_LOOP plays */
}

static void test_winmm_wave(void)
{
    BYTE wav[1024];
    size_t wav_len = 0;
    build_tiny_wav(wav, &wav_len);

    /* Confirm Win11 wdmaud.drv pitch/rate parity stays intact */
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 1, 8000, 8000, 1, 8, 0 };
    HWAVEOUT hwo = NULL;
    MMRESULT mr = waveOutOpen(&hwo, WAVE_MAPPER, &wf, 0, 0, CALLBACK_NULL);
    CHECK(mr == MMSYSERR_NOERROR && hwo != NULL, "waveOutOpen mr=%u", (unsigned)mr);
    if (mr == MMSYSERR_NOERROR && hwo) {
        DWORD pitch = 0;
        CHECK(waveOutGetPitch(hwo, &pitch) == MMSYSERR_NOTSUPPORTED, "waveOutGetPitch Win11 wdmaud");
        CHECK(waveOutSetPlaybackRate(hwo, 0x10000) == MMSYSERR_NOTSUPPORTED, "waveOutSetPlaybackRate Win11 wdmaud");
        waveOutClose(hwo);
    }

    /* SND_LOOP start -> SND_NOSTOP rejects while looping -> stop cleanly -> restart succeeds */
    BOOL ok = PlaySoundW((LPCWSTR)wav, NULL, SND_MEMORY | SND_ASYNC | SND_LOOP);
    CHECK(ok == TRUE, "PlaySoundW SND_LOOP start");
    Sleep(30);
    BOOL nostop = PlaySoundW((LPCWSTR)wav, NULL, SND_MEMORY | SND_ASYNC | SND_NOSTOP);
    CHECK(nostop == FALSE, "PlaySoundW SND_NOSTOP while SND_LOOP active");
    BOOL stopped = PlaySoundW(NULL, NULL, 0);
    CHECK(stopped == TRUE, "PlaySoundW stop SND_LOOP");
    /* Rapid loop start/stop cycles must not leak waveOut slots (table has 64 slots) */
    int cyc_ok = 1;
    for (int i = 0; i < 8; i++) {
        if (!PlaySoundW((LPCWSTR)wav, NULL, SND_MEMORY | SND_ASYNC | SND_LOOP)) { cyc_ok = 0; break; }
        Sleep(10);
        if (!PlaySoundW(NULL, NULL, 0)) { cyc_ok = 0; break; }
    }
    CHECK(cyc_ok == 1, "SND_LOOP rapid start/stop cycles clean");

    /* R1-1a: TerminateThread on an active PlaySound thread racing with PlaySoundW(NULL) (no UAF/double-free) */
    {
        const uint32_t long_sz = 16000; /* 2 seconds at 8000 Hz 8-bit mono */
        BYTE *lwav = (BYTE *)malloc(44 + long_sz);
        if (lwav) {
            uint32_t riff_sz = 36 + long_sz, fmt_sz = 16, rate = 8000, avg = 8000;
            uint16_t tag = 1, ch = 1, align = 1, bits = 8;
            memcpy(lwav + 0, "RIFF", 4); memcpy(lwav + 4, &riff_sz, 4); memcpy(lwav + 8, "WAVEfmt ", 8);
            memcpy(lwav + 16, &fmt_sz, 4); memcpy(lwav + 20, &tag, 2); memcpy(lwav + 22, &ch, 2);
            memcpy(lwav + 24, &rate, 4); memcpy(lwav + 28, &avg, 4); memcpy(lwav + 32, &align, 2);
            memcpy(lwav + 34, &bits, 2); memcpy(lwav + 36, "data", 4); memcpy(lwav + 40, &long_sz, 4);
            memset(lwav + 44, 0x80, long_sz);
            for (int r = 0; r < 3; r++) {
                HANDLE th = CreateThread(NULL, 0, sync_play_worker, lwav, 0, NULL);
                if (th) {
                    Sleep(25);
                    TerminateThread(th, 1);
                    PlaySoundW(NULL, NULL, 0);
                    WaitForSingleObject(th, 1000);
                    CloseHandle(th);
                }
            }
            CHECK(PlaySoundW((LPCWSTR)wav, NULL, SND_MEMORY | SND_ASYNC | SND_NOSTOP) == TRUE,
                  "PlaySoundW SND_NOSTOP works after TerminateThread race");
            PlaySoundW(NULL, NULL, 0);
            free(lwav);
        }
    }

    /* R1-1b: Caller thread starts SND_ASYNC|SND_LOOP and exits immediately; stop still works cleanly */
    {
        HANDLE th = CreateThread(NULL, 0, async_loop_starter, wav, 0, NULL);
        CHECK(th != NULL, "CreateThread async_loop_starter");
        if (th) {
            WaitForSingleObject(th, 1000);
            CloseHandle(th);
            Sleep(25);
            CHECK(PlaySoundW((LPCWSTR)wav, NULL, SND_MEMORY | SND_ASYNC | SND_NOSTOP) == FALSE,
                  "SND_LOOP stays active after starter thread exits");
            CHECK(PlaySoundW(NULL, NULL, 0) == TRUE, "PlaySoundW stops SND_LOOP after starter exit");
        }
    }
}

/* ============================================================================
 * 3. audio.cpp (MMDevices\Audio registry hotplug & removal refresh)
 * ============================================================================ */
static int find_mmdevice_reg_state(const WCHAR *want_desc, DWORD *state_out)
{
    HKEY hRender = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices\\Audio\\Render",
                      0, KEY_READ | KEY_WOW64_64KEY, &hRender) != ERROR_SUCCESS)
        return 0;
    int found = 0;
    WCHAR sub[128];
    for (DWORD i = 0; !found; i++) {
        DWORD cch = 128;
        if (RegEnumKeyExW(hRender, i, sub, &cch, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
        HKEY hEp = NULL;
        if (RegOpenKeyExW(hRender, sub, 0, KEY_READ | KEY_WOW64_64KEY, &hEp) != ERROR_SUCCESS) continue;
        HKEY hProps = NULL;
        if (RegOpenKeyExW(hEp, L"Properties", 0, KEY_READ | KEY_WOW64_64KEY, &hProps) == ERROR_SUCCESS) {
            WCHAR desc[256] = { 0 };
            DWORD cb = sizeof(desc), ty = 0;
            if (RegQueryValueExW(hProps, L"{a45c254e-df1c-4efd-8020-67d146a850e0},2", NULL, &ty,
                                 (BYTE *)desc, &cb) == ERROR_SUCCESS &&
                wcsstr(desc, want_desc) != NULL) {
                DWORD st = 0, st_cb = sizeof(st), st_ty = 0;
                if (RegQueryValueExW(hEp, L"DeviceState", NULL, &st_ty, (BYTE *)&st, &st_cb) == ERROR_SUCCESS) {
                    *state_out = st;
                    found = 1;
                }
            }
            RegCloseKey(hProps);
        }
        RegCloseKey(hEp);
    }
    RegCloseKey(hRender);
    return found;
}

static void test_audio_mmdevices_hotplug(void)
{
    HMODULE hMm = LoadLibraryA("mmdevapi.dll");
    CHECK(hMm != NULL, "LoadLibrary(mmdevapi.dll)");
    if (!hMm) return;
    typedef int64_t (WINAPI *pAudioTest_t)(int);
    pAudioTest_t pHook = (pAudioTest_t)(void *)GetProcAddress(hMm, "TitaniaAudioTest");
    if (!pHook || pHook(5) != 0) {
        /* Test hooks not enabled in manual run; still verify MMDevices key exists */
        HKEY hRender = NULL;
        LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                               L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices\\Audio\\Render",
                               0, KEY_READ | KEY_WOW64_64KEY, &hRender);
        CHECK(r == ERROR_SUCCESS && hRender != NULL, "MMDevices\\Audio\\Render exists");
        if (hRender) RegCloseKey(hRender);
        FreeLibrary(hMm);
        return;
    }

    /* Hotplug sink added by pHook(5): poll for async notify-thread registry sync */
    DWORD st = 0;
    int seen_active = 0;
    for (int i = 0; i < 60; i++) {
        if (find_mmdevice_reg_state(L"Titania Hotplug Headset", &st) && st == 1 /* DEVICE_STATE_ACTIVE */) {
            seen_active = 1;
            break;
        }
        Sleep(25);
    }
    CHECK(seen_active == 1, "MMDevices registry updated with hotplugged sink (state=%lu)", (unsigned long)st);

    /* Unplug hotplug sink via pHook(7) -> DeviceState becomes DEVICE_STATE_NOTPRESENT (4) */
    CHECK(pHook(7) == 0, "TitaniaAudioTest(7) unplug");
    int seen_gone = 0;
    for (int i = 0; i < 60; i++) {
        if (find_mmdevice_reg_state(L"Titania Hotplug Headset", &st) && st == 4 /* DEVICE_STATE_NOTPRESENT */) {
            seen_gone = 1;
            break;
        }
        Sleep(25);
    }
    CHECK(seen_gone == 1, "MMDevices registry updated to NOTPRESENT on unplug (state=%lu)", (unsigned long)st);
    FreeLibrary(hMm);
}

/* ============================================================================
 * 4. qmgr.cpp (BITS ranged download resume + notification command retry)
 * ============================================================================ */
static const GUID CLSID_BCM_ = { 0x4991d34b, 0x80a1, 0x4291, { 0x83, 0xb6, 0x33, 0x28, 0x36, 0x6b, 0x90, 0x97 } };
static const GUID IID_IBCM_  = { 0x5ce34c0d, 0x0dc9, 0x4c1f, { 0x89, 0x7c, 0xda, 0xa1, 0xb7, 0x8c, 0xee, 0x7c } };
static const GUID IID_IBCJ2_ = { 0x54b50739, 0x686f, 0x45eb, { 0x9d, 0xff, 0xd6, 0xa9, 0xa0, 0xfa, 0xa9, 0xaf } };
static const GUID IID_IBCJ3_ = { 0x443c8934, 0x90ff, 0x48ed, { 0xbc, 0xde, 0x26, 0xf5, 0xc7, 0x45, 0x00, 0x42 } };

typedef struct { UINT64 InitialOffset; UINT64 Length; } BG_FILE_RANGE_T;
typedef struct { UINT64 BytesTotal; UINT64 BytesTransferred; ULONG FilesTotal; ULONG FilesTransferred; } BG_JOB_PROGRESS_T;

typedef struct IBCJ_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddFileSet)(void *, ULONG, void *);
    HRESULT (WINAPI *AddFile)(void *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *EnumFiles)(void *, void **);
    HRESULT (WINAPI *Suspend)(void *);
    HRESULT (WINAPI *Resume)(void *);
    HRESULT (WINAPI *Cancel)(void *);
    HRESULT (WINAPI *Complete)(void *);
    HRESULT (WINAPI *GetId)(void *, GUID *);
    HRESULT (WINAPI *GetType)(void *, DWORD *);
    HRESULT (WINAPI *GetProgress)(void *, BG_JOB_PROGRESS_T *);
    HRESULT (WINAPI *GetTimes)(void *, void *);
    HRESULT (WINAPI *GetState)(void *, DWORD *);
    HRESULT (WINAPI *GetError)(void *, void **);
    HRESULT (WINAPI *GetOwner)(void *, LPWSTR *);
    HRESULT (WINAPI *SetDisplayName)(void *, LPCWSTR);
    HRESULT (WINAPI *GetDisplayName)(void *, LPWSTR *);
    HRESULT (WINAPI *SetDescription)(void *, LPCWSTR);
    HRESULT (WINAPI *GetDescription)(void *, LPWSTR *);
    HRESULT (WINAPI *SetPriority)(void *, DWORD);
    HRESULT (WINAPI *GetPriority)(void *, DWORD *);
    HRESULT (WINAPI *SetNotifyFlags)(void *, ULONG);
    HRESULT (WINAPI *GetNotifyFlags)(void *, ULONG *);
    HRESULT (WINAPI *SetNotifyInterface)(void *, IUnknown *);
    HRESULT (WINAPI *GetNotifyInterface)(void *, IUnknown **);
    HRESULT (WINAPI *SetMinimumRetryDelay)(void *, ULONG);
    HRESULT (WINAPI *GetMinimumRetryDelay)(void *, ULONG *);
    HRESULT (WINAPI *SetNoProgressTimeout)(void *, ULONG);
    HRESULT (WINAPI *GetNoProgressTimeout)(void *, ULONG *);
    HRESULT (WINAPI *GetErrorCount)(void *, ULONG *);
    HRESULT (WINAPI *SetProxySettings)(void *, DWORD, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *GetProxySettings)(void *, DWORD *, LPWSTR *, LPWSTR *);
    HRESULT (WINAPI *TakeOwnership)(void *);
    /* IBackgroundCopyJob2 */
    HRESULT (WINAPI *SetNotifyCmdLine)(void *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *GetNotifyCmdLine)(void *, LPWSTR *, LPWSTR *);
    HRESULT (WINAPI *GetReplyProgress)(void *, void *);
    HRESULT (WINAPI *GetReplyData)(void *, BYTE **, UINT64 *);
    HRESULT (WINAPI *SetReplyFileName)(void *, LPCWSTR);
    HRESULT (WINAPI *GetReplyFileName)(void *, LPWSTR *);
    HRESULT (WINAPI *SetCredentials)(void *, void *);
    HRESULT (WINAPI *RemoveCredentials)(void *, DWORD, DWORD);
    /* IBackgroundCopyJob3 */
    HRESULT (WINAPI *ReplaceRemotePrefix)(void *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *AddFileWithRanges)(void *, LPCWSTR, LPCWSTR, DWORD, const BG_FILE_RANGE_T *);
} IBCJ_Vtbl;
typedef struct { IBCJ_Vtbl *lpVtbl; } IBCJ_OBJ;

typedef struct IBCM_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateJob)(void *, LPCWSTR, DWORD, GUID *, IBCJ_OBJ **);
} IBCM_Vtbl;
typedef struct { IBCM_Vtbl *lpVtbl; } IBCM_OBJ;

struct BitsSrvCtx {
    SOCKET lsock;
    BYTE payload[65536];
    int req_count;
    int saw_resumed_range;
    int saw_if_range;
};

static DWORD WINAPI bits_range_server(void *arg)
{
    struct BitsSrvCtx *s = (struct BitsSrvCtx *)arg;
    for (int iter = 0; iter < 4; iter++) {
        SOCKET c = accept(s->lsock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char req[2048];
        int n = recv(c, req, sizeof(req) - 1, 0);
        if (n <= 0) { closesocket(c); continue; }
        req[n] = 0;
        s->req_count++;

        uint64_t r0 = 0, r1 = 65535;
        const char *rp = strstr(req, "Range: bytes=");
        if (!rp) rp = strstr(req, "range: bytes=");
        if (rp) sscanf(rp + 13, "%llu-%llu", (unsigned long long *)&r0, (unsigned long long *)&r1);
        if (strstr(req, "If-Range: \"ranged-v1\"") || strstr(req, "if-range: \"ranged-v1\""))
            s->saw_if_range = 1;
        if (s->req_count == 2 && r0 == 9000 && r1 == 20999)
            s->saw_resumed_range = 1;

        uint64_t clen = (r1 >= r0 && r1 < 65536) ? (r1 - r0 + 1) : 0;
        char hdr[512];
        int hlen = snprintf(hdr, sizeof(hdr),
                            "HTTP/1.1 206 Partial Content\r\n"
                            "ETag: \"ranged-v1\"\r\n"
                            "Content-Range: bytes %llu-%llu/65536\r\n"
                            "Content-Length: %llu\r\n"
                            "Connection: close\r\n\r\n",
                            (unsigned long long)r0, (unsigned long long)r1, (unsigned long long)clen);
        send(c, hdr, hlen, 0);
        if (s->req_count == 1 && clen > 8000) {
            /* Send only first 8000 bytes then abruptly drop connection to force ranged resume */
            send(c, (const char *)(s->payload + r0), 8000, 0);
        } else if (clen > 0) {
            send(c, (const char *)(s->payload + r0), (int)clen, 0);
        }
        closesocket(c);
        if (s->req_count >= 2) break;
    }
    return 0;
}

static void test_qmgr_bits(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { CHECK(0, "WSAStartup"); return; }
    HRESULT hr_co = CoInitializeEx(NULL, COINIT_MULTITHREADED);

    IBCM_OBJ *mgr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_BCM_, NULL, CLSCTX_LOCAL_SERVER, &IID_IBCM_, (void **)&mgr);
    CHECK(SUCCEEDED(hr) && mgr != NULL, "CoCreateInstance BITS hr=0x%lx", (unsigned long)hr);
    if (!mgr) { if (SUCCEEDED(hr_co)) CoUninitialize(); WSACleanup(); return; }

    /* 4a: Ranged download resume */
    struct BitsSrvCtx *srv = (struct BitsSrvCtx *)calloc(1, sizeof(*srv));
    for (int i = 0; i < 65536; i++) srv->payload[i] = (BYTE)((i * 37 + 13) & 0xFF);
    srv->lsock = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    int slen = sizeof(sa);
    int srv_ok = (srv->lsock != INVALID_SOCKET &&
                  bind(srv->lsock, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
                  listen(srv->lsock, 4) == 0 &&
                  getsockname(srv->lsock, (struct sockaddr *)&sa, &slen) == 0);
    CHECK(srv_ok, "BITS test HTTP listener");
    if (srv_ok) {
        HANDLE sth = CreateThread(NULL, 0, bits_range_server, srv, 0, NULL);
        GUID jid;
        IBCJ_OBJ *job = NULL;
        hr = mgr->lpVtbl->CreateJob(mgr, L"RangeResumeJob", 0 /* DOWNLOAD */, &jid, &job);
        CHECK(SUCCEEDED(hr) && job != NULL, "BITS CreateJob range hr=0x%lx", (unsigned long)hr);
        if (job) {
            IBCJ_OBJ *job3 = NULL;
            hr = job->lpVtbl->QueryInterface(job, &IID_IBCJ3_, (void **)&job3);
            CHECK(SUCCEEDED(hr) && job3 != NULL, "BITS QI IBackgroundCopyJob3");
            if (job3) {
                WCHAR url[128], tmpdir[MAX_PATH], dst[MAX_PATH];
                swprintf(url, 128, L"http://127.0.0.1:%u/blob.bin", (unsigned)ntohs(sa.sin_port));
                GetTempPathW(MAX_PATH, tmpdir);
                GetTempFileNameW(tmpdir, L"brg", 0, dst);
                DeleteFileW(dst);

                BG_FILE_RANGE_T rng = { 1000, 20000 };
                hr = job3->lpVtbl->AddFileWithRanges(job3, url, dst, 1, &rng);
                CHECK(SUCCEEDED(hr), "AddFileWithRanges hr=0x%lx", (unsigned long)hr);
                job3->lpVtbl->SetMinimumRetryDelay(job3, 1);
                job3->lpVtbl->Resume(job3);

                DWORD st = 0;
                for (int i = 0; i < 150; i++) {
                    job3->lpVtbl->GetState(job3, &st);
                    if (st == 6 /* TRANSFERRED */ || st == 4 /* ERROR */) break;
                    Sleep(20);
                }
                CHECK(st == 6, "BITS ranged download completed state=%lu reqs=%d", (unsigned long)st, srv->req_count);
                CHECK(srv->saw_resumed_range == 1 && srv->saw_if_range == 1,
                      "BITS resumed mid-range (bytes=9000-20999 + If-Range) resumed=%d ifrange=%d reqs=%d",
                      srv->saw_resumed_range, srv->saw_if_range, srv->req_count);
                hr = job3->lpVtbl->Complete(job3);
                CHECK(SUCCEEDED(hr), "BITS ranged Complete hr=0x%lx", (unsigned long)hr);

                HANDLE hf = CreateFileW(dst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                CHECK(hf != INVALID_HANDLE_VALUE, "open ranged output");
                if (hf != INVALID_HANDLE_VALUE) {
                    BYTE *got = (BYTE *)malloc(20000);
                    DWORD rd = 0;
                    BOOL rok = ReadFile(hf, got, 20000, &rd, NULL);
                    CHECK(rok && rd == 20000 && memcmp(got, srv->payload + 1000, 20000) == 0,
                          "BITS ranged file bytes exact match rd=%lu", (unsigned long)rd);
                    free(got);
                    CloseHandle(hf);
                }
                DeleteFileW(dst);
                job3->lpVtbl->Release(job3);
            }
            job->lpVtbl->Release(job);
        }
        closesocket(srv->lsock);
        if (sth) { WaitForSingleObject(sth, 2000); CloseHandle(sth); }
    }
    free(srv);

    /* 4b: Notification command retry-delay relaunch */
    {
        WCHAR tmpdir[MAX_PATH], srcf[MAX_PATH], dstf[MAX_PATH], cntw[MAX_PATH], selfw[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        GetTempFileNameW(tmpdir, L"bns", 0, srcf);
        GetTempFileNameW(tmpdir, L"bnd", 0, dstf);
        GetTempFileNameW(tmpdir, L"bnc", 0, cntw);
        DeleteFileW(dstf);
        DeleteFileW(cntw);
        HANDLE hs = CreateFileW(srcf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hs != INVALID_HANDLE_VALUE) { DWORD wr; WriteFile(hs, "bits-notify", 11, &wr, NULL); CloseHandle(hs); }
        GetModuleFileNameW(NULL, selfw, MAX_PATH);

        char cnta[MAX_PATH];
        WideCharToMultiByte(CP_ACP, 0, cntw, -1, cnta, MAX_PATH, NULL, NULL);

        GUID jid;
        IBCJ_OBJ *job = NULL;
        hr = mgr->lpVtbl->CreateJob(mgr, L"NotifyRetryJob", 0, &jid, &job);
        CHECK(SUCCEEDED(hr) && job != NULL, "BITS CreateJob notify");
        if (job) {
            IBCJ_OBJ *job2 = NULL;
            hr = job->lpVtbl->QueryInterface(job, &IID_IBCJ2_, (void **)&job2);
            CHECK(SUCCEEDED(hr) && job2 != NULL, "BITS QI IBackgroundCopyJob2");
            if (job2) {
                WCHAR params[MAX_PATH * 2];
                swprintf(params, MAX_PATH * 2, L"\"%ls\" --bits-notify-probe \"%ls\"", selfw, cntw);
                job2->lpVtbl->AddFile(job2, srcf, dstf);
                job2->lpVtbl->SetMinimumRetryDelay(job2, 1);
                job2->lpVtbl->SetNotifyFlags(job2, 1 /* BG_NOTIFY_JOB_TRANSFERRED */);
                hr = job2->lpVtbl->SetNotifyCmdLine(job2, selfw, params);
                CHECK(SUCCEEDED(hr), "BITS SetNotifyCmdLine hr=0x%lx", (unsigned long)hr);
                job2->lpVtbl->Resume(job2);

                int launches = 0;
                for (int i = 0; i < 150; i++) {
                    FILE *cf = fopen(cnta, "rb");
                    if (cf) {
                        if (fscanf(cf, "%d", &launches) != 1) launches = 0;
                        fclose(cf);
                    }
                    if (launches >= 2) break;
                    Sleep(20);
                }
                CHECK(launches >= 2, "BITS notify cmd relaunched after non-zero exit (launches=%d)", launches);
                job2->lpVtbl->Complete(job2);
                job2->lpVtbl->Release(job2);
            }
            job->lpVtbl->Release(job);
        }
        DeleteFileW(srcf);
        DeleteFileW(dstf);
        DeleteFileW(cntw);
    }

    /* 4c (R1-7): SetNotifyFlags(0) stops retrying a failing notification command */
    {
        WCHAR tmpdir[MAX_PATH], srcf[MAX_PATH], dstf[MAX_PATH], cntw[MAX_PATH], selfw[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        GetTempFileNameW(tmpdir, L"bfs", 0, srcf);
        GetTempFileNameW(tmpdir, L"bfd", 0, dstf);
        GetTempFileNameW(tmpdir, L"bfc", 0, cntw);
        DeleteFileW(dstf);
        DeleteFileW(cntw);
        HANDLE hs = CreateFileW(srcf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hs != INVALID_HANDLE_VALUE) { DWORD wr; WriteFile(hs, "bits-stop", 9, &wr, NULL); CloseHandle(hs); }
        GetModuleFileNameW(NULL, selfw, MAX_PATH);
        char cnta[MAX_PATH];
        WideCharToMultiByte(CP_ACP, 0, cntw, -1, cnta, MAX_PATH, NULL, NULL);

        GUID jid;
        IBCJ_OBJ *job = NULL;
        hr = mgr->lpVtbl->CreateJob(mgr, L"NotifyFlagStopJob", 0, &jid, &job);
        if (SUCCEEDED(hr) && job) {
            IBCJ_OBJ *job2 = NULL;
            if (SUCCEEDED(job->lpVtbl->QueryInterface(job, &IID_IBCJ2_, (void **)&job2)) && job2) {
                WCHAR params[MAX_PATH * 2];
                swprintf(params, MAX_PATH * 2, L"\"%ls\" --bits-notify-fail \"%ls\"", selfw, cntw);
                job2->lpVtbl->AddFile(job2, srcf, dstf);
                job2->lpVtbl->SetMinimumRetryDelay(job2, 1);
                job2->lpVtbl->SetNotifyFlags(job2, 1 /* BG_NOTIFY_JOB_TRANSFERRED */);
                job2->lpVtbl->SetNotifyCmdLine(job2, selfw, params);
                job2->lpVtbl->Resume(job2);

                int launches = 0;
                for (int i = 0; i < 100; i++) {
                    FILE *cf = fopen(cnta, "rb");
                    if (cf) { if (fscanf(cf, "%d", &launches) != 1) launches = 0; fclose(cf); }
                    if (launches >= 1) break;
                    Sleep(15);
                }
                CHECK(launches >= 1, "BITS failing notify launched at least once (%d)", launches);
                job2->lpVtbl->SetNotifyFlags(job2, 0);
                Sleep(40);
                int after1 = 0, after2 = 0;
                FILE *cf = fopen(cnta, "rb");
                if (cf) { if (fscanf(cf, "%d", &after1) != 1) after1 = 0; fclose(cf); }
                Sleep(90);
                cf = fopen(cnta, "rb");
                if (cf) { if (fscanf(cf, "%d", &after2) != 1) after2 = 0; fclose(cf); }
                CHECK(after2 == after1, "SetNotifyFlags(0) stops command retries (after1=%d after2=%d)", after1, after2);
                job2->lpVtbl->Complete(job2);
                job2->lpVtbl->Release(job2);
            }
            job->lpVtbl->Release(job);
        }
        DeleteFileW(srcf);
        DeleteFileW(dstf);
        DeleteFileW(cntw);
    }

    mgr->lpVtbl->Release(mgr);
    if (SUCCEEDED(hr_co)) CoUninitialize();
    WSACleanup();
}

/* ============================================================================
 * 5. tdh.cpp (WEVT_TEMPLATE parsing in TdhEnumerate/QueryProviderFieldInformation)
 * ============================================================================ */
static uint32_t append_wevt_str(BYTE *buf, uint32_t off, const WCHAR *s)
{
    uint32_t chars = (uint32_t)wcslen(s) + 1;
    uint32_t sz = 4 + chars * 2;
    memcpy(buf + off, &sz, 4);
    memcpy(buf + off + 4, s, chars * 2);
    return off + ((sz + 3) & ~3u);
}

static void test_tdh_wevt(void)
{
    HMODULE hTdh = LoadLibraryA("tdh.dll");
    CHECK(hTdh != NULL, "LoadLibrary(tdh.dll)");
    if (!hTdh) return;

    typedef ULONG (WINAPI *pLoadMem_t)(const void *, ULONG);
    typedef ULONG (WINAPI *pUnloadMem_t)(const void *, ULONG);
    typedef ULONG (WINAPI *pEnumF_t)(GUID *, ULONG, void *, ULONG *);
    typedef ULONG (WINAPI *pQueryF_t)(GUID *, ULONGLONG, ULONG, void *, ULONG *);
    pLoadMem_t   pLoad   = (pLoadMem_t)(void *)GetProcAddress(hTdh, "TdhLoadManifestFromMemory");
    pUnloadMem_t pUnload = (pUnloadMem_t)(void *)GetProcAddress(hTdh, "TdhUnloadManifestFromMemory");
    pEnumF_t     pEnumF  = (pEnumF_t)(void *)GetProcAddress(hTdh, "TdhEnumerateProviderFieldInformation");
    pQueryF_t    pQueryF = (pQueryF_t)(void *)GetProcAddress(hTdh, "TdhQueryProviderFieldInformation");
    CHECK(pLoad && pUnload && pEnumF && pQueryF, "tdh exports");
    if (!pLoad || !pUnload || !pEnumF || !pQueryF) { FreeLibrary(hTdh); return; }

    /* Build minimal CRIM -> WEVT -> KEYW + LEVL + CHAN binary manifest */
    BYTE crim[1024];
    memset(crim, 0, sizeof(crim));
    GUID pguid = { 0x11223344u, 0x5566u, 0x7788u, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };

    uint32_t off = 16 + 20; /* CRIM header (16) + 1 provider entry (20) */
    uint32_t wevt_off = off;
    uint32_t dir_off = wevt_off + 20;
    off = dir_off + 3 * 8; /* 3 element descriptors: KEYW, LEVL, CHAN */

    uint32_t keyw_off = off;
    uint32_t keyw_sz = 12 + 2 * 16;
    off += keyw_sz;

    uint32_t levl_off = off;
    uint32_t levl_sz = 12 + 1 * 12;
    off += levl_sz;

    uint32_t chan_off = off;
    uint32_t chan_sz = 12 + 1 * 16;
    off += chan_sz;

    uint32_t s_kw1 = off; off = append_wevt_str(crim, off, L"KW_IO");
    uint32_t s_kw2 = off; off = append_wevt_str(crim, off, L"KW_NET");
    uint32_t s_lv1 = off; off = append_wevt_str(crim, off, L"LVL_CUSTOM");
    uint32_t s_ch1 = off; off = append_wevt_str(crim, off, L"Titania/Operational");
    uint32_t total_sz = off;

    /* CRIM header */
    memcpy(crim + 0, "CRIM", 4);
    memcpy(crim + 4, &total_sz, 4);
    uint16_t maj = 3, minv = 1;
    uint32_t pn = 1;
    memcpy(crim + 8, &maj, 2);
    memcpy(crim + 10, &minv, 2);
    memcpy(crim + 12, &pn, 4);
    memcpy(crim + 16, &pguid, 16);
    memcpy(crim + 32, &wevt_off, 4);

    /* WEVT header */
    uint32_t wsz = total_sz - wevt_off, mid = 0xFFFFFFFFu, en = 3, unkn = 0;
    memcpy(crim + wevt_off + 0, "WEVT", 4);
    memcpy(crim + wevt_off + 4, &wsz, 4);
    memcpy(crim + wevt_off + 8, &mid, 4);
    memcpy(crim + wevt_off + 12, &en, 4);
    memcpy(crim + wevt_off + 16, &unkn, 4);
    memcpy(crim + dir_off + 0, &keyw_off, 4);
    memcpy(crim + dir_off + 8, &levl_off, 4);
    memcpy(crim + dir_off + 16, &chan_off, 4);

    /* KEYW (2 items) */
    uint32_t cnt2 = 2, cnt1 = 1;
    memcpy(crim + keyw_off + 0, "KEYW", 4);
    memcpy(crim + keyw_off + 4, &keyw_sz, 4);
    memcpy(crim + keyw_off + 8, &cnt2, 4);
    uint64_t kv1 = 0x10ull, kv2 = 0x20ull;
    memcpy(crim + keyw_off + 12, &kv1, 8); memcpy(crim + keyw_off + 20, &mid, 4); memcpy(crim + keyw_off + 24, &s_kw1, 4);
    memcpy(crim + keyw_off + 28, &kv2, 8); memcpy(crim + keyw_off + 36, &mid, 4); memcpy(crim + keyw_off + 40, &s_kw2, 4);

    /* LEVL (1 item) */
    memcpy(crim + levl_off + 0, "LEVL", 4);
    memcpy(crim + levl_off + 4, &levl_sz, 4);
    memcpy(crim + levl_off + 8, &cnt1, 4);
    uint32_t lv = 17;
    memcpy(crim + levl_off + 12, &lv, 4); memcpy(crim + levl_off + 16, &mid, 4); memcpy(crim + levl_off + 20, &s_lv1, 4);

    /* CHAN (1 item) */
    memcpy(crim + chan_off + 0, "CHAN", 4);
    memcpy(crim + chan_off + 4, &chan_sz, 4);
    memcpy(crim + chan_off + 8, &cnt1, 4);
    uint32_t cflags = 0, cid = 16;
    memcpy(crim + chan_off + 12, &cflags, 4); memcpy(crim + chan_off + 16, &s_ch1, 4);
    memcpy(crim + chan_off + 20, &cid, 4);    memcpy(crim + chan_off + 24, &mid, 4);

    CHECK(pLoad(crim, total_sz) == ERROR_SUCCESS, "TdhLoadManifestFromMemory");

    typedef struct { ULONG NameOffset; ULONG DescriptionOffset; ULONGLONG Value; } TDH_FI_;
    typedef struct { ULONG NumberOfElements; ULONG FieldType; TDH_FI_ Array[1]; } TDH_FIA_;

    /* Enumerate Keywords (0), Levels (1), Channels (2) */
    BYTE out[512];
    ULONG sz = 0;
    CHECK(pEnumF(&pguid, 0, NULL, &sz) == ERROR_INSUFFICIENT_BUFFER && sz > 8, "TdhEnum KEYW size sz=%lu", (unsigned long)sz);
    sz = sizeof(out);
    CHECK(pEnumF(&pguid, 0, out, &sz) == ERROR_SUCCESS, "TdhEnum KEYW fill");
    TDH_FIA_ *fia = (TDH_FIA_ *)out;
    CHECK(fia->NumberOfElements == 2 && fia->FieldType == 0 &&
          fia->Array[0].Value == 0x10ull && wcscmp((const WCHAR *)(out + fia->Array[0].NameOffset), L"KW_IO") == 0 &&
          fia->Array[1].Value == 0x20ull && wcscmp((const WCHAR *)(out + fia->Array[1].NameOffset), L"KW_NET") == 0,
          "TdhEnum KEYW values n=%lu", (unsigned long)fia->NumberOfElements);

    sz = sizeof(out);
    CHECK(pEnumF(&pguid, 1, out, &sz) == ERROR_SUCCESS && fia->NumberOfElements == 1 &&
          fia->Array[0].Value == 17 && wcscmp((const WCHAR *)(out + fia->Array[0].NameOffset), L"LVL_CUSTOM") == 0,
          "TdhEnum LEVL n=%lu", (unsigned long)fia->NumberOfElements);

    sz = sizeof(out);
    CHECK(pEnumF(&pguid, 2, out, &sz) == ERROR_SUCCESS && fia->NumberOfElements == 1 &&
          fia->Array[0].Value == 16 && wcscmp((const WCHAR *)(out + fia->Array[0].NameOffset), L"Titania/Operational") == 0,
          "TdhEnum CHAN n=%lu", (unsigned long)fia->NumberOfElements);

    /* QueryProviderFieldInformation */
    sz = sizeof(out);
    CHECK(pQueryF(&pguid, 0x20ull, 0, out, &sz) == ERROR_SUCCESS && fia->NumberOfElements == 1 &&
          wcscmp((const WCHAR *)(out + fia->Array[0].NameOffset), L"KW_NET") == 0,
          "TdhQuery KEYW 0x20");
    sz = sizeof(out);
    CHECK(pQueryF(&pguid, 0x8000ull, 0, out, &sz) == ERROR_NOT_FOUND, "TdhQuery missing KEYW");

    CHECK(pUnload(crim, total_sz) == ERROR_SUCCESS, "TdhUnloadManifestFromMemory");
    FreeLibrary(hTdh);
}

/* ============================================================================
 * 6. winscard.cpp (SCardGetReaderDeviceInstanceId + SCardControl)
 * ============================================================================ */
static void test_winscard(void)
{
    HMODULE hSc = LoadLibraryA("winscard.dll");
    CHECK(hSc != NULL, "LoadLibrary(winscard.dll)");
    if (!hSc) return;

    typedef ULONG_PTR SC_CTX;
    typedef ULONG_PTR SC_HDL;
    typedef LONG (WINAPI *pEst_t)(DWORD, const void *, const void *, SC_CTX *);
    typedef LONG (WINAPI *pRel_t)(SC_CTX);
    typedef LONG (WINAPI *pIntro_t)(SC_CTX, LPCWSTR, LPCWSTR);
    typedef LONG (WINAPI *pForget_t)(SC_CTX, LPCWSTR);
    typedef LONG (WINAPI *pDevW_t)(SC_CTX, LPCWSTR, LPWSTR, LPDWORD);
    typedef LONG (WINAPI *pConnW_t)(SC_CTX, LPCWSTR, DWORD, DWORD, SC_HDL *, LPDWORD);
    typedef LONG (WINAPI *pDisc_t)(SC_HDL, DWORD);
    typedef LONG (WINAPI *pSetA_t)(SC_HDL, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *pCtrl_t)(SC_HDL, DWORD, const void *, DWORD, void *, DWORD, LPDWORD);

    pEst_t    pEst    = (pEst_t)(void *)GetProcAddress(hSc, "SCardEstablishContext");
    pRel_t    pRel    = (pRel_t)(void *)GetProcAddress(hSc, "SCardReleaseContext");
    pIntro_t  pIntro  = (pIntro_t)(void *)GetProcAddress(hSc, "SCardIntroduceReaderW");
    pForget_t pForget = (pForget_t)(void *)GetProcAddress(hSc, "SCardForgetReaderW");
    pDevW_t   pDevW   = (pDevW_t)(void *)GetProcAddress(hSc, "SCardGetReaderDeviceInstanceIdW");
    pConnW_t  pConnW  = (pConnW_t)(void *)GetProcAddress(hSc, "SCardConnectW");
    pDisc_t   pDisc   = (pDisc_t)(void *)GetProcAddress(hSc, "SCardDisconnect");
    pSetA_t   pSetA   = (pSetA_t)(void *)GetProcAddress(hSc, "SCardSetAttrib");
    pCtrl_t   pCtrl   = (pCtrl_t)(void *)GetProcAddress(hSc, "SCardControl");
    CHECK(pEst && pRel && pIntro && pForget && pDevW && pConnW && pDisc && pSetA && pCtrl, "winscard exports");

    if (pEst && pRel && pIntro && pForget && pDevW && pConnW && pDisc && pSetA && pCtrl) {
        SC_CTX ctx = 0;
        CHECK(pEst(0, NULL, NULL, &ctx) == 0 && ctx != 0, "SCardEstablishContext");
        if (ctx) {
            CHECK(pIntro(ctx, L"TitaniaTestReader", L"USB\\VID_1234&PID_5678\\0") == 0, "SCardIntroduceReaderW");
            WCHAR dev[128] = { 0 };
            DWORD cch = 128;
            CHECK(pDevW(ctx, L"TitaniaTestReader", dev, &cch) == 0 &&
                  wcscmp(dev, L"USB\\VID_1234&PID_5678\\0") == 0, "SCardGetReaderDeviceInstanceIdW");
            SC_HDL card = 0;
            DWORD proto = 0;
            CHECK(pConnW(ctx, L"TitaniaTestReader", 3 /* DIRECT */, 0, &card, &proto) == 0 && card != 0,
                  "SCardConnectW direct");
            if (card) {
                DWORD ret = 99;
                BYTE out[64] = { 0 };
                LONG rc = pCtrl(card, 0x00313520u /* CM_IOCTL_GET_FEATURE_REQUEST */, NULL, 0, out, sizeof(out), &ret);
                CHECK(rc == 0 && ret == 0, "SCardControl GET_FEATURE_REQUEST rc=0x%lx ret=%lu",
                      (unsigned long)rc, (unsigned long)ret);

                DWORD attr_id = 0x00010100u;
                CHECK(pSetA(card, attr_id, (const BYTE *)"PCSC", 4) == 0, "SCardSetAttrib");
                rc = pCtrl(card, 0x00310008u /* IOCTL_SMARTCARD_GET_ATTRIBUTE */, &attr_id, sizeof(attr_id), out, sizeof(out), &ret);
                CHECK(rc == 0 && ret == 4 && memcmp(out, "PCSC", 4) == 0,
                      "SCardControl GET_ATTRIBUTE rc=0x%lx ret=%lu", (unsigned long)rc, (unsigned long)ret);

                rc = pCtrl(card, 0x00319999u, NULL, 0, out, sizeof(out), &ret);
                CHECK((ULONG)rc == 0x80100022u /* SCARD_E_UNSUPPORTED_FEATURE */,
                      "SCardControl unknown fallback rc=0x%lx", (unsigned long)rc);
                pDisc(card, 0);
            }
            pForget(ctx, L"TitaniaTestReader");
            pRel(ctx);
        }
    }
    FreeLibrary(hSc);
}

/* ============================================================================
 * 7. wlanapi.cpp (HostedNetwork properties & secondary key + opcodes)
 * ============================================================================ */
static void test_wlanapi(void)
{
    HMODULE hWl = LoadLibraryA("wlanapi.dll");
    CHECK(hWl != NULL, "LoadLibrary(wlanapi.dll)");
    if (!hWl) return;

    typedef DWORD (WINAPI *pOpen_t)(DWORD, void *, DWORD *, HANDLE *);
    typedef DWORD (WINAPI *pClose_t)(HANDLE, void *);
    typedef void  (WINAPI *pFree_t)(void *);
    typedef DWORD (WINAPI *pHNSetP_t)(HANDLE, DWORD, DWORD, void *, DWORD *, void *);
    typedef DWORD (WINAPI *pHNQryP_t)(HANDLE, DWORD, DWORD *, void **, DWORD *, void *);
    typedef DWORD (WINAPI *pHNSetK_t)(HANDLE, DWORD, BYTE *, BOOL, BOOL, DWORD *, void *);
    typedef DWORD (WINAPI *pHNQryK_t)(HANDLE, DWORD *, BYTE **, BOOL *, BOOL *, DWORD *, void *);
    typedef DWORD (WINAPI *pHNInit_t)(HANDLE, DWORD *, void *);
    typedef DWORD (WINAPI *pHNStat_t)(HANDLE, void **, void *);

    pOpen_t   pOpen  = (pOpen_t)(void *)GetProcAddress(hWl, "WlanOpenHandle");
    pClose_t  pClose = (pClose_t)(void *)GetProcAddress(hWl, "WlanCloseHandle");
    pFree_t   pFree  = (pFree_t)(void *)GetProcAddress(hWl, "WlanFreeMemory");
    pHNSetP_t pSetP  = (pHNSetP_t)(void *)GetProcAddress(hWl, "WlanHostedNetworkSetProperty");
    pHNQryP_t pQryP  = (pHNQryP_t)(void *)GetProcAddress(hWl, "WlanHostedNetworkQueryProperty");
    pHNSetK_t pSetK  = (pHNSetK_t)(void *)GetProcAddress(hWl, "WlanHostedNetworkSetSecondaryKey");
    pHNQryK_t pQryK  = (pHNQryK_t)(void *)GetProcAddress(hWl, "WlanHostedNetworkQuerySecondaryKey");
    pHNInit_t pInit  = (pHNInit_t)(void *)GetProcAddress(hWl, "WlanHostedNetworkInitSettings");
    pHNInit_t pRefr  = (pHNInit_t)(void *)GetProcAddress(hWl, "WlanHostedNetworkRefreshSecuritySettings");
    pHNStat_t pStat  = (pHNStat_t)(void *)GetProcAddress(hWl, "WlanHostedNetworkQueryStatus");
    CHECK(pOpen && pClose && pFree && pSetP && pQryP && pSetK && pQryK && pInit && pRefr && pStat, "wlanapi exports");

    if (pOpen && pClose && pFree && pSetP && pQryP && pSetK && pQryK && pInit && pRefr && pStat) {
        DWORD neg = 0;
        HANDLE h = NULL;
        CHECK(pOpen(2, NULL, &neg, &h) == ERROR_SUCCESS && h != NULL, "WlanOpenHandle");
        if (h) {
            DWORD reason = 99;
            BOOL en = TRUE;
            CHECK(pSetP(h, 3 /* ENABLE */, sizeof(en), &en, &reason, NULL) == ERROR_SUCCESS && reason == 0,
                  "WlanHostedNetworkSetProperty ENABLE");
            DWORD dsz = 0, vtype = 0;
            void *data = NULL;
            CHECK(pQryP(h, 3, &dsz, &data, &vtype, NULL) == ERROR_SUCCESS && dsz == sizeof(BOOL) && *(BOOL *)data == TRUE,
                  "WlanHostedNetworkQueryProperty ENABLE");
            if (data) pFree(data);

            struct { ULONG len; BYTE ssid[32]; DWORD max_peers; } cs;
            memset(&cs, 0, sizeof(cs));
            cs.len = 7;
            memcpy(cs.ssid, "TestNet", 7);
            cs.max_peers = 16;
            CHECK(pSetP(h, 0 /* CONN */, sizeof(cs), &cs, &reason, NULL) == ERROR_SUCCESS && reason == 0,
                  "WlanHostedNetworkSetProperty CONN");
            data = NULL; dsz = 0;
            CHECK(pQryP(h, 0, &dsz, &data, &vtype, NULL) == ERROR_SUCCESS && dsz == sizeof(cs) &&
                  memcmp(data, &cs, sizeof(cs)) == 0, "WlanHostedNetworkQueryProperty CONN");
            if (data) pFree(data);

            /* Secondary key: short passphrase rejected, valid passphrase round-trips */
            BYTE badk[] = "short";
            CHECK(pSetK(h, sizeof(badk), badk, TRUE, TRUE, &reason, NULL) == ERROR_INVALID_PARAMETER,
                  "WlanHostedNetworkSetSecondaryKey short rejected");
            BYTE goodk[] = "PassPhrase1234";
            CHECK(pSetK(h, sizeof(goodk), goodk, TRUE, TRUE, &reason, NULL) == ERROR_SUCCESS && reason == 0,
                  "WlanHostedNetworkSetSecondaryKey valid");
            DWORD klen = 0;
            BYTE *kout = NULL;
            BOOL ispp = FALSE, pers = FALSE;
            CHECK(pQryK(h, &klen, &kout, &ispp, &pers, &reason, NULL) == ERROR_SUCCESS &&
                  klen == sizeof(goodk) && kout != NULL && memcmp(kout, goodk, sizeof(goodk)) == 0 &&
                  ispp == TRUE && pers == TRUE && reason == 0, "WlanHostedNetworkQuerySecondaryKey");
            if (kout) pFree(kout);

            CHECK(pInit(h, &reason, NULL) == ERROR_SUCCESS && reason == 0, "WlanHostedNetworkInitSettings");

            /* R1-3: WlanHostedNetworkRefreshSecuritySettings must rotate an existing key */
            CHECK(pRefr(h, &reason, NULL) == ERROR_SUCCESS && reason == 0, "WlanHostedNetworkRefreshSecuritySettings");
            klen = 0; kout = NULL; ispp = FALSE; pers = FALSE;
            CHECK(pQryK(h, &klen, &kout, &ispp, &pers, &reason, NULL) == ERROR_SUCCESS &&
                  klen == 17 && kout != NULL && strcmp((const char *)kout, (const char *)goodk) != 0 && ispp == TRUE,
                  "WlanHostedNetworkRefreshSecuritySettings rotated key klen=%lu", (unsigned long)klen);
            BYTE first_rot[32] = { 0 };
            if (kout && klen <= sizeof(first_rot)) memcpy(first_rot, kout, klen);
            if (kout) pFree(kout);
            CHECK(pRefr(h, &reason, NULL) == ERROR_SUCCESS && reason == 0, "WlanHostedNetworkRefreshSecuritySettings 2nd");
            klen = 0; kout = NULL;
            CHECK(pQryK(h, &klen, &kout, &ispp, &pers, &reason, NULL) == ERROR_SUCCESS &&
                  klen == 17 && kout != NULL && strcmp((const char *)kout, (const char *)first_rot) != 0,
                  "WlanHostedNetworkRefreshSecuritySettings rotated key 2nd time");
            if (kout) pFree(kout);

            /* R1-2: read-only pFailReason / out-pointers must return ERROR_INVALID_PARAMETER, never fault */
            DWORD *ro = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
            if (ro) {
                CHECK(pInit(h, ro, NULL) == ERROR_INVALID_PARAMETER, "InitSettings read-only pFailReason");
                CHECK(pRefr(h, ro, NULL) == ERROR_INVALID_PARAMETER, "RefreshSecuritySettings read-only pFailReason");
                CHECK(pSetP(h, 3, sizeof(en), &en, ro, NULL) == ERROR_INVALID_PARAMETER, "SetProperty read-only pFailReason");
                CHECK(pSetK(h, sizeof(goodk), goodk, TRUE, TRUE, ro, NULL) == ERROR_INVALID_PARAMETER, "SetSecondaryKey read-only pFailReason");
                CHECK(pQryK(h, &klen, &kout, &ispp, &pers, ro, NULL) == ERROR_INVALID_PARAMETER, "QuerySecondaryKey read-only pFailReason");
                CHECK(pStat(h, (void **)ro, NULL) == ERROR_INVALID_PARAMETER, "QueryStatus read-only ppStatus");
                VirtualFree(ro, 0, MEM_RELEASE);
            }

            void *st = NULL;
            CHECK(pStat(h, &st, NULL) == ERROR_SUCCESS && st != NULL && *(DWORD *)st == 1 /* IDLE */,
                  "WlanHostedNetworkQueryStatus IDLE when enabled");
            if (st) pFree(st);
            pClose(h, NULL);
        }
    }
    FreeLibrary(hWl);
}

/* ============================================================================
 * 8. cryptui.cpp (CryptUIWiz*CertRequestNoDS + LocalEnroll / LocalEnrollNoDS)
 * ============================================================================ */
static void test_cryptui(void)
{
    HMODULE hCui = LoadLibraryA("cryptui.dll");
    HMODULE hC32 = LoadLibraryA("crypt32.dll");
    CHECK(hCui != NULL && hC32 != NULL, "LoadLibrary(cryptui/crypt32)");
    if (!hCui || !hC32) return;

    typedef BOOL (WINAPI *pCreateNoDS_t)(DWORD, const void *, void **);
    typedef BOOL (WINAPI *pQueryNoDS_t)(void *, DWORD *);
    typedef BOOL (WINAPI *pSubmitNoDS_t)(void *, DWORD *, const void **);
    typedef BOOL (WINAPI *pFreeNoDS_t)(void *);
    typedef BOOL (WINAPI *pFreeCert_t)(const void *);
    typedef LONG (WINAPI *pLocalEnroll_t)(DWORD, const WCHAR *, void *, BOOL, DWORD, BOOL,
                                          HWND, const WCHAR *, UINT, const WCHAR *, const WCHAR *,
                                          void *, void *, void *, void *, void *, const WCHAR *,
                                          const WCHAR *, const WCHAR *, const WCHAR *, void *, DWORD,
                                          DWORD, void *, const WCHAR *, void *, void *, void *);

    pCreateNoDS_t pCr = (pCreateNoDS_t)(void *)GetProcAddress(hCui, "CryptUIWizCreateCertRequestNoDS");
    pQueryNoDS_t  pQr = (pQueryNoDS_t)(void *)GetProcAddress(hCui, "CryptUIWizQueryCertRequestNoDS");
    pSubmitNoDS_t pSb = (pSubmitNoDS_t)(void *)GetProcAddress(hCui, "CryptUIWizSubmitCertRequestNoDS");
    pFreeNoDS_t   pFr = (pFreeNoDS_t)(void *)GetProcAddress(hCui, "CryptUIWizFreeCertRequestNoDS");
    pLocalEnroll_t pLE = (pLocalEnroll_t)(void *)GetProcAddress(hCui, "LocalEnroll");
    pLocalEnroll_t pLENoDS = (pLocalEnroll_t)(void *)GetProcAddress(hCui, "LocalEnrollNoDS");
    pFreeCert_t   pFreeCert = (pFreeCert_t)(void *)GetProcAddress(hC32, "CertFreeCertificateContext");
    CHECK(pCr && pQr && pSb && pFr && pLE && pLENoDS && pFreeCert, "cryptui exports");

    if (pCr && pQr && pSb && pFr && pFreeCert) {
        DWORD req_info[4] = { sizeof(req_info), 0, 0, 0 };
        void *req_ctx = NULL;
        DWORD status = 0;
        const void *cert = NULL;
        CHECK(pCr(1 /* NO_UI */, req_info, &req_ctx) == TRUE && req_ctx != NULL, "CreateCertRequestNoDS");
        CHECK(pQr(req_ctx, &status) == TRUE && status == 2, "QueryCertRequestNoDS before submit=%lu", (unsigned long)status);
        CHECK(pSb(req_ctx, &status, &cert) == TRUE && status == 1 && cert != NULL, "SubmitCertRequestNoDS");
        CHECK(pQr(req_ctx, &status) == TRUE && status == 1, "QueryCertRequestNoDS after submit=%lu", (unsigned long)status);
        if (cert) pFreeCert(cert);
        CHECK(pFr(req_ctx) == TRUE, "FreeCertRequestNoDS");
    }

    if (pLE && pLENoDS && pFreeCert) {
        DATA_BLOB cblob = { 0, NULL }, hblob = { 0, NULL };
        const void *cert = NULL;
        DWORD rid = 0;
        LONG hr = pLENoDS(0, NULL, NULL, FALSE, 0, FALSE, NULL, NULL, 0, NULL, NULL,
                          &cblob, &hblob, NULL, NULL, NULL, L"TitaniaTestCert",
                          NULL, NULL, NULL, NULL, 0, 0, NULL, NULL, NULL, &cert, &rid);
        CHECK(hr == 0 && cert != NULL && cblob.cbData > 0 && cblob.pbData != NULL &&
              hblob.cbData == 20 && hblob.pbData != NULL && rid == 1,
              "LocalEnrollNoDS hr=0x%lx cb=%lu hb=%lu rid=%lu",
              (unsigned long)hr, (unsigned long)cblob.cbData, (unsigned long)hblob.cbData, (unsigned long)rid);
        if (cert) pFreeCert(cert);
        if (cblob.pbData) LocalFree(cblob.pbData);
        if (hblob.pbData) LocalFree(hblob.pbData);

        /* R1-5 & R1-9a: punctuation in friendly name falls back cleanly + sentinel out-params initialized */
        DATA_BLOB c2 = { 0xDEADBEEFu, (BYTE *)(uintptr_t)0xDEAD };
        DATA_BLOB h2 = { 0xCAFEBABEu, (BYTE *)(uintptr_t)0xCAFE };
        const void *cert2 = (const void *)(uintptr_t)0xBAD;
        DWORD rid2 = 0x12345678u;
        hr = pLENoDS(0, NULL, NULL, FALSE, 0, FALSE, NULL, NULL, 0, NULL, NULL,
                     &c2, &h2, NULL, NULL, NULL, L"Acme, Inc. (Test)",
                     NULL, NULL, NULL, NULL, 0, 0, NULL, NULL, NULL, &cert2, &rid2);
        CHECK(hr == 0 && cert2 != NULL && c2.cbData > 0 && c2.pbData != NULL &&
              h2.cbData == 20 && h2.pbData != NULL && rid2 == 1,
              "LocalEnrollNoDS punctuated friendly name hr=0x%lx", (unsigned long)hr);
        if (cert2) pFreeCert(cert2);
        if (c2.pbData) LocalFree(c2.pbData);
        if (h2.pbData) LocalFree(h2.pbData);

        /* Read-only pHashBlob rejected cleanly without crashing */
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        if (ro) {
            LONG hr_ro = pLENoDS(0, NULL, NULL, FALSE, 0, FALSE, NULL, NULL, 0, NULL, NULL,
                                 NULL, ro, NULL, NULL, NULL, NULL,
                                 NULL, NULL, NULL, NULL, 0, 0, NULL, NULL, NULL, NULL, NULL);
            CHECK((ULONG)hr_ro == 0x80070057u, "LocalEnrollNoDS read-only pHashBlob hr=0x%lx", (unsigned long)hr_ro);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
    }
    FreeLibrary(hC32);
    FreeLibrary(hCui);
}

/* ============================================================================
 * 9. mpr.cpp (I_MprSaveConn, WNetDirectoryNotify, WNetGetPropertyText, WNetPropertyDialog)
 * ============================================================================ */
static void test_mpr(void)
{
    HMODULE hMpr = LoadLibraryA("mpr.dll");
    CHECK(hMpr != NULL, "LoadLibrary(mpr.dll)");
    if (!hMpr) return;

    typedef DWORD (WINAPI *pSave_t)(HANDLE, LPCWSTR, DWORD, LPCWSTR, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD);
    typedef DWORD (WINAPI *pDirW_t)(HWND, LPWSTR, DWORD);
    typedef DWORD (WINAPI *pDirA_t)(HWND, LPSTR, DWORD);
    typedef DWORD (WINAPI *pPropTW_t)(DWORD, DWORD, LPWSTR, LPWSTR, DWORD, DWORD);
    typedef DWORD (WINAPI *pPropTA_t)(DWORD, DWORD, LPSTR, LPSTR, DWORD, DWORD);
    typedef DWORD (WINAPI *pPropDW_t)(HWND, DWORD, DWORD, LPWSTR, DWORD);
    typedef DWORD (WINAPI *pPropDA_t)(HWND, DWORD, DWORD, LPSTR, DWORD);

    pSave_t   pSave  = (pSave_t)(void *)GetProcAddress(hMpr, "I_MprSaveConn");
    pDirW_t   pDirW  = (pDirW_t)(void *)GetProcAddress(hMpr, "WNetDirectoryNotifyW");
    pDirA_t   pDirA  = (pDirA_t)(void *)GetProcAddress(hMpr, "WNetDirectoryNotifyA");
    pPropTW_t pPropTW = (pPropTW_t)(void *)GetProcAddress(hMpr, "WNetGetPropertyTextW");
    pPropTA_t pPropTA = (pPropTA_t)(void *)GetProcAddress(hMpr, "WNetGetPropertyTextA");
    pPropDW_t pPropDW = (pPropDW_t)(void *)GetProcAddress(hMpr, "WNetPropertyDialogW");
    pPropDA_t pPropDA = (pPropDA_t)(void *)GetProcAddress(hMpr, "WNetPropertyDialogA");
    CHECK(pSave && pDirW && pDirA && pPropTW && pPropTA && pPropDW && pPropDA, "mpr exports");

    if (pSave) {
        DWORD rc = pSave(NULL, L"Microsoft Windows Network", 0x00020000u, L"alice", L"Y:",
                         L"\\\\filesrv\\media", 1u, 0u, 0u);
        CHECK(rc == NO_ERROR, "I_MprSaveConn rc=%lu", (unsigned long)rc);
        HKEY hk = NULL;
        CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Network\\Y", 0, KEY_READ, &hk) == ERROR_SUCCESS && hk != NULL,
              "HKCU\\Network\\Y created");
        if (hk) {
            WCHAR val[128] = { 0 };
            DWORD cb = sizeof(val), ty = 0, dw = 0;
            CHECK(RegQueryValueExW(hk, L"RemotePath", NULL, &ty, (BYTE *)val, &cb) == ERROR_SUCCESS &&
                  wcscmp(val, L"\\\\filesrv\\media") == 0, "HKCU\\Network\\Y RemotePath");
            cb = sizeof(val);
            CHECK(RegQueryValueExW(hk, L"UserName", NULL, &ty, (BYTE *)val, &cb) == ERROR_SUCCESS &&
                  wcscmp(val, L"alice") == 0, "HKCU\\Network\\Y UserName");
            cb = sizeof(dw);
            CHECK(RegQueryValueExW(hk, L"ConnectionType", NULL, &ty, (BYTE *)&dw, &cb) == ERROR_SUCCESS &&
                  dw == 1u, "HKCU\\Network\\Y ConnectionType");
            RegCloseKey(hk);
        }
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Network\\Y");
    }

    if (pDirW && pDirA) {
        WCHAR dirw[] = L"\\\\filesrv\\media\\dir";
        char  dira[] = "\\\\filesrv\\media\\dir";
        CHECK(pDirW(NULL, dirw, 1) == ERROR_NOT_SUPPORTED && pDirA(NULL, dira, 2) == ERROR_NOT_SUPPORTED,
              "WNetDirectoryNotify -> ERROR_NOT_SUPPORTED (Win11 S149-OPEN-19)");
        CHECK(pDirW(NULL, dirw, 0) == ERROR_NOT_SUPPORTED, "WNetDirectoryNotifyW bad op -> 50");
        CHECK(pDirW(NULL, NULL, 1) == ERROR_NOT_SUPPORTED, "WNetDirectoryNotifyW NULL -> 50");
    }

    if (pPropTW && pPropTA && pPropDW && pPropDA) {
        WCHAR unc_w[] = L"\\\\filesrv\\media", btn_w[32] = { 0 };
        char  unc_a[] = "\\\\filesrv\\media",  btn_a[32] = { 0 };
        CHECK(pPropTW(1, 0, unc_w, btn_w, 32, 1) == ERROR_NOT_SUPPORTED,
              "WNetGetPropertyTextW iButton=1 -> 50 (Win11 S149-OPEN-19)");
        CHECK(pPropTW(2, 0, unc_w, btn_w, 32, 1) == ERROR_NOT_SUPPORTED,
              "WNetGetPropertyTextW iButton=2 -> 50");
        CHECK(pPropTW(1, 0, unc_w, btn_w, 2, 1) == ERROR_NOT_SUPPORTED, "WNetGetPropertyTextW short buf -> 50");
        CHECK(pPropTA(1, 0, unc_a, btn_a, 32, 1) == ERROR_NOT_SUPPORTED,
              "WNetGetPropertyTextA iButton=1 -> 50");
        CHECK(pPropDW(NULL, 1, 0, unc_w, 1) == ERROR_NOT_SUPPORTED && pPropDA(NULL, 1, 0, unc_a, 1) == ERROR_NOT_SUPPORTED,
              "WNetPropertyDialog UNC -> 50 (Win11 #95b)");
        WCHAR loc_w[] = L"Q:\\local";
        CHECK(pPropDW(NULL, 1, 0, loc_w, 1) == ERROR_NOT_SUPPORTED, "WNetPropertyDialog unconnected -> 50");
    }
    FreeLibrary(hMpr);
}

/* ============================================================================
 * 10. powrprof.cpp (DevicePowerSetDeviceState + PowerGetAdaptiveStandbyDiagnostics + SetSuspendState)
 * ============================================================================ */
static void test_powrprof(void)
{
    HMODULE hPwr = LoadLibraryA("powrprof.dll");
    CHECK(hPwr != NULL, "LoadLibrary(powrprof.dll)");
    if (!hPwr) return;

    typedef BOOLEAN (WINAPI *pDevOpen_t)(ULONG);
    typedef BOOLEAN (WINAPI *pDevClose_t)(void);
    typedef BOOLEAN (WINAPI *pDevEnum_t)(ULONG, ULONG, ULONG, BYTE *, ULONG *);
    typedef DWORD   (WINAPI *pDevSet_t)(const WCHAR *, ULONG, const void *);
    typedef DWORD   (WINAPI *pDiag_t)(DWORD, void *, DWORD *);
    typedef BOOLEAN (WINAPI *pSusp_t)(BOOLEAN, BOOLEAN, BOOLEAN);

    pDevOpen_t  pOpen  = (pDevOpen_t)(void *)GetProcAddress(hPwr, "DevicePowerOpen");
    pDevClose_t pClose = (pDevClose_t)(void *)GetProcAddress(hPwr, "DevicePowerClose");
    pDevEnum_t  pEnum  = (pDevEnum_t)(void *)GetProcAddress(hPwr, "DevicePowerEnumDevices");
    pDevSet_t   pSet   = (pDevSet_t)(void *)GetProcAddress(hPwr, "DevicePowerSetDeviceState");
    pDiag_t     pDiag  = (pDiag_t)(void *)GetProcAddress(hPwr, "PowerGetAdaptiveStandbyDiagnostics");
    pSusp_t     pSusp  = (pSusp_t)(void *)GetProcAddress(hPwr, "SetSuspendState");
    CHECK(pOpen && pClose && pEnum && pSet && pDiag && pSusp, "powrprof exports");

    if (pOpen && pClose && pEnum && pSet) {
        CHECK(pOpen(0) == TRUE, "DevicePowerOpen");
        WCHAR dev[128] = { 0 };
        ULONG cb = sizeof(dev);
        CHECK(pEnum(0, 0x08000000u /* WAKEENABLED */, 0, (BYTE *)dev, &cb) == FALSE &&
              GetLastError() == ERROR_NO_MORE_ITEMS, "DevicePowerEnumDevices WAKEENABLED initially empty");

        CHECK(pSet(L"NonExistentDevice", 1u, NULL) == ERROR_NOT_FOUND, "DevicePowerSetDeviceState unknown (Win11 S149-OPEN-20)");
        CHECK(pSet(L"System ACPI Power Device", 0u, NULL) == ERROR_INVALID_PARAMETER, "DevicePowerSetDeviceState bad flags");
        CHECK(pSet(L"System ACPI Power Device", 1u /* SET_WAKEENABLED */, NULL) == ERROR_SUCCESS,
              "DevicePowerSetDeviceState SET_WAKEENABLED");

        cb = sizeof(dev);
        CHECK(pEnum(0, 0x08000000u, 0, (BYTE *)dev, &cb) == TRUE &&
              wcscmp(dev, L"System ACPI Power Device") == 0, "DevicePowerEnumDevices WAKEENABLED sees device");

        CHECK(pSet(L"ACPI\\PNP0C0C\\0", 0x80000002u /* HWID | CLEAR_WAKEENABLED */, NULL) == ERROR_SUCCESS,
              "DevicePowerSetDeviceState CLEAR_WAKEENABLED");
        cb = sizeof(dev);
        CHECK(pEnum(0, 0x08000000u, 0, (BYTE *)dev, &cb) == FALSE &&
              GetLastError() == ERROR_NO_MORE_ITEMS, "DevicePowerEnumDevices WAKEENABLED cleared");
        pClose();
    }

    if (pDiag) {
        CHECK(pDiag(0, NULL, NULL) == ERROR_INVALID_PARAMETER, "PowerGetAdaptiveStandbyDiagnostics(NULL size) -> 87");
        DWORD sz = 0;
        CHECK(pDiag(0, NULL, &sz) == ERROR_NOT_SUPPORTED && sz != 0,
              "PowerGetAdaptiveStandbyDiagnostics(NULL buf) -> ERROR_NOT_SUPPORTED sz=%lu", (unsigned long)sz);
        BYTE buf[64];
        memset(buf, 0xCC, sizeof(buf));
        sz = sizeof(buf);
        CHECK(pDiag(0, buf, &sz) == ERROR_NOT_SUPPORTED && sz != sizeof(buf),
              "PowerGetAdaptiveStandbyDiagnostics(buf) -> ERROR_NOT_SUPPORTED sz=%lu", (unsigned long)sz);
    }

    /* S145-OPEN-4: PowerEnumerate(..., NULL, &0) returns ERROR_MORE_DATA (234) + sz=16 */
    {
        typedef DWORD (WINAPI *pPwrEnum_t)(HANDLE, const GUID *, const GUID *, DWORD, ULONG, BYTE *, DWORD *);
        pPwrEnum_t pPE = (pPwrEnum_t)(void *)GetProcAddress(hPwr, "PowerEnumerate");
        CHECK(pPE != NULL, "PowerEnumerate export");
        if (pPE) {
            DWORD sz0 = 0;
            DWORD rc = pPE(NULL, NULL, NULL, 16 /* ACCESS_SCHEME */, 0, NULL, &sz0);
            CHECK(rc == ERROR_MORE_DATA && sz0 == sizeof(GUID),
                  "S145-OPEN-4 PowerEnumerate(NULL, &0) rc=%lu sz=%lu", (unsigned long)rc, (unsigned long)sz0);
        }
    }

    /* SetSuspendState MUST continue refusing to suspend host Linux OS */
    if (pSusp) {
        CHECK(pSusp(FALSE, FALSE, FALSE) == FALSE, "SetSuspendState refuses host suspend");
    }
    FreeLibrary(hPwr);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--bits-notify-probe") == 0)
        return run_bits_notify_probe(argv[2], 0);
    if (argc >= 3 && strcmp(argv[1], "--bits-notify-fail") == 0)
        return run_bits_notify_probe(argv[2], 1);

    test_p2_security_ext();
    test_winmm_wave();
    test_audio_mmdevices_hotplug();
    test_qmgr_bits();
    test_tdh_wevt();
    test_winscard();
    test_wlanapi();
    test_cryptui();
    test_mpr();
    test_powrprof();

    printf("TEST_STUBS_P2_W5_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_STUBS_P2_W5_1440 OK\n");
    return g_fail ? 1 : 0;
}
