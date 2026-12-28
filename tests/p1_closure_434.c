/*
 * Topic 434: P1 Final REAL-Wine Closure tests
 *   - p1-2 audio drivers: dmusic32, midimap, msacm32.drv, imaadp32.acm, msadp32.acm,
 *     msg711.acm, msgsm32.acm, l3codeca.acm, mcicda, mciseq, mciwave
 *   - p1-4 video codecs & wmvcore/avicap32: WMCreateBackupRestorerPrivate,
 *     capGetDriverDescriptionW, msrle32, iyuv_32, iccvid, msvidc32, ir50_32,
 *     mciavi32, mciqtz32
 *   - p1-5 DirectPlay: dplay, dplayx, dpnet, dpnaddr, dpnlobby, dpnhpast,
 *     dpnhupnp, dpvoice, dpwsockx
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LRESULT (WINAPI *PFN_DriverProc)(DWORD_PTR, HDRVR, UINT, LPARAM, LPARAM);
typedef DWORD   (WINAPI *PFN_MmMessage)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);

/* ---------------- ACM driver structs ---------------- */
#define ACMDM_BASE_              0x6000
#define ACMDM_DRIVER_DETAILS_    (ACMDM_BASE_ + 10)
#define ACMDM_FORMATTAG_DETAILS_ (ACMDM_BASE_ + 25)
#define ACMDM_FORMAT_DETAILS_    (ACMDM_BASE_ + 26)
#define ACMDM_FORMAT_SUGGEST_    (ACMDM_BASE_ + 27)
#define ACMDM_STREAM_OPEN_       (ACMDM_BASE_ + 76)
#define ACMDM_STREAM_CLOSE_      (ACMDM_BASE_ + 77)
#define ACMDM_STREAM_SIZE_       (ACMDM_BASE_ + 78)
#define ACMDM_STREAM_CONVERT_    (ACMDM_BASE_ + 79)

#pragma pack(push, 1)
typedef struct {
    DWORD cbStruct, fccType, fccComp;
    WORD  wMid, wPid;
    DWORD vdwACM, vdwDriver, fdwSupport, cFormatTags, cFilterTags;
    HANDLE hicon;
    WCHAR szShortName[32], szLongName[128], szCopyright[80], szLicensing[128], szFeatures[512];
} T_ACMDRIVERDETAILSW;

typedef struct {
    DWORD cbStruct, dwFormatTagIndex, dwFormatTag, cbFormatSize, fdwSupport, cStandardFormats;
    WCHAR szFormatTag[48];
} T_ACMFORMATTAGDETAILSW;

typedef struct {
    DWORD cbStruct, fdwStatus;
    DWORD_PTR dwUser;
    BYTE *pbSrc;
    DWORD cbSrcLength, cbSrcLengthUsed;
    DWORD_PTR dwSrcUser;
    BYTE *pbDst;
    DWORD cbDstLength, cbDstLengthUsed;
    DWORD_PTR dwDstUser;
    DWORD fdwConvert;
    void *padshNext;
    DWORD fdwDriver;
    DWORD_PTR dwDriver;
    DWORD fdwPrepared;
    DWORD_PTR dwPrepared;
    BYTE *pbPreparedSrc;
    DWORD cbPreparedSrcLength;
    BYTE *pbPreparedDst;
    DWORD cbPreparedDstLength;
} T_ACMDRVSTREAMHEADER;

typedef struct {
    DWORD cbStruct;
    void *pwfxSrc, *pwfxDst, *pwfltr;
    DWORD_PTR dwCallback, dwInstance;
    DWORD fdwOpen, fdwDriver;
    DWORD_PTR dwDriver;
    HANDLE has;
} T_ACMDRVSTREAMINSTANCE;

typedef struct {
    DWORD cbStruct, fdwSize, cbSrcLength, cbDstLength;
} T_ACMDRVSTREAMSIZE;

typedef struct {
    DWORD cbStruct, fdwSuggest;
    void *pwfxSrc;
    DWORD cbwfxSrc;
    void *pwfxDst;
    DWORD cbwfxDst;
} T_ACMDRVFORMATSUGGEST;
#pragma pack(pop)   /* msacmdrv.h packs all of them; on x64 msg711.acm of Windows 11 26100 faults on the others unpacked (CONST-112) */

static void test_acm_drivers(void)
{
    /* 1. msg711.acm: PCM16 -> u-Law -> PCM16 round-trip */
    HMODULE hm = LoadLibraryA("msg711.acm");
    CHECK(hm != NULL, "LoadLibrary(msg711.acm)");
    if (hm) {
        PFN_DriverProc dp = (PFN_DriverProc)GetProcAddress(hm, "DriverProc");
        CHECK(dp != NULL, "msg711!DriverProc");
        if (dp) {
            CHECK(dp(0, NULL, DRV_LOAD, 0, 0) == 1, "msg711 DRV_LOAD");
            LRESULT did = dp(0, NULL, DRV_OPEN, 0, 0);
            CHECK(did != 0, "msg711 DRV_OPEN");

            T_ACMDRIVERDETAILSW dd;
            memset(&dd, 0, sizeof(dd));
            dd.cbStruct = sizeof(dd);
            CHECK(dp((DWORD_PTR)did, NULL, ACMDM_DRIVER_DETAILS_, (LPARAM)&dd, 0) == 0, "msg711 DRIVER_DETAILS");
            CHECK(dd.cFormatTags == 3, "msg711 cFormatTags=%lu", (unsigned long)dd.cFormatTags);
            CHECK(dp((DWORD_PTR)did, NULL, ACMDM_DRIVER_DETAILS_, 0, 0) != 0, "msg711 NULL details rejected");

            T_ACMFORMATTAGDETAILSW ft;
            memset(&ft, 0, sizeof(ft));
            ft.cbStruct = sizeof(ft);
            ft.dwFormatTag = 7; /* WAVE_FORMAT_MULAW */
            CHECK(dp((DWORD_PTR)did, NULL, ACMDM_FORMATTAG_DETAILS_, (LPARAM)&ft, 1) == 0, "msg711 TAG MULAW");
            CHECK(ft.cbFormatSize == 18, "msg711 MULAW cbFormatSize=%lu", (unsigned long)ft.cbFormatSize);

            /* PCM16 mono 8kHz -> u-Law -> PCM16 */
            WAVEFORMATEX pcm = { 1, 1, 8000, 16000, 2, 16, 0 };
            WAVEFORMATEX ulaw = { 7, 1, 8000, 8000, 1, 8, 0 };
            T_ACMDRVFORMATSUGGEST fs = { sizeof(fs), 0x00010000, &pcm, sizeof(pcm), &ulaw, sizeof(ulaw) };
            CHECK(dp((DWORD_PTR)did, NULL, ACMDM_FORMAT_SUGGEST_, (LPARAM)&fs, 0) == 0, "msg711 FORMAT_SUGGEST");

            T_ACMDRVSTREAMINSTANCE enc = { 0 }, dec = { 0 };
            enc.cbStruct = sizeof(enc); enc.pwfxSrc = &pcm;  enc.pwfxDst = &ulaw;
            dec.cbStruct = sizeof(dec); dec.pwfxSrc = &ulaw; dec.pwfxDst = &pcm;
            CHECK(dp((DWORD_PTR)did, NULL, ACMDM_STREAM_OPEN_, (LPARAM)&enc, 0) == 0, "msg711 enc open");
            CHECK(dp((DWORD_PTR)did, NULL, ACMDM_STREAM_OPEN_, (LPARAM)&dec, 0) == 0, "msg711 dec open");

            T_ACMDRVSTREAMSIZE ss = { sizeof(ss), 0, 64, 0 };
            CHECK(dp((DWORD_PTR)did, NULL, ACMDM_STREAM_SIZE_, (LPARAM)&enc, (LPARAM)&ss) == 0, "msg711 enc size");
            CHECK(ss.cbDstLength == 32, "msg711 enc size dst=%lu", (unsigned long)ss.cbDstLength);

            int16_t src_pcm[32], dst_pcm[32];
            BYTE mid_ulaw[32];
            for (int i = 0; i < 32; i++) src_pcm[i] = (int16_t)(i * 800 - 12000);
            T_ACMDRVSTREAMHEADER h1; memset(&h1, 0, sizeof(h1));
            h1.cbStruct = sizeof(h1); h1.pbSrc = (BYTE *)src_pcm; h1.cbSrcLength = sizeof(src_pcm);
            h1.pbDst = mid_ulaw; h1.cbDstLength = sizeof(mid_ulaw);
            CHECK(dp((DWORD_PTR)did, NULL, ACMDM_STREAM_CONVERT_, (LPARAM)&enc, (LPARAM)&h1) == 0, "msg711 enc convert");
            CHECK(h1.cbSrcLengthUsed == 64 && h1.cbDstLengthUsed == 32, "msg711 enc used");

            T_ACMDRVSTREAMHEADER h2; memset(&h2, 0, sizeof(h2));
            h2.cbStruct = sizeof(h2); h2.pbSrc = mid_ulaw; h2.cbSrcLength = sizeof(mid_ulaw);
            h2.pbDst = (BYTE *)dst_pcm; h2.cbDstLength = sizeof(dst_pcm);
            CHECK(dp((DWORD_PTR)did, NULL, ACMDM_STREAM_CONVERT_, (LPARAM)&dec, (LPARAM)&h2) == 0, "msg711 dec convert");
            CHECK(h2.cbSrcLengthUsed == 32 && h2.cbDstLengthUsed == 64, "msg711 dec used");
            int max_err = 0;
            for (int i = 0; i < 32; i++) {
                int e = src_pcm[i] - dst_pcm[i]; if (e < 0) e = -e;
                if (e > max_err) max_err = e;
            }
            CHECK(max_err < 1024, "msg711 round-trip max_err=%d", max_err);

            CHECK(dp((DWORD_PTR)did, NULL, ACMDM_STREAM_CLOSE_, (LPARAM)&enc, 0) == 0, "msg711 enc close");
            CHECK(dp((DWORD_PTR)did, NULL, ACMDM_STREAM_CLOSE_, (LPARAM)&dec, 0) == 0, "msg711 dec close");
            CHECK(dp((DWORD_PTR)did, NULL, DRV_CLOSE, 0, 0) == 1, "msg711 DRV_CLOSE");
        }
        FreeLibrary(hm);
    }

    /* 2. imaadp32.acm: PCM16 -> IMA ADPCM -> PCM16 round-trip */
    hm = LoadLibraryA("imaadp32.acm");
    CHECK(hm != NULL, "LoadLibrary(imaadp32.acm)");
    if (hm) {
        PFN_DriverProc dp = (PFN_DriverProc)GetProcAddress(hm, "DriverProc");
        CHECK(dp != NULL, "imaadp32!DriverProc");
        if (dp) {
            LRESULT did = dp(0, NULL, DRV_OPEN, 0, 0);
            WAVEFORMATEX pcm = { 1, 1, 11025, 22050, 2, 16, 0 };
            BYTE ima_wfx[20] = { 0 };
            T_ACMDRVFORMATSUGGEST fs = { sizeof(fs), 0, &pcm, sizeof(pcm), ima_wfx, sizeof(ima_wfx) };
            CHECK(dp((DWORD_PTR)did, NULL, ACMDM_FORMAT_SUGGEST_, (LPARAM)&fs, 0) == 0, "imaadp32 suggest");

            T_ACMDRVSTREAMINSTANCE enc = { 0 }, dec = { 0 };
            enc.cbStruct = sizeof(enc); enc.pwfxSrc = &pcm; enc.pwfxDst = ima_wfx;
            dec.cbStruct = sizeof(dec); dec.pwfxSrc = ima_wfx; dec.pwfxDst = &pcm;
            CHECK(dp((DWORD_PTR)did, NULL, ACMDM_STREAM_OPEN_, (LPARAM)&enc, 0) == 0, "imaadp32 enc open");
            CHECK(dp((DWORD_PTR)did, NULL, ACMDM_STREAM_OPEN_, (LPARAM)&dec, 0) == 0, "imaadp32 dec open");

            int16_t pcm_in[505], pcm_out[505];
            BYTE blk[256];
            for (int i = 0; i < 505; i++) pcm_in[i] = (int16_t)((i * 30) - 7000);
            T_ACMDRVSTREAMHEADER h1; memset(&h1, 0, sizeof(h1));
            h1.cbStruct = sizeof(h1); h1.pbSrc = (BYTE *)pcm_in; h1.cbSrcLength = sizeof(pcm_in);
            h1.pbDst = blk; h1.cbDstLength = sizeof(blk); h1.fdwConvert = 0x10;
            CHECK(dp((DWORD_PTR)did, NULL, ACMDM_STREAM_CONVERT_, (LPARAM)&enc, (LPARAM)&h1) == 0, "imaadp32 enc");
            CHECK(h1.cbDstLengthUsed == 256, "imaadp32 enc bytes=%lu", (unsigned long)h1.cbDstLengthUsed);

            T_ACMDRVSTREAMHEADER h2; memset(&h2, 0, sizeof(h2));
            h2.cbStruct = sizeof(h2); h2.pbSrc = blk; h2.cbSrcLength = sizeof(blk);
            h2.pbDst = (BYTE *)pcm_out; h2.cbDstLength = sizeof(pcm_out);
            CHECK(dp((DWORD_PTR)did, NULL, ACMDM_STREAM_CONVERT_, (LPARAM)&dec, (LPARAM)&h2) == 0, "imaadp32 dec");
            CHECK(h2.cbDstLengthUsed == sizeof(pcm_out), "imaadp32 dec bytes=%lu", (unsigned long)h2.cbDstLengthUsed);
            CHECK(pcm_out[0] == pcm_in[0], "imaadp32 first sample exact: %d vs %d", pcm_out[0], pcm_in[0]);

            dp((DWORD_PTR)did, NULL, ACMDM_STREAM_CLOSE_, (LPARAM)&enc, 0);
            dp((DWORD_PTR)did, NULL, ACMDM_STREAM_CLOSE_, (LPARAM)&dec, 0);
            dp((DWORD_PTR)did, NULL, DRV_CLOSE, 0, 0);
        }
        FreeLibrary(hm);
    }

    /* 3. msadp32.acm, msgsm32.acm, l3codeca.acm details + tag queries */
    const char *other_acm[] = { "msadp32.acm", "msgsm32.acm", "l3codeca.acm" };
    for (int i = 0; i < 3; i++) {
        hm = LoadLibraryA(other_acm[i]);
        CHECK(hm != NULL, "LoadLibrary(%s)", other_acm[i]);
        if (hm) {
            PFN_DriverProc dp = (PFN_DriverProc)GetProcAddress(hm, "DriverProc");
            CHECK(dp != NULL, "%s!DriverProc", other_acm[i]);
            if (dp) {
                LRESULT did = dp(0, NULL, DRV_OPEN, 0, 0);
                T_ACMDRIVERDETAILSW dd; memset(&dd, 0, sizeof(dd)); dd.cbStruct = sizeof(dd);
                CHECK(dp((DWORD_PTR)did, NULL, ACMDM_DRIVER_DETAILS_, (LPARAM)&dd, 0) == 0, "%s details", other_acm[i]);
                CHECK(dd.cFormatTags == 2, "%s tags=%lu", other_acm[i], (unsigned long)dd.cFormatTags);
                dp((DWORD_PTR)did, NULL, DRV_CLOSE, 0, 0);
            }
            FreeLibrary(hm);
        }
    }
}

static void test_mappers_mci_dmusic(void)
{
    /* midimap.dll */
    HMODULE hm = LoadLibraryA("midimap.dll");
    CHECK(hm != NULL, "LoadLibrary(midimap.dll)");
    if (hm) {
        PFN_DriverProc dp = (PFN_DriverProc)GetProcAddress(hm, "DriverProc");
        PFN_MmMessage modm = (PFN_MmMessage)GetProcAddress(hm, "modMessage");
        CHECK(dp && modm, "midimap exports");
        if (dp && modm) {
            CHECK(dp(0, NULL, DRV_LOAD, 0, 0) == 1, "midimap DRV_LOAD");
            CHECK(modm(0, 1 /* MODM_GETNUMDEVS */, 0, 0, 0) == 1, "midimap GETNUMDEVS");
            MIDIOUTCAPSW caps; memset(&caps, 0, sizeof(caps));
            CHECK(modm(0, 2 /* MODM_GETDEVCAPS */, 0, (DWORD_PTR)&caps, sizeof(caps)) == 0, "midimap GETDEVCAPS");
            CHECK(caps.wTechnology == 5 /* MOD_MAPPER */, "midimap wTechnology=%u", caps.wTechnology);
            CHECK(modm(0, 2, 0, 0, sizeof(caps)) != 0, "midimap NULL caps rejected");
        }
        FreeLibrary(hm);
    }

    /* msacm32.drv */
    hm = LoadLibraryA("msacm32.drv");
    CHECK(hm != NULL, "LoadLibrary(msacm32.drv)");
    if (hm) {
        PFN_DriverProc dp = (PFN_DriverProc)GetProcAddress(hm, "DriverProc");
        PFN_MmMessage wod = (PFN_MmMessage)GetProcAddress(hm, "wodMessage");
        PFN_MmMessage wid = (PFN_MmMessage)GetProcAddress(hm, "widMessage");
        CHECK(dp && wod && wid, "msacm32.drv exports");
        if (dp && wod && wid) {
            CHECK(dp(0, NULL, DRV_LOAD, 0, 0) == 1, "msacm32.drv DRV_LOAD");
            CHECK(wod(0, 3 /* WODM_GETNUMDEVS */, 0, 0, 0) == 1, "wod GETNUMDEVS");
            CHECK(wid(0, 50 /* WIDM_GETNUMDEVS */, 0, 0, 0) == 1, "wid GETNUMDEVS");
            WAVEOUTCAPSW woc; memset(&woc, 0, sizeof(woc));
            CHECK(wod(0, 4 /* WODM_GETDEVCAPS */, 0, (DWORD_PTR)&woc, sizeof(woc)) == 0, "wod GETDEVCAPS");
            CHECK(woc.szPname[0] != 0, "wod szPname non-empty");
            WAVEINCAPSW wic; memset(&wic, 0, sizeof(wic));
            CHECK(wid(0, 51 /* WIDM_GETDEVCAPS */, 0, (DWORD_PTR)&wic, sizeof(wic)) == 0, "wid GETDEVCAPS");
            CHECK(wic.szPname[0] != 0, "wid szPname non-empty");
        }
        FreeLibrary(hm);
    }

    /* MCI audio + video drivers */
    const char *mci_dlls[] = { "mcicda.dll", "mciseq.dll", "mciwave.dll", "mciavi32.dll", "mciqtz32.dll" };
    for (int i = 0; i < 5; i++) {
        hm = LoadLibraryA(mci_dlls[i]);
        CHECK(hm != NULL, "LoadLibrary(%s)", mci_dlls[i]);
        if (hm) {
            PFN_DriverProc dp = (PFN_DriverProc)GetProcAddress(hm, "DriverProc");
            CHECK(dp != NULL, "%s!DriverProc", mci_dlls[i]);
            if (dp) {
                LRESULT did = dp(0, NULL, DRV_OPEN, 0, 0);
                CHECK(did != 0, "%s DRV_OPEN", mci_dlls[i]);
                MCI_GETDEVCAPS_PARMS gc = { 0, 0, MCI_GETDEVCAPS_CAN_PLAY };
                CHECK(dp((DWORD_PTR)did, NULL, MCI_GETDEVCAPS, MCI_GETDEVCAPS_ITEM, (LPARAM)&gc) == 0, "%s GETDEVCAPS", mci_dlls[i]);
                CHECK(gc.dwReturn == 1, "%s CAN_PLAY=%lu", mci_dlls[i], (unsigned long)gc.dwReturn);
                CHECK(dp((DWORD_PTR)did, NULL, MCI_PLAY, 0, 0) == 0, "%s PLAY", mci_dlls[i]);
                MCI_STATUS_PARMS st = { 0, 0, MCI_STATUS_MODE, 0 };
                CHECK(dp((DWORD_PTR)did, NULL, MCI_STATUS, MCI_STATUS_ITEM, (LPARAM)&st) == 0, "%s STATUS", mci_dlls[i]);
                CHECK(st.dwReturn == MCI_MODE_PLAY, "%s mode=%lu", mci_dlls[i], (unsigned long)st.dwReturn);
                CHECK(dp((DWORD_PTR)did, NULL, MCI_STOP, 0, 0) == 0, "%s STOP", mci_dlls[i]);
                dp((DWORD_PTR)did, NULL, DRV_CLOSE, 0, 0);
            }
            FreeLibrary(hm);
        }
    }

    /* dmusic32.dll */
    hm = LoadLibraryA("dmusic32.dll");
    CHECK(hm != NULL, "LoadLibrary(dmusic32.dll)");
    if (hm) {
        typedef HRESULT (WINAPI *PFN_EnumLegacy)(void *, void *);
        typedef HRESULT (WINAPI *PFN_CreatePort)(void *, void *, void **);
        PFN_EnumLegacy el = (PFN_EnumLegacy)GetProcAddress(hm, "EnumLegacyDevices");
        PFN_CreatePort cp = (PFN_CreatePort)GetProcAddress(hm, "CreateCDirectMusicEmulatePort");
        CHECK(el && cp, "dmusic32 exports");
        if (el && cp) {
            CHECK(el(NULL, NULL) == E_POINTER, "EnumLegacyDevices NULL rejected");
            int dummy1 = 1, dummy2 = 2;
            CHECK(el(&dummy1, &dummy2) == S_OK, "EnumLegacyDevices ok");
            void *port = NULL;
            CHECK(cp(&dummy1, &dummy2, &port) == S_OK && port != NULL, "CreateCDirectMusicEmulatePort ok");
            if (port) {
                typedef HRESULT (WINAPI *PFN_GetCaps)(void *, void *);
                typedef ULONG   (WINAPI *PFN_Rel)(void *);
                void **vtbl = *(void ***)port;
                struct { DWORD sz, fl; GUID g; DWORD cls, ty, mem, cg, voc, ch, eff; WCHAR d[128]; } pc;
                memset(&pc, 0, sizeof(pc));
                pc.sz = sizeof(pc);
                CHECK(((PFN_GetCaps)vtbl[11])(port, &pc) == S_OK && pc.d[0] != 0, "EmulatedDMusicPort::GetCaps");
                ((PFN_Rel)vtbl[2])(port);
            }
        }
        FreeLibrary(hm);
    }
}

/* ---------------- VFW codec & wmvcore/avicap32 tests ---------------- */
#define ICM_GETINFO_               0x5002
#define ICM_COMPRESS_QUERY_        0x4006
#define ICM_COMPRESS_              0x4008
#define ICM_DECOMPRESS_GET_FORMAT_ 0x400A
#define ICM_DECOMPRESS_QUERY_      0x400B
#define ICM_DECOMPRESS_            0x400D

typedef struct {
    DWORD dwSize, fccType, fccHandler, dwFlags, dwVersion, dwVersionICM;
    WCHAR szName[16], szDescription[128], szDriver[128];
} T_ICINFO;

typedef struct {
    DWORD dwFlags;
    BITMAPINFOHEADER *lpbiOutput; void *lpOutput;
    BITMAPINFOHEADER *lpbiInput;  void *lpInput;
    DWORD *lpckid, *lpdwFlags;
    LONG lFrameNum;
    DWORD dwFrameSize, dwQuality;
    BITMAPINFOHEADER *lpbiPrev; void *lpPrev;
} T_ICCOMPRESS;

typedef struct {
    DWORD dwFlags;
    BITMAPINFOHEADER *lpbiInput;  void *lpInput;
    BITMAPINFOHEADER *lpbiOutput; void *lpOutput;
    DWORD ckid;
} T_ICDECOMPRESS;

static void test_vfw_and_video(void)
{
    /* wmvcore!WMCreateBackupRestorerPrivate */
    HMODULE hm = LoadLibraryA("wmvcore.dll");
    CHECK(hm != NULL, "LoadLibrary(wmvcore.dll)");
    if (hm) {
        typedef HRESULT (WINAPI *PFN_BR)(void *, void **);
        PFN_BR br = (PFN_BR)GetProcAddress(hm, "WMCreateBackupRestorerPrivate");
        CHECK(br != NULL, "wmvcore!WMCreateBackupRestorerPrivate");
        if (br) {
            /* Win11 26100: NS_E_DRM_INVALID_APPLICATION, out untouched (d3f1f350; tests/wave_876.c, stubburn_game_core.c) */
            void *out = (void *)0x1234;
            CHECK(br(NULL, &out) == (HRESULT)0xC00D271D && out == (void *)0x1234, "WMCreateBackupRestorerPrivate NULL cb");
            int dummy = 0;
            CHECK(br(&dummy, &out) == (HRESULT)0xC00D271D && out == (void *)0x1234, "WMCreateBackupRestorerPrivate");
        }
        FreeLibrary(hm);
    }

    /* avicap32!capGetDriverDescriptionW */
    hm = LoadLibraryA("avicap32.dll");
    CHECK(hm != NULL, "LoadLibrary(avicap32.dll)");
    if (hm) {
        typedef BOOL (WINAPI *PFN_CapW)(UINT, LPWSTR, INT, LPWSTR, INT);
        PFN_CapW cw = (PFN_CapW)GetProcAddress(hm, "capGetDriverDescriptionW");
        CHECK(cw != NULL, "avicap32!capGetDriverDescriptionW");
        if (cw) {
            WCHAR n[64] = { 0 }, v[64] = { 0 };
            CHECK(cw(999, n, 64, v, 64) == FALSE, "capGetDriverDescriptionW invalid index FALSE");
        }
        FreeLibrary(hm);
    }

    /* msrle32.dll: RLE8 encode + decode round-trip */
    hm = LoadLibraryA("msrle32.dll");
    CHECK(hm != NULL, "LoadLibrary(msrle32.dll)");
    if (hm) {
        PFN_DriverProc dp = (PFN_DriverProc)GetProcAddress(hm, "DriverProc");
        CHECK(dp != NULL, "msrle32!DriverProc");
        if (dp) {
            LRESULT did = dp(0, NULL, DRV_OPEN, 0, 0);
            T_ICINFO info; memset(&info, 0, sizeof(info));
            CHECK(dp((DWORD_PTR)did, NULL, ICM_GETINFO_, 0, 0) == (LRESULT)sizeof(info), "msrle32 GETINFO size query");
            CHECK(dp((DWORD_PTR)did, NULL, ICM_GETINFO_, (LPARAM)&info, sizeof(info)) == (LRESULT)sizeof(info), "msrle32 GETINFO");

            BITMAPINFOHEADER bi_raw = { sizeof(bi_raw), 8, 4, 1, 8, BI_RGB, 32, 0, 0, 256, 0 };
            BITMAPINFOHEADER bi_rle = { sizeof(bi_rle), 8, 4, 1, 8, BI_RLE8, 128, 0, 0, 256, 0 };
            BYTE raw_in[32], rle_buf[128], raw_out[32];
            for (int i = 0; i < 32; i++) raw_in[i] = (BYTE)(i / 4 + 10);
            T_ICCOMPRESS icc = { 0, &bi_rle, rle_buf, &bi_raw, raw_in, NULL, NULL, 0, 0, 8500, NULL, NULL };
            CHECK(dp((DWORD_PTR)did, NULL, ICM_COMPRESS_, (LPARAM)&icc, sizeof(icc)) == 0, "msrle32 compress");
            CHECK(bi_rle.biSizeImage > 0 && bi_rle.biSizeImage <= 128, "msrle32 size=%lu", (unsigned long)bi_rle.biSizeImage);

            BITMAPINFOHEADER bi_dec = bi_raw;
            T_ICDECOMPRESS icd = { 0, &bi_rle, rle_buf, &bi_dec, raw_out, 0 };
            CHECK(dp((DWORD_PTR)did, NULL, ICM_DECOMPRESS_, (LPARAM)&icd, sizeof(icd)) == 0, "msrle32 decompress");
            CHECK(memcmp(raw_in, raw_out, 32) == 0, "msrle32 lossless round-trip");
            dp((DWORD_PTR)did, NULL, DRV_CLOSE, 0, 0);
        }
        FreeLibrary(hm);
    }

    /* iyuv_32.dll: BGR24 -> IYUV -> BGR24 round-trip */
    hm = LoadLibraryA("iyuv_32.dll");
    CHECK(hm != NULL, "LoadLibrary(iyuv_32.dll)");
    if (hm) {
        PFN_DriverProc dp = (PFN_DriverProc)GetProcAddress(hm, "DriverProc");
        CHECK(dp != NULL, "iyuv_32!DriverProc");
        if (dp) {
            LRESULT did = dp(0, NULL, DRV_OPEN, 0, 0);
            T_ICINFO info; memset(&info, 0, sizeof(info));
            CHECK(dp((DWORD_PTR)did, NULL, ICM_GETINFO_, (LPARAM)&info, sizeof(info)) == (LRESULT)sizeof(info), "iyuv_32 GETINFO");

            DWORD fcc_iyuv = 'I' | ('Y' << 8) | ('U' << 16) | ('V' << 24);
            BITMAPINFOHEADER bi_rgb = { sizeof(bi_rgb), 4, 4, 1, 24, BI_RGB, 48, 0, 0, 0, 0 };
            BITMAPINFOHEADER bi_yuv = { sizeof(bi_yuv), 4, 4, 1, 12, fcc_iyuv, 24, 0, 0, 0, 0 };
            BYTE rgb_in[48], yuv_buf[24], rgb_out[48];
            for (int i = 0; i < 48; i += 3) { rgb_in[i] = 40; rgb_in[i + 1] = 180; rgb_in[i + 2] = 200; }
            T_ICCOMPRESS icc = { 0, &bi_yuv, yuv_buf, &bi_rgb, rgb_in, NULL, NULL, 0, 0, 0, NULL, NULL };
            CHECK(dp((DWORD_PTR)did, NULL, ICM_COMPRESS_, (LPARAM)&icc, sizeof(icc)) == 0, "iyuv_32 compress");
            T_ICDECOMPRESS icd = { 0, &bi_yuv, yuv_buf, &bi_rgb, rgb_out, 0 };
            CHECK((DWORD)dp((DWORD_PTR)did, NULL, ICM_DECOMPRESS_, (LPARAM)&icd, sizeof(icd)) == (DWORD)-100, "iyuv_32 decompress before begin -> ICERR_ERROR");
            CHECK(dp((DWORD_PTR)did, NULL, 0x400C /* ICM_DECOMPRESS_BEGIN */, (LPARAM)&bi_yuv, (LPARAM)&bi_rgb) == 0, "iyuv_32 decompress begin");
            CHECK(dp((DWORD_PTR)did, NULL, ICM_DECOMPRESS_, (LPARAM)&icd, sizeof(icd)) == 0, "iyuv_32 decompress");
            CHECK(dp((DWORD_PTR)did, NULL, 0x400E /* ICM_DECOMPRESS_END */, 0, 0) == 0, "iyuv_32 decompress end");
            int db = (int)rgb_out[0] - 40, dg = (int)rgb_out[1] - 180, dr = (int)rgb_out[2] - 200;
            CHECK(db > -12 && db < 12 && dg > -12 && dg < 12 && dr > -12 && dr < 12,
                  "iyuv_32 round-trip rgb=(%u,%u,%u)", rgb_out[2], rgb_out[1], rgb_out[0]);
            dp((DWORD_PTR)did, NULL, DRV_CLOSE, 0, 0);
        }
        FreeLibrary(hm);
    }

    /* iccvid, msvidc32, ir50_32 GETINFO + DECOMPRESS_QUERY */
    const struct { const char *dll; DWORD fcc; } vfw3[] = {
        { "iccvid.dll",   'c' | ('v' << 8) | ('i' << 16) | ('d' << 24) },
        { "msvidc32.dll", 'm' | ('s' << 8) | ('v' << 16) | ('c' << 24) },
        { "ir50_32.dll",  'i' | ('v' << 8) | ('5' << 16) | ('0' << 24) },
    };
    for (int i = 0; i < 3; i++) {
        hm = LoadLibraryA(vfw3[i].dll);
        CHECK(hm != NULL, "LoadLibrary(%s)", vfw3[i].dll);
        if (hm) {
            PFN_DriverProc dp = (PFN_DriverProc)GetProcAddress(hm, "DriverProc");
            CHECK(dp != NULL, "%s!DriverProc", vfw3[i].dll);
            if (dp) {
                LRESULT did = dp(0, NULL, DRV_OPEN, 0, 0);
                CHECK(did != 0, "%s DRV_OPEN", vfw3[i].dll);
                T_ICINFO info; memset(&info, 0, sizeof(info));
                CHECK(dp((DWORD_PTR)did, NULL, ICM_GETINFO_, (LPARAM)&info, sizeof(info)) == (LRESULT)sizeof(info), "%s GETINFO", vfw3[i].dll);
                BITMAPINFOHEADER bi_in  = { sizeof(bi_in), 16, 16, 1, 24, vfw3[i].fcc, 0, 0, 0, 0, 0 };
                BITMAPINFOHEADER bi_out = { 0 };
                CHECK(dp((DWORD_PTR)did, NULL, ICM_DECOMPRESS_QUERY_, (LPARAM)&bi_in, 0) == 0, "%s QUERY", vfw3[i].dll);
                CHECK(dp((DWORD_PTR)did, NULL, ICM_DECOMPRESS_GET_FORMAT_, (LPARAM)&bi_in, (LPARAM)&bi_out) == 0, "%s GET_FORMAT", vfw3[i].dll);
                CHECK(bi_out.biWidth == 16 && bi_out.biBitCount == 24, "%s out fmt", vfw3[i].dll);
                dp((DWORD_PTR)did, NULL, DRV_CLOSE, 0, 0);
            }
            FreeLibrary(hm);
        }
    }
}

/* ---------------- DirectPlay / DirectPlay8 / NATHelp / Voice / dpwsockx tests ---------------- */

static const GUID k_DPSPGUID_TCPIP         = { 0x36e95ee0, 0x8577, 0x11cf, { 0x96,0x0c,0x00,0x80,0xc7,0x53,0x4e,0x82 } };
static const GUID k_CLSID_DP8SP_TCPIP      = { 0xebfe7ba0, 0x628d, 0x11d2, { 0xae,0x0f,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID k_IID_IDirectPlay8Addr   = { 0x83783300, 0x4063, 0x4c8a, { 0x9d,0xb3,0x82,0x83,0x0a,0x7f,0xeb,0x31 } };
static const GUID k_IID_IDirectPlay8Peer   = { 0x5102dacf, 0x241b, 0x11d3, { 0xae,0xa7,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID k_IID_IDirectPlay8LobbyA = { 0x819074a3, 0x016c, 0x11d3, { 0xae,0x14,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID k_IID_IDirectPlayNATHelp = { 0x154940b6, 0x2278, 0x4a2f, { 0x91,0x01,0x9b,0xa9,0xf4,0x31,0xf6,0x03 } };
static const GUID k_IID_IDirectPlayVoiceCl = { 0x1dfdc8ea, 0xbcf7, 0x41d6, { 0xb2,0x95,0xab,0x64,0xb3,0xb2,0x33,0x06 } };
static const GUID k_IID_IDirectPlayVoiceTs = { 0xd26af734, 0x208b, 0x41da, { 0x82,0x24,0xe0,0xce,0x79,0x81,0x0b,0xe1 } };

static int g_dp_enum_a = 0, g_dp_enum_w = 0;
static BOOL WINAPI dp_enum_cb_a(const GUID *g, char *name, DWORD maj, DWORD min, void *ctx)
{
    (void)maj; (void)min; (void)ctx;
    if (g && name && memcmp(g, &k_DPSPGUID_TCPIP, sizeof(GUID)) == 0) g_dp_enum_a++;
    return TRUE;
}
static BOOL WINAPI dp_enum_cb_w(const GUID *g, WCHAR *name, DWORD maj, DWORD min, void *ctx)
{
    (void)maj; (void)min; (void)ctx;
    if (g && name && memcmp(g, &k_DPSPGUID_TCPIP, sizeof(GUID)) == 0) g_dp_enum_w++;
    return TRUE;
}
static HRESULT WINAPI dummy_dp8_handler(void *ctx, DWORD msg, void *data) { (void)ctx; (void)msg; (void)data; return S_OK; }

static void test_directplay(void)
{
    /* dplay.dll & dplayx.dll */
    HMODULE h_dp = LoadLibraryA("dplay.dll");
    HMODULE h_dpx = LoadLibraryA("dplayx.dll");
    CHECK(h_dp && h_dpx, "LoadLibrary(dplay/dplayx)");
    if (h_dpx) {
        typedef HRESULT (WINAPI *PFN_DPEnum)(void *, void *);
        typedef HRESULT (WINAPI *PFN_DPCreate)(const GUID *, void **, void *);
        typedef HRESULT (WINAPI *PFN_DPLCreate)(const GUID *, void **, void *, void *, DWORD);
        PFN_DPEnum ea = (PFN_DPEnum)GetProcAddress(h_dpx, "DirectPlayEnumerateA");
        PFN_DPEnum ew = (PFN_DPEnum)GetProcAddress(h_dpx, "DirectPlayEnumerateW");
        PFN_DPEnum e0 = (PFN_DPEnum)GetProcAddress(h_dpx, "DirectPlayEnumerate");
        PFN_DPCreate dpc = (PFN_DPCreate)GetProcAddress(h_dpx, "DirectPlayCreate");
        PFN_DPLCreate dpla = (PFN_DPLCreate)GetProcAddress(h_dpx, "DirectPlayLobbyCreateA");
        PFN_DPLCreate dplw = (PFN_DPLCreate)GetProcAddress(h_dpx, "DirectPlayLobbyCreateW");
        CHECK(ea && ew && e0 && dpc && dpla && dplw, "dplayx exports");
        if (ea && ew) {
            CHECK(ea(dp_enum_cb_a, NULL) == S_OK && g_dp_enum_a == 1, "DirectPlayEnumerateA");
            CHECK(ew(dp_enum_cb_w, NULL) == S_OK && g_dp_enum_w == 1, "DirectPlayEnumerateW");
            CHECK(ea(NULL, NULL) == E_INVALIDARG, "DirectPlayEnumerateA NULL rejected");
        }
        if (dpc) {
            void *dp = NULL;
            CHECK(dpc(&k_DPSPGUID_TCPIP, &dp, NULL) == S_OK && dp != NULL, "DirectPlayCreate");
            if (dp) {
                /* Verify DP1 1-arg GetCaps (slot 15) and QI -> IDirectPlay4A */
                void **v = *(void ***)dp;
                typedef HRESULT (WINAPI *PFN_QI)(void *, const GUID *, void **);
                typedef HRESULT (WINAPI *PFN_DP1GetCaps)(void *, void *);
                typedef ULONG   (WINAPI *PFN_Rel)(void *);
                DWORD caps[10] = { sizeof(caps) };
                CHECK(((PFN_DP1GetCaps)v[15])(dp, caps) == S_OK && caps[2] == 65479, "DP1 GetCaps");
                static const GUID k_IID_DP4A = { 0x0ab1c531, 0x4745, 0x11d1, { 0xa7,0xa1,0x00,0x00,0xf8,0x03,0xab,0xfc } };
                void *dp4a = NULL;
                CHECK(((PFN_QI)v[0])(dp, &k_IID_DP4A, &dp4a) == S_OK && dp4a != NULL, "DP1 QI->DP4A");
                if (dp4a) ((PFN_Rel)(*(void ***)dp4a)[2])(dp4a);
                ((PFN_Rel)v[2])(dp);
            }
        }
        if (dpla && dplw) {
            void *la = NULL, *lw = NULL;
            CHECK(dpla(NULL, &la, NULL, NULL, 0) == S_OK && la != NULL, "DirectPlayLobbyCreateA");
            CHECK(dplw(NULL, &lw, NULL, NULL, 0) == S_OK && lw != NULL, "DirectPlayLobbyCreateW");
            typedef ULONG (WINAPI *PFN_Rel)(void *);
            if (la) ((PFN_Rel)(*(void ***)la)[2])(la);
            if (lw) ((PFN_Rel)(*(void ***)lw)[2])(lw);
        }
    }
    if (h_dp) FreeLibrary(h_dp);
    if (h_dpx) FreeLibrary(h_dpx);

    /* dpnaddr.dll: IDirectPlay8Address full URL & component round-trip */
    HMODULE h_addr = LoadLibraryA("dpnaddr.dll");
    CHECK(h_addr != NULL, "LoadLibrary(dpnaddr.dll)");
    if (h_addr) {
        typedef HRESULT (WINAPI *PFN_DP8C)(const GUID *, void **, void *);
        PFN_DP8C ac = (PFN_DP8C)GetProcAddress(h_addr, "DirectPlay8AddressCreate");
        CHECK(ac != NULL, "dpnaddr!DirectPlay8AddressCreate");
        if (ac) {
            void *a1 = NULL, *a2 = NULL;
            CHECK(ac(&k_IID_IDirectPlay8Addr, &a1, NULL) == S_OK && a1 != NULL, "create addr1");
            CHECK(ac(&k_IID_IDirectPlay8Addr, &a2, NULL) == S_OK && a2 != NULL, "create addr2");
            if (a1 && a2) {
                void **v1 = *(void ***)a1, **v2 = *(void ***)a2;
                typedef HRESULT (WINAPI *PFN_SetSP)(void *, const GUID *);
                typedef HRESULT (WINAPI *PFN_GetSP)(void *, GUID *);
                typedef HRESULT (WINAPI *PFN_AddComp)(void *, const WCHAR *, const void *, DWORD, DWORD);
                typedef HRESULT (WINAPI *PFN_GetURLA)(void *, char *, DWORD *);
                typedef HRESULT (WINAPI *PFN_BuildURLA)(void *, char *);
                typedef HRESULT (WINAPI *PFN_IsEq)(void *, void *);
                typedef HRESULT (WINAPI *PFN_GetComp)(void *, const WCHAR *, void *, DWORD *, DWORD *);
                typedef ULONG   (WINAPI *PFN_Rel)(void *);

                CHECK(((PFN_SetSP)v1[13])(a1, &k_CLSID_DP8SP_TCPIP) == S_OK, "SetSP");
                const WCHAR host[] = L"127.0.0.1";
                DWORD port = 47624;
                CHECK(((PFN_AddComp)v1[18])(a1, L"hostname", host, sizeof(host), 1) == S_OK, "AddComponent hostname");
                CHECK(((PFN_AddComp)v1[18])(a1, L"port", &port, sizeof(port), 2) == S_OK, "AddComponent port");

                char url[256] = { 0 };
                DWORD ulen = sizeof(url);
                CHECK(((PFN_GetURLA)v1[10])(a1, url, &ulen) == S_OK, "GetURLA");
                CHECK(strncmp(url, "x-directplay:/", 14) == 0, "URL prefix: %s", url);

                CHECK(((PFN_BuildURLA)v2[4])(a2, url) == S_OK, "BuildFromURLA");
                CHECK(((PFN_IsEq)v1[7])(a1, a2) == (HRESULT)0x00158005, "IsEqual == DPNSUCCESS_EQUAL");
                void *bogus_v = NULL;
                CHECK(((PFN_IsEq)v1[7])(a1, &bogus_v) == E_INVALIDARG, "IsEqual rejects foreign object");

                GUID got_sp = { 0 };
                CHECK(((PFN_GetSP)v2[11])(a2, &got_sp) == S_OK && memcmp(&got_sp, &k_CLSID_DP8SP_TCPIP, sizeof(GUID)) == 0, "GetSP round-trip");
                DWORD got_port = 0, p_sz = sizeof(got_port), p_ty = 0;
                CHECK(((PFN_GetComp)v2[16])(a2, L"port", &got_port, &p_sz, &p_ty) == S_OK && got_port == 47624 && p_ty == 2,
                      "GetComponentByName port=%lu type=%lu", (unsigned long)got_port, (unsigned long)p_ty);

                ((PFN_Rel)v1[2])(a1);
                ((PFN_Rel)v2[2])(a2);
            }
        }
        FreeLibrary(h_addr);
    }

    /* dpnet.dll & dpnlobby.dll */
    HMODULE h_dpnet = LoadLibraryA("dpnet.dll");
    HMODULE h_dplob = LoadLibraryA("dpnlobby.dll");
    CHECK(h_dpnet && h_dplob, "LoadLibrary(dpnet/dpnlobby)");
    if (h_dpnet) {
        typedef HRESULT (WINAPI *PFN_DP8C)(const GUID *, void **, void *);
        PFN_DP8C c = (PFN_DP8C)GetProcAddress(h_dpnet, "DirectPlay8Create");
        void *peer = NULL;
        CHECK(c && c(&k_IID_IDirectPlay8Peer, &peer, NULL) == S_OK && peer != NULL, "DirectPlay8Create Peer");
        void *cross = NULL;
        CHECK(c && c(&k_IID_IDirectPlayVoiceCl, &cross, NULL) == E_INVALIDARG && cross == NULL, "DirectPlay8Create rejects cross-DLL Voice IID");
        if (peer) {
            void **vp = *(void ***)peer;
            typedef HRESULT (WINAPI *PFN_Init)(void *, void *, void *, DWORD);
            typedef HRESULT (WINAPI *PFN_EnumSP)(void *, const GUID *, const GUID *, void *, DWORD *, DWORD *, DWORD);
            typedef HRESULT (WINAPI *PFN_Close)(void *, DWORD);
            typedef ULONG   (WINAPI *PFN_Rel)(void *);
            CHECK(((PFN_Init)vp[3])(peer, NULL, (void *)dummy_dp8_handler, 0) == S_OK, "Peer::Initialize");
            BYTE spbuf[256] = { 0 };
            DWORD cb = sizeof(spbuf), n = 0;
            CHECK(((PFN_EnumSP)vp[4])(peer, NULL, NULL, spbuf, &cb, &n, 0) == S_OK && n == 1, "Peer::EnumServiceProviders n=%lu", (unsigned long)n);
            CHECK(((PFN_Close)vp[24])(peer, 0) == S_OK, "Peer::Close");
            CHECK(((PFN_Close)vp[24])(peer, 0) == (HRESULT)0x80158640, "Peer::Close uninit DPNERR_UNINITIALIZED");
            ((PFN_Rel)vp[2])(peer);
        }
        typedef HRESULT (WINAPI *PFN_GCO)(const GUID *, const GUID *, void **);
        PFN_GCO gco = (PFN_GCO)GetProcAddress(h_dpnet, "DllGetClassObject");
        if (gco) {
            GUID bad = { 0x11111111, 0x2222, 0x3333, { 4,5,6,7,8,9,10,11 } };
            GUID icf = { 1, 0, 0, { 0xc0,0,0,0,0,0,0,0x46 } };
            void *cf = NULL;
            CHECK(gco(&bad, &icf, &cf) == (HRESULT)0x80040111, "dpnet DllGetClassObject rejects unknown CLSID");
        }
    }
    if (h_dplob) {
        typedef HRESULT (WINAPI *PFN_DP8C)(const GUID *, void **, void *);
        PFN_DP8C c = (PFN_DP8C)GetProcAddress(h_dplob, "DirectPlay8LobbyCreate");
        void *la = NULL;
        CHECK(c && c(&k_IID_IDirectPlay8LobbyA, &la, NULL) == S_OK && la != NULL, "DirectPlay8LobbyCreate");
        if (la) { typedef ULONG (WINAPI *PFN_Rel)(void *); ((PFN_Rel)(*(void ***)la)[2])(la); }
    }
    if (h_dpnet) FreeLibrary(h_dpnet);
    if (h_dplob) FreeLibrary(h_dplob);

    /* dpnhpast.dll & dpnhupnp.dll */
    const char *nh_dlls[] = { "dpnhpast.dll", "dpnhupnp.dll" };
    for (int i = 0; i < 2; i++) {
        HMODULE hm = LoadLibraryA(nh_dlls[i]);
        CHECK(hm != NULL, "LoadLibrary(%s)", nh_dlls[i]);
        if (hm) {
            typedef HRESULT (WINAPI *PFN_NHC)(const GUID *, void **);
            PFN_NHC c = (PFN_NHC)GetProcAddress(hm, "DirectPlayNATHelpCreate");
            void *nh = NULL;
            CHECK(c && c(&k_IID_IDirectPlayNATHelp, &nh) == S_OK && nh != NULL, "%s Create", nh_dlls[i]);
            if (nh) {
                void **v = *(void ***)nh;
                typedef HRESULT (WINAPI *PFN_Init)(void *, DWORD);
                typedef HRESULT (WINAPI *PFN_Caps)(void *, void *, DWORD);
                typedef HRESULT (WINAPI *PFN_Reg)(void *, const void *, DWORD, DWORD, DWORD, DWORD_PTR *, DWORD);
                typedef HRESULT (WINAPI *PFN_Dereg)(void *, DWORD_PTR, DWORD);
                typedef ULONG   (WINAPI *PFN_Rel)(void *);
                CHECK(((PFN_Init)v[3])(nh, 0) == S_OK, "%s Init", nh_dlls[i]);
                DWORD caps[5] = { sizeof(caps), 0, 0, 0, 0 };
                CHECK(((PFN_Caps)v[5])(nh, caps, 0) == S_OK, "%s GetCaps", nh_dlls[i]);
                BYTE sa[16] = { 2, 0, 0x1F, 0x90, 127, 0, 0, 1 };
                DWORD_PTR reg_h = 0;
                CHECK(((PFN_Reg)v[6])(nh, sa, 16, 1, 60000, &reg_h, 0) == S_OK && reg_h != 0, "%s RegisterPorts", nh_dlls[i]);
                CHECK(((PFN_Dereg)v[8])(nh, reg_h, 0) == S_OK, "%s DeregisterPorts", nh_dlls[i]);
                ((PFN_Rel)v[2])(nh);
            }
            FreeLibrary(hm);
        }
    }

    /* dpvoice.dll */
    HMODULE h_dpv = LoadLibraryA("dpvoice.dll");
    CHECK(h_dpv != NULL, "LoadLibrary(dpvoice.dll)");
    if (h_dpv) {
        typedef HRESULT (WINAPI *PFN_VC)(const GUID *, void **, void *);
        PFN_VC vc = (PFN_VC)GetProcAddress(h_dpv, "DirectPlayVoiceCreate");
        void *cli = NULL, *tst = NULL, *cross = NULL;
        CHECK(vc && vc(&k_IID_IDirectPlayVoiceCl, &cli, NULL) == S_OK && cli != NULL, "DirectPlayVoiceCreate Client");
        CHECK(vc && vc(&k_IID_IDirectPlayVoiceTs, &tst, NULL) == S_OK && tst != NULL, "DirectPlayVoiceCreate Test");
        CHECK(vc && vc(&k_IID_IDirectPlay8Addr, &cross, NULL) == E_NOINTERFACE && cross == NULL, "DirectPlayVoiceCreate rejects cross-DLL DP8Address IID");
        if (cli) {
            void **v = *(void ***)cli;
            typedef HRESULT (WINAPI *PFN_Comp)(void *, void *, DWORD *, DWORD *, DWORD);
            typedef ULONG   (WINAPI *PFN_Rel)(void *);
            BYTE buf[512] = { 0 };
            DWORD sz = sizeof(buf), cnt = 0;
            CHECK(((PFN_Comp)v[10])(cli, buf, &sz, &cnt, 0) == S_OK && cnt == 3, "Voice GetCompressionTypes cnt=%lu", (unsigned long)cnt);
            ((PFN_Rel)v[2])(cli);
        }
        if (tst) {
            void **v = *(void ***)tst;
            typedef HRESULT (WINAPI *PFN_Chk)(void *, const GUID *, const GUID *, HWND, DWORD);
            typedef ULONG   (WINAPI *PFN_Rel)(void *);
            /* Win11 26100 (dpvoice:voice ok 1, commit 0e3d52f06): CheckAudioSetup returns DV_OK (0) */
            CHECK(((PFN_Chk)v[3])(tst, NULL, NULL, NULL, 0) == S_OK, "Voice CheckAudioSetup DV_OK");
            ((PFN_Rel)v[2])(tst);
        }
        FreeLibrary(h_dpv);
    }

    /* dpwsockx.dll!SPInit */
    HMODULE h_sp = LoadLibraryA("dpwsockx.dll");
    CHECK(h_sp != NULL, "LoadLibrary(dpwsockx.dll)");
    if (h_sp) {
        typedef HRESULT (WINAPI *PFN_SPInit)(void *);
        PFN_SPInit spi = (PFN_SPInit)GetProcAddress(h_sp, "SPInit");
        CHECK(spi != NULL, "dpwsockx!SPInit");
        if (spi) {
            struct { DWORD dwSize, dwVersion; void *fns[22]; } cbs;
            memset(&cbs, 0, sizeof(cbs));
            cbs.dwSize = sizeof(cbs);
            GUID g = k_DPSPGUID_TCPIP;
            struct {
                void *lpCB, *lpISP;
                WCHAR *lpszName;
                GUID *lpGuid;
                DWORD r1, r2, dwSPHeaderSize;
                void *lpAddress;
                DWORD dwAddressSize, dwSPVersion;
            } init = { &cbs, NULL, NULL, &g, 0, 0, 0, NULL, 0, 0 };
            CHECK(spi(&init) == S_OK, "dpwsockx!SPInit ok");
            CHECK(init.dwSPHeaderSize == 20, "dpwsockx dwSPHeaderSize=%lu", (unsigned long)init.dwSPHeaderSize);
            CHECK(cbs.fns[0] != NULL && cbs.fns[1] != NULL && cbs.fns[2] != NULL && cbs.fns[10] != NULL, "dpwsockx callbacks populated");
            if (cbs.fns[10]) {
                /* Invoke DPSP_SPCALLBACKS::GetCaps (fns[10]) with exact DPSP_GETCAPSDATA layout */
                typedef HRESULT (WINAPI *PFN_SPGetCaps)(void *);
                DWORD caps[10] = { sizeof(caps), 0 };
                struct { DWORD idPlayer; void *lpCaps; DWORD dwFlags; void *lpISP; } gcd = { 0, caps, 0, NULL };
                CHECK(((PFN_SPGetCaps)cbs.fns[10])(&gcd) == S_OK && caps[2] == 65479, "dpwsockx GetCaps callback ok");
            }

            GUID bad = { 1, 2, 3, { 4 } };
            init.lpGuid = &bad;
            CHECK(spi(&init) != S_OK, "dpwsockx rejects non-TCPIP GUID");
            CHECK(spi(NULL) == E_INVALIDARG, "dpwsockx NULL rejected");
        }
        FreeLibrary(h_sp);
    }
}

int main(void)
{
    test_acm_drivers();
    test_mappers_mci_dmusic();
    test_vfw_and_video();
    test_directplay();
    if (g_fail) {
        fprintf(stderr, "P1_CLOSURE_434 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("P1_CLOSURE_434 OK\n");
    return 0;
}
