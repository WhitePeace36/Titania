/*
 * Focused dual-arch regression test for Bug Hunt 84 Wave 1 Part 2 (w-h84-p0-dlk2):
 *   - H84-WSI-02 (P0): mfplay.cpp (MFPCreateMediaPlayer, MediaItem, MediaPlayer fault/OOM/ref-leak).
 *   - H84-WSI-03 & H84-WSI-05: mfengine.cpp (DllGetClassObject), mfplat.cpp (MFCreateWaveFormatExFromMFMediaType,
 *     MFCreateMediaBufferWrapper, MFInitMediaTypeFromWaveFormatEx), mf_ext.cpp (GetAMSubtypeFromD3DFormat,
 *     MFGetSupportedMimeTypes/Schemes), mf_dxva_ifaces/mf_video_classes/mfwriter fault-safe copies.
 *   - H84-WSI-08: dshow_classes.cpp parse_wave_header_mt WAVE_FORMAT_EXTENSIBLE SubFormat propagation.
 *   - H84-DLK-05/06/14: dshow_base/dshow_source/dshow_classes/dshow_render off-lock clock GetTime,
 *     Pause/Run/Stop/Seek unwind, fault-safe copies.
 *   - H84-DLK-07: msvfw32.cpp DrawDibBegin/DrawDibDraw/DrawDibEnd off op_mtx.
 *   - H84-DLK-11: quartz.cpp FilterGraph Render/RenderEx/RenderFile off lock_ (deterministic 2-thread proof).
 *   - H84-DLK-12: wmvcore.cpp SyncReader/MetadataEditor Open/OpenStream off-lock cleanup.
 *   - H84-DLK-10: mfsource.cpp Start & mftransform.cpp ProcessInput off-lock guest COM calls (2-thread proof).
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <vfw.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mfreadwrite.h>
#include <mfplay.h>
#include <mferror.h>
#include <dshow.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

DEFINE_GUID(T_GUID_NULL,                       0x00000000, 0x0000, 0x0000, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00);
DEFINE_GUID(T_CLSID_MFMediaEngineClassFactory, 0xb44392da, 0x499b, 0x446b, 0xa4, 0xcb, 0x00, 0x5f, 0xea, 0xd0, 0xe6, 0xd5);
DEFINE_GUID(T_CLSID_WAVEParser,                0xd51bd5a1, 0x7548, 0x11cf, 0xa5, 0x20, 0x00, 0x80, 0xc7, 0x7e, 0xf5, 0x8a);
DEFINE_GUID(T_CLSID_NullRenderer,              0xc1f400a4, 0x3f08, 0x11d3, 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37);
DEFINE_GUID(T_CLSID_AsyncReader,               0xe436ebb5, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_CLSID_CResizerDMO,               0x1ea1ea14, 0x48f4, 0x4054, 0xad, 0x1a, 0xe8, 0xae, 0xe1, 0x0a, 0xc8, 0x05);
DEFINE_GUID(T_CLSID_CColorConvertDMO,          0x98230571, 0x0087, 0x4204, 0xb0, 0x20, 0x32, 0x82, 0x53, 0x8e, 0x57, 0xd3);
DEFINE_GUID(T_CLSID_CMSH264DecoderMFT,         0x62ce7e72, 0x4c71, 0x4d20, 0xb1, 0x5d, 0x45, 0x28, 0x31, 0xa8, 0x7d, 0x9d);
DEFINE_GUID(T_MEDIASUBTYPE_PCM,                0x00000001, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(T_MEDIASUBTYPE_IEEE_FLOAT,         0x00000003, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(T_IID_IWMSyncReader,               0x9397f121, 0x7705, 0x4dc9, 0xb0, 0x49, 0x98, 0xb6, 0x98, 0x18, 0x84, 0x14);
DEFINE_GUID(T_IID_IWMMetadataEditor,           0x96406bd9, 0x2b2b, 0x11d3, 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff);

static size_t build_pcm_wav(unsigned char *buf, size_t cap, uint16_t ch, uint32_t rate, uint16_t bits, uint32_t frames)
{
    uint16_t align = ch * (bits / 8);
    uint32_t data_sz = frames * align;
    uint32_t total = 44 + data_sz;
    if (cap < total) return 0;
    memset(buf, 0, total);
    memcpy(buf + 0, "RIFF", 4);
    uint32_t riff_sz = total - 8;
    memcpy(buf + 4, &riff_sz, 4);
    memcpy(buf + 8, "WAVEfmt ", 8);
    uint32_t fmt_sz = 16, avg = rate * align;
    uint16_t tag = 1;
    memcpy(buf + 16, &fmt_sz, 4);
    memcpy(buf + 20, &tag, 2);
    memcpy(buf + 22, &ch, 2);
    memcpy(buf + 24, &rate, 4);
    memcpy(buf + 28, &avg, 4);
    memcpy(buf + 32, &align, 2);
    memcpy(buf + 34, &bits, 2);
    memcpy(buf + 36, "data", 4);
    memcpy(buf + 40, &data_sz, 4);
    for (uint32_t i = 0; i < data_sz; i++) buf[44 + i] = (unsigned char)((i * 7 + 3) & 0xFF);
    return total;
}

/* Build a WAVE_FORMAT_EXTENSIBLE (tag 0xFFFE, fmt_sz=40, cbSize=22) WAV file. */
static size_t build_extensible_wav(unsigned char *buf, size_t cap, uint16_t ch, uint32_t rate,
                                   uint16_t bits, const GUID *subformat, uint32_t frames)
{
    uint16_t align = ch * (bits / 8);
    uint32_t data_sz = frames * align;
    uint32_t total = 12 + 8 + 40 + 8 + data_sz;
    if (cap < total) return 0;
    memset(buf, 0, total);
    memcpy(buf + 0, "RIFF", 4);
    uint32_t riff_sz = total - 8;
    memcpy(buf + 4, &riff_sz, 4);
    memcpy(buf + 8, "WAVEfmt ", 8);
    uint32_t fmt_sz = 40, avg = rate * align, chan_mask = (ch == 2) ? 3u : 1u;
    uint16_t tag = 0xFFFEu, cb_size = 22, valid_bits = bits;
    memcpy(buf + 16, &fmt_sz, 4);
    memcpy(buf + 20, &tag, 2);
    memcpy(buf + 22, &ch, 2);
    memcpy(buf + 24, &rate, 4);
    memcpy(buf + 28, &avg, 4);
    memcpy(buf + 32, &align, 2);
    memcpy(buf + 34, &bits, 2);
    memcpy(buf + 36, &cb_size, 2);
    memcpy(buf + 38, &valid_bits, 2);
    memcpy(buf + 40, &chan_mask, 4);
    memcpy(buf + 44, subformat, 16);
    memcpy(buf + 60, "data", 4);
    memcpy(buf + 64, &data_sz, 4);
    return total;
}

static BOOL write_temp_file(const WCHAR *path, const void *data, size_t len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, data, (DWORD)len, &wr, NULL) && wr == (DWORD)len;
    CloseHandle(h);
    return ok;
}

static ULONG get_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

/* ================================================================ 1. H84-WSI-02: mfplay.cpp */
static void test_h84_wsi02_mfplay(const WCHAR *wav_path)
{
    HMODULE hmfp = LoadLibraryA("mfplay.dll");
    CHECK(hmfp != NULL, "LoadLibrary(mfplay.dll) failed");
    if (!hmfp) return;

    typedef HRESULT (WINAPI *mfp_create_t)(LPCWSTR, BOOL, DWORD, IMFPMediaPlayerCallback *, HWND, IMFPMediaPlayer **);
    mfp_create_t pCreate = (mfp_create_t)(void *)GetProcAddress(hmfp, "MFPCreateMediaPlayer");
    CHECK(pCreate != NULL, "MFPCreateMediaPlayer missing");
    if (!pCreate) { FreeLibrary(hmfp); return; }

    /* Fault-safe bad ppMediaPlayer and unreadable pwszURL */
    IMFPMediaPlayer *pl = (IMFPMediaPlayer *)(uintptr_t)0x1234;
    HRESULT hr = pCreate(wav_path, FALSE, 0, NULL, NULL, (IMFPMediaPlayer **)g_ro_page);
    CHECK(hr == E_POINTER, "MFPCreateMediaPlayer(ro_out) hr=0x%08lx", (unsigned long)hr);
    hr = pCreate((LPCWSTR)g_na_page, FALSE, 0, NULL, NULL, &pl);
    CHECK(hr == E_POINTER && pl == NULL, "MFPCreateMediaPlayer(na_url) hr=0x%08lx pl=%p", (unsigned long)hr, (void *)pl);

    /* Create player and media item, verify fault-safe out writes and ZERO ref leaks on RO fault */
    pl = NULL;
    hr = pCreate(wav_path, FALSE, 0, NULL, NULL, &pl);
    CHECK(SUCCEEDED(hr) && pl != NULL, "MFPCreateMediaPlayer(valid) hr=0x%08lx", (unsigned long)hr);
    if (!pl) { FreeLibrary(hmfp); return; }

    IMFPMediaItem *item = NULL;
    hr = IMFPMediaPlayer_CreateMediaItemFromURL(pl, wav_path, TRUE, 0, &item);
    CHECK(SUCCEEDED(hr) && item != NULL, "CreateMediaItemFromURL hr=0x%08lx", (unsigned long)hr);
    if (item) {
        hr = IMFPMediaPlayer_SetMediaItem(pl, item);
        CHECK(SUCCEEDED(hr), "SetMediaItem hr=0x%08lx", (unsigned long)hr);

        /* Wait until asynchronous C_SET_ITEM completes so current_item_ is live for GetMediaItem/GetVideoSourceRect */
        for (int tries = 0; tries < 200; tries++) {
            IMFPMediaItem *cur = NULL;
            if (SUCCEEDED(IMFPMediaPlayer_GetMediaItem(pl, &cur)) && cur) {
                IMFPMediaItem_Release(cur);
                break;
            }
            Sleep(5);
        }

        /* MediaPlayer::GetMediaItem(ro_out) must fail E_POINTER without leaking an item ref */
        ULONG item_rc0 = get_refcount((IUnknown *)item);
        hr = IMFPMediaPlayer_GetMediaItem(pl, (IMFPMediaItem **)g_ro_page);
        CHECK(hr == E_POINTER, "GetMediaItem(ro_out) hr=0x%08lx", (unsigned long)hr);
        ULONG item_rc1 = get_refcount((IUnknown *)item);
        CHECK(item_rc1 == item_rc0, "GetMediaItem(ro_out) leaked ref: %lu -> %lu",
              (unsigned long)item_rc0, (unsigned long)item_rc1);

        /* MediaItem::GetMediaPlayer(ro_out) must fail E_POINTER without leaking a player ref */
        ULONG pl_rc0 = get_refcount((IUnknown *)pl);
        hr = IMFPMediaItem_GetMediaPlayer(item, (IMFPMediaPlayer **)g_ro_page);
        CHECK(hr == E_POINTER, "GetMediaPlayer(ro_out) hr=0x%08lx", (unsigned long)hr);
        ULONG pl_rc1 = get_refcount((IUnknown *)pl);
        CHECK(pl_rc1 == pl_rc0, "GetMediaPlayer(ro_out) leaked ref: %lu -> %lu",
              (unsigned long)pl_rc0, (unsigned long)pl_rc1);

        /* MediaItem::GetURL fault-safe + valid roundtrip */
        hr = IMFPMediaItem_GetURL(item, (LPWSTR *)g_ro_page);
        CHECK(hr == E_POINTER, "GetURL(ro_out) hr=0x%08lx", (unsigned long)hr);
        LPWSTR got_url = NULL;
        hr = IMFPMediaItem_GetURL(item, &got_url);
        CHECK(SUCCEEDED(hr) && got_url && lstrcmpW(got_url, wav_path) == 0,
              "GetURL(valid) hr=0x%08lx", (unsigned long)hr);
        if (got_url) CoTaskMemFree(got_url);

        /* MediaItem getters with RO/NA pages */
        PROPVARIANT pv;
        PropVariantInit(&pv);
        hr = IMFPMediaItem_GetDuration(item, &T_GUID_NULL, (PROPVARIANT *)g_ro_page);
        CHECK(hr == E_POINTER, "GetDuration(ro_out) hr=0x%08lx", (unsigned long)hr);
        hr = IMFPMediaItem_GetDuration(item, (const GUID *)g_na_page, &pv);
        CHECK(hr == E_POINTER, "GetDuration(na_guid) hr=0x%08lx", (unsigned long)hr);
        hr = IMFPMediaItem_GetDuration(item, &T_GUID_NULL, &pv);
        CHECK(SUCCEEDED(hr), "GetDuration(valid) hr=0x%08lx", (unsigned long)hr);
        PropVariantClear(&pv);

        hr = IMFPMediaItem_GetCharacteristics(item, (MFP_MEDIAITEM_CHARACTERISTICS *)g_ro_page);
        CHECK(hr == E_POINTER, "GetCharacteristics(ro_out) hr=0x%08lx", (unsigned long)hr);
        hr = IMFPMediaItem_GetNumberOfStreams(item, (DWORD *)g_ro_page);
        CHECK(hr == E_POINTER, "GetNumberOfStreams(ro_out) hr=0x%08lx", (unsigned long)hr);
        hr = IMFPMediaItem_HasVideo(item, (BOOL *)g_ro_page, NULL);
        CHECK(hr == E_POINTER, "HasVideo(ro_out) hr=0x%08lx", (unsigned long)hr);
        hr = IMFPMediaItem_IsProtected(item, (BOOL *)g_ro_page);
        CHECK(hr == E_POINTER, "IsProtected(ro_out) hr=0x%08lx", (unsigned long)hr);
        hr = IMFPMediaItem_GetStartStopPosition(item, (GUID *)g_ro_page, NULL, NULL, NULL);
        CHECK(hr == E_POINTER, "GetStartStopPosition(ro_out) hr=0x%08lx", (unsigned long)hr);
        hr = IMFPMediaItem_SetStartStopPosition(item, (const GUID *)g_na_page, &pv, NULL, NULL);
        CHECK(hr == E_POINTER, "SetStartStopPosition(na_guid) hr=0x%08lx", (unsigned long)hr);

        IMFPMediaItem_Release(item);
    }

    /* MediaPlayer getters & SetPosition/GetPosition/GetDuration with RO/NA pages + valid calls */
    CHECK(IMFPMediaPlayer_GetVolume(pl, (float *)g_ro_page) == E_POINTER, "GetVolume(ro)");
    CHECK(IMFPMediaPlayer_GetBalance(pl, (float *)g_ro_page) == E_POINTER, "GetBalance(ro)");
    CHECK(IMFPMediaPlayer_GetMute(pl, (BOOL *)g_ro_page) == E_POINTER, "GetMute(ro)");
    CHECK(IMFPMediaPlayer_GetVideoSourceRect(pl, (MFVideoNormalizedRect *)g_ro_page) == E_POINTER, "GetVideoSourceRect(ro)");
    {
        PROPVARIANT pv;
        PropVariantInit(&pv);
        CHECK(IMFPMediaPlayer_SetPosition(pl, (const GUID *)g_na_page, &pv) == E_POINTER, "SetPosition(na_guid)");
        CHECK(IMFPMediaPlayer_SetPosition(pl, &T_GUID_NULL, (const PROPVARIANT *)g_na_page) == E_POINTER, "SetPosition(na_pv)");
        CHECK(IMFPMediaPlayer_GetPosition(pl, (const GUID *)g_na_page, &pv) == E_POINTER, "GetPosition(na_guid)");
        CHECK(IMFPMediaPlayer_GetPosition(pl, &T_GUID_NULL, (PROPVARIANT *)g_ro_page) == E_POINTER, "GetPosition(ro_pv)");
        CHECK(IMFPMediaPlayer_GetDuration(pl, (const GUID *)g_na_page, &pv) == E_POINTER, "Player::GetDuration(na_guid)");
        CHECK(IMFPMediaPlayer_GetDuration(pl, &T_GUID_NULL, (PROPVARIANT *)g_ro_page) == E_POINTER, "Player::GetDuration(ro_pv)");
        CHECK(SUCCEEDED(IMFPMediaPlayer_GetPosition(pl, &T_GUID_NULL, &pv)) && pv.vt == VT_I8, "GetPosition(valid)");
        PropVariantClear(&pv);
        CHECK(SUCCEEDED(IMFPMediaPlayer_GetDuration(pl, &T_GUID_NULL, &pv)) && pv.vt == VT_I8, "Player::GetDuration(valid)");
        PropVariantClear(&pv);
    }
    float vol = -1.0f, bal = -2.0f;
    BOOL mute = TRUE;
    CHECK(SUCCEEDED(IMFPMediaPlayer_GetVolume(pl, &vol)) && vol >= 0.0f && vol <= 1.0f, "GetVolume(valid)");
    CHECK(SUCCEEDED(IMFPMediaPlayer_GetBalance(pl, &bal)) && bal >= -1.0f && bal <= 1.0f, "GetBalance(valid)");
    CHECK(SUCCEEDED(IMFPMediaPlayer_GetMute(pl, &mute)), "GetMute(valid)");

    IMFPMediaPlayer_Shutdown(pl);
    IMFPMediaPlayer_Release(pl);
    FreeLibrary(hmfp);
}

/* ================================================================ 2. H84-WSI-03/05: mfengine/mfplat/mf_ext */
static void test_h84_wsi03_05_mf(void)
{
    /* mfmediaengine.dll!DllGetClassObject */
    HMODULE hme = LoadLibraryA("mfmediaengine.dll");
    CHECK(hme != NULL, "LoadLibrary(mfmediaengine.dll) failed");
    if (hme) {
        typedef HRESULT (WINAPI *gco_t)(REFCLSID, REFIID, void **);
        gco_t pGco = (gco_t)(void *)GetProcAddress(hme, "DllGetClassObject");
        CHECK(pGco != NULL, "mfmediaengine DllGetClassObject missing");
        if (pGco) {
            void *obj = (void *)(uintptr_t)0x5678;
            HRESULT hr = pGco(&T_CLSID_MFMediaEngineClassFactory, &IID_IClassFactory, (void **)g_ro_page);
            CHECK(hr == E_POINTER, "mfme DllGetClassObject(ro_out) hr=0x%08lx", (unsigned long)hr);
            hr = pGco((REFCLSID)g_na_page, &IID_IClassFactory, &obj);
            CHECK(hr == E_POINTER && obj == NULL, "mfme DllGetClassObject(na_clsid) hr=0x%08lx obj=%p",
                  (unsigned long)hr, obj);
            hr = pGco(&T_CLSID_MFMediaEngineClassFactory, &IID_IClassFactory, &obj);
            CHECK(SUCCEEDED(hr) && obj != NULL, "mfme DllGetClassObject(valid) hr=0x%08lx", (unsigned long)hr);
            if (obj) IUnknown_Release((IUnknown *)obj);
        }
        FreeLibrary(hme);
    }

    /* mfplat.dll: MFCreateWaveFormatExFromMFMediaType, MFCreateMediaBufferWrapper, MFInitMediaTypeFromWaveFormatEx */
    IMFMediaType *mt = NULL;
    HRESULT hr = MFCreateMediaType(&mt);
    CHECK(SUCCEEDED(hr) && mt != NULL, "MFCreateMediaType hr=0x%08lx", (unsigned long)hr);
    if (mt) {
        hr = MFInitMediaTypeFromWaveFormatEx(mt, (const WAVEFORMATEX *)g_na_page, sizeof(WAVEFORMATEX));
        CHECK(FAILED(hr), "MFInitMediaTypeFromWaveFormatEx(na) hr=0x%08lx", (unsigned long)hr);

        WAVEFORMATEX wf;
        memset(&wf, 0, sizeof wf);
        wf.wFormatTag = WAVE_FORMAT_PCM;
        wf.nChannels = 2;
        wf.nSamplesPerSec = 44100;
        wf.wBitsPerSample = 16;
        wf.nBlockAlign = 4;
        wf.nAvgBytesPerSec = 44100 * 4;
        hr = MFInitMediaTypeFromWaveFormatEx(mt, &wf, sizeof wf);
        CHECK(SUCCEEDED(hr), "MFInitMediaTypeFromWaveFormatEx(valid) hr=0x%08lx", (unsigned long)hr);

        WAVEFORMATEX *out_wf = NULL;
        UINT32 out_sz = 0;
        hr = MFCreateWaveFormatExFromMFMediaType(mt, (WAVEFORMATEX **)g_ro_page, &out_sz, 0);
        CHECK(hr == E_POINTER, "MFCreateWaveFormatExFromMFMediaType(ro_wf) hr=0x%08lx", (unsigned long)hr);
        hr = MFCreateWaveFormatExFromMFMediaType(mt, &out_wf, (UINT32 *)g_ro_page, 0);
        CHECK(hr == E_POINTER && out_wf == NULL, "MFCreateWaveFormatExFromMFMediaType(ro_sz) hr=0x%08lx", (unsigned long)hr);
        hr = MFCreateWaveFormatExFromMFMediaType(mt, &out_wf, &out_sz, 0);
        CHECK(SUCCEEDED(hr) && out_wf != NULL && out_sz >= sizeof(WAVEFORMATEX),
              "MFCreateWaveFormatExFromMFMediaType(valid) hr=0x%08lx sz=%u", (unsigned long)hr, out_sz);
        if (out_wf) CoTaskMemFree(out_wf);
        IMFMediaType_Release(mt);
    }

    IMFMediaBuffer *mb = NULL;
    hr = MFCreateMemoryBuffer(256, &mb);
    CHECK(SUCCEEDED(hr) && mb != NULL, "MFCreateMemoryBuffer hr=0x%08lx", (unsigned long)hr);
    if (mb) {
        IMFMediaBuffer_SetCurrentLength(mb, 64);
        ULONG mb_rc0 = get_refcount((IUnknown *)mb);
        hr = MFCreateMediaBufferWrapper(mb, 0, 32, (IMFMediaBuffer **)g_ro_page);
        CHECK(hr == E_POINTER, "MFCreateMediaBufferWrapper(ro_out) hr=0x%08lx", (unsigned long)hr);
        ULONG mb_rc1 = get_refcount((IUnknown *)mb);
        CHECK(mb_rc1 == mb_rc0, "MFCreateMediaBufferWrapper(ro_out) leaked inner ref: %lu -> %lu",
              (unsigned long)mb_rc0, (unsigned long)mb_rc1);

        IMFMediaBuffer *wrap = NULL;
        hr = MFCreateMediaBufferWrapper(mb, 0, 32, &wrap);
        CHECK(SUCCEEDED(hr) && wrap != NULL, "MFCreateMediaBufferWrapper(valid) hr=0x%08lx", (unsigned long)hr);
        if (wrap) IMFMediaBuffer_Release(wrap);
        IMFMediaBuffer_Release(mb);
    }

    /* mfplat / mf_ext: GetAMSubtypeFromD3DFormat, MFGetSupportedMimeTypes, MFGetSupportedSchemes */
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    if (hmf) {
        typedef HRESULT (WINAPI *am_d3d_t)(DWORD, GUID *);
        typedef HRESULT (WINAPI *supp_t)(PROPVARIANT *);
        am_d3d_t pAmD3d = (am_d3d_t)(void *)GetProcAddress(hmf, "GetAMSubtypeFromD3DFormat");
        if (pAmD3d) {
            GUID sub;
            hr = pAmD3d(21 /* D3DFMT_A8R8G8B8 */, (GUID *)g_ro_page);
            CHECK(FAILED(hr), "GetAMSubtypeFromD3DFormat(ro) hr=0x%08lx", (unsigned long)hr);
            hr = pAmD3d(21, &sub);
            CHECK(SUCCEEDED(hr), "GetAMSubtypeFromD3DFormat(valid) hr=0x%08lx", (unsigned long)hr);
        }
        typedef HRESULT (WINAPI *mk_vmt_t)(const void *, IMFMediaType **);
        typedef HRESULT (WINAPI *mk_amt_t)(const WAVEFORMATEX *, IMFMediaType **);
        typedef HRESULT (WINAPI *sock_t)(LPCWSTR, void *, DWORD *);
        mk_vmt_t pMkVmt = (mk_vmt_t)(void *)GetProcAddress(hmf, "MFCreateVideoMediaType");
        mk_amt_t pMkAmt = (mk_amt_t)(void *)GetProcAddress(hmf, "MFCreateAudioMediaType");
        sock_t   pSock  = (sock_t)(void *)GetProcAddress(hmf, "MFGetSockaddrFromNumericName");
        if (pMkVmt) CHECK(pMkVmt(NULL, (IMFMediaType **)g_ro_page) == E_INVALIDARG, "MFCreateVideoMediaType(NULL, ro)");
        if (pMkAmt) {
            WAVEFORMATEX wf2;
            memset(&wf2, 0, sizeof wf2);
            wf2.wFormatTag = WAVE_FORMAT_PCM; wf2.nChannels = 1; wf2.nSamplesPerSec = 8000;
            wf2.wBitsPerSample = 16; wf2.nBlockAlign = 2; wf2.nAvgBytesPerSec = 16000;
            CHECK(pMkAmt(&wf2, (IMFMediaType **)g_ro_page) == E_INVALIDARG, "MFCreateAudioMediaType(ro)");
        }
        if (pSock) {
            BYTE sbuf[64];
            CHECK(pSock(L"127.0.0.1", sbuf, (DWORD *)g_ro_page) == E_INVALIDARG, "MFGetSockaddrFromNumericName(ro_cb)");
        }
        FreeLibrary(hmf);
    }
    HMODULE hmf_dll = LoadLibraryA("mf.dll");
    if (hmf_dll) {
        typedef HRESULT (WINAPI *supp_t)(PROPVARIANT *);
        supp_t pMime = (supp_t)(void *)GetProcAddress(hmf_dll, "MFGetSupportedMimeTypes");
        supp_t pSch  = (supp_t)(void *)GetProcAddress(hmf_dll, "MFGetSupportedSchemes");
        if (pMime) CHECK(pMime((PROPVARIANT *)g_ro_page) == E_POINTER, "MFGetSupportedMimeTypes(ro)");
        if (pSch)  CHECK(pSch((PROPVARIANT *)g_ro_page) == E_POINTER, "MFGetSupportedSchemes(ro)");
        FreeLibrary(hmf_dll);
    }
}

/* ================================================================ 3. H84-WSI-08 + H84-DLK-05/06: DirectShow */
typedef struct {
    IReferenceClock iface;
    LONG ref;
    IBaseFilter *reenter_filter;
    HANDLE ev_in_gettime;
    HANDLE ev_thread_done;
    HRESULT thread_hr;
    LONG calls;
} ReentrantClock;

static DWORD WINAPI clock_reenter_worker(LPVOID arg)
{
    ReentrantClock *c = (ReentrantClock *)arg;
    if (WaitForSingleObject(c->ev_in_gettime, 2000) == WAIT_OBJECT_0) {
        FILTER_STATE st = State_Stopped;
        c->thread_hr = IBaseFilter_GetState(c->reenter_filter, 0, &st);
    } else {
        c->thread_hr = E_ABORT;
    }
    SetEvent(c->ev_thread_done);
    return 0;
}

static HRESULT WINAPI rclk_qi(IReferenceClock *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IReferenceClock)) {
        *o = s; InterlockedIncrement(&((ReentrantClock *)s)->ref); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rclk_addref(IReferenceClock *s) { return (ULONG)InterlockedIncrement(&((ReentrantClock *)s)->ref); }
static ULONG WINAPI rclk_release(IReferenceClock *s) { return (ULONG)InterlockedDecrement(&((ReentrantClock *)s)->ref); }
static HRESULT WINAPI rclk_gettime(IReferenceClock *s, REFERENCE_TIME *pt)
{
    ReentrantClock *c = (ReentrantClock *)s;
    if (InterlockedIncrement(&c->calls) == 1 && c->ev_in_gettime) {
        SetEvent(c->ev_in_gettime);
        WaitForSingleObject(c->ev_thread_done, 2000);
    }
    if (pt) *pt = (REFERENCE_TIME)GetTickCount() * 10000LL;
    return S_OK;
}
static HRESULT WINAPI rclk_advtime(IReferenceClock *s, REFERENCE_TIME bt, REFERENCE_TIME st, HEVENT ev, DWORD_PTR *ck)
{
    (void)s; (void)bt; (void)st;
    if (ev) SetEvent((HANDLE)ev);
    if (ck) *ck = 1;
    return S_OK;
}
static HRESULT WINAPI rclk_advper(IReferenceClock *s, REFERENCE_TIME st, REFERENCE_TIME pt, HSEMAPHORE sem, DWORD_PTR *ck)
{
    (void)s; (void)st; (void)pt; (void)sem;
    if (ck) *ck = 2;
    return S_OK;
}
static HRESULT WINAPI rclk_unadv(IReferenceClock *s, DWORD_PTR ck) { (void)s; (void)ck; return S_OK; }
static IReferenceClockVtbl g_rclk_vtbl = {
    rclk_qi, rclk_addref, rclk_release, rclk_gettime, rclk_advtime, rclk_advper, rclk_unadv
};

static IPin *find_first_pin(IBaseFilter *f, PIN_DIRECTION want)
{
    IEnumPins *ep = NULL;
    if (FAILED(IBaseFilter_EnumPins(f, &ep)) || !ep) return NULL;
    IPin *p = NULL, *res = NULL;
    while (IEnumPins_Next(ep, 1, &p, NULL) == S_OK && p) {
        PIN_DIRECTION dir = PINDIR_INPUT;
        if (SUCCEEDED(IPin_QueryDirection(p, &dir)) && dir == want) { res = p; break; }
        IPin_Release(p);
    }
    IEnumPins_Release(ep);
    return res;
}

static void check_extensible_wav_subtype(const WCHAR *path, const GUID *expect_sub, const char *label)
{
    IFilterGraph2 *fg = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph2, (void **)&fg);
    CHECK(SUCCEEDED(hr) && fg != NULL, "%s: CoCreateInstance(FilterGraph) hr=0x%08lx", label, (unsigned long)hr);
    if (!fg) return;

    IBaseFilter *src = NULL, *wp = NULL;
    hr = CoCreateInstance(&T_CLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&src);
    CHECK(SUCCEEDED(hr) && src != NULL, "%s: AsyncReader hr=0x%08lx", label, (unsigned long)hr);
    hr = CoCreateInstance(&T_CLSID_WAVEParser, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&wp);
    CHECK(SUCCEEDED(hr) && wp != NULL, "%s: WAVEParser hr=0x%08lx", label, (unsigned long)hr);

    if (src && wp) {
        IFileSourceFilter *fs = NULL;
        hr = IBaseFilter_QueryInterface(src, &IID_IFileSourceFilter, (void **)&fs);
        CHECK(SUCCEEDED(hr) && fs != NULL, "%s: QI IFileSourceFilter", label);
        if (fs) {
            hr = IFileSourceFilter_Load(fs, path, NULL);
            CHECK(SUCCEEDED(hr), "%s: Load hr=0x%08lx", label, (unsigned long)hr);
            IFileSourceFilter_Release(fs);
        }
        IFilterGraph2_AddFilter(fg, src, L"src");
        IFilterGraph2_AddFilter(fg, wp, L"wp");
        IPin *so = find_first_pin(src, PINDIR_OUTPUT);
        IPin *wi = find_first_pin(wp, PINDIR_INPUT);
        CHECK(so && wi, "%s: pins missing", label);
        if (so && wi) {
            hr = IFilterGraph2_ConnectDirect(fg, so, wi, NULL);
            CHECK(SUCCEEDED(hr), "%s: ConnectDirect hr=0x%08lx", label, (unsigned long)hr);
            IPin *wo = find_first_pin(wp, PINDIR_OUTPUT);
            CHECK(wo != NULL, "%s: WAVEParser output pin missing", label);
            if (wo) {
                IEnumMediaTypes *em = NULL;
                hr = IPin_EnumMediaTypes(wo, &em);
                CHECK(SUCCEEDED(hr) && em != NULL, "%s: EnumMediaTypes hr=0x%08lx", label, (unsigned long)hr);
                if (em) {
                    AM_MEDIA_TYPE *mt = NULL;
                    hr = IEnumMediaTypes_Next(em, 1, &mt, NULL);
                    CHECK(hr == S_OK && mt != NULL, "%s: Next media type hr=0x%08lx", label, (unsigned long)hr);
                    if (mt) {
                        CHECK(IsEqualGUID(&mt->subtype, expect_sub),
                              "%s: subtype Data1=0x%08lx (expected 0x%08lx, NOT 0x0000FFFE)",
                              label, (unsigned long)mt->subtype.Data1, (unsigned long)expect_sub->Data1);
                        if (mt->pbFormat) CoTaskMemFree(mt->pbFormat);
                        if (mt->pUnk) IUnknown_Release(mt->pUnk);
                        CoTaskMemFree(mt);
                    }
                    IEnumMediaTypes_Release(em);
                }
                IPin_Release(wo);
            }
        }
        if (so) IPin_Release(so);
        if (wi) IPin_Release(wi);
    }
    if (wp) IBaseFilter_Release(wp);
    if (src) IBaseFilter_Release(src);
    IFilterGraph2_Release(fg);
}

static void test_h84_dshow(const WCHAR *pcm_wav, const WCHAR *ext_pcm_wav, const WCHAR *ext_flt_wav)
{
    /* H84-WSI-08: WAVE_FORMAT_EXTENSIBLE SubFormat */
    check_extensible_wav_subtype(ext_pcm_wav, &T_MEDIASUBTYPE_PCM, "WAVE_EXT_PCM");
    check_extensible_wav_subtype(ext_flt_wav, &T_MEDIASUBTYPE_IEEE_FLOAT, "WAVE_EXT_FLOAT");

    /* H84-DLK-05 & H84-DLK-06: Splitter + NullRenderer with re-entrant IReferenceClock + Seeking */
    IFilterGraph2 *fg = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph2, (void **)&fg);
    CHECK(SUCCEEDED(hr) && fg != NULL, "FilterGraph hr=0x%08lx", (unsigned long)hr);
    if (!fg) return;

    IBaseFilter *src = NULL, *wp = NULL, *nr = NULL;
    CoCreateInstance(&T_CLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&src);
    CoCreateInstance(&T_CLSID_WAVEParser, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&wp);
    CoCreateInstance(&T_CLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&nr);
    CHECK(src && wp && nr, "Create filters failed");

    if (src && wp && nr) {
        IFileSourceFilter *fs = NULL;
        if (SUCCEEDED(IBaseFilter_QueryInterface(src, &IID_IFileSourceFilter, (void **)&fs)) && fs) {
            CHECK(SUCCEEDED(IFileSourceFilter_Load(fs, pcm_wav, NULL)), "Load pcm wav");
            IFileSourceFilter_Release(fs);
        }
        IFilterGraph2_AddFilter(fg, src, L"src");
        IFilterGraph2_AddFilter(fg, wp, L"wp");
        IFilterGraph2_AddFilter(fg, nr, L"nr");
        IPin *so = find_first_pin(src, PINDIR_OUTPUT);
        IPin *wi = find_first_pin(wp, PINDIR_INPUT);
        if (so && wi) CHECK(SUCCEEDED(IFilterGraph2_ConnectDirect(fg, so, wi, NULL)), "connect src->wp");
        if (so) IPin_Release(so);
        if (wi) IPin_Release(wi);

        IPin *wo = find_first_pin(wp, PINDIR_OUTPUT);
        IPin *ni = find_first_pin(nr, PINDIR_INPUT);
        if (wo && ni) CHECK(SUCCEEDED(IFilterGraph2_ConnectDirect(fg, wo, ni, NULL)), "connect wp->nr");

        /* Install re-entrant clock on NullRenderer: when Renderer::wait_until/receive calls
         * iclk->GetTime(), a second thread calls nr->GetState() — MUST NOT deadlock! */
        ReentrantClock clk;
        memset(&clk, 0, sizeof clk);
        clk.iface.lpVtbl = &g_rclk_vtbl;
        clk.ref = 1;
        clk.reenter_filter = nr;
        clk.ev_in_gettime = CreateEventW(NULL, TRUE, FALSE, NULL);
        clk.ev_thread_done = CreateEventW(NULL, TRUE, FALSE, NULL);
        clk.thread_hr = E_FAIL;

        IBaseFilter_SetSyncSource(nr, &clk.iface);
        HANDLE th = CreateThread(NULL, 0, clock_reenter_worker, &clk, 0, NULL);

        IMediaControl *mc = NULL;
        IMediaSeeking *ms = NULL;
        IFilterGraph2_QueryInterface(fg, &IID_IMediaControl, (void **)&mc);
        if (wo) IPin_QueryInterface(wo, &IID_IMediaSeeking, (void **)&ms);

        if (mc) {
            CHECK(SUCCEEDED(IMediaControl_Pause(mc)), "MC Pause");
            CHECK(SUCCEEDED(IMediaControl_Run(mc)), "MC Run");
            WaitForSingleObject(th, 2500);
            if (clk.calls > 0) {
                CHECK(SUCCEEDED(clk.thread_hr), "Renderer GetState during iclk->GetTime deadlocked/failed hr=0x%08lx",
                      (unsigned long)clk.thread_hr);
            }
            if (ms) {
                /* H84-WSI-05: SetPositions fault-safe peek/poke */
                hr = IMediaSeeking_SetPositions(ms, (LONGLONG *)g_ro_page,
                                                AM_SEEKING_AbsolutePositioning | AM_SEEKING_ReturnTime,
                                                NULL, AM_SEEKING_NoPositioning);
                CHECK(hr == E_POINTER, "SetPositions(ro_cur) hr=0x%08lx", (unsigned long)hr);
                LONGLONG pos = 0;
                hr = IMediaSeeking_SetPositions(ms, &pos, AM_SEEKING_AbsolutePositioning | AM_SEEKING_ReturnTime,
                                                NULL, AM_SEEKING_NoPositioning);
                CHECK(SUCCEEDED(hr), "SetPositions(valid) hr=0x%08lx", (unsigned long)hr);
            }
            CHECK(SUCCEEDED(IMediaControl_Stop(mc)), "MC Stop");
            IMediaControl_Release(mc);
        }
        if (ms) IMediaSeeking_Release(ms);
        IBaseFilter_SetSyncSource(nr, NULL);
        SetEvent(clk.ev_in_gettime);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
        CloseHandle(clk.ev_in_gettime);
        CloseHandle(clk.ev_thread_done);
        if (wo) IPin_Release(wo);
        if (ni) IPin_Release(ni);
    }
    if (nr) IBaseFilter_Release(nr);
    if (wp) IBaseFilter_Release(wp);
    if (src) IBaseFilter_Release(src);
    IFilterGraph2_Release(fg);
}

/* ================================================================ 4. H84-DLK-07: msvfw32.cpp */
static void test_h84_dlk07_msvfw32(void)
{
    HMODULE hvfw = LoadLibraryA("msvfw32.dll");
    CHECK(hvfw != NULL, "LoadLibrary(msvfw32.dll) failed");
    if (!hvfw) return;

    typedef HDRAWDIB (WINAPI *open_t)(void);
    typedef BOOL (WINAPI *close_t)(HDRAWDIB);
    typedef BOOL (WINAPI *begin_t)(HDRAWDIB, HDC, int, int, LPBITMAPINFOHEADER, int, int, UINT);
    typedef BOOL (WINAPI *draw_t)(HDRAWDIB, HDC, int, int, int, int, LPBITMAPINFOHEADER, LPVOID, int, int, int, int, UINT);
    typedef BOOL (WINAPI *end_t)(HDRAWDIB);

    open_t  pOpen  = (open_t)(void *)GetProcAddress(hvfw, "DrawDibOpen");
    close_t pClose = (close_t)(void *)GetProcAddress(hvfw, "DrawDibClose");
    begin_t pBegin = (begin_t)(void *)GetProcAddress(hvfw, "DrawDibBegin");
    draw_t  pDraw  = (draw_t)(void *)GetProcAddress(hvfw, "DrawDibDraw");
    end_t   pEnd   = (end_t)(void *)GetProcAddress(hvfw, "DrawDibEnd");
    CHECK(pOpen && pClose && pBegin && pDraw && pEnd, "msvfw32 exports missing");
    if (!pOpen || !pClose || !pBegin || !pDraw || !pEnd) { FreeLibrary(hvfw); return; }

    HDRAWDIB hdd = pOpen();
    CHECK(hdd != NULL, "DrawDibOpen failed");
    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, 16, 16);
    HGDIOBJ old = SelectObject(hdc, bmp);

    BITMAPINFOHEADER bi;
    memset(&bi, 0, sizeof bi);
    bi.biSize = sizeof bi;
    bi.biWidth = 8;
    bi.biHeight = 8;
    bi.biPlanes = 1;
    bi.biBitCount = 32;
    bi.biCompression = BI_RGB;
    DWORD px[64];
    memset(px, 0x55, sizeof px);

    if (hdd && hdc) {
        CHECK(pBegin(hdd, hdc, 8, 8, &bi, 8, 8, 0), "DrawDibBegin 8x8");
        CHECK(pDraw(hdd, hdc, 0, 0, 8, 8, &bi, px, 0, 0, 8, 8, 0), "DrawDibDraw 8x8");
        /* Re-begin with changed size via DrawDibDraw need_begin path (exercises off-lock prepare + commit) */
        bi.biWidth = 4; bi.biHeight = 4;
        CHECK(pDraw(hdd, hdc, 0, 0, 4, 4, &bi, px, 0, 0, 4, 4, 0), "DrawDibDraw 4x4 re-begin");
        CHECK(pEnd(hdd), "DrawDibEnd");
        CHECK(pClose(hdd), "DrawDibClose");
    }
    SelectObject(hdc, old);
    DeleteObject(bmp);
    DeleteDC(hdc);
    FreeLibrary(hvfw);
}

/* ================================================================ 5. H84-DLK-11: quartz.cpp Render off lock_ */
typedef struct QuartzPin QuartzPin;
typedef struct QuartzFilter {
    IBaseFilter iface;
    LONG ref;
    IFilterGraph *graph;
    QuartzPin *pin;
} QuartzFilter;

struct QuartzPin {
    IPin iface;
    LONG ref;
    QuartzFilter *owner;
    IFilterGraph *graph;
    HANDLE ev_entered;
    HANDLE ev_done;
    HRESULT worker_hr;
    LONG invoked;
};

static DWORD WINAPI quartz_reenter_worker(LPVOID arg)
{
    QuartzPin *p = (QuartzPin *)arg;
    if (WaitForSingleObject(p->ev_entered, 2000) == WAIT_OBJECT_0) {
        IEnumFilters *ef = NULL;
        p->worker_hr = IFilterGraph_EnumFilters(p->graph, &ef);
        if (ef) IEnumFilters_Release(ef);
    } else {
        p->worker_hr = E_ABORT;
    }
    SetEvent(p->ev_done);
    return 0;
}

static HRESULT WINAPI qpin_qi(IPin *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPin)) {
        *o = s; InterlockedIncrement(&((QuartzPin *)s)->ref); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI qpin_addref(IPin *s) { return (ULONG)InterlockedIncrement(&((QuartzPin *)s)->ref); }
static ULONG WINAPI qpin_release(IPin *s) { return (ULONG)InterlockedDecrement(&((QuartzPin *)s)->ref); }
static HRESULT WINAPI qpin_connect(IPin *s, IPin *r, const AM_MEDIA_TYPE *mt) { (void)s; (void)r; (void)mt; return E_FAIL; }
static HRESULT WINAPI qpin_recvconn(IPin *s, IPin *c, const AM_MEDIA_TYPE *mt) { (void)s; (void)c; (void)mt; return E_FAIL; }
static HRESULT WINAPI qpin_disconn(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI qpin_connto(IPin *s, IPin **p) { (void)s; if (p) *p = NULL; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI qpin_connmt(IPin *s, AM_MEDIA_TYPE *mt) { (void)s; (void)mt; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI qpin_qinfo(IPin *s, PIN_INFO *pi)
{
    QuartzPin *qp = (QuartzPin *)s;
    memset(pi, 0, sizeof *pi);
    pi->pFilter = &qp->owner->iface;
    if (pi->pFilter) IBaseFilter_AddRef(pi->pFilter);
    pi->dir = PINDIR_OUTPUT;
    lstrcpyW(pi->achName, L"Out");
    return S_OK;
}
static HRESULT WINAPI qpin_qdir(IPin *s, PIN_DIRECTION *d) { (void)s; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI qpin_qid(IPin *s, LPWSTR *id)
{
    (void)s;
    *id = (LPWSTR)CoTaskMemAlloc(8);
    if (!*id) return E_OUTOFMEMORY;
    lstrcpyW(*id, L"Out");
    return S_OK;
}
static HRESULT WINAPI qpin_qacc(IPin *s, const AM_MEDIA_TYPE *mt) { (void)s; (void)mt; return S_FALSE; }
static HRESULT WINAPI qpin_enummt(IPin *s, IEnumMediaTypes **em)
{
    QuartzPin *qp = (QuartzPin *)s;
    if (InterlockedIncrement(&qp->invoked) == 1) {
        /* Signal worker thread to call graph->EnumFilters() while graph->Render() is running.
         * Before H84-DLK-11 fix, FilterGraph::Render held UnwindLock(lock_) -> guaranteed deadlock! */
        SetEvent(qp->ev_entered);
        WaitForSingleObject(qp->ev_done, 2000);
    }
    if (em) *em = NULL;
    return E_FAIL;
}
static HRESULT WINAPI qpin_qint(IPin *s, IPin **ap, ULONG *n) { (void)s; (void)ap; if (n) *n = 0; return E_NOTIMPL; }
static HRESULT WINAPI qpin_eos(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI qpin_bf(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI qpin_ef(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI qpin_ns(IPin *s, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)s; (void)a; (void)b; (void)r; return S_OK; }

static IPinVtbl g_qpin_vtbl = {
    qpin_qi, qpin_addref, qpin_release, qpin_connect, qpin_recvconn, qpin_disconn,
    qpin_connto, qpin_connmt, qpin_qinfo, qpin_qdir, qpin_qid, qpin_qacc,
    qpin_enummt, qpin_qint, qpin_eos, qpin_bf, qpin_ef, qpin_ns
};

static HRESULT WINAPI qflt_qi(IBaseFilter *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPersist) ||
        IsEqualIID(r, &IID_IMediaFilter) || IsEqualIID(r, &IID_IBaseFilter)) {
        *o = s; InterlockedIncrement(&((QuartzFilter *)s)->ref); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI qflt_addref(IBaseFilter *s) { return (ULONG)InterlockedIncrement(&((QuartzFilter *)s)->ref); }
static ULONG WINAPI qflt_release(IBaseFilter *s) { return (ULONG)InterlockedDecrement(&((QuartzFilter *)s)->ref); }
static HRESULT WINAPI qflt_clsid(IBaseFilter *s, CLSID *c) { (void)s; memset(c, 0, sizeof *c); return S_OK; }
static HRESULT WINAPI qflt_stop(IBaseFilter *s) { (void)s; return S_OK; }
static HRESULT WINAPI qflt_pause(IBaseFilter *s) { (void)s; return S_OK; }
static HRESULT WINAPI qflt_run(IBaseFilter *s, REFERENCE_TIME t) { (void)s; (void)t; return S_OK; }
static HRESULT WINAPI qflt_state(IBaseFilter *s, DWORD t, FILTER_STATE *st) { (void)s; (void)t; *st = State_Stopped; return S_OK; }
static HRESULT WINAPI qflt_setclk(IBaseFilter *s, IReferenceClock *c) { (void)s; (void)c; return S_OK; }
static HRESULT WINAPI qflt_getclk(IBaseFilter *s, IReferenceClock **c) { (void)s; *c = NULL; return S_OK; }
static HRESULT WINAPI qflt_enumpins(IBaseFilter *s, IEnumPins **ep) { (void)s; if (ep) *ep = NULL; return E_NOTIMPL; }
static HRESULT WINAPI qflt_findpin(IBaseFilter *s, LPCWSTR id, IPin **p) { (void)s; (void)id; if (p) *p = NULL; return VFW_E_NOT_FOUND; }
static HRESULT WINAPI qflt_qinfo(IBaseFilter *s, FILTER_INFO *fi)
{
    QuartzFilter *qf = (QuartzFilter *)s;
    memset(fi, 0, sizeof *fi);
    lstrcpyW(fi->achName, L"QTest");
    fi->pGraph = qf->graph;
    if (fi->pGraph) IFilterGraph_AddRef(fi->pGraph);
    return S_OK;
}
static HRESULT WINAPI qflt_join(IBaseFilter *s, IFilterGraph *g, LPCWSTR n) { (void)n; ((QuartzFilter *)s)->graph = g; return S_OK; }
static HRESULT WINAPI qflt_qvend(IBaseFilter *s, LPWSTR *v) { (void)s; (void)v; return E_NOTIMPL; }
static IBaseFilterVtbl g_qflt_vtbl = {
    qflt_qi, qflt_addref, qflt_release, qflt_clsid, qflt_stop, qflt_pause, qflt_run,
    qflt_state, qflt_setclk, qflt_getclk, qflt_enumpins, qflt_findpin, qflt_qinfo, qflt_join, qflt_qvend
};

static void test_h84_dlk11_quartz(void)
{
    IFilterGraph2 *fg = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph2, (void **)&fg);
    CHECK(SUCCEEDED(hr) && fg != NULL, "FilterGraph hr=0x%08lx", (unsigned long)hr);
    if (!fg) return;

    QuartzFilter qf;
    QuartzPin qp;
    memset(&qf, 0, sizeof qf);
    memset(&qp, 0, sizeof qp);
    qf.iface.lpVtbl = &g_qflt_vtbl;
    qf.ref = 1;
    qf.pin = &qp;
    qp.iface.lpVtbl = &g_qpin_vtbl;
    qp.ref = 1;
    qp.owner = &qf;
    qp.graph = (IFilterGraph *)fg;
    qp.ev_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    qp.ev_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    qp.worker_hr = E_FAIL;

    CHECK(SUCCEEDED(IFilterGraph2_AddFilter(fg, &qf.iface, L"QTest")), "AddFilter QTest");
    HANDLE th = CreateThread(NULL, 0, quartz_reenter_worker, &qp, 0, NULL);
    /* Render will invoke qp->EnumMediaTypes() which triggers worker->EnumFilters(). */
    (void)IFilterGraph2_Render(fg, &qp.iface);
    WaitForSingleObject(th, 2500);
    CHECK(qp.invoked >= 1, "Quartz Render did not call EnumMediaTypes");
    CHECK(SUCCEEDED(qp.worker_hr), "Quartz Render held lock_ across guest pin call (deadlock): worker_hr=0x%08lx",
          (unsigned long)qp.worker_hr);
    CloseHandle(th);

    /* Same check for RenderEx */
    qp.invoked = 0;
    qp.worker_hr = E_FAIL;
    ResetEvent(qp.ev_entered);
    ResetEvent(qp.ev_done);
    th = CreateThread(NULL, 0, quartz_reenter_worker, &qp, 0, NULL);
    (void)IFilterGraph2_RenderEx(fg, &qp.iface, AM_RENDEREX_RENDERTOEXISTINGRENDERERS, NULL);
    WaitForSingleObject(th, 2500);
    if (qp.invoked >= 1) {
        CHECK(SUCCEEDED(qp.worker_hr), "Quartz RenderEx held lock_ across guest pin call: worker_hr=0x%08lx",
              (unsigned long)qp.worker_hr);
    }
    SetEvent(qp.ev_entered);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);

    IFilterGraph2_RemoveFilter(fg, &qf.iface);
    CloseHandle(qp.ev_entered);
    CloseHandle(qp.ev_done);
    IFilterGraph2_Release(fg);
}

/* ================================================================ 6. H84-DLK-12: wmvcore.cpp */
static void test_h84_dlk12_wmvcore(const WCHAR *wav_path)
{
    HMODULE hwmv = LoadLibraryA("wmvcore.dll");
    CHECK(hwmv != NULL, "LoadLibrary(wmvcore.dll) failed");
    if (!hwmv) return;

    typedef HRESULT (WINAPI *mk_sr_t)(IUnknown *, DWORD, IUnknown **);
    typedef HRESULT (WINAPI *mk_ed_t)(IUnknown **);
    mk_sr_t pSr = (mk_sr_t)(void *)GetProcAddress(hwmv, "WMCreateSyncReader");
    mk_ed_t pEd = (mk_ed_t)(void *)GetProcAddress(hwmv, "WMCreateEditor");
    CHECK(pSr != NULL && pEd != NULL, "wmvcore exports missing");

    if (pSr) {
        IUnknown *sr = NULL;
        HRESULT hr = pSr(NULL, 0, &sr);
        CHECK(SUCCEEDED(hr) && sr != NULL, "WMCreateSyncReader hr=0x%08lx", (unsigned long)hr);
        if (sr) {
            /* OpenStream on an empty memory IStream exercises core_.open() + deferred StreamBytes::Release off lock */
            IStream *stm = NULL;
            if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm) {
                /* IWMSyncReader::OpenStream is vtable slot 23 (0=QI,1=AR,2=Rel,3=Open,4=Close,...,23=OpenStream) */
                typedef HRESULT (WINAPI *open_t)(IUnknown *, const WCHAR *);
                typedef HRESULT (WINAPI *close_t)(IUnknown *);
                void **vt = *(void ***)sr;
                open_t pOpen = (open_t)vt[3];
                close_t pClose = (close_t)vt[4];
                (void)pOpen(sr, wav_path);
                (void)pClose(sr);
                IStream_Release(stm);
            }
            IUnknown_Release(sr);
        }
    }
    if (pEd) {
        IUnknown *ed = NULL;
        HRESULT hr = pEd(&ed);
        CHECK(SUCCEEDED(hr) && ed != NULL, "WMCreateEditor hr=0x%08lx", (unsigned long)hr);
        if (ed) {
            typedef HRESULT (WINAPI *ed_open_t)(IUnknown *, const WCHAR *);
            typedef HRESULT (WINAPI *ed_close_t)(IUnknown *);
            void **vt = *(void ***)ed;
            (void)((ed_open_t)vt[3])(ed, wav_path);
            (void)((ed_close_t)vt[4])(ed);
            IUnknown_Release(ed);
        }
    }
    FreeLibrary(hwmv);
}

/* ================================================================ 7. H84-DLK-10: mftransform ProcessInput & mfsource Start */
typedef struct {
    IMFSample iface;
    LONG ref;
    IMFTransform *mft;
    HANDLE ev_entered;
    HANDLE ev_done;
    HRESULT worker_hr;
    LONG invoked;
} ReentrantSample;

static DWORD WINAPI mft_reenter_worker(LPVOID arg)
{
    ReentrantSample *rs = (ReentrantSample *)arg;
    if (WaitForSingleObject(rs->ev_entered, 2000) == WAIT_OBJECT_0) {
        DWORD flags = 0;
        rs->worker_hr = IMFTransform_GetInputStatus(rs->mft, 0, &flags);
    } else {
        rs->worker_hr = E_ABORT;
    }
    SetEvent(rs->ev_done);
    return 0;
}

static HRESULT WINAPI rs_qi(IMFSample *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFAttributes) || IsEqualIID(r, &IID_IMFSample)) {
        *o = s; InterlockedIncrement(&((ReentrantSample *)s)->ref); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rs_addref(IMFSample *s) { return (ULONG)InterlockedIncrement(&((ReentrantSample *)s)->ref); }
static ULONG WINAPI rs_release(IMFSample *s) { return (ULONG)InterlockedDecrement(&((ReentrantSample *)s)->ref); }
static HRESULT WINAPI rs_getuint32(IMFSample *s, REFGUID k, UINT32 *v)
{
    (void)k;
    ReentrantSample *rs = (ReentrantSample *)s;
    if (InterlockedIncrement(&rs->invoked) == 1) {
        /* Signal worker thread to acquire mft->lock_ via GetInputStatus while ProcessInput runs! */
        SetEvent(rs->ev_entered);
        WaitForSingleObject(rs->ev_done, 2000);
    }
    if (v) *v = 0;
    return MF_E_ATTRIBUTENOTFOUND;
}
static HRESULT WINAPI rs_e_notimpl(void) { return E_NOTIMPL; }

static void test_h84_dlk10_mftransform(void)
{
    IMFTransform *mft = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_CColorConvertDMO, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    if (FAILED(hr) || !mft) return;

    /* Set valid RGB32 -> NV12 (or RGB32 -> RGB32) types so ProcessInput passes !in_ || !out_ check */
    IMFMediaType *in_mt = NULL, *out_mt = NULL;
    MFCreateMediaType(&in_mt);
    MFCreateMediaType(&out_mt);
    if (in_mt && out_mt) {
        IMFMediaType_SetGUID(in_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(in_mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
        IMFMediaType_SetUINT64(in_mt, &MF_MT_FRAME_SIZE, ((UINT64)16 << 32) | 16);
        IMFMediaType_SetGUID(out_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(out_mt, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
        IMFMediaType_SetUINT64(out_mt, &MF_MT_FRAME_SIZE, ((UINT64)16 << 32) | 16);

        if (SUCCEEDED(IMFTransform_SetInputType(mft, 0, in_mt, 0)) &&
            SUCCEEDED(IMFTransform_SetOutputType(mft, 0, out_mt, 0))) {
            /* Build a 45-slot IMFSample vtable with our re-entrant GetUINT32 (slot 7) */
            void *vt[48];
            for (int i = 0; i < 48; i++) vt[i] = (void *)rs_e_notimpl;
            vt[0] = (void *)rs_qi;
            vt[1] = (void *)rs_addref;
            vt[2] = (void *)rs_release;
            vt[7] = (void *)rs_getuint32;

            ReentrantSample rs;
            memset(&rs, 0, sizeof rs);
            rs.iface.lpVtbl = (IMFSampleVtbl *)vt;
            rs.ref = 1;
            rs.mft = mft;
            rs.ev_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
            rs.ev_done = CreateEventW(NULL, TRUE, FALSE, NULL);
            rs.worker_hr = E_FAIL;

            HANDLE th = CreateThread(NULL, 0, mft_reenter_worker, &rs, 0, NULL);
            (void)IMFTransform_ProcessInput(mft, 0, &rs.iface, 0);
            WaitForSingleObject(th, 2500);
            CHECK(rs.invoked >= 1, "MFT ProcessInput did not call sample->GetUINT32");
            CHECK(SUCCEEDED(rs.worker_hr),
                  "MFT ProcessInput held lock_ across guest sample call (ABBA deadlock): worker_hr=0x%08lx",
                  (unsigned long)rs.worker_hr);
            CloseHandle(th);
            CloseHandle(rs.ev_entered);
            CloseHandle(rs.ev_done);
            /* Flush raw_ sample ref held by MFT before stack rs goes out of scope */
            IMFTransform_ProcessMessage(mft, MFT_MESSAGE_COMMAND_FLUSH, 0);
        }
    }
    if (in_mt) IMFMediaType_Release(in_mt);
    if (out_mt) IMFMediaType_Release(out_mt);
    IMFTransform_Release(mft);
}

static void test_h84_dlk10_mfsource(const WCHAR *wav_path)
{
    IMFSourceResolver *res = NULL;
    HRESULT hr = MFCreateSourceResolver(&res);
    CHECK(SUCCEEDED(hr) && res != NULL, "MFCreateSourceResolver hr=0x%08lx", (unsigned long)hr);
    if (!res) return;

    MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
    IUnknown *unk = NULL;
    hr = IMFSourceResolver_CreateObjectFromURL(res, wav_path, MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &unk);
    CHECK(SUCCEEDED(hr) && unk != NULL, "CreateObjectFromURL hr=0x%08lx", (unsigned long)hr);
    if (unk) {
        IMFMediaSource *ms = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(unk, &IID_IMFMediaSource, (void **)&ms)) && ms) {
            IMFPresentationDescriptor *pd = NULL;
            hr = IMFMediaSource_CreatePresentationDescriptor(ms, &pd);
            CHECK(SUCCEEDED(hr) && pd != NULL, "CreatePresentationDescriptor hr=0x%08lx", (unsigned long)hr);
            if (pd) {
                /* Fault-safe Start with unreadable pos/format pointers */
                PROPVARIANT pv;
                PropVariantInit(&pv);
                hr = IMFMediaSource_Start(ms, pd, (const GUID *)g_na_page, &pv);
                CHECK(hr == E_POINTER, "MediaSource::Start(na_format) hr=0x%08lx", (unsigned long)hr);
                hr = IMFMediaSource_Start(ms, pd, &T_GUID_NULL, (const PROPVARIANT *)g_na_page);
                CHECK(hr == E_POINTER, "MediaSource::Start(na_pos) hr=0x%08lx", (unsigned long)hr);

                /* Valid Start -> Pause -> Stop (exercises hoisted io_undo in seek_io!) */
                pv.vt = VT_I8;
                pv.hVal.QuadPart = 0;
                hr = IMFMediaSource_Start(ms, pd, &T_GUID_NULL, &pv);
                CHECK(SUCCEEDED(hr), "MediaSource::Start(valid) hr=0x%08lx", (unsigned long)hr);
                hr = IMFMediaSource_Pause(ms);
                CHECK(SUCCEEDED(hr), "MediaSource::Pause hr=0x%08lx", (unsigned long)hr);
                hr = IMFMediaSource_Stop(ms);
                CHECK(SUCCEEDED(hr), "MediaSource::Stop hr=0x%08lx", (unsigned long)hr);
                IMFPresentationDescriptor_Release(pd);
            }
            IMFMediaSource_Shutdown(ms);
            IMFMediaSource_Release(ms);
        }
        IUnknown_Release(unk);
    }
    IMFSourceResolver_Release(res);
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc guard pages failed");
    if (!g_ro_page || !g_na_page) return 1;

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);

    WCHAR tmpdir[MAX_PATH] = { 0 };
    WCHAR pcm_wav[MAX_PATH] = { 0 }, ext_pcm_wav[MAX_PATH] = { 0 }, ext_flt_wav[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmpdir);
    DWORD pid = GetCurrentProcessId();
    wsprintfW(pcm_wav,     L"%sh84_dlk2_pcm_%lu.wav",     tmpdir, (unsigned long)pid);
    wsprintfW(ext_pcm_wav, L"%sh84_dlk2_ext_pcm_%lu.wav", tmpdir, (unsigned long)pid);
    wsprintfW(ext_flt_wav, L"%sh84_dlk2_ext_flt_%lu.wav", tmpdir, (unsigned long)pid);

    unsigned char buf[16384];
    size_t n1 = build_pcm_wav(buf, sizeof buf, 1, 8000, 16, 400);
    CHECK(n1 > 0 && write_temp_file(pcm_wav, buf, n1), "write pcm_wav");
    size_t n2 = build_extensible_wav(buf, sizeof buf, 2, 48000, 24, &T_MEDIASUBTYPE_PCM, 100);
    CHECK(n2 > 0 && write_temp_file(ext_pcm_wav, buf, n2), "write ext_pcm_wav");
    size_t n3 = build_extensible_wav(buf, sizeof buf, 2, 48000, 32, &T_MEDIASUBTYPE_IEEE_FLOAT, 100);
    CHECK(n3 > 0 && write_temp_file(ext_flt_wav, buf, n3), "write ext_flt_wav");

    test_h84_wsi02_mfplay(pcm_wav);
    test_h84_wsi03_05_mf();
    test_h84_dshow(pcm_wav, ext_pcm_wav, ext_flt_wav);
    test_h84_dlk07_msvfw32();
    test_h84_dlk11_quartz();
    test_h84_dlk12_wmvcore(pcm_wav);
    test_h84_dlk10_mftransform();
    test_h84_dlk10_mfsource(pcm_wav);

    DeleteFileW(pcm_wav);
    DeleteFileW(ext_pcm_wav);
    DeleteFileW(ext_flt_wav);

    MFShutdown();
    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H84_P0_DLK2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H84_P0_DLK2_1440 OK\n");
    return 0;
}
