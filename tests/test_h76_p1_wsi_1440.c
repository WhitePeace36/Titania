/*
 * Focused dual-arch regression test for Bug Hunt 76 Domain-4 + H76-PRF-03:
 *   - P1-1 + H76-PRF-03 (dsound.cpp): DirectSoundCreate8, Buffer::GetFormat SBO stack fast-path &
 *     zero-syscall tt_probe_poke_copy (size query, exact copy, small buf, bad out/written pointers,
 *     WAVEFORMATEX + WAVEFORMATEXTENSIBLE).
 *   - P1-2 + P1-5 + H76-PRF-03 (dsound_capture.cpp): DirectSoundCaptureCreate8, CreateCaptureBuffer
 *     (std::move wfx + non-matching nAvgBytesPerSec), CaptureBuffer::GetFormat, Release -> cold destroy.
 *   - P1-3 + P2-3 (winmm_wave.cpp): PlaySoundW sync & async+stop (CreateEventW checked), waveOutMessage
 *     / waveInMessage DRV_QUERYDEVICEINTERFACE[SIZE] & DRV_QUERYFUNCTIONINSTANCEID[SIZE].
 *   - P1-4 + P1-11 (winmm_mci.cpp): MCI waveaudio open/play/close + open new/save/close (CreateEventW
 *     checked, to_w OOM checks, unique_ptr upath).
 *   - P1-6 + sibling (d3drm.cpp): Direct3DRM MeshBuilder2::Save, Frame2::Save, Frame3::GetVisuals,
 *     Frame::GetChildren (d3drm_make_array).
 *   - P1-7 + siblings (d3dcompiler.cpp, d3dcompiler_link.cpp): D3DCompile/D3DPreprocess with
 *     D3D_COMPILE_STANDARD_FILE_INCLUDE, D3DDisassemble with multiline comments, D3DDisassembleRegion,
 *     FLG GenerateHlsl / GetLastError / CallFunction invalid-out-pointer guards.
 *   - P1-8 (mmdevapi.cpp): ActivateAudioInterfaceAsync (valid & invalid SWD paths), WinRT MediaDevice
 *     selectors & default IDs.
 *   - P1-9 (winmm_midi.cpp): midiOutGetDevCapsW (MIDI_MAPPER & dev 0 fixed char[32] name), midiOutOpen/Close,
 *     midiInGetNumDevs / midiInGetDevCapsW.
 *   - P1-10 (dinput.cpp): DirectInput8Create (W/A), EnumDevices, GetDeviceStatus, CreateDevice
 *     (mouse/keyboard/emulated), FindDevice, EnumDevicesBySemantics.
 *   - P2-1 + P2-4 (xinput.cpp): XInputGetState / XInputGetCapabilities / XInputGetBatteryInformation
 *     (setpriority removed, stack-formatted sysfs paths).
 *   - P2-2 (user32_rawinput.cpp): GetRawInputDeviceList (size query, insufficient buffer, full list).
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define DIRECTINPUT_VERSION 0x0800
#include <initguid.h>
#include <windows.h>
#include <mmsystem.h>
#include <mmddk.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <roapi.h>
#include <winstring.h>
#include <windows.media.devices.h>
#include <dinput.h>
#include <dsound.h>
#include <d3drm.h>
#include <xinput.h>
#include <float.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%lu)\n", (unsigned long)GetLastError()); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static void make_tiny_wav(unsigned char *buf, size_t *out_len)
{
    /* 16-bit mono 22050 Hz PCM, 64 samples of silence (44 + 128 = 172 bytes) */
    static const unsigned char hdr[44] = {
        'R','I','F','F', 164,0,0,0, 'W','A','V','E',
        'f','m','t',' ', 16,0,0,0, 1,0, 1,0, 0x22,0x56,0,0, 0x44,0xAC,0,0, 2,0, 16,0,
        'd','a','t','a', 128,0,0,0
    };
    memcpy(buf, hdr, 44);
    memset(buf + 44, 0, 128);
    *out_len = 172;
}

/* ------------------------------------------------------------------ 1. P1-1 + H76-PRF-03: DirectSound */
static const GUID kKSDATAFORMAT_SUBTYPE_PCM = {
    0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 }
};

static void test_dsound_getformat(void)
{
    typedef HRESULT (WINAPI *pfn_DSCreate8)(LPCGUID, LPDIRECTSOUND8 *, LPUNKNOWN);
    HMODULE h = LoadLibraryA("dsound.dll");
    CHECK(h != NULL, "LoadLibrary(dsound.dll)");
    if (!h) return;
    pfn_DSCreate8 pCreate8 = (pfn_DSCreate8)(void *)GetProcAddress(h, "DirectSoundCreate8");
    CHECK(pCreate8 != NULL, "DirectSoundCreate8");
    if (!pCreate8) { FreeLibrary(h); return; }

    LPDIRECTSOUND8 ds = NULL;
    HRESULT hr = pCreate8(NULL, &ds, NULL);
    CHECK(hr == DS_OK && ds != NULL, "DirectSoundCreate8 hr=0x%08lx", (unsigned long)hr);
    if (!ds) { FreeLibrary(h); return; }

    hr = IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY);
    CHECK(hr == DS_OK, "SetCooperativeLevel hr=0x%08lx", (unsigned long)hr);

    /* Secondary PCM buffer (18B WAVEFORMATEX) */
    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof(wfx));
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 2;
    wfx.nSamplesPerSec = 44100;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 4;
    wfx.nAvgBytesPerSec = 44100 * 4;
    wfx.cbSize = 0;

    DSBUFFERDESC desc;
    memset(&desc, 0, sizeof(desc));
    desc.dwSize = sizeof(desc);
    desc.dwFlags = DSBCAPS_CTRLVOLUME | DSBCAPS_GLOBALFOCUS;
    desc.dwBufferBytes = 4096;
    desc.lpwfxFormat = &wfx;

    LPDIRECTSOUNDBUFFER sb = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &desc, &sb, NULL);
    CHECK(hr == DS_OK && sb != NULL, "CreateSoundBuffer(PCM) hr=0x%08lx", (unsigned long)hr);
    if (sb) {
        DWORD wr = 0xdeadbeef;
        hr = IDirectSoundBuffer_GetFormat(sb, NULL, 0, &wr);
        CHECK(hr == DS_OK && wr == sizeof(WAVEFORMATEX), "GetFormat size query hr=0x%08lx wr=%lu", (unsigned long)hr, (unsigned long)wr);

        /* Too small buffer zeroes *written and returns DSERR_INVALIDPARAM */
        WAVEFORMATEX out;
        memset(&out, 0xCC, sizeof(out));
        wr = 0xdeadbeef;
        hr = IDirectSoundBuffer_GetFormat(sb, &out, 8, &wr);
        CHECK(hr == DSERR_INVALIDPARAM && wr == 0, "GetFormat small buf hr=0x%08lx wr=%lu", (unsigned long)hr, (unsigned long)wr);

        /* Exact copy */
        wr = 0;
        hr = IDirectSoundBuffer_GetFormat(sb, &out, sizeof(out), &wr);
        CHECK(hr == DS_OK && wr == sizeof(WAVEFORMATEX) && out.nSamplesPerSec == 44100 && out.nChannels == 2,
              "GetFormat copy hr=0x%08lx wr=%lu rate=%lu", (unsigned long)hr, (unsigned long)wr, (unsigned long)out.nSamplesPerSec);

        /* NULL/NULL -> DSERR_INVALIDPARAM */
        hr = IDirectSoundBuffer_GetFormat(sb, NULL, 0, NULL);
        CHECK(hr == DSERR_INVALIDPARAM, "GetFormat(NULL,0,NULL) hr=0x%08lx", (unsigned long)hr);

        /* Bad pointers via tt_probe_poke_copy: must fail cleanly without crashing or clobbering out */
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro != NULL, "VirtualAlloc RO");
        if (ro) {
            memset(&out, 0x5A, sizeof(out));
            hr = IDirectSoundBuffer_GetFormat(sb, &out, sizeof(out), (DWORD *)ro);
            CHECK(hr == DSERR_INVALIDPARAM && ((unsigned char *)&out)[0] == 0x5A,
                  "GetFormat(ro written) hr=0x%08lx byte0=0x%02x", (unsigned long)hr, ((unsigned char *)&out)[0]);
            wr = 0x7777;
            hr = IDirectSoundBuffer_GetFormat(sb, (WAVEFORMATEX *)ro, sizeof(WAVEFORMATEX), &wr);
            CHECK(hr == DSERR_INVALIDPARAM && wr == 0x7777,
                  "GetFormat(ro out) hr=0x%08lx wr=0x%lx", (unsigned long)hr, (unsigned long)wr);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        IDirectSoundBuffer_Release(sb);
    }

    /* WAVEFORMATEXTENSIBLE buffer (40B) */
    WAVEFORMATEXTENSIBLE wfxe;
    memset(&wfxe, 0, sizeof(wfxe));
    wfxe.Format.wFormatTag = WAVE_FORMAT_EXTENSIBLE;
    wfxe.Format.nChannels = 2;
    wfxe.Format.nSamplesPerSec = 48000;
    wfxe.Format.wBitsPerSample = 16;
    wfxe.Format.nBlockAlign = 4;
    wfxe.Format.nAvgBytesPerSec = 48000 * 4;
    wfxe.Format.cbSize = 22;
    wfxe.Samples.wValidBitsPerSample = 16;
    wfxe.dwChannelMask = 3;
    wfxe.SubFormat = kKSDATAFORMAT_SUBTYPE_PCM;
    desc.lpwfxFormat = &wfxe.Format;

    LPDIRECTSOUNDBUFFER sb2 = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &desc, &sb2, NULL);
    CHECK(hr == DS_OK && sb2 != NULL, "CreateSoundBuffer(EXT) hr=0x%08lx", (unsigned long)hr);
    if (sb2) {
        WAVEFORMATEXTENSIBLE out2;
        memset(&out2, 0, sizeof(out2));
        DWORD wr = 0;
        hr = IDirectSoundBuffer_GetFormat(sb2, &out2.Format, sizeof(out2), &wr);
        CHECK(hr == DS_OK && wr == sizeof(WAVEFORMATEXTENSIBLE) && out2.Format.nSamplesPerSec == 48000 && out2.dwChannelMask == 3,
              "GetFormat(EXT) hr=0x%08lx wr=%lu", (unsigned long)hr, (unsigned long)wr);
        IDirectSoundBuffer_Release(sb2);
    }

    IDirectSound8_Release(ds);
    FreeLibrary(h);
}

/* ------------------------------------------------------------------ 2. P1-2 + P1-5 + H76-PRF-03: DirectSoundCapture */
static void test_dsound_capture(void)
{
    typedef HRESULT (WINAPI *pfn_DSCCreate8)(LPCGUID, LPDIRECTSOUNDCAPTURE8 *, LPUNKNOWN);
    HMODULE h = LoadLibraryA("dsound.dll");
    if (!h) return;
    pfn_DSCCreate8 pCreate8 = (pfn_DSCCreate8)(void *)GetProcAddress(h, "DirectSoundCaptureCreate8");
    CHECK(pCreate8 != NULL, "DirectSoundCaptureCreate8");
    if (!pCreate8) { FreeLibrary(h); return; }

    LPDIRECTSOUNDCAPTURE8 dsc = NULL;
    HRESULT hr = pCreate8(NULL, &dsc, NULL);
    CHECK((hr == DS_OK && dsc != NULL) || (hr == DSERR_NODRIVER && dsc == NULL),
          "DirectSoundCaptureCreate8 hr=0x%08lx", (unsigned long)hr);
    if (!dsc) { FreeLibrary(h); return; }

    /* Intentionally non-canonical nAvgBytesPerSec: DirectSoundCapture accepts it and completes WASAPI copy */
    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof(wfx));
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 2;
    wfx.nSamplesPerSec = 44100;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 4;
    wfx.nAvgBytesPerSec = 12345;
    wfx.cbSize = 0;

    DSCBUFFERDESC desc;
    memset(&desc, 0, sizeof(desc));
    desc.dwSize = sizeof(desc);
    desc.dwBufferBytes = 4096;
    desc.lpwfxFormat = &wfx;

    LPDIRECTSOUNDCAPTUREBUFFER cb = NULL;
    hr = IDirectSoundCapture_CreateCaptureBuffer(dsc, &desc, &cb, NULL);
    CHECK(hr == DS_OK && cb != NULL, "CreateCaptureBuffer hr=0x%08lx", (unsigned long)hr);
    if (cb) {
        WAVEFORMATEX out;
        memset(&out, 0, sizeof(out));
        DWORD wr = 0;
        hr = IDirectSoundCaptureBuffer_GetFormat(cb, &out, sizeof(out), &wr);
        CHECK(hr == DS_OK && wr == sizeof(WAVEFORMATEX) && out.nSamplesPerSec == 44100 && out.nAvgBytesPerSec == 12345,
              "CaptureBuffer::GetFormat hr=0x%08lx wr=%lu avg=%lu", (unsigned long)hr, (unsigned long)wr, (unsigned long)out.nAvgBytesPerSec);

        /* Exercise non-zero Release fast path + zero-ref cold destroy */
        ULONG r1 = IDirectSoundCaptureBuffer_AddRef(cb);
        ULONG r2 = IDirectSoundCaptureBuffer_Release(cb);
        ULONG r3 = IDirectSoundCaptureBuffer_Release(cb);
        CHECK(r1 == 2 && r2 == 1 && r3 == 0, "CaptureBuffer refcount %lu/%lu/%lu", (unsigned long)r1, (unsigned long)r2, (unsigned long)r3);
    }

    IDirectSoundCapture_Release(dsc);
    FreeLibrary(h);
}

/* ------------------------------------------------------------------ 3. P1-3 + P2-3: winmm_wave PlaySound & dev_message */
static void test_winmm_wave(void)
{
    ULONG sz = 0;
    MMRESULT mr = waveOutMessage((HWAVEOUT)(UINT_PTR)WAVE_MAPPER, DRV_QUERYDEVICEINTERFACESIZE, (DWORD_PTR)&sz, 0);
    CHECK(mr == MMSYSERR_NOERROR && sz > sizeof(WCHAR), "waveOutMessage(INTERFACESIZE) mr=%u sz=%lu", mr, (unsigned long)sz);
    if (mr == MMSYSERR_NOERROR && sz > sizeof(WCHAR) && sz < 8192) {
        WCHAR *buf = (WCHAR *)calloc(1, sz);
        CHECK(buf != NULL, "calloc interface buf");
        if (buf) {
            mr = waveOutMessage((HWAVEOUT)(UINT_PTR)WAVE_MAPPER, DRV_QUERYDEVICEINTERFACE, (DWORD_PTR)buf, sz - 2);
            CHECK(mr == MMSYSERR_INVALPARAM, "waveOutMessage(INTERFACE small) mr=%u", mr);
            mr = waveOutMessage((HWAVEOUT)(UINT_PTR)WAVE_MAPPER, DRV_QUERYDEVICEINTERFACE, (DWORD_PTR)buf, sz);
            CHECK(mr == MMSYSERR_NOERROR && wcsncmp(buf, L"\\\\?\\SWD#MMDEVAPI#", 17) == 0,
                  "waveOutMessage(INTERFACE) mr=%u", mr);
            free(buf);
        }
    }

    ULONG fsz = 0;
    mr = waveOutMessage((HWAVEOUT)(UINT_PTR)WAVE_MAPPER, DRV_QUERYFUNCTIONINSTANCEIDSIZE, (DWORD_PTR)&fsz, 0);
    CHECK(mr == MMSYSERR_NOERROR && fsz > sizeof(WCHAR), "waveOutMessage(FIDSIZE) mr=%u fsz=%lu", mr, (unsigned long)fsz);

    /* PlaySoundW sync and async+stop */
    unsigned char wav[172];
    size_t wlen = 0;
    make_tiny_wav(wav, &wlen);
    BOOL ok = PlaySoundW((LPCWSTR)wav, NULL, SND_MEMORY | SND_SYNC | SND_NODEFAULT);
    CHECK(ok != FALSE, "PlaySoundW(SYNC)");
    ok = PlaySoundW((LPCWSTR)wav, NULL, SND_MEMORY | SND_ASYNC | SND_LOOP | SND_NODEFAULT);
    CHECK(ok != FALSE, "PlaySoundW(ASYNC|LOOP)");
    Sleep(15);
    ok = PlaySoundW(NULL, NULL, 0);
    CHECK(ok != FALSE, "PlaySoundW(stop)");
}

/* ------------------------------------------------------------------ 4. P1-4 + P1-11: winmm_mci */
static void test_winmm_mci(void)
{
    WCHAR tmpdir[MAX_PATH], wavpath[MAX_PATH], cmd[MAX_PATH + 128];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    if (!n) return;
    swprintf(wavpath, MAX_PATH, L"%ls\\h76_mci_%lu.wav", tmpdir, (unsigned long)GetCurrentProcessId());

    unsigned char wav[172];
    size_t wlen = 0;
    make_tiny_wav(wav, &wlen);
    HANDLE hf = CreateFileW(wavpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp wav");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, wav, (DWORD)wlen, &wr, NULL);
        CloseHandle(hf);
    }

    swprintf(cmd, sizeof(cmd) / sizeof(cmd[0]), L"open \"%ls\" type waveaudio alias h76w", wavpath);
    MCIERROR e = mciSendStringW(cmd, NULL, 0, NULL);
    CHECK(e == 0, "mci open wav err=%lu", (unsigned long)e);
    if (e == 0) {
        e = mciSendStringW(L"play h76w wait", NULL, 0, NULL);
        CHECK(e == 0, "mci play wait err=%lu", (unsigned long)e);
        e = mciSendStringW(L"close h76w", NULL, 0, NULL);
        CHECK(e == 0, "mci close err=%lu", (unsigned long)e);
    }
    DeleteFileW(wavpath);
}

/* ------------------------------------------------------------------ 5. P1-6: Direct3DRM Save & GetVisuals/GetChildren */
static void test_d3drm_save_and_arrays(void)
{
    typedef HRESULT (WINAPI *pfn_D3DRMCreate)(LPDIRECT3DRM *);
    HMODULE h = LoadLibraryA("d3drm.dll");
    CHECK(h != NULL, "LoadLibrary(d3drm.dll)");
    if (!h) return;
    pfn_D3DRMCreate pCreate = (pfn_D3DRMCreate)(void *)GetProcAddress(h, "Direct3DRMCreate");
    CHECK(pCreate != NULL, "Direct3DRMCreate");
    if (!pCreate) { FreeLibrary(h); return; }

    IDirect3DRM *drm = NULL;
    HRESULT hr = pCreate(&drm);
    CHECK(SUCCEEDED(hr) && drm != NULL, "Direct3DRMCreate hr=0x%08lx", (unsigned long)hr);
    if (!drm) { FreeLibrary(h); return; }

    IDirect3DRMFrame *root = NULL, *child = NULL;
    hr = IDirect3DRM_CreateFrame(drm, NULL, &root);
    CHECK(SUCCEEDED(hr) && root != NULL, "CreateFrame(root) hr=0x%08lx", (unsigned long)hr);
    if (root) {
        IDirect3DRMFrame_SetName(root, "H76Root");
        hr = IDirect3DRM_CreateFrame(drm, root, &child);
        CHECK(SUCCEEDED(hr) && child != NULL, "CreateFrame(child) hr=0x%08lx", (unsigned long)hr);

        /* Exercise d3drm_make_array via GetChildren */
        IDirect3DRMFrameArray *carr = NULL;
        hr = IDirect3DRMFrame_GetChildren(root, &carr);
        CHECK(SUCCEEDED(hr) && carr != NULL && IDirect3DRMFrameArray_GetSize(carr) == 1,
              "GetChildren hr=0x%08lx", (unsigned long)hr);
        if (carr) IDirect3DRMFrameArray_Release(carr);

        /* MeshBuilder2::Save and Frame2::Save + Frame3::GetVisuals */
        IDirect3DRMMeshBuilder *mb = NULL;
        hr = IDirect3DRM_CreateMeshBuilder(drm, &mb);
        CHECK(SUCCEEDED(hr) && mb != NULL, "CreateMeshBuilder hr=0x%08lx", (unsigned long)hr);
        if (mb) {
            IDirect3DRMMeshBuilder_SetName(mb, "H76Tri");
            IDirect3DRMMeshBuilder_AddVertex(mb, 0.0f, 0.0f, 0.0f);
            IDirect3DRMMeshBuilder_AddVertex(mb, 1.0f, 0.0f, 0.0f);
            IDirect3DRMMeshBuilder_AddVertex(mb, -FLT_MAX, -FLT_MAX, -FLT_MAX);
            IDirect3DRMFrame_AddVisual(root, (LPDIRECT3DRMVISUAL)mb);

            IDirect3DRMFrame3 *f3 = NULL;
            if (SUCCEEDED(IDirect3DRMFrame_QueryInterface(root, &IID_IDirect3DRMFrame3, (void **)&f3)) && f3) {
                DWORD cnt = 0;
                hr = IDirect3DRMFrame3_GetVisuals(f3, &cnt, NULL);
                CHECK(SUCCEEDED(hr) && cnt == 1, "Frame3::GetVisuals count hr=0x%08lx cnt=%lu", (unsigned long)hr, (unsigned long)cnt);
                IUnknown *vis[2] = { NULL, NULL };
                hr = IDirect3DRMFrame3_GetVisuals(f3, &cnt, vis);
                CHECK(SUCCEEDED(hr) && cnt == 1 && vis[0] != NULL, "Frame3::GetVisuals fill hr=0x%08lx cnt=%lu", (unsigned long)hr, (unsigned long)cnt);
                if (vis[0]) IUnknown_Release(vis[0]);
                IDirect3DRMFrame3_Release(f3);
            }

            char tmpdir[MAX_PATH], mpath[MAX_PATH], fpath[MAX_PATH];
            if (GetTempPathA(MAX_PATH, tmpdir)) {
                snprintf(mpath, sizeof(mpath), "%s\\h76_mesh_%lu.x", tmpdir, (unsigned long)GetCurrentProcessId());
                snprintf(fpath, sizeof(fpath), "%s\\h76_frame_%lu.x", tmpdir, (unsigned long)GetCurrentProcessId());
                IDirect3DRMMeshBuilder2 *mb2 = NULL;
                if (SUCCEEDED(IDirect3DRMMeshBuilder_QueryInterface(mb, &IID_IDirect3DRMMeshBuilder2, (void **)&mb2)) && mb2) {
                    hr = IDirect3DRMMeshBuilder2_Save(mb2, mpath, D3DRMXOF_TEXT, D3DRMXOFSAVE_ALL);
                    CHECK(SUCCEEDED(hr), "MeshBuilder2::Save hr=0x%08lx", (unsigned long)hr);
                    FILE *f = fopen(mpath, "rb");
                    CHECK(f != NULL, "open saved mesh .x");
                    if (f) {
                        char buf[512];
                        size_t rd = fread(buf, 1, sizeof(buf) - 1, f);
                        buf[rd] = 0;
                        fclose(f);
                        CHECK(strstr(buf, "xof 0302txt 0064") && strstr(buf, "Mesh H76Tri") && strstr(buf, "340282346638528859811704183484516925440.000000"),
                              "mesh .x contents");
                    }
                    DeleteFileA(mpath);
                    IDirect3DRMMeshBuilder2_Release(mb2);
                }
                IDirect3DRMFrame2 *f2 = NULL;
                if (SUCCEEDED(IDirect3DRMFrame_QueryInterface(root, &IID_IDirect3DRMFrame2, (void **)&f2)) && f2) {
                    hr = IDirect3DRMFrame2_Save(f2, fpath, D3DRMXOF_TEXT, D3DRMXOFSAVE_ALL);
                    CHECK(SUCCEEDED(hr), "Frame2::Save hr=0x%08lx", (unsigned long)hr);
                    FILE *f = fopen(fpath, "rb");
                    CHECK(f != NULL, "open saved frame .x");
                    if (f) {
                        char buf[512];
                        size_t rd = fread(buf, 1, sizeof(buf) - 1, f);
                        buf[rd] = 0;
                        fclose(f);
                        CHECK(strstr(buf, "xof 0302txt 0064") && strstr(buf, "Frame H76Root") && strstr(buf, "FrameTransformMatrix"),
                              "frame .x contents");
                    }
                    DeleteFileA(fpath);
                    IDirect3DRMFrame2_Release(f2);
                }
            }
            IDirect3DRMMeshBuilder_Release(mb);
        }
        if (child) IDirect3DRMFrame_Release(child);
        IDirect3DRMFrame_Release(root);
    }
    IDirect3DRM_Release(drm);
    FreeLibrary(h);
}

/* ------------------------------------------------------------------ 6. P1-7: d3dcompiler & d3dcompiler_link */
typedef struct ID3DBlob_T ID3DBlob_T;
typedef struct ID3DBlobVtbl_T {
    HRESULT (WINAPI *QueryInterface)(ID3DBlob_T *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ID3DBlob_T *);
    ULONG (WINAPI *Release)(ID3DBlob_T *);
    void *(WINAPI *GetBufferPointer)(ID3DBlob_T *);
    SIZE_T (WINAPI *GetBufferSize)(ID3DBlob_T *);
} ID3DBlobVtbl_T;
struct ID3DBlob_T { const ID3DBlobVtbl_T *lpVtbl; };

typedef struct ID3D11FLG_T ID3D11FLG_T;
typedef struct ID3D11FLGVtbl_T {
    HRESULT (WINAPI *QueryInterface)(ID3D11FLG_T *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ID3D11FLG_T *);
    ULONG (WINAPI *Release)(ID3D11FLG_T *);
    HRESULT (WINAPI *CreateModuleInstance)(ID3D11FLG_T *, void **, ID3DBlob_T **);
    HRESULT (WINAPI *SetInputSignature)(ID3D11FLG_T *, const void *, UINT, void **);
    HRESULT (WINAPI *SetOutputSignature)(ID3D11FLG_T *, const void *, UINT, void **);
    HRESULT (WINAPI *CallFunction)(ID3D11FLG_T *, const char *, void *, const char *, void **);
    HRESULT (WINAPI *PassValue)(ID3D11FLG_T *, void *, INT, void *, INT);
    HRESULT (WINAPI *PassValueWithSwizzle)(ID3D11FLG_T *, void *, INT, const char *, void *, INT, const char *);
    HRESULT (WINAPI *GetLastError)(ID3D11FLG_T *, ID3DBlob_T **);
    HRESULT (WINAPI *GenerateHlsl)(ID3D11FLG_T *, UINT, ID3DBlob_T **);
} ID3D11FLGVtbl_T;
struct ID3D11FLG_T { const ID3D11FLGVtbl_T *lpVtbl; };

static void test_d3dcompiler(void)
{
    typedef HRESULT (WINAPI *pfn_Compile)(const void *, SIZE_T, const char *, const void *, void *, const char *, const char *, UINT, UINT, ID3DBlob_T **, ID3DBlob_T **);
    typedef HRESULT (WINAPI *pfn_Disassemble)(const void *, SIZE_T, UINT, const char *, ID3DBlob_T **);
    typedef HRESULT (WINAPI *pfn_DisasmRegion)(const void *, SIZE_T, UINT, const char *, SIZE_T, SIZE_T, SIZE_T *, ID3DBlob_T **);
    typedef HRESULT (WINAPI *pfn_GetOffsets)(const void *, SIZE_T, UINT, SIZE_T, SIZE_T, SIZE_T *, SIZE_T *);
    typedef HRESULT (WINAPI *pfn_CreateFLG)(UINT, ID3D11FLG_T **);

    HMODULE h = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(h != NULL, "LoadLibrary(d3dcompiler_47.dll)");
    if (!h) return;
    pfn_Compile pCompile = (pfn_Compile)(void *)GetProcAddress(h, "D3DCompile");
    pfn_Disassemble pDisasm = (pfn_Disassemble)(void *)GetProcAddress(h, "D3DDisassemble");
    pfn_DisasmRegion pDisasmReg = (pfn_DisasmRegion)(void *)GetProcAddress(h, "D3DDisassembleRegion");
    pfn_GetOffsets pGetOff = (pfn_GetOffsets)(void *)GetProcAddress(h, "D3DGetTraceInstructionOffsets");
    pfn_CreateFLG pCreateFLG = (pfn_CreateFLG)(void *)GetProcAddress(h, "D3DCreateFunctionLinkingGraph");

    /* Standard file include + Disassemble with comments + DisassembleRegion */
    char tmpdir[MAX_PATH], incpath[MAX_PATH], mainpath[MAX_PATH];
    if (pCompile && GetTempPathA(MAX_PATH, tmpdir)) {
        snprintf(incpath, sizeof(incpath), "%s\\h76_inc_%lu.hlsli", tmpdir, (unsigned long)GetCurrentProcessId());
        snprintf(mainpath, sizeof(mainpath), "%s\\h76_main_%lu.hlsl", tmpdir, (unsigned long)GetCurrentProcessId());
        FILE *f = fopen(incpath, "wb");
        if (f) { fputs("float4 get_val() { return float4(1,0,0,1); }\n", f); fclose(f); }

        char src[256];
        snprintf(src, sizeof(src), "#include \"h76_inc_%lu.hlsli\"\nfloat4 main() : SV_Target { return get_val(); }\n",
                 (unsigned long)GetCurrentProcessId());
        ID3DBlob_T *code = NULL, *err = NULL;
        HRESULT hr = pCompile(src, strlen(src), mainpath, NULL, (void *)(ULONG_PTR)1 /* D3D_COMPILE_STANDARD_FILE_INCLUDE */,
                              "main", "ps_4_0", 0, 0, &code, &err);
        if (err) err->lpVtbl->Release(err);
        CHECK((hr == S_OK && code != NULL) || hr == HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND),
              "D3DCompile(STANDARD_INCLUDE) hr=0x%08lx", (unsigned long)hr);
        if (code) {
            if (pDisasm) {
                ID3DBlob_T *dis = NULL;
                hr = pDisasm(code->lpVtbl->GetBufferPointer(code), code->lpVtbl->GetBufferSize(code), 0,
                             "line1\r\n// already\nline3", &dis);
                CHECK(hr == S_OK && dis != NULL, "D3DDisassemble(comments) hr=0x%08lx", (unsigned long)hr);
                if (dis) {
                    const char *t = (const char *)dis->lpVtbl->GetBufferPointer(dis);
                    CHECK(t && strstr(t, "// line1") && strstr(t, "// already") && strstr(t, "// line3"),
                          "D3DDisassemble comments present");
                    dis->lpVtbl->Release(dis);
                }
            }
            if (pGetOff && pDisasmReg) {
                SIZE_T offs[16], total = 0;
                hr = pGetOff(code->lpVtbl->GetBufferPointer(code), code->lpVtbl->GetBufferSize(code), 0, 0, 16, offs, &total);
                CHECK(hr == S_OK && total >= 1, "D3DGetTraceInstructionOffsets hr=0x%08lx total=%zu", (unsigned long)hr, (size_t)total);
                if (hr == S_OK && total >= 1) {
                    SIZE_T fin = 0;
                    ID3DBlob_T *rblob = NULL;
                    hr = pDisasmReg(code->lpVtbl->GetBufferPointer(code), code->lpVtbl->GetBufferSize(code),
                                    0x10 | 0x20 /* INST_NUM | INST_OFFSET */, "region_cmt", offs[0], total, &fin, &rblob);
                    CHECK(hr == S_OK && rblob != NULL, "D3DDisassembleRegion hr=0x%08lx", (unsigned long)hr);
                    if (rblob) {
                        const char *t = (const char *)rblob->lpVtbl->GetBufferPointer(rblob);
                        CHECK(t && strstr(t, "// region_cmt"), "D3DDisassembleRegion comment present");
                        rblob->lpVtbl->Release(rblob);
                    }
                    /* Edge case: start_offset == stream_end && num_insts == 0 */
                    ID3DBlob_T *eblob = NULL;
                    SIZE_T fin2 = 0;
                    hr = pDisasmReg(code->lpVtbl->GetBufferPointer(code), code->lpVtbl->GetBufferSize(code),
                                    0, "end_cmt", fin, 0, &fin2, &eblob);
                    CHECK(hr == S_OK && eblob != NULL && fin2 == fin, "D3DDisassembleRegion(end,0) hr=0x%08lx", (unsigned long)hr);
                    if (eblob) {
                        const char *t = (const char *)eblob->lpVtbl->GetBufferPointer(eblob);
                        CHECK(t && strstr(t, "// end_cmt"), "D3DDisassembleRegion(end,0) comment present");
                        eblob->lpVtbl->Release(eblob);
                    }
                }
            }
            code->lpVtbl->Release(code);
        } else if (pGetOff && pDisasmReg) {
            /* Minimal valid DXBC container with 1-instruction SM4 SHDR chunk (ret) so i386 without lib32-vkd3d
             * still exercises D3DDisassembleRegion, append_comments, and format_sm4_inst_fallback. */
            static const uint32_t mini_dxbc[] = {
                0x43425844u, /* 'DXBC' */
                0, 0, 0, 0,  /* checksum (not validated by parse_shdr_insts) */
                1,           /* version */
                56,          /* total_size = 32 + 4 + 8 + 12 */
                1,           /* chunk_count */
                36,          /* chunk_offset[0] */
                0x52444853u, /* 'SHDR' */
                12,          /* chunk_size (3 dwords: ver, len, ret) */
                0x00000040u, /* ps_4_0 */
                3,           /* total dwords */
                0x0100003Eu  /* D3D10_SB_OPCODE_RET (opcode=0x3e, len=1 in bits 24..30) */
            };
            SIZE_T offs[4], total = 0, fin = 0;
            hr = pGetOff(mini_dxbc, sizeof(mini_dxbc), 0, 0, 4, offs, &total);
            CHECK(hr == S_OK && total == 1, "mini DXBC GetTraceInstructionOffsets hr=0x%08lx total=%zu", (unsigned long)hr, (size_t)total);
            if (hr == S_OK && total == 1) {
                ID3DBlob_T *rblob = NULL;
                hr = pDisasmReg(mini_dxbc, sizeof(mini_dxbc), 0x10 | 0x20, "mini_cmt\n// keep", offs[0], 1, &fin, &rblob);
                CHECK(hr == S_OK && rblob != NULL, "mini DXBC DisassembleRegion hr=0x%08lx", (unsigned long)hr);
                if (rblob) {
                    const char *t = (const char *)rblob->lpVtbl->GetBufferPointer(rblob);
                    CHECK(t && strstr(t, "// mini_cmt") && strstr(t, "// keep") && strstr(t, "ret"),
                          "mini DXBC DisassembleRegion output");
                    rblob->lpVtbl->Release(rblob);
                }
            }
        }
        DeleteFileA(incpath);
    }

    /* d3dcompiler_link.cpp: GenerateHlsl / GetLastError / CallFunction bad-output pointer safety */
    if (pCreateFLG) {
        ID3D11FLG_T *flg = NULL;
        HRESULT hr = pCreateFLG(0, &flg);
        CHECK(hr == S_OK && flg != NULL, "D3DCreateFunctionLinkingGraph hr=0x%08lx", (unsigned long)hr);
        if (flg) {
            void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
            if (ro) {
                CHECK(flg->lpVtbl->GenerateHlsl(flg, 0, (ID3DBlob_T **)ro) == E_INVALIDARG, "FLG::GenerateHlsl(RO)");
                CHECK(flg->lpVtbl->GetLastError(flg, (ID3DBlob_T **)ro) == E_INVALIDARG, "FLG::GetLastError(RO)");
                CHECK(flg->lpVtbl->CallFunction(flg, NULL, NULL, "f", (void **)ro) == E_INVALIDARG, "FLG::CallFunction(RO)");
                VirtualFree(ro, 0, MEM_RELEASE);
            }
            ID3DBlob_T *eb = NULL;
            CHECK(flg->lpVtbl->GetLastError(flg, &eb) == S_OK, "FLG::GetLastError(valid)");
            if (eb) eb->lpVtbl->Release(eb);
            flg->lpVtbl->Release(flg);
        }
    }
    FreeLibrary(h);
}

/* ------------------------------------------------------------------ 7. P1-8: mmdevapi + WinRT MediaDevice */
typedef struct {
    IActivateAudioInterfaceCompletionHandler iface;
    LONG refs;
    HANDLE done;
    HRESULT result;
    IUnknown *unk;
} ActHandler;

static HRESULT STDMETHODCALLTYPE ah_qi(IActivateAudioInterfaceCompletionHandler *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IActivateAudioInterfaceCompletionHandler) || IsEqualIID(iid, &IID_IAgileObject)) {
        *out = This;
        InterlockedIncrement(&((ActHandler *)This)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ah_addref(IActivateAudioInterfaceCompletionHandler *This) { return (ULONG)InterlockedIncrement(&((ActHandler *)This)->refs); }
static ULONG STDMETHODCALLTYPE ah_release(IActivateAudioInterfaceCompletionHandler *This) { return (ULONG)InterlockedDecrement(&((ActHandler *)This)->refs); }
static HRESULT STDMETHODCALLTYPE ah_done(IActivateAudioInterfaceCompletionHandler *This, IActivateAudioInterfaceAsyncOperation *op)
{
    ActHandler *h = (ActHandler *)This;
    IActivateAudioInterfaceAsyncOperation_GetActivateResult(op, &h->result, &h->unk);
    SetEvent(h->done);
    return S_OK;
}
static IActivateAudioInterfaceCompletionHandlerVtbl g_ah_vtbl = { ah_qi, ah_addref, ah_release, ah_done };

static void test_mmdevapi_winrt(void)
{
    typedef __x_ABI_CWindows_CMedia_CDevices_CIMediaDeviceStatics Statics;
    HMODULE h_cb = LoadLibraryA("combase.dll");
    HMODULE h_mm = LoadLibraryA("mmdevapi.dll");
    CHECK(h_cb && h_mm, "LoadLibrary(combase/mmdevapi)");
    if (!h_cb || !h_mm) { if (h_cb) FreeLibrary(h_cb); if (h_mm) FreeLibrary(h_mm); return; }

    typedef HRESULT (WINAPI *pfn_RoInit)(int);
    typedef void (WINAPI *pfn_RoUninit)(void);
    typedef HRESULT (WINAPI *pfn_RoGetAF)(HSTRING, REFIID, void **);
    typedef HRESULT (WINAPI *pfn_WinCreateStr)(LPCWSTR, UINT32, HSTRING *);
    typedef HRESULT (WINAPI *pfn_WinDelStr)(HSTRING);
    typedef PCWSTR (WINAPI *pfn_WinGetBuf)(HSTRING, UINT32 *);
    typedef HRESULT (WINAPI *pfn_ActAsync)(LPCWSTR, REFIID, PROPVARIANT *, IActivateAudioInterfaceCompletionHandler *, IActivateAudioInterfaceAsyncOperation **);

    pfn_RoInit pRoInit = (pfn_RoInit)(void *)GetProcAddress(h_cb, "RoInitialize");
    pfn_RoUninit pRoUninit = (pfn_RoUninit)(void *)GetProcAddress(h_cb, "RoUninitialize");
    pfn_RoGetAF pRoGetAF = (pfn_RoGetAF)(void *)GetProcAddress(h_cb, "RoGetActivationFactory");
    pfn_WinCreateStr pCreateStr = (pfn_WinCreateStr)(void *)GetProcAddress(h_cb, "WindowsCreateString");
    pfn_WinDelStr pDelStr = (pfn_WinDelStr)(void *)GetProcAddress(h_cb, "WindowsDeleteString");
    pfn_WinGetBuf pGetBuf = (pfn_WinGetBuf)(void *)GetProcAddress(h_cb, "WindowsGetStringRawBuffer");
    pfn_ActAsync pActAsync = (pfn_ActAsync)(void *)GetProcAddress(h_mm, "ActivateAudioInterfaceAsync");

    if (pRoInit && pRoUninit && pRoGetAF && pCreateStr && pDelStr && pGetBuf) {
        HRESULT rhr = pRoInit(1 /* RO_INIT_MULTITHREADED */);
        HSTRING cls = NULL;
        const WCHAR *cname = L"Windows.Media.Devices.MediaDevice";
        pCreateStr(cname, (UINT32)wcslen(cname), &cls);
        Statics *st = NULL;
        HRESULT hr = pRoGetAF(cls, &IID___x_ABI_CWindows_CMedia_CDevices_CIMediaDeviceStatics, (void **)&st);
        pDelStr(cls);
        CHECK(hr == S_OK && st != NULL, "RoGetActivationFactory(MediaDevice) hr=0x%08lx", (unsigned long)hr);
        if (st) {
            HSTRING s1 = NULL, s2 = NULL, s3 = NULL, def_r = NULL, def_c = NULL;
            CHECK(st->lpVtbl->GetAudioRenderSelector(st, &s1) == S_OK && s1 != NULL &&
                  wcsstr(pGetBuf(s1, NULL), L"E6327CAD-DCEC-4949-AE8A-991E976A79D2") != NULL, "GetAudioRenderSelector");
            CHECK(st->lpVtbl->GetAudioCaptureSelector(st, &s2) == S_OK && s2 != NULL &&
                  wcsstr(pGetBuf(s2, NULL), L"2EEF81BE-33FA-4800-9670-1CD474972C3F") != NULL, "GetAudioCaptureSelector");
            CHECK(st->lpVtbl->GetVideoCaptureSelector(st, &s3) == S_OK && s3 != NULL &&
                  wcsstr(pGetBuf(s3, NULL), L"E5323777-F976-4F5B-9B55-B94699C46E44") != NULL, "GetVideoCaptureSelector");
            CHECK(st->lpVtbl->GetDefaultAudioRenderId(st, 0, &def_r) == S_OK && def_r != NULL, "GetDefaultAudioRenderId");
            CHECK(st->lpVtbl->GetDefaultAudioCaptureId(st, 0, &def_c) == S_OK, "GetDefaultAudioCaptureId");

            /* Activate via SWD device interface path (exercises resolve() guarded std::u16string id) */
            if (pActAsync && def_r) {
                ActHandler ah = { { &g_ah_vtbl }, 1, CreateEventW(NULL, TRUE, FALSE, NULL), E_FAIL, NULL };
                IActivateAudioInterfaceAsyncOperation *op = NULL;
                hr = pActAsync(pGetBuf(def_r, NULL), &IID_IAudioClient, NULL, &ah.iface, &op);
                CHECK(hr == S_OK && op != NULL, "ActivateAudioInterfaceAsync(SWD) hr=0x%08lx", (unsigned long)hr);
                if (hr == S_OK && op) {
                    CHECK(WaitForSingleObject(ah.done, 5000) == WAIT_OBJECT_0 && ah.result == S_OK && ah.unk != NULL,
                          "ActivateAudioInterfaceAsync(SWD) res=0x%08lx", (unsigned long)ah.result);
                    if (ah.unk) IUnknown_Release(ah.unk);
                    IActivateAudioInterfaceAsyncOperation_Release(op);
                }
                CloseHandle(ah.done);

                /* Mismatched class GUID on SWD path -> E_INVALIDARG */
                ActHandler ah2 = { { &g_ah_vtbl }, 1, CreateEventW(NULL, TRUE, FALSE, NULL), S_OK, NULL };
                op = NULL;
                hr = pActAsync(L"\\\\?\\SWD#MMDEVAPI#{0.0.0.00000000}.{11111111-1111-1111-1111-111111111111}#{2eef81be-33fa-4800-9670-1cd474972c3f}",
                               &IID_IAudioClient, NULL, &ah2.iface, &op);
                if (hr == S_OK && op) {
                    CHECK(WaitForSingleObject(ah2.done, 5000) == WAIT_OBJECT_0 && ah2.result == E_INVALIDARG,
                          "ActivateAudioInterfaceAsync(bad class) res=0x%08lx", (unsigned long)ah2.result);
                    if (ah2.unk) IUnknown_Release(ah2.unk);
                    IActivateAudioInterfaceAsyncOperation_Release(op);
                }
                CloseHandle(ah2.done);
            }

            if (s1) pDelStr(s1);
            if (s2) pDelStr(s2);
            if (s3) pDelStr(s3);
            if (def_r) pDelStr(def_r);
            if (def_c) pDelStr(def_c);
            st->lpVtbl->Release(st);
        }
        if (SUCCEEDED(rhr)) pRoUninit();
    }
    FreeLibrary(h_mm);
    FreeLibrary(h_cb);
}

/* ------------------------------------------------------------------ 8. P1-9: winmm_midi fixed name[32] */
static void test_winmm_midi(void)
{
    UINT nout = midiOutGetNumDevs();
    CHECK(nout >= 1, "midiOutGetNumDevs=%u", nout);
    MIDIOUTCAPSW c0, cm;
    memset(&c0, 0, sizeof(c0));
    memset(&cm, 0, sizeof(cm));
    CHECK(midiOutGetDevCapsW(MIDI_MAPPER, &cm, sizeof(cm)) == MMSYSERR_NOERROR &&
          wcscmp(cm.szPname, L"Microsoft MIDI Mapper") == 0, "midiOutGetDevCapsW(MAPPER)");
    CHECK(midiOutGetDevCapsW(0, &c0, sizeof(c0)) == MMSYSERR_NOERROR &&
          wcscmp(c0.szPname, L"Microsoft GS Wavetable Synth") == 0, "midiOutGetDevCapsW(0)");

    HMIDIOUT mo = NULL;
    MMRESULT mr = midiOutOpen(&mo, 0, 0, 0, CALLBACK_NULL);
    CHECK(mr == MMSYSERR_NOERROR && mo != NULL, "midiOutOpen(0) mr=%u", mr);
    if (mo) midiOutClose(mo);

    UINT nin = midiInGetNumDevs();
    for (UINT i = 0; i < nin; i++) {
        MIDIINCAPSW ci;
        memset(&ci, 0, sizeof(ci));
        CHECK(midiInGetDevCapsW(i, &ci, sizeof(ci)) == MMSYSERR_NOERROR, "midiInGetDevCapsW(%u)", i);
    }
}

/* ------------------------------------------------------------------ 9. P1-10: DirectInput all_devices / joy_place */
static const GUID kIID_DI8W = { 0xBF798031, 0x483A, 0x4DA2, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };
static const GUID kIID_DI8A = { 0xBF798030, 0x483A, 0x4DA2, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };
static const GUID kGUID_DEVCLASS_HIDCLASS = { 0x745A17A0, 0x74D3, 0x11D0, { 0xB6, 0xFE, 0x00, 0xA0, 0xC9, 0x0F, 0x57, 0xDA } };

static BOOL CALLBACK di_enum_w(LPCDIDEVICEINSTANCEW inst, LPVOID ctx)
{
    (void)inst;
    (*(int *)ctx)++;
    return DIENUM_CONTINUE;
}
static BOOL CALLBACK di_enum_sem_w(LPCDIDEVICEINSTANCEW inst, LPDIRECTINPUTDEVICE8W dev, DWORD flags, DWORD rem, LPVOID ctx)
{
    (void)inst; (void)flags; (void)rem;
    if (dev) {
        IDirectInputDevice8_AddRef(dev);
        IDirectInputDevice8_Release(dev);
    }
    (*(int *)ctx)++;
    return DIENUM_CONTINUE;
}

static void test_dinput_enum(void)
{
    typedef HRESULT (WINAPI *pfn_DI8Create)(HINSTANCE, DWORD, REFIID, LPVOID *, LPUNKNOWN);
    HMODULE h = LoadLibraryA("dinput8.dll");
    CHECK(h != NULL, "LoadLibrary(dinput8.dll)");
    if (!h) return;
    pfn_DI8Create pCreate = (pfn_DI8Create)(void *)GetProcAddress(h, "DirectInput8Create");
    if (!pCreate) { FreeLibrary(h); return; }

    IDirectInput8W *diw = NULL;
    HRESULT hr = pCreate(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &kIID_DI8W, (void **)&diw, NULL);
    CHECK(hr == DI_OK && diw != NULL, "DI8Create(W) hr=0x%08lx", (unsigned long)hr);
    if (diw) {
        int cnt = 0;
        hr = IDirectInput8_EnumDevices(diw, DI8DEVCLASS_ALL, di_enum_w, &cnt, DIEDFL_ALLDEVICES);
        CHECK(hr == DI_OK && cnt >= 2, "EnumDevices(W) hr=0x%08lx cnt=%d", (unsigned long)hr, cnt);

        CHECK(IDirectInput8_GetDeviceStatus(diw, &GUID_SysMouse) == DI_OK, "GetDeviceStatus(Mouse)");
        CHECK(IDirectInput8_GetDeviceStatus(diw, &GUID_SysKeyboard) == DI_OK, "GetDeviceStatus(Keyboard)");
        CHECK(IDirectInput8_GetDeviceStatus(diw, &kIID_DI8A) == DIERR_DEVICENOTREG, "GetDeviceStatus(bogus)");

        IDirectInputDevice8W *dev = NULL;
        CHECK(IDirectInput8_CreateDevice(diw, &GUID_SysMouseEm, &dev, NULL) == DI_OK && dev != NULL, "CreateDevice(SysMouseEm)");
        if (dev) { IDirectInputDevice8_Release(dev); dev = NULL; }
        CHECK(IDirectInput8_CreateDevice(diw, &GUID_SysKeyboardEm, &dev, NULL) == DI_OK && dev != NULL, "CreateDevice(SysKeyboardEm)");
        if (dev) { IDirectInputDevice8_Release(dev); dev = NULL; }

        GUID found = { 0 };
        hr = IDirectInput8_FindDevice(diw, &kGUID_DEVCLASS_HIDCLASS, L"NonExistentPadXYZ", &found);
        CHECK(hr == DIERR_DEVICENOTREG, "FindDevice(nonexistent) hr=0x%08lx", (unsigned long)hr);

        DIACTIONFORMATW af;
        memset(&af, 0, sizeof(af));
        af.dwSize = sizeof(af);
        af.dwActionSize = sizeof(DIACTIONW);
        af.guidActionMap = kIID_DI8W;
        int scnt = 0;
        hr = IDirectInput8_EnumDevicesBySemantics(diw, NULL, &af, di_enum_sem_w, &scnt, DIEDBSFL_AVAILABLEDEVICES);
        CHECK(hr == DI_OK && scnt >= 2, "EnumDevicesBySemantics hr=0x%08lx scnt=%d", (unsigned long)hr, scnt);

        IDirectInput8_Release(diw);
    }
    FreeLibrary(h);
}

/* ------------------------------------------------------------------ 10. P2-1 + P2-4: XInput */
static void test_xinput(void)
{
    typedef DWORD (WINAPI *pfn_GetState)(DWORD, XINPUT_STATE *);
    typedef DWORD (WINAPI *pfn_GetCaps)(DWORD, DWORD, XINPUT_CAPABILITIES *);
    typedef DWORD (WINAPI *pfn_GetBat)(DWORD, BYTE, XINPUT_BATTERY_INFORMATION *);
    HMODULE h = LoadLibraryA("xinput1_4.dll");
    CHECK(h != NULL, "LoadLibrary(xinput1_4.dll)");
    if (!h) return;
    pfn_GetState pState = (pfn_GetState)(void *)GetProcAddress(h, "XInputGetState");
    pfn_GetCaps pCaps = (pfn_GetCaps)(void *)GetProcAddress(h, "XInputGetCapabilities");
    pfn_GetBat pBat = (pfn_GetBat)(void *)GetProcAddress(h, "XInputGetBatteryInformation");
    CHECK(pState && pCaps && pBat, "XInput exports");
    for (DWORD i = 0; i < 4; i++) {
        XINPUT_STATE st;
        XINPUT_CAPABILITIES caps;
        XINPUT_BATTERY_INFORMATION bi;
        DWORD r1 = pState(i, &st);
        DWORD r2 = pCaps(i, 0, &caps);
        DWORD r3 = pBat(i, BATTERY_DEVTYPE_GAMEPAD, &bi);
        CHECK(r1 == ERROR_SUCCESS || r1 == ERROR_DEVICE_NOT_CONNECTED, "XInputGetState(%lu)=%lu", (unsigned long)i, (unsigned long)r1);
        CHECK(r2 == ERROR_SUCCESS || r2 == ERROR_DEVICE_NOT_CONNECTED, "XInputGetCaps(%lu)=%lu", (unsigned long)i, (unsigned long)r2);
        CHECK(r3 == ERROR_SUCCESS || r3 == ERROR_DEVICE_NOT_CONNECTED, "XInputGetBat(%lu)=%lu", (unsigned long)i, (unsigned long)r3);
    }
    FreeLibrary(h);
}

/* ------------------------------------------------------------------ 11. P2-2: GetRawInputDeviceList */
static void test_rawinput_list(void)
{
    UINT n = 0;
    UINT r = GetRawInputDeviceList(NULL, &n, sizeof(RAWINPUTDEVICELIST));
    CHECK(r == 0 && n >= 2, "GetRawInputDeviceList(size) r=%u n=%u", r, n);

    RAWINPUTDEVICELIST one;
    UINT cap1 = 1;
    SetLastError(0);
    r = GetRawInputDeviceList(&one, &cap1, sizeof(RAWINPUTDEVICELIST));
    CHECK(r == (UINT)-1 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cap1 == n,
          "GetRawInputDeviceList(small) r=%u gle=%lu cap1=%u", r, (unsigned long)GetLastError(), cap1);

    RAWINPUTDEVICELIST *arr = (RAWINPUTDEVICELIST *)calloc(n, sizeof(RAWINPUTDEVICELIST));
    CHECK(arr != NULL, "calloc raw list");
    if (arr) {
        UINT cap = n;
        r = GetRawInputDeviceList(arr, &cap, sizeof(RAWINPUTDEVICELIST));
        CHECK(r == n && arr[0].dwType == RIM_TYPEMOUSE && arr[1].dwType == RIM_TYPEKEYBOARD,
              "GetRawInputDeviceList(full) r=%u t0=%lu t1=%lu", r, (unsigned long)arr[0].dwType, (unsigned long)arr[1].dwType);
        free(arr);
    }
}

int main(void)
{
    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_dsound_getformat();
    test_dsound_capture();
    test_winmm_wave();
    test_winmm_mci();
    test_d3drm_save_and_arrays();
    test_d3dcompiler();
    test_mmdevapi_winrt();
    test_winmm_midi();
    test_dinput_enum();
    test_xinput();
    test_rawinput_list();
    if (SUCCEEDED(co)) CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H76_P1_WSI_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H76_P1_WSI_1440 OK\n");
    return 0;
}
