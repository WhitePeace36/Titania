/* Wave 643 real-game regression: CoD Cold War XAudio2 Win10 device interface path resolution
 * (\\?\SWD#MMDEVAPI#<id>#{DEVINTERFACE_AUDIO_RENDER}, {2}.\\?\SWD#MMDEVAPI#<id>#{...},
 * DEVINTERFACE_AUDIO_RENDER, bare endpoint IDs, and XAUDIO2_E_DEVICE_INVALIDATED on bogus IDs). */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <initguid.h>
#include <xaudio2.h>
#include <mmdeviceapi.h>
#include <stdio.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef HRESULT (WINAPI *xa2_create_t)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);

static void check_master_ok(xa2_create_t create, const wchar_t *dev_id, const char *label)
{
    IXAudio2 *xa = NULL;
    IXAudio2MasteringVoice *master = NULL;
    HRESULT hr = create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(hr == S_OK && xa != NULL);
    if (!xa) return;
    hr = IXAudio2_CreateMasteringVoice(xa, &master, 2, 48000, 0, dev_id, NULL, AudioCategory_GameEffects);
    if (hr != S_OK || !master) {
        printf("FAIL [%s]: CreateMasteringVoice('%ls') hr=0x%08lx master=%p\n",
               label, dev_id ? dev_id : L"(null)", (unsigned long)hr, (void *)master);
        fails++;
    }
    if (master) IXAudio2MasteringVoice_DestroyVoice(master);
    IXAudio2_Release(xa);
}

static void check_master_invalidated(xa2_create_t create, const wchar_t *dev_id, const char *label)
{
    IXAudio2 *xa = NULL;
    IXAudio2MasteringVoice *master = NULL;
    HRESULT hr = create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(hr == S_OK && xa != NULL);
    if (!xa) return;
    hr = IXAudio2_CreateMasteringVoice(xa, &master, 2, 48000, 0, dev_id, NULL, AudioCategory_GameEffects);
    if (hr != XAUDIO2_E_DEVICE_INVALIDATED || master != NULL) {
        printf("FAIL [%s]: CreateMasteringVoice('%ls') hr=0x%08lx (want 0x%08lx) master=%p\n",
               label, dev_id ? dev_id : L"(null)", (unsigned long)hr,
               (unsigned long)XAUDIO2_E_DEVICE_INVALIDATED, (void *)master);
        fails++;
    }
    if (master) IXAudio2MasteringVoice_DestroyVoice(master);
    IXAudio2_Release(xa);
}

int main(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));

    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    LPWSTR bare_id = NULL;
    CHECK(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK && en);
    if (en) {
        CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev) == S_OK && dev);
        if (dev) {
            CHECK(IMMDevice_GetId(dev, &bare_id) == S_OK && bare_id && *bare_id);
            IMMDevice_Release(dev);
        }
        IMMDeviceEnumerator_Release(en);
    }

    HMODULE xa2 = LoadLibraryA("xaudio2_9.dll");
    CHECK(xa2 != NULL);
    xa2_create_t create = xa2 ? (xa2_create_t)(void *)GetProcAddress(xa2, "XAudio2Create") : NULL;
    CHECK(create != NULL);

    if (create && bare_id) {
        wchar_t swd_path[256];
        wchar_t swd_prefixed[256];
        wchar_t swd_upper[256];
        wchar_t swd_capture_cls[256];
        _snwprintf(swd_path, 256, L"\\\\?\\SWD#MMDEVAPI#%ls#{e6327cad-dcec-4949-ae8a-991e976a79d2}", bare_id);
        _snwprintf(swd_prefixed, 256, L"{2}.\\\\?\\SWD#MMDEVAPI#%ls#{e6327cad-dcec-4949-ae8a-991e976a79d2}", bare_id);
        _snwprintf(swd_upper, 256, L"\\\\?\\swd#mmdevapi#%ls#{E6327CAD-DCEC-4949-AE8A-991E976A79D2}", bare_id);
        _snwprintf(swd_capture_cls, 256, L"\\\\?\\SWD#MMDEVAPI#%ls#{2eef81be-33fa-4800-9670-1cd474972c3f}", bare_id);

        check_master_ok(create, NULL, "null-default");
        check_master_ok(create, L"", "empty-default");
        check_master_ok(create, bare_id, "bare-endpoint-id");
        check_master_ok(create, L"{e6327cad-dcec-4949-ae8a-991e976a79d2}", "DEVINTERFACE_AUDIO_RENDER");
        check_master_ok(create, L"{E6327CAD-DCEC-4949-AE8A-991E976A79D2}", "DEVINTERFACE_AUDIO_RENDER-upper");
        check_master_ok(create, swd_path, "win10-swd-path");
        check_master_ok(create, swd_prefixed, "win10-swd-prefixed");
        check_master_ok(create, swd_upper, "win10-swd-case-insensitive");

        check_master_invalidated(create, L"{no-such-device}", "bogus-bare");
        check_master_invalidated(create, L"{0.0.0.00000000}.{00000000-0000-0000-0000-000000000000}", "bogus-guid-id");
        check_master_invalidated(create,
            L"\\\\?\\SWD#MMDEVAPI#{0.0.0.00000000}.{00000000-0000-0000-0000-000000000000}#{e6327cad-dcec-4949-ae8a-991e976a79d2}",
            "bogus-swd-id");
        check_master_invalidated(create, swd_capture_cls, "swd-wrong-capture-class");
    }

    if (bare_id) CoTaskMemFree(bare_id);
    if (xa2) FreeLibrary(xa2);
    CoUninitialize();
    if (!fails) printf("REALGAME_643 OK\n");
    return fails != 0;
}
