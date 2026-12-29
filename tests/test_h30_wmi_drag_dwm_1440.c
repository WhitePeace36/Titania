#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
    } \
} while (0)

typedef struct IUnkVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} IUnkVtbl;
typedef struct IUnk { const IUnkVtbl *lpVtbl; } IUnk;

typedef HRESULT (WINAPI *fn_DllGetClassObject)(const GUID *, const GUID *, void **);
typedef HRESULT (WINAPI *fn_DwmGetTransportAttributes)(BOOL *, BOOL *, DWORD *);

static const GUID CLSID_WbemLocator_t  = { 0x4590F811, 0x1D3A, 0x11D0, { 0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };
static const GUID CLSID_WbemContext_t  = { 0x674B6698, 0xEE92, 0x11D0, { 0xAD, 0x71, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } };
static const GUID CLSID_Bogus_t        = { 0xDEADBEEF, 0x1234, 0x5678, { 0x9A, 0xBC, 0xDE, 0xF0, 0x12, 0x34, 0x56, 0x78 } };
static const GUID IID_IClassFactory_t  = { 0x00000001, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

/* 1. wmi.cpp (H31-CSW-04 #10): wbemprox/wbemsvc/fastprox DllGetClassObject pointer probing */
static void test_wmi_dll_get_class_object(void)
{
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(noacc != NULL && ro != NULL, "VirtualAlloc probe pages");
    if (!noacc || !ro) return;

    const char *dlls[3] = { "wbem\\wbemprox.dll", "wbem\\wbemsvc.dll", "wbem\\fastprox.dll" };
    for (int i = 0; i < 3; i++) {
        HMODULE mod = LoadLibraryA(dlls[i]);
        CHECK(mod != NULL, "LoadLibraryA wmi dll");
        if (!mod) continue;
        fn_DllGetClassObject fn = (fn_DllGetClassObject)GetProcAddress(mod, "DllGetClassObject");
        CHECK(fn != NULL, "GetProcAddress DllGetClassObject");
        if (!fn) { FreeLibrary(mod); continue; }

        CHECK(fn(&CLSID_WbemLocator_t, &IID_IClassFactory_t, NULL) == E_POINTER, "out=NULL -> E_POINTER");
        CHECK(fn(&CLSID_WbemLocator_t, &IID_IClassFactory_t, (void **)noacc) == E_POINTER, "out=NOACCESS -> E_POINTER");
        CHECK(fn(&CLSID_WbemLocator_t, &IID_IClassFactory_t, (void **)ro) == E_POINTER, "out=RO -> E_POINTER");

        void *out = (void *)(uintptr_t)0x1234;
        CHECK(fn(NULL, &IID_IClassFactory_t, &out) == E_INVALIDARG && out == NULL, "clsid=NULL -> E_INVALIDARG & clears out");
        out = (void *)(uintptr_t)0x1234;
        CHECK(fn((const GUID *)noacc, &IID_IClassFactory_t, &out) == E_INVALIDARG && out == NULL, "clsid=NOACCESS -> E_INVALIDARG");
        out = (void *)(uintptr_t)0x1234;
        CHECK(fn(&CLSID_WbemLocator_t, NULL, &out) == E_INVALIDARG && out == NULL, "iid=NULL -> E_INVALIDARG");
        out = (void *)(uintptr_t)0x1234;
        CHECK(fn(&CLSID_WbemLocator_t, (const GUID *)noacc, &out) == E_INVALIDARG && out == NULL, "iid=NOACCESS -> E_INVALIDARG");

        out = (void *)(uintptr_t)0x1234;
        CHECK(fn(&CLSID_Bogus_t, &IID_IClassFactory_t, &out) == CLASS_E_CLASSNOTAVAILABLE && out == NULL,
              "bogus clsid -> CLASS_E_CLASSNOTAVAILABLE");

        if (i == 0) {
            out = NULL;
            HRESULT hr = fn(&CLSID_WbemLocator_t, &IID_IClassFactory_t, &out);
            CHECK(hr == S_OK && out != NULL, "wbemprox CLSID_WbemLocator -> S_OK");
            if (out) ((IUnk *)out)->lpVtbl->Release(out);
        } else if (i == 2) {
            out = NULL;
            HRESULT hr = fn(&CLSID_WbemContext_t, &IID_IClassFactory_t, &out);
            CHECK(hr == S_OK && out != NULL, "fastprox CLSID_WbemContext -> S_OK");
            if (out) ((IUnk *)out)->lpVtbl->Release(out);
        }
        FreeLibrary(mod);
    }

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(noacc, 0, MEM_RELEASE);
}

/* Write a tiny silent 8 kHz 16-bit mono PCM WAV (20 ms = 160 samples = 320 bytes). */
static BOOL write_tiny_wav(const WCHAR *path)
{
    uint8_t wav[44 + 320];
    memset(wav, 0, sizeof(wav));
    memcpy(wav + 0, "RIFF", 4);
    uint32_t riff_sz = (uint32_t)(sizeof(wav) - 8);
    memcpy(wav + 4, &riff_sz, 4);
    memcpy(wav + 8, "WAVEfmt ", 8);
    uint32_t fmt_sz = 16;
    uint16_t tag = 1, ch = 1, align = 2, bps = 16;
    uint32_t rate = 8000, avg = 16000, data_sz = 320;
    memcpy(wav + 16, &fmt_sz, 4);
    memcpy(wav + 20, &tag, 2);
    memcpy(wav + 22, &ch, 2);
    memcpy(wav + 24, &rate, 4);
    memcpy(wav + 28, &avg, 4);
    memcpy(wav + 32, &align, 2);
    memcpy(wav + 34, &bps, 2);
    memcpy(wav + 36, "data", 4);
    memcpy(wav + 40, &data_sz, 4);

    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, wav, (DWORD)sizeof(wav), &wr, NULL) && wr == sizeof(wav);
    CloseHandle(h);
    return ok;
}

/* 2. winmm_wave.cpp (H30-GUM-09): PlaySoundW SearchPathW & read_alias >1024-WCHAR paths + >256 alias key */
static void test_winmm_playsound_long_paths(void)
{
    WCHAR tmp[MAX_PATH];
    DWORD tlen = GetTempPathW(MAX_PATH, tmp);
    CHECK(tlen > 0 && tlen < MAX_PATH, "GetTempPathW");
    if (!tlen || tlen >= MAX_PATH) return;

    /* Build a nested directory tree > 1120 WCHARs deep (well past the old 1024-WCHAR fixed buffers). */
    WCHAR dir[2048];
    wcscpy(dir, tmp);
    size_t pos = wcslen(dir);
    if (pos && dir[pos - 1] == L'\\') dir[--pos] = 0;

    WCHAR root_dir[MAX_PATH + 64];
    swprintf(root_dir, sizeof(root_dir) / sizeof(WCHAR), L"%ls\\h30_wav_%lu", dir, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(root_dir, NULL) || GetLastError() == ERROR_ALREADY_EXISTS, "create root temp dir");

    WCHAR levels[20][2048];
    int nlevels = 0;
    wcscpy(dir, root_dir);
    for (int i = 0; i < 16 && wcslen(dir) < 1140; i++) {
        WCHAR seg[96];
        swprintf(seg, sizeof(seg) / sizeof(WCHAR),
                 L"\\d%02d_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", i);
        wcscat(dir, seg);
        CHECK(CreateDirectoryW(dir, NULL) || GetLastError() == ERROR_ALREADY_EXISTS, "create deep subdir");
        wcscpy(levels[nlevels++], dir);
    }
    CHECK(wcslen(dir) > 1100, "deep directory exceeds 1100 WCHARs");

    WCHAR wav_path[2200];
    swprintf(wav_path, sizeof(wav_path) / sizeof(WCHAR), L"%ls\\deep_h30_test.wav", dir);
    CHECK(write_tiny_wav(wav_path), "write tiny wav in deep dir");

    /* 2a. SearchPathW path > 1024 WCHARs (no extension -> SearchPathW appends ".wav") */
    DWORD old_path_len = GetEnvironmentVariableW(L"PATH", NULL, 0);
    WCHAR *old_path = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, ((size_t)old_path_len + 1) * sizeof(WCHAR));
    if (old_path && old_path_len) GetEnvironmentVariableW(L"PATH", old_path, old_path_len);
    else if (old_path) old_path[0] = 0;

    size_t new_path_len = wcslen(dir) + 1 + (old_path ? wcslen(old_path) : 0) + 1;
    WCHAR *new_path = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, new_path_len * sizeof(WCHAR));
    CHECK(new_path != NULL, "alloc new PATH");
    if (new_path) {
        swprintf(new_path, new_path_len, L"%ls;%ls", dir, old_path ? old_path : L"");
        CHECK(SetEnvironmentVariableW(L"PATH", new_path), "prepend deep dir to PATH");
        BOOL ok = PlaySoundW(L"deep_h30_test", NULL, SND_FILENAME | SND_NODEFAULT | SND_SYNC);
        CHECK(ok, "PlaySoundW resolves >1100-WCHAR SearchPathW file");
        SetEnvironmentVariableW(L"PATH", old_path && old_path[0] ? old_path : NULL);
        HeapFree(GetProcessHeap(), 0, new_path);
    }
    if (old_path) HeapFree(GetProcessHeap(), 0, old_path);

    /* 2b. read_alias: 230-char alias key (valid <= 255 Win32 key name, > old 208-char truncation)
     *     + >1100-WCHAR expanded env var */
    CHECK(SetEnvironmentVariableW(L"H30_LONG_WAV_DIR", dir), "set H30_LONG_WAV_DIR");
    WCHAR long_alias[256];
    wcscpy(long_alias, L"H30LongAlias_");
    while (wcslen(long_alias) < 230) wcscat(long_alias, L"0123456789abcdef");
    long_alias[230] = 0;

    WCHAR reg_sub[512];
    swprintf(reg_sub, sizeof(reg_sub) / sizeof(WCHAR), L"AppEvents\\Schemes\\Apps\\.Default\\%ls\\.Current", long_alias);
    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, reg_sub, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS, "RegCreateKeyExW long alias");
    if (rc == ERROR_SUCCESS) {
        const WCHAR *env_val = L"%H30_LONG_WAV_DIR%\\deep_h30_test.wav";
        rc = RegSetValueExW(hk, NULL, 0, REG_EXPAND_SZ, (const BYTE *)env_val, (DWORD)((wcslen(env_val) + 1) * sizeof(WCHAR)));
        CHECK(rc == ERROR_SUCCESS, "RegSetValueExW EXPAND_SZ");
        RegCloseKey(hk);

        BOOL ok = PlaySoundW(long_alias, NULL, SND_ALIAS | SND_NODEFAULT | SND_SYNC);
        CHECK(ok, "PlaySoundW resolves 230-char alias with >1100-WCHAR ExpandEnvironmentStringsW");
    }

    /* 2c. read_alias: direct REG_SZ value > 1100 WCHARs (RegGetValueW growth) */
    const WCHAR *alias2 = L"H30DirectLongValAlias";
    WCHAR reg_sub2[256];
    swprintf(reg_sub2, sizeof(reg_sub2) / sizeof(WCHAR), L"AppEvents\\Schemes\\Apps\\.Default\\%ls\\.Current", alias2);
    hk = NULL;
    rc = RegCreateKeyExW(HKEY_CURRENT_USER, reg_sub2, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS, "RegCreateKeyExW direct long val alias");
    if (rc == ERROR_SUCCESS) {
        rc = RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)wav_path, (DWORD)((wcslen(wav_path) + 1) * sizeof(WCHAR)));
        CHECK(rc == ERROR_SUCCESS, "RegSetValueExW >1100-WCHAR REG_SZ");
        RegCloseKey(hk);

        BOOL ok = PlaySoundW(alias2, NULL, SND_ALIAS | SND_NODEFAULT | SND_SYNC);
        CHECK(ok, "PlaySoundW resolves alias with >1100-WCHAR REG_SZ value");
    }

    /* Cleanup registry keys & temp tree */
    RegDeleteKeyW(HKEY_CURRENT_USER, reg_sub);
    WCHAR parent_sub[512];
    swprintf(parent_sub, sizeof(parent_sub) / sizeof(WCHAR), L"AppEvents\\Schemes\\Apps\\.Default\\%ls", long_alias);
    RegDeleteKeyW(HKEY_CURRENT_USER, parent_sub);
    RegDeleteKeyW(HKEY_CURRENT_USER, reg_sub2);
    swprintf(parent_sub, sizeof(parent_sub) / sizeof(WCHAR), L"AppEvents\\Schemes\\Apps\\.Default\\%ls", alias2);
    RegDeleteKeyW(HKEY_CURRENT_USER, parent_sub);
    SetEnvironmentVariableW(L"H30_LONG_WAV_DIR", NULL);

    DeleteFileW(wav_path);
    for (int i = nlevels - 1; i >= 0; i--) RemoveDirectoryW(levels[i]);
    RemoveDirectoryW(root_dir);
}

/* 3. Sanity pin for already-fixed H30-GUM-09 mixer >64 and H30-GUM-12 DwmGetTransportAttributes */
static void test_mixer_and_dwm_sanity(void)
{
    if (mixerGetNumDevs() > 0) {
        HMIXER hs[70];
        int opened = 0;
        for (int i = 0; i < 70; i++) {
            hs[i] = NULL;
            if (mixerOpen(&hs[i], 0, 0, 0, 0) == MMSYSERR_NOERROR && hs[i]) opened++;
        }
        CHECK(opened == 70, "mixerOpen opens >64 handles without artificial cap");
        for (int i = 0; i < 70; i++) if (hs[i]) mixerClose(hs[i]);
    }

    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    CHECK(dwm != NULL, "LoadLibraryA dwmapi.dll");
    if (dwm) {
        fn_DwmGetTransportAttributes fn = (fn_DwmGetTransportAttributes)GetProcAddress(dwm, "DwmGetTransportAttributes");
        CHECK(fn != NULL, "GetProcAddress DwmGetTransportAttributes");
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        if (fn && ro) {
            BOOL rem = 0x12345678;
            DWORD gen = 0x87654321;
            HRESULT hr = fn(&rem, (BOOL *)ro, &gen);
            CHECK(hr == E_INVALIDARG && rem == 0x12345678 && gen == 0x87654321,
                  "DwmGetTransportAttributes does not partially mutate before E_INVALIDARG");
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        FreeLibrary(dwm);
    }
}

int main(void)
{
    test_wmi_dll_get_class_object();
    test_winmm_playsound_long_paths();
    test_mixer_and_dwm_sanity();
    if (g_fail) {
        fprintf(stderr, "TEST_H30_WMI_DRAG_DWM_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H30_WMI_DRAG_DWM_1440 OK\n");
    return 0;
}
