/*
 * Dual-arch regression tests for Bug Hunt 70 Domain-2 findings:
 *   - H70-AV-03: AudioClient (QI, GetBufferSize, GetStreamLatency, GetCurrentPadding,
 *     IsFormatSupported, GetDevicePeriod, IsOffloadCapable, GetBufferSizeLimits,
 *     GetCurrentSharedModeEnginePeriod), mfsource (MFRegisterLocalSchemeHandler /
 *     MFRegisterLocalByteStreamHandler), misc (SHGetKnownFolderPath, SHCreateDirectoryExW/A,
 *     SHCreateDirectory), pathcch (PathCchIsRoot, PathCchSkipRoot, PathCchStripToRoot),
 *     msi_package (MsiEvaluateConditionW/A, MsiDoActionW/A, MsiSequenceW/A),
 *     rpcrt4_ext (RpcNetworkIsProtseqValidA/W), p3_zero_empty (ConvertObjDescriptor + svrapi)
 *   - H70-AV-04 & overlapping H70-AV-01 / H70-LIM-01: uxtheme_ext (SetWindowThemeAttribute),
 *     credman (CredUnmarshalCredentialW/A, CredIsMarshaledCredentialW/A),
 *     advapi32_sec_audit_ext (ConvertAccessToSecurityDescriptorW/A, GetAccessPermissionsForObjectW/A),
 *     dhcpcsvc (DhcpRenewIpAddressLease, DhcpReleaseIpAddressLease),
 *     p3_kernel_sat (WofSetFileDataLocation), user32_rim_inject_ext (UpdateWindowInputSinkHints),
 *     p4_satellites (MimeOleFindCharset, CryptExtAddPFXW, PIDGenSimpA)
 *   - P3 notes: GetCurrentProcessorNumberEx (tt_poke TOCTOU), CheckTokenMembership /
 *     CheckTokenMembershipEx (cross-page AV exact fault address parity via tt_poke +
 *     tt_raise_guest_fault)
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <initguid.h>
#include <windows.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static jmp_buf g_veh_jmp;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static volatile DWORD g_veh_nparams = 0;
static volatile ULONG_PTR g_veh_info[2] = { 0, 0 };

static LONG CALLBACK catch_veh(EXCEPTION_POINTERS *ep)
{
    if (InterlockedCompareExchange(&g_veh_armed, 0, 1) == 1) {
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        g_veh_nparams = ep->ExceptionRecord->NumberParameters;
        g_veh_info[0] = g_veh_nparams > 0 ? ep->ExceptionRecord->ExceptionInformation[0] : 0;
        g_veh_info[1] = g_veh_nparams > 1 ? ep->ExceptionRecord->ExceptionInformation[1] : 0;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define EXPECT_AV(label, want_rw, want_addr, expr) do { \
    g_veh_code = 0; g_veh_nparams = 0; g_veh_info[0] = 0xDEAD; g_veh_info[1] = 0xDEAD; \
    InterlockedExchange(&g_veh_armed, 1); \
    if (setjmp(g_veh_jmp) == 0) { \
        (void)(expr); \
        InterlockedExchange(&g_veh_armed, 0); \
        CHECK(0, "%s: expected AV, did not fault", (label)); \
    } else { \
        CHECK(g_veh_code == (DWORD)STATUS_ACCESS_VIOLATION, "%s: code=%#lx", (label), (unsigned long)g_veh_code); \
        CHECK(g_veh_nparams >= 2, "%s: nparams=%lu", (label), (unsigned long)g_veh_nparams); \
        CHECK(g_veh_info[0] == (ULONG_PTR)(want_rw), "%s: rw=%llu want=%llu", \
              (label), (unsigned long long)g_veh_info[0], (unsigned long long)(want_rw)); \
        CHECK(g_veh_info[1] == (ULONG_PTR)(want_addr), "%s: addr=%#llx want=%#llx", \
              (label), (unsigned long long)g_veh_info[1], (unsigned long long)(want_addr)); \
    } \
} while (0)

static void *g_unmapped = NULL;
static BYTE *g_ro_page = NULL;
static BYTE *g_pair = NULL; /* page 0 RW, page 1 NOACCESS */

typedef HRESULT (WINAPI *pfn_CoInitializeEx)(LPVOID, DWORD);
typedef void    (WINAPI *pfn_CoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_CoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);
typedef void    (WINAPI *pfn_CoTaskMemFree)(LPVOID);

static pfn_CoInitializeEx   pCoInitializeEx;
static pfn_CoUninitialize   pCoUninitialize;
static pfn_CoCreateInstance pCoCreateInstance;
static pfn_CoTaskMemFree    pCoTaskMemFree;

static void test_audio_client(void)
{
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = pCoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL,
                                   &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "CoCreateInstance MMDeviceEnumerator hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !en) return;

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(hr == S_OK && dev != NULL, "GetDefaultAudioEndpoint hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !dev) { IMMDeviceEnumerator_Release(en); return; }

    IAudioClient *ac = NULL;
    hr = IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
    CHECK(hr == S_OK && ac != NULL, "IMMDevice::Activate IAudioClient hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !ac) { IMMDevice_Release(dev); IMMDeviceEnumerator_Release(en); return; }

    void *pv = (void *)0x1234;
    hr = IAudioClient_QueryInterface(ac, (REFIID)g_unmapped, &pv);
    CHECK(hr == E_POINTER && pv == NULL, "AudioClient::QI(unmapped iid) hr=%#lx pv=%p", (unsigned long)hr, pv);
    hr = IAudioClient_QueryInterface(ac, &IID_IAudioClient, (void **)g_ro_page);
    CHECK(hr == E_POINTER, "AudioClient::QI(RO out) hr=%#lx", (unsigned long)hr);

    REFERENCE_TIME def_p = 123, min_p = 456;
    hr = IAudioClient_GetDevicePeriod(ac, (REFERENCE_TIME *)g_ro_page, &min_p);
    CHECK(hr == E_POINTER && min_p == 456, "GetDevicePeriod(RO def) hr=%#lx min=%lld", (unsigned long)hr, (long long)min_p);
    hr = IAudioClient_GetDevicePeriod(ac, &def_p, (REFERENCE_TIME *)g_ro_page);
    CHECK(hr == E_POINTER && def_p == 123, "GetDevicePeriod(RO min) hr=%#lx def=%lld", (unsigned long)hr, (long long)def_p);
    hr = IAudioClient_GetDevicePeriod(ac, &def_p, &min_p);
    CHECK(hr == S_OK && def_p > 0 && min_p > 0, "GetDevicePeriod(valid) hr=%#lx", (unsigned long)hr);

    WAVEFORMATEX *mix = NULL;
    hr = IAudioClient_GetMixFormat(ac, &mix);
    CHECK(hr == S_OK && mix != NULL, "GetMixFormat hr=%#lx", (unsigned long)hr);
    if (mix) {
        WAVEFORMATEX diff = *mix;
        diff.nSamplesPerSec = (mix->nSamplesPerSec == 48000) ? 44100 : 48000;
        diff.nAvgBytesPerSec = diff.nSamplesPerSec * diff.nBlockAlign;
        diff.cbSize = 0;
        if (diff.wFormatTag == WAVE_FORMAT_EXTENSIBLE) {
            diff.wFormatTag = WAVE_FORMAT_PCM;
            diff.wBitsPerSample = 16;
            diff.nChannels = 2;
            diff.nBlockAlign = 4;
            diff.nAvgBytesPerSec = diff.nSamplesPerSec * 4;
        }
        hr = IAudioClient_IsFormatSupported(ac, AUDCLNT_SHAREMODE_SHARED, &diff, (WAVEFORMATEX **)g_ro_page);
        CHECK(hr == E_POINTER, "IsFormatSupported(RO closest) hr=%#lx", (unsigned long)hr);
        WAVEFORMATEX *closest = NULL;
        hr = IAudioClient_IsFormatSupported(ac, AUDCLNT_SHAREMODE_SHARED, &diff, &closest);
        CHECK(hr == S_FALSE && closest != NULL, "IsFormatSupported(diff valid) hr=%#lx", (unsigned long)hr);
        if (closest) pCoTaskMemFree(closest);

        IAudioClient2 *ac2 = NULL;
        hr = IAudioClient_QueryInterface(ac, &IID_IAudioClient2, (void **)&ac2);
        CHECK(hr == S_OK && ac2 != NULL, "QI IAudioClient2 hr=%#lx", (unsigned long)hr);
        if (ac2) {
            BOOL cap = TRUE;
            hr = IAudioClient2_IsOffloadCapable(ac2, AudioCategory_Other, (BOOL *)g_ro_page);
            CHECK(hr == E_POINTER, "IsOffloadCapable(RO) hr=%#lx", (unsigned long)hr);
            hr = IAudioClient2_IsOffloadCapable(ac2, AudioCategory_Other, &cap);
            CHECK(hr == S_OK && cap == FALSE, "IsOffloadCapable(valid) hr=%#lx cap=%d", (unsigned long)hr, (int)cap);

            REFERENCE_TIME lo = 0, hi = 0;
            hr = IAudioClient2_GetBufferSizeLimits(ac2, mix, TRUE, (REFERENCE_TIME *)g_ro_page, &hi);
            CHECK(hr == E_POINTER, "GetBufferSizeLimits(RO min) hr=%#lx", (unsigned long)hr);
            hr = IAudioClient2_GetBufferSizeLimits(ac2, mix, TRUE, &lo, (REFERENCE_TIME *)g_ro_page);
            CHECK(hr == E_POINTER, "GetBufferSizeLimits(RO max) hr=%#lx", (unsigned long)hr);
            hr = IAudioClient2_GetBufferSizeLimits(ac2, mix, TRUE, &lo, &hi);
            CHECK(hr == S_OK && lo > 0 && hi >= lo, "GetBufferSizeLimits(valid) hr=%#lx", (unsigned long)hr);
            IAudioClient2_Release(ac2);
        }

        IAudioClient3 *ac3 = NULL;
        hr = IAudioClient_QueryInterface(ac, &IID_IAudioClient3, (void **)&ac3);
        CHECK(hr == S_OK && ac3 != NULL, "QI IAudioClient3 hr=%#lx", (unsigned long)hr);
        if (ac3) {
            WAVEFORMATEX *cur_wf = NULL;
            UINT32 cur_p = 0;
            hr = IAudioClient3_GetCurrentSharedModeEnginePeriod(ac3, (WAVEFORMATEX **)g_ro_page, &cur_p);
            CHECK(hr == E_POINTER, "GetCurrentSharedModeEnginePeriod(RO wf) hr=%#lx", (unsigned long)hr);
            hr = IAudioClient3_GetCurrentSharedModeEnginePeriod(ac3, &cur_wf, (UINT32 *)g_ro_page);
            CHECK(hr == E_POINTER, "GetCurrentSharedModeEnginePeriod(RO period) hr=%#lx", (unsigned long)hr);
            hr = IAudioClient3_GetCurrentSharedModeEnginePeriod(ac3, &cur_wf, &cur_p);
            CHECK(hr == S_OK && cur_wf != NULL && cur_p > 0, "GetCurrentSharedModeEnginePeriod(valid) hr=%#lx", (unsigned long)hr);
            if (cur_wf) pCoTaskMemFree(cur_wf);
            IAudioClient3_Release(ac3);
        }

        hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, def_p * 2, 0, mix, NULL);
        CHECK(hr == S_OK, "IAudioClient::Initialize hr=%#lx", (unsigned long)hr);
        if (hr == S_OK) {
            UINT32 sz = 0, pad = 999;
            REFERENCE_TIME lat = -1;
            hr = IAudioClient_GetBufferSize(ac, (UINT32 *)g_ro_page);
            CHECK(hr == E_POINTER, "GetBufferSize(RO) hr=%#lx", (unsigned long)hr);
            hr = IAudioClient_GetBufferSize(ac, &sz);
            CHECK(hr == S_OK && sz > 0, "GetBufferSize(valid) hr=%#lx sz=%u", (unsigned long)hr, sz);

            hr = IAudioClient_GetStreamLatency(ac, (REFERENCE_TIME *)g_ro_page);
            CHECK(hr == E_POINTER, "GetStreamLatency(RO) hr=%#lx", (unsigned long)hr);
            hr = IAudioClient_GetStreamLatency(ac, &lat);
            CHECK(hr == S_OK && lat >= 0, "GetStreamLatency(valid) hr=%#lx", (unsigned long)hr);

            hr = IAudioClient_GetCurrentPadding(ac, (UINT32 *)g_ro_page);
            CHECK(hr == E_POINTER, "GetCurrentPadding(RO) hr=%#lx", (unsigned long)hr);
            hr = IAudioClient_GetCurrentPadding(ac, &pad);
            CHECK(hr == S_OK && pad == 0, "GetCurrentPadding(valid) hr=%#lx pad=%u", (unsigned long)hr, pad);
        }
        pCoTaskMemFree(mix);
    }

    IAudioClient_Release(ac);
    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
}

static void test_mf_misc_path_msi_rpc(void)
{
    /* mfsource.cpp */
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    if (hmf) {
        typedef HRESULT (WINAPI *pfn_reg_scheme)(LPCWSTR, void *);
        typedef HRESULT (WINAPI *pfn_reg_bs)(LPCWSTR, LPCWSTR, void *);
        pfn_reg_scheme reg_scheme = (pfn_reg_scheme)GetProcAddress(hmf, "MFRegisterLocalSchemeHandler");
        pfn_reg_bs reg_bs = (pfn_reg_bs)GetProcAddress(hmf, "MFRegisterLocalByteStreamHandler");
        if (reg_scheme) {
            HRESULT hr = reg_scheme((LPCWSTR)g_unmapped, NULL);
            CHECK(hr == E_INVALIDARG, "MFRegisterLocalSchemeHandler(unmapped) hr=%#lx", (unsigned long)hr);
        }
        if (reg_bs) {
            HRESULT hr = reg_bs((LPCWSTR)g_unmapped, NULL, NULL);
            CHECK(hr == E_INVALIDARG, "MFRegisterLocalByteStreamHandler(unmapped ext) hr=%#lx", (unsigned long)hr);
            hr = reg_bs(NULL, (LPCWSTR)g_unmapped, NULL);
            CHECK(hr == E_INVALIDARG, "MFRegisterLocalByteStreamHandler(unmapped mime) hr=%#lx", (unsigned long)hr);
        }
    }

    /* misc.cpp */
    HMODULE hsh = LoadLibraryA("shell32.dll");
    if (hsh) {
        typedef HRESULT (WINAPI *pfn_kf)(const GUID *, DWORD, HANDLE, PWSTR *);
        typedef int (WINAPI *pfn_shcd)(HWND, LPCWSTR);
        typedef int (WINAPI *pfn_shcdw)(HWND, LPCWSTR, const void *);
        typedef int (WINAPI *pfn_shcda)(HWND, LPCSTR, void *);
        pfn_kf kf = (pfn_kf)GetProcAddress(hsh, "SHGetKnownFolderPath");
        pfn_shcd shcd = (pfn_shcd)GetProcAddress(hsh, "SHCreateDirectory");
        pfn_shcdw shcdw = (pfn_shcdw)GetProcAddress(hsh, "SHCreateDirectoryExW");
        pfn_shcda shcda = (pfn_shcda)GetProcAddress(hsh, "SHCreateDirectoryExA");
        static const GUID kRoaming = { 0x3EB685DB, 0x65F9, 0x4CF6, { 0xA0, 0x3A, 0xE3, 0xEF, 0x65, 0x72, 0x9F, 0x3D } };
        if (kf) {
            PWSTR p = (PWSTR)0x1234;
            CHECK(kf((const GUID *)g_unmapped, 0, NULL, &p) == E_INVALIDARG && p == NULL, "SHGetKnownFolderPath(unmapped id)");
            CHECK(kf(&kRoaming, 0, NULL, (PWSTR *)g_ro_page) == E_INVALIDARG, "SHGetKnownFolderPath(RO out)");
            CHECK(kf(&kRoaming, 0x4000u, NULL, &p) == S_OK && p != NULL, "SHGetKnownFolderPath(valid)");
            if (p) pCoTaskMemFree(p);
        }
        if (shcd) CHECK(shcd(NULL, (LPCWSTR)g_unmapped) == ERROR_NOACCESS, "SHCreateDirectory(unmapped)");
        if (shcdw) CHECK(shcdw(NULL, (LPCWSTR)g_unmapped, NULL) == ERROR_NOACCESS, "SHCreateDirectoryExW(unmapped)");
        if (shcda) CHECK(shcda(NULL, (LPCSTR)g_unmapped, NULL) == ERROR_NOACCESS, "SHCreateDirectoryExA(unmapped)");
    }

    /* pathcch.cpp */
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    if (hk32) {
        typedef BOOL (WINAPI *pfn_is_root)(LPCWSTR);
        typedef HRESULT (WINAPI *pfn_skip_root)(LPCWSTR, LPCWSTR *);
        typedef HRESULT (WINAPI *pfn_strip_root)(LPWSTR, size_t);
        pfn_is_root is_root = (pfn_is_root)GetProcAddress(hk32, "PathCchIsRoot");
        pfn_skip_root skip_root = (pfn_skip_root)GetProcAddress(hk32, "PathCchSkipRoot");
        pfn_strip_root strip_root = (pfn_strip_root)GetProcAddress(hk32, "PathCchStripToRoot");
        if (is_root) {
            CHECK(is_root((LPCWSTR)g_unmapped) == FALSE, "PathCchIsRoot(unmapped)");
            CHECK(is_root(L"C:\\") == TRUE, "PathCchIsRoot(C:\\)");
        }
        if (skip_root) {
            LPCWSTR end = NULL;
            CHECK(skip_root((LPCWSTR)g_unmapped, &end) == E_INVALIDARG, "PathCchSkipRoot(unmapped path)");
            CHECK(skip_root(L"C:\\foo", (LPCWSTR *)g_ro_page) == E_INVALIDARG, "PathCchSkipRoot(RO end)");
            CHECK(skip_root(L"C:\\foo", &end) == S_OK && end && wcscmp(end, L"foo") == 0, "PathCchSkipRoot(valid)");
        }
        if (strip_root) {
            CHECK(strip_root((LPWSTR)g_unmapped, 16) == E_INVALIDARG, "PathCchStripToRoot(unmapped)");
            /* Read-only page containing L"C:\\foo" */
            DWORD oldp = 0;
            VirtualProtect(g_ro_page, 4096, PAGE_READWRITE, &oldp);
            wcscpy((LPWSTR)g_ro_page, L"C:\\foo");
            VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);
            CHECK(strip_root((LPWSTR)g_ro_page, 16) == E_INVALIDARG, "PathCchStripToRoot(RO C:\\foo)");
            WCHAR buf[16] = L"C:\\foo\\bar";
            CHECK(strip_root(buf, 16) == S_OK && wcscmp(buf, L"C:\\") == 0, "PathCchStripToRoot(valid)");
            CHECK(strip_root(buf, 16) == S_FALSE, "PathCchStripToRoot(already root)");
        }
    }

    /* msi_package.cpp */
    HMODULE hmsi = LoadLibraryA("msi.dll");
    if (hmsi) {
        typedef UINT (WINAPI *pfn_seqw)(DWORD, LPCWSTR, int);
        typedef UINT (WINAPI *pfn_seqa)(DWORD, LPCSTR, int);
        pfn_seqw seqw = (pfn_seqw)GetProcAddress(hmsi, "MsiSequenceW");
        pfn_seqa seqa = (pfn_seqa)GetProcAddress(hmsi, "MsiSequenceA");
        if (seqw) CHECK(seqw(1, (LPCWSTR)g_unmapped, 0) == ERROR_INVALID_PARAMETER, "MsiSequenceW(unmapped)");
        if (seqa) CHECK(seqa(1, (LPCSTR)g_unmapped, 0) == ERROR_INVALID_PARAMETER, "MsiSequenceA(unmapped)");
    }

    /* rpcrt4_ext.cpp */
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    if (hrpc) {
        typedef LONG (WINAPI *pfn_ps_a)(LPCSTR);
        typedef LONG (WINAPI *pfn_ps_w)(LPCWSTR);
        pfn_ps_a psa = (pfn_ps_a)GetProcAddress(hrpc, "RpcNetworkIsProtseqValidA");
        pfn_ps_w psw = (pfn_ps_w)GetProcAddress(hrpc, "RpcNetworkIsProtseqValidW");
        if (psa) {
            CHECK(psa((LPCSTR)g_unmapped) == 1704 /* RPC_S_INVALID_RPC_PROTSEQ */, "RpcNetworkIsProtseqValidA(unmapped)");
            CHECK(psa("ncalrpc") == 0, "RpcNetworkIsProtseqValidA(ncalrpc)");
        }
        if (psw) {
            EXPECT_AV("RpcNetworkIsProtseqValidW(unmapped)", 0, (uintptr_t)g_unmapped, psw((LPCWSTR)g_unmapped));
            CHECK(psw(L"ncalrpc") == 0, "RpcNetworkIsProtseqValidW(ncalrpc)");
        }
    }
}

static void test_av04_and_p3(void)
{
    /* p3_zero_empty.cpp: olethk32!ConvertObjDescriptor */
    HMODULE holk = LoadLibraryA("olethk32.dll");
    if (holk) {
        typedef struct {
            ULONG cbSize; GUID clsid; DWORD dwDrawAspect;
            LONG sizel_cx, sizel_cy, pointl_x, pointl_y;
            DWORD dwStatus, dwFullUserTypeName, dwSrcOfCopy;
        } OBJDESC;
        typedef HRESULT (WINAPI *pfn_cod)(const OBJDESC *, OBJDESC **);
        pfn_cod cod = (pfn_cod)GetProcAddress(holk, "ConvertObjDescriptor");
        if (cod) {
            OBJDESC src;
            memset(&src, 0, sizeof(src));
            src.cbSize = sizeof(src);
            OBJDESC *dst = NULL;
            EXPECT_AV("ConvertObjDescriptor(RO ppDst)", 1, (uintptr_t)g_ro_page, cod(&src, (OBJDESC **)g_ro_page));
            CHECK(cod(&src, &dst) == S_OK && dst != NULL && dst->cbSize == sizeof(src), "ConvertObjDescriptor(valid)");
            if (dst) pCoTaskMemFree(dst);
        }
    }

    /* uxtheme_ext.cpp: SetWindowThemeAttribute */
    HMODULE hux = LoadLibraryA("uxtheme.dll");
    if (hux) {
        typedef HRESULT (WINAPI *pfn_swta)(HWND, DWORD, void *, DWORD);
        pfn_swta swta = (pfn_swta)GetProcAddress(hux, "SetWindowThemeAttribute");
        if (swta) {
            DWORD opts[2] = { 1, 1 };
            CHECK(swta(NULL, 1, g_unmapped, sizeof(opts)) == E_INVALIDARG, "SetWindowThemeAttribute(unmapped)");
            CHECK(swta(NULL, 1, opts, sizeof(opts)) == S_OK, "SetWindowThemeAttribute(valid)");
        }
    }

    /* credman.cpp */
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    if (hadv) {
        typedef BOOL (WINAPI *pfn_unm_w)(LPCWSTR, DWORD *, void **);
        typedef BOOL (WINAPI *pfn_unm_a)(LPCSTR, DWORD *, void **);
        typedef BOOL (WINAPI *pfn_ism_w)(LPCWSTR);
        typedef BOOL (WINAPI *pfn_ism_a)(LPCSTR);
        typedef void (WINAPI *pfn_cfree)(void *);
        pfn_unm_w unmw = (pfn_unm_w)GetProcAddress(hadv, "CredUnmarshalCredentialW");
        pfn_unm_a unma = (pfn_unm_a)GetProcAddress(hadv, "CredUnmarshalCredentialA");
        pfn_ism_w ismw = (pfn_ism_w)GetProcAddress(hadv, "CredIsMarshaledCredentialW");
        pfn_ism_a isma = (pfn_ism_a)GetProcAddress(hadv, "CredIsMarshaledCredentialA");
        pfn_cfree cfree = (pfn_cfree)GetProcAddress(hadv, "CredFree");
        /* Valid cert credential: "@@B" + 27 valid cred-b64 chars ('A') */
        const WCHAR *cert_w = L"@@BAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        const char  *cert_a =  "@@BAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        DWORD t = 0; void *out = NULL;
        if (unmw) {
            CHECK(!unmw((LPCWSTR)g_unmapped, &t, &out) && GetLastError() == ERROR_INVALID_PARAMETER, "CredUnmarshalCredentialW(unmapped)");
            CHECK(!unmw(cert_w, (DWORD *)g_ro_page, &out), "CredUnmarshalCredentialW(RO type_out)");
            CHECK(!unmw(cert_w, &t, (void **)g_ro_page), "CredUnmarshalCredentialW(RO out)");
            CHECK(unmw(cert_w, &t, &out) && t == 1 && out != NULL, "CredUnmarshalCredentialW(valid)");
            if (out && cfree) cfree(out);
        }
        if (unma) {
            out = NULL; t = 0;
            CHECK(!unma((LPCSTR)g_unmapped, &t, &out), "CredUnmarshalCredentialA(unmapped)");
            CHECK(unma(cert_a, &t, &out) && t == 1 && out != NULL, "CredUnmarshalCredentialA(valid)");
            if (out && cfree) cfree(out);
        }
        if (ismw) {
            CHECK(!ismw((LPCWSTR)g_unmapped), "CredIsMarshaledCredentialW(unmapped)");
            CHECK(ismw(cert_w), "CredIsMarshaledCredentialW(valid)");
        }
        if (isma) {
            CHECK(!isma((LPCSTR)g_unmapped), "CredIsMarshaledCredentialA(unmapped)");
            CHECK(isma(cert_a), "CredIsMarshaledCredentialA(valid)");
        }

        /* advapi32_sec_audit_ext.cpp */
        typedef DWORD (WINAPI *pfn_c2sd_w)(void *, void *, LPCWSTR, LPCWSTR, void **);
        typedef DWORD (WINAPI *pfn_gap_w)(LPCWSTR, int, LPCWSTR, LPCWSTR, ULONG *, void **, ULONG *, void **, DWORD *);
        pfn_c2sd_w c2sdw = (pfn_c2sd_w)GetProcAddress(hadv, "ConvertAccessToSecurityDescriptorW");
        pfn_gap_w gapw = (pfn_gap_w)GetProcAddress(hadv, "GetAccessPermissionsForObjectW");
        if (c2sdw) {
            void *sd = NULL;
            CHECK(c2sdw(NULL, NULL, NULL, NULL, (void **)g_ro_page) == ERROR_INVALID_PARAMETER, "ConvertAccessToSecurityDescriptorW(RO)");
            CHECK(c2sdw(NULL, NULL, NULL, NULL, &sd) == ERROR_SUCCESS && sd != NULL, "ConvertAccessToSecurityDescriptorW(valid)");
            if (sd) LocalFree(sd);
        }
        if (gapw) {
            ULONG cnt = 0, cctrl = 0; void *info = NULL, *ctrl = NULL; DWORD fl = 0;
            CHECK(gapw(NULL, 1, NULL, NULL, &cnt, (void **)g_ro_page, &cctrl, &ctrl, &fl) == ERROR_INVALID_PARAMETER,
                  "GetAccessPermissionsForObjectW(RO pp_info)");
            CHECK(gapw(NULL, 1, NULL, NULL, &cnt, &info, &cctrl, &ctrl, &fl) == ERROR_SUCCESS && info != NULL && cnt > 0,
                  "GetAccessPermissionsForObjectW(valid)");
            if (info) LocalFree(info);
        }
    }

    /* dhcpcsvc.cpp */
    HMODULE hdhcp = LoadLibraryA("dhcpcsvc.dll");
    if (hdhcp) {
        typedef struct { BYTE *uid; DWORD len; } DUID;
        typedef struct { DUID uid; DWORD ip, mask, srv, lease, obt, t1, t2, exp; } DLEASE;
        typedef DWORD (WINAPI *pfn_renew)(DWORD, DLEASE *, void *, void **);
        typedef DWORD (WINAPI *pfn_rel)(DWORD, DLEASE *);
        pfn_renew renew = (pfn_renew)GetProcAddress(hdhcp, "DhcpRenewIpAddressLease");
        pfn_rel rel = (pfn_rel)GetProcAddress(hdhcp, "DhcpReleaseIpAddressLease");
        DLEASE dl;
        memset(&dl, 0, sizeof(dl));
        dl.uid.uid = (BYTE *)g_unmapped;
        dl.uid.len = 4;
        if (renew) {
            CHECK(renew(0, (DLEASE *)g_unmapped, NULL, NULL) == ERROR_INVALID_PARAMETER, "DhcpRenew(unmapped lease)");
            CHECK(renew(0, &dl, NULL, NULL) == ERROR_INVALID_PARAMETER, "DhcpRenew(unmapped uid)");
        }
        if (rel) {
            CHECK(rel(0, (DLEASE *)g_unmapped) == ERROR_INVALID_PARAMETER, "DhcpRelease(unmapped lease)");
            CHECK(rel(0, &dl) == ERROR_INVALID_PARAMETER, "DhcpRelease(unmapped uid)");
        }
    }

    /* p4_satellites.cpp: MimeOleFindCharset (>128-char name), CryptExtAddPFXW, PIDGenSimpA (>64-char key) */
    HMODULE hinet = LoadLibraryA("inetcomm.dll");
    if (hinet) {
        typedef HRESULT (WINAPI *pfn_fc)(LPCSTR, HANDLE *);
        pfn_fc fc = (pfn_fc)GetProcAddress(hinet, "MimeOleFindCharset");
        if (fc) {
            HANDLE hc = NULL;
            char long_cs[300];
            memset(long_cs, 'x', sizeof(long_cs) - 1);
            long_cs[sizeof(long_cs) - 1] = 0;
            CHECK(fc((LPCSTR)g_unmapped, &hc) == E_INVALIDARG, "MimeOleFindCharset(unmapped)");
            /* >128 chars must NOT return E_INVALIDARG from artificial cap; unknown charset -> MIME_E_NOT_FOUND (0x800CCE05) */
            HRESULT hr = fc(long_cs, &hc);
            CHECK(hr == (HRESULT)0x800CCE05u, "MimeOleFindCharset(300-char) hr=%#lx", (unsigned long)hr);
            CHECK(fc("utf-8", &hc) == S_OK && hc != NULL, "MimeOleFindCharset(utf-8)");
        }
    }
    HMODULE hcext = LoadLibraryA("cryptext.dll");
    if (hcext) {
        typedef HRESULT (WINAPI *pfn_pfxw)(HWND, HINSTANCE, LPCWSTR, int);
        pfn_pfxw pfxw = (pfn_pfxw)GetProcAddress(hcext, "CryptExtAddPFXW");
        if (pfxw) {
            CHECK(pfxw(NULL, NULL, (LPCWSTR)g_unmapped, 0) == E_INVALIDARG, "CryptExtAddPFXW(unmapped)");
            CHECK(pfxw(NULL, NULL, L"test.pfx", 0) == S_OK, "CryptExtAddPFXW(valid)");
        }
    }
    HMODULE hpid = LoadLibraryA("pidgen.dll");
    if (hpid) {
        typedef int (WINAPI *pfn_pid)(LPCSTR, int, int, int, int, int, int, int, int);
        pfn_pid pid = (pfn_pid)GetProcAddress(hpid, "PIDGenSimpA");
        if (pid) {
            char long_key[128];
            memset(long_key, 'A', sizeof(long_key) - 1);
            long_key[sizeof(long_key) - 1] = 0;
            CHECK(pid((LPCSTR)g_unmapped, 0, 0, 0, 0, 0, 0, 0, 0) == 1, "PIDGenSimpA(unmapped)");
            CHECK(pid(long_key, 0, 0, 0, 0, 0, 0, 0, 0) == 0, "PIDGenSimpA(127-char no 64-cap)");
        }
    }

    /* P3 Note 1: GetCurrentProcessorNumberEx (tt_poke TOCTOU) */
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    typedef VOID (WINAPI *pfn_gcpne)(PPROCESSOR_NUMBER);
    pfn_gcpne gcpne = (pfn_gcpne)GetProcAddress(hk32, "GetCurrentProcessorNumberEx");
    if (gcpne) {
        PROCESSOR_NUMBER pn;
        memset(&pn, 0xCC, sizeof(pn));
        gcpne(&pn);
        CHECK(pn.Group == 0 && pn.Reserved == 0, "GetCurrentProcessorNumberEx(valid) g=%u r=%u", pn.Group, pn.Reserved);
        EXPECT_AV("GetCurrentProcessorNumberEx(RO)", 1, (uintptr_t)g_ro_page, gcpne((PPROCESSOR_NUMBER)g_ro_page));
    }

    /* P3 Note 2: CheckTokenMembership & CheckTokenMembershipEx cross-page AV exact fault address parity */
    if (hadv) {
        typedef BOOL (WINAPI *pfn_ctm)(HANDLE, PSID, PBOOL);
        typedef BOOL (WINAPI *pfn_ctmex)(HANDLE, PSID, DWORD, PBOOL);
        pfn_ctm ctm = (pfn_ctm)GetProcAddress(hadv, "CheckTokenMembership");
        HMODULE hkb = GetModuleHandleA("kernelbase.dll");
        pfn_ctmex ctmex = hkb ? (pfn_ctmex)GetProcAddress(hkb, "CheckTokenMembershipEx") : NULL;
        /* Everyone SID S-1-1-0 */
        BYTE everyone_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
        /* Cross-page unaligned BOOL: starts at g_pair + 4094 (2 bytes on RW page, 2 bytes on NOACCESS page) */
        PBOOL xpage_is = (PBOOL)(g_pair + 4094);
        if (ctm) {
            BOOL is_m = FALSE;
            CHECK(ctm(NULL, everyone_sid, &is_m) && is_m == TRUE, "CheckTokenMembership(valid)");
            EXPECT_AV("CheckTokenMembership(cross-page is)", 1, (uintptr_t)(g_pair + 4096), ctm(NULL, everyone_sid, xpage_is));
        }
        if (ctmex) {
            BOOL is_m = FALSE;
            CHECK(ctmex(NULL, everyone_sid, 0, &is_m) && is_m == TRUE, "CheckTokenMembershipEx(valid)");
            EXPECT_AV("CheckTokenMembershipEx(cross-page bad flags)", 1, (uintptr_t)(g_pair + 4096),
                      ctmex(NULL, everyone_sid, 0x10u, xpage_is));
        }
    }
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, catch_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    /* Allocate unmapped (reserved only), read-only page, and RW+NOACCESS page pair */
    g_unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    g_ro_page  = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_pair     = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_unmapped && g_ro_page && g_pair, "VirtualAlloc fixtures");
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_pair + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect page2 NOACCESS");

    HMODULE hole = LoadLibraryA("ole32.dll");
    pCoInitializeEx   = (pfn_CoInitializeEx)GetProcAddress(hole, "CoInitializeEx");
    pCoUninitialize   = (pfn_CoUninitialize)GetProcAddress(hole, "CoUninitialize");
    pCoCreateInstance = (pfn_CoCreateInstance)GetProcAddress(hole, "CoCreateInstance");
    pCoTaskMemFree    = (pfn_CoTaskMemFree)GetProcAddress(hole, "CoTaskMemFree");
    CHECK(pCoInitializeEx && pCoCreateInstance && pCoTaskMemFree, "ole32 exports");

    if (pCoInitializeEx && pCoCreateInstance && pCoTaskMemFree) {
        pCoInitializeEx(NULL, COINIT_MULTITHREADED);
        test_audio_client();
        test_mf_misc_path_msi_rpc();
        test_av04_and_p3();
        if (pCoUninitialize) pCoUninitialize();
    }

    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_fails) {
        fprintf(stderr, "TEST_H70_P0_AV_PROBE_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H70_P0_AV_PROBE_1440 OK\n");
    return 0;
}
