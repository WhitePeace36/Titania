/*
 * P4 isolated satellite DLLs (Topic 493):
 *   - msdrm.dll         (Windows Rights Management Client: DRMRegisterContent)
 *   - rasdlg.dll        (Remote Access Common Dialog API: RasEntryDlgW)
 *   - msctfmonitor.dll  (TSF Text Services Framework monitor: InitLocalMsCtfMonitor)
 */
#include "titania.h"
#include "com.h"
#include <stdint.h>
#include <string.h>
#include <mutex>

namespace tt_p4_sat {

constexpr DWORD RAS_MAX_ENTRY_NAME_ = 256u;
constexpr DWORD ERROR_INVALID_SIZE_ = 632u;

/* Windows rasdlg.h uses #include <pshpack4.h> */
#pragma pack(push, 4)
struct RASENTRYDLGW_ {
    DWORD     dwSize;
    HWND      hwndOwner;
    DWORD     dwFlags;
    int32_t   xDlg;
    int32_t   yDlg;
    WCHAR     szEntry[RAS_MAX_ENTRY_NAME_ + 1];
    DWORD     dwError;
    ULONG_PTR reserved;
    ULONG_PTR reserved2;
};
#pragma pack(pop)
static_assert(sizeof(RASENTRYDLGW_) == (TT_64 ? 560u : 548u), "RASENTRYDLGW layout mismatch");

/* ---- msdrm.dll state ---- */
struct DRM_CLIENT_VERSION_INFO_ {
    UINT  uStructVersion;
    DWORD dwVersion[4];
    WCHAR wszHierarchy[256];
    WCHAR wszProductId[256];
    WCHAR wszProductDescription[256];
};
static_assert(sizeof(DRM_CLIENT_VERSION_INFO_) == 1556u, "DRM_CLIENT_VERSION_INFO layout mismatch");

static pthread_mutex_t g_msdrm_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_msdrm_content_refs = 0;

/* ---- msctfmonitor.dll state ---- */
static pthread_mutex_t g_ctfmon_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_ctfmon_refs = 0;
static DWORD g_ctfmon_flags = 0;

constexpr DWORD ILMCM_CHECKLAYOUTANDTIPENABLED_ = 0x00000001u;
constexpr DWORD ILMCM_LANGUAGEBAROFF_           = 0x00000002u;
constexpr DWORD ILMCM_VALID_FLAGS_ = ILMCM_CHECKLAYOUTANDTIPENABLED_ | ILMCM_LANGUAGEBAROFF_;

} // namespace tt_p4_sat

using namespace tt_p4_sat;

extern "C" {

/* ============================================================================
 * 1. msdrm.dll
 * ============================================================================ */

static WINAPI HRESULT tt_DRMGetClientVersion(DRM_CLIENT_VERSION_INFO_ *pDRMClientVersion)
{
    if (!pDRMClientVersion || !tt_mem_writable(pDRMClientVersion, sizeof(DRM_CLIENT_VERSION_INFO_)))
        return E_INVALIDARG;
    UINT ver = 0;
    memcpy(&ver, pDRMClientVersion, sizeof(ver));
    if (ver != 1u) return E_INVALIDARG;
    DRM_CLIENT_VERSION_INFO_ info = {};
    info.uStructVersion = 1u;
    info.dwVersion[0] = 10u;
    info.dwVersion[1] = 0u;
    info.dwVersion[2] = 26100u;
    info.dwVersion[3] = 0u;
    static const char16_t hier[] = u"Production";
    static const char16_t desc[] = u"Windows Rights Management Services";
    memcpy(info.wszHierarchy, hier, sizeof(hier));
    memcpy(info.wszProductDescription, desc, sizeof(desc));
    memcpy(pDRMClientVersion, &info, sizeof(info));
    return S_OK;
}

static WINAPI HRESULT tt_DRMRegisterContent(BOOL fRegister)
{
    tt::ScopedLock g(g_msdrm_lock);
    if (fRegister) {
        if (g_msdrm_content_refs < UINT32_MAX) g_msdrm_content_refs++;
    } else if (g_msdrm_content_refs > 0) {
        g_msdrm_content_refs--;
    }
    return S_OK;
}

static WINAPI HRESULT tt_msdrm_DllCanUnloadNow(void)
{
    tt::ScopedLock g(g_msdrm_lock);
    return g_msdrm_content_refs == 0 ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_msdrm_DllRegisterServer(void)
{
    return S_OK;
}

static WINAPI HRESULT tt_msdrm_DllUnregisterServer(void)
{
    return S_OK;
}

/* ============================================================================
 * 2. rasdlg.dll
 * ============================================================================ */

static WINAPI BOOL tt_RasEntryDlgW(WCHAR *lpszPhonebook, WCHAR *lpszEntry, RASENTRYDLGW_ *lpInfo)
{
    if (!lpInfo || !tt_mem_writable(lpInfo, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD cb = 0;
    memcpy(&cb, lpInfo, sizeof(cb));
    if (cb != sizeof(RASENTRYDLGW_) || !tt_mem_writable(lpInfo, sizeof(RASENTRYDLGW_))) {
        if (cb >= offsetof(RASENTRYDLGW_, dwError) + sizeof(DWORD) &&
            tt_mem_writable(lpInfo, offsetof(RASENTRYDLGW_, dwError) + sizeof(DWORD))) {
            DWORD err = ERROR_INVALID_SIZE_;
            memcpy((BYTE *)lpInfo + offsetof(RASENTRYDLGW_, dwError), &err, sizeof(err));
        }
        tt_set_last_error(ERROR_INVALID_SIZE_);
        return FALSE;
    }
    RASENTRYDLGW_ info = {};
    memcpy(&info, lpInfo, sizeof(info));
    if (lpszPhonebook) {
        size_t pblen = 0;
        if (!tt_safe_cwcsnlen(lpszPhonebook, 4096, &pblen)) {
            info.dwError = ERROR_INVALID_PARAMETER;
            memcpy(lpInfo, &info, sizeof(info));
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    if (lpszEntry) {
        size_t elen = 0;
        if (!tt_safe_cwcsnlen(lpszEntry, RAS_MAX_ENTRY_NAME_ + 1, &elen)) {
            info.dwError = ERROR_INVALID_PARAMETER;
            memcpy(lpInfo, &info, sizeof(info));
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        memcpy(info.szEntry, lpszEntry, elen * sizeof(WCHAR));
        info.szEntry[elen] = 0;
    }
    /* No interactive dial-up UI: report clean user cancel (FALSE with dwError == 0 per Win32 docs). */
    info.dwError = 0;
    memcpy(lpInfo, &info, sizeof(info));
    return FALSE;
}

/* ============================================================================
 * 3. msctfmonitor.dll
 * ============================================================================ */

static WINAPI HRESULT tt_InitLocalMsCtfMonitor(DWORD dwFlags)
{
    if (dwFlags & ~ILMCM_VALID_FLAGS_) return E_INVALIDARG;
    tt::ScopedLock g(g_ctfmon_lock);
    if (g_ctfmon_refs < UINT32_MAX) g_ctfmon_refs++;
    g_ctfmon_flags = dwFlags;
    return S_OK;
}

static WINAPI HRESULT tt_UnInitLocalMsCtfMonitor(void)
{
    tt::ScopedLock g(g_ctfmon_lock);
    if (g_ctfmon_refs > 0) g_ctfmon_refs--;
    if (g_ctfmon_refs == 0) g_ctfmon_flags = 0;
    return S_OK;
}

static WINAPI HRESULT tt_msctfmonitor_DllCanUnloadNow(void)
{
    tt::ScopedLock g(g_ctfmon_lock);
    return g_ctfmon_refs == 0 ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_msctfmonitor_DllRegisterServer(void)
{
    return S_OK;
}

static WINAPI HRESULT tt_msctfmonitor_DllUnregisterServer(void)
{
    return S_OK;
}

} // extern "C"

TT_EXPORTS("msdrm", msdrm_api,
    TT_X(DRMGetClientVersion),
    TT_X(DRMRegisterContent),
    { "DllCanUnloadNow",     (void *)tt_msdrm_DllCanUnloadNow },
    { "DllRegisterServer",   (void *)tt_msdrm_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_msdrm_DllUnregisterServer })

TT_EXPORTS("rasdlg", rasdlg_api,
    TT_X(RasEntryDlgW))

TT_EXPORTS("msctfmonitor", msctfmonitor_api,
    TT_X(InitLocalMsCtfMonitor),
    TT_X(UnInitLocalMsCtfMonitor),
    { "DllCanUnloadNow",     (void *)tt_msctfmonitor_DllCanUnloadNow },
    { "DllRegisterServer",   (void *)tt_msctfmonitor_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_msctfmonitor_DllUnregisterServer })
