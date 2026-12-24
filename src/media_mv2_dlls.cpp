/*
 * MV-2: Builtin DLLs for Media Foundation codecs/helpers, GameMode, MDMRegistration, and DrvStore:
 *   gamemode.dll, mdmregistration.dll, drvstore.dll, mfperfhelper.dll,
 *   msmpeg2adec.dll, wmvdecod.dll, colorcnv.dll, resampledmo.dll,
 *   mfaacenc.dll, msmpeg2enc.dll, mfsvr.dll.
 *
 * GameMode reports Windows state only and never alters Linux scheduling (docs/UNSUPPORTED.md).
 * MDMRegistration reports unmanaged consumer Windows 11 state (not MDM-enrolled).
 * Codec DLLs delegate DllGetClassObject to Titania's existing MFT COM registrations in mftransform.cpp.
 */
#include "titania.h"
#include "com.h"
#include "com_server.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include <unordered_set>

namespace {

constexpr HRESULT kClassNotAvail = (HRESULT)0x80040111u;
constexpr HRESULT kMdmNotReg     = (HRESULT)0x80180010u; /* MENROLL_E_DEVICENOTREGISTERED */

/* Existing MFT CLSIDs implemented in src/mftransform.cpp */
TT_GUID(kCLSID_MSAACDecMFT,           0x32d186a7, 0x218f, 0x4c75, 0x88, 0x76, 0xdd, 0x77, 0x27, 0x3a, 0x89, 0x99);
TT_GUID(kCLSID_MSMPEGAudDecMFT,       0x70707b39, 0xb2ca, 0x4015, 0xab, 0xea, 0xf8, 0x44, 0x7d, 0x22, 0xd8, 0x8b);
TT_GUID(kCLSID_CWMVDecMediaObject,    0x82d353df, 0x90bd, 0x4382, 0x8b, 0xc2, 0x3f, 0x61, 0x92, 0xb7, 0x6e, 0x34);
TT_GUID(kCLSID_CColorConvertDMO,      0x98230571, 0x0087, 0x4204, 0xb0, 0x20, 0x32, 0x82, 0x53, 0x8e, 0x57, 0xd3);
TT_GUID(kCLSID_CResamplerMediaObject, 0xf447b69e, 0x1884, 0x4a7e, 0x80, 0x55, 0x34, 0x6f, 0x74, 0xd6, 0xed, 0xb3);

HRESULT mv2_gco(const GUID *clsid, const GUID *iid, void **out, std::initializer_list<const GUID *> allow)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    GUID c{}, i{};
    if (!tt_probe_read_guid(clsid, &c) || !tt_probe_read_guid(iid, &i)) return E_INVALIDARG;
    for (const GUID *g : allow) {
        if (tt_guid_eq(c, *g)) return tt_dll_get_class_object(&c, &i, out);
    }
    return kClassNotAvail;
}

/* ================================================================ COM DLLs */

WINAPI HRESULT tt_mv2_DllCanUnloadNow(void) { return S_FALSE; }
WINAPI HRESULT tt_mv2_DllRegisterServer(void) { return S_OK; }
WINAPI HRESULT tt_mv2_DllUnregisterServer(void) { return S_OK; }

WINAPI HRESULT tt_msmpeg2adec_DllGetClassObject(const GUID *c, const GUID *i, void **out)
{
    return mv2_gco(c, i, out, { &kCLSID_MSAACDecMFT, &kCLSID_MSMPEGAudDecMFT });
}
WINAPI HRESULT tt_wmvdecod_DllGetClassObject(const GUID *c, const GUID *i, void **out)
{
    return mv2_gco(c, i, out, { &kCLSID_CWMVDecMediaObject });
}
WINAPI HRESULT tt_colorcnv_DllGetClassObject(const GUID *c, const GUID *i, void **out)
{
    return mv2_gco(c, i, out, { &kCLSID_CColorConvertDMO });
}
WINAPI HRESULT tt_resampledmo_DllGetClassObject(const GUID *c, const GUID *i, void **out)
{
    return mv2_gco(c, i, out, { &kCLSID_CResamplerMediaObject });
}
WINAPI HRESULT tt_mv2_empty_DllGetClassObject(const GUID *c, const GUID *i, void **out)
{
    return mv2_gco(c, i, out, {});
}

/* ================================================================ gamemode.dll */

WINAPI HRESULT tt_gm_HasExpandedResources(BOOL *has)
{
    if (!has || !tt_mem_writable(has, sizeof(*has))) return E_POINTER;
    *has = FALSE;
    return S_OK;
}
WINAPI HRESULT tt_gm_GetExpandedResourceExclusiveCpuCount(ULONG *cnt)
{
    if (!cnt || !tt_mem_writable(cnt, sizeof(*cnt))) return E_POINTER;
    *cnt = 0;
    return S_OK;
}
WINAPI HRESULT tt_gm_ReleaseExclusiveCpuSets(void) { return S_OK; }
WINAPI HRESULT tt_gm_IsGamingFullScreenExperienceSupported(BOOL *out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = FALSE;
    return S_OK;
}
WINAPI HRESULT tt_gm_IsGamingFullScreenExperienceActive(BOOL *out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = FALSE;
    return S_OK;
}
WINAPI HRESULT tt_gm_CanSetGamingFullScreenExperience(BOOL *out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = FALSE;
    return S_OK;
}
WINAPI HRESULT tt_gm_SetGamingFullScreenExperience(BOOL) { return E_NOTIMPL; }
WINAPI HRESULT tt_gm_RegisterGamingFullScreenExperienceChangeNotification(void *, void *, void **reg)
{
    if (reg) {
        if (!tt_mem_writable(reg, sizeof(*reg))) return E_POINTER;
        *reg = nullptr;
    }
    return E_NOTIMPL;
}
WINAPI HRESULT tt_gm_UnregisterGamingFullScreenExperienceChangeNotification(void *) { return E_NOTIMPL; }
WINAPI HRESULT tt_gm_MsixvcAddGameToGCS(const WCHAR *, const WCHAR *) { return E_NOTIMPL; }
WINAPI HRESULT tt_gm_MsixvcAddPackageAsync(const WCHAR *, void *, void *, void **out)
{
    if (out) { if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER; *out = nullptr; }
    return E_NOTIMPL;
}
WINAPI HRESULT tt_gm_MsixvcRemediateMutablePackagesForVolumeAsync(const WCHAR *, void **out)
{
    if (out) { if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER; *out = nullptr; }
    return E_NOTIMPL;
}
WINAPI HRESULT tt_gm_MsixvcUpdatePolicyString(const WCHAR *, const WCHAR *) { return E_NOTIMPL; }
WINAPI HRESULT tt_gm_MsixvcUpdatePolicyUInt64(const WCHAR *, uint64_t) { return E_NOTIMPL; }

/* ================================================================ MDMRegistration.dll */

WINAPI HRESULT tt_mdm_IsDeviceRegisteredWithManagement(BOOL *is_reg, DWORD cch_upn, WCHAR *upn)
{
    if (!is_reg) return E_INVALIDARG;
    if (!tt_mem_writable(is_reg, sizeof(*is_reg))) return E_POINTER;
    if (upn && cch_upn) {
        if (cch_upn > SIZE_MAX / sizeof(WCHAR) || !tt_mem_writable(upn, (size_t)cch_upn * sizeof(WCHAR)))
            return E_POINTER;
        upn[0] = 0;
    }
    *is_reg = FALSE;
    return S_OK;
}
WINAPI HRESULT tt_mdm_IsManagementRegistrationAllowed(BOOL *allow)
{
    if (!allow) return E_INVALIDARG;
    if (!tt_mem_writable(allow, sizeof(*allow))) return E_POINTER;
    *allow = FALSE;
    return S_OK;
}
WINAPI HRESULT tt_mdm_IsMdmUxWithoutAadAllowed(BOOL *allow)
{
    if (!allow) return E_INVALIDARG;
    if (!tt_mem_writable(allow, sizeof(*allow))) return E_POINTER;
    *allow = FALSE;
    return S_OK;
}
WINAPI HRESULT tt_mdm_GetDeviceRegistrationInfo(DWORD, void **pp)
{
    if (!tt_probe_out_ptr(pp)) return E_POINTER;
    return kMdmNotReg;
}
WINAPI HRESULT tt_mdm_GetDeviceManagementConfigInfo(const WCHAR *, DWORD *len, WCHAR *)
{
    if (len && !tt_mem_writable(len, sizeof(*len))) return E_POINTER;
    return kMdmNotReg;
}
WINAPI HRESULT tt_mdm_SetDeviceManagementConfigInfo(const WCHAR *, const WCHAR *) { return E_NOTIMPL; }
WINAPI HRESULT tt_mdm_DiscoverManagementService(const WCHAR *, void **pp)
{
    if (!tt_probe_out_ptr(pp)) return E_POINTER;
    return E_NOTIMPL;
}
WINAPI HRESULT tt_mdm_DiscoverManagementServiceEx(const WCHAR *, const WCHAR *, void **pp)
{
    if (!tt_probe_out_ptr(pp)) return E_POINTER;
    return E_NOTIMPL;
}
WINAPI HRESULT tt_mdm_FindDiscoveryService(const WCHAR *, WCHAR *, DWORD *) { return E_NOTIMPL; }
WINAPI HRESULT tt_mdm_GetManagementAppHyperlink(DWORD, WCHAR *) { return E_NOTIMPL; }
WINAPI HRESULT tt_mdm_RegisterDeviceWithManagement(const WCHAR *, const WCHAR *, const WCHAR *) { return E_NOTIMPL; }
WINAPI HRESULT tt_mdm_RegisterDeviceWithManagementUsingAADCredentials(HANDLE) { return E_NOTIMPL; }
WINAPI HRESULT tt_mdm_RegisterDeviceWithManagementUsingAADDeviceCredentials(void) { return E_NOTIMPL; }
WINAPI HRESULT tt_mdm_RegisterDeviceWithManagementUsingAADDeviceCredentials2(const WCHAR *) { return E_NOTIMPL; }
WINAPI HRESULT tt_mdm_SetManagedExternally(BOOL) { return E_NOTIMPL; }
WINAPI HRESULT tt_mdm_UnregisterDeviceWithManagement(const WCHAR *) { return kMdmNotReg; }

/* ================================================================ drvstore.dll */

pthread_mutex_t g_ds_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<uintptr_t> g_ds_handles;
uintptr_t g_ds_next = 0x44530001u;

bool ds_valid(HANDLE h)
{
    if (!h) return false;
    tt::ScopedLock l(g_ds_lock);
    return g_ds_handles.count((uintptr_t)h) != 0;
}

WINAPI HANDLE tt_ds_OpenW(const WCHAR *sysroot, const WCHAR *boot, DWORD, void *)
{
    if (sysroot && !tt_safe_cwcsnlen(sysroot, 32767, nullptr)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (boot && !tt_safe_cwcsnlen(boot, 32767, nullptr)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    tt::ScopedLock l(g_ds_lock);
    uintptr_t id = g_ds_next;
    g_ds_next += 4;
    if (g_ds_next < 0x44530001u) g_ds_next = 0x44530001u;
    g_ds_handles.insert(id);
    return (HANDLE)id;
}
WINAPI BOOL tt_ds_Close(HANDLE h)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt::ScopedLock l(g_ds_lock);
    if (!g_ds_handles.erase((uintptr_t)h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return TRUE;
}
WINAPI BOOL tt_ds_FindW(HANDLE h, const WCHAR *inf, WORD, const WCHAR *, DWORD, WCHAR *out, DWORD cch, void *)
{
    if (!ds_valid(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!inf || !tt_safe_cwcsnlen(inf, 32767, nullptr)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (out && cch && (cch > SIZE_MAX / sizeof(WCHAR) || !tt_mem_writable(out, (size_t)cch * sizeof(WCHAR)))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(ERROR_FILE_NOT_FOUND);
    return FALSE;
}
WINAPI BOOL tt_ds_Enum4(HANDLE h, DWORD, void *, void *)
{
    if (!ds_valid(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return TRUE;
}
WINAPI BOOL tt_ds_Enum5(HANDLE h, DWORD, DWORD, void *, void *)
{
    if (!ds_valid(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return TRUE;
}
WINAPI BOOL tt_ds_Enum6(HANDLE h, const WCHAR *, WORD, DWORD, void *, void *)
{
    if (!ds_valid(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return TRUE;
}
WINAPI HANDLE tt_dp_OpenW(const WCHAR *, WORD, const WCHAR *, DWORD, void *)
{
    tt_set_last_error(ERROR_FILE_NOT_FOUND);
    return nullptr;
}
WINAPI BOOL tt_dp_Close(HANDLE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
WINAPI DWORD tt_ds_OfflineFind(const WCHAR *, DWORD, const WCHAR *, WORD, const WCHAR *, WCHAR *, DWORD *, const WCHAR *)
{
    return ERROR_FILE_NOT_FOUND;
}
WINAPI DWORD tt_ds_OfflineEnum(void *, void *, const WCHAR *) { return ERROR_SUCCESS; }
WINAPI DWORD tt_ds_OfflineNotImpl4(const WCHAR *, DWORD, const WCHAR *, const WCHAR *) { return ERROR_CALL_NOT_IMPLEMENTED; }
WINAPI DWORD tt_ds_OfflineAdd6(const WCHAR *, DWORD, const WCHAR *, WORD, void *, const WCHAR *) { return ERROR_CALL_NOT_IMPLEMENTED; }
WINAPI BOOL tt_ds_FailBool2(void *, void *) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
WINAPI BOOL tt_ds_FailBool3(void *, void *, void *) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
WINAPI BOOL tt_ds_FailBool4(void *, void *, void *, void *) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
WINAPI BOOL tt_ds_FailBool5(void *, void *, void *, void *, void *) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
WINAPI BOOL tt_ds_FailBool6(void *, void *, void *, void *, void *, void *) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
WINAPI BOOL tt_ds_FailBool7(void *, void *, void *, void *, void *, void *, void *) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
WINAPI BOOL tt_ds_FailBool8(void *, void *, void *, void *, void *, void *, void *, void *) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
WINAPI void tt_ds_RunDllW(HWND, HANDLE, const WCHAR *, int) {}

/* ================================================================ mfperfhelper.dll */

WINAPI HRESULT tt_mfperf_unimpl(void) { return E_NOTIMPL; }

} /* namespace */

TT_EXPORTS("gamemode", gamemode,
    { "CanSetGamingFullScreenExperience", (void *)tt_gm_CanSetGamingFullScreenExperience },
    { "GetExpandedResourceExclusiveCpuCount", (void *)tt_gm_GetExpandedResourceExclusiveCpuCount },
    { "HasExpandedResources", (void *)tt_gm_HasExpandedResources },
    { "IsGamingFullScreenExperienceActive", (void *)tt_gm_IsGamingFullScreenExperienceActive },
    { "IsGamingFullScreenExperienceSupported", (void *)tt_gm_IsGamingFullScreenExperienceSupported },
    { "MsixvcAddGameToGCS", (void *)tt_gm_MsixvcAddGameToGCS },
    { "MsixvcAddPackageAsync", (void *)tt_gm_MsixvcAddPackageAsync },
    { "MsixvcRemediateMutablePackagesForVolumeAsync", (void *)tt_gm_MsixvcRemediateMutablePackagesForVolumeAsync },
    { "MsixvcUpdatePolicyString", (void *)tt_gm_MsixvcUpdatePolicyString },
    { "MsixvcUpdatePolicyUInt64", (void *)tt_gm_MsixvcUpdatePolicyUInt64 },
    { "RegisterGamingFullScreenExperienceChangeNotification", (void *)tt_gm_RegisterGamingFullScreenExperienceChangeNotification },
    { "ReleaseExclusiveCpuSets", (void *)tt_gm_ReleaseExclusiveCpuSets },
    { "SetGamingFullScreenExperience", (void *)tt_gm_SetGamingFullScreenExperience },
    { "UnregisterGamingFullScreenExperienceChangeNotification", (void *)tt_gm_UnregisterGamingFullScreenExperienceChangeNotification })

TT_EXPORTS("mdmregistration", mdmregistration,
    { "DiscoverManagementService", (void *)tt_mdm_DiscoverManagementService },
    { "DiscoverManagementServiceEx", (void *)tt_mdm_DiscoverManagementServiceEx },
    { "FindDiscoveryService", (void *)tt_mdm_FindDiscoveryService },
    { "GetDeviceManagementConfigInfo", (void *)tt_mdm_GetDeviceManagementConfigInfo },
    { "GetDeviceRegistrationInfo", (void *)tt_mdm_GetDeviceRegistrationInfo },
    { "GetManagementAppHyperlink", (void *)tt_mdm_GetManagementAppHyperlink },
    { "IsDeviceRegisteredWithManagement", (void *)tt_mdm_IsDeviceRegisteredWithManagement },
    { "IsManagementRegistrationAllowed", (void *)tt_mdm_IsManagementRegistrationAllowed },
    { "IsMdmUxWithoutAadAllowed", (void *)tt_mdm_IsMdmUxWithoutAadAllowed },
    { "RegisterDeviceWithManagement", (void *)tt_mdm_RegisterDeviceWithManagement },
    { "RegisterDeviceWithManagementUsingAADCredentials", (void *)tt_mdm_RegisterDeviceWithManagementUsingAADCredentials },
    { "RegisterDeviceWithManagementUsingAADDeviceCredentials", (void *)tt_mdm_RegisterDeviceWithManagementUsingAADDeviceCredentials },
    { "RegisterDeviceWithManagementUsingAADDeviceCredentials2", (void *)tt_mdm_RegisterDeviceWithManagementUsingAADDeviceCredentials2 },
    { "SetDeviceManagementConfigInfo", (void *)tt_mdm_SetDeviceManagementConfigInfo },
    { "SetManagedExternally", (void *)tt_mdm_SetManagedExternally },
    { "UnregisterDeviceWithManagement", (void *)tt_mdm_UnregisterDeviceWithManagement })

TT_EXPORTS("drvstore", drvstore,
    { "DriverPackageClose", (void *)tt_dp_Close },
    { "DriverPackageEnumClassesW", (void *)tt_ds_FailBool4 },
    { "DriverPackageEnumComponentsW", (void *)tt_ds_FailBool4 },
    { "DriverPackageEnumConfigurationsW", (void *)tt_ds_FailBool4 },
    { "DriverPackageEnumDevicesW", (void *)tt_ds_FailBool4 },
    { "DriverPackageEnumDriversW", (void *)tt_ds_FailBool4 },
    { "DriverPackageEnumEventAutoLoggersW", (void *)tt_ds_FailBool4 },
    { "DriverPackageEnumEventProvidersW", (void *)tt_ds_FailBool4 },
    { "DriverPackageEnumFileSignatureAttributesW", (void *)tt_ds_FailBool5 },
    { "DriverPackageEnumFilesW", (void *)tt_ds_FailBool5 },
    { "DriverPackageEnumFiltersW", (void *)tt_ds_FailBool4 },
    { "DriverPackageEnumInterfacesW", (void *)tt_ds_FailBool4 },
    { "DriverPackageEnumOsVersionsW", (void *)tt_ds_FailBool4 },
    { "DriverPackageEnumPropertiesW", (void *)tt_ds_FailBool6 },
    { "DriverPackageEnumRegKeysW", (void *)tt_ds_FailBool5 },
    { "DriverPackageEnumServicesW", (void *)tt_ds_FailBool4 },
    { "DriverPackageEnumSoftwareW", (void *)tt_ds_FailBool4 },
    { "DriverPackageGetPropertyW", (void *)tt_ds_FailBool8 },
    { "DriverPackageGetVersionInfoW", (void *)tt_ds_FailBool2 },
    { "DriverPackageOpenW", (void *)tt_dp_OpenW },
    { "DriverStoreClose", (void *)tt_ds_Close },
    { "DriverStoreConfigureW", (void *)tt_ds_FailBool5 },
    { "DriverStoreCopyW", (void *)tt_ds_FailBool6 },
    { "DriverStoreDeleteW", (void *)tt_ds_FailBool3 },
    { "DriverStoreDriverPackageResolveCallbackW", (void *)tt_ds_FailBool4 },
    { "DriverStoreEnumDeviceDriversW", (void *)tt_ds_Enum6 },
    { "DriverStoreEnumNodesW", (void *)tt_ds_Enum4 },
    { "DriverStoreEnumObjectsW", (void *)tt_ds_Enum5 },
    { "DriverStoreEnumRelatedDriversW", (void *)tt_ds_Enum6 },
    { "DriverStoreEnumW", (void *)tt_ds_Enum4 },
    { "DriverStoreFindW", (void *)tt_ds_FindW },
    { "DriverStoreGetObjectPropertyKeysW", (void *)tt_ds_FailBool7 },
    { "DriverStoreGetObjectPropertyW", (void *)tt_ds_FailBool8 },
    { "DriverStoreGetParameter", (void *)tt_ds_FailBool5 },
    { "DriverStoreImportW", (void *)tt_ds_FailBool7 },
    { "DriverStoreMountNodeW", (void *)tt_ds_FailBool4 },
    { "DriverStoreOfflineAddDriverPackageA", (void *)tt_ds_OfflineAdd6 },
    { "DriverStoreOfflineAddDriverPackageW", (void *)tt_ds_OfflineAdd6 },
    { "DriverStoreOfflineDeleteDriverPackageA", (void *)tt_ds_OfflineNotImpl4 },
    { "DriverStoreOfflineDeleteDriverPackageW", (void *)tt_ds_OfflineNotImpl4 },
    { "DriverStoreOfflineEnumDriverPackageA", (void *)tt_ds_OfflineEnum },
    { "DriverStoreOfflineEnumDriverPackageW", (void *)tt_ds_OfflineEnum },
    { "DriverStoreOfflineFindDriverPackageA", (void *)tt_ds_OfflineFind },
    { "DriverStoreOfflineFindDriverPackageW", (void *)tt_ds_OfflineFind },
    { "DriverStoreOpenW", (void *)tt_ds_OpenW },
    { "DriverStorePublishW", (void *)tt_ds_FailBool6 },
    { "DriverStoreReflectCriticalW", (void *)tt_ds_FailBool4 },
    { "DriverStoreReflectW", (void *)tt_ds_FailBool4 },
    { "DriverStoreRunDllW", (void *)tt_ds_RunDllW },
    { "DriverStoreSelectNodeW", (void *)tt_ds_FailBool3 },
    { "DriverStoreSetLogContext", (void *)tt_ds_FailBool2 },
    { "DriverStoreSetObjectPropertyW", (void *)tt_ds_FailBool8 },
    { "DriverStoreSetParameter", (void *)tt_ds_FailBool4 },
    { "DriverStoreUnconfigureW", (void *)tt_ds_FailBool4 },
    { "DriverStoreUnmountNodeW", (void *)tt_ds_FailBool3 },
    { "DriverStoreUnpublishW", (void *)tt_ds_FailBool6 },
    { "DriverStoreUnreflectCriticalW", (void *)tt_ds_FailBool4 },
    { "DriverStoreUnreflectW", (void *)tt_ds_FailBool4 },
    { "DriverStoreUpdateDevicesW", (void *)tt_ds_FailBool5 },
    { "DriverStoreVerifyIntegrityW", (void *)tt_ds_FailBool4 },
    { "pServerDeleteDriverPackage", (void *)tt_ds_FailBool4 },
    { "pServerImportDriverPackage", (void *)tt_ds_FailBool7 })

TT_EXPORTS("msmpeg2adec", msmpeg2adec,
    { "DllCanUnloadNow", (void *)tt_mv2_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_msmpeg2adec_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_mv2_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mv2_DllUnregisterServer })

TT_EXPORTS("wmvdecod", wmvdecod,
    { "DllCanUnloadNow", (void *)tt_mv2_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_wmvdecod_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_mv2_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mv2_DllUnregisterServer })

TT_EXPORTS("colorcnv", colorcnv,
    { "DllCanUnloadNow", (void *)tt_mv2_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_colorcnv_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_mv2_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mv2_DllUnregisterServer })

TT_EXPORTS("resampledmo", resampledmo,
    { "DllCanUnloadNow", (void *)tt_mv2_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_resampledmo_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_mv2_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mv2_DllUnregisterServer })

TT_EXPORTS("mfaacenc", mfaacenc,
    { "DllCanUnloadNow", (void *)tt_mv2_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_mv2_empty_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_mv2_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mv2_DllUnregisterServer })

TT_EXPORTS("msmpeg2enc", msmpeg2enc,
    { "DllCanUnloadNow", (void *)tt_mv2_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_mv2_empty_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_mv2_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mv2_DllUnregisterServer })

TT_EXPORTS("mfsvr", mfsvr,
    { "DllCanUnloadNow", (void *)tt_mv2_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_mv2_empty_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_mv2_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mv2_DllUnregisterServer })

#define MFPERF_ORD10(base) \
    { "#" #base "0", (void *)tt_mfperf_unimpl }, { "#" #base "1", (void *)tt_mfperf_unimpl }, \
    { "#" #base "2", (void *)tt_mfperf_unimpl }, { "#" #base "3", (void *)tt_mfperf_unimpl }, \
    { "#" #base "4", (void *)tt_mfperf_unimpl }, { "#" #base "5", (void *)tt_mfperf_unimpl }, \
    { "#" #base "6", (void *)tt_mfperf_unimpl }, { "#" #base "7", (void *)tt_mfperf_unimpl }, \
    { "#" #base "8", (void *)tt_mfperf_unimpl }, { "#" #base "9", (void *)tt_mfperf_unimpl }

TT_EXPORTS("mfperfhelper", mfperfhelper,
    { "#1", (void *)tt_mfperf_unimpl }, { "#2", (void *)tt_mfperf_unimpl }, { "#3", (void *)tt_mfperf_unimpl },
    { "#4", (void *)tt_mfperf_unimpl }, { "#5", (void *)tt_mfperf_unimpl }, { "#6", (void *)tt_mfperf_unimpl },
    { "#7", (void *)tt_mfperf_unimpl }, { "#8", (void *)tt_mfperf_unimpl }, { "#9", (void *)tt_mfperf_unimpl },
    MFPERF_ORD10(1), MFPERF_ORD10(2), MFPERF_ORD10(3), MFPERF_ORD10(4), MFPERF_ORD10(5), MFPERF_ORD10(6),
    MFPERF_ORD10(7), MFPERF_ORD10(8), MFPERF_ORD10(9), MFPERF_ORD10(10), MFPERF_ORD10(11), MFPERF_ORD10(12),
    { "#130", (void *)tt_mfperf_unimpl }, { "#131", (void *)tt_mfperf_unimpl }, { "#132", (void *)tt_mfperf_unimpl })
#undef MFPERF_ORD10
