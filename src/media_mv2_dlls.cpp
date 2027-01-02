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
#include "util/ascii.h"
#include "util/box_vec.h"
#include "util/code_ptr.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/guid.h"
#include "util/readdir.h"
#include "util/str_conv.h"
#include "util/sysv_lock.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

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
/* Note: SetGamingFullScreenExperience stays unsupported (no host scheduling / fullscreen mode). */
WINAPI HRESULT tt_gm_SetGamingFullScreenExperience(BOOL) { return E_NOTIMPL; }

pthread_mutex_t g_gm_lock = PTHREAD_MUTEX_INITIALIZER;
struct GmFseNotif { void *cb; void *ctx; };
std::unordered_map<uintptr_t, GmFseNotif> g_gm_notifs;
uintptr_t g_gm_next_notif = 0x474D0001u;
std::unordered_map<std::u16string, std::u16string> g_gm_policy_str;
std::unordered_map<std::u16string, uint64_t> g_gm_policy_u64;
std::unordered_map<std::u16string, std::u16string> g_gm_gcs_games;

WINAPI HRESULT tt_gm_RegisterGamingFullScreenExperienceChangeNotification(void *cb, void *ctx, void **reg)
{
    if (!reg || !tt_probe_out_ptr(reg)) return E_POINTER;
    if (!cb || !tt_code_callable(cb)) return E_INVALIDARG;
    uintptr_t id = 0;
    {
        tt::SysvScopedLock lk(g_gm_lock);
        if (!tt::try_hash_insert_probe(g_gm_notifs)) return E_OUTOFMEMORY;
        id = g_gm_next_notif;
        g_gm_next_notif += 4;
        if (g_gm_next_notif < 0x474D0001u) g_gm_next_notif = 0x474D0001u;
        g_gm_notifs[id] = { cb, ctx };
    }
    void *out_val = (void *)id;
    if (!tt_probe_poke_copy(reg, &out_val, sizeof(out_val))) {
        tt::SysvScopedLock lk(g_gm_lock);
        g_gm_notifs.erase(id);
        return E_POINTER;
    }
    return S_OK;
}
WINAPI HRESULT tt_gm_UnregisterGamingFullScreenExperienceChangeNotification(void *reg)
{
    if (!reg) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_gm_lock);
    return g_gm_notifs.erase((uintptr_t)reg) ? S_OK : E_INVALIDARG;
}
WINAPI HRESULT tt_gm_MsixvcAddGameToGCS(const WCHAR *aumid, const WCHAR *path)
{
    std::u16string k, v;
    if (!aumid || !tt_read_guest_wstr(aumid, k) || k.empty()) return E_INVALIDARG;
    if (path && !tt_read_guest_wstr(path, v)) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_gm_lock);
    if (g_gm_gcs_games.find(k) == g_gm_gcs_games.end() && !tt::try_hash_insert_probe(g_gm_gcs_games))
        return E_OUTOFMEMORY;
    g_gm_gcs_games[std::move(k)] = std::move(v);
    return S_OK;
}
WINAPI HRESULT tt_gm_MsixvcAddPackageAsync(const WCHAR *uri, void *, void *, void **out)
{
    if (out) { if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER; *out = nullptr; }
    std::u16string s;
    if (!uri || !tt_read_guest_wstr(uri, s) || s.empty()) return E_INVALIDARG;
    return (HRESULT)0x80070032u /* HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED) */;
}
WINAPI HRESULT tt_gm_MsixvcRemediateMutablePackagesForVolumeAsync(const WCHAR *vol, void **out)
{
    if (out) { if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER; *out = nullptr; }
    std::u16string s;
    if (!vol || !tt_read_guest_wstr(vol, s) || s.empty()) return E_INVALIDARG;
    return (HRESULT)0x80070032u /* HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED) */;
}
WINAPI HRESULT tt_gm_MsixvcUpdatePolicyString(const WCHAR *name, const WCHAR *val)
{
    std::u16string k, v;
    if (!name || !tt_read_guest_wstr(name, k) || k.empty()) return E_INVALIDARG;
    if (val && !tt_read_guest_wstr(val, v)) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_gm_lock);
    if (val) {
        if (g_gm_policy_str.find(k) == g_gm_policy_str.end() && !tt::try_hash_insert_probe(g_gm_policy_str))
            return E_OUTOFMEMORY;
        g_gm_policy_str[std::move(k)] = std::move(v);
    } else {
        g_gm_policy_str.erase(k);
    }
    return S_OK;
}
WINAPI HRESULT tt_gm_MsixvcUpdatePolicyUInt64(const WCHAR *name, uint64_t val)
{
    std::u16string k;
    if (!name || !tt_read_guest_wstr(name, k) || k.empty()) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_gm_lock);
    if (g_gm_policy_u64.find(k) == g_gm_policy_u64.end() && !tt::try_hash_insert_probe(g_gm_policy_u64))
        return E_OUTOFMEMORY;
    g_gm_policy_u64[std::move(k)] = val;
    return S_OK;
}

/* ================================================================ MDMRegistration.dll */

pthread_mutex_t g_mdm_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<std::u16string, std::u16string> g_mdm_configs;
bool g_mdm_managed_externally = false;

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
WINAPI HRESULT tt_mdm_GetDeviceManagementConfigInfo(const WCHAR *prov, DWORD *len, WCHAR *out)
{
    if (len && !tt_mem_writable(len, sizeof(*len))) return E_POINTER;
    std::u16string k;
    if (!prov || !tt_read_guest_wstr(prov, k) || k.empty()) return E_INVALIDARG;
    std::u16string val;
    {
        tt::SysvScopedLock lk(g_mdm_lock);
        auto it = g_mdm_configs.find(k);
        if (it == g_mdm_configs.end()) return kMdmNotReg;
        val = it->second;
    }
    if (!len) return E_INVALIDARG;
    DWORD need = (DWORD)(val.size() + 1);
    DWORD cap = *len;
    *len = need;
    if (!out || cap < need) return (HRESULT)0x8007007Au /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &bytes) || !tt_mem_writable(out, bytes))
        return E_POINTER;
    memcpy(out, val.c_str(), bytes);
    return S_OK;
}
WINAPI HRESULT tt_mdm_SetDeviceManagementConfigInfo(const WCHAR *prov, const WCHAR *cfg)
{
    std::u16string k, v;
    if (!prov || !tt_read_guest_wstr(prov, k) || k.empty()) return E_INVALIDARG;
    if (cfg && !tt_read_guest_wstr(cfg, v)) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_mdm_lock);
    if (cfg) {
        if (g_mdm_configs.find(k) == g_mdm_configs.end() && !tt::try_hash_insert_probe(g_mdm_configs))
            return E_OUTOFMEMORY;
        g_mdm_configs[std::move(k)] = std::move(v);
    } else {
        g_mdm_configs.erase(k);
    }
    return S_OK;
}
WINAPI HRESULT tt_mdm_DiscoverManagementService(const WCHAR *upn, void **pp)
{
    if (!tt_probe_out_ptr(pp)) return E_POINTER;
    std::u16string s;
    if (!upn || !tt_read_guest_wstr(upn, s) || s.empty()) return E_INVALIDARG;
    return kMdmNotReg;
}
WINAPI HRESULT tt_mdm_DiscoverManagementServiceEx(const WCHAR *upn, const WCHAR *disc, void **pp)
{
    if (!tt_probe_out_ptr(pp)) return E_POINTER;
    std::u16string s1, s2;
    if (!upn || !tt_read_guest_wstr(upn, s1) || s1.empty()) return E_INVALIDARG;
    if (disc && !tt_read_guest_wstr(disc, s2)) return E_INVALIDARG;
    return kMdmNotReg;
}
WINAPI HRESULT tt_mdm_FindDiscoveryService(const WCHAR *upn, WCHAR *out, DWORD *len)
{
    if (!len || !tt_mem_writable(len, sizeof(*len))) return E_POINTER;
    std::u16string s;
    if (!upn || !tt_read_guest_wstr(upn, s) || s.empty()) return E_INVALIDARG;
    if (out && *len) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)*len, sizeof(WCHAR), &bytes) || !tt_mem_writable(out, bytes))
            return E_POINTER;
        out[0] = 0;
    }
    *len = 0;
    return kMdmNotReg;
}
WINAPI HRESULT tt_mdm_GetManagementAppHyperlink(DWORD cch, WCHAR *out)
{
    if (!out || cch == 0) return E_INVALIDARG;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)cch, sizeof(WCHAR), &bytes) || !tt_mem_writable(out, bytes))
        return E_POINTER;
    out[0] = 0;
    return kMdmNotReg;
}
WINAPI HRESULT tt_mdm_RegisterDeviceWithManagement(const WCHAR *upn, const WCHAR *url, const WCHAR *tok)
{
    std::u16string a, b, c;
    if (!upn || !tt_read_guest_wstr(upn, a) || a.empty()) return E_INVALIDARG;
    if (!url || !tt_read_guest_wstr(url, b) || b.empty()) return E_INVALIDARG;
    if (tok && !tt_read_guest_wstr(tok, c)) return E_INVALIDARG;
    return kMdmNotReg;
}
WINAPI HRESULT tt_mdm_RegisterDeviceWithManagementUsingAADCredentials(HANDLE) { return kMdmNotReg; }
WINAPI HRESULT tt_mdm_RegisterDeviceWithManagementUsingAADDeviceCredentials(void) { return kMdmNotReg; }
WINAPI HRESULT tt_mdm_RegisterDeviceWithManagementUsingAADDeviceCredentials2(const WCHAR *a)
{
    std::u16string s;
    if (a && !tt_read_guest_wstr(a, s)) return E_INVALIDARG;
    return kMdmNotReg;
}
WINAPI HRESULT tt_mdm_SetManagedExternally(BOOL ext)
{
    tt::ScopedLock lk(g_mdm_lock);
    g_mdm_managed_externally = (ext != 0);
    return S_OK;
}
WINAPI HRESULT tt_mdm_UnregisterDeviceWithManagement(const WCHAR *) { return kMdmNotReg; }

/* ================================================================ drvstore.dll */

struct DsHandleObj {
    std::u16string sysroot;
};
struct DpHandleObj {
    std::u16string inf_path;
};

pthread_mutex_t g_ds_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, DsHandleObj> g_ds_handles;
std::unordered_map<uintptr_t, DpHandleObj> g_dp_handles;
uintptr_t g_ds_next = 0x44530001u;
uintptr_t g_dp_next = 0x44500001u;

bool ds_get_sysroot(HANDLE h, std::u16string *out)
{
    if (!h) return false;
    tt::SysvScopedLock l(g_ds_lock);
    auto it = g_ds_handles.find((uintptr_t)h);
    if (it == g_ds_handles.end()) return false;
    if (out) *out = it->second.sysroot;
    return true;
}

bool ds_valid(HANDLE h) { return ds_get_sysroot(h, nullptr); }

std::u16string ds_repo_win_path(const std::u16string &sysroot)
{
    std::u16string base = sysroot.empty() ? std::u16string(u"C:\\Windows") : sysroot;
    while (!base.empty() && (base.back() == u'\\' || base.back() == u'/')) base.pop_back();
    base += u"\\System32\\DriverStore\\FileRepository";
    return base;
}

std::vector<std::u16string> ds_scan_infs(const std::u16string &sysroot)
{
    std::vector<std::u16string> out;
    std::u16string repo_win = ds_repo_win_path(sysroot);
    std::string repo_u8 = tt_u16_to_utf8(repo_win);
    char *repo_ux = tt_win_to_unix(repo_u8.c_str());
    if (!repo_ux) return out;
    DIR *d = opendir(repo_ux);
    if (!d) { free(repo_ux); return out; }
    while (struct dirent *de = tt_readdir(d)) {
        if (!de->d_name[0] || !strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        std::string sub_ux = std::string(repo_ux) + "/" + de->d_name;
        struct stat st{};
        if (stat(sub_ux.c_str(), &st) != 0) continue;
        if (S_ISREG(st.st_mode)) {
            size_t nlen = strlen(de->d_name);
            if (nlen > 4 && tt_ascii_ieq(de->d_name + nlen - 4, ".inf")) {
                out.push_back(repo_win + u"\\" + tt_utf8_to_u16(de->d_name));
            }
            continue;
        }
        if (!S_ISDIR(st.st_mode)) continue;
        DIR *sd = opendir(sub_ux.c_str());
        if (!sd) continue;
        std::u16string sub_w = tt_utf8_to_u16(de->d_name);
        while (struct dirent *sde = tt_readdir(sd)) {
            size_t nlen = strlen(sde->d_name);
            if (nlen <= 4 || !tt_ascii_ieq(sde->d_name + nlen - 4, ".inf")) continue;
            std::string f_ux = sub_ux + "/" + sde->d_name;
            struct stat fst{};
            if (stat(f_ux.c_str(), &fst) == 0 && S_ISREG(fst.st_mode)) {
                out.push_back(repo_win + u"\\" + sub_w + u"\\" + tt_utf8_to_u16(sde->d_name));
            }
        }
        closedir(sd);
    }
    closedir(d);
    free(repo_ux);
    return out;
}

bool ds_find_inf_match(const std::u16string &sysroot, const std::u16string &query, std::u16string *matched)
{
    if (query.empty()) return false;
    /* Direct path check first if caller gave a path with separator or drive */
    if (query.find(u'\\') != std::u16string::npos || query.find(u'/') != std::u16string::npos) {
        std::string q8 = tt_u16_to_utf8(query);
        char *ux = tt_win_to_unix(q8.c_str());
        if (ux) {
            struct stat st{};
            bool ok = (stat(ux, &st) == 0 && S_ISREG(st.st_mode));
            free(ux);
            if (ok) { *matched = query; return true; }
        }
    }
    std::u16string qbase = query;
    size_t sep = qbase.find_last_of(u"\\/");
    if (sep != std::u16string::npos) qbase = qbase.substr(sep + 1);
    std::vector<std::u16string> infs = ds_scan_infs(sysroot);
    for (const auto &p : infs) {
        size_t s = p.find_last_of(u"\\/");
        std::u16string base = (s == std::u16string::npos) ? p : p.substr(s + 1);
        if (tt_u16_icmp(base, qbase) == 0) {
            *matched = p;
            return true;
        }
    }
    return false;
}

WINAPI HANDLE tt_ds_OpenW(const WCHAR *sysroot, const WCHAR *boot, DWORD flags, void *)
{
    std::u16string sr, bt;
    if (flags & ~0x3u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; } /* S145-OPEN-8 */
    if (sysroot && !tt_read_guest_wstr(sysroot, sr)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (boot && !tt_read_guest_wstr(boot, bt)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    uintptr_t id = 0;
    {
        tt::SysvScopedLock l(g_ds_lock);
        if (!tt::try_hash_insert_probe(g_ds_handles)) {
            tt_set_last_error(14u /* ERROR_OUTOFMEMORY */);
            return nullptr;
        }
        id = g_ds_next;
        g_ds_next += 4;
        if (g_ds_next < 0x44530001u) g_ds_next = 0x44530001u;
        g_ds_handles[id] = DsHandleObj{ std::move(sr) };
    }
    tt_set_last_error(0); /* S145-OPEN-8 */
    return (HANDLE)id;
}
WINAPI BOOL tt_ds_Close(HANDLE h)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; } /* S145-OPEN-8: 87 not 6 */
    {
        tt::SysvScopedLock l(g_ds_lock);
        if (!g_ds_handles.erase((uintptr_t)h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    }
    tt_set_last_error(0); /* S145-OPEN-8 */
    return TRUE;
}
WINAPI BOOL tt_ds_FindW(HANDLE h, const WCHAR *inf, WORD, const WCHAR *, DWORD, WCHAR *out, DWORD cch, void *)
{
    std::u16string sysroot, q;
    if (!ds_get_sysroot(h, &sysroot)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!inf || !tt_read_guest_wstr(inf, q) || q.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (out && cch && (cch > SIZE_MAX / sizeof(WCHAR) || !tt_mem_writable(out, (size_t)cch * sizeof(WCHAR)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string matched;
    if (!ds_find_inf_match(sysroot, q, &matched)) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    if (out) {
        if (cch < matched.size() + 1) {
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        memcpy(out, matched.c_str(), (matched.size() + 1) * sizeof(WCHAR));
    }
    return TRUE;
}
WINAPI BOOL tt_ds_EnumW(HANDLE h, DWORD, void *cb_ptr, void *ctx)
{
    tt::BoxVec<std::u16string> infs;
    {
        std::u16string sysroot;
        if (!ds_get_sysroot(h, &sysroot)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (!cb_ptr || !tt_code_callable(cb_ptr)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!infs.v) { tt_set_last_error(14u /* ERROR_OUTOFMEMORY */); return FALSE; }
        *infs.v = ds_scan_infs(sysroot);
    }
    using enum_cb_t = BOOL (WINAPI *)(HANDLE, const WCHAR *, void *, void *);
    auto cb = reinterpret_cast<enum_cb_t>(cb_ptr);
    struct DsPkgInfo_ { WORD arch; WCHAR locale[85]; WCHAR inf_name[260]; DWORD flags; };
    struct DsEnumStage_ { DsPkgInfo_ info; WCHAR path[1]; };
    for (const auto &p : *infs.v) {
        size_t pbytes = 0, total = 0;
        if (!tt::checked_mul(p.size() + 1, sizeof(WCHAR), &pbytes) ||
            !tt::checked_add(offsetof(DsEnumStage_, path), pbytes, &total)) {
            tt_set_last_error(14u /* ERROR_OUTOFMEMORY */);
            return FALSE;
        }
        auto *stg = static_cast<DsEnumStage_ *>(tt_heap_alloc(total, false));
        if (!stg) { tt_set_last_error(14u /* ERROR_OUTOFMEMORY */); return FALSE; }
        memset(&stg->info, 0, sizeof stg->info);
        stg->info.arch = TT_64 ? 9u /* PROCESSOR_ARCHITECTURE_AMD64 */ : 0u;
        size_t sep = p.find_last_of(u"\\/");
        const char16_t *bptr = (sep == std::u16string::npos) ? p.data() : p.data() + sep + 1;
        size_t blen = (sep == std::u16string::npos) ? p.size() : p.size() - sep - 1;
        size_t n = blen < 259 ? blen : 259;
        memcpy(stg->info.inf_name, bptr, n * sizeof(WCHAR));
        stg->info.inf_name[n] = 0;
        memcpy(stg->path, p.c_str(), pbytes);
        tt::UnwindUndo su(stg, [](void *x) { if (!tt_unwind_ending) tt_heap_free(x); }, false);
        BOOL cont = FALSE;
        { tt::AppCall ac; cont = cb(h, stg->path, &stg->info, ctx); }
        su.end();
        tt_heap_free(stg);
        if (!cont) break;
    }
    return TRUE;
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
WINAPI HANDLE tt_dp_OpenW(const WCHAR *inf, WORD, const WCHAR *, DWORD, void *)
{
    std::u16string q, matched;
    if (!inf || !tt_read_guest_wstr(inf, q) || q.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (!ds_find_inf_match(u"", q, &matched)) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return nullptr;
    }
    DpHandleObj dp;
    dp.inf_path = matched;
    tt::SysvScopedLock l(g_ds_lock);
    if (!tt::try_hash_insert_probe(g_dp_handles)) {
        tt_set_last_error(14u /* ERROR_OUTOFMEMORY */);
        return nullptr;
    }
    uintptr_t id = g_dp_next;
    g_dp_next += 4;
    if (g_dp_next < 0x44500001u) g_dp_next = 0x44500001u;
    g_dp_handles[id] = std::move(dp);
    return (HANDLE)id;
}
WINAPI BOOL tt_dp_Close(HANDLE h)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt::SysvScopedLock l(g_ds_lock);
    if (!g_dp_handles.erase((uintptr_t)h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return TRUE;
}
WINAPI BOOL tt_dp_GetVersionInfoW(HANDLE h, void *out)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!out || !tt_mem_writable(out, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    {
        tt::SysvScopedLock l(g_ds_lock);
        if (g_dp_handles.find((uintptr_t)h) == g_dp_handles.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    }
    DWORD sz = 0;
    memcpy(&sz, out, sizeof sz);
    if (sz < sizeof(DWORD) || !tt_mem_writable(out, sz)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    memset((BYTE *)out + sizeof(DWORD), 0, sz - sizeof(DWORD));
    return TRUE;
}
WINAPI DWORD tt_ds_OfflineFindW(const WCHAR *inf, DWORD, const WCHAR *, WORD, const WCHAR *, WCHAR *out, DWORD *pcch, const WCHAR *sysroot)
{
    std::u16string q, sr;
    if (!inf || !tt_read_guest_wstr(inf, q) || q.empty()) return ERROR_INVALID_PARAMETER;
    if (sysroot && !tt_read_guest_wstr(sysroot, sr)) return ERROR_INVALID_PARAMETER;
    if (!pcch || !tt_mem_writable(pcch, sizeof(*pcch))) return ERROR_INVALID_PARAMETER;
    std::u16string matched;
    if (!ds_find_inf_match(sr, q, &matched)) return ERROR_FILE_NOT_FOUND;
    DWORD need = (DWORD)(matched.size() + 1);
    DWORD cap = *pcch;
    *pcch = need;
    if (!out || cap < need) return ERROR_INSUFFICIENT_BUFFER;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &bytes) || !tt_mem_writable(out, bytes))
        return ERROR_INVALID_PARAMETER;
    memcpy(out, matched.c_str(), bytes);
    return ERROR_SUCCESS;
}
WINAPI DWORD tt_ds_OfflineFindA(const char *inf, DWORD f, const char *res, WORD arch, const char *loc, char *out, DWORD *pcch, const char *sysroot)
{
    (void)f; (void)res; (void)arch; (void)loc;
    std::string qa, sra;
    if (!inf || !tt_read_guest_astr(inf, qa) || qa.empty()) return ERROR_INVALID_PARAMETER;
    if (sysroot && !tt_read_guest_astr(sysroot, sra)) return ERROR_INVALID_PARAMETER;
    if (!pcch || !tt_mem_writable(pcch, sizeof(*pcch))) return ERROR_INVALID_PARAMETER;
    std::u16string matched;
    if (!ds_find_inf_match(tt_acp_to_u16(sra), tt_acp_to_u16(qa), &matched)) return ERROR_FILE_NOT_FOUND;
    std::string ma = tt_u16_to_acp(matched);
    DWORD need = (DWORD)(ma.size() + 1);
    DWORD cap = *pcch;
    *pcch = need;
    if (!out || cap < need) return ERROR_INSUFFICIENT_BUFFER;
    if (!tt_mem_writable(out, need)) return ERROR_INVALID_PARAMETER;
    memcpy(out, ma.c_str(), need);
    return ERROR_SUCCESS;
}
WINAPI DWORD tt_ds_OfflineEnumW(void *cb_ptr, void *ctx, const WCHAR *sysroot)
{
    if (!cb_ptr || !tt_code_callable(cb_ptr)) return ERROR_INVALID_PARAMETER;
    tt::BoxVec<std::u16string> infs;
    if (!infs.v) return 14u /* ERROR_OUTOFMEMORY */;
    {
        std::u16string sr;
        if (sysroot && !tt_read_guest_wstr(sysroot, sr)) return ERROR_INVALID_PARAMETER;
        *infs.v = ds_scan_infs(sr);
    }
    using cb_t = BOOL (WINAPI *)(const WCHAR *, const WCHAR *, void *);
    auto cb = reinterpret_cast<cb_t>(cb_ptr);
    for (const auto &p : *infs.v) {
        size_t pbytes = 0;
        if (!tt::checked_mul(p.size() + 1, sizeof(WCHAR), &pbytes)) return 14u /* ERROR_OUTOFMEMORY */;
        auto *gp = static_cast<WCHAR *>(tt_heap_alloc(pbytes, false));
        if (!gp) return 14u /* ERROR_OUTOFMEMORY */;
        memcpy(gp, p.c_str(), pbytes);
        size_t sep = p.find_last_of(u"\\/");
        const WCHAR *base = (sep == std::u16string::npos) ? gp : gp + sep + 1;
        tt::UnwindUndo su(gp, [](void *x) { if (!tt_unwind_ending) tt_heap_free(x); }, false);
        BOOL cont = FALSE;
        { tt::AppCall ac; cont = cb(base, gp, ctx); }
        su.end();
        tt_heap_free(gp);
        if (!cont) break;
    }
    return ERROR_SUCCESS;
}
WINAPI DWORD tt_ds_OfflineEnumA(void *cb_ptr, void *ctx, const char *sysroot)
{
    if (!cb_ptr || !tt_code_callable(cb_ptr)) return ERROR_INVALID_PARAMETER;
    struct EnumAState { std::vector<std::u16string> infs; std::string base, full; };
    tt::Box<EnumAState> st;
    if (!st) return 14u /* ERROR_OUTOFMEMORY */;
    {
        std::string sra;
        if (sysroot && !tt_read_guest_astr(sysroot, sra)) return ERROR_INVALID_PARAMETER;
        st->infs = ds_scan_infs(tt_acp_to_u16(sra));
    }
    using cb_t = BOOL (WINAPI *)(const char *, const char *, void *);
    auto cb = reinterpret_cast<cb_t>(cb_ptr);
    for (const auto &p : st->infs) {
        size_t sep = p.find_last_of(u"\\/");
        st->base = tt_u16_to_acp((sep == std::u16string::npos) ? p : p.substr(sep + 1));
        st->full = tt_u16_to_acp(p);
        size_t bsz = st->base.size() + 1, fsz = st->full.size() + 1, total = 0;
        if (!tt::checked_add(bsz, fsz, &total)) return 14u /* ERROR_OUTOFMEMORY */;
        auto *gp = static_cast<char *>(tt_heap_alloc(total, false));
        if (!gp) return 14u /* ERROR_OUTOFMEMORY */;
        memcpy(gp, st->base.c_str(), bsz);
        memcpy(gp + bsz, st->full.c_str(), fsz);
        tt::UnwindUndo su(gp, [](void *x) { if (!tt_unwind_ending) tt_heap_free(x); }, false);
        BOOL cont = FALSE;
        { tt::AppCall ac; cont = cb(gp, gp + bsz, ctx); }
        su.end();
        tt_heap_free(gp);
        if (!cont) break;
    }
    return ERROR_SUCCESS;
}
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
/* Emits Media Foundation performance ETW events via advapi32/etw.cpp. */

TT_GUID(kMFPerfProviderGuid, 0xf404b94e, 0x27e0, 0x4384, 0xbf, 0xe8, 0x1d, 0x8d, 0x39, 0x0b, 0x0a, 0xa3);
pthread_mutex_t g_mfperf_lock = PTHREAD_MUTEX_INITIALIZER;
ULONGLONG g_mfperf_reg = 0;
bool g_mfperf_tried = false;

struct MfPerfEventDesc_ {
    USHORT Id;
    UCHAR Version;
    UCHAR Channel;
    UCHAR Level;
    UCHAR Opcode;
    USHORT Task;
    ULONGLONG Keyword;
};

[[gnu::noinline]] void WINAPI mfperf_emit_etw(USHORT event_id)
{
    ULONGLONG reg = __atomic_load_n(&g_mfperf_reg, __ATOMIC_ACQUIRE);
    if (!reg && !__atomic_load_n(&g_mfperf_tried, __ATOMIC_ACQUIRE)) {
        tt::SysvScopedLock lk(g_mfperf_lock);
        if (!__atomic_load_n(&g_mfperf_tried, __ATOMIC_RELAXED)) {
            static void *s_ev_reg = nullptr;
            auto pReg = (ULONG (WINAPI *)(const GUID *, void *, void *, ULONGLONG *))tt_cached_builtin(&s_ev_reg, "advapi32", "EventRegister");
            ULONGLONG h = 0;
            if (pReg && pReg(&kMFPerfProviderGuid, nullptr, nullptr, &h) == 0) {
                __atomic_store_n(&g_mfperf_reg, h, __ATOMIC_RELEASE);
                reg = h;
            }
            __atomic_store_n(&g_mfperf_tried, true, __ATOMIC_RELEASE);
        } else {
            reg = __atomic_load_n(&g_mfperf_reg, __ATOMIC_ACQUIRE);
        }
    }
    if (!reg) return;
    static void *s_ev_en = nullptr, *s_ev_wr = nullptr;
    auto pEn = (BOOLEAN (WINAPI *)(ULONGLONG, const MfPerfEventDesc_ *))tt_cached_builtin(&s_ev_en, "advapi32", "EventEnabled");
    auto pWr = (ULONG (WINAPI *)(ULONGLONG, const MfPerfEventDesc_ *, ULONG, void *))tt_cached_builtin(&s_ev_wr, "advapi32", "EventWrite");
    MfPerfEventDesc_ desc = { event_id, 0, 0, 4 /* WINEVENT_LEVEL_INFO */, 0, 0, 1ull };
    if (pEn && pWr && pEn(reg, &desc)) pWr(reg, &desc, 0, nullptr);
}

template <USHORT Ord>
WINAPI HRESULT tt_mfperf_ord(void)
{
    mfperf_emit_etw(Ord);
    return S_OK;
}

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
    { "DriverPackageGetVersionInfoW", (void *)tt_dp_GetVersionInfoW },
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
    { "DriverStoreEnumW", (void *)tt_ds_EnumW },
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
    { "DriverStoreOfflineEnumDriverPackageA", (void *)tt_ds_OfflineEnumA },
    { "DriverStoreOfflineEnumDriverPackageW", (void *)tt_ds_OfflineEnumW },
    { "DriverStoreOfflineFindDriverPackageA", (void *)tt_ds_OfflineFindA },
    { "DriverStoreOfflineFindDriverPackageW", (void *)tt_ds_OfflineFindW },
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
    { "#" #base "0", (void *)tt_mfperf_ord<base##0> }, { "#" #base "1", (void *)tt_mfperf_ord<base##1> }, \
    { "#" #base "2", (void *)tt_mfperf_ord<base##2> }, { "#" #base "3", (void *)tt_mfperf_ord<base##3> }, \
    { "#" #base "4", (void *)tt_mfperf_ord<base##4> }, { "#" #base "5", (void *)tt_mfperf_ord<base##5> }, \
    { "#" #base "6", (void *)tt_mfperf_ord<base##6> }, { "#" #base "7", (void *)tt_mfperf_ord<base##7> }, \
    { "#" #base "8", (void *)tt_mfperf_ord<base##8> }, { "#" #base "9", (void *)tt_mfperf_ord<base##9> }

TT_EXPORTS("mfperfhelper", mfperfhelper,
    { "#1", (void *)tt_mfperf_ord<1> }, { "#2", (void *)tt_mfperf_ord<2> }, { "#3", (void *)tt_mfperf_ord<3> },
    { "#4", (void *)tt_mfperf_ord<4> }, { "#5", (void *)tt_mfperf_ord<5> }, { "#6", (void *)tt_mfperf_ord<6> },
    { "#7", (void *)tt_mfperf_ord<7> }, { "#8", (void *)tt_mfperf_ord<8> }, { "#9", (void *)tt_mfperf_ord<9> },
    MFPERF_ORD10(1), MFPERF_ORD10(2), MFPERF_ORD10(3), MFPERF_ORD10(4), MFPERF_ORD10(5), MFPERF_ORD10(6),
    MFPERF_ORD10(7), MFPERF_ORD10(8), MFPERF_ORD10(9), MFPERF_ORD10(10), MFPERF_ORD10(11), MFPERF_ORD10(12),
    { "#130", (void *)tt_mfperf_ord<130> }, { "#131", (void *)tt_mfperf_ord<131> }, { "#132", (void *)tt_mfperf_ord<132> })
#undef MFPERF_ORD10
