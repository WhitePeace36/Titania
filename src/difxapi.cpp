/*
 * difxapi.dll: Driver Install Frameworks API (all 12 Windows exports).
 *   - DIFXAPISetLogCallbackA/W (__cdecl callbacks) and SetDifxLogCallbackA/W (WINAPI/CALLBACK)
 *     invoked with zero locks held.
 *   - DriverPackagePreinstallA/W, DriverPackageInstallA/W, DriverPackageUninstallA/W,
 *     DriverPackageGetPathA/W backed by setupapi's INF parser, DriverStore, and OEM INF store.
 */
#include "titania.h"
#include "util/guest_probe.h"
#include "util/code_ptr.h"
#include "util/unwind_undo.h"
#include "msi.h"
#include <algorithm>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

using msi::api;
using msi::ansi_to_u16;
using msi::u16_to_ansi;
using msi::wz;
using msi::wc;

typedef HANDLE HKEY;

namespace {

constexpr unsigned MAX_PATH_ = 260;
constexpr size_t MAX_DIFX_STR = 32768;

constexpr DWORD ERR_SUCCESS = 0;
constexpr DWORD ERR_FILE_NOT_FOUND = 2;
constexpr DWORD ERR_BAD_FORMAT = 11;
constexpr DWORD ERR_INVALID_PARAMETER = 87;
constexpr DWORD ERR_INSUFFICIENT_BUFFER = 122;
constexpr DWORD ERR_ALREADY_EXISTS = 183;
constexpr DWORD ERR_DRIVER_PACKAGE_NOT_IN_STORE = 0xE0000302U;

constexpr DWORD DRIVER_PACKAGE_REPAIR = 0x00000001;
constexpr DWORD DRIVER_PACKAGE_FORCE = 0x00000004;
constexpr DWORD DRIVER_PACKAGE_DELETE_FILES = 0x00000020;

constexpr DWORD DIFXAPI_SUCCESS_ = 0;
constexpr DWORD DIFXAPI_INFO_ = 1;
constexpr DWORD DIFXAPI_WARNING_ = 2;
constexpr DWORD DIFXAPI_ERROR_ = 3;

const HKEY HKLM_ = (HKEY)(uintptr_t)(intptr_t)(int32_t)0x80000002;

struct INSTALLERINFO_A_ {
    char *pApplicationId;
    char *pDisplayName;
    char *pProductName;
    char *pMfgName;
};
struct INSTALLERINFO_W_ {
    WCHAR *pApplicationId;
    WCHAR *pDisplayName;
    WCHAR *pProductName;
    WCHAR *pMfgName;
};

struct SYSTEM_INFO_ {
    WORD wProcessorArchitecture, wReserved;
    DWORD dwPageSize;
    void *lpMinimumApplicationAddress, *lpMaximumApplicationAddress;
    uintptr_t dwActiveProcessorMask;
    DWORD dwNumberOfProcessors, dwProcessorType, dwAllocationGranularity;
    WORD wProcessorLevel, wProcessorRevision;
};

typedef void (CDECL  *difxapi_log_a_t)(DWORD event_type, DWORD err_code, const char *desc, void *ctx);
typedef void (CDECL  *difxapi_log_w_t)(DWORD event_type, DWORD err_code, const WCHAR *desc, void *ctx);
typedef void (WINAPI *difx_log_a_t)(DWORD event_type, DWORD err_code, const char *desc, void *ctx);
typedef void (WINAPI *difx_log_w_t)(DWORD event_type, DWORD err_code, const WCHAR *desc, void *ctx);

enum class LogKind { None, ApiA, ApiW, StdA, StdW };
struct LogState {
    LogKind kind = LogKind::None;
    void *fn = nullptr;
    void *ctx = nullptr;
};
pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
LogState g_log;

template <class F> F k32(const char *n) { return api<F>("kernel32", n); }
template <class F> F adv(const char *n) { return api<F>("advapi32", n); }
template <class F> F sp(const char *n) { return api<F>("setupapi", n); }

bool probe_wstr(const WCHAR *s, ustr &out)
{
    return tt_read_guest_wstr(s, out, MAX_DIFX_STR, true);
}

bool probe_astr(const char *s, ustr &out)
{
    std::string a;
    if (!tt_read_guest_astr(s, a, MAX_DIFX_STR, true)) { out.clear(); return false; }
    out = s ? ansi_to_u16(a.c_str()) : ustr();
    return true;
}

void emit_log(DWORD event_type, DWORD err_code, const ustr &msg)
{
    LogState st;
    {
        tt::ScopedLock l(g_log_lock);
        st = g_log;
    }
    if (!st.fn || st.kind == LogKind::None || !tt_code_callable(st.fn)) return;
    switch (st.kind) {
    case LogKind::ApiW:
    case LogKind::StdW: {
        size_t bytes = (msg.size() + 1) * sizeof(WCHAR);
        auto *gw = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
        if (!gw) return;
        memcpy(gw, wc(msg), bytes);
        {
            tt::UnwindUndo gw_undo(gw, tt_heap_free);
            tt::AppCall app;
            if (st.kind == LogKind::ApiW)
                ((difxapi_log_w_t)st.fn)(event_type, err_code, gw, st.ctx);
            else
                ((difx_log_w_t)st.fn)(event_type, err_code, gw, st.ctx);
        }
        tt_heap_free(gw);
        break;
    }
    case LogKind::ApiA:
    case LogKind::StdA: {
        char *ga = nullptr;
        {
            std::string a = u16_to_ansi(msg);
            size_t bytes = a.size() + 1;
            ga = static_cast<char *>(tt_heap_alloc(bytes, false));
            if (!ga) return;
            memcpy(ga, a.c_str(), bytes);
        }
        {
            tt::UnwindUndo ga_undo(ga, tt_heap_free);
            tt::AppCall app;
            if (st.kind == LogKind::ApiA)
                ((difxapi_log_a_t)st.fn)(event_type, err_code, ga, st.ctx);
            else
                ((difx_log_a_t)st.fn)(event_type, err_code, ga, st.ctx);
        }
        tt_heap_free(ga);
        break;
    }
    default: break;
    }
}

WORD sys_arch()
{
    SYSTEM_INFO_ si = {};
    k32<void (WINAPI *)(SYSTEM_INFO_ *)>("GetSystemInfo")(&si);
    return si.wProcessorArchitecture;
}

DWORD validate_inf(const ustr &inf_path)
{
    if (inf_path.empty()) return ERR_INVALID_PARAMETER;
    DWORD attr = k32<DWORD (WINAPI *)(const WCHAR *)>("GetFileAttributesW")(wc(inf_path));
    if (attr == 0xFFFFFFFFU || (attr & 0x10)) return ERR_FILE_NOT_FOUND;
    void *h = sp<void *(WINAPI *)(const WCHAR *, const WCHAR *, UINT, UINT *)>("SetupOpenInfFileW")(
        wc(inf_path), nullptr, 3 /* INF_STYLE_WIN4 | INF_STYLE_OLDNT */, nullptr);
    if (h == (void *)-1) return ERR_BAD_FORMAT;
    sp<void (WINAPI *)(void *)>("SetupCloseInfFile")(h);
    return ERR_SUCCESS;
}

ustr pkg_key_name(const ustr &staged_path)
{
    /* Use the DriverStore package directory name as registry subkey */
    size_t sl = staged_path.find_last_of(u"\\/");
    if (sl == ustr::npos) return staged_path;
    ustr parent = staged_path.substr(0, sl);
    size_t sl2 = parent.find_last_of(u"\\/");
    return sl2 == ustr::npos ? parent : parent.substr(sl2 + 1);
}

static const char16_t kDifxRegBase[] = u"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\DIFx\\DriverStore";

void record_app_assoc(const ustr &staged_path, const ustr &app_id, const ustr &disp_name, const ustr &prod_name, const ustr &mfg_name)
{
    if (app_id.empty() || app_id.find(u'\\') != ustr::npos || app_id.find(u'/') != ustr::npos) return;
    ustr pk = pkg_key_name(staged_path);
    if (pk.empty() || pk == u"." || pk == u"..") return;
    ustr sub = ustr(kDifxRegBase) + u"\\" + pk + u"\\" + app_id;
    auto reg_create = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY *, DWORD *)>("RegCreateKeyExW");
    auto reg_set = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD)>("RegSetValueExW");
    auto reg_close = adv<LONG (WINAPI *)(HKEY)>("RegCloseKey");
    HKEY hk = nullptr;
    if (reg_create(HKLM_, wc(sub), 0, nullptr, 0, 0x20006, nullptr, &hk, nullptr) == 0 && hk) {
        auto put = [&](const char16_t *n, const ustr &v) {
            if (!v.empty()) reg_set(hk, (const WCHAR *)n, 0, 1, (const BYTE *)v.c_str(), (DWORD)((v.size() + 1) * sizeof(WCHAR)));
        };
        put(u"DisplayName", disp_name);
        put(u"ProductName", prod_name);
        put(u"MfgName", mfg_name);
        reg_close(hk);
    }
}

void remove_app_assoc(const ustr &staged_path, const ustr &app_id)
{
    if (app_id.find(u'\\') != ustr::npos || app_id.find(u'/') != ustr::npos) return;
    ustr pk = pkg_key_name(staged_path);
    if (pk.empty() || pk == u"." || pk == u"..") return;
    auto reg_del = adv<LONG (WINAPI *)(HKEY, const WCHAR *)>("RegDeleteTreeW");
    ustr base = ustr(kDifxRegBase) + u"\\" + pk;
    if (!app_id.empty()) reg_del(HKLM_, wc(base + u"\\" + app_id));
    else reg_del(HKLM_, wc(base));
}

/* ------------------------------------------------------------------ exports */

WINAPI void tt_DIFXAPISetLogCallbackA(difxapi_log_a_t cb, void *ctx)
{
    if (cb && !tt_code_callable((const void *)cb)) return;
    tt::ScopedLock l(g_log_lock);
    g_log = cb ? LogState{ LogKind::ApiA, (void *)cb, ctx } : LogState{};
}

WINAPI void tt_DIFXAPISetLogCallbackW(difxapi_log_w_t cb, void *ctx)
{
    if (cb && !tt_code_callable((const void *)cb)) return;
    tt::ScopedLock l(g_log_lock);
    g_log = cb ? LogState{ LogKind::ApiW, (void *)cb, ctx } : LogState{};
}

WINAPI void tt_SetDifxLogCallbackA(difx_log_a_t cb, void *ctx)
{
    if (cb && !tt_code_callable((const void *)cb)) return;
    tt::ScopedLock l(g_log_lock);
    g_log = cb ? LogState{ LogKind::StdA, (void *)cb, ctx } : LogState{};
}

WINAPI void tt_SetDifxLogCallbackW(difx_log_w_t cb, void *ctx)
{
    if (cb && !tt_code_callable((const void *)cb)) return;
    tt::ScopedLock l(g_log_lock);
    g_log = cb ? LogState{ LogKind::StdW, (void *)cb, ctx } : LogState{};
}

WINAPI DWORD tt_DriverPackagePreinstallW(const WCHAR *inf, DWORD flags)
{
    ustr path;
    if (!inf || !probe_wstr(inf, path) || path.empty()) return ERR_INVALID_PARAMETER;
    DWORD vr = validate_inf(path);
    if (vr != ERR_SUCCESS) {
        emit_log(DIFXAPI_ERROR_, vr, u"DriverPackagePreinstall: invalid INF " + path);
        return vr;
    }

    auto ds_find = sp<LONG (WINAPI *)(const WCHAR *, void *, void *, WORD, void *, WCHAR *, DWORD *)>("DriverStoreFindDriverPackageW");
    auto ds_add  = sp<LONG (WINAPI *)(const WCHAR *, void *, void *, WORD, WCHAR *, DWORD *)>("DriverStoreAddDriverPackageW");
    WORD arch = sys_arch();
    WCHAR staged[MAX_PATH_ * 2] = {};
    DWORD slen = MAX_PATH_ * 2;
    bool already = (ds_find(wc(path), nullptr, nullptr, arch, nullptr, staged, &slen) == 0);
    if (already && !(flags & (DRIVER_PACKAGE_REPAIR | DRIVER_PACKAGE_FORCE))) {
        emit_log(DIFXAPI_INFO_, ERR_ALREADY_EXISTS, u"Driver package already preinstalled: " + path);
        return ERR_ALREADY_EXISTS;
    }
    slen = MAX_PATH_ * 2;
    LONG hr = ds_add(wc(path), nullptr, nullptr, arch, staged, &slen);
    if (hr != 0) {
        DWORD err = (DWORD)(hr & 0xFFFFU);
        emit_log(DIFXAPI_ERROR_, err, u"DriverStoreAddDriverPackage failed for " + path);
        return err ? err : ERR_BAD_FORMAT;
    }
    /* Publish OEM INF entry as well */
    sp<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD, DWORD, WCHAR *, DWORD, DWORD *, WCHAR **)>("SetupCopyOEMInfW")(
        wc(path), nullptr, 1 /* SPOST_PATH */, 0, nullptr, 0, nullptr, nullptr);
    emit_log(DIFXAPI_SUCCESS_, ERR_SUCCESS, u"Preinstalled driver package: " + wz(staged));
    return ERR_SUCCESS;
}

WINAPI DWORD tt_DriverPackagePreinstallA(const char *inf, DWORD flags)
{
    ustr path;
    if (!inf || !probe_astr(inf, path) || path.empty()) return ERR_INVALID_PARAMETER;
    return tt_DriverPackagePreinstallW(wc(path), flags);
}

DWORD driver_package_install_impl(const ustr &path, DWORD flags, const ustr *app_id, const ustr *disp, const ustr *prod, const ustr *mfg, BOOL *reboot)
{
    (void)flags;
    if (reboot) {
        if (!tt_mem_writable(reboot, sizeof(BOOL))) return ERR_INVALID_PARAMETER;
        *reboot = FALSE;
    }
    DWORD vr = validate_inf(path);
    if (vr != ERR_SUCCESS) {
        emit_log(DIFXAPI_ERROR_, vr, u"DriverPackageInstall: invalid INF " + path);
        return vr;
    }
    emit_log(DIFXAPI_INFO_, ERR_SUCCESS, u"Installing driver package: " + path);
    auto ds_add = sp<LONG (WINAPI *)(const WCHAR *, void *, void *, WORD, WCHAR *, DWORD *)>("DriverStoreAddDriverPackageW");
    WCHAR staged[MAX_PATH_ * 2] = {};
    DWORD slen = MAX_PATH_ * 2;
    LONG hr = ds_add(wc(path), nullptr, nullptr, sys_arch(), staged, &slen);
    if (hr != 0) {
        DWORD err = (DWORD)(hr & 0xFFFFU);
        emit_log(DIFXAPI_ERROR_, err, u"DriverPackageInstall: failed staging " + path);
        return err ? err : ERR_BAD_FORMAT;
    }
    sp<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD, DWORD, WCHAR *, DWORD, DWORD *, WCHAR **)>("SetupCopyOEMInfW")(
        wc(path), nullptr, 1 /* SPOST_PATH */, 0, nullptr, 0, nullptr, nullptr);
    if (app_id && !app_id->empty())
        record_app_assoc(wz(staged), *app_id, disp ? *disp : ustr(), prod ? *prod : ustr(), mfg ? *mfg : ustr());
    emit_log(DIFXAPI_SUCCESS_, ERR_SUCCESS, u"Installed driver package: " + wz(staged));
    return ERR_SUCCESS;
}

WINAPI DWORD tt_DriverPackageInstallW(const WCHAR *inf, DWORD flags, const INSTALLERINFO_W_ *info, BOOL *reboot)
{
    ustr path, app_id, disp, prod, mfg;
    if (!inf || !probe_wstr(inf, path) || path.empty()) return ERR_INVALID_PARAMETER;
    if (info) {
        if (!tt_mem_readable(info, sizeof(*info))) return ERR_INVALID_PARAMETER;
        if (!probe_wstr(info->pApplicationId, app_id) || !probe_wstr(info->pDisplayName, disp) ||
            !probe_wstr(info->pProductName, prod) || !probe_wstr(info->pMfgName, mfg))
            return ERR_INVALID_PARAMETER;
    }
    return driver_package_install_impl(path, flags, info ? &app_id : nullptr, info ? &disp : nullptr,
                                       info ? &prod : nullptr, info ? &mfg : nullptr, reboot);
}

WINAPI DWORD tt_DriverPackageInstallA(const char *inf, DWORD flags, const INSTALLERINFO_A_ *info, BOOL *reboot)
{
    ustr path, app_id, disp, prod, mfg;
    if (!inf || !probe_astr(inf, path) || path.empty()) return ERR_INVALID_PARAMETER;
    if (info) {
        if (!tt_mem_readable(info, sizeof(*info))) return ERR_INVALID_PARAMETER;
        if (!probe_astr(info->pApplicationId, app_id) || !probe_astr(info->pDisplayName, disp) ||
            !probe_astr(info->pProductName, prod) || !probe_astr(info->pMfgName, mfg))
            return ERR_INVALID_PARAMETER;
    }
    return driver_package_install_impl(path, flags, info ? &app_id : nullptr, info ? &disp : nullptr,
                                       info ? &prod : nullptr, info ? &mfg : nullptr, reboot);
}

DWORD driver_package_uninstall_impl(const ustr &path, DWORD flags, const ustr *app_id, BOOL *reboot)
{
    if (reboot) {
        if (!tt_mem_writable(reboot, sizeof(BOOL))) return ERR_INVALID_PARAMETER;
        *reboot = FALSE;
    }
    if (path.empty()) return ERR_INVALID_PARAMETER;
    auto ds_find = sp<LONG (WINAPI *)(const WCHAR *, void *, void *, WORD, void *, WCHAR *, DWORD *)>("DriverStoreFindDriverPackageW");
    auto ds_del  = sp<LONG (WINAPI *)(const WCHAR *, void *, void *)>("DriverStoreDeleteDriverPackageW");

    WCHAR staged[MAX_PATH_ * 2] = {};
    DWORD slen = MAX_PATH_ * 2;
    LONG hr = ds_find(wc(path), nullptr, nullptr, sys_arch(), nullptr, staged, &slen);
    if (hr != 0) {
        emit_log(DIFXAPI_WARNING_, ERR_DRIVER_PACKAGE_NOT_IN_STORE, u"Driver package not in store: " + path);
        return ERR_DRIVER_PACKAGE_NOT_IN_STORE;
    }
    remove_app_assoc(wz(staged), app_id ? *app_id : ustr());
    if ((flags & DRIVER_PACKAGE_DELETE_FILES) || !app_id || app_id->empty()) {
        ds_del(wc(path), nullptr, nullptr);
    }
    emit_log(DIFXAPI_SUCCESS_, ERR_SUCCESS, u"Uninstalled driver package: " + path);
    return ERR_SUCCESS;
}

WINAPI DWORD tt_DriverPackageUninstallW(const WCHAR *inf, DWORD flags, const INSTALLERINFO_W_ *info, BOOL *reboot)
{
    ustr path, app_id;
    if (!inf || !probe_wstr(inf, path) || path.empty()) return ERR_INVALID_PARAMETER;
    if (info) {
        if (!tt_mem_readable(info, sizeof(*info))) return ERR_INVALID_PARAMETER;
        if (!probe_wstr(info->pApplicationId, app_id)) return ERR_INVALID_PARAMETER;
    }
    return driver_package_uninstall_impl(path, flags, info ? &app_id : nullptr, reboot);
}

WINAPI DWORD tt_DriverPackageUninstallA(const char *inf, DWORD flags, const INSTALLERINFO_A_ *info, BOOL *reboot)
{
    ustr path, app_id;
    if (!inf || !probe_astr(inf, path) || path.empty()) return ERR_INVALID_PARAMETER;
    if (info) {
        if (!tt_mem_readable(info, sizeof(*info))) return ERR_INVALID_PARAMETER;
        if (!probe_astr(info->pApplicationId, app_id)) return ERR_INVALID_PARAMETER;
    }
    return driver_package_uninstall_impl(path, flags, info ? &app_id : nullptr, reboot);
}

WINAPI DWORD tt_DriverPackageGetPathW(const WCHAR *inf, WCHAR *dest, DWORD *count)
{
    ustr path;
    if (!inf || !probe_wstr(inf, path) || path.empty()) return ERR_INVALID_PARAMETER;
    if (!count || !tt_mem_writable(count, sizeof(DWORD))) return ERR_INVALID_PARAMETER;
    DWORD cap = *count;
    if (dest && cap) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)cap, sizeof(WCHAR), &bytes) || !tt_mem_writable(dest, bytes))
            return ERR_INVALID_PARAMETER;
    }

    auto ds_find = sp<LONG (WINAPI *)(const WCHAR *, void *, void *, WORD, void *, WCHAR *, DWORD *)>("DriverStoreFindDriverPackageW");
    WCHAR staged[MAX_PATH_ * 2] = {};
    DWORD slen = MAX_PATH_ * 2;
    LONG hr = ds_find(wc(path), nullptr, nullptr, sys_arch(), nullptr, staged, &slen);
    if (hr != 0) return ERR_DRIVER_PACKAGE_NOT_IN_STORE;

    ustr found = wz(staged);
    DWORD need = (DWORD)found.size() + 1;
    *count = need;
    if (!dest || cap < need) return ERR_INSUFFICIENT_BUFFER;
    memcpy(dest, found.c_str(), (size_t)need * sizeof(WCHAR));
    return ERR_SUCCESS;
}

WINAPI DWORD tt_DriverPackageGetPathA(const char *inf, char *dest, DWORD *count)
{
    ustr path;
    if (!inf || !probe_astr(inf, path) || path.empty()) return ERR_INVALID_PARAMETER;
    if (!count || !tt_mem_writable(count, sizeof(DWORD))) return ERR_INVALID_PARAMETER;
    DWORD cap = *count;
    if (dest && cap && !tt_mem_writable(dest, cap)) return ERR_INVALID_PARAMETER;

    WCHAR wbuf[MAX_PATH_ * 2] = {};
    DWORD wlen = MAX_PATH_ * 2;
    DWORD rc = tt_DriverPackageGetPathW(wc(path), wbuf, &wlen);
    if (rc != ERR_SUCCESS) return rc;

    std::string a = u16_to_ansi(wz(wbuf));
    DWORD need = (DWORD)a.size() + 1;
    *count = need;
    if (!dest || cap < need) return ERR_INSUFFICIENT_BUFFER;
    memcpy(dest, a.c_str(), need);
    return ERR_SUCCESS;
}

} // namespace

TT_EXPORTS("difxapi", difxapi,
    TT_X(DIFXAPISetLogCallbackA), TT_X(DIFXAPISetLogCallbackW),
    TT_X(DriverPackageGetPathA), TT_X(DriverPackageGetPathW),
    TT_X(DriverPackageInstallA), TT_X(DriverPackageInstallW),
    TT_X(DriverPackagePreinstallA), TT_X(DriverPackagePreinstallW),
    TT_X(DriverPackageUninstallA), TT_X(DriverPackageUninstallW),
    TT_X(SetDifxLogCallbackA), TT_X(SetDifxLogCallbackW))
