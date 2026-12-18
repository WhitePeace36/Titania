/*
 * newdev.dll: Windows New Device Installation API.
 *
 * Implements the 12 MS-documented driver installation / rollback / uninstall entry points:
 *   DiInstallDriverA/W                   UpdateDriverForPlugAndPlayDevicesA/W
 *   InstallNewDevice                     InstallSelectedDriver
 *   DiInstallDevice                      DiRollbackDriver
 *   DiShowUpdateDevice                   DiUninstallDevice
 *   DiUninstallDriverA/W
 *
 * Validates all guest pointers (tt_mem_readable/tt_mem_writable), struct sizes, flags, admin
 * privileges, and INF files (via DOS->Unix translation + setupapi!SetupOpenInfFileW), never
 * blocks on modal UI, and never modifies host kernel drivers (failing cleanly with
 * ERROR_NO_SUCH_DEVINST / ERROR_NO_MORE_ITEMS when no matching Windows PnP device exists).
 */
#include "titania.h"
#include "com.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string>

namespace {

typedef std::u16string ustr;

constexpr DWORD ND_ERR_FILE_NOT_FOUND = 2;
constexpr DWORD ND_ERR_PATH_NOT_FOUND = 3;
constexpr DWORD ND_ERR_ACCESS_DENIED = 5;
constexpr DWORD ND_ERR_INVALID_HANDLE = 6;
constexpr DWORD ND_ERR_INVALID_PARAMETER = 87;
constexpr DWORD ND_ERR_NO_MORE_ITEMS = 259;
constexpr DWORD ND_ERR_INVALID_FLAGS = 1004;
constexpr DWORD ND_ERR_INVALID_USER_BUFFER = 1784;
constexpr DWORD ND_ERR_WRONG_INF_STYLE = 0xE0000100u;
constexpr DWORD ND_ERR_NO_SUCH_DEVINST = 0xE000020Bu;
constexpr DWORD ND_ERR_IN_WOW64 = 0xE0000235u;

constexpr DWORD ND_INSTALLFLAG_BITS = 0x00000007u;   /* FORCE | READONLY | NONINTERACTIVE */
constexpr DWORD ND_DIIRFLAG_VALID = 0x0000003Fu;     /* INF_ALREADY_COPIED | FORCE_INF | HW_USING_THE_INF | HOTPATCH | NOBACKUP | PRE_INSTALL */
constexpr DWORD ND_DIURFLAG_VALID = 0x00000003u;     /* NO_REMOVE_INF | RESERVED */
constexpr DWORD ND_DIIDFLAG_BITS = 0x0000000Fu;      /* SHOWSEARCHUI | NOFINISHINSTALLUI | INSTALLNULLDRIVER | INSTALLCOPYINFDRIVERS */
constexpr DWORD ND_ROLLBACK_BITS = 0x00000001u;      /* ROLLBACK_FLAG_NO_UI */

struct SP_DEVINFO_DATA_ {
    DWORD cbSize;
    GUID ClassGuid;
    DWORD DevInst;
    ULONG_PTR Reserved;
};
#if defined(__x86_64__)
static_assert(sizeof(SP_DEVINFO_DATA_) == 32, "SP_DEVINFO_DATA x64");
#else
static_assert(sizeof(SP_DEVINFO_DATA_) == 28, "SP_DEVINFO_DATA i386");
#endif

template <class F> F api(const char *dll, const char *name) { return (F)tt_builtin_lookup(dll, name); }

const WCHAR *wc(const ustr &s) { return (const WCHAR *)s.c_str(); }

bool probe_wstr(const WCHAR *s, ustr &out, size_t max_chars = 32768)
{
    out.clear();
    if (!s) return false;
    for (size_t i = 0; i < max_chars; i++) {
        if (!tt_mem_readable(s + i, sizeof(WCHAR))) return false;
        WCHAR c = s[i];
        if (!c) return true;
        out.push_back((char16_t)c);
    }
    return false;
}

bool probe_astr(const char *s, std::string &out, size_t max_chars = 32768)
{
    out.clear();
    if (!s) return false;
    for (size_t i = 0; i < max_chars; i++) {
        if (!tt_mem_readable(s + i, 1)) return false;
        char c = s[i];
        if (!c) return true;
        out.push_back(c);
    }
    return false;
}

ustr ansi_to_u16(const std::string &a)
{
    if (a.empty()) return ustr();
    typedef int (WINAPI *mb_t)(UINT, DWORD, const char *, int, WCHAR *, int);
    auto fn = api<mb_t>("kernel32", "MultiByteToWideChar");
    if (!fn) return ustr(a.begin(), a.end());
    int n = fn(0, 0, a.data(), (int)a.size(), nullptr, 0);
    if (n <= 0) return ustr();
    ustr out((size_t)n, u'\0');
    fn(0, 0, a.data(), (int)a.size(), (WCHAR *)out.data(), n);
    return out;
}

bool is_admin_token()
{
    struct { BYTE rev, count, auth[6]; DWORD sub[2]; } sid = { 1, 2, { 0, 0, 0, 0, 0, 5 }, { 32, 544 } };
    BOOL member = FALSE;
    auto fn = api<BOOL (WINAPI *)(HANDLE, const void *, BOOL *)>("advapi32", "CheckTokenMembership");
    if (!fn) return true;
    return fn(nullptr, &sid, &member) && member;
}

bool validate_reboot_bool(BOOL *reboot)
{
    if (!reboot) return true;
    if (!tt_mem_writable(reboot, sizeof(BOOL))) {
        tt_set_last_error(ND_ERR_INVALID_USER_BUFFER);
        return false;
    }
    *reboot = FALSE;
    return true;
}

bool validate_reboot_dword(DWORD *reboot)
{
    if (!reboot) return true;
    if (!tt_mem_writable(reboot, sizeof(DWORD))) {
        tt_set_last_error(ND_ERR_INVALID_USER_BUFFER);
        return false;
    }
    *reboot = 0;
    return true;
}

bool validate_devinfo(void *dev_info_set, const void *dev_info_data)
{
    if (!dev_info_set || dev_info_set == (void *)(intptr_t)-1) {
        tt_set_last_error(ND_ERR_INVALID_HANDLE);
        return false;
    }
    if (!dev_info_data) {
        tt_set_last_error(ND_ERR_INVALID_PARAMETER);
        return false;
    }
    if (!tt_mem_readable(dev_info_data, sizeof(SP_DEVINFO_DATA_))) {
        tt_set_last_error(ND_ERR_INVALID_USER_BUFFER);
        return false;
    }
    SP_DEVINFO_DATA_ copy{};
    memcpy(&copy, dev_info_data, sizeof copy);
    if (copy.cbSize != sizeof(SP_DEVINFO_DATA_)) {
        tt_set_last_error(ND_ERR_INVALID_USER_BUFFER);
        return false;
    }
    return true;
}

/* Verify INF file exists on disk (DOS->Unix + O_NOFOLLOW) and opens cleanly in setupapi. */
bool verify_inf_file(const ustr &inf_w)
{
    char *u8 = tt_w2u(wc(inf_w), (int)inf_w.size());
    if (!u8) { tt_set_last_error(ND_ERR_INVALID_PARAMETER); return false; }
    char *unix_p = tt_win_to_unix(u8);
    free(u8);
    if (!unix_p || !*unix_p) {
        free(unix_p);
        tt_set_last_error(ND_ERR_PATH_NOT_FOUND);
        return false;
    }
    int fd;
    do { fd = open(unix_p, O_RDONLY | O_CLOEXEC | O_NOFOLLOW); } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        DWORD err = (errno == EACCES || errno == EPERM || errno == ELOOP) ? ND_ERR_ACCESS_DENIED :
                    (errno == ENOTDIR) ? ND_ERR_PATH_NOT_FOUND : ND_ERR_FILE_NOT_FOUND;
        free(unix_p);
        tt_set_last_error(err);
        return false;
    }
    struct stat st;
    bool is_reg = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode));
    close(fd);
    free(unix_p);
    if (!is_reg) {
        tt_set_last_error(ND_ERR_FILE_NOT_FOUND);
        return false;
    }

    typedef void *(WINAPI *open_inf_t)(const WCHAR *, const WCHAR *, UINT, UINT *);
    typedef void (WINAPI *close_inf_t)(void *);
    auto open_inf = api<open_inf_t>("setupapi", "SetupOpenInfFileW");
    auto close_inf = api<close_inf_t>("setupapi", "SetupCloseInfFile");
    if (open_inf && close_inf) {
        UINT err_line = 0;
        void *hinf = open_inf(wc(inf_w), nullptr, 2 /* INF_STYLE_WIN4 */, &err_line);
        if (!hinf || hinf == (void *)(intptr_t)-1) {
            if (!tt_get_last_error()) tt_set_last_error(ND_ERR_WRONG_INF_STYLE);
            return false;
        }
        close_inf(hinf);
    }
    return true;
}

/* ------------------------------------------------------------------ Win32 exports */

WINAPI BOOL tt_DiInstallDriverW(HWND parent, const WCHAR *inf_path, DWORD flags, BOOL *reboot)
{
    (void)parent;
    if (!validate_reboot_bool(reboot)) return FALSE;
    if (flags & ~ND_DIIRFLAG_VALID) {
        tt_set_last_error(ND_ERR_INVALID_FLAGS);
        return FALSE;
    }
    if (inf_path) {
        ustr inf;
        if (!probe_wstr(inf_path, inf) || inf.empty()) {
            tt_set_last_error(ND_ERR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!verify_inf_file(inf)) return FALSE;
    }
    if (!is_admin_token()) {
        tt_set_last_error(ND_ERR_ACCESS_DENIED);
        return FALSE;
    }
    /* Never install kernel drivers onto the host; report no matching hardware device. */
    tt_set_last_error(ND_ERR_NO_SUCH_DEVINST);
    return FALSE;
}

WINAPI BOOL tt_DiInstallDriverA(HWND parent, const char *inf_path, DWORD flags, BOOL *reboot)
{
    if (!validate_reboot_bool(reboot)) return FALSE;
    if (!inf_path) return tt_DiInstallDriverW(parent, nullptr, flags, reboot);
    std::string a;
    if (!probe_astr(inf_path, a) || a.empty()) {
        tt_set_last_error(ND_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    ustr w = ansi_to_u16(a);
    return tt_DiInstallDriverW(parent, wc(w), flags, reboot);
}

WINAPI BOOL tt_DiUninstallDriverW(HWND parent, const WCHAR *inf_path, DWORD flags, BOOL *reboot)
{
    (void)parent;
    if (!validate_reboot_bool(reboot)) return FALSE;
    ustr inf;
    if (!probe_wstr(inf_path, inf) || inf.empty()) {
        tt_set_last_error(ND_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (flags & ~ND_DIURFLAG_VALID) {
        tt_set_last_error(ND_ERR_INVALID_FLAGS);
        return FALSE;
    }
    if (!verify_inf_file(inf)) return FALSE;
    if (!is_admin_token()) {
        tt_set_last_error(ND_ERR_ACCESS_DENIED);
        return FALSE;
    }
    tt_set_last_error(ND_ERR_NO_SUCH_DEVINST);
    return FALSE;
}

WINAPI BOOL tt_DiUninstallDriverA(HWND parent, const char *inf_path, DWORD flags, BOOL *reboot)
{
    if (!validate_reboot_bool(reboot)) return FALSE;
    std::string a;
    if (!probe_astr(inf_path, a) || a.empty()) {
        tt_set_last_error(ND_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    ustr w = ansi_to_u16(a);
    return tt_DiUninstallDriverW(parent, wc(w), flags, reboot);
}

WINAPI BOOL tt_UpdateDriverForPlugAndPlayDevicesW(HWND parent, const WCHAR *hardware_id,
                                                   const WCHAR *inf_path, DWORD flags, BOOL *reboot)
{
    (void)parent;
#if !defined(__x86_64__)
    (void)hardware_id; (void)inf_path; (void)flags; (void)reboot;
    tt_set_last_error(ND_ERR_IN_WOW64);
    return FALSE;
#endif
    if (!validate_reboot_bool(reboot)) return FALSE;
    ustr hwid, inf;
    if (!probe_wstr(hardware_id, hwid) || hwid.empty() ||
        !probe_wstr(inf_path, inf) || inf.empty()) {
        tt_set_last_error(ND_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (flags & ~ND_INSTALLFLAG_BITS) {
        tt_set_last_error(ND_ERR_INVALID_FLAGS);
        return FALSE;
    }
    if (!verify_inf_file(inf)) return FALSE;
    if (!is_admin_token()) {
        tt_set_last_error(ND_ERR_ACCESS_DENIED);
        return FALSE;
    }
    tt_set_last_error(ND_ERR_NO_SUCH_DEVINST);
    return FALSE;
}

WINAPI BOOL tt_UpdateDriverForPlugAndPlayDevicesA(HWND parent, const char *hardware_id,
                                                   const char *inf_path, DWORD flags, BOOL *reboot)
{
#if !defined(__x86_64__)
    (void)parent; (void)hardware_id; (void)inf_path; (void)flags; (void)reboot;
    tt_set_last_error(ND_ERR_IN_WOW64);
    return FALSE;
#endif
    if (!validate_reboot_bool(reboot)) return FALSE;
    std::string ha, ia;
    if (!probe_astr(hardware_id, ha) || ha.empty() ||
        !probe_astr(inf_path, ia) || ia.empty()) {
        tt_set_last_error(ND_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    ustr hw = ansi_to_u16(ha), iw = ansi_to_u16(ia);
    return tt_UpdateDriverForPlugAndPlayDevicesW(parent, wc(hw), wc(iw), flags, reboot);
}

WINAPI BOOL tt_InstallNewDevice(HWND parent, const GUID *class_guid, DWORD *reboot)
{
    (void)parent;
    if (!validate_reboot_dword(reboot)) return FALSE;
    if (class_guid && !tt_mem_readable(class_guid, sizeof(GUID))) {
        tt_set_last_error(ND_ERR_INVALID_USER_BUFFER);
        return FALSE;
    }
    if (!is_admin_token()) {
        tt_set_last_error(ND_ERR_ACCESS_DENIED);
        return FALSE;
    }
    tt_set_last_error(ND_ERR_NO_SUCH_DEVINST);
    return FALSE;
}

WINAPI BOOL tt_InstallSelectedDriver(HWND parent, void *dev_info_set, const WCHAR *reserved,
                                     BOOL backup, DWORD *reboot)
{
    (void)parent; (void)backup;
    if (!validate_reboot_dword(reboot)) return FALSE;
    if (!dev_info_set || dev_info_set == (void *)(intptr_t)-1) {
        tt_set_last_error(ND_ERR_INVALID_HANDLE);
        return FALSE;
    }
    if (reserved) {
        ustr r;
        if (!probe_wstr(reserved, r)) {
            tt_set_last_error(ND_ERR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    if (!is_admin_token()) {
        tt_set_last_error(ND_ERR_ACCESS_DENIED);
        return FALSE;
    }
    tt_set_last_error(ND_ERR_NO_SUCH_DEVINST);
    return FALSE;
}

WINAPI BOOL tt_DiInstallDevice(HWND parent, void *dev_info_set, void *dev_info_data,
                               void *drv_info_data, DWORD flags, BOOL *reboot)
{
    (void)parent;
    if (!validate_reboot_bool(reboot)) return FALSE;
    if (!validate_devinfo(dev_info_set, dev_info_data)) return FALSE;
    if (drv_info_data) {
        if (!tt_mem_readable(drv_info_data, sizeof(DWORD))) {
            tt_set_last_error(ND_ERR_INVALID_USER_BUFFER);
            return FALSE;
        }
        DWORD cb = 0;
        memcpy(&cb, drv_info_data, sizeof cb);
        if (cb < sizeof(DWORD) || cb > 4096 || !tt_mem_readable(drv_info_data, cb)) {
            tt_set_last_error(ND_ERR_INVALID_USER_BUFFER);
            return FALSE;
        }
    }
    if (flags & ~ND_DIIDFLAG_BITS) {
        tt_set_last_error(ND_ERR_INVALID_FLAGS);
        return FALSE;
    }
    if (!is_admin_token()) {
        tt_set_last_error(ND_ERR_ACCESS_DENIED);
        return FALSE;
    }
    tt_set_last_error(ND_ERR_NO_SUCH_DEVINST);
    return FALSE;
}

WINAPI BOOL tt_DiRollbackDriver(void *dev_info_set, void *dev_info_data, HWND parent,
                                DWORD flags, BOOL *reboot)
{
    (void)parent;
    if (!validate_reboot_bool(reboot)) return FALSE;
    if (!validate_devinfo(dev_info_set, dev_info_data)) return FALSE;
    if (flags & ~ND_ROLLBACK_BITS) {
        tt_set_last_error(ND_ERR_INVALID_FLAGS);
        return FALSE;
    }
    if (!is_admin_token()) {
        tt_set_last_error(ND_ERR_ACCESS_DENIED);
        return FALSE;
    }
    /* MS-documented error when no backup driver is available to roll back to */
    tt_set_last_error(ND_ERR_NO_MORE_ITEMS);
    return FALSE;
}

WINAPI BOOL tt_DiShowUpdateDevice(HWND parent, void *dev_info_set, void *dev_info_data,
                                  DWORD flags, BOOL *reboot)
{
    (void)parent;
    if (!validate_reboot_bool(reboot)) return FALSE;
    if (!validate_devinfo(dev_info_set, dev_info_data)) return FALSE;
    if (flags != 0) {
        tt_set_last_error(ND_ERR_INVALID_FLAGS);
        return FALSE;
    }
    if (!is_admin_token()) {
        tt_set_last_error(ND_ERR_ACCESS_DENIED);
        return FALSE;
    }
    tt_set_last_error(ND_ERR_NO_SUCH_DEVINST);
    return FALSE;
}

WINAPI BOOL tt_DiUninstallDevice(HWND parent, void *dev_info_set, void *dev_info_data,
                                 DWORD flags, BOOL *reboot)
{
    (void)parent;
    if (!validate_reboot_bool(reboot)) return FALSE;
    if (!validate_devinfo(dev_info_set, dev_info_data)) return FALSE;
    if (flags != 0) {
        tt_set_last_error(ND_ERR_INVALID_FLAGS);
        return FALSE;
    }
    if (!is_admin_token()) {
        tt_set_last_error(ND_ERR_ACCESS_DENIED);
        return FALSE;
    }
    tt_set_last_error(ND_ERR_NO_SUCH_DEVINST);
    return FALSE;
}

WINAPI void tt_DeviceInternetSettingUiW(HWND parent, HANDLE hinst, const WCHAR *cmdline, int show)
{
    (void)parent; (void)hinst; (void)show;
    if (cmdline) {
        ustr cmd;
        if (!probe_wstr(cmdline, cmd, 4096)) {
            tt_set_last_error(ND_ERR_INVALID_PARAMETER);
            return;
        }
    }
    if (!is_admin_token()) {
        tt_set_last_error(ND_ERR_ACCESS_DENIED);
        return;
    }
    tt_set_last_error(1223u /* ERROR_CANCELLED */);
}

WINAPI BOOL tt_InstallWindowsUpdateDriver(HWND parent, const WCHAR *hw_id, DWORD flags, BOOL *reboot)
{
    (void)parent; (void)flags;
    if (!validate_reboot_bool(reboot)) return FALSE;
    if (hw_id) {
        size_t len = 0;
        if (!tt_safe_wcsnlen(hw_id, 4096, &len) || len == 0 || len >= 4096) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    if (!is_admin_token()) {
        tt_set_last_error(ND_ERR_ACCESS_DENIED);
        return FALSE;
    }
    tt_set_last_error(ND_ERR_NO_SUCH_DEVINST);
    return FALSE;
}

WINAPI BOOL tt_SetInternetPolicies(DWORD flags)
{
    (void)flags;
    if (!is_admin_token()) {
        tt_set_last_error(ND_ERR_ACCESS_DENIED);
        return FALSE;
    }
    return TRUE;
}

WINAPI DWORD tt_pDiDeviceInstallActionW(HWND parent, HANDLE hinst, const WCHAR *cmdline, int show)
{
    (void)parent; (void)hinst; (void)show;
    ustr cmd;
    if (!cmdline || !probe_wstr(cmdline, cmd, 4096) || cmd.empty())
        return ND_ERR_INVALID_PARAMETER;
    return is_admin_token() ? ND_ERR_NO_SUCH_DEVINST : ND_ERR_ACCESS_DENIED;
}

WINAPI DWORD tt_pDiDeviceInstallNotificationW(HWND parent, HANDLE hinst, const WCHAR *cmdline, int show)
{
    (void)parent; (void)hinst; (void)show;
    ustr cmd;
    if (!cmdline || !probe_wstr(cmdline, cmd, 4096) || cmd.empty())
        return ND_ERR_INVALID_PARAMETER;
    return is_admin_token() ? ND_ERR_NO_SUCH_DEVINST : ND_ERR_ACCESS_DENIED;
}

WINAPI BOOL tt_pDiDoDeviceInstallAsAdmin(HWND parent, void *dev_info_set, void *dev_info_data,
                                         void *drv_info_data, DWORD flags, BOOL *reboot)
{
    return tt_DiInstallDevice(parent, dev_info_set, dev_info_data, drv_info_data, flags, reboot);
}

WINAPI BOOL tt_pDiDoFinishInstallAsAdmin(HWND parent, void *dev_info_set, void *dev_info_data,
                                         DWORD flags, BOOL *reboot)
{
    return tt_DiShowUpdateDevice(parent, dev_info_set, dev_info_data, flags, reboot);
}

WINAPI BOOL tt_pDiDoNullDriverInstall(void *dev_info_set, void *dev_info_data,
                                      DWORD flags, BOOL *reboot)
{
    return tt_DiUninstallDevice(nullptr, dev_info_set, dev_info_data, flags, reboot);
}

} // namespace

TT_EXPORTS("newdev", newdev,
    TT_X(DiInstallDriverA), TT_X(DiInstallDriverW),
    TT_X(UpdateDriverForPlugAndPlayDevicesA), TT_X(UpdateDriverForPlugAndPlayDevicesW),
    TT_X(InstallNewDevice), TT_X(InstallSelectedDriver),
    TT_X(DiInstallDevice), TT_X(DiRollbackDriver),
    TT_X(DiShowUpdateDevice), TT_X(DiUninstallDevice),
    TT_X(DiUninstallDriverA), TT_X(DiUninstallDriverW),
    TT_X(DeviceInternetSettingUiW), TT_X(InstallWindowsUpdateDriver),
    TT_X(SetInternetPolicies),
    TT_X(pDiDeviceInstallActionW), TT_X(pDiDeviceInstallNotificationW),
    TT_X(pDiDoDeviceInstallAsAdmin), TT_X(pDiDoFinishInstallAsAdmin),
    TT_X(pDiDoNullDriverInstall))
