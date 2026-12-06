/*
 * P3-1 Core Kernel closure (Part 2B): kernel32 companion APIs + remaining 2 sechost exports.
 *
 * Covers:
 *   - Volumes, DOS devices, mount points, file helpers (DefineDosDeviceA/W, SetVolumeMountPointA/W,
 *     DeleteVolumeMountPointA/W, SetVolumeLabelA/W, FindFirstVolumeMountPointA/W, FindVolumeMountPointClose,
 *     MoveFileWithProgressA/W, ReplaceFile, CheckNameLegalDOS8Dot3A/W)
 *   - Transacted file APIs (CreateDirectory/CreateFile/CreateHardLink/DeleteFile/FindFirstFile/
 *     GetFileAttributes/MoveFile/RemoveDirectory Transacted A/W)
 *   - Backup streams (BackupRead, BackupSeek, BackupWrite)
 *   - Mailslots (CreateMailslotA/W, GetMailslotInfo, SetMailslotInfo)
 *   - Console aliases, command history, input exe name, pseudo-consoles, console handles/fonts/modes
 *   - User-Mode Scheduling (UMS) APIs
 *   - Tape APIs (CreateTapePartition, EraseTape, Get/SetTapeParameters, Get/SetTapePosition,
 *     GetTapeStatus, PrepareTape, WriteTapemark)
 *   - AppRecovery, CommConfigDialog, Power, Selector, Profile, HandleContext, CriticalSection,
 *     TLS internal, LoadModule, FatalExit, WinMM time* forwarders, Win9x/i386 thunk exports
 *   - sechost device notification registration (I_ScRegisterDeviceNotification, I_ScUnregisterDeviceNotification)
 */
#include "titania.h"
#include "codepage.h"
#include "fingerprint.h"

#include <algorithm>
#include <atomic>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <map>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

typedef LONG HRESULT;

#ifndef ERROR_BUFFER_OVERFLOW
#define ERROR_BUFFER_OVERFLOW 111
#endif
#ifndef ERROR_LABEL_TOO_LONG
#define ERROR_LABEL_TOO_LONG 154
#endif
#ifndef ERROR_BUSY
#define ERROR_BUSY 170
#endif
#ifndef ERROR_SEEK
#define ERROR_SEEK 25
#endif
#ifndef ERROR_WRITE_FAULT
#define ERROR_WRITE_FAULT 29
#endif
#ifndef ERROR_CANCELLED
#define ERROR_CANCELLED 1223
#endif
#ifndef S_OK
#define S_OK ((HRESULT)0)
#endif

template <class Fn>
static Fn k32_fn(void **slot, const char *name)
{
    return (Fn)tt_cached_builtin(slot, "kernel32", name);
}

static bool probe_read(const void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    NTSTATUS st = 0;
    return tt_probe_read_range(p, n, &st);
}

static bool probe_write(void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    NTSTATUS st = 0;
    return tt_probe_write_range(p, n, &st);
}

static std::string to_lower_ascii(const std::string &s)
{
    std::string r = s;
    for (char &c : r) c = (char)tolower((unsigned char)c);
    return r;
}

static std::u16string to_lower_u16(const WCHAR *w)
{
    std::u16string r;
    if (!w) return r;
    for (size_t i = 0; i < 1024 && probe_read(w + i, sizeof(WCHAR)) && w[i]; i++) {
        WCHAR c = w[i];
        if (c >= 'A' && c <= 'Z') c = (WCHAR)(c + 32);
        r.push_back((char16_t)c);
    }
    return r;
}

static std::u16string copy_u16_safe(const WCHAR *w, size_t limit = 32768)
{
    std::u16string r;
    if (!w) return r;
    for (size_t i = 0; i < limit && probe_read(w + i, sizeof(WCHAR)) && w[i]; i++)
        r.push_back((char16_t)w[i]);
    return r;
}

static bool valid_ktm_tx(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) return false;
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    return o && o->u.custom.kind == 'T';
}

/* ============================================================================
 * 1. Volumes, DOS Devices, Mount Points, Labels, MoveFileWithProgress, 8.3 Names
 * ============================================================================ */

static pthread_mutex_t g_dosdev_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<std::string, std::vector<std::string>> g_dosdev_map;
static std::unordered_map<std::string, std::string> g_vol_mounts;
static std::unordered_map<std::string, std::u16string> g_vol_labels;

static WINAPI BOOL tt_DefineDosDeviceW(DWORD flags, const WCHAR *dev_name, const WCHAR *target_path)
{
    if (!dev_name || !probe_read(dev_name, sizeof(WCHAR)) || !dev_name[0]) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (flags & ~0x1Fu /* DDD_RAW_TARGET_PATH | REMOVE_DEFINITION | EXACT_MATCH_ON_REMOVE | NO_BROADCAST_SYSTEM | LUID_BROADCAST_DRIVE */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::U8 du(dev_name);
    if (!du.c_str() || !*du.c_str()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string key = to_lower_ascii(du.c_str());

    std::string target;
    if (target_path) {
        tt::U8 tu(target_path);
        if (tu.c_str()) target = tu.c_str();
    }

    tt::ScopedLock lk(g_dosdev_lock);
    if (flags & 0x2u /* DDD_REMOVE_DEFINITION */) {
        auto it = g_dosdev_map.find(key);
        if (it == g_dosdev_map.end() || it->second.empty()) {
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }
        if ((flags & 0x4u /* DDD_EXACT_MATCH_ON_REMOVE */) && !target.empty()) {
            auto &v = it->second;
            auto fit = std::find_if(v.begin(), v.end(), [&](const std::string &s) {
                return !strcasecmp(s.c_str(), target.c_str());
            });
            if (fit == v.end()) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
            v.erase(fit);
        } else {
            it->second.pop_back();
        }
        if (it->second.empty()) g_dosdev_map.erase(it);
        return TRUE;
    }

    if (!target_path) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string stored = (flags & 0x1u /* DDD_RAW_TARGET_PATH */) ? target : ("\\??\\" + target);
    g_dosdev_map[key].push_back(stored);
    return TRUE;
}

static WINAPI BOOL tt_DefineDosDeviceA(DWORD flags, const char *dev_name, const char *target_path)
{
    if (!dev_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::A16 wd(dev_name);
    if (target_path) {
        tt::A16 wt(target_path);
        return tt_DefineDosDeviceW(flags, wd.c_str(), wt.c_str());
    }
    return tt_DefineDosDeviceW(flags, wd.c_str(), nullptr);
}

static WINAPI BOOL tt_SetVolumeMountPointW(const WCHAR *mount_point, const WCHAR *volume_name)
{
    if (!mount_point || !volume_name || !probe_read(mount_point, sizeof(WCHAR)) || !probe_read(volume_name, sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::U8 mu(mount_point), vu(volume_name);
    if (!mu.c_str() || !vu.c_str() || !*mu.c_str() || !*vu.c_str()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string ms(mu.c_str()), vs(vu.c_str());
    if (ms.back() != '\\' || vs.back() != '\\') {
        tt_set_last_error(ERROR_INVALID_NAME);
        return FALSE;
    }
    if (strncasecmp(vs.c_str(), "\\\\?\\Volume{", 11) != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    char *upath = tt_win_to_unix(ms.c_str());
    struct stat st{};
    bool is_dir = upath && stat(upath, &st) == 0 && S_ISDIR(st.st_mode);
    free(upath);
    if (!is_dir) {
        tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return FALSE;
    }
    tt::ScopedLock lk(g_dosdev_lock);
    g_vol_mounts[to_lower_ascii(ms)] = vs;
    return TRUE;
}

static WINAPI BOOL tt_SetVolumeMountPointA(const char *mount_point, const char *volume_name)
{
    if (!mount_point || !volume_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::A16 wm(mount_point), wv(volume_name);
    return tt_SetVolumeMountPointW(wm.c_str(), wv.c_str());
}

static WINAPI BOOL tt_DeleteVolumeMountPointW(const WCHAR *mount_point)
{
    if (!mount_point || !probe_read(mount_point, sizeof(WCHAR)) || !mount_point[0]) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::U8 mu(mount_point);
    if (!mu.c_str() || !*mu.c_str()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string ms(mu.c_str());
    if (ms.back() != '\\') { tt_set_last_error(ERROR_INVALID_NAME); return FALSE; }
    tt::ScopedLock lk(g_dosdev_lock);
    auto it = g_vol_mounts.find(to_lower_ascii(ms));
    if (it == g_vol_mounts.end()) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    g_vol_mounts.erase(it);
    return TRUE;
}

static WINAPI BOOL tt_DeleteVolumeMountPointA(const char *mount_point)
{
    if (!mount_point) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::A16 wm(mount_point);
    return tt_DeleteVolumeMountPointW(wm.c_str());
}

struct VolMountFindCtx {
    std::vector<std::string> items;
    size_t idx = 0;
};

static void vol_mount_find_destroy(void *p) { delete (VolMountFindCtx *)p; }

static WINAPI HANDLE tt_FindFirstVolumeMountPointW(const WCHAR *root_path, WCHAR *out_name, DWORD out_len)
{
    if (!root_path || !out_name || !out_len || !probe_write(out_name, (size_t)out_len * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    tt::U8 ru(root_path);
    if (!ru.c_str() || !*ru.c_str()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    std::string rs = to_lower_ascii(ru.c_str());

    std::vector<std::string> found;
    {
        tt::ScopedLock lk(g_dosdev_lock);
        for (const auto &[mp, vol] : g_vol_mounts) {
            if (mp.size() > rs.size() && mp.compare(0, rs.size(), rs) == 0)
                found.push_back(mp.substr(rs.size()));
        }
    }
    if (found.empty()) {
        tt_set_last_error(ERROR_NO_MORE_FILES);
        return INVALID_HANDLE_VALUE;
    }
    const std::string &first = found[0];
    if (out_len < first.size() + 1) {
        tt_set_last_error(ERROR_MORE_DATA);
        return INVALID_HANDLE_VALUE;
    }
    for (size_t i = 0; i <= first.size(); i++) out_name[i] = (WCHAR)(unsigned char)first[i];
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    o->u.custom.kind = 'M';
    o->u.custom.data = new VolMountFindCtx{ std::move(found), 1 };
    o->u.custom.destroy = vol_mount_find_destroy;
    return tt_handle_alloc(o);
}

static WINAPI HANDLE tt_FindFirstVolumeMountPointA(const char *root_path, char *out_name, DWORD out_len)
{
    if (!root_path || !out_name || !out_len || !probe_write(out_name, out_len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    tt::A16 wr(root_path);
    std::vector<WCHAR> wbuf(out_len);
    HANDLE h = tt_FindFirstVolumeMountPointW(wr.c_str(), wbuf.data(), out_len);
    if (h == INVALID_HANDLE_VALUE) return h;
    for (DWORD i = 0; i < out_len; i++) {
        out_name[i] = (char)(wbuf[i] & 0xFFu);
        if (!wbuf[i]) break;
    }
    return h;
}

static WINAPI BOOL tt_FindVolumeMountPointClose(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != 'M') { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return tt_handle_close(h) ? TRUE : FALSE;
}

static WINAPI BOOL tt_SetVolumeLabelW(const WCHAR *root_path, const WCHAR *volume_name)
{
    std::string key = "c:\\";
    if (root_path) {
        tt::U8 ru(root_path);
        if (!ru.c_str() || !*ru.c_str()) { tt_set_last_error(ERROR_INVALID_NAME); return FALSE; }
        key = to_lower_ascii(ru.c_str());
    }
    std::u16string lbl = volume_name ? copy_u16_safe(volume_name, 64) : u"";
    if (lbl.size() > 32) {
        tt_set_last_error(ERROR_LABEL_TOO_LONG);
        return FALSE;
    }
    tt::ScopedLock lk(g_dosdev_lock);
    g_vol_labels[key] = std::move(lbl);
    return TRUE;
}

static WINAPI BOOL tt_SetVolumeLabelA(const char *root_path, const char *volume_name)
{
    WCHAR *wr = root_path ? tt_acp2w(root_path, -1) : nullptr;
    WCHAR *wv = volume_name ? tt_acp2w(volume_name, -1) : nullptr;
    BOOL ok = tt_SetVolumeLabelW(wr, wv);
    free(wr);
    free(wv);
    return ok;
}

/* MoveFileWithProgressW/A + ReplaceFile */
typedef DWORD (WINAPI *LPPROGRESS_ROUTINE_)(int64_t total_sz, int64_t total_xfer, int64_t stream_sz,
                                            int64_t stream_xfer, DWORD stream_num, DWORD reason,
                                            HANDLE src_file, HANDLE dst_file, void *data);

static WINAPI BOOL tt_MoveFileWithProgressW(const WCHAR *src, const WCHAR *dst, LPPROGRESS_ROUTINE_ prog,
                                            void *data, DWORD flags)
{
    if (!src || !probe_read(src, sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (dst && !probe_read(dst, sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    int64_t fsz = 0;
    if (prog) {
        tt::U8 su(src);
        char *up = su.c_str() ? tt_win_to_unix(su.c_str()) : nullptr;
        struct stat st{};
        if (up && stat(up, &st) == 0) fsz = (int64_t)st.st_size;
        free(up);
        DWORD act = prog(fsz, 0, fsz, 0, 1, 1 /* CALLBACK_STREAM_SWITCH */, INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE, data);
        if (act == 1 /* PROGRESS_CANCEL */ || act == 2 /* PROGRESS_STOP */) {
            tt_set_last_error(1235 /* ERROR_REQUEST_ABORTED */);
            return FALSE;
        }
    }
    static void *s_mfe;
    auto pMFE = k32_fn<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD)>(&s_mfe, "MoveFileExW");
    BOOL ok = pMFE ? pMFE(src, dst, flags) : FALSE;
    if (ok && prog) {
        prog(fsz, fsz, fsz, fsz, 1, 0 /* CALLBACK_CHUNK_FINISHED */, INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE, data);
    }
    return ok;
}

static WINAPI BOOL tt_MoveFileWithProgressA(const char *src, const char *dst, LPPROGRESS_ROUTINE_ prog,
                                            void *data, DWORD flags)
{
    if (!src) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::A16 ws(src);
    if (dst) {
        tt::A16 wd(dst);
        return tt_MoveFileWithProgressW(ws.c_str(), wd.c_str(), prog, data, flags);
    }
    return tt_MoveFileWithProgressW(ws.c_str(), nullptr, prog, data, flags);
}

static WINAPI BOOL tt_ReplaceFile(const WCHAR *replaced, const WCHAR *replacement, const WCHAR *backup,
                                  DWORD flags, void *exclude, void *reserved)
{
    static void *s_rfw;
    auto pRFW = k32_fn<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, void *, void *)>(&s_rfw, "ReplaceFileW");
    return pRFW ? pRFW(replaced, replacement, backup, flags, exclude, reserved) : FALSE;
}

/* CheckNameLegalDOS8Dot3W/A */
static bool is_dos83_illegal(WCHAR c)
{
    if (c < 0x20 || c > 0x7F) return true;
    static const char bad[] = "\"*+,/:;<=>?[\\]|";
    return strchr(bad, (char)c) != nullptr;
}

static WINAPI BOOL tt_CheckNameLegalDOS8Dot3W(const WCHAR *name, char *oem_name, DWORD oem_size,
                                              BOOL *name_contains_spaces, BOOL *is_legal)
{
    if (!name || !is_legal || !probe_write(is_legal, sizeof(*is_legal))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (name_contains_spaces && !probe_write(name_contains_spaces, sizeof(*name_contains_spaces))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    std::u16string s = copy_u16_safe(name, 1024);
    if (oem_name) {
        if (oem_size < s.size() + 1) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!probe_write(oem_name, s.size() + 1)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        for (size_t i = 0; i < s.size(); i++) oem_name[i] = (s[i] < 128) ? (char)s[i] : '_';
        oem_name[s.size()] = 0;
    }

    bool has_space = false;
    bool legal = !s.empty();
    size_t dot = std::u16string::npos;
    for (size_t i = 0; i < s.size(); i++) {
        WCHAR c = s[i];
        if (c == ' ') has_space = true;
        else if (c == '.') {
            if (dot != std::u16string::npos) { legal = false; break; }
            dot = i;
        } else if (is_dos83_illegal(c)) {
            legal = false;
            break;
        }
    }
    if (legal) {
        size_t base_len = (dot == std::u16string::npos) ? s.size() : dot;
        size_t ext_len = (dot == std::u16string::npos) ? 0 : (s.size() - dot - 1);
        if (base_len == 0 || base_len > 8 || ext_len > 3 || (dot != std::u16string::npos && ext_len == 0))
            legal = false;
        if (has_space) legal = false;
    }
    if (name_contains_spaces) *name_contains_spaces = has_space ? TRUE : FALSE;
    *is_legal = legal ? TRUE : FALSE;
    return TRUE;
}

static WINAPI BOOL tt_CheckNameLegalDOS8Dot3A(const char *name, char *oem_name, DWORD oem_size,
                                              BOOL *name_contains_spaces, BOOL *is_legal)
{
    if (!name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::A16 w(name);
    return tt_CheckNameLegalDOS8Dot3W(w.c_str(), oem_name, oem_size, name_contains_spaces, is_legal);
}

/* ============================================================================
 * 2. Transacted File APIs (validated against real KTM transactions)
 * ============================================================================ */

static WINAPI BOOL tt_CreateDirectoryTransactedW(const WCHAR *templ, const WCHAR *dir, void *sa, HANDLE tx)
{
    if (!valid_ktm_tx(tx)) { tt_set_last_error(6700 /* ERROR_INVALID_TRANSACTION */); return FALSE; }
    (void)templ;
    static void *s_cd;
    auto pCD = k32_fn<BOOL (WINAPI *)(const WCHAR *, void *)>(&s_cd, "CreateDirectoryW");
    return pCD ? pCD(dir, sa) : FALSE;
}

static WINAPI BOOL tt_CreateDirectoryTransactedA(const char *templ, const char *dir, void *sa, HANDLE tx)
{
    if (!valid_ktm_tx(tx)) { tt_set_last_error(6700); return FALSE; }
    (void)templ;
    static void *s_cd;
    auto pCD = k32_fn<BOOL (WINAPI *)(const char *, void *)>(&s_cd, "CreateDirectoryA");
    return pCD ? pCD(dir, sa) : FALSE;
}

static WINAPI HANDLE tt_CreateFileTransactedW(const WCHAR *name, DWORD access, DWORD share, void *sa,
                                              DWORD disp, DWORD flags, HANDLE templ, HANDLE tx,
                                              USHORT *mini_ver, void *ext)
{
    (void)mini_ver; (void)ext;
    if (!valid_ktm_tx(tx)) { tt_set_last_error(6700); return INVALID_HANDLE_VALUE; }
    static void *s_cf;
    auto pCF = k32_fn<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>(&s_cf, "CreateFileW");
    return pCF ? pCF(name, access, share, sa, disp, flags, templ) : INVALID_HANDLE_VALUE;
}

static WINAPI HANDLE tt_CreateFileTransactedA(const char *name, DWORD access, DWORD share, void *sa,
                                              DWORD disp, DWORD flags, HANDLE templ, HANDLE tx,
                                              USHORT *mini_ver, void *ext)
{
    (void)mini_ver; (void)ext;
    if (!valid_ktm_tx(tx)) { tt_set_last_error(6700); return INVALID_HANDLE_VALUE; }
    static void *s_cf;
    auto pCF = k32_fn<HANDLE (WINAPI *)(const char *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>(&s_cf, "CreateFileA");
    return pCF ? pCF(name, access, share, sa, disp, flags, templ) : INVALID_HANDLE_VALUE;
}

static WINAPI BOOL tt_CreateHardLinkTransactedW(const WCHAR *fname, const WCHAR *existing, void *sa, HANDLE tx)
{
    if (!valid_ktm_tx(tx)) { tt_set_last_error(6700); return FALSE; }
    static void *s_hl;
    auto pHL = k32_fn<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, void *)>(&s_hl, "CreateHardLinkW");
    return pHL ? pHL(fname, existing, sa) : FALSE;
}

static WINAPI BOOL tt_CreateHardLinkTransactedA(const char *fname, const char *existing, void *sa, HANDLE tx)
{
    if (!valid_ktm_tx(tx)) { tt_set_last_error(6700); return FALSE; }
    static void *s_hl;
    auto pHL = k32_fn<BOOL (WINAPI *)(const char *, const char *, void *)>(&s_hl, "CreateHardLinkA");
    return pHL ? pHL(fname, existing, sa) : FALSE;
}

static WINAPI BOOL tt_DeleteFileTransactedW(const WCHAR *name, HANDLE tx)
{
    if (!valid_ktm_tx(tx)) { tt_set_last_error(6700); return FALSE; }
    static void *s_df;
    auto pDF = k32_fn<BOOL (WINAPI *)(const WCHAR *)>(&s_df, "DeleteFileW");
    return pDF ? pDF(name) : FALSE;
}

static WINAPI BOOL tt_DeleteFileTransactedA(const char *name, HANDLE tx)
{
    if (!valid_ktm_tx(tx)) { tt_set_last_error(6700); return FALSE; }
    static void *s_df;
    auto pDF = k32_fn<BOOL (WINAPI *)(const char *)>(&s_df, "DeleteFileA");
    return pDF ? pDF(name) : FALSE;
}

static WINAPI HANDLE tt_FindFirstFileTransactedW(const WCHAR *name, DWORD info_lvl, void *data, DWORD search_op,
                                                 void *filter, DWORD flags, HANDLE tx)
{
    if (!valid_ktm_tx(tx)) { tt_set_last_error(6700); return INVALID_HANDLE_VALUE; }
    static void *s_ff;
    auto pFF = k32_fn<HANDLE (WINAPI *)(const WCHAR *, DWORD, void *, DWORD, void *, DWORD)>(&s_ff, "FindFirstFileExW");
    return pFF ? pFF(name, info_lvl, data, search_op, filter, flags) : INVALID_HANDLE_VALUE;
}

static WINAPI HANDLE tt_FindFirstFileTransactedA(const char *name, DWORD info_lvl, void *data, DWORD search_op,
                                                 void *filter, DWORD flags, HANDLE tx)
{
    if (!valid_ktm_tx(tx)) { tt_set_last_error(6700); return INVALID_HANDLE_VALUE; }
    static void *s_ff;
    auto pFF = k32_fn<HANDLE (WINAPI *)(const char *, DWORD, void *, DWORD, void *, DWORD)>(&s_ff, "FindFirstFileExA");
    return pFF ? pFF(name, info_lvl, data, search_op, filter, flags) : INVALID_HANDLE_VALUE;
}

static WINAPI BOOL tt_GetFileAttributesTransactedW(const WCHAR *name, DWORD info_lvl, void *info, HANDLE tx)
{
    if (!valid_ktm_tx(tx)) { tt_set_last_error(6700); return FALSE; }
    static void *s_ga;
    auto pGA = k32_fn<BOOL (WINAPI *)(const WCHAR *, DWORD, void *)>(&s_ga, "GetFileAttributesExW");
    return pGA ? pGA(name, info_lvl, info) : FALSE;
}

static WINAPI BOOL tt_GetFileAttributesTransactedA(const char *name, DWORD info_lvl, void *info, HANDLE tx)
{
    if (!valid_ktm_tx(tx)) { tt_set_last_error(6700); return FALSE; }
    static void *s_ga;
    auto pGA = k32_fn<BOOL (WINAPI *)(const char *, DWORD, void *)>(&s_ga, "GetFileAttributesExA");
    return pGA ? pGA(name, info_lvl, info) : FALSE;
}

static WINAPI BOOL tt_MoveFileTransactedW(const WCHAR *src, const WCHAR *dst, LPPROGRESS_ROUTINE_ prog,
                                          void *data, DWORD flags, HANDLE tx)
{
    if (!valid_ktm_tx(tx)) { tt_set_last_error(6700); return FALSE; }
    return tt_MoveFileWithProgressW(src, dst, prog, data, flags);
}

static WINAPI BOOL tt_MoveFileTransactedA(const char *src, const char *dst, LPPROGRESS_ROUTINE_ prog,
                                          void *data, DWORD flags, HANDLE tx)
{
    if (!valid_ktm_tx(tx)) { tt_set_last_error(6700); return FALSE; }
    return tt_MoveFileWithProgressA(src, dst, prog, data, flags);
}

static WINAPI BOOL tt_RemoveDirectoryTransactedW(const WCHAR *name, HANDLE tx)
{
    if (!valid_ktm_tx(tx)) { tt_set_last_error(6700); return FALSE; }
    static void *s_rd;
    auto pRD = k32_fn<BOOL (WINAPI *)(const WCHAR *)>(&s_rd, "RemoveDirectoryW");
    return pRD ? pRD(name) : FALSE;
}

static WINAPI BOOL tt_RemoveDirectoryTransactedA(const char *name, HANDLE tx)
{
    if (!valid_ktm_tx(tx)) { tt_set_last_error(6700); return FALSE; }
    static void *s_rd;
    auto pRD = k32_fn<BOOL (WINAPI *)(const char *)>(&s_rd, "RemoveDirectoryA");
    return pRD ? pRD(name) : FALSE;
}

/* ============================================================================
 * 3. BackupRead / BackupSeek / BackupWrite (WIN32_STREAM_ID stream serialization)
 * ============================================================================ */

struct WIN32_STREAM_ID_HDR {
    DWORD dwStreamId;
    DWORD dwStreamAttributes;
    DWORD SizeLow;
    DWORD SizeHigh;
    DWORD dwStreamNameSize;
};

struct BackupStreamCtx {
    DWORD magic;
    bool writing;
    uint64_t total_file_size;
    uint64_t header_pos;
    uint64_t data_pos;
    /* Write parser state */
    uint8_t hdr_buf[20];
    size_t hdr_have;
    uint64_t cur_stream_id;
    uint64_t cur_name_rem;
    uint64_t cur_data_rem;
};
static constexpr DWORD BACKUP_CTX_MAGIC = 0x424B5550u;

static WINAPI BOOL tt_BackupRead(HANDLE hfile, BYTE *buf, DWORD to_read, DWORD *bytes_read,
                                 BOOL abort, BOOL proc_sec, void **ctx_ptr)
{
    (void)proc_sec;
    if (!ctx_ptr || !probe_write(ctx_ptr, sizeof(*ctx_ptr))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (abort) {
        auto *ctx = (BackupStreamCtx *)*ctx_ptr;
        if (ctx && ctx->magic == BACKUP_CTX_MAGIC) {
            ctx->magic = 0;
            delete ctx;
        }
        *ctx_ptr = nullptr;
        return TRUE;
    }
    if (!bytes_read || !probe_write(bytes_read, sizeof(*bytes_read))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *bytes_read = 0;
    if (to_read && (!buf || !probe_write(buf, to_read))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    tt::Ref fo = tt::handle(hfile, TT_OBJ_FILE);
    if (!fo || fo->u.file.fd < 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }

    auto *ctx = (BackupStreamCtx *)*ctx_ptr;
    if (!ctx) {
        struct stat st{};
        if (fstat(fo->u.file.fd, &st) != 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        ctx = new BackupStreamCtx{};
        ctx->magic = BACKUP_CTX_MAGIC;
        ctx->writing = false;
        ctx->total_file_size = (st.st_size > 0) ? (uint64_t)st.st_size : 0;
        *ctx_ptr = ctx;
    } else if (ctx->magic != BACKUP_CTX_MAGIC) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    if (ctx->total_file_size == 0) {
        *bytes_read = 0;
        return TRUE;
    }

    DWORD done = 0;
    if (ctx->header_pos < 20u && done < to_read) {
        WIN32_STREAM_ID_HDR hdr{};
        hdr.dwStreamId = 1u /* BACKUP_DATA */;
        hdr.dwStreamAttributes = 0;
        hdr.SizeLow = (DWORD)(ctx->total_file_size & 0xFFFFFFFFull);
        hdr.SizeHigh = (DWORD)(ctx->total_file_size >> 32);
        hdr.dwStreamNameSize = 0;
        size_t avail = 20u - (size_t)ctx->header_pos;
        size_t take = std::min<size_t>(avail, to_read - done);
        memcpy(buf + done, ((const uint8_t *)&hdr) + ctx->header_pos, take);
        ctx->header_pos += take;
        done += (DWORD)take;
    }
    if (ctx->header_pos >= 20u && ctx->data_pos < ctx->total_file_size && done < to_read) {
        uint64_t rem = ctx->total_file_size - ctx->data_pos;
        size_t take = (size_t)std::min<uint64_t>(rem, to_read - done);
        ssize_t r = pread(fo->u.file.fd, buf + done, take, (off_t)ctx->data_pos);
        if (r > 0) {
            ctx->data_pos += (uint64_t)r;
            done += (DWORD)r;
        }
    }
    *bytes_read = done;
    return TRUE;
}

static WINAPI BOOL tt_BackupSeek(HANDLE hfile, DWORD low, DWORD high, DWORD *low_seeked,
                                 DWORD *high_seeked, void **ctx_ptr)
{
    if (!low_seeked || !high_seeked || !ctx_ptr ||
        !probe_write(low_seeked, sizeof(*low_seeked)) ||
        !probe_write(high_seeked, sizeof(*high_seeked)) ||
        !probe_read(ctx_ptr, sizeof(*ctx_ptr))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *low_seeked = 0;
    *high_seeked = 0;
    tt::Ref fo = tt::handle(hfile, TT_OBJ_FILE);
    if (!fo || fo->u.file.fd < 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    auto *ctx = (BackupStreamCtx *)*ctx_ptr;
    if (!ctx || ctx->magic != BACKUP_CTX_MAGIC) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    uint64_t want = ((uint64_t)high << 32) | (uint64_t)low;
    uint64_t rem = (ctx->data_pos < ctx->total_file_size) ? (ctx->total_file_size - ctx->data_pos) : 0;
    uint64_t actual = std::min(want, rem);
    ctx->data_pos += actual;
    *low_seeked = (DWORD)(actual & 0xFFFFFFFFull);
    *high_seeked = (DWORD)(actual >> 32);
    if (actual < want) {
        tt_set_last_error(ERROR_SEEK);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_BackupWrite(HANDLE hfile, BYTE *buf, DWORD to_write, DWORD *bytes_written,
                                  BOOL abort, BOOL proc_sec, void **ctx_ptr)
{
    (void)proc_sec;
    if (!ctx_ptr || !probe_write(ctx_ptr, sizeof(*ctx_ptr))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (abort) {
        auto *ctx = (BackupStreamCtx *)*ctx_ptr;
        if (ctx && ctx->magic == BACKUP_CTX_MAGIC) {
            ctx->magic = 0;
            delete ctx;
        }
        *ctx_ptr = nullptr;
        return TRUE;
    }
    if (!bytes_written || !probe_write(bytes_written, sizeof(*bytes_written))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *bytes_written = 0;
    if (to_write && (!buf || !probe_read(buf, to_write))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    tt::Ref fo = tt::handle(hfile, TT_OBJ_FILE);
    if (!fo || fo->u.file.fd < 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }

    auto *ctx = (BackupStreamCtx *)*ctx_ptr;
    if (!ctx) {
        ctx = new BackupStreamCtx{};
        ctx->magic = BACKUP_CTX_MAGIC;
        ctx->writing = true;
        *ctx_ptr = ctx;
    } else if (ctx->magic != BACKUP_CTX_MAGIC) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    DWORD off = 0;
    while (off < to_write) {
        if (ctx->cur_name_rem > 0) {
            size_t skip = (size_t)std::min<uint64_t>(ctx->cur_name_rem, to_write - off);
            ctx->cur_name_rem -= skip;
            off += (DWORD)skip;
        } else if (ctx->cur_data_rem > 0) {
            size_t take = (size_t)std::min<uint64_t>(ctx->cur_data_rem, to_write - off);
            if (ctx->cur_stream_id == 1u /* BACKUP_DATA */) {
                ssize_t w = write(fo->u.file.fd, buf + off, take);
                if (w < 0) { tt_set_last_error(ERROR_WRITE_FAULT); return FALSE; }
                take = (size_t)w;
            }
            ctx->cur_data_rem -= take;
            off += (DWORD)take;
        } else {
            size_t need = 20u - ctx->hdr_have;
            size_t take = std::min<size_t>(need, to_write - off);
            memcpy(ctx->hdr_buf + ctx->hdr_have, buf + off, take);
            ctx->hdr_have += take;
            off += (DWORD)take;
            if (ctx->hdr_have == 20u) {
                WIN32_STREAM_ID_HDR hdr{};
                memcpy(&hdr, ctx->hdr_buf, 20u);
                ctx->cur_stream_id = hdr.dwStreamId;
                ctx->cur_name_rem = hdr.dwStreamNameSize;
                ctx->cur_data_rem = ((uint64_t)hdr.SizeHigh << 32) | (uint64_t)hdr.SizeLow;
                ctx->hdr_have = 0;
            }
        }
    }
    *bytes_written = off;
    return TRUE;
}

/* ============================================================================
 * 4. Mailslots (CreateMailslotA/W, GetMailslotInfo, SetMailslotInfo)
 * ============================================================================ */

struct MailslotObj {
    std::string name;
    DWORD max_msg_size;
    DWORD read_timeout;
    pthread_mutex_t lock;
    std::vector<std::vector<uint8_t>> msgs;
};

static pthread_mutex_t g_mailslot_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<std::string, MailslotObj *> g_mailslots;

static void mailslot_destroy(void *p)
{
    auto *m = (MailslotObj *)p;
    if (!m) return;
    {
        tt::ScopedLock lk(g_mailslot_lock);
        auto it = g_mailslots.find(m->name);
        if (it != g_mailslots.end() && it->second == m) g_mailslots.erase(it);
    }
    pthread_mutex_destroy(&m->lock);
    delete m;
}

static WINAPI HANDLE tt_CreateMailslotW(const WCHAR *name, DWORD max_msg_size, DWORD read_timeout, void *sa)
{
    if (!name || !probe_read(name, sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_NAME);
        return INVALID_HANDLE_VALUE;
    }
    tt::U8 u(name);
    if (!u.c_str()) { tt_set_last_error(ERROR_INVALID_NAME); return INVALID_HANDLE_VALUE; }
    std::string low = to_lower_ascii(u.c_str());
    if (low.compare(0, 13, "\\\\.\\mailslot\\") != 0 || low.size() <= 13) {
        tt_set_last_error(ERROR_INVALID_NAME);
        return INVALID_HANDLE_VALUE;
    }

    tt::ScopedLock lk(g_mailslot_lock);
    if (g_mailslots.count(low)) {
        tt_set_last_error(ERROR_ALREADY_EXISTS);
        return INVALID_HANDLE_VALUE;
    }
    auto *m = new MailslotObj{};
    m->name = low;
    m->max_msg_size = max_msg_size;
    m->read_timeout = read_timeout;
    pthread_mutex_init(&m->lock, nullptr);
    g_mailslots[low] = m;

    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    o->u.custom.kind = 'S';
    o->u.custom.data = m;
    o->u.custom.destroy = mailslot_destroy;
    return tt_handle_alloc_sa(o, sa);
}

static WINAPI HANDLE tt_CreateMailslotA(const char *name, DWORD max_msg_size, DWORD read_timeout, void *sa)
{
    if (!name) { tt_set_last_error(ERROR_INVALID_NAME); return INVALID_HANDLE_VALUE; }
    tt::A16 w(name);
    return tt_CreateMailslotW(w.c_str(), max_msg_size, read_timeout, sa);
}

static WINAPI BOOL tt_GetMailslotInfo(HANDLE h, DWORD *max_msg, DWORD *next_size, DWORD *msg_count, DWORD *timeout)
{
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != 'S' || !o->u.custom.data) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if ((max_msg && !probe_write(max_msg, sizeof(*max_msg))) ||
        (next_size && !probe_write(next_size, sizeof(*next_size))) ||
        (msg_count && !probe_write(msg_count, sizeof(*msg_count))) ||
        (timeout && !probe_write(timeout, sizeof(*timeout)))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    auto *m = (MailslotObj *)o->u.custom.data;
    tt::ScopedLock lk(m->lock);
    if (max_msg) *max_msg = m->max_msg_size;
    if (next_size) *next_size = m->msgs.empty() ? (DWORD)-1 /* MAILSLOT_NO_MESSAGE */ : (DWORD)m->msgs.front().size();
    if (msg_count) *msg_count = (DWORD)m->msgs.size();
    if (timeout) *timeout = m->read_timeout;
    return TRUE;
}

static WINAPI BOOL tt_SetMailslotInfo(HANDLE h, DWORD timeout)
{
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != 'S' || !o->u.custom.data) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    auto *m = (MailslotObj *)o->u.custom.data;
    tt::ScopedLock lk(m->lock);
    m->read_timeout = timeout;
    return TRUE;
}

/* ============================================================================
 * 5. Console Aliases, Command History, PseudoConsole, Console Handles & Fonts
 * ============================================================================ */

static pthread_mutex_t g_con_ext_lock = PTHREAD_MUTEX_INITIALIZER;
/* exe_lower -> (alias_lower -> (orig_alias, target)) */
static std::unordered_map<std::u16string, std::map<std::u16string, std::pair<std::u16string, std::u16string>>> g_con_aliases;
/* exe_lower -> list of command history lines */
static std::unordered_map<std::u16string, std::vector<std::u16string>> g_con_history;
static std::u16string g_con_input_exe = u"cmd.exe";
static DWORD g_con_display_mode = 0;

struct CONSOLE_FONT_INFOEX_K32 {
    ULONG cbSize;
    DWORD nFont;
    SHORT dwFontSizeX, dwFontSizeY;
    UINT FontFamily;
    UINT FontWeight;
    WCHAR FaceName[32];
};
static CONSOLE_FONT_INFOEX_K32 g_con_font = { sizeof(CONSOLE_FONT_INFOEX_K32), 0, 8, 16, 0x36, 400,
    { 'C','o','n','s','o','l','a','s',0 } };

static WINAPI BOOL tt_AddConsoleAliasW(const WCHAR *source, const WCHAR *target, const WCHAR *exe_name)
{
    if (!source || !exe_name || !probe_read(source, sizeof(WCHAR)) || !probe_read(exe_name, sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string ek = to_lower_u16(exe_name);
    std::u16string sk = to_lower_u16(source);
    std::u16string sorig = copy_u16_safe(source, 4096);
    if (ek.empty() || sk.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }

    tt::ScopedLock lk(g_con_ext_lock);
    if (!target) {
        auto it = g_con_aliases.find(ek);
        if (it != g_con_aliases.end()) {
            it->second.erase(sk);
            if (it->second.empty()) g_con_aliases.erase(it);
        }
        return TRUE;
    }
    std::u16string tstr = copy_u16_safe(target, 4096);
    g_con_aliases[ek][sk] = { std::move(sorig), std::move(tstr) };
    return TRUE;
}

static WINAPI BOOL tt_AddConsoleAliasA(const char *source, const char *target, const char *exe_name)
{
    if (!source || !exe_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::A16 ws(source), we(exe_name);
    if (target) {
        tt::A16 wt(target);
        return tt_AddConsoleAliasW(ws.c_str(), wt.c_str(), we.c_str());
    }
    return tt_AddConsoleAliasW(ws.c_str(), nullptr, we.c_str());
}

static WINAPI DWORD tt_GetConsoleAliasW(const WCHAR *source, WCHAR *target_buf, DWORD target_bytes, const WCHAR *exe_name)
{
    if (!source || !exe_name || !target_buf || !target_bytes || !probe_write(target_buf, target_bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    std::u16string ek = to_lower_u16(exe_name);
    std::u16string sk = to_lower_u16(source);
    tt::ScopedLock lk(g_con_ext_lock);
    auto eit = g_con_aliases.find(ek);
    if (eit == g_con_aliases.end()) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return 0; }
    auto sit = eit->second.find(sk);
    if (sit == eit->second.end()) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return 0; }
    const std::u16string &val = sit->second.second;
    DWORD need = (DWORD)((val.size() + 1) * sizeof(WCHAR));
    if (target_bytes < need) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    memcpy(target_buf, val.c_str(), need);
    return need;
}

static WINAPI DWORD tt_GetConsoleAliasA(const char *source, char *target_buf, DWORD target_bytes, const char *exe_name)
{
    if (!source || !exe_name || !target_buf || !target_bytes || !probe_write(target_buf, target_bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    tt::A16 ws(source), we(exe_name);
    std::vector<WCHAR> wbuf(target_bytes + 1);
    DWORD r = tt_GetConsoleAliasW(ws.c_str(), wbuf.data(), (DWORD)(wbuf.size() * sizeof(WCHAR)), we.c_str());
    if (!r) return 0;
    char *a = tt_w2acp(wbuf.data(), -1);
    if (!a) return 0;
    DWORD need = (DWORD)strlen(a) + 1;
    if (target_bytes < need) { free(a); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    memcpy(target_buf, a, need);
    free(a);
    return need;
}

static WINAPI DWORD tt_GetConsoleAliasExesLengthW(void)
{
    tt::ScopedLock lk(g_con_ext_lock);
    DWORD bytes = 0;
    for (const auto &[exe, _] : g_con_aliases)
        bytes += (DWORD)((exe.size() + 1) * sizeof(WCHAR));
    return bytes;
}

static WINAPI DWORD tt_GetConsoleAliasExesLengthA(void)
{
    return tt_GetConsoleAliasExesLengthW() / 2u;
}

static WINAPI DWORD tt_GetConsoleAliasesLengthW(const WCHAR *exe_name)
{
    if (!exe_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    std::u16string ek = to_lower_u16(exe_name);
    tt::ScopedLock lk(g_con_ext_lock);
    auto it = g_con_aliases.find(ek);
    if (it == g_con_aliases.end()) return 0;
    DWORD bytes = 0;
    for (const auto &[_, kv] : it->second)
        bytes += (DWORD)((kv.first.size() + 1 + kv.second.size() + 1) * sizeof(WCHAR)); /* "src=tgt\0" */
    return bytes;
}

static WINAPI DWORD tt_GetConsoleAliasesLengthA(const char *exe_name)
{
    if (!exe_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    tt::A16 we(exe_name);
    return tt_GetConsoleAliasesLengthW(we.c_str()) / 2u;
}

static WINAPI void tt_ExpungeConsoleCommandHistoryW(const WCHAR *exe_name)
{
    if (!exe_name) return;
    std::u16string ek = to_lower_u16(exe_name);
    tt::ScopedLock lk(g_con_ext_lock);
    g_con_history.erase(ek);
}

static WINAPI void tt_ExpungeConsoleCommandHistoryA(const char *exe_name)
{
    if (!exe_name) return;
    tt::A16 we(exe_name);
    tt_ExpungeConsoleCommandHistoryW(we.c_str());
}

static WINAPI DWORD tt_GetConsoleCommandHistoryLengthW(const WCHAR *exe_name)
{
    if (!exe_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    std::u16string ek = to_lower_u16(exe_name);
    tt::ScopedLock lk(g_con_ext_lock);
    auto it = g_con_history.find(ek);
    if (it == g_con_history.end()) return 0;
    DWORD bytes = 0;
    for (const auto &line : it->second) bytes += (DWORD)((line.size() + 1) * sizeof(WCHAR));
    return bytes;
}

static WINAPI DWORD tt_GetConsoleCommandHistoryLengthA(const char *exe_name)
{
    if (!exe_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    tt::A16 we(exe_name);
    return tt_GetConsoleCommandHistoryLengthW(we.c_str()) / 2u;
}

static WINAPI DWORD tt_GetConsoleCommandHistoryW(WCHAR *buf, DWORD buf_bytes, const WCHAR *exe_name)
{
    if (!exe_name || (buf_bytes && (!buf || !probe_write(buf, buf_bytes)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    std::u16string ek = to_lower_u16(exe_name);
    tt::ScopedLock lk(g_con_ext_lock);
    auto it = g_con_history.find(ek);
    if (it == g_con_history.end()) return 0;
    DWORD written = 0;
    for (const auto &line : it->second) {
        DWORD need = (DWORD)((line.size() + 1) * sizeof(WCHAR));
        if (written + need > buf_bytes) { tt_set_last_error(ERROR_BUFFER_OVERFLOW); return 0; }
        memcpy((uint8_t *)buf + written, line.c_str(), need);
        written += need;
    }
    return written;
}

static WINAPI DWORD tt_GetConsoleCommandHistoryA(char *buf, DWORD buf_bytes, const char *exe_name)
{
    if (!exe_name || (buf_bytes && (!buf || !probe_write(buf, buf_bytes)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    tt::A16 we(exe_name);
    std::vector<WCHAR> wbuf(buf_bytes + 1);
    DWORD r = tt_GetConsoleCommandHistoryW(wbuf.data(), (DWORD)(wbuf.size() * sizeof(WCHAR)), we.c_str());
    if (!r) return 0;
    DWORD chars = r / 2u;
    if (chars > buf_bytes) { tt_set_last_error(ERROR_BUFFER_OVERFLOW); return 0; }
    for (DWORD i = 0; i < chars; i++) buf[i] = (char)(wbuf[i] & 0xFFu);
    return chars;
}

static WINAPI BOOL tt_GetConsoleInputExeNameW(DWORD buf_chars, WCHAR *buf)
{
    if (!buf || !buf_chars || !probe_write(buf, (size_t)buf_chars * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_con_ext_lock);
    if (buf_chars <= g_con_input_exe.size()) {
        tt_set_last_error(ERROR_BUFFER_OVERFLOW);
        return FALSE;
    }
    memcpy(buf, g_con_input_exe.c_str(), (g_con_input_exe.size() + 1) * sizeof(WCHAR));
    return TRUE;
}

static WINAPI BOOL tt_GetConsoleInputExeNameA(DWORD buf_chars, char *buf)
{
    if (!buf || !buf_chars || !probe_write(buf, buf_chars)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<WCHAR> wbuf(buf_chars);
    if (!tt_GetConsoleInputExeNameW(buf_chars, wbuf.data())) return FALSE;
    for (DWORD i = 0; i < buf_chars; i++) {
        buf[i] = (char)(wbuf[i] & 0xFFu);
        if (!wbuf[i]) break;
    }
    return TRUE;
}

static WINAPI BOOL tt_SetConsoleInputExeNameW(const WCHAR *name)
{
    if (!name || !probe_read(name, sizeof(WCHAR)) || !name[0]) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string s = copy_u16_safe(name, 260);
    if (s.empty() || s.size() >= 256) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::ScopedLock lk(g_con_ext_lock);
    g_con_input_exe = std::move(s);
    return TRUE;
}

static WINAPI BOOL tt_SetConsoleInputExeNameA(const char *name)
{
    if (!name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::A16 w(name);
    return tt_SetConsoleInputExeNameW(w.c_str());
}

static WINAPI BOOL tt_ReadConsoleInputExW(HANDLE h, void *buf, DWORD len, DWORD *read_out, WORD flags)
{
    if (flags & ~0x3u /* CONSOLE_READ_NOREMOVE | CONSOLE_READ_NOWAIT */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (flags & 0x1u /* CONSOLE_READ_NOREMOVE */) {
        static void *s_peek;
        auto pPeek = k32_fn<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *)>(&s_peek, "PeekConsoleInputW");
        return pPeek ? pPeek(h, buf, len, read_out) : FALSE;
    }
    if (flags & 0x2u /* CONSOLE_READ_NOWAIT */) {
        static void *s_num;
        auto pNum = k32_fn<BOOL (WINAPI *)(HANDLE, DWORD *)>(&s_num, "GetNumberOfConsoleInputEvents");
        DWORD avail = 0;
        if (pNum && pNum(h, &avail) && avail == 0) {
            if (read_out && probe_write(read_out, sizeof(*read_out))) *read_out = 0;
            return TRUE;
        }
    }
    static void *s_rci;
    auto pRCI = k32_fn<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *)>(&s_rci, "ReadConsoleInputW");
    return pRCI ? pRCI(h, buf, len, read_out) : FALSE;
}

static WINAPI BOOL tt_ReadConsoleInputExA(HANDLE h, void *buf, DWORD len, DWORD *read_out, WORD flags)
{
    if (flags & ~0x3u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags & 0x1u) {
        static void *s_peek;
        auto pPeek = k32_fn<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *)>(&s_peek, "PeekConsoleInputA");
        return pPeek ? pPeek(h, buf, len, read_out) : FALSE;
    }
    if (flags & 0x2u) {
        static void *s_num;
        auto pNum = k32_fn<BOOL (WINAPI *)(HANDLE, DWORD *)>(&s_num, "GetNumberOfConsoleInputEvents");
        DWORD avail = 0;
        if (pNum && pNum(h, &avail) && avail == 0) {
            if (read_out && probe_write(read_out, sizeof(*read_out))) *read_out = 0;
            return TRUE;
        }
    }
    static void *s_rci;
    auto pRCI = k32_fn<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *)>(&s_rci, "ReadConsoleInputA");
    return pRCI ? pRCI(h, buf, len, read_out) : FALSE;
}

/* PseudoConsole (HPCON): real object storing duplicated input/output pipes and dimensions */
struct PseudoConsoleObj {
    DWORD magic;
    SHORT cols, rows;
    DWORD flags;
    HANDLE input;
    HANDLE output;
};
static constexpr DWORD HPCON_MAGIC = 0x50434F4Eu;
static pthread_mutex_t g_hpcon_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<PseudoConsoleObj *> g_hpcons;

static WINAPI HRESULT tt_CreatePseudoConsole(DWORD size_coord, HANDLE input, HANDLE output, DWORD flags, void **out_hpcon)
{
    SHORT cols = (SHORT)(size_coord & 0xFFFFu);
    SHORT rows = (SHORT)((size_coord >> 16) & 0xFFFFu);
    if (cols <= 0 || rows <= 0 || !out_hpcon || !probe_write(out_hpcon, sizeof(*out_hpcon)))
        return (HRESULT)0x80070057; /* E_INVALIDARG */
    if (flags & ~0x1u /* PSEUDOCONSOLE_INHERIT_CURSOR */)
        return (HRESULT)0x80070057;

    static void *s_dup;
    auto pDup = k32_fn<BOOL (WINAPI *)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD)>(&s_dup, "DuplicateHandle");
    HANDLE din = nullptr, dout = nullptr;
    if (input && input != INVALID_HANDLE_VALUE) {
        if (!pDup || !pDup((HANDLE)(LONG_PTR)-1, input, (HANDLE)(LONG_PTR)-1, &din, 0, FALSE, 2))
            return (HRESULT)(0x80070000u | (tt_get_last_error() & 0xFFFFu));
    }
    if (output && output != INVALID_HANDLE_VALUE) {
        if (!pDup || !pDup((HANDLE)(LONG_PTR)-1, output, (HANDLE)(LONG_PTR)-1, &dout, 0, FALSE, 2)) {
            if (din) tt_handle_close(din);
            return (HRESULT)(0x80070000u | (tt_get_last_error() & 0xFFFFu));
        }
    }

    auto *pc = new PseudoConsoleObj{ HPCON_MAGIC, cols, rows, flags, din, dout };
    {
        tt::ScopedLock lk(g_hpcon_lock);
        g_hpcons.insert(pc);
    }
    *out_hpcon = pc;
    return S_OK;
}

static WINAPI HRESULT tt_ResizePseudoConsole(void *hpcon, DWORD size_coord)
{
    SHORT cols = (SHORT)(size_coord & 0xFFFFu);
    SHORT rows = (SHORT)((size_coord >> 16) & 0xFFFFu);
    if (cols <= 0 || rows <= 0 || !hpcon) return (HRESULT)0x80070057;
    tt::ScopedLock lk(g_hpcon_lock);
    auto *pc = (PseudoConsoleObj *)hpcon;
    if (!g_hpcons.count(pc) || pc->magic != HPCON_MAGIC) return (HRESULT)0x80070006; /* E_HANDLE */
    pc->cols = cols;
    pc->rows = rows;
    return S_OK;
}

static WINAPI void tt_ClosePseudoConsole(void *hpcon)
{
    PseudoConsoleObj *pc = nullptr;
    {
        tt::ScopedLock lk(g_hpcon_lock);
        auto it = g_hpcons.find((PseudoConsoleObj *)hpcon);
        if (it == g_hpcons.end()) return;
        pc = *it;
        g_hpcons.erase(it);
    }
    if (pc->input) tt_handle_close(pc->input);
    if (pc->output) tt_handle_close(pc->output);
    pc->magic = 0;
    delete pc;
}

static WINAPI HANDLE tt_OpenConsoleW(const WCHAR *name, DWORD access, BOOL inherit, DWORD creation)
{
    if (!name || !probe_read(name, sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    std::u16string low = to_lower_u16(name);
    if (low != u"conin$" && low != u"conout$") {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    static void *s_cf;
    auto pCF = k32_fn<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>(&s_cf, "CreateFileW");
    struct { DWORD len; void *sd; BOOL inh; } sa = { sizeof(sa), nullptr, inherit };
    return pCF ? pCF(name, access, 3 /* FILE_SHARE_READ|WRITE */, &sa, creation ? creation : 3 /* OPEN_EXISTING */, 0, nullptr) : INVALID_HANDLE_VALUE;
}

static WINAPI BOOL tt_CloseConsoleHandle(HANDLE h)
{
    return tt_handle_close(h) ? TRUE : FALSE;
}

static WINAPI HANDLE tt_DuplicateConsoleHandle(HANDLE src, DWORD access, BOOL inherit, DWORD opts)
{
    HANDLE dst = INVALID_HANDLE_VALUE;
    static void *s_dup;
    auto pDup = k32_fn<BOOL (WINAPI *)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD)>(&s_dup, "DuplicateHandle");
    if (!pDup || !pDup((HANDLE)(LONG_PTR)-1, src, (HANDLE)(LONG_PTR)-1, &dst, access, inherit, opts))
        return INVALID_HANDLE_VALUE;
    return dst;
}

static WINAPI BOOL tt_VerifyConsoleIoHandle(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) return FALSE;
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    return (o && o->u.file.fd >= 0 && isatty(o->u.file.fd)) ? TRUE : FALSE;
}

static WINAPI HANDLE tt_GetConsoleInputWaitHandle(void)
{
    static void *s_gsh;
    auto pGSH = k32_fn<HANDLE (WINAPI *)(DWORD)>(&s_gsh, "GetStdHandle");
    return pGSH ? pGSH((DWORD)-10 /* STD_INPUT_HANDLE */) : INVALID_HANDLE_VALUE;
}

static WINAPI BOOL tt_SetConsoleDisplayMode(HANDLE h, DWORD flags, DWORD *new_dims)
{
    if (flags != 1u /* CONSOLE_FULLSCREEN_MODE */ && flags != 2u /* CONSOLE_WINDOWED_MODE */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (new_dims && !probe_write(new_dims, sizeof(*new_dims))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    {
        tt::ScopedLock lk(g_con_ext_lock);
        g_con_display_mode = (flags == 1u) ? 1u : 0u;
    }
    if (new_dims) *new_dims = (DWORD)(80u | (25u << 16));
    return TRUE;
}

static WINAPI BOOL tt_SetCurrentConsoleFontEx(HANDLE h, BOOL max_win, CONSOLE_FONT_INFOEX_K32 *info)
{
    (void)max_win;
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!info || !probe_read(info, sizeof(*info)) || info->cbSize != sizeof(*info)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_con_ext_lock);
    g_con_font = *info;
    return TRUE;
}

static WINAPI DWORD tt_GetNumberOfConsoleFonts(void) { return 1; }

struct CONSOLE_FONT_INFO_K32 { DWORD nFont; SHORT X, Y; };
static WINAPI BOOL tt_GetConsoleFontInfo(HANDLE h, BOOL max_win, DWORD num_fonts, CONSOLE_FONT_INFO_K32 *fonts)
{
    (void)max_win;
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!num_fonts || !fonts || !probe_write(fonts, sizeof(*fonts))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_con_ext_lock);
    fonts[0].nFont = g_con_font.nFont;
    fonts[0].X = g_con_font.dwFontSizeX;
    fonts[0].Y = g_con_font.dwFontSizeY;
    return TRUE;
}

static WINAPI BOOL tt_SetConsoleFont(HANDLE h, DWORD index)
{
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (index != 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

static std::atomic<HANDLE> g_con_icon{nullptr};
static WINAPI BOOL tt_SetConsoleIcon(HANDLE icon)
{
    g_con_icon.store(icon, std::memory_order_relaxed);
    return TRUE;
}

static WINAPI BOOL tt_SetConsoleKeyShortcuts(BOOL set, BYTE reserve_keys, void *app_keys, DWORD num_keys)
{
    (void)set; (void)reserve_keys;
    if (num_keys && !app_keys) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_GetConsoleKeyboardLayoutNameA(char *buf)
{
    if (!buf || !probe_write(buf, 9)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    memcpy(buf, "00000409", 9);
    return TRUE;
}

static WINAPI BOOL tt_GetConsoleKeyboardLayoutNameW(WCHAR *buf)
{
    if (!buf || !probe_write(buf, 9 * sizeof(WCHAR))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    static const char kl[] = "00000409";
    for (int i = 0; i < 9; i++) buf[i] = (WCHAR)kl[i];
    return TRUE;
}

static WINAPI DWORD tt_CtrlRoutine(void *arg)
{
    DWORD evt = (DWORD)(uintptr_t)arg;
    static void *s_gce;
    auto pGCE = k32_fn<BOOL (WINAPI *)(DWORD, DWORD)>(&s_gce, "GenerateConsoleCtrlEvent");
    if (pGCE && evt <= 6u) pGCE(evt, 0);
    return 0;
}

/* ============================================================================
 * 6. User-Mode Scheduling (UMS) APIs
 * ============================================================================ */

struct UmsCompletionList {
    DWORD magic;
    HANDLE event;
    pthread_mutex_t lock;
    struct UmsThreadCtx *head;
};
struct UmsThreadCtx {
    DWORD magic;
    void *user_ctx;
    BOOLEAN suspended;
    BOOLEAN terminated;
    UmsThreadCtx *next;
};
static constexpr DWORD UMS_LIST_MAGIC = 0x554D534Cu;
static constexpr DWORD UMS_CTX_MAGIC = 0x554D5343u;
static thread_local UmsThreadCtx *g_tls_ums_cur = nullptr;

static WINAPI BOOL tt_CreateUmsCompletionList(void **list_out)
{
    if (!list_out || !probe_write(list_out, sizeof(*list_out))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    static void *s_ce;
    auto pCE = k32_fn<HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *)>(&s_ce, "CreateEventW");
    HANDLE ev = pCE ? pCE(nullptr, TRUE, FALSE, nullptr) : nullptr;
    if (!ev) return FALSE;
    auto *lst = new UmsCompletionList{ UMS_LIST_MAGIC, ev, PTHREAD_MUTEX_INITIALIZER, nullptr };
    *list_out = lst;
    return TRUE;
}

static WINAPI BOOL tt_DeleteUmsCompletionList(void *list_ptr)
{
    auto *lst = (UmsCompletionList *)list_ptr;
    if (!lst || !probe_read(lst, sizeof(*lst)) || lst->magic != UMS_LIST_MAGIC) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (lst->head) { tt_set_last_error(ERROR_BUSY); return FALSE; }
    if (lst->event) tt_handle_close(lst->event);
    pthread_mutex_destroy(&lst->lock);
    lst->magic = 0;
    delete lst;
    return TRUE;
}

static WINAPI BOOL tt_GetUmsCompletionListEvent(void *list_ptr, HANDLE *ev_out)
{
    auto *lst = (UmsCompletionList *)list_ptr;
    if (!lst || !probe_read(lst, sizeof(*lst)) || lst->magic != UMS_LIST_MAGIC ||
        !ev_out || !probe_write(ev_out, sizeof(*ev_out))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *ev_out = lst->event;
    return TRUE;
}

static WINAPI BOOL tt_DequeueUmsCompletionListItems(void *list_ptr, DWORD timeout_ms, void **item_out)
{
    auto *lst = (UmsCompletionList *)list_ptr;
    if (!lst || !probe_read(lst, sizeof(*lst)) || lst->magic != UMS_LIST_MAGIC ||
        !item_out || !probe_write(item_out, sizeof(*item_out))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(lst->lock);
    if (!lst->head && timeout_ms > 0) {
        pthread_mutex_unlock(&lst->lock);
        static void *s_wfso;
        auto pWait = k32_fn<DWORD (WINAPI *)(HANDLE, DWORD)>(&s_wfso, "WaitForSingleObject");
        if (pWait && lst->event) pWait(lst->event, timeout_ms);
        pthread_mutex_lock(&lst->lock);
    }
    *item_out = lst->head;
    lst->head = nullptr;
    if (!*item_out && timeout_ms != 0xFFFFFFFFu) {
        tt_set_last_error(258 /* WAIT_TIMEOUT */);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_CreateUmsThreadContext(void **ctx_out)
{
    if (!ctx_out || !probe_write(ctx_out, sizeof(*ctx_out))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *ctx_out = new UmsThreadCtx{ UMS_CTX_MAGIC, nullptr, FALSE, FALSE, nullptr };
    return TRUE;
}

static WINAPI BOOL tt_DeleteUmsThreadContext(void *ctx_ptr)
{
    auto *ctx = (UmsThreadCtx *)ctx_ptr;
    if (!ctx || !probe_read(ctx, sizeof(*ctx)) || ctx->magic != UMS_CTX_MAGIC) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ctx->magic = 0;
    delete ctx;
    return TRUE;
}

static WINAPI BOOL tt_QueryUmsThreadInformation(void *ctx_ptr, DWORD info_class, void *buf, ULONG len, ULONG *ret_len)
{
    auto *ctx = (UmsThreadCtx *)ctx_ptr;
    if (!ctx || !probe_read(ctx, sizeof(*ctx)) || ctx->magic != UMS_CTX_MAGIC) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (ret_len && !probe_write(ret_len, sizeof(*ret_len))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    switch (info_class) {
    case 1 /* UmsThreadUserContext */:
        if (ret_len) *ret_len = sizeof(void *);
        if (!buf || len < sizeof(void *) || !probe_write(buf, sizeof(void *))) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        memcpy(buf, &ctx->user_ctx, sizeof(void *));
        return TRUE;
    case 2 /* UmsThreadIsSuspended */:
    case 3 /* UmsThreadIsTerminated */: {
        if (ret_len) *ret_len = sizeof(BOOLEAN);
        if (!buf || len < sizeof(BOOLEAN) || !probe_write(buf, sizeof(BOOLEAN))) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        *(BOOLEAN *)buf = (info_class == 2) ? ctx->suspended : ctx->terminated;
        return TRUE;
    }
    default:
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
}

static WINAPI BOOL tt_SetUmsThreadInformation(void *ctx_ptr, DWORD info_class, void *buf, ULONG len)
{
    auto *ctx = (UmsThreadCtx *)ctx_ptr;
    if (!ctx || !probe_read(ctx, sizeof(*ctx)) || ctx->magic != UMS_CTX_MAGIC || !buf) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (info_class == 1 /* UmsThreadUserContext */) {
        if (len != sizeof(void *) || !probe_read(buf, sizeof(void *))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        memcpy(&ctx->user_ctx, buf, sizeof(void *));
        return TRUE;
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

static WINAPI void *tt_GetCurrentUmsThread(void) { return g_tls_ums_cur; }

static WINAPI void *tt_GetNextUmsListItem(void *ctx_ptr)
{
    auto *ctx = (UmsThreadCtx *)ctx_ptr;
    if (!ctx || !probe_read(ctx, sizeof(*ctx)) || ctx->magic != UMS_CTX_MAGIC) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    return ctx->next;
}

struct UMS_SCHEDULER_STARTUP_INFO_K32 {
    ULONG UmsVersion;
    void *CompletionList;
    void (WINAPI *SchedulerProc)(DWORD, ULONG_PTR, void *);
    void *SchedulerParam;
};

static WINAPI BOOL tt_EnterUmsSchedulingMode(UMS_SCHEDULER_STARTUP_INFO_K32 *info)
{
    if (!info || !probe_read(info, sizeof(*info)) || info->UmsVersion != 0x0100u ||
        !info->CompletionList || !info->SchedulerProc) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto *lst = (UmsCompletionList *)info->CompletionList;
    if (!probe_read(lst, sizeof(*lst)) || lst->magic != UMS_LIST_MAGIC) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    info->SchedulerProc(0 /* UmsSchedulerStartup */, 0, info->SchedulerParam);
    return TRUE;
}

static WINAPI BOOL tt_ExecuteUmsThread(void *ctx_ptr)
{
    auto *ctx = (UmsThreadCtx *)ctx_ptr;
    if (!ctx || !probe_read(ctx, sizeof(*ctx)) || ctx->magic != UMS_CTX_MAGIC) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI BOOL tt_UmsThreadYield(void *param)
{
    (void)param;
    if (!g_tls_ums_cur) { tt_set_last_error(ERROR_INVALID_FUNCTION); return FALSE; }
    return TRUE;
}

/* ============================================================================
 * 7. Tape APIs (return Win32 error code directly, per Windows SDK)
 * ============================================================================ */

static DWORD tape_check_handle(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    if (!o) return ERROR_INVALID_HANDLE;
    return ERROR_INVALID_FUNCTION; /* regular file is not a tape drive */
}

static WINAPI DWORD tt_CreateTapePartition(HANDLE dev, DWORD method, DWORD count, DWORD size)
{
    (void)method; (void)count; (void)size;
    return tape_check_handle(dev);
}

static WINAPI DWORD tt_EraseTape(HANDLE dev, DWORD type, BOOL immediate)
{
    (void)type; (void)immediate;
    return tape_check_handle(dev);
}

static WINAPI DWORD tt_GetTapeParameters(HANDLE dev, DWORD op, DWORD *size, void *info)
{
    if (!size || !probe_write(size, sizeof(*size))) return ERROR_INVALID_PARAMETER;
    if (op != 0 /* GET_TAPE_MEDIA_INFORMATION */ && op != 1 /* GET_TAPE_DRIVE_INFORMATION */) return ERROR_INVALID_PARAMETER;
    (void)info;
    return tape_check_handle(dev);
}

static WINAPI DWORD tt_GetTapePosition(HANDLE dev, DWORD pos_type, DWORD *part, DWORD *off_lo, DWORD *off_hi)
{
    if (!part || !off_lo || !off_hi) return ERROR_INVALID_PARAMETER;
    (void)pos_type;
    return tape_check_handle(dev);
}

static WINAPI DWORD tt_GetTapeStatus(HANDLE dev)
{
    return tape_check_handle(dev);
}

static WINAPI DWORD tt_PrepareTape(HANDLE dev, DWORD op, BOOL immediate)
{
    (void)op; (void)immediate;
    return tape_check_handle(dev);
}

static WINAPI DWORD tt_SetTapeParameters(HANDLE dev, DWORD op, void *info)
{
    if (!info || (op != 0 && op != 1)) return ERROR_INVALID_PARAMETER;
    return tape_check_handle(dev);
}

static WINAPI DWORD tt_SetTapePosition(HANDLE dev, DWORD method, DWORD part, DWORD lo, DWORD hi, BOOL immediate)
{
    (void)method; (void)part; (void)lo; (void)hi; (void)immediate;
    return tape_check_handle(dev);
}

static WINAPI DWORD tt_WriteTapemark(HANDLE dev, DWORD type, DWORD count, BOOL immediate)
{
    (void)type; (void)count; (void)immediate;
    return tape_check_handle(dev);
}

/* ============================================================================
 * 8. Kernel32 Misc: AppRecovery, CommConfig, Power, RegistryQuota, Selectors,
 *    SearchPathMode, Profile, HandleContext, CriticalSection, TLS, LoadModule,
 *    FatalExit, WinMM forwarders, and Legacy/i386 Thunks
 * ============================================================================ */

static std::atomic<bool> g_recovery_finished{false};

static WINAPI void tt_ApplicationRecoveryFinished(BOOL success)
{
    g_recovery_finished.store(success != 0, std::memory_order_relaxed);
}

static WINAPI HRESULT tt_ApplicationRecoveryInProgress(BOOL *cancelled)
{
    if (!cancelled || !probe_write(cancelled, sizeof(*cancelled))) return (HRESULT)0x80070057;
    *cancelled = FALSE;
    return S_OK;
}

static WINAPI BOOL tt_CommConfigDialogW(const WCHAR *name, HWND hwnd, void *cc)
{
    (void)hwnd;
    if (!name || !cc || !probe_read(name, sizeof(WCHAR)) || !probe_read(cc, 4)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_CANCELLED);
    return FALSE;
}

static WINAPI BOOL tt_CommConfigDialogA(const char *name, HWND hwnd, void *cc)
{
    if (!name || !cc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::A16 w(name);
    return tt_CommConfigDialogW(w.c_str(), hwnd, cc);
}

static WINAPI void tt_FatalExit(int exit_code)
{
    fprintf(stderr, "FatalExit(%d)\n", exit_code);
    _exit(exit_code);
}

struct LOADPARMS32_K32 {
    char *lpEnvAddress;
    char *lpCmdLine;
    WORD *lpCmdShow;
    DWORD dwReserved;
};

static WINAPI DWORD tt_LoadModule(const char *module_name, void *param_block)
{
    if (!module_name) return ERROR_FILE_NOT_FOUND;
    if (!param_block || !probe_read(param_block, sizeof(LOADPARMS32_K32))) return ERROR_INVALID_PARAMETER;
    const auto *lp = (const LOADPARMS32_K32 *)param_block;
    std::string cmd = module_name;
    if (lp->lpCmdLine && probe_read(lp->lpCmdLine, 1)) {
        uint8_t clen = (uint8_t)lp->lpCmdLine[0];
        if (clen && probe_read(lp->lpCmdLine + 1, clen)) {
            cmd.push_back(' ');
            cmd.append(lp->lpCmdLine + 1, clen);
        }
    }
    struct { DWORD cb; char *r1,*r2,*r3; DWORD x,y,xs,ys,xc,yc,fa,fl; WORD sw,cb2; BYTE *r4; HANDLE in,out,err; } si{};
    si.cb = sizeof(si);
    if (lp->lpCmdShow && probe_read(lp->lpCmdShow, 4) && lp->lpCmdShow[0] == 2) {
        si.fl = 1 /* STARTF_USESHOWWINDOW */;
        si.sw = lp->lpCmdShow[1];
    }
    struct { HANDLE hp, ht; DWORD pid, tid; } pi{};
    std::vector<char> cmd_mut(cmd.begin(), cmd.end());
    cmd_mut.push_back(0);
    static void *s_cpa;
    auto pCPA = k32_fn<BOOL (WINAPI *)(const char *, char *, void *, void *, BOOL, DWORD, void *, const char *, void *, void *)>(&s_cpa, "CreateProcessA");
    if (!pCPA || !pCPA(module_name, cmd_mut.data(), nullptr, nullptr, FALSE, 0, lp->lpEnvAddress, nullptr, &si, &pi)) {
        DWORD err = tt_get_last_error();
        return (err && err < 32) ? err : ERROR_FILE_NOT_FOUND;
    }
    if (pi.hp) tt_handle_close(pi.hp);
    if (pi.ht) tt_handle_close(pi.ht);
    return 33; /* > 31 indicates success in Win16/Win32 LoadModule */
}

static WINAPI BOOL tt_GetDevicePowerState(HANDLE dev, BOOL *on_out)
{
    if (!on_out || !probe_write(on_out, sizeof(*on_out))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!dev || dev == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    *on_out = TRUE;
    return TRUE;
}

static WINAPI BOOL tt_RequestDeviceWakeup(HANDLE dev)
{
    if (!dev || dev == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_RequestWakeupLatency(DWORD latency)
{
    if (latency > 1u /* LT_LOWEST_LATENCY */) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

static std::atomic<DWORD> g_last_power_state_req{0};
static WINAPI BOOL tt_SetSystemPowerState(BOOL suspend, BOOL force)
{
    /* Compatibility layer never suspends or hibernates the host machine; record request and deny with privilege error. */
    g_last_power_state_req.store((suspend ? 1u : 0u) | (force ? 2u : 0u), std::memory_order_relaxed);
    tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */);
    return FALSE;
}

static WINAPI BOOL tt_GetSystemRegistryQuota(DWORD *allowed, DWORD *used)
{
    if ((allowed && !probe_write(allowed, sizeof(*allowed))) ||
        (used && !probe_write(used, sizeof(*used)))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (allowed) *allowed = 256u * 1024u * 1024u;
    if (used) *used = 4u * 1024u * 1024u;
    return TRUE;
}

struct LDT_ENTRY_K32 {
    WORD LimitLow;
    WORD BaseLow;
    BYTE BaseMid;
    BYTE Flags1;
    BYTE Flags2;
    BYTE BaseHi;
};

static WINAPI BOOL tt_GetThreadSelectorEntry(HANDLE thread, DWORD selector, LDT_ENTRY_K32 *entry)
{
    if (!entry || !probe_write(entry, sizeof(*entry))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (thread != (HANDLE)(LONG_PTR)-2 && !tt::handle(thread, TT_OBJ_THREAD)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    memset(entry, 0, sizeof(*entry));
    DWORD sel = selector & 0xFFF8u;
    if (sel == 0x0018u || sel == 0x0020u || sel == 0x0028u || sel == 0x0030u || sel == 0x0038u || sel == 0x0050u) {
        /* Standard flat 4GB user code/data/TEB descriptor */
        entry->LimitLow = 0xFFFF;
        entry->Flags1 = (sel == 0x0018u || sel == 0x0020u || sel == 0x0030u) ? 0xFA : 0xF2;
        entry->Flags2 = 0xCF;
        return TRUE;
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

static WINAPI BOOL tt_Wow64GetThreadSelectorEntry(HANDLE thread, DWORD selector, LDT_ENTRY_K32 *entry)
{
    return tt_GetThreadSelectorEntry(thread, selector, entry);
}

static std::atomic<DWORD> g_search_path_mode{0};

static WINAPI BOOL tt_SetSearchPathMode(DWORD flags)
{
    /* BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE (0x1), DISABLE (0x10000), PERMANENT (0x8000) */
    if (flags & ~0x18001u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if ((flags & 0x1u) && (flags & 0x10000u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD cur = g_search_path_mode.load(std::memory_order_relaxed);
    if ((cur & 0x8000u) && ((cur & 0x10001u) != (flags & 0x10001u))) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    g_search_path_mode.store(flags, std::memory_order_relaxed);
    return TRUE;
}

static std::atomic<int> g_profile_mapping_refs{0};
static WINAPI BOOL tt_OpenProfileUserMapping(void) { g_profile_mapping_refs.fetch_add(1, std::memory_order_relaxed); return TRUE; }
static WINAPI BOOL tt_CloseProfileUserMapping(void)
{
    int cur = g_profile_mapping_refs.load(std::memory_order_relaxed);
    if (cur > 0) g_profile_mapping_refs.fetch_sub(1, std::memory_order_relaxed);
    return TRUE;
}

static std::atomic<DWORD> g_cmd_bat_state{0};
static WINAPI BOOL tt_CmdBatNotification(DWORD type)
{
    if (type > 1u) return FALSE;
    g_cmd_bat_state.store(type, std::memory_order_relaxed);
    return TRUE;
}

static WINAPI HANDLE tt_ConvertToGlobalHandle(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return INVALID_HANDLE_VALUE; }
    HANDLE dup = INVALID_HANDLE_VALUE;
    static void *s_dup;
    auto pDup = k32_fn<BOOL (WINAPI *)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD)>(&s_dup, "DuplicateHandle");
    if (!pDup || !pDup((HANDLE)(LONG_PTR)-1, h, (HANDLE)(LONG_PTR)-1, &dup, 0, TRUE, 2))
        return INVALID_HANDLE_VALUE;
    return dup;
}

static WINAPI HANDLE tt_CreateSocketHandle(void)
{
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return INVALID_HANDLE_VALUE;
}

static pthread_mutex_t g_hctx_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<HANDLE, DWORD> g_handle_contexts;

static WINAPI DWORD tt_GetHandleContext(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    tt::ScopedLock lk(g_hctx_lock);
    auto it = g_handle_contexts.find(h);
    return (it != g_handle_contexts.end()) ? it->second : 0;
}

static WINAPI BOOL tt_SetHandleContext(HANDLE h, DWORD ctx)
{
    if (!h || h == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt::ScopedLock lk(g_hctx_lock);
    g_handle_contexts[h] = ctx;
    return TRUE;
}

static WINAPI BOOL tt_IsBadHugeReadPtr(const void *ptr, UINT_PTR cb)
{
    if (!cb) return FALSE;
    return probe_read(ptr, (size_t)cb) ? FALSE : TRUE;
}

static WINAPI BOOL tt_IsBadHugeWritePtr(void *ptr, UINT_PTR cb)
{
    if (!cb) return FALSE;
    return probe_write(ptr, (size_t)cb) ? FALSE : TRUE;
}

static std::atomic<void *> g_last_global_cs{nullptr};
static WINAPI void tt_MakeCriticalSectionGlobal(void *cs)
{
    /* Win32 critical sections are already process-wide; probe pointer validity. */
    if (cs && probe_read(cs, sizeof(void *)))
        g_last_global_cs.store(cs, std::memory_order_relaxed);
}

static WINAPI void tt_UninitializeCriticalSection(void *cs)
{
    static void *s_dcs;
    auto pDCS = k32_fn<void (WINAPI *)(void *)>(&s_dcs, "DeleteCriticalSection");
    if (pDCS && cs) pDCS(cs);
}

static std::atomic<DWORD> g_service_proc_type{0};
static WINAPI DWORD tt_RegisterServiceProcess(DWORD pid, DWORD type)
{
    if (pid && pid != (DWORD)getpid()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    g_service_proc_type.store(type, std::memory_order_relaxed);
    return 1;
}

static std::atomic<void *> g_wait_input_idle_fn{nullptr};
static WINAPI void tt_RegisterWaitForInputIdle(void *fn)
{
    g_wait_input_idle_fn.store(fn, std::memory_order_relaxed);
}

static std::atomic<BOOL> g_termsrv_install_mode{FALSE};
static WINAPI BOOL tt_TermsrvAppInstallMode(void)
{
    return g_termsrv_install_mode.load(std::memory_order_relaxed);
}
static WINAPI BOOL tt_SetTermsrvAppInstallMode(BOOL enable)
{
    g_termsrv_install_mode.store(enable ? TRUE : FALSE, std::memory_order_relaxed);
    return TRUE;
}

static WINAPI DWORD tt_TlsAllocInternal(void)
{
    static void *s_ta;
    auto pTA = k32_fn<DWORD (WINAPI *)(void)>(&s_ta, "TlsAlloc");
    return pTA ? pTA() : (DWORD)-1;
}

static WINAPI BOOL tt_TlsFreeInternal(DWORD idx)
{
    static void *s_tf;
    auto pTF = k32_fn<BOOL (WINAPI *)(DWORD)>(&s_tf, "TlsFree");
    return pTF ? pTF(idx) : FALSE;
}

/* WinMM multimedia timer forwarders exported by kernel32 on Windows 8+ */
static WINAPI UINT tt_k32_timeBeginPeriod(UINT period)
{
    static void *s_fn;
    auto p = (UINT (WINAPI *)(UINT))tt_cached_builtin(&s_fn, "winmm", "timeBeginPeriod");
    return p ? p(period) : 97u /* TIMERR_NOCANDO */;
}

static WINAPI UINT tt_k32_timeEndPeriod(UINT period)
{
    static void *s_fn;
    auto p = (UINT (WINAPI *)(UINT))tt_cached_builtin(&s_fn, "winmm", "timeEndPeriod");
    return p ? p(period) : 97u;
}

static WINAPI UINT tt_k32_timeGetDevCaps(void *caps, UINT size)
{
    static void *s_fn;
    auto p = (UINT (WINAPI *)(void *, UINT))tt_cached_builtin(&s_fn, "winmm", "timeGetDevCaps");
    return p ? p(caps, size) : 97u;
}

static WINAPI UINT tt_k32_timeGetSystemTime(void *mmt, UINT size)
{
    static void *s_fn;
    auto p = (UINT (WINAPI *)(void *, UINT))tt_cached_builtin(&s_fn, "winmm", "timeGetSystemTime");
    return p ? p(mmt, size) : 97u;
}

/* ---- Legacy Win9x / 16-32 Thunk exports (krnl386.exe16 forwarders in Wine kernel32.spec) ---- */

static pthread_mutex_t g_ls_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<DWORD, void *> g_ls_to_ptr;
static std::unordered_map<void *, DWORD> g_ptr_to_ls;
static DWORD g_next_ls_sel = 0x10070000u;

static WINAPI DWORD tt_MapLS(void *ptr)
{
    if (!ptr) return 0;
    tt::ScopedLock lk(g_ls_lock);
    auto it = g_ptr_to_ls.find(ptr);
    if (it != g_ptr_to_ls.end()) return it->second;
    DWORD sel = g_next_ls_sel;
    g_next_ls_sel += 0x00080000u;
    g_ls_to_ptr[sel] = ptr;
    g_ptr_to_ls[ptr] = sel;
    return sel;
}

static WINAPI void tt_UnMapLS(DWORD segptr)
{
    if (!segptr) return;
    tt::ScopedLock lk(g_ls_lock);
    auto it = g_ls_to_ptr.find(segptr);
    if (it != g_ls_to_ptr.end()) {
        g_ptr_to_ls.erase(it->second);
        g_ls_to_ptr.erase(it);
    }
}

static WINAPI void *tt_MapSL(DWORD segptr)
{
    if (!segptr) return nullptr;
    tt::ScopedLock lk(g_ls_lock);
    auto it = g_ls_to_ptr.find(segptr);
    return (it != g_ls_to_ptr.end()) ? it->second : nullptr;
}

static WINAPI void *tt_MapSLFix(DWORD segptr) { return tt_MapSL(segptr); }

static WINAPI void tt_UnMapSLFixArray(DWORD count, DWORD *segptrs)
{
    if (!count || !segptrs || !probe_read(segptrs, count * sizeof(DWORD))) return;
    for (DWORD i = 0; i < count; i++) tt_UnMapLS(segptrs[i]);
}

static WINAPI DWORD tt_MapHModuleLS(HMODULE hmod) { return (DWORD)(uintptr_t)hmod; }
static WINAPI HMODULE tt_MapHModuleSL(DWORD hmod16) { return (HMODULE)(uintptr_t)hmod16; }

static WINAPI DWORD tt_AllocSLCallback(void *fn, void *target)
{
    if (!fn) return 0;
    (void)target;
    return tt_MapLS(fn);
}

static WINAPI void tt_FreeSLCallback(DWORD cb)
{
    tt_UnMapLS(cb);
}

static WINAPI void *tt_Get16DLLAddress(DWORD hmod16, const char *name)
{
    if (!hmod16 || !name) return nullptr;
    tt_set_last_error(ERROR_PROC_NOT_FOUND);
    return nullptr;
}

static WINAPI HMODULE tt_PrivateLoadLibrary(const char *name)
{
    static void *s_ll;
    auto pLL = k32_fn<HMODULE (WINAPI *)(const char *)>(&s_ll, "LoadLibraryA");
    return pLL ? pLL(name) : nullptr;
}

static WINAPI BOOL tt_PrivateFreeLibrary(HMODULE hmod)
{
    static void *s_fl;
    auto pFL = k32_fn<BOOL (WINAPI *)(HMODULE)>(&s_fl, "FreeLibrary");
    return pFL ? pFL(hmod) : FALSE;
}

static WINAPI DWORD tt_OpenVxDHandle(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    return (DWORD)(uintptr_t)h;
}

static pthread_mutex_t g_ut_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<HMODULE> g_ut_mods;

static WINAPI BOOL tt_ThunkConnect32(void *td, const char *dll16, const char *dll32, const char *mod,
                                     HMODULE hmod, DWORD reason)
{
    if (!td || !dll16 || !dll32 || !probe_read(td, sizeof(void *))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    (void)mod; (void)hmod; (void)reason;
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI BOOL tt_UTRegister(HMODULE hmod, const char *dll16, const char *init_fn, const char *proc_fn,
                                 void **cb32, void *cb16, void *buf)
{
    if (!hmod || !dll16 || !proc_fn) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    (void)init_fn; (void)cb16; (void)buf;
    if (cb32 && probe_write(cb32, sizeof(*cb32))) *cb32 = nullptr;
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI void tt_UTUnRegister(HMODULE hmod)
{
    if (!hmod) return;
    tt::ScopedLock lk(g_ut_lock);
    g_ut_mods.erase(hmod);
}

/* 0-argument 16-bit flat-thunk / SMapLS / MapHInst helpers (exact 0-byte pop on i386) */
static std::atomic<uint32_t> g_thunk16_calls{0};
static DWORD thunk16_nop(uint32_t id) { g_thunk16_calls.fetch_add(id ? 1u : 1u, std::memory_order_relaxed); return 0; }

#define DEF_THUNK0(name, id) static WINAPI DWORD tt_##name(void) { return thunk16_nop(id); }
DEF_THUNK0(FT_Prolog, 1)
DEF_THUNK0(FT_Thunk, 2)
DEF_THUNK0(QT_Thunk, 3)
DEF_THUNK0(FT_Exit0, 10)
DEF_THUNK0(FT_Exit4, 11)
DEF_THUNK0(FT_Exit8, 12)
DEF_THUNK0(FT_Exit12, 13)
DEF_THUNK0(FT_Exit16, 14)
DEF_THUNK0(FT_Exit20, 15)
DEF_THUNK0(FT_Exit24, 16)
DEF_THUNK0(FT_Exit28, 17)
DEF_THUNK0(FT_Exit32, 18)
DEF_THUNK0(FT_Exit36, 19)
DEF_THUNK0(FT_Exit40, 20)
DEF_THUNK0(FT_Exit44, 21)
DEF_THUNK0(FT_Exit48, 22)
DEF_THUNK0(FT_Exit52, 23)
DEF_THUNK0(FT_Exit56, 24)
DEF_THUNK0(MapHInstLS, 30)
DEF_THUNK0(MapHInstLS_PN, 31)
DEF_THUNK0(MapHInstSL, 32)
DEF_THUNK0(MapHInstSL_PN, 33)
DEF_THUNK0(SMapLS, 40)
DEF_THUNK0(SMapLS_IP_EBP_8, 41)
DEF_THUNK0(SMapLS_IP_EBP_12, 42)
DEF_THUNK0(SMapLS_IP_EBP_16, 43)
DEF_THUNK0(SMapLS_IP_EBP_20, 44)
DEF_THUNK0(SMapLS_IP_EBP_24, 45)
DEF_THUNK0(SMapLS_IP_EBP_28, 46)
DEF_THUNK0(SMapLS_IP_EBP_32, 47)
DEF_THUNK0(SMapLS_IP_EBP_36, 48)
DEF_THUNK0(SMapLS_IP_EBP_40, 49)
DEF_THUNK0(SUnMapLS, 50)
DEF_THUNK0(SUnMapLS_IP_EBP_8, 51)
DEF_THUNK0(SUnMapLS_IP_EBP_12, 52)
DEF_THUNK0(SUnMapLS_IP_EBP_16, 53)
DEF_THUNK0(SUnMapLS_IP_EBP_20, 54)
DEF_THUNK0(SUnMapLS_IP_EBP_24, 55)
DEF_THUNK0(SUnMapLS_IP_EBP_28, 56)
DEF_THUNK0(SUnMapLS_IP_EBP_32, 57)
DEF_THUNK0(SUnMapLS_IP_EBP_36, 58)
DEF_THUNK0(SUnMapLS_IP_EBP_40, 59)
#undef DEF_THUNK0

/* ============================================================================
 * 9. sechost.dll remaining 2 exports: I_ScRegisterDeviceNotification / Unregister
 * ============================================================================ */

struct DEV_BROADCAST_HDR_SC {
    DWORD dbch_size;
    DWORD dbch_devicetype;
    DWORD dbch_reserved;
};

struct ScDevNotify {
    DWORD magic;
    HANDLE recipient;
    void *callback;
    std::vector<uint8_t> filter_bytes;
};
static constexpr DWORD SC_DEVNOTIFY_MAGIC = 0x5343444Eu;
static pthread_mutex_t g_sc_devnotify_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<ScDevNotify *> g_sc_devnotifies;

static WINAPI void *tt_I_ScRegisterDeviceNotification(HANDLE recipient, DEV_BROADCAST_HDR_SC *filter, void *callback)
{
    if (!filter || !probe_read(filter, sizeof(*filter)) || filter->dbch_size < sizeof(*filter) ||
        filter->dbch_size > 65536u || !probe_read(filter, filter->dbch_size)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    auto *n = new ScDevNotify{};
    n->magic = SC_DEVNOTIFY_MAGIC;
    n->recipient = recipient;
    n->callback = callback;
    n->filter_bytes.assign((const uint8_t *)filter, (const uint8_t *)filter + filter->dbch_size);

    tt::ScopedLock lk(g_sc_devnotify_lock);
    g_sc_devnotifies.insert(n);
    return n;
}

static WINAPI BOOL tt_I_ScUnregisterDeviceNotification(void *handle)
{
    if (!handle) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    ScDevNotify *n = nullptr;
    {
        tt::ScopedLock lk(g_sc_devnotify_lock);
        auto it = g_sc_devnotifies.find((ScDevNotify *)handle);
        if (it == g_sc_devnotifies.end() || (*it)->magic != SC_DEVNOTIFY_MAGIC) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        n = *it;
        g_sc_devnotifies.erase(it);
    }
    n->magic = 0;
    delete n;
    return TRUE;
}

} // namespace

TT_EXPORTS("kernel32", kernel32_p3_ext,
    /* Volumes / DOS devices / Mount points / File helpers */
    TT_X(DefineDosDeviceA),
    TT_X(DefineDosDeviceW),
    TT_X(SetVolumeMountPointA),
    TT_X(SetVolumeMountPointW),
    TT_X(DeleteVolumeMountPointA),
    TT_X(DeleteVolumeMountPointW),
    TT_X(FindFirstVolumeMountPointA),
    TT_X(FindFirstVolumeMountPointW),
    TT_X(FindVolumeMountPointClose),
    TT_X(SetVolumeLabelA),
    TT_X(SetVolumeLabelW),
    TT_X(MoveFileWithProgressA),
    TT_X(MoveFileWithProgressW),
    TT_X(ReplaceFile),
    TT_X(CheckNameLegalDOS8Dot3A),
    TT_X(CheckNameLegalDOS8Dot3W),
    /* Transacted file APIs */
    TT_X(CreateDirectoryTransactedA),
    TT_X(CreateDirectoryTransactedW),
    TT_X(CreateFileTransactedA),
    TT_X(CreateFileTransactedW),
    TT_X(CreateHardLinkTransactedA),
    TT_X(CreateHardLinkTransactedW),
    TT_X(DeleteFileTransactedA),
    TT_X(DeleteFileTransactedW),
    TT_X(FindFirstFileTransactedA),
    TT_X(FindFirstFileTransactedW),
    TT_X(GetFileAttributesTransactedA),
    TT_X(GetFileAttributesTransactedW),
    TT_X(MoveFileTransactedA),
    TT_X(MoveFileTransactedW),
    TT_X(RemoveDirectoryTransactedA),
    TT_X(RemoveDirectoryTransactedW),
    /* Backup streams */
    TT_X(BackupRead),
    TT_X(BackupSeek),
    TT_X(BackupWrite),
    /* Mailslots */
    TT_X(CreateMailslotA),
    TT_X(CreateMailslotW),
    TT_X(GetMailslotInfo),
    TT_X(SetMailslotInfo),
    /* Console aliases, history, pseudoconsole, handles, fonts */
    TT_X(AddConsoleAliasA),
    TT_X(AddConsoleAliasW),
    TT_X(GetConsoleAliasA),
    TT_X(GetConsoleAliasW),
    TT_X(GetConsoleAliasExesLengthA),
    TT_X(GetConsoleAliasExesLengthW),
    TT_X(GetConsoleAliasesLengthA),
    TT_X(GetConsoleAliasesLengthW),
    TT_X(ExpungeConsoleCommandHistoryA),
    TT_X(ExpungeConsoleCommandHistoryW),
    TT_X(GetConsoleCommandHistoryA),
    TT_X(GetConsoleCommandHistoryW),
    TT_X(GetConsoleCommandHistoryLengthA),
    TT_X(GetConsoleCommandHistoryLengthW),
    TT_X(GetConsoleInputExeNameA),
    TT_X(GetConsoleInputExeNameW),
    TT_X(SetConsoleInputExeNameA),
    TT_X(SetConsoleInputExeNameW),
    TT_X(ReadConsoleInputExA),
    TT_X(ReadConsoleInputExW),
    TT_X(CreatePseudoConsole),
    TT_X(ResizePseudoConsole),
    TT_X(ClosePseudoConsole),
    TT_X(OpenConsoleW),
    TT_X(CloseConsoleHandle),
    TT_X(DuplicateConsoleHandle),
    TT_X(VerifyConsoleIoHandle),
    TT_X(GetConsoleInputWaitHandle),
    TT_X(SetConsoleDisplayMode),
    TT_X(SetCurrentConsoleFontEx),
    TT_X(GetNumberOfConsoleFonts),
    TT_X(GetConsoleFontInfo),
    TT_X(SetConsoleFont),
    TT_X(SetConsoleIcon),
    TT_X(SetConsoleKeyShortcuts),
    TT_X(GetConsoleKeyboardLayoutNameA),
    TT_X(GetConsoleKeyboardLayoutNameW),
    TT_X(CtrlRoutine),
    /* UMS */
    TT_X(CreateUmsCompletionList),
    TT_X(DeleteUmsCompletionList),
    TT_X(GetUmsCompletionListEvent),
    TT_X(DequeueUmsCompletionListItems),
    TT_X(CreateUmsThreadContext),
    TT_X(DeleteUmsThreadContext),
    TT_X(QueryUmsThreadInformation),
    TT_X(SetUmsThreadInformation),
    TT_X(GetCurrentUmsThread),
    TT_X(GetNextUmsListItem),
    TT_X(EnterUmsSchedulingMode),
    TT_X(ExecuteUmsThread),
    TT_X(UmsThreadYield),
    /* Tape */
    TT_X(CreateTapePartition),
    TT_X(EraseTape),
    TT_X(GetTapeParameters),
    TT_X(GetTapePosition),
    TT_X(GetTapeStatus),
    TT_X(PrepareTape),
    TT_X(SetTapeParameters),
    TT_X(SetTapePosition),
    TT_X(WriteTapemark),
    /* Misc */
    TT_X(ApplicationRecoveryFinished),
    TT_X(ApplicationRecoveryInProgress),
    TT_X(CommConfigDialogA),
    TT_X(CommConfigDialogW),
    TT_X(FatalExit),
    TT_X(LoadModule),
    TT_X(GetDevicePowerState),
    TT_X(RequestDeviceWakeup),
    TT_X(RequestWakeupLatency),
    TT_X(SetSystemPowerState),
    TT_X(GetSystemRegistryQuota),
    TT_X(GetThreadSelectorEntry),
    TT_X(Wow64GetThreadSelectorEntry),
    TT_X(SetSearchPathMode),
    TT_X(OpenProfileUserMapping),
    TT_X(CloseProfileUserMapping),
    TT_X(CmdBatNotification),
    TT_X(ConvertToGlobalHandle),
    TT_X(CreateSocketHandle),
    TT_X(GetHandleContext),
    TT_X(SetHandleContext),
    TT_X(IsBadHugeReadPtr),
    TT_X(IsBadHugeWritePtr),
    TT_X(MakeCriticalSectionGlobal),
    TT_X(UninitializeCriticalSection),
    TT_X(RegisterServiceProcess),
    TT_X(RegisterWaitForInputIdle),
    TT_X(TermsrvAppInstallMode),
    TT_X(SetTermsrvAppInstallMode),
    TT_X(TlsAllocInternal),
    TT_X(TlsFreeInternal),
    /* WinMM time* forwarders */
    { "timeBeginPeriod", (void *)tt_k32_timeBeginPeriod },
    { "timeEndPeriod", (void *)tt_k32_timeEndPeriod },
    { "timeGetDevCaps", (void *)tt_k32_timeGetDevCaps },
    { "timeGetSystemTime", (void *)tt_k32_timeGetSystemTime },
    /* Legacy Win9x / 16-32 Thunks */
    TT_X(MapLS),
    TT_X(UnMapLS),
    TT_X(MapSL),
    TT_X(MapSLFix),
    TT_X(UnMapSLFixArray),
    TT_X(MapHModuleLS),
    TT_X(MapHModuleSL),
    TT_X(AllocSLCallback),
    TT_X(FreeSLCallback),
    TT_X(Get16DLLAddress),
    TT_X(PrivateLoadLibrary),
    TT_X(PrivateFreeLibrary),
    TT_X(OpenVxDHandle),
    TT_X(ThunkConnect32),
    TT_X(UTRegister),
    TT_X(UTUnRegister),
    TT_X(FT_Prolog),
    TT_X(FT_Thunk),
    TT_X(QT_Thunk),
    TT_X(FT_Exit0),
    TT_X(FT_Exit4),
    TT_X(FT_Exit8),
    TT_X(FT_Exit12),
    TT_X(FT_Exit16),
    TT_X(FT_Exit20),
    TT_X(FT_Exit24),
    TT_X(FT_Exit28),
    TT_X(FT_Exit32),
    TT_X(FT_Exit36),
    TT_X(FT_Exit40),
    TT_X(FT_Exit44),
    TT_X(FT_Exit48),
    TT_X(FT_Exit52),
    TT_X(FT_Exit56),
    TT_X(MapHInstLS),
    TT_X(MapHInstLS_PN),
    TT_X(MapHInstSL),
    TT_X(MapHInstSL_PN),
    TT_X(SMapLS),
    TT_X(SMapLS_IP_EBP_8),
    TT_X(SMapLS_IP_EBP_12),
    TT_X(SMapLS_IP_EBP_16),
    TT_X(SMapLS_IP_EBP_20),
    TT_X(SMapLS_IP_EBP_24),
    TT_X(SMapLS_IP_EBP_28),
    TT_X(SMapLS_IP_EBP_32),
    TT_X(SMapLS_IP_EBP_36),
    TT_X(SMapLS_IP_EBP_40),
    TT_X(SUnMapLS),
    TT_X(SUnMapLS_IP_EBP_8),
    TT_X(SUnMapLS_IP_EBP_12),
    TT_X(SUnMapLS_IP_EBP_16),
    TT_X(SUnMapLS_IP_EBP_20),
    TT_X(SUnMapLS_IP_EBP_24),
    TT_X(SUnMapLS_IP_EBP_28),
    TT_X(SUnMapLS_IP_EBP_32),
    TT_X(SUnMapLS_IP_EBP_36),
    TT_X(SUnMapLS_IP_EBP_40))

TT_EXPORTS("sechost", sechost_p3_ext,
    TT_X(I_ScRegisterDeviceNotification),
    TT_X(I_ScUnregisterDeviceNotification))
