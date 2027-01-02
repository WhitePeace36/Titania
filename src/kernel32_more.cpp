/*
 * Smaller kernel32/ntdll pieces programs import:
 *  - volume enumeration (FindFirst/NextVolume, GetVolumePathNamesForVolumeName) and QueryDosDevice
 *    for Titania's drives (C: is the prefix, Z: the host root);
 *  - the 16-bit-era file calls (_lopen, _lcreat, _lread, _lwrite, _llseek, _lclose; LZ: lzexpand.cpp);
 *  - GetFinalPathNameByHandle(A/W), ReOpenFile, SetFileValidData, WinExec, OpenFileById, FindFirst/NextFileNameW;
 *  - GetProcessIdOfThread, GetSystemWow64Directory2, SetSystemTime/SetLocalTime (the host clock is
 *    not the program's to change: ERROR_PRIVILEGE_NOT_HELD, as for a standard user);
 *  - ntdll: RtlInitString, Rtl(Get|Set)LastWin32Error, RtlGetLastNtStatus, RtlUnicodeToMultiByteSize,
 *    LdrDisableThreadCalloutsForDll, LdrGetDllFullName, DbgPrint(Ex), vDbgPrintEx(WithPrefix),
 *    Nt(Query|Set)DebugFilterState, DbgBreakPoint.
 */
#include "titania.h"
#include "util/keep_last_error.h"
#include "console_session.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/guest_raise.h"
#include "util/try_alloc.h"
#include "util/readlink_str.h"
#include "util/handle_rights.h"
#include "util/host_move.h"
#include "util/leaf.h"
#include "util/wow64_mirror.h"
#include "util/sig_entry.h"
#include "util/str_conv.h"
#include "util/win_id.h"
#include "util/sysv_lock.h"
#include "nt_internal.h"
#include "module_lookup.h"
#include "fingerprint.h"
#include <ctype.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <unistd.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <errno.h>
#include <time.h>
#include <limits.h>
#include <pthread.h>
#include <atomic>
#include <deque>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <algorithm>
#include <utility>
#include <vector>
#include <new>

namespace tt_file { bool drive_present(int i); }   /* file_path.cpp */
namespace {
constexpr DWORD ERROR_NO_MORE_FILES_ = 18, ERROR_FILENAME_EXCED_RANGE_ = 206, ERROR_MORE_DATA_ = 234, ERROR_INVALID_NAME_ = 123,
    ERROR_FILE_NOT_FOUND_ = 2, ERROR_PATH_NOT_FOUND_ = 3, ERROR_INSUFFICIENT_BUFFER_ = 122, ERROR_INVALID_PARAMETER_ = 87,
    ERROR_INVALID_HANDLE_ = 6, ERROR_NOACCESS_ = 998, ERROR_PRIVILEGE_NOT_HELD_ = 1314;
#define K32M_API(dll, name, ...) ({ static void *tt_slot_; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })
/* the drives, in order (GetLogicalDrives) */
std::string drives()
{
    typedef DWORD (WINAPI *gld_t)(void);
    DWORD m = K32M_API("kernel32", "GetLogicalDrives", gld_t)();
    std::string r;
    for (int i = 0; i < 26; i++) if (m >> i & 1) r += (char)('A' + i);
    return r;
}
/* the same names GetVolumeNameForVolumeMountPointW hands out (file.cpp): the drive's GUID in MountedDevices
 * (src/fingerprint.cpp); "" when it has none */
std::string volume_name(char d)
{
    std::string g = tt_fp::volume_guid(d);
    return g.empty() ? g : "\\\\?\\Volume" + g + "\\";
}
using tt_fp::nt_volume;   /* bug: every drive but C: was HarddiskVolume2 here, and HarddiskVolume1 in ntdll */
bool copy_w(const std::string &s, WCHAR *out, DWORD n, DWORD *err_out = nullptr)
{
    if (!out || n <= s.size()) { if (err_out) *err_out = ERROR_FILENAME_EXCED_RANGE_; return false; }
    if (!tt_mem_writable(out, (s.size() + 1) * sizeof(WCHAR))) { if (err_out) *err_out = ERROR_NOACCESS; return false; }
    std::vector<WCHAR> tmp(s.size() + 1);
    for (size_t i = 0; i <= s.size(); i++) tmp[i] = (WCHAR)(unsigned char)s[i];
    if (!tt_poke_copy(out, tmp.data(), tmp.size() * sizeof(WCHAR))) { if (err_out) *err_out = ERROR_NOACCESS; return false; }
    return true;
}
std::vector<std::string> all_volume_names()
{
    std::vector<std::string> vols;
    for (char c : drives()) {
        std::string v = volume_name(c);
        if (!v.empty()) vols.push_back(std::move(v));
    }
    return vols;
}
struct vol_iter { DWORD magic; int next; };
pthread_mutex_t g_vol_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<vol_iter *> g_vol_iters;

}

static WINAPI HANDLE tt_FindFirstVolumeW(WCHAR *out, DWORD n)
{
    std::vector<std::string> vols = all_volume_names();
    if (vols.empty()) { tt_set_last_error(ERROR_NO_MORE_FILES_); return INVALID_HANDLE_VALUE; }
    DWORD err = ERROR_FILENAME_EXCED_RANGE_;
    if (!copy_w(vols[0], out, n, &err)) { tt_set_last_error(err); return INVALID_HANDLE_VALUE; }
    vol_iter *it = new (std::nothrow) vol_iter{ 0x564F4C49, 1 };
    if (!it) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    {
        tt::SysvScopedLock l(g_vol_lock);
        if (!tt::try_hash_insert_probe(g_vol_iters)) {
            delete it;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return INVALID_HANDLE_VALUE;
        }
        g_vol_iters.insert(it);
    }
    return (HANDLE)it;
}
static bool vol_peek_next(HANDLE h, int *out_idx, std::string *out_vol)
{
    if (!h || h == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE_); return false; }
    std::vector<std::string> vols = all_volume_names();   /* gather outside g_vol_lock (may query registry) */
    vol_iter *it = (vol_iter *)h;
    tt::SysvScopedLock l(g_vol_lock);
    if (!g_vol_iters.count(it) || it->magic != 0x564F4C49) { tt_set_last_error(ERROR_INVALID_HANDLE_); return false; }
    if (it->next >= (int)vols.size()) { tt_set_last_error(ERROR_NO_MORE_FILES_); return false; }
    *out_idx = it->next;
    *out_vol = std::move(vols[(size_t)it->next]);
    return true;
}
static void vol_advance(HANDLE h, int expected_idx)
{
    vol_iter *it = (vol_iter *)h;
    tt::SysvScopedLock l(g_vol_lock);
    if (g_vol_iters.count(it) && it->magic == 0x564F4C49 && it->next == expected_idx) it->next++;
}
static WINAPI BOOL tt_FindNextVolumeW(HANDLE h, WCHAR *out, DWORD n)
{
    int idx = 0;
    std::string vol;
    if (!vol_peek_next(h, &idx, &vol)) return FALSE;
    DWORD err = ERROR_FILENAME_EXCED_RANGE_;
    if (!copy_w(vol, out, n, &err)) { tt_set_last_error(err); return FALSE; }
    vol_advance(h, idx);
    return TRUE;
}
static WINAPI BOOL tt_FindVolumeClose(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE_); return FALSE; }
    vol_iter *it = (vol_iter *)h;
    {
        tt::ScopedLock l(g_vol_lock);
        if (!g_vol_iters.erase(it)) { tt_set_last_error(ERROR_INVALID_HANDLE_); return FALSE; }
    }
    tt::kill_magic(it->magic);
    delete it;
    return TRUE;
}
static WINAPI HANDLE tt_FindFirstVolumeA(char *out, DWORD n)
{
    WCHAR w[64];
    HANDLE h = tt_FindFirstVolumeW(w, 64);
    if (h == INVALID_HANDLE_VALUE) return h;
    char *u = tt_w2acp(w, -1);
    size_t ulen = u ? strlen(u) : 0;
    if (!u || !out || n <= ulen) { free(u); tt_FindVolumeClose(h); tt_set_last_error(ERROR_FILENAME_EXCED_RANGE_); return INVALID_HANDLE_VALUE; }
    if (!tt_mem_writable(out, ulen + 1) || !tt_poke_copy(out, u, ulen + 1)) { free(u); tt_FindVolumeClose(h); tt_set_last_error(ERROR_NOACCESS_); return INVALID_HANDLE_VALUE; }
    free(u);
    return h;
}
static WINAPI BOOL tt_FindNextVolumeA(HANDLE h, char *out, DWORD n)
{
    int idx = 0;
    std::string vol;
    if (!vol_peek_next(h, &idx, &vol)) return FALSE;
    WCHAR *w = tt_u2w(vol.c_str(), -1);
    char *u = w ? tt_w2acp(w, -1) : nullptr;
    free(w);
    size_t ulen = u ? strlen(u) : 0;
    if (!u || !out || n <= ulen) { free(u); tt_set_last_error(ERROR_FILENAME_EXCED_RANGE_); return FALSE; }
    if (!tt_mem_writable(out, ulen + 1) || !tt_poke_copy(out, u, ulen + 1)) { free(u); tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    free(u);
    vol_advance(h, idx);
    return TRUE;
}
/* the mount points of a volume: one drive letter each, as a double-NUL-terminated list */
static WINAPI BOOL tt_GetVolumePathNamesForVolumeNameW(const WCHAR *vol, WCHAR *out, DWORD n, DWORD *ret)
{
    if (!vol) { tt_set_last_error(ERROR_INVALID_NAME_); return FALSE; }
    std::u16string vol_w;
    bool oom = false;
    if (!tt_peek_guest_wstr(vol, vol_w, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS_); return FALSE; }
    if (vol_w.size() == 1 && vol_w[0] == u'\\') { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::U8 v((const WCHAR *)vol_w.c_str());
    if (!v.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    char drive = 0;
    bool valid_guid_fmt = false;
    size_t vl = strlen(v.c_str());
    if (vl == 49 && !strncasecmp(v.c_str(), "\\\\?\\Volume{", 11) && v.c_str()[47] == '}' && v.c_str()[48] == '\\') {
        const char *g = v.c_str() + 11;
        valid_guid_fmt = true;
        for (int i = 0; i < 36 && valid_guid_fmt; i++) {
            if (i == 8 || i == 13 || i == 18 || i == 23) valid_guid_fmt = (g[i] == '-');
            else valid_guid_fmt = isxdigit((unsigned char)g[i]) != 0;
        }
        if (valid_guid_fmt) {
            char l = tt_fp::volume_letter(std::string(v.c_str() + 10, 38));
            if (l && drives().find(l) != std::string::npos) drive = l;
        }
    }
    if (!drive) { tt_set_last_error(valid_guid_fmt ? 2 /* ERROR_FILE_NOT_FOUND */ : ERROR_INVALID_NAME_); return FALSE; }
    extern void tt_list_custom_vol_mounts(const char *vol_name, std::vector<std::string> &out);
    std::vector<WCHAR> list;
    if (!tt::try_vec_grow(list, 5)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    list.push_back((WCHAR)drive); list.push_back(':'); list.push_back('\\'); list.push_back(0);
    std::vector<std::string> extras;
    tt_list_custom_vol_mounts(v.c_str(), extras);
    for (const auto &mp : extras) {
        WCHAR *wmp = tt_u2w(mp.c_str(), -1);
        if (!wmp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        size_t wl = tt_wcslen(wmp);
        if (!tt::try_vec_grow(list, list.size() + wl + 2u)) { free(wmp); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        list.insert(list.end(), wmp, wmp + wl);
        list.push_back(0);
        free(wmp);
    }
    list.push_back(0);
    DWORD need = (DWORD)list.size();
    if (ret && !tt_probe_poke_copy(ret, &need, sizeof need)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    if (!out || n < need) { tt_set_last_error(ERROR_MORE_DATA_); return FALSE; }
    if (!tt_probe_poke_copy(out, list.data(), list.size() * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    tt_set_last_error(ERROR_MORE_DATA_);
    return TRUE;
}
static WINAPI BOOL tt_GetVolumePathNamesForVolumeNameA(const char *vol, char *out, DWORD n, DWORD *ret)
{
    if (!vol) { tt_set_last_error(ERROR_INVALID_NAME_); return FALSE; }
    std::string vol_a;
    bool oom = false;
    if (!tt_peek_guest_astr(vol, vol_a, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS_); return FALSE; }
    tt::A16 w(vol_a.c_str());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    DWORD need = 0;
    tt_GetVolumePathNamesForVolumeNameW(w.c_str(), nullptr, 0, &need);
    if (!need) {
        if (ret) { DWORD z = 0; if (!tt_probe_poke_copy(ret, &z, sizeof z)) tt_set_last_error(ERROR_NOACCESS_); }
        return FALSE;
    }
    std::vector<WCHAR> buf;
    if (!tt::try_vec_grow(buf, need)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    buf.resize(need);
    DWORD r = 0;
    if (!tt_GetVolumePathNamesForVolumeNameW(w.c_str(), buf.data(), need, &r)) {
        if (ret && !tt_probe_poke_copy(ret, &r, sizeof r)) tt_set_last_error(ERROR_NOACCESS_);
        return FALSE;
    }
    std::string abuf;
    for (size_t i = 0; i < r; ) {
        if (!buf[i]) {
            if (!tt::try_str_reserve(abuf, abuf.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            abuf.push_back(0);
            break;
        }
        char *a = tt_w2acp(&buf[i], -1);
        if (!a) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        size_t al = strlen(a);
        if (!tt::try_str_reserve(abuf, abuf.size() + al + 2u)) { free(a); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        abuf.append(a, al);
        free(a);
        abuf.push_back(0);
        while (i < r && buf[i]) i++;
        if (i < r) i++;
    }
    DWORD aneed = (DWORD)abuf.size();
    if (ret && !tt_probe_poke_copy(ret, &aneed, sizeof aneed)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    if (!out || n < aneed) { tt_set_last_error(ERROR_MORE_DATA_); return FALSE; }
    if (!tt_probe_poke_copy(out, abuf.data(), abuf.size())) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    return TRUE;
}
/* DOS device names: the classic devices, every drive, PhysicalDriveN for each disk (diskdev.cpp) and Volume{G} for each
 * drive's volume GUID, as Windows lists them (bug, review 136 X4: only C:, Z: and the classic devices) */
static std::vector<std::pair<std::string, std::string>> dos_devices(const char *want)   /* DOS name, NT target; want: this one only */
{
    static const struct { const char *dos, *nt; } devs[] = {
        { "NUL", "\\Device\\Null" }, { "CON", "\\Device\\ConDrv\\Console" }, { "PIPE", "\\Device\\NamedPipe" }, { "MAILSLOT", "\\Device\\MailSlot" },
    };
    std::vector<std::pair<std::string, std::string>> all;
    std::string dr;
    if (!want) dr = drives();
    else {   /* the one drive the name can stand for */
        char l = ((want[0] | 0x20) >= 'a' && (want[0] | 0x20) <= 'z') && want[1] == ':' && !want[2] ? (char)(want[0] & ~0x20) :
                 !strncasecmp(want, "Volume{", 7) ? tt_fp::volume_letter(want + 6) : 0;
        if (l && tt_file::drive_present(l - 'A')) dr = l;
    }
    for (char d : dr) all.push_back({ std::string(1, d) + ":", nt_volume(d) });
    for (auto &d : devs) all.push_back({ d.dos, d.nt });
    if (!want || !strncasecmp(want, "PhysicalDrive", 13)) for (auto &dk : tt_fp::physical_disks()) {
        std::string i = std::to_string(dk.number);
        all.push_back({ "PhysicalDrive" + i, "\\Device\\Harddisk" + i + "\\DR" + i });
    }
    for (char d : dr) { std::string g = tt_fp::volume_guid(d); if (!g.empty()) all.push_back({ "Volume" + g, nt_volume(d) }); }
    return all;
}
static bool query_dos_device_u16(const WCHAR *name, std::u16string &w_out)
{
    std::string list;
    extern bool tt_query_custom_dos_devices(const char *name, std::vector<std::string> &out);
    if (name) {
        std::u16string nw;
        bool oom = false;
        if (!tt_peek_guest_wstr(name, nw, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS_); return false; }
        if (nw.empty()) { tt_set_last_error(ERROR_INVALID_HANDLE_); return false; }
        for (char16_t ch : nw) if (ch == u'\\') { tt_set_last_error(ERROR_INVALID_HANDLE_); return false; }
        tt::U8 u((const WCHAR *)nw.c_str());
        if (!u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
        std::vector<std::string> custom;
        if (tt_query_custom_dos_devices(u.c_str(), custom)) {
            for (const auto &t : custom) { list += t; list.push_back(0); }
        }
        for (auto &d : dos_devices(u.c_str())) if (!strcasecmp(u.c_str(), d.first.c_str())) { list += d.second; list.push_back(0); break; }
        if (list.empty()) { tt_set_last_error(ERROR_FILE_NOT_FOUND_); return false; }
    } else {
        std::vector<std::string> custom;
        tt_query_custom_dos_devices(nullptr, custom);
        auto all = dos_devices(nullptr);
        for (auto &d : all) { list += d.first; list.push_back(0); }
        for (const auto &cn : custom) {
            bool dup = false;
            for (auto &d : all) if (!strcasecmp(cn.c_str(), d.first.c_str())) { dup = true; break; }
            if (!dup) { list += cn; list.push_back(0); }
        }
    }
    list.push_back(0);
    w_out = tt_utf8_to_u16(list);   /* (bug: each byte of a letter outside ASCII was a character) */
    return true;
}
static WINAPI DWORD tt_QueryDosDeviceW(const WCHAR *name, WCHAR *out, DWORD n)
{
    std::u16string w;
    if (!query_dos_device_u16(name, w)) return 0;
    if (!out || n < w.size()) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return 0; }
    if (!tt_mem_writable(out, w.size() * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS_); return 0; }
    memcpy(out, w.data(), w.size() * sizeof(WCHAR));
    return (DWORD)w.size();
}
static WINAPI DWORD tt_QueryDosDeviceA(const char *name, char *out, DWORD n)
{
    std::string name_a;
    if (name) {
        bool oom = false;
        if (!tt_peek_guest_astr(name, name_a, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS_);
            return 0;
        }
        if (name_a.size() > (size_t)INT_MAX) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    }
    tt::A16 wname(name ? name_a.c_str() : nullptr, name ? (int)name_a.size() : -1);
    if (name && !wname.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    std::u16string w;
    if (!query_dos_device_u16(name ? wname.c_str() : nullptr, w)) return 0;
    const std::string a = tt_u16_to_acp(w.data(), w.size());
    if (!out || n < a.size()) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return 0; }
    if (!tt_mem_writable(out, a.size())) { tt_set_last_error(ERROR_NOACCESS_); return 0; }
    memcpy(out, a.data(), a.size());
    return (DWORD)a.size();
}

/* ------------------------------------------------------------------ 16-bit-era file calls */
#define HFILE_ERROR_ (-1)
static WINAPI int tt__lopen(const char *path, int mode)
{
    static const DWORD access[] = { 0x80000000 /* GENERIC_READ */, 0x40000000 /* GENERIC_WRITE */, 0xC0000000 };
    DWORD share;
    switch (mode & 0x70) {
    case 0x10: share = 0; break;                                   /* OF_SHARE_EXCLUSIVE */
    case 0x20: share = 1; break;                                   /* OF_SHARE_DENY_WRITE */
    case 0x30: share = 2; break;                                   /* OF_SHARE_DENY_READ */
    default: share = 3;                                            /* compat / deny none */
    }
    typedef HANDLE (WINAPI *cf_t)(const char *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    HANDLE h = K32M_API("kernel32", "CreateFileA", cf_t)(path, access[(mode & 3) < 3 ? (mode & 3) : 0], share, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    return h == INVALID_HANDLE_VALUE ? HFILE_ERROR_ : (int)(LONG_PTR)h;
}
static WINAPI int tt__lcreat(const char *path, int attr)
{
    typedef HANDLE (WINAPI *cf_t)(const char *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    DWORD a = (DWORD)attr & 0x27;                                  /* read-only, hidden, system, archive */
    HANDLE h = K32M_API("kernel32", "CreateFileA", cf_t)(path, 0xC0000000, 3, nullptr, 2 /* CREATE_ALWAYS */, a ? a : 0x80, nullptr);
    return h == INVALID_HANDLE_VALUE ? HFILE_ERROR_ : (int)(LONG_PTR)h;
}
static WINAPI UINT tt__lread(int f, void *buf, UINT n)
{
    DWORD got = 0;
    typedef BOOL (WINAPI *rf_t)(HANDLE, void *, DWORD, DWORD *, void *);
    return K32M_API("kernel32", "ReadFile", rf_t)((HANDLE)(LONG_PTR)f, buf, n, &got, nullptr) ? got : (UINT)HFILE_ERROR_;
}
static WINAPI UINT tt__lwrite(int f, const char *buf, UINT n)
{
    HANDLE h = (HANDLE)(LONG_PTR)f;
    if (!n) {                                                       /* 0 bytes: truncate here */
        typedef BOOL (WINAPI *seof_t)(HANDLE);
        return K32M_API("kernel32", "SetEndOfFile", seof_t)(h) ? 0 : (UINT)HFILE_ERROR_;
    }
    DWORD put = 0;
    typedef BOOL (WINAPI *wf_t)(HANDLE, const void *, DWORD, DWORD *, void *);
    return K32M_API("kernel32", "WriteFile", wf_t)(h, buf, n, &put, nullptr) ? put : (UINT)HFILE_ERROR_;
}
static WINAPI LONG tt__llseek(int f, LONG off, int origin)
{
    typedef DWORD (WINAPI *sfp_t)(HANDLE, LONG, LONG *, DWORD);
    return (LONG)K32M_API("kernel32", "SetFilePointer", sfp_t)((HANDLE)(LONG_PTR)f, off, nullptr, (DWORD)origin);
}
static WINAPI int tt__lclose(int f)
{
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    return K32M_API("kernel32", "CloseHandle", ch_t)((HANDLE)(LONG_PTR)f) ? 0 : HFILE_ERROR_;
}

/* ------------------------------------------------------------------ processes, time */
static WINAPI DWORD tt_GetProcessIdOfThread(HANDLE h)
{
    struct TBI { LONG ExitStatus; void *Teb; ULONG_PTR pid, tid, aff; LONG pr, bpr; } tbi = {};
    NTSTATUS st = tt_nt_query_info_thread_internal(h, 0, &tbi, sizeof tbi, nullptr);
    if (st < 0) { tt_set_last_nt_error(st); return 0; }
    return (DWORD)tbi.pid;
}
/* the system directory of a guest machine, named also when this system has none of its programs (Windows):
 * i386 SysWOW64, ARMNT SysArm32, IMAGE_FILE_MACHINE_TARGET_HOST (1) the native system32; anything else (the native
 * machine too) is ERROR_BAD_ARGUMENTS. Returns the length, or the size needed with the NUL when buf is too small. */
static UINT wow64_dir2(WCHAR dir[MAX_PATH], WORD machine)
{
    const char *tail = machine == 0x14C ? "\\SysWOW64" : machine == 0x1C4 ? "\\SysArm32" : machine == 1 ? "\\system32" : nullptr;
    if (!tail) { tt_set_last_error(160 /* ERROR_BAD_ARGUMENTS */); return 0; }
    typedef UINT (WINAPI *gwd_t)(WCHAR *, UINT);
    UINT len = K32M_API("kernel32", "GetSystemWindowsDirectoryW", gwd_t)(dir, MAX_PATH);
    if (!len || len + 10 >= MAX_PATH) return 0;
    for (const char *t = tail; *t; t++) dir[len++] = (WCHAR)*t;
    dir[len] = 0;
    return len;
}
static WINAPI UINT tt_GetSystemWow64Directory2W(WCHAR *buf, UINT n, WORD machine)
{
    WCHAR dir[MAX_PATH];
    UINT len = wow64_dir2(dir, machine);
    if (!len) return 0;
    if (!buf || n <= len) return len + 1;
    if (!tt_poke_copy(buf, dir, (len + 1) * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS_); return 0; }
    return len;
}
static WINAPI UINT tt_GetSystemWow64Directory2A(char *buf, UINT n, WORD machine)
{
    WCHAR dir[MAX_PATH];
    UINT len = wow64_dir2(dir, machine);   /* ASCII: the Windows directory is C:\windows */
    if (!len) return 0;
    if (!buf || n <= len) return len + 1;
    char out[MAX_PATH];
    for (UINT i = 0; i <= len; i++) out[i] = (char)dir[i];
    if (!tt_poke_copy(buf, out, len + 1)) { tt_set_last_error(ERROR_NOACCESS_); return 0; }
    return len;
}
static WINAPI BOOL tt_SetSystemTime(const void *st)
{
    TT_LEAF();
    if (!st) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt_set_last_error(ERROR_PRIVILEGE_NOT_HELD_);                     /* the host clock is not the program's to set */
    return FALSE;
}
static WINAPI BOOL tt_SetLocalTime(const void *st)
{
    TT_LEAF();
    return tt_SetSystemTime(st);
}

/* ------------------------------------------------------------------ ntdll */
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
namespace { struct STRING_ { USHORT Length, MaximumLength; char *Buffer; }; struct USTRING_ { USHORT Length, MaximumLength; WCHAR *Buffer; }; }
static WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns"))) void tt_RtlInitString(STRING_ *s, const char *src)
{
    TT_LEAF();
    if (__builtin_expect(!s, 0)) return;
    size_t n = 0;
    if (src) {
        while (n < 0xFFFE && src[n]) n++;
    }
    s->Length = (USHORT)n; s->MaximumLength = src ? (USHORT)(n + 1) : 0; s->Buffer = (char *)src;
}
extern "C" WINAPI bool tt_thread_has_teb_ms(void);
extern "C" WINAPI DWORD tt_ntstatus_to_dos_error_ms(NTSTATUS s);
static WINAPI TT_NOSP void tt_RtlSetLastWin32Error(DWORD e) { TT_LEAF(); tt_set_last_error(e); }
static WINAPI TT_NOSP ULONG tt_RtlSetLastWin32ErrorAndNtStatusFromNtStatus(NTSTATUS st)
{
    DWORD e = tt_ntstatus_to_dos_error_ms(st);
    if (__builtin_expect(tt_thread_has_teb_ms(), 1)) {
        TEB_FIELD(NTSTATUS, TT_64 ? 0x1250 : 0xBF4) = st;
        tt_set_last_error(e);
    }
    return e;
}
static WINAPI TT_NOSP DWORD tt_RtlGetLastWin32Error(void) { TT_LEAF(); return tt_get_last_error(); }
/* the NTSTATUS behind the last error: RtlNtStatusToDosError records it in the TEB (LastStatusValue) */
static WINAPI TT_NOSP LONG tt_RtlGetLastNtStatus(void) { TT_LEAF(); return TEB_FIELD(LONG, TT_64 ? 0x1250 : 0xBF4); }
namespace {
using KeepLastError_ = tt::KeepLastError;
}
static WINAPI LONG tt_RtlUnicodeToMultiByteSize(ULONG *bytes, const WCHAR *src, ULONG len)
{
    if (!bytes) return (LONG)0xC000000D;                              /* STATUS_INVALID_PARAMETER */
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(bytes, sizeof *bytes, &pst)) return pst;
    ULONG chars = len / 2;
    if (!chars) {
        if (!tt_poke(bytes, (ULONG)0)) return (LONG)0xC0000005u;
        return 0;
    }
    if (!src || !tt_probe_read_range(src, (size_t)chars * sizeof(WCHAR), &pst))
        return src ? pst : (LONG)0xC0000005u;
    KeepLastError_ keep;
    typedef int (WINAPI *w2m_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    ULONG out = (ULONG)K32M_API("kernel32", "WideCharToMultiByte", w2m_t)(0, 0, src, (int)chars, nullptr, 0, nullptr, nullptr);
    if (!tt_poke(bytes, out)) return (LONG)0xC0000005u;
    return 0;
}
static WINAPI LONG tt_LdrDisableThreadCalloutsForDll(HMODULE m)
{
    /* a loaded module's exact base only, as DisableThreadLibraryCalls */
    if (!tt::with_module_by_addr(m, [m](tt_module *mod) { return mod && mod->base == (uint8_t *)m && (mod->refcount > 0 || mod->pinned); }))
        return (LONG)0xC0000135;          /* STATUS_DLL_NOT_FOUND */
    KeepLastError_ keep;
    K32M_API("kernel32", "DisableThreadLibraryCalls", BOOL (WINAPI *)(HMODULE))(m);
    return 0;
}
static WINAPI LONG tt_LdrGetDllFullName(HMODULE m, USTRING_ *out)
{
    if (!out) return (LONG)0xC000000D;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof *out, &pst)) return pst;
    USTRING_ u{};
    if (!tt_peek_copy(&u, out, sizeof u)) return (LONG)0xC0000005u;
    std::u16string path;
    bool found = false;
    if (m) {
        found = tt::with_module_by_addr(m, [&](tt_module *mod) {
            if (!mod || mod->base != (uint8_t *)m || (mod->refcount <= 0 && !mod->pinned) || !mod->win_path) return false;
            path.assign((const char16_t *)mod->win_path);
            return true;
        });
    } else if (tt_main_module && tt_main_module->win_path) {
        path.assign((const char16_t *)tt_main_module->win_path);
        found = true;
    }
    if (!found) return (LONG)0xC0000135;
    size_t n = path.size() * 2;
    if (u.MaximumLength < n + 2 || !u.Buffer) {
        USHORT avail = u.Buffer ? (u.MaximumLength < n ? u.MaximumLength : (USHORT)n) : 0;
        USHORT copy = (USHORT)(avail & ~1u);
        if (copy) {
            if (!tt_probe_write_range(u.Buffer, copy, &pst)) return pst;
            if (!tt_poke_copy(u.Buffer, path.c_str(), copy)) return (LONG)0xC0000005u;
        }
        if (!tt_poke_copy(&out->Length, &copy, sizeof copy)) return (LONG)0xC0000005u;
        return (LONG)0xC0000023;   /* STATUS_BUFFER_TOO_SMALL */
    }
    if (!tt_probe_write_range(u.Buffer, n + 2, &pst)) return pst;
    USHORT out_len = (USHORT)n;
    if (!tt_poke_copy(u.Buffer, path.c_str(), n + 2) || !tt_poke_copy(&out->Length, &out_len, sizeof out_len))
        return (LONG)0xC0000005u;
    return 0;
}
/* ---- DbgPrint: debug output, as ntdll's vDbgPrintExWithPrefixInternal does it ----
 * The component filter (the kernel's Kd_<component>_Mask, set by NtSetDebugFilterState or the registry's Debug
 * Print Filter): a message passes when its level bits meet Kd_WIN2000_Mask (ERROR, the default) or its component's
 * mask (0 by default), so by default only ERROR-level messages pass. DbgPrint (component -1) is never filtered.
 * A message that passes is formatted with ntdll's _vsnprintf (msvcrt.dll's conversions: %ws, %Z ANSI_STRING,
 * %wZ UNICODE_STRING, %I64d) into 512 bytes and raised as DBG_PRINTEXCEPTION_C (the debugger's
 * OUTPUT_DEBUG_STRING_EVENT; vectored handlers see it even when PEB.BeingDebugged == 0, matching Win11 24H2),
 * caught here as Windows' __except does. DbgPrint uses DPFLTR_DEFAULT_ID / DPFLTR_INFO_LEVEL so it stays
 * filtered when not debugged; TITANIA_DEBUG=1 logs every message, filtered or not.
 * (bug: va_start in this CDECL function was the SysV one: x64 arguments came from an unset register save area,
 * empty strings and a crash for %s; glibc's conversions; and every message was formatted) */
int tt_dbg_vsnprintf(char *buf, size_t size, const char *fmt, const void *args);   /* msvcrt_printf.cpp */
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
constexpr ULONG DPFLTR_COMPONENTS = 160;   /* DPFLTR_ENDOFTABLE_ID of Windows 10 19041 is below this */
constexpr ULONG DPFLTR_DEFAULT_ID_ = 101;
static uint32_t kd_mask[DPFLTR_COMPONENTS];
static uint32_t kd_win2000_mask = 1;       /* DPFLTR_ERROR_LEVEL */
static uint32_t level_bits(ULONG level) { return (level < 32 ? 1u << level : level) & ~0x80000000u; }   /* DPFLTR_MASK */
/* TRUE/FALSE, or STATUS_INVALID_PARAMETER_1 for a component past the table (-1: DPFLTR_DEFAULT_ID's mask) */
static WINAPI TT_NOSP NTSTATUS tt_NtQueryDebugFilterState(ULONG component, ULONG level)
{
    TT_LEAF();
    if (component == ~0u) component = DPFLTR_DEFAULT_ID_;
    if (component >= DPFLTR_COMPONENTS) return (NTSTATUS)0xC00000EF;
    uint32_t bits = level_bits(level);
    return ((__atomic_load_n(&kd_win2000_mask, __ATOMIC_RELAXED) | __atomic_load_n(&kd_mask[component], __ATOMIC_RELAXED)) & bits) ? 1 : 0;
}
/* the component's mask (Windows: SeDebugPrivilege, which a Titania process holds) */
static WINAPI TT_NOSP NTSTATUS tt_NtSetDebugFilterState(ULONG component, ULONG level, BOOLEAN state)
{
    TT_LEAF();
    if (component == ~0u) component = DPFLTR_DEFAULT_ID_;
    if (component >= DPFLTR_COMPONENTS) return (NTSTATUS)0xC00000EF;
    uint32_t bits = level_bits(level);
    if (state) __atomic_fetch_or(&kd_mask[component], bits, __ATOMIC_RELAXED);
    else __atomic_fetch_and(&kd_mask[component], ~bits, __ATOMIC_RELAXED);
    return 0;
}
struct dbgprint_raise { const char *s; ULONG n; };
static void dbgprint_raise_call(void *p)
{
    dbgprint_raise *r = (dbgprint_raise *)p;
    ULONG_PTR args[2] = { (ULONG_PTR)r->n + 1, (ULONG_PTR)r->s };
    tt_RaiseException(0x40010006 /* DBG_PRINTEXCEPTION_C */, 0, 2, args);
}
static bool dbgprint_filter(const EXCEPTION_RECORD *rec, void *) { return rec->ExceptionCode == 0x40010006u; }
static __thread bool in_dbgprint;   /* fallback for TEB-less threads; TEB.SameTebFlags.InDbgPrint is authoritative */
static NTSTATUS dbg_vprint(const char *prefix, ULONG component, ULONG level, const char *fmt, const void *args)
{
    uint8_t *teb = tt_thread_has_teb() ? tt_teb() : nullptr;
    uint16_t *sf = teb ? (uint16_t *)(teb + TEB_SameTebFlags) : nullptr;
#if !TT_64
    uint16_t *sf64 = teb ? (uint16_t *)(tt_teb64_of(teb) + TEB64_SameTebFlags) : nullptr;
#endif
    if (sf ? (__atomic_load_n(sf, __ATOMIC_ACQUIRE) & TEB_STF_IN_DEBUG_PRINT) : in_dbgprint) return 0;
    uint8_t *peb = tt_current_peb();
    uint8_t bd = 0;
    bool debugger = peb && tt_peek_u8(peb + PEB_BeingDebugged, &bd) && bd;
    /* DbgPrint (component == ~0u) filters on DPFLTR_DEFAULT_ID / DPFLTR_INFO_LEVEL unless a debugger is attached;
     * DbgPrintEx/vDbgPrintEx raise DBG_PRINTEXCEPTION_C whenever the filter passes, even with BeingDebugged == 0. */
    bool pass = component == ~0u ? (debugger || tt_NtQueryDebugFilterState(DPFLTR_DEFAULT_ID_, 3) == 1)
                                 : (tt_NtQueryDebugFilterState(component, level) == 1);
    if (!tt_debug && !pass) return 0;   /* no reader: nothing formatted */
    size_t n = 0;
    if (!pass) {   /* TITANIA_DEBUG: Windows formats no filtered message, so neither does this log */
        std::string fs;
        if (fmt && tt_peek_guest_astr(fmt, fs)) tt_log("DbgPrintEx (filtered, %u/%u), not formatted: %s%s", component, level, fs.c_str(), !fs.empty() && fs.back() == '\n' ? "" : "\n");
        return 0;
    }
    /* Windows (vDbgPrintExWithPrefixInternal): 512 bytes; the prefix and _vsnprintf in a __try whose code is the
     * result; a cut message ends in '\n' at 511, 512 long; buf[512] keeps the length + 1 read in bounds */
    char buf[513];
    if (prefix) {
        while (n < 512) {
            size_t page_rem = 4096u - ((uintptr_t)(prefix + n) & 4095u);
            size_t chunk = 512u - n;
            if (chunk > page_rem) chunk = page_rem;
            if (!tt_peek_copy(buf + n, prefix + n, chunk)) return (NTSTATUS)0xC0000005;
            const void *z = memchr(buf + n, 0, chunk);
            if (z) { n = (size_t)((const char *)z - buf); break; }
            n += chunk;
        }
    }
    int r = fmt ? tt_dbg_vsnprintf(buf + n, 512 - n, fmt, args) : 0;
    if (r == -3) return (NTSTATUS)0xC0000005;
    if (r == -1) { buf[511] = '\n'; n = 512; }
    else if (r >= 0) n += (size_t)r;
    buf[n] = 0;
    dbgprint_raise dr = { buf, (ULONG)n };
    DWORD code;
    in_dbgprint = true;
    if (sf) __atomic_fetch_or(sf, (uint16_t)TEB_STF_IN_DEBUG_PRINT, __ATOMIC_RELEASE);
#if !TT_64
    if (sf64) __atomic_fetch_or(sf64, (uint16_t)TEB_STF_IN_DEBUG_PRINT, __ATOMIC_RELEASE);
#endif
    bool handled = tt_seh_guard(dbgprint_raise_call, &dr, dbgprint_filter, nullptr, &code);
    if (sf) __atomic_fetch_and(sf, (uint16_t)~TEB_STF_IN_DEBUG_PRINT, __ATOMIC_RELEASE);
#if !TT_64
    if (sf64) __atomic_fetch_and(sf64, (uint16_t)~TEB_STF_IN_DEBUG_PRINT, __ATOMIC_RELEASE);
#endif
    in_dbgprint = false;
    if (!handled && tt_debug) tt_log("DbgPrint: %s", buf);
    return 0;
}
static CDECL ULONG tt_DbgPrint(const char *fmt, ...)
{ tt_va_list ap; tt_va_start(ap, fmt); NTSTATUS r = dbg_vprint("", ~0u, 0, fmt, (const void *)ap); tt_va_end(ap); return (ULONG)r; }
static CDECL ULONG tt_DbgPrintEx(ULONG component, ULONG level, const char *fmt, ...)
{ tt_va_list ap; tt_va_start(ap, fmt); NTSTATUS r = dbg_vprint("", component, level, fmt, (const void *)ap); tt_va_end(ap); return (ULONG)r; }
static WINAPI ULONG tt_vDbgPrintEx(ULONG component, ULONG level, const char *fmt, void *args)
{ return (ULONG)dbg_vprint("", component, level, fmt, args); }
static WINAPI ULONG tt_vDbgPrintExWithPrefix(const char *prefix, ULONG component, ULONG level, const char *fmt, void *args)
{ return (ULONG)dbg_vprint(prefix, component, level, fmt, args); }
/* DbgPrompt: the prompt goes to the kernel debugger, which reads the answer from its console; without a
 * kernel debugger (always, here) nothing is read: 0 characters, the response buffer untouched */
static WINAPI ULONG tt_DbgPrompt(const char *prompt, char *response, ULONG max)
{
    (void)response; (void)max;
    if (prompt && tt_debug) tt_log("DbgPrompt: %s\n", prompt);
    return 0;
}

/* ------------------------------------------------------------------ file handles: final paths, reopening, valid data */
namespace {
constexpr DWORD ERROR_ACCESS_DENIED_ = 5, ERROR_NOT_ENOUGH_MEMORY_ = 8;
/* a data file's handle (not a pipe, socket or device) */
tt::Ref data_file(HANDLE h, DWORD *rights = nullptr)
{
    DWORD granted; tt::Ref o = tt_ref_rights(h, TT_OBJ_FILE, &granted);
    if (rights) *rights = granted;
    if (!o || o->u.file.fd < 0 || o->u.file.pipe || o->u.file.sock || o->u.file.hid || o->u.file.comm) return tt::Ref();
    return o;
}
/* the file's host path now (a rename since the open shows); empty without one */
std::string current_unix_path(tt_object *o)
{
    char p[48];
    snprintf(p, sizeof p, "/proc/self/fd/%d", o->u.file.fd);
    std::string unix_path, target;
    if (tt_readlink_str(p, target) && target[0] == '/') unix_path = std::move(target);
    else { tt::Malloc<char> fp(tt_file_path_dup(o)); if (fp) unix_path = fp.get(); }
    const char del[] = " (deleted)";   /* the kernel's mark for an unlinked file; a real name may end so too (bug) */
    struct stat st;
    if (unix_path.size() > sizeof del - 1 && !unix_path.compare(unix_path.size() - (sizeof del - 1), sizeof del - 1, del) &&
        !fstat(o->u.file.fd, &st) && st.st_nlink == 0) unix_path.resize(unix_path.size() - (sizeof del - 1));
    return unix_path;
}
/* the file's name now, as a Windows path ("C:\..."); empty without one */
std::string current_win_path(tt_object *o)
{
    std::string unix_path = current_unix_path(o);
    if (unix_path.empty()) return std::string();
    char *w = tt_unix_to_win(unix_path.c_str());
    std::string r = w ? w : "";
    free(w);
    return r;
}
}
/* GetFinalPathNameByHandle: the name the file has now; VOLUME_NAME_DOS (\\?\C:\...), _GUID (\\?\Volume{...}\...),
 * _NT (\Device\HarddiskVolumeN\..., as QueryDosDevice names the drives), _NONE (\...). FILE_NAME_OPENED gives the
 * same (no short names or links to resolve differently). A buffer that is too small is left alone and the size
 * with the terminator comes back (VOLUME_NAME_GUID also sets ERROR_NOT_ENOUGH_MEMORY, as Windows does).
 * Bug: the name at open time (stale after a rename) and the flags were ignored. */
static bool final_path(HANDLE h, DWORD flags, std::string *out)
{
    DWORD vol = flags & 7;
    if (vol != 0 && vol != 1 && vol != 2 && vol != 4) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
    tt::Ref o = data_file(h);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE_); return false; }
    std::string w = current_win_path(o.get());
    if (w.size() < 3 || w[1] != ':') {
        struct stat st;
        tt_set_last_error(!fstat(o->u.file.fd, &st) && S_ISFIFO(st.st_mode)
                              ? 161u /* ERROR_BAD_PATHNAME */ : ERROR_FILE_NOT_FOUND_);
        return false;
    }
    char d = (char)toupper((unsigned char)w[0]);
    std::string rest = w.substr(2);                         /* "\dir\file" */
    switch (vol) {
    case 0: *out = "\\\\?\\" + w; break;
    case 1: { std::string v = volume_name(d); if (v.empty()) { tt_set_last_error(ERROR_FILE_NOT_FOUND_); return false; } v.pop_back(); *out = v + rest; break; }
    case 2: *out = nt_volume(d) + rest; break;
    default: *out = rest; break;
    }
    return true;
}
static WINAPI DWORD tt_GetFinalPathNameByHandleW(HANDLE h, WCHAR *buf, DWORD n, DWORD flags)
{
    std::string p;
    if (!final_path(h, flags, &p)) return 0;
    WCHAR *w = tt_u2w(p.c_str(), -1);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY_); return 0; }
    DWORD l = (DWORD)tt_wcslen(w);
    if (l >= n || !buf) { free(w); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY_); return l + 1; }
    if (!tt_mem_writable(buf, ((size_t)l + 1) * sizeof(WCHAR)) ||
        !tt_poke_copy(buf, w, ((size_t)l + 1) * sizeof(WCHAR))) {
        free(w);
        tt_set_last_error(ERROR_NOACCESS_);
        return 0;
    }
    free(w);
    if ((flags & 7) <= 1) tt_set_last_error(0);
    return l;
}
static WINAPI DWORD tt_GetFinalPathNameByHandleA(HANDLE h, char *buf, DWORD n, DWORD flags)
{
    std::string p;
    if (!final_path(h, flags, &p)) return 0;
    WCHAR *w = tt_u2w(p.c_str(), -1);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY_); return 0; }
    typedef int (WINAPI *w2m_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    w2m_t w2m = K32M_API("kernel32", "WideCharToMultiByte", w2m_t);
    int need = w2m(0 /* CP_ACP */, 0, w, -1, nullptr, 0, nullptr, nullptr);   /* with the terminator */
    if (need <= 0) { free(w); return 0; }
    if ((DWORD)need > n || !buf) { free(w); tt_set_last_error(0); return (DWORD)need - 1; }
    if (!tt_mem_writable(buf, (size_t)need)) { free(w); tt_set_last_error(ERROR_NOACCESS_); return 0; }
    char *tmp = (char *)malloc((size_t)need);
    if (!tmp) { free(w); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY_); return 0; }
    int got = w2m(0, 0, w, -1, tmp, need, nullptr, nullptr);
    free(w);
    if (got <= 0) { free(tmp); return 0; }
    bool ok = tt_poke_copy(buf, tmp, (size_t)got);
    free(tmp);
    if (!ok) { tt_set_last_error(ERROR_NOACCESS_); return 0; }
    if ((flags & 7) <= 1) tt_set_last_error(0);
    return (DWORD)need - 1;
}
/* ReOpenFile: a new open of the file a handle refers to (a rename since does not matter), with its own access,
 * share mode and flags, checked against the other opens like CreateFile. FILE_ATTRIBUTE_* bits are
 * ERROR_INVALID_PARAMETER, a directory ERROR_ACCESS_DENIED (it opens non-directories only, as Windows). */
#include "util/wow64_redir.h"
extern DWORD tt_share_open(tt_object *o, DWORD access, DWORD share, bool delete_on_close);
extern "C" void tt_file_set_mode_extra(tt_object *o, DWORD extra);   /* file.cpp */
static WINAPI HANDLE tt_ReOpenFile(HANDLE h, DWORD acc, DWORD share, DWORD flags)
{
    if (flags & 0x7FFFF) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return INVALID_HANDLE_VALUE; }
    if (tt::Ref po = tt::handle(h, TT_OBJ_FILE); po && po->u.file.pipe) {
        extern std::string tt_pipe_get_name(const tt_object *o);
        std::string pn = tt_pipe_get_name(po.get());
        if (pn.empty()) { tt_set_last_error(ERROR_INVALID_HANDLE_); return INVALID_HANDLE_VALUE; }
        std::string full = "\\\\.\\pipe\\" + pn;
        typedef HANDLE (WINAPI *cfa_t)(const char *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
        cfa_t pCFA = K32M_API("kernel32", "CreateFileA", cfa_t);
        return pCFA ? pCFA(full.c_str(), acc, share, NULL, 3 /* OPEN_EXISTING */, flags, NULL) : INVALID_HANDLE_VALUE;
    }
    tt::Ref o = data_file(h);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE_); return INVALID_HANDLE_VALUE; }
    if (o->u.file.link == TT_FILE_LINK) {
        if (!(flags & 0x00200000u /* FILE_FLAG_OPEN_REPARSE_POINT */)) {
            tt_set_last_error(4392 /* ERROR_INVALID_REPARSE_DATA */);
            return INVALID_HANDLE_VALUE;
        }
        tt::Malloc<char> up(tt_file_path_dup(o.get()));
        char *wp = up ? tt_unix_to_win(up) : nullptr;
        if (!wp) { tt_set_last_error(ERROR_INVALID_HANDLE_); return INVALID_HANDLE_VALUE; }
        typedef HANDLE (WINAPI *cfw_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
        cfw_t pCFW = K32M_API("kernel32", "CreateFileW", cfw_t);
        tt::U16 w(wp);
        free(wp);
        tt::Wow64NoRedir nr;   /* NH-53: up is already the resolved link path; do not re-apply WOW64 redirection */
        return pCFW ? pCFW(w.c_str(), acc, share, NULL, 3 /* OPEN_EXISTING */, flags | 0x02000000u /* FILE_FLAG_BACKUP_SEMANTICS */, NULL) : INVALID_HANDLE_VALUE;
    }
    if (o->u.file.is_dir) { tt_set_last_error(ERROR_ACCESS_DENIED_); return INVALID_HANDLE_VALUE; }
    if ((acc & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */)) {
        tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */);
        return INVALID_HANDLE_VALUE;
    }
    bool del = flags & 0x04000000 /* FILE_FLAG_DELETE_ON_CLOSE */;
    DWORD rights = (tt_file_access(acc) & ~0x100000u) | (acc & 0x01000000u);
    if (acc & 0x02000000 /* MAXIMUM_ALLOWED */) rights |= 0x1F01FF;
    if (del) rights |= 0x10000 /* DELETE */;
    DWORD h_granted = rights | 0x00800000u;
    {
        DWORD check_acc = acc | (del ? 0x00010000u : 0u);
        if (check_acc) {
            extern DWORD tt_file_fd_xattr_access_check(int fd, const char *upath, bool is_dir, DWORD desired, DWORD *granted_out);
            tt::Malloc<char> up(tt_file_path_dup(o.get()));
            DWORD sd_g = 0;
            if (DWORD se = tt_file_fd_xattr_access_check(o->u.file.fd, up.get(), false, check_acc, &sd_g)) {
                tt_set_last_error(se);
                return INVALID_HANDLE_VALUE;
            }
            if ((acc & 0x02000000u /* MAXIMUM_ALLOWED */) && sd_g) {
                rights = (sd_g & ~0x100000u) | (acc & 0x01000000u);
                h_granted = sd_g | (acc & 0x01000000u) | 0x00800000u;
            }
        }
    }
    bool rd = rights & 0x21 /* FILE_READ_DATA | FILE_EXECUTE */, wr = rights & 6 /* FILE_WRITE_DATA | FILE_APPEND_DATA */;
    char p[48]; snprintf(p, sizeof p, "/proc/self/fd/%d", o->u.file.fd);
    bool append = (rights & 6) == 4;   /* FILE_APPEND_DATA only: O_APPEND, as CreateFile (a new open: not inherited from the source fd) */
    struct stat os;
    bool is_reg = !fstat(o->u.file.fd, &os) && S_ISREG(os.st_mode);
    int of = O_CLOEXEC | O_NOCTTY | (rd && wr ? O_RDWR : wr ? O_WRONLY : O_RDONLY) | (append ? O_APPEND : 0);
    if ((flags & 0x80000000u /* FILE_FLAG_WRITE_THROUGH */) && is_reg) of |= O_DSYNC;
    int fd;
    do { fd = open(p, of); } while (fd < 0 && errno == EINTR);
    bool dsync_fallback = false;
    if (__builtin_expect(fd < 0 && errno == EINVAL && (of & O_DSYNC), 0)) {
        do { fd = open(p, of & ~O_DSYNC); } while (fd < 0 && errno == EINTR);
        dsync_fallback = fd >= 0;
    }
    if (fd < 0 && errno == EACCES && !rd && !wr)
        do { fd = open(p, O_CLOEXEC | O_PATH); } while (fd < 0 && errno == EINTR);   /* attributes only */
    if (fd < 0) { tt_set_last_error(tt_errno_to_win(errno)); return INVALID_HANDLE_VALUE; }
    tt_object *n = tt_object_new(TT_OBJ_FILE);
    if (!n) { close(fd); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY_); return INVALID_HANDLE_VALUE; }
    n->u.file.fd = fd;
    n->u.file.path = tt_file_path_dup(o.get());
    n->u.file.access = rights;
    n->u.file.link = o->u.file.link;   /* a delete through the new handle removes the link too, never its target */
    if (DWORD e = tt_share_open(n, rights, share, del)) { tt_object_release(n); tt_set_last_error(e); return INVALID_HANDLE_VALUE; }
    n->u.file.delete_on_close = del;
    n->u.file.overlapped = (flags & 0x40000000 /* FILE_FLAG_OVERLAPPED */) != 0;
    n->u.file.unbuffered = (flags & 0x20000000 /* FILE_FLAG_NO_BUFFERING */) && is_reg;
    n->u.file.append = append;
    extern void tt_file_note_open_flags(tt_object *o, DWORD flags);   /* file.cpp */
    tt_file_note_open_flags(n, flags);
    if (dsync_fallback) tt_file_set_mode_extra(n, 0x02u /* FILE_WRITE_THROUGH */);
    HANDLE nh = tt_handle_alloc_access(n, h_granted);
    if (!nh) { n->u.file.delete_on_close = false; tt_object_release(n); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY_); return INVALID_HANDLE_VALUE; }   /* handle table full (the file stays) */
    extern bool tt_tx_stage_gone(tt_object *o, const char *path, uint8_t how, bool gone);
    if (del) tt_tx_stage_gone(o.get(), nullptr, 1, true);
    tt_set_last_error(0);
    return nh;
}
/* SetFileValidData: needs SeManageVolumePrivilege enabled (ERROR_PRIVILEGE_NOT_HELD) and write access. Linux
 * files have no valid data length apart from their size (unwritten parts read as zeros), so any length up to the
 * size succeeds without changing anything: preallocating with SetEndOfFile and then raising the valid length as
 * the writes go works as on Windows (bug: only the size itself was accepted). Beyond the end (Windows does not
 * extend the file) and 0 or below are ERROR_INVALID_PARAMETER. */
namespace {
struct vdl_key {
    dev_t dev; ino_t ino;
    bool operator==(const vdl_key &o) const { return dev == o.dev && ino == o.ino; }
};
struct vdl_hash {
    size_t operator()(const vdl_key &k) const { return std::hash<uint64_t>{}((uint64_t)k.dev * 1315423911ull ^ (uint64_t)k.ino); }
};
pthread_mutex_t vdl_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<vdl_key, int64_t, vdl_hash> *vdl_map;
std::atomic<size_t> vdl_count{0};
}
bool tt_vdl_any(void) { return vdl_count.load(std::memory_order_acquire) != 0; }
void tt_vdl_forget(dev_t dev, ino_t ino)
{
    if (vdl_count.load(std::memory_order_acquire) == 0) return;
    tt::SysvScopedLock l(vdl_lock);
    if (!vdl_map) return;
    vdl_map->erase(vdl_key{ dev, ino });
    vdl_count.store(vdl_map->size(), std::memory_order_release);
}
void tt_vdl_note_eof(dev_t dev, ino_t ino, LONGLONG prev_size, LONGLONG new_size)
{
    if (new_size <= prev_size && vdl_count.load(std::memory_order_acquire) == 0) return;
    tt::SysvScopedLock l(vdl_lock);
    if (!vdl_map && new_size <= prev_size) return;
    if (!vdl_map) vdl_map = new (std::nothrow) std::unordered_map<vdl_key, int64_t, vdl_hash>();
    if (!vdl_map) return;
    vdl_key k{ dev, ino };
    auto it = vdl_map->find(k);
    if (new_size > prev_size) {
        if (it == vdl_map->end()) {
            if (!tt::try_hash_insert_probe(*vdl_map)) return;
            vdl_map->emplace(k, prev_size);
        } else if (prev_size < it->second) {
            it->second = prev_size;
        }
    } else if (it != vdl_map->end()) {
        if (new_size <= 0) vdl_map->erase(it);
        else if (new_size < it->second) it->second = new_size;
    }
    vdl_count.store(vdl_map->size(), std::memory_order_release);
}
static WINAPI BOOL tt_SetFileValidData(HANDLE h, LONGLONG len)
{
    DWORD a; tt::Ref o = data_file(h, &a);
    if (!o || o->u.file.is_dir) { tt_set_last_error(ERROR_INVALID_HANDLE_); return FALSE; }
    if (!a) a = o->u.file.access;
    if (a && !(a & 2 /* FILE_WRITE_DATA */)) { tt_set_last_error(ERROR_ACCESS_DENIED_); return FALSE; }
    if (!tt_privilege_enabled(28 /* SeManageVolumePrivilege */)) { tt_set_last_error(ERROR_PRIVILEGE_NOT_HELD_); return FALSE; }
    struct stat st;
    if (fstat(o->u.file.fd, &st)) { tt_set_last_error(tt_errno_to_win(errno)); return FALSE; }
    if (len <= 0 || len > (LONGLONG)st.st_size) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    if (vdl_count.load(std::memory_order_acquire) == 0) {
        if (len < (LONGLONG)st.st_size) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        return TRUE;
    }
    tt::SysvScopedLock l(vdl_lock);
    vdl_key k{ st.st_dev, st.st_ino };
    if (!vdl_map) {
        if (len < (LONGLONG)st.st_size) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        return TRUE;
    }
    auto it = vdl_map->find(k);
    LONGLONG cur_vdl = (it != vdl_map->end()) ? it->second : (LONGLONG)st.st_size;
    if (len < cur_vdl) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    if (len == (LONGLONG)st.st_size) {
        if (it != vdl_map->end()) vdl_map->erase(it);
    } else if (it != vdl_map->end()) {
        it->second = len;
    } else {
        if (!tt::try_hash_insert_probe(*vdl_map)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY_); return FALSE; }
        vdl_map->emplace(k, len);
    }
    vdl_count.store(vdl_map->size(), std::memory_order_release);
    return TRUE;
}
/* ------------------------------------------------------------------ files by id, hard-link names */
DWORD tt_path_error(const char *unix_path, int e);   /* file_path.cpp */
HANDLE tt_file_open_unix_id(const char *up, dev_t dev, ino_t ino, DWORD acc, DWORD share, const void *sa, DWORD flags);   /* file.cpp */
namespace {
constexpr DWORD ERROR_HANDLE_EOF_ = 38;
/* absolute host path (prepending getcwd if relative) */
std::string abs_unix_path(const char *p)
{
    if (!p || !*p) return "";
    if (p[0] == '/') return p;
    std::string r;
    if (!tt_getcwd_str(r)) return p;
    if (!r.empty() && r.back() != '/') r += '/';
    r += p;
    return r;
}
/* parent directory of a host path ("/" for "/x" and "/") */
std::string parent_dir(const std::string &p)
{
    size_t sl = p.rfind('/');
    if (sl == std::string::npos || sl == 0) return "/";
    return p.substr(0, sl);
}
/* real Linux mount point of path's mount: walk up parent directories while st_dev and stx_mnt_id match
 * (bind mounts such as bwrap/containers share st_dev with their parent while having a distinct stx_mnt_id). */
bool path_mnt_id(const char *path, uint64_t *mnt_out)
{
#ifdef STATX_MNT_ID
    struct statx sx = {};
    if (statx(AT_FDCWD, path, AT_STATX_DONT_SYNC, STATX_MNT_ID, &sx) == 0 && (sx.stx_mask & STATX_MNT_ID)) {
        *mnt_out = sx.stx_mnt_id;
        return true;
    }
#else
    (void)path; (void)mnt_out;
#endif
    return false;
}
std::string mount_root(const std::string &path, dev_t dev)
{
    std::string cur = path;
    while (cur.size() > 1 && cur.back() == '/') cur.pop_back();
    uint64_t mnt = 0;
    bool have_mnt = path_mnt_id(cur.c_str(), &mnt);
    while (cur.size() > 1) {
        std::string par = parent_dir(cur);
        struct stat st;
        if (stat(par.c_str(), &st) || st.st_dev != dev) return cur;
        if (have_mnt) {
            uint64_t pmnt = 0;
            if (path_mnt_id(par.c_str(), &pmnt) && pmnt != mnt) return cur;
        }
        cur = std::move(par);
    }
    return cur;
}
/* upper search boundary for a host path on dev: its drive root for non-Z: drives when on the same
 * filesystem, else the real Linux mount point of dev (never blindly "/" on depth >= 2 mounts). */
std::string volume_root(const char *unix_path, dev_t dev)
{
    char *w = tt_unix_to_win(unix_path);
    std::string r;
    if (w && w[0] && w[1] == ':' && (w[0] | 0x20) != 'z') {
        char d[4] = { w[0], ':', '\\', 0 };
        if (char *u = tt_win_to_unix(d)) {
            struct stat st;
            if (!stat(u, &st) && st.st_dev == dev) r = u;
            free(u);
        }
    }
    free(w);
    return r.empty() ? mount_root(unix_path, dev) : r;
}
/* Search upward parent-by-parent from start_dir to limit_root on filesystem `dev` for entries with
 * inode `ino` (at most `max`). Each wave does a bounded breadth-first walk skipping directories already
 * visited (by st_ino, preventing re-walks across upward waves and bind-mount loops). Never descends
 * into host "/" when ascending from a subdirectory (only checks "/" itself). */
void find_inode(const std::string &start_dir, const std::string &limit_root, dev_t dev, ino_t ino, size_t max, std::vector<std::string> *out)
{
    struct stat lst;
    bool have_limit = !limit_root.empty() && !stat(limit_root.c_str(), &lst) && lst.st_dev == dev;
    ino_t limit_ino = have_limit ? lst.st_ino : 0;

    std::unordered_set<uint64_t> visited;
    std::string cur = start_dir;
    while (cur.size() > 1 && cur.back() == '/') cur.pop_back();
    bool started_at_root = (cur == "/");

    while (out->size() < max) {
        if (cur == "/" && !started_at_root) {
            struct stat rst;
            if (!stat("/", &rst) && rst.st_dev == dev && rst.st_ino == ino) out->push_back("/");
            break;
        }
        std::vector<std::pair<std::string, bool>> q;
        size_t qi = 0;
        {
            std::string cur_copy;
            if (!tt::try_str_reserve(cur_copy, cur.size()) || !tt::try_vec_grow(q, 1)) return;
            cur_copy.assign(cur);
            q.emplace_back(std::move(cur_copy), true);
        }
        ino_t wave_root_ino = 0;
        bool wave_root_ok = false;

        while (qi < q.size() && out->size() < max) {
            std::string d = std::move(q[qi].first);
            bool is_root = q[qi].second;
            qi++;
            if (qi >= 256 && qi * 2 >= q.size()) {
                q.erase(q.begin(), q.begin() + (ptrdiff_t)qi);
                qi = 0;
            }

            /* Allow symlinked roots at depth 0 (e.g. dosdevices/d:); never follow symlinks below. */
            int fd;
            do { fd = open(d.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | (is_root ? 0 : O_NOFOLLOW)); } while (fd < 0 && errno == EINTR);
            if (fd < 0) continue;
            struct stat dst;
            if (fstat(fd, &dst) || dst.st_dev != dev) { close(fd); continue; }
            if (is_root) { wave_root_ino = dst.st_ino; wave_root_ok = true; }
            if (visited.count((uint64_t)dst.st_ino)) { close(fd); continue; }
            if (!tt::try_hash_insert_probe(visited)) { close(fd); return; }
            visited.insert((uint64_t)dst.st_ino);
            if (dst.st_ino == ino) {
                out->push_back(d);
                if (out->size() >= max) { close(fd); break; }
            }
            DIR *dir = fdopendir(fd);
            if (!dir) { close(fd); continue; }
            std::string prefix = d;
            if (prefix.back() != '/') prefix += '/';
            while (struct dirent *de = readdir(dir)) {
                if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
                if (de->d_type == DT_FIFO || de->d_type == DT_SOCK || de->d_type == DT_CHR || de->d_type == DT_BLK) continue;
                bool maybe_match = (!de->d_ino || de->d_ino == ino);
                bool maybe_dir = (de->d_type == DT_DIR || de->d_type == DT_UNKNOWN);
                if (!maybe_match && !maybe_dir) continue;
                if (!maybe_match && de->d_type == DT_DIR && de->d_ino && visited.count((uint64_t)de->d_ino)) continue;
                struct stat st;
                if (fstatat(fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) || st.st_dev != dev) continue;   /* (another mount) */
                if (st.st_ino == ino) {
                    size_t dn = strlen(de->d_name), pn = 0;
                    std::string full;
                    if (!__builtin_add_overflow(prefix.size(), dn, &pn) && tt::try_str_reserve(full, pn) && tt::try_vec_grow(*out, out->size() + 1)) {
                        full.assign(prefix);
                        full.append(de->d_name, dn);
                        out->push_back(std::move(full));
                    }
                    if (out->size() >= max) break;
                }
                if (S_ISDIR(st.st_mode) && !visited.count((uint64_t)st.st_ino)) {
                    size_t dn = strlen(de->d_name), pn = 0;
                    std::string sub;
                    if (!__builtin_add_overflow(prefix.size(), dn, &pn) && tt::try_str_reserve(sub, pn) && tt::try_vec_grow(q, q.size() + 1)) {
                        sub.assign(prefix);
                        sub.append(de->d_name, dn);
                        q.emplace_back(std::move(sub), false);
                    }
                }
            }
            closedir(dir);
        }

        if (have_limit && !wave_root_ok) {
            struct stat cst;
            if (!stat(cur.c_str(), &cst) && cst.st_dev == dev) { wave_root_ino = cst.st_ino; wave_root_ok = true; }
        }
        if (out->size() >= max || cur == "/" || (have_limit && (cur == limit_root || (wave_root_ok && wave_root_ino == limit_ino)))) break;
        std::string par = parent_dir(cur);
        struct stat pst;
        if (par == cur || stat(par.c_str(), &pst) || pst.st_dev != dev) break;
        cur = std::move(par);
    }
}
}
/* OpenFileById: the file of a FILE_ID_DESCRIPTOR on the volume of hVolumeHint (any open file, directory, or
 * volume handle "\\.\C:" there), opened as CreateFile opens it (OPEN_EXISTING; access, share mode, inheritance
 * and flags alike: a directory needs FILE_FLAG_BACKUP_SEMANTICS, else ERROR_ACCESS_DENIED). FileIdType and
 * ExtendedFileIdType take the ids GetFileInformationByHandle(Ex) report (the inode; the upper half of a 128-bit
 * id is 0). An id no file has is ERROR_INVALID_PARAMETER, as NTFS answers for a file record not in use; host
 * files have no object ids (ObjectIdType: ERROR_FILE_NOT_FOUND). A bad descriptor or type is
 * ERROR_INVALID_PARAMETER, a hint that is no file/volume handle ERROR_INVALID_HANDLE. Searches upward from the
 * hint's directory to its drive/mount root, then opens the verified host path directly. */
static WINAPI HANDLE tt_OpenFileById(HANDLE hint, const void *id, DWORD acc, DWORD share, void *sa, DWORD flags)
{
    if (!id) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return INVALID_HANDLE_VALUE; }
    if (!tt_mem_readable(id, 4)) { tt_set_last_error(ERROR_NOACCESS_); return INVALID_HANDLE_VALUE; }
    DWORD sz = 0, type = 0; ULONGLONG lo = 0, hi = 0;   /* FILE_ID_DESCRIPTOR { DWORD dwSize; FILE_ID_TYPE Type; union at 8 } (24 B on x64 & i386; unaligned: memcpy) */
    memcpy(&sz, id, 4);
    if (sz < 24) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return INVALID_HANDLE_VALUE; }
    if (!tt_mem_readable(id, 24)) { tt_set_last_error(ERROR_NOACCESS_); return INVALID_HANDLE_VALUE; }
    memcpy(&type, (const BYTE *)id + 4, 4); memcpy(&lo, (const BYTE *)id + 8, 8); memcpy(&hi, (const BYTE *)id + 16, 8);
    if (type > 2 /* ExtendedFileIdType */) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return INVALID_HANDLE_VALUE; }
    tt::Ref o = tt::handle(hint, TT_OBJ_FILE);
    struct stat hs;
    std::string hp, fixed_root;
    if (!o || o->u.file.pipe || o->u.file.sock || o->u.file.hid || o->u.file.comm) {
        tt_set_last_error(ERROR_INVALID_HANDLE_); return INVALID_HANDLE_VALUE;
    }
    if (o->u.file.fd < 0) {
        /* volume handle ("\\.\C:", "\\?\Volume{...}" from diskdev.cpp: disk is 'A'..'Z'; >= 0x100 is a physical disk) */
        if (o->u.file.disk == 0 || o->u.file.disk >= 0x100) {
            tt_set_last_error(ERROR_INVALID_HANDLE_); return INVALID_HANDLE_VALUE;
        }
        char d[4] = { (char)o->u.file.disk, ':', '\\', 0 };
        char *ru = tt_win_to_unix(d);
        if (!ru || stat(ru, &hs) || !S_ISDIR(hs.st_mode)) {
            free(ru); tt_set_last_error(ERROR_INVALID_HANDLE_); return INVALID_HANDLE_VALUE;
        }
        hp = ru;
        fixed_root = ru;
        free(ru);
    } else {
        if (fstat(o->u.file.fd, &hs) || (!S_ISREG(hs.st_mode) && !S_ISDIR(hs.st_mode) && !S_ISLNK(hs.st_mode))) {
            tt_set_last_error(ERROR_INVALID_HANDLE_); return INVALID_HANDLE_VALUE;
        }
        hp = abs_unix_path(current_unix_path(o.get()).c_str());
    }
    if (type == 1 /* ObjectIdType */) { tt_set_last_error(ERROR_FILE_NOT_FOUND_); return INVALID_HANDLE_VALUE; }
    if ((type == 2 && hi) || !lo || (ino_t)lo != lo) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return INVALID_HANDLE_VALUE; }
    std::vector<std::string> found;
    if (hs.st_ino == (ino_t)lo && hs.st_nlink > 0 && !hp.empty()) {
        struct stat ps;
        if (!lstat(hp.c_str(), &ps) &&
            ((ps.st_dev == hs.st_dev && ps.st_ino == hs.st_ino) ||
             (S_ISLNK(ps.st_mode) && !stat(hp.c_str(), &ps) && ps.st_dev == hs.st_dev && ps.st_ino == hs.st_ino)))
            found.push_back(hp);
    }
    if (found.empty() && !hp.empty()) {
        std::string start_dir = S_ISDIR(hs.st_mode) ? hp : parent_dir(hp);
        std::string limit = fixed_root.empty() ? volume_root(start_dir.c_str(), hs.st_dev) : fixed_root;
        find_inode(start_dir, limit, hs.st_dev, (ino_t)lo, 1, &found);
    }
    if (found.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return INVALID_HANDLE_VALUE; }
    return tt_file_open_unix_id(found[0].c_str(), hs.st_dev, (ino_t)lo, acc, share, sa, flags);
}
/* FindFirstFileNameW / FindNextFileNameW: the names (hard links) of a file on its volume, without the drive
 * ("\dir\file"). A buffer too small (in characters, with the terminator) is ERROR_MORE_DATA with the size needed,
 * and the name stays for the next call; *len is the size used on success. Flags other than 0 are
 * ERROR_INVALID_PARAMETER; after the last name ERROR_HANDLE_EOF. The handle is a find handle (FindClose) whose
 * pattern holds the names still to come, each NUL-terminated, an empty one last (no directory: dirpath NULL).
 * Bug: ERROR_NOT_SUPPORTED. */
namespace {
bool take_link_name(char *list, DWORD *len, WCHAR *name)
{
    if (!tt_mem_writable(len, sizeof *len)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
    DWORD avail = 0;
    memcpy(&avail, len, sizeof avail);
    WCHAR *w = tt_u2w(list, -1);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY_); return false; }
    DWORD need = (DWORD)tt_wcslen(w) + 1;
    if (avail < need || !name) { free(w); memcpy(len, &need, sizeof need); tt_set_last_error(ERROR_MORE_DATA_); return false; }
    if (!tt_mem_writable(name, (size_t)need * sizeof(WCHAR))) { free(w); tt_set_last_error(ERROR_NOACCESS_); return false; }
    memcpy(name, w, (size_t)need * sizeof(WCHAR));
    free(w);
    memcpy(len, &need, sizeof need);
    size_t l = strlen(list) + 1, rest = l;
    while (list[rest]) rest += strlen(list + rest) + 1;
    memmove(list, list + l, rest + 1 - l);
    return true;
}
}
static WINAPI HANDLE tt_FindFirstFileNameW(const WCHAR *f, DWORD flags, DWORD *len, WCHAR *name)
{
    if (!f) { tt_set_last_error(ERROR_PATH_NOT_FOUND_); return INVALID_HANDLE_VALUE; }
    if (flags || !len) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return INVALID_HANDLE_VALUE; }
    std::u16string fstr;
    bool oom = false;
    if (!tt_peek_guest_wstr(f, fstr, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY_ : ERROR_NOACCESS_); return INVALID_HANDLE_VALUE;
    }
    if (!tt_mem_writable(len, sizeof *len)) { tt_set_last_error(ERROR_NOACCESS_); return INVALID_HANDLE_VALUE; }
    if (fstr.empty()) { tt_set_last_error(ERROR_PATH_NOT_FOUND_); return INVALID_HANDLE_VALUE; }
    tt::U8 fu((const WCHAR *)fstr.c_str());
    char *u = fu.c_str() ? tt_win_to_unix(fu.c_str()) : nullptr;
    struct stat st;
    if (u && tt_is_stream(u) && !stat(u, &st)) { char *sl = strrchr(u, '/'); *strchr(sl ? sl : u, ':') = 0; }   /* the names are those of the file, a stream has none (bug: "\\dir\\old:x") */
    if (!u || stat(u, &st)) { DWORD e = u ? tt_path_error(u, errno) : ERROR_NOT_ENOUGH_MEMORY_; free(u); tt_set_last_error(e); return INVALID_HANDLE_VALUE; }
    std::vector<std::string> paths;
    if (!S_ISDIR(st.st_mode) && st.st_nlink > 1) {   /* (a directory's link count counts its subdirectories) */
        std::string search_path = abs_unix_path(u);
        struct stat lst;
        if ((!lstat(search_path.c_str(), &lst) && S_ISLNK(lst.st_mode)) || search_path.find("/.") != std::string::npos) {
            tt::Malloc<char> real(realpath(search_path.c_str(), nullptr));
            if (real) search_path = real.get();
        }
        std::string start_dir = parent_dir(search_path);
        std::string limit = volume_root(start_dir.c_str(), st.st_dev);
        find_inode(start_dir, limit, st.st_dev, st.st_ino, st.st_nlink, &paths);
        paths.erase(std::remove_if(paths.begin(), paths.end(), [](const std::string &p) { return tt_is_stream(p.c_str()); }), paths.end());
    }
    if (paths.empty()) paths.push_back(u);
    free(u);
    std::string list;
    for (const std::string &p : paths) {
        char *w = tt_unix_to_win(p.c_str());
        if (w && w[0] && w[1] == ':') { list.append(w[2] ? w + 2 : "\\"); list += '\0'; }
        free(w);
    }
    if (list.empty()) { tt_set_last_error(ERROR_FILE_NOT_FOUND_); return INVALID_HANDLE_VALUE; }   /* not on a drive */
    char *l = (char *)malloc(list.size() + 1);
    if (!l) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY_); return INVALID_HANDLE_VALUE; }
    memcpy(l, list.data(), list.size()); l[list.size()] = 0;
    if (!take_link_name(l, len, name)) { free(l); return INVALID_HANDLE_VALUE; }
    tt_object *o = tt_object_new(TT_OBJ_FIND);
    if (!o) { free(l); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY_); return INVALID_HANDLE_VALUE; }
    o->u.find.pattern = l;
    HANDLE h = tt_handle_alloc(o);
    if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY_); return INVALID_HANDLE_VALUE; }
    return h;
}
static WINAPI BOOL tt_FindNextFileNameW(HANDLE h, DWORD *len, WCHAR *name)
{
    tt::Ref o = tt::handle(h, TT_OBJ_FIND);
    if (!o || o->u.find.dirpath || !o->u.find.pattern) { tt_set_last_error(ERROR_INVALID_HANDLE_); return FALSE; }
    if (!len) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    if (!tt_mem_writable(len, sizeof *len)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    DWORD avail = 0;
    if (!tt_peek_copy(&avail, len, sizeof avail)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }

    std::string cur;
    tt_obj_lock(o.get());
    if (o->u.find.pattern[0]) cur.assign(o->u.find.pattern);
    tt_obj_unlock(o.get());
    if (cur.empty()) { tt_set_last_error(ERROR_HANDLE_EOF_); return FALSE; }

    WCHAR *w = tt_u2w(cur.c_str(), -1);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY_); return FALSE; }
    DWORD need = (DWORD)tt_wcslen(w) + 1;
    if (avail < need || !name) {
        free(w);
        if (!tt_poke_copy(len, &need, sizeof need)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        tt_set_last_error(ERROR_MORE_DATA_);
        return FALSE;
    }
    if (!tt_mem_writable(name, (size_t)need * sizeof(WCHAR)) ||
        !tt_poke_copy(name, w, (size_t)need * sizeof(WCHAR)) ||
        !tt_poke_copy(len, &need, sizeof need)) {
        free(w);
        tt_set_last_error(ERROR_NOACCESS_);
        return FALSE;
    }
    free(w);

    tt_obj_lock(o.get());
    char *list = o->u.find.pattern;
    if (list && !strcmp(list, cur.c_str())) {
        size_t l = strlen(list) + 1, rest = l;
        while (list[rest]) rest += strlen(list + rest) + 1;
        memmove(list, list + l, rest + 1 - l);
    }
    tt_obj_unlock(o.get());
    return TRUE;
}
/* WinExec: CreateProcess with the show command; 33 on success, else the error (below 32), as Windows */
static WINAPI UINT tt_WinExec(const char *cmd, UINT show)
{
    if (!cmd) return ERROR_FILE_NOT_FOUND_;                 /* (Windows faults) */
    struct SI { DWORD cb; char *res, *desk, *title; DWORD x, y, w, h, cx, cy, fill, flags; WORD show, res2; BYTE *res3; HANDLE in, out, err; } si = {};
    struct PI { HANDLE proc, thread; DWORD pid, tid; } pi = {};
    si.cb = sizeof si; si.flags = 1 /* STARTF_USESHOWWINDOW */; si.show = (WORD)show;
    std::string line = cmd;                                 /* CreateProcess may write to it */
    typedef BOOL (WINAPI *cp_t)(const char *, char *, void *, void *, BOOL, DWORD, void *, const char *, SI *, PI *);
    if (!K32M_API("kernel32", "CreateProcessA", cp_t)(nullptr, &line[0], nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        DWORD e = tt_get_last_error();
        return e && e < 32 ? e : 11 /* ERROR_BAD_FORMAT */;
    }
    typedef DWORD (WINAPI *wfii_t)(HANDLE, DWORD);
    K32M_API("user32", "WaitForInputIdle", wfii_t)(pi.proc, 30000);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    ch_t ch = K32M_API("kernel32", "CloseHandle", ch_t);
    ch(pi.thread); ch(pi.proc);
    return 33;
}
/* ------------------------------------------------------------------ console control handlers */
/* SetConsoleCtrlHandler keeps a list of handlers called last-added first, ending with the default one
 * (ExitProcess(STATUS_CONTROL_C_EXIT)). Ctrl+C in the terminal (SIGINT) is CTRL_C_EVENT, Ctrl+\ (SIGQUIT)
 * CTRL_BREAK_EVENT. As on Windows each event runs the handlers on a new thread. The signal handler only
 * writes the event to a pipe (non-blocking: a full pipe drops the event); a service thread (started with
 * the first SetConsoleCtrlHandler call; a CreateThread thread, so the program sees it like any other)
 * starts the handler threads. Before that, a signal has its Linux default effect, which ends the process
 * as the default handler would (the parent sees STATUS_CONTROL_C_EXIT).
 * The default handler runs the normal exit (DLL_PROCESS_DETACH etc.) and then ends the process by SIGINT
 * (default action): a Titania parent sees STATUS_CONTROL_C_EXIT, a host shell a SIGINT death, as before any
 * handler was registered (bug: a plain exit with status 0x3A, so bash loops ran on). A second Ctrl+C/Ctrl+\
 * from the terminal or kill(1) while an earlier one is still being handled ends the process at once
 * (a hung handler or loader lock cannot make it unkillable); events from GenerateConsoleCtrlEvent never
 * escalate. A process without a console (a GUI program, FreeConsole) has no console events: a host SIGINT/SIGQUIT
 * ends it as the default handler does, its handlers do not run.
 * SIGHUP (the terminal was closed) and SIGTERM are CTRL_CLOSE_EVENT for a console program with a handler, which can save
 * (bug: it ended at once). However the handler returns the process ends, by the same signal, 5 s after it at the latest:
 * a timer sends the signal again. */
extern int tt_has_console;         /* kernel32.cpp */
extern "C" bool tt_debug_signal_dump(int sig);   /* process.cpp */
namespace {
pthread_mutex_t ctrl_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<BOOL (WINAPI *)(DWORD)> ctrl_handlers;
int ctrl_ignore_c;             /* SetConsoleCtrlHandler(NULL, TRUE); read by the signal handler */
int ctrl_pipe[2] = { -1, -1 };
int ctrl_ready;                /* the service thread runs: signals go to the pipe */
int ctrl_any;                  /* there is a handler of the program: read by the signal handlers */
int ctrl_closing;              /* CTRL_CLOSE_EVENT: its signal */
int ctrl_pending;              /* host signals written to the pipe whose handlers have not finished */
enum { CTRL_EV_COUNTED = 0x80 };
int *ctrl_counts;              /* tt_ctrl_count_in; read by the signal handler */
uint32_t ctrl_fence;           /* tt_ctrl_settle: its own signal has come */
enum { CTRL_FENCE_SIGVAL = 0x54744366 };
int ctrl_late;                 /* TITANIA_TEST_CTRL_LATE: 1 the signal handler, 2 the thread of an event starts 0.3 s late */
void ctrl_be_late(int where)
{
    const struct timespec t = { 0, 300000000 };
    if (__builtin_expect(ctrl_late == where, 0)) nanosleep(&t, nullptr);
}

bool ctrl_fence_came(const siginfo_t *si)
{
    if (!si || si->si_code != SI_QUEUE || si->si_value.sival_int != CTRL_FENCE_SIGVAL) return false;
    __atomic_store_n(&ctrl_fence, 1, __ATOMIC_RELEASE);
    tt_futex_wake(&ctrl_fence, 1);
    return true;
}
/* what both handlers block: the signal of tt_ctrl_settle waits until they are through (bug, CTV-8: cmd.exe ran the next line of a
 * batch file while ctrl_close was about to end it) */
void ctrl_block(sigset_t *s) { sigemptyset(s); for (int sig : { SIGINT, SIGQUIT, SIGHUP, SIGTERM }) sigaddset(s, sig); }
void ctrl_default_end(int sig = SIGINT)    /* async-signal-safe. SIGINT for both events: the parent's STATUS_CONTROL_C_EXIT, no core dump */
{
    tt_console_exit();         /* the terminal's mode */
    if (tt_debug_signal_dump(sig)) return;
    signal(sig, SIG_DFL);
    sigset_t s; sigemptyset(&s); sigaddset(&s, sig);
    pthread_sigmask(SIG_UNBLOCK, &s, nullptr);
    raise(sig);
}
void ctrl_signal(int sig, siginfo_t *si, void *)
{
    int e = errno;
    char ev = sig == SIGQUIT ? 1 : 0;
    bool generated = si && si->si_code == SI_QUEUE && si->si_value.sival_int == TT_CTRL_SIGVAL;
    if (ctrl_fence_came(si)) { errno = e; return; }
    if (!ev && __atomic_load_n(&ctrl_ignore_c, __ATOMIC_ACQUIRE)) { errno = e; return; }   /* Ctrl+C disabled */
    /* without a console there are no console events (Windows): a host signal (Steam, a launcher or kill ending a GUI
     * program) is the default end, not the handlers (bug: a game's crash reporter took it for a crash) */
    if (__atomic_load_n(&ctrl_ready, __ATOMIC_ACQUIRE) && __atomic_load_n(&tt_has_console, __ATOMIC_ACQUIRE)) {
        int *const counts = __atomic_load_n(&ctrl_counts, __ATOMIC_ACQUIRE);
        if (counts) { ctrl_be_late(1); __atomic_fetch_add(counts, 1, __ATOMIC_SEQ_CST); }
        if (!generated && __atomic_fetch_add(&ctrl_pending, 1, __ATOMIC_ACQ_REL) > 0 && !counts) ctrl_default_end();   /* escalation */
        if (!generated) ev |= CTRL_EV_COUNTED;
        ssize_t w;
        do { w = write(ctrl_pipe[1], &ev, 1); } while (w < 0 && errno == EINTR);
        if (w != 1 && !generated) __atomic_fetch_sub(&ctrl_pending, 1, __ATOMIC_ACQ_REL);   /* full: dropped */
        errno = e;
        return;
    }
    ctrl_default_end();        /* no service thread: the default end */
    errno = e;
}
timer_t ctrl_limit;
long ctrl_limit_ms = 5000;     /* SPI_GETHUNGAPPTIMEOUT, however long handlers and DLLs take */
void ctrl_close(int sig, siginfo_t *si, void *)
{
    const int e = errno;
    int none = 0;
    const char ev = 2;
    const struct itimerspec at = { { 1, 0 }, { ctrl_limit_ms / 1000, ctrl_limit_ms % 1000 * 1000000L } };
    if (ctrl_fence_came(si)) { errno = e; return; }
    if (si && si->si_code == SI_TIMER) ctrl_default_end(__atomic_load_n(&ctrl_closing, __ATOMIC_ACQUIRE));
    /* cmd.exe (ctrl_counts) has nothing to save: at once, before its main thread runs the next line of a batch file */
    else if (!__atomic_load_n(&ctrl_any, __ATOMIC_ACQUIRE) || !__atomic_load_n(&tt_has_console, __ATOMIC_ACQUIRE) || __atomic_load_n(&ctrl_counts, __ATOMIC_ACQUIRE)) ctrl_default_end(sig);
    /* (once: the shell and the kernel both send SIGHUP) */
    else if (__atomic_compare_exchange_n(&ctrl_closing, &none, sig, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        ssize_t w = -1;
        if (!timer_settime(ctrl_limit, 0, &at, nullptr)) do { w = write(ctrl_pipe[1], &ev, 1); } while (w < 0 && errno == EINTR);
        if (w != 1) ctrl_default_end(sig);
    }
    errno = e;
}
static bool ctrl_sigint_ignored, ctrl_sigquit_ignored;
__attribute__((constructor)) void ctrl_signals_init(void)
{
    struct sigaction sa = {};
    sa.sa_sigaction = tt_sig_entry<ctrl_signal>;
    sa.sa_flags = SA_RESTART | SA_SIGINFO | SA_ONSTACK;
    ctrl_block(&sa.sa_mask);
    struct sigaction old;
    /* a signal the parent ignored (nohup, background jobs) stays ignored */
    if (!tt_eos_raw_sigaction(SIGINT, nullptr, &old)) {
        if (!(old.sa_flags & SA_SIGINFO) && old.sa_handler == SIG_IGN) ctrl_sigint_ignored = true;
        else tt_eos_raw_sigaction(SIGINT, &sa, nullptr);
    }
    if (!tt_eos_raw_sigaction(SIGQUIT, nullptr, &old)) {
        if (!(old.sa_flags & SA_SIGINFO) && old.sa_handler == SIG_IGN) ctrl_sigquit_ignored = true;
        else tt_eos_raw_sigaction(SIGQUIT, &sa, nullptr);
    }
}
extern "C" void *tt_ctrl_signal_entry(void) { return (void *)tt_sig_entry<ctrl_signal>; }
extern "C" bool tt_ctrl_signal_ignored(int sig)
{
    return sig == SIGINT ? ctrl_sigint_ignored : (sig == SIGQUIT ? ctrl_sigquit_ignored : false);
}
/* one event: the handlers in turn until one returns TRUE, else the default handler */
WINAPI DWORD ctrl_event_thread(void *arg)
{
    DWORD raw = (DWORD)(ULONG_PTR)arg, ev = raw & 3;
    ctrl_be_late(2);
    pthread_mutex_lock(&ctrl_lock);
    bool ignore = ev == 0 && __atomic_load_n(&ctrl_ignore_c, __ATOMIC_ACQUIRE);
    std::vector<BOOL (WINAPI *)(DWORD)> hs(ctrl_handlers);
    pthread_mutex_unlock(&ctrl_lock);
    bool handled = ignore;
    for (size_t i = hs.size(); !handled && i--; ) handled = hs[i](ev) != FALSE;
    if (ev == 2) {
        const int sig = __atomic_load_n(&ctrl_closing, __ATOMIC_ACQUIRE);
        __atomic_store_n(&tt_exit_signal, sig, __ATOMIC_RELEASE);
        /* a handler that returns TRUE: the system terminates the process */
        if (handled) K32M_API("kernel32", "TerminateProcess", BOOL (WINAPI *)(HANDLE, UINT))((HANDLE)(LONG_PTR)-1, 0xC000013A);
        K32M_API("kernel32", "ExitProcess", void (WINAPI *)(UINT))(0xC000013A);
    }
    if (handled) {
        if (raw & CTRL_EV_COUNTED) __atomic_fetch_sub(&ctrl_pending, 1, __ATOMIC_ACQ_REL);
        return 0;
    }
    __atomic_store_n(&tt_exit_signal, SIGINT, __ATOMIC_RELEASE);   /* after the cleanup: a SIGINT death */
    K32M_API("kernel32", "ExitProcess", void (WINAPI *)(UINT))(0xC000013A);   /* STATUS_CONTROL_C_EXIT */
    return 0;
}
void ctrl_raise(DWORD ev)
{
    typedef HANDLE (WINAPI *ct_t)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
    HANDLE h = K32M_API("kernel32", "CreateThread", ct_t)(nullptr, 0, ctrl_event_thread, (void *)(ULONG_PTR)ev, 0, nullptr);
    if (h) { if (tt::Ref ho = tt::handle(h, TT_OBJ_THREAD)) tt_handle_close_if(h, ho.get()); }
    else if (ev & CTRL_EV_COUNTED) __atomic_fetch_sub(&ctrl_pending, 1, __ATOMIC_ACQ_REL);
}
WINAPI DWORD ctrl_service_thread(void *)
{
    for (;;) {
        unsigned char ev;
        ssize_t n = read(ctrl_pipe[0], &ev, 1);
        /* a generated event reaches the whole group: a parent that waits (cmd.exe) does not end by it (bug: its program never got it) */
        if (n == 1 && ev < 2) tt_spawn_ctrl_signal(tt_console_ctrl_group(), ev ? SIGQUIT : SIGINT);
        else if (n == 1 && (ev & 3) == 2) tt_spawn_ctrl_signal(0, SIGHUP);
        if (n == 1) ctrl_raise((DWORD)ev);
        else if (n < 0 && errno != EINTR) return 0;
    }
}
/* the service thread, once (called with ctrl_lock held) */
bool ctrl_start_locked(void)
{
    if (ctrl_pipe[0] >= 0) return true;
    tt_console_attached();   /* tt_has_console is known before a signal can go to the handlers */
    if (pipe2(ctrl_pipe, O_CLOEXEC)) { ctrl_pipe[0] = ctrl_pipe[1] = -1; return false; }
    fcntl(ctrl_pipe[1], F_SETFL, O_NONBLOCK);   /* the signal handler must never block */
    DWORD err;   /* (not CreateThread: no hook of the program on ntdll!NtCreateThreadEx may run under the lock) */
    HANDLE h = tt_thread_create_internal(0, ctrl_service_thread, nullptr, 0, nullptr, &err);
    if (!h) { close(ctrl_pipe[0]); close(ctrl_pipe[1]); ctrl_pipe[0] = ctrl_pipe[1] = -1; return false; }
    if (tt::Ref ho = tt::handle(h, TT_OBJ_THREAD)) tt_handle_close_if(h, ho.get());
    __atomic_store_n(&ctrl_ready, 1, __ATOMIC_RELEASE);
    struct sigaction sa = {}, old;
    sa.sa_sigaction = tt_sig_entry<ctrl_close>;
    sa.sa_flags = SA_RESTART | SA_SIGINFO | SA_ONSTACK;
    ctrl_block(&sa.sa_mask);
    const char *hooks = getenv("TITANIA_TEST_HOOKS"), *less = getenv("TITANIA_TEST_CLOSE_LESS");
    if (hooks && *hooks == '1' && less) ctrl_limit_ms -= atoi(less);
    if (hooks && *hooks == '1') if (const char *late = getenv("TITANIA_TEST_CTRL_LATE")) ctrl_late = *late == 's' ? 1 : 2;
    for (int sig : { SIGHUP, SIGTERM }) {
        if (sigaction(sig, nullptr, &old) || old.sa_handler == SIG_IGN) continue;   /* (nohup) */
        struct sigevent se = {};
        se.sigev_notify = SIGEV_SIGNAL; se.sigev_signo = sig;
        static bool timer;
        if (!timer && timer_create(CLOCK_MONOTONIC, &se, &ctrl_limit)) continue;   /* (without the limit: the default end) */
        timer = true;
        sigaction(sig, &sa, nullptr);
    }
    return true;
}
} // namespace

/* cmd_exe.cpp: from now on each Ctrl+C and Ctrl+Break is added to *counts in the signal handler, before anybody
 * else hears of it. A second one is then no reason to end the process while the first one is being handled */
void tt_ctrl_count_in(int *counts) { __atomic_store_n(&ctrl_counts, counts, __ATOMIC_RELEASE); }
/* cmd_exe.cpp, after its program has ended: every signal that was sent to this process before this call is counted when it returns.
 * A terminal gives Ctrl+C to all its processes before one of them can end, but the kernel hands ours to the process's first thread
 * (it only waits: process.cpp main), which may run after the caller. One that no thread has taken yet comes here when the mask changes.
 * One that the first thread is just handling is through when that takes a signal of ours, which the handlers block: SIGINT, or one of
 * the closing ones when SIGINT is ignored (nohup, a job in the background) */
void tt_ctrl_settle(void)
{
    struct sigaction sa;
    int fence = 0;
    if (__atomic_load_n(&ctrl_ready, __ATOMIC_ACQUIRE))
        for (int sig : { SIGHUP, SIGTERM, SIGINT })
            if (!sigaction(sig, nullptr, &sa) && (sa.sa_sigaction == tt_sig_entry<ctrl_signal> || sa.sa_sigaction == tt_sig_entry<ctrl_close>)) fence = sig;
    if (!fence) return;
    sigset_t both, old;
    sigemptyset(&both); sigaddset(&both, SIGINT); sigaddset(&both, SIGQUIT);
    pthread_sigmask(SIG_BLOCK, &both, &old);
    pthread_sigmask(SIG_SETMASK, &old, nullptr);
    siginfo_t si = {};
    si.si_signo = fence; si.si_code = SI_QUEUE; si.si_pid = getpid(); si.si_uid = getuid();
    si.si_value.sival_int = CTRL_FENCE_SIGVAL;
    __atomic_store_n(&ctrl_fence, 0, __ATOMIC_RELEASE);
    if (syscall(SYS_rt_tgsigqueueinfo, getpid(), getpid(), fence, &si)) return;
    const struct timespec t = { 0, 100000000 };
    for (int i = 0; i < 50 && !__atomic_load_n(&ctrl_fence, __ATOMIC_ACQUIRE); i++) tt_futex_wait(&ctrl_fence, 0, &t);   /* (the limit: a kernel out of signals) */
}

/* console_input.cpp: a read found the terminal closed. The program's end of the input would come before its handler has saved,
 * and end the process: on Windows the read goes on until the process ends */
void tt_ctrl_terminal_closed(void)
{
    struct sigaction sa;
    if (!__atomic_load_n(&ctrl_any, __ATOMIC_ACQUIRE) || sigaction(SIGHUP, nullptr, &sa) || sa.sa_sigaction != tt_sig_entry<ctrl_close>) return;
    raise(SIGHUP);             /* (it may still be on its way, or go only to the shell) */
    for (;;) pause();
}

bool tt_ctrl_c_ignored(void)
{
    if (uint8_t *peb = tt_current_peb()) {
        void *pp_raw = nullptr;
        uint32_t cf = 0;
        if (tt_peek_ptr(peb + PEB_ProcessParameters, &pp_raw) && pp_raw &&
            tt_peek_u32(&((RTL_USER_PROCESS_PARAMETERS *)pp_raw)->ConsoleFlags, &cf))
            return (cf & 1u) != 0;
    }
    return __atomic_load_n(&ctrl_ignore_c, __ATOMIC_ACQUIRE) != 0;
}
void tt_ctrl_c_set_ignored(bool on)
{
    __atomic_store_n(&ctrl_ignore_c, on ? 1 : 0, __ATOMIC_RELEASE);
    if (uint8_t *peb = tt_current_peb()) {
        void *pp_raw = nullptr;
        if (tt_peek_ptr(peb + PEB_ProcessParameters, &pp_raw) && pp_raw) {
            RTL_USER_PROCESS_PARAMETERS *pp = (RTL_USER_PROCESS_PARAMETERS *)pp_raw;
            if (tt_mem_writable(&pp->ConsoleFlags, sizeof(pp->ConsoleFlags))) {
                if (on) pp->ConsoleFlags |= 1u;
                else pp->ConsoleFlags &= ~1u;
#if !TT_64
                if (peb == tt_peb) tt_peb64_params_sync_std_console();
#endif
            }
        }
    }
}
void tt_ctrl_handlers_reset(void)
{
    tt::SysvScopedLock l(ctrl_lock);
    ctrl_handlers.clear();
    __atomic_store_n(&ctrl_any, 0, __ATOMIC_RELEASE);
}

static WINAPI BOOL tt_SetConsoleCtrlHandler(BOOL (WINAPI *h)(DWORD), BOOL add)
{
    if (!h) { tt_ctrl_c_set_ignored(add != FALSE); return TRUE; }
    tt::SysvScopedLock l(ctrl_lock);
    if (add) {
        if (!ctrl_start_locked() || !tt::try_vec_grow(ctrl_handlers, ctrl_handlers.size() + 1)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        ctrl_handlers.push_back(h);
        __atomic_store_n(&ctrl_any, 1, __ATOMIC_RELEASE);
        return TRUE;
    }
    for (size_t i = ctrl_handlers.size(); i--; )   /* the most recent registration of it */
        if (ctrl_handlers[i] == h) {
            ctrl_handlers.erase(ctrl_handlers.begin() + (ptrdiff_t)i);
            __atomic_store_n(&ctrl_any, !ctrl_handlers.empty(), __ATOMIC_RELEASE);
            return TRUE;
        }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}
/* GenerateConsoleCtrlEvent reaches the processes of a console process group on this console: group 0 is
 * every one of them (this process and its children on the console), this process' group raises the event
 * here and in the children that joined it, the id of a child started with CREATE_NEW_PROCESS_GROUP that
 * child. Any other id is ERROR_INVALID_PARAMETER: a foreign or stale id never reaches a host process (bug:
 * it was passed to kill(), so a wrong id SIGINT/SIGQUIT-ed any process of the user). CTRL_C_EVENT and
 * CTRL_BREAK_EVENT only. Not reached yet: the parent, and the children of a child without a handler (follow-up). */
static WINAPI BOOL tt_GenerateConsoleCtrlEvent(DWORD ev, DWORD group)
{
    if (!tt_console_attached()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (ev > 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    group = tt_linux_id(group);
    bool self = !group || group == tt_console_ctrl_group();
    if (self) {
        tt::SysvScopedLock l(ctrl_lock);
        if (!ctrl_start_locked()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    int n = tt_spawn_ctrl_signal(group, ev ? SIGQUIT : SIGINT);
    if (!self && !n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (self) ctrl_raise(ev);
    return TRUE;
}

/* ------------------------------------------------------------------ console fonts and display mode */
/* The terminal draws the text: the "console font" is its cell size (TIOCGWINSZ pixels / cells), 8x16
 * when the terminal does not tell or for an off-screen screen buffer, one font (index 0), Consolas. */
int tt_console_tty_kind(HANDLE h);
namespace {
struct COORD_ { SHORT X, Y; };
struct CONSOLE_FONT_INFO_ { DWORD nFont; COORD_ dwFontSize; };
struct CONSOLE_FONT_INFOEX_ { ULONG cbSize; DWORD nFont; COORD_ dwFontSize; UINT FontFamily, FontWeight; WCHAR FaceName[32]; };
bool console_cell(HANDLE h, COORD_ *size)
{
    if (tt_console_kind(h) != 'o') return false;
    size->X = 8; size->Y = 16;
    if (tt_console_tty_kind(h) == 'o') {
        if (h == (HANDLE)(LONG_PTR)-11 || h == (HANDLE)(LONG_PTR)-12) h = tt_std_handle(-(int)(LONG_PTR)h - 10);
        tt::Ref o = tt::handle(h, TT_OBJ_FILE);
        struct winsize ws;
        if (o && o->u.file.fd >= 0 && !ioctl(o->u.file.fd, TIOCGWINSZ, &ws) && ws.ws_col && ws.ws_row && ws.ws_xpixel && ws.ws_ypixel) {
            size->X = (SHORT)(ws.ws_xpixel / ws.ws_col);
            size->Y = (SHORT)(ws.ws_ypixel / ws.ws_row);
        }
    }
    return true;
}
} // namespace
bool tt_console_font_cell(HANDLE h, SHORT *x, SHORT *y)
{
    COORD_ c;
    if (!console_cell(h, &c)) return false;
    if (x) *x = c.X;
    if (y) *y = c.Y;
    return true;
}
static WINAPI BOOL tt_GetCurrentConsoleFont(HANDLE h, BOOL max, CONSOLE_FONT_INFO_ *info)
{
    COORD_ c;
    if (!console_cell(h, &c)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_mem_writable(info, sizeof *info)) { tt_raise_guest_fault(true); return FALSE; }   /* (sweep125) */
    info->nFont = 0;
    if (max) {
        extern bool tt_console_get_win_dims(HANDLE h, int *win_w, int *win_h, int *max_w, int *max_h);
        int mw = 80, mh = 25;
        if (tt_console_get_win_dims(h, nullptr, nullptr, &mw, &mh)) {
            info->dwFontSize.X = (SHORT)mw;
            info->dwFontSize.Y = (SHORT)mh;
            return TRUE;
        }
    }
    info->dwFontSize = c;
    return TRUE;
}
static WINAPI BOOL tt_GetCurrentConsoleFontEx(HANDLE h, BOOL max, CONSOLE_FONT_INFOEX_ *info)
{
    if (!info) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(info, sizeof *info)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    DWORD cb = 0;
    memcpy(&cb, &info->cbSize, sizeof cb);
    if (cb != sizeof *info) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    COORD_ c;
    if (!console_cell(h, &c)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    CONSOLE_FONT_INFOEX_ local = {};
    local.cbSize = sizeof local;
    extern bool tt_get_custom_console_font(void *out_info, size_t size);
    bool got_custom = tt_get_custom_console_font(&local, sizeof local);
    if (!got_custom) {
        local.nFont = 0;
        local.dwFontSize = c;
        local.FontFamily = 0x36;   /* FF_MODERN | TMPF_TRUETYPE | TMPF_VECTOR | TMPF_FIXED_PITCH bit as Windows reports it */
        local.FontWeight = 400;
        static const char face[] = "Consolas";
        memset(local.FaceName, 0, sizeof local.FaceName);
        for (size_t i = 0; i < sizeof face - 1; i++) local.FaceName[i] = (WCHAR)face[i];
    }
    if (max) {
        extern bool tt_console_get_win_dims(HANDLE h, int *win_w, int *win_h, int *max_w, int *max_h);
        int mw = 80, mh = 25;
        if (tt_console_get_win_dims(h, nullptr, nullptr, &mw, &mh)) {
            local.dwFontSize.X = (SHORT)mw;
            local.dwFontSize.Y = (SHORT)mh;
        }
    }
    memcpy(info, &local, sizeof local);
    return TRUE;
}
/* COORD in EAX (x64: in the low 32 bits of RAX); Win10 1809+ / Win11 26100 (kernel32:console:4129): ignores font index */
static WINAPI DWORD tt_GetConsoleFontSize(HANDLE h, DWORD index)
{
    (void)index;
    COORD_ c;
    if (!console_cell(h, &c)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    return (DWORD)(USHORT)c.X | (DWORD)(USHORT)c.Y << 16;
}
/* GetConsoleDisplayMode: a terminal is a window (0, never CONSOLE_FULLSCREEN); without a console
 * (no standard handle is a terminal) it fails as on Windows */
static WINAPI BOOL tt_GetConsoleDisplayMode(DWORD *flags)
{
    bool console = false;
    for (int i = 0; i < 3 && !console; i++) console = tt_console_tty_kind(tt_std_handle(i)) != 0;
    if (!console) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!flags) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    extern DWORD tt_get_console_display_mode_state(void);
    DWORD mode = tt_get_console_display_mode_state();
    if (!tt_probe_poke_copy(flags, &mode, sizeof mode)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    return TRUE;
}

/* FatalAppExit: the message in a message box when the program uses user32 (as Windows' hard-error box),
 * on stderr otherwise, then the process ends with STATUS_FATAL_APP_EXIT */
static WINAPI void tt_FatalAppExitW(UINT action, const WCHAR *msg)
{
    (void)action;
    char *u = tt_w2u(msg ? msg : (const WCHAR *)u"", -1);
    fprintf(stderr, "FatalAppExit: %s\n", u ? u : "");
    free(u);
    if (tt::with_module_by_name("user32.dll", [](tt_module *m) { return m != nullptr; })) {
        typedef int (WINAPI *mb_t)(HWND, const WCHAR *, const WCHAR *, UINT);
        if (mb_t mb = K32M_API("user32", "MessageBoxW", mb_t)) mb(nullptr, msg ? msg : (const WCHAR *)u"", nullptr, 0x1000 /* MB_SYSTEMMODAL */);
    }
    K32M_API("kernel32", "ExitProcess", void (WINAPI *)(UINT))(0x40000015);   /* STATUS_FATAL_APP_EXIT */
}
static WINAPI void tt_FatalAppExitA(UINT action, const char *msg)
{
    WCHAR *w = tt_acp2w(msg ? msg : "", -1);   /* the ANSI code page (bug: UTF-8) */
    tt_FatalAppExitW(action, w);
    free(w);
}

TT_EXPORTS("kernel32", kernel32_more_files, TT_X(GetFinalPathNameByHandleW), TT_X(GetFinalPathNameByHandleA), TT_X(ReOpenFile),
    TT_X(SetFileValidData), TT_X(WinExec), TT_X(OpenFileById), TT_X(FindFirstFileNameW), TT_X(FindNextFileNameW))

TT_EXPORTS("kernel32", kernel32_more,
    TT_X(FindFirstVolumeW), TT_X(FindNextVolumeW), TT_X(FindVolumeClose), TT_X(FindFirstVolumeA), TT_X(FindNextVolumeA),
    TT_X(GetVolumePathNamesForVolumeNameW), TT_X(GetVolumePathNamesForVolumeNameA), TT_X(QueryDosDeviceW), TT_X(QueryDosDeviceA),
    TT_X(_lopen), TT_X(_lcreat), TT_X(_lread), { "_hread", (void *)tt__lread }, TT_X(_lwrite), { "_hwrite", (void *)tt__lwrite },
    TT_X(_llseek), TT_X(_lclose), TT_X(GetProcessIdOfThread), TT_X(GetSystemWow64Directory2W), TT_X(GetSystemWow64Directory2A),
    TT_X(SetSystemTime), TT_X(SetLocalTime), TT_X(SetConsoleCtrlHandler), TT_X(GenerateConsoleCtrlEvent),
    TT_X(GetCurrentConsoleFont), TT_X(GetCurrentConsoleFontEx), TT_X(GetConsoleFontSize), TT_X(GetConsoleDisplayMode),
    TT_X(FatalAppExitW), TT_X(FatalAppExitA))
TT_EXPORTS("ntdll", ntdll_more,
    TT_X(RtlInitString), TT_X(RtlSetLastWin32Error), TT_X(RtlSetLastWin32ErrorAndNtStatusFromNtStatus),
    TT_X(RtlGetLastWin32Error), TT_X(RtlGetLastNtStatus), TT_X(RtlUnicodeToMultiByteSize),
    TT_X(LdrDisableThreadCalloutsForDll), TT_X(LdrGetDllFullName), TT_X(DbgPrint), TT_X(DbgPrintEx), TT_X(vDbgPrintEx), TT_X(vDbgPrintExWithPrefix),
    TT_X(NtQueryDebugFilterState), { "ZwQueryDebugFilterState", (void *)tt_NtQueryDebugFilterState },
    TT_X(NtSetDebugFilterState), { "ZwSetDebugFilterState", (void *)tt_NtSetDebugFilterState }, TT_X(DbgPrompt))
