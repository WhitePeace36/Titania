/*
 * The ntdll system-call layer programs call directly: libuv/Node/Electron resolve these at start,
 * Chromium's chrome_elf uses the registry calls, the MSVC CRT and many games the process/thread
 * information classes (including the anti-debug ones).
 *
 *   files      NtCreateFile/NtOpenFile (\??\ paths, RootDirectory-relative names), Query/Set
 *              InformationFile, QueryVolumeInformationFile, QueryDirectoryFile, NtClose
 *   system     NtQuerySystemInformation, NtQueryInformationProcess/Thread, NtSetInformationThread
 *   objects    NtQueryObject, NtDuplicateObject, NtWait* (events, mutants, ...: ntdll_obj.cpp)
 *   memory     Nt{Allocate,Free,Protect,Query}VirtualMemory
 *   registry   NtOpenKey/NtCreateKey/NtQueryValueKey/..., \Registry\Machine and \Registry\User\<sid>
 *   Rtl        string and path helpers
 * Everything maps onto the existing kernel32/advapi32 implementations through their exports.
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "util/loader_lock.h"
#include "custom_kinds.h"
#include "util/guest_copy.h"
extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
#include "util/rwlock.h"
#include "console_session.h"
#include "util/file_times.h"
#include "util/filetime.h"
#include "util/fd_io.h"
#include "util/mem_block.h"
#include "util/traced.h"
#include "iocp_post.h"
#include "util/fd_sync.h"
#include "util/fnv1a.h"
#include "util/dir_sort.h"
#include "util/host_move.h"
#include "util/sd_probe.h"
#include "util/clock_sync.h"
#include "util/time64.h"
#include "util/proc_numbers.h"
#include "util/str_conv.h"
#include "util/keep_last_error.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/win_path.h"
#include "util/endian.h"
#include "util/open_eintr.h"
#include "util/readlink_str.h"
#include "util/ascii.h"
#include "module_lookup.h"
#include "proclist.h"
#include "handle_table.h"
#include "remote_thread.h"
#include "proc_page.h"
#include "nt_io.h"
#include "thread_times.h"
#include "nt_internal.h"
#include "util/dos_wild.h"
#include "util/try_alloc.h"
#include <memory>
#include "seh_diag.h"
#include "util/sa_copy.h"
#include "util/share_map.h"
#include "util/handle_rights.h"
#include "util/iosb_store.h"
#include "util/readdir.h"
#include "util/win_id.h"
#include "fingerprint.h"
#include "iphlpapi_shared.h"
#include "display.h"
#include "hid.h"
#include "nls.h"
#include "util/volume.h"
#include "util/leaf.h"
#include "util/try_shared.h"
#include "util/retire_obj.h"
#include <dirent.h>
#include <signal.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysinfo.h>
#include <sys/times.h>
#include <sys/uio.h>
#include <sys/random.h>
#include <time.h>
#include <sys/mman.h>
#include <unistd.h>
#include <memory>
#include <wctype.h>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <algorithm>
#include <new>

extern void *tt_ntdll_rtl_user_thread_start(void);   /* loader.cpp */
extern void *tt_ntdll_svc_thread_start(void);        /* loader.cpp */
int tt_stat_birth(int dirfd, const char *path, int flags, struct stat *st, tt_btime *birth);   /* file.cpp */
int64_t tt_unix_ft64(const tt_ftime *ts);   /* file.cpp */
time_t tt_time_sat(int64_t s);   /* file.cpp: i386 saturates, never wraps */
ULONG tt_link_tag(const char *path);   /* file_path.cpp: a reparse link's tag (Windows-made: its own) */
ULONG tt_file_link_tag(tt_object *o);   /* file.cpp: a TT_FILE_LINK handle's tag, by the link's name now */
DWORD tt_link_reparse(const char *path, const struct stat *ls, int kind, struct stat *st, ULONG *tag);   /* file_path.cpp */
extern "C" DWORD tt_file_attrs_from_stat(const struct stat *st, const char *path, tt_btime *birth);   /* file.cpp */
extern "C" DWORD tt_file_get_mode_flags(tt_object *o);   /* file.cpp */
extern "C" WINAPI DWORD tt_file_get_mode_flags_ms(tt_object *o);   /* file.cpp */
extern WINAPI tt_object *tt_handle_get_ms(HANDLE h, int type, DWORD *access_out);   /* sync.cpp */
extern WINAPI void tt_object_destroy_ms(tt_object *o);   /* sync.cpp */
extern "C" void tt_file_set_mode_extra(tt_object *o, DWORD extra);   /* file.cpp */
extern void tt_file_update_mode_flags(tt_object *o, DWORD mode);   /* file.cpp */
extern bool tt_fd_path(int fd, std::string *out);   /* share.cpp */
int tt_wtf8_to_utf16(const char *s, int slen, WCHAR *out, int outlen);   /* process.cpp: round-trip unpaired UTF-16 surrogates in host filenames */
extern "C" bool tt_lazy_export_dir(const void *addr, size_t len);   /* loader.cpp */
extern "C" uint32_t tt_process_cookie(void);   /* kernel32.cpp */
NTSTATUS tt_sysinfo_more(int cls, void *buf, ULONG len, ULONG *ret, bool probe_guest = true);   /* ntdll_sysinfo.cpp */
int tt_kernel_info_caller(void);   /* security.cpp */
bool tt_admin_enabled(void);       /* security.cpp */
std::string tt_process_user_sid(void);   /* security.cpp */
extern bool tt_nt_resolve_symlinks(std::u16string &nt_path, bool ci, bool *is_dir_out, bool *trailing_dir_out);
extern bool tt_mailslot_any(void);
extern bool tt_mailslot_object_name(tt_object *o, std::u16string &out);
extern bool tt_pipe_dir_no_slash_has(const tt_object *o);
extern bool tt_reparse_custom_get(dev_t dev, ino_t ino, ULONG *tag_out);
extern bool tt_vm_file_is_mapped(dev_t dev, ino_t ino);
extern ULONG tt_link_mark_get(const char *path, const struct stat *ls, bool *is_dir);
bool tt_trace_budget(unsigned *n, const char *what);   /* process.cpp */
namespace tt_k32 { extern uint64_t vm_free_bytes; }
namespace {

using tt::KeepLastError;
pthread_mutex_t g_thread_break_on_term_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<uint64_t> g_thread_break_on_term;

typedef LONG NTSTATUS_;
constexpr NTSTATUS_ ST_SUCCESS = 0, ST_BUFFER_OVERFLOW = (NTSTATUS_)0x80000005, ST_NO_MORE_FILES = (NTSTATUS_)0x80000006,
    ST_NO_MORE_ENTRIES = (NTSTATUS_)0x8000001A, ST_UNSUCCESSFUL = (NTSTATUS_)0xC0000001, ST_NOT_IMPLEMENTED = (NTSTATUS_)0xC0000002,
    ST_INVALID_INFO_CLASS = (NTSTATUS_)0xC0000003, ST_INFO_LENGTH_MISMATCH = (NTSTATUS_)0xC0000004, ST_ACCESS_VIOLATION = (NTSTATUS_)0xC0000005, ST_INVALID_HANDLE = (NTSTATUS_)0xC0000008,
    ST_OBJECT_TYPE_MISMATCH = (NTSTATUS_)0xC0000024,
    ST_INVALID_PARAMETER = (NTSTATUS_)0xC000000D, ST_NO_SUCH_FILE = (NTSTATUS_)0xC000000F, ST_INVALID_DEVICE_REQUEST = (NTSTATUS_)0xC0000010,
    ST_NO_MEMORY = (NTSTATUS_)0xC0000017, ST_ACCESS_DENIED = (NTSTATUS_)0xC0000022, ST_BUFFER_TOO_SMALL = (NTSTATUS_)0xC0000023,
    ST_OBJECT_NAME_INVALID = (NTSTATUS_)0xC0000033, ST_OBJECT_NAME_NOT_FOUND = (NTSTATUS_)0xC0000034, ST_OBJECT_NAME_COLLISION = (NTSTATUS_)0xC0000035,
    ST_OBJECT_PATH_NOT_FOUND = (NTSTATUS_)0xC000003A, ST_OBJECT_PATH_SYNTAX_BAD = (NTSTATUS_)0xC000003B,
    ST_SHARING_VIOLATION = (NTSTATUS_)0xC0000043, ST_FILE_IS_A_DIRECTORY = (NTSTATUS_)0xC00000BA,
    ST_NOT_A_DIRECTORY = (NTSTATUS_)0xC0000103, ST_DIRECTORY_NOT_EMPTY = (NTSTATUS_)0xC0000101,
    ST_CANNOT_DELETE = (NTSTATUS_)0xC0000121, ST_NOT_SAME_OBJECT = (NTSTATUS_)0xC00001AC, ST_PORT_NOT_SET = (NTSTATUS_)0xC0000353,
    ST_TIMEOUT = 0x102, ST_NOT_SUPPORTED = (NTSTATUS_)0xC00000BB;

template <class F> F k32(const char *dll, const char *name) { return (F)tt_builtin_lookup(dll, name); }
#define FN(var, dll, name, ...) typedef __VA_ARGS__; static void *var##_slot_; name##_t var = (name##_t)tt_cached_builtin(&var##_slot_, dll, #name)

struct IOSB { union { NTSTATUS_ Status; void *Pointer; }; ULONG_PTR Information; };
struct OBJECT_ATTRIBUTES_ { ULONG Length; HANDLE RootDirectory; UNICODE_STRING *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; };

NTSTATUS_ win32_to_status(DWORD e)
{
    switch (e) {
    case 0: return ST_SUCCESS;
    case 2: return ST_OBJECT_NAME_NOT_FOUND;      /* ERROR_FILE_NOT_FOUND */
    case 3: return ST_OBJECT_PATH_NOT_FOUND;      /* ERROR_PATH_NOT_FOUND */
    case 4: return (NTSTATUS_)0xC000011F;        /* ERROR_TOO_MANY_OPEN_FILES -> STATUS_TOO_MANY_OPENED_FILES */
    case 5: return ST_ACCESS_DENIED;
    case 6: return ST_INVALID_HANDLE;
    case 8: case 14: return ST_NO_MEMORY;
    case 32: return ST_SHARING_VIOLATION;
    case 53: return (NTSTATUS_)0xC00000BE;       /* ERROR_BAD_NETPATH -> STATUS_BAD_NETWORK_PATH */
    case 80: case 183: return ST_OBJECT_NAME_COLLISION;   /* ERROR_FILE_EXISTS / ALREADY_EXISTS */
    case 87: return ST_INVALID_PARAMETER;
    case 112: return (NTSTATUS_)0xC000007F;      /* ERROR_DISK_FULL */
    case 122: return ST_BUFFER_TOO_SMALL;
    case 123: return ST_OBJECT_NAME_INVALID;
    case 145: return ST_DIRECTORY_NOT_EMPTY;
    case 267: return ST_NOT_A_DIRECTORY;
    case 1117: return (NTSTATUS_)0xC0000185;     /* ERROR_IO_DEVICE -> STATUS_IO_DEVICE_ERROR */
    case 1920: return (NTSTATUS_)0xC0000279;   /* ERROR_CANT_ACCESS_FILE -> STATUS_IO_REPARSE_TAG_NOT_HANDLED */
    default: return (NTSTATUS_)tt_sa_status(e, (NTSTATUS)ST_UNSUCCESSFUL);
    }
}
std::string utf8(const std::u16string &s)
{
    if (s.empty() || s.size() > (size_t)INT_MAX) return {};
    char *u = tt_w2u((const WCHAR *)s.c_str(), (int)s.size());
    if (!u) return {};
    std::string r;
    size_t n = strlen(u);
    if (tt::try_str_reserve(r, n)) r.assign(u, n);
    free(u);
    return r;
}
static const char *w16_to_u8_sbo(const std::u16string &s, char *sbo, size_t cap, char **heap_out)
{
    *heap_out = nullptr;
    if (s.empty()) { sbo[0] = '\0'; return sbo; }
    if (s.size() < cap / 3) {
        int n = tt_utf16_to_utf8((const WCHAR *)s.data(), (int)s.size(), sbo, (int)(cap - 1));
        if (n >= 0 && (size_t)n < cap) { sbo[n] = '\0'; return sbo; }
    }
    char *u = tt_w2u((const WCHAR *)s.c_str(), (int)s.size());
    *heap_out = u;
    return u ? u : "";
}
std::u16string wide(const std::string &s)
{
    if (s.empty() || s.size() > (size_t)INT_MAX) return {};
    int n = tt_wtf8_to_utf16(s.c_str(), (int)s.size(), nullptr, 0);
    if (n <= 0) return {};
    std::u16string r;
    if (!tt::try_str_reset_resize(r, (size_t)n)) return {};
    tt_wtf8_to_utf16(s.c_str(), (int)s.size(), (WCHAR *)r.data(), n);
    return r;
}
bool istarts(const std::u16string &s, const char *p) { size_t i = 0; for (; p[i]; i++) if (i >= s.size() || tt_upcase16(s[i]) != (WCHAR)toupper((unsigned char)p[i])) return false; return true; }
int64_t to_ft(const tt_ftime &t) { return tt_unix_ft64(&t); }   /* before 1601: 0, after 30828: the maximum */

/* Expand an Object Manager directory RootDirectory (DIR_KIND) into an absolute NT path in oa.name. */
NTSTATUS_ expand_dir_root(tt_oa &oa)
{
    if (!oa.RootDirectory) return ST_SUCCESS;
    std::u16string dir_path;
    if (!tt_nt_dir_path(oa.RootDirectory, dir_path)) return ST_SUCCESS;
    if (!oa.has_name) return ST_OBJECT_NAME_INVALID;
    if (oa.name.empty()) return ST_OBJECT_TYPE_MISMATCH;
    if (oa.name[0] == u'\\') return ST_OBJECT_PATH_SYNTAX_BAD;
    oa.name = (dir_path == u"\\" ? dir_path : dir_path + u'\\') + oa.name;
    oa.RootDirectory = nullptr;
    return ST_SUCCESS;
}

/* The "\\?\" name of a host file or folder that leads back to it, empty without memory: every part keeps its last dot, and a second
 * '\' behind the drive keeps System32 from being taken for SysWOW64 in a 32-bit program (bug, DATA LOSS: a file made through a
 * handle of C:\windows\sysnative emptied the one in SysWOW64) */
std::u16string exact_win_name(const char *host)
{
    char *w = tt_unix_to_win(host);
    if (!w) return {};
    std::u16string r = u"\\\\?\\" + wide(w);
    free(w);
    const char sys[] = "\\\\?\\C:\\windows\\system32"; const size_t l = sizeof sys - 1;
    if (!TT_64 && istarts(r, sys) && (r.size() == l || r[l] == u'\\')) r.insert(6, 1, u'\\');
    return r;
}
/* a name below C:\ that a 32-bit program's Win32 calls are redirected for */
bool wow64_name(const std::u16string &n) { return istarts(n, "windows\\system32") || istarts(n, "windows\\sysnative"); }
/* "\??\C:\x", "\DosDevices\C:\x", "\GLOBAL??\C:\x" -> "C:\x"; relative names joined to RootDirectory */
NTSTATUS_ nt_to_win32_oa(const tt_oa &oa_in, std::u16string &out)
{
    if (!oa_in.has_name) return oa_in.RootDirectory ? ST_OBJECT_NAME_INVALID : (NTSTATUS_)0xC000003B /* STATUS_OBJECT_PATH_SYNTAX_BAD */;
    tt_oa oa = oa_in;
    if (NTSTATUS_ dst = expand_dir_root(oa)) return dst;
    std::u16string n = oa.name;
    if (n.find(u'\0') != std::u16string::npos) return ST_OBJECT_NAME_INVALID;
    const bool real = !TT_64 && !oa.RootDirectory && istarts(n, "\\DosDevices\\C:\\");   /* WOW64 redirects "\??\", never this (q1440.root.*) */
    /* Resolve dynamic NT symbolic links (e.g. \DosDevices\test_link -> \BaseNamedObjects) */
    if (!oa.RootDirectory && !n.empty() && n[0] == u'\\') {
        bool is_dir = false, trailing_dir = false;
        if (::tt_nt_resolve_symlinks(n, (oa.Attributes & 0x40 /* OBJ_CASE_INSENSITIVE */) != 0, &is_dir, &trailing_dir)) {
            if (trailing_dir) return ST_OBJECT_NAME_INVALID;
            if (is_dir) return ST_OBJECT_TYPE_MISMATCH;
        }
    }
    if (oa.RootDirectory) {
        tt::Ref r;
        if (NTSTATUS_ st = tt_nt_ref(oa.RootDirectory, TT_OBJ_FILE, r)) return st;
        /* File/dir RootDirectory with a leading '\' or a raw volume handle (\??\C:) is STATUS_INVALID_PARAMETER (Win11 26100). */
        if (!n.empty() && n[0] == u'\\') return ST_INVALID_PARAMETER;
        if (r->u.file.disk) return ST_INVALID_PARAMETER;
        tt::Malloc<char> fp(tt_file_path_dup(r.get()));
        if (!fp) return ST_INVALID_HANDLE;
        out = exact_win_name(fp);
        if (out.empty()) return ST_NO_MEMORY;
        if (out.back() != u'\\' && !n.empty()) out += u'\\';
        /* Every operation alike (Windows 11 26100, q1440.root.*): below a handle in System32 the thread's redirection decides now, not
         * the way the handle was opened; a name below C:\ itself is never redirected. */
        if (!TT_64 && out.size() == 7 && istarts(out, "\\\\?\\C:\\") && wow64_name(n)) out += u'\\';
        else if (!TT_64 && !n.empty() && istarts(out, "\\\\?\\C:\\\\")) out.erase(6, 1);   /* (the '\' of exact_win_name) */
        out += n;
        return ST_SUCCESS;
    }
    /* NT object namespace resolution: \??\, \DosDevices\, \GLOBAL??\ (including the \GLOBAL??\GLOBALROOT -> \
     * symlink), \SystemRoot -> C:\windows, \Device\HarddiskVolumeN -> <drive>:\..., \Device\Mup\ / \Device\LanmanRedirector\ */
    if (n.empty() || n[0] != u'\\') return (NTSTATUS_)0xC000003B /* STATUS_OBJECT_PATH_SYNTAX_BAD */;
    if (n.size() >= 2 && n[1] == u'\\') return ST_OBJECT_NAME_INVALID;
    bool had_nt_prefix = false, resolved = false;
    for (int depth = 0; depth < 32; depth++) {
        bool stripped_dos = false;
        if (istarts(n, "\\??\\")) { n = n.substr(4); stripped_dos = true; }
        else if (istarts(n, "\\DosDevices\\")) { n = n.substr(12); stripped_dos = true; }
        else if (istarts(n, "\\GLOBAL??\\")) { n = n.substr(10); stripped_dos = true; }
        if (stripped_dos) {
            if (n.empty()) return ST_OBJECT_NAME_INVALID;
            /* Win11 26100 (ntdll:path:646-649): one extra '\' after \??\ is valid (\??\\C:\...); two+ is INVALID. */
            if (n[0] == u'\\') {
                if (n.size() >= 2 && n[1] == u'\\') return ST_OBJECT_NAME_INVALID;
                n = n.substr(1);
                if (n.empty()) return ST_OBJECT_NAME_INVALID;
            }
            had_nt_prefix = true;
            if (istarts(n, "GLOBALROOT\\")) {
                n = n.substr(10);   /* keep the leading '\' so the loop resolves the NT-root target */
                continue;
            }
            if ((n[0] | 0x20) == u'g' && istarts(n, "Global\\")) { n = u"\\GLOBAL??" + n.substr(6); continue; }   /* a link to \GLOBAL??; the letter first: 53 instructions less per NtCreateFile (i386 81) */
            resolved = true;
            break;
        }
        if (istarts(n, "\\SystemRoot") && (n.size() == 11 || n[11] == u'\\')) {
            n = u"C:\\windows" + n.substr(11);
            had_nt_prefix = true;
            resolved = true;
            break;
        }
        if (istarts(n, "\\Device\\Mup\\")) {
            out = u"\\\\?\\UNC\\" + n.substr(12);
            return ST_SUCCESS;
        }
        if (istarts(n, "\\Device\\LanmanRedirector\\")) {
            out = u"\\\\?\\UNC\\" + n.substr(25);
            return ST_SUCCESS;
        }
        if (istarts(n, "\\Device\\HarddiskVolume")) {
            size_t pos = 22, end = pos;
            while (end < n.size() && n[end] != u'\\') end++;
            char letter = tt_fp::nt_volume_letter(n.data() + pos, end - pos);
            if (letter) {
                if (end == n.size()) {
                    out = u"\\\\.\\"; out += (char16_t)letter; out += u':';
                    return ST_SUCCESS;
                }
                n = std::u16string(1, (char16_t)letter) + u":" + n.substr(end);
                had_nt_prefix = true;
                resolved = true;
                break;
            }
            return ST_OBJECT_PATH_NOT_FOUND;
        }
        if (n.size() == 11 && istarts(n, "\\Device\\Nsi")) {
            out = u"\\\\.\\Nsi";
            return ST_SUCCESS;
        }
        if (n.size() == 14 && istarts(n, "\\Device\\KsecDD")) {
            out = u"\\\\.\\KsecDD";
            return ST_SUCCESS;
        }
        if (n.size() == 12 && istarts(n, "\\Device\\Null")) {
            out = u"\\\\.\\NUL";
            return ST_SUCCESS;
        }
        if (istarts(n, "\\Device\\")) return n.find(u'\\', 8) == std::u16string::npos ? ST_OBJECT_NAME_NOT_FOUND : ST_OBJECT_PATH_NOT_FOUND;   /* device objects (\Device\Afd ...) are not files here */
        return n.find(u'\\', 1) == std::u16string::npos ? ST_OBJECT_NAME_NOT_FOUND : ST_OBJECT_PATH_NOT_FOUND;
    }
    if (!resolved) return ST_OBJECT_PATH_NOT_FOUND;
    if (istarts(n, "UNC\\")) {
        out = u"\\\\?\\UNC\\" + n.substr(4);
        return ST_SUCCESS;
    }
    if (had_nt_prefix) {
        auto is_drv_letter = [](char16_t c) { return (c >= u'A' && c <= u'Z') || (c >= u'a' && c <= u'z'); };
        if (n.size() >= 2 && is_drv_letter(n[0]) && n[1] == u':') {
            if (n.size() == 2) { out = u"\\\\.\\" + n; return ST_SUCCESS; }
            if (n[2] == u'\\') {
                if (real && istarts(n, "C:\\") && wow64_name(n.substr(3))) n.insert(2, 1, u'\\');   /* (as exact_win_name) */
                out = u"\\\\?\\" + n;
                return ST_SUCCESS;
            }
            return n.find(u'\\') == std::u16string::npos ? ST_OBJECT_NAME_NOT_FOUND : ST_OBJECT_PATH_NOT_FOUND;
        }
        if (istarts(n, "PhysicalDrive") ||
            (n.size() == 17 && istarts(n, "MountPointManager")) ||
            (n.size() == 3 && (istarts(n, "NUL") || istarts(n, "Nsi") || istarts(n, "CON") || istarts(n, "AUX") || istarts(n, "PRN"))) ||
            (n.size() == 4 && (istarts(n, "COM") || istarts(n, "LPT")) && n[3] >= u'1' && n[3] <= u'9') ||
            (n.size() == 6 && (istarts(n, "KsecDD") || istarts(n, "CONIN$"))) ||
            (n.size() == 7 && istarts(n, "CONOUT$")) ||
            ((istarts(n, "mailslot") || istarts(n, "pipe")) &&
             (n.size() == (istarts(n, "pipe") ? 4u : 8u) || n[istarts(n, "pipe") ? 4u : 8u] == u'\\'))) {
            out = u"\\\\.\\" + n;
            return ST_SUCCESS;
        }
        if (istarts(n, "Volume{") || istarts(n, "hid#") || istarts(n, "usb#") ||
            (istarts(n, "unix") && (n.size() == 4 || n[4] == u'\\' || n[4] == u'/'))) {
            out = u"\\\\?\\" + n;
            return ST_SUCCESS;
        }
        return n.find(u'\\') == std::u16string::npos ? ST_OBJECT_NAME_NOT_FOUND : ST_OBJECT_PATH_NOT_FOUND;
    }
    out = n;
    return ST_SUCCESS;
}
NTSTATUS_ nt_to_win32(const OBJECT_ATTRIBUTES_ *oa, std::u16string &out)
{
    if (!oa) return ST_INVALID_PARAMETER;
    tt_oa oac;
    NTSTATUS pst = 0;
    if (!tt_probe_oa(oa, oac, &pst)) return (NTSTATUS_)pst;
    return nt_to_win32_oa(oac, out);
}

/* ---- file information ---- */
struct file_info { struct stat st; tt_btime birth; std::string path; bool ok; DWORD reparse; };
static file_info stat_obj(tt_object *o, const struct stat *pre_st, const tt_btime *pre_birth, bool want_birth, bool want_reparse, bool want_path)
{
    file_info fi{}; fi.ok = false;
    if (!o || o->type != TT_OBJ_FILE) return fi;
    tt::Malloc<char> fp(o->u.file.fd < 0 ? tt_file_path_dup(o) : nullptr);
    if (o->u.file.fd >= 0) {
        if (pre_st && (!want_birth || pre_birth)) {
            fi.st = *pre_st;
            if (pre_birth) fi.birth = *pre_birth;
            fi.ok = true;
        } else if (want_birth) {
            fi.ok = tt_stat_birth(o->u.file.fd, "", AT_EMPTY_PATH, &fi.st, &fi.birth) == 0;
        } else {
            fi.ok = fstat(o->u.file.fd, &fi.st) == 0;
        }
    } else if (fp) {
        fi.ok = want_birth ? (tt_stat_birth(AT_FDCWD, fp, 0, &fi.st, &fi.birth) == 0)
                           : (stat(fp, &fi.st) == 0);
    }
    if (fi.ok && o->u.file.link == TT_FILE_LINK) fi.reparse = tt_file_link_stat(o, &fi.st);   /* the link itself */
    if (want_reparse && fi.ok && !fi.reparse && ::tt_reparse_custom_get(fi.st.st_dev, fi.st.st_ino, nullptr))
        fi.reparse = 0x400u /* FILE_ATTRIBUTE_REPARSE_POINT */;
    if (want_path) {
        if (fi.ok && o->u.file.fd >= 0 && (o->u.file.link == 0 || o->u.file.link == TT_FILE_VIA_LINK) && !o->u.file.pipe && !o->u.file.sock) {
            std::string cur;
            if (::tt_fd_path(o->u.file.fd, &cur)) fi.path = std::move(cur);
        }
        if (fi.path.empty()) {
            if (fp) fi.path = fp.get();
            else if (tt::Malloc<char> fp2{ tt_file_path_dup(o) }) fi.path = fp2.get();
        }
    }
    return fi;
}
/* the serial of the volume the file is on, as GetVolumeInformation and GetFileInformationByHandle say */
static __attribute__((noinline)) uint32_t vol_serial(tt_object *o, const file_info &fi)
{
    return tt_fp::volume_serial(fi.st.st_dev, (o && o->type == TT_OBJ_FILE) ? o->u.file.fd : -1, fi.path.empty() ? nullptr : fi.path.c_str());
}
static int ntdll_fstatvfs(int fd, struct statvfs *s)
{
    const int r = fstatvfs(fd, s);
    if (!r && !s->f_blocks) { s->f_bsize = s->f_frsize = 4096; s->f_blocks = s->f_bfree = s->f_bavail = 1u << 28; }
    return r;
}
/* birth: takes the creation time a program set */
DWORD attrs_of(const struct stat &st, const char *path, tt_btime *birth = nullptr)
{
    return tt_file_attrs_from_stat(&st, path, birth);
}
std::u16string win_name(const std::string &unix_path)
{
    char *w = tt_unix_to_win(unix_path.c_str());
    std::u16string r = w ? wide(w) : std::u16string(); free(w);
    return r;
}

/* directory enumeration state per file object (shared across duplicated handles, freed on TT_OBJ_FILE destroy) */
struct dir_cursor {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::string> names;
    std::vector<std::pair<uint32_t, uint32_t>> pipe_inst;
    size_t pos = 0;
    std::u16string mask;
    uint64_t scan_gen = 0;
    bool started = false;
    uint8_t dos_mode = 0;   /* cached tt_dir_dosattrib_mode(o->u.file.fd): 1 skip getxattr */
    bool dos_mode_init = false;
    NTSTATUS_ err = 0;   /* the error that broke off the reading: told behind the names (bug: told as the end) */
    ~dir_cursor() { pthread_mutex_destroy(&mu); }
};
pthread_mutex_t dir_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<tt_object *, std::shared_ptr<dir_cursor>> *dirs;
uint32_t dir_cursor_count = 0;

/* \Device\DeviceApi\CMApi file objects (freed on TT_OBJ_FILE destroy) */
pthread_mutex_t cmapi_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<tt_object *> *cmapi_objs;
uint32_t cmapi_count = 0;
bool cmapi_add(tt_object *o)
{
    tt::SysvScopedLock l(cmapi_lock);
    if (!cmapi_objs) cmapi_objs = new (std::nothrow) std::unordered_set<tt_object *>();
    if (!cmapi_objs || !tt::try_hash_insert_probe(*cmapi_objs)) return false;
    if (cmapi_objs->insert(o).second) __atomic_add_fetch(&cmapi_count, 1, __ATOMIC_RELEASE);
    return true;
}
bool cmapi_has(tt_object *o)
{
    if (!o || !__atomic_load_n(&cmapi_count, __ATOMIC_ACQUIRE)) return false;
    tt::SysvScopedLock l(cmapi_lock);
    return cmapi_objs && cmapi_objs->count(o) != 0;
}
__attribute__((noinline, cold)) void trace_cmapi_ioctl(ULONG code, ULONG inl, ULONG outl)
{
    static unsigned cmapi_n[64];
    if (::tt_trace_budget(&cmapi_n[code % 64u], "NtDeviceIoControlFile CMApi"))
        TT_TRACE("NtDeviceIoControlFile(\\Device\\DeviceApi\\CMApi, ioctl=0x%lx, in=%lu, out=%lu) -> STATUS_INVALID_DEVICE_REQUEST\n",
                 (unsigned long)code, (unsigned long)inl, (unsigned long)outl);
}

/* \Device\{GUID} NDIS adapter file objects (freed on TT_OBJ_FILE destroy) */
struct ndis_dev_entry {
    uint32_t media_type;
    uint8_t mac[8];
    uint8_t maclen;
    std::u16string guid;
};
pthread_mutex_t ndis_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<tt_object *, ndis_dev_entry> *ndis_objs;
uint32_t ndis_count = 0;
bool ndis_add(tt_object *o, ndis_dev_entry e)
{
    tt::SysvScopedLock l(ndis_lock);
    if (!ndis_objs) ndis_objs = new (std::nothrow) std::unordered_map<tt_object *, ndis_dev_entry>();
    if (!ndis_objs || !tt::try_hash_insert_probe(*ndis_objs)) return false;
    if (ndis_objs->emplace(o, std::move(e)).second) __atomic_add_fetch(&ndis_count, 1, __ATOMIC_RELEASE);
    return true;
}
bool ndis_find(tt_object *o, ndis_dev_entry *out)
{
    if (!o || !__atomic_load_n(&ndis_count, __ATOMIC_ACQUIRE)) return false;
    tt::SysvScopedLock l(ndis_lock);
    if (!ndis_objs) return false;
    auto it = ndis_objs->find(o);
    if (it == ndis_objs->end()) return false;
    if (out) *out = it->second;
    return true;
}
static NTSTATUS_ ndis_handle_ioctl(const ndis_dev_entry &nd, ULONG code, const void *in, ULONG inl, void *out, ULONG outl,
                                    ULONG *info_out)
{
    *info_out = 0;
    NTSTATUS pst = 0;
    if (inl && !tt_probe_read_range(in, inl, &pst)) return (NTSTATUS_)pst;
    if (outl && !tt_probe_write_range(out, outl, &pst)) return (NTSTATUS_)pst;
    if (code != 0x00170002u /* IOCTL_NDIS_QUERY_GLOBAL_STATS */) return ST_INVALID_DEVICE_REQUEST;
    if (!in || inl < 4) return ST_INVALID_PARAMETER;
    DWORD oid = 0;
    if (!tt_peek_copy(&oid, in, sizeof oid)) return ST_ACCESS_VIOLATION;
    if (oid == 0x00010103u /* OID_GEN_MEDIA_SUPPORTED */ || oid == 0x00010104u /* OID_GEN_MEDIA_IN_USE */) {
        if (!out || outl < sizeof(DWORD)) return (NTSTATUS_)0xC0000023u /* STATUS_BUFFER_TOO_SMALL */;
        DWORD m = nd.media_type;
        if (!tt_poke_copy(out, &m, sizeof m)) return ST_ACCESS_VIOLATION;
        *info_out = sizeof(DWORD);
        return ST_SUCCESS;
    }
    if (oid == 0x01010101u /* OID_802_3_PERMANENT_ADDRESS */ || oid == 0x01010102u /* OID_802_3_CURRENT_ADDRESS */) {
        if (nd.maclen > outl || (nd.maclen && !out)) return (NTSTATUS_)0xC0000023u /* STATUS_BUFFER_TOO_SMALL */;
        if (nd.maclen && !tt_poke_copy(out, nd.mac, nd.maclen)) return ST_ACCESS_VIOLATION;
        *info_out = nd.maclen;
        return ST_SUCCESS;
    }
    /* Win11 ndis.sys leaves IOSB untouched for unsupported OIDs (ndis.c:66-68). */
    return ST_INVALID_PARAMETER;
}

bool wild_match(const std::u16string &mask, const std::string &name)
{
    if (mask.empty() || mask == u"*") return true;
    std::u16string wn = wide(name);
    return tt_dos_wild_match((const WCHAR *)mask.data(), mask.size(), (const WCHAR *)wn.data(), wn.size(), true, true);
}

/* ---- registry paths ---- */
std::string user_sid_string(void)
{
    return tt_fp::user_sid_string();
}
bool is_predefined_hkey(HANDLE k)
{
    uintptr_t v = (uintptr_t)k;
#ifdef __x86_64__
    if ((v & 0xFFFFFFFF00000000ull) == 0xFFFFFFFF00000000ull) v &= 0xFFFFFFFFu;
#endif
    return v >= 0x80000000u && v <= 0x80000007u;
}
WINAPI NTSTATUS_ key_ref(HANDLE k)
{
    if (is_predefined_hkey(k)) return ST_SUCCESS;
    tt::Ref o;
    return tt_nt_ref(k, TT_OBJ_KEY, o);
}
static bool read_host_us(const UNICODE_STRING *u, std::u16string &out)
{
    out.clear();
    if (!u) return true;
    if ((u->Length & 1u) != 0 || u->Length > u->MaximumLength) return false;
    if (u->Length == 0) return true;
    if (!u->Buffer) return false;
    out.assign(reinterpret_cast<const char16_t *>(u->Buffer), u->Length / 2);
    return true;
}
static bool read_host_oa(const OBJECT_ATTRIBUTES_ *oa, tt_oa &oac)
{
    oac = tt_oa{};
    if (!oa || !tt_oa_header_ok(oa->Length, oa->Attributes)) return false;
    oac.RootDirectory = oa->RootDirectory;
    oac.Attributes = oa->Attributes;
    oac.SecurityDescriptor = oa->SecurityDescriptor;
    if (oa->ObjectName) {
        if (!read_host_us(oa->ObjectName, oac.name)) return false;
        oac.has_name = true;
    }
    return true;
}
}
void tt_reg_counted_name(std::u16string *n);   /* registry.cpp: a name that may hold NULs, for its functions */
namespace {
/* x64 Windows probes OBJECT_ATTRIBUTES for ULONG alignment and, past the header check, the name's buffer for WCHAR
 * alignment before reading either (ProbeForRead: STATUS_DATATYPE_MISALIGNMENT); WoW64 copies both into aligned
 * memory first, so a 32-bit caller never gets it (Win11 26100). Anything unreadable: the capture that follows says so. */
NTSTATUS_ oa_misaligned(const OBJECT_ATTRIBUTES_ *oa)
{
    if (!TT_64) return ST_SUCCESS;
    if ((uintptr_t)oa & 3) return (NTSTATUS_)0x80000002;
    OBJECT_ATTRIBUTES_ a; UNICODE_STRING us; NTSTATUS pst = 0;
    if (!tt_probe_read_val(oa, &a, &pst) || !tt_oa_header_ok(a.Length, a.Attributes) || !a.ObjectName || !tt_probe_read_val(a.ObjectName, &us, &pst)) return ST_SUCCESS;
    return us.Length && ((uintptr_t)us.Buffer & 1) ? (NTSTATUS_)0x80000002 : ST_SUCCESS;
}
/* "\Registry\Machine\Software\X" -> (HKLM, "Software\X"); "\Registry\User\<sid>\X" -> HKCU; "\Registry" -> (NULL, "") */
NTSTATUS_ reg_path(const OBJECT_ATTRIBUTES_ *oa, HANDLE *root, std::u16string &sub, tt_oa *oa_out = nullptr, bool probe_oa = true)
{
    if (!oa) return ST_ACCESS_VIOLATION;
    tt_oa oac;
    if (probe_oa) {
        NTSTATUS pst = 0;
        if (NTSTATUS_ st = oa_misaligned(oa)) return st;
        OBJECT_ATTRIBUTES_ oa_raw;
        if (tt_probe_read_val(oa, &oa_raw, &pst) && oa_raw.ObjectName) {
            UNICODE_STRING raw_us;
            if (tt_probe_read_val(oa_raw.ObjectName, &raw_us, &pst) && ((raw_us.Length & 1) || raw_us.Length >= 0xFFFE))
                return ST_OBJECT_NAME_INVALID;
        }
        if (!tt_probe_oa(oa, oac, &pst)) return (NTSTATUS_)pst;
    } else {
        if (!read_host_oa(oa, oac)) return ST_INVALID_PARAMETER;
    }
    if (!oac.has_name) return ST_ACCESS_VIOLATION;
    /* Win11 Cm: registry key component > 256 WCHARs (512 bytes) -> STATUS_INVALID_PARAMETER (ntdll:om:1078..1093). */
    for (size_t i = 0; i < oac.name.size(); ) {
        while (i < oac.name.size() && oac.name[i] == u'\\') i++;
        size_t j = i;
        while (j < oac.name.size() && oac.name[j] != u'\\') j++;
        if (j - i > 256) return ST_INVALID_PARAMETER;
        i = j;
    }
    if (NTSTATUS_ dst = expand_dir_root(oac)) return dst;
    if (oa_out) *oa_out = oac;
    std::u16string n = oac.name;
    tt_reg_counted_name(&n);
    if (oac.RootDirectory) {
        if (NTSTATUS_ st = key_ref(oac.RootDirectory)) return st;
        *root = oac.RootDirectory;
        sub = n;
        return ST_SUCCESS;
    }
    /* the object manager's answers */
    if (n.empty() || n[0] != u'\\') return (NTSTATUS_)0xC000003B;                    /* STATUS_OBJECT_PATH_SYNTAX_BAD */
    if (n.size() == 1) return ST_OBJECT_TYPE_MISMATCH;                               /* the root directory */
    if (n[1] == u'\\') return (NTSTATUS_)0xC0000033;                                 /* STATUS_OBJECT_NAME_INVALID */
    if (istarts(n, "\\Registry") && (n.size() == 9 || n[9] == u'\\')) {
        size_t pos = 9;
        while (pos < n.size() && n[pos] == u'\\') pos++;
        if (pos == n.size()) { *root = NULL; sub.clear(); return ST_SUCCESS; }
        size_t bs = n.find(u'\\', pos);
        std::u16string seg = (bs == std::u16string::npos) ? n.substr(pos) : n.substr(pos, bs - pos);
        size_t after = (bs == std::u16string::npos) ? n.size() : bs;
        while (after < n.size() && n[after] == u'\\') after++;
        auto ieq_a = [](const std::u16string &a, const char *b) {
            size_t l = strlen(b);
            if (a.size() != l) return false;
            for (size_t i = 0; i < l; i++) if (tt_upcase16(a[i]) != tt_upcase16((char16_t)(unsigned char)b[i])) return false;
            return true;
        };
        auto ieq_u = [](const std::u16string &a, const std::u16string &b) {
            if (a.size() != b.size()) return false;
            for (size_t i = 0; i < a.size(); i++) if (tt_upcase16(a[i]) != tt_upcase16(b[i])) return false;
            return true;
        };
        if (ieq_a(seg, "Machine")) {
            *root = (HANDLE)(ULONG_PTR)0x80000002;
            sub = n.substr(after);
            return ST_SUCCESS;
        }
        if (ieq_a(seg, "User")) {
            if (after == n.size()) { *root = (HANDLE)(ULONG_PTR)0x80000003; sub.clear(); return ST_SUCCESS; }
            size_t wbs = n.find(u'\\', after);
            std::u16string who = (wbs == std::u16string::npos) ? n.substr(after) : n.substr(after, wbs - after);
            size_t wafter = (wbs == std::u16string::npos) ? n.size() : wbs;
            while (wafter < n.size() && n[wafter] == u'\\') wafter++;
            std::u16string tail = n.substr(wafter);
            std::u16string me = wide(user_sid_string());
            if (ieq_u(who, me)) { *root = (HANDLE)(ULONG_PTR)0x80000001; sub = tail; return ST_SUCCESS; }
            if (ieq_u(who, me + u"_Classes")) {
                *root = (HANDLE)(ULONG_PTR)0x80000001;
                sub = tail.empty() ? u"Software\\Classes" : (u"Software\\Classes\\" + tail);
                return ST_SUCCESS;
            }
            *root = (HANDLE)(ULONG_PTR)0x80000003;
            sub = n.substr(after);
            return ST_SUCCESS;
        }
        return ST_OBJECT_NAME_NOT_FOUND;
    }
    if (istarts(n, "\\Device\\") || istarts(n, "\\??\\") || istarts(n, "\\DosDevices\\")) return ST_OBJECT_TYPE_MISMATCH;
    return n.find(u'\\', 1) == n.npos ? ST_OBJECT_NAME_NOT_FOUND : ST_OBJECT_PATH_NOT_FOUND;
}
WINAPI NTSTATUS_ reg_status(LONG e)
{
    switch (e) {
    case 0: return ST_SUCCESS;
    case 2: return ST_OBJECT_NAME_NOT_FOUND;
    case 3: return ST_OBJECT_PATH_NOT_FOUND;
    case 5: return ST_ACCESS_DENIED;
    case 6: return ST_INVALID_HANDLE;
    case 19: return (NTSTATUS_)0xC00000A2;     /* ERROR_WRITE_PROTECT: STATUS_MEDIA_WRITE_PROTECTED */
    case 32: return (NTSTATUS_)0xC0000043;     /* ERROR_SHARING_VIOLATION: STATUS_SHARING_VIOLATION */
    case 87: return ST_INVALID_PARAMETER;
    case 112: return (NTSTATUS_)0xC000007F;    /* ERROR_DISK_FULL: STATUS_DISK_FULL */
    case 122: return ST_BUFFER_TOO_SMALL;
    case 1010: return ST_INVALID_HANDLE;       /* ERROR_BADKEY */
    case 161: return (NTSTATUS_)0xC000003B;    /* ERROR_BAD_PATHNAME: STATUS_OBJECT_PATH_SYNTAX_BAD */
    case 183: return ST_OBJECT_NAME_COLLISION;
    case 234: return ST_BUFFER_OVERFLOW;
    case 259: return ST_NO_MORE_ENTRIES;
    case 1009: return (NTSTATUS_)0xC000014C;   /* ERROR_BADDB: STATUS_REGISTRY_CORRUPT */
    case 1016: return (NTSTATUS_)0xC000014D;   /* ERROR_REGISTRY_IO_FAILED: STATUS_REGISTRY_IO_FAILED */
    case 1117: return (NTSTATUS_)0xC0000185;   /* ERROR_IO_DEVICE: STATUS_IO_DEVICE_ERROR */
    case 1018: return (NTSTATUS_)0xC000017C;   /* ERROR_KEY_DELETED */
    case 1021: return (NTSTATUS_)0xC0000181;   /* ERROR_CHILD_MUST_BE_VOLATILE */
    case 206: return (NTSTATUS_)0xC0000106;    /* ERROR_FILENAME_EXCED_RANGE: STATUS_NAME_TOO_LONG (key depth limit) */
    case 1450: return (NTSTATUS_)0xC000009A;   /* ERROR_NO_SYSTEM_RESOURCES: STATUS_INSUFFICIENT_RESOURCES (a full handle table) */
    default: return (NTSTATUS_)tt_sa_status((DWORD)e, (NTSTATUS)ST_UNSUCCESSFUL);
    }
}

} // namespace

/* ================================================================== files */

/* ---- named pipes in the NT namespace (pipe.cpp): \Device\NamedPipe\<name>, \??\pipe\<name>, names
 * relative to the pipe directory, and "" relative to a server end (its instance: unnamed pipes) */
extern HANDLE tt_pipe_nt_dir(DWORD access, bool overlapped, bool inherit, bool dev_only = false);
extern bool tt_pipe_is_dir(const tt_object *o);
extern bool tt_pipe_is_dir_dev(const tt_object *o);
extern bool tt_pipe_client_disconnected(const tt_object *o);
extern void tt_pipe_std_info(tt_object *o, uint64_t *alloc_out, uint64_t *eof_out);
extern void tt_pipe_transfer_pends(tt_object *o);
extern std::string tt_pipe_get_name(const tt_object *o);
extern void tt_pipe_enum(void (*cb)(const char *name, uint32_t cur_inst, uint32_t max_inst, void *ctx), void *ctx);
extern bool tt_pipe_nt_root(HANDLE root, const char *rel, std::string *name, bool *is_dir);
extern NTSTATUS tt_pipe_nt_create(HANDLE *out, DWORD access, ULONG share, const char *name, ULONG disp, ULONG opts, ULONG type, ULONG rmode,
                                  ULONG cmode, ULONG max_inst, ULONG in_quota, ULONG out_quota, const LONGLONG *timeout, bool inherit, bool *existed_out = nullptr, void *sd = nullptr);
extern NTSTATUS tt_pipe_fsctl(HANDLE h, ULONG code, void *in, ULONG inl, void *out, ULONG outl, ULONG_PTR *info, void *ov = nullptr);
extern NTSTATUS tt_pipe_query_info(tt_object *o, int cls, void *buf, ULONG len, ULONG_PTR *info);
extern NTSTATUS tt_pipe_set_info(tt_object *o, int cls, void *buf, ULONG len);
extern int tt_pipe_anon_mode(tt_object *o);
extern uint64_t tt_pipe_anon_export(tt_object *o);
namespace {
/* true when oa names a pipe (or the pipe directory: *name empty) */
bool nt_pipe_name_oa(const tt_oa &oa_in, std::string *name, bool *is_dir, bool *no_slash = nullptr)
{
    if (no_slash) *no_slash = false;
    if (!oa_in.has_name) return false;
    tt_oa oa = oa_in;
    if (expand_dir_root(oa)) return false;
    std::u16string n = oa.name;
    *is_dir = false;
    if (oa.RootDirectory) {
        std::string rel = utf8(n);
        return tt_pipe_nt_root(oa.RootDirectory, rel.c_str(), name, is_dir) && (*is_dir ? (*is_dir = rel.empty(), true) : true);
    }
    size_t skip = 0;
    if (istarts(n, "\\Device\\NamedPipe")) skip = 17;
    else if (istarts(n, "\\??\\pipe")) skip = 8;
    else if (istarts(n, "\\GLOBAL??\\pipe")) skip = 14;
    else if (istarts(n, "\\DosDevices\\pipe")) skip = 16;
    else return false;
    if (n.size() > skip && n[skip] != u'\\') return false;   /* \Device\NamedPipeX, \??\pipeX */
    if (no_slash && n.size() == skip) *no_slash = true;
    std::u16string rest = n.substr(skip);
    if (!rest.empty() && rest[0] == u'\\') rest = rest.substr(1);
    *name = utf8(rest);
    *is_dir = rest.empty();
    return true;
}
}
static WINAPI NTSTATUS_ tt_NtCreateNamedPipeFile(HANDLE *out, ULONG access, OBJECT_ATTRIBUTES_ *oa, IOSB *io, ULONG share, ULONG disp, ULONG opts,
                                                 ULONG type, ULONG rmode, ULONG cmode, ULONG max_inst, ULONG in_quota, ULONG out_quota, LONGLONG *timeout)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return (NTSTATUS_)pst;
    if (!tt_probe_write_iosb(io, &pst)) return (NTSTATUS_)pst;
    if (!oa) return ST_INVALID_PARAMETER;
    tt_oa oac;
    if (!tt_probe_oa(oa, oac, &pst)) return (NTSTATUS_)pst;
    if (oac.SecurityDescriptor && !tt_probe_sd_read(oac.SecurityDescriptor, &pst)) return (NTSTATUS_)pst;
    int64_t tval = 0;
    if (timeout && !tt_probe_read_i64(timeout, &tval, &pst)) return (NTSTATUS_)pst;
    /* Win11 26100 (ntdll:om:172,181): native x64 leaves *out untouched on failure; WoW64 thunk zeroes it. */
#if !TT_64
    { HANDLE zero = NULL; if (!tt_poke_copy(out, &zero, sizeof zero)) return ST_ACCESS_VIOLATION; }
#endif
    if (!oac.has_name) return io->Status = oac.RootDirectory ? ST_OBJECT_NAME_INVALID : (NTSTATUS_)0xC000003B /* STATUS_OBJECT_PATH_SYNTAX_BAD */;
    OBJECT_ATTRIBUTES_ oa_raw;
    if (!tt_probe_read_val(oa, &oa_raw, &pst)) return (NTSTATUS_)pst;
    if (oa_raw.ObjectName) {
        UNICODE_STRING raw_us;
        if (!tt_probe_read_val(oa_raw.ObjectName, &raw_us, &pst)) return (NTSTATUS_)pst;
        if ((raw_us.Length & 1) || raw_us.Length >= 0xFFFE) return io->Status = ST_OBJECT_NAME_INVALID;
    }
    if (oac.name.size() >= 0x7FFFu) return io->Status = ST_OBJECT_NAME_INVALID;
    if (NTSTATUS_ dst = expand_dir_root(oac)) return io->Status = dst;
    if (!oac.RootDirectory && oac.name.empty()) return io->Status = (NTSTATUS_)0xC000003B /* STATUS_OBJECT_PATH_SYNTAX_BAD */;
    if (oac.RootDirectory) {
        tt::Ref rr;
        if (NTSTATUS_ rst = tt_nt_ref(oac.RootDirectory, 0, rr)) return io->Status = rst;
        if (tt_pipe_is_dir_dev(rr.get())) return io->Status = ST_OBJECT_NAME_INVALID;
    }
    std::string name; bool dir;
    if (!nt_pipe_name_oa(oac, &name, &dir)) return io->Status = ST_OBJECT_NAME_INVALID;
    if (dir && !oac.RootDirectory) return io->Status = ST_OBJECT_NAME_INVALID;
    if (!access) return io->Status = ST_ACCESS_DENIED;
    HANDLE h = NULL;
    bool existed = false;
    NTSTATUS_ st = tt_pipe_nt_create(&h, access, share, name.c_str(), disp, opts, type, rmode, cmode, max_inst, in_quota, out_quota, timeout ? &tval : NULL, (oac.Attributes & 2) != 0, &existed, oac.SecurityDescriptor);
    if (!st) {
        tt::Ref ph = tt::handle(h, TT_OBJ_FILE);
        if (!tt_poke_copy(out, &h, sizeof h)) {
            if (ph) tt_handle_close_if(h, ph.get());
            return ST_ACCESS_VIOLATION;
        }
    }
    io->Status = st;
    io->Information = st ? 0 : (existed ? 1 /* FILE_OPENED */ : 2 /* FILE_CREATED */);
    return st;
}
/* OBJ_DONT_REPARSE: a reparse point (any symlink but Titania's own case/prefix aliases) on the part of the path this open parses -- the
 * name below RootDirectory, else what follows the drive -- fails it with STATUS_REPARSE_POINT_ENCOUNTERED; the last
 * component may be one when FILE_OPEN_REPARSE_POINT opens it as itself (bug: ignored, so Go's os.Root and RemoveAll,
 * which rely on it, walked through a directory link: RemoveAll of a tree with a link to "\" reached the host's /; and
 * file links were followed, so os.Root read outside its root). The open itself then uses O_NOFOLLOW (tt_file_create_sa),
 * so a link swapped into the last component after this walk fails too. */
static __attribute__((noinline, cold)) NTSTATUS_ dont_reparse(const tt_oa &oac, const std::u16string &path, bool open_link)
{
    const std::u16string &rel = oac.RootDirectory ? oac.name : path;
    size_t off = (!oac.RootDirectory && istarts(rel, "\\\\?\\")) ? 4 : 0;
    size_t i = oac.RootDirectory ? 0 : (rel.size() >= off + 3 && rel[off + 1] == u':' && rel[off + 2] == u'\\') ? off + 3 : rel.size();   /* (UNC, devices: not ours) */
    size_t k = 0;   /* the components of the parsed part, as the host path ends with them */
    while (i < rel.size()) {
        size_t e = rel.find(u'\\', i);
        if (e == std::u16string::npos) e = rel.size();
        std::u16string c = rel.substr(i, e - i);
        if (c == u"..") k -= k > 0; else if (!c.empty() && c != u".") k++;
        i = e + 1;
    }
    if (!k) return 0;
    std::string w = utf8(path);
    char *u = tt_win_to_unix(w.c_str());
    if (!u) return 0;
    std::string up(u);
    free(u);
    while (up.size() > 1 && up.back() == '/') up.pop_back();
    NTSTATUS_ st = 0;
    for (size_t n = 0; n < k && !st; n++) {
        struct stat ls, ts;
        if (!(n == 0 && open_link) && !lstat(up.c_str(), &ls) && S_ISLNK(ls.st_mode)) {
            int kind = tt_link_kind(up.c_str(), &ts, nullptr);
            if (kind != TT_LINK_PLAIN) st = (NTSTATUS_)0xC000050B;   /* STATUS_REPARSE_POINT_ENCOUNTERED */
        }
        size_t cut = up.rfind('/');
        if (cut == std::string::npos || cut == 0) break;
        up.resize(cut);
    }
    return st;
}
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_create_file_impl(HANDLE *out, DWORD access, OBJECT_ATTRIBUTES_ *oa, IOSB *io_out, LONGLONG *alloc, ULONG attrs, ULONG share, ULONG disp, ULONG opts, void *ea, ULONG ealen, bool is_open, bool probe_out = true)
{
    struct GleGuard {
        DWORD saved = tt_get_last_error();
        ~GleGuard() { tt_set_last_error(saved); }
    } gle_guard;
    NTSTATUS pst = 0;
    if (probe_out) {
        if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return (NTSTATUS_)pst;
        if (!tt_probe_write_iosb(io_out, &pst)) return (NTSTATUS_)pst;
    } else if (!out || !io_out) {
        return ST_ACCESS_VIOLATION;
    }
    if (!oa) return ST_INVALID_PARAMETER;
    /* the caller's IO_STATUS_BLOCK is written by a successful open only (sweep183 open.*) */
    struct IoOnSuccess {
        IOSB *to, v = { { (NTSTATUS_)0xC0000001 }, 0 };
        ~IoOnSuccess() { if (v.Status >= 0) tt_iosb_store(to, v.Status, v.Information); }
    } iosb = { io_out };
    IOSB *const io = &iosb.v;
    if (NTSTATUS_ st = oa_misaligned(oa)) return st;
    tt_oa oac;
    if (!tt_probe_oa(oa, oac, &pst)) return (NTSTATUS_)pst;
    if (is_open) oac.SecurityDescriptor = NULL;   /* NtOpenFile ignores oa->SecurityDescriptor */
    else if (oac.SecurityDescriptor && !tt_probe_sd_read(oac.SecurityDescriptor, &pst)) return (NTSTATUS_)pst;
    int64_t aval = 0;
    if (alloc && !tt_probe_read_i64(alloc, &aval, &pst)) return (NTSTATUS_)pst;
    if (ealen && !tt_probe_read_range(ea, ealen, &pst)) return (NTSTATUS_)pst;
    /* Win11 26100 (ntdll:om:197,206): native x64 leaves *out untouched on failure; WoW64 thunk zeroes it. */
#if !TT_64
    { HANDLE zero = NULL; if (!tt_poke_copy(out, &zero, sizeof zero)) return ST_ACCESS_VIOLATION; }
#endif
    if (disp > 5) return io->Status = ST_INVALID_PARAMETER;
    if (share & ~7u) return io->Status = ST_INVALID_PARAMETER;
    if (opts & ~0x00FFFFFFu) return io->Status = ST_INVALID_PARAMETER;
    if ((opts & 0x41u) == 0x41u /* FILE_DIRECTORY_FILE | FILE_NON_DIRECTORY_FILE */) return io->Status = ST_INVALID_PARAMETER;
    if ((opts & 0x30u) == 0x30u /* FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT */) return io->Status = ST_INVALID_PARAMETER;
    if ((opts & 0x1u /* FILE_DIRECTORY_FILE */) && (disp == 0 || disp == 4 || disp == 5)) return io->Status = ST_INVALID_PARAMETER;
    {
        DWORD eff_acc = tt_file_access(access);
        /* Win11 IopCreateFile checks SYNCHRONIZE on raw DesiredAccess (before generic mapping) for FILE_SYNCHRONOUS_IO_*. */
        if ((opts & 0x30u) && !(access & 0x00100000u /* SYNCHRONIZE */)) return io->Status = ST_INVALID_PARAMETER;
        if ((opts & 0x1000u /* FILE_DELETE_ON_CLOSE */) && !(eff_acc & 0x00010000u /* DELETE */)) return io->Status = ST_INVALID_PARAMETER;
    }
    /* FILE_OPEN_BY_FILE_ID: 8-byte inode ID relative to a volume or directory RootDirectory handle */
    if (opts & 0x2000) {
        if (!oac.RootDirectory || !oac.has_name || oac.name.size() * 2 != 8)
            return io->Status = ST_INVALID_PARAMETER;
        if (access == 0) return io->Status = ST_ACCESS_DENIED;
        {
            if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
                return io->Status = (NTSTATUS_)0xC0000061 /* STATUS_PRIVILEGE_NOT_HELD */;
        }
        typedef HANDLE (WINAPI *ofbi_t)(HANDLE, const void *, DWORD, DWORD, void *, DWORD);
        static void *ofbi_slot = nullptr;
        auto ofbi = (ofbi_t)tt_cached_builtin(&ofbi_slot, "kernel32", "OpenFileById");
        if (!ofbi) return io->Status = (NTSTATUS_)0xC00000BB;
        struct { DWORD sz, type; ULONGLONG id, pad; } desc = { 24, 0, 0, 0 };
        memcpy(&desc.id, oac.name.data(), 8);
        DWORD flags = 0x02000000u /* FILE_FLAG_BACKUP_SEMANTICS */;
        if (!(opts & 0x30u)) flags |= 0x40000000u;
        if (opts & 0x1000u) flags |= 0x04000000u;
        if (opts & 0x200000u) flags |= 0x00200000u;
        if (opts & 0x2u) flags |= 0x80000000u;   /* write through, sequential, no buffering: as below */
        if (opts & 0x4u) flags |= 0x08000000u;
        if (opts & 0x8u) flags |= 0x20000000u;
        struct { DWORD n; void *sd; BOOL inherit; } sa = { sizeof sa, oac.SecurityDescriptor, (oac.Attributes & 2) != 0 };
        DWORD saved_err = tt_get_last_error();
        HANDLE h = ofbi(oac.RootDirectory, &desc, access, share, (sa.sd || sa.inherit) ? &sa : NULL, flags);
        DWORD ofbi_err = tt_get_last_error();
        tt_set_last_error(saved_err);
        if (h == (HANDLE)(LONG_PTR)-1) return io->Status = win32_to_status(ofbi_err);
        tt::Ref fobj = tt::handle(h, TT_OBJ_FILE);
        if (fobj) {
            if ((opts & 0x40u) && fobj->u.file.is_dir) { fobj->u.file.delete_on_close = false; tt_handle_close_if(h, fobj.get()); return io->Status = ST_FILE_IS_A_DIRECTORY; }
            if ((opts & 0x1u) && !fobj->u.file.is_dir) { fobj->u.file.delete_on_close = false; tt_handle_close_if(h, fobj.get()); return io->Status = ST_NOT_A_DIRECTORY; }
            if (opts & 0x10u) tt_file_set_mode_extra(fobj.get(), 0x10u);
            if (!(access & 0x02000000u /* MAXIMUM_ALLOWED */))
                tt_handle_set_access(h, tt_file_access(access | ((opts & 0x1000u) ? 0x00010000u : 0)) | (access & 0x01000000u) | 0x00800000u);
        }
        if (!tt_poke_copy(out, &h, sizeof h)) {
            if (fobj) { fobj->u.file.delete_on_close = false; tt_handle_close_if(h, fobj.get()); }
            return io->Status = ST_ACCESS_VIOLATION;
        }
        io->Information = 1;
        return io->Status = ST_SUCCESS;
    }
    if (oac.RootDirectory && oac.has_name && oac.name.empty() && tt_console_is_any_handle(oac.RootDirectory)) {
        return io->Status = (NTSTATUS_)0xC0000225 /* STATUS_NOT_FOUND */;
    }
    if (!oac.RootDirectory && oac.has_name && istarts(oac.name, "\\Device\\ConDrv\\")) {
        std::u16string sub = oac.name.substr(15);
        int ckind = 0;
        if (sub.size() == 5 && istarts(sub, "Input")) ckind = TT_CONDRV_IN_KIND;
        else if (sub.size() == 6 && istarts(sub, "Output")) ckind = TT_CONDRV_OUT_KIND;
        else if (sub.size() == 6 && istarts(sub, "Server")) ckind = TT_CONDRV_SRV_KIND;
        else if (sub.size() == 9 && istarts(sub, "CurrentIn")) ckind = TT_CONDRV_IN_KIND;
        else if (sub.size() == 10 && istarts(sub, "CurrentOut")) ckind = TT_CONDRV_OUT_KIND;
        if (ckind) {
            if (ckind != TT_CONDRV_SRV_KIND && !tt_console_attached())
                return io->Status = ST_INVALID_HANDLE;
            HANDLE h = tt_console_open_condrv(ckind, (oac.Attributes & 2 /* OBJ_INHERIT */) != 0, tt_file_access(access));
            if (!h) return io->Status = (NTSTATUS_)0xC000009A;
            tt::Ref co = tt::handle(h, 0);
            if (!tt_poke_copy(out, &h, sizeof h)) {
                if (co) tt_handle_close_if(h, co.get());
                return io->Status = ST_ACCESS_VIOLATION;
            }
            io->Information = 1;
            return io->Status = ST_SUCCESS;
        }
    }
    if (NTSTATUS_ dst = expand_dir_root(oac)) return io->Status = dst;
    {
        std::string pipe; bool pdir, no_slash = false;
        if (nt_pipe_name_oa(oac, &pipe, &pdir, &no_slash)) {   /* the pipe directory, or the client end of a pipe */
            {
                if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
                    return io->Status = (NTSTATUS_)0xC0000061 /* STATUS_PRIVILEGE_NOT_HELD */;
            }
            HANDLE h;
            if (pdir) {
                h = tt_pipe_nt_dir(access, !(opts & 0x30 /* FILE_SYNCHRONOUS_IO_* */), (oac.Attributes & 2 /* OBJ_INHERIT */) != 0, no_slash);
                if (!h || h == (HANDLE)(LONG_PTR)-1) return io->Status = (NTSTATUS_)0xC000009A;
                if (no_slash) {
                    extern void tt_pipe_dir_no_slash_add(const tt_object *o);
                    if (tt::Ref po = tt::handle(h, TT_OBJ_FILE)) tt_pipe_dir_no_slash_add(po.get());
                }
            }
            else {
                extern HANDLE tt_file_create_sa(const char *n, DWORD a, DWORD s, const void *sa, DWORD d, DWORD f, bool strict_trunc, bool nofollow, const struct stat *made);
                std::string w = "\\\\.\\pipe\\" + pipe;
                struct { DWORD n; void *sd; BOOL inherit; } sa = { sizeof sa, NULL, (oac.Attributes & 2) != 0 };
                DWORD f = (opts & 0x30) ? 0 : 0x40000000 /* FILE_FLAG_OVERLAPPED */;
                if (const BYTE *q = (const BYTE *)oac.SecurityQualityOfService) {   /* back to CreateFile's SECURITY_SQOS_* flags */
                    BYTE sqos[12];
                    if (!tt_probe_read_range(q, sizeof sqos, &pst)) return io->Status = (NTSTATUS_)pst;
                    if (!tt_peek_copy(sqos, q, sizeof sqos)) return io->Status = ST_ACCESS_VIOLATION;
                    DWORD level; memcpy(&level, sqos + 4, 4);
                    f |= 0x00100000u | (level & 3) << 16 | (sqos[8] ? 0x00040000u : 0) | (sqos[9] ? 0x00080000u : 0);
                }
                h = tt_file_create_sa(w.c_str(), access, share, &sa, 3, f, false, false, nullptr);
                if (h == (HANDLE)(LONG_PTR)-1) {
                    DWORD e = tt_get_last_error();
                    return io->Status = e == 231 ? (NTSTATUS_)0xC00000AC /* PIPE_NOT_AVAILABLE */ : e == 2 ? ST_OBJECT_NAME_NOT_FOUND : win32_to_status(e);
                }
            }
            tt::Ref po = tt::handle(h, TT_OBJ_FILE);
            if (po) {
                DWORD eff = (!pdir && (access & 0x02000000u /* MAXIMUM_ALLOWED */))
                    ? (po->u.file.access | (access & 0x01000000u))
                    : (tt_file_access(access) | (access & 0x01000000u));
                po->u.file.access = eff;
                tt_handle_set_access(h, eff | 0x00800000u);
                if (opts & 0x10u /* FILE_SYNCHRONOUS_IO_ALERT */) {
                    tt_file_set_mode_extra(po.get(), 0x10u);
                    if (po->u.file.pipe) {
                        extern void tt_pipe_set_alertable(tt_pipe *p, bool on);
                        tt_pipe_set_alertable(po->u.file.pipe, true);
                    }
                }
            }
            if (!tt_poke_copy(out, &h, sizeof h)) {
                if (po) tt_handle_close_if(h, po.get());
                return io->Status = ST_ACCESS_VIOLATION;
            }
            io->Information = 1;   /* FILE_OPENED */
            return io->Status = ST_SUCCESS;
        }
        if (oac.RootDirectory) {
            if (tt::Ref rr = tt::handle(oac.RootDirectory, TT_OBJ_FILE); rr && rr->u.file.pipe)
                return io->Status = ST_OBJECT_NAME_INVALID;
        }
    }
    {   /* \Device\Afd and anything below it: the socket driver (ws2_32_afd.cpp) */
        extern HANDLE tt_afd_open(bool inherit);
        if (!oac.RootDirectory && istarts(oac.name, "\\Device\\Afd") && (oac.name.size() == 11 || oac.name[11] == u'\\')) {
            HANDLE h = tt_afd_open((oac.Attributes & 2 /* OBJ_INHERIT */) != 0);
            if (!h) return io->Status = (NTSTATUS_)0xC000009A;   /* STATUS_INSUFFICIENT_RESOURCES */
            tt::Ref ao = tt::handle(h, TT_OBJ_FILE);
            if (ao) {
                ao->u.file.overlapped = (opts & 0x30u) == 0;
                if (opts & 0x10u /* FILE_SYNCHRONOUS_IO_ALERT */) tt_file_set_mode_extra(ao.get(), 0x10u);
            }
            if (!tt_poke_copy(out, &h, sizeof h)) {
                if (ao) tt_handle_close_if(h, ao.get());
                return io->Status = ST_ACCESS_VIOLATION;
            }
            io->Information = 0;
            return io->Status = ST_SUCCESS;
        }
    }
    if (!oac.RootDirectory && istarts(oac.name, "\\Device\\DeviceApi\\CMApi") && oac.name.size() == 23) {
        {
            if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
                return io->Status = (NTSTATUS_)0xC0000061 /* STATUS_PRIVILEGE_NOT_HELD */;
        }
        tt_object *o = tt_object_new(TT_OBJ_FILE);
        if (!o) return io->Status = (NTSTATUS_)0xC000009A;   /* STATUS_INSUFFICIENT_RESOURCES */
        o->u.file.fd = -1;
        o->u.file.access = tt_file_access(access) | (access & 0x01000000u);
        o->u.file.overlapped = !(opts & 0x30 /* FILE_SYNCHRONOUS_IO_ALERT | NONALERT */);
        if (!cmapi_add(o)) { tt_object_release(o); return io->Status = (NTSTATUS_)0xC000009A; }
        __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
        tt::Ref hold(o);
        HANDLE h = tt_handle_alloc_flags_access(o, (oac.Attributes & 2 /* OBJ_INHERIT */) ? 1u : 0u, o->u.file.access | 0x00800000u);
        if (!h) { tt_object_release(o); return io->Status = (NTSTATUS_)0xC000009A; }
        if (!tt_poke_copy(out, &h, sizeof h)) {
            tt_handle_close_if(h, hold.get());
            return io->Status = ST_ACCESS_VIOLATION;
        }
        io->Information = 1;   /* FILE_OPENED */
        return io->Status = ST_SUCCESS;
    }
    if (!oac.RootDirectory && istarts(oac.name, "\\Device\\{") && oac.name.size() == 46 && oac.name.back() == u'}') {
        std::string want;
        want.reserve(38);
        bool ascii_ok = true;
        for (size_t k = 8; k < oac.name.size(); k++) {
            if (oac.name[k] > 0x7Fu) { ascii_ok = false; break; }
            want.push_back((char)oac.name[k]);
        }
        if (ascii_ok) {
            auto list = tt_net::interfaces();
            for (const auto &ifc : list) {
                std::string gs = tt_net::guid_str(tt_net::guid_of(ifc.name));
                if (strcasecmp(gs.c_str(), want.c_str()) != 0) continue;
                {
                    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
                        return io->Status = (NTSTATUS_)0xC0000061 /* STATUS_PRIVILEGE_NOT_HELD */;
                }
                tt_object *o = tt_object_new(TT_OBJ_FILE);
                if (!o) return io->Status = (NTSTATUS_)0xC000009A;
                o->u.file.fd = -1;
                o->u.file.access = tt_file_access(access) | (access & 0x01000000u);
                o->u.file.overlapped = !(opts & 0x30 /* FILE_SYNCHRONOUS_IO_ALERT | NONALERT */);
                ndis_dev_entry nd = {};
                nd.media_type = ifc.wireless ? 16u /* NdisMediumNative802_11 */ : 0u /* NdisMedium802_3 */;
                nd.maclen = (uint8_t)std::min(ifc.maclen, 8);
                if (nd.maclen) memcpy(nd.mac, ifc.mac, nd.maclen);
                nd.guid = wide(gs);
                if (!ndis_add(o, std::move(nd))) { tt_object_release(o); return io->Status = (NTSTATUS_)0xC000009A; }
                extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
                __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
                tt::Ref hold(o);
                HANDLE h = tt_handle_alloc_flags_access(o, (oac.Attributes & 2 /* OBJ_INHERIT */) ? 1u : 0u, o->u.file.access | 0x00800000u);
                if (!h) { tt_object_release(o); return io->Status = (NTSTATUS_)0xC000009A; }
                if (!tt_poke_copy(out, &h, sizeof h)) {
                    tt_handle_close_if(h, hold.get());
                    return io->Status = ST_ACCESS_VIOLATION;
                }
                io->Information = 1;   /* FILE_OPENED */
                return io->Status = ST_SUCCESS;
            }
        }
    }
    if (oac.RootDirectory && oac.has_name && oac.name.empty() && !(opts & 0x200000u /* FILE_OPEN_REPARSE_POINT */)) {
        if (tt::Ref rr = tt::handle(oac.RootDirectory, TT_OBJ_FILE); rr && rr->u.file.link == TT_FILE_LINK)
            return io->Status = (NTSTATUS_)0xC0000278 /* STATUS_IO_REPARSE_DATA_INVALID */;
    }
    std::u16string path;
    NTSTATUS_ st = nt_to_win32_oa(oac, path);
    if (st) { io->Status = st; return st; }
    if ((oac.Attributes & 0x1000 /* OBJ_DONT_REPARSE */) && (st = dont_reparse(oac, path, (opts & 0x200000) != 0))) return io->Status = st;
    if (access == 0) return io->Status = ST_ACCESS_DENIED;
    {
        if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
            return io->Status = (NTSTATUS_)0xC0000061 /* STATUS_PRIVILEGE_NOT_HELD */;
    }
    extern HANDLE tt_file_create_sa(const char *n, DWORD a, DWORD s, const void *sa, DWORD d, DWORD f, bool strict_trunc, bool nofollow, const struct stat *made);
    extern DWORD tt_file_get_attrs_w(const WCHAR *p);
    extern BOOL tt_dir_create_w(const WCHAR *p, void *sa, struct stat *made);
    static const DWORD win_disp[6] = { 2 /* SUPERSEDE: CREATE_ALWAYS */, 3 /* OPEN: OPEN_EXISTING */, 1 /* CREATE: CREATE_NEW */,
                                       4 /* OPEN_IF: OPEN_ALWAYS */, 5 /* OVERWRITE: TRUNCATE_EXISTING */, 2 /* OVERWRITE_IF: CREATE_ALWAYS */ };
    /* a device ("\\.\C:", "\\.\PhysicalDrive0", the volume "\\?\Volume{G}" without '\'): exists, its driver (CreateFileW,
     * diskdev.cpp) decides; never the attributes of the drive's root (bug: "\??\C:" with FILE_NON_DIRECTORY_FILE was
     * STATUS_FILE_IS_A_DIRECTORY, XignCode's volume open in Black Desert) */
    bool dev = istarts(path, "\\\\.\\") || (istarts(path, "\\\\?\\Volume{") && path.size() == 48);
    DWORD before = dev ? 0xFFFFFFFF : tt_file_get_attrs_w((const WCHAR *)path.c_str());
    if (!dev && before == 0xFFFFFFFF && (opts & 0x1 /* FILE_DIRECTORY_FILE */) && path.size() > 3 && path.back() == u'\\') {
        std::u16string stripped = path;
        while (stripped.size() > 3 && stripped.back() == u'\\') stripped.pop_back();
        if (!stripped.empty() && stripped.back() != u':') {
            DWORD sb = tt_file_get_attrs_w((const WCHAR *)stripped.c_str());
            if (sb != 0xFFFFFFFF && !(sb & 0x10)) return io->Status = disp == 2 ? ST_OBJECT_NAME_COLLISION : ST_NOT_A_DIRECTORY;
        }
    }
    bool exists = before != 0xFFFFFFFF || dev, is_dir = before != 0xFFFFFFFF && (before & 0x10);
    if ((opts & 0x40 /* FILE_NON_DIRECTORY_FILE */) && is_dir) return io->Status = ST_FILE_IS_A_DIRECTORY;
    if ((opts & 0x1 /* FILE_DIRECTORY_FILE */) && !dev && exists && !is_dir) return io->Status = disp == 2 ? ST_OBJECT_NAME_COLLISION /* (sweep116 create.file.DIRECTORY.*) */ : ST_NOT_A_DIRECTORY;
    const bool dir_link = is_dir && (before & 0x400 /* FILE_ATTRIBUTE_REPARSE_POINT */);
    /* a link: file.cpp says, the target may be missing or the link loop. FILE_SUPERSEDE makes the target, as FILE_CREATE does (sweep183 open.*) */
    const bool asks_target = dir_link && !(opts & 0x200000 /* FILE_OPEN_REPARSE_POINT */);
    if (is_dir && !asks_target && (disp == 0 || disp == 4 || disp == 5)) return io->Status = ST_OBJECT_NAME_COLLISION;
    if (asks_target && disp == 0) disp = 2;
    DWORD flags = (attrs & 0x7fff) | 0x02000000 /* FILE_FLAG_BACKUP_SEMANTICS: directories open too */;
    if (!(opts & 0x30u /* FILE_SYNCHRONOUS_IO_* */)) flags |= 0x40000000u /* FILE_FLAG_OVERLAPPED */;
    if (opts & 0x1000) flags |= 0x04000000;   /* FILE_DELETE_ON_CLOSE */
    if (opts & 0x2) flags |= 0x80000000;      /* FILE_WRITE_THROUGH: FILE_FLAG_WRITE_THROUGH */
    if (opts & 0x4) flags |= 0x08000000;      /* FILE_SEQUENTIAL_ONLY: FILE_FLAG_SEQUENTIAL_SCAN */
    if (opts & 0x8) flags |= 0x20000000;      /* FILE_NO_INTERMEDIATE_BUFFERING: FILE_FLAG_NO_BUFFERING */
    if (opts & 0x200000) flags |= 0x00200000; /* FILE_OPEN_REPARSE_POINT: FILE_FLAG_OPEN_REPARSE_POINT (a link itself) */
    /* ObjectAttributes' security descriptor: what a new file or directory keeps */
    struct { DWORD n; void *sd; BOOL inherit; } sa = { sizeof sa, oac.SecurityDescriptor, (oac.Attributes & 2 /* OBJ_INHERIT */) != 0 };
    struct stat made = {};
    if ((opts & 0x1) && !exists && (disp == 2 || disp == 3)) {   /* create a directory */
        if (!tt_dir_create_w((const WCHAR *)path.c_str(), sa.sd ? &sa : NULL, &made)) return io->Status = win32_to_status(tt_get_last_error());
        disp = 1;
        sa.sd = NULL;   /* kept already */
    }
    /* FILE_SUPERSEDE replaces even a read-only existing file (NT semantics vs CreateFile CREATE_ALWAYS). */
    bool cleared_ro = false;
    if (disp == 0 && exists && !is_dir && !dev && (before & 1u /* FILE_ATTRIBUTE_READONLY */)) {
        extern BOOL tt_set_file_attrs_w(const WCHAR *p, DWORD a);
        cleared_ro = tt_set_file_attrs_w((const WCHAR *)path.c_str(), (before & ~1u) ? (before & ~1u) : 0x80u) != 0;
    }
    bool has_teb = tt_thread_has_teb();
    NTSTATUS_ saved_last_st = has_teb ? TEB_FIELD(NTSTATUS_, TT_64 ? 0x1250 : 0xBF4) : 0;
    if (has_teb) TEB_FIELD(NTSTATUS_, TT_64 ? 0x1250 : 0xBF4) = 0;
    std::string upath = utf8(path);
    HANDLE h = tt_file_create_sa(upath.c_str(), access, share, (sa.sd || sa.inherit) ? &sa : NULL, win_disp[disp], flags, false, (oac.Attributes & 0x1000 /* OBJ_DONT_REPARSE */) != 0, made.st_ino ? &made : nullptr);
    const bool made_target = dir_link && (disp == 2 || (disp == 3 && tt_get_last_error() != 183 /* ERROR_ALREADY_EXISTS */));   /* through a dangling link */
    NTSTATUS_ cf_st = has_teb ? TEB_FIELD(NTSTATUS_, TT_64 ? 0x1250 : 0xBF4) : 0;
    if (has_teb) TEB_FIELD(NTSTATUS_, TT_64 ? 0x1250 : 0xBF4) = saved_last_st;
    if (h == (HANDLE)(LONG_PTR)-1) {
        if (cleared_ro) {
            extern BOOL tt_set_file_attrs_w(const WCHAR *p, DWORD a);
            DWORD saved_e = tt_get_last_error();
            tt_set_file_attrs_w((const WCHAR *)path.c_str(), before);
            tt_set_last_error(saved_e);
        }
        if (asks_target && disp == 4 && cf_st == ST_INVALID_PARAMETER) return io->Status = ST_OBJECT_NAME_COLLISION;   /* the target is there (CreateFileW: 87) */
        return io->Status = (cf_st < 0 && ((uint32_t)cf_st >> 16) != 0xC007u) ? cf_st : win32_to_status(tt_get_last_error());
    }
    if ((disp == 0 || disp == 4 || disp == 5) && exists && !is_dir && !dev && (attrs & 1u)) {
        extern BOOL tt_set_file_attrs_w(const WCHAR *p, DWORD a);
        tt_set_file_attrs_w((const WCHAR *)path.c_str(), (attrs & 0x7FFFu) | 0x20u);
    }
    /* CreateFileW adds SYNCHRONIZE | FILE_READ_ATTRIBUTES; NtCreateFile/NtOpenFile grant only what the caller asked for. */
    {
        tt::Ref hobj = tt::handle(h, 0);
        tt_object *fobj = (hobj && hobj->type == TT_OBJ_FILE) ? hobj.get() : nullptr;
        if (fobj && (opts & 0x10u /* FILE_SYNCHRONOUS_IO_ALERT */))
            tt_file_set_mode_extra(fobj, 0x10u);
        if (fobj && fobj->u.file.pipe && (opts & 0x10 /* FILE_SYNCHRONOUS_IO_ALERT */)) {
            extern void tt_pipe_set_alertable(tt_pipe *p, bool on);
            tt_pipe_set_alertable(fobj->u.file.pipe, true);
        } else if (fobj && !fobj->u.file.pipe && !fobj->u.file.hid && !fobj->u.file.xusb &&
            !fobj->u.file.comm && !fobj->u.file.disk && fobj->u.file.fd > 2) {
            DWORD nt_acc = tt_file_access(access | ((opts & 0x1000 /* FILE_DELETE_ON_CLOSE */) ? 0x00010000u : 0)) | (access & 0x01000000u);
            tt_handle_set_access(h, nt_acc | 0x00800000u /* TT_ACCESS_TRACKED */);
        }
        if (!tt_poke_copy(out, &h, sizeof h)) {
            if (fobj && exists) fobj->u.file.delete_on_close = false;
            if (hobj) tt_handle_close_if(h, hobj.get());
            return io->Status = ST_ACCESS_VIOLATION;
        }
    }
    io->Status = ST_SUCCESS;
    io->Information = dev ? 0 : !exists || made_target ? 2 /* FILE_CREATED */ : disp == 0 ? 0 /* SUPERSEDED */ : (disp == 4 || disp == 5) ? 3 /* OVERWRITTEN */ : 1 /* FILE_OPENED */;
    return ST_SUCCESS;
}
static __attribute__((noinline, cold)) void trace_file_open(NTSTATUS_ st, const void *ra, HANDLE *, DWORD access, OBJECT_ATTRIBUTES_ *oa, IOSB *, LONGLONG *,
                                                            ULONG, ULONG, ULONG disp, ULONG opts, void *, ULONG, bool is_open, bool)
{
    static thread_local uint32_t count;
    constexpr uint32_t LIMIT = 2000;
    const bool live = tt_trace_syscalls || tt_debug >= 2;
    if (st >= 0 && (!live || count > LIMIT)) return;
    const void *caller = tt_sud_unwrap_caller(ra);
    if (tt_code_is_titania(caller)) return;
    DWORD saved_err = tt_get_last_error();
    std::string pstr = "(null)";
    if (oa) {
        NTSTATUS pst = 0;
        tt_oa oac;
        if (!tt_probe_oa(oa, oac, &pst, false)) {
            pstr = "(bad-oa)";
        } else if (!oac.has_name) {
            pstr = oac.RootDirectory ? "(root-only)" : "(no-name)";
        } else {
            std::u16string wpath;
            if (nt_to_win32_oa(oac, wpath) == ST_SUCCESS && !wpath.empty())
                pstr = utf8(tt_win_path_is_prefixed_disk(wpath.c_str(), wpath.size()) ? wpath.substr(4) : wpath);
            else
                pstr = utf8(oac.name);
            if (pstr.size() > 260) { pstr.resize(257); pstr += "..."; }
        }
    }
    if (tt_debug) {
        if (st < 0)
            tt_diag_note_fail_slow(is_open ? "open" : "file", pstr.c_str(), (uint32_t)st, caller);
        extern WINAPI void tt_diag_note_activity(const char *kind, const char *path, DWORD access, DWORD disp, uint32_t status);
        tt_diag_note_activity(st >= 0 ? "ntopen" : "ntopen-err", pstr.c_str(), access, disp, (uint32_t)st);
    }
    if (!live || count > LIMIT) { tt_set_last_error(saved_err); return; }
    uint32_t n = count++;
    if (n >= LIMIT) {
        if (n == LIMIT) tt_log("NtCreateFile/NtOpenFile: trace limit (%u) reached on this thread, suppressing further lines\n", LIMIT);
        tt_set_last_error(saved_err);
        return;
    }
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(caller, c, sizeof c);
    if (is_open)
        tt_log("NtOpenFile(path=%s, access=0x%x, opts=0x%x) -> 0x%x from %s\n", pstr.c_str(), (unsigned)access, (unsigned)opts, (unsigned)st, c);
    else
        tt_log("NtCreateFile(path=%s, access=0x%x, opts=0x%x, disp=%u) -> 0x%x from %s\n", pstr.c_str(), (unsigned)access, (unsigned)opts, (unsigned)disp, (unsigned)st, c);
    tt_set_last_error(saved_err);
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtCreateFile(HANDLE *out, DWORD access, OBJECT_ATTRIBUTES_ *oa, IOSB *io, LONGLONG *alloc, ULONG attrs, ULONG share, ULONG disp, ULONG opts, void *ea, ULONG ealen)
{
    return TT_TRACED(nt_create_file_impl, trace_file_open, out, access, oa, io, alloc, attrs, share, disp, opts, ea, ealen, false, true);
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtOpenFile(HANDLE *out, DWORD access, OBJECT_ATTRIBUTES_ *oa, IOSB *io, ULONG share, ULONG opts)
{
    return TT_TRACED(nt_create_file_impl, trace_file_open, out, access, oa, io, nullptr, 0, share, 1 /* FILE_OPEN */, opts, nullptr, 0, true, true);
}
extern "C" WINAPI NTSTATUS tt_handle_close_nt_ms(HANDLE h);   /* sync.cpp: 0-spill ms_abi close */
static WINAPI __attribute__((no_stack_protector)) NTSTATUS_ tt_NtClose(HANDLE h)
{
    if ((ULONG_PTR)h >= (ULONG_PTR)-6) return ST_SUCCESS;   /* (-3 too: recorded, sweep335) */
    return (NTSTATUS_)tt_handle_close_nt_ms(h);
}
void tt_nt_dir_object_destroyed(tt_object *o)
{
    if (!o) return;
    if (__atomic_load_n(&dir_cursor_count, __ATOMIC_ACQUIRE)) {
        std::shared_ptr<dir_cursor> victim;
        {
            tt::SysvScopedLock l(dir_lock);
            if (dirs) {
                auto it = dirs->find(o);
                if (it != dirs->end()) {
                    victim = std::move(it->second);
                    dirs->erase(it);
                    __atomic_sub_fetch(&dir_cursor_count, 1, __ATOMIC_RELEASE);
                }
            }
        }
    }
    if (__atomic_load_n(&cmapi_count, __ATOMIC_ACQUIRE)) {
        tt::SysvScopedLock l(cmapi_lock);
        if (cmapi_objs && cmapi_objs->erase(o)) __atomic_sub_fetch(&cmapi_count, 1, __ATOMIC_RELEASE);
    }
    if (__atomic_load_n(&ndis_count, __ATOMIC_ACQUIRE)) {
        tt::SysvScopedLock l(ndis_lock);
        if (ndis_objs && ndis_objs->erase(o)) __atomic_sub_fetch(&ndis_count, 1, __ATOMIC_RELEASE);
    }
}
bool tt_cmapi_has(tt_object *o) { return cmapi_has(o); }
bool tt_ndis_ioctl(tt_object *o, ULONG code, const void *in, ULONG inl, void *out, ULONG outl, NTSTATUS *st_out, ULONG *info_out)
{
    ndis_dev_entry nd;
    if (!ndis_find(o, &nd)) return false;
    ULONG info = 0;
    NTSTATUS_ st = ndis_handle_ioctl(nd, code, in, inl, out, outl, &info);
    if (st_out) *st_out = (NTSTATUS)st;
    if (info_out) *info_out = info;
    return true;
}

/* FILE_BASIC/STANDARD/... layouts (x64) */
struct FBASIC { int64_t Creation, Access, Write, Change; ULONG Attributes; ULONG pad; };
struct FSTANDARD { int64_t AllocationSize, EndOfFile; ULONG NumberOfLinks; BOOLEAN DeletePending, Directory; WORD pad; };
static_assert(sizeof(FBASIC) == 40 && sizeof(FSTANDARD) == 24, "FILE_*_INFORMATION");
static void fill_basic(const struct stat &st, tt_btime &birth, const char *path, FBASIC *b,
                       const char *leaf = nullptr, uint8_t *dos_mode = nullptr)
{
    if (dos_mode) {
        extern DWORD tt_file_attrs_from_stat_ex(const struct stat *st, const char *name, const char *full, tt_btime *birth, bool skip_dos_xattr, int *no_xattr_out);
        int no_xattr = 0;
        b->Attributes = tt_file_attrs_from_stat_ex(&st, leaf ? leaf : path, path, &birth, *dos_mode == 1, &no_xattr);
        if (no_xattr) *dos_mode = 1;
    } else {
        b->Attributes = attrs_of(st, path, &birth);
    }
    b->pad = 0;
    /* the same creation time as GetFileTime (bug: the write time) */
    b->Creation = to_ft(birth); b->Access = to_ft(tt_atime(st, birth)); b->Write = to_ft(tt_mtime(st, birth)); b->Change = to_ft(tt_ctime(st, birth));
}
extern "C++" int64_t tt_file_allocated(int fd, const struct stat *st);   /* misc.cpp */
/* NumberOfLinks: NTFS counts a directory's one name, not Unix's "." and subdirectory ".." links (Win11) */
static ULONG nt_links(const struct stat &st) { return S_ISDIR(st.st_mode) ? 1u : (ULONG)st.st_nlink; }
static void fill_standard(const struct stat &st, int fd, bool delete_pending, FSTANDARD *s)
{
    s->AllocationSize = tt_file_allocated(fd, &st); s->EndOfFile = S_ISDIR(st.st_mode) ? 0 : st.st_size;
    /* a delete-pending name no longer counts (NTFS; Sweep 54 xproc_share) */
    s->NumberOfLinks = nt_links(st) - (delete_pending && st.st_nlink ? 1u : 0u); s->DeletePending = delete_pending; s->Directory = S_ISDIR(st.st_mode); s->pad = 0;
}
/* FILE_NETWORK_OPEN_INFORMATION (56 bytes): a directory has no size (NTFS; review 258 L2: st_size, 4096 on ext4) */
static void fill_network_open(const struct stat &st, int fd, const FBASIC &bi, uint8_t *b)
{
    bool dir = S_ISDIR(st.st_mode);
    memcpy(b, &bi, 32);
    tt_wr64_le(b + 32, dir ? 0ull : (uint64_t)tt_file_allocated(fd, &st));
    tt_wr64_le(b + 40, dir ? 0ull : (uint64_t)st.st_size);
    tt_wr32_le(b + 48, bi.Attributes);
    tt_wr32_le(b + 52, 0u);
}
static WINAPI NTSTATUS_ tt_NtClose(HANDLE h);
static NTSTATUS_ nt_query_info_file_impl(HANDLE h, IOSB *io, void *buf, ULONG len, int cls, bool probe_guest);
static WINAPI NTSTATUS_ tt_NtQueryInformationFile(HANDLE h, IOSB *io, void *buf, ULONG len, int cls);
DWORD tt_path_error(const char *unix_path, int e);   /* file.cpp */
extern bool tt_share_path_delete_pending(dev_t dev, ino_t ino, const char *path);   /* share.cpp */
/* NtQueryAttributesFile, NtQueryFullAttributesFile: a file's FILE_BASIC_INFORMATION (40 bytes) or
 * FILE_NETWORK_OPEN_INFORMATION (56 bytes) by name, without a handle for the caller (Windows opens the file with
 * FILE_READ_ATTRIBUTES, which no share mode refuses). Protectors and launchers test for files with them by the thousand
 * (bug: system calls without a builtin, STATUS_NOT_IMPLEMENTED). Files and directories: the host file's status, no open
 * (review 258 L1: an open blocked on a FIFO, failed on an unreadable directory, made a share lock file per inode and said
 * STATUS_ACCESS_DENIED for a delete-pending file); devices, pipes and UNC names through NtCreateFile. */
static WINAPI NTSTATUS_ query_attributes_by_name(OBJECT_ATTRIBUTES_ *oa, void *info, ULONG len, int cls)
{
    /* STATUS_ACCESS_VIOLATION / STATUS_GUARD_PAGE_VIOLATION: zero-syscall probe of oa, ObjectName, and info */
    NTSTATUS pst = 0;
    tt_oa oac;
    if (!tt_probe_oa(oa, oac, &pst) || !tt_probe_write_range(info, len, &pst)) return (NTSTATUS_)pst;
    unsigned char b[56];
    std::u16string path;
    NTSTATUS_ st = nt_to_win32_oa(oac, path);
    if (st) return st;
    char w8_sbo[512], *w8_heap = nullptr;
    const char *w8 = w16_to_u8_sbo(path, w8_sbo, sizeof w8_sbo, &w8_heap);
    char dev[8];
    bool is_verbatim_local = istarts(path, "\\\\?\\") && !istarts(path, "\\\\?\\UNC\\") &&
                             !(istarts(path, "\\\\?\\Volume{") && path.size() == 48);
    if ((!istarts(path, "\\\\") || is_verbatim_local) && !tt_path_device(w8, dev)) {
        extern DWORD tt_ads_resolve_unix_ex(const char *wpath, char *sbo_buf, size_t sbo_cap, char **out_unix,
                                            char **out_base_unix, bool *is_ads, struct stat *out_st, int *out_state);
        char u_sbo[1024], *up = nullptr;
        struct stat sb;
        int res_state = 0;
        if (DWORD aerr = tt_ads_resolve_unix_ex(w8, u_sbo, sizeof u_sbo, &up, nullptr, nullptr, &sb, &res_state)) {
            free(w8_heap);
            return win32_to_status(aerr);
        }
        if (!up) { free(w8_heap); return ST_NO_MEMORY; }
        auto free_bufs = [&]() { if (up != u_sbo) free(up); free(w8_heap); };
        bool trailing = !path.empty() && (path.back() == u'\\' || path.back() == u'/');
        static unsigned qa_fail_n[64];
        extern bool tt_trace_budget(unsigned *n, const char *what);
        if (res_state == -1 && !trailing) {
            if (__builtin_expect(tt_debug, 0) &&
                tt_trace_budget(&qa_fail_n[(unsigned)ST_OBJECT_NAME_NOT_FOUND % 64u], "NtQueryAttributesFile failures"))
                TT_TRACE("NtQuery%sAttributesFile(%s): %#x\n", cls == 34 ? "Full" : "", w8, (unsigned)ST_OBJECT_NAME_NOT_FOUND);
            free_bufs();
            return ST_OBJECT_NAME_NOT_FOUND;
        }
        tt_btime birth{}; DWORD rp = 0;   /* the last component itself: a directory or dangling link is a reparse point, as GetFileAttributes */
        extern bool tt_btime_cache_lookup(const struct stat *st, tt_btime *birth);
        if (res_state == 1 && !S_ISLNK(sb.st_mode) && tt_btime_cache_lookup(&sb, &birth)) {
            extern bool tt_reparse_custom_get(dev_t dev, ino_t ino, ULONG *tag_out);
            if (tt_reparse_custom_get(sb.st_dev, sb.st_ino, nullptr)) rp = 0x400u;
        } else if (tt_stat_win(up, &sb, &rp, birth)) {
            int e = errno;
            st = win32_to_status(tt_path_error(up, e));
            if (__builtin_expect(tt_debug, 0) &&
                tt_trace_budget(&qa_fail_n[(unsigned)st % 64u], "NtQueryAttributesFile failures"))
                TT_TRACE("NtQuery%sAttributesFile(%s): %#x\n", cls == 34 ? "Full" : "", w8, (unsigned)st);
            free_bufs();
            return st;
        }
        if (trailing && !S_ISDIR(sb.st_mode)) { free_bufs(); return ST_NOT_A_DIRECTORY; }   /* "file\\" -> STATUS_NOT_A_DIRECTORY (Win11 26100 S123-NFP-07) */
        if (tt_share_path_delete_pending(sb.st_dev, sb.st_ino, up)) { free_bufs(); return (NTSTATUS_)0xC0000056; }   /* STATUS_DELETE_PENDING */
        FBASIC bi; fill_basic(sb, birth, up, &bi);
        bi.Attributes |= rp;
        free_bufs();
        if (cls == 4) memcpy(b, &bi, 40);
        else fill_network_open(sb, -1, bi, b);
        memcpy(info, b, len);
        return ST_SUCCESS;
    }
    free(w8_heap);
    HANDLE h; IOSB io = {};
    st = nt_create_file_impl(&h, 0x80 /* FILE_READ_ATTRIBUTES */, oa, &io, NULL, 0, 7, 1 /* FILE_OPEN */, 0x4000 /* FILE_OPEN_FOR_BACKUP_INTENT */, NULL, 0, false, false);
    if (st) {
        if (__builtin_expect(tt_debug, 0)) {
            static unsigned qa_open_fail_n[64];
            extern bool tt_trace_budget(unsigned *n, const char *what);
            if (tt_trace_budget(&qa_open_fail_n[(unsigned)st % 64u], "NtQueryAttributesFile failures"))
                TT_TRACE("NtQuery%sAttributesFile: %#x\n", cls == 34 ? "Full" : "", (unsigned)st);
        }
        return st;
    }
    st = nt_query_info_file_impl(h, &io, b, len, cls, false);
    tt_NtClose(h);
    if (!st) memcpy(info, b, len);
    return st;
}
static WINAPI NTSTATUS_ tt_NtQueryAttributesFile(OBJECT_ATTRIBUTES_ *oa, void *info) { return query_attributes_by_name(oa, info, 40, 4); }
static WINAPI NTSTATUS_ tt_NtQueryFullAttributesFile(OBJECT_ATTRIBUTES_ *oa, void *info) { return query_attributes_by_name(oa, info, 56, 34); }
static WINAPI NTSTATUS_ tt_NtQueryInformationByName(OBJECT_ATTRIBUTES_ *oa, IOSB *io, void *info, ULONG len, int cls)
{
    NTSTATUS pst = 0;
    tt_oa oac;
    if (!tt_probe_oa(oa, oac, &pst)) return (NTSTATUS_)pst;
    if (!tt_probe_write_range(io, sizeof(IOSB), &pst)) return (NTSTATUS_)pst;
    if (len && !tt_probe_write_range(info, len, &pst)) return (NTSTATUS_)pst;

    struct FSTAT_ {
        alignas(8) int64_t FileId, CreationTime, LastAccessTime, LastWriteTime, ChangeTime, AllocationSize, EndOfFile;
        ULONG FileAttributes, ReparseTag, NumberOfLinks, EffectiveAccess;
    };
    struct FSTAT_LX_ : FSTAT_ {
        ULONG LxFlags, LxUid, LxGid, LxMode, LxDeviceIdMajor, LxDeviceIdMinor;
    };
    static_assert(sizeof(FSTAT_) == 72, "FILE_STAT_INFORMATION size");
    static_assert(sizeof(FSTAT_LX_) == 96, "FILE_STAT_LX_INFORMATION size");

    ULONG need = 0;
    switch (cls) {
    case 4:  need = 40; break; /* FileBasicInformation */
    case 34: need = 56; break; /* FileNetworkOpenInformation */
    case 68: need = 72; break; /* FileStatInformation */
    case 70: need = 96; break; /* FileStatLxInformation */
    case 71: need = 4;  break; /* FileCaseSensitiveInformation */
    default: return ST_INVALID_INFO_CLASS;
    }
    if (!info || len < need) return (NTSTATUS_)0xC0000004; /* STATUS_INFO_LENGTH_MISMATCH */

    std::u16string path;
    NTSTATUS_ st = nt_to_win32_oa(oac, path);
    if (st) return st;
    char w8_sbo[512], *w8_heap = nullptr;
    const char *w8 = w16_to_u8_sbo(path, w8_sbo, sizeof w8_sbo, &w8_heap);
    char dev[8];
    bool is_verbatim_local = istarts(path, "\\\\?\\") && !istarts(path, "\\\\?\\UNC\\") &&
                             !(istarts(path, "\\\\?\\Volume{") && path.size() == 48);
    if ((!istarts(path, "\\\\") || is_verbatim_local) && !tt_path_device(w8, dev)) {
        extern DWORD tt_ads_resolve_unix_ex(const char *wpath, char *sbo_buf, size_t sbo_cap, char **out_unix,
                                            char **out_base_unix, bool *is_ads, struct stat *out_st, int *out_state);
        char u_sbo[1024], *up = nullptr;
        struct stat sb;
        int res_state = 0;
        if (DWORD aerr = tt_ads_resolve_unix_ex(w8, u_sbo, sizeof u_sbo, &up, nullptr, nullptr, &sb, &res_state)) {
            free(w8_heap);
            return win32_to_status(aerr);
        }
        if (!up) { free(w8_heap); return ST_NO_MEMORY; }
        auto free_bufs = [&]() { if (up != u_sbo) free(up); free(w8_heap); };
        bool trailing = !path.empty() && (path.back() == u'\\' || path.back() == u'/');
        if (res_state == -1 && !trailing) { free_bufs(); return ST_OBJECT_NAME_NOT_FOUND; }
        tt_btime birth{}; DWORD rp = 0;
        extern bool tt_btime_cache_lookup(const struct stat *st, tt_btime *birth);
        if (res_state == 1 && !S_ISLNK(sb.st_mode) && (cls == 71 || tt_btime_cache_lookup(&sb, &birth))) {
            extern bool tt_reparse_custom_get(dev_t dev, ino_t ino, ULONG *tag_out);
            if (tt_reparse_custom_get(sb.st_dev, sb.st_ino, nullptr)) rp = 0x400u;
        } else if (tt_stat_win(up, &sb, &rp, birth)) {
            int e = errno;
            st = win32_to_status(tt_path_error(up, e));
            free_bufs();
            return st;
        }
        if (trailing && !S_ISDIR(sb.st_mode)) { free_bufs(); return ST_NOT_A_DIRECTORY; }
        if (tt_share_path_delete_pending(sb.st_dev, sb.st_ino, up)) { free_bufs(); return (NTSTATUS_)0xC0000056; }
        FBASIC bi; fill_basic(sb, birth, up, &bi);
        bi.Attributes |= rp;
        ULONG tag = rp ? tt_link_tag(up) : S_ISSOCK(sb.st_mode) ? 0x80000023u : 0;
        free_bufs();

        if (cls == 4) {
            if (!tt_poke_copy(info, &bi, 40)) return ST_ACCESS_VIOLATION;
        } else if (cls == 34) {
            uint8_t b[56]; fill_network_open(sb, -1, bi, b);
            if (!tt_poke_copy(info, b, 56)) return ST_ACCESS_VIOLATION;
        } else if (cls == 71) {
            ULONG cs_flags = 0;
            if (!tt_poke_copy(info, &cs_flags, 4)) return ST_ACCESS_VIOLATION;
        } else {
            bool dir = S_ISDIR(sb.st_mode);
            FSTAT_LX_ lx{};
            lx.FileId = (int64_t)sb.st_ino;
            lx.CreationTime = bi.Creation;
            lx.LastAccessTime = bi.Access;
            lx.LastWriteTime = bi.Write;
            lx.ChangeTime = bi.Change;
            lx.AllocationSize = dir ? 0 : (int64_t)sb.st_blocks * 512;
            lx.EndOfFile = dir ? 0 : (int64_t)sb.st_size;
            lx.FileAttributes = bi.Attributes;
            lx.ReparseTag = tag;
            lx.NumberOfLinks = nt_links(sb);
            lx.EffectiveAccess = 0x001F01FFu; /* FILE_ALL_ACCESS */
            lx.LxFlags = 0x7u; /* HAS_UID | HAS_GID | HAS_MODE */
            lx.LxUid = (ULONG)sb.st_uid;
            lx.LxGid = (ULONG)sb.st_gid;
            lx.LxMode = (ULONG)sb.st_mode;
            lx.LxDeviceIdMajor = (ULONG)((sb.st_rdev >> 8) & 0xFFFu);
            lx.LxDeviceIdMinor = (ULONG)((sb.st_rdev & 0xFFu) | ((sb.st_rdev >> 12) & 0xFFF00u));
            if (!tt_poke_copy(info, &lx, need)) return ST_ACCESS_VIOLATION;
        }
        NTSTATUS_ ok_st = ST_SUCCESS;
        ULONG_PTR ok_info = need;
        if (!tt_poke_copy(&io->Status, &ok_st, sizeof ok_st) ||
            !tt_poke_copy(&io->Information, &ok_info, sizeof ok_info))
            return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    free(w8_heap);
    HANDLE h; IOSB tmp_io = {};
    st = nt_create_file_impl(&h, 0x80 /* FILE_READ_ATTRIBUTES */, oa, &tmp_io, NULL, 0, 7, 1, 0x4000, NULL, 0, false, false);
    if (st) return st;
    st = tt_NtQueryInformationFile(h, io, info, len, cls);
    tt_NtClose(h);
    return st;
}
extern bool tt_tx_stage_gone(tt_object *o, const char *path, uint8_t how, bool gone);   /* kernel32_p3_ext.cpp */
static WINAPI NTSTATUS_ tt_NtDeleteFile(OBJECT_ATTRIBUTES_ *oa)
{
    NTSTATUS pst = 0;
    tt_oa oac;
    if (!tt_probe_oa(oa, oac, &pst)) return (NTSTATUS_)pst;
    if (!oac.has_name) return ST_INVALID_PARAMETER;
    if (!oac.RootDirectory && (oac.name.empty() || oac.name[0] != u'\\')) return ST_OBJECT_PATH_SYNTAX_BAD;
    std::u16string path;
    if (NTSTATUS_ st = nt_to_win32_oa(oac, path)) return st;
    if (path.empty()) return ST_OBJECT_PATH_SYNTAX_BAD;
    auto is_drive_root = [](const std::u16string &p) {
        size_t i = 0;
        if (p.size() >= 4 && (p.compare(0, 4, u"\\\\?\\") == 0 || p.compare(0, 4, u"\\\\.\\") == 0)) i = 4;
        if (i + 2 > p.size() || p[i + 1] != u':') return false;
        size_t j = i + 2;
        while (j < p.size() && (p[j] == u'\\' || p[j] == u'/')) j++;
        return j == p.size();
    };
    if (istarts(path, "\\\\.\\")) return ST_CANNOT_DELETE;
    if (is_drive_root(path)) return ST_SHARING_VIOLATION;   /* Win11 26100 S123-NFP-07: NtDeleteFile(\??\C:\) -> 0xC0000043 */
    std::string w8 = utf8(path);
    char dev[8];
    if (int dk = tt_path_device(w8.c_str(), dev))
        return dk == TT_PATH_DEVICE_NODIR ? ST_OBJECT_PATH_NOT_FOUND : ST_CANNOT_DELETE;
    extern DWORD tt_ads_resolve_unix(const char *wpath, char **out_unix, char **out_base_unix, bool *is_ads);
    char *up = nullptr;
    if (DWORD aerr = tt_ads_resolve_unix(w8.c_str(), &up, nullptr, nullptr))
        return win32_to_status(aerr);
    if (!up) return ST_NO_MEMORY;
    extern bool tt_drive_root_path(const char *u);
    if (!up[0] || (up[0] == '/' && !up[1])) { free(up); return ST_SHARING_VIOLATION; }
    if (tt_drive_root_path(up)) {
        const char *wp = w8.c_str();
        if ((wp[0] == '\\' || wp[0] == '/') && (wp[1] == '\\' || wp[1] == '/') &&
            (wp[2] == '?' || wp[2] == '.') && (wp[3] == '\\' || wp[3] == '/')) wp += 4;
        if (!((wp[0] == 'z' || wp[0] == 'Z') && wp[1] == ':')) { free(up); return ST_SHARING_VIOLATION; }
    }
    struct stat sb;
    if (lstat(up, &sb)) {
        int e = errno;
        NTSTATUS_ st = win32_to_status(tt_path_error(up, e));
        free(up);
        return st;
    }
    bool trailing = !path.empty() && (path.back() == u'\\' || path.back() == u'/');
    if (trailing && !S_ISDIR(sb.st_mode)) { free(up); return ST_OBJECT_NAME_INVALID; }
    extern DWORD tt_file_attributes(const struct stat *st, const char *path);
    if (!S_ISLNK(sb.st_mode) && !S_ISDIR(sb.st_mode) && (tt_file_attributes(&sb, up) & 1 /* FILE_ATTRIBUTE_READONLY */)) {
        free(up);
        return ST_CANNOT_DELETE;
    }
    bool is_dir = S_ISDIR(sb.st_mode);
    tt::Malloc<char> resolved(S_ISLNK(sb.st_mode) ? realpath(up, nullptr) : nullptr);
    const char *del_path = up;
    if (S_ISLNK(sb.st_mode)) {
        /* Win11 NtDeleteFile opens without FILE_OPEN_REPARSE_POINT: when the link resolves to an existing target,
         * delete the target rather than the symlink itself (ntdll:file:7263). */
        if (!resolved && errno == ENOMEM) { free(up); return ST_NO_MEMORY; }
        struct stat tgt;
        if (resolved && !lstat(resolved.get(), &tgt)) {
            if (!resolved[0] || (resolved[0] == '/' && !resolved[1]) || tt_drive_root_path(resolved.get()) ||
                (!S_ISDIR(tgt.st_mode) && (tt_file_attributes(&tgt, resolved.get()) & 1 /* FILE_ATTRIBUTE_READONLY */))) {
                free(up);
                return ST_CANNOT_DELETE;
            }
            del_path = resolved.get();
            is_dir = S_ISDIR(tgt.st_mode);
            sb = tgt;
        } else {
            DWORD rp;
            is_dir = !tt_stat_win(up, &tgt, &rp, nullptr) && S_ISDIR(tgt.st_mode);
        }
    }
    extern DWORD tt_share_delete_path(const char *path, bool dir);
    DWORD err = tt_share_delete_path(del_path, is_dir);
    if (!err && oac.name.empty()) tt_tx_stage_gone(nullptr, del_path, 4, true);   /* the file of the handle in RootDirectory */
    const bool pend = err == ERROR_ACCESS_DENIED && tt_share_path_delete_pending(sb.st_dev, sb.st_ino, del_path);
    free(up);
    if (!err) return ST_SUCCESS;
    if (is_dir && err == 145 /* ERROR_DIR_NOT_EMPTY */) return ST_SUCCESS;   /* Win11 NtDeleteFile opens DELETE_ON_CLOSE and closes */
    if (pend) return (NTSTATUS_)0xC0000056;   /* STATUS_DELETE_PENDING */
    return win32_to_status(err);
}
static NTSTATUS_ put_name(const std::u16string &n, uint8_t *dst, ULONG cap, void *len_field, ULONG *written)
{
    ULONG need = (ULONG)n.size() * 2;
    if (!tt_poke_copy(len_field, &need, sizeof need)) return ST_ACCESS_VIOLATION;
    ULONG avail = cap;
    ULONG copy = need <= avail ? need : avail & ~1u;
    if (copy && !tt_poke_copy(dst, n.data(), copy)) return ST_ACCESS_VIOLATION;
    *written = copy;
    return need <= avail ? ST_SUCCESS : ST_BUFFER_OVERFLOW;
}
extern bool tt_file_delete_pending(tt_object *o, nlink_t nlink);
static ULONG handle_granted_access(DWORD rights, const tt_object *o);
static NTSTATUS_ file_ref(HANDLE h, tt::Ref &o, DWORD *rights)
{
    NTSTATUS_ st = tt_nt_ref_rights(h, TT_OBJ_FILE, o, rights);
    if (st == ST_INVALID_HANDLE) {
        bool ud = false; char un[16]; DWORD ua = 0; int ur = 0;
        if (tt_user_object_name(h, &ud, un, sizeof un, &ua, &ur)) return ST_OBJECT_TYPE_MISMATCH;
    }
    return st;
}
static NTSTATUS_ nt_query_info_file_impl(HANDLE h, IOSB *io, void *buf, ULONG len, int cls, bool probe_guest)
{
    NTSTATUS pst = 0;
    if (probe_guest) {
        if (!tt_probe_write_iosb(io, &pst)) return (NTSTATUS_)pst;
    } else if (!io) {
        return ST_ACCESS_VIOLATION;
    }
    constexpr size_t A8 = TT_64 ? 8 : 4;
    /* Win11 10.0.26100 IopQueryOperationLength / access / alignment table (cls 0..75).
     * kind: 0=invalid, 1=impl, 2=invalid_param (file/dir writes io->Info=0; pipe leaves io unchanged),
     *       3=cls44 (file: INVALID_DEVICE_REQUEST, dir: INVALID_PARAMETER, pipe: INVALID_PARAMETER no-io),
     *       4=cls70 (file/dir: ACCESS_DENIED no-io, pipe: INVALID_PARAMETER no-io). */
    struct FileQDesc { uint8_t min_len, align, kind; DWORD need_acc; };
    static const FileQDesc fq_tbl[76] = {
        /*  0 */ {   0, 4, 0, 0 }, {   0, 4, 0, 0 }, {   0, 4, 0, 0 }, {   0, 4, 0, 0 },
        /*  4 */ {  40, 8, 1, 0x80u }, /* Basic */
        /*  5 */ {  24, 8, 1, 0 },     /* Standard */
        /*  6 */ {   8, 8, 1, 0 },     /* Internal */
        /*  7 */ {   4, 4, 1, 0 },     /* Ea */
        /*  8 */ {   4, 4, 1, 0 },     /* Access */
        /*  9 */ {   8, 4, 1, 0 },     /* Name */
        /* 10 */ {   0, 4, 0, 0 }, {   0, 4, 0, 0 }, {   0, 4, 0, 0 }, {   0, 4, 0, 0 },
        /* 14 */ {   8, 8, 1, 0 },     /* Position */
        /* 15 */ {   0, 4, 0, 0 },
        /* 16 */ {   4, 4, 1, 0 },     /* Mode */
        /* 17 */ {   4, 4, 1, 0 },     /* Alignment */
        /* 18 */ { 100, 8, 1, 0x80u }, /* All */
        /* 19 */ {   0, 4, 0, 0 }, {   0, 4, 0, 0 },
        /* 21 */ {   8, 4, 1, 0 },     /* AlternateName */
        /* 22 */ {  32, 8, 1, 0 },     /* Stream: sizeof(FILE_STREAM_INFORMATION) == 32 (Win11 26100) */
        /* 23 */ {   8, 4, 1, 0x80u }, /* Pipe */
        /* 24 */ {  40, 4, 1, 0x80u }, /* PipeLocal */
        /* 25 */ {  16, 8, 2, 0 },     /* PipeRemote */
        /* 26 */ {  24, 8, 1, 0 },     /* MailslotQuery */
        /* 27 */ {   0, 4, 0, 0 },
        /* 28 */ {  16, 8, 1, 0 },     /* Compression */
        /* 29 */ {  72, 4, 2, 0 },     /* ObjectId */
        /* 30 */ {   0, 4, 0, 0 }, {   0, 4, 0, 0 },
        /* 32 */ {  40, 4, 2, 0 },     /* Quota */
        /* 33 */ {  16, 8, 2, 0 },     /* ReparsePoint */
        /* 34 */ {  56, 8, 1, 0x80u }, /* NetworkOpen */
        /* 35 */ {   8, 4, 1, 0x80u }, /* AttributeTag */
        /* 36 */ {   0, 4, 0, 0 }, {   0, 4, 0, 0 }, {   0, 4, 0, 0 }, {   0, 4, 0, 0 },
        /* 40 */ {   0, 4, 0, 0 },
        /* 41 */ {   4, 4, 1, 0 },     /* IoCompletionNotification */
        /* 42 */ {   0, 4, 0, 0 },
        /* 43 */ {   4, 4, 1, 0 },     /* IoPriorityHint */
        /* 44 */ {  24, 8, 3, 0 },     /* SfioReserve */
        /* 45 */ {  24, 4, 2, 0 },     /* SfioVolume */
        /* 46 */ {  24, 4, 1, 0 },     /* HardLink */
        /* 47 */ { (uint8_t)(sizeof(ULONG_PTR) * 2), 8, 1, 0 }, /* ProcessIdsUsingFile */
        /* 48 */ {   8, 4, 1, 0 },     /* NormalizedName */
        /* 49 */ {   8, 4, 2, 0 },     /* NetworkPhysicalName */
        /* 50 */ {   0, 4, 0, 0 },
        /* 51 */ {   1, 1, 1, 0 },     /* IsRemoteDevice */
        /* 52 */ {   0, 4, 0, 0 },
        /* 53 */ {   2, 2, 1, 0 },     /* NumaNode */
        /* 54 */ {  12, 4, 1, 0 },     /* StandardLink */
        /* 55 */ { 116, 4, 2, 0 },     /* RemoteProtocol */
        /* 56 */ {   0, 4, 0, 0 }, {   0, 4, 0, 0 },
        /* 58 */ {   8, 4, 1, 0 },     /* VolumeName */
        /* 59 */ {  24, 8, 1, 0 },     /* Id */
        /* 60 */ {   0, 4, 0, 0 }, {   0, 4, 0, 0 },
        /* 62 */ {  40, 8, 2, 0 },     /* IdExtdDirectory */
        /* 63 */ {   0, 4, 0, 0 }, {   0, 4, 0, 0 }, {   0, 4, 0, 0 }, {   0, 4, 0, 0 },
        /* 67 */ {   8, 4, 1, 0 },     /* StorageReserveId */
        /* 68 */ {  72, 8, 1, 0 },     /* Stat */
        /* 69 */ {   0, 4, 0, 0 },
        /* 70 */ {  96, 8, 1, 0 },     /* StatLx */
        /* 71 */ {   4, 4, 1, 0 },     /* CaseSensitive */
        /* 72 */ {   0, 4, 0, 0 }, {   0, 4, 0, 0 },
        /* 74 */ {   4, 4, 1, 0 },     /* KnownFolder */
        /* 75 */ {   4, 4, TT_64 ? 2 : 0, 0 }, /* CaseSensitiveForceAccessCheck (x64 only) */
    };
    if (cls < 0 || cls >= 76 || fq_tbl[cls].kind == 0) {
        if (!TT_64) {
            if (probe_guest && len && !tt_probe_write_range(buf, len, &pst)) return (NTSTATUS_)pst;
            return ST_NOT_IMPLEMENTED;
        }
        return ST_INVALID_INFO_CLASS;
    }
    const FileQDesc &qd = fq_tbl[cls];
    if (len < qd.min_len) return ST_INFO_LENGTH_MISMATCH;
    size_t buf_align = qd.align == 8 ? A8 : qd.align;
    if (probe_guest) {
        if (!tt_probe_write_aligned(buf, len, buf_align, &pst)) return (NTSTATUS_)pst;
    } else if (!buf) {
        return ST_ACCESS_VIOLATION;
    }
    auto set_iosb = [&](NTSTATUS_ st, ULONG_PTR info) -> NTSTATUS_ {
        if (!tt_poke_copy(&io->Information, &info, sizeof info) ||
            !tt_poke_copy(&io->Status, &st, sizeof st))
            return ST_ACCESS_VIOLATION;
        return st;
    };
    auto set_io_status = [&](NTSTATUS_ st) -> NTSTATUS_ {
        if (!tt_poke_copy(&io->Status, &st, sizeof st)) return ST_ACCESS_VIOLATION;
        return st;
    };
    if (tt_console_is_any_handle(h))
        return set_iosb(ST_INVALID_DEVICE_REQUEST, 0);
    tt::Ref o; DWORD rights;
    if (NTSTATUS_ st = file_ref(h, o, &rights)) return st;
    if (!tt_rights_all(rights, qd.need_acc)) return ST_ACCESS_DENIED;
    const bool no_stat_cls = (cls == 8 || cls == 14 || cls == 16 || cls == 41 || cls == 43 || cls == 47 || cls == 51);
    const bool want_birth = (cls == 4 || cls == 18 || cls == 34 || cls == 68 || cls == 70);
    bool is_pipe = o->u.file.pipe != nullptr;
    struct stat init_st{};
    tt_btime init_birth{};
    bool have_st = false, have_birth = false;
    if (!is_pipe && !no_stat_cls && o->u.file.fd >= 0) {
        if (want_birth) {
            if (tt_stat_birth(o->u.file.fd, "", AT_EMPTY_PATH, &init_st, &init_birth) == 0) {
                have_st = have_birth = true;
                if (S_ISFIFO(init_st.st_mode)) is_pipe = true;
            }
        } else if (!fstat(o->u.file.fd, &init_st)) {
            have_st = true;
            if (S_ISFIFO(init_st.st_mode)) is_pipe = true;
        }
    }
    if (qd.kind == 2) {
        if (is_pipe) return ST_INVALID_PARAMETER;
        return set_iosb(ST_INVALID_PARAMETER, 0);
    }
    if (qd.kind == 3) {   /* FileSfioReserveInformation (44) */
        if (is_pipe) return ST_INVALID_PARAMETER;
        return set_iosb(o->u.file.is_dir ? ST_INVALID_PARAMETER : ST_INVALID_DEVICE_REQUEST, 0);
    }
    if (cls == 26) {   /* FileMailslotQueryInformation */
        if (o->u.file.fd < 0) {
            extern bool tt_mailslot_any(void);
            extern NTSTATUS tt_mailslot_query_info(tt_object *o, void *buf, ULONG len, ULONG_PTR *info_out);
            if (tt_mailslot_any()) {
                ULONG_PTR info = 0;
                NTSTATUS_ st = (NTSTATUS_)tt_mailslot_query_info(o.get(), buf, len, &info);
                return set_iosb(st, info);
            }
        }
        if (is_pipe) return ST_INVALID_PARAMETER;
        return set_iosb(ST_INVALID_PARAMETER, 0);
    }
    if (cls == 23 || cls == 24) {   /* FilePipeInformation, FilePipeLocalInformation */
        if (!is_pipe) return set_iosb(ST_INVALID_PARAMETER, 0);
        if (o->u.file.pipe) {
            ULONG_PTR info = 0;
            NTSTATUS_ st = tt_pipe_query_info(o.get(), cls, buf, len, &info);
            return set_iosb(st, info);
        }
        if (cls == 23) {
            ULONG pi[2] = { 0, tt_pipe_anon_mode(o.get()) == 1 ? 1u : 0u };
            if (!tt_poke_copy(buf, pi, sizeof pi)) return ST_ACCESS_VIOLATION;
            return set_iosb(ST_SUCCESS, 8);
        }
        /* FilePipeLocalInformation (24) on an anonymous pipe: Win11 26100 reports read end as server (1),
         * write end as client (0), CONNECTED (3) or CLOSING (4), live quotas & FIONREAD byte counts. */
        int fd = o->u.file.fd;
        bool is_read = fd < 0 || (fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY;
        ULONG quota = (ULONG)(tt_pipe_anon_export(o.get()) >> 32);
        if (!quota) quota = 4096u;
        int queued = 0;
        if (fd >= 0 && ioctl(fd, FIONREAD, &queued) < 0) queued = 0;
        if (queued < 0) queued = 0;
        bool closed = false;
        if (fd >= 0) {
            struct pollfd pf = { fd, 0, 0 };
            if (poll(&pf, 1, 0) == 1 && (pf.revents & (is_read ? POLLHUP : POLLERR))) closed = true;
        }
        ULONG li[10] = {};
        li[2] = 1;                                                                      /* MaximumInstances */
        li[3] = 1;                                                                      /* CurrentInstances */
        li[4] = quota;                                                                  /* InboundQuota */
        li[5] = is_read ? (ULONG)queued : 0u;                                           /* ReadDataAvailable */
        li[6] = quota;                                                                  /* OutboundQuota */
        li[7] = is_read ? quota : ((ULONG)queued < quota ? quota - (ULONG)queued : 0u); /* WriteQuotaAvailable */
        li[8] = closed ? 4u : 3u;                                                       /* NamedPipeState: 3 conn, 4 closing */
        li[9] = is_read ? 1u : 0u;                                                      /* NamedPipeEnd: client 0, server 1 */
        if (!tt_poke_copy(buf, li, sizeof li)) return ST_ACCESS_VIOLATION;
        return set_iosb(ST_SUCCESS, 40);
    }
    if (is_pipe && (cls == 21 || cls == 22 || cls == 28 || cls == 34 || cls == 35 || cls == 46 ||
                    cls == 48 || cls == 54 || cls == 59 || cls == 67 || cls == 68 || cls == 70 || cls == 71 || cls == 74))
        return ST_INVALID_PARAMETER;
    if (is_pipe && cls == 53) return (NTSTATUS_)0xC000000E;   /* STATUS_NO_SUCH_DEVICE */
    {
        ULONG_PTR zinfo = 0;
        if (!tt_poke_copy(&io->Information, &zinfo, sizeof zinfo)) return ST_ACCESS_VIOLATION;
    }
    bool pipe_dir = o->u.file.pipe && tt_pipe_is_dir(o.get());
    if (o->u.file.pipe && (cls == 5 || cls == 9 || cls == 48) && tt_pipe_client_disconnected(o.get()))
        return set_io_status((NTSTATUS_)0xC00000B0 /* STATUS_PIPE_DISCONNECTED */);
    if (o->u.file.pipe && (cls == 9 || cls == 48) && tt_pipe_is_dir_dev(o.get()))
        return set_io_status(ST_INVALID_PARAMETER);
    if (cls == 9 && o->u.file.fd < 0 && !is_pipe && ::tt_mailslot_any()) {
        std::u16string ms_name;
        if (::tt_mailslot_object_name(o.get(), ms_name)) {
            if (!istarts(ms_name, "\\Device\\Mailslot\\")) return set_io_status(ST_INVALID_PARAMETER);
            std::u16string mrel = ms_name.substr(16);   /* leading '\' + mailslot name */
            ULONG w = 0; NTSTATUS_ s = put_name(mrel, (uint8_t *)buf + 4, len - 4, (ULONG *)buf, &w);
            if (s == ST_ACCESS_VIOLATION) return s;
            return set_iosb(s, 4 + w);
        }
    }
    const bool want_reparse = (cls == 4 || cls == 18 || cls == 34 || cls == 35 || cls == 68 || cls == 70);
    const bool want_path = (cls == 4 || cls == 9 || cls == 18 || cls == 21 || cls == 22 || cls == 34 ||
                            cls == 35 || cls == 46 || cls == 48 || cls == 58 || cls == 59 || cls == 68 || cls == 70);
    file_info fi = (is_pipe || no_stat_cls) ? file_info{}
                 : stat_obj(o.get(), have_st ? &init_st : nullptr, have_birth ? &init_birth : nullptr, want_birth, want_reparse, want_path);
    if (!is_pipe && !no_stat_cls && !fi.ok && cls != 53 && cls != 58)
        return set_io_status(ST_INVALID_HANDLE);
    uint8_t *b = (uint8_t *)buf;
    ULONG_PTR done_info = 0;
    auto need = [&](ULONG n) { if (len < n) return false; done_info = n; return true; };
    auto get_rel = [&]() -> std::u16string {
        if (is_pipe) return o->u.file.pipe ? (u"\\" + wide(tt_pipe_get_name(o.get()))) : u"";
        std::u16string wn = fi.path.empty() ? u"" : win_name(fi.path);
        return wn.size() > 2 && wn[1] == u':' ? wn.substr(2) : wn;   /* FileNameInformation omits the drive */
    };
    auto fill_pipe_basic = [&](FBASIC *fb) { memset(fb, 0, sizeof *fb); fb->Attributes = pipe_dir ? 0x10u : 0x80u; };
    auto fill_pipe_std = [&](FSTANDARD *fs) {
        memset(fs, 0, sizeof *fs);
        if (o->u.file.pipe && !pipe_dir) {
            uint64_t al = 0, ef = 0;
            tt_pipe_std_info(o.get(), &al, &ef);
            fs->AllocationSize = (int64_t)al;
            fs->EndOfFile = (int64_t)ef;
            fs->DeletePending = 1;
        }
        fs->NumberOfLinks = 1;
        fs->Directory = pipe_dir ? 1 : 0;
    };
    switch (cls) {
    case 4: {
        if (!need(40)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        FBASIC bi;
        if (is_pipe) fill_pipe_basic(&bi);
        else { fill_basic(fi.st, fi.birth, fi.path.c_str(), &bi); bi.Attributes |= fi.reparse; }
        if (!tt_poke_copy(b, &bi, sizeof bi)) return ST_ACCESS_VIOLATION;
        break;
    }
    case 5: {
        if (!need(24)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        FSTANDARD fs;
        if (is_pipe) fill_pipe_std(&fs);
        else fill_standard(fi.st, o->u.file.fd, tt_file_delete_pending(o.get(), fi.st.st_nlink), &fs);
        if (!tt_poke_copy(b, &fs, sizeof fs)) return ST_ACCESS_VIOLATION;
        break;
    }
    case 6: {                                                                                           /* FileInternalInformation */
        if (!need(8)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        uint64_t ino = is_pipe ? 0ull : (uint64_t)fi.st.st_ino;
        if (!tt_poke_copy(b, &ino, sizeof ino)) return ST_ACCESS_VIOLATION;
        break;
    }
    case 7: {                                                                                           /* FileEaInformation */
        if (!need(4)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        extern ULONG tt_ea_size_for_fd(int fd);
        ULONG ea = (!is_pipe && o->u.file.fd >= 0) ? tt_ea_size_for_fd(o->u.file.fd) : 0u;
        if (!tt_poke_copy(b, &ea, sizeof ea)) return ST_ACCESS_VIOLATION;
        break;
    }
    case 8: {                                                                                           /* FileAccessInformation */
        if (!need(4)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        ULONG acc = handle_granted_access(rights, o.get());
        if (!tt_poke_copy(b, &acc, sizeof acc)) return ST_ACCESS_VIOLATION;
        break;
    }
    case 9: case 48: {                                                                                  /* FileNameInformation / NormalizedName */
        std::u16string rel = get_rel();
        ULONG w = 0; NTSTATUS_ s = put_name(rel, b + 4, len - 4, b, &w);
        if (s == ST_ACCESS_VIOLATION) return s;
        return set_iosb(s, 4 + w);
    }
    case 14: {                                                                                          /* FilePositionInformation */
        if (!need(8)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        off_t p = (!is_pipe && o->u.file.fd >= 0) ? lseek(o->u.file.fd, 0, SEEK_CUR) : 0;
        uint64_t pos = p < 0 ? 0ull : (uint64_t)p;
        if (!tt_poke_copy(b, &pos, sizeof pos)) return ST_ACCESS_VIOLATION;
        break;
    }
    case 16: {
        if (!need(4)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        ULONG mf = tt_file_get_mode_flags(o.get());
        if (!tt_poke_copy(b, &mf, sizeof mf)) return ST_ACCESS_VIOLATION;
        break;
    }
    case 17: {                                                                                          /* FileAlignmentInformation: byte */
        if (!need(4)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        ULONG z = 0u;
        if (!tt_poke_copy(b, &z, sizeof z)) return ST_ACCESS_VIOLATION;
        break;
    }
    case 18: {                                                                                          /* FileAllInformation */
        const ULONG fixed = 40 + 24 + 8 + 4 + 4 + 8 + 4 + 4 + 4;
        if (len < fixed + 4 /* sizeof(FILE_ALL_INFORMATION) == 104 */) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        uint8_t hdr[fixed] = {};
        FBASIC bi; FSTANDARD fs;
        if (is_pipe) { fill_pipe_basic(&bi); fill_pipe_std(&fs); }
        else { fill_basic(fi.st, fi.birth, fi.path.c_str(), &bi); bi.Attributes |= fi.reparse; fill_standard(fi.st, o->u.file.fd, tt_file_delete_pending(o.get(), fi.st.st_nlink), &fs); tt_wr64_le(hdr + 64, (uint64_t)fi.st.st_ino); }
        memcpy(hdr, &bi, sizeof bi);
        memcpy(hdr + 40, &fs, sizeof fs);
        tt_wr32_le(hdr + 76, handle_granted_access(rights, o.get()));
        off_t p = (!is_pipe && o->u.file.fd >= 0) ? lseek(o->u.file.fd, 0, SEEK_CUR) : 0;
        tt_wr64_le(hdr + 80, p < 0 ? 0ull : (uint64_t)p);
        tt_wr32_le(hdr + 88, tt_file_get_mode_flags(o.get()));
        if (!tt_poke_copy(b, hdr, fixed)) return ST_ACCESS_VIOLATION;
        std::u16string rel = get_rel();
        ULONG w = 0; NTSTATUS_ s = put_name(rel, b + fixed, len - fixed, b + 96, &w);
        if (s == ST_ACCESS_VIOLATION) return s;
        return set_iosb(s, fixed + w);
    }
    case 21: {                                                                                          /* FileAlternateNameInformation */
        std::u16string rel = get_rel();
        size_t sl = rel.find_last_of(u'\\');
        std::u16string base = sl == std::u16string::npos ? rel : rel.substr(sl + 1);
        ULONG w = 0; NTSTATUS_ s = put_name(base, b + 4, len - 4, b, &w);
        if (s == ST_ACCESS_VIOLATION) return s;
        return set_iosb(s, 4 + w);
    }
    case 22: {                                                                                          /* FileStreamInformation */
        extern bool tt_serialize_file_streams(const char *unix_path, const struct stat *st, void *buf, uint32_t len, uint32_t *written, bool *overflow);
        uint32_t written = 0;
        bool overflow = false;
        tt_serialize_file_streams(fi.path.empty() ? nullptr : fi.path.c_str(), &fi.st, b, len, &written, &overflow);
        return set_iosb(overflow ? ST_BUFFER_OVERFLOW : ST_SUCCESS, written);
    }
    case 28: {                                                                                          /* FileCompressionInformation */
        if (!need(16)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        uint8_t tmp[16] = {};
        tt_wr64_le(tmp, (uint64_t)fi.st.st_size);
        if (!tt_poke_copy(b, tmp, sizeof tmp)) return ST_ACCESS_VIOLATION;
        break;
    }
    case 34: {                                                                                          /* FileNetworkOpenInformation */
        if (!need(56)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        FBASIC bi; fill_basic(fi.st, fi.birth, fi.path.c_str(), &bi);
        bi.Attributes |= fi.reparse;
        uint8_t tmp[56] = {};
        fill_network_open(fi.st, o->u.file.fd, bi, tmp);
        if (!tt_poke_copy(b, tmp, sizeof tmp)) return ST_ACCESS_VIOLATION;
        break;
    }
    case 35: {                                                                                          /* FileAttributeTagInformation */
        if (!need(8)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        ULONG attrs = attrs_of(fi.st, fi.path.c_str()) | fi.reparse;
        ULONG tag = (o->u.file.link == TT_FILE_LINK && fi.reparse) ? tt_file_link_tag(o.get()) : S_ISSOCK(fi.st.st_mode) ? 0x80000023u : 0;
        if (!tag && ::tt_reparse_custom_get(fi.st.st_dev, fi.st.st_ino, &tag))
            attrs |= 0x400u /* FILE_ATTRIBUTE_REPARSE_POINT */;
        else if (!tag && o->u.file.link == 0 && !fi.path.empty()) {
            /* If another handle turned this directory into a reparse point after this handle was opened, reflect its current tag. */
            struct stat ls{};
            if (!lstat(fi.path.c_str(), &ls) && S_ISLNK(ls.st_mode)) {
                bool ad = false;
                if (ULONG mt = ::tt_link_mark_get(fi.path.c_str(), &ls, &ad)) {
                    attrs |= 0x400u;
                    tag = mt;
                }
            }
        }
        uint8_t tmp[8];
        tt_wr32_le(tmp, attrs);
        tt_wr32_le(tmp + 4, tag);
        if (!tt_poke_copy(b, tmp, sizeof tmp)) return ST_ACCESS_VIOLATION;
        break;
    }
    case 41: {                                                                                          /* FileIoCompletionNotificationInformation */
        if (!need(4)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        uint8_t pf = __atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE);
        ULONG v = (pf & 3u) | ((pf & 0x10u) ? 4u : 0u);
        if (!tt_poke_copy(b, &v, sizeof v)) return ST_ACCESS_VIOLATION;
        break;
    }
    case 43: {                                                                                          /* FileIoPriorityHintInformation */
        if (!need(4)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        ULONG v = 2u /* IoPriorityNormal */;
        if (!tt_poke_copy(b, &v, sizeof v)) return ST_ACCESS_VIOLATION;
        break;
    }
    case 46: {                                                                                          /* FileHardLinkInformation */
        std::u16string rel = get_rel();
        size_t sl = rel.find_last_of(u'\\');
        std::u16string base = sl == std::u16string::npos ? rel : rel.substr(sl + 1);
        ULONG nchars = (ULONG)base.size();
        ULONG total = 24 + nchars * 2;
        uint8_t hdr[24] = {};
        tt_wr32_le(hdr, total);         /* BytesNeeded */
        tt_wr32_le(hdr + 4, 1u);       /* EntriesReturned */
        tt_wr32_le(hdr + 20, nchars); /* FileNameLength (chars) */
        if (!tt_poke_copy(b, hdr, sizeof hdr)) return ST_ACCESS_VIOLATION;
        if (len < total) return set_iosb(ST_BUFFER_OVERFLOW, 8);
        if (nchars && !tt_poke_copy(b + 24, base.data(), nchars * 2)) return ST_ACCESS_VIOLATION;
        return set_iosb(ST_SUCCESS, total);
    }
    case 47: {                                                                                          /* FileProcessIdsUsingFileInformation */
        constexpr ULONG sz47 = (ULONG)(sizeof(ULONG_PTR) * 2);
        if (!need(sz47)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        uint8_t tmp[sz47] = {};
        tt_wr32_le(tmp, 1u);
        ULONG_PTR pid47 = tt_win_id(tt_self_pid());
        memcpy(tmp + sizeof(ULONG_PTR), &pid47, sizeof pid47);
        if (!tt_poke_copy(b, tmp, sz47)) return ST_ACCESS_VIOLATION;
        break;
    }
    case 51: {                                                                                          /* FileIsRemoteDeviceInformation */
        if (!need(1)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        uint8_t z = 0;
        if (!tt_poke_copy(b, &z, sizeof z)) return ST_ACCESS_VIOLATION;
        break;
    }
    case 53: {                                                                                          /* FileNumaNodeInformation */
        if (!need(2)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        uint16_t z = 0;
        if (!tt_poke_copy(b, &z, sizeof z)) return ST_ACCESS_VIOLATION;
        break;
    }
    case 54: {                                                                                          /* FileStandardLinkInformation */
        if (!need(12)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        uint8_t tmp[12] = {};
        ULONG nl = fi.st.st_nlink ? nt_links(fi.st) : 1u;
        bool dp = tt_file_delete_pending(o.get(), fi.st.st_nlink);
        tt_wr32_le(tmp, nl - (dp && fi.st.st_nlink ? 1u : 0u)); tt_wr32_le(tmp + 4, nl);   /* accessible: without the delete-pending name */
        tmp[8] = dp ? 1 : 0;
        tmp[9] = S_ISDIR(fi.st.st_mode) ? 1 : 0;
        if (!tt_poke_copy(b, tmp, sizeof tmp)) return ST_ACCESS_VIOLATION;
        break;
    }
    case 58: {                                                                                          /* FileVolumeNameInformation */
        std::u16string vn;
        if (is_pipe) {
            vn = u"\\Device\\NamedPipe";
        } else {
            char drv = 'C';
            if (!fi.path.empty()) {
                tt::Malloc<char> wp(tt_unix_to_win(fi.path.c_str()));
                if (wp && wp[0] && wp[1] == ':') drv = wp[0];
            }
            vn = wide(tt_fp::nt_volume(drv));
        }
        ULONG w = 0; NTSTATUS_ s = put_name(vn, b + 4, len - 4, b, &w);
        if (s == ST_ACCESS_VIOLATION) return s;
        return set_iosb(s, 4 + w);
    }
    case 59: {                                                                                          /* FileIdInformation */
        if (!need(24)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        uint8_t tmp[24] = {};
        tt_wr64_le(tmp, vol_serial(o.get(), fi));
        tt_wr64_le(tmp + 8, (uint64_t)fi.st.st_ino);
        if (!tt_poke_copy(b, tmp, sizeof tmp)) return ST_ACCESS_VIOLATION;
        break;
    }
    case 67: {                                                                                          /* FileStorageReserveIdInformation */
        if (!need(8)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        if (!tt_poke_zero(b, 8)) return ST_ACCESS_VIOLATION;
        break;
    }
    case 68: case 70: {                                                                                 /* FileStatInformation (72B) / FileStatLxInformation (96B) */
        ULONG sz = cls == 70 ? 96u : 72u;
        if (!need(sz)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        uint8_t tmp[96] = {};
        tt_wr64_le(tmp, (uint64_t)fi.st.st_ino);
        FBASIC bi; fill_basic(fi.st, fi.birth, fi.path.c_str(), &bi);
        tt_wr64_le(tmp + 8, (uint64_t)bi.Creation); tt_wr64_le(tmp + 16, (uint64_t)bi.Access);
        tt_wr64_le(tmp + 24, (uint64_t)bi.Write); tt_wr64_le(tmp + 32, (uint64_t)bi.Change);
        tt_wr64_le(tmp + 40, (uint64_t)((fi.st.st_size + 4095) & ~4095LL));
        tt_wr64_le(tmp + 48, (uint64_t)fi.st.st_size);
        tt_wr32_le(tmp + 56, bi.Attributes | fi.reparse);
        ULONG stag = (o->u.file.link == TT_FILE_LINK && fi.reparse) ? tt_file_link_tag(o.get()) : S_ISSOCK(fi.st.st_mode) ? 0x80000023u : 0;
        if (!stag) ::tt_reparse_custom_get(fi.st.st_dev, fi.st.st_ino, &stag);
        tt_wr32_le(tmp + 60, stag);
        tt_wr32_le(tmp + 64, fi.st.st_nlink ? nt_links(fi.st) : 1u);
        tt_wr32_le(tmp + 68, 0x001F01FFu);   /* FILE_ALL_ACCESS (effective ACL access, Win11 26100) */
        if (!tt_poke_copy(b, tmp, sz)) return ST_ACCESS_VIOLATION;
        break;
    }
    case 71: {                                                                                          /* FileCaseSensitiveInformation */
        if (!need(4)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        ULONG z = 0u;
        if (!tt_poke_copy(b, &z, sizeof z)) return ST_ACCESS_VIOLATION;
        break;
    }
    case 74: {                                                                                          /* FileKnownFolderInformation */
        ULONG n = len >= 16 ? 16 : 4;
        if (!need(n)) return set_io_status(ST_INFO_LENGTH_MISMATCH);
        if (!tt_poke_zero(b, n)) return ST_ACCESS_VIOLATION;
        break;
    }
    default: return set_io_status(ST_INVALID_INFO_CLASS);
    }
    return set_iosb(ST_SUCCESS, done_info);
}
static uint32_t qif_trace_count;
static __attribute__((noinline, cold)) void trace_query_info_file(NTSTATUS_ st, const void *ra, HANDLE h, const IOSB *io, void *, ULONG, int cls, bool)
{
    if (tt_debug < 2 || __atomic_load_n(&qif_trace_count, __ATOMIC_RELAXED) >= 512u) return;
    const void *caller = tt_sud_unwrap_caller(ra);
    if (tt_code_is_titania(caller)) return;
    if (__atomic_fetch_add(&qif_trace_count, 1, __ATOMIC_RELAXED) >= 512u) return;
    DWORD saved_err = tt_get_last_error();
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(caller, c, sizeof c);
    ULONG_PTR info = 0;
    if (io && (st == ST_SUCCESS || st == ST_BUFFER_OVERFLOW)) (void)tt_peek_copy(&info, &io->Information, sizeof info);
    tt_log("NtQueryInformationFile(h=%p, cls=%d) -> 0x%x info=%zu from %s\n", h, cls, (unsigned)st, (size_t)info, c);
    tt_set_last_error(saved_err);
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS_ traced_query_info_file_ms(HANDLE h, IOSB *io, void *buf, ULONG len, int cls, const void *ra)
{
    NTSTATUS_ st = nt_query_info_file_impl(h, io, buf, len, cls, true);
    trace_query_info_file(st, ra, h, io, buf, len, cls, true);
    return st;
}
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_query_info_file_slow_ms(HANDLE h, IOSB *io, void *buf, ULONG len, int cls)
{
    return nt_query_info_file_impl(h, io, buf, len, cls, true);
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtQueryInformationFile(HANDLE h, IOSB *io, void *buf, ULONG len, int cls)
{
    if (__builtin_expect(tt_debug >= 2 && __atomic_load_n(&qif_trace_count, __ATOMIC_RELAXED) < 512u, 0))
        return traced_query_info_file_ms(h, io, buf, len, cls, __builtin_return_address(0));
    /* 0-spill fast path for non-stat file info classes (Access=8, Mode=16, CompletionNotify=41, IoPriority=43, IsRemote=51). */
    if (cls == 8 || cls == 16 || cls == 41 || cls == 43 || cls == 51) {
        NTSTATUS pst = 0;
        if (__builtin_expect(!tt_probe_write_iosb(io, &pst), 0)) return (NTSTATUS_)pst;
        ULONG min_len = cls == 51 ? 1u : 4u;
        if (__builtin_expect(len < min_len, 0)) return ST_INFO_LENGTH_MISMATCH;
        if (__builtin_expect(!tt_probe_write_aligned(buf, len, min_len, &pst), 0)) return (NTSTATUS_)pst;
        DWORD rights = 0;
        tt_object *o = tt_handle_get_ms(h, 0, &rights);
        if (__builtin_expect(o && o->type == TT_OBJ_FILE && !o->u.file.comm &&
                             (o->u.file.pipe != nullptr ||
                              __atomic_load_n(&o->u.file.ftype, __ATOMIC_RELAXED) == 1u ||
                              __atomic_load_n(&o->u.file.ftype, __ATOMIC_RELAXED) == 3u) &&
                             (cls != 8 || rights != 0), 1)) {
            ULONG val = 0;
            if (cls == 8) val = rights & ~0x00800000u;
            else if (cls == 16) val = tt_file_get_mode_flags_ms(o);
            else if (cls == 41) {
                uint8_t pf = __atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE);
                val = (pf & 3u) | ((pf & 0x10u) ? 4u : 0u);
            } else if (cls == 43) val = 2u;
            if (__builtin_expect(__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0, 0)) tt_object_destroy_ms(o);
            if (__builtin_expect(!tt_poke(&io->Information, (ULONG_PTR)0), 0)) return ST_ACCESS_VIOLATION;
            bool ok = cls == 51 ? tt_poke_zero(buf, 1) : tt_poke((ULONG *)buf, val);
            if (__builtin_expect(!ok, 0)) return ST_ACCESS_VIOLATION;
            if (__builtin_expect(!tt_poke(&io->Information, (ULONG_PTR)min_len) || !tt_poke(&io->Status, ST_SUCCESS), 0))
                return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        }
        if (o && __builtin_expect(__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0, 0)) tt_object_destroy_ms(o);
    }
    return nt_query_info_file_slow_ms(h, io, buf, len, cls);
}
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_set_info_file_impl(HANDLE h, IOSB *io, const void *buf, ULONG len, int cls, bool probe_guest)
{
    NTSTATUS pst = 0;
    if (probe_guest) {
        if (!tt_probe_write_iosb(io, &pst)) return (NTSTATUS_)pst;
    } else if (!io) {
        return ST_ACCESS_VIOLATION;
    }
    DWORD need_acc = 0;
    ULONG min_len = 0;
    size_t buf_align = 4;
    constexpr size_t A8 = TT_64 ? 8 : 4;
    constexpr ULONG rename_hdr = (ULONG)(2 * sizeof(void *) + 8);   /* sizeof(FILE_RENAME_INFORMATION): 24 on x64, 16 on i386 */
    /* Win11 10.0.26100 IopSetOperationLength / IopSetOperationAccess (cls 0..75). */
    switch (cls) {
    case 4:  need_acc = 0x100u;   min_len = 40;                          buf_align = A8;           break;
    case 10: need_acc = 0x10000u; min_len = rename_hdr;                  buf_align = sizeof(void *); break;
    case 11: need_acc = 0;        min_len = rename_hdr;                  buf_align = sizeof(void *); break;
    case 13: need_acc = 0x10000u; min_len = 1;                           buf_align = 1;            break;
    case 14: need_acc = 0;        min_len = 8;                           buf_align = A8;           break;
    case 16: need_acc = 0;        min_len = 4;                           buf_align = 4;            break;
    case 19: need_acc = 0x2u;     min_len = 8;                           buf_align = A8;           break;
    case 20: need_acc = 0x2u;     min_len = 8;                           buf_align = A8;           break;
    case 23: need_acc = 0x100u;   min_len = 8;                           buf_align = 4;            break;
    case 25: need_acc = 0x100u;   min_len = 16;                          buf_align = A8;           break;
    case 27: need_acc = 0;        min_len = (ULONG)sizeof(void *);       buf_align = sizeof(void *); break;
    case 29: need_acc = 0x2u;     min_len = 64;                          buf_align = 4;            break;
    case 30: need_acc = 0;        min_len = (ULONG)(sizeof(HANDLE) + sizeof(ULONG_PTR)); buf_align = sizeof(void *); break;
    case 31: need_acc = 0x2u;     min_len = (ULONG)(sizeof(HANDLE) + 16); buf_align = sizeof(void *); break;
    case 32: need_acc = 0x2u;     min_len = 40;                          buf_align = A8;           break;
    case 36: need_acc = 0x2u;     min_len = (ULONG)(sizeof(HANDLE) + 8); buf_align = sizeof(void *); break;
    case 39: need_acc = 0x2u;     min_len = 8;                           buf_align = A8;           break;
    case 40: need_acc = 0x10000u; min_len = 8;                           buf_align = 4;            break;
    case 41: need_acc = 0;        min_len = 4;                           buf_align = 4;            break;
    case 42: need_acc = 0;        min_len = (ULONG)(sizeof(HANDLE) + sizeof(ULONG_PTR)); buf_align = sizeof(void *); break;
    case 43: need_acc = 0;        min_len = 4;                           buf_align = 4;            break;
    case 44: need_acc = 0;        min_len = 20;                          buf_align = 4;            break;
    case 61: need_acc = 0;        min_len = (ULONG)(2 * sizeof(void *)); buf_align = sizeof(void *); break;   /* FILE_COMPLETION_INFORMATION */
    case 64: need_acc = 0x10000u; min_len = 4;                           buf_align = 4;            break;
    case 65: need_acc = 0x10000u; min_len = rename_hdr;                  buf_align = sizeof(void *); break;
    case 67: need_acc = 0;        min_len = 8;                           buf_align = 4;            break;
    case 69: need_acc = 0x10000u; min_len = rename_hdr;                  buf_align = sizeof(void *); break;
    case 71: need_acc = 0x100u;   min_len = 4;                           buf_align = 4;            break;
    case 72: need_acc = 0;        min_len = rename_hdr;                  buf_align = sizeof(void *); break;
    case 74: need_acc = 0x100u;   min_len = 4;                           buf_align = 4;            break;
#if TT_64
    case 75: need_acc = 0;        min_len = 4;                           buf_align = 4;            break;
#endif
    default: return ST_INVALID_INFO_CLASS;
    }
    if (len < min_len) return ST_INFO_LENGTH_MISMATCH;
    tt::Ref o; DWORD rights;
    if (NTSTATUS_ st = file_ref(h, o, &rights)) return st;
    if (!tt_rights_all(rights, need_acc)) return ST_ACCESS_DENIED;
    if (probe_guest) {
        if (!tt_probe_read_aligned(buf, len, buf_align, &pst)) return (NTSTATUS_)pst;
    } else if (!buf) {
        return ST_ACCESS_VIOLATION;
    }
    ULONG nl = 0;
    if (cls == 10 || cls == 65 || cls == 11 || cls == 72) {   /* the length of the new name is looked at first and leaves io alone (RUN18 CU 1) */
        memcpy(&nl, (const uint8_t *)buf + 2 * sizeof(void *), 4);
        if (!nl || (nl & 1u) || nl > len - (2 * sizeof(void *) + 4)) return ST_INVALID_PARAMETER;
    }
    if (cls == 30) {   /* FileCompletionInformation { port, key }: what CreateIoCompletionPort does. Only a success writes io */
        struct { HANDLE port; ULONG_PTR key; } ci;
        memcpy(&ci, buf, sizeof ci);
        if ((o->type == TT_OBJ_FILE && !o->u.file.overlapped) || __atomic_load_n(&o->port, __ATOMIC_ACQUIRE)) return ST_INVALID_PARAMETER;   /* one that has a port, before the port is looked at (Win11 26100) */
        tt::Ref port;
        if (NTSTATUS_ st = tt_nt_ref_rights(ci.port, TT_OBJ_IOCP, port, &rights)) return st;
        if (!tt_rights_all(rights, 0x2u /* IO_COMPLETION_MODIFY_STATE */)) return ST_ACCESS_DENIED;
        if (tt_iocp_bind(h, port.get(), ci.key)) return ST_INVALID_PARAMETER;   /* it has one already */
        if (!(__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & 2u /* FILE_SKIP_SET_EVENT_ON_HANDLE */)) {
            __atomic_or_fetch(&o->port_flags, (uint8_t)0x20u, __ATOMIC_RELEASE);
            tt_obj_lock(o.get()); tt_obj_wake_locked(o.get()); tt_obj_unlock(o.get());
        }
        io->Information = 0;
        return io->Status = ST_SUCCESS;
    }
    if (cls == 61) {   /* FileReplaceCompletionInformation { port or NULL, key }: another port, or none (bug: INVALID_INFO_CLASS
                          after a length check that wanted 20 bytes on x64, so Go's net.Conn.File() failed) */
        struct { HANDLE port; ULONG_PTR key; } ci;
        memcpy(&ci, buf, sizeof ci);
        tt::Ref port;
        if (ci.port) {
            if (o->type == TT_OBJ_FILE && !o->u.file.overlapped) return ST_INVALID_PARAMETER;
            if (NTSTATUS_ st = tt_nt_ref_rights(ci.port, TT_OBJ_IOCP, port, &rights)) return st;
            if (!tt_rights_all(rights, 0x2u /* IO_COMPLETION_MODIFY_STATE */)) return ST_ACCESS_DENIED;
        }
        extern bool tt_iocp_replace(tt_object *f, tt_object *port_obj, ULONG_PTR key);
        if (!tt_iocp_replace(o.get(), port.get(), ci.key)) return ST_INVALID_PARAMETER;
        io->Information = 0;
        return io->Status = ST_SUCCESS;
    }
    if (cls == 41) {   /* FileIoCompletionNotificationInformation: SetFileCompletionNotificationModes' flags, which only add up */
        ULONG flags;
        memcpy(&flags, buf, sizeof flags);
        if (o->type == TT_OBJ_FILE && !o->u.file.overlapped) return ST_INVALID_PARAMETER;
        uint8_t bits = (uint8_t)((flags & 3u) | ((flags & 4u) ? 0x10u : 0u));
        if (bits) __atomic_or_fetch(&o->port_flags, bits, __ATOMIC_RELEASE);
        if (bits & 2u /* FILE_SKIP_SET_EVENT_ON_HANDLE */) {
            __atomic_and_fetch(&o->port_flags, (uint8_t)~0x20u, __ATOMIC_RELEASE);
            if (o->type == TT_OBJ_FILE && o->u.file.pipe) tt_pipe_transfer_pends(o.get());
        }
        io->Information = 0;
        return io->Status = ST_SUCCESS;
    }
    io->Information = 0;
    if (cls == 27 && o->u.file.fd < 0) {   /* FileMailslotSetInformation */
        extern bool tt_mailslot_any(void);
        extern NTSTATUS tt_mailslot_set_info(tt_object *o, const void *buf, ULONG len);
        if (tt_mailslot_any()) {
            NTSTATUS_ st = (NTSTATUS_)tt_mailslot_set_info(o.get(), buf, len);
            if (st == ST_SUCCESS) { io->Information = 0; io->Status = ST_SUCCESS; }
            return st;
        }
    }
    if (cls == 23 && (o->u.file.pipe || (o->type == TT_OBJ_FILE && tt_pipe_anon_mode(o.get()) >= 0))) return io->Status = tt_pipe_set_info(o.get(), cls, (void *)buf, len);   /* FilePipeInformation */
    const uint8_t *b = (const uint8_t *)buf;
    switch (cls) {
    case 13: case 64: {                                                                                                        /* FileDispositionInformation(Ex) */
        if (len < (cls == 13 ? 1u : 4u)) return io->Status = ST_INFO_LENGTH_MISMATCH;
        ULONG dflags = 0;
        if (cls == 13) dflags = b[0] ? 1u : 0u;
        else memcpy(&dflags, b, 4);
        if (cls == 64 && (dflags & ~0x1Fu)) return io->Status = (NTSTATUS_)0xC00000BB /* STATUS_NOT_SUPPORTED */;
        if ((dflags & 1u) && o->u.file.fd >= 0 && !o->u.file.is_dir && !o->u.file.pipe && !o->u.file.sock) {
            struct stat st{};
            if (!fstat(o->u.file.fd, &st) && S_ISREG(st.st_mode) && ::tt_vm_file_is_mapped(st.st_dev, st.st_ino))
                return io->Status = ST_CANNOT_DELETE;
        }
        if ((dflags & 3u) == 3u && tt_tx_stage_gone(o.get(), nullptr, 0, true))
            return io->Status = (NTSTATUS_)0xC0190001;   /* STATUS_TRANSACTIONAL_CONFLICT (sweep309 q1440.stage.*.handle_Ex_POSIX.*) */
        extern NTSTATUS tt_file_set_disposition(tt_object *o, ULONG flags);
        NTSTATUS_ s = tt_file_set_disposition(o.get(), dflags);
        if (s) return io->Status = s;
        tt_tx_stage_gone(o.get(), nullptr, dflags & 8u ? 1 : 2, dflags & 1u);   /* ON_CLOSE is the handle's DELETE_ON_CLOSE */
        break;
    }
    case 16: {                                                                                                                 /* FileModeInformation */
        /* only WRITE_THROUGH, SEQUENTIAL_ONLY and one SYNCHRONOUS_IO bit, which must match how the handle was opened
         * (Win11 IopSetModeInformation): a synchronous handle needs a sync bit, an overlapped one none */
        ULONG m = 0; memcpy(&m, b, 4);
        if ((m & ~0x36u) || (m & 0x30u) == 0x30u || ((m & 0x30u) != 0) == (bool)o->u.file.overlapped) return io->Status = ST_INVALID_PARAMETER;
        tt_file_update_mode_flags(o.get(), m);
        break;
    }
    case 43: {                                                                                                                 /* FileIoPriorityHintInformation */
        if (len < 4) return io->Status = ST_INFO_LENGTH_MISMATCH;
        ULONG hint = 0; memcpy(&hint, b, 4);
        if (hint >= 3) return io->Status = ST_INVALID_PARAMETER;
        break;
    }
    case 14: {                                                                                                                 /* FilePositionInformation */
        if (len < 8 || o->u.file.fd < 0) return io->Status = ST_INVALID_PARAMETER;
        int64_t pos = 0; memcpy(&pos, b, 8);
        if (lseek(o->u.file.fd, pos, SEEK_SET) < 0) return io->Status = ST_INVALID_PARAMETER;
        break;
    }
    case 19: case 20: {                                                                                                        /* Allocation / EndOfFile */
        if (len < 8) return io->Status = ST_INFO_LENGTH_MISMATCH;
        if (o->u.file.fd < 0 || o->u.file.pipe || o->u.file.sock || o->u.file.is_dir) return io->Status = ST_INVALID_PARAMETER;
        int64_t raw_v = 0; memcpy(&raw_v, b, 8);
        if (raw_v < 0) return io->Status = ST_INVALID_PARAMETER;
        int64_t v = raw_v;
        if (cls == 19 && raw_v > 0) {
            if ((uint64_t)raw_v > (uint64_t)INT64_MAX - 4095ULL) return io->Status = ST_INVALID_PARAMETER;
            v = (int64_t)(((uint64_t)raw_v + 4095ULL) & ~4095ULL);   /* NTFS 4096B cluster rounding (Win11 26100 S123-NFP-05/58) */
        }
        struct stat st;
        if (fstat(o->u.file.fd, &st)) return io->Status = win32_to_status(tt_errno_to_win(errno));
        extern void tt_file_restore_frozen_times(tt_object *o, bool is_write);
        /* (sweep116 mapped.*) check mapped state against raw requested size before cluster rounding, then cut to rounded size */
        if (raw_v < st.st_size) {
            const off_t cut_to = v < st.st_size ? (off_t)v : (off_t)-1;
            const DWORD e = ::tt_vm_file_is_mapped(st.st_dev, st.st_ino) ? 1224 : tt_share_cut(o->u.file.fd, st, cut_to);
            if (e) return io->Status = e == 1224 ? (NTSTATUS_)0xC0000243 /* STATUS_USER_MAPPED_FILE */ : win32_to_status(e);
            if (cut_to >= 0) tt_file_restore_frozen_times(o.get(), true);
        }
        if (cls == 20 && v >= st.st_size) {
            if (TEMP_FAILURE_RETRY(ftruncate(o->u.file.fd, v))) return io->Status = win32_to_status(tt_errno_to_win(errno));
            tt_file_restore_frozen_times(o.get(), true);
        } else if (cls == 19 && v > st.st_size) {   /* (bug: success on a full disk). What cannot reserve at all (NUL, a pipe, some file systems) is no error */
            int e;
            do e = fallocate(o->u.file.fd, FALLOC_FL_KEEP_SIZE, 0, v) ? errno : 0; while (e == EINTR);
            if (e == ENOSPC || e == EDQUOT || e == EFBIG || e == EIO) return io->Status = win32_to_status(tt_errno_to_win(e));
        }
        break;
    }
    case 4: {                                                                                                                  /* FileBasicInformation: times, attributes */
        if (len < 40) return io->Status = ST_INFO_LENGTH_MISMATCH;
        FBASIC bi; memcpy(&bi, b, sizeof bi);
        if (bi.Creation < -2 || bi.Access < -2 || bi.Write < -2 || bi.Change < -2)
            return io->Status = ST_INVALID_PARAMETER;   /* Win11 26100 S123-NFP-03: only 0, -1 (freeze), -2 (unfreeze) allowed */
        struct timespec ts[2] = { { 0, UTIME_OMIT }, { 0, UTIME_OMIT } };
        auto set = [](int64_t ft, struct timespec &t) {
            if (ft <= 0) return;
            t = tt_ft100_to_unix_timespec((uint64_t)ft);
        };
        set(bi.Access, ts[0]); set(bi.Write, ts[1]);
        const tt_ftime ft[2] = { bi.Access > 0 ? tt_ft100_to_ftime((uint64_t)bi.Access) : tt_ftime{ 0, UTIME_OMIT },   /* (i386: ts ends in 2038) */
                                 bi.Write > 0 ? tt_ft100_to_ftime((uint64_t)bi.Write) : tt_ftime{ 0, UTIME_OMIT } };
        if (o->u.file.fd >= 0 && !o->u.file.pipe && !o->u.file.sock) {
            bool times_ok = tt_set_ftimes(o->u.file.fd, nullptr, ft) == 0;
            if (!times_ok && errno == EBADF && (ts[0].tv_nsec != UTIME_OMIT || ts[1].tv_nsec != UTIME_OMIT)) {
                extern bool tt_handle_name(tt_object *o, std::string *out);
                extern void tt_link_mark_refresh_mtime(const char *path, const struct stat *old_ls);
                std::string cur;
                if (tt_handle_name(o.get(), &cur)) {
                    struct stat old_ls;
                    bool is_lnk = o->u.file.link == TT_FILE_LINK && !fstat(o->u.file.fd, &old_ls);
                    if (!tt_set_ftimes(AT_FDCWD, cur.c_str(), ft, o->u.file.link == TT_FILE_LINK ? AT_SYMLINK_NOFOLLOW : 0) && is_lnk)
                        tt_link_mark_refresh_mtime(cur.c_str(), &old_ls);
                }
            }
        } else {
            tt::Malloc<char> fp(tt_file_path_dup(o.get()));
            if (fp) (void)tt_set_ftimes(AT_FDCWD, fp, ft);
        }
        if (bi.Attributes && o->u.file.fd >= 0 && !o->u.file.pipe && !o->u.file.sock) {
            if (o->u.file.link == TT_FILE_LINK) {
                extern bool tt_handle_name(tt_object *o, std::string *out);
                extern bool tt_link_attrs_set(const char *path, const struct stat *ls, DWORD attrs);
                std::string cur;
                if (tt_handle_name(o.get(), &cur))
                    tt_link_attrs_set(cur.c_str(), nullptr, bi.Attributes & ~0x10u);
            } else {
                extern DWORD tt_fd_attrs_set(int fd, DWORD a);   /* file_path.cpp (bug: through the file's name, "foo." changed its neighbour "foo") */
                if (DWORD e = tt_fd_attrs_set(o->u.file.fd, bi.Attributes & ~0x10u)) return io->Status = win32_to_status(e);
            }
        }
        if (bi.Creation > 0 && o->u.file.fd >= 0 && !o->u.file.pipe && !o->u.file.sock) {
            extern void tt_fd_created_set(int fd, uint64_t ft);   /* file_path.cpp */
            tt_fd_created_set(o->u.file.fd, (uint64_t)bi.Creation);
        }
        extern void tt_file_update_time_freeze(tt_object *o, int64_t a, int64_t w);
        tt_file_update_time_freeze(o.get(), bi.Access, bi.Write);
        break;
    }
    case 10: case 65: case 11: case 72: {                                                                                      /* FileRename/LinkInformation(Ex) */
        const size_t P = sizeof(void *);   /* FILE_RENAME_INFORMATION: flags, RootDirectory at P, FileNameLength at 2P, FileName at 2P+4 */
        const size_t hdr = 2 * P + 4;
        if (o->u.file.fd < 0 || o->u.file.pipe || o->u.file.sock) return io->Status = ST_INVALID_PARAMETER;
        ULONG flags = 0;
        if (cls == 65 || cls == 72) memcpy(&flags, b, 4);
        else flags = b[0] ? 1u : 0u;
        extern bool tt_handle_name(tt_object *o, std::string *out);   /* share.cpp: a link the handle came through moves, not its target */
        std::string src;
        if (!tt_handle_name(o.get(), &src)) return io->Status = o->u.file.link ? (NTSTATUS_)0xC0000034 /* OBJECT_NAME_NOT_FOUND */ : ST_INVALID_PARAMETER;
        std::u16string n;
        if (!tt::try_str_reset_resize(n, nl / 2)) return io->Status = ST_NO_MEMORY;
        if (!tt_peek_copy(n.data(), b + hdr, nl)) return io->Status = ST_ACCESS_VIOLATION;
        if (n.find(u'\0') != std::u16string::npos) return io->Status = ST_OBJECT_NAME_INVALID;   /* sweep194 rename.* (bug: "there<NUL>ev" replaced the file "there") */
        HANDLE root = NULL; memcpy(&root, b + P, sizeof root);
        const bool link = cls == 11 || cls == 72;   /* FileLinkInformation(Ex): another name, the handle stays where it is */
        std::string name;
        const bool stream = tt_is_stream(src.c_str());
        if (stream || n[0] == u':') {   /* the name of a stream, which never leaves its file (sweep215 setname.*, stream.*; bug: "new" made a file of it) */
            if (root || (stream && (link || n[0] != u':'))) return io->Status = ST_INVALID_PARAMETER;
            if (link) return io->Status = ST_OBJECT_NAME_INVALID;
            const std::string ns = utf8(n);
            size_t np_cap = src.size() + ns.size() + 1u;
            char *np = (char *)malloc(np_cap);
            if (!np) return io->Status = ST_NO_MEMORY;
            if (NTSTATUS_ s = tt_rename_to_stream(src.c_str(), o.get(), ns.c_str(), flags, &name)) { free(np); return io->Status = s; }
            tt_tx_stage_gone(nullptr, src.c_str(), 4, true);
            if (name.size() < np_cap) { memcpy(np, name.c_str(), name.size() + 1u); tt_file_path_set(o.get(), np); }
            else { free(np); if (char *np2 = strdup(name.c_str())) tt_file_path_set(o.get(), np2); }
            break;
        }
        char *ux = nullptr;
        std::u16string dst;
        if (!root && !n.empty() && n[0] != u'\\') {   /* a relative name without a root: the file's own directory */
            /* (bug, DATA LOSS: made a plain Windows name of the folder "R.E.M.", the file went to "R.E.M" and replaced the one there) */
            const size_t sl = src.rfind('/');
            dst = exact_win_name(sl ? src.substr(0, sl).c_str() : "/");
            if (dst.empty()) return io->Status = ST_NO_MEMORY;
            if (dst.back() == u'\\') dst.pop_back();
            for (size_t i = 0, e; i < n.size(); i = e + 1) {   /* "\\?\" takes no "." and "..", so they are done here, as Win32 does */
                e = std::min(n.find_first_of(u"\\/", i), n.size());
                const std::u16string part = n.substr(i, e - i);
                if (part == u"..") { if (const size_t up = dst.rfind(u'\\'); up > 3) dst.resize(up); }
                else if (!part.empty() && part != u".") dst += u'\\' + part;
            }
            if (dst.back() == u':') dst += u'\\';
        } else {
            if (root) {
                std::u16string dp;
                if (tt_nt_dir_path(root, dp)) return io->Status = ST_OBJECT_TYPE_MISMATCH;
            } else if (!n.empty() && n[0] == u'\\') {
                /* Win11 FileRenameInformation NT namespace validation (ntdll:file:2229..2247). */
                if (n.size() >= 2 && n[1] == u'\\') return io->Status = ST_OBJECT_NAME_INVALID;
                if (n.size() == 1) return io->Status = ST_OBJECT_TYPE_MISMATCH;
                bool is_dir = false, trailing_dir = false;
                if (::tt_nt_resolve_symlinks(n, true, &is_dir, &trailing_dir)) {
                    if (trailing_dir) return io->Status = ST_OBJECT_NAME_INVALID;
                    if (is_dir) return io->Status = ST_OBJECT_TYPE_MISMATCH;
                }
                if (n.size() >= 2 && n[1] == u'\\') return io->Status = ST_OBJECT_NAME_INVALID;
                if (n.size() == 1) return io->Status = ST_OBJECT_TYPE_MISMATCH;
                if (istarts(n, "\\Device\\NamedPipe") && (n.size() == 17 || n[17] == u'\\'))
                    return io->Status = (NTSTATUS_)0xC00000D4; /* STATUS_NOT_SAME_DEVICE */
                if (istarts(n, "\\ObjectTypes\\")) return io->Status = ST_OBJECT_TYPE_MISMATCH;
                if (istarts(n, "\\??\\") && n.size() == 6 && n[5] == u':') return io->Status = ST_INVALID_PARAMETER;
                if (!istarts(n, "\\??\\") && !istarts(n, "\\DosDevices\\") && !istarts(n, "\\GLOBAL??\\") &&
                    !istarts(n, "\\SystemRoot") && !istarts(n, "\\Device\\HarddiskVolume")) {
                    return io->Status = n.find(u'\\', 1) == std::u16string::npos ? (NTSTATUS_)0xC0000034 : ST_OBJECT_PATH_NOT_FOUND;
                }
            }
            tt_oa oac = { sizeof(OBJECT_ATTRIBUTES_), root, 0, NULL, NULL, true, n };
            NTSTATUS_ s = nt_to_win32_oa(oac, dst);
            if (s) return io->Status = s;
            if (istarts(dst, "\\\\.\\")) {   /* a device, what "nul" and "C:\dir\nul" are, is no new name (sweep116 devnames.*; bug: a file "nul") */
                const std::u16string dev = dst.substr(4);
                auto is = [&](const char *d) { return dev.size() == strlen(d) && istarts(dev, d); };
                bool port = is("AUX") || is("PRN") || (dev.size() == 4 && (istarts(dev, "COM") || istarts(dev, "LPT")));
                bool con = is("CON"), volume = dev.size() == 2 && dev[1] == u':';
                bool other = is("NUL") || is("CONIN$") || is("CONOUT$") || is("pipe") || istarts(dev, "pipe\\");
                return io->Status = port ? ST_OBJECT_NAME_NOT_FOUND : con || volume ? ST_INVALID_PARAMETER : other ? (NTSTATUS_)0xC00000D4 /* STATUS_NOT_SAME_DEVICE */ : ST_OBJECT_PATH_NOT_FOUND;
            }
        }
        if (DWORD e = tt_new_name_resolve_unix(utf8(dst).c_str(), &ux, &name)) return io->Status = win32_to_status(e);
        size_t np_cap = !link ? name.size() + 1u : 0;
        char *np = !link ? (char *)malloc(np_cap) : nullptr;
        if (!link && !np) { free(ux); return io->Status = ST_NO_MEMORY; }
        extern NTSTATUS tt_share_link(tt_object *o, const char *dst, ULONG flags, std::string *name);   /* share.cpp */
        extern NTSTATUS tt_share_rename(const char *src, tt_object *o, const char *dst, ULONG flags, std::string *name);
        NTSTATUS_ s = link ? tt_share_link(o.get(), ux, flags, &name) : tt_share_rename(src.c_str(), o.get(), ux, flags, &name);
        free(ux);
        if (link || s) { free(np); return io->Status = s; }
        tt_tx_stage_gone(nullptr, src.c_str(), 4, true);
        if (name.size() < np_cap) { memcpy(np, name.c_str(), name.size() + 1u); tt_file_path_set(o.get(), np); }
        else { free(np); if (char *np2 = strdup(name.c_str())) tt_file_path_set(o.get(), np2); }
        break;
    }
    default: return io->Status = ST_INVALID_INFO_CLASS;
    }
    return io->Status = ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtSetInformationFile(HANDLE h, IOSB *io, void *buf, ULONG len, int cls)
{
    return nt_set_info_file_impl(h, io, buf, len, cls, true);
}
static WINAPI NTSTATUS_ tt_NtQueryVolumeInformationFile(HANDLE h, IOSB *io, void *buf, ULONG len, int cls)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_iosb(io, &pst)) return (NTSTATUS_)pst;
    constexpr size_t A8 = TT_64 ? 8 : 4;
    /* Win11 10.0.26100 IopQueryFsOperationLength (cls 0..15) */
    struct FsQDesc { uint8_t min_len, align8; };
    static const FsQDesc fsq_tbl[16] = {
        /*  0 */ {  0, 0 }, { 18, 1 }, {  0, 0 }, { 24, 1 },
        /*  4 */ {  8, 0 }, { 16, 0 }, { 48, 1 }, { 32, 1 },
        /*  8 */ { 64, 1 }, { 12, 0 }, {  4, 0 }, { 28, 0 },
        /* 12 */ {  4, 0 }, { 16, 1 }, { 96, 1 }, { 16, 0 },
    };
    if (cls < 0 || cls >= 16 || !fsq_tbl[cls].min_len) return ST_INVALID_INFO_CLASS;
    if (len < fsq_tbl[cls].min_len) return ST_INFO_LENGTH_MISMATCH;
    if (!tt_probe_write_aligned(buf, len, fsq_tbl[cls].align8 ? A8 : 4, &pst)) return (NTSTATUS_)pst;
    auto set_iosb = [&](NTSTATUS_ st, ULONG_PTR info) -> NTSTATUS_ {
        if (!tt_poke_copy(&io->Information, &info, sizeof info) ||
            !tt_poke_copy(&io->Status, &st, sizeof st))
            return ST_ACCESS_VIOLATION;
        return st;
    };
    if (tt_console_is_any_handle(h)) {
        if (cls == 4) {
            ULONG dev[2] = { 0x50u /* FILE_DEVICE_CONSOLE */, 0x00020000u /* FILE_DEVICE_ALLOW_APPCONTAINER_TRAVERSAL */ };
            if (!tt_poke_copy(buf, dev, sizeof dev)) return ST_ACCESS_VIOLATION;
            return set_iosb(ST_SUCCESS, 8);
        }
        return set_iosb(ST_INVALID_DEVICE_REQUEST, 0);
    }
    if (tt_is_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    tt::Ref o = tt::handle(h, 0);
    if (!o) return ST_INVALID_HANDLE;
    if (o->type != TT_OBJ_FILE && o->type != TT_OBJ_SOCKET) return ST_OBJECT_TYPE_MISMATCH;
    bool is_pipe = (o->type == TT_OBJ_FILE && o->u.file.pipe != nullptr);
    struct stat pst_{};
    bool have_st = false;
    if (!is_pipe && o->type == TT_OBJ_FILE && o->u.file.fd >= 0) {
        if (!fstat(o->u.file.fd, &pst_)) {
            have_st = true;
            if (S_ISFIFO(pst_.st_mode)) is_pipe = true;
        }
    }
    if (cls == 9) return ST_OBJECT_NAME_INVALID;   /* FileFsDriverPathInformation (0xC0000033): leaves io unchanged */
    if (is_pipe && (cls == 6 || cls == 8 || cls >= 10)) return ST_NOT_SUPPORTED;
    if (cls == 10 || cls == 13 || cls == 15) return ST_INVALID_PARAMETER;
    uint8_t *b = (uint8_t *)buf;
    if (cls == 4) {   /* FileFsDeviceInformation: what kind of object is behind the handle */
        ULONG type = 0x7 /* FILE_DEVICE_DISK */, ch = 0;
        if (is_pipe) type = 0x11;   /* FILE_DEVICE_NAMED_PIPE */
        else if (have_st) {
            if (S_ISFIFO(pst_.st_mode) || (S_ISSOCK(pst_.st_mode) && !o->u.file.path)) type = 0x11;   /* FILE_DEVICE_NAMED_PIPE */
            else if (S_ISCHR(pst_.st_mode)) type = isatty(o->u.file.fd) ? 0x50 /* CONSOLE */ : 0x15 /* NULL */;
        } else if (o->type == TT_OBJ_SOCKET) type = 0x12;   /* FILE_DEVICE_NETWORK */
        ULONG dev[2] = { type, ch };
        if (!tt_poke_copy(b, dev, sizeof dev)) return ST_ACCESS_VIOLATION;
        return set_iosb(ST_SUCCESS, 8);
    }
    const char16_t *fat = (cls == 5 || cls == 11) && !is_pipe && o->type == TT_OBJ_FILE && o->u.file.fd >= 0 ? tt_fat_name(o->u.file.fd) : nullptr;
    ULONG sector = 512;
    auto query_statvfs = [&](struct statvfs *vs_out, ULONG *per_out) {
        bool ok_vs = false;
        if (o->type == TT_OBJ_FILE) {
            if (o->u.file.fd >= 0) {
                ok_vs = (have_st || fstat(o->u.file.fd, &pst_) == 0) && ntdll_fstatvfs(o->u.file.fd, vs_out) == 0;
            } else {
                tt::Malloc<char> fp(tt_file_path_dup(o.get()));
                struct stat st{};
                ok_vs = fp && stat(fp, &st) == 0 && tt_statvfs(fp, vs_out) == 0;
            }
        }
        if (!ok_vs) memset(vs_out, 0, sizeof *vs_out);
        *per_out = vs_out->f_frsize >= 512 ? (ULONG)(vs_out->f_frsize / 512) : 8;
    };
    switch (cls) {
    case 1: {   /* FileFsVolumeInformation */
        file_info fi = stat_obj(o.get(), have_st ? &pst_ : nullptr, nullptr, false, false, true);
        uint8_t hdr[18] = {};
        int64_t vct = 132539328000000000LL; /* 2021-01-01 00:00:00 UTC */
        ULONG ser = vol_serial(o.get(), fi);   /* VolumeSerialNumber: GetVolumeInformation's (was st_dev) */
        memcpy(hdr, &vct, 8);
        memcpy(hdr + 8, &ser, 4);
        hdr[16] = 1; /* SupportsObjects = TRUE (NTFS) */
        if (!tt_poke_copy(b, hdr, sizeof hdr)) return ST_ACCESS_VIOLATION;
        std::u16string label;
        if (!fi.path.empty()) {
            char *wp = tt_unix_to_win(fi.path.c_str());
            if (wp) {
                if (((wp[0] >= 'A' && wp[0] <= 'Z') || (wp[0] >= 'a' && wp[0] <= 'z')) && wp[1] == ':') {
                    extern bool tt_lookup_custom_vol_label(const char *root_path, std::u16string &label_out);
                    char root_key[4] = { (char)tolower((unsigned char)wp[0]), ':', '\\', 0 };
                    tt_lookup_custom_vol_label(root_key, label);
                }
                free(wp);
            }
        }
        ULONG w = 0; NTSTATUS_ s = put_name(label, b + 18, len - 18, b + 12, &w);
        if (s == ST_ACCESS_VIOLATION) return s;
        return set_iosb(s, 18 + w);
    }
    case 3: case 7: {   /* FileFsSizeInformation / FileFsFullSizeInformation */
        struct statvfs vs{}; ULONG per = 8;
        query_statvfs(&vs, &per);
        ULONG n = cls == 3 ? 24 : 32;
        uint8_t out[32] = {};
        int64_t *q = (int64_t *)out;
        q[0] = (int64_t)vs.f_blocks;
        q[1] = (int64_t)vs.f_bavail;
        if (cls == 7) { q[2] = (int64_t)vs.f_bfree; memcpy(out + 24, &per, 4); memcpy(out + 28, &sector, 4); }
        else { memcpy(out + 16, &per, 4); memcpy(out + 20, &sector, 4); }
        if (!tt_poke_copy(b, out, n)) return ST_ACCESS_VIOLATION;
        return set_iosb(ST_SUCCESS, n);
    }
    case 5: {   /* FileFsAttributeInformation: report NTFS-like semantics */
        ULONG hdr[2] = { fat ? TT_FAT_FLAGS : TT_NTFS_FLAGS, 255u };
        if (!tt_poke_copy(b, hdr, sizeof hdr)) return ST_ACCESS_VIOLATION;
        std::u16string fsname = is_pipe ? u"NPFS" : fat ? fat : u"NTFS";
        ULONG w = 0; NTSTATUS_ s = put_name(fsname, b + 12, len - 12, b + 8, &w);
        if (s == ST_ACCESS_VIOLATION) return s;
        return set_iosb(s, 12 + w);
    }
    case 6: if (!tt_poke_zero(b, 48)) return ST_ACCESS_VIOLATION; return set_iosb(ST_SUCCESS, 48);   /* FileFsControlInformation */
    case 8: if (!tt_poke_zero(b, 64)) return ST_ACCESS_VIOLATION; return set_iosb(ST_SUCCESS, 64);   /* FileFsObjectIdInformation */
    case 11: {   /* FileFsSectorSizeInformation (28B) */
        /* as FileStorageInfo, whatever the clusters (Win11 26100, run24 p51_sweep375 q1440.info.*; bug: clusters of 128 KiB were the disk's sectors, for unbuffered reads) */
        ULONG v[7] = { sector, 4096, 4096, fat ? sector : 4096, 3 /* ALIGNED_DEVICE | PARTITION_ALIGNED_ON_DEVICE */, 0, 0 };
        if (!tt_poke_copy(b, v, sizeof v)) return ST_ACCESS_VIOLATION;
        return set_iosb(ST_SUCCESS, 28);
    }
    case 12: { ULONG z = 0; if (!tt_poke_copy(b, &z, sizeof z)) return ST_ACCESS_VIOLATION; return set_iosb(ST_SUCCESS, 4); } /* FileFsDataCopyInformation */
    case 14: {   /* FileFsFullSizeInformationEx (96B) */
        struct statvfs vs{}; ULONG per = 8;
        query_statvfs(&vs, &per);
        uint8_t out[96] = {};
        uint64_t *q = (uint64_t *)out;
        q[0] = (uint64_t)vs.f_blocks; q[1] = (uint64_t)vs.f_bavail;
        q[3] = (uint64_t)vs.f_blocks; q[4] = (uint64_t)vs.f_bavail;
        q[6] = vs.f_blocks >= vs.f_bavail ? (uint64_t)(vs.f_blocks - vs.f_bavail) : 0ull;
        memcpy(out + 88, &per, 4); memcpy(out + 92, &sector, 4);
        if (!tt_poke_copy(b, out, sizeof out)) return ST_ACCESS_VIOLATION;
        return set_iosb(ST_SUCCESS, 96);
    }
    default: return ST_INVALID_INFO_CLASS;
    }
}
static std::string make_short_name(const std::string &name)
{
    if (name.empty() || name == "." || name == "..") return {};
    auto is_83_char = [](unsigned char c) -> bool {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) return true;
        return c == '$' || c == '%' || c == '\'' || c == '-' || c == '_' || c == '@' || c == '~' ||
               c == '`' || c == '!' || c == '(' || c == ')' || c == '{' || c == '}' || c == '^' || c == '#' || c == '&';
    };
    size_t dot = name.rfind('.');
    size_t first_dot = name.find('.');
    bool has_dot = (dot != std::string::npos);
    bool valid_83 = (!has_dot || first_dot == dot) && name[0] != '.' && name.back() != '.';
    size_t base_len = has_dot ? dot : name.size();
    size_t ext_len = has_dot ? (name.size() - dot - 1) : 0;
    if (base_len == 0 || base_len > 8 || ext_len > 3) valid_83 = false;
    if (valid_83) {
        for (size_t i = 0; i < name.size(); i++) {
            if (i != dot && !is_83_char((unsigned char)name[i])) { valid_83 = false; break; }
        }
    }
    if (valid_83) return {};
    std::string base, ext;
    for (size_t i = 0; i < base_len && base.size() < 6; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c == '.' || c == ' ') continue;
        if (c >= 'a' && c <= 'z') c = (unsigned char)(c - 'a' + 'A');
        else if (!is_83_char(c)) c = '_';
        base.push_back((char)c);
    }
    if (base.empty()) base = "_";
    if (has_dot) {
        for (size_t i = dot + 1; i < name.size() && ext.size() < 3; i++) {
            unsigned char c = (unsigned char)name[i];
            if (c == '.' || c == ' ') continue;
            if (c >= 'a' && c <= 'z') c = (unsigned char)(c - 'a' + 'A');
            else if (!is_83_char(c)) c = '_';
            ext.push_back((char)c);
        }
    }
    if (base.size() < 2) {
        uint32_t h = 2166136261u;
        for (unsigned char c : name) h = (h ^ c) * 16777619u;
        char hex[5];
        snprintf(hex, sizeof hex, "%04X", (unsigned)(h & 0xFFFFu));
        base += hex;
    }
    std::string sn = base + "~1";
    if (!ext.empty()) { sn.push_back('.'); sn += ext; }
    return sn;
}
/* entries of the classes callers use: Directory(1), FullDirectory(2), BothDirectory(3), Names(12),
 * IdBothDirectory(37), IdFullDirectory(38); 8-byte aligned, linked by NextEntryOffset */
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_query_dir_file_impl(HANDLE h, HANDLE ev, void *apc, void *ctx, IOSB *io, void *buf, ULONG len, int cls, BOOLEAN single, UNICODE_STRING *mask, BOOLEAN restart, bool no_cursor_update)
{
    (void)apc; (void)ctx;
    tt::Ref o; DWORD rights;
    if (NTSTATUS_ st = file_ref(h, o, &rights)) return st;
    NTSTATUS pst = 0;
    if (!tt_probe_write_iosb(io, &pst)) return (NTSTATUS_)pst;
    if (len && !tt_probe_write_range(buf, len, &pst)) return (NTSTATUS_)pst;
    if (!buf) return ST_INVALID_PARAMETER;
    if (!tt_rights_all(rights, 0x1u /* FILE_LIST_DIRECTORY */)) return ST_ACCESS_DENIED;
    std::u16string mask_str;
    bool has_mask = false;
    if (mask) {
        if (!tt_probe_unicode_string(mask, mask_str, &pst)) return (NTSTATUS_)pst;
        has_mask = true;
    }
    tt::Ref ev_ref; DWORD ev_rights;
    if (ev) {
        if (NTSTATUS_ est = tt_nt_ref_rights(ev, TT_OBJ_EVENT, ev_ref, &ev_rights)) return est;
        if (!tt_rights_all(ev_rights, 0x2u /* EVENT_MODIFY_STATE */)) return ST_ACCESS_DENIED;
        tt_event_reset(ev_ref.get());
    }
    ULONG fixed, min_len;
    switch (cls) {
    case 1: fixed = 64; min_len = 72; break;
    case 2: fixed = 68; min_len = 72; break;
    case 3: fixed = 94; min_len = 96; break;
    case 12: fixed = 12; min_len = 16; break;
    case 29: fixed = 72; min_len = 72; break;
    case 32: fixed = 56; min_len = 56; break;
    case 33: fixed = 16; min_len = 16; break;
    case 37: fixed = 104; min_len = 112; break;
    case 38: fixed = 80; min_len = 88; break;
    case 60: fixed = 88; min_len = 96; break;   /* FileIdExtdDirectoryInformation: a 128-bit FileId, the tag in its own field */
    default: return ST_INVALID_INFO_CLASS;
    }
    if (len < min_len) return ST_INFO_LENGTH_MISMATCH;
    if (cls == 29 || cls == 32 || cls == 33) return ST_INVALID_INFO_CLASS;
    bool is_pipe_dir = tt_pipe_is_dir(o.get());
    tt::Malloc<char> dirp(is_pipe_dir ? nullptr : tt_file_path_dup(o.get()));
    if (!is_pipe_dir && !dirp) return io->Status = ST_INVALID_HANDLE;
    io->Information = 0;
    std::vector<uint8_t> out_buf;
    NTSTATUS_ res_st = ST_SUCCESS;
    ULONG res_info = 0;
    bool write_iosb = true, signal_ev = false;
    [&]() {
        std::shared_ptr<dir_cursor> cur;
        {
            tt::SysvScopedLock l(dir_lock);
            if (!dirs) {
                dirs = new (std::nothrow) std::unordered_map<tt_object *, std::shared_ptr<dir_cursor>>();
                if (!dirs) { res_st = ST_NO_MEMORY; return; }
            }
            auto it = dirs->find(o.get());
            if (it == dirs->end()) {
                cur = tt::try_make_shared<dir_cursor>();
                if (!cur || !tt::try_hash_insert_probe(*dirs)) { cur.reset(); res_st = ST_NO_MEMORY; return; }
                dirs->emplace(o.get(), cur);
                __atomic_add_fetch(&dir_cursor_count, 1, __ATOMIC_RELEASE);
            } else {
                cur = it->second;
            }
        }
        bool first = false, need_scan = false;
        std::u16string scan_mask;
        uint64_t scan_gen = 0;
        {
            tt::SysvScopedLock cl(cur->mu);
            first = !cur->started;
            if (!cur->started || restart) {
                need_scan = true;
                scan_mask = (has_mask && !mask_str.empty()) ? mask_str : cur->mask;
                scan_gen = cur->scan_gen;
            }
        }
        std::vector<std::string> local_names;
        std::vector<std::pair<uint32_t, uint32_t>> local_pipe_inst;
        NTSTATUS_ local_err = 0, scan_fail = 0;
        uint8_t local_dos_mode = 0;
        bool local_dos_mode_init = false;
        if (need_scan) {
            if (is_pipe_dir) {
                struct pe { std::string name; uint32_t cur, max; };
                struct pctx { const std::u16string *mask; std::vector<pe> *out; };
                std::vector<pe> entries;
                pctx pc = { &scan_mask, &entries };
                tt_pipe_enum([](const char *nm, uint32_t cur, uint32_t mx, void *v) {
                    pctx *p = (pctx *)v;
                    if (wild_match(*p->mask, nm)) p->out->push_back({ nm, cur, mx });
                }, &pc);
                std::sort(entries.begin(), entries.end(), [](const pe &a, const pe &b) {
                    return strcasecmp(a.name.c_str(), b.name.c_str()) < 0;
                });
                for (pe &e : entries) {
                    local_names.push_back(std::move(e.name));
                    local_pipe_inst.push_back({ e.cur, e.max });
                }
            } else if (o->u.file.link == TT_FILE_LINK) {   /* a directory link opened as itself: an empty directory, never the target's entries */
                if (!(tt_file_link_stat(o.get(), nullptr) & 0x10)) { scan_fail = ST_INVALID_PARAMETER; }   /* (as a file below: q1440.query.link_to_a_file.*) */
                else for (const char *n : { ".", ".." }) if (wild_match(scan_mask, n)) local_names.push_back(n);
            } else if (std::string lit; !scan_mask.empty() &&
                       scan_mask != u"." && scan_mask != u".." &&
                       std::none_of(scan_mask.begin(), scan_mask.end(), [](char16_t c) {
                           return c < 0x20 || c == u'*' || c == u'?' || c == u'<' || c == u'>' ||
                                  c == u'"' || c == u'~' || c == u'\\' || c == u'/' || c == u':' || c == u'|';
                       }) &&
                       !(lit = utf8(scan_mask)).empty() &&
                       [&] {
                           extern bool tt_dir_case_exact(int dfd);   /* file_path.cpp: not a case-folding directory */
                           extern int tt_dir_spelling(const char *dir_path, int fd, const std::string &comp, char out[NAME_MAX + 1]);   /* process_env.cpp */
                           extern bool tt_dir_hides(const char *dir, const struct dirent *e);   /* file_path.cpp: streams, .nfs/.fuse_hidden, case aliases */
                           int dfd = o->u.file.fd;
                           bool exact = dfd >= 0 && tt_dir_case_exact(dfd);
                           struct stat ls;
                           int lerr = 0;
                           auto there = [&] {
                               if (dfd >= 0 && !fstatat(dfd, lit.c_str(), &ls, AT_SYMLINK_NOFOLLOW)) { lerr = 0; return true; }
                               lerr = errno;
                               return false;
                           };
                           bool ok = exact && there();
                           if (!ok && dfd >= 0 && lerr != ENOTDIR) {   /* there in another case, or not there: the kept list says so */
                               char is[NAME_MAX + 1];
                               const int spelled = tt_dir_spelling(dirp, dfd, lit, is);
                               if (spelled == 1) { lit = is; ok = there(); }
                               else if (!spelled) { lit.clear(); ok = true; }
                           }
                           if (ok && !lit.empty() && lit.size() < sizeof(dirent::d_name)) {
                               struct dirent de = {};
                               de.d_type = S_ISREG(ls.st_mode) ? DT_REG : S_ISDIR(ls.st_mode) ? DT_DIR : S_ISLNK(ls.st_mode) ? DT_LNK : DT_UNKNOWN;
                               memcpy(de.d_name, lit.data(), lit.size() + 1);
                               if (tt_dir_hides(dirp, &de)) {
                                   /* Hidden case-alias symlink: fall back so the real-case target in the dir is returned. */
                                   if (S_ISLNK(ls.st_mode)) ok = false;
                                   else lit.clear();
                               }
                           }
                           return ok; }()) {
                /* a literal name (including non-alias symlinks): one fstatat on the open dir FD instead of scanning the directory */
                if (!lit.empty()) local_names.push_back(std::move(lit));
            } else {
                DIR *d = opendir(dirp);
                const int no = d ? 0 : errno;
                struct stat hs;
                if (no == ENOENT && !fstat(o->u.file.fd, &hs) && !hs.st_nlink && S_ISDIR(hs.st_mode)) {
                    /* removed while this handle is open: an empty folder (Win11 26100: q1440.query.folder_removed_*) */
                    for (const char *n : { ".", ".." }) if (wild_match(scan_mask, n)) local_names.push_back(n);
                } else if (!d) {
                    if (no == ENOTDIR) scan_fail = ST_INVALID_PARAMETER;   /* Win11 26100 (ntdll:directory:867): updates IOSB */
                    else if (no == ENOENT) scan_fail = ST_NOT_A_DIRECTORY;   /* renamed, or a file that was deleted */
                    else scan_fail = win32_to_status(tt_errno_to_win(no));
                } else {
                    extern bool tt_dir_hides(const char *dir, const struct dirent *e);   /* file_path.cpp: streams, windows/syswow64 */
                    while (struct dirent *e = tt_readdir(d)) {
                        if (strchr(e->d_name, '\\') || tt_dir_hides(dirp, e)) continue;
                        bool matched = wild_match(scan_mask, e->d_name);
                        if (!matched && !scan_mask.empty()) {
                            std::string sn = make_short_name(e->d_name);
                            if (!sn.empty()) matched = wild_match(scan_mask, sn);
                        }
                        if (matched) local_names.push_back(e->d_name);
                    }
                    local_err = win32_to_status(tt_errno_to_win(errno));
                    closedir(d);
                }
            }
            if (!scan_fail && !is_pipe_dir) {
                tt_dir_sort(local_names);
                if (o->u.file.fd >= 0 && o->u.file.link != TT_FILE_LINK) {
                    extern uint8_t tt_dir_dosattrib_mode(int dirfd);
                    local_dos_mode = tt_dir_dosattrib_mode(o->u.file.fd);
                    local_dos_mode_init = true;
                }
            }
        }
        tt::SysvScopedLock cl(cur->mu);
        dir_cursor *cp = cur.get();
        if (need_scan) {
            if (scan_fail) {
                if (restart || !cp->started) {
                    cp->names.clear();
                    cp->pipe_inst.clear();
                    cp->pos = 0;
                    cp->err = 0;
                    cp->started = false;
                    cp->mask = std::move(scan_mask);
                }
                res_st = scan_fail;
                return;
            }
            if (restart || !cp->started || cp->scan_gen == scan_gen) {
                cp->names.swap(local_names);
                cp->pipe_inst.swap(local_pipe_inst);
                cp->pos = 0;
                cp->err = local_err;
                cp->started = true;
                cp->mask = std::move(scan_mask);
                cp->dos_mode = local_dos_mode;
                cp->dos_mode_init = local_dos_mode_init;
                cp->scan_gen++;
            } else {
                first = false;
            }
        }
        {
            dir_cursor &c = *cp;
            if (c.pos >= c.names.size()) {
                if (c.err) { res_st = c.err; return; }
                if (first && c.names.empty()) { res_st = ST_NO_SUCH_FILE; write_iosb = false; return; }
                res_st = ST_NO_MORE_FILES;
                return;
            }
            const bool use_dfd = !is_pipe_dir && o->u.file.fd >= 0 && o->u.file.link != TT_FILE_LINK;
            std::string full;
            size_t dir_pfx = 0;
            if (!is_pipe_dir && cls != 12) {
                size_t dlen = strlen(dirp.get());
                size_t init_cap = 0;
                if (!tt::checked_add(dlen, (size_t)257u, &init_cap) || !tt::try_str_reserve(full, init_cap)) {
                    res_st = ST_NO_MEMORY;
                    return;
                }
                full.assign(dirp.get(), dlen);
                full.push_back('/');
                dir_pfx = full.size();
            }
            ULONG used = 0, last_end = 0, prev = (ULONG)-1;
            auto fill_dir_entry = [&](uint8_t *e, size_t idx, const std::string &name, const WCHAR *wn, ULONG nbytes) -> bool {
                if (is_pipe_dir) {
                    if (cls == 12) { tt_wr32_le(e + 4, 0); tt_wr32_le(e + 8, nbytes); memcpy(e + 12, wn, nbytes); return true; }
                    auto inst = idx < c.pipe_inst.size() ? c.pipe_inst[idx] : std::pair<uint32_t, uint32_t>{ 1, 1 };
                    tt_wr64_le(e + 40, (uint64_t)inst.first);      /* EndOfFile: current instances */
                    tt_wr64_le(e + 48, (uint64_t)inst.second);     /* AllocationSize: maximum instances */
                    tt_wr32_le(e + 56, 0x80u);                     /* FILE_ATTRIBUTE_NORMAL */
                    tt_wr32_le(e + 60, nbytes);
                    memcpy(e + fixed, wn, nbytes);
                    return true;
                }
                if (cls == 12) { tt_wr32_le(e + 4, 0); tt_wr32_le(e + 8, nbytes); memcpy(e + 12, wn, nbytes); return true; }
                full.resize(dir_pfx);
                size_t full_need = 0;
                if (!tt::checked_add(dir_pfx, name.size(), &full_need) || !tt::try_str_reserve(full, full_need))
                    return false;
                full.append(name);
                struct stat st; tt_btime birth;
                if (tt_stat_birth(use_dfd ? o->u.file.fd : AT_FDCWD, use_dfd ? name.c_str() : full.c_str(), AT_SYMLINK_NOFOLLOW, &st, &birth)) {
                    memset(&st, 0, sizeof st); birth = st.st_ctim;
                    if (name == "." || name == "..") st.st_mode = S_IFDIR;
                }
                ULONG rp = 0, tag = 0;   /* a directory, dangling or Windows-made symlink: REPARSE_POINT, its tag in EaSize; other links: their target (file_path.cpp) */
                extern bool tt_reparse_custom_get(dev_t dev, ino_t ino, ULONG *tag_out);
                if (S_ISLNK(st.st_mode)) { struct stat ls = st; tt_btime lbirth = birth; rp = tt_link_reparse(full.c_str(), &ls, tt_link_kind(full.c_str(), &st, birth), &st, &tag); if (rp) birth = lbirth; }
                else if (S_ISSOCK(st.st_mode)) { rp = 0x400u; tag = 0x80000023u /* IO_REPARSE_TAG_AF_UNIX */; }
                else if (tt_reparse_custom_get(st.st_dev, st.st_ino, &tag)) { rp = 0x400u; }
                FBASIC bi;
                fill_basic(st, birth, full.c_str(), &bi, name.c_str(), c.dos_mode_init ? &c.dos_mode : nullptr);
                tt_wr32_le(e + 4, 0);
                memcpy(e + 8, &bi, 32);
                tt_wr64_le(e + 40, S_ISDIR(st.st_mode) ? 0u : (uint64_t)st.st_size);
                tt_wr64_le(e + 48, (uint64_t)((int64_t)st.st_blocks * 512));
                tt_wr32_le(e + 56, bi.Attributes | rp);
                tt_wr32_le(e + 60, nbytes);
                if (cls != 1) {
                    if (rp) tt_wr32_le(e + (cls == 60 ? 68 : 64), tag);   /* EaSize (60: ReparsePointTag): the reparse tag */
                    if (!rp || cls == 60) {
                        extern ULONG tt_ea_size_for_path(const char *path, const struct stat &st);
                        ULONG ea_sz = tt_ea_size_for_path(full.c_str(), st);
                        if (ea_sz) tt_wr32_le(e + 64, ea_sz);
                    }
                }
                if (cls == 3 || cls == 37) {
                    std::string sn = make_short_name(name);
                    if (!sn.empty() && sn.size() <= 12) {
                        e[68] = (uint8_t)(sn.size() * 2);
                        for (size_t k = 0; k < sn.size(); k++) tt_wr16_le(e + 70 + 2 * k, (WCHAR)(unsigned char)sn[k]);
                    }
                }
                if (cls == 37) tt_wr64_le(e + 96, (uint64_t)st.st_ino);    /* FileId after ShortName[12] */
                if (cls == 38 || cls == 60) tt_wr64_le(e + 72, (uint64_t)st.st_ino);
                memcpy(e + fixed, wn, nbytes);
                return true;
            };
            if (!tt::try_vec_grow(out_buf, len < 65536u ? len : 65536u)) { res_st = ST_NO_MEMORY; return; }
            WCHAR w_sbo[260];
            size_t pos = c.pos;
            while (pos < c.names.size()) {
                const std::string &name = c.names[pos];
                std::u16string w_heap;
                const WCHAR *wn = w_sbo;
                ULONG nchars = 0;
                if (name.size() < 260) {
                    int wl = tt_wtf8_to_utf16(name.c_str(), (int)name.size(), w_sbo, 260);
                    if (wl >= 0) nchars = (ULONG)wl;
                    else { w_heap = wide(name); wn = (const WCHAR *)w_heap.data(); nchars = (ULONG)w_heap.size(); }
                } else {
                    w_heap = wide(name);
                    wn = (const WCHAR *)w_heap.data();
                    nchars = (ULONG)w_heap.size();
                }
                ULONG nbytes = nchars * 2, size = fixed + nbytes, aligned = (size + 7) & ~7u;
                if (size > len - used) {
                    if (!used) {
                        /* First entry does not fit: write as much as fits with NextEntryOffset=0 and return STATUS_BUFFER_OVERFLOW */
                        uint8_t stack_buf[640];
                        uint8_t *tmp = size <= sizeof stack_buf ? stack_buf : (uint8_t *)calloc(1, size);
                        if (!tmp) { res_st = ST_NO_MEMORY; return; }
                        if (tmp == stack_buf) memset(tmp, 0, size);
                        if (!fill_dir_entry(tmp, pos, name, wn, nbytes) || !tt::try_vec_grow(out_buf, len)) {
                            if (tmp != stack_buf) free(tmp);
                            res_st = ST_NO_MEMORY;
                            return;
                        }
                        out_buf.assign(tmp, tmp + len);
                        if (tmp != stack_buf) free(tmp);
                        res_info = len;
                        res_st = ST_BUFFER_OVERFLOW;
                        signal_ev = true;
                        return;
                    }
                    break;
                }
                if (!tt::try_vec_grow(out_buf, (size_t)used + size)) {
                    out_buf.clear();
                    res_st = ST_NO_MEMORY;
                    return;
                }
                out_buf.resize((size_t)used + size, 0);
                uint8_t *e = out_buf.data() + used;
                if (!fill_dir_entry(e, pos, name, wn, nbytes)) {
                    out_buf.clear();
                    res_st = ST_NO_MEMORY;
                    return;
                }
                if (prev != (ULONG)-1) tt_wr32_le(out_buf.data() + prev, used - prev);
                prev = used;
                last_end = used + size;
                used += aligned > len - used ? size : aligned;
                pos++;
                if (single) break;
            }
            if (!no_cursor_update) c.pos = pos;
            res_info = last_end;
            res_st = ST_SUCCESS;
            signal_ev = true;
        }
    }();
    if (!out_buf.empty() && !tt_poke_copy(buf, out_buf.data(), out_buf.size())) return ST_ACCESS_VIOLATION;
    if (write_iosb) {
        if (res_info && !tt_poke_copy(&io->Information, &res_info, sizeof res_info)) return ST_ACCESS_VIOLATION;
        if (!tt_poke_copy(&io->Status, &res_st, sizeof res_st)) return ST_ACCESS_VIOLATION;
        if (signal_ev && ev_ref) tt_event_set(ev_ref.get());
        return res_st;
    }
    return res_st;
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtQueryDirectoryFile(HANDLE h, HANDLE ev, void *apc, void *ctx, IOSB *io, void *buf, ULONG len, int cls, BOOLEAN single, UNICODE_STRING *mask, BOOLEAN restart)
{
    return nt_query_dir_file_impl(h, ev, apc, ctx, io, buf, len, cls, single, mask, restart, false);
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtQueryDirectoryFileEx(HANDLE h, HANDLE ev, void *apc, void *ctx, IOSB *io,
                                                  void *buf, ULONG len, int cls, ULONG flags, UNICODE_STRING *mask)
{
    BOOLEAN restart = (flags & 0x01u /* SL_RESTART_SCAN */) ? 1 : 0;
    BOOLEAN single  = (flags & 0x02u /* SL_RETURN_SINGLE_ENTRY */) ? 1 : 0;
    bool no_cursor  = (flags & 0x10u /* SL_NO_CURSOR_UPDATE */) != 0;
    return nt_query_dir_file_impl(h, ev, apc, ctx, io, buf, len, cls, single, mask, restart, no_cursor);
}
extern void tt_ov_wake_if_needed(void *ovp);
/* Synchronous completion for NtDeviceIoControlFile / NtFsControlFile: non-error statuses
 * (success, informational, warnings such as STATUS_BUFFER_OVERFLOW) write IOSB, signal Event,
 * and deliver APC or IOCP packet (honoring FILE_SKIP_COMPLETION_PORT_ON_SUCCESS when st == 0). */
static NTSTATUS_ nt_ioctl_complete_sync(tt_object *o, tt_object *ev, void *apc, void *ctx,
                                        IOSB *io, NTSTATUS_ st, ULONG_PTR info)
{
    if (((ULONG)st >> 30) == 3) return st;
    tt_object *port = nullptr;
    ULONG_PTR key = 0;
    if (o && !apc && ctx && !(st == 0 && (__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & 1)))
        tt_iocp_load_binding(o, &port, &key);
    if (port) tt_iocp_announce(port);
    if (io) {
        if (tt_poke(&io->Information, info)) tt_poke<true>((ULONG_PTR *)&io->Pointer, (ULONG_PTR)(ULONG)st);
        tt_ov_wake_if_needed(io);
    }
    if (ev) tt_event_set(ev);
    if (apc) tt_nt_queue_apc(tt_current(), apc, ctx, io);
    else if (port) tt_iocp_post_announced(port, key, ctx, (DWORD)st, info);
    return st;
}
/* what the call says of a file system request that completed at once: an overlapped handle's STATUS_BUFFER_OVERFLOW is in
 * the IOSB, the call returns STATUS_PENDING, with a completion port only (reparse points: sweep111 x64 726, x86 762;
 * FSCTL_QUERY_ALLOCATED_RANGES: sweep130 fsctl.wave_1274.port.*; sweep126 13-19 for DeviceIoControl) */
static NTSTATUS_ nt_fsctl_status(tt_object *o, NTSTATUS_ st)
{
    return ((ULONG)st >> 30) == 2 && o->u.file.overlapped && __atomic_load_n(&o->port, __ATOMIC_ACQUIRE) ? (NTSTATUS_)0x103 : st;
}
/* HID device handles (src/hid.cpp) take IOCTL_HID_*; they complete synchronously. XUSB handles (xusb.cpp) too, but a
 * wait on an overlapped one pends: STATUS_PENDING, and io, ev, the APC or the completion port get the result */
static NTSTATUS_ nt_device_ioctl_impl(HANDLE h, HANDLE ev, void *apc, void *ctx, IOSB *io, ULONG code, void *in, ULONG inl, void *out, ULONG outl)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_iosb(io, &pst)) return (NTSTATUS_)pst;
    if (inl && !tt_probe_read_range(in, inl, &pst)) return (NTSTATUS_)pst;
    if (outl && !tt_probe_write_range(out, outl, &pst)) return (NTSTATUS_)pst;
    tt::Ref o; DWORD acc;
    if (NTSTATUS_ st = tt_nt_ref_rights(h, 0, o, &acc)) return st;
    if (o->type != TT_OBJ_FILE && o->type != TT_OBJ_SOCKET) return ST_OBJECT_TYPE_MISMATCH;
    tt::Ref ev_ref; DWORD ev_rights;
    if (ev) {
        if (NTSTATUS_ est = tt_nt_ref_rights(ev, TT_OBJ_EVENT, ev_ref, &ev_rights)) return est;
        if (!tt_rights_all(ev_rights, 0x2u /* EVENT_MODIFY_STATE */)) return ST_ACCESS_DENIED;
    }
    if (apc && __atomic_load_n(&o->port, __ATOMIC_ACQUIRE)) return ST_INVALID_PARAMETER;
    if (ev_ref) tt_event_reset(ev_ref.get());
    if (o->type == TT_OBJ_FILE && (o->u.file.sock || (code & ~0xFFFu) == 0x12000)) {
        extern bool tt_afd_ioctl(HANDLE h, tt_object *o, tt_object *ev, void *apc, void *ctx, void *iosb, ULONG code, void *in, ULONG inl, void *out, ULONG outl, NTSTATUS *res);
        NTSTATUS st;
        if (tt_afd_ioctl(h, o.get(), ev_ref.get(), apc, ctx, io, code, in, inl, out, outl, &st)) return (NTSTATUS_)st;
    }
    if (o->type == TT_OBJ_FILE && (o->u.file.hid || o->u.file.xusb)) {
        DWORD n = 0, saved = tt_get_last_error();
        NTSTATUS_ st = 0;
        bool ok;
        if (o->u.file.xusb && o->u.file.overlapped) {
            bool pending;
            ok = tt_xusb_nt_ioctl(o.get(), code, in, inl, out, outl, io, ev_ref.get(), (void (WINAPI *)(void *, void *, ULONG))apc, ctx, &n, &pending);
            if (pending) { tt_set_last_error(saved); return (NTSTATUS_)0x103; }   /* STATUS_PENDING */
            if (ok) { tt_set_last_error(saved); return 0; }   /* io, the event, the APC or the port: done there */
        } else ok = o->u.file.hid ? tt_hid_ioctl(o.get(), code, in, inl, out, outl, &n, NULL) : tt_xusb_ioctl(o.get(), code, in, inl, out, outl, &n, NULL);
        if (!ok) {
            switch (tt_get_last_error()) {
            case 1784: st = (NTSTATUS_)0xC0000206; break;   /* STATUS_INVALID_BUFFER_SIZE */
            case ERROR_INVALID_PARAMETER: st = (NTSTATUS_)0xC000000D; break;
            case ERROR_ACCESS_DENIED: st = (NTSTATUS_)0xC0000022; break;
            case 234: st = (NTSTATUS_)0x80000005; break;    /* STATUS_BUFFER_OVERFLOW */
            case ERROR_INSUFFICIENT_BUFFER: st = (NTSTATUS_)0xC0000023; break;
            case 55: st = (NTSTATUS_)0xC000009D; break;     /* STATUS_DEVICE_DOES_NOT_EXIST / ERROR_DEV_NOT_EXIST */
            case 1167: st = (NTSTATUS_)0xC000009D; break;   /* STATUS_DEVICE_NOT_CONNECTED */
            case 1: st = ST_INVALID_DEVICE_REQUEST; break;
            case 995: st = (NTSTATUS_)0xC0000120; break;    /* STATUS_CANCELLED (CancelSynchronousIo, CancelIoEx) */
            case ERROR_NOT_SUPPORTED: st = (NTSTATUS_)0xC00000BB; break;
            default: st = (NTSTATUS_)0xC0000001; break;
            }
        }
        tt_set_last_error(saved);
        return nt_ioctl_complete_sync(o.get(), ev_ref.get(), apc, ctx, io, st, n);
    }
    if (o->type == TT_OBJ_FILE && o->u.file.nsi) {   /* \\.\Nsi / \Device\Nsi (nsi.cpp) */
        extern void tt_nsi_ioctl(ULONG code, DWORD access, void *in, ULONG inl, void *out, ULONG outl, NTSTATUS *st_out, DWORD *win_err_out, ULONG *info_out);
        DWORD saved = tt_get_last_error();
        if (!acc) acc = o->u.file.access;
        NTSTATUS st = 0; ULONG n = 0;
        tt_nsi_ioctl(code, acc, in, inl, out, outl, &st, nullptr, &n);
        tt_set_last_error(saved);
        if (st == (NTSTATUS)0x00000103u) return (NTSTATUS_)st;
        return nt_ioctl_complete_sync(o.get(), ev_ref.get(), apc, ctx, io, (NTSTATUS_)st, n);
    }
    if (o->type == TT_OBJ_FILE && o->u.file.ksecdd) {
        DWORD ctl_acc = (code >> 14) & 3u;
        if (!acc) acc = o->u.file.access;
        NTSTATUS_ st = (((ctl_acc & 1u) && !(acc & 0x0001u)) ||
                        ((ctl_acc & 2u) && !(acc & 0x0002u)))
                           ? ST_ACCESS_DENIED : ST_INVALID_DEVICE_REQUEST;
        if (io) { io->Status = st; io->Information = 0; }
        return st;
    }
    if (o->type == TT_OBJ_FILE && cmapi_has(o.get())) {
        if (__builtin_expect(tt_debug >= 2, 0)) trace_cmapi_ioctl(code, inl, outl);
        return nt_ioctl_complete_sync(o.get(), ev_ref.get(), apc, ctx, io, ST_INVALID_DEVICE_REQUEST, 0);
    }
    if (o->type == TT_OBJ_FILE) {
        ndis_dev_entry nd;
        if (ndis_find(o.get(), &nd)) {
            ULONG info = 0;
            NTSTATUS_ st = ndis_handle_ioctl(nd, code, in, inl, out, outl, &info);
            if (st == ST_INVALID_PARAMETER || st == (NTSTATUS_)0xC0000005u || st == (NTSTATUS_)0x80000001u) return st;
            return nt_ioctl_complete_sync(o.get(), ev_ref.get(), apc, ctx, io, st, info);
        }
    }
    if (o->type == TT_OBJ_FILE && o->u.file.disk) {   /* \\.\PhysicalDriveN, \\.\C: (diskdev.cpp) */
        extern BOOL tt_disk_ioctl_access(tt_object *o, DWORD access, DWORD code, const void *in, DWORD inl, void *out, DWORD outl, DWORD *ret, void *ov);
        DWORD n = 0, saved = tt_get_last_error();
        if (!acc) acc = o->u.file.access;
        NTSTATUS_ st = 0;
        if (!tt_disk_ioctl_access(o.get(), acc, code, in, inl, out, outl, &n, NULL)) {
            switch (tt_get_last_error()) {
            case ERROR_ACCESS_DENIED: st = (NTSTATUS_)0xC0000022; break;
            case 998: st = (NTSTATUS_)0xC0000005; break;                /* STATUS_ACCESS_VIOLATION */
            case 24: st = (NTSTATUS_)0xC0000004; break;                 /* STATUS_INFO_LENGTH_MISMATCH */
            case ERROR_INSUFFICIENT_BUFFER: st = (NTSTATUS_)0xC0000023; break;
            case ERROR_NOT_SUPPORTED: st = (NTSTATUS_)0xC00000BB; break;
            case ERROR_INVALID_PARAMETER: st = (NTSTATUS_)0xC000000D; break;
            case ERROR_MORE_DATA: st = (NTSTATUS_)0x80000005; break;        /* STATUS_BUFFER_OVERFLOW */
            default: st = ST_INVALID_DEVICE_REQUEST; break;
            }
        }
        tt_set_last_error(saved);
        return nt_ioctl_complete_sync(o.get(), ev_ref.get(), apc, ctx, io, st, n);
    }
    if (o->type == TT_OBJ_FILE) {   /* FSCTL_GET/SET/DELETE_REPARSE_POINT (file_reparse.cpp) */
        extern bool tt_reparse_fsctl(tt_object *o, ULONG code, const void *in, ULONG inl, void *out, ULONG outl, NTSTATUS *st, ULONG *ret, DWORD handle_access);
        if (!acc) acc = o->u.file.access;
        NTSTATUS st; ULONG n;
        if (tt_reparse_fsctl(o.get(), code, in, inl, out, outl, &st, &n, acc)) {
            return nt_fsctl_status(o.get(), nt_ioctl_complete_sync(o.get(), ev_ref.get(), apc, ctx, io, (NTSTATUS_)st, n));
        }
    }
    return ST_INVALID_DEVICE_REQUEST;
}
static WINAPI NTSTATUS_ tt_NtDeviceIoControlFile(HANDLE h, HANDLE ev, void *apc, void *ctx, IOSB *io, ULONG code, void *in, ULONG inl, void *out, ULONG outl)
{
    return nt_device_ioctl_impl(h, ev, apc, ctx, io, code, in, inl, out, outl);
}
/* named pipes take the FSCTL_PIPE_* codes (pipe.cpp; synchronous) */
static WINAPI NTSTATUS_ tt_NtFsControlFile(HANDLE h, HANDLE ev, void *apc, void *ctx, IOSB *io, ULONG code, void *in, ULONG inl, void *out, ULONG outl)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_iosb(io, &pst)) return (NTSTATUS_)pst;
    if (inl && !tt_probe_read_range(in, inl, &pst)) return (NTSTATUS_)pst;
    if (outl && !tt_probe_write_range(out, outl, &pst)) return (NTSTATUS_)pst;
    tt::Ref o; DWORD h_acc;
    if (NTSTATUS_ st = tt_nt_ref_rights(h, 0, o, &h_acc)) return st;
    if (o->type != TT_OBJ_FILE && o->type != TT_OBJ_SOCKET) return ST_OBJECT_TYPE_MISMATCH;
    tt::Ref ev_ref; DWORD ev_rights;
    if (ev) {
        if (NTSTATUS_ est = tt_nt_ref_rights(ev, TT_OBJ_EVENT, ev_ref, &ev_rights)) return est;
        if (!tt_rights_all(ev_rights, 0x2u /* EVENT_MODIFY_STATE */)) return ST_ACCESS_DENIED;
    }
    if (apc && __atomic_load_n(&o->port, __ATOMIC_ACQUIRE)) return ST_INVALID_PARAMETER;
    if (ev_ref) tt_event_reset(ev_ref.get());
    if (o->type == TT_OBJ_FILE && o->u.file.pipe && o->u.file.overlapped && (code >> 16) == 0x11) {
        tt_nt_req *q = tt_nt_req_begin(o.get(), io, ev_ref.get(), apc, ctx, 0);
        if (!q) return (NTSTATUS_)0xC000009A;   /* STATUS_INSUFFICIENT_RESOURCES */
        DWORD saved = tt_get_last_error();
        ULONG_PTR info = 0;
        NTSTATUS st = tt_pipe_fsctl(h, code, in, inl, out, outl, &info, &q->ov);
        /* what did not go through the OVERLAPPED: success and warnings (BUFFER_OVERFLOW) complete the request */
        if (((ULONG)st >> 30) != 3 && st != 0x103 && !q->completed) tt_nt_req_complete(o.get(), q, (DWORD)st, info, true);
        NTSTATUS rc = tt_nt_req_end(q, st == 0, st == 0x103 ? 997 : 1, st);
        tt_set_last_error(saved);
        return (NTSTATUS_)rc;
    }
    if (o->type == TT_OBJ_FILE && (o->u.file.pipe ? (code >> 16) == 0x11 /* FILE_DEVICE_NAMED_PIPE */ : code == 0x11400C /* FSCTL_PIPE_PEEK */ && tt_pipe_anon_mode(o.get()) >= 0)) {
        o = tt::Ref();
        DWORD saved = tt_get_last_error();
        ULONG_PTR info = 0;
        NTSTATUS_ st;
        { tt::SyncIoBlock sb(io); st = tt_pipe_fsctl(h, code, in, inl, out, outl, &info); }
        tt_set_last_error(saved);
        return nt_ioctl_complete_sync(nullptr, ev_ref.get(), apc, ctx, io, st, info);
    }
    if (o->type == TT_OBJ_FILE && !o->u.file.pipe && ((code >> 16) & 0xFFFFu) == 9u /* FILE_DEVICE_FILE_SYSTEM */) {
        extern bool tt_file_fsctl(tt_object *f, ULONG c, const void *i, ULONG in, void *o, ULONG on, NTSTATUS *st_out, ULONG *info_out, DWORD handle_access);
        NTSTATUS fst = 0; ULONG fn = 0;
        if (tt_file_fsctl(o.get(), code, in, inl, out, outl, &fst, &fn, h_acc ? h_acc : o->u.file.access))
            return nt_fsctl_status(o.get(), nt_ioctl_complete_sync(o.get(), ev_ref.get(), apc, ctx, io, (NTSTATUS_)fst, fn));
    }
    return nt_device_ioctl_impl(h, ev, apc, ctx, io, code, in, inl, out, outl);
}
static WINAPI NTSTATUS_ tt_NtFlushBuffersFileEx(HANDLE h, ULONG flags, void *params, ULONG params_size, IOSB *io)
{
    tt::Ref o; DWORD acc;
    if (NTSTATUS_ st = file_ref(h, o, &acc)) return st;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(io, sizeof *io, &pst)) return (NTSTATUS_)pst;
    if (params_size && !tt_probe_read_range(params, params_size, &pst)) return (NTSTATUS_)pst;
    if (acc && !(acc & 6 /* FILE_WRITE_DATA | FILE_APPEND_DATA */)) return ST_ACCESS_DENIED;
    if (!acc && o->u.file.fd >= 0 && !o->u.file.pipe && !o->u.file.comm) {
        int fl = fcntl(o->u.file.fd, F_GETFL);
        if (fl >= 0 && (fl & O_ACCMODE) == O_RDONLY) return ST_ACCESS_DENIED;
    }
    if (params || params_size) return ST_INVALID_PARAMETER;
    if (flags != 0 && flags != 1 /* FLUSH_FLAGS_FILE_DATA_ONLY */ &&
        flags != 2 /* FLUSH_FLAGS_NO_SYNC */ && flags != 4 /* FLUSH_FLAGS_FILE_DATA_SYNC_ONLY */)
        return ST_INVALID_PARAMETER;
    NTSTATUS_ flush_st = ST_SUCCESS;
    if (flags != 2 /* FLUSH_FLAGS_NO_SYNC */) {
        if (o->u.file.pipe) {
            extern BOOL tt_pipe_flush(tt_object *o);
            DWORD saved = tt_get_last_error();
            if (!tt_pipe_flush(o.get())) {
                DWORD e = tt_get_last_error();
                flush_st = e == 233 /* ERROR_PIPE_NOT_CONNECTED */ ? (NTSTATUS_)0xC00000B0 /* STATUS_PIPE_DISCONNECTED */
                         : e == 109 /* ERROR_BROKEN_PIPE */ ? (NTSTATUS_)0xC000014B /* STATUS_PIPE_BROKEN */
                         : win32_to_status(e);
            }
            tt_set_last_error(saved);
        } else if (o->u.file.comm) {
            extern BOOL tt_comm_flush(tt_object *o);
            DWORD saved = tt_get_last_error();
            if (!tt_comm_flush(o.get())) flush_st = win32_to_status(tt_get_last_error());
            tt_set_last_error(saved);
        } else if (o->u.file.fd >= 0) {
            if (int e = tt_fd_sync(o->u.file.fd, flags == 1 || flags == 4)) flush_st = win32_to_status(tt_errno_to_win(e));
        }
    }
    tt_iosb_store(io, flush_st, 0);
    return flush_st;
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS_ nt_flush_null_iosb_ms(HANDLE h)
{
    tt::Ref o; DWORD acc;
    if (NTSTATUS_ st = file_ref(h, o, &acc)) return st;
    if (acc & 6) return ST_INVALID_PARAMETER;
    return tt_NtFlushBuffersFileEx(h, 0, NULL, 0, NULL);
}
static WINAPI __attribute__((no_stack_protector)) NTSTATUS_ tt_NtFlushBuffersFile(HANDLE h, IOSB *io)
{
    /* sweep130 q1440.iocp.NtFlushBuffersFile.file.iosb_null: a handle that may write (nothing is recorded for another) */
    if (__builtin_expect(!io, 0)) return nt_flush_null_iosb_ms(h);
    return tt_NtFlushBuffersFileEx(h, 0, NULL, 0, io);
}

/* ================================================================== system, process, thread */

static NTSTATUS_ sysinfo_handles(bool ext, void *buf, ULONG len, ULONG *ret);
static NTSTATUS_ process_handle_snapshot(DWORD pid, void *buf, ULONG len, ULONG *ret);
static std::vector<ULONG> process_handle_values(DWORD pid);

/* SystemLocksInformation (12), SystemPoolTagInformation (22), SystemBigPoolInformation (66): lists of kernel objects
 * Titania has none of: a count of 0 in the structure with its one-entry array (bug: STATUS_INFO_LENGTH_MISMATCH at any
 * size, so a caller growing its buffer to the ReturnLength looped forever) */
static NTSTATUS_ empty_kernel_list_impl(int cls, void *buf, ULONG len, ULONG *ret)
{
    /* RTL_PROCESS_LOCKS, SYSTEM_POOLTAG_INFORMATION, SYSTEM_BIGPOOL_INFORMATION */
    ULONG n = cls == 12 ? (TT_64 ? 56u : 40u) : cls == 22 ? (TT_64 ? 48u : 32u) : (TT_64 ? 32u : 16u);
    if (cls == 66 && buf && len >= n && tt_kernel_info_caller()) {   /* (recorded, sweep238) */
        const ULONG none = 0;
        if (!TT_64) { memcpy(buf, &none, sizeof none); if (ret) memcpy(ret, &none, sizeof none); }   /* WoW64 writes its own header */
        return ST_ACCESS_DENIED;
    }
    if (ret) memcpy(ret, &n, sizeof n);
    if (len < n || !buf) return ST_INFO_LENGTH_MISMATCH;
    memset(buf, 0, n);
    return ST_SUCCESS;
}
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_query_sysinfo(int cls, void *buf, ULONG len, ULONG *ret, bool probe_guest = true)
{
    auto empty_kernel_list = [&](int c) { return empty_kernel_list_impl(c, buf, len, ret); };
    if (probe_guest && ret) {
        NTSTATUS pst = 0;
        if (!tt_probe_write_range(ret, sizeof(ULONG), &pst)) return (NTSTATUS_)pst;
    }
    /* Win11 10.0.26100 SystemInformationClass descriptor table (cls 0..255).
     * 0=INV(probe), 1=IMPL, 2=INV(no-probe), 3=NEED_BIG, 4=NEED_BIG(no-probe),
     * 5=NEED_BIG_WR, 6=MIN16_OK, 7=MIN16_OK(rl on AV), 8=MIN4_OK, 9=EXACT4_OK,
     * 10=BUFSZ16_OK, 11=BUFSZ_BIG, 12=NOTIMPL, 13=NOTIMPL_RL0, 14=INVPARAM,
     * 15=ACC_RL0, 16=NOTSUP, 17=NOTSUP_RL0, 18=PRIV, 19=PRIV_RL0, 20=OK0,
     * 21=LEN_NORL, 22=LEN_RL0_OR_POS, 23=80430006_RL0, 24=INVPARAM2_RL0,
     * 25=LEN24, 26=MIN48_OK, 27=MIN4_EXACT_RL, 29=INVPARAM_RL0,
     * 30=ACC, 31=SPECIAL. */
#if TT_64
    static const uint8_t qsi_tbl[256] = {
        /*   0 */  1,  1,  1,  1, 12,  1, 16, 25,  1,  9, 12,  1,  5, 13, 13, 13,
        /*  16 */  1, 31,  5, 13,  0,  1,  5,  1,  3, 12,  0,  0,  1, 12,  0, 31,
        /*  32 */  0,  1,  0,  1, 26,  1,  0,  0,  0,  0,  3,  6,  1, 31,  0,  0,
        /*  48 */  0,  0,  1,  3,  0, 31,  0,  1, 15,  1,  1,  9,  1,  3,  1,  1,
        /*  64 */  1,  8,  5,  0,  0, 17,  9,  0, 14,  1,  0,  0,  1,  1,  0, 31,
        /*  80 */  3,  6,  0,  1,  0,  0,  6,  3,  1,  0,  1, 24,  3,  0,  0, 16,
        /*  96 */ 12,  0, 10, 10,  3, 31,  1,  1,  0,  1, 31,  2, 10, 31,  0,  0,
        /* 112 */ 10, 31,  1,  6, 10,  3,  3,  6,  6,  2,  3,  3, 31,  0,  3,  0,
        /* 128 */ 20,  0,  0,  0,  0, 18,  3,  6,  3,  3, 11, 31,  1,  3,  0, 23,
        /* 144 */  5,  1,  0,  3,  1,  1, 31,  8,  0,  6,  1,  0,  3,  6,  8,  1,
        /* 160 */ 14,  0, 15,  1,  1,  1,  6, 15,  0, 31,  0, 23,  3, 30, 31, 14,
        /* 176 */  0,  0, 14, 31,  2, 14,  3, 21,  3, 29, 31,  0, 21,  3, 31,  0,
        /* 192 */  6, 10, 21,  6, 27,  6, 16, 31, 10,  8,  1,  0,  0,  0,  1,  9,
        /* 208 */ 31, 15,  2,  2,  0,  8, 18, 19,  3,  0,  0,  0,  0,  9,  2,  0,
        /* 224 */  0,  0,  0,  3, 22, 22, 14,  2, 17,  0,  3, 15, 17, 17,  2,  2,
        /* 240 */  2,  3,  0,  6, 20,  0,  0, 19,  0,  0,  1,  0,  5,  6,  2,  0,
    };
#else
    static const uint8_t qsi_tbl[256] = {
        /*   0 */  1,  1,  1,  1, 31,  1, 16, 25,  1,  9, 12,  1,  5, 31, 13, 13,
        /*  16 */  1, 31,  6, 13,  2,  1,  4,  1,  3, 12,  2,  2,  1, 12,  2, 31,
        /*  32 */  2,  1,  2,  1, 26,  1,  2,  2,  2,  2, 31,  6,  1, 31,  2,  2,
        /*  48 */  2,  2,  1, 31,  2, 31,  2,  1,  2,  1,  1,  9,  1,  4,  1,  1,
        /*  64 */  1,  8, 31, 31, 31,  2,  9,  2, 14,  1,  2,  0,  1,  1,  2, 31,
        /*  80 */  4,  6,  2,  1,  4,  2,  6,  3,  1,  2,  1, 24,  4,  2,  2, 14,
        /*  96 */ 12,  2, 31, 31,  3, 31,  1,  1,  2,  1,  2,  2, 10,  2,  2,  2,
        /* 112 */  2, 31,  2,  6,  2,  2,  2,  6,  6,  2,  3,  4, 31,  2,  2,  2,
        /* 128 */  2,  2,  2,  2,  2,  2, 31,  2,  2,  2, 11, 31,  1,  4,  2,  2,
        /* 144 */  2,  1,  2,  2,  2,  1,  2,  2,  2,  2,  1,  2,  2,  7,  2,  1,
        /* 160 */  2,  2,  2,  1,  1,  2,  6,  2,  2,  2,  2,  2,  3,  2, 31,  2,
        /* 176 */  2,  2,  2,  2,  2,  2,  3,  2,  3, 29,  2,  2, 31,  3,  2,  2,
        /* 192 */  6,  2,  2,  2, 27,  8, 16,  2,  2,  8,  2,  2,  2,  2,  1,  9,
        /* 208 */ 31,  2,  2,  2,  2,  2,  2,  2,  2,  2,  2,  2,  2,  9,  2,  2,
        /* 224 */  2,  2,  2,  2, 22, 22,  2,  2,  2,  2,  2,  2,  2,  2,  2,  2,
        /* 240 */  2,  3,  2,  2,  2,  2,  2,  2,  2,  2,  2,  2,  5,  7,  2,  2,
    };
#endif
    uint8_t qk = (cls >= 0 && cls < 256) ? qsi_tbl[cls] : (TT_64 ? 0 : 2);
    auto set_rl = [&](ULONG v) { if (ret) (void)tt_poke_copy(ret, &v, sizeof v); };
    auto zero_out = [&](ULONG n) -> bool { return !n || tt_poke_zero(buf, n); };
    if (qk == 2) return ST_INVALID_INFO_CLASS;
    if (cls == 11 || cls == 77 || (TT_64 && cls == 148)) {   /* asked before the length (recorded, sweep238) */
        const int who = tt_kernel_info_caller();
        if (who && cls != 148) return ST_ACCESS_DENIED;
        if (who == 1 || who == 2) { set_rl(0u); return who == 1 ? (NTSTATUS_)0xC00000A5 /* STATUS_BAD_IMPERSONATION_LEVEL */ : ST_ACCESS_DENIED; }
        if (cls == 148 && !tt_admin_enabled()) { set_rl(0u); return ST_ACCESS_DENIED; }   /* at any integrity level (sweep251) */
    }
    if (cls == 0 && len != (TT_64 ? 64u : 44u)) {
        set_rl(TT_64 ? 64u : 44u);
        return ST_INFO_LENGTH_MISMATCH;
    }
    if (!TT_64) {
        auto probe_early = [&](ULONG n) -> NTSTATUS_ {
            if (!n) return ST_SUCCESS;
            if (probe_guest) { NTSTATUS pst = 0; if (!tt_probe_write_range(buf, n, &pst)) return (NTSTATUS_)pst; }
            else if (!buf) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        };
        if (cls == 73 || cls == 140 || cls == 149 || cls == 159 || cls == 163)
            return ST_INVALID_INFO_CLASS;
        if (cls == 2 && len < 312u) { set_rl(0x178u); return ST_INFO_LENGTH_MISMATCH; }
        if (qk == 4) {
            if (cls == 22 && len >= 128u) {   /* (bug: no size was enough) */
                if (NTSTATUS_ s = probe_early(len)) return s;
                return empty_kernel_list(22);
            }
            if ((cls == 61 || cls == 80 || cls == 141) && len >= 128u) {
                if (NTSTATUS_ s = probe_early(len)) return s;
                if (!zero_out(128)) return ST_ACCESS_VIOLATION; set_rl(128u); return ST_SUCCESS;
            }
            set_rl(128u);
            if (cls == 84 && len >= 128u) return ST_INVALID_INFO_CLASS;
            return ST_INFO_LENGTH_MISMATCH;
        }
        if (cls == 4) return ST_NOT_IMPLEMENTED;
        if (cls == 51) {
            if (len >= 128u) {
                if (NTSTATUS_ s = probe_early(len)) return s;
                if (!zero_out(128)) return ST_ACCESS_VIOLATION; set_rl(0u); return ST_SUCCESS;
            }
            return ST_INFO_LENGTH_MISMATCH;
        }
        if (cls == 13) { if (len) set_rl(4u); else set_rl(0u); return ST_NOT_IMPLEMENTED; }
        if (cls == 17) { if (len < 16u) { set_rl(16u); return ST_INFO_LENGTH_MISMATCH; } set_rl(0u); return ST_UNSUCCESSFUL; }
        if (cls == 42) {
            if (len && len <= 4u) return ST_NO_MEMORY;   /* (Win11 26100: 1 and 4) */
            if (len >= 128u) {
                if (NTSTATUS_ s = probe_early(len)) return s;
                if (!zero_out(128)) return ST_ACCESS_VIOLATION; set_rl(128u); return ST_SUCCESS;
            }
            set_rl(128u);
            return ST_INFO_LENGTH_MISMATCH;
        }
        if (cls == 62 && len != 44u) { set_rl(44u); return ST_INFO_LENGTH_MISMATCH; }
        if (cls == 77) {   /* WoW64 leaves a short buffer untouched (not probed); ReturnLength is the real size */
            ULONG need = 0;
            tt_sysinfo_more(77, nullptr, 0, &need, false);
            if (len < need) { set_rl(need); return ST_INFO_LENGTH_MISMATCH; }
        }
        if (cls == 188) {
            if (len != 4u) { set_rl(4u); return ST_INFO_LENGTH_MISMATCH; }
            if (NTSTATUS_ s = probe_early(len)) return s;
            if (!zero_out(4)) return ST_ACCESS_VIOLATION; set_rl(4u); return ST_SUCCESS;
        }
        if (cls == 50 && len != 4u) { set_rl(4u); return ST_INFO_LENGTH_MISMATCH; }
        if (cls == 164 && len != 32u) { set_rl(32u); return ST_INFO_LENGTH_MISMATCH; }
    }
    if (len && (TT_64 || (cls != 5 && cls != 57 && cls != 77 && cls != 62))) {
        if (probe_guest) {
            NTSTATUS pst = 0;
            if (!tt_probe_write_range(buf, len, &pst)) {
                if (!TT_64 && ret) {
                    /* the real size, as the full query reports it (oracle: ReturnLength > 0) */
                    if (cls == 11) tt_sysinfo_more(11, nullptr, 0, ret, probe_guest);
                    else if (cls == 8 || cls == 98 || cls == 99 || qk == 7) { ULONG need = 16u; (void)tt_poke_copy(ret, &need, sizeof need); }
                }
                return (NTSTATUS_)pst;
            }
        } else if (!buf) {
            return ST_ACCESS_VIOLATION;
        }
    }
    if (qk != 1) {
        switch (qk) {
        case 0: return ST_INVALID_INFO_CLASS;
        case 3:
            if (cls == 51 || cls == 118) {
                if (len >= 128u && buf) { if (!zero_out(128)) return ST_ACCESS_VIOLATION; set_rl(0u); return ST_SUCCESS; }
                set_rl(128u); return ST_INFO_LENGTH_MISMATCH;
            }
            if (cls == 42 || cls == 61 || cls == 80 || cls == 100) {
                set_rl(128u);
                if (len >= 128u && buf) { if (!zero_out(128)) return ST_ACCESS_VIOLATION; return ST_SUCCESS; }
                return ST_INFO_LENGTH_MISMATCH;
            }
            set_rl(128u); return ST_INFO_LENGTH_MISMATCH;
        case 5:
            if ((cls == 18 || cls == 144) && len >= 128u && buf) { if (!zero_out(128)) return ST_ACCESS_VIOLATION; set_rl(128u); return ST_SUCCESS; }
            if (cls == 12 || cls == 22 || cls == 66) return empty_kernel_list(cls);
            if (buf && len >= 16u && !zero_out(16)) return ST_ACCESS_VIOLATION;
            set_rl(128u); return ST_INFO_LENGTH_MISMATCH;
        case 6: case 7:
            if (len < 16u || !buf) { set_rl(16u); return ST_INFO_LENGTH_MISMATCH; }
            if (!zero_out(16)) return ST_ACCESS_VIOLATION; set_rl(16u); return ST_SUCCESS;
        case 8: if (len < 4u || !buf) { set_rl(4u); return ST_INFO_LENGTH_MISMATCH; } if (!zero_out(4)) return ST_ACCESS_VIOLATION; set_rl(4u); return ST_SUCCESS;
        case 9: if (len != 4u || !buf) { set_rl(4u); return ST_INFO_LENGTH_MISMATCH; } if (!zero_out(4)) return ST_ACCESS_VIOLATION; set_rl(4u); return ST_SUCCESS;
        case 10: if (len < 16u || !buf) { set_rl(16u); return ST_BUFFER_TOO_SMALL; } if (!zero_out(16)) return ST_ACCESS_VIOLATION; set_rl(16u); return ST_SUCCESS;
        case 11:
            set_rl(128u);
            if (cls == 138 && len >= 128u && buf) { if (!zero_out(128)) return ST_ACCESS_VIOLATION; return ST_SUCCESS; }
            return ST_BUFFER_TOO_SMALL;
        case 12: return ST_NOT_IMPLEMENTED;
        case 13: set_rl(0u); return ST_NOT_IMPLEMENTED;
        case 14:
            if (!TT_64 && cls == 95 && len >= 64u) return ST_NOT_SUPPORTED;
            return ST_INVALID_PARAMETER;
        case 15: set_rl(0u); return ST_ACCESS_DENIED;
        case 16: return ST_NOT_SUPPORTED;
        case 17: set_rl(0u); return ST_NOT_SUPPORTED;
        case 18: return (NTSTATUS_)0xC0000061;   /* STATUS_PRIVILEGE_NOT_HELD */
        case 19: set_rl(0u); return (NTSTATUS_)0xC0000061;
        case 20: set_rl(0u); return ST_SUCCESS;
        case 21: return ST_INFO_LENGTH_MISMATCH;
        case 22: set_rl(len ? 128u : 0u); return ST_INFO_LENGTH_MISMATCH;
        case 23: set_rl(0u); return (NTSTATUS_)0x80430006;
        case 24: set_rl(0u); return (NTSTATUS_)0xC00000F0;   /* STATUS_INVALID_PARAMETER_2 */
        case 25: {   /* SystemDeviceInformation: exactly SYSTEM_DEVICE_INFORMATION (disks, floppies, CD-ROMs, tapes,
                      * serial and parallel ports); the disks Titania reports, none of the others */
            set_rl(24u);
            if (len != 24u || !buf) return ST_INFO_LENGTH_MISMATCH;
            ULONG d[6] = { (ULONG)tt_fp::physical_disks().size(), 0, 0, 0, 0, 0 };
            if (!tt_poke_copy(buf, d, sizeof d)) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        }
        case 26: if (len < 48u || !buf) { set_rl(48u); return ST_INFO_LENGTH_MISMATCH; } if (!zero_out(48)) return ST_ACCESS_VIOLATION; set_rl(48u); return ST_SUCCESS;
        case 27: if (len < 4u || !buf) { set_rl(4u); return ST_INFO_LENGTH_MISMATCH; } if (!zero_out(4)) return ST_ACCESS_VIOLATION; set_rl(4u); return ST_SUCCESS;
        case 29: set_rl(0u); return ST_INVALID_PARAMETER;
        case 30: return ST_ACCESS_DENIED;
        case 31:
            switch (cls) {
            case 17: if (len < 16u) { set_rl(16u); return ST_INFO_LENGTH_MISMATCH; } set_rl(0u); return ST_UNSUCCESSFUL;
            case 31: if (len < 4u) { set_rl(0u); return ST_INVALID_PARAMETER; } set_rl(128u); return ST_INFO_LENGTH_MISMATCH;
            case 45: if (len >= 16u && buf) { if (!zero_out(16)) return ST_ACCESS_VIOLATION; set_rl(16u); } else set_rl(0u); return ST_SUCCESS;
            case 53:
                if (len < 16u) { set_rl(16u); return ST_INFO_LENGTH_MISMATCH; }
                if (len == 16u) { if (!TT_64) { set_rl(0u); return ST_SUCCESS; } return (NTSTATUS_)0x80000002; }
                if (TT_64) set_rl(128u);   /* (WoW64 leaves it) */
                return ST_INFO_LENGTH_MISMATCH;
            case 66:   /* WoW64: ReturnLength untouched while the buffer is short */
                if (TT_64 || len >= 16u) return empty_kernel_list(cls);
                return ST_INFO_LENGTH_MISMATCH;
            case 67: if (len < 16u) return ST_INFO_LENGTH_MISMATCH; set_rl(0u); return ST_INVALID_INFO_CLASS;
            case 68: if (len < 16u) { set_rl(16u); return ST_INFO_LENGTH_MISMATCH; } set_rl(0u); return ST_INVALID_INFO_CLASS;
            case 79: if (!TT_64) return len ? ST_INVALID_PARAMETER : ST_ACCESS_VIOLATION; set_rl(0u); return ST_INFO_LENGTH_MISMATCH;
            case 98: case 99: if (!len) { set_rl(16u); return ST_ACCESS_VIOLATION; } if (len < 16u) { set_rl(16u); return ST_BUFFER_TOO_SMALL; } if (!zero_out(16)) return ST_ACCESS_VIOLATION; set_rl(16u); return ST_SUCCESS;
            case 101:
                if (len < 16u) { set_rl(16u); return ST_INFO_LENGTH_MISMATCH; }
                if (len >= 64u && buf) { if (!zero_out(64)) return ST_ACCESS_VIOLATION; set_rl(64u); return ST_SUCCESS; }
                set_rl(16u); return (NTSTATUS_)0xC0000225;
            case 106: set_rl(0u); return ST_INVALID_INFO_CLASS;
            case 109: set_rl(0u); return len < 16u ? (NTSTATUS_)0xC0000206 : (NTSTATUS_)0xC0000059;
            case 113: set_rl(0u); return (NTSTATUS_)0xC00001A9;
            case 124: set_rl(16u); return !len ? ST_INFO_LENGTH_MISMATCH : ST_NOT_SUPPORTED;
            case 134: if (len) set_rl(16u); return ST_ACCESS_VIOLATION;
            case 139: if (!len) { set_rl(0u); return (NTSTATUS_)0xC0000206; } if (len < 16u || !buf) { set_rl(16u); return ST_BUFFER_TOO_SMALL; } if (!zero_out(16)) return ST_ACCESS_VIOLATION; set_rl(16u); return ST_SUCCESS;
            case 150: if (!len) { set_rl(0u); return ST_SUCCESS; } return (NTSTATUS_)0xC0000061;
            case 169: if (!len) { set_rl(0u); return (NTSTATUS_)0xC00000F0; } if (len < 4u || !buf) { set_rl(4u); return ST_INFO_LENGTH_MISMATCH; } if (!zero_out(4)) return ST_ACCESS_VIOLATION; set_rl(4u); return ST_SUCCESS;
            case 174: if (len < 16u) { set_rl(0u); return ST_BUFFER_TOO_SMALL; } if (!zero_out(16)) return ST_ACCESS_VIOLATION; set_rl(16u); return ST_SUCCESS;
            case 179: set_rl(0u); return (NTSTATUS_)0xC0EB0006;
            case 186: if (!len) return (NTSTATUS_)0x80430006; set_rl(0u); return ST_INFO_LENGTH_MISMATCH;
            case 190: if (len < 16u) { set_rl(0u); return ST_INFO_LENGTH_MISMATCH; } if (!zero_out(16)) return ST_ACCESS_VIOLATION; set_rl(16u); return ST_SUCCESS;
            case 199:
                if (len < 16u) { set_rl(16u); return ST_INFO_LENGTH_MISMATCH; }
                if (len >= 64u && buf) { if (!zero_out(64)) return ST_ACCESS_VIOLATION; set_rl(64u); return ST_SUCCESS; }
                set_rl(16u); return ST_ACCESS_VIOLATION;
            case 208: if (len != 4u) { set_rl(0u); return ST_INFO_LENGTH_MISMATCH; } if (!zero_out(4)) return ST_ACCESS_VIOLATION; set_rl(4u); return ST_SUCCESS;
            default: return ST_INVALID_INFO_CLASS;
            }
        }
    }
    uint8_t *b = (uint8_t *)buf;
    auto need = [&](ULONG n) { if (ret) (void)tt_poke_copy(ret, &n, sizeof n); return len >= n && b; };
    auto exact = [&](ULONG n) { if (ret) (void)tt_poke_copy(ret, &n, sizeof n); return len == n && b; };
    switch (cls) {
    case 0: case 114: {   /* SystemBasicInformation / SystemNativeBasicInformation (x64) */
        struct SBI { ULONG Reserved, TimerResolution, PageSize, NumberOfPhysicalPages, LowestPhysicalPageNumber,
                     HighestPhysicalPageNumber, AllocationGranularity; ULONG_PTR MinimumUserModeAddress, MaximumUserModeAddress,
                     ActiveProcessorsAffinityMask; char NumberOfProcessors; };
        static_assert(sizeof(SBI) == (TT_64 ? 64 : 44), "SYSTEM_BASIC_INFORMATION");
        if (!exact(sizeof(SBI))) return ST_INFO_LENGTH_MISMATCH;
        SBI o = {};
        ULONG pages = (ULONG)(tt_phys_total() / 4096);
        o.TimerResolution = 156250; o.PageSize = 4096; o.NumberOfPhysicalPages = pages;
        o.LowestPhysicalPageNumber = 1; o.HighestPhysicalPageNumber = pages; o.AllocationGranularity = 0x10000;
        o.MinimumUserModeAddress = 0x10000;
        { extern uintptr_t tt_max_app_address(void); o.MaximumUserModeAddress = (ULONG_PTR)tt_max_app_address(); }
        int n = tt_ncpus(); o.ActiveProcessorsAffinityMask = n >= (int)(8 * sizeof(ULONG_PTR)) ? ~(ULONG_PTR)0 : ((ULONG_PTR)1 << n) - 1;
        o.NumberOfProcessors = (char)n;
        if (!tt_poke_copy(b, &o, sizeof o)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 3: {   /* SystemTimeOfDayInformation: Windows accepts any len <= 48 (tier0.dll passes len = 32) */
        if (len > 48) {
            if (ret) { ULONG n = 48; (void)tt_poke_copy(ret, &n, sizeof n); }
            return ST_INFO_LENGTH_MISMATCH;
        }
        int64_t tod[6] = {};
        /* CurrentTime is the page's SystemTime, as GetSystemTimeAsFileTime's (bug: the exact clock, up to a tick ahead of what a
         * program read after it) */
        int64_t cur = (int64_t)tt_kuser_system_time(), boot = (int64_t)tt_boot_filetime_100ns_at((uint64_t)cur);
        if (boot > cur) boot = cur;
        /* Lock-free seqlock TZ bias cache keyed by whole second and change of the zone: avoids hammering glibc's global
         * tzset_lock on every poll while staying exact across DST transitions. */
        struct alignas(64) TzBiasCache {
            uint32_t seq;
            uint32_t tz_id;
            int64_t sec;
            int64_t bias_100ns;
            pthread_mutex_t lock;
        };
        static TzBiasCache tz_cache = { 0, 1u, INT64_MIN, 0, PTHREAD_MUTEX_INITIALIZER };
        extern uint32_t tt_zone_changes;   /* kernel32.cpp */
        const int64_t now_sec = tt_ft100_to_unix_sec((uint64_t)cur);
        const int64_t sec = now_sec + ((int64_t)__atomic_load_n(&tt_zone_changes, __ATOMIC_ACQUIRE) << 40);
        int64_t tz_bias = 0;
        uint32_t tz_id = 1u;
        bool hit = false;
        uint32_t s1 = __atomic_load_n(&tz_cache.seq, __ATOMIC_ACQUIRE);
        if (__builtin_expect((s1 & 1u) == 0 && __atomic_load_n(&tz_cache.sec, __ATOMIC_RELAXED) == sec, 1)) {
            tz_bias = __atomic_load_n(&tz_cache.bias_100ns, __ATOMIC_RELAXED);
            tz_id = __atomic_load_n(&tz_cache.tz_id, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__builtin_expect(__atomic_load_n(&tz_cache.seq, __ATOMIC_RELAXED) == s1, 1)) hit = true;
        }
        if (__builtin_expect(!hit, 0)) {
            tz_bias = -(int64_t)tt_local_offset(now_sec) * 10000000LL;
            extern DWORD tt_tz_id_now(void);   /* kernel32.cpp */
            tz_id = tt_tz_id_now();
            if (pthread_mutex_trylock(&tz_cache.lock) == 0) {
                uint32_t s = tz_cache.seq;
                __atomic_store_n(&tz_cache.seq, s + 1u, __ATOMIC_RELEASE);
                __atomic_thread_fence(__ATOMIC_RELEASE);
                __atomic_store_n(&tz_cache.sec, sec, __ATOMIC_RELAXED);
                __atomic_store_n(&tz_cache.bias_100ns, tz_bias, __ATOMIC_RELAXED);
                __atomic_store_n(&tz_cache.tz_id, tz_id, __ATOMIC_RELAXED);
                __atomic_store_n(&tz_cache.seq, s + 2u, __ATOMIC_RELEASE);
                pthread_mutex_unlock(&tz_cache.lock);
            }
        }
        tod[0] = boot;
        tod[1] = cur;
        tod[2] = tz_bias;                               /* TimeZoneBias */
        tod[3] = (int64_t)tz_id;                        /* TimeZoneId: GetTimeZoneInformation's */
        tod[5] = (int64_t)tt_suspend_bias_100ns();      /* SleepTimeBias */
        if (len && !tt_poke_copy(b, tod, len)) return ST_ACCESS_VIOLATION;
        if (ret && !tt_poke_copy(ret, &len, sizeof len)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 8: {   /* SystemProcessorPerformanceInformation: one entry per CPU from /proc/stat */
        int n = tt_ncpus();
        ULONG need_sz = 48u * (ULONG)n;
        ULONG eff_len = len;
#if !TT_64
        /* WoW64 caps the thunked SystemProcessorPerformanceInformation buffer to a 64-CPU group (3072 bytes). */
        if (eff_len > 64u * 48u) eff_len = 64u * 48u;
#endif
        if (eff_len < 48 || !b || (TT_64 ? (eff_len % 48u) != 0 : (eff_len > need_sz && (eff_len % 48u) != 0))) {
            if (ret) (void)tt_poke_copy(ret, &need_sz, sizeof need_sz);
            return ST_INFO_LENGTH_MISMATCH;
        }
        int cnt = (int)(eff_len / 48);
        if (cnt > n) cnt = n;
        ULONG written = 48 * (ULONG)cnt;
        /* by logical processor index (bug: indexed by Linux CPU number, wrong when the process
           runs on CPUs 4-7, and per-CPU sums disagreed with GetSystemTimes) */
        std::vector<tt_cpu_time> c;
        if (!tt::try_vec_grow(c, (size_t)n)) return ST_NO_MEMORY;
        c.resize((size_t)n);
        tt_cpu_times(c.data(), n);
        std::vector<int64_t> out_e;
        if (!tt::try_vec_grow(out_e, (size_t)cnt * 6u)) return ST_NO_MEMORY;
        out_e.assign((size_t)cnt * 6u, 0);
        for (int i = 0; i < cnt; i++) {
            int64_t *e = out_e.data() + 6 * i;
            e[0] = (int64_t)c[(size_t)i].idle; e[1] = (int64_t)c[(size_t)i].kernel; e[2] = (int64_t)c[(size_t)i].user;
            e[3] = (int64_t)c[(size_t)i].dpc; e[4] = (int64_t)c[(size_t)i].irq;   /* DpcTime, InterruptTime */
        }
        if (!tt_poke_copy(b, out_e.data(), written)) return ST_ACCESS_VIOLATION;
        if (ret && !tt_poke_copy(ret, &written, sizeof written)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
#if TT_64
    case 148:   /* SystemFullProcessInformation: 57 with the user's SID and the full NT path */
#endif
    case 5: case 57: {   /* SystemProcessInformation / SystemExtendedProcessInformation: all live prefix processes and their threads */
        const bool ext = cls != 5, full = cls == 148;
        /* SYSTEM_PROCESS_INFORMATION_EXTENSION, behind the threads in 57 and 148 (recorded, sweep251); 148: the SID behind it, then the name */
        struct SYS_PROC_EXT_ {
            uint64_t DiskCounters[5], ContextSwitches;
            ULONG Flags, UserSidOffset, PackageFullNameOffset, Pad;
            uint8_t Energy[TT_64 ? 0x118 : 0x84];
            ULONG_PTR SharedCommitCharge;
            ULONG JobObjectId;
            alignas(8) uint64_t ProcessSequenceNumber;
        };
        static_assert(sizeof(SYS_PROC_EXT_) == (TT_64 ? 0x170 : 0xD8) && offsetof(SYS_PROC_EXT_, SharedCommitCharge) == (TT_64 ? 0x158 : 0xC4), "SYSTEM_PROCESS_INFORMATION_EXTENSION");
        struct SYS_THREAD_INFO_ {
            alignas(8) LONGLONG KernelTime, UserTime, CreateTime;
            ULONG WaitTime;
            void *StartAddress;
            HANDLE UniqueProcess, UniqueThread;
            LONG Priority, BasePriority;
            ULONG ContextSwitches, ThreadState, WaitReason, Reserved;
        };
        struct SYS_EXT_THREAD_INFO_ {
            SYS_THREAD_INFO_ ThreadInfo;
            void *StackBase, *StackLimit, *Win32StartAddress, *TebBase;
            ULONG_PTR Reserved2, Reserved3, Reserved4;
        };
        struct SYS_PROC_INFO_ {
            ULONG NextEntryOffset, NumberOfThreads;
            alignas(8) LONGLONG WorkingSetPrivateSize;
            ULONG HardFaultCount, NumberOfThreadsHighWatermark;
            alignas(8) ULONGLONG CycleTime;
            alignas(8) LONGLONG CreateTime, UserTime, KernelTime;
            UNICODE_STRING ImageName;
            LONG BasePriority;
            HANDLE UniqueProcessId, InheritedFromUniqueProcessId;
            ULONG HandleCount, SessionId;
            ULONG_PTR UniqueProcessKey;
            SIZE_T VmCounters[12];
            alignas(8) ULONGLONG IoCounters[6];
        };
        static_assert(sizeof(SYS_THREAD_INFO_) == (TT_64 ? 0x50 : 0x40), "SYSTEM_THREAD_INFORMATION size");
        static_assert(sizeof(SYS_EXT_THREAD_INFO_) == (TT_64 ? 0x88 : 0x60), "SYSTEM_EXTENDED_THREAD_INFORMATION size");
        static_assert(offsetof(SYS_THREAD_INFO_, StartAddress) == (TT_64 ? 0x20 : 0x1C), "StartAddress offset");
        static_assert(offsetof(SYS_THREAD_INFO_, UniqueProcess) == (TT_64 ? 0x28 : 0x20), "ClientId offset");
        static_assert(sizeof(SYS_PROC_INFO_) == (TT_64 ? 0x100 : 0xB8), "SYSTEM_PROCESS_INFORMATION size");
        static_assert(offsetof(SYS_PROC_INFO_, ImageName) == 0x38, "ImageName offset");
        static_assert(offsetof(SYS_PROC_INFO_, UniqueProcessId) == (TT_64 ? 0x50 : 0x44), "UniqueProcessId offset");
        static_assert(offsetof(SYS_PROC_INFO_, HandleCount) == (TT_64 ? 0x60 : 0x4C), "HandleCount offset");

        struct thr_rec { DWORD tid; void *start, *win32_start, *teb, *stack_base, *stack_limit; uint64_t create_time; LONG base_prio = 8; };
        struct proc_rec { DWORD pid, ppid, handles, session; uint64_t create_time; std::u16string name; std::vector<thr_rec> threads; bool kernel = false; LONG base_prio = 8; };
        auto base_u16 = [](const std::u16string &path) -> std::u16string {
            size_t s = path.find_last_of(u"\\/");
            return s == std::u16string::npos ? path : path.substr(s + 1);
        };
        auto shown = [&](const std::u16string &path) { return full ? tt_fp::nt_path(path) : base_u16(path); };
        /* Windows sets ETHREAD.StartAddress (exposed in SystemProcessInformation) to ntdll!RtlUserThreadStart
         * for every user thread, while ETHREAD.Win32StartAddress (NtQueryInformationThread cls=9) holds the
         * EXE entry point or thread proc. Anti-cheats (NCGuard) cross-check both against each other. */
        void *fallback_start = tt_ntdll_rtl_user_thread_start();
        if (!fallback_start) fallback_start = (void *)(uintptr_t)0x1000;
        uint64_t now_ft = tt_now_ft100();

        DWORD self_pid = (DWORD)tt_self_pid();
        DWORD self_ppid = (DWORD)tt_parent_pid();
        DWORD self_tid = tt_thread_has_teb() ? (DWORD)tt_current()->tid : 0;
        std::vector<proc_rec> procs;
        std::vector<tt_procinfo> visible;
        { tt::NoStop ns; visible = tt_visible_processes(); }   /* Idle, System, this process, the others (non-blocking; shields proclist opendir/proc FDs from TerminateThread unwind) */
        extern LONG tt_process_get_base_priority(void);
        extern LONG tt_proclist_base_priority(const tt_procinfo &p);
        extern LONG tt_thread_get_nt_priority(tt_thread *t);
        proc_rec self_p;
        {
            uint32_t self_sid = tt_session_id();
            if (uint8_t *peb = tt_current_peb()) (void)tt_peek_u32(peb + PEB_SessionId, &self_sid);
            self_p = { self_pid, self_ppid, (DWORD)tt_handle_enum(NULL, 0, false), self_sid, now_ft, u"", {}, false, tt_process_get_base_priority() };
            if (tt_main_module && tt_main_module->win_path)
                self_p.name = shown((const char16_t *)tt_main_module->win_path);
            else if (tt_argv && tt_argv[0])
                self_p.name = shown(wide(tt_argv[0]));
            uint64_t min_ct = 0;
            {
                tt::SysvScopedRdLock rlk(tt_threads_lock);
                extern bool tt_is_main_thread(const tt_thread *t);
                for (tt_thread *t = tt_threads; t; t = t->next) {
                    if (t->finished) continue;
                    uint64_t ct = t->create_time ? t->create_time : now_ft;
                    if (!min_ct || ct < min_ct) min_ct = ct;
                    void *w32 = __atomic_load_n(&t->win32_start, __ATOMIC_ACQUIRE);
                    if (!w32) w32 = (void *)t->start;
                    if (w32 && tt_code_is_titania(w32)) w32 = tt_ntdll_svc_thread_start() ?: fallback_start;
                    if (!w32 && tt_is_main_thread(t)) w32 = (tt_main_module && tt_main_module->entry) ? tt_main_module->entry : fallback_start;
                    void *sb = nullptr, *sl = nullptr;
                    uint8_t *teb = __atomic_load_n(&t->teb, __ATOMIC_ACQUIRE);
                    if (teb) {
                        void *v = nullptr;
                        if (tt_peek_ptr(teb + TEB_StackBase, &v)) sb = v;
                        if (tt_peek_ptr(teb + TEB_StackLimit, &v)) sl = v;
                    }
                    if (!sb) sb = __atomic_load_n(&t->stack_base, __ATOMIC_ACQUIRE);
                    if (!sl) sl = __atomic_load_n(&t->stack_limit, __ATOMIC_ACQUIRE);
                    void *teb_rep = (TT_64 || !teb) ? (void *)teb : (void *)(teb - 0x2000u);   /* WoW64 reports TEB64 */
                    if (!tt::try_vec_grow(self_p.threads, self_p.threads.size() + 1)) break;
                    self_p.threads.push_back({ (DWORD)t->tid, fallback_start, w32, teb_rep, sb, sl, ct, tt_thread_get_nt_priority(t) });
                }
            }
            /* tt_threads is LIFO: creation order (main thread first), as Windows' thread list and toolhelp's */
            std::reverse(self_p.threads.begin(), self_p.threads.end());
            if (min_ct) self_p.create_time = min_ct;
            for (const tt_procinfo &pi : visible)
                if (pi.pid == self_pid && pi.create_time) self_p.create_time = pi.create_time;   /* as others see it */
            if (self_p.threads.empty()) self_p.threads.push_back({ self_pid, fallback_start, fallback_start, nullptr, nullptr, nullptr, self_p.create_time, self_p.base_prio });
        }
        const uint64_t until = tt_monotonic_100ns() + 20000000;   /* 2 s for those that are starting, together */
        for (const tt_procinfo &pi : visible) {   /* in their order: Idle, System, this process, the others */
            if (pi.pid == self_pid) { procs.push_back(std::move(self_p)); continue; }
            uint64_t ct = pi.create_time || pi.kernel ? pi.create_time : now_ft;   /* (Idle's is 0, as on Windows) */
            proc_rec pr = { pi.pid, pi.ppid, 0, pi.session, ct, shown(wide(pi.image.c_str())), {}, pi.kernel, 8 };
            if (pr.name.empty() && !pi.kernel) {
                char cpath[64];
                snprintf(cpath, sizeof cpath, "/proc/%u/comm", (unsigned)pi.pid);
                if (FILE *cf = fopen(cpath, "re")) {
                    std::string cbuf;
                    if (tt_getline_str(cf, cbuf)) {
                        while (!cbuf.empty() && (cbuf.back() == '\n' || cbuf.back() == '\r')) cbuf.pop_back();
                        if (!cbuf.empty() && strncasecmp(cbuf.c_str(), "titania", 7) != 0) pr.name = wide(cbuf.c_str());
                    }
                    fclose(cf);
                }
            }
            void *start = pi.kernel ? nullptr : fallback_start;   /* (kernel addresses: not shown to user mode, 24H2) */
            std::vector<DWORD> tids = tt_process_threads(pi, &pr.handles, until);
            LONG pbp = tt_proclist_base_priority(pi);
            if (!pi.kernel && pbp == 8) {
                const char *bn = strrchr(pi.image.c_str(), '\\');
                if (!bn) bn = strrchr(pi.image.c_str(), '/');
                bn = bn ? bn + 1 : pi.image.c_str();
                if (!strcasecmp(bn, "services.exe")) pbp = 9;   /* Win11 26100 (RUN20 DS 2): services.exe BasePriority == 9 */
            }
            pr.base_prio = pbp;
            for (DWORD tid : tids) pr.threads.push_back({ tid, start, start, nullptr, nullptr, nullptr, ct, pbp });
            procs.push_back(std::move(pr));
        }
        /* Win11 26100 (RUN20 DS 1): Idle (0), System (4), then oldest first by creation time. */
        std::stable_sort(procs.begin(), procs.end(), [](const proc_rec &a, const proc_rec &b) {
            if (a.kernel != b.kernel) return a.kernel;
            if (a.kernel) return a.pid < b.pid;
            if (a.create_time != b.create_time) return a.create_time < b.create_time;
            return a.pid < b.pid;
        });

        ULONG th_sz = ext ? (ULONG)sizeof(SYS_EXT_THREAD_INFO_) : (ULONG)sizeof(SYS_THREAD_INFO_);
        ULONG total = 0;
        std::vector<ULONG> entry_sizes(procs.size());
        const std::string user = full ? tt_process_user_sid() : std::string(), local_system("\1\1\0\0\0\0\0\5\22\0\0\0", 12);
        auto sid_of = [&](const proc_rec &p) -> const std::string & { return full && p.kernel ? local_system : user; };
        auto name_at = [&](const proc_rec &p) { return (ULONG)sizeof(SYS_PROC_INFO_) + th_sz * (ULONG)p.threads.size() + (ext ? (ULONG)sizeof(SYS_PROC_EXT_) + (((ULONG)sid_of(p).size() + 7u) & ~7u) : 0u); };
        auto name_max = [&](const proc_rec &p) { const ULONG n = (ULONG)p.name.size() * 2u + 2u; return p.name.empty() ? 0u : ext ? (n + 7u) & ~7u : n; };
        for (size_t i = 0; i < procs.size(); i++) {
            ULONG sz = name_at(procs[i]) + (ext ? name_max(procs[i]) : (ULONG)(procs[i].name.size() + 1) * 2u);
            if (i + 1 < procs.size()) sz = (sz + 7u) & ~7u;
            entry_sizes[i] = sz;
            total += sz;
        }
        if (ret && !tt_poke_copy(ret, &total, sizeof total)) return ST_ACCESS_VIOLATION;
        if (!b || len < total) return ST_INFO_LENGTH_MISMATCH;
        if (probe_guest && !TT_64 && len) {
            NTSTATUS pst = 0;
            if (!tt_probe_write_range(buf, len, &pst)) return (NTSTATUS_)pst;
        }
        static long g_clk_tck = 0, g_pg_sz = 0;
        long clk_tck = __atomic_load_n(&g_clk_tck, __ATOMIC_RELAXED);
        if (__builtin_expect(clk_tck <= 0, 0)) {
            long v = sysconf(_SC_CLK_TCK);
            clk_tck = v > 0 ? v : 100L;
            __atomic_store_n(&g_clk_tck, clk_tck, __ATOMIC_RELAXED);
        }
        long pg_sz = __atomic_load_n(&g_pg_sz, __ATOMIC_RELAXED);
        if (__builtin_expect(pg_sz <= 0, 0)) {
            long v = sysconf(_SC_PAGESIZE);
            pg_sz = v > 0 ? v : 4096L;
            __atomic_store_n(&g_pg_sz, pg_sz, __ATOMIC_RELAXED);
        }
        auto clamp_sz = [](uint64_t v) -> SIZE_T { return v > ~(SIZE_T)0 ? ~(SIZE_T)0 : (SIZE_T)v; };
        struct ProcFdGuard {
            int fd = -1;
            tt::UnwindUndo undo;
            static void close_fd(void *p) { if (p) close((int)((intptr_t)p - 1)); }
            __attribute__((always_inline)) ProcFdGuard() : undo((void *)nullptr, close_fd, true) {}
            int open_dir(const char *path)
            {
                tt::NoStop ns;
                do { fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
                if (fd >= 0) undo.held((void *)(intptr_t)(fd + 1));
                return fd;
            }
            __attribute__((always_inline)) int open_at(int dirfd, const char *rel, int flags)
            {
                tt::NoStop ns;
                do { fd = openat(dirfd, rel, flags | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
                if (fd >= 0) undo.held((void *)(intptr_t)(fd + 1));
                return fd;
            }
            __attribute__((always_inline)) void reset()
            {
                if (fd >= 0) {
                    tt::NoStop ns;
                    int f = fd;
                    fd = -1;
                    undo.held(nullptr);
                    close(f);
                }
            }
            __attribute__((always_inline)) ~ProcFdGuard() { reset(); }
            ProcFdGuard(const ProcFdGuard &) = delete;
            ProcFdGuard &operator=(const ProcFdGuard &) = delete;
        };
        auto read_proc_at = [](int dirfd, const char *rel, char *out, size_t cap, int *err_out = nullptr) -> bool {
            ProcFdGuard fg;
            if (fg.open_at(dirfd, rel, O_RDONLY | O_CLOEXEC) < 0) { if (err_out) *err_out = errno; return false; }
            size_t tot = 0;
            while (tot + 1 < cap) {
                ssize_t nr = read(fg.fd, out + tot, cap - 1 - tot);
                if (nr < 0) { if (errno == EINTR) continue; break; }
                if (nr == 0) break;
                tot += (size_t)nr;
                /* stat/statm/schedstat are single newline-terminated procfs lines: skip the redundant EOF read() */
                if (out[tot - 1] == '\n') break;
            }
            fg.reset();
            out[tot] = 0;
            return tot > 0;
        };
        auto u32_fmt = [](uint32_t v, char *dst) -> size_t {
            char tmp[12];
            size_t n = 0;
            do { tmp[n++] = (char)('0' + (v % 10u)); v /= 10u; } while (v);
            for (size_t i = 0; i < n; i++) dst[i] = tmp[n - 1 - i];
            return n;
        };
        auto fill_proc_stats = [&](int pfd, SYS_PROC_INFO_ &spi) {
            char sbuf[1024];
            if (read_proc_at(pfd, "stat", sbuf, sizeof sbuf)) {
                const char *rp = strrchr(sbuf, ')');
                if (rp && rp[1] == ' ') {
                    unsigned long long minflt = 0, majflt = 0, utime = 0, stime = 0, vsize = 0;
                    long long rss = 0;
                    const char *q = rp + 2;
                    for (int f = 3; f <= 24 && *q; f++) {
                        while (*q == ' ') q++;
                        char *e = nullptr;
                        if (f == 10) minflt = strtoull(q, &e, 10);
                        else if (f == 12) majflt = strtoull(q, &e, 10);
                        else if (f == 14) utime = strtoull(q, &e, 10);
                        else if (f == 15) stime = strtoull(q, &e, 10);
                        else if (f == 23) vsize = strtoull(q, &e, 10);
                        else if (f == 24) rss = strtoll(q, &e, 10);
                        while (*q && *q != ' ') q++;
                    }
                    uint64_t ut100 = (uint64_t)utime * (10000000ULL / (uint64_t)clk_tck);
                    uint64_t st100 = (uint64_t)stime * (10000000ULL / (uint64_t)clk_tck);
                    spi.UserTime = (LONGLONG)ut100;
                    spi.KernelTime = (LONGLONG)st100;
                    spi.CycleTime = (ut100 + st100) * 300ULL;
                    spi.HardFaultCount = (ULONG)majflt;
                    uint64_t ws64 = rss > 0 ? (uint64_t)rss * (uint64_t)pg_sz : 0;
                    SIZE_T ws = clamp_sz(ws64), vs = clamp_sz(vsize);
                    spi.VmCounters[0] = vs; /* PeakVirtualSize */
                    spi.VmCounters[1] = vs; /* VirtualSize */
                    spi.VmCounters[2] = (SIZE_T)(ULONG)(minflt + majflt); /* PageFaultCount */
                    spi.VmCounters[3] = ws; /* PeakWorkingSetSize */
                    spi.VmCounters[4] = ws; /* WorkingSetSize */
                    spi.VmCounters[9] = ws; /* PagefileUsage */
                    spi.VmCounters[10] = ws; /* PeakPagefileUsage */
                    spi.VmCounters[11] = ws; /* PrivatePageCount */
                    spi.WorkingSetPrivateSize = (LONGLONG)ws64;
                }
            }
            if (read_proc_at(pfd, "statm", sbuf, sizeof sbuf)) {
                unsigned long long tot = 0, res = 0, shr = 0;
                if (sscanf(sbuf, "%llu %llu %llu", &tot, &res, &shr) >= 3) {
                    uint64_t priv = (res > shr ? res - shr : 0) * (uint64_t)pg_sz;
                    SIZE_T priv_sz = clamp_sz(priv);
                    spi.WorkingSetPrivateSize = (LONGLONG)priv;
                    spi.VmCounters[9] = priv_sz;
                    spi.VmCounters[10] = priv_sz;
                    spi.VmCounters[11] = priv_sz;
                }
            }
        };
        bool have_schedstat = true;
        auto fill_thread_stats = [&](int task_fd, DWORD tid, SYS_THREAD_INFO_ &sti) {
            char rel[32], sbuf[512];
            size_t tlen = u32_fmt((uint32_t)tid, rel);
            memcpy(rel + tlen, "/stat", 6);
            if (!read_proc_at(task_fd, rel, sbuf, sizeof sbuf)) return;
            const char *rp = strrchr(sbuf, ')');
            if (!rp || rp[1] != ' ') return;
            unsigned long long utime = 0, stime = 0;
            const char *q = rp + 2;
            for (int f = 3; f <= 15 && *q; f++) {
                while (*q == ' ') q++;
                char *e = nullptr;
                if (f == 14) utime = strtoull(q, &e, 10);
                else if (f == 15) stime = strtoull(q, &e, 10);
                while (*q && *q != ' ') q++;
            }
            sti.UserTime = (LONGLONG)((uint64_t)utime * (10000000ULL / (uint64_t)clk_tck));
            sti.KernelTime = (LONGLONG)((uint64_t)stime * (10000000ULL / (uint64_t)clk_tck));
            if (have_schedstat) {
                memcpy(rel + tlen, "/schedstat", 11);
                int serr = 0;
                if (read_proc_at(task_fd, rel, sbuf, sizeof sbuf, &serr)) {
                    const char *p = sbuf;
                    for (int f = 0; f < 2; f++) {
                        while (*p == ' ') p++;
                        while (*p && *p != ' ') p++;
                    }
                    while (*p == ' ') p++;
                    if (*p >= '0' && *p <= '9') {
                        unsigned long long ran = strtoull(p, nullptr, 10);
                        if (ran) sti.ContextSwitches = (ULONG)ran;
                    }
                } else if (serr == ENOENT) {
                    /* Only disable schedstat if the thread still exists (avoids false disable when a thread exits mid-query) */
                    rel[tlen] = 0;
                    if (faccessat(task_fd, rel, F_OK, 0) == 0) have_schedstat = false;
                }
            }
        };
        std::vector<uint8_t> out_buf;
        if (total && !tt::try_vec_grow(out_buf, total)) return ST_NO_MEMORY;
        out_buf.assign(total, 0);
        uint8_t *self_eti = nullptr;
        ULONG pos = 0;
        for (size_t i = 0; i < procs.size(); i++) {
            const proc_rec &pr = procs[i];
            uint8_t *ep = out_buf.data() + pos;
            WCHAR *nm_dst = (WCHAR *)(ep + name_at(pr));
            WCHAR *nm_guest = (WCHAR *)(b + pos + name_at(pr));
            if (!pr.name.empty()) memcpy(nm_dst, pr.name.c_str(), (pr.name.size() + 1) * 2);
            if (ext) {
                SYS_PROC_EXT_ e = {};
                e.ContextSwitches = pr.threads.size();   /* (as the threads say) */
                e.Flags = pr.pid && pr.kernel ? 2 : 0;
                e.UserSidOffset = full ? (ULONG)sizeof e : 0;
                e.ProcessSequenceNumber = pr.kernel ? !!pr.pid : pr.pid;   /* as ProcessTelemetryIdInformation's */
                uint8_t *at = ep + sizeof(SYS_PROC_INFO_) + th_sz * pr.threads.size();
                memcpy(at, &e, sizeof e);
                if (full) memcpy(at + sizeof e, sid_of(pr).data(), sid_of(pr).size());
            }

            SYS_PROC_INFO_ spi = {};
            spi.NextEntryOffset = (i + 1 < procs.size()) ? entry_sizes[i] : 0;
            spi.NumberOfThreads = (ULONG)pr.threads.size();
            spi.NumberOfThreadsHighWatermark = (ULONG)pr.threads.size();
            spi.CreateTime = (LONGLONG)pr.create_time;
            spi.ImageName.Length = (USHORT)(pr.name.size() * 2);
            spi.ImageName.MaximumLength = (USHORT)name_max(pr);
            spi.ImageName.Buffer = pr.name.empty() ? nullptr : nm_guest;   /* Idle's: {0, 0, NULL} */
            spi.BasePriority = pr.base_prio;
            spi.UniqueProcessId = (HANDLE)(ULONG_PTR)tt_win_id(pr.pid);
            spi.InheritedFromUniqueProcessId = (HANDLE)(ULONG_PTR)tt_win_id(pr.ppid);
            spi.HandleCount = pr.handles;
            spi.SessionId = pr.session;
            ProcFdGuard pfd_g, task_fd_g;
            if (!pr.kernel) {
                char pdir[32];
                const char *dp = "/proc/self";
                if (pr.pid != self_pid) {
                    memcpy(pdir, "/proc/", 6);
                    size_t pn = u32_fmt((uint32_t)pr.pid, pdir + 6);
                    pdir[6 + pn] = 0;
                    dp = pdir;
                }
                if (pfd_g.open_dir(dp) >= 0) {
                    fill_proc_stats(pfd_g.fd, spi);
                    if (!pr.threads.empty())
                        task_fd_g.open_at(pfd_g.fd, "task", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
                }
            }
            else if (pr.pid) {   /* System (PID 4): non-zero kernel memory stats */
                constexpr SIZE_T sys_ws = 4096u * 64u, sys_priv = 4096u * 32u;
                spi.WorkingSetPrivateSize = (LONGLONG)sys_priv;
                spi.VmCounters[0] = sys_ws * 4u; /* PeakVirtualSize */
                spi.VmCounters[1] = sys_ws * 4u; /* VirtualSize */
                spi.VmCounters[3] = sys_ws;      /* PeakWorkingSetSize */
                spi.VmCounters[4] = sys_ws;      /* WorkingSetSize */
                spi.VmCounters[9] = sys_priv;    /* PagefileUsage */
                spi.VmCounters[10] = sys_priv;   /* PeakPagefileUsage */
                spi.VmCounters[11] = sys_priv;   /* PrivatePageCount */
            } else spi.WorkingSetPrivateSize = 8192;   /* Idle (recorded) */
            memcpy(ep, &spi, sizeof spi);

            for (size_t j = 0; j < pr.threads.size(); j++) {
                SYS_THREAD_INFO_ sti = {};
                sti.CreateTime = (LONGLONG)pr.threads[j].create_time;
                sti.StartAddress = pr.threads[j].start;
                sti.UniqueProcess = (HANDLE)(ULONG_PTR)tt_win_id(pr.pid);
                sti.UniqueThread = (HANDLE)(ULONG_PTR)tt_win_id(pr.threads[j].tid);
                bool idle = pr.kernel && !pr.pid;
                sti.Priority = sti.BasePriority = idle ? 0 : pr.threads[j].base_prio;
                sti.ContextSwitches = 1;
                sti.ThreadState = idle || (pr.pid == self_pid && pr.threads[j].tid == self_tid) ? 2 /* Running */ : 5 /* Waiting */;
                if (task_fd_g.fd >= 0) fill_thread_stats(task_fd_g.fd, pr.threads[j].tid, sti);
                if (ext) {
                    SYS_EXT_THREAD_INFO_ eti = {};
                    eti.ThreadInfo = sti;
                    eti.StackBase = pr.threads[j].stack_base;
                    eti.StackLimit = pr.threads[j].stack_limit;
                    eti.Win32StartAddress = pr.threads[j].win32_start;
                    eti.TebBase = pr.threads[j].teb;
                    uint8_t *eti_dst = ep + sizeof(SYS_PROC_INFO_) + j * sizeof(SYS_EXT_THREAD_INFO_);
                    memcpy(eti_dst, &eti, sizeof eti);
                    if (pr.pid == self_pid && pr.threads[j].tid == self_tid) self_eti = eti_dst;
                } else {
                    memcpy(ep + sizeof(SYS_PROC_INFO_) + j * sizeof(SYS_THREAD_INFO_), &sti, sizeof sti);
                }
            }
            task_fd_g.reset();
            pfd_g.reset();
            pos += entry_sizes[i];
        }
        if (self_eti && tt_thread_has_teb()) {
            /* Refresh after fill_proc_stats/fill_thread_stats: host calls on the guest stack
             * can grow TEB.StackLimit via guard-page fault mid-call (wave_1372). */
            uint8_t *teb = __atomic_load_n(&tt_current()->teb, __ATOMIC_ACQUIRE);
            if (teb) {
                void *v = nullptr;
                if (tt_peek_ptr(teb + TEB_StackBase, &v) && v)
                    memcpy(self_eti + offsetof(SYS_EXT_THREAD_INFO_, StackBase), &v, sizeof v);
                if (tt_peek_ptr(teb + TEB_StackLimit, &v) && v)
                    memcpy(self_eti + offsetof(SYS_EXT_THREAD_INFO_, StackLimit), &v, sizeof v);
            }
        }
        if (total && !tt_poke_copy(b, out_buf.data(), total)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 16: return sysinfo_handles(false, buf, len, ret);   /* SystemHandleInformation */
    case 64: return sysinfo_handles(true, buf, len, ret);    /* SystemExtendedHandleInformation */
    case 33: {   /* SystemExceptionInformation: 4 ULONG counters (16 bytes) */
        if (!need(16)) return ST_INFO_LENGTH_MISMATCH;
        if (!tt_poke_zero(b, 16)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 35: { if (!need(2)) return ST_INFO_LENGTH_MISMATCH; uint8_t kd[2] = { 0, 1 }; if (!tt_poke_copy(b, kd, 2)) return ST_ACCESS_VIOLATION; return ST_SUCCESS; }            /* SystemKernelDebuggerInformation: none */
    case 44: {   /* SystemCurrentTimeZoneInformation (172 bytes) */
        if (!need(172)) return ST_INFO_LENGTH_MISMATCH;
        extern NTSTATUS tt_rtl_query_tz_info(void *out, bool dynamic);
        return (NTSTATUS_)tt_rtl_query_tz_info(b, false);
    }
    case 50: { if (!exact(sizeof(ULONG_PTR))) return ST_INFO_LENGTH_MISMATCH; ULONG_PTR rs = TT_64 ? (ULONG_PTR)0xFFFF800000000000ull : (ULONG_PTR)0x80000000u; if (!tt_poke_copy(b, &rs, sizeof rs)) return ST_ACCESS_VIOLATION; return ST_SUCCESS; }   /* SystemRangeStartInformation */
    case 102: {  /* SystemDynamicTimeZoneInformation (432 bytes) */
        if (!need(432)) return ST_INFO_LENGTH_MISMATCH;
        extern NTSTATUS tt_rtl_query_tz_info(void *out, bool dynamic);
        return (NTSTATUS_)tt_rtl_query_tz_info(b, true);
    }
    case 103: {   /* SystemCodeIntegrityInformation: enabled; caller must initialize Length == 8 */
        if (!exact(8)) return ST_INFO_LENGTH_MISMATCH;
        ULONG in_len = 0;
        if (!tt_peek_copy(&in_len, b, 4)) return ST_ACCESS_VIOLATION;
        if (in_len != 8) return ST_INFO_LENGTH_MISMATCH;
        ULONG out[2] = { 8, 1 };
        if (!tt_poke_copy(b, out, 8)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    default: return tt_sysinfo_more(cls, buf, len, ret, probe_guest);
    }
}
static std::string trace_unicode_str(const void *buf, size_t len)
{
    if (!buf || len < sizeof(UNICODE_STRING)) return "";
    UNICODE_STRING u = {};
    if (!tt_peek_copy(&u, buf, sizeof u)) return "";
    if (!u.Buffer || !u.Length) return "";
    size_t bytes = u.Length < 1024u ? (size_t)u.Length : 1024u;
    bytes &= ~(size_t)1;
    if (!bytes) return "";
    WCHAR w[513];
    size_t n = bytes / 2;
    if (!tt_peek_copy(w, u.Buffer, n * 2)) return "";
    w[n] = 0;
    char *s = tt_w2u(w, (int)n);
    std::string r = s ? s : "";
    free(s);
    return r;
}
static __attribute__((noinline, cold)) void trace_query_sysinfo(NTSTATUS_ st, const void *ra, int cls, const void *buf, ULONG len, ULONG *ret, bool)
{
    if (!tt_debug) return;
    static uint64_t seen[4];
    static int n, ok_n;
    const bool log_ok_detail = tt_debug >= 2 && st == 0 && buf && (cls == 5 || cls == 11 || cls == 35 || cls == 64 || cls == 77 || cls == 103);
    const bool log_fail = st < 0 && !(st == ST_INFO_LENGTH_MISMATCH && ret);
    const bool cls_unseen = cls >= 0 && cls < 256 &&
        (__atomic_load_n(&seen[cls >> 6], __ATOMIC_RELAXED) & (1ull << (cls & 63))) == 0;
    if (!log_fail && !cls_unseen && (!log_ok_detail || __atomic_load_n(&ok_n, __ATOMIC_RELAXED) >= 200)) return;
    const void *caller = tt_sud_unwrap_caller(ra);
    if (tt_code_is_titania(caller)) return;
    if (log_fail) {
        char d[32];
        snprintf(d, sizeof d, "cls=%d len=%u", cls, (unsigned)len);
        tt_diag_note_fail_slow("sysinfo", d, (uint32_t)st, caller);
    }
    bool log_first = false;
    if (cls_unseen) {
        uint64_t bit = 1ull << (cls & 63);
        if ((__atomic_fetch_or(&seen[cls >> 6], bit, __ATOMIC_RELAXED) & bit) == 0) log_first = true;
    }
    if (!log_fail && !log_first && !log_ok_detail) return;
    if (log_ok_detail && !log_first && (__atomic_load_n(&ok_n, __ATOMIC_RELAXED) >= 200 || __atomic_fetch_add(&ok_n, 1, __ATOMIC_RELAXED) >= 200)) return;
    if (log_fail && !log_first && (__atomic_load_n(&n, __ATOMIC_RELAXED) >= 200 || __atomic_fetch_add(&n, 1, __ATOMIC_RELAXED) >= 200)) return;
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(caller, c, sizeof c);
    if (log_ok_detail) {
        if (cls == 35 && len >= 2) {
            uint8_t b[2] = {};
            if (tt_peek_copy(b, buf, 2)) {
                TT_TRACE("NtQuerySystemInformation(cls=35, len=%u) -> 0 enabled=%u not_present=%u from %s\n", (unsigned)len, b[0], b[1], c);
                return;
            }
        }
        if (cls == 103 && len >= 8) {
            ULONG v[2] = {};
            if (tt_peek_copy(v, buf, 8)) {
                TT_TRACE("NtQuerySystemInformation(cls=103, len=%u) -> 0 sz=%u opts=%#x from %s\n", (unsigned)len, (unsigned)v[0], (unsigned)v[1], c);
                return;
            }
        }
        if (cls == 11 && len >= 4) {
            ULONG cnt = 0;
            if (tt_peek_copy(&cnt, buf, 4)) {
                const size_t hdr = TT_64 ? 8 : 4, esz = TT_64 ? 296 : 284, poff = TT_64 ? 40 : 28;
                char first[128] = "", last[128] = "";
                auto read_mod = [&](ULONG idx, char *dst, size_t dsz) {
                    if (len < hdr + poff + 256 || (size_t)idx > ((size_t)len - hdr - poff - 256) / esz) return;
                    size_t off = hdr + (size_t)idx * esz + poff;
                    char tmp[257];
                    if (tt_peek_copy(tmp, (const uint8_t *)buf + off, 256)) {
                        tmp[256] = 0;
                        snprintf(dst, dsz, "%s", tmp);
                    }
                };
                if (cnt > 0) { read_mod(0, first, sizeof first); read_mod(cnt - 1, last, sizeof last); }
                TT_TRACE("NtQuerySystemInformation(cls=11, len=%u) -> 0 count=%u first=\"%s\" last=\"%s\" from %s\n",
                         (unsigned)len, (unsigned)cnt, first, last, c);
                return;
            }
        }
        if (cls == 64 || cls == 77) {
            ULONG_PTR cnt = 0;   /* 64: NumberOfHandles; 77: the entries, by their NextOffset */
            if (cls == 64) { if (len >= sizeof cnt && !tt_peek_copy(&cnt, buf, sizeof cnt)) cnt = 0; }
            else for (uint16_t next = 0; ; cnt++, buf = (const uint8_t *)buf + next, len -= next)
                if (len < 2 || !tt_peek_copy(&next, buf, sizeof next) || !next || next > len) break;
            TT_TRACE("NtQuerySystemInformation(cls=%d) -> 0 count=%u from %s\n", cls, (unsigned)cnt, c);
            return;
        }
        if (cls == 5) {
            const size_t min_ent = TT_64 ? 0x58 : 0x48, pid_off = TT_64 ? 0x50 : 0x44;
            size_t off = 0;
            ULONG cnt = 0;
            std::string list;
            for (ULONG guard = 0; guard < 128 && (size_t)len >= min_ent && off <= (size_t)len - min_ent; guard++) {
                uint8_t ent[0x58];
                if (!tt_peek_copy(ent, (const uint8_t *)buf + off, min_ent)) break;
                ULONG next = 0;
                memcpy(&next, ent, 4);
                uintptr_t pid = 0;
                memcpy(&pid, ent + pid_off, sizeof pid);
                if (cnt < 16) {
                    std::string nm = trace_unicode_str(ent + 0x38, sizeof(UNICODE_STRING));
                    if (!list.empty()) list += ", ";
                    char item[96];
                    snprintf(item, sizeof item, "%llu:%s", (unsigned long long)pid, nm.empty() ? "?" : nm.c_str());
                    list += item;
                }
                cnt++;
                if (!next || (size_t)next >= (size_t)len - off) break;
                off += next;
            }
            TT_TRACE("NtQuerySystemInformation(cls=5, len=%u) -> 0 count=%u [%s%s] from %s\n",
                     (unsigned)len, (unsigned)cnt, list.c_str(), cnt > 16 ? ", ..." : "", c);
            return;
        }
    }
    TT_TRACE("NtQuerySystemInformation(cls=%d, len=%u) -> %#x from %s\n", cls, (unsigned)len, (unsigned)st, c);
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtQuerySystemInformation(int cls, void *buf, ULONG len, ULONG *ret)
{
    return TT_TRACED(nt_query_sysinfo, trace_query_sysinfo, cls, buf, len, ret, true);
}
extern void tt_spawn_query(tt_object *o, DWORD *pid, DWORD *ppid, DWORD *status);   /* spawn.cpp */
static ULONG proc_break_on_term, proc_leap_flags, proc_ws_watch_enabled;   /* (atomics) */
static bool self_process(HANDLE h);
/* Process settings another process sets or reads (NtSet/NtQueryInformationProcess, SetPriorityClass & co. on its handle)
 * are kept where the process itself reads them, as on Windows (bug: another process's hints were accepted and dropped, a
 * query read the default; its affinity, priority boost, I/O priority and working-set limits were ACCESS_DENIED): most on
 * the page it shares (proc_page.h), read and set there without its help. The affinity mask and the instrumentation
 * callback change its threads: they, and all of them for a process whose page is not to be had, run here in that process,
 * through its handle broker (hbroker.cpp TT_VM_PINFO). The caller checks its handle's rights, its privileges and the
 * value; this side checks the value again (any process of the user can send one) and runs on the broker's thread, which
 * has no TEB: no last error, no token. d (24 bytes, one layout for both runtimes): 39 ULONG;
 * 77 ULONG ControlMask, StateMask; 97 ULONG Flags; 18 DWORD priority class (Win32 value); 21 uint64 process mask (a
 * query: also the system mask); 5 LONG base priority; 22 ULONG disabled; 33 ULONG IO_PRIORITY_HINT; 1 uint64 minimum, maximum, uint32 flags
 * (the working-set limits) */
LONG tt_process_info_serve(bool set, int cls, uint8_t d[24], DWORD il)
{
    extern LONG tt_process_affinity_serve(bool set, uint8_t *d);
    ULONG v[2]; memcpy(v, d, 8);
    switch (cls) {
    case 97:
        if (!set) { v[0] = __atomic_load_n(&proc_leap_flags, __ATOMIC_RELAXED); memcpy(d, v, 4); return ST_SUCCESS; }
        if (v[0] & ~1u) return ST_INVALID_PARAMETER;
        __atomic_store_n(&proc_leap_flags, v[0], __ATOMIC_RELAXED);
        return ST_SUCCESS;
    case 21: return tt_process_affinity_serve(set, d);
    case 40: {   /* ProcessInstrumentationCallback: uint64 the callback (an address in this process), 0 none; set only */
        extern LONG tt_instr_set(void *cb);
        if (!set) return ST_INVALID_INFO_CLASS;
        uint64_t cb; memcpy(&cb, d, 8);
        if (!TT_64 && cb > 0xFFFFFFFFull) return ST_INVALID_PARAMETER;
        if (!TT_64 && cb) return ST_NOT_SUPPORTED;   /* (not recorded for a WoW64 process) */
        return tt_instr_set((void *)(uintptr_t)cb);
    }
    }
    return tt_proc_page_info(tt_proc_page_self(), set, cls, d, il);
}
/* the caller's side: h names another process (its rights checked); *reached false: it did not answer (not a Titania
 * process, stopped, of a higher integrity level). A set on a process that has ended succeeds and changes nothing (review
 * 248 L2): Windows keeps the process object, and its settings, until the last handle goes. Only the affinity mask is
 * refused then, STATUS_PROCESS_IS_TERMINATING (Wine's kernel32 loader test) */
LONG tt_process_info_remote(HANDLE h, bool set, int cls, uint8_t d[24], bool *reached)
{
    extern bool tt_spawn_ended(HANDLE h);
    const LONG ended = cls == 21 ? (LONG)0xC000010A /* STATUS_PROCESS_IS_TERMINATING */ : ST_SUCCESS;
    pid_t pid; *reached = false;
    /* before sending (review 248 R-L1: its pid may be another Titania process's by now); a query of it reads the defaults.
     * Asked again when tt_vm_target refuses: it does for an ended process, also one that ended while it waited */
    DWORD e = tt_vm_target(h, 0, &pid);
    if (e || !pid || tt_spawn_ended(h)) {
        if (!set || e == ERROR_INVALID_HANDLE || !tt_spawn_ended(h)) return ST_ACCESS_DENIED;   /* (closed meanwhile) */
        *reached = true;
        return ended;
    }
    if (cls != 21 && cls != 40) {
        tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);   /* (it keeps the page mapped) */
        tt_proc_page *p = o ? tt_proc_page_of(o.get(), pid) : NULL;
        if (tt_spawn_ended(h)) { *reached = set; return set ? ended : ST_ACCESS_DENIED; }   /* (meanwhile: perhaps another process's page) */
        if (p) {
            *reached = true;
            LONG st = tt_proc_page_info(p, set, cls, d, tt_process_il());
            if (!st && set && (cls == 5 || cls == 18)) {
                extern LONG tt_proc_page_base_priority(const tt_proc_page *p, DWORD *out_class);
                extern void tt_proclist_set_base_priority(DWORD pid, LONG bp);
                tt_proclist_set_base_priority((DWORD)pid, tt_proc_page_base_priority(p, nullptr));
            }
            return st;
        }
    }
    LONG st = tt_hbroker_pinfo(pid, set, cls, d, reached);
    if (!*reached && set && tt_spawn_ended(h)) { *reached = true; return ended; }   /* (it ended meanwhile) */
    return st;
}
static LONG proc_debug_flags = -1;                                 /* ProcessDebugFlags once set (-1: from the debugger state) */
/* process mitigation policies (ProcessMitigationPolicy, class 52; kernel32's Get/SetProcessMitigationPolicy wrap it):
 * the flags of each PROCESS_MITIGATION_POLICY 1-18. They are restrictions Titania does not enforce: validated, recorded
 * and read back; a policy once on cannot be turned off (STATUS_ACCESS_DENIED). Accepting them is deliberate:
 * Chromium-based launchers end a child process whose sandbox mitigations fail to apply. */
static ULONG proc_mitigation[19] = { 0, TT_64 ? 5u : 1u /* ASLR: bottom-up, high entropy */, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x100 /* UserShadowStack */ };
static pthread_mutex_t proc_mitigation_lock = PTHREAD_MUTEX_INITIALIZER;
ULONG tt_mitigation_flags(int policy)
{
    if (policy < 0 || policy > 18) return 0;
    pthread_mutex_lock(&proc_mitigation_lock);
    ULONG f = proc_mitigation[policy];
    pthread_mutex_unlock(&proc_mitigation_lock);
    return f;
}
/* SNU-4: adopt CreateProcess PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY / CHILD_PROCESS_POLICY into proc_mitigation[]
 * so GetProcessMitigationPolicy reflects the spawn attributes (preserving SNU-11: recorded/reported, never breaking Chromium). */
void tt_mitigation_adopt(uint64_t mit0, uint64_t mit1, uint32_t child_policy)
{
    pthread_mutex_lock(&proc_mitigation_lock);
    auto field = [](uint64_t w, unsigned shift) -> unsigned { return (unsigned)((w >> shift) & 3u); };
    /* Policy 1: ASLR */
    if (unsigned v = field(mit0, 8); v == 1) proc_mitigation[1] |= 2u;
    else if (v == 3) proc_mitigation[1] |= 10u;
    else if (v == 2) proc_mitigation[1] &= ~10u;
    if (unsigned v = field(mit0, 16); v == 1) proc_mitigation[1] |= 1u;
    else if (v == 2) proc_mitigation[1] &= ~1u;
    if (unsigned v = field(mit0, 20); v == 1) proc_mitigation[1] |= 4u;
    else if (v == 2) proc_mitigation[1] &= ~4u;
    /* Policy 2: DynamicCode */
    if (unsigned v = field(mit0, 36); v == 1) proc_mitigation[2] |= 1u;
    else if (v == 3) proc_mitigation[2] |= 3u;
    else if (v == 2) proc_mitigation[2] &= ~3u;
    /* Policy 3: StrictHandleCheck */
    if (unsigned v = field(mit0, 24); v == 1) proc_mitigation[3] |= 3u;
    else if (v == 2) proc_mitigation[3] &= ~3u;
    /* Policy 4: SystemCallDisable */
    if (unsigned v = field(mit0, 28); v == 1) proc_mitigation[4] |= 1u;
    else if (v == 2) proc_mitigation[4] &= ~1u;
    /* Policy 6: ExtensionPointDisable */
    if (unsigned v = field(mit0, 32); v == 1) proc_mitigation[6] |= 1u;
    else if (v == 2) proc_mitigation[6] &= ~1u;
    /* Policy 7: ControlFlowGuard */
    if (unsigned v = field(mit0, 40); v == 1) proc_mitigation[7] |= 1u;
    else if (v == 3) proc_mitigation[7] |= 3u;
    else if (v == 2) proc_mitigation[7] &= ~3u;
    if (unsigned v = field(mit1, 8); v == 1) proc_mitigation[7] |= 4u;
    /* Policy 8: Signature */
    if (unsigned v = field(mit0, 44); v == 1) proc_mitigation[8] |= 5u;
    else if (v == 3) proc_mitigation[8] |= 7u;
    else if (v == 2) proc_mitigation[8] &= ~7u;
    /* Policy 9: FontDisable */
    if (unsigned v = field(mit0, 48); v == 1) proc_mitigation[9] = (proc_mitigation[9] & ~2u) | 1u;
    else if (v == 3) proc_mitigation[9] |= 2u;
    else if (v == 2) proc_mitigation[9] &= ~3u;
    /* Policy 10: ImageLoad */
    if (unsigned v = field(mit0, 52); v == 1) proc_mitigation[10] |= 1u;
    else if (v == 2) proc_mitigation[10] &= ~1u;
    if (unsigned v = field(mit0, 56); v == 1) proc_mitigation[10] |= 2u;
    else if (v == 2) proc_mitigation[10] &= ~2u;
    if (unsigned v = field(mit0, 60); v == 1) proc_mitigation[10] |= 4u;
    else if (v == 2) proc_mitigation[10] &= ~4u;
    /* Policy 13: ChildProcess */
    if (child_policy & 1u) proc_mitigation[13] = (proc_mitigation[13] & ~2u) | 1u;
    if (child_policy & 4u) proc_mitigation[13] |= 4u;
    pthread_mutex_unlock(&proc_mitigation_lock);
}
/* What a value becomes when it is set (recorded, sweep240: 0, 1, 2, 4, 8, 10h, 3 and 80000000h each in a new process). Every
 * other value is not recorded and is taken as it is. */
static NTSTATUS_ mitigation_value(int pol, ULONG &f)
{
    if (f != 3 && ((f & (f - 1)) || (f > 0x10 && f != 0x80000000))) return ST_SUCCESS;
    /* always refused: bits, and for 12 (PayloadRestriction) every value */
    static const ULONG bad[19] = { 0, 0x80000010, 0x80000010, 0x8000001C, 0x80000010, 0, 0x8000001E, 0x80000000, 0x80000000, 0x8000001C, 0x80000000, 0, 0, 0x8000001C, 0x80000000, 0x80000000, 0x8000001C, 0, 0 };
    if ((f & bad[pol]) || pol == 12) return ST_INVALID_PARAMETER;
    switch (pol) {
    case 1: if (f & 1) f |= TT_64 ? 4 : 0; break;                          /* bottom-up alone does not take high entropy away */
    case 2: if (f == 2 || f == 4) return ST_INVALID_PARAMETER; break;      /* exceptions of nothing */
    case 3: if (f == 1 || f == 2) return ST_INVALID_PARAMETER; break;      /* both or none */
    case 7: return f & 0x18 ? ST_NOT_SUPPORTED : ST_ACCESS_DENIED;         /* ControlFlowGuard, UserShadowStack: only at the start */
    case 8:
        if (f == 3) return ST_INVALID_PARAMETER;
        if (f & 2) return ST_ACCESS_DENIED;                                /* StoreSignedOnly */
        if (f & 0x19) f |= 4;                                              /* MitigationOptIn */
        break;
    case 15: return ST_ACCESS_DENIED;
    }
    return ST_SUCCESS;
}
/* DEP (0) and the options mask (5) are not policies with flags of their own (ProcessExecuteFlags; kernel32) */
static bool mitigation_policy_ok(int p) { return p >= 1 && p <= 18 && p != 5; }
static int64_t proc_start_ft;
static uint64_t proc_start_intr_100ns, proc_start_unb_100ns;
void tt_ntdll_record_proc_start(void)
{
    tt_clock_sample s = tt_clock_sample_now();
    proc_start_intr_100ns = s.intr;
    proc_start_unb_100ns = s.unbiased;
    proc_start_ft = (int64_t)(tt_boot_filetime_100ns() + s.qpc);
}
static __attribute__((constructor)) void ntdll_record_proc_start(void)
{
    /* Early fallback before tt_kuser_init() configures suspend/tick test knobs; avoid touching clock_thread_floor/suspend_bias. */
    uint64_t b = tt_boottime_100ns();
    proc_start_intr_100ns = b;
    proc_start_unb_100ns = b;
    proc_start_ft = (int64_t)tt_now_ft100();
}
/* fields 14 (utime), 15 (stime), 22 (starttime) of /proc/<pid>/stat in 100 ns units; false if gone */
static bool read_proc_stat_times(DWORD pid, uint64_t *utime, uint64_t *stime, uint64_t *start_boot)
{
    char path[48], buf[1024];
    snprintf(path, sizeof path, "/proc/%u/stat", (unsigned)pid);
    int fd = tt_open_eintr(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n;
    do { n = read(fd, buf, sizeof buf - 1); } while (n < 0 && errno == EINTR);
    close(fd);
    if (n <= 0) return false;
    buf[n] = 0;
    const char *p = strrchr(buf, ')');
    if (!p || !p[1]) return false;
    p += 2;
    while (*p == ' ') p++;
    if (*p) p++;   /* field 3: state */
    unsigned long long v[23] = {};
    for (int f = 4; f <= 22; f++) {
        char *end = nullptr;
        v[f] = strtoull(p, &end, 10);
        if (end == p) return false;
        p = end;
    }
    static uint64_t g_hz = 0;
    uint64_t hz = __atomic_load_n(&g_hz, __ATOMIC_RELAXED);
    if (__builtin_expect(hz == 0, 0)) {
        long v = sysconf(_SC_CLK_TCK);
        hz = v > 0 ? (uint64_t)v : 100ull;
        __atomic_store_n(&g_hz, hz, __ATOMIC_RELAXED);
    }
    auto to100 = [&](unsigned long long t) { return (t / hz) * 10000000ull + (t % hz) * 10000000ull / hz; };
    if (utime) *utime = to100(v[14]);
    if (stime) *stime = to100(v[15]);
    if (start_boot) *start_boot = to100(v[22]);
    return true;
}
static bool self_process(HANDLE h)
{
    if (h == (HANDLE)(LONG_PTR)-1) return true;
    tt::Ref r = tt::handle(h, TT_OBJ_PROCESS);
    return r && tt_process_is_self(r.get());
}
/* of the handle that was checked (NULL: the pseudo handle), not of what its value stands for by now */
static bool self_process(const tt_object *proc) { return !proc || tt_process_is_self(proc); }
/* CPU time in cycles of the reported processor clock (as QueryIdleProcessorCycleTime counts) */
static uint64_t ts_cycles(struct timespec ts)
{
    uint64_t mhz = tt_fp::cpu_mhz();
    if (!mhz) mhz = 1000;
    return (uint64_t)ts.tv_sec * mhz * 1000000ull + (uint64_t)ts.tv_nsec * mhz / 1000ull;
}
/* ... on clock c; 0: no clock */
static uint64_t cpu_cycles(clockid_t c)
{
    struct timespec ts;
#if TT_64
    /* the vDSO cannot read a CPU clock, and a system call it makes itself comes back as SIGSYS (syscall.cpp): 2 us more */
    return syscall(SYS_clock_gettime, c, &ts) ? 0 : ts_cycles(ts);
#else
    return clock_gettime(c, &ts) ? 0 : ts_cycles(ts);
#endif
}
/* t's CPU time in cycles of the reported clock: ours, or another thread's through Linux's per-thread CPU clock of its tid
 * (MAKE_THREAD_CPUCLOCK(tid, CPUCLOCK_SCHED)); bug: another thread got the TSC, a 3 GHz guess ours */
uint64_t tt_thread_cycles(tt_thread *t)
{
    if (t == tt_current()) return cpu_cycles(CLOCK_THREAD_CPUTIME_ID);
    const tt_thread_end *end = tt_thread_end_of(t);
    auto ended = [&] { return __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) && end->cpu; };
    if (!ended()) {
        const pid_t tid = __atomic_load_n(&t->tid, __ATOMIC_ACQUIRE);
        const uint64_t c = tid > 0 ? cpu_cycles((clockid_t)((~(unsigned)tid << 3) | 6u)) : 0;
        if (c || !ended()) return c;   /* (0 and ended: it went between the two) */
    }
    /* an ended thread keeps its time (bug: 0); both parts were cut to microseconds: never below an earlier answer */
    const uint64_t v = end->kernel + end->user + 20u;
    return ts_cycles({ (time_t)(v / 10000000u), (long)(v % 10000000u) * 100 });
}
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_query_info_process(HANDLE h, int cls, void *buf, ULONG len, ULONG *ret, bool probe_guest = true)
{
    tt::Ref proc;   /* once h is checked: what the rights belong to (empty: the pseudo handle) */
    /* Win11 10.0.26100 PsProcessInfoClass query table (cls 0..120).
     * 0=INV, 1=IMPL, 2=LEN_BIG, 3=LEN_BIG_RL0, 4=LEN_BIG_WRL, 5=ZERO4, 6=ZERO4_NORL,
     * 7=ZERO4_NOHND, 8=HND_NOTIMPL, 9=HND_UNSUCC, 10=HND_TYPEMIS, 11=ACC, 12=LEN4_ACC,
     * 13=MIN4_NORL, 14=CPUSET, 15=ZERO64, 16=CLS32, 17=CLS76, 18=CLS42_64, 19=CLS44, 20=SPEC,
     * 21=ZERO8_NORL, 22=ZERO8_RL. */
#if TT_64
    static const uint8_t qip_tbl[121] = {
        /*   0 */  1,  1,  1,  1,  1,  0,  0,  1,  0,  0,  8,  0,  1,  0,  1,  9,
        /*  16 */  0,  0,  1,  5,  1,  1,  1,  1,  1,  0,  1,  1,  7,  1,  1,  1,
        /*  32 */ 16,  1,  1,  0,  1,  1,  1,  1,  0,  0, 18,  1, 19,  5,  5,  1,
        /*  48 */  0,  1, 20, 20,  1,  0,  6, 21,  0,  0,  1,  6,  1,  1,  0,  0,
        /*  64 */  1,  2, 14, 14,  0,  2,  2,  6, 10,  2,  2,  1, 17,  1,  0, 22,
        /*  80 */  0, 11, 15,  0, 12, 20,  0, 13,  1, 22,  0,  0,  2,  0,  2,  0,
        /*  96 */ 13,  1,  0,  0,  0,  0,  0,  0,  0,  0,  7,  0,  0,  5,  5,  5,
        /* 112 */  0,  0,  2,  2,  0,  2,  0,  0,  0,
    };
#else
    static const uint8_t qip_tbl[121] = {
        /*   0 */  1,  1,  1,  1,  1,  0,  0,  1,  0,  0,  8,  0,  1,  0,  1,  9,
        /*  16 */  0,  0,  1,  5,  1,  0,  1,  1,  1,  0,  1,  1,  7,  1,  1,  1,
        /*  32 */ 16,  1,  1,  0,  1,  1,  1,  1,  0,  0,  9,  1, 19,  5,  5,  1,
        /*  48 */  0,  0, 20, 20,  1,  0,  6,  0,  0,  0,  1,  6,  1,  1,  0,  0,
        /*  64 */  1,  0, 14, 14,  0,  3,  2,  6,  0,  0,  0,  0,  0,  1,  0,  0,
        /*  80 */  0,  0, 15,  0,  0, 20,  0,  0,  1, 20,  0,  0,  0,  0,  3,  0,
        /*  96 */  0,  1,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  5,  5,
        /* 112 */  0,  0,  0,  0,  0,  2,  0,  0,  0,
    };
#endif
    constexpr ULONG pbi_min = TT_64 ? 48u : 24u;
    constexpr ULONG vmc_sz = TT_64 ? 88u : 44u, vmc_ex_sz = TT_64 ? 96u : 48u, vmc_ex2_sz = TT_64 ? 112u : 64u;
    constexpr ULONG dm_sz = TT_64 ? 40u : 36u, dm_ex_sz = TT_64 ? 48u : 40u;   /* PROCESS_DEVICEMAP_INFORMATION(_EX) */
    uint8_t qk = (cls >= 0 && cls <= 120) ? qip_tbl[cls] : 0;
    NTSTATUS_ pre = 0;
    if (qk == 0) {
        pre = ST_INVALID_INFO_CLASS;
    } else if (qk == 1) {
        ULONG expect = 0;
        switch (cls) {
        case 0: if (len != pbi_min && len != (TT_64 ? 64u : 32u)) expect = pbi_min; break;
        case 1: if (len != (TT_64 ? 48u : 32u)) expect = TT_64 ? 48u : 32u; break;
        case 2: if (len != 48u) expect = 48u; break;
        case 3: if (len != vmc_sz && len != vmc_ex_sz && len != vmc_ex2_sz) expect = vmc_sz; break;
        case 4: if (len != 32u) expect = 32u; break;
        case 7: case 26: case 49: if (len != (ULONG)sizeof(ULONG_PTR)) expect = (ULONG)sizeof(ULONG_PTR); break;
        case 12: case 22: case 24: case 29: case 33: case 34: case 36: case 39: case 75:
            if (len != 4u) expect = 4u; break;
        case 20: if (len != 4u && len != 8u) expect = 4u; break;
        case 21: if (len != (ULONG)sizeof(ULONG_PTR)) expect = (ULONG)sizeof(ULONG_PTR); break;
        case 18: if (len != 2u) expect = 2u; break;   /* (ReturnLength untouched) */
        case 14: if (len != 9u * (ULONG)sizeof(SIZE_T)) expect = 9u * (ULONG)sizeof(SIZE_T); break;
        case 31:
            if (!TT_64 && h != (HANDLE)(LONG_PTR)-1) {
                tt::Ref r;
                if (tt_nt_ref(h, TT_OBJ_PROCESS, r)) { pre = ST_INVALID_INFO_CLASS; break; }
            }
            if (len != 4u) expect = 4u;
            break;
        case 30: if (len != (ULONG)sizeof(HANDLE)) expect = (ULONG)sizeof(HANDLE); break;
        case 37: if (len != (TT_64 ? 64u : 48u)) expect = TT_64 ? 64u : 48u; break;
        case 52: case 97: if (len != 8u) expect = 8u; break;
        case 77: if (len != 12u) expect = 12u; break;
        case 23: if (len != 36u && len != dm_sz && len != dm_ex_sz) expect = dm_sz; break;
        case 38: if (len != 16u) expect = 16u; break;
        case 58: if (len < 4u) expect = 4u; break;
        case 27: case 43: case 47: case 60: case 61: case 64: case 88: break;
        default: pre = ST_INVALID_INFO_CLASS; break;
        }
        if (expect) pre = ST_INFO_LENGTH_MISMATCH;
    }
    /* Win11 x64 checks ProcessDebugObjectHandle 4-byte alignment on non-zero length before probing ReturnLength. */
    if (TT_64 && cls == 30 && len > 0 && buf && ((uintptr_t)buf & 3u)) return (NTSTATUS_)0x80000002u;
    /* ReturnLength is probed first, but a 32-bit process's WoW64 refuses the wrong size of the PROCESS_BASIC_INFORMATION
     * it converts before it (Windows 26100 x86: STATUS_INFO_LENGTH_MISMATCH, also with bad pointers), and it looks at the
     * handle first for ProcessWow64Information and ProcessDebugFlags */
    if (probe_guest && ret && (TT_64 || (cls != 26 && (cls != 0 || pre != ST_INFO_LENGTH_MISMATCH) && (cls != 31 || pre != ST_INVALID_INFO_CLASS)))) {
        NTSTATUS pst = 0;
        if (!tt_probe_write_range(ret, sizeof(ULONG), &pst)) return (NTSTATUS_)pst;
    }
    auto set_rl = [&](ULONG v) -> bool { return !ret || tt_poke_copy(ret, &v, sizeof v); };
    if (qk != 1) {
        if (qk == 0) return ST_INVALID_INFO_CLASS;
        if (qk == 2) return ST_INFO_LENGTH_MISMATCH;
        if (qk == 3) { if (!set_rl(0u)) return ST_ACCESS_VIOLATION; return ST_INFO_LENGTH_MISMATCH; }
        if (qk == 4) { if (!set_rl(0xFFFFFFFCu)) return ST_ACCESS_VIOLATION; return ST_INFO_LENGTH_MISMATCH; }
        if (qk == 11) return ST_ACCESS_DENIED;
        if (qk == 19) return len == (ULONG)sizeof(HANDLE) ? ST_INVALID_HANDLE : ST_INFO_LENGTH_MISMATCH;
        if (qk == 7) {   /* ProcessIoPriority/etc: no handle validation */
            if (len != 4u) return ST_INFO_LENGTH_MISMATCH;
            if (probe_guest) { NTSTATUS pst = 0; if (!tt_probe_write_range(buf, 4, &pst)) return (NTSTATUS_)pst; }
            else if (!buf) return ST_ACCESS_VIOLATION;
            if (!tt_poke_zero(buf, 4) || !set_rl(4u)) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        }
        if ((qk == 5 || qk == 6 || qk == 12) && len != 4u) return ST_INFO_LENGTH_MISMATCH;
        if ((qk == 21 || qk == 22) && len != 8u) return ST_INFO_LENGTH_MISMATCH;
        if (qk == 13 && len < 4u) return ST_INFO_LENGTH_MISMATCH;
        if (qk == 14 && ((len & 7u) || len > 512u)) return ST_INFO_LENGTH_MISMATCH;
        if (qk == 15 && len < 8u) return ST_INFO_LENGTH_MISMATCH;
        if (qk == 16 && len < 16u) return ST_INFO_LENGTH_MISMATCH;
        if (qk == 18 && (len & 15u)) return ST_INFO_LENGTH_MISMATCH;
        if (qk == 20 && cls == 51) {   /* before the handle; WoW64 wants room for one entry (recorded, sweep238: 16 bytes are too few) */
            constexpr ULONG least = TT_64 ? 16u : 36u;
            if (len < least) { if (!set_rl(least)) return ST_ACCESS_VIOLATION; return ST_INFO_LENGTH_MISMATCH; }
        }
        if (qk == 20 && cls == 89) {
            if (len != 4u) { if (!set_rl(0xFFFFFFFCu)) return ST_ACCESS_VIOLATION; return ST_INFO_LENGTH_MISMATCH; }
            if (!self_process(h)) { if (!set_rl(0xFFFFFFFCu)) return ST_ACCESS_VIOLATION; return ST_ACCESS_DENIED; }
            if (probe_guest) { NTSTATUS pst = 0; if (!tt_probe_write_range(buf, 4, &pst)) return (NTSTATUS_)pst; }
            else if (!buf) return ST_ACCESS_VIOLATION;
            if (!tt_poke_zero(buf, 4) || !set_rl(4u)) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        }
        {
            DWORD rights;
            if (NTSTATUS_ st = tt_nt_ref_rights(h, TT_OBJ_PROCESS, proc, &rights)) {
                if (qk == 20 && cls == 51 && !TT_64) return (NTSTATUS_)0xC0000231;
                return st;
            }
            /* the classes that fail STATUS_UNSUCCESSFUL need PROCESS_QUERY_INFORMATION first (Win11: a limited handle is
             * denied) */
            if (!tt_rights_any(rights, qk == 9 || qk == 18 || cls == 19 || cls == 32 || cls == 51 ? 0x0400 : 0x1400))
                return !TT_64 && cls == 51 ? (NTSTATUS_)0xC0000231 : ST_ACCESS_DENIED;
        }
        auto probe_out = [&](ULONG n) -> NTSTATUS_ {
            if (!n) return ST_SUCCESS;
            if (probe_guest) { NTSTATUS pst = 0; if (!tt_probe_write_range(buf, n, &pst)) return (NTSTATUS_)pst; }
            else if (!buf) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        };
        switch (qk) {
        case 5: if (NTSTATUS_ s = probe_out(4)) return s; return (tt_poke_zero(buf, 4) && set_rl(4u)) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
        case 6: if (NTSTATUS_ s = probe_out(4)) return s; return tt_poke_zero(buf, 4) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
        case 8: return ST_NOT_IMPLEMENTED;
        case 9: case 18:
            if (cls == 42 && self_process(proc.get()) && __atomic_load_n(&proc_ws_watch_enabled, __ATOMIC_ACQUIRE))
                return ST_NO_MORE_ENTRIES;
            return ST_UNSUCCESSFUL;
        case 10: return ST_OBJECT_TYPE_MISMATCH;
        case 12: return ST_ACCESS_DENIED;
        case 13: if (NTSTATUS_ s = probe_out(len)) return s; return tt_poke_zero(buf, 4) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
        case 14: {
            if (!set_rl(8u)) return ST_ACCESS_VIOLATION;
            if (!len) return ST_SUCCESS;
            if (NTSTATUS_ s = probe_out(len)) return s;
            return tt_poke_zero(buf, 8) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
        }
        case 15: { ULONG w = len < 64u ? len : 64u; if (NTSTATUS_ s = probe_out(len)) return s; return (tt_poke_zero(buf, w) && set_rl(w)) ? ST_SUCCESS : ST_ACCESS_VIOLATION; }
        case 16: return ST_INVALID_PARAMETER;
        case 17: {
            if (len && probe_out(len)) return ST_ACCESS_VIOLATION;
            if (len && !tt_poke_zero(buf, len < 432 ? len : 432)) return ST_ACCESS_VIOLATION;
            return set_rl(432u) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
        }
        case 21: if (NTSTATUS_ s = probe_out(8)) return s; return tt_poke_zero(buf, 8) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
        case 22: if (NTSTATUS_ s = probe_out(8)) return s; return (tt_poke_zero(buf, 8) && set_rl(8u)) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
        case 20:
            if (cls == 50) {
                ULONG need_sz = 82u;
                if (!set_rl(need_sz)) return ST_ACCESS_VIOLATION;
                if (len < need_sz) return ST_INFO_LENGTH_MISMATCH;
                if (NTSTATUS_ s = probe_out(len)) return s;
                return tt_poke_zero(buf, need_sz) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
            }
            if (cls == 51) {
                if (NTSTATUS_ s = probe_out(len)) return s;
                DWORD pid = (DWORD)tt_self_pid(), ppid, st;
                if (!self_process(proc.get())) tt_spawn_query(proc.get(), &pid, &ppid, &st);
                return process_handle_snapshot(pid, buf, len, ret);   /* (bug: of another process none) */
            }
            if (cls == 85) {
                if (!self_process(proc.get())) return ST_NOT_SUPPORTED;
                if (!set_rl(128u)) return ST_ACCESS_VIOLATION;
                if (len && probe_out(len)) return ST_ACCESS_VIOLATION;
                if (len && !tt_poke_zero(buf, len < 16 ? len : 16)) return ST_ACCESS_VIOLATION;
                return ST_BUFFER_OVERFLOW;
            }
        }
        return ST_INVALID_INFO_CLASS;
    }
    if (pre) {
        if (pre == ST_INFO_LENGTH_MISMATCH && ret) {
            if (cls == 97) { if (!set_rl(8u)) return ST_ACCESS_VIOLATION; }
            else if (!TT_64) {
                /* WoW64 writes back its thunked ReturnLength on length mismatch */
                if (cls == 7 || cls == 30 || cls == 14) { if (!set_rl(0xFFFFFFFCu)) return ST_ACCESS_VIOLATION; }
                else if (cls == 37) { if (!set_rl(0xFFFFFFF0u)) return ST_ACCESS_VIOLATION; }
                else if (cls == 4 || cls == 23 || cls == 38) { if (!set_rl(0u)) return ST_ACCESS_VIOLATION; }
            }
        }
        return pre;
    }
    const bool pre_probe_cls = len && cls != 1 && cls != 3 && cls != 27 && cls != 37 && cls != 43 && cls != 47 && cls != 60 && cls != 61 && cls != 64 && cls != 88 && (TT_64 || cls != 30);
    /* Before the handle only the buffer's address counts; its pages are touched after it (sweep130 q1440.qip.class_*.
     * {null,bad}_handle.buffer_100.returned_*: the handle's status. Bug: the buffer's). */
    if (pre_probe_cls && buf && probe_guest) {
        const uintptr_t a = (uintptr_t)buf, umax = tt_probe_user_max();
        const size_t buf_align = (cls == 30 && len == sizeof(HANDLE)) ? 4u
                               : (cls == 49 && len == sizeof(ULONG_PTR)) ? sizeof(ULONG_PTR) : 1u;
        if (a & (buf_align - 1)) return (NTSTATUS_)0x80000002u;   /* STATUS_DATATYPE_MISALIGNMENT */
        if (a > umax || len - 1 > umax - a) return ST_ACCESS_VIOLATION;
    }
    /* Win11 x64 writes PROCESS_EXTENDED_BASIC_INFORMATION.Size before ObReferenceObjectByHandle. */
    if (TT_64 && cls == 0 && len == 64u && buf) {
        SIZE_T szf = 64u;
        NTSTATUS pst = 0;
        if (probe_guest && !tt_probe_write_range(buf, sizeof szf, &pst)) return (NTSTATUS_)pst;
        if (!tt_poke_copy(buf, &szf, sizeof szf)) return ST_ACCESS_VIOLATION;
    }
    /* one check for every class: a process handle with a query right (bug: any handle was taken, a thread's and a closed one too, and a handle
     * opened with SYNCHRONIZE only could query) */
    DWORD rights;
    {
        if (NTSTATUS_ st = tt_nt_ref_rights(h, TT_OBJ_PROCESS, proc, &rights)) {
            if (!TT_64 && ret) {
                /* what was there less WoW64's 8 bytes (sweep130 x86 q1440.qip.class_27.*_handle.*.returned_good; bug: 0 - 8) */
                if (cls == 27 || cls == 43 || cls == 60) {
                    ULONG w = 0;
                    if (!tt_peek_copy(&w, ret, sizeof w)) return ST_ACCESS_VIOLATION;
                    w -= 8u;
                    if (!tt_poke_copy(ret, &w, sizeof w)) return ST_ACCESS_VIOLATION;
                }
                else if (cls == 7 || cls == 30) { if (!set_rl(0xFFFFFFFCu)) return ST_ACCESS_VIOLATION; }
            }
            return st;
        }
        /* ProcessDebugPort/ProcessDebugObjectHandle/ProcessDebugFlags/ProcessExecuteFlags need PROCESS_QUERY_INFORMATION (Win11: a limited handle is denied) */
        if (!tt_rights_any(rights, (cls == 7 || cls == 30 || cls == 31 || cls == 34) ? 0x0400 : 0x1400 /* PROCESS_QUERY_(LIMITED_)INFORMATION */))
            return ST_ACCESS_DENIED;
        /* ProcessHandleTable: PROCESS_QUERY_INFORMATION alone is not enough, all rights are (recorded, sweep238). Inferred: with
         * PROCESS_DUP_HANDLE it is (question 298, push 20) */
        if (cls == 58 && !tt_rights_all(rights, 0x0440))
            return ST_ACCESS_DENIED;
    }
    if (!TT_64 && cls == 26 && ret && probe_guest) {
        NTSTATUS pst = 0;
        if (!tt_probe_write_range(ret, sizeof(ULONG), &pst)) return (NTSTATUS_)pst;
    }
    if (pre_probe_cls) {
        NTSTATUS pst = ST_ACCESS_VIOLATION;
        if (!buf || (probe_guest && !tt_probe_write_range(buf, len, &pst))) {
            if (!TT_64 && cls == 0) (void)set_rl(24u);   /* WoW64 has the length already */
            if (!TT_64 && cls == 7 && !buf) (void)set_rl(0xFFFFFFFCu);
            return (NTSTATUS_)pst;
        }
    }
    if (cls == 3 || cls == 37 || cls == 47 || cls == 61 || cls == 88) {
        if (cls == 61 && len < 1u) return ST_INFO_LENGTH_MISMATCH;
        if (len) {
            if (probe_guest) {
                NTSTATUS pst = 0;
                if (!tt_probe_write_range(buf, len, &pst)) {
                    if (!TT_64 && cls == 3 && ret) (void)set_rl(len);
                    return (NTSTATUS_)pst;
                }
            } else if (!buf) {
                return ST_ACCESS_VIOLATION;
            }
        }
    }
    uint8_t *b = (uint8_t *)buf;
    auto need = [&](ULONG n, bool *rl_fault) {
        if (!set_rl(n)) { *rl_fault = true; return false; }
        *rl_fault = false;
        return len >= n && b;
    };
    auto exact = [&](ULONG n, bool *rl_fault) {
        if (!set_rl(n)) { *rl_fault = true; return false; }
        *rl_fault = false;
        return len == n && b;
    };
    bool rlf = false;
    switch (cls) {
    case 0: {   /* ProcessBasicInformation / ProcessExtendedBasicInformation */
        struct PBI { LONG ExitStatus; void *PebBaseAddress; ULONG_PTR AffinityMask; LONG BasePriority; ULONG_PTR UniqueProcessId, InheritedFromUniqueProcessId; };
        static_assert(sizeof(PBI) == (TT_64 ? 48 : 24), "PROCESS_BASIC_INFORMATION");
        if (len < sizeof(PBI) || !b) {
            if (!set_rl(sizeof(PBI))) return ST_ACCESS_VIOLATION;
            return ST_INFO_LENGTH_MISMATCH;
        }
        PBI o = {};
        o.ExitStatus = 0x103;                    /* STATUS_PENDING: still running */
        o.PebBaseAddress = tt_current_peb();
        extern LONG tt_process_sched_info(bool set, HANDLE h, int cls, void *buf, ULONG len, ULONG *ret);
        if (tt_process_sched_info(false, h, 21, &o.AffinityMask, (ULONG)sizeof o.AffinityMask, NULL) != 0 || !o.AffinityMask) {
            int n = tt_ncpus();
            o.AffinityMask = n >= (int)(8 * sizeof(ULONG_PTR)) ? ~(ULONG_PTR)0 : ((ULONG_PTR)1 << n) - 1;
        }
        extern LONG tt_process_get_base_priority(void);
        o.BasePriority = tt_process_get_base_priority();
        o.UniqueProcessId = tt_win_id(tt_self_pid()); o.InheritedFromUniqueProcessId = tt_win_id(tt_parent_pid());
        if (h != (HANDLE)(LONG_PTR)-1) {   /* the process the handle names (bug: always ours) */
            DWORD pid, ppid, status;
            tt_spawn_query(proc.get(), &pid, &ppid, &status);
            o.ExitStatus = (LONG)status;
            if (pid != (DWORD)tt_self_pid()) {   /* its PEB: a child of ours from the page it shares with us (tt_spawn_peb), any other
                                             * process of the prefix from the process list (a process of another runtime: none).
                                             * Bug: only the list, which a child joins after loading its image: right after
                                             * CreateProcess (and while it waited suspended) the child had no PEB */
                extern uint64_t tt_process_peb(DWORD pid); extern uint64_t tt_spawn_peb(HANDLE h, DWORD pid);
                uint64_t peb = tt_spawn_peb(h, pid);
                if (!peb) peb = tt_process_peb(pid);
#if TT_64
                /* Win11 WoW64 layout: ProcessBasicInformation returns PEB64 (PEB32 - 0x1000), while ProcessWow64Information returns PEB32. */
                extern int tt_process_is_32bit(HANDLE h);
                if (peb >= 0x1000u && tt_process_is_32bit(h) > 0) peb -= 0x1000u;
#endif
                o.UniqueProcessId = tt_win_id(pid); o.InheritedFromUniqueProcessId = tt_win_id(ppid); o.PebBaseAddress = (void *)(uintptr_t)peb;
                uint8_t d[24] = {}; bool reached; o.BasePriority = 8;   /* (bug: ours) */
                if (!tt_process_info_remote(h, false, 5, d, &reached) && reached) memcpy(&o.BasePriority, d, 4);
            }
        }
        if (len == (TT_64 ? 64u : 32u)) {
            uint8_t ext[64] = {};
            SIZE_T szf = len;
            memcpy(ext, &szf, sizeof szf);
            memcpy(ext + sizeof(SIZE_T), &o, sizeof o);
            extern int tt_process_is_32bit(HANDLE h);
            ULONG flags = (tt_process_is_32bit(h) > 0 ? 2u : 0u) | (o.ExitStatus != 0x103 ? 4u : 0u);
            memcpy(ext + sizeof(SIZE_T) + sizeof o, &flags, sizeof flags);
            if (!tt_poke_copy(b, ext, len) || !set_rl(len)) return ST_ACCESS_VIOLATION;
        } else {
#if !TT_64
            /* Win11 WoW64 whNtQueryInformationProcess leaves BasePriority untouched in 32-bit PBI. */
            if (!tt_peek_copy(&o.BasePriority, b + offsetof(PBI, BasePriority), sizeof o.BasePriority)) return ST_ACCESS_VIOLATION;
#endif
            if (!tt_poke_copy(b, &o, sizeof o) || !set_rl(sizeof(PBI))) return ST_ACCESS_VIOLATION;
        }
        return ST_SUCCESS;
    }
    case 1: {   /* ProcessQuotaLimits: QUOTA_LIMITS */
        struct QL {
            SIZE_T PagedPoolLimit, NonPagedPoolLimit, MinimumWorkingSetSize, MaximumWorkingSetSize, PagefileLimit;
            alignas(8) int64_t TimeLimit;
        };
        static_assert(sizeof(QL) == (TT_64 ? 48 : 32), "QUOTA_LIMITS");
        ULONG sz = sizeof(QL);
        if (!set_rl(sz)) return ST_ACCESS_VIOLATION;
        if (len != sz) return ST_INFO_LENGTH_MISMATCH;
        if (probe_guest) {
            NTSTATUS pst = 0;
            if (!tt_probe_write_range(buf, sz, &pst)) return (NTSTATUS_)pst;
        } else if (!b) return ST_ACCESS_VIOLATION;
        QL o = {};
        o.PagedPoolLimit = ~(SIZE_T)0;
        o.NonPagedPoolLimit = ~(SIZE_T)0;
        o.MinimumWorkingSetSize = 204800;
        o.MaximumWorkingSetSize = 1413120;
        o.PagefileLimit = ~(SIZE_T)0;
        o.TimeLimit = -1;
        return tt_poke_copy(b, &o, sizeof o) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    case 2: {   /* ProcessIoCounters: IO_COUNTERS (48 bytes) */
        if (!exact(48, &rlf)) return rlf ? ST_ACCESS_VIOLATION : ST_INFO_LENGTH_MISMATCH;
        DWORD self = (DWORD)tt_self_pid(), pid = self, ppid = 0, status = 0x103;
        if (h != (HANDLE)(LONG_PTR)-1) tt_spawn_query(proc.get(), &pid, &ppid, &status);
        uint64_t io[6] = {};
        static constexpr std::string_view io_names[] = { "syscr:", "syscw:", "read_bytes:", "write_bytes:" };
        long long vals[4];
        int fd;
        bool close_fd = false;
        if (pid == self) {
            alignas(8) static uint64_t self_io_kept;
            fd = tt_proc_kept_fd(&self_io_kept, "/proc/self/io");
        } else {
            char ppath[48];
            snprintf(ppath, sizeof ppath, "/proc/%u/io", (unsigned)pid);
            do { fd = open(ppath, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
            close_fd = fd >= 0;
        }
        if (fd >= 0) {
            tt_proc_numbers(fd, io_names, 4, vals);
            if (close_fd) close(fd);
            if (vals[0] > 0) io[0] = (uint64_t)vals[0];
            if (vals[1] > 0) io[1] = (uint64_t)vals[1];
            if (vals[2] > 0) io[3] = (uint64_t)vals[2];
            if (vals[3] > 0) io[4] = (uint64_t)vals[3];
        }
        io[2] = io[0] + io[1] ? io[0] + io[1] : 1;   /* OtherOperationCount */
        return tt_poke_copy(b, io, sizeof io) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    case 3: {   /* ProcessVmCounters: VM_COUNTERS / VM_COUNTERS_EX / VM_COUNTERS_EX2 */
        struct VMC_EX2 {
            SIZE_T PeakVirtualSize, VirtualSize;
            ULONG PageFaultCount;
            SIZE_T PeakWorkingSetSize, WorkingSetSize;
            SIZE_T QuotaPeakPagedPoolUsage, QuotaPagedPoolUsage;
            SIZE_T QuotaPeakNonPagedPoolUsage, QuotaNonPagedPoolUsage;
            SIZE_T PagefileUsage, PeakPagefileUsage;
            SIZE_T PrivateUsage;
            SIZE_T PrivateWorkingSetSize;
            alignas(8) ULONGLONG SharedCommitUsage;
        };
        static_assert(sizeof(VMC_EX2) == vmc_ex2_sz, "VM_COUNTERS_EX2");
        if (!b || (len != vmc_sz && len != vmc_ex_sz && len != vmc_ex2_sz)) {
            if (!set_rl(vmc_sz)) return ST_ACCESS_VIOLATION;
            return ST_INFO_LENGTH_MISMATCH;
        }
        DWORD self = (DWORD)tt_self_pid(), pid = self, ppid = 0, status = 0x103;
        if (h != (HANDLE)(LONG_PTR)-1) tt_spawn_query(proc.get(), &pid, &ppid, &status);
        unsigned long long vm_peak = 0, vm_size = 0, vm_hwm = 0, vm_rss = 0, vm_data = 0;
        int fd;
        bool close_fd = false;
        if (pid == self) {
            extern bool tt_vm_away_drain_sync(void);
            tt_vm_away_drain_sync();
            alignas(8) static uint64_t self_status_kept;
            fd = tt_proc_kept_fd(&self_status_kept, "/proc/self/status");
        } else {
            char ppath[48];
            snprintf(ppath, sizeof ppath, "/proc/%u/status", (unsigned)pid);
            do { fd = open(ppath, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
            close_fd = fd >= 0;
        }
        if (fd >= 0) {
            static constexpr std::string_view names[] = { "VmPeak:", "VmSize:", "VmHWM:", "VmRSS:", "VmData:" };
            long long kb[5];
            tt_proc_numbers(fd, names, 5, kb);
            if (close_fd) close(fd);
            auto bytes = [&](int i) { return kb[i] > 0 ? (unsigned long long)kb[i] * 1024 : 0ull; };
            vm_peak = bytes(0); vm_size = bytes(1); vm_hwm = bytes(2); vm_rss = bytes(3); vm_data = bytes(4);
        }
        if (pid == self) {
            uint64_t pool_free = __atomic_load_n(&tt_k32::vm_free_bytes, __ATOMIC_RELAXED);
            if (vm_size > pool_free) vm_size -= pool_free;
            static unsigned long long self_vm_peak = 0;
            unsigned long long cur_peak = __atomic_load_n(&self_vm_peak, __ATOMIC_RELAXED);
            while (vm_size > cur_peak && !__atomic_compare_exchange_n(&self_vm_peak, &cur_peak, vm_size, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
            vm_peak = vm_size > cur_peak ? vm_size : cur_peak;
        }
        VMC_EX2 o = {};
        o.VirtualSize = (SIZE_T)vm_size;
        o.PeakVirtualSize = (SIZE_T)(vm_peak ? vm_peak : vm_size);
        o.WorkingSetSize = (SIZE_T)(vm_rss ? vm_rss : 4096ull);
        o.PeakWorkingSetSize = (SIZE_T)(vm_hwm ? vm_hwm : o.WorkingSetSize);
        o.PagefileUsage = (SIZE_T)(vm_data ? vm_data : o.WorkingSetSize);
        o.PeakPagefileUsage = o.PagefileUsage;
        o.PrivateUsage = o.PagefileUsage;
        o.PrivateWorkingSetSize = o.WorkingSetSize;
        if (!tt_poke_copy(b, &o, len) || !set_rl(len)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    /* the debug port (debugapi.cpp): a Windows debugger attached through the debugger API, never a Linux tracer */
    case 7: {   /* ProcessDebugPort: -1 while debugged */
        if (!exact(sizeof(ULONG_PTR), &rlf)) return rlf ? ST_ACCESS_VIOLATION : ST_INFO_LENGTH_MISMATCH;
        bool dbg, only; tt_dbg_query(h, &dbg, &only);
        ULONG_PTR port = dbg ? ~(ULONG_PTR)0 : 0;
        return tt_poke_copy(b, &port, sizeof port) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    case 30: {   /* ProcessDebugObjectHandle: a handle to the debug object while debugged */
        if (len != sizeof(HANDLE)) {
            if (!set_rl(sizeof(HANDLE))) return ST_ACCESS_VIOLATION;
            return ST_INFO_LENGTH_MISMATCH;
        }
        if (!b) { if (!TT_64) (void)set_rl(0xFFFFFFFCu); return ST_ACCESS_VIOLATION; }
        bool dbg, only; tt_dbg_query(h, &dbg, &only);
        HANDLE null_h = NULL;
        if (TT_64 && !tt_poke_copy(b, &null_h, sizeof null_h)) return ST_ACCESS_VIOLATION;
        if (!dbg) {
            if (!set_rl(sizeof(HANDLE))) return ST_ACCESS_VIOLATION;
            return ST_PORT_NOT_SET;
        }
        if (!TT_64 && probe_guest) {
            NTSTATUS pst = 0;
            if (!tt_probe_write_aligned(buf, sizeof(HANDLE), 4u, &pst)) return (NTSTATUS_)pst;
        }
        if (!tt_poke_copy(b, &null_h, sizeof null_h)) return ST_ACCESS_VIOLATION;
        tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
        if (o) {
            o->u.custom.kind = TT_CK_DBG_OBJ;   /* (no data: the debugger's side is in the debugger) */
            __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
        }
        HANDLE dh = o ? tt_handle_alloc_access(o, 0x001F000Fu) : NULL;
        if (!dh) {
            if (o) { tt_object_release(o); tt_object_release(o); }
            if (ret) { ULONG z = 0; (void)tt_poke_copy(ret, &z, sizeof z); }
            return (NTSTATUS_)0xC000009A; /* STATUS_INSUFFICIENT_RESOURCES */
        }
        bool poked = tt_poke_copy(b, &dh, sizeof dh);
        if (!poked) tt_handle_close_if(dh, o);
        tt_object_release(o);
        if (!poked) return ST_ACCESS_VIOLATION;
        if (ret) { ULONG sz = sizeof(HANDLE); (void)tt_poke_copy(ret, &sz, sizeof sz); }
        return ST_SUCCESS;
    }
    case 31: {   /* ProcessDebugFlags: PROCESS_DEBUG_INHERIT (1) unless created with DEBUG_ONLY_THIS_PROCESS or set to 0 */
        if (!exact(4, &rlf)) return rlf ? ST_ACCESS_VIOLATION : ST_INFO_LENGTH_MISMATCH;
        bool dbg, only; tt_dbg_query(h, &dbg, &only);
        LONG set = self_process(proc.get()) ? __atomic_load_n(&proc_debug_flags, __ATOMIC_RELAXED) : -1;
        ULONG fl = set >= 0 ? (ULONG)set : only ? 0 : 1;
        return tt_poke_copy(b, &fl, sizeof fl) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    case 26: {   /* ProcessWow64Information: the 32-bit PEB of a WOW64 process, else 0 */
        if (!exact(sizeof(ULONG_PTR), &rlf)) return rlf ? ST_ACCESS_VIOLATION : ST_INFO_LENGTH_MISMATCH;
        extern int tt_process_is_32bit(HANDLE h);
        int r = tt_process_is_32bit(h);
        ULONG_PTR peb = 0;
        if (r > 0) {
            if (self_process(proc.get())) {
                peb = (ULONG_PTR)tt_current_peb();
            } else {
                DWORD pid = 0, ppid = 0, status = 0;
                tt_spawn_query(proc.get(), &pid, &ppid, &status);
                extern uint64_t tt_process_peb(DWORD pid);
                extern uint64_t tt_spawn_peb(HANDLE h, DWORD pid);
                uint64_t rp = tt_spawn_peb(h, pid);
                if (!rp) rp = tt_process_peb(pid);
                peb = (ULONG_PTR)rp;
                if (!peb) peb = (ULONG_PTR)0x7FFDE000u;
            }
        }
        return tt_poke_copy(b, &peb, sizeof peb) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    case 24: {   /* ProcessSessionInformation */
        if (!exact(4, &rlf)) return rlf ? ST_ACCESS_VIOLATION : ST_INFO_LENGTH_MISMATCH;
        DWORD pid = (DWORD)tt_self_pid(), ppid, status;
        if (h != (HANDLE)(LONG_PTR)-1) tt_spawn_query(proc.get(), &pid, &ppid, &status);
        ULONG sid = tt_process_session(pid);
        return tt_poke_copy(b, &sid, sizeof sid) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    case 29: { if (!exact(4, &rlf)) return rlf ? ST_ACCESS_VIOLATION : ST_INFO_LENGTH_MISMATCH; ULONG v = self_process(proc.get()) ? proc_break_on_term : 0; return tt_poke_copy(b, &v, sizeof v) ? ST_SUCCESS : ST_ACCESS_VIOLATION; }   /* ProcessBreakOnTermination */
    case 18: case 21: case 22: case 33: {   /* ProcessPriorityClass, ProcessAffinityMask (x64), ProcessPriorityBoost, ProcessIoPriority (process_thread.cpp) */
        extern LONG tt_process_sched_info(bool set, HANDLE h, int cls, void *buf, ULONG len, ULONG *ret);
        return tt_process_sched_info(false, h, cls, buf, len, ret);
    }
    case 12: {   /* ProcessDefaultHardErrorMode: the error mode with SEM_FAILCRITICALERRORS inverted (kernelbase flips it back) */
        if (!exact(4, &rlf)) return rlf ? ST_ACCESS_VIOLATION : ST_INFO_LENGTH_MISMATCH;
        extern UINT tt_error_mode_get(void);
        ULONG v = (self_process(proc.get()) ? tt_error_mode_get() : 0) ^ 1u;
        return tt_poke_copy(b, &v, sizeof v) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    case 14: {   /* ProcessPooledUsageAndLimits: POOLED_USAGE_AND_LIMITS; no pool charged (Titania has no kernel pool), the
                  * commit of the VM counters, no quota limits (Windows' default quota block) */
        SIZE_T v[11] = {};   /* VM_COUNTERS: PagefileUsage [9], PeakPagefileUsage [10] */
        if (NTSTATUS_ st = nt_query_info_process(h, 3, v, sizeof v, nullptr, false)) return st;
        const SIZE_T o[9] = { 0, 0, (SIZE_T)-1, 0, 0, (SIZE_T)-1, v[10], v[9], (SIZE_T)-1 };
        return (tt_poke_copy(b, o, sizeof o) && set_rl(len)) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    case 34: { if (!exact(4, &rlf)) return rlf ? ST_ACCESS_VIOLATION : ST_INFO_LENGTH_MISMATCH; ULONG v = TT_64 ? (0x1u | 0x4u | 0x8u) : (0x1u | 0x8u); return tt_poke_copy(b, &v, sizeof v) ? ST_SUCCESS : ST_ACCESS_VIOLATION; }   /* ProcessExecuteFlags: DISABLE | (x64: DISABLE_THUNK_EMULATION) | PERMANENT */
    case 39: case 77: case 97: {   /* ProcessPagePriority, ProcessPowerThrottlingState, ProcessLeapSecondInformation: this
                                    * process's or another's (tt_process_info_serve); one that does not answer: the defaults */
        ULONG n = cls == 39 ? 4 : cls == 77 ? 12 : 8;
        if (!exact(n, &rlf)) return rlf ? ST_ACCESS_VIOLATION : ST_INFO_LENGTH_MISMATCH;
        if (cls == 97 && !self_process(proc.get())) return ST_INVALID_PARAMETER;   /* (Windows: the calling process only) */
        uint8_t d[24] = {};
        if (cls == 39) d[0] = 5;
        bool reached = true;
        if (self_process(proc.get())) tt_process_info_serve(false, cls, d, ~0u);
        else if (tt_process_info_remote(h, false, cls, d, &reached) || !reached) { memset(d, 0, sizeof d); if (cls == 39) d[0] = 5; }
        ULONG o[3] = { 0, 0, 0 };
        if (cls == 77) { o[0] = 1; memcpy(o + 1, d, 8); } else memcpy(o, d, 4);
        return tt_poke_copy(b, o, n) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    case 20: case 58: {   /* ProcessHandleCount (bug: always 64); ProcessHandleTable: the handle values (Chromium's sandbox closes
                           * some of them in its target before it locks down) */
        if (cls == 20 && ((len != 4 && len != 8) || !b)) {
            if (!set_rl(4u)) return ST_ACCESS_VIOLATION;
            return ST_INFO_LENGTH_MISMATCH;
        }
        DWORD pid = (DWORD)tt_self_pid();
        if (h != (HANDLE)(LONG_PTR)-1) {
            DWORD ppid, st; tt_spawn_query(proc.get(), &pid, &ppid, &st);
            if (cls == 20 && pid != (DWORD)tt_self_pid()) {
                uint64_t n = 1, hstart; DWORD hopen;   /* (review 145 L5: GetProcessHandleCount of a child failed) */
                if (tt_process_scope(pid) == TT_SCOPE_HOST) {}   /* Steam's client: what class 5 says, nobody answers there (bug: waited 5 s) */
                else if (!tt_process_peb(pid) && tt_process_handle_table(pid, &hstart, NULL, &hopen, tt_monotonic_100ns() + 300000000)) {
                    n = hopen;
                } else if (NTSTATUS_ e = tt_vm_status(tt_hbroker_vm((pid_t)pid, TT_VM_HCOUNT, 0, 0, 0, 0, 0, &n, NULL), TT_VM_QUERY)) {
                    if (!tt_proc_stopped((pid_t)pid) || !tt_process_handle_table(pid, &hstart, NULL, &hopen)) return e;   /* (bug: of a stopped process none; its page has the count) */
                    n = hopen;
                }
                ULONG out[2] = { (ULONG)n, (ULONG)n };
                return (tt_poke_copy(b, out, len) && set_rl(4u)) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
            }
        }
        if (cls == 20) {
            ULONG cnt = (ULONG)tt_handle_enum(NULL, 0, false);
            ULONG out[2] = { cnt, cnt };
            return (tt_poke_copy(b, out, len) && set_rl(4u)) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
        }
        const std::vector<ULONG> hs = process_handle_values(pid);   /* (bug: of another process none) */
        if (!b) return ST_ACCESS_VIOLATION;
        /* as many as fit, ReturnLength what was written (Windows 11 26100: success with a 4-byte buffer; Chromium's
         * sandbox sizes its buffer from the handle count for that reason) */
        ULONG cnt = std::min((ULONG)hs.size(), len / 4);
        if (cnt && !tt_poke_copy(b, hs.data(), (size_t)cnt * 4)) return ST_ACCESS_VIOLATION;
        return set_rl(cnt * 4) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    case 36: {   /* ProcessCookie: Win11 10.0.26100 allows self and remote handles with PROCESS_QUERY_INFORMATION */
        if (len != 4 || !b) return ST_INFO_LENGTH_MISMATCH;
        DWORD pid = (DWORD)tt_self_pid(), ppid = 0, status = 0x103;
        if (!tt_rights_any(rights, 0x0400 /* PROCESS_QUERY_INFORMATION */))
            return ST_ACCESS_DENIED;
        if (!self_process(proc.get())) {
            tt_spawn_query(proc.get(), &pid, &ppid, &status);
        }
        if (!set_rl(4u)) return ST_ACCESS_VIOLATION;
        ULONG c = (pid == (DWORD)tt_self_pid()) ? (ULONG)::tt_process_cookie()
                                           : (((pid * 2654435761u) ^ 0x5A3CA5C3u) | 1u);
        return tt_poke_copy(b, &c, sizeof c) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    case 37: {   /* ProcessImageInformation: SECTION_IMAGE_INFORMATION (64B x64, 48B i386) */
        constexpr ULONG sii_sz = TT_64 ? 64u : 48u;
        if (len != sii_sz || !b) {
            if (!set_rl(sii_sz)) return ST_ACCESS_VIOLATION;
            return ST_INFO_LENGTH_MISMATCH;
        }
        extern bool tt_spawn_ended(HANDLE h);
        if (!self_process(proc.get()) && tt_spawn_ended(h)) return (NTSTATUS_)0xC000010A;   /* STATUS_PROCESS_IS_TERMINATING */
        extern bool tt_spawn_process_image_info(const char *unix_path, void *out_sii, size_t out_sz);
        uint8_t sii[64] = {};
        bool ok = false;
        if (self_process(proc.get())) {
            if (tt_main_module && tt_main_module->unix_path)
                ok = tt_spawn_process_image_info(tt_main_module->unix_path, sii, sii_sz);
            if (ok && tt_main_module->entry) memcpy(sii, &tt_main_module->entry, sizeof(void *));   /* where it lies */
        } else {
            extern WCHAR *tt_image_of_handle(HANDLE process, bool native, DWORD *err);
            DWORD err = 0;
            WCHAR *img = tt_image_of_handle(h, false, &err);
            if (!img && err == 31 /* ERROR_GEN_FAILURE: exited */) return (NTSTATUS_)0xC000010A;
            if (img) {
                char *u = tt_w2u(img, -1);
                free(img);
                if (u) {
                    char *ux = tt_win_to_unix(u);
                    free(u);
                    if (ux) {
                        ok = tt_spawn_process_image_info(ux, sii, sii_sz);
                        free(ux);
                    }
                }
            }
        }
        if (!ok) {
            USHORT mach = TT_64 ? 0x8664u : 0x014Cu;
            memcpy(sii + (TT_64 ? 0x30u : 0x20u), &mach, sizeof mach);
        }
        return (tt_poke_copy(b, sii, sii_sz) && set_rl(sii_sz)) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    case 4: {   /* ProcessTimes: KERNEL_USER_TIMES */
        if (!exact(32, &rlf)) return rlf ? ST_ACCESS_VIOLATION : ST_INFO_LENGTH_MISMATCH;
        DWORD pid = (DWORD)tt_self_pid(), ppid = 0, status = 0x103;
        bool is_self = self_process(proc.get());
        if (!is_self) tt_spawn_query(proc.get(), &pid, &ppid, &status);
        uint64_t ut = 0, kt = 0, start_boot = 0, create_ft = 0, exit_ft = 0;
        if (is_self) {
            extern uint64_t tt_proclist_create_time_ft(DWORD pid);
            create_ft = tt_proclist_create_time_ft(pid);
            if (!create_ft) create_ft = (uint64_t)proc_start_ft;
            struct rusage r;
            if (!getrusage(RUSAGE_SELF, &r)) {
                ut = (uint64_t)r.ru_utime.tv_sec * 10000000ull + (uint64_t)r.ru_utime.tv_usec * 10ull;
                kt = (uint64_t)r.ru_stime.tv_sec * 10000000ull + (uint64_t)r.ru_stime.tv_usec * 10ull;
            } else {
                read_proc_stat_times(pid, &ut, &kt, nullptr);
            }
        } else {
            tt::Ref po = tt::handle(h, TT_OBJ_PROCESS);
            extern bool tt_spawn_get_times(tt_object *o, uint64_t *create_ft, uint64_t *exit_ft, uint64_t *kernel_100ns, uint64_t *user_100ns);
            extern void tt_spawn_note_times(const tt_object *o, uint64_t create_ft, uint64_t kernel_100ns, uint64_t user_100ns);
            if (po && tt_spawn_get_times(po.get(), &create_ft, &exit_ft, &kt, &ut)) {
                /* Process exited: persisted create/exit/cpu times populated above. */
            } else if (read_proc_stat_times(pid, &ut, &kt, &start_boot)) {
                extern uint64_t tt_proclist_create_time_ft(DWORD pid);
                create_ft = tt_proclist_create_time_ft(pid);
                if (!create_ft) create_ft = tt_boot_filetime_100ns() + start_boot;
                if (po) tt_spawn_note_times(po.get(), create_ft, kt, ut);
            }
        }
        int64_t q[4] = { (int64_t)create_ft, (int64_t)exit_ft, (int64_t)kt, (int64_t)ut };
        return tt_poke_copy(b, q, sizeof q) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    case 27: case 43: {   /* ProcessImageFileName (NT path) / ProcessImageFileNameWin32 */
        /* of the process the handle names (bug: always our own image, also for a child: EOS Easy Anti-Cheat's
         * bootstrapper reads the game's this way); another Titania process through the process list, a process
         * that is not a Windows one has no image to give */
        DWORD pid = (DWORD)tt_self_pid(), ppid, status;
        if (h != (HANDLE)(LONG_PTR)-1) tt_spawn_query(proc.get(), &pid, &ppid, &status);
        std::u16string p;
        if (self_process(proc.get())) p = tt_main_module && tt_main_module->win_path ? (const char16_t *)tt_main_module->win_path : u"";
        else {
            extern WCHAR *tt_image_of_handle(HANDLE process, bool native, DWORD *err);   /* loader_api.cpp */
            DWORD err = 0;
            WCHAR *img = tt_image_of_handle(h, cls == 27, &err);
            if (!img) return err == 31 /* ERROR_GEN_FAILURE */ ? (NTSTATUS_)0xC0000001 /* STATUS_UNSUCCESSFUL: it has ended */ : ST_ACCESS_DENIED;
            p = (const char16_t *)img; free(img);
        }
        if (cls == 27 && p.size() > 2) p = tt_fp::nt_path(p);   /* the drive's own device (bug: HarddiskVolume1 for every drive) */
        ULONG total = (ULONG)sizeof(UNICODE_STRING) + (ULONG)(p.size() + 1) * 2;
        if (len < total) {
            if (!set_rl(total)) return ST_ACCESS_VIOLATION;
            return ST_INFO_LENGTH_MISMATCH;
        }
        const bool wow_name = !TT_64 && cls == 27;   /* WoW64 has the length already and refuses a null buffer itself (sweep130 x86) */
        if (wow_name && !set_rl(total)) return ST_ACCESS_VIOLATION;
        if (!b) return wow_name ? ST_INVALID_PARAMETER : ST_ACCESS_VIOLATION;
        if (probe_guest) {
            NTSTATUS pst = 0;
            if (!tt_probe_write_range(b, len, &pst)) return (NTSTATUS_)pst;
        }
        if (!set_rl(total)) return ST_ACCESS_VIOLATION;
        WCHAR *s = (WCHAR *)(b + sizeof(UNICODE_STRING));
        UNICODE_STRING u = {};
        u.Length = (USHORT)(p.size() * 2); u.MaximumLength = (USHORT)(p.size() * 2 + 2); u.Buffer = s;
        if (!tt_poke_copy(s, p.c_str(), (p.size() + 1) * 2) || !tt_poke_copy(b, &u, sizeof u)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 61: { if (!need(1, &rlf)) return rlf ? ST_ACCESS_VIOLATION : ST_INFO_LENGTH_MISMATCH; return tt_poke_zero(b, 1) ? ST_SUCCESS : ST_ACCESS_VIOLATION; }   /* ProcessProtectionInformation: PS_PROTECTION, no process is protected */
    case 75: { if (!exact(4, &rlf)) return rlf ? ST_ACCESS_VIOLATION : ST_INFO_LENGTH_MISMATCH; return tt_poke_zero(b, 4) ? ST_SUCCESS : ST_ACCESS_VIOLATION; }   /* ProcessSubsystemInformation: SubsystemInformationTypeWin32 */
    case 47: {   /* ProcessGroupInformation: the processor groups (USHORT) the process has threads in: group 0 */
        if (len & 1) return ST_INVALID_PARAMETER;   /* not a USHORT array (Win11 26100: ReturnLength untouched) */
        if (!need(2, &rlf)) return rlf ? ST_ACCESS_VIOLATION : ST_BUFFER_TOO_SMALL;
        return tt_poke_zero(b, 2) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    case 38: {   /* ProcessCycleTime: PROCESS_CYCLE_TIME_INFORMATION { AccumulatedCycles, CurrentCycleCount (0) } */
        if (!exact(16, &rlf)) return rlf ? ST_ACCESS_VIOLATION : ST_INFO_LENGTH_MISMATCH;
        DWORD pid = (DWORD)tt_self_pid(), ppid, status;
        if (!self_process(proc.get())) tt_spawn_query(proc.get(), &pid, &ppid, &status);
        clockid_t c = CLOCK_PROCESS_CPUTIME_ID;
        /* shortcut: a process that has ended reports 0 cycles (Windows keeps its total), as Linux drops its clock */
        uint64_t v[2] = { pid == (DWORD)tt_self_pid() || !clock_getcpuclockid((pid_t)pid, &c) ? cpu_cycles(c) : 0, 0 };
        return tt_poke_copy(b, v, 16) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    case 23: {   /* ProcessDeviceMap: the drive letters (GetLogicalDrives) and each one's DRIVE_* type; _EX: Flags in */
        if (!exact(len, &rlf)) return rlf ? ST_ACCESS_VIOLATION : ST_INFO_LENGTH_MISMATCH;
        if (len == dm_ex_sz) {
            ULONG f = 0;
            if (!tt_peek_copy(&f, b + dm_sz, 4)) return ST_ACCESS_VIOLATION;
            if (f & ~1u /* PROCESS_LUID_DOSDEVICES_ONLY */) return ST_INVALID_PARAMETER;
        }
        FN(gld, "kernel32", GetLogicalDrives, DWORD (WINAPI *GetLogicalDrives_t)(void));
        FN(gdt, "kernel32", GetDriveTypeW, UINT (WINAPI *GetDriveTypeW_t)(const WCHAR *));
        if (!gld || !gdt) return ST_UNSUCCESSFUL;
        DWORD saved = tt_get_last_error();
        ULONG map = gld();
        uint8_t types[32] = {};
        for (int i = 0; i < 26; i++)
            if (map & (1u << i)) { WCHAR root[4] = { (WCHAR)('A' + i), ':', '\\', 0 }; types[i] = (uint8_t)gdt(root); }
        tt_set_last_error(saved);
        return (tt_poke_copy(b, &map, 4) && tt_poke_copy(b + 4, types, sizeof types)) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    case 60: {   /* ProcessCommandLineInformation: UNICODE_STRING + the text; ours from the PEB (a program may change it, as
                  * Windows reads it there), another Titania process's as it was started (the process list) */
        DWORD pid = (DWORD)tt_self_pid(), ppid, status;
        if (!self_process(proc.get())) tt_spawn_query(proc.get(), &pid, &ppid, &status);
        std::u16string cl;
        if (pid == (DWORD)tt_self_pid()) {
            void *pp_raw = nullptr;
            UNICODE_STRING us = {};
            NTSTATUS pst = 0;
            uint8_t *peb = tt_current_peb();
            if (peb) tt_peek_ptr(peb + PEB_ProcessParameters, &pp_raw);
            const uint8_t *pp = (const uint8_t *)pp_raw;
            const uint8_t *usp = pp ? pp + offsetof(RTL_USER_PROCESS_PARAMETERS, CommandLine) : nullptr;
            if (!usp || !tt_probe_read_range(usp, sizeof us, &pst)) return ST_UNSUCCESSFUL;
            if (!tt_peek_copy(&us, usp, sizeof us)) return ST_UNSUCCESSFUL;
            if (us.Length) {
                if (!tt_probe_read_range(us.Buffer, us.Length, &pst)) return (NTSTATUS_)pst;
                size_t nch = us.Length / 2u;
                if (!tt::try_str_reset_resize(cl, nch)) return ST_NO_MEMORY;
                if (nch && !tt_peek_copy(&cl[0], us.Buffer, nch * 2u)) return ST_ACCESS_VIOLATION;
            }
        } else {
            tt_procinfo pi;
            if (!tt_procinfo_of(pid, pi)) return ST_ACCESS_DENIED;   /* not a Titania process: no PEB to read */
            WCHAR *w = tt_u2w(pi.cmd.c_str(), -1);
            if (!w) return ST_NO_MEMORY;
            cl = (const char16_t *)w; free(w);
        }
        if (cl.size() > 0x7FFE) cl.resize(0x7FFE);   /* (a UNICODE_STRING's limit with trailing NUL) */
        ULONG byte_len = (ULONG)(cl.size() * 2);
        ULONG total = (ULONG)sizeof(UNICODE_STRING) + byte_len + 2;
        if (!set_rl(total)) return ST_ACCESS_VIOLATION;
        if (len < total) return ST_INFO_LENGTH_MISMATCH;
        if (probe_guest) {
            NTSTATUS pst = 0;
            if (!tt_probe_write_range(buf, len, &pst)) return (NTSTATUS_)pst;
        } else if (!b) return ST_ACCESS_VIOLATION;
        WCHAR *t = (WCHAR *)(b + sizeof(UNICODE_STRING));
        WCHAR nul = 0;
        UNICODE_STRING u = {};   /* (the caller's buffer may be unaligned) */
        u.Length = (USHORT)byte_len; u.MaximumLength = (USHORT)(byte_len + 2); u.Buffer = t;
        if ((byte_len && !tt_poke_copy(t, cl.data(), byte_len)) ||
            !tt_poke_copy(t + cl.size(), &nul, 2) ||
            !tt_poke_copy(b, &u, sizeof u))
            return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 49: {   /* ProcessConsoleHostProcess: ULONG_PTR console host PID/flags (0 when no conhost) */
        if (!exact(sizeof(ULONG_PTR), &rlf)) return rlf ? ST_ACCESS_VIOLATION : ST_INFO_LENGTH_MISMATCH;
        ULONG_PTR host = 0;
        return tt_poke_copy(b, &host, sizeof host) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    case 52: {   /* ProcessMitigationPolicy: PROCESS_MITIGATION_POLICY_INFORMATION {Policy, Flags}; the caller names the policy */
        if (len != 8 || !b) {
            if (!set_rl(8u)) return ST_ACCESS_VIOLATION;
            return ST_INFO_LENGTH_MISMATCH;
        }
        int pol = 0;
        if (!tt_peek_copy(&pol, b, 4)) return ST_ACCESS_VIOLATION;
        if (pol == 0 || pol == 17) return ST_NOT_SUPPORTED;   /* DEP / UserPointerAuth (ARM64): Win11 26100 */
        if (!mitigation_policy_ok(pol)) return ST_INVALID_PARAMETER;
        ULONG f = self_process(proc.get()) ? tt_mitigation_flags(pol) : 0;
        return (tt_poke_copy(b + 4, &f, 4) && set_rl(8u)) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    case 64: {   /* ProcessTelemetryIdInformation: 96-byte PROCESS_TELEMETRY_ID_INFORMATION header */
        struct PTI {
            ULONG HeaderSize, ProcessId;
            uint64_t ProcessStartKey, CreateTime, CreateInterruptTime, CreateUnbiasedInterruptTime;
            uint64_t ProcessSequenceNumber, SessionCreateTime;
            ULONG SessionId, BootId, ImageChecksum, ImageTimeDateStamp;
            ULONG UserSidOffset, ImagePathOffset, PackageNameOffset, RelativeAppNameOffset, CommandLineOffset, Pad;
        };
        static_assert(sizeof(PTI) == 96, "PROCESS_TELEMETRY_ID_INFORMATION");
        if (!set_rl(sizeof(PTI))) return ST_ACCESS_VIOLATION;
        if (probe_guest && len) {
            NTSTATUS pst = 0;
            if (!tt_probe_write_range(buf, len, &pst)) return (NTSTATUS_)pst;
        }
        if (len < sizeof(PTI) || !b) {
            if (b && len >= 4) { ULONG hdr = sizeof(PTI); if (!tt_poke_copy(b, &hdr, 4)) return ST_ACCESS_VIOLATION; }
            return ST_INFO_LENGTH_MISMATCH;
        }
        DWORD pid = (DWORD)tt_self_pid(), ppid = 0, status = 0x103;
        bool is_self = self_process(proc.get());
        if (!is_self) tt_spawn_query(proc.get(), &pid, &ppid, &status);
        PTI o = {};
        o.HeaderSize = sizeof(PTI);
        o.ProcessId = tt_win_id(pid);
        o.ProcessStartKey = (1ULL << 48) | (uint64_t)pid;
        if (is_self) {
            uint64_t boot_ft = tt_boot_filetime_100ns();
            o.CreateTime = (uint64_t)proc_start_ft;
            o.CreateInterruptTime = proc_start_intr_100ns;
            o.CreateUnbiasedInterruptTime = proc_start_unb_100ns;
            o.SessionCreateTime = boot_ft <= o.CreateTime ? boot_ft : o.CreateTime;
        } else {
            uint64_t boot_ft = tt_boot_filetime_100ns();
            uint64_t start_boot = 0;
            if (read_proc_stat_times(pid, nullptr, nullptr, &start_boot)) {
                uint64_t susp = tt_suspend_bias_100ns();
                uint64_t start_intr = start_boot + tt_tick_offset_100ns;
                uint64_t start_unb = start_intr >= susp ? start_intr - susp : 0;
                o.CreateTime = boot_ft + start_boot;
                o.CreateInterruptTime = start_intr;
                o.CreateUnbiasedInterruptTime = start_unb;
            }
            o.SessionCreateTime = boot_ft;
        }
        o.ProcessSequenceNumber = (uint64_t)pid;
        o.SessionId = tt_process_session(pid);
        o.BootId = 1;
        if (is_self && tt_main_module && tt_main_module->base) {
            const uint8_t *mb = tt_main_module->base;
            uint32_t lfa = 0, sig = 0, ts = 0, csum = 0;
            if (tt_peek_u32(mb + 0x3C, &lfa) && lfa >= 0x40 && (size_t)lfa + 0x5C <= tt_main_module->size &&
                tt_peek_u32(mb + lfa, &sig) && sig == 0x00004550u) {
                if (tt_peek_u32(mb + lfa + 8, &ts)) o.ImageTimeDateStamp = ts;
                if (tt_peek_u32(mb + lfa + 0x58, &csum)) o.ImageChecksum = csum;
            }
        }
        return tt_poke_copy(b, &o, sizeof o) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    case 88: {   /* ProcessUptimeInformation: 56-byte PROCESS_UPTIME_INFORMATION */
        struct PUI {
            uint64_t QueryInterruptTime, QueryUnbiasedTime, EndInterruptTime;
            uint64_t TimeSinceCreation, Uptime, SuspendedTime;
            ULONG Flags, Pad;
        };
        static_assert(sizeof(PUI) == 56, "PROCESS_UPTIME_INFORMATION");
        ULONG copy_n = len < sizeof(PUI) ? len : (ULONG)sizeof(PUI);
        if (!set_rl(copy_n)) return ST_ACCESS_VIOLATION;
        if (!copy_n) return ST_SUCCESS;
        DWORD pid = (DWORD)tt_self_pid(), ppid = 0, status = 0x103;
        bool is_self = self_process(proc.get());
        if (!is_self) tt_spawn_query(proc.get(), &pid, &ppid, &status);
        tt_clock_sample s = tt_clock_sample_now();
        uint64_t now_intr = s.intr, now_unb = s.unbiased;
        PUI o = {};
        o.QueryInterruptTime = now_intr;
        o.QueryUnbiasedTime = now_unb;
        if (is_self) {
            o.TimeSinceCreation = now_intr >= proc_start_intr_100ns ? now_intr - proc_start_intr_100ns : 0;
            o.Uptime = now_unb >= proc_start_unb_100ns ? now_unb - proc_start_unb_100ns : 0;
        } else {
            uint64_t start_boot = 0;
            if (read_proc_stat_times(pid, nullptr, nullptr, &start_boot)) {
                uint64_t susp = s.bias_100ns;
                uint64_t start_intr = start_boot + tt_tick_offset_100ns;
                uint64_t start_unb = start_intr >= susp ? start_intr - susp : 0;
                o.TimeSinceCreation = now_intr >= start_intr ? now_intr - start_intr : 0;
                o.Uptime = now_unb >= start_unb ? now_unb - start_unb : 0;
            }
        }
        if (o.Uptime > o.TimeSinceCreation) o.Uptime = o.TimeSinceCreation;
        o.SuspendedTime = o.TimeSinceCreation - o.Uptime;
        if (status != 0x103 /* STATUS_PENDING */) {
            o.EndInterruptTime = now_intr;
            o.Flags = 1u << 9;   /* Terminated */
        }
        return tt_poke_copy(b, &o, copy_n) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    }
    default: if (!set_rl(0u)) return ST_ACCESS_VIOLATION; return ST_INVALID_INFO_CLASS;
    }
}
static __attribute__((noinline, cold)) void trace_query_info_process(NTSTATUS_ st, const void *ra, HANDLE h, int cls, const void *buf, ULONG len, ULONG *, bool)
{
    if (tt_debug < 2 && !(tt_debug && st != 0)) return;
    const void *caller = tt_sud_unwrap_caller(ra);
    if (st < 0 && !tt_code_is_titania(caller) && !(st == ST_INFO_LENGTH_MISMATCH && len == 0)) {
        char d[32];
        snprintf(d, sizeof d, "cls=%d len=%u", cls, (unsigned)len);
        tt_diag_note_fail_slow("procinfo", d, (uint32_t)st, caller);
    }
    if (st == 0) {
        if (tt_code_is_titania(caller)) return;
        extern bool tt_trace_budget_of(unsigned *n, const char *what, unsigned first);
        static unsigned ok_n;
        if (!tt_trace_budget_of(&ok_n, "NtQueryInformationProcess", 500)) return;
    } else {
        extern bool tt_trace_budget(unsigned *n, const char *what);
        static unsigned fail_n[64];
        if (!tt_trace_budget(&fail_n[(unsigned)st % 64], "NtQueryInformationProcess failures")) return;
    }
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(caller, c, sizeof c);
    if (st == 0 && buf && (cls == 27 || cls == 43) && len >= sizeof(UNICODE_STRING)) {
        std::string path = trace_unicode_str(buf, len);
        if (!path.empty()) {
            TT_TRACE("NtQueryInformationProcess(h=%p, cls=%d, len=%u) -> 0 path=\"%s\" from %s\n", h, cls, (unsigned)len, path.c_str(), c);
            return;
        }
    }
    if (st == 0 && buf && len >= 4) {
        uint64_t v = 0;
        size_t n = len >= 8 ? 8 : 4;
        NTSTATUS pst = 0;
        if (tt_probe_read_range(buf, n, &pst)) {
            memcpy(&v, buf, n);
            TT_TRACE("NtQueryInformationProcess(h=%p, cls=%d, len=%u) -> 0 val=%#llx from %s\n", h, cls, (unsigned)len, (unsigned long long)v, c);
            return;
        }
    }
    TT_TRACE("NtQueryInformationProcess(h=%p, cls=%d, len=%u) -> %#x from %s\n", h, cls, (unsigned)len, (unsigned)st, c);
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtQueryInformationProcess(HANDLE h, int cls, void *buf, ULONG len, ULONG *ret)
{
    return TT_TRACED(nt_query_info_process, trace_query_info_process, h, cls, buf, len, ret, true);
}
/* NtSetInformationProcess: what Titania can do for real, an NT status for the rest (bug: every class reported success).
 * Process settings kept here (break on termination, memory priority, power throttling, leap seconds) read back through
 * NtQueryInformationProcess and GetProcessInformation. */
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_set_info_process(HANDLE h, int cls, void *buf, ULONG len, bool probe_guest = true)
{
    tt::Ref proc;   /* once h is checked: what the rights belong to (empty: the pseudo handle) */
    /* Win11 10.0.26100 PsProcessInfoClass set table (cls 0..120).
     * 0=INV, 1=IMPL, 2=LEN_BIG, 3=LEN4_HND, 4=LEN4_INV, 5=LEN4_PRIV, 6=LEN1, 7=NOTIMPL_HND,
     * 8=PRIV, 9=LEN0_OK, 10=ACC, 11=NOTSUP, 12=LEN4_ACC, 13=CLS32, 14=ANY_HND(70),
     * 15=HND_48(42), 16=CLS15, 17=CLS67, 18=OK_ALL(53x86), 19=SPECIAL. */
#if TT_64
    static const uint8_t sip_tbl[121] = {
        /*   0 */  0,  2,  0,  0,  0,  1,  3,  0,  2,  1,  7,  7,  1,  7,  0, 16,
        /*  16 */  8,  6,  1,  5,  0,  1,  1,  2,  5,  6,  0,  0,  0,  1,  0,  1,
        /*  32 */ 13,  1,  1,  4,  0,  0,  0,  1,  1,  1, 15,  0,  0,  4,  3,  0,
        /*  48 */  3,  2,  0,  0,  1,  4,  3,  0, 19,  2,  0,  3,  0,  0,  2,  2,
        /*  64 */  0,  2,  9, 17,  8,  0, 14,  3, 19,  0,  6,  0,  0,  1,  0,  0,
        /*  80 */ 10,  0,  2, 11,  0,  2,  0, 19,  0,  0, 19,  5,  0,  0,  0,  2,
        /*  96 */ 12,  1,  4,  4,  2,  2,  2,  0,  0,  2,  3,  2,  4,  0,  0,  0,
        /* 112 */  2,  9,  0,  0,  0,  0,  0,  0,  0,
    };
#else
    static const uint8_t sip_tbl[121] = {
        /*   0 */  0,  2,  0,  0,  0,  1,  3,  0,  5,  1,  7,  7,  1,  7,  0, 16,
        /*  16 */  8, 19,  1,  5,  0,  1,  1,  2,  5,  6,  0,  0,  0,  1,  0,  1,
        /*  32 */ 13,  1,  1, 19,  0,  0,  0,  1,  1,  1, 15,  0,  0,  4,  3,  0,
        /*  48 */  3,  4,  0,  0,  1, 18,  3,  0,  0,  0,  0,  3,  0,  0,  2,  2,
        /*  64 */  0,  0,  9, 17,  0,  0, 14,  3,  0,  0,  0,  0,  0,  1,  0,  0,
        /*  80 */  0,  0,  2,  0,  0,  2,  0,  0,  0,  0,  0,  0,  0,  0,  0,  3,
        /*  96 */  0,  1,  0,  0,  0,  0,  0,  0,  0,  0,  0,  2,  4,  0,  0,  0,
        /* 112 */  3,  0,  0,  0,  0,  0,  0,  0,  0,
    };
#endif
    const NTSTATUS_ ST_PRIVILEGE_NOT_HELD = (NTSTATUS_)0xC0000061;
    uint8_t sk = (cls >= 0 && cls <= 120) ? sip_tbl[cls] : 0;
    if (sk != 1) {
        auto probe_in = [&](ULONG n) -> NTSTATUS_ {
            if (!n) return ST_SUCCESS;
            if (probe_guest) { NTSTATUS pst = 0; if (!tt_probe_read_range(buf, n, &pst)) return (NTSTATUS_)pst; }
            else if (!buf) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        };
        auto check_h = [&]() -> NTSTATUS_ {
            DWORD rights;
            if (NTSTATUS_ st = tt_nt_ref_rights(h, TT_OBJ_PROCESS, proc, &rights)) return st;
            if (!tt_rights_any(rights, 0x0200)) return ST_ACCESS_DENIED;
            return ST_SUCCESS;
        };
        switch (sk) {
        case 0: return ST_INVALID_INFO_CLASS;
        case 2: return ST_INFO_LENGTH_MISMATCH;
        case 3: if (len != 4u) return ST_INFO_LENGTH_MISMATCH; if (NTSTATUS_ s = probe_in(4)) return s; if (NTSTATUS_ s = check_h()) return s; return ST_NOT_SUPPORTED;
        case 4: if (len != 4u) return ST_INFO_LENGTH_MISMATCH; if (NTSTATUS_ s = probe_in(4)) return s; return ST_INVALID_PARAMETER;
        case 5: if (len != 4u) return ST_INFO_LENGTH_MISMATCH; if (NTSTATUS_ s = probe_in(4)) return s; return ST_PRIVILEGE_NOT_HELD;
        case 6: if (len != 1u) return ST_INFO_LENGTH_MISMATCH; if (NTSTATUS_ s = probe_in(1)) return s; if (NTSTATUS_ s = check_h()) return s; return ST_NOT_SUPPORTED;
        case 7: if (NTSTATUS_ s = check_h()) return s; return ST_NOT_IMPLEMENTED;
        case 8: return ST_PRIVILEGE_NOT_HELD;
        case 9: return len == 0 ? ST_SUCCESS : ST_INFO_LENGTH_MISMATCH;
        case 10: return ST_ACCESS_DENIED;
        case 11: return ST_NOT_SUPPORTED;
        case 12: if (len != 4u) return ST_INFO_LENGTH_MISMATCH; if (NTSTATUS_ s = probe_in(4)) return s; return ST_ACCESS_DENIED;
        case 13: if (len != 0 && len != 4u) return ST_INFO_LENGTH_MISMATCH; if (NTSTATUS_ s = check_h()) return s; return ST_SUCCESS;
        case 14: if (NTSTATUS_ s = check_h()) return s; return ST_SUCCESS;
        case 15: if (NTSTATUS_ s = check_h()) return s; return (NTSTATUS_)0xC0000048;
        case 16:
            if (NTSTATUS_ s = check_h()) return s;
            if (len) return (NTSTATUS_)0xC0000048;
            if (self_process(proc.get())) __atomic_store_n(&proc_ws_watch_enabled, 1u, __ATOMIC_RELEASE);
            return ST_SUCCESS;
        case 17: return len ? ST_INFO_LENGTH_MISMATCH : ST_ACCESS_DENIED;
        case 18: return ST_SUCCESS;
        case 19:
            switch (cls) {
            case 17: return len == 0 ? ST_INVALID_PARAMETER : len == 1 ? ST_SUCCESS : ST_INFO_LENGTH_MISMATCH;
            case 35: return len < 4u ? ST_ACCESS_VIOLATION : ST_NO_MEMORY;
            case 56: return len < 4u ? ST_ACCESS_VIOLATION : ST_INVALID_PARAMETER;
            case 72: if (len == 1u) return probe_in(1); if (NTSTATUS_ s = check_h()) return s; return ST_OBJECT_TYPE_MISMATCH;
            case 87: return len ? ST_ACCESS_DENIED : ST_INFO_LENGTH_MISMATCH;
            case 90: if (len == 1u) return probe_in(1); return (NTSTATUS_)0xC0430005;
            default: return ST_INVALID_INFO_CLASS;
            }
        }
    }
    switch (cls) {
    case 5: if (len != 4) return ST_INFO_LENGTH_MISMATCH; if (!buf) return ST_ACCESS_VIOLATION; break;
    case 9: if (len != 2u * sizeof(HANDLE)) return ST_INFO_LENGTH_MISMATCH; if (!buf) return ST_ACCESS_VIOLATION; break;
    case 18: if (len != 2) return ST_INFO_LENGTH_MISMATCH; if (!buf) return ST_ACCESS_VIOLATION; break;
    case 21:
        if (!TT_64 && !buf && len == 0) return ST_ACCESS_VIOLATION;
        if (len != sizeof(ULONG_PTR)) return ST_INFO_LENGTH_MISMATCH;
        if (!buf) return ST_ACCESS_VIOLATION;
        break;
    case 22: case 33: if (len != 4) return ST_INFO_LENGTH_MISMATCH; if (!buf) return ST_ACCESS_VIOLATION; break;
    case 12: case 29: case 31: case 34: case 39: if (!buf || len != 4) return ST_INFO_LENGTH_MISMATCH; break;
    case 40:   /* a bare pointer or the structure and no other length; WoW64: any length from 4 on */
        if (TT_64 && len && ((uintptr_t)buf & 7u)) return (NTSTATUS_)0x80000002u; /* STATUS_DATATYPE_MISALIGNMENT */
        if (TT_64 ? (len != 8 && len != 16) : len < 4) return ST_INFO_LENGTH_MISMATCH;
        if (!buf) return ST_ACCESS_VIOLATION;
        break;
    case 41:
        if (!TT_64 && !buf && len == 0) return ST_ACCESS_VIOLATION;
        if (TT_64 && h != (HANDLE)(LONG_PTR)-1 && len >= 4) return ST_INVALID_PARAMETER;
        if (!buf || (len != 3u * sizeof(SIZE_T) && len != 16u + 3u * sizeof(SIZE_T))) return ST_INFO_LENGTH_MISMATCH;
        break;
    case 52: case 97: if (!buf || len != 8) return ST_INFO_LENGTH_MISMATCH; break;
    case 77: if (!buf || len != 12) return ST_INFO_LENGTH_MISMATCH; break;
    default: return ST_INVALID_INFO_CLASS;
    }
    uint8_t snap[40] = {};
    size_t snap_n = (cls == 40 && !TT_64) ? sizeof(void *) : (size_t)len;
    if (probe_guest) {
        NTSTATUS pst = 0;
        /* Probe non-NULL user buffers (NULL returns ST_INFO_LENGTH_MISMATCH per existing tests/threads.c assertions for cls 12/31/39/52). */
        if (buf && len && !tt_probe_read_range(buf, len, &pst)) return (NTSTATUS_)pst;
        if (buf && snap_n) {
            tt_peek_fault_vm = 0;
            if (!tt_peek_copy(snap, buf, snap_n))
                return tt_peek_fault_vm == 1 ? (NTSTATUS_)0x80000001 : ST_ACCESS_VIOLATION;
        }
    } else if (buf && snap_n) {
        memcpy(snap, buf, snap_n);
    }
    /* Win11 checks privilege / value / self-only before handle resolution on cls 5, 21(x86), 29, 34, 39 */
    if (cls == 5) { LONG bp = 0; memcpy(&bp, snap, 4); if (bp <= 0 || bp > 31) return ST_INVALID_PARAMETER; }
    if (cls == 29 && !tt_privilege_enabled(20 /* SeDebugPrivilege */)) return ST_PRIVILEGE_NOT_HELD;
    if (cls == 34 && (TT_64 || h != (HANDLE)(LONG_PTR)-1)) return ST_INVALID_PARAMETER;
    if (cls == 39) { ULONG pv = 0; memcpy(&pv, snap, 4); if (pv == 0 || pv > 5) return ST_INVALID_PARAMETER; }
    if (!TT_64 && cls == 21) {
        ULONG_PTR m = 0; memcpy(&m, snap, sizeof m);
        ULONG_PTR sysm = tt_ncpus() < 32 ? (((ULONG_PTR)1 << tt_ncpus()) - 1) : ~(ULONG_PTR)0;
        if ((!m || (m & ~sysm)) && !self_process(h)) return ST_INVALID_PARAMETER;
    }
    {
        DWORD rights;
        if (NTSTATUS_ st = tt_nt_ref_rights(h, TT_OBJ_PROCESS, proc, &rights)) return st;
        if (!tt_rights_any(rights, 0x0200 /* PROCESS_SET_INFORMATION */)) return ST_ACCESS_DENIED;
    }
    extern LONG tt_process_sched_info(bool set, HANDLE h, int cls, void *buf, ULONG len, ULONG *ret);
    auto ulong_in = [&](ULONG &v) { if (len != 4) return false; memcpy(&v, snap, 4); return true; };
    /* a hint (39, 77, 97; checked) kept where the process reads it, this one's or another's (tt_process_info_serve); one
     * that does not answer still gets STATUS_SUCCESS: Windows takes another process's hint, and there is nothing to keep */
    auto set_hint = [&](HANDLE p, int c, const void *val, size_t n) -> NTSTATUS_ {
        uint8_t d[24] = {}; memcpy(d, val, n);
        if (self_process(proc.get())) return tt_process_info_serve(true, c, d, ~0u);
        bool reached; NTSTATUS_ st = tt_process_info_remote(p, true, c, d, &reached);
        return reached ? st : ST_SUCCESS;
    };
    ULONG v;
    switch (cls) {
    case 5: {   /* ProcessBasePriority: 1..31; realtime band (>= 16) requires SeIncreaseBasePriorityPrivilege */
        LONG bp = 0; memcpy(&bp, snap, 4);
        if (bp >= 16 && !tt_privilege_enabled(14 /* SeIncreaseBasePriorityPrivilege */)) return ST_PRIVILEGE_NOT_HELD;
        return set_hint(h, 5, &bp, 4);   /* (bug: another process's was dropped) */
    }
    case 9: {   /* ProcessAccessToken: PROCESS_ACCESS_TOKEN { HANDLE Token; HANDLE Thread; } */
        HANDLE tok = NULL; memcpy(&tok, snap, sizeof tok);
        extern NTSTATUS tt_sec_set_process_token(HANDLE proc_h, HANDLE tok_h);
        return (NTSTATUS_)tt_sec_set_process_token(h, tok);
    }
    case 18: case 21: case 22: case 33:   /* priority class, affinity, priority boost, I/O priority (process_thread.cpp) */
        return tt_process_sched_info(true, h, cls, snap, len, NULL);
    case 12: {   /* ProcessDefaultHardErrorMode: the process's error mode (SetErrorMode), SEM_FAILCRITICALERRORS inverted as
                  * on Windows (kernelbase flips bit 0 between the Win32 mode and the NT value) */
        if (!buf || !ulong_in(v)) return ST_INFO_LENGTH_MISMATCH;
        if (!self_process(proc.get())) return ST_ACCESS_DENIED;
        extern UINT tt_error_mode_set(UINT m);
        tt_error_mode_set(v ^ 1u);
        return ST_SUCCESS;
    }
    case 29:   /* ProcessBreakOnTermination: needs SeDebugPrivilege; the flag is kept (and reads back), but ending a
                * critical process does not take the system down here */
        if (!buf) return ST_INFO_LENGTH_MISMATCH;
        if (!ulong_in(v)) return ST_INFO_LENGTH_MISMATCH;
        if (!tt_privilege_enabled(20 /* SeDebugPrivilege */)) return ST_PRIVILEGE_NOT_HELD;
        if (!self_process(proc.get())) return ST_ACCESS_DENIED;
        proc_break_on_term = v != 0;
        return ST_SUCCESS;
    case 34:   /* ProcessExecuteFlags: a 64-bit process has none to set; a 32-bit one's DEP is permanently on
                * (MEM_EXECUTE_OPTION_PERMANENT), as under the AlwaysOn policy */
        if (TT_64) return ST_INVALID_PARAMETER;
        if (len != 4 || !buf) return ST_INFO_LENGTH_MISMATCH;
        if (!self_process(proc.get())) return ST_INVALID_PARAMETER;
        return ST_ACCESS_DENIED;
    case 39:   /* ProcessPagePriority (SetProcessInformation's ProcessMemoryPriority): MEMORY_PRIORITY_VERY_LOW (1) to
                * _NORMAL (5), kept as a hint (Linux has no page priority) */
        if (!buf || !ulong_in(v)) return ST_INFO_LENGTH_MISMATCH;
        return set_hint(h, cls, &v, 4);
    case 40: {   /* ProcessInstrumentationCallback: a bare callback pointer or PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION
                  * {Version, Reserved, Callback} (Version and Reserved not checked); NULL takes it away.
                  * Called on every return to user mode (instrcb.cpp). Another process needs SeDebugPrivilege, as on
                  * Windows; the callback is set in it through its handle broker (an address there). WoW64 takes the
                  * first DWORD as the callback and ignores the rest (Windows 11 26100, q1440.cb32.*); one for another
                  * process is not recorded there and stays STATUS_NOT_SUPPORTED (docs/IMPORT_GAPS.md). */
        void *cb; memcpy(&cb, snap + (TT_64 && len == 2 * sizeof(ULONG) + sizeof(void *) ? 2 * sizeof(ULONG) : 0), sizeof cb);
        if (!TT_64 && cb && !self_process(proc.get())) return ST_NOT_SUPPORTED;
        if (!self_process(proc.get()) && !tt_privilege_enabled(20 /* SeDebugPrivilege */)) return ST_PRIVILEGE_NOT_HELD;
        extern LONG tt_instr_set(void *cb);
        if (self_process(proc.get())) return tt_instr_set(cb);
        uint8_t d[24] = {}; uint64_t v = (uint64_t)(uintptr_t)cb; memcpy(d, &v, 8);
        bool reached; NTSTATUS_ st = tt_process_info_remote(h, true, cls, d, &reached);
        return reached ? st : TT_64 ? ST_NOT_SUPPORTED : ST_SUCCESS;   /* not a Titania process (or one that does not answer) */
    }
    case 41: {   /* ProcessThreadStackAllocation: reserve a stack region and write StackBase back */
        struct PSAI { SIZE_T ReserveSize; SIZE_T ZeroBits; void *StackBase; };
        struct PSAI_EX { ULONG PreferredNode, Reserved0, Reserved1, Reserved2; PSAI AllocInfo; };
        static_assert(sizeof(PSAI) == (TT_64 ? 24 : 12), "PROCESS_STACK_ALLOCATION_INFORMATION");
        static_assert(sizeof(PSAI_EX) == (TT_64 ? 40 : 28), "PROCESS_STACK_ALLOCATION_INFORMATION_EX");
        if (!buf || (len != sizeof(PSAI) && len != sizeof(PSAI_EX))) return ST_INFO_LENGTH_MISMATCH;
        if (probe_guest) {
            NTSTATUS pst = 0;
            if (!tt_probe_write_range(buf, len, &pst)) return (NTSTATUS_)pst;
        }
        size_t off = len == sizeof(PSAI_EX) ? offsetof(PSAI_EX, AllocInfo) : 0;
        PSAI ai = {};
        memcpy(&ai, snap + off, sizeof ai);
        void *base = nullptr;
        SIZE_T rsz = ai.ReserveSize;
        NTSTATUS st = tt_nt_allocate_virtual_memory_internal(h, &base, ai.ZeroBits, &rsz, 0x2000 /* MEM_RESERVE */, 0x04 /* PAGE_READWRITE */);
        if (st) return (NTSTATUS_)st;
        ai.StackBase = base;
        if (probe_guest) {
            tt_peek_fault_vm = 0;
            if (!tt_poke_copy((uint8_t *)buf + off, &ai, sizeof ai)) {
                NTSTATUS_ fst = tt_peek_fault_vm == 1 ? (NTSTATUS_)0x80000001 : ST_ACCESS_VIOLATION;
                SIZE_T fsz = 0;
                void *fbase = base;
                tt_nt_free_virtual_memory_internal(h, &fbase, &fsz, 0x8000 /* MEM_RELEASE */);
                return fst;
            }
        } else {
            memcpy((uint8_t *)buf + off, &ai, sizeof ai);
        }
        return ST_SUCCESS;
    }
    case 31:   /* ProcessDebugFlags: PROCESS_DEBUG_INHERIT (1) or 0 (NoDebugInherit), read back by the query */
        if (!buf || !ulong_in(v)) return ST_INFO_LENGTH_MISMATCH;
        if (v > 1) return ST_INVALID_PARAMETER;
        if (!self_process(proc.get())) return ST_ACCESS_DENIED;
        __atomic_store_n(&proc_debug_flags, (LONG)v, __ATOMIC_RELAXED);
        return ST_SUCCESS;
    case 52: {   /* ProcessMitigationPolicy: PROCESS_MITIGATION_POLICY_INFORMATION {Policy, Flags}; flags only add up */
        if (!buf || len != 8) return ST_INFO_LENGTH_MISMATCH;
        int pol; ULONG f; memcpy(&pol, snap, 4); memcpy(&f, snap + 4, 4);
        if (pol == 17 || pol == 18) return ST_NOT_SUPPORTED;   /* ProcessUserPointerAuthPolicy: ARM64-only; SEHOP: recorded, own-tests threads.c:1232 */
        if (!mitigation_policy_ok(pol)) return ST_INVALID_PARAMETER;
        if (!self_process(proc.get())) return ST_ACCESS_DENIED;
        if (NTSTATUS_ s = mitigation_value(pol, f)) return s;
        pthread_mutex_lock(&proc_mitigation_lock);
        if ((f == 1 || f == 3) && (pol == 9 || pol == 13 || pol == 16)) { f = 1; proc_mitigation[pol] &= ~2u; }   /* on: the audit bit goes (sweep434 order.*) */
        bool clears = (proc_mitigation[pol] & ~f) != 0;
        if (f == 3 && pol == 4) f = 1;   /* the same; an audit bit that is set already stays (not recorded) */
        if (!clears) proc_mitigation[pol] |= f;
        pthread_mutex_unlock(&proc_mitigation_lock);
        return clears ? ST_ACCESS_DENIED : ST_SUCCESS;
    }
    case 77: {   /* ProcessPowerThrottlingState: PROCESS_POWER_THROTTLING_STATE v1; EXECUTION_SPEED (1) and
                  * IGNORE_TIMER_RESOLUTION (4) are scheduling hints, kept and reported */
        if (!buf || len != 12) return ST_INFO_LENGTH_MISMATCH;
        ULONG st[3]; memcpy(st, snap, 12);
        if (st[0] != 1 || (st[1] & ~5u) || (st[2] & ~st[1])) return ST_INVALID_PARAMETER;
        return set_hint(h, cls, st + 1, 8);
    }
    case 97: {   /* ProcessLeapSecondInformation: PROCESS_LEAP_SECOND_INFO {Flags, Reserved}; Flags: SIXTY_SECOND (1) */
        if (!buf || len != 8) return ST_INFO_LENGTH_MISMATCH;
        ULONG ls[2]; memcpy(ls, snap, 8);
        if ((ls[0] & ~1u) || ls[1] || !self_process(proc.get())) return ST_INVALID_PARAMETER;   /* (Windows: the calling process only) */
        return set_hint(h, cls, &ls[0], 4);
    }
    default:
        return ST_INVALID_INFO_CLASS;
    }
}
static __attribute__((noinline, cold)) void trace_set_info_process(NTSTATUS_ st, const void *ra, HANDLE h, int cls, const void *buf, ULONG len, bool)
{
    if (tt_debug < 2 && !(tt_debug && st != 0)) return;
    const void *caller = tt_sud_unwrap_caller(ra);
    if (st == 0) {
        if (tt_code_is_titania(caller)) return;
        static int ok_n;
        if (__atomic_load_n(&ok_n, __ATOMIC_RELAXED) >= 500 || __atomic_fetch_add(&ok_n, 1, __ATOMIC_RELAXED) >= 500) return;
    } else {
        static unsigned fail_n[64];
        extern bool tt_trace_budget(unsigned *n, const char *what);
        if (!tt_trace_budget(&fail_n[(unsigned)st % 64u], "NtSetInformationProcess failures")) return;
    }
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(caller, c, sizeof c);
    if (st == 0 && buf && len >= 4) {
        NTSTATUS pst = 0;
        if (cls == 40 && len >= 2 * sizeof(ULONG) + sizeof(void *)) {
            void *cb = NULL;
            const void *cbp = (const uint8_t *)buf + 2 * sizeof(ULONG);
            if (tt_probe_read_range(cbp, sizeof cb, &pst) && tt_peek_copy(&cb, cbp, sizeof cb)) {
                TT_TRACE("NtSetInformationProcess(h=%p, cls=%d, len=%u, cb=%p) -> 0 from %s\n", h, cls, (unsigned)len, cb, c);
                return;
            }
        }
        uint64_t v = 0;
        size_t n = len >= 8 ? 8 : 4;
        if (tt_probe_read_range(buf, n, &pst) && tt_peek_copy(&v, buf, n)) {
            TT_TRACE("NtSetInformationProcess(h=%p, cls=%d, len=%u, val=%#llx) -> 0 from %s\n", h, cls, (unsigned)len, (unsigned long long)v, c);
            return;
        }
    }
    TT_TRACE("NtSetInformationProcess(h=%p, cls=%d, len=%u) -> %#x from %s\n", h, cls, (unsigned)len, (unsigned)st, c);
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtSetInformationProcess(HANDLE h, int cls, void *buf, ULONG len)
{
    return TT_TRACED(nt_set_info_process, trace_set_info_process, h, cls, buf, len, true);
}
#if !TT_64
/* ThreadDescriptorTableEntry (32-bit only; kernel32's GetThreadSelectorEntry): THREAD_DESCRIPTOR_INFORMATION in, its
 * LDT_ENTRY filled. The null selector, the flat code/data segments and the TEB's FS segment (0x3B / WOW64's 0x53);
 * anything else, LDT selectors included (a Titania process has none), is STATUS_UNSUCCESSFUL (Win11 WOW64). */
static NTSTATUS_ query_thread_selector(HANDLE h, void *buf, ULONG *ret, bool probe_guest)
{
    /* Probe non-NULL user buffers before handle lookup; Win11 does not fault on NULL before ObReferenceObjectByHandle. */
    if (probe_guest && buf) { NTSTATUS pst = 0; if (!tt_probe_write_range(buf, 12, &pst)) return (NTSTATUS_)pst; }
    tt::Ref href;
    uint8_t *teb = nullptr;
    if (h == (HANDLE)(LONG_PTR)-2) {
        teb = tt_teb();
    } else {
        DWORD rights;
        if (NTSTATUS_ st = tt_nt_ref_rights(h, TT_OBJ_THREAD, href, &rights)) return st;
        if (!tt_rights_any(rights, 0x0840u)) return ST_ACCESS_DENIED;
        if (href->u.thread.t) teb = href->u.thread.t->teb;
    }
    if (!buf) return ST_ACCESS_VIOLATION;
    ULONG sel = 0;
    if (probe_guest) {
        if (!tt_peek_copy(&sel, buf, sizeof sel)) return ST_ACCESS_VIOLATION;
    } else {
        memcpy(&sel, buf, sizeof sel);
    }
    if (sel & 4u) return ST_UNSUCCESSFUL;   /* LDT selector: Titania has no LDT */
    sel &= ~3u;
    uint8_t e[8] = {};   /* LDT_ENTRY: LimitLow, BaseLow, BaseMid, Flags1, Flags2, BaseHi */
    if (sel == 0x38u || sel == 0x50u) {
        if (!teb) return ST_UNSUCCESSFUL;
        uintptr_t b = (uintptr_t)teb;
        e[0] = 0xFF; e[1] = 0x0F; e[2] = (uint8_t)b; e[3] = (uint8_t)(b >> 8); e[4] = (uint8_t)(b >> 16);
        e[5] = 0xF3; e[6] = 0x40; e[7] = (uint8_t)(b >> 24);
    } else if (sel >= 0x18u && sel <= 0x30u) {   /* flat 4 GB: data 0x2B, the others code (0x23) */
        e[0] = e[1] = 0xFF;
        e[5] = sel == 0x28u ? 0xF3 : 0xFB;
        e[6] = 0xCF;
    } else if (sel) {
        return ST_UNSUCCESSFUL;
    }
    if (probe_guest) {
        if (!tt_poke_copy((uint8_t *)buf + 4, e, sizeof e)) return ST_ACCESS_VIOLATION;
        if (ret) { ULONG rl = sizeof e; if (!tt_poke_copy(ret, &rl, sizeof rl)) return ST_ACCESS_VIOLATION; }
    } else {
        memcpy((uint8_t *)buf + 4, e, sizeof e);
        if (ret) { ULONG rl = sizeof e; memcpy(ret, &rl, sizeof rl); }
    }
    return ST_SUCCESS;
}
#else
/* Populate the 32-bit child's TEB64 WOW64 CPU area (teb64 + 0x1900, within the already-mapped
 * 0x2000-byte WOW_TEB64_SIZE companion block) so 64-bit callers reading TEB64.TlsSlots[1]
 * (WOW64_TLS_CPURESERVED) and passing it to RtlWow64GetCpuAreaInfo see the real WOW64_CONTEXT. */
void tt_ntdll_sync_remote_wow64_cpu_area(tt_object *ro, void *teb32_hint)
{
    if (!ro) return;
    tt_object *p = ro->u.thread.proc;
    bool is_wow = ro->u.thread.byid ? (ro->u.thread.machine == 0x14Cu)
                                    : (p && __atomic_load_n(&p->u.process.wow64, __ATOMIC_ACQUIRE) == 2);
    if (!is_wow || !p || p->u.process.pid <= 0) return;
    void *teb32 = teb32_hint ? teb32_hint : tt_rthread_teb(ro);
    if (!teb32 || (uintptr_t)teb32 < 0x2000u) return;
    uintptr_t teb64 = (uintptr_t)teb32 - 0x2000u;
    if ((teb64 & 0xfffu) != 0) return;
    int32_t wow_off = 0;
    struct iovec lv = { &wow_off, sizeof wow_off };
    struct iovec rv = { (void *)(teb64 + 0x180Cu /* TEB64.WowTebOffset */), sizeof wow_off };
    if (process_vm_readv(p->u.process.pid, &lv, 1, &rv, 1, 0) != (ssize_t)sizeof wow_off || wow_off != 0x2000)
        return;
    struct alignas(8) {
        USHORT Flags, Machine;
        uint8_t Context[0x2CC];
        uint64_t ContextEx;
    } area = {};
    static_assert(sizeof(area) == 0x2D8, "WOW64 CPU area layout");
    area.Machine = 0x014Cu;   /* IMAGE_FILE_MACHINE_I386 */
    DWORD all_flags = 0x0001003Fu;   /* WOW64_CONTEXT_ALL */
    memcpy(area.Context, &all_flags, sizeof all_flags);
    DWORD saved = tt_get_last_error();
    BOOL got = tt_rthread_context_machine(ro, area.Context, sizeof area.Context, 0x14Cu, false);
    tt_set_last_error(saved);
    if (!got) return;
    memcpy(area.Context, &all_flags, sizeof all_flags);
    { DWORD cw = 0; memcpy(&cw, area.Context + 0x1C, 4); cw &= 0xFFFFu; memcpy(area.Context + 0x1C, &cw, 4); }
    uint64_t cpu_addr = (uint64_t)(teb64 + 0x1900u);
    uint64_t stack_lim = (uint64_t)(teb64 + 0x1840u);
    uint64_t tib_stack[2] = { cpu_addr /* Tib.StackBase */, stack_lim /* Tib.StackLimit */ };
    struct iovec wl[4] = {
        { &area, sizeof area },
        { tib_stack, sizeof tib_stack },
        { &stack_lim, sizeof stack_lim },
        { &cpu_addr, sizeof cpu_addr },
    };
    struct iovec wr[4] = {
        { (void *)(uintptr_t)cpu_addr, sizeof area },
        { (void *)(teb64 + 0x08u /* Tib.StackBase/StackLimit */), sizeof tib_stack },
        { (void *)(teb64 + 0x1478u /* DeallocationStack */), sizeof stack_lim },
        { (void *)(teb64 + 0x1488u /* TlsSlots[WOW64_TLS_CPURESERVED] */), sizeof cpu_addr },
    };
    (void)process_vm_writev(p->u.process.pid, wl, 4, wr, 4, 0);
}
#endif
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_query_info_thread_impl(HANDLE h, int cls, void *buf, ULONG len, ULONG *ret, bool probe_guest)
{
    if (probe_guest && ret) {
        NTSTATUS pst = 0;
        if (!tt_probe_write_range(ret, sizeof(ULONG), &pst)) return (NTSTATUS_)pst;
    }
#if !TT_64
    if (cls == 6 && len == 12u) return query_thread_selector(h, buf, ret, probe_guest);   /* (other lengths: the table) */
#endif
    /* Win11 10.0.26100 PsThreadInfoClass query table (cls 0..80).
     * 0=INV, 1=IMPL, 2=LEN_BIG, 3=ZERO4, 4=HND_LEN, 5=HND_LEN_WRL, 6=HND_NOTIMPL,
     * 7=ZERO1, 8=CPUSET, 9=ZERO64_RL, 10=SELF4, 11=ZERO8_RL, 12=ZERO1_EXACT_RL. */
#if TT_64
    static const uint8_t qit_tbl[81] = {
        /*   0 */  1,  1,  0,  0,  0,  0,  6,  0,  0,  1,  0, 11,  1,  0,  3,  0,
        /*  16 */  1,  1,  1,  0,  1,  4,  3,  1,  1,  3,  1,  0,  0,  1,  1,  0,
        /*  32 */ 12,  1,  7,  1,  3,  2,  1,  8,  2,  1,  1,  3,  2,  3,  0,  0,
        /*  48 */  0,  1,  0,  0,  0,  0,  3,  3,  0,  2,  2,  2,  0,  0,  0,  0,
        /*  64 */  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
        /*  80 */  0,
    };
#else
    static const uint8_t qit_tbl[81] = {
        /*   0 */  1,  1,  0,  0,  0,  0,  2,  0,  0,  1,  0, 11,  1,  0,  3,  0,
        /*  16 */  1,  1,  1,  0,  1,  5,  3,  1,  1,  3,  1,  0,  0,  0,  1,  0,
        /*  32 */ 12,  1,  7,  1,  0,  2,  1,  8,  9,  0,  1,  0,  2,  0,  0,  0,
        /*  48 */  0,  0,  0,  0,  0,  0,  3,  3,  0, 10,  0,  2,  0,  0,  0,  0,
        /*  64 */  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
        /*  80 */  0,
    };
#endif
    uint8_t qk = (cls >= 0 && cls <= 80) ? qit_tbl[cls] : 0;
    auto set_rl = [&](ULONG v) { if (ret) (void)tt_poke_copy(ret, &v, sizeof v); };
    auto zero_out = [&](ULONG n) -> bool { return !n || tt_poke_zero(buf, n); };
    if (qk != 1) {
        if (qk == 0) return ST_INVALID_INFO_CLASS;
        if (qk == 2) return ST_INFO_LENGTH_MISMATCH;
        if ((qk == 3 || qk == 10) && len != 4u) return ST_INFO_LENGTH_MISMATCH;
        if (qk == 11 && len != 8u) return ST_INFO_LENGTH_MISMATCH;
        if (qk == 12 && len != 1u) return ST_INFO_LENGTH_MISMATCH;
        if (qk == 7 && len < 1u) return ST_INFO_LENGTH_MISMATCH;
        if (qk == 8 && (len & 7u)) return ST_INFO_LENGTH_MISMATCH;
        if (qk == 9 && len != 64u) { set_rl(64u); return ST_INFO_LENGTH_MISMATCH; }
        tt::Ref href;
        if (h != (HANDLE)(LONG_PTR)-2) {
            DWORD rights;
            if (NTSTATUS_ st = tt_nt_ref_rights(h, TT_OBJ_THREAD, href, &rights)) {
                if (qk == 5) set_rl(0xFFFFFFFCu);
                return st;
            }
            /* ThreadPerformanceCount needs THREAD_QUERY_INFORMATION (Win11: a limited handle is denied) */
            if (!tt_rights_any(rights, qk == 11 ? 0x0040u : 0x0840u)) return ST_ACCESS_DENIED;
        }
        auto probe_out = [&](ULONG n) -> NTSTATUS_ {
            if (!n) return ST_SUCCESS;
            if (probe_guest) { NTSTATUS pst = 0; if (!tt_probe_write_range(buf, n, &pst)) return (NTSTATUS_)pst; }
            else if (!buf) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        };
        switch (qk) {
        case 3: if (NTSTATUS_ s = probe_out(4)) return s; if (!zero_out(4)) return ST_ACCESS_VIOLATION; set_rl(4u); return ST_SUCCESS;
        case 4: return ST_INFO_LENGTH_MISMATCH;
        case 5: set_rl(0xFFFFFFFCu); return len == 8u ? ST_INVALID_PARAMETER : ST_INFO_LENGTH_MISMATCH;
        case 6: return ST_NOT_IMPLEMENTED;
        case 7: if (NTSTATUS_ s = probe_out(len)) return s; if (!zero_out(1)) return ST_ACCESS_VIOLATION; set_rl(1u); return ST_SUCCESS;
        case 8: {
            set_rl(8u);
            if (!len) return ST_SUCCESS;
            if (NTSTATUS_ s = probe_out(len)) return s;
            if (!zero_out(8)) return ST_ACCESS_VIOLATION; return ST_SUCCESS;
        }
        case 9: if (NTSTATUS_ s = probe_out(64)) return s; if (!zero_out(64)) return ST_ACCESS_VIOLATION; set_rl(64u); return ST_SUCCESS;
        case 10:
            if (h != (HANDLE)(LONG_PTR)-2 && (!href || href->u.thread.t != tt_current())) return ST_NOT_SUPPORTED;
            if (NTSTATUS_ s = probe_out(4)) return s;
            if (!zero_out(4)) return ST_ACCESS_VIOLATION; set_rl(4u); return ST_SUCCESS;
        case 11: if (NTSTATUS_ s = probe_out(8)) return s; if (!zero_out(8)) return ST_ACCESS_VIOLATION; set_rl(8u); return ST_SUCCESS;
        case 12: if (NTSTATUS_ s = probe_out(1)) return s; if (!zero_out(1)) return ST_ACCESS_VIOLATION; set_rl(1u); return ST_SUCCESS;
        }
        return ST_INVALID_INFO_CLASS;
    }
    struct TTI { void *TebInformation; ULONG TebOffset; ULONG BytesToRead; };
    static_assert(sizeof(TTI) == (TT_64 ? 16 : 12), "THREAD_TEB_INFORMATION");
    TTI ti_snap = {};
    bool have_ti_snap = false;
    ULONG fixed_need = 0;
    switch (cls) {
    case 0:  fixed_need = TT_64 ? 48u : 28u; break;
    case 1:  fixed_need = 32u; break;
    case 9:  fixed_need = (ULONG)sizeof(void *); break;
    case 12: fixed_need = 4u; break;
    case 17: fixed_need = 1u; break;
    case 20: fixed_need = 4u; break;
    case 23: fixed_need = 16u; break;
    case 26:
        if (!TT_64) {
            if (probe_guest) {
                NTSTATUS pst = 0;
                if (!tt_probe_read_range(buf, sizeof ti_snap, &pst)) return (NTSTATUS_)pst;
                if (!tt_peek_copy(&ti_snap, buf, sizeof ti_snap)) return ST_ACCESS_VIOLATION;
                have_ti_snap = true;
                if (ti_snap.TebInformation && !tt_probe_write_range(ti_snap.TebInformation, 1u, &pst)) return (NTSTATUS_)pst;
            } else if (!buf) {
                return ST_ACCESS_VIOLATION;
            } else {
                memcpy(&ti_snap, buf, sizeof ti_snap);
                have_ti_snap = true;
            }
            if (len != 12u) return ST_INVALID_PARAMETER;
        } else if (len != 16u) {
            return ST_INFO_LENGTH_MISMATCH;
        }
        break;   /* ThreadTebInformation */
    case 29: break; /* ThreadWow64Context (x64 checks handle before length) */
    case 38: break; /* variable length */
    case 16: case 18: case 24: case 33: case 35: case 42: fixed_need = 4u; break;
    case 30: case 41: fixed_need = (ULONG)sizeof(ULONG_PTR) + 8u; break;   /* GROUP_AFFINITY */
    case 49:
        if (len < 4u) { set_rl(12u); return ST_INFO_LENGTH_MISMATCH; }
        if (probe_guest) { NTSTATUS pst = 0; if (!tt_probe_write_range(buf, len, &pst)) return (NTSTATUS_)pst; }
        else if (!buf) return ST_ACCESS_VIOLATION;
        if (len != 12u) return ST_INVALID_PARAMETER;
        break;
    default:
        return ST_INVALID_INFO_CLASS;
    }
    if (fixed_need && len != fixed_need) {
        /* x64 leaves ReturnLength alone; a 32-bit caller gets what Windows' WOW64 thunk writes back: the 32-bit size of
         * ThreadBasicInformation, the 64-bit call's 0 less the pointer-size difference (Win32StartAddress), 0 for the
         * classes it queries into a buffer of its own (Times, CycleTime) (golden p7.ntinfo.qit.c*.valid_wlen) */
        if (ret && !TT_64 && (cls == 0 || cls == 1 || cls == 9 || cls == 23)) {
            ULONG v = cls == 0 ? fixed_need : cls == 9 ? 0xFFFFFFFCu : 0;
            (void)tt_poke_copy(ret, &v, sizeof v);
        }
        if (!TT_64 && (cls == 0 || cls == 30) && !buf && len == 0) return ST_INVALID_PARAMETER;
        return ST_INFO_LENGTH_MISMATCH;
    }
    if (cls == 12) {   /* ThreadAmILastThread asks about the caller's process: Windows never references the handle (an
                        * invalid one or one with only THREAD_QUERY_LIMITED_INFORMATION succeeds, Win11) */
        if (probe_guest && len) { NTSTATUS pst = 0; if (!tt_probe_write_range(buf, len, &pst)) return (NTSTATUS_)pst; }
        else if (!buf) return ST_ACCESS_VIOLATION;
        int active = 0;
        {
            tt::SysvScopedRdLock rlk(tt_threads_lock);
            for (tt_thread *th = tt_threads; th; th = th->next) {
                if (!__atomic_load_n(&th->finished, __ATOMIC_ACQUIRE) && ++active >= 2) break;
            }
        }
        ULONG v = (active <= 1) ? 1u : 0u;
        if (!tt_poke_copy(buf, &v, 4)) return ST_ACCESS_VIOLATION;
        set_rl(4u);
        return ST_SUCCESS;
    }
    /* Probe non-NULL user buffers before handle lookup; Win11 does not fault on NULL before ObReferenceObjectByHandle.
     * ThreadTebInformation (26) only reads buf (input descriptor) and writes to ti.TebInformation.
     * ThreadHideFromDebugger (17): ReturnLength, length, handle, buffer (recorded on Windows 26100). */
    if (len && cls != 38 && cls != 29 && cls != 17 && buf && probe_guest) {
        NTSTATUS pst = 0;
        if (cls == 26) {
            if (!have_ti_snap) {
                if (!tt_probe_read_range(buf, sizeof ti_snap, &pst)) return (NTSTATUS_)pst;
                if (!tt_peek_copy(&ti_snap, buf, sizeof ti_snap)) return ST_ACCESS_VIOLATION;
                have_ti_snap = true;
            }
        } else if (!tt_probe_write_range(buf, len, &pst)) {
            return (NTSTATUS_)pst;
        }
    }
    tt::Ref href;
    tt_thread *t = NULL;
    bool remote = false;
    if (h == (HANDLE)(LONG_PTR)-2) {
        t = tt_current();
    } else {
        DWORD a;
        if (NTSTATUS_ st = tt_nt_ref_rights(h, TT_OBJ_THREAD, href, &a)) {
            if (!TT_64 && ret) {
                if (cls == 9) set_rl(0xFFFFFFFCu);
                else if (cls == 38) set_rl(0xFFFFFFF8u);
            }
            return st;
        }
        t = href->u.thread.t;
        remote = !t && tt_thread_obj_remote(href.get());
        if (!t && !remote) return ST_INVALID_HANDLE;
        if (cls == 26) {   /* ThreadTebInformation requires BOTH THREAD_GET_CONTEXT | THREAD_SET_CONTEXT */
            if (!tt_rights_all(a, 0x18u)) return ST_ACCESS_DENIED;
        } else if (cls == 29) {   /* ThreadWow64Context requires THREAD_GET_CONTEXT */
            if (!tt_rights_any(a, 0x0008u /* THREAD_GET_CONTEXT */)) return ST_ACCESS_DENIED;
        } else {
            DWORD want = (cls == 0 || cls == 1 || cls == 18 || cls == 20 || cls == 23 || cls == 30 || cls == 33 || cls == 38 || cls == 41)
                         ? 0x0840u /* THREAD_QUERY_(LIMITED_)INFORMATION */
                         : 0x0040u /* THREAD_QUERY_INFORMATION */;
            if (!tt_rights_any(a, want)) return ST_ACCESS_DENIED;   /* (every class above) */
        }
    }
    if (len && cls != 38 && cls != 29 && !buf) return ST_ACCESS_VIOLATION;
    if (len && (cls == 38 || cls == 17)) {
        if (probe_guest) {
            NTSTATUS pst = 0;
            if (!tt_probe_write_range(buf, len, &pst)) return (NTSTATUS_)pst;
        } else if (!buf) {
            return ST_ACCESS_VIOLATION;
        }
    }
    uint8_t *b = (uint8_t *)buf;
    auto exact = [&](ULONG n) { if (ret) (void)tt_poke_copy(ret, &n, sizeof n); return len == n && b; };
    if (remote && cls != 0 && cls != 1 && cls != 9 && cls != 16 && cls != 17 && cls != 18 && cls != 20 && cls != 24 &&
        cls != 30 && cls != 33 && cls != 35 && cls != 38 && cls != 41 && cls != 42 && cls != 49 && !(TT_64 && cls == 29))
        return ST_ACCESS_DENIED;
    switch (cls) {
    case 0: {   /* ThreadBasicInformation */
        struct TBI { LONG ExitStatus; void *TebBaseAddress; ULONG_PTR UniqueProcess, UniqueThread; ULONG_PTR AffinityMask; LONG Priority, BasePriority; };
        static_assert(sizeof(TBI) == (TT_64 ? 48 : 28), "THREAD_BASIC_INFORMATION");
        if (!exact(sizeof(TBI))) return ST_INFO_LENGTH_MISMATCH;
        TBI out = {};
        if (remote) {
            tt_object *ro = href.get(), *p = ro->u.thread.proc;
            DWORD rc; out.ExitStatus = tt_rthread_ended(ro, &rc) ? (LONG)rc : 0x103;
            void *rteb = tt_rthread_teb(ro);
#if TT_64
            if (rteb && (uintptr_t)rteb >= 0x2000u &&
                (ro->u.thread.byid ? ro->u.thread.machine == 0x14Cu
                                   : (p && __atomic_load_n(&p->u.process.wow64, __ATOMIC_ACQUIRE) == 2))) {
                extern void tt_ntdll_sync_remote_wow64_cpu_area(tt_object *ro, void *teb32);
                tt_ntdll_sync_remote_wow64_cpu_area(ro, rteb);
                rteb = (uint8_t *)rteb - 0x2000u;   /* TEB64 companion immediately below TEB32 */
            }
#endif
            out.TebBaseAddress = rteb;
            out.UniqueProcess = tt_win_id(p->u.process.pid); out.UniqueThread = tt_win_id(tt_rthread_tid(ro));
        } else {
            out.ExitStatus = t->finished ? (LONG)t->exit_code : 0x103;
            out.TebBaseAddress = t->teb;
            out.UniqueProcess = tt_win_id(tt_self_pid()); out.UniqueThread = tt_win_id(tt_thread_id(t));
        }
        extern ULONG_PTR tt_thread_get_affinity(const tt_thread *t);
        if (remote) {
            int n = tt_ncpus();
            ULONG_PTR sm = n >= (int)(8 * sizeof(ULONG_PTR)) ? ~(ULONG_PTR)0 : ((ULONG_PTR)1 << n) - 1;
            out.AffinityMask = sm;
            out.Priority = 8; out.BasePriority = 0;
            std::string rs;
            struct { uint64_t aff; int32_t prio, bp; } info = {};
            if (!tt_rthread_value(href.get(), false, 0, rs) && rs.size() == sizeof info) {
                memcpy(&info, rs.data(), sizeof info);
                if (info.aff & sm) out.AffinityMask = (ULONG_PTR)(info.aff & sm);
                out.Priority = info.prio;
                out.BasePriority = info.bp;
            }
        } else {
            out.AffinityMask = tt_thread_get_affinity(t);
            /* BasePriority: the increment over the class's base (GetThreadPriority reads it; IDLE / TIME_CRITICAL as -16 / 16),
             * Priority: the absolute one (bug: both always 8) */
            int inc = t->priority;
            out.BasePriority = inc == 15 ? 16 : inc == -15 ? -16 : inc;
            extern LONG tt_thread_get_nt_priority(tt_thread *t);
            out.Priority = tt_thread_get_nt_priority(t);
        }
        if (!tt_poke_copy(b, &out, sizeof out)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 1: {   /* ThreadTimes: KERNEL_USER_TIMES (32 bytes) */
        struct KUT { uint64_t CreateTime, ExitTime, KernelTime, UserTime; };
        static_assert(sizeof(KUT) == 32, "KERNEL_USER_TIMES");
        if (!exact(sizeof(KUT))) return ST_INFO_LENGTH_MISMATCH;
        struct FT_ { DWORD dwLowDateTime, dwHighDateTime; };
        FT_ ft[4] = {};
        FN(gtt, "kernel32", GetThreadTimes, BOOL (WINAPI *GetThreadTimes_t)(HANDLE, FT_ *, FT_ *, FT_ *, FT_ *));
        DWORD saved = tt_get_last_error();
        BOOL ok = gtt ? gtt(h, &ft[0], &ft[1], &ft[2], &ft[3]) : FALSE;
        tt_set_last_error(saved);
        KUT kut = {};
        auto ft64 = [](const FT_ &f) { return ((uint64_t)f.dwHighDateTime << 32) | (uint64_t)f.dwLowDateTime; };
        if (ok) {
            kut.CreateTime = ft64(ft[0]);
            kut.ExitTime = ft64(ft[1]);
            kut.KernelTime = ft64(ft[2]);
            kut.UserTime = ft64(ft[3]);
        }
        if (!kut.CreateTime) kut.CreateTime = tt_now_ft100();
        if (!tt_poke_copy(b, &kut, sizeof kut)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 9: {
        if (!exact(sizeof(void *))) return ST_INFO_LENGTH_MISMATCH;
        if (remote) {   /* another process's thread (a child's primary one: its image's entry); bug: STATUS_ACCESS_DENIED */
            extern bool tt_rthread_win32_start(tt_object *t, void **out);   /* spawn.cpp */
            void *rsa = nullptr;
            if (!tt_rthread_win32_start(href.get(), &rsa)) return ST_ACCESS_DENIED;
            if (!tt_poke_copy(b, &rsa, sizeof rsa)) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        }
        /* Read kernel-side ETHREAD.Win32StartAddress rather than live guest-writable PEB->Ldr->EntryPoint. */
        extern bool tt_is_main_thread(const tt_thread *t);
        void *sa = __atomic_load_n(&t->win32_start, __ATOMIC_ACQUIRE);
        if (!sa) sa = (void *)t->start;
        if (sa && tt_code_is_titania(sa)) sa = tt_ntdll_svc_thread_start() ?: tt_ntdll_rtl_user_thread_start();
        if (!sa && tt_is_main_thread(t)) sa = (tt_main_module && tt_main_module->entry) ? tt_main_module->entry : tt_ntdll_rtl_user_thread_start();
        if (!tt_poke_copy(b, &sa, sizeof sa)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }   /* ThreadQuerySetWin32StartAddress */
    case 17: {
        if (!exact(1)) return ST_INFO_LENGTH_MISMATCH;
        uint8_t hidden = 0;
        if (remote) {
            std::string s;
            if (LONG st = tt_rthread_value(href.get(), false, 17, s)) return (NTSTATUS_)st;
            hidden = !s.empty() ? (uint8_t)s[0] : 0;
        } else {
            hidden = __atomic_load_n(&t->dbg_hidden, __ATOMIC_ACQUIRE);
        }
        if (!tt_poke_copy(b, &hidden, 1)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }           /* ThreadHideFromDebugger */
    case 18: {   /* ThreadBreakOnTermination */
        if (!exact(4)) return ST_INFO_LENGTH_MISMATCH;
        ULONG v = 0;
        if (!remote && t) {
            tt::SysvScopedLock l(g_thread_break_on_term_lock);
            v = g_thread_break_on_term.count(t->serial) ? 1u : 0u;
        }
        if (!tt_poke_copy(b, &v, 4)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 20: {
        if (!exact(4)) return ST_INFO_LENGTH_MISMATCH;
        ULONG v = 0;
        if (remote) {
            DWORD rc;
            v = tt_rthread_ended(href.get(), &rc) ? 1u : 0u;
        } else {
            v = t->finished ? 1u : 0u;
        }
        if (!tt_poke_copy(b, &v, 4)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    } /* ThreadIsTerminated */
    case 23: {   /* ThreadCycleTime: THREAD_CYCLE_TIME_INFORMATION (16 bytes) */
        struct TCTI { uint64_t AccumulatedCycles, CurrentCycleCount; };
        static_assert(sizeof(TCTI) == 16, "THREAD_CYCLE_TIME_INFORMATION");
        if (!exact(sizeof(TCTI))) return ST_INFO_LENGTH_MISMATCH;
        const uint64_t tsc = __builtin_ia32_rdtsc();
        const bool finished = __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE);
        TCTI info = { tt_thread_cycles(t), finished ? 0ull : tsc };
        if (!tt_poke_copy(b, &info, sizeof info)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    /* the settings kernel32 keeps per thread (process_thread.cpp), read back as Windows reports them */
    case 16: case 24: case 33: case 35: case 42: {
        if (!exact(4)) return ST_INFO_LENGTH_MISMATCH;
        ULONG v = 0;
        if (remote) {
            if (cls != 16) {
                std::string s;
                if (LONG st = tt_rthread_value(href.get(), false, (uint32_t)cls, s)) return (NTSTATUS_)st;
                if (s.size() != 4) return ST_ACCESS_DENIED;
                memcpy(&v, s.data(), 4);
            }
            if (!tt_poke_copy(b, &v, 4)) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        }
        if (cls == 24) { uint8_t mp = __atomic_load_n(&t->mem_priority, __ATOMIC_RELAXED); v = mp ? mp - 1u : 5u; }   /* ThreadPagePriority */
        else if (cls == 33) v = (ULONG)__atomic_load_n(&t->ideal_cpu, __ATOMIC_RELAXED) << 16;   /* PROCESSOR_NUMBER { Group 0, Number } */
        else if (cls == 35) {   /* ThreadSuspendCount: SuspendThread's (a debugger's freeze or context pin is none) plus CREATE_SUSPENDED's */
            extern bool tt_is_main_thread(const tt_thread *t);
            extern bool tt_spawn_main_is_suspended(void);
            int c = __atomic_load_n(&t->user_susp, __ATOMIC_ACQUIRE);
            bool init_susp = __atomic_load_n(&t->suspended, __ATOMIC_RELAXED) || (tt_is_main_thread(t) && tt_spawn_main_is_suspended());
            v = __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) ? 0u : (ULONG)(c > 0 ? c : 0) + (init_susp ? 1u : 0u);
        } else if (cls == 42) v = __atomic_load_n(&t->dyn_code_optout, __ATOMIC_RELAXED);   /* ThreadDynamicCodePolicyInfo */
        /* 16 ThreadIsIoPending: Titania's I/O never depends on the issuing thread (GetThreadIOPendingFlag): 0 */
        if (!tt_poke_copy(b, &v, 4)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 26: {   /* ThreadTebInformation: read BytesToRead bytes from target TEB at TebOffset */
        if (!have_ti_snap && !tt_peek_copy(&ti_snap, b, sizeof ti_snap)) return ST_ACCESS_VIOLATION;
        const TTI ti = ti_snap;
        if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE))
            return (NTSTATUS_)0xC000004Bu;   /* STATUS_THREAD_IS_TERMINATING */
        uint8_t *teb = __atomic_load_n(&t->teb, __ATOMIC_ACQUIRE);
        constexpr ULONG teb_lim = TT_64 ? 0x1838u : 0x1000u;
        if (!teb || ti.TebOffset > teb_lim || ti.BytesToRead > teb_lim - ti.TebOffset)
            return ST_INVALID_PARAMETER;
        if (ti.BytesToRead) {
            if (probe_guest) {
                NTSTATUS pst = 0;
                if (!tt_probe_write_range(ti.TebInformation, ti.BytesToRead, &pst)) return (NTSTATUS_)pst;
            } else if (!ti.TebInformation) return ST_ACCESS_VIOLATION;
            uint8_t *dst = (uint8_t *)ti.TebInformation;
            uint8_t chunk[256];
            for (ULONG off = 0; off < ti.BytesToRead; ) {
                ULONG step = ti.BytesToRead - off < sizeof chunk ? ti.BytesToRead - off : (ULONG)sizeof chunk;
                for (ULONG i = 0; i < step; i++) {
                    if (!tt_peek_u8(teb + ti.TebOffset + off + i, &chunk[i]))
                        return (NTSTATUS_)0xC000004Bu;   /* STATUS_THREAD_IS_TERMINATING */
                }
                if (!tt_poke_copy(dst + off, chunk, step)) return ST_ACCESS_VIOLATION;
                off += step;
            }
        }
        if (ret && !tt_poke_copy(ret, &ti.BytesToRead, sizeof ti.BytesToRead)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 29: {   /* ThreadWow64Context (x64 only; i386 rejected by qit_tbl[29]==0) */
        if (len != 716u) return ST_INFO_LENGTH_MISMATCH;
        if (!b) return ST_ACCESS_VIOLATION;
        if (probe_guest) {
            NTSTATUS pst = 0;
            if (!tt_probe_write_range(b, 716u, &pst)) return (NTSTATUS_)pst;
        }
        if (!remote) return ST_INVALID_PARAMETER;   /* native 64-bit thread has no WOW64 context */
        uint8_t local_w32[716];
        if (!tt_peek_copy(local_w32, b, sizeof local_w32)) return ST_ACCESS_VIOLATION;
        DWORD saved = tt_get_last_error();
        BOOL ok = tt_rthread_context_machine(href.get(), local_w32, sizeof local_w32, 0x14Cu, false);
        DWORD e = tt_get_last_error();
        tt_set_last_error(saved);
        if (!ok) {
            if (e == ERROR_INVALID_PARAMETER) return ST_INVALID_PARAMETER;
            if (e == ERROR_ACCESS_DENIED) return ST_ACCESS_DENIED;
            if (e == ERROR_PARTIAL_COPY || e == 998 /* ERROR_NOACCESS */) return (NTSTATUS_)0x8000000D;
            return ST_UNSUCCESSFUL;
        }
        DWORD wf_out = 0;
        memcpy(&wf_out, local_w32, 4);
        if ((wf_out & 0x00010008u) == 0x00010008u) {   /* WOW64_CONTEXT_FLOATING_POINT: 16-bit FPU control word zero-extended */
            DWORD cw = 0; memcpy(&cw, local_w32 + 0x1C, 4); cw &= 0xFFFFu; memcpy(local_w32 + 0x1C, &cw, 4);
        }
        if (!tt_poke_copy(b, local_w32, sizeof local_w32)) return ST_ACCESS_VIOLATION;
        if (ret) { ULONG rl = 716u; if (!tt_poke_copy(ret, &rl, sizeof rl)) return ST_ACCESS_VIOLATION; }
        return ST_SUCCESS;
    }
    case 30: case 41: {   /* ThreadGroupInformation / ThreadActualGroupAffinity: GROUP_AFFINITY, all CPUs in group 0 */
        struct GA { ULONG_PTR Mask; WORD Group, Reserved[3]; } ga = {};
        if (!exact(sizeof ga)) return ST_INFO_LENGTH_MISMATCH;
        if (remote) {
            std::string s;
            if (LONG st = tt_rthread_value(href.get(), false, (uint32_t)cls, s)) return (NTSTATUS_)st;
            if (s.size() != sizeof(uint64_t)) return ST_ACCESS_DENIED;
            uint64_t m64 = 0; memcpy(&m64, s.data(), sizeof m64);
            int n = tt_ncpus();
            ULONG_PTR sm = n >= (int)(8 * sizeof(ULONG_PTR)) ? ~(ULONG_PTR)0 : ((ULONG_PTR)1 << n) - 1;
            ga.Mask = (ULONG_PTR)(m64 & sm);
            if (!tt_poke_copy(b, &ga, sizeof ga)) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        }
        extern ULONG_PTR tt_thread_get_affinity(const tt_thread *t);
        ga.Mask = tt_thread_get_affinity(t);
        if (!tt_poke_copy(b, &ga, sizeof ga)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 49: {   /* ThreadPowerThrottlingState: THREAD_POWER_THROTTLING_STATE v1 */
        if (!exact(12)) return ST_INFO_LENGTH_MISMATCH;
        if (remote) {
            std::string s;
            if (LONG st = tt_rthread_value(href.get(), false, 49, s)) return (NTSTATUS_)st;
            if (s.size() != 12) return ST_ACCESS_DENIED;
            if (!tt_poke_copy(b, s.data(), 12)) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        }
        ULONG v[3] = { 1, __atomic_load_n(&t->throttle[0], __ATOMIC_RELAXED), __atomic_load_n(&t->throttle[1], __ATOMIC_RELAXED) };
        if (!tt_poke_copy(b, v, 12)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 38: {   /* ThreadNameInformation: UNICODE_STRING + trailing WCHAR buffer */
        extern size_t tt_thread_copy_description(tt_thread *t, WCHAR *out, size_t cap);
        size_t avail = (b && len > sizeof(UNICODE_STRING)) ? (size_t)(len - sizeof(UNICODE_STRING)) / sizeof(WCHAR) : 0;
        WCHAR *dst_chars = avail ? (WCHAR *)(b + sizeof(UNICODE_STRING)) : nullptr;
        size_t chars;
        if (remote) {
            std::string s;
            if (LONG st = tt_rthread_value(href.get(), false, TT_RT_NAME, s)) return (NTSTATUS_)st;
            chars = s.size() / sizeof(WCHAR);
            if (chars && chars <= avail && !tt_poke_copy(dst_chars, s.data(), chars * sizeof(WCHAR))) return ST_ACCESS_VIOLATION;
        } else {
            WCHAR sbuf[256];
            size_t cap = avail < 256 ? avail : 256;
            chars = tt_thread_copy_description(t, cap ? sbuf : nullptr, cap);
            if (chars <= cap) {
                if (chars && !tt_poke_copy(dst_chars, sbuf, chars * sizeof(WCHAR))) return ST_ACCESS_VIOLATION;
            } else if (chars <= avail) {
                size_t hcap = avail < 0x7FFFu ? avail : 0x7FFFu;
                std::vector<WCHAR> hbuf;
                if (!tt::try_vec_grow(hbuf, hcap)) return ST_NO_MEMORY;
                hbuf.resize(hcap);
                chars = tt_thread_copy_description(t, hbuf.data(), hcap);
                if (chars && chars <= hcap && !tt_poke_copy(dst_chars, hbuf.data(), chars * sizeof(WCHAR))) return ST_ACCESS_VIOLATION;
            }
        }
        ULONG byte_len = (ULONG)(chars * sizeof(WCHAR));
        ULONG need = (ULONG)sizeof(UNICODE_STRING) + byte_len;
        if (ret && !tt_poke_copy(ret, &need, sizeof need)) return ST_ACCESS_VIOLATION;
        if (len < need || !b) return ST_BUFFER_TOO_SMALL;
        UNICODE_STRING us = {};
        us.Length = (USHORT)byte_len;
        us.MaximumLength = (USHORT)byte_len;
        us.Buffer = (WCHAR *)(b + sizeof(UNICODE_STRING));
        if (!tt_poke_copy(b, &us, sizeof us)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    default: return ST_INVALID_INFO_CLASS;
    }
}
static __attribute__((noinline, cold)) void trace_query_info_thread(NTSTATUS_ st, const void *ra, HANDLE h, int cls, const void *buf, ULONG len, ULONG *, bool)
{
    if (tt_debug < 2 && !(tt_debug && st != 0)) return;
    const void *caller = tt_sud_unwrap_caller(ra);
    if (st < 0 && !tt_code_is_titania(caller) && !(st == ST_INFO_LENGTH_MISMATCH && len == 0)) {
        char d[32];
        snprintf(d, sizeof d, "cls=%d len=%u", cls, (unsigned)len);
        tt_diag_note_fail_slow("thdinfo", d, (uint32_t)st, caller);
    }
    if (st == 0) {
        if (tt_code_is_titania(caller)) return;
        thread_local unsigned ok_n;
        if (ok_n >= 200u) return;
        if (++ok_n == 200u) { TT_TRACE("NtQueryInformationThread: further success lines suppressed on this thread\n"); return; }
    } else {
        thread_local unsigned fail_n;
        if (fail_n >= 200u) return;
        if (++fail_n == 200u) { TT_TRACE("NtQueryInformationThread: further failure lines suppressed on this thread\n"); return; }
    }
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96]; tt_code_name(caller, c, sizeof c);
    if (st == 0 && buf && (cls == 9 || len == sizeof(void *) || len == 4 || len == 1)) {
        uint64_t val = 0;
        NTSTATUS pst = 0;
        bool have = false;
        if (len == 1) {   /* BOOLEANs, e.g. ThreadHideFromDebugger (17) */
            uint8_t v8 = 0;
            if (tt_probe_read_val((const uint8_t *)buf, &v8, &pst)) { val = v8; have = true; }
        } else if (len == 4) {
            uint32_t v32 = 0;
            if (tt_probe_read_val((const uint32_t *)buf, &v32, &pst)) { val = v32; have = true; }
        } else if (len >= sizeof(void *)) {
            uintptr_t vp = 0;
            if (tt_probe_read_val((const uintptr_t *)buf, &vp, &pst)) { val = (uint64_t)vp; have = true; }
        }
        if (have) {
            TT_TRACE("NtQueryInformationThread(h=%p, cls=%d, len=%u) -> %#x val=%#llx from %s\n",
                     h, cls, (unsigned)len, (unsigned)st, (unsigned long long)val, c);
            return;
        }
    }
    TT_TRACE("NtQueryInformationThread(h=%p, cls=%d, len=%u) -> %#x from %s\n", h, cls, (unsigned)len, (unsigned)st, c);
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtQueryInformationThread(HANDLE h, int cls, void *buf, ULONG len, ULONG *ret)
{
    return TT_TRACED(nt_query_info_thread_impl, trace_query_info_thread, h, cls, buf, len, ret, true);
}
/* NtSetInformationThread's classes kernel32 keeps the state of (process_thread.cpp); sizes and the handle checked.
 * The caller's last error is kept, kernel32's turned into the status. */
static NTSTATUS_ set_thread_k32(HANDLE h, int cls, const void *in_buf, void *out_buf, ULONG len, bool probe_guest)
{
    extern BOOL tt_set_thread_priority_local(HANDLE h, int p);
    FN(sti, "kernel32", SetThreadInformation, BOOL (WINAPI *SetThreadInformation_t)(HANDLE, int, void *, DWORD));
    FN(sip, "kernel32", SetThreadIdealProcessor, DWORD (WINAPI *SetThreadIdealProcessor_t)(HANDLE, DWORD));
    FN(sipx, "kernel32", SetThreadIdealProcessorEx, BOOL (WINAPI *SetThreadIdealProcessorEx_t)(HANDLE, void *, void *));
    FN(sga, "kernel32", SetThreadGroupAffinity, BOOL (WINAPI *SetThreadGroupAffinity_t)(HANDLE, const void *, void *));
    if (!sti || !sip || !sipx || !sga) return ST_UNSUCCESSFUL;
    uint8_t v[16] = {};
    memcpy(v, in_buf, len < sizeof v ? len : sizeof v);
    LONG l; memcpy(&l, v, 4);
    DWORD saved = tt_get_last_error();
    BOOL ok = FALSE;
    NTSTATUS_ st = ST_SUCCESS;
    switch (cls) {
    case 3:   /* ThreadBasePriority: the increment -2..2, or -16 / 16 for IDLE / TIME_CRITICAL */
        if (l != 16 && l != -16 && (l < -2 || l > 2)) { st = ST_INVALID_PARAMETER; break; }
        ok = tt_set_thread_priority_local(h, l == 16 ? 15 : l == -16 ? -15 : l);
        break;
    case 25: ok = sti(h, 1 /* ThreadAbsoluteCpuPriority */, v, 4); break;   /* ThreadActualBasePriority */
    case 24: ok = sti(h, 0 /* ThreadMemoryPriority */, v, 4); break;        /* ThreadPagePriority */
    case 42: ok = sti(h, 2 /* ThreadDynamicCodePolicy */, v, 4); break;     /* ThreadDynamicCodePolicyInfo */
    case 49: ok = sti(h, 3 /* ThreadPowerThrottling */, v, 12); break;      /* ThreadPowerThrottlingState */
    case 30: ok = sga(h, v, nullptr); break;                                 /* ThreadGroupInformation */
    case 13: {   /* ThreadIdealProcessor: the status is the previous one; MAXIMUM_PROCESSORS only asks */
        DWORD prev = sip(h, (DWORD)l);
        if (prev != (DWORD)-1) { tt_set_last_error(saved); return (NTSTATUS_)prev; }
        break;
    }
    case 33: {   /* ThreadIdealProcessorEx: PROCESSOR_NUMBER in, the previous one back in the same buffer */
        NTSTATUS pst = 0;
        if (probe_guest && !tt_probe_write_range(out_buf, 4, &pst)) { st = (NTSTATUS_)pst; break; }
        uint8_t prev[4] = {};
        if ((ok = sipx(h, v, prev))) {
            if (probe_guest) {
                if (!tt_poke_copy(out_buf, prev, 4)) st = ST_ACCESS_VIOLATION;
            } else {
                memcpy(out_buf, prev, 4);
            }
        }
        break;
    }
    }
    DWORD e = tt_get_last_error();
    tt_set_last_error(saved);
    if (st || ok) return st;
    return e == ERROR_BAD_LENGTH ? ST_INFO_LENGTH_MISMATCH : win32_to_status(e);
}
static WINAPI NTSTATUS_ nt_set_info_thread_impl(HANDLE h, int cls, void *buf, ULONG len, bool probe_guest)
{
    /* Win11 10.0.26100 PsThreadInfoClass set table (cls 0..80).
     * 0=INV, 1=IMPL, 2=LEN_BIG, 3=LEN4_HND, 4=LEN4_INV, 5=LEN4_PRIV, 6=LEN4_ACC,
     * 7=LEN4_NOTIMPL, 8=LEN1, 9=INVPARAM, 10=NOTIMPL, 11=NOTSUP, 12=NOTSUP_P1, 13=ACC. */
#if TT_64
    static const uint8_t sit_tbl[81] = {
        /*   0 */  0,  0,  1,  1,  1,  1,  0,  1,  0,  1,  1,  0,  0,  1,  1, 10,
        /*  16 */  0,  1,  1,  9,  0,  0,  1,  0,  1,  1,  0,  0,  0,  1,  1,  0,
        /*  32 */  2,  1,  9,  0, 11,  0,  1,  1,  0,  0,  1,  5,  9,  0,  3,  9,
        /*  48 */ 12,  1, 13,  0,  0,  6,  0,  0,  2,  8,  0,  0,  0,  0,  0,  0,
        /*  64 */  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
        /*  80 */  0,
    };
#else
    static const uint8_t sit_tbl[81] = {
        /*   0 */  0,  0,  1,  1,  1,  1,  0,  1,  0,  1,  1,  0,  0,  1,  1,  7,
        /*  16 */  0,  1,  1,  9,  0,  0,  1,  0,  1,  1,  0,  0,  0,  0,  1,  0,
        /*  32 */  2,  1,  0,  0,  0,  0,  1,  1,  0,  0,  1,  0,  9,  0,  0,  4,
        /*  48 */  0,  1, 13,  0,  0,  0,  0,  0,  2,  2,  0,  0,  0,  0,  0,  0,
        /*  64 */  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
        /*  80 */  0,
    };
#endif
    uint8_t sk = (cls >= 0 && cls <= 80) ? sit_tbl[cls] : 0;
    if (sk != 1) {
        auto probe_in = [&](ULONG n) -> NTSTATUS_ {
            if (!n) return ST_SUCCESS;
            if (probe_guest) { NTSTATUS pst = 0; if (!tt_probe_read_range(buf, n, &pst)) return (NTSTATUS_)pst; }
            else if (!buf) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        };
        auto check_h = [&]() -> NTSTATUS_ {
            if (h == (HANDLE)(LONG_PTR)-2) return ST_SUCCESS;
            tt::Ref r; DWORD rights;
            if (NTSTATUS_ st = tt_nt_ref_rights(h, TT_OBJ_THREAD, r, &rights)) return st;
            if (!tt_rights_any(rights, 0x0020u)) return ST_ACCESS_DENIED;
            return ST_SUCCESS;
        };
        switch (sk) {
        case 0: return ST_INVALID_INFO_CLASS;
        case 2: return ST_INFO_LENGTH_MISMATCH;
        case 3: if (len != 4u) return ST_INFO_LENGTH_MISMATCH; if (NTSTATUS_ s = probe_in(4)) return s; if (NTSTATUS_ s = check_h()) return s; return ST_SUCCESS;
        case 4: if (len != 4u) return ST_INFO_LENGTH_MISMATCH; if (NTSTATUS_ s = probe_in(4)) return s; return ST_INVALID_PARAMETER;
        case 5: if (len != 4u) return ST_INFO_LENGTH_MISMATCH; if (NTSTATUS_ s = probe_in(4)) return s; return (NTSTATUS_)0xC0000061;
        case 6: if (len != 4u) return ST_INFO_LENGTH_MISMATCH; if (NTSTATUS_ s = probe_in(4)) return s; return ST_ACCESS_DENIED;
        case 7: if (len != 4u) return ST_INFO_LENGTH_MISMATCH; if (NTSTATUS_ s = probe_in(4)) return s; return ST_NOT_IMPLEMENTED;
        case 8: if (len != 1u) return ST_INFO_LENGTH_MISMATCH; if (NTSTATUS_ s = probe_in(1)) return s; if (NTSTATUS_ s = check_h()) return s; return ST_SUCCESS;
        case 9: return ST_INVALID_PARAMETER;
        case 10: return ST_NOT_IMPLEMENTED;
        case 11: return ST_NOT_SUPPORTED;
        case 12: if (len == 1u) { if (NTSTATUS_ s = probe_in(1)) return s; } return ST_NOT_SUPPORTED;
        case 13: return ST_ACCESS_DENIED;
        default: return ST_INVALID_INFO_CLASS;
        }
    }
    switch (cls) {
    case 5:   /* ThreadImpersonationToken */
        if (len != sizeof(HANDLE)) return ST_INFO_LENGTH_MISMATCH;
        if (!buf) return ST_ACCESS_VIOLATION;
        break;
    case 7:   /* ThreadEnableAlignmentFaultFixup */
        if (len != 1) return ST_INFO_LENGTH_MISMATCH;
        if (!buf) return ST_ACCESS_VIOLATION;
        break;
    case 9:   /* ThreadQuerySetWin32StartAddress */
        if (len != sizeof(ULONG_PTR)) return TT_64 ? ST_INVALID_PARAMETER : ST_INFO_LENGTH_MISMATCH;
        if (!buf) return ST_ACCESS_VIOLATION;
        break;
    case 17:  /* ThreadHideFromDebugger */
        if (len != 0) return ST_INFO_LENGTH_MISMATCH;
        break;
    case 38:  /* ThreadNameInformation */
        if (len < sizeof(UNICODE_STRING)) return ST_INFO_LENGTH_MISMATCH;
        if (!buf) return probe_guest ? ST_ACCESS_VIOLATION : ST_INVALID_PARAMETER;
        break;
    case 42:  /* ThreadDynamicCodePolicyInfo: current thread pseudo-handle only */
        if (h != (HANDLE)(LONG_PTR)-2) return ST_INVALID_PARAMETER;
        if (len != 4) return ST_INFO_LENGTH_MISMATCH;
        if (!buf) return ST_ACCESS_VIOLATION;
        break;
    case 2: case 3: case 10: case 13: case 14: case 18: case 22: case 24: case 25: case 33:
        if (len != 4) return ST_INFO_LENGTH_MISMATCH;
        if (!buf) return ST_ACCESS_VIOLATION;
        break;
    case 4:   /* ThreadAffinityMask */
        if (!TT_64 && !buf && len == 0) return ST_INVALID_PARAMETER;
        if (len != sizeof(ULONG_PTR)) return ST_INFO_LENGTH_MISMATCH;
        if (!buf) return ST_ACCESS_VIOLATION;
        break;
    case 29:  /* ThreadWow64Context (x64 checks handle before length) */
        break;
    case 30:
        if (len != sizeof(ULONG_PTR) + 8) return ST_INFO_LENGTH_MISMATCH;
        if (!buf) return ST_ACCESS_VIOLATION;
        break;
    case 39:  /* ThreadSelectedCpuSets: 8-byte aligned array */
        if (len & 7u) return ST_INFO_LENGTH_MISMATCH;
        if (len && !buf) return ST_ACCESS_VIOLATION;
        break;
    case 49:
        if (len != 12) return ST_INFO_LENGTH_MISMATCH;
        if (!buf) return ST_ACCESS_VIOLATION;
        break;
    default:
        return ST_INVALID_INFO_CLASS;
    }
    NTSTATUS pst = 0;
    uint8_t snap[16] = {};
    if (buf && len && cls != 29) {
        if (probe_guest && !tt_probe_read_range(buf, len, &pst)) return (NTSTATUS_)pst;
        if (cls != 38 && cls != 39 && len <= sizeof snap) {
            if (probe_guest) {
                if (!tt_peek_copy(snap, buf, len)) return ST_ACCESS_VIOLATION;
            } else {
                memcpy(snap, buf, len);
            }
        }
    }
    /* Win11 checks privilege / value before handle resolution on cls 2, 4(x86), 9(x86), 18, 24, 25 */
    if (cls == 2) { LONG p = 0; memcpy(&p, snap, 4); if (p <= 0 || p > 31) return ST_INVALID_PARAMETER; }
    if (cls == 18) { if (!tt_privilege_enabled(20 /* SeDebugPrivilege */)) return (NTSTATUS_)0xC0000061; }
    if (cls == 24) { ULONG v = 0; memcpy(&v, snap, 4); if (v == 0 || v > 5) return ST_INVALID_PARAMETER; }
    if (cls == 25) { LONG v = 0; memcpy(&v, snap, 4); if (v <= 0 || v > 31) return ST_INVALID_PARAMETER; }
    if (!TT_64 && cls == 4) { ULONG_PTR m = 0; memcpy(&m, snap, sizeof m); ULONG_PTR sysm = tt_ncpus() < 32 ? (((ULONG_PTR)1 << tt_ncpus()) - 1) : ~(ULONG_PTR)0; if (!(m & sysm)) return ST_INVALID_PARAMETER; }
    tt::Ref href;
    tt_thread *t = NULL;
    bool remote = false;
    if (h == (HANDLE)(LONG_PTR)-2) {
        t = tt_current();
    } else {
        DWORD rights;
        if (NTSTATUS_ st = tt_nt_ref_rights(h, TT_OBJ_THREAD, href, &rights)) return cls == 9 ? ST_INVALID_PARAMETER : st;
        t = href->u.thread.t;
        remote = !t && tt_thread_obj_remote(href.get());
        if (!t && !remote) return ST_INVALID_HANDLE;
        DWORD want = cls == 5 ? 0x0080u /* THREAD_SET_THREAD_TOKEN */
                   : cls == 29 ? 0x0010u /* THREAD_SET_CONTEXT */
                   : (cls == 3 || cls == 38) ? 0x0420u /* THREAD_SET_(LIMITED_)INFORMATION */
                   : 0x0020u /* THREAD_SET_INFORMATION */;
        if (!tt_rights_any(rights, want)) return ST_ACCESS_DENIED;
        if (remote && cls != 2 && cls != 3 && cls != 4 && cls != 13 && cls != 17 && cls != 24 &&
            cls != 25 && cls != 30 && cls != 33 && cls != 38 && cls != 49 && !(TT_64 && cls == 29))
            return ST_NOT_SUPPORTED;
    }
    if (cls == 29) {
        if (len != 716) return ST_INFO_LENGTH_MISMATCH;
        if (!buf) return ST_ACCESS_VIOLATION;
        if (probe_guest && !tt_probe_read_range(buf, len, &pst)) return (NTSTATUS_)pst;
    }
    if (cls == 5) {   /* ThreadImpersonationToken: a token handle, NULL to stop impersonating */
        if (len != sizeof(HANDLE)) return ST_INFO_LENGTH_MISMATCH;
        if (!buf) return ST_ACCESS_VIOLATION;
        HANDLE tok = NULL;
        memcpy(&tok, snap, sizeof tok);
        FN(stt, "advapi32", SetThreadToken, BOOL (WINAPI *SetThreadToken_t)(HANDLE *, HANDLE));
        DWORD saved = tt_get_last_error();
        HANDLE th = h;
        BOOL ok = stt(&th, tok);
        DWORD e = tt_get_last_error();
        tt_set_last_error(saved);
        if (ok) return ST_SUCCESS;
        if (e == 1349 /* ERROR_BAD_TOKEN_TYPE */) return (NTSTATUS_)0xC00000A8 /* STATUS_BAD_TOKEN_TYPE */;
        if (e == ERROR_ACCESS_DENIED) return ST_ACCESS_DENIED;
        if (e == 1008 /* ERROR_NO_TOKEN */) return (NTSTATUS_)0xC000007C /* STATUS_NO_TOKEN */;
        if (tok) {
            LONG_PTR v = (LONG_PTR)tok;
            if (v == -1 || v == -2) return ST_OBJECT_TYPE_MISMATCH;
            if (v > 0) {
                tt::Ref any = tt::handle(tok, 0);
                if (any && (any->type != TT_OBJ_CUSTOM || any->u.custom.kind != 'K')) return ST_OBJECT_TYPE_MISMATCH;
            }
        }
        return ST_INVALID_HANDLE;
    }
    if (cls == 17) {   /* ThreadHideFromDebugger: no length; the thread's events no longer reach a debugger (debugapi.cpp) */
        if (len) return ST_INFO_LENGTH_MISMATCH;
        if (remote) {
            std::string s;
            return (NTSTATUS_)tt_rthread_value(href.get(), true, 17, s);
        }
        __atomic_store_n(&t->dbg_hidden, true, __ATOMIC_RELEASE);
        return ST_SUCCESS;
    }
    if (cls == 38) {   /* ThreadNameInformation */
        if (len < sizeof(UNICODE_STRING)) return ST_INFO_LENGTH_MISMATCH;
        std::u16string n;
        if (probe_guest) {
            if (!tt_probe_unicode_string((const UNICODE_STRING *)buf, n, &pst)) return (NTSTATUS_)pst;
        } else if (!buf || !read_host_us((const UNICODE_STRING *)buf, n)) {
            return ST_INVALID_PARAMETER;
        }
        extern LONG tt_set_thread_description_local_n(HANDLE h, const WCHAR *d, size_t n);
        return (NTSTATUS_)(tt_set_thread_description_local_n(h, (const WCHAR *)n.data(), n.size()) & ~0x10000000 /* FACILITY_NT_BIT */);
    }
    /* the settings kernel32 keeps per thread (process_thread.cpp; never the host's scheduling): set through it, so
     * both read the same values back (bug: these reported success and dropped the value) */
    switch (cls) {
    case 3: case 13: case 24: case 25: case 33: case 42: case 30: case 49:
        return set_thread_k32(h, cls, snap, buf, len, probe_guest);
    }
    /* the rest: accepted Windows classes Titania has no state for (never altering host Linux thread priorities) */
    switch (cls) {
    case 2: {   /* ThreadPriority: 1..31; realtime band (>= 16) requires SeIncreaseBasePriorityPrivilege on non-realtime process */
        if (len != 4) return ST_INFO_LENGTH_MISMATCH;
        if (!buf) return ST_ACCESS_VIOLATION;
        LONG p = 0; memcpy(&p, snap, 4);
        if (p <= 0 || p > 31) return ST_INVALID_PARAMETER;
        if (p >= 16 && !tt_privilege_enabled(14 /* SeIncreaseBasePriorityPrivilege */)) return (NTSTATUS_)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
        if (remote) {
            int32_t v = (int32_t)p;
            std::string s((const char *)&v, sizeof v);
            return (NTSTATUS_)tt_rthread_value(href.get(), true, 2, s);
        }
        extern void tt_thread_set_nt_priority(tt_thread *t, LONG p);
        tt_thread_set_nt_priority(t, p);
        return ST_SUCCESS;
    }
    case 18: {   /* ThreadBreakOnTermination: requires SeDebugPrivilege */
        if (len != 4) return ST_INFO_LENGTH_MISMATCH;
        if (!buf) return ST_ACCESS_VIOLATION;
        if (!tt_privilege_enabled(20 /* SeDebugPrivilege */)) return (NTSTATUS_)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
        ULONG v = 0;
        memcpy(&v, snap, 4);
        if (!remote && t) {
            tt::SysvScopedLock l(g_thread_break_on_term_lock);
            if (v) {
                if (!g_thread_break_on_term.count(t->serial)) {
                    if (!tt::try_hash_insert_probe(g_thread_break_on_term)) return ST_NO_MEMORY;
                    g_thread_break_on_term.insert(t->serial);
                }
            } else {
                g_thread_break_on_term.erase(t->serial);
            }
        }
        return ST_SUCCESS;
    }
    case 14: case 22:
        if (len != 4) return ST_INFO_LENGTH_MISMATCH;
        return buf ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    case 10: {   /* ThreadZeroTlsCell: zero TLS slot idx across all threads without tripping user HWBP watchpoints */
        if (len != 4) return ST_INFO_LENGTH_MISMATCH;
        if (!buf) return ST_ACCESS_VIOLATION;
        ULONG idx = 0;
        memcpy(&idx, snap, 4);
        if (idx >= TLS_MINIMUM_AVAILABLE + TLS_EXPANSION_SLOTS) return ST_SUCCESS;
        void *zero_val = nullptr;
        pid_t me_pid = getpid();
        {
            tt::SysvScopedRdLock rlk(tt_threads_lock);
            for (tt_thread *th = tt_threads; th; th = th->next) {
                uint8_t *teb = __atomic_load_n(&th->teb, __ATOMIC_ACQUIRE);
                if (!teb) continue;
                void *slot_addr = nullptr;
                if (idx < TLS_MINIMUM_AVAILABLE) {
                    slot_addr = teb + TEB_TlsSlots + idx * sizeof(void *);
                } else {
                    void *exp = nullptr;
                    if (tt_peek_ptr(teb + TEB_TlsExpansionSlots, &exp) && exp)
                        slot_addr = (void **)exp + (idx - TLS_MINIMUM_AVAILABLE);
                }
                if (slot_addr) {
                    struct iovec lv = { &zero_val, sizeof zero_val };
                    struct iovec rv = { slot_addr, sizeof zero_val };
                    (void)process_vm_writev(me_pid, &lv, 1, &rv, 1, 0);
                }
            }
        }
        return ST_SUCCESS;
    }
    case 4: {   /* ThreadAffinityMask */
        if (len != sizeof(ULONG_PTR)) return ST_INFO_LENGTH_MISMATCH;
        if (!buf) return ST_ACCESS_VIOLATION;
        ULONG_PTR m = 0;
        memcpy(&m, snap, sizeof m);
        if (remote) {
            uint8_t req[12];
            uint64_t m64 = (uint64_t)m;
            uint32_t nt_mode = 1u;
            memcpy(req, &m64, 8);
            memcpy(req + 8, &nt_mode, 4);
            std::string s((const char *)req, sizeof req);
            return (NTSTATUS_)tt_rthread_value(href.get(), true, 4, s);
        }
        extern LONG tt_thread_set_affinity(tt_thread *t, ULONG_PTR m);
        return (NTSTATUS_)tt_thread_set_affinity(t, m);
    }
    case 9: {   /* ThreadQuerySetWin32StartAddress */
        if (len != sizeof(ULONG_PTR)) return ST_INFO_LENGTH_MISMATCH;
        if (!buf) return ST_ACCESS_VIOLATION;
        void *sa = nullptr;
        memcpy(&sa, snap, sizeof sa);
        __atomic_store_n(&t->win32_start, sa, __ATOMIC_RELEASE);
        return ST_SUCCESS;
    }
    case 7:
        return ST_SUCCESS;
    case 29: {   /* ThreadWow64Context */
        if (len != 716u) return ST_INFO_LENGTH_MISMATCH;
        if (!buf) return ST_ACCESS_VIOLATION;
#if TT_64
        if (!remote) return ST_INVALID_PARAMETER;
        uint8_t local_w32[716];
        if (!tt_peek_copy(local_w32, buf, sizeof local_w32)) return ST_ACCESS_VIOLATION;
        DWORD saved = tt_get_last_error();
        BOOL ok = tt_rthread_context_machine(href.get(), local_w32, sizeof local_w32, 0x14Cu, true);
        DWORD e = tt_get_last_error();
        tt_set_last_error(saved);
        if (!ok) {
            if (e == ERROR_INVALID_PARAMETER) return ST_INVALID_PARAMETER;
            if (e == ERROR_ACCESS_DENIED) return ST_ACCESS_DENIED;
            return ST_UNSUCCESSFUL;
        }
        extern void tt_ntdll_sync_remote_wow64_cpu_area(tt_object *ro, void *teb32);
        tt_ntdll_sync_remote_wow64_cpu_area(href.get(), nullptr);
        return ST_SUCCESS;
#else
        return ST_SUCCESS;
#endif
    }
    case 39:   /* ThreadSelectedCpuSets */
        if (len & 3u) return ST_INFO_LENGTH_MISMATCH;
        return (!len || buf) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    default:
        return ST_INVALID_INFO_CLASS;
    }
}
static __attribute__((noinline, cold)) void trace_set_info_thread(NTSTATUS_ st, const void *ra, HANDLE h, int cls, void *, ULONG len, bool)
{
    if (tt_debug < 2) return;
    static unsigned sit_n[64];
    extern bool tt_trace_budget(unsigned *n, const char *what);
    if (!tt_trace_budget(&sit_n[(unsigned)st % 64u], "NtSetInformationThread")) return;
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96]; tt_code_name(tt_sud_unwrap_caller(ra), c, sizeof c);
    TT_TRACE("NtSetInformationThread(h=%p, cls=%d, len=%u) -> %#x from %s\n", h, cls, (unsigned)len, (unsigned)st, c);
}
static WINAPI NTSTATUS_ tt_NtSetInformationThread(HANDLE h, int cls, void *buf, ULONG len)
{
    if (__builtin_expect(cls == 17, 0))   /* ThreadHideFromDebugger: who hides which thread (the only class with a line: no other tests the switch) */
        return TT_TRACED(nt_set_info_thread_impl, trace_set_info_thread, h, cls, buf, len, true);
    return nt_set_info_thread_impl(h, cls, buf, len, true);
}
/* STATUS_SUCCESS when another thread got the processor, STATUS_NO_YIELD_PERFORMED when none was ready */
extern "C" WINAPI bool tt_yield_ms(void);   /* process_thread.cpp: 0-spill ms_abi yield */
static WINAPI __attribute__((no_stack_protector)) NTSTATUS_ tt_NtYieldExecution(void) { return tt_yield_ms() ? ST_SUCCESS : 0x40000024; }
static WINAPI TT_NOSP NTSTATUS_ tt_NtAlertThread(HANDLE h)
{
    tt::Ref r; DWORD rights;
    if (NTSTATUS_ st = tt_nt_ref_rights(h, TT_OBJ_THREAD, r, &rights)) return st;
    if (!tt_rights_any(rights, 0x0004 /* THREAD_ALERT */))
        return ST_ACCESS_DENIED;
    tt_thread *t = (h == (HANDLE)(LONG_PTR)-2) ? tt_current() : (r ? r->u.thread.t : nullptr);
    if (t && !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE))
        tt_alert_thread(t);
    return ST_SUCCESS;
}

/* ================================================================== objects, waits, sync */

static const char *object_type_name(const tt_object *o)
{
    switch (o->type) {
    case TT_OBJ_FILE: return "File"; case TT_OBJ_EVENT: return "Event"; case TT_OBJ_MUTEX: return "Mutant";
    case TT_OBJ_SEMAPHORE: return "Semaphore"; case TT_OBJ_THREAD: return "Thread"; case TT_OBJ_MAPPING: return "Section";
    case TT_OBJ_PROCESS: return "Process"; case TT_OBJ_TIMER: return o->u.timer.is_ir_timer ? "IRTimer" : "Timer"; case TT_OBJ_IOCP: return "IoCompletion";
    case TT_OBJ_KEY: return "Key"; case TT_OBJ_SOCKET: return "File";
    case TT_OBJ_CUSTOM:
        if (o->u.custom.kind == TT_CK_JOB) return "Job";
        if (o->u.custom.kind == TT_CK_TOKEN) return "Token";
        if (o->u.custom.kind == TT_CK_KEYED_EVENT) return "KeyedEvent";
        if (o->u.custom.kind == TT_CK_DIR || o->u.custom.kind == TT_CK_PNS) return "Directory";
        if (o->u.custom.kind == TT_CK_SYMLINK) return "SymbolicLink";
        if (o->u.custom.kind == TT_CK_DBG_OBJ) return "DebugObject";
        if (o->u.custom.kind == TT_CK_WCP) return "WaitCompletionPacket";
        if (o->u.custom.kind == TT_CK_PORT_CONN || o->u.custom.kind == TT_CK_PORT_COMM || o->u.custom.kind == TT_CK_PORT_WAITABLE) return "ALPC Port";
        if (o->u.custom.kind == TT_CK_EVENTPAIR) return "EventPair";
        if (o->u.custom.kind == TT_CK_PROFILE) return "Profile";
        if (o->u.custom.kind == TT_CK_SESSION) return "Session";
        if (o->u.custom.kind == TT_CK_PACT) return "ActivityReference";
        if (o->u.custom.kind == TT_CK_KTM_TX) return "TmTx";
        if (o->u.custom.kind == TT_CK_KTM_TM) return "TmTm";
        if (o->u.custom.kind == TT_CK_RESERVE && o->u.custom.data)
            return *(const ULONG *)o->u.custom.data == 0 ? "UserApcReserve" : "IoCompletionReserve";
        if (o->u.custom.kind == TT_CK_KTM_RM) return "TmRm";
        if (o->u.custom.kind == TT_CK_KTM_EN) return "TmEn";
        if (o->u.custom.kind == TT_CK_KTM_REGTX) return "RegistryTransaction";
        if (o->u.custom.kind == TT_CK_KMT_NT)
            return tt_kmt_nt_bundle_is_resource(o) ? "DxgkSharedResource" : "DxgkSharedSyncObject";
        if (o->u.custom.kind == TT_CK_PARTITION) return "Partition";
        if (o->u.custom.kind == TT_CK_WORKER_FACTORY) return "TpWorkerFactory";
        if (o->u.custom.kind == TT_CK_PROC_STATE_CHANGE) return "ProcessStateChange";
        if (o->u.custom.kind == TT_CK_THR_STATE_CHANGE) return "ThreadStateChange";
        if (o->u.custom.kind == TT_CK_CPU_PARTITION) return "CpuPartition";
        if (o->u.custom.kind == TT_CK_IORING) return "IoRing";
        if (o->u.custom.kind == TT_CK_POWER_REQ) return "PowerRequest";
        if (o->u.custom.kind == TT_CK_DCOMP_SURF || o->u.custom.kind == TT_CK_DCOMP_BC) return "Composition";
        if (o->u.custom.kind == TT_CK_CSB || o->u.custom.kind == TT_CK_CIB ||
            o->u.custom.kind == TT_CK_CONDRV_IN || o->u.custom.kind == TT_CK_CONDRV_OUT ||
            o->u.custom.kind == TT_CK_CONDRV_SRV || o->u.custom.kind == TT_CK_HTTP_QUEUE) return "File";
        return "Unknown";
    default: return "Unknown";
    }
}
struct OBJECT_TYPE_INFO_ {
    UNICODE_STRING TypeName;
    ULONG TotalNumberOfObjects;
    ULONG TotalNumberOfHandles;
    ULONG TotalPagedPoolUsage;
    ULONG TotalNonPagedPoolUsage;
    ULONG TotalNamePoolUsage;
    ULONG TotalHandleTableUsage;
    ULONG HighWaterNumberOfObjects;
    ULONG HighWaterNumberOfHandles;
    ULONG HighWaterPagedPoolUsage;
    ULONG HighWaterNonPagedPoolUsage;
    ULONG HighWaterNamePoolUsage;
    ULONG HighWaterHandleTableUsage;
    ULONG InvalidAttributes;
    ULONG GenericRead, GenericWrite, GenericExecute, GenericAll;
    ULONG ValidAccessMask;
    BYTE SecurityRequired;
    BYTE MaintainHandleCount;
    BYTE TypeIndex;
    BYTE ReservedByte;
    ULONG PoolType;
    ULONG DefaultPagedPoolCharge;
    ULONG DefaultNonPagedPoolCharge;
};
static_assert(sizeof(OBJECT_TYPE_INFO_) == (TT_64 ? 104 : 96), "OBJECT_TYPE_INFORMATION size");
static_assert(offsetof(OBJECT_TYPE_INFO_, TotalNumberOfObjects) == (TT_64 ? 16 : 8), "OBJECT_TYPE_INFORMATION.TotalNumberOfObjects");
static_assert(offsetof(OBJECT_TYPE_INFO_, GenericRead) == (TT_64 ? 68 : 60), "OBJECT_TYPE_INFORMATION.GenericMapping");
static_assert(offsetof(OBJECT_TYPE_INFO_, ValidAccessMask) == (TT_64 ? 84 : 76), "OBJECT_TYPE_INFORMATION.ValidAccessMask");
static_assert(offsetof(OBJECT_TYPE_INFO_, TypeIndex) == (TT_64 ? 90 : 82), "OBJECT_TYPE_INFORMATION.TypeIndex");

struct nt_obj_type_desc {
    const char *name;
    ULONG gr, gw, gx, ga, valid;
};
static const nt_obj_type_desc nt_object_types[] = {
    { "Type",          0x00020000, 0x00020000, 0x00020000, 0x000F0001, 0x001F0001 },
    { "Directory",     0x00020003, 0x0002000C, 0x00020003, 0x000F000F, 0x000F000F },
    { "SymbolicLink",  0x00020001, 0x00020002, 0x00020001, 0x000F0003, 0x000F0003 },
    { "Token",         0x0002001A, 0x000201E0, 0x00020005, 0x000F01FF, 0x001F01FF },
    { "Job",           0x00020004, 0x0002000B, 0x00120000, 0x001F003F, 0x001F003F },
    { "Process",       TT_PROCESS_GENERIC_READ, TT_PROCESS_GENERIC_WRITE, TT_PROCESS_GENERIC_EXECUTE, 0x001FFFFF, 0x001FFFFF },
    { "Thread",        0x00020048, 0x00020437, 0x00121800, 0x001FFFFF, 0x001FFFFF },
    { "DebugObject",   0x00020001, 0x00020002, 0x00120000, 0x001F000F, 0x001F000F },
    { "Event",         0x00020001, 0x00020002, 0x00120000, 0x001F0003, 0x001F0003 },
    { "Mutant",        0x00020001, 0x00020000, 0x00120000, 0x001F0001, 0x001F0001 },
    { "Semaphore",     0x00020001, 0x00020002, 0x00120000, 0x001F0003, 0x001F0003 },
    { "Timer",         0x00020001, 0x00020002, 0x00120000, 0x001F0003, 0x001F0003 },
    { "IRTimer",       0x00020001, 0x00020002, 0x00120000, 0x001F0003, 0x001F0003 },
    { "KeyedEvent",    0x00020001, 0x00020002, 0x00020000, 0x000F0003, 0x001F0003 },
    { "IoCompletion",  0x00020001, 0x00020002, 0x00120000, 0x001F0003, 0x001F0003 },
    { "IoCompletionReserve", 0x00020001, 0x00020002, 0x00020000, 0x000F0003, 0x000F0003 },
    { "UserApcReserve", 0x00020001, 0x00020002, 0x00020000, 0x000F0003, 0x000F0003 },
    { "WaitCompletionPacket", 0x00020001, 0x00020001, 0x00020000, 0x000F0001, 0x001F0001 },
    { "File",          0x00120089, 0x00120116, 0x001200A0, 0x001F01FF, 0x001F01FF },
    { "Section",       0x00020005, 0x00020002, 0x00020008, 0x000F001F, 0x001F001F },
    { "Key",           0x00020019, 0x00020006, 0x00020039, 0x000F003F, 0x001F003F },
    { "Device",        0x00120089, 0x00120116, 0x001200A0, 0x001F01FF, 0x001F01FF },
    { "WindowStation", 0x00020303, 0x0002001C, 0x00020060, 0x000F037F, 0x000F037F },
    { "Desktop",       0x00020041, 0x000200BE, 0x00020100, 0x000F01FF, 0x000F01FF },
    { "ALPC Port",     0x00020001, 0x00010001, 0x00000000, 0x001F0001, 0x001F0001 },
    { "EventPair",     0x00020000, 0x00020000, 0x00120000, 0x001F0000, 0x001F0000 },
    { "Profile",       0x00020001, 0x00020001, 0x00020001, 0x000F0001, 0x000F0001 },
    { "Session",       0x00020001, 0x00020002, 0x00020000, 0x000F0003, 0x000F0003 },
    { "ActivityReference", 0x00020001, 0x00020001, 0x00020001, 0x001F0001, 0x001F0001 },
    { "DxgkSharedResource",   0x00020000, 0x00020000, 0x00020000, 0x001F0003, 0x001F0003 },
    { "DxgkSharedSyncObject", 0x00020000, 0x00020000, 0x00020000, 0x001F0003, 0x001F0003 },
    { "TmTx",                 0x00120001, 0x0012003E, 0x00120018, 0x001F003F, 0x001F003F },
    { "TmTm",                 0x00020001, 0x0002001E, 0x00020000, 0x000F003F, 0x000F003F },
    { "TmRm",                 0x00120001, 0x0012007E, 0x0012005C, 0x001F007F, 0x001F007F },
    { "TmEn",                 0x00020001, 0x0002001E, 0x0002001C, 0x000F001F, 0x000F001F },
    { "RegistryTransaction",  0x00120001, 0x0012003E, 0x00120018, 0x001F003F, 0x001F003F },
    { "Partition",            0x00020001, 0x00020002, 0x00020000, 0x000F0003, 0x000F0003 },
    { "TpWorkerFactory",      0x00020008, 0x00020037, 0x00020000, 0x000F003F, 0x000F003F },
    { "ProcessStateChange",   0x00020001, 0x00020002, 0x00020000, 0x001F0003, 0x001F0003 },
    { "ThreadStateChange",    0x00020001, 0x00020002, 0x00020000, 0x001F0003, 0x001F0003 },
    { "CpuPartition",         0x00020001, 0x00020002, 0x00020000, 0x001F0003, 0x001F0003 },
    { "IoRing",               0x00020001, 0x00020002, 0x00020000, 0x001F0003, 0x001F0003 },
    { "PowerRequest",         0x00020001, 0x00020002, 0x00020000, 0x001F0003, 0x001F0003 },
    { "Composition",          0x00020001, 0x00020002, 0x00020000, 0x001F0003, 0x001F0003 },
};
static constexpr size_t NT_OBJECT_TYPE_COUNT = sizeof nt_object_types / sizeof nt_object_types[0];
static int find_obj_type_index(const char *name)
{
    for (size_t i = 0; i < NT_OBJECT_TYPE_COUNT; i++)
        if (!strcmp(nt_object_types[i].name, name)) return (int)i;
    return -1;
}
/* raw: as the handle table keeps it; file_flags: the F_GETFL of a file whose handle has none (-1: not known) */
static ULONG granted_access(const tt_object *o, ULONG raw, int file_flags)
{
    if (o->type == TT_OBJ_CUSTOM && o->u.custom.kind == 'K' && raw == 0x80000000u) return 0;
    ULONG granted = raw & ~0x00800000u;   /* TT_ACCESS_NONE (ntdll_obj.cpp keyed_rights) */
    if (o->type == TT_OBJ_KEY) granted &= ~0x08000000u;   /* KEY_TRACKED (registry.cpp) */
    if (o->type == TT_OBJ_PROCESS || o->type == TT_OBJ_THREAD)
        return (raw & TT_PROCESS_ACCESS_TRACKED) ? raw & ~TT_PROCESS_ACCESS_TRACKED : 0x1FFFFFu;
    if (!raw && o->type == TT_OBJ_FILE && o->u.file.fd >= 0) {
        int acc = file_flags < 0 ? O_RDWR : file_flags & O_ACCMODE;
        granted = acc == O_RDONLY ? 0x120089 /* FILE_GENERIC_READ */ : acc == O_WRONLY ? 0x120116 /* FILE_GENERIC_WRITE */ : 0x12019F;
        if (o->u.file.is_dir) granted = 0x120089;
    } else if (!raw) {
        granted = o->type == TT_OBJ_MAPPING ? 0xF001F : 0x1F0003;
    }
    return granted;
}
static ULONG handle_granted_access(DWORD rights, const tt_object *o)
{
    return granted_access(o, rights, !rights && o->type == TT_OBJ_FILE && o->u.file.fd >= 0 ? fcntl(o->u.file.fd, F_GETFL) : -1);
}
/* one handle of a process: value, object (0: not asked for), granted access, ObjectTypes index, NT attributes, counts */
struct hrec { DWORD pid, h; uint64_t obj; ULONG access; USHORT type_idx; BYTE attrs; ULONG hcnt, pcnt; };
/* An address in kernel space for an object, the same for every handle of it: processes and threads by their ids, what is
 * shared between processes by its page's id, the rest by its place (at) in its process. A file or section duplicated into
 * another process is an object of its own there. (32-bit: 27 bits, two of 10,000 objects can have the same) */
static uint64_t kernel_object(const tt_object *o, uint64_t at, DWORD pid)
{
    const uint64_t key[2] = { o->sh ? 1ull : o->type == TT_OBJ_PROCESS ? 2ull : o->type == TT_OBJ_THREAD ? 3ull : (uint64_t)pid << 32,
                              o->sh ? o->sh->id : o->type == TT_OBJ_PROCESS ? (uint64_t)o->u.process.pid :
                              o->type == TT_OBJ_THREAD ? (uint64_t)(o->u.thread.t ? (DWORD)o->u.thread.t->tid : o->u.thread.tid) : at };
    const uint64_t k = tt_fnv1a_64(key, sizeof key);
    return TT_64 ? 0xFFFF800000000000ull | (k & 0x00007FFFFFFFFFF0ull) : 0x80000000u | (k & 0x7FFFFFF0u);
}
static hrec make_hrec(DWORD pid, DWORD h, const tt_object *o, uint64_t obj, ULONG access, uint8_t flags)
{
    int idx = find_obj_type_index(object_type_name(o));
    const ULONG hcnt = (ULONG)std::max(__atomic_load_n(&o->handles, __ATOMIC_ACQUIRE), 1);
    return { pid, h, obj, access, (USHORT)(idx >= 0 ? idx + 2 : 0),
             (BYTE)(((flags & 1u) ? 2u /* OBJ_INHERIT */ : 0u) | ((flags & 2u) ? 1u /* OBJ_PROTECT_CLOSE */ : 0u)),
             hcnt, std::max((ULONG)std::max(__atomic_load_n(&o->refs, __ATOMIC_ACQUIRE), 0), hcnt) };
}
/* this process's handles; objects: with their addresses */
static void live_handles(bool objects, std::vector<hrec> &out, size_t hint = 0)
{
    std::vector<HANDLE> hs((hint ? hint : (size_t)tt_handle_enum(NULL, 0, false)) + 64);
    const int got = tt_handle_enum(hs.data(), (int)hs.size(), false);
    const DWORD pid = tt_self_pid();
    for (int i = 0; i < got; i++) {
        tt::Ref r; DWORD rights;
        if (tt_nt_ref_rights(hs[i], 0, r, &rights)) continue;
        out.push_back(make_hrec(pid, (DWORD)(uintptr_t)hs[i], r.get(), objects ? kernel_object(r.get(), (uintptr_t)r.get(), pid) : 0,
                                handle_granted_access(rights, r.get()), tt_handle_flags(hs[i])));
        if (out.back().pcnt > out.back().hcnt) out.back().pcnt--;   /* (our reference) */
    }
}
/* the F_GETFL of descriptor fd of process pid, -1 */
static int remote_file_flags(DWORD pid, int fd)
{
    char path[64], b[128]; size_t n = 0;
    snprintf(path, sizeof path, "/proc/%u/fdinfo/%d", (unsigned)pid, fd);
    int f;
    do { f = open(path, O_RDONLY | O_CLOEXEC); } while (f < 0 && errno == EINTR);
    if (f < 0) return -1;
    tt_read_all_fd(f, b, sizeof b - 1, &n);
    close(f);
    b[n] = 0;
    const char *p = strstr(b, "flags:");
    return p ? (int)strtol(p + 6, NULL, 8) : -1;
}
/* The handles of another process (started at start), read out of its memory by what it says about its table (handle_table.h).
 * Nobody is asked and nothing is locked, so a process that is stopped, busy or hung is no different, and two that read each
 * other do not wait. A row counts when its slot is the same after the object was read as before; the others are read again.
 * False, and nothing in out: it has ended, or Linux does not let us read it (as ReadProcessMemory). */
static bool remote_handles(DWORD pid, uint64_t start, const tt_handle_table &t, bool objects, std::vector<hrec> &out)
{
    extern bool tt_proc_alive(pid_t pid, uint64_t start);
    char path[64]; snprintf(path, sizeof path, "/proc/%u/mem", (unsigned)pid);
    int fd;
    do { fd = open(path, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    struct Closer { int fd; ~Closer() { close(fd); } } closer{ fd };
    if (!tt_proc_alive((pid_t)pid, start)) return false;   /* (alive after the open: it is that process's memory) */
    auto rd = [&](uint64_t at, void *to, size_t n) { return tt_pread_all(fd, to, n, at); };
    /* (another process wrote t) */
    const bool wide = t.ptr == 8;
    if ((!wide && t.ptr != 4) || t.object > 1024 || t.stripe != 64 || t.high_water > 60) return false;
    for (uint16_t off : { t.type, t.refs, t.count, t.sh, t.kind, t.data, t.ir_timer, t.fd, t.is_dir, t.pid, t.thread, t.tid }) if (off >= t.object) return false;
    constexpr size_t stripes_sz = TT_HANDLE_STRIPES * 64u;
    std::unique_ptr<uint8_t[]> stripes(new (std::nothrow) uint8_t[stripes_sz]);
    if (!stripes || !rd(t.stripes, stripes.get(), stripes_sz)) return false;
    uint32_t n = 0;
    for (uint32_t s = 0; s < TT_HANDLE_STRIPES; s++) n = std::max(n, tt_rd32_le(stripes.get() + s * 64 + t.high_water));
    stripes.reset();
    n = std::min(n, t.blocks ? TT_MAX_HANDLES : TT_HANDLE_BLOCK);
    auto ptr = [wide](const uint8_t *p) -> uint64_t { return wide ? tt_rd64_le(p) : tt_rd32_le(p); };
    /* a part of the table at a time: the shorter it takes, the less has changed */
    enum : uint32_t { PART = 1024 };
    struct slots { uint8_t tab[PART * 8], flags[PART]; uint32_t access[PART]; };
    std::unique_ptr<slots[]> two(new (std::nothrow) slots[2]);
    if (!two) return false;
    slots *was = &two[0], *now = &two[1];
    uint32_t base = 0, m = 0;
    uint64_t tab = t.handles, flags = t.flags, access = t.access;   /* of the block that base is in */
    auto read_slots = [&](slots *s) {   /* (a slot's flags and access are written before its object) */
        const uint64_t i = base % TT_HANDLE_BLOCK;
        return rd(tab + i * t.ptr, s->tab, (size_t)m * t.ptr) && rd(flags + i, s->flags, m) && rd(access + i * 4, s->access, (size_t)m * 4);
    };
    /* objects made one after the other lie side by side, but in slots 64 apart (sync.cpp's stripes): in the order of their
     * addresses one read brings many of them */
    std::unique_ptr<std::pair<uint64_t, uint32_t>[]> order(new (std::nothrow) std::pair<uint64_t, uint32_t>[PART]);
    std::unique_ptr<uint8_t[]> window(new (std::nothrow) uint8_t[65536 + 8]());
    if (!order || !window) return false;
    uint64_t win_at = 0; size_t win_n = 0;
    auto object_at = [&](uint64_t at) -> const uint8_t * {
        if (at < win_at || at - win_at + t.object > win_n) {
            const ssize_t got = tt_pread_some(fd, window.get(), 65536, win_at = at & ~4095ull);
            win_n = got > 0 ? (size_t)got : 0;
            /* (bug: with nothing mapped behind the first page the whole read fails, and its objects were left out) */
            if (at - win_at + t.object > win_n && rd(at, window.get(), t.object)) { win_at = at; win_n = t.object; }
        }
        return at - win_at + t.object <= win_n ? &window[at - win_at] : nullptr;
    };
    const size_t first = out.size();
    bool ok = true;
    for (; ok && base < n; base += PART) {
        if (base && base % TT_HANDLE_BLOCK == 0) {
            uint8_t v[8] = {};
            if (!(ok = rd(t.blocks + (uint64_t)(base / TT_HANDLE_BLOCK) * t.ptr, v, t.ptr))) break;
            if (!(tab = ptr(v))) { base += TT_HANDLE_BLOCK - PART; continue; }
            flags = tab + t.block_flags; access = tab + t.block_access;
        }
        m = std::min<uint32_t>(n - base, PART);
        const size_t part = out.size();
        bool settled[PART] = {}, again = true;
        ok = read_slots(was);
        for (int round = 0; ok && again && round < 4; round++) {
            const size_t from = out.size();
            again = false; win_n = 0;
            size_t norder = 0;
            for (uint32_t i = 0; i < m; i++)
                if (const uint64_t at = ptr(&was->tab[(size_t)i * t.ptr]); at && !settled[i]) order[norder++] = { at, i };
            std::sort(order.get(), order.get() + norder);
            for (size_t oi = 0; oi < norder; oi++) {
                const uint64_t at = order[oi].first;
                const uint32_t i = order[oi].second;
                const uint8_t *b = object_at(at);
                if (!b) { again = true; continue; }
                /* what make_hrec and those it calls look at, in an object of ours */
                tt_object o = {}; tt_shobj sh = {}; uintptr_t word[2] = {};
                o.type = (int)tt_rd32_le(b + t.type); o.refs = (int)tt_rd32_le(b + t.refs); o.handles = (int)tt_rd32_le(b + t.count);
                if (o.type == TT_OBJ_FILE) { o.u.file.fd = (int)tt_rd32_le(b + t.fd); o.u.file.is_dir = b[t.is_dir] != 0; }
                else if (o.type == TT_OBJ_TIMER) o.u.timer.is_ir_timer = b[t.ir_timer] != 0;
                else if (o.type == TT_OBJ_PROCESS) o.u.process.pid = (pid_t)tt_rd32_le(b + t.pid);
                else if (o.type == TT_OBJ_THREAD && objects) {
                    uint32_t tid = tt_rd32_le(b + t.tid);
                    if (const uint64_t th = ptr(b + t.thread)) { uint8_t v[4] = {}; rd(th + t.thread_tid, v, 4); tid = tt_rd32_le(v); }
                    o.u.thread.tid = tid;
                } else if (o.type == TT_OBJ_CUSTOM) {
                    o.u.custom.kind = (int)tt_rd32_le(b + t.kind);
                    /* two kinds are named by the first word of their data: 0 or not (object_type_name, tt_kmt_nt_bundle_is_resource) */
                    const uint64_t data = o.u.custom.kind == 0x52455356 || o.u.custom.kind == TT_KMT_NT_KIND ? ptr(b + t.data) : 0;
                    uint8_t v[8] = {};
                    if (data && rd(data, v, o.u.custom.kind == TT_KMT_NT_KIND ? t.ptr : 4)) { word[0] = tt_rd64_le(v) != 0; o.u.custom.data = word; }
                }
                if (const uint64_t s = objects ? ptr(b + t.sh) : 0) {
                    uint8_t v[8] = {};
                    if (rd(s + t.shobj_id, v, 8)) { sh.id = tt_rd64_le(v); o.sh = &sh; }
                }
                const ULONG raw = was->access[i];
                const int fl = !raw && o.type == TT_OBJ_FILE && o.u.file.fd >= 0 ? remote_file_flags(pid, o.u.file.fd) : -1;
                if (out.size() == out.capacity()) {
                    size_t next_cap = out.capacity() ? out.capacity() * 2u : 16u;
                    if (next_cap < out.size() + 1u || next_cap > out.max_size() || !tt::try_alloc_probe(next_cap * sizeof(hrec))) {
                        ok = false;
                        break;
                    }
                }
                out.push_back(make_hrec(pid, (base + i) * 4, &o, objects ? kernel_object(&o, at, pid) : 0, granted_access(&o, raw, fl), was->flags[i]));
            }
            if (!ok) break;
            if (!(ok = read_slots(now))) break;
            out.erase(std::remove_if(out.begin() + (ptrdiff_t)from, out.end(), [&](const hrec &r) {
                const uint32_t i = r.h / 4 - base;
                settled[i] = !memcmp(&was->tab[(size_t)i * t.ptr], &now->tab[(size_t)i * t.ptr], t.ptr) && was->flags[i] == now->flags[i] && was->access[i] == now->access[i];
                again = again || !settled[i];
                return !settled[i];
            }), out.end());
            std::swap(was, now);
        }
        std::sort(out.begin() + (ptrdiff_t)part, out.end(), [](const hrec &a, const hrec &b) { return a.h < b.h; });
    }
    if (!ok) out.resize(first, hrec{});
    return ok;
}
/* the handles of the process of a handle, for the classes that list one process's; false: it cannot be read */
static bool process_handles(DWORD pid, std::vector<hrec> &out)
{
    uint64_t start; tt_handle_table t; DWORD open;
    if (pid == (DWORD)tt_self_pid()) { live_handles(false, out); return true; }
    return tt_process_handle_table(pid, &start, &t, &open, tt_monotonic_100ns() + 300000000 /* 30 s, as a request to its broker */) && remote_handles(pid, start, t, false, out);
}
static std::vector<ULONG> process_handle_values(DWORD pid)
{
    std::vector<hrec> l; std::vector<ULONG> r;
    process_handles(pid, l);
    for (const hrec &e : l) r.push_back(e.h);
    return r;
}
/* ProcessHandleInformation (51): PROCESS_HANDLE_SNAPSHOT_INFORMATION (buf probed by the caller) */
static NTSTATUS_ process_handle_snapshot(DWORD pid, void *buf, ULONG len, ULONG *ret)
{
    struct PHTE { HANDLE HandleValue; ULONG_PTR HandleCount, PointerCount; ULONG GrantedAccess, ObjectTypeIndex, HandleAttributes, Reserved; };
    struct PHSI { ULONG_PTR NumberOfHandles, Reserved; PHTE Handles[1]; };
    static_assert(sizeof(PHTE) == (TT_64 ? 40 : 28) && offsetof(PHSI, Handles) == (TT_64 ? 16 : 8), "PROCESS_HANDLE_SNAPSHOT_INFORMATION");
    std::vector<hrec> live;
    process_handles(pid, live);   /* (one that has ended has none) */
    ULONG total = (ULONG)offsetof(PHSI, Handles) + (ULONG)sizeof(PHTE) * (ULONG)live.size();
    if (ret) memcpy(ret, &total, sizeof total);
    if (!buf || len < total) return ST_INFO_LENGTH_MISMATCH;
    uint8_t *b = (uint8_t *)buf;
    ULONG_PTR hdr[2] = { (ULONG_PTR)live.size(), 0 };
    memcpy(b, hdr, sizeof hdr);
    for (size_t i = 0; i < live.size(); i++) {
        PHTE e = { (HANDLE)(uintptr_t)live[i].h, live[i].hcnt, live[i].pcnt, live[i].access, live[i].type_idx, live[i].attrs, 0 };
        memcpy(b + offsetof(PHSI, Handles) + i * sizeof e, &e, sizeof e);
    }
    return ST_SUCCESS;
}
/* SystemHandleInformation (16) and SystemExtendedHandleInformation (64): the handles of every process that class 5 lists, as many
 * as its HandleCount says (recorded, sweep160; bug: only the caller's own). System's are not there: Titania has no kernel
 * objects of its own. Object is NULL without SeDebugPrivilege, and the same address in both classes with it. A caller below
 * medium integrity, or one that only identifies its client, gets nothing, but its length is checked first (sweep238). */
static NTSTATUS_ sysinfo_handles(bool ext, void *buf, ULONG len, ULONG *ret)
{
    struct SYS_HANDLE_ENTRY_ {
        /* Intentional Wine/Linux 32-bit PID layout (occupies NT's USHORT UniqueProcessId +
         * USHORT CreatorBackTraceIndex) so Linux PIDs > 65535 fit; low 16 bits match. */
        ULONG UniqueProcessId;
        BYTE ObjectTypeIndex;
        BYTE HandleAttributes;
        USHORT HandleValue;
        void *Object;
        ULONG GrantedAccess;
    };
    struct SYS_HANDLE_INFO_ {
        ULONG NumberOfHandles;
        SYS_HANDLE_ENTRY_ Handles[1];
    };
    struct SYS_HANDLE_ENTRY_EX_ {
        void *Object;
        ULONG_PTR UniqueProcessId;
        ULONG_PTR HandleValue;
        ULONG GrantedAccess;
        USHORT CreatorBackTraceIndex;
        USHORT ObjectTypeIndex;
        ULONG HandleAttributes;
        ULONG Reserved;
    };
    struct SYS_HANDLE_INFO_EX_ {
        ULONG_PTR NumberOfHandles;
        ULONG_PTR Reserved;
        SYS_HANDLE_ENTRY_EX_ Handles[1];
    };
    static_assert(sizeof(SYS_HANDLE_ENTRY_) == (TT_64 ? 24 : 16), "SYSTEM_HANDLE_TABLE_ENTRY_INFO size");
    static_assert(offsetof(SYS_HANDLE_INFO_, Handles) == (TT_64 ? 8 : 4), "SYSTEM_HANDLE_INFORMATION.Handles offset");
    static_assert(sizeof(SYS_HANDLE_ENTRY_EX_) == (TT_64 ? 40 : 28), "SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX size");
    static_assert(offsetof(SYS_HANDLE_INFO_EX_, Handles) == (TT_64 ? 16 : 8), "SYSTEM_HANDLE_INFORMATION_EX.Handles offset");

    NTSTATUS pst = 0;
    if (ret && !tt_probe_write_range(ret, sizeof *ret, &pst)) return (NTSTATUS_)pst;
    if (len && !tt_probe_write_range(buf, len, &pst)) return (NTSTATUS_)pst;

    const ULONG hdr = ext ? (ULONG)offsetof(SYS_HANDLE_INFO_EX_, Handles) : (ULONG)offsetof(SYS_HANDLE_INFO_, Handles);
    const ULONG esz = ext ? (ULONG)sizeof(SYS_HANDLE_ENTRY_EX_) : (ULONG)sizeof(SYS_HANDLE_ENTRY_);
    if (tt_kernel_info_caller()) {
        const ULONG one = hdr + esz;   /* (that a length is given is recorded, not which; it says nothing of the others) */
        if (buf && len >= one) return ST_ACCESS_DENIED;
        if (ret && !tt_poke_copy(ret, &one, sizeof one)) return ST_ACCESS_VIOLATION;
        return ST_INFO_LENGTH_MISMATCH;
    }
    struct source { DWORD pid; uint64_t start; tt_handle_table t; };
    std::vector<source> others;
    const bool objects = tt_privilege_enabled(20 /* SeDebugPrivilege */);
    size_t self_n = (size_t)tt_handle_enum(NULL, 0, false);
    std::vector<hrec> live;
    bool have_live = false;
    /* Snapshot own handles before scanning /proc so same-process handle storms cannot outrun +0x2000 retries. */
    if (buf && len >= hdr && self_n <= (len - hdr) / esz) {
        size_t want_live = 0;
        if (__builtin_add_overflow(self_n, (size_t)64, &want_live) || !tt::try_vec_grow(live, want_live))
            return ST_NO_MEMORY;
        live_handles(objects, live, self_n);
        have_live = true;
    }
    size_t count = have_live ? live.size() : self_n;
    const uint64_t until = tt_monotonic_100ns() + 20000000;   /* 2 s for those that are starting, together */
    for (const tt_procinfo &p : tt_visible_processes()) {
        source s = { p.pid, 0, {} }; DWORD open;
        if (p.pid == (DWORD)tt_self_pid() || !tt_listed_handle_table(p, &s.start, &s.t, &open, until)) continue;
        if (!tt::try_vec_grow(others, others.size() + 1u)) return ST_NO_MEMORY;
        others.push_back(s); count += open;
    }
    ULONG total;
    auto fits = [&](size_t n) -> int {
        if (n > (size_t)(UINT32_MAX - hdr) / esz) return -2;
        total = hdr + esz * (ULONG)n;
        if (ret && !tt_poke_copy(ret, &total, sizeof total)) return -1;
        if (buf && len >= total) return 1;
        if (buf && len >= (ext ? hdr : 8u)) {
            if (ext) {
                ULONG_PTR h2[2] = { (ULONG_PTR)n, 0 };
                if (!tt_poke_copy(buf, h2, sizeof h2)) return -1;
            } else {
                ULONG cnt = (ULONG)n;
                if (!tt_poke_copy(buf, &cnt, sizeof cnt)) return -1;
            }
        }
        return 0;
    };
    int fit = fits(count);
    if (fit < 0) return fit == -1 ? ST_ACCESS_VIOLATION : ST_NO_MEMORY;
    if (!fit) return ST_INFO_LENGTH_MISMATCH;   /* (the counts are enough to say so) */
    {
        size_t want_all = 0;
        if (__builtin_add_overflow(count, (size_t)64, &want_all) || !tt::try_vec_grow(live, want_all))
            return ST_NO_MEMORY;
    }
    if (!have_live) live_handles(objects, live, self_n);
    for (const source &s : others) remote_handles(s.pid, s.start, s.t, objects, live);
    fit = fits(live.size());
    if (fit < 0) return fit == -1 ? ST_ACCESS_VIOLATION : ST_NO_MEMORY;
    if (!fit) return ST_INFO_LENGTH_MISMATCH;   /* (opened meanwhile) */
    uint8_t *b = (uint8_t *)buf;
    if (!tt_poke_zero(b, total)) return ST_ACCESS_VIOLATION;
    if (ext) {
        ULONG_PTR cnt = (ULONG_PTR)live.size();
        if (!tt_poke_copy(b, &cnt, sizeof cnt)) return ST_ACCESS_VIOLATION;
        for (size_t i = 0; i < live.size(); i++) {
            SYS_HANDLE_ENTRY_EX_ e = {};
            e.Object = (void *)(uintptr_t)live[i].obj;
            e.UniqueProcessId = tt_win_id(live[i].pid);
            e.HandleValue = (ULONG_PTR)live[i].h;
            e.GrantedAccess = live[i].access;
            e.ObjectTypeIndex = live[i].type_idx;
            e.HandleAttributes = live[i].attrs;
            if (!tt_poke_copy(b + hdr + i * esz, &e, sizeof e)) return ST_ACCESS_VIOLATION;
        }
    } else {
        ULONG cnt = (ULONG)live.size();
        if (!tt_poke_copy(b, &cnt, sizeof cnt)) return ST_ACCESS_VIOLATION;
        for (size_t i = 0; i < live.size(); i++) {
            SYS_HANDLE_ENTRY_ e = {};
            e.UniqueProcessId = tt_win_id(live[i].pid);
            e.ObjectTypeIndex = (BYTE)live[i].type_idx;
            e.HandleAttributes = live[i].attrs;
            e.HandleValue = (USHORT)live[i].h;
            e.Object = (void *)(uintptr_t)live[i].obj;
            e.GrantedAccess = live[i].access;
            if (!tt_poke_copy(b + hdr + i * esz, &e, sizeof e)) return ST_ACCESS_VIOLATION;
        }
    }
    return ST_SUCCESS;
}
/* Count live open handles and deduplicated kernel objects per NT object type (or one type when only_idx >= 0).
 * Keeps tt::Ref alive for every seen object until scan end to prevent pointer-reuse ABA on concurrent close.
 * Floors Type >= NT_OBJECT_TYPE_COUNT, Process >= live processes (>= 1), and Thread >= live threads (>= 1). */
static void count_obj_types(ULONG hnd_cnt[NT_OBJECT_TYPE_COUNT], ULONG obj_cnt[NT_OBJECT_TYPE_COUNT], int only_idx = -1)
{
    int nh = tt_handle_enum(NULL, 0, false);
    if (nh > 0) {
        std::vector<HANDLE> hs((size_t)nh + 16);
        int got = tt_handle_enum(hs.data(), (int)hs.size(), false);
        std::vector<tt::Ref> refs;
        refs.reserve((size_t)got);
        std::unordered_set<const tt_object *> seen;
        seen.reserve((size_t)got);
        for (int i = 0; i < got; i++) {
            tt::Ref r = tt::handle(hs[i], 0);
            if (!r) continue;
            int idx = find_obj_type_index(object_type_name(r.get()));
            if (idx < 0 || (only_idx >= 0 && idx != only_idx)) continue;
            hnd_cnt[idx]++;
            if (seen.insert(r.get()).second) {
                obj_cnt[idx]++;
                refs.push_back(std::move(r));
            }
        }
    }
    if (only_idx < 0 || only_idx == 0)
        obj_cnt[0] = std::max(obj_cnt[0], (ULONG)NT_OBJECT_TYPE_COUNT);
    int pidx = find_obj_type_index("Process");
    if (pidx >= 0 && (only_idx < 0 || only_idx == pidx)) {
        ULONG lp = (ULONG)tt_visible_pids().size();
        if (lp < 1) lp = 1;
        obj_cnt[pidx] = std::max(obj_cnt[pidx], lp);
    }
    int tidx = find_obj_type_index("Thread");
    if (tidx >= 0 && (only_idx < 0 || only_idx == tidx)) {
        ULONG lt = 0;
        {
            tt::SysvScopedRdLock rlk(tt_threads_lock);
            for (tt_thread *t = tt_threads; t; t = t->next) if (!t->finished) lt++;
        }
        if (lt < 1) lt = 1;
        obj_cnt[tidx] = std::max(obj_cnt[tidx], lt);
    }
}
namespace tt_alpc { bool port_object_name(const tt_object *o, std::u16string &out); }   /* ntdll_syscalls_ext.cpp */
static NTSTATUS_ nt_query_object(HANDLE h, int cls, void *buf, ULONG len, ULONG *ret)
{
    uint8_t *b = (uint8_t *)buf;
    NTSTATUS pst = 0;
    if (ret && !tt_probe_write_range(ret, sizeof *ret, &pst)) return (NTSTATUS_)pst;
    if (!TT_64 && (cls < 0 || cls > 4)) return ST_INVALID_INFO_CLASS;
    const bool pre_probe = len && (TT_64 || (cls != 0 && cls != 1 && cls != 2));
    /* Probe non-NULL user buffers before handle lookup; Win11 does not fault on NULL before ObReferenceObjectByHandle. */
    if (pre_probe && b && !tt_probe_write_range(b, len, &pst)) return (NTSTATUS_)pst;
    bool is_self_proc = (h == (HANDLE)(LONG_PTR)-1);
    bool is_self_thr = (h == (HANDLE)(LONG_PTR)-2);
    bool is_ptok = tt_is_pseudo_token(h);
    tt::Ref o;
    bool is_user = false, user_desktop = false; char user_name[96]; DWORD user_access = 0, rights = 0; int user_refs = 0;
    auto wow_fail_rl = [&](NTSTATUS_ st) {
        if (!TT_64 && ret) {
            ULONG w = cls == 0 ? 0u : (cls == 1 || cls == 2) ? 0xFFFFFFF8u : 0u;
            if (cls == 0 || cls == 1 || cls == 2) (void)tt_poke_copy(ret, &w, sizeof w);
        }
        return st;
    };
    if (cls != 3) {
        if (is_ptok) {
            if (h == (HANDLE)(LONG_PTR)-5 && (!tt_thread_has_teb() || !tt_current()->imp_token))
                return wow_fail_rl((NTSTATUS_)0xC000007C);   /* STATUS_NO_TOKEN */
        } else if (!is_self_proc && !is_self_thr) {
            tt_nt_ref_rights(h, 0, o, &rights);
            /* window stations and desktops are objects too: every class answers (bug: STATUS_INVALID_HANDLE) */
            if (!o) is_user = tt_user_object_name(h, &user_desktop, user_name, sizeof user_name, &user_access, &user_refs);
            if (!o && !is_user) return wow_fail_rl(ST_INVALID_HANDLE);
        }
    }
    if (pre_probe && !b) return ST_ACCESS_VIOLATION;
    switch (cls) {
    case 0: {   /* ObjectBasicInformation */
        if (len != 56) return wow_fail_rl(ST_INFO_LENGTH_MISMATCH);
        if (!TT_64 && !tt_probe_write_range(b, 56, &pst)) return (NTSTATUS_)pst;
        ULONG sz = 56;
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return ST_ACCESS_VIOLATION;
        /* GrantedAccess: a section's tracked rights, a file's from how its fd was opened (Chromium
         * checks that a "read-only" file handle cannot write) */
        ULONG granted = (is_self_proc || is_self_thr) ? 0x1FFFFFu : is_ptok ? 0x000F01FFu : is_user ? user_access : handle_granted_access(rights, o.get());
        ULONG refs = (is_self_proc || is_self_thr || is_ptok) ? 1u : is_user ? (ULONG)user_refs : (ULONG)o->refs;
        extern bool tt_object_is_permanent(tt_object *o);
        uint8_t hfl = (is_self_proc || is_self_thr || is_ptok || is_user) ? 0u : tt_handle_flags(h);
        ULONG obj_attr = ((hfl & 1u) ? 2u /* OBJ_INHERIT */ : 0u) | ((hfl & 2u) ? 1u /* OBJ_PROTECT_CLOSE */ : 0u) |
                         ((o && tt_object_is_permanent(o.get())) ? 0x10u /* OBJ_PERMANENT */ : 0u);
        ULONG hcnt = (is_self_proc || is_self_thr || is_ptok) ? 1u : is_user ? refs : (ULONG)__atomic_load_n(&o->handles, __ATOMIC_ACQUIRE);
        if (!hcnt) hcnt = 1u;
        ULONG out_bi[14] = { obj_attr, granted, hcnt, refs };
        if (!tt_poke_copy(b, out_bi, sizeof out_bi)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 1: case 2: {   /* ObjectNameInformation / ObjectTypeInformation: UNICODE_STRING + text */
        std::u16string s;
        const char *tname = cls != 2 ? nullptr : is_self_proc ? "Process" : is_self_thr ? "Thread" : is_ptok ? "Token" :
                            is_user ? (user_desktop ? "Desktop" : "WindowStation") : object_type_name(o.get());
        if (cls == 2) s = wide(tname);
        else if (is_user) {
            ULONG session = tt_session_id();
            if (uint8_t *peb = tt_current_peb()) (void)tt_peek_u32(peb + PEB_SessionId, &session);
            /* session 0 has no \Sessions\0 directory: its window stations and plain names are the global ones */
            s = user_desktop ? u"\\" : session ? u"\\Sessions\\" + wide(std::to_string(session)) + u"\\Windows\\WindowStations\\" : u"\\Windows\\WindowStations\\";
            s += wide(user_name);
        }
        else if (o && tt_alpc::port_object_name(o.get(), s)) {}
        else if (o && o->type == TT_OBJ_IOCP && [](const tt_object *io, std::u16string &out) {
            extern bool tt_iocp_object_name(const tt_object *o, std::u16string &out);
            return tt_iocp_object_name(io, out);
        }(o.get(), s)) {}
        else if (o && o->type == TT_OBJ_CUSTOM && o->u.custom.kind == 0x4E544442 && [](const tt_object *db, std::u16string &out) {
            extern bool tt_dbg_object_name(const tt_object *o, std::u16string &out);
            return tt_dbg_object_name(db, out);
        }(o.get(), s)) {}
        else if (o && tt_nt_dir_path(h, s)) {}
        else if (o && o->type == TT_OBJ_KEY) {
            extern LONG tt_reg_key_names(HANDLE h, std::u16string *name, std::u16string *cls, std::u16string *path, int *hive, uint64_t *time);
            std::u16string kname, kcls, kpath; int khive = 0;
            if (LONG e = tt_reg_key_names(h, &kname, &kcls, &kpath, &khive, NULL)) return reg_status(e);
            s = khive == 4 ? u"\\REGISTRY" : (khive == 0 ? u"\\REGISTRY\\MACHINE" : khive == 3 ? u"\\REGISTRY\\A" : u"\\REGISTRY\\USER") + (khive == 1 ? u"\\" + wide(user_sid_string()) : u"") + kpath;
        }
        else if (tt::Malloc<char> fp(o && o->type == TT_OBJ_FILE ? tt_file_path_dup(o.get()) : nullptr); fp) {
            std::u16string w = win_name(fp.get()); s = w.size() > 2 ? tt_fp::nt_path(w) : w;
        }
        else if (o && o->type == TT_OBJ_FILE && o->u.file.nsi) s = u"\\Device\\Nsi";
        else if (o && o->type == TT_OBJ_FILE && o->u.file.ksecdd) s = u"\\Device\\KsecDD";
        else if (o && o->type == TT_OBJ_FILE && cmapi_has(o.get())) s = u"\\Device\\DeviceApi\\CMApi";
        else if (ndis_dev_entry nd; o && o->type == TT_OBJ_FILE && ndis_find(o.get(), &nd)) s = u"\\Device\\" + nd.guid;
        else if (o && o->type == TT_OBJ_FILE && o->u.file.disk) {
            if (o->u.file.disk < 0x100u) {
                s = wide(tt_fp::nt_volume((char)o->u.file.disk));
            } else {
                unsigned arr = (unsigned)(o->u.file.disk - 0x100u);
                int num = (int)arr;
                for (const tt_fp::disk &dk : tt_fp::physical_disks()) {
                    if (dk.arrival == arr) { num = dk.number; break; }
                }
                s = wide("\\Device\\Harddisk" + std::to_string(num) + "\\DR" + std::to_string(num));
            }
        }
        else if ((o && o->type == TT_OBJ_FILE && o->u.file.sock) || (o && o->type == TT_OBJ_SOCKET)) s = u"\\Device\\Afd";
        else if (o && o->type == TT_OBJ_FILE && o->u.file.pipe) {
            std::string pn; bool pdir = false;
            if (tt_pipe_nt_root(h, "", &pn, &pdir)) {
                if (pn.compare(0, 10, "<unnamed>\\") == 0) return (NTSTATUS_)0xC0000039 /* STATUS_OBJECT_PATH_INVALID */;
                if (!pn.empty() && pn[0] == '\\') pn.erase(0, 1);
                s = (pdir && pn.empty() && ::tt_pipe_dir_no_slash_has(o.get()))
                    ? u"\\Device\\NamedPipe"
                    : u"\\Device\\NamedPipe\\" + wide(pn);
            }
        }
        else if (o && o->type == TT_OBJ_FILE && o->u.file.fd < 0 && ::tt_mailslot_any()) {
            ::tt_mailslot_object_name(o.get(), s);
        }
        else if (o && o->type == TT_OBJ_FILE && o->u.file.fd >= 0 && !o->u.file.sock && !o->u.file.comm) {
            struct stat fst{}, nst{};
            if (!fstat(o->u.file.fd, &fst) && S_ISCHR(fst.st_mode) && !stat("/dev/null", &nst) && fst.st_rdev == nst.st_rdev)
                s = u"\\Device\\Null";
        }
        else if (o && o->name) {   /* U+FFFF U+0001 is a NUL in the name, U+FFFF U+FFFF a U+FFFF (ntdll_obj.cpp object_name) */
            /* the canonical name (shobj.cpp tt_pns_translate): "Global\x" in \BaseNamedObjects, "x" in the session's
             * directory (Wine ntdll/tests/om.c); a private namespace's "\1<key>\x" as before */
            std::u16string w = wide(o->name);
            size_t at = 0;
            if (!w.compare(0, 7, u"Global\\")) { s = u"\\BaseNamedObjects\\"; at = 7; }
            else if (!w.empty() && w[0] == 1) s = u"\\BaseNamedObjects\\";
            else {
                ULONG session = tt_session_id();
                if (uint8_t *peb = tt_current_peb()) (void)tt_peek_u32(peb + PEB_SessionId, &session);
                s = session ? u"\\Sessions\\" + wide(std::to_string(session)) + u"\\BaseNamedObjects\\" : u"\\BaseNamedObjects\\";
            }
            for (size_t i = at; i < w.size(); i++)
                if (w[i] == 0xFFFF && i + 1 < w.size() && (w[i + 1] == 1 || w[i + 1] == 0xFFFF)) s += w[++i] == 1 ? u'\0' : u'\xFFFF';
                else s += w[i] == 2 ? u'\\' : w[i];   /* (2: DIR_SEP, ntdll_obj.cpp) */
        }
        ULONG head = cls == 2 ? (ULONG)sizeof(OBJECT_TYPE_INFO_) : (ULONG)sizeof(UNICODE_STRING);
        /* an unnamed object: the UNICODE_STRING alone, no terminator (Win11 26100: 16 / 8 bytes) */
        ULONG text = cls == 1 && s.empty() ? 0u : (ULONG)(s.size() + 1) * 2;
        ULONG raw_total = head + text;
        ULONG total = (cls == 2 && TT_64) ? ((raw_total + 7u) & ~7u) : raw_total;
        /* type information needs the 64-bit size rounded to 8 (WoW64: less the 8 bytes the structure shrinks by), though
         * a 32-bit caller is told the unrounded size on success (Win11 26100 state oracle, wave 930) */
        ULONG fail_rl = (cls == 2 && !TT_64) ? (((104u + text + 7u) & ~7u) - 8u) : total;
        if (len < fail_rl) {
            if (ret && !tt_poke_copy(ret, &fail_rl, sizeof fail_rl)) return ST_ACCESS_VIOLATION;
            if (cls == 1 && b && len >= sizeof(UNICODE_STRING) && o && o->type == TT_OBJ_FILE) return ST_BUFFER_OVERFLOW;
            return ST_INFO_LENGTH_MISMATCH;
        }
        if (ret && !tt_poke_copy(ret, &total, sizeof total)) return ST_ACCESS_VIOLATION;
        if (!TT_64 && (cls == 1 || cls == 2) && !tt_probe_write_range(b, len, &pst)) return (NTSTATUS_)pst;
        WCHAR *p = (WCHAR *)(b + head);
        if (text && !tt_poke_copy(p, s.c_str(), text)) return ST_ACCESS_VIOLATION;
        if (cls == 2) {
            OBJECT_TYPE_INFO_ oti = {};
            oti.TypeName.Length = (USHORT)(s.size() * 2);
            oti.TypeName.MaximumLength = (USHORT)(s.size() * 2 + 2);
            oti.TypeName.Buffer = p;
            int idx = find_obj_type_index(tname);
            if (idx >= 0) {
                ULONG hnd_cnt[NT_OBJECT_TYPE_COUNT] = {}, obj_cnt[NT_OBJECT_TYPE_COUNT] = {};
                count_obj_types(hnd_cnt, obj_cnt, idx);
                ULONG objs = obj_cnt[idx] ? obj_cnt[idx] : 1;
                ULONG hnds = hnd_cnt[idx] ? hnd_cnt[idx] : 1;
                const nt_obj_type_desc &d = nt_object_types[idx];
                oti.TotalNumberOfObjects = objs; oti.TotalNumberOfHandles = hnds;
                oti.HighWaterNumberOfObjects = objs; oti.HighWaterNumberOfHandles = hnds;
                oti.GenericRead = d.gr; oti.GenericWrite = d.gw; oti.GenericExecute = d.gx; oti.GenericAll = d.ga;
                oti.ValidAccessMask = d.valid; oti.TypeIndex = (BYTE)(idx + 2);
            }
            if (!tt_poke_copy(b, &oti, sizeof oti)) return ST_ACCESS_VIOLATION;
        } else {
            UNICODE_STRING u = {};
            u.Length = (USHORT)(s.size() * 2);
            u.MaximumLength = (USHORT)text;
            u.Buffer = s.empty() ? NULL : p;
            if (!tt_poke_copy(b, &u, sizeof u)) return ST_ACCESS_VIOLATION;
        }
        return ST_SUCCESS;
    }
    case 3: {   /* ObjectTypesInformation: ULONG NumberOfTypes + aligned array of OBJECT_TYPE_INFORMATION + TypeNames */
        const ULONG align = (ULONG)(sizeof(ULONG_PTR) - 1);
        ULONG pos = (ULONG)((sizeof(ULONG) + align) & ~align);
        ULONG total = pos;
        for (size_t i = 0; i < NT_OBJECT_TYPE_COUNT; i++) {
            ULONG nb = (ULONG)((strlen(nt_object_types[i].name) + 1) * 2);
            total += (ULONG)sizeof(OBJECT_TYPE_INFO_) + ((nb + align) & ~align);
        }
        if (ret && !tt_poke_copy(ret, &total, sizeof total)) return ST_ACCESS_VIOLATION;
        if (!b || len < total) {
            if (b && len >= sizeof(ULONG)) {
                ULONG cnt = (ULONG)NT_OBJECT_TYPE_COUNT;
                if (!tt_poke_copy(b, &cnt, sizeof cnt)) return ST_ACCESS_VIOLATION;
            }
            return ST_INFO_LENGTH_MISMATCH;
        }
        ULONG hnd_cnt[NT_OBJECT_TYPE_COUNT] = {}, obj_cnt[NT_OBJECT_TYPE_COUNT] = {};
        count_obj_types(hnd_cnt, obj_cnt);
        std::vector<uint8_t> out_buf;
        if (!tt::try_vec_grow(out_buf, total)) return ST_NO_MEMORY;
        out_buf.assign(total, 0);
        ULONG cnt = (ULONG)NT_OBJECT_TYPE_COUNT;
        memcpy(out_buf.data(), &cnt, sizeof cnt);
        for (size_t i = 0; i < NT_OBJECT_TYPE_COUNT; i++) {
            const nt_obj_type_desc &d = nt_object_types[i];
            std::u16string w = wide(d.name);
            ULONG nbytes = (ULONG)(w.size() * 2), maxbytes = nbytes + 2;
            OBJECT_TYPE_INFO_ oti = {};
            oti.TypeName.Length = (USHORT)nbytes;
            oti.TypeName.MaximumLength = (USHORT)maxbytes;
            oti.TypeName.Buffer = (WCHAR *)(b + pos + sizeof(OBJECT_TYPE_INFO_));
            oti.TotalNumberOfObjects = obj_cnt[i];
            oti.TotalNumberOfHandles = hnd_cnt[i];
            oti.HighWaterNumberOfObjects = obj_cnt[i];
            oti.HighWaterNumberOfHandles = hnd_cnt[i];
            oti.GenericRead = d.gr; oti.GenericWrite = d.gw; oti.GenericExecute = d.gx; oti.GenericAll = d.ga;
            oti.ValidAccessMask = d.valid;
            oti.TypeIndex = (BYTE)(i + 2);
            memcpy(out_buf.data() + pos, &oti, sizeof oti);
            memcpy(out_buf.data() + pos + sizeof(OBJECT_TYPE_INFO_), w.c_str(), maxbytes);
            pos += (ULONG)sizeof(OBJECT_TYPE_INFO_) + ((maxbytes + align) & ~align);
        }
        if (!tt_poke_copy(b, out_buf.data(), total)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 4: {   /* ObjectHandleFlagInformation: { BOOLEAN Inherit, ProtectFromClose } */
        ULONG sz = 2;
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return ST_ACCESS_VIOLATION;
        if (len < 2 || !b) return ST_INFO_LENGTH_MISMATCH;
        uint8_t fl = (is_self_proc || is_self_thr || is_ptok || is_user) ? 0 : tt_handle_flags(h);
        uint8_t out_fl[2] = { (uint8_t)((fl & 1u) ? 1 : 0), (uint8_t)((fl & 2u) ? 1 : 0) };
        if (!tt_poke_copy(b, out_fl, 2)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    default: return ST_INVALID_INFO_CLASS;
    }
}
static __attribute__((noinline, cold)) void trace_query_object_fail(NTSTATUS_ st, const void *ra, HANDLE h, int cls, void *, ULONG len, ULONG *ret)
{
    static int n;
    if (!tt_debug || st >= 0) return;
    if ((st == ST_INFO_LENGTH_MISMATCH || st == ST_BUFFER_OVERFLOW) && ret) return;   /* expected two-call size probe */
    const void *caller = tt_sud_unwrap_caller(ra);
    if (tt_code_is_titania(caller)) return;
    if (__atomic_load_n(&n, __ATOMIC_RELAXED) >= 200 || __atomic_fetch_add(&n, 1, __ATOMIC_RELAXED) >= 200) return;
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(caller, c, sizeof c);
    TT_TRACE("NtQueryObject(h=%p, cls=%d, len=%u) -> %#x from %s\n", h, cls, (unsigned)len, (unsigned)st, c);
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS_ traced_query_object_ms(HANDLE h, int cls, void *buf, ULONG len, ULONG *ret, const void *ra)
{
    NTSTATUS_ st = nt_query_object(h, cls, buf, len, ret);
    trace_query_object_fail(st, ra, h, cls, buf, len, ret);
    return st;
}
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_query_object_slow_ms(HANDLE h, int cls, void *buf, ULONG len, ULONG *ret)
{
    return nt_query_object(h, cls, buf, len, ret);
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtQueryObject(HANDLE h, int cls, void *buf, ULONG len, ULONG *ret)
{
    if (__builtin_expect(tt_syscall_record, 0))
        return traced_query_object_ms(h, cls, buf, len, ret, __builtin_return_address(0));
    if ((cls == 0 || cls == 4) && (h == (HANDLE)(LONG_PTR)-1 || h == (HANDLE)(LONG_PTR)-2)) {
        NTSTATUS pst = 0;
        if (__builtin_expect(ret && !tt_probe_write_range(ret, sizeof *ret, &pst), 0)) return (NTSTATUS_)pst;
        const bool pre_probe = len && (TT_64 || cls == 4);
        if (__builtin_expect(pre_probe && buf && !tt_probe_write_range(buf, len, &pst), 0)) return (NTSTATUS_)pst;
        if (__builtin_expect(pre_probe && !buf, 0)) return ST_ACCESS_VIOLATION;
        if (cls == 0) {
            if (__builtin_expect(len != 56, 0)) {
                if (!TT_64 && ret) { static const ULONG k_zero = 0u; (void)tt_poke_copy(ret, &k_zero, sizeof k_zero); }
                return ST_INFO_LENGTH_MISMATCH;
            }
            if (!TT_64 && !tt_probe_write_range(buf, 56, &pst)) return (NTSTATUS_)pst;
            static const ULONG k_sz56 = 56u;
            if (__builtin_expect(ret && !tt_poke_copy(ret, &k_sz56, sizeof k_sz56), 0)) return ST_ACCESS_VIOLATION;
            static const ULONG k_self_bi[14] = { 0u, 0x1FFFFFu, 1u, 1u };
            if (__builtin_expect(!tt_poke_copy(buf, k_self_bi, sizeof k_self_bi), 0)) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        }
        static const ULONG k_sz2 = 2u;
        if (__builtin_expect(ret && !tt_poke_copy(ret, &k_sz2, sizeof k_sz2), 0)) return ST_ACCESS_VIOLATION;
        if (__builtin_expect(len < 2 || !buf, 0)) return ST_INFO_LENGTH_MISMATCH;
        static const uint8_t k_z2[2] = { 0, 0 };
        if (__builtin_expect(!tt_poke_copy(buf, k_z2, sizeof k_z2), 0)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    return nt_query_object_slow_ms(h, cls, buf, len, ret);
}
static WINAPI NTSTATUS_ tt_NtDuplicateObject(HANDLE sp, HANDLE src, HANDLE tp, HANDLE *dst, DWORD access, ULONG attrs, ULONG opts)
{
    NTSTATUS pst = 0;
    if (dst) {
        if (!tt_probe_write_range(dst, sizeof(HANDLE), &pst)) return (NTSTATUS_)pst;
        HANDLE zero = NULL;
        if (!tt_poke_copy(dst, &zero, sizeof zero)) return ST_ACCESS_VIOLATION;   /* Win11 26100 zeroes *dst on entry */
    }
    {
        tt::Ref sp_ref;
        if (NTSTATUS_ st = tt_nt_ref(sp, TT_OBJ_PROCESS, sp_ref)) return st;
    }
    if (tp) {
        tt::Ref tp_ref;
        if (NTSTATUS_ st = tt_nt_ref(tp, TT_OBJ_PROCESS, tp_ref)) return st;
    } else if (dst || !(opts & 1 /* DUPLICATE_CLOSE_SOURCE */)) {
        return ST_INVALID_PARAMETER;
    }
    DWORD saved = tt_get_last_error();
    bool ok = tt_duplicate_handle_internal(sp, src, tp, dst, access, (attrs & 2) != 0, opts);
    NTSTATUS_ st = ok ? ST_SUCCESS : tt_dup_error_status(tt_get_last_error());
    tt_set_last_error(saved);
    return st;
}
extern bool tt_token_pseudo_ref(HANDLE h, void **tok_out, DWORD *err);   /* security.cpp */
extern void tt_token_release(void *t);                                    /* security_access.cpp */
static WINAPI NTSTATUS_ tt_NtCompareObjects(HANDLE h1, HANDLE h2)
{
    enum obj_id_kind { OID_OBJ, OID_SHOBJ, OID_PROC, OID_THR_LOCAL, OID_THR_REMOTE, OID_TOK };
    struct resolved_obj {
        obj_id_kind kind = OID_OBJ;
        uint64_t id = 0;
        tt::Ref ref;
        void *tok_ref = nullptr;
        ~resolved_obj() { if (tok_ref) tt_token_release(tok_ref); }
    };
    auto resolve = [](HANDLE h, resolved_obj &out) -> NTSTATUS_ {
        LONG_PTR v = (LONG_PTR)h;
        if (v == -1) { out.kind = OID_PROC; out.id = (uint64_t)(uint32_t)tt_self_pid(); return ST_SUCCESS; }
        if (v == -2) {
            if (tt_thread_has_teb()) { out.kind = OID_THR_LOCAL; out.id = (uint64_t)(uintptr_t)tt_current(); return ST_SUCCESS; }
            return ST_INVALID_HANDLE;
        }
        if (tt_is_pseudo_token(h)) {
            DWORD err = 0;
            void *tok = nullptr;
            if (!tt_token_pseudo_ref(h, &tok, &err))
                return err == 1008 /* ERROR_NO_TOKEN */ ? (NTSTATUS_)0xC000007C : ST_INVALID_HANDLE;
            out.kind = OID_TOK;
            out.id = (uint64_t)(uintptr_t)tok;
            out.tok_ref = tok;
            return ST_SUCCESS;
        }
        out.ref = tt::handle(h, 0);
        if (!out.ref) return ST_INVALID_HANDLE;
        tt_object *o = out.ref.get();
        if (o->type == TT_OBJ_PROCESS) {
            out.kind = OID_PROC;
            out.id = (uint64_t)(uint32_t)o->u.process.pid;
        } else if (o->type == TT_OBJ_THREAD) {
            if (o->u.thread.t) {
                out.kind = OID_THR_LOCAL;
                out.id = (uint64_t)(uintptr_t)o->u.thread.t;
            } else if (o->u.thread.tid) {
                uint32_t pid = o->u.thread.proc ? (uint32_t)o->u.thread.proc->u.process.pid : 0u;
                out.kind = OID_THR_REMOTE;
                out.id = ((uint64_t)pid << 32) | (uint64_t)o->u.thread.tid;
            } else {
                out.kind = OID_OBJ;
                out.id = (uint64_t)(uintptr_t)o;
            }
        } else if (o->type == TT_OBJ_CUSTOM && o->u.custom.kind == 'K') {
            out.kind = OID_TOK;
            out.id = (uint64_t)(uintptr_t)o->u.custom.data;
        } else if (tt_shobj *sh = __atomic_load_n(&o->sh, __ATOMIC_ACQUIRE)) {
            out.kind = OID_SHOBJ;
            out.id = sh->id;
        } else {
            out.kind = OID_OBJ;
            out.id = (uint64_t)(uintptr_t)o;
        }
        return ST_SUCCESS;
    };
    resolved_obj r1, r2;
    if (NTSTATUS_ st = resolve(h1, r1)) return st;
    if (NTSTATUS_ st = resolve(h2, r2)) return st;
    if (r1.ref && r2.ref && r1.ref.get() == r2.ref.get()) return ST_SUCCESS;
    return (r1.kind == r2.kind && r1.id == r2.id) ? ST_SUCCESS : ST_NOT_SAME_OBJECT;
}
static WINAPI __attribute__((no_stack_protector)) NTSTATUS_ tt_NtWaitForMultipleObjects(ULONG n, const HANDLE *hs, int type, BOOLEAN alertable, const LONGLONG *t)
{
    if (n == 0 || n > 64) return (NTSTATUS_)0xC00000EF;   /* STATUS_INVALID_PARAMETER_1 */
    if (type != 0 && type != 1) return (NTSTATUS_)0xC00000F1;   /* STATUS_INVALID_PARAMETER_3 */
    uintptr_t ha = (uintptr_t)hs, umax = tt_probe_user_max();
    size_t hbytes = (size_t)n * sizeof(HANDLE);
    if (!ha || ha > umax || ha + hbytes - 1 < ha || ha + hbytes - 1 > umax) return ST_ACCESS_VIOLATION;
    HANDLE local_hs[64];
    for (ULONG i = 0; i < n; i++) {
        void *hv = NULL;
        if (!tt_peek_ptr(hs + i, &hv))
            return tt_peek_fault_vm == 1 ? (NTSTATUS_)0x80000001 : ST_ACCESS_VIOLATION;
        local_hs[i] = (HANDLE)hv;
    }
    return (NTSTATUS_)tt_wait_multi_nt(n, local_hs, type == 0 /* WaitAll */, alertable, t);
}
static WINAPI __attribute__((noinline, cold)) void trace_direct_wait_single(NTSTATUS_ st, const void *ra, HANDLE h, BOOLEAN alertable, const LONGLONG *t)
{
    if (!tt_debug) return;
    const void *caller = tt_sud_unwrap_caller(ra);
    if (caller == ra) return;   /* direct raw syscall (SUD) only */
    static unsigned wfso_n[64];
    extern bool tt_trace_budget(unsigned *n, const char *what);
    if (!tt_trace_budget(&wfso_n[(unsigned)st % 64u], "NtWaitForSingleObject direct")) return;
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(caller, c, sizeof c);
    TT_TRACE("NtWaitForSingleObject(h=%p, alertable=%u, t=%p) -> %#x from %s\n",
             h, (unsigned)alertable, (const void *)t, (unsigned)st, c);
}
static WINAPI __attribute__((no_stack_protector)) NTSTATUS_ tt_NtWaitForSingleObject(HANDLE h, BOOLEAN alertable, const LONGLONG *t)
{
    return TT_TRACED(tt_wait_single_nt, trace_direct_wait_single, h, alertable, t);
}
/* events, mutants, semaphores, timers, keyed events: src/ntdll_obj.cpp */

/* ================================================================== virtual memory */

/* NtAllocateVirtualMemory: src/ntdll_vm.cpp */
/* another process's memory (the handle's rights checked here): through its handle broker, as VirtualFreeEx & co.
 * (review 145 F4: these ignored the handle and changed the caller's memory). *pid 0: ours */
static NTSTATUS_ vm_target(HANDLE p, DWORD need, pid_t *pid)
{
    if (p == (HANDLE)(LONG_PTR)-1) { *pid = 0; return ST_SUCCESS; }
    tt::Ref r;
    if (NTSTATUS_ st = tt_nt_ref(p, TT_OBJ_PROCESS, r)) return st;
    DWORD e = tt_vm_target(p, need, pid);
    return e == ERROR_INVALID_HANDLE ? ST_INVALID_HANDLE : e ? (NTSTATUS_)0xC0000022 /* STATUS_ACCESS_DENIED */ : ST_SUCCESS;
}
static WINAPI NTSTATUS_ nt_free_virtual_memory_impl(HANDLE p, void **base, SIZE_T *size, ULONG type, bool probe_guest)
{
    if (probe_guest) {
        NTSTATUS pst = 0;
        if (!tt_probe_write_range(base, sizeof *base, &pst) || !tt_probe_write_range(size, sizeof *size, &pst))
            return (NTSTATUS_)pst;
    } else if (!base || !size) {
        return ST_ACCESS_VIOLATION;
    }
    void *req_base = NULL;
    SIZE_T req_size = 0;
    if (!tt_peek_copy(&req_base, base, sizeof req_base) || !tt_peek_copy(&req_size, size, sizeof req_size))
        return ST_ACCESS_VIOLATION;
    pid_t pid;
    if (NTSTATUS_ st = vm_target(p, 0x8 /* PROCESS_VM_OPERATION */, &pid)) return st;
    SIZE_T n = req_size;
    if (pid) {
        uint64_t wb_b = 0, wb_s = 0; NTSTATUS ntst = 0;
        DWORD err = tt_hbroker_vm(pid, TT_VM_FREE, (uintptr_t)req_base, n, type, 0, 0, &wb_b, NULL, &ntst, &wb_s);
        if (err) return ntst ? (NTSTATUS_)ntst : tt_vm_status(err, TT_VM_FREE);
        void *out_b = (void *)(uintptr_t)wb_b;
        SIZE_T out_s = (SIZE_T)wb_s;
        if (!tt_poke_copy(base, &out_b, sizeof out_b) || !tt_poke_copy(size, &out_s, sizeof out_s))
            return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    void *out_b = NULL; SIZE_T out_s = 0;
    NTSTATUS_ st = tt_virtual_free(req_base, n, type, &out_b, &out_s);
    if (!st) {
        uintptr_t fb = (uintptr_t)out_b, fe = fb + out_s;
        auto overlaps = [&](const void *ptr, size_t sz) {
            uintptr_t a = (uintptr_t)ptr, e = a + sz;
            return out_s && a < fe && e > fb;
        };
        if (overlaps(base, sizeof *base) || overlaps(size, sizeof *size)) return ST_ACCESS_VIOLATION;
        if (!tt_poke_copy(base, &out_b, sizeof out_b) || !tt_poke_copy(size, &out_s, sizeof out_s))
            return ST_ACCESS_VIOLATION;
    }
    return st;
}
extern WINAPI BOOL tt_virtual_free_fast_ms(void *addr, SIZE_T size, DWORD type, void **out_base, SIZE_T *out_size);   /* kernel32_vm.cpp */
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_free_virtual_memory_slow_ms(HANDLE p, void **base, SIZE_T *size, ULONG type)
{
    return nt_free_virtual_memory_impl(p, base, size, type, true);
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtFreeVirtualMemory(HANDLE p, void **base, SIZE_T *size, ULONG type)
{
    if (__builtin_expect(p == (HANDLE)(LONG_PTR)-1 && tt_debug <= 1 &&
                         (type == 0x4000u /* MEM_DECOMMIT */ || type == 0x8000u /* MEM_RELEASE */), 1)) {
        NTSTATUS pst = ST_ACCESS_VIOLATION;
        if (__builtin_expect(!tt_probe_write_range(base, sizeof *base, &pst) ||
                             !tt_probe_write_range(size, sizeof *size, &pst), 0))
            return (NTSTATUS_)pst;
        void *lb = NULL, *ls_raw = NULL;
        if (__builtin_expect(tt_peek_ptr(base, &lb) && tt_peek_ptr(size, &ls_raw), 1)) {
            SIZE_T ls = (SIZE_T)(uintptr_t)ls_raw;
            if (lb != NULL && (type == 0x4000u || ls == 0)) {
                void *out_b = NULL;
                SIZE_T out_s = 0;
                if (__builtin_expect(tt_virtual_free_fast_ms(lb, ls, type, &out_b, &out_s), 1)) {
                    uintptr_t fb = (uintptr_t)out_b, fe = fb + out_s;
                    uintptr_t ba = (uintptr_t)base, sa = (uintptr_t)size;
                    if (__builtin_expect(out_s && ((ba < fe && ba + sizeof *base > fb) ||
                                                   (sa < fe && sa + sizeof *size > fb)), 0))
                        return ST_ACCESS_VIOLATION;
                    if (__builtin_expect(tt_poke(base, out_b) && tt_poke(size, out_s), 1))
                        return ST_SUCCESS;
                    return ST_ACCESS_VIOLATION;
                }
            }
        }
    }
    return nt_free_virtual_memory_slow_ms(p, base, size, type);
}
/* tr_base, tr_size (the caller's range) and ra: for the trace lines only */
static inline __attribute__((always_inline)) NTSTATUS_ nt_protect_virtual_memory(HANDLE p, void **base, SIZE_T *size, ULONG prot, ULONG *old,
                                                                                 void **tr_base = nullptr, SIZE_T *tr_size = nullptr, const void *ra = nullptr)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(base, sizeof *base, &pst) ||
        !tt_probe_write_range(size, sizeof *size, &pst) ||
        !tt_probe_write_range(old, sizeof *old, &pst))
        return (NTSTATUS_)pst;
    void *req_base = nullptr;
    SIZE_T req_size = 0;
    if (!tt_peek_copy(&req_base, base, sizeof req_base) || !tt_peek_copy(&req_size, size, sizeof req_size))
        return ST_ACCESS_VIOLATION;
    if (tr_base) { *tr_base = req_base; *tr_size = req_size; }
    pid_t pid;
    if (NTSTATUS_ st = vm_target(p, 0x8 /* PROCESS_VM_OPERATION */, &pid)) return st;
    extern uintptr_t tt_max_app_address(void);
    uintptr_t max = tt_max_app_address();
    const bool past = (uintptr_t)req_base > max || req_size > max - (uintptr_t)req_base + 1;   /* (32-bit: VirtualProtect's own answers) */
    if (!req_size || (past && (TT_64 || pid))) {
        if (!TT_64 && !req_size && !pid) { ULONG z = 0; (void)tt_poke_copy(old, &z, sizeof z); }   /* (WoW64: sweep111 q1440.vm.*.NtProtectVirtualMemory.*.0) */
        return ST_INVALID_PARAMETER;
    }
    extern bool tt_valid_protect_prot(DWORD p);   /* kernel32_vm.cpp */
    if (!tt_valid_protect_prot(prot) || ((prot & 0x100) && (prot & 0xFF) == 0x01))
        return (NTSTATUS_)0xC0000045;   /* STATUS_INVALID_PAGE_PROTECTION, any process */
    uintptr_t aligned_base = (uintptr_t)req_base & ~0xFFFul;
    SIZE_T aligned_size = past ? req_size : (((uintptr_t)req_base + req_size + 0xFFFul) & ~0xFFFul) - aligned_base;
    ULONG out_old = 0;
    auto refused_old = [old] { ULONG noacc = 1 /* PAGE_NOACCESS */; (void)tt_poke_copy(old, &noacc, sizeof noacc); };
    if (pid) {
        uint64_t o = 0; NTSTATUS ntst = 0;
        DWORD err = tt_hbroker_vm(pid, TT_VM_PROTECT, aligned_base, aligned_size, 0, prot, 0, &o, NULL, &ntst);
        if (err) {
            if (ntst == (NTSTATUS)0xC0000018 || o) refused_old();
            return ntst ? (NTSTATUS_)ntst : tt_vm_status(err, TT_VM_PROTECT);
        }
        out_old = (ULONG)o;
    } else {
        DWORD o = 0;
        extern NTSTATUS tt_virtual_protect_nt_from(void *addr, SIZE_T size, DWORD prot, DWORD *old, const void *caller);
        NTSTATUS st = tt_virtual_protect_nt_from((void *)aligned_base, aligned_size, prot, &o, ra);
        if (st) {
            if (st == (NTSTATUS)0xC0000018 /* STATUS_CONFLICTING_ADDRESSES */ || o /* PAGE_NOACCESS: a refusal */) refused_old();
            return (NTSTATUS_)st;
        }
        out_old = (ULONG)o;
    }
    /* the outputs were probed up front; one on a page just made read-only or PAGE_GUARD is skipped: the protection
     * changed, so success, as VirtualProtect and Windows (bug: STATUS_ACCESS_VIOLATION for a change that stood) */
    extern void tt_protect_put_out(void *dst, const void *src, size_t n, const void *a, size_t len, DWORD prot);   /* kernel32_vm.cpp */
    void *wb_base = (void *)aligned_base;
    const void *range = pid ? nullptr : wb_base;   /* (another process's range is not ours) */
    tt_protect_put_out(base, &wb_base, sizeof wb_base, range, pid ? 0 : aligned_size, prot);
    tt_protect_put_out(size, &aligned_size, sizeof aligned_size, range, pid ? 0 : aligned_size, prot);
    tt_protect_put_out(old, &out_old, sizeof out_old, range, pid ? 0 : aligned_size, prot);
    return ST_SUCCESS;
}
static int protect_vm_fail_n;
static __attribute__((noinline, cold)) void trace_protect_vm_fail(HANDLE p, void *base, SIZE_T size, ULONG prot, NTSTATUS_ st, const void *ra)
{
    if (__atomic_load_n(&protect_vm_fail_n, __ATOMIC_RELAXED) >= 200) return;
    const void *caller = tt_sud_unwrap_caller(ra);
    if (tt_code_is_titania(caller)) return;
    if (__atomic_fetch_add(&protect_vm_fail_n, 1, __ATOMIC_RELAXED) >= 200) return;
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(caller, c, sizeof c);
    TT_TRACE("NtProtectVirtualMemory(h=%p, base=%p, size=%#zx, prot=%#x) -> %#x from %s\n",
             p, base, (size_t)size, (unsigned)prot, (unsigned)st, c);
}
static uintptr_t trace_decode_hook_jmp(const uint8_t *at)
{
    uint8_t b[20] = {};
    for (size_t i = 0; i < sizeof b; i++) {
        if (!tt_peek_u8(at + i, &b[i])) return 0;
    }
    size_t k = 0;
    while (k < 4 && (b[k] == 0x90 || b[k] == 0x66)) k++;
    const uint8_t *c = b + k, *pc = at + k;
    if (c[0] == 0xE9) {
        int32_t d = 0; memcpy(&d, c + 1, 4);
        return (uintptr_t)(pc + 5 + (intptr_t)d);
    }
    if (c[0] == 0xFF && c[1] == 0x25) {
        int32_t d = 0; memcpy(&d, c + 2, 4);
#ifdef __x86_64__
        const void *slot = pc + 6 + (intptr_t)d;
#else
        const void *slot = (const void *)(uintptr_t)(uint32_t)d;
#endif
        size_t to = 0;
        if (tt_peek_word((const size_t *)slot, &to)) return (uintptr_t)to;
        return 0;
    }
#ifdef __x86_64__
    if ((c[0] == 0x48 && c[1] == 0xB8 && c[10] == 0xFF && c[11] == 0xE0) ||
        (c[0] == 0x49 && c[1] == 0xBB && c[10] == 0x41 && c[11] == 0xFF && c[12] == 0xE3)) {
        uintptr_t to = 0; memcpy(&to, c + 2, 8);
        return to;
    }
#endif
    return 0;
}
static __attribute__((noinline, cold)) void trace_protect_vm_ntdll(void *base, SIZE_T size, ULONG prot, NTSTATUS_ st, const void *ra)
{
    static const uint8_t *ntdll_lo, *ntdll_hi;
    const uint8_t *lo = __atomic_load_n(&ntdll_lo, __ATOMIC_ACQUIRE);
    const uint8_t *hi = __atomic_load_n(&ntdll_hi, __ATOMIC_RELAXED);
    if (!lo) {
        tt::with_module_by_name("ntdll", [&](tt_module *m) {
            if (m && m->base && m->size) { lo = m->base; hi = m->base + m->size; }
        });
        if (lo) {
            __atomic_store_n(&ntdll_hi, hi, __ATOMIC_RELAXED);
            __atomic_store_n(&ntdll_lo, lo, __ATOMIC_RELEASE);
        }
    }
    if (lo && ((const uint8_t *)base < lo || (const uint8_t *)base >= hi)) return;
    tt::module_loc loc = tt::locate_module_by_addr(base);
    if (!loc.found || strcasecmp(loc.name, "ntdll.dll")) return;
    static unsigned pvm_ntdll_n;
    extern bool tt_trace_budget(unsigned *n, const char *what);
    if (!tt_trace_budget(&pvm_ntdll_n, "NtProtectVirtualMemory ntdll")) return;
    uint32_t target_rva = (uint32_t)((const uint8_t *)base - loc.base);
    char best_name[96] = "(no-export)";
    uint32_t best_off = target_rva;
    uint32_t lfanew = 0, ed_rva = 0, ed_sz = 0, nnames = 0, names_rva = 0, funcs_rva = 0, ords_rva = 0;
    if (tt_peek_u32(loc.base + 0x3c, &lfanew) && lfanew < 0x1000u) {
        const uint8_t *opt = loc.base + lfanew + 24;
        uint32_t dd_off = TT_64 ? 112u : 96u;
        if (tt_peek_u32(opt + dd_off, &ed_rva) && tt_peek_u32(opt + dd_off + 4, &ed_sz) && ed_rva && ed_sz >= 40u) {
            const uint8_t *ed = loc.base + ed_rva;
            if (tt_peek_u32(ed + 24, &nnames) && tt_peek_u32(ed + 28, &funcs_rva) &&
                tt_peek_u32(ed + 32, &names_rva) && tt_peek_u32(ed + 36, &ords_rva) && nnames <= 8192u) {
                uint32_t best_name_rva = 0;
                for (uint32_t i = 0; i < nnames; i++) {
                    uint32_t nr = 0, fr = 0;
                    uint16_t ord = 0;
                    if (!tt_peek_u32(loc.base + names_rva + i * 4, &nr) ||
                        !tt_peek_u16(loc.base + ords_rva + i * 2, &ord) ||
                        !tt_peek_u32(loc.base + funcs_rva + (uint32_t)ord * 4, &fr))
                        break;
                    if (fr <= target_rva && target_rva - fr <= best_off) {
                        best_off = target_rva - fr;
                        best_name_rva = nr;
                        if (best_off == 0) break;
                    }
                }
                if (best_name_rva) {
                    size_t k = 0;
                    for (; k + 1 < sizeof best_name; k++) {
                        uint8_t ch = 0;
                        if (!tt_peek_u8(loc.base + best_name_rva + k, &ch) || !ch) break;
                        best_name[k] = (char)ch;
                    }
                    best_name[k] = 0;
                }
            }
        }
    }
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(tt_sud_unwrap_caller(ra), c, sizeof c);
    char hook_info[224] = "";
    if (st >= 0 && ((prot & 0xFFu) == 0x20u /* PAGE_EXECUTE_READ */ || (prot & 0xFFu) == 0x40u /* PAGE_EXECUTE_READWRITE */)) {
        const uint8_t *exp_at = best_off <= 16u ? (loc.base + (target_rva - best_off)) : (const uint8_t *)base;
        uintptr_t to1 = trace_decode_hook_jmp(exp_at);
        if (to1 && !tt_code_is_titania((const void *)to1)) {
            char t1[96], t2[96];
            tt_code_name((const void *)to1, t1, sizeof t1);
            uintptr_t to2 = trace_decode_hook_jmp((const uint8_t *)to1);
            if (to2 && to2 != to1 && !tt_code_is_titania((const void *)to2)) {
                tt_code_name((const void *)to2, t2, sizeof t2);
                snprintf(hook_info, sizeof hook_info, " hook=%s->%s", t1, t2);
            } else {
                snprintf(hook_info, sizeof hook_info, " hook=%s", t1);
            }
        }
    }
    TT_TRACE("NtProtectVirtualMemory(ntdll: base=%p size=%#zx prot=%#x -> %#x) nearest=%s+%#x%s from %s\n",
             base, (size_t)size, (unsigned)prot, (unsigned)st, best_name, (unsigned)best_off, hook_info, c);
}
static TT_COLD_FN NTSTATUS_ traced_protect_vm(HANDLE p, void **base, SIZE_T *size, ULONG prot, ULONG *old, const void *ra)
{
    void *tr_base = nullptr;
    SIZE_T tr_size = 0;
    NTSTATUS_ st = nt_protect_virtual_memory(p, base, size, prot, old, &tr_base, &tr_size, ra);
    if (tt_debug && st < 0) trace_protect_vm_fail(p, tr_base, tr_size, prot, st, ra);
    if (tt_debug >= 2 && tr_base) trace_protect_vm_ntdll(tr_base, tr_size, prot, st, ra);
    return st;
}
extern WINAPI NTSTATUS tt_virtual_protect_fast_ms(void *addr, SIZE_T size, DWORD prot,
                                                  DWORD *old_out, void **out_base, SIZE_T *out_size);   /* kernel32_vm.cpp */
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_protect_virtual_memory_slow_ms(HANDLE p, void **base, SIZE_T *size, ULONG prot, ULONG *old, const void *ra)
{
    if (__builtin_expect(tt_syscall_record &&
                         (tt_debug >= 2 || tt_trace_syscalls || (prot & 0xF0u) ||
                          __atomic_load_n(&protect_vm_fail_n, __ATOMIC_RELAXED) < 200), 0))
        return traced_protect_vm(p, base, size, prot, old, ra);
    return nt_protect_virtual_memory(p, base, size, prot, old);
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtProtectVirtualMemory(HANDLE p, void **base, SIZE_T *size, ULONG prot, ULONG *old)
{
    if (__builtin_expect(p == (HANDLE)(LONG_PTR)-1 &&
                         (!tt_syscall_record || (tt_debug < 2 && !tt_trace_syscalls)) &&
                         prot - 1 < 0x80 && !(prot & (prot - 1)) &&
                         (prot & 0xFF) != 0x08 && (prot & 0xFF) != 0x80, 1)) {
        NTSTATUS pst = ST_ACCESS_VIOLATION;
        if (__builtin_expect(!tt_probe_write_range(base, sizeof *base, &pst) ||
                             !tt_probe_write_range(size, sizeof *size, &pst) ||
                             !tt_probe_write_range(old, sizeof *old, &pst), 0))
            return (NTSTATUS_)pst;
        void *lb = NULL, *ls_raw = NULL;
        if (__builtin_expect(tt_peek_ptr(base, &lb) && tt_peek_ptr(size, &ls_raw), 1)) {
            SIZE_T ls = (SIZE_T)(uintptr_t)ls_raw;
            if (ls != 0 && ls <= 0x10000u) {
                DWORD old_val = 0;
                void *wb_base = NULL;
                SIZE_T wb_size = 0;
                NTSTATUS st = tt_virtual_protect_fast_ms(lb, ls, prot, &old_val, &wb_base, &wb_size);
                if (__builtin_expect(st == 0, 1)) {
                    (void)tt_poke(base, wb_base);
                    (void)tt_poke(size, wb_size);
                    (void)tt_poke(old, (ULONG)old_val);
                    return ST_SUCCESS;
                }
                if (st < 0 && !tt_debug) return (NTSTATUS_)st;
            }
        }
    }
    return nt_protect_virtual_memory_slow_ms(p, base, size, prot, old, __builtin_return_address(0));
}
ULONG tt_vm_region_type(const void *addr, DWORD type);   /* kernel32_ext.cpp */
#ifdef __x86_64__
bool tt_k32_wow64_host_mod_at(HANDLE p, pid_t pid, const void *addr,
                              uintptr_t *base_out, SIZE_T *size_out,
                              WCHAR *wpath_out, size_t wpath_cap,
                              void *mbi_out);            /* kernel32_ext.cpp */
#endif
/* NtQueryVirtualMemory: MemoryBasicInformation (0), MemoryMappedFilenameInformation / the section name (2),
 * MemoryRegionInformation (3), MemoryWorkingSetInformation (1) and MemoryWorkingSetExInformation (4); Wine's unix-library classes (1000+).
 * Bug: only class 0; a short buffer and an address beyond user space were both STATUS_INVALID_PARAMETER. */
static WINAPI NTSTATUS_ nt_query_virtual_memory(HANDLE p, const void *base, int cls, void *buf, SIZE_T len, SIZE_T *ret, bool probe_guest = true)
{
    if (probe_guest && ret) {
        NTSTATUS pst = 0;
        if (!tt_probe_write_range(ret, sizeof *ret, &pst)) return (NTSTATUS_)pst;
    }
    struct MBI_ { void *BaseAddress, *AllocationBase; DWORD AllocationProtect; TT_PAD64(pad0) SIZE_T RegionSize; DWORD State, Protect, Type; TT_PAD64(pad1) };
    struct MRI { void *AllocationBase; ULONG AllocationProtect, RegionType; SIZE_T RegionSize, CommitSize; ULONG_PTR PartitionId, NodePreference; };
    struct MII { void *ImageBase; SIZE_T SizeOfImage; ULONG ImageFlags; TT_PAD64(pad) };
    static_assert(sizeof(MRI) == (TT_64 ? 0x30 : 0x1C) && offsetof(MRI, PartitionId) == (TT_64 ? 0x20 : 0x14), "MEMORY_REGION_INFORMATION");
    static_assert(sizeof(MII) == (TT_64 ? 24 : 12), "MEMORY_IMAGE_INFORMATION");
    const NTSTATUS_ LENGTH_MISMATCH = (NTSTATUS_)0xC0000004, INVALID_ADDRESS = (NTSTATUS_)0xC0000141;

    /* Win11 10.0.26100 validates class and minimum buffer length before handle resolution and buffer probe
     * (except cls=2 variable-length mapped filename and cls=12 null-base check). */
    SIZE_T min_len = 0;
    bool valid_cls = true;
    switch (cls) {
    case 0: case 8: min_len = sizeof(MBI_); break;
    case 1:         min_len = sizeof(ULONG_PTR); break;
    case 2:         min_len = 0; break;
    case 3: case 7: min_len = TT_64 ? offsetof(MRI, CommitSize) : sizeof(MRI); break;   /* (WoW64: the whole structure) */
    case 4:         min_len = 2 * sizeof(void *); break;
    case 5:         if (!TT_64) valid_cls = false; else min_len = sizeof(SIZE_T); break;
    case 6:         min_len = sizeof(MII); break;
    case 10:        if (TT_64) valid_cls = false; else min_len = sizeof(MRI); break;
    case 11: case 14: if (!TT_64) valid_cls = false; else min_len = 16; break;
    case 12:        if (!TT_64) valid_cls = false; break;
    case 13:        return TT_64 ? ST_NOT_SUPPORTED : ST_INVALID_INFO_CLASS;
    default:        if (cls < 1000) valid_cls = false; break;
    }
    if (!valid_cls) return ST_INVALID_INFO_CLASS;
    if (tt_is_pseudo_handle(p) && p != (HANDLE)(LONG_PTR)-1) return ST_OBJECT_TYPE_MISMATCH;
    if (min_len && len < min_len) return LENGTH_MISMATCH;
    auto poke_ret = [&](SIZE_T v) -> bool { return !ret || tt_poke_copy(ret, &v, sizeof v); };
    if (!TT_64 && cls == 10) {
        if (!poke_ret(sizeof(MRI))) return ST_ACCESS_VIOLATION;
        return ST_INVALID_INFO_CLASS;
    }
    if (TT_64 && cls == 12 && base != nullptr) return ST_INVALID_PARAMETER;
    if (TT_64 && cls == 14 && base == nullptr) return ST_INVALID_PARAMETER;

    auto probe_out = [&]() -> NTSTATUS_ {
        if (!len) return ST_SUCCESS;
        if (probe_guest) { NTSTATUS pst = 0; if (!tt_probe_write_range(buf, len, &pst)) return (NTSTATUS_)pst; }
        else if (!buf) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    };
    if (TT_64 || (cls != 2 && cls != 3 && cls != 6 && cls != 7 && cls != 8)) {
        if (NTSTATUS_ pst = probe_out()) return pst;
    }
    auto wow_rl = [&](SIZE_T v) { if (!TT_64 && ret) (void)tt_poke_copy(ret, &v, sizeof v); };
    pid_t pid;
    /* the working set also needs PROCESS_VM_READ; MemoryBasicInformation (0) accepts QUERY_LIMITED too (Win11 26100) */
    extern NTSTATUS tt_vm_target_nt_any(HANDLE p, DWORD need, pid_t *pid);
    NTSTATUS_ qvm_st = cls == 0 ? (NTSTATUS_)tt_vm_target_nt_any(p, 0x1400u, &pid)
                                : vm_target(p, cls == 1 ? 0x410 : 0x400 /* PROCESS_QUERY_INFORMATION */, &pid);
    if (NTSTATUS_ st = qvm_st) {
        if (!TT_64) {
            if (cls == 2) wow_rl((SIZE_T)0xFFFFFFF8u);
            else if (cls == 0 || cls == 3 || cls == 7 || cls == 8) wow_rl(sizeof(MRI));
            else if (cls == 6) wow_rl(sizeof(MII));
        }
        return st;
    }
    if (TT_64 && cls == 11) return LENGTH_MISMATCH;
    if (TT_64 && cls == 12) return poke_ret(0) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
    if (TT_64 && cls == 14) return ST_INVALID_PARAMETER;

    auto put_mri = [&](const MRI &o) -> NTSTATUS_ {
        SIZE_T n = len >= sizeof(MRI) ? sizeof(MRI) : len - len % sizeof(ULONG_PTR);   /* the whole fields that fit */
        if (!TT_64) if (NTSTATUS_ pst = probe_out()) return pst;
        if (n && !tt_poke_copy(buf, &o, n)) return ST_ACCESS_VIOLATION;
        if (!poke_ret(n)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    };
    if (pid) {   /* another process */
        switch (cls) {
        case 0: case 8: {
#ifdef __x86_64__
            if ((uintptr_t)base >= UINT64_C(0x100000000)) {
                MBI_ m;
                if (tt_k32_wow64_host_mod_at(p, pid, base, nullptr, nullptr, nullptr, 0, &m)) {
                    if (!tt_poke_copy(buf, &m, sizeof m) || !poke_ret(sizeof(MBI_))) return ST_ACCESS_VIOLATION;
                    return ST_SUCCESS;
                }
            }
#endif
            tt_vm_mbi v;
            extern DWORD tt_vm_query_other(pid_t pid, uintptr_t a, tt_vm_mbi *v);   /* kernel32_ext.cpp */
            if (NTSTATUS_ st = tt_vm_status(tt_vm_query_other(pid, (uintptr_t)base, &v), TT_VM_QUERY)) return st;
            MBI_ m;
            if (!tt_vm_mbi_native(v, &m)) return ST_INVALID_PARAMETER;
            if (!TT_64 && cls == 8) if (NTSTATUS_ pst = probe_out()) return pst;
            if (!tt_poke_copy(buf, &m, sizeof m) || !poke_ret(sizeof(MBI_))) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        }
        case 1: {   /* MemoryWorkingSetInformation on remote process */
            ULONG_PTR cnt = 1024;
            if (len < (cnt + 1) * sizeof(ULONG_PTR)) {
                if (!tt_poke_copy(buf, &cnt, sizeof cnt)) return ST_ACCESS_VIOLATION;
                return LENGTH_MISMATCH;
            }
            ULONG_PTR z = 0;
            if (!tt_poke_copy(buf, &z, sizeof z) || !poke_ret(sizeof(ULONG_PTR))) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        }
        case 2: {
#ifdef __x86_64__
            if ((uintptr_t)base >= UINT64_C(0x100000000)) {
                std::vector<WCHAR> wpath(4096);
                if (tt_k32_wow64_host_mod_at(p, pid, base, nullptr, nullptr, wpath.data(), wpath.size(), nullptr)) {
                    std::u16string nt = tt_fp::nt_path(std::u16string((const char16_t *)wpath.data()));
                    if (nt.empty()) return INVALID_ADDRESS;
                    SIZE_T n = nt.size();
                    SIZE_T need = sizeof(UNICODE_STRING) + (n + 1) * sizeof(WCHAR);
                    if ((n + 1) * sizeof(WCHAR) > 0xFFFFu) return ST_INVALID_PARAMETER;
                    if (!poke_ret(need)) return ST_ACCESS_VIOLATION;
                    if (len < sizeof(UNICODE_STRING)) return LENGTH_MISMATCH;
                    if (len < need) return (NTSTATUS_)0x80000005;   /* STATUS_BUFFER_OVERFLOW */
                    UNICODE_STRING us = {};
                    us.Length = (USHORT)(n * sizeof(WCHAR)); us.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
                    us.Buffer = (WCHAR *)((char *)buf + sizeof(UNICODE_STRING));
                    if (!tt_poke_copy(buf, &us, sizeof us) ||
                        !tt_poke_copy((char *)buf + sizeof(UNICODE_STRING), nt.c_str(), (n + 1) * sizeof(WCHAR)))
                        return ST_ACCESS_VIOLATION;
                    return ST_SUCCESS;
                }
            }
#endif
            std::string u8;
            if (NTSTATUS_ st = (NTSTATUS_)tt_hbroker_vm_mapped_name(pid, (uint64_t)(uintptr_t)base, &u8)) {
                if (!TT_64) wow_rl((SIZE_T)0xFFFFFFF8u);
                return st;
            }
            WCHAR *ws = tt_u2w(u8.c_str(), (int)u8.size());
            if (!ws) return (NTSTATUS_)0xC0000017;   /* STATUS_NO_MEMORY */
            SIZE_T n = tt_wcslen(ws);
            SIZE_T need = sizeof(UNICODE_STRING) + (n + 1) * sizeof(WCHAR);
            if ((n + 1) * sizeof(WCHAR) > 0xFFFFu) { free(ws); return ST_INVALID_PARAMETER; }
            if (len < sizeof(UNICODE_STRING)) { free(ws); return poke_ret(need) ? LENGTH_MISMATCH : ST_ACCESS_VIOLATION; }
            if (len < need) { free(ws); return poke_ret(need) ? (NTSTATUS_)0x80000005 : ST_ACCESS_VIOLATION; /* STATUS_BUFFER_OVERFLOW */ }
            if (!TT_64) if (NTSTATUS_ pst = probe_out()) { free(ws); return pst; }
            UNICODE_STRING us = {};
            us.Length = (USHORT)(n * sizeof(WCHAR)); us.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
            us.Buffer = (WCHAR *)((char *)buf + sizeof(UNICODE_STRING));
            bool ok = tt_poke_copy(buf, &us, sizeof us) &&
                      tt_poke_copy((char *)buf + sizeof(UNICODE_STRING), ws, (n + 1) * sizeof(WCHAR));
            free(ws);
            if (!ok || !poke_ret(need)) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        }
        case 3: case 7: {
#ifdef __x86_64__
            if ((uintptr_t)base >= UINT64_C(0x100000000)) {
                uintptr_t mbase = 0; SIZE_T msize = 0;
                if (tt_k32_wow64_host_mod_at(p, pid, base, &mbase, &msize, nullptr, 0, nullptr)) {
                    MRI o = {};
                    o.AllocationBase = (void *)mbase;
                    o.AllocationProtect = 0x80 /* PAGE_EXECUTE_WRITECOPY */;
                    o.RegionType = tt_vm_region_type(base, 0x1000000 /* MEM_IMAGE */);
                    o.RegionSize = msize;
                    o.CommitSize = msize;
                    return put_mri(o);
                }
            }
#endif
            tt_vm_region reg = {};
            if (NTSTATUS_ st = (NTSTATUS_)tt_hbroker_vm_region(pid, (uint64_t)(uintptr_t)base, &reg)) {
                if (!TT_64) wow_rl(sizeof(MRI));
                return st;
            }
            const uint64_t top = (uint64_t)UINTPTR_MAX;
            if (reg.alloc_base > top || reg.region_size > top || reg.commit_size > top ||
                (reg.region_size && reg.region_size - 1 > top - reg.alloc_base))
                return ST_INVALID_PARAMETER;
            MRI o = {};
            o.AllocationBase = (void *)(uintptr_t)reg.alloc_base;
            o.AllocationProtect = reg.alloc_prot;
            o.RegionType = reg.region_type;
            o.RegionSize = (SIZE_T)reg.region_size;
            o.CommitSize = (SIZE_T)reg.commit_size;
            return put_mri(o);
        }
        case 4: {   /* MemoryWorkingSetExInformation on remote process */
            SIZE_T step = 2 * sizeof(void *);
            SIZE_T count = len / step;
            SIZE_T n = count * step;
            char pm_path[64];
            snprintf(pm_path, sizeof pm_path, "/proc/%d/pagemap", (int)pid);
            int pm_fd = tt_open_eintr(pm_path, O_RDONLY | O_CLOEXEC);
            struct pm_region_ { uint64_t start, end, categories; };
            struct pm_scan_ {
                uint64_t size, flags, start, end, walk_end, vec, vec_len, max_pages;
                uint64_t category_inverted, category_mask, category_anyof_mask, return_mask;
            };
            static_assert(sizeof(pm_scan_) == 96 && sizeof(pm_region_) == 24, "PAGEMAP_SCAN");
            const unsigned long pm_scan_cmd = _IOWR('f', 16, pm_scan_);
            int scan_ok = pm_fd >= 0 ? 0 : -1;   /* 0 unknown, 1 PAGEMAP_SCAN works, -1 use pread */
            std::vector<std::pair<uintptr_t, uintptr_t>> none_vmas;
            bool none_loaded = false;
            auto page_is_prot_none = [&](uintptr_t pg) -> bool {
                if (!none_loaded) {
                    none_loaded = true;
                    char mp[64];
                    snprintf(mp, sizeof mp, "/proc/%d/maps", (int)pid);
                    int mfd = tt_open_eintr(mp, O_RDONLY | O_CLOEXEC);
                    if (mfd >= 0) {
                        FILE *fp = fdopen(mfd, "r");
                        if (!fp) close(mfd);
                        else {
                            std::string line;
                            while (tt_getline_str(fp, line)) {
                                unsigned long long lo = 0, hi = 0;
                                char perms[8] = {};
                                if (sscanf(line.c_str(), "%llx-%llx %7s", &lo, &hi, perms) == 3 &&
                                    perms[0] == '-' && perms[1] == '-' && perms[2] == '-' &&
                                    lo < hi && lo <= UINTPTR_MAX) {
                                    uintptr_t ehi = hi > (unsigned long long)UINTPTR_MAX ? UINTPTR_MAX : (uintptr_t)hi;
                                    if (tt::try_vec_grow(none_vmas, none_vmas.size() + 1))
                                        none_vmas.push_back({ (uintptr_t)lo, ehi });
                                }
                            }
                            fclose(fp);
                        }
                    }
                }
                if (none_vmas.empty()) return false;
                auto it = std::upper_bound(none_vmas.begin(), none_vmas.end(), pg,
                    [](uintptr_t a, const std::pair<uintptr_t, uintptr_t> &r) { return a < r.first; });
                if (it == none_vmas.begin()) return false;
                --it;
                return pg >= it->first && pg < it->second;
            };
            auto remote_page_resident = [&](uintptr_t pg) -> bool {
                if (pm_fd < 0) return true;
                bool present = false, huge = false;
                if (scan_ok >= 0) {
                    pm_region_ reg = {};
                    pm_scan_ arg = {};
                    arg.size = sizeof arg;
                    arg.start = (uint64_t)pg;
                    arg.end = (uint64_t)pg + 4096ull;
                    arg.vec = (uint64_t)(uintptr_t)&reg;
                    arg.vec_len = 1;
                    arg.category_mask = 1ull << 3;   /* PAGE_IS_PRESENT */
                    arg.return_mask = (1ull << 3) | (1ull << 6);   /* PAGE_IS_PRESENT | PAGE_IS_HUGE */
                    int r;
                    do { r = ioctl(pm_fd, pm_scan_cmd, &arg); } while (r < 0 && errno == EINTR);
                    if (r >= 0) {
                        scan_ok = 1;
                        present = r > 0 && reg.start == (uint64_t)pg && ((reg.categories & (1ull << 3)) != 0);
                        huge = present && ((reg.categories & (1ull << 6)) != 0);
                    } else if (errno == ENOTTY || errno == EINVAL || errno == EOPNOTSUPP || errno == ENOSYS) {
                        scan_ok = -1;
                    } else {
                        return false;
                    }
                }
                if (scan_ok < 0) {
                    uint64_t pme = 0;
                    ssize_t pr;
                    off_t off = (off_t)((uint64_t)(pg >> 12) * 8ull);
                    do { pr = pread(pm_fd, &pme, sizeof pme, off); } while (pr < 0 && errno == EINTR);
                    if (pr != (ssize_t)sizeof pme) return false;
                    present = (pme & (UINT64_C(1) << 63)) != 0;
                }
                if (!present) return false;
                if (page_is_prot_none(pg)) return false;
                if (huge) {
                    /* Match local ws_page_all_zero: an untouched zero 4 KiB subpage inside a 2 MiB THP is not resident. */
                    alignas(8) uint64_t zbuf[512];
                    struct iovec liov = { zbuf, sizeof zbuf };
                    struct iovec riov = { (void *)pg, sizeof zbuf };
                    ssize_t nr;
                    do { nr = process_vm_readv(pid, &liov, 1, &riov, 1, 0); } while (nr < 0 && errno == EINTR);
                    if (nr == (ssize_t)sizeof zbuf) {
                        uint64_t acc = 0;
                        for (uint64_t w : zbuf) acc |= w;
                        if (acc == 0) return false;
                    }
                }
                return true;
            };
            uint8_t *eb = (uint8_t *)buf;
            NTSTATUS_ wse_st = ST_SUCCESS;
            for (SIZE_T i = 0; i < count; i++, eb += step) {
                void *va = nullptr;
                if (!tt_peek_copy(&va, eb, sizeof va)) { wse_st = ST_ACCESS_VIOLATION; break; }
                ULONG_PTR attrs = 0;
                if (va) {
                    uintptr_t pg = (uintptr_t)va & ~(uintptr_t)0xFFF;
                    bool handled = false;
#ifdef __x86_64__
                    if ((uintptr_t)va >= UINT64_C(0x100000000)) {
                        MBI_ hm = {};
                        if (tt_k32_wow64_host_mod_at(p, pid, va, nullptr, nullptr, nullptr, 0, &hm)) {
                            if (hm.State == 0x1000 /* MEM_COMMIT */) {
                                const DWORD bp = hm.Protect & 0xFFu;
                                const bool priv = hm.Type == 0x20000 /* MEM_PRIVATE */ ||
                                                  (hm.Type == 0x1000000 /* MEM_IMAGE */ && (bp == 0x04u || bp == 0x40u));
                                const bool shared = !priv;
                                if (!(hm.Protect & 0x101u))
                                    attrs = 1u | ((ULONG_PTR)(hm.Protect & 0x7FFu) << 4) |
                                            (shared ? ((ULONG_PTR)1u << 1) | ((ULONG_PTR)1u << 15) : 0);
                                else if (shared)
                                    attrs = (ULONG_PTR)1u << 15;
                            }
                            handled = true;
                        }
                    }
#endif
                    if (!handled) {
                        tt_vm_mbi v = {};
                        uint64_t is_priv = 0;
                        if (tt_hbroker_vm(pid, TT_VM_QUERY, pg, 0, 0, 0, 0, &is_priv, &v) == 0 &&
                            v.state == 0x1000 /* MEM_COMMIT */) {
                            const bool shared = !is_priv && v.type != 0x20000 /* MEM_PRIVATE */;
                            const bool accessible = !(v.protect & 0x101u);
                            if (accessible && remote_page_resident(pg))
                                attrs = 1u | ((ULONG_PTR)(v.protect & 0x7FFu) << 4) |
                                        (shared ? ((ULONG_PTR)1u << 1) | ((ULONG_PTR)1u << 15) : 0);
                            else if (shared)
                                attrs = (ULONG_PTR)1u << 15;
                        }
                    }
                }
                if (!tt_poke_copy(eb + sizeof(void *), &attrs, sizeof attrs)) { wse_st = ST_ACCESS_VIOLATION; break; }
            }
            if (pm_fd >= 0) close(pm_fd);
            if (wse_st != ST_SUCCESS) return wse_st;
            if (ret && !tt_poke_copy(ret, &n, sizeof n)) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        }
        case 5: {   /* MemorySharedCommitInformation on remote process (x64) */
#ifdef __x86_64__
            if ((uintptr_t)base >= UINT64_C(0x100000000)) {
                SIZE_T msize = 0;
                if (tt_k32_wow64_host_mod_at(p, pid, base, nullptr, &msize, nullptr, 0, nullptr)) {
                    SIZE_T pages = msize >> 12;
                    if (!tt_poke_copy(buf, &pages, sizeof pages) || !poke_ret(sizeof pages)) return ST_ACCESS_VIOLATION;
                    return ST_SUCCESS;
                }
            }
#endif
            tt_vm_region reg = {};
            SIZE_T pages = 0;
            NTSTATUS_ st = (NTSTATUS_)tt_hbroker_vm_region(pid, (uint64_t)(uintptr_t)base, &reg);
            if (st == 0) pages = (SIZE_T)(reg.commit_size >> 12);
            else if (st != INVALID_ADDRESS) return st;
            if (!tt_poke_copy(buf, &pages, sizeof pages) || !poke_ret(sizeof pages)) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        }
        case 6: {   /* MemoryImageInformation on remote process */
#ifdef __x86_64__
            if ((uintptr_t)base >= UINT64_C(0x100000000)) {
                uintptr_t mbase = 0; SIZE_T msize = 0;
                if (tt_k32_wow64_host_mod_at(p, pid, base, &mbase, &msize, nullptr, 0, nullptr)) {
                    MII o = {};
                    o.ImageBase = (void *)mbase;
                    o.SizeOfImage = msize;
                    if (!tt_poke_copy(buf, &o, sizeof o) || !poke_ret(sizeof o)) return ST_ACCESS_VIOLATION;
                    return ST_SUCCESS;
                }
            }
#endif
            tt_vm_region reg = {};
            if (NTSTATUS_ st = (NTSTATUS_)tt_hbroker_vm_region(pid, (uint64_t)(uintptr_t)base, &reg)) {
                if (!TT_64) wow_rl(sizeof(MII));
                return st;
            }
            const uint64_t top = (uint64_t)UINTPTR_MAX;
            if (reg.alloc_base > top || reg.region_size > top ||
                (reg.region_size && reg.region_size - 1 > top - reg.alloc_base))
                return ST_INVALID_PARAMETER;
            tt_vm_mbi v = {};
            if (DWORD qerr = tt_hbroker_vm(pid, TT_VM_QUERY, (uintptr_t)base, 0, 0, 0, 0, NULL, &v))
                return tt_vm_status(qerr, TT_VM_QUERY);
            if (!TT_64) if (NTSTATUS_ pst = probe_out()) return pst;
            MII o = {};
            if (v.type == 0x1000000 /* MEM_IMAGE */) {
                o.ImageBase = (void *)(uintptr_t)reg.alloc_base;
                o.SizeOfImage = (SIZE_T)reg.region_size;
            }
            if (!tt_poke_copy(buf, &o, sizeof o) || !poke_ret(sizeof o)) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        }
        default:
            return cls >= 1000 ? ST_NOT_SUPPORTED : ST_INVALID_INFO_CLASS;
        }
    }
    if (cls >= 1000) { extern NTSTATUS tt_unixlib_query(int, const void *, void *, SIZE_T, SIZE_T *); return tt_unixlib_query(cls, base, buf, len, ret); }   /* Wine's unix-library classes */
    DWORD keep = tt_get_last_error();
    struct Restore { DWORD e; ~Restore() { tt_set_last_error(e); } } restore{ keep };
    auto vq = [](const void *a, MBI_ *m) { DWORD e = 0; return tt_virtual_query(a, m, sizeof *m, &e); };
    switch (cls) {
    case 0: case 8: {   /* MemoryBasicInformation / MemoryPrivilegedBasicInformation */
        extern uintptr_t tt_max_app_address(void);
        if ((uintptr_t)base > tt_max_app_address() && (TT_64 || cls)) return ST_INVALID_PARAMETER;   /* (32-bit: VirtualQuery knows what lies there) */
        MBI_ m;
        SIZE_T n = vq(base, &m);
        if (!n) return ST_INVALID_PARAMETER;
        if (!TT_64 && cls == 8) if (NTSTATUS_ pst = probe_out()) return pst;
        if (!tt_poke_copy(buf, &m, sizeof m) || !poke_ret(n)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 2: {   /* MemoryMappedFilenameInformation: UNICODE_STRING, then the NT path of the file behind an image or a view */
        std::u16string nt;
        if (NTSTATUS_ st = (NTSTATUS_)tt_local_mapped_filename(base, &nt)) {
            if (!TT_64) wow_rl((SIZE_T)0xFFFFFFF8u);
            return st;
        }
        SIZE_T n = nt.size();
        SIZE_T need = sizeof(UNICODE_STRING) + (n + 1) * sizeof(WCHAR);
        if ((n + 1) * sizeof(WCHAR) > 0xFFFFu) return ST_INVALID_PARAMETER;
        if (!poke_ret(need)) return ST_ACCESS_VIOLATION;
        if (len < sizeof(UNICODE_STRING)) return LENGTH_MISMATCH;
        if (len < need) return (NTSTATUS_)0x80000005;   /* STATUS_BUFFER_OVERFLOW */
        if (!TT_64) if (NTSTATUS_ pst = probe_out()) return pst;
        UNICODE_STRING us = {};
        us.Length = (USHORT)(n * sizeof(WCHAR)); us.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
        us.Buffer = (WCHAR *)((char *)buf + sizeof(UNICODE_STRING));
        if (!tt_poke_copy(buf, &us, sizeof us) ||
            !tt_poke_copy((char *)buf + sizeof(UNICODE_STRING), nt.c_str(), (n + 1) * sizeof(WCHAR)))
            return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 3: case 7: {   /* MemoryRegionInformation / MemoryRegionInformationEx: the whole allocation */
        extern int tt_virtual_query_region(const void *, void **, DWORD *, DWORD *, SIZE_T *, SIZE_T *);
        void *ab = nullptr; DWORD ap = 0, tp = 0; SIZE_T rsz = 0, csz = 0;
        int qr = tt_virtual_query_region(base, &ab, &ap, &tp, &rsz, &csz);
        if (qr < 0) return ST_INVALID_PARAMETER;
        if (qr == 0) {
            if (!TT_64) wow_rl(sizeof(MRI));
            return INVALID_ADDRESS;
        }
        MRI o = {};
        o.AllocationBase = ab; o.AllocationProtect = ap;
        o.RegionType = tt_vm_region_type(base, tp);
        o.RegionSize = rsz;
        o.CommitSize = (tp == 0x40000 /* MEM_MAPPED */ && (ap & 0xFF) != 0x08 && (ap & 0xFF) != 0x80) ? 0 : csz;
        return put_mri(o);
    }
    case 1: {   /* MemoryWorkingSetInformation: every resident page (ntdll_vm.cpp) */
        extern NTSTATUS tt_vm_working_set(void *buf, SIZE_T len, SIZE_T *ret);
        return tt_vm_working_set(buf, len, ret);
    }
    case 4: {   /* MemoryWorkingSetExInformation: an array of { VirtualAddress, attributes } */
        KeepLastError keep;
        SIZE_T n = (len / (2 * sizeof(void *))) * (2 * sizeof(void *));
        FN(qws, "kernel32", K32QueryWorkingSetEx, BOOL (WINAPI *K32QueryWorkingSetEx_t)(HANDLE, void *, DWORD));
        if (!qws((HANDLE)(LONG_PTR)-1, buf, (DWORD)n)) return ST_INVALID_PARAMETER;
        if (!poke_ret(n)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 5: {   /* MemorySharedCommitInformation: x64 only (Win11 returns 0 for unmapped/null address too) */
        extern int tt_virtual_query_region(const void *, void **, DWORD *, DWORD *, SIZE_T *, SIZE_T *);
        SIZE_T commit = 0;
        int qr = tt_virtual_query_region(base, nullptr, nullptr, nullptr, nullptr, &commit);
        if (qr < 0) return ST_INVALID_PARAMETER;
        SIZE_T pages = qr > 0 ? (commit >> 12) : 0;
        if (!tt_poke_copy(buf, &pages, sizeof pages) || !poke_ret(sizeof pages)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 6: {   /* MemoryImageInformation: { ImageBase, SizeOfImage, ImageFlags }; zeroed for non-image allocations */
        extern int tt_virtual_query_region(const void *, void **, DWORD *, DWORD *, SIZE_T *, SIZE_T *);
        void *ab = nullptr; DWORD tp = 0; SIZE_T rsz = 0;
        int qr = tt_virtual_query_region(base, &ab, nullptr, &tp, &rsz, nullptr);
        if (qr < 0) return ST_INVALID_PARAMETER;
        if (qr == 0) {
            if (!TT_64) wow_rl(sizeof(MII));
            return INVALID_ADDRESS;
        }
        if (!TT_64) if (NTSTATUS_ pst = probe_out()) return pst;
        MII o = {};
        if (tp == 0x1000000 /* MEM_IMAGE */) {
            o.ImageBase = ab;
            const uint8_t *ib = (const uint8_t *)ab;
            uint32_t lfa = 0, sig = 0, soi = 0;
            if (ib && tt_peek_u32(ib + 0x3C, &lfa) && lfa >= 0x40 && lfa < 0x10000 &&
                tt_peek_u32(ib + lfa, &sig) && sig == 0x00004550u && tt_peek_u32(ib + lfa + 0x50, &soi) && soi) {
                o.SizeOfImage = soi;
                if (rsz < (((SIZE_T)soi + 0xFFF) & ~(SIZE_T)0xFFF)) o.ImageFlags |= 1;   /* ImagePartialMap */
            } else {
                o.SizeOfImage = rsz;
            }
        }
        if (!tt_poke_copy(buf, &o, sizeof o) || !poke_ret(sizeof o)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    default: return ST_INVALID_INFO_CLASS;
    }
}
static __attribute__((noinline, cold)) void trace_query_vm_fail(HANDLE p, const void *base, int cls, SIZE_T len,
                                                          SIZE_T *ret, NTSTATUS_ st, const void *ra)
{
    static int n;
    if ((st == ST_INFO_LENGTH_MISMATCH || st == ST_BUFFER_OVERFLOW) && ret) return;   /* expected size probe */
    if (st == (NTSTATUS_)0xC0000141 /* STATUS_INVALID_ADDRESS */ && cls != 2) return;
    if (__atomic_load_n(&n, __ATOMIC_RELAXED) >= 200) return;
    const void *caller = tt_sud_unwrap_caller(ra);
    if (tt_code_is_titania(caller)) return;
    if (__atomic_fetch_add(&n, 1, __ATOMIC_RELAXED) >= 200) return;
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(caller, c, sizeof c);
    TT_TRACE("NtQueryVirtualMemory(p=%p, base=%p, cls=%d, len=%zu) -> %#x from %s\n",
             p, base, cls, (size_t)len, (unsigned)st, c);
}
/* (also kernel32's VirtualQuery(Ex), which answer without NtQueryVirtualMemory: api names the call. Bug: an
 * anti-tamper VEH's VirtualQueryEx right before Black Ops 4's kill left no trace) */
static thread_local uint8_t qvm_cls0_sat[3];   /* bit 0: main saturated, bit 1: non-main saturated */
static __attribute__((noinline, cold)) void trace_query_vm_ok_k(int k, const char *api, HANDLE p, const void *base, int cls,
                                                                const void *buf, SIZE_T len, const SIZE_T *ret, const void *ra,
                                                                const void *mbi_local = nullptr)
{
    if (cls == 0) {
        if (qvm_cls0_sat[k] == 3u) return;
        const void *caller = tt_sud_unwrap_caller(ra);
        if (tt_code_is_titania(caller)) return;
        static thread_local int n_main_used[3], n_main_free[3], n_other_used[3], n_other_free[3], n_hi_used[3], n_exec_used[3];
        const bool in_main = tt_main_module && (const uint8_t *)caller >= tt_main_module->base &&
                             (const uint8_t *)caller < tt_main_module->base + tt_main_module->size;
        const uint8_t sbit = in_main ? 1u : 2u;
        if (qvm_cls0_sat[k] & sbit) return;
        struct MBI_ { void *b, *ab; DWORD ap; TT_PAD64(p0) SIZE_T sz; DWORD state, prot, type; TT_PAD64(p1) } mbi = {};
        if (mbi_local) {
            memcpy(&mbi, mbi_local, sizeof mbi);
        } else {
            NTSTATUS pst = 0;
            if (!buf || len < sizeof mbi || !tt_probe_read_range(buf, sizeof mbi, &pst)) return;
            memcpy(&mbi, buf, sizeof mbi);
        }
        bool is_free = mbi.state == 0x10000u;
        /* per API: a VirtualQuery walk must not use up the budget of the VirtualQueryEx that follows it;
         * keep separate budgets for executable non-MEM_IMAGE regions and high-VA (>= 0x7ff00000000) regions
         * so RW stacks/buffers cannot starve PAGE_EXECUTE* logging (Black Ops 4 [6 TB, 8 TB) VM walk). */
        int *ctr = in_main ? (is_free ? &n_main_free[k] : &n_main_used[k]) : (is_free ? &n_other_free[k] : &n_other_used[k]);
        int cap = is_free ? 40 : 200;
        bool hi_va = false;
#ifdef __x86_64__
        hi_va = (uintptr_t)base >= 0x7ff00000000ULL;
#endif
        bool is_exec = !is_free && mbi.type != 0x1000000u /* MEM_IMAGE */ &&
                       (((mbi.prot | mbi.ap) & 0xF0u /* PAGE_EXECUTE* */) != 0);
        bool is_hi = !is_free && mbi.type != 0x1000000u /* MEM_IMAGE */ && hi_va;
        if (*ctr >= cap) {
            if (is_exec && n_exec_used[k] < 64) n_exec_used[k]++;
            else if (is_hi && n_hi_used[k] < 64) n_hi_used[k]++;
            else {
                if ((in_main ? (n_main_used[k] >= 200 && n_main_free[k] >= 40)
                             : (n_other_used[k] >= 200 && n_other_free[k] >= 40)) &&
                    n_exec_used[k] >= 64 && n_hi_used[k] >= 64)
                    qvm_cls0_sat[k] |= sbit;
                return;
            }
        } else {
            (*ctr)++;
        }
        void tt_code_name(const void *pc, char *out, size_t n);
        char c[96];
        tt_code_name(caller, c, sizeof c);
        TT_TRACE("%s(p=%p, base=%p, cls=0) -> 0 region=%p alloc=%p aprot=%#x size=%#zx state=%#x prot=%#x type=%#x from %s\n",
                 api, p, base, mbi.b, mbi.ab, (unsigned)mbi.ap, (size_t)mbi.sz, (unsigned)mbi.state, (unsigned)mbi.prot, (unsigned)mbi.type, c);
        return;
    }
    if (cls == 2) {
        static int n_map;
        if (__atomic_load_n(&n_map, __ATOMIC_RELAXED) >= 200) return;
        const void *caller = tt_sud_unwrap_caller(ra);
        if (tt_code_is_titania(caller)) return;
        if (__atomic_fetch_add(&n_map, 1, __ATOMIC_RELAXED) >= 200) return;
        void tt_code_name(const void *pc, char *out, size_t n);
        char c[96];
        std::string path = trace_unicode_str(buf, (size_t)len);
        tt_code_name(caller, c, sizeof c);
        TT_TRACE("NtQueryVirtualMemory(p=%p, base=%p, cls=2) -> 0 path=\"%s\" from %s\n", p, base, path.c_str(), c);
        return;
    }
    static int n_other;
    if (__atomic_load_n(&n_other, __ATOMIC_RELAXED) >= 100) return;
    const void *caller = tt_sud_unwrap_caller(ra);
    if (tt_code_is_titania(caller)) return;
    if (__atomic_fetch_add(&n_other, 1, __ATOMIC_RELAXED) >= 100) return;
    SIZE_T rlen = 0;
    NTSTATUS pst = 0;
    if (ret && tt_probe_read_range(ret, sizeof rlen, &pst)) memcpy(&rlen, ret, sizeof rlen);
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(caller, c, sizeof c);
    TT_TRACE("NtQueryVirtualMemory(p=%p, base=%p, cls=%d, len=%zu) -> 0 ret=%zu from %s\n",
             p, base, cls, (size_t)len, (size_t)rlen, c);
}
__attribute__((noinline, cold)) void tt_trace_query_vm_ok(const char *api, HANDLE p, const void *base, int cls,
                                                          const void *buf, SIZE_T len, const SIZE_T *ret, const void *ra)
{
    int k = (api && api[0] == 'V') ? (api[12] == 'E' ? 2 : 1) : 0;
    trace_query_vm_ok_k(k, api, p, base, cls, buf, len, ret, ra);
}
extern "C" WINAPI SIZE_T tt_virtual_query_ms(const void *addr, void *mbi, SIZE_T len, DWORD *err);   /* kernel32_vm.cpp */
static WINAPI TT_COLD_FN void traced_query_vm_after(HANDLE p, const void *base, int cls, const void *buf, SIZE_T len,
                                                    SIZE_T *ret, NTSTATUS_ st, const void *ra, const void *mbi_local)
{
    void tt_trace_builtin_probe(const char *, const void *, const void *);
    tt_trace_builtin_probe("NtQueryVirtualMemory", base, ra);
    if (tt_debug && st < 0) trace_query_vm_fail(p, base, cls, len, ret, st, ra);
    else if (tt_debug >= 2 && st == 0 && qvm_cls0_sat[0] != 3u)
        trace_query_vm_ok_k(0, "NtQueryVirtualMemory", p, base, cls, buf, len, ret, ra, mbi_local);
}
static WINAPI TT_COLD_FN NTSTATUS_ traced_query_vm(HANDLE p, const void *base, int cls, void *buf, SIZE_T len, SIZE_T *ret, const void *ra)
{
    void tt_trace_builtin_probe(const char *, const void *, const void *);
    tt_trace_builtin_probe("NtQueryVirtualMemory", base, ra);
    NTSTATUS_ st = nt_query_virtual_memory(p, base, cls, buf, len, ret);
    if (tt_debug && st < 0) trace_query_vm_fail(p, base, cls, len, ret, st, ra);
    else if (tt_debug >= 2 && st == 0) trace_query_vm_ok_k(0, "NtQueryVirtualMemory", p, base, cls, buf, len, ret, ra);
    return st;
}
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_query_virtual_memory_slow(HANDLE p, const void *base, int cls, void *buf, SIZE_T len, SIZE_T *ret)
{
    return nt_query_virtual_memory(p, base, cls, buf, len, ret);
}
static WINAPI __attribute__((no_stack_protector)) NTSTATUS_ tt_NtQueryVirtualMemory(HANDLE p, const void *base, int cls, void *buf, SIZE_T len, SIZE_T *ret)
{
#ifdef __x86_64__
    if (__builtin_expect(p == (HANDLE)(LONG_PTR)-1 && cls == 0, 1)) {
        struct MBI_ { void *BaseAddress, *AllocationBase; DWORD AllocationProtect; TT_PAD64(pad0) SIZE_T RegionSize; DWORD State, Protect, Type; TT_PAD64(pad1) };
        NTSTATUS pst = 0;
        NTSTATUS_ st = ST_SUCCESS;
        MBI_ m;
        bool have_m = false;
        if (ret && !tt_probe_write_range(ret, sizeof *ret, &pst)) st = (NTSTATUS_)pst;
        else if (len < sizeof(MBI_)) st = (NTSTATUS_)0xC0000004;
        else if (!tt_probe_write_range(buf, len, &pst)) st = (NTSTATUS_)pst;
        else if ((uintptr_t)base > (uintptr_t)0x7FFFFFFEFFFFull) st = ST_INVALID_PARAMETER;
        else {
            DWORD e = 0;
            SIZE_T n = tt_virtual_query_ms(base, &m, sizeof m, &e);
            if (!n) st = ST_INVALID_PARAMETER;
            else if (!tt_poke_copy_raw(buf, &m, sizeof m) || (ret && !tt_poke_copy_raw(ret, &n, sizeof n))) st = ST_ACCESS_VIOLATION;
            else have_m = true;
        }
        if (__builtin_expect(tt_syscall_record, 0))
            traced_query_vm_after(p, base, cls, buf, len, ret, st, __builtin_return_address(0), have_m ? &m : nullptr);
        return st;
    }
#endif
    if (__builtin_expect(tt_syscall_record, 0)) return traced_query_vm(p, base, cls, buf, len, ret, __builtin_return_address(0));
    return nt_query_virtual_memory_slow(p, base, cls, buf, len, ret);
}
/* x86 keeps instruction caches coherent with stores, so there is nothing to flush: what is left are Windows' checks,
 * a process handle with PROCESS_VM_WRITE and a range that does not wrap around */
static WINAPI TT_NOSP NTSTATUS_ tt_NtFlushInstructionCache(HANDLE p, const void *a, SIZE_T n)
{
    {
        tt::Ref r; DWORD rights;
        if (NTSTATUS_ st = tt_nt_ref_rights(p, TT_OBJ_PROCESS, r, &rights)) return st;
        if (!tt_rights_any(rights, 0x20 /* PROCESS_VM_WRITE */)) return ST_ACCESS_DENIED;
    }
    if ((uintptr_t)a + n < (uintptr_t)a) return (NTSTATUS_)0xC0000005;   /* STATUS_ACCESS_VIOLATION */
    return ST_SUCCESS;
}

/* ================================================================== registry */

/* KEY_WOW64_32KEY/64KEY belong to advapi32/kernelbase in a native process: the kernel ignores them
 * there (Windows' ntdll tests), and a key handle names the key it is, so a relative open below a
 * handle of the 32-bit view is not redirected again. Only a WOW64 (here: 32-bit) process gets the
 * redirection at the Nt level. */
static DWORD nt_key_access(DWORD access)
{
#ifdef __x86_64__
    return (access & ~(DWORD)0x0200 /* KEY_WOW64_32KEY */) | 0x0100 /* KEY_WOW64_64KEY */;
#else
    return access;
#endif
}

/* registry.cpp */
extern LONG tt_reg_nt_key(HANDLE root, const char16_t *sub, const std::u16string *cls, DWORD opt, DWORD sam, bool open_link, bool parent_there, void *sa, HANDLE *out, DWORD *disp);
extern LONG tt_reg_open_top(DWORD sam, HANDLE *out);
/* transactions are not atomic here (ktm.cpp): validate non-NULL TransactionHandle after pointer probes */
namespace tt_ktm { NTSTATUS validate_active_tx_or_regtx(HANDLE tx); }
static NTSTATUS_ tx_ref_opt(HANDLE tx)
{
    return (NTSTATUS_)tt_ktm::validate_active_tx_or_regtx(tx);
}
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_create_key_impl(HANDLE *out, DWORD access, const OBJECT_ATTRIBUTES_ *oa, ULONG title, const UNICODE_STRING *cls, ULONG opts, ULONG *disp, bool probe_out, bool probe_oa, bool parents, HANDLE tx = NULL, bool has_tx = false)
{
    TT_REG_CALL;   /* the program's open, checked (registry.cpp) */
    (void)title;
    NTSTATUS pst = 0;
    if (probe_out) {
        if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return (NTSTATUS_)pst;
        if (disp && !tt_probe_write_range(disp, sizeof(ULONG), &pst)) return (NTSTATUS_)pst;
        HANDLE zero = NULL;
        if (!tt_poke_copy(out, &zero, sizeof zero)) return ST_ACCESS_VIOLATION;
    } else if (!out) {
        return ST_ACCESS_VIOLATION;
    }
    std::u16string cs;
    if (cls) {
        if (probe_oa) {
            if (!tt_probe_unicode_string(cls, cs, &pst)) return (NTSTATUS_)pst;
        } else if (!read_host_us(cls, cs)) {
            return ST_INVALID_PARAMETER;
        }
    }
    HANDLE root; std::u16string sub; tt_oa oac;
    NTSTATUS_ st = reg_path(oa, &root, sub, &oac, probe_oa);
    if (st) return st;
    if (has_tx) { if (NTSTATUS_ tst = tx_ref_opt(tx)) return tst; }
    HANDLE h = NULL;
    DWORD d = 0;
    struct { DWORD len; void *sd; BOOL inherit; } sa = { sizeof sa, oac.SecurityDescriptor, (oac.Attributes & 2 /* OBJ_INHERIT */) != 0 };
    if (opts & ~0x1Fu) return ST_INVALID_PARAMETER;
    if (probe_out && !access && !root) return ST_ACCESS_DENIED;
    if (probe_out && (opts & 0x4u /* REG_OPTION_BACKUP_RESTORE */)) {
        if (!tt_privilege_enabled(17 /* SeBackupPrivilege */) && !tt_privilege_enabled(18 /* SeRestorePrivilege */))
            return ST_ACCESS_DENIED;
    }
    if (!root && !(st = reg_status(tt_reg_open_top(access, &h)))) d = 2 /* REG_OPENED_EXISTING_KEY */;
    LONG e = root ? tt_reg_nt_key(root, sub.c_str(), &cs, opts, nt_key_access(access), oac.Attributes & 0x100 /* OBJ_OPENLINK */, !parents, (sa.sd || sa.inherit) ? &sa : NULL, &h, &d) : 0;
    if (st) return st;
    if (e == 0) {
        if ((oac.Attributes & 2 /* OBJ_INHERIT */) && !(tt_handle_flags(h) & 1)) tt_handle_set_flags(h, 1, 1);
        tt::Ref kr = tt::handle(h, TT_OBJ_KEY);
        ULONG dv = d;
        if (!tt_poke_copy(out, &h, sizeof h) || (disp && !tt_poke_copy(disp, &dv, sizeof dv))) {
            if (kr) tt_handle_close_if(h, kr.get());
            return ST_ACCESS_VIOLATION;
        }
    }
    return reg_status(e);
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtCreateKey(HANDLE *out, DWORD access, OBJECT_ATTRIBUTES_ *oa, ULONG title, UNICODE_STRING *cls, ULONG opts, ULONG *disp)
{
    return nt_create_key_impl(out, access, oa, title, cls, opts, disp, true, true, false);
}
static __attribute__((noinline, cold)) void trace_open_key(NTSTATUS_ st, const void *ra, HANDLE *, DWORD access, const OBJECT_ATTRIBUTES_ *oa, ULONG, bool, bool)
{
    static thread_local uint32_t count;
    if (st >= 0 && (tt_debug < 2 || count >= 2000u)) return;
    HANDLE root; std::u16string sub;
    if (!(tt_debug >= 2 || (tt_debug && st < 0)) || reg_path(oa, &root, sub)) return;
    const void *caller = tt_sud_unwrap_caller(ra);
    if (tt_code_is_titania(caller)) return;
    DWORD saved_err = tt_get_last_error();
    std::string s = utf8(sub);
    if (s.size() > 260) { s.resize(257); s += "..."; }
    if (st < 0 && tt_debug)
        tt_diag_note_fail_slow("reg-ntopen", s.c_str(), (uint32_t)st, caller);
    if (tt_debug < 2 || count >= 2000u) { tt_set_last_error(saved_err); return; }
    count++;
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(caller, c, sizeof c);
    tt_log("NtOpenKey(root=%p, path=%s, access=0x%x) -> 0x%x from %s\n", root, s.c_str(), (unsigned)access, (unsigned)st, c);
    tt_set_last_error(saved_err);
}
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_open_key_ex_core(HANDLE *out, DWORD access, const OBJECT_ATTRIBUTES_ *oa, ULONG opts, bool probe_out, bool probe_oa, HANDLE tx, bool has_tx)
{
    TT_REG_CALL;
    NTSTATUS pst = 0;
    if (probe_out) {
        if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return (NTSTATUS_)pst;
        HANDLE zero = NULL;
        if (!tt_poke_copy(out, &zero, sizeof zero)) return ST_ACCESS_VIOLATION;
    } else if (!out) {
        return ST_ACCESS_VIOLATION;
    }
    HANDLE root; std::u16string sub; tt_oa oac;
    NTSTATUS_ st = reg_path(oa, &root, sub, &oac, probe_oa);
    if (st) return st;
    if (has_tx) { if (NTSTATUS_ tst = tx_ref_opt(tx)) return tst; }
    if (opts & ~0x1Cu) return (NTSTATUS_)0xC00000F2;   /* STATUS_INVALID_PARAMETER_4 */
    /* access 0 is refused once the key is found: a missing one stays STATUS_OBJECT_NAME_NOT_FOUND (Win11 26100) */
    if (probe_out && !access && !root) return ST_ACCESS_DENIED;
    HANDLE h = NULL;
    LONG e = root ? tt_reg_nt_key(root, sub.c_str(), NULL, opts & 0x4u /* REG_OPTION_BACKUP_RESTORE */, nt_key_access(access), oac.Attributes & 0x100 /* OBJ_OPENLINK */, false, NULL, &h, NULL)
                  : tt_reg_open_top(access, &h);
    if (e == 0) {
        if (probe_out && (opts & 0x4u /* REG_OPTION_BACKUP_RESTORE */)) {
            tt::Ref hobj = tt::handle(h, TT_OBJ_KEY);
            if (!tt_privilege_enabled(17 /* SeBackupPrivilege */) && !tt_privilege_enabled(18 /* SeRestorePrivilege */)) {
                if (hobj) tt_handle_close_if(h, hobj.get());
                return ST_ACCESS_DENIED;
            }
        }
        if (oac.Attributes & 2 /* OBJ_INHERIT */) tt_handle_set_flags(h, 1, 1);
        tt::Ref kr = tt::handle(h, TT_OBJ_KEY);
        if (!tt_poke_copy(out, &h, sizeof h)) {
            if (kr) tt_handle_close_if(h, kr.get());
            return ST_ACCESS_VIOLATION;
        }
    }
    return reg_status(e);
}
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_open_key_ex_impl(HANDLE *out, DWORD access, const OBJECT_ATTRIBUTES_ *oa, ULONG opts, bool probe_out, bool probe_oa)
{
    return nt_open_key_ex_core(out, access, oa, opts, probe_out, probe_oa, NULL, false);
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtOpenKeyEx(HANDLE *out, DWORD access, OBJECT_ATTRIBUTES_ *oa, ULONG opts)
{
    return TT_TRACED(nt_open_key_ex_impl, trace_open_key, out, access, oa, opts, true, true);
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtOpenKey(HANDLE *out, DWORD access, OBJECT_ATTRIBUTES_ *oa)
{
    return TT_TRACED(nt_open_key_ex_impl, trace_open_key, out, access, oa, 0, true, true);
}
static WINAPI NTSTATUS_ tt_NtDeleteKey(HANDLE k)
{
    if (NTSTATUS_ st = key_ref(k)) return st;
    extern LONG tt_reg_delete_handle(HANDLE k);   /* registry.cpp */
    LONG e = tt_reg_delete_handle(k);
    /* (Windows: deleting a key that is deleted already succeeds; one with subkeys is STATUS_CANNOT_DELETE) */
    return e == 1018 /* ERROR_KEY_DELETED */ ? ST_SUCCESS : e == 145 /* ERROR_DIR_NOT_EMPTY */ ? (NTSTATUS_)0xC0000121 : reg_status(e);
}
static WINAPI NTSTATUS_ tt_NtFlushKey(HANDLE k)
{
    if (NTSTATUS_ st = key_ref(k)) return st;
    FN(rfk, "advapi32", RegFlushKey, LONG (WINAPI *RegFlushKey_t)(HANDLE));
    return reg_status(rfk(k));
}
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_set_value_key_impl(HANDLE k, const UNICODE_STRING *name, ULONG title, ULONG type, const void *data, ULONG size, bool probe_name, bool probe_data)
{
    (void)title;
    NTSTATUS pst = 0;
    std::u16string n;
    if (name) {
        if (probe_name) {
            if (!tt_probe_unicode_string(name, n, &pst)) return (NTSTATUS_)pst;
        } else if (!read_host_us(name, n)) {
            return ST_INVALID_PARAMETER;
        }
    }
    if (probe_data && size && !tt_probe_read_range(data, size, &pst)) return (NTSTATUS_)pst;
    if (NTSTATUS_ st = key_ref(k)) return st;
    tt_reg_counted_name(&n);
    extern LONG tt_reg_set_value_raw(HANDLE k, const WCHAR *name, DWORD type, const void *data, DWORD len);   /* registry.cpp */
    return reg_status(tt_reg_set_value_raw(k, (const WCHAR *)n.c_str(), type, data, size));
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtSetValueKey(HANDLE k, UNICODE_STRING *name, ULONG title, ULONG type, const void *data, ULONG size)
{
    return nt_set_value_key_impl(k, name, title, type, data, size, true, true);
}
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_delete_value_key_impl(HANDLE k, const UNICODE_STRING *name, bool probe_name)
{
    NTSTATUS pst = 0;
    std::u16string n;
    if (name) {
        if (probe_name) {
            if (!tt_probe_unicode_string(name, n, &pst)) return (NTSTATUS_)pst;
        } else if (!read_host_us(name, n)) {
            return ST_INVALID_PARAMETER;
        }
    }
    if (NTSTATUS_ st = key_ref(k)) return st;
    tt_reg_counted_name(&n);
    FN(rdv, "advapi32", RegDeleteValueW, LONG (WINAPI *RegDeleteValueW_t)(HANDLE, const WCHAR *));
    return reg_status(rdv(k, (const WCHAR *)n.c_str()));
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtDeleteValueKey(HANDLE k, UNICODE_STRING *name)
{
    return nt_delete_value_key_impl(k, name, true);
}
/* KEY_VALUE_{BASIC,FULL,PARTIAL}_INFORMATION from a name, type and data */
static NTSTATUS_ value_info(int cls, const std::u16string &name, DWORD type, const std::vector<BYTE> &data, void *buf, ULONG len, ULONG *ret)
{
    uint8_t *b = (uint8_t *)buf;
    ULONG nl = (ULONG)name.size() * 2, dl = (ULONG)data.size(), fixed, total;
    if (cls == 3) cls = 1;   /* FullAlign64: Full, whose data is at a multiple of 8 here anyway */
    switch (cls) {
    case 0: fixed = 12; total = fixed + nl; break;                                   /* Basic: TitleIndex, Type, NameLength, Name */
    case 1: fixed = 20; total = ((fixed + nl + 7) & ~7u) + dl; break;               /* Full: TitleIndex, Type, DataOffset, DataLength, NameLength, Name, data */
    case 2: fixed = 12; total = fixed + dl; break;                                   /* Partial: TitleIndex, Type, DataLength, Data */
    case 4: fixed = 8; total = fixed + dl; break;                                    /* PartialAlign64: Type, DataLength, Data */
    default: return ST_INVALID_PARAMETER;
    }
    if (ret && !tt_poke_copy(ret, &total, sizeof total)) return ST_ACCESS_VIOLATION;
    if (len < fixed || !b) return ST_BUFFER_TOO_SMALL;
    ULONG h[5] = {};
    switch (cls) {
    case 0: h[0] = 0; h[1] = type; h[2] = nl; break;
    case 1: h[0] = 0; h[1] = type; h[2] = (fixed + nl + 7) & ~7u; h[3] = dl; h[4] = nl; break;
    case 2: h[0] = 0; h[1] = type; h[2] = dl; break;
    case 4: h[0] = type; h[1] = dl; break;
    }
    if (!tt_poke_copy(b, h, fixed)) return ST_ACCESS_VIOLATION;
    /* too small a buffer gets as much of the name and the data as fits (Windows) */
    auto put = [&](ULONG at, const void *src, ULONG n) -> bool {
        return !(n && at < len) || tt_poke_copy(b + at, src, n < len - at ? n : len - at);
    };
    if (cls <= 1 && !put(fixed, name.data(), nl)) return ST_ACCESS_VIOLATION;
    if (cls >= 1 && !put(cls == 1 ? h[2] : fixed, data.data(), dl)) return ST_ACCESS_VIOLATION;
    return len < total ? ST_BUFFER_OVERFLOW : ST_SUCCESS;
}
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_query_value_key_impl(HANDLE k, const UNICODE_STRING *name, int cls, void *buf, ULONG len, ULONG *ret, bool probe_guest)
{
    NTSTATUS pst = 0;
    std::u16string n;
    if (probe_guest) {
        if (ret && !tt_probe_write_range(ret, sizeof(ULONG), &pst)) return (NTSTATUS_)pst;
        if (len && !tt_probe_write_range(buf, len, &pst)) return (NTSTATUS_)pst;
        if (!ret) return ST_ACCESS_VIOLATION;
        if (name && !tt_probe_unicode_string(name, n, &pst)) return (NTSTATUS_)pst;
    } else {
        if (name && !read_host_us(name, n)) return ST_INVALID_PARAMETER;
    }
    if (cls < 0 || cls > 4) return ST_INVALID_PARAMETER;
    if (NTSTATUS_ st = key_ref(k)) return st;
    extern LONG tt_reg_nt_query_value(HANDLE h, const std::u16string &name, DWORD *type, std::vector<BYTE> *data, std::u16string *stored_name);
    DWORD type = 0;
    std::vector<BYTE> data;
    std::u16string stored_name;
    LONG e = tt_reg_nt_query_value(k, n, &type, &data, &stored_name);
    if (e) return reg_status(e);
    return value_info(cls, stored_name, type, data, buf, len, ret);
}
/* TITANIA_DEBUG=2: the program's own value reads and their outcome, so a value it misses shows up (as trace_open_key) */
static __attribute__((noinline, cold)) void trace_query_value(NTSTATUS_ st, const void *ra, HANDLE k, const UNICODE_STRING *name, int cls, void *, ULONG, ULONG *, bool)
{
    static thread_local uint32_t count;
    if (st >= 0 && (tt_debug < 2 || count >= 2000u)) return;
    if (tt_debug < 2 && !(tt_debug && st < 0)) return;
    const void *caller = tt_sud_unwrap_caller(ra);
    if (tt_code_is_titania(caller)) return;
    DWORD saved_err = tt_get_last_error();
    extern LONG tt_reg_key_names(HANDLE h, std::u16string *name, std::u16string *cls, std::u16string *path, int *hive, uint64_t *time);
    NTSTATUS pst = 0;
    std::u16string vn, kn, kc, kp;
    int hive = 3;
    if (name && !tt_probe_unicode_string(name, vn, &pst)) vn = u"?";
    if (tt_reg_key_names(k, &kn, &kc, &kp, &hive, NULL)) { hive = 3; kp = u"?"; }
    static const char *const roots[] = { "HKLM", "HKCU", "HKU", "", "\\REGISTRY" };
    std::string ks = utf8(kp), vs = utf8(vn);
    if (ks.size() > 260) { ks.resize(257); ks += "..."; }
    if (vs.size() > 260) { vs.resize(257); vs += "..."; }
    if (st < 0 && tt_debug) {
        std::string detail = ks + "\\" + vs;
        tt_diag_note_fail_slow("reg-ntval", detail.c_str(), (uint32_t)st, caller);
    }
    if (tt_debug < 2 || count >= 2000u) { tt_set_last_error(saved_err); return; }
    count++;
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(caller, c, sizeof c);
    tt_log("NtQueryValueKey(%p %s%s, name=%s, class=%d) -> 0x%x from %s\n", k, roots[(unsigned)hive < 5 ? hive : 3], ks.c_str(), vs.c_str(), cls, (unsigned)st, c);
    tt_set_last_error(saved_err);
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtQueryValueKey(HANDLE k, UNICODE_STRING *name, int cls, void *buf, ULONG len, ULONG *ret)
{
    return TT_TRACED(nt_query_value_key_impl, trace_query_value, k, name, cls, buf, len, ret, true);
}
/* NtQueryLicenseValue: a value of the license policy, which Windows keeps as one blob in
 * HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions "ProductPolicy": a header { total size, size of
 * the values, size of the end marker, 2 reserved }, then per value { WORD record size, name size, type,
 * data size; DWORD flags, reserved; name; data }. A prefix without that value has no license values
 * (STATUS_OBJECT_NAME_NOT_FOUND, what Windows answers for a name it does not have); a value that does not
 * fit gives STATUS_BUFFER_TOO_SMALL with the size it needs. */
static NTSTATUS_ nt_query_license_value_impl(const UNICODE_STRING *name, ULONG *type, void *data, ULONG len, ULONG *ret, bool probe_guest)
{
    if (!name || !ret) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    std::u16string uname;
    if (probe_guest) {
        if (!tt_probe_write_range(ret, sizeof(ULONG), &pst)) return (NTSTATUS_)pst;
        if (type && !tt_probe_write_range(type, sizeof(ULONG), &pst)) return (NTSTATUS_)pst;
        if (len && !tt_probe_write_range(data, len, &pst)) return (NTSTATUS_)pst;
        if (!tt_probe_unicode_string(name, uname, &pst)) return (NTSTATUS_)pst;
    } else {
        if (!read_host_us(name, uname)) return ST_INVALID_PARAMETER;
    }
    if (uname.empty()) return ST_INVALID_PARAMETER;
    auto answer_val = [&](ULONG vt, const void *vp, ULONG cbd) -> NTSTATUS_ {
        if (!tt_poke_copy(ret, &cbd, sizeof cbd)) return ST_ACCESS_VIOLATION;
        if (type && !tt_poke_copy(type, &vt, sizeof vt)) return ST_ACCESS_VIOLATION;
        if (len < cbd || (!data && cbd)) return ST_BUFFER_TOO_SMALL;
        if (cbd && !tt_poke_copy(data, vp, cbd)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    };
    auto eq_ascii_ci = [&](const char *lit) -> bool {
        size_t n = strlen(lit);
        if (uname.size() != n) return false;
        for (size_t i = 0; i < n; i++) {
            char16_t a = uname[i], b = (unsigned char)lit[i];
            if (tt_ascii_tolower((uint32_t)a) != tt_ascii_tolower((uint32_t)b)) return false;
        }
        return true;
    };
    FN(rgv, "advapi32", RegGetValueW, LONG (WINAPI *RegGetValueW_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *));
    static const char16_t key[] = u"SYSTEM\\CurrentControlSet\\Control\\ProductOptions";
    DWORD size = 0;
    HANDLE hklm = (HANDLE)(intptr_t)(LONG)0x80000002;
    if (!rgv(hklm, (const WCHAR *)key, (const WCHAR *)u"ProductPolicy", 8 /* RRF_RT_REG_BINARY */, NULL, NULL, &size) && size >= 20) {
        DWORD cap = size;
        std::unique_ptr<BYTE[]> blob(new (std::nothrow) BYTE[cap]);
        if (!blob) return ST_NO_MEMORY;
        if (!rgv(hklm, (const WCHAR *)key, (const WCHAR *)u"ProductPolicy", 8, NULL, blob.get(), &size) && size >= 20) {
            size_t blob_sz = size <= cap ? (size_t)size : (size_t)cap;
            auto rd16 = [&](size_t o) { return (ULONG)(blob[o] | blob[o + 1] << 8); };
            ULONG values = blob[4] | blob[5] << 8 | blob[6] << 16 | (ULONG)blob[7] << 24;
            size_t end = 20 + (size_t)values < blob_sz ? 20 + (size_t)values : blob_sz;
            ULONG nl = (ULONG)(uname.size() * 2);
            for (size_t o = 20; o + 16 <= end;) {
                ULONG rec = rd16(o), cbn = rd16(o + 2), vt = rd16(o + 4), cbd = rd16(o + 6);
                if (rec < 16 || o + rec > end || 16 + (size_t)cbn + cbd > rec) break;   /* damaged: no further values */
                if (cbn == nl) {
                    const BYTE *n = blob.get() + o + 16;
                    bool eq = true;
                    for (ULONG i = 0; i < nl / 2 && eq; i++) {
                        char16_t a = (char16_t)(n[2 * i] | n[2 * i + 1] << 8), b = uname[i];
                        eq = tt_ascii_tolower((uint32_t)a) == tt_ascii_tolower((uint32_t)b);
                    }
                    if (eq) return answer_val(vt, n + cbn, cbd);
                }
                o += rec;
            }
        }
    }
    /* Built-in Windows MUI license policy defaults when not overridden in ProductPolicy */
    if (eq_ascii_ci("Kernel-MUI-Language-Allowed")) {
        static const char16_t empty_val[] = u"EMPTY";
        return answer_val(1 /* REG_SZ */, empty_val, (ULONG)sizeof empty_val);
    }
    if (eq_ascii_ci("Kernel-MUI-Number-Allowed")) {
        ULONG n = 1000;   /* Professional (Kernel-ProductInfo 0x30); only Single Language editions allow 1 */
        return answer_val(4 /* REG_DWORD */, &n, sizeof n);
    }
    return ST_OBJECT_NAME_NOT_FOUND;
}
static WINAPI NTSTATUS_ tt_NtQueryLicenseValue(UNICODE_STRING *name, ULONG *type, void *data, ULONG len, ULONG *ret)
{
    return nt_query_license_value_impl(name, type, data, len, ret, true);
}
/* RtlDisownModuleHeapAllocation: hands a heap block to the process for Windows' per-module leak accounting,
 * which Titania does not keep: nothing to do for a valid block */
static WINAPI NTSTATUS_ tt_RtlDisownModuleHeapAllocation(HANDLE heap, void *p)
{
    TT_LEAF();
    if (!heap || !p) return ST_INVALID_PARAMETER;
    return ST_SUCCESS;
}
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_enumerate_value_key_impl(HANDLE k, ULONG index, int cls, void *buf, ULONG len, ULONG *ret, bool probe_guest)
{
    if (probe_guest) {
        NTSTATUS pst = 0;
        if (ret && !tt_probe_write_range(ret, sizeof(ULONG), &pst)) return (NTSTATUS_)pst;
        if (len && !tt_probe_write_range(buf, len, &pst)) return (NTSTATUS_)pst;
        if (!ret) return ST_ACCESS_VIOLATION;
    }
    if (cls < 0 || cls > 2) return ST_INVALID_PARAMETER;
    if (NTSTATUS_ st = key_ref(k)) return st;
    FN(rev, "advapi32", RegEnumValueW, LONG (WINAPI *RegEnumValueW_t)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, DWORD *, BYTE *, DWORD *));
    std::unique_ptr<WCHAR[]> name(new (std::nothrow) WCHAR[16384]);
    if (!name) return ST_NO_MEMORY;
    DWORD nl = 16384, type = 0, size = 0;
    LONG e = rev(k, index, name.get(), &nl, NULL, &type, NULL, &size);
    if (e) return reg_status(e);
    std::vector<BYTE> data;
    do {
        size_t want = (size_t)size + 1u;
        if (want > (size_t)UINT32_MAX) return ST_NO_MEMORY;
        if (want > data.capacity()) {
            if (!tt::try_alloc_probe(want)) return ST_NO_MEMORY;
            std::vector<BYTE>().swap(data);
            data.reserve(want);
        }
        data.resize(want);
        size = (DWORD)want; nl = 16384;
        e = rev(k, index, name.get(), &nl, NULL, &type, data.data(), &size);
    } while (e == 234);
    if (e) return reg_status(e);
    data.resize(size);
    return value_info(cls, std::u16string((const char16_t *)name.get(), nl), type, data, buf, len, ret);
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtEnumerateValueKey(HANDLE k, ULONG index, int cls, void *buf, ULONG len, ULONG *ret)
{
    return nt_enumerate_value_key_impl(k, index, cls, buf, len, ret, true);
}
extern LONG tt_reg_key_names(HANDLE h, std::u16string *name, std::u16string *cls, std::u16string *path, int *hive, uint64_t *time);   /* registry.cpp */
extern uint32_t tt_reg_key_flags(HANDLE h, uint32_t *user_flags);   /* registry.cpp */
/* KEY_BASIC/NODE/FULL/NAME/CACHED_INFORMATION of k */
static NTSTATUS_ key_info(HANDLE k, int cls, void *buf, ULONG len, ULONG *ret)
{
    FN(rqi, "advapi32", RegQueryInfoKeyW, LONG (WINAPI *RegQueryInfoKeyW_t)(HANDLE, WCHAR *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, int64_t *));
    DWORD subs = 0, maxsub = 0, maxcls = 0, vals = 0, maxvn = 0, maxvd = 0; uint64_t ft = 0;
    std::u16string name, kclass, path;
    int hive;
    if (LONG e = tt_reg_key_names(k, &name, &kclass, &path, &hive, cls == 3 ? NULL : &ft)) return reg_status(e);
    if (cls == 3) name = hive == 4 ? u"\\REGISTRY" : (hive == 0 ? u"\\REGISTRY\\MACHINE" : hive == 3 ? u"\\REGISTRY\\A" : u"\\REGISTRY\\USER") + (hive == 1 ? u"\\" + wide(user_sid_string()) : u"") + path;
    else if (cls == 2 || cls == 4)   /* (walks all subkeys and values) */
        if (LONG e = rqi(k, NULL, NULL, NULL, &subs, &maxsub, &maxcls, &vals, &maxvn, &maxvd, NULL, NULL)) return reg_status(e);
    uint8_t *b = (uint8_t *)buf; ULONG nl = (ULONG)name.size() * 2, cl = (ULONG)kclass.size() * 2, coff = 0, fixed, total;
    switch (cls) {
    case 0: fixed = 16; total = fixed + nl; break;     /* Basic: LastWriteTime, TitleIndex, NameLength, Name */
    case 1: fixed = 24; coff = (fixed + nl + 3) & ~3u; total = cl ? coff + cl : fixed + nl; break;   /* Node: + ClassOffset, ClassLength; Name, class */
    case 2: fixed = 44; coff = fixed; total = fixed + cl; break;   /* Full: ... , class */
    case 3: fixed = 4; total = fixed + nl; break;      /* Name: NameLength, Name (full path) */
    case 4: fixed = 40; total = fixed; break;          /* Cached */
    case 5: fixed = 12; total = fixed; break;          /* KeyFlagsInformation */
    case 6: case 7: case 8: fixed = 4; total = fixed; break;   /* Virtualization / HandleTags / Trust */
    default: return ST_INVALID_PARAMETER;
    }
    if (ret && !tt_poke_copy(ret, &total, sizeof total)) return ST_ACCESS_VIOLATION;
    if (len < fixed || !b) return ST_BUFFER_TOO_SMALL;
    ULONG u[11] = {};   /* from u[2]: behind LastWriteTime */
    if (cls <= 4) memcpy(u, &ft, 8);
    ULONG class_at = cl ? coff : (ULONG)-1;
    switch (cls) {
    case 0: u[3] = nl; break;
    case 1: u[3] = class_at; u[4] = cl; u[5] = nl; break;
    case 2: u[3] = class_at; u[4] = cl; u[5] = subs; u[6] = maxsub * 2; u[7] = maxcls * 2; u[8] = vals; u[9] = maxvn * 2; u[10] = maxvd; break;
    case 3: u[0] = nl; break;
    case 4: u[3] = subs; u[4] = maxsub * 2; u[5] = vals; u[6] = maxvn * 2; u[7] = maxvd; u[8] = nl; break;
    case 5: { uint32_t uf = 0; u[1] = tt_reg_key_flags(k, &uf); u[0] = uf; break; }   /* Wow64Flags/UserFlags, KeyFlags, ControlFlags */
    }
    if (!tt_poke_copy(b, u, fixed)) return ST_ACCESS_VIOLATION;
    auto put = [&](ULONG at, const void *src, ULONG n) -> bool {
        return !(n && at < len) || tt_poke_copy(b + at, src, n < len - at ? n : len - at);
    };
    if ((cls == 0 || cls == 1 || cls == 3) && !put(fixed, name.data(), nl)) return ST_ACCESS_VIOLATION;
    if ((cls == 1 || cls == 2) && !put(coff, kclass.data(), cl)) return ST_ACCESS_VIOLATION;
    return len < total ? ST_BUFFER_OVERFLOW : ST_SUCCESS;
}
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_enumerate_key_impl(HANDLE k, ULONG index, int cls, void *buf, ULONG len, ULONG *ret, bool probe_guest)
{
    if (probe_guest) {
        NTSTATUS pst = 0;
        if (ret && !tt_probe_write_range(ret, sizeof(ULONG), &pst)) return (NTSTATUS_)pst;
        if (len && !tt_probe_write_range(buf, len, &pst)) return (NTSTATUS_)pst;
        if (!ret) return ST_ACCESS_VIOLATION;
    }
    if (cls < 0 || cls > 2) return ST_INVALID_PARAMETER;
    if (NTSTATUS_ st = key_ref(k)) return st;
    extern LONG tt_reg_enum_open(HANDLE h, DWORD index, HANDLE *out);   /* registry.cpp */
    HANDLE sub = NULL;
    if (LONG e = tt_reg_enum_open(k, index, &sub)) return reg_status(e);
    tt::Ref sub_obj = sub ? tt::handle(sub, TT_OBJ_KEY) : tt::Ref();
    NTSTATUS_ st = key_info(sub, cls, buf, len, ret);
    if (sub && sub_obj) tt_handle_close_if(sub, sub_obj.get());
    return st;
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtEnumerateKey(HANDLE k, ULONG index, int cls, void *buf, ULONG len, ULONG *ret)
{
    return nt_enumerate_key_impl(k, index, cls, buf, len, ret, true);
}
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_query_key_impl(HANDLE k, int cls, void *buf, ULONG len, ULONG *ret, bool probe_guest)
{
    if (probe_guest) {
        NTSTATUS pst = 0;
        if (ret && !tt_probe_write_range(ret, sizeof(ULONG), &pst)) return (NTSTATUS_)pst;
        if (len && !tt_probe_write_range(buf, len, &pst)) return (NTSTATUS_)pst;
        if (!ret) return ST_ACCESS_VIOLATION;
    }
    if (cls < 0 || cls > 8) return ST_INVALID_PARAMETER;
    if (NTSTATUS_ st = key_ref(k)) return st;
    return key_info(k, cls, buf, len, ret);
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtQueryKey(HANDLE k, int cls, void *buf, ULONG len, ULONG *ret)
{
    return nt_query_key_impl(k, cls, buf, len, ret, true);
}
static WINAPI NTSTATUS_ tt_NtSetInformationKey(HANDLE k, ULONG cls, const void *info, ULONG len)
{
    TT_REG_CALL;
    ULONG need_len = 0;
    switch (cls) {
    case 0: need_len = 8; break;   /* KeyWriteTimeInformation */
    case 1: need_len = 4; break;   /* KeyWow64FlagsInformation */
    case 2: need_len = 4; break;   /* KeyControlFlagsInformation */
    case 3: need_len = 4; break;   /* KeySetVirtualizationInformation */
    case 4: need_len = 4; break;   /* KeySetDebugInformation */
    case 5: need_len = 4; break;   /* KeySetHandleTagsInformation */
    default: return ST_INVALID_INFO_CLASS;
    }
    if (len != need_len) return ST_INFO_LENGTH_MISMATCH;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(info, len, &pst)) return (NTSTATUS_)pst;
    if (NTSTATUS_ st = key_ref(k)) return st;
    if (cls >= 2 && cls <= 4) return ST_SUCCESS;
    uint8_t local[8] = {};
    if (!tt_peek_copy(local, info, need_len)) return ST_ACCESS_VIOLATION;
    extern LONG tt_reg_set_info(HANDLE h, int cls, const void *info, ULONG len);
    return reg_status(tt_reg_set_info(k, (int)cls, local, need_len));
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtCreateKeyTransacted(HANDLE *out, DWORD access, OBJECT_ATTRIBUTES_ *oa, ULONG title, UNICODE_STRING *cls, ULONG opts, HANDLE tx, ULONG *disp)
{ return nt_create_key_impl(out, access, oa, title, cls, opts, disp, true, true, false, tx, true); }
static WINAPI TT_NOSP NTSTATUS_ tt_NtOpenKeyTransacted(HANDLE *out, DWORD access, OBJECT_ATTRIBUTES_ *oa, HANDLE tx)
{ return nt_open_key_ex_core(out, access, oa, 0, true, true, tx, true); }
static WINAPI TT_NOSP NTSTATUS_ tt_NtOpenKeyTransactedEx(HANDLE *out, DWORD access, OBJECT_ATTRIBUTES_ *oa, ULONG opts, HANDLE tx)
{ return nt_open_key_ex_core(out, access, oa, opts, true, true, tx, true); }
static WINAPI NTSTATUS_ tt_NtRenameKey(HANDLE k, UNICODE_STRING *name)
{
    NTSTATUS pst = 0;
    std::u16string n;
    if (!name) return ST_ACCESS_VIOLATION;
    if (!tt_probe_unicode_string(name, n, &pst)) return (NTSTATUS_)pst;
    if (NTSTATUS_ st = key_ref(k)) return st;
    if (n.empty()) return ST_INVALID_PARAMETER;
    tt_reg_counted_name(&n);
    extern LONG tt_reg_rename(HANDLE h, const char16_t *to);   /* registry.cpp */
    LONG e = tt_reg_rename(k, n.c_str());
    return e == 183 /* ERROR_ALREADY_EXISTS */ ? (NTSTATUS_)0xC0000121 /* STATUS_CANNOT_DELETE */ : reg_status(e);
}
/* one-shot change notification; asynchronous calls return STATUS_PENDING and signal the event */
static WINAPI NTSTATUS_ tt_NtNotifyChangeMultipleKeys(HANDLE k, ULONG count, OBJECT_ATTRIBUTES_ *subs, HANDLE event, void *apc, void *ctx, IOSB *io,
                                                      ULONG filter, BOOLEAN subtree, void *buf, ULONG len, BOOLEAN async)
{
    TT_REG_CALL;
    (void)buf; (void)len;   /* what changed is not reported: not on Windows either */
    NTSTATUS pst = 0;
    if (io && !tt_probe_write_iosb(io, &pst)) return (NTSTATUS_)pst;
    if (count > 1 || (count && !subs) || (filter & ~(0xFu | 0x10000000u /* REG_NOTIFY_THREAD_AGNOSTIC */))) return ST_INVALID_PARAMETER;
    if (count && !tt_probe_read_range(subs, sizeof *subs, &pst)) return (NTSTATUS_)pst;
    if (NTSTATUS_ st = key_ref(k)) return st;
    if (event) {
        tt::Ref ev_ref;
        if (NTSTATUS_ est = tt_nt_ref(event, TT_OBJ_EVENT, ev_ref)) return est;
    }
    if ((filter & 0x10000000u) && (apc || !event)) return ST_INVALID_PARAMETER;   /* (Win11 26100, q1440.notify.*.thread_agnostic.<nothing|APC|event_and_APC>.*) */
    tt_retire_obj_drain();
    HANDLE sub = NULL;   /* a second key that completes the same call */
    if (count) if (NTSTATUS_ st = nt_open_key_ex_impl(&sub, 0x10 /* KEY_NOTIFY */, subs, 0, false, true)) return st;
    tt::Ref sub_obj = sub ? tt::handle(sub, TT_OBJ_KEY) : tt::Ref();
    extern NTSTATUS tt_reg_notify(HANDLE k, HANDLE sub, BOOL subtree, DWORD filter, HANDLE event, bool async, void *apc, void *ctx, void *io);   /* registry.cpp */
    NTSTATUS_ st;
    {
        tt::ObjRetireGuard sub_guard(sub_obj.get(), sub);
        st = (NTSTATUS_)tt_reg_notify(k, sub, subtree, filter, event, async, apc, ctx, io);
        sub_guard.disarm();
    }
    if (sub && sub_obj) tt_handle_close_if(sub, sub_obj.get());
    if (((ULONG)st & 0xFFFF0000u) == 0xC0070000u) return reg_status((LONG)((ULONG)st & 0xFFFF));
    if (async) return st;
    if (io) {
        ULONG_PTR info = 0;
        if (!tt_poke_copy(io, &st, sizeof st) ||
            !tt_poke_copy((uint8_t *)io + sizeof(void *), &info, sizeof info))
            return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}
static WINAPI NTSTATUS_ tt_NtNotifyChangeKey(HANDLE k, HANDLE event, void *apc, void *ctx, IOSB *io, ULONG filter, BOOLEAN subtree, void *buf, ULONG len, BOOLEAN async)
{ return tt_NtNotifyChangeMultipleKeys(k, 0, NULL, event, apc, ctx, io, filter, subtree, buf, len, async); }
/* KEY_VALUE_ENTRY: the data of several values one after the other in the buffer */
struct KEY_VALUE_ENTRY_ { UNICODE_STRING *ValueName; ULONG DataLength, DataOffset, Type; };
static WINAPI NTSTATUS_ tt_NtQueryMultipleValueKey(HANDLE k, KEY_VALUE_ENTRY_ *list, ULONG count, void *buf, ULONG *len, ULONG *ret)
{
    NTSTATUS pst = 0;
    ULONG room = 0;
    if (len) {
        if (!tt_probe_write_range(len, sizeof(ULONG), &pst)) return (NTSTATUS_)pst;
        if (!tt_peek_copy(&room, len, sizeof room)) return ST_ACCESS_VIOLATION;
    }
    if (ret && !tt_probe_write_range(ret, sizeof(ULONG), &pst)) return (NTSTATUS_)pst;
    if (count && list) {
        size_t lbytes = 0;
        if (tt::mul_overflow((size_t)count, sizeof(KEY_VALUE_ENTRY_), &lbytes))
            return ST_ACCESS_VIOLATION;
        if (!tt_probe_write_range(list, lbytes, &pst))
            return (NTSTATUS_)pst;
    }
    if (buf && room && !tt_probe_write_range(buf, room, &pst)) return (NTSTATUS_)pst;
    if (NTSTATUS_ st = key_ref(k)) return st;
    if (!len) return ST_INVALID_PARAMETER;
    if (count && !list) return ST_INVALID_PARAMETER;
    size_t nbytes = 0, rbytes = 0, tot = 0;
    if (count && (tt::mul_overflow((size_t)count, sizeof(std::u16string), &nbytes) ||
                  tt::mul_overflow((size_t)count, sizeof(DWORD) + sizeof(std::vector<uint8_t>), &rbytes) ||
                  tt::add_overflow(nbytes, rbytes, &tot) ||
                  !tt::try_alloc_probe(tot)))
        return ST_NO_MEMORY;
    std::vector<std::u16string> names;
    if (count && !tt::try_vec_grow(names, count)) return ST_NO_MEMORY;
    names.resize(count);
    for (ULONG i = 0; i < count; i++) {
        UNICODE_STRING *vn = NULL;
        if (!tt_peek_copy(&vn, &list[i].ValueName, sizeof vn)) return ST_ACCESS_VIOLATION;
        if (vn && !tt_probe_unicode_string(vn, names[i], &pst)) return (NTSTATUS_)pst;
        tt_reg_counted_name(&names[i]);
    }
    extern LONG tt_reg_query_values(HANDLE h, const std::vector<std::u16string> &names, std::vector<DWORD> *types, std::vector<std::vector<uint8_t>> *data);
    std::vector<DWORD> types;
    std::vector<std::vector<uint8_t>> data;
    if (count && (!tt::try_vec_grow(types, count) || !tt::try_vec_grow(data, count))) return ST_NO_MEMORY;
    if (LONG e = tt_reg_query_values(k, names, &types, &data)) return reg_status(e);
    uint64_t total = 0, written = 0;
    bool overflow = false;
    for (ULONG i = 0; i < count; i++) {
        uint64_t size = data[i].size();
        if (i) total = (total + 3u) & ~(uint64_t)3u;
        ULONG meta[3] = {
            size <= UINT32_MAX ? (ULONG)size : UINT32_MAX,
            total <= UINT32_MAX ? (ULONG)total : UINT32_MAX,
            types[i]
        };
        if (!tt_poke_copy(&list[i].DataLength, meta, sizeof meta)) return ST_ACCESS_VIOLATION;
        if (!overflow && total <= room && size <= (uint64_t)room - total && (buf || (!size && total == written))) {
            if (buf && total > written && !tt_poke_zero((BYTE *)buf + (size_t)written, (size_t)(total - written)))
                return ST_ACCESS_VIOLATION;
            if (size && !tt_poke_copy((BYTE *)buf + (size_t)total, data[i].data(), (size_t)size))
                return ST_ACCESS_VIOLATION;
            written = total + size;
        } else {
            overflow = true;
        }
        total += size;
    }
    ULONG out_total = total <= UINT32_MAX ? (ULONG)total : UINT32_MAX;
    ULONG out_written = written <= UINT32_MAX ? (ULONG)written : UINT32_MAX;
    if (ret && !tt_poke_copy(ret, &out_total, sizeof out_total)) return ST_ACCESS_VIOLATION;
    if (!tt_poke_copy(len, &out_written, sizeof out_written)) return ST_ACCESS_VIOLATION;
    return overflow ? ST_BUFFER_OVERFLOW : ST_SUCCESS;
}
/* hive files: NtLoadKey links one below \Registry\Machine or \Registry\User, NtUnloadKey removes it */
static NTSTATUS_ hive_target(OBJECT_ATTRIBUTES_ *key, HANDLE *root, std::u16string &sub)
{
    tt_oa oac;
    NTSTATUS_ st = reg_path(key, root, sub, &oac);
    if (st) return st;
    if (oac.RootDirectory || sub.empty()) return ST_INVALID_PARAMETER;
    if (*root == (HANDLE)(ULONG_PTR)0x80000001) { *root = (HANDLE)(ULONG_PTR)0x80000003; sub = wide(user_sid_string()) + u"\\" + sub; }
    return ST_SUCCESS;
}
static WINAPI NTSTATUS_ tt_NtLoadKey2(OBJECT_ATTRIBUTES_ *key, OBJECT_ATTRIBUTES_ *file, ULONG flags)
{
    (void)flags;
    HANDLE root; std::u16string sub, path;
    NTSTATUS_ st = hive_target(key, &root, sub);
    if (st || (st = nt_to_win32(file, path))) return st;
    extern LONG tt_reg_nt_load(HANDLE root, const char16_t *sub, const char16_t *file);   /* registry.cpp */
    return reg_status(tt_reg_nt_load(root, sub.c_str(), path.c_str()));
}
static WINAPI NTSTATUS_ tt_NtLoadKey(OBJECT_ATTRIBUTES_ *key, OBJECT_ATTRIBUTES_ *file) { return tt_NtLoadKey2(key, file, 0); }
static WINAPI NTSTATUS_ tt_NtLoadKeyEx(OBJECT_ATTRIBUTES_ *key, OBJECT_ATTRIBUTES_ *file, ULONG flags, HANDLE trust, HANDLE event, DWORD access, HANDLE *out, IOSB *io)
{
    NTSTATUS pst = 0;
    if (!TT_64) {
        /* Win11 26100 WoW64 validates TargetKey/SourceFile OBJECT_ATTRIBUTES32 before privilege or *out probes. */
        OBJECT_ATTRIBUTES_ oa_chk;
        if (key) {
            if (!tt_probe_read_val(key, &oa_chk, &pst)) return (NTSTATUS_)pst;
            if (!tt_oa_header_ok(oa_chk.Length, oa_chk.Attributes)) return ST_INVALID_PARAMETER;
        }
        if (file) {
            if (!tt_probe_read_val(file, &oa_chk, &pst)) return (NTSTATUS_)pst;
            if (!tt_oa_header_ok(oa_chk.Length, oa_chk.Attributes)) return ST_INVALID_PARAMETER;
        }
    }
    if (!(flags & 0x10u /* REG_APP_HIVE */) && !tt_privilege_enabled(18 /* SeRestorePrivilege */))
        return (NTSTATUS_)0xC0000061u; /* STATUS_PRIVILEGE_NOT_HELD */
    if (out && !tt_probe_write_range(out, sizeof(HANDLE), &pst)) return (NTSTATUS_)pst;
    if (io && !tt_probe_write_iosb(io, &pst)) return (NTSTATUS_)pst;
    if (trust) {
        if (NTSTATUS_ st = key_ref(trust)) return st;
    }
    if (event) {
        tt::Ref ev_ref;
        if (NTSTATUS_ st = tt_nt_ref(event, TT_OBJ_EVENT, ev_ref)) return st;
    }
    if (out && !(flags & 0x10u /* REG_APP_HIVE */)) return (NTSTATUS_)0xC00000F5u; /* STATUS_INVALID_PARAMETER_7 */
    if (flags & 0x10u /* REG_APP_HIVE */) {
        std::u16string path;
        if (NTSTATUS_ st = nt_to_win32(file, path)) return st;
        DWORD app_opts = (flags & 0x20u /* REG_PROCESS_PRIVATE */) ? 1u /* REG_PROCESS_APPKEY */ : 0u;
        DWORD eff_access = access;
        if (flags & 0x2000u /* REG_APP_HIVE_OPEN_READ_ONLY */) {
            char *u = tt_win_to_unix(utf8(path).c_str());
            struct stat st{};
            bool exists = u && stat(u, &st) == 0;
            int e = exists ? 0 : (u ? errno : ENOENT);
            if (!exists) {
                DWORD err = u ? tt_path_error(u, e) : 3u /* ERROR_PATH_NOT_FOUND */;
                free(u);
                return reg_status((LONG)err);
            }
            free(u);
            constexpr DWORD WRITE_BITS = 0x0002u /* KEY_SET_VALUE */ | 0x0004u /* KEY_CREATE_SUB_KEY */
                | 0x00010000u /* DELETE */ | 0x00040000u /* WRITE_DAC */ | 0x00080000u /* WRITE_OWNER */
                | 0x40000000u /* GENERIC_WRITE */ | 0x10000000u /* GENERIC_ALL */;
            if (eff_access & WRITE_BITS) return ST_ACCESS_DENIED;
            if (eff_access & 0x02000000u /* MAXIMUM_ALLOWED */)
                eff_access = (eff_access & ~0x02000000u) | 0x00020019u /* KEY_READ */;
        }
        FN(rlak, "advapi32", RegLoadAppKeyW, LONG (WINAPI *RegLoadAppKeyW_t)(const WCHAR *, HANDLE *, DWORD, DWORD, DWORD));
        HANDLE ah = NULL;
        LONG r = rlak((const WCHAR *)path.c_str(), &ah, eff_access, app_opts, 0);
        if (r) return reg_status(r);
        tt::Ref ah_obj = tt::handle(ah, TT_OBJ_KEY);
        if (out) {
            if (!tt_poke_copy(out, &ah, sizeof ah)) {
                if (ah_obj) tt_handle_close_if(ah, ah_obj.get());
                return ST_ACCESS_VIOLATION;
            }
        } else if (ah_obj) {
            tt_handle_close_if(ah, ah_obj.get());
        }
        return ST_SUCCESS;
    }
    return tt_NtLoadKey2(key, file, flags);
}
extern "C" LONG tt_reg_unload_key_ex(HANDLE h, const WCHAR *sub, bool *live_handle);
static WINAPI NTSTATUS_ tt_NtUnloadKey(OBJECT_ATTRIBUTES_ *key)
{
    HANDLE root; std::u16string sub;
    NTSTATUS_ st = hive_target(key, &root, sub);
    if (st) return st;
    bool live_handle = false;
    LONG r = tt_reg_unload_key_ex(root, (const WCHAR *)sub.c_str(), &live_handle);
    if (live_handle) return (NTSTATUS_)0xC0000121u /* STATUS_CANNOT_DELETE */;
    return reg_status(r);
}
static WINAPI NTSTATUS_ tt_NtUnloadKey2(OBJECT_ATTRIBUTES_ *key, ULONG flags) { (void)flags; return tt_NtUnloadKey(key); }
static WINAPI NTSTATUS_ tt_NtUnloadKeyEx(OBJECT_ATTRIBUTES_ *key, HANDLE event)
{
    tt::Ref ev_ref;
    if (event) {
        if (NTSTATUS_ st = tt_nt_ref(event, TT_OBJ_EVENT, ev_ref)) return st;
    }
    NTSTATUS_ st = tt_NtUnloadKey(key);
    if (st == ST_SUCCESS && ev_ref) tt_event_set(ev_ref.get());
    return st;
}
static WINAPI NTSTATUS_ tt_NtReplaceKey(OBJECT_ATTRIBUTES_ *newfile, HANDLE k, OBJECT_ATTRIBUTES_ *oldfile)
{
    if (NTSTATUS_ st = key_ref(k)) return st;
    std::u16string np, op;
    NTSTATUS_ st = nt_to_win32(newfile, np);
    if (st || (st = nt_to_win32(oldfile, op))) return st;
    FN(rrk, "advapi32", RegReplaceKeyW, LONG (WINAPI *RegReplaceKeyW_t)(HANDLE, const WCHAR *, const WCHAR *, const WCHAR *));
    return reg_status(rrk(k, NULL, (const WCHAR *)np.c_str(), (const WCHAR *)op.c_str()));
}
static WINAPI NTSTATUS_ save_key_impl(HANDLE k, HANDLE file, ULONG format)
{
    KeepLastError keep;
    if (NTSTATUS_ st = key_ref(k)) return st;
    tt::Ref fref;
    if (NTSTATUS_ st = tt_nt_ref(file, TT_OBJ_FILE, fref)) return st;
    /* (bug: through a file in the prefix's temp folder, so not on a full or read-only prefix) */
    extern LONG tt_reg_key_bytes(HANDLE h, DWORD format, std::vector<uint8_t> *out);   /* registry.cpp */
    std::vector<uint8_t> b;
    if (LONG e = tt_reg_key_bytes(k, format, &b)) return reg_status(e);
    FN(wf, "kernel32", WriteFile, BOOL (WINAPI *WriteFile_t)(HANDLE, const void *, DWORD, DWORD *, void *));
    FN(sfp, "kernel32", SetFilePointerEx, BOOL (WINAPI *SetFilePointerEx_t)(HANDLE, LONGLONG, LONGLONG *, DWORD));
    FN(eof, "kernel32", SetEndOfFile, BOOL (WINAPI *SetEndOfFile_t)(HANDLE));
    DWORD put;
    LONGLONG at = 0, end = 0;
    bool seeks = sfp(file, 0, &at, 1 /* FILE_CURRENT */);
    bool ok = wf(file, b.data(), (DWORD)b.size(), &put, NULL);
    if (ok && put == b.size()) return ST_SUCCESS;
    LONG e = ok ? 112 /* ERROR_DISK_FULL */ : (LONG)tt_get_last_error();
    /* a part that was written looks like a hive: it goes */
    if (seeks && sfp(file, 0, &end, 1) && end > at && sfp(file, at, NULL, 0 /* FILE_BEGIN */)) eof(file);
    return reg_status(e);
}
static WINAPI NTSTATUS_ tt_NtSaveKey(HANDLE k, HANDLE file) { return save_key_impl(k, file, 2 /* REG_LATEST_FORMAT */); }
static WINAPI NTSTATUS_ tt_NtSaveKeyEx(HANDLE k, HANDLE file, ULONG format) { if (format < 1 || format > 4 || format == 3) return ST_INVALID_PARAMETER; return save_key_impl(k, file, format); }
static WINAPI NTSTATUS_ tt_NtRestoreKey(HANDLE k, HANDLE file, ULONG flags)
{
    KeepLastError keep;
    if (NTSTATUS_ st = key_ref(k)) return st;
    tt::Ref fref;
    if (NTSTATUS_ st = tt_nt_ref(file, TT_OBJ_FILE, fref)) return st;
    FN(rf, "kernel32", ReadFile, BOOL (WINAPI *ReadFile_t)(HANDLE, void *, DWORD, DWORD *, void *));
    FN(sfp, "kernel32", SetFilePointer, DWORD (WINAPI *SetFilePointer_t)(HANDLE, LONG, LONG *, DWORD));
    /* (bug: through a file in the prefix's temp folder, so not on a full or read-only prefix) */
    extern LONG tt_reg_restore_fd(HANDLE h, int fd, DWORD flags);   /* registry.cpp */
    int fd = memfd_create("hive", MFD_CLOEXEC);
    if (fd < 0) return ST_NO_MEMORY;
    sfp(file, 0, NULL, 0 /* FILE_BEGIN */);
    std::vector<char> b(65536);
    DWORD got;
    LONG e = 0;
    for (; !e; ) {
        if (!rf(file, b.data(), (DWORD)b.size(), &got, NULL)) {
            DWORD err = tt_get_last_error();
            if (err != 38 /* ERROR_HANDLE_EOF */) e = err ? (LONG)err : 1117 /* ERROR_IO_DEVICE */;
            break;
        }
        if (!got) break;
        if (!tt_write_all_fd(fd, b.data(), got)) e = 8 /* ERROR_NOT_ENOUGH_MEMORY */;
    }
    if (!e) e = tt_reg_restore_fd(k, fd, flags);
    close(fd);
    return reg_status(e);
}

static WINAPI NTSTATUS_ tt_RtlFormatCurrentUserKeyPath(UNICODE_STRING *out)
{
    if (!out) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof *out, &pst)) return (NTSTATUS_)pst;
    std::u16string s = u"\\REGISTRY\\USER\\" + wide(user_sid_string());
    WCHAR *b = (WCHAR *)tt_heap_alloc((s.size() + 1) * 2, false);
    if (!b) return ST_NO_MEMORY;
    memcpy(b, s.c_str(), (s.size() + 1) * 2);
    UNICODE_STRING u = {};
    u.Length = (USHORT)(s.size() * 2);
    u.MaximumLength = (USHORT)(s.size() * 2 + 2);
    u.Buffer = b;
    if (!tt_probe_write_val(out, u, &pst)) {
        tt_heap_free(b);
        return (NTSTATUS_)pst;
    }
    return ST_SUCCESS;
}
static WINAPI NTSTATUS_ tt_RtlOpenCurrentUser(DWORD access, HANDLE *out)
{
    FN(rok, "advapi32", RegOpenKeyExW, LONG (WINAPI *RegOpenKeyExW_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *));
    static const WCHAR empty[1] = { 0 };
    return reg_status(rok((HANDLE)(ULONG_PTR)0x80000001, empty, 0, access, out));
}

/* ================================================================== Rtl strings and paths */

extern WINAPI void tt_heap_free_ms(void *p);
struct ANSI_STRING_ { USHORT Length, MaximumLength; TT_PAD64(pad) char *Buffer; };
static WINAPI TT_NOSP void tt_RtlFreeUnicodeString(UNICODE_STRING *s) { if (s && s->Buffer) { tt_heap_free_ms(s->Buffer); s->Buffer = NULL; s->Length = s->MaximumLength = 0; } }
static WINAPI TT_NOSP void tt_RtlFreeAnsiString(ANSI_STRING_ *s) { if (s && s->Buffer) { tt_heap_free_ms(s->Buffer); s->Buffer = NULL; s->Length = s->MaximumLength = 0; } }
static WINAPI TT_NOSP void tt_RtlInitAnsiString(ANSI_STRING_ *s, const char *src)
{
    TT_LEAF();
    if (__builtin_expect(!s, 0)) return;
    size_t n = 0;
    if (src) {
        const char *p = src;
        while (n < 0xFFFE) {
            uint8_t c = 0;
            if (__builtin_expect(!tt_peek_u8(p, &c), 0)) break;
            if (!c) break;
            size_t room = 4096u - ((uintptr_t)p & 4095u);
            size_t left = 0xFFFEu - n;
            if (room > left) room = left;
            size_t k = 1;
            while (k < room && p[k]) k++;
            n += k;
            p += k;
            if (k < room) break;
        }
    }
    s->Length = (USHORT)n; s->MaximumLength = (USHORT)(src ? n + 1 : 0); s->Buffer = (char *)src;
}
static WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns")))
BOOLEAN tt_RtlCreateUnicodeString(UNICODE_STRING *s, const WCHAR *src)
{
    if (!s) return FALSE;
    if (!src) { s->Length = 0; s->MaximumLength = 0; s->Buffer = NULL; return TRUE; }
    size_t n = 0;
    while (n < 0x7FFEu && src[n]) n++;
    if (src[n]) return FALSE;   /* UNICODE_STRING_MAX_BYTES (Windows; bug: Length/MaximumLength wrapped) */
    WCHAR *b = (WCHAR *)tt_heap_alloc((n + 1) * 2, false);
    if (!b) return FALSE;
    for (size_t i = 0; i <= n; i++) b[i] = src[i];
    s->Length = (USHORT)(n * 2); s->MaximumLength = (USHORT)(n * 2 + 2); s->Buffer = b;
    return TRUE;
}
static WINAPI TT_NOSP NTSTATUS_ tt_RtlAnsiStringToUnicodeString(UNICODE_STRING *dst, const ANSI_STRING_ *src, BOOLEAN alloc)
{
    NTSTATUS pst = 0;
    if (!dst || !src) return ST_ACCESS_VIOLATION;
    ANSI_STRING_ s = {};
    if (!tt_probe_read_val(src, &s, &pst)) return (NTSTATUS_)pst;
    UNICODE_STRING d = {};
    if (!alloc && !tt_probe_read_val(dst, &d, &pst)) return (NTSTATUS_)pst;
    if (!tt_probe_write_range(dst, sizeof(*dst), &pst)) return (NTSTATUS_)pst;
    if (s.Length && (!s.Buffer || !tt_probe_read_range(s.Buffer, s.Length, &pst)))
        return pst ? (NTSTATUS_)pst : ST_ACCESS_VIOLATION;
    int wchars = s.Length ? tt_mb_to_utf16(tt_acp, s.Buffer, (int)s.Length, nullptr, 0) : 0;
    if (wchars < 0) return ST_NO_MEMORY;
    ULONG need = (ULONG)wchars * 2u;
    if (need > 0xFFFCu) return ST_BUFFER_OVERFLOW;
    if (alloc) {
        WCHAR *b = (WCHAR *)tt_heap_alloc(need + 2u, false);
        if (!b) return ST_NO_MEMORY;
        if (wchars) {
            int got = tt_mb_to_utf16(tt_acp, s.Buffer, (int)s.Length, b, wchars);
            if (got < 0) { tt_heap_free(b); return ST_NO_MEMORY; }
        }
        b[wchars] = 0;
        d.Length = (USHORT)need;
        d.MaximumLength = (USHORT)(need + 2u);
        d.Buffer = b;
        if (!tt_poke_copy(dst, &d, sizeof(d))) { tt_heap_free(b); return ST_ACCESS_VIOLATION; }
        return ST_SUCCESS;
    }
    if (d.MaximumLength < need + 2u) return ST_BUFFER_OVERFLOW;
    if (!d.Buffer || !tt_probe_write_range(d.Buffer, need + 2u, &pst))
        return pst ? (NTSTATUS_)pst : ST_ACCESS_VIOLATION;
    if (wchars) {
        int got = tt_mb_to_utf16(tt_acp, s.Buffer, (int)s.Length, d.Buffer, wchars);
        if (got < 0) return ST_NO_MEMORY;
    }
    WCHAR nul = 0;
    USHORT dlen = (USHORT)need;
    if (!tt_poke_copy(d.Buffer + wchars, &nul, sizeof nul) ||
        !tt_poke_copy(&dst->Length, &dlen, sizeof dlen))
        return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS_ tt_RtlUnicodeStringToAnsiString(ANSI_STRING_ *dst, const UNICODE_STRING *src, BOOLEAN alloc)
{
    NTSTATUS pst = 0;
    if (!dst || !src) return ST_ACCESS_VIOLATION;
    UNICODE_STRING s = {};
    if (!tt_probe_read_val(src, &s, &pst)) return (NTSTATUS_)pst;
    ANSI_STRING_ d = {};
    if (!alloc && !tt_probe_read_val(dst, &d, &pst)) return (NTSTATUS_)pst;
    if (!tt_probe_write_range(dst, sizeof(*dst), &pst)) return (NTSTATUS_)pst;
    if (s.Length && (!s.Buffer || !tt_probe_read_range(s.Buffer, s.Length, &pst)))
        return pst ? (NTSTATUS_)pst : ST_ACCESS_VIOLATION;
    int wlen = (int)(s.Length / 2);
    int n = wlen ? tt_utf16_to_mb(tt_acp, s.Buffer, wlen, nullptr, 0) : 0;
    if (n < 0) return ST_NO_MEMORY;
    ULONG need = (ULONG)n;
    if (need > 0xFFFEu) return ST_BUFFER_OVERFLOW;
    if (alloc) {
        char *b = (char *)tt_heap_alloc(need + 1u, false);
        if (!b) return ST_NO_MEMORY;
        if (n) {
            int got = tt_utf16_to_mb(tt_acp, s.Buffer, wlen, b, n);
            if (got < 0) { tt_heap_free(b); return ST_NO_MEMORY; }
        }
        b[n] = 0;
        d.Length = (USHORT)need;
        d.MaximumLength = (USHORT)(need + 1u);
        d.Buffer = b;
        if (!tt_poke_copy(dst, &d, sizeof(d))) { tt_heap_free(b); return ST_ACCESS_VIOLATION; }
        return ST_SUCCESS;
    }
    /* A buffer that is too small gets what fits, terminated: Length is MaximumLength - 1 and the status
     * STATUS_BUFFER_OVERFLOW. When MaximumLength == 0, Win11 26100 leaves dst->Length unchanged. */
    if (!d.MaximumLength) return ST_BUFFER_OVERFLOW;
    ULONG fit = need < d.MaximumLength ? need : d.MaximumLength - 1u;
    if (!d.Buffer || !tt_probe_write_range(d.Buffer, fit + 1u, &pst))
        return pst ? (NTSTATUS_)pst : ST_ACCESS_VIOLATION;
    if (fit == need) {
        if (n && tt_utf16_to_mb(tt_acp, s.Buffer, wlen, d.Buffer, n) < 0) return ST_NO_MEMORY;
    } else {
        /* whole characters only: a double-byte character that does not fit ends the string before it, never a lone
         * lead byte; the rest up to Length is zero */
        ULONG at = 0;
        for (int i = 0; i < wlen; ) {
            WCHAR w0 = 0, w1 = 0;
            if (!tt_peek_u16(s.Buffer + i, &w0)) return ST_ACCESS_VIOLATION;
            int units = 1;
            if (w0 >= 0xD800 && w0 <= 0xDBFF && i + 1 < wlen) {
                if (!tt_peek_u16(s.Buffer + i + 1, &w1)) return ST_ACCESS_VIOLATION;
                if (w1 >= 0xDC00 && w1 <= 0xDFFF) units = 2;
            }
            WCHAR pair[2] = { w0, w1 };
            char one[8];
            int got = tt_utf16_to_mb(tt_acp, pair, units, one, sizeof one);
            if (got < 0) return ST_NO_MEMORY;
            if (at + (ULONG)got > fit) break;
            if (got && !tt_poke_copy(d.Buffer + at, one, (size_t)got)) return ST_ACCESS_VIOLATION;
            at += (ULONG)got; i += units;
        }
        if (fit > at && !tt_poke_zero(d.Buffer + at, fit - at)) return ST_ACCESS_VIOLATION;
    }
    char z = 0;
    USHORT flen = (USHORT)fit;
    if (!tt_poke_copy(d.Buffer + fit, &z, 1) ||
        !tt_poke_copy(&dst->Length, &flen, sizeof flen))
        return ST_ACCESS_VIOLATION;
    return fit == need ? ST_SUCCESS : ST_BUFFER_OVERFLOW;
}
/* RtlUpcaseUnicodeChar's mapping (bug: the host's towupper, which leaves everything above ASCII alone in the C locale);
 * tt_upcase16_hot: no SysV call in this function */
static WINAPI LONG tt_RtlCompareUnicodeString(const UNICODE_STRING *a, const UNICODE_STRING *b, BOOLEAN ci)
{
    if (!a || !b) return a == b ? 0 : (a ? 1 : -1);
    size_t la = a->Length / 2, lb = b->Length / 2;
    if ((la && !a->Buffer) || (lb && !b->Buffer)) return la == lb ? 0 : (la < lb ? -1 : 1);
    for (size_t i = 0; i < la && i < lb; i++) {
        WCHAR x = a->Buffer[i], y = b->Buffer[i];
        if (ci && x != y) { x = tt_upcase16_hot(x); y = tt_upcase16_hot(y); }
        if (x != y) return (LONG)x - (LONG)y;
    }
    return (LONG)la - (LONG)lb;
}
static WINAPI BOOLEAN tt_RtlEqualUnicodeString(const UNICODE_STRING *a, const UNICODE_STRING *b, BOOLEAN ci)
{
    if (!a || !b) return a == b ? TRUE : FALSE;
    return a->Length == b->Length && !tt_RtlCompareUnicodeString(a, b, ci);
}
static WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns")))
void tt_RtlCopyUnicodeString(UNICODE_STRING *dst, const UNICODE_STRING *src)
{
    TT_LEAF();
    if (!dst) return;
    if (!src) { dst->Length = 0; return; }
    USHORT n = src->Length < dst->MaximumLength ? src->Length : dst->MaximumLength;
    if (n && (!dst->Buffer || !src->Buffer)) { dst->Length = 0; return; }
    if (n) {
        uint8_t *d = (uint8_t *)dst->Buffer;
        const uint8_t *s = (const uint8_t *)src->Buffer;
        for (USHORT i = 0; i < n; i++) d[i] = s[i];
    }
    dst->Length = n;
    if (dst->Buffer && n + 2u <= dst->MaximumLength) dst->Buffer[n / 2] = 0;
}
static WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns")))
NTSTATUS_ tt_RtlAppendUnicodeToString(UNICODE_STRING *dst, const WCHAR *src)
{
    TT_LEAF();
    if (!dst) return ST_INVALID_PARAMETER;
    if (!src) return ST_SUCCESS;   /* nothing to append: the destination (its Buffer may be NULL) stays untouched */
    if (dst->Length > dst->MaximumLength) return ST_BUFFER_TOO_SMALL;
    size_t room_w = (size_t)(dst->MaximumLength - dst->Length) / 2;
    size_t nw = 0;
    while (nw <= room_w && src[nw]) nw++;
    if (nw > room_w) return ST_BUFFER_TOO_SMALL;
    size_t n = nw * 2;
    if (n && !dst->Buffer) return ST_BUFFER_TOO_SMALL;
    if (n) {
        uint8_t *d = (uint8_t *)dst->Buffer + dst->Length;
        const uint8_t *s = (const uint8_t *)src;
        if (d > s && d < s + n) {
            for (size_t i = n; i-- > 0;) d[i] = s[i];
        } else {
            for (size_t i = 0; i < n; i++) d[i] = s[i];
        }
    }
    dst->Length = (USHORT)(dst->Length + n);
    /* terminated when a whole WCHAR fits (never a byte past an odd MaximumLength) */
    if (dst->Buffer && dst->Length + 2u <= dst->MaximumLength) dst->Buffer[dst->Length / 2] = 0;
    return ST_SUCCESS;
}
static WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns")))
NTSTATUS_ tt_RtlAppendUnicodeStringToString(UNICODE_STRING *dst, const UNICODE_STRING *src)
{
    TT_LEAF();
    if (!dst) return ST_INVALID_PARAMETER;
    if (!src || !src->Length) return ST_SUCCESS;   /* nothing to append: the destination (its Buffer may be NULL) stays untouched */
    USHORT n = src->Length;
    if (dst->Length + n > dst->MaximumLength) return ST_BUFFER_TOO_SMALL;
    if (!dst->Buffer || !src->Buffer) return ST_BUFFER_TOO_SMALL;
    uint8_t *d = (uint8_t *)dst->Buffer + dst->Length;
    const uint8_t *s = (const uint8_t *)src->Buffer;
    if (d > s && d < s + n) {
        for (USHORT i = n; i-- > 0;) d[i] = s[i];
    } else {
        for (USHORT i = 0; i < n; i++) d[i] = s[i];
    }
    dst->Length = (USHORT)(dst->Length + n);
    if (dst->Length + 2u <= dst->MaximumLength) dst->Buffer[dst->Length / 2] = 0;
    return ST_SUCCESS;
}
/* ================================================================== kernel32 bits found together with these */

struct SII {
    void *TransferAddress;
    ULONG ZeroBits;
    SIZE_T MaximumStackSize, CommittedStackSize;
    ULONG SubSystemType;
    USHORT MinorSubsystemVersion, MajorSubsystemVersion;
    USHORT MajorOperatingSystemVersion, MinorOperatingSystemVersion;
    USHORT ImageCharacteristics, DllCharacteristics, Machine;
    BYTE ImageContainsCode, ImageFlags;
    ULONG LoaderFlags, ImageFileSize, CheckSum;
};
static_assert(sizeof(SII) == (TT_64 ? 64 : 48), "SECTION_IMAGE_INFORMATION size");
static_assert(offsetof(SII, MaximumStackSize) == (TT_64 ? 0x10 : 0x08), "SII.MaximumStackSize");
static_assert(offsetof(SII, SubSystemType) == (TT_64 ? 0x20 : 0x10), "SII.SubSystemType");
static_assert(offsetof(SII, Machine) == (TT_64 ? 0x30 : 0x20), "SII.Machine");
static_assert(offsetof(SII, LoaderFlags) == (TT_64 ? 0x34 : 0x24), "SII.LoaderFlags");
/* the image information of a PE file, for NtQuerySection and a process's image (spawn.cpp); *file_base: its header's ImageBase */
NTSTATUS tt_section_image_info(int fd, void *out, uint64_t *file_base)
{
    uint8_t dos[0x40];
    if (!tt_pread_all(fd, dos, sizeof dos, 0) || dos[0] != 'M' || dos[1] != 'Z')
        return (NTSTATUS_)0xC000007B;
    int32_t pe_signed = 0; memcpy(&pe_signed, dos + 0x3C, 4);
    uint8_t coff[24];
    if (pe_signed < 0 || !tt_pread_all(fd, coff, sizeof coff, (uint64_t)(uint32_t)pe_signed) || memcmp(coff, "PE\0\0", 4))
        return (NTSTATUS_)0xC000007B;
    uint32_t pe = (uint32_t)pe_signed;
    uint16_t machine = 0, nsec = 0, ohsz = 0, chars = 0, magic = 0;
    memcpy(&machine, coff + 4, 2);
    memcpy(&nsec, coff + 6, 2);
    memcpy(&ohsz, coff + 20, 2);
    memcpy(&chars, coff + 22, 2);
    uint8_t opt[240] = {};
    size_t want_opt = ohsz < sizeof opt ? ohsz : sizeof opt;
    if (want_opt < 96 || !tt_pread_all(fd, opt, want_opt, (uint64_t)pe + 24))
        return (NTSTATUS_)0xC000007B;
    memcpy(&magic, opt, 2);
    if ((magic != 0x10Bu && magic != 0x20Bu) || ohsz < (magic == 0x20Bu ? 112 : 96)) return (NTSTATUS_)0xC000007B;
    uint32_t size_of_code = 0, entry_rva = 0, sec_align = 0, checksum = 0, num_rva = 0;
    uint16_t os_maj = 0, os_min = 0, sub_maj = 0, sub_min = 0, subsys = 0, dll_chars = 0;
    uint64_t image_base = 0, stk_res = 0, stk_com = 0;
    memcpy(&size_of_code, opt + 4, 4);
    memcpy(&entry_rva, opt + 16, 4);
    memcpy(&sec_align, opt + 32, 4);
    memcpy(&os_maj, opt + 40, 2); memcpy(&os_min, opt + 42, 2);
    memcpy(&sub_maj, opt + 48, 2); memcpy(&sub_min, opt + 50, 2);
    memcpy(&checksum, opt + 64, 4);
    memcpy(&subsys, opt + 68, 2); memcpy(&dll_chars, opt + 70, 2);
    size_t dd_off = 0;
    if (magic == 0x10Bu) {
        uint32_t b32 = 0, r32 = 0, c32 = 0;
        memcpy(&b32, opt + 28, 4); memcpy(&r32, opt + 72, 4); memcpy(&c32, opt + 76, 4);
        memcpy(&num_rva, opt + 92, 4);
        dd_off = 96;
        image_base = b32; stk_res = r32; stk_com = c32;
    } else {
        memcpy(&image_base, opt + 24, 8); memcpy(&stk_res, opt + 72, 8); memcpy(&stk_com, opt + 80, 8);
        memcpy(&num_rva, opt + 108, 4);
        dd_off = 112;
    }
    *file_base = image_base;
    bool sec_has_exec = false;
    uint32_t com_rva = 0, com_sz = 0;
    if (num_rva > 14 && want_opt >= dd_off + 15 * 8) {
        memcpy(&com_rva, opt + dd_off + 14 * 8, 4);
        memcpy(&com_sz, opt + dd_off + 14 * 8 + 4, 4);
    }
    bool cor_present = (com_rva != 0 && com_sz != 0);
    uint32_t cor_file_off = 0;
    bool cor_in_sec = false;
    for (uint16_t si = 0; si < nsec && si < 256; si++) {
        uint8_t sh[40];
        if (!tt_pread_all(fd, sh, sizeof sh, (uint64_t)pe + 24 + ohsz + si * 40u)) break;
        uint32_t vs = 0, va = 0, raw = 0, ptr = 0, sch = 0;
        memcpy(&vs, sh + 8, 4); memcpy(&va, sh + 12, 4); memcpy(&raw, sh + 16, 4);
        memcpy(&ptr, sh + 20, 4); memcpy(&sch, sh + 36, 4);
        if (sch & 0x20000000u /* IMAGE_SCN_MEM_EXECUTE */) sec_has_exec = true;
        uint32_t span = vs ? vs : raw;
        if (cor_present && !cor_in_sec && com_rva >= va && com_rva - va < span && (com_rva - va) < raw) {
            cor_file_off = ptr + (com_rva - va);
            cor_in_sec = true;
        }
    }
    uint16_t cor_maj = 0, cor_min = 0;
    uint32_t cor_flags = 0;
    bool cor_hdr_ok = false;
    if (cor_present && cor_in_sec) {
        uint8_t cor[20] = {};
        if (tt_pread_all(fd, cor, sizeof cor, cor_file_off)) {
            memcpy(&cor_maj, cor + 4, 2);
            memcpy(&cor_min, cor + 6, 2);
            memcpy(&cor_flags, cor + 16, 4);
            cor_hdr_ok = true;
        }
    }
    SII sii = {};
    if (!TT_64 && magic == 0x20Bu) {
        /* WoW64 NtQuerySection(SectionImageInformation) reports fixed 32-bit thunk sentinels for PE32+ images. */
        sii.TransferAddress = (void *)(uintptr_t)0x81231234u;
        sii.MaximumStackSize = 0x100000u;
        sii.CommittedStackSize = 0x10000u;
    } else {
        sii.TransferAddress = (void *)(uintptr_t)(image_base + entry_rva);
        sii.MaximumStackSize = (SIZE_T)stk_res;
        sii.CommittedStackSize = (SIZE_T)stk_com;
    }
    sii.SubSystemType = subsys;
    sii.MinorSubsystemVersion = sub_min; sii.MajorSubsystemVersion = sub_maj;
    sii.MajorOperatingSystemVersion = os_maj; sii.MinorOperatingSystemVersion = os_min;
    sii.ImageCharacteristics = chars; sii.DllCharacteristics = dll_chars; sii.Machine = machine;
    bool flat = sec_align && (sec_align % 4096u) != 0;
    sii.ImageContainsCode = (size_of_code || entry_rva || flat || sec_has_exec) ? 1 : 0;
    bool il_only = cor_hdr_ok && (cor_flags & 1u /* COMIMAGE_FLAGS_ILONLY */) &&
                   (cor_maj > 2 || (cor_maj == 2 && cor_min >= 5));
    bool native_ready = il_only && magic == 0x10Bu && !(cor_flags & 2u /* COMIMAGE_FLAGS_32BITREQUIRED */);
    bool prefer_32 = il_only && magic == 0x10Bu && (cor_flags & 0x20000u /* COMIMAGE_FLAGS_32BITPREFERRED */);
    bool dyn_reloc = (dll_chars & 0x0040u /* IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE */) &&
                     !flat && !cor_present;
    sii.ImageFlags = (native_ready ? 0x01u : 0u) |
                     (il_only ? 0x02u : 0u) |
                     (dyn_reloc ? 0x04u : 0u) |
                     (flat ? 0x08u : 0u) |
                     (prefer_32 ? 0x20u : 0u);
    sii.LoaderFlags = cor_present ? 1u : 0u;
    struct stat st;
    if (!fstat(fd, &st))
        sii.ImageFileSize = st.st_size > 0xFFFFFFFFll ? 0xFFFFFFFFu : (ULONG)st.st_size;
    sii.CheckSum = checksum;
    memcpy(out, &sii, sizeof sii);
    return ST_SUCCESS;
}

/* SectionBasicInformation (0) and SectionImageInformation (1, for SEC_IMAGE sections) */
static WINAPI NTSTATUS_ tt_NtQuerySection(HANDLE h, int cls, void *buf, SIZE_T len, SIZE_T *ret)
{
    struct SBI { void *BaseAddress; ULONG AllocationAttributes; alignas(8) LONGLONG MaximumSize; };
    static_assert(sizeof(SBI) == (TT_64 ? 24 : 16), "SECTION_BASIC_INFORMATION size");
    NTSTATUS pst = 0;
    if (ret && !tt_probe_write_range(ret, sizeof *ret, &pst)) return (NTSTATUS_)pst;
    SIZE_T need = 0;
    const int max_cls = TT_64 ? 3 : 2;
    auto wow_rl = [&](int c) -> SIZE_T { return c == 0 ? (SIZE_T)0xFFFFFFF8u : (c == 1 ? (SIZE_T)0xFFFFFFF0u : (SIZE_T)0xFFFFFFFCu); };
    if (!TT_64) {
        if (cls < 0 || cls > max_cls) return ST_INVALID_INFO_CLASS;
        need = cls == 0 ? sizeof(SBI) : (cls == 1 ? sizeof(SII) : sizeof(ULONG_PTR));
        if (!buf || len < need) {
            if (ret) { SIZE_T w = wow_rl(cls); (void)tt_poke_copy(ret, &w, sizeof w); }
            return ST_INFO_LENGTH_MISMATCH;
        }
        if (cls == 0 && len && !tt_probe_write_range(buf, len, &pst)) return (NTSTATUS_)pst;
    } else {
        if (len && !tt_probe_write_range(buf, len, &pst)) return (NTSTATUS_)pst;
        if (cls < 0 || cls > max_cls) return ST_INVALID_INFO_CLASS;
        need = cls == 0 ? sizeof(SBI) : (cls == 1 ? sizeof(SII) : sizeof(ULONG_PTR));
        if (!buf || len < need) return ST_INFO_LENGTH_MISMATCH;
    }
    tt::Ref o; DWORD acc;
    if (NTSTATUS_ st = tt_nt_ref_rights(h, TT_OBJ_MAPPING, o, &acc)) {
        if (!TT_64 && ret) { SIZE_T w = wow_rl(cls); (void)tt_poke_copy(ret, &w, sizeof w); }
        return st;
    }
    if (acc && !(acc & 0x0001u /* SECTION_QUERY */)) return ST_ACCESS_DENIED;
    if (cls >= 1) {
        if (!(o->u.mapping.prot & 0x1000000) || o->u.mapping.fd < 0) {
            if (!TT_64 && ret) { SIZE_T w = wow_rl(cls); (void)tt_poke_copy(ret, &w, sizeof w); }
            return (NTSTATUS_)0xC0000049;   /* STATUS_SECTION_NOT_IMAGE */
        }
        if (!TT_64 && len && !tt_probe_write_range(buf, len, &pst)) return (NTSTATUS_)pst;
        if (cls == 2) {   /* SectionRelocationInformation */
            ULONG_PTR delta = 0;
            if (!tt_poke_copy(buf, &delta, sizeof delta)) return ST_ACCESS_VIOLATION;
            if (ret && !tt_poke_copy(ret, &need, sizeof need)) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        }
        SII sii; uint64_t file_base = 0;
        if (NTSTATUS_ st = tt_section_image_info(o->u.mapping.fd, &sii, &file_base)) return st;
        if (cls == 3) {   /* SectionOriginalBaseInformation (x64) */
            ULONG_PTR orig = (ULONG_PTR)file_base;
            if (!tt_poke_copy(buf, &orig, sizeof orig)) return ST_ACCESS_VIOLATION;
            if (ret && !tt_poke_copy(ret, &need, sizeof need)) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        }
        extern uint64_t tt_section_module_base(int fd);
        if (uint64_t at = tt_section_module_base(o->u.mapping.fd))   /* the image Windows relocated for the module (probe_images, *.section.image.information) */
            sii.TransferAddress = (void *)((uintptr_t)sii.TransferAddress + (uintptr_t)(at - file_base));
        if (!tt_poke_copy(buf, &sii, sizeof sii)) return ST_ACCESS_VIOLATION;
        if (ret && !tt_poke_copy(ret, &need, sizeof need)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    SBI sbi = {};
    sbi.BaseAddress = NULL;
    const DWORD mp = o->u.mapping.prot;
    bool image = (mp & 0x1000000) != 0, pagefile = !image && !(mp & 0x800000 /* SEC_FILE */);
    DWORD cache_attr = mp & (0x10000000u /* SEC_NOCACHE */ | 0x40000000u /* SEC_WRITECOMBINE */);
    sbi.AllocationAttributes = image ? 0x1800000u /* SEC_IMAGE | SEC_FILE */
                             : !pagefile ? (0x800000u /* SEC_FILE */ | cache_attr)
                             : ((mp & 0x4000000u ? 0x4000000u /* SEC_RESERVE */ : 0x8000000u /* SEC_COMMIT */) | cache_attr);
    sbi.MaximumSize = (LONGLONG)__atomic_load_n(&o->u.mapping.size, __ATOMIC_ACQUIRE);
    /* pagefile-backed sections report page-aligned MaximumSize; SEC_IMAGE preserves explicit MaximumSize (file_map.cpp aligns when omitted). */
    if (pagefile) sbi.MaximumSize = (sbi.MaximumSize + 0xFFF) & ~(LONGLONG)0xFFF;
    if (!tt_poke_copy(buf, &sbi, sizeof sbi)) return ST_ACCESS_VIOLATION;
    if (ret && !tt_poke_copy(ret, &need, sizeof need)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

/* NtSuspendProcess/NtResumeProcess on another process: its handle broker suspends or resumes every thread, by the count
 * SuspendThread uses. (Bug: SIGSTOP stopped the process as a whole, its broker too: VirtualAllocEx, VirtualProtectEx,
 * VirtualQueryEx, CreateRemoteThread, GetThreadContext and DuplicateHandle on it waited for seconds and failed.) Our own
 * process: not supported. */
static WINAPI NTSTATUS_ suspend_process(HANDLE h, bool resume)
{
    if (h == (HANDLE)(LONG_PTR)-1) return ST_NOT_SUPPORTED;
    tt::Ref o; DWORD rights;
    if (NTSTATUS_ st = tt_nt_ref_rights(h, TT_OBJ_PROCESS, o, &rights)) return st;
    if (!tt_rights_any(rights, 0x0800 /* PROCESS_SUSPEND_RESUME */) || o->u.process.host) return ST_ACCESS_DENIED;
    pid_t pid = o->u.process.pid;
    if (pid == (pid_t)tt_self_pid()) return ST_NOT_SUPPORTED;
    extern bool tt_spawn_ended(HANDLE h);
    extern DWORD tt_hbroker_suspend_process(pid_t pid, bool resume);
    tt_spawn_wait_setup(h);   /* a child that was just created */
    if (tt_spawn_ended(h)) return (NTSTATUS_)0xC000010A;   /* STATUS_PROCESS_IS_TERMINATING */
    if (tt_hbroker_suspend_process(pid, resume)) return tt_spawn_ended(h) ? (NTSTATUS_)0xC000010A : ST_ACCESS_DENIED;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS_ tt_NtSuspendProcess(HANDLE h) { return suspend_process(h, false); }
static WINAPI NTSTATUS_ tt_NtResumeProcess(HANDLE h)
{
    NTSTATUS_ st = suspend_process(h, true);
    if (!st) { extern void tt_spawn_resume_process(HANDLE h); tt_spawn_resume_process(h); }
    return st;
}
static inline bool vm_range_in_user(const void *p, SIZE_T n)
{
    uintptr_t umax = tt_probe_user_max();
    uintptr_t a = (uintptr_t)p;
    if (a > umax) return false;
    if (n && (a + n - 1 < a || a + n - 1 > umax)) return false;
    return true;
}
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_read_virtual_memory_impl(HANDLE h, const void *addr, void *buf, SIZE_T n, SIZE_T *done, bool probe_buf, bool probe_done)
{
    extern bool tt_vm_hidden_overlaps(const void *p, size_t n);   /* kernel32_vm.cpp */
    NTSTATUS pst = 0;
    if (probe_done && done && (tt_vm_hidden_overlaps(done, sizeof(SIZE_T)) || !tt_probe_write_range(done, sizeof(SIZE_T), &pst)))
        return pst ? (NTSTATUS_)pst : ST_ACCESS_VIOLATION;
    if ((TT_64 ? !vm_range_in_user(addr, n) : (n && (uintptr_t)addr + n - 1 < (uintptr_t)addr)) ||
        (probe_buf && !vm_range_in_user(buf, n))) return ST_ACCESS_VIOLATION;
    if (done) { SIZE_T z = 0; if (!tt_poke_copy(done, &z, sizeof z)) return ST_ACCESS_VIOLATION; }
    if (!n) return ST_SUCCESS;
    {
        tt::Ref r; DWORD rights;
        if (NTSTATUS_ st = tt_nt_ref_rights(h, TT_OBJ_PROCESS, r, &rights)) return st;
        if (!tt_rights_any(rights, 0x10 /* PROCESS_VM_READ */)) return ST_ACCESS_DENIED;
    }
    if (probe_buf && !tt_probe_write_range(buf, n, &pst)) {
        if (pst == (NTSTATUS)0x80000001 /* STATUS_GUARD_PAGE_VIOLATION */) return (NTSTATUS_)pst;
        if (!buf) return (NTSTATUS_)0x8000000D;   /* STATUS_PARTIAL_COPY: NULL user destination buffer */
    }
    extern BOOL tt_vm_read(HANDLE p, const void *addr, void *buf, SIZE_T n, SIZE_T *done, bool probe_buf);   /* kernel32_ext.cpp */
    DWORD saved = tt_get_last_error();
    SIZE_T local_done = 0;
    BOOL ok = tt_vm_read(h, addr, buf, n, &local_done, probe_buf);
    DWORD e = tt_get_last_error();
    tt_set_last_error(saved);
    if (ok) {
        if (done && !tt_poke_copy(done, &local_done, sizeof local_done)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    if (e == ERROR_PARTIAL_COPY || e == 998 /* ERROR_NOACCESS */) {
        if (done) (void)tt_poke_copy(done, &local_done, sizeof local_done);
        return (NTSTATUS_)0x8000000D;   /* STATUS_PARTIAL_COPY */
    }
    return e == ERROR_INVALID_HANDLE ? ST_INVALID_HANDLE : ST_ACCESS_DENIED;
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtReadVirtualMemory(HANDLE h, const void *addr, void *buf, SIZE_T n, SIZE_T *done)
{
    return nt_read_virtual_memory_impl(h, addr, buf, n, done, true, true);
}
/* no protection changes (WriteProcessMemory's are its own): a page it cannot write is STATUS_PARTIAL_COPY with what was
 * written (topic 179: it was WriteProcessMemory, which writes PAGE_EXECUTE_READ pages and ACCESS_DENIED for everything else) */
static WINAPI __attribute__((noinline)) NTSTATUS_ nt_write_virtual_memory_impl(HANDLE h, void *addr, const void *buf, SIZE_T n, SIZE_T *done, bool probe_buf, bool probe_done)
{
    extern bool tt_vm_hidden_overlaps(const void *p, size_t n);   /* kernel32_vm.cpp */
    NTSTATUS pst = 0;
    if (probe_done && done && (tt_vm_hidden_overlaps(done, sizeof(SIZE_T)) || !tt_probe_write_range(done, sizeof(SIZE_T), &pst)))
        return pst ? (NTSTATUS_)pst : ST_ACCESS_VIOLATION;
    if (!vm_range_in_user(addr, n) || (probe_buf && !vm_range_in_user(buf, n))) return ST_ACCESS_VIOLATION;
    if (done) { SIZE_T z = 0; if (!tt_poke_copy(done, &z, sizeof z)) return ST_ACCESS_VIOLATION; }
    if (!n) return ST_SUCCESS;
    {
        tt::Ref r; DWORD rights;
        if (NTSTATUS_ st = tt_nt_ref_rights(h, TT_OBJ_PROCESS, r, &rights)) return st;
        if (!tt_rights_any(rights, 0x20 /* PROCESS_VM_WRITE */)) return ST_ACCESS_DENIED;
    }
    if (probe_buf && !tt_probe_read_range(buf, n, &pst)) {
        if (pst == (NTSTATUS)0x80000001 /* STATUS_GUARD_PAGE_VIOLATION */) return (NTSTATUS_)pst;
        return (NTSTATUS_)0x8000000D;   /* STATUS_PARTIAL_COPY: unreadable user source buffer */
    }
    SIZE_T local_done = 0;
    DWORD e = tt_vm_write(h, addr, buf, n, &local_done, false);
    if (e == 0 || e == ERROR_PARTIAL_COPY) {
        if (done && !tt_poke_copy(done, &local_done, sizeof local_done) && e == 0) return ST_ACCESS_VIOLATION;
    }
    switch (e) {
    case 0: return ST_SUCCESS;
    case ERROR_PARTIAL_COPY: return (NTSTATUS_)0x8000000D;   /* STATUS_PARTIAL_COPY */
    case ERROR_INVALID_HANDLE: return ST_INVALID_HANDLE;
    default: return ST_ACCESS_DENIED;
    }
}
static WINAPI TT_NOSP NTSTATUS_ tt_NtWriteVirtualMemory(HANDLE h, void *addr, const void *buf, SIZE_T n, SIZE_T *done)
{
    return nt_write_virtual_memory_impl(h, addr, buf, n, done, true, true);
}

TT_EXPORTS("ntdll", ntdll_section, TT_X(NtQuerySection), { "ZwQuerySection", (void *)tt_NtQuerySection },
    TT_X(NtSuspendProcess), TT_X(NtResumeProcess), TT_X(NtReadVirtualMemory), TT_X(NtWriteVirtualMemory),
    { "ZwReadVirtualMemory", (void *)tt_NtReadVirtualMemory }, { "ZwWriteVirtualMemory", (void *)tt_NtWriteVirtualMemory })

/* ---- MD5Init / MD5Update / MD5Final (RFC 1321, Windows 104-byte MD5_CTX layout) ---- */
struct TT_MD5_CTX {
    uint32_t i[2];
    uint32_t buf[4];
    uint8_t  in[64];
    uint8_t  digest[16];
};
static_assert(sizeof(TT_MD5_CTX) == 104, "MD5_CTX size");
static_assert(offsetof(TT_MD5_CTX, i) == 0, "MD5_CTX::i");
static_assert(offsetof(TT_MD5_CTX, buf) == 8, "MD5_CTX::buf");
static_assert(offsetof(TT_MD5_CTX, in) == 24, "MD5_CTX::in");
static_assert(offsetof(TT_MD5_CTX, digest) == 88, "MD5_CTX::digest");

static void md5_transform(uint32_t state[4], const uint8_t block[64])
{
    static const uint32_t k[64] = {
        0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu, 0xf57c0fafu, 0x4787c62au, 0xa8304613u, 0xfd469501u,
        0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu, 0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u,
        0xf61e2562u, 0xc040b340u, 0x265e5a51u, 0xe9b6c7aau, 0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u,
        0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu, 0xa9e3e905u, 0xfcefa3f8u, 0x676f02d9u, 0x8d2a4c8au,
        0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu, 0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u,
        0x289b7ec6u, 0xeaa127fau, 0xd4ef3085u, 0x04881d05u, 0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,
        0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u, 0x655b59c3u, 0x8f0ccc92u, 0xffeff47du, 0x85845dd1u,
        0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u, 0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u,
    };
    static const uint8_t shift[4][4] = {
        { 7, 12, 17, 22 }, { 5, 9, 14, 20 }, { 4, 11, 16, 23 }, { 6, 10, 15, 21 }
    };
    uint32_t m[16];
    memcpy(m, block, sizeof m);
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    for (unsigned i = 0; i < 64; i++) {
        uint32_t f, g;
        if (i < 16)      { f = d ^ (b & (c ^ d)); g = i; }
        else if (i < 32) { f = c ^ (d & (b ^ c)); g = (5u * i + 1u) & 15u; }
        else if (i < 48) { f = b ^ c ^ d;         g = (3u * i + 5u) & 15u; }
        else             { f = c ^ (b | ~d);      g = (7u * i) & 15u; }
        uint32_t s = shift[i >> 4][i & 3u];
        uint32_t t = a + f + k[i] + m[g];
        a = d; d = c; c = b;
        b += (t << s) | (t >> (32u - s));
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
}

extern __thread uintptr_t tt_peek_fault_addr;   /* kernel32_heap.cpp / seh*.cpp */
#ifdef __x86_64__
extern "C" uintptr_t tt_ntdll_fault_pc;
extern "C" WINAPI void tt_raise_exception_retriable(DWORD, DWORD, DWORD, const ULONG_PTR *, CONTEXT *, uintptr_t fault_pc);
#else
extern uintptr_t tt_ntdll_fault_pc32;
extern __thread uintptr_t tt_raise_fault_pc32;
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
#endif

static constexpr uint32_t md5_init_hdr[6] = {
    0u, 0u, 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u
};

struct md5_fault {
    DWORD code;
    ULONG_PTR info[2];
};

enum md5_phase : uint8_t {
    MD5_PH_INIT_WR,
    MD5_PH_UPD_RD_CTX,
    MD5_PH_UPD_WR_CNT,
    MD5_PH_UPD_DATA,
    MD5_PH_UPD_WR_CTX,
    MD5_PH_FIN_RD_CTX,
    MD5_PH_FIN_WR_CTX,
};

struct md5_resume_state {
    md5_fault flt;
    md5_phase phase;
    uint8_t off;
    uint32_t used;
    uint8_t *ctx_raw;
    const uint8_t *data;
    uint32_t len;
    TT_MD5_CTX c;
};

/* 0-syscall fault-guarded copy via tt_peek_table: rview_fault (vm==3) and tt_lazy_export_dir
 * retry transparently inside fault_handler; PAGE_GUARD (vm==1) and AV (vm==0) jump to label 2
 * with exact progress (n - rem) and faulting address intact. */
static inline bool md5_copy_user(void *dst, const void *src, size_t n, bool write_user, size_t *done_out, md5_fault *flt)
{
    if (write_user ? tt_poke_copy(dst, src, n, done_out) : tt_peek_copy(dst, src, n, done_out)) return true;
    if (tt_peek_fault_vm < 0) {
        /* x64 #GP (non-canonical address): Windows reports { 0, ~(ULONG_PTR)0 }. */
        flt->code = 0xC0000005u /* STATUS_ACCESS_VIOLATION */;
        flt->info[0] = 0;
        flt->info[1] = ~(ULONG_PTR)0;
    } else {
        flt->code = (tt_peek_fault_vm == 1) ? 0x80000001u /* STATUS_GUARD_PAGE_VIOLATION */
                                            : 0xC0000005u /* STATUS_ACCESS_VIOLATION */;
        flt->info[0] = write_user ? 1 : 0;
        flt->info[1] = (ULONG_PTR)tt_peek_fault_addr;
    }
    return false;
}

static inline void md5_feed(TT_MD5_CTX *c, uint32_t *used_p, const uint8_t *p, uint32_t rem)
{
    uint32_t used = *used_p;
    if (used) {
        uint32_t fill = 64u - used;
        if (rem < fill) {
            memcpy(c->in + used, p, rem);
            *used_p = used + rem;
            return;
        }
        memcpy(c->in + used, p, fill);
        md5_transform(c->buf, c->in);
        p += fill;
        rem -= fill;
        used = 0;
    }
    while (rem >= 64u) {
        md5_transform(c->buf, p);
        p += 64u;
        rem -= 64u;
    }
    if (rem) {
        memcpy(c->in, p, rem);
        used = rem;
    }
    *used_p = used;
}

static inline void md5_pad_and_finish(TT_MD5_CTX *c)
{
    uint32_t used = (c->i[0] >> 3) & 63u;
    c->in[used++] = 0x80u;
    if (used > 56u) {
        memset(c->in + used, 0, 64u - used);
        md5_transform(c->buf, c->in);
        used = 0;
    }
    memset(c->in + used, 0, 56u - used);
    memcpy(c->in + 56, c->i, 8);
    md5_transform(c->buf, c->in);
    memcpy(c->digest, c->buf, 16);
}

static __thread md5_resume_state md5_pending_state;

static bool md5_resume(md5_resume_state *st)
{
    constexpr size_t state_sz = offsetof(TT_MD5_CTX, digest);
    constexpr size_t buf_off = offsetof(TT_MD5_CTX, buf);
    size_t done = 0;
    switch (st->phase) {
    case MD5_PH_INIT_WR:
        if (!md5_copy_user(st->ctx_raw + st->off, (const uint8_t *)md5_init_hdr + st->off, sizeof md5_init_hdr - st->off, true, &done, &st->flt)) {
            st->off = (uint8_t)(st->off + done);
            return false;
        }
        return true;

    case MD5_PH_UPD_RD_CTX:
        if (!md5_copy_user((uint8_t *)&st->c + st->off, st->ctx_raw + st->off, state_sz - st->off, false, &done, &st->flt)) {
            st->off = (uint8_t)(st->off + done);
            return false;
        }
        {
            uint32_t prev = st->c.i[0];
            st->used = (prev >> 3) & 63u;
            st->c.i[0] = prev + (st->len << 3);
            if (st->c.i[0] < prev) st->c.i[1]++;
            st->c.i[1] += (st->len >> 29);
        }
        st->phase = MD5_PH_UPD_WR_CNT;
        st->off = 0;
        [[fallthrough]];

    case MD5_PH_UPD_WR_CNT:
        if (!md5_copy_user(st->ctx_raw + st->off, (const uint8_t *)st->c.i + st->off, sizeof st->c.i - st->off, true, &done, &st->flt)) {
            st->off = (uint8_t)(st->off + done);
            return false;
        }
        if (!st->len) return true;
        st->phase = MD5_PH_UPD_DATA;
        [[fallthrough]];

    case MD5_PH_UPD_DATA: {
        uint8_t chunk[2048];
        while (st->len) {
            uint32_t take = st->len < sizeof chunk ? st->len : (uint32_t)sizeof chunk;
            bool ok = md5_copy_user(chunk, st->data, take, false, &done, &st->flt);
            if (done) {
                md5_feed(&st->c, &st->used, chunk, (uint32_t)done);
                st->data += done;
                st->len -= (uint32_t)done;
            }
            if (!ok) return false;
        }
        st->phase = MD5_PH_UPD_WR_CTX;
        st->off = (uint8_t)buf_off;
        [[fallthrough]];
    }

    case MD5_PH_UPD_WR_CTX:
        if (!md5_copy_user(st->ctx_raw + st->off, (const uint8_t *)&st->c + st->off, state_sz - st->off, true, &done, &st->flt)) {
            st->off = (uint8_t)(st->off + done);
            return false;
        }
        return true;

    case MD5_PH_FIN_RD_CTX:
        if (!md5_copy_user((uint8_t *)&st->c + st->off, st->ctx_raw + st->off, state_sz - st->off, false, &done, &st->flt)) {
            st->off = (uint8_t)(st->off + done);
            return false;
        }
        md5_pad_and_finish(&st->c);
        st->phase = MD5_PH_FIN_WR_CTX;
        st->off = 0;
        [[fallthrough]];

    case MD5_PH_FIN_WR_CTX:
        if (!md5_copy_user(st->ctx_raw + st->off, (const uint8_t *)&st->c + st->off, sizeof st->c - st->off, true, &done, &st->flt)) {
            st->off = (uint8_t)(st->off + done);
            return false;
        }
        return true;
    }
    return true;
}

extern "C" __attribute__((used)) WINAPI TT_NOSP md5_resume_state *tt_md5_init_inner(void *ctx_raw)
{
    md5_fault flt;
    size_t done = 0;
    if (__builtin_expect(md5_copy_user(ctx_raw, md5_init_hdr, sizeof md5_init_hdr, true, &done, &flt), 1))
        return nullptr;
    md5_pending_state.flt = flt;
    md5_pending_state.phase = MD5_PH_INIT_WR;
    md5_pending_state.off = (uint8_t)done;
    md5_pending_state.ctx_raw = (uint8_t *)ctx_raw;
    return &md5_pending_state;
}

extern "C" __attribute__((used)) WINAPI md5_resume_state *tt_md5_update_inner(void *ctx_raw, const unsigned char *data, unsigned int len)
{
    constexpr size_t state_sz = offsetof(TT_MD5_CTX, digest);
    constexpr size_t buf_off = offsetof(TT_MD5_CTX, buf);
    TT_MD5_CTX c;
    md5_fault flt;
    size_t done = 0;
    if (__builtin_expect(!md5_copy_user(&c, ctx_raw, state_sz, false, &done, &flt), 0)) {
        md5_pending_state.flt = flt;
        md5_pending_state.phase = MD5_PH_UPD_RD_CTX;
        md5_pending_state.off = (uint8_t)done;
        md5_pending_state.ctx_raw = (uint8_t *)ctx_raw;
        md5_pending_state.data = data;
        md5_pending_state.len = len;
        if (done) memcpy(&md5_pending_state.c, &c, done);
        return &md5_pending_state;
    }
    uint32_t prev = c.i[0];
    uint32_t used = (prev >> 3) & 63u;
    c.i[0] = prev + (len << 3);
    if (c.i[0] < prev) c.i[1]++;
    c.i[1] += (len >> 29);
    /* Write bit count first, matching Windows (read-only ctx faults even when len == 0). */
    if (__builtin_expect(!md5_copy_user(ctx_raw, c.i, sizeof c.i, true, &done, &flt), 0)) {
        md5_pending_state.flt = flt;
        md5_pending_state.phase = MD5_PH_UPD_WR_CNT;
        md5_pending_state.off = (uint8_t)done;
        md5_pending_state.used = used;
        md5_pending_state.ctx_raw = (uint8_t *)ctx_raw;
        md5_pending_state.data = data;
        md5_pending_state.len = len;
        md5_pending_state.c = c;
        return &md5_pending_state;
    }
    if (!len) return nullptr;
    uint8_t chunk[2048];
    while (len) {
        uint32_t take = len < sizeof chunk ? len : (uint32_t)sizeof chunk;
        bool ok = md5_copy_user(chunk, data, take, false, &done, &flt);
        if (done) {
            md5_feed(&c, &used, chunk, (uint32_t)done);
            data += done;
            len -= (uint32_t)done;
        }
        if (__builtin_expect(!ok, 0)) {
            md5_pending_state.flt = flt;
            md5_pending_state.phase = MD5_PH_UPD_DATA;
            md5_pending_state.used = used;
            md5_pending_state.ctx_raw = (uint8_t *)ctx_raw;
            md5_pending_state.data = data;
            md5_pending_state.len = len;
            md5_pending_state.c = c;
            return &md5_pending_state;
        }
    }
    if (__builtin_expect(!md5_copy_user((uint8_t *)ctx_raw + buf_off, (const uint8_t *)&c + buf_off, state_sz - buf_off, true, &done, &flt), 0)) {
        md5_pending_state.flt = flt;
        md5_pending_state.phase = MD5_PH_UPD_WR_CTX;
        md5_pending_state.off = (uint8_t)(buf_off + done);
        md5_pending_state.ctx_raw = (uint8_t *)ctx_raw;
        md5_pending_state.c = c;
        return &md5_pending_state;
    }
    return nullptr;
}

extern "C" __attribute__((used)) WINAPI md5_resume_state *tt_md5_final_inner(void *ctx_raw)
{
    constexpr size_t state_sz = offsetof(TT_MD5_CTX, digest);
    TT_MD5_CTX c;
    md5_fault flt;
    size_t done = 0;
    if (__builtin_expect(!md5_copy_user(&c, ctx_raw, state_sz, false, &done, &flt), 0)) {
        md5_pending_state.flt = flt;
        md5_pending_state.phase = MD5_PH_FIN_RD_CTX;
        md5_pending_state.off = (uint8_t)done;
        md5_pending_state.ctx_raw = (uint8_t *)ctx_raw;
        if (done) memcpy(&md5_pending_state.c, &c, done);
        return &md5_pending_state;
    }
    md5_pad_and_finish(&c);
    if (__builtin_expect(!md5_copy_user(ctx_raw, &c, sizeof c, true, &done, &flt), 0)) {
        md5_pending_state.flt = flt;
        md5_pending_state.phase = MD5_PH_FIN_WR_CTX;
        md5_pending_state.off = (uint8_t)done;
        md5_pending_state.ctx_raw = (uint8_t *)ctx_raw;
        md5_pending_state.c = c;
        return &md5_pending_state;
    }
    return nullptr;
}

#ifdef __x86_64__
/* Titania frames have no PE unwind info, so on x64 fault paths capture the caller's context via
 * tt_seh_fault_tramp (seh_asm.S) and raise via tt_raise_exception_retriable so both VEH
 * (including EXCEPTION_CONTINUE_EXECUTION retries) and frame-based __try/__except work cleanly. */
extern "C" __attribute__((used, no_sanitize_address)) WINAPI void tt_md5_handle_fault(md5_resume_state *tls, CONTEXT *caller_ctx)
{
    md5_resume_state st = *tls;   /* local copy: re-entrant if a handler calls MD5* */
    uintptr_t fault_pc = __atomic_load_n(&tt_ntdll_fault_pc, __ATOMIC_ACQUIRE);
    for (;;) {
        CONTEXT ctx = *caller_ctx;
        tt_raise_exception_retriable(st.flt.code, 0, 2, st.flt.info, &ctx, fault_pc);
        if (md5_resume(&st)) return;
    }
}
#define MD5_SEH_WRAP(sym, inner)                                                                       \
    extern "C" WINAPI void sym(void);                                                                  \
    __asm__(".pushsection .text\n\t.globl " #sym "\n\t.type " #sym ",@function\n" #sym ":\n\t"         \
            ".cfi_startproc\n\t"                                                                       \
            "pushq %rbp\n\t.cfi_def_cfa_offset 16\n\t.cfi_offset %rbp, -16\n\t"                        \
            "movq %rsp, %rbp\n\t.cfi_def_cfa_register %rbp\n\t"                                        \
            "andq $-16, %rsp\n\tsubq $0x20, %rsp\n\t"                                                  \
            "call " #inner "\n\t"                                                                      \
            "testq %rax, %rax\n\tjnz 1f\n\t"                                                           \
            "movq %rbp, %rsp\n\tpopq %rbp\n\t.cfi_remember_state\n\t.cfi_def_cfa %rsp, 8\n\tret\n"     \
            "1:\n\t.cfi_restore_state\n\t"                                                             \
            "leaq tt_md5_handle_fault(%rip), %r11\n\tjmp tt_seh_fault_tramp\n\t"                       \
            ".cfi_endproc\n\t.size " #sym ", . - " #sym "\n\t.popsection\n");
MD5_SEH_WRAP(tt_MD5Init, tt_md5_init_inner)
MD5_SEH_WRAP(tt_MD5Update, tt_md5_update_inner)
MD5_SEH_WRAP(tt_MD5Final, tt_md5_final_inner)
#undef MD5_SEH_WRAP
#else
/* no_sanitize_address on the thin raise/unwind wrappers avoids leaving poisoned stack shadow under SAN=asan
 * when an i386 SEH handler unwinds out of tt_RaiseException via restore_context. */
static __attribute__((noinline, no_sanitize_address)) void md5_handle_fault_32(md5_resume_state *tls)
{
    md5_resume_state st = *tls;
    uintptr_t fault_pc = __atomic_load_n(&tt_ntdll_fault_pc32, __ATOMIC_ACQUIRE);
    for (;;) {
        tt_raise_fault_pc32 = fault_pc;
        tt_RaiseException(st.flt.code, 0, 2, st.flt.info);
        if (md5_resume(&st)) return;
    }
}
static __attribute__((no_sanitize_address)) WINAPI void tt_MD5Init(void *ctx_raw)
{
    if (md5_resume_state *s = tt_md5_init_inner(ctx_raw)) md5_handle_fault_32(s);
}
static __attribute__((no_sanitize_address)) WINAPI void tt_MD5Update(void *ctx_raw, const unsigned char *data, unsigned int len)
{
    if (md5_resume_state *s = tt_md5_update_inner(ctx_raw, data, len)) md5_handle_fault_32(s);
}
static __attribute__((no_sanitize_address)) WINAPI void tt_MD5Final(void *ctx_raw)
{
    if (md5_resume_state *s = tt_md5_final_inner(ctx_raw)) md5_handle_fault_32(s);
}
#endif

TT_EXPORTS("ntdll", ntdll_md5, TT_X(MD5Init), TT_X(MD5Update), TT_X(MD5Final))
TT_EXPORTS("advapi32", advapi32_md5, TT_X(MD5Init), TT_X(MD5Update), TT_X(MD5Final))

/* ---- RtlCreateProcessParameters / Ex / RtlDestroyProcessParameters / Normalize / DeNormalize ---- */
struct TT_CURDIR {
    UNICODE_STRING DosPath;
    HANDLE Handle;
};
struct TT_RTL_DRIVE_LETTER_CURDIR {
    USHORT Flags;
    USHORT Length;
    ULONG TimeStamp;
    UNICODE_STRING DosPath;
};
struct TT_RTL_USER_PROCESS_PARAMETERS {
    ULONG MaximumLength;
    ULONG Length;
    ULONG Flags;
    ULONG DebugFlags;
    HANDLE ConsoleHandle;
    ULONG ConsoleFlags;
    TT_PAD64(pad0)
    HANDLE StandardInput;
    HANDLE StandardOutput;
    HANDLE StandardError;
    TT_CURDIR CurrentDirectory;
    UNICODE_STRING DllPath;
    UNICODE_STRING ImagePathName;
    UNICODE_STRING CommandLine;
    PVOID Environment;
    ULONG StartingX;
    ULONG StartingY;
    ULONG CountX;
    ULONG CountY;
    ULONG CountCharsX;
    ULONG CountCharsY;
    ULONG FillAttribute;
    ULONG WindowFlags;
    ULONG ShowWindowFlags;
    TT_PAD64(pad1)
    UNICODE_STRING WindowTitle;
    UNICODE_STRING DesktopInfo;
    UNICODE_STRING ShellInfo;
    UNICODE_STRING RuntimeData;
    TT_RTL_DRIVE_LETTER_CURDIR CurrentDirectores[32];
    ULONG_PTR EnvironmentSize;
    ULONG_PTR EnvironmentVersion;
    PVOID PackageDependencyData;
    ULONG ProcessGroupId;
    ULONG LoaderThreads;
};
static_assert(offsetof(TT_RTL_USER_PROCESS_PARAMETERS, CurrentDirectory) == (TT_64 ? 0x38 : 0x24), "RUPP.CurrentDirectory");
static_assert(offsetof(TT_RTL_USER_PROCESS_PARAMETERS, DllPath) == (TT_64 ? 0x50 : 0x30), "RUPP.DllPath");
static_assert(offsetof(TT_RTL_USER_PROCESS_PARAMETERS, ImagePathName) == (TT_64 ? 0x60 : 0x38), "RUPP.ImagePathName");
static_assert(offsetof(TT_RTL_USER_PROCESS_PARAMETERS, CommandLine) == (TT_64 ? 0x70 : 0x40), "RUPP.CommandLine");
static_assert(offsetof(TT_RTL_USER_PROCESS_PARAMETERS, Environment) == (TT_64 ? 0x80 : 0x48), "RUPP.Environment");
static_assert(offsetof(TT_RTL_USER_PROCESS_PARAMETERS, WindowTitle) == (TT_64 ? 0xB0 : 0x70), "RUPP.WindowTitle");
static_assert(offsetof(TT_RTL_USER_PROCESS_PARAMETERS, DesktopInfo) == (TT_64 ? 0xC0 : 0x78), "RUPP.DesktopInfo");
static_assert(offsetof(TT_RTL_USER_PROCESS_PARAMETERS, ShellInfo) == (TT_64 ? 0xD0 : 0x80), "RUPP.ShellInfo");
static_assert(offsetof(TT_RTL_USER_PROCESS_PARAMETERS, RuntimeData) == (TT_64 ? 0xE0 : 0x88), "RUPP.RuntimeData");
static_assert(offsetof(TT_RTL_USER_PROCESS_PARAMETERS, EnvironmentSize) == (TT_64 ? 0x3F0 : 0x290), "RUPP.EnvironmentSize");
static_assert(sizeof(TT_RTL_USER_PROCESS_PARAMETERS) == (TT_64 ? 0x410 : 0x2A4), "RUPP.size");

static constexpr ULONG PP_FLAG_NORMALIZED = 0x00000001u;

static void pp_norm_ptr(const void *base, WCHAR **p)
{
    if (*p) *p = (WCHAR *)((const uint8_t *)base + (uintptr_t)*p);
}
static void pp_denorm_ptr(const void *base, WCHAR **p)
{
    if (*p) *p = (WCHAR *)(uintptr_t)((const uint8_t *)*p - (const uint8_t *)base);
}

static WINAPI TT_RTL_USER_PROCESS_PARAMETERS *tt_RtlNormalizeProcessParams(TT_RTL_USER_PROCESS_PARAMETERS *params)
{
    TT_LEAF();
    if (params && !(params->Flags & PP_FLAG_NORMALIZED)) {
        pp_norm_ptr(params, &params->CurrentDirectory.DosPath.Buffer);
        pp_norm_ptr(params, &params->DllPath.Buffer);
        pp_norm_ptr(params, &params->ImagePathName.Buffer);
        pp_norm_ptr(params, &params->CommandLine.Buffer);
        pp_norm_ptr(params, &params->WindowTitle.Buffer);
        pp_norm_ptr(params, &params->DesktopInfo.Buffer);
        pp_norm_ptr(params, &params->ShellInfo.Buffer);
        pp_norm_ptr(params, &params->RuntimeData.Buffer);
        params->Flags |= PP_FLAG_NORMALIZED;
    }
    return params;
}

static WINAPI TT_RTL_USER_PROCESS_PARAMETERS *tt_RtlDeNormalizeProcessParams(TT_RTL_USER_PROCESS_PARAMETERS *params)
{
    TT_LEAF();
    if (params && (params->Flags & PP_FLAG_NORMALIZED)) {
        pp_denorm_ptr(params, &params->CurrentDirectory.DosPath.Buffer);
        pp_denorm_ptr(params, &params->DllPath.Buffer);
        pp_denorm_ptr(params, &params->ImagePathName.Buffer);
        pp_denorm_ptr(params, &params->CommandLine.Buffer);
        pp_denorm_ptr(params, &params->WindowTitle.Buffer);
        pp_denorm_ptr(params, &params->DesktopInfo.Buffer);
        pp_denorm_ptr(params, &params->ShellInfo.Buffer);
        pp_denorm_ptr(params, &params->RuntimeData.Buffer);
        params->Flags &= ~PP_FLAG_NORMALIZED;
    }
    return params;
}

static size_t pp_round(size_t n) { constexpr size_t a = sizeof(void *); return (n + a - 1) & ~(a - 1); }

struct pp_ustr_snap {
    UNICODE_STRING u = {};
    std::unique_ptr<WCHAR[]> data;
};

static bool pp_snap_ustr(const UNICODE_STRING *src, pp_ustr_snap &out, NTSTATUS_ *pst)
{
    out = {};
    if (!src) return true;
    NTSTATUS st = 0;
    if (!tt_probe_read_val(src, &out.u, &st)) { *pst = (NTSTATUS_)st; return false; }
    if (out.u.Length == 0) { out.u.Buffer = nullptr; return true; }
    if (!out.u.Buffer) { *pst = ST_INVALID_PARAMETER; return false; }
    USHORT clen = out.u.Length > 0xFFFCu ? 0xFFFCu : out.u.Length;
    if (!tt_probe_read_range(out.u.Buffer, clen, &st)) { *pst = (NTSTATUS_)st; return false; }
    size_t wcnt = (clen + 1u) / sizeof(WCHAR) + 1u;
    out.data.reset(new (std::nothrow) WCHAR[wcnt]());
    if (!out.data) { *pst = ST_NO_MEMORY; return false; }
    if (!tt_peek_copy(out.data.get(), out.u.Buffer, clen)) { *pst = ST_ACCESS_VIOLATION; return false; }
    out.u.Length = clen;
    out.u.Buffer = out.data.get();
    return true;
}

static UNICODE_STRING pp_norm_ustr(const UNICODE_STRING *u, USHORT min_max)
{
    UNICODE_STRING r = *u;
    if (r.Length > 0xFFFCu) r.Length = 0xFFFCu;
    USHORT need = r.Length ? (USHORT)(r.Length + sizeof(WCHAR)) : 0;
    if (r.MaximumLength < need) r.MaximumLength = need;
    if (r.MaximumLength < min_max) r.MaximumLength = min_max;
    return r;
}

static void pp_append_ustr(uint8_t **cursor, const UNICODE_STRING &src, UNICODE_STRING *dst)
{
    dst->Length = src.Length;
    dst->MaximumLength = src.MaximumLength;
    if (dst->MaximumLength) {
        dst->Buffer = (WCHAR *)*cursor;
        if (src.Length && src.Buffer) memcpy(dst->Buffer, src.Buffer, src.Length);
        *cursor += pp_round(dst->MaximumLength);
    } else {
        dst->Buffer = nullptr;
    }
}

/* Probe and snapshot a double-NUL-terminated UTF-16 environment block in one pass (no TOCTOU / host fault). */
[[gnu::noinline]] static bool pp_snap_env(const WCHAR *env, tt::TryBuf &out, NTSTATUS_ *pst)
{
    const WCHAR *p = env;
    WCHAR chunk[256];
    for (;;) {
        size_t n = 0;
        if (!tt_safe_cwcsnlen(p, SIZE_MAX / sizeof(WCHAR), &n)) { *pst = ST_ACCESS_VIOLATION; return false; }
        if (n == 0) break;
        size_t off = 0;
        while (off < n) {
            size_t take = n - off;
            if (take > 256) take = 256;
            if (!tt_peek_copy(chunk, p + off, take * sizeof(WCHAR))) { *pst = ST_ACCESS_VIOLATION; return false; }
            if (!out.append(chunk, take * sizeof(WCHAR))) { *pst = ST_NO_MEMORY; return false; }
            off += take;
        }
        WCHAR nul = 0;
        if (!out.append(&nul, sizeof nul)) { *pst = ST_NO_MEMORY; return false; }
        p += n + 1;
    }
    WCHAR nul = 0;
    if (!out.append(&nul, sizeof nul)) { *pst = ST_NO_MEMORY; return false; }
    return true;
}

static WINAPI NTSTATUS_ tt_RtlCreateProcessParametersEx(
    TT_RTL_USER_PROCESS_PARAMETERS **result,
    const UNICODE_STRING *ImagePathName,
    const UNICODE_STRING *DllPath,
    const UNICODE_STRING *CurrentDirectoryName,
    const UNICODE_STRING *CommandLine,
    void *Environment,
    const UNICODE_STRING *WindowTitle,
    const UNICODE_STRING *Desktop,
    const UNICODE_STRING *ShellInfo,
    const UNICODE_STRING *RuntimeInfo,
    ULONG flags)
{
    if (!result) return ST_INVALID_PARAMETER;
    NTSTATUS pst_nt = 0;
    if (!tt_probe_write_val(result, (TT_RTL_USER_PROCESS_PARAMETERS *)nullptr, &pst_nt)) return (NTSTATUS_)pst_nt;
    if (!ImagePathName) return ST_INVALID_PARAMETER;

    pp_ustr_snap s_image, s_dll, s_curdir_arg, s_cmdline, s_title, s_desktop, s_shell, s_runtime;
    NTSTATUS_ st = 0;
    if (!pp_snap_ustr(ImagePathName, s_image, &st) ||
        !pp_snap_ustr(DllPath, s_dll, &st) ||
        !pp_snap_ustr(CurrentDirectoryName, s_curdir_arg, &st) ||
        !pp_snap_ustr(CommandLine, s_cmdline, &st) ||
        !pp_snap_ustr(WindowTitle, s_title, &st) ||
        !pp_snap_ustr(Desktop, s_desktop, &st) ||
        !pp_snap_ustr(ShellInfo, s_shell, &st) ||
        !pp_snap_ustr(RuntimeInfo, s_runtime, &st))
        return st;

    static WCHAR empty_w[1] = { 0 };
    UNICODE_STRING empty_str = {}; empty_str.MaximumLength = sizeof(WCHAR); empty_str.Buffer = empty_w;
    UNICODE_STRING null_str = {};
    uint8_t *peb = tt_current_peb();
    void *cur_params_raw = nullptr;
    RTL_USER_PROCESS_PARAMETERS cur_params_snap = {};
    bool have_cur_params = false;
    if (peb && tt_peek_ptr(peb + PEB_ProcessParameters, &cur_params_raw) &&
        cur_params_raw && tt_peek_copy(&cur_params_snap, cur_params_raw, sizeof cur_params_snap)) {
        have_cur_params = true;
    }

    WCHAR curdir_buf[MAX_PATH + 2];
    WCHAR *curdir_dyn = nullptr;
    pp_ustr_snap s_curdir_peb;
    UNICODE_STRING curdir_src = null_str;
    if (CurrentDirectoryName) {
        curdir_src = s_curdir_arg.u;
    } else if (have_cur_params && cur_params_snap.CurrentDirectoryPath.Length && cur_params_snap.CurrentDirectoryPath.Buffer) {
        UNICODE_STRING raw_cd = cur_params_snap.CurrentDirectoryPath;
        if (!(cur_params_snap.Flags & PP_FLAG_NORMALIZED)) {
            if ((uintptr_t)raw_cd.Buffer < cur_params_snap.MaximumLength &&
                raw_cd.Length <= cur_params_snap.MaximumLength - (uintptr_t)raw_cd.Buffer)
                raw_cd.Buffer = (WCHAR *)((const uint8_t *)cur_params_raw + (uintptr_t)raw_cd.Buffer);
            else
                raw_cd = null_str;
        }
        if (raw_cd.Length && raw_cd.Buffer && tt_mem_readable(raw_cd.Buffer, raw_cd.Length)) {
            USHORT clen = raw_cd.Length > 0xFFFCu ? 0xFFFCu : raw_cd.Length;
            size_t wcnt = (clen + 1u) / sizeof(WCHAR) + 1u;
            s_curdir_peb.data.reset(new (std::nothrow) WCHAR[wcnt]());
            if (s_curdir_peb.data && tt_peek_copy(s_curdir_peb.data.get(), raw_cd.Buffer, clen)) {
                curdir_src = raw_cd;
                curdir_src.Length = clen;
                curdir_src.Buffer = s_curdir_peb.data.get();
            }
        }
    } else {
        KeepLastError keep;
        auto get_cwd = (DWORD (WINAPI *)(DWORD, WCHAR *))tt_builtin_lookup("kernel32", "GetCurrentDirectoryW");
        DWORD n = get_cwd ? get_cwd(MAX_PATH, curdir_buf) : 0;
        WCHAR *buf = nullptr;
        if (n > 0 && n < MAX_PATH) {
            buf = curdir_buf;
        } else if (n >= MAX_PATH && n <= 0x7FFCu) {
            curdir_dyn = (WCHAR *)malloc((size_t)(n + 2) * sizeof(WCHAR));
            if (curdir_dyn) {
                DWORD n2 = get_cwd(n + 1, curdir_dyn);
                if (n2 > 0 && n2 <= n) { n = n2; buf = curdir_dyn; }
            }
        }
        if (buf && n > 0) {
            if (buf[n - 1] != (WCHAR)'\\') buf[n++] = (WCHAR)'\\';
            buf[n] = 0;
            curdir_src.Length = (USHORT)(n * sizeof(WCHAR));
            curdir_src.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
            curdir_src.Buffer = buf;
        }
    }

    UNICODE_STRING u_curdir  = pp_norm_ustr(&curdir_src, (USHORT)(MAX_PATH * sizeof(WCHAR)));
    UNICODE_STRING u_dll     = pp_norm_ustr(DllPath ? &s_dll.u : &null_str, 0);
    UNICODE_STRING u_image   = pp_norm_ustr(&s_image.u, 0);
    UNICODE_STRING u_cmdline = pp_norm_ustr(CommandLine ? &s_cmdline.u : &s_image.u, 0);
    UNICODE_STRING u_title   = pp_norm_ustr(WindowTitle ? &s_title.u : &empty_str, 0);
    UNICODE_STRING u_desktop = pp_norm_ustr(Desktop ? &s_desktop.u : &empty_str, 0);
    UNICODE_STRING u_shell   = pp_norm_ustr(ShellInfo ? &s_shell.u : &empty_str, 0);
    UNICODE_STRING u_runtime = pp_norm_ustr(RuntimeInfo ? &s_runtime.u : &null_str, 0);

    const WCHAR *env_src = (const WCHAR *)Environment;
    WCHAR *env_owned = nullptr;
    if (!env_src) {
        KeepLastError keep;
        auto get_env = (WCHAR *(WINAPI *)(void))tt_builtin_lookup("kernel32", "GetEnvironmentStringsW");
        if (get_env) env_src = env_owned = get_env();
        else if (have_cur_params && cur_params_snap.Environment) env_src = (const WCHAR *)cur_params_snap.Environment;
    }
    auto cleanup_tmp = [&]() {
        free(curdir_dyn);
        if (env_owned) {
            KeepLastError keep;
            auto free_env = (BOOL (WINAPI *)(WCHAR *))tt_builtin_lookup("kernel32", "FreeEnvironmentStringsW");
            if (free_env) free_env(env_owned);
        }
    };
    tt::TryBuf env_snap;
    if (env_src && !pp_snap_env(env_src, env_snap, &st)) {
        cleanup_tmp();
        return st;
    }
    size_t env_bytes = env_snap.size();

    size_t size = sizeof(TT_RTL_USER_PROCESS_PARAMETERS)
        + pp_round(u_curdir.MaximumLength)
        + pp_round(u_dll.MaximumLength)
        + pp_round(u_image.MaximumLength)
        + pp_round(u_cmdline.MaximumLength)
        + pp_round(u_title.MaximumLength)
        + pp_round(u_desktop.MaximumLength)
        + pp_round(u_shell.MaximumLength)
        + pp_round(u_runtime.MaximumLength);

    if (env_bytes > SIZE_MAX - sizeof(void *) || pp_round(env_bytes) > SIZE_MAX - size) {
        cleanup_tmp();
        return (NTSTATUS_)0xC0000017u; /* STATUS_NO_MEMORY */
    }
    size_t env_alloc = pp_round(env_bytes);

    auto get_heap = (HANDLE (WINAPI *)(void))tt_builtin_lookup("kernel32", "GetProcessHeap");
    auto alloc_heap = (void *(WINAPI *)(HANDLE, ULONG, SIZE_T))tt_builtin_lookup("kernel32", "RtlAllocateHeap");
    void *mem = (get_heap && alloc_heap) ? alloc_heap(get_heap(), 0x00000008u /* HEAP_ZERO_MEMORY */, size + env_alloc) : nullptr;
    if (!mem) {
        cleanup_tmp();
        return (NTSTATUS_)0xC0000017u; /* STATUS_NO_MEMORY */
    }

    auto *params = (TT_RTL_USER_PROCESS_PARAMETERS *)mem;
    params->MaximumLength = (ULONG)size;
    params->Length = (ULONG)size;
    params->Flags = PP_FLAG_NORMALIZED;
    params->EnvironmentSize = env_alloc;
    if (have_cur_params) params->ConsoleFlags = cur_params_snap.ConsoleFlags;

    uint8_t *cursor = (uint8_t *)(params + 1);
    pp_append_ustr(&cursor, u_curdir,  &params->CurrentDirectory.DosPath);
    pp_append_ustr(&cursor, u_dll,     &params->DllPath);
    pp_append_ustr(&cursor, u_image,   &params->ImagePathName);
    pp_append_ustr(&cursor, u_cmdline, &params->CommandLine);
    pp_append_ustr(&cursor, u_title,   &params->WindowTitle);
    pp_append_ustr(&cursor, u_desktop, &params->DesktopInfo);
    pp_append_ustr(&cursor, u_shell,   &params->ShellInfo);
    pp_append_ustr(&cursor, u_runtime, &params->RuntimeData);
    if (env_snap.size()) {
        params->Environment = cursor;
        memcpy(cursor, env_snap.data(), env_bytes);
    }
    cleanup_tmp();
    if (!(flags & PP_FLAG_NORMALIZED)) tt_RtlDeNormalizeProcessParams(params);
    *result = params;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS_ tt_RtlCreateProcessParameters(
    TT_RTL_USER_PROCESS_PARAMETERS **result,
    const UNICODE_STRING *ImagePathName,
    const UNICODE_STRING *DllPath,
    const UNICODE_STRING *CurrentDirectoryName,
    const UNICODE_STRING *CommandLine,
    void *Environment,
    const UNICODE_STRING *WindowTitle,
    const UNICODE_STRING *Desktop,
    const UNICODE_STRING *ShellInfo,
    const UNICODE_STRING *RuntimeInfo)
{
    return tt_RtlCreateProcessParametersEx(result, ImagePathName, DllPath, CurrentDirectoryName,
        CommandLine, Environment, WindowTitle, Desktop, ShellInfo, RuntimeInfo, 0);
}

static WINAPI NTSTATUS_ tt_RtlDestroyProcessParameters(TT_RTL_USER_PROCESS_PARAMETERS *params)
{
    if (params) {
        KeepLastError keep;
        auto get_heap = (HANDLE (WINAPI *)(void))tt_builtin_lookup("kernel32", "GetProcessHeap");
        auto free_heap = (BOOLEAN (WINAPI *)(HANDLE, ULONG, void *))tt_builtin_lookup("kernel32", "RtlFreeHeap");
        if (get_heap && free_heap) free_heap(get_heap(), 0, params);
    }
    return ST_SUCCESS;
}

TT_EXPORTS("ntdll", ntdll_procparams,
    TT_X(RtlCreateProcessParameters), TT_X(RtlCreateProcessParametersEx),
    TT_X(RtlDestroyProcessParameters), TT_X(RtlNormalizeProcessParams),
    TT_X(RtlDeNormalizeProcessParams))

/* Group Policy change notifications: userenv forwards to kernelbase's *Internal functions (kernelbase_state_ext.cpp),
 * which keep the one list of registered events, as on Windows. userenv's own errors: NULL is ERROR_INVALID_PARAMETER,
 * unregistering an event never registered ERROR_FILE_NOT_FOUND. */
static WINAPI BOOL tt_RegisterGPNotification(HANDLE ev, BOOL machine)
{
    if (!ev) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto fn = TT_BUILTIN_FN("kernelbase", RegisterGPNotificationInternal, BOOL, HANDLE, BOOL);
    return fn ? fn(ev, machine) : FALSE;
}
static WINAPI BOOL tt_UnregisterGPNotification(HANDLE ev)
{
    auto fn = TT_BUILTIN_FN("kernelbase", UnregisterGPNotificationInternal, BOOL, HANDLE);
    if (fn && fn(ev)) return TRUE;
    tt_set_last_error(ERROR_FILE_NOT_FOUND);
    return FALSE;
}
/* with no domain or local policy objects there is nothing to apply: the refresh sets the registered events */
static WINAPI BOOL tt_RefreshPolicy(BOOL machine)
{
    auto fn = TT_BUILTIN_FN("kernelbase", RefreshPolicyInternal, BOOL, BOOL);
    return fn ? fn(machine) : FALSE;
}
static WINAPI BOOL tt_RefreshPolicyEx(BOOL machine, DWORD opts)
{
    auto fn = TT_BUILTIN_FN("kernelbase", RefreshPolicyExInternal, BOOL, BOOL, DWORD);
    return fn ? fn(machine, opts) : FALSE;
}
TT_EXPORTS("userenv", userenv_gp, TT_X(RegisterGPNotification), TT_X(UnregisterGPNotification), TT_X(RefreshPolicy), TT_X(RefreshPolicyEx))

static WINAPI NTSTATUS_ tt_RtlWow64GetProcessMachines(HANDLE process, USHORT *current_ret, USHORT *native_ret)
{
    NTSTATUS pst = 0;
    if (current_ret && !tt_probe_write_range(current_ret, sizeof *current_ret, &pst)) return (NTSTATUS_)pst;
    if (native_ret && !tt_probe_write_range(native_ret, sizeof *native_ret, &pst)) return (NTSTATUS_)pst;
    extern int tt_process_is_32bit(HANDLE h);
    /* a NULL process: no process, so no current machine (SystemSupportedProcessorArchitectures marks none as Process; bug: ours) */
    int r = process ? tt_process_is_32bit(process) : 0;
    if (r < 0) return ST_INVALID_HANDLE;
    USHORT cur = r ? 0x014Cu /* IMAGE_FILE_MACHINE_I386 */ : 0u;
    USHORT nat = 0x8664u /* IMAGE_FILE_MACHINE_AMD64 */;
    if (current_ret) memcpy(current_ret, &cur, sizeof cur);
    if (native_ret) memcpy(native_ret, &nat, sizeof nat);
    return ST_SUCCESS;
}

static __attribute__((noinline, cold)) void trace_raise_hard_error(NTSTATUS_ status, ULONG nparams, ULONG str_mask,
                                                             const std::u16string strs[5], const UNICODE_STRING us[5], ULONG option, ULONG resp,
                                                             NTSTATUS_ st, const void *ra)
{
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(tt_sud_unwrap_caller(ra), c, sizeof c);
    std::string extra;
    for (ULONG i = 0; i < nparams && i < 5; i++) {
        if (str_mask & (1u << i)) {
            std::string u = utf8(strs[i]);
            if (u.size() > 120) u.resize(120);
            extra += " s" + std::to_string(i) + "=\"" + u + "\" (Length " + std::to_string(us[i].Length) + ", MaximumLength " + std::to_string(us[i].MaximumLength) + ")";
        }
    }
    TT_TRACE("NtRaiseHardError(status=%#x, nparams=%u, mask=%#x, opt=%u, resp=%u%s) -> %#x from %s\n",
             (unsigned)status, (unsigned)nparams, (unsigned)str_mask, (unsigned)option, (unsigned)resp,
             extra.c_str(), (unsigned)st, c);
}
static WINAPI NTSTATUS_ tt_NtRaiseHardError(NTSTATUS_ status, ULONG nparams, ULONG str_mask,
                                            ULONG_PTR *params, ULONG option, ULONG *response)
{
    const void *ra = __builtin_return_address(0);
    std::u16string strs[5];
    UNICODE_STRING us[5] = {};
    auto finish = [&](NTSTATUS_ st, ULONG resp) -> NTSTATUS_ {
        if (__builtin_expect(tt_debug, 0))
            trace_raise_hard_error(status, nparams, str_mask, strs, us, option, resp, st, ra);
        return st;
    };
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(response, sizeof(ULONG), &pst))
        return finish((NTSTATUS_)pst, 0);
    bool svc_notif = (((ULONG)status & ~0x10000000u) == 0x40000018u);   /* STATUS_SERVICE_NOTIFICATION */
    ULONG max_p = svc_notif ? 5u : 4u;
    /* (which parameter: recorded for STATUS_SERVICE_NOTIFICATION only) */
    if (option > 8u) return finish(svc_notif ? (NTSTATUS_)0xC00000F2 /* STATUS_INVALID_PARAMETER_4 */ : ST_INVALID_PARAMETER, 0);
    if (nparams > max_p || (svc_notif && nparams && !params))
        return finish(svc_notif ? (NTSTATUS_)0xC00000F0 /* STATUS_INVALID_PARAMETER_2 */ : ST_INVALID_PARAMETER, 0);
    ULONG_PTR local_params[5] = {};
    if (nparams) {
        if (!tt_probe_read_range(params, (size_t)nparams * sizeof(ULONG_PTR), &pst))
            return finish((NTSTATUS_)pst, 0);
        if (!tt_peek_copy(local_params, params, (size_t)nparams * sizeof(ULONG_PTR)))
            return finish(ST_ACCESS_VIOLATION, 0);
    }
    for (ULONG i = 0; i < nparams; i++) {
        if (!(str_mask & (1u << i))) continue;
        const void *up = (const void *)local_params[i];
        if (!tt_probe_read_aligned(up, sizeof us[i], TT_64 ? 8 : 1, &pst))
            return finish((NTSTATUS_)pst, 0);
        if (!tt_peek_copy(&us[i], up, sizeof us[i]))
            return finish(ST_ACCESS_VIOLATION, 0);
        /* Windows 26100: MaximumLength is not looked at, the last byte of an odd Length is left out, and a text that cannot be read is
         * an empty one (bug: STATUS_INVALID_PARAMETER and no box) */
        const size_t n = us[i].Length & ~(size_t)1;
        if (n && !tt::try_str_reset_resize(strs[i], n / 2))
            return finish(ST_NO_MEMORY, 0);
        if (n && !(tt_probe_read_range(us[i].Buffer, n, &pst) && tt_seh_safe_read((uintptr_t)us[i].Buffer, &strs[i][0], n))) strs[i].clear();
    }
    if (option == 6u /* OptionShutdownSystem */) {
        if (!tt_privilege_enabled(19 /* SeShutdownPrivilege */))
            return finish((NTSTATUS_)0xC0000061 /* STATUS_PRIVILEGE_NOT_HELD */, 0);
    }
    /* Windows _HARDERROR_RESPONSE enum: ReturnToCaller=0, NotHandled=1, Abort=2, Cancel=3, Ignore=4,
     * No=5, Ok=6, Retry=7, Yes=8, TryAgain=9, Continue=10 */
    ULONG resp = (option == 7u /* OptionOkNoWait */) ? 6u /* ResponseOk */ : 1u /* ResponseNotHandled */;
    extern UINT tt_error_mode_get(void);
    if (option == 7u) {   /* no box, no waiting */
    } else if (!((ULONG)status & 0x10000000u /* HARDERROR_OVERRIDE_ERRORMODE */) && (tt_error_mode_get() & 1u /* SEM_FAILCRITICALERRORS */)) {
        resp = 0u;   /* ResponseReturnToCaller */
    } else if (svc_notif && (nparams == 3 || nparams == 4) && (str_mask & 3u) == 3u && !(str_mask >> nparams)) {
        /* parameters: text, caption, type, time in ms after which the box closes by itself (without it: never) */
        KeepLastError keep;
        FN(mb, "user32", MessageBoxTimeoutW, int (WINAPI *MessageBoxTimeoutW_t)(HWND, LPCWSTR, LPCWSTR, UINT, WORD, DWORD));
        int btn = mb ? mb(NULL, (LPCWSTR)strs[0].c_str(), strs[1].empty() ? NULL /* "Error" */ : (LPCWSTR)strs[1].c_str(), (UINT)local_params[2],
                          0, nparams == 4 ? (DWORD)local_params[3] : 0) : 0;
        switch (btn) {
        case 32000:   /* IDTIMEOUT: ResponseOk too, whatever the buttons are */
        case 1: resp = 6u; break;   /* IDOK -> ResponseOk */
        case 2: resp = 3u; break;   /* IDCANCEL -> ResponseCancel */
        case 3: resp = 2u; break;   /* IDABORT -> ResponseAbort */
        case 4: resp = 7u; break;   /* IDRETRY -> ResponseRetry */
        case 5: resp = 4u; break;   /* IDIGNORE -> ResponseIgnore */
        case 6: resp = 8u; break;   /* IDYES -> ResponseYes */
        case 7: resp = 5u; break;   /* IDNO -> ResponseNo */
        case 10: resp = 9u; break;  /* IDTRYAGAIN -> ResponseTryAgain */
        case 11: resp = 10u; break; /* IDCONTINUE -> ResponseContinue */
        default: resp = 1u; break;  /* ResponseNotHandled */
        }
    }
    if (!tt_poke_copy(response, &resp, sizeof resp)) return finish(ST_ACCESS_VIOLATION, 0);
    return finish(ST_SUCCESS, resp);
}

/* ------------------------------------------------------------------ Process/Thread/Debug Rtl & Ldr internals */

extern "C" WINAPI BOOL tt_processor_feature_ms(DWORD f);   /* kernel32_sysinfo.cpp: 0-spill ms_abi leaf */
static WINAPI __attribute__((no_stack_protector)) BOOLEAN tt_RtlIsProcessorFeaturePresent(UINT feature)
{
    return (BOOLEAN)tt_processor_feature_ms(feature);
}

/* RtlGetThreadErrorMode / RtlSetThreadErrorMode: share per-thread error mode with kernel32's
 * GetThreadErrorMode/SetThreadErrorMode using Windows' RTL <-> Win32 bit mapping:
 *   0x10 <-> SEM_FAILCRITICALERRORS (0x0001)
 *   0x20 <-> SEM_NOGPFAULTERRORBOX  (0x0002)
 *   0x40 <-> SEM_NOOPENFILEERRORBOX (0x8000) */
namespace tt_process { extern __thread tt_thread *bound_thread; }
/* Live TEB->HardErrorMode (+0x16B0 x64 / +0x0F28 x86) is the single source of truth; kernel32 wraps these. */
DWORD tt_rtl_get_thread_error_mode(void)
{
    return tt_process::bound_thread ? *(volatile DWORD *)(tt_teb() + (TT_64 ? 0x16B0 : 0x0F28)) : 0u;
}
NTSTATUS tt_rtl_set_thread_error_mode(DWORD mode, DWORD *old_out)
{
    if (mode & ~0x70u) return (NTSTATUS)0xC00000EF;   /* STATUS_INVALID_PARAMETER_1 */
    DWORD prev = 0;
    if (tt_process::bound_thread) {
        volatile DWORD *p = (volatile DWORD *)(tt_teb() + (TT_64 ? 0x16B0 : 0x0F28));
        prev = *p;
        *p = mode;
    }
    if (old_out) *old_out = prev;
    return 0;
}
static WINAPI __attribute__((no_stack_protector)) DWORD tt_RtlGetThreadErrorMode(void)
{
    TT_LEAF();
    return tt_process::bound_thread ? *(volatile DWORD *)(tt_teb() + (TT_64 ? 0x16B0 : 0x0F28)) : 0u;
}
static WINAPI NTSTATUS_ tt_RtlSetThreadErrorMode(DWORD mode, DWORD *old)
{
    TT_LEAF();
    if (mode & ~0x70u) return (NTSTATUS_)0xC00000EF; /* STATUS_INVALID_PARAMETER_1 */
    NTSTATUS pst = 0;
    if (old && !tt_probe_write_range(old, sizeof(DWORD), &pst)) return (NTSTATUS_)pst;
    DWORD prev = 0;
    NTSTATUS st = tt_rtl_set_thread_error_mode(mode, &prev);
    if (st < 0) return (NTSTATUS_)st;
    if (old) memcpy(old, &prev, sizeof prev);
    return ST_SUCCESS;
}

/* RtlCreateQueryDebugBuffer / RtlDestroyQueryDebugBuffer / RtlQueryProcessDebugInformation /
 * RtlQueryProcessHeapInformation: Windows-exact RTL_DEBUG_INFORMATION layout on both x64 and i386. */
namespace {
using RTL_DEBUG_INFO_ = tt_rtl_debug_info;

struct RTL_PROCESS_MODULE_INFO_ {
    void  *Section;
    void  *MappedBase;
    void  *ImageBase;
    ULONG  ImageSize;
    ULONG  Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    char   FullPathName[256];
};
static_assert(sizeof(RTL_PROCESS_MODULE_INFO_) == (TT_64 ? 0x128 : 0x11C), "RTL_PROCESS_MODULE_INFORMATION");
struct RTL_PROCESS_MODULES_ {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFO_ Modules[1];
};
static_assert(offsetof(RTL_PROCESS_MODULES_, Modules) == (TT_64 ? 8 : 4), "RTL_PROCESS_MODULES");

struct RTL_HEAP_INFO_ {
    void  *BaseAddress;
    ULONG  Flags;
    USHORT EntryOverhead;
    USHORT CreatorBackTraceIndex;
    SIZE_T BytesAllocated;
    SIZE_T BytesCommitted;
    ULONG  NumberOfTags;
    ULONG  NumberOfEntries;
    ULONG  NumberOfPseudoTags;
    ULONG  PseudoTagGranularity;
    ULONG  Reserved[5];
    void  *Tags;
    void  *Blocks;
};
static_assert(sizeof(RTL_HEAP_INFO_) == (TT_64 ? 0x58 : 0x40), "RTL_HEAP_INFORMATION");
struct RTL_PROCESS_HEAPS_ {
    ULONG NumberOfHeaps;
    RTL_HEAP_INFO_ Heaps[1];
};
static_assert(offsetof(RTL_PROCESS_HEAPS_, Heaps) == (TT_64 ? 8 : 4), "RTL_PROCESS_HEAPS");

struct tt_heap_debug_info_ {
    void *base;
    DWORD flags;
    USHORT overhead;
    SIZE_T allocated;
    SIZE_T committed;
    ULONG entries;
};
} // namespace
extern "C" ULONG tt_collect_process_heaps_info(tt_heap_debug_info_ *out, ULONG max_out);
namespace {
void *dbg_buf_alloc(RTL_DEBUG_INFO_ *buf, SIZE_T bytes, NTSTATUS_ *err_out)
{
    NTSTATUS st = 0;
    void *p = tt_dbg_buf_alloc(buf, bytes, &st);
    if (!p && err_out) *err_out = (NTSTATUS_)st;
    return p;
}
} // namespace

static WINAPI RTL_DEBUG_INFO_ *tt_RtlCreateQueryDebugBuffer(ULONG size, BOOLEAN event_pair)
{
    (void)event_pair;
    SIZE_T alloc_sz = 0;
    if (!size) {
        alloc_sz = 4u * 1024u * 1024u;
    } else {
        SIZE_T req = size;
        if (req > ~(SIZE_T)4095u) return nullptr;
        alloc_sz = (req + 4095u) & ~(SIZE_T)4095u;
        if (alloc_sz < 65536u) alloc_sz = 65536u;
    }
    KeepLastError keep;
    FN(valloc, "kernel32", VirtualAlloc, void *(WINAPI *VirtualAlloc_t)(void *, SIZE_T, DWORD, DWORD));
    FN(gph, "kernel32", GetProcessHeap, HANDLE (WINAPI *GetProcessHeap_t)(void));
    if (!valloc) return nullptr;
    RTL_DEBUG_INFO_ *buf = (RTL_DEBUG_INFO_ *)valloc(nullptr, alloc_sz, 0x3000 /* MEM_COMMIT|MEM_RESERVE */, 0x04 /* PAGE_READWRITE */);
    if (!buf) return nullptr;
    memset(buf, 0, sizeof *buf);
    buf->ViewBaseClient = buf;
    buf->ViewSize = alloc_sz;
    buf->CommitSize = alloc_sz;
    buf->OffsetFree = (sizeof(RTL_DEBUG_INFO_) + 15u) & ~(SIZE_T)15u;
    buf->ProcessHeap = gph ? gph() : nullptr;
    return buf;
}

static WINAPI NTSTATUS_ tt_RtlDestroyQueryDebugBuffer(RTL_DEBUG_INFO_ *buf)
{
    if (!buf) return ST_SUCCESS;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(buf, sizeof(RTL_DEBUG_INFO_), &pst)) return (NTSTATUS_)pst;
    if (buf->ViewBaseClient != buf) return ST_INVALID_PARAMETER;
    KeepLastError keep;
    FN(vfree, "kernel32", VirtualFree, BOOL (WINAPI *VirtualFree_t)(void *, SIZE_T, DWORD));
    if (!vfree || !vfree(buf, 0, 0x8000 /* MEM_RELEASE */)) return ST_INVALID_PARAMETER;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS_ tt_RtlQueryProcessHeapInformation(RTL_DEBUG_INFO_ *buf)
{
    if (!buf) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(buf, sizeof(RTL_DEBUG_INFO_), &pst)) return (NTSTATUS_)pst;
    if (buf->ViewBaseClient != buf || buf->ViewSize < sizeof(RTL_DEBUG_INFO_)) return ST_INVALID_PARAMETER;
    ULONG n = tt_collect_process_heaps_info(nullptr, 0);
    std::vector<tt_heap_debug_info_> snap(n);
    ULONG got = n ? tt_collect_process_heaps_info(snap.data(), n) : 0;
    if (got < n) snap.resize(got);
    SIZE_T need = offsetof(RTL_PROCESS_HEAPS_, Heaps);
    SIZE_T arr_sz = 0;
    if (__builtin_mul_overflow((SIZE_T)snap.size(), sizeof(RTL_HEAP_INFO_), &arr_sz) ||
        __builtin_add_overflow(need, arr_sz, &need)) return ST_NO_MEMORY;
    NTSTATUS_ alloc_err = ST_NO_MEMORY;
    RTL_PROCESS_HEAPS_ *hp = (RTL_PROCESS_HEAPS_ *)dbg_buf_alloc(buf, need, &alloc_err);
    if (!hp) return alloc_err;
    hp->NumberOfHeaps = (ULONG)snap.size();
    for (size_t i = 0; i < snap.size(); i++) {
        RTL_HEAP_INFO_ &dst = hp->Heaps[i];
        dst.BaseAddress = snap[i].base;
        dst.Flags = snap[i].flags;
        dst.EntryOverhead = snap[i].overhead;
        dst.BytesAllocated = snap[i].allocated;
        dst.BytesCommitted = snap[i].committed;
        dst.NumberOfEntries = snap[i].entries;
    }
    buf->Heaps = hp;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS_ tt_RtlQueryProcessDebugInformation(ULONG pid, ULONG mask, RTL_DEBUG_INFO_ *buf)
{
    if (!buf) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(buf, sizeof(RTL_DEBUG_INFO_), &pst)) return (NTSTATUS_)pst;
    if (buf->ViewBaseClient != buf || buf->ViewSize < sizeof(RTL_DEBUG_INFO_)) return ST_INVALID_PARAMETER;
    ULONG self_pid = (ULONG)tt_self_pid();
    if (pid != 0 && (ULONG)tt_linux_id(pid) != self_pid) {
        if (!tt_process_scope(tt_linux_id(pid)))
            return (NTSTATUS_)0xC000000B; /* STATUS_INVALID_CID */
        return ST_ACCESS_DENIED;
    }
    buf->OffsetFree = (sizeof(RTL_DEBUG_INFO_) + 15u) & ~(SIZE_T)15u;
    buf->Modules = nullptr;
    buf->BackTraces = nullptr;
    buf->Heaps = nullptr;
    buf->Locks = nullptr;
    buf->Flags = mask;
    buf->TargetProcessId = (HANDLE)(uintptr_t)tt_win_id(self_pid);

    if (mask & 0x00000001u /* RTL_QUERY_PROCESS_MODULES */) {
        struct mod_snap {
            void *base;
            ULONG size;
            USHORT refs;
            bool is_dll;
            std::u16string win_path;
            std::string name;
        };
        std::vector<mod_snap> mods;
        {
            tt::ModListRead rd;   /* striped read section: avoids exclusive tt_loader_lock / DllMain stalls */
            TT_FOR_EACH_MODULE(m) {
                int rc = __atomic_load_n(&m->refcount, __ATOMIC_ACQUIRE);
                if (!m->base || (m->builtin && rc <= 0)) continue;   /* (freed) */
                mod_snap s = {};
                s.base = m->base;
                s.size = (ULONG)m->size;
                s.refs = rc > 0 ? (USHORT)(rc > 0xFFFF ? 0xFFFF : rc) : 1;
                s.is_dll = (m != tt_main_module);
                if (m->win_path && m->win_path[0])
                    s.win_path.assign(reinterpret_cast<const char16_t *>(m->win_path));
                else
                    s.name = m->name;
                mods.push_back(std::move(s));
            }
        }
        SIZE_T need = offsetof(RTL_PROCESS_MODULES_, Modules);
        SIZE_T arr_sz = 0;
        if (__builtin_mul_overflow((SIZE_T)mods.size(), sizeof(RTL_PROCESS_MODULE_INFO_), &arr_sz) ||
            __builtin_add_overflow(need, arr_sz, &need)) return ST_NO_MEMORY;
        NTSTATUS_ alloc_err = ST_NO_MEMORY;
        RTL_PROCESS_MODULES_ *pm = (RTL_PROCESS_MODULES_ *)dbg_buf_alloc(buf, need, &alloc_err);
        if (!pm) return alloc_err;
        pm->NumberOfModules = (ULONG)mods.size();
        for (size_t i = 0; i < mods.size(); i++) {
            RTL_PROCESS_MODULE_INFO_ &dst = pm->Modules[i];
            dst.MappedBase = mods[i].base;
            dst.ImageBase = mods[i].base;
            dst.ImageSize = mods[i].size;
            dst.Flags = mods[i].is_dll ? 0x00004000u : 0u;
            dst.LoadOrderIndex = (USHORT)i;
            dst.InitOrderIndex = (USHORT)i;
            dst.LoadCount = mods[i].refs;
            std::string path = mods[i].win_path.empty() ? std::string() : tt_u16_to_utf8(mods[i].win_path);
            if (path.empty())
                path = std::string("C:\\Windows\\System32\\") + mods[i].name;
            size_t len = path.size();
            if (len >= sizeof(dst.FullPathName)) len = sizeof(dst.FullPathName) - 1;
            memcpy(dst.FullPathName, path.data(), len);
            dst.FullPathName[len] = '\0';
            USHORT off = 0;
            for (size_t k = 0; k < len; k++)
                if (dst.FullPathName[k] == '\\' || dst.FullPathName[k] == '/') off = (USHORT)(k + 1);
            dst.OffsetToFileName = off;
        }
        buf->Modules = pm;
    }

    if (mask & 0x00000002u /* RTL_QUERY_PROCESS_BACKTRACES */) {
        NTSTATUS_ alloc_err = ST_NO_MEMORY;
        void *bt = dbg_buf_alloc(buf, 32, &alloc_err);
        if (!bt) return alloc_err;
        buf->BackTraces = bt;
    }

    if (mask & 0x00000004u /* RTL_QUERY_PROCESS_HEAPS */) {
        NTSTATUS_ st = tt_RtlQueryProcessHeapInformation(buf);
        if (st) return st;
    }

    if (mask & 0x00000020u /* RTL_QUERY_PROCESS_LOCKS */) {
        NTSTATUS_ alloc_err = ST_NO_MEMORY;
        ULONG *locks = (ULONG *)dbg_buf_alloc(buf, sizeof(ULONG), &alloc_err);
        if (!locks) return alloc_err;
        *locks = 0;
        buf->Locks = locks;
    }

    return ST_SUCCESS;
}

/* RtlGetProcessPreferredUILanguages / RtlSetProcessPreferredUILanguages / RtlSetThreadPreferredUILanguages */
unsigned tt_proc_ui_gen;   /* kernel32_ext.cpp: another value, another list of the process */
namespace {
constexpr DWORD MUI_RESET_FILTERS_ = 0x1, MUI_LANGUAGE_ID_ = 0x4, MUI_LANGUAGE_NAME_ = 0x8,
    MUI_CONSOLE_FILTER_ = 0x100, MUI_COMPLEX_SCRIPT_FILTER_ = 0x200;
pthread_mutex_t proc_ui_lock = PTHREAD_MUTEX_INITIALIZER;
WORD proc_ui_langs[5];
int proc_ui_nlangs = 0;

NTSTATUS_ parse_mui_list(DWORD flags, const WCHAR *list, WORD out[5], int *out_n)
{
    *out_n = 0;
    if (!list) return ST_SUCCESS;
    NTSTATUS pst = 0;
    WCHAR first = 0;
    if (!tt_probe_read_val(list, &first, &pst)) return (NTSTATUS_)pst;
    if (!first) return ST_SUCCESS;
    int n = 0;
    const WCHAR *p = list;
    while (n < 5) {
        WCHAR ch = 0;
        if (!tt_probe_read_val(p, &ch, &pst)) return (NTSTATUS_)pst;
        if (!ch) break;
        WCHAR tok[96];
        size_t len = 0;
        while (len < 95) {
            if (!tt_probe_read_val(p + len, &ch, &pst)) return (NTSTATUS_)pst;
            tok[len] = ch;
            if (!ch) break;
            len++;
        }
        if (ch != 0) {
            tok[95] = 0;
            while (true) {
                if (!tt_probe_read_val(p + len, &ch, &pst)) return (NTSTATUS_)pst;
                if (!ch) break;
                if (++len > 4096) return ST_INVALID_PARAMETER;
            }
        }
        WORD id = 0;
        if (flags & MUI_LANGUAGE_ID_) {
            unsigned v = 0;
            bool ok = (len == 4);
            for (size_t i = 0; ok && i < 4; i++) {
                WCHAR c = tok[i];
                int d = (c >= '0' && c <= '9') ? (c - '0') : (c >= 'a' && c <= 'f') ? (c - 'a' + 10) : (c >= 'A' && c <= 'F') ? (c - 'A' + 10) : -1;
                if (d < 0) ok = false;
                else v = v * 16 + (unsigned)d;
            }
            if (ok && tt_nls_from_lcid(v)) id = (WORD)v;
        } else {
            const tt_nls_locale *l = tt_nls_from_name(tok);
            DWORD lc = l ? tt_nls_lcid(l) : 0;
            if (lc && lc != 0x1000 && lc != 0x7f) id = (WORD)lc;
        }
        bool dup = false;
        for (int k = 0; k < n; k++) if (out[k] == id) dup = true;
        if (id && !dup) out[n++] = id;
        p += len + 1;
    }
    if (!n) return ST_UNSUCCESSFUL;
    *out_n = n;
    return ST_SUCCESS;
}
} // namespace

NTSTATUS tt_nt_set_info_file_internal(HANDLE h, void *io, const void *buf, ULONG len, int cls)
{ return (NTSTATUS)nt_set_info_file_impl(h, (IOSB *)io, buf, len, cls, false); }
NTSTATUS tt_nt_query_virtual_memory_internal(HANDLE hp, void *addr, int cls, void *buf, SIZE_T len, SIZE_T *ret)
{ return (NTSTATUS)nt_query_virtual_memory(hp, addr, cls, buf, len, ret, false); }
NTSTATUS tt_nt_free_virtual_memory_internal(HANDLE hp, void **base, SIZE_T *size, ULONG type)
{ return (NTSTATUS)nt_free_virtual_memory_impl(hp, base, size, type, false); }
NTSTATUS tt_nt_query_system_info_internal(int cls, void *buf, ULONG len, ULONG *ret)
{ return (NTSTATUS)nt_query_sysinfo(cls, buf, len, ret, false); }
NTSTATUS tt_nt_query_info_process_internal(HANDLE hp, int cls, void *buf, ULONG len, ULONG *ret)
{ return (NTSTATUS)nt_query_info_process(hp, cls, buf, len, ret, false); }
NTSTATUS tt_nt_set_info_process_internal(HANDLE hp, int cls, const void *buf, ULONG len)
{ return (NTSTATUS)nt_set_info_process(hp, cls, (void *)buf, len, false); }
NTSTATUS tt_nt_query_info_thread_internal(HANDLE ht, int cls, void *buf, ULONG len, ULONG *ret)
{ return (NTSTATUS)nt_query_info_thread_impl(ht, cls, buf, len, ret, false); }
NTSTATUS tt_nt_set_info_thread_internal(HANDLE ht, int cls, const void *buf, ULONG len)
{ return (NTSTATUS)nt_set_info_thread_impl(ht, cls, (void *)buf, len, false); }
NTSTATUS tt_nt_query_license_value_internal(const void *name_us, ULONG *type, void *data, ULONG data_len, ULONG *ret_len)
{ return (NTSTATUS)nt_query_license_value_impl((const UNICODE_STRING *)name_us, type, data, data_len, ret_len, false); }
NTSTATUS tt_nt_read_virtual_memory_internal(HANDLE hp, const void *addr, void *buf, SIZE_T len, SIZE_T *done)
{ return (NTSTATUS)nt_read_virtual_memory_impl(hp, addr, buf, len, done, false, false); }
NTSTATUS tt_nt_read_virtual_memory_guest_buf(HANDLE hp, const void *addr, void *buf, SIZE_T len, SIZE_T *done)
{ return (NTSTATUS)nt_read_virtual_memory_impl(hp, addr, buf, len, done, true, false); }
NTSTATUS tt_nt_write_virtual_memory_guest_buf(HANDLE hp, void *addr, const void *buf, SIZE_T len, SIZE_T *done)
{ return (NTSTATUS)nt_write_virtual_memory_impl(hp, addr, buf, len, done, true, false); }
NTSTATUS tt_nt_create_key_internal(HANDLE *out, DWORD access, const void *oa, ULONG title, const void *cls, ULONG opts, ULONG *disp, bool probe_oa, bool parents)
{ return (NTSTATUS)nt_create_key_impl(out, access, (const OBJECT_ATTRIBUTES_ *)oa, title, (const UNICODE_STRING *)cls, opts, disp, false, probe_oa, parents); }
NTSTATUS tt_nt_open_key_ex_internal(HANDLE *out, DWORD access, const void *oa, ULONG opts, bool probe_oa)
{ return (NTSTATUS)nt_open_key_ex_impl(out, access, (const OBJECT_ATTRIBUTES_ *)oa, opts, false, probe_oa); }
NTSTATUS tt_nt_query_value_key_internal(HANDLE k, const void *name_us, int cls, void *buf, ULONG len, ULONG *ret)
{ return (NTSTATUS)nt_query_value_key_impl(k, (const UNICODE_STRING *)name_us, cls, buf, len, ret, false); }
NTSTATUS tt_nt_set_value_key_internal(HANDLE k, const void *name_us, ULONG title, ULONG type, const void *data, ULONG len, bool probe_data)
{ return (NTSTATUS)nt_set_value_key_impl(k, (const UNICODE_STRING *)name_us, title, type, data, len, false, probe_data); }
NTSTATUS tt_nt_delete_value_key_internal(HANDLE k, const void *name_us)
{ return (NTSTATUS)nt_delete_value_key_impl(k, (const UNICODE_STRING *)name_us, false); }
NTSTATUS tt_nt_enumerate_key_internal(HANDLE k, ULONG idx, int cls, void *buf, ULONG len, ULONG *ret)
{ return (NTSTATUS)nt_enumerate_key_impl(k, idx, cls, buf, len, ret, false); }
NTSTATUS tt_nt_enumerate_value_key_internal(HANDLE k, ULONG idx, int cls, void *buf, ULONG len, ULONG *ret)
{ return (NTSTATUS)nt_enumerate_value_key_impl(k, idx, cls, buf, len, ret, false); }
NTSTATUS tt_nt_query_key_internal(HANDLE k, int cls, void *buf, ULONG len, ULONG *ret)
{ return (NTSTATUS)nt_query_key_impl(k, cls, buf, len, ret, false); }

/* the process's list for kernel32_ext.cpp, and which one it is */
int tt_proc_ui_languages(WORD out[5], unsigned *gen)
{
    tt::SysvScopedLock l(proc_ui_lock);
    *gen = tt_proc_ui_gen;
    memcpy(out, proc_ui_langs, sizeof proc_ui_langs);
    return proc_ui_nlangs;
}
static WINAPI NTSTATUS_ tt_RtlGetProcessPreferredUILanguages(DWORD flags, ULONG *count, WCHAR *buf, ULONG *size)
{
    if ((flags & ~(MUI_LANGUAGE_ID_ | MUI_LANGUAGE_NAME_)) ||
        ((flags & MUI_LANGUAGE_ID_) && (flags & MUI_LANGUAGE_NAME_)) || !size)
        return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (count && !tt_probe_write_range(count, sizeof(ULONG), &pst)) return (NTSTATUS_)pst;
    if (!tt_probe_write_range(size, sizeof(ULONG), &pst)) return (NTSTATUS_)pst;
    ULONG avail = 0;
    if (!tt_peek_copy(&avail, size, sizeof avail)) return ST_ACCESS_VIOLATION;
    if (!buf && avail) return ST_INVALID_PARAMETER;
    if (buf && avail) {
        size_t bytes = 0;
        if (__builtin_mul_overflow((size_t)avail, sizeof(WCHAR), &bytes)) return ST_INVALID_PARAMETER;
        if (!tt_probe_write_range(buf, bytes, &pst)) return (NTSTATUS_)pst;
    }
    WORD langs[5];
    int n = 0;
    {
        tt::SysvScopedLock l(proc_ui_lock);
        n = proc_ui_nlangs;
        if (n > 0) memcpy(langs, proc_ui_langs, (size_t)n * sizeof(WORD));
    }
    WCHAR list[5 * 86 + 2];
    ULONG len = 0;
    for (int k = 0; k < n; k++) {
        if (flags & MUI_LANGUAGE_ID_) {
            static const char hex[] = "0123456789ABCDEF";
            for (int i = 0; i < 4; i++) list[len++] = (WCHAR)hex[(langs[k] >> (12 - 4 * i)) & 15];
        } else {
            const tt_nls_locale *loc = tt_nls_from_lcid(langs[k]);
            const WCHAR *nm = tt_nls_name(loc ? loc : tt_nls_ui());
            for (size_t i = 0; nm[i] && i < 84; i++) list[len++] = nm[i];
        }
        list[len++] = 0;
    }
    if (!n) list[len++] = 0;
    list[len++] = 0;
    if (count) {
        ULONG c = (ULONG)n;
        if (!tt_poke_copy(count, &c, sizeof c)) return ST_ACCESS_VIOLATION;
    }
    if (!buf) {
        if (!tt_poke_copy(size, &len, sizeof len)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    if (avail < len) {
        if (!tt_poke_copy(size, &len, sizeof len)) return ST_ACCESS_VIOLATION;
        return ST_BUFFER_TOO_SMALL;
    }
    if (!tt_poke_copy(buf, list, (size_t)len * sizeof(WCHAR)) || !tt_poke_copy(size, &len, sizeof len))
        return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS_ tt_RtlSetProcessPreferredUILanguages(DWORD flags, const WCHAR *list, ULONG *count)
{
    if ((flags & ~(MUI_LANGUAGE_ID_ | MUI_LANGUAGE_NAME_)) ||
        ((flags & MUI_LANGUAGE_ID_) && (flags & MUI_LANGUAGE_NAME_)))
        return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (count && !tt_probe_write_range(count, sizeof(ULONG), &pst)) return (NTSTATUS_)pst;
    WORD langs[5] = {};
    int n = 0;
    NTSTATUS_ st = parse_mui_list(flags, list, langs, &n);
    if (st) return st;
    {
        tt::SysvScopedLock l(proc_ui_lock);
        proc_ui_nlangs = n;
        if (n > 0) memcpy(proc_ui_langs, langs, (size_t)n * sizeof(WORD));
        __atomic_store_n(&tt_proc_ui_gen, tt_proc_ui_gen + 1, __ATOMIC_RELEASE);
    }
    if (count) {
        ULONG c = (ULONG)n;
        if (!tt_poke_copy(count, &c, sizeof c)) return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS_ tt_RtlSetThreadPreferredUILanguages(DWORD flags, const WCHAR *list, ULONG *count)
{
    if ((flags & ~(MUI_LANGUAGE_ID_ | MUI_LANGUAGE_NAME_ | MUI_RESET_FILTERS_ | MUI_CONSOLE_FILTER_ | MUI_COMPLEX_SCRIPT_FILTER_)) ||
        ((flags & MUI_LANGUAGE_ID_) && (flags & MUI_LANGUAGE_NAME_)))
        return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (count && !tt_probe_write_range(count, sizeof(ULONG), &pst)) return (NTSTATUS_)pst;
    std::vector<WCHAR> safe_list;
    const WCHAR *call_list = nullptr;
    if (list) {
        /* Probe and copy the entire MULTI_SZ list safely before calling into kernel32. */
        size_t pos = 0;
        bool prev_nul = false;
        for (;;) {
            WCHAR ch = 0;
            if (!tt_probe_read_val(list + pos, &ch, &pst)) return (NTSTATUS_)pst;
            if (safe_list.size() == safe_list.capacity()) {
                size_t next_cap = safe_list.capacity() ? safe_list.capacity() * 2 : 64;
                size_t bytes = 0;
                if (!tt::checked_mul(next_cap, sizeof(WCHAR), &bytes) || !tt::try_alloc_probe(bytes))
                    return ST_NO_MEMORY;
                safe_list.reserve(next_cap);
            }
            safe_list.push_back(ch);
            pos++;
            if (ch == 0) {
                if (pos == 1 || prev_nul) break;
                prev_nul = true;
            } else {
                prev_nul = false;
            }
        }
        call_list = safe_list.data();
    }
    FN(stpul, "kernel32", SetThreadPreferredUILanguages, BOOL (WINAPI *SetThreadPreferredUILanguages_t)(DWORD, const WCHAR *, ULONG *));
    if (!stpul) return ST_NOT_IMPLEMENTED;
    DWORD saved_err = tt_get_last_error();
    ULONG out_cnt = 0;
    BOOL ok = stpul(flags, call_list, count ? &out_cnt : nullptr);
    DWORD err = tt_get_last_error();
    tt_set_last_error(saved_err);
    if (!ok) return err == ERROR_INVALID_PARAMETER ? ST_INVALID_PARAMETER : ST_UNSUCCESSFUL;
    if (count) memcpy(count, &out_cnt, sizeof out_cnt);
    return ST_SUCCESS;
}

/* Live PEB read via current thread's TEB->ProcessEnvironmentBlock with tt_peb fallback. */
WINAPI TT_NOSP uint8_t *tt_current_peb(void)
{
    if (__builtin_expect(tt_thread_has_teb(), 1)) {
        void *p = nullptr;
        if (tt_peek_ptr(tt_teb() + TEB_Peb, &p) && p && tt_mem_readable(p, sizeof(void *)))
            return (uint8_t *)p;
    }
    return tt_peb;
}

/* RtlQueryProcessPlaceholderCompatibilityMode: live PEB.PlaceholderCompatibilityMode (+0x7B0 x64 / +0x468 x86) */
static WINAPI signed char tt_RtlQueryProcessPlaceholderCompatibilityMode(void)
{
    uint8_t *peb = tt_current_peb();
    uint8_t v = 0;
    return (peb && tt_peek_u8(peb + (TT_64 ? 0x7B0 : 0x468), &v)) ? (signed char)v : 0;
}

/* LdrShutdownThread / LdrShutdownProcess: invoke thread/process FLS exit and DLL detach
 * matching Titania's ExitThread/ExitProcess loader detach. Per-thread detached guard ensures
 * FLS teardown and DLL_THREAD_DETACH run at most once even if LdrShutdownThread is called
 * explicitly before ExitThread / thread exit or re-entered from an FLS/DllMain callback. */
namespace tt_process { extern volatile int shutdown_in_progress; }
static thread_local bool thread_shutdown_detached;
void tt_thread_shutdown_detach(tt_thread *t)
{
    if (!t || thread_shutdown_detached) return;
    thread_shutdown_detached = true;
    extern void tt_fls_thread_callbacks(tt_thread *t);
    extern void tt_fls_thread_free(tt_thread *t);
    /* Win11 26100 LdrShutdownThread: run FLS callbacks (flags=1) before DLL_THREAD_DETACH,
     * keeping TEB->FlsSlots valid during DLL_THREAD_DETACH, then free chunks (flags=2) after. */
    tt_fls_thread_callbacks(t);
    tt_thread_attach_all(t, 3 /* DLL_THREAD_DETACH */);
    { extern void tt_com_thread_exit(void); tt_com_thread_exit(); }   /* ole32's: the thread leaves its COM apartment */
    tt_fls_thread_free(t);
}
static WINAPI void tt_LdrShutdownThread(void)
{
    if (__atomic_load_n(&tt_process::shutdown_in_progress, __ATOMIC_ACQUIRE)) return;
    if (!tt_thread_has_teb()) return;
    tt_thread_shutdown_detach(tt_current());
}
extern "C" void tt_fast_peb_lock_acquire(void);
static WINAPI void tt_LdrShutdownProcess(void)
{
    int prev = __atomic_exchange_n(&tt_process::shutdown_in_progress, 1, __ATOMIC_ACQ_REL);
    if (prev) return;
    extern void tt_look_wake(void);
    tt_look_wake();
    extern void tt_loader_mark_shutdown(void);
    tt_loader_mark_shutdown();
    tt_fast_peb_lock_acquire();
    tt_thread *self = tt_thread_has_teb() ? tt_current() : nullptr;
    if (self) {
        extern void tt_fls_thread_callbacks(tt_thread *t);
        tt_fls_thread_callbacks(self);
    }
    extern void tt_loader_process_detach(void);
    {
        tt::LoaderUnwindLock l;
        tt_loader_process_detach();
    }
    if (self) {
        extern void tt_fls_thread_free(tt_thread *t);
        tt_fls_thread_free(self);
    }
}

/* CsrGetProcessId: synthetic Windows CSRSS system process ID (non-zero, consistent across calls). */
static WINAPI HANDLE tt_CsrGetProcessId(void)
{
    TT_LEAF();
    return (HANDLE)(ULONG_PTR)400u;
}
/* RtlAreLongPathsEnabled (Win10 1607+): live PEB.BitField bit 7 (IsLongPathAwareProcess), 0-XMM leaf */
static WINAPI __attribute__((no_stack_protector)) BOOLEAN tt_RtlAreLongPathsEnabled(void)
{
    TT_LEAF();
    uint8_t v = 0;
    if (__builtin_expect(tt_process::bound_thread != nullptr, 1)) {
        void *p = nullptr;
        if (tt_peek_ptr(tt_teb() + TEB_Peb, &p) && p && tt_peek_u8((uint8_t *)p + PEB_BitField, &v))
            return (BOOLEAN)((v >> 7) & 1u);
    }
    uint8_t *peb = tt_peb;
    return (peb && tt_peek_u8(peb + PEB_BitField, &v)) ? (BOOLEAN)((v >> 7) & 1u) : FALSE;
}

#if !TT_64
TT_EXPORTS("ntdll", ntdll_wow64_nt, { "NtWow64CsrGetProcessId", (void *)tt_CsrGetProcessId },
    { "NtWow64IsProcessorFeaturePresent", (void *)tt_RtlIsProcessorFeaturePresent })
#endif
TT_EXPORTS("ntdll", ntdll_nt,
    TT_X(CsrGetProcessId), TT_X(RtlAreLongPathsEnabled),
    TT_X(RtlWow64GetProcessMachines), TT_X(NtRaiseHardError), { "ZwRaiseHardError", (void *)tt_NtRaiseHardError },
    TT_X(RtlIsProcessorFeaturePresent), TT_X(RtlGetThreadErrorMode), TT_X(RtlSetThreadErrorMode),
    TT_X(RtlCreateQueryDebugBuffer), TT_X(RtlDestroyQueryDebugBuffer),
    TT_X(RtlQueryProcessDebugInformation), TT_X(RtlQueryProcessHeapInformation),
    TT_X(RtlGetProcessPreferredUILanguages), TT_X(RtlSetProcessPreferredUILanguages),
    TT_X(RtlSetThreadPreferredUILanguages), TT_X(RtlQueryProcessPlaceholderCompatibilityMode),
    TT_X(LdrShutdownThread), TT_X(LdrShutdownProcess),
    TT_X(NtCreateFile), TT_X(NtOpenFile), TT_X(NtClose), TT_X(NtDeleteFile), { "ZwDeleteFile", (void *)tt_NtDeleteFile },
    TT_X(NtQueryInformationFile), TT_X(NtQueryAttributesFile), TT_X(NtQueryFullAttributesFile),
    TT_X(NtQueryInformationByName), { "ZwQueryInformationByName", (void *)tt_NtQueryInformationByName },
    { "ZwQueryAttributesFile", (void *)tt_NtQueryAttributesFile }, { "ZwQueryFullAttributesFile", (void *)tt_NtQueryFullAttributesFile }, TT_X(NtSetInformationFile),
    TT_X(NtQueryVolumeInformationFile), TT_X(NtQueryDirectoryFile),
    TT_X(NtQueryDirectoryFileEx), { "ZwQueryDirectoryFileEx", (void *)tt_NtQueryDirectoryFileEx },
    TT_X(NtDeviceIoControlFile), TT_X(NtFsControlFile), TT_X(NtCreateNamedPipeFile),
    TT_X(NtFlushBuffersFile), { "ZwFlushBuffersFile", (void *)tt_NtFlushBuffersFile },
    TT_X(NtFlushBuffersFileEx), { "ZwFlushBuffersFileEx", (void *)tt_NtFlushBuffersFileEx },
    TT_X(NtQuerySystemInformation), TT_X(NtQueryInformationProcess), TT_X(NtSetInformationProcess),
    TT_X(NtQueryInformationThread), TT_X(NtSetInformationThread), TT_X(NtYieldExecution),
    TT_X(NtAlertThread), { "ZwAlertThread", (void *)tt_NtAlertThread },
    TT_X(NtQueryObject), TT_X(NtCompareObjects), { "ZwCompareObjects", (void *)tt_NtCompareObjects },
    TT_X(NtDuplicateObject), TT_X(NtWaitForMultipleObjects), TT_X(NtWaitForSingleObject), TT_X(NtFreeVirtualMemory), TT_X(NtProtectVirtualMemory),
    TT_X(NtQueryVirtualMemory), TT_X(NtFlushInstructionCache), { "ZwFlushInstructionCache", (void *)tt_NtFlushInstructionCache }, TT_X(NtCreateKey), TT_X(NtOpenKey), TT_X(NtOpenKeyEx),
    TT_X(NtDeleteKey), TT_X(NtFlushKey), TT_X(NtSetValueKey), TT_X(NtDeleteValueKey), TT_X(NtQueryValueKey), TT_X(NtQueryLicenseValue), { "ZwQueryLicenseValue", (void *)tt_NtQueryLicenseValue }, TT_X(RtlDisownModuleHeapAllocation),
    TT_X(NtEnumerateValueKey), TT_X(NtEnumerateKey), TT_X(NtQueryKey), TT_X(NtSetInformationKey), { "ZwSetInformationKey", (void *)tt_NtSetInformationKey }, TT_X(RtlFormatCurrentUserKeyPath), TT_X(RtlOpenCurrentUser),
    TT_X(NtCreateKeyTransacted), TT_X(NtOpenKeyTransacted), TT_X(NtOpenKeyTransactedEx), TT_X(NtRenameKey), TT_X(NtNotifyChangeKey),
    TT_X(NtNotifyChangeMultipleKeys), TT_X(NtQueryMultipleValueKey), TT_X(NtLoadKey), TT_X(NtLoadKey2), TT_X(NtLoadKeyEx),
    TT_X(NtUnloadKey), TT_X(NtUnloadKey2), TT_X(NtUnloadKeyEx), TT_X(NtReplaceKey), TT_X(NtSaveKey), TT_X(NtSaveKeyEx), TT_X(NtRestoreKey),
    { "ZwCreateKeyTransacted", (void *)tt_NtCreateKeyTransacted }, { "ZwOpenKeyTransacted", (void *)tt_NtOpenKeyTransacted },
    { "ZwOpenKeyTransactedEx", (void *)tt_NtOpenKeyTransactedEx }, { "ZwRenameKey", (void *)tt_NtRenameKey },
    { "ZwNotifyChangeKey", (void *)tt_NtNotifyChangeKey }, { "ZwNotifyChangeMultipleKeys", (void *)tt_NtNotifyChangeMultipleKeys },
    { "ZwQueryMultipleValueKey", (void *)tt_NtQueryMultipleValueKey }, { "ZwLoadKey", (void *)tt_NtLoadKey }, { "ZwLoadKey2", (void *)tt_NtLoadKey2 },
    { "ZwLoadKeyEx", (void *)tt_NtLoadKeyEx }, { "ZwUnloadKey", (void *)tt_NtUnloadKey }, { "ZwUnloadKey2", (void *)tt_NtUnloadKey2 },
    { "ZwUnloadKeyEx", (void *)tt_NtUnloadKeyEx }, { "ZwReplaceKey", (void *)tt_NtReplaceKey }, { "ZwSaveKey", (void *)tt_NtSaveKey },
    { "ZwSaveKeyEx", (void *)tt_NtSaveKeyEx }, { "ZwRestoreKey", (void *)tt_NtRestoreKey },
    TT_X(RtlFreeUnicodeString), TT_X(RtlFreeAnsiString), TT_X(RtlInitAnsiString), TT_X(RtlCreateUnicodeString),
    TT_X(RtlAnsiStringToUnicodeString), TT_X(RtlUnicodeStringToAnsiString), TT_X(RtlCompareUnicodeString),
    TT_X(RtlEqualUnicodeString), TT_X(RtlCopyUnicodeString), TT_X(RtlAppendUnicodeToString), TT_X(RtlAppendUnicodeStringToString),
    /* the Zw* names are the same entry points */
    { "ZwCreateFile", (void *)tt_NtCreateFile }, { "ZwOpenFile", (void *)tt_NtOpenFile }, { "ZwClose", (void *)tt_NtClose },
    { "ZwQueryInformationFile", (void *)tt_NtQueryInformationFile }, { "ZwSetInformationFile", (void *)tt_NtSetInformationFile },
    { "ZwQueryVolumeInformationFile", (void *)tt_NtQueryVolumeInformationFile }, { "ZwQueryDirectoryFile", (void *)tt_NtQueryDirectoryFile },
    { "ZwQuerySystemInformation", (void *)tt_NtQuerySystemInformation }, { "ZwQueryInformationProcess", (void *)tt_NtQueryInformationProcess },
    { "ZwQueryInformationThread", (void *)tt_NtQueryInformationThread }, { "ZwSetInformationThread", (void *)tt_NtSetInformationThread },
    { "ZwQueryObject", (void *)tt_NtQueryObject }, { "ZwOpenKey", (void *)tt_NtOpenKey }, { "ZwOpenKeyEx", (void *)tt_NtOpenKeyEx },
    { "ZwCreateKey", (void *)tt_NtCreateKey }, { "ZwQueryValueKey", (void *)tt_NtQueryValueKey }, { "ZwSetValueKey", (void *)tt_NtSetValueKey },
    { "ZwQueryKey", (void *)tt_NtQueryKey }, { "ZwEnumerateKey", (void *)tt_NtEnumerateKey }, { "ZwEnumerateValueKey", (void *)tt_NtEnumerateValueKey },
    { "ZwWaitForSingleObject", (void *)tt_NtWaitForSingleObject },
    { "ZwFreeVirtualMemory", (void *)tt_NtFreeVirtualMemory }, { "ZwProtectVirtualMemory", (void *)tt_NtProtectVirtualMemory },
    { "ZwQueryVirtualMemory", (void *)tt_NtQueryVirtualMemory })
TT_EXPORTS("netapi32", netapi32_ntstr, { "NetpInitOemString", (void *)tt_RtlInitAnsiString })
