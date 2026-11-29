/*
 * Smaller kernel32/ntdll pieces programs import:
 *  - volume enumeration (FindFirst/NextVolume, GetVolumePathNamesForVolumeName) and QueryDosDevice
 *    for Titania's drives (C: is the prefix, Z: the host root);
 *  - the 16-bit-era file calls (_lopen, _lcreat, _lread, _lwrite, _llseek, _lclose, LZClose);
 *  - GetProcessIdOfThread, GetSystemWow64Directory2, SetSystemTime/SetLocalTime (the host clock is
 *    not the program's to change: ERROR_PRIVILEGE_NOT_HELD, as for a standard user);
 *  - ntdll: RtlInitString, Rtl(Get|Set)LastWin32Error, RtlGetLastNtStatus, RtlUnicodeToMultiByteSize,
 *    RtlSetEnvironmentVariable, LdrDisableThreadCalloutsForDll, LdrGetDllFullName, DbgPrintEx,
 *    DbgBreakPoint.
 */
#include "titania.h"
#include <stdarg.h>
#include <string>
#include <vector>

namespace {
constexpr DWORD ERROR_NO_MORE_FILES_ = 18, ERROR_FILENAME_EXCED_RANGE_ = 206, ERROR_MORE_DATA_ = 234, ERROR_INVALID_NAME_ = 123,
    ERROR_FILE_NOT_FOUND_ = 2, ERROR_INSUFFICIENT_BUFFER_ = 122, ERROR_INVALID_PARAMETER_ = 87, ERROR_INVALID_HANDLE_ = 6,
    ERROR_PRIVILEGE_NOT_HELD_ = 1314;
template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
const char drives[] = { 'C', 'Z' };
/* the same names GetVolumeNameForVolumeMountPointW hands out (file.cpp) */
std::string volume_name(char d)
{
    char b[64];
    snprintf(b, sizeof b, "\\\\?\\Volume{7174616e-6961-%04x-8000-%012x}\\", 0x4000 | (d - 'A'), (unsigned)(d - 'A' + 1));
    return b;
}
bool copy_w(const std::string &s, WCHAR *out, DWORD n)
{
    if (!out || n <= s.size()) return false;
    for (size_t i = 0; i <= s.size(); i++) out[i] = (WCHAR)(unsigned char)s[i];
    return true;
}
struct vol_iter { DWORD magic; int next; };
}

static WINAPI HANDLE tt_FindFirstVolumeW(WCHAR *out, DWORD n)
{
    if (!copy_w(volume_name(drives[0]), out, n)) { tt_set_last_error(ERROR_FILENAME_EXCED_RANGE_); return INVALID_HANDLE_VALUE; }
    vol_iter *it = new vol_iter{ 0x564F4C49, 1 };
    return (HANDLE)it;
}
static WINAPI BOOL tt_FindNextVolumeW(HANDLE h, WCHAR *out, DWORD n)
{
    vol_iter *it = (vol_iter *)h;
    if (!it || h == INVALID_HANDLE_VALUE || it->magic != 0x564F4C49) { tt_set_last_error(ERROR_INVALID_HANDLE_); return FALSE; }
    if (it->next >= (int)sizeof drives) { tt_set_last_error(ERROR_NO_MORE_FILES_); return FALSE; }
    if (!copy_w(volume_name(drives[it->next]), out, n)) { tt_set_last_error(ERROR_FILENAME_EXCED_RANGE_); return FALSE; }
    it->next++;
    return TRUE;
}
static WINAPI BOOL tt_FindVolumeClose(HANDLE h)
{
    vol_iter *it = (vol_iter *)h;
    if (!it || h == INVALID_HANDLE_VALUE || it->magic != 0x564F4C49) { tt_set_last_error(ERROR_INVALID_HANDLE_); return FALSE; }
    it->magic = 0;
    delete it;
    return TRUE;
}
static WINAPI HANDLE tt_FindFirstVolumeA(char *out, DWORD n)
{
    WCHAR w[64];
    HANDLE h = tt_FindFirstVolumeW(w, 64);
    if (h == INVALID_HANDLE_VALUE) return h;
    char *u = tt_w2u(w, -1);
    if (!out || n <= strlen(u)) { free(u); tt_FindVolumeClose(h); tt_set_last_error(ERROR_FILENAME_EXCED_RANGE_); return INVALID_HANDLE_VALUE; }
    strcpy(out, u); free(u);
    return h;
}
static WINAPI BOOL tt_FindNextVolumeA(HANDLE h, char *out, DWORD n)
{
    WCHAR w[64];
    if (!tt_FindNextVolumeW(h, w, 64)) return FALSE;
    char *u = tt_w2u(w, -1);
    if (!out || n <= strlen(u)) { free(u); tt_set_last_error(ERROR_FILENAME_EXCED_RANGE_); return FALSE; }
    strcpy(out, u); free(u);
    return TRUE;
}
/* the mount points of a volume: one drive letter each, as a double-NUL-terminated list */
static WINAPI BOOL tt_GetVolumePathNamesForVolumeNameW(const WCHAR *vol, WCHAR *out, DWORD n, DWORD *ret)
{
    if (!vol) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::U8 v(vol);
    char drive = 0;
    for (char d : drives) if (!strcasecmp(v.c_str(), volume_name(d).c_str())) drive = d;
    if (!drive) { tt_set_last_error(ERROR_INVALID_NAME_); return FALSE; }
    const WCHAR list[] = { (WCHAR)drive, ':', '\\', 0, 0 };
    if (ret) *ret = 5;
    if (!out || n < 5) { tt_set_last_error(ERROR_MORE_DATA_); return FALSE; }
    memcpy(out, list, sizeof list);
    return TRUE;
}
static WINAPI BOOL tt_GetVolumePathNamesForVolumeNameA(const char *vol, char *out, DWORD n, DWORD *ret)
{
    if (!vol) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::U16 w(vol); WCHAR buf[8]; DWORD r = 0;
    if (!tt_GetVolumePathNamesForVolumeNameW(w.c_str(), buf, 8, &r)) { if (ret) *ret = r; return FALSE; }
    if (ret) *ret = 5;
    if (!out || n < 5) { tt_set_last_error(ERROR_MORE_DATA_); return FALSE; }
    for (int i = 0; i < 5; i++) out[i] = (char)buf[i];
    return TRUE;
}
/* DOS device names: the drives and the classic devices */
static WINAPI DWORD tt_QueryDosDeviceW(const WCHAR *name, WCHAR *out, DWORD n)
{
    static const struct { const char *dos, *nt; } devs[] = {
        { "C:", "\\Device\\HarddiskVolume1" }, { "Z:", "\\Device\\HarddiskVolume2" }, { "NUL", "\\Device\\Null" },
        { "CON", "\\Device\\ConDrv\\Console" }, { "PIPE", "\\Device\\NamedPipe" }, { "MAILSLOT", "\\Device\\MailSlot" },
    };
    std::string list;
    if (name) {
        tt::U8 u(name);
        for (auto &d : devs) if (!strcasecmp(u.c_str(), d.dos)) { list = d.nt; list.push_back(0); }
        if (list.empty()) { tt_set_last_error(ERROR_FILE_NOT_FOUND_); return 0; }
    } else for (auto &d : devs) { list += d.dos; list.push_back(0); }
    list.push_back(0);
    if (!out || n < list.size()) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return 0; }
    for (size_t i = 0; i < list.size(); i++) out[i] = (WCHAR)(unsigned char)list[i];
    return (DWORD)list.size();
}
static WINAPI DWORD tt_QueryDosDeviceA(const char *name, char *out, DWORD n)
{
    tt::U16 w(name ? name : "");
    std::vector<WCHAR> buf(n ? n : 1);
    DWORD r = tt_QueryDosDeviceW(name ? w.c_str() : nullptr, buf.data(), n);
    for (DWORD i = 0; i < r; i++) out[i] = (char)buf[i];
    return r;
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
    HANDLE h = api<cf_t>("kernel32", "CreateFileA")(path, access[(mode & 3) < 3 ? (mode & 3) : 0], share, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    return h == INVALID_HANDLE_VALUE ? HFILE_ERROR_ : (int)(LONG_PTR)h;
}
static WINAPI int tt__lcreat(const char *path, int attr)
{
    typedef HANDLE (WINAPI *cf_t)(const char *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    DWORD a = (DWORD)attr & 0x27;                                  /* read-only, hidden, system, archive */
    HANDLE h = api<cf_t>("kernel32", "CreateFileA")(path, 0xC0000000, 3, nullptr, 2 /* CREATE_ALWAYS */, a ? a : 0x80, nullptr);
    return h == INVALID_HANDLE_VALUE ? HFILE_ERROR_ : (int)(LONG_PTR)h;
}
static WINAPI UINT tt__lread(int f, void *buf, UINT n)
{
    DWORD got = 0;
    typedef BOOL (WINAPI *rf_t)(HANDLE, void *, DWORD, DWORD *, void *);
    return api<rf_t>("kernel32", "ReadFile")((HANDLE)(LONG_PTR)f, buf, n, &got, nullptr) ? got : (UINT)HFILE_ERROR_;
}
static WINAPI UINT tt__lwrite(int f, const char *buf, UINT n)
{
    HANDLE h = (HANDLE)(LONG_PTR)f;
    if (!n) {                                                       /* 0 bytes: truncate here */
        typedef BOOL (WINAPI *seof_t)(HANDLE);
        return api<seof_t>("kernel32", "SetEndOfFile")(h) ? 0 : (UINT)HFILE_ERROR_;
    }
    DWORD put = 0;
    typedef BOOL (WINAPI *wf_t)(HANDLE, const void *, DWORD, DWORD *, void *);
    return api<wf_t>("kernel32", "WriteFile")(h, buf, n, &put, nullptr) ? put : (UINT)HFILE_ERROR_;
}
static WINAPI LONG tt__llseek(int f, LONG off, int origin)
{
    typedef DWORD (WINAPI *sfp_t)(HANDLE, LONG, LONG *, DWORD);
    return (LONG)api<sfp_t>("kernel32", "SetFilePointer")((HANDLE)(LONG_PTR)f, off, nullptr, (DWORD)origin);
}
static WINAPI int tt__lclose(int f)
{
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    return api<ch_t>("kernel32", "CloseHandle")((HANDLE)(LONG_PTR)f) ? 0 : HFILE_ERROR_;
}
static WINAPI void tt_LZClose(int f) { tt__lclose(f); }            /* no LZ-compressed handles: plain files */

/* ------------------------------------------------------------------ processes, time */
static WINAPI DWORD tt_GetProcessIdOfThread(HANDLE h)
{
    typedef LONG (WINAPI *nqit_t)(HANDLE, int, void *, ULONG, ULONG *);
    struct TBI { LONG ExitStatus; void *Teb; ULONG_PTR pid, tid, aff; LONG pr, bpr; } tbi = {};
    if (api<nqit_t>("ntdll", "NtQueryInformationThread")(h, 0, &tbi, sizeof tbi, nullptr) < 0) { tt_set_last_error(ERROR_INVALID_HANDLE_); return 0; }
    return (DWORD)tbi.pid;
}
static WINAPI UINT tt_GetSystemWow64Directory2W(WCHAR *buf, UINT n, WORD machine)
{
    if (machine != 0x14C /* IMAGE_FILE_MACHINE_I386 */) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }   /* no ARM guests */
    typedef UINT (WINAPI *gsw_t)(WCHAR *, UINT);
    return api<gsw_t>("kernel32", "GetSystemWow64DirectoryW")(buf, n);
}
static WINAPI UINT tt_GetSystemWow64Directory2A(char *buf, UINT n, WORD machine)
{
    if (machine != 0x14C) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    typedef UINT (WINAPI *gsw_t)(char *, UINT);
    return api<gsw_t>("kernel32", "GetSystemWow64DirectoryA")(buf, n);
}
static WINAPI BOOL tt_SetSystemTime(const void *st)
{
    if (!st) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt_set_last_error(ERROR_PRIVILEGE_NOT_HELD_);                     /* the host clock is not the program's to set */
    return FALSE;
}
static WINAPI BOOL tt_SetLocalTime(const void *st) { return tt_SetSystemTime(st); }

/* ------------------------------------------------------------------ ntdll */
namespace { struct STRING_ { USHORT Length, MaximumLength; char *Buffer; }; struct USTRING_ { USHORT Length, MaximumLength; WCHAR *Buffer; }; }
static WINAPI void tt_RtlInitString(STRING_ *s, const char *src)
{
    size_t n = src ? strlen(src) : 0;
    if (n > 0xFFFE) n = 0xFFFE;
    s->Length = (USHORT)n; s->MaximumLength = src ? (USHORT)(n + 1) : 0; s->Buffer = (char *)src;
}
static WINAPI void tt_RtlSetLastWin32Error(DWORD e) { tt_set_last_error(e); }
static WINAPI DWORD tt_RtlGetLastWin32Error(void) { return tt_get_last_error(); }
/* the NTSTATUS behind the last error: RtlNtStatusToDosError records it in the TEB (LastStatusValue) */
static WINAPI LONG tt_RtlGetLastNtStatus(void) { return TEB_FIELD(LONG, TT_64 ? 0x1250 : 0xBF4); }
static WINAPI LONG tt_RtlUnicodeToMultiByteSize(ULONG *bytes, const WCHAR *src, ULONG len)
{
    if (!bytes) return (LONG)0xC000000D;                              /* STATUS_INVALID_PARAMETER */
    typedef int (WINAPI *w2m_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    *bytes = len ? (ULONG)api<w2m_t>("kernel32", "WideCharToMultiByte")(0, 0, src, (int)(len / 2), nullptr, 0, nullptr, nullptr) : 0;
    return 0;
}
static WINAPI LONG tt_RtlSetEnvironmentVariable(void **env, const USTRING_ *name, const USTRING_ *value)
{
    if (env && *env) return (LONG)0xC00000BB;                         /* STATUS_NOT_SUPPORTED: only the process environment */
    if (!name || !name->Length || !name->Buffer) return (LONG)0xC000000D;
    std::vector<WCHAR> n(name->Buffer, name->Buffer + name->Length / 2); n.push_back(0);
    typedef BOOL (WINAPI *sev_t)(const WCHAR *, const WCHAR *);
    if (!value || !value->Buffer) return api<sev_t>("kernel32", "SetEnvironmentVariableW")(n.data(), nullptr) ? 0 : (LONG)0xC0000100;
    std::vector<WCHAR> v(value->Buffer, value->Buffer + value->Length / 2); v.push_back(0);
    return api<sev_t>("kernel32", "SetEnvironmentVariableW")(n.data(), v.data()) ? 0 : (LONG)0xC000009A;
}
static WINAPI LONG tt_LdrDisableThreadCalloutsForDll(HMODULE m)
{
    if (!tt_find_module_by_addr(m)) return (LONG)0xC0000135;          /* STATUS_DLL_NOT_FOUND */
    api<BOOL (WINAPI *)(HMODULE)>("kernel32", "DisableThreadLibraryCalls")(m);
    return 0;
}
static WINAPI LONG tt_LdrGetDllFullName(HMODULE m, USTRING_ *out)
{
    if (!out) return (LONG)0xC000000D;
    tt_module *mod = m ? tt_find_module_by_addr(m) : tt_main_module;
    if (!mod || !mod->win_path) return (LONG)0xC0000135;
    size_t n = tt_wcslen(mod->win_path) * 2;
    out->Length = (USHORT)n;
    if (out->MaximumLength < n + 2 || !out->Buffer) return (LONG)0xC0000023;   /* STATUS_BUFFER_TOO_SMALL */
    memcpy(out->Buffer, mod->win_path, n + 2);
    return 0;
}
static CDECL ULONG tt_DbgPrintEx(ULONG component, ULONG level, const char *fmt, ...)
{
    (void)component;
    char buf[1024];
    va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof buf, fmt ? fmt : "", ap); va_end(ap);
    if (level <= 3 || tt_debug) tt_log("DbgPrintEx: %s", buf);       /* error..info levels, more with TITANIA_DEBUG */
    return 0;
}
static WINAPI void tt_DbgBreakPoint(void)
{
    typedef void (WINAPI *re_t)(DWORD, DWORD, DWORD, const ULONG_PTR *);
    api<re_t>("kernel32", "RaiseException")(0x80000003 /* EXCEPTION_BREAKPOINT */, 0, 0, nullptr);
}

TT_EXPORTS("kernel32", kernel32_more,
    TT_X(FindFirstVolumeW), TT_X(FindNextVolumeW), TT_X(FindVolumeClose), TT_X(FindFirstVolumeA), TT_X(FindNextVolumeA),
    TT_X(GetVolumePathNamesForVolumeNameW), TT_X(GetVolumePathNamesForVolumeNameA), TT_X(QueryDosDeviceW), TT_X(QueryDosDeviceA),
    TT_X(_lopen), TT_X(_lcreat), TT_X(_lread), { "_hread", (void *)tt__lread }, TT_X(_lwrite), { "_hwrite", (void *)tt__lwrite },
    TT_X(_llseek), TT_X(_lclose), TT_X(LZClose), TT_X(GetProcessIdOfThread), TT_X(GetSystemWow64Directory2W), TT_X(GetSystemWow64Directory2A),
    TT_X(SetSystemTime), TT_X(SetLocalTime))
TT_EXPORTS("ntdll", ntdll_more,
    TT_X(RtlInitString), TT_X(RtlSetLastWin32Error), { "RtlSetLastWin32ErrorAndNtStatusFromNtStatus", (void *)tt_RtlSetLastWin32Error },
    TT_X(RtlGetLastWin32Error), TT_X(RtlGetLastNtStatus), TT_X(RtlUnicodeToMultiByteSize), TT_X(RtlSetEnvironmentVariable),
    TT_X(LdrDisableThreadCalloutsForDll), TT_X(LdrGetDllFullName), TT_X(DbgPrintEx), TT_X(DbgBreakPoint))
