/*
 * ntdll's synchronisation objects as programs call them directly (tests/ntdll.c):
 *
 *   names        OBJECT_ATTRIBUTES names in the object namespace: \BaseNamedObjects\x,
 *                \Sessions\<n>\BaseNamedObjects\x, or relative to a directory handle from
 *                NtOpenDirectoryObject/BaseGetNamedObjectDirectory; OBJ_OPENIF, OBJ_INHERIT;
 *                \BaseNamedObjects is kernel32's Global\, \Sessions\1\BaseNamedObjects this session's
 *                directory (\Sessions\0 is the global one; no other sessions exist)
 *   events       NtCreate/Open/Set/Reset/Clear/Pulse/QueryEvent, NtSetEventBoostPriority (with
 *                the previous state)
 *   mutants      NtCreate/Open/Release/QueryMutant; semaphores NtCreate/Open/Release/QuerySemaphore
 *   timers       NtCreate/Open/Set/Cancel/QueryTimer, NtSetTimerEx; Timer2/IRTimer: NtCreateTimer2,
 *                NtCreateIRTimer, NtSetTimer2, NtSetIRTimer, NtCancelTimer2
 *   waits        NtSignalAndWaitForSingleObject
 *   keyed events NtCreate/OpenKeyedEvent, NtWaitForKeyedEvent/NtReleaseKeyedEvent (a release
 *                waits for its waiter and the other way round; process-local)
 *   alerts       NtAlertThreadByThreadId/NtWaitForAlertByThreadId
 */
#include "titania.h"
#include "custom_kinds.h"
#include "util/guest_copy.h"
#include "frame_trace.h"
#include "util/muldiv64.h"
#include "util/count_lock.h"
#include "util/handle_rights.h"
#include "util/sa_copy.h"
#include "util/filetime.h"
#include "util/retire_drain.h"
#include "util/rwlock.h"
#include "nt_due.h"
#include "util/traced.h"
#include "util/endian.h"
#include "util/wow64_out.h"
#include "util/live_thread.h"
#include "util/apc_due.h"
#include "util/win_id.h"
#include "util/named_object.h"
#include "util/known_wait.h"
#include "util/oa_probe.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/keep_last_error.h"
#include "nt_internal.h"
#include <cstddef>
#include <cstdlib>
#include <new>
#include "display.h"
#include "fingerprint.h"
#include "nls.h"
#include "proclist.h"
#include <errno.h>
#include <stddef.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <time.h>
#include <unistd.h>
extern __thread bool tt_nt_create_no_openif;
#include <memory>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>
static bool dyn_dir_path(int id, int *root, std::u16string *path, bool anon_ok = false);
static bool dir_id_path(int id, std::u16string &out);
static bool dyn_dir_child(int *at, const std::u16string &name, bool ci, std::u16string *path);
static bool dyn_ns_name_collides(int parent_id, const std::u16string &leaf, bool ci);
bool tt_nt_resolve_symlinks(std::u16string &nt_path, bool ci, bool *is_dir_out, bool *trailing_dir_out);
static void ci_resolve_named(std::u16string &out, size_t from);
struct dir_obj;
static int dir_of(const tt_object *o);

extern void tt_named_enumerate(std::vector<std::tuple<std::string, int, int>> &out);
extern WINAPI NTSTATUS tt_nt_event_op(HANDLE h, int op, LONG *prev);
extern WINAPI NTSTATUS tt_nt_release_mutant(HANDLE h, LONG *prev);
extern WINAPI NTSTATUS tt_nt_release_semaphore(HANDLE h, LONG n, LONG *prev);
extern WINAPI NTSTATUS tt_signal_and_wait_nt(HANDLE sig, HANDLE w, bool alertable, const LONGLONG *timeout);
extern WINAPI void tt_object_destroy_ms(tt_object *o);
extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
extern bool tt_handle_close_if_force(HANDLE h, tt_object *expect);
extern "C" WINAPI bool tt_thread_has_teb_ms(void);
#define TT_NOSP __attribute__((no_stack_protector))

static inline bool obj_pseudo_handle(HANDLE h)
{
    LONG_PTR v = (LONG_PTR)h;
    return v == -1 || v == -2 || v == -4 || v == -5 || v == -6;
}

typedef DWORD ACCESS_MASK;

extern void tt_object_set_permanent(tt_object *o, bool on);   /* sync.cpp */
namespace {

constexpr NTSTATUS ST_SUCCESS = 0, ST_MORE_ENTRIES = 0x105, ST_ALERTED = 0x101, ST_TIMEOUT = 0x102, ST_USER_APC = 0xC0,
    ST_OBJECT_NAME_EXISTS = 0x40000000, ST_NO_MORE_ENTRIES = (NTSTATUS)0x8000001A,
    ST_INVALID_INFO_CLASS = (NTSTATUS)0xC0000003, ST_INFO_LENGTH_MISMATCH = (NTSTATUS)0xC0000004,
    ST_ACCESS_VIOLATION = (NTSTATUS)0xC0000005, ST_INVALID_HANDLE = (NTSTATUS)0xC0000008, ST_INVALID_CID = (NTSTATUS)0xC000000B,
    ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D, ST_NO_MEMORY = (NTSTATUS)0xC0000017, ST_ACCESS_DENIED = (NTSTATUS)0xC0000022,
    ST_BUFFER_TOO_SMALL = (NTSTATUS)0xC0000023,
    ST_OBJECT_TYPE_MISMATCH = (NTSTATUS)0xC0000024, ST_OBJECT_NAME_INVALID = (NTSTATUS)0xC0000033,
    ST_OBJECT_NAME_NOT_FOUND = (NTSTATUS)0xC0000034, ST_OBJECT_NAME_COLLISION = (NTSTATUS)0xC0000035,
    ST_OBJECT_PATH_NOT_FOUND = (NTSTATUS)0xC000003A, ST_OBJECT_PATH_SYNTAX_BAD = (NTSTATUS)0xC000003B,
    ST_MUTANT_NOT_OWNED = (NTSTATUS)0xC0000046, ST_SEMAPHORE_LIMIT_EXCEEDED = (NTSTATUS)0xC0000047,
    ST_INVALID_PARAMETER_1 = (NTSTATUS)0xC00000EF;
constexpr ULONG OBJ_INHERIT = 0x2, OBJ_CASE_INSENSITIVE = 0x40, OBJ_OPENIF = 0x80;
constexpr ACCESS_MASK DIRECTORY_QUERY = 0x0001, DIRECTORY_CREATE_OBJECT = 0x0004,
                      DIRECTORY_CREATE_SUBDIRECTORY = 0x0008, SYMBOLIC_LINK_QUERY = 0x0001;
constexpr int DIR_KIND = 0x4E544449, SYMLINK_KIND = 0x4E54534C, KEYED_KIND = 0x4E544B45;   /* custom object kinds */

enum dir_id {
    DIR_BNO_GLOBAL = -1,
    DIR_BNO_SESS0 = 0,
    DIR_BNO_SESS1 = 1,
    DIR_ROOT = 10,
    DIR_DOSDEVICES = 11,
    DIR_GLOBAL_DOSDEVICES = 12,
    DIR_DEVICE = 13,
    DIR_SESSIONS = 14,
    DIR_SESSION0 = 15,
    DIR_SESSION1 = 16,
    DIR_KNOWNDLLS = 17,
    DIR_KNOWNDLLS32 = 18,
    DIR_BNOLINKS = 19,
    DIR_DRIVER = 20,
    DIR_OBJTYPES = 21, DIR_FILESYSTEM, DIR_CALLBACK, DIR_KERNELOBJECTS, DIR_WINDOWS, DIR_RPC_CONTROL,
};
/* the root's other directories Windows always has (empty here but \ObjectTypes: nothing of Titania lives in them) */
static const struct { int id; const char16_t *name; } sys_dirs[] = {
    { DIR_CALLBACK, u"Callback" }, { DIR_FILESYSTEM, u"FileSystem" }, { DIR_KERNELOBJECTS, u"KernelObjects" },
    { DIR_OBJTYPES, u"ObjectTypes" }, { DIR_RPC_CONTROL, u"RPC Control" }, { DIR_WINDOWS, u"Windows" },
};
/* \ObjectTypes: the object types of Windows 11 26100 (a Type object each) */
static const char16_t *const object_types[] = {
    u"Type", u"Directory", u"SymbolicLink", u"Token", u"Job", u"Process", u"Thread", u"Partition", u"UserApcReserve",
    u"IoCompletionReserve", u"ActivityReference", u"ProcessStateChange", u"ThreadStateChange", u"CpuPartition",
    u"PsSiloContextPaged", u"PsSiloContextNonPaged", u"DebugObject", u"Event", u"Mutant", u"Callback", u"Semaphore",
    u"Timer", u"IRTimer", u"Profile", u"KeyedEvent", u"WindowStation", u"Desktop", u"Composition", u"RawInputManager",
    u"CoreMessaging", u"ActivationObject", u"TpWorkerFactory", u"Adapter", u"Controller", u"Device", u"Driver",
    u"IoCompletion", u"WaitCompletionPacket", u"File", u"IoRing", u"TmTm", u"TmTx", u"TmRm", u"TmEn", u"Section",
    u"Session", u"Key", u"RegistryTransaction", u"DmaAdapter", u"ALPC Port", u"EnergyTracker", u"PowerRequest",
    u"WmiGuid", u"EtwRegistration", u"EtwSessionDemuxEntry", u"EtwConsumer", u"CoverageSampler", u"PcwObject",
    u"FilterConnectionPort", u"FilterCommunicationPort", u"NdisCmState", u"DxgkSharedResource",
    u"DxgkSharedKeyedMutexObject", u"DxgkSharedSyncObject", u"DxgkSharedSwapChainObject", u"DxgkDisplayManagerObject",
    u"DxgkCurrentDxgProcessObject", u"DxgkSharedProtectedSessionObject", u"DxgkSharedBundleObject",
    u"DxgkCompositionObject", u"VRegConfigurationContext",
};

static const char *const known_dlls[] = {
    "advapi32.dll", "bcrypt.dll", "clbcatq.dll", "combase.dll", "comdlg32.dll",
    "crypt32.dll", "difxapi.dll", "gdi32.dll", "gdiplus.dll", "imagehlp.dll",
    "imm32.dll", "kernel32.dll", "kernelbase.dll", "lpk.dll", "msasn1.dll",
    "msctf.dll", "msvcrt.dll", "normaliz.dll", "nsi.dll", "ntdll.dll",
    "ole32.dll", "oleaut32.dll", "psapi.dll", "rpcrt4.dll", "sechost.dll",
    "setupapi.dll", "shell32.dll", "shlwapi.dll", "ucrtbase.dll", "user32.dll",
    "usp10.dll", "win32u.dll", "wldap32.dll", "ws2_32.dll",
};

struct OA { ULONG Length; HANDLE RootDirectory; UNICODE_STRING *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; };
struct SA { DWORD nLength; void *lpSecurityDescriptor; BOOL bInheritHandle; };
struct OBJECT_DIRECTORY_INFORMATION_ { UNICODE_STRING ObjectName; UNICODE_STRING ObjectTypeName; };
static_assert(sizeof(UNICODE_STRING) == (TT_64 ? 16 : 8), "UNICODE_STRING size");
static_assert(sizeof(OBJECT_DIRECTORY_INFORMATION_) == (TT_64 ? 32 : 16), "OBJECT_DIRECTORY_INFORMATION size");
static_assert(offsetof(OBJECT_DIRECTORY_INFORMATION_, ObjectName) == 0, "OBJECT_DIRECTORY_INFORMATION.ObjectName");
static_assert(offsetof(OBJECT_DIRECTORY_INFORMATION_, ObjectTypeName) == (TT_64 ? 16 : 8), "OBJECT_DIRECTORY_INFORMATION.ObjectTypeName");

template <class F> F api(const char *dll, const char *name) { return (F)tt_builtin_lookup(dll, name); }
#define API(var, dll, name, ...) typedef __VA_ARGS__; static void *var##_slot_; name##_t var = (name##_t)tt_cached_builtin(&var##_slot_, dll, #name)
static WINAPI __attribute__((noinline, cold)) void *ms_builtin_lookup_slot(void **slot, const char *dll, const char *func)
{
    return tt_builtin_lookup_slot(slot, dll, func);
}
static inline void *ms_cached_builtin(void **slot, const char *dll, const char *func)
{
    void *f = __atomic_load_n(slot, __ATOMIC_RELAXED);
    return __builtin_expect(f != nullptr, 1) ? f : ms_builtin_lookup_slot(slot, dll, func);
}
#define API_MS(var, dll, name, ...) typedef __VA_ARGS__; static void *var##_slot_; name##_t var = (name##_t)ms_cached_builtin(&var##_slot_, dll, #name)

bool ieq_prefix(const WCHAR *s, size_t n, const char *p, size_t *used)
{
    size_t i = 0;
    for (; p[i]; i++) {
        if (i >= n) return false;
        WCHAR c = s[i]; if (c >= 'A' && c <= 'Z') c = (WCHAR)(c + 32);
        char d = p[i]; if (d >= 'A' && d <= 'Z') d = (char)(d + 32);
        if (c != (WCHAR)(unsigned char)d) return false;
    }
    *used = i;
    return true;
}
/* s starts with p (ASCII); any case only with ci (OBJ_CASE_INSENSITIVE) */
static bool eq_prefix(const WCHAR *s, size_t n, const char *p, size_t *used, bool ci)
{
    if (ci) return ieq_prefix(s, n, p, used);
    size_t i = 0;
    for (; p[i]; i++) if (i >= n || s[i] != (WCHAR)(unsigned char)p[i]) return false;
    *used = i;
    return true;
}
/* "\BaseNamedObjects" (*dir -1, the global directory) or "\Sessions\<n>\BaseNamedObjects" (*dir n): its length, else
 * 0. Path components are case-sensitive unless OBJ_CASE_INSENSITIVE (Wine ntdll/tests/om.c: "\BASENamedObjects\x"
 * without it is STATUS_OBJECT_PATH_NOT_FOUND). */
size_t bno_prefix(const WCHAR *s, size_t n, bool ci, int *dir)
{
    size_t u;
    if (eq_prefix(s, n, "\\BaseNamedObjects", &u, ci)) {
        /* \BaseNamedObjects\Session\<n> -> \Sessions\<n>\BaseNamedObjects (via \Sessions\BNOLINKS) */
        size_t su;
        if (eq_prefix(s + u, n - u, "\\Session\\", &su, ci)) {
            size_t i = u + su; int v = 0;
            while (i < n && s[i] >= '0' && s[i] <= '9' && i - (u + su) < 6) v = v * 10 + (s[i++] - '0');
            if (i > u + su && !(s[u + su] == '0' && i - (u + su) > 1) && (i == n || s[i] == '\\')) {
                *dir = v;
                return i;
            }
        }
        *dir = -1;
        return u;
    }
    if (!eq_prefix(s, n, "\\Sessions\\", &u, ci)) return 0;
    size_t i = u; int v = 0;
    while (i < n && s[i] >= '0' && s[i] <= '9' && i - u < 6) v = v * 10 + (s[i++] - '0');
    if (i == u || (s[u] == '0' && i - u > 1)) return 0;   /* "01" is no session (kernel32: "Session\01\" either) */
    size_t w;
    if (!eq_prefix(s + i, n - i, "\\BaseNamedObjects", &w, ci)) return 0;
    *dir = v;
    return i + w;
}
/* the sessions whose directories exist: 0 and this one (1) */
static bool session_exists(int dir) { return dir <= 1; }
/* The kernel32 name (UTF-16, may be empty: unnamed) of an object's OBJECT_ATTRIBUTES. The directory becomes the
 * kernel32 prefix that names it whatever the caller's session: \BaseNamedObjects\x is "Global\x",
 * \Sessions\<n>\BaseNamedObjects\x "Session\<n>\x" (kernel32 makes "Session\1\x" the plain "x", shobj.cpp
 * tt_pns_translate). Inside either directory "Global\" links to \BaseNamedObjects and "Local\" to the directory
 * itself. Bug (review 265 H1): every directory was the session's one, so NtOpenMutant("\BaseNamedObjects\x") opened
 * the session's "x" where Windows fails with STATUS_OBJECT_NAME_NOT_FOUND. */
static inline bool oa_probe_read(const void *p, size_t n, NTSTATUS *pst, bool allow_host)
{
    if (!allow_host || TT_64) return tt_probe_read_range(p, n, pst);
    if (!n) return true;
    uintptr_t a = (uintptr_t)p;
    uintptr_t last = a + n - 1;
    if (!a || last < a) { *pst = ST_ACCESS_VIOLATION; return false; }
    if (a <= tt_probe_user_max()) return tt_probe_read_range(p, n, pst);
    if (tt_mem_readable(p, n)) return true;
    *pst = ST_ACCESS_VIOLATION;
    return false;
}
static NTSTATUS object_name_parsed(const OA &oa_copy, std::u16string &out, bool need_name, int *parent, bool allow_host)
{
    NTSTATUS pst = 0;
    if (!oa_copy.ObjectName) {
        if (oa_copy.RootDirectory) return ST_OBJECT_NAME_INVALID;
        return need_name ? ST_OBJECT_PATH_SYNTAX_BAD : ST_SUCCESS;
    }
    if (!oa_probe_read(oa_copy.ObjectName, sizeof(UNICODE_STRING), &pst, allow_host)) return pst;
    UNICODE_STRING us;
    if (!tt_peek_copy(&us, oa_copy.ObjectName, sizeof us)) return ST_ACCESS_VIOLATION;
    if (us.Length && ((uintptr_t)us.Buffer & 1)) return (NTSTATUS)0x80000002; /* STATUS_DATATYPE_MISALIGNMENT */
    if ((us.Length & 1) || us.Length >= 0xFFFE) return ST_OBJECT_NAME_INVALID;
    if (!us.Length) {
        if (!need_name) return ST_SUCCESS;
        if (!oa_copy.RootDirectory) return ST_OBJECT_PATH_SYNTAX_BAD;
    }
    std::u16string raw;
    if (us.Length) {
        if (!oa_probe_read(us.Buffer, us.Length, &pst, allow_host)) return pst;
        if (!tt::try_str_reset_resize(raw, us.Length / 2)) return ST_NO_MEMORY;
        if (!raw.empty() && !tt_peek_copy(raw.data(), us.Buffer, raw.size() * 2)) return ST_ACCESS_VIOLATION;
    }
    const WCHAR *s = (const WCHAR *)raw.data();
    size_t n = raw.size();
    bool ci = (oa_copy.Attributes & OBJ_CASE_INSENSITIVE) != 0;
    std::u16string ns;   /* RootDirectory a private namespace (CreatePrivateNamespace): its objects' prefix */
    std::u16string sub;  /* directories a program made below it */
    int dir = 1, at = -100;
    if (oa_copy.RootDirectory) {
        if (obj_pseudo_handle(oa_copy.RootDirectory)) return ST_OBJECT_TYPE_MISMATCH;
        tt::Ref r = tt::handle(oa_copy.RootDirectory, 0);
        if (!r) return ST_INVALID_HANDLE;
        if (char *pfx = tt_pns_prefix(r.get())) {
            if (!n) { free(pfx); return ST_OBJECT_TYPE_MISMATCH; }
            if (s[0] == '\\') { free(pfx); return ST_OBJECT_PATH_SYNTAX_BAD; }
            for (char *c = pfx; *c; c++) ns += (char16_t)*c;
            ns += u'\\';
            free(pfx);
        } else if (r->type != TT_OBJ_CUSTOM || r->u.custom.kind != DIR_KIND) return ST_OBJECT_TYPE_MISMATCH;
        else {
            if (!n) return ST_OBJECT_TYPE_MISMATCH;
            if (s[0] == '\\') return ST_OBJECT_PATH_SYNTAX_BAD;
            dir = dir_of(r.get());
            at = dir;
            if (dir >= 100 && !dyn_dir_path(dir, &dir, &sub, true)) return ST_OBJECT_PATH_NOT_FOUND;
            if (dir != DIR_BNO_GLOBAL && dir != DIR_BNO_SESS0 && dir != DIR_BNO_SESS1) {
                std::u16string full;
                if (!dir_id_path(at, full)) return ST_OBJECT_PATH_NOT_FOUND;
                raw = (full == u"\\" ? full : full + u'\\') + raw;
                s = (const WCHAR *)raw.data();
                n = raw.size();
                sub.clear();
                at = -100;
                size_t p = bno_prefix(s, n, ci, &dir);
                if (!p || !session_exists(dir)) return ST_OBJECT_PATH_NOT_FOUND;
                if (p == n) return ST_OBJECT_TYPE_MISMATCH;
                if (s[p] != '\\') return ST_OBJECT_PATH_NOT_FOUND;
                s += p + 1; n -= p + 1;
            }
        }
    } else {
        if (!n || s[0] != '\\') return ST_OBJECT_PATH_SYNTAX_BAD;
        if (n > 1 && s[1] == '\\') return ST_OBJECT_NAME_INVALID;   /* (recorded, sweep272) */
        size_t p = bno_prefix(s, n, ci, &dir);
        if (!p) {
            bool is_dir = false, trailing_dir = false;
            if (::tt_nt_resolve_symlinks(raw, ci, &is_dir, &trailing_dir)) {
                if (trailing_dir) return ST_OBJECT_NAME_INVALID;
                if (is_dir) return ST_OBJECT_TYPE_MISMATCH;
                s = (const WCHAR *)raw.data();
                n = raw.size();
                p = bno_prefix(s, n, ci, &dir);
            }
        }
        if (!p || !session_exists(dir)) return ST_OBJECT_PATH_NOT_FOUND;
        if (p == n) return ST_OBJECT_TYPE_MISMATCH;   /* the directory itself */
        if (s[p] != '\\') return ST_OBJECT_PATH_NOT_FOUND;
        s += p + 1; n -= p + 1;
    }
    if (!n) return ST_OBJECT_NAME_INVALID;
    /* Global\ and Local\ are the directory's own links; other '\' would be subdirectories */
    size_t u;
    if (!sub.empty()) { }
    else if (ns.empty() && eq_prefix(s, n, "Global\\", &u, ci)) { dir = -1; s += u; n -= u; }
    else if (ns.empty() && eq_prefix(s, n, "Local\\", &u, ci)) { s += u; n -= u; }
    if (at < 100) at = dir;
    for (size_t i = 0; i < n; i++) {   /* a directory made below it (NtCreateDirectoryObject) */
        if (s[i] != '\\') continue;
        if (!ns.empty() || !dyn_dir_child(&at, std::u16string((const char16_t *)s, i), ci, &sub)) return ST_OBJECT_PATH_NOT_FOUND;
        s += i + 1; n -= i + 1; i = (size_t)-1;
    }
    if (!n) return ST_OBJECT_NAME_INVALID;
    /* Check if the final component collides with an existing Directory or SymbolicLink in the same parent dir. */
    if (ns.empty()) {
        int parent_id = at >= 100 ? at : (dir < 0 ? -1 : (dir == 0 ? -2 : -3));
        std::u16string leaf((const char16_t *)s, n);
        if (dyn_ns_name_collides(parent_id, leaf, ci)) return ST_OBJECT_TYPE_MISMATCH;
    }
    if (!ns.empty()) out = ns;
    else if (dir < 0) out = u"Global\\";
    else { out = u"Session\\"; for (char c : std::to_string(dir)) out += (char16_t)c; out += u'\\'; }
    size_t from = out.size();
    /* A NUL is a character like any other in an NT object name: "name" and "name\0" (a Length that counts the
     * terminator) are two objects, "wine\0test" is a valid name. The namespace below keeps C strings, so a NUL
     * travels as U+FFFF U+0001 and a real U+FFFF as U+FFFF U+FFFF (NtQueryObject turns both back). Bug: the name
     * ended at the first NUL; then: NUL was a bare U+FFFF, one object with a real U+FFFF in that place.
     * (kernel32's Create*W pass a U+FFFF through unescaped: such a name is not the Nt call's object of that name.) */
    size_t extra = 0;
    for (char16_t c : sub)
        if (!c || c == (char16_t)0xFFFF) extra++;
    for (size_t i = 0; i < n; i++)
        if (!s[i] || s[i] == 0xFFFF) extra++;
    size_t need = 0;
    if (__builtin_add_overflow(from, sub.size(), &need) ||
        __builtin_add_overflow(need, n, &need) ||
        __builtin_add_overflow(need, extra, &need) ||
        !tt::try_str_reserve(out, need))
        return ST_NO_MEMORY;
    if (!extra) {
        out += sub;
        out.append((const char16_t *)s, n);
    } else {
        auto append_esc = [&](const char16_t *p, size_t len) {
            for (size_t i = 0; i < len; i++) {
                char16_t c = p[i];
                if (!c) { out.push_back((char16_t)0xFFFF); out.push_back((char16_t)1); }
                else if (c == (char16_t)0xFFFF) { out.push_back((char16_t)0xFFFF); out.push_back((char16_t)0xFFFF); }
                else out.push_back(c);
            }
        };
        append_esc(sub.data(), sub.size());
        append_esc((const char16_t *)s, n);
    }
    if (ci) ci_resolve_named(out, from);
    if (parent) *parent = at;
    return ST_SUCCESS;
}
NTSTATUS object_name(const OA *oa, std::u16string &out, bool need_name, OA *oa_out = nullptr, int *parent = nullptr, bool allow_host = false)
{
    out.clear();
    if (oa_out) memset(oa_out, 0, sizeof *oa_out);
    if (!oa) return need_name ? ST_INVALID_PARAMETER : ST_SUCCESS;
    NTSTATUS pst = 0;
    if (!oa_probe_read(oa, sizeof(OA), &pst, allow_host)) return pst;
    OA oa_copy;
    if (!tt_peek_copy(&oa_copy, oa, sizeof oa_copy)) return ST_ACCESS_VIOLATION;
    if (oa_out) *oa_out = oa_copy;
    /* Bug: any Length was taken (0 too) where Windows fails every create and open, named or not */
    if (!tt_oa_header_ok(oa_copy.Length, oa_copy.Attributes)) return ST_INVALID_PARAMETER;
    return object_name_parsed(oa_copy, out, need_name, parent, allow_host);
}
struct NoOpenIfGuard {
    bool prev;
    explicit NoOpenIfGuard(const OA *oa) : prev(tt_nt_create_no_openif) { tt_nt_create_no_openif = !(oa && (oa->Attributes & OBJ_OPENIF)); }
    ~NoOpenIfGuard() { tt_nt_create_no_openif = prev; }
};
/* a kernel32 Create* result: name exists -> OBJECT_NAME_EXISTS with OBJ_OPENIF, else a collision */
NTSTATUS created(HANDLE h, const OA *oa, HANDLE *out, ACCESS_MASK access = 1)
{
    if (!h) {
        switch (tt_get_last_error()) {
        case ERROR_ALREADY_EXISTS: return ST_OBJECT_NAME_COLLISION;
        case ERROR_INVALID_HANDLE: return ST_OBJECT_TYPE_MISMATCH;   /* the name belongs to another type */
        case ERROR_INVALID_PARAMETER: return ST_INVALID_PARAMETER;
        case ERROR_ACCESS_DENIED: return ST_ACCESS_DENIED;
        case ERROR_PATH_NOT_FOUND: return ST_OBJECT_PATH_NOT_FOUND;
        case 1450 /* ERROR_NO_SYSTEM_RESOURCES */: return (NTSTATUS)0xC000009A;
        default: return tt_sa_status(tt_get_last_error(), ST_NO_MEMORY);
        }
    }
    if (tt_get_last_error() == ERROR_ALREADY_EXISTS) {
        tt::Ref r = tt::handle(h, 0);
        if (!(oa && (oa->Attributes & OBJ_OPENIF))) { if (r) tt_handle_close_if(h, r.get()); return ST_OBJECT_NAME_COLLISION; }
        if (!access) { if (r) tt_handle_close_if(h, r.get()); return ST_ACCESS_DENIED; }
        if (!tt_poke_copy(out, &h, sizeof h)) { if (r) tt_handle_close_if(h, r.get()); return ST_ACCESS_VIOLATION; }
        return ST_OBJECT_NAME_EXISTS;
    }
    tt::Ref r = tt::handle(h, 0);
    if (!tt_poke_copy(out, &h, sizeof h)) {
        if (r) tt_handle_close_if(h, r.get());
        return ST_ACCESS_VIOLATION;
    }
    if (oa && (oa->Attributes & 0x10 /* OBJ_PERMANENT */) && r)
        tt_object_set_permanent(r.get(), true);
    return ST_SUCCESS;
}
NTSTATUS opened(HANDLE h, HANDLE *out, ACCESS_MASK access = 1)
{
    if (h) {
        tt::Ref r = tt::handle(h, 0);
        if (!access) { if (r) tt_handle_close_if(h, r.get()); return ST_ACCESS_DENIED; }
        if (!tt_poke_copy(out, &h, sizeof h)) { if (r) tt_handle_close_if(h, r.get()); return ST_ACCESS_VIOLATION; }
        return ST_SUCCESS;
    }
    switch (tt_get_last_error()) {
    case ERROR_INVALID_HANDLE: return ST_OBJECT_TYPE_MISMATCH;
    case ERROR_FILE_NOT_FOUND: return ST_OBJECT_NAME_NOT_FOUND;
    case ERROR_PATH_NOT_FOUND: return ST_OBJECT_PATH_NOT_FOUND;
    case ERROR_ACCESS_DENIED: return ST_ACCESS_DENIED;
    case 1314 /* ERROR_PRIVILEGE_NOT_HELD */: return (NTSTATUS)0xC0000061;
    default: return ST_INVALID_PARAMETER;
    }
}
/* Zero-syscall read-probe of a guest SECURITY_DESCRIPTOR (both self-relative and absolute, including
 * nested Owner/Group SIDs and Sacl/Dacl ACLs) so NtCreate* never faults inside tt_sa_check/view_sd.
 * Malformed revision/offsets return true here so tt_sa_check returns STATUS_INVALID_SECURITY_DESCR. */
static bool obj_probe_sid(const void *p, NTSTATUS *pst)
{
    if (!tt_probe_read_range(p, 8, pst)) return false;
    BYTE hdr[8];
    if (!tt_peek_copy(hdr, p, sizeof hdr)) { *pst = ST_ACCESS_VIOLATION; return false; }
    if (hdr[0] != 1 || hdr[1] > 15) return true;   /* invalid SID: let tt_sa_check report it */
    size_t len = 8u + 4u * hdr[1];
    return tt_probe_read_range(p, len, pst);
}
static bool obj_probe_acl(const void *p, NTSTATUS *pst)
{
    if (!tt_probe_read_range(p, 8, pst)) return false;
    WORD sz = 0;
    if (!tt_peek_copy(&sz, (const BYTE *)p + 2, 2)) { *pst = ST_ACCESS_VIOLATION; return false; }
    if (sz < 8) return true;
    return tt_probe_read_range(p, sz, pst);
}
static bool obj_probe_sd(const void *sd, NTSTATUS *pst)
{
    if (!sd) return true;
    if (!tt_probe_read_range(sd, 4, pst)) return false;
    BYTE hdr4[4];
    if (!tt_peek_copy(hdr4, sd, 4)) { *pst = ST_ACCESS_VIOLATION; return false; }
    BYTE rev = hdr4[0];
    WORD ctrl = tt_rd16_le(hdr4 + 2);
    if (ctrl & 0x8000) {   /* SE_SELF_RELATIVE */
        if (!tt_probe_read_range(sd, 20, pst)) return false;
        if (rev != 1) return true;
        BYTE rel[20];
        if (!tt_peek_copy(rel, sd, sizeof rel)) { *pst = ST_ACCESS_VIOLATION; return false; }
        const BYTE *base = (const BYTE *)sd;
        for (int i = 0; i < 4; i++) {
            if ((i == 2 && !(ctrl & 0x10)) || (i == 3 && !(ctrl & 0x4))) continue;
            DWORD off = tt_rd32_le(rel + 4 + 4 * i);
            if (!off || off < 20) continue;
            if (off & 3) { *pst = (NTSTATUS)0x80000002 /* STATUS_DATATYPE_MISALIGNMENT */; return false; }
            uintptr_t target = (uintptr_t)base + off;
            if (target < (uintptr_t)base) { *pst = ST_ACCESS_VIOLATION; return false; }
            bool ok = i < 2 ? obj_probe_sid((const void *)target, pst) : obj_probe_acl((const void *)target, pst);
            if (!ok) return false;
        }
        return true;
    }
    const size_t abs_sz = TT_64 ? 40 : 20;
    if (!tt_probe_read_range(sd, abs_sz, pst)) return false;
    if (rev != 1) return true;
    BYTE ab[40];
    if (!tt_peek_copy(ab, sd, abs_sz)) { *pst = ST_ACCESS_VIOLATION; return false; }
    const size_t pbase = TT_64 ? 8 : 4;
    for (int i = 0; i < 4; i++) {
        if ((i == 2 && !(ctrl & 0x10)) || (i == 3 && !(ctrl & 0x4))) continue;
        void *ptr = nullptr;
        memcpy(&ptr, ab + pbase + i * sizeof(void *), sizeof(void *));
        if (!ptr) continue;
        bool ok = i < 2 ? obj_probe_sid(ptr, pst) : obj_probe_acl(ptr, pst);
        if (!ok) return false;
    }
    return true;
}
SA sa_of(const OA *oa) { SA sa = { sizeof(SA), oa ? oa->SecurityDescriptor : NULL, oa && (oa->Attributes & OBJ_INHERIT) }; return sa; }
const WCHAR *wname(const std::u16string &n) { return n.empty() ? NULL : (const WCHAR *)n.c_str(); }
/* a reference of the given type: INVALID_HANDLE / OBJECT_TYPE_MISMATCH otherwise */
NTSTATUS typed(HANDLE h, int type, tt::Ref &r)
{
    if (h == (HANDLE)(LONG_PTR)-1 || h == (HANDLE)(LONG_PTR)-4 ||
        h == (HANDLE)(LONG_PTR)-5 || h == (HANDLE)(LONG_PTR)-6 ||
        (h == (HANDLE)(LONG_PTR)-2 && type != TT_OBJ_THREAD))
        return ST_OBJECT_TYPE_MISMATCH;
    r = tt::handle(h, 0);
    if (!r) return ST_INVALID_HANDLE;
    return r->type == type ? ST_SUCCESS : ST_OBJECT_TYPE_MISMATCH;
}
int64_t mono_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (int64_t)t.tv_sec * 1000000000 + t.tv_nsec; }
/* NT timeout (negative relative 100 ns, non-negative absolute FILETIME) -> relative 100 ns (clock sampled once) */
static uint64_t nt_timeout_rel_100ns(LONGLONG v)
{
    return v > 0 ? tt_kuser_until_100ns((uint64_t)v) : 0 - (uint64_t)v;   /* unsigned: INT64_MIN */
}
/* ... -> dual-anchored deadline (CLOCK_MONOTONIC + QPC/GetTickCount64) so negative-ppm TSC slew
 * cannot let NtWaitForKeyedEvent / NtWaitForAlertByThreadId time out while GetTickCount64() - t0 < ms. */
extern "C" WINAPI uint64_t tt_qpc_fast_100ns(void);
struct obj_deadline {
    int64_t mono_ns;    /* < 0: infinite */
    uint64_t qpc_target;
    bool has_qpc;
    int64_t ft;         /* an absolute timeout, or 0 */
};
/* the clocks are there, and an absolute timeout is over: when the program reads that system time (as tt_kuser_reach) */
static bool obj_deadline_reached(obj_deadline &dl)
{
    uint64_t left = dl.ft ? tt_kuser_until_100ns((uint64_t)dl.ft) : 0;
    if (!left || left > 100000) return true;
    dl.mono_ns = mono_ns() + (int64_t)left * 100;
    return false;
}
obj_deadline obj_deadline_make(int64_t v)
{
    uint64_t d = nt_timeout_rel_100ns(v);
    if (!d) return { mono_ns(), 0, false, 0 };
    /* beyond what the clock holds (the deadline's seconds must fit a 32-bit time_t on i386, and d * 100
     * overflowed before that): no deadline */
    uint32_t rem;
    uint64_t sec = tt_div64_32(d, 10000000u, &rem);   /* no libgcc division on i386 (H9A-5) */
    if (sec >= 0x40000000) return { -1, 0, false, 0 };
    uint64_t q0 = tt_qpc_fast_100ns();
    uint64_t qt = q0 + d;
    int64_t add_ns = (int64_t)sec * 1000000000LL + (int64_t)rem * 100LL;
    return { mono_ns() + add_ns, qt, qt >= q0, v > 0 ? v : 0 };
}
bool obj_deadline_expired(obj_deadline &dl, bool mono_expired)
{
    if (dl.mono_ns < 0) return false;
    if (!mono_expired && mono_ns() < dl.mono_ns) return false;
    if (!dl.has_qpc) return obj_deadline_reached(dl);
    uint64_t qnow = tt_qpc_fast_100ns();
    if (qnow < dl.qpc_target && dl.qpc_target - qnow <= 200u) {
        for (int i = 0; i < 100000; i++) {
            __builtin_ia32_pause();
            qnow = tt_qpc_fast_100ns();
            if (qnow >= dl.qpc_target) break;
        }
    }
    if (qnow >= dl.qpc_target) return obj_deadline_reached(dl);
    uint32_t rem;
    uint64_t sec = tt_div64_32(dl.qpc_target - qnow, 10000000u, &rem);   /* no libgcc division on i386 (H9A-5) */
    int64_t add_ns = sec >= 0x40000000ull ? (int64_t)0x3FFFFFFFull * 1000000000LL : (int64_t)sec * 1000000000LL + (int64_t)rem * 100LL;
    dl.mono_ns = mono_ns() + add_ns;
    return false;
}
/* futex wait on *word while it equals val, up to an absolute monotonic+QPC deadline; false: timed out */
bool futex_wait_until(uint32_t *word, uint32_t val, obj_deadline &dl)
{
    if (dl.mono_ns < 0) { tt_wait_syscall(SYS_futex, word, FUTEX_WAIT_PRIVATE, val, NULL, NULL, 0); return true; }
    if (obj_deadline_expired(dl, false)) return false;
    uint32_t ns;
    struct timespec abs = { (time_t)tt_div64_32((uint64_t)dl.mono_ns, 1000000000u, &ns), (long)ns };   /* mono_ns >= 0 here */
    long r = tt_wait_syscall(SYS_futex, word, FUTEX_WAIT_BITSET_PRIVATE, val, &abs, NULL, FUTEX_BITSET_MATCH_ANY);
    if (r < 0 && errno == ETIMEDOUT) return !obj_deadline_expired(dl, true);
    return true;
}
void futex_wake(uint32_t *word) { tt_wake_syscall(SYS_futex, word, FUTEX_WAKE_PRIVATE, INT32_MAX, NULL, NULL, 0); }
/* Nt calls leave the thread's last error alone; the kernel32 calls underneath set it */
using tt::KeepLastError;

} // namespace

/* for the other Nt object files (ntdll_vm.cpp, spawn.cpp): the kernel32 name of an OBJECT_ATTRIBUTES (may be pre-probed host copy) */
NTSTATUS tt_nt_object_name(const void *oa, std::u16string &out, bool need_name) { return object_name((const OA *)oa, out, need_name, nullptr, nullptr, true); }

/* Resolve an OBJECT_ATTRIBUTES targeting \KnownDlls or \KnownDlls32 (directly or via RootDirectory).
 * Returns true if handled (with *status_out set; on ST_SUCCESS, dll_out holds the canonical lowercase DLL
 * filename, wow64_out is true for \KnownDlls32, and inherit_out reflects OBJ_INHERIT).
 * Returns false for any other namespace path so callers fall through to normal object_name() handling. */
bool tt_nt_known_dll_resolve(const void *oa_p, std::string &dll_out, bool &wow64_out, bool &inherit_out, NTSTATUS *status_out)
{
    dll_out.clear();
    wow64_out = false;
    inherit_out = false;
    if (!oa_p) return false;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(oa_p, sizeof(OA), &pst)) { *status_out = pst; return true; }
    OA oa;
    if (!tt_peek_copy(&oa, oa_p, sizeof oa)) { *status_out = ST_ACCESS_VIOLATION; return true; }
    if (!tt_oa_header_ok(oa.Length, oa.Attributes)) { *status_out = ST_INVALID_PARAMETER; return true; }
    bool ci = (oa.Attributes & OBJ_CASE_INSENSITIVE) != 0;
    inherit_out = (oa.Attributes & OBJ_INHERIT) != 0;

    auto read_name = [&](std::u16string &raw, bool &has_name) -> NTSTATUS {
        has_name = false;
        raw.clear();
        if (!oa.ObjectName) return ST_SUCCESS;
        NTSTATUS npst = 0;
        if (!tt_probe_read_range(oa.ObjectName, sizeof(UNICODE_STRING), &npst)) return npst;
        UNICODE_STRING us;
        if (!tt_peek_copy(&us, oa.ObjectName, sizeof us)) return ST_ACCESS_VIOLATION;
        if ((us.Length & 1) || us.Length > us.MaximumLength) return ST_OBJECT_NAME_INVALID;
        has_name = true;
        if (us.Length) {
            if (!tt_probe_read_range(us.Buffer, us.Length, &npst)) return npst;
            if (!tt::try_str_reset_resize(raw, us.Length / 2)) return ST_NO_MEMORY;
            if (!tt_peek_copy(raw.data(), us.Buffer, us.Length)) return ST_ACCESS_VIOLATION;
        }
        return ST_SUCCESS;
    };

    auto match_leaf = [&](const std::u16string &leaf, bool is32) -> NTSTATUS {
        if (leaf.empty() || leaf[0] == u'\\') return ST_OBJECT_NAME_INVALID;
        if (leaf.find(u'\\') != std::u16string::npos) return ST_OBJECT_PATH_NOT_FOUND;
        size_t u = 0;
        if (eq_prefix((const WCHAR *)leaf.data(), leaf.size(), "KnownDllPath", &u, ci) && u == leaf.size())
            return ST_OBJECT_TYPE_MISMATCH;
        for (const char *d : known_dlls) {
            if (eq_prefix((const WCHAR *)leaf.data(), leaf.size(), d, &u, ci) && u == leaf.size()) {
                dll_out = d;
                wow64_out = is32;
                return ST_SUCCESS;
            }
        }
        return ST_OBJECT_NAME_NOT_FOUND;
    };

    std::u16string raw; bool has = false;
    NTSTATUS name_st = read_name(raw, has);
    if (name_st == ST_ACCESS_VIOLATION || name_st == (NTSTATUS)0x80000001) { *status_out = name_st; return true; }

    if (oa.RootDirectory) {
        tt::Ref r = tt::handle(oa.RootDirectory, 0);
        if (!r || r->type != TT_OBJ_CUSTOM || r->u.custom.kind != DIR_KIND) return false;
        int d = dir_of(r.get());
        if (d == DIR_KNOWNDLLS || d == DIR_KNOWNDLLS32) {
            if (name_st) { *status_out = name_st; return true; }
            if (!has) { *status_out = ST_OBJECT_NAME_INVALID; return true; }
            if (raw.empty()) { *status_out = ST_OBJECT_TYPE_MISMATCH; return true; }
            if (raw[0] == u'\\') { *status_out = ST_OBJECT_PATH_SYNTAX_BAD; return true; }
            *status_out = match_leaf(raw, d == DIR_KNOWNDLLS32);
            return true;
        }
        if (d == DIR_ROOT) {
            if (name_st || !has || raw.empty()) return false;
            size_t u = 0;
            bool is32 = false;
            if (eq_prefix((const WCHAR *)raw.data(), raw.size(), "KnownDlls32", &u, ci) && (u == raw.size() || raw[u] == u'\\'))
                is32 = true;
            else if (!(eq_prefix((const WCHAR *)raw.data(), raw.size(), "KnownDlls", &u, ci) && (u == raw.size() || raw[u] == u'\\')))
                return false;
            if (u == raw.size()) { *status_out = ST_OBJECT_TYPE_MISMATCH; return true; }
            *status_out = match_leaf(raw.substr(u + 1), is32);
            return true;
        }
        return false;
    }

    if (name_st || !has || raw.empty() || raw[0] != u'\\') return false;
    size_t u = 0;
    bool is32 = false;
    if (eq_prefix((const WCHAR *)raw.data(), raw.size(), "\\KnownDlls32", &u, ci) && (u == raw.size() || raw[u] == u'\\'))
        is32 = true;
    else if (!(eq_prefix((const WCHAR *)raw.data(), raw.size(), "\\KnownDlls", &u, ci) && (u == raw.size() || raw[u] == u'\\')))
        return false;
    if (u == raw.size()) { *status_out = ST_OBJECT_TYPE_MISMATCH; return true; }
    *status_out = match_leaf(raw.substr(u + 1), is32);
    return true;
}

/* ================================================================== directories & symbolic links */

static void dir_destroy(void *p);
struct symlink_obj {
    std::u16string target;
    int dyn_id = -1;
    int static_parent = -99;
    std::u16string static_name;
    tt_object *owner = nullptr;
    ULONG global_info = 0;
    ACCESS_MASK access_mask = 0;
};
static void symlink_destroy(void *p);

static ACCESS_MASK map_dir_access(ACCESS_MASK a)
{
    ACCESS_MASK g = a & 0x000F000Fu;
    if (a & 0x80000000u) g |= 0x20003u;   /* GENERIC_READ -> STANDARD_RIGHTS_READ | QUERY | TRAVERSE */
    if (a & 0x40000000u) g |= 0x2000Cu;   /* GENERIC_WRITE -> STANDARD_RIGHTS_WRITE | CREATE_* */
    if (a & 0x20000000u) g |= 0x20003u;   /* GENERIC_EXECUTE */
    if (a & 0x10000000u) g |= 0xF000Fu;   /* GENERIC_ALL */
    if (a & 0x02000000u) g |= 0xF000Fu;   /* MAXIMUM_ALLOWED */
    return g ? g : 0x00800000u /* TT_ACCESS_NONE */;
}
static ACCESS_MASK map_symlink_access(ACCESS_MASK a)
{
    ACCESS_MASK g = a & 0x000F0003u;
    if (a & 0x80000000u) g |= 0x20001u;   /* GENERIC_READ -> STANDARD_RIGHTS_READ | SYMBOLIC_LINK_QUERY */
    if (a & 0x40000000u) g |= 0x20002u;   /* GENERIC_WRITE -> STANDARD_RIGHTS_WRITE | SYMBOLIC_LINK_SET */
    if (a & 0x20000000u) g |= 0x20001u;   /* GENERIC_EXECUTE */
    if (a & 0x10000000u) g |= 0xF0003u;   /* GENERIC_ALL */
    if (a & 0x02000000u) g |= 0xF0003u;   /* MAXIMUM_ALLOWED */
    return g ? g : 0x00800000u /* TT_ACCESS_NONE */;
}
DWORD tt_dir_rights(DWORD access) { return map_dir_access(access); }         /* DuplicateHandle (sync.cpp) */
DWORD tt_symlink_rights(DWORD access) { return map_symlink_access(access); } /* DuplicateHandle (sync.cpp) */

static std::u16string u16_ascii(const std::string &s)
{
    std::u16string r; r.reserve(s.size());
    for (unsigned char c : s) r.push_back((char16_t)c);
    return r;
}
static std::u16string u16_utf8_unescape(const std::string &s, size_t skip)
{
    /* reverse object_name's U+FFFF escaping (U+FFFF U+0001 -> NUL, U+FFFF U+FFFF -> U+FFFF) */
    WCHAR *w = tt_u2w(s.c_str() + skip, -1);
    std::u16string out;
    if (!w) return out;
    for (size_t i = 0; w[i]; i++) {
        if (w[i] == 0xFFFF && w[i + 1] && (w[i + 1] == 1 || w[i + 1] == 0xFFFF))
            out.push_back(w[++i] == 1 ? (char16_t)0 : (char16_t)0xFFFF);
        else out.push_back((char16_t)w[i]);
    }
    free(w);
    return out;
}
static bool u16_eq(std::u16string_view a, std::u16string_view b, bool ci)
{
    if (a.size() != b.size()) return false;
    if (!ci) return memcmp(a.data(), b.data(), a.size() * 2) == 0;
    for (size_t i = 0; i < a.size(); i++)
        if (tt_upcase16_hot(a[i]) != tt_upcase16_hot(b[i])) return false;
    return true;
}
static size_t ns_prefix_len(const char *s, size_t n)
{
    if (n > 7 && !memcmp(s, "Global\\", 7)) return 7;
    if (n && s[0] == '\1') {
        if (const char *bs = (const char *)memchr(s, '\\', n)) return (size_t)(bs - s) + 1;
    }
    return 0;
}
/* OBJ_CASE_INSENSITIVE: match an existing live named object in the same namespace and keep out's namespace prefix */
static void ci_resolve_named(std::u16string &out, size_t from)
{
    char *u8 = tt_w2u((const WCHAR *)out.c_str(), (int)out.size());
    if (!u8) return;
    DWORD err = 0;
    char *pn = tt_pns_translate(u8, &err);
    const char *key = err ? nullptr : (pn ? pn : u8);
    if (key) {
        if (tt_object *hit = tt_named_lookup(key)) {
            tt_object_release(hit);
        } else {
            size_t skip = ns_prefix_len(key, strlen(key));
            WCHAR *kw = tt_u2w(key, -1);
            if (kw) {
                std::u16string want((const char16_t *)kw);
                free(kw);
                std::vector<std::tuple<std::string, int, int>> live;
                tt_named_enumerate(live);
                for (const auto &ent : live) {
                    const std::string &en = std::get<0>(ent);
                    if (en.size() <= skip || ns_prefix_len(en.data(), en.size()) != skip ||
                        (skip && memcmp(en.data(), key, skip)))
                        continue;
                    WCHAR *ew = tt_u2w(en.c_str(), -1);
                    if (!ew) continue;
                    std::u16string have((const char16_t *)ew);
                    free(ew);
                    if (!u16_eq(have, want, true)) continue;
                    out.replace(from, out.size() - from, have, skip);
                    break;
                }
            }
        }
    }
    free(pn);
    free(u8);
}

static bool named_exists(const std::u16string &name, bool *oom = nullptr)
{
    if (name.size() > (size_t)INT_MAX) { if (oom) *oom = true; return false; }
    tt::U8 u8((const WCHAR *)name.c_str(), (int)name.size());
    if (!u8.c_str()) { if (oom) *oom = true; return false; }
    DWORD err = 0;
    char *pn = tt_pns_translate(u8, &err);
    tt_object *o = err ? nullptr : tt_named_lookup(pn ? pn : u8.c_str());
    free(pn);
    if (o) tt_object_release(o);
    return o != nullptr;
}

struct ns_entry {
    std::u16string name;
    std::u16string type;     /* "Directory", "SymbolicLink", "Device", "Event", ... */
    std::u16string target;   /* non-empty for SymbolicLink */
    int subdir;              /* valid dir_id for Directory, else -99 */
    int dyn_link_id = -1;    /* >= 100 for dynamic user-created SymbolicLink */
    bool link = false;       /* a SymbolicLink (set where the entry is made: no type compare per lookup) */
    /* \??\GLOBALROOT is the one link with an empty target (the namespace root) */
    bool is_link() const { return link; }
    bool to_dir() const { return target.empty() ? link : target[0] == u'\\'; }
};

static std::string logical_drives()
{
    KeepLastError keep;
    API(gld, "kernel32", GetLogicalDrives, DWORD (WINAPI *GetLogicalDrives_t)(void));
    DWORD m = gld ? gld() : (1u << 2);
    std::string r;
    for (int i = 0; i < 26; i++) if ((m >> i) & 1) r.push_back((char)('A' + i));
    return r;
}

static NTSTATUS publish_new_handle(HANDLE *out, tt_object *o, uint8_t flags, DWORD access, NTSTATUS ok_st = ST_SUCCESS)
{
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    HANDLE h = tt_handle_alloc_flags_access(o, flags, access);
    if (!h) { tt_object_release(o); tt_object_release(o); return ST_NO_MEMORY; }
    bool poked = tt_poke_copy(out, &h, sizeof h);
    if (!poked) tt_handle_close_if(h, o);
    tt_object_release(o);
    return poked ? ok_st : ST_ACCESS_VIOLATION;
}
static NTSTATUS publish_counted_handle(HANDLE *out, tt_object *o, DWORD access, bool inherit, bool counted, NTSTATUS ok_st = ST_SUCCESS)
{
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    HANDLE h = tt_handle_alloc_counted(o, access, inherit, counted);
    if (!h) { tt_object_release(o); tt_object_release(o); return ST_NO_MEMORY; }
    bool poked = tt_poke_copy(out, &h, sizeof h);
    if (!poked) tt_handle_close_if(h, o);
    tt_object_release(o);
    return poked ? ok_st : ST_ACCESS_VIOLATION;
}

static const char16_t *obj_type_u16(int type, int custom_kind)
{
    switch (type) {
    case TT_OBJ_EVENT: return u"Event";
    case TT_OBJ_MUTEX: return u"Mutant";
    case TT_OBJ_SEMAPHORE: return u"Semaphore";
    case TT_OBJ_TIMER: return custom_kind == 1 ? u"IRTimer" : u"Timer";
    case TT_OBJ_MAPPING: return u"Section";
    case TT_OBJ_IOCP: return u"IoCompletion";
    case TT_OBJ_CUSTOM:
        if (custom_kind == TT_CK_JOB) return u"Job";
        if (custom_kind == TT_CK_TOKEN) return u"Token";
        if (custom_kind == TT_CK_KEYED_EVENT) return u"KeyedEvent";
        if (custom_kind == TT_CK_DIR || custom_kind == TT_CK_PNS) return u"Directory";
        if (custom_kind == TT_CK_SYMLINK) return u"SymbolicLink";
        if (custom_kind == TT_CK_DBG_OBJ) return u"DebugObject";
        if (custom_kind == TT_CK_WCP) return u"WaitCompletionPacket";
        if (custom_kind == TT_CK_PORT_CONN || custom_kind == TT_CK_PORT_COMM || custom_kind == TT_CK_PORT_WAITABLE) return u"ALPC Port";
        if (custom_kind == TT_CK_PROFILE) return u"Profile";
        if (custom_kind == TT_CK_SESSION) return u"Session";
        if (custom_kind == TT_CK_PACT) return u"ActivityReference";
        if (custom_kind == TT_CK_KTM_TX) return u"TmTx";
        if (custom_kind == TT_CK_KTM_TM) return u"TmTm";
        if (custom_kind == TT_CK_KTM_RM) return u"TmRm";
        if (custom_kind == TT_CK_KTM_EN) return u"TmEn";
        if (custom_kind == TT_CK_KTM_REGTX) return u"RegistryTransaction";
        if (custom_kind == TT_CK_KMT_NT) return u"DxgkSharedResource";
        if (custom_kind == TT_CK_PARTITION) return u"Partition";
        if (custom_kind == TT_CK_WORKER_FACTORY) return u"TpWorkerFactory";
        if (custom_kind == TT_CK_PROC_STATE_CHANGE) return u"ProcessStateChange";
        if (custom_kind == TT_CK_THR_STATE_CHANGE) return u"ThreadStateChange";
        if (custom_kind == TT_CK_CPU_PARTITION) return u"CpuPartition";
        if (custom_kind == TT_CK_IORING) return u"IoRing";
        if (custom_kind == TT_CK_RESERVE) return u"IoCompletionReserve";
        if (custom_kind == TT_CK_POWER_REQ) return u"PowerRequest";
        if (custom_kind == TT_CK_DCOMP_SURF || custom_kind == TT_CK_DCOMP_BC) return u"Composition";
        if (custom_kind == TT_CK_CSB || custom_kind == TT_CK_CIB ||
            custom_kind == TT_CK_CONDRV_IN || custom_kind == TT_CK_CONDRV_OUT ||
            custom_kind == TT_CK_CONDRV_SRV || custom_kind == TT_CK_HTTP_QUEUE) return u"File";
        return u"Object";
    default: return u"Object";
    }
}

/* User-created dynamic object directories and symbolic links (NtCreateDirectoryObject, NtCreateSymbolicLinkObject) */
struct dyn_ns_node {
    int parent_dir;
    std::u16string name;
    bool is_dir;
    int id;               /* >= 100: subdir_id for dirs, dyn_link_id for symlinks */
    std::u16string target;
    bool permanent;
    tt_object *obj;       /* live shared tt_object*; non-owning unless permanent (+1 ref) */
    size_t parent_idx;    /* slot inside dyn_ns_by_parent()[parent_dir] */
    std::vector<BYTE> sd;
};
extern bool tt_sa_build_sd_for_type(int obj_type, int custom_kind, const void *sa, std::vector<BYTE> *out);
extern DWORD tt_sd_buf_access_check(const std::vector<BYTE> &st, int obj_type, int custom_kind, DWORD desired, DWORD *granted_out);
extern bool tt_object_sd_get_raw(tt_object *o, std::vector<BYTE> *out);
extern void tt_object_sd_set_raw(tt_object *o, const BYTE *data, size_t len);
static NTSTATUS ntobj_sec_err_to_nt(DWORD e)
{
    return !e ? 0 : e == ERROR_ACCESS_DENIED ? ST_ACCESS_DENIED : tt_sa_status(e, ST_INVALID_PARAMETER);
}
static tt::FastRwLock dyn_ns_lock;
static int dyn_next_id = 100;
template <int Tag, class T> struct NsColdMap {
    static inline T *ptr = nullptr;
    static WINAPI __attribute__((noinline, cold)) T *init_cold()
    {
        alignas(T) static unsigned char storage[sizeof(T)];
        static T *s = new (storage) T();
        __atomic_store_n(&ptr, s, __ATOMIC_RELEASE);
        return s;
    }
    static T &get()
    {
        T *p = __atomic_load_n(&ptr, __ATOMIC_ACQUIRE);
        return __builtin_expect(p != nullptr, 1) ? *p : *init_cold();
    }
};
static std::unordered_map<int, dyn_ns_node> &dyn_ns_by_id()
{
    return NsColdMap<0, std::unordered_map<int, dyn_ns_node>>::get();
}
static std::unordered_map<int, std::vector<int>> &dyn_ns_by_parent()
{
    return NsColdMap<1, std::unordered_map<int, std::vector<int>>>::get();
}
static std::unordered_map<int, tt_object *> &static_dir_objs()
{
    return NsColdMap<2, std::unordered_map<int, tt_object *>>::get();
}
struct static_link_key {
    int parent_dir;
    std::u16string name;
    bool operator==(const static_link_key &o) const { return parent_dir == o.parent_dir && name == o.name; }
};
struct static_link_key_hash {
    size_t operator()(const static_link_key &k) const {
        size_t h = std::hash<int>{}(k.parent_dir);
        for (char16_t c : k.name) h = h * 1315423911u + c;
        return h;
    }
};
static std::unordered_map<static_link_key, tt_object *, static_link_key_hash> &static_symlink_objs()
{
    return NsColdMap<3, std::unordered_map<static_link_key, tt_object *, static_link_key_hash>>::get();
}
static bool obj_alive(tt_object *o) { return o && __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) > 0; }
static bool dyn_ns_insert_locked(dyn_ns_node &&n)
{
    auto &by_id = dyn_ns_by_id();
    auto &bp = dyn_ns_by_parent();
    auto pit = bp.find(n.parent_dir);
    size_t b1 = 0, b2 = 0, need = 0;
    if (!tt::hash_insert_probe_bytes(by_id, &b1) ||
        (pit == bp.end() && !tt::hash_insert_probe_bytes(bp, &b2, sizeof(int))) ||
        !tt::checked_add(b1, b2, &need) || !tt::try_alloc_probe(need))
        return false;
    if (pit == bp.end()) {
        auto [ins, ok] = bp.emplace(n.parent_dir, std::vector<int>{});
        (void)ok;
        pit = ins;
    }
    auto &ch = pit->second;
    if (!tt::try_vec_grow(ch, ch.size() + 1)) {
        if (ch.empty()) bp.erase(pit);
        return false;
    }
    n.parent_idx = ch.size();
    ch.push_back(n.id);
    int id = n.id;
    by_id.emplace(id, std::move(n));
    return true;
}
static void dyn_ns_erase_locked(int id)
{
    auto &by_id = dyn_ns_by_id();
    auto it = by_id.find(id);
    if (it == by_id.end()) return;
    auto &bp = dyn_ns_by_parent();
    if (auto pit = bp.find(it->second.parent_dir); pit != bp.end()) {
        auto &ch = pit->second;
        size_t idx = it->second.parent_idx;
        if (idx < ch.size()) {
            int last = ch.back();
            ch[idx] = last;
            ch.pop_back();
            if (last != id) {
                if (auto lit = by_id.find(last); lit != by_id.end()) lit->second.parent_idx = idx;
            }
        }
        if (ch.empty()) bp.erase(pit);
    }
    by_id.erase(it);
}
/* An object in a directory a program made below \BaseNamedObjects (NtCreateDirectoryObject) has that directory's name in
 * front of its own, with DIR_SEP where the NT name has a backslash, which names in the namespace below do not have */
static constexpr char16_t DIR_SEP = 2;
/* the program's directory id: where it is (*root) and its name below there, with a DIR_SEP at the end; false: gone.
 * anon_ok: a directory made without a name (no node) is a namespace of its own for the objects named in it, kept
 * apart below session 1 by a leading DIR_SEP no real name path has. */
static bool dyn_dir_path(int id, int *root, std::u16string *path, bool anon_ok)
{
    std::vector<std::u16string_view> parts;
    std::u16string anon_prefix;
    size_t total = 0;
    std::u16string p;
    {
        tt::ScopedFastRdLock l(dyn_ns_lock);
        const auto &by_id = dyn_ns_by_id();
        while (id >= 100) {
            auto it = by_id.find(id);
            if (it == by_id.end() || !it->second.is_dir || !obj_alive(it->second.obj)) {
                if (anon_ok) {
                    /* the pid too: ids count per process, and the session-1 namespace is shared between Titania processes */
                    char tag_buf[64];
                    int tn = snprintf(tag_buf, sizeof tag_buf, "anon%ld_%d", (long)getpid(), id);
                    if (tn <= 0) return false;
                    size_t need = (size_t)tn + 2u;
                    if (!tt::try_str_reserve(anon_prefix, need) || !tt::checked_add(total, need, &total))
                        return false;
                    anon_prefix.push_back(DIR_SEP);
                    for (int i = 0; i < tn; i++) anon_prefix.push_back((char16_t)(unsigned char)tag_buf[i]);
                    anon_prefix.push_back(DIR_SEP);
                    id = DIR_BNO_SESS1;
                    break;
                }
                return false;
            }
            const dyn_ns_node &f = it->second;
            size_t add = 0;
            if (!tt::try_vec_grow(parts, parts.size() + 1) ||
                !tt::checked_add(f.name.size(), (size_t)1u, &add) ||
                !tt::checked_add(total, add, &total))
                return false;
            parts.push_back(f.name);
            id = f.parent_dir;
        }
        if (!tt::try_str_reserve(p, total)) return false;
        if (!anon_prefix.empty()) p += anon_prefix;
        for (size_t i = parts.size(); i-- > 0; ) {
            p += parts[i];
            p.push_back(DIR_SEP);
        }
    }
    *root = id; *path = std::move(p);
    return true;
}
static bool dir_id_path(int id, std::u16string &out)
{
    switch (id) {
    case DIR_ROOT:              out = u"\\"; return true;
    case DIR_DEVICE:            out = u"\\Device"; return true;
    case DIR_DOSDEVICES:        out = u"\\??"; return true;
    case DIR_GLOBAL_DOSDEVICES: out = u"\\GLOBAL??"; return true;
    case DIR_BNO_GLOBAL:        out = u"\\BaseNamedObjects"; return true;
    case DIR_BNO_SESS0:         out = u"\\Sessions\\0\\BaseNamedObjects"; return true;
    case DIR_BNO_SESS1:         out = u"\\Sessions\\1\\BaseNamedObjects"; return true;
    case DIR_SESSIONS:          out = u"\\Sessions"; return true;
    case DIR_SESSION0:          out = u"\\Sessions\\0"; return true;
    case DIR_SESSION1:          out = u"\\Sessions\\1"; return true;
    case DIR_KNOWNDLLS:         out = u"\\KnownDlls"; return true;
    case DIR_KNOWNDLLS32:       out = u"\\KnownDlls32"; return true;
    case DIR_BNOLINKS:          out = u"\\Sessions\\BNOLINKS"; return true;
    case DIR_DRIVER:            out = u"\\Driver"; return true;
    default: {
        for (const auto &d : sys_dirs) if (d.id == id) { out = u"\\"; out += d.name; return true; }
        if (id < 100) return false;
        int root = 0;
        std::u16string sub;
        if (!dyn_dir_path(id, &root, &sub) || !dir_id_path(root, out)) return false;
        if (!sub.empty() && sub.back() == DIR_SEP) sub.pop_back();
        for (char16_t &c : sub) if (c == DIR_SEP) c = u'\\';
        if (!sub.empty()) {
            if (out != u"\\") out += u'\\';
            out += sub;
        }
        return true;
    }
    }
}
/* one step down from *at: false when no such directory was made */
static bool dyn_dir_child(int *at, const std::u16string &name, bool ci, std::u16string *path)
{
    tt::ScopedFastRdLock l(dyn_ns_lock);
    const auto &bp = dyn_ns_by_parent();
    auto pit = bp.find(*at);
    if (pit == bp.end()) return false;
    const auto &by_id = dyn_ns_by_id();
    for (int cid : pit->second) {
        auto it = by_id.find(cid);
        if (it == by_id.end()) continue;
        const dyn_ns_node &n = it->second;
        if (n.is_dir && obj_alive(n.obj) && u16_eq(n.name, name, ci)) {
            size_t need = 0;
            if (!tt::checked_add(path->size(), n.name.size(), &need) ||
                !tt::checked_add(need, (size_t)1u, &need) ||
                !tt::try_str_reserve(*path, need))
                return false;
            *at = n.id;
            *path += n.name;
            *path += DIR_SEP;
            return true;
        }
    }
    return false;
}
static void dyn_ns_clear_permanent(int id, bool is_dir)
{
    if (id < 100) return;
    tt::Ref drop;
    {
        tt::ScopedFastWrLock l(dyn_ns_lock);
        auto &by_id = dyn_ns_by_id();
        if (auto it = by_id.find(id); it != by_id.end() && it->second.is_dir == is_dir && it->second.permanent) {
            it->second.permanent = false;
            drop = tt::Ref(it->second.obj);
        }
    }
}
struct dir_obj {
    int id;
    tt_object *owner = nullptr;
    pthread_mutex_t snap_lock = PTHREAD_MUTEX_INITIALIZER;
    std::shared_ptr<const std::vector<ns_entry>> snap;
};
/* A directory the program made with a DACL without entries: nothing new can be put into it (sweep264
 * out.*.denied.in_a_directory_with_an_empty_DACL, all by full path).
 * shortcut: a DACL with entries that leave out DIRECTORY_CREATE_OBJECT, and a directory given as RootDirectory, refuse nothing;
 * Windows is not recorded there */
static bool dir_refuses_all(int id)
{
    if (id < 100) return false;
    tt::ScopedFastRdLock l(dyn_ns_lock);
    const auto &by_id = dyn_ns_by_id();
    auto it = by_id.find(id);
    if (it == by_id.end() || !it->second.is_dir || !obj_alive(it->second.obj)) return false;
    const dyn_ns_node &n = it->second;
    const size_t len = n.sd.size();
    if (len < 20 || !(tt_rd16_le(n.sd.data() + 2) & 4 /* SE_DACL_PRESENT */)) return false;
    const size_t dacl = tt_rd32_le(n.sd.data() + 16);
    return dacl >= 20 && dacl + 8 <= len && !tt_rd16_le(n.sd.data() + dacl + 4);
}
/* object_name() for a call that makes the object if there is none of that name. A descriptor, OBJ_PERMANENT and
 * ACCESS_SYSTEM_SECURITY have errors of their own, which come first: such a call is not refused here (with a descriptor or a
 * privilege that is good Windows is not recorded) */
static NTSTATUS new_object_name_parsed(const OA &oa_copy, ACCESS_MASK access, std::u16string &out, bool allow_host = false)
{
    out.clear();
    int parent = -1;
    if (NTSTATUS st = object_name_parsed(oa_copy, out, false, &parent, allow_host)) return st;
    if (oa_copy.SecurityDescriptor || (oa_copy.Attributes & 0x10 /* OBJ_PERMANENT */) || (access & 0x01000000u)) return ST_SUCCESS;
    if (dir_refuses_all(parent) && !oa_copy.RootDirectory) {
        bool oom = false;
        if (!named_exists(out, &oom))
            return oom ? (NTSTATUS)0xC0000017 /* STATUS_NO_MEMORY */ : ST_ACCESS_DENIED;
    }
    return ST_SUCCESS;
}
static NTSTATUS new_object_name(const OA *oa, ACCESS_MASK access, std::u16string &out, OA *oa_out, bool allow_host = false)
{
    if (!oa) return ST_SUCCESS;
    if (tt_oa_misaligned(oa)) return (NTSTATUS)0x80000002;
    int parent = -1;
    if (NTSTATUS st = object_name(oa, out, false, oa_out, &parent, allow_host)) return st;
    if (oa_out->SecurityDescriptor || (oa_out->Attributes & 0x10 /* OBJ_PERMANENT */) || (access & 0x01000000u)) return ST_SUCCESS;
    if (dir_refuses_all(parent) && !oa_out->RootDirectory) {
        bool oom = false;
        if (!named_exists(out, &oom))
            return oom ? (NTSTATUS)0xC0000017 /* STATUS_NO_MEMORY */ : ST_ACCESS_DENIED;
    }
    return ST_SUCCESS;
}
NTSTATUS tt_nt_new_object_name(const void *oa, ACCESS_MASK access, std::u16string &out)
{
    OA oa_copy;
    return new_object_name((const OA *)oa, access, out, &oa_copy, true);
}
static int dir_of(const tt_object *o) { return ((const dir_obj *)o->u.custom.data)->id; }
static void dir_destroy(void *p)
{
    dir_obj *d = (dir_obj *)p;
    if (d) {
        if (d->id >= 100) {
            tt::ScopedFastWrLock l(dyn_ns_lock);
            auto &by_id = dyn_ns_by_id();
            if (auto it = by_id.find(d->id); it != by_id.end() && it->second.is_dir && it->second.obj == d->owner)
                dyn_ns_erase_locked(d->id);
        } else if (d->id != -99) {
            tt::ScopedFastWrLock l(dyn_ns_lock);
            auto &m = static_dir_objs();
            if (auto it = m.find(d->id); it != m.end() && it->second == d->owner)
                m.erase(it);
        }
        pthread_mutex_destroy(&d->snap_lock);
        delete d;
    }
}
static tt_object *dir_object_new(int dir_id)
{
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) return nullptr;
    dir_obj *d = new (std::nothrow) dir_obj;
    if (!d) { tt_object_release(o); return nullptr; }
    d->id = dir_id;
    d->owner = o;
    o->u.custom.kind = DIR_KIND; o->u.custom.data = d; o->u.custom.destroy = dir_destroy;
    return o;
}
static tt_object *static_dir_get_or_create(int dir_id)
{
    {
        tt::ScopedFastRdLock l(dyn_ns_lock);
        auto &m = static_dir_objs();
        if (auto it = m.find(dir_id); it != m.end() && it->second && tt_object_try_ref(it->second))
            return it->second;
    }
    tt_object *fresh = dir_object_new(dir_id);
    if (!fresh) return nullptr;
    tt_object *winner = nullptr;
    {
        tt::ScopedFastWrLock l(dyn_ns_lock);
        auto &m = static_dir_objs();
        auto it = m.find(dir_id);
        if (it != m.end()) {
            if (it->second && tt_object_try_ref(it->second)) {
                winner = it->second;
            } else {
                it->second = fresh;
                return fresh;
            }
        } else if (tt::try_hash_insert_probe(m)) {
            m.emplace(dir_id, fresh);
            return fresh;
        }
    }
    ((dir_obj *)fresh->u.custom.data)->id = -99;
    tt_object_release(fresh);
    return winner;
}
static void symlink_destroy(void *p)
{
    symlink_obj *so = (symlink_obj *)p;
    if (so) {
        if (so->dyn_id >= 100) {
            tt::ScopedFastWrLock l(dyn_ns_lock);
            auto &by_id = dyn_ns_by_id();
            if (auto it = by_id.find(so->dyn_id); it != by_id.end() && !it->second.is_dir && it->second.obj == so->owner)
                dyn_ns_erase_locked(so->dyn_id);
        } else if (so->static_parent != -99) {
            tt::ScopedFastWrLock l(dyn_ns_lock);
            auto &m = static_symlink_objs();
            static_link_key key{ so->static_parent, std::move(so->static_name) };
            if (auto it = m.find(key); it != m.end() && it->second == so->owner)
                m.erase(it);
        }
        delete so;
    }
}
static tt_object *symlink_object_new(std::u16string target, int dyn_id, int static_parent = -99, std::u16string static_name = {})
{
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) return nullptr;
    symlink_obj *so = new (std::nothrow) symlink_obj{ std::move(target), dyn_id, static_parent, std::move(static_name), o, 0, 0 };
    if (!so) { tt_object_release(o); return nullptr; }
    o->u.custom.kind = SYMLINK_KIND; o->u.custom.data = so; o->u.custom.destroy = symlink_destroy;
    return o;
}
static tt_object *static_symlink_get_or_create(int parent_dir, const std::u16string &name, const std::u16string &target)
{
    int norm_parent = (parent_dir == DIR_DOSDEVICES) ? DIR_GLOBAL_DOSDEVICES : parent_dir;
    static_link_key key;
    key.parent_dir = norm_parent;
    if (!tt::try_str_reserve(key.name, name.size())) return nullptr;
    key.name.assign(name);
    {
        tt::ScopedFastRdLock l(dyn_ns_lock);
        auto &m = static_symlink_objs();
        if (auto it = m.find(key); it != m.end() && it->second && tt_object_try_ref(it->second))
            return it->second;
    }
    std::u16string tgt_copy, nm_copy;
    if (!tt::try_str_reserve(tgt_copy, target.size()) || !tt::try_str_reserve(nm_copy, name.size()))
        return nullptr;
    tgt_copy.assign(target);
    nm_copy.assign(name);
    tt_object *fresh = symlink_object_new(std::move(tgt_copy), -1, norm_parent, std::move(nm_copy));
    if (!fresh) return nullptr;
    tt_object *winner = nullptr;
    {
        tt::ScopedFastWrLock l(dyn_ns_lock);
        auto &m = static_symlink_objs();
        auto it = m.find(key);
        if (it != m.end()) {
            if (it->second && tt_object_try_ref(it->second)) {
                winner = it->second;
            } else {
                it->second = fresh;
                return fresh;
            }
        } else if (tt::try_hash_insert_probe(m)) {
            m.emplace(std::move(key), fresh);
            return fresh;
        }
    }
    ((symlink_obj *)fresh->u.custom.data)->static_parent = -99;
    tt_object_release(fresh);
    return winner;
}

namespace tt_file { bool drive_present(int i); }   /* file_path.cpp */
/* a name with this ASCII prefix, any case */
static bool u16_has_prefix(const std::u16string &s, const char *p)
{
    size_t i = 0;
    while (p[i] && i < s.size() && s[i] < 0x80 && tolower(s[i]) == tolower(p[i])) i++;
    return !p[i];
}
/* the drive a \?? or \Device name can stand for: "C:", "Volume{GUID}", "HarddiskVolume1"; 0: none, or it is not there */
static char drive_of_name(const std::u16string &n)
{
    char l = 0;
    if (n.size() == 2 && n[1] == u':' && ((n[0] | 0x20) >= u'a' && (n[0] | 0x20) <= u'z')) l = (char)(n[0] & ~0x20);
    else if (n.size() == 44 && u16_has_prefix(n, "Volume{")) {
        std::string g;
        for (size_t i = 6; i < n.size(); i++) g += n[i] < 0x80 ? (char)n[i] : '?';
        l = tt_fp::volume_letter(g);
    } else if (n.size() > 14 && u16_has_prefix(n, "HarddiskVolume")) l = tt_fp::nt_volume_letter(n.data() + 14, n.size() - 14);
    return l && tt_file::drive_present(l - 'A') ? l : 0;
}
/* want: the caller looks for this name only: the others may be left out, and the drives and disks are not listed for a
 * name that none of them can have (bug: about 100 system calls for each NtCreateFile of "\??\C:\...") */
static std::vector<ns_entry> dir_entries(int dir, const std::u16string *want = nullptr)
{
    std::vector<ns_entry> out;
    auto wanted = [&](std::u16string_view n) { return !want || u16_eq(n, *want, true); };
    auto add_dir = [&](const char16_t *n, int sub) { if (wanted(n)) out.push_back({ n, u"Directory", {}, sub }); };
    auto add_link = [&](std::u16string_view n, std::u16string_view t) { if (wanted(n)) out.push_back({ std::u16string(n), u"SymbolicLink", std::u16string(t), -99, -1, true }); };
    auto add_dev = [&](std::u16string_view n) { if (wanted(n)) out.push_back({ std::u16string(n), u"Device", {}, -99 }); };
    auto drives = [&] {
        if (!want) return logical_drives();
        char d = drive_of_name(*want);
        return d ? std::string(1, d) : std::string();
    };
    switch (dir) {
    case DIR_ROOT:
        add_dir(u"BaseNamedObjects", DIR_BNO_GLOBAL);
        add_dir(u"Device", DIR_DEVICE);
        add_link(u"DosDevices", u"\\??");
        add_dir(u"Driver", DIR_DRIVER);
        add_dir(u"GLOBAL??", DIR_GLOBAL_DOSDEVICES);
        add_dir(u"KnownDlls", DIR_KNOWNDLLS);
        add_dir(u"KnownDlls32", DIR_KNOWNDLLS32);
        add_dir(u"Sessions", DIR_SESSIONS);
        add_link(u"SystemRoot", u"\\Device\\HarddiskVolume1\\windows");
        add_dir(u"??", DIR_DOSDEVICES);
        for (const auto &d : sys_dirs) add_dir(d.name, d.id);
        break;
    case DIR_OBJTYPES:
        for (const char16_t *t : object_types) out.push_back({ t, u"Type", {}, -99 });
        break;
    case DIR_KNOWNDLLS:
    case DIR_KNOWNDLLS32:
        add_link(u"KnownDllPath", dir == DIR_KNOWNDLLS ? u"C:\\Windows\\System32" : u"C:\\Windows\\SysWOW64");
        for (const char *d : known_dlls) out.push_back({ u16_ascii(d), u"Section", {}, -99 });
        break;
    case DIR_SESSIONS:
        add_dir(u"0", DIR_SESSION0);
        add_dir(u"1", DIR_SESSION1);
        add_dir(u"BNOLINKS", DIR_BNOLINKS);
        break;
    case DIR_BNOLINKS:
        add_link(u"0", u"\\BaseNamedObjects");
        add_link(u"1", u"\\Sessions\\1\\BaseNamedObjects");
        break;
    case DIR_SESSION0:
        add_dir(u"BaseNamedObjects", DIR_BNO_SESS0);
        break;
    case DIR_SESSION1:
        add_dir(u"BaseNamedObjects", DIR_BNO_SESS1);
        break;
    case DIR_DOSDEVICES:
    case DIR_GLOBAL_DOSDEVICES: {
        std::string dr = drives();
        for (char d : dr) add_link(u16_ascii(std::string(1, d) + ":"), u16_ascii(tt_fp::nt_volume(d)));
        add_link(u"Global", u"\\GLOBAL??");
        add_link(u"GLOBALROOT", u"");
        add_link(u"NUL", u"\\Device\\Null");
        add_link(u"Nsi", u"\\Device\\Nsi");
        add_link(u"CON", u"\\Device\\ConDrv\\Console");
        add_link(u"CONIN$", u"\\Device\\ConDrv\\CurrentIn");
        add_link(u"CONOUT$", u"\\Device\\ConDrv\\CurrentOut");
        add_link(u"PIPE", u"\\Device\\NamedPipe");
        add_link(u"MAILSLOT", u"\\Device\\MailSlot");
        if (!want || u16_has_prefix(*want, "PhysicalDrive")) for (auto &dk : tt_fp::physical_disks()) {
            std::string i = std::to_string(dk.number);
            add_link(u16_ascii("PhysicalDrive" + i), u16_ascii("\\Device\\Harddisk" + i + "\\DR" + i));
        }
        for (char d : dr) {
            std::string g = tt_fp::volume_guid(d);
            if (!g.empty()) add_link(u16_ascii("Volume" + g), u16_ascii(tt_fp::nt_volume(d)));
        }
        break;
    }
    case DIR_DEVICE: {
        add_dev(u"Afd");
        add_dev(u"ConDrv");
        add_dev(u"DeviceApi");
        std::vector<std::string> seen;
        for (char d : drives()) {
            std::string v = tt_fp::nt_volume(d);
            if (v.size() > 8 && !v.compare(0, 8, "\\Device\\")) {
                std::string leaf = v.substr(8);
                bool dup = false;
                for (auto &s : seen) if (s == leaf) { dup = true; break; }
                if (!dup) { seen.push_back(leaf); add_dev(u16_ascii(leaf)); }
            }
        }
        add_dev(u"KsecDD");
        add_dev(u"MailSlot");
        add_dev(u"MountPointManager");
        add_dev(u"NamedPipe");
        add_dev(u"Nsi");
        add_dev(u"Null");
        break;
    }
    case DIR_DRIVER: {
        static const char16_t *const drivers[] = {
            u"ACPI", u"AFD", u"Classpnp", u"ConDrv", u"Disk", u"KsecDD", u"MountMgr", u"Msfs", u"Mup",
            u"Npfs", u"nsiproxy", u"Ntfs", u"Null", u"PartMgr", u"pci", u"Tcpip", u"volmgr",
        };
        for (const char16_t *d : drivers) out.push_back({ d, u"Driver", {}, -99 });
        break;
    }
    case DIR_BNO_GLOBAL:
    case DIR_BNO_SESS0:
    case DIR_BNO_SESS1: {
        add_link(u"Global", u"\\BaseNamedObjects");
        add_link(u"Local", dir == DIR_BNO_SESS1 ? u"\\Sessions\\1\\BaseNamedObjects" : u"\\BaseNamedObjects");
        add_link(u"Session", u"\\Sessions\\BNOLINKS");
        std::vector<std::tuple<std::string, int, int>> live;
        tt_named_enumerate(live);
        bool want_global = (dir == DIR_BNO_GLOBAL || dir == DIR_BNO_SESS0);
        for (const auto &ent : live) {
            const std::string &name = std::get<0>(ent);
            if (name.empty() || name[0] == 1) continue;   /* private namespace */
            bool is_global = name.size() > 7 && !name.compare(0, 7, "Global\\");
            if (is_global != want_global) continue;
            std::u16string nm = u16_utf8_unescape(name, is_global ? 7 : 0);
            if (!nm.empty() && nm.find(DIR_SEP) == nm.npos) {
                const char16_t *tname = obj_type_u16(std::get<1>(ent), std::get<2>(ent));
                if (std::get<1>(ent) == TT_OBJ_CUSTOM && std::get<2>(ent) == TT_KMT_NT_KIND) {
                    if (tt_object *ko = tt_named_lookup(name.c_str())) {
                        if (ko->type == TT_OBJ_CUSTOM && ko->u.custom.kind == TT_KMT_NT_KIND)
                            tname = tt_kmt_nt_bundle_is_resource(ko) ? u"DxgkSharedResource" : u"DxgkSharedSyncObject";
                        tt_object_release(ko);
                    }
                }
                out.push_back({ std::move(nm), tname, {}, -99 });   /* (a link seen this way has no known target: not followed) */
            }
        }
        break;
    }
    default: {
        int root; std::u16string path;
        if (!dyn_dir_path(dir, &root, &path, true) || (root != DIR_BNO_GLOBAL && root != DIR_BNO_SESS0 && root != DIR_BNO_SESS1)) break;
        std::vector<std::tuple<std::string, int, int>> live;
        tt_named_enumerate(live);
        for (const auto &ent : live) {
            const std::string &name = std::get<0>(ent);
            bool is_global = name.size() > 7 && !name.compare(0, 7, "Global\\");
            if (is_global != (root != DIR_BNO_SESS1)) continue;
            std::u16string nm = u16_utf8_unescape(name, is_global ? 7 : 0);
            if (nm.size() > path.size() && !nm.compare(0, path.size(), path) && nm.find(DIR_SEP, path.size()) == nm.npos) {
                const char16_t *tname = obj_type_u16(std::get<1>(ent), std::get<2>(ent));
                if (std::get<1>(ent) == TT_OBJ_CUSTOM && std::get<2>(ent) == TT_KMT_NT_KIND) {
                    if (tt_object *ko = tt_named_lookup(name.c_str())) {
                        if (ko->type == TT_OBJ_CUSTOM && ko->u.custom.kind == TT_KMT_NT_KIND)
                            tname = tt_kmt_nt_bundle_is_resource(ko) ? u"DxgkSharedResource" : u"DxgkSharedSyncObject";
                        tt_object_release(ko);
                    }
                }
                out.push_back({ nm.substr(path.size()), tname, {}, -99 });
            }
        }
        break;
    }
    }
    {
        tt::ScopedFastRdLock l(dyn_ns_lock);
        const auto &bp = dyn_ns_by_parent();
        if (auto pit = bp.find(dir); pit != bp.end()) {
            const auto &by_id = dyn_ns_by_id();
            for (int cid : pit->second) {
                auto it = by_id.find(cid);
                if (it == by_id.end()) continue;
                const dyn_ns_node &n = it->second;
                if (!obj_alive(n.obj) || !wanted(n.name)) continue;
                if (!tt::try_vec_grow(out, out.size() + 1)) break;
                ns_entry ent{};
                const char16_t *tstr = n.is_dir ? u"Directory" : u"SymbolicLink";
                size_t tlen = n.is_dir ? 9u : 12u;
                if (!tt::try_str_reserve(ent.name, n.name.size()) ||
                    !tt::try_str_reserve(ent.type, tlen) ||
                    (!n.is_dir && !tt::try_str_reserve(ent.target, n.target.size())))
                    break;
                ent.name.assign(n.name);
                ent.type.assign(tstr, tlen);
                if (n.is_dir) {
                    ent.subdir = n.id;
                    ent.dyn_link_id = -1;
                } else {
                    ent.target.assign(n.target);
                    ent.subdir = -99;
                    ent.dyn_link_id = n.id;
                    ent.link = true;
                }
                out.push_back(std::move(ent));
            }
        }
    }
    return out;
}

/* create: Windows looks neither at MaximumLength nor away from an odd address (sweep272; not recorded for the opens) */
static NTSTATUS probe_oa_open(const OA *oa, OA &oa_copy, std::u16string &name_out, bool &has_name, bool create = false)
{
    has_name = false;
    name_out.clear();
    if (!oa) return ST_INVALID_PARAMETER;
    tt_probed_oa poa;
    if (NTSTATUS st = tt_probe_oa_copy(oa, &poa, create)) return st;
    static_assert(sizeof(OA) == sizeof(tt_oa_raw));
    memcpy(&oa_copy, &poa.oa, sizeof(OA));
    has_name = (poa.oa.ObjectName != nullptr);
    if (!poa.buf.empty()) {
        if (!tt::try_str_reset_resize(name_out, poa.buf.size())) return ST_NO_MEMORY;
        memcpy(name_out.data(), poa.buf.data(), poa.buf.size() * 2);
    }
    return ST_SUCCESS;
}

/* Walk the NT object namespace from start_dir along rel_path (components separated by '\').
 * want_symlink == false: expects a Directory (follows symbolic links); sets *out_dir.
 * want_symlink == true:  expects a SymbolicLink (does not follow the final link); sets *out_target. */
/* internal: the walk reached a Device object; Windows hands the rest to the I/O manager's parse routine, which
 * fails a non-file open (no open packet) with STATUS_OBJECT_TYPE_MISMATCH. Never returned to callers. */
static constexpr NTSTATUS ST_REACHED_DEVICE_ = (NTSTATUS)0xE0000024;
struct ns_link_visit {
    int dir;
    const std::u16string *name;
    const ns_link_visit *prev;
};
static bool ns_link_seen(const ns_link_visit *v, int dir, const std::u16string &name, bool ci)
{
    for (; v; v = v->prev)
        if (v->dir == dir && u16_eq(*v->name, name, ci)) return true;
    return false;
}
static NTSTATUS walk_namespace_raw(int start_dir, const std::u16string &path, bool ci, bool want_symlink,
                                   int *out_dir, std::u16string *out_target, int depth, int *out_link_id = nullptr,
                                   int *out_static_parent = nullptr, std::u16string *out_static_name = nullptr,
                                   const ns_link_visit *visited = nullptr)
{
    if (depth > 32) return ST_OBJECT_PATH_NOT_FOUND;
    int cur = start_dir;
    size_t pos = 0, len = path.size();
    while (pos < len) {
        size_t slash = path.find(u'\\', pos);
        bool last = (slash == std::u16string::npos);
        size_t end = last ? len : slash;
        if (end == pos) return ST_OBJECT_NAME_INVALID;   /* double backslash */
        std::u16string comp = path.substr(pos, end - pos);
        bool trailing_slash = (!last && slash + 1 == len);
        auto ents = dir_entries(cur, &comp);
        const ns_entry *hit = nullptr;
        for (const auto &e : ents) if (u16_eq(e.name, comp, ci)) { hit = &e; break; }
        if (!hit) return last ? ST_OBJECT_NAME_NOT_FOUND : ST_OBJECT_PATH_NOT_FOUND;
        if (trailing_slash) {
            /* e.g. \??\C:\ resolves C: -> \Device\HarddiskVolume1 (a Device object -> ST_REACHED_DEVICE_ -> TYPE_MISMATCH).
             * A directory or symlink-to-directory with trailing slash is ST_OBJECT_NAME_INVALID. */
            if (!want_symlink && hit->is_link() && hit->target.size() > 1 && hit->target[0] == u'\\') {
                if (ns_link_seen(visited, cur, hit->name, ci)) return ST_OBJECT_PATH_NOT_FOUND;
                ns_link_visit next_v{ cur, &hit->name, visited };
                int tmp_dir = -99;
                NTSTATUS lst = walk_namespace_raw(DIR_ROOT, hit->target.substr(1), ci, false, &tmp_dir, nullptr, depth + 1, nullptr, nullptr, nullptr, &next_v);
                if (lst == ST_REACHED_DEVICE_) return ST_REACHED_DEVICE_;
            }
            return (hit->subdir != -99 || hit->is_link()) ? ST_OBJECT_NAME_INVALID : ST_OBJECT_PATH_NOT_FOUND;
        }
        if (!last) {
            if (hit->subdir != -99) {
                cur = hit->subdir;
            } else if (hit->to_dir()) {
                if (ns_link_seen(visited, cur, hit->name, ci)) return ST_OBJECT_PATH_NOT_FOUND;
                ns_link_visit next_v{ cur, &hit->name, visited };
                int next_dir = -99;
                std::u16string sub = hit->target.size() > 1 ? hit->target.substr(1) : std::u16string();
                NTSTATUS st = sub.empty() ? (next_dir = DIR_ROOT, ST_SUCCESS)
                                          : walk_namespace_raw(DIR_ROOT, sub, ci, false, &next_dir, nullptr, depth + 1, nullptr, nullptr, nullptr, &next_v);
                if (st) return st == ST_OBJECT_TYPE_MISMATCH ? ST_OBJECT_PATH_NOT_FOUND : st;
                cur = next_dir;
            } else {
                return hit->type == u"Device" ? ST_REACHED_DEVICE_ : ST_OBJECT_PATH_NOT_FOUND;
            }
            pos = slash + 1;
            continue;
        }
        /* final component */
        if (want_symlink) {
            if (hit->is_link()) {
                *out_target = hit->target;
                if (out_link_id) *out_link_id = hit->dyn_link_id;
                if (hit->dyn_link_id < 0) {
                    if (out_static_parent) *out_static_parent = cur;
                    if (out_static_name) *out_static_name = hit->name;
                }
                return ST_SUCCESS;
            }
            return ST_OBJECT_TYPE_MISMATCH;
        }
        if (hit->subdir != -99) { *out_dir = hit->subdir; return ST_SUCCESS; }
        if (hit->to_dir()) {
            if (ns_link_seen(visited, cur, hit->name, ci)) return ST_OBJECT_PATH_NOT_FOUND;
            ns_link_visit next_v{ cur, &hit->name, visited };
            std::u16string sub = hit->target.size() > 1 ? hit->target.substr(1) : std::u16string();
            if (sub.empty()) { *out_dir = DIR_ROOT; return ST_SUCCESS; }
            return walk_namespace_raw(DIR_ROOT, sub, ci, false, out_dir, nullptr, depth + 1, nullptr, nullptr, nullptr, &next_v);
        }
        return hit->type == u"Device" ? ST_REACHED_DEVICE_ : ST_OBJECT_TYPE_MISMATCH;
    }
    if (want_symlink) return ST_OBJECT_TYPE_MISMATCH;
    *out_dir = cur;
    return ST_SUCCESS;
}
static NTSTATUS walk_namespace(int start_dir, const std::u16string &path, bool ci, bool want_symlink,
                               int *out_dir, std::u16string *out_target, int depth, int *out_link_id = nullptr,
                               int *out_static_parent = nullptr, std::u16string *out_static_name = nullptr)
{
    NTSTATUS st = walk_namespace_raw(start_dir, path, ci, want_symlink, out_dir, out_target, depth, out_link_id, out_static_parent, out_static_name);
    return st == ST_REACHED_DEVICE_ ? ST_OBJECT_TYPE_MISMATCH : st;
}

static bool dyn_ns_name_collides(int parent_id, const std::u16string &leaf, bool ci)
{
    int pid = parent_id == -1 ? DIR_BNO_GLOBAL : (parent_id == -2 ? DIR_BNO_SESS0 : (parent_id == -3 ? DIR_BNO_SESS1 : parent_id));
    if (pid == DIR_BNO_GLOBAL || pid == DIR_BNO_SESS0 || pid == DIR_BNO_SESS1) {
        if (u16_eq(leaf, u"Global", ci) || u16_eq(leaf, u"Local", ci) || u16_eq(leaf, u"Session", ci))
            return true;
    }
    tt::ScopedFastRdLock l(dyn_ns_lock);
    const auto &bp = dyn_ns_by_parent();
    auto pit = bp.find(pid);
    if (pit == bp.end()) return false;
    const auto &by_id = dyn_ns_by_id();
    for (int cid : pit->second) {
        auto it = by_id.find(cid);
        if (it != by_id.end() && obj_alive(it->second.obj) && u16_eq(it->second.name, leaf, ci)) return true;
    }
    return false;
}

/* a name in \??, \GLOBAL?? or \Device that only a device can have, if anything has it: no link or directory the program made */
static bool names_device(int dir, const std::u16string &name, bool ci)
{
    if (dir != DIR_DEVICE && dir != DIR_DOSDEVICES && dir != DIR_GLOBAL_DOSDEVICES) return false;
    if (dir != DIR_DEVICE && (u16_eq(name, u"Global", ci) || u16_eq(name, u"GLOBALROOT", ci) || u16_has_prefix(name, "PhysicalDrive"))) return false;
    tt::ScopedFastRdLock l(dyn_ns_lock);
    const auto &bp = dyn_ns_by_parent();
    auto pit = bp.find(dir);
    if (pit == bp.end()) return true;
    const auto &by_id = dyn_ns_by_id();
    for (int cid : pit->second) {
        auto it = by_id.find(cid);
        if (it != by_id.end() && obj_alive(it->second.obj) && u16_eq(it->second.name, name, ci)) return false;
    }
    return true;
}
/* Resolve dynamic NT symbolic links (created via NtCreateSymbolicLinkObject) in an absolute NT path.
 * Returns true if the path was rewritten or ended on an object-manager Directory (setting *is_dir_out / *trailing_dir_out). */
bool tt_nt_resolve_symlinks(std::u16string &nt_path, bool ci, bool *is_dir_out, bool *trailing_dir_out)
{
    if (is_dir_out) *is_dir_out = false;
    if (trailing_dir_out) *trailing_dir_out = false;
    if (nt_path.empty() || nt_path[0] != u'\\') return false;
    bool changed = false;
    for (int hop = 0; hop < 8; hop++) {
        if (nt_path.size() == 1) {
            if (is_dir_out) *is_dir_out = true;
            return true;
        }
        int cur = DIR_ROOT;
        size_t pos = 1, len = nt_path.size();
        bool rewrote = false;
        while (pos < len) {
            size_t slash = nt_path.find(u'\\', pos);
            bool last = (slash == std::u16string::npos);
            size_t end = last ? len : slash;
            if (end == pos) return changed;
            std::u16string comp = nt_path.substr(pos, end - pos);
            bool trailing = (!last && slash + 1 == len);
            if (names_device(cur, comp, ci)) return changed;
            auto ents = dir_entries(cur, &comp);
            const ns_entry *hit = nullptr;
            for (const auto &e : ents) if (u16_eq(e.name, comp, ci)) { hit = &e; break; }
            if (!hit) return changed;
            if (hit->is_link() && hit->dyn_link_id >= 100) {
                std::u16string tail = last ? std::u16string() : nt_path.substr(slash);
                nt_path = hit->target + tail;
                changed = true;
                rewrote = true;
                break;
            }
            if (trailing) {
                if (hit->subdir != -99) {
                    if (trailing_dir_out) *trailing_dir_out = true;
                    return true;
                }
                return changed;
            }
            if (!last) {
                if (hit->subdir != -99) {
                    cur = hit->subdir;
                    pos = slash + 1;
                    continue;
                }
                if (hit->to_dir()) {
                    int next_dir = -99;
                    std::u16string sub = hit->target.size() > 1 ? hit->target.substr(1) : std::u16string();
                    NTSTATUS st = sub.empty() ? (next_dir = DIR_ROOT, ST_SUCCESS)
                                              : walk_namespace_raw(DIR_ROOT, sub, ci, false, &next_dir, nullptr, 1);
                    if (!st) { cur = next_dir; pos = slash + 1; continue; }
                }
                return changed;
            }
            if (hit->subdir != -99) {
                if (is_dir_out) *is_dir_out = true;
                return true;
            }
            return changed;
        }
        if (!rewrote) return changed;
    }
    return changed;
}

static NTSTATUS resolve_open_target(const OA *oa, bool want_symlink, OA &oa_copy, int *out_dir, std::u16string *out_target,
                                    int *out_link_id = nullptr, tt::Ref *out_root_obj = nullptr,
                                    int *out_static_parent = nullptr, std::u16string *out_static_name = nullptr)
{
    if (out_link_id) *out_link_id = -1;
    if (out_root_obj) *out_root_obj = tt::Ref();
    if (out_static_parent) *out_static_parent = -99;
    if (out_static_name) out_static_name->clear();
    std::u16string raw;
    bool has_name = false;
    if (NTSTATUS st = probe_oa_open(oa, oa_copy, raw, has_name)) return st;
    bool ci = (oa_copy.Attributes & OBJ_CASE_INSENSITIVE) != 0;
    int start_dir = DIR_ROOT;
    if (oa_copy.RootDirectory) {
        if (!has_name) return ST_OBJECT_NAME_INVALID;
        if (obj_pseudo_handle(oa_copy.RootDirectory)) return ST_OBJECT_TYPE_MISMATCH;
        tt::Ref r = tt::handle(oa_copy.RootDirectory, 0);
        if (!r) return ST_INVALID_HANDLE;
        if (want_symlink && raw.empty() && r->type == TT_OBJ_CUSTOM && r->u.custom.kind == SYMLINK_KIND && r->u.custom.data) {
            const auto *so = (const symlink_obj *)r->u.custom.data;
            *out_target = so->target;
            if (out_link_id) *out_link_id = so->dyn_id;
            if (out_root_obj) *out_root_obj = std::move(r);
            return ST_SUCCESS;
        }
        if (r->type != TT_OBJ_CUSTOM || r->u.custom.kind != DIR_KIND) return ST_OBJECT_TYPE_MISMATCH;
        if (!raw.empty() && raw[0] == u'\\') return ST_OBJECT_PATH_SYNTAX_BAD;
        start_dir = dir_of(r.get());
        if (raw.empty()) {
            if (want_symlink) return ST_OBJECT_TYPE_MISMATCH;
            *out_dir = start_dir;
            if (out_root_obj) *out_root_obj = std::move(r);
            return ST_SUCCESS;
        }
        return walk_namespace(start_dir, raw, ci, want_symlink, out_dir, out_target, 0, out_link_id, out_static_parent, out_static_name);
    }
    if (!has_name || raw.empty() || raw[0] != u'\\') return ST_OBJECT_PATH_SYNTAX_BAD;
    if (raw.size() == 1) {
        if (want_symlink) return ST_OBJECT_TYPE_MISMATCH;
        *out_dir = DIR_ROOT;
        return ST_SUCCESS;
    }
    return walk_namespace(DIR_ROOT, raw.substr(1), ci, want_symlink, out_dir, out_target, 0, out_link_id, out_static_parent, out_static_name);
}

static NTSTATUS resolve_create_parent(const OA *oa, OA &oa_copy, int *parent_dir_out, std::u16string &leaf_out, bool &named_out)
{
    named_out = false;
    leaf_out.clear();
    *parent_dir_out = DIR_ROOT;
    if (!oa) return ST_SUCCESS;
    std::u16string raw;
    bool has_name = false;
    if (NTSTATUS st = probe_oa_open(oa, oa_copy, raw, has_name, true)) return st;
    int start_dir = DIR_ROOT;
    if (oa_copy.RootDirectory) {
        if (!has_name) return ST_OBJECT_NAME_INVALID;
        if (raw.empty()) return ST_SUCCESS;
        if (obj_pseudo_handle(oa_copy.RootDirectory)) return ST_OBJECT_TYPE_MISMATCH;
        tt::Ref r = tt::handle(oa_copy.RootDirectory, 0);
        if (!r) return ST_INVALID_HANDLE;
        if (r->type != TT_OBJ_CUSTOM || r->u.custom.kind != DIR_KIND) return ST_OBJECT_TYPE_MISMATCH;
        start_dir = dir_of(r.get());
    }
    if (!has_name || raw.empty()) return ST_SUCCESS;
    bool ci = (oa_copy.Attributes & OBJ_CASE_INSENSITIVE) != 0;
    std::u16string rel;
    if (oa_copy.RootDirectory) {
        if (raw[0] == u'\\') return ST_OBJECT_PATH_SYNTAX_BAD;
        rel = raw;
    } else {
        if (raw[0] != u'\\') return ST_OBJECT_PATH_SYNTAX_BAD;
        rel = raw.substr(1);
    }
    if (rel.empty() || rel[0] == u'\\') return ST_OBJECT_NAME_INVALID;
    size_t last_slash = rel.rfind(u'\\');
    if (last_slash == rel.size() - 1) {
        std::u16string prefix = rel.substr(0, last_slash);
        int tmp_dir = start_dir;
        NTSTATUS st = prefix.empty() ? ST_OBJECT_NAME_INVALID : walk_namespace(start_dir, prefix, ci, false, &tmp_dir, nullptr, 0);
        if (st == ST_OBJECT_NAME_NOT_FOUND || st == ST_OBJECT_PATH_NOT_FOUND) return ST_OBJECT_PATH_NOT_FOUND;
        if (st == ST_OBJECT_TYPE_MISMATCH) return ST_OBJECT_TYPE_MISMATCH;
        return ST_OBJECT_NAME_INVALID;
    }
    int pdir = start_dir;
    if (last_slash != std::u16string::npos) {
        std::u16string prefix = rel.substr(0, last_slash);
        if (NTSTATUS st = walk_namespace(start_dir, prefix, ci, false, &pdir, nullptr, 0))
            return st == ST_OBJECT_NAME_NOT_FOUND ? ST_OBJECT_PATH_NOT_FOUND : st;
        leaf_out = rel.substr(last_slash + 1);
    } else {
        leaf_out = rel;
    }
    *parent_dir_out = pdir;
    named_out = true;
    return ST_SUCCESS;
}

/* The name of a new I/O completion port, wait completion packet or debug object, which have lists of their own: what every
 * creation answers to a name that leads nowhere or that another type has (sweep264, sweep272; bug: a second object was made).
 * oa: a copy of ours */
NTSTATUS tt_nt_own_list_name(const void *oa)
{
    OA c = {}; int parent; std::u16string leaf; bool named;
    if (NTSTATUS st = resolve_create_parent((const OA *)oa, c, &parent, leaf, named)) return st;
    if (!named) return ST_SUCCESS;
    for (const ns_entry &e : dir_entries(parent, &leaf)) if (u16_eq(e.name, leaf, (c.Attributes & OBJ_CASE_INSENSITIVE) != 0)) return ST_OBJECT_TYPE_MISMATCH;
    return !c.SecurityDescriptor && !c.RootDirectory && !(c.Attributes & 0x10 /* OBJ_PERMANENT */) && dir_refuses_all(parent) ? ST_ACCESS_DENIED : ST_SUCCESS;
}

static NTSTATUS nt_NtCreateDirectoryObject(HANDLE *out, ACCESS_MASK access, const OA *oa)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    OA oa_copy = {};
    int parent_dir = DIR_ROOT;
    std::u16string leaf;
    bool named = false;
    if (NTSTATUS st = resolve_create_parent(oa, oa_copy, &parent_dir, leaf, named)) {
        if (st == ST_OBJECT_NAME_INVALID && oa && !oa_copy.RootDirectory) {
            std::u16string raw;
            bool has_name = false;
            OA chk = {};
            if (!probe_oa_open(oa, chk, raw, has_name, true) && has_name && raw == u"\\") {
                if (oa_copy.SecurityDescriptor && !obj_probe_sd(oa_copy.SecurityDescriptor, &pst)) return pst;
                if ((oa_copy.Attributes & 0x10 /* OBJ_PERMANENT */) && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
                    return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
                if (!(oa_copy.Attributes & OBJ_OPENIF)) return ST_OBJECT_NAME_COLLISION;
                if (!access || (access & ~0xF30F000Fu)) return ST_ACCESS_DENIED;
                if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
                    return (NTSTATUS)0xC0000061;
                tt::Ref o(static_dir_get_or_create(DIR_ROOT));
                if (!o) return ST_NO_MEMORY;
                DWORD granted_root = map_dir_access(access) | (access & 0x01000000u);
                std::vector<BYTE> ex_sd;
                tt_object_sd_get_raw(o.get(), &ex_sd);
                DWORD gsd = 0;
                if (DWORD ae = tt_sd_buf_access_check(ex_sd, TT_OBJ_CUSTOM, DIR_KIND, access, &gsd))
                    return ntobj_sec_err_to_nt(ae);
                if ((access & 0x02000000u) && gsd) granted_root = gsd | 0x00800000u;
                return publish_new_handle(out, o.release(), (oa_copy.Attributes & OBJ_INHERIT) ? 1u : 0u, granted_root, ST_OBJECT_NAME_EXISTS);
            }
        }
        return st;
    }
    bool ci = (oa_copy.Attributes & OBJ_CASE_INSENSITIVE) != 0;
    bool open_if = (oa_copy.Attributes & OBJ_OPENIF) != 0;
    bool perm = (oa_copy.Attributes & 0x10 /* OBJ_PERMANENT */) != 0;
    if (oa_copy.SecurityDescriptor && !obj_probe_sd(oa_copy.SecurityDescriptor, &pst)) return pst;
    if (perm && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
        return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    std::vector<BYTE> init_sd;
    DWORD refused = 0;
    tt_sa_copy own;
    if (oa_copy.SecurityDescriptor) {
        struct { DWORD len; void *sd; BOOL inh; } sa_ = { sizeof sa_, oa_copy.SecurityDescriptor, FALSE };
        const void *sa_p = &sa_;
        refused = own.check(sa_p);
        if (refused && !(named && tt_sa_refuses_new(refused, sa_p))) return ntobj_sec_err_to_nt(refused);
        if (!refused) tt_sa_build_sd_for_type(TT_OBJ_CUSTOM, DIR_KIND, sa_p, &init_sd);
    }
    if (access & 0x0CE00000u) return ST_ACCESS_DENIED;
    const bool priv_sec = !(access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) || tt_privilege_enabled(8 /* SeSecurityPrivilege */);
    int dir_id = -99;
    bool created_new = false;
    NTSTATUS ret_st = ST_SUCCESS;
    DWORD granted_acc = map_dir_access(access) | (access & 0x01000000u);
    tt::Ref obj;
    if (named) {
        /* Check static entries first */
        auto existing = dir_entries(parent_dir, &leaf);
        for (const auto &e : existing) {
            if (e.subdir >= 100 || e.dyn_link_id >= 100) continue; /* handled under dyn_ns_lock below */
            if (u16_eq(e.name, leaf, ci)) {
                /* another type's object of that name: the type check comes first (Win11, OBJ_OPENIF or not) */
                if (e.subdir == -99 && !e.is_link()) return ST_OBJECT_TYPE_MISMATCH;
                if (!open_if) return ST_OBJECT_NAME_COLLISION;
                if (e.subdir == -99) return ST_OBJECT_TYPE_MISMATCH;
                if (!access || (access & ~0xF30F000Fu)) return ST_ACCESS_DENIED;
                dir_id = e.subdir;
                ret_st = ST_OBJECT_NAME_EXISTS;
                break;
            }
        }
        if (dir_id != -99) {
            obj = tt::Ref(static_dir_get_or_create(dir_id));
            if (!obj) return ST_NO_MEMORY;
            std::vector<BYTE> ex_sd;
            tt_object_sd_get_raw(obj.get(), &ex_sd);
            DWORD gsd = 0;
            if (DWORD ae = tt_sd_buf_access_check(ex_sd, TT_OBJ_CUSTOM, DIR_KIND, access, &gsd))
                return ntobj_sec_err_to_nt(ae);
            if ((access & 0x02000000u) && gsd) granted_acc = gsd | 0x00800000u;
        } else {
            std::vector<BYTE> ex_sd;
            bool need_check = false;
            const bool denied = !oa_copy.RootDirectory && dir_refuses_all(parent_dir);
            tt::Ref fresh;
            if (!refused && !denied) {
                fresh = tt::Ref(dir_object_new(-99));
                if (fresh && !init_sd.empty())
                    tt_object_sd_set_raw(fresh.get(), init_sd.data(), init_sd.size());
            }
            {
                tt::ScopedFastWrLock l(dyn_ns_lock);
                auto &bp = dyn_ns_by_parent();
                auto &by_id = dyn_ns_by_id();
                for (size_t i = 0; ; ) {
                    auto pit = bp.find(parent_dir);
                    if (pit == bp.end() || i >= pit->second.size()) break;
                    int cid = pit->second[i];
                    auto nit = by_id.find(cid);
                    if (nit == by_id.end()) { i++; continue; }
                    dyn_ns_node &n = nit->second;
                    if (!u16_eq(n.name, leaf, ci)) { i++; continue; }
                    if (!n.obj || !tt_object_try_ref(n.obj)) { dyn_ns_erase_locked(cid); continue; }
                    obj = tt::Ref(n.obj);
                    if (!open_if) return ST_OBJECT_NAME_COLLISION;
                    if (!n.is_dir) return ST_OBJECT_TYPE_MISMATCH;
                    if (!access || (access & ~0xF30F000Fu)) return ST_ACCESS_DENIED;
                    dir_id = n.id;
                    if (!n.sd.empty()) {
                        if (!tt::try_vec_grow(ex_sd, n.sd.size())) return ST_NO_MEMORY;
                        ex_sd.assign(n.sd.begin(), n.sd.end());
                    }
                    need_check = true;
                    ret_st = ST_OBJECT_NAME_EXISTS;
                    break;
                }
                if (!obj) {
                    if (refused) return ntobj_sec_err_to_nt(refused);
                    if (denied) return ST_ACCESS_DENIED;
                    if (!priv_sec) return (NTSTATUS)0xC0000061;
                    if (!fresh) return ST_NO_MEMORY;
                    int new_id = dyn_next_id;
                    if (!dyn_ns_insert_locked({ parent_dir, std::move(leaf), true, new_id, {}, perm, fresh.get(), 0, std::move(init_sd) }))
                        return ST_NO_MEMORY;
                    dyn_next_id++;
                    dir_id = new_id;
                    ((dir_obj *)fresh->u.custom.data)->id = dir_id;
                    if (perm) __atomic_add_fetch(&fresh->refs, 1, __ATOMIC_ACQ_REL);
                    obj = std::move(fresh);
                    created_new = true;
                }
            }
            if (need_check) {
                DWORD gsd = 0;
                if (DWORD ae = tt_sd_buf_access_check(ex_sd, TT_OBJ_CUSTOM, DIR_KIND, access, &gsd))
                    return ntobj_sec_err_to_nt(ae);
                if ((access & 0x02000000u) && gsd) granted_acc = gsd | 0x00800000u;
            }
        }
    } else {
        if (!priv_sec) return (NTSTATUS)0xC0000061;
        {
            tt::ScopedFastWrLock l(dyn_ns_lock);
            dir_id = dyn_next_id++;
        }
        obj = tt::Ref(dir_object_new(dir_id));
        if (!obj) return ST_NO_MEMORY;
        if (!init_sd.empty())
            tt_object_sd_set_raw(obj.get(), init_sd.data(), init_sd.size());
    }
    NTSTATUS pst_out = publish_new_handle(out, obj.release(), (oa_copy.Attributes & OBJ_INHERIT) ? 1u : 0u, granted_acc, ret_st);
    if (pst_out < 0 && created_new && perm) dyn_ns_clear_permanent(dir_id, true);
    return pst_out;
}

static WINAPI NTSTATUS tt_NtCreateDirectoryObject(HANDLE *out, ACCESS_MASK access, const OA *oa)
{
    NTSTATUS st = nt_NtCreateDirectoryObject(out, access, oa), bad;
    /* This call writes 0 before it looks at the name, on x64 too (sweep264 out.NtCreateDirectoryObject.*; a wrong Length and
     * bad Attributes keep *out) */
    const HANDLE zero = NULL;
    OA chk; std::u16string raw; bool has_name = false;   /* a bad name or root before that: kept (sweep272) */
    if ((st == ST_OBJECT_NAME_INVALID || st == ST_INVALID_HANDLE) && !probe_oa_open(oa, chk, raw, has_name, true) && has_name && tt_probe_write_range(out, sizeof zero, &bad)) (void)tt_poke_copy(out, &zero, sizeof zero);
    if ((st == ST_OBJECT_NAME_COLLISION || st == ST_OBJECT_TYPE_MISMATCH || st == ST_OBJECT_PATH_NOT_FOUND || st == ST_OBJECT_PATH_SYNTAX_BAD ||
         st == ST_ACCESS_DENIED) && tt_probe_write_range(out, sizeof zero, &bad)) (void)tt_poke_copy(out, &zero, sizeof zero);
    return tt_wow64_out(st, out, oa);
}
static WINAPI TT_NOSP NTSTATUS tt_NtCreateDirectoryObjectEx(HANDLE *out, ACCESS_MASK access, const OA *oa,
                                                    HANDLE shadow_dir, ULONG flags)
{
    NTSTATUS pst = 0;
    if (!TT_64 && out) {
        /* Win11 26100 WoW64 writes zeroed out-handle whenever out != NULL even on flags error. */
        if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
        HANDLE zero = NULL;
        if (!tt_poke_copy(out, &zero, sizeof zero)) return ST_ACCESS_VIOLATION;
    }
    if (flags & ~0x1u /* OBJECT_DIRECTORY_IS_ISOLATED */) return (NTSTATUS)0xC00000F3u; /* STATUS_INVALID_PARAMETER_5 */
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    if (shadow_dir) {
        tt::Ref sr;
        DWORD granted; if (NTSTATUS hst = tt_nt_ref_rights(shadow_dir, TT_OBJ_CUSTOM, sr, &granted)) return hst;
        if (sr->u.custom.kind != DIR_KIND) return ST_OBJECT_TYPE_MISMATCH;
        if (granted && !(granted & DIRECTORY_QUERY)) return ST_ACCESS_DENIED;
    }
    return tt_NtCreateDirectoryObject(out, access, oa);
}

static NTSTATUS nt_NtCreateSymbolicLinkObject(HANDLE *out, ACCESS_MASK access, const OA *oa, const UNICODE_STRING *target_us)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    if (!oa) return ST_ACCESS_VIOLATION;
    if (!target_us || !tt_probe_read_range(target_us, sizeof(UNICODE_STRING), &pst))
        return target_us ? pst : ST_ACCESS_VIOLATION;
    UNICODE_STRING tus;
    if (!tt_peek_copy(&tus, target_us, sizeof tus)) return ST_ACCESS_VIOLATION;
    if ((tus.Length & 1) || tus.Length > tus.MaximumLength || !tus.Length) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(tus.Buffer, tus.Length, &pst)) return pst;
    std::u16string target;
    if (!tt::try_str_reset_resize(target, tus.Length / 2)) return ST_NO_MEMORY;
    if (!tt_peek_copy(target.data(), tus.Buffer, tus.Length)) return ST_ACCESS_VIOLATION;

    OA oa_copy = {};
    int parent_dir = DIR_ROOT;
    std::u16string leaf;
    bool named = false;
    if (NTSTATUS st = resolve_create_parent(oa, oa_copy, &parent_dir, leaf, named)) {
        if (st == ST_OBJECT_NAME_INVALID && !oa_copy.RootDirectory) {
            std::u16string raw;
            bool has_name = false;
            OA chk = {};
            if (!probe_oa_open(oa, chk, raw, has_name, true) && has_name && raw == u"\\") {
                if (oa_copy.SecurityDescriptor && !obj_probe_sd(oa_copy.SecurityDescriptor, &pst)) return pst;
                if ((oa_copy.Attributes & 0x10 /* OBJ_PERMANENT */) && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
                    return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
                return ST_OBJECT_TYPE_MISMATCH;
            }
        }
        return st;
    }
    bool ci = (oa_copy.Attributes & OBJ_CASE_INSENSITIVE) != 0;
    bool open_if = (oa_copy.Attributes & OBJ_OPENIF) != 0;
    bool perm = (oa_copy.Attributes & 0x10 /* OBJ_PERMANENT */) != 0;
    if (oa_copy.SecurityDescriptor && !obj_probe_sd(oa_copy.SecurityDescriptor, &pst)) return pst;
    if (perm && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
        return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    std::vector<BYTE> init_sd;
    DWORD refused = 0;
    tt_sa_copy own;
    if (oa_copy.SecurityDescriptor) {
        struct { DWORD len; void *sd; BOOL inh; } sa_ = { sizeof sa_, oa_copy.SecurityDescriptor, FALSE };
        const void *sa_p = &sa_;
        refused = own.check(sa_p);
        if (refused && !(named && tt_sa_refuses_new(refused, sa_p))) return ntobj_sec_err_to_nt(refused);
        if (!refused) tt_sa_build_sd_for_type(TT_OBJ_CUSTOM, SYMLINK_KIND, sa_p, &init_sd);
    }
    if (access & 0x0CE00000u) return ST_ACCESS_DENIED;
    const bool priv_sec = !(access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) || tt_privilege_enabled(8 /* SeSecurityPrivilege */);
    bool existed = false;
    std::u16string final_target = target;
    std::u16string static_name;
    int dyn_link_id = -1;
    bool created_new = false;
    DWORD granted_acc = map_symlink_access(access) | (access & 0x01000000u);
    tt::Ref obj;
    if (named) {
        auto existing = dir_entries(parent_dir, &leaf);
        for (const auto &e : existing) {
            if (e.subdir >= 100 || e.dyn_link_id >= 100) continue;
            if (u16_eq(e.name, leaf, ci)) {
                /* another type, a directory too, comes first (sweep264 out.NtCreateSymbolicLinkObject.name_is_a_directory) */
                if (!e.is_link()) return ST_OBJECT_TYPE_MISMATCH;
                if (!open_if) return ST_OBJECT_NAME_COLLISION;
                if (!access || (access & ~0xF30F0003u)) return ST_ACCESS_DENIED;
                final_target = e.target;
                static_name = e.name;
                existed = true;
                break;
            }
        }
        if (existed) {
            obj = tt::Ref(static_symlink_get_or_create(parent_dir, static_name, final_target));
            if (!obj) return ST_NO_MEMORY;
            std::vector<BYTE> ex_sd;
            tt_object_sd_get_raw(obj.get(), &ex_sd);
            DWORD gsd = 0;
            if (DWORD ae = tt_sd_buf_access_check(ex_sd, TT_OBJ_CUSTOM, SYMLINK_KIND, access, &gsd))
                return ntobj_sec_err_to_nt(ae);
            if ((access & 0x02000000u) && gsd) granted_acc = gsd | 0x00800000u;
        } else {
            std::vector<BYTE> ex_sd;
            bool need_check = false;
            const bool denied = !oa_copy.RootDirectory && dir_refuses_all(parent_dir);
            tt::Ref fresh;
            if (!refused && !denied) {
                fresh = tt::Ref(symlink_object_new(std::move(final_target), -1));
                if (fresh && !init_sd.empty())
                    tt_object_sd_set_raw(fresh.get(), init_sd.data(), init_sd.size());
            }
            {
                tt::ScopedFastWrLock l(dyn_ns_lock);
                auto &bp = dyn_ns_by_parent();
                auto &by_id = dyn_ns_by_id();
                for (size_t i = 0; ; ) {
                    auto pit = bp.find(parent_dir);
                    if (pit == bp.end() || i >= pit->second.size()) break;
                    int cid = pit->second[i];
                    auto nit = by_id.find(cid);
                    if (nit == by_id.end()) { i++; continue; }
                    dyn_ns_node &n = nit->second;
                    if (!u16_eq(n.name, leaf, ci)) { i++; continue; }
                    if (!n.obj || !tt_object_try_ref(n.obj)) { dyn_ns_erase_locked(cid); continue; }
                    obj = tt::Ref(n.obj);
                    if (n.is_dir) return ST_OBJECT_TYPE_MISMATCH;
                    if (!open_if) return ST_OBJECT_NAME_COLLISION;
                    if (!access || (access & ~0xF30F0003u)) return ST_ACCESS_DENIED;
                    dyn_link_id = n.id;
                    if (!n.sd.empty()) {
                        if (!tt::try_vec_grow(ex_sd, n.sd.size())) return ST_NO_MEMORY;
                        ex_sd.assign(n.sd.begin(), n.sd.end());
                    }
                    need_check = true;
                    break;
                }
                if (!obj) {
                    if (refused) return ntobj_sec_err_to_nt(refused);
                    if (denied) return ST_ACCESS_DENIED;
                    if (!priv_sec) return (NTSTATUS)0xC0000061;
                    if (!fresh) return ST_NO_MEMORY;
                    int new_id = dyn_next_id;
                    if (!dyn_ns_insert_locked({ parent_dir, std::move(leaf), false, new_id, std::move(target), perm, fresh.get(), 0, std::move(init_sd) }))
                        return ST_NO_MEMORY;
                    dyn_next_id++;
                    dyn_link_id = new_id;
                    ((symlink_obj *)fresh->u.custom.data)->dyn_id = dyn_link_id;
                    if (perm) __atomic_add_fetch(&fresh->refs, 1, __ATOMIC_ACQ_REL);
                    obj = std::move(fresh);
                    created_new = true;
                }
            }
            if (need_check) {
                DWORD gsd = 0;
                if (DWORD ae = tt_sd_buf_access_check(ex_sd, TT_OBJ_CUSTOM, SYMLINK_KIND, access, &gsd))
                    return ntobj_sec_err_to_nt(ae);
                if ((access & 0x02000000u) && gsd) granted_acc = gsd | 0x00800000u;
            }
        }
    } else {
        if (!priv_sec) return (NTSTATUS)0xC0000061;
        obj = tt::Ref(symlink_object_new(std::move(final_target), -1));
        if (!obj) return ST_NO_MEMORY;
        if (!init_sd.empty())
            tt_object_sd_set_raw(obj.get(), init_sd.data(), init_sd.size());
    }
    NTSTATUS pst_out = publish_new_handle(out, obj.release(), (oa_copy.Attributes & OBJ_INHERIT) ? 1u : 0u, granted_acc);
    if (pst_out < 0 && created_new && perm) dyn_ns_clear_permanent(dyn_link_id, false);
    return pst_out;
    /* Win11 26100: NtCreateSymbolicLinkObject with OBJ_OPENIF on an existing symlink returns STATUS_SUCCESS. */
}
static WINAPI NTSTATUS tt_NtCreateSymbolicLinkObject(HANDLE *out, ACCESS_MASK access, const OA *oa, const UNICODE_STRING *target_us)
{
    return tt_wow64_out(nt_NtCreateSymbolicLinkObject(out, access, oa, target_us), out, oa);
}

static WINAPI NTSTATUS tt_NtMakePermanentObject(HANDLE h)
{
    if (obj_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    tt::Ref r = tt::handle(h, 0);
    if (!r) return ST_INVALID_HANDLE;
    if (!tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */)) return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    if (r->type == TT_OBJ_CUSTOM && (r->u.custom.kind == DIR_KIND || r->u.custom.kind == SYMLINK_KIND)) {
        bool is_dir = r->u.custom.kind == DIR_KIND;
        int id = is_dir ? dir_of(r.get()) : ((const symlink_obj *)r->u.custom.data)->dyn_id;
        if (id >= 100) {
            tt::ScopedFastWrLock l(dyn_ns_lock);
            auto &by_id = dyn_ns_by_id();
            if (auto it = by_id.find(id); it != by_id.end() && it->second.is_dir == is_dir && !it->second.permanent) {
                __atomic_add_fetch(&it->second.obj->refs, 1, __ATOMIC_ACQ_REL);
                it->second.permanent = true;
            }
        }
    } else {
        tt_object_set_permanent(r.get(), true);
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_NtMakeTemporaryObject(HANDLE h)
{
    if (obj_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD rights; tt::Ref r = tt_ref_rights(h, 0, &rights);
    if (!r) return ST_INVALID_HANDLE;
    if (rights && !(rights & 0x00010000u /* DELETE */)) return ST_ACCESS_DENIED;
    if (r->type == TT_OBJ_CUSTOM && (r->u.custom.kind == DIR_KIND || r->u.custom.kind == SYMLINK_KIND)) {
        bool is_dir = r->u.custom.kind == DIR_KIND;
        int id = is_dir ? dir_of(r.get()) : ((const symlink_obj *)r->u.custom.data)->dyn_id;
        dyn_ns_clear_permanent(id, is_dir);
    } else {
        tt_object_set_permanent(r.get(), false);
    }
    return ST_SUCCESS;
}

static NTSTATUS nt_NtOpenDirectoryObject(HANDLE *out, ACCESS_MASK access, const OA *oa)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    if (TT_64) { HANDLE zero = NULL; if (!tt_poke_copy(out, &zero, sizeof zero)) return ST_ACCESS_VIOLATION; }   /* Win11 26100 zeroes *out on entry; WoW64: tt_wow64_out */
    OA oa_copy = {};
    int dir = DIR_ROOT;
    tt::Ref obj;
    if (NTSTATUS st = resolve_open_target(oa, false, oa_copy, &dir, nullptr, nullptr, &obj)) return st;
    ACCESS_MASK mapped = map_dir_access(access) | (access & 0x01000000u);
    if ((mapped == 0x00800000u && !(access & 0x01000000u)) || (access & ~0xF30F000Fu)) return ST_ACCESS_DENIED;
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
        return (NTSTATUS)0xC0000061;
    if (!obj) {
        if (dir >= 100) {
            tt::ScopedFastRdLock l(dyn_ns_lock);
            auto &by_id = dyn_ns_by_id();
            auto it = by_id.find(dir);
            if (it == by_id.end() || !it->second.is_dir || !it->second.obj || !tt_object_try_ref(it->second.obj))
                return ST_OBJECT_NAME_NOT_FOUND;
            obj = tt::Ref(it->second.obj);
        } else {
            obj = tt::Ref(static_dir_get_or_create(dir));
            if (!obj) return ST_NO_MEMORY;
        }
    }
    std::vector<BYTE> ex_sd;
    tt_object_sd_get_raw(obj.get(), &ex_sd);
    DWORD gsd = 0;
    if (DWORD ae = tt_sd_buf_access_check(ex_sd, TT_OBJ_CUSTOM, DIR_KIND, access, &gsd))
        return ntobj_sec_err_to_nt(ae);
    if ((access & 0x02000000u) && gsd) mapped = gsd | 0x00800000u;
    return publish_new_handle(out, obj.release(), (oa_copy.Attributes & OBJ_INHERIT) ? 1u : 0u, mapped);
}
static WINAPI NTSTATUS tt_NtOpenDirectoryObject(HANDLE *out, ACCESS_MASK access, const OA *oa) { return tt_wow64_out(nt_NtOpenDirectoryObject(out, access, oa), out, oa); }

static WINAPI NTSTATUS tt_NtQueryDirectoryObject(HANDLE dir_handle, void *buffer, ULONG length,
                                                 BOOLEAN single_entry, BOOLEAN restart_scan,
                                                 ULONG *context, ULONG *ret_length)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(context, sizeof(ULONG), &pst)) return pst;
    if (ret_length && !tt_probe_write_range(ret_length, sizeof(ULONG), &pst)) return pst;
    if (length && !tt_probe_write_range(buffer, length, &pst)) return pst;
    tt::Ref r;
    DWORD rights; NTSTATUS hst = tt_nt_ref_rights(dir_handle, TT_OBJ_CUSTOM, r, &rights);
    if (!hst && r->u.custom.kind != DIR_KIND) hst = ST_OBJECT_TYPE_MISMATCH;
    if (!hst && !(rights & DIRECTORY_QUERY)) hst = ST_ACCESS_DENIED;
    if (hst) {
#if !TT_64
        /* WoW64 whNtQueryDirectoryObject initializes local ReturnLength=0 and writes it back on exit. */
        if (ret_length) { ULONG zero = 0; (void)tt_poke_copy(ret_length, &zero, sizeof zero); }
#endif
        return hst;
    }

    ULONG ctx_in = 0;
    if (!tt_peek_copy(&ctx_in, context, sizeof ctx_in)) return ST_ACCESS_VIOLATION;
    ULONG index = restart_scan ? 0 : ctx_in;

    dir_obj *d = (dir_obj *)r->u.custom.data;
    std::shared_ptr<const std::vector<ns_entry>> snap;
    if (!restart_scan && index > 0) {
        tt::ScopedLock l(d->snap_lock);
        snap = d->snap;
    }
    if (!snap) {
        auto fresh = tt::try_make_shared<std::vector<ns_entry>>(dir_entries(d->id));
        if (!fresh) return ST_NO_MEMORY;
        tt::ScopedLock l(d->snap_lock);
        d->snap = fresh;
        snap = std::move(fresh);
    }
    const std::vector<ns_entry> &ents = *snap;
    const ULONG hdr_sz = (ULONG)sizeof(OBJECT_DIRECTORY_INFORMATION_);
    OBJECT_DIRECTORY_INFORMATION_ empty = {};

    if (index >= ents.size()) {
        if (length >= hdr_sz && !tt_poke_copy(buffer, &empty, hdr_sz)) return ST_ACCESS_VIOLATION;
        /* WoW64 hands back its local ReturnLength (0) for STATUS_NO_MORE_ENTRIES (observed Win11 26100 x86) */
        ULONG rl = TT_64 ? hdr_sz : 0;
        if (ret_length && !tt_poke_copy(ret_length, &rl, sizeof rl)) return ST_ACCESS_VIOLATION;
        return ST_NO_MORE_ENTRIES;
    }

    if (single_entry) {
        const ns_entry &e = ents[index];
        ULONG name_b = (ULONG)(e.name.size() * 2), type_b = (ULONG)(e.type.size() * 2);
        ULONG needed = 2 * hdr_sz + name_b + 2 + type_b + 2;
        if (length < needed) {
#if TT_64
            if (length > 0 && !tt_poke_zero(buffer, length)) return ST_ACCESS_VIOLATION;
#endif
            if (ret_length && !tt_poke_copy(ret_length, &needed, sizeof needed)) return ST_ACCESS_VIOLATION;
            return ST_BUFFER_TOO_SMALL;
        }
        char *dst = (char *)buffer;
        ULONG str_off = 2 * hdr_sz;
        OBJECT_DIRECTORY_INFORMATION_ rec = {};
        rec.ObjectName.Length = (USHORT)name_b;
        rec.ObjectName.MaximumLength = (USHORT)(name_b + 2);
        rec.ObjectName.Buffer = (WCHAR *)(dst + str_off);
        WCHAR nul = 0;
        if ((name_b && !tt_poke_copy(dst + str_off, e.name.data(), name_b)) ||
            !tt_poke_copy(dst + str_off + name_b, &nul, 2))
            return ST_ACCESS_VIOLATION;
        str_off += name_b + 2;

        rec.ObjectTypeName.Length = (USHORT)type_b;
        rec.ObjectTypeName.MaximumLength = (USHORT)(type_b + 2);
        rec.ObjectTypeName.Buffer = (WCHAR *)(dst + str_off);
        if ((type_b && !tt_poke_copy(dst + str_off, e.type.data(), type_b)) ||
            !tt_poke_copy(dst + str_off + type_b, &nul, 2))
            return ST_ACCESS_VIOLATION;
        str_off += type_b + 2;

        if (!tt_poke_copy(dst, &rec, hdr_sz) || !tt_poke_copy(dst + hdr_sz, &empty, hdr_sz))
            return ST_ACCESS_VIOLATION;
        ULONG new_ctx = index + 1;
        if (!tt_poke_copy(context, &new_ctx, sizeof new_ctx)) return ST_ACCESS_VIOLATION;
        if (ret_length && !tt_poke_copy(ret_length, &str_off, sizeof str_off)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }

    ULONG used_count = 0, used_size = hdr_sz;
    bool more = false;
    for (size_t i = index; i < ents.size(); i++) {
        size_t entry_sz = (size_t)hdr_sz + ents[i].name.size() * 2 + 2 + ents[i].type.size() * 2 + 2;
        if (used_size > length || entry_sz > (size_t)(length - used_size)) { more = true; break; }
        used_size += (ULONG)entry_sz;
        used_count++;
    }
    if (used_count == 0 && more) {
#if TT_64
        if (length >= hdr_sz && !tt_poke_copy(buffer, &empty, hdr_sz)) return ST_ACCESS_VIOLATION;
        ULONG new_ctx = index;
        if (!tt_poke_copy(context, &new_ctx, sizeof new_ctx)) return ST_ACCESS_VIOLATION;
        if (ret_length && !tt_poke_copy(ret_length, &hdr_sz, sizeof hdr_sz)) return ST_ACCESS_VIOLATION;
        return ST_MORE_ENTRIES;
#else
        const ns_entry &e = ents[index];
        ULONG needed = 2 * hdr_sz + (ULONG)(e.name.size() * 2) + 2 + (ULONG)(e.type.size() * 2) + 2;
        if (ret_length && !tt_poke_copy(ret_length, &needed, sizeof needed)) return ST_ACCESS_VIOLATION;
        return ST_BUFFER_TOO_SMALL;
#endif
    }
    char *dst = (char *)buffer;
    ULONG str_off = hdr_sz * (used_count + 1);
    WCHAR nul = 0;
    for (ULONG i = 0; i < used_count; i++) {
        const ns_entry &e = ents[index + i];
        ULONG name_b = (ULONG)(e.name.size() * 2), type_b = (ULONG)(e.type.size() * 2);
        OBJECT_DIRECTORY_INFORMATION_ rec = {};
        rec.ObjectName.Length = (USHORT)name_b;
        rec.ObjectName.MaximumLength = (USHORT)(name_b + 2);
        rec.ObjectName.Buffer = (WCHAR *)(dst + str_off);
        if ((name_b && !tt_poke_copy(dst + str_off, e.name.data(), name_b)) ||
            !tt_poke_copy(dst + str_off + name_b, &nul, 2))
            return ST_ACCESS_VIOLATION;
        str_off += name_b + 2;

        rec.ObjectTypeName.Length = (USHORT)type_b;
        rec.ObjectTypeName.MaximumLength = (USHORT)(type_b + 2);
        rec.ObjectTypeName.Buffer = (WCHAR *)(dst + str_off);
        if ((type_b && !tt_poke_copy(dst + str_off, e.type.data(), type_b)) ||
            !tt_poke_copy(dst + str_off + type_b, &nul, 2))
            return ST_ACCESS_VIOLATION;
        str_off += type_b + 2;

        if (!tt_poke_copy(dst + i * hdr_sz, &rec, hdr_sz)) return ST_ACCESS_VIOLATION;
    }
    if (length >= hdr_sz && !tt_poke_copy(dst + used_count * hdr_sz, &empty, hdr_sz)) return ST_ACCESS_VIOLATION;
    ULONG new_ctx = index + used_count;
    if (!tt_poke_copy(context, &new_ctx, sizeof new_ctx)) return ST_ACCESS_VIOLATION;
    if (ret_length && !tt_poke_copy(ret_length, &str_off, sizeof str_off)) return ST_ACCESS_VIOLATION;
    return more ? ST_MORE_ENTRIES : ST_SUCCESS;
}

static NTSTATUS nt_NtOpenSymbolicLinkObject(HANDLE *out, ACCESS_MASK access, const OA *oa)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    if (TT_64) { HANDLE zero = NULL; if (!tt_poke_copy(out, &zero, sizeof zero)) return ST_ACCESS_VIOLATION; }   /* Win11 26100 zeroes *out on entry; WoW64: tt_wow64_out */
    OA oa_copy = {};
    std::u16string target;
    int dyn_link_id = -1;
    tt::Ref obj;
    int static_parent = -99;
    std::u16string static_name;
    if (NTSTATUS st = resolve_open_target(oa, true, oa_copy, nullptr, &target, &dyn_link_id, &obj, &static_parent, &static_name)) return st;
    ACCESS_MASK mapped = map_symlink_access(access) | (access & 0x01000000u);
    if ((mapped == 0x00800000u && !(access & 0x01000000u)) || (access & ~0xF30F0003u)) return ST_ACCESS_DENIED;
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
        return (NTSTATUS)0xC0000061;
    if (!obj) {
        if (dyn_link_id >= 100) {
            tt::ScopedFastRdLock l(dyn_ns_lock);
            auto &by_id = dyn_ns_by_id();
            auto it = by_id.find(dyn_link_id);
            if (it == by_id.end() || it->second.is_dir || !it->second.obj || !tt_object_try_ref(it->second.obj))
                return ST_OBJECT_NAME_NOT_FOUND;
            obj = tt::Ref(it->second.obj);
        } else {
            obj = tt::Ref(static_symlink_get_or_create(static_parent, static_name, target));
            if (!obj) return ST_NO_MEMORY;
        }
    }
    std::vector<BYTE> ex_sd;
    tt_object_sd_get_raw(obj.get(), &ex_sd);
    DWORD gsd = 0;
    if (DWORD ae = tt_sd_buf_access_check(ex_sd, TT_OBJ_CUSTOM, SYMLINK_KIND, access, &gsd))
        return ntobj_sec_err_to_nt(ae);
    if ((access & 0x02000000u) && gsd) mapped = gsd | 0x00800000u;
    return publish_new_handle(out, obj.release(), (oa_copy.Attributes & OBJ_INHERIT) ? 1u : 0u, mapped);
}
static WINAPI NTSTATUS tt_NtOpenSymbolicLinkObject(HANDLE *out, ACCESS_MASK access, const OA *oa) { return tt_wow64_out(nt_NtOpenSymbolicLinkObject(out, access, oa), out, oa); }

static WINAPI TT_NOSP NTSTATUS tt_NtQuerySymbolicLinkObject(HANDLE link_handle, UNICODE_STRING *link_target, ULONG *ret_length)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(link_target, sizeof(UNICODE_STRING), &pst)) return pst;
    UNICODE_STRING us;
    if (!tt_peek_copy(&us, link_target, sizeof us)) return ST_ACCESS_VIOLATION;
    if (us.MaximumLength && !tt_probe_write_range(us.Buffer, us.MaximumLength, &pst)) return pst;
    if (ret_length && !tt_probe_write_range(ret_length, sizeof(ULONG), &pst)) return pst;
    tt::Ref r;
    DWORD rights; if (NTSTATUS hst = tt_nt_ref_rights(link_handle, TT_OBJ_CUSTOM, r, &rights)) return hst;
    if (r->u.custom.kind != SYMLINK_KIND) return ST_OBJECT_TYPE_MISMATCH;
    if (!(rights & SYMBOLIC_LINK_QUERY)) return ST_ACCESS_DENIED;

    const std::u16string &target = ((const symlink_obj *)r->u.custom.data)->target;
    ULONG target_bytes = (ULONG)(target.size() * 2);
    ULONG full_len = target_bytes + 2;

    if (us.MaximumLength < full_len) {
        if (ret_length && !tt_poke_copy(ret_length, &full_len, sizeof full_len)) return ST_ACCESS_VIOLATION;
        return ST_BUFFER_TOO_SMALL;
    }
    WCHAR nul = 0;
    if ((target_bytes && !tt_poke_copy(us.Buffer, target.data(), target_bytes)) ||
        !tt_poke_copy((char *)us.Buffer + target_bytes, &nul, 2))
        return ST_ACCESS_VIOLATION;
    us.Length = (USHORT)target_bytes;
    if (!tt_poke_copy(link_target, &us, sizeof us)) return ST_ACCESS_VIOLATION;
    if (ret_length && !tt_poke_copy(ret_length, &full_len, sizeof full_len)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_NtSetInformationSymbolicLink(HANDLE link_handle, ULONG info_class,
                                                       const void *info, ULONG len)
{
    NTSTATUS pst = 0;
    if (len && !tt_probe_read_range(info, len, &pst)) return pst;
    tt::Ref r;
    DWORD granted; if (NTSTATUS hst = tt_nt_ref_rights(link_handle, TT_OBJ_CUSTOM, r, &granted)) return hst;
    if (r->u.custom.kind != SYMLINK_KIND) return ST_OBJECT_TYPE_MISMATCH;
    if (granted && !(granted & 0x0002u /* SYMBOLIC_LINK_SET */)) return ST_ACCESS_DENIED;

    auto *so = (symlink_obj *)r->u.custom.data;
    if (!so) return ST_INVALID_HANDLE;
    switch (info_class) {
    case 1: { /* SymbolicLinkGlobalInformation */
        if (len != sizeof(ULONG)) return (NTSTATUS)0xC0000004; /* STATUS_INFO_LENGTH_MISMATCH */
        if (!info) return STATUS_ACCESS_VIOLATION;
        ULONG v = 0;
        if (!tt_peek_copy(&v, info, sizeof v)) return ST_ACCESS_VIOLATION;
        __atomic_store_n(&so->global_info, v, __ATOMIC_RELEASE);
        return ST_SUCCESS;
    }
    case 2: { /* SymbolicLinkAccessMask */
        if (len != sizeof(ACCESS_MASK)) return (NTSTATUS)0xC0000004;
        if (!info) return STATUS_ACCESS_VIOLATION;
        ACCESS_MASK v = 0;
        if (!tt_peek_copy(&v, info, sizeof v)) return ST_ACCESS_VIOLATION;
        __atomic_store_n(&so->access_mask, v, __ATOMIC_RELEASE);
        return ST_SUCCESS;
    }
    default:
        return (NTSTATUS)0xC0000003; /* STATUS_INVALID_INFO_CLASS */
    }
}

/* kernel32: the session's \Sessions\<n>\BaseNamedObjects directory (a service's: \BaseNamedObjects) */
static WINAPI NTSTATUS tt_BaseGetNamedObjectDirectory(HANDLE *out)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    uint32_t sid = tt_session0 ? 0u : 1u;
    if (uint8_t *peb = tt_current_peb()) (void)tt_peek_u32(peb + PEB_SessionId, &sid);
    const size_t slot = sid == 0u ? 0u : 1u;
    static HANDLE dirs[2];   /* opened once per session target and kept, as kernel32 does */
    HANDLE d = __atomic_load_n(&dirs[slot], __ATOMIC_ACQUIRE);
    if (!d) {
        /* a service is in session 0: its directory is the global one (review 265 R-L1) */
        int target_dir = sid == 0u ? DIR_BNO_GLOBAL : DIR_BNO_SESS1;
        tt_object *o = static_dir_get_or_create(target_dir);
        if (!o) return ST_NO_MEMORY;
        __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
        tt::Ref o_hold(o);
        d = tt_handle_alloc_flags_access(o, 2u /* HANDLE_FLAG_PROTECT_FROM_CLOSE */, map_dir_access(0xF000F));
        if (!d) { tt_object_release(o); return ST_NO_MEMORY; }
        HANDLE expected = NULL;
        if (!__atomic_compare_exchange_n(&dirs[slot], &expected, d, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { tt_handle_close_if_force(d, o_hold.get()); d = expected; }
    }
    if (!tt_poke_copy(out, &d, sizeof d)) return STATUS_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

/* the trace line of a create or open call; its work is always_inline, as it was when it had one caller only: a call more would
 * cost the untraced way what the trace no longer does */
#define TRACE_OBJ(name, create) \
    [](NTSTATUS st, const void *ra, HANDLE *out, ACCESS_MASK access, const OA *oa, auto...) { if (tt_debug) tt_trace_obj_nt(name, oa, access, out, st, create, ra); }
#define TRACED_WORK static inline __attribute__((always_inline))

struct open_sync_desc { void **slot; const char *fn_name; const char *trace_name; };
typedef HANDLE (WINAPI *open_sync_fn_t)(DWORD, BOOL, const WCHAR *);
static WINAPI __attribute__((noinline)) NTSTATUS nt_open_sync_ms(HANDLE *out, ACCESS_MASK access, const OA *oa,
                                                                 const open_sync_desc *d)
{
    KeepLastError keep;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    std::u16string n; OA oa_copy = {};
    NTSTATUS st = object_name(oa, n, true, &oa_copy);
    if (st) return st;
    open_sync_fn_t fn = (open_sync_fn_t)tt_cached_builtin(d->slot, "kernel32", d->fn_name);
    return opened(fn(access, (oa_copy.Attributes & OBJ_INHERIT) != 0, wname(n)), out, access);
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS nt_open_sync_traced_ms(HANDLE *out, ACCESS_MASK access, const OA *oa,
                                                                              const open_sync_desc *d, const void *ra)
{
    NTSTATUS st = nt_open_sync_ms(out, access, oa, d);
    if (tt_debug) tt_trace_obj_nt(d->trace_name, oa, access, out, st, false, ra);
    return st;
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS ms_nt_ref_pseudo(HANDLE h, int want_type, tt_object **out)
{
    tt::Ref r;
    NTSTATUS st = tt_nt_ref(h, want_type, r);
    if (!st) *out = r.release();
    return st;
}
static inline __attribute__((always_inline)) NTSTATUS nt_ref_rights_ms(HANDLE h, int want_type, tt::Ref &out, DWORD *rights)
{
    *rights = 0;
    if (__builtin_expect(tt_is_pseudo_handle(h), 0)) {
        tt_object *p = nullptr;
        NTSTATUS st = ms_nt_ref_pseudo(h, want_type, &p);
        if (!st) out = tt::Ref(p);
        return st;
    }
    out = tt::Ref(tt_handle_get_ms(h, 0, rights));
    if (!out) return ST_INVALID_HANDLE;
    if (want_type && out->type != want_type) { out = tt::Ref(); return ST_OBJECT_TYPE_MISMATCH; }
    return ST_SUCCESS;
}

enum create_sync_kind { CSYNC_EVENT = 0, CSYNC_MUTANT, CSYNC_SEMAPHORE, CSYNC_TIMER };
static const char *const create_sync_names[4] = { "NtCreateEvent", "NtCreateMutant", "NtCreateSemaphore", "NtCreateTimer" };
static inline HANDLE create_sync_call_ms(create_sync_kind kind, SA *sa, const WCHAR *name, ACCESS_MASK access, LONG a1, LONG a2)
{
    switch (kind) {
    case CSYNC_EVENT: {
        API_MS(ce, "kernel32", CreateEventExW, HANDLE (WINAPI *CreateEventExW_t)(void *, const WCHAR *, DWORD, DWORD));
        return ce(sa, name, (a1 == 0 ? 1u : 0u) | (a2 ? 2u : 0u), access);
    }
    case CSYNC_MUTANT: {
        API_MS(cm, "kernel32", CreateMutexExW, HANDLE (WINAPI *CreateMutexExW_t)(void *, const WCHAR *, DWORD, DWORD));
        return cm(sa, name, a1 ? 1u : 0u, access);
    }
    case CSYNC_SEMAPHORE: {
        API_MS(cs, "kernel32", CreateSemaphoreExW, HANDLE (WINAPI *CreateSemaphoreExW_t)(void *, LONG, LONG, const WCHAR *, DWORD, DWORD));
        return cs(sa, a1, a2, name, 0, access);
    }
    default: {
        API_MS(ct, "kernel32", CreateWaitableTimerExW, HANDLE (WINAPI *CreateWaitableTimerExW_t)(void *, const WCHAR *, DWORD, DWORD));
        return ct(sa, name, a1 == 0 ? 1u : 0u, access);
    }
    }
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS created_err_ms(void)
{
    return created(NULL, nullptr, nullptr, 1);
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS created_close_av_ms(HANDLE h)
{
    tt::Ref r = tt::handle(h, 0);
    if (r) tt_handle_close_if(h, r.get());
    return ST_ACCESS_VIOLATION;
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS nt_create_sync_slow_ms(create_sync_kind kind, HANDLE *out,
                                                                              ACCESS_MASK access, const OA *oa_copy,
                                                                              LONG a1, LONG a2)
{
    KeepLastError keep;
    std::u16string n;
    NTSTATUS st = new_object_name_parsed(*oa_copy, access, n);
    if (st) return st;
    if ((oa_copy->Attributes & 0x10 /* OBJ_PERMANENT */) && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
        return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    NTSTATUS pst = 0;
    if (oa_copy->SecurityDescriptor && !obj_probe_sd(oa_copy->SecurityDescriptor, &pst)) return pst;
    SA sa = sa_of(oa_copy);
    HANDLE h; { NoOpenIfGuard ng(oa_copy); h = create_sync_call_ms(kind, &sa, wname(n), access, a1, a2); }
    return created(h, oa_copy, out, access);
}
static WINAPI __attribute__((noinline)) TT_NOSP NTSTATUS nt_create_sync_ms(create_sync_kind kind, HANDLE *out,
                                                                           ACCESS_MASK access, const OA *oa,
                                                                           LONG a1, LONG a2)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    if (kind == CSYNC_EVENT) {
        if (a1 != 0 && a1 != 1) return ST_INVALID_PARAMETER;
    } else if (kind == CSYNC_SEMAPHORE) {
        if (a2 <= 0 || a1 < 0 || a1 > a2) return ST_INVALID_PARAMETER;
    } else if (kind == CSYNC_TIMER) {
        if (a1 != 0 && a1 != 1) return (NTSTATUS)0xC00000F2;   /* STATUS_INVALID_PARAMETER_4 */
    }
    OA oa_copy = {};
    if (oa) {
        if (tt_oa_misaligned(oa)) return (NTSTATUS)0x80000002;
        if (!tt_probe_read_range(oa, sizeof(OA), &pst)) return pst;
        if (!tt_peek_copy(&oa_copy, oa, sizeof oa_copy)) return ST_ACCESS_VIOLATION;
        if (!tt_oa_header_ok(oa_copy.Length, oa_copy.Attributes)) return ST_INVALID_PARAMETER;
        if (oa_copy.ObjectName || oa_copy.RootDirectory || oa_copy.SecurityDescriptor ||
            (oa_copy.Attributes & 0x10 /* OBJ_PERMANENT */))
            return nt_create_sync_slow_ms(kind, out, access, &oa_copy, a1, a2);
    }
    KeepLastError keep;
    SA sa = { sizeof(SA), NULL, oa && (oa_copy.Attributes & OBJ_INHERIT) != 0 };
    HANDLE h;
    {
        NoOpenIfGuard ng(oa ? &oa_copy : nullptr);
        h = create_sync_call_ms(kind, &sa, nullptr, access, a1, a2);
    }
    if (__builtin_expect(!h, 0)) return created_err_ms();
    if (__builtin_expect(!tt_poke_copy(out, &h, sizeof h), 0)) return created_close_av_ms(h);
    return ST_SUCCESS;
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS nt_create_sync_traced_ms(create_sync_kind kind, HANDLE *out,
                                                                                ACCESS_MASK access, const OA *oa,
                                                                                LONG a1, LONG a2, const void *ra)
{
    NTSTATUS st = nt_create_sync_ms(kind, out, access, oa, a1, a2);
    if (tt_debug) tt_trace_obj_nt(create_sync_names[kind], oa, access, out, st, true, ra);
    return st;
}

/* ================================================================== events */

static WINAPI TT_NOSP NTSTATUS tt_NtCreateEvent(HANDLE *out, ACCESS_MASK access, const OA *oa, int type, BOOLEAN initial)
{
    NTSTATUS st = __builtin_expect(tt_syscall_record, 0)
        ? nt_create_sync_traced_ms(CSYNC_EVENT, out, access, oa, type, (LONG)(unsigned char)initial, __builtin_return_address(0))
        : nt_create_sync_ms(CSYNC_EVENT, out, access, oa, type, (LONG)(unsigned char)initial);
    return tt_wow64_out(st, out, oa);
}
static void *open_event_slot;
static const open_sync_desc open_event_desc = { &open_event_slot, "OpenEventW", "NtOpenEvent" };
static WINAPI TT_NOSP NTSTATUS tt_NtOpenEvent(HANDLE *out, ACCESS_MASK access, const OA *oa)
{
    NTSTATUS st = __builtin_expect(tt_syscall_record, 0)
        ? nt_open_sync_traced_ms(out, access, oa, &open_event_desc, __builtin_return_address(0))
        : nt_open_sync_ms(out, access, oa, &open_event_desc);
    return tt_wow64_out(st, out, oa);
}
static WINAPI TT_NOSP NTSTATUS tt_NtSetEvent(HANDLE h, LONG *prev) { return tt_nt_event_op(h, 0, prev); }
static WINAPI TT_NOSP NTSTATUS tt_NtResetEvent(HANDLE h, LONG *prev) { return tt_nt_event_op(h, 1, prev); }
static WINAPI TT_NOSP NTSTATUS tt_NtClearEvent(HANDLE h) { return tt_nt_event_op(h, 1, NULL); }
static WINAPI TT_NOSP NTSTATUS tt_NtPulseEvent(HANDLE h, LONG *prev) { return tt_nt_event_op(h, 2, prev); }
static WINAPI TT_NOSP NTSTATUS tt_NtSetEventBoostPriority(HANDLE h) { return tt_nt_event_op(h, 0, NULL); }
static WINAPI __attribute__((noinline, cold)) void sock_ev_flush_ms(tt_object *o) { tt_sock_ev_flush(o); }
static WINAPI __attribute__((noinline, cold)) void query_event_shared_ms(tt_object *o, LONG out[2])
{
    tt_obj_lock(o); tt_shobj_lock(o);
    out[0] = tt_evs(o)->manual ? 0 : 1;
    out[1] = (LONG)tt_evs(o)->signaled;
    tt_shobj_unlock(o); tt_obj_unlock(o);
}
/* EventBasicInformation: { EVENT_TYPE EventType; LONG EventState; } */
static WINAPI TT_NOSP NTSTATUS tt_NtQueryEvent(HANDLE h, int cls, void *buf, ULONG len, ULONG *ret)
{
    if (cls != 0) return ST_INVALID_INFO_CLASS;
    if (len != 8) return ST_INFO_LENGTH_MISMATCH;
    NTSTATUS pst = 0;
    if (buf && !tt_probe_write_aligned(buf, 8, 4, &pst)) return pst;
    if (ret && !tt_probe_write_aligned(ret, sizeof(ULONG), 4, &pst)) return pst;
    DWORD rights; tt::Ref r; NTSTATUS st = nt_ref_rights_ms(h, TT_OBJ_EVENT, r, &rights);
    if (st) return st;
    if (rights && !(rights & 0x1 /* EVENT_QUERY_STATE */)) return ST_ACCESS_DENIED;
    if (!buf) return ST_ACCESS_VIOLATION;
    if (__builtin_expect(__atomic_load_n(&r->sock_ev_dirty, __ATOMIC_ACQUIRE) != 0, 0)) sock_ev_flush_ms(r.get());
    LONG out[2];
    bool got_local = false;
    if (__builtin_expect(!__atomic_load_n(&r->sh, __ATOMIC_ACQUIRE), 1)) {
        bool man = r->u.event.manual;
        bool sig = __atomic_load_n(&r->u.event.signaled, __ATOMIC_ACQUIRE);
        if (__builtin_expect(!__atomic_load_n(&r->sh, __ATOMIC_ACQUIRE), 1)) {
            out[0] = man ? 0 : 1;
            out[1] = (LONG)sig;
            got_local = true;
        }
    }
    if (__builtin_expect(!got_local, 0)) query_event_shared_ms(r.get(), out);
    if (!tt_poke_copy(buf, out, sizeof out)) return ST_ACCESS_VIOLATION;
    if (ret) { ULONG sz = 8; if (!tt_poke_copy(ret, &sz, sizeof sz)) return ST_ACCESS_VIOLATION; }
    return ST_SUCCESS;
}

/* ================================================================== mutants */

static WINAPI TT_NOSP NTSTATUS tt_NtCreateMutant(HANDLE *out, ACCESS_MASK access, const OA *oa, BOOLEAN owner)
{
    NTSTATUS st = __builtin_expect(tt_syscall_record, 0)
        ? nt_create_sync_traced_ms(CSYNC_MUTANT, out, access, oa, (LONG)(unsigned char)owner, 0, __builtin_return_address(0))
        : nt_create_sync_ms(CSYNC_MUTANT, out, access, oa, (LONG)(unsigned char)owner, 0);
    return tt_wow64_out(st, out, oa);
}
static void *open_mutant_slot;
static const open_sync_desc open_mutant_desc = { &open_mutant_slot, "OpenMutexW", "NtOpenMutant" };
static WINAPI TT_NOSP NTSTATUS tt_NtOpenMutant(HANDLE *out, ACCESS_MASK access, const OA *oa)
{
    NTSTATUS st = __builtin_expect(tt_syscall_record, 0)
        ? nt_open_sync_traced_ms(out, access, oa, &open_mutant_desc, __builtin_return_address(0))
        : nt_open_sync_ms(out, access, oa, &open_mutant_desc);
    return tt_wow64_out(st, out, oa);
}
/* MUTANT_BASIC_INFORMATION.CurrentCount: 1 free, 0 owned once, -(n-1) owned n times */
static WINAPI __attribute__((noinline, cold)) void mutant_state(tt_object *o, LONG *count, bool *mine, bool *abandoned)
{
    tt_obj_lock(o); tt_shobj_lock(o);
    tt_mutex_state *m = tt_mxs(o);
    *count = m->owner ? 1 - (LONG)m->recursion : 1;
    *mine = m->owner && m->owner == tt_current()->tid;
    *abandoned = m->abandoned;
    tt_shobj_unlock(o); tt_obj_unlock(o);
}
static WINAPI __attribute__((noinline, cold)) pid_t query_mutant_owner_shared_ms(tt_object *o)
{
    tt_obj_lock(o); tt_shobj_lock(o);
    pid_t own = tt_mxs(o)->owner;
    tt_shobj_unlock(o); tt_obj_unlock(o);
    return own;
}
static WINAPI __attribute__((noinline, cold)) DWORD query_mutant_win_pid_ms(void) { return tt_win_id(getpid()); }
static WINAPI TT_NOSP NTSTATUS tt_NtReleaseMutant(HANDLE h, LONG *prev) { return tt_nt_release_mutant(h, prev); }
static WINAPI TT_NOSP NTSTATUS tt_NtQueryMutant(HANDLE h, int cls, void *buf, ULONG len, ULONG *ret)
{
    if (cls != 0 && cls != 1) return ST_INVALID_INFO_CLASS;
    ULONG need = cls == 0 ? 8u : (ULONG)(2 * sizeof(void *));   /* MutantBasicInformation (8) / MutantOwnerInformation (CLIENT_ID) */
    NTSTATUS pst = 0;
    if (ret && !tt_probe_write_aligned(ret, sizeof(ULONG), 4, &pst)) return pst;
    if (len != need) {
#if !TT_64
        if (cls == 1 && ret) { ULONG w = 0xFFFFFFF8u; (void)tt_poke_copy(ret, &w, sizeof w); }
#endif
        return ST_INFO_LENGTH_MISMATCH;
    }
    if (buf && !tt_probe_write_aligned(buf, need, 4, &pst)) return pst;
    DWORD rights; tt::Ref r; NTSTATUS st = nt_ref_rights_ms(h, TT_OBJ_MUTEX, r, &rights);
    if (st) return st;
    if (rights && !(rights & 0x1 /* MUTANT_QUERY_STATE */)) return ST_ACCESS_DENIED;
    if (!buf) return ST_ACCESS_VIOLATION;
    if (cls == 1) {
        ULONG_PTR cid[2] = { 0, 0 };
        pid_t own = 0;
        bool got_local = false;
        if (__builtin_expect(!__atomic_load_n(&r->sh, __ATOMIC_ACQUIRE), 1)) {
            own = __atomic_load_n(&r->u.mutex.owner, __ATOMIC_ACQUIRE);
            got_local = !__atomic_load_n(&r->sh, __ATOMIC_ACQUIRE);
        }
        if (__builtin_expect(!got_local, 0)) own = query_mutant_owner_shared_ms(r.get());
        if (own) {
            cid[0] = query_mutant_win_pid_ms();
            cid[1] = tt_win_id(own);
        }
        if (!tt_poke_copy(buf, cid, sizeof cid)) return ST_ACCESS_VIOLATION;
        if (ret && !tt_poke_copy(ret, &need, sizeof need)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    LONG count = 1; bool mine = false, ab = false;
    bool got_local = false;
    if (__builtin_expect(!__atomic_load_n(&r->sh, __ATOMIC_ACQUIRE), 1)) {
        pid_t own = __atomic_load_n(&r->u.mutex.owner, __ATOMIC_ACQUIRE);
        if (own == 0) {
            bool ab0 = __atomic_load_n(&r->u.mutex.abandoned, __ATOMIC_ACQUIRE);
            if (__atomic_load_n(&r->u.mutex.owner, __ATOMIC_ACQUIRE) == 0 && !__atomic_load_n(&r->sh, __ATOMIC_ACQUIRE)) {
                count = 1; mine = false; ab = ab0; got_local = true;
            }
        } else if (own == tt_current()->tid) {
            DWORD rec = __atomic_load_n(&r->u.mutex.recursion, __ATOMIC_RELAXED);
            bool ab0 = __atomic_load_n(&r->u.mutex.abandoned, __ATOMIC_RELAXED);
            if (!__atomic_load_n(&r->sh, __ATOMIC_ACQUIRE)) {
                count = 1 - (LONG)rec; mine = true; ab = ab0; got_local = true;
            }
        }
    }
    if (__builtin_expect(!got_local, 0)) mutant_state(r.get(), &count, &mine, &ab);
    /* Write only the 3 fields of MUTANT_BASIC_INFORMATION, leaving the 2 trailing padding bytes untouched (Win11). */
    BYTE out6[6];
    memcpy(out6, &count, sizeof count);
    out6[4] = (BOOLEAN)mine;
    out6[5] = (BOOLEAN)ab;
    if (!tt_poke_copy(buf, out6, sizeof out6)) return ST_ACCESS_VIOLATION;
    if (ret && !tt_poke_copy(ret, &need, sizeof need)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

/* ================================================================== semaphores */

static WINAPI TT_NOSP NTSTATUS tt_NtCreateSemaphore(HANDLE *out, ACCESS_MASK access, const OA *oa, LONG init, LONG max)
{
    NTSTATUS st = __builtin_expect(tt_syscall_record, 0)
        ? nt_create_sync_traced_ms(CSYNC_SEMAPHORE, out, access, oa, init, max, __builtin_return_address(0))
        : nt_create_sync_ms(CSYNC_SEMAPHORE, out, access, oa, init, max);
    return tt_wow64_out(st, out, oa);
}
static void *open_semaphore_slot;
static const open_sync_desc open_semaphore_desc = { &open_semaphore_slot, "OpenSemaphoreW", "NtOpenSemaphore" };
static WINAPI TT_NOSP NTSTATUS tt_NtOpenSemaphore(HANDLE *out, ACCESS_MASK access, const OA *oa)
{
    NTSTATUS st = __builtin_expect(tt_syscall_record, 0)
        ? nt_open_sync_traced_ms(out, access, oa, &open_semaphore_desc, __builtin_return_address(0))
        : nt_open_sync_ms(out, access, oa, &open_semaphore_desc);
    return tt_wow64_out(st, out, oa);
}
static WINAPI TT_NOSP NTSTATUS tt_NtReleaseSemaphore(HANDLE h, LONG n, LONG *prev) { return tt_nt_release_semaphore(h, n, prev); }
static WINAPI TT_NOSP NTSTATUS tt_NtQuerySemaphore(HANDLE h, int cls, void *buf, ULONG len, ULONG *ret)
{
    NTSTATUS pst = 0;
#if !TT_64
    /* WoW64 whNtQuerySemaphore validates class before probing; x64 ntoskrnl probes buf (8B) first. */
    if (cls != 0) return ST_INVALID_INFO_CLASS;
#endif
    /* Win11 26100 unconditionally probes 8B buf (even NULL / len=0) before class/len/handle (Sweep 2 / wave_935). */
    if (!tt_probe_write_aligned(buf, 8, 4, &pst)) return pst;
    if (ret && !tt_probe_write_aligned(ret, sizeof(ULONG), 4, &pst)) return pst;
#if TT_64
    if (cls != 0) return ST_INVALID_INFO_CLASS;
#endif
    if (len != 8) return ST_INFO_LENGTH_MISMATCH;
    DWORD rights; tt::Ref r; NTSTATUS st = tt_nt_ref_rights(h, TT_OBJ_SEMAPHORE, r, &rights);
    if (st) return st;
    if (rights && !(rights & 0x1 /* SEMAPHORE_QUERY_STATE */)) return ST_ACCESS_DENIED;
    LONG out[2];
    bool got_local = false;
    if (__builtin_expect(!__atomic_load_n(&r->sh, __ATOMIC_ACQUIRE), 1)) {
        LONG cnt = __atomic_load_n(&r->u.sem.count, __ATOMIC_ACQUIRE);
        LONG mx = __atomic_load_n(&r->u.sem.max, __ATOMIC_RELAXED);
        if (__builtin_expect(!__atomic_load_n(&r->sh, __ATOMIC_ACQUIRE), 1)) {
            out[0] = cnt;
            out[1] = mx;
            got_local = true;
        }
    }
    if (!got_local) {
        tt_obj_lock(r.get()); tt_shobj_lock(r.get());
        out[0] = tt_sms(r)->count;
        out[1] = tt_sms(r)->max;
        tt_shobj_unlock(r.get()); tt_obj_unlock(r.get());
    }
    if (!tt_poke_copy(buf, out, sizeof out)) return ST_ACCESS_VIOLATION;
    if (ret) { ULONG sz = 8; if (!tt_poke_copy(ret, &sz, sizeof sz)) return ST_ACCESS_VIOLATION; }
    return ST_SUCCESS;
}

/* ================================================================== timers */

static WINAPI TT_NOSP NTSTATUS tt_NtCreateTimer(HANDLE *out, ACCESS_MASK access, const OA *oa, int type)
{
    NTSTATUS st = __builtin_expect(tt_syscall_record, 0)
        ? nt_create_sync_traced_ms(CSYNC_TIMER, out, access, oa, type, 0, __builtin_return_address(0))
        : nt_create_sync_ms(CSYNC_TIMER, out, access, oa, type, 0);
    return tt_wow64_out(st, out, oa);
}
static void *open_timer_slot;
static const open_sync_desc open_timer_desc = { &open_timer_slot, "OpenWaitableTimerW", "NtOpenTimer" };
static WINAPI TT_NOSP NTSTATUS tt_NtOpenTimer(HANDLE *out, ACCESS_MASK access, const OA *oa)
{
    NTSTATUS st = __builtin_expect(tt_syscall_record, 0)
        ? nt_open_sync_traced_ms(out, access, oa, &open_timer_desc, __builtin_return_address(0))
        : nt_open_sync_ms(out, access, oa, &open_timer_desc);
    return tt_wow64_out(st, out, oa);
}
static WINAPI __attribute__((noinline)) bool timer_signaled(tt_object *o) { extern void tt_timer_look(tt_object *o); tt_timer_look(o); /* (sync.cpp) */ tt_obj_lock(o); tt_shobj_lock(o); bool s = tt_tms(o)->signaled; tt_shobj_unlock(o); tt_obj_unlock(o); return s; }
static WINAPI __attribute__((noinline, cold)) NTSTATUS ms_timer_no_nt(tt_object *o) { extern NTSTATUS tt_timer_no_nt(tt_object *o); return tt_timer_no_nt(o); }
/* the APC routine has the PTIMERAPCROUTINE signature; period in ms */
static WINAPI __attribute__((noinline)) TT_NOSP NTSTATUS nt_set_timer_impl(HANDLE h, int64_t due_val, void *apc, void *ctx, BOOLEAN resume, LONG period, BOOLEAN *prev)
{
    NTSTATUS st = 0;
    if (prev && !tt_probe_write_range(prev, sizeof(BOOLEAN), &st)) return st;
    if (period < 0) return ST_INVALID_PARAMETER;
    KeepLastError keep;
    DWORD rights; tt::Ref r; st = nt_ref_rights_ms(h, TT_OBJ_TIMER, r, &rights);
    if (st) return st;
    if (__builtin_expect(r->u.timer.is_ir_timer, 0)) return ms_timer_no_nt(r.get());   /* sync.cpp */
    if (rights && !(rights & 0x2 /* TIMER_MODIFY_STATE */)) return ST_ACCESS_DENIED;
    bool was = prev ? timer_signaled(r.get()) : false;
    API_MS(swt, "kernel32", SetWaitableTimer, BOOL (WINAPI *SetWaitableTimer_t)(HANDLE, const LONGLONG *, LONG, void *, void *, BOOL));
    LONGLONG local_due = (LONGLONG)due_val;
    if (!swt(h, &local_due, period, apc, ctx, FALSE)) return tt_get_last_error() == ERROR_ACCESS_DENIED ? ST_ACCESS_DENIED : ST_INVALID_PARAMETER;
    if (prev) { BOOLEAN b = was ? 1 : 0; if (!tt_poke_copy(prev, &b, sizeof b)) return ST_ACCESS_VIOLATION; }
    return resume ? (NTSTATUS)0x40000025 /* STATUS_TIMER_RESUME_IGNORED: no wake from suspend */ : ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_NtSetTimer(HANDLE h, const LONGLONG *due, void *apc, void *ctx, BOOLEAN resume, LONG period, BOOLEAN *prev)
{
    int64_t due_val = 0; NTSTATUS st = 0;
    if (!tt_probe_read_i64(due, &due_val, &st)) return st;
    return nt_set_timer_impl(h, due_val, apc, ctx, resume, period, prev);
}
static WINAPI TT_NOSP NTSTATUS tt_NtCancelTimer(HANDLE h, BOOLEAN *state)
{
    NTSTATUS pst = 0;
    if (state && !tt_probe_write_range(state, sizeof(BOOLEAN), &pst)) return pst;
    KeepLastError keep;
    DWORD rights; tt::Ref r; NTSTATUS st = nt_ref_rights_ms(h, TT_OBJ_TIMER, r, &rights);
    if (st) return st;
    if (__builtin_expect(r->u.timer.is_ir_timer, 0)) return ms_timer_no_nt(r.get());   /* sync.cpp */
    if (rights && !(rights & 0x2 /* TIMER_MODIFY_STATE */)) return ST_ACCESS_DENIED;
    extern WINAPI bool tt_timer_cancel(tt_object *o);   /* sync.cpp */
    BOOLEAN b = tt_timer_cancel(r.get()) ? 1 : 0;
    if (state && !tt_poke_copy(state, &b, sizeof b)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
static WINAPI __attribute__((noinline, cold)) void timer_look_ms(tt_object *o) { extern void tt_timer_look(tt_object *o); tt_timer_look(o); }
static WINAPI __attribute__((noinline)) int64_t mono_ns_ms(void) { return mono_ns(); }
static WINAPI __attribute__((noinline, cold)) void query_timer_shared_ms(tt_object *o, bool *armed, bool *sig, int64_t *due, int64_t *now)
{
    tt_obj_lock(o); tt_shobj_lock(o);
    tt_timer_state *ts = tt_tms(o);
    *armed = ts->armed; *sig = ts->signaled; *due = ts->due;
    tt_shobj_unlock(o); tt_obj_unlock(o);
    *now = mono_ns();
}
/* TimerBasicInformation: { LARGE_INTEGER RemainingTime; BOOLEAN TimerState; } (16 bytes) */
static WINAPI TT_NOSP NTSTATUS tt_NtQueryTimer(HANDLE h, int cls, void *buf, ULONG len, ULONG *ret)
{
    if (cls != 0) return ST_INVALID_INFO_CLASS;
    if (len != 16) return ST_INFO_LENGTH_MISMATCH;
    NTSTATUS pst = 0;
    if (buf && !tt_probe_write_aligned(buf, 16, 4, &pst)) return pst;
    if (ret && !tt_probe_write_aligned(ret, sizeof(ULONG), 4, &pst)) return pst;
    DWORD rights; tt::Ref r; NTSTATUS st = nt_ref_rights_ms(h, TT_OBJ_TIMER, r, &rights);
    if (st) return st;
    if (r->u.timer.is_ir_timer) return ST_OBJECT_TYPE_MISMATCH;
    if (rights && !(rights & 0x1 /* TIMER_QUERY_STATE */)) return ST_ACCESS_DENIED;
    if (!buf) return ST_ACCESS_VIOLATION;
    if (__builtin_expect(__atomic_load_n(&r->sock_ev_dirty, __ATOMIC_ACQUIRE) != 0, 0))
        timer_look_ms(r.get());
    bool armed = false, sig = false;
    int64_t due = 0;
    bool got_local = false;
    if (__builtin_expect(!__atomic_load_n(&r->sh, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&r->u.timer.st.armed, __ATOMIC_ACQUIRE), 1)) {
        bool s0 = __atomic_load_n(&r->u.timer.st.signaled, __ATOMIC_ACQUIRE);
        if (!__atomic_load_n(&r->u.timer.st.armed, __ATOMIC_ACQUIRE) &&
            !__atomic_load_n(&r->sh, __ATOMIC_ACQUIRE)) {
            armed = false; sig = s0; due = 0; got_local = true;
        }
    }
    int64_t now = 0;
    if (__builtin_expect(got_local, 1)) now = mono_ns_ms();
    else query_timer_shared_ms(r.get(), &armed, &sig, &due, &now);
    /* due time minus interrupt time; the due time of a timer that does not run (never set, expired, cancelled) is 0 (Windows 11
     * 26100, q1440.timer.*: "minus_the_uptime"; bug: 0 after it had expired or was cancelled) */
    int64_t left = (due - now) / 100;
    LONGLONG rem = !armed ? -(LONGLONG)(now / 100) : left > 0 ? left : 0;
    BYTE out9[9];
    memcpy(out9, &rem, sizeof rem);
    out9[8] = (BOOLEAN)sig;
    if (!tt_poke_copy(buf, out9, sizeof out9)) return ST_ACCESS_VIOLATION;
    if (ret) { ULONG sz = 16; if (!tt_poke_copy(ret, &sz, sizeof sz)) return ST_ACCESS_VIOLATION; }
    return ST_SUCCESS;
}

/* ---- Timer2 / IRTimer syscalls (Windows 10 ntdll) ---- */
struct T2_SET_PARAMETERS_ { ULONG Version; ULONG Reserved; LONGLONG NoWakeTolerance; };
struct T2_CANCEL_PARAMETERS_ { ULONG Version; ULONG Reserved; };
static_assert(sizeof(T2_SET_PARAMETERS_) == 16, "T2_SET_PARAMETERS size");
static_assert(sizeof(T2_CANCEL_PARAMETERS_) == 8, "T2_CANCEL_PARAMETERS size");

static NTSTATUS nt_create_timer2_impl(HANDLE *out, void *reserved1, const OA *oa, ULONG attrs, ACCESS_MASK access)
{
    KeepLastError keep;
    NTSTATUS pst = 0;
    if (!TT_64 && out) {
        /* Win11 26100 WoW64 writes zeroed out-handle whenever out != NULL even on Reserved1 error. */
        if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
        HANDLE zero = NULL;
        if (!tt_poke_copy(out, &zero, sizeof zero)) return ST_ACCESS_VIOLATION;
    }
    if (reserved1 != NULL) return (NTSTATUS)0xC00000F0u; /* STATUS_INVALID_PARAMETER_2 */
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    /* Valid EX_TIMER_* attributes on Windows 10: EX_TIMER_NOTIFICATION (0x80000000: set = manual-reset,
     * clear = synchronization/auto-reset), EX_TIMER_HIGH_RESOLUTION (0x4), EX_TIMER_NO_WAKE (0x8);
     * HIGH_RESOLUTION and NO_WAKE are mutually exclusive. */
    if ((attrs & ~0x8000000Cu) || ((attrs & 0xCu) == 0xCu)) return ST_INVALID_PARAMETER;
    std::u16string n; OA oa_copy = {};
    if (oa) {
        if (!tt_probe_read_range(oa, sizeof(OA), &pst)) return pst;
        if (!tt_peek_copy(&oa_copy, oa, sizeof oa_copy)) return ST_ACCESS_VIOLATION;
        if (!tt_oa_header_ok(oa_copy.Length, oa_copy.Attributes)) return ST_INVALID_PARAMETER;
        NTSTATUS st = object_name(oa, n, false, &oa_copy);
        if (st) return st;
        if (oa_copy.SecurityDescriptor && !obj_probe_sd(oa_copy.SecurityDescriptor, &pst)) return pst;
    }
    if (oa && (oa_copy.Attributes & 0x10 /* OBJ_PERMANENT */) && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
        return (NTSTATUS)0xC0000061;
    if (access & ~0xF31F0003u) return ST_ACCESS_DENIED;
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
        return (NTSTATUS)0xC0000061;
    SA sa = sa_of(oa ? &oa_copy : nullptr);
    bool manual = (attrs & 0x80000000u) != 0;   /* EX_TIMER_NOTIFICATION: manual-reset, else synchronization */
    HANDLE h;
    { NoOpenIfGuard ng(oa ? &oa_copy : nullptr); h = tt_timer2_create(&sa, manual, wname(n), access); }
    return created(h, oa ? &oa_copy : nullptr, out, access);
}
static void trace_create_timer2(NTSTATUS st, const void *ra, HANDLE *out, void *, const OA *oa, ULONG, ACCESS_MASK access)
{
    if (tt_debug) tt_trace_obj_nt("NtCreateTimer2", oa, access, out, st, true, ra);
}
static WINAPI NTSTATUS tt_NtCreateTimer2(HANDLE *out, void *reserved1, const OA *oa, ULONG attrs, ACCESS_MASK access)
{
    return TT_TRACED(nt_create_timer2_impl, trace_create_timer2, out, reserved1, oa, attrs, access);
}
static WINAPI NTSTATUS tt_NtCreateIRTimer(HANDLE *out, void *timer_id, ACCESS_MASK access)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    if (!TT_64) {
        HANDLE zero = NULL;
        if (!tt_poke_copy(out, &zero, sizeof zero)) return ST_ACCESS_VIOLATION;
    }
    /* Win11 26100: TimerId (arg 2) is required; NULL returns STATUS_INVALID_PARAMETER. */
    if (!timer_id) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(timer_id, sizeof(ULONG), &pst)) return pst;
    return nt_create_timer2_impl(out, NULL, NULL, 0, access);
}
static WINAPI __attribute__((noinline)) void ms_timer2_set(tt_object *o, int64_t due, int64_t period) { tt_timer2_set(o, due, period); }
static WINAPI __attribute__((noinline)) void ms_timer2_cancel(tt_object *o) { tt_timer2_cancel(o); }
static WINAPI TT_NOSP NTSTATUS tt_NtSetTimer2(HANDLE h, const LONGLONG *due, const LONGLONG *period, const T2_SET_PARAMETERS_ *params)
{
    int64_t due_val = 0, period_val = 0;
    NTSTATUS st = 0;
    if (!tt_probe_read_i64(due, &due_val, &st)) return st;
    if (period && !tt_probe_read_i64(period, &period_val, &st)) return st;
    if (params) {
        if (!tt_probe_read_range(params, sizeof *params, &st)) return st;
        T2_SET_PARAMETERS_ p;
        if (!tt_peek_copy(&p, params, sizeof p)) return ST_ACCESS_VIOLATION;
        /* Win11 26100: Version must be 0, Reserved is ignored padding, NoWakeTolerance >= 0 or -1. */
        if (p.Version != 0 || (p.NoWakeTolerance < 0 && p.NoWakeTolerance != -1))
            return (NTSTATUS)0xC00000F1; /* STATUS_INVALID_PARAMETER_3 */
    }
    if (period_val < 0) return ST_INVALID_PARAMETER;
    tt::Ref r;
    DWORD rights; st = nt_ref_rights_ms(h, TT_OBJ_TIMER, r, &rights);
    if (st) return st;
    if (!r->u.timer.is_ir_timer) return ST_OBJECT_TYPE_MISMATCH;
    if (rights && !(rights & 0x2u /* TIMER_MODIFY_STATE */)) return ST_ACCESS_DENIED;
    ms_timer2_set(r.get(), due_val, period_val);
    return ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_NtCancelTimer2(HANDLE h, const T2_CANCEL_PARAMETERS_ *params)
{
    NTSTATUS st = 0;
    if (params) {
        if (!tt_probe_read_range(params, sizeof *params, &st)) return st;
        T2_CANCEL_PARAMETERS_ p;
        if (!tt_peek_copy(&p, params, sizeof p)) return ST_ACCESS_VIOLATION;
        if (p.Version != 0 || p.Reserved != 0) return ST_INVALID_PARAMETER;
    }
    tt::Ref r;
    DWORD rights; st = nt_ref_rights_ms(h, TT_OBJ_TIMER, r, &rights);
    if (st) return st;
    if (!r->u.timer.is_ir_timer) return ST_OBJECT_TYPE_MISMATCH;
    if (rights && !(rights & 0x2u /* TIMER_MODIFY_STATE */)) return ST_ACCESS_DENIED;
    ms_timer2_cancel(r.get());
    return ST_SUCCESS;
}
/* NtSetIRTimer: arms an IRTimer once at DueTime (no period); no DueTime cancels it. DueTime is probed before the
 * handle, as NtSetTimer2's */
static WINAPI TT_NOSP NTSTATUS tt_NtSetIRTimer(HANDLE h, const LONGLONG *due)
{
    int64_t due_val = 0;
    NTSTATUS st = 0;
    if (due && !tt_probe_read_i64(due, &due_val, &st)) return st;
    tt::Ref r;
    DWORD rights; st = nt_ref_rights_ms(h, TT_OBJ_TIMER, r, &rights);
    if (st) return st;
    if (!r->u.timer.is_ir_timer) return ST_OBJECT_TYPE_MISMATCH;
    if (rights && !(rights & 0x2u /* TIMER_MODIFY_STATE */)) return ST_ACCESS_DENIED;
    if (due) ms_timer2_set(r.get(), due_val, 0);
    else ms_timer2_cancel(r.get());
    return ST_SUCCESS;
}
/* NtSetTimerEx(TimerSetCoalescableTimer = 0): NtSetTimer with a TIMER_SET_COALESCABLE_TIMER_INFO. The tolerable
 * delay only lets Windows batch expiries (the timer fires on time here); a WakeContext asks to resume the system,
 * which NtSetTimer answers with STATUS_TIMER_RESUME_IGNORED. */
struct TIMER_SET_COALESCABLE_TIMER_INFO_ {
    alignas(8) LONGLONG DueTime;
    void *TimerApcRoutine;
    void *TimerContext;
    void *WakeContext;           /* COUNTED_REASON_CONTEXT */
    ULONG Period;                /* ms */
    ULONG TolerableDelay;        /* ms */
    BOOLEAN *PreviousState;
};
static_assert(sizeof(TIMER_SET_COALESCABLE_TIMER_INFO_) == (TT_64 ? 48 : 32), "TIMER_SET_COALESCABLE_TIMER_INFO size");
static_assert(offsetof(TIMER_SET_COALESCABLE_TIMER_INFO_, PreviousState) == (TT_64 ? 40 : 28), "TIMER_SET_COALESCABLE_TIMER_INFO layout");
static WINAPI TT_NOSP NTSTATUS tt_NtSetTimerEx(HANDLE h, ULONG cls, void *info, ULONG len)
{
    if (cls != 0 /* TimerSetCoalescableTimer */) return ST_INVALID_INFO_CLASS;
    if (len != sizeof(TIMER_SET_COALESCABLE_TIMER_INFO_)) return ST_INFO_LENGTH_MISMATCH;
    TIMER_SET_COALESCABLE_TIMER_INFO_ ti;
    NTSTATUS st = 0;
    if (!tt_probe_read_val((const TIMER_SET_COALESCABLE_TIMER_INFO_ *)info, &ti, &st)) return st;
    if (ti.WakeContext && !tt_probe_read_range(ti.WakeContext, 8 /* Version, Flags */, &st)) return st;
    if (ti.Period > 0x7FFFFFFFu) return ST_INVALID_PARAMETER;
    return nt_set_timer_impl(h, ti.DueTime, ti.TimerApcRoutine, ti.TimerContext, ti.WakeContext != NULL, (LONG)ti.Period, ti.PreviousState);
}

/* ================================================================== waits */

static WINAPI TT_NOSP NTSTATUS tt_NtSignalAndWaitForSingleObject(HANDLE sig, HANDLE wait, BOOLEAN alertable, const LONGLONG *timeout)
{
    return tt_signal_and_wait_nt(sig, wait, alertable != 0, timeout);
}

/* ================================================================== keyed events */

namespace {
/* a thread blocked in a keyed event: a waiter (releaser == false) or a releaser.
 * Sharded into 64 cache-line-padded hash buckets with O(1) tail append; waking happens outside the
 * bucket lock via ref-pinned tt_thread::wake_seq/wake_sleeping (no lock convoy, no use-after-return,
 * and no FUTEX_WAKE syscall when the peer is awake). */
constexpr size_t KEYED_SHARDS = 64;
struct keyed_bucket;
struct keyed_entry { keyed_entry *next; keyed_bucket *b; tt_object *o; const void *key; tt_thread *t; bool releaser; uint32_t done; uint64_t serial; };
struct alignas(64) keyed_bucket {
    uint32_t lock = 0;   /* bit 0: held, bits 1..31: waiter count (+2 each; count_lock.h) */
    keyed_entry *head = nullptr, *tail = nullptr;
};
struct keyed_event { keyed_bucket buckets[KEYED_SHARDS]; };
keyed_event global_keyed;   /* the NULL handle's keyed event */
void keyed_destroy(void *p) { delete (keyed_event *)p; }
static WINAPI int keyed_futex_wait(uint32_t *u, uint32_t v, const struct timespec *ts)
{ return (int)syscall(SYS_futex, u, FUTEX_WAIT_PRIVATE, v, ts, NULL, 0); }
static __attribute__((noinline, cold)) void keyed_lock_sysv(uint32_t *l) { tt_count_lock_sleep(l, keyed_futex_wait); }
static __attribute__((noinline, cold)) void keyed_unlock_sysv(uint32_t *l) { tt_wake_syscall(SYS_futex, l, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0); }
static WINAPI __attribute__((noinline, cold)) void keyed_lock_slow(uint32_t *l) { keyed_lock_sysv(l); }
static WINAPI __attribute__((noinline, cold)) void keyed_unlock_slow(uint32_t *l) { keyed_unlock_sysv(l); }
static WINAPI __attribute__((noinline, cold)) void keyed_nosuspend_slow(void) { tt_nosuspend_leave_slow(); }
template <bool sysv = false>
static inline __attribute__((always_inline)) void keyed_nosuspend_leave(void)
{
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(--tt_nosuspend == 0, 0)) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0)) {
            if constexpr (sysv) tt_nosuspend_leave_slow();
            else keyed_nosuspend_slow();
        }
    }
}
static WINAPI __attribute__((noinline, cold)) void keyed_wake_peer_slow(uint32_t *seq) { tt_futex_wake(seq, 1); }
static WINAPI __attribute__((noinline, cold)) void keyed_wake_non_teb_slow(uint32_t *done) { futex_wake(done); }
static WINAPI __attribute__((noinline, cold)) void keyed_thread_unref_slow(tt_thread *t) { tt_thread_unref(t); }
static WINAPI TT_NOSP __attribute__((noinline, cold)) NTSTATUS keyed_pseudo_slow(HANDLE h)
{
    tt::Ref ref; DWORD rights = 0;
    NTSTATUS st = tt_nt_ref_rights(h, TT_OBJ_CUSTOM, ref, &rights);
    return st ? st : ST_OBJECT_TYPE_MISMATCH;
}
static inline __attribute__((always_inline)) void keyed_oref_drop(tt_object *o)
{ if (__builtin_expect(__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0, 0)) tt_object_destroy_ms(o); }
template <bool sysv = false>
static inline __attribute__((always_inline)) void keyed_bucket_lock(keyed_bucket *b)
{
    tt_nosuspend_enter();
    uint32_t z = 0;
    if (__builtin_expect(!__atomic_compare_exchange_n(&b->lock, &z, 1u, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 0)) {
        if constexpr (sysv) keyed_lock_sysv(&b->lock);
        else keyed_lock_slow(&b->lock);
    }
}
template <bool sysv = false>
static inline __attribute__((always_inline)) void keyed_bucket_unlock(keyed_bucket *b)
{
    if (__builtin_expect(__atomic_sub_fetch(&b->lock, 1u, __ATOMIC_RELEASE) != 0, 0)) {
        if constexpr (sysv) keyed_unlock_sysv(&b->lock);
        else keyed_unlock_slow(&b->lock);
    }
    keyed_nosuspend_leave<sysv>();
}
/* Plain bucket lock/unlock for at_end=true keyed_undo: no tt_nosuspend/tt_ns_blocked/TLS mutations. */
static __attribute__((noinline, cold)) void keyed_lock_plain_slow(uint32_t *l)
{
    uint32_t v = __atomic_add_fetch(l, 2u, __ATOMIC_RELAXED);
    for (;;) {
        if (!(v & 1u)) {
            if (__atomic_compare_exchange_n(l, &v, (v - 2u) | 1u, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
            continue;
        }
        syscall(SYS_futex, l, FUTEX_WAIT_PRIVATE, v, NULL, NULL, 0);
        v = __atomic_load_n(l, __ATOMIC_RELAXED);
    }
}
static inline void keyed_bucket_lock_plain(keyed_bucket *b)
{
    uint32_t z = 0;
    if (__builtin_expect(!__atomic_compare_exchange_n(&b->lock, &z, 1u, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 0))
        keyed_lock_plain_slow(&b->lock);
}
static inline void keyed_bucket_unlock_plain(keyed_bucket *b)
{
    if (__builtin_expect(__atomic_sub_fetch(&b->lock, 1u, __ATOMIC_RELEASE) != 0, 0))
        syscall(SYS_futex, &b->lock, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
}
static keyed_entry *keyed_retired_head = nullptr;
static tt_object *keyed_retired_objs = nullptr;
static void keyed_drain_retired_hook(void);
TT_RETIRE_DRAIN_HOOK(g_keyed_drain_hook, keyed_drain_retired_hook)
static void keyed_retired_entries_push_list(keyed_entry *list)
{
    if (!list) return;
    keyed_entry *tail = list;
    while (tail->next) tail = tail->next;
    keyed_entry *head = __atomic_load_n(&keyed_retired_head, __ATOMIC_RELAXED);
    do { tail->next = head; }
    while (!__atomic_compare_exchange_n(&keyed_retired_head, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_keyed_drain_hook);
}
static void keyed_retired_objs_push_list(tt_object *list)
{
    if (!list) return;
    tt_object *tail = list;
    while (tail->own_next) tail = tail->own_next;
    tt_object *head = __atomic_load_n(&keyed_retired_objs, __ATOMIC_RELAXED);
    do { tail->own_next = head; }
    while (!__atomic_compare_exchange_n(&keyed_retired_objs, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_keyed_drain_hook);
}
static WINAPI __attribute__((noinline, cold)) void keyed_drain_retired_slow(void)
{
    if (tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb()) {
        tt_retire_drain_mark(&g_keyed_drain_hook);
        return;
    }
    {
        tt::UnwindUndo repush((void *)nullptr, [](void *p) {
            if (p) keyed_retired_entries_push_list((keyed_entry *)p);
        }, /*at_end=*/true);
        keyed_entry *list = nullptr;
        {
            tt::NoStop ns;
            list = __atomic_exchange_n(&keyed_retired_head, (keyed_entry *)nullptr, __ATOMIC_ACQ_REL);
            repush.held(list);
        }
        while (list) {
            keyed_entry *nxt = list->next;
            {
                tt::NoStop ns;
                repush.held(nxt);
                list->next = nullptr;
            }
            tt_object *o = list->o;
            delete list;
            if (o) keyed_oref_drop(o);
            list = nxt;
        }
        repush.end();
    }
    {
        tt::UnwindUndo repush((void *)nullptr, [](void *p) {
            if (p) keyed_retired_objs_push_list((tt_object *)p);
        }, /*at_end=*/true);
        tt_object *olist = nullptr;
        {
            tt::NoStop ns;
            olist = __atomic_exchange_n(&keyed_retired_objs, (tt_object *)nullptr, __ATOMIC_ACQ_REL);
            repush.held(olist);
        }
        while (olist) {
            tt_object *nxt = olist->own_next;
            {
                tt::NoStop ns;
                repush.held(nxt);
                olist->own_next = nullptr;
            }
            keyed_oref_drop(olist);
            olist = nxt;
        }
        repush.end();
    }
}
static inline __attribute__((always_inline)) void keyed_drain_retired(void)
{
    if (__builtin_expect(__atomic_load_n(&keyed_retired_head, __ATOMIC_RELAXED) != nullptr ||
                         __atomic_load_n(&keyed_retired_objs, __ATOMIC_RELAXED) != nullptr, 0))
        keyed_drain_retired_slow();
}
static void keyed_drain_retired_hook(void) { keyed_drain_retired(); }
static void keyed_obj_undo(void *p)
{
    tt_object *o = (tt_object *)p;
    if (!o) return;
    int r = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
    while (r > 1 && !__atomic_compare_exchange_n(&o->refs, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
    if (r == 1) {
        tt_object *head = __atomic_load_n(&keyed_retired_objs, __ATOMIC_RELAXED);
        do { o->own_next = head; }
        while (!__atomic_compare_exchange_n(&keyed_retired_objs, &head, o, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_keyed_drain_hook);
    }
}
template <bool sysv = false>
static inline __attribute__((always_inline)) void keyed_oref_drop_unguard(tt_object *o, tt::UnwindUndo &undo)
{
    if (!o) return;
    tt_nosuspend_enter();
    undo.end();
    bool last = __atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0;
    keyed_nosuspend_leave<sysv>();
    if (__builtin_expect(last, 0)) tt_object_destroy_ms(o);
}
template <bool sysv = false>
static inline __attribute__((always_inline)) void keyed_thread_unref_ms(tt_thread *t)
{
    int r = __atomic_load_n(&t->refs, __ATOMIC_RELAXED);
    if (__builtin_expect(r > 1 && __atomic_compare_exchange_n(&t->refs, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED), 1)) return;
    if constexpr (sysv) tt_thread_unref(t);
    else keyed_thread_unref_slow(t);
}
static inline __attribute__((always_inline)) keyed_bucket *keyed_shard(keyed_event *k, const void *key)
{
    uintptr_t h = (uintptr_t)key >> 3;
    h ^= h >> 6;
    return &k->buckets[h & (KEYED_SHARDS - 1)];
}
template <bool sysv = false>
static inline __attribute__((always_inline)) void wake_keyed_thread(tt_thread *t)
{
    __atomic_add_fetch(&t->wake_seq, 1, __ATOMIC_SEQ_CST);
    if (__builtin_expect(__atomic_load_n(&t->wake_sleeping, __ATOMIC_SEQ_CST) != 0, 0)) {
        if constexpr (sysv) tt_futex_wake(&t->wake_seq, 1);
        else keyed_wake_peer_slow(&t->wake_seq);
    }
    keyed_thread_unref_ms<sysv>(t);
}
constexpr ACCESS_MASK KEYEDEVENT_WAIT = 1, KEYEDEVENT_WAKE = 2, GENERIC_READ_ = 0x80000000, GENERIC_WRITE_ = 0x40000000,
    GENERIC_EXECUTE_ = 0x20000000, GENERIC_ALL_ = 0x10000000, MAXIMUM_ALLOWED_ = 0x02000000;
/* The granted rights kept with the handle, by the keyed event's generic mapping: GENERIC_ALL is
 * KEYEDEVENT_ALL_ACCESS (0xF0003), which has no SYNCHRONIZE: only a handle opened with SYNCHRONIZE can be
 * waited on (WaitForSingleObject then returns at once; sync.cpp wait_denied). Bug: SYNCHRONIZE was added
 * to every handle. Never 0 (granted rights 0 reads as unrestricted): a handle without any right
 * carries TT_ACCESS_NONE, a bit no access mask uses (NtQueryObject hides it). */
ACCESS_MASK keyed_rights(ACCESS_MASK a)
{
    if (a & GENERIC_READ_) a |= 0x20000 | KEYEDEVENT_WAIT;
    if (a & GENERIC_WRITE_) a |= 0x20000 | KEYEDEVENT_WAKE;
    if (a & GENERIC_EXECUTE_) a |= 0x20000;
    if (a & GENERIC_ALL_) a |= 0xF0003;
    if (a & MAXIMUM_ALLOWED_) a |= 0xF0003;
    a &= 0x1F0003;
    return a ? a : 0x00800000 /* TT_ACCESS_NONE */;
}
/* UnwindUndo callback (at_end=true): unlinks a heap-allocated keyed_entry if unmatched,
 * clears wake_sleeping, drops the keyed_event object ref (deferring last-ref destroy off at_end=true),
 * and frees the node. */
static void keyed_undo(void *p)
{
    keyed_entry *me = (keyed_entry *)p;
    if (!me) return;
    keyed_bucket *b = me->b;
    tt_object *o = me->o;
    tt_thread *t = me->t;
    if (b) {
        keyed_bucket_lock_plain(b);
        if (!__atomic_load_n(&me->done, __ATOMIC_ACQUIRE)) {
            keyed_entry *p2 = nullptr;
            for (keyed_entry **pp = &b->head; *pp; ) {
                if (*pp == me) {
                    __atomic_store_n(pp, me->next, __ATOMIC_RELEASE);
                    if (b->tail == me) b->tail = p2;
                    break;
                }
                p2 = *pp;
                pp = &(*pp)->next;
            }
        }
        keyed_bucket_unlock_plain(b);
    }
    if (t) __atomic_store_n(&t->wake_sleeping, 0, __ATOMIC_RELAXED);
    if (o) {
        int r = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
        while (r > 1 && !__atomic_compare_exchange_n(&o->refs, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
        if (r != 1) me->o = nullptr;
    }
    keyed_entry *head = __atomic_load_n(&keyed_retired_head, __ATOMIC_RELAXED);
    do { me->next = head; }
    while (!__atomic_compare_exchange_n(&keyed_retired_head, &head, me, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_keyed_drain_hook);
}
static __thread keyed_entry *tls_keyed_entry = nullptr;
static __thread bool tls_keyed_armed = false;
static pthread_key_t tls_keyed_key;
static pthread_once_t tls_keyed_once = PTHREAD_ONCE_INIT;
static bool tls_keyed_key_ready = false;
static void tls_keyed_dtor(void *)
{
    keyed_entry *e = tls_keyed_entry;
    tls_keyed_entry = nullptr;
    tls_keyed_armed = false;
    delete e;
}
static void tls_keyed_init(void)
{
    if (pthread_key_create(&tls_keyed_key, tls_keyed_dtor) == 0)
        __atomic_store_n(&tls_keyed_key_ready, true, __ATOMIC_RELEASE);
}
static __attribute__((noinline, cold)) bool tls_keyed_arm(void)
{
    pthread_once(&tls_keyed_once, tls_keyed_init);
    return __atomic_load_n(&tls_keyed_key_ready, __ATOMIC_ACQUIRE) &&
           pthread_setspecific(tls_keyed_key, (void *)1) == 0;
}
static inline void keyed_entry_recycle(keyed_entry *me)
{
    if (!me) return;
    if (__builtin_expect(!tls_keyed_entry && !tt_unwind_ending, 1) &&
        (__builtin_expect(tls_keyed_armed, 1) || (tls_keyed_armed = tls_keyed_arm()))) {
        tls_keyed_entry = me;
        return;
    }
    delete me;
}
/* Blocking wait / alertable slow path of keyed_op (entered with b locked and caller owning ref o guarded by o_undo if non-NULL). */
static WINAPI __attribute__((noinline, cold)) NTSTATUS keyed_wait_slow(keyed_bucket *b, tt_object *o, tt::UnwindUndo *o_undo, const void *key,
                                                                       BOOLEAN alertable, bool has_timeout, int64_t tv,
                                                                       bool release, tt_thread *me_t)
{
    if (alertable && me_t) {
        if (__atomic_load_n(&me_t->user_alerted, __ATOMIC_ACQUIRE)) {
            keyed_bucket_unlock<true>(b);
            if (o) keyed_oref_drop_unguard<true>(o, *o_undo);
            __atomic_exchange_n(&me_t->user_alerted, 0, __ATOMIC_ACQ_REL);
            return ST_ALERTED;
        }
        if (tt_apc_due(me_t)) {
            keyed_bucket_unlock<true>(b);
            if (o) keyed_oref_drop_unguard<true>(o, *o_undo);
            tt_run_apcs();
            return ST_USER_APC;
        }
    }
    if (has_timeout && tv == 0) {
        keyed_bucket_unlock<true>(b);
        if (o) keyed_oref_drop_unguard<true>(o, *o_undo);
        return ST_TIMEOUT;
    }
    auto match_peer_locked = [&](tt::UnwindUndo *u, keyed_entry *me, bool recycle) -> bool {
        keyed_entry *prev = nullptr;
        for (keyed_entry **pp = &b->head; *pp; ) {
            keyed_entry *e = *pp;
            if (__builtin_expect(e->t && (__atomic_load_n(&e->t->finished, __ATOMIC_ACQUIRE) || e->t->serial != e->serial), 0)) {
                __atomic_store_n(pp, e->next, __ATOMIC_RELEASE);
                if (b->tail == e) b->tail = prev;
                continue;
            }
            if (e->key == key && e->releaser != release) {
                __atomic_store_n(pp, e->next, __ATOMIC_RELEASE);
                if (b->tail == e) b->tail = prev;
                tt_thread *peer = e->t;
                if (peer) {
                    __atomic_add_fetch(&peer->refs, 1, __ATOMIC_RELAXED);
                    tt_nosuspend_enter();
                }
                __atomic_store_n(&e->done, 1, __ATOMIC_SEQ_CST);
                if (!peer) futex_wake(&e->done);
                if (u) u->end();
                keyed_bucket_unlock<true>(b);
                if (peer) {
                    wake_keyed_thread<true>(peer);
                    keyed_nosuspend_leave<true>();
                }
                if (recycle) keyed_entry_recycle(me); else delete me;
                if (o) keyed_oref_drop_unguard<true>(o, *o_undo);
                return true;
            }
            prev = e;
            pp = &e->next;
        }
        return false;
    };
    obj_deadline deadline = has_timeout ? obj_deadline_make(tv) : obj_deadline{ -1, 0, false, 0 };
    if (!me_t) {
        keyed_bucket_unlock<true>(b);
        keyed_entry *me = new (std::nothrow) keyed_entry{ nullptr, b, nullptr, key, nullptr, release, 0, 0 };
        if (!me) { if (o) keyed_oref_drop_unguard<true>(o, *o_undo); return ST_NO_MEMORY; }
        keyed_bucket_lock<true>(b);
        if (match_peer_locked(nullptr, me, false)) return ST_SUCCESS;
        if (b->tail) b->tail->next = me; else __atomic_store_n(&b->head, me, __ATOMIC_RELEASE);
        b->tail = me;
        keyed_bucket_unlock<true>(b);
        NTSTATUS res = ST_SUCCESS;
        while (!__atomic_load_n(&me->done, __ATOMIC_ACQUIRE)) {
            if (!futex_wait_until(&me->done, 0, deadline)) {
                keyed_bucket_lock<true>(b);
                bool matched = __atomic_load_n(&me->done, __ATOMIC_ACQUIRE);
                if (!matched) {
                    keyed_entry *p2 = nullptr;
                    for (keyed_entry **pp = &b->head; *pp; ) {
                        if (*pp == me) { __atomic_store_n(pp, me->next, __ATOMIC_RELEASE); if (b->tail == me) b->tail = p2; break; }
                        p2 = *pp; pp = &(*pp)->next;
                    }
                }
                keyed_bucket_unlock<true>(b);
                res = matched ? ST_SUCCESS : ST_TIMEOUT;
                break;
            }
        }
        /* Synchronize with peer's non-TEB futex_wake(&me->done) under b before deleting me. */
        if (res == ST_SUCCESS) { keyed_bucket_lock<true>(b); keyed_bucket_unlock<true>(b); }
        delete me;
        if (o) keyed_oref_drop_unguard<true>(o, *o_undo);
        return res;
    }
    /* Fast path: reuse TLS keyed_entry and keep b locked when UnwindUndo has pre-allocated room (1 lock, 1 scan, 0 allocs). */
    const bool fast_locked = (tls_keyed_entry != nullptr) &&
                             (tt_undos.top < tt_undos.limit) &&
                             (tt_undos.top[-1].frame > (uintptr_t)__builtin_frame_address(0));
    keyed_entry *me = nullptr;
    if (fast_locked) {
        me = tls_keyed_entry;
        tls_keyed_entry = nullptr;
        *me = { nullptr, nullptr, nullptr, key, me_t, release, 0, me_t->serial };
    } else {
        /* Release b before heap allocation and UnwindUndo registration (o stays guarded by *o_undo). */
        keyed_bucket_unlock<true>(b);
        tt_undo_left_below();
        me = tls_keyed_entry;
        if (me) {
            tls_keyed_entry = nullptr;
            *me = { nullptr, nullptr, nullptr, key, me_t, release, 0, me_t->serial };
        } else {
            me = new (std::nothrow) keyed_entry{ nullptr, nullptr, nullptr, key, me_t, release, 0, me_t->serial };
            if (!me) { if (o) keyed_oref_drop_unguard<true>(o, *o_undo); return ST_NO_MEMORY; }
        }
    }
    tt::UnwindUndo undo(me, keyed_undo, /*at_end=*/true);
    if (!fast_locked) {
        keyed_bucket_lock<true>(b);
        if (alertable) {
            bool got_alert = __atomic_load_n(&me_t->user_alerted, __ATOMIC_ACQUIRE) != 0;
            bool got_apc = !got_alert && tt_apc_due(me_t);
            if (got_alert || got_apc) {
                undo.end();
                keyed_bucket_unlock<true>(b);
                keyed_entry_recycle(me);
                if (o) keyed_oref_drop_unguard<true>(o, *o_undo);
                if (got_alert) {
                    __atomic_exchange_n(&me_t->user_alerted, 0, __ATOMIC_ACQ_REL);
                    return ST_ALERTED;
                }
                tt_run_apcs();
                return ST_USER_APC;
            }
        }
        if (match_peer_locked(&undo, me, true)) return ST_SUCCESS;
    }
    me->b = b;
    if (b->tail) b->tail->next = me; else __atomic_store_n(&b->head, me, __ATOMIC_RELEASE);
    b->tail = me;   /* O(1) FIFO append */
    keyed_bucket_unlock<true>(b);
    auto unlink_if_unmatched = [&]() -> bool {
        keyed_bucket_lock<true>(b);
        bool matched = __atomic_load_n(&me->done, __ATOMIC_ACQUIRE);
        if (!matched) {
            keyed_entry *p2 = nullptr;
            for (keyed_entry **pp = &b->head; *pp; ) {
                if (*pp == me) {
                    __atomic_store_n(pp, me->next, __ATOMIC_RELEASE);
                    if (b->tail == me) b->tail = p2;
                    break;
                }
                p2 = *pp;
                pp = &(*pp)->next;
            }
        }
        keyed_bucket_unlock<true>(b);
        return matched;
    };
    NTSTATUS res = ST_SUCCESS;
    bool do_apc = false;
    while (!__atomic_load_n(&me->done, __ATOMIC_ACQUIRE)) {
        uint32_t seq = __atomic_load_n(&me_t->wake_seq, __ATOMIC_ACQUIRE);
        if (alertable) {
            bool got_alert = __atomic_load_n(&me_t->user_alerted, __ATOMIC_ACQUIRE) != 0;
            bool got_apc = !got_alert && tt_apc_due(me_t);
            if (got_alert || got_apc) {
                if (unlink_if_unmatched()) break;
                if (got_alert) {
                    __atomic_exchange_n(&me_t->user_alerted, 0, __ATOMIC_ACQ_REL);
                    res = ST_ALERTED;
                } else {
                    do_apc = true;
                    res = ST_USER_APC;
                }
                break;
            }
        }
        __atomic_exchange_n(&me_t->wake_sleeping, 1, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&me->done, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&me_t->wake_seq, __ATOMIC_ACQUIRE) != seq ||
            (alertable && (__atomic_load_n(&me_t->user_alerted, __ATOMIC_ACQUIRE) ||
                           tt_apc_due(me_t)))) {
            __atomic_store_n(&me_t->wake_sleeping, 0, __ATOMIC_RELAXED);
            continue;
        }
        bool ok = futex_wait_until(&me_t->wake_seq, seq, deadline);
        __atomic_store_n(&me_t->wake_sleeping, 0, __ATOMIC_RELAXED);
        if (!ok) { res = unlink_if_unmatched() ? ST_SUCCESS : ST_TIMEOUT; break; }
    }
    undo.end();
    keyed_entry_recycle(me);
    if (o) keyed_oref_drop_unguard<true>(o, *o_undo);
    if (do_apc) tt_run_apcs();
    return res;
}
/* meet a thread of the other kind waiting on key, or wait for one (0-spill ms_abi fast path) */
static WINAPI TT_NOSP NTSTATUS keyed_op(HANDLE h, const void *key, BOOLEAN alertable, const LONGLONG *timeout, bool release)
{
    /* Windows 10/11 ntoskrnl!NtWaitForKeyedEvent/NtReleaseKeyedEvent precedence:
     * 1. Odd key -> STATUS_INVALID_PARAMETER_1
     * 2. Optional Timeout != NULL -> ProbeForRead (STATUS_ACCESS_VIOLATION / STATUS_GUARD_PAGE_VIOLATION)
     * 3. Non-NULL KeyedEventHandle -> ObReferenceObjectByHandle (INVALID_HANDLE / OBJECT_TYPE_MISMATCH / ACCESS_DENIED) */
    if (__builtin_expect((ULONG_PTR)key & 1, 0)) return ST_INVALID_PARAMETER_1;
    keyed_drain_retired();
    int64_t tv = 0;
    if (timeout) {
        NTSTATUS st = 0;
        if (__builtin_expect(!tt_probe_read_i64(timeout, &tv, &st), 0)) return st;
    }
    tt_thread *me_t = __builtin_expect(tt_thread_has_teb_ms(), 1) ? tt_current() : nullptr;
    if (__builtin_expect(me_t != nullptr, 1)) tt_undo_left();
    tt::UnwindUndo o_undo(nullptr, keyed_obj_undo, /*at_end=*/true);
    tt_object *o = nullptr;
    keyed_event *k = &global_keyed;
    if (h) {
        if (__builtin_expect(tt_is_pseudo_handle(h), 0)) return keyed_pseudo_slow(h);
        DWORD rights = 0;
        tt_nosuspend_enter();
        o = tt_handle_get_ms(h, 0, &rights);
        if (o) o_undo.held(o);
        keyed_nosuspend_leave();
        if (__builtin_expect(!o, 0)) return ST_INVALID_HANDLE;
        if (__builtin_expect(o->type != TT_OBJ_CUSTOM || o->u.custom.kind != KEYED_KIND, 0)) {
            keyed_oref_drop_unguard(o, o_undo);
            return ST_OBJECT_TYPE_MISMATCH;
        }
        if (__builtin_expect(rights && !(rights & (release ? KEYEDEVENT_WAKE : KEYEDEVENT_WAIT)), 0)) {
            keyed_oref_drop_unguard(o, o_undo);
            return ST_ACCESS_DENIED;
        }
        k = (keyed_event *)o->u.custom.data;
    }
    keyed_bucket *b = keyed_shard(k, key);
    if (__builtin_expect(timeout != nullptr && tv == 0, 0) &&
        __atomic_load_n(&b->head, __ATOMIC_ACQUIRE) == nullptr &&
        !(alertable && me_t && (__atomic_load_n(&me_t->user_alerted, __ATOMIC_ACQUIRE) || tt_apc_due(me_t)))) {
        if (o) keyed_oref_drop_unguard(o, o_undo);
        return ST_TIMEOUT;
    }
    keyed_bucket_lock(b);
    keyed_entry *prev = nullptr;
    for (keyed_entry **pp = &b->head; *pp; ) {
        keyed_entry *e = *pp;
        if (__builtin_expect(e->t && (__atomic_load_n(&e->t->finished, __ATOMIC_ACQUIRE) || e->t->serial != e->serial), 0)) {
            /* terminated waiter whose UnwindUndo did not run (e.g., OOM on tt_undo_grow): unlink only;
             * keyed_entry is heap-allocated and owned by its waiter/UnwindUndo (never freed here). */
            __atomic_store_n(pp, e->next, __ATOMIC_RELEASE);
            if (b->tail == e) b->tail = prev;
            continue;
        }
        if (e->key == key && e->releaser != release) {
            __atomic_store_n(pp, e->next, __ATOMIC_RELEASE);
            if (b->tail == e) b->tail = prev;
            tt_thread *peer = e->t;
            if (__builtin_expect(peer != nullptr, 1)) {
                __atomic_add_fetch(&peer->refs, 1, __ATOMIC_RELAXED);
                tt_nosuspend_enter();   /* stay non-suspendable across unlock + wake + unref */
            }
            __atomic_store_n(&e->done, 1, __ATOMIC_SEQ_CST);
            if (__builtin_expect(!peer, 0)) keyed_wake_non_teb_slow(&e->done);   /* non-TEB fallback: wake while still under lock */
            keyed_bucket_unlock(b);
            if (__builtin_expect(peer != nullptr, 1)) {
                wake_keyed_thread(peer);
                keyed_nosuspend_leave();
            }
            if (o) keyed_oref_drop_unguard(o, o_undo);
            return ST_SUCCESS;
        }
        prev = e;
        pp = &e->next;
    }
    if (timeout && tv == 0 && !(alertable && me_t)) {
        keyed_bucket_unlock(b);
        if (o) keyed_oref_drop_unguard(o, o_undo);
        return ST_TIMEOUT;
    }
    if (timeout && tv == 0) {
        /* alertable && me_t && timeout == 0: check alert/APC before returning timeout */
        if (__atomic_load_n(&me_t->user_alerted, __ATOMIC_ACQUIRE) || tt_apc_due(me_t))
            return keyed_wait_slow(b, o, &o_undo, key, alertable, true, 0, release, me_t);
        keyed_bucket_unlock(b);
        if (o) keyed_oref_drop_unguard(o, o_undo);
        return ST_TIMEOUT;
    }
    return keyed_wait_slow(b, o, &o_undo, key, alertable, timeout != nullptr, tv, release, me_t);
}
} // namespace

DWORD tt_keyed_rights(DWORD access) { return keyed_rights(access); }   /* DuplicateHandle (sync.cpp) */
static NTSTATUS nt_NtCreateKeyedEvent(HANDLE *out, ACCESS_MASK access, const OA *oa, ULONG flags)
{
    keyed_drain_retired();
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    if (TT_64) { HANDLE zero = NULL; if (!tt_poke_copy(out, &zero, sizeof zero)) return ST_ACCESS_VIOLATION; }   /* Win11 26100 zeroes *out on entry; WoW64: tt_wow64_out */
    if (flags) return (NTSTATUS)0xC00000F2;   /* STATUS_INVALID_PARAMETER_4 */
    std::u16string n; OA oa_copy = {};
    NTSTATUS st = new_object_name(oa, access, n, &oa_copy);
    if (st) return st;
    if (oa && (oa_copy.Attributes & 0x10 /* OBJ_PERMANENT */) && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
        return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    DWORD refused = 0;
    tt_sa_copy own;
    const void *sa_p = nullptr;
    if (oa && oa_copy.SecurityDescriptor) {
        if (!obj_probe_sd(oa_copy.SecurityDescriptor, &pst)) return pst;
        struct { DWORD len; void *sd; BOOL inh; } sa_ = { sizeof sa_, oa_copy.SecurityDescriptor, FALSE };
        sa_p = &sa_;
        refused = own.check(sa_p);
        if (refused && !(!n.empty() && tt_sa_refuses_new(refused, sa_p))) return ntobj_sec_err_to_nt(refused);
    }
    if (access & 0x0CE00000u) return ST_ACCESS_DENIED;
    const bool priv_sec = !(access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) || tt_privilege_enabled(8 /* SeSecurityPrivilege */);
    /* named keyed events share this process's namespace index with the other named objects; the
     * lookup and the creation are one step (two creators racing get one object) */
    tt::U8 u(wname(n));
    if (!n.empty() && !u.c_str()) return ST_NO_MEMORY;
    DWORD err = 0;
    char *cn = u ? tt_pns_translate(u, &err) : NULL;   /* the key every named object has (shobj.cpp) */
    if (err) return ST_OBJECT_PATH_NOT_FOUND;
    const char *name = cn ? cn : u.c_str();
    if (!name && !priv_sec) { free(cn); return (NTSTATUS)0xC0000061; }
    keyed_event *k = new (std::nothrow) keyed_event();
    if (!k) { free(cn); return ST_NO_MEMORY; }
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { delete k; free(cn); return ST_NO_MEMORY; }
    o->u.custom.kind = KEYED_KIND; o->u.custom.data = k; o->u.custom.destroy = keyed_destroy;
    if (sa_p && !refused) tt_object_created(o, sa_p);
    DWORD rights = keyed_rights(access) | (access & 0x01000000u);
    if (name) {
        o->name = cn ? cn : strdup(name);
        if (!o->name) { tt_object_release(o); return ST_NO_MEMORY; }
        tt_object *ex = (refused || !priv_sec) ? tt_named_open(name) : tt_named_insert(o);
        if ((refused || !priv_sec) && !ex) {
            tt_object_release(o);
            return refused ? ntobj_sec_err_to_nt(refused) : (NTSTATUS)0xC0000061;
        }
        if (ex) {
            tt_object_release(o);
            bool keyed = ex->type == TT_OBJ_CUSTOM && ex->u.custom.kind == KEYED_KIND;
            if (!keyed) { tt_object_handle_unpin(ex); return ST_OBJECT_TYPE_MISMATCH; }
            if (!(oa_copy.Attributes & OBJ_OPENIF)) { tt_object_handle_unpin(ex); return ST_OBJECT_NAME_COLLISION; }
            if (!access) { tt_object_handle_unpin(ex); return ST_ACCESS_DENIED; }
            extern DWORD tt_object_access_check(tt_object *o, DWORD desired, bool thread_only, DWORD *granted_out);
            DWORD req = keyed_rights(access) & ~0x00800000u;
            DWORD check_mask = (access & 0x02000000u) ? access : (req | (access & 0x0DE00000u) | (access & ~0x001F0003u & 0x00FFFFFFu));
            DWORD granted_sd = 0;
            if (DWORD se = tt_object_access_check(ex, check_mask, false, &granted_sd)) {
                tt_object_handle_unpin(ex);
                return ntobj_sec_err_to_nt(se);
            }
            DWORD ex_rights = ((access & 0x02000000u) && granted_sd) ? (granted_sd | 0x00800000u) : rights;
            return publish_counted_handle(out, ex, ex_rights, (oa_copy.Attributes & OBJ_INHERIT) != 0, true, ST_OBJECT_NAME_EXISTS);
        }
    }
    return publish_counted_handle(out, o, rights, oa && (oa_copy.Attributes & OBJ_INHERIT), name != NULL);
}
static WINAPI NTSTATUS tt_NtCreateKeyedEvent(HANDLE *out, ACCESS_MASK access, const OA *oa, ULONG flags) { return tt_wow64_out(nt_NtCreateKeyedEvent(out, access, oa, flags), out, oa); }
static NTSTATUS nt_NtOpenKeyedEvent(HANDLE *out, ACCESS_MASK access, const OA *oa)
{
    keyed_drain_retired();
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    if (TT_64) { HANDLE zero = NULL; if (!tt_poke_copy(out, &zero, sizeof zero)) return ST_ACCESS_VIOLATION; }   /* Win11 26100 zeroes *out on entry; WoW64: tt_wow64_out */
    std::u16string n; OA oa_copy = {};
    NTSTATUS st = object_name(oa, n, true, &oa_copy);
    if (st) return st;
    tt::U8 u(wname(n));
    if (!n.empty() && !u.c_str()) return ST_NO_MEMORY;
    DWORD err = 0;
    char *cn = tt_pns_translate(u, &err);
    if (err) return ST_OBJECT_PATH_NOT_FOUND;
    tt_object *o = tt_named_open(cn ? cn : u.c_str());
    free(cn);
    if (!o) return ST_OBJECT_NAME_NOT_FOUND;
    if (o->type != TT_OBJ_CUSTOM || o->u.custom.kind != KEYED_KIND) { tt_object_handle_unpin(o); return ST_OBJECT_TYPE_MISMATCH; }
    ACCESS_MASK mapped = keyed_rights(access);
    DWORD req = mapped & ~0x00800000u;
    if (!req && !(access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */)) { tt_object_handle_unpin(o); return ST_ACCESS_DENIED; }
    extern DWORD tt_object_access_check(tt_object *o, DWORD desired, bool thread_only, DWORD *granted_out);
    DWORD check_mask = (access & 0x02000000u) ? access : (req | (access & 0x0DE00000u) | (access & ~0x001F0003u & 0x00FFFFFFu));
    DWORD granted_sd = 0;
    if (DWORD se = tt_object_access_check(o, check_mask, false, &granted_sd)) {
        tt_object_handle_unpin(o);
        return se == 1314 /* ERROR_PRIVILEGE_NOT_HELD */ ? (NTSTATUS)0xC0000061 : ST_ACCESS_DENIED;
    }
    if ((access & 0x02000000u) && granted_sd) mapped = granted_sd | 0x00800000u;
    else if (access & 0x01000000u) mapped |= 0x01000000u;
    return publish_counted_handle(out, o, mapped, (oa_copy.Attributes & OBJ_INHERIT) != 0, true);
}
static WINAPI NTSTATUS tt_NtOpenKeyedEvent(HANDLE *out, ACCESS_MASK access, const OA *oa) { return tt_wow64_out(nt_NtOpenKeyedEvent(out, access, oa), out, oa); }
static __attribute__((noinline, cold)) void trace_direct_keyed_wait(NTSTATUS st, const void *ra, HANDLE h, const void *key, BOOLEAN alertable,
                                                                    const LONGLONG *timeout, bool)
{
    if (!tt_debug) return;
    const void *caller = tt_sud_unwrap_caller(ra);
    if (caller == ra) return;   /* direct raw syscall (SUD) only */
    extern bool tt_trace_budget(unsigned *n, const char *what);
    static unsigned keyed_wait_n[64];
    if (!tt_trace_budget(&keyed_wait_n[(unsigned)st % 64u], "NtWaitForKeyedEvent")) return;
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(caller, c, sizeof c);
    TT_TRACE("NtWaitForKeyedEvent(h=%p, key=%p, alertable=%u, t=%p) -> %#x from %s\n",
             h, key, (unsigned)alertable, (const void *)timeout, (unsigned)st, c);
}
static WINAPI TT_NOSP NTSTATUS tt_NtWaitForKeyedEvent(HANDLE h, const void *key, BOOLEAN alertable, const LONGLONG *timeout)
{
    return TT_TRACED(keyed_op, trace_direct_keyed_wait, h, key, alertable, timeout, false);
}
static WINAPI TT_NOSP NTSTATUS tt_NtReleaseKeyedEvent(HANDLE h, const void *key, BOOLEAN alertable, const LONGLONG *timeout)
{
    return keyed_op(h, key, alertable, timeout, true);
}

/* ================================================================== alert by thread id */
/* 3-state alert_word protocol: 0 = idle, 1 = alerted, 2 = sleeping in futex.
 * Alerter pins target thread via tt_thread_ref, drops tt_threads_lock BEFORE alerting, and only
 * issues FUTEX_WAKE(1) when transitioning 2 -> 1 (zero wake-under-lock, zero wasted syscalls). */
tt_object *tt_thread_object_by_id(DWORD tid);   /* process.cpp: also a thread that ended while its object lives */
static WINAPI __attribute__((noinline, cold)) NTSTATUS alert_thread_by_tid_slow(pid_t want)
{
    tt_thread *target = nullptr;
    {
        tt::ScopedRdLock rlk(tt_threads_lock);
        target = tt_live_thread_by_id(want);
        if (target) {
            tt_thread_ref(target);
            tt_nosuspend_enter();   /* stay non-suspendable across unlock + alert_word exchange + wake + unref */
        }
    }
    if (!target) {
        /* A thread that has ended but still has its object (an open handle) takes the alert: success. The ID of
         * another process's thread that can be seen (proclist.h) is STATUS_ACCESS_DENIED. Every other ID is
         * STATUS_INVALID_CID, a host thread's too (bug: sched_getscheduler told a program which host thread IDs exist). */
        if (tt_object *ended = want > 0 ? tt_thread_object_by_id((DWORD)want) : nullptr) { tt_object_release(ended); return ST_SUCCESS; }
        return want > 0 && tt_thread_foreign((DWORD)want) ? (NTSTATUS)0xC0000022 /* STATUS_ACCESS_DENIED */ : ST_INVALID_CID;
    }
    uint32_t prev = __atomic_exchange_n(&target->alert_word, 1, __ATOMIC_ACQ_REL);
    if (prev == 2) tt_wake_syscall(SYS_futex, &target->alert_word, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
    tt_thread_unref(target);
    tt_nosuspend_leave();
    return ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_NtAlertThreadByThreadId(HANDLE tid)
{
    pid_t want = tt_linux_id((DWORD)(ULONG_PTR)tid);
    tt_thread *me = tt_process::bound_thread;
    if (__builtin_expect(me && me->tid == want, 1)) {
        __atomic_exchange_n(&me->alert_word, 1, __ATOMIC_ACQ_REL);
        return ST_SUCCESS;
    }
    return alert_thread_by_tid_slow(want);
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS wait_alert_by_tid_slow(tt_thread *me, const LONGLONG *timeout, int64_t tv)
{
    obj_deadline deadline = timeout ? obj_deadline_make(tv) : obj_deadline{ -1, 0, false, 0 };
    for (;;) {
        uint32_t w = __atomic_load_n(&me->alert_word, __ATOMIC_ACQUIRE);
        if (w == 1) {
            if (__atomic_compare_exchange_n(&me->alert_word, &w, 0, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                return ST_ALERTED;
            continue;
        }
        if (obj_deadline_expired(deadline, false)) {
            if (w == 2) return __atomic_exchange_n(&me->alert_word, 0, __ATOMIC_ACQ_REL) == 1 ? ST_ALERTED : ST_TIMEOUT;
            return ST_TIMEOUT;
        }
        if (w == 0 && !__atomic_compare_exchange_n(&me->alert_word, &w, 2, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            continue;
        if (!futex_wait_until(&me->alert_word, 2, deadline)) {
            uint32_t prev = __atomic_exchange_n(&me->alert_word, 0, __ATOMIC_ACQ_REL);
            return prev == 1 ? ST_ALERTED : ST_TIMEOUT;
        }
    }
}
/* returns STATUS_ALERTED once per alert (an alert that came first is consumed at once) */
static WINAPI TT_NOSP NTSTATUS tt_NtWaitForAlertByThreadId(const void *address, const LONGLONG *timeout)
{
    (void)address;
    int64_t tv = 0;
    if (timeout) {
        NTSTATUS st = 0;
        if (__builtin_expect(!tt_probe_read_i64(timeout, &tv, &st), 0)) return st;
    }
    tt_thread *me = tt_current();
    /* Fast path: consume an already-pending alert without sampling the clock */
    uint32_t w = __atomic_load_n(&me->alert_word, __ATOMIC_ACQUIRE);
    if (w == 1 && __atomic_compare_exchange_n(&me->alert_word, &w, 0, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return ST_ALERTED;
    if (timeout && tv == 0) return ST_TIMEOUT;
    return wait_alert_by_tid_slow(me, timeout, tv);
}

/* ================================================================== Session / JobSet / Proc / CrossVm / UMS (Wave 4) */

namespace {

constexpr int SESSION_KIND = 0x53455353; /* 'SESS' */
constexpr int PACT_KIND    = 0x50414354; /* 'PACT' */

constexpr DWORD SESSION_QUERY_ACCESS_  = 0x0001u;
constexpr DWORD SESSION_MODIFY_ACCESS_ = 0x0002u;
constexpr DWORD SESSION_ALL_ACCESS_    = 0x000F0003u;

struct SessionObj {
    std::u16string name;
    ULONG seq = 0;
    ULONG state = 0;
};
void session_destroy(void *p) { delete (SessionObj *)p; }

DWORD map_session_access(DWORD a)
{
    DWORD g = a & SESSION_ALL_ACCESS_;
    if (a & 0x80000000u) g |= 0x00020001u;
    if (a & 0x40000000u) g |= 0x00020002u;
    if (a & 0x20000000u) g |= 0x00020000u;
    if (a & 0x10000000u) g |= SESSION_ALL_ACCESS_;
    if (a & 0x02000000u) g |= SESSION_ALL_ACCESS_;
    return g ? g : 0x00800000u; /* TT_ACCESS_NONE */
}

struct PactObj {
    tt_object *proc = nullptr;
    ULONG activity_type = 0;
    ~PactObj() { if (proc) tt_object_release(proc); }
};
void pact_destroy(void *p) { delete (PactObj *)p; }

} // namespace

DWORD tt_session_rights(DWORD access) { return map_session_access(access); }
DWORD tt_pact_rights(DWORD access)
{
    DWORD g = access & 0x001F0001u;
    if (access & 0x80000000u /* GENERIC_READ */)    g |= 0x00020001u;
    if (access & 0x40000000u /* GENERIC_WRITE */)   g |= 0x00020001u;
    if (access & 0x20000000u /* GENERIC_EXECUTE */) g |= 0x00020001u;
    if (access & 0x10000000u /* GENERIC_ALL */)     g |= 0x001F0001u;
    if (access & 0x02000000u /* MAXIMUM_ALLOWED */) g |= 0x001F0001u;
    return g ? g : 0x00800000u; /* TT_ACCESS_NONE */
}

/* Shared helper for ntdll_eventpair.cpp: resolve \BaseNamedObjects / \Sessions\N\BaseNamedObjects / RootDirectory */
NTSTATUS tt_obj_resolve_name(const void *oa_ptr, std::u16string &out, bool need_name, ULONG *attrs_out)
{
    OA oa_copy = {};
    NTSTATUS st = object_name((const OA *)oa_ptr, out, need_name, &oa_copy);
    if (st) return st;
    NTSTATUS pst = 0;
    if (oa_ptr && oa_copy.SecurityDescriptor && !obj_probe_sd(oa_copy.SecurityDescriptor, &pst)) return pst;
    if (attrs_out) *attrs_out = oa_copy.Attributes;
    return ST_SUCCESS;
}

bool tt_ntobj_get_sd(const tt_object *o, std::vector<BYTE> *out)
{
    if (!o || o->type != TT_OBJ_CUSTOM || !o->u.custom.data || !out) return false;
    bool is_dir = o->u.custom.kind == DIR_KIND;
    if (!is_dir && o->u.custom.kind != SYMLINK_KIND) return false;
    int id = is_dir ? dir_of(o) : ((const symlink_obj *)o->u.custom.data)->dyn_id;
    if (id < 100) return false;
    tt::ScopedFastRdLock l(dyn_ns_lock);
    const auto &by_id = dyn_ns_by_id();
    auto it = by_id.find(id);
    if (it != by_id.end() && it->second.is_dir == is_dir && it->second.sd.size() >= 20) {
        if (!tt::try_vec_grow(*out, it->second.sd.size())) return false;
        out->assign(it->second.sd.begin(), it->second.sd.end());
        return true;
    }
    return false;
}
void tt_ntobj_set_sd(tt_object *o, const std::vector<BYTE> &sd)
{
    if (!o || o->type != TT_OBJ_CUSTOM || !o->u.custom.data) return;
    bool is_dir = o->u.custom.kind == DIR_KIND;
    if (!is_dir && o->u.custom.kind != SYMLINK_KIND) return;
    int id = is_dir ? dir_of(o) : ((const symlink_obj *)o->u.custom.data)->dyn_id;
    if (id < 100) return;
    std::vector<BYTE> copy;
    if (!sd.empty()) {
        if (!tt::try_vec_grow(copy, sd.size())) return;
        copy.assign(sd.begin(), sd.end());
    }
    tt::ScopedFastWrLock l(dyn_ns_lock);
    auto &by_id = dyn_ns_by_id();
    if (auto it = by_id.find(id); it != by_id.end() && it->second.is_dir == is_dir)
        it->second.sd = std::move(copy);
}
bool tt_nt_dir_path(HANDLE h, std::u16string &out)
{
    if (!h || tt_is_pseudo_handle(h)) return false;
    tt::Ref r = tt::handle(h, 0);
    if (!r || r->type != TT_OBJ_CUSTOM || r->u.custom.kind != DIR_KIND || !r->u.custom.data) return false;
    return dir_id_path(dir_of(r.get()), out);
}

static WINAPI NTSTATUS tt_NtOpenSession(HANDLE *out, ACCESS_MASK access, const OA *oa)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    HANDLE zero = NULL;
    if (!tt_poke_copy(out, &zero, sizeof zero)) return ST_ACCESS_VIOLATION;   /* Win11 26100 zeroes *out on entry */
    if (!oa) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(oa, sizeof(OA), &pst)) return pst;
    OA oa_copy = {};
    if (!tt_peek_copy(&oa_copy, oa, sizeof oa_copy)) return ST_ACCESS_VIOLATION;
    if (!tt_oa_header_ok(oa_copy.Length, oa_copy.Attributes)) return ST_INVALID_PARAMETER;
    std::u16string root_path;
    if (oa_copy.RootDirectory) {
        tt::Ref rr;
        if (NTSTATUS hst = typed(oa_copy.RootDirectory, TT_OBJ_CUSTOM, rr)) return hst;
        if (rr->u.custom.kind != DIR_KIND || !rr->u.custom.data || !dir_id_path(dir_of(rr.get()), root_path))
            return ST_OBJECT_TYPE_MISMATCH;
    }
    if (!oa_copy.ObjectName) return ST_OBJECT_PATH_SYNTAX_BAD;
    if (!tt_probe_read_range(oa_copy.ObjectName, sizeof(UNICODE_STRING), &pst)) return pst;
    UNICODE_STRING us = {};
    if (!tt_peek_copy(&us, oa_copy.ObjectName, sizeof us)) return ST_ACCESS_VIOLATION;
    if ((us.Length & 1) || us.Length > us.MaximumLength || !us.Length) return ST_OBJECT_NAME_INVALID;
    if (!tt_probe_read_range(us.Buffer, us.Length, &pst)) return pst;
    std::u16string n;
    if (!tt::try_str_reset_resize(n, us.Length / 2)) return ST_NO_MEMORY;
    if (!tt_peek_copy(n.data(), us.Buffer, us.Length)) return ST_ACCESS_VIOLATION;
    if (oa_copy.RootDirectory) {
        if (n[0] == u'\\') return ST_OBJECT_PATH_SYNTAX_BAD;
        const bool need_sep = root_path != u"\\";
        size_t total = 0;
        if (!tt::checked_add(root_path.size(), (size_t)(need_sep ? 1u : 0u), &total) ||
            !tt::checked_add(total, n.size(), &total))
            return ST_NO_MEMORY;
        std::u16string full;
        if (!tt::try_str_reserve(full, total)) return ST_NO_MEMORY;
        full.append(root_path);
        if (need_sep) full.push_back(u'\\');
        full.append(n);
        n = std::move(full);
    } else if (n[0] != u'\\') return ST_OBJECT_PATH_SYNTAX_BAD;
    if (oa_copy.SecurityDescriptor) {
        if (!obj_probe_sd(oa_copy.SecurityDescriptor, &pst)) return pst;
        struct { DWORD len; void *sd; BOOL inh; } sa_ = { sizeof sa_, oa_copy.SecurityDescriptor, FALSE };
        if (DWORD se = tt_sa_check(&sa_)) return ntobj_sec_err_to_nt(se);
    }
    if (!access || (access & ~0xF30F0003u)) return ST_ACCESS_DENIED;
    if ((access & 0x01000000u) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
        return (NTSTATUS)0xC0000061;
    std::vector<BYTE> ex_sd;
    DWORD gsd = 0;
    if (DWORD ae = tt_sd_buf_access_check(ex_sd, TT_OBJ_CUSTOM, SESSION_KIND, access, &gsd))
        return ntobj_sec_err_to_nt(ae);
    DWORD granted = map_session_access(access) | (access & 0x01000000u);
    if ((access & 0x02000000u) && gsd) granted = gsd | 0x00800000u;

    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) return ST_NO_MEMORY;
    SessionObj *so = new (std::nothrow) SessionObj{ std::move(n), 0, 0 };
    if (!so) { tt_object_release(o); return ST_NO_MEMORY; }
    o->u.custom.kind = SESSION_KIND;
    o->u.custom.data = so;
    o->u.custom.destroy = session_destroy;
    return publish_new_handle(out, o, (oa_copy.Attributes & OBJ_INHERIT) ? 1u : 0u, granted);
}

static WINAPI TT_NOSP NTSTATUS tt_NtNotifyChangeSession(HANDLE session_h, ULONG change_seq, const int64_t *timestamp,
                                                ULONG event, ULONG new_state, ULONG prev_state,
                                                const void *payload, ULONG payload_size)
{
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(timestamp, sizeof(int64_t), &pst)) return pst;
    if (payload_size && !tt_probe_read_range(payload, payload_size, &pst)) return pst;
    tt::Ref r;
    DWORD granted; if (NTSTATUS hst = tt_nt_ref_rights(session_h, TT_OBJ_CUSTOM, r, &granted)) return hst;
    if (r->u.custom.kind != SESSION_KIND || !r->u.custom.data) return ST_OBJECT_TYPE_MISMATCH;
    if (granted && !(granted & SESSION_MODIFY_ACCESS_)) return ST_ACCESS_DENIED;
    if (event == 0 || event > 8 || new_state > 8 || prev_state > 8) return ST_INVALID_PARAMETER;
    if (!tt_privilege_enabled(7 /* SeTcbPrivilege */)) return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */

    auto *so = (SessionObj *)r->u.custom.data;
    __atomic_store_n(&so->seq, change_seq, __ATOMIC_RELEASE);
    __atomic_store_n(&so->state, new_state, __ATOMIC_RELEASE);
    return ST_SUCCESS;
}

/* Deprecated legacy syscall: Win11 26100 unconditionally returns STATUS_NOT_SUPPORTED. */
static WINAPI NTSTATUS tt_NtCreateJobSet(ULONG num_job, const void *user_job_set, ULONG flags)
{
    (void)num_job; (void)user_job_set; (void)flags;
    return (NTSTATUS)0xC00000BB; /* STATUS_NOT_SUPPORTED */
}

static WINAPI NTSTATUS tt_NtAcquireProcessActivityReference(HANDLE *out, HANDLE proc_h, ULONG activity_type)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    tt_object *target_proc = nullptr;
    if ((LONG_PTR)proc_h != -1) {
        tt::Ref pr;
        DWORD granted; if (NTSTATUS hst = tt_nt_ref_rights(proc_h, TT_OBJ_PROCESS, pr, &granted)) return hst;
        if (granted && !(granted & 0x1400u /* PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION */))
            return ST_ACCESS_DENIED;
        target_proc = pr.get();
        __atomic_add_fetch(&target_proc->refs, 1, __ATOMIC_ACQ_REL);
    }
    if (activity_type > 1) {
        if (target_proc) tt_object_release(target_proc);
        return ST_INVALID_PARAMETER;
    }
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) {
        if (target_proc) tt_object_release(target_proc);
        return ST_NO_MEMORY;
    }
    PactObj *po = new (std::nothrow) PactObj{ target_proc, activity_type };
    if (!po) {
        tt_object_release(o);
        if (target_proc) tt_object_release(target_proc);
        return ST_NO_MEMORY;
    }
    o->u.custom.kind = PACT_KIND;
    o->u.custom.data = po;
    o->u.custom.destroy = pact_destroy;
    return publish_new_handle(out, o, 0u, 0x001F0001u);
}

/* The legacy thread-less process creation (a process object from an image section, its first thread made later by
 * NtCreateThread). Arguments are checked in PspCreateProcess' order (flags, parent, job level, object attributes,
 * section, debug port, exception port); a process without a thread cannot exist here, so a valid request ends in
 * STATUS_NOT_SUPPORTED. */
static WINAPI NTSTATUS tt_NtCreateProcessEx(HANDLE *out, ACCESS_MASK access, const OA *oa, HANDLE parent_proc,
                                            ULONG flags, HANDLE section_h, HANDLE debug_port, HANDLE exception_port,
                                            ULONG job_member_level)
{
    (void)access;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    if (!parent_proc) return ST_INVALID_PARAMETER;   /* the kernel wants a parent before it looks at anything else */
    /* Windows 10's exact legal mask is not known; the highest PROCESS_CREATE_FLAGS_* bit any header names is 0x20000,
     * so only bits above it are certainly illegal. Everything else gets the honest answer below. */
    if (flags & ~0x0003FFFFu) return ST_INVALID_PARAMETER;
    if ((LONG_PTR)parent_proc != -1) {
        tt::Ref pr;
        DWORD granted; if (NTSTATUS hst = tt_nt_ref_rights(parent_proc, TT_OBJ_PROCESS, pr, &granted)) return hst;
        if (granted && !(granted & 0x0080u /* PROCESS_CREATE_PROCESS */)) return ST_ACCESS_DENIED;
    }
    if (job_member_level) return ST_INVALID_PARAMETER;   /* a level needs a parent in a job set: none exists here */
    if (oa) {
        std::u16string n;
        OA oa_copy = {};
        if (NTSTATUS st = object_name(oa, n, false, &oa_copy)) return st;
        if (oa_copy.SecurityDescriptor && !obj_probe_sd(oa_copy.SecurityDescriptor, &pst)) return pst;
    }
    if (section_h) {
        tt::Ref sr;
        DWORD granted; if (NTSTATUS hst = tt_nt_ref_rights(section_h, TT_OBJ_MAPPING, sr, &granted)) return hst;
        if (granted && !(granted & 0x0008u /* SECTION_MAP_EXECUTE */)) return ST_ACCESS_DENIED;
    }
    if (debug_port) {
        tt::Ref dr;
        DWORD granted; if (NTSTATUS hst = tt_nt_ref_rights(debug_port, TT_OBJ_CUSTOM, dr, &granted)) return hst;
        if (dr->u.custom.kind != TT_CK_DBG_OBJ) return ST_OBJECT_TYPE_MISMATCH;
        if (granted && !(granted & 0x0002u /* DEBUG_PROCESS_ASSIGN */)) return ST_ACCESS_DENIED;
    }
    if (exception_port) {   /* referenced with no particular access */
        tt::Ref er;
        if (NTSTATUS hst = typed(exception_port, TT_OBJ_CUSTOM, er)) return hst;
        int k = er->u.custom.kind;
        if (k != 0x4C504343 && k != 0x4C50434D && k != 0x4C504357) return ST_OBJECT_TYPE_MISMATCH;
    }
    return (NTSTATUS)0xC00000BB; /* STATUS_NOT_SUPPORTED */
}

/* Windows' NtCreateProcess is NtCreateProcessEx with its options folded into Flags: the inherit argument and the
 * low tag bit of the section (breakaway) and debug port (no debug inherit) handles. */
static WINAPI NTSTATUS tt_NtCreateProcess(HANDLE *out, ACCESS_MASK access, const OA *oa,
                                          HANDLE parent_proc, BOOLEAN inherit_table,
                                          HANDLE section_h, HANDLE debug_port, HANDLE exception_port)
{
    ULONG flags = (inherit_table ? 0x4u /* INHERIT_HANDLES */ : 0) | (((ULONG_PTR)section_h & 1) ? 0x1u : 0) |
                  (((ULONG_PTR)debug_port & 1) ? 0x2u : 0);
    return tt_NtCreateProcessEx(out, access, oa, parent_proc, flags, section_h, debug_port, exception_port, 0);
}

/* The application-compatibility (shim) cache. Nothing fills it here, so a lookup finds no entry and the caller
 * evaluates the image itself.
 * Known from the Server 2003 kernel: a class past the last one is STATUS_INVALID_PARAMETER; remove, update and flush
 * (1-3) need SeTcbPrivilege. Assumed alike: the snapshot and database-refresh classes (4, 5, 7). Not known for
 * Windows 10: the quirk, hardware-id and process-data classes (8-10), which ordinary processes issue; they get the
 * generic STATUS_NOT_SUPPORTED. The Windows 10 layout of the data is undocumented: the read probe is only a fault
 * guard for its first bytes, not a claim about the structure, and what an empty image name answers is unverified. */
static WINAPI NTSTATUS tt_NtApphelpCacheControl(ULONG service_class, const void *service_data)
{
    enum { Lookup = 0, Snapshot = 5, LookupCdb = 6, RefreshCdb = 7, LookupWndb = 11, Max = 12 };
    if (service_class >= Max) return ST_INVALID_PARAMETER;
    if (service_class != Lookup && service_class != LookupCdb && service_class != LookupWndb)
        return service_class <= Snapshot || service_class == RefreshCdb ? ST_ACCESS_DENIED
                                                                        : (NTSTATUS)0xC00000BB; /* STATUS_NOT_SUPPORTED */
    if (!service_data) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(service_data, sizeof(UNICODE_STRING), &pst)) return pst;
    return (NTSTATUS)0xC0000225; /* STATUS_NOT_FOUND */
}

static WINAPI NTSTATUS tt_NtCreateCrossVmEvent(HANDLE *out, ACCESS_MASK access, const OA *oa,
                                               ULONG flags, const void *vmid, const void *event_guid)
{
    (void)access; (void)flags;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    if (oa) {
        std::u16string n;
        OA oa_copy = {};
        if (NTSTATUS st = object_name(oa, n, false, &oa_copy)) return st;
        if (oa_copy.SecurityDescriptor && !obj_probe_sd(oa_copy.SecurityDescriptor, &pst)) return pst;
    }
    if (vmid && !tt_probe_read_range(vmid, 16, &pst)) return pst;
    if (!event_guid) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(event_guid, 16, &pst)) return pst;
    return (NTSTATUS)0xC00000BB; /* STATUS_NOT_SUPPORTED */
}

static WINAPI NTSTATUS tt_NtCreateCrossVmMutant(HANDLE *out, ACCESS_MASK access, const OA *oa,
                                                ULONG flags, const void *guid1, const void *guid2)
{
    (void)access; (void)flags;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    if (oa) {
        std::u16string n;
        OA oa_copy = {};
        if (NTSTATUS st = object_name(oa, n, false, &oa_copy)) return st;
        if (oa_copy.SecurityDescriptor && !obj_probe_sd(oa_copy.SecurityDescriptor, &pst)) return pst;
    }
    if (!guid1) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(guid1, 16, &pst)) return pst;
    if (guid2 && !tt_probe_read_range(guid2, 16, &pst)) return pst;
    return (NTSTATUS)0xC00000BB; /* STATUS_NOT_SUPPORTED */
}

static WINAPI TT_NOSP NTSTATUS tt_NtAcquireCrossVmMutant(HANDLE mutant_h, const int64_t *timeout)
{
    /* Validate handle BEFORE probing optional timeout */
    tt::Ref mr;
    DWORD granted; if (NTSTATUS hst = tt_nt_ref_rights(mutant_h, TT_OBJ_MUTEX, mr, &granted)) return hst;
    if (granted && !(granted & 0x00100000u /* SYNCHRONIZE */)) return ST_ACCESS_DENIED;
    if (timeout) {
        NTSTATUS pst = 0;
        if (!tt_probe_read_range(timeout, sizeof(int64_t), &pst)) return pst;
    }
    return (NTSTATUS)0xC00000BB; /* STATUS_NOT_SUPPORTED */
}

static WINAPI NTSTATUS tt_NtUmsThreadYield(void *scheduler_param)
{
    (void)scheduler_param;
    return (NTSTATUS)0xC00000BB; /* STATUS_NOT_SUPPORTED (non-UMS thread / UMS unavailable) */
}

TT_EXPORTS("ntdll", ntdll_obj,
    TT_X(NtCreateDirectoryObject), TT_X(NtCreateDirectoryObjectEx),
    TT_X(NtOpenDirectoryObject), TT_X(NtQueryDirectoryObject),
    TT_X(NtCreateSymbolicLinkObject), TT_X(NtOpenSymbolicLinkObject),
    TT_X(NtQuerySymbolicLinkObject), TT_X(NtSetInformationSymbolicLink),
    TT_X(NtMakePermanentObject), TT_X(NtMakeTemporaryObject),
    TT_X(NtOpenSession), TT_X(NtNotifyChangeSession),
    TT_X(NtCreateJobSet), TT_X(NtAcquireProcessActivityReference), TT_X(NtCreateProcess),
    TT_X(NtCreateProcessEx), TT_X(NtApphelpCacheControl),
    TT_X(NtCreateCrossVmEvent), TT_X(NtCreateCrossVmMutant), TT_X(NtAcquireCrossVmMutant),
    TT_X(NtUmsThreadYield),
    TT_X(NtCreateEvent), TT_X(NtOpenEvent), TT_X(NtSetEvent), TT_X(NtResetEvent), TT_X(NtClearEvent),
    TT_X(NtPulseEvent), TT_X(NtSetEventBoostPriority), TT_X(NtQueryEvent), TT_X(NtCreateMutant), TT_X(NtOpenMutant), TT_X(NtReleaseMutant),
    TT_X(NtQueryMutant), TT_X(NtCreateSemaphore), TT_X(NtOpenSemaphore), TT_X(NtReleaseSemaphore), TT_X(NtQuerySemaphore),
    TT_X(NtCreateTimer), TT_X(NtOpenTimer), TT_X(NtSetTimer), TT_X(NtCancelTimer), TT_X(NtQueryTimer),
    TT_X(NtCreateTimer2), TT_X(NtCreateIRTimer), TT_X(NtSetTimer2), TT_X(NtCancelTimer2), TT_X(NtSetIRTimer), TT_X(NtSetTimerEx), TT_X(NtSignalAndWaitForSingleObject),
    TT_X(NtCreateKeyedEvent), TT_X(NtOpenKeyedEvent), TT_X(NtWaitForKeyedEvent), TT_X(NtReleaseKeyedEvent),
    TT_X(NtAlertThreadByThreadId), TT_X(NtWaitForAlertByThreadId),
    { "ZwCreateDirectoryObject", (void *)tt_NtCreateDirectoryObject },
    { "ZwCreateDirectoryObjectEx", (void *)tt_NtCreateDirectoryObjectEx },
    { "ZwOpenDirectoryObject", (void *)tt_NtOpenDirectoryObject }, { "ZwQueryDirectoryObject", (void *)tt_NtQueryDirectoryObject },
    { "ZwCreateSymbolicLinkObject", (void *)tt_NtCreateSymbolicLinkObject },
    { "ZwOpenSymbolicLinkObject", (void *)tt_NtOpenSymbolicLinkObject }, { "ZwQuerySymbolicLinkObject", (void *)tt_NtQuerySymbolicLinkObject },
    { "ZwSetInformationSymbolicLink", (void *)tt_NtSetInformationSymbolicLink },
    { "ZwMakePermanentObject", (void *)tt_NtMakePermanentObject }, { "ZwMakeTemporaryObject", (void *)tt_NtMakeTemporaryObject },
    { "ZwOpenSession", (void *)tt_NtOpenSession }, { "ZwNotifyChangeSession", (void *)tt_NtNotifyChangeSession },
    { "ZwCreateJobSet", (void *)tt_NtCreateJobSet }, { "ZwAcquireProcessActivityReference", (void *)tt_NtAcquireProcessActivityReference },
    { "ZwCreateProcess", (void *)tt_NtCreateProcess },
    { "ZwCreateProcessEx", (void *)tt_NtCreateProcessEx }, { "ZwApphelpCacheControl", (void *)tt_NtApphelpCacheControl },
    { "ZwCreateCrossVmEvent", (void *)tt_NtCreateCrossVmEvent }, { "ZwCreateCrossVmMutant", (void *)tt_NtCreateCrossVmMutant },
    { "ZwAcquireCrossVmMutant", (void *)tt_NtAcquireCrossVmMutant }, { "ZwUmsThreadYield", (void *)tt_NtUmsThreadYield },
    { "ZwCreateEvent", (void *)tt_NtCreateEvent },
    { "ZwOpenEvent", (void *)tt_NtOpenEvent }, { "ZwSetEvent", (void *)tt_NtSetEvent }, { "ZwResetEvent", (void *)tt_NtResetEvent },
    { "ZwClearEvent", (void *)tt_NtClearEvent }, { "ZwPulseEvent", (void *)tt_NtPulseEvent }, { "ZwQueryEvent", (void *)tt_NtQueryEvent },
    { "ZwCreateMutant", (void *)tt_NtCreateMutant }, { "ZwOpenMutant", (void *)tt_NtOpenMutant }, { "ZwReleaseMutant", (void *)tt_NtReleaseMutant },
    { "ZwQueryMutant", (void *)tt_NtQueryMutant }, { "ZwCreateSemaphore", (void *)tt_NtCreateSemaphore },
    { "ZwOpenSemaphore", (void *)tt_NtOpenSemaphore }, { "ZwReleaseSemaphore", (void *)tt_NtReleaseSemaphore },
    { "ZwQuerySemaphore", (void *)tt_NtQuerySemaphore }, { "ZwCreateTimer", (void *)tt_NtCreateTimer }, { "ZwOpenTimer", (void *)tt_NtOpenTimer },
    { "ZwSetTimer", (void *)tt_NtSetTimer }, { "ZwCancelTimer", (void *)tt_NtCancelTimer }, { "ZwQueryTimer", (void *)tt_NtQueryTimer },
    { "ZwCreateTimer2", (void *)tt_NtCreateTimer2 }, { "ZwCreateIRTimer", (void *)tt_NtCreateIRTimer },
    { "ZwSetTimer2", (void *)tt_NtSetTimer2 }, { "ZwCancelTimer2", (void *)tt_NtCancelTimer2 },
    { "ZwSetIRTimer", (void *)tt_NtSetIRTimer }, { "ZwSetTimerEx", (void *)tt_NtSetTimerEx },
    { "ZwSignalAndWaitForSingleObject", (void *)tt_NtSignalAndWaitForSingleObject }, { "ZwCreateKeyedEvent", (void *)tt_NtCreateKeyedEvent },
    { "ZwOpenKeyedEvent", (void *)tt_NtOpenKeyedEvent }, { "ZwWaitForKeyedEvent", (void *)tt_NtWaitForKeyedEvent },
    { "ZwReleaseKeyedEvent", (void *)tt_NtReleaseKeyedEvent })
TT_EXPORTS("kernel32", ntdll_obj_k32, TT_X(BaseGetNamedObjectDirectory))
