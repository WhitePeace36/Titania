/*
 * setupapi: INF files, file queues, INF-driven installs and cabinets.
 *
 *  - INF parsing (SetupOpenInfFile, SetupOpenAppendInfFile, SetupFindFirstLine/NextLine/NextMatchLine,
 *    SetupGetLineText, SetupGetStringField, SetupGetIntField, SetupGetMultiSzField, SetupGetBinaryField,
 *    SetupGetLineCount/ByIndex, SetupEnumInfSections, SetupGetInfInformation and the SetupQueryInf*
 *    queries): Windows' grammar (sections, key = fields, quotes with "" escapes, ';' comments, '\' line
 *    continuation), %strkey% substitution from [Strings] and %dirid% directory ids, appended files.
 *    ANSI, UTF-8 (BOM) and UTF-16 files.
 *  - File queues (SetupOpenFileQueue, SetupQueueCopy/Delete/Rename and their *Section and Default
 *    forms, SetupCommitFileQueue) with the SPFILENOTIFY_* callback protocol; a source file that is
 *    not on disk is taken from the cabinet its [SourceDisksNames] entry names (the tag file), as on
 *    Windows. SetupDefaultQueueCallback and its context.
 *  - SetupInstallFromInfSection / SetupInstallFilesFromInfSection: CopyFiles, DelFiles, RenFiles,
 *    AddReg, DelReg, RegisterDlls, UnregisterDlls.
 *  - SetupIterateCabinet (src/cab.cpp underneath) and SetupCopyOEMInf.
 *  - SetupRegisterOsComponent and friends (the "exception package" registry DirectX setup uses).
 * The DirectX End-User Runtime's setup (DXSETUP.exe, dsetup32.dll, dxupdate.dll, infinst.exe) runs
 * on these. Strings are UTF-16 inside; the A functions convert with the ANSI code page.
 */
#include "titania.h"
#include "util/acp_cut.h"
#include "util/ascii.h"
#include "util/code_ptr.h"
#include "util/call_refs.h"
#include "util/dir_rm.h"
#include "util/fd_io.h"
#include "util/fnv1a.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/guest_scratch.h"
#include "util/guid.h"
#include "util/host_io.h"
#include "util/mb_tail.h"
#include "util/peek_len.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "msi.h"
#include "lnk.h"
#include "cab.h"
#include "com_server.h"
#include "util/file_save.h"
#include "util/k32_alloc.h"
#include "util/sized_read.h"
#include "util/reg_list.h"
#include "util/copy_over.h"
#include "util/nosuspend.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
extern __thread bool tt_unwind_ending;
#include <algorithm>
#include <atomic>
#include <deque>
#include <dirent.h>
#include <fcntl.h>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sys/stat.h>
#include <unordered_map>
#include <unordered_set>
#include <unistd.h>
#include <new>
#include <errno.h>

extern void tt_ci_cache_invalidate_dir(const char *unix_path);   /* process_env.cpp */

using msi::api;
using msi::ansi_to_u16;
using msi::u16_to_ansi;
using msi::wz;
using msi::wc;
using msi::u8;

typedef HANDLE HKEY;
namespace {

/* ------------------------------------------------------------------ constants */

constexpr DWORD E_EXPECTED_SECTION_NAME = 0xE0000000, E_BAD_SECTION_NAME_LINE = 0xE0000001, E_SECTION_NAME_TOO_LONG = 0xE0000002,
                E_WRONG_INF_STYLE = 0xE0000100, E_SECTION_NOT_FOUND = 0xE0000101, E_LINE_NOT_FOUND = 0xE0000102,
                E_BAD_SERVICE_INSTALLSECT = 0xE0000217;
constexpr DWORD ERR_INVALID_PARAMETER = 87, ERR_INSUFFICIENT_BUFFER = 122, ERR_INVALID_HANDLE = 6, ERR_INVALID_DATA = 13,
                ERR_FILE_NOT_FOUND = 2, ERR_PATH_NOT_FOUND = 3, ERR_NOT_ENOUGH_MEMORY = 8, ERR_FILE_EXISTS = 80,
                ERR_NO_MORE_ITEMS = 259, ERR_INVALID_USER_BUFFER = 1784, ERR_CANCELLED = 1223, ERR_NOT_FOUND = 1168,
                ERR_BAD_FORMAT = 11, ERR_FILE_CORRUPT = 1392, ERR_ALREADY_EXISTS = 183, ERR_INVALID_FUNCTION = 1,
                ERR_ACCESS_DENIED = 5, ERR_INVALID_DRIVE = 15, ERR_DIRECTORY = 267;
enum : UINT { INF_STYLE_NONE = 0, INF_STYLE_OLDNT = 1, INF_STYLE_WIN4 = 2 };
enum : UINT { SPFILENOTIFY_STARTQUEUE = 1, SPFILENOTIFY_ENDQUEUE, SPFILENOTIFY_STARTSUBQUEUE, SPFILENOTIFY_ENDSUBQUEUE,
              SPFILENOTIFY_STARTDELETE, SPFILENOTIFY_ENDDELETE, SPFILENOTIFY_DELETEERROR, SPFILENOTIFY_STARTRENAME,
              SPFILENOTIFY_ENDRENAME, SPFILENOTIFY_RENAMEERROR, SPFILENOTIFY_STARTCOPY, SPFILENOTIFY_ENDCOPY,
              SPFILENOTIFY_COPYERROR, SPFILENOTIFY_NEEDMEDIA, SPFILENOTIFY_QUEUESCAN, SPFILENOTIFY_CABINETINFO,
              SPFILENOTIFY_FILEINCABINET, SPFILENOTIFY_NEEDNEWCABINET, SPFILENOTIFY_FILEEXTRACTED,
              SPFILENOTIFY_FILEOPDELAYED = 0x14,
              SPFILENOTIFY_QUEUESCAN_EX = 0x18,
              SPFILENOTIFY_STARTREGISTRATION = 0x19, SPFILENOTIFY_ENDREGISTRATION = 0x20,
              SPFILENOTIFY_QUEUESCAN_SIGNERINFO = 0x40 };
enum : DWORD { SPQ_SCAN_FILE_PRESENCE = 0x01, SPQ_SCAN_FILE_VALIDITY = 0x02, SPQ_SCAN_USE_CALLBACK = 0x04,
               SPQ_SCAN_USE_CALLBACKEX = 0x08, SPQ_SCAN_INFORM_USER = 0x10, SPQ_SCAN_PRUNE_COPY_QUEUE = 0x20,
               SPQ_SCAN_USE_CALLBACK_SIGNERINFO = 0x40, SPQ_SCAN_PRUNE_DELREN = 0x80 };
enum : UINT { FILEOP_COPY = 0, FILEOP_RENAME = 1, FILEOP_DELETE = 2 };
enum : UINT { FILEOP_ABORT = 0, FILEOP_DOIT = 1, FILEOP_SKIP = 2, FILEOP_NEWPATH = 4 };
enum : UINT { SPINST_LOGCONFIG = 1, SPINST_INIFILES = 2, SPINST_REGISTRY = 4, SPINST_INI2REG = 8, SPINST_FILES = 0x10,
              SPINST_BITREG = 0x20, SPINST_REGSVR = 0x40, SPINST_UNREGSVR = 0x80, SPINST_PROFILEITEMS = 0x100,
              SPINST_COPYINF = 0x200, SPINST_REGISTERCALLBACKAWARE = 0x80000 };
enum : DWORD { SP_COPY_DELETESOURCE = 1, SP_COPY_REPLACEONLY = 2, SP_COPY_NEWER_OR_SAME = 4, SP_COPY_NOOVERWRITE = 8,
               SP_COPY_SOURCE_ABSOLUTE = 0x40, SP_COPY_SOURCEPATH_ABSOLUTE = 0x80, SP_COPY_IN_USE_NEEDS_REBOOT = 0x100,
               SP_COPY_FORCE_IN_USE = 0x200, SP_COPY_FORCE_NOOVERWRITE = 0x1000,
               SP_COPY_FORCE_NEWER = 0x2000, SP_COPY_NEWER_ONLY = 0x10000, SP_COPY_IN_USE_TRY_RENAME = 0x04000000 };
enum : DWORD { SPFILEQ_FILE_IN_USE = 1, SPFILEQ_REBOOT_RECOMMENDED = 2 };
/* the flags field of a CopyFiles line (INF syntax): a different bit layout from SP_COPY_* */
enum : DWORD { COPYFLG_WARN_IF_SKIP = 1, COPYFLG_NOSKIP = 2, COPYFLG_NOVERSIONCHECK = 4, COPYFLG_FORCE_FILE_IN_USE = 8,
               COPYFLG_NO_OVERWRITE = 0x10, COPYFLG_NO_VERSION_DIALOG = 0x20, COPYFLG_OVERWRITE_OLDER_ONLY = 0x40,
               COPYFLG_PROTECTED_WINDOWS_DRIVER_FILE = 0x100, COPYFLG_REPLACEONLY = 0x400, COPYFLG_NODECOMP = 0x800,
               COPYFLG_REPLACE_BOOT_FILE = 0x1000, COPYFLG_NOPRUNE = 0x2000, COPYFLG_IN_USE_RENAME = 0x4000 };
enum : DWORD { SPOST_NONE = 0, SPOST_PATH = 1, SPOST_URL = 2 };
enum : DWORD { SUOI_FORCEDELETE = 1 };
enum : DWORD { INFINFO_INF_SPEC_IS_HINF = 1, INFINFO_INF_NAME_IS_ABSOLUTE, INFINFO_DEFAULT_SEARCH, INFINFO_REVERSE_DEFAULT_SEARCH,
               INFINFO_INF_PATH_LIST_SEARCH };
enum : int { DIRID_ABSOLUTE = -1, DIRID_NULL = 0, DIRID_SRCPATH = 1, DIRID_WINDOWS = 10, DIRID_SYSTEM = 11, DIRID_DRIVERS = 12,
             DIRID_INF = 17, DIRID_HELP = 18, DIRID_FONTS = 20, DIRID_VIEWERS = 21, DIRID_COLOR = 23, DIRID_APPS = 24,
             DIRID_SHARED = 25, DIRID_BOOT = 30, DIRID_SYSTEM16 = 50, DIRID_SPOOL = 51, DIRID_SPOOLDRIVERS = 52,
             DIRID_USERPROFILE = 53, DIRID_LOADER = 54, DIRID_PRINTPROCESSOR = 55, DIRID_ABSOLUTE_16BIT = 0xffff,
             DIRID_USER = 0x8000, MIN_CSIDL_DIRID = 0x4000, MAX_CSIDL_DIRID = 0x403f };
constexpr size_t MAX_SECTION_NAME_LEN = 255, MAX_FIELD_LEN = 511, MAX_STRING_LEN = 4097;
constexpr unsigned MAX_PATH_ = 260;

typedef UINT (WINAPI *file_cb)(void *ctx, UINT notif, UINT_PTR p1, UINT_PTR p2);

struct INFCONTEXT { void *Inf, *CurrentInf; UINT Section, Line; };
struct FILEPATHS_W { const WCHAR *Target, *Source; UINT Win32Error; DWORD Flags; };
struct FILEPATHS_A { const char *Target, *Source; UINT Win32Error; DWORD Flags; };
#ifdef __x86_64__
#pragma pack(push, 8)
#else
#pragma pack(push, 1)
#endif
struct FILEPATHS_SIGNERINFO_W_ {
    const WCHAR *Target, *Source;
    UINT Win32Error;
    DWORD Flags;
    const WCHAR *DigitalSigner, *Version, *CatalogFile;
};
struct FILEPATHS_SIGNERINFO_A_ {
    const char *Target, *Source;
    UINT Win32Error;
    DWORD Flags;
    const char *DigitalSigner, *Version, *CatalogFile;
};
struct SOURCE_MEDIA_W { const WCHAR *Reserved, *Tagfile, *Description, *SourcePath, *SourceFile; DWORD Flags; };
struct SOURCE_MEDIA_A { const char *Reserved, *Tagfile, *Description, *SourcePath, *SourceFile; DWORD Flags; };
struct CABINET_INFO_W { const WCHAR *CabinetPath, *CabinetFile, *DiskName; USHORT SetId, CabinetNumber; };
struct CABINET_INFO_A { const char *CabinetPath, *CabinetFile, *DiskName; USHORT SetId, CabinetNumber; };
struct FILE_IN_CABINET_INFO_W { const WCHAR *NameInCabinet; DWORD FileSize, Win32Error; WORD DosDate, DosTime, DosAttribs; WCHAR FullTargetName[MAX_PATH_]; };
struct FILE_IN_CABINET_INFO_A { const char *NameInCabinet; DWORD FileSize, Win32Error; WORD DosDate, DosTime, DosAttribs; char FullTargetName[MAX_PATH_]; };
struct SP_REGISTER_CONTROL_STATUSW { DWORD cbSize; const WCHAR *FileName; DWORD Win32Error, FailureCode; };
struct SP_REGISTER_CONTROL_STATUSA { DWORD cbSize; const char *FileName; DWORD Win32Error, FailureCode; };
struct SP_INF_INFORMATION { DWORD InfStyle, InfCount; BYTE VersionData[1]; };
#pragma pack(pop)
#ifdef __x86_64__
static_assert(sizeof(FILEPATHS_SIGNERINFO_W_) == 48, "FILEPATHS_SIGNERINFO_W x64 size");
static_assert(sizeof(FILEPATHS_SIGNERINFO_A_) == 48, "FILEPATHS_SIGNERINFO_A x64 size");
#else
static_assert(sizeof(FILEPATHS_SIGNERINFO_W_) == 28, "FILEPATHS_SIGNERINFO_W i386 size");
static_assert(sizeof(FILEPATHS_SIGNERINFO_A_) == 28, "FILEPATHS_SIGNERINFO_A i386 size");
#endif
static_assert(sizeof(FILE_IN_CABINET_INFO_W) == (TT_64 ? 544 : 538), "FILE_IN_CABINET_INFO_W size");
static_assert(offsetof(FILE_IN_CABINET_INFO_W, FileSize) == (TT_64 ? 8 : 4), "FILE_IN_CABINET_INFO_W FileSize offset");
static_assert(offsetof(FILE_IN_CABINET_INFO_W, DosDate) == (TT_64 ? 16 : 12), "FILE_IN_CABINET_INFO_W DosDate offset");
static_assert(offsetof(FILE_IN_CABINET_INFO_W, FullTargetName) == (TT_64 ? 22 : 18), "FILE_IN_CABINET_INFO_W FullTargetName offset");
static_assert(sizeof(FILE_IN_CABINET_INFO_A) == (TT_64 ? 288 : 278), "FILE_IN_CABINET_INFO_A size");
static_assert(offsetof(FILE_IN_CABINET_INFO_A, FileSize) == (TT_64 ? 8 : 4), "FILE_IN_CABINET_INFO_A FileSize offset");
static_assert(offsetof(FILE_IN_CABINET_INFO_A, DosDate) == (TT_64 ? 16 : 12), "FILE_IN_CABINET_INFO_A DosDate offset");
static_assert(offsetof(FILE_IN_CABINET_INFO_A, FullTargetName) == (TT_64 ? 22 : 18), "FILE_IN_CABINET_INFO_A FullTargetName offset");
static_assert(sizeof(SP_INF_INFORMATION) == (TT_64 ? 12 : 9), "SP_INF_INFORMATION size");
static_assert(offsetof(SP_INF_INFORMATION, InfCount) == 4, "SP_INF_INFORMATION InfCount offset");
static_assert(offsetof(SP_INF_INFORMATION, VersionData) == 8, "SP_INF_INFORMATION VersionData offset");

inline const WCHAR *W(const char16_t *s) { return (const WCHAR *)s; }
void set_error(DWORD e) { tt_set_last_error(e); }
DWORD last_error() { return api<DWORD (WINAPI *)(void)>("kernel32", "GetLastError")(); }
TT_DEFINE_CACHED_DLL_API(k32, "kernel32")
TT_DEFINE_CACHED_DLL_API(adv, "advapi32")

ustr from_a(const char *s) { return s ? ansi_to_u16(s) : ustr(); }
bool ieq(const ustr &a, const ustr &b) { return tt_u16_ieq(a, b); }
/* the case-insensitive key ieq compares: ASCII letters lowered */
ustr fold(const ustr &a) { return tt_u16_ascii_lower(a); }
bool is_space(char16_t c) { return c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v' || c == 0xa0 || c == 0x3000; }
ustr dir_of(const ustr &p)
{
    size_t s = p.find_last_of(u"\\/");
    if (s == ustr::npos) return ustr();
    ustr d = p.substr(0, s);
    if (d.size() == 2 && d[1] == u':') d += u'\\';
    return d;
}
ustr base_of(const ustr &p) { size_t s = p.find_last_of(u"\\/"); return s == ustr::npos ? p : p.substr(s + 1); }
ustr join(const ustr &a, const ustr &b)
{
    if (a.empty()) return b;
    if (b.empty()) return a;
    ustr r = a;
    if (r.back() != u'\\') r += u'\\';
    size_t i = 0;
    while (i < b.size() && b[i] == u'\\') i++;
    return r + b.substr(i);
}

/* ------------------------------------------------------------------ INF files */

struct SetupRefCount {
    std::atomic<uint32_t> n{1};
    SetupRefCount() = default;
    SetupRefCount(const SetupRefCount &) : n(1) {}
    SetupRefCount &operator=(const SetupRefCount &) { return *this; }
};
template <class T> struct SetupRefPtr {
    T *p = nullptr;
    SetupRefPtr() = default;
    SetupRefPtr(std::nullptr_t) noexcept : p(nullptr) {}
    explicit SetupRefPtr(T *raw) : p(raw) {}
    SetupRefPtr(const SetupRefPtr &o) : p(o.p) { if (p) p->refs.n.fetch_add(1, std::memory_order_relaxed); }
    SetupRefPtr(SetupRefPtr &&o) noexcept : p(o.p) { o.p = nullptr; }
    ~SetupRefPtr() { reset(); }
    SetupRefPtr &operator=(const SetupRefPtr &o) noexcept { T *np = o.p; if (np) np->refs.n.fetch_add(1, std::memory_order_relaxed); reset(np); return *this; }
    SetupRefPtr &operator=(SetupRefPtr &&o) noexcept { if (this != &o) { T *np = o.p; o.p = nullptr; reset(np); } return *this; }
    void reset(T *raw = nullptr) noexcept { T *old = p; p = raw; if (old && old->refs.n.fetch_sub(1, std::memory_order_acq_rel) == 1) delete old; }
    T *get() const { return p; }
    T *operator->() const { return p; }
    T &operator*() const { return *p; }
    explicit operator bool() const { return p != nullptr; }
};

struct Line { bool has_key = false; ustr key; std::vector<ustr> fields; };
struct Section { ustr name; std::vector<Line> lines; };
struct Inf {
    SetupRefCount refs;
    uint32_t magic = 0x464E4954;   /* "TINF" */
    std::vector<Section> sections;
    int strings = -1;
    ustr path;                       /* full Windows path */
    UINT style = INF_STYLE_WIN4;
    SetupRefPtr<Inf> next;           /* appended files (protected by head_owner->mu or mu) */
    Inf *tail = nullptr;             /* last node in appended list (protected by mu; nullptr == this) */
    Inf *head_owner = nullptr;       /* head of appended list for child nodes */
    std::map<int, ustr> dirids;      /* SetupSetDirectoryId (protected by mu) */
    mutable pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    /* hashed lookups (an INF with many sections or strings stays linear to parse): section name and
     * [Strings] key, folded; the first line of a key wins */
    std::unordered_map<ustr, int> section_index;
    std::unordered_map<ustr, size_t> string_index;
    /* UpdSpSetDynamicString values (folded key), under g_dyn_strings_lock: the parsed sections stay
     * read-only after parse, so readers walk Section/Line pointers without a lock */
    std::unordered_map<ustr, ustr> dyn_strings;

    ~Inf()
    {
        tail = nullptr;
        SetupRefPtr<Inf> cur = std::move(next);
        while (cur) {
            SetupRefPtr<Inf> nxt = std::move(cur->next);
            cur = std::move(nxt);
        }
        pthread_mutex_destroy(&mu);
    }

    int find(const ustr &n) const
    {
        auto it = section_index.find(fold(n));
        return it == section_index.end() ? -1 : it->second;
    }
    int add_section(const ustr &n)
    {
        auto r = section_index.emplace(fold(n), (int)sections.size());
        if (r.second) sections.push_back({ n, {} });
        return r.first->second;
    }
    const Line *line(UINT s, UINT l) const { return s < sections.size() && l < sections[s].lines.size() ? &sections[s].lines[l] : nullptr; }
    const ustr *field(UINT s, UINT l, DWORD i) const
    {
        const Line *ln = line(s, l);
        if (!ln) return nullptr;
        if (!i) return ln->has_key ? &ln->key : nullptr;
        return i - 1 < ln->fields.size() ? &ln->fields[i - 1] : nullptr;
    }
};
pthread_mutex_t infs_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t g_dyn_strings_lock = PTHREAD_MUTEX_INITIALIZER;   /* after infs_lock */
std::unordered_map<void *, SetupRefPtr<Inf>> infs;   /* open handles (only the head of each appended list) */
SetupRefPtr<Inf> inf_of(void *h)
{
    tt::SysvScopedLock l(infs_lock);
    auto it = infs.find(h);
    return it != infs.end() ? it->second : nullptr;
}
inline const Inf *inf_lock_owner(const Inf *f) { return (f && f->head_owner) ? f->head_owner : f; }
std::vector<const Inf *> inf_chain(const Inf *f)
{
    std::vector<const Inf *> out;
    if (!f) return out;
    tt::SysvScopedLock l(inf_lock_owner(f)->mu);
    size_t n = 0;
    for (const Inf *g = f; g; g = g->next.get()) n++;
    if (!tt::try_vec_grow(out, n)) return out;
    for (const Inf *g = f; g; g = g->next.get()) out.push_back(g);
    return out;
}
/* a context names the head and the file of its line; either must be one of ours */
bool probe_wstr_in(const WCHAR *s, ustr &out, size_t max_chars = 0);
bool probe_astr_in(const char *s, ustr &out, size_t max_chars = 0);
bool probe_opt_wstr(const WCHAR *s, ustr &out) { if (!s) { out.clear(); return true; } return probe_wstr_in(s, out); }
bool probe_opt_astr(const char *s, ustr &out) { if (!s) { out.clear(); return true; } return probe_astr_in(s, out); }

struct InfCtxPin {
    SetupRefPtr<Inf> head;
    Inf *cur = nullptr;
    INFCONTEXT c = {};   /* the context as ctx_file read it: the program can change its own at any time */
    explicit operator bool() const { return cur != nullptr; }
    Inf *operator->() const { return cur; }
    Inf *get() const { return cur; }
};
InfCtxPin ctx_file(const INFCONTEXT *c)
{
    if (!c || !tt_mem_readable(c, sizeof *c)) return {};
    const INFCONTEXT s = *c;
    SetupRefPtr<Inf> head = inf_of(s.Inf);
    if (!head) return {};
    tt::SysvScopedLock l(head->mu);
    for (Inf *f = head.get(); f; f = f->next.get())
        if (f == s.CurrentInf) return { head, f, s };
    return {};
}

/* The parser: Windows' INF grammar, the state machine Wine's setupapi uses (and which its tests pin
 * down against Windows): a line is "key = f1, f2" or "f1, f2"; quotes group (and "" is a quote),
 * ';' starts a comment, a backslash at the end of a line continues it, spaces around fields go. */
enum PState { LINE_START, SECTION_NAME, KEY_NAME, VALUE_NAME, EOL_BACKSLASH, QUOTES, LEADING_SPACES, TRAILING_SPACES, COMMENT };
struct Parser {
    const char16_t *start, *end;
    Inf *file;
    PState state = LINE_START, stack[4];
    int sp = 0, cur_section = -1;
    Line *line = nullptr;
    unsigned line_pos = 1, broken_line = 0;
    DWORD error = 0;
    ustr token;

    void push(PState s) { if (sp < 4) stack[sp++] = s; }
    void pop() { state = sp ? stack[--sp] : LINE_START; }
    void set(PState s) { state = s; }
    bool eof(const char16_t *p) const { return p >= end || *p == 0x1a; }
    bool eol(const char16_t *p) const { return p >= end || *p == 0x1a || *p == '\n'; }
    void push_token(const char16_t *pos)
    {
        size_t len = (size_t)(pos - start);
        if (len > MAX_FIELD_LEN - token.size()) len = MAX_FIELD_LEN - token.size();
        for (size_t i = 0; i < len; i++) token += start[i] ? start[i] : u' ';
        start = pos;
    }
    bool add_section()
    {
        if (token.size() > MAX_SECTION_NAME_LEN) { error = E_SECTION_NAME_TOO_LONG; return false; }
        cur_section = file->add_section(token);
        token.clear();
        line = nullptr;
        return true;
    }
    bool add_field(bool is_key)
    {
        if (!line) {
            if (cur_section < 0) { error = E_EXPECTED_SECTION_NAME; return false; }
            file->sections[cur_section].lines.emplace_back();
            line = &file->sections[cur_section].lines.back();
        }
        if (is_key) { line->has_key = true; line->key = token; }
        else line->fields.push_back(token);
        token.clear();
        return true;
    }
    void close_line()
    {
        /* a single field without a key is the key too */
        if (line && line->fields.size() == 1 && !line->has_key) { line->has_key = true; line->key = line->fields[0]; }
        line = nullptr;
    }

    const char16_t *line_start(const char16_t *pos)
    {
        for (const char16_t *p = pos; !eof(p); p++) {
            switch (*p) {
            case '\n': line_pos++; close_line(); break;
            case ';': push(LINE_START); set(COMMENT); return p + 1;
            case '[': start = p + 1; set(SECTION_NAME); return p + 1;
            default:
                if (is_space(*p)) break;
                if (cur_section != -1) { start = p; set(KEY_NAME); return p; }
                if (!broken_line) broken_line = line_pos;
                break;
            }
        }
        close_line();
        return nullptr;
    }
    const char16_t *section_name(const char16_t *pos)
    {
        for (const char16_t *p = pos; !eol(p); p++)
            if (*p == ']') {
                push_token(p);
                if (!add_section()) return nullptr;
                push(LINE_START); set(COMMENT);   /* the rest of the line is ignored */
                return p + 1;
            }
        error = E_BAD_SECTION_NAME_LINE;
        return nullptr;
    }
    const char16_t *key_name(const char16_t *pos)
    {
        const char16_t *p, *token_end = start;
        for (p = pos; !eol(p); p++) {
            if (*p == ',') break;
            switch (*p) {
            case '=':
                push_token(token_end);
                if (!add_field(true)) return nullptr;
                start = p + 1; push(VALUE_NAME); set(LEADING_SPACES);
                return p + 1;
            case ';':
                push_token(token_end);
                if (!add_field(false)) return nullptr;
                push(LINE_START); set(COMMENT);
                return p + 1;
            case '"':
                push_token(p); start = p + 1; push(KEY_NAME); set(QUOTES);
                return p + 1;
            case '\\':
                push_token(token_end); start = p; push(KEY_NAME); set(EOL_BACKSLASH);
                return p;
            default:
                if (!is_space(*p)) token_end = p + 1;
                else { push_token(p); push(KEY_NAME); set(TRAILING_SPACES); return p; }
                break;
            }
        }
        push_token(token_end);
        set(VALUE_NAME);
        return p;
    }
    const char16_t *value_name(const char16_t *pos)
    {
        const char16_t *p, *token_end = start;
        for (p = pos; !eol(p); p++) {
            switch (*p) {
            case ';':
                push_token(token_end);
                if (!add_field(false)) return nullptr;
                push(LINE_START); set(COMMENT);
                return p + 1;
            case ',':
                push_token(token_end);
                if (!add_field(false)) return nullptr;
                start = p + 1; push(VALUE_NAME); set(LEADING_SPACES);
                return p + 1;
            case '"':
                push_token(p); start = p + 1; push(VALUE_NAME); set(QUOTES);
                return p + 1;
            case '\\':
                push_token(token_end); start = p; push(VALUE_NAME); set(EOL_BACKSLASH);
                return p;
            default:
                if (*p && !is_space(*p)) token_end = p + 1;
                else { push_token(p); push(VALUE_NAME); set(TRAILING_SPACES); return p; }
                break;
            }
        }
        push_token(token_end);
        if (!add_field(false)) return nullptr;
        set(LINE_START);
        return p;
    }
    const char16_t *eol_backslash(const char16_t *pos)
    {
        const char16_t *p;
        for (p = pos; !eof(p); p++) {
            switch (*p) {
            case '\n': line_pos++; start = p + 1; set(LEADING_SPACES); return p + 1;
            case '\\': continue;
            case ';': push(EOL_BACKSLASH); set(COMMENT); return p + 1;
            default:
                if (is_space(*p)) continue;
                push_token(p); pop();
                return p;
            }
        }
        start = p; pop();
        return p;
    }
    const char16_t *quotes(const char16_t *pos)
    {
        const char16_t *p;
        for (p = pos; !eol(p); p++)
            if (*p == '"') {
                if (p + 1 < end && p[1] == '"') { push_token(p + 1); start = p + 2; p++; }   /* "" */
                else { push_token(p); start = p + 1; pop(); return p + 1; }
            }
        push_token(p); pop();
        return p;
    }
    const char16_t *leading_spaces(const char16_t *pos)
    {
        const char16_t *p;
        for (p = pos; !eol(p); p++) {
            if (*p == '\\') { start = p; set(EOL_BACKSLASH); return p; }
            if (!is_space(*p)) break;
        }
        start = p; pop();
        return p;
    }
    const char16_t *trailing_spaces(const char16_t *pos)
    {
        const char16_t *p;
        for (p = pos; !eol(p); p++) {
            if (*p == '\\') { set(EOL_BACKSLASH); return p; }
            if (*p && !is_space(*p)) break;
        }
        pop();
        return p;
    }
    const char16_t *comment(const char16_t *pos)
    {
        const char16_t *p = pos;
        while (!eol(p)) p++;
        pop();
        return p;
    }
    DWORD run(const char16_t *buf, UINT *err_line)
    {
        const char16_t *pos = buf;
        start = buf;
        while (pos) {
            switch (state) {
            case LINE_START: pos = line_start(pos); break;
            case SECTION_NAME: pos = section_name(pos); break;
            case KEY_NAME: pos = key_name(pos); break;
            case VALUE_NAME: pos = value_name(pos); break;
            case EOL_BACKSLASH: pos = eol_backslash(pos); break;
            case QUOTES: pos = quotes(pos); break;
            case LEADING_SPACES: pos = leading_spaces(pos); break;
            case TRAILING_SPACES: pos = trailing_spaces(pos); break;
            case COMMENT: pos = comment(pos); break;
            }
        }
        if (error) { if (err_line) *err_line = line_pos; return error; }
        file->strings = file->find(u"Strings");
        if (file->strings >= 0) {
            const std::vector<Line> &ls = file->sections[file->strings].lines;
            for (size_t i = 0; i < ls.size(); i++) if (ls[i].has_key && !ls[i].fields.empty()) file->string_index.emplace(fold(ls[i].key), i);
        }
        /* nothing at all is a syntax error; text without a section is no INF of a known style */
        if (file->sections.empty()) { if (err_line) *err_line = 0; return *buf ? E_WRONG_INF_STYLE : 0xE0000003 /* ERROR_GENERAL_SYNTAX */; }
        if (file->strings == -1 && broken_line) { if (err_line) *err_line = broken_line; return E_EXPECTED_SECTION_NAME; }
        return 0;
    }
};

bool trybuf_eq(const tt::TryBuf &a, const tt::TryBuf &b)
{
    return a.size() == b.size() && (!a.size() || memcmp(a.data(), b.data(), a.size()) == 0);
}

/* the text of a file: UTF-16 (BOM or detected), UTF-8 with a BOM, else the ANSI code page */
bool decode_text_try(const tt::TryBuf &d, tt::TryBuf &u16)
{
    const uint8_t *p = (const uint8_t *)d.data();
    size_t n = d.size();
    const char16_t nul = 0;
    if (n >= 2 && p[0] == 0xFF && p[1] == 0xFE) {
        size_t bytes = ((n - 2) / 2) * 2;
        return u16.append(p + 2, bytes) && u16.append(&nul, sizeof nul);
    }
    if (n >= 2 && n % 2 == 0) {   /* UTF-16 without a BOM: ASCII text has every other byte zero */
        size_t zeros = 0, sample = n < 512 ? n : 512;
        for (size_t i = 1; i < sample; i += 2) zeros += !p[i];
        if (zeros * 2 >= sample / 2 + 1 && zeros >= 2)
            return u16.append(p, n) && u16.append(&nul, sizeof nul);
    }
    bool utf8_bom = (n >= 3 && p[0] == 0xEF && p[1] == 0xBB && p[2] == 0xBF);
    size_t off = utf8_bom ? 3u : 0u;
    UINT cp = utf8_bom ? 65001u : k32<UINT (WINAPI *)(void)>("GetACP")();
    auto m2w = k32<int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int)>("MultiByteToWideChar");
    char16_t wchunk[1024];
    while (off < n) {
        size_t take = std::min<size_t>(1024u, n - off);
        if (off + take < n) {
            size_t tail = tt_mb_tail(cp, d.data() + off, take);
            if (tail && tail < take) take -= tail;
        }
        bool ascii = true;
        for (size_t i = 0; i < take; i++) {
            if (p[off + i] >= 0x80) { ascii = false; break; }
        }
        if (ascii) {
            for (size_t i = 0; i < take; i++) wchunk[i] = (char16_t)p[off + i];
            if (!u16.append(wchunk, take * sizeof(char16_t))) return false;
        } else if (utf8_bom) {
            int wn = tt_utf8_to_utf16(d.data() + off, (int)take, (WCHAR *)wchunk, (int)(sizeof(wchunk) / sizeof(wchunk[0])));
            if (wn > 0) {
                if (!u16.append(wchunk, (size_t)wn * sizeof(char16_t))) return false;
            } else {
                int need = tt_utf8_to_utf16(d.data() + off, (int)take, nullptr, 0);
                if (need > 0) {
                    std::unique_ptr<WCHAR[]> dyn(new (std::nothrow) WCHAR[(size_t)need]);
                    if (!dyn) return false;
                    tt_utf8_to_utf16(d.data() + off, (int)take, dyn.get(), need);
                    if (!u16.append(dyn.get(), (size_t)need * sizeof(char16_t))) return false;
                }
            }
        } else {
            int wn = m2w ? m2w(0, 0, d.data() + off, (int)take, (WCHAR *)wchunk, (int)(sizeof(wchunk) / sizeof(wchunk[0]))) : 0;
            if (wn > 0) {
                if (!u16.append(wchunk, (size_t)wn * sizeof(char16_t))) return false;
            } else {
                int need = m2w ? m2w(0, 0, d.data() + off, (int)take, nullptr, 0) : 0;
                if (need > 0) {
                    std::unique_ptr<WCHAR[]> dyn(new (std::nothrow) WCHAR[(size_t)need]);
                    if (!dyn) return false;
                    m2w(0, 0, d.data() + off, (int)take, dyn.get(), need);
                    if (!u16.append(dyn.get(), (size_t)need * sizeof(char16_t))) return false;
                } else {
                    for (size_t i = 0; i < take; i++) wchunk[i] = (char16_t)p[off + i];
                    if (!u16.append(wchunk, take * sizeof(char16_t))) return false;
                }
            }
        }
        off += take;
    }
    return u16.append(&nul, sizeof nul);
}
bool read_file(const ustr &win, tt::TryBuf &out, DWORD &err)
{
    char *u = tt_win_to_unix(u8(win).c_str());
    if (!u) { err = ERR_PATH_NOT_FOUND; return false; }
    /* only a regular file (Z:\dev\zero or a FIFO must not block or grow without end) */
    struct stat st;
    int fd = tt_open_regular_ro(u, &st);
    int e = errno;
    free(u);
    if (fd < 0) {
        err = e == ENOENT ? ERR_FILE_NOT_FOUND
            : (e == EISDIR || e == EINVAL) ? 5 /* ERROR_ACCESS_DENIED */
            : tt_errno_to_win(e);
        return false;
    }
    if (st.st_size < 0) { close(fd); err = ERR_NOT_ENOUGH_MEMORY; return false; }
    std::unique_ptr<char[]> heap_buf(new (std::nothrow) char[65536]);
    char sbuf[1024];
    char *buf = heap_buf ? heap_buf.get() : sbuf;
    size_t bsz = heap_buf ? 65536u : sizeof sbuf;
    tt::TryBuf fresh;
    out.swap(fresh);
    for (;;) {
        ssize_t r = read(fd, buf, bsz);
        if (r < 0) {
            if (errno == EINTR) continue;
            int e2 = errno;
            close(fd);
            err = tt_errno_to_win(e2);
            return false;
        }
        if (r == 0) break;
        if (!out.append(buf, (size_t)r)) { close(fd); err = ERR_NOT_ENOUGH_MEMORY; return false; }
    }
    close(fd);
    return true;
}
ustr full_path(const ustr &p)
{
    auto gfp = k32<DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **)>("GetFullPathNameW");
    WCHAR b[512];
    DWORD n = gfp(wc(p), 512, b, nullptr);
    if (!n) return p;
    if (n < 512) return wz(b);
    std::unique_ptr<WCHAR[]> dyn(new (std::nothrow) WCHAR[(size_t)n + 1]);
    if (!dyn) return p;
    DWORD n2 = gfp(wc(p), n + 1, dyn.get(), nullptr);
    return (n2 && n2 <= n) ? ustr((const char16_t *)dyn.get(), n2) : p;
}

Inf *parse_inf(const ustr &path, UINT style, UINT *err_line, DWORD &err)
{
    tt::TryBuf data;
    if (!read_file(path, data, err)) return nullptr;
    tt::TryBuf text;
    if (!decode_text_try(data, text)) { err = ERR_NOT_ENOUGH_MEMORY; return nullptr; }
    { tt::TryBuf drop; data.swap(drop); }
    Inf *f = new (std::nothrow) Inf;
    if (!f) { err = ERR_NOT_ENOUGH_MEMORY; return nullptr; }
    f->path = path;
    const char16_t *tptr = reinterpret_cast<const char16_t *>(text.data());
    size_t tlen = text.size() / sizeof(char16_t);
    if (tlen > 0) tlen--;   /* exclude trailing NUL sentinel */
    Parser ps;
    ps.start = tptr; ps.end = tptr + tlen; ps.file = f;
    if ((err = ps.run(tptr, err_line))) { delete f; return nullptr; }
    /* the signature decides the style: $Windows NT$, $Chicago$ and $Windows 95$ are Windows 4 INFs */
    f->style = INF_STYLE_OLDNT;
    int v = f->find(u"Version");
    if (v >= 0)
        for (const Line &l : f->sections[v].lines)
            if (l.has_key && ieq(l.key, u"Signature") && !l.fields.empty() &&
                (ieq(l.fields[0], u"$Chicago$") || ieq(l.fields[0], u"$Windows NT$") || ieq(l.fields[0], u"$Windows 95$")))
                f->style = INF_STYLE_WIN4;
    /* Win11: the caller's style must include the file's style; a Windows 4 INF opened OLDNT-only fails too */
    if (!(style & f->style)) {
        if (err_line) *err_line = 0;
        delete f;
        err = E_WRONG_INF_STYLE;
        return nullptr;
    }
    return f;
}

/* ------------------------------------------------------------------ directory ids and substitution */

ustr windows_dir() { return u"C:\\windows"; }
ustr system_dir() { return u"C:\\windows\\system32"; }
ustr csidl_dir(int csidl)
{
    WCHAR b[MAX_PATH_];
    typedef LONG (WINAPI *sgfp_t)(HANDLE, int, HANDLE, DWORD, WCHAR *);
    if (((sgfp_t)tt_builtin_lookup("shell32", "SHGetFolderPathW"))(nullptr, csidl, nullptr, 0, b)) return u"";
    return wz(b);
}
/* the path a directory id stands for; false when the id is unknown (user ids not set) */
pthread_mutex_t g_user_dirids_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<int, ustr> g_user_dirids;

bool dirid_path(const Inf *f, int id, ustr &out)
{
    if (id == DIRID_ABSOLUTE || id == DIRID_ABSOLUTE_16BIT || id == DIRID_NULL) { out.clear(); return true; }
    if (id == DIRID_SRCPATH) { out = f ? dir_of(f->path) : ustr(); return true; }
    if (id >= DIRID_USER) {
        if (f) {
            tt::SysvScopedLock fl(inf_lock_owner(f)->mu);
            for (const Inf *g = f; g; g = g->next.get()) {
                auto it = g->dirids.find(id);
                if (it != g->dirids.end()) { out = it->second; return true; }
            }
        }
        tt::SysvScopedLock l(g_user_dirids_lock);
        auto it = g_user_dirids.find(id);
        if (it != g_user_dirids.end()) { out = it->second; return true; }
        return false;
    }
    if (id >= MIN_CSIDL_DIRID && id <= MAX_CSIDL_DIRID) { out = csidl_dir(id - MIN_CSIDL_DIRID); return true; }
    switch (id) {
    case DIRID_WINDOWS: case DIRID_SHARED: out = windows_dir(); return true;
    case DIRID_SYSTEM: out = system_dir(); return true;
    case DIRID_DRIVERS: out = system_dir() + u"\\drivers"; return true;
    case DIRID_INF: out = windows_dir() + u"\\inf"; return true;
    case DIRID_HELP: out = windows_dir() + u"\\help"; return true;
    case DIRID_FONTS: out = windows_dir() + u"\\Fonts"; return true;
    case DIRID_VIEWERS: out = system_dir() + u"\\viewers"; return true;
    case DIRID_COLOR: out = system_dir() + u"\\spool\\drivers\\color"; return true;
    case DIRID_APPS: case DIRID_BOOT: case DIRID_LOADER: out = u"C:\\"; return true;
    case DIRID_SYSTEM16: out = windows_dir() + u"\\system"; return true;
    case DIRID_SPOOL: out = system_dir() + u"\\spool"; return true;
    case DIRID_SPOOLDRIVERS: out = system_dir() + u"\\spool\\drivers"; return true;
    case DIRID_USERPROFILE: {
        WCHAR b[MAX_PATH_];
        if (k32<DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD)>("GetEnvironmentVariableW")(W(u"USERPROFILE"), b, MAX_PATH_)) { out = wz(b); return true; }
        out = csidl_dir(0x28 /* CSIDL_PROFILE */);
        return true;
    }
    case DIRID_PRINTPROCESSOR: out = system_dir() + (TT_64 ? u"\\spool\\prtprocs\\x64" : u"\\spool\\prtprocs\\w32x86"); return true;
    }
    out = system_dir() + u"\\unknown";
    return true;
}

/* %key% from [Strings] (any appended file), %dirid%, %% = %. no_slash: the expansion is followed by a
 * backslash, so a trailing one of the directory's is dropped */
bool string_subst(const Inf *f, const ustr &key, bool no_slash, ustr &out)
{
    if (key.empty()) { out = u"%"; return true; }
    ustr fk = fold(key);
    std::vector<const Inf *> chain = inf_chain(f);
    {
        tt::SysvScopedLock l(g_dyn_strings_lock);
        for (const Inf *g : chain) {
            auto it = g->dyn_strings.find(fk);
            if (it != g->dyn_strings.end()) { out = it->second; return true; }
        }
    }
    for (const Inf *g : chain) {
        if (g->strings < 0) continue;
        auto it = g->string_index.find(fk);
        if (it != g->string_index.end()) { out = g->sections[g->strings].lines[it->second].fields[0]; return true; }
    }
    /* a number: a directory id (checked before it can overflow: long is 32 bits on i386) */
    size_t i = key[0] == u'-' ? 1 : 0;
    if (i >= key.size()) return false;
    long v = 0;
    for (; i < key.size(); i++) {
        if (key[i] < u'0' || key[i] > u'9') return false;
        int d = key[i] - u'0';
        if (v > (0x7fffffffL - d) / 10) return false;
        v = v * 10 + d;
    }
    if (key[0] == u'-') v = -v;
    if (!dirid_path(f, (int)v, out)) return false;
    if (no_slash && !out.empty() && out.back() == u'\\') out.pop_back();
    return true;
}
ustr subst(const Inf *f, const ustr &text)
{
    ustr r;
    size_t start = 0;
    bool inside = false;
    for (size_t p = 0; p < text.size(); p++) {
        if (text[p] != u'%') continue;
        inside = !inside;
        if (inside) { r.append(text, start, p - start); start = p; continue; }
        ustr s, key = text.substr(start + 1, p - start - 1);
        if (string_subst(f, key, p + 1 < text.size() && text[p + 1] == u'\\', s)) r += s;
        else r.append(text, start, p - start + 1);   /* unknown: kept as it is */
        start = p + 1;
    }
    r.append(text, start, ustr::npos);
    if (r.size() > MAX_STRING_LEN) r.resize(MAX_STRING_LEN);
    return r;
}

/* copy out with SetupAPI buffer semantics: sizes in characters including the terminator */
BOOL out_w(const ustr &s, WCHAR *buf, DWORD size, DWORD *req)
{
    DWORD need = (DWORD)s.size() + 1;
    if (req && (!tt_mem_writable(req, sizeof *req) || !tt_poke(req, need))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!buf) return TRUE;
    if (size <= s.size()) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
    size_t bytes = (s.size() + 1) * sizeof(WCHAR);
    if (!tt_mem_writable(buf, bytes) || !tt_poke_copy(buf, s.c_str(), bytes)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
BOOL out_a(const ustr &s, char *buf, DWORD size, DWORD *req)
{
    if (req && !tt_mem_writable(req, sizeof *req)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    std::string a = u16_to_ansi(s);
    DWORD need = (DWORD)a.size() + 1;
    if (req && !tt_poke(req, need)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!buf) return TRUE;
    if (size <= a.size()) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
    size_t bytes = a.size() + 1;
    if (!tt_mem_writable(buf, bytes) || !tt_poke_copy(buf, a.c_str(), bytes)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

/* ------------------------------------------------------------------ the INF API */

void *open_inf(const ustr &name, UINT style, UINT *err_line, bool reverse_search = false, const ustr *want_class = nullptr)
{
    ustr path;
    DWORD err = 0;
    Inf *f = nullptr;
    if (err_line) *err_line = 0;   /* Win11 clears it on every failure, not only on syntax errors */
    if (name.empty()) { set_error(ERR_FILE_NOT_FOUND); return (void *)-1; }
    if (name.find_first_of(u"\\/") != ustr::npos) {
        path = full_path(name);
        f = parse_inf(path, style, err_line, err);
    } else {   /* a bare name: %windir%\inf then system32 (reversed for INFINFO_REVERSE_DEFAULT_SEARCH) */
        ustr first = reverse_search ? (system_dir() + u"\\" + name) : (windows_dir() + u"\\inf\\" + name);
        ustr second = reverse_search ? (windows_dir() + u"\\inf\\" + name) : (system_dir() + u"\\" + name);
        f = parse_inf(first, style, err_line, err);
        if (!f && (err == ERR_FILE_NOT_FOUND || err == ERR_PATH_NOT_FOUND)) {
            f = parse_inf(second, style, err_line, err);
        }
    }
    if (!f) { set_error(err); return (void *)-1; }
    if (want_class && !want_class->empty()) {
        ustr actual_cls;
        bool has_cls = false;
        auto find_key = [&](const char16_t *sec, const char16_t *key) -> bool {
            int si = f->find(sec);
            if (si < 0) return false;
            for (const Line &l : f->sections[si].lines) {
                if (l.has_key && ieq(l.key, key) && !l.fields.empty()) {
                    actual_cls = subst(f, l.fields[0]);
                    return true;
                }
            }
            return false;
        };
        if (f->style == INF_STYLE_WIN4) has_cls = find_key(u"Version", u"Class");
        else has_cls = find_key(u"Identification", u"OptionType") || find_key(u"Version", u"Class");
        if (!has_cls || !ieq(actual_cls, *want_class)) {
            if (err_line) *err_line = 0;
            delete f;
            set_error(0xE0000201u /* ERROR_CLASS_MISMATCH */);
            return (void *)-1;
        }
    }
    SetupRefPtr<Inf> sp(f);
    bool ok = false;
    {
        tt::SysvScopedLock l(infs_lock);
        if (tt::try_hash_insert_probe(infs)) {
            infs.emplace(f, sp);
            ok = true;
        }
    }
    if (!ok) { set_error(ERROR_NOT_ENOUGH_MEMORY); return (void *)-1; }
    set_error(0);
    return f;
}
WINAPI void *tt_SetupOpenInfFileW(const WCHAR *name, const WCHAR *cls, UINT style, UINT *err_line)
{
    ustr n, c;
    if (!name || !probe_wstr_in(name, n) || !probe_opt_wstr(cls, c) ||
        (err_line && !tt_mem_writable(err_line, sizeof(UINT)))) {
        set_error(ERR_INVALID_PARAMETER);
        return (void *)-1;
    }
    return open_inf(n, style, err_line, false, cls ? &c : nullptr);
}
WINAPI void *tt_SetupOpenInfFileA(const char *name, const char *cls, UINT style, UINT *err_line)
{
    ustr n, c;
    if (!name || !probe_astr_in(name, n) || !probe_opt_astr(cls, c) ||
        (err_line && !tt_mem_writable(err_line, sizeof(UINT)))) {
        set_error(ERR_INVALID_PARAMETER);
        return (void *)-1;
    }
    return open_inf(n, style, err_line, false, cls ? &c : nullptr);
}
WINAPI void tt_SetupCloseInfFile(void *h)
{
    SetupRefPtr<Inf> dead;
    {
        tt::SysvScopedLock l(infs_lock);
        auto it = infs.find(h);
        if (it == infs.end()) return;
        dead = std::move(it->second);
        infs.erase(it);
    }
}
/* an INF appended to an open one; name NULL: the files its [Version] LayoutFile entries name */
BOOL append_inf(void *parent, const ustr *name, UINT *err_line)
{
    auto p = inf_of(parent);
    if (!p) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    std::vector<ustr> names;
    if (name) names.push_back(*name);
    else {
        INFCONTEXT c;
        int v = p->find(u"Version");
        bool any = false;
        if (v >= 0)
            for (const Line &l : p->sections[v].lines)
                if (l.has_key && ieq(l.key, u"LayoutFile")) { any = true; for (const ustr &x : l.fields) names.push_back(subst(p.get(), x)); }
        (void)c;
        if (!any) { set_error(E_LINE_NOT_FOUND); return FALSE; }
    }
    for (ustr n : names) {
        if (n.find_first_of(u"\\/") == ustr::npos) n = join(dir_of(p->path), n);
        DWORD err = 0;
        SetupRefPtr<Inf> c(parse_inf(full_path(n), INF_STYLE_WIN4 | INF_STYLE_OLDNT, err_line, err));
        if (!c) { set_error(err); return FALSE; }
        c->head_owner = p.get();
        tt::SysvScopedLock l(p->mu);
        Inf *t = p->tail ? p->tail : p.get();
        while (t->next) t = t->next.get();
        p->tail = c.get();
        t->next = std::move(c);
    }
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupOpenAppendInfFileW(const WCHAR *name, void *parent, UINT *err_line)
{
    if (err_line && !tt_mem_writable(err_line, sizeof(UINT))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!name) return append_inf(parent, nullptr, err_line);
    ustr n;
    if (!probe_wstr_in(name, n)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return append_inf(parent, &n, err_line);
}
WINAPI BOOL tt_SetupOpenAppendInfFileA(const char *name, void *parent, UINT *err_line)
{
    if (err_line && !tt_mem_writable(err_line, sizeof(UINT))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!name) return append_inf(parent, nullptr, err_line);
    ustr n;
    if (!probe_astr_in(name, n)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return append_inf(parent, &n, err_line);
}

BOOL find_next_match(const INFCONTEXT *in, const ustr *key, INFCONTEXT *out);
BOOL find_first(void *h, const ustr &section, const ustr *key, INFCONTEXT *ctx)
{
    auto head = inf_of(h);
    if (!head) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!ctx || !tt_mem_writable(ctx, sizeof *ctx)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    for (const Inf *cf : inf_chain(head.get())) {
        Inf *f = const_cast<Inf *>(cf);
        int s = f->find(section);
        if (s < 0) continue;
        if (key) {
            INFCONTEXT c = { head.get(), f, (UINT)s, (UINT)-1 };
            return find_next_match(&c, key, ctx);
        }
        if (!f->sections[s].lines.empty()) {
            *ctx = { head.get(), f, (UINT)s, 0 };
            set_error(0);
            return TRUE;
        }
    }
    set_error(E_LINE_NOT_FOUND);
    return FALSE;
}
BOOL find_next_match(const INFCONTEXT *in, const ustr *key, INFCONTEXT *out)
{
    InfCtxPin pin = ctx_file(in);
    Inf *f = pin.get();
    if (!f || !out || !tt_mem_writable(out, sizeof *out)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (pin.c.Section >= f->sections.size()) { set_error(E_LINE_NOT_FOUND); return FALSE; }
    const Section *sec = &f->sections[pin.c.Section];
    const ustr name = sec->name;
    for (UINT i = pin.c.Line + 1; i < sec->lines.size(); i++)
        if (!key || (sec->lines[i].has_key && ieq(*key, subst(f, sec->lines[i].key)))) {
            INFCONTEXT r = pin.c; r.Line = i; *out = r;
            set_error(0);
            return TRUE;
        }
    std::vector<const Inf *> chain = inf_chain(f);
    for (size_t ci = 1; ci < chain.size(); ci++) {   /* the appended files */
        Inf *g = const_cast<Inf *>(chain[ci]);
        int s = g->find(name);
        if (s < 0) continue;
        const Section &gs = g->sections[s];
        for (UINT i = 0; i < gs.lines.size(); i++)
            if (!key || (gs.lines[i].has_key && ieq(*key, subst(g, gs.lines[i].key)))) {
                *out = { pin.c.Inf, g, (UINT)s, i };
                set_error(0);
                return TRUE;
            }
    }
    set_error(E_LINE_NOT_FOUND);
    return FALSE;
}
WINAPI BOOL tt_SetupFindFirstLineW(void *h, const WCHAR *section, const WCHAR *key, INFCONTEXT *ctx)
{
    if (!inf_of(h)) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    ustr s, k;
    if (!section || !probe_wstr_in(section, s) || !probe_opt_wstr(key, k)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return find_first(h, s, key ? &k : nullptr, ctx);
}
WINAPI BOOL tt_SetupFindFirstLineA(void *h, const char *section, const char *key, INFCONTEXT *ctx)
{
    ustr s, k;
    if (!section || !probe_astr_in(section, s) || !probe_opt_astr(key, k)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return find_first(h, s, key ? &k : nullptr, ctx);
}
WINAPI BOOL tt_SetupFindNextLine(INFCONTEXT *in, INFCONTEXT *out) { return find_next_match(in, nullptr, out); }
WINAPI BOOL tt_SetupFindNextMatchLineW(INFCONTEXT *in, const WCHAR *key, INFCONTEXT *out)
{
    ustr k;
    if (!probe_opt_wstr(key, k)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return find_next_match(in, key ? &k : nullptr, out);
}
WINAPI BOOL tt_SetupFindNextMatchLineA(INFCONTEXT *in, const char *key, INFCONTEXT *out)
{
    ustr k;
    if (!probe_opt_astr(key, k)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return find_next_match(in, key ? &k : nullptr, out);
}

/* the line a context or (inf, section, key) names */
const Line *resolve_line(INFCONTEXT *ctx, void *h, const ustr &section, const ustr *key, InfCtxPin &pin)
{
    INFCONTEXT c;
    if (!ctx) {
        if (!find_first(h, section, key, &c)) return nullptr;
        ctx = &c;
    }
    pin = ctx_file(ctx);
    const Line *l = pin ? pin->line(pin.c.Section, pin.c.Line) : nullptr;
    if (!l) { set_error(E_LINE_NOT_FOUND); return nullptr; }
    return l;
}
bool is_strings_section(const Inf *f, UINT sec)
{
    if (!f || sec >= f->sections.size()) return false;
    if ((int)sec == f->strings) return true;
    ustr nm = fold(f->sections[sec].name);
    return nm == u"strings" || (nm.size() > 8 && nm.compare(0, 8, u"strings.") == 0);
}
ustr line_text(const Inf *f, const Line *l, bool raw = false)
{
    ustr r;
    for (size_t i = 0; i < l->fields.size(); i++) { if (i) r += u','; r += raw ? l->fields[i] : subst(f, l->fields[i]); }
    return r;
}
WINAPI BOOL tt_SetupGetLineTextW(INFCONTEXT *ctx, void *h, const WCHAR *section, const WCHAR *key, WCHAR *buf, DWORD size, DWORD *req)
{
    if (!ctx && !section) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr s, k;
    if ((!ctx && !probe_wstr_in(section, s)) || !probe_opt_wstr(key, k) ||
        (req && !tt_mem_writable(req, sizeof(DWORD))) ||
        (buf && size && !tt_mem_writable(buf, std::min<size_t>(size, 65536) * sizeof(WCHAR)))) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    InfCtxPin pin;
    const Line *l = resolve_line(ctx, h, ctx ? ustr() : s, key ? &k : nullptr, pin);
    if (!l) return FALSE;
    if (!out_w(line_text(pin.get(), l, is_strings_section(pin.get(), pin.c.Section)), buf, size, req)) return FALSE;
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupGetLineTextA(INFCONTEXT *ctx, void *h, const char *section, const char *key, char *buf, DWORD size, DWORD *req)
{
    if (!ctx && !section) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr s, k;
    if ((!ctx && !probe_astr_in(section, s)) || !probe_opt_astr(key, k) ||
        (req && !tt_mem_writable(req, sizeof(DWORD))) ||
        (buf && size && !tt_mem_writable(buf, std::min<size_t>(size, 65536)))) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    InfCtxPin pin;
    const Line *l = resolve_line(ctx, h, ctx ? ustr() : s, key ? &k : nullptr, pin);
    if (!l) return FALSE;
    if (!out_a(line_text(pin.get(), l, is_strings_section(pin.get(), pin.c.Section)), buf, size, req)) return FALSE;
    set_error(0);
    return TRUE;
}
WINAPI DWORD tt_SetupGetFieldCount(INFCONTEXT *ctx)
{
    if (!ctx || !tt_mem_readable(ctx, sizeof *ctx)) { set_error(ERR_INVALID_PARAMETER); return 0; }
    InfCtxPin pin = ctx_file(ctx);
    const Line *l = pin ? pin->line(pin.c.Section, pin.c.Line) : nullptr;
    if (!l) { set_error(ERR_INVALID_PARAMETER); return 0; }
    return (DWORD)l->fields.size();
}
const ustr *ctx_field(INFCONTEXT *ctx, DWORD i, InfCtxPin &pin)
{
    pin = ctx_file(ctx);
    if (!pin) { set_error(ERR_INVALID_PARAMETER); return nullptr; }
    const ustr *s = pin->field(pin.c.Section, pin.c.Line, i);
    if (!s) { set_error(ERR_INVALID_PARAMETER); return nullptr; }   /* a field the line does not have (pSetupGetField's error) */
    return s;
}
WINAPI BOOL tt_SetupGetStringFieldW(INFCONTEXT *ctx, DWORD i, WCHAR *buf, DWORD size, DWORD *req)
{
    InfCtxPin pin;
    const ustr *s = ctx_field(ctx, i, pin);
    if (!s) return FALSE;
    bool raw = is_strings_section(pin.get(), pin.c.Section);
    if (!out_w(raw ? *s : subst(pin.get(), *s), buf, size, req)) return FALSE;
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupGetStringFieldA(INFCONTEXT *ctx, DWORD i, char *buf, DWORD size, DWORD *req)
{
    InfCtxPin pin;
    const ustr *s = ctx_field(ctx, i, pin);
    if (!s) return FALSE;
    bool raw = is_strings_section(pin.get(), pin.c.Section);
    if (!out_a(raw ? *s : subst(pin.get(), *s), buf, size, req)) return FALSE;
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupGetIntField(INFCONTEXT *ctx, DWORD i, INT *result)
{
    InfCtxPin pin;
    const ustr *s = ctx_field(ctx, i, pin);
    if (!s) return FALSE;
    if (!result || !tt_mem_writable(result, sizeof *result)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    std::string v = u8(subst(pin.get(), *s));
    if (v.empty()) { *result = 0; set_error(0); return TRUE; }   /* an optional (empty) field is 0 */
    char *end;
    long r = strtol(v.c_str(), &end, 0);
    if (end == v.c_str() || *end) { set_error(ERR_INVALID_DATA); return FALSE; }
    *result = (INT)r;
    set_error(0);
    return TRUE;
}
/* the fields from index on as a multi-string (empty fields end it, as on Windows) */
ustr multi_sz(const InfCtxPin &pin, DWORD i)
{
    ustr r;
    const Inf *f = pin.get();
    const Line *l = f->line(pin.c.Section, pin.c.Line);
    bool raw = is_strings_section(f, pin.c.Section);
    for (DWORD k = i; l && k >= 1 && k - 1 < l->fields.size(); k++) {
        ustr s = raw ? l->fields[k - 1] : subst(f, l->fields[k - 1]);
        if (s.empty()) break;
        r += s; r += u'\0';
    }
    r += u'\0';
    return r;
}
WINAPI BOOL tt_SetupGetMultiSzFieldW(INFCONTEXT *ctx, DWORD i, WCHAR *buf, DWORD size, DWORD *req)
{
    InfCtxPin pin;
    if (!i || (req && !tt_mem_writable(req, sizeof *req))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!ctx_field(ctx, i, pin)) return FALSE;
    ustr m = multi_sz(pin, i);
    if (req) *req = (DWORD)m.size();
    if (!buf) { set_error(0); return TRUE; }
    if (size < m.size()) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(buf, m.size() * sizeof(WCHAR))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    memcpy(buf, m.data(), m.size() * 2);
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupGetMultiSzFieldA(INFCONTEXT *ctx, DWORD i, char *buf, DWORD size, DWORD *req)
{
    InfCtxPin pin;
    if (!i || (req && !tt_mem_writable(req, sizeof *req))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!ctx_field(ctx, i, pin)) return FALSE;
    ustr m = multi_sz(pin, i);
    std::string a;
    for (size_t s = 0; s < m.size();) {
        size_t e = m.find(u'\0', s);
        a += u16_to_ansi(m.substr(s, e - s)); a += '\0';
        s = e + 1;
    }
    if (req) *req = (DWORD)a.size();
    if (!buf) { set_error(0); return TRUE; }
    if (size < a.size()) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(buf, a.size())) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    memcpy(buf, a.data(), a.size());
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupGetBinaryField(INFCONTEXT *ctx, DWORD i, BYTE *buf, DWORD size, DWORD *req)
{
    InfCtxPin pin;
    if (!i || (req && !tt_mem_writable(req, sizeof *req))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!ctx_field(ctx, i, pin)) return FALSE;
    const Inf *f = pin.get();
    const Line *l = f->line(pin.c.Section, pin.c.Line);
    std::vector<BYTE> out;
    for (size_t k = i - 1; k < l->fields.size(); k++) {
        /* each field a hexadecimal byte, "0x" allowed ("022", "0x0Ff"); more than a byte is invalid */
        std::string v = u8(subst(f, l->fields[k]));
        char *end;
        unsigned long b = strtoul(v.c_str(), &end, 16);
        if (v.empty() || *end || b > 0xFF || v[0] == '-' || v[0] == '+') { set_error(ERR_INVALID_DATA); return FALSE; }
        out.push_back((BYTE)b);
    }
    if (req) *req = (DWORD)out.size();
    if (buf) {
        if (size < out.size()) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!out.empty() && !tt_mem_writable(buf, out.size())) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
        if (!out.empty()) memcpy(buf, out.data(), out.size());
    }
    set_error(0);
    return TRUE;
}
LONG line_count(void *h, const ustr &section)
{
    auto head = inf_of(h);
    if (!head) { set_error(ERR_INVALID_HANDLE); return -1; }
    LONG n = -1;
    for (const Inf *f : inf_chain(head.get())) {
        int s = f->find(section);
        if (s < 0) continue;
        n = (n < 0 ? 0 : n) + (LONG)f->sections[s].lines.size();
    }
    set_error(n < 0 ? E_SECTION_NOT_FOUND : 0);
    return n;
}
WINAPI LONG tt_SetupGetLineCountW(void *h, const WCHAR *section)
{
    if (!section) { set_error(ERR_INVALID_PARAMETER); return -1; }
    if (!inf_of(h)) { set_error(ERR_INVALID_HANDLE); return -1; }
    ustr s;
    if (!probe_wstr_in(section, s)) { set_error(ERR_INVALID_PARAMETER); return -1; }
    return line_count(h, s);
}
WINAPI LONG tt_SetupGetLineCountA(void *h, const char *section)
{
    ustr s;
    if (!section || !probe_astr_in(section, s)) { set_error(ERR_INVALID_PARAMETER); return -1; }
    return line_count(h, s);
}
BOOL line_by_index(void *h, const ustr &section, DWORD index, INFCONTEXT *ctx)
{
    auto head = inf_of(h);
    if (!head) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!ctx || !tt_mem_writable(ctx, sizeof *ctx)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    bool seen = false;
    for (const Inf *cf : inf_chain(head.get())) {
        Inf *f = const_cast<Inf *>(cf);
        int s = f->find(section);
        if (s < 0) continue;
        seen = true;
        if (index < f->sections[s].lines.size()) { *ctx = { head.get(), f, (UINT)s, index }; set_error(0); return TRUE; }
        index -= (DWORD)f->sections[s].lines.size();
    }
    (void)seen;
    set_error(E_LINE_NOT_FOUND);   /* a missing section too, as Windows says */
    return FALSE;
}
WINAPI BOOL tt_SetupGetLineByIndexW(void *h, const WCHAR *section, DWORD i, INFCONTEXT *ctx)
{
    if (!section) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!inf_of(h)) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    ustr s;
    if (!probe_wstr_in(section, s) || !ctx || !tt_mem_writable(ctx, sizeof *ctx)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return line_by_index(h, s, i, ctx);
}
WINAPI BOOL tt_SetupGetLineByIndexA(void *h, const char *section, DWORD i, INFCONTEXT *ctx)
{
    ustr s;
    if (!section || !probe_astr_in(section, s) || !ctx || !tt_mem_writable(ctx, sizeof *ctx)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return line_by_index(h, s, i, ctx);
}
BOOL enum_sections(void *h, UINT index, ustr &name)
{
    auto head = inf_of(h);
    if (!head) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    for (const Inf *f : inf_chain(head.get())) {
        if (index < f->sections.size()) { name = f->sections[index].name; return TRUE; }
        index -= (UINT)f->sections.size();
    }
    set_error(ERR_NO_MORE_ITEMS);
    return FALSE;
}
WINAPI BOOL tt_SetupEnumInfSectionsW(void *h, UINT index, WCHAR *buf, DWORD size, DWORD *need)
{
    ustr n;
    if (!enum_sections(h, index, n)) return FALSE;
    if (need) {
        if (!tt_mem_writable(need, sizeof(DWORD))) { set_error(ERR_INVALID_USER_BUFFER); return FALSE; }
        *need = (DWORD)n.size() + 1;
    }
    if (!buf) {
        if (size > 0) { set_error(ERR_INVALID_USER_BUFFER); return FALSE; }
        if (!need) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    } else {
        if (size <= n.size()) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
        size_t bytes = 0;
        if (!tt::checked_mul(n.size() + 1, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes)) {
            set_error(ERR_INVALID_USER_BUFFER);
            return FALSE;
        }
        memcpy(buf, n.c_str(), bytes);
    }
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupEnumInfSectionsA(void *h, UINT index, char *buf, DWORD size, DWORD *need)
{
    ustr n;
    if (!enum_sections(h, index, n)) return FALSE;
    std::string a = u16_to_ansi(n);
    if (need) {
        if (!tt_mem_writable(need, sizeof(DWORD))) { set_error(ERR_INVALID_USER_BUFFER); return FALSE; }
        *need = (DWORD)a.size() + 1;
    }
    if (!buf) {
        if (size > 0) { set_error(ERR_INVALID_USER_BUFFER); return FALSE; }
        if (!need) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    } else {
        if (size <= a.size()) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_mem_writable(buf, a.size() + 1)) { set_error(ERR_INVALID_USER_BUFFER); return FALSE; }
        memcpy(buf, a.c_str(), a.size() + 1);
    }
    set_error(0);
    return TRUE;
}
BOOL set_dirid(void *h, DWORD id, const ustr *dir)
{
    auto f = inf_of(h);
    if (!f) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!id) {
        std::vector<std::pair<int, ustr>> removed;
        {
            tt::SysvScopedLock fl(f->mu);
            if (!tt::try_vec_grow(removed, f->dirids.size())) { set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }
            for (const auto &kv : f->dirids) {
                ustr vc;
                if (!tt::try_str_reserve(vc, kv.second.size())) { set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }
                vc = kv.second;
                removed.push_back({ kv.first, std::move(vc) });
            }
            f->dirids.clear();
        }
        if (!removed.empty()) {
            tt::SysvScopedLock l(g_user_dirids_lock);
            for (const auto &kv : removed) {
                auto it = g_user_dirids.find(kv.first);
                if (it != g_user_dirids.end() && it->second == kv.second) g_user_dirids.erase(it);
            }
        }
        return TRUE;
    }
    if (id < DIRID_USER) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr d_inf, d_glob;
    if (dir) {
        if (!tt::try_str_reserve(d_inf, dir->size()) || !tt::try_str_reserve(d_glob, dir->size())) {
            set_error(ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        d_inf = *dir;
        d_glob = *dir;
    }
    ustr prev;
    bool had_prev = false;
    {
        tt::SysvScopedLock fl(f->mu);
        auto it = f->dirids.find((int)id);
        if (it != f->dirids.end()) {
            if (!tt::try_str_reserve(prev, it->second.size())) { set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }
            prev = it->second;
            had_prev = true;
        }
        if (!dir) {
            if (it != f->dirids.end()) f->dirids.erase(it);
        } else if (it != f->dirids.end()) {
            it->second = std::move(d_inf);
        } else {
            if (!tt::try_alloc_probe(sizeof(decltype(f->dirids)::value_type) + 64u)) {
                set_error(ERR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            f->dirids.emplace((int)id, std::move(d_inf));
        }
    }
    tt::SysvScopedLock l(g_user_dirids_lock);
    if (!dir) {
        auto git = g_user_dirids.find((int)id);
        if (git != g_user_dirids.end() && (!had_prev || git->second == prev)) g_user_dirids.erase(git);
    } else {
        auto git = g_user_dirids.find((int)id);
        if (git != g_user_dirids.end()) {
            git->second = std::move(d_glob);
        } else {
            if (!tt::try_alloc_probe(sizeof(decltype(g_user_dirids)::value_type) + 64u)) {
                set_error(ERR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_user_dirids.emplace((int)id, std::move(d_glob));
        }
    }
    return TRUE;
}
WINAPI BOOL tt_SetupSetDirectoryIdW(void *h, DWORD id, const WCHAR *dir)
{
    ustr d;
    if (!probe_opt_wstr(dir, d)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return set_dirid(h, id, dir ? &d : nullptr);
}
WINAPI BOOL tt_SetupSetDirectoryIdA(void *h, DWORD id, const char *dir)
{
    ustr d;
    if (!probe_opt_astr(dir, d)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return set_dirid(h, id, dir ? &d : nullptr);
}

/* SP_INF_INFORMATION: InfStyle, InfCount, then per INF a record {DWORD offset of its path, DWORD offset
 * of its [Version] data} followed by the path and the [Version] lines as "key=value" multi-string
 * (Titania's layout; programs only reach it through the SetupQueryInf* functions) */
std::vector<BYTE> inf_information(const Inf *head)
{
    std::vector<const Inf *> list = inf_chain(head);
    size_t hdr = 8, recs = list.size() * 8;
    std::vector<BYTE> d(hdr + recs);
    DWORD style = head->style, count = (DWORD)list.size();
    memcpy(d.data(), &style, 4); memcpy(d.data() + 4, &count, 4);
    for (size_t i = 0; i < list.size(); i++) {
        auto put = [&](const ustr &s) { DWORD off = (DWORD)d.size(); const BYTE *b = (const BYTE *)s.c_str(); d.insert(d.end(), b, b + (s.size() + 1) * 2); return off; };
        DWORD po = put(list[i]->path);
        ustr ver;
        int v = list[i]->find(u"Version");
        if (v >= 0)
            for (const Line &l : list[i]->sections[v].lines)
                if (l.has_key) { ver += l.key; ver += u'='; ver += line_text(list[i], &l); ver += u'\0'; }
        DWORD vo = put(ver);
        memcpy(d.data() + hdr + i * 8, &po, 4); memcpy(d.data() + hdr + i * 8 + 4, &vo, 4);
    }
    return d;
}
BOOL get_inf_information(const void *spec, DWORD search, bool wide, SP_INF_INFORMATION *buf, DWORD size, DWORD *req)
{
    if (search == INFINFO_INF_SPEC_IS_HINF && !spec) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!spec) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (req && !tt_mem_writable(req, sizeof(*req))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    SetupRefPtr<Inf> head;
    bool own = false;
    if (search == INFINFO_INF_SPEC_IS_HINF) {
        if (!(head = inf_of((void *)spec))) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    } else if (search >= INFINFO_INF_NAME_IS_ABSOLUTE && search <= INFINFO_INF_PATH_LIST_SEARCH) {
        ustr n;
        if (wide ? !probe_wstr_in((const WCHAR *)spec, n) : !probe_astr_in((const char *)spec, n)) {
            set_error(ERR_INVALID_PARAMETER);
            return FALSE;
        }
        void *h = open_inf(n, INF_STYLE_WIN4 | INF_STYLE_OLDNT, nullptr, search == INFINFO_REVERSE_DEFAULT_SEARCH);
        if (h == (void *)-1) return FALSE;
        head = inf_of(h); own = true;
    } else { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    std::vector<BYTE> d = inf_information(head.get());
    if (own) tt_SetupCloseInfFile(head.get());
    if (req) {
        DWORD need = (DWORD)d.size();
        if (!tt_poke_copy(req, &need, sizeof need)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    }
    if (!buf) {
        if (size >= d.size()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
        set_error(0);
        return TRUE;
    }
    if (size < d.size()) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(buf, d.size()) || !tt_poke_copy(buf, d.data(), d.size())) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupGetInfInformationW(const void *spec, DWORD search, SP_INF_INFORMATION *buf, DWORD size, DWORD *req) { return get_inf_information(spec, search, true, buf, size, req); }
WINAPI BOOL tt_SetupGetInfInformationA(const void *spec, DWORD search, SP_INF_INFORMATION *buf, DWORD size, DWORD *req) { return get_inf_information(spec, search, false, buf, size, req); }

bool inf_file_exists(const ustr &p)
{
    DWORD a = k32<DWORD (WINAPI *)(const WCHAR *)>("GetFileAttributesW")(wc(p));
    return a != 0xFFFFFFFFu && !(a & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */);
}

bool resolve_driver_store_inf(const ustr &name, ustr &resolved)
{
    if (name.find_first_of(u"\\/") != ustr::npos) {
        ustr fp = full_path(name);
        if (inf_file_exists(fp)) { resolved = fp; return true; }
        return false;
    }
    /* Check DriverStore\FileRepository subdirectories first, then %windir%\inf and %windir%\System32 */
    ustr repo = system_dir() + u"\\DriverStore\\FileRepository";
    if (char *urepo = tt_win_to_unix(u8(repo).c_str())) {
        if (DIR *d = opendir(urepo)) {
            struct dirent *de;
            while ((de = readdir(d))) {
                if (de->d_name[0] == '.' && (!de->d_name[1] || (de->d_name[1] == '.' && !de->d_name[2]))) continue;
                WCHAR *wsub = tt_u2w(de->d_name, -1);
                if (!wsub) continue;
                ustr cand = repo + u"\\" + wz(wsub) + u"\\" + name;
                free(wsub);
                if (inf_file_exists(cand)) { resolved = cand; closedir(d); free(urepo); return true; }
            }
            closedir(d);
        }
        free(urepo);
    }
    ustr infp = windows_dir() + u"\\inf\\" + name;
    if (inf_file_exists(infp)) { resolved = infp; return true; }
    ustr sysp = system_dir() + u"\\" + name;
    if (inf_file_exists(sysp)) { resolved = sysp; return true; }
    return false;
}

WINAPI BOOL tt_SetupGetInfDriverStoreLocationW(const WCHAR *file, const void *alt_platform, const WCHAR *locale, WCHAR *buf, DWORD size, DWORD *req)
{
    (void)locale;
    ustr fname;
    if (!file || !probe_wstr_in(file, fname) || fname.empty() || (!buf && size > 0)) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (alt_platform && (!tt_mem_readable(alt_platform, sizeof(DWORD)) || *(const DWORD *)alt_platform < 20)) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (req && !tt_mem_writable(req, sizeof(DWORD))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    size_t buf_bytes = 0;
    if (buf && size > 0 && (!tt::checked_mul((size_t)size, sizeof(WCHAR), &buf_bytes) || !tt_mem_writable(buf, buf_bytes))) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    ustr resolved;
    if (!resolve_driver_store_inf(fname, resolved)) { set_error(ERR_FILE_NOT_FOUND); return FALSE; }
    DWORD needed = (DWORD)resolved.size() + 1;
    if (req) *req = needed;
    if (!buf || size < needed) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(buf, resolved.c_str(), (size_t)needed * sizeof(WCHAR));
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupGetInfDriverStoreLocationA(const char *file, const void *alt_platform, const char *locale, char *buf, DWORD size, DWORD *req)
{
    (void)locale;
    ustr fname;
    if (!file || !probe_astr_in(file, fname) || fname.empty() || (!buf && size > 0)) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (alt_platform && (!tt_mem_readable(alt_platform, sizeof(DWORD)) || *(const DWORD *)alt_platform < 20)) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (req && !tt_mem_writable(req, sizeof(DWORD))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (buf && size > 0 && !tt_mem_writable(buf, size)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr resolved;
    if (!resolve_driver_store_inf(fname, resolved)) { set_error(ERR_FILE_NOT_FOUND); return FALSE; }
    std::string a = u16_to_ansi(resolved);
    DWORD needed = (DWORD)a.size() + 1;
    if (req) *req = needed;
    if (!buf || size < needed) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(buf, a.c_str(), needed);
    set_error(0);
    return TRUE;
}
bool info_rec(const SP_INF_INFORMATION *info, UINT index, const char16_t **path, const char16_t **ver)
{
    if (!info || !tt_mem_readable(info, 8)) return false;
    DWORD inf_count = 0;
    memcpy(&inf_count, (const BYTE *)info + 4, 4);
    if (index >= inf_count) return false;
    size_t idx_off = 0, rec_off = 0;
    uintptr_t base = (uintptr_t)info, rec_addr = 0, po_addr = 0, vo_addr = 0;
    if (!tt::checked_mul((size_t)index, 8u, &idx_off) ||
        !tt::checked_add(idx_off, (size_t)8u, &rec_off) ||
        !tt::checked_add(base, (uintptr_t)rec_off, &rec_addr)) return false;
    if (!tt_mem_readable((const void *)rec_addr, 8)) return false;
    DWORD po, vo;
    memcpy(&po, (const void *)rec_addr, 4); memcpy(&vo, (const BYTE *)rec_addr + 4, 4);
    if (!tt::checked_add(base, (uintptr_t)po, &po_addr) ||
        !tt::checked_add(base, (uintptr_t)vo, &vo_addr) ||
        !tt_mem_readable((const void *)po_addr, 2) ||
        !tt_mem_readable((const void *)vo_addr, 2)) return false;
    *path = (const char16_t *)po_addr; *ver = (const char16_t *)vo_addr;
    return true;
}
WINAPI BOOL tt_SetupQueryInfFileInformationW(const SP_INF_INFORMATION *info, UINT index, WCHAR *buf, DWORD size, DWORD *req)
{
    if ((req && !tt_mem_writable(req, sizeof(DWORD))) ||
        (buf && size && !tt_mem_writable(buf, std::min<size_t>(size, 65536) * sizeof(WCHAR)))) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    const char16_t *p, *v;
    ustr ps;
    if (!info_rec(info, index, &p, &v) || !probe_wstr_in((const WCHAR *)p, ps)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return out_w(ps, buf, size, req) ? (set_error(0), TRUE) : FALSE;
}
WINAPI BOOL tt_SetupQueryInfFileInformationA(const SP_INF_INFORMATION *info, UINT index, char *buf, DWORD size, DWORD *req)
{
    if ((req && !tt_mem_writable(req, sizeof(DWORD))) ||
        (buf && size && !tt_mem_writable(buf, std::min<size_t>(size, 65536)))) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    const char16_t *p, *v;
    ustr ps;
    if (!info_rec(info, index, &p, &v) || !probe_wstr_in((const WCHAR *)p, ps)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return out_a(ps, buf, size, req) ? (set_error(0), TRUE) : FALSE;
}
/* key NULL: all of [Version] as a multi-string of keys? Windows returns the keys' "key=value" list */
BOOL query_version(const SP_INF_INFORMATION *info, UINT index, const ustr *key, ustr &out)
{
    const char16_t *p, *v;
    if (!info_rec(info, index, &p, &v)) { set_error(ERR_INVALID_PARAMETER); return false; }
    out.clear();
    const char16_t *e = v;
    for (;;) {
        ustr kv;
        if (!probe_wstr_in((const WCHAR *)e, kv)) {
            set_error(ERR_INVALID_PARAMETER);
            return false;
        }
        if (kv.empty()) break;
        size_t eq = kv.find(u'=');
        if (!key) { out += kv.substr(0, eq); out += u'\0'; }
        else if (ieq(kv.substr(0, eq), *key)) { out = kv.substr(eq + 1); return true; }
        e += kv.size() + 1;
    }
    if (key) { set_error(ERR_INVALID_DATA); return false; }
    return true;
}
WINAPI BOOL tt_SetupQueryInfVersionInformationW(const SP_INF_INFORMATION *info, UINT index, const WCHAR *key, WCHAR *buf, DWORD size, DWORD *req)
{
    ustr k, r;
    if (!probe_opt_wstr(key, k) ||
        (req && !tt_mem_writable(req, sizeof(DWORD))) ||
        (buf && size && !tt_mem_writable(buf, std::min<size_t>(size, 65536) * sizeof(WCHAR)))) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!query_version(info, index, key ? &k : nullptr, r)) return FALSE;
    return out_w(r, buf, size, req) ? (set_error(0), TRUE) : FALSE;
}
WINAPI BOOL tt_SetupQueryInfVersionInformationA(const SP_INF_INFORMATION *info, UINT index, const char *key, char *buf, DWORD size, DWORD *req)
{
    ustr k, r;
    if (!probe_opt_astr(key, k) ||
        (req && !tt_mem_writable(req, sizeof(DWORD))) ||
        (buf && size && !tt_mem_writable(buf, std::min<size_t>(size, 65536)))) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!query_version(info, index, key ? &k : nullptr, r)) return FALSE;
    return out_a(r, buf, size, req) ? (set_error(0), TRUE) : FALSE;
}

/* ------------------------------------------------------------------ source media ([SourceDisksNames/Files]) */

const char16_t *platform() { return TT_64 ? u"amd64" : u"x86"; }
/* section.<platform> first, then the plain section */
bool find_decorated(Inf *h, const ustr &section, const ustr &key, INFCONTEXT *c)
{
    if (find_first(h, section + u"." + platform(), &key, c)) return true;
    return find_first(h, section, &key, c);
}
struct SourceInfo { ustr desc, tag, path, subdir; bool found = false; };
SourceInfo source_info(Inf *h, const ustr &file)
{
    SourceInfo si;
    INFCONTEXT c;
    if (!h || !find_decorated(h, u"SourceDisksFiles", file, &c)) return si;
    WCHAR b[MAX_PATH_];
    ustr disk;
    if (tt_SetupGetStringFieldW(&c, 1, b, MAX_PATH_, nullptr)) disk = wz(b);
    if (tt_SetupGetStringFieldW(&c, 2, b, MAX_PATH_, nullptr)) si.subdir = wz(b);
    if (disk.empty() || !find_decorated(h, u"SourceDisksNames", disk, &c)) return si;
    si.found = true;
    if (tt_SetupGetStringFieldW(&c, 1, b, MAX_PATH_, nullptr)) si.desc = wz(b);
    if (tt_SetupGetStringFieldW(&c, 2, b, MAX_PATH_, nullptr)) si.tag = wz(b);
    if (tt_SetupGetStringFieldW(&c, 4, b, MAX_PATH_, nullptr)) si.path = wz(b);
    return si;
}

/* ------------------------------------------------------------------ file queues */

struct Media { ustr root, desc, tag, cab_dir; bool resolved = false, cabinet = false; SetupRefCount refs; };
template <class T> using MediaPtr = SetupRefPtr<T>;
struct Op { DWORD style = 0; ustr src_path, src_file, dst_path, dst_file; MediaPtr<Media> media; };
struct Queue {
    SetupRefCount refs;
    uint32_t magic = 0x51465354;   /* "TSFQ" */
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::atomic<DWORD> flags{0};
    std::atomic<DWORD> reboot_flags{0};
    bool has_alt_platform = false;
    DWORD alt_platform = 0, alt_major = 0, alt_minor = 0;
    WORD alt_arch = 0, alt_flags = 0;
    DWORD alt_first_major = 0, alt_first_minor = 0;
    ustr alt_catalog;
    std::vector<Op> copies, deletes, renames;
    std::vector<MediaPtr<Media>> media;
    ~Queue() { pthread_mutex_destroy(&mu); }
    MediaPtr<Media> get_media(const ustr &root, const ustr &desc, const ustr &tag)
    {
        for (const auto &m : media) if (ieq(m->root, root) && ieq(m->desc, desc) && ieq(m->tag, tag)) return m;
        MediaPtr<Media> m(new (std::nothrow) Media{ root, desc, tag, ustr(), false, false });
        if (!m || !tt::try_vec_grow(media, media.size() + 1u)) return {};
        media.push_back(m);
        return m;
    }
};
pthread_mutex_t queues_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<void *, SetupRefPtr<Queue>> queues;
SetupRefPtr<Queue> queue_of(void *h)
{
    tt::SysvScopedLock l(queues_lock);
    auto it = queues.find(h);
    return it != queues.end() ? it->second : nullptr;
}

WINAPI void *tt_SetupOpenFileQueue(void)
{
    SetupRefPtr<Queue> q(new (std::nothrow) Queue);
    if (!q) { set_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    void *h = q.get();
    bool ok = false;
    {
        tt::SysvScopedLock l(queues_lock);
        if (tt::try_hash_insert_probe(queues)) {
            queues.emplace(h, std::move(q));
            ok = true;
        }
    }
    if (!ok) { set_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    return h;
}
WINAPI BOOL tt_SetupCloseFileQueue(void *h)
{
    SetupRefPtr<Queue> dead;
    {
        tt::SysvScopedLock l(queues_lock);
        auto it = queues.find(h);
        if (it == queues.end()) { set_error(ERR_INVALID_HANDLE); return FALSE; }
        dead = std::move(it->second);
        queues.erase(it);
    }
    return TRUE;
}
BOOL queue_copy(void *h, const ustr &root, const ustr &path, const ustr &file, const ustr &desc, const ustr &tag,
                const ustr &dst_dir, const ustr &dst_file, DWORD style)
{
    auto q = queue_of(h);
    if (!q) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (file.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    Op op;
    op.style = style;
    op.src_path = path; op.src_file = file;
    op.dst_path = dst_dir; op.dst_file = dst_file.empty() ? file : dst_file;
    ustr target = join(op.dst_path, op.dst_file);
    tt::SysvScopedLock ql(q->mu);
    op.media = q->get_media(root, desc, tag);
    if (!op.media) { set_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    /* Deduplicate identical destination paths in the copy subqueue (Windows replaces earlier entry) */
    for (Op &prev : q->copies) {
        if (ieq(join(prev.dst_path, prev.dst_file), target)) {
            prev = std::move(op);
            return TRUE;
        }
    }
    if (!tt::try_vec_grow(q->copies, q->copies.size() + 1u)) { set_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    q->copies.push_back(std::move(op));
    return TRUE;
}
WINAPI BOOL tt_SetupQueueCopyW(void *q, const WCHAR *root, const WCHAR *path, const WCHAR *file, const WCHAR *desc, const WCHAR *tag,
                               const WCHAR *dst_dir, const WCHAR *dst_file, DWORD style)
{
    ustr r, p, f, d, t, dd, df;
    if (!file) { set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }   /* Win11 26100: its string capture fails first */
    if (!probe_wstr_in(file, f) || !probe_opt_wstr(root, r) || !probe_opt_wstr(path, p) ||
        !probe_opt_wstr(desc, d) || !probe_opt_wstr(tag, t) || !probe_opt_wstr(dst_dir, dd) || !probe_opt_wstr(dst_file, df)) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    return queue_copy(q, r, p, f, d, t, dd, df, style);
}
WINAPI BOOL tt_SetupQueueCopyA(void *q, const char *root, const char *path, const char *file, const char *desc, const char *tag,
                               const char *dst_dir, const char *dst_file, DWORD style)
{
    ustr r, p, f, d, t, dd, df;
    if (!file || !probe_astr_in(file, f) || !probe_opt_astr(root, r) || !probe_opt_astr(path, p) ||
        !probe_opt_astr(desc, d) || !probe_opt_astr(tag, t) || !probe_opt_astr(dst_dir, dd) || !probe_opt_astr(dst_file, df)) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    return queue_copy(q, r, p, f, d, t, dd, df, style);
}
/* DestinationDirs: the section's entry, else DefaultDestDir, else system32 */
ustr dest_dir(Inf *h, const ustr &section)
{
    INFCONTEXT c;
    ustr key = section;
    if (!(!section.empty() && find_first(h, u"DestinationDirs", &key, &c))) {
        key = u"DefaultDestDir";
        if (!find_first(h, u"DestinationDirs", &key, &c)) return system_dir();
    }
    INT id;
    ustr dir;
    if (!tt_SetupGetIntField(&c, 1, &id) || !dirid_path(h, id, dir)) return system_dir();
    WCHAR b[MAX_PATH_];
    if (tt_SetupGetStringFieldW(&c, 2, b, MAX_PATH_, nullptr) && *b) dir = join(dir, wz(b));
    return dir;
}
/* one file of an INF: its source location from [SourceDisksFiles/Names]. An INF-driven copy never
 * deletes its source (Titania safety rule: the source is often the installer's medium, which is
 * a host directory on Z:), whatever the caller's copy style says. */
BOOL queue_inf_copy(void *q, Inf *h, Inf *layout, const ustr &src_root, const ustr &dst_dir, const ustr &dst, const ustr &src, DWORD style)
{
    SourceInfo si = source_info(layout ? layout : h, src);
    ustr root = src_root;
    if (si.found && !si.path.empty()) root = join(root, si.path);
    return queue_copy(q, root, si.subdir, src, si.desc, si.tag, dst_dir, dst, style & ~(DWORD)SP_COPY_DELETESOURCE);
}
/* a CopyFiles line's COPYFLG_* field applied to the caller's SP_COPY_* style. Translated bit by bit,
 * never ORed in: COPYFLG_WARN_IF_SKIP (1) is not SP_COPY_DELETESOURCE, COPYFLG_NOSKIP (2) is not
 * SP_COPY_REPLACEONLY. Flags about prompts, reboots, in-use files, protected files, decompression
 * and pruning change nothing here (no prompts, no in-use locks, no compressed sources). */
DWORD copyflg_style(DWORD style, DWORD f)
{
    if (f & COPYFLG_NOVERSIONCHECK) style &= ~(DWORD)(SP_COPY_NEWER_OR_SAME | SP_COPY_NEWER_ONLY | SP_COPY_FORCE_NEWER);
    if (f & COPYFLG_FORCE_FILE_IN_USE) style |= SP_COPY_FORCE_IN_USE | SP_COPY_IN_USE_NEEDS_REBOOT;
    if (f & COPYFLG_NO_OVERWRITE) style |= SP_COPY_NOOVERWRITE;
    if (f & COPYFLG_NO_VERSION_DIALOG) style |= SP_COPY_FORCE_NEWER;
    if (f & COPYFLG_OVERWRITE_OLDER_ONLY) style |= SP_COPY_NEWER_ONLY;
    if (f & COPYFLG_REPLACEONLY) style |= SP_COPY_REPLACEONLY;
    if (f & COPYFLG_IN_USE_RENAME) style |= SP_COPY_IN_USE_TRY_RENAME;
    return style;
}
WINAPI BOOL tt_SetupQueueDefaultCopyW(void *q, void *hinf, const WCHAR *root, const WCHAR *src, const WCHAR *dst, DWORD style)
{
    auto h = inf_of(hinf);
    if (!h) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    ustr r, s, d;
    if (!src || !probe_wstr_in(src, s) || !probe_opt_wstr(root, r) || !probe_opt_wstr(dst, d)) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    return queue_inf_copy(q, h.get(), nullptr, r, dest_dir(h.get(), ustr()), dst ? d : s, s, style);
}
WINAPI BOOL tt_SetupQueueDefaultCopyA(void *q, void *hinf, const char *root, const char *src, const char *dst, DWORD style)
{
    auto h = inf_of(hinf);
    if (!h) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    ustr r, s, d;
    if (!src || !probe_astr_in(src, s) || !probe_opt_astr(root, r) || !probe_opt_astr(dst, d)) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    return queue_inf_copy(q, h.get(), nullptr, r, dest_dir(h.get(), ustr()), dst ? d : s, s, style);
}
BOOL queue_delete(void *h, const ustr &dir, const ustr &file)
{
    auto q = queue_of(h);
    if (!q) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    Op op; op.dst_path = dir; op.dst_file = file;
    tt::SysvScopedLock ql(q->mu);
    if (!tt::try_vec_grow(q->deletes, q->deletes.size() + 1u)) { set_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    q->deletes.push_back(std::move(op));
    return TRUE;
}
WINAPI BOOL tt_SetupQueueDeleteW(void *q, const WCHAR *p1, const WCHAR *p2)
{
    ustr s1, s2;
    if (!p1 || !probe_wstr_in(p1, s1) || !probe_opt_wstr(p2, s2)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return queue_delete(q, s1, s2);
}
WINAPI BOOL tt_SetupQueueDeleteA(void *q, const char *p1, const char *p2)
{
    ustr s1, s2;
    if (!p1 || !probe_astr_in(p1, s1) || !probe_opt_astr(p2, s2)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return queue_delete(q, s1, s2);
}
BOOL queue_rename(void *h, const ustr &sp, const ustr &sf, const ustr &tp, const ustr &tf)
{
    auto q = queue_of(h);
    if (!q) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    Op op; op.src_path = sp; op.src_file = sf; op.dst_path = tp.empty() ? sp : tp; op.dst_file = tf;
    tt::SysvScopedLock ql(q->mu);
    if (!tt::try_vec_grow(q->renames, q->renames.size() + 1u)) { set_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    q->renames.push_back(std::move(op));
    return TRUE;
}
WINAPI BOOL tt_SetupQueueRenameW(void *q, const WCHAR *sp, const WCHAR *sf, const WCHAR *tp, const WCHAR *tf)
{
    ustr s1, s2, t1, t2;
    if (!sp || !tf || !probe_wstr_in(sp, s1) || !probe_opt_wstr(sf, s2) || !probe_opt_wstr(tp, t1) || !probe_wstr_in(tf, t2)) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    return queue_rename(q, s1, s2, t1, t2);
}
WINAPI BOOL tt_SetupQueueRenameA(void *q, const char *sp, const char *sf, const char *tp, const char *tf)
{
    ustr s1, s2, t1, t2;
    if (!sp || !tf || !probe_astr_in(sp, s1) || !probe_opt_astr(sf, s2) || !probe_opt_astr(tp, t1) || !probe_astr_in(tf, t2)) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    return queue_rename(q, s1, s2, t1, t2);
}

/* the lines of a CopyFiles/DelFiles/RenFiles section */
BOOL queue_copy_section(void *q, const ustr &root, Inf *h, Inf *layout, const ustr &section, DWORD style)
{
    INFCONTEXT c;
    if (!queue_of(q)) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    ustr dir = dest_dir(h, section);
    if (!find_first(h, section, nullptr, &c)) { set_error(E_LINE_NOT_FOUND); return FALSE; }
    do {
        WCHAR dst[MAX_PATH_], src[MAX_PATH_];
        INT flags = 0;
        if (!tt_SetupGetStringFieldW(&c, 1, dst, MAX_PATH_, nullptr)) continue;
        if (!tt_SetupGetStringFieldW(&c, 2, src, MAX_PATH_, nullptr) || !*src) memcpy(src, dst, sizeof dst);
        if (!tt_SetupGetIntField(&c, 4, &flags)) flags = 0;
        if (!queue_inf_copy(q, h, layout, root, dir, wz(dst), wz(src), copyflg_style(style, (DWORD)flags))) return FALSE;
    } while (tt_SetupFindNextLine(&c, &c));
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupQueueCopySectionW(void *q, const WCHAR *root, void *hinf, void *hlist, const WCHAR *section, DWORD style)
{
    auto h = inf_of(hinf);
    if (!h) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    ustr r, sec;
    if (!section || !probe_wstr_in(section, sec) || !probe_opt_wstr(root, r)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    auto l = hlist ? inf_of(hlist) : nullptr;
    return queue_copy_section(q, r, l ? l.get() : h.get(), h.get(), sec, style);
}
WINAPI BOOL tt_SetupQueueCopySectionA(void *q, const char *root, void *hinf, void *hlist, const char *section, DWORD style)
{
    auto h = inf_of(hinf);
    if (!h) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    ustr r, sec;
    if (!section || !probe_astr_in(section, sec) || !probe_opt_astr(root, r)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    auto l = hlist ? inf_of(hlist) : nullptr;
    return queue_copy_section(q, r, l ? l.get() : h.get(), h.get(), sec, style);
}
BOOL queue_delete_section(void *q, Inf *h, const ustr &section)
{
    INFCONTEXT c;
    if (!queue_of(q)) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    ustr dir = dest_dir(h, section);
    if (!find_first(h, section, nullptr, &c)) { set_error(E_LINE_NOT_FOUND); return FALSE; }
    do {
        WCHAR f[MAX_PATH_];
        if (tt_SetupGetStringFieldW(&c, 1, f, MAX_PATH_, nullptr) && !queue_delete(q, dir, wz(f))) return FALSE;
    } while (tt_SetupFindNextLine(&c, &c));
    set_error(0);
    return TRUE;
}
BOOL queue_rename_section(void *q, Inf *h, const ustr &section)
{
    INFCONTEXT c;
    if (!queue_of(q)) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    ustr dir = dest_dir(h, section);
    if (!find_first(h, section, nullptr, &c)) { set_error(E_LINE_NOT_FOUND); return FALSE; }
    do {
        WCHAR dst[MAX_PATH_], src[MAX_PATH_];
        if (!tt_SetupGetStringFieldW(&c, 1, dst, MAX_PATH_, nullptr) || !tt_SetupGetStringFieldW(&c, 2, src, MAX_PATH_, nullptr)) continue;
        if (!queue_rename(q, dir, wz(src), dir, wz(dst))) return FALSE;
    } while (tt_SetupFindNextLine(&c, &c));
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupQueueDeleteSectionW(void *q, void *hinf, void *hlist, const WCHAR *s)
{
    auto h = inf_of(hinf);
    if (!h) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    ustr sec;
    if (!s || !probe_wstr_in(s, sec)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    (void)hlist;
    return queue_delete_section(q, h.get(), sec);
}
WINAPI BOOL tt_SetupQueueDeleteSectionA(void *q, void *hinf, void *hlist, const char *s)
{
    auto h = inf_of(hinf);
    if (!h) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    ustr sec;
    if (!s || !probe_astr_in(s, sec)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    (void)hlist;
    return queue_delete_section(q, h.get(), sec);
}
WINAPI BOOL tt_SetupQueueRenameSectionW(void *q, void *hinf, void *hlist, const WCHAR *s)
{
    auto h = inf_of(hinf);
    if (!h) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    ustr sec;
    if (!s || !probe_wstr_in(s, sec)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    (void)hlist;
    return queue_rename_section(q, h.get(), sec);
}
WINAPI BOOL tt_SetupQueueRenameSectionA(void *q, void *hinf, void *hlist, const char *s)
{
    auto h = inf_of(hinf);
    if (!h) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    ustr sec;
    if (!s || !probe_astr_in(s, sec)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    (void)hlist;
    return queue_rename_section(q, h.get(), sec);
}
WINAPI BOOL tt_SetupGetFileQueueCount(void *h, UINT op, UINT *result)
{
    auto q = queue_of(h);
    if (!q) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!result || !tt_mem_writable(result, sizeof(*result))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    UINT count = 0;
    bool ok = true;
    {
        tt::SysvScopedLock ql(q->mu);
        switch (op) {
        case FILEOP_COPY: count = (UINT)q->copies.size(); break;
        case FILEOP_RENAME: count = (UINT)q->renames.size(); break;
        case FILEOP_DELETE: count = (UINT)q->deletes.size(); break;
        default: ok = false; break;
        }
    }
    if (!ok) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    *result = count;
    return TRUE;
}

/* the FileVersion of a file (0: none) */
uint64_t file_version(const ustr &path)
{
    typedef DWORD (WINAPI *size_t_)(const WCHAR *, DWORD *);
    typedef BOOL (WINAPI *info_t)(const WCHAR *, DWORD, DWORD, void *);
    typedef BOOL (WINAPI *query_t)(const void *, const WCHAR *, void **, UINT *);
    DWORD dummy, n = api<size_t_>("version", "GetFileVersionInfoSizeW")(wc(path), &dummy);
    if (!n) return 0;
    std::vector<BYTE> b(n);
    if (!api<info_t>("version", "GetFileVersionInfoW")(wc(path), 0, n, b.data())) return 0;
    struct VS_FIXED { DWORD sig, ver, ms, ls, pms, pls, mask, flags, os, type, sub, dms, dls; } *fi = nullptr;
    UINT l = 0;
    if (!api<query_t>("version", "VerQueryValueW")(b.data(), W(u"\\"), (void **)&fi, &l) || !fi || l < sizeof *fi) return 0;
    return (uint64_t)fi->ms << 32 | fi->ls;
}
bool exists(const ustr &win) { char *u = tt_win_to_unix(u8(win).c_str()); struct stat st; bool r = u && !stat(u, &st); free(u); return r; }
bool make_dirs(const ustr &win)
{
    ustr p = win;
    while (p.size() > 1 && (p.back() == u'\\' || p.back() == u'/') && !(p.size() == 3 && p[1] == u':')) p.pop_back();
    if (p.empty() || (p.size() <= 3 && p.size() >= 2 && p[1] == u':') || exists(p)) return true;
    ustr parent = dir_of(p);
    if (!parent.empty() && parent != p) make_dirs(parent);
    return k32<BOOL (WINAPI *)(const WCHAR *, void *)>("CreateDirectoryW")(wc(p), nullptr) || exists(p);
}
/* Titania safety rule: the file-queue engine (and SetupCopyOEMInf's SP_COPY_DELETESOURCE) writes,
 * renames and deletes only inside the prefix's drive_c, never on Z: (the host's /) or another drive
 * mapped to a host directory. An operation elsewhere fails with ERROR_ACCESS_DENIED, as if a sandbox
 * refused it, and goes to the queue callback's error notification like any failure. An INF or a
 * path bug must not become a host write or delete. The check resolves symbolic links (a link inside
 * drive_c pointing out is outside); a program that swaps directories between the check and the
 * operation is in the prefix's own trust domain. */
bool in_drive_c(const ustr &win, bool allow_leaf_symlink = false)
{
    /* Check raw win before tt_win_to_unix(), which strips trailing slashes and normalizes ./.. */
    if (allow_leaf_symlink) {
        size_t wsl = win.find_last_of(u"\\/");
        ustr wleaf = (wsl == ustr::npos) ? win : win.substr(wsl + 1);
        if (wleaf.empty() || wleaf == u"." || wleaf == u"..") allow_leaf_symlink = false;
    }
    char *u = tt_win_to_unix(u8(win).c_str());
    if (!u) return false;
    std::string p = u;
    free(u);
    if (p.empty()) return false;
    if (p[0] != '/') {
        char *cwd = getcwd(nullptr, 0);
        if (!cwd) return false;
        p = std::string(cwd) + "/" + p;
        free(cwd);
    }
    while (p.size() > 1 && p.back() == '/') p.pop_back();

    char *dc = realpath((std::string(tt_prefix) + "/drive_c").c_str(), nullptr);
    if (!dc) return false;
    size_t l = strlen(dc);
    auto under_dc = [&](const std::string &path, bool allow_exact) -> bool {
        if (allow_exact && path.size() == l && !path.compare(0, l, dc)) return true;
        return path.size() > l + 1 && !path.compare(0, l, dc) && path[l] == '/';
    };
    auto resolve_path = [](std::string cur, std::string &out) -> bool {
        struct stat st;
        std::string rest;
        char *r;
        while (!(r = realpath(cur.c_str(), nullptr))) {
            int err = errno;
            if ((!lstat(cur.c_str(), &st) && S_ISLNK(st.st_mode)) || (err != ENOENT && err != ENOTDIR))
                return false;   /* a dangling link: its target is unknown */
            size_t sl = cur.find_last_of('/');
            if (sl == std::string::npos || sl == 0) return false;
            std::string comp = cur.substr(sl + 1);
            if (comp == "..") return false;
            if (!comp.empty() && comp != ".") rest = "/" + comp + rest;
            cur.resize(sl);
        }
        out = std::string(r) + rest;
        free(r);
        return true;
    };

    bool ok = false;
    if (!allow_leaf_symlink) {
        std::string full;
        ok = resolve_path(p, full) && under_dc(full, false);
    } else {
        /* Validate the parent directory resolves strictly inside drive_c (never traversing escaping
         * or dangling directory symlinks); a leaf file/dangling symlink is allowed because callers
         * unlink it first, while a symlink to a directory must resolve strictly inside drive_c. */
        size_t sl = p.find_last_of('/');
        if (sl != std::string::npos && sl > 0) {
            std::string leaf = p.substr(sl + 1);
            if (!leaf.empty() && leaf != "." && leaf != "..") {
                std::string rparent;
                if (resolve_path(p.substr(0, sl), rparent) && under_dc(rparent, true)) {
                    std::string lp = rparent + "/" + leaf;
                    struct stat lst{}, tst{};
                    if (!lstat(lp.c_str(), &lst) && S_ISLNK(lst.st_mode) && !stat(lp.c_str(), &tst) && S_ISDIR(tst.st_mode)) {
                        std::string full;
                        ok = resolve_path(lp, full) && under_dc(full, false);
                    } else {
                        ok = true;
                    }
                }
            }
        }
    }
    free(dc);
    return ok;
}
/* Prepare an overwrite target strictly inside drive_c: unlink any leaf file/dangling symlink
 * (e.g. Proton/Wine builtin symlinks, never directory symlinks) so writes never follow outside
 * drive_c, and clear FILE_ATTRIBUTE_READONLY on existing regular files so CREATE_ALWAYS /
 * tt_copy_file_over succeeds. */
void prepare_overwrite(const ustr &dst, bool clear_readonly = true)
{
    if (!in_drive_c(dst, true)) return;
    char *u = tt_win_to_unix(u8(dst).c_str());
    if (!u) return;
    struct stat st;
    if (!lstat(u, &st)) {
        if (S_ISLNK(st.st_mode)) {
            struct stat ts{};
            if (stat(u, &ts) != 0 || !S_ISDIR(ts.st_mode)) {
                if (unlink(u) == 0) tt_ci_cache_invalidate_dir(u);
            }
        } else if (clear_readonly && S_ISREG(st.st_mode)) {
            if (!(st.st_mode & 0200)) chmod(u, (st.st_mode | 0200) & 07777);
            DWORD a = k32<DWORD (WINAPI *)(const WCHAR *)>("GetFileAttributesW")(wc(dst));
            if (a != 0xFFFFFFFFu && (a & 1 /* FILE_ATTRIBUTE_READONLY */)) {
                DWORD na = a & ~1u;
                k32<BOOL (WINAPI *)(const WCHAR *, DWORD)>("SetFileAttributesW")(wc(dst), na ? na : 0x80u);
            }
        }
    }
    free(u);
}
BOOL guarded_delete(const ustr &win)
{
    if (!in_drive_c(win, true)) { set_error(ERR_ACCESS_DENIED); return FALSE; }
    return k32<BOOL (WINAPI *)(const WCHAR *)>("DeleteFileW")(wc(win));
}

bool is_in_use_err(DWORD e)
{
    return e == 32 /* ERROR_SHARING_VIOLATION */ || e == 33 /* ERROR_LOCK_VIOLATION */ || e == 1224 /* ERROR_USER_MAPPED_FILE */;
}
bool make_temp_in_dir(const ustr &dir, ustr &out)
{
    if (dir.empty()) return false;
    WCHAR tmp[MAX_PATH_] = {};
    if (k32<UINT (WINAPI *)(const WCHAR *, const WCHAR *, UINT, WCHAR *)>("GetTempFileNameW")(wc(dir), (const WCHAR *)u"SET", 0, tmp)) {
        out = wz(tmp);
        return true;
    }
    static std::atomic<uint32_t> seq{1};
    for (int i = 0; i < 64; i++) {
        uint32_t n = seq.fetch_add(1, std::memory_order_relaxed);
        char nb[32];
        snprintf(nb, sizeof nb, "SET%04X%04X.tmp", (unsigned)(getpid() & 0xFFFF), (unsigned)(n & 0xFFFF));
        ustr cand = join(dir, from_a(nb));
        HANDLE h = k32<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>("CreateFileW")(
            wc(cand), 0x40000000u /* GENERIC_WRITE */, 0, nullptr, 1 /* CREATE_NEW */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(h);
            out = std::move(cand);
            return true;
        }
    }
    return false;
}
/* Stage an in-use replacement into a sibling temp file and schedule replacement on next boot. */
bool delay_copy_in_use(const ustr &src, const ustr &dst, ustr &tmp_out)
{
    ustr tmp;
    if (!make_temp_in_dir(dir_of(dst), tmp)) return false;
    if (!tt_copy_file_over(wc(src), wc(tmp), FALSE) ||
        !k32<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD)>("MoveFileExW")(
            wc(tmp), wc(dst), 5 /* MOVEFILE_REPLACE_EXISTING | MOVEFILE_DELAY_UNTIL_REBOOT */)) {
        DWORD e = last_error();
        k32<BOOL (WINAPI *)(const WCHAR *, DWORD)>("SetFileAttributesW")(wc(tmp), 0x80 /* FILE_ATTRIBUTE_NORMAL */);
        k32<BOOL (WINAPI *)(const WCHAR *)>("DeleteFileW")(wc(tmp));
        set_error(e);
        return false;
    }
    tmp_out = std::move(tmp);
    return true;
}

/* copy with the SP_COPY_* rules; TRUE also when the rules say skip (last error 0).
 * When delayed_tmp != nullptr and target is in use, stages a pending rename and fills *delayed_tmp. */
BOOL do_copy(const ustr &src, const ustr &dst, DWORD style, ustr *delayed_tmp = nullptr)
{
    if (delayed_tmp) delayed_tmp->clear();
    if (!exists(src)) { set_error(ERR_FILE_NOT_FOUND); return FALSE; }
    bool there = exists(dst);
    if (there && (style & (SP_COPY_NOOVERWRITE | SP_COPY_FORCE_NOOVERWRITE))) { set_error(0); return TRUE; }
    if (!there && (style & SP_COPY_REPLACEONLY)) { set_error(0); return TRUE; }
    if (there && (style & (SP_COPY_NEWER_OR_SAME | SP_COPY_NEWER_ONLY | SP_COPY_FORCE_NEWER))) {
        uint64_t vs = file_version(src), vd = file_version(dst);
        if (vd && (vd > vs || ((style & SP_COPY_NEWER_ONLY) && vd == vs))) { set_error(0); return TRUE; }
    }
    if (there && delayed_tmp && (style & SP_COPY_FORCE_IN_USE)) {
        DWORD a = k32<DWORD (WINAPI *)(const WCHAR *)>("GetFileAttributesW")(wc(dst));
        if (a != 0xFFFFFFFFu && !(a & 0x10 /* FILE_ATTRIBUTE_DIRECTORY */) && delay_copy_in_use(src, dst, *delayed_tmp)) {
            if (style & SP_COPY_DELETESOURCE) guarded_delete(src);
            set_error(0);
            return TRUE;
        }
    }
    prepare_overwrite(dst);
    BOOL ok = tt_copy_file_over(wc(src), wc(dst), FALSE);
    if (!ok) {
        DWORD e = last_error();
        if (there && delayed_tmp && is_in_use_err(e)) {
            if ((style & SP_COPY_IN_USE_TRY_RENAME) && !(style & SP_COPY_IN_USE_NEEDS_REBOOT)) {
                ustr old_tmp;
                if (make_temp_in_dir(dir_of(dst), old_tmp)) {
                    if (k32<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD)>("MoveFileExW")(
                            wc(dst), wc(old_tmp), 1 /* MOVEFILE_REPLACE_EXISTING */)) {
                        if (tt_copy_file_over(wc(src), wc(dst), FALSE)) {
                            k32<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD)>("MoveFileExW")(
                                wc(old_tmp), nullptr, 4 /* MOVEFILE_DELAY_UNTIL_REBOOT */);
                            if (style & SP_COPY_DELETESOURCE) guarded_delete(src);
                            set_error(0);
                            return TRUE;
                        }
                        k32<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD)>("MoveFileExW")(
                            wc(old_tmp), wc(dst), 1 /* MOVEFILE_REPLACE_EXISTING */);
                    } else {
                        k32<BOOL (WINAPI *)(const WCHAR *)>("DeleteFileW")(wc(old_tmp));
                    }
                }
            }
            if (delay_copy_in_use(src, dst, *delayed_tmp)) {
                if (style & SP_COPY_DELETESOURCE) guarded_delete(src);
                set_error(0);
                return TRUE;
            }
        }
        set_error(e);
        return FALSE;
    }
    if (style & SP_COPY_DELETESOURCE) guarded_delete(src);   /* only SetupQueueCopy's own flag; INF copies never have it */
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupIterateCabinetW(const WCHAR *cab, DWORD reserved, file_cb cb, void *ctx);
struct ExtractOne { const ustr *want, *dst; };
WINAPI UINT extract_one_cb(void *arg, UINT msg, UINT_PTR p1, UINT_PTR)
{
    ExtractOne *x = (ExtractOne *)arg;
    if (msg == SPFILENOTIFY_FILEINCABINET) {
        FILE_IN_CABINET_INFO_W *fi = (FILE_IN_CABINET_INFO_W *)p1;
        if (!ieq(base_of(wz(fi->NameInCabinet)), *x->want)) return FILEOP_SKIP;
        if (x->dst->size() >= MAX_PATH_) return FILEOP_SKIP;
        memcpy(fi->FullTargetName, x->dst->c_str(), (x->dst->size() + 1) * 2);
        return FILEOP_DOIT;
    }
    if (msg == SPFILENOTIFY_FILEEXTRACTED) return ((FILEPATHS_W *)p1)->Win32Error;
    return 0;
}
/* a source file that is not on disk: from the cabinet its media names */
bool from_cabinet(Media *m, const ustr &src_path, const ustr &file, const ustr &dst)
{
    if (!m || m->tag.size() <= 4 || !ieq(m->tag.substr(m->tag.size() - 4), u".cab")) return false;
    ustr cab;
    if (!m->cab_dir.empty()) {
        ustr cand = join(m->cab_dir, m->tag);
        if (exists(cand)) cab = cand;
    }
    if (cab.empty()) {
        ustr dir = join(m->root, src_path);
        ustr cand = join(dir, m->tag);
        if (exists(cand)) { cab = cand; m->cab_dir = dir; }
    }
    if (cab.empty()) {
        ustr cand = join(m->root, m->tag);
        if (exists(cand)) { cab = cand; m->cab_dir = m->root; }
    }
    if (cab.empty()) return false;
    ExtractOne x = { &file, &dst };
    return tt_SetupIterateCabinetW(wc(cab), 0, extract_one_cb, &x) && exists(dst);
}
ustr op_source(const Op &op)
{
    if (!op.src_file.empty() && op.src_file[0] == u'@') return op.src_file;
    return join(join(op.media ? op.media->root : ustr(), op.src_path), op.src_file);
}
ustr op_target(const Op &op) { return join(op.dst_path, op.dst_file); }

struct WtoA { file_cb cb; void *ctx; };
WINAPI UINT wtoa_cb(void *arg, UINT n, UINT_PTR p1, UINT_PTR p2);
static inline bool file_cb_readable(file_cb cb, void *ctx)
{
    file_cb real_cb = (cb == wtoa_cb && ctx) ? ((WtoA *)ctx)->cb : cb;
    return tt_code_callable((const void *)real_cb);
}
static inline UINT call_file_cb(file_cb cb, void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    tt::AppCall app;
    return cb(ctx, n, p1, p2);
}

/* Stage SPFILENOTIFY_* structs, string payloads, and out-path buffers in < 2 GiB guest scratch + UnwindUndo. */
static UINT call_file_cb_wstr(file_cb cb, void *ctx, UINT n, const ustr &s)
{
    size_t bytes = 0;
    if (!tt::checked_mul(s.size() + 1u, sizeof(WCHAR), &bytes)) {
        set_error(ERROR_NOT_ENOUGH_MEMORY);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    tt::GuestScratchBuf gb(bytes);
    if (!gb) { set_error(ERROR_NOT_ENOUGH_MEMORY); return ERROR_NOT_ENOUGH_MEMORY; }
    memcpy(gb.get(), s.c_str(), bytes);
    return call_file_cb(cb, ctx, n, (UINT_PTR)gb.get(), 0);
}

static UINT call_file_cb_filepaths(file_cb cb, void *ctx, UINT n, const ustr &target, const ustr *source,
                                   UINT win32_err, DWORD flags, UINT_PTR p2,
                                   ustr *newpath_out = nullptr, bool signerinfo = false, UINT oom_ret = FILEOP_ABORT)
{
    size_t head_al = ((signerinfo ? sizeof(FILEPATHS_SIGNERINFO_W_) : sizeof(FILEPATHS_W)) + 15u) & ~(size_t)15u;
    size_t extra_al = newpath_out ? ((MAX_PATH_ * sizeof(WCHAR) + 15u) & ~(size_t)15u) : 0u;
    size_t t_bytes = 0, s_bytes = 0, total = 0;
    if (!tt::checked_mul(target.size() + 1u, sizeof(WCHAR), &t_bytes) ||
        (source && !tt::checked_mul(source->size() + 1u, sizeof(WCHAR), &s_bytes)) ||
        !tt::checked_add(head_al, extra_al, &total) ||
        !tt::checked_add(total, t_bytes, &total) ||
        !tt::checked_add(total, s_bytes, &total)) {
        set_error(ERROR_NOT_ENOUGH_MEMORY);
        return oom_ret;
    }
    tt::GuestScratchBuf gb(total);
    if (!gb) { set_error(ERROR_NOT_ENOUGH_MEMORY); return oom_ret; }
    WCHAR *np = newpath_out ? reinterpret_cast<WCHAR *>(gb.get() + head_al) : nullptr;
    WCHAR *cur = reinterpret_cast<WCHAR *>(gb.get() + head_al + extra_al);
    memcpy(cur, target.c_str(), t_bytes);
    const WCHAR *t_ptr = cur;
    cur += target.size() + 1u;
    const WCHAR *s_ptr = nullptr;
    if (source) {
        memcpy(cur, source->c_str(), s_bytes);
        s_ptr = cur;
    }
    if (signerinfo) {
        auto *fp = reinterpret_cast<FILEPATHS_SIGNERINFO_W_ *>(gb.get());
        *fp = { t_ptr, s_ptr, win32_err, flags, nullptr, nullptr, nullptr };
    } else {
        auto *fp = reinterpret_cast<FILEPATHS_W *>(gb.get());
        *fp = { t_ptr, s_ptr, win32_err, flags };
    }
    UINT r = call_file_cb(cb, ctx, n, (UINT_PTR)gb.get(), np ? (UINT_PTR)np : p2);
    if (np && r == FILEOP_NEWPATH) {
        np[MAX_PATH_ - 1] = 0;
        *newpath_out = wz(np);
    }
    return r;
}

static UINT call_file_cb_needmedia(file_cb cb, void *ctx, const ustr &tag, const ustr &desc,
                                   const ustr &srcp, const ustr &src_file, DWORD flags, ustr &newpath_out)
{
    size_t head_al = (sizeof(SOURCE_MEDIA_W) + 15u) & ~(size_t)15u;
    size_t np_al = (MAX_PATH_ * sizeof(WCHAR) + 15u) & ~(size_t)15u;
    size_t tag_b = 0, desc_b = 0, srcp_b = 0, file_b = 0, total = 0;
    if ((!tag.empty() && !tt::checked_mul(tag.size() + 1u, sizeof(WCHAR), &tag_b)) ||
        (!desc.empty() && !tt::checked_mul(desc.size() + 1u, sizeof(WCHAR), &desc_b)) ||
        !tt::checked_mul(srcp.size() + 1u, sizeof(WCHAR), &srcp_b) ||
        !tt::checked_mul(src_file.size() + 1u, sizeof(WCHAR), &file_b) ||
        !tt::checked_add(head_al, np_al, &total) ||
        !tt::checked_add(total, tag_b, &total) ||
        !tt::checked_add(total, desc_b, &total) ||
        !tt::checked_add(total, srcp_b, &total) ||
        !tt::checked_add(total, file_b, &total)) {
        set_error(ERROR_NOT_ENOUGH_MEMORY);
        return FILEOP_ABORT;
    }
    tt::GuestScratchBuf gb(total);
    if (!gb) { set_error(ERROR_NOT_ENOUGH_MEMORY); return FILEOP_ABORT; }
    WCHAR *np = reinterpret_cast<WCHAR *>(gb.get() + head_al);
    WCHAR *cur = reinterpret_cast<WCHAR *>(gb.get() + head_al + np_al);
    auto put = [&](const ustr &s, size_t bytes, bool nullable) -> const WCHAR * {
        if (nullable && s.empty()) return nullptr;
        memcpy(cur, s.c_str(), bytes);
        const WCHAR *p = cur;
        cur += s.size() + 1u;
        return p;
    };
    auto *sm = reinterpret_cast<SOURCE_MEDIA_W *>(gb.get());
    *sm = {
        nullptr,
        put(tag, tag_b, true),
        put(desc, desc_b, true),
        put(srcp, srcp_b, false),
        put(src_file, file_b, false),
        flags
    };
    UINT r = call_file_cb(cb, ctx, SPFILENOTIFY_NEEDMEDIA, (UINT_PTR)sm, (UINT_PTR)np);
    if (r == FILEOP_NEWPATH) {
        np[MAX_PATH_ - 1] = 0;
        newpath_out = wz(np);
    }
    return r;
}

BOOL commit(void *h, file_cb cb, void *ctx, HANDLE owner)
{
    struct CommitState {
        SetupRefPtr<Queue> q;
        std::vector<Op> del_ops, ren_ops, copy_ops;
        ustr s, t, cur_srcp, delayed_tmp;
    };
    CommitState *st = nullptr;
    tt::UnwindUndo st_undo(nullptr, [](void *p) { delete static_cast<CommitState *>(p); });
    {
        auto q = queue_of(h);
        if (!q) { set_error(ERR_INVALID_HANDLE); return FALSE; }
        if (!file_cb_readable(cb, ctx)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
        tt::SysvScopedLock ql(q->mu);
        if (q->copies.empty() && q->deletes.empty() && q->renames.empty()) return TRUE;
        st = new (std::nothrow) CommitState();
        if (!st) { set_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        st_undo.held(st);
        st->q = q;
        st->del_ops = q->deletes;
        st->ren_ops = q->renames;
        st->copy_ops = q->copies;
        std::unordered_map<const Media *, MediaPtr<Media>> mclone;
        for (Op &op : st->copy_ops) {
            if (!op.media) continue;
            auto &slot = mclone[op.media.get()];
            if (!slot) {
                slot.reset(new (std::nothrow) Media(*op.media));
                if (!slot) { set_error(ERROR_NOT_ENOUGH_MEMORY); st_undo.end(); delete st; return FALSE; }
            }
            op.media = slot;
        }
    }
    if (!call_file_cb(cb, ctx, SPFILENOTIFY_STARTQUEUE, (UINT_PTR)owner, 0)) {
        st_undo.end();
        delete st;
        return FALSE;
    }
    BOOL result = FALSE;
    DWORD fail_err = 0;
    UINT paths_err = 0;
    auto fill = [&](const ustr &src, const ustr &dst) { st->s = src; st->t = dst; paths_err = 0; };
    auto src_ptr = [&]() -> const ustr * { return st->s.empty() ? nullptr : &st->s; };
    UINT r;
    if (!st->del_ops.empty()) {
        set_error(0);
        if (!call_file_cb(cb, ctx, SPFILENOTIFY_STARTSUBQUEUE, FILEOP_DELETE, st->del_ops.size())) goto done;
        for (const Op &op : st->del_ops) {
            fill(ustr(), op_target(op));
            set_error(0);
            r = call_file_cb_filepaths(cb, ctx, SPFILENOTIFY_STARTDELETE, st->t, src_ptr(), paths_err, 0, FILEOP_DELETE);
            if (r == FILEOP_ABORT) goto done;
            while (r == FILEOP_DOIT) {
                if (guarded_delete(st->t)) break;
                DWORD e = last_error();
                if (is_in_use_err(e) && in_drive_c(st->t, true) && exists(st->t) &&
                    k32<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD)>("MoveFileExW")(wc(st->t), nullptr, 4 /* MOVEFILE_DELAY_UNTIL_REBOOT */)) {
                    st->q->reboot_flags.fetch_or(SPFILEQ_FILE_IN_USE, std::memory_order_release);
                    call_file_cb_filepaths(cb, ctx, SPFILENOTIFY_FILEOPDELAYED, st->t, nullptr, 0, FILEOP_DELETE, 0);
                    paths_err = 0;
                    set_error(0);
                    break;
                }
                paths_err = e;
                set_error(e);
                r = call_file_cb_filepaths(cb, ctx, SPFILENOTIFY_DELETEERROR, st->t, src_ptr(), paths_err, 0, 0);
                if (r == FILEOP_ABORT) { fail_err = e; goto done; }
            }
            call_file_cb_filepaths(cb, ctx, SPFILENOTIFY_ENDDELETE, st->t, src_ptr(), paths_err, 0, 0);
        }
        call_file_cb(cb, ctx, SPFILENOTIFY_ENDSUBQUEUE, FILEOP_DELETE, 0);
    }
    if (!st->ren_ops.empty()) {
        set_error(0);
        if (!call_file_cb(cb, ctx, SPFILENOTIFY_STARTSUBQUEUE, FILEOP_RENAME, st->ren_ops.size())) goto done;
        for (const Op &op : st->ren_ops) {
            fill(join(op.src_path, op.src_file), op_target(op));
            set_error(0);
            r = call_file_cb_filepaths(cb, ctx, SPFILENOTIFY_STARTRENAME, st->t, src_ptr(), paths_err, 0, FILEOP_RENAME);
            if (r == FILEOP_ABORT) goto done;
            while (r == FILEOP_DOIT) {
                if (!in_drive_c(st->s, true) || !in_drive_c(st->t, true)) set_error(ERR_ACCESS_DENIED);
                else {
                    char *us = tt_win_to_unix(u8(st->s).c_str());
                    char *ut = tt_win_to_unix(u8(st->t).c_str());
                    struct stat ss{}, ts{};
                    bool can_unlink_dst = us && ut && !lstat(us, &ss) &&
                                          (lstat(ut, &ts) != 0 || ss.st_dev != ts.st_dev || ss.st_ino != ts.st_ino);
                    free(us);
                    free(ut);
                    if (can_unlink_dst) prepare_overwrite(st->t, false);
                    if (k32<BOOL (WINAPI *)(const WCHAR *, const WCHAR *)>("MoveFileW")(wc(st->s), wc(st->t))) break;
                }
                DWORD e = last_error();
                paths_err = e;
                set_error(e);
                r = call_file_cb_filepaths(cb, ctx, SPFILENOTIFY_RENAMEERROR, st->t, src_ptr(), paths_err, 0, 0);
                if (r == FILEOP_ABORT) { fail_err = e; goto done; }
            }
            call_file_cb_filepaths(cb, ctx, SPFILENOTIFY_ENDRENAME, st->t, src_ptr(), paths_err, 0, 0);
        }
        call_file_cb(cb, ctx, SPFILENOTIFY_ENDSUBQUEUE, FILEOP_RENAME, 0);
    }
    if (!st->copy_ops.empty()) {
        set_error(0);
        if (!call_file_cb(cb, ctx, SPFILENOTIFY_STARTSUBQUEUE, FILEOP_COPY, st->copy_ops.size())) goto done;
        for (Op &op : st->copy_ops) {
            /* the first file of a medium: the callback is asked for it (NEEDMEDIA), and may name another root */
            if (!op.media->resolved) {
                st->cur_srcp = join(op.media->root, op.src_path);
                for (int tries = 0; tries < 8; tries++) {
                    ustr np;
                    set_error(0);
                    r = call_file_cb_needmedia(cb, ctx, op.media->tag, op.media->desc,
                                               st->cur_srcp, op.src_file, op.style & 0xC400, np);
                    if (r == FILEOP_ABORT) goto done;
                    if (r == FILEOP_SKIP) break;
                    if (r == FILEOP_NEWPATH) {
                        /* Strip trailing \<src_path> if it matches op.src_path exactly; otherwise np becomes new root and this op's subdir is cleared */
                        ustr new_root = np;
                        if (!op.src_path.empty() && np.size() > op.src_path.size() + 1) {
                            size_t pos = np.size() - op.src_path.size();
                            if ((np[pos - 1] == u'\\' || np[pos - 1] == u'/') && ieq(np.substr(pos), op.src_path))
                                new_root = np.substr(0, pos - 1);
                            else
                                op.src_path.clear();
                        } else if (!op.src_path.empty()) {
                            op.src_path.clear();
                        }
                        op.media->root = new_root;
                        st->cur_srcp = np;
                        bool found = exists(join(np, op.src_file));
                        if (!found && op.media->tag.size() > 4 && ieq(op.media->tag.substr(op.media->tag.size() - 4), u".cab"))
                            found = exists(join(np, op.media->tag)) || exists(join(op.media->root, op.media->tag));
                        if (found) break;
                        continue;
                    }
                    break;
                }
                if (r == FILEOP_SKIP) continue;
                op.media->resolved = true;
            }
            fill(op_source(op), op_target(op));
            set_error(0);
            r = call_file_cb_filepaths(cb, ctx, SPFILENOTIFY_STARTCOPY, st->t, src_ptr(), paths_err, 0, FILEOP_COPY);
            if (r == FILEOP_ABORT) goto done;
            if (r == FILEOP_SKIP) continue;
            while (r == FILEOP_DOIT || r == FILEOP_NEWPATH) {
                DWORD e;
                st->delayed_tmp.clear();
                if (!in_drive_c(st->t, true)) e = ERR_ACCESS_DENIED;
                else {
                    make_dirs(op.dst_path);
                    if (do_copy(st->s, st->t, op.style, &st->delayed_tmp)) {
                        if (!st->delayed_tmp.empty()) {
                            st->q->reboot_flags.fetch_or(
                                SPFILEQ_FILE_IN_USE | ((op.style & SP_COPY_IN_USE_NEEDS_REBOOT) ? SPFILEQ_REBOOT_RECOMMENDED : 0u),
                                std::memory_order_release);
                            call_file_cb_filepaths(cb, ctx, SPFILENOTIFY_FILEOPDELAYED, st->t, &st->delayed_tmp, 0, FILEOP_COPY, 0);
                        }
                        paths_err = 0;
                        break;
                    }
                    e = last_error();
                }
                if ((e == ERR_FILE_NOT_FOUND || e == ERR_PATH_NOT_FOUND) && from_cabinet(op.media.get(), op.src_path, op.src_file, st->t)) { op.media->cabinet = true; break; }
                paths_err = e;
                set_error(e);
                ustr np;
                r = call_file_cb_filepaths(cb, ctx, SPFILENOTIFY_COPYERROR, st->t, src_ptr(), paths_err, 0, 0, &np);
                if (r == FILEOP_ABORT) { fail_err = e; goto done; }
                if (r == FILEOP_NEWPATH) { op.media->root = np; op.src_path.clear(); fill(op_source(op), op_target(op)); }
            }
            call_file_cb_filepaths(cb, ctx, SPFILENOTIFY_ENDCOPY, st->t, src_ptr(), paths_err, 0, 0);
        }
        call_file_cb(cb, ctx, SPFILENOTIFY_ENDSUBQUEUE, FILEOP_COPY, 0);
    }
    result = TRUE;
done:
    {
        DWORD e = result ? 0 : (fail_err ? fail_err : last_error());
        call_file_cb(cb, ctx, SPFILENOTIFY_ENDQUEUE, (UINT_PTR)result, 0);
        if (!result) set_error(e ? e : ERR_CANCELLED);
    }
    st_undo.end();
    delete st;
    return result;
}

/* W notifications to an A callback */
WINAPI UINT wtoa_cb(void *arg, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    WtoA *w = (WtoA *)arg;
    auto pack = [](size_t head_sz, size_t extra_sz, std::initializer_list<const WCHAR *> ws, char *out[5]) -> BYTE * {
        std::string tmp[5];
        size_t i = 0;
        size_t h_al = (head_sz + 15u) & ~(size_t)15u;
        size_t e_al = (extra_sz + 15u) & ~(size_t)15u;
        size_t total = h_al + e_al;
        for (const WCHAR *s : ws) {
            if (s) {
                tmp[i] = u16_to_ansi(wz(s));
                total += tmp[i].size() + 1;
            }
            i++;
        }
        BYTE *gb = (BYTE *)tt_heap_alloc(total ? total : 1, true);
        if (!gb) { set_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
        char *cur = (char *)(gb + h_al + e_al);
        i = 0;
        for (const WCHAR *s : ws) {
            if (s) {
                size_t len = tmp[i].size() + 1;
                memcpy(cur, tmp[i].c_str(), len);
                out[i] = cur;
                cur += len;
            } else {
                out[i] = nullptr;
            }
            i++;
        }
        return gb;
    };
    auto copy_np_back = [](char *np, UINT_PTR dst_p2) {
        if (!dst_p2) return;
        np[MAX_PATH_ - 1] = 0;
        ustr x = from_a(np);
        if (x.size() < MAX_PATH_) memcpy((WCHAR *)dst_p2, x.c_str(), (x.size() + 1) * 2);
    };
    switch (n) {
    case SPFILENOTIFY_STARTDELETE: case SPFILENOTIFY_ENDDELETE: case SPFILENOTIFY_DELETEERROR:
    case SPFILENOTIFY_STARTRENAME: case SPFILENOTIFY_ENDRENAME: case SPFILENOTIFY_RENAMEERROR:
    case SPFILENOTIFY_STARTCOPY: case SPFILENOTIFY_ENDCOPY: case SPFILENOTIFY_COPYERROR:
    case SPFILENOTIFY_FILEEXTRACTED: case SPFILENOTIFY_FILEOPDELAYED: case SPFILENOTIFY_QUEUESCAN_EX: {
        const FILEPATHS_W *pw = (const FILEPATHS_W *)p1;
        char *ptrs[5] = {};
        size_t extra = (n == SPFILENOTIFY_COPYERROR) ? MAX_PATH_ : 0;
        BYTE *gb = pack(sizeof(FILEPATHS_A), extra, { pw->Target, pw->Source }, ptrs);
        if (!gb) return FILEOP_ABORT;
        auto *pa = (FILEPATHS_A *)gb;
        *pa = { ptrs[0], ptrs[1], pw->Win32Error, pw->Flags };
        char *np = extra ? (char *)(gb + ((sizeof(FILEPATHS_A) + 15u) & ~(size_t)15u)) : nullptr;
        tt::UnwindUndo gb_undo(gb, tt_heap_free);
        UINT r = call_file_cb(w->cb, w->ctx, n, (UINT_PTR)pa, np ? (UINT_PTR)np : p2);
        if (np) copy_np_back(np, p2);
        gb_undo.end();
        tt_heap_free(gb);
        return r;
    }
    case SPFILENOTIFY_QUEUESCAN: {
        if (!p1) return call_file_cb(w->cb, w->ctx, n, 0, p2);
        char *ptrs[5] = {};
        BYTE *gb = pack(0, 0, { (const WCHAR *)p1 }, ptrs);
        if (!gb) return FILEOP_ABORT;
        tt::UnwindUndo gb_undo(gb, tt_heap_free);
        UINT r = call_file_cb(w->cb, w->ctx, n, (UINT_PTR)ptrs[0], p2);
        gb_undo.end();
        tt_heap_free(gb);
        return r;
    }
    case SPFILENOTIFY_QUEUESCAN_SIGNERINFO: {
        const FILEPATHS_SIGNERINFO_W_ *sw = (const FILEPATHS_SIGNERINFO_W_ *)p1;
        char *ptrs[5] = {};
        BYTE *gb = pack(sizeof(FILEPATHS_SIGNERINFO_A_), 0,
                        { sw->Target, sw->Source, sw->DigitalSigner, sw->Version, sw->CatalogFile }, ptrs);
        if (!gb) return FILEOP_ABORT;
        auto *sa = (FILEPATHS_SIGNERINFO_A_ *)gb;
        *sa = { ptrs[0], ptrs[1], sw->Win32Error, sw->Flags, ptrs[2], ptrs[3], ptrs[4] };
        tt::UnwindUndo gb_undo(gb, tt_heap_free);
        UINT r = call_file_cb(w->cb, w->ctx, n, (UINT_PTR)sa, p2);
        gb_undo.end();
        tt_heap_free(gb);
        return r;
    }
    case SPFILENOTIFY_NEEDMEDIA: {
        const SOURCE_MEDIA_W *mw = (const SOURCE_MEDIA_W *)p1;
        char *ptrs[5] = {};
        BYTE *gb = pack(sizeof(SOURCE_MEDIA_A), MAX_PATH_,
                        { mw->Tagfile, mw->Description, mw->SourcePath, mw->SourceFile }, ptrs);
        if (!gb) return FILEOP_ABORT;
        auto *ma = (SOURCE_MEDIA_A *)gb;
        *ma = { nullptr, ptrs[0], ptrs[1], ptrs[2], ptrs[3], mw->Flags };
        char *np = (char *)(gb + ((sizeof(SOURCE_MEDIA_A) + 15u) & ~(size_t)15u));
        tt::UnwindUndo gb_undo(gb, tt_heap_free);
        UINT r = call_file_cb(w->cb, w->ctx, n, (UINT_PTR)ma, (UINT_PTR)np);
        copy_np_back(np, p2);
        gb_undo.end();
        tt_heap_free(gb);
        return r;
    }
    case SPFILENOTIFY_CABINETINFO: case SPFILENOTIFY_NEEDNEWCABINET: {
        const CABINET_INFO_W *cw = (const CABINET_INFO_W *)p1;
        char *ptrs[5] = {};
        size_t extra = (n == SPFILENOTIFY_NEEDNEWCABINET) ? MAX_PATH_ : 0;
        BYTE *gb = pack(sizeof(CABINET_INFO_A), extra,
                        { cw->CabinetPath, cw->CabinetFile, cw->DiskName }, ptrs);
        if (!gb) return FILEOP_ABORT;
        auto *ca = (CABINET_INFO_A *)gb;
        *ca = { ptrs[0], ptrs[1], ptrs[2], cw->SetId, cw->CabinetNumber };
        char *np = extra ? (char *)(gb + ((sizeof(CABINET_INFO_A) + 15u) & ~(size_t)15u)) : nullptr;
        tt::UnwindUndo gb_undo(gb, tt_heap_free);
        UINT r = call_file_cb(w->cb, w->ctx, n, (UINT_PTR)ca, np ? (UINT_PTR)np : p2);
        if (np) copy_np_back(np, p2);
        gb_undo.end();
        tt_heap_free(gb);
        return r;
    }
    case SPFILENOTIFY_FILEINCABINET: {
        FILE_IN_CABINET_INFO_W *fw = (FILE_IN_CABINET_INFO_W *)p1;
        char *ptrs[5] = {};
        BYTE *gb = pack(sizeof(FILE_IN_CABINET_INFO_A), 0,
                        { fw->NameInCabinet, (const WCHAR *)p2 }, ptrs);
        if (!gb) return FILEOP_ABORT;
        auto *fa = (FILE_IN_CABINET_INFO_A *)gb;
        fa->NameInCabinet = ptrs[0]; fa->FileSize = fw->FileSize; fa->Win32Error = fw->Win32Error;
        fa->DosDate = fw->DosDate; fa->DosTime = fw->DosTime; fa->DosAttribs = fw->DosAttribs;
        tt::UnwindUndo gb_undo(gb, tt_heap_free);
        UINT r = call_file_cb(w->cb, w->ctx, n, (UINT_PTR)fa, ptrs[1] ? (UINT_PTR)ptrs[1] : 0);
        fw->Win32Error = fa->Win32Error;
        copy_np_back(fa->FullTargetName, (UINT_PTR)fw->FullTargetName);
        gb_undo.end();
        tt_heap_free(gb);
        return r;
    }
    case SPFILENOTIFY_STARTREGISTRATION: case SPFILENOTIFY_ENDREGISTRATION: {
        const SP_REGISTER_CONTROL_STATUSW *sw = (const SP_REGISTER_CONTROL_STATUSW *)p1;
        char *ptrs[5] = {};
        BYTE *gb = pack(sizeof(SP_REGISTER_CONTROL_STATUSA), 0, { sw->FileName }, ptrs);
        if (!gb) return FILEOP_ABORT;
        auto *sa = (SP_REGISTER_CONTROL_STATUSA *)gb;
        *sa = { sizeof *sa, ptrs[0], sw->Win32Error, sw->FailureCode };
        tt::UnwindUndo gb_undo(gb, tt_heap_free);
        UINT r = call_file_cb(w->cb, w->ctx, n, (UINT_PTR)sa, p2);
        gb_undo.end();
        tt_heap_free(gb);
        return r;
    }
    }
    return call_file_cb(w->cb, w->ctx, n, p1, p2);
}
WINAPI BOOL tt_SetupCommitFileQueueW(HANDLE owner, void *q, file_cb cb, void *ctx) { return commit(q, cb, ctx, owner); }
WINAPI BOOL tt_SetupCommitFileQueueA(HANDLE owner, void *q, file_cb cb, void *ctx)
{
    if (!queue_of(q)) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!tt_code_callable((const void *)cb)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    WtoA w = { cb, ctx };
    return commit(q, wtoa_cb, &w, owner);
}

/* the default callback: do everything, take the media where the queue says it is; errors end the
 * queue (no dialog: Titania's installs run unattended) */
struct DefCtx {
    DWORD magic;
    HANDLE owner;
    DWORD unk1[4];
    ULONG_PTR unk2[7];
    HANDLE progress;
    UINT msg;
    ULONG_PTR unk3[5];
};
WINAPI void *tt_SetupInitDefaultQueueCallbackEx(HANDLE owner, HANDLE progress, UINT msg, DWORD, void *)
{
    DefCtx *c = new (std::nothrow) DefCtx{};
    if (!c) { set_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    c->magic = 0x43515053;
    c->owner = owner;
    c->progress = progress;
    c->msg = msg;
    set_error(0);
    return c;
}
WINAPI void *tt_SetupInitDefaultQueueCallback(HANDLE owner) { return tt_SetupInitDefaultQueueCallbackEx(owner, nullptr, 0, 0, nullptr); }
WINAPI void tt_SetupTermDefaultQueueCallback(void *ctx) { if (ctx && tt_mem_readable(ctx, sizeof(DefCtx)) && ((DefCtx *)ctx)->magic == 0x43515053) { tt::kill_magic(((DefCtx *)ctx)->magic); delete (DefCtx *)ctx; } }
UINT default_cb(UINT n, UINT_PTR p1, UINT_PTR p2, bool wide)
{
    switch (n) {
    case SPFILENOTIFY_STARTQUEUE: case SPFILENOTIFY_STARTSUBQUEUE: return TRUE;
    case SPFILENOTIFY_ENDQUEUE: case SPFILENOTIFY_ENDSUBQUEUE: case SPFILENOTIFY_ENDDELETE: case SPFILENOTIFY_ENDRENAME:
    case SPFILENOTIFY_ENDCOPY: case SPFILENOTIFY_FILEOPDELAYED: return 0;
    case SPFILENOTIFY_STARTDELETE: case SPFILENOTIFY_STARTRENAME: case SPFILENOTIFY_STARTCOPY: return FILEOP_DOIT;
    case SPFILENOTIFY_DELETEERROR: {   /* a file that is not there is no error */
        if (!p1) return FILEOP_ABORT;
        UINT e = 0;
        if (wide) {
            FILEPATHS_W fp{};
            if (!tt_mem_readable((const void *)p1, sizeof fp) || !tt_peek_copy(&fp, (const void *)p1, sizeof fp))
                return FILEOP_ABORT;
            e = fp.Win32Error;
        } else {
            FILEPATHS_A fp{};
            if (!tt_mem_readable((const void *)p1, sizeof fp) || !tt_peek_copy(&fp, (const void *)p1, sizeof fp))
                return FILEOP_ABORT;
            e = fp.Win32Error;
        }
        return e == ERR_FILE_NOT_FOUND || e == ERR_PATH_NOT_FOUND ? FILEOP_SKIP : FILEOP_ABORT;
    }
    case SPFILENOTIFY_RENAMEERROR: case SPFILENOTIFY_COPYERROR: {
        if (!p1) return FILEOP_ABORT;
        UINT e = 0;
        if (wide) {
            FILEPATHS_W fp{};
            if (!tt_mem_readable((const void *)p1, sizeof fp) || !tt_peek_copy(&fp, (const void *)p1, sizeof fp))
                return FILEOP_ABORT;
            e = fp.Win32Error;
            if (__builtin_expect(tt_debug, 0)) {
                ustr src;
                if (fp.Source && probe_wstr_in(fp.Source, src, 1024))
                    tt_log("setupapi: %s failed (error %u): %s\n", n == SPFILENOTIFY_COPYERROR ? "copy" : "rename", e, tt::U8(wc(src)).c_str());
                else
                    tt_log("setupapi: %s failed (error %u): \n", n == SPFILENOTIFY_COPYERROR ? "copy" : "rename", e);
            }
        } else {
            FILEPATHS_A fp{};
            if (!tt_mem_readable((const void *)p1, sizeof fp) || !tt_peek_copy(&fp, (const void *)p1, sizeof fp))
                return FILEOP_ABORT;
            e = fp.Win32Error;
            if (__builtin_expect(tt_debug, 0)) {
                std::string src;
                if (fp.Source && tt_read_guest_astr(fp.Source, src, 1024))
                    tt_log("setupapi: %s failed (error %u): %s\n", n == SPFILENOTIFY_COPYERROR ? "copy" : "rename", e, src.c_str());
                else
                    tt_log("setupapi: %s failed (error %u): \n", n == SPFILENOTIFY_COPYERROR ? "copy" : "rename", e);
            }
        }
        set_error(e);
        return FILEOP_ABORT;
    }
    case SPFILENOTIFY_NEEDMEDIA:
        if (p1 && p2) {
            if (wide) {
                SOURCE_MEDIA_W ms{};
                if (tt_peek_copy(&ms, (const void *)p1, sizeof ms)) {
                    if (ms.SourcePath) {
                        std::u16string snap;
                        if (tt_read_guest_wstr(ms.SourcePath, snap, MAX_PATH_))
                            (void)tt_poke_copy((void *)p2, snap.c_str(), (snap.size() + 1) * sizeof(WCHAR));
                    } else {
                        WCHAR z = 0;
                        (void)tt_poke_copy((void *)p2, &z, sizeof z);
                    }
                }
            } else {
                SOURCE_MEDIA_A ms{};
                if (tt_peek_copy(&ms, (const void *)p1, sizeof ms) && ms.SourcePath) {
                    std::string snap;
                    if (tt_read_guest_astr(ms.SourcePath, snap, MAX_PATH_))
                        (void)tt_poke_copy((void *)p2, snap.c_str(), snap.size() + 1);
                }
            }
        }
        return FILEOP_DOIT;
    case SPFILENOTIFY_STARTREGISTRATION: case SPFILENOTIFY_ENDREGISTRATION: return FILEOP_DOIT;
    }
    return 0;
}
static UINT default_cb_checked(void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2, bool wide)
{
    if (ctx) {
        if (!tt_mem_readable(ctx, sizeof(DWORD)) || ((DefCtx *)ctx)->magic != 0x43515053) {
            set_error(ERR_INVALID_PARAMETER);
            return 0;
        }
    } else if (n == 0) {
        set_error(ERR_INVALID_PARAMETER);
        return 0;
    }
    return default_cb(n, p1, p2, wide);
}
WINAPI UINT tt_SetupDefaultQueueCallbackW(void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2) { return default_cb_checked(ctx, n, p1, p2, true); }
WINAPI UINT tt_SetupDefaultQueueCallbackA(void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2) { return default_cb_checked(ctx, n, p1, p2, false); }

/* ------------------------------------------------------------------ installing sections */

/* each value of `key` lines in `section` (several lines and comma-separated values) */
template <class F> BOOL each_value(Inf *h, const ustr &section, const ustr &key, F fn)
{
    INFCONTEXT c;
    if (!find_first(h, section, &key, &c)) return TRUE;
    do {
        DWORD n = tt_SetupGetFieldCount(&c);
        for (DWORD i = 1; i <= n; i++) {
            WCHAR b[MAX_PATH_ * 2];
            if (!tt_SetupGetStringFieldW(&c, i, b, MAX_PATH_ * 2, nullptr) || !*b) continue;
            if (!fn(wz(b))) return FALSE;
        }
    } while (tt_SetupFindNextMatchLineW(&c, wc(key), &c));
    return TRUE;
}
BOOL install_files(Inf *h, Inf *layout, void *q, const ustr &section, const ustr &root, DWORD style)
{
    ustr src_root = root.empty() ? dir_of(h->path) : root;
    if (!each_value(h, section, u"CopyFiles", [&](const ustr &v) {
            if (v[0] == u'@') return queue_inf_copy(q, h, layout, src_root, dest_dir(h, ustr()), v.substr(1), v.substr(1), style);
            return queue_copy_section(q, src_root, h, layout, v, style) || last_error() == E_LINE_NOT_FOUND ? TRUE : FALSE;
        })) return FALSE;
    if (!each_value(h, section, u"DelFiles", [&](const ustr &v) { return queue_delete_section(q, h, v) || last_error() == E_LINE_NOT_FOUND; })) return FALSE;
    if (!each_value(h, section, u"RenFiles", [&](const ustr &v) { return queue_rename_section(q, h, v) || last_error() == E_LINE_NOT_FOUND; })) return FALSE;
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupInstallFilesFromInfSectionW(void *hinf, void *hlayout, void *q, const WCHAR *section, const WCHAR *root, UINT flags)
{
    auto h = inf_of(hinf);
    if (!h || !queue_of(q)) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    ustr sec, r;
    if (!section || !probe_wstr_in(section, sec) || !probe_opt_wstr(root, r)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    auto l = hlayout ? inf_of(hlayout) : nullptr;
    return install_files(h.get(), l.get(), q, sec, r, flags);
}
WINAPI BOOL tt_SetupInstallFilesFromInfSectionA(void *hinf, void *hlayout, void *q, const char *section, const char *root, UINT flags)
{
    auto h = inf_of(hinf);
    if (!h || !queue_of(q)) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    ustr sec, r;
    if (!section || !probe_astr_in(section, sec) || !probe_opt_astr(root, r)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    auto l = hlayout ? inf_of(hlayout) : nullptr;
    return install_files(h.get(), l.get(), q, sec, r, flags);
}

HKEY root_key(const ustr &n, HKEY def)
{
    if (ieq(n, u"HKCR")) return (HKEY)(LONG_PTR)(LONG)0x80000000;
    if (ieq(n, u"HKCU")) return (HKEY)(LONG_PTR)(LONG)0x80000001;
    if (ieq(n, u"HKLM")) return (HKEY)(LONG_PTR)(LONG)0x80000002;
    if (ieq(n, u"HKU")) return (HKEY)(LONG_PTR)(LONG)0x80000003;
    if (ieq(n, u"HKR")) return def;
    return nullptr;
}
constexpr INT FLG_ADDREG_BINVALUETYPE = 1, FLG_ADDREG_NOCLOBBER = 2, FLG_ADDREG_DELVAL = 4, FLG_ADDREG_APPEND = 8,
              FLG_ADDREG_KEYONLY = 0x10, FLG_ADDREG_OVERWRITEONLY = 0x20, FLG_ADDREG_TYPE_MULTI_SZ = 0x10000,
              FLG_ADDREG_TYPE_EXPAND_SZ = 0x20000, FLG_ADDREG_TYPE_DWORD = 0x10001, FLG_ADDREG_TYPE_NONE = 0x20001,
              FLG_ADDREG_TYPE_MASK = (INT)0xFFFF0001, FLG_DELREG_KEYONLY_COMMON = 0x2000;
/* the half of the registry the flags of an AddReg, DelReg or BitReg line name (FLG_*_32BITKEY, FLG_*_64BITKEY); 0: the program's */
DWORD flg_view(INT flags) { return flags & 0x4000 ? 0x200 /* KEY_WOW64_32KEY */ : flags & 0x1000 ? 0x100 /* KEY_WOW64_64KEY */ : 0; }
/* one AddReg/DelReg line: root, subkey, value name, flags, data */
bool get_field_str(INFCONTEXT *c, DWORD i, ustr &out)
{
    InfCtxPin pin;
    const ustr *s = ctx_field(c, i, pin);
    if (!s) return false;
    out = subst(pin.get(), *s);
    return true;
}
BOOL reg_line(INFCONTEXT *c, HKEY def_root, bool del)
{
    typedef LONG (WINAPI *create_t)(HKEY, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY *, DWORD *);
    typedef LONG (WINAPI *open_t)(HKEY, const WCHAR *, DWORD, DWORD, HKEY *);
    typedef LONG (WINAPI *setv_t)(HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *qv_t)(HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *delv_t)(HKEY, const WCHAR *);
    typedef LONG (WINAPI *close_t)(HKEY);
    ustr root_s;
    if (!get_field_str(c, 1, root_s)) { set_error(1010 /* ERROR_BADKEY */); return FALSE; }
    HKEY root = root_key(root_s, def_root);
    if (!root) { set_error(1010 /* ERROR_BADKEY */); return FALSE; }
    ustr sub, value;
    bool have_value = false;
    get_field_str(c, 2, sub);
    if (get_field_str(c, 3, value)) have_value = true;
    INT flags = 0;
    if (!tt_SetupGetIntField(c, 4, &flags)) flags = 0;
    const DWORD view = flg_view(flags);
    const DWORD KEY_WR = 0x2001Fu /* KEY_READ | KEY_WRITE */ | view;
    if (del) {
        /* no subkey: the key would be the root itself (HKCU, HKLM, or the caller's HKR key). Windows'
         * setupapi deletes the opened key (NtDeleteKey), which fails on a predefined root; Titania
         * deletes no key at all here, so one malformed line ("HKCU", "HKLM,,") cannot empty a hive.
         * A value named on such a line is deleted from the root, as on Windows. */
        if (sub.empty() && (!have_value || value.empty() || (flags & FLG_DELREG_KEYONLY_COMMON))) return TRUE;
        if (!have_value || (flags & FLG_DELREG_KEYONLY_COMMON)) {
            LONG e = tt_reg_delete_tree(root, sub, view);
            if (e && e != ERR_FILE_NOT_FOUND && e != ERR_PATH_NOT_FOUND) { set_error((DWORD)e); return FALSE; }
            return TRUE;
        }
        HKEY k;
        LONG e = adv<open_t>("RegOpenKeyExW")(root, wc(sub), 0, 0x20006u /* KEY_WRITE */ | view, &k);
        if (e == ERR_FILE_NOT_FOUND || e == ERR_PATH_NOT_FOUND) return TRUE;
        if (e) { set_error((DWORD)e); return FALSE; }
        e = adv<delv_t>("RegDeleteValueW")(k, wc(value));
        adv<close_t>("RegCloseKey")(k);
        if (e && e != ERR_FILE_NOT_FOUND && e != ERR_PATH_NOT_FOUND) { set_error((DWORD)e); return FALSE; }
        return TRUE;
    }
    HKEY k;
    if (flags & (FLG_ADDREG_OVERWRITEONLY | FLG_ADDREG_DELVAL)) {
        LONG e = adv<open_t>("RegOpenKeyExW")(root, wc(sub), 0, KEY_WR, &k);
        if (e == ERR_FILE_NOT_FOUND || e == ERR_PATH_NOT_FOUND) return TRUE;
        if (e) { set_error((DWORD)e); return FALSE; }
    } else {
        DWORD sam = (flags & FLG_ADDREG_KEYONLY) ? (0x4u /* KEY_CREATE_SUB_KEY */ | view) : KEY_WR;
        LONG e = adv<create_t>("RegCreateKeyExW")(root, wc(sub), 0, nullptr, 0, sam, nullptr, &k, nullptr);
        if (e) { set_error((DWORD)e); return FALSE; }
    }
    BOOL ok = TRUE;
    const WCHAR *vn = have_value ? wc(value) : nullptr;
    auto check_reg = [&](LONG e) { if (e) { set_error((DWORD)e); ok = FALSE; } };
    if (flags & FLG_ADDREG_DELVAL) {
        LONG e = adv<delv_t>("RegDeleteValueW")(k, vn);
        if (e && e != ERR_FILE_NOT_FOUND && e != ERR_PATH_NOT_FOUND) check_reg(e);
    } else if (!(flags & FLG_ADDREG_KEYONLY) && (have_value || tt_SetupGetFieldCount(c) >= 5)) {
        DWORD ty, sz = 0;
        bool present = !adv<qv_t>("RegQueryValueExW")(k, vn, nullptr, &ty, nullptr, &sz);
        if ((flags & FLG_ADDREG_NOCLOBBER) && present) goto out;
        if ((flags & FLG_ADDREG_OVERWRITEONLY) && !present) goto out;
        INT tf = flags & FLG_ADDREG_TYPE_MASK;
        if (tf == FLG_ADDREG_TYPE_DWORD) {
            INT v = 0;
            tt_SetupGetIntField(c, 5, &v);
            DWORD d = (DWORD)v;
            check_reg(adv<setv_t>("RegSetValueExW")(k, vn, 0, 4, (const BYTE *)&d, 4));
        } else if (tf == FLG_ADDREG_TYPE_MULTI_SZ) {
            DWORD need = 0;
            if (!tt_SetupGetMultiSzFieldW(c, 5, nullptr, 0, &need)) need = 0;
            std::vector<WCHAR> m(need ? need : 2, 0);
            if (need) tt_SetupGetMultiSzFieldW(c, 5, m.data(), need, nullptr);
            if (flags & FLG_ADDREG_APPEND) {   /* strings not yet in the value are added */
                if (present && ty != 7 /* REG_MULTI_SZ */) { set_error(ERR_INVALID_DATA); ok = FALSE; goto out; }
                if (present && ty == 7) {
                    DWORD cap_bytes = sz;
                    std::vector<WCHAR> cur;
                    LONG qr = -1;
                    for (int attempt = 0; attempt < 4; attempt++) {
                        size_t nchars = (size_t)cap_bytes / 2 + (cap_bytes & 1u);
                        cur.assign(nchars + 2, 0);
                        DWORD csz = (DWORD)(nchars * sizeof(WCHAR));
                        qr = adv<qv_t>("RegQueryValueExW")(k, vn, nullptr, nullptr, (BYTE *)cur.data(), &csz);
                        if (qr == 234 /* ERROR_MORE_DATA */) { cap_bytes = csz; continue; }
                        if (qr == 0) {
                            size_t got_chars = std::min<size_t>(csz / 2, nchars);
                            cur[got_chars] = 0;
                            cur[got_chars + 1] = 0;
                        }
                        break;
                    }
                    if (qr == 0) {
                        ustr all;
                        std::vector<ustr> have;
                        for (const WCHAR *p = cur.data(); *p; p += tt_wcslen(p) + 1) { have.push_back(wz(p)); all += wz(p); all += u'\0'; }
                        for (const WCHAR *p = m.data(); *p; p += tt_wcslen(p) + 1) {
                            bool dup = false;
                            for (const ustr &x : have) dup |= ieq(x, wz(p));
                            if (!dup) { all += wz(p); all += u'\0'; }
                        }
                        all += u'\0';
                        check_reg(adv<setv_t>("RegSetValueExW")(k, vn, 0, 7, (const BYTE *)all.data(), (DWORD)all.size() * 2));
                        goto out;
                    }
                }
            }
            check_reg(adv<setv_t>("RegSetValueExW")(k, vn, 0, 7, (const BYTE *)m.data(), (DWORD)m.size() * 2));
        } else if (!(tf & FLG_ADDREG_BINVALUETYPE)) {   /* strings: SZ, EXPAND_SZ */
            ustr s;
            get_field_str(c, 5, s);
            DWORD t = tf == FLG_ADDREG_TYPE_EXPAND_SZ ? 2 : 1;
            check_reg(adv<setv_t>("RegSetValueExW")(k, vn, 0, t, (const BYTE *)s.c_str(), (DWORD)(s.size() + 1) * 2));
        } else {   /* binary data, with the type in the high word (FLG_ADDREG_TYPE_NONE = 0x20001 -> REG_NONE = 0) */
            DWORD need = 0;
            tt_SetupGetBinaryField(c, 5, nullptr, 0, &need);
            std::vector<BYTE> d(need);
            if (need && !tt_SetupGetBinaryField(c, 5, d.data(), need, nullptr)) { ok = TRUE; goto out; }
            DWORD t = tf == FLG_ADDREG_BINVALUETYPE ? 3 : tf == FLG_ADDREG_TYPE_NONE ? 0 : (DWORD)tf >> 16;
            check_reg(adv<setv_t>("RegSetValueExW")(k, vn, 0, t, d.data(), need));
        }
    }
out:
    adv<close_t>("RegCloseKey")(k);
    return ok;
}
BOOL registry_section(Inf *h, const ustr &section, HKEY def_root, bool del)
{
    INFCONTEXT c;
    if (!find_first(h, section, nullptr, &c)) return TRUE;
    do { if (!reg_line(&c, def_root, del)) return FALSE; } while (tt_SetupFindNextLine(&c, &c));
    return TRUE;
}
/* RegisterDlls/UnregisterDlls lines: dirid, subdir, file, flags (1 DllRegisterServer, 2 DllInstall), timeout, args */
BOOL register_section(Inf *h, const ustr &section, bool unreg, file_cb cb, void *ctx)
{
    if (cb && !file_cb_readable(cb, ctx)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    INFCONTEXT c;
    if (!find_first(h, section, nullptr, &c)) return TRUE;
    tt::CallRefs refs;
    if (auto ole_init = (LONG (WINAPI *)(void *))tt_builtin_lookup("ole32", "OleInitialize"); ole_init && ole_init(nullptr) >= 0) {
        refs.hold((void *)1, [](void *) {
            if (auto f = (void (WINAPI *)(void))tt_builtin_lookup("ole32", "OleUninitialize")) f();
        });
    }
    typedef HANDLE (WINAPI *ll_t)(const WCHAR *, HANDLE, DWORD);
    typedef void *(WINAPI *gpa_t)(HANDLE, const char *);
    typedef BOOL (WINAPI *fl_t)(HANDLE);
    do {
        INT flags = 0;
        BYTE *reg_buf = nullptr;
        SP_REGISTER_CONTROL_STATUSW *st = nullptr;
        WCHAR *gfile = nullptr, *gargs = nullptr;
        {
            INT id = 0;
            WCHAR b[MAX_PATH_];
            ustr dir, sub, file, args;
            if (!tt_SetupGetIntField(&c, 1, &id) || !dirid_path(h, id, dir)) continue;
            if (tt_SetupGetStringFieldW(&c, 2, b, MAX_PATH_, nullptr)) sub = wz(b);
            if (!tt_SetupGetStringFieldW(&c, 3, b, MAX_PATH_, nullptr)) continue;
            file = join(join(dir, sub), wz(b));
            tt_SetupGetIntField(&c, 4, &flags);
            if (tt_SetupGetStringFieldW(&c, 6, b, MAX_PATH_, nullptr)) args = wz(b);
            size_t reg_off = (sizeof(SP_REGISTER_CONTROL_STATUSW) + 15u) & ~(size_t)15u;
            size_t fbytes = (file.size() + 1) * sizeof(WCHAR);
            size_t abytes = (args.size() + 1) * sizeof(WCHAR);
            reg_buf = (BYTE *)tt_heap_alloc(reg_off + fbytes, false);
            if (!reg_buf) { set_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            if (flags & 2) {
                gargs = (WCHAR *)tt_heap_alloc(abytes, false);
                if (!gargs) { tt_heap_free(reg_buf); set_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                memcpy(gargs, wc(args), abytes);
            }
            st = (SP_REGISTER_CONTROL_STATUSW *)reg_buf;
            gfile = (WCHAR *)(reg_buf + reg_off);
            memcpy(gfile, wc(file), fbytes);
            *st = { sizeof *st, gfile, 0, 0 };
        }
        tt::UnwindUndo reg_undo(reg_buf, tt_heap_free);
        tt::UnwindUndo args_undo(gargs, [](void *p) { if (p) tt_heap_free(p); });
        if (cb && call_file_cb(cb, ctx, SPFILENOTIFY_STARTREGISTRATION, (UINT_PTR)st, unreg) == FILEOP_SKIP) {
            args_undo.end(); if (gargs) tt_heap_free(gargs);
            reg_undo.end(); tt_heap_free(reg_buf); continue;
        }
        HANDLE m = k32<ll_t>("LoadLibraryExW")(gfile, nullptr, 0x8 /* LOAD_WITH_ALTERED_SEARCH_PATH */);
        if (!m) { st->Win32Error = last_error(); st->FailureCode = 1 /* SPREG_LOADLIBRARY */; }
        else {
            refs.hold(m, [](void *p) { k32<fl_t>("FreeLibrary")((HANDLE)p); });
            if (flags & 1) {
                typedef LONG (WINAPI *reg_t)(void);
                reg_t fn = (reg_t)k32<gpa_t>("GetProcAddress")(m, unreg ? "DllUnregisterServer" : "DllRegisterServer");
                if (!fn || !tt_code_callable((const void *)fn)) { st->FailureCode = 2 /* SPREG_GETPROCADDR */; st->Win32Error = fn ? 127u /* ERROR_PROC_NOT_FOUND */ : last_error(); }
                else {
                    LONG hr;
                    { tt::AppCall app; hr = fn(); }
                    if (hr) { st->FailureCode = 3 /* SPREG_REGSVR */; st->Win32Error = (DWORD)hr; }
                }
            }
            if ((flags & 2) && !st->FailureCode) {
                typedef LONG (WINAPI *inst_t)(BOOL, const WCHAR *);
                inst_t fn = (inst_t)k32<gpa_t>("GetProcAddress")(m, "DllInstall");
                if (!fn || !tt_code_callable((const void *)fn)) { st->FailureCode = 2; st->Win32Error = fn ? 127u /* ERROR_PROC_NOT_FOUND */ : last_error(); }
                else {
                    LONG hr;
                    { tt::AppCall app; hr = fn(!unreg, gargs); }
                    if (hr) { st->FailureCode = 4 /* SPREG_DLLINSTALL */; st->Win32Error = (DWORD)hr; }
                }
            }
            refs.undo(m);
        }
        if (st->FailureCode) tt_log("setupapi: %sregistering %s failed (code %u, error 0x%x)\n", unreg ? "un" : "", tt::U8(gfile).c_str(), st->FailureCode, st->Win32Error);
        BOOL abort = cb && call_file_cb(cb, ctx, SPFILENOTIFY_ENDREGISTRATION, (UINT_PTR)st, unreg) == FILEOP_ABORT;
        args_undo.end();
        if (gargs) tt_heap_free(gargs);
        reg_undo.end();
        tt_heap_free(reg_buf);
        if (abort) { set_error(ERR_CANCELLED); return FALSE; }
    } while (tt_SetupFindNextLine(&c, &c));
    return TRUE;
}
} // namespace
void tt_shortcuts_changed(const WCHAR *path);   /* shortcuts.cpp */
bool tt_in_drive_c_w(const WCHAR *win, bool allow_leaf_symlink) { return win && in_drive_c(wz(win), allow_leaf_symlink); }
namespace {
WINAPI BOOL tt_SetupCopyOEMInfW(const WCHAR *src, const WCHAR *loc, DWORD media_type, DWORD style, WCHAR *dest, DWORD size, DWORD *req, WCHAR **comp);

/* ---- Ini2Reg, BitReg, CopyINF, ProfileItems as Microsoft documents them. FALSE with the error: a line
 * could not be carried out */

ustr inf_field(INFCONTEXT *c, DWORD i)
{
    ustr out;
    return get_field_str(c, i, out) ? out : ustr();
}
BOOL refuse(DWORD e) { set_error(e ? e : ERR_ACCESS_DENIED); return FALSE; }
/* fn(line) for each line of a section */
template <class F> void each_line(Inf *h, const ustr &section, F fn)
{
    INFCONTEXT c;
    if (!find_first(h, section, nullptr, &c)) return;
    do fn(&c); while (tt_SetupFindNextLine(&c, &c));
}
/* a path below a directory: no drive and no way up */
bool stays_below(const ustr &r)
{
    if (r.find(u':') != ustr::npos) return false;
    for (size_t a = 0; a <= r.size();) {
        size_t e = std::min(r.find_first_of(u"\\/", a), r.size());
        ustr part = r.substr(a, e - a);
        if (part.find_first_not_of(u". ") == ustr::npos && part.find(u"..") != ustr::npos) return false;
        a = e + 1;
    }
    return true;
}

typedef BOOL (WINAPI *wpps_t)(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
/* the file a line names: a name alone is in the Windows directory, as for the profile functions; it is
 * changed only inside drive_c */
bool ini_file(ustr &f, bool change)
{
    f = f.find_first_of(u"\\/:") == ustr::npos ? join(windows_dir(), f) : full_path(f);
    return !change || in_drive_c(f) || refuse(ERR_ACCESS_DENIED);
}
ustr ini_trim(const ustr &s)
{
    size_t a = s.find_first_not_of(u" \t"), e = s.find_last_not_of(u" \t");
    return a == ustr::npos ? ustr() : s.substr(a, e - a + 1);
}
ustr ini_key(const ustr &line) { return ini_trim(line.substr(0, line.find(u'='))); }
ustr ini_value(const ustr &line) { size_t e = line.find(u'='); return e == ustr::npos ? ustr() : ini_trim(line.substr(e + 1)); }
bool ini_lines(const ustr &file, const ustr &sec, std::vector<ustr> &r)
{
    tt::TryBuf b;
    DWORD n = 0, size = 4096;
    for (;;) {
        if (size > UINT32_MAX / 4u) return refuse(8 /* ERROR_NOT_ENOUGH_MEMORY */);
        size *= 4u;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)size, sizeof(WCHAR), &bytes)) return refuse(8 /* ERROR_NOT_ENOUGH_MEMORY */);
        b.clear();
        if (!b.resize(bytes)) return refuse(8 /* ERROR_NOT_ENOUGH_MEMORY */);
        WCHAR *wp = reinterpret_cast<WCHAR *>(b.bytes());
        n = k32<DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD, const WCHAR *)>("GetPrivateProfileSectionW")(wc(sec), wp, size, wc(file));
        if (n < size - 2u) break;
    }
    for (const WCHAR *p = reinterpret_cast<const WCHAR *>(b.bytes()); *p; p += tt_wcslen(p) + 1) {
        if (!tt::try_vec_grow(r, r.size() + 1)) return refuse(8 /* ERROR_NOT_ENOUGH_MEMORY */);
        r.push_back(wz(p));
    }
    return true;
}
/* file, section, [key], root, subkey, [flags: 1 delete it from the file, 2 also into a key that is there]. made: the keys of this section */
BOOL ini2reg_line(INFCONTEXT *c, HKEY def_root, std::set<ustr> &made)
{
    ustr file = inf_field(c, 1), sec = inf_field(c, 2), key = inf_field(c, 3), root_name = inf_field(c, 4), sub = inf_field(c, 5);
    INT flags = 0;
    if (!tt_SetupGetIntField(c, 6, &flags)) flags = 0;
    HKEY root = root_key(root_name, def_root), k;
    if (file.empty() || sec.empty() || !root) return refuse(ERR_INVALID_DATA);
    std::vector<ustr> lines;
    if (!ini_file(file, flags & 1) || !ini_lines(file, sec, lines)) return FALSE;
    if (!key.empty()) std::erase_if(lines, [&](const ustr &l) { return !ieq(ini_key(l), key); });
    if (lines.empty()) return TRUE;
    DWORD disp = 0;
    if (LONG e = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY *, DWORD *)>("RegCreateKeyExW")(
            root, wc(sub), 0, nullptr, 0, 0x20006 /* KEY_WRITE */ | flg_view(flags), nullptr, &k, &disp)) return refuse((DWORD)e);
    const ustr id = fold(root_name + u"\\" + sub) + (char16_t)flg_view(flags);
    if (disp == 1 /* REG_CREATED_NEW_KEY */) made.insert(id);
    LONG e = 0;
    const bool take = (flags & 2) || made.count(id);
    for (size_t i = 0; take && !e && i < lines.size(); i++) {
        ustr v = ini_value(lines[i]);
        if (v.size() > 1 && (v[0] == u'"' || v[0] == u'\'') && v.back() == v[0]) v = v.substr(1, v.size() - 2);
        e = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD)>("RegSetValueExW")(k, wc(ini_key(lines[i])), 0, 1, (const BYTE *)v.c_str(), (DWORD)(v.size() + 1) * 2);
    }
    adv<LONG (WINAPI *)(HKEY)>("RegCloseKey")(k);
    if (e) return refuse((DWORD)e);
    if (take && (flags & 1) && !k32<wpps_t>("WritePrivateProfileStringW")(wc(sec), key.empty() ? nullptr : wc(key), nullptr, wc(file))) return refuse(last_error());
    return TRUE;
}
/* root, [subkey], value, [flags: 1 set the bits, else clear them], mask, [index of the byte]. The value must be there */
BOOL bitreg_line(INFCONTEXT *c, HKEY def_root)
{
    INT flags = 0, mask = 0, at = 0;
    if (!tt_SetupGetIntField(c, 4, &flags)) flags = 0;
    HKEY root = root_key(inf_field(c, 1), def_root), k;
    bool has_at = tt_SetupGetIntField(c, 6, &at) != FALSE;
    if (!root || !tt_SetupGetIntField(c, 5, &mask) || at < 0) return refuse(ERR_INVALID_DATA);
    if (LONG e = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, DWORD, HKEY *)>("RegOpenKeyExW")(root, wc(inf_field(c, 2)), 0, 3 /* KEY_QUERY_VALUE | KEY_SET_VALUE */ | flg_view(flags), &k))
        return refuse((DWORD)e);
    const ustr name = inf_field(c, 3);
    std::vector<uint8_t> d;
    DWORD type = 0;
    LONG e = tt_reg_nt_query_value(k, name, &type, &d, nullptr);
    if (!e) {
        if (type == 3 /* REG_BINARY */) {
            if (!has_at || mask < 0 || mask > 0xFF || (size_t)at >= d.size()) e = ERR_INVALID_DATA;
            else d[(size_t)at] = (uint8_t)(flags & 1 ? d[(size_t)at] | (uint8_t)mask : d[(size_t)at] & ~(uint8_t)mask);
        } else if (type == 4 /* REG_DWORD */ && d.size() == 4) {
            if (has_at && (size_t)at < 4u && mask >= 0 && mask <= 0xFF) {
                d[(size_t)at] = (uint8_t)(flags & 1 ? d[(size_t)at] | (uint8_t)mask : d[(size_t)at] & ~(uint8_t)mask);
            } else if (!has_at) {
                uint32_t v = 0;
                memcpy(&v, d.data(), 4);
                v = (flags & 1) ? (v | (uint32_t)mask) : (v & ~(uint32_t)mask);
                memcpy(d.data(), &v, 4);
            } else {
                e = ERR_INVALID_DATA;
            }
        } else {
            e = ERR_INVALID_DATA;
        }
    }
    if (!e)
        e = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD)>("RegSetValueExW")(k, wc(name), 0, type, d.data(), (DWORD)d.size());
    adv<LONG (WINAPI *)(HKEY)>("RegCloseKey")(k);
    return !e || refuse((DWORD)e);
}

bool ini_wild_match(const ustr &pat, const ustr &str)
{
    size_t pi = 0, si = 0, star = ustr::npos, sm = 0;
    while (si < str.size()) {
        if (pi < pat.size() && (pat[pi] == u'*')) { star = pi++; sm = si; }
        else if (pi < pat.size() && tt_ascii_tolower((unsigned char)(pat[pi] < 128 ? pat[pi] : 0)) == tt_ascii_tolower((unsigned char)(str[si] < 128 ? str[si] : 0)) &&
                 (pat[pi] < 128 ? str[si] < 128 : pat[pi] == str[si])) { pi++; si++; }
        else if (star != ustr::npos) { pi = star + 1; si = ++sm; }
        else return false;
    }
    while (pi < pat.size() && pat[pi] == u'*') pi++;
    return pi == pat.size();
}

/* UpdateInis line: ini-file, ini-section [, old-ini-entry] [, new-ini-entry] [, flags] */
BOOL update_ini_line(INFCONTEXT *c)
{
    ustr file = inf_field(c, 1), sec = inf_field(c, 2), old_e = inf_field(c, 3), new_e = inf_field(c, 4);
    INT flags = 0;
    if (!tt_SetupGetIntField(c, 5, &flags)) flags = 0;
    if (file.empty() || sec.empty()) return refuse(ERR_INVALID_DATA);
    if (!ini_file(file, true)) return FALSE;
    bool wild = (flags & 1) != 0;
    auto matches_old = [&](const ustr &line) -> bool {
        if (old_e.empty()) return false;
        size_t oeq = old_e.find(u'=');
        if (oeq != ustr::npos) {
            ustr ok = ini_trim(old_e.substr(0, oeq)), ov = ini_trim(old_e.substr(oeq + 1));
            ustr lk = ini_key(line), lv = ini_value(line);
            return ieq(lk, ok) && (wild ? ini_wild_match(ov, lv) : ieq(lv, ov));
        }
        return wild ? ini_wild_match(old_e, ini_key(line)) : ieq(ini_key(line), old_e);
    };
    std::vector<ustr> lines;
    ini_lines(file, sec, lines);
    if (!old_e.empty()) {
        for (const ustr &l : lines) {
            if (matches_old(l)) {
                ustr k = ini_key(l);
                if (!k.empty()) k32<wpps_t>("WritePrivateProfileStringW")(wc(sec), wc(k), nullptr, wc(file));
            }
        }
    }
    if (!new_e.empty()) {
        size_t neq = new_e.find(u'=');
        if (neq != ustr::npos) {
            ustr nk = ini_trim(new_e.substr(0, neq)), nv = ini_trim(new_e.substr(neq + 1));
            if (!nk.empty() && !k32<wpps_t>("WritePrivateProfileStringW")(wc(sec), wc(nk), wc(nv), wc(file)))
                return refuse(last_error());
        }
    }
    return TRUE;
}

/* UpdateIniFields line: ini-file, ini-section, profile-name [, old-field] [, new-field] [, flags] */
BOOL update_ini_fields_line(INFCONTEXT *c)
{
    ustr file = inf_field(c, 1), sec = inf_field(c, 2), key = inf_field(c, 3), old_f = inf_field(c, 4), new_f = inf_field(c, 5);
    INT flags = 0;
    if (!tt_SetupGetIntField(c, 6, &flags)) flags = 0;
    if (file.empty() || sec.empty() || key.empty() || (old_f.empty() && new_f.empty())) return refuse(ERR_INVALID_DATA);
    if (!ini_file(file, true)) return FALSE;
    std::vector<WCHAR> buf;
    DWORD n = 0, sz = 1024;
    for (;;) {
        size_t next = 0, bytes = 0;
        if (!tt::checked_mul((size_t)sz, (size_t)4, &next) || next > 0x7FFFFFFFu ||
            !tt::checked_mul(next, sizeof(WCHAR), &bytes) || !tt::try_alloc_probe(bytes))
            return refuse(8 /* ERROR_NOT_ENOUGH_MEMORY */);
        sz = (DWORD)next;
        buf.assign(sz, 0);
        n = k32<DWORD (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, WCHAR *, DWORD, const WCHAR *)>("GetPrivateProfileStringW")(
            wc(sec), wc(key), W(u""), buf.data(), sz, wc(file));
        if (n + 1 < sz) break;
    }
    ustr cur(buf.begin(), buf.begin() + n);
    size_t semi = cur.find(u';');
    if (semi != ustr::npos) cur.resize(semi);
    cur = ini_trim(cur);

    bool wild = (flags & 1) != 0;
    bool comma = (flags & 2) != 0;
    char16_t delim = comma ? u',' : u' ';

    std::vector<ustr> fields;
    for (size_t i = 0; i < cur.size(); ) {
        while (i < cur.size() && (cur[i] == u' ' || cur[i] == u'\t' || (comma && cur[i] == u','))) i++;
        if (i >= cur.size()) break;
        size_t j = i;
        while (j < cur.size() && cur[j] != u' ' && cur[j] != u'\t' && (!comma || cur[j] != u',')) j++;
        fields.push_back(cur.substr(i, j - i));
        i = j;
    }

    if (old_f.empty()) {
        fields.push_back(new_f);
    } else {
        std::vector<ustr> out;
        for (const ustr &f : fields) {
            bool m = wild ? ini_wild_match(old_f, f) : ieq(f, old_f);
            if (m) {
                if (!new_f.empty()) out.push_back(new_f);
            } else {
                out.push_back(f);
            }
        }
        fields = std::move(out);
    }

    ustr joined;
    for (size_t i = 0; i < fields.size(); i++) {
        if (i) joined.push_back(delim);
        joined += fields[i];
    }
    if (!k32<wpps_t>("WritePrivateProfileStringW")(wc(sec), wc(key), wc(joined), wc(file)))
        return refuse(last_error());
    return TRUE;
}
/* an entry or a group of the start menu */
BOOL profile_item(Inf *h, const ustr &sec)
{
    INFCONTEXT c;
    auto line = [&](const char16_t *key) { ustr k = key; return find_first(h, sec, &k, &c); };
    auto path = [&](const char16_t *key, ustr &out) {   /* dirid, [subdirectory], [file] */
        INT id = 0;
        ustr dir;
        if (!line(key) || !tt_SetupGetIntField(&c, 1, &id) || !dirid_path(h, id, dir)) return false;
        out = join(join(dir, inf_field(&c, 2)), inf_field(&c, 3));
        return true;
    };
    auto number = [&](const char16_t *key) { INT v = 0; return line(key) && tt_SetupGetIntField(&c, 1, &v) ? v : 0; };
    if (!line(u"Name")) return TRUE;
    ustr name = inf_field(&c, 1), sub;
    INT flags = 0;
    if (!tt_SetupGetIntField(&c, 2, &flags)) flags = 0;
    if (name.empty()) return TRUE;
    INFCONTEXT named = c;
    const bool group = flags & 4 /* FLG_PROFITEM_GROUP */, del = flags & 2 /* FLG_PROFITEM_DELETE */;
    if (!group && line(u"SubDir")) sub = inf_field(&c, 1);
    if (!stays_below(name) || !stays_below(sub)) return refuse(123 /* ERROR_INVALID_NAME */);
    INT csidl = flags & 1 /* FLG_PROFITEM_CURRENTUSER */ ? 0x02 /* CSIDL_PROGRAMS */ : 0x17 /* CSIDL_COMMON_PROGRAMS */;
    INT given = 0;
    if ((flags & 8 /* FLG_PROFITEM_CSIDL */) && tt_SetupGetFieldCount(&named) >= 3 && tt_SetupGetIntField(&named, 3, &given)) csidl = given;
    ustr base = csidl_dir(csidl);
    if (base.empty()) return refuse(ERR_PATH_NOT_FOUND);
    base = join(base, sub);
    const ustr item = join(base, group ? name : name + u".lnk");
    if (!in_drive_c(item)) return refuse(ERR_ACCESS_DENIED);
    if (del) {
        if (group) k32<BOOL (WINAPI *)(const WCHAR *)>("RemoveDirectoryW")(wc(item));   /* (one that is not empty stays) */
        else if (exists(item) && !guarded_delete(item)) return FALSE;
        return TRUE;
    }
    if (!make_dirs(group ? item : dir_of(item))) return refuse(last_error());
    if (!group) {
        ustr target, dir, icon;
        if (!path(u"CmdLine", target)) return refuse(E_LINE_NOT_FOUND);
        if (!path(u"WorkingDir", dir)) dir = dir_of(target);
        const INT index = number(u"IconIndex");
        if (!path(u"IconPath", icon) && index) icon = target;
        tt_lnk l;
        l.path = wc(target); l.workdir = wc(dir); l.icon = wc(icon); l.icon_index = index; l.hotkey = (WORD)number(u"HotKey");
        if (line(u"InfoTip")) l.desc = wc(inf_field(&c, 1));
        const std::vector<uint8_t> img = tt_lnk_build(l);
        if (DWORD e = tt_save_file(wc(item), img.data(), img.size())) return refuse(e);
        tt_shortcuts_changed(wc(item));
    }
    INT id = 0;
    if (line(u"DisplayResource") && tt_SetupGetIntField(&c, 2, &id))
        api<LONG (WINAPI *)(const WCHAR *, const WCHAR *, int)>("shell32", "SHSetLocalizedName")(wc(item), wc(inf_field(&c, 1)), id);
    return TRUE;
}
BOOL install_section(HANDLE owner, void *hinf, const ustr &section, UINT flags, HKEY key_root, const ustr &src_root, UINT copy_flags,
                     file_cb cb, void *ctx)
{
    auto hsp = inf_of(hinf);
    Inf *h = hsp.get();
    if (!h) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if ((flags & SPINST_FILES) && !file_cb_readable(cb, ctx)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if ((flags & SPINST_REGISTERCALLBACKAWARE) && cb && !file_cb_readable(cb, ctx)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (h->find(section) < 0) {
        bool found = false;
        for (const Inf *f : inf_chain(h)) {
            if (f != h && f->find(section) >= 0) { found = true; break; }
        }
        if (!found) { set_error(E_SECTION_NOT_FOUND); return FALSE; }
    }
    if (flags & SPINST_FILES) {
        void *q = tt_SetupOpenFileQueue();
        tt::CallRefs qrefs;
        if (q && q != (void *)-1) qrefs.hold(q, [](void *p) { tt_SetupCloseFileQueue(p); });
        BOOL ok = install_files(h, nullptr, q, section, src_root, copy_flags) && commit(q, cb, ctx, owner);
        DWORD e = last_error();
        if (q && q != (void *)-1) qrefs.undo(q);
        if (!ok) { set_error(e); return FALSE; }
    }
    /* one of these lines that fails does not keep the rest of the section from being done; the first error is the answer */
    DWORD first = 0;
    auto note = [&](BOOL ok) { if (!ok && !first) first = last_error() ?: ERR_ACCESS_DENIED; };
    auto lines = [&](const char16_t *key, auto fn) {
        each_value(h, section, key, [&](const ustr &v) { each_line(h, v, [&](INFCONTEXT *c) { note(fn(c)); }); return TRUE; });
    };
    std::set<ustr> made;
    if (flags & SPINST_INIFILES) {
        lines(u"UpdateInis", [&](INFCONTEXT *c) { return update_ini_line(c); });
        lines(u"UpdateIniFields", [&](INFCONTEXT *c) { return update_ini_fields_line(c); });
    }
    if (flags & SPINST_INI2REG) lines(u"Ini2Reg", [&](INFCONTEXT *c) { return ini2reg_line(c, key_root, made); });
    if (flags & SPINST_REGISTRY) {
        if (!each_value(h, section, u"DelReg", [&](const ustr &v) { return registry_section(h, v, key_root, true); })) return FALSE;
        if (!each_value(h, section, u"AddReg", [&](const ustr &v) { return registry_section(h, v, key_root, false); })) return FALSE;
    }
    if (flags & SPINST_BITREG) lines(u"BitReg", [&](INFCONTEXT *c) { return bitreg_line(c, key_root); });
    file_cb rcb = (flags & SPINST_REGISTERCALLBACKAWARE) ? cb : nullptr;
    if (flags & SPINST_UNREGSVR)
        if (!each_value(h, section, u"UnregisterDlls", [&](const ustr &v) { return register_section(h, v, true, rcb, ctx); })) return FALSE;
    if (flags & SPINST_REGSVR)
        if (!each_value(h, section, u"RegisterDlls", [&](const ustr &v) { return register_section(h, v, false, rcb, ctx); })) return FALSE;
    if (flags & SPINST_PROFILEITEMS) each_value(h, section, u"ProfileItems", [&](const ustr &v) { note(profile_item(h, v)); return TRUE; });
    if (flags & SPINST_COPYINF) each_value(h, section, u"CopyINF", [&](const ustr &v) {   /* from the INF's directory or one below it */
            const ustr dir = dir_of(h->path);
            note(stays_below(v) ? tt_SetupCopyOEMInfW(wc(join(dir, v)), wc(dir), SPOST_PATH, 0, nullptr, 0, nullptr, nullptr) : refuse(ERR_INVALID_PARAMETER));
            return TRUE;
        });
    if (flags & SPINST_LOGCONFIG) {
        INFCONTEXT c; ustr key = u"LogConf";
        if (find_first(h, section, &key, &c)) TT_FIXME("setupapi: LogConf directives are not carried out\n");
    }
    set_error(first);
    return !first;
}
WINAPI BOOL tt_SetupInstallFromInfSectionW(HANDLE owner, void *hinf, const WCHAR *section, UINT flags, HKEY key_root, const WCHAR *src_root,
                                           UINT copy_flags, file_cb cb, void *ctx, HANDLE devinfo, void *devinfo_data)
{
    ustr s, r;
    if (!section || !probe_wstr_in(section, s) || !probe_opt_wstr(src_root, r)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    (void)devinfo; (void)devinfo_data;
    return install_section(owner, hinf, s, flags, key_root, r, copy_flags, cb, ctx);
}
WINAPI BOOL tt_SetupInstallFromInfSectionA(HANDLE owner, void *hinf, const char *section, UINT flags, HKEY key_root, const char *src_root,
                                           UINT copy_flags, file_cb cb, void *ctx, HANDLE devinfo, void *devinfo_data)
{
    ustr s, r;
    if (!section || !probe_astr_in(section, s) || !probe_opt_astr(src_root, r)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    (void)devinfo; (void)devinfo_data;
    if (!cb) return install_section(owner, hinf, s, flags, key_root, r, copy_flags, nullptr, ctx);
    WtoA w = { cb, ctx };
    return install_section(owner, hinf, s, flags, key_root, r, copy_flags, wtoa_cb, &w);
}

/* ------------------------------------------------------------------ cabinets */

struct CabIterPending { size_t idx = 0; std::vector<uint8_t> data; bool last = false, reread = false; };
struct CabIterState {
    tt_cab cab;
    int fd = -1;
    HANDLE out = (HANDLE)-1;
    tt_object *out_obj = nullptr;
    ustr cabw, full, dir, target, nm;
    std::vector<bool> asked, delivered;
    std::deque<CabIterPending> pending;
    CabIterPending cur_pd;
    CabIterState *retired_next = nullptr;
    void close_out() {
        HANDLE h;
        tt_object *o;
        {
            tt::NoSuspend ns;
            h = out;
            o = out_obj;
            out = (HANDLE)-1;
            out_obj = nullptr;
        }
        if (h != (HANDLE)-1 && o) tt_handle_close_if(h, o);
        if (o) tt_object_release(o);
    }
    ~CabIterState() {
        close_out();
        if (fd >= 0) { close(fd); fd = -1; }
    }
};
static pthread_mutex_t g_cab_retire_lock = PTHREAD_MUTEX_INITIALIZER;
static CabIterState *g_cab_retire_head = nullptr;
static void drain_retired_cab_states();
TT_RETIRE_DRAIN_HOOK(g_cab_retire_drain_hook, drain_retired_cab_states)
static void repush_retired_cab_states(void *p)
{
    auto *list = static_cast<CabIterState *>(p);
    if (!list) return;
    CabIterState *tail = list;
    while (tail->retired_next) tail = tail->retired_next;
    {
        tt::PlainLock l(g_cab_retire_lock);
        tail->retired_next = g_cab_retire_head;
        __atomic_store_n(&g_cab_retire_head, list, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_cab_retire_drain_hook);
}
static void drain_retired_cab_states()
{
    if (__builtin_expect(!__atomic_load_n(&g_cab_retire_head, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_cab_retire_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_cab_states, /*at_end=*/true);
    CabIterState *list = nullptr;
    {
        tt::SysvScopedLock l(g_cab_retire_lock);
        list = g_cab_retire_head;
        __atomic_store_n(&g_cab_retire_head, (CabIterState *)nullptr, __ATOMIC_RELEASE);
        repush.held(list);
    }
    while (list) {
        CabIterState *cur = list;
        {
            tt::NoStop ns;
            list = cur->retired_next;
            repush.held(list);
            cur->retired_next = nullptr;
        }
        delete cur;
    }
    repush.end();
}
static void cab_iter_unwind(void *p)
{
    auto *st = static_cast<CabIterState *>(p);
    if (!st) return;
    if (tt_unwind_ending || tt_nosuspend) {
        {
            tt::PlainLock l(g_cab_retire_lock);
            st->retired_next = g_cab_retire_head;
            __atomic_store_n(&g_cab_retire_head, st, __ATOMIC_RELEASE);
        }
        tt_retire_drain_mark(&g_cab_retire_drain_hook);
        return;
    }
    delete st;
}

/* Windows' order of checks: the file (missing: ERROR_FILE_NOT_FOUND, "" ERROR_NOT_ENOUGH_MEMORY, not a
 * cabinet: ERROR_INVALID_DATA) before the callback */
BOOL iterate_cabinet_in(const void *cab_in, bool wide, file_cb cb, void *ctx)
{
    drain_retired_cab_states();
    tt::UnwindUndo st_undo(nullptr, cab_iter_unwind, /*at_end=*/true);
    constexpr size_t cab_probe = sizeof(CabIterState) +
        (sizeof(CabIterPending) > 512u ? sizeof(CabIterPending) : 512u) + 32u * sizeof(void *);
    CabIterState *st = tt::try_alloc_probe(cab_probe) ? new (std::nothrow) CabIterState() : nullptr;
    if (!st) { set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }
    {
        tt::NoSuspend ns;
        st_undo.held(st);
    }
    auto finish_ret = [&](BOOL ret) -> BOOL {
        {
            tt::NoSuspend ns;
            st_undo.end();
        }
        delete st;
        return ret;
    };
    if (!cab_in || !(wide ? probe_wstr_in((const WCHAR *)cab_in, st->cabw) : probe_astr_in((const char *)cab_in, st->cabw))) {
        set_error(ERR_INVALID_PARAMETER);
        return finish_ret(FALSE);
    }
    if (st->cabw.empty()) { set_error(ERR_NOT_ENOUGH_MEMORY); return finish_ret(FALSE); }
    char *u = tt_win_to_unix(u8(st->cabw).c_str());
    if (!u) { set_error(ERR_FILE_NOT_FOUND); return finish_ret(FALSE); }
    st->fd = tt_open_regular_ro(u);
    int e = errno;
    free(u);
    if (st->fd < 0) { set_error((e == EISDIR || e == EINVAL) ? ERR_INVALID_DATA : ERR_FILE_NOT_FOUND); return finish_ret(FALSE); }
    tt_cab_from_fd(st->cab, st->fd);
    if (!st->cab.open()) { set_error(ERR_INVALID_DATA); return finish_ret(FALSE); }
    if (!file_cb_readable(cb, ctx)) { set_error(ERR_INVALID_PARAMETER); return finish_ret(FALSE); }
    st->full = full_path(st->cabw);
    st->dir = dir_of(st->full);
    if (!st->dir.empty() && st->dir.back() != u'\\') st->dir += u'\\';
    CABINET_INFO_W ci = { wc(st->dir), W(u""), W(u""), st->cab.set_id, st->cab.index };
    call_file_cb(cb, ctx, SPFILENOTIFY_CABINETINFO, (UINT_PTR)&ci, 0);
    typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *dd_t)(WORD, WORD, uint64_t *);
    typedef BOOL (WINAPI *lf_t)(const uint64_t *, uint64_t *);
    typedef BOOL (WINAPI *sft_t)(HANDLE, const uint64_t *, const uint64_t *, const uint64_t *);
    typedef BOOL (WINAPI *sfa_t)(const WCHAR *, DWORD);
    bool aborted = false;
    DWORD abort_err = 0;
    size_t cur = (size_t)-1;
    bool write_err = false;
    st->asked.assign(st->cab.files.size(), false);
    auto finish = [&](size_t idx) -> bool {
        const tt_cab_file &f = st->cab.files[idx];
        if (st->out == (HANDLE)-1) return true;
        uint64_t ft = 0, lt = 0;
        if (k32<dd_t>("DosDateTimeToFileTime")(f.date, f.time, &lt) && k32<lf_t>("LocalFileTimeToFileTime")(&lt, &ft))
            k32<sft_t>("SetFileTime")(st->out, nullptr, nullptr, &ft);
        if (tt_handle_close_error(st->out)) write_err = true;
        st->close_out();
        k32<sfa_t>("SetFileAttributesW")(wc(st->target), f.attribs & 0x27 ? f.attribs & 0x27 : 0x80);
        FILEPATHS_W fp = { wc(st->target), wc(st->cabw), write_err ? (UINT)ERR_FILE_CORRUPT : 0u, 0 };
        UINT r = call_file_cb(cb, ctx, SPFILENOTIFY_FILEEXTRACTED, (UINT_PTR)&fp, 0);
        if (r) { aborted = true; abort_err = r; return false; }
        return true;
    };
    auto start = [&](size_t idx) -> bool {
        const tt_cab_file &f = st->cab.files[idx];
        st->asked[idx] = true;
        st->nm = msi::u16(f.name.c_str());
        for (char16_t &c : st->nm) if (c == u'/') c = u'\\';
        FILE_IN_CABINET_INFO_W fi = {};
        fi.NameInCabinet = wc(st->nm); fi.FileSize = f.size; fi.DosDate = f.date; fi.DosTime = f.time; fi.DosAttribs = f.attribs;
        UINT r = call_file_cb(cb, ctx, SPFILENOTIFY_FILEINCABINET, (UINT_PTR)&fi, (UINT_PTR)wc(st->cabw));
        if (r == FILEOP_ABORT) { aborted = true; abort_err = fi.Win32Error ? fi.Win32Error : last_error(); return false; }
        if (r != FILEOP_DOIT) return true;
        WCHAR full_target[MAX_PATH_];
        memcpy(full_target, fi.FullTargetName, sizeof(full_target));
        full_target[MAX_PATH_ - 1] = 0;
        st->target = wz(full_target);
        write_err = false;
        /* HIDDEN | SYSTEM: CREATE_ALWAYS refuses a file that has one the call does not name (bug: a hidden member could be extracted only once).
         * finish sets the member's own */
        prepare_overwrite(st->target);
        HANDLE h_out = k32<cf_t>("CreateFileW")(wc(st->target), 0x40000000 /* GENERIC_WRITE */, 0, nullptr, 2 /* CREATE_ALWAYS */, 6, nullptr);
        if (h_out != (HANDLE)-1) {
            tt::NoSuspend ns;
            st->out_obj = tt_handle_get(h_out, TT_OBJ_FILE);
            st->out = h_out;
        }
        if (st->out == (HANDLE)-1) {
            FILEPATHS_W fp = { wc(st->target), wc(st->cabw), last_error(), 0 };
            UINT ev = call_file_cb(cb, ctx, SPFILENOTIFY_FILEEXTRACTED, (UINT_PTR)&fp, 0);
            if (ev) { aborted = true; abort_err = ev; return false; }
        }
        return true;
    };
    auto put = [&](const uint8_t *data, size_t n) {
        DWORD w = 0;
        if (st->out != (HANDLE)-1 && n && (!tt_file_write_host(st->out, data, (DWORD)n, &w) || w != n)) write_err = true;
    };
    /* Members may share or overlap their data (one folder offset for one file stored under several
     * names), and then their parts arrive interleaved. FDI hands the members over one after the
     * other: FILEINCABINET and FILEEXTRACTED of one member before the next one's. The member being
     * written is cur; the parts of the others wait in memory, in the order they started, up to
     * PENDING_MAX bytes in all; a member beyond that is decompressed again when its turn comes.
     * Bug: one output for the member in hand, restarted whenever the member changed: each such
     * file got only its last block. Bug: the waiting members were held in memory whole, before the
     * callback was asked whether it wants them (N names for one big file: N - 1 copies). */
    static constexpr size_t PENDING_MAX = 8u << 20;
    size_t pending_bytes = 0;
    st->delivered.assign(st->cab.files.size(), false);   /* written from a second pass: later parts are ignored */
    /* finish cur, then start the waiting members in order (those already complete are finished too) */
    auto drain = [&]() -> bool {
        while (cur == (size_t)-1 && !st->pending.empty()) {
            st->cur_pd = std::move(st->pending.front());
            st->pending.pop_front();
            pending_bytes -= st->cur_pd.data.size();
            cur = st->cur_pd.idx;
            if (!start(cur)) return false;
            if (st->cur_pd.reread) {
                /* only when the callback wants it: this member alone, decompressed again */
                if (st->out != (HANDLE)-1) {
                    std::vector<bool> want(st->cab.files.size());
                    want[cur] = true;
                    bool got_last = false;
                    if (!st->cab.extract([&](size_t i, const uint8_t *d, size_t n, bool last) {
                            if (i == cur) { put(d, n); got_last |= last; }
                            return true;
                        }, want) || !got_last) return false;
                }
                st->delivered[cur] = !st->cur_pd.last;
                size_t i = cur;
                cur = (size_t)-1;
                std::vector<uint8_t>().swap(st->cur_pd.data);
                if (!finish(i)) return false;
                continue;
            }
            put(st->cur_pd.data.data(), st->cur_pd.data.size());
            bool was_last = st->cur_pd.last;
            std::vector<uint8_t>().swap(st->cur_pd.data);
            if (was_last) { size_t i = cur; cur = (size_t)-1; if (!finish(i)) return false; }
        }
        return true;
    };
    bool ok = st->cab.extract([&](size_t idx, const uint8_t *data, size_t n, bool last) {
        if (st->delivered[idx]) return true;
        if (cur == (size_t)-1 && st->pending.empty()) { cur = idx; if (!start(idx)) return false; }
        if (idx != cur) {
            CabIterPending *pd = nullptr;
            for (auto &x : st->pending) if (x.idx == idx) pd = &x;
            if (!pd) {
                if (!tt::try_deque_push_ok(st->pending)) {
                    aborted = true; abort_err = ERR_NOT_ENOUGH_MEMORY;
                    return false;
                }
                st->pending.push_back(CabIterPending{ idx, {}, false, false });
                pd = &st->pending.back();
            }
            if (n && !pd->reread) {
                size_t need = 0;
                if (n > PENDING_MAX - pending_bytes ||
                    !tt::checked_add(pd->data.size(), n, &need) ||
                    !tt::try_vec_grow(pd->data, need)) {
                    pending_bytes -= pd->data.size();
                    std::vector<uint8_t>().swap(pd->data);
                    pd->reread = true;
                } else { pd->data.insert(pd->data.end(), data, data + n); pending_bytes += n; }
            }
            if (last) pd->last = true;
            return true;
        }
        put(data, n);
        if (last) { cur = (size_t)-1; if (!finish(idx)) return false; return drain(); }
        return true;
    });
    if (st->out != (HANDLE)-1) { st->close_out(); k32<sfa_t>("SetFileAttributesW")(wc(st->target), 0x80); }   /* a damaged cabinet: the part of the file that came out */
    if (st->fd >= 0) { tt::NoSuspend ns; int f = st->fd; st->fd = -1; if (f >= 0) close(f); }
    if (aborted) { set_error(abort_err ? abort_err : ERR_CANCELLED); return finish_ret(FALSE); }
    if (!ok) { set_error(ERR_INVALID_DATA); return finish_ret(FALSE); }
    set_error(0);
    return finish_ret(TRUE);
}
BOOL iterate_cabinet(const ustr &cabw, file_cb cb, void *ctx)
{
    return iterate_cabinet_in(wc(cabw), true, cb, ctx);
}
WINAPI BOOL tt_SetupIterateCabinetW(const WCHAR *cab, DWORD reserved, file_cb cb, void *ctx)
{
    (void)reserved;
    return iterate_cabinet_in(cab, true, cb, ctx);
}
WINAPI BOOL tt_SetupIterateCabinetA(const char *cab, DWORD reserved, file_cb cb, void *ctx)
{
    (void)reserved;
    WtoA w = { cb, ctx };
    return iterate_cabinet_in(cab, false, cb ? wtoa_cb : nullptr, &w);
}

/* SetupDecompressOrCopyFile: FILE_COMPRESSION_NONE 0 (a copy), WINLZA 1 (LZ32: an SZDD file, any other file
 * is copied as it is), MSZIP 2 / NTCAB 3 (a cabinet: its first member, as Windows does, whatever the target's
 * name). No type: from the file's signature. */
struct FirstMember { const ustr *dst; bool done; };
WINAPI UINT first_member_cb(void *arg, UINT msg, UINT_PTR p1, UINT_PTR)
{
    FirstMember *x = (FirstMember *)arg;
    if (msg == SPFILENOTIFY_FILEINCABINET) {
        FILE_IN_CABINET_INFO_W *fi = (FILE_IN_CABINET_INFO_W *)p1;
        if (x->done || x->dst->size() >= MAX_PATH_) return FILEOP_SKIP;
        x->done = true;
        memcpy(fi->FullTargetName, x->dst->c_str(), (x->dst->size() + 1) * 2);
        return FILEOP_DOIT;
    }
    if (msg == SPFILENOTIFY_FILEEXTRACTED) return ((FILEPATHS_W *)p1)->Win32Error;
    return 0;
}
DWORD decompress_or_copy(const ustr &src, const ustr &dst, const UINT *type)
{
    UINT t;
    if (type) t = *type;
    else {
        t = 0;
        HANDLE h = k32<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>("CreateFileW")(wc(src), 0x80000000, 1, nullptr, 3, 0, nullptr);
        if (h != (HANDLE)-1) {
            BYTE b[8]; DWORD n = 0;
            if (tt_file_read_host(h, b, 8, &n) && n == 8) {
                static const BYTE lz[8] = { 'S', 'Z', 'D', 'D', 0x88, 0xF0, 0x27, 0x33 };
                if (!memcmp(b, lz, 8)) t = 1;
                else if (!memcmp(b, "KWAJ", 4) || !memcmp(b, "MSCF", 4)) t = 2;
            }
            k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(h);
        }
    }
    switch (t) {
    case 0:
        if (!exists(src)) return ERR_FILE_NOT_FOUND;
        prepare_overwrite(dst);
        return tt_copy_file_over(wc(src), wc(dst), FALSE) ? 0 : last_error();
    case 1: {
        struct { BYTE b[136]; } so = {}, dof = {};
        typedef int (WINAPI *of_t)(const WCHAR *, void *, WORD);
        int in = k32<of_t>("LZOpenFileW")(wc(src), &so, 0 /* OF_READ */);
        if (in < 0) return ERR_FILE_NOT_FOUND;
        prepare_overwrite(dst);
        int out = k32<of_t>("LZOpenFileW")(wc(dst), &dof, 0x1000 /* OF_CREATE */);
        if (out < 0) { k32<void (WINAPI *)(int)>("LZClose")(in); return ERR_FILE_NOT_FOUND; }
        LONG r = k32<LONG (WINAPI *)(int, int)>("LZCopy")(in, out);
        k32<void (WINAPI *)(int)>("LZClose")(in);
        k32<void (WINAPI *)(int)>("LZClose")(out);
        return r >= 0 ? 0 : ERR_INVALID_DATA;
    }
    case 2: case 3: {
        FirstMember x = { &dst, false };
        if (!iterate_cabinet(src, first_member_cb, &x)) return last_error();
        return x.done ? 0 : ERR_FILE_NOT_FOUND;
    }
    }
    return ERR_INVALID_PARAMETER;
}
WINAPI DWORD tt_SetupDecompressOrCopyFileW(const WCHAR *src, const WCHAR *dst, UINT *type)
{
    ustr s, d;
    if (!src || !dst || !probe_wstr_in(src, s) || !probe_wstr_in(dst, d) ||
        (type && !tt_mem_readable(type, sizeof(UINT))))
        return ERR_INVALID_PARAMETER;
    return decompress_or_copy(s, d, type);
}
WINAPI DWORD tt_SetupDecompressOrCopyFileA(const char *src, const char *dst, UINT *type)
{
    ustr s, d;
    if (!src || !dst || !probe_astr_in(src, s) || !probe_astr_in(dst, d) ||
        (type && !tt_mem_readable(type, sizeof(UINT))))
        return ERR_INVALID_PARAMETER;
    return decompress_or_copy(s, d, type);
}

/* ------------------------------------------------------------------ SetupCopyOEMInf */

static pthread_mutex_t g_driver_store_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_oem_orig_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<std::string, ustr> g_oem_orig_inf;
static WORD current_sys_arch();
[[nodiscard]] static LONG driver_store_add_locked(const ustr &path, WORD arch, bool publish_oem, ustr &dst_out);

static bool is_oem_inf_filename(const char *fn, int *num_out = nullptr)
{
    size_t len = strlen(fn);
    if (len < 7 || strncasecmp(fn, "oem", 3) != 0 || strcasecmp(fn + len - 4, ".inf") != 0)
        return false;
    if (num_out) {
        *num_out = -1;
        if (len > 7) {
            long val = 0;
            bool all_digits = true;
            for (size_t i = 3; i < len - 4; i++) {
                if (fn[i] < '0' || fn[i] > '9') { all_digits = false; break; }
                val = val * 10 + (fn[i] - '0');
                if (val > 1000000) { all_digits = false; break; }
            }
            if (all_digits) *num_out = (int)val;
        }
    }
    return true;
}

static bool find_inf_catalog_name(void *h, ustr &out)
{
    ustr arch_key = TT_64 ? u"CatalogFile.NTamd64" : u"CatalogFile.NTx86";
    ustr best_arch, best_nt, best_plain, best_any;
    each_line(inf_of(h).get(), u"Version", [&](INFCONTEXT *c) {
        ustr k = inf_field(c, 0);
        size_t dot = k.find(u'.');
        if (!ieq(k.substr(0, dot), u"CatalogFile")) return;
        ustr v = inf_field(c, 1);
        if (v.empty()) return;
        if (ieq(k, arch_key) && best_arch.empty()) best_arch = v;
        else if (ieq(k, u"CatalogFile.NT") && best_nt.empty()) best_nt = v;
        else if (ieq(k, u"CatalogFile") && best_plain.empty()) best_plain = v;
        else if (best_any.empty()) best_any = v;
    });
    if (!best_arch.empty()) out = best_arch;
    else if (!best_nt.empty()) out = best_nt;
    else if (!best_plain.empty()) out = best_plain;
    else out = best_any;
    return !out.empty();
}

/* %windir%\inf\oem<n>.inf: an identical file already there is reused, else the first free number;
 * the catalog the INF names goes to catroot under the same name (caller holds g_driver_store_mu) */
[[nodiscard]] static BOOL copy_oem_inf_locked(const ustr &src_in, DWORD media_type, DWORD style, ustr &dest, bool stage_driver_store)
{
    if (media_type > SPOST_URL) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (src_in.empty()) { set_error(ERR_FILE_NOT_FOUND); return FALSE; }
    ustr src = full_path(src_in);
    tt::TryBuf data, other;
    DWORD err = 0;
    if (!read_file(src, data, err)) {
        set_error(err == ERR_PATH_NOT_FOUND ? ERR_FILE_NOT_FOUND : err);
        return FALSE;
    }
    /* Validate CatalogFile presence if named in [Version] (Windows fails with ERROR_NO_CATALOG_FOR_OEM_INF). */
    ustr cat_src_path;
    bool is_inf = false;
    {
        void *h = open_inf(src, INF_STYLE_WIN4 | INF_STYLE_OLDNT, nullptr);
        if (h != (void *)-1) {
            is_inf = true;
            ustr cat_name;
            if (find_inf_catalog_name(h, cat_name)) {
                if (!stays_below(cat_name)) {
                    tt_SetupCloseInfFile(h);
                    set_error(0xE000022Fu /* ERROR_NO_CATALOG_FOR_OEM_INF */);
                    return FALSE;
                }
                cat_src_path = join(dir_of(src), cat_name);
                if (!exists(cat_src_path)) {
                    tt_SetupCloseInfFile(h);
                    set_error(0xE000022Fu /* ERROR_NO_CATALOG_FOR_OEM_INF */);
                    return FALSE;
                }
            }
            tt_SetupCloseInfFile(h);
        }
    }
    ustr infdir = windows_dir() + u"\\inf";
    make_dirs(infdir);
    /* the same file in the inf directory under its own name or as an oem file: that one */
    if (ieq(dir_of(src), infdir)) { dest = src; set_error(0); return TRUE; }
    std::set<int> used_nums;
    ustr existing_match;
    if (char *uinfdir = tt_win_to_unix(u8(infdir).c_str())) {
        if (DIR *d = opendir(uinfdir)) {
            struct dirent *de;
            while ((de = readdir(d))) {
                int num = -1;
                if (!is_oem_inf_filename(de->d_name, &num)) continue;
                if (num >= 0 && !used_nums.count(num)) {
                    if (!tt::try_alloc_probe(sizeof(int) + 64u)) {
                        closedir(d);
                        free(uinfdir);
                        set_error(ERR_NOT_ENOUGH_MEMORY);
                        return FALSE;
                    }
                    used_nums.insert(num);
                }
                if (existing_match.empty()) {
                    ustr cand = infdir + u"\\" + tt_utf8_to_u16(de->d_name);
                    if (read_file(cand, other, err) && trybuf_eq(other, data))
                        existing_match = cand;
                }
            }
            closedir(d);
        }
        free(uinfdir);
    }
    if (!existing_match.empty()) {
        dest = existing_match;
        if (style & SP_COPY_NOOVERWRITE) { set_error(ERR_FILE_EXISTS); return FALSE; }
        if (style & SP_COPY_DELETESOURCE) guarded_delete(src);
        set_error(0);
        return TRUE;
    }
    if (style & SP_COPY_REPLACEONLY) { set_error(ERR_FILE_NOT_FOUND); return FALSE; }
    int free_n = 0;
    while (used_nums.count(free_n)) free_n++;
    dest = infdir + u"\\oem" + msi::itos(free_n) + u".inf";
    if (!tt_copy_file_over(wc(src), wc(dest), TRUE)) return FALSE;
    {
        std::string oem_k = u8(fold(base_of(dest)));
        ustr oem_v = base_of(src);
        tt::SysvScopedLock lk(g_oem_orig_mu);
        auto oit = g_oem_orig_inf.find(oem_k);
        if (oit != g_oem_orig_inf.end()) oit->second = std::move(oem_v);
        else if (tt::try_hash_insert_probe(g_oem_orig_inf)) g_oem_orig_inf.emplace(std::move(oem_k), std::move(oem_v));
    }
    /* the catalog */
    DWORD e = 0;
    ustr cat;
    if (!cat_src_path.empty()) {
        ustr cr = system_dir() + u"\\catroot\\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}";
        ustr dn = base_of(dest);
        cat = cr + u"\\" + dn.substr(0, dn.size() - 4) + u".cat";
        if (!make_dirs(cr) || (prepare_overwrite(cat), !tt_copy_file_over(wc(cat_src_path), wc(cat), FALSE)))
            e = last_error() ? last_error() : ERR_ACCESS_DENIED;
    }
    if (!e && stage_driver_store) {
        ustr staged_dummy;
        LONG hr = driver_store_add_locked(src, current_sys_arch(), false, staged_dummy);
        if (is_inf) e = (DWORD)hr & 0xFFFFu;
    }
    if (e) {   /* no driver without its catalog or files */
        for (const ustr &f : { cat, dest }) {   /* (copies of read-only files are read-only) */
            if (f.empty()) continue;
            k32<BOOL (WINAPI *)(const WCHAR *, DWORD)>("SetFileAttributesW")(wc(f), 0x80 /* FILE_ATTRIBUTE_NORMAL */);
            guarded_delete(f);
        }
        tt::SysvScopedLock lk(g_oem_orig_mu);
        g_oem_orig_inf.erase(u8(fold(base_of(dest))));
        set_error(e);
        return FALSE;
    }
    if (style & SP_COPY_DELETESOURCE) guarded_delete(src);
    set_error(0);
    return TRUE;
}
BOOL copy_oem_inf(const ustr &src_in, DWORD media_type, DWORD style, ustr &dest, bool stage_driver_store = true)
{
    tt::SysvScopedLock lk(g_driver_store_mu);
    return copy_oem_inf_locked(src_in, media_type, style, dest, stage_driver_store);
}
WINAPI BOOL tt_SetupCopyOEMInfW(const WCHAR *src, const WCHAR *loc, DWORD media_type, DWORD style, WCHAR *dest, DWORD size, DWORD *req, WCHAR **comp)
{
    ustr s, l;
    if (!src || !probe_wstr_in(src, s) || !probe_opt_wstr(loc, l) ||
        (req && !tt_mem_writable(req, sizeof(DWORD))) ||
        (comp && !tt_mem_writable(comp, sizeof(WCHAR *)))) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if ((!dest && size) || (dest && size && !tt_mem_writable(dest, std::min<size_t>(size, 65536) * sizeof(WCHAR)))) {
        set_error(ERR_INVALID_USER_BUFFER);
        return FALSE;
    }
    ustr d;
    BOOL ok = copy_oem_inf(s, media_type, style, d);
    if (!ok && last_error() != ERR_FILE_EXISTS) return FALSE;
    DWORD e = last_error();
    if (req) *req = (DWORD)d.size() + 1;
    if (dest) {
        if (size <= d.size()) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
        memcpy(dest, d.c_str(), (d.size() + 1) * 2);
        if (comp) *comp = dest + d.find_last_of(u'\\') + 1;
    }
    set_error(e);
    return ok;
}
WINAPI BOOL tt_SetupCopyOEMInfA(const char *src, const char *loc, DWORD media_type, DWORD style, char *dest, DWORD size, DWORD *req, char **comp)
{
    ustr s, l;
    if (!src || !probe_astr_in(src, s) || !probe_opt_astr(loc, l) ||
        (req && !tt_mem_writable(req, sizeof(DWORD))) ||
        (comp && !tt_mem_writable(comp, sizeof(char *)))) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if ((!dest && size) || (dest && size && !tt_mem_writable(dest, std::min<size_t>(size, 65536)))) {
        set_error(ERR_INVALID_USER_BUFFER);
        return FALSE;
    }
    ustr d;
    BOOL ok = copy_oem_inf(s, media_type, style, d);
    if (!ok && last_error() != ERR_FILE_EXISTS) return FALSE;
    DWORD e = last_error();
    std::string a = u16_to_ansi(d);
    if (req) *req = (DWORD)a.size() + 1;
    if (dest) {
        if (size <= a.size()) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
        memcpy(dest, a.c_str(), a.size() + 1);
        if (comp) *comp = dest + a.find_last_of('\\') + 1;
    }
    set_error(e);
    return ok;
}

/* ------------------------------------------------------------------ OS components (exception packages) */

/* SetupRegisterOsComponent(component data, exception data): the component's GUID, name, version and
 * its exception INF and catalog, kept under HKLM\SYSTEM\CurrentControlSet\Control\Setup\Exception
 * Components\{guid} as Windows XP setupapi does; SetupQueryRegisteredOsComponent reads it back. */
struct GUID_ { DWORD d1; WORD d2, d3; BYTE d4[8]; };
struct SETUP_OS_COMPONENT_DATA { DWORD SizeOfStruct; GUID_ ComponentGuid; WCHAR FriendlyName[64]; WORD VersionMajor, VersionMinor; };
struct SETUP_OS_EXCEPTION_DATA { DWORD SizeOfStruct; WCHAR ExceptionInfName[MAX_PATH_]; WCHAR CatalogFileName[MAX_PATH_]; };
const char16_t *const OSC_KEY = u"SYSTEM\\CurrentControlSet\\Control\\Setup\\Exception Components";
ustr guid_str(const GUID_ &g)
{
    return tt_guid_format_w(g, true, true);
}
typedef LONG (WINAPI *rcreate_t)(HKEY, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY *, DWORD *);
typedef LONG (WINAPI *ropen_t)(HKEY, const WCHAR *, DWORD, DWORD, HKEY *);
typedef LONG (WINAPI *rset_t)(HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *rquery_t)(HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *rclose_t)(HKEY);
const HKEY HKLM_ = (HKEY)(LONG_PTR)(LONG)0x80000002;
/* a fixed WCHAR[n] of the caller's that need not be terminated: at most n - 1 characters are kept */
void set_sz(HKEY k, const char16_t *name, const WCHAR *s, size_t n)
{
    size_t l = 0;
    while (l < n - 1 && s[l]) l++;
    ustr v((const char16_t *)s, l);
    adv<rset_t>("RegSetValueExW")(k, W(name), 0, 1, (const BYTE *)v.c_str(), (DWORD)(l + 1) * 2);
}
/* the reverse: always terminated, empty when the stored value does not fit */
void get_sz(HKEY k, const char16_t *name, WCHAR *s, size_t n)
{
    DWORD sz = (DWORD)(n * 2);
    s[0] = 0;
    if (adv<rquery_t>("RegQueryValueExW")(k, W(name), nullptr, nullptr, (BYTE *)s, &sz)) { s[0] = 0; return; }
    s[sz / 2 < n ? sz / 2 : n - 1] = 0;
}
WINAPI BOOL tt_SetupRegisterOsComponent(const SETUP_OS_COMPONENT_DATA *comp, const SETUP_OS_EXCEPTION_DATA *exc)
{
    if (!comp || !exc || !tt_mem_readable(comp, sizeof *comp) || !tt_mem_readable(exc, sizeof *exc)) {
        set_error(ERR_INVALID_PARAMETER); return FALSE;
    }
    SETUP_OS_COMPONENT_DATA c_snap;
    SETUP_OS_EXCEPTION_DATA e_snap;
    memcpy(&c_snap, comp, sizeof c_snap);
    memcpy(&e_snap, exc, sizeof e_snap);
    if (c_snap.SizeOfStruct != sizeof c_snap || e_snap.SizeOfStruct != sizeof e_snap) {
        set_error(ERR_INVALID_PARAMETER); return FALSE;
    }
    HKEY k;
    ustr path = ustr(OSC_KEY) + u"\\" + guid_str(c_snap.ComponentGuid);
    if (LONG e = adv<rcreate_t>("RegCreateKeyExW")(HKLM_, wc(path), 0, nullptr, 0, 0xF003F, nullptr, &k, nullptr)) { set_error((DWORD)e); return FALSE; }
    DWORD ver = (DWORD)c_snap.VersionMajor << 16 | c_snap.VersionMinor;
    set_sz(k, u"FriendlyName", c_snap.FriendlyName, 64);
    adv<rset_t>("RegSetValueExW")(k, W(u"Version"), 0, 4, (const BYTE *)&ver, 4);
    set_sz(k, u"ExceptionInfName", e_snap.ExceptionInfName, MAX_PATH_);
    set_sz(k, u"CatalogFileName", e_snap.CatalogFileName, MAX_PATH_);
    adv<rclose_t>("RegCloseKey")(k);
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupQueryRegisteredOsComponent(const GUID_ *guid, SETUP_OS_COMPONENT_DATA *comp, SETUP_OS_EXCEPTION_DATA *exc)
{
    if (!guid || !comp || !exc || !tt_mem_readable(guid, sizeof *guid) ||
        !tt_mem_writable(comp, sizeof *comp) || !tt_mem_writable(exc, sizeof *exc)) {
        set_error(ERR_INVALID_PARAMETER); return FALSE;
    }
    GUID_ g_snap;
    DWORD csz = 0, esz = 0;
    memcpy(&g_snap, guid, sizeof g_snap);
    memcpy(&csz, &comp->SizeOfStruct, sizeof csz);
    memcpy(&esz, &exc->SizeOfStruct, sizeof esz);
    if (csz != sizeof *comp || esz != sizeof *exc) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    HKEY k;
    ustr path = ustr(OSC_KEY) + u"\\" + guid_str(g_snap);
    if (adv<ropen_t>("RegOpenKeyExW")(HKLM_, wc(path), 0, 0x20019, &k)) { set_error(ERR_NOT_FOUND); return FALSE; }
    DWORD ver = 0, sz = 4;
    adv<rquery_t>("RegQueryValueExW")(k, W(u"Version"), nullptr, nullptr, (BYTE *)&ver, &sz);
    comp->ComponentGuid = g_snap;
    comp->VersionMajor = (WORD)(ver >> 16); comp->VersionMinor = (WORD)ver;
    get_sz(k, u"FriendlyName", comp->FriendlyName, 64);
    get_sz(k, u"ExceptionInfName", exc->ExceptionInfName, MAX_PATH_);
    get_sz(k, u"CatalogFileName", exc->CatalogFileName, MAX_PATH_);
    adv<rclose_t>("RegCloseKey")(k);
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupUnRegisterOsComponent(const GUID_ *guid)
{
    if (!guid || !tt_mem_readable(guid, sizeof *guid)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    GUID_ g_snap;
    memcpy(&g_snap, guid, sizeof g_snap);
    ustr path = ustr(OSC_KEY) + u"\\" + guid_str(g_snap);
    LONG e = adv<LONG (WINAPI *)(HKEY, const WCHAR *)>("RegDeleteKeyW")(HKLM_, wc(path));
    if (e) { set_error(e == 2 ? ERR_NOT_FOUND : (DWORD)e); return FALSE; }
    set_error(0);
    return TRUE;
}

/* ------------------------------------------------------------------ SetupDiGetActualSectionToInstall */

#ifdef __x86_64__
#pragma pack(push, 8)
#else
#pragma pack(push, 1)
#endif
struct SP_ALTPLATFORM_INFO_V1_ { DWORD cbSize, Platform, MajorVersion, MinorVersion; WORD ProcessorArchitecture, Reserved; };
struct SP_ALTPLATFORM_INFO_V2_ { DWORD cbSize, Platform, MajorVersion, MinorVersion; WORD ProcessorArchitecture, Flags; DWORD FirstValidatedMajorVersion, FirstValidatedMinorVersion; };
#pragma pack(pop)
static_assert(sizeof(SP_ALTPLATFORM_INFO_V1_) == 20, "SP_ALTPLATFORM_INFO_V1 size");
static_assert(sizeof(SP_ALTPLATFORM_INFO_V2_) == 28, "SP_ALTPLATFORM_INFO_V2 size");

bool inf_has_section(const Inf *head, const ustr &name)
{
    for (const Inf *f : inf_chain(head)) if (f->find(name) >= 0) return true;
    return false;
}
/* Windows INF platform decoration precedence: .NT<arch>.<maj>.<min> -> .NT<arch> -> .NT.<maj>.<min> -> .NT -> undecorated */
bool resolve_actual_section(void *h, const ustr &base, const void *alt, ustr &actual, size_t &ext_pos, bool &has_ext)
{
    auto fsp = inf_of(h);
    Inf *f = fsp.get();
    if (!f) { set_error(ERR_INVALID_HANDLE); return false; }
    DWORD plat = 2 /* VER_PLATFORM_WIN32_NT */, maj = 10, min = 0;
    WORD arch = TT_64 ? 9 /* PROCESSOR_ARCHITECTURE_AMD64 */ : 0 /* PROCESSOR_ARCHITECTURE_INTEL */;
    if (alt) {
        if (!tt_mem_readable(alt, sizeof(SP_ALTPLATFORM_INFO_V1_))) {
            set_error(ERR_INVALID_USER_BUFFER);
            return false;
        }
        DWORD cb = 0; memcpy(&cb, alt, 4);
        if (cb != sizeof(SP_ALTPLATFORM_INFO_V1_) && cb != sizeof(SP_ALTPLATFORM_INFO_V2_)) {
            set_error(ERR_INVALID_USER_BUFFER);
            return false;
        }
        SP_ALTPLATFORM_INFO_V1_ v1; memcpy(&v1, alt, sizeof v1);
        if (v1.Platform != 1 /* VER_PLATFORM_WIN32_WINDOWS */ && v1.Platform != 2 /* VER_PLATFORM_WIN32_NT */) {
            set_error(ERR_INVALID_PARAMETER);
            return false;
        }
        plat = v1.Platform; maj = v1.MajorVersion; min = v1.MinorVersion; arch = v1.ProcessorArchitecture;
    }
    std::vector<ustr> suffixes;
    if (plat == 2 /* NT */) {
        ustr asuf;
        if (arch == 9) asuf = u".NTamd64";
        else if (arch == 0) asuf = u".NTx86";
        else if (arch == 6) asuf = u".NTia64";
        else if (arch == 12) asuf = u".NTarm64";
        ustr ver = u"." + msi::itos((long long)maj) + u"." + msi::itos((long long)min);
        if (!asuf.empty()) { suffixes.push_back(asuf + ver); suffixes.push_back(asuf); }
        suffixes.push_back(u".NT" + ver);
        suffixes.push_back(u".NT");
    } else {
        suffixes.push_back(u".Win");
    }
    for (const ustr &suf : suffixes) {
        ustr cand = base + suf;
        if (inf_has_section(f, cand)) { actual = cand; ext_pos = base.size(); has_ext = true; return true; }
    }
    actual = base;
    ext_pos = 0;
    has_ext = false;
    return true;
}
WINAPI BOOL tt_SetupDiGetActualSectionToInstallExW(void *h, const WCHAR *section, void *alt, WCHAR *out, DWORD size, DWORD *req, WCHAR **ext, void *reserved)
{
    ustr s;
    if (reserved || !section || !probe_wstr_in(section, s) ||
        (req && !tt_mem_writable(req, sizeof(DWORD))) ||
        (ext && !tt_mem_writable(ext, sizeof(WCHAR *)))) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    /* Win11 ignores size when out == NULL (devinst.c:3648 size query with NULL, 5, &req) */
    if (out && size && !tt_mem_writable(out, std::min<size_t>(size, 65536) * sizeof(WCHAR))) {
        set_error(ERR_INVALID_USER_BUFFER);
        return FALSE;
    }
    ustr actual; size_t ext_pos = 0; bool has_ext = false;
    if (!resolve_actual_section(h, s, alt, actual, ext_pos, has_ext)) return FALSE;
    if (!out_w(actual, out, size, req)) return FALSE;
    if (ext) *ext = (out && has_ext) ? out + ext_pos : nullptr;
    set_error(0);
    return TRUE;
}
WINAPI __attribute__((noinline)) BOOL tt_SetupDiGetActualSectionToInstallExA(void *h, const char *section, void *alt, char *out, DWORD size, DWORD *req, char **ext, void *reserved)
{
    ustr s;
    if (reserved || !section || !probe_astr_in(section, s) ||
        (req && !tt_mem_writable(req, sizeof(DWORD))) ||
        (ext && !tt_mem_writable(ext, sizeof(char *)))) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    /* Win11 ignores size when out == NULL (devinst.c:3648 size query with NULL, 5, &req) */
    if (out && size && !tt_mem_writable(out, std::min<size_t>(size, 65536))) {
        set_error(ERR_INVALID_USER_BUFFER);
        return FALSE;
    }
    ustr actual; size_t ext_pos = 0; bool has_ext = false;
    if (!resolve_actual_section(h, s, alt, actual, ext_pos, has_ext)) return FALSE;
    if (!out_a(actual, out, size, req)) return FALSE;
    if (ext) {
        if (out && has_ext) {
            std::string prefix = u16_to_ansi(actual.substr(0, ext_pos));
            *ext = out + prefix.size();
        } else *ext = nullptr;
    }
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupDiGetActualSectionToInstallW(void *h, const WCHAR *section, WCHAR *out, DWORD size, DWORD *req, WCHAR **ext)
{ return tt_SetupDiGetActualSectionToInstallExW(h, section, nullptr, out, size, req, ext, nullptr); }
WINAPI BOOL tt_SetupDiGetActualSectionToInstallA(void *h, const char *section, char *out, DWORD size, DWORD *req, char **ext)
{ return tt_SetupDiGetActualSectionToInstallExA(h, section, nullptr, out, size, req, ext, nullptr); }

/* ------------------------------------------------------------------ safe probe & I/O helpers */

bool probe_wstr_in(const WCHAR *s, ustr &out, size_t max_chars)
{
    return tt_read_guest_wstr(s, out, max_chars ? max_chars : SIZE_MAX);
}

bool probe_astr_in(const char *s, ustr &out, size_t max_chars)
{
    out.clear();
    std::string tmp;
    if (!tt_read_guest_astr(s, tmp, max_chars ? max_chars : SIZE_MAX)) return false;
    if (!tmp.empty() && !tt_acp_to_u16(tmp.data(), tmp.size(), out)) return false;
    return true;
}

bool probe_wbuf_out(WCHAR *buf, DWORD size, DWORD *req)
{
    if (req && !tt_mem_writable(req, sizeof(DWORD))) { set_error(ERR_INVALID_USER_BUFFER); return false; }
    if (!buf && size > 0) { set_error(ERR_INVALID_USER_BUFFER); return false; }
    if (buf && size > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)size, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes)) {
            set_error(ERR_INVALID_USER_BUFFER);
            return false;
        }
    }
    return true;
}

bool probe_abuf_out(char *buf, DWORD size, DWORD *req)
{
    if (req && !tt_mem_writable(req, sizeof(DWORD))) { set_error(ERR_INVALID_USER_BUFFER); return false; }
    if (!buf && size > 0) { set_error(ERR_INVALID_USER_BUFFER); return false; }
    if (buf && size > 0 && !tt_mem_writable(buf, size)) { set_error(ERR_INVALID_USER_BUFFER); return false; }
    return true;
}

ssize_t safe_read_fd(int fd, void *buf, size_t n)
{
    ssize_t r;
    do { r = read(fd, buf, n); } while (r < 0 && errno == EINTR);
    return r;
}

bool safe_write_all_fd(int fd, const void *buf, size_t n)
{
    return tt_write_all_fd(fd, buf, n);
}

/* ------------------------------------------------------------------ Disk Space Lists (HDSKSPC) */

enum : UINT { SPDSL_IGNORE_DISK = 0x00000001, SPDSL_DISALLOW_NEGATIVE_ADJUST = 0x00000002 };

struct DriveSpace {
    std::map<ustr, int64_t> copies;   /* folded full target path -> delta bytes */
    std::map<ustr, int64_t> deletes;  /* folded full target path -> delta bytes */
    int64_t adjust = 0;
    bool empty() const { return copies.empty() && deletes.empty() && adjust == 0; }
};

struct DiskSpaceList {
    uint32_t magic = 0x53445053; /* "SPDS" */
    UINT flags = 0;
    std::map<ustr, DriveSpace> drives; /* canonical uppercase drive root ("C:" or "\\server\share") */
};

pthread_mutex_t dsl_lock = PTHREAD_MUTEX_INITIALIZER;
std::set<DiskSpaceList *> dsl_set;

DiskSpaceList *dsl_of_locked(void *h)
{
    return dsl_set.count((DiskSpaceList *)h) ? (DiskSpaceList *)h : nullptr;
}

/* Extract canonical uppercase drive root ("C:" or "\\server\share") from a path or drive spec */
ustr canonical_drive_root(const ustr &path_in)
{
    if (path_in.size() >= 2 && path_in[1] == u':' &&
        ((path_in[0] >= u'a' && path_in[0] <= u'z') || (path_in[0] >= u'A' && path_in[0] <= u'Z'))) {
        ustr d;
        char16_t ch = path_in[0];
        if (ch >= u'a' && ch <= u'z') ch = (char16_t)(ch - u'a' + u'A');
        d.push_back(ch);
        d.push_back(u':');
        return d;
    }
    if (path_in.size() >= 5 && path_in[0] == u'\\' && path_in[1] == u'\\') {
        size_t s1 = path_in.find(u'\\', 2);
        if (s1 != ustr::npos && s1 > 2) {
            size_t s2 = path_in.find(u'\\', s1 + 1);
            ustr unc = (s2 == ustr::npos) ? path_in : path_in.substr(0, s2);
            for (char16_t &c : unc) if (c >= u'a' && c <= u'z') c = (char16_t)(c - u'a' + u'A');
            return unc;
        }
    }
    return ustr();
}

int64_t existing_file_size(const ustr &win_path)
{
    char *u = tt_win_to_unix(u8(win_path).c_str());
    if (!u) return -1;
    struct stat st;
    int r = lstat(u, &st);
    free(u);
    if (r != 0 || !S_ISREG(st.st_mode)) return -1;
    return (int64_t)st.st_size;
}

WINAPI void *tt_SetupCreateDiskSpaceListW(void *reserved1, DWORD reserved2, UINT flags)
{
    if (reserved1 || reserved2 || (flags & ~(SPDSL_IGNORE_DISK | SPDSL_DISALLOW_NEGATIVE_ADJUST))) {
        set_error(ERR_INVALID_PARAMETER);
        return nullptr;
    }
    DiskSpaceList *dsl = new (std::nothrow) DiskSpaceList;
    if (!dsl) { set_error(ERR_NOT_ENOUGH_MEMORY); return nullptr; }
    dsl->flags = flags;
    {
        tt::SysvScopedLock l(dsl_lock);
        if (!tt::try_alloc_probe(sizeof(DiskSpaceList *) + 64u)) {
            l.unlock();
            delete dsl;
            set_error(ERR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        dsl_set.insert(dsl);
    }
    set_error(0);
    return dsl;
}

WINAPI void *tt_SetupCreateDiskSpaceListA(void *reserved1, DWORD reserved2, UINT flags)
{
    return tt_SetupCreateDiskSpaceListW(reserved1, reserved2, flags);
}

WINAPI BOOL tt_SetupDestroyDiskSpaceList(void *h)
{
    DiskSpaceList *dsl = nullptr;
    {
        tt::SysvScopedLock l(dsl_lock);
        if (!dsl_set.erase((DiskSpaceList *)h)) { set_error(ERR_INVALID_HANDLE); return FALSE; }
        dsl = (DiskSpaceList *)h;
    }
    tt::kill_magic(dsl->magic);
    delete dsl;
    set_error(0);
    return TRUE;
}

WINAPI void *tt_SetupDuplicateDiskSpaceListW(void *h, void *reserved1, DWORD reserved2, UINT flags)
{
    if (reserved1 || reserved2 || flags) { set_error(ERR_INVALID_PARAMETER); return nullptr; }
    DiskSpaceList *copy = new (std::nothrow) DiskSpaceList;
    if (!copy) { set_error(ERR_NOT_ENOUGH_MEMORY); return nullptr; }
    tt::SysvScopedLock l(dsl_lock);
    DiskSpaceList *orig = dsl_of_locked(h);
    if (!orig) { delete copy; set_error(ERR_INVALID_HANDLE); return nullptr; }
    copy->flags = orig->flags;
    auto copy_map_i64 = [](const std::map<ustr, int64_t> &src, std::map<ustr, int64_t> &dst) -> bool {
        for (const auto &kv : src) {
            ustr k;
            if (!tt::try_str_reserve(k, kv.first.size())) return false;
            k = kv.first;
            if (!tt::try_alloc_probe(sizeof(std::map<ustr, int64_t>::value_type) + 64u)) return false;
            dst.emplace(std::move(k), kv.second);
        }
        return true;
    };
    bool ok = true;
    for (const auto &dkv : orig->drives) {
        ustr dk;
        DriveSpace ds;
        ds.adjust = dkv.second.adjust;
        if (!tt::try_str_reserve(dk, dkv.first.size()) ||
            !copy_map_i64(dkv.second.copies, ds.copies) ||
            !copy_map_i64(dkv.second.deletes, ds.deletes)) { ok = false; break; }
        dk = dkv.first;
        if (!tt::try_alloc_probe(sizeof(decltype(copy->drives)::value_type) + 64u)) { ok = false; break; }
        copy->drives.emplace(std::move(dk), std::move(ds));
    }
    if (!ok || !tt::try_alloc_probe(sizeof(DiskSpaceList *) + 64u)) {
        l.unlock();
        delete copy;
        set_error(ERR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    dsl_set.insert(copy);
    set_error(0);
    return copy;
}

WINAPI void *tt_SetupDuplicateDiskSpaceListA(void *h, void *reserved1, DWORD reserved2, UINT flags)
{
    return tt_SetupDuplicateDiskSpaceListW(h, reserved1, reserved2, flags);
}

static int64_t dsl_round_cluster(int64_t sz)
{
    if (sz <= 0) return 0;
    if (sz > INT64_MAX - 4095) return sz;
    return (sz + 4095) & ~4095LL;
}

BOOL dsl_add_file(void *h, const ustr &target_in, int64_t file_size, UINT op, void *reserved1, UINT reserved2)
{
    if (reserved1 || reserved2) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (target_in.empty()) { set_error(123 /* ERROR_INVALID_NAME */); return FALSE; }
    if (op != FILEOP_COPY && op != FILEOP_DELETE) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (op == FILEOP_COPY && file_size < 0) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (target_in.back() == u'/' || target_in.back() == u'\\') { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (target_in.size() >= 2 &&
        ((target_in[0] == u'\\' && target_in[1] == u'\\') || (target_in[0] == u'/' && target_in[1] == u'/'))) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }

    ustr fp = full_path(target_in);
    ustr drv = canonical_drive_root(fp);
    if (drv.empty()) { set_error(ERR_INVALID_DRIVE); return FALSE; }
    ustr key = fold(fp);

    /* Query existing file size outside dsl_lock */
    int64_t on_disk = -1;
    UINT flags = 0;
    {
        tt::SysvScopedLock l(dsl_lock);
        DiskSpaceList *dsl = dsl_of_locked(h);
        if (!dsl) { set_error(ERR_INVALID_HANDLE); return FALSE; }
        flags = dsl->flags;
    }
    if (!(flags & SPDSL_IGNORE_DISK)) on_disk = existing_file_size(fp);

    tt::SysvScopedLock l(dsl_lock);
    DiskSpaceList *dsl = dsl_of_locked(h);
    if (!dsl) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    auto dit = dsl->drives.find(drv);
    if (dit == dsl->drives.end()) {
        if (!tt::try_alloc_probe(sizeof(decltype(dsl->drives)::value_type) + 64u)) {
            set_error(ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        dit = dsl->drives.emplace(std::move(drv), DriveSpace{}).first;
    }
    DriveSpace &ds = dit->second;
    if (op == FILEOP_COPY) {
        int64_t new_sz = dsl_round_cluster(file_size);
        int64_t delta = new_sz;
        if (on_disk >= 0) {
            int64_t old_sz = dsl_round_cluster(on_disk);
            if (__builtin_sub_overflow(new_sz, old_sz, &delta)) {
                set_error(ERR_INVALID_DATA);
                return FALSE;
            }
        }
        auto cit = ds.copies.find(key);
        if (cit != ds.copies.end()) {
            ds.deletes.erase(key);
            cit->second = delta;
        } else {
            if (!tt::try_alloc_probe(sizeof(decltype(ds.copies)::value_type) + 64u)) {
                set_error(ERR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            ds.deletes.erase(key);
            ds.copies.emplace(std::move(key), delta);
        }
    } else {
        if (!ds.copies.count(key)) {
            int64_t delta = (on_disk > 0) ? -dsl_round_cluster(on_disk) : 0;
            auto xit = ds.deletes.find(key);
            if (xit != ds.deletes.end()) {
                xit->second = delta;
            } else {
                if (!tt::try_alloc_probe(sizeof(decltype(ds.deletes)::value_type) + 64u)) {
                    set_error(ERR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                ds.deletes.emplace(std::move(key), delta);
            }
        }
    }
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupAddToDiskSpaceListW(void *h, const WCHAR *target, int64_t size, UINT op, void *r1, UINT r2)
{
    { tt::SysvScopedLock l(dsl_lock); if (!dsl_of_locked(h)) { set_error(ERR_INVALID_HANDLE); return FALSE; } }
    ustr t;
    if (!probe_wstr_in(target, t)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return dsl_add_file(h, t, size, op, r1, r2);
}

WINAPI BOOL tt_SetupAddToDiskSpaceListA(void *h, const char *target, int64_t size, UINT op, void *r1, UINT r2)
{
    ustr t;
    if (!probe_astr_in(target, t)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return dsl_add_file(h, t, size, op, r1, r2);
}

BOOL dsl_remove_file(void *h, const ustr &target_in, UINT op, void *reserved1, UINT reserved2)
{
    if (reserved1 || reserved2 || target_in.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (op != FILEOP_COPY && op != FILEOP_DELETE) { set_error(ERR_INVALID_PARAMETER); return FALSE; }

    ustr fp = full_path(target_in);
    ustr drv = canonical_drive_root(fp);
    if (drv.empty()) { set_error(ERR_INVALID_DRIVE); return FALSE; }
    ustr key = fold(fp);

    tt::SysvScopedLock l(dsl_lock);
    DiskSpaceList *dsl = dsl_of_locked(h);
    if (!dsl) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    auto dit = dsl->drives.find(drv);
    if (dit != dsl->drives.end()) {
        if (op == FILEOP_COPY) dit->second.copies.erase(key);
        else dit->second.deletes.erase(key);
        if (dit->second.empty()) dsl->drives.erase(dit);
    }
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupRemoveFromDiskSpaceListW(void *h, const WCHAR *target, UINT op, void *r1, UINT r2)
{
    ustr t;
    if (!probe_wstr_in(target, t) || t.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return dsl_remove_file(h, t, op, r1, r2);
}

WINAPI BOOL tt_SetupRemoveFromDiskSpaceListA(void *h, const char *target, UINT op, void *r1, UINT r2)
{
    ustr t;
    if (!probe_astr_in(target, t) || t.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return dsl_remove_file(h, t, op, r1, r2);
}

int64_t inf_source_file_size(Inf *h, const ustr &src_file)
{
    INFCONTEXT c;
    if (h && find_decorated(h, u"SourceDisksFiles", src_file, &c)) {
        INT sz = 0;
        if (tt_SetupGetIntField(&c, 3, &sz) && sz > 0) return (int64_t)sz;
    }
    if (h && !h->path.empty()) {
        int64_t s = existing_file_size(join(dir_of(h->path), src_file));
        if (s >= 0) return s;
    }
    return 0;
}

BOOL dsl_section_op(void *dsl_h, void *hinf, void *hlist, const ustr &section, UINT op, bool add, void *r1, UINT r2)
{
    if (r1 || r2 || section.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (op != FILEOP_COPY && op != FILEOP_DELETE) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    {
        tt::SysvScopedLock l(dsl_lock);
        if (!dsl_of_locked(dsl_h)) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    }
    auto hsp = inf_of(hinf);
    Inf *h = hsp.get();
    if (!h) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    auto list_sp = hlist ? inf_of(hlist) : hsp;
    Inf *list_inf = list_sp.get();
    if (hlist && !list_inf) { set_error(ERR_INVALID_HANDLE); return FALSE; }

    if (!inf_has_section(list_inf, section)) { set_error(E_SECTION_NOT_FOUND); return FALSE; }
    INFCONTEXT c;
    if (!find_first(list_inf, section, nullptr, &c)) { set_error(0); return TRUE; } /* existing empty section */
    ustr dir = dest_dir(list_inf, section);
    do {
        WCHAR dst[MAX_PATH_], src[MAX_PATH_];
        if (!tt_SetupGetStringFieldW(&c, 1, dst, MAX_PATH_, nullptr) || !*dst) continue;
        ustr target = join(dir, wz(dst));
        if (add) {
            int64_t sz = 0;
            if (op == FILEOP_COPY) {
                if (!tt_SetupGetStringFieldW(&c, 2, src, MAX_PATH_, nullptr) || !*src) memcpy(src, dst, sizeof dst);
                sz = inf_source_file_size(h, wz(src));
            }
            if (!dsl_add_file(dsl_h, target, sz, op, nullptr, 0)) return FALSE;
        } else {
            if (!dsl_remove_file(dsl_h, target, op, nullptr, 0)) return FALSE;
        }
    } while (tt_SetupFindNextLine(&c, &c));
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupAddSectionToDiskSpaceListW(void *d, void *hi, void *hl, const WCHAR *sec, UINT op, void *r1, UINT r2)
{
    ustr s;
    if (!probe_wstr_in(sec, s)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return dsl_section_op(d, hi, hl, s, op, true, r1, r2);
}
WINAPI BOOL tt_SetupAddSectionToDiskSpaceListA(void *d, void *hi, void *hl, const char *sec, UINT op, void *r1, UINT r2)
{
    ustr s;
    if (!probe_astr_in(sec, s)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return dsl_section_op(d, hi, hl, s, op, true, r1, r2);
}
WINAPI BOOL tt_SetupRemoveSectionFromDiskSpaceListW(void *d, void *hi, void *hl, const WCHAR *sec, UINT op, void *r1, UINT r2)
{
    ustr s;
    if (!probe_wstr_in(sec, s)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return dsl_section_op(d, hi, hl, s, op, false, r1, r2);
}
WINAPI BOOL tt_SetupRemoveSectionFromDiskSpaceListA(void *d, void *hi, void *hl, const char *sec, UINT op, void *r1, UINT r2)
{
    ustr s;
    if (!probe_astr_in(sec, s)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return dsl_section_op(d, hi, hl, s, op, false, r1, r2);
}

BOOL dsl_install_section_op(void *dsl_h, void *hinf, void *hlayout, const ustr &section, bool add, void *r1, UINT r2)
{
    if (r1 || r2 || section.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    {
        tt::SysvScopedLock l(dsl_lock);
        if (!dsl_of_locked(dsl_h)) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    }
    auto hsp = inf_of(hinf);
    Inf *h = hsp.get();
    if (!h) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    auto layout_sp = hlayout ? inf_of(hlayout) : hsp;
    Inf *layout = layout_sp.get();
    if (hlayout && !layout) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!inf_has_section(h, section)) { set_error(E_SECTION_NOT_FOUND); return FALSE; }

    if (!each_value(h, section, u"CopyFiles", [&](const ustr &v) -> BOOL {
        if (v[0] == u'@') {
            ustr fn = v.substr(1);
            ustr target = join(dest_dir(h, ustr()), fn);
            return add ? dsl_add_file(dsl_h, target, inf_source_file_size(layout, fn), FILEOP_COPY, nullptr, 0)
                       : dsl_remove_file(dsl_h, target, FILEOP_COPY, nullptr, 0);
        }
        return (dsl_section_op(dsl_h, layout, h, v, FILEOP_COPY, add, nullptr, 0) || last_error() == E_SECTION_NOT_FOUND) ? TRUE : FALSE;
    })) return FALSE;
    if (!each_value(h, section, u"DelFiles", [&](const ustr &v) -> BOOL {
        return (dsl_section_op(dsl_h, layout, h, v, FILEOP_DELETE, add, nullptr, 0) || last_error() == E_SECTION_NOT_FOUND) ? TRUE : FALSE;
    })) return FALSE;
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupAddInstallSectionToDiskSpaceListW(void *d, void *hi, void *hl, const WCHAR *sec, void *r1, UINT r2)
{
    ustr s;
    if (!probe_wstr_in(sec, s)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return dsl_install_section_op(d, hi, hl, s, true, r1, r2);
}
WINAPI BOOL tt_SetupAddInstallSectionToDiskSpaceListA(void *d, void *hi, void *hl, const char *sec, void *r1, UINT r2)
{
    { tt::SysvScopedLock l(dsl_lock); if (!dsl_of_locked(d)) { set_error(ERR_INVALID_HANDLE); return FALSE; } }
    ustr s;
    if (!probe_astr_in(sec, s)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return dsl_install_section_op(d, hi, hl, s, true, r1, r2);
}
WINAPI BOOL tt_SetupRemoveInstallSectionFromDiskSpaceListW(void *d, void *hi, void *hl, const WCHAR *sec, void *r1, UINT r2)
{
    ustr s;
    if (!probe_wstr_in(sec, s)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return dsl_install_section_op(d, hi, hl, s, false, r1, r2);
}
WINAPI BOOL tt_SetupRemoveInstallSectionFromDiskSpaceListA(void *d, void *hi, void *hl, const char *sec, void *r1, UINT r2)
{
    ustr s;
    if (!probe_astr_in(sec, s)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return dsl_install_section_op(d, hi, hl, s, false, r1, r2);
}

WINAPI BOOL tt_SetupQueryDrivesInDiskSpaceListW(void *h, WCHAR *buf, DWORD size, DWORD *req)
{
    if (!probe_wbuf_out(buf, size, req)) return FALSE;
    std::vector<ustr> drives;
    {
        tt::SysvScopedLock l(dsl_lock);
        DiskSpaceList *dsl = dsl_of_locked(h);
        if (!dsl) { set_error(ERR_INVALID_HANDLE); return FALSE; }
        if (!tt::try_vec_grow(drives, dsl->drives.size())) { set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }
        for (const auto &kv : dsl->drives) {
            ustr ld;
            if (!tt::try_str_reserve(ld, kv.first.size())) { set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }
            ld = kv.first;
            for (char16_t &c : ld) if (c >= u'A' && c <= u'Z') c = (char16_t)(c - u'A' + u'a');
            drives.push_back(std::move(ld));
        }
    }
    if (!buf) {
        size_t total = 1;
        for (const auto &d : drives) total += d.size() + 1;
        DWORD tot32 = (DWORD)total;
        if (req && !tt_poke_copy(req, &tot32, sizeof(tot32))) { set_error(ERROR_NOACCESS); return FALSE; }
        set_error(0);
        return TRUE;
    }
    size_t pos = 0;
    const WCHAR nul_w = 0;
    for (const auto &d : drives) {
        size_t need = pos + d.size() + 2;
        if (need > size) {
            DWORD n32 = (DWORD)need;
            if (req && !tt_poke_copy(req, &n32, sizeof(n32))) { set_error(ERROR_NOACCESS); return FALSE; }
            set_error(ERR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        if ((d.size() && !tt_poke_copy(buf + pos, d.data(), d.size() * sizeof(WCHAR))) ||
            !tt_poke_copy(buf + pos + d.size(), &nul_w, sizeof(WCHAR))) {
            set_error(ERROR_NOACCESS);
            return FALSE;
        }
        pos += d.size() + 1;
    }
    if (pos + 1 > size) {
        DWORD n32 = (DWORD)(pos + 1);
        if (req && !tt_poke_copy(req, &n32, sizeof(n32))) { set_error(ERROR_NOACCESS); return FALSE; }
        set_error(ERR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_poke_copy(buf + pos, &nul_w, sizeof(WCHAR))) { set_error(ERROR_NOACCESS); return FALSE; }
    pos++;
    DWORD pos32 = (DWORD)pos;
    if (req && !tt_poke_copy(req, &pos32, sizeof(pos32))) { set_error(ERROR_NOACCESS); return FALSE; }
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupQueryDrivesInDiskSpaceListA(void *h, char *buf, DWORD size, DWORD *req)
{
    if (!probe_abuf_out(buf, size, req)) return FALSE;
    std::vector<ustr> wdrives;
    {
        tt::SysvScopedLock l(dsl_lock);
        DiskSpaceList *dsl = dsl_of_locked(h);
        if (!dsl) { set_error(ERR_INVALID_HANDLE); return FALSE; }
        if (!tt::try_vec_grow(wdrives, dsl->drives.size())) { set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }
        for (const auto &kv : dsl->drives) {
            ustr ld;
            if (!tt::try_str_reserve(ld, kv.first.size())) { set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }
            ld = kv.first;
            for (char16_t &c : ld) if (c >= u'A' && c <= u'Z') c = (char16_t)(c - u'A' + u'a');
            wdrives.push_back(std::move(ld));
        }
    }
    std::vector<std::string> drives;
    if (!tt::try_vec_grow(drives, wdrives.size())) { set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (const auto &wd : wdrives) drives.push_back(u16_to_ansi(wd));
    if (!buf) {
        size_t total = 1;
        for (const auto &d : drives) total += d.size() + 1;
        DWORD tot32 = (DWORD)total;
        if (req && !tt_poke_copy(req, &tot32, sizeof(tot32))) { set_error(ERROR_NOACCESS); return FALSE; }
        set_error(0);
        return TRUE;
    }
    size_t pos = 0;
    const char nul_a = '\0';
    for (const auto &d : drives) {
        size_t need = pos + d.size() + 2;
        if (need > size) {
            DWORD n32 = (DWORD)need;
            if (req && !tt_poke_copy(req, &n32, sizeof(n32))) { set_error(ERROR_NOACCESS); return FALSE; }
            set_error(ERR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        if ((d.size() && !tt_poke_copy(buf + pos, d.data(), d.size())) ||
            !tt_poke_copy(buf + pos + d.size(), &nul_a, 1)) {
            set_error(ERROR_NOACCESS);
            return FALSE;
        }
        pos += d.size() + 1;
    }
    if (pos + 1 > size) {
        DWORD n32 = (DWORD)(pos + 1);
        if (req && !tt_poke_copy(req, &n32, sizeof(n32))) { set_error(ERROR_NOACCESS); return FALSE; }
        set_error(ERR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_poke_copy(buf + pos, &nul_a, 1)) { set_error(ERROR_NOACCESS); return FALSE; }
    pos++;
    DWORD pos32 = (DWORD)pos;
    if (req && !tt_poke_copy(req, &pos32, sizeof(pos32))) { set_error(ERROR_NOACCESS); return FALSE; }
    set_error(0);
    return TRUE;
}

static ustr dsl_exact_drive_spec(const ustr &spec)
{
    if (spec.size() == 2 && spec[1] == u':' &&
        ((spec[0] >= u'a' && spec[0] <= u'z') || (spec[0] >= u'A' && spec[0] <= u'Z'))) {
        ustr d;
        char16_t ch = spec[0];
        if (ch >= u'a' && ch <= u'z') ch = (char16_t)(ch - u'a' + u'A');
        d.push_back(ch);
        d.push_back(u':');
        return d;
    }
    return ustr();
}

BOOL dsl_query_space(void *h, const ustr *drive_spec, int64_t *space_req, void *r1, UINT r2)
{
    bool out_ok = space_req && tt_mem_writable(space_req, sizeof(*space_req));
    int64_t total = 0;
    {
        tt::SysvScopedLock l(dsl_lock);
        DiskSpaceList *dsl = dsl_of_locked(h);
        if (!dsl) { set_error(ERR_INVALID_HANDLE); return FALSE; }
        if (r1 || r2 || !drive_spec) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
        ustr drv = dsl_exact_drive_spec(*drive_spec);
        if (drv.empty()) { set_error(ERR_INVALID_DRIVE); return FALSE; }
        auto dit = dsl->drives.find(drv);
        if (dit == dsl->drives.end()) { set_error(ERR_INVALID_DRIVE); return FALSE; }
        if (!out_ok) {
            set_error(ERR_INVALID_PARAMETER);
            return FALSE;
        }
        total = dit->second.adjust;
        for (const auto &kv : dit->second.copies) {
            if (__builtin_add_overflow(total, kv.second, &total)) { set_error(ERR_INVALID_DATA); return FALSE; }
        }
        for (const auto &kv : dit->second.deletes) {
            if (__builtin_add_overflow(total, kv.second, &total)) { set_error(ERR_INVALID_DATA); return FALSE; }
        }
    }
    *space_req = total;
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupQuerySpaceRequiredOnDriveW(void *h, const WCHAR *drv, int64_t *out, void *r1, UINT r2)
{
    ustr d;
    if (!drv) return dsl_query_space(h, nullptr, out, r1, r2);
    if (!probe_wstr_in(drv, d)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return dsl_query_space(h, &d, out, r1, r2);
}

WINAPI BOOL tt_SetupQuerySpaceRequiredOnDriveA(void *h, const char *drv, int64_t *out, void *r1, UINT r2)
{
    ustr d;
    if (!probe_astr_in(drv, d)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return dsl_query_space(h, &d, out, r1, r2);
}

BOOL dsl_adjust(void *h, const ustr &drive_root, int64_t amount, void *r1, UINT r2)
{
    if (r1 || r2) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr drv = canonical_drive_root(drive_root);
    if (drv.empty()) { set_error(ERR_INVALID_DRIVE); return FALSE; }
    tt::SysvScopedLock l(dsl_lock);
    DiskSpaceList *dsl = dsl_of_locked(h);
    if (!dsl) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if ((dsl->flags & SPDSL_DISALLOW_NEGATIVE_ADJUST) && amount < 0) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    DriveSpace &ds = dsl->drives[drv];
    int64_t next = 0;
    if (__builtin_add_overflow(ds.adjust, amount, &next)) { set_error(ERR_INVALID_DATA); return FALSE; }
    ds.adjust = next;
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupAdjustDiskSpaceListW(void *h, const WCHAR *drv, int64_t amt, void *r1, UINT r2)
{
    ustr d;
    if (!probe_wstr_in(drv, d)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return dsl_adjust(h, d, amt, r1, r2);
}

WINAPI BOOL tt_SetupAdjustDiskSpaceListA(void *h, const char *drv, int64_t amt, void *r1, UINT r2)
{
    ustr d;
    if (!probe_astr_in(drv, d)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return dsl_adjust(h, d, amt, r1, r2);
}

/* ------------------------------------------------------------------ Source Lists */

enum : DWORD {
    SRCLIST_TEMPORARY       = 0x00000001,
    SRCLIST_NOBROWSE        = 0x00000002,
    SRCLIST_SYSTEM          = 0x00000010,
    SRCLIST_USER            = 0x00000020,
    SRCLIST_SYSIFADMIN      = 0x00000040,
    SRCLIST_SUBDIRS         = 0x00000100,
    SRCLIST_APPEND          = 0x00000200,
    SRCLIST_NOSTRIPPLATFORM = 0x00000400,
};

pthread_mutex_t srclist_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<ustr> g_user_sources;
std::vector<ustr> g_sys_sources;
std::vector<ustr> g_temp_sources;
bool g_has_temp_sources = false;

struct SrcListAlloc {
    std::vector<void *> items;
    uint64_t gen = 0;
};
std::unordered_map<void *, SrcListAlloc> g_srclist_allocs;
uint64_t g_srclist_gen = 0;

void srclist_add_vec(std::vector<ustr> &vec, const ustr &src, bool append)
{
    for (auto it = vec.begin(); it != vec.end(); ++it) {
        if (ieq(*it, src)) {
            if (!append) { vec.erase(it); vec.insert(vec.begin(), src); }
            return;
        }
    }
    if (append) vec.push_back(src);
    else vec.insert(vec.begin(), src);
}

void srclist_remove_vec(std::vector<ustr> &vec, const ustr &src, bool subdirs)
{
    ustr prefix = src;
    if (!prefix.empty() && prefix.back() != u'\\') prefix += u'\\';
    vec.erase(std::remove_if(vec.begin(), vec.end(), [&](const ustr &e) {
        if (ieq(e, src)) return true;
        if (subdirs && e.size() >= prefix.size() && ieq(e.substr(0, prefix.size()), prefix)) return true;
        return false;
    }), vec.end());
}

BOOL add_to_srclist_impl(DWORD flags, const ustr &src)
{
    if (src.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    bool append = (flags & SRCLIST_APPEND) != 0;
    tt::SysvScopedLock l(srclist_lock);
    bool any = false;
    if (flags & SRCLIST_TEMPORARY) { srclist_add_vec(g_temp_sources, src, append); g_has_temp_sources = true; any = true; }
    if (flags & (SRCLIST_SYSTEM | SRCLIST_SYSIFADMIN)) { srclist_add_vec(g_sys_sources, src, append); any = true; }
    if ((flags & SRCLIST_USER) || !any) { srclist_add_vec(g_user_sources, src, append); }
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupAddToSourceListW(DWORD flags, const WCHAR *src)
{
    ustr s;
    if (!probe_wstr_in(src, s) || s.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return add_to_srclist_impl(flags, s);
}

WINAPI BOOL tt_SetupAddToSourceListA(DWORD flags, const char *src)
{
    ustr s;
    if (!probe_astr_in(src, s) || s.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return add_to_srclist_impl(flags, s);
}

BOOL remove_from_srclist_impl(DWORD flags, const ustr &src)
{
    if (src.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    bool subdirs = (flags & SRCLIST_SUBDIRS) != 0;
    tt::SysvScopedLock l(srclist_lock);
    bool any = false;
    if (flags & SRCLIST_TEMPORARY) { srclist_remove_vec(g_temp_sources, src, subdirs); any = true; }
    if (flags & (SRCLIST_SYSTEM | SRCLIST_SYSIFADMIN)) { srclist_remove_vec(g_sys_sources, src, subdirs); any = true; }
    if ((flags & SRCLIST_USER) || !any) { srclist_remove_vec(g_user_sources, src, subdirs); }
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupRemoveFromSourceListW(DWORD flags, const WCHAR *src)
{
    ustr s;
    if (!probe_wstr_in(src, s) || s.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return remove_from_srclist_impl(flags, s);
}

WINAPI BOOL tt_SetupRemoveFromSourceListA(DWORD flags, const char *src)
{
    ustr s;
    if (!probe_astr_in(src, s) || s.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return remove_from_srclist_impl(flags, s);
}

BOOL set_srclist_impl(DWORD flags, const std::vector<ustr> &items)
{
    int targets = ((flags & SRCLIST_TEMPORARY) ? 1 : 0) +
                  ((flags & (SRCLIST_SYSTEM | SRCLIST_SYSIFADMIN)) ? 1 : 0) +
                  ((flags & SRCLIST_USER) ? 1 : 0);
    if (targets != 1) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    std::vector<ustr> dedup;
    for (const ustr &s : items) {
        if (!s.empty()) srclist_add_vec(dedup, s, true);
    }
    tt::SysvScopedLock l(srclist_lock);
    if (flags & SRCLIST_TEMPORARY) { g_temp_sources = std::move(dedup); g_has_temp_sources = true; }
    else if (flags & (SRCLIST_SYSTEM | SRCLIST_SYSIFADMIN)) { g_sys_sources = std::move(dedup); }
    else { g_user_sources = std::move(dedup); }
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupSetSourceListW(DWORD flags, const WCHAR **list, UINT count)
{
    std::vector<ustr> items;
    if (count > 0) {
        size_t bytes = 0;
        if (!list || !tt::checked_mul((size_t)count, sizeof(const WCHAR *), &bytes) || !tt_mem_readable(list, bytes)) {
            set_error(ERR_INVALID_PARAMETER);
            return FALSE;
        }
        for (UINT i = 0; i < count; i++) {
            const WCHAR *p = nullptr;
            if (!tt_peek_copy(&p, list + i, sizeof p)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
            ustr s;
            if (!probe_wstr_in(p, s)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
            items.push_back(std::move(s));
        }
    }
    return set_srclist_impl(flags, items);
}

WINAPI BOOL tt_SetupSetSourceListA(DWORD flags, const char **list, UINT count)
{
    std::vector<ustr> items;
    if (count > 0) {
        size_t bytes = 0;
        if (!list || !tt::checked_mul((size_t)count, sizeof(const char *), &bytes) || !tt_mem_readable(list, bytes)) {
            set_error(ERR_INVALID_PARAMETER);
            return FALSE;
        }
        for (UINT i = 0; i < count; i++) {
            const char *p = nullptr;
            if (!tt_peek_copy(&p, list + i, sizeof p)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
            ustr s;
            if (!probe_astr_in(p, s)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
            items.push_back(std::move(s));
        }
    }
    return set_srclist_impl(flags, items);
}

std::vector<ustr> collect_srclist(DWORD flags)
{
    std::vector<ustr> out;
    tt::SysvScopedLock l(srclist_lock);
    auto merge = [&](const std::vector<ustr> &v) {
        for (const ustr &s : v) srclist_add_vec(out, s, true);
    };
    if (flags == 0) {
        if (g_has_temp_sources) merge(g_temp_sources);
        else { merge(g_user_sources); merge(g_sys_sources); }
    } else {
        if (flags & SRCLIST_TEMPORARY) merge(g_temp_sources);
        if (flags & SRCLIST_USER) merge(g_user_sources);
        if (flags & (SRCLIST_SYSTEM | SRCLIST_SYSIFADMIN)) merge(g_sys_sources);
    }
    return out;
}

WINAPI BOOL tt_SetupQuerySourceListW(DWORD flags, const WCHAR ***list_out, UINT *count_out)
{
    if (!list_out || !count_out ||
        !tt_mem_writable(list_out, sizeof(*list_out)) ||
        !tt_mem_writable(count_out, sizeof(*count_out))) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<ustr> items = collect_srclist(flags);
    typedef HANDLE (WINAPI *gph_t)(void);
    typedef void *(WINAPI *ha_t)(HANDLE, DWORD, SIZE_T);
    typedef BOOL (WINAPI *hf_t)(HANDLE, DWORD, void *);
    HANDLE heap = k32<gph_t>("GetProcessHeap")();
    auto halloc = k32<ha_t>("HeapAlloc");
    auto hfree = k32<hf_t>("HeapFree");
    if (items.empty()) {
        const WCHAR **zptr = nullptr;
        UINT zcnt = 0;
        if (!tt_probe_poke_copy(list_out, &zptr, sizeof zptr) || !tt_probe_poke_copy(count_out, &zcnt, sizeof zcnt)) {
            set_error(ERR_INVALID_PARAMETER);
            return FALSE;
        }
        set_error(0);
        return TRUE;
    }
    const WCHAR **arr = (const WCHAR **)halloc(heap, 8 /* HEAP_ZERO_MEMORY */, items.size() * sizeof(WCHAR *));
    if (!arr) { set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }
    SrcListAlloc rec;
    if (!tt::try_vec_grow(rec.items, items.size())) { hfree(heap, 0, arr); set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (size_t i = 0; i < items.size(); i++) {
        size_t bytes = (items[i].size() + 1) * sizeof(WCHAR);
        WCHAR *p = (WCHAR *)halloc(heap, 0, bytes);
        if (!p) {
            for (void *x : rec.items) hfree(heap, 0, x);
            hfree(heap, 0, arr);
            set_error(ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        memcpy(p, items[i].c_str(), bytes);
        arr[i] = p;
        rec.items.push_back(p);
    }
    uint64_t my_gen = 0;
    bool ins_ok = false;
    {
        tt::SysvScopedLock l(srclist_lock);
        if (tt::try_hash_insert_probe(g_srclist_allocs)) {
            my_gen = ++g_srclist_gen;
            rec.gen = my_gen;
            g_srclist_allocs[arr] = std::move(rec);
            ins_ok = true;
        }
    }
    if (!ins_ok) {
        for (void *x : rec.items) hfree(heap, 0, x);
        hfree(heap, 0, arr);
        set_error(ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    UINT cnt = (UINT)items.size();
    if (!tt_probe_poke_copy(list_out, &arr, sizeof arr) || !tt_probe_poke_copy(count_out, &cnt, sizeof cnt)) {
        SrcListAlloc drop;
        bool owned = false;
        {
            tt::SysvScopedLock l(srclist_lock);
            auto it = g_srclist_allocs.find(arr);
            if (it != g_srclist_allocs.end() && it->second.gen == my_gen) {
                drop = std::move(it->second);
                g_srclist_allocs.erase(it);
                owned = true;
            }
        }
        if (owned) {
            for (void *x : drop.items) hfree(heap, 0, x);
            hfree(heap, 0, arr);
        }
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupQuerySourceListA(DWORD flags, const char ***list_out, UINT *count_out)
{
    if (!list_out || !count_out ||
        !tt_mem_writable(list_out, sizeof(*list_out)) ||
        !tt_mem_writable(count_out, sizeof(*count_out))) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<ustr> items = collect_srclist(flags);
    typedef HANDLE (WINAPI *gph_t)(void);
    typedef void *(WINAPI *ha_t)(HANDLE, DWORD, SIZE_T);
    typedef BOOL (WINAPI *hf_t)(HANDLE, DWORD, void *);
    HANDLE heap = k32<gph_t>("GetProcessHeap")();
    auto halloc = k32<ha_t>("HeapAlloc");
    auto hfree = k32<hf_t>("HeapFree");
    if (items.empty()) {
        const char **zptr = nullptr;
        UINT zcnt = 0;
        if (!tt_probe_poke_copy(list_out, &zptr, sizeof zptr) || !tt_probe_poke_copy(count_out, &zcnt, sizeof zcnt)) {
            set_error(ERR_INVALID_PARAMETER);
            return FALSE;
        }
        set_error(0);
        return TRUE;
    }
    const char **arr = (const char **)halloc(heap, 8, items.size() * sizeof(char *));
    if (!arr) { set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }
    SrcListAlloc rec;
    if (!tt::try_vec_grow(rec.items, items.size())) { hfree(heap, 0, arr); set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (size_t i = 0; i < items.size(); i++) {
        std::string a = u16_to_ansi(items[i]);
        char *p = (char *)halloc(heap, 0, a.size() + 1);
        if (!p) {
            for (void *x : rec.items) hfree(heap, 0, x);
            hfree(heap, 0, arr);
            set_error(ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        memcpy(p, a.c_str(), a.size() + 1);
        arr[i] = p;
        rec.items.push_back(p);
    }
    uint64_t my_gen = 0;
    bool ins_ok = false;
    {
        tt::SysvScopedLock l(srclist_lock);
        if (tt::try_hash_insert_probe(g_srclist_allocs)) {
            my_gen = ++g_srclist_gen;
            rec.gen = my_gen;
            g_srclist_allocs[arr] = std::move(rec);
            ins_ok = true;
        }
    }
    if (!ins_ok) {
        for (void *x : rec.items) hfree(heap, 0, x);
        hfree(heap, 0, arr);
        set_error(ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    UINT cnt = (UINT)items.size();
    if (!tt_probe_poke_copy(list_out, &arr, sizeof arr) || !tt_probe_poke_copy(count_out, &cnt, sizeof cnt)) {
        SrcListAlloc drop;
        bool owned = false;
        {
            tt::SysvScopedLock l(srclist_lock);
            auto it = g_srclist_allocs.find(arr);
            if (it != g_srclist_allocs.end() && it->second.gen == my_gen) {
                drop = std::move(it->second);
                g_srclist_allocs.erase(it);
                owned = true;
            }
        }
        if (owned) {
            for (void *x : drop.items) hfree(heap, 0, x);
            hfree(heap, 0, arr);
        }
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    set_error(0);
    return TRUE;
}

BOOL free_srclist_impl(void **list_ptr_slot)
{
    if (!list_ptr_slot || !tt_mem_writable(list_ptr_slot, sizeof(void *))) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    void *arr = *list_ptr_slot;
    if (!arr) { set_error(0); return TRUE; }
    SrcListAlloc rec;
    {
        tt::SysvScopedLock l(srclist_lock);
        auto it = g_srclist_allocs.find(arr);
        if (it == g_srclist_allocs.end()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
        rec = std::move(it->second);
        g_srclist_allocs.erase(it);
    }
    typedef HANDLE (WINAPI *gph_t)(void);
    typedef BOOL (WINAPI *hf_t)(HANDLE, DWORD, void *);
    HANDLE heap = k32<gph_t>("GetProcessHeap")();
    auto hfree = k32<hf_t>("HeapFree");
    for (void *p : rec.items) hfree(heap, 0, p);
    hfree(heap, 0, arr);
    *list_ptr_slot = nullptr;
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupFreeSourceListW(const WCHAR ***list, UINT count)
{
    (void)count;
    return free_srclist_impl((void **)list);
}

WINAPI BOOL tt_SetupFreeSourceListA(const char ***list, UINT count)
{
    (void)count;
    return free_srclist_impl((void **)list);
}

WINAPI BOOL tt_SetupCancelTemporarySourceList(void)
{
    tt::SysvScopedLock l(srclist_lock);
    g_temp_sources.clear();
    g_has_temp_sources = false;
    set_error(0);
    return TRUE;
}

/* ------------------------------------------------------------------ Setup Log & File Log */

enum : DWORD { LogSevInformation = 0, LogSevWarning = 1, LogSevError = 2, LogSevFatalError = 3, LogSevMaximum = 4 };
enum : DWORD { SPFILELOG_SYSTEMLOG = 1, SPFILELOG_FORCENEW = 2, SPFILELOG_QUERYONLY = 4, SPFILELOG_OEMFILE = 1 };
enum : UINT {
    SetupFileLogSourceFilename = 0,
    SetupFileLogChecksum = 1,
    SetupFileLogDiskTagfile = 2,
    SetupFileLogDiskDescription = 3,
    SetupFileLogOtherInfo = 4,
    SetupFileLogMax = 5,
};

pthread_mutex_t setup_log_lock = PTHREAD_MUTEX_INITIALIZER;
int g_setup_log_refs = 0;

int open_setup_log_fd(const char *u, bool erase)
{
    int oflags = O_WRONLY | O_CREAT | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW | (erase ? O_TRUNC : O_APPEND);
    int fd;
    do { fd = open(u, oflags, 0644); } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        set_error(errno == ENXIO ? ERR_ACCESS_DENIED : tt_errno_to_win(errno));
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || (!S_ISREG(st.st_mode) && !S_ISCHR(st.st_mode))) {
        close(fd);
        set_error(ERR_ACCESS_DENIED);
        return -1;
    }
    int fl = fcntl(fd, F_GETFL);
    if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    return fd;
}

WINAPI BOOL tt_SetupOpenLog(BOOL erase)
{
    ustr logp = windows_dir() + u"\\setupapi.log";
    if (!in_drive_c(logp)) { set_error(ERR_ACCESS_DENIED); return FALSE; }
    make_dirs(windows_dir());
    char *u = tt_win_to_unix(u8(logp).c_str());
    if (!u) { set_error(ERR_PATH_NOT_FOUND); return FALSE; }
    if (DWORD e = tt_save_share_check(u)) { free(u); set_error(e); return FALSE; }
    int fd = open_setup_log_fd(u, erase != FALSE);
    free(u);
    if (fd < 0) return FALSE;
    close(fd);
    {
        tt::SysvScopedLock l(setup_log_lock);
        g_setup_log_refs++;
    }
    set_error(0);
    return TRUE;
}

BOOL setup_log_error_impl(const ustr *msg, DWORD severity)
{
    if (severity >= LogSevMaximum) return FALSE;   /* Windows preserves LastError */
    {
        tt::SysvScopedLock l(setup_log_lock);
        if (g_setup_log_refs <= 0) { set_error(1006 /* ERROR_FILE_INVALID */); return FALSE; }
    }
    if (!msg) return TRUE;
    ustr logp = windows_dir() + u"\\setupapi.log";
    if (!in_drive_c(logp)) { set_error(ERR_ACCESS_DENIED); return FALSE; }
    char *u = tt_win_to_unix(u8(logp).c_str());
    if (!u) { set_error(ERR_PATH_NOT_FOUND); return FALSE; }
    int fd = open_setup_log_fd(u, false);
    free(u);
    if (fd < 0) return FALSE;
    static const char *const kSev[] = { "Information", "Warning", "Error", "FatalError" };
    std::string line = std::string("[") + kSev[severity] + "] " + u8(*msg) + "\r\n";
    bool ok = safe_write_all_fd(fd, line.data(), line.size());
    int we = ok ? 0 : errno;
    if (close(fd) != 0 && ok && errno != EINTR) { ok = false; we = errno; }
    if (!ok) { set_error(we ? tt_errno_to_win(we) : ERR_INVALID_DATA); return FALSE; }
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupLogErrorW(const WCHAR *msg, DWORD severity)
{
    if (!msg) return setup_log_error_impl(nullptr, severity);
    ustr s;
    if (!probe_wstr_in(msg, s)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return setup_log_error_impl(&s, severity);
}

WINAPI BOOL tt_SetupLogErrorA(const char *msg, DWORD severity)
{
    if (!msg) return setup_log_error_impl(nullptr, severity);
    ustr s;
    if (!probe_astr_in(msg, s)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return setup_log_error_impl(&s, severity);
}

WINAPI void tt_SetupCloseLog(void)
{
    tt::ScopedLock l(setup_log_lock);
    if (g_setup_log_refs > 0) g_setup_log_refs--;
}

struct FileLogEntry {
    ustr target_orig;
    ustr source;
    ustr checksum;
    ustr tagfile;
    ustr desc;
    ustr other;
};

struct FileLog {
    uint32_t magic = 0x474C4653; /* "SFLG" */
    ustr path;
    bool query_only = false;
    bool dirty = false;
    /* folded section name -> (original section name, map<folded target, FileLogEntry>) */
    std::map<ustr, std::pair<ustr, std::map<ustr, FileLogEntry>>> sections;
};

pthread_mutex_t fl_lock = PTHREAD_MUTEX_INITIALIZER;
std::set<FileLog *> fl_set;

FileLog *fl_of_locked(void *h)
{
    return fl_set.count((FileLog *)h) ? (FileLog *)h : nullptr;
}

static bool fl_append_u8(tt::TryBuf &out, const ustr &s, bool escape)
{
    char tmp[256];
    size_t pos = 0;
    auto flush = [&]() -> bool {
        if (!pos) return true;
        bool ok = out.append(tmp, pos);
        pos = 0;
        return ok;
    };
    auto put = [&](char c) -> bool {
        if (pos == sizeof(tmp) && !flush()) return false;
        tmp[pos++] = c;
        return true;
    };
    if (escape && !put('"')) return false;
    for (size_t i = 0; i < s.size(); i++) {
        uint32_t cp = s[i];
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < s.size() && s[i + 1] >= 0xDC00 && s[i + 1] <= 0xDFFF)
            cp = 0x10000u + (((cp - 0xD800u) << 10) | (s[++i] - 0xDC00u));
        char enc[4];
        size_t en = 0;
        if (cp < 0x80) enc[en++] = (char)cp;
        else if (cp < 0x800) { enc[en++] = (char)(0xC0 | (cp >> 6)); enc[en++] = (char)(0x80 | (cp & 0x3F)); }
        else if (cp < 0x10000) { enc[en++] = (char)(0xE0 | (cp >> 12)); enc[en++] = (char)(0x80 | ((cp >> 6) & 0x3F)); enc[en++] = (char)(0x80 | (cp & 0x3F)); }
        else { enc[en++] = (char)(0xF0 | (cp >> 18)); enc[en++] = (char)(0x80 | ((cp >> 12) & 0x3F)); enc[en++] = (char)(0x80 | ((cp >> 6) & 0x3F)); enc[en++] = (char)(0x80 | (cp & 0x3F)); }
        for (size_t j = 0; j < en; j++) {
            char c = enc[j];
            if (escape) {
                if ((c == '"' || c == '\\') && !put('\\')) return false;
                if (c == '\r' || c == '\n') continue;
            }
            if (!put(c)) return false;
        }
    }
    if (escape && !put('"')) return false;
    return flush();
}

/* 0 or the Win32 error (that SetupInitializeFileLog and the others give it is inferred) */
[[nodiscard]] DWORD fl_save_locked(FileLog *fl)
{
    if (!fl || fl->query_only || fl->path.empty() || !in_drive_c(fl->path)) return 0;
    make_dirs(dir_of(fl->path));
    tt::TryBuf out;
    for (const auto &skv : fl->sections) {
        if (!out.append("[", 1) || !fl_append_u8(out, skv.second.first, false) || !out.append("]\r\n", 3))
            return ERR_NOT_ENOUGH_MEMORY;
        for (const auto &ekv : skv.second.second) {
            const FileLogEntry &e = ekv.second;
            if (!fl_append_u8(out, e.target_orig, false) || !out.append("=", 1) ||
                !fl_append_u8(out, e.source, true) || !out.append(",", 1) ||
                !fl_append_u8(out, e.checksum, true) || !out.append(",", 1) ||
                !fl_append_u8(out, e.tagfile, true) || !out.append(",", 1) ||
                !fl_append_u8(out, e.desc, true) || !out.append(",", 1) ||
                !fl_append_u8(out, e.other, true) || !out.append("\r\n", 2))
                return ERR_NOT_ENOUGH_MEMORY;
        }
    }
    DWORD err = tt_save_file((const WCHAR *)fl->path.c_str(), out.data() ? out.data() : "", out.size());
    if (!err) fl->dirty = false;
    return err;
}

std::vector<std::string> fl_parse_csv(const std::string &s)
{
    std::vector<std::string> fields;
    size_t i = 0;
    while (i <= s.size()) {
        std::string f;
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
        if (i < s.size() && s[i] == '"') {
            i++;
            while (i < s.size() && s[i] != '"') {
                if (s[i] == '\\' && i + 1 < s.size()) { i++; f.push_back(s[i++]); }
                else f.push_back(s[i++]);
            }
            if (i < s.size() && s[i] == '"') i++;
            while (i < s.size() && s[i] != ',') i++;
        } else {
            while (i < s.size() && s[i] != ',') f.push_back(s[i++]);
            while (!f.empty() && (f.back() == ' ' || f.back() == '\t')) f.pop_back();
        }
        fields.push_back(std::move(f));
        if (i < s.size() && s[i] == ',') i++;
        else break;
    }
    return fields;
}

void fl_load_from_disk(FileLog *fl)
{
    char *u = tt_win_to_unix(u8(fl->path).c_str());
    if (!u) return;
    struct stat st;
    int fd = tt_open_regular_ro(u, &st, true);
    free(u);
    if (fd < 0) return;
    if (st.st_size < 0) { close(fd); return; }
    tt::TryBuf raw;
    char buf[2048];
    ssize_t r;
    while ((r = safe_read_fd(fd, buf, sizeof buf)) > 0) {
        if (!raw.append(buf, (size_t)r)) { close(fd); return; }
    }
    close(fd);
    ustr cur_sec = u"Files.WinNt";
    const char *base = raw.data();
    size_t pos = 0, total = raw.size();
    while (pos < total) {
        const char *nl = (const char *)memchr(base + pos, '\n', total - pos);
        size_t len = nl ? (size_t)(nl - (base + pos)) : (total - pos);
        std::string line(base + pos, len);
        pos = nl ? (size_t)((nl - base) + 1) : total;
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
        size_t sp = 0;
        while (sp < line.size() && (line[sp] == ' ' || line[sp] == '\t')) sp++;
        if (sp >= line.size() || line[sp] == ';') continue;
        if (line[sp] == '[' && line.back() == ']') {
            cur_sec = msi::u16(line.substr(sp + 1, line.size() - sp - 2).c_str());
            continue;
        }
        size_t eq = line.find('=', sp);
        if (eq == std::string::npos) continue;
        ustr target = msi::u16(line.substr(sp, eq - sp).c_str());
        auto fields = fl_parse_csv(line.substr(eq + 1));
        FileLogEntry e;
        e.target_orig = target;
        if (fields.size() > 0) e.source = msi::u16(fields[0].c_str());
        if (fields.size() > 1) e.checksum = msi::u16(fields[1].c_str());
        if (fields.size() > 2) e.tagfile = msi::u16(fields[2].c_str());
        if (fields.size() > 3) e.desc = msi::u16(fields[3].c_str());
        if (fields.size() > 4) e.other = msi::u16(fields[4].c_str());
        auto &sec = fl->sections[fold(cur_sec)];
        if (sec.first.empty()) sec.first = cur_sec;
        sec.second[fold(target)] = std::move(e);
    }
}

void *init_file_log_impl(const ustr *name, DWORD flags)
{
    if (flags & ~(SPFILELOG_SYSTEMLOG | SPFILELOG_FORCENEW | SPFILELOG_QUERYONLY)) {
        set_error(ERR_INVALID_PARAMETER);
        return (void *)-1;
    }
    if ((flags & SPFILELOG_FORCENEW) && (flags & SPFILELOG_QUERYONLY)) {
        set_error(ERR_INVALID_PARAMETER);
        return (void *)-1;
    }
    ustr path;
    if (flags & SPFILELOG_SYSTEMLOG) {
        if (name) { set_error(ERR_INVALID_PARAMETER); return (void *)-1; }
        path = windows_dir() + u"\\repair\\setup.log";
    } else {
        if (!name || name->empty()) { set_error(ERR_INVALID_PARAMETER); return (void *)-1; }
        path = full_path(*name);
    }
    FileLog *fl = new (std::nothrow) FileLog;
    if (!fl) { set_error(ERR_NOT_ENOUGH_MEMORY); return (void *)-1; }
    fl->path = path;
    fl->query_only = (flags & SPFILELOG_QUERYONLY) != 0;
    if (flags & SPFILELOG_FORCENEW) {
        fl->dirty = true;
        if (!in_drive_c(path)) { delete fl; set_error(ERR_ACCESS_DENIED); return (void *)-1; }
        if (DWORD e = fl_save_locked(fl)) { delete fl; set_error(e); return (void *)-1; }
    } else {
        fl_load_from_disk(fl);
    }
    {
        tt::SysvScopedLock l(fl_lock);
        if (!tt::try_alloc_probe(sizeof(FileLog *) + 64u)) {
            l.unlock();
            delete fl;
            set_error(ERR_NOT_ENOUGH_MEMORY);
            return (void *)-1;
        }
        fl_set.insert(fl);
    }
    set_error(0);
    return fl;
}

WINAPI void *tt_SetupInitializeFileLogW(const WCHAR *name, DWORD flags)
{
    if (!name) return init_file_log_impl(nullptr, flags);
    ustr n;
    if (!probe_wstr_in(name, n)) { set_error(ERR_INVALID_PARAMETER); return (void *)-1; }
    return init_file_log_impl(&n, flags);
}

WINAPI void *tt_SetupInitializeFileLogA(const char *name, DWORD flags)
{
    if (!name) return init_file_log_impl(nullptr, flags);
    ustr n;
    if (!probe_astr_in(name, n)) { set_error(ERR_INVALID_PARAMETER); return (void *)-1; }
    return init_file_log_impl(&n, flags);
}

WINAPI BOOL tt_SetupTerminateFileLog(void *h)
{
    FileLog *fl = nullptr;
    {
        tt::SysvScopedLock l(fl_lock);
        if (!fl_set.erase((FileLog *)h)) { set_error(ERR_INVALID_HANDLE); return FALSE; }
        fl = (FileLog *)h;
    }
    DWORD e = fl->dirty && !fl->query_only ? fl_save_locked(fl) : 0;
    tt::kill_magic(fl->magic);
    delete fl;
    set_error(e);
    return !e;
}

BOOL log_file_impl(void *h, const ustr &sec_in, const ustr &src, const ustr &dst, DWORD checksum,
                   const ustr &tag, const ustr &desc, const ustr &other, DWORD flags)
{
    if (flags & ~SPFILELOG_OEMFILE) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (src.empty() || dst.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    tt::SysvScopedLock l(fl_lock);
    FileLog *fl = fl_of_locked(h);
    if (!fl) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (fl->query_only) { set_error(ERR_ACCESS_DENIED); return FALSE; }
    ustr sec = sec_in.empty() ? u"Files.WinNt" : sec_in;
    char cbuf[32];
    snprintf(cbuf, sizeof cbuf, "%x", checksum);
    FileLogEntry e;
    e.target_orig = dst;
    e.source = src;
    e.checksum = msi::u16(cbuf);
    e.tagfile = tag;
    e.desc = desc;
    e.other = other;
    auto &s = fl->sections[fold(sec)];
    if (s.first.empty()) s.first = sec;
    s.second[fold(dst)] = std::move(e);
    fl->dirty = true;
    DWORD err = fl_save_locked(fl);
    set_error(err);
    return !err;
}

WINAPI BOOL tt_SetupLogFileW(void *h, const WCHAR *sec, const WCHAR *src, const WCHAR *dst, DWORD csum,
                             const WCHAR *tag, const WCHAR *desc, const WCHAR *other, DWORD flags)
{
    ustr s_sec, s_src, s_dst, s_tag, s_desc, s_other;
    if (!probe_wstr_in(src, s_src) || !probe_wstr_in(dst, s_dst)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (sec && !probe_wstr_in(sec, s_sec)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (tag && !probe_wstr_in(tag, s_tag)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (desc && !probe_wstr_in(desc, s_desc)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (other && !probe_wstr_in(other, s_other)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return log_file_impl(h, s_sec, s_src, s_dst, csum, s_tag, s_desc, s_other, flags);
}

WINAPI BOOL tt_SetupLogFileA(void *h, const char *sec, const char *src, const char *dst, DWORD csum,
                             const char *tag, const char *desc, const char *other, DWORD flags)
{
    ustr s_sec, s_src, s_dst, s_tag, s_desc, s_other;
    if (!probe_astr_in(src, s_src) || !probe_astr_in(dst, s_dst)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (sec && !probe_astr_in(sec, s_sec)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (tag && !probe_astr_in(tag, s_tag)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (desc && !probe_astr_in(desc, s_desc)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (other && !probe_astr_in(other, s_other)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return log_file_impl(h, s_sec, s_src, s_dst, csum, s_tag, s_desc, s_other, flags);
}

BOOL remove_file_log_entry_impl(void *h, const ustr *sec_in, const ustr *dst_in)
{
    if (!sec_in && !dst_in) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    tt::SysvScopedLock l(fl_lock);
    FileLog *fl = fl_of_locked(h);
    if (!fl) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (fl->query_only) { set_error(ERR_ACCESS_DENIED); return FALSE; }
    ustr sec = (sec_in && !sec_in->empty()) ? *sec_in : u"Files.WinNt";
    auto sit = fl->sections.find(fold(sec));
    if (sit != fl->sections.end()) {
        if (!dst_in) {
            fl->sections.erase(sit);
        } else {
            sit->second.second.erase(fold(*dst_in));
            if (sit->second.second.empty()) fl->sections.erase(sit);
        }
        fl->dirty = true;
        if (DWORD e = fl_save_locked(fl)) { set_error(e); return FALSE; }
    }
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupRemoveFileLogEntryW(void *h, const WCHAR *sec, const WCHAR *dst)
{
    ustr s_sec, s_dst;
    if (sec && !probe_wstr_in(sec, s_sec)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (dst && !probe_wstr_in(dst, s_dst)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return remove_file_log_entry_impl(h, sec ? &s_sec : nullptr, dst ? &s_dst : nullptr);
}

WINAPI BOOL tt_SetupRemoveFileLogEntryA(void *h, const char *sec, const char *dst)
{
    ustr s_sec, s_dst;
    if (sec && !probe_astr_in(sec, s_sec)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (dst && !probe_astr_in(dst, s_dst)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return remove_file_log_entry_impl(h, sec ? &s_sec : nullptr, dst ? &s_dst : nullptr);
}

BOOL query_file_log_impl(void *h, const ustr &sec_in, const ustr &dst, UINT info, ustr &val_out)
{
    if (dst.empty() || info >= SetupFileLogMax) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    tt::SysvScopedLock l(fl_lock);
    FileLog *fl = fl_of_locked(h);
    if (!fl) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    ustr sec = sec_in.empty() ? u"Files.WinNt" : sec_in;
    auto sit = fl->sections.find(fold(sec));
    if (sit == fl->sections.end()) { set_error(ERR_FILE_NOT_FOUND); return FALSE; }
    auto eit = sit->second.second.find(fold(dst));
    if (eit == sit->second.second.end()) { set_error(ERR_FILE_NOT_FOUND); return FALSE; }
    const FileLogEntry &e = eit->second;
    switch (info) {
    case SetupFileLogSourceFilename: val_out = e.source; break;
    case SetupFileLogChecksum: val_out = e.checksum; break;
    case SetupFileLogDiskTagfile: val_out = e.tagfile; break;
    case SetupFileLogDiskDescription: val_out = e.desc; break;
    case SetupFileLogOtherInfo: val_out = e.other; break;
    default: set_error(ERR_INVALID_PARAMETER); return FALSE;
    }
    return TRUE;
}

WINAPI BOOL tt_SetupQueryFileLogW(void *h, const WCHAR *sec, const WCHAR *dst, UINT info, WCHAR *buf, DWORD size, DWORD *req)
{
    ustr s_sec, s_dst;
    if (!probe_wstr_in(dst, s_dst) || !probe_wbuf_out(buf, size, req)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (sec && !probe_wstr_in(sec, s_sec)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr val;
    if (!query_file_log_impl(h, s_sec, s_dst, info, val)) return FALSE;
    if (!out_w(val, buf, size, req)) return FALSE;
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupQueryFileLogA(void *h, const char *sec, const char *dst, UINT info, char *buf, DWORD size, DWORD *req)
{
    ustr s_sec, s_dst;
    if (!probe_astr_in(dst, s_dst) || !probe_abuf_out(buf, size, req)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (sec && !probe_astr_in(sec, s_sec)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr val;
    if (!query_file_log_impl(h, s_sec, s_dst, info, val)) return FALSE;
    if (!out_a(val, buf, size, req)) return FALSE;
    set_error(0);
    return TRUE;
}

/* ------------------------------------------------------------------ Compression Info, INF Lists & Queries */

enum : UINT { FILE_COMPRESSION_NONE = 0, FILE_COMPRESSION_WINLZA = 1, FILE_COMPRESSION_MSZIP = 2, FILE_COMPRESSION_NTCAB = 3 };
enum : UINT { SRCINFO_PATH = 1, SRCINFO_TAGFILE = 2, SRCINFO_DESCRIPTION = 3, SRCINFO_FLAGS = 4, SRCINFO_TAGFILE2 = 5 };
enum : UINT { DPROMPT_SUCCESS = 0, DPROMPT_CANCEL = 1, DPROMPT_SKIPFILE = 2, DPROMPT_BUFFERTOOSMALL = 3, DPROMPT_OUTOFMEMORY = 4 };
enum : DWORD { IDF_NOSKIP = 0x00000002 };
enum : DWORD { SPQ_FLAG_VALID = 0x0000000F };

#ifdef __x86_64__
#pragma pack(push, 8)
#else
#pragma pack(push, 1)
#endif
struct SP_ORIGINAL_FILE_INFO_A_ { DWORD cbSize; char OriginalInfName[MAX_PATH_]; char OriginalCatalogName[MAX_PATH_]; };
struct SP_ORIGINAL_FILE_INFO_W_ { DWORD cbSize; WCHAR OriginalInfName[MAX_PATH_]; WCHAR OriginalCatalogName[MAX_PATH_]; };
#pragma pack(pop)
static_assert(sizeof(SP_ORIGINAL_FILE_INFO_A_) == 524, "SP_ORIGINAL_FILE_INFO_A size");
static_assert(sizeof(SP_ORIGINAL_FILE_INFO_W_) == 1044, "SP_ORIGINAL_FILE_INFO_W size");

bool probe_compression_info(const ustr &src_in, ustr &actual_out, DWORD &src_sz, DWORD &dst_sz, UINT &comp_type, DWORD &err_out)
{
    std::vector<ustr> cands;
    cands.push_back(src_in);
    /* Windows compressed filename fallback: 3-char ext replaces last char (foo.dll -> foo.dl_/foo.dl$);
     * shorter extensions append _/$ (foo.a -> foo.a_/foo.a$); no extension appends ._/.$ (or _/$ if trailing dot) */
    size_t dot = src_in.find_last_of(u'.');
    size_t sep = src_in.find_last_of(u"\\/");
    if (dot != ustr::npos && (sep == ustr::npos || dot > sep)) {
        if (dot + 4 == src_in.size()) {
            ustr u1 = src_in; u1.back() = u'_'; cands.push_back(u1);
            ustr u2 = src_in; u2.back() = u'$'; cands.push_back(u2);
        } else {
            cands.push_back(src_in + u"_");
            cands.push_back(src_in + u"$");
        }
    } else {
        cands.push_back(src_in + u"._");
        cands.push_back(src_in + u".$");
    }

    int fd = -1;
    struct stat st{};
    ustr chosen;
    for (const ustr &c : cands) {
        char *u = tt_win_to_unix(u8(c).c_str());
        if (!u) continue;
        int f = tt_open_regular_ro(u, &st, true);
        free(u);
        if (f >= 0) { fd = f; chosen = c; break; }
    }
    if (fd < 0) { err_out = ERR_FILE_NOT_FOUND; return false; }
    uint64_t fsz = (st.st_size >= 0) ? (uint64_t)st.st_size : 0;
    src_sz = (fsz > 0xFFFFFFFFu) ? 0xFFFFFFFFu : (DWORD)fsz;
    dst_sz = src_sz;
    comp_type = FILE_COMPRESSION_NONE;
    actual_out = chosen;

    BYTE hdr[36] = {};
    ssize_t n = safe_read_fd(fd, hdr, sizeof hdr);
    static const BYTE kSzdd[8] = { 'S', 'Z', 'D', 'D', 0x88, 0xF0, 0x27, 0x33 };
    if (n >= 14 && memcmp(hdr, kSzdd, 8) == 0) {
        comp_type = FILE_COMPRESSION_WINLZA;
        uint32_t uncomp = 0;
        memcpy(&uncomp, hdr + 10, 4);
        dst_sz = uncomp;
    } else if (n >= 36 && memcmp(hdr, "MSCF", 4) == 0) {
        tt_cab cab;
        tt_cab_from_fd(cab, fd);
        if (cab.open() && !cab.files.empty()) {
            comp_type = FILE_COMPRESSION_MSZIP;   /* Windows reports MSZIP for all MSCF cabinets */
            dst_sz = cab.files[0].size;
        }
    }
    close(fd);
    err_out = 0;
    return true;
}

WINAPI BOOL tt_SetupGetFileCompressionInfoExW(const WCHAR *src, WCHAR *actual_buf, DWORD actual_len, DWORD *req_len,
                                              DWORD *src_sz, DWORD *dst_sz, UINT *comp_type)
{
    ustr s;
    if (!probe_wstr_in(src, s) ||
        (src_sz && !tt_mem_writable(src_sz, sizeof(DWORD))) ||
        (dst_sz && !tt_mem_writable(dst_sz, sizeof(DWORD))) ||
        (comp_type && !tt_mem_writable(comp_type, sizeof(UINT))) ||
        !probe_wbuf_out(actual_buf, actual_len, req_len)) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (s.empty()) { set_error(ERR_FILE_NOT_FOUND); return FALSE; }
    ustr actual;
    DWORD ssz = 0, dsz = 0, err = 0;
    UINT ct = 0;
    if (!probe_compression_info(s, actual, ssz, dsz, ct, err)) { set_error(err); return FALSE; }
    if (src_sz) *src_sz = ssz;
    if (dst_sz) *dst_sz = dsz;
    if (comp_type) *comp_type = ct;
    if (!actual_buf) {
        if (req_len) *req_len = (DWORD)actual.size() + 1;
        set_error(ERR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!out_w(actual, actual_buf, actual_len, req_len)) return FALSE;
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupGetFileCompressionInfoExA(const char *src, char *actual_buf, DWORD actual_len, DWORD *req_len,
                                              DWORD *src_sz, DWORD *dst_sz, UINT *comp_type)
{
    ustr s;
    if (!probe_astr_in(src, s) ||
        (src_sz && !tt_mem_writable(src_sz, sizeof(DWORD))) ||
        (dst_sz && !tt_mem_writable(dst_sz, sizeof(DWORD))) ||
        (comp_type && !tt_mem_writable(comp_type, sizeof(UINT))) ||
        !probe_abuf_out(actual_buf, actual_len, req_len)) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (s.empty()) { set_error(ERR_FILE_NOT_FOUND); return FALSE; }
    ustr actual;
    DWORD ssz = 0, dsz = 0, err = 0;
    UINT ct = 0;
    if (!probe_compression_info(s, actual, ssz, dsz, ct, err)) { set_error(err); return FALSE; }
    if (src_sz) *src_sz = ssz;
    if (dst_sz) *dst_sz = dsz;
    if (comp_type) *comp_type = ct;
    if (!actual_buf) {
        std::string a = u16_to_ansi(actual);
        if (req_len) *req_len = (DWORD)a.size() + 1;
        set_error(ERR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!out_a(actual, actual_buf, actual_len, req_len)) return FALSE;
    set_error(0);
    return TRUE;
}

WINAPI DWORD tt_SetupGetFileCompressionInfoW(const WCHAR *src, WCHAR **actual_out, DWORD *src_sz, DWORD *dst_sz, UINT *comp_type)
{
    ustr s;
    if (!probe_wstr_in(src, s) ||
        !actual_out || !tt_mem_writable(actual_out, sizeof(*actual_out)) ||
        !src_sz || !tt_mem_writable(src_sz, sizeof(DWORD)) ||
        !dst_sz || !tt_mem_writable(dst_sz, sizeof(DWORD)) ||
        !comp_type || !tt_mem_writable(comp_type, sizeof(UINT)))
        return ERR_INVALID_PARAMETER;
    if (s.empty()) { set_error(ERR_FILE_NOT_FOUND); return ERR_FILE_NOT_FOUND; }
    ustr actual;
    DWORD ssz = 0, dsz = 0, err = 0;
    UINT ct = 0;
    if (!probe_compression_info(s, actual, ssz, dsz, ct, err)) { set_error(err); return err; }
    size_t bytes = (actual.size() + 1) * sizeof(WCHAR);
    WCHAR *p = (WCHAR *)tt_LocalAlloc(0 /* LMEM_FIXED */, bytes);
    if (!p) return ERR_NOT_ENOUGH_MEMORY;
    memcpy(p, actual.c_str(), bytes);
    *actual_out = p;
    *src_sz = ssz;
    *dst_sz = dsz;
    *comp_type = ct;
    return 0;
}

WINAPI DWORD tt_SetupGetFileCompressionInfoA(const char *src, char **actual_out, DWORD *src_sz, DWORD *dst_sz, UINT *comp_type)
{
    ustr s;
    if (!probe_astr_in(src, s) ||
        !actual_out || !tt_mem_writable(actual_out, sizeof(*actual_out)) ||
        !src_sz || !tt_mem_writable(src_sz, sizeof(DWORD)) ||
        !dst_sz || !tt_mem_writable(dst_sz, sizeof(DWORD)) ||
        !comp_type || !tt_mem_writable(comp_type, sizeof(UINT)))
        return ERR_INVALID_PARAMETER;
    if (s.empty()) { set_error(ERR_FILE_NOT_FOUND); return ERR_FILE_NOT_FOUND; }
    ustr actual;
    DWORD ssz = 0, dsz = 0, err = 0;
    UINT ct = 0;
    if (!probe_compression_info(s, actual, ssz, dsz, ct, err)) { set_error(err); return err; }
    std::string a = u16_to_ansi(actual);
    char *p = (char *)tt_LocalAlloc(0, a.size() + 1);
    if (!p) return ERR_NOT_ENOUGH_MEMORY;
    memcpy(p, a.c_str(), a.size() + 1);
    *actual_out = p;
    *src_sz = ssz;
    *dst_sz = dsz;
    *comp_type = ct;
    return 0;
}

BOOL collect_inf_file_list(const ustr *dir_in, DWORD style, std::vector<ustr> &out, DWORD &post_err)
{
    post_err = 0;
    if (!(style & (INF_STYLE_OLDNT | INF_STYLE_WIN4)) || (style & ~(INF_STYLE_OLDNT | INF_STYLE_WIN4))) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (dir_in && dir_in->empty()) {
        set_error(ERR_PATH_NOT_FOUND);
        return FALSE;
    }
    ustr dir = dir_in ? full_path(*dir_in) : (windows_dir() + u"\\inf");
    ustr stripped = dir;
    while (stripped.size() > 3 && (stripped.back() == u'\\' || stripped.back() == u'/')) stripped.pop_back();
    char *udir = tt_win_to_unix(u8(stripped).c_str());
    if (!udir) { post_err = ERR_PATH_NOT_FOUND; return TRUE; }
    struct stat st;
    if (stat(udir, &st) == 0) {
        if (!S_ISDIR(st.st_mode)) {
            free(udir);
            set_error(ERR_DIRECTORY);
            return FALSE;
        }
    } else if (errno == ENOENT) {
        free(udir);
        post_err = ERR_PATH_NOT_FOUND;
        return TRUE;
    } else if (errno == ENOTDIR) {
        free(udir);
        set_error(ERR_DIRECTORY);
        return FALSE;
    }
    DIR *d = opendir(udir);
    int saved_errno = errno;
    free(udir);
    if (!d) {
        if (saved_errno == ENOENT) { post_err = ERR_PATH_NOT_FOUND; return TRUE; }
        set_error(saved_errno == ENOTDIR ? ERR_DIRECTORY : tt_errno_to_win(saved_errno));
        return FALSE;
    }
    struct dirent *de;
    int dfd = dirfd(d);
    while ((de = readdir(d))) {
        size_t nl = strlen(de->d_name);
        if (nl < 5 || strcasecmp(de->d_name + nl - 4, ".inf") != 0) continue;
        struct stat est;
        if (dfd < 0 || fstatat(dfd, de->d_name, &est, 0) != 0 || !S_ISREG(est.st_mode)) continue;
        WCHAR *wn = tt_u2w(de->d_name, -1);
        if (!wn) continue;
        ustr fname = wz(wn);
        free(wn);
        ustr fp = join(stripped, fname);
        DWORD err = 0;
        Inf *inf = parse_inf(fp, INF_STYLE_WIN4 | INF_STYLE_OLDNT, nullptr, err);
        DWORD fstyle = (inf && inf->style == INF_STYLE_WIN4) ? INF_STYLE_WIN4 : INF_STYLE_OLDNT;
        delete inf;
        if (fstyle & style) out.push_back(fname);
    }
    closedir(d);
    std::sort(out.begin(), out.end());
    return TRUE;
}

WINAPI BOOL tt_SetupGetInfFileListW(const WCHAR *dir, DWORD style, WCHAR *buf, DWORD size, DWORD *req)
{
    if (!probe_wbuf_out(buf, size, req)) return FALSE;
    ustr d;
    if (dir && !probe_wstr_in(dir, d)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    std::vector<ustr> files;
    DWORD post_err = 0;
    if (!collect_inf_file_list(dir ? &d : nullptr, style, files, post_err)) return FALSE;
    size_t total = 1u;
    for (const ustr &f : files) {
        if (!tt::checked_add(total, f.size(), &total) || !tt::checked_add(total, (size_t)1u, &total)) {
            set_error(ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
    }
    ustr msz;
    if (!tt::try_str_reserve(msz, total)) { set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (const ustr &f : files) { msz += f; msz.push_back(u'\0'); }
    msz.push_back(u'\0');
    DWORD req32 = (DWORD)msz.size();
    if (req && !tt_poke_copy(req, &req32, sizeof(req32))) { set_error(ERROR_NOACCESS); return FALSE; }
    if (!buf) { set_error(post_err); return TRUE; }
    if (size < msz.size()) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_poke_copy(buf, msz.data(), msz.size() * sizeof(WCHAR))) { set_error(ERROR_NOACCESS); return FALSE; }
    set_error(post_err);
    return TRUE;
}

WINAPI BOOL tt_SetupGetInfFileListA(const char *dir, DWORD style, char *buf, DWORD size, DWORD *req)
{
    if (!probe_abuf_out(buf, size, req)) return FALSE;
    ustr d;
    if (dir && !probe_astr_in(dir, d)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    std::vector<ustr> files;
    DWORD post_err = 0;
    if (!collect_inf_file_list(dir ? &d : nullptr, style, files, post_err)) return FALSE;
    std::string msz;
    for (const ustr &f : files) {
        std::string af = u16_to_ansi(f);
        size_t need = 0;
        if (!tt::checked_add(msz.size(), af.size(), &need) || !tt::checked_add(need, (size_t)2u, &need) ||
            !tt::try_str_reserve(msz, need)) {
            set_error(ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        msz += af;
        msz.push_back('\0');
    }
    if (!tt::try_str_reserve(msz, msz.size() + 1u)) { set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }
    msz.push_back('\0');
    DWORD req32 = (DWORD)msz.size();
    if (req && !tt_poke_copy(req, &req32, sizeof(req32))) { set_error(ERROR_NOACCESS); return FALSE; }
    if (!buf) { set_error(post_err); return TRUE; }
    if (size < msz.size()) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_poke_copy(buf, msz.data(), msz.size())) { set_error(ERROR_NOACCESS); return FALSE; }
    set_error(post_err);
    return TRUE;
}

BOOL get_source_file_location_impl(void *hinf, INFCONTEXT *ctx, const ustr *fname_in, UINT *src_id, ustr &subdir_out)
{
    auto hsp = inf_of(hinf);
    Inf *h = hsp.get();
    if (!h) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!src_id || !tt_mem_writable(src_id, sizeof(UINT))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr fname;
    if (ctx) {
        if (!tt_mem_readable(ctx, sizeof(INFCONTEXT))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
        WCHAR b[MAX_PATH_] = {};
        if (tt_SetupGetStringFieldW(ctx, 1, b, MAX_PATH_, nullptr) && *b) fname = wz(b);
    } else if (fname_in) {
        fname = *fname_in;
    } else {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (fname.empty()) { set_error(E_LINE_NOT_FOUND); return FALSE; }
    INFCONTEXT c;
    if (!find_decorated(h, u"SourceDisksFiles", fname, &c)) { set_error(E_LINE_NOT_FOUND); return FALSE; }
    INT id = 0;
    if (!tt_SetupGetIntField(&c, 1, &id)) { set_error(ERR_INVALID_DATA); return FALSE; }
    *src_id = (UINT)id;
    WCHAR b[MAX_PATH_] = {};
    if (tt_SetupGetStringFieldW(&c, 2, b, MAX_PATH_, nullptr)) subdir_out = wz(b);
    else subdir_out.clear();
    return TRUE;
}

WINAPI BOOL tt_SetupGetSourceFileLocationW(void *hinf, INFCONTEXT *ctx, const WCHAR *fname, UINT *src_id,
                                           WCHAR *buf, DWORD size, DWORD *req)
{
    if (!probe_wbuf_out(buf, size, req)) return FALSE;
    ustr fn;
    if (fname && !probe_wstr_in(fname, fn)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr subdir;
    if (!get_source_file_location_impl(hinf, ctx, fname ? &fn : nullptr, src_id, subdir)) return FALSE;
    if (!out_w(subdir, buf, size, req)) return FALSE;
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupGetSourceFileLocationA(void *hinf, INFCONTEXT *ctx, const char *fname, UINT *src_id,
                                           char *buf, DWORD size, DWORD *req)
{
    if (!probe_abuf_out(buf, size, req)) return FALSE;
    ustr fn;
    if (fname && !probe_astr_in(fname, fn)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr subdir;
    if (!get_source_file_location_impl(hinf, ctx, fname ? &fn : nullptr, src_id, subdir)) return FALSE;
    if (!out_a(subdir, buf, size, req)) return FALSE;
    set_error(0);
    return TRUE;
}

BOOL get_source_info_impl(void *hinf, UINT src_id, UINT info, ustr &val_out)
{
    auto hsp = inf_of(hinf);
    Inf *h = hsp.get();
    if (!h) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    DWORD field_idx = 0;
    switch (info) {
    case SRCINFO_DESCRIPTION: field_idx = 1; break;
    case SRCINFO_TAGFILE: case SRCINFO_TAGFILE2: field_idx = 2; break;
    case SRCINFO_PATH: field_idx = 4; break;
    default: set_error(ERR_INVALID_PARAMETER); return FALSE;
    }
    INFCONTEXT c;
    ustr key = msi::itos((long long)src_id);
    if (!find_decorated(h, u"SourceDisksNames", key, &c)) { set_error(E_LINE_NOT_FOUND); return FALSE; }
    WCHAR b[MAX_PATH_] = {};
    if (tt_SetupGetStringFieldW(&c, field_idx, b, MAX_PATH_, nullptr)) val_out = wz(b);
    else val_out.clear();
    return TRUE;
}

WINAPI BOOL tt_SetupGetSourceInfoW(void *hinf, UINT src_id, UINT info, WCHAR *buf, DWORD size, DWORD *req)
{
    if (!probe_wbuf_out(buf, size, req)) return FALSE;
    ustr val;
    if (!get_source_info_impl(hinf, src_id, info, val)) return FALSE;
    if (!out_w(val, buf, size, req)) return FALSE;
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupGetSourceInfoA(void *hinf, UINT src_id, UINT info, char *buf, DWORD size, DWORD *req)
{
    if (!probe_abuf_out(buf, size, req)) return FALSE;
    ustr val;
    if (!get_source_info_impl(hinf, src_id, info, val)) return FALSE;
    if (!out_a(val, buf, size, req)) return FALSE;
    set_error(0);
    return TRUE;
}

BOOL get_target_path_impl(void *hinf, INFCONTEXT *ctx, const ustr *sec_in, ustr &out_path)
{
    auto hsp = inf_of(hinf);
    Inf *h = hsp.get();
    if (!h) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    ustr sec;
    if (ctx) {
        if (!tt_mem_readable(ctx, sizeof(INFCONTEXT))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
        InfCtxPin cf = ctx_file(ctx);
        if (!cf) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
        if (cf.c.Section < cf->sections.size()) sec = cf->sections[cf.c.Section].name;
    } else if (sec_in) {
        sec = *sec_in;
    }
    out_path = dest_dir(h, sec);
    return TRUE;
}

WINAPI BOOL tt_SetupGetTargetPathW(void *hinf, INFCONTEXT *ctx, const WCHAR *sec, WCHAR *buf, DWORD size, DWORD *req)
{
    if (!probe_wbuf_out(buf, size, req)) return FALSE;
    ustr s;
    if (sec && !probe_wstr_in(sec, s)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr path;
    if (!get_target_path_impl(hinf, ctx, sec ? &s : nullptr, path)) return FALSE;
    if (!out_w(path, buf, size, req)) return FALSE;
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupGetTargetPathA(void *hinf, INFCONTEXT *ctx, const char *sec, char *buf, DWORD size, DWORD *req)
{
    if (!probe_abuf_out(buf, size, req)) return FALSE;
    ustr s;
    if (sec && !probe_astr_in(sec, s)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr path;
    if (!get_target_path_impl(hinf, ctx, sec ? &s : nullptr, path)) return FALSE;
    if (!out_a(path, buf, size, req)) return FALSE;
    set_error(0);
    return TRUE;
}

bool query_orig_file_info_impl(const SP_INF_INFORMATION *info, UINT index, const void *alt, ustr &orig_inf, ustr &orig_cat)
{
    if (!info || !tt_mem_readable(info, 8)) { set_error(ERR_INVALID_PARAMETER); return false; }
    WORD arch = TT_64 ? 9 /* AMD64 */ : 0 /* INTEL */;
    if (alt) {
        if (!tt_mem_readable(alt, 4)) { set_error(ERR_INVALID_USER_BUFFER); return false; }
        DWORD cb = 0; memcpy(&cb, alt, 4);
        if (cb != sizeof(SP_ALTPLATFORM_INFO_V1_) && cb != sizeof(SP_ALTPLATFORM_INFO_V2_)) {
            set_error(ERR_INVALID_USER_BUFFER);
            return false;
        }
        if (!tt_mem_readable(alt, cb)) { set_error(ERR_INVALID_USER_BUFFER); return false; }
        SP_ALTPLATFORM_INFO_V1_ v1; memcpy(&v1, alt, sizeof(v1));
        arch = v1.ProcessorArchitecture;
    }
    DWORD count = 0;
    memcpy(&count, (const BYTE *)info + 4, 4);
    if (index >= count) { set_error(ERR_INVALID_PARAMETER); return false; }
    size_t rec_off = 0;
    uintptr_t base = (uintptr_t)info, rec_addr = 0, po_addr = 0, vo_addr = 0;
    if (!tt::checked_mul((size_t)index, (size_t)8, &rec_off) ||
        !tt::checked_add(rec_off, (size_t)8, &rec_off) ||
        !tt::checked_add(base, (uintptr_t)rec_off, &rec_addr) ||
        !tt_mem_readable((const void *)rec_addr, 8)) {
        set_error(ERR_INVALID_PARAMETER);
        return false;
    }
    DWORD po = 0, vo = 0;
    memcpy(&po, (const void *)rec_addr, 4);
    memcpy(&vo, (const BYTE *)rec_addr + 4, 4);
    if (!tt::checked_add(base, (uintptr_t)po, &po_addr) ||
        !tt::checked_add(base, (uintptr_t)vo, &vo_addr)) {
        set_error(ERR_INVALID_PARAMETER);
        return false;
    }
    const WCHAR *pw = (const WCHAR *)po_addr;
    ustr pw_snap;
    if (!probe_wstr_in(pw, pw_snap)) {
        set_error(ERR_INVALID_PARAMETER);
        return false;
    }
    orig_inf = base_of(pw_snap);
    {
        tt::SysvScopedLock lk(g_oem_orig_mu);
        auto it = g_oem_orig_inf.find(u8(fold(orig_inf)));
        if (it != g_oem_orig_inf.end()) orig_inf = it->second;
    }
    orig_cat.clear();
    ustr cat_arch;
    if (arch == 9) cat_arch = u"CatalogFile.NTamd64";
    else if (arch == 0) cat_arch = u"CatalogFile.NTx86";
    else if (arch == 6) cat_arch = u"CatalogFile.NTia64";
    else if (arch == 12) cat_arch = u"CatalogFile.NTarm64";
    ustr cat_nt = u"CatalogFile.NT";
    ustr cat_plain = u"CatalogFile";
    ustr found_arch, found_nt, found_plain;
    const WCHAR *e = (const WCHAR *)vo_addr;
    for (;;) {
        ustr kv;
        if (!probe_wstr_in(e, kv)) {
            set_error(ERR_INVALID_PARAMETER);
            return false;
        }
        if (kv.empty()) break;
        size_t eq = kv.find(u'=');
        if (eq != ustr::npos) {
            ustr k = kv.substr(0, eq), val = kv.substr(eq + 1);
            if (!cat_arch.empty() && ieq(k, cat_arch)) found_arch = val;
            else if (ieq(k, cat_nt)) found_nt = val;
            else if (ieq(k, cat_plain)) found_plain = val;
        }
        e += kv.size() + 1;
    }
    if (!found_arch.empty()) orig_cat = found_arch;
    else if (!found_nt.empty()) orig_cat = found_nt;
    else orig_cat = found_plain;
    return true;
}

WINAPI BOOL tt_SetupQueryInfOriginalFileInformationW(const SP_INF_INFORMATION *info, UINT index, void *alt, SP_ORIGINAL_FILE_INFO_W_ *out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) { set_error(ERR_INVALID_USER_BUFFER); return FALSE; }
    if (out->cbSize != sizeof(*out)) { set_error(ERR_INVALID_USER_BUFFER); return FALSE; }
    ustr oi, oc;
    if (!query_orig_file_info_impl(info, index, alt, oi, oc)) return FALSE;
    memset(out->OriginalInfName, 0, sizeof(out->OriginalInfName));
    memset(out->OriginalCatalogName, 0, sizeof(out->OriginalCatalogName));
    size_t ni = oi.size() < MAX_PATH_ - 1 ? oi.size() : MAX_PATH_ - 1;
    size_t nc = oc.size() < MAX_PATH_ - 1 ? oc.size() : MAX_PATH_ - 1;
    if (ni) memcpy(out->OriginalInfName, oi.data(), ni * sizeof(WCHAR));
    if (nc) memcpy(out->OriginalCatalogName, oc.data(), nc * sizeof(WCHAR));
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupQueryInfOriginalFileInformationA(const SP_INF_INFORMATION *info, UINT index, void *alt, SP_ORIGINAL_FILE_INFO_A_ *out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) { set_error(ERR_INVALID_USER_BUFFER); return FALSE; }
    if (out->cbSize != sizeof(*out)) { set_error(ERR_INVALID_USER_BUFFER); return FALSE; }
    ustr oi, oc;
    if (!query_orig_file_info_impl(info, index, alt, oi, oc)) return FALSE;
    std::string ai = u16_to_ansi(oi), ac = u16_to_ansi(oc);
    memset(out->OriginalInfName, 0, sizeof(out->OriginalInfName));
    memset(out->OriginalCatalogName, 0, sizeof(out->OriginalCatalogName));
    size_t ni = ai.size() < MAX_PATH_ - 1 ? ai.size() : MAX_PATH_ - 1;
    size_t nc = ac.size() < MAX_PATH_ - 1 ? ac.size() : MAX_PATH_ - 1;
    if (ni) memcpy(out->OriginalInfName, ai.data(), ni);
    if (nc) memcpy(out->OriginalCatalogName, ac.data(), nc);
    set_error(0);
    return TRUE;
}

/* SetupInstallFile / SetupInstallFileEx */
BOOL install_file_ex_impl(void *hinf, INFCONTEXT *ctx, bool wide, const void *sf, const void *sr,
                          const void *dst, DWORD copy_style, file_cb cb, void *cb_ctx, BOOL *in_use)
{
    struct InstallFileState {
        SetupRefPtr<Inf> hsp;
        ustr s_sf, s_sr, dst_name, src_file, src_path, dst_path, copy_src, delayed_tmp;
    };
    InstallFileState *st = new (std::nothrow) InstallFileState();
    if (!st) { set_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo st_undo(st, [](void *p) { delete static_cast<InstallFileState *>(p); });
    auto finish = [&](BOOL ret) -> BOOL {
        st_undo.end();
        delete st;
        return ret;
    };
    auto probe_str = [&](const void *p, ustr &out) -> bool {
        return wide ? probe_wstr_in((const WCHAR *)p, out) : probe_astr_in((const char *)p, out);
    };
    if (!probe_str(dst, st->dst_name)) { set_error(ERR_INVALID_PARAMETER); return finish(FALSE); }
    if (sf && !probe_str(sf, st->s_sf)) { set_error(ERR_INVALID_PARAMETER); return finish(FALSE); }
    if (sr && !probe_str(sr, st->s_sr)) { set_error(ERR_INVALID_PARAMETER); return finish(FALSE); }
    if (in_use) {
        BOOL z = FALSE;
        if (!tt_poke_copy(in_use, &z, sizeof z)) { set_error(ERR_INVALID_PARAMETER); return finish(FALSE); }
    }
    if (st->dst_name.empty()) { set_error(ERR_INVALID_PARAMETER); return finish(FALSE); }
    if (cb && !file_cb_readable(cb, cb_ctx)) { set_error(ERR_INVALID_PARAMETER); return finish(FALSE); }
    st->hsp = hinf ? inf_of(hinf) : nullptr;
    Inf *h = st->hsp.get();
    if (hinf && !h) { set_error(ERR_INVALID_HANDLE); return finish(FALSE); }

    if (sf && !st->s_sf.empty()) {
        st->src_file = st->s_sf;
    } else if (ctx) {
        if (!tt_mem_readable(ctx, sizeof(INFCONTEXT))) { set_error(ERR_INVALID_PARAMETER); return finish(FALSE); }
        WCHAR b[MAX_PATH_] = {};
        if (tt_SetupGetStringFieldW(ctx, 2, b, MAX_PATH_, nullptr) && *b) st->src_file = wz(b);
        else if (tt_SetupGetStringFieldW(ctx, 1, b, MAX_PATH_, nullptr) && *b) st->src_file = wz(b);
    }
    if (st->src_file.empty()) { set_error(ERR_INVALID_PARAMETER); return finish(FALSE); }

    if (copy_style & SP_COPY_SOURCE_ABSOLUTE) {
        st->src_path = st->src_file;
    } else {
        ustr root = (sr && !st->s_sr.empty()) ? st->s_sr : (h ? dir_of(h->path) : ustr());
        if (!(copy_style & SP_COPY_SOURCEPATH_ABSOLUTE) && h) {
            SourceInfo si = source_info(h, st->src_file);
            if (si.found && !si.subdir.empty()) root = join(root, si.subdir);
        }
        st->src_path = join(root, st->src_file);
    }
    bool dst_abs = (st->dst_name.size() >= 2 && st->dst_name[1] == u':') ||
                   (!st->dst_name.empty() && (st->dst_name[0] == u'\\' || st->dst_name[0] == u'/'));
    if (h && !dst_abs) {
        ustr sec;
        if (ctx && tt_mem_readable(ctx, sizeof(INFCONTEXT))) {
            InfCtxPin ci = ctx_file(ctx);
            if (ci && ci.c.Section < ci->sections.size()) sec = ci->sections[ci.c.Section].name;
        }
        st->dst_path = full_path(join(dest_dir(h, sec), st->dst_name));
    } else {
        st->dst_path = full_path(st->dst_name);
    }

    /* Invoke optional callback strictly outside any mutex */
    FILEPATHS_W fp = { wc(st->dst_path), wc(st->src_path), 0, 0 };
    if (cb) {
        UINT r = call_file_cb(cb, cb_ctx, SPFILENOTIFY_STARTCOPY, (UINT_PTR)&fp, FILEOP_COPY);
        if (r == FILEOP_ABORT) { set_error(ERR_CANCELLED); return finish(FALSE); }
        if (r == FILEOP_SKIP) { set_error(0); return finish(TRUE); }
    }
    BOOL ok = FALSE;
    DWORD err = 0;
    if (!in_drive_c(st->dst_path, true)) {
        err = ERR_ACCESS_DENIED;
    } else if (!exists(st->dst_path) && (copy_style & SP_COPY_REPLACEONLY)) {
        /* Windows returns FALSE with ERROR_SUCCESS when SP_COPY_REPLACEONLY skips a missing destination */
        if (cb) call_file_cb(cb, cb_ctx, SPFILENOTIFY_ENDCOPY, (UINT_PTR)&fp, 0);
        set_error(0);
        return finish(FALSE);
    } else {
        make_dirs(dir_of(st->dst_path));
        st->copy_src = st->src_path;
        UINT ct = FILE_COMPRESSION_NONE;
        if (!(copy_style & 0x10 /* SP_COPY_NODECOMP */)) {
            ustr actual;
            DWORD ssz = 0, dsz = 0, perr = 0;
            if (probe_compression_info(st->src_path, actual, ssz, dsz, ct, perr)) st->copy_src = actual;
        }
        if (ct != FILE_COMPRESSION_NONE) {
            bool there = exists(st->dst_path);
            if ((there && (copy_style & (SP_COPY_NOOVERWRITE | SP_COPY_FORCE_NOOVERWRITE))) ||
                (!there && (copy_style & SP_COPY_REPLACEONLY))) {
                ok = TRUE;
            } else {
                DWORD dc = decompress_or_copy(st->copy_src, st->dst_path, &ct);
                if (dc == 0) {
                    if (copy_style & SP_COPY_DELETESOURCE) guarded_delete(st->copy_src);
                    ok = TRUE;
                } else {
                    err = dc;
                }
            }
        } else {
            ok = do_copy(st->copy_src, st->dst_path, copy_style, &st->delayed_tmp);
            if (!ok) err = last_error();
            else if (!st->delayed_tmp.empty()) {
                if (in_use) {
                    BOOL t = TRUE;
                    (void)tt_poke_copy(in_use, &t, sizeof t);
                }
                if (cb) {
                    FILEPATHS_W dp = { wc(st->dst_path), wc(st->delayed_tmp), 0, FILEOP_COPY };
                    call_file_cb(cb, cb_ctx, SPFILENOTIFY_FILEOPDELAYED, (UINT_PTR)&dp, 0);
                }
            }
        }
    }
    fp.Win32Error = ok ? 0 : err;
    if (cb) call_file_cb(cb, cb_ctx, SPFILENOTIFY_ENDCOPY, (UINT_PTR)&fp, 0);
    set_error(ok ? 0 : (err ? err : ERR_INVALID_DATA));
    return finish(ok);
}

WINAPI BOOL tt_SetupInstallFileExW(void *hinf, INFCONTEXT *ctx, const WCHAR *sf, const WCHAR *sr, const WCHAR *dst,
                                   DWORD style, file_cb cb, void *cb_ctx, BOOL *in_use)
{
    return install_file_ex_impl(hinf, ctx, true, sf, sr, dst, style, cb, cb_ctx, in_use);
}

WINAPI BOOL tt_SetupInstallFileExA(void *hinf, INFCONTEXT *ctx, const char *sf, const char *sr, const char *dst,
                                   DWORD style, file_cb cb, void *cb_ctx, BOOL *in_use)
{
    WtoA w = { cb, cb_ctx };
    return install_file_ex_impl(hinf, ctx, false, sf, sr, dst, style,
                                cb ? wtoa_cb : nullptr, cb ? &w : nullptr, in_use);
}

WINAPI BOOL tt_SetupInstallFileW(void *hinf, INFCONTEXT *ctx, const WCHAR *sf, const WCHAR *sr, const WCHAR *dst,
                                 DWORD style, file_cb cb, void *cb_ctx)
{
    return tt_SetupInstallFileExW(hinf, ctx, sf, sr, dst, style, cb, cb_ctx, nullptr);
}

WINAPI BOOL tt_SetupInstallFileA(void *hinf, INFCONTEXT *ctx, const char *sf, const char *sr, const char *dst,
                                 DWORD style, file_cb cb, void *cb_ctx)
{
    return tt_SetupInstallFileExA(hinf, ctx, sf, sr, dst, style, cb, cb_ctx, nullptr);
}

/* SetupInstallServicesFromInfSectionA/W: processes AddService & DelService directives via SCM */
BOOL install_services_impl(void *hinf, const ustr &section, DWORD flags)
{
    (void)flags;
    auto hsp = inf_of(hinf);
    Inf *h = hsp.get();
    if (!h) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (section.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!inf_has_section(h, section)) { set_error(E_SECTION_NOT_FOUND); return FALSE; }

    typedef HANDLE (WINAPI *oscm_t)(const WCHAR *, const WCHAR *, DWORD);
    typedef HANDLE (WINAPI *cs_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD, DWORD,
                                  const WCHAR *, const WCHAR *, DWORD *, const WCHAR *, const WCHAR *, const WCHAR *);
    typedef HANDLE (WINAPI *os_t)(HANDLE, const WCHAR *, DWORD);
    typedef BOOL (WINAPI *ds_t)(HANDLE);
    typedef BOOL (WINAPI *ss_t)(HANDLE, DWORD, const WCHAR **);
    typedef BOOL (WINAPI *csh_t)(HANDLE);

    auto open_scm = adv<oscm_t>("OpenSCManagerW");
    auto create_svc = adv<cs_t>("CreateServiceW");
    auto open_svc = adv<os_t>("OpenServiceW");
    auto del_svc = adv<ds_t>("DeleteService");
    auto start_svc = adv<ss_t>("StartServiceW");
    auto close_svc = adv<csh_t>("CloseServiceHandle");

    HANDLE scm = open_scm ? open_scm(nullptr, nullptr, 0xF003F /* SC_MANAGER_ALL_ACCESS */) : nullptr;

    INFCONTEXT c;
    if (!find_first(h, section, nullptr, &c)) {
        if (scm && close_svc) close_svc(scm);
        set_error(E_SECTION_NOT_FOUND);
        return FALSE;
    }
    ustr del_key = u"DelService", add_key = u"AddService";
    if (scm && find_first(h, section, &del_key, &c)) {
        do {
            WCHAR sname[MAX_PATH_] = {};
            if (tt_SetupGetStringFieldW(&c, 1, sname, MAX_PATH_, nullptr) && *sname) {
                if (HANDLE s = open_svc(scm, sname, 0x10000 /* DELETE */)) {
                    del_svc(s);
                    close_svc(s);
                }
            }
        } while (tt_SetupFindNextMatchLineW(&c, wc(del_key), &c));
    }

    if (find_first(h, section, &add_key, &c)) {
        do {
            WCHAR sname[MAX_PATH_] = {}, ssec[MAX_PATH_] = {};
            INT add_flags = 0;
            tt_SetupGetIntField(&c, 2, &add_flags);
            if (!tt_SetupGetStringFieldW(&c, 1, sname, MAX_PATH_, nullptr) || !*sname) {
                /* Empty service name (e.g. AddService=,2) represents a NULL driver */
                continue;
            }
            if (!tt_SetupGetStringFieldW(&c, 3, ssec, MAX_PATH_, nullptr) || !*ssec) {
                if (scm && close_svc) close_svc(scm);
                set_error(E_BAD_SERVICE_INSTALLSECT);
                return FALSE;
            }
            ustr sec_name = wz(ssec);
            if (!inf_has_section(h, sec_name)) {
                if (scm && close_svc) close_svc(scm);
                set_error(E_BAD_SERVICE_INSTALLSECT);
                return FALSE;
            }
            INFCONTEXT sc;
            INT stype = 0, start_t = 0, err_ctl = 0;
            WCHAR disp[MAX_PATH_] = {}, bin[MAX_PATH_] = {}, grp[MAX_PATH_] = {};
            ustr k;
            k = u"ServiceType"; bool got_type = find_first(h, sec_name, &k, &sc) && tt_SetupGetIntField(&sc, 1, &stype);
            k = u"StartType"; bool got_start = find_first(h, sec_name, &k, &sc) && tt_SetupGetIntField(&sc, 1, &start_t);
            k = u"ErrorControl"; bool got_err = find_first(h, sec_name, &k, &sc) && tt_SetupGetIntField(&sc, 1, &err_ctl);
            k = u"ServiceBinary"; bool got_bin = find_first(h, sec_name, &k, &sc) && tt_SetupGetStringFieldW(&sc, 1, bin, MAX_PATH_, nullptr) && bin[0];
            if (!got_type || !got_start || !got_err || !got_bin) {
                if (scm && close_svc) close_svc(scm);
                set_error(E_BAD_SERVICE_INSTALLSECT);
                return FALSE;
            }
            k = u"DisplayName"; if (find_first(h, sec_name, &k, &sc)) tt_SetupGetStringFieldW(&sc, 1, disp, MAX_PATH_, nullptr);
            k = u"LoadOrderGroup"; if (find_first(h, sec_name, &k, &sc)) tt_SetupGetStringFieldW(&sc, 1, grp, MAX_PATH_, nullptr);
            if (scm) {
                if (HANDLE s = create_svc(scm, sname, disp[0] ? disp : sname, 0xF01FF,
                                          (DWORD)stype, (DWORD)start_t, (DWORD)err_ctl,
                                          bin[0] ? bin : nullptr, grp[0] ? grp : nullptr,
                                          nullptr, nullptr, nullptr, nullptr)) {
                    if ((add_flags & 0x800 /* SPSVCINST_STARTSERVICE */) && start_svc)
                        start_svc(s, 0, nullptr);
                    close_svc(s);
                }
            }
        } while (tt_SetupFindNextMatchLineW(&c, wc(add_key), &c));
    }

    if (scm && close_svc) close_svc(scm);
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupInstallServicesFromInfSectionW(void *hinf, const WCHAR *section, DWORD flags)
{
    ustr s;
    if (!probe_wstr_in(section, s)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return install_services_impl(hinf, s, flags);
}

WINAPI BOOL tt_SetupInstallServicesFromInfSectionA(void *hinf, const char *section, DWORD flags)
{
    ustr s;
    if (!probe_astr_in(section, s)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return install_services_impl(hinf, s, flags);
}

/* InstallHinfSection: "<section> <reboot-mode> <inf-path>" */
void install_hinf_section_impl(HANDLE hwnd, const ustr &cmdline)
{
    size_t i = 0;
    while (i < cmdline.size() && is_space(cmdline[i])) i++;
    size_t s0 = i;
    while (i < cmdline.size() && !is_space(cmdline[i])) i++;
    ustr section = cmdline.substr(s0, i - s0);
    while (i < cmdline.size() && is_space(cmdline[i])) i++;
    while (i < cmdline.size() && !is_space(cmdline[i])) i++; /* skip reboot mode */
    while (i < cmdline.size() && is_space(cmdline[i])) i++;
    ustr inf_path = cmdline.substr(i);
    while (!inf_path.empty() && is_space(inf_path.back())) inf_path.pop_back();
    if (section.empty() || inf_path.empty()) return;

    void *h = open_inf(inf_path, INF_STYLE_WIN4 | INF_STYLE_OLDNT, nullptr);
    if (h == (void *)-1) return;
    void *ctx = tt_SetupInitDefaultQueueCallback(hwnd);
    ustr actual_sec = section;
    size_t ext_pos = 0;
    bool has_ext = false;
    resolve_actual_section(h, section, nullptr, actual_sec, ext_pos, has_ext);
    ustr src_root = dir_of(full_path(inf_path));
    UINT flags = SPINST_FILES | SPINST_REGISTRY | SPINST_REGSVR | SPINST_UNREGSVR | SPINST_PROFILEITEMS |
                 SPINST_INI2REG | SPINST_BITREG | SPINST_COPYINF;
    install_section(hwnd, h, actual_sec, flags, nullptr, src_root, SP_COPY_NEWER_OR_SAME,
                    tt_SetupDefaultQueueCallbackW, ctx);
    auto hisp = inf_of(h);
    Inf *hi = hisp.get();
    std::vector<ustr> inc_files, need_secs;
    if (hi) {
        each_value(hi, actual_sec, u"Include", [&](const ustr &v) { inc_files.push_back(v); return TRUE; });
        each_value(hi, actual_sec, u"Needs", [&](const ustr &v) { need_secs.push_back(v); return TRUE; });
    }
    std::vector<void *> inc_handles;
    for (const ustr &inc : inc_files) {
        void *ih = open_inf(inc, INF_STYLE_WIN4 | INF_STYLE_OLDNT, nullptr);
        if (ih == (void *)-1) ih = open_inf(join(src_root, inc), INF_STYLE_WIN4 | INF_STYLE_OLDNT, nullptr);
        if (ih != (void *)-1) inc_handles.push_back(ih);
    }
    if (!need_secs.empty()) {
        for (const ustr &ns : need_secs) {
            if (hi && inf_has_section(hi, ns))
                install_section(hwnd, h, ns, flags, nullptr, src_root, SP_COPY_NEWER_OR_SAME, tt_SetupDefaultQueueCallbackW, ctx);
            else {
                for (void *ih : inc_handles) {
                    auto ihsp = inf_of(ih);
                    if (inf_has_section(ihsp.get(), ns)) {
                        install_section(hwnd, ih, ns, flags, nullptr, src_root, SP_COPY_NEWER_OR_SAME, tt_SetupDefaultQueueCallbackW, ctx);
                        break;
                    }
                }
            }
        }
    } else {
        for (void *ih : inc_handles) {
            auto ihsp = inf_of(ih);
            if (inf_has_section(ihsp.get(), actual_sec))
                install_section(hwnd, ih, actual_sec, flags, nullptr, src_root, SP_COPY_NEWER_OR_SAME, tt_SetupDefaultQueueCallbackW, ctx);
        }
    }
    for (void *ih : inc_handles) tt_SetupCloseInfFile(ih);
    ustr svc_sec = actual_sec + u".Services";
    if (inf_has_section(hi, svc_sec)) install_services_impl(h, svc_sec, 0);
    else if (has_ext && inf_has_section(hi, section + u".Services")) install_services_impl(h, section + u".Services", 0);
    tt_SetupTermDefaultQueueCallback(ctx);
    tt_SetupCloseInfFile(h);
}

static bool valid_opt_hwnd(HANDLE hwnd)
{
    if (!hwnd) return true;
    auto is_win = (BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("user32", "IsWindow");
    if (is_win && !is_win(hwnd)) { set_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */); return false; }
    return true;
}

WINAPI void tt_InstallHinfSectionW(HANDLE hwnd, HANDLE hinst, const WCHAR *cmdline, INT show)
{
    (void)hinst; (void)show;
    if (!valid_opt_hwnd(hwnd)) return;
    ustr c;
    if (!probe_wstr_in(cmdline, c)) return;
    install_hinf_section_impl(hwnd, c);
}

WINAPI void tt_InstallHinfSectionA(HANDLE hwnd, HANDLE hinst, const char *cmdline, INT show)
{
    (void)hinst; (void)show;
    ustr c;
    if (!probe_astr_in(cmdline, c)) return;
    install_hinf_section_impl(hwnd, c);
}

WINAPI void *tt_SetupOpenMasterInf(void)
{
    return open_inf(u"layout.inf", INF_STYLE_WIN4 | INF_STYLE_OLDNT, nullptr);
}

std::atomic<bool> g_non_interactive_mode{false};

WINAPI BOOL tt_SetupGetNonInteractiveMode(void)
{
    return g_non_interactive_mode.load(std::memory_order_acquire) ? TRUE : FALSE;
}

WINAPI BOOL tt_SetupSetNonInteractiveMode(BOOL flag)
{
    bool prev = g_non_interactive_mode.exchange(flag != FALSE, std::memory_order_acq_rel);
    return prev ? TRUE : FALSE;
}

WINAPI BOOL tt_SetupGetFileQueueFlags(void *h, DWORD *flags_out)
{
    bool out_ok = flags_out && tt_mem_writable(flags_out, sizeof(DWORD));
    auto q = queue_of(h);
    if (!q) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!out_ok) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    *flags_out = q->flags.load(std::memory_order_acquire);
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupSetFileQueueFlags(void *h, DWORD mask, DWORD flags)
{
    if (mask & ~SPQ_FLAG_VALID) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    auto q = queue_of(h);
    if (!q) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    tt::SysvScopedLock ql(q->mu);
    DWORD cur = q->flags.load(std::memory_order_relaxed);
    q->flags.store((cur & ~mask) | (flags & mask), std::memory_order_release);
    set_error(0);
    return TRUE;
}

WINAPI INT tt_SetupPromptReboot(void *q, HANDLE owner, BOOL scan_only)
{
    (void)owner;
    if (!q) {
        if (scan_only) { set_error(ERR_INVALID_PARAMETER); return -1; }
        set_error(0);
        return 0;
    }
    auto rq = queue_of(q);
    if (!rq) { set_error(ERR_INVALID_HANDLE); return -1; }
    set_error(0);
    return (INT)rq->reboot_flags.load(std::memory_order_acquire);
}

WINAPI UINT tt_SetupCopyErrorW(HANDLE hwnd, const WCHAR *title, const WCHAR *disk, const WCHAR *src_path,
                               const WCHAR *src_file, const WCHAR *dst_file, UINT win32_err, DWORD style,
                               WCHAR *path_buf, DWORD path_len, DWORD *path_req)
{
    (void)title; (void)disk; (void)dst_file; (void)win32_err; (void)style;
    if (!valid_opt_hwnd(hwnd)) return DPROMPT_CANCEL;
    if (!src_path || !src_file || !tt_mem_readable(src_path, sizeof(WCHAR)) || !tt_mem_readable(src_file, sizeof(WCHAR))) {
        set_error(ERR_INVALID_PARAMETER);
        return DPROMPT_CANCEL;
    }
    if (!probe_wbuf_out(path_buf, path_len, path_req)) return DPROMPT_CANCEL;
    return DPROMPT_CANCEL;
}

WINAPI UINT tt_SetupCopyErrorA(HANDLE hwnd, const char *title, const char *disk, const char *src_path,
                               const char *src_file, const char *dst_file, UINT win32_err, DWORD style,
                               char *path_buf, DWORD path_len, DWORD *path_req)
{
    (void)title; (void)disk; (void)dst_file; (void)win32_err; (void)style;
    if (!valid_opt_hwnd(hwnd)) return DPROMPT_CANCEL;
    if (!src_path || !src_file || !tt_mem_readable(src_path, 1) || !tt_mem_readable(src_file, 1)) {
        set_error(ERR_INVALID_PARAMETER);
        return DPROMPT_CANCEL;
    }
    if (!probe_abuf_out(path_buf, path_len, path_req)) return DPROMPT_CANCEL;
    return DPROMPT_CANCEL;
}

WINAPI UINT tt_SetupDeleteErrorW(HANDLE hwnd, const WCHAR *title, const WCHAR *file, UINT win32_err, DWORD style)
{
    (void)title;
    if (!valid_opt_hwnd(hwnd)) return 0 /* DPROMPT_SUCCESS */;
    if (!file || !tt_mem_readable(file, sizeof(WCHAR))) { set_error(ERR_INVALID_PARAMETER); return DPROMPT_CANCEL; }
    if ((win32_err == ERR_FILE_NOT_FOUND || win32_err == ERR_PATH_NOT_FOUND) && !(style & IDF_NOSKIP))
        return DPROMPT_SKIPFILE;
    return DPROMPT_CANCEL;
}

WINAPI UINT tt_SetupDeleteErrorA(HANDLE hwnd, const char *title, const char *file, UINT win32_err, DWORD style)
{
    (void)title;
    if (!valid_opt_hwnd(hwnd)) return 0 /* DPROMPT_SUCCESS */;
    if (!file || !tt_mem_readable(file, 1)) { set_error(ERR_INVALID_PARAMETER); return DPROMPT_CANCEL; }
    if ((win32_err == ERR_FILE_NOT_FOUND || win32_err == ERR_PATH_NOT_FOUND) && !(style & IDF_NOSKIP))
        return DPROMPT_SKIPFILE;
    return DPROMPT_CANCEL;
}

UINT prompt_for_disk_impl(const ustr *src_path, const ustr *file_sought, const ustr *tag_file, ustr &found_path)
{
    if (src_path && !src_path->empty()) {
        if (file_sought && !file_sought->empty() && exists(join(*src_path, *file_sought))) {
            found_path = *src_path;
            return DPROMPT_SUCCESS;
        }
        if (tag_file && !tag_file->empty() && exists(join(*src_path, *tag_file))) {
            found_path = *src_path;
            return DPROMPT_SUCCESS;
        }
    }
    return DPROMPT_CANCEL;
}

WINAPI UINT tt_SetupPromptForDiskW(HANDLE hwnd, const WCHAR *title, const WCHAR *disk, const WCHAR *src_path,
                                   const WCHAR *file_sought, const WCHAR *tag_file, DWORD style,
                                   WCHAR *path_buf, DWORD path_len, DWORD *path_req)
{
    (void)hwnd; (void)title; (void)disk; (void)style;
    if (!probe_wbuf_out(path_buf, path_len, path_req)) return DPROMPT_CANCEL;
    ustr sp, fs, tf;
    if (src_path && !probe_wstr_in(src_path, sp)) return DPROMPT_CANCEL;
    if (file_sought && !probe_wstr_in(file_sought, fs)) return DPROMPT_CANCEL;
    if (tag_file && !probe_wstr_in(tag_file, tf)) return DPROMPT_CANCEL;
    ustr found;
    UINT r = prompt_for_disk_impl(src_path ? &sp : nullptr, file_sought ? &fs : nullptr, tag_file ? &tf : nullptr, found);
    if (r != DPROMPT_SUCCESS) return r;
    if (path_req) *path_req = (DWORD)found.size() + 1;
    if (path_buf) {
        if (path_len <= found.size()) return DPROMPT_BUFFERTOOSMALL;
        memcpy(path_buf, found.c_str(), (found.size() + 1) * sizeof(WCHAR));
    }
    return DPROMPT_SUCCESS;
}

WINAPI UINT tt_SetupPromptForDiskA(HANDLE hwnd, const char *title, const char *disk, const char *src_path,
                                   const char *file_sought, const char *tag_file, DWORD style,
                                   char *path_buf, DWORD path_len, DWORD *path_req)
{
    (void)hwnd; (void)title; (void)disk; (void)style;
    if (!probe_abuf_out(path_buf, path_len, path_req)) return DPROMPT_CANCEL;
    ustr sp, fs, tf;
    if (src_path && !probe_astr_in(src_path, sp)) return DPROMPT_CANCEL;
    if (file_sought && !probe_astr_in(file_sought, fs)) return DPROMPT_CANCEL;
    if (tag_file && !probe_astr_in(tag_file, tf)) return DPROMPT_CANCEL;
    ustr found;
    UINT r = prompt_for_disk_impl(src_path ? &sp : nullptr, file_sought ? &fs : nullptr, tag_file ? &tf : nullptr, found);
    if (r != DPROMPT_SUCCESS) return r;
    std::string a = u16_to_ansi(found);
    if (path_req) *path_req = (DWORD)a.size() + 1;
    if (path_buf) {
        if (path_len <= a.size()) return DPROMPT_BUFFERTOOSMALL;
        memcpy(path_buf, a.c_str(), a.size() + 1);
    }
    return DPROMPT_SUCCESS;
}

/* ------------------------------------------------------------------ remaining setupapi exports (P2-3) */

#ifdef __x86_64__
#pragma pack(push, 8)
#else
#pragma pack(push, 1)
#endif
struct SP_FILE_COPY_PARAMS_A_ {
    DWORD cbSize;
    void *QueueHandle;
    const char *SourceRootPath;
    const char *SourcePath;
    const char *SourceFilename;
    const char *SourceDescription;
    const char *SourceTagfile;
    const char *TargetDirectory;
    const char *TargetFilename;
    DWORD CopyStyle;
    void *LayoutInf;
    const char *SecurityDescriptor;
};
struct SP_FILE_COPY_PARAMS_W_ {
    DWORD cbSize;
    void *QueueHandle;
    const WCHAR *SourceRootPath;
    const WCHAR *SourcePath;
    const WCHAR *SourceFilename;
    const WCHAR *SourceDescription;
    const WCHAR *SourceTagfile;
    const WCHAR *TargetDirectory;
    const WCHAR *TargetFilename;
    DWORD CopyStyle;
    void *LayoutInf;
    const WCHAR *SecurityDescriptor;
};
#pragma pack(pop)

#ifdef __x86_64__
static_assert(sizeof(SP_FILE_COPY_PARAMS_A_) == 96, "SP_FILE_COPY_PARAMS_A x64 size");
static_assert(sizeof(SP_FILE_COPY_PARAMS_W_) == 96, "SP_FILE_COPY_PARAMS_W x64 size");
#else
static_assert(sizeof(SP_FILE_COPY_PARAMS_A_) == 48, "SP_FILE_COPY_PARAMS_A i386 size");
static_assert(sizeof(SP_FILE_COPY_PARAMS_W_) == 48, "SP_FILE_COPY_PARAMS_W i386 size");
#endif
static_assert(sizeof(SP_ALTPLATFORM_INFO_V1_) == 20, "SP_ALTPLATFORM_INFO_V1 size");
static_assert(sizeof(SP_ALTPLATFORM_INFO_V2_) == 28, "SP_ALTPLATFORM_INFO_V2 size");

struct WIN32_FIND_DATAW_ {
    DWORD dwFileAttributes;
    DWORD ftCreationTimeLo, ftCreationTimeHi;
    DWORD ftLastAccessTimeLo, ftLastAccessTimeHi;
    DWORD ftLastWriteTimeLo, ftLastWriteTimeHi;
    DWORD nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
    WCHAR cFileName[MAX_PATH_];
    WCHAR cAlternateFileName[14];
};
static_assert(sizeof(WIN32_FIND_DATAW_) == 592, "WIN32_FIND_DATAW size");

struct LUID_ { DWORD LowPart; LONG HighPart; };
struct LUID_AND_ATTRIBUTES_ { LUID_ Luid; DWORD Attributes; };
struct TOKEN_PRIVILEGES_1_ { DWORD PrivilegeCount; LUID_AND_ATTRIBUTES_ Privileges[1]; };
struct TOKEN_OWNER_ { void *Owner; };
struct SYSTEM_INFO_ {
    WORD wProcessorArchitecture, wReserved;
    DWORD dwPageSize;
    void *lpMinimumApplicationAddress, *lpMaximumApplicationAddress;
    uintptr_t dwActiveProcessorMask;
    DWORD dwNumberOfProcessors, dwProcessorType, dwAllocationGranularity;
    WORD wProcessorLevel, wProcessorRevision;
};

/* ---- heap & string helpers (MyMalloc/MyRealloc/MyFree, DuplicateString, MultiByte/Unicode, Capture*) ---- */

static pthread_mutex_t g_setup_misc_lock = PTHREAD_MUTEX_INITIALIZER;
static HANDLE g_setup_heap = nullptr;
static LONG g_setup_heap_refs = 0;
static LONG g_setup_install_stopped = 0;
static DWORD g_setup_install_stop_flags = 0;
static std::unordered_set<uint64_t> g_log_event_groups;
static uint64_t g_next_event_group = 1u;
static std::unordered_set<uint64_t> g_text_log_sections;
static uint64_t g_next_text_log_section = 1u;

static HANDLE setup_heap(void)
{
    HANDLE h = __atomic_load_n(&g_setup_heap, __ATOMIC_ACQUIRE);
    return h ? h : k32<HANDLE (WINAPI *)(void)>("GetProcessHeap")();
}

WINAPI void *tt_MyMalloc(DWORD size)
{
    HANDLE h = setup_heap();
    return k32<void *(WINAPI *)(HANDLE, DWORD, SIZE_T)>("HeapAlloc")(h, 0, size);
}
WINAPI void *tt_MyRealloc(void *ptr, DWORD size)
{
    if (!ptr && !size) { set_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    HANDLE h = setup_heap();
    if (!ptr) return k32<void *(WINAPI *)(HANDLE, DWORD, SIZE_T)>("HeapAlloc")(h, 0, size);
    return k32<void *(WINAPI *)(HANDLE, DWORD, void *, SIZE_T)>("HeapReAlloc")(h, 0, ptr, size);
}
WINAPI void tt_MyFree(void *ptr)
{
    if (!ptr) return;
    HANDLE h = setup_heap();
    k32<BOOL (WINAPI *)(HANDLE, DWORD, void *)>("HeapFree")(h, 0, ptr);
}

WINAPI WCHAR *tt_DuplicateString(const WCHAR *src)
{
    size_t len = 0;
    if (!src || !tt_peek_len(src, &len)) { set_error(ERR_INVALID_PARAMETER); return nullptr; }
    size_t bytes = 0;
    if (!tt::checked_add(len, (size_t)1, &bytes) || !tt::checked_mul(bytes, sizeof(WCHAR), &bytes) || bytes > UINT32_MAX) {
        set_error(ERR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    WCHAR *dst = (WCHAR *)tt_MyMalloc((DWORD)bytes);
    if (!dst) { set_error(ERR_NOT_ENOUGH_MEMORY); return nullptr; }
    if (len && !tt_peek_copy(dst, src, len * sizeof(WCHAR))) {
        tt_MyFree(dst);
        set_error(ERR_INVALID_PARAMETER);
        return nullptr;
    }
    dst[len] = 0;
    return dst;
}

WINAPI WCHAR *tt_MultiByteToUnicode(const char *src, UINT cp)
{
    size_t alen = 0;
    if (!src || !tt_peek_len(src, &alen)) { set_error(ERR_INVALID_PARAMETER); return nullptr; }
    if (alen >= (size_t)INT_MAX) { set_error(ERR_NOT_ENOUGH_MEMORY); return nullptr; }
    auto mb2wc = k32<int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int)>("MultiByteToWideChar");
    int need = mb2wc(cp, 0, src, (int)alen + 1, nullptr, 0);
    if (need <= 0) return nullptr;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &bytes) || bytes > UINT32_MAX) {
        set_error(ERR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    WCHAR *dst = (WCHAR *)tt_MyMalloc((DWORD)bytes);
    if (!dst) { set_error(ERR_NOT_ENOUGH_MEMORY); return nullptr; }
    if (!mb2wc(cp, 0, src, (int)alen + 1, dst, need)) { tt_MyFree(dst); return nullptr; }
    return dst;
}

WINAPI char *tt_UnicodeToMultiByte(const WCHAR *src, UINT cp)
{
    size_t wlen = 0;
    if (!src || !tt_peek_len(src, &wlen)) { set_error(ERR_INVALID_PARAMETER); return nullptr; }
    if (wlen >= (size_t)INT_MAX) { set_error(ERR_NOT_ENOUGH_MEMORY); return nullptr; }
    auto wc2mb = k32<int (WINAPI *)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *)>("WideCharToMultiByte");
    int need = wc2mb(cp, 0, src, (int)wlen + 1, nullptr, 0, nullptr, nullptr);
    if (need <= 0) return nullptr;
    char *dst = (char *)tt_MyMalloc((DWORD)need);
    if (!dst) { set_error(ERR_NOT_ENOUGH_MEMORY); return nullptr; }
    if (!wc2mb(cp, 0, src, (int)wlen + 1, dst, need, nullptr, nullptr)) { tt_MyFree(dst); return nullptr; }
    return dst;
}

WINAPI DWORD tt_CaptureStringArg(const WCHAR *src, WCHAR **dst)
{
    if (!dst || !tt_mem_writable(dst, sizeof(WCHAR *))) return ERR_INVALID_PARAMETER;
    *dst = nullptr;
    size_t len = 0;
    if (!src || !tt_peek_len(src, &len)) return ERR_INVALID_PARAMETER;
    WCHAR *copy = tt_DuplicateString(src);
    if (!copy) return last_error() ? last_error() : ERR_NOT_ENOUGH_MEMORY;
    *dst = copy;
    return 0;
}

WINAPI DWORD tt_CaptureAndConvertAnsiArg(const char *src, WCHAR **dst)
{
    if (!dst || !tt_mem_writable(dst, sizeof(WCHAR *))) return ERR_INVALID_PARAMETER;
    *dst = nullptr;
    size_t len = 0;
    if (!src || !tt_peek_len(src, &len)) return ERR_INVALID_PARAMETER;
    WCHAR *copy = tt_MultiByteToUnicode(src, 0 /* CP_ACP */);
    if (!copy) return last_error() ? last_error() : ERR_NOT_ENOUGH_MEMORY;
    *dst = copy;
    return 0;
}

/* ---- SetupQueueCopyIndirect, SetupScanFileQueue, SetupSetFileQueueAlternatePlatform, SetupRenameError, pSetup*Queue/GlobalFlags ---- */

WINAPI BOOL tt_SetupQueueCopyIndirectW(SP_FILE_COPY_PARAMS_W_ *params)
{
    SP_FILE_COPY_PARAMS_W_ p{};
    if (!params || !tt_mem_readable(params, sizeof(p)) || !tt_peek_copy(&p, params, sizeof(p))) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (p.cbSize != sizeof(p) || !p.SourceFilename) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr root, path, file, desc, tag, dst_dir, dst_file, sddl;
    if ((p.SourceRootPath && !probe_wstr_in(p.SourceRootPath, root)) ||
        (p.SourcePath && !probe_wstr_in(p.SourcePath, path)) ||
        !probe_wstr_in(p.SourceFilename, file) ||
        (p.SourceDescription && !probe_wstr_in(p.SourceDescription, desc)) ||
        (p.SourceTagfile && !probe_wstr_in(p.SourceTagfile, tag)) ||
        (p.TargetDirectory && !probe_wstr_in(p.TargetDirectory, dst_dir)) ||
        (p.TargetFilename && !probe_wstr_in(p.TargetFilename, dst_file)) ||
        (p.SecurityDescriptor && !probe_wstr_in(p.SecurityDescriptor, sddl))) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    return queue_copy(p.QueueHandle, root, path, file, desc, tag, dst_dir, dst_file, p.CopyStyle);
}

WINAPI BOOL tt_SetupQueueCopyIndirectA(SP_FILE_COPY_PARAMS_A_ *params)
{
    SP_FILE_COPY_PARAMS_A_ p{};
    if (!params || !tt_mem_readable(params, sizeof(p)) || !tt_peek_copy(&p, params, sizeof(p))) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (p.cbSize != sizeof(p) || !p.SourceFilename) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr root, path, file, desc, tag, dst_dir, dst_file, sddl;
    if ((p.SourceRootPath && !probe_astr_in(p.SourceRootPath, root)) ||
        (p.SourcePath && !probe_astr_in(p.SourcePath, path)) ||
        !probe_astr_in(p.SourceFilename, file) ||
        (p.SourceDescription && !probe_astr_in(p.SourceDescription, desc)) ||
        (p.SourceTagfile && !probe_astr_in(p.SourceTagfile, tag)) ||
        (p.TargetDirectory && !probe_astr_in(p.TargetDirectory, dst_dir)) ||
        (p.TargetFilename && !probe_astr_in(p.TargetFilename, dst_file)) ||
        (p.SecurityDescriptor && !probe_astr_in(p.SecurityDescriptor, sddl))) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    return queue_copy(p.QueueHandle, root, path, file, desc, tag, dst_dir, dst_file, p.CopyStyle);
}

WINAPI BOOL tt_SetupScanFileQueueW(void *handle, DWORD flags, HANDLE hwnd, file_cb cb, void *ctx, DWORD *result)
{
    (void)hwnd;
    if (!result || !tt_mem_writable(result, sizeof(DWORD))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    *result = 0;
    bool use_cb = (flags & (SPQ_SCAN_USE_CALLBACK | SPQ_SCAN_USE_CALLBACKEX | SPQ_SCAN_USE_CALLBACK_SIGNERINFO)) != 0;
    if (use_cb && !file_cb_readable(cb, ctx)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    /* Snapshot copy ops into heap-boxed state guarded by UnwindUndo so SEH unwind cannot leak buffers or queue ref. */
    struct SnapOp { ustr src, dst; };
    struct ScanState {
        SetupRefPtr<Queue> q;
        std::vector<SnapOp> snap;
        std::vector<bool> prune;
    };
    ScanState *st = new (std::nothrow) ScanState();
    if (!st) { set_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo st_undo(st, [](void *p) { delete static_cast<ScanState *>(p); });
    auto finish = [&](BOOL ret) -> BOOL {
        st_undo.end();
        delete st;
        return ret;
    };
    st->q = queue_of(handle);
    if (!st->q) { set_error(ERR_INVALID_HANDLE); return finish(FALSE); }
    {
        auto try_join = [](const ustr &a, const ustr &b, ustr &out) -> bool {
            out.clear();
            if (a.empty()) {
                if (!tt::try_str_reserve(out, b.size())) return false;
                out = b;
                return true;
            }
            if (b.empty()) {
                if (!tt::try_str_reserve(out, a.size())) return false;
                out = a;
                return true;
            }
            size_t i = 0;
            while (i < b.size() && b[i] == u'\\') i++;
            size_t bs = (a.back() != u'\\') ? 1u : 0u;
            size_t need = 0;
            if (__builtin_add_overflow(a.size(), bs, &need) ||
                __builtin_add_overflow(need, b.size() - i, &need) ||
                !tt::try_str_reserve(out, need))
                return false;
            out = a;
            if (bs) out.push_back(u'\\');
            out.append(b, i, b.size() - i);
            return true;
        };
        const ustr empty_u;
        tt::SysvScopedLock ql(st->q->mu);
        if (!tt::try_vec_grow(st->snap, st->q->copies.size())) {
            ql.unlock();
            set_error(ERR_NOT_ENOUGH_MEMORY);
            return finish(FALSE);
        }
        for (const Op &op : st->q->copies) {
            ustr os, ot, tmp;
            bool ok_src = false;
            if (!op.src_file.empty() && op.src_file[0] == u'@') {
                if (tt::try_str_reserve(os, op.src_file.size())) { os = op.src_file; ok_src = true; }
            } else {
                const ustr &root = op.media ? op.media->root : empty_u;
                ok_src = try_join(root, op.src_path, tmp) && try_join(tmp, op.src_file, os);
            }
            if (!ok_src || !try_join(op.dst_path, op.dst_file, ot)) {
                ql.unlock();
                set_error(ERR_NOT_ENOUGH_MEMORY);
                return finish(FALSE);
            }
            st->snap.push_back({ std::move(os), std::move(ot) });
        }
    }
    if (st->snap.empty()) {
        if (flags & (SPQ_SCAN_FILE_PRESENCE | SPQ_SCAN_FILE_VALIDITY)) {
            DWORD one = 1;
            if (!tt_poke_copy(result, &one, sizeof(one))) { set_error(ERROR_NOACCESS); return finish(FALSE); }
        }
        set_error(0);
        return finish(TRUE);
    }
    size_t present = 0;
    st->prune.assign(st->snap.size(), false);
    for (size_t i = 0; i < st->snap.size(); i++) {
        bool there = exists(st->snap[i].dst);
        if (there) present++;
        if (flags & SPQ_SCAN_USE_CALLBACK) {
            UINT r = call_file_cb_wstr(cb, ctx, SPFILENOTIFY_QUEUESCAN, st->snap[i].dst);
            if (r != 0) {
                DWORD rv = r;
                if (!tt_poke_copy(result, &rv, sizeof(rv))) { set_error(ERROR_NOACCESS); return finish(FALSE); }
                set_error(r);
                return finish(FALSE);
            }
        } else if (flags & SPQ_SCAN_USE_CALLBACKEX) {
            UINT r = call_file_cb_filepaths(cb, ctx, SPFILENOTIFY_QUEUESCAN_EX, st->snap[i].dst, &st->snap[i].src,
                                            0, 0, 0, nullptr, false, ERROR_NOT_ENOUGH_MEMORY);
            if (r != 0) {
                DWORD rv = r;
                if (!tt_poke_copy(result, &rv, sizeof(rv))) { set_error(ERROR_NOACCESS); return finish(FALSE); }
                set_error(r);
                return finish(FALSE);
            }
        } else if (flags & SPQ_SCAN_USE_CALLBACK_SIGNERINFO) {
            UINT r = call_file_cb_filepaths(cb, ctx, SPFILENOTIFY_QUEUESCAN_SIGNERINFO, st->snap[i].dst, &st->snap[i].src,
                                            0, 0, 0, nullptr, true, ERROR_NOT_ENOUGH_MEMORY);
            if (r != 0) {
                DWORD rv = r;
                if (!tt_poke_copy(result, &rv, sizeof(rv))) { set_error(ERROR_NOACCESS); return finish(FALSE); }
                set_error(r);
                return finish(FALSE);
            }
        }
        if ((flags & SPQ_SCAN_PRUNE_COPY_QUEUE) && there) st->prune[i] = true;
    }
    if (flags & SPQ_SCAN_PRUNE_COPY_QUEUE) {
        tt::SysvScopedLock ql(st->q->mu);
        if (st->q->copies.size() == st->prune.size()) {
            size_t w = 0;
            for (size_t i = 0; i < st->q->copies.size(); i++) {
                if (!st->prune[i]) {
                    if (w != i) st->q->copies[w] = std::move(st->q->copies[i]);
                    w++;
                }
            }
            st->q->copies.resize(w);
        }
    }
    DWORD res_val = 0;
    if (flags & (SPQ_SCAN_FILE_PRESENCE | SPQ_SCAN_FILE_VALIDITY)) {
        if (present == st->snap.size()) res_val = 1;
        else if (present > 0) res_val = 2;
    }
    if (!tt_poke_copy(result, &res_val, sizeof(res_val))) { set_error(ERROR_NOACCESS); return finish(FALSE); }
    set_error(0);
    return finish(TRUE);
}

WINAPI BOOL tt_SetupScanFileQueueA(void *handle, DWORD flags, HANDLE hwnd, file_cb cb, void *ctx, DWORD *result)
{
    WtoA w = { cb, ctx };
    return tt_SetupScanFileQueueW(handle, flags, hwnd, cb ? wtoa_cb : nullptr, &w, result);
}

WINAPI BOOL tt_SetupSetFileQueueAlternatePlatformW(void *handle, SP_ALTPLATFORM_INFO_V2_ *plat, const WCHAR *catalog)
{
    ustr cat;
    if (catalog && !probe_wstr_in(catalog, cat)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!plat && catalog) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    SP_ALTPLATFORM_INFO_V2_ copy = {};
    bool has_plat = false;
    if (plat) {
        DWORD sz = 0;
        if (!tt_peek_copy(&sz, plat, sizeof(DWORD))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
        if (sz != sizeof(SP_ALTPLATFORM_INFO_V1_) && sz != sizeof(SP_ALTPLATFORM_INFO_V2_)) {
            set_error(ERR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt_peek_copy(&copy, plat, sz)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
        if (copy.Platform != 1 /* VER_PLATFORM_WIN32_WINDOWS */ && copy.Platform != 2 /* VER_PLATFORM_WIN32_NT */) {
            set_error(ERR_INVALID_PARAMETER);
            return FALSE;
        }
        has_plat = true;
    }
    auto q = queue_of(handle);
    if (!q) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    tt::SysvScopedLock ql(q->mu);
    q->has_alt_platform = has_plat;
    q->alt_platform = copy.Platform;
    q->alt_major = copy.MajorVersion;
    q->alt_minor = copy.MinorVersion;
    q->alt_arch = copy.ProcessorArchitecture;
    q->alt_flags = copy.Flags;
    q->alt_first_major = copy.FirstValidatedMajorVersion;
    q->alt_first_minor = copy.FirstValidatedMinorVersion;
    q->alt_catalog = cat;
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupSetFileQueueAlternatePlatformA(void *handle, SP_ALTPLATFORM_INFO_V2_ *plat, const char *catalog)
{
    ustr cat;
    if (catalog && !probe_astr_in(catalog, cat)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return tt_SetupSetFileQueueAlternatePlatformW(handle, plat, catalog ? wc(cat) : nullptr);
}

WINAPI UINT tt_SetupRenameErrorW(HANDLE hwnd, const WCHAR *title, const WCHAR *src, const WCHAR *dst, UINT win32_err, DWORD style)
{
    (void)hwnd; (void)title; (void)src; (void)dst;
    if ((win32_err == ERR_FILE_NOT_FOUND || win32_err == ERR_PATH_NOT_FOUND) && !(style & IDF_NOSKIP))
        return DPROMPT_SKIPFILE;
    return DPROMPT_CANCEL;
}

WINAPI UINT tt_SetupRenameErrorA(HANDLE hwnd, const char *title, const char *src, const char *dst, UINT win32_err, DWORD style)
{
    (void)hwnd; (void)title; (void)src; (void)dst;
    if ((win32_err == ERR_FILE_NOT_FOUND || win32_err == ERR_PATH_NOT_FOUND) && !(style & IDF_NOSKIP))
        return DPROMPT_SKIPFILE;
    return DPROMPT_CANCEL;
}

std::atomic<DWORD> g_setup_global_flags{0};
WINAPI DWORD tt_pSetupGetGlobalFlags(void) { return g_setup_global_flags.load(std::memory_order_acquire); }
WINAPI void tt_pSetupSetGlobalFlags(DWORD flags) { g_setup_global_flags.store(flags, std::memory_order_release); }

WINAPI DWORD tt_pSetupGetQueueFlags(void *h)
{
    auto q = queue_of(h);
    if (!q) { set_error(ERR_INVALID_HANDLE); return 0; }
    return q->flags.load(std::memory_order_acquire);
}

WINAPI BOOL tt_pSetupSetQueueFlags(void *h, DWORD flags)
{
    auto q = queue_of(h);
    if (!q) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    tt::SysvScopedLock ql(q->mu);
    q->flags.store(flags, std::memory_order_release);
    return TRUE;
}

WINAPI const WCHAR *tt_pSetupGetField(INFCONTEXT *ctx, DWORD index)
{
    if (!ctx || !tt_mem_readable(ctx, sizeof(*ctx))) { set_error(ERR_INVALID_PARAMETER); return nullptr; }
    InfCtxPin f = ctx_file(ctx);
    if (!f) { set_error(ERR_INVALID_PARAMETER); return nullptr; }
    const ustr *fld = f->field(f.c.Section, f.c.Line, index);
    if (!fld) { set_error(ERR_INVALID_PARAMETER); return nullptr; }
    return wc(*fld);
}

/* ---- SetupStringTable (real Windows flat-buffer hash-table layout with 509 buckets) ---- */

constexpr uint32_t ST_BUCKETS = 509;
constexpr uint32_t ST_DEFAULT_ALLOC = 4096;
constexpr uint32_t ST_HEADER_BYTES = ST_BUCKETS * sizeof(uint32_t);
constexpr DWORD ST_CASE_SENSITIVE = 0x00000001;
constexpr DWORD ST_NEW_EXTRADATA = 0x00000002;

struct SetupStringTable {
    char     *data;
    uint32_t  nextoffset;
    uint32_t  allocated;
    uintptr_t unk[2];
    uint32_t  max_extra_size;
    DWORD     lcid;
};
pthread_mutex_t g_st_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<SetupStringTable *> g_st_tables;

uint32_t st_align16(uint32_t n) { return (n + 15u) & ~15u; }
uint32_t st_hash(const WCHAR *s, bool case_sens)
{
    uint32_t h = 0;
    for (; *s; s++) {
        uint16_t ch = (uint16_t)*s;
        if (!case_sens && ch < 128 && ch >= 'A' && ch <= 'Z') ch = (uint16_t)(ch + ('a' - 'A'));
        h += ch;
        if (ch & ~0xffu) h |= 1u;
    }
    return h % ST_BUCKETS;
}
bool st_ieq_w(const WCHAR *a, const WCHAR *b)
{
    for (;; a++, b++) {
        uint16_t x = (uint16_t)*a, y = (uint16_t)*b;
        if (x < 128 && x >= 'A' && x <= 'Z') x = (uint16_t)(x + ('a' - 'A'));
        if (y < 128 && y >= 'A' && y <= 'Z') y = (uint16_t)(y + ('a' - 'A'));
        if (x != y) return false;
        if (!x) return true;
    }
}
bool st_eq_w(const WCHAR *a, const WCHAR *b)
{
    for (;; a++, b++) {
        if (*a != *b) return false;
        if (!*a) return true;
    }
}
bool st_valid_id(const SetupStringTable *t, uint32_t id, size_t *wlen_out = nullptr)
{
    if (!t || !t->data || id < ST_HEADER_BYTES || id >= t->nextoffset) return false;
    uint32_t str_off = id + sizeof(uint32_t);
    if (str_off >= t->nextoffset) return false;
    size_t max_wchars = (t->nextoffset - str_off) / sizeof(WCHAR);
    const WCHAR *p = (const WCHAR *)(t->data + str_off);
    size_t len = 0;
    while (len < max_wchars && p[len] != 0) len++;
    if (len >= max_wchars) return false;
    size_t extra_end = (size_t)str_off + (len + 1) * sizeof(WCHAR) + t->max_extra_size;
    if (extra_end > t->nextoffset) return false;
    if (wlen_out) *wlen_out = len;
    return true;
}

WINAPI void *tt_StringTableInitializeEx(DWORD max_extra, DWORD reserved)
{
    (void)reserved;
    SetupStringTable *t = (SetupStringTable *)tt_MyMalloc((DWORD)sizeof(*t));
    if (!t) return nullptr;
    uint32_t init_alloc = st_align16(ST_HEADER_BYTES + ST_DEFAULT_ALLOC);
    t->data = (char *)tt_MyMalloc(init_alloc);
    if (!t->data) { tt_MyFree(t); return nullptr; }
    t->allocated = init_alloc;
    t->nextoffset = ST_HEADER_BYTES;
    t->unk[0] = 1;
    t->unk[1] = 1;
    t->max_extra_size = max_extra;
    t->lcid = k32<DWORD (WINAPI *)(void)>("GetThreadLocale")();
    memset(t->data, 0xff, ST_HEADER_BYTES);
    memset(t->data + ST_HEADER_BYTES, 0, init_alloc - ST_HEADER_BYTES);
    tt::SysvScopedLock l(g_st_lock);
    if (!tt::try_hash_insert_probe(g_st_tables)) {
        l.unlock();
        tt_MyFree(t->data);
        tt_MyFree(t);
        return nullptr;
    }
    g_st_tables.insert(t);
    return t;
}

WINAPI void *tt_StringTableInitialize(void) { return tt_StringTableInitializeEx(0, 0); }

WINAPI void tt_StringTableDestroy(void *h)
{
    SetupStringTable *t = (SetupStringTable *)h;
    if (!t) return;
    {
        tt::SysvScopedLock l(g_st_lock);
        if (!g_st_tables.erase(t)) return;
    }
    tt_MyFree(t->data);
    tt_MyFree(t);
}

WINAPI void *tt_StringTableDuplicate(void *h)
{
    SetupStringTable *src = (SetupStringTable *)h;
    if (!src) return nullptr;
    tt::SysvScopedLock l(g_st_lock);
    if (!g_st_tables.count(src)) return nullptr;
    SetupStringTable *dst = (SetupStringTable *)tt_MyMalloc((DWORD)sizeof(*dst));
    if (!dst) return nullptr;
    *dst = *src;
    dst->data = (char *)tt_MyMalloc(src->allocated);
    if (!dst->data) { tt_MyFree(dst); return nullptr; }
    memcpy(dst->data, src->data, src->allocated);
    if (!tt::try_hash_insert_probe(g_st_tables)) {
        tt_MyFree(dst->data);
        tt_MyFree(dst);
        return nullptr;
    }
    g_st_tables.insert(dst);
    return dst;
}

DWORD st_lookup_locked(SetupStringTable *t, const WCHAR *str, DWORD flags, void *extra, DWORD extra_size)
{
    bool cs = (flags & ST_CASE_SENSITIVE) != 0;
    uint32_t bucket = st_hash(str, cs);
    uint32_t off = 0;
    memcpy(&off, t->data + bucket * sizeof(uint32_t), sizeof(uint32_t));
    size_t max_steps = t->nextoffset > ST_HEADER_BYTES ? (t->nextoffset - ST_HEADER_BYTES) / (sizeof(uint32_t) + sizeof(WCHAR)) + 1u : 1u;
    size_t steps = 0;
    while (off != 0xffffffffu) {
        if (++steps > max_steps) return (DWORD)-1;
        size_t wlen = 0;
        if (!st_valid_id(t, off, &wlen)) return (DWORD)-1;
        const WCHAR *entry_str = (const WCHAR *)(t->data + off + sizeof(uint32_t));
        if (cs ? st_eq_w(entry_str, str) : st_ieq_w(entry_str, str)) {
            if (extra && extra_size) {
                uint32_t to_copy = extra_size < t->max_extra_size ? extra_size : t->max_extra_size;
                if (to_copy) {
                    const char *ep = t->data + off + sizeof(uint32_t) + (wlen + 1) * sizeof(WCHAR);
                    memcpy(extra, ep, to_copy);
                }
            }
            return off;
        }
        uint32_t next_off = 0xffffffffu;
        memcpy(&next_off, t->data + off, sizeof(uint32_t));
        off = next_off;
    }
    return (DWORD)-1;
}

WINAPI DWORD tt_StringTableLookUpStringEx(void *h, const WCHAR *str, DWORD flags, void *extra, DWORD extra_size)
{
    if (!h || !str) return (DWORD)-1;
    ustr snap_str;
    if (!probe_wstr_in(str, snap_str)) return (DWORD)-1;
    if (extra && extra_size && !tt_mem_writable(extra, extra_size)) return (DWORD)-1;
    tt::TryBuf out_extra;
    DWORD out_copy = 0;
    DWORD id = (DWORD)-1;
    {
        tt::SysvScopedLock l(g_st_lock);
        SetupStringTable *t = (SetupStringTable *)h;
        if (!g_st_tables.count(t)) return (DWORD)-1;
        id = st_lookup_locked(t, wc(snap_str), flags, nullptr, 0);
        if (id != (DWORD)-1 && extra && extra_size && t->max_extra_size) {
            size_t wlen = 0;
            if (st_valid_id(t, id, &wlen)) {
                out_copy = extra_size < t->max_extra_size ? extra_size : t->max_extra_size;
                const char *ep = t->data + id + sizeof(uint32_t) + (wlen + 1) * sizeof(WCHAR);
                if (!out_extra.append(ep, out_copy)) { set_error(ERR_NOT_ENOUGH_MEMORY); return (DWORD)-1; }
            }
        }
    }
    if (id != (DWORD)-1 && out_copy && !tt_poke_copy(extra, out_extra.data(), out_copy)) return (DWORD)-1;
    return id;
}

WINAPI DWORD tt_StringTableLookUpString(void *h, const WCHAR *str, DWORD flags)
{
    return tt_StringTableLookUpStringEx(h, str, flags, nullptr, 0);
}

WINAPI DWORD tt_StringTableAddStringEx(void *h, const WCHAR *str, DWORD flags, const void *extra, DWORD extra_size)
{
    if (!h || !str) return (DWORD)-1;
    ustr snap_str;
    if (!probe_wstr_in(str, snap_str)) return (DWORD)-1;
    size_t slen = snap_str.size();
    tt::TryBuf snap_extra;
    if (extra && extra_size) {
        DWORD max_ex = 0;
        {
            tt::SysvScopedLock l(g_st_lock);
            SetupStringTable *t = (SetupStringTable *)h;
            if (!g_st_tables.count(t)) return (DWORD)-1;
            max_ex = t->max_extra_size;
        }
        if (extra_size > max_ex) return (DWORD)-1;
        char chunk[2048];
        for (size_t off = 0; off < extra_size; ) {
            size_t take = std::min<size_t>(sizeof chunk, (size_t)extra_size - off);
            if (!tt_peek_copy(chunk, (const BYTE *)extra + off, take)) return (DWORD)-1;
            if (!snap_extra.append(chunk, take)) { set_error(ERR_NOT_ENOUGH_MEMORY); return (DWORD)-1; }
            off += take;
        }
    }
    const WCHAR *sptr = wc(snap_str);
    tt::SysvScopedLock l(g_st_lock);
    SetupStringTable *t = (SetupStringTable *)h;
    if (!g_st_tables.count(t)) return (DWORD)-1;
    if (extra && extra_size > t->max_extra_size) return (DWORD)-1;

    DWORD existing = st_lookup_locked(t, sptr, flags, nullptr, 0);
    if (existing != (DWORD)-1) {
        if ((flags & ST_NEW_EXTRADATA) && extra && extra_size <= t->max_extra_size) {
            size_t wlen = 0;
            if (st_valid_id(t, existing, &wlen)) {
                char *ep = t->data + existing + sizeof(uint32_t) + (wlen + 1) * sizeof(WCHAR);
                memset(ep, 0, t->max_extra_size);
                if (extra_size) memcpy(ep, snap_extra.data(), extra_size);
            }
        }
        return existing;
    }

    constexpr size_t kStMaxBytes = 0xfffffff0u; /* max 16-byte-aligned uint32_t offset (< 0xffffffffu sentinel) */
    size_t rec_len = 0, str_bytes = 0, needed = 0;
    if (!tt::checked_add(slen, (size_t)1, &str_bytes) ||
        !tt::checked_mul(str_bytes, sizeof(WCHAR), &str_bytes) ||
        !tt::checked_add((size_t)sizeof(uint32_t), str_bytes, &rec_len) ||
        !tt::checked_add(rec_len, (size_t)t->max_extra_size, &rec_len) ||
        !tt::checked_add((size_t)t->nextoffset, rec_len, &needed) ||
        needed > kStMaxBytes) {
        set_error(ERR_NOT_ENOUGH_MEMORY);
        return (DWORD)-1;
    }

    if (needed > t->allocated) {
        size_t new_alloc = t->allocated;
        while (new_alloc < needed) {
            if (!tt::checked_mul(new_alloc, (size_t)2, &new_alloc) || new_alloc > kStMaxBytes) {
                new_alloc = st_align16((uint32_t)needed);
                break;
            }
        }
        if (new_alloc < needed || new_alloc > kStMaxBytes) { set_error(ERR_NOT_ENOUGH_MEMORY); return (DWORD)-1; }
        char *grown = (char *)tt_MyRealloc(t->data, (DWORD)new_alloc);
        if (!grown) { set_error(ERR_NOT_ENOUGH_MEMORY); return (DWORD)-1; }
        memset(grown + t->allocated, 0, new_alloc - t->allocated);
        t->data = grown;
        t->allocated = (uint32_t)new_alloc;
    }

    bool cs = (flags & ST_CASE_SENSITIVE) != 0;
    uint32_t id = t->nextoffset;
    uint32_t bucket = st_hash(sptr, cs);
    uint32_t head = 0xffffffffu;
    memcpy(&head, t->data + bucket * sizeof(uint32_t), sizeof(uint32_t));
    if (head == 0xffffffffu) {
        memcpy(t->data + bucket * sizeof(uint32_t), &id, sizeof(uint32_t));
    } else {
        uint32_t cur = head;
        size_t max_steps = t->nextoffset > ST_HEADER_BYTES ? (t->nextoffset - ST_HEADER_BYTES) / (sizeof(uint32_t) + sizeof(WCHAR)) + 1u : 1u;
        size_t steps = 0;
        while (true) {
            if (++steps > max_steps || !st_valid_id(t, cur)) return (DWORD)-1;
            uint32_t nxt = 0xffffffffu;
            memcpy(&nxt, t->data + cur, sizeof(uint32_t));
            if (nxt == 0xffffffffu) {
                memcpy(t->data + cur, &id, sizeof(uint32_t));
                break;
            }
            cur = nxt;
        }
    }

    uint32_t sentinel = 0xffffffffu;
    memcpy(t->data + id, &sentinel, sizeof(uint32_t));
    WCHAR *dst_w = (WCHAR *)(t->data + id + sizeof(uint32_t));
    for (size_t i = 0; i < slen; i++) {
        uint16_t ch = (uint16_t)snap_str[i];
        if (!cs && ch < 128 && ch >= 'A' && ch <= 'Z') ch = (uint16_t)(ch + ('a' - 'A'));
        dst_w[i] = (WCHAR)ch;
    }
    dst_w[slen] = 0;
    char *ep = t->data + id + sizeof(uint32_t) + str_bytes;
    if (t->max_extra_size) memset(ep, 0, t->max_extra_size);
    if (extra && extra_size) memcpy(ep, snap_extra.data(), extra_size);
    t->nextoffset = (uint32_t)needed;
    return id;
}

WINAPI DWORD tt_StringTableAddString(void *h, const WCHAR *str, DWORD flags)
{
    return tt_StringTableAddStringEx(h, str, flags, nullptr, 0);
}

WINAPI BOOL tt_StringTableGetExtraData(void *h, DWORD id, void *extra, DWORD extra_size)
{
    if (!h || (extra_size && (!extra || !tt_mem_writable(extra, extra_size)))) return FALSE;
    tt::TryBuf snap;
    {
        tt::SysvScopedLock l(g_st_lock);
        SetupStringTable *t = (SetupStringTable *)h;
        if (!g_st_tables.count(t)) return FALSE;
        size_t wlen = 0;
        if (!st_valid_id(t, id, &wlen)) return FALSE;
        if (extra_size < t->max_extra_size) return FALSE;
        if (t->max_extra_size && extra) {
            const char *ep = t->data + id + sizeof(uint32_t) + (wlen + 1) * sizeof(WCHAR);
            if (!snap.append(ep, t->max_extra_size)) { set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }
        }
    }
    if (snap.size() && !tt_poke_copy(extra, snap.data(), snap.size())) return FALSE;
    return TRUE;
}

WINAPI BOOL tt_StringTableSetExtraData(void *h, DWORD id, const void *extra, DWORD extra_size)
{
    if (!h || (extra_size && !extra)) return FALSE;
    tt::TryBuf snap;
    if (extra && extra_size) {
        DWORD max_ex = 0;
        {
            tt::SysvScopedLock l(g_st_lock);
            SetupStringTable *t = (SetupStringTable *)h;
            if (!g_st_tables.count(t)) return FALSE;
            max_ex = t->max_extra_size;
        }
        if (extra_size > max_ex) return FALSE;
        char chunk[2048];
        for (size_t off = 0; off < extra_size; ) {
            size_t take = std::min<size_t>(sizeof chunk, (size_t)extra_size - off);
            if (!tt_peek_copy(chunk, (const BYTE *)extra + off, take)) return FALSE;
            if (!snap.append(chunk, take)) { set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }
            off += take;
        }
    }
    tt::SysvScopedLock l(g_st_lock);
    SetupStringTable *t = (SetupStringTable *)h;
    if (!g_st_tables.count(t)) return FALSE;
    size_t wlen = 0;
    if (!st_valid_id(t, id, &wlen)) return FALSE;
    if (extra_size > t->max_extra_size) return FALSE;
    char *ep = t->data + id + sizeof(uint32_t) + (wlen + 1) * sizeof(WCHAR);
    if (t->max_extra_size) memset(ep, 0, t->max_extra_size);
    if (snap.size()) memcpy(ep, snap.data(), snap.size());
    return TRUE;
}

static WCHAR *g_st_empty_wstr = nullptr;
static WCHAR *st_empty_wstr()
{
    WCHAR *p = __atomic_load_n(&g_st_empty_wstr, __ATOMIC_ACQUIRE);
    if (p) return p;
    p = (WCHAR *)tt_heap_alloc(sizeof(WCHAR), true);
    if (!p) return nullptr;
    WCHAR *exp = nullptr;
    if (!__atomic_compare_exchange_n(&g_st_empty_wstr, &exp, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        tt_heap_free(p);
        return exp;
    }
    return p;
}

WINAPI WCHAR *tt_StringTableStringFromId(void *h, DWORD id)
{
    if (!h) return nullptr;
    {
        tt::SysvScopedLock l(g_st_lock);
        SetupStringTable *t = (SetupStringTable *)h;
        if (!g_st_tables.count(t)) return nullptr;
        if (st_valid_id(t, id))
            return (WCHAR *)(t->data + id + sizeof(uint32_t));
    }
    return st_empty_wstr();
}

WINAPI BOOL tt_StringTableStringFromIdEx(void *h, DWORD id, WCHAR *buf, DWORD *buflen)
{
    if (!buflen || !tt_mem_writable(buflen, sizeof(DWORD))) return FALSE;
    DWORD cap = *buflen;
    if (!h) { *buflen = 0; return FALSE; }
    size_t need_bytes = 0;
    std::vector<char> copy;
    bool valid = false;
    bool oom = false;
    {
        tt::SysvScopedLock l(g_st_lock);
        SetupStringTable *t = (SetupStringTable *)h;
        size_t wlen = 0;
        if (g_st_tables.count(t) && st_valid_id(t, id, &wlen)) {
            valid = true;
            need_bytes = (wlen + 1) * sizeof(WCHAR);
            if (buf && cap >= need_bytes) {
                if (!tt::try_vec_grow(copy, need_bytes)) {
                    oom = true;
                } else {
                    const char *src = t->data + id + sizeof(uint32_t);
                    copy.assign(src, src + need_bytes);
                }
            }
        }
    }
    if (oom) { set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!valid) { *buflen = 0; return FALSE; }
    *buflen = (DWORD)need_bytes;
    if (!buf || cap < need_bytes) return FALSE;
    if (!tt_mem_writable(buf, need_bytes)) return FALSE;
    memcpy(buf, copy.data(), need_bytes);
    return TRUE;
}

WINAPI void tt_StringTableTrim(void *h)
{
    if (!h) return;
    tt::ScopedLock l(g_st_lock);
    SetupStringTable *t = (SetupStringTable *)h;
    if (!g_st_tables.count(t)) return;
    uint32_t target = st_align16(t->nextoffset);
    if (target < t->allocated && target >= ST_HEADER_BYTES) {
        char *shrunk = (char *)tt_MyRealloc(t->data, target);
        if (shrunk) {
            t->data = shrunk;
            t->allocated = target;
        }
    }
}

/* ---- misc OS/file/security/registry/privilege/catalog helpers ---- */

WINAPI void tt_AssertFail(const char *file, UINT line, const char *msg)
{
    ustr f, m;
    if (file) probe_astr_in(file, f, 512);
    if (msg) probe_astr_in(msg, m, 1024);
    tt_log("setupapi: AssertFail(%s:%u): %s\n", u8(f).c_str(), line, u8(m).c_str());
}

WINAPI BOOL tt_DelayedMove(const WCHAR *src, const WCHAR *dst)
{
    ustr s, d;
    if (!src || !probe_wstr_in(src, s)) return FALSE;
    if (dst && !probe_wstr_in(dst, d)) return FALSE;
    return k32<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD)>("MoveFileExW")(
        wc(s), dst ? wc(d) : nullptr, 0x00000005 /* MOVEFILE_REPLACE_EXISTING | MOVEFILE_DELAY_UNTIL_REBOOT */);
}

WINAPI BOOL tt_FileExists(const WCHAR *path, WIN32_FIND_DATAW_ *out_data)
{
    ustr p;
    if (!path || !probe_wstr_in(path, p)) return FALSE;
    if (out_data && !tt_mem_writable(out_data, sizeof(*out_data))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    WIN32_FIND_DATAW_ fd = {};
    UINT old_mode = k32<UINT (WINAPI *)(UINT)>("SetErrorMode")(1 /* SEM_FAILCRITICALERRORS */);
    HANDLE h = k32<HANDLE (WINAPI *)(const WCHAR *, void *)>("FindFirstFileW")(wc(p), &fd);
    if (h == (HANDLE)-1) {
        DWORD e = last_error();
        k32<UINT (WINAPI *)(UINT)>("SetErrorMode")(old_mode);
        set_error(e);
        return FALSE;
    }
    k32<BOOL (WINAPI *)(HANDLE)>("FindClose")(h);
    k32<UINT (WINAPI *)(UINT)>("SetErrorMode")(old_mode);
    if (out_data) *out_data = fd;
    return TRUE;
}

WINAPI DWORD tt_OpenAndMapFileForRead(const WCHAR *path, DWORD *size_out, HANDLE *file_out, HANDLE *map_out, void **buf_out)
{
    ustr p;
    if (!path || !probe_wstr_in(path, p)) return ERR_INVALID_PARAMETER;
    if (!size_out || !tt_mem_writable(size_out, sizeof(DWORD)) ||
        !file_out || !tt_mem_writable(file_out, sizeof(HANDLE)) ||
        !map_out || !tt_mem_writable(map_out, sizeof(HANDLE)) ||
        !buf_out || !tt_mem_writable(buf_out, sizeof(void *)))
        return ERR_INVALID_PARAMETER;
    *size_out = 0; *file_out = (HANDLE)-1; *map_out = nullptr; *buf_out = nullptr;

    HANDLE hf = k32<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>("CreateFileW")(
        wc(p), 0x80000000U /* GENERIC_READ */, 1 /* FILE_SHARE_READ */, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    if (hf == (HANDLE)-1) return last_error();

    DWORD sz = k32<DWORD (WINAPI *)(HANDLE, DWORD *)>("GetFileSize")(hf, nullptr);
    if (sz == 0xffffffffu) {
        DWORD e = last_error();
        k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(hf);
        return e;
    }
    HANDLE hm = k32<HANDLE (WINAPI *)(HANDLE, void *, DWORD, DWORD, DWORD, const WCHAR *)>("CreateFileMappingW")(
        hf, nullptr, 0x02 /* PAGE_READONLY */, 0, sz, nullptr);
    if (!hm) {
        DWORD e = last_error();
        k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(hf);
        return e;
    }
    void *buf = k32<void *(WINAPI *)(HANDLE, DWORD, DWORD, DWORD, SIZE_T)>("MapViewOfFile")(hm, 0x04 /* FILE_MAP_READ */, 0, 0, sz);
    if (!buf) {
        DWORD e = last_error();
        k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(hm);
        k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(hf);
        return e;
    }
    *size_out = sz;
    *file_out = hf;
    *map_out = hm;
    *buf_out = buf;
    return 0;
}

WINAPI BOOL tt_UnmapAndCloseFile(HANDLE hfile, HANDLE hmap, void *buf)
{
    BOOL ok = TRUE;
    if (buf && !k32<BOOL (WINAPI *)(const void *)>("UnmapViewOfFile")(buf)) ok = FALSE;
    if (hmap && !k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(hmap)) ok = FALSE;
    if (hfile && hfile != (HANDLE)-1 && !k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(hfile)) ok = FALSE;
    return ok;
}

WINAPI BOOL tt_IsUserAdmin(void)
{
    /* S-1-5-32-544 (BUILTIN\Administrators) */
    struct { BYTE rev, count, auth[6]; DWORD sub[2]; } sid = { 1, 2, { 0, 0, 0, 0, 0, 5 }, { 32, 544 } };
    BOOL member = FALSE;
    if (!adv<BOOL (WINAPI *)(HANDLE, const void *, BOOL *)>("CheckTokenMembership")(nullptr, &sid, &member)) return FALSE;
    set_error(0);
    return member;
}

WINAPI BOOL tt_DoesUserHavePrivilege(const WCHAR *priv_name)
{
    ustr pn;
    if (!priv_name) { set_error(1313 /* ERROR_NO_SUCH_PRIVILEGE */); return FALSE; }
    if (!probe_wstr_in(priv_name, pn)) return FALSE;
    LUID_ luid = {};
    if (!adv<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, LUID_ *)>("LookupPrivilegeValueW")(nullptr, wc(pn), &luid)) return FALSE;
    HANDLE tok = nullptr;
    if (!adv<BOOL (WINAPI *)(HANDLE, DWORD, HANDLE *)>("OpenProcessToken")(
            k32<HANDLE (WINAPI *)(void)>("GetCurrentProcess")(), 0x0008 /* TOKEN_QUERY */, &tok))
        return FALSE;
    DWORD needed = 0;
    adv<BOOL (WINAPI *)(HANDLE, DWORD, void *, DWORD, DWORD *)>("GetTokenInformation")(tok, 3 /* TokenPrivileges */, nullptr, 0, &needed);
    if (!needed) { k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(tok); return FALSE; }
    tt::TryBuf buf;
    if (!buf.resize(needed)) { k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(tok); set_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return FALSE; }
    BOOL got = adv<BOOL (WINAPI *)(HANDLE, DWORD, void *, DWORD, DWORD *)>("GetTokenInformation")(tok, 3, buf.bytes(), needed, &needed);
    k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(tok);
    if (!got || needed < sizeof(DWORD)) return FALSE;
    DWORD count = 0;
    memcpy(&count, buf.bytes(), sizeof(DWORD));
    size_t entry_off = sizeof(DWORD);
    for (DWORD i = 0; i < count; i++) {
        size_t end = 0;
        if (!tt::checked_add(entry_off, sizeof(LUID_AND_ATTRIBUTES_), &end) || end > needed) break;
        LUID_AND_ATTRIBUTES_ la = {};
        memcpy(&la, buf.bytes() + entry_off, sizeof(la));
        if (la.Luid.LowPart == luid.LowPart && la.Luid.HighPart == luid.HighPart) return TRUE;
        entry_off = end;
    }
    return FALSE;
}

WINAPI BOOL tt_EnablePrivilege(const WCHAR *priv_name, BOOL enable)
{
    ustr pn;
    if (!priv_name || !probe_wstr_in(priv_name, pn)) return FALSE;
    HANDLE tok = nullptr;
    if (!adv<BOOL (WINAPI *)(HANDLE, DWORD, HANDLE *)>("OpenProcessToken")(
            k32<HANDLE (WINAPI *)(void)>("GetCurrentProcess")(), 0x0028 /* TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY */, &tok))
        return FALSE;
    TOKEN_PRIVILEGES_1_ tp = {};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = enable ? 2 /* SE_PRIVILEGE_ENABLED */ : 0;
    if (!adv<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, LUID_ *)>("LookupPrivilegeValueW")(nullptr, wc(pn), &tp.Privileges[0].Luid)) {
        k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(tok);
        return FALSE;
    }
    BOOL ok = adv<BOOL (WINAPI *)(HANDLE, BOOL, void *, DWORD, void *, DWORD *)>("AdjustTokenPrivileges")(tok, FALSE, &tp, 0, nullptr, nullptr);
    DWORD e = last_error();
    k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(tok);
    if (!ok || e != 0) { if (e) set_error(e); return FALSE; }
    return TRUE;
}

WINAPI LONG tt_QueryRegistryValue(HKEY hkey, const WCHAR *val_name, BYTE **data_out, DWORD *type_out, DWORD *size_out)
{
    ustr vn;
    if (val_name && !probe_wstr_in(val_name, vn)) return (LONG)ERR_INVALID_PARAMETER;
    if (!data_out || !tt_mem_writable(data_out, sizeof(BYTE *)) ||
        !size_out || !tt_mem_writable(size_out, sizeof(DWORD)))
        return (LONG)ERR_INVALID_PARAMETER;
    if (type_out && !tt_mem_writable(type_out, sizeof(DWORD))) return (LONG)ERR_INVALID_PARAMETER;
    *data_out = nullptr;
    *size_out = 0;
    auto reg_query = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)>("RegQueryValueExW");
    DWORD sz = 0;
    LONG rc = reg_query(hkey, val_name ? wc(vn) : nullptr, nullptr, type_out, nullptr, &sz);
    if (rc != 0) return rc;
    BYTE *buf = nullptr;
    rc = tt_sized_read(sz, ERROR_MORE_DATA, [&](DWORD &size) {
        if (buf) tt_MyFree(buf);
        buf = (BYTE *)tt_MyMalloc(size ? size : 1);
        return buf ? reg_query(hkey, val_name ? wc(vn) : nullptr, nullptr, type_out, buf, &size) : (LONG)ERR_NOT_ENOUGH_MEMORY;
    });
    if (rc != 0) { if (buf) tt_MyFree(buf); return rc; }
    *data_out = buf;
    *size_out = sz;
    return 0;
}

WINAPI BOOL tt_RegistryDelnode(HKEY hkey, const WCHAR *subkey)
{
    ustr sk;
    if (!hkey || !subkey || !probe_wstr_in(subkey, sk) || sk.empty()) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    LONG rc = tt_reg_delete_tree(hkey, sk);
    if (rc != 0) { set_error((DWORD)rc); return FALSE; }
    set_error(0);
    return TRUE;
}

WINAPI DWORD tt_RetreiveFileSecurity(const WCHAR *path, void **sd_out)
{
    ustr p;
    if (!path || !probe_wstr_in(path, p)) return ERR_INVALID_PARAMETER;
    if (!sd_out || !tt_mem_writable(sd_out, sizeof(void *))) return ERR_INVALID_PARAMETER;
    *sd_out = nullptr;
    constexpr DWORD SI = 7; /* OWNER | GROUP | DACL */
    auto get_sec = adv<BOOL (WINAPI *)(const WCHAR *, DWORD, void *, DWORD, DWORD *)>("GetFileSecurityW");
    DWORD needed = 256;
    void *sd = tt_MyMalloc(needed);
    if (!sd) return ERR_NOT_ENOUGH_MEMORY;
    if (get_sec(wc(p), SI, sd, needed, &needed)) { *sd_out = sd; return 0; }
    DWORD e = last_error();
    if (e != ERR_INSUFFICIENT_BUFFER) { tt_MyFree(sd); return e; }
    void *sd2 = tt_MyRealloc(sd, needed);
    if (!sd2) { tt_MyFree(sd); return ERR_NOT_ENOUGH_MEMORY; }
    sd = sd2;
    if (get_sec(wc(p), SI, sd, needed, &needed)) { *sd_out = sd; return 0; }
    e = last_error();
    tt_MyFree(sd);
    return e;
}

WINAPI DWORD tt_StampFileSecurity(const WCHAR *path, void *sd)
{
    ustr p;
    if (!path || !probe_wstr_in(path, p) || !sd) return ERR_INVALID_PARAMETER;
    constexpr DWORD SI = 7; /* OWNER | GROUP | DACL */
    if (!adv<BOOL (WINAPI *)(const WCHAR *, DWORD, void *)>("SetFileSecurityW")(wc(p), SI, sd))
        return last_error();
    return 0;
}

WINAPI DWORD tt_TakeOwnershipOfFile(const WCHAR *path)
{
    ustr p;
    if (!path || !probe_wstr_in(path, p)) return ERR_INVALID_PARAMETER;
    HANDLE tok = nullptr;
    if (!adv<BOOL (WINAPI *)(HANDLE, DWORD, HANDLE *)>("OpenProcessToken")(
            k32<HANDLE (WINAPI *)(void)>("GetCurrentProcess")(), 0x0008 /* TOKEN_QUERY */, &tok))
        return last_error();
    DWORD needed = 0;
    adv<BOOL (WINAPI *)(HANDLE, DWORD, void *, DWORD, DWORD *)>("GetTokenInformation")(tok, 4 /* TokenOwner */, nullptr, 0, &needed);
    if (!needed) { DWORD e = last_error(); k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(tok); return e ? e : ERR_INVALID_DATA; }
    std::unique_ptr<BYTE[]> buf(new (std::nothrow) BYTE[needed]);
    if (!buf) { k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(tok); return ERR_NOT_ENOUGH_MEMORY; }
    if (!adv<BOOL (WINAPI *)(HANDLE, DWORD, void *, DWORD, DWORD *)>("GetTokenInformation")(tok, 4, buf.get(), needed, &needed)) {
        DWORD e = last_error();
        k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(tok);
        return e;
    }
    k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(tok);
    if (needed < sizeof(TOKEN_OWNER_)) return ERR_INVALID_DATA;
    TOKEN_OWNER_ owner = {};
    memcpy(&owner, buf.get(), sizeof(owner));
    BYTE sd[64] = {};
    if (!adv<BOOL (WINAPI *)(void *, DWORD)>("InitializeSecurityDescriptor")(sd, 1) ||
        !adv<BOOL (WINAPI *)(void *, void *, BOOL)>("SetSecurityDescriptorOwner")(sd, owner.Owner, FALSE) ||
        !adv<BOOL (WINAPI *)(const WCHAR *, DWORD, void *)>("SetFileSecurityW")(wc(p), 1 /* OWNER_SECURITY_INFORMATION */, sd))
        return last_error();
    return 0;
}

DWORD install_catalog_impl(const ustr &cat_in, const ustr *base_in, ustr &full_out)
{
    ustr src = full_path(cat_in);
    if (!exists(src)) return ERR_FILE_NOT_FOUND;
    ustr name = (base_in && !base_in->empty()) ? base_of(*base_in) : base_of(src);
    if (name.empty() || name == u"." || name == u".." || name.find(u':') != ustr::npos) return ERR_INVALID_PARAMETER;
    ustr cr = system_dir() + u"\\catroot\\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}";
    if (!make_dirs(cr)) return last_error() ? last_error() : ERR_PATH_NOT_FOUND;
    ustr dst = cr + u"\\" + name;
    prepare_overwrite(dst);
    if (!tt_copy_file_over(wc(src), wc(dst), FALSE))
        return last_error();
    full_out = dst;
    return 0;
}

WINAPI DWORD tt_pSetupInstallCatalog(const WCHAR *cat, const WCHAR *base, WCHAR *full_out)
{
    ustr c, b, full;
    if (!cat || !probe_wstr_in(cat, c) || c.empty()) return ERR_INVALID_PARAMETER;
    if (base && !probe_wstr_in(base, b)) return ERR_INVALID_PARAMETER;
    if (full_out && !tt_mem_writable(full_out, MAX_PATH_ * sizeof(WCHAR))) return ERR_INVALID_PARAMETER;
    DWORD rc = install_catalog_impl(c, base ? &b : nullptr, full);
    if (rc == 0 && full_out) {
        size_t n = std::min(full.size(), (size_t)(MAX_PATH_ - 1));
        memcpy(full_out, full.c_str(), n * sizeof(WCHAR));
        full_out[n] = 0;
    }
    return rc;
}

WINAPI DWORD tt_InstallCatalog(const char *cat, const char *base, char *full_out)
{
    ustr c, b, full;
    if (!cat || !probe_astr_in(cat, c) || c.empty()) return ERR_INVALID_PARAMETER;
    if (base && !probe_astr_in(base, b)) return ERR_INVALID_PARAMETER;
    if (full_out && !tt_mem_writable(full_out, MAX_PATH_)) return ERR_INVALID_PARAMETER;
    DWORD rc = install_catalog_impl(c, base ? &b : nullptr, full);
    if (rc == 0 && full_out) {
        std::string a = u16_to_ansi(full);
        size_t n = std::min(a.size(), (size_t)(MAX_PATH_ - 1));
        memcpy(full_out, a.c_str(), n);
        full_out[n] = 0;
    }
    return rc;
}

/* ---- SetupUninstallOEMInf & DriverStore{Add,Find,Delete}DriverPackage ---- */

uint32_t fnv1a_32(const tt::TryBuf &s)
{
    return tt_fnv1a_32(s.data(), s.size());
}

ustr hex8_u16(uint32_t v)
{
    static const char16_t hex[] = u"0123456789abcdef";
    ustr r(8, u'0');
    for (int i = 7; i >= 0; i--) { r[i] = hex[v & 0xfu]; v >>= 4; }
    return r;
}

void remove_tree_under_repo(const ustr &dir)
{
    ustr repo = fold(system_dir() + u"\\DriverStore\\FileRepository\\");
    if (fold(dir).rfind(repo, 0) != 0) return; /* safety guard: only inside DriverStore\FileRepository */
    char *ud = tt_win_to_unix(u8(dir).c_str());
    if (!ud) return;
    tt_dir_remove_tree(ud, 32);
    free(ud);
}

ustr driver_store_pkg_dir(const ustr &inf_name, WORD arch, const tt::TryBuf &data)
{
    ustr base = fold(base_of(inf_name));
    const char16_t *arch_s = (arch == 9) ? u"amd64" : (arch == 0) ? u"x86" : u"any";
    return system_dir() + u"\\DriverStore\\FileRepository\\" + base + u"_" + arch_s + u"_" + hex8_u16(fnv1a_32(data));
}

bool driver_store_find_pkg(const ustr &inf_path_in, WORD arch, ustr &staged_inf_out, ustr &pkg_dir_out, DWORD &err_out)
{
    ustr src = full_path(inf_path_in);
    tt::TryBuf data;
    if (!read_file(src, data, err_out)) return false;
    /* Validate it parses as a real INF */
    void *h = open_inf(src, INF_STYLE_WIN4 | INF_STYLE_OLDNT, nullptr);
    if (h == (void *)-1) { err_out = last_error() ? last_error() : ERR_BAD_FORMAT; return false; }
    tt_SetupCloseInfFile(h);

    /* If caller passed a path already inside DriverStore\FileRepository, check directly. */
    ustr repo_prefix = fold(system_dir() + u"\\DriverStore\\FileRepository\\");
    if (fold(src).rfind(repo_prefix, 0) == 0 && exists(src)) {
        staged_inf_out = src;
        pkg_dir_out = dir_of(src);
        err_out = 0;
        return true;
    }

    ustr base = fold(base_of(src));
    ustr pdir = driver_store_pkg_dir(base, arch, data);
    ustr cand = pdir + u"\\" + base;
    if (exists(cand)) {
        staged_inf_out = cand;
        pkg_dir_out = pdir;
        err_out = 0;
        return true;
    }

    /* Fallback scan of FileRepository for matching INF content (also matches oem*.inf in %windir%\inf by content). */
    bool is_oem_inf = ieq(dir_of(src), windows_dir() + u"\\inf");
    ustr repo = system_dir() + u"\\DriverStore\\FileRepository";
    char *urepo = tt_win_to_unix(u8(repo).c_str());
    if (urepo) {
        if (DIR *d = opendir(urepo)) {
            struct dirent *de;
            while ((de = readdir(d))) {
                if (de->d_name[0] == '.') continue;
                ustr sub = repo + u"\\" + tt_utf8_to_u16(de->d_name);
                if (!is_oem_inf) {
                    ustr try_inf = sub + u"\\" + base;
                    tt::TryBuf other;
                    DWORD dummy = 0;
                    if (exists(try_inf) && read_file(try_inf, other, dummy) && trybuf_eq(other, data)) {
                        staged_inf_out = try_inf;
                        pkg_dir_out = sub;
                        closedir(d);
                        free(urepo);
                        err_out = 0;
                        return true;
                    }
                } else {
                    char *usub = tt_win_to_unix(u8(sub).c_str());
                    if (usub) {
                        if (DIR *sd = opendir(usub)) {
                            struct dirent *sde;
                            while ((sde = readdir(sd))) {
                                std::string fn(sde->d_name);
                                if (fn.size() > 4 && !strcasecmp(fn.c_str() + fn.size() - 4, ".inf")) {
                                    ustr try_inf = sub + u"\\" + tt_utf8_to_u16(sde->d_name);
                                    tt::TryBuf other;
                                    DWORD dummy = 0;
                                    if (read_file(try_inf, other, dummy) && trybuf_eq(other, data)) {
                                        staged_inf_out = try_inf;
                                        pkg_dir_out = sub;
                                        closedir(sd);
                                        free(usub);
                                        closedir(d);
                                        free(urepo);
                                        err_out = 0;
                                        return true;
                                    }
                                }
                            }
                            closedir(sd);
                        }
                        free(usub);
                    }
                }
            }
            closedir(d);
        }
        free(urepo);
    }
    err_out = ERR_NOT_FOUND;
    return false;
}

WINAPI BOOL tt_SetupUninstallOEMInfW(const WCHAR *inf_file, DWORD flags, void *reserved)
{
    (void)flags; (void)reserved;
    ustr name;
    if (!inf_file || !probe_wstr_in(inf_file, name)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (name.empty()) { set_error(ERR_FILE_NOT_FOUND); return FALSE; }
    if (name.find(u"..") != ustr::npos || name.find(u'\\') != ustr::npos || name.find(u'/') != ustr::npos) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    /* Scan DriverStore\FileRepository off g_driver_store_mu so directory I/O never blocks other callers. */
    ustr infdir = windows_dir() + u"\\inf";
    ustr target = infdir + u"\\" + name;
    if (!exists(target)) { set_error(ERR_FILE_NOT_FOUND); return FALSE; }

    tt::TryBuf data;
    DWORD err = 0;
    std::vector<std::pair<ustr, ustr>> to_rm;
    if (read_file(target, data, err)) {
        ustr repo = system_dir() + u"\\DriverStore\\FileRepository";
        char *urepo = tt_win_to_unix(u8(repo).c_str());
        if (urepo) {
            if (DIR *d = opendir(urepo)) {
                struct dirent *de;
                while ((de = readdir(d))) {
                    if (de->d_name[0] == '.') continue;
                    ustr sub = repo + u"\\" + tt_utf8_to_u16(de->d_name);
                    char *usub = tt_win_to_unix(u8(sub).c_str());
                    if (usub) {
                        if (DIR *sd = opendir(usub)) {
                            struct dirent *sde;
                            while ((sde = readdir(sd))) {
                                std::string fn(sde->d_name);
                                if (fn.size() > 4 && !strcasecmp(fn.c_str() + fn.size() - 4, ".inf")) {
                                    ustr cand_inf = sub + u"\\" + tt_utf8_to_u16(sde->d_name);
                                    tt::TryBuf other;
                                    DWORD dummy = 0;
                                    if (read_file(cand_inf, other, dummy) && trybuf_eq(other, data)) {
                                        to_rm.push_back({ sub, cand_inf });
                                        break;
                                    }
                                }
                            }
                            closedir(sd);
                        }
                        free(usub);
                    }
                }
                closedir(d);
            }
            free(urepo);
        }
    }

    tt::SysvScopedLock lk_ds(g_driver_store_mu);
    if (!exists(target)) { set_error(ERR_FILE_NOT_FOUND); return FALSE; }
    for (const auto &rm : to_rm) {
        tt::TryBuf cur;
        DWORD dummy = 0;
        if (read_file(rm.second, cur, dummy) && trybuf_eq(cur, data)) remove_tree_under_repo(rm.first);
    }

    /* Delete companion .pnf and catalog if present */
    if (name.size() > 4 && ieq(name.substr(name.size() - 4), u".inf")) {
        ustr stem = name.substr(0, name.size() - 4);
        ustr pnf = infdir + u"\\" + stem + u".pnf";
        if (exists(pnf)) guarded_delete(pnf);
        ustr cat = system_dir() + u"\\catroot\\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\\" + stem + u".cat";
        if (exists(cat)) guarded_delete(cat);
    }
    if (!guarded_delete(target)) return FALSE;
    {
        tt::SysvScopedLock lk(g_oem_orig_mu);
        g_oem_orig_inf.erase(u8(fold(name)));
    }
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupUninstallOEMInfA(const char *inf_file, DWORD flags, void *reserved)
{
    ustr name;
    if (!inf_file || !probe_astr_in(inf_file, name)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return tt_SetupUninstallOEMInfW(wc(name), flags, reserved);
}

constexpr LONG HR_E_INVALIDARG = (LONG)0x80070057;
constexpr LONG HR_FROM_W32(DWORD e) { return e == 0 ? 0 : (LONG)(0x80070000U | (e & 0xffffU)); }

static WORD current_sys_arch()
{
    SYSTEM_INFO_ si = {};
    k32<void (WINAPI *)(SYSTEM_INFO_ *)>("GetSystemInfo")(&si);
    return si.wProcessorArchitecture;
}

WINAPI LONG tt_DriverStoreFindDriverPackageW(const WCHAR *inf_path, void *unk1, void *unk2, WORD arch,
                                             void *unk4, WCHAR *ret_path, DWORD *ret_len)
{
    (void)unk1; (void)unk2; (void)unk4;
    ustr path;
    if (!inf_path || !probe_wstr_in(inf_path, path) || path.empty()) return HR_E_INVALIDARG;
    DWORD cap = 0;
    if (!ret_len || !tt_mem_writable(ret_len, sizeof(DWORD)) || !tt_peek_copy(&cap, ret_len, sizeof(cap)))
        return HR_E_INVALIDARG;
    size_t cap_bytes = 0;
    if (cap < MAX_PATH_ || !ret_path || !tt::checked_mul((size_t)cap, sizeof(WCHAR), &cap_bytes) ||
        !tt_mem_writable(ret_path, cap_bytes))
        return HR_E_INVALIDARG;
    if (arch != current_sys_arch()) return HR_E_INVALIDARG;

    ustr staged, pdir;
    DWORD err = 0;
    bool found = driver_store_find_pkg(path, arch, staged, pdir, err);
    if (found) {
        tt::SysvScopedLock lk_ds(g_driver_store_mu);
        if (!exists(staged)) { found = false; err = ERR_NOT_FOUND; }
    }
    if (!found) {
        const WCHAR zw = 0;
        const DWORD zlen = 0;
        if (!tt_poke_copy(ret_path, &zw, sizeof(zw)) || !tt_poke_copy(ret_len, &zlen, sizeof(zlen)))
            return HR_E_INVALIDARG;
        return HR_FROM_W32(err);
    }
    DWORD need = (DWORD)staged.size() + 1;
    if (!tt_poke_copy(ret_len, &need, sizeof(need))) return HR_E_INVALIDARG;
    if (need > cap) return HR_FROM_W32(ERR_INSUFFICIENT_BUFFER);
    if (!tt_poke_copy(ret_path, staged.c_str(), (size_t)need * sizeof(WCHAR))) return HR_E_INVALIDARG;
    return 0;
}

WINAPI LONG tt_DriverStoreFindDriverPackageA(const char *inf_path, void *unk1, void *unk2, WORD arch,
                                             void *unk4, char *ret_path, DWORD *ret_len)
{
    ustr path;
    if (!inf_path || !probe_astr_in(inf_path, path) || path.empty()) return HR_E_INVALIDARG;
    DWORD cap = 0;
    if (!ret_len || !tt_mem_writable(ret_len, sizeof(DWORD)) || !tt_peek_copy(&cap, ret_len, sizeof(cap)))
        return HR_E_INVALIDARG;
    if (cap < MAX_PATH_ || !ret_path || !tt_mem_writable(ret_path, cap)) return HR_E_INVALIDARG;
    WCHAR wbuf[MAX_PATH_ * 2] = {};
    DWORD wlen = MAX_PATH_ * 2;
    LONG hr = tt_DriverStoreFindDriverPackageW(wc(path), unk1, unk2, arch, unk4, wbuf, &wlen);
    if (hr != 0) {
        const char za = 0;
        const DWORD zlen = 0;
        if (!tt_poke_copy(ret_path, &za, sizeof(za)) || !tt_poke_copy(ret_len, &zlen, sizeof(zlen)))
            return HR_E_INVALIDARG;
        return hr;
    }
    std::string a = u16_to_ansi(wz(wbuf));
    DWORD need = (DWORD)a.size() + 1;
    if (!tt_poke_copy(ret_len, &need, sizeof(need))) return HR_E_INVALIDARG;
    if (need > cap) return HR_FROM_W32(ERR_INSUFFICIENT_BUFFER);
    if (!tt_poke_copy(ret_path, a.c_str(), need)) return HR_E_INVALIDARG;
    return 0;
}

/* 0 (also when it is not in there) or the Win32 error of what could not be written */
[[nodiscard]] static DWORD extract_one_from_cab(const ustr &cab_path, const ustr &want_name, const ustr &dst_file)
{
    char *u = tt_win_to_unix(u8(cab_path).c_str());
    int fd = u ? tt_open_regular_ro(u) : -1;
    free(u);
    if (fd < 0) return 0;
    tt_cab cab;
    tt_cab_from_fd(cab, fd);
    if (!cab.open()) { close(fd); return 0; }
    DWORD err = 0;
    ustr want_base = fold(base_of(want_name));
    for (size_t i = 0; i < cab.files.size(); i++) {
        ustr fn = msi::u16(cab.files[i].name.c_str());
        for (char16_t &c : fn) if (c == u'/') c = u'\\';
        if (ieq(fn, want_name) || fold(base_of(fn)) == want_base) {
            make_dirs(dir_of(dst_file));
            typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
            typedef BOOL (WINAPI *ch_t)(HANDLE);
            prepare_overwrite(dst_file);
            HANDLE hf = k32<cf_t>("CreateFileW")(wc(dst_file), 0x40000000u, 0, nullptr, 2 /* CREATE_ALWAYS */, 0x80, nullptr);
            if (hf == (HANDLE)-1) {
                err = last_error() ? last_error() : ERR_ACCESS_DENIED;
            } else {
                std::vector<bool> want(cab.files.size(), false);
                want[i] = true;
                bool got = cab.extract([&](size_t, const uint8_t *p, size_t n, bool) -> bool {
                    while (n > 0) {
                        DWORD chunk = n > 0x7fffffffu ? 0x7fffffffu : (DWORD)n;
                        DWORD wr = 0;
                        BOOL put = tt_file_write_host(hf, p, chunk, &wr);
                        if (!put || wr != chunk) {
                            err = !put && last_error() ? last_error() : 112 /* ERROR_DISK_FULL */;
                            return false;
                        }
                        p += chunk;
                        n -= chunk;
                    }
                    return true;
                }, want);
                if (got) err = tt_handle_close_error(hf);
                k32<ch_t>("CloseHandle")(hf);
                if (!got || err) guarded_delete(dst_file);
            }
            break;
        }
    }
    close(fd);
    return err;
}

/* 0 or the Win32 error; a file the package does not have is none */
[[nodiscard]] static DWORD stage_driver_store_copyfiles(void *h, const ustr &src_dir, const ustr &pdir, WORD arch)
{
    ustr arch_tok = (arch == 9) ? u"ntamd64" : (arch == 0) ? u"ntx86" : (arch == 12) ? u"ntarm64" : u"nt";
    auto field_w = [&](INFCONTEXT *c, DWORD idx) -> ustr {
        WCHAR b[MAX_PATH_ * 2] = {};
        if (!tt_SetupGetStringFieldW(c, idx, b, MAX_PATH_ * 2, nullptr) || !*b) return ustr();
        return wz(b);
    };
    auto safe_rel = [](const ustr &r) -> bool {
        return r.find(u"..") == ustr::npos && r.find(u':') == ustr::npos;
    };

    /* Collect active install sections from [Manufacturer] matching `arch` */
    std::vector<ustr> inst_secs;
    INFCONTEXT mc{};
    if (find_first(h, u"Manufacturer", nullptr, &mc)) {
        do {
            ustr models = field_w(&mc, 1);
            if (models.empty()) continue;
            DWORD nf = tt_SetupGetFieldCount(&mc);
            std::vector<ustr> targets;
            for (DWORD fi = 2; fi <= nf; fi++) {
                ustr t = field_w(&mc, fi);
                if (!t.empty()) targets.push_back(t);
            }
            ustr chosen_m;
            if (targets.empty()) chosen_m = models;
            else {
                ustr best_a, best_nt;
                for (const ustr &t : targets) {
                    ustr tl = fold(t);
                    if (tl == arch_tok || tl.rfind(arch_tok + u".", 0) == 0) {
                        if (best_a.empty()) best_a = models + u"." + t;
                    } else if (tl == u"nt" || tl.rfind(u"nt.", 0) == 0) {
                        if (best_nt.empty()) best_nt = models + u"." + t;
                    }
                }
                chosen_m = !best_a.empty() ? best_a : best_nt;
            }
            if (chosen_m.empty()) continue;
            INFCONTEXT lc{};
            if (!find_first(h, chosen_m, nullptr, &lc)) continue;
            do {
                ustr isec = field_w(&lc, 1);
                if (isec.empty()) continue;
                ustr picked = isec;
                INFCONTEXT tc{};
                if (find_first(h, isec + u"." + arch_tok, nullptr, &tc)) picked = isec + u"." + arch_tok;
                else if (find_first(h, isec + u".nt", nullptr, &tc)) picked = isec + u".nt";
                inst_secs.push_back(picked);
                if (find_first(h, picked + u".CoInstallers", nullptr, &tc))
                    inst_secs.push_back(picked + u".CoInstallers");
                else if (picked != isec)
                    inst_secs.push_back(isec + u".CoInstallers");
            } while (tt_SetupFindNextLine(&lc, &lc));
        } while (tt_SetupFindNextLine(&mc, &mc));
    }

    /* Collect unique source filenames referenced by CopyFiles */
    std::vector<ustr> src_files;
    auto add_src = [&](const ustr &f) {
        if (f.empty() || !safe_rel(f)) return;
        ustr fl = fold(f);
        for (const auto &x : src_files) if (fold(x) == fl) return;
        src_files.push_back(f);
    };
    auto inf_obj = inf_of(h);
    if (!inf_obj) return 0;
    for (const ustr &sec : inst_secs) {
        each_value(inf_obj.get(), sec, u"CopyFiles", [&](const ustr &v) -> BOOL {
            if (v[0] == u'@') { add_src(v.substr(1)); return TRUE; }
            INFCONTEXT fc{};
            if (find_first(h, v, nullptr, &fc)) {
                do {
                    ustr dst_n = field_w(&fc, 1);
                    ustr src_n = field_w(&fc, 2);
                    add_src(src_n.empty() ? dst_n : src_n);
                } while (tt_SetupFindNextLine(&fc, &fc));
            }
            return TRUE;
        });
    }

    /* Stage each file preserving disk/file subdirectories and extracting from cabinets */
    ustr sdf_arch = u"SourceDisksFiles." + arch_tok;
    ustr sdn_arch = u"SourceDisksNames." + arch_tok;
    for (const ustr &sf : src_files) {
        ustr disk_id, file_sub, disk_tag, disk_sub;
        INFCONTEXT fc{};
        if (find_first(h, sdf_arch, &sf, &fc) || find_first(h, u"SourceDisksFiles", &sf, &fc)) {
            disk_id = field_w(&fc, 1);
            file_sub = field_w(&fc, 2);
        }
        if (!disk_id.empty()) {
            INFCONTEXT dc{};
            if (find_first(h, sdn_arch, &disk_id, &dc) || find_first(h, u"SourceDisksNames", &disk_id, &dc)) {
                disk_tag = field_w(&dc, 2);
                disk_sub = field_w(&dc, 4);
            }
        }
        if (!safe_rel(file_sub) || !safe_rel(disk_sub)) continue;
        ustr rel;
        if (!disk_sub.empty()) rel = disk_sub;
        if (!file_sub.empty()) rel = rel.empty() ? file_sub : join(rel, file_sub);
        ustr s_full = rel.empty() ? join(src_dir, sf) : join(join(src_dir, rel), sf);
        ustr d_full = rel.empty() ? join(pdir, sf) : join(join(pdir, rel), sf);
        if (exists(d_full)) continue;   /* the catalog is copied already, and may be read-only */
        if (exists(s_full)) {
            if (!make_dirs(dir_of(d_full)) || (prepare_overwrite(d_full), !tt_copy_file_over(wc(s_full), wc(d_full), FALSE)))
                return last_error() ? last_error() : ERR_ACCESS_DENIED;
        } else if (disk_tag.size() > 4 && ieq(disk_tag.substr(disk_tag.size() - 4), u".cab") && safe_rel(disk_tag)) {
            ustr cab_p = rel.empty() ? join(src_dir, disk_tag) : join(join(src_dir, rel), disk_tag);
            if (!exists(cab_p)) cab_p = join(src_dir, disk_tag);
            if (exists(cab_p)) if (DWORD e = extract_one_from_cab(cab_p, sf, d_full)) return e;
        }
    }
    return 0;
}

static LONG driver_store_add_locked(const ustr &path, WORD arch, bool publish_oem, ustr &dst_out)
{
    ustr src = full_path(path);
    tt::TryBuf data;
    DWORD err = 0;
    if (!read_file(src, data, err)) return HR_FROM_W32(err);
    void *h = open_inf(src, INF_STYLE_WIN4 | INF_STYLE_OLDNT, nullptr);
    if (h == (void *)-1) return HR_FROM_W32(last_error() ? last_error() : ERR_BAD_FORMAT);

    ustr base = fold(base_of(src));
    ustr pdir = driver_store_pkg_dir(base, arch, data);
    ustr dst = pdir + u"\\" + base;
    if (!exists(dst)) {
        if (!make_dirs(pdir)) {
            DWORD e = last_error();
            tt_SetupCloseInfFile(h);
            return HR_FROM_W32(e ? e : ERR_PATH_NOT_FOUND);
        }
        prepare_overwrite(dst);
        if (!tt_copy_file_over(wc(src), wc(dst), FALSE)) {
            DWORD e = last_error();
            tt_SetupCloseInfFile(h);
            remove_tree_under_repo(pdir);
            return HR_FROM_W32(e);
        }
        DWORD e = 0;
        /* Copy companion catalog if named in [Version] CatalogFile */
        INFCONTEXT c;
        ustr key = u"CatalogFile";
        WCHAR b[MAX_PATH_] = {};
        if (find_first(h, u"Version", &key, &c) && tt_SetupGetStringFieldW(&c, 1, b, MAX_PATH_, nullptr) && *b) {
            ustr cat_val = wz(b);
            ustr cat_base = base_of(cat_val);
            if (!stays_below(cat_val)) {
                e = 123 /* ERROR_INVALID_NAME */;
            } else if (!cat_base.empty() && cat_base != u"." && cat_base != u".." && cat_base.find(u':') == ustr::npos) {
                ustr cat_src = join(dir_of(src), cat_val);
                ustr cat_dst = pdir + u"\\" + cat_base;
                if (exists(cat_src) && (prepare_overwrite(cat_dst), !tt_copy_file_over(wc(cat_src), wc(cat_dst), FALSE)))
                    e = last_error() ? last_error() : ERR_ACCESS_DENIED;
            }
        }
        if (!e) e = stage_driver_store_copyfiles(h, dir_of(src), pdir, arch);
        if (e) {   /* half a package would count as staged from now on */
            tt_SetupCloseInfFile(h);
            remove_tree_under_repo(pdir);
            return HR_FROM_W32(e);
        }
    }
    tt_SetupCloseInfFile(h);

    if (publish_oem) {
        ustr oem_dest;
        if (!copy_oem_inf_locked(src, SPOST_NONE, 0, oem_dest, false) && last_error() != 0xE000022Fu /* a package without its catalog: only staged */)
            return HR_FROM_W32(last_error());
    }
    dst_out = dst;
    return 0;
}

static LONG driver_store_add_impl(const ustr &path, WORD arch, bool publish_oem, ustr &dst_out)
{
    tt::SysvScopedLock lk(g_driver_store_mu);
    return driver_store_add_locked(path, arch, publish_oem, dst_out);
}

WINAPI LONG tt_DriverStoreAddDriverPackageW(const WCHAR *inf_path, void *unk1, void *unk2, WORD arch,
                                            WCHAR *ret_path, DWORD *ret_len)
{
    (void)unk1; (void)unk2;
    ustr path;
    if (!inf_path || !probe_wstr_in(inf_path, path) || path.empty()) return HR_E_INVALIDARG;
    if (!ret_len || !tt_mem_writable(ret_len, sizeof(DWORD))) return HR_E_INVALIDARG;
    DWORD cap = *ret_len;
    size_t cap_bytes = 0;
    if (cap < MAX_PATH_ || !ret_path || !tt::checked_mul((size_t)cap, sizeof(WCHAR), &cap_bytes) ||
        !tt_mem_writable(ret_path, cap_bytes))
        return HR_E_INVALIDARG;
    if (arch != current_sys_arch()) return HR_E_INVALIDARG;

    ustr dst;
    LONG hr = driver_store_add_impl(path, arch, true, dst);
    if (hr != 0) return hr;

    DWORD need = (DWORD)dst.size() + 1;
    *ret_len = need;
    if (need > cap) return HR_FROM_W32(ERR_INSUFFICIENT_BUFFER);
    memcpy(ret_path, dst.c_str(), (size_t)need * sizeof(WCHAR));
    return 0;
}

WINAPI LONG tt_DriverStoreAddDriverPackageA(const char *inf_path, void *unk1, void *unk2, WORD arch,
                                            char *ret_path, DWORD *ret_len)
{
    ustr path;
    if (!inf_path || !probe_astr_in(inf_path, path) || path.empty()) return HR_E_INVALIDARG;
    if (!ret_len || !tt_mem_writable(ret_len, sizeof(DWORD))) return HR_E_INVALIDARG;
    DWORD cap = *ret_len;
    if (cap < MAX_PATH_ || !ret_path || !tt_mem_writable(ret_path, cap)) return HR_E_INVALIDARG;
    WCHAR wbuf[MAX_PATH_ * 2] = {};
    DWORD wlen = MAX_PATH_ * 2;
    LONG hr = tt_DriverStoreAddDriverPackageW(wc(path), unk1, unk2, arch, wbuf, &wlen);
    if (hr != 0) return hr;
    std::string a = u16_to_ansi(wz(wbuf));
    DWORD need = (DWORD)a.size() + 1;
    *ret_len = need;
    if (need > cap) return HR_FROM_W32(ERR_INSUFFICIENT_BUFFER);
    memcpy(ret_path, a.c_str(), need);
    return 0;
}

WINAPI LONG tt_DriverStoreDeleteDriverPackageW(const WCHAR *inf_path, void *unk1, void *unk2)
{
    (void)unk1; (void)unk2;
    ustr path;
    if (!inf_path || !probe_wstr_in(inf_path, path) || path.empty()) return HR_E_INVALIDARG;
    /* Scan DriverStore and %windir%\inf off g_driver_store_mu; re-verify and delete under lock. */
    ustr staged, pdir;
    DWORD err = 0;
    if (!driver_store_find_pkg(path, current_sys_arch(), staged, pdir, err)) {
        return HR_FROM_W32(err == ERR_NOT_FOUND ? ERR_FILE_NOT_FOUND : err);
    }
    ustr infdir = windows_dir() + u"\\inf";
    tt::TryBuf data;
    std::vector<ustr> matches;
    if (read_file(staged, data, err)) {
        if (char *uinfdir = tt_win_to_unix(u8(infdir).c_str())) {
            if (DIR *d = opendir(uinfdir)) {
                struct dirent *de;
                while ((de = readdir(d))) {
                    if (!is_oem_inf_filename(de->d_name)) continue;
                    ustr name = tt_utf8_to_u16(de->d_name);
                    ustr cand = infdir + u"\\" + name;
                    tt::TryBuf other;
                    DWORD dummy = 0;
                    if (read_file(cand, other, dummy) && trybuf_eq(other, data))
                        matches.push_back(name);
                }
                closedir(d);
            }
            free(uinfdir);
        }
    }
    tt::SysvScopedLock lk_ds(g_driver_store_mu);
    if (!exists(staged)) return HR_FROM_W32(ERR_FILE_NOT_FOUND);
    for (const ustr &name : matches) {
        ustr cand = infdir + u"\\" + name;
        tt::TryBuf cur;
        DWORD dummy = 0;
        if (!read_file(cand, cur, dummy) || !trybuf_eq(cur, data)) continue;
        guarded_delete(cand);
        ustr stem = name.substr(0, name.size() - 4);
        ustr pnf = infdir + u"\\" + stem + u".pnf";
        if (exists(pnf)) guarded_delete(pnf);
        ustr cat = system_dir() + u"\\catroot\\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\\" + stem + u".cat";
        if (exists(cat)) guarded_delete(cat);
        tt::SysvScopedLock lk(g_oem_orig_mu);
        g_oem_orig_inf.erase(u8(fold(name)));
    }
    remove_tree_under_repo(pdir);
    return 0;
}

WINAPI LONG tt_DriverStoreDeleteDriverPackageA(const char *inf_path, void *unk1, void *unk2)
{
    ustr path;
    if (!inf_path || !probe_astr_in(inf_path, path) || path.empty()) return HR_E_INVALIDARG;
    return tt_DriverStoreDeleteDriverPackageW(wc(path), unk1, unk2);
}

/* ---- DriverStoreEnumDriverPackage & remaining setupapi 100% Wine .spec closure ---- */

static std::vector<ustr> collect_driver_store_infs()
{
    std::vector<ustr> out;
    ustr repo = system_dir() + u"\\DriverStore\\FileRepository";
    char *urepo = tt_win_to_unix(u8(repo).c_str());
    if (!urepo) return out;
    if (DIR *d = opendir(urepo)) {
        struct dirent *de;
        while ((de = readdir(d))) {
            if (de->d_name[0] == '.') continue;
            ustr sub = repo + u"\\" + tt_utf8_to_u16(de->d_name);
            char *usub = tt_win_to_unix(u8(sub).c_str());
            if (!usub) continue;
            if (DIR *sd = opendir(usub)) {
                struct dirent *sde;
                while ((sde = readdir(sd))) {
                    if (sde->d_name[0] == '.') continue;
                    std::string fn(sde->d_name);
                    if (fn.size() >= 4) {
                        std::string ext = fn.substr(fn.size() - 4);
                        for (char &ch : ext) if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 32);
                        if (ext == ".inf") out.push_back(sub + u"\\" + tt_utf8_to_u16(fn.c_str()));
                    }
                }
                closedir(sd);
            }
            free(usub);
        }
        closedir(d);
    }
    free(urepo);
    return out;
}

WINAPI LONG tt_DriverStoreEnumDriverPackageW(BOOL (WINAPI *callback)(const WCHAR *, void *), void *ctx)
{
    if (!tt_code_callable((const void *)callback)) return HR_E_INVALIDARG;
    auto *infs = new (std::nothrow) std::vector<ustr>(collect_driver_store_infs());
    if (!infs) return (LONG)0x8007000Eu;
    tt::UnwindUndo infs_undo(infs, [](void *v) { delete (std::vector<ustr> *)v; });
    for (const ustr &p : *infs) {
        size_t nb = (p.size() + 1) * sizeof(WCHAR);
        WCHAR *gp = (WCHAR *)tt_heap_alloc(nb, false);
        if (!gp) { infs_undo.end(); delete infs; return (LONG)0x8007000Eu; }
        memcpy(gp, wc(p), nb);
        tt::UnwindUndo gp_undo(gp, tt_heap_free);
        BOOL cont = FALSE;
        { tt::AppCall app; cont = callback(gp, ctx); }
        gp_undo.end();
        tt_heap_free(gp);
        if (!cont) break;
    }
    infs_undo.end();
    delete infs;
    return 0;
}

WINAPI LONG tt_DriverStoreEnumDriverPackageA(BOOL (WINAPI *callback)(const char *, void *), void *ctx)
{
    if (!tt_code_callable((const void *)callback)) return HR_E_INVALIDARG;
    auto *infs = new (std::nothrow) std::vector<ustr>(collect_driver_store_infs());
    if (!infs) return (LONG)0x8007000Eu;
    tt::UnwindUndo infs_undo(infs, [](void *v) { delete (std::vector<ustr> *)v; });
    for (const ustr &p : *infs) {
        char *ga = nullptr;
        {
            std::string a = u16_to_ansi(p);
            ga = (char *)tt_heap_alloc(a.size() + 1, false);
            if (ga) memcpy(ga, a.c_str(), a.size() + 1);
        }
        if (!ga) { infs_undo.end(); delete infs; return (LONG)0x8007000Eu; }
        tt::UnwindUndo ga_undo(ga, tt_heap_free);
        BOOL cont = FALSE;
        { tt::AppCall app; cont = callback(ga, ctx); }
        ga_undo.end();
        tt_heap_free(ga);
        if (!cont) break;
    }
    infs_undo.end();
    delete infs;
    return 0;
}

WINAPI BYTE tt_GetCurrentDriverSigningPolicy(BOOL ignore_non_interactive)
{
    (void)ignore_non_interactive;
    typedef LONG (WINAPI *open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *qv_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *close_t)(HANDLE);
    auto ropen = adv<open_t>("RegOpenKeyExW");
    auto rqv = adv<qv_t>("RegQueryValueExW");
    auto rclose = adv<close_t>("RegCloseKey");
    BYTE policy = 1; /* DRIVERSIGN_WARNING */
    if (ropen && rqv && rclose) {
        HANDLE hk = nullptr;
        if (!ropen((HANDLE)(ULONG_PTR)0x80000002u /* HKLM */,
                   wc(u"SOFTWARE\\Microsoft\\Driver Signing"), 0, 0x20019 /* KEY_READ */, &hk) && hk) {
            DWORD ty = 0, sz = 4;
            BYTE buf[4] = {};
            if (!rqv(hk, wc(u"Policy"), nullptr, &ty, buf, &sz) && sz >= 1) {
                if (ty == 3 /* REG_BINARY */ || ty == 4 /* REG_DWORD */) {
                    if (buf[0] <= 2) policy = buf[0];
                }
            }
            rclose(hk);
        }
    }
    return policy;
}

#ifdef __x86_64__
#pragma pack(push, 8)
#else
#pragma pack(push, 1)
#endif
struct SP_BACKUP_QUEUE_PARAMS_V1_A_ {
    DWORD cbSize;
    char FullInfPath[260];
    INT FilenameOffset;
};
struct SP_BACKUP_QUEUE_PARAMS_V2_A_ {
    DWORD cbSize;
    char FullInfPath[260];
    INT FilenameOffset;
    char ReinstallInstance[260];
};
struct SP_BACKUP_QUEUE_PARAMS_V1_W_ {
    DWORD cbSize;
    WCHAR FullInfPath[260];
    INT FilenameOffset;
};
struct SP_BACKUP_QUEUE_PARAMS_V2_W_ {
    DWORD cbSize;
    WCHAR FullInfPath[260];
    INT FilenameOffset;
    WCHAR ReinstallInstance[260];
};
#pragma pack(pop)
static_assert(sizeof(SP_BACKUP_QUEUE_PARAMS_V1_A_) == 268, "SP_BACKUP_QUEUE_PARAMS_V1_A");
static_assert(sizeof(SP_BACKUP_QUEUE_PARAMS_V2_A_) == 528, "SP_BACKUP_QUEUE_PARAMS_V2_A");
static_assert(sizeof(SP_BACKUP_QUEUE_PARAMS_V1_W_) == 528, "SP_BACKUP_QUEUE_PARAMS_V1_W");
static_assert(sizeof(SP_BACKUP_QUEUE_PARAMS_V2_W_) == 1048, "SP_BACKUP_QUEUE_PARAMS_V2_W");

WINAPI BOOL tt_SetupGetBackupInformationW(void *hq, void *params)
{
    auto q = queue_of(hq);
    if (!q) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!params || !tt_mem_readable(params, sizeof(DWORD))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    DWORD cb = 0;
    memcpy(&cb, params, sizeof(cb));
    if (cb != sizeof(SP_BACKUP_QUEUE_PARAMS_V1_W_) && cb != sizeof(SP_BACKUP_QUEUE_PARAMS_V2_W_)) {
        set_error(ERR_INVALID_USER_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(params, cb)) { set_error(ERR_INVALID_USER_BUFFER); return FALSE; }
    memset((char *)params + sizeof(DWORD), 0, cb - sizeof(DWORD));
    set_error(ERR_FILE_NOT_FOUND);
    return FALSE;
}

WINAPI BOOL tt_SetupGetBackupInformationA(void *hq, void *params)
{
    auto q = queue_of(hq);
    if (!q) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!params || !tt_mem_readable(params, sizeof(DWORD))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    DWORD cb = 0;
    memcpy(&cb, params, sizeof(cb));
    if (cb != sizeof(SP_BACKUP_QUEUE_PARAMS_V1_A_) && cb != sizeof(SP_BACKUP_QUEUE_PARAMS_V2_A_)) {
        set_error(ERR_INVALID_USER_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(params, cb)) { set_error(ERR_INVALID_USER_BUFFER); return FALSE; }
    memset((char *)params + sizeof(DWORD), 0, cb - sizeof(DWORD));
    set_error(ERR_FILE_NOT_FOUND);
    return FALSE;
}

WINAPI BOOL tt_SetupGetInfSections(void *hinf, WCHAR *buf, UINT buf_size, UINT *req_size)
{
    auto f = inf_of(hinf);
    if (!f) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (req_size && !tt_mem_writable(req_size, sizeof(*req_size))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!buf && buf_size != 0) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (buf && buf_size > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)buf_size, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes)) {
            set_error(ERR_INVALID_USER_BUFFER);
            return FALSE;
        }
    }
    std::vector<WCHAR> msz;
    std::set<ustr> seen;
    for (const Inf *cur : inf_chain(f.get())) {
        for (const auto &sec : cur->sections) {
            ustr low = fold(sec.name);
            if (!seen.insert(low).second) continue;
            msz.insert(msz.end(), sec.name.begin(), sec.name.end());
            msz.push_back(0);
        }
    }
    msz.push_back(0);
    UINT need = (UINT)msz.size();
    if (req_size) *req_size = need;
    if (!buf) { set_error(0); return TRUE; }
    if (buf_size < need) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(buf, msz.data(), (size_t)need * sizeof(WCHAR));
    set_error(0);
    return TRUE;
}

static bool lookup_single_source_file_size(void *hinf, const ustr &fname, uint64_t &size_out)
{
    auto hsp = inf_of(hinf);
    Inf *h = hsp.get();
    if (!h) return false;
    INFCONTEXT c;
    if (find_decorated(h, u"SourceDisksFiles", fname, &c)) {
        INT sz = 0;
        if (tt_SetupGetIntField(&c, 3, &sz) && sz >= 0) {
            size_out = (uint64_t)(uint32_t)sz;
            return true;
        }
        /* Field 3 missing: check disk file relative to INF dir */
        {
            WCHAR sub[MAX_PATH_] = {};
            ustr subdir;
            if (tt_SetupGetStringFieldW(&c, 2, sub, MAX_PATH_, nullptr) && *sub) subdir = wz(sub);
            ustr full = join(subdir.empty() ? dir_of(h->path) : join(dir_of(h->path), subdir), fname);
            char *up = tt_win_to_unix(u8(full).c_str());
            if (up) {
                struct stat st{};
                bool ok = (stat(up, &st) == 0 && S_ISREG(st.st_mode));
                free(up);
                if (ok) { size_out = (uint64_t)st.st_size; return true; }
            }
        }
        /* Entry exists in SourceDisksFiles without explicit size: default 0 */
        size_out = 0;
        return true;
    }
    return false;
}

static BOOL get_source_file_size_impl(void *hinf, INFCONTEXT *ctx, const ustr *fname_in,
                                      const ustr *section_in, DWORD *size_out, UINT rounding)
{
    auto hsp = inf_of(hinf);
    Inf *h = hsp.get();
    if (!h) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!size_out || !tt_mem_writable(size_out, sizeof(*size_out))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    uint64_t total = 0;
    auto round_add = [&](uint64_t s) -> bool {
        if (rounding > 1) {
            uint64_t r = (uint64_t)rounding;
            if (s > UINT64_MAX - (r - 1)) return false;
            s = ((s + r - 1) / r) * r;
        }
        if (s > UINT32_MAX || total > UINT32_MAX - s) return false;
        total += s;
        return true;
    };
    if (section_in && !section_in->empty()) {
        INFCONTEXT lc;
        if (!find_first(hinf, *section_in, nullptr, &lc)) { set_error(E_SECTION_NOT_FOUND); return FALSE; }
        do {
            WCHAR b[MAX_PATH_] = {};
            ustr fn;
            if (tt_SetupGetStringFieldW(&lc, 2, b, MAX_PATH_, nullptr) && *b) fn = wz(b);
            else if (tt_SetupGetStringFieldW(&lc, 1, b, MAX_PATH_, nullptr) && *b) fn = wz(b);
            if (!fn.empty()) {
                uint64_t sz = 0;
                if (!lookup_single_source_file_size(hinf, fn, sz)) { set_error(E_LINE_NOT_FOUND); return FALSE; }
                if (!round_add(sz)) { set_error(ERR_INVALID_DATA); return FALSE; }
            }
        } while (tt_SetupFindNextLine(&lc, &lc));
    } else {
        ustr fn;
        if (fname_in && !fname_in->empty()) {
            fn = *fname_in;
        } else if (ctx) {
            if (!tt_mem_readable(ctx, sizeof(INFCONTEXT))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
            WCHAR b[MAX_PATH_] = {};
            if (tt_SetupGetStringFieldW(ctx, 2, b, MAX_PATH_, nullptr) && *b) fn = wz(b);
            else if (tt_SetupGetStringFieldW(ctx, 1, b, MAX_PATH_, nullptr) && *b) fn = wz(b);
        }
        if (fn.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
        uint64_t sz = 0;
        if (!lookup_single_source_file_size(hinf, fn, sz)) { set_error(E_LINE_NOT_FOUND); return FALSE; }
        if (!round_add(sz)) { set_error(ERR_INVALID_DATA); return FALSE; }
    }
    *size_out = (DWORD)total;
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupGetSourceFileSizeW(void *hinf, INFCONTEXT *ctx, const WCHAR *fname,
                                       const WCHAR *section, DWORD *file_size, UINT rounding)
{
    ustr fn, sec;
    if (fname && !probe_wstr_in(fname, fn)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (section && !probe_wstr_in(section, sec)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return get_source_file_size_impl(hinf, ctx, fname ? &fn : nullptr, section ? &sec : nullptr, file_size, rounding);
}

WINAPI BOOL tt_SetupGetSourceFileSizeA(void *hinf, INFCONTEXT *ctx, const char *fname,
                                       const char *section, DWORD *file_size, UINT rounding)
{
    ustr fn, sec;
    if (fname && !probe_astr_in(fname, fn)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (section && !probe_astr_in(section, sec)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return get_source_file_size_impl(hinf, ctx, fname ? &fn : nullptr, section ? &sec : nullptr, file_size, rounding);
}

WINAPI BOOL tt_SetupInstallServicesFromInfSectionExW(void *hinf, const WCHAR *section, DWORD flags,
                                                     void *dev_set, void *dev_data, void *res1, void *res2)
{
    (void)dev_set;
    if (res1 || res2) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (dev_data && !tt_mem_readable(dev_data, sizeof(DWORD))) { set_error(ERR_INVALID_USER_BUFFER); return FALSE; }
    ustr sec;
    if (!section || !probe_wstr_in(section, sec) || sec.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return tt_SetupInstallServicesFromInfSectionW(hinf, wc(sec), flags);
}

WINAPI BOOL tt_SetupInstallServicesFromInfSectionExA(void *hinf, const char *section, DWORD flags,
                                                     void *dev_set, void *dev_data, void *res1, void *res2)
{
    (void)dev_set;
    if (res1 || res2) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (dev_data && !tt_mem_readable(dev_data, sizeof(DWORD))) { set_error(ERR_INVALID_USER_BUFFER); return FALSE; }
    ustr sec;
    if (!section || !probe_astr_in(section, sec) || sec.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return tt_SetupInstallServicesFromInfSectionW(hinf, wc(sec), flags);
}

WINAPI BOOL tt_SetupSetDirectoryIdExW(void *hinf, DWORD id, const WCHAR *dir, DWORD flags, DWORD res1, void *res2)
{
    if (res1 || res2 || (flags & ~1u /* SETDIRID_NOT_FULL_PATH */)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr d;
    if (dir && !probe_wstr_in(dir, d)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return set_dirid(hinf, id, dir ? &d : nullptr);
}

WINAPI BOOL tt_SetupSetDirectoryIdExA(void *hinf, DWORD id, const char *dir, DWORD flags, DWORD res1, void *res2)
{
    if (res1 || res2 || (flags & ~1u /* SETDIRID_NOT_FULL_PATH */)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr d;
    if (dir && !probe_astr_in(dir, d)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return set_dirid(hinf, id, dir ? &d : nullptr);
}

static pthread_mutex_t g_plat_override_lock = PTHREAD_MUTEX_INITIALIZER;
static ustr g_plat_override;

WINAPI BOOL tt_SetupSetPlatformPathOverrideW(const WCHAR *override_path)
{
    ustr s;
    if (override_path && !probe_wstr_in(override_path, s)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    tt::SysvScopedLock l(g_plat_override_lock);
    g_plat_override = override_path ? s : ustr();
    set_error(0);
    return TRUE;
}

WINAPI BOOL tt_SetupSetPlatformPathOverrideA(const char *override_path)
{
    ustr s;
    if (override_path && !probe_astr_in(override_path, s)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    tt::SysvScopedLock l(g_plat_override_lock);
    g_plat_override = override_path ? s : ustr();
    set_error(0);
    return TRUE;
}

/* ---- SetupAPI pSetup* & Win2K/XP utility helpers ---- */

WINAPI BOOL tt_ConcatenatePaths(WCHAR *target, const WCHAR *path, DWORD target_buf_size, DWORD *req_size)
{
    if (req_size && !tt_mem_writable(req_size, sizeof(*req_size))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr t, p;
    if (!target || !probe_wstr_in(target, t)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!path || !probe_wstr_in(path, p)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (target_buf_size > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)target_buf_size, sizeof(WCHAR), &bytes) || !tt_mem_writable(target, bytes)) {
            set_error(ERR_INVALID_USER_BUFFER);
            return FALSE;
        }
    }
    ustr joined;
    if (t.empty()) joined = p;
    else if (p.empty()) joined = t;
    else {
        while (!t.empty() && (t.back() == u'\\' || t.back() == u'/')) t.pop_back();
        size_t ps = 0;
        while (ps < p.size() && (p[ps] == u'\\' || p[ps] == u'/')) ps++;
        joined = t + u"\\" + p.substr(ps);
    }
    DWORD need = (DWORD)joined.size() + 1;
    if (req_size) *req_size = need;
    if (target_buf_size < need) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(target, joined.c_str(), (size_t)need * sizeof(WCHAR));
    set_error(0);
    return TRUE;
}

WINAPI const WCHAR *tt_MyGetFileTitle(const WCHAR *path)
{
    if (!path) return nullptr;
    size_t len = 0;
    if (!tt_peek_len(path, &len)) return nullptr;
    const WCHAR *last = path;
    for (size_t i = 0; i < len; i++) {
        if (path[i] == u'\\' || path[i] == u'/' || path[i] == u':')
            last = path + i + 1;
    }
    return last;
}

WINAPI BOOL tt_StringTableEnum(void *h, void *extra_buf, DWORD extra_buf_size,
                               BOOL (WINAPI *cb)(void *, DWORD, const WCHAR *, void *, DWORD, LPARAM),
                               LPARAM lparam)
{
    SetupStringTable *t = (SetupStringTable *)h;
    if (!t || !tt_code_callable((const void *)cb)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (extra_buf_size > 0 && (!extra_buf || !tt_mem_writable(extra_buf, extra_buf_size))) {
        set_error(ERR_INVALID_USER_BUFFER);
        return FALSE;
    }
    struct SnapEntry { uint32_t id; ustr str; std::vector<BYTE> extra; };
    auto *snap = new (std::nothrow) std::vector<SnapEntry>();
    if (!snap) { set_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    {
        tt::SysvScopedLock l(g_st_lock);
        if (!g_st_tables.count(t) || !t->data) { delete snap; set_error(ERR_INVALID_HANDLE); return FALSE; }
        uint32_t off = ST_HEADER_BYTES;
        while (off < t->nextoffset) {
            size_t wlen = 0;
            if (!st_valid_id(t, off, &wlen)) break;
            const WCHAR *s = (const WCHAR *)(t->data + off + sizeof(uint32_t));
            SnapEntry e;
            e.id = off;
            if (!tt::try_str_reserve(e.str, wlen) ||
                (t->max_extra_size > 0 && !tt::try_vec_grow(e.extra, t->max_extra_size)) ||
                !tt::try_vec_grow(*snap, snap->size() + 1)) {
                l.unlock();
                delete snap;
                set_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            e.str.assign((const char16_t *)s, wlen);
            if (t->max_extra_size > 0) {
                const BYTE *ex = (const BYTE *)(t->data + off + sizeof(uint32_t) + (wlen + 1) * sizeof(WCHAR));
                e.extra.assign(ex, ex + t->max_extra_size);
            }
            snap->push_back(std::move(e));
            uint32_t rec = (uint32_t)(sizeof(uint32_t) + (wlen + 1) * sizeof(WCHAR) + t->max_extra_size);
            if (rec == 0 || off > t->nextoffset - rec) break;
            off += rec;
        }
    }
    tt::UnwindUndo snap_undo(snap, [](void *v) { delete (std::vector<SnapEntry> *)v; });
    for (const auto &e : *snap) {
        DWORD copy_sz = 0;
        void *ex_ptr = nullptr;
        if (extra_buf && extra_buf_size > 0 && !e.extra.empty()) {
            copy_sz = std::min<DWORD>(extra_buf_size, (DWORD)e.extra.size());
            memcpy(extra_buf, e.extra.data(), copy_sz);
            ex_ptr = extra_buf;
        }
        size_t nb = (e.str.size() + 1) * sizeof(WCHAR);
        WCHAR *gs = (WCHAR *)tt_heap_alloc(nb, false);
        if (!gs) { snap_undo.end(); delete snap; set_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        memcpy(gs, wc(e.str), nb);
        tt::UnwindUndo gs_undo(gs, tt_heap_free);
        BOOL cont = FALSE;
        { tt::AppCall app; cont = cb(h, e.id, gs, ex_ptr, copy_sz, lparam); }
        gs_undo.end();
        tt_heap_free(gs);
        if (!cont) break;
    }
    snap_undo.end();
    delete snap;
    return TRUE;
}

struct STRING_TO_DATA_ {
    const WCHAR *String;
    UINT Data;
};

WINAPI BOOL tt_LookUpStringInTable(const STRING_TO_DATA_ *table, const WCHAR *str, UINT *data_out)
{
    if (!table || !str || !data_out || !tt_mem_writable(data_out, sizeof(*data_out))) return FALSE;
    ustr target;
    if (!probe_wstr_in(str, target)) return FALSE;
    for (size_t i = 0; ; i++) {
        STRING_TO_DATA_ ent{};
        size_t off = 0;
        if (!tt::checked_mul(i, sizeof(ent), &off) || (uintptr_t)table > UINTPTR_MAX - off) return FALSE;
        const STRING_TO_DATA_ *p = &table[i];
        if (!tt_mem_readable(p, sizeof(ent)) || !tt_peek_copy(&ent, p, sizeof(ent))) return FALSE;
        if (!ent.String) return FALSE;
        ustr cur;
        if (!probe_wstr_in(ent.String, cur)) return FALSE;
        if (ieq(cur, target)) {
            return tt_poke_copy(data_out, &ent.Data, sizeof(ent.Data)) ? TRUE : FALSE;
        }
    }
    return FALSE;
}

static bool parse_guid_u16(const ustr &s, GUID_ &out)
{
    return tt_guid_parse_w(s.data(), s.size(), &out, TT_GUID_BRACES_OPT);
}

WINAPI DWORD tt_pSetupGuidFromString(const WCHAR *guid_str, GUID_ *guid_out)
{
    if (!guid_out || !tt_mem_writable(guid_out, sizeof(*guid_out))) return ERR_INVALID_USER_BUFFER;
    ustr s;
    if (!guid_str || !probe_wstr_in(guid_str, s)) return ERR_INVALID_PARAMETER;
    GUID_ g{};
    if (!parse_guid_u16(s, g)) return ERR_INVALID_DATA;
    memcpy(guid_out, &g, sizeof(g));
    return 0;
}

WINAPI DWORD tt_pSetupStringFromGuid(const GUID_ *guid, WCHAR *buf, DWORD buf_size)
{
    if (!guid || !tt_mem_readable(guid, sizeof(*guid))) return ERR_INVALID_USER_BUFFER;
    if (buf_size < 39) return ERR_INSUFFICIENT_BUFFER;
    size_t bytes = 0;
    if (!buf || !tt::checked_mul((size_t)buf_size, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
        return ERR_INVALID_USER_BUFFER;
    GUID_ g{};
    memcpy(&g, guid, sizeof(g));
    tt_guid_format_w(g, buf, 39, true, true);
    return 0;
}

WINAPI BOOL tt_pSetupIsGuidNull(const GUID_ *guid)
{
    if (!guid || !tt_mem_readable(guid, sizeof(*guid))) return FALSE;
    BYTE z[sizeof(GUID_)] = {};
    return memcmp(guid, z, sizeof(GUID_)) == 0 ? TRUE : FALSE;
}

WINAPI DWORD tt_pSetupMakeSurePathExists(const WCHAR *full_spec)
{
    ustr p;
    if (!full_spec || !probe_wstr_in(full_spec, p) || p.empty()) return ERR_INVALID_PARAMETER;
    p = full_path(p);
    if (!in_drive_c(p, true)) return ERR_ACCESS_DENIED;
    ustr d = dir_of(p);
    if (d.empty() || (d.size() == 2 && d[1] == u':')) return 0;
    if (!make_dirs(d)) return last_error() ? last_error() : ERR_PATH_NOT_FOUND;
    return 0;
}

WINAPI DWORD tt_DelimStringToMultiSz(WCHAR *str, DWORD str_size, WCHAR delim)
{
    if (!str || str_size < 2) return 0;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)str_size, sizeof(WCHAR), &bytes) || !tt_mem_writable(str, bytes)) return 0;
    /* Find input length bounded by str_size, then compact non-empty tokens with explicit trailing \0\0 */
    DWORD in_len = 0;
    while (in_len < str_size && str[in_len] != 0) in_len++;
    DWORD r = 0, w = 0, count = 0;
    while (r < in_len) {
        while (r < in_len && str[r] == delim) r++;
        if (r >= in_len) break;
        DWORD tok_start = r;
        while (r < in_len && str[r] != delim) r++;
        DWORD tok_len = r - tok_start;
        /* Need room for token + token NUL + final list NUL (w + tok_len + 2 <= str_size) */
        if (w > str_size - 2 || tok_len > str_size - 2 - w) {
            if (w < str_size) str[w] = 0;
            return 0;
        }
        if (w != tok_start) memmove(str + w, str + tok_start, (size_t)tok_len * sizeof(WCHAR));
        w += tok_len;
        str[w++] = 0;
        count++;
    }
    if (w == 0) {
        str[0] = 0;
        str[1] = 0;
    } else {
        str[w] = 0;
    }
    return count;
}

WINAPI BOOL tt_AppendStringToMultiSz(HANDLE key, const WCHAR *subkey, DWORD reserved,
                                     const WCHAR *val_name, const WCHAR *str, BOOL allow_dups)
{
    (void)reserved;
    ustr sub, vn, s;
    if (subkey && !probe_wstr_in(subkey, sub)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (val_name && !probe_wstr_in(val_name, vn)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!str || !probe_wstr_in(str, s)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    typedef LONG (WINAPI *create_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
    typedef LONG (WINAPI *qv_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *setv_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *close_t)(HANDLE);
    auto rcreate = adv<create_t>("RegCreateKeyExW");
    auto rqv = adv<qv_t>("RegQueryValueExW");
    auto rsetv = adv<setv_t>("RegSetValueExW");
    auto rclose = adv<close_t>("RegCloseKey");
    if (!rcreate || !rqv || !rsetv || !rclose) { set_error(ERR_INVALID_FUNCTION); return FALSE; }
    HANDLE target = key;
    bool close_target = false;
    if (!sub.empty()) {
        LONG r = rcreate(key, wc(sub), 0, nullptr, 0, 0xF003Fu /* KEY_ALL_ACCESS */, nullptr, &target, nullptr);
        if (r) { set_error((DWORD)r); return FALSE; }
        close_target = true;
    }
    std::vector<ustr> items;
    DWORD ty = 0, sz = 0;
    if (!rqv(target, val_name ? wc(vn) : nullptr, nullptr, &ty, nullptr, &sz) && ty == 7 && sz >= 2) {
        std::unique_ptr<WCHAR[]> cur(new (std::nothrow) WCHAR[(size_t)sz / 2 + 2]());
        if (!cur) { if (close_target) rclose(target); set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }
        DWORD qsz = sz;
        if (!rqv(target, val_name ? wc(vn) : nullptr, nullptr, &ty, (BYTE *)cur.get(), &qsz) && ty == 7) {
            const WCHAR *p = cur.get();
            while (*p) {
                ustr item = wz(p);
                items.push_back(item);
                p += item.size() + 1;
            }
        }
    }
    bool dup = false;
    if (!allow_dups) {
        for (const auto &it : items) if (ieq(it, s)) { dup = true; break; }
    }
    if (!dup) items.push_back(s);
    std::vector<WCHAR> msz;
    for (const auto &it : items) {
        msz.insert(msz.end(), it.begin(), it.end());
        msz.push_back(0);
    }
    msz.push_back(0);
    size_t msz_bytes = 0;
    if (!tt::checked_mul(msz.size(), sizeof(WCHAR), &msz_bytes) || msz_bytes > UINT32_MAX) {
        if (close_target) rclose(target);
        set_error(ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    LONG r = rsetv(target, val_name ? wc(vn) : nullptr, 0, 7 /* REG_MULTI_SZ */,
                   (const BYTE *)msz.data(), (DWORD)msz_bytes);
    if (close_target) rclose(target);
    if (r) { set_error((DWORD)r); return FALSE; }
    set_error(0);
    return TRUE;
}

WINAPI void tt_FreeStringArray(WCHAR **arr, UINT count)
{
    if (!arr) return;
    size_t bytes = 0;
    if (count > 0 && tt::checked_mul((size_t)count, sizeof(WCHAR *), &bytes) && tt_mem_readable(arr, bytes)) {
        for (UINT i = 0; i < count; i++) {
            if (arr[i]) tt_MyFree(arr[i]);
        }
    }
    tt_MyFree(arr);
}

WINAPI DWORD tt_QueryMultiSzValueToArray(HANDLE root, const WCHAR *subkey, const WCHAR *val_name,
                                         WCHAR ***arr_out, UINT *count_out, BOOL fail_if_missing)
{
    if (!arr_out || !tt_mem_writable(arr_out, sizeof(*arr_out)) ||
        !count_out || !tt_mem_writable(count_out, sizeof(*count_out)))
        return ERR_INVALID_PARAMETER;
    *arr_out = nullptr;
    *count_out = 0;
    ustr sub, vn;
    if (subkey && !probe_wstr_in(subkey, sub)) return ERR_INVALID_PARAMETER;
    if (val_name && !probe_wstr_in(val_name, vn)) return ERR_INVALID_PARAMETER;
    typedef LONG (WINAPI *open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *qv_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *close_t)(HANDLE);
    auto ropen = adv<open_t>("RegOpenKeyExW");
    auto rqv = adv<qv_t>("RegQueryValueExW");
    auto rclose = adv<close_t>("RegCloseKey");
    if (!ropen || !rqv || !rclose) return ERR_INVALID_FUNCTION;
    HANDLE hk = root;
    bool close_hk = false;
    if (!sub.empty()) {
        LONG r = ropen(root, wc(sub), 0, 0x20019 /* KEY_READ */, &hk);
        if (r) return fail_if_missing ? (DWORD)r : 0;
        close_hk = true;
    }
    DWORD ty = 0, sz = 0;
    LONG r = rqv(hk, val_name ? wc(vn) : nullptr, nullptr, &ty, nullptr, &sz);
    if (r) {
        if (close_hk) rclose(hk);
        return fail_if_missing ? (DWORD)r : 0;
    }
    if (ty != 7 /* REG_MULTI_SZ */) {
        if (close_hk) rclose(hk);
        return ERR_INVALID_DATA;
    }
    std::unique_ptr<WCHAR[]> raw;
    for (;;) {
        size_t nch = (size_t)(sz / 2) + 2;
        raw.reset(new (std::nothrow) WCHAR[nch]());
        if (!raw) {
            if (close_hk) rclose(hk);
            return ERR_NOT_ENOUGH_MEMORY;
        }
        if (sz == 0) { r = 0; break; }
        DWORD qsz = sz;
        r = rqv(hk, val_name ? wc(vn) : nullptr, nullptr, &ty, (BYTE *)raw.get(), &qsz);
        if (r == 234 /* ERROR_MORE_DATA */ && qsz > sz) { sz = qsz; continue; }
        if (r == 0 && ty != 7) r = ERR_INVALID_DATA;
        break;
    }
    if (close_hk) rclose(hk);
    if (r) return (DWORD)r;
    std::vector<ustr> strs;
    const WCHAR *p = raw.get();
    while (*p) {
        ustr s = wz(p);
        strs.push_back(s);
        p += s.size() + 1;
    }
    if (strs.empty()) return 0;
    size_t arr_bytes = 0;
    if (!tt::checked_mul(strs.size(), sizeof(WCHAR *), &arr_bytes) || arr_bytes > UINT32_MAX)
        return ERR_NOT_ENOUGH_MEMORY;
    WCHAR **arr = (WCHAR **)tt_MyMalloc((DWORD)arr_bytes);
    if (!arr) return ERR_NOT_ENOUGH_MEMORY;
    memset(arr, 0, arr_bytes);
    for (size_t i = 0; i < strs.size(); i++) {
        size_t sbytes = 0;
        if (!tt::checked_add(strs[i].size(), (size_t)1, &sbytes) ||
            !tt::checked_mul(sbytes, sizeof(WCHAR), &sbytes) || sbytes > UINT32_MAX) {
            tt_FreeStringArray(arr, (UINT)i);
            return ERR_NOT_ENOUGH_MEMORY;
        }
        arr[i] = (WCHAR *)tt_MyMalloc((DWORD)sbytes);
        if (!arr[i]) { tt_FreeStringArray(arr, (UINT)i); return ERR_NOT_ENOUGH_MEMORY; }
        memcpy(arr[i], strs[i].c_str(), sbytes);
    }
    *arr_out = arr;
    *count_out = (UINT)strs.size();
    return 0;
}

WINAPI DWORD tt_SetArrayToMultiSzValue(HANDLE root, const WCHAR *subkey, const WCHAR *val_name,
                                       WCHAR **arr, UINT count)
{
    ustr sub, vn;
    if (subkey && !probe_wstr_in(subkey, sub)) return ERR_INVALID_PARAMETER;
    if (val_name && !probe_wstr_in(val_name, vn)) return ERR_INVALID_PARAMETER;
    std::vector<WCHAR> msz;
    if (count > 0) {
        size_t bytes = 0;
        if (!arr || !tt::checked_mul((size_t)count, sizeof(WCHAR *), &bytes) || !tt_mem_readable(arr, bytes))
            return ERR_INVALID_PARAMETER;
        for (UINT i = 0; i < count; i++) {
            ustr s;
            if (!arr[i] || !probe_wstr_in(arr[i], s)) return ERR_INVALID_PARAMETER;
            msz.insert(msz.end(), s.begin(), s.end());
            msz.push_back(0);
        }
    }
    msz.push_back(0);
    size_t msz_bytes = 0;
    if (!tt::checked_mul(msz.size(), sizeof(WCHAR), &msz_bytes) || msz_bytes > UINT32_MAX)
        return ERR_NOT_ENOUGH_MEMORY;
    typedef LONG (WINAPI *create_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
    typedef LONG (WINAPI *setv_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *close_t)(HANDLE);
    auto rcreate = adv<create_t>("RegCreateKeyExW");
    auto rsetv = adv<setv_t>("RegSetValueExW");
    auto rclose = adv<close_t>("RegCloseKey");
    if (!rcreate || !rsetv || !rclose) return ERR_INVALID_FUNCTION;
    HANDLE hk = root;
    bool close_hk = false;
    if (!sub.empty()) {
        LONG r = rcreate(root, wc(sub), 0, nullptr, 0, 0xF003Fu /* KEY_ALL_ACCESS */, nullptr, &hk, nullptr);
        if (r) return (DWORD)r;
        close_hk = true;
    }
    LONG r = rsetv(hk, val_name ? wc(vn) : nullptr, 0, 7 /* REG_MULTI_SZ */,
                   (const BYTE *)msz.data(), (DWORD)msz_bytes);
    if (close_hk) rclose(hk);
    return (DWORD)r;
}

struct TEXTFILE_READ_BUFFER_ {
    const WCHAR *TextBuffer;
    DWORD TextBufferSize;
    HANDLE FileHandle;
};
#ifdef __x86_64__
static_assert(sizeof(TEXTFILE_READ_BUFFER_) == 24, "TEXTFILE_READ_BUFFER_ x64");
#else
static_assert(sizeof(TEXTFILE_READ_BUFFER_) == 12, "TEXTFILE_READ_BUFFER_ i386");
#endif

WINAPI DWORD tt_ReadAsciiOrUnicodeTextFile(HANDLE hfile, TEXTFILE_READ_BUFFER_ *result)
{
    if (!result || !tt_mem_writable(result, sizeof(*result))) return ERR_INVALID_PARAMETER;
    memset(result, 0, sizeof(*result));
    if (!hfile || hfile == (HANDLE)(intptr_t)-1) return ERR_INVALID_HANDLE;
    typedef DWORD (WINAPI *gfs_t)(HANDLE, DWORD *);
    auto gfs = k32<gfs_t>("GetFileSize");
    if (!gfs) return ERR_INVALID_FUNCTION;
    set_error(0);
    DWORD hi = 0;
    DWORD lo = gfs(hfile, &hi);
    if (lo == 0xFFFFFFFFu && last_error() != 0) return last_error();
    if (hi != 0 || !tt::can_alloc_hw((size_t)lo)) return ERR_NOT_ENOUGH_MEMORY;
    std::unique_ptr<char, decltype(&free)> raw((char *)malloc(lo ? (size_t)lo : 1), &free);
    if (!raw) return ERR_NOT_ENOUGH_MEMORY;
    DWORD total_read = 0;
    while (total_read < lo) {
        DWORD got = 0;
        if (!tt_file_read_host(hfile, raw.get() + total_read, lo - total_read, &got))
            return last_error() ? last_error() : ERR_INVALID_DATA;
        if (got == 0) break;
        total_read += got;
    }
    WCHAR *buf = nullptr;
    DWORD wlen = 0;
    if (total_read >= 2 && (BYTE)raw.get()[0] == 0xFF && (BYTE)raw.get()[1] == 0xFE) {
        size_t n = (total_read - 2) / 2;
        size_t wbytes = 0;
        if (!tt::checked_add(n, (size_t)1, &wbytes) ||
            !tt::checked_mul(wbytes, sizeof(WCHAR), &wbytes) || wbytes > UINT32_MAX ||
            !tt::can_alloc_hw(wbytes))
            return ERR_NOT_ENOUGH_MEMORY;
        buf = (WCHAR *)tt_MyMalloc((DWORD)wbytes);
        if (!buf) return ERR_NOT_ENOUGH_MEMORY;
        if (n) memcpy(buf, raw.get() + 2, n * sizeof(WCHAR));
        buf[n] = 0;
        wlen = (DWORD)n;
    } else if (total_read == 0) {
        buf = (WCHAR *)tt_MyMalloc(sizeof(WCHAR));
        if (!buf) return ERR_NOT_ENOUGH_MEMORY;
        buf[0] = 0;
        wlen = 0;
    } else {
        if (total_read > (DWORD)INT_MAX) return ERR_NOT_ENOUGH_MEMORY;
        auto mb2wc = k32<int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int)>("MultiByteToWideChar");
        if (!mb2wc) return ERR_INVALID_FUNCTION;
        int need = mb2wc(0 /* CP_ACP */, 0, raw.get(), (int)total_read, nullptr, 0);
        if (need < 0) return ERR_INVALID_DATA;
        size_t wbytes = 0;
        if (!tt::checked_add((size_t)need, (size_t)1, &wbytes) ||
            !tt::checked_mul(wbytes, sizeof(WCHAR), &wbytes) || wbytes > UINT32_MAX ||
            !tt::can_alloc_hw(wbytes))
            return ERR_NOT_ENOUGH_MEMORY;
        buf = (WCHAR *)tt_MyMalloc((DWORD)wbytes);
        if (!buf) return ERR_NOT_ENOUGH_MEMORY;
        int conv = need > 0 ? mb2wc(0 /* CP_ACP */, 0, raw.get(), (int)total_read, buf, need) : 0;
        if (need > 0 && conv <= 0) { tt_MyFree(buf); return ERR_INVALID_DATA; }
        buf[conv] = 0;
        wlen = (DWORD)conv;
    }
    result->TextBuffer = buf;
    result->TextBufferSize = wlen;
    result->FileHandle = hfile;
    return 0;
}

WINAPI BOOL tt_DestroyTextFileReadBuffer(TEXTFILE_READ_BUFFER_ *rb)
{
    if (!rb || !tt_mem_writable(rb, sizeof(*rb))) return FALSE;
    if (rb->TextBuffer) tt_MyFree((void *)rb->TextBuffer);
    memset(rb, 0, sizeof(*rb));
    return TRUE;
}

WINAPI DWORD tt_GetSetFileTimestamp(const WCHAR *filename, void *ft_create, void *ft_access,
                                    void *ft_write, BOOLEAN set_time)
{
    ustr path;
    if (!filename || !probe_wstr_in(filename, path) || path.empty()) return ERR_INVALID_PARAMETER;
    if (ft_create && !(set_time ? tt_mem_readable(ft_create, 8) : tt_mem_writable(ft_create, 8)))
        return ERR_INVALID_USER_BUFFER;
    if (ft_access && !(set_time ? tt_mem_readable(ft_access, 8) : tt_mem_writable(ft_access, 8)))
        return ERR_INVALID_USER_BUFFER;
    if (ft_write && !(set_time ? tt_mem_readable(ft_write, 8) : tt_mem_writable(ft_write, 8)))
        return ERR_INVALID_USER_BUFFER;
    typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *ft_t)(HANDLE, void *, void *, void *);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    auto cf = k32<cf_t>("CreateFileW");
    auto ch = k32<ch_t>("CloseHandle");
    if (!cf || !ch) return ERR_INVALID_FUNCTION;
    HANDLE hf = cf(wc(path),
                   set_time ? 0x00000100u /* FILE_WRITE_ATTRIBUTES */ : 0x00000080u /* FILE_READ_ATTRIBUTES */,
                   7u /* FILE_SHARE_READ|WRITE|DELETE */, nullptr, 3u /* OPEN_EXISTING */,
                   0x02000000u /* FILE_FLAG_BACKUP_SEMANTICS */, nullptr);
    if (hf == (HANDLE)(intptr_t)-1) return last_error() ? last_error() : ERR_FILE_NOT_FOUND;
    BOOL ok = FALSE;
    if (set_time) {
        auto sft = k32<ft_t>("SetFileTime");
        ok = sft ? sft(hf, ft_create, ft_access, ft_write) : FALSE;
    } else {
        auto gft = k32<ft_t>("GetFileTime");
        ok = gft ? gft(hf, ft_create, ft_access, ft_write) : FALSE;
    }
    DWORD err = ok ? 0 : (last_error() ? last_error() : ERR_INVALID_DATA);
    ch(hf);
    return err;
}

WINAPI BOOL tt_GetVersionInfoFromImage(const WCHAR *filename, uint64_t *version_out, WORD *lang_out)
{
    ustr path;
    if (!filename || !probe_wstr_in(filename, path) || path.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (version_out && !tt_mem_writable(version_out, sizeof(*version_out))) { set_error(ERR_INVALID_USER_BUFFER); return FALSE; }
    if (lang_out && !tt_mem_writable(lang_out, sizeof(*lang_out))) { set_error(ERR_INVALID_USER_BUFFER); return FALSE; }
    typedef DWORD (WINAPI *gvis_t)(const WCHAR *, DWORD *);
    typedef BOOL (WINAPI *gvi_t)(const WCHAR *, DWORD, DWORD, void *);
    typedef BOOL (WINAPI *vqv_t)(const void *, const WCHAR *, void **, UINT *);
    auto gvis = (gvis_t)tt_builtin_lookup("version", "GetFileVersionInfoSizeW");
    auto gvi = (gvi_t)tt_builtin_lookup("version", "GetFileVersionInfoW");
    auto vqv = (vqv_t)tt_builtin_lookup("version", "VerQueryValueW");
    if (!gvis || !gvi || !vqv) { set_error(ERR_FILE_NOT_FOUND); return FALSE; }
    DWORD dummy = 0;
    DWORD sz = gvis(wc(path), &dummy);
    if (!sz) return FALSE;
    std::vector<BYTE> buf(sz);
    if (!gvi(wc(path), 0, sz, buf.data())) return FALSE;
    void *ffi = nullptr;
    UINT flen = 0;
    if (!vqv(buf.data(), wc(u"\\"), &ffi, &flen) || !ffi || flen < 16) {
        set_error(ERR_INVALID_DATA);
        return FALSE;
    }
    DWORD ms = 0, ls = 0;
    memcpy(&ms, (const BYTE *)ffi + 8, 4);
    memcpy(&ls, (const BYTE *)ffi + 12, 4);
    if (version_out) *version_out = ((uint64_t)ms << 32) | ls;
    if (lang_out) {
        void *tr = nullptr;
        UINT tlen = 0;
        if (vqv(buf.data(), wc(u"\\VarFileInfo\\Translation"), &tr, &tlen) && tr && tlen >= 2)
            memcpy(lang_out, tr, 2);
        else
            *lang_out = 0x0409;
    }
    return TRUE;
}

WINAPI BOOL tt_GetNewInfName(const WCHAR *dir, BOOL pnf, WCHAR *out_name, DWORD out_size)
{
    ustr d;
    if (!dir || !probe_wstr_in(dir, d) || d.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    size_t bytes = 0;
    if (!out_name || out_size == 0 || !tt::checked_mul((size_t)out_size, sizeof(WCHAR), &bytes) ||
        !tt_mem_writable(out_name, bytes)) {
        set_error(ERR_INVALID_USER_BUFFER);
        return FALSE;
    }
    const ustr ext = pnf ? u".pnf" : u".inf";
    for (unsigned i = 0; i < 10000; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "oem%u", i);
        ustr cand = join(d, tt_utf8_to_u16(nm) + ext);
        if (!exists(cand)) {
            if (cand.size() + 1 > out_size) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
            memcpy(out_name, cand.c_str(), (cand.size() + 1) * sizeof(WCHAR));
            set_error(0);
            return TRUE;
        }
    }
    set_error(ERR_NOT_ENOUGH_MEMORY);
    return FALSE;
}

WINAPI BOOL tt_InfIsFromOemLocation(const WCHAR *inf_name, BOOL *is_oem)
{
    ustr p;
    if (!inf_name || !probe_wstr_in(inf_name, p) || !is_oem || !tt_mem_writable(is_oem, sizeof(*is_oem))) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    ustr inf_prefix = fold(windows_dir() + u"\\inf\\");
    ustr fp = fold(full_path(p));
    ustr base = fold(base_of(fp));
    bool in_windir_inf = (fp.rfind(inf_prefix, 0) == 0);
    bool is_oem_name = (base.rfind(u"oem", 0) == 0);
    *is_oem = (!in_windir_inf || is_oem_name) ? TRUE : FALSE;
    return TRUE;
}

WINAPI DWORD tt_AcquireSCMLock(HANDLE hscm, void **lock_out)
{
    if (!lock_out || !tt_mem_writable(lock_out, sizeof(*lock_out))) return ERR_INVALID_PARAMETER;
    *lock_out = nullptr;
    typedef void *(WINAPI *lsc_t)(HANDLE);
    auto lsc = adv<lsc_t>("LockServiceDatabase");
    if (!lsc) return ERR_INVALID_FUNCTION;
    void *lk = lsc(hscm);
    if (!lk) return last_error() ? last_error() : ERR_ACCESS_DENIED;
    *lock_out = lk;
    return 0;
}

WINAPI DWORD tt_RetrieveServiceConfig(HANDLE hsvc, void **cfg_out)
{
    if (!cfg_out || !tt_mem_writable(cfg_out, sizeof(*cfg_out))) return ERR_INVALID_PARAMETER;
    *cfg_out = nullptr;
    typedef BOOL (WINAPI *qsc_t)(HANDLE, void *, DWORD, DWORD *);
    auto qsc = adv<qsc_t>("QueryServiceConfigW");
    if (!qsc) return ERR_INVALID_FUNCTION;
    DWORD need = 0;
    qsc(hsvc, nullptr, 0, &need);
    if (need == 0) return last_error() ? last_error() : ERR_INVALID_HANDLE;
    void *buf = nullptr;
    DWORD err = tt_sized_read(need, ERROR_INSUFFICIENT_BUFFER, [&](DWORD &size) -> DWORD {
        if (buf) tt_MyFree(buf);
        if (!(buf = tt_MyMalloc(size))) return ERR_NOT_ENOUGH_MEMORY;
        return qsc(hsvc, buf, size, &size) ? 0 : last_error() ? last_error() : ERR_INVALID_DATA;
    });
    if (err) { if (buf) tt_MyFree(buf); return err; }
    *cfg_out = buf;
    return 0;
}

WINAPI DWORD tt_MultiSzFromSearchControl(DWORD search_ctrl, WCHAR *msz, DWORD *len_out)
{
    (void)search_ctrl;
    DWORD cap = 0;
    if (!len_out || !tt_mem_writable(len_out, sizeof(*len_out)) || !tt_peek_copy(&cap, len_out, sizeof(cap)))
        return ERR_INVALID_PARAMETER;
    ustr dir = windows_dir() + u"\\inf";
    DWORD need = (DWORD)dir.size() + 2;
    if (!tt_poke(len_out, need)) return ERR_INVALID_PARAMETER;
    if (!msz || cap < need) return ERR_INSUFFICIENT_BUFFER;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)cap, sizeof(WCHAR), &bytes) || !tt_mem_writable(msz, bytes))
        return ERR_INVALID_USER_BUFFER;
    WCHAR z2[2] = { 0, 0 };
    if (!tt_poke_copy(msz, dir.c_str(), dir.size() * sizeof(WCHAR)) ||
        !tt_poke_copy(msz + dir.size(), z2, sizeof(z2)))
        return ERR_INVALID_USER_BUFFER;
    return 0;
}

WINAPI DWORD tt_SearchForInfFile(const WCHAR *inf_name, const void *find_data, DWORD search_ctrl,
                                 WCHAR *full_path_out, UINT out_size, UINT *req_size)
{
    (void)find_data; (void)search_ctrl;
    ustr nm;
    if (!inf_name || !probe_wstr_in(inf_name, nm) || nm.empty()) return ERR_INVALID_PARAMETER;
    if (req_size && !tt_mem_writable(req_size, sizeof(*req_size))) return ERR_INVALID_USER_BUFFER;
    ustr found;
    ustr c1 = join(windows_dir() + u"\\inf", nm);
    if (exists(c1)) found = c1;
    else {
        ustr c2 = full_path(nm);
        if (exists(c2)) found = c2;
    }
    if (found.empty()) return ERR_FILE_NOT_FOUND;
    UINT need = (UINT)found.size() + 1;
    if (req_size && !tt_poke(req_size, need)) return ERR_INVALID_USER_BUFFER;
    if (!full_path_out || out_size < need) return ERR_INSUFFICIENT_BUFFER;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)out_size, sizeof(WCHAR), &bytes) || !tt_mem_writable(full_path_out, bytes) ||
        !tt_poke_copy(full_path_out, found.c_str(), (size_t)need * sizeof(WCHAR)))
        return ERR_INVALID_USER_BUFFER;
    return 0;
}

WINAPI DWORD tt_pSetupVerifyCatalogFile(const WCHAR *cat_path)
{
    ustr p;
    if (!cat_path || !probe_wstr_in(cat_path, p) || p.empty()) return ERR_INVALID_PARAMETER;
    if (!exists(p)) return ERR_FILE_NOT_FOUND;
    return 0;
}

WINAPI DWORD tt_VerifyFile(DWORD log_ctx, const WCHAR *key, const WCHAR *cat_path, DWORD flags,
                           const WCHAR *file_path, const WCHAR *orig_path, void *alt_plat,
                           DWORD flags2, void *verify_ctx, WCHAR *cat_used, DWORD cat_used_sz, DWORD *extra)
{
    (void)log_ctx; (void)key; (void)cat_path; (void)flags; (void)orig_path;
    (void)alt_plat; (void)flags2; (void)verify_ctx; (void)cat_used; (void)cat_used_sz; (void)extra;
    ustr p;
    if (!file_path || !probe_wstr_in(file_path, p) || p.empty()) return ERR_INVALID_PARAMETER;
    if (!exists(p)) return ERR_FILE_NOT_FOUND;
    return 0;
}

WINAPI DWORD tt_pSetupVerifyQueuedCatalogs(void *hq)
{
    if (!queue_of(hq)) return ERR_INVALID_HANDLE;
    return 0;
}

WINAPI INT tt_pSetupAddMiniIconToList(HANDLE hbm_img, HANDLE hbm_mask)
{
    (void)hbm_mask;
    if (!hbm_img) { set_error(ERR_INVALID_PARAMETER); return -1; }
    return 0;
}

WINAPI DWORD tt_pSetupAddTagToGroupOrderListEntry(const WCHAR *group_name, DWORD tag, DWORD flags)
{
    (void)tag; (void)flags;
    ustr g;
    if (!group_name || !probe_wstr_in(group_name, g) || g.empty()) return ERR_INVALID_PARAMETER;
    return 0;
}

WINAPI void tt_CenterWindowRelativeToParent(HWND hwnd)
{
    if (!hwnd) return;
    struct RECT_ { int32_t left, top, right, bottom; };
    typedef HWND (WINAPI *gp_t)(HWND);
    typedef BOOL (WINAPI *gwr_t)(HWND, RECT_ *);
    typedef BOOL (WINAPI *swp_t)(HWND, HWND, INT, INT, INT, INT, UINT);
    auto gp = (gp_t)tt_builtin_lookup("user32", "GetParent");
    auto gwr = (gwr_t)tt_builtin_lookup("user32", "GetWindowRect");
    auto swp = (swp_t)tt_builtin_lookup("user32", "SetWindowPos");
    if (!gp || !gwr || !swp) return;
    HWND parent = gp(hwnd);
    if (!parent) return;
    RECT_ pr{}, wr{};
    if (!gwr(parent, &pr) || !gwr(hwnd, &wr)) return;
    INT x = pr.left + ((pr.right - pr.left) - (wr.right - wr.left)) / 2;
    INT y = pr.top + ((pr.bottom - pr.top) - (wr.bottom - wr.top)) / 2;
    swp(hwnd, nullptr, x, y, 0, 0, 0x0015u /* SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE */);
}

WINAPI void tt_OutOfMemory(HWND owner)
{
    (void)owner;
    set_error(ERR_NOT_ENOUGH_MEMORY);
}

WINAPI BOOL tt_MemoryInitialize(BOOL attach)
{
    if (attach) {
        HANDLE h = k32<HANDLE (WINAPI *)(void)>("GetProcessHeap")();
        if (!h) { set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }
        tt::ScopedLock l(g_setup_misc_lock);
        __atomic_store_n(&g_setup_heap, h, __ATOMIC_RELEASE);
        g_setup_heap_refs++;
        set_error(0);
        return TRUE;
    }
    tt::ScopedLock l(g_setup_misc_lock);
    if (g_setup_heap_refs > 0 && --g_setup_heap_refs == 0)
        __atomic_store_n(&g_setup_heap, (HANDLE)nullptr, __ATOMIC_RELEASE);
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_InstallStopEx(BOOL do_wait, DWORD flags)
{
    __atomic_store_n(&g_setup_install_stopped, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_setup_install_stop_flags, flags, __ATOMIC_RELEASE);
    auto wait_fn = api<DWORD (WINAPI *)(DWORD)>("setupapi", "CMP_WaitNoPendingInstallEvents");
    if (!wait_fn) wait_fn = api<DWORD (WINAPI *)(DWORD)>("cfgmgr32", "CMP_WaitNoPendingInstallEvents");
    if (wait_fn) {
        DWORD rc = wait_fn(do_wait ? 0xFFFFFFFFu : 0u);
        if (do_wait && rc != 0u /* WAIT_OBJECT_0 */) {
            set_error(rc == 258u /* WAIT_TIMEOUT */ ? 1460u /* ERROR_TIMEOUT */ : ERR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_InstallStop(BOOL do_wait)
{
    return tt_InstallStopEx(do_wait, 0);
}

WINAPI void *tt_pSetupAccessRunOnceNodeList(void) { return nullptr; }
WINAPI void tt_pSetupDestroyRunOnceNodeList(void) {}

WINAPI const WCHAR *tt_pSetupDirectoryIdToPath(const WCHAR *subdir, UINT *id, const WCHAR *inf_src,
                                               const WCHAR *os_src, WCHAR *buf, DWORD buf_size, DWORD *req)
{
    (void)inf_src; (void)os_src;
    UINT id_val = 0;
    if (!id || !tt_mem_readable(id, sizeof(id_val)) || !tt_peek_copy(&id_val, id, sizeof(id_val))) {
        set_error(ERR_INVALID_PARAMETER);
        return nullptr;
    }
    if (req && !tt_mem_writable(req, sizeof(*req))) { set_error(ERR_INVALID_USER_BUFFER); return nullptr; }
    ustr sub;
    if (subdir && !probe_wstr_in(subdir, sub)) { set_error(ERR_INVALID_PARAMETER); return nullptr; }
    ustr base;
    if (!dirid_path(nullptr, (int)id_val, base)) { set_error(ERR_INVALID_PARAMETER); return nullptr; }
    if (!sub.empty()) base = join(base, sub);
    DWORD need = (DWORD)base.size() + 1;
    if (req && !tt_poke(req, need)) { set_error(ERR_INVALID_USER_BUFFER); return nullptr; }
    if (!buf || buf_size < need) { set_error(ERR_INSUFFICIENT_BUFFER); return nullptr; }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)buf_size, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes) ||
        !tt_poke_copy(buf, base.c_str(), (size_t)need * sizeof(WCHAR))) {
        set_error(ERR_INVALID_USER_BUFFER);
        return nullptr;
    }
    set_error(0);
    return buf;
}

WINAPI DWORD tt_pSetupGetOsLoaderDriveAndPath(BOOL force_path, WCHAR *buf, DWORD buf_size, DWORD *req)
{
    (void)force_path;
    if (req && !tt_mem_writable(req, sizeof(*req))) return ERR_INVALID_USER_BUFFER;
    const ustr root = u"C:\\";
    DWORD need = (DWORD)root.size() + 1;
    if (req && !tt_poke(req, need)) return ERR_INVALID_USER_BUFFER;
    if (!buf || buf_size < need) return ERR_INSUFFICIENT_BUFFER;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)buf_size, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes) ||
        !tt_poke_copy(buf, root.c_str(), (size_t)need * sizeof(WCHAR)))
        return ERR_INVALID_USER_BUFFER;
    return 0;
}

WINAPI const WCHAR *tt_pSetupGetVersionDatum(const void *ver_node, const WCHAR *datum)
{
    if (!ver_node || !datum) return nullptr;
    ustr d;
    if (!probe_wstr_in(datum, d)) return nullptr;
    return nullptr;
}

static std::atomic<DWORD> g_sys_source_flags{0};
WINAPI BOOL tt_pSetupSetSystemSourceFlags(DWORD flags)
{
    g_sys_source_flags.store(flags, std::memory_order_relaxed);
    return TRUE;
}

/* ---- updspapi.dll: UpdSpSetDynamicString* + 74 setupapi forwarders ---- */

static DWORD updsp_set_dynamic_string_u16(const SetupRefPtr<Inf> &f, const ustr &k, const ustr &v)
{
    ustr fk = fold(k);
    ustr vc;
    if (!tt::try_str_reserve(vc, v.size())) { set_error(ERR_NOT_ENOUGH_MEMORY); return 0; }
    vc = v;
    /* not into [Strings]: growing sections/lines would free what concurrent readers point at */
    tt::SysvScopedLock d(g_dyn_strings_lock);
    auto it = f->dyn_strings.find(fk);
    if (it != f->dyn_strings.end()) {
        it->second = std::move(vc);
    } else {
        if (!tt::try_hash_insert_probe(f->dyn_strings)) { set_error(ERR_NOT_ENOUGH_MEMORY); return 0; }
        f->dyn_strings.emplace(std::move(fk), std::move(vc));
    }
    set_error(0);
    return 1;
}

WINAPI DWORD tt_UpdSpSetDynamicStringA(void *hinf, const char *key, const char *val)
{
    auto f = inf_of(hinf);
    if (!f) { set_error(ERR_INVALID_HANDLE); return 0; }
    ustr k, v;
    if (!key || !probe_astr_in(key, k) || k.empty()) { set_error(ERR_INVALID_PARAMETER); return 0; }
    if (val && !probe_astr_in(val, v)) { set_error(ERR_INVALID_PARAMETER); return 0; }
    return updsp_set_dynamic_string_u16(f, k, v);
}

WINAPI DWORD tt_UpdSpSetDynamicStringW(void *hinf, const WCHAR *key, const WCHAR *val)
{
    auto f = inf_of(hinf);
    if (!f) { set_error(ERR_INVALID_HANDLE); return 0; }
    ustr k, v;
    if (!key || !probe_wstr_in(key, k) || k.empty()) { set_error(ERR_INVALID_PARAMETER); return 0; }
    if (val && !probe_wstr_in(val, v)) { set_error(ERR_INVALID_PARAMETER); return 0; }
    return updsp_set_dynamic_string_u16(f, k, v);
}

WINAPI DWORD tt_UpdSpSetDynamicStringExA(void *hinf, const char *key, const char *val, DWORD flags)
{
    (void)flags;
    return tt_UpdSpSetDynamicStringA(hinf, key, val);
}

WINAPI DWORD tt_UpdSpSetDynamicStringExW(void *hinf, const WCHAR *key, const WCHAR *val, DWORD flags)
{
    (void)flags;
    return tt_UpdSpSetDynamicStringW(hinf, key, val);
}

/* ---- Win10/11/26100 setupapi.dll 100% completion (91 remaining non-CM exports) ---- */

static thread_local uint64_t tls_setup_log_token = 0;

static WINAPI uint64_t tt_SetupGetThreadLogToken(void) { return tls_setup_log_token; }
static WINAPI void tt_SetupSetThreadLogToken(uint64_t token) { tls_setup_log_token = token; }
static CDECL void tt_SetupWriteTextLog(uint64_t token, DWORD category, DWORD flags, const char *fmt, ...)
{ (void)token; (void)category; (void)flags; (void)fmt; }
static CDECL void tt_SetupWriteTextLogError(uint64_t token, DWORD category, DWORD flags, DWORD err, const char *fmt, ...)
{ (void)token; (void)category; (void)flags; (void)err; (void)fmt; }
static WINAPI void tt_SetupWriteTextLogInfLine(uint64_t token, DWORD flags, void *hinf, void *ctx)
{ (void)token; (void)flags; (void)hinf; (void)ctx; }
static WINAPI BOOL tt_SetupInstallLogCreateEventGroup(uint64_t token, DWORD flags, DWORD a3, uint64_t *group_out)
{
    (void)token; (void)flags; (void)a3;
    if (!group_out || !tt_mem_writable(group_out, sizeof(uint64_t))) {
        set_error(ERR_INVALID_DATA);
        return FALSE;
    }
    uint64_t id = 0;
    {
        tt::SysvScopedLock l(g_setup_misc_lock);
        if (!tt::try_hash_insert_probe(g_log_event_groups)) {
            set_error(8 /* ERROR_NOT_ENOUGH_MEMORY */);
            return FALSE;
        }
        id = g_next_event_group++;
        if (id == 0) id = g_next_event_group++;
        g_log_event_groups.insert(id);
    }
    if (!tt_probe_poke_copy(group_out, &id, sizeof id)) {
        tt::SysvScopedLock l(g_setup_misc_lock);
        g_log_event_groups.erase(id);
        set_error(ERR_INVALID_DATA);
        return FALSE;
    }
    set_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SetupInstallLogCloseEventGroup(uint64_t token, DWORD status)
{
    (void)status;
    if (!token) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    bool found = false;
    {
        tt::ScopedLock l(g_setup_misc_lock);
        found = g_log_event_groups.erase(token) > 0;
    }
    if (!found) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    set_error(0);
    return TRUE;
}

static DWORD alloc_text_log_section(DWORD flags, uint64_t *token_out)
{
    if (!token_out || !tt_mem_writable(token_out, sizeof(uint64_t))) return FALSE;
    if (!flags) { uint64_t z = 0; (void)tt_probe_poke_copy(token_out, &z, sizeof z); return FALSE; }
    uint64_t tok = 0;
    {
        tt::SysvScopedLock l(g_setup_misc_lock);
        if (!tt::try_hash_insert_probe(g_text_log_sections)) return FALSE;
        tok = g_next_text_log_section++;
        if (tok == 0) tok = g_next_text_log_section++;
        g_text_log_sections.insert(tok);
    }
    if (!tt_probe_poke_copy(token_out, &tok, sizeof tok)) {
        tt::SysvScopedLock l(g_setup_misc_lock);
        g_text_log_sections.erase(tok);
        return FALSE;
    }
    return TRUE;
}
static WINAPI DWORD tt_pSetupCreateTextLogSectionW(const WCHAR *name, DWORD flags, const WCHAR *inf, uint64_t *token_out)
{
    bool bad_name = false, bad_inf = false;
    if (name) { ustr s; bad_name = !probe_wstr_in(name, s); }
    if (bad_name) { tt_raise_av(false, name); return FALSE; }
    if (inf) { ustr s; bad_inf = !probe_wstr_in(inf, s); }
    if (bad_inf) { tt_raise_av(false, inf); return FALSE; }
    return alloc_text_log_section(flags, token_out);
}
static WINAPI DWORD tt_pSetupCreateTextLogSectionA(const char *name, DWORD flags, const char *inf, uint64_t *token_out)
{
    bool bad_name = false, bad_inf = false;
    if (name) { ustr s; bad_name = !probe_astr_in(name, s); }
    if (bad_name) { tt_raise_av(false, name); return FALSE; }
    if (inf) { ustr s; bad_inf = !probe_astr_in(inf, s); }
    if (bad_inf) { tt_raise_av(false, inf); return FALSE; }
    return alloc_text_log_section(flags, token_out);
}
static WINAPI DWORD tt_pSetupCloseTextLogSection(uint64_t token, DWORD status)
{
    (void)status;
    if (!token) return FALSE;
    tt::SysvScopedLock l(g_setup_misc_lock);
    return g_text_log_sections.erase(token) > 0 ? TRUE : FALSE;
}
static CDECL void tt_pSetupWriteLogEntry(void *ctx, DWORD flags, DWORD msg_id, ...)
{ (void)ctx; (void)flags; (void)msg_id; }
static WINAPI void tt_pSetupWriteLogError(void *ctx, DWORD flags, DWORD err)
{ (void)ctx; (void)flags; (void)err; }

static WINAPI UINT tt_SetupBackupErrorW(HWND parent, const WCHAR *title, const WCHAR *src, const WCHAR *dst, UINT err, DWORD style)
{ (void)parent; (void)title; (void)src; (void)dst; (void)err; (void)style; return 1u /* DPROMPT_CANCEL */; }
static WINAPI UINT tt_SetupBackupErrorA(HWND parent, const char *title, const char *src, const char *dst, UINT err, DWORD style)
{ (void)parent; (void)title; (void)src; (void)dst; (void)err; (void)style; return 1u; }
static WINAPI BOOL tt_SetupConfigureWmiFromInfSectionW(void *hinf, const WCHAR *sec, DWORD flags)
{
    (void)flags;
    if (!inf_of(hinf)) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    ustr s;
    if (!sec || !probe_wstr_in(sec, s) || s.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    set_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SetupConfigureWmiFromInfSectionA(void *hinf, const char *sec, DWORD flags)
{
    (void)flags;
    if (!inf_of(hinf)) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    ustr s;
    if (!sec || !probe_astr_in(sec, s) || s.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    set_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiApplyPowerScheme(void)
{ set_error(0); return TRUE; }
static bool resolve_models_section(void *ctx_p, const void *alt, ustr &actual_out)
{
    INFCONTEXT ctx{};
    if (!ctx_p || !tt_mem_readable(ctx_p, sizeof(ctx)) || !tt_peek_copy(&ctx, ctx_p, sizeof(ctx))) {
        set_error(ERR_INVALID_PARAMETER);
        return false;
    }
    DWORD plat = 2 /* VER_PLATFORM_WIN32_NT */, maj = 10, min = 0;
    WORD arch = TT_64 ? 9 /* PROCESSOR_ARCHITECTURE_AMD64 */ : 0 /* PROCESSOR_ARCHITECTURE_INTEL */;
    if (alt) {
        SP_ALTPLATFORM_INFO_V1_ v1{};
        if (!tt_mem_readable(alt, sizeof(v1)) || !tt_peek_copy(&v1, alt, sizeof(v1))) {
            set_error(ERR_INVALID_USER_BUFFER);
            return false;
        }
        if (v1.cbSize != sizeof(SP_ALTPLATFORM_INFO_V1_) && v1.cbSize != sizeof(SP_ALTPLATFORM_INFO_V2_)) {
            set_error(ERR_INVALID_USER_BUFFER);
            return false;
        }
        if (v1.Platform != 1 && v1.Platform != 2) { set_error(ERR_INVALID_PARAMETER); return false; }
        plat = v1.Platform; maj = v1.MajorVersion; min = v1.MinorVersion; arch = v1.ProcessorArchitecture;
    }
    WCHAR fbuf[256] = {};
    if (!tt_SetupGetStringFieldW(&ctx, 1, fbuf, 256, nullptr) || !fbuf[0]) return false;
    ustr base = wz(fbuf);
    DWORD nfields = tt_SetupGetFieldCount(&ctx);
    bool has_decs = false;
    ustr best_dec;
    int best_arch = -1, best_has_ver = -1;
    DWORD best_maj = 0, best_min = 0;
    for (DWORD fi = 2; fi <= nfields; fi++) {
        WCHAR dbuf[128] = {};
        if (!tt_SetupGetStringFieldW(&ctx, fi, dbuf, 128, nullptr) || !dbuf[0]) continue;
        ustr dec = wz(dbuf);
        while (!dec.empty() && (dec.front() == u' ' || dec.front() == u'\t')) dec.erase(dec.begin());
        while (!dec.empty() && (dec.back() == u' ' || dec.back() == u'\t')) dec.pop_back();
        if (dec.empty()) continue;
        has_decs = true;
        if (plat != 2) continue;
        if (dec.size() < 2 || !ieq(dec.substr(0, 2), u"NT")) continue;
        size_t dot = dec.find(u'.', 2);
        ustr a_part = (dot == ustr::npos) ? dec.substr(2) : dec.substr(2, dot - 2);
        int am = 0;
        if (a_part.empty()) am = 1;
        else if (ieq(a_part, u"amd64")) am = (arch == 9) ? 2 : 0;
        else if (ieq(a_part, u"x86"))   am = (arch == 0) ? 2 : 0;
        else if (ieq(a_part, u"ia64"))  am = (arch == 6) ? 2 : 0;
        else if (ieq(a_part, u"arm64")) am = (arch == 12) ? 2 : 0;
        if (!am) continue;
        int hv = 0;
        DWORD dm = 0, dn = 0;
        if (dot != ustr::npos) {
            size_t p = dot + 1;
            if (p < dec.size() && dec[p] >= u'0' && dec[p] <= u'9') {
                hv = 1;
                while (p < dec.size() && dec[p] >= u'0' && dec[p] <= u'9') { dm = dm * 10u + (DWORD)(dec[p++] - u'0'); }
                if (p < dec.size() && dec[p] == u'.') {
                    p++;
                    while (p < dec.size() && dec[p] >= u'0' && dec[p] <= u'9') { dn = dn * 10u + (DWORD)(dec[p++] - u'0'); }
                }
                if (dm > maj || (dm == maj && dn > min)) continue;
            }
        }
        bool better = (am > best_arch) ||
            (am == best_arch && (hv > best_has_ver ||
             (hv == best_has_ver && (dm > best_maj || (dm == best_maj && dn > best_min)))));
        if (better) {
            best_arch = am; best_has_ver = hv; best_maj = dm; best_min = dn;
            best_dec = dec;
        }
    }
    if (!has_decs) { actual_out = base; return true; }
    if (best_arch > 0) { actual_out = base + u"." + best_dec; return true; }
    auto fsp = inf_of(ctx.Inf);
    if (fsp && inf_has_section(fsp.get(), base)) { actual_out = base; return true; }
    set_error(E_SECTION_NOT_FOUND);
    return false;
}
static WINAPI BOOL tt_SetupDiGetActualModelsSectionW(void *ctx, void *alt, WCHAR *out, DWORD out_sz, DWORD *req, void *reserved)
{
    if (reserved || (req && !tt_mem_writable(req, sizeof(DWORD)))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr actual;
    if (!resolve_models_section(ctx, alt, actual)) return FALSE;
    if (!out_w(actual, out, out_sz, req)) return FALSE;
    set_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiGetActualModelsSectionA(void *ctx, void *alt, char *out, DWORD out_sz, DWORD *req, void *reserved)
{
    if (reserved || (req && !tt_mem_writable(req, sizeof(DWORD)))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr actual;
    if (!resolve_models_section(ctx, alt, actual)) return FALSE;
    if (!out_a(actual, out, out_sz, req)) return FALSE;
    set_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiLoadDeviceIcon(void *devinfo, void *devdata, UINT cx, UINT cy, DWORD flags, HICON *icon_out)
{
    (void)flags;
    if (!icon_out || !tt_mem_writable(icon_out, sizeof(HICON)) || !tt_poke(icon_out, (HICON)nullptr)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    /* Win11 26100 (S147-RP-09): invalid/NULL devinfo or NULL devdata falls back to the default class icon. */
    GUID cls = {};
    if (devinfo && devinfo != (void *)(intptr_t)-1 && devdata) {
        BYTE dd[28];
        if (!tt_mem_readable(devdata, sizeof dd) || !tt_peek_copy(dd, devdata, sizeof dd)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
        DWORD cb = 0;
        memcpy(&cb, dd, sizeof cb);
        if (cb < 28) { set_error(ERR_INVALID_USER_BUFFER); return FALSE; }
        memcpy(&cls, dd + 4, sizeof cls);
    }
    auto load_cls = (BOOL (WINAPI *)(const GUID *, HANDLE *, INT *))tt_builtin_lookup("setupapi", "SetupDiLoadClassIcon");
    if (!load_cls) { set_error(ERROR_NOT_SUPPORTED); return FALSE; }
    HANDLE hico = nullptr;
    if (!load_cls(&cls, &hico, nullptr) || !hico) return FALSE;
    if (cx && cy && (cx != 32 || cy != 32)) {
        auto copy_img = (HANDLE (WINAPI *)(HANDLE, UINT, int, int, UINT))tt_builtin_lookup("user32", "CopyImage");
        if (copy_img) {
            if (HANDLE resized = copy_img(hico, 1 /* IMAGE_ICON */, (int)cx, (int)cy, 0x8 /* LR_COPYDELETEORG */))
                hico = resized;
        }
    }
    if (!tt_poke(icon_out, (HICON)hico)) {
        if (auto destroy_icon = (BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("user32", "DestroyIcon"))
            destroy_icon(hico);
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    set_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiReportAdditionalSoftwareRequested(void *devinfo, void *devdata, DWORD flags)
{ (void)devinfo; (void)devdata; (void)flags; set_error(0); return TRUE; }
static WINAPI BOOL tt_SetupDiReportDeviceInstallError(void *devinfo, void *devdata, DWORD err, DWORD flags, const WCHAR *info, DWORD a6)
{ (void)devinfo; (void)devdata; (void)err; (void)flags; (void)info; (void)a6; set_error(0); return TRUE; }
static WINAPI BOOL tt_SetupDiReportDriverNotFoundError(void *devinfo, void *devdata, DWORD flags)
{ (void)devinfo; (void)devdata; (void)flags; set_error(0); return TRUE; }
static WINAPI BOOL tt_SetupDiReportDriverPackageImportationError(DWORD err, const WCHAR *inf, const WCHAR *src)
{ (void)err; (void)inf; (void)src; set_error(0); return TRUE; }
static WINAPI BOOL tt_SetupDiReportGenericDriverInstalled(void *devinfo, void *devdata, const WCHAR *inf)
{ (void)devinfo; (void)devdata; (void)inf; set_error(0); return TRUE; }
static WINAPI BOOL tt_SetupDiReportPnPDeviceProblem(void *devinfo, void *devdata, DWORD problem, DWORD flags)
{ (void)devinfo; (void)devdata; (void)problem; (void)flags; set_error(0); return TRUE; }
static WINAPI BOOL tt_SetupDiRestartDevices(void *devinfo, void *devdata)
{
    if (!devinfo || devinfo == (void *)(intptr_t)-1 || !devdata) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    set_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiSetClassPropertyExW(const GUID *cls, const void *prop_key, DWORD prop_type,
                                                const BYTE *buf, DWORD sz, DWORD flags, const WCHAR *machine, void *reserved)
{
    if (reserved || !cls || !prop_key || !tt_mem_readable(cls, sizeof(GUID)) || !tt_mem_readable(prop_key, 20)) {
        set_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (flags != 1u /* DICLASSPROP_INSTALLER */ && flags != 2u /* DICLASSPROP_INTERFACE */) {
        set_error(1004u /* ERROR_INVALID_FLAGS */);
        return FALSE;
    }
    if (machine) {
        ustr m;
        if (!probe_wstr_in(machine, m)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
        if (!m.empty()) {
            ustr bare = (m.size() >= 2 && m[0] == u'\\' && m[1] == u'\\') ? m.substr(2) : m;
            WCHAR comp[256] = {};
            DWORD clen = 256;
            bool local = ieq(bare, u".") || ieq(bare, u"localhost");
            if (!local && k32<BOOL (WINAPI *)(WCHAR *, DWORD *)>("GetComputerNameW")(comp, &clen) && ieq(bare, wz(comp)))
                local = true;
            if (!local) {
                set_error(0xE0000220u /* ERROR_INVALID_MACHINENAME */);
                return FALSE;
            }
        }
    }
    static void *s_fn, *s_map;
    auto fn = (DWORD (WINAPI *)(const GUID *, const void *, DWORD, const BYTE *, DWORD, DWORD, HANDLE))
        tt_cached_builtin(&s_fn, "cfgmgr32", "CM_Set_Class_Property_ExW");
    if (!fn) { set_error(ERROR_NOT_SUPPORTED); return FALSE; }
    DWORD cm_flags = (flags == 2u) ? 1u /* CM_CLASS_PROPERTY_INTERFACE */ : 0u /* CM_CLASS_PROPERTY_INSTALLER */;
    DWORD cr = fn(cls, prop_key, prop_type, buf, sz, cm_flags, nullptr);
    if (cr != 0) {
        auto map_cr = (DWORD (WINAPI *)(DWORD, DWORD))tt_cached_builtin(&s_map, "cfgmgr32", "CM_MapCrToWin32Err");
        set_error(map_cr ? map_cr(cr, ERR_INVALID_PARAMETER) : ERR_INVALID_PARAMETER);
        return FALSE;
    }
    set_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SetupDiSetClassPropertyW(const GUID *cls, const void *prop_key, DWORD prop_type,
                                              const BYTE *buf, DWORD sz, DWORD flags)
{ return tt_SetupDiSetClassPropertyExW(cls, prop_key, prop_type, buf, sz, flags, nullptr, nullptr); }
static WINAPI BOOL tt_SetupDiSetDeviceInterfaceDefault(void *devinfo, void *iface_data, DWORD flags, void *reserved)
{
    (void)flags; (void)reserved;
    if (!devinfo || devinfo == (void *)(intptr_t)-1 || !iface_data) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    set_error(0);
    return TRUE;
}

static WINAPI BOOL tt_SetupEnumPublishedInfW(const WCHAR *inf, void *cb)
{ (void)inf; (void)cb; set_error(0); return TRUE; }
static WINAPI BOOL tt_SetupEnumPublishedInfA(const char *inf, void *cb)
{ (void)inf; (void)cb; set_error(0); return TRUE; }
static WINAPI BOOL tt_SetupGetInfPublishedNameW(const WCHAR *inf, WCHAR *out, DWORD out_sz, DWORD *req)
{
    ustr s;
    if (!inf || !probe_wstr_in(inf, s) || s.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (req && tt_mem_writable(req, sizeof(DWORD))) *req = 0;
    if (out && out_sz && tt_mem_writable(out, sizeof(WCHAR))) out[0] = 0;
    set_error(2u /* ERROR_FILE_NOT_FOUND */);
    return FALSE;
}
static WINAPI BOOL tt_SetupGetInfPublishedNameA(const char *inf, char *out, DWORD out_sz, DWORD *req)
{
    ustr s;
    if (!inf || !probe_astr_in(inf, s) || s.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (req && tt_mem_writable(req, sizeof(DWORD))) *req = 0;
    if (out && out_sz && tt_mem_writable(out, 1)) out[0] = 0;
    set_error(2u);
    return FALSE;
}
static WINAPI BOOL tt_SetupPrepareQueueForRestoreW(void *q, const WCHAR *backup_path, DWORD flags)
{
    (void)flags;
    ustr s;
    if (!q || q == (void *)(intptr_t)-1 || !backup_path || !probe_wstr_in(backup_path, s) || s.empty()) {
        set_error(ERR_INVALID_PARAMETER); return FALSE;
    }
    set_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SetupPrepareQueueForRestoreA(void *q, const char *backup_path, DWORD flags)
{
    (void)flags;
    ustr s;
    if (!q || q == (void *)(intptr_t)-1 || !backup_path || !probe_astr_in(backup_path, s) || s.empty()) {
        set_error(ERR_INVALID_PARAMETER); return FALSE;
    }
    set_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SetupUninstallNewlyCopiedInfs(void *q, DWORD flags, void *reserved)
{
    (void)flags; (void)reserved;
    if (!q || q == (void *)(intptr_t)-1) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    set_error(0);
    return TRUE;
}
/* Recorded (win26100 sweep117): a missing file 2, a directory E0000003, no INF E0000100, one without a catalog 87.
 * SWR-8: locate catalog in system32\catroot\{F750E6C3-...}\oemN.cat for INFs in %windir%\inf, else next to the INF. */
static BOOL verify_inf(const ustr &name, void *signer_out, bool wide)
{
    if (name.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    void *h = open_inf(name, INF_STYLE_WIN4, nullptr);
    if (h == (void *)-1) {
        const DWORD e = last_error(), a = k32<DWORD (WINAPI *)(const WCHAR *)>("GetFileAttributesW")(wc(name));
        set_error(a != 0xFFFFFFFFu && (a & 0x10 /* FILE_ATTRIBUTE_DIRECTORY */) ? 0xE0000003u /* ERROR_GENERAL_SYNTAX */ :
                  e == E_BAD_SECTION_NAME_LINE ? E_WRONG_INF_STYLE /* recorded: a file of "[Vers" */ : e);
        return FALSE;
    }
    ustr cat_name;
    bool has_cat = find_inf_catalog_name(h, cat_name);
    tt_SetupCloseInfFile(h);
    if (!has_cat) { set_error(ERR_INVALID_PARAMETER); return FALSE; }

    ustr inf_full = full_path(name);
    ustr idir = dir_of(inf_full);
    ustr infdir = windows_dir() + u"\\inf";
    ustr resolved;
    if (ieq(idir, infdir)) {
        ustr base = base_of(inf_full);
        size_t dot = base.find_last_of(u'.');
        ustr stem = (dot != ustr::npos) ? base.substr(0, dot) : base;
        ustr cr = system_dir() + u"\\catroot\\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\\" + stem + u".cat";
        if (exists(cr)) resolved = cr;
    }
    if (resolved.empty()) {
        ustr local = join(idir, cat_name);
        if (exists(local)) resolved = local;
    }
    if (resolved.empty()) {
        set_error(ERR_FILE_NOT_FOUND);
        return FALSE;
    }
    if (signer_out) {
        DWORD cb = 0;
        if (!tt_probe_read_val((const DWORD *)signer_out, &cb)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
        constexpr DWORD kV1W = 4u + 3u * MAX_PATH_ * 2u, kV2W = kV1W + 4u;
        constexpr DWORD kV1A = 4u + 3u * MAX_PATH_,      kV2A = kV1A + 4u;
        DWORD ok1 = wide ? kV1W : kV1A, ok2 = wide ? kV2W : kV2A;
        if ((cb != ok1 && cb != ok2) || !tt_mem_writable(signer_out, cb)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
        if (!tt_poke_zero((uint8_t *)signer_out + 4, cb - 4)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
        if (wide) {
            WCHAR tmp[MAX_PATH_] = {};
            size_t n = std::min<size_t>(resolved.size(), MAX_PATH_ - 1);
            memcpy(tmp, resolved.data(), n * sizeof(WCHAR));
            if (!tt_poke_copy((uint8_t *)signer_out + 4, tmp, (n + 1) * sizeof(WCHAR))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
        } else {
            char tmp[MAX_PATH_] = {};
            tt_utf16_to_acp_cut((const WCHAR *)resolved.c_str(), resolved.size(), tmp, MAX_PATH_);
            if (!tt_poke_copy((uint8_t *)signer_out + 4, tmp, strlen(tmp) + 1)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
        }
    }
    set_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SetupVerifyInfFileW(const WCHAR *inf, void *alt, void *signer_out)
{
    (void)alt;
    ustr s;
    if (!inf || !probe_wstr_in(inf, s)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return verify_inf(s, signer_out, true);
}
static WINAPI BOOL tt_SetupVerifyInfFileA(const char *inf, void *alt, void *signer_out)
{
    (void)alt;
    ustr s;
    if (!inf || !probe_astr_in(inf, s)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return verify_inf(s, signer_out, false);
}

/* PnP driver-protection helpers (5 exports; Win11 26100 DRP semantics) */
static WINAPI DWORD tt_PnpEnumDrpFile(void *cb, void *ctx)
{
    (void)ctx;
    if (!tt_code_callable(cb)) { tt_raise_av(false, cb); return ERR_INVALID_PARAMETER; }
    return 0;
}
static BOOL pnp_drp_query_false(const WCHAR *path, BOOL *out)
{
    if (!path) { set_error(0); return TRUE; }
    bool bad_path = false;
    { ustr s; bad_path = !probe_wstr_in(path, s); }
    if (bad_path) { tt_raise_av(false, path); return FALSE; }
    if (out) {
        BOOL v = FALSE;
        if (!tt_mem_writable(out, sizeof(BOOL)) || !tt_poke_copy(out, &v, sizeof(v))) { tt_raise_guest_fault(true); return FALSE; }
    }
    set_error(0);
    return TRUE;
}
static WINAPI BOOL tt_PnpIsFileAclIntact(const WCHAR *path, BOOL *intact)
{
    return pnp_drp_query_false(path, intact);
}
static WINAPI BOOL tt_PnpIsFileContentIntact(const WCHAR *path, BOOL *intact)
{
    return pnp_drp_query_false(path, intact);
}
static WINAPI BOOL tt_PnpIsFilePnpDriver(const WCHAR *path, BOOL *is_drv)
{
    return pnp_drp_query_false(path, is_drv);
}
static WINAPI DWORD tt_PnpRepairWindowsProtectedDriver(const WCHAR *path)
{
    ustr s;
    if (!path || !probe_wstr_in(path, s) || s.empty()) return 160u /* ERROR_BAD_ARGUMENTS */;
    return ERR_FILE_NOT_FOUND;
}

/* Internal pGetDriverPackageHash & remaining pSetup* helpers */
static WINAPI BOOL tt_pGetDriverPackageHash(const WCHAR *inf, WCHAR *out)
{
    ustr s;
    if (!inf || !probe_wstr_in(inf, s) || !out || !tt_mem_writable(out, sizeof(WCHAR))) {
        set_error(ERR_INVALID_PARAMETER); return FALSE;
    }
    out[0] = 0;
    set_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_pSetupAppendPath(WCHAR *dst, DWORD dst_cch, const WCHAR *elem)
{
    return tt_ConcatenatePaths(dst, elem, dst_cch, nullptr);
}
static WINAPI BOOL tt_pSetupDiBuildInfoDataFromStrongName(void *devinfo, void *devdata, const WCHAR *strong_name, void *drv_data)
{ (void)devinfo; (void)devdata; (void)strong_name; (void)drv_data; set_error(2u); return FALSE; }
static WINAPI DWORD tt_pSetupDiCrimsonLogDeviceInstall(void *devinfo, void *devdata, DWORD err, DWORD flags, void *a5, void *a6, void *a7)
{ (void)devinfo; (void)devdata; (void)err; (void)flags; (void)a5; (void)a6; (void)a7; return 0; }
static WINAPI BOOL tt_pSetupDiEnumSelectedDrivers(void *devinfo, void *devdata, DWORD type, DWORD idx, void *drv_data)
{ (void)devinfo; (void)devdata; (void)type; (void)idx; (void)drv_data; set_error(259u /* ERROR_NO_MORE_ITEMS */); return FALSE; }
static WINAPI BOOL tt_pSetupDiGetDriverInfoExtensionId(void *devinfo, void *devdata, void *drv_data, GUID *ext_id)
{ (void)devinfo; (void)devdata; (void)drv_data; if (ext_id && tt_mem_writable(ext_id, sizeof(GUID))) memset(ext_id, 0, sizeof(GUID)); set_error(2u); return FALSE; }
static WINAPI BOOL tt_pSetupDiGetStrongNameForDriverNode(void *devinfo, void *devdata, void *drv_data, WCHAR *out, DWORD out_cch, DWORD *req)
{ (void)devinfo; (void)devdata; (void)drv_data; if (req && tt_mem_writable(req, sizeof(DWORD))) *req = 0; if (out && out_cch && tt_mem_writable(out, sizeof(WCHAR))) out[0] = 0; set_error(2u); return FALSE; }
static WINAPI BOOL tt_pSetupDiInvalidateHelperModules(void *devinfo, void *devdata, DWORD flags)
{ (void)devinfo; (void)devdata; (void)flags; return TRUE; }
static WINAPI BOOL tt_pSetupDoLastKnownGoodBackup(const WCHAR *path, DWORD flags)
{
    (void)flags;
    ustr s;
    if (!path || !probe_wstr_in(path, s) || s.empty()) { set_error(123u /* ERROR_INVALID_NAME */); return FALSE; }
    /* Win11 26100 retired LKG backup: first non-NULL check reports ERROR_OLD_WIN_VERSION, subsequent calls preserve LastError. */
    static std::atomic<bool> s_lkg_checked{ false };
    if (!s_lkg_checked.exchange(true, std::memory_order_acq_rel)) set_error(1150u /* ERROR_OLD_WIN_VERSION */);
    return FALSE;
}
static bool find_driver_ver_ctx(void *hinf, const WCHAR *sec, INFCONTEXT &ctx, bool zero_bad_handle_err = false)
{
    auto hsp = inf_of(hinf);
    Inf *h = hsp.get();
    if (!h) { set_error(zero_bad_handle_err ? 0u : ERR_INVALID_HANDLE); return false; }
    ustr s;
    if (!sec || !probe_opt_wstr(sec, s) || s.empty()) { set_error(ERR_INVALID_PARAMETER); return false; }
    ustr key = u"DriverVer";
    if (find_first(h, s, &key, &ctx)) return true;
    ustr ver = u"Version";
    if (find_first(h, ver, &key, &ctx)) return true;
    set_error(2u /* ERROR_FILE_NOT_FOUND */);
    return false;
}

static bool parse_u16_dec(const char *&p, unsigned &out)
{
    if (*p < '0' || *p > '9') return false;
    unsigned v = 0;
    while (*p >= '0' && *p <= '9') {
        v = v * 10u + (unsigned)(*p - '0');
        if (v > 65535u) return false;
        p++;
    }
    out = v;
    return true;
}

static WINAPI BOOL tt_pSetupGetDriverDate(void *hinf, const WCHAR *sec, void *ft_out)
{
    if (!ft_out || !tt_mem_writable(ft_out, 8)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    memset(ft_out, 0, 8);
    INFCONTEXT ctx = {};
    /* Win11 26100 (S147-RP-09): invalid HINF clears LastError to 0. */
    if (!find_driver_ver_ctx(hinf, sec, ctx, true)) return FALSE;
    std::string s8 = u8(ini_trim(inf_field(&ctx, 1)));
    const char *p = s8.c_str();
    unsigned m = 0, d = 0, y = 0;
    char sep1 = 0, sep2 = 0;
    bool ok = parse_u16_dec(p, m);
    if (ok) { sep1 = *p++; ok = (sep1 == '/' || sep1 == '-') && parse_u16_dec(p, d); }
    if (ok) { sep2 = *p++; ok = (sep2 == sep1) && parse_u16_dec(p, y) && *p == '\0'; }
    if (!ok || m < 1 || m > 12 || d < 1 || d > 31 || y < 1601 || y > 9999) {
        set_error(ERR_INVALID_DATA);
        return FALSE;
    }
    struct { WORD y, m, dow, d, h, min, s, ms; } st = { (WORD)y, (WORD)m, 0, (WORD)d, 0, 0, 0, 0 };
    uint64_t ft = 0;
    auto st2ft = k32<BOOL (WINAPI *)(const void *, uint64_t *)>("SystemTimeToFileTime");
    if (!st2ft || !st2ft(&st, &ft)) { set_error(ERR_INVALID_DATA); return FALSE; }
    memcpy(ft_out, &ft, 8);
    set_error(0);
    return TRUE;
}
static WINAPI BOOL tt_pSetupGetDriverVersion(void *hinf, const WCHAR *sec, uint64_t *ver_out)
{
    if (!ver_out || !tt_mem_writable(ver_out, sizeof(uint64_t))) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    *ver_out = 0;
    INFCONTEXT ctx = {};
    if (!find_driver_ver_ctx(hinf, sec, ctx)) return FALSE;
    ustr vs = ini_trim(inf_field(&ctx, 2));
    if (vs.empty()) { set_error(2u); return FALSE; }
    std::string s8 = u8(vs);
    const char *p = s8.c_str();
    unsigned parts[4] = {};
    int cnt = 0;
    for (; cnt < 4; ) {
        if (!parse_u16_dec(p, parts[cnt])) { cnt = 0; break; }
        cnt++;
        if (*p == '\0') break;
        if (*p != '.') { cnt = 0; break; }
        p++;
        if (cnt == 4) break; /* Win11 26100: stops after 4 version components even if trailing '.' follows. */
    }
    if (cnt < 1 || (cnt < 4 && *p != '\0')) {
        set_error(ERR_INVALID_DATA);
        return FALSE;
    }
    uint64_t ver = ((uint64_t)parts[0] << 48) | ((uint64_t)parts[1] << 32) | ((uint64_t)parts[2] << 16) | (uint64_t)parts[3];
    *ver_out = ver;
    set_error(0);
    return TRUE;
}
static WINAPI BOOL tt_pSetupGetIndirectStringsFromDriverInfo(void *devinfo, void *devdata, void *drv_data, void *out, void *a5, void *a6, void *a7)
{ (void)devinfo; (void)devdata; (void)drv_data; (void)out; (void)a5; (void)a6; (void)a7; set_error(ERROR_NOT_SUPPORTED); return FALSE; }
static WINAPI void tt_pSetupGetRealSystemTime(void *st_out)
{
    if (!st_out || !tt_mem_writable(st_out, 16)) return;
    auto fn = (void (WINAPI *)(void *))tt_builtin_lookup("kernel32", "GetSystemTime");
    if (fn) fn(st_out);
}
static WINAPI WCHAR *tt_pSetupGetSourceInfFilename(const WCHAR *oem_inf)
{
    ustr s;
    if (!oem_inf || !probe_wstr_in(oem_inf, s) || s.empty()) { set_error(ERR_INVALID_PARAMETER); return nullptr; }
    ustr orig;
    {
        tt::SysvScopedLock lk(g_oem_orig_mu);
        auto it = g_oem_orig_inf.find(u8(fold(base_of(s))));
        if (it != g_oem_orig_inf.end()) orig = it->second;
    }
    if (orig.empty()) { set_error(2u /* ERROR_FILE_NOT_FOUND */); return nullptr; }
    WCHAR *dup = tt_DuplicateString(wc(orig));
    if (!dup) { set_error(ERR_NOT_ENOUGH_MEMORY); return nullptr; }
    set_error(0);
    return dup;
}
static WINAPI BOOL tt_pSetupGetUniqueServiceName(const WCHAR *base, WCHAR *out, DWORD out_cch, void *a4)
{
    (void)a4;
    ustr s;
    if (!base || !probe_wstr_in(base, s) || !out || out_cch == 0) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    size_t need = s.size() + 1u;
    size_t bytes = 0;
    if (out_cch < need || !tt::checked_mul(need, sizeof(WCHAR), &bytes) || !tt_poke_copy(out, s.c_str(), bytes)) { set_error(122u); return FALSE; }
    set_error(0);
    return TRUE;
}
static WINAPI BOOL tt_pSetupScanFileQueue(void *handle, DWORD flags, HANDLE hwnd, file_cb cb, void *ctx, DWORD *result,
                                          void *a7, void *a8, void *a9)
{
    (void)a7; (void)a8; (void)a9;
    return tt_SetupScanFileQueueW(handle, flags, hwnd, cb, ctx, result);
}
static WINAPI DWORD tt_pSetupHandleFailedVerification(HWND parent, DWORD policy, const WCHAR *file, DWORD err, DWORD flags, void *a6, void *a7, void *a8, void *a9, void *a10)
{ (void)parent; (void)policy; (void)file; (void)flags; (void)a6; (void)a7; (void)a8; (void)a9; (void)a10; return err; }
static WINAPI BOOL tt_pSetupInfGetDigitalSignatureInfo(const WCHAR *inf, void *info_out, void *a3, void *a4, void *a5)
{ (void)inf; (void)info_out; (void)a3; (void)a4; (void)a5; set_error(2u); return FALSE; }
static WINAPI BOOL tt_pSetupInfIsInbox(const WCHAR *inf, BOOL *inbox_out)
{ (void)inf; if (inbox_out && tt_mem_writable(inbox_out, sizeof(BOOL))) *inbox_out = FALSE; return TRUE; }
static WINAPI BOOL tt_pSetupInfSetDigitalSignatureInfo(const WCHAR *inf, const void *info, DWORD flags)
{ (void)inf; (void)info; (void)flags; set_error(ERROR_NOT_SUPPORTED); return FALSE; }
static WINAPI BOOL tt_pSetupIsBiDiLocalizedSystemEx(WORD *lang_out)
{ if (lang_out && tt_mem_writable(lang_out, sizeof(WORD))) *lang_out = 0x0409u; return FALSE; }
static WINAPI BOOL tt_pSetupIsLocalSystem(void)
{
    /* S-1-5-18 (NT AUTHORITY\SYSTEM) */
    struct { BYTE rev, count, auth[6]; DWORD sub[1]; } sid = { 1, 1, { 0, 0, 0, 0, 0, 5 }, { 18u } };
    BOOL member = FALSE;
    auto ctm = adv<BOOL (WINAPI *)(HANDLE, const void *, BOOL *)>("CheckTokenMembership");
    if (!ctm || !ctm(nullptr, &sid, &member)) return FALSE;
    return member;
}
static WINAPI BOOL tt_pSetupIsUserTrustedInstaller(void)
{
    /* S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464 (NT SERVICE\TrustedInstaller) */
    struct { BYTE rev, count, auth[6]; DWORD sub[6]; } sid = {
        1, 6, { 0, 0, 0, 0, 0, 5 },
        { 80u, 956008885u, 3418522649u, 1831038044u, 1853292631u, 2271478464u }
    };
    BOOL member = FALSE;
    auto ctm = adv<BOOL (WINAPI *)(HANDLE, const void *, BOOL *)>("CheckTokenMembership");
    if (!ctm || !ctm(nullptr, &sid, &member)) return FALSE;
    return member;
}
static WINAPI DWORD tt_pSetupLoadIndirectString(const WCHAR *src, WCHAR *dst, DWORD dst_cch, void *reserved)
{
    (void)reserved;
    auto fn = (HRESULT (WINAPI *)(const WCHAR *, WCHAR *, UINT, void **))tt_builtin_lookup("shlwapi", "SHLoadIndirectString");
    if (!fn) return ERROR_NOT_SUPPORTED;
    HRESULT hr = fn(src, dst, dst_cch, nullptr);
    return hr >= 0 ? 0u : (DWORD)(hr & 0xFFFFu);
}
static WINAPI void tt_pSetupModifyGlobalFlags(DWORD mask, DWORD val)
{
    DWORD cur = tt_pSetupGetGlobalFlags();
    tt_pSetupSetGlobalFlags((cur & ~mask) | (val & mask));
}
static WINAPI BOOL tt_pSetupShouldDeviceBeExcluded(const WCHAR *hwid, void *hinf, const WCHAR *sec)
{ (void)hwid; (void)hinf; (void)sec; return FALSE; }
static WINAPI DWORD tt_pSetupUninstallCatalog(const WCHAR *cat_name)
{
    bool bad = !cat_name;
    if (!bad) { ustr s; bad = !probe_wstr_in(cat_name, s); }
    if (bad) { tt_raise_av(false, cat_name); return ERR_INVALID_PARAMETER; }
    return 0u;
}

} // namespace

TT_EXPORTS("setupapi", setupapi_inf,
    TT_X(SetupOpenInfFileW), TT_X(SetupOpenInfFileA), TT_X(SetupCloseInfFile), TT_X(SetupOpenAppendInfFileW), TT_X(SetupOpenAppendInfFileA),
    TT_X(SetupFindFirstLineW), TT_X(SetupFindFirstLineA), TT_X(SetupFindNextLine), TT_X(SetupFindNextMatchLineW), TT_X(SetupFindNextMatchLineA),
    TT_X(SetupGetLineTextW), TT_X(SetupGetLineTextA), TT_X(SetupGetFieldCount), TT_X(SetupGetStringFieldW), TT_X(SetupGetStringFieldA),
    TT_X(SetupGetIntField), TT_X(SetupGetMultiSzFieldW), TT_X(SetupGetMultiSzFieldA), TT_X(SetupGetBinaryField),
    TT_X(SetupGetLineCountW), TT_X(SetupGetLineCountA), TT_X(SetupGetLineByIndexW), TT_X(SetupGetLineByIndexA),
    TT_X(SetupEnumInfSectionsW), TT_X(SetupEnumInfSectionsA), TT_X(SetupSetDirectoryIdW), TT_X(SetupSetDirectoryIdA),
    TT_X(SetupGetInfInformationW), TT_X(SetupGetInfInformationA), TT_X(SetupQueryInfFileInformationW), TT_X(SetupQueryInfFileInformationA),
    TT_X(SetupGetInfDriverStoreLocationW), TT_X(SetupGetInfDriverStoreLocationA),
    TT_X(SetupQueryInfVersionInformationW), TT_X(SetupQueryInfVersionInformationA),
    TT_X(SetupOpenFileQueue), TT_X(SetupCloseFileQueue), TT_X(SetupQueueCopyW), TT_X(SetupQueueCopyA), TT_X(SetupQueueDefaultCopyW),
    TT_X(SetupQueueDefaultCopyA), TT_X(SetupQueueDeleteW), TT_X(SetupQueueDeleteA), TT_X(SetupQueueRenameW), TT_X(SetupQueueRenameA),
    TT_X(SetupQueueCopySectionW), TT_X(SetupQueueCopySectionA), TT_X(SetupQueueDeleteSectionW), TT_X(SetupQueueDeleteSectionA),
    TT_X(SetupQueueRenameSectionW), TT_X(SetupQueueRenameSectionA), TT_X(SetupGetFileQueueCount),
    TT_X(SetupCommitFileQueueW), TT_X(SetupCommitFileQueueA), { "SetupCommitFileQueue", (void *)tt_SetupCommitFileQueueW },
    TT_X(SetupInitDefaultQueueCallback), TT_X(SetupInitDefaultQueueCallbackEx),
    TT_X(SetupTermDefaultQueueCallback), TT_X(SetupDefaultQueueCallbackW), TT_X(SetupDefaultQueueCallbackA),
    TT_X(SetupInstallFilesFromInfSectionW), TT_X(SetupInstallFilesFromInfSectionA), TT_X(SetupInstallFromInfSectionW), TT_X(SetupInstallFromInfSectionA),
    TT_X(SetupIterateCabinetW), TT_X(SetupIterateCabinetA), TT_X(SetupDecompressOrCopyFileW), TT_X(SetupDecompressOrCopyFileA), TT_X(SetupCopyOEMInfW), TT_X(SetupCopyOEMInfA),
    TT_X(SetupRegisterOsComponent), TT_X(SetupQueryRegisteredOsComponent), TT_X(SetupUnRegisterOsComponent),
    TT_X(SetupDiGetActualSectionToInstallW), TT_X(SetupDiGetActualSectionToInstallA),
    TT_X(SetupDiGetActualSectionToInstallExW), TT_X(SetupDiGetActualSectionToInstallExA),
    TT_X(SetupCreateDiskSpaceListA), TT_X(SetupCreateDiskSpaceListW), TT_X(SetupDestroyDiskSpaceList),
    TT_X(SetupDuplicateDiskSpaceListA), TT_X(SetupDuplicateDiskSpaceListW),
    TT_X(SetupAddToDiskSpaceListA), TT_X(SetupAddToDiskSpaceListW),
    TT_X(SetupAddInstallSectionToDiskSpaceListA), TT_X(SetupAddInstallSectionToDiskSpaceListW),
    TT_X(SetupAddSectionToDiskSpaceListA), TT_X(SetupAddSectionToDiskSpaceListW),
    TT_X(SetupRemoveFromDiskSpaceListA), TT_X(SetupRemoveFromDiskSpaceListW),
    TT_X(SetupRemoveInstallSectionFromDiskSpaceListA), TT_X(SetupRemoveInstallSectionFromDiskSpaceListW),
    TT_X(SetupRemoveSectionFromDiskSpaceListA), TT_X(SetupRemoveSectionFromDiskSpaceListW),
    TT_X(SetupQueryDrivesInDiskSpaceListA), TT_X(SetupQueryDrivesInDiskSpaceListW),
    TT_X(SetupQuerySpaceRequiredOnDriveA), TT_X(SetupQuerySpaceRequiredOnDriveW),
    TT_X(SetupAdjustDiskSpaceListA), TT_X(SetupAdjustDiskSpaceListW),
    TT_X(SetupAddToSourceListA), TT_X(SetupAddToSourceListW),
    TT_X(SetupRemoveFromSourceListA), TT_X(SetupRemoveFromSourceListW),
    TT_X(SetupSetSourceListA), TT_X(SetupSetSourceListW),
    TT_X(SetupQuerySourceListA), TT_X(SetupQuerySourceListW),
    TT_X(SetupFreeSourceListA), TT_X(SetupFreeSourceListW),
    TT_X(SetupCancelTemporarySourceList),
    TT_X(SetupOpenLog), TT_X(SetupLogErrorA), TT_X(SetupLogErrorW), TT_X(SetupCloseLog),
    TT_X(SetupInitializeFileLogA), TT_X(SetupInitializeFileLogW),
    TT_X(SetupLogFileA), TT_X(SetupLogFileW), TT_X(SetupTerminateFileLog),
    TT_X(SetupRemoveFileLogEntryA), TT_X(SetupRemoveFileLogEntryW),
    TT_X(SetupQueryFileLogA), TT_X(SetupQueryFileLogW),
    TT_X(SetupGetFileCompressionInfoA), TT_X(SetupGetFileCompressionInfoW),
    TT_X(SetupGetFileCompressionInfoExA), TT_X(SetupGetFileCompressionInfoExW),
    TT_X(SetupGetInfFileListA), TT_X(SetupGetInfFileListW),
    TT_X(SetupGetSourceFileLocationA), TT_X(SetupGetSourceFileLocationW),
    TT_X(SetupGetSourceInfoA), TT_X(SetupGetSourceInfoW),
    TT_X(SetupGetTargetPathA), TT_X(SetupGetTargetPathW),
    TT_X(SetupQueryInfOriginalFileInformationA), TT_X(SetupQueryInfOriginalFileInformationW),
    TT_X(SetupInstallFileA), TT_X(SetupInstallFileW),
    TT_X(SetupInstallFileExA), TT_X(SetupInstallFileExW),
    TT_X(SetupInstallServicesFromInfSectionA), TT_X(SetupInstallServicesFromInfSectionW),
    TT_X(InstallHinfSectionA), TT_X(InstallHinfSectionW), { "InstallHinfSection", (void *)tt_InstallHinfSectionA },
    TT_X(SetupOpenMasterInf),
    TT_X(SetupGetNonInteractiveMode), TT_X(SetupSetNonInteractiveMode),
    TT_X(SetupGetFileQueueFlags), TT_X(SetupSetFileQueueFlags),
    TT_X(SetupPromptReboot),
    TT_X(SetupCopyErrorA), TT_X(SetupCopyErrorW),
    TT_X(SetupDeleteErrorA), TT_X(SetupDeleteErrorW),
    TT_X(SetupPromptForDiskA), TT_X(SetupPromptForDiskW),
    /* P2-3 remaining 73 REAL-Wine setupapi exports */
    TT_X(SetupQueueCopyIndirectA), TT_X(SetupQueueCopyIndirectW),
    TT_X(SetupRenameErrorA), TT_X(SetupRenameErrorW),
    TT_X(SetupScanFileQueueA), TT_X(SetupScanFileQueueW),
    TT_X(SetupSetFileQueueAlternatePlatformA), TT_X(SetupSetFileQueueAlternatePlatformW),
    TT_X(SetupUninstallOEMInfA), TT_X(SetupUninstallOEMInfW),
    TT_X(AssertFail),
    TT_X(CaptureAndConvertAnsiArg), TT_X(CaptureStringArg),
    TT_X(DelayedMove),
    TT_X(DoesUserHavePrivilege), TT_X(EnablePrivilege),
    TT_X(DriverStoreAddDriverPackageA), TT_X(DriverStoreAddDriverPackageW),
    TT_X(DriverStoreDeleteDriverPackageA), TT_X(DriverStoreDeleteDriverPackageW),
    TT_X(DriverStoreFindDriverPackageA), TT_X(DriverStoreFindDriverPackageW),
    TT_X(DuplicateString),
    TT_X(FileExists),
    TT_X(InstallCatalog), TT_X(pSetupInstallCatalog),
    TT_X(IsUserAdmin), { "pSetupIsUserAdmin", (void *)tt_IsUserAdmin },
    TT_X(MultiByteToUnicode), TT_X(UnicodeToMultiByte),
    TT_X(MyFree), { "pSetupFree", (void *)tt_MyFree },
    TT_X(MyMalloc), { "pSetupMalloc", (void *)tt_MyMalloc },
    TT_X(MyRealloc), { "pSetupRealloc", (void *)tt_MyRealloc },
    TT_X(OpenAndMapFileForRead), TT_X(UnmapAndCloseFile),
    TT_X(QueryRegistryValue), TT_X(RegistryDelnode),
    TT_X(RetreiveFileSecurity), TT_X(StampFileSecurity), TT_X(TakeOwnershipOfFile),
    TT_X(pSetupGetField),
    TT_X(pSetupGetGlobalFlags), TT_X(pSetupSetGlobalFlags),
    TT_X(pSetupGetQueueFlags), TT_X(pSetupSetQueueFlags),
    TT_X(StringTableAddString), { "pSetupStringTableAddString", (void *)tt_StringTableAddString },
    TT_X(StringTableAddStringEx), { "pSetupStringTableAddStringEx", (void *)tt_StringTableAddStringEx },
    TT_X(StringTableDestroy), { "pSetupStringTableDestroy", (void *)tt_StringTableDestroy },
    TT_X(StringTableDuplicate), { "pSetupStringTableDuplicate", (void *)tt_StringTableDuplicate },
    TT_X(StringTableGetExtraData), { "pSetupStringTableGetExtraData", (void *)tt_StringTableGetExtraData },
    TT_X(StringTableInitialize), { "pSetupStringTableInitialize", (void *)tt_StringTableInitialize },
    TT_X(StringTableInitializeEx), { "pSetupStringTableInitializeEx", (void *)tt_StringTableInitializeEx },
    TT_X(StringTableLookUpString), { "pSetupStringTableLookUpString", (void *)tt_StringTableLookUpString },
    TT_X(StringTableLookUpStringEx), { "pSetupStringTableLookUpStringEx", (void *)tt_StringTableLookUpStringEx },
    TT_X(StringTableSetExtraData), { "pSetupStringTableSetExtraData", (void *)tt_StringTableSetExtraData },
    TT_X(StringTableStringFromId), TT_X(StringTableStringFromIdEx), TT_X(StringTableTrim),
    /* setupapi 100% Wine .spec closure */
    { "SetupDefaultQueueCallback", (void *)tt_SetupDefaultQueueCallbackA },
    { "SetupScanFileQueue", (void *)tt_SetupScanFileQueueA },
    TT_X(SetupGetBackupInformationA), TT_X(SetupGetBackupInformationW),
    TT_X(SetupGetInfSections),
    TT_X(SetupGetSourceFileSizeA), TT_X(SetupGetSourceFileSizeW),
    TT_X(SetupInstallServicesFromInfSectionExA), TT_X(SetupInstallServicesFromInfSectionExW),
    TT_X(SetupSetDirectoryIdExA), TT_X(SetupSetDirectoryIdExW),
    TT_X(SetupSetPlatformPathOverrideA), TT_X(SetupSetPlatformPathOverrideW),
    TT_X(DriverStoreEnumDriverPackageA), TT_X(DriverStoreEnumDriverPackageW),
    TT_X(GetCurrentDriverSigningPolicy),
    TT_X(AcquireSCMLock),
    { "AddMiniIconToList", (void *)tt_pSetupAddMiniIconToList }, TT_X(pSetupAddMiniIconToList),
    { "AddTagToGroupOrderListEntry", (void *)tt_pSetupAddTagToGroupOrderListEntry }, TT_X(pSetupAddTagToGroupOrderListEntry),
    TT_X(AppendStringToMultiSz), { "pSetupAppendStringToMultiSz", (void *)tt_AppendStringToMultiSz },
    TT_X(CenterWindowRelativeToParent),
    TT_X(ConcatenatePaths),
    TT_X(DelimStringToMultiSz),
    TT_X(DestroyTextFileReadBuffer),
    TT_X(FreeStringArray),
    TT_X(GetNewInfName),
    TT_X(GetSetFileTimestamp),
    TT_X(GetVersionInfoFromImage),
    TT_X(InfIsFromOemLocation),
    TT_X(InstallStop), TT_X(InstallStopEx),
    TT_X(LookUpStringInTable),
    TT_X(MemoryInitialize),
    TT_X(MultiSzFromSearchControl),
    TT_X(MyGetFileTitle),
    TT_X(OutOfMemory),
    TT_X(QueryMultiSzValueToArray),
    TT_X(ReadAsciiOrUnicodeTextFile),
    TT_X(RetrieveServiceConfig),
    TT_X(SearchForInfFile),
    TT_X(SetArrayToMultiSzValue),
    TT_X(StringTableEnum), { "pSetupStringTableEnum", (void *)tt_StringTableEnum },
    { "VerifyCatalogFile", (void *)tt_pSetupVerifyCatalogFile }, TT_X(pSetupVerifyCatalogFile),
    TT_X(VerifyFile),
    TT_X(pSetupAccessRunOnceNodeList), TT_X(pSetupDestroyRunOnceNodeList),
    TT_X(pSetupDirectoryIdToPath),
    TT_X(pSetupGetOsLoaderDriveAndPath),
    TT_X(pSetupGetVersionDatum),
    TT_X(pSetupGuidFromString), TT_X(pSetupIsGuidNull), TT_X(pSetupStringFromGuid),
    TT_X(pSetupMakeSurePathExists),
    TT_X(pSetupSetSystemSourceFlags),
    TT_X(pSetupVerifyQueuedCatalogs),
    /* Win10/11/26100 100% completion (91 non-CM exports; 16 CM_* live in cfgmgr32_ext.cpp) */
    TT_X(PnpEnumDrpFile), TT_X(PnpIsFileAclIntact), TT_X(PnpIsFileContentIntact),
    TT_X(PnpIsFilePnpDriver), TT_X(PnpRepairWindowsProtectedDriver),
    TT_X(SetupBackupErrorA), TT_X(SetupBackupErrorW),
    TT_X(SetupConfigureWmiFromInfSectionA), TT_X(SetupConfigureWmiFromInfSectionW),
    TT_X(SetupDiApplyPowerScheme),
    TT_X(SetupDiGetActualModelsSectionA), TT_X(SetupDiGetActualModelsSectionW),
    TT_X(SetupDiLoadDeviceIcon),
    TT_X(SetupDiReportAdditionalSoftwareRequested), TT_X(SetupDiReportDeviceInstallError),
    TT_X(SetupDiReportDriverNotFoundError), TT_X(SetupDiReportDriverPackageImportationError),
    TT_X(SetupDiReportGenericDriverInstalled), TT_X(SetupDiReportPnPDeviceProblem),
    TT_X(SetupDiRestartDevices), TT_X(SetupDiSetClassPropertyExW), TT_X(SetupDiSetClassPropertyW),
    TT_X(SetupDiSetDeviceInterfaceDefault),
    TT_X(SetupEnumPublishedInfA), TT_X(SetupEnumPublishedInfW),
    TT_X(SetupGetInfPublishedNameA), TT_X(SetupGetInfPublishedNameW),
    TT_X(SetupGetThreadLogToken), TT_X(SetupSetThreadLogToken),
    TT_X(SetupInstallLogCloseEventGroup), TT_X(SetupInstallLogCreateEventGroup),
    TT_X(SetupPrepareQueueForRestoreA), TT_X(SetupPrepareQueueForRestoreW),
    TT_X(SetupUninstallNewlyCopiedInfs),
    TT_X(SetupVerifyInfFileA), TT_X(SetupVerifyInfFileW),
    TT_X(SetupWriteTextLog), TT_X(SetupWriteTextLogError), TT_X(SetupWriteTextLogInfLine),
    TT_X(pGetDriverPackageHash),
    TT_X(pSetupAppendPath),
    { "pSetupCaptureAndConvertAnsiArg", (void *)tt_CaptureAndConvertAnsiArg },
    { "pSetupCenterWindowRelativeToParent", (void *)tt_CenterWindowRelativeToParent },
    TT_X(pSetupCloseTextLogSection),
    { "pSetupConcatenatePaths", (void *)tt_ConcatenatePaths },
    TT_X(pSetupCreateTextLogSectionA), TT_X(pSetupCreateTextLogSectionW),
    TT_X(pSetupDiBuildInfoDataFromStrongName), TT_X(pSetupDiCrimsonLogDeviceInstall),
    TT_X(pSetupDiEnumSelectedDrivers), TT_X(pSetupDiGetDriverInfoExtensionId),
    TT_X(pSetupDiGetStrongNameForDriverNode), TT_X(pSetupDiInvalidateHelperModules),
    TT_X(pSetupDoLastKnownGoodBackup),
    { "pSetupDoesUserHavePrivilege", (void *)tt_DoesUserHavePrivilege },
    { "pSetupDuplicateString", (void *)tt_DuplicateString },
    { "pSetupEnablePrivilege", (void *)tt_EnablePrivilege },
    { "pSetupGetCurrentDriverSigningPolicy", (void *)tt_GetCurrentDriverSigningPolicy },
    TT_X(pSetupGetDriverDate), TT_X(pSetupGetDriverVersion),
    { "pSetupGetFileTitle", (void *)tt_MyGetFileTitle },
    TT_X(pSetupGetIndirectStringsFromDriverInfo),
    { "pSetupGetInfSections", (void *)tt_SetupGetInfSections },
    TT_X(pSetupGetRealSystemTime), TT_X(pSetupGetSourceInfFilename), TT_X(pSetupGetUniqueServiceName),
    TT_X(pSetupHandleFailedVerification),
    TT_X(pSetupInfGetDigitalSignatureInfo), TT_X(pSetupInfIsInbox), TT_X(pSetupInfSetDigitalSignatureInfo),
    TT_X(pSetupIsBiDiLocalizedSystemEx), TT_X(pSetupIsLocalSystem), TT_X(pSetupIsUserTrustedInstaller),
    TT_X(pSetupLoadIndirectString), TT_X(pSetupModifyGlobalFlags),
    { "pSetupMultiByteToUnicode", (void *)tt_MultiByteToUnicode },
    { "pSetupOpenAndMapFileForRead", (void *)tt_OpenAndMapFileForRead },
    { "pSetupOutOfMemory", (void *)tt_OutOfMemory },
    { "pSetupQueryMultiSzValueToArray", (void *)tt_QueryMultiSzValueToArray },
    { "pSetupRegistryDelnode", (void *)tt_RegistryDelnode },
    { "pSetupRetrieveServiceConfig", (void *)tt_RetrieveServiceConfig },
    TT_X(pSetupScanFileQueue),
    { "pSetupSetArrayToMultiSzValue", (void *)tt_SetArrayToMultiSzValue },
    TT_X(pSetupShouldDeviceBeExcluded),
    { "pSetupStringTableStringFromId", (void *)tt_StringTableStringFromId },
    { "pSetupStringTableStringFromIdEx", (void *)tt_StringTableStringFromIdEx },
    { "pSetupUnicodeToMultiByte", (void *)tt_UnicodeToMultiByte },
    TT_X(pSetupUninstallCatalog),
    { "pSetupUnmapAndCloseFile", (void *)tt_UnmapAndCloseFile },
    TT_X(pSetupWriteLogEntry), TT_X(pSetupWriteLogError))

TT_EXPORTS("updspapi", updspapi,
    { "UpdSpCloseFileQueue", (void *)tt_SetupCloseFileQueue },
    { "UpdSpCloseInfFile", (void *)tt_SetupCloseInfFile },
    { "UpdSpCommitFileQueueA", (void *)tt_SetupCommitFileQueueA },
    { "UpdSpCommitFileQueueW", (void *)tt_SetupCommitFileQueueW },
    { "UpdSpCopyErrorA", (void *)tt_SetupCopyErrorA },
    { "UpdSpCopyErrorW", (void *)tt_SetupCopyErrorW },
    { "UpdSpDecompressOrCopyFileA", (void *)tt_SetupDecompressOrCopyFileA },
    { "UpdSpDecompressOrCopyFileW", (void *)tt_SetupDecompressOrCopyFileW },
    { "UpdSpDefaultQueueCallbackA", (void *)tt_SetupDefaultQueueCallbackA },
    { "UpdSpDefaultQueueCallbackW", (void *)tt_SetupDefaultQueueCallbackW },
    { "UpdSpDeleteErrorA", (void *)tt_SetupDeleteErrorA },
    { "UpdSpDeleteErrorW", (void *)tt_SetupDeleteErrorW },
    { "UpdSpEnumInfSectionsA", (void *)tt_SetupEnumInfSectionsA },
    { "UpdSpEnumInfSectionsW", (void *)tt_SetupEnumInfSectionsW },
    { "UpdSpFindFirstLineA", (void *)tt_SetupFindFirstLineA },
    { "UpdSpFindFirstLineW", (void *)tt_SetupFindFirstLineW },
    { "UpdSpFindNextLine", (void *)tt_SetupFindNextLine },
    { "UpdSpFindNextMatchLineA", (void *)tt_SetupFindNextMatchLineA },
    { "UpdSpFindNextMatchLineW", (void *)tt_SetupFindNextMatchLineW },
    { "UpdSpGetBinaryField", (void *)tt_SetupGetBinaryField },
    { "UpdSpGetFieldCount", (void *)tt_SetupGetFieldCount },
    { "UpdSpGetIntField", (void *)tt_SetupGetIntField },
    { "UpdSpGetLineByIndexA", (void *)tt_SetupGetLineByIndexA },
    { "UpdSpGetLineByIndexW", (void *)tt_SetupGetLineByIndexW },
    { "UpdSpGetLineCountA", (void *)tt_SetupGetLineCountA },
    { "UpdSpGetLineCountW", (void *)tt_SetupGetLineCountW },
    { "UpdSpGetLineTextA", (void *)tt_SetupGetLineTextA },
    { "UpdSpGetLineTextW", (void *)tt_SetupGetLineTextW },
    { "UpdSpGetMultiSzFieldA", (void *)tt_SetupGetMultiSzFieldA },
    { "UpdSpGetMultiSzFieldW", (void *)tt_SetupGetMultiSzFieldW },
    { "UpdSpGetSourceFileLocationA", (void *)tt_SetupGetSourceFileLocationA },
    { "UpdSpGetSourceFileLocationW", (void *)tt_SetupGetSourceFileLocationW },
    { "UpdSpGetSourceInfoA", (void *)tt_SetupGetSourceInfoA },
    { "UpdSpGetSourceInfoW", (void *)tt_SetupGetSourceInfoW },
    { "UpdSpGetStringFieldA", (void *)tt_SetupGetStringFieldA },
    { "UpdSpGetStringFieldW", (void *)tt_SetupGetStringFieldW },
    { "UpdSpGetTargetPathA", (void *)tt_SetupGetTargetPathA },
    { "UpdSpGetTargetPathW", (void *)tt_SetupGetTargetPathW },
    { "UpdSpInitDefaultQueueCallback", (void *)tt_SetupInitDefaultQueueCallback },
    { "UpdSpInitDefaultQueueCallbackEx", (void *)tt_SetupInitDefaultQueueCallbackEx },
    { "UpdSpInstallFilesFromInfSectionA", (void *)tt_SetupInstallFilesFromInfSectionA },
    { "UpdSpInstallFilesFromInfSectionW", (void *)tt_SetupInstallFilesFromInfSectionW },
    { "UpdSpInstallFromInfSectionA", (void *)tt_SetupInstallFromInfSectionA },
    { "UpdSpInstallFromInfSectionW", (void *)tt_SetupInstallFromInfSectionW },
    { "UpdSpIterateCabinetA", (void *)tt_SetupIterateCabinetA },
    { "UpdSpIterateCabinetW", (void *)tt_SetupIterateCabinetW },
    { "UpdSpOpenAppendInfFileA", (void *)tt_SetupOpenAppendInfFileA },
    { "UpdSpOpenAppendInfFileW", (void *)tt_SetupOpenAppendInfFileW },
    { "UpdSpOpenFileQueue", (void *)tt_SetupOpenFileQueue },
    { "UpdSpOpenInfFileA", (void *)tt_SetupOpenInfFileA },
    { "UpdSpOpenInfFileW", (void *)tt_SetupOpenInfFileW },
    { "UpdSpPromptForDiskA", (void *)tt_SetupPromptForDiskA },
    { "UpdSpPromptForDiskW", (void *)tt_SetupPromptForDiskW },
    { "UpdSpQueueCopyA", (void *)tt_SetupQueueCopyA },
    { "UpdSpQueueCopySectionA", (void *)tt_SetupQueueCopySectionA },
    { "UpdSpQueueCopySectionW", (void *)tt_SetupQueueCopySectionW },
    { "UpdSpQueueCopyW", (void *)tt_SetupQueueCopyW },
    { "UpdSpQueueDeleteA", (void *)tt_SetupQueueDeleteA },
    { "UpdSpQueueDeleteSectionA", (void *)tt_SetupQueueDeleteSectionA },
    { "UpdSpQueueDeleteSectionW", (void *)tt_SetupQueueDeleteSectionW },
    { "UpdSpQueueDeleteW", (void *)tt_SetupQueueDeleteW },
    { "UpdSpScanFileQueueA", (void *)tt_SetupScanFileQueueA },
    { "UpdSpScanFileQueueW", (void *)tt_SetupScanFileQueueW },
    { "UpdSpSetDirectoryIdA", (void *)tt_SetupSetDirectoryIdA },
    { "UpdSpSetDirectoryIdW", (void *)tt_SetupSetDirectoryIdW },
    TT_X(UpdSpSetDynamicStringA),
    TT_X(UpdSpSetDynamicStringExA),
    TT_X(UpdSpSetDynamicStringExW),
    TT_X(UpdSpSetDynamicStringW),
    { "UpdSpStringTableAddString", (void *)tt_StringTableAddString },
    { "UpdSpStringTableAddStringEx", (void *)tt_StringTableAddStringEx },
    { "UpdSpStringTableDestroy", (void *)tt_StringTableDestroy },
    { "UpdSpStringTableEnum", (void *)tt_StringTableEnum },
    { "UpdSpStringTableInitialize", (void *)tt_StringTableInitialize },
    { "UpdSpStringTableInitializeEx", (void *)tt_StringTableInitializeEx },
    { "UpdSpStringTableLookUpString", (void *)tt_StringTableLookUpString },
    { "UpdSpStringTableLookUpStringEx", (void *)tt_StringTableLookUpStringEx },
    { "UpdSpTermDefaultQueueCallback", (void *)tt_SetupTermDefaultQueueCallback })
