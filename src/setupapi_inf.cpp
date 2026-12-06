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
#include "msi.h"
#include "cab.h"
#include <dirent.h>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <set>
#include <sys/stat.h>
#include <unordered_map>
#include <unistd.h>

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
                E_WRONG_INF_STYLE = 0xE0000100, E_SECTION_NOT_FOUND = 0xE0000101, E_LINE_NOT_FOUND = 0xE0000102;
constexpr DWORD ERR_INVALID_PARAMETER = 87, ERR_INSUFFICIENT_BUFFER = 122, ERR_INVALID_HANDLE = 6, ERR_INVALID_DATA = 13,
                ERR_FILE_NOT_FOUND = 2, ERR_PATH_NOT_FOUND = 3, ERR_NOT_ENOUGH_MEMORY = 8, ERR_FILE_EXISTS = 80,
                ERR_NO_MORE_ITEMS = 259, ERR_INVALID_USER_BUFFER = 1784, ERR_CANCELLED = 1223, ERR_NOT_FOUND = 1168,
                ERR_BAD_FORMAT = 11, ERR_FILE_CORRUPT = 1392, ERR_ALREADY_EXISTS = 183, ERR_INVALID_FUNCTION = 1, ERR_ACCESS_DENIED = 5;
enum : UINT { INF_STYLE_NONE = 0, INF_STYLE_OLDNT = 1, INF_STYLE_WIN4 = 2 };
enum : UINT { SPFILENOTIFY_STARTQUEUE = 1, SPFILENOTIFY_ENDQUEUE, SPFILENOTIFY_STARTSUBQUEUE, SPFILENOTIFY_ENDSUBQUEUE,
              SPFILENOTIFY_STARTDELETE, SPFILENOTIFY_ENDDELETE, SPFILENOTIFY_DELETEERROR, SPFILENOTIFY_STARTRENAME,
              SPFILENOTIFY_ENDRENAME, SPFILENOTIFY_RENAMEERROR, SPFILENOTIFY_STARTCOPY, SPFILENOTIFY_ENDCOPY,
              SPFILENOTIFY_COPYERROR, SPFILENOTIFY_NEEDMEDIA, SPFILENOTIFY_QUEUESCAN, SPFILENOTIFY_CABINETINFO,
              SPFILENOTIFY_FILEINCABINET, SPFILENOTIFY_NEEDNEWCABINET, SPFILENOTIFY_FILEEXTRACTED,
              SPFILENOTIFY_STARTREGISTRATION = 0x19, SPFILENOTIFY_ENDREGISTRATION = 0x20 };
enum : UINT { FILEOP_COPY = 0, FILEOP_RENAME = 1, FILEOP_DELETE = 2 };
enum : UINT { FILEOP_ABORT = 0, FILEOP_DOIT = 1, FILEOP_SKIP = 2, FILEOP_NEWPATH = 4 };
enum : UINT { SPINST_LOGCONFIG = 1, SPINST_INIFILES = 2, SPINST_REGISTRY = 4, SPINST_INI2REG = 8, SPINST_FILES = 0x10,
              SPINST_BITREG = 0x20, SPINST_REGSVR = 0x40, SPINST_UNREGSVR = 0x80, SPINST_PROFILEITEMS = 0x100,
              SPINST_COPYINF = 0x200, SPINST_REGISTERCALLBACKAWARE = 0x80000 };
enum : DWORD { SP_COPY_DELETESOURCE = 1, SP_COPY_REPLACEONLY = 2, SP_COPY_NEWER_OR_SAME = 4, SP_COPY_NOOVERWRITE = 8,
               SP_COPY_SOURCE_ABSOLUTE = 0x40, SP_COPY_SOURCEPATH_ABSOLUTE = 0x80, SP_COPY_FORCE_NOOVERWRITE = 0x1000,
               SP_COPY_FORCE_NEWER = 0x2000, SP_COPY_NEWER_ONLY = 0x10000 };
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
constexpr size_t MAX_INF_SIZE = 64u << 20;   /* bigger INF files are refused (the largest Windows ships are a few MB) */

typedef UINT (WINAPI *file_cb)(void *ctx, UINT notif, UINT_PTR p1, UINT_PTR p2);

struct INFCONTEXT { void *Inf, *CurrentInf; UINT Section, Line; };
struct FILEPATHS_W { const WCHAR *Target, *Source; UINT Win32Error; DWORD Flags; };
struct FILEPATHS_A { const char *Target, *Source; UINT Win32Error; DWORD Flags; };
struct SOURCE_MEDIA_W { const WCHAR *Reserved, *Tagfile, *Description, *SourcePath, *SourceFile; DWORD Flags; };
struct SOURCE_MEDIA_A { const char *Reserved, *Tagfile, *Description, *SourcePath, *SourceFile; DWORD Flags; };
struct CABINET_INFO_W { const WCHAR *CabinetPath, *CabinetFile, *DiskName; USHORT SetId, CabinetNumber; };
struct CABINET_INFO_A { const char *CabinetPath, *CabinetFile, *DiskName; USHORT SetId, CabinetNumber; };
struct FILE_IN_CABINET_INFO_W { const WCHAR *NameInCabinet; DWORD FileSize, Win32Error; WORD DosDate, DosTime, DosAttribs; WCHAR FullTargetName[MAX_PATH_]; };
struct FILE_IN_CABINET_INFO_A { const char *NameInCabinet; DWORD FileSize, Win32Error; WORD DosDate, DosTime, DosAttribs; char FullTargetName[MAX_PATH_]; };
struct SP_REGISTER_CONTROL_STATUSW { DWORD cbSize; const WCHAR *FileName; DWORD Win32Error, FailureCode; };
struct SP_REGISTER_CONTROL_STATUSA { DWORD cbSize; const char *FileName; DWORD Win32Error, FailureCode; };
struct SP_INF_INFORMATION { DWORD InfStyle, InfCount; BYTE VersionData[1]; };

inline const WCHAR *W(const char16_t *s) { return (const WCHAR *)s; }
void set_error(DWORD e) { tt_set_last_error(e); }
DWORD last_error() { return api<DWORD (WINAPI *)(void)>("kernel32", "GetLastError")(); }
template <class F> F k32(const char *n) { return api<F>("kernel32", n); }
template <class F> F adv(const char *n) { return api<F>("advapi32", n); }

ustr from_a(const char *s) { return s ? ansi_to_u16(s) : ustr(); }
bool ieq(const ustr &a, const ustr &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t x = a[i], y = b[i];
        if (x < 128) x = (char16_t)tolower(x);
        if (y < 128) y = (char16_t)tolower(y);
        if (x != y) return false;
    }
    return true;
}
/* the case-insensitive key ieq compares: ASCII letters lowered */
ustr fold(const ustr &a)
{
    ustr r = a;
    for (char16_t &c : r) if (c < 128) c = (char16_t)tolower(c);
    return r;
}
bool is_space(char16_t c) { return c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v' || c == 0xa0 || c == 0x3000; }
ustr dir_of(const ustr &p) { size_t s = p.find_last_of(u'\\'); return s == ustr::npos ? ustr() : p.substr(0, s); }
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

struct Line { bool has_key = false; ustr key; std::vector<ustr> fields; };
struct Section { ustr name; std::vector<Line> lines; };
struct Inf {
    uint32_t magic = 0x464E4954;   /* "TINF" */
    std::vector<Section> sections;
    int strings = -1;
    ustr path;                       /* full Windows path */
    UINT style = INF_STYLE_WIN4;
    Inf *next = nullptr;             /* appended files */
    std::map<int, ustr> dirids;      /* SetupSetDirectoryId */
    /* hashed lookups (an INF with many sections or strings stays linear to parse): section name and
     * [Strings] key, folded; the first line of a key wins */
    std::unordered_map<ustr, int> section_index;
    std::unordered_map<ustr, size_t> string_index;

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
std::mutex infs_lock;
std::set<Inf *> infs;   /* open handles (only the head of each appended list) */
Inf *inf_of(void *h)
{
    std::lock_guard<std::mutex> l(infs_lock);
    return infs.count((Inf *)h) ? (Inf *)h : nullptr;
}
/* a context names the head and the file of its line; either must be one of ours */
Inf *ctx_file(const INFCONTEXT *c)
{
    if (!c) return nullptr;
    std::lock_guard<std::mutex> l(infs_lock);
    if (!infs.count((Inf *)c->Inf)) return nullptr;
    for (Inf *f = (Inf *)c->Inf; f; f = f->next) if (f == c->CurrentInf) return f;
    return nullptr;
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
        if (file->strings == -1 && broken_line) { if (err_line) *err_line = broken_line; return E_EXPECTED_SECTION_NAME; }
        return 0;
    }
};

/* the text of a file: UTF-16 (BOM or detected), UTF-8 with a BOM, else the ANSI code page */
ustr decode_text(const std::string &d)
{
    const uint8_t *p = (const uint8_t *)d.data();
    size_t n = d.size();
    if (n >= 2 && p[0] == 0xFF && p[1] == 0xFE) return ustr((const char16_t *)(p + 2), (n - 2) / 2);
    if (n >= 2 && n % 2 == 0) {   /* UTF-16 without a BOM: ASCII text has every other byte zero */
        size_t zeros = 0, sample = n < 512 ? n : 512;
        for (size_t i = 1; i < sample; i += 2) zeros += !p[i];
        if (zeros * 2 >= sample / 2 + 1 && zeros >= 2) return ustr((const char16_t *)p, n / 2);
    }
    if (n >= 3 && p[0] == 0xEF && p[1] == 0xBB && p[2] == 0xBF) return msi::u16(d.c_str() + 3);
    return msi::cp_decode(d, 0);
}
bool read_file(const ustr &win, std::string &out, DWORD &err)
{
    char *u = tt_win_to_unix(u8(win).c_str());
    if (!u) { err = ERR_PATH_NOT_FOUND; return false; }
    int fd = open(u, O_RDONLY | O_CLOEXEC);
    free(u);
    if (fd < 0) { err = errno == ENOENT ? ERR_FILE_NOT_FOUND : tt_errno_to_win(errno); return false; }
    /* only a regular file, and a bounded one (Z:\dev\zero or a FIFO must not grow without end) */
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) { close(fd); err = 5 /* ERROR_ACCESS_DENIED */; return false; }
    if (st.st_size > (off_t)MAX_INF_SIZE) { close(fd); err = ERR_NOT_ENOUGH_MEMORY; return false; }
    char b[65536]; ssize_t r;
    out.clear();
    while ((r = read(fd, b, sizeof b)) > 0) {
        if (out.size() + (size_t)r > MAX_INF_SIZE) { close(fd); err = ERR_NOT_ENOUGH_MEMORY; return false; }   /* grew meanwhile */
        out.append(b, (size_t)r);
    }
    close(fd);
    return true;
}
ustr full_path(const ustr &p)
{
    WCHAR b[1024];
    DWORD n = k32<DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **)>("GetFullPathNameW")(wc(p), 1024, b, nullptr);
    return n && n < 1024 ? wz(b) : p;
}

Inf *parse_inf(const ustr &path, UINT style, UINT *err_line, DWORD &err)
{
    std::string data;
    if (!read_file(path, data, err)) return nullptr;
    ustr text = decode_text(data);
    Inf *f = new Inf;
    f->path = path;
    Parser ps;
    ps.start = text.c_str(); ps.end = text.c_str() + text.size(); ps.file = f;
    if ((err = ps.run(text.c_str(), err_line))) { delete f; return nullptr; }
    /* the signature decides the style: $Windows NT$, $Chicago$ and $Windows 95$ are Windows 4 INFs */
    f->style = INF_STYLE_OLDNT;
    int v = f->find(u"Version");
    if (v >= 0)
        for (const Line &l : f->sections[v].lines)
            if (l.has_key && ieq(l.key, u"Signature") && !l.fields.empty() &&
                (ieq(l.fields[0], u"$Chicago$") || ieq(l.fields[0], u"$Windows NT$") || ieq(l.fields[0], u"$Windows 95$")))
                f->style = INF_STYLE_WIN4;
    if (f->style == INF_STYLE_OLDNT && !(style & INF_STYLE_OLDNT)) {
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
bool dirid_path(const Inf *f, int id, ustr &out)
{
    if (id == DIRID_ABSOLUTE || id == DIRID_ABSOLUTE_16BIT || id == DIRID_NULL) { out.clear(); return true; }
    if (id == DIRID_SRCPATH) { out = f ? dir_of(f->path) : ustr(); return true; }
    if (id >= DIRID_USER) {
        for (const Inf *g = f; g; g = g->next) {
            auto it = g->dirids.find(id);
            if (it != g->dirids.end()) { out = it->second; return true; }
        }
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
    return false;
}

/* %key% from [Strings] (any appended file), %dirid%, %% = %. no_slash: the expansion is followed by a
 * backslash, so a trailing one of the directory's is dropped */
bool string_subst(const Inf *f, const ustr &key, bool no_slash, ustr &out)
{
    if (key.empty()) { out = u"%"; return true; }
    ustr fk = fold(key);
    for (const Inf *g = f; g; g = g->next) {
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
    if (req) *req = (DWORD)s.size() + 1;
    if (!buf) return TRUE;
    if (size <= s.size()) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(buf, s.c_str(), (s.size() + 1) * 2);
    return TRUE;
}
BOOL out_a(const ustr &s, char *buf, DWORD size, DWORD *req)
{
    std::string a = u16_to_ansi(s);
    if (req) *req = (DWORD)a.size() + 1;
    if (!buf) return TRUE;
    if (size <= a.size()) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(buf, a.c_str(), a.size() + 1);
    return TRUE;
}

/* ------------------------------------------------------------------ the INF API */

void *open_inf(const ustr &name, UINT style, UINT *err_line)
{
    ustr path;
    DWORD err = 0;
    Inf *f = nullptr;
    if (name.find_first_of(u"\\/") != ustr::npos) {
        path = full_path(name);
        f = parse_inf(path, style, err_line, err);
    } else {   /* a bare name: %windir%\inf, then system32 */
        path = windows_dir() + u"\\inf\\" + name;
        f = parse_inf(path, style, err_line, err);
        if (!f && (err == ERR_FILE_NOT_FOUND || err == ERR_PATH_NOT_FOUND)) {
            path = system_dir() + u"\\" + name;
            f = parse_inf(path, style, err_line, err);
        }
    }
    if (!f) { set_error(err); return (void *)-1; }
    {
        std::lock_guard<std::mutex> l(infs_lock);
        infs.insert(f);
    }
    set_error(0);
    return f;
}
WINAPI void *tt_SetupOpenInfFileW(const WCHAR *name, const WCHAR *cls, UINT style, UINT *err_line)
{
    if (!name) { set_error(ERR_INVALID_PARAMETER); return (void *)-1; }
    (void)cls;
    return open_inf(wz(name), style, err_line);
}
WINAPI void *tt_SetupOpenInfFileA(const char *name, const char *cls, UINT style, UINT *err_line)
{
    if (!name) { set_error(ERR_INVALID_PARAMETER); return (void *)-1; }
    (void)cls;
    return open_inf(from_a(name), style, err_line);
}
WINAPI void tt_SetupCloseInfFile(void *h)
{
    Inf *f;
    {
        std::lock_guard<std::mutex> l(infs_lock);
        if (!infs.erase((Inf *)h)) return;
        f = (Inf *)h;
    }
    while (f) { Inf *n = f->next; delete f; f = n; }
}
/* an INF appended to an open one; name NULL: the files its [Version] LayoutFile entries name */
BOOL append_inf(void *parent, const ustr *name, UINT *err_line)
{
    Inf *p = inf_of(parent);
    if (!p) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    std::vector<ustr> names;
    if (name) names.push_back(*name);
    else {
        INFCONTEXT c;
        int v = p->find(u"Version");
        bool any = false;
        if (v >= 0)
            for (const Line &l : p->sections[v].lines)
                if (l.has_key && ieq(l.key, u"LayoutFile")) { any = true; for (const ustr &x : l.fields) names.push_back(subst(p, x)); }
        (void)c;
        if (!any) { set_error(E_LINE_NOT_FOUND); return FALSE; }
    }
    for (ustr n : names) {
        if (n.find_first_of(u"\\/") == ustr::npos) n = join(dir_of(p->path), n);
        DWORD err = 0;
        Inf *c = parse_inf(full_path(n), INF_STYLE_WIN4 | INF_STYLE_OLDNT, err_line, err);
        if (!c) { set_error(err); return FALSE; }
        std::lock_guard<std::mutex> l(infs_lock);
        Inf *t = p;
        while (t->next) t = t->next;
        t->next = c;
    }
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupOpenAppendInfFileW(const WCHAR *name, void *parent, UINT *err_line)
{
    if (!name) return append_inf(parent, nullptr, err_line);
    ustr n = wz(name);
    return append_inf(parent, &n, err_line);
}
WINAPI BOOL tt_SetupOpenAppendInfFileA(const char *name, void *parent, UINT *err_line)
{
    if (!name) return append_inf(parent, nullptr, err_line);
    ustr n = from_a(name);
    return append_inf(parent, &n, err_line);
}

BOOL find_next_match(const INFCONTEXT *in, const ustr *key, INFCONTEXT *out);
BOOL find_first(void *h, const ustr &section, const ustr *key, INFCONTEXT *ctx)
{
    Inf *head = inf_of(h);
    if (!head) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!ctx) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    for (Inf *f = head; f; f = f->next) {
        int s = f->find(section);
        if (s < 0) continue;
        if (key) {
            INFCONTEXT c = { head, f, (UINT)s, (UINT)-1 };
            return find_next_match(&c, key, ctx);
        }
        if (!f->sections[s].lines.empty()) {
            *ctx = { head, f, (UINT)s, 0 };
            set_error(0);
            return TRUE;
        }
    }
    set_error(E_LINE_NOT_FOUND);
    return FALSE;
}
BOOL find_next_match(const INFCONTEXT *in, const ustr *key, INFCONTEXT *out)
{
    Inf *f = ctx_file(in);
    if (!f || !out) { set_error(!f ? ERR_INVALID_PARAMETER : ERR_INVALID_PARAMETER); return FALSE; }
    if (in->Section >= f->sections.size()) { set_error(E_LINE_NOT_FOUND); return FALSE; }
    const ustr name = f->sections[in->Section].name;
    const Section *sec = &f->sections[in->Section];
    for (UINT i = in->Line + 1; i < sec->lines.size(); i++)
        if (!key || (sec->lines[i].has_key && ieq(*key, subst(f, sec->lines[i].key)))) {
            INFCONTEXT r = *in; r.Line = i; *out = r;
            set_error(0);
            return TRUE;
        }
    for (Inf *g = f->next; g; g = g->next) {   /* the appended files */
        int s = g->find(name);
        if (s < 0) continue;
        const Section &gs = g->sections[s];
        for (UINT i = 0; i < gs.lines.size(); i++)
            if (!key || (gs.lines[i].has_key && ieq(*key, subst(g, gs.lines[i].key)))) {
                *out = { in->Inf, g, (UINT)s, i };
                set_error(0);
                return TRUE;
            }
    }
    set_error(E_LINE_NOT_FOUND);
    return FALSE;
}
WINAPI BOOL tt_SetupFindFirstLineW(void *h, const WCHAR *section, const WCHAR *key, INFCONTEXT *ctx)
{
    if (!section) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr k = key ? wz(key) : ustr();
    return find_first(h, wz(section), key ? &k : nullptr, ctx);
}
WINAPI BOOL tt_SetupFindFirstLineA(void *h, const char *section, const char *key, INFCONTEXT *ctx)
{
    if (!section) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr k = from_a(key);
    return find_first(h, from_a(section), key ? &k : nullptr, ctx);
}
WINAPI BOOL tt_SetupFindNextLine(INFCONTEXT *in, INFCONTEXT *out) { return find_next_match(in, nullptr, out); }
WINAPI BOOL tt_SetupFindNextMatchLineW(INFCONTEXT *in, const WCHAR *key, INFCONTEXT *out)
{
    ustr k = key ? wz(key) : ustr();
    return find_next_match(in, key ? &k : nullptr, out);
}
WINAPI BOOL tt_SetupFindNextMatchLineA(INFCONTEXT *in, const char *key, INFCONTEXT *out)
{
    ustr k = from_a(key);
    return find_next_match(in, key ? &k : nullptr, out);
}

/* the line a context or (inf, section, key) names */
const Line *resolve_line(INFCONTEXT *ctx, void *h, const ustr &section, const ustr *key, const Inf **file)
{
    INFCONTEXT c;
    if (!ctx) {
        if (!find_first(h, section, key, &c)) return nullptr;
        ctx = &c;
    }
    const Inf *f = ctx_file(ctx);
    const Line *l = f ? f->line(ctx->Section, ctx->Line) : nullptr;
    if (!l) { set_error(E_LINE_NOT_FOUND); return nullptr; }
    *file = f;
    return l;
}
ustr line_text(const Inf *f, const Line *l)
{
    ustr r;
    for (size_t i = 0; i < l->fields.size(); i++) { if (i) r += u','; r += subst(f, l->fields[i]); }
    return r;
}
WINAPI BOOL tt_SetupGetLineTextW(INFCONTEXT *ctx, void *h, const WCHAR *section, const WCHAR *key, WCHAR *buf, DWORD size, DWORD *req)
{
    if (!ctx && !section) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr k = key ? wz(key) : ustr();
    const Inf *f;
    const Line *l = resolve_line(ctx, h, ctx ? ustr() : wz(section), key ? &k : nullptr, &f);
    if (!l) return FALSE;
    if (!out_w(line_text(f, l), buf, size, req)) return FALSE;
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupGetLineTextA(INFCONTEXT *ctx, void *h, const char *section, const char *key, char *buf, DWORD size, DWORD *req)
{
    if (!ctx && !section) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr k = from_a(key);
    const Inf *f;
    const Line *l = resolve_line(ctx, h, ctx ? ustr() : from_a(section), key ? &k : nullptr, &f);
    if (!l) return FALSE;
    if (!out_a(line_text(f, l), buf, size, req)) return FALSE;
    set_error(0);
    return TRUE;
}
WINAPI DWORD tt_SetupGetFieldCount(INFCONTEXT *ctx)
{
    const Inf *f = ctx_file(ctx);
    const Line *l = f ? f->line(ctx->Section, ctx->Line) : nullptr;
    return l ? (DWORD)l->fields.size() : 0;
}
const ustr *ctx_field(INFCONTEXT *ctx, DWORD i, const Inf **file)
{
    const Inf *f = ctx_file(ctx);
    if (!f) { set_error(ERR_INVALID_PARAMETER); return nullptr; }
    const ustr *s = f->field(ctx->Section, ctx->Line, i);
    if (!s) { set_error(ERR_INVALID_PARAMETER); return nullptr; }   /* a field the line does not have (pSetupGetField's error) */
    *file = f;
    return s;
}
WINAPI BOOL tt_SetupGetStringFieldW(INFCONTEXT *ctx, DWORD i, WCHAR *buf, DWORD size, DWORD *req)
{
    const Inf *f;
    const ustr *s = ctx_field(ctx, i, &f);
    if (!s) return FALSE;
    if (!out_w(subst(f, *s), buf, size, req)) return FALSE;
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupGetStringFieldA(INFCONTEXT *ctx, DWORD i, char *buf, DWORD size, DWORD *req)
{
    const Inf *f;
    const ustr *s = ctx_field(ctx, i, &f);
    if (!s) return FALSE;
    if (!out_a(subst(f, *s), buf, size, req)) return FALSE;
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupGetIntField(INFCONTEXT *ctx, DWORD i, INT *result)
{
    const Inf *f;
    const ustr *s = ctx_field(ctx, i, &f);
    if (!s) return FALSE;
    if (!result) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    std::string v = u8(subst(f, *s));
    if (v.empty()) { *result = 0; set_error(0); return TRUE; }   /* an optional (empty) field is 0 */
    char *end;
    long r = strtol(v.c_str(), &end, 0);
    if (end == v.c_str() || *end) { set_error(ERR_INVALID_DATA); return FALSE; }
    *result = (INT)r;
    set_error(0);
    return TRUE;
}
/* the fields from index on as a multi-string (empty fields end it, as on Windows) */
ustr multi_sz(const Inf *f, INFCONTEXT *ctx, DWORD i)
{
    ustr r;
    const Line *l = f->line(ctx->Section, ctx->Line);
    for (DWORD k = i; l && k >= 1 && k - 1 < l->fields.size(); k++) {
        ustr s = subst(f, l->fields[k - 1]);
        if (s.empty()) break;
        r += s; r += u'\0';
    }
    r += u'\0';
    return r;
}
WINAPI BOOL tt_SetupGetMultiSzFieldW(INFCONTEXT *ctx, DWORD i, WCHAR *buf, DWORD size, DWORD *req)
{
    const Inf *f;
    if (!i) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!ctx_field(ctx, i, &f)) return FALSE;
    ustr m = multi_sz(f, ctx, i);
    if (req) *req = (DWORD)m.size();
    if (!buf) { set_error(0); return TRUE; }
    if (size < m.size()) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(buf, m.data(), m.size() * 2);
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupGetMultiSzFieldA(INFCONTEXT *ctx, DWORD i, char *buf, DWORD size, DWORD *req)
{
    const Inf *f;
    if (!i) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!ctx_field(ctx, i, &f)) return FALSE;
    ustr m = multi_sz(f, ctx, i);
    std::string a;
    for (size_t s = 0; s < m.size();) {
        size_t e = m.find(u'\0', s);
        a += u16_to_ansi(m.substr(s, e - s)); a += '\0';
        s = e + 1;
    }
    if (req) *req = (DWORD)a.size();
    if (!buf) { set_error(0); return TRUE; }
    if (size < a.size()) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(buf, a.data(), a.size());
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupGetBinaryField(INFCONTEXT *ctx, DWORD i, BYTE *buf, DWORD size, DWORD *req)
{
    const Inf *f;
    if (!i) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!ctx_field(ctx, i, &f)) return FALSE;
    const Line *l = f->line(ctx->Section, ctx->Line);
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
        memcpy(buf, out.data(), out.size());
    }
    set_error(0);
    return TRUE;
}
LONG line_count(void *h, const ustr &section)
{
    Inf *head = inf_of(h);
    if (!head) { set_error(ERR_INVALID_HANDLE); return -1; }
    LONG n = -1;
    for (Inf *f = head; f; f = f->next) {
        int s = f->find(section);
        if (s < 0) continue;
        n = (n < 0 ? 0 : n) + (LONG)f->sections[s].lines.size();
    }
    set_error(n < 0 ? E_SECTION_NOT_FOUND : 0);
    return n;
}
WINAPI LONG tt_SetupGetLineCountW(void *h, const WCHAR *section) { if (!section) { set_error(ERR_INVALID_PARAMETER); return -1; } return line_count(h, wz(section)); }
WINAPI LONG tt_SetupGetLineCountA(void *h, const char *section) { if (!section) { set_error(ERR_INVALID_PARAMETER); return -1; } return line_count(h, from_a(section)); }
BOOL line_by_index(void *h, const ustr &section, DWORD index, INFCONTEXT *ctx)
{
    Inf *head = inf_of(h);
    if (!head) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!ctx) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    bool seen = false;
    for (Inf *f = head; f; f = f->next) {
        int s = f->find(section);
        if (s < 0) continue;
        seen = true;
        if (index < f->sections[s].lines.size()) { *ctx = { head, f, (UINT)s, index }; set_error(0); return TRUE; }
        index -= (DWORD)f->sections[s].lines.size();
    }
    (void)seen;
    set_error(E_LINE_NOT_FOUND);   /* a missing section too, as Windows says */
    return FALSE;
}
WINAPI BOOL tt_SetupGetLineByIndexW(void *h, const WCHAR *section, DWORD i, INFCONTEXT *ctx) { if (!section) { set_error(ERR_INVALID_PARAMETER); return FALSE; } return line_by_index(h, wz(section), i, ctx); }
WINAPI BOOL tt_SetupGetLineByIndexA(void *h, const char *section, DWORD i, INFCONTEXT *ctx) { if (!section) { set_error(ERR_INVALID_PARAMETER); return FALSE; } return line_by_index(h, from_a(section), i, ctx); }
BOOL enum_sections(void *h, UINT index, ustr &name)
{
    Inf *head = inf_of(h);
    if (!head) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    for (Inf *f = head; f; f = f->next) {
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
    if (need) *need = (DWORD)n.size() + 1;
    if (buf) { if (size <= n.size()) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; } memcpy(buf, n.c_str(), (n.size() + 1) * 2); }
    else if (!need) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupEnumInfSectionsA(void *h, UINT index, char *buf, DWORD size, DWORD *need)
{
    ustr n;
    if (!enum_sections(h, index, n)) return FALSE;
    std::string a = u16_to_ansi(n);
    if (need) *need = (DWORD)a.size() + 1;
    if (buf) { if (size <= a.size()) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; } memcpy(buf, a.c_str(), a.size() + 1); }
    else if (!need) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    set_error(0);
    return TRUE;
}
BOOL set_dirid(void *h, DWORD id, const ustr *dir)
{
    Inf *f = inf_of(h);
    if (!f) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!id) { f->dirids.clear(); return TRUE; }   /* 0: all user ids go */
    if (id < DIRID_USER) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!dir) f->dirids.erase((int)id);
    else f->dirids[(int)id] = *dir;
    return TRUE;
}
WINAPI BOOL tt_SetupSetDirectoryIdW(void *h, DWORD id, const WCHAR *dir) { ustr d = dir ? wz(dir) : ustr(); return set_dirid(h, id, dir ? &d : nullptr); }
WINAPI BOOL tt_SetupSetDirectoryIdA(void *h, DWORD id, const char *dir) { ustr d = from_a(dir); return set_dirid(h, id, dir ? &d : nullptr); }

/* SP_INF_INFORMATION: InfStyle, InfCount, then per INF a record {DWORD offset of its path, DWORD offset
 * of its [Version] data} followed by the path and the [Version] lines as "key=value" multi-string
 * (Titania's layout; programs only reach it through the SetupQueryInf* functions) */
std::vector<BYTE> inf_information(const Inf *head)
{
    std::vector<const Inf *> list;
    for (const Inf *f = head; f; f = f->next) list.push_back(f);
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
    if (!spec) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    Inf *head = nullptr;
    bool own = false;
    if (search == INFINFO_INF_SPEC_IS_HINF) {
        if (!(head = inf_of((void *)spec))) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    } else if (search >= INFINFO_INF_NAME_IS_ABSOLUTE && search <= INFINFO_INF_PATH_LIST_SEARCH) {
        ustr n = wide ? wz((const WCHAR *)spec) : from_a((const char *)spec);
        void *h = open_inf(n, INF_STYLE_WIN4 | INF_STYLE_OLDNT, nullptr);
        if (h == (void *)-1) return FALSE;
        head = (Inf *)h; own = true;
    } else { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    std::vector<BYTE> d = inf_information(head);
    if (own) tt_SetupCloseInfFile(head);
    if (req) *req = (DWORD)d.size();
    if (!buf) { if (!req) { set_error(ERR_INVALID_PARAMETER); return FALSE; } set_error(0); return TRUE; }
    if (size < d.size()) { set_error(ERR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(buf, d.data(), d.size());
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
    size_t flen = 0;
    if (!file || !tt_safe_wcsnlen(file, 32768, &flen) || flen == 0 || flen >= 32768 || (!buf && size > 0)) {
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
    if (!resolve_driver_store_inf(wz(file), resolved)) { set_error(ERR_FILE_NOT_FOUND); return FALSE; }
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
    size_t flen = 0;
    if (!file || !tt_safe_strnlen(file, 1, 32768, &flen) || flen == 0 || flen >= 32768 || (!buf && size > 0)) {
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
    if (!resolve_driver_store_inf(from_a(file), resolved)) { set_error(ERR_FILE_NOT_FOUND); return FALSE; }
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
    if (!info || index >= info->InfCount) return false;
    const BYTE *b = (const BYTE *)info;
    DWORD po, vo;
    memcpy(&po, b + 8 + index * 8, 4); memcpy(&vo, b + 8 + index * 8 + 4, 4);
    *path = (const char16_t *)(b + po); *ver = (const char16_t *)(b + vo);
    return true;
}
WINAPI BOOL tt_SetupQueryInfFileInformationW(const SP_INF_INFORMATION *info, UINT index, WCHAR *buf, DWORD size, DWORD *req)
{
    const char16_t *p, *v;
    if (!info_rec(info, index, &p, &v)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return out_w(ustr(p), buf, size, req) ? (set_error(0), TRUE) : FALSE;
}
WINAPI BOOL tt_SetupQueryInfFileInformationA(const SP_INF_INFORMATION *info, UINT index, char *buf, DWORD size, DWORD *req)
{
    const char16_t *p, *v;
    if (!info_rec(info, index, &p, &v)) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return out_a(ustr(p), buf, size, req) ? (set_error(0), TRUE) : FALSE;
}
/* key NULL: all of [Version] as a multi-string of keys? Windows returns the keys' "key=value" list */
BOOL query_version(const SP_INF_INFORMATION *info, UINT index, const ustr *key, ustr &out)
{
    const char16_t *p, *v;
    if (!info_rec(info, index, &p, &v)) { set_error(ERR_INVALID_PARAMETER); return false; }
    out.clear();
    for (const char16_t *e = v; *e; e += std::char_traits<char16_t>::length(e) + 1) {
        ustr kv(e);
        size_t eq = kv.find(u'=');
        if (!key) { out += kv.substr(0, eq); out += u'\0'; continue; }
        if (ieq(kv.substr(0, eq), *key)) { out = kv.substr(eq + 1); return true; }
    }
    if (key) { set_error(ERR_INVALID_DATA); return false; }
    return true;
}
WINAPI BOOL tt_SetupQueryInfVersionInformationW(const SP_INF_INFORMATION *info, UINT index, const WCHAR *key, WCHAR *buf, DWORD size, DWORD *req)
{
    ustr k = key ? wz(key) : ustr(), r;
    if (!query_version(info, index, key ? &k : nullptr, r)) return FALSE;
    return out_w(r, buf, size, req) ? (set_error(0), TRUE) : FALSE;
}
WINAPI BOOL tt_SetupQueryInfVersionInformationA(const SP_INF_INFORMATION *info, UINT index, const char *key, char *buf, DWORD size, DWORD *req)
{
    ustr k = from_a(key), r;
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

struct Media { ustr root, desc, tag; bool resolved = false, cabinet = false; };
struct Op { DWORD style = 0; ustr src_path, src_file, dst_path, dst_file; Media *media = nullptr; };
struct Queue {
    uint32_t magic = 0x51465354;   /* "TSFQ" */
    std::vector<Op> copies, deletes, renames;
    std::vector<Media *> media;
    ~Queue() { for (Media *m : media) delete m; }
    Media *get_media(const ustr &root, const ustr &desc, const ustr &tag)
    {
        for (Media *m : media) if (ieq(m->root, root) && ieq(m->desc, desc) && ieq(m->tag, tag)) return m;
        Media *m = new Media{ root, desc, tag };
        media.push_back(m);
        return m;
    }
};
std::mutex queues_lock;
std::set<Queue *> queues;
Queue *queue_of(void *h)
{
    std::lock_guard<std::mutex> l(queues_lock);
    return queues.count((Queue *)h) ? (Queue *)h : nullptr;
}

WINAPI void *tt_SetupOpenFileQueue(void)
{
    Queue *q = new Queue;
    std::lock_guard<std::mutex> l(queues_lock);
    queues.insert(q);
    return q;
}
WINAPI BOOL tt_SetupCloseFileQueue(void *h)
{
    Queue *q;
    {
        std::lock_guard<std::mutex> l(queues_lock);
        if (!queues.erase((Queue *)h)) { set_error(ERR_INVALID_HANDLE); return FALSE; }
        q = (Queue *)h;
    }
    delete q;
    return TRUE;
}
BOOL queue_copy(void *h, const ustr &root, const ustr &path, const ustr &file, const ustr &desc, const ustr &tag,
                const ustr &dst_dir, const ustr &dst_file, DWORD style)
{
    Queue *q = queue_of(h);
    if (!q) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (file.empty()) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    Op op;
    op.style = style;
    op.src_path = path; op.src_file = file;
    op.dst_path = dst_dir; op.dst_file = dst_file.empty() ? file : dst_file;
    op.media = q->get_media(root, desc, tag);
    q->copies.push_back(op);
    return TRUE;
}
WINAPI BOOL tt_SetupQueueCopyW(void *q, const WCHAR *root, const WCHAR *path, const WCHAR *file, const WCHAR *desc, const WCHAR *tag,
                               const WCHAR *dst_dir, const WCHAR *dst_file, DWORD style)
{
    if (!file) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return queue_copy(q, wz(root), wz(path), wz(file), wz(desc), wz(tag), wz(dst_dir), wz(dst_file), style);
}
WINAPI BOOL tt_SetupQueueCopyA(void *q, const char *root, const char *path, const char *file, const char *desc, const char *tag,
                               const char *dst_dir, const char *dst_file, DWORD style)
{
    if (!file) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return queue_copy(q, from_a(root), from_a(path), from_a(file), from_a(desc), from_a(tag), from_a(dst_dir), from_a(dst_file), style);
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
    if (f & COPYFLG_NO_OVERWRITE) style |= SP_COPY_NOOVERWRITE;
    if (f & COPYFLG_NO_VERSION_DIALOG) style |= SP_COPY_FORCE_NEWER;
    if (f & COPYFLG_OVERWRITE_OLDER_ONLY) style |= SP_COPY_NEWER_ONLY;
    if (f & COPYFLG_REPLACEONLY) style |= SP_COPY_REPLACEONLY;
    return style;
}
WINAPI BOOL tt_SetupQueueDefaultCopyW(void *q, void *hinf, const WCHAR *root, const WCHAR *src, const WCHAR *dst, DWORD style)
{
    Inf *h = inf_of(hinf);
    if (!h) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!src) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return queue_inf_copy(q, h, nullptr, wz(root), dest_dir(h, ustr()), dst ? wz(dst) : wz(src), wz(src), style);
}
WINAPI BOOL tt_SetupQueueDefaultCopyA(void *q, void *hinf, const char *root, const char *src, const char *dst, DWORD style)
{
    Inf *h = inf_of(hinf);
    if (!h) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!src) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return queue_inf_copy(q, h, nullptr, from_a(root), dest_dir(h, ustr()), dst ? from_a(dst) : from_a(src), from_a(src), style);
}
BOOL queue_delete(void *h, const ustr &dir, const ustr &file)
{
    Queue *q = queue_of(h);
    if (!q) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    Op op; op.dst_path = dir; op.dst_file = file;
    q->deletes.push_back(op);
    return TRUE;
}
WINAPI BOOL tt_SetupQueueDeleteW(void *q, const WCHAR *p1, const WCHAR *p2) { if (!p1) { set_error(ERR_INVALID_PARAMETER); return FALSE; } return queue_delete(q, wz(p1), wz(p2)); }
WINAPI BOOL tt_SetupQueueDeleteA(void *q, const char *p1, const char *p2) { if (!p1) { set_error(ERR_INVALID_PARAMETER); return FALSE; } return queue_delete(q, from_a(p1), from_a(p2)); }
BOOL queue_rename(void *h, const ustr &sp, const ustr &sf, const ustr &tp, const ustr &tf)
{
    Queue *q = queue_of(h);
    if (!q) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    Op op; op.src_path = sp; op.src_file = sf; op.dst_path = tp.empty() ? sp : tp; op.dst_file = tf;
    q->renames.push_back(op);
    return TRUE;
}
WINAPI BOOL tt_SetupQueueRenameW(void *q, const WCHAR *sp, const WCHAR *sf, const WCHAR *tp, const WCHAR *tf)
{
    if (!sp || !tf) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return queue_rename(q, wz(sp), wz(sf), wz(tp), wz(tf));
}
WINAPI BOOL tt_SetupQueueRenameA(void *q, const char *sp, const char *sf, const char *tp, const char *tf)
{
    if (!sp || !tf) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    return queue_rename(q, from_a(sp), from_a(sf), from_a(tp), from_a(tf));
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
    Inf *h = inf_of(hinf);
    if (!h) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!section) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    Inf *l = hlist ? inf_of(hlist) : nullptr;
    return queue_copy_section(q, wz(root), l ? l : h, h, wz(section), style);
}
WINAPI BOOL tt_SetupQueueCopySectionA(void *q, const char *root, void *hinf, void *hlist, const char *section, DWORD style)
{
    Inf *h = inf_of(hinf);
    if (!h) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!section) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    Inf *l = hlist ? inf_of(hlist) : nullptr;
    return queue_copy_section(q, from_a(root), l ? l : h, h, from_a(section), style);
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
WINAPI BOOL tt_SetupQueueDeleteSectionW(void *q, void *hinf, void *hlist, const WCHAR *s) { Inf *h = inf_of(hinf); if (!h || !s) { set_error(!h ? ERR_INVALID_HANDLE : ERR_INVALID_PARAMETER); return FALSE; } (void)hlist; return queue_delete_section(q, h, wz(s)); }
WINAPI BOOL tt_SetupQueueDeleteSectionA(void *q, void *hinf, void *hlist, const char *s) { Inf *h = inf_of(hinf); if (!h || !s) { set_error(!h ? ERR_INVALID_HANDLE : ERR_INVALID_PARAMETER); return FALSE; } (void)hlist; return queue_delete_section(q, h, from_a(s)); }
WINAPI BOOL tt_SetupQueueRenameSectionW(void *q, void *hinf, void *hlist, const WCHAR *s) { Inf *h = inf_of(hinf); if (!h || !s) { set_error(!h ? ERR_INVALID_HANDLE : ERR_INVALID_PARAMETER); return FALSE; } (void)hlist; return queue_rename_section(q, h, wz(s)); }
WINAPI BOOL tt_SetupQueueRenameSectionA(void *q, void *hinf, void *hlist, const char *s) { Inf *h = inf_of(hinf); if (!h || !s) { set_error(!h ? ERR_INVALID_HANDLE : ERR_INVALID_PARAMETER); return FALSE; } (void)hlist; return queue_rename_section(q, h, from_a(s)); }
WINAPI BOOL tt_SetupGetFileQueueCount(void *h, UINT op, UINT *result)
{
    Queue *q = queue_of(h);
    if (!q) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!result) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    switch (op) {
    case FILEOP_COPY: *result = (UINT)q->copies.size(); return TRUE;
    case FILEOP_RENAME: *result = (UINT)q->renames.size(); return TRUE;
    case FILEOP_DELETE: *result = (UINT)q->deletes.size(); return TRUE;
    }
    set_error(ERR_INVALID_PARAMETER);
    return FALSE;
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
    while (p.size() > 3 && p.back() == u'\\') p.pop_back();
    if (p.size() <= 3 || exists(p)) return true;
    make_dirs(dir_of(p));
    return k32<BOOL (WINAPI *)(const WCHAR *, void *)>("CreateDirectoryW")(wc(p), nullptr) || exists(p);
}
/* Titania safety rule: the file-queue engine (and SetupCopyOEMInf's SP_COPY_DELETESOURCE) writes,
 * renames and deletes only inside the prefix's drive_c, never on Z: (the host's /) or another drive
 * mapped to a host directory. An operation elsewhere fails with ERROR_ACCESS_DENIED, as if a sandbox
 * refused it, and goes to the queue callback's error notification like any failure. An INF or a
 * path bug must not become a host write or delete. The check resolves symbolic links (a link inside
 * drive_c pointing out is outside); a program that swaps directories between the check and the
 * operation is in the prefix's own trust domain. */
bool in_drive_c(const ustr &win)
{
    char *u = tt_win_to_unix(u8(win).c_str());
    if (!u) return false;
    std::string p = u;
    free(u);
    if (p.empty()) return false;
    if (p[0] != '/') {
        char cwd[4096];
        if (!getcwd(cwd, sizeof cwd)) return false;
        p = std::string(cwd) + "/" + p;
    }
    struct stat st;
    bool link = !lstat(p.c_str(), &st) && S_ISLNK(st.st_mode);
    std::string rest;
    char *r;
    while (!(r = realpath(p.c_str(), nullptr))) {
        if (link || (errno != ENOENT && errno != ENOTDIR)) return false;   /* a dangling link: its target is unknown */
        size_t sl = p.find_last_of('/');
        if (sl == std::string::npos || sl == 0) return false;
        std::string comp = p.substr(sl + 1);
        if (comp == "..") return false;
        if (!comp.empty() && comp != ".") rest = "/" + comp + rest;
        p.resize(sl);
    }
    std::string full = std::string(r) + rest;
    free(r);
    char *dc = realpath((std::string(tt_prefix) + "/drive_c").c_str(), nullptr);
    if (!dc) return false;
    size_t l = strlen(dc);
    bool ok = full.size() > l + 1 && !full.compare(0, l, dc) && full[l] == '/';
    free(dc);
    return ok;
}
BOOL guarded_delete(const ustr &win)
{
    if (!in_drive_c(win)) { set_error(ERR_ACCESS_DENIED); return FALSE; }
    return k32<BOOL (WINAPI *)(const WCHAR *)>("DeleteFileW")(wc(win));
}

/* copy with the SP_COPY_* rules; TRUE also when the rules say skip (last error 0) */
BOOL do_copy(const ustr &src, const ustr &dst, DWORD style)
{
    if (!exists(src)) { set_error(ERR_FILE_NOT_FOUND); return FALSE; }
    bool there = exists(dst);
    if (there && (style & (SP_COPY_NOOVERWRITE | SP_COPY_FORCE_NOOVERWRITE))) { set_error(0); return TRUE; }
    if (!there && (style & SP_COPY_REPLACEONLY)) { set_error(0); return TRUE; }
    if (there && (style & (SP_COPY_NEWER_OR_SAME | SP_COPY_NEWER_ONLY | SP_COPY_FORCE_NEWER))) {
        uint64_t vs = file_version(src), vd = file_version(dst);
        if (vd && (vd > vs || ((style & SP_COPY_NEWER_ONLY) && vd == vs))) { set_error(0); return TRUE; }
    }
    BOOL ok = k32<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, BOOL)>("CopyFileW")(wc(src), wc(dst), FALSE);
    if (!ok) return FALSE;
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
bool from_cabinet(const Media *m, const ustr &file, const ustr &dst)
{
    if (m->tag.size() <= 4 || !ieq(m->tag.substr(m->tag.size() - 4), u".cab")) return false;
    ustr cab = join(m->root, m->tag);
    if (!exists(cab)) return false;
    ExtractOne x = { &file, &dst };
    return tt_SetupIterateCabinetW(wc(cab), 0, extract_one_cb, &x) && exists(dst);
}
ustr op_source(const Op &op)
{
    if (!op.src_file.empty() && op.src_file[0] == u'@') return op.src_file;
    return join(join(op.media ? op.media->root : ustr(), op.src_path), op.src_file);
}
ustr op_target(const Op &op) { return join(op.dst_path, op.dst_file); }

BOOL commit(void *h, file_cb cb, void *ctx, HANDLE owner)
{
    Queue *q = queue_of(h);
    if (!q) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!cb) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (q->copies.empty() && q->deletes.empty() && q->renames.empty()) return TRUE;
    if (!cb(ctx, SPFILENOTIFY_STARTQUEUE, (UINT_PTR)owner, 0)) return FALSE;
    BOOL result = FALSE;
    ustr s, t;
    FILEPATHS_W paths;
    auto fill = [&](const ustr &src, const ustr &dst) { s = src; t = dst; paths = { wc(t), src.empty() ? nullptr : wc(s), 0, 0 }; };
    UINT r;
    if (!q->deletes.empty()) {
        if (!cb(ctx, SPFILENOTIFY_STARTSUBQUEUE, FILEOP_DELETE, q->deletes.size())) goto done;
        for (const Op &op : q->deletes) {
            fill(ustr(), op_target(op));
            r = cb(ctx, SPFILENOTIFY_STARTDELETE, (UINT_PTR)&paths, FILEOP_DELETE);
            if (r == FILEOP_ABORT) goto done;
            while (r == FILEOP_DOIT) {
                if (guarded_delete(t)) break;
                paths.Win32Error = last_error();
                r = cb(ctx, SPFILENOTIFY_DELETEERROR, (UINT_PTR)&paths, 0);
                if (r == FILEOP_ABORT) goto done;
            }
            cb(ctx, SPFILENOTIFY_ENDDELETE, (UINT_PTR)&paths, 0);
        }
        cb(ctx, SPFILENOTIFY_ENDSUBQUEUE, FILEOP_DELETE, 0);
    }
    if (!q->renames.empty()) {
        if (!cb(ctx, SPFILENOTIFY_STARTSUBQUEUE, FILEOP_RENAME, q->renames.size())) goto done;
        for (const Op &op : q->renames) {
            fill(join(op.src_path, op.src_file), op_target(op));
            r = cb(ctx, SPFILENOTIFY_STARTRENAME, (UINT_PTR)&paths, FILEOP_RENAME);
            if (r == FILEOP_ABORT) goto done;
            while (r == FILEOP_DOIT) {
                if (!in_drive_c(s) || !in_drive_c(t)) set_error(ERR_ACCESS_DENIED);
                else if (k32<BOOL (WINAPI *)(const WCHAR *, const WCHAR *)>("MoveFileW")(wc(s), wc(t))) break;
                paths.Win32Error = last_error();
                r = cb(ctx, SPFILENOTIFY_RENAMEERROR, (UINT_PTR)&paths, 0);
                if (r == FILEOP_ABORT) goto done;
            }
            cb(ctx, SPFILENOTIFY_ENDRENAME, (UINT_PTR)&paths, 0);
        }
        cb(ctx, SPFILENOTIFY_ENDSUBQUEUE, FILEOP_RENAME, 0);
    }
    if (!q->copies.empty()) {
        if (!cb(ctx, SPFILENOTIFY_STARTSUBQUEUE, FILEOP_COPY, q->copies.size())) goto done;
        for (Op &op : q->copies) {
            /* the first file of a medium: the callback is asked for it (NEEDMEDIA), and may name another root */
            if (!op.media->resolved) {
                ustr root = op.media->root;
                for (;;) {
                    WCHAR newpath[MAX_PATH_] = { 0 };
                    ustr srcp = join(root, op.src_path);
                    SOURCE_MEDIA_W sm = { nullptr, op.media->tag.empty() ? nullptr : wc(op.media->tag), wc(op.media->desc), wc(srcp), wc(op.src_file), op.style & 0xC400 };
                    r = cb(ctx, SPFILENOTIFY_NEEDMEDIA, (UINT_PTR)&sm, (UINT_PTR)newpath);
                    if (r == FILEOP_ABORT) goto done;
                    if (r == FILEOP_SKIP) break;
                    if (r == FILEOP_NEWPATH) { root = wz(newpath); op.media->root = root; }
                    break;
                }
                if (r == FILEOP_SKIP) continue;
                op.media->resolved = true;
            }
            fill(op_source(op), op_target(op));
            r = cb(ctx, SPFILENOTIFY_STARTCOPY, (UINT_PTR)&paths, FILEOP_COPY);
            if (r == FILEOP_ABORT) goto done;
            if (r == FILEOP_SKIP) continue;
            while (r == FILEOP_DOIT || r == FILEOP_NEWPATH) {
                DWORD e;
                if (!in_drive_c(t)) e = ERR_ACCESS_DENIED;
                else {
                    make_dirs(op.dst_path);
                    if (do_copy(s, t, op.style)) break;
                    e = last_error();
                }
                if ((e == ERR_FILE_NOT_FOUND || e == ERR_PATH_NOT_FOUND) && from_cabinet(op.media, op.src_file, t)) { op.media->cabinet = true; break; }
                paths.Win32Error = e;
                WCHAR newpath[MAX_PATH_] = { 0 };
                r = cb(ctx, SPFILENOTIFY_COPYERROR, (UINT_PTR)&paths, (UINT_PTR)newpath);
                if (r == FILEOP_ABORT) goto done;
                if (r == FILEOP_NEWPATH) { op.media->root = wz(newpath); fill(op_source(op), op_target(op)); }
            }
            cb(ctx, SPFILENOTIFY_ENDCOPY, (UINT_PTR)&paths, 0);
        }
        cb(ctx, SPFILENOTIFY_ENDSUBQUEUE, FILEOP_COPY, 0);
    }
    result = TRUE;
done:
    {
        DWORD e = result ? 0 : last_error();
        cb(ctx, SPFILENOTIFY_ENDQUEUE, (UINT_PTR)result, 0);
        if (!result) set_error(e ? e : ERR_CANCELLED);
    }
    return result;
}

/* W notifications to an A callback */
struct WtoA { file_cb cb; void *ctx; };
WINAPI UINT wtoa_cb(void *arg, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    WtoA *w = (WtoA *)arg;
    switch (n) {
    case SPFILENOTIFY_STARTDELETE: case SPFILENOTIFY_ENDDELETE: case SPFILENOTIFY_DELETEERROR:
    case SPFILENOTIFY_STARTRENAME: case SPFILENOTIFY_ENDRENAME: case SPFILENOTIFY_RENAMEERROR:
    case SPFILENOTIFY_STARTCOPY: case SPFILENOTIFY_ENDCOPY: case SPFILENOTIFY_COPYERROR: case SPFILENOTIFY_FILEEXTRACTED: {
        const FILEPATHS_W *pw = (const FILEPATHS_W *)p1;
        std::string s = pw->Source ? u16_to_ansi(wz(pw->Source)) : "", t = pw->Target ? u16_to_ansi(wz(pw->Target)) : "";
        FILEPATHS_A pa = { pw->Target ? t.c_str() : nullptr, pw->Source ? s.c_str() : nullptr, pw->Win32Error, pw->Flags };
        char np[MAX_PATH_] = "";
        UINT r = w->cb(w->ctx, n, (UINT_PTR)&pa, n == SPFILENOTIFY_COPYERROR ? (UINT_PTR)np : p2);
        if (n == SPFILENOTIFY_COPYERROR && p2) { ustr x = from_a(np); if (x.size() < MAX_PATH_) memcpy((WCHAR *)p2, x.c_str(), (x.size() + 1) * 2); }
        return r;
    }
    case SPFILENOTIFY_NEEDMEDIA: {
        const SOURCE_MEDIA_W *mw = (const SOURCE_MEDIA_W *)p1;
        std::string t = mw->Tagfile ? u16_to_ansi(wz(mw->Tagfile)) : "", d = u16_to_ansi(wz(mw->Description)), sp = u16_to_ansi(wz(mw->SourcePath)),
                    sf = u16_to_ansi(wz(mw->SourceFile));
        SOURCE_MEDIA_A ma = { nullptr, mw->Tagfile ? t.c_str() : nullptr, d.c_str(), sp.c_str(), sf.c_str(), mw->Flags };
        char np[MAX_PATH_] = "";
        UINT r = w->cb(w->ctx, n, (UINT_PTR)&ma, (UINT_PTR)np);
        if (p2) { ustr x = from_a(np); if (x.size() < MAX_PATH_) memcpy((WCHAR *)p2, x.c_str(), (x.size() + 1) * 2); }
        return r;
    }
    case SPFILENOTIFY_CABINETINFO: case SPFILENOTIFY_NEEDNEWCABINET: {
        const CABINET_INFO_W *cw = (const CABINET_INFO_W *)p1;
        std::string a = u16_to_ansi(wz(cw->CabinetPath)), b = u16_to_ansi(wz(cw->CabinetFile)), c = u16_to_ansi(wz(cw->DiskName));
        CABINET_INFO_A ca = { a.c_str(), b.c_str(), c.c_str(), cw->SetId, cw->CabinetNumber };
        char np[MAX_PATH_] = "";
        UINT r = w->cb(w->ctx, n, (UINT_PTR)&ca, n == SPFILENOTIFY_NEEDNEWCABINET ? (UINT_PTR)np : p2);
        if (n == SPFILENOTIFY_NEEDNEWCABINET && p2) { ustr x = from_a(np); if (x.size() < MAX_PATH_) memcpy((WCHAR *)p2, x.c_str(), (x.size() + 1) * 2); }
        return r;
    }
    case SPFILENOTIFY_FILEINCABINET: {
        FILE_IN_CABINET_INFO_W *fw = (FILE_IN_CABINET_INFO_W *)p1;
        std::string nm = u16_to_ansi(wz(fw->NameInCabinet)), cab = p2 ? u16_to_ansi(wz((const WCHAR *)p2)) : "";
        FILE_IN_CABINET_INFO_A fa = {};
        fa.NameInCabinet = nm.c_str(); fa.FileSize = fw->FileSize; fa.Win32Error = fw->Win32Error;
        fa.DosDate = fw->DosDate; fa.DosTime = fw->DosTime; fa.DosAttribs = fw->DosAttribs;
        UINT r = w->cb(w->ctx, n, (UINT_PTR)&fa, p2 ? (UINT_PTR)cab.c_str() : 0);
        fw->Win32Error = fa.Win32Error;
        fa.FullTargetName[MAX_PATH_ - 1] = 0;
        ustr x = from_a(fa.FullTargetName);
        if (x.size() < MAX_PATH_) memcpy(fw->FullTargetName, x.c_str(), (x.size() + 1) * 2);
        return r;
    }
    case SPFILENOTIFY_STARTREGISTRATION: case SPFILENOTIFY_ENDREGISTRATION: {
        const SP_REGISTER_CONTROL_STATUSW *sw = (const SP_REGISTER_CONTROL_STATUSW *)p1;
        std::string f = u16_to_ansi(wz(sw->FileName));
        SP_REGISTER_CONTROL_STATUSA sa = { sizeof sa, f.c_str(), sw->Win32Error, sw->FailureCode };
        return w->cb(w->ctx, n, (UINT_PTR)&sa, p2);
    }
    }
    return w->cb(w->ctx, n, p1, p2);
}
WINAPI BOOL tt_SetupCommitFileQueueW(HANDLE owner, void *q, file_cb cb, void *ctx) { return commit(q, cb, ctx, owner); }
WINAPI BOOL tt_SetupCommitFileQueueA(HANDLE owner, void *q, file_cb cb, void *ctx)
{
    if (!cb) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    WtoA w = { cb, ctx };
    return commit(q, wtoa_cb, &w, owner);
}

/* the default callback: do everything, take the media where the queue says it is; errors end the
 * queue (no dialog: Titania's installs run unattended) */
struct DefCtx { uint32_t magic; HANDLE owner, progress; UINT msg; };
WINAPI void *tt_SetupInitDefaultQueueCallbackEx(HANDLE owner, HANDLE progress, UINT msg, DWORD, void *)
{
    DefCtx *c = new DefCtx{ 0x43515053, owner, progress, msg };
    return c;
}
WINAPI void *tt_SetupInitDefaultQueueCallback(HANDLE owner) { return tt_SetupInitDefaultQueueCallbackEx(owner, nullptr, 0, 0, nullptr); }
WINAPI void tt_SetupTermDefaultQueueCallback(void *ctx) { if (ctx && ((DefCtx *)ctx)->magic == 0x43515053) { tt::kill_magic(((DefCtx *)ctx)->magic); delete (DefCtx *)ctx; } }
UINT default_cb(UINT n, UINT_PTR p1, UINT_PTR p2, bool wide)
{
    switch (n) {
    case SPFILENOTIFY_STARTQUEUE: case SPFILENOTIFY_STARTSUBQUEUE: return TRUE;
    case SPFILENOTIFY_ENDQUEUE: case SPFILENOTIFY_ENDSUBQUEUE: case SPFILENOTIFY_ENDDELETE: case SPFILENOTIFY_ENDRENAME:
    case SPFILENOTIFY_ENDCOPY: return 0;
    case SPFILENOTIFY_STARTDELETE: case SPFILENOTIFY_STARTRENAME: case SPFILENOTIFY_STARTCOPY: return FILEOP_DOIT;
    case SPFILENOTIFY_DELETEERROR: {   /* a file that is not there is no error */
        UINT e = wide ? ((FILEPATHS_W *)p1)->Win32Error : ((FILEPATHS_A *)p1)->Win32Error;
        return e == ERR_FILE_NOT_FOUND || e == ERR_PATH_NOT_FOUND ? FILEOP_SKIP : FILEOP_ABORT;
    }
    case SPFILENOTIFY_RENAMEERROR: case SPFILENOTIFY_COPYERROR: {
        UINT e = wide ? ((FILEPATHS_W *)p1)->Win32Error : ((FILEPATHS_A *)p1)->Win32Error;
        tt_log("setupapi: %s failed (error %u): %s\n", n == SPFILENOTIFY_COPYERROR ? "copy" : "rename", e,
               wide ? (((FILEPATHS_W *)p1)->Source ? tt::U8(((FILEPATHS_W *)p1)->Source).c_str() : "") : (((FILEPATHS_A *)p1)->Source ? ((FILEPATHS_A *)p1)->Source : ""));
        set_error(e);
        return FILEOP_ABORT;
    }
    case SPFILENOTIFY_NEEDMEDIA:
        if (wide) { const SOURCE_MEDIA_W *m = (const SOURCE_MEDIA_W *)p1; ustr s = wz(m->SourcePath); if (s.size() < MAX_PATH_) memcpy((WCHAR *)p2, s.c_str(), (s.size() + 1) * 2); }
        else { const SOURCE_MEDIA_A *m = (const SOURCE_MEDIA_A *)p1; if (strlen(m->SourcePath) < MAX_PATH_) strcpy((char *)p2, m->SourcePath); }
        return FILEOP_DOIT;
    case SPFILENOTIFY_STARTREGISTRATION: case SPFILENOTIFY_ENDREGISTRATION: return FILEOP_DOIT;
    }
    return 0;
}
WINAPI UINT tt_SetupDefaultQueueCallbackW(void *, UINT n, UINT_PTR p1, UINT_PTR p2) { return default_cb(n, p1, p2, true); }
WINAPI UINT tt_SetupDefaultQueueCallbackA(void *, UINT n, UINT_PTR p1, UINT_PTR p2) { return default_cb(n, p1, p2, false); }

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
    Inf *h = inf_of(hinf);
    if (!h || !queue_of(q)) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!section) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    Inf *l = hlayout ? inf_of(hlayout) : nullptr;
    return install_files(h, l, q, wz(section), wz(root), flags);
}
WINAPI BOOL tt_SetupInstallFilesFromInfSectionA(void *hinf, void *hlayout, void *q, const char *section, const char *root, UINT flags)
{
    Inf *h = inf_of(hinf);
    if (!h || !queue_of(q)) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if (!section) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    Inf *l = hlayout ? inf_of(hlayout) : nullptr;
    return install_files(h, l, q, from_a(section), from_a(root), flags);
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
/* one AddReg/DelReg line: root, subkey, value name, flags, data */
BOOL reg_line(INFCONTEXT *c, HKEY def_root, bool del)
{
    typedef LONG (WINAPI *create_t)(HKEY, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY *, DWORD *);
    typedef LONG (WINAPI *open_t)(HKEY, const WCHAR *, DWORD, DWORD, HKEY *);
    typedef LONG (WINAPI *setv_t)(HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *qv_t)(HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *delv_t)(HKEY, const WCHAR *);
    typedef LONG (WINAPI *deltree_t)(HKEY, const WCHAR *);
    typedef LONG (WINAPI *close_t)(HKEY);
    WCHAR b[MAX_STRING_LEN + 1];
    if (!tt_SetupGetStringFieldW(c, 1, b, MAX_STRING_LEN, nullptr)) return TRUE;
    HKEY root = root_key(wz(b), def_root);
    if (!root) return TRUE;   /* an unknown root: the line is ignored */
    ustr sub, value;
    bool have_value = false;
    if (tt_SetupGetStringFieldW(c, 2, b, MAX_STRING_LEN, nullptr)) sub = wz(b);
    if (tt_SetupGetStringFieldW(c, 3, b, MAX_STRING_LEN, nullptr)) { value = wz(b); have_value = true; }
    INT flags = 0;
    if (!tt_SetupGetIntField(c, 4, &flags)) flags = 0;
    const DWORD KEY_ALL = 0xF003F;
    if (del) {
        /* no subkey: the key would be the root itself (HKCU, HKLM, or the caller's HKR key). Windows'
         * setupapi deletes the opened key (NtDeleteKey), which fails on a predefined root; Titania
         * deletes no key at all here, so one malformed line ("HKCU", "HKLM,,") cannot empty a hive.
         * A value named on such a line is deleted from the root, as on Windows. */
        if (sub.empty() && (!have_value || value.empty() || (flags & FLG_DELREG_KEYONLY_COMMON))) return TRUE;
        if (!have_value || (flags & FLG_DELREG_KEYONLY_COMMON)) { adv<deltree_t>("RegDeleteTreeW")(root, wc(sub)); adv<delv_t>("RegDeleteKeyW")(root, wc(sub)); return TRUE; }
        HKEY k;
        if (adv<open_t>("RegOpenKeyExW")(root, wc(sub), 0, KEY_ALL, &k)) return TRUE;
        adv<delv_t>("RegDeleteValueW")(k, wc(value));
        adv<close_t>("RegCloseKey")(k);
        return TRUE;
    }
    HKEY k;
    if (flags & (FLG_ADDREG_OVERWRITEONLY | FLG_ADDREG_DELVAL)) {
        if (adv<open_t>("RegOpenKeyExW")(root, wc(sub), 0, KEY_ALL, &k)) return TRUE;
    } else if (adv<create_t>("RegCreateKeyExW")(root, wc(sub), 0, nullptr, 0, KEY_ALL, nullptr, &k, nullptr)) return TRUE;
    BOOL ok = TRUE;
    const WCHAR *vn = have_value ? wc(value) : nullptr;
    if (flags & FLG_ADDREG_DELVAL) adv<delv_t>("RegDeleteValueW")(k, vn);
    else if (!(flags & FLG_ADDREG_KEYONLY) && (have_value || tt_SetupGetFieldCount(c) >= 5)) {
        DWORD ty, sz = 0;
        bool present = !adv<qv_t>("RegQueryValueExW")(k, vn, nullptr, &ty, nullptr, &sz);
        if ((flags & FLG_ADDREG_NOCLOBBER) && present) goto out;
        if ((flags & FLG_ADDREG_OVERWRITEONLY) && !present) goto out;
        INT tf = flags & FLG_ADDREG_TYPE_MASK;
        if (tf == FLG_ADDREG_TYPE_DWORD) {
            INT v = 0;
            tt_SetupGetIntField(c, 5, &v);
            DWORD d = (DWORD)v;
            adv<setv_t>("RegSetValueExW")(k, vn, 0, 4, (const BYTE *)&d, 4);
        } else if (tf == FLG_ADDREG_TYPE_MULTI_SZ) {
            DWORD need = 0;
            if (!tt_SetupGetMultiSzFieldW(c, 5, nullptr, 0, &need)) need = 0;
            std::vector<WCHAR> m(need ? need : 2, 0);
            if (need) tt_SetupGetMultiSzFieldW(c, 5, m.data(), need, nullptr);
            if (flags & FLG_ADDREG_APPEND) {   /* strings not yet in the value are added */
                std::vector<WCHAR> cur(sz / 2 + 2, 0);
                DWORD csz = (DWORD)cur.size() * 2;
                if (present && ty == 7 && !adv<qv_t>("RegQueryValueExW")(k, vn, nullptr, nullptr, (BYTE *)cur.data(), &csz)) {
                    ustr all;
                    std::vector<ustr> have;
                    for (const WCHAR *p = cur.data(); *p; p += tt_wcslen(p) + 1) { have.push_back(wz(p)); all += wz(p); all += u'\0'; }
                    for (const WCHAR *p = m.data(); *p; p += tt_wcslen(p) + 1) {
                        bool dup = false;
                        for (const ustr &x : have) dup |= ieq(x, wz(p));
                        if (!dup) { all += wz(p); all += u'\0'; }
                    }
                    all += u'\0';
                    adv<setv_t>("RegSetValueExW")(k, vn, 0, 7, (const BYTE *)all.data(), (DWORD)all.size() * 2);
                    goto out;
                }
            }
            adv<setv_t>("RegSetValueExW")(k, vn, 0, 7, (const BYTE *)m.data(), (DWORD)m.size() * 2);
        } else if (!(tf & FLG_ADDREG_BINVALUETYPE)) {   /* strings: SZ, EXPAND_SZ */
            ustr s;
            if (tt_SetupGetStringFieldW(c, 5, b, MAX_STRING_LEN, nullptr)) s = wz(b);
            DWORD t = tf == FLG_ADDREG_TYPE_EXPAND_SZ ? 2 : 1;
            if (tf == FLG_ADDREG_TYPE_NONE) t = 0;
            adv<setv_t>("RegSetValueExW")(k, vn, 0, t, (const BYTE *)s.c_str(), (DWORD)(s.size() + 1) * 2);
        } else {   /* binary data, with the type in the high word */
            DWORD need = 0;
            tt_SetupGetBinaryField(c, 5, nullptr, 0, &need);
            std::vector<BYTE> d(need);
            if (need && !tt_SetupGetBinaryField(c, 5, d.data(), need, nullptr)) { ok = TRUE; goto out; }
            DWORD t = tf == FLG_ADDREG_BINVALUETYPE ? 3 : (DWORD)tf >> 16;
            adv<setv_t>("RegSetValueExW")(k, vn, 0, t, d.data(), need);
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
    INFCONTEXT c;
    if (!find_first(h, section, nullptr, &c)) return TRUE;
    typedef HANDLE (WINAPI *ll_t)(const WCHAR *, HANDLE, DWORD);
    typedef void *(WINAPI *gpa_t)(HANDLE, const char *);
    typedef BOOL (WINAPI *fl_t)(HANDLE);
    do {
        INT id = 0, flags = 0;
        WCHAR b[MAX_PATH_];
        ustr dir, sub, file, args;
        if (!tt_SetupGetIntField(&c, 1, &id) || !dirid_path(h, id, dir)) continue;
        if (tt_SetupGetStringFieldW(&c, 2, b, MAX_PATH_, nullptr)) sub = wz(b);
        if (!tt_SetupGetStringFieldW(&c, 3, b, MAX_PATH_, nullptr)) continue;
        file = join(join(dir, sub), wz(b));
        tt_SetupGetIntField(&c, 4, &flags);
        if (tt_SetupGetStringFieldW(&c, 6, b, MAX_PATH_, nullptr)) args = wz(b);
        SP_REGISTER_CONTROL_STATUSW st = { sizeof st, wc(file), 0, 0 };
        if (cb && cb(ctx, SPFILENOTIFY_STARTREGISTRATION, (UINT_PTR)&st, unreg) == FILEOP_SKIP) continue;
        HANDLE m = k32<ll_t>("LoadLibraryExW")(wc(file), nullptr, 0x8 /* LOAD_WITH_ALTERED_SEARCH_PATH */);
        if (!m) { st.Win32Error = last_error(); st.FailureCode = 1 /* SPREG_LOADLIBRARY */; }
        else {
            if (flags & 1) {
                typedef LONG (WINAPI *reg_t)(void);
                reg_t fn = (reg_t)k32<gpa_t>("GetProcAddress")(m, unreg ? "DllUnregisterServer" : "DllRegisterServer");
                if (!fn) { st.FailureCode = 2 /* SPREG_GETPROCADDR */; st.Win32Error = last_error(); }
                else if (LONG hr = fn()) { st.FailureCode = 3 /* SPREG_REGSVR */; st.Win32Error = (DWORD)hr; }
            }
            if ((flags & 2) && !st.FailureCode) {
                typedef LONG (WINAPI *inst_t)(BOOL, const WCHAR *);
                inst_t fn = (inst_t)k32<gpa_t>("GetProcAddress")(m, "DllInstall");
                if (!fn) { st.FailureCode = 2; st.Win32Error = last_error(); }
                else if (LONG hr = fn(!unreg, wc(args))) { st.FailureCode = 4 /* SPREG_DLLINSTALL */; st.Win32Error = (DWORD)hr; }
            }
            k32<fl_t>("FreeLibrary")(m);
        }
        if (st.FailureCode) tt_log("setupapi: %sregistering %s failed (code %u, error 0x%x)\n", unreg ? "un" : "", u8(file).c_str(), st.FailureCode, st.Win32Error);
        if (cb && cb(ctx, SPFILENOTIFY_ENDREGISTRATION, (UINT_PTR)&st, unreg) == FILEOP_ABORT) { set_error(ERR_CANCELLED); return FALSE; }
    } while (tt_SetupFindNextLine(&c, &c));
    return TRUE;
}
BOOL install_section(HANDLE owner, void *hinf, const ustr &section, UINT flags, HKEY key_root, const ustr &src_root, UINT copy_flags,
                     file_cb cb, void *ctx)
{
    Inf *h = inf_of(hinf);
    if (!h) { set_error(ERR_INVALID_HANDLE); return FALSE; }
    if ((flags & SPINST_FILES) && !cb) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (h->find(section) < 0) {
        bool found = false;
        for (Inf *f = h->next; f && !found; f = f->next) found = f->find(section) >= 0;
        if (!found) { set_error(E_SECTION_NOT_FOUND); return FALSE; }
    }
    if (flags & SPINST_FILES) {
        void *q = tt_SetupOpenFileQueue();
        BOOL ok = install_files(h, nullptr, q, section, src_root, copy_flags) && commit(q, cb, ctx, owner);
        DWORD e = last_error();
        tt_SetupCloseFileQueue(q);
        if (!ok) { set_error(e); return FALSE; }
    }
    if (flags & SPINST_REGISTRY) {
        if (!each_value(h, section, u"DelReg", [&](const ustr &v) { return registry_section(h, v, key_root, true); })) return FALSE;
        if (!each_value(h, section, u"AddReg", [&](const ustr &v) { return registry_section(h, v, key_root, false); })) return FALSE;
    }
    file_cb rcb = (flags & SPINST_REGISTERCALLBACKAWARE) ? cb : nullptr;
    if (flags & SPINST_UNREGSVR)
        if (!each_value(h, section, u"UnregisterDlls", [&](const ustr &v) { return register_section(h, v, true, rcb, ctx); })) return FALSE;
    if (flags & SPINST_REGSVR)
        if (!each_value(h, section, u"RegisterDlls", [&](const ustr &v) { return register_section(h, v, false, rcb, ctx); })) return FALSE;
    if (flags & (SPINST_INIFILES | SPINST_INI2REG | SPINST_LOGCONFIG | SPINST_BITREG | SPINST_PROFILEITEMS | SPINST_COPYINF)) {
        static const char16_t *const keys[] = { u"UpdateInis", u"UpdateIniFields", u"Ini2Reg", u"LogConf", u"BitReg", u"ProfileItems", u"CopyINF" };
        for (const char16_t *k : keys) {
            INFCONTEXT c; ustr key = k;
            if (find_first(h, section, &key, &c)) TT_FIXME("setupapi: %s directives are not carried out\n", u8(key).c_str());
        }
    }
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupInstallFromInfSectionW(HANDLE owner, void *hinf, const WCHAR *section, UINT flags, HKEY key_root, const WCHAR *src_root,
                                           UINT copy_flags, file_cb cb, void *ctx, HANDLE devinfo, void *devinfo_data)
{
    if (!section) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    (void)devinfo; (void)devinfo_data;
    return install_section(owner, hinf, wz(section), flags, key_root, wz(src_root), copy_flags, cb, ctx);
}
WINAPI BOOL tt_SetupInstallFromInfSectionA(HANDLE owner, void *hinf, const char *section, UINT flags, HKEY key_root, const char *src_root,
                                           UINT copy_flags, file_cb cb, void *ctx, HANDLE devinfo, void *devinfo_data)
{
    if (!section) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    (void)devinfo; (void)devinfo_data;
    if (!cb) return install_section(owner, hinf, from_a(section), flags, key_root, from_a(src_root), copy_flags, nullptr, ctx);
    WtoA w = { cb, ctx };
    return install_section(owner, hinf, from_a(section), flags, key_root, from_a(src_root), copy_flags, wtoa_cb, &w);
}

/* ------------------------------------------------------------------ cabinets */

/* Windows' order of checks: the file (missing: ERROR_FILE_NOT_FOUND, "" ERROR_NOT_ENOUGH_MEMORY, not a
 * cabinet: ERROR_INVALID_DATA) before the callback */
BOOL iterate_cabinet(const ustr &cabw, file_cb cb, void *ctx)
{
    if (cabw.empty()) { set_error(ERR_NOT_ENOUGH_MEMORY); return FALSE; }
    char *u = tt_win_to_unix(u8(cabw).c_str());
    int fd = u ? open(u, O_RDONLY | O_CLOEXEC) : -1;
    free(u);
    if (fd < 0) { set_error(ERR_FILE_NOT_FOUND); return FALSE; }
    tt_cab cab;
    tt_cab_from_fd(cab, fd);
    if (!cab.open()) { close(fd); set_error(ERR_INVALID_DATA); return FALSE; }
    if (!cb) { close(fd); set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr full = full_path(cabw), dir = dir_of(full), name = base_of(full);
    CABINET_INFO_W ci = { wc(dir), wc(name), W(u""), cab.set_id, cab.index };
    cb(ctx, SPFILENOTIFY_CABINETINFO, (UINT_PTR)&ci, 0);
    typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *wf_t)(HANDLE, const void *, DWORD, DWORD *, void *);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    typedef BOOL (WINAPI *dd_t)(WORD, WORD, uint64_t *);
    typedef BOOL (WINAPI *lf_t)(const uint64_t *, uint64_t *);
    typedef BOOL (WINAPI *sft_t)(HANDLE, const uint64_t *, const uint64_t *, const uint64_t *);
    typedef BOOL (WINAPI *sfa_t)(const WCHAR *, DWORD);
    bool aborted = false;
    DWORD abort_err = 0;
    size_t cur = (size_t)-1;
    HANDLE out = (HANDLE)-1;
    ustr target;
    bool write_err = false;
    std::vector<bool> asked(cab.files.size());
    auto finish = [&](size_t idx) -> bool {
        const tt_cab_file &f = cab.files[idx];
        if (out == (HANDLE)-1) return true;
        uint64_t ft = 0, lt = 0;
        if (k32<dd_t>("DosDateTimeToFileTime")(f.date, f.time, &lt) && k32<lf_t>("LocalFileTimeToFileTime")(&lt, &ft))
            k32<sft_t>("SetFileTime")(out, nullptr, nullptr, &ft);
        k32<ch_t>("CloseHandle")(out);
        out = (HANDLE)-1;
        k32<sfa_t>("SetFileAttributesW")(wc(target), f.attribs & 0x27 ? f.attribs & 0x27 : 0x80);
        FILEPATHS_W fp = { wc(target), wc(full), write_err ? (UINT)ERR_FILE_CORRUPT : 0u, 0 };
        UINT r = cb(ctx, SPFILENOTIFY_FILEEXTRACTED, (UINT_PTR)&fp, 0);
        if (r) { aborted = true; abort_err = r; return false; }
        return true;
    };
    auto start = [&](size_t idx) -> bool {
        const tt_cab_file &f = cab.files[idx];
        asked[idx] = true;
        ustr nm = msi::u16(f.name.c_str());
        for (char16_t &c : nm) if (c == u'/') c = u'\\';
        FILE_IN_CABINET_INFO_W fi = {};
        fi.NameInCabinet = wc(nm); fi.FileSize = f.size; fi.DosDate = f.date; fi.DosTime = f.time; fi.DosAttribs = f.attribs;
        UINT r = cb(ctx, SPFILENOTIFY_FILEINCABINET, (UINT_PTR)&fi, (UINT_PTR)wc(full));
        if (r == FILEOP_ABORT) { aborted = true; abort_err = fi.Win32Error ? fi.Win32Error : last_error(); return false; }
        if (r != FILEOP_DOIT) return true;
        fi.FullTargetName[MAX_PATH_ - 1] = 0;
        target = wz(fi.FullTargetName);
        write_err = false;
        out = k32<cf_t>("CreateFileW")(wc(target), 0x40000000 /* GENERIC_WRITE */, 0, nullptr, 2 /* CREATE_ALWAYS */, 0x80, nullptr);
        if (out == (HANDLE)-1) {
            FILEPATHS_W fp = { wc(target), wc(full), last_error(), 0 };
            UINT e = cb(ctx, SPFILENOTIFY_FILEEXTRACTED, (UINT_PTR)&fp, 0);
            if (e) { aborted = true; abort_err = e; return false; }
        }
        return true;
    };
    auto put = [&](const uint8_t *data, size_t n) {
        DWORD w = 0;
        if (out != (HANDLE)-1 && n && (!k32<wf_t>("WriteFile")(out, data, (DWORD)n, &w, nullptr) || w != n)) write_err = true;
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
    struct Pending { size_t idx; std::vector<uint8_t> data; bool last = false, reread = false; };
    std::vector<Pending> pending;
    size_t pending_bytes = 0;
    std::vector<bool> delivered(cab.files.size());   /* written from a second pass: later parts are ignored */
    /* finish cur, then start the waiting members in order (those already complete are finished too) */
    auto drain = [&]() -> bool {
        while (cur == (size_t)-1 && !pending.empty()) {
            Pending pd = std::move(pending.front());
            pending.erase(pending.begin());
            pending_bytes -= pd.data.size();
            cur = pd.idx;
            if (!start(cur)) return false;
            if (pd.reread) {
                /* only when the callback wants it: this member alone, decompressed again */
                if (out != (HANDLE)-1) {
                    std::vector<bool> want(cab.files.size());
                    want[cur] = true;
                    bool got_last = false;
                    if (!cab.extract([&](size_t i, const uint8_t *d, size_t n, bool last) {
                            if (i == cur) { put(d, n); got_last |= last; }
                            return true;
                        }, want) || !got_last) return false;
                }
                delivered[cur] = !pd.last;
                size_t i = cur;
                cur = (size_t)-1;
                if (!finish(i)) return false;
                continue;
            }
            put(pd.data.data(), pd.data.size());
            if (pd.last) { size_t i = cur; cur = (size_t)-1; if (!finish(i)) return false; }
        }
        return true;
    };
    bool ok = cab.extract([&](size_t idx, const uint8_t *data, size_t n, bool last) {
        if (delivered[idx]) return true;
        if (cur == (size_t)-1 && pending.empty()) { cur = idx; if (!start(idx)) return false; }
        if (idx != cur) {
            Pending *pd = nullptr;
            for (auto &x : pending) if (x.idx == idx) pd = &x;
            if (!pd) { pending.push_back(Pending{ idx, {}, false, false }); pd = &pending.back(); }
            if (n && !pd->reread) {
                if (n > PENDING_MAX - pending_bytes) {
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
    if (out != (HANDLE)-1) k32<ch_t>("CloseHandle")(out);
    close(fd);
    if (aborted) { set_error(abort_err ? abort_err : ERR_CANCELLED); return FALSE; }
    if (!ok) { set_error(ERR_INVALID_DATA); return FALSE; }
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupIterateCabinetW(const WCHAR *cab, DWORD reserved, file_cb cb, void *ctx)
{
    if (!cab) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    (void)reserved;
    return iterate_cabinet(wz(cab), cb, ctx);
}
WINAPI BOOL tt_SetupIterateCabinetA(const char *cab, DWORD reserved, file_cb cb, void *ctx)
{
    if (!cab) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    (void)reserved;
    WtoA w = { cb, ctx };
    return iterate_cabinet(from_a(cab), cb ? wtoa_cb : nullptr, &w);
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
            if (k32<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *)>("ReadFile")(h, b, 8, &n, nullptr) && n == 8) {
                static const BYTE lz[8] = { 'S', 'Z', 'D', 'D', 0x88, 0xF0, 0x27, 0x33 };
                if (!memcmp(b, lz, 8)) t = 1;
                else if (!memcmp(b, "KWAJ", 4) || !memcmp(b, "MSCF", 4)) t = 2;
            }
            k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(h);
        }
    }
    switch (t) {
    case 0:
        return k32<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, BOOL)>("CopyFileW")(wc(src), wc(dst), FALSE) ? 0 : last_error();
    case 1: {
        struct { BYTE b[136]; } so = {}, dof = {};
        typedef int (WINAPI *of_t)(const WCHAR *, void *, WORD);
        int in = k32<of_t>("LZOpenFileW")(wc(src), &so, 0 /* OF_READ */);
        if (in < 0) return ERR_FILE_NOT_FOUND;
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
    if (!src || !dst) return ERR_INVALID_PARAMETER;
    return decompress_or_copy(wz(src), wz(dst), type);
}
WINAPI DWORD tt_SetupDecompressOrCopyFileA(const char *src, const char *dst, UINT *type)
{
    if (!src || !dst) return ERR_INVALID_PARAMETER;
    return decompress_or_copy(from_a(src), from_a(dst), type);
}

/* ------------------------------------------------------------------ SetupCopyOEMInf */

/* %windir%\inf\oem<n>.inf: an identical file already there is reused, else the first free number;
 * the catalog the INF names goes to catroot under the same name */
BOOL copy_oem_inf(const ustr &src_in, DWORD media_type, DWORD style, ustr &dest)
{
    if (media_type > SPOST_URL) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr src = full_path(src_in);
    std::string data, other;
    DWORD err = 0;
    if (!read_file(src, data, err)) { set_error(err); return FALSE; }
    ustr infdir = windows_dir() + u"\\inf";
    make_dirs(infdir);
    /* the same file in the inf directory under its own name or as an oem file: that one */
    if (ieq(dir_of(src), infdir)) { dest = src; set_error(0); return TRUE; }
    int free_n = -1;
    for (int n = 0; n < 10000; n++) {
        ustr cand = infdir + u"\\oem" + msi::itos(n) + u".inf";
        if (!exists(cand)) { if (free_n < 0) free_n = n; if (n > free_n + 32) break; continue; }
        if (read_file(cand, other, err) && other == data) {
            dest = cand;
            if (style & SP_COPY_NOOVERWRITE) { set_error(ERR_FILE_EXISTS); return FALSE; }
            set_error(0);
            return TRUE;
        }
    }
    if (style & SP_COPY_REPLACEONLY) { set_error(ERR_FILE_NOT_FOUND); return FALSE; }
    dest = infdir + u"\\oem" + msi::itos(free_n) + u".inf";
    if (!k32<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, BOOL)>("CopyFileW")(wc(src), wc(dest), TRUE)) return FALSE;
    /* the catalog */
    void *h = open_inf(src, INF_STYLE_WIN4 | INF_STYLE_OLDNT, nullptr);
    if (h != (void *)-1) {
        INFCONTEXT c;
        ustr key = u"CatalogFile";
        WCHAR b[MAX_PATH_];
        if (find_first(h, u"Version", &key, &c) && tt_SetupGetStringFieldW(&c, 1, b, MAX_PATH_, nullptr) && *b) {
            ustr cat = join(dir_of(src), wz(b)), cr = system_dir() + u"\\catroot\\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}";
            if (exists(cat) && make_dirs(cr)) {
                ustr dn = base_of(dest);
                k32<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, BOOL)>("CopyFileW")(wc(cat), wc(cr + u"\\" + dn.substr(0, dn.size() - 4) + u".cat"), FALSE);
            }
        }
        tt_SetupCloseInfFile(h);
    }
    if (style & SP_COPY_DELETESOURCE) guarded_delete(src);
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupCopyOEMInfW(const WCHAR *src, const WCHAR *loc, DWORD media_type, DWORD style, WCHAR *dest, DWORD size, DWORD *req, WCHAR **comp)
{
    if (!src) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!dest && size) { set_error(ERR_INVALID_USER_BUFFER); return FALSE; }
    (void)loc;
    ustr d;
    BOOL ok = copy_oem_inf(wz(src), media_type, style, d);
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
    if (!src) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!dest && size) { set_error(ERR_INVALID_USER_BUFFER); return FALSE; }
    (void)loc;
    ustr d;
    BOOL ok = copy_oem_inf(from_a(src), media_type, style, d);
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
    char b[48];
    const uint8_t *d4 = (const uint8_t *)&g + 8;
    uint32_t d1; uint16_t d2, d3;
    memcpy(&d1, &g, 4); memcpy(&d2, (const uint8_t *)&g + 4, 2); memcpy(&d3, (const uint8_t *)&g + 6, 2);
    snprintf(b, sizeof b, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", d1, d2, d3, d4[0], d4[1], d4[2], d4[3], d4[4], d4[5], d4[6], d4[7]);
    return msi::u16(b);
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
    if (!comp || !exc || comp->SizeOfStruct != sizeof *comp || exc->SizeOfStruct != sizeof *exc) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    HKEY k;
    ustr path = ustr(OSC_KEY) + u"\\" + guid_str(comp->ComponentGuid);
    if (LONG e = adv<rcreate_t>("RegCreateKeyExW")(HKLM_, wc(path), 0, nullptr, 0, 0xF003F, nullptr, &k, nullptr)) { set_error((DWORD)e); return FALSE; }
    DWORD ver = (DWORD)comp->VersionMajor << 16 | comp->VersionMinor;
    set_sz(k, u"FriendlyName", comp->FriendlyName, 64);
    adv<rset_t>("RegSetValueExW")(k, W(u"Version"), 0, 4, (const BYTE *)&ver, 4);
    set_sz(k, u"ExceptionInfName", exc->ExceptionInfName, MAX_PATH_);
    set_sz(k, u"CatalogFileName", exc->CatalogFileName, MAX_PATH_);
    adv<rclose_t>("RegCloseKey")(k);
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupQueryRegisteredOsComponent(const GUID_ *guid, SETUP_OS_COMPONENT_DATA *comp, SETUP_OS_EXCEPTION_DATA *exc)
{
    if (!guid || !comp || !exc || comp->SizeOfStruct != sizeof *comp || exc->SizeOfStruct != sizeof *exc) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    HKEY k;
    ustr path = ustr(OSC_KEY) + u"\\" + guid_str(*guid);
    if (adv<ropen_t>("RegOpenKeyExW")(HKLM_, wc(path), 0, 0x20019, &k)) { set_error(ERR_NOT_FOUND); return FALSE; }
    DWORD ver = 0, sz = 4;
    adv<rquery_t>("RegQueryValueExW")(k, W(u"Version"), nullptr, nullptr, (BYTE *)&ver, &sz);
    comp->ComponentGuid = *guid;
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
    if (!guid) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    ustr path = ustr(OSC_KEY) + u"\\" + guid_str(*guid);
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
    for (const Inf *f = head; f; f = f->next) if (f->find(name) >= 0) return true;
    return false;
}
/* Windows INF platform decoration precedence: .NT<arch>.<maj>.<min> -> .NT<arch> -> .NT.<maj>.<min> -> .NT -> undecorated */
bool resolve_actual_section(void *h, const ustr &base, const void *alt, ustr &actual, size_t &ext_pos, bool &has_ext)
{
    Inf *f = inf_of(h);
    if (!f) { set_error(ERR_INVALID_HANDLE); return false; }
    DWORD plat = 2 /* VER_PLATFORM_WIN32_NT */, maj = 10, min = 0;
    WORD arch = TT_64 ? 9 /* PROCESSOR_ARCHITECTURE_AMD64 */ : 0 /* PROCESSOR_ARCHITECTURE_INTEL */;
    if (alt) {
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
    (void)reserved;
    if (!section) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!out && size) { set_error(ERR_INVALID_USER_BUFFER); return FALSE; }
    ustr actual; size_t ext_pos = 0; bool has_ext = false;
    if (!resolve_actual_section(h, wz(section), alt, actual, ext_pos, has_ext)) return FALSE;
    if (!out_w(actual, out, size, req)) return FALSE;
    if (ext) *ext = (out && has_ext) ? out + ext_pos : nullptr;
    set_error(0);
    return TRUE;
}
WINAPI BOOL tt_SetupDiGetActualSectionToInstallExA(void *h, const char *section, void *alt, char *out, DWORD size, DWORD *req, char **ext, void *reserved)
{
    (void)reserved;
    if (!section) { set_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!out && size) { set_error(ERR_INVALID_USER_BUFFER); return FALSE; }
    ustr actual; size_t ext_pos = 0; bool has_ext = false;
    if (!resolve_actual_section(h, from_a(section), alt, actual, ext_pos, has_ext)) return FALSE;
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
    TT_X(SetupCommitFileQueueW), TT_X(SetupCommitFileQueueA), TT_X(SetupInitDefaultQueueCallback), TT_X(SetupInitDefaultQueueCallbackEx),
    TT_X(SetupTermDefaultQueueCallback), TT_X(SetupDefaultQueueCallbackW), TT_X(SetupDefaultQueueCallbackA),
    TT_X(SetupInstallFilesFromInfSectionW), TT_X(SetupInstallFilesFromInfSectionA), TT_X(SetupInstallFromInfSectionW), TT_X(SetupInstallFromInfSectionA),
    TT_X(SetupIterateCabinetW), TT_X(SetupIterateCabinetA), TT_X(SetupDecompressOrCopyFileW), TT_X(SetupDecompressOrCopyFileA), TT_X(SetupCopyOEMInfW), TT_X(SetupCopyOEMInfA),
    TT_X(SetupRegisterOsComponent), TT_X(SetupQueryRegisteredOsComponent), TT_X(SetupUnRegisterOsComponent),
    TT_X(SetupDiGetActualSectionToInstallW), TT_X(SetupDiGetActualSectionToInstallA),
    TT_X(SetupDiGetActualSectionToInstallExW), TT_X(SetupDiGetActualSectionToInstallExA))
