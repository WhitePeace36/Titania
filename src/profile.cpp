/*
 * INI files (kernel32): Get/WritePrivateProfileString, -Int, -Section, -SectionNames, -Struct and
 * the win.ini variants (Get/WriteProfileString, GetProfileInt), ANSI and Unicode.
 *
 * Windows semantics kept here:
 *   - a file name without a path is in the Windows directory; others are resolved like CreateFile;
 *   - sections and keys match case-insensitively; values are trimmed and lose one pair of
 *     matching surrounding quotes; the default loses trailing blanks;
 *   - NULL section / key list the section names / keys as a double-NUL-terminated list, and a
 *     too-small buffer returns size - 2 (lists) or size - 1 (values);
 *   - writing a NULL value deletes the key, a NULL key deletes the section;
 *   - the file keeps its encoding (ANSI/UTF-8, UTF-8 with BOM, UTF-16LE/BE with BOM), comments,
 *     blank lines and line ends; a changed key keeps its spelling and the blanks around '='; new
 *     lines end in CRLF, a new section follows the last line directly (no blank line), new files
 *     are ANSI (UTF-8) text;
 *   - a NULL section fails (ERROR_FILE_NOT_FOUND; all NULL is the cache flush, FALSE);
 *   - Struct values are hex bytes followed by a checksum byte (the sum of the bytes).
 * Parsed files are cached per path and revalidated by size and mtime.
 */
#include "titania.h"
#include "nls.h"
#include "codepage.h"
#include <sys/stat.h>
#include <wctype.h>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

typedef std::u16string ws;

namespace {
enum enc { ENC_ANSI, ENC_UTF8_BOM, ENC_UTF16, ENC_UTF16BE, ENC_UTF8 };   /* ENC_UTF8: no BOM, written by an earlier Titania */
/* valid UTF-8 with at least one multi-byte sequence (overlongs, surrogates and > U+10FFFF are not) */
static bool utf8_nonascii(const std::string &d)
{
    bool multi = false;
    for (size_t i = 0; i < d.size();) {
        unsigned char c = (unsigned char)d[i];
        if (c < 0x80) { i++; continue; }
        size_t n = c >= 0xC2 && c <= 0xDF ? 2 : c >= 0xE0 && c <= 0xEF ? 3 : c >= 0xF0 && c <= 0xF4 ? 4 : 0;
        if (!n || i + n > d.size()) return false;
        for (size_t k = 1; k < n; k++) if (((unsigned char)d[i + k] & 0xC0) != 0x80) return false;
        unsigned char c1 = (unsigned char)d[i + 1];
        if ((c == 0xE0 && c1 < 0xA0) || (c == 0xED && c1 >= 0xA0) || (c == 0xF0 && c1 < 0x90) || (c == 0xF4 && c1 >= 0x90)) return false;
        multi = true; i += n;
    }
    return multi;
}
/* kind: 0 other, 1 [section], 2 key=value; eol: the line's own end ("\r\n", "\n", or none on a last line
 * without one), kept so that a write changes nothing but the lines it is about */
struct ini_line {
    ws raw; int kind; ws name, value; ws eol = u"\r\n"; bool has_eq = true;
    /* an 8-bit file: the line's bytes as read and what they decoded to; written back byte for byte
     * while the line is unchanged (review F6: bytes that are no valid UTF-8 were replaced on the first
     * write of an unrelated key) */
    bool keep = false; std::string bytes; ws orig;
};
struct ini_file { std::vector<ini_line> lines; enc encoding = ENC_ANSI; off_t size = -1; time_t mtime = 0; long mtime_ns = 0; ino_t ino = 0; bool exists = false; };
}
static std::mutex ini_lock;
static std::unordered_map<std::string, ini_file> ini_cache;

static ws trim(const ws &s)
{
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r')) a++;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r')) b--;
    return s.substr(a, b - a);
}
static bool ieq(const ws &a, const ws &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) if (tt_upcase16(a[i]) != tt_upcase16(b[i])) return false;
    return true;
}
static ws from_w(const WCHAR *s) { return s ? ws((const char16_t *)s) : ws(); }
static ws from_a(const char *s) { if (!s) return ws(); WCHAR *w = tt_acp2w(s, -1); ws r((const char16_t *)w); free(w); return r; }   /* the ANSI code page */

/* The file as Windows opens it: writes with GENERIC_READ | GENERIC_WRITE sharing read and write
 * (through kernel32), reads with GENERIC_READ sharing read, write and delete; a program holding the
 * file open without sharing gets ERROR_SHARING_VIOLATION (reads then see no file). A read only checks
 * the share modes (share.cpp) instead of opening the file: no lock file, no handle, a cached parse
 * while size and write time stay. A write changes the file in place (identity, attributes, links stay). */
namespace {
typedef HANDLE (WINAPI *cf_t)(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
typedef BOOL (WINAPI *rf_t)(HANDLE, void *, DWORD, DWORD *, void *);
typedef BOOL (WINAPI *wf_t)(HANDLE, const void *, DWORD, DWORD *, void *);
typedef DWORD (WINAPI *sfp_t)(HANDLE, LONG, LONG *, DWORD);
typedef BOOL (WINAPI *h_t)(HANDLE);
enum { GENERIC_READ_ = 0x80000000u, GENERIC_WRITE_ = 0x40000000u, FILE_SHARE_RW_ = 3, OPEN_ALWAYS_ = 4, FILE_ATTRIBUTE_NORMAL_ = 0x80 };
template <class F> F k32(const char *n) { return (F)tt_builtin_lookup("kernel32", n); }
struct ini_handle {
    HANDLE h = INVALID_HANDLE_VALUE;
    ~ini_handle() { if (h != INVALID_HANDLE_VALUE) k32<h_t>("CloseHandle")(h); }
};
}

/* Windows path of the file (a bare name is in the Windows directory) and the cache key (host path) */
static ws win_path(const ws &name)
{
    if (name.find_first_of(u"\\/:") == ws::npos) return u"C:\\windows\\" + name;
    return name;
}
static std::string cache_key(const ws &full)
{
    typedef DWORD (WINAPI *gfpn_t)(LPCWSTR, DWORD, LPWSTR, LPWSTR *);
    static gfpn_t gfpn; if (!gfpn) gfpn = (gfpn_t)tt_builtin_lookup("kernel32", "GetFullPathNameW");
    WCHAR buf[1024];
    DWORD n = gfpn ? gfpn((LPCWSTR)full.c_str(), 1024, buf, nullptr) : 0;
    ws abs = n && n < 1024 ? ws((const char16_t *)buf, n) : full;
    tt::U8 u((const WCHAR *)abs.c_str());
    char *p = tt_win_to_unix(u.c_str());
    std::string r = p ? p : "";
    free(p);
    return r;
}

static ini_line make_line(const ws &raw, const ws &eol)
{
    ini_line l{ raw, 0, {}, {}, eol };
    ws t = trim(l.raw);
    if (!t.empty() && t[0] == u'[') {
        size_t close = t.find(u']');
        l.kind = 1; l.name = trim(t.substr(1, close == ws::npos ? ws::npos : close - 1));
    } else if (!t.empty() && t[0] != u';') {
        size_t eq = t.find(u'=');
        l.kind = 2;
        l.name = trim(eq == ws::npos ? t : t.substr(0, eq));
        l.value = eq == ws::npos ? ws() : trim(t.substr(eq + 1));
        l.has_eq = eq != ws::npos;
    }
    return l;
}
static void parse(ini_file &f, const ws &text)
{
    f.lines.clear();
    size_t i = 0;
    while (i < text.size()) {
        /* a line ends in CR LF, LF or a lone CR */
        size_t e = text.find_first_of(u"\r\n", i);
        ws eol;
        if (e == ws::npos) e = text.size();
        else if (text[e] == u'\r' && e + 1 < text.size() && text[e + 1] == u'\n') eol = u"\r\n";
        else eol = ws(1, text[e]);
        f.lines.push_back(make_line(text.substr(i, e - i), eol));
        i = e + eol.size();
    }
}
/* an 8-bit file (without a BOM the ANSI code page, as on Windows, or UTF-8 with a BOM): line by line
 * on the bytes, each line decoded on its own and its bytes kept */
static void parse_bytes(ini_file &f, const char *d, size_t n)
{
    f.lines.clear();
    size_t i = 0;
    while (i < n) {
        size_t e = i;
        while (e < n && d[e] != '\r' && d[e] != '\n') e++;
        ws eol;
        if (e < n) eol = d[e] == '\r' && e + 1 < n && d[e + 1] == '\n' ? ws(u"\r\n") : ws(1, (char16_t)d[e]);
        bool utf8 = f.encoding == ENC_UTF8_BOM || f.encoding == ENC_UTF8;
        int m = utf8 ? tt_utf8_to_utf16(d + i, (int)(e - i), nullptr, 0) : tt_acp_to_utf16(d + i, (int)(e - i), nullptr, 0);
        ws raw(m > 0 ? m : 0, u'\0');
        if (m > 0) { if (utf8) tt_utf8_to_utf16(d + i, (int)(e - i), (WCHAR *)&raw[0], m); else tt_acp_to_utf16(d + i, (int)(e - i), (WCHAR *)&raw[0], m); }
        ini_line l = make_line(raw, eol);
        l.keep = true; l.bytes.assign(d + i, e - i); l.orig = raw;
        f.lines.push_back(std::move(l));
        i = e + eol.size();
    }
}
/* open the file for reading and writing, created if missing; false with the error set */
static bool open_ini(const ws &full, bool write, ini_handle &fh)
{
    (void)write;
    /* an empty name is the Windows directory itself: no file to open */
    if (full.size() == 11 && ieq(full, u"C:\\windows\\")) { tt_set_last_error(ERROR_ACCESS_DENIED); return false; }
    fh.h = k32<cf_t>("CreateFileW")((LPCWSTR)full.c_str(), GENERIC_READ_ | GENERIC_WRITE_, FILE_SHARE_RW_, nullptr, OPEN_ALWAYS_,
                                    FILE_ATTRIBUTE_NORMAL_, nullptr);
    return fh.h != INVALID_HANDLE_VALUE;
}
/* the parsed file: from the cache while its size, write time and inode stay; read through the handle
 * (a write) or the host file */
static ini_file &load(const std::string &key, const struct stat &st, HANDLE h)
{
    ini_file &f = ini_cache[key];
    if (f.exists && f.size == st.st_size && f.mtime == st.st_mtim.tv_sec && f.mtime_ns == st.st_mtim.tv_nsec && f.ino == st.st_ino) return f;
    std::string data((size_t)st.st_size, '\0');
    size_t got = 0;
    if (h != INVALID_HANDLE_VALUE) {
        DWORD n = 0;
        k32<sfp_t>("SetFilePointer")(h, 0, nullptr, 0 /* FILE_BEGIN */);
        if (!data.empty() && k32<rf_t>("ReadFile")(h, &data[0], (DWORD)data.size(), &n, nullptr)) got = n;
    } else if (FILE *fp = fopen(key.c_str(), "rb")) {
        got = data.empty() ? 0 : fread(&data[0], 1, data.size(), fp);
        fclose(fp);
    }
    data.resize(got);
    ws text;
    f.encoding = ENC_ANSI;
    if (data.size() >= 2 && (unsigned char)data[0] == 0xFF && (unsigned char)data[1] == 0xFE) {
        f.encoding = ENC_UTF16;
        text.assign((data.size() - 2) / 2, u'\0');
        if (!text.empty()) memcpy(&text[0], data.data() + 2, text.size() * 2);
    } else if (data.size() >= 2 && (unsigned char)data[0] == 0xFE && (unsigned char)data[1] == 0xFF) {
        f.encoding = ENC_UTF16BE;
        text.assign((data.size() - 2) / 2, u'\0');
        for (size_t i = 0; i < text.size(); i++) text[i] = (char16_t)((unsigned char)data[2 + 2 * i] << 8 | (unsigned char)data[3 + 2 * i]);
    } else {
        size_t off = 0;
        if (data.size() >= 3 && (unsigned char)data[0] == 0xEF && (unsigned char)data[1] == 0xBB && (unsigned char)data[2] == 0xBF) { f.encoding = ENC_UTF8_BOM; off = 3; }
        /* Migration: Titania wrote BOM-less files as UTF-8 before the ANSI code page followed the locale; a
         * file that is entirely valid UTF-8 with non-ASCII text, under a single-byte ANSI code page, is such
         * a file (genuine 1252/1251 text is practically never valid UTF-8) and stays UTF-8 when written back */
        if (!off && tt_acp_table && tt_acp_table->maxchar == 1 && utf8_nonascii(data)) f.encoding = ENC_UTF8;
        /* by length: NUL bytes in the file are kept (written back as they were) */
        parse_bytes(f, data.data() + off, data.size() - off);
    }
    if (f.encoding == ENC_UTF16 || f.encoding == ENC_UTF16BE) parse(f, text);
    f.exists = true; f.size = st.st_size; f.mtime = st.st_mtim.tv_sec; f.mtime_ns = st.st_mtim.tv_nsec; f.ino = st.st_ino;
    return f;
}
static bool save(HANDLE h, ini_file &f)
{
    ws text;
    for (auto &l : f.lines) { text += l.raw; text += l.eol; }
    std::string out;
    if (f.encoding == ENC_UTF16) { out = "\xFF\xFE"; out.append((const char *)text.data(), text.size() * 2); }
    else if (f.encoding == ENC_UTF16BE) {
        out = "\xFE\xFF";
        for (char16_t c : text) { out += (char)(c >> 8); out += (char)(c & 0xFF); }
    } else {
        if (f.encoding == ENC_UTF8_BOM) out = "\xEF\xBB\xBF";
        /* a BOM-less file in the ANSI code page, as on Windows */
        bool utf8 = f.encoding == ENC_UTF8_BOM || f.encoding == ENC_UTF8;
        auto put = [&out, utf8](const ws &w) {
            int n = utf8 ? tt_utf16_to_utf8((const WCHAR *)w.data(), (int)w.size(), nullptr, 0) : tt_utf16_to_acp((const WCHAR *)w.data(), (int)w.size(), nullptr, 0);
            size_t at = out.size();
            out.resize(at + (n > 0 ? n : 0));
            if (n > 0) { if (utf8) tt_utf16_to_utf8((const WCHAR *)w.data(), (int)w.size(), &out[at], n); else tt_utf16_to_acp((const WCHAR *)w.data(), (int)w.size(), &out[at], n); }
        };
        for (auto &l : f.lines) {
            if (l.keep && l.raw == l.orig) out += l.bytes; else put(l.raw);
            put(l.eol);
        }
    }
    f.exists = false;   /* re-read on next access */
    DWORD put = 0;
    k32<sfp_t>("SetFilePointer")(h, 0, nullptr, 0 /* FILE_BEGIN */);
    if (!out.empty() && (!k32<wf_t>("WriteFile")(h, out.data(), (DWORD)out.size(), &put, nullptr) || put != out.size())) return false;
    return k32<h_t>("SetEndOfFile")(h);
}
/* index range [begin, end) of a section's lines after its header; begin = -1 if missing */
static void section_range(const ini_file &f, const ws &sec, int *begin, int *end)
{
    *begin = *end = -1;
    for (int i = 0; i < (int)f.lines.size(); i++) {
        if (f.lines[i].kind != 1) continue;
        if (*begin >= 0) { *end = i; return; }
        if (ieq(f.lines[i].name, sec)) *begin = i + 1;
    }
    if (*begin >= 0) *end = (int)f.lines.size();
}
/* insert lines at index at; the line before them gets a line end if it had none (a file whose last
 * line was not terminated) */
static void insert_lines(ini_file &f, int at, const std::vector<ini_line> &add)
{
    if (at > 0 && f.lines[at - 1].eol.empty()) f.lines[at - 1].eol = u"\r\n";
    f.lines.insert(f.lines.begin() + at, add.begin(), add.end());
}
static ws unquote(const ws &v)
{
    if (v.size() >= 2 && (v[0] == u'"' || v[0] == u'\'') && v.back() == v[0]) return v.substr(1, v.size() - 2);
    return v;
}

extern DWORD tt_share_check(dev_t dev, ino_t ino, DWORD access, DWORD share);   /* share.cpp */
static ini_file empty_ini;
/* the file for reading: missing, not a file or not readable now (another open denies reading, delete
 * pending) is an empty file */
static ini_file &load_read(const ws &file)
{
    ws full = win_path(file);
    std::string key = cache_key(full);
    struct stat st;
    empty_ini = ini_file();
    if (full.size() == 11 && ieq(full, u"C:\\windows\\")) return empty_ini;
    if (key.empty() || stat(key.c_str(), &st) || !S_ISREG(st.st_mode)) return empty_ini;
    if (tt_share_check(st.st_dev, st.st_ino, 1 /* FILE_READ_DATA */, 7 /* FILE_SHARE_READ | WRITE | DELETE */)) return empty_ini;
    return load(key, st, INVALID_HANDLE_VALUE);
}
/* the file for writing, opened (created) through kernel32; NULL with the error set */
static ini_file *load_write(const ws &file, ini_handle &fh)
{
    ws full = win_path(file);
    if (!open_ini(full, true, fh)) return nullptr;
    std::string key = cache_key(full);
    struct stat st;
    if (key.empty() || stat(key.c_str(), &st)) { empty_ini = ini_file(); return &empty_ini; }
    return &load(key, st, fh.h);
}

/* the lists (NUL-separated, double NUL at the end) with Windows' truncation: a list that does not fit,
 * the exact fit included, ends with a cut last string and two NULs and returns size - 2 */
static DWORD copy_names(const std::vector<ws> &items, ws *out, DWORD size)
{
    out->clear();
    if (!size) return 0;
    if (size == 1) { *out = ws(1, u'\0'); return 0; }
    DWORD room = size - 1;
    for (auto &s : items) {
        DWORD n = (DWORD)s.size() + 1;
        if (n >= room) {
            *out += s.substr(0, room - 1); *out += u'\0'; *out += u'\0';
            return size - 2;
        }
        *out += s; *out += u'\0';
        room -= n;
    }
    DWORD r = (DWORD)out->size();
    *out += u'\0';
    return r;
}
static DWORD copy_keys(const std::vector<ws> &items, ws *out, DWORD size)
{
    out->clear();
    if (!size) return 0;
    if (size == 1) { *out = ws(1, u'\0'); return 0; }   /* review F10: size - 2 wrapped to 0xFFFFFFFF */
    DWORD len = size;
    for (auto &s : items) {
        if (len <= 2) break;
        ws c = s.substr(0, len - 2);
        *out += c; *out += u'\0';
        len -= (DWORD)c.size() + 1;
        if (len < 2) break;
    }
    if (len <= 1) { if (!out->empty()) out->back() = u'\0'; *out += u'\0'; out->resize(size); return size - 2; }
    DWORD r = size - len;
    *out += u'\0';
    return r;
}
static DWORD copy_value(const ws &v, ws *out, DWORD size)
{
    if (!size) { out->clear(); return 0; }
    if (v.size() + 1 > size) { *out = v.substr(0, size - 1) + u'\0'; return size - 1; }
    *out = v + u'\0';
    return (DWORD)v.size();
}

/* the core operations in UTF-16; *out receives exactly what goes into the caller's buffer */
static DWORD get_string(const ws *sec, const ws *key, const ws *def, ws *out, DWORD size, const ws &file)
{
    std::lock_guard<std::mutex> l(ini_lock);
    ini_file &f = load_read(file);
    if (!sec) {
        std::vector<ws> names;
        for (auto &ln : f.lines) if (ln.kind == 1) names.push_back(ln.name);
        return copy_names(names, out, size);
    }
    int b, e; section_range(f, *sec, &b, &e);
    if (!key) {   /* the keys; a line without '=' is no key */
        std::vector<ws> keys;
        if (b >= 0) for (int i = b; i < e; i++) if (f.lines[i].kind == 2 && f.lines[i].has_eq) keys.push_back(f.lines[i].name);
        if (b < 0) { out->assign(size >= 2 ? 2 : size, u'\0'); return 0; }
        return copy_keys(keys, out, size);
    }
    if (b >= 0) for (int i = b; i < e; i++)
        if (f.lines[i].kind == 2 && f.lines[i].has_eq && ieq(f.lines[i].name, *key)) return copy_value(unquote(f.lines[i].value), out, size);   /* a line without '=' is no key: the default (review F10) */
    ws d = def ? *def : ws();
    while (!d.empty() && (d.back() == u' ' || d.back() == u'\t')) d.pop_back();
    tt_set_last_error(ERROR_FILE_NOT_FOUND);
    return copy_value(d, out, size);
}
static BOOL write_string(const ws *sec, const ws *key, const ws *val, const ws &file)
{
    /* NULL section: all three NULL is the documented cache flush, which (write-through here) has nothing
     * to do and returns FALSE as on Windows; with a key or value it is ERROR_FILE_NOT_FOUND and the
     * file is not created */
    if (!sec) { if (key || val) tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    std::lock_guard<std::mutex> l(ini_lock);
    ini_handle fh;
    ini_file *fp = load_write(file, fh);   /* the file exists from here on, as on Windows, even if nothing changes */
    if (!fp) return FALSE;
    ini_file &f = *fp;
    int b, e; section_range(f, *sec, &b, &e);
    if (!key) {   /* delete the section */
        if (b < 0) return TRUE;
        f.lines.erase(f.lines.begin() + (b - 1), f.lines.begin() + e);
        return save(fh.h, f);
    }
    if (b >= 0) {
        for (int i = b; i < e; i++) {
            if (f.lines[i].kind != 2 || !ieq(f.lines[i].name, *key)) continue;
            ini_line &ln = f.lines[i];
            if (!val) f.lines.erase(f.lines.begin() + i);
            else {
                /* only the value changes: the key as written, the blanks around '=' and the line end stay */
                size_t eq = ln.raw.find(u'=');
                if (eq == ws::npos) ln.raw = ln.raw + u"=" + *val;
                else {
                    size_t v = eq + 1;
                    while (v < ln.raw.size() && (ln.raw[v] == u' ' || ln.raw[v] == u'\t')) v++;
                    ln.raw = ln.raw.substr(0, v) + *val;
                }
                ln.value = *val;
                ln.has_eq = true;
            }
            return save(fh.h, f);
        }
        if (!val) return TRUE;
        int at = b;   /* after the section's last key (a comment or blank line before the next section stays there) */
        for (int i = b; i < e; i++) if (f.lines[i].kind == 2) at = i + 1;
        insert_lines(f, at, { ini_line{ *key + u"=" + *val, 2, *key, *val } });
        return save(fh.h, f);
    }
    if (!val) return TRUE;
    /* a new section goes at the end, directly after the last line (Windows adds no blank line) */
    insert_lines(f, (int)f.lines.size(), { ini_line{ u"[" + *sec + u"]", 1, *sec, {} }, ini_line{ *key + u"=" + *val, 2, *key, *val } });
    return save(fh.h, f);
}
/* the section's lines as "name=value" ("name" for a line without '='); ERROR_SUCCESS when the section
 * exists, ERROR_FILE_NOT_FOUND when not */
static DWORD get_section(const ws &sec, ws *out, DWORD size, const ws &file)
{
    std::lock_guard<std::mutex> l(ini_lock);
    ini_file &f = load_read(file);
    int b, e; section_range(f, sec, &b, &e);
    if (b < 0) { tt_set_last_error(ERROR_FILE_NOT_FOUND); out->assign(size >= 2 ? 2 : size, u'\0'); return 0; }
    std::vector<ws> items;
    for (int i = b; i < e; i++)
        if (f.lines[i].kind == 2) items.push_back(f.lines[i].has_eq ? f.lines[i].name + u"=" + f.lines[i].value : f.lines[i].name);
    tt_set_last_error(0);
    return copy_keys(items, out, size);
}
static BOOL write_section(const ws &sec, const WCHAR *list, const ws &file)
{
    std::lock_guard<std::mutex> l(ini_lock);
    ini_handle fh;
    ini_file *fp = load_write(file, fh);
    if (!fp) return FALSE;
    ini_file &f = *fp;
    int b, e; section_range(f, sec, &b, &e);
    if (b >= 0) f.lines.erase(f.lines.begin() + (b - 1), f.lines.begin() + e);
    if (!list) return b >= 0 ? save(fh.h, f) : TRUE;
    int at = b >= 0 ? b - 1 : (int)f.lines.size();   /* in place, or at the end without a blank line */
    std::vector<ini_line> add{ ini_line{ u"[" + sec + u"]", 1, sec, {} } };
    for (const WCHAR *p = list; *p; p += tt_wcslen(p) + 1) {
        ws t = trim(from_w(p));
        size_t eq = t.find(u'=');
        ini_line ln{ t, 2, trim(eq == ws::npos ? t : t.substr(0, eq)), eq == ws::npos ? ws() : trim(t.substr(eq + 1)) };
        ln.has_eq = eq != ws::npos;
        add.push_back(ln);
    }
    insert_lines(f, at, add);
    return save(fh.h, f);
}
static UINT to_int(const ws &v, int def, bool found)
{
    if (!found) return (UINT)def;
    unsigned long long n = 0; size_t i = 0; bool neg = false;
    if (i < v.size() && (v[i] == u'-' || v[i] == u'+')) neg = v[i++] == u'-';
    if (i + 1 < v.size() && v[i] == u'0' && (v[i + 1] == u'x' || v[i + 1] == u'X')) {
        for (i += 2; i < v.size(); i++) {
            WCHAR c = tt_downcase16_hot((WCHAR)v[i]);
            if (c >= u'0' && c <= u'9') n = n * 16 + (c - u'0');
            else if (c >= u'a' && c <= u'f') n = n * 16 + (c - u'a' + 10);
            else break;
        }
    } else for (; i < v.size() && v[i] >= u'0' && v[i] <= u'9'; i++) n = n * 10 + (v[i] - u'0');
    return (UINT)(neg ? (0ull - n) : n);
}

/* ------------------------------------------------------------------ exports: Unicode */

static void put_w(const ws &v, WCHAR *buf) { if (buf && !v.empty()) memcpy(buf, v.data(), v.size() * 2); }
static WINAPI DWORD tt_GetPrivateProfileStringW(LPCWSTR sec, LPCWSTR key, LPCWSTR def, LPWSTR buf, DWORD size, LPCWSTR file)
{
    if (!buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    ws s = from_w(sec), k = from_w(key), d = from_w(def), out;
    DWORD r = get_string(sec ? &s : nullptr, key ? &k : nullptr, def ? &d : nullptr, &out, size, file ? from_w(file) : u"win.ini");
    put_w(out, buf);
    return r;
}
static WINAPI UINT tt_GetPrivateProfileIntW(LPCWSTR sec, LPCWSTR key, INT def, LPCWSTR file)
{
    /* GetPrivateProfileString with an empty default: nothing (a missing or empty value) is the default;
     * a NULL section or key reads the first name of the list (no number: 0) */
    ws s = from_w(sec), k = from_w(key), empty, out;
    DWORD n = get_string(sec ? &s : nullptr, key ? &k : nullptr, &empty, &out, 1024, file ? from_w(file) : u"win.ini");
    if (!n) return (UINT)def;
    return to_int(out.substr(0, n), def, true);
}
static WINAPI BOOL tt_WritePrivateProfileStringW(LPCWSTR sec, LPCWSTR key, LPCWSTR val, LPCWSTR file)
{
    ws s = from_w(sec), k = from_w(key), v = from_w(val);
    return write_string(sec ? &s : nullptr, key ? &k : nullptr, val ? &v : nullptr, file ? from_w(file) : u"win.ini");
}
static WINAPI DWORD tt_GetPrivateProfileSectionW(LPCWSTR sec, LPWSTR buf, DWORD size, LPCWSTR file)
{
    if (!sec || !buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    ws out; DWORD r = get_section(from_w(sec), &out, size, file ? from_w(file) : u"win.ini");
    put_w(out, buf);
    return r;
}
static WINAPI BOOL tt_WritePrivateProfileSectionW(LPCWSTR sec, LPCWSTR list, LPCWSTR file)
{
    if (!sec) { if (list) tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }   /* both NULL: the cache flush, FALSE */
    return write_section(from_w(sec), list, file ? from_w(file) : u"win.ini");
}
static WINAPI DWORD tt_GetPrivateProfileSectionNamesW(LPWSTR buf, DWORD size, LPCWSTR file)
{
    if (!buf) return 0;
    ws out; DWORD r = get_string(nullptr, nullptr, nullptr, &out, size, file ? from_w(file) : u"win.ini");
    put_w(out, buf);
    return r;
}
static WINAPI BOOL tt_GetPrivateProfileStructW(LPCWSTR sec, LPCWSTR key, void *data, UINT size, LPCWSTR file)
{
    if (!sec || !key || !data) return FALSE;
    ws s = from_w(sec), k = from_w(key), out;
    tt_set_last_error(0);
    DWORD n = get_string(&s, &k, nullptr, &out, 4 * size + 8, file ? from_w(file) : u"win.ini");
    if (tt_get_last_error() == ERROR_FILE_NOT_FOUND || n != 2 * size + 2) { tt_set_last_error(ERROR_BAD_LENGTH); return FALSE; }
    auto hex = [](char16_t c) -> int { return c >= u'0' && c <= u'9' ? c - u'0' : (c | 0x20) >= u'a' && (c | 0x20) <= u'f' ? (c | 0x20) - u'a' + 10 : -1; };
    BYTE sum = 0, *d = (BYTE *)data;
    std::vector<BYTE> tmp(size);
    for (UINT i = 0; i <= size; i++) {
        int hi = hex(out[2 * i]), lo = hex(out[2 * i + 1]);
        if (hi < 0 || lo < 0) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
        BYTE v = (BYTE)(hi * 16 + lo);
        if (i < size) { tmp[i] = v; sum = (BYTE)(sum + v); }
        else if (v != sum) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    }
    memcpy(d, tmp.data(), size);
    return TRUE;
}
static WINAPI BOOL tt_WritePrivateProfileStructW(LPCWSTR sec, LPCWSTR key, const void *data, UINT size, LPCWSTR file)
{
    if (!sec || !key) return FALSE;
    ws s = from_w(sec), k = from_w(key);
    if (!data) return write_string(&s, &k, nullptr, file ? from_w(file) : u"win.ini");
    static const char16_t hx[] = u"0123456789ABCDEF";
    ws v; BYTE sum = 0;
    for (UINT i = 0; i < size; i++) { BYTE b = ((const BYTE *)data)[i]; v += hx[b >> 4]; v += hx[b & 15]; sum = (BYTE)(sum + b); }
    v += hx[sum >> 4]; v += hx[sum & 15];
    return write_string(&s, &k, &v, file ? from_w(file) : u"win.ini");
}
static WINAPI DWORD tt_GetProfileStringW(LPCWSTR sec, LPCWSTR key, LPCWSTR def, LPWSTR buf, DWORD size) { return tt_GetPrivateProfileStringW(sec, key, def, buf, size, (LPCWSTR)u"win.ini"); }
static WINAPI UINT tt_GetProfileIntW(LPCWSTR sec, LPCWSTR key, INT def) { return tt_GetPrivateProfileIntW(sec, key, def, (LPCWSTR)u"win.ini"); }
static WINAPI BOOL tt_WriteProfileStringW(LPCWSTR sec, LPCWSTR key, LPCWSTR val) { return tt_WritePrivateProfileStringW(sec, key, val, (LPCWSTR)u"win.ini"); }
static WINAPI DWORD tt_GetProfileSectionW(LPCWSTR sec, LPWSTR buf, DWORD size) { return tt_GetPrivateProfileSectionW(sec, buf, size, (LPCWSTR)u"win.ini"); }
static WINAPI BOOL tt_WriteProfileSectionW(LPCWSTR sec, LPCWSTR list) { return tt_WritePrivateProfileSectionW(sec, list, (LPCWSTR)u"win.ini"); }

/* ------------------------------------------------------------------ exports: ANSI (the ANSI code page) */

/* convert a UTF-16 result (possibly a double-NUL list) into the caller's char buffer; same return rules */
/* the UTF-16 buffer an A call works in: up to 4 UTF-8 bytes per character, without wrapping (review F10) */
static DWORD a_size(DWORD size) { return size >= 0x3FFFFFFF ? 0xFFFFFFFF : size * 4 + 2; }
static DWORD put_a(const ws &out, DWORD wret, char *buf, DWORD size, bool list)
{
    if (!buf || !size) return 0;
    std::string s;
    for (size_t i = 0; i < out.size();) {   /* segment by NULs */
        size_t e = out.find(u'\0', i); if (e == ws::npos) e = out.size();
        char *u = tt_w2acp((const WCHAR *)out.data() + i, (int)(e - i));
        s += u; free(u);
        if (e < out.size()) s += '\0';
        i = e + 1;
    }
    (void)wret;
    if (s.size() <= size) { memcpy(buf, s.data(), s.size()); }
    else { memcpy(buf, s.data(), size); buf[size - 1] = 0; if (list && size >= 2) buf[size - 2] = 0; return list ? (size >= 2 ? size - 2 : 0) : size - 1; }
    size_t n = s.size();
    while (n && s[n - 1] == 0) n--;   /* chars before the terminator(s) */
    if (list) return (DWORD)(n ? n + 1 : 0) > size - 2 ? size - 2 : (DWORD)(n ? n + 1 : 0);
    return (DWORD)n;
}
static WINAPI DWORD tt_GetPrivateProfileStringA(LPCSTR sec, LPCSTR key, LPCSTR def, LPSTR buf, DWORD size, LPCSTR file)
{
    if (!buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    ws s = from_a(sec), k = from_a(key), d = from_a(def), out;
    DWORD r = get_string(sec ? &s : nullptr, key ? &k : nullptr, def ? &d : nullptr, &out, a_size(size), file ? from_a(file) : u"win.ini");
    return put_a(out, r, buf, size, !sec || !key);
}
static WINAPI UINT tt_GetPrivateProfileIntA(LPCSTR sec, LPCSTR key, INT def, LPCSTR file)
{
    ws s = from_a(sec), k = from_a(key), f = file ? from_a(file) : ws(u"win.ini");
    return tt_GetPrivateProfileIntW(sec ? (LPCWSTR)s.c_str() : nullptr, key ? (LPCWSTR)k.c_str() : nullptr, def, (LPCWSTR)f.c_str());
}
static WINAPI BOOL tt_WritePrivateProfileStringA(LPCSTR sec, LPCSTR key, LPCSTR val, LPCSTR file)
{
    ws s = from_a(sec), k = from_a(key), v = from_a(val);
    return write_string(sec ? &s : nullptr, key ? &k : nullptr, val ? &v : nullptr, file ? from_a(file) : u"win.ini");
}
static WINAPI DWORD tt_GetPrivateProfileSectionA(LPCSTR sec, LPSTR buf, DWORD size, LPCSTR file)
{
    if (!sec || !buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    ws out; DWORD r = get_section(from_a(sec), &out, a_size(size), file ? from_a(file) : u"win.ini");
    return put_a(out, r, buf, size, true);
}
static WINAPI BOOL tt_WritePrivateProfileSectionA(LPCSTR sec, LPCSTR list, LPCSTR file)
{
    if (!sec) { if (list) tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    if (!list) return write_section(from_a(sec), nullptr, file ? from_a(file) : u"win.ini");
    ws w;
    for (const char *p = list; *p; p += strlen(p) + 1) { w += from_a(p); w += u'\0'; }
    w += u'\0';
    return write_section(from_a(sec), (const WCHAR *)w.c_str(), file ? from_a(file) : u"win.ini");
}
static WINAPI DWORD tt_GetPrivateProfileSectionNamesA(LPSTR buf, DWORD size, LPCSTR file)
{
    if (!buf) return 0;
    ws out; DWORD r = get_string(nullptr, nullptr, nullptr, &out, a_size(size), file ? from_a(file) : u"win.ini");
    return put_a(out, r, buf, size, true);
}
static WINAPI BOOL tt_GetPrivateProfileStructA(LPCSTR sec, LPCSTR key, void *data, UINT size, LPCSTR file)
{
    ws s = from_a(sec), k = from_a(key), f = file ? from_a(file) : ws(u"win.ini");
    return tt_GetPrivateProfileStructW(sec ? (LPCWSTR)s.c_str() : nullptr, key ? (LPCWSTR)k.c_str() : nullptr, data, size, (LPCWSTR)f.c_str());
}
static WINAPI BOOL tt_WritePrivateProfileStructA(LPCSTR sec, LPCSTR key, const void *data, UINT size, LPCSTR file)
{
    ws s = from_a(sec), k = from_a(key), f = file ? from_a(file) : ws(u"win.ini");
    return tt_WritePrivateProfileStructW(sec ? (LPCWSTR)s.c_str() : nullptr, key ? (LPCWSTR)k.c_str() : nullptr, data, size, (LPCWSTR)f.c_str());
}
static WINAPI DWORD tt_GetProfileStringA(LPCSTR sec, LPCSTR key, LPCSTR def, LPSTR buf, DWORD size) { return tt_GetPrivateProfileStringA(sec, key, def, buf, size, "win.ini"); }
static WINAPI UINT tt_GetProfileIntA(LPCSTR sec, LPCSTR key, INT def) { return tt_GetPrivateProfileIntA(sec, key, def, "win.ini"); }
static WINAPI BOOL tt_WriteProfileStringA(LPCSTR sec, LPCSTR key, LPCSTR val) { return tt_WritePrivateProfileStringA(sec, key, val, "win.ini"); }
static WINAPI DWORD tt_GetProfileSectionA(LPCSTR sec, LPSTR buf, DWORD size) { return tt_GetPrivateProfileSectionA(sec, buf, size, "win.ini"); }
static WINAPI BOOL tt_WriteProfileSectionA(LPCSTR sec, LPCSTR list) { return tt_WritePrivateProfileSectionA(sec, list, "win.ini"); }

/* ------------------------------------------------------------------ small kernel32 additions */

static WINAPI BOOL tt_GetVolumeInformationA(LPCSTR root, LPSTR name, DWORD nl, DWORD *serial, DWORD *maxc, DWORD *flags, LPSTR fs, DWORD fl)
{
    typedef BOOL (WINAPI *gvi_t)(LPCWSTR, LPWSTR, DWORD, DWORD *, DWORD *, DWORD *, LPWSTR, DWORD);
    static gvi_t gvi; if (!gvi) gvi = (gvi_t)tt_builtin_lookup("kernel32", "GetVolumeInformationW");
    ws r = from_a(root);
    WCHAR wn[MAX_PATH + 1] = {}, wf[MAX_PATH + 1] = {};
    if (!gvi((LPCWSTR)(root ? r.c_str() : nullptr), wn, MAX_PATH + 1, serial, maxc, flags, wf, MAX_PATH + 1)) return FALSE;
    if (name && nl) { char *u = tt_w2acp(wn, -1); snprintf(name, nl, "%s", u); free(u); }
    if (fs && fl) { char *u = tt_w2acp(wf, -1); snprintf(fs, fl, "%s", u); free(u); }
    return TRUE;
}
static WINAPI BOOL tt_VerifyVersionInfoA(void *v, DWORD t, ULONGLONG c)
{
    typedef BOOL (WINAPI *vvi_t)(void *, DWORD, ULONGLONG);
    static vvi_t f; if (!f) f = (vvi_t)tt_builtin_lookup("kernel32", "VerifyVersionInfoW");
    return f ? f(v, t, c) : TRUE;   /* the version numbers come before the strings: the W check reads only those */
}

TT_EXPORTS("kernel32", profile,
    TT_X(GetPrivateProfileStringW), TT_X(GetPrivateProfileStringA), TT_X(GetPrivateProfileIntW), TT_X(GetPrivateProfileIntA),
    TT_X(WritePrivateProfileStringW), TT_X(WritePrivateProfileStringA), TT_X(GetPrivateProfileSectionW), TT_X(GetPrivateProfileSectionA),
    TT_X(WritePrivateProfileSectionW), TT_X(WritePrivateProfileSectionA), TT_X(GetPrivateProfileSectionNamesW),
    TT_X(GetPrivateProfileSectionNamesA), TT_X(GetPrivateProfileStructW), TT_X(GetPrivateProfileStructA), TT_X(WritePrivateProfileStructW),
    TT_X(WritePrivateProfileStructA), TT_X(GetProfileStringW), TT_X(GetProfileStringA), TT_X(GetProfileIntW), TT_X(GetProfileIntA),
    TT_X(WriteProfileStringW), TT_X(WriteProfileStringA), TT_X(GetProfileSectionW), TT_X(GetProfileSectionA), TT_X(WriteProfileSectionW),
    TT_X(WriteProfileSectionA), TT_X(GetVolumeInformationA), TT_X(VerifyVersionInfoA))
