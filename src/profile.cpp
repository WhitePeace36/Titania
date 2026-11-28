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
 *   - the file keeps its encoding (ANSI/UTF-8, UTF-8 with BOM, UTF-16LE with BOM), comments and
 *     layout; new files are written as ANSI (UTF-8) text with CRLF line ends;
 *   - Struct values are hex bytes followed by a checksum byte (the sum of the bytes).
 * Parsed files are cached per path and revalidated by size and mtime.
 */
#include "titania.h"
#include <sys/stat.h>
#include <wctype.h>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

typedef std::u16string ws;

namespace {
enum enc { ENC_ANSI, ENC_UTF8_BOM, ENC_UTF16 };
struct ini_line { ws raw; int kind; ws name, value; };   /* kind: 0 other, 1 [section], 2 key=value */
struct ini_file { std::vector<ini_line> lines; enc encoding = ENC_ANSI; off_t size = -1; time_t mtime = 0; long mtime_ns = 0; bool exists = false; };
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
    for (size_t i = 0; i < a.size(); i++) if (towlower(a[i]) != towlower(b[i])) return false;
    return true;
}
static ws from_w(const WCHAR *s) { return s ? ws((const char16_t *)s) : ws(); }
static ws from_a(const char *s) { if (!s) return ws(); WCHAR *w = tt_u2w(s, -1); ws r((const char16_t *)w); free(w); return r; }

/* Windows path of the file -> host path */
static std::string host_path(const ws &name)
{
    ws full = name;
    if (name.find_first_of(u"\\/:") == ws::npos) full = u"C:\\windows\\" + name;
    else {
        typedef DWORD (WINAPI *gfpn_t)(LPCWSTR, DWORD, LPWSTR, LPWSTR *);
        static gfpn_t gfpn; if (!gfpn) gfpn = (gfpn_t)tt_builtin_lookup("kernel32", "GetFullPathNameW");
        WCHAR buf[1024];
        DWORD n = gfpn ? gfpn((LPCWSTR)name.c_str(), 1024, buf, nullptr) : 0;
        if (n && n < 1024) full = ws((const char16_t *)buf, n);
    }
    tt::U8 u((const WCHAR *)full.c_str());
    char *p = tt_win_to_unix(u.c_str());
    std::string r = p ? p : "";
    free(p);
    return r;
}

static void parse(ini_file &f, const ws &text)
{
    f.lines.clear();
    size_t i = 0;
    while (i <= text.size()) {
        size_t e = text.find(u'\n', i);
        if (e == ws::npos) e = text.size();
        ws raw = text.substr(i, e - i);
        if (!raw.empty() && raw.back() == u'\r') raw.pop_back();
        if (e == text.size() && raw.empty()) break;
        ini_line l{ raw, 0, {}, {} };
        ws t = trim(raw);
        if (!t.empty() && t[0] == u'[') {
            size_t close = t.find(u']');
            l.kind = 1; l.name = trim(t.substr(1, close == ws::npos ? ws::npos : close - 1));
        } else if (!t.empty() && t[0] != u';') {
            size_t eq = t.find(u'=');
            l.kind = 2;
            l.name = trim(eq == ws::npos ? t : t.substr(0, eq));
            l.value = eq == ws::npos ? ws() : trim(t.substr(eq + 1));
        }
        f.lines.push_back(l);
        i = e + 1;
    }
}
static ini_file &load(const std::string &path)
{
    ini_file &f = ini_cache[path];
    struct stat st;
    if (stat(path.c_str(), &st)) { f = ini_file(); return f; }
    if (f.exists && f.size == st.st_size && f.mtime == st.st_mtim.tv_sec && f.mtime_ns == st.st_mtim.tv_nsec) return f;
    std::string data;
    if (FILE *fp = fopen(path.c_str(), "rb")) {
        char buf[65536]; size_t n;
        while ((n = fread(buf, 1, sizeof buf, fp)) > 0) data.append(buf, n);
        fclose(fp);
    }
    ws text;
    f.encoding = ENC_ANSI;
    if (data.size() >= 2 && (unsigned char)data[0] == 0xFF && (unsigned char)data[1] == 0xFE) {
        f.encoding = ENC_UTF16;
        text.assign((const char16_t *)(data.data() + 2), (data.size() - 2) / 2);
    } else {
        size_t off = 0;
        if (data.size() >= 3 && (unsigned char)data[0] == 0xEF && (unsigned char)data[1] == 0xBB && (unsigned char)data[2] == 0xBF) { f.encoding = ENC_UTF8_BOM; off = 3; }
        WCHAR *w = tt_u2w(data.c_str() + off, (int)(data.size() - off));
        text = (const char16_t *)w;
        free(w);
    }
    parse(f, text);
    f.exists = true; f.size = st.st_size; f.mtime = st.st_mtim.tv_sec; f.mtime_ns = st.st_mtim.tv_nsec;
    return f;
}
static bool save(const std::string &path, ini_file &f)
{
    ws text;
    for (auto &l : f.lines) { text += l.raw; text += u"\r\n"; }
    std::string out;
    if (f.encoding == ENC_UTF16) { out = "\xFF\xFE"; out.append((const char *)text.data(), text.size() * 2); }
    else {
        if (f.encoding == ENC_UTF8_BOM) out = "\xEF\xBB\xBF";
        char *u = tt_w2u((const WCHAR *)text.c_str(), (int)text.size());
        out += u;
        free(u);
    }
    FILE *fp = fopen(path.c_str(), "wb");
    if (!fp) { tt_set_last_error(ERROR_ACCESS_DENIED); return false; }
    bool ok = fwrite(out.data(), 1, out.size(), fp) == out.size();
    ok = !fclose(fp) && ok;
    f.exists = false;   /* re-read (and re-stat) on next access */
    return ok;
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
static ws unquote(const ws &v)
{
    if (v.size() >= 2 && (v[0] == u'"' || v[0] == u'\'') && v.back() == v[0]) return v.substr(1, v.size() - 2);
    return v;
}

/* copy a list (NUL-separated, double NUL); returns chars without the final NUL, size - 2 if truncated */
static DWORD copy_list(const std::vector<ws> &items, ws *out, DWORD size)
{
    ws all;
    for (auto &s : items) { all += s; all += u'\0'; }
    if (size < 2) { out->assign(size ? 1 : 0, u'\0'); return 0; }
    if (all.size() + 1 > size) {
        ws t = all.substr(0, size - 2); t += u'\0'; t += u'\0';
        *out = t; return size - 2;
    }
    *out = all + u'\0';
    return (DWORD)all.size();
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
    std::string path = host_path(file);
    ini_file &f = load(path);
    if (!sec) {
        std::vector<ws> names;
        for (auto &ln : f.lines) if (ln.kind == 1) names.push_back(ln.name);
        return copy_list(names, out, size);
    }
    int b, e; section_range(f, *sec, &b, &e);
    if (!key) {
        std::vector<ws> keys;
        if (b >= 0) for (int i = b; i < e; i++) if (f.lines[i].kind == 2) keys.push_back(f.lines[i].name);
        return copy_list(keys, out, size);
    }
    if (b >= 0) for (int i = b; i < e; i++)
        if (f.lines[i].kind == 2 && ieq(f.lines[i].name, *key)) return copy_value(unquote(f.lines[i].value), out, size);
    ws d = def ? *def : ws();
    while (!d.empty() && (d.back() == u' ' || d.back() == u'\t')) d.pop_back();
    tt_set_last_error(ERROR_FILE_NOT_FOUND);
    return copy_value(d, out, size);
}
static BOOL write_string(const ws *sec, const ws *key, const ws *val, const ws &file)
{
    if (!sec) return TRUE;   /* flush the (write-through) cache */
    std::lock_guard<std::mutex> l(ini_lock);
    std::string path = host_path(file);
    ini_file &f = load(path);
    int b, e; section_range(f, *sec, &b, &e);
    if (!key) {   /* delete the section */
        if (b < 0) return TRUE;
        f.lines.erase(f.lines.begin() + (b - 1), f.lines.begin() + e);
        return save(path, f);
    }
    if (b >= 0) {
        for (int i = b; i < e; i++) {
            if (f.lines[i].kind != 2 || !ieq(f.lines[i].name, *key)) continue;
            if (!val) f.lines.erase(f.lines.begin() + i);
            else { f.lines[i].value = *val; f.lines[i].raw = f.lines[i].name + u"=" + *val; }
            return save(path, f);
        }
        if (!val) return TRUE;
        int at = e;
        while (at > b && trim(f.lines[at - 1].raw).empty()) at--;   /* before trailing blank lines */
        f.lines.insert(f.lines.begin() + at, ini_line{ *key + u"=" + *val, 2, *key, *val });
        return save(path, f);
    }
    if (!val) return TRUE;
    if (!f.lines.empty() && !trim(f.lines.back().raw).empty()) f.lines.push_back(ini_line{ u"", 0, {}, {} });
    f.lines.push_back(ini_line{ u"[" + *sec + u"]", 1, *sec, {} });
    f.lines.push_back(ini_line{ *key + u"=" + *val, 2, *key, *val });
    return save(path, f);
}
static DWORD get_section(const ws &sec, ws *out, DWORD size, const ws &file)
{
    std::lock_guard<std::mutex> l(ini_lock);
    std::string path = host_path(file);
    ini_file &f = load(path);
    int b, e; section_range(f, sec, &b, &e);
    std::vector<ws> items;
    if (b >= 0) for (int i = b; i < e; i++) {
        if (f.lines[i].kind == 2) items.push_back(f.lines[i].value.empty() && f.lines[i].raw.find(u'=') == ws::npos ? f.lines[i].name : f.lines[i].name + u"=" + f.lines[i].value);
    }
    return copy_list(items, out, size);
}
static BOOL write_section(const ws &sec, const WCHAR *list, const ws &file)
{
    std::lock_guard<std::mutex> l(ini_lock);
    std::string path = host_path(file);
    ini_file &f = load(path);
    int b, e; section_range(f, sec, &b, &e);
    if (b >= 0) f.lines.erase(f.lines.begin() + (b - 1), f.lines.begin() + e);
    if (!list) return save(path, f);
    int at = b >= 0 ? b - 1 : (int)f.lines.size();
    if (b < 0 && !f.lines.empty() && !trim(f.lines.back().raw).empty()) { f.lines.push_back(ini_line{ u"", 0, {}, {} }); at++; }
    std::vector<ini_line> add{ ini_line{ u"[" + sec + u"]", 1, sec, {} } };
    for (const WCHAR *p = list; *p; p += tt_wcslen(p) + 1) {
        ws t = trim(from_w(p));
        size_t eq = t.find(u'=');
        add.push_back(ini_line{ t, 2, trim(eq == ws::npos ? t : t.substr(0, eq)), eq == ws::npos ? ws() : trim(t.substr(eq + 1)) });
    }
    f.lines.insert(f.lines.begin() + at, add.begin(), add.end());
    return save(path, f);
}
static UINT to_int(const ws &v, int def, bool found)
{
    if (!found) return (UINT)def;
    long long n = 0; size_t i = 0; bool neg = false;
    if (i < v.size() && (v[i] == u'-' || v[i] == u'+')) neg = v[i++] == u'-';
    if (i + 1 < v.size() && v[i] == u'0' && (v[i + 1] == u'x' || v[i + 1] == u'X')) {
        for (i += 2; i < v.size() && iswxdigit(v[i]); i++) n = n * 16 + (iswdigit(v[i]) ? v[i] - u'0' : (towlower(v[i]) - u'a' + 10));
    } else for (; i < v.size() && v[i] >= u'0' && v[i] <= u'9'; i++) n = n * 10 + (v[i] - u'0');
    return (UINT)(neg ? -n : n);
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
    if (!sec || !key) return (UINT)def;
    ws s = from_w(sec), k = from_w(key), out;
    tt_set_last_error(0);
    DWORD n = get_string(&s, &k, nullptr, &out, 1024, file ? from_w(file) : u"win.ini");
    bool found = tt_get_last_error() != ERROR_FILE_NOT_FOUND;
    return to_int(out.substr(0, n), def, found);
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
    if (!sec) return TRUE;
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

/* ------------------------------------------------------------------ exports: ANSI (UTF-8 here, like the other A functions) */

/* convert a UTF-16 result (possibly a double-NUL list) into the caller's char buffer; same return rules */
static DWORD put_a(const ws &out, DWORD wret, char *buf, DWORD size, bool list)
{
    if (!buf || !size) return 0;
    std::string s;
    for (size_t i = 0; i < out.size();) {   /* segment by NULs */
        size_t e = out.find(u'\0', i); if (e == ws::npos) e = out.size();
        char *u = tt_w2u((const WCHAR *)out.data() + i, (int)(e - i));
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
    DWORD r = get_string(sec ? &s : nullptr, key ? &k : nullptr, def ? &d : nullptr, &out, size * 4 + 2, file ? from_a(file) : u"win.ini");
    return put_a(out, r, buf, size, !sec || !key);
}
static WINAPI UINT tt_GetPrivateProfileIntA(LPCSTR sec, LPCSTR key, INT def, LPCSTR file)
{
    if (!sec || !key) return (UINT)def;
    ws s = from_a(sec), k = from_a(key), f = file ? from_a(file) : ws(u"win.ini");
    return tt_GetPrivateProfileIntW((LPCWSTR)s.c_str(), (LPCWSTR)k.c_str(), def, (LPCWSTR)f.c_str());
}
static WINAPI BOOL tt_WritePrivateProfileStringA(LPCSTR sec, LPCSTR key, LPCSTR val, LPCSTR file)
{
    ws s = from_a(sec), k = from_a(key), v = from_a(val);
    return write_string(sec ? &s : nullptr, key ? &k : nullptr, val ? &v : nullptr, file ? from_a(file) : u"win.ini");
}
static WINAPI DWORD tt_GetPrivateProfileSectionA(LPCSTR sec, LPSTR buf, DWORD size, LPCSTR file)
{
    if (!sec || !buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    ws out; DWORD r = get_section(from_a(sec), &out, size * 4 + 2, file ? from_a(file) : u"win.ini");
    return put_a(out, r, buf, size, true);
}
static WINAPI BOOL tt_WritePrivateProfileSectionA(LPCSTR sec, LPCSTR list, LPCSTR file)
{
    if (!sec) return TRUE;
    if (!list) return write_section(from_a(sec), nullptr, file ? from_a(file) : u"win.ini");
    ws w;
    for (const char *p = list; *p; p += strlen(p) + 1) { w += from_a(p); w += u'\0'; }
    w += u'\0';
    return write_section(from_a(sec), (const WCHAR *)w.c_str(), file ? from_a(file) : u"win.ini");
}
static WINAPI DWORD tt_GetPrivateProfileSectionNamesA(LPSTR buf, DWORD size, LPCSTR file)
{
    if (!buf) return 0;
    ws out; DWORD r = get_string(nullptr, nullptr, nullptr, &out, size * 4 + 2, file ? from_a(file) : u"win.ini");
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
    if (name && nl) { char *u = tt_w2u(wn, -1); snprintf(name, nl, "%s", u); free(u); }
    if (fs && fl) { char *u = tt_w2u(wf, -1); snprintf(fs, fl, "%s", u); free(u); }
    return TRUE;
}
/* GlobalAlloc memory is fixed here (GlobalLock returns the handle), so the handle is the pointer */
static WINAPI void *tt_GlobalHandle(const void *p) { if (!p) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; } return (void *)p; }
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
    TT_X(WriteProfileSectionA), TT_X(GetVolumeInformationA), TT_X(GlobalHandle), TT_X(VerifyVersionInfoA))
