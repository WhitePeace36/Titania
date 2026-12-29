/*
 * reg.exe (builtin program, src/builtin_programs.cpp; system32 and SysWOW64): Windows' registry console tool.
 *   reg query  KEY [/v [ValueName] | /ve] [/s] [/f DATA [/k] [/d] [/c] [/e]] [/reg:32 | /reg:64]
 *   reg add    KEY [/v NAME | /ve] [/t TYPE] [/s SEPARATOR] [/d DATA] [/f] [/reg:32 | /reg:64]
 *   reg delete KEY [/v NAME | /ve | /va] [/f] [/reg:32 | /reg:64]
 *   reg copy   KEY1 KEY2 [/s] [/f] [/reg:32 | /reg:64]
 *   reg import FILE [/reg:32 | /reg:64]
 *   reg export KEY FILE [/y] [/reg:32 | /reg:64]
 *   reg restore KEY FILE [/reg:32 | /reg:64]
 *   reg load KEY FILE [/reg:32 | /reg:64]
 *   reg unload KEY [/reg:32 | /reg:64]
 *   reg compare KEY1 KEY2 [/v NAME | /ve] [/s] [/oa | /od | /os | /on] [/reg:32 | /reg:64]
 *   reg flags KEY [QUERY | SET [DONT_VIRTUALIZE] [DONT_SILENT_FAIL] [RECURSE_FLAG]] [/reg:32 | /reg:64]
 * KEY is ROOT\path with ROOT one of HKLM, HKCU, HKCR, HKU, HKCC or their full names; remote keys (\\machine\...) are
 * not supported. Without /f (/y) a change to something that exists asks on the console (Yes/No; end of input is No).
 * Output, messages and exit codes are Windows': 0 done (also when the user declined), 1 an error (compare: 0 identical,
 * 2 different, 1 error). query /t, /z, /se and save are not implemented: they print an error and exit 1.
 */
#include "cli_internal.h"
#include "util/reg_walk.h"
#include "util/stack_room.h"
#include "util/try_alloc.h"
#include <algorithm>
#include <string.h>
#include <string_view>

namespace cli {
namespace {

ws op_name;   /* "ADD", ... for the usage hint */

int syntax(const ws &extra = ws())
{
    err(u"ERROR: Invalid syntax." + extra + u"\nType \"REG " + op_name + u" /?\" for usage.\n");
    return 1;
}
int not_found() { err(u"ERROR: The system was unable to find the specified registry key or value.\n"); return 1; }
int denied() { err(u"ERROR: Access is denied.\n"); return 1; }
/* why a key named on the command line was not opened */
int not_opened(LONG r) { return r == 5 /* ERROR_ACCESS_DENIED */ ? denied() : not_found(); }
int done() { out(u"The operation completed successfully.\n"); return 0; }

/* a question ending in "(Yes/No)?" on the console: true for yes; the end of input is no */
bool ask(const ws &q)
{
    HANDLE in = GetStdHandle_()((DWORD)-10);
    for (;;) {
        out(q + u" ");
        std::string line;
        char c; DWORD n;
        bool eof = true;
        while (ReadFile_()(in, &c, 1, &n, nullptr) && n) { eof = false; if (c == '\n') break; line += c; }
        size_t i = line.find_first_not_of(" \t\r");
        if (i != std::string::npos && (line[i] == 'y' || line[i] == 'Y')) return true;
        if (i != std::string::npos && (line[i] == 'n' || line[i] == 'N')) return false;
        if (eof) { out(u"\n"); return false; }
    }
}
int canceled() { out(u"The operation was canceled by the user.\n"); return 0; }

struct Key { HANDLE root = nullptr; ws full, rest; ws display() const { return rest.empty() ? full : full + u"\\" + rest; } };
bool parse_key(const ws &arg, Key &k)
{
    if (arg.size() >= 2 && arg[0] == '\\' && arg[1] == '\\') return false;   /* remote */
    /* Windows reg.exe rejects trailing '\' directly after root (HKCU\) and double trailing '\\' */
    if (!arg.empty() && arg.back() == '\\') {
        if (arg.size() >= 2 && arg[arg.size() - 2] == '\\') return false;
        if (arg.find('\\') == arg.size() - 1) return false;
    }
    k.root = parse_root(arg, true, &k.full, &k.rest);
    return k.root != nullptr;
}
int bad_key() { err(u"ERROR: Invalid key name.\nType \"REG " + op_name + u" /?\" for usage.\n"); return 1; }

bool is_opt(const ws &a) { return !a.empty() && (a[0] == '/' || a[0] == '-'); }
bool opt(const ws &a, const char16_t *o) { return is_opt(a) && ieq(a.substr(1), o); }

/* /reg:32 and /reg:64, each at most once and not both; false: invalid syntax */
bool view_opt(const ws &a, DWORD &sam, bool &bad)
{
    DWORD f = opt(a, u"reg:32") ? (DWORD)K_WOW64_32 : opt(a, u"reg:64") ? (DWORD)K_WOW64_64 : 0;
    if (!f) return false;
    if (sam) bad = true;
    sam |= f;
    return true;
}

const char16_t *type_name(DWORD t)
{
    switch (t) {
    case 0: return u"REG_NONE"; case R_SZ: return u"REG_SZ"; case R_EXPAND_SZ: return u"REG_EXPAND_SZ";
    case R_BINARY: return u"REG_BINARY"; case R_DWORD: return u"REG_DWORD"; case R_DWORD_BE: return u"REG_DWORD_BIG_ENDIAN";
    case R_LINK: return u"REG_LINK"; case R_MULTI_SZ: return u"REG_MULTI_SZ"; case R_QWORD: return u"REG_QWORD";
    default: return nullptr;
    }
}

ws format_data(DWORD type, const std::vector<BYTE> &d)
{
    ws r;
    switch (type) {
    case R_SZ: case R_EXPAND_SZ: {
        const char16_t *p = (const char16_t *)d.data();
        size_t n = d.size() / 2, len = 0;
        while (len < n && p[len]) len++;
        if (tt::try_str_reserve(r, len)) r.assign(p, len);
        return r;
    }
    case R_MULTI_SZ: {
        const char16_t *p = (const char16_t *)d.data();
        size_t n = d.size() / 2;
        while (n > 0 && p[n - 1] == 0) n--;
        size_t out_len = n;
        for (size_t i = 0; i < n; i++) if (!p[i]) out_len++;
        if (tt::try_str_reserve(r, out_len)) {
            for (size_t i = 0; i < n; i++) { if (p[i]) r += p[i]; else r += u"\\0"; }
        }
        return r;
    }
    case R_DWORD: case R_DWORD_BE:
        if (d.size() == 4) {
            uint32_t v = *(const uint32_t *)d.data();
            if (type == R_DWORD_BE) v = __builtin_bswap32(v);
            return u"0x" + num(v, true);
        }
        break;
    case R_QWORD:
        if (d.size() == 8) return u"0x" + num(*(const uint64_t *)d.data(), true);
        break;
    }
    static const char hx[] = "0123456789ABCDEF";
    size_t out_len = 0;
    if (!__builtin_mul_overflow(d.size(), (size_t)2, &out_len) && tt::try_str_reserve(r, out_len)) {
        for (BYTE b : d) { r += (char16_t)hx[b >> 4]; r += (char16_t)hx[b & 15]; }
    }
    return r;
}

void print_value_formatted(const ws &name, DWORD type, const ws &formatted)
{
    const char16_t *tn = type_name(type);
    out(u"    " + (name.empty() ? ws(u"(Default)") : name) + u"    " + (tn ? ws(tn) : u"0x" + num(type, true)) + u"    " + formatted + u"\n");
}

void print_value(const ws &name, DWORD type, const std::vector<BYTE> &d)
{
    print_value_formatted(name, type, format_data(type, d));
}

bool get_value(HANDLE k, const ws *name, DWORD &type, std::vector<BYTE> &d)
{
    d.resize(256);
    for (;;) {
        DWORD l = (DWORD)d.size();
        LONG r = RegQueryValueExW_()(k, name ? W(*name) : nullptr, nullptr, &type, d.data(), &l);
        if (r == 234) { d.resize(l); continue; }
        if (r) return false;
        d.resize(l);
        return true;
    }
}

/* ---------------------------------------------------------------- query */

bool is_link(HANDLE k, const ws &s, DWORD sam)
{
    HANDLE c; DWORD t; std::vector<BYTE> d; const ws name = u"SymbolicLinkValue";
    if (RegOpenKeyExW_()(k, W(s), 8 /* REG_OPTION_OPEN_LINK */, K_READ | sam, &c)) return false;
    const bool link = get_value(c, &name, t, d) && t == 6 /* REG_LINK */;
    RegCloseKey_()(c);
    return link;
}
/* 0 or why k cannot be read; a key below it that may not be opened, whose name is cut at a NUL, or a link that leads nowhere: its name only
 * (Win11 26100). A link back to a key that this is in as well: Windows never ends there */
LONG query_all(HANDLE k, const ws &path, bool recurse, bool nested, DWORD sam, const tt_reg_level &at)
{
    std::vector<tt_reg_item> vs;
    std::vector<ws> subs;
    LONG r = tt_reg_list_values(k, vs);
    if (!r) r = tt_reg_list_keys(k, subs);
    if (r) return r;
    if (!vs.empty() || nested) out(path + u"\n");
    for (const tt_reg_item &v : vs) print_value(v.name, v.type, v.data);
    if (!vs.empty() || nested) out(u"\n");
    for (const ws &name : subs) {
        const ws s = tt_reg_walk_name(name), p = path + u"\\" + name.c_str();
        if (!recurse) { out(p + u"\n"); continue; }
        HANDLE c;
        if ((r = RegOpenKeyExW_()(k, W(s), 0, K_READ | sam, &c))) {
            if (!tt_reg_gone(r) || s != name || is_link(k, s, sam)) out(p + (r == 2 ? u"\n" : u"\n\n"));   /* 2: q1440.nul.reg_query_s.NUL_in_the_middle */
            continue;
        }
        const tt_reg_level below(c, &at);
        if (below.again()) out(p + u"\n");
        else query_all(c, p, true, true, sam, below);
        RegCloseKey_()(c);
    }
    return 0;
}

unsigned query_value(HANDLE k, const ws &path, const ws *name, bool recurse, DWORD sam, const tt_reg_level &at)
{
    unsigned found = 0;
    DWORD type; std::vector<BYTE> d;
    if (get_value(k, name, type, d)) {
        out(path + u"\n");
        print_value(name ? *name : ws(), type, d);
        out(u"\n");
        found++;
    }
    if (!recurse) return found;
    std::vector<ws> subs;
    tt_reg_list_keys(k, subs);
    for (const ws &s : subs) {
        HANDLE c;
        if (RegOpenKeyExW_()(k, W(tt_reg_walk_name(s)), 0, K_READ | sam, &c)) continue;
        const tt_reg_level below(c, &at);
        if (!below.again()) found += query_value(c, path + u"\\" + s.c_str(), name, true, sam, below);
        RegCloseKey_()(c);
    }
    return found;
}

bool match_find(std::u16string_view text, std::u16string_view pat, bool cs, bool exact)
{
    auto eq = [cs](char16_t a, char16_t b) { return cs ? a == b : lc(a) == lc(b); };
    if (exact) {
        if (text.size() != pat.size()) return false;
        for (size_t i = 0; i < text.size(); i++) if (!eq(text[i], pat[i])) return false;
        return true;
    }
    while (!pat.empty() && pat.front() == u'*') pat.remove_prefix(1);
    while (!pat.empty() && pat.back() == u'*') pat.remove_suffix(1);
    if (pat.empty()) return true;
    /* Virtual leading '*' (star_pi = 0) gives unanchored O(N*M) wildcard search with zero allocations */
    size_t ti = 0, pi = 0, star_pi = 0, match = 0;
    while (ti < text.size()) {
        if (pat[pi] == u'*') {
            while (pi < pat.size() && pat[pi] == u'*') pi++;
            if (pi == pat.size()) return true;
            star_pi = pi;
            match = ti;
        } else if (pat[pi] == u'?' || eq(text[ti], pat[pi])) {
            ti++; pi++;
            if (pi == pat.size()) return true;
        } else {
            pi = star_pi;
            ti = ++match;
        }
    }
    return false;
}

struct QueryFind {
    ws pat;
    bool in_keys = false, in_vals = false, in_data = false;
    bool cs = false, exact = false, recurse = false;
    DWORD sam = 0;
};

LONG query_find(HANDLE k, const ws &path, bool key_matched, const QueryFind &q, const tt_reg_level &at, unsigned &found)
{
    auto emit_key = [&]() {
        if (key_matched) { out(path + u"\n"); found++; }
    };
    if (tt_stack_ends(32768)) { emit_key(); return 0; }
    std::vector<tt_reg_item> vs;
    std::vector<ws> subs;
    if (q.in_vals || q.in_data) {
        LONG r = tt_reg_list_values(k, vs);
        if (r) { emit_key(); return r; }
    }
    if (q.recurse || q.in_keys) {
        LONG r = tt_reg_list_keys(k, subs);
        if (r) { emit_key(); return r; }
    }
    if (key_matched) found++;
    bool printed_header = false;
    for (const tt_reg_item &v : vs) {
        bool hit = q.in_vals && match_find(v.name, q.pat, q.cs, q.exact);
        ws formatted;
        bool have_fmt = false;
        if (!hit && q.in_data) {
            formatted = format_data(v.type, v.data);
            have_fmt = true;
            hit = match_find(formatted, q.pat, q.cs, q.exact);
        }
        if (hit) {
            if (!printed_header) { out(path + u"\n"); printed_header = true; }
            if (!have_fmt) formatted = format_data(v.type, v.data);
            print_value_formatted(v.name, v.type, formatted);
            found++;
        }
    }
    if (printed_header) out(u"\n");
    else if (key_matched) out(path + u"\n");
    std::vector<tt_reg_item>().swap(vs);
    for (const ws &name : subs) {
        const ws s = tt_reg_walk_name(name), p = path + u"\\" + name.c_str();
        const std::u16string_view leaf(name.data(), std::min(name.find(u'\0'), name.size()));
        const bool km = q.in_keys && match_find(leaf, q.pat, q.cs, q.exact);
        if (!q.recurse) {
            if (km) { out(p + u"\n"); found++; }
            continue;
        }
        HANDLE c;
        if (RegOpenKeyExW_()(k, W(s), 0, K_READ | q.sam, &c)) {
            if (km) { out(p + u"\n"); found++; }
            continue;
        }
        const tt_reg_level below(c, &at);
        if (below.again() || tt_stack_ends(32768)) {
            if (km) { out(p + u"\n"); found++; }
        } else {
            query_find(c, p, km, q, below, found);
        }
        RegCloseKey_()(c);
    }
    return 0;
}

bool is_query_opt(const ws &a)
{
    return opt(a, u"v") || opt(a, u"ve") || opt(a, u"s") || opt(a, u"f") || opt(a, u"k") ||
           opt(a, u"d") || opt(a, u"c") || opt(a, u"e") || opt(a, u"t") || opt(a, u"z") ||
           opt(a, u"se") || opt(a, u"reg:32") || opt(a, u"reg:64");
}

int reg_query(const std::vector<ws> &a)
{
    if (a.size() < 3) return syntax();
    Key key;
    if (!parse_key(a[2], key)) return bad_key();
    bool ve = false, recurse = false, have_v = false, bare_v = false, bad = false;
    bool have_f = false, search_k = false, search_d = false, cs = false, exact = false;
    ws name, pat;
    DWORD sam = 0;
    for (size_t i = 3; i < a.size(); i++) {
        if (view_opt(a[i], sam, bad)) continue;
        if (opt(a[i], u"v")) {
            if (have_v) return syntax();
            have_v = true;
            if (i + 1 >= a.size() || is_query_opt(a[i + 1])) bare_v = true;
            else name = a[++i];
        }
        else if (opt(a[i], u"ve")) { if (ve) return syntax(); ve = true; }
        else if (opt(a[i], u"s")) { if (recurse) return syntax(); recurse = true; }
        else if (opt(a[i], u"f")) { if (have_f || i + 1 >= a.size()) return syntax(); have_f = true; pat = a[++i]; }
        else if (opt(a[i], u"k")) { if (search_k) return syntax(); search_k = true; }
        else if (opt(a[i], u"d")) { if (search_d) return syntax(); search_d = true; }
        else if (opt(a[i], u"c")) { if (cs) return syntax(); cs = true; }
        else if (opt(a[i], u"e")) { if (exact) return syntax(); exact = true; }
        else if (opt(a[i], u"t") || opt(a[i], u"z") || opt(a[i], u"se")) {
            err(u"ERROR: reg query " + a[i] + u" is not supported.\n");
            return 1;
        } else return syntax();
    }
    if (bad || (have_v && ve)) return syntax();
    if (!have_f && (bare_v || search_k || search_d || cs || exact)) return syntax();
    if (have_f && (ve || (have_v && !bare_v))) return syntax();
    HANDLE k = key.root;
    if (!key.rest.empty()) if (LONG r = RegOpenKeyExW_()(key.root, W(key.rest), 0, K_READ | sam, &k)) return not_opened(r);
    out(u"\n");
    int rc = 0;
    if (have_f) {
        QueryFind q;
        q.pat = pat;
        bool any_scope = search_k || search_d || bare_v;
        q.in_keys = any_scope ? search_k : true;
        q.in_vals = any_scope ? bare_v : true;
        q.in_data = any_scope ? search_d : true;
        q.cs = cs; q.exact = exact; q.recurse = recurse; q.sam = sam;
        unsigned n = 0;
        if (LONG r = query_find(k, key.display(), false, q, tt_reg_level(k), n); r && !tt_reg_gone(r)) rc = denied();
        else out(u"End of search: " + num(n) + u" match(es) found.\n");
    } else if (have_v || ve) {
        unsigned n = query_value(k, key.display(), have_v ? &name : nullptr, recurse, sam, tt_reg_level(k));
        if (recurse) out(u"End of search: " + num(n) + u" match(es) found.\n");
        else if (!n && have_v && !name.empty()) rc = not_found();
        else if (!n) { out(key.display() + u"\n    (Default)    REG_SZ    (value not set)\n\n"); }
    } else if (LONG r = query_all(k, key.display(), recurse, false, sam, tt_reg_level(k)); r && !tt_reg_gone(r)) rc = denied();
    if (k != key.root) RegCloseKey_()(k);
    return rc;
}

/* ---------------------------------------------------------------- add */

/* a number for /d of REG_DWORD / REG_QWORD: decimal (leading zeros allowed) or 0x hex; a minus sign only for QWORD
 * decimal numbers, as Windows' reg.exe */
bool parse_num(const ws &s, bool q, uint64_t &v)
{
    size_t i = 0;
    bool neg = false;
    if (q && i < s.size() && s[i] == '-') { neg = true; i++; }
    bool hex = s.size() > i + 1 && s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X');
    if (hex) { if (neg) return false; i += 2; }
    if (i >= s.size()) return false;
    uint64_t x = 0;
    const uint64_t lim = q ? ~0ull : 0xFFFFFFFFull;
    const unsigned base = hex ? 16 : 10;
    for (; i < s.size(); i++) {
        unsigned d;
        char16_t c = s[i];
        if (c >= '0' && c <= '9') d = c - '0';
        else if (hex && c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (hex && c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return false;
        if (x > (lim - d) / base) return false;
        x = x * base + d;
    }
    v = neg ? 0 - x : x;
    return true;
}

int reg_add(const std::vector<ws> &a)
{
    if (a.size() < 3) return syntax();
    Key key;
    if (!parse_key(a[2], key)) return bad_key();
    bool ve = false, have_v = false, have_t = false, have_s = false, have_d = false, force = false, bad = false;
    ws name, tname = u"REG_SZ", sep = u"\\0", data;
    DWORD sam = 0;
    for (size_t i = 3; i < a.size(); i++) {
        if (view_opt(a[i], sam, bad)) continue;
        bool has_next = i + 1 < a.size();
        if (opt(a[i], u"v")) { if (have_v || !has_next) return syntax(); have_v = true; name = a[++i]; }
        else if (opt(a[i], u"ve")) { if (ve) return syntax(); ve = true; }
        else if (opt(a[i], u"t")) { if (have_t || !has_next) return syntax(); have_t = true; tname = a[++i]; }
        else if (opt(a[i], u"s")) { if (have_s || !has_next) return syntax(); have_s = true; sep = a[++i]; }
        else if (opt(a[i], u"d")) { if (have_d || !has_next) return syntax(); have_d = true; data = a[++i]; }
        else if (opt(a[i], u"f")) { if (force) return syntax(); force = true; }
        else return syntax();
    }
    if (bad || (have_v && ve)) return syntax();
    DWORD type;
    if (ieq(tname, u"REG_SZ")) type = R_SZ;
    else if (ieq(tname, u"REG_EXPAND_SZ")) type = R_EXPAND_SZ;
    else if (ieq(tname, u"REG_MULTI_SZ")) type = R_MULTI_SZ;
    else if (ieq(tname, u"REG_DWORD") || ieq(tname, u"REG_DWORD_LITTLE_ENDIAN")) type = R_DWORD;
    else if (ieq(tname, u"REG_DWORD_BIG_ENDIAN")) type = R_DWORD_BE;
    else if (ieq(tname, u"REG_QWORD")) type = R_QWORD;
    else if (ieq(tname, u"REG_BINARY")) type = R_BINARY;
    else if (ieq(tname, u"REG_NONE")) type = 0;
    else { err(u"ERROR: Invalid syntax. Specify a valid value type for /t.\nType \"REG ADD /?\" for usage.\n"); return 1; }
    if (have_s && (type != R_MULTI_SZ || sep.size() != 1)) return syntax();

    std::vector<BYTE> bytes;
    auto put = [&](const void *p, size_t n) { bytes.insert(bytes.end(), (const BYTE *)p, (const BYTE *)p + n); };
    switch (type) {
    case R_DWORD: case R_DWORD_BE: case R_QWORD: {
        uint64_t v = 0;
        if ((type != R_QWORD || have_d) && !parse_num(data, type == R_QWORD, v)) return syntax(u" Specify a valid numeric value.");
        if (type == R_QWORD) put(&v, 8);
        else { uint32_t x = (uint32_t)v; put(&x, 4); }   /* Windows reg.exe stores REG_DWORD_BIG_ENDIAN in host order too */
        break;
    }
    case R_BINARY: {
        ws h = data;
        if (h.size() % 2) h.insert(h.begin(), u'0');
        for (size_t i = 0; i < h.size(); i += 2) {
            unsigned v = 0;
            for (int j = 0; j < 2; j++) {
                char16_t c = h[i + j];
                unsigned d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : 99;
                if (d == 99) return syntax(u" Specify valid hexadecimal data.");
                v = v << 4 | d;
            }
            bytes.push_back((BYTE)v);
        }
        break;
    }
    case R_MULTI_SZ: {
        /* separator: one character, or the two characters \0 (the default); no empty string but a lone trailing one */
        ws s;
        size_t step = sep.size();
        bool only_sep = data == sep;
        for (size_t i = 0; i < data.size(); ) {
            if (!data.compare(i, step, sep)) {
                if (s.empty() && !only_sep && (i == 0 || i + step < data.size())) return syntax();
                put(s.c_str(), (s.size() + 1) * 2);
                s.clear(); i += step;
                if (only_sep) break;
                continue;
            }
            s += data[i++];
        }
        if (!s.empty()) put(s.c_str(), (s.size() + 1) * 2);
        char16_t z = 0;
        put(&z, 2);
        break;
    }
    default:
        put(data.c_str(), (data.size() + 1) * 2);
    }

    HANDLE k;
    if (RegCreateKeyExW_()(key.root, W(key.rest), 0, nullptr, 0, K_ALL | sam, nullptr, &k, nullptr)) {
        err(u"ERROR: Access is denied.\n");
        return 1;
    }
    int rc = 0;
    /* Windows reg add always sets the value (default empty REG_SZ when no /v, /ve, /t, /d is given) */
    {
        DWORD t; std::vector<BYTE> old;
        if (!force && get_value(k, &name, t, old) && !ask(u"Value " + (name.empty() ? ws(u"(Default)") : name) + u" exists, overwrite(Yes/No)?")) rc = -1;
        else if (RegSetValueExW_()(k, W(name), 0, type, bytes.data(), (DWORD)bytes.size())) { err(u"ERROR: Access is denied.\n"); rc = 1; }
    }
    RegCloseKey_()(k);
    return rc < 0 ? canceled() : rc ? rc : done();
}

/* ---------------------------------------------------------------- delete */

int reg_delete(const std::vector<ws> &a)
{
    if (a.size() < 3) return syntax();
    Key key;
    if (!parse_key(a[2], key)) return bad_key();
    bool ve = false, va = false, have_v = false, force = false, bad = false;
    ws name;
    DWORD sam = 0;
    for (size_t i = 3; i < a.size(); i++) {
        if (view_opt(a[i], sam, bad)) continue;
        if (opt(a[i], u"v")) { if (have_v || i + 1 >= a.size()) return syntax(); have_v = true; name = a[++i]; }
        else if (opt(a[i], u"ve")) { if (ve) return syntax(); ve = true; }
        else if (opt(a[i], u"va")) { if (va) return syntax(); va = true; }
        else if (opt(a[i], u"f")) { if (force) return syntax(); force = true; }
        else return syntax();
    }
    if (bad || have_v + ve + va > 1) return syntax();
    if (key.rest.empty() && !(have_v || ve || va)) return bad_key();   /* a root key is never deleted */
    HANDLE k;
    if (LONG r = RegOpenKeyExW_()(key.root, W(key.rest), 0, K_ALL | sam, &k)) return not_opened(r);
    int rc = 0;
    if (!(have_v || ve || va)) {
        RegCloseKey_()(k);
        if (!force && !ask(u"Permanently delete the registry key " + key.display() + u" (Yes/No)?")) return canceled();
        size_t bs = key.rest.find_last_of(u'\\');
        HANDLE p = key.root;
        if (bs != ws::npos && RegOpenKeyExW_()(key.root, W(key.rest.substr(0, bs)), 0, K_ALL | sam, &p)) return not_found();
        bool some;
        LONG r = tt_reg_delete_listable(p, bs == ws::npos ? key.rest.c_str() : key.rest.c_str() + bs + 1, sam, &some);
        if (p != key.root) RegCloseKey_()(p);
        if (r && some) { err(u"ERROR: Delete request is partially completed.\n"); return 1; }
        return !r || tt_reg_gone(r) ? done() : denied();
    }
    if (va) {
        if (!force && !ask(u"Delete all values under the registry key " + key.display() + u" (Yes/No)?")) rc = -1;
        else {
            std::vector<tt_reg_item> vs;
            tt_reg_list_values(k, vs);
            for (const tt_reg_item &v : vs) RegDeleteValueW_()(k, W(v.name));
        }
    } else {
        DWORD t; std::vector<BYTE> d;
        if (!get_value(k, &name, t, d)) { RegCloseKey_()(k); return not_found(); }
        if (!force && !ask(u"Delete the registry value " + (name.empty() ? ws(u"(Default)") : name) + u" (Yes/No)?")) rc = -1;
        else if (RegDeleteValueW_()(k, W(name))) { err(u"ERROR: Access is denied.\n"); rc = 1; }
    }
    RegCloseKey_()(k);
    return rc < 0 ? canceled() : rc ? rc : done();
}

/* ---------------------------------------------------------------- copy, import, export */

const LONG TOO_DEEP = 206;   /* ERROR_FILENAME_EXCED_RANGE: the registry's 512 levels are full */
/* false: something is missing; why: the error that ended the copy, 0: a key or value could not be written. A link that leads back to a key
 * that this is in is followed until the levels are full, and then the rest is copied (q1440.regdel.reg_copy.link_to_the_tree_itself).
 * round: 1 that has happened: no link leads back any more, so that this ends when there are two of them (Windows does not), 2 one was left out */
bool copy_key(HANDLE from, HANDLE to, bool recurse, bool force, DWORD sam, bool &canceled_any, LONG &why, const tt_reg_level &at, int &round)
{
    std::vector<tt_reg_item> vs;
    std::vector<ws> subs;
    why = tt_reg_list_values(from, vs);
    if (!why && recurse) why = tt_reg_list_keys(from, subs);
    if (tt_reg_gone(why)) { why = 0; return true; }   /* deleted just now */
    if (why) return false;
    bool ok = true;
    for (const tt_reg_item &v : vs) {
        DWORD t; std::vector<BYTE> d;
        if (!force && get_value(to, &v.name, t, d) && !ask(u"Value " + (v.name.empty() ? ws(u"(Default)") : v.name) + u" exists, overwrite(Yes/No)?")) { canceled_any = true; continue; }
        if (RegSetValueExW_()(to, W(v.name), 0, v.type, v.data.data(), (DWORD)v.data.size())) ok = false;
    }
    for (const ws &name : subs) {
        const ws s = tt_reg_walk_name(name);
        HANDLE c, dst;
        if (LONG r = RegOpenKeyExW_()(from, W(s), 0, K_READ | sam, &c)) {
            if (tt_reg_gone(r) && s == name && !is_link(from, s, sam)) continue;   /* deleted just now */
            why = ok ? r : 0;
            return false;   /* the copy ends here (Win11 26100, q1440.regdel.reg_copy.*) */
        }
        const tt_reg_level below(c, &at);
        if (round && below.again()) { round = 2; RegCloseKey_()(c); continue; }
        if (LONG r = RegCreateKeyExW_()(to, W(s), 0, nullptr, 0, K_ALL | sam, nullptr, &dst, nullptr)) {
            RegCloseKey_()(c);
            if (r == TOO_DEEP) round = std::max(round, 1);
            /* (a copy that grows in what it copies: no going on) */
            why = r == TOO_DEEP && (ok || why) && !at.holds(tt_reg_level(to)) ? r : 0;
            ok = false;
            continue;
        }
        bool all = copy_key(c, dst, true, force, sam, canceled_any, why, below, round);
        RegCloseKey_()(dst); RegCloseKey_()(c);
        /* ... but behind a link only what is there (refused_key_outside_behind_the_link) */
        if (!all && !(why && is_link(from, s, sam))) return false;
        why = 0;
    }
    return ok;
}

int reg_copy(const std::vector<ws> &a)
{
    if (a.size() < 4) return syntax();
    Key src, dst;
    if (!parse_key(a[2], src) || !parse_key(a[3], dst)) return bad_key();
    bool recurse = false, force = false, bad = false;
    DWORD sam = 0;
    for (size_t i = 4; i < a.size(); i++) {
        if (view_opt(a[i], sam, bad)) continue;
        if (opt(a[i], u"s")) { if (recurse) return syntax(); recurse = true; }
        else if (opt(a[i], u"f")) { if (force) return syntax(); force = true; }
        else return syntax();
    }
    if (bad) return syntax();
    /* the same key, or with /s a destination inside the source (bug: it was created there, then copied into itself
     * without end) */
    bool inside = recurse && (src.rest.empty() || (dst.rest.size() > src.rest.size() && dst.rest[src.rest.size()] == '\\' &&
                                                   ieq(dst.rest.substr(0, src.rest.size()), src.rest)));
    if (src.root == dst.root && (ieq(src.rest, dst.rest) || inside)) { err(u"ERROR: The source and destination keys cannot be the same.\n"); return 1; }
    HANDLE from, to;
    if (LONG r = RegOpenKeyExW_()(src.root, W(src.rest), 0, K_READ | sam, &from)) return not_opened(r);
    if (RegCreateKeyExW_()(dst.root, W(dst.rest), 0, nullptr, 0, K_ALL | sam, nullptr, &to, nullptr)) { RegCloseKey_()(from); err(u"ERROR: Access is denied.\n"); return 1; }
    bool cancel = false;
    LONG why = 0;
    int round = 0;
    bool ok = copy_key(from, to, recurse, force, sam, cancel, why, tt_reg_level(from), round) && round < 2;
    RegCloseKey_()(to); RegCloseKey_()(from);
    return ok ? done() : not_opened(why && why != TOO_DEEP ? why : 5);
}

int reg_import_cmd(const std::vector<ws> &a)
{
    if (a.size() < 3) return syntax();
    DWORD sam = 0;
    bool bad = false;
    for (size_t i = 3; i < a.size(); i++) if (!view_opt(a[i], sam, bad)) return syntax();
    if (bad) return syntax();
    ws text;
    if (!read_text_file(a[2], text)) { err(u"ERROR: Error opening the file. There may be a disk or file system error.\n"); return 1; }
    RegImport ri;
    ri.sam = sam;
    if (!reg_import(text, ri) || ri.keys_failed) { err(u"ERROR: Error accessing the registry.\n"); return 1; }
    return done();
}

int reg_export_cmd(const std::vector<ws> &a)
{
    if (a.size() < 4) return syntax();
    Key key;
    if (!parse_key(a[2], key)) return bad_key();
    bool yes = false, bad = false;
    DWORD sam = 0;
    for (size_t i = 4; i < a.size(); i++) {
        if (view_opt(a[i], sam, bad)) continue;
        if (opt(a[i], u"y")) { if (yes) return syntax(); yes = true; }
        else return syntax();
    }
    if (bad) return syntax();
    ws text;
    if (LONG r = reg_export(key.display(), true, sam, text)) return not_opened(r);
    HANDLE f = CreateFileW_()(W(a[3]), 0x80000000, 3, nullptr, 3, 0, nullptr);
    if (f != (HANDLE)(LONG_PTR)-1) {
        CloseHandle_()(f);
        if (!yes && !ask(u"File " + a[3] + u" already exists. Overwrite (Yes/No)?")) return canceled();
    }
    if (!write_text_file(a[3], text, true)) { err(u"ERROR: Error opening the file. There may be a disk or file system error.\n"); return 1; }
    return done();
}

/* ---------------------------------------------------------------- restore, load, unload, compare, flags */

CLI_API(advapi32, RegRestoreKeyW, LONG, (HANDLE, const WCHAR *, DWORD))
CLI_API(advapi32, RegLoadKeyW, LONG, (HANDLE, const WCHAR *, const WCHAR *))
CLI_API(advapi32, RegUnLoadKeyW, LONG, (HANDLE, const WCHAR *))
CLI_API(advapi32, OpenProcessToken, BOOL, (HANDLE, DWORD, HANDLE *))
CLI_API(advapi32, LookupPrivilegeValueW, BOOL, (const WCHAR *, const WCHAR *, void *))
CLI_API(advapi32, AdjustTokenPrivileges, BOOL, (HANDLE, BOOL, void *, DWORD, void *, DWORD *))
CLI_API(ntdll, NtQueryKey, LONG, (HANDLE, ULONG, void *, ULONG, ULONG *))
CLI_API(ntdll, NtSetInformationKey, LONG, (HANDLE, ULONG, const void *, ULONG))

void enable_reg_priv(const char16_t *priv)
{
    HANDLE tok = nullptr;
    if (!OpenProcessToken_()((HANDLE)(LONG_PTR)-1, 0x28u /* TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY */, &tok) || !tok)
        return;
    struct { DWORD count; uint32_t luid_lo; int32_t luid_hi; DWORD attr; } tp = { 1, 0, 0, 2u /* SE_PRIVILEGE_ENABLED */ };
    if (LookupPrivilegeValueW_()(nullptr, (const WCHAR *)priv, &tp.luid_lo))
        AdjustTokenPrivileges_()(tok, FALSE, &tp, (DWORD)sizeof tp, nullptr, nullptr);
    CloseHandle_()(tok);
}

int reg_err(LONG r)
{
    if (r == 5 || r == 1314) return denied();
    if (r == 2 || r == 3) return not_found();
    err(u"ERROR: Error accessing the registry.\n");
    return 1;
}

bool is_hive_root(HANDLE r)
{
    return r == (HANDLE)(ULONG_PTR)0x80000002u /* HKLM */ || r == (HANDLE)(ULONG_PTR)0x80000003u /* HKU */;
}

int reg_restore(const std::vector<ws> &a)
{
    if (a.size() < 4) return syntax();
    Key key;
    if (!parse_key(a[2], key)) return bad_key();
    DWORD sam = 0; bool bad = false;
    for (size_t i = 4; i < a.size(); i++) if (!view_opt(a[i], sam, bad)) return syntax();
    if (bad || a[3].empty()) return syntax();
    enable_reg_priv(u"SeRestorePrivilege");
    HANDLE k = nullptr;
    if (LONG r = RegOpenKeyExW_()(key.root, W(key.rest), 0, K_ALL | sam, &k)) return not_opened(r);
    LONG r = RegRestoreKeyW_()(k, W(a[3]), 0);
    RegCloseKey_()(k);
    return r ? reg_err(r) : done();
}

int reg_load(const std::vector<ws> &a)
{
    if (a.size() < 4) return syntax();
    Key key;
    if (!parse_key(a[2], key) || !is_hive_root(key.root) || key.rest.empty() || key.rest.find(u'\\') != ws::npos)
        return bad_key();
    DWORD sam = 0; bool bad = false;
    for (size_t i = 4; i < a.size(); i++) if (!view_opt(a[i], sam, bad)) return syntax();
    if (bad || a[3].empty()) return syntax();
    enable_reg_priv(u"SeRestorePrivilege");
    LONG r = RegLoadKeyW_()(key.root, W(key.rest), W(a[3]));
    return r ? reg_err(r) : done();
}

int reg_unload(const std::vector<ws> &a)
{
    if (a.size() < 3) return syntax();
    Key key;
    if (!parse_key(a[2], key) || !is_hive_root(key.root) || key.rest.empty() || key.rest.find(u'\\') != ws::npos)
        return bad_key();
    DWORD sam = 0; bool bad = false;
    for (size_t i = 3; i < a.size(); i++) if (!view_opt(a[i], sam, bad)) return syntax();
    if (bad) return syntax();
    enable_reg_priv(u"SeRestorePrivilege");
    LONG r = RegUnLoadKeyW_()(key.root, W(key.rest));
    return r ? reg_err(r) : done();
}

enum CmpOut { CMP_DIFF, CMP_SAME, CMP_ALL, CMP_NONE };

ws lc_key(ws s) { for (auto &c : s) c = lc(c); return s; }

void cmp_print_val(const char16_t *mark, const ws &path, const ws &name, DWORD type, const std::vector<BYTE> &d)
{
    const char16_t *tn = type_name(type);
    out(ws(mark) + u" Value:  " + path + u"    " + (name.empty() ? ws(u"(Default)") : name) + u"    " +
        (tn ? ws(tn) : u"0x" + num(type, true)) + u"    " + format_data(type, d) + u"\n");
}

bool cmp_values_same(const tt_reg_item &x, const tt_reg_item &y)
{
    return x.type == y.type && x.data == y.data;
}

LONG compare_keys(HANDLE k1, const ws &p1, HANDLE k2, const ws &p2, const ws *only_val, bool recurse, CmpOut mode,
                  DWORD sam, bool &diff, const tt_reg_level &at1, const tt_reg_level &at2)
{
    if (tt_stack_ends(32768)) return ERROR_NOT_ENOUGH_MEMORY;
    if (only_val) {
        DWORD t1 = 0, t2 = 0; std::vector<BYTE> d1, d2;
        bool h1 = get_value(k1, only_val, t1, d1);
        bool h2 = get_value(k2, only_val, t2, d2);
        if (h1 && h2) {
            if (t1 == t2 && d1 == d2) {
                if (mode == CMP_SAME || mode == CMP_ALL) cmp_print_val(u"=", p1, *only_val, t1, d1);
            } else {
                diff = true;
                if (mode == CMP_DIFF || mode == CMP_ALL) {
                    cmp_print_val(u"<", p1, *only_val, t1, d1);
                    cmp_print_val(u">", p2, *only_val, t2, d2);
                }
            }
        } else if (h1 != h2) {
            diff = true;
            if (mode == CMP_DIFF || mode == CMP_ALL) {
                if (h1) cmp_print_val(u"<", p1, *only_val, t1, d1);
                else cmp_print_val(u">", p2, *only_val, t2, d2);
            }
        }
    } else {
        std::vector<tt_reg_item> v1, v2;
        if (LONG r = tt_reg_list_values(k1, v1)) return r;
        if (LONG r = tt_reg_list_values(k2, v2)) return r;
        auto vcmp = [](const tt_reg_item &a, const tt_reg_item &b) { return lc_key(a.name) < lc_key(b.name); };
        std::sort(v1.begin(), v1.end(), vcmp);
        std::sort(v2.begin(), v2.end(), vcmp);
        size_t i = 0, j = 0;
        while (i < v1.size() || j < v2.size()) {
            if (i < v1.size() && (j >= v2.size() || lc_key(v1[i].name) < lc_key(v2[j].name))) {
                diff = true;
                if (mode == CMP_DIFF || mode == CMP_ALL) cmp_print_val(u"<", p1, v1[i].name, v1[i].type, v1[i].data);
                i++;
            } else if (j < v2.size() && (i >= v1.size() || lc_key(v2[j].name) < lc_key(v1[i].name))) {
                diff = true;
                if (mode == CMP_DIFF || mode == CMP_ALL) cmp_print_val(u">", p2, v2[j].name, v2[j].type, v2[j].data);
                j++;
            } else {
                if (cmp_values_same(v1[i], v2[j])) {
                    if (mode == CMP_SAME || mode == CMP_ALL) cmp_print_val(u"=", p1, v1[i].name, v1[i].type, v1[i].data);
                } else {
                    diff = true;
                    if (mode == CMP_DIFF || mode == CMP_ALL) {
                        cmp_print_val(u"<", p1, v1[i].name, v1[i].type, v1[i].data);
                        cmp_print_val(u">", p2, v2[j].name, v2[j].type, v2[j].data);
                    }
                }
                i++; j++;
            }
        }
    }
    if (!recurse) return 0;
    std::vector<ws> s1, s2;
    if (LONG r = tt_reg_list_keys(k1, s1)) return r;
    if (LONG r = tt_reg_list_keys(k2, s2)) return r;
    auto kcmp = [](const ws &a, const ws &b) { return lc_key(a) < lc_key(b); };
    std::sort(s1.begin(), s1.end(), kcmp);
    std::sort(s2.begin(), s2.end(), kcmp);
    size_t i = 0, j = 0;
    while (i < s1.size() || j < s2.size()) {
        if (i < s1.size() && (j >= s2.size() || lc_key(s1[i]) < lc_key(s2[j]))) {
            diff = true;
            if (mode == CMP_DIFF || mode == CMP_ALL) out(u"< Key:    " + p1 + u"\\" + s1[i] + u"\n");
            i++;
        } else if (j < s2.size() && (i >= s1.size() || lc_key(s2[j]) < lc_key(s1[i]))) {
            diff = true;
            if (mode == CMP_DIFF || mode == CMP_ALL) out(u"> Key:    " + p2 + u"\\" + s2[j] + u"\n");
            j++;
        } else {
            ws np1 = p1 + u"\\" + s1[i], np2 = p2 + u"\\" + s2[j];
            if (mode == CMP_SAME || mode == CMP_ALL) out(u"= Key:    " + np1 + u"\n");
            HANDLE c1 = nullptr, c2 = nullptr;
            LONG r1 = RegOpenKeyExW_()(k1, W(tt_reg_walk_name(s1[i])), 0, K_READ | sam, &c1);
            LONG r2 = RegOpenKeyExW_()(k2, W(tt_reg_walk_name(s2[j])), 0, K_READ | sam, &c2);
            if (!r1 && !r2) {
                const tt_reg_level b1(c1, &at1), b2(c2, &at2);
                LONG cr = 0;
                if (!b1.again() && !b2.again())
                    cr = compare_keys(c1, np1, c2, np2, only_val, true, mode, sam, diff, b1, b2);
                RegCloseKey_()(c1);
                RegCloseKey_()(c2);
                if (cr) return cr;
            } else {
                if (c1) RegCloseKey_()(c1);
                if (c2) RegCloseKey_()(c2);
                if (r1 && r1 != ERROR_FILE_NOT_FOUND) return r1;
                if (r2 && r2 != ERROR_FILE_NOT_FOUND) return r2;
                if (r1 != r2) diff = true;
            }
            i++; j++;
        }
    }
    return 0;
}

int reg_compare(const std::vector<ws> &a)
{
    if (a.size() < 4) return syntax();
    Key k1, k2;
    if (!parse_key(a[2], k1) || !parse_key(a[3], k2)) return bad_key();
    if (k2.rest.empty() && !k1.rest.empty()) k2.rest = k1.rest;
    bool ve = false, have_v = false, recurse = false, have_o = false, bad = false;
    ws vname;
    CmpOut mode = CMP_DIFF;
    DWORD sam = 0;
    for (size_t i = 4; i < a.size(); i++) {
        if (view_opt(a[i], sam, bad)) continue;
        if (opt(a[i], u"v")) { if (have_v || i + 1 >= a.size()) return syntax(); have_v = true; vname = a[++i]; }
        else if (opt(a[i], u"ve")) { if (ve) return syntax(); ve = true; }
        else if (opt(a[i], u"s")) { if (recurse) return syntax(); recurse = true; }
        else if (opt(a[i], u"oa")) { if (have_o) return syntax(); have_o = true; mode = CMP_ALL; }
        else if (opt(a[i], u"od")) { if (have_o) return syntax(); have_o = true; mode = CMP_DIFF; }
        else if (opt(a[i], u"os")) { if (have_o) return syntax(); have_o = true; mode = CMP_SAME; }
        else if (opt(a[i], u"on")) { if (have_o) return syntax(); have_o = true; mode = CMP_NONE; }
        else return syntax();
    }
    if (bad || (have_v && ve)) return syntax();
    HANDLE h1 = k1.root, h2 = k2.root;
    if (!k1.rest.empty()) if (LONG r = RegOpenKeyExW_()(k1.root, W(k1.rest), 0, K_READ | sam, &h1)) return not_opened(r);
    if (!k2.rest.empty()) {
        if (LONG r = RegOpenKeyExW_()(k2.root, W(k2.rest), 0, K_READ | sam, &h2)) {
            if (h1 != k1.root) RegCloseKey_()(h1);
            return not_opened(r);
        }
    }
    ws empty_v;
    const ws *only_val = have_v ? &vname : ve ? &empty_v : nullptr;
    bool diff = false;
    LONG r = compare_keys(h1, k1.display(), h2, k2.display(), only_val, recurse, mode, sam, diff,
                          tt_reg_level(h1), tt_reg_level(h2));
    if (h1 != k1.root) RegCloseKey_()(h1);
    if (h2 != k2.root) RegCloseKey_()(h2);
    if (r) return not_opened(r);
    if (mode != CMP_NONE) {
        out(diff ? u"Result Compared: Different\n" : u"Result Compared: Identical\n");
        out(u"The operation completed successfully.\n");
    }
    return diff ? 2 : 0;
}

int reg_flags(const std::vector<ws> &a)
{
    if (a.size() < 3) return syntax();
    Key key;
    if (!parse_key(a[2], key)) return bad_key();
    bool do_set = false, saw_op = false, bad = false;
    uint32_t new_flags = 0;
    DWORD sam = 0;
    for (size_t i = 3; i < a.size(); i++) {
        if (view_opt(a[i], sam, bad)) continue;
        if (!saw_op && ieq(a[i], u"QUERY")) { saw_op = true; do_set = false; continue; }
        if (!saw_op && ieq(a[i], u"SET")) { saw_op = true; do_set = true; continue; }
        if (do_set) {
            if (ieq(a[i], u"DONT_VIRTUALIZE")) new_flags |= 2u;
            else if (ieq(a[i], u"DONT_SILENT_FAIL")) new_flags |= 4u;
            else if (ieq(a[i], u"RECURSE_FLAG")) new_flags |= 8u;
            else return syntax();
        } else {
            return syntax();
        }
    }
    if (bad) return syntax();
    HANDLE k = nullptr;
    DWORD access = (do_set ? K_ALL : K_READ) | sam;
    if (LONG r = RegOpenKeyExW_()(key.root, W(key.rest), 0, access, &k)) return not_opened(r);
    int rc = 0;
    if (do_set) {
        LONG st = NtSetInformationKey_()(k, 1 /* KeyWow64FlagsInformation */, &new_flags, (ULONG)sizeof new_flags);
        if (st < 0) { err(u"ERROR: Access is denied.\n"); rc = 1; }
    } else {
        ULONG info[3] = { 0, 0, 0 }, rl = 0;
        LONG st = NtQueryKey_()(k, 5 /* KeyFlagsInformation */, info, (ULONG)sizeof info, &rl);
        if (st < 0) { err(u"ERROR: Access is denied.\n"); rc = 1; }
        else {
            uint32_t uf = info[0];
            out(key.display() + u"\n");
            out(ws(u"REG_KEY_DONT_VIRTUALIZE: ") + ((uf & 2u) ? u"SET\n" : u"CLEAR\n"));
            out(ws(u"REG_KEY_DONT_SILENT_FAIL: ") + ((uf & 4u) ? u"SET\n" : u"CLEAR\n"));
            out(ws(u"REG_KEY_RECURSE_FLAG: ") + ((uf & 8u) ? u"SET\n" : u"CLEAR\n"));
            out(u"\n");
        }
    }
    RegCloseKey_()(k);
    return rc ? rc : done();
}

int usage(const ws &op)
{
    if (op.empty())
        out(u"\nREG Operation [Parameter List]\n\n  Operation  [ QUERY   | ADD    | DELETE  | COPY    |\n"
            u"               SAVE    | LOAD   | UNLOAD  | RESTORE |\n               COMPARE | EXPORT | IMPORT  | FLAGS ]\n\n"
            u"Return Code: (Except for REG COMPARE)\n\n  0 - Successful\n  1 - Failed\n\nFor help on a specific operation type:\n\n  REG Operation /?\n\n");
    else if (op == u"QUERY") out(u"\nREG QUERY KeyName [/v [ValueName] | /ve] [/s] [/f Data [/k] [/d] [/c] [/e]] [/reg:32 | /reg:64]\n\n");
    else if (op == u"ADD") out(u"\nREG ADD KeyName [{/v ValueName | /ve}] [/t Type] [/s Separator] [/d Data] [/f] [/reg:32 | /reg:64]\n\n");
    else if (op == u"DELETE") out(u"\nREG DELETE KeyName [/v ValueName | /ve | /va] [/f] [/reg:32 | /reg:64]\n\n");
    else if (op == u"COPY") out(u"\nREG COPY KeyName1 KeyName2 [/s] [/f] [/reg:32 | /reg:64]\n\n");
    else if (op == u"IMPORT") out(u"\nREG IMPORT FileName [/reg:32 | /reg:64]\n\n");
    else if (op == u"EXPORT") out(u"\nREG EXPORT KeyName FileName [/y] [/reg:32 | /reg:64]\n\n");
    else if (op == u"RESTORE") out(u"\nREG RESTORE KeyName FileName [/reg:32 | /reg:64]\n\n");
    else if (op == u"LOAD") out(u"\nREG LOAD KeyName FileName [/reg:32 | /reg:64]\n\n");
    else if (op == u"UNLOAD") out(u"\nREG UNLOAD KeyName [/reg:32 | /reg:64]\n\n");
    else if (op == u"COMPARE") out(u"\nREG COMPARE KeyName1 KeyName2 [/v ValueName | /ve] [/s] [/oa | /od | /os | /on] [/reg:32 | /reg:64]\n\n");
    else if (op == u"FLAGS") out(u"\nREG FLAGS KeyName [QUERY | SET [DONT_VIRTUALIZE] [DONT_SILENT_FAIL] [RECURSE_FLAG]] [/reg:32 | /reg:64]\n\n");
    return 0;
}

int reg_main()
{
    int argc = 0;
    WCHAR **argv = CommandLineToArgvW_()(GetCommandLineW_()(), &argc);
    if (!argv) return 1;
    std::vector<ws> a;
    for (int i = 0; i < argc; i++) a.emplace_back((const char16_t *)argv[i]);
    LocalFree_()(argv);
    if (a.size() < 2) { err(u"ERROR: Invalid syntax.\nType \"REG /?\" for usage.\n"); return 1; }
    auto help = [](const ws &s) { return s == u"/?" || s == u"-?" || ieq(s, u"/h") || ieq(s, u"-h"); };
    if (help(a[1])) return usage(ws());
    op_name = upper(a[1]);
    if (a.size() == 3 && help(a[2])) return usage(op_name);
    if (op_name == u"QUERY") return reg_query(a);
    if (op_name == u"ADD") return reg_add(a);
    if (op_name == u"DELETE") return reg_delete(a);
    if (op_name == u"COPY") return reg_copy(a);
    if (op_name == u"IMPORT") return reg_import_cmd(a);
    if (op_name == u"EXPORT") return reg_export_cmd(a);
    if (op_name == u"RESTORE") return reg_restore(a);
    if (op_name == u"LOAD") return reg_load(a);
    if (op_name == u"UNLOAD") return reg_unload(a);
    if (op_name == u"COMPARE") return reg_compare(a);
    if (op_name == u"FLAGS") return reg_flags(a);
    if (op_name == u"SAVE") {
        err(u"ERROR: REG " + op_name + u" is not supported.\n");
        return 1;
    }
    err(u"ERROR: Invalid syntax.\nType \"REG /?\" for usage.\n");
    return 1;
}

} // namespace
} // namespace cli

int tt_reg_main(void) { return cli::reg_main(); }
