/*
 * regedit.exe (builtin program, src/builtin_programs.cpp; C:\windows\regedit.exe and SysWOW64\regedit.exe) and the
 * .reg file format it shares with reg.exe (src/reg_exe.cpp).
 *   regedit [/s] file.reg...       imports .reg files: without /s after a confirmation box, then a box with the result
 *   regedit [/s] /e file [key]     exports key with its subkeys (no key: the whole registry), UTF-16LE with a BOM
 *   regedit [/s] /a file [key]     the same in the old ANSI format (REGEDIT4)
 *   regedit [/s] /d key...         deletes keys with their subkeys
 * .reg files: "REGEDIT4" (ANSI; hex(2)/hex(7)/hex(1) data in the ANSI code page) or "Windows Registry Editor Version
 * 5.00" (UTF-16LE with a BOM, also read as ANSI or UTF-8 with a BOM); [key] creates the key, [-key] deletes it and
 * its subkeys; "name"="string", @= (the default value), dword:, hex:, hex(N): (any type, hex data continued over lines
 * ending in a backslash), "name"=- deletes a value; lines starting with ';' are comments. Lines regedit cannot read are
 * skipped, as Windows' regedit does. Exit code 0, or 1 when a file could not be read or a key not exported/deleted.
 * Without arguments Windows opens the editor window, which Titania does not have: a message and exit code 1.
 */
#include "cli_internal.h"
#include <string.h>

namespace cli {

namespace {
const struct { const char16_t *full, *abbr; uintptr_t h; } roots[] = {
    { u"HKEY_LOCAL_MACHINE", u"HKLM", 0x80000002 }, { u"HKEY_CURRENT_USER", u"HKCU", 0x80000001 },
    { u"HKEY_CLASSES_ROOT", u"HKCR", 0x80000000 }, { u"HKEY_USERS", u"HKU", 0x80000003 },
    { u"HKEY_CURRENT_CONFIG", u"HKCC", 0x80000005 } };
const char16_t NL[] = u"\r\n";

bool hexval(char16_t c, unsigned &v)
{
    if (c >= '0' && c <= '9') v = c - '0';
    else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
    else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
    else return false;
    return true;
}
size_t skip_ws(const ws &s, size_t i) { while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++; return i; }
/* nothing but blanks or a ';' comment from i on */
bool rest_empty(const ws &s, size_t i) { i = skip_ws(s, i); return i == s.size() || s[i] == ';'; }

/* a quoted string at s[i] ('"' there): unescaped into out (only \\ and \" are valid escapes), i past closing quote */
bool quoted(const ws &s, size_t &i, ws &out)
{
    out.clear();
    for (i++; i < s.size(); i++) {
        if (s[i] == '\\') {
            if (i + 1 >= s.size() || (s[i + 1] != '\\' && s[i + 1] != '"')) return false;
            out += s[++i];
            continue;
        }
        if (s[i] == '"') { i++; return true; }
        out += s[i];
    }
    return false;
}

HANDLE open_parent(HANDLE root, const ws &rest, DWORD sam, ws &leaf)
{
    size_t bs = rest.find_last_of(u'\\');
    leaf = bs == ws::npos ? rest : rest.substr(bs + 1);
    if (bs == ws::npos) return root;
    HANDLE p = nullptr;
    if (RegOpenKeyExW_()(root, W(rest.substr(0, bs)), 0, K_ALL | sam, &p)) return nullptr;
    return p;
}
/* a registry name ends at its first NUL: a line whose name has one means another key or value, or the root itself. It is ignored */
bool has_nul(const ws &name) { return name.find(u'\0') != ws::npos; }
bool is_root(HANDLE h) { return (uintptr_t)h >= 0x80000000 && (uintptr_t)h <= 0x80000006; }
} // namespace
LONG delete_tree(HANDLE p, const ws &name, DWORD sam)
{
    if (!sam || !is_root(p)) return RegDeleteTreeW_()(p, W(name));
    HANDLE k;   /* the root with a view (an open of "" gives the root itself). By name, in one call: what refuses to go is not emptied */
    if (LONG r = RegCreateKeyExW_()(p, W(ws()), 0, nullptr, 0, K_READ | sam, nullptr, &k, nullptr)) return r;
    LONG r = RegDeleteTreeW_()(k, W(name));
    RegCloseKey_()(k);
    return r;
}

HANDLE parse_root(const ws &path, bool short_ok, ws *full, ws *rest)
{
    size_t bs = path.find(u'\\');
    ws r = path.substr(0, bs);
    for (auto &x : roots)
        if (ieq(r, x.full) || (short_ok && ieq(r, x.abbr))) {
            if (full) *full = x.full;
            if (rest) {
                *rest = bs == ws::npos ? ws() : path.substr(bs + 1);
                while (!rest->empty() && rest->back() == u'\\') rest->pop_back();
            }
            return (HANDLE)x.h;
        }
    return nullptr;
}

bool read_text_file(const ws &path, ws &text, bool *unicode, UINT cp)
{
    HANDLE f = CreateFileW_()(W(path), 0x80000000 /* GENERIC_READ */, 3, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    if (f == (HANDLE)(LONG_PTR)-1) return false;
    std::string b;
    char buf[65536]; DWORD n;
    while (ReadFile_()(f, buf, sizeof buf, &n, nullptr) && n) b.append(buf, n);
    CloseHandle_()(f);
    if (unicode) *unicode = false;
    if (b.size() >= 2 && (uint8_t)b[0] == 0xFF && (uint8_t)b[1] == 0xFE) {
        text.assign((const char16_t *)(b.data() + 2), (b.size() - 2) / 2);
        if (unicode) *unicode = true;
        return true;
    }
    if (!cp) cp = tt_acp;
    size_t at = 0;
    if (b.size() >= 3 && !memcmp(b.data(), "\xEF\xBB\xBF", 3)) { cp = 65001; at = 3; }
    int len = MultiByteToWideChar_()(cp, 0, b.data() + at, (int)(b.size() - at), nullptr, 0);
    text.assign((size_t)len, u'\0');
    if (len) MultiByteToWideChar_()(cp, 0, b.data() + at, (int)(b.size() - at), (WCHAR *)&text[0], len);
    return true;
}

bool write_text_file(const ws &path, const ws &text, bool unicode)
{
    HANDLE f = CreateFileW_()(W(path), 0x40000000 /* GENERIC_WRITE */, 1, nullptr, 2 /* CREATE_ALWAYS */, 0x80, nullptr);
    if (f == (HANDLE)(LONG_PTR)-1) return false;
    std::string b;
    if (unicode) { b = "\xFF\xFE"; b.append((const char *)text.data(), text.size() * 2); }
    else {
        int len = WideCharToMultiByte_()(tt_acp, 0, W(text), (int)text.size(), nullptr, 0, nullptr, nullptr);
        b.assign((size_t)len, '\0');
        if (len) WideCharToMultiByte_()(tt_acp, 0, W(text), (int)text.size(), &b[0], len, nullptr, nullptr);
    }
    DWORD n = 0;
    bool ok = WriteFile_()(f, b.data(), (DWORD)b.size(), &n, nullptr) && n == b.size();
    CloseHandle_()(f);
    return ok;
}

bool reg_import(const ws &text, RegImport &opt)
{
    std::vector<ws> lines;
    for (size_t i = 0; i <= text.size(); ) {
        size_t e = text.find_first_of(u"\r\n", i);
        if (e == ws::npos) e = text.size();
        lines.push_back(text.substr(i, e - i));
        if (e < text.size() && text[e] == '\r' && e + 1 < text.size() && text[e + 1] == '\n') e++;
        i = e + 1;
    }
    if (lines.empty()) return false;
    size_t li = 0;
    ws head = lines[0].substr(skip_ws(lines[0], 0));
    while (!head.empty() && (head.back() == ' ' || head.back() == '\t')) head.pop_back();
    bool v4 = false;
    if (head == u"REGEDIT4") v4 = true;
    else if (head == u"Windows Registry Editor Version 5.00") v4 = false;
    else if (head.size() >= 7 && !head.compare(0, 7, u"REGEDIT")) {
        /* Windows 3.1 format: lines starting at col 0 with exact "HKEY_CLASSES_ROOT\subkey [= value | value]" */
        static const ws hkcr_pfx = u"HKEY_CLASSES_ROOT\\";
        for (li = 1; li < lines.size(); li++) {
            const ws &ln = lines[li];
            if (ln.size() <= hkcr_pfx.size() || ln.compare(0, hkcr_pfx.size(), hkcr_pfx) != 0) continue;
            size_t p = hkcr_pfx.size();
            while (p < ln.size() && ln[p] != ' ' && ln[p] != '\t') p++;
            ws sub = ln.substr(hkcr_pfx.size(), p - hkcr_pfx.size());
            while (!sub.empty() && sub.back() == u'\\') sub.pop_back();
            if (sub.empty() || has_nul(sub)) continue;
            p = skip_ws(ln, p);
            ws val;
            if (p < ln.size() && ln[p] == '=') {
                p++;
                if (p < ln.size() && ln[p] == ' ') p++;
                val = ln.substr(p);
            } else if (p < ln.size()) {
                val = ln.substr(p);
            }
            HANDLE k = nullptr;
            if (!RegCreateKeyExW_()((HANDLE)(uintptr_t)0x80000000, W(sub), 0, nullptr, 0, K_ALL | opt.sam, nullptr, &k, nullptr)) {
                RegSetValueExW_()(k, W(ws()), 0, R_SZ, (const BYTE *)val.c_str(), (DWORD)((val.size() + 1) * 2));
                RegCloseKey_()(k);
            }
        }
        return true;
    } else return false;

    HANDLE key = nullptr;
    auto close_key = [&] { if (key && !is_root(key)) RegCloseKey_()(key); key = nullptr; };
    for (li++; li < lines.size(); li++) {
        ws line = lines[li].substr(skip_ws(lines[li], 0));
        if (line.empty() || line[0] == ';') continue;
        if (line[0] == '[') {
            close_key();
            size_t e = line.find_last_of(u']');
            if (e == ws::npos) continue;
            bool del = line.size() > 1 && line[1] == '-';
            ws path = line.substr(del ? 2 : 1, e - (del ? 2 : 1)), full, rest;
            HANDLE root = parse_root(path, opt.short_roots, &full, &rest);
            if (!root || has_nul(rest)) continue;   /* malformed/unknown root key lines are ignored without failing import */
            if (del) {
                if (rest.empty()) continue;   /* a root key is never deleted */
                ws leaf;
                HANDLE p = open_parent(root, rest, opt.sam, leaf);
                if (!p) continue;
                delete_tree(p, leaf, opt.sam);
                if (p != root) RegCloseKey_()(p);
            } else if (rest.empty()) key = root;
            else if (RegCreateKeyExW_()(root, W(rest), 0, nullptr, 0, K_ALL | opt.sam, nullptr, &key, nullptr)) { key = nullptr; opt.keys_failed++; }
            continue;
        }
        if (line[0] != '"' && line[0] != '@') continue;
        ws name;
        size_t i = 0;
        if (line[0] == '@') i = 1;
        else if (!quoted(line, i, name) || has_nul(name)) continue;
        i = skip_ws(line, i);
        if (i >= line.size() || line[i] != '=') continue;
        i = skip_ws(line, i + 1);
        ws v = line.substr(i);
        if (!key) continue;
        if (!v.empty() && v[0] == '-') {
            if (rest_empty(v, 1)) RegDeleteValueW_()(key, W(name));
            continue;
        }
        if (!v.empty() && v[0] == '"') {
            ws s;
            size_t j = 0;
            if (!quoted(v, j, s) || !rest_empty(v, j)) continue;
            RegSetValueExW_()(key, W(name), 0, R_SZ, (const BYTE *)s.c_str(), (DWORD)((s.size() + 1) * 2));
            continue;
        }
        if (istarts(v, u"dword:")) {
            size_t j = skip_ws(v, 6), d = 0;
            uint32_t x = 0; unsigned h;
            while (j < v.size() && hexval(v[j], h)) { x = x << 4 | h; j++; d++; }
            if (!d || d > 8 || !rest_empty(v, j)) continue;
            RegSetValueExW_()(key, W(name), 0, R_DWORD, (const BYTE *)&x, 4);
            continue;
        }
        if (!istarts(v, u"hex")) continue;
        DWORD type = R_BINARY;
        size_t j = 3;
        if (j < v.size() && v[j] == '(') {
            unsigned long t = 0; size_t d = 0; unsigned h;
            for (j++; j < v.size() && hexval(v[j], h) && d < 8; j++, d++) t = t << 4 | h;
            if (!d || j >= v.size() || v[j] != ')') continue;
            type = (DWORD)t; j++;
        }
        if (j >= v.size() || v[j] != ':') continue;
        /* hex data: '\' continues only at start or after ',' (with optional ';' comment); blank and ';' lines skip while continuing */
        std::vector<BYTE> bytes;
        bool bad = false, cont = false;
        for (size_t k = j + 1;;) {
            const ws &cur = cont ? lines[li] : v;
            if (cont) {
                k = skip_ws(cur, 0);
                if (k == cur.size() || cur[k] == ';') {
                    if (li + 1 < lines.size()) { li++; continue; }
                    break;
                }
            }
            bool want_more = false, allow_bs = !cont;
            for (;;) {
                k = skip_ws(cur, k);
                if (k >= cur.size() || cur[k] == ';') break;
                if (cur[k] == '\\') {
                    if (!allow_bs || !rest_empty(cur, k + 1)) { bad = true; break; }
                    want_more = true;
                    break;
                }
                unsigned hi, lo;
                if (k + 1 < cur.size() && hexval(cur[k], hi) && hexval(cur[k + 1], lo)) { bytes.push_back((BYTE)(hi << 4 | lo)); k += 2; }
                else if (hexval(cur[k], lo)) { bytes.push_back((BYTE)lo); k++; }
                else { bad = true; break; }
                k = skip_ws(cur, k);
                if (k >= cur.size() || cur[k] == ';') break;
                if (cur[k] != ',') { bad = true; break; }
                k++;
                allow_bs = true;
            }
            if (bad || !want_more) break;
            if (li + 1 >= lines.size()) break;
            li++;
            cont = true;
        }
        if (bad) continue;
        if (v4 && (type == R_SZ || type == R_EXPAND_SZ || type == R_MULTI_SZ)) {   /* REGEDIT4: strings in the ANSI code page */
            int len = MultiByteToWideChar_()(tt_acp, 0, (const char *)bytes.data(), (int)bytes.size(), nullptr, 0);
            ws w((size_t)len, u'\0');
            if (len) MultiByteToWideChar_()(tt_acp, 0, (const char *)bytes.data(), (int)bytes.size(), (WCHAR *)&w[0], len);
            bytes.assign((const BYTE *)w.data(), (const BYTE *)(w.data() + w.size()));
        }
        if (!bytes.empty() && (type == R_SZ || type == R_EXPAND_SZ || type == R_MULTI_SZ) &&
            (bytes.size() < 2 || (bytes.size() % 2 == 0 && (bytes[bytes.size() - 2] != 0 || bytes[bytes.size() - 1] != 0)))) {
            bytes.push_back(0);
            bytes.push_back(0);
        }
        RegSetValueExW_()(key, W(name), 0, type, bytes.data(), (DWORD)bytes.size());
    }
    close_key();
    return true;
}

namespace {
ws escape(const ws &s)
{
    ws r;
    for (char16_t c : s) { if (c == '\\' || c == '"') r += u'\\'; r += c; }
    return r;
}

void export_value(ws &t, const ws &name, DWORD type, const std::vector<BYTE> &d, bool unicode)
{
    ws line = name.empty() ? ws(u"@") : u"\"" + escape(name) + u"\"";
    line += u'=';
    if (type == R_SZ) {
        ws s;
        if (d.size() >= 2) s.assign((const char16_t *)d.data(), d.size() / 2);
        size_t z = s.find(u'\0');
        if (z != ws::npos) s.resize(z);
        t += line + u"\"" + escape(s) + u"\"" + NL;
        return;
    }
    if (type == R_DWORD && d.size() == 4) {
        char b[16]; snprintf(b, sizeof b, "dword:%08x", *(const uint32_t *)d.data());
        t += line + ws(b, b + strlen(b)) + NL;
        return;
    }
    std::vector<BYTE> bytes = d;
    if (!unicode && (type == R_SZ || type == R_EXPAND_SZ || type == R_MULTI_SZ) && d.size() % 2 == 0) {   /* REGEDIT4: ANSI */
        int len = WideCharToMultiByte_()(tt_acp, 0, (const WCHAR *)d.data(), (int)(d.size() / 2), nullptr, 0, nullptr, nullptr);
        bytes.assign((size_t)len, 0);
        if (len) WideCharToMultiByte_()(tt_acp, 0, (const WCHAR *)d.data(), (int)(d.size() / 2), (char *)bytes.data(), len, nullptr, nullptr);
    }
    if (type == R_BINARY) line += u"hex:";
    else line += u"hex(" + num(type, true) + u"):";
    size_t col = line.size();
    t += line;
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < bytes.size(); i++) {
        t += (char16_t)hx[bytes[i] >> 4]; t += (char16_t)hx[bytes[i] & 15];
        col += 2;
        if (i + 1 < bytes.size()) {
            t += u','; col++;
            if (col > 76) { t += u"\\"; t += NL; t += u"  "; col = 2; }
        }
    }
    t += NL;
}

void export_key(ws &t, HANDLE k, const ws &path, bool unicode, DWORD sam)
{
    t += u"[" + path + u"]" + NL;
    std::vector<WCHAR> name(16384);
    std::vector<BYTE> data(4096);
    for (DWORD i = 0;; ) {
        DWORD nl = (DWORD)name.size(), dl = (DWORD)data.size(), type = 0;
        LONG r = RegEnumValueW_()(k, i, name.data(), &nl, nullptr, &type, data.data(), &dl);
        if (r == 234 /* ERROR_MORE_DATA */) { data.resize(dl > data.size() ? dl : data.size() * 2); continue; }
        if (r) break;
        export_value(t, ws((const char16_t *)name.data(), nl), type, std::vector<BYTE>(data.begin(), data.begin() + dl), unicode);
        i++;
    }
    t += NL;
    std::vector<ws> subs;
    for (DWORD i = 0;; i++) {
        DWORD nl = (DWORD)name.size();
        if (RegEnumKeyExW_()(k, i, name.data(), &nl, nullptr, nullptr, nullptr, nullptr)) break;
        subs.emplace_back((const char16_t *)name.data(), nl);
    }
    for (const ws &s : subs) {
        HANDLE c;
        if (RegOpenKeyExW_()(k, W(s), 0, K_READ | sam, &c)) continue;
        export_key(t, c, path + u"\\" + s, unicode, sam);
        RegCloseKey_()(c);
    }
}
} // namespace

bool reg_export(const ws &key, bool unicode, DWORD sam, ws &text)
{
    text = unicode ? ws(u"Windows Registry Editor Version 5.00") : ws(u"REGEDIT4");
    text += NL; text += NL;
    if (key.empty()) {
        for (auto &x : roots) export_key(text, (HANDLE)x.h, x.full, unicode, sam);
        return true;
    }
    ws full, rest;
    HANDLE root = parse_root(key, true, &full, &rest);
    if (!root) return false;
    HANDLE k = root;
    if (!rest.empty() && RegOpenKeyExW_()(root, W(rest), 0, K_READ | sam, &k)) return false;
    export_key(text, k, rest.empty() ? full : full + u"\\" + rest, unicode, sam);
    if (k != root) RegCloseKey_()(k);
    return true;
}

namespace {
bool opt(const WCHAR *a, const char16_t *o) { return (a[0] == '/' || a[0] == '-') && ieq(ws((const char16_t *)a + 1), o); }

int box(bool silent, const ws &text, UINT flags)
{
    if (silent) { err(text + u"\n"); return 1; }
    return MessageBoxW_()(nullptr, W(text), (const WCHAR *)u"Registry Editor", flags);
}

int regedit_main()
{
    int argc = 0;
    WCHAR **argv = CommandLineToArgvW_()(GetCommandLineW_()(), &argc);
    if (!argv) return 1;
    bool silent = false;
    int mode = 0;   /* 0 import, 'e' export, 'a' ANSI export, 'd' delete */
    std::vector<ws> args;
    for (int i = 1; i < argc; i++) {
        const WCHAR *a = argv[i];
        if (opt(a, u"s")) silent = true;
        else if (opt(a, u"e")) mode = 'e';
        else if (opt(a, u"a")) mode = 'a';
        else if (opt(a, u"d")) mode = 'd';
        else if (opt(a, u"v") || opt(a, u"m") || opt(a, u"c") || ((a[0] == '/' || a[0] == '-') && (a[1] == 'l' || a[1] == 'L' || a[1] == 'r' || a[1] == 'R') && a[2] == ':')) {}
        else args.emplace_back((const char16_t *)a);
    }
    LocalFree_()(argv);
    int rc = 0;
    if (mode == 'e' || mode == 'a') {
        if (args.empty() || args.size() > 2) { err(u"regedit: /e needs a file name and at most one key\n"); return 1; }
        ws text;
        if (!reg_export(args.size() > 1 ? args[1] : ws(), mode == 'e', 0, text)) {
            box(silent, u"Cannot export " + args[0] + u": The specified key does not exist.", 0x10);
            return 1;
        }
        if (!write_text_file(args[0], text, mode == 'e')) {
            box(silent, u"Cannot export " + args[0] + u": Error creating the file. There may be a disk or file system error.", 0x10);
            return 1;
        }
        return 0;
    }
    if (mode == 'd') {
        for (const ws &k : args) {
            ws rest, leaf;
            HANDLE root = parse_root(k, true, nullptr, &rest);
            HANDLE p = root && !rest.empty() ? open_parent(root, rest, 0, leaf) : nullptr;
            if (!p || RegDeleteTreeW_()(p, W(leaf))) { box(silent, u"Cannot delete " + k + u": Error while deleting the key.", 0x10); rc = 1; }
            if (p && p != root) RegCloseKey_()(p);
        }
        return rc;
    }
    if (args.empty()) {
        err(u"Registry Editor: the editor window is not available; use regedit /s file.reg to import, regedit /e file [key] to export, or reg.exe.\n");
        return 1;
    }
    for (const ws &f : args) {
        if (!silent && box(false, u"Adding information can unintentionally change or delete values and cause components to stop "
                                  u"working correctly. If you do not trust the source of this information in " + f +
                                  u", do not add it to the registry.\n\nAre you sure you want to continue?", 0x34 /* MB_YESNO | MB_ICONWARNING */) != 6)
            continue;
        ws text;
        RegImport ri;
        if (!read_text_file(f, text)) { box(silent, u"Cannot import " + f + u": Error opening the file. There may be a disk or file system error.", 0x10); rc = 1; continue; }
        if (!reg_import(text, ri)) {
            box(silent, u"Cannot import " + f + u": The specified file is not a registry script. You can only import binary registry files from within the registry editor.", 0x10);
            rc = 1; continue;
        }
        if (ri.keys_failed) { box(silent, u"Cannot import " + f + u": Not all data was successfully written to the registry. Some keys are open by the system or other processes, or you have insufficient privileges to perform this operation.", 0x10); rc = 1; continue; }
        if (!silent) box(false, u"The keys and values contained in " + f + u" have been successfully added to the registry.", 0x40);
    }
    return rc;
}
} // namespace

} // namespace cli

int tt_regedit_main(void) { return cli::regedit_main(); }
