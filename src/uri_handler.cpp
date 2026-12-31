/*
 * OAuth / Launcher custom URI scheme bridging:
 *   - titania --open-uri URI             dispatch a custom URI scheme (epicgames://, uplay://,
 *                                        xboxlive://, battlenet://, etc.) registered under
 *                                        HKCR\<scheme> (with URL Protocol) inside the prefix.
 *   - titania --sync-uri-handlers [PFX]  write $XDG_DATA_HOME/applications/titania-uri-<hash>.desktop
 *                                        and update $XDG_CONFIG_HOME/mimeapps.list for custom
 *                                        Windows URI schemes registered in PFX.
 *   - titania --remove-uri-handlers [PFX] remove Titania-owned URI handler desktop entries.
 *
 * Opt-in automatic sync: only when TITANIA_REGISTER_URI_HANDLERS=1 (never pollutes host $HOME
 * during tests or bwrap runs unless explicitly enabled and pointed at a temp XDG_DATA_HOME).
 */
#include "titania.h"
#include "util/ascii.h"
#include "util/runtime_exe.h"
#include "util/fnv1a.h"
#include "util/home_dir.h"
#include "util/str_conv.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <set>
#include <string>
#include <vector>

extern int tt_shell_open_uri_in_prefix(const char *uri);
bool tt_uri_is_valid_scheme(const std::string &scheme);
bool tt_uri_is_reserved_host_scheme(const std::string &scheme);

namespace {

typedef LONG (WINAPI *rok_t)(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *rek_t)(HANDLE, DWORD, LPWSTR, DWORD *, DWORD *, LPWSTR, DWORD *, void *);
typedef LONG (WINAPI *rqv_t)(HANDLE, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *rgv_t)(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD *, void *, DWORD *);
typedef LONG (WINAPI *rck_t)(HANDLE);

#define TT_ADV(name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "advapi32", "" name); })

static inline HANDLE hkcr_handle() { return (HANDLE)(ULONG_PTR)0x80000000u; }
#define HKCR_ hkcr_handle()

std::string data_home() { return tt_xdg_dir("XDG_DATA_HOME", "/.local/share"); }
std::string config_home() { return tt_xdg_dir("XDG_CONFIG_HOME", "/.config"); }

std::string apps_dir() { return data_home() + "/applications"; }

std::string self_exe()
{
    char *b = (char *)malloc(PATH_MAX);
    if (!b) return "titania";
    std::string r = tt_exe_link_path("/proc/self/exe", b) ? b : "titania";   /* (written down: the new file after an update) */
    free(b);
    return r;
}

void mkdirs(const std::string &p)
{
    for (size_t i = 1; i < p.size(); i++)
        if (p[i] == '/') mkdir(p.substr(0, i).c_str(), 0755);
    mkdir(p.c_str(), 0755);
}

bool read_file_bounded(const std::string &p, std::string &out, bool *not_found_out = nullptr, size_t max_bytes = 4u << 20)
{
    if (not_found_out) *not_found_out = false;
    int fd;
    do { fd = open(p.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW); } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        if (not_found_out && errno == ENOENT) *not_found_out = true;
        return false;
    }
    struct stat st = {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return false; }
    out.clear();
    char buf[2048];
    ssize_t n;
    for (;;) {
        n = read(fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        if (out.size() + (size_t)n > max_bytes) { close(fd); out.clear(); return false; }
        out.append(buf, (size_t)n);
    }
    close(fd);
    if (n < 0) { out.clear(); return false; }
    return true;
}

bool write_file_if_changed(const std::string &p, const std::string &data)
{
    std::string old;
    if (read_file_bounded(p, old) && old == data) return true;
    return tt_write_file_atomic(p.c_str(), data.data(), data.size(), 0644, true);
}

/* Desktop Entry spec string escaping */
std::string de_escape(const std::string &s)
{
    std::string r;
    r.reserve(s.size() + 8);
    for (char c : s) {
        if (c == '\n') r += "\\n";
        else if (c == '\t') r += "\\t";
        else if (c == '\r') r += "\\r";
        else if (c == '\\') r += "\\\\";
        else r += c;
    }
    return r;
}

/* Desktop Entry Exec= argument quoting (escapes ", `, $, \, % and then string-escapes) */
std::string exec_quote(const std::string &s)
{
    std::string q = "\"";
    for (char c : s) {
        if (c == '"' || c == '`' || c == '$' || c == '\\') q += '\\';
        if (c == '%') q += '%';
        q += c;
    }
    q += '"';
    return de_escape(q);
}

std::string de_get(const std::string &text, const char *key)
{
    std::string k = std::string(key) + "=";
    size_t pos = 0;
    while (pos < text.size()) {
        size_t e = text.find('\n', pos);
        if (e == std::string::npos) e = text.size();
        if (e - pos >= k.size() && !text.compare(pos, k.size(), k)) {
            std::string v = text.substr(pos + k.size(), e - pos - k.size()), r;
            for (size_t i = 0; i < v.size(); i++) {
                if (v[i] == '\\' && i + 1 < v.size()) {
                    char c = v[++i];
                    r += c == 'n' ? '\n' : c == 't' ? '\t' : c == 'r' ? '\r' : c == 's' ? ' ' : c;
                } else {
                    r += v[i];
                }
            }
            return r;
        }
        pos = e + 1;
    }
    return "";
}

std::string prefix_hash_hex(const std::string &canon_prefix)
{
    uint64_t h = tt_fnv1a_64(canon_prefix.data(), canon_prefix.size());
    char buf[20];
    snprintf(buf, sizeof buf, "%016llx", (unsigned long long)h);
    return buf;
}

bool is_hostopen_command(const std::u16string &cmd)
{
    std::string u8 = tt_u16_to_utf8(cmd.data(), cmd.size());
    std::string low = tt_ascii_lower_str(u8);
    return low.find("\\hostopen.exe") != std::string::npos || low.find("/hostopen.exe") != std::string::npos;
}

/* Split a freedesktop mimeapps.list semicolon-delimited handler list into non-empty tokens */
std::vector<std::string> split_semi(const std::string &v)
{
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos < v.size()) {
        size_t e = v.find(';', pos);
        if (e == std::string::npos) e = v.size();
        std::string tok = v.substr(pos, e - pos);
        if (!tok.empty()) out.push_back(std::move(tok));
        pos = (e < v.size()) ? e + 1 : v.size();
    }
    return out;
}

std::string join_semi(const std::vector<std::string> &toks)
{
    std::string r;
    for (size_t i = 0; i < toks.size(); i++) {
        if (i) r += ';';
        r += toks[i];
    }
    return r;
}

/* Update $XDG_CONFIG_HOME/mimeapps.list [Default Applications] atomically for desktop_id */
void update_mimeapps(const std::string &desktop_id, const std::vector<std::string> &schemes)
{
    std::string cfg = config_home();
    if (cfg.empty()) return;
    std::string path = cfg + "/mimeapps.list";
    std::string content;
    bool not_found = false;
    if (!read_file_bounded(path, content, &not_found)) {
        /* Never overwrite an existing mimeapps.list on read/size/permission errors. */
        if (!not_found) return;
        if (schemes.empty()) return;
    }

    std::set<std::string> wanted;
    for (const auto &s : schemes) wanted.insert("x-scheme-handler/" + s);

    std::vector<std::string> lines;
    {
        size_t pos = 0;
        while (pos < content.size()) {
            size_t e = content.find('\n', pos);
            if (e == std::string::npos) e = content.size();
            std::string ln = content.substr(pos, e - pos);
            if (!ln.empty() && ln.back() == '\r') ln.pop_back();
            lines.push_back(std::move(ln));
            pos = (e < content.size()) ? e + 1 : content.size();
        }
    }

    std::vector<std::string> out_lines;
    std::set<std::string> emitted;
    bool in_default = false;
    bool saw_default = false;

    auto flush_wanted = [&]() {
        for (const auto &s : schemes) {
            std::string mime = "x-scheme-handler/" + s;
            if (emitted.insert(mime).second)
                out_lines.push_back(mime + "=" + desktop_id);
        }
    };

    for (const auto &ln : lines) {
        if (!ln.empty() && ln[0] == '[') {
            if (in_default) flush_wanted();
            in_default = (ln == "[Default Applications]");
            if (in_default) saw_default = true;
            out_lines.push_back(ln);
            continue;
        }
        if (in_default) {
            size_t eq = ln.find('=');
            if (eq != std::string::npos) {
                std::string k = ln.substr(0, eq);
                std::string v = ln.substr(eq + 1);
                if (k.compare(0, 17, "x-scheme-handler/") == 0) {
                    std::vector<std::string> toks = split_semi(v);
                    std::vector<std::string> others;
                    bool had_ours = false;
                    for (const auto &t : toks) {
                        if (t == desktop_id) had_ours = true;
                        else others.push_back(t);
                    }
                    if (wanted.count(k)) {
                        if (emitted.insert(k).second) {
                            std::vector<std::string> merged;
                            merged.push_back(desktop_id);
                            merged.insert(merged.end(), others.begin(), others.end());
                            out_lines.push_back(k + "=" + join_semi(merged));
                        }
                        continue;
                    }
                    if (had_ours) {
                        if (!others.empty()) out_lines.push_back(k + "=" + join_semi(others));
                        continue;
                    }
                }
            }
        }
        out_lines.push_back(ln);
    }
    if (in_default) {
        flush_wanted();
    } else if (!saw_default && !schemes.empty()) {
        if (!out_lines.empty() && !out_lines.back().empty()) out_lines.push_back("");
        out_lines.push_back("[Default Applications]");
        flush_wanted();
    }

    std::string result;
    for (const auto &ln : out_lines) {
        result += ln;
        result += '\n';
    }
    mkdirs(cfg);
    write_file_if_changed(path, result);
}

bool reg_has_url_protocol(HANDLE hkey)
{
    auto rqv = TT_ADV("RegQueryValueExW", rqv_t);
    if (!rqv) return false;
    DWORD type = 0, cb = 0;
    LONG r = rqv(hkey, (LPCWSTR)u"URL Protocol", nullptr, &type, nullptr, &cb);
    return r == 0 || r == 234 /* ERROR_MORE_DATA */;
}

bool reg_read_command(HANDLE hkey, std::u16string *cmd_out)
{
    auto rgv = TT_ADV("RegGetValueW", rgv_t);
    if (!rgv) return false;
    std::vector<WCHAR> buf(512);
    for (int tries = 0; tries < 4; tries++) {
        DWORD len = (DWORD)(buf.size() * sizeof(WCHAR));
        LONG r = rgv(hkey, (LPCWSTR)u"shell\\open\\command", nullptr,
                     0x6 /* RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ */, nullptr, buf.data(), &len);
        if (r == 234 /* ERROR_MORE_DATA */) {
            buf.resize(len / sizeof(WCHAR) + 64);
            continue;
        }
        if (r != 0) return false;
        *cmd_out = (const char16_t *)buf.data();
        return !cmd_out->empty();
    }
    return false;
}

std::vector<std::string> collect_live_custom_schemes()
{
    std::set<std::string> found;
    auto rok = TT_ADV("RegOpenKeyExW", rok_t);
    auto rek = TT_ADV("RegEnumKeyExW", rek_t);
    auto rck = TT_ADV("RegCloseKey", rck_t);
    if (!rok || !rek || !rck) return {};

    tt_reg_system reg_sys_;
    for (DWORD idx = 0; idx < 65536; idx++) {
        WCHAR name[128];
        DWORD nlen = 128;
        LONG r = rek(HKCR_, idx, name, &nlen, nullptr, nullptr, nullptr, nullptr);
        if (r == 259 /* ERROR_NO_MORE_ITEMS */) break;
        if (r != 0) continue;
        if (nlen < 2 || nlen > 64) continue;
        std::string scheme;
        scheme.reserve(nlen);
        bool ascii_ok = true;
        for (DWORD i = 0; i < nlen; i++) {
            if (name[i] < 0x20 || name[i] > 0x7e) { ascii_ok = false; break; }
            scheme += (char)tt_ascii_tolower((unsigned char)name[i]);
        }
        if (!ascii_ok || !tt_uri_is_valid_scheme(scheme) || tt_uri_is_reserved_host_scheme(scheme))
            continue;
        HANDLE hk = nullptr;
        if (rok(HKCR_, name, 0, 0x20019u /* KEY_READ */, &hk) != 0 || !hk) continue;
        std::u16string cmd;
        if (reg_has_url_protocol(hk) && reg_read_command(hk, &cmd) && !is_hostopen_command(cmd))
            found.insert(scheme);
        rck(hk);
    }
    return std::vector<std::string>(found.begin(), found.end());
}

} // namespace

bool tt_uri_is_valid_scheme(const std::string &scheme)
{
    if (scheme.size() < 2 || scheme.size() > 64) return false;
    unsigned char c0 = (unsigned char)scheme[0];
    if (!(c0 >= 'a' && c0 <= 'z')) return false;
    for (unsigned char c : scheme) {
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'))
            return false;
    }
    return true;
}

bool tt_uri_is_reserved_host_scheme(const std::string &scheme)
{
    static const char *const reserved[] = {
        "http", "https", "mailto", "ftp", "file", "javascript", "data",
        "about", "blob", "ws", "wss", "ssh", "tel", "news", "nntp",
        "snews", "irc", "ircs", "vbscript", "view-source",
    };
    for (const char *r : reserved)
        if (scheme == r) return true;
    return false;
}

bool tt_uri_validate(const char *uri, std::string *scheme_out)
{
    if (!uri || !*uri || uri[0] == '-') return false;
    size_t len = strnlen(uri, 32769);
    if (len < 3 || len > 32768) return false;
    size_t colon = std::string::npos;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)uri[i];
        if (c < 0x20 || c == 0x7f) return false;
        if (colon == std::string::npos && c == ':') colon = i;
    }
    if (colon == std::string::npos || colon < 2 || colon > 64) return false;
    std::string scheme;
    scheme.reserve(colon);
    for (size_t i = 0; i < colon; i++)
        scheme += (char)tt_ascii_tolower((unsigned char)uri[i]);
    if (!tt_uri_is_valid_scheme(scheme)) return false;
    /* Never allow dangerous non-app URI schemes through --open-uri */
    if (scheme == "file" || scheme == "javascript" || scheme == "data" ||
        scheme == "vbscript" || scheme == "ssh")
        return false;
    if (scheme_out) *scheme_out = std::move(scheme);
    return true;
}

int tt_uri_sync_live(bool verbose)
{
    if (!tt_prefix || !*tt_prefix || data_home().empty()) return 1;
    char *rp = realpath(tt_prefix, nullptr);
    std::string root = rp ? rp : tt_prefix;
    free(rp);

    std::vector<std::string> schemes = collect_live_custom_schemes();
    std::string id = prefix_hash_hex(root);
    std::string desktop_name = "titania-uri-" + id + ".desktop";
    std::string desktop_path = apps_dir() + "/" + desktop_name;

    if (schemes.empty()) {
        std::string cur;
        if (read_file_bounded(desktop_path, cur) &&
            de_get(cur, "X-Titania-Owned") == "1" &&
            de_get(cur, "X-Titania-Uri-Handler") == "1") {
            unlink(desktop_path.c_str());
        }
        update_mimeapps(desktop_name, schemes);
        if (verbose) printf("0 custom URI handlers for %s\n", root.c_str());
        return 0;
    }

    std::string runtime = self_exe();
    std::string mime_line;
    for (const auto &s : schemes) {
        mime_line += "x-scheme-handler/";
        mime_line += s;
        mime_line += ';';
    }

    std::string text = "[Desktop Entry]\n";
    text += "Type=Application\n";
    text += "Name=Titania URI Handler\n";
    text += "NoDisplay=true\n";
    text += "Exec=env " + exec_quote("TITANIA_PREFIX=" + root) + " " + exec_quote(runtime) + " --open-uri %u\n";
    text += "MimeType=" + mime_line + "\n";
    text += "X-Titania-Owned=1\n";
    text += "X-Titania-Uri-Handler=1\n";
    text += "X-Titania-Prefix=" + de_escape(root) + "\n";
    text += "X-Titania-Runtime=" + de_escape(runtime) + "\n";

    mkdirs(apps_dir());
    if (!write_file_if_changed(desktop_path, text)) return 1;
    update_mimeapps(desktop_name, schemes);

    if (verbose) {
        printf("%zu custom URI handler%s for %s (%s)\n",
               schemes.size(), schemes.size() == 1 ? "" : "s",
               root.c_str(), desktop_path.c_str());
    }
    return 0;
}

int tt_uri_remove_handlers(const char *prefix)
{
    std::string want;
    if (prefix && *prefix) {
        char *rp = realpath(prefix, nullptr);
        want = rp ? rp : prefix;
        free(rp);
    }
    std::string dir = apps_dir();
    DIR *d = opendir(dir.c_str());
    unsigned removed = 0;
    if (d) {
        while (dirent *de = readdir(d)) {
            const char *n = de->d_name;
            size_t l = strlen(n);
            if (l != 12 + 16 + 8 || strncmp(n, "titania-uri-", 12) != 0 || strcmp(n + 28, ".desktop") != 0)
                continue;
            std::string path = dir + "/" + n;
            std::string content;
            if (!read_file_bounded(path, content)) continue;
            if (de_get(content, "X-Titania-Owned") != "1" || de_get(content, "X-Titania-Uri-Handler") != "1")
                continue;
            if (!want.empty() && de_get(content, "X-Titania-Prefix") != want) continue;
            unlink(path.c_str());
            update_mimeapps(n, {});
            removed++;
        }
        closedir(d);
    }
    printf("removed %u URI handler%s%s%s\n",
           removed, removed == 1 ? "" : "s",
           want.empty() ? "" : " of ", want.c_str());
    return 0;
}

int tt_uri_dispatch_in_prefix(const char *uri)
{
    std::string scheme;
    if (!tt_uri_validate(uri, &scheme)) {
        fprintf(stderr, "titania: invalid URI for --open-uri\n");
        return 2;
    }
    return tt_shell_open_uri_in_prefix(uri);
}

void tt_uri_auto_sync_if_enabled(void)
{
    if (!tt_prefix || !*tt_prefix) return;
    const char *e = getenv("TITANIA_REGISTER_URI_HANDLERS");
    bool enabled = e && strcmp(e, "1") == 0;
    if (!enabled) {
        char *we = tt_env_get("TITANIA_REGISTER_URI_HANDLERS");
        enabled = we && strcmp(we, "1") == 0;
        free(we);
    }
    if (!enabled) return;
    tt_uri_sync_live(false);
}
