/*
 * netsh.exe, a builtin system32 program (src/builtin_programs.cpp): the contexts installers and
 * launchers use.
 *  - advfirewall firewall add|delete|set|show rule, advfirewall set|show <profile> [state],
 *    advfirewall reset; firewall add|delete allowedprogram|portopening, firewall set opmode (the
 *    deprecated XP/2003 context, with Windows' deprecation notice).
 *    Linux has no Windows firewall, so a rule change succeeds as on a Windows machine with the rule
 *    applied. Rules are kept in the registry where Windows keeps them
 *    (HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules,
 *    one REG_SZ per rule in Windows' "v2.30|Action=Allow|Active=TRUE|Dir=In|..." format), so show
 *    and delete see what add wrote, in this and later processes.
 *  - interface show interface, interface ipv4|ip show addresses|config (from iphlpapi).
 *  - winsock reset, http add|delete|show urlacl (reservations kept under
 *    HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters\UrlAclInfo).
 * Output and exit codes follow Windows: "Ok." and 0 on success, Windows' messages and 1 otherwise.
 */
#include "titania.h"
#include "util/fd_io.h"
#include "util/sized_read.h"
#include <string>
#include <vector>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <strings.h>

namespace {

using str = std::string;
using u16 = std::u16string;

str out_buf;
void say(const str &s) { out_buf += s; }
void flush_out()
{
    str o;   /* console programs write CRLF */
    for (char c : out_buf) { if (c == '\n') o += '\r'; o += c; }
    (void)tt_write_all_fd(1, o.data(), o.size());
    out_buf.clear();
}

bool ieq(const str &a, const str &b) { return a.size() == b.size() && !strncasecmp(a.c_str(), b.c_str(), a.size()); }
str lower(str s) { for (auto &c : s) c = (char)tolower((unsigned char)c); return s; }
/* netsh accepts any unambiguous prefix of a context or command word ("adv fire add rule") */
bool word(const str &arg, const char *full, size_t min = 1) { return arg.size() >= min && arg.size() <= strlen(full) && !strncasecmp(arg.c_str(), full, arg.size()); }

u16 w(const str &s) { tt::U16 x(s.c_str()); return x.c_str() ? u16((const char16_t *)x.c_str()) : u16(); }
str u(const u16 &s) { tt::U8 x((const WCHAR *)s.c_str(), (int)s.size()); return x.c_str() ? str(x.c_str()) : str(); }

/* ------------------------------------------------------------------ registry through advapi32 */

template <typename F> F api(const char *dll, const char *name) { return (F)tt_builtin_lookup(dll, name); }
#define HKLM ((HANDLE)(ULONG_PTR)0x80000002)

HANDLE reg_open(const char *path, bool create)
{
    HANDLE k = nullptr; u16 p = w(path);
    if (create) api<LONG (WINAPI *)(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, void *, HANDLE *, DWORD *)>("advapi32", "RegCreateKeyExW")(HKLM, (LPCWSTR)p.c_str(), 0, nullptr, 0, 0xF003F, nullptr, &k, nullptr);
    else api<LONG (WINAPI *)(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *)>("advapi32", "RegOpenKeyExW")(HKLM, (LPCWSTR)p.c_str(), 0, 0x20019, &k);
    return k;
}
void reg_close(HANDLE k) { if (k) api<LONG (WINAPI *)(HANDLE)>("advapi32", "RegCloseKey")(k); }
struct RegValue { str name, data; DWORD type; };
std::vector<RegValue> reg_values(HANDLE k)
{
    std::vector<RegValue> r;
    if (!k) return r;
    auto enum_value = api<LONG (WINAPI *)(HANDLE, DWORD, LPWSTR, DWORD *, DWORD *, DWORD *, BYTE *, DWORD *)>("advapi32", "RegEnumValueW");
    for (DWORD i = 0; ; i++) {
        WCHAR name[512]; DWORD nl = 512, type = 0, dl = 0;
        if (enum_value(k, i, name, &nl, nullptr, &type, nullptr, &dl)) break;
        std::vector<BYTE> d(dl + 2);
        nl = 512; dl = (DWORD)d.size();
        if (enum_value(k, i, name, &nl, nullptr, &type, d.data(), &dl)) break;
        RegValue v; v.name = u(u16((const char16_t *)name, nl)); v.type = type;
        if (type == 1 || type == 2) { u16 s((const char16_t *)d.data(), dl / 2); while (!s.empty() && !s.back()) s.pop_back(); v.data = u(s); }
        else if (type == 4 && dl == 4) v.data = std::to_string(*(DWORD *)d.data());
        r.push_back(v);
    }
    return r;
}
void reg_set_sz(HANDLE k, const str &name, const str &val)
{
    u16 n = w(name), v = w(val);
    api<LONG (WINAPI *)(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD)>("advapi32", "RegSetValueExW")(k, (LPCWSTR)n.c_str(), 0, 1, (const BYTE *)v.c_str(), (DWORD)(v.size() + 1) * 2);
}
void reg_set_dword(HANDLE k, const str &name, DWORD val)
{
    u16 n = w(name);
    api<LONG (WINAPI *)(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD)>("advapi32", "RegSetValueExW")(k, (LPCWSTR)n.c_str(), 0, 4, (const BYTE *)&val, 4);
}
void reg_delete(HANDLE k, const str &name) { u16 n = w(name); api<LONG (WINAPI *)(HANDLE, LPCWSTR)>("advapi32", "RegDeleteValueW")(k, (LPCWSTR)n.c_str()); }

/* ------------------------------------------------------------------ arguments */

struct Args {
    std::vector<std::pair<str, str>> kv;   /* key=value, keys lower case, in order */
    std::vector<str> bare;
    const str *get(const char *k) const { for (auto &p : kv) if (p.first == k) return &p.second; return nullptr; }
};
/* netsh takes an unambiguous prefix of a tag ("prog=" for program=); "direction" is taken for dir
 * (installers write it, the 4Classic setup among them) */
str canonical_tag(const str &t)
{
    static const char *const tags[] = { "name", "dir", "action", "program", "service", "description", "enable", "profile", "localip",
                                        "remoteip", "localport", "remoteport", "protocol", "interfacetype", "rmtcomputergrp", "rmtusrgrp",
                                        "edge", "security", "type", "url", "user", "sddl", "listen", "delegate", "mode", "port", "group",
                                        "localuser" };
    if (t == "direction") return "dir";
    const char *hit = nullptr;
    for (const char *x : tags) {
        if (t == x) return t;
        if (t.size() < strlen(x) && !strncmp(t.c_str(), x, t.size())) { if (hit) return t; hit = x; }
    }
    return hit ? str(hit) : t;
}
Args parse(const std::vector<str> &a, size_t from, size_t to)
{
    Args r;
    for (size_t i = from; i < to; i++) {
        size_t eq = a[i].find('=');
        if (eq == str::npos) r.bare.push_back(a[i]);
        else r.kv.push_back({ canonical_tag(lower(a[i].substr(0, eq))), a[i].substr(eq + 1) });
    }
    return r;
}

/* ------------------------------------------------------------------ firewall rules */

const char *const RULES_KEY = "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules";

struct Rule {
    str id;                       /* the registry value name */
    str name, desc, app, svc, action = "Allow", dir = "In";
    bool active = true, edge = false;
    int protocol = 256;           /* 256: any */
    std::vector<str> profiles;    /* empty: all */
    str lport, rport, laddr, raddr, iftype;
};

str proto_name(int p)
{
    switch (p) { case 256: return "Any"; case 6: return "TCP"; case 17: return "UDP"; case 1: return "ICMPv4"; case 58: return "ICMPv6"; }
    return std::to_string(p);
}
/* netsh's protocol= values; -1: not valid */
int proto_parse(const str &s)
{
    if (ieq(s, "any")) return 256;
    if (ieq(s, "tcp")) return 6;
    if (ieq(s, "udp")) return 17;
    if (!strncasecmp(s.c_str(), "icmpv4", 6)) return 1;
    if (!strncasecmp(s.c_str(), "icmpv6", 6)) return 58;
    char *e; long n = strtol(s.c_str(), &e, 10);
    return !s.empty() && !*e && n >= 0 && n <= 255 ? (int)n : -1;
}

Rule rule_from_string(const str &id, const str &s)
{
    Rule r; r.id = id; r.protocol = 256;
    size_t a = 0;
    while (a < s.size()) {
        size_t b = s.find('|', a); if (b == str::npos) b = s.size();
        str f = s.substr(a, b - a); a = b + 1;
        size_t eq = f.find('=');
        if (eq == str::npos) continue;
        str k = f.substr(0, eq), v = f.substr(eq + 1);
        auto add = [](str &list, const str &x) { if (!list.empty()) list += ','; list += x; };
        if (k == "Action") r.action = v;
        else if (k == "Active") r.active = ieq(v, "TRUE");
        else if (k == "Dir") r.dir = v;
        else if (k == "Protocol") r.protocol = atoi(v.c_str());
        else if (k == "Profile") r.profiles.push_back(v);
        else if (k == "LPort") add(r.lport, v);
        else if (k == "RPort") add(r.rport, v);
        else if (k == "LA4" || k == "LA6") add(r.laddr, v);
        else if (k == "RA4" || k == "RA6") add(r.raddr, v);
        else if (k == "App") r.app = v;
        else if (k == "Svc") r.svc = v;
        else if (k == "Name") r.name = v;
        else if (k == "Desc") r.desc = v;
        else if (k == "Edge") r.edge = ieq(v, "TRUE");
        else if (k == "IFType") add(r.iftype, v);
    }
    return r;
}
str rule_to_string(const Rule &r)
{
    str s = "v2.30|Action=" + r.action + "|Active=" + (r.active ? "TRUE" : "FALSE") + "|Dir=" + r.dir + "|";
    if (r.protocol != 256) s += "Protocol=" + std::to_string(r.protocol) + "|";
    for (auto &p : r.profiles) s += "Profile=" + p + "|";
    auto each = [&](const char *k, const str &list) {
        size_t a = 0;
        while (a < list.size()) { size_t b = list.find(',', a); if (b == str::npos) b = list.size(); s += str(k) + "=" + list.substr(a, b - a) + "|"; a = b + 1; }
    };
    each("LPort", r.lport); each("RPort", r.rport);
    for (const str *l : { &r.laddr, &r.raddr }) {
        size_t a = 0;
        while (a < l->size()) {
            size_t b = l->find(',', a); if (b == str::npos) b = l->size();
            str x = l->substr(a, b - a); a = b + 1;
            s += str(l == &r.laddr ? "LA" : "RA") + (x.find(':') != str::npos ? "6=" : "4=") + x + "|";
        }
    }
    each("IFType", r.iftype);
    if (!r.app.empty()) s += "App=" + r.app + "|";
    if (!r.svc.empty()) s += "Svc=" + r.svc + "|";
    s += "Name=" + r.name + "|";
    if (!r.desc.empty()) s += "Desc=" + r.desc + "|";
    if (r.edge) s += "Edge=TRUE|";
    return s;
}
std::vector<Rule> load_rules()
{
    std::vector<Rule> r;
    HANDLE k = reg_open(RULES_KEY, false);
    for (auto &v : reg_values(k)) if (v.type == 1) r.push_back(rule_from_string(v.name, v.data));
    reg_close(k);
    return r;
}

/* "Profiles" as netsh shows them */
str profiles_text(const Rule &r)
{
    if (r.profiles.empty()) return "Domain,Private,Public";
    str s;
    for (const char *p : { "Domain", "Private", "Public" }) for (auto &x : r.profiles) if (ieq(x, p)) { if (!s.empty()) s += ','; s += p; }
    return s;
}
/* profile=public,private / any; false: not valid */
bool parse_profiles(const str &v, std::vector<str> &out)
{
    out.clear();
    size_t a = 0;
    while (a <= v.size()) {
        size_t b = v.find(',', a); if (b == str::npos) b = v.size();
        str x = v.substr(a, b - a); a = b + 1;
        if (ieq(x, "any")) { out.clear(); return true; }
        if (ieq(x, "public")) out.push_back("Public");
        else if (ieq(x, "private")) out.push_back("Private");
        else if (ieq(x, "domain")) out.push_back("Domain");
        else return false;
        if (b == v.size()) break;
    }
    if (out.size() == 3) out.clear();   /* all three: stored like any */
    return true;
}
str address_text(const str &a) { return a.empty() ? "Any" : a; }

void usage_error()
{
    say("\nA specified value is not valid.\n\n");
}

/* the fields add rule and set rule's "new" section take; false: a value is not valid (msg printed) */
bool apply_fields(Rule &r, const Args &a, bool adding)
{
    for (auto &p : a.kv) {
        const str &k = p.first, &v = p.second;
        if (k == "name") r.name = v;
        else if (k == "dir") { if (ieq(v, "in")) r.dir = "In"; else if (ieq(v, "out")) r.dir = "Out"; else { usage_error(); return false; } }
        else if (k == "action") {
            if (ieq(v, "allow")) r.action = "Allow"; else if (ieq(v, "block")) r.action = "Block"; else if (ieq(v, "bypass")) r.action = "Bypass";
            else { usage_error(); return false; }
        }
        else if (k == "program") r.app = v;
        else if (k == "service") r.svc = ieq(v, "any") ? str("*") : v;
        else if (k == "description") r.desc = v;
        else if (k == "enable") { if (ieq(v, "yes")) r.active = true; else if (ieq(v, "no")) r.active = false; else { usage_error(); return false; } }
        else if (k == "profile") { if (!parse_profiles(v, r.profiles)) { usage_error(); return false; } }
        else if (k == "localip") r.laddr = ieq(v, "any") ? str() : v;
        else if (k == "remoteip") r.raddr = ieq(v, "any") ? str() : v;
        else if (k == "localport") r.lport = ieq(v, "any") ? str() : v;
        else if (k == "remoteport") r.rport = ieq(v, "any") ? str() : v;
        else if (k == "protocol") { int pr = proto_parse(v); if (pr < 0) { usage_error(); return false; } r.protocol = pr; }
        else if (k == "interfacetype") {
            if (ieq(v, "any")) r.iftype.clear(); else if (ieq(v, "wireless")) r.iftype = "Wireless"; else if (ieq(v, "lan")) r.iftype = "Lan";
            else if (ieq(v, "ras")) r.iftype = "RemoteAccess"; else { usage_error(); return false; }
        }
        else if (k == "edge") { if (ieq(v, "yes")) r.edge = true; else if (ieq(v, "no") || ieq(v, "deferapp") || ieq(v, "deferuser")) r.edge = false; else { usage_error(); return false; } }
        else if (k == "security" || k == "rmtcomputergrp" || k == "rmtusrgrp" || k == "localuser" || k == "group") { /* IPsec and groups: accepted, not modelled */ }
        else { usage_error(); return false; }
    }
    /* ports need TCP or UDP (Windows: "The specified protocol is not valid for ports") */
    if ((!r.lport.empty() || !r.rport.empty()) && r.protocol != 6 && r.protocol != 17) {
        say("\nA specified port value is not valid.\n\n");
        (void)adding;
        return false;
    }
    return true;
}

/* rules a delete/set/show selects: name (or all), and the optional filters */
bool matches(const Rule &r, const Args &f)
{
    const str *n = f.get("name");
    if (n && !ieq(*n, "all") && !ieq(r.name, *n)) return false;
    if (const str *d = f.get("dir")) if (!ieq(r.dir, *d)) return false;
    if (const str *p = f.get("program")) if (!ieq(r.app, *p)) return false;
    if (const str *s = f.get("service")) if (!ieq(r.svc, *s)) return false;
    if (const str *pr = f.get("protocol")) if (proto_parse(*pr) != r.protocol) return false;
    if (const str *lp = f.get("localport")) if (!ieq(r.lport, *lp)) return false;
    if (const str *rp = f.get("remoteport")) if (!ieq(r.rport, *rp)) return false;
    if (const str *li = f.get("localip")) if (!ieq(address_text(r.laddr), *li)) return false;
    if (const str *ri = f.get("remoteip")) if (!ieq(address_text(r.raddr), *ri)) return false;
    if (const str *pf = f.get("profile")) {
        std::vector<str> want;
        if (!parse_profiles(*pf, want)) return false;
        if (want.empty() != r.profiles.empty()) return false;
        for (auto &x : want) { bool found = false; for (auto &y : r.profiles) if (ieq(x, y)) found = true; if (!found) return false; }
    }
    return true;
}

str new_guid()
{
    uint8_t g[16]; if (getentropy(g, 16)) for (int i = 0; i < 16; i++) g[i] = (uint8_t)rand();
    g[6] = (uint8_t)((g[6] & 0x0F) | 0x40); g[8] = (uint8_t)((g[8] & 0x3F) | 0x80);
    char s[40];
    snprintf(s, sizeof s, "{%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X}", g[0], g[1], g[2], g[3], g[4], g[5], g[6], g[7], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
    return s;
}

const char *const NO_MATCH = "No rules match the specified criteria.\n\n";

/* what would block traffic: nothing here does, so nothing is stored (docs/UNSUPPORTED.md) */
int refuse_block() { say("\nThe request is not supported.\n\n"); return 1; }

int fw_reg_error()
{
    say("An error occurred while attempting to contact the Windows Defender Firewall service. Make sure that the service is running and try your request again.\n\n");
    return 1;
}

int rule_add(const Args &a)
{
    if (!a.bare.empty()) { usage_error(); return 1; }
    if (!a.get("name") || !a.get("dir") || !a.get("action")) {
        say("\nThe following required parameters are missing: name, dir, action.\n"
            "Usage: add rule name=<string> dir=in|out action=allow|block|bypass [program=<path>] [service=<name>|any]\n"
            "      [description=<string>] [enable=yes|no] [profile=public|private|domain|any[,...]]\n"
            "      [localip=any|<addresses>] [remoteip=any|<addresses>] [localport=<ports>|any] [remoteport=<ports>|any]\n"
            "      [protocol=0-255|icmpv4|icmpv6|tcp|udp|any] [interfacetype=wireless|lan|ras|any] [edge=yes|deferapp|deferuser|no]\n\n");
        return 1;
    }
    Rule r;
    if (!apply_fields(r, a, true)) return 1;
    if (r.name.empty() || ieq(r.name, "all")) { say("\nThe rule name \"all\" is reserved and cannot be used.\n\n"); return 1; }
    if (r.action == "Block") return refuse_block();
    HANDLE k = reg_open(RULES_KEY, true);
    if (!k) return fw_reg_error();
    reg_set_sz(k, new_guid(), rule_to_string(r));
    reg_close(k);
    say("Ok.\n\n");
    return 0;
}

int rule_delete(const Args &a)
{
    const str *n = a.get("name");
    if (!n || !a.bare.empty()) { usage_error(); return 1; }
    if (ieq(*n, "all") && a.kv.size() == 1) { say("\n'name=all' requires at least one other parameter.\n\n"); return 1; }
    std::vector<Rule> rules = load_rules();
    HANDLE k = reg_open(RULES_KEY, true);
    if (!k) return fw_reg_error();
    int deleted = 0;
    for (auto &r : rules) if (matches(r, a)) { reg_delete(k, r.id); deleted++; }
    reg_close(k);
    if (!deleted) { say(str("\n") + NO_MATCH); return 1; }
    say("\nDeleted " + std::to_string(deleted) + " rule(s).\nOk.\n\n");
    return 0;
}

int rule_set(const std::vector<str> &args, size_t from)
{
    size_t nw = from;
    while (nw < args.size() && !ieq(args[nw], "new")) nw++;
    Args filter = parse(args, from, nw), changes = parse(args, nw < args.size() ? nw + 1 : nw, args.size());
    if (!filter.get("name") || nw >= args.size() || changes.kv.empty() || !filter.bare.empty() || !changes.bare.empty()) { usage_error(); return 1; }
    bool changes_cover = false;
    for (auto &p : changes.kv)
        if (p.first != "name" && p.first != "description" && p.first != "enable" && p.first != "action" && p.first != "group")
            { changes_cover = true; break; }
    std::vector<Rule> updated;
    for (auto &r : load_rules()) {
        if (!matches(r, filter)) continue;
        Rule c = r;
        if (!apply_fields(c, changes, false)) return 1;
        /* CLR-42 (docs/DECISIONS.md): refuse enabling/creating a block rule or changing what an active block rule covers. */
        if (ieq(c.action, "Block") && (!ieq(r.action, "Block") || (c.active && (!r.active || changes_cover)))) return refuse_block();
        updated.push_back(c);
    }
    if (updated.empty()) { say(str("\n") + NO_MATCH); return 1; }
    HANDLE k = reg_open(RULES_KEY, true);
    if (!k) return fw_reg_error();
    for (auto &c : updated) reg_set_sz(k, c.id, rule_to_string(c));
    reg_close(k);
    say("\nUpdated " + std::to_string(updated.size()) + " rule(s).\nOk.\n\n");
    return 0;
}

void show_line(const char *label, const str &v, bool colon = true)
{
    str l = label; if (colon) l += ':';
    while (l.size() < 38) l += ' ';
    say(l + v + "\n");
}
int rule_show(const Args &a)
{
    const str *n = a.get("name");
    if (!n) { usage_error(); return 1; }
    bool verbose = false;
    for (auto &b : a.bare) if (ieq(b, "verbose")) verbose = true; else { usage_error(); return 1; }
    Args filter = a;
    for (size_t i = 0; i < filter.kv.size(); ) if (filter.kv[i].first == "type") filter.kv.erase(filter.kv.begin() + (long)i); else i++;
    if (const str *t = a.get("type")) if (ieq(*t, "dynamic")) { say(str("\n") + NO_MATCH); return 1; }
    int shown = 0;
    for (auto &r : load_rules()) {
        if (!matches(r, filter)) continue;
        shown++;
        say("\n");
        show_line("Rule Name", r.name);
        say("----------------------------------------------------------------------\n");
        if (verbose) show_line("Description", r.desc);
        show_line("Enabled", r.active ? "Yes" : "No");
        show_line("Direction", r.dir);
        show_line("Profiles", profiles_text(r));
        show_line("Grouping", "");
        show_line("LocalIP", address_text(r.laddr));
        show_line("RemoteIP", address_text(r.raddr));
        show_line("Protocol", proto_name(r.protocol));
        if (r.protocol == 6 || r.protocol == 17) { show_line("LocalPort", r.lport.empty() ? "Any" : r.lport); show_line("RemotePort", r.rport.empty() ? "Any" : r.rport); }
        show_line("Edge traversal", r.edge ? "Yes" : "No");
        if (verbose) {
            if (!r.app.empty()) show_line("Program", r.app);
            if (!r.svc.empty()) show_line("Service", r.svc == "*" ? str("Any") : r.svc);
            show_line("InterfaceTypes", r.iftype.empty() ? str("Any") : r.iftype);
            show_line("Security", "NotRequired");
            show_line("Rule source", "Local Setting");
        }
        show_line("Action", r.action);
    }
    if (!shown) { say(str("\n") + NO_MATCH); return 1; }
    say("Ok.\n\n");
    return 0;
}

/* ------------------------------------------------------------------ profiles (advfirewall set/show) */

const char *const POLICY_KEY = "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy";
struct Profile { const char *word, *key, *title; };
const Profile PROFILES[] = { { "domainprofile", "DomainProfile", "Domain Profile" }, { "privateprofile", "StandardProfile", "Private Profile" },
                             { "publicprofile", "PublicProfile", "Public Profile" } };
/* the profiles a word names (allprofiles, currentprofile = the public one here: no domain, unidentified network) */
std::vector<const Profile *> profiles_of(const str &a)
{
    std::vector<const Profile *> r;
    if (word(a, "allprofiles", 2)) for (auto &p : PROFILES) r.push_back(&p);
    else if (word(a, "currentprofile", 2)) r.push_back(&PROFILES[2]);
    else for (auto &p : PROFILES) if (word(a, p.word, 2)) r.push_back(&p);
    return r;
}
bool firewall_on(const Profile *p)
{
    HANDLE k = reg_open((str(POLICY_KEY) + "\\" + p->key).c_str(), false);
    bool on = true;   /* Windows' default */
    for (auto &v : reg_values(k)) if (ieq(v.name, "EnableFirewall") && v.type == 4) on = v.data != "0";
    reg_close(k);
    return on;
}

int advfirewall_set(const std::vector<str> &a, size_t i)
{
    if (i + 1 >= a.size()) { usage_error(); return 1; }
    std::vector<const Profile *> ps = profiles_of(a[i]);
    if (ps.empty()) { say("The following command was not found: advfirewall set " + a[i] + ".\n"); return 1; }
    if (i + 2 < a.size() && ieq(a[i + 1], "state")) {
        const str &v = a[i + 2];
        DWORD on;
        if (ieq(v, "on")) on = 1; else if (ieq(v, "off")) on = 0; else if (ieq(v, "notconfigured")) on = 1; else { usage_error(); return 1; }
        for (const Profile *p : ps) {
            HANDLE k = reg_open((str(POLICY_KEY) + "\\" + p->key).c_str(), true);
            if (!k) return fw_reg_error();
            reg_set_dword(k, "EnableFirewall", on);
            reg_close(k);
        }
        say("Ok.\n\n");
        return 0;
    }
    if (i + 2 < a.size() && word(a[i + 1], "firewallpolicy") && (lower(a[i + 2]).find("blockoutbound") != str::npos || lower(a[i + 2]).find("blockinboundalways") != str::npos))
        return refuse_block();
    /* firewallpolicy, logging, settings: accepted (nothing to enforce) */
    if (i + 2 < a.size() && (word(a[i + 1], "firewallpolicy") || word(a[i + 1], "logging") || word(a[i + 1], "settings"))) { say("Ok.\n\n"); return 0; }
    usage_error();
    return 1;
}
int advfirewall_show(const std::vector<str> &a, size_t i)
{
    std::vector<const Profile *> ps = i < a.size() ? profiles_of(a[i]) : profiles_of("allprofiles");
    if (ps.empty()) { say("The following command was not found: advfirewall show " + a[i] + ".\n"); return 1; }
    for (const Profile *p : ps) {
        say(str("\n") + p->title + " Settings: \n----------------------------------------------------------------------\n");
        show_line("State", firewall_on(p) ? "ON" : "OFF", false);
        if (!(i + 1 < a.size() && ieq(a[i + 1], "state"))) {
            show_line("Firewall Policy", "BlockInbound,AllowOutbound", false);
            show_line("LocalFirewallRules", "N/A (GPO-store only)", false);
            show_line("LocalConSecRules", "N/A (GPO-store only)", false);
            show_line("InboundUserNotification", "Enable", false);
            show_line("RemoteManagement", "Disable", false);
            show_line("UnicastResponseToMulticast", "Enable", false);
        }
        say("\n");
    }
    say("Ok.\n\n");
    return 0;
}

/* ------------------------------------------------------------------ the deprecated "firewall" context */

void deprecated_notice()
{
    say("\nIMPORTANT: Command executed successfully.\n"
        "However, \"netsh firewall\" is deprecated;\n"
        "use \"netsh advfirewall firewall\" instead.\n"
        "For more information on using \"netsh advfirewall firewall\" commands\n"
        "instead of \"netsh firewall\", see KB article 947709\n"
        "at https://go.microsoft.com/fwlink/?linkid=121488 .\n\n");
}
int legacy_firewall(const std::vector<str> &a, size_t i)
{
    if (i + 1 >= a.size()) { usage_error(); return 1; }
    bool add = word(a[i], "add"), del = word(a[i], "delete"), set = word(a[i], "set");
    Args p = parse(a, i + 2, a.size());
    /* positional forms: "add allowedprogram C:\x.exe Name ENABLE", "add portopening TCP 80 Name" */
    if (word(a[i + 1], "allowedprogram") && (add || del || set)) {
        str prog, name, mode = "ENABLE";
        if (const str *v = p.get("program")) prog = *v; else if (p.bare.size() > 0) prog = p.bare[0];
        if (const str *v = p.get("name")) name = *v; else if (p.bare.size() > 1) name = p.bare[1];
        if (const str *v = p.get("mode")) mode = *v; else if (p.bare.size() > 2) mode = p.bare[2];
        if (prog.empty() || ((add || set) && name.empty())) { usage_error(); return 1; }
        std::vector<Rule> rules = load_rules();
        HANDLE k = reg_open(RULES_KEY, true);
        if (!k) return fw_reg_error();
        for (auto &r : rules) if (ieq(r.app, prog) && r.dir == "In") reg_delete(k, r.id);
        if (add || set) {
            Rule r; r.name = name; r.app = prog; r.active = !ieq(mode, "DISABLE");
            reg_set_sz(k, new_guid(), rule_to_string(r));
        }
        reg_close(k);
        deprecated_notice();
        say("Ok.\n\n");
        return 0;
    }
    if (word(a[i + 1], "portopening") && (add || del || set)) {
        str proto, port, name, mode = "ENABLE";
        if (const str *v = p.get("protocol")) proto = *v; else if (p.bare.size() > 0) proto = p.bare[0];
        if (const str *v = p.get("port")) port = *v; else if (p.bare.size() > 1) port = p.bare[1];
        if (const str *v = p.get("name")) name = *v; else if (p.bare.size() > 2) name = p.bare[2];
        if (const str *v = p.get("mode")) mode = *v; else if (p.bare.size() > 3) mode = p.bare[3];
        if (proto.empty() || port.empty() || ((add || set) && name.empty())) { usage_error(); return 1; }
        std::vector<int> protos;
        if (ieq(proto, "all")) protos = { 6, 17 }; else { int pr = proto_parse(proto); if (pr != 6 && pr != 17) { usage_error(); return 1; } protos = { pr }; }
        std::vector<Rule> rules = load_rules();
        HANDLE k = reg_open(RULES_KEY, true);
        if (!k) return fw_reg_error();
        for (auto &r : rules) for (int pr : protos) if (r.protocol == pr && r.lport == port && r.dir == "In" && r.app.empty()) reg_delete(k, r.id);
        if (add || set) for (int pr : protos) {
            Rule r; r.name = name; r.protocol = pr; r.lport = port; r.active = !ieq(mode, "DISABLE");
            reg_set_sz(k, new_guid(), rule_to_string(r));
        }
        reg_close(k);
        deprecated_notice();
        say("Ok.\n\n");
        return 0;
    }
    if (set && word(a[i + 1], "opmode")) {
        str mode; if (const str *v = p.get("mode")) mode = *v; else if (!p.bare.empty()) mode = p.bare[0];
        if (!ieq(mode, "enable") && !ieq(mode, "disable")) { usage_error(); return 1; }
        const str *ex = p.get("exceptions");
        if (!ex && p.bare.size() > 1) ex = &p.bare[1];
        if (ex && ieq(*ex, "disable")) return refuse_block();
        for (auto &pf : PROFILES) {
            HANDLE k = reg_open((str(POLICY_KEY) + "\\" + pf.key).c_str(), true);
            if (!k) return fw_reg_error();
            reg_set_dword(k, "EnableFirewall", ieq(mode, "enable"));
            reg_close(k);
        }
        deprecated_notice();
        say("Ok.\n\n");
        return 0;
    }
    return -1;
}

/* ------------------------------------------------------------------ interface */

struct IP_ADAPTER_ADDRESSES_ {   /* the fields used, Windows layout (pointers are native size) */
    ULONG Length; DWORD IfIndex; IP_ADAPTER_ADDRESSES_ *Next; char *AdapterName;
    struct UNICAST { ULONG Length; DWORD Flags; UNICAST *Next; struct { void *lpSockaddr; INT iSockaddrLength; } Address; } *FirstUnicastAddress;
    void *FirstAnycastAddress, *FirstMulticastAddress, *FirstDnsServerAddress;
    WCHAR *DnsSuffix, *Description, *FriendlyName;
    BYTE PhysicalAddress[8]; ULONG PhysicalAddressLength, Flags, Mtu; DWORD IfType; int OperStatus;
};
int interface_cmd(const std::vector<str> &a, size_t i)
{
    typedef ULONG (WINAPI *gaa_t)(ULONG, ULONG, void *, void *, ULONG *);
    gaa_t gaa = api<gaa_t>("iphlpapi", "GetAdaptersAddresses");
    ULONG len = 0;
    std::vector<uint8_t> buf;
    if (gaa) { gaa(0, 0, nullptr, nullptr, &len); if (tt_sized_read(len, 111 /* ERROR_BUFFER_OVERFLOW */, [&](ULONG &n) { buf.resize(n ? n : 1); return gaa(0, 0, nullptr, buf.data(), &n); })) buf.clear(); }
    IP_ADAPTER_ADDRESSES_ *first = buf.empty() ? nullptr : (IP_ADAPTER_ADDRESSES_ *)buf.data();
    bool show = i < a.size() && word(a[i], "show");
    if (show && i + 1 < a.size() && word(a[i + 1], "interface")) {
        say("\nAdmin State    State          Type             Interface Name\n"
            "-------------------------------------------------------------------------\n");
        for (auto *p = first; p; p = p->Next) {
            if (p->IfType == 24 /* loopback */) continue;
            char line[256];
            snprintf(line, sizeof line, "%-15s%-15s%-17s%s\n", "Enabled", p->OperStatus == 1 ? "Connected" : "Disconnected", "Dedicated",
                     p->FriendlyName ? u(u16((const char16_t *)p->FriendlyName)).c_str() : "");
            say(line);
        }
        say("\n");
        return 0;
    }
    /* interface ipv4 show addresses | interface ip show config */
    if (i + 2 < a.size() && (word(a[i], "ipv4", 2) || word(a[i], "ip", 2)) && word(a[i + 1], "show") &&
        (word(a[i + 2], "addresses") || word(a[i + 2], "config") || word(a[i + 2], "ipaddresses"))) {
        for (auto *p = first; p; p = p->Next) {
            say("\nConfiguration for interface \"" + (p->FriendlyName ? u(u16((const char16_t *)p->FriendlyName)) : str()) + "\"\n");
            show_line("    DHCP enabled", p->IfType == 24 ? "No" : "Yes");
            for (auto *ua = p->FirstUnicastAddress; ua; ua = ua->Next) {
                const uint8_t *sa = (const uint8_t *)ua->Address.lpSockaddr;
                if (!sa || *(const uint16_t *)sa != 2 /* AF_INET */) continue;
                char ip[32]; snprintf(ip, sizeof ip, "%u.%u.%u.%u", sa[4], sa[5], sa[6], sa[7]);
                show_line("    IP Address", ip);
            }
        }
        say("\n");
        return 0;
    }
    return -1;
}

/* ------------------------------------------------------------------ http urlacl */

const char *const URLACL_KEY = "SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters\\UrlAclInfo";
int http_cmd(const std::vector<str> &a, size_t i)
{
    if (i + 1 >= a.size() || !word(a[i + 1], "urlacl")) return -1;
    Args p = parse(a, i + 2, a.size());
    const str *url = p.get("url");
    if (word(a[i], "add")) {
        const str *user = p.get("user"), *sddl = p.get("sddl");
        if (!url || (!user && !sddl)) { say("\nThe parameter is incorrect.\n\n"); return 1; }
        HANDLE k = reg_open(URLACL_KEY, true);
        if (!k) { say("\nUrl reservation add failed, Error: 5\nAccess is denied.\n\n"); return 1; }
        for (auto &v : reg_values(k)) if (ieq(v.name, *url)) { reg_close(k); say("\nUrl reservation add failed, Error: 183\nCannot create a file when that file already exists.\n\n"); return 1; }
        reg_set_sz(k, *url, sddl ? *sddl : "D:(A;;GX;;;" + *user + ")");
        reg_close(k);
        say("\nURL reservation successfully added\n\n");
        return 0;
    }
    if (word(a[i], "delete")) {
        if (!url) { say("\nThe parameter is incorrect.\n\n"); return 1; }
        HANDLE k = reg_open(URLACL_KEY, true);
        if (!k) { say("\nUrl reservation delete failed, Error: 5\nAccess is denied.\n\n"); return 1; }
        bool found = false;
        for (auto &v : reg_values(k)) if (ieq(v.name, *url)) { reg_delete(k, v.name); found = true; }
        reg_close(k);
        if (!found) { say("\nUrl reservation delete failed, Error: 2\nThe system cannot find the file specified.\n\n"); return 1; }
        say("\nURL reservation successfully deleted\n\n");
        return 0;
    }
    if (word(a[i], "show")) {
        say("\nURL Reservations: \n----------------- \n\n");
        HANDLE k = reg_open(URLACL_KEY, false);
        for (auto &v : reg_values(k)) {
            if (url && !ieq(v.name, *url)) continue;
            say("    Reserved URL            : " + v.name + " \n");
            size_t s = v.data.find(";;;");
            str user = s == str::npos ? v.data : v.data.substr(s + 3, v.data.find(')', s) - s - 3);
            say("        User: " + user + "\n            Listen: Yes\n            Delegate: No\n            SDDL: " + v.data + " \n\n");
        }
        reg_close(k);
        return 0;
    }
    return -1;
}

/* ------------------------------------------------------------------ dispatch */

int run(const std::vector<str> &a)
{
    if (a.empty()) return 0;
    size_t i = 0;
    if (a[0] == "/?" || a[0] == "-?" || word(a[0], "help", 4) || a[0] == "?") {
        say("\nUsage: netsh [-a AliasFile] [-c Context] [-r RemoteMachine] [-u [DomainName\\]UserName] [-p Password | *]\n"
            "             [Command | -f ScriptFile]\n\nThe following commands are available:\n\n"
            "Commands in this context:\n"
            "advfirewall    - Changes to the `netsh advfirewall' context.\n"
            "firewall       - Changes to the `netsh firewall' context.\n"
            "http           - Changes to the `netsh http' context.\n"
            "interface      - Changes to the `netsh interface' context.\n"
            "winsock        - Changes to the `netsh winsock' context.\n\n");
        return 0;
    }
    int r = -1;
    if (word(a[i], "advfirewall", 3)) {
        i++;
        if (i + 1 < a.size() && word(a[i], "firewall", 4)) {
            i++;
            if (i + 1 < a.size() && word(a[i + 1], "rule")) {
                Args args = parse(a, i + 2, a.size());
                if (word(a[i], "add")) r = rule_add(args);
                else if (word(a[i], "delete")) r = rule_delete(args);
                else if (word(a[i], "set")) r = rule_set(a, i + 2);
                else if (word(a[i], "show")) r = rule_show(args);
            }
        } else if (i < a.size() && word(a[i], "set")) r = advfirewall_set(a, i + 1);
        else if (i < a.size() && word(a[i], "show")) r = advfirewall_show(a, i + 1);
        else if (i < a.size() && word(a[i], "reset") && i + 1 == a.size()) {
            HANDLE k = reg_open(RULES_KEY, true);
            if (!k) {
                r = fw_reg_error();
            } else {
                for (auto &v : reg_values(k)) reg_delete(k, v.name);
                reg_close(k);
                bool ok = true;
                for (auto &p : PROFILES) {
                    HANDLE pk = reg_open((str(POLICY_KEY) + "\\" + p.key).c_str(), true);
                    if (!pk) { r = fw_reg_error(); ok = false; break; }
                    reg_set_dword(pk, "EnableFirewall", 1);
                    reg_close(pk);
                }
                if (ok) { say("Ok.\n\n"); r = 0; }
            }
        }
    } else if (word(a[i], "firewall", 4)) r = legacy_firewall(a, i + 1);
    else if (word(a[i], "interface", 3)) r = interface_cmd(a, i + 1);
    else if (word(a[i], "winsock", 3) && i + 1 < a.size() && word(a[i + 1], "reset") && i + 2 == a.size()) {
        say("\nSucessfully reset the Winsock Catalog.\nYou must restart the computer in order to complete the reset.\n\n");
        r = 0;
    } else if (word(a[i], "http", 4)) r = http_cmd(a, i + 1);
    if (r < 0) {
        str cmd;
        for (auto &x : a) { if (!cmd.empty()) cmd += ' '; cmd += x; }
        say("The following command was not found: " + cmd + ".\n");
        r = 1;
    }
    return r;
}

/* the command line as the program sees it (MSVC CRT rules), without argv[0] */
std::vector<str> command_args()
{
    std::vector<str> r;
    for (int i = 1; i < tt_argc; i++) r.push_back(tt_argv[i]);
    return r;
}

int netsh_main()
{
    std::vector<str> a = command_args();
    /* -c context and -f script */
    std::vector<str> prefix;
    while (a.size() >= 2 && (ieq(a[0], "-c") || ieq(a[0], "-f") || ieq(a[0], "-r"))) {
        if (ieq(a[0], "-c")) { size_t s = 0; str c = a[1]; while (s <= c.size()) { size_t e = c.find(' ', s); if (e == str::npos) e = c.size(); if (e > s) prefix.push_back(c.substr(s, e - s)); s = e + 1; } }
        else if (ieq(a[0], "-r")) { say("\nThe RPC server is unavailable.\n\n"); flush_out(); return 1; }
        else {
            char *x = tt_win_to_unix(a[1].c_str());
            int fd = -1;
            if (x) {
                do { fd = open(x, O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
            }
            free(x);
            struct stat st{};
            FILE *f = nullptr;
            if (fd >= 0) {
                if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 0 && (uint64_t)st.st_size <= (4ull << 20))
                    f = fdopen(fd, "rb");
                if (!f) close(fd);
            }
            if (!f) { say("The system cannot find the file specified.\n\n"); flush_out(); return 1; }
            a.clear();
            /* a script: one command per line */
            char line[4096]; int rc = 0;
            uint64_t seen = 0;
            while (seen < (4ull << 20) && fgets(line, sizeof line, f)) {
                seen += strlen(line);
                std::vector<str> words; str cur; bool q = false;
                for (char *p = line; *p && *p != '\r' && *p != '\n'; p++) {
                    if (*p == '"') q = !q;
                    else if ((*p == ' ' || *p == '\t') && !q) { if (!cur.empty()) words.push_back(cur); cur.clear(); }
                    else cur += *p;
                }
                if (!cur.empty()) words.push_back(cur);
                if (words.empty() || words[0][0] == '#') continue;
                std::vector<str> full = prefix; full.insert(full.end(), words.begin(), words.end());
                rc = run(full);
            }
            fclose(f);
            flush_out();
            return rc;
        }
        a.erase(a.begin(), a.begin() + 2);
    }
    std::vector<str> full = prefix; full.insert(full.end(), a.begin(), a.end());
    int rc = full.empty() ? 0 : run(full);
    flush_out();
    return rc;
}

} // namespace

/* the builtin system32\netsh.exe (src/builtin_programs.cpp runs it in place of the stub image) */
int tt_netsh_main(void) { return netsh_main(); }
