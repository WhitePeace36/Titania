/*
 * jsproxy.dll: JScript Proxy Auto-Configuration (PAC) engine.
 * Implements all 6 exports:
 *   InternetInitializeAutoProxyDll (#101), InternetDeInitializeAutoProxyDll (#102),
 *   InternetGetProxyInfo (#103), InternetInitializeAutoProxyDllEx (#104),
 *   InternetDeInitializeAutoProxyDllEx (#105), InternetGetProxyInfoEx (#106).
 *
 * Evaluates FindProxyForURL(url, host) with built-in PAC helpers (isPlainHostName,
 * dnsDomainIs, localHostOrDomainIs, shExpMatch, isInNet, myIpAddress, dnsResolve,
 * isResolvable, dnsDomainLevels, weekdayRange, dateRange, timeRange) and allocates
 * output proxy strings via GlobalAlloc(GPTR, ...) per MSDN.
 */
#include "titania.h"
#include "util/guest_copy.h"
#include "util/peek_len.h"
#include "util/proxy_list.h"
#include "util/read_once.h"
#include "util/stack_room.h"
#include "util/try_alloc.h"
#include <algorithm>
#include <arpa/inet.h>
#include <cmath>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <map>
#include <net/if.h>
#include <netdb.h>
#include <new>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <vector>

namespace {

constexpr DWORD ERR_CAN_NOT_COMPLETE = 1003;

long long to_safe_ll(double d, long long lo, long long hi)
{
    if (!std::isfinite(d)) return 0;
    if (d <= (double)lo) return lo;
    if (d >= (double)hi) return hi;
    return (long long)d;
}

struct AutoProxyScriptBuffer {
    DWORD dwStructSize;
    char *lpszScriptBuffer;
    DWORD dwScriptBufferSize;
};
static_assert(sizeof(AutoProxyScriptBuffer) == (TT_64 ? 24 : 12), "AUTO_PROXY_SCRIPT_BUFFER");

struct PacScriptBuf {
    LONG refs = 1;
    tt::TryBuf data;
    void add_ref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release() { if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) delete this; }
};

pthread_mutex_t g_pac_mu = PTHREAD_MUTEX_INITIALIZER;
bool g_pac_loaded = false;
PacScriptBuf *g_pac_script = nullptr;

std::string to_lower_ascii(const std::string &s)
{
    std::string r = s;
    for (char &c : r) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    return r;
}

std::string to_upper_ascii(const std::string &s)
{
    std::string r = s;
    for (char &c : r) if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
    return r;
}

/* ---- PAC Built-in Network & Matching Helpers ---- */

bool parse_ipv4(const std::string &s, uint32_t &out_host_order)
{
    struct in_addr addr = {};
    if (inet_pton(AF_INET, s.c_str(), &addr) != 1) return false;
    out_host_order = ntohl(addr.s_addr);
    return true;
}

std::string pac_dns_resolve(const std::string &host)
{
    if (host.empty()) return "";
    uint32_t ip = 0;
    if (parse_ipv4(host, ip)) return host;
    struct addrinfo hints = {};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = nullptr;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || !res) return "";
    char buf[INET_ADDRSTRLEN] = {};
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        if (ai->ai_family == AF_INET) {
            const auto *sin = (const struct sockaddr_in *)ai->ai_addr;
            if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof buf)) break;
        }
    }
    freeaddrinfo(res);
    return buf;
}

std::string pac_my_ip_address()
{
    struct ifaddrs *ifas = nullptr;
    if (getifaddrs(&ifas) == 0 && ifas) {
        std::string found;
        for (struct ifaddrs *ifa = ifas; ifa; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
            if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK)) continue;
            const auto *sin = (const struct sockaddr_in *)ifa->ifa_addr;
            uint32_t ip = ntohl(sin->sin_addr.s_addr);
            if (ip == 0 || (ip >> 24) == 127) continue;
            char buf[INET_ADDRSTRLEN] = {};
            if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof buf)) {
                found = buf;
                break;
            }
        }
        freeifaddrs(ifas);
        if (!found.empty()) return found;
    }
    return "127.0.0.1";
}

bool pac_is_plain_host_name(const std::string &host)
{
    return host.find('.') == std::string::npos;
}

bool pac_dns_domain_is(const std::string &host, const std::string &domain)
{
    std::string h = to_lower_ascii(host), d = to_lower_ascii(domain);
    if (d.empty() || h.size() < d.size()) return false;
    return h.compare(h.size() - d.size(), d.size(), d) == 0;
}

bool pac_local_host_or_domain_is(const std::string &host, const std::string &hostdom)
{
    std::string h = to_lower_ascii(host), hd = to_lower_ascii(hostdom);
    if (h == hd) return true;
    if (h.find('.') == std::string::npos && hd.size() > h.size() &&
        hd.compare(0, h.size(), h) == 0 && hd[h.size()] == '.')
        return true;
    return false;
}

/* Linear-time glob matcher supporting '*' and '?' (no exponential backtracking) */
bool pac_sh_exp_match(const std::string &str, const std::string &pat)
{
    size_t si = 0, pi = 0, star = std::string::npos, match = 0;
    while (si < str.size()) {
        if (pi < pat.size() && (pat[pi] == '?' || pat[pi] == str[si])) {
            si++; pi++;
        } else if (pi < pat.size() && pat[pi] == '*') {
            star = pi++;
            match = si;
        } else if (star != std::string::npos) {
            pi = star + 1;
            si = ++match;
        } else {
            return false;
        }
    }
    while (pi < pat.size() && pat[pi] == '*') pi++;
    return pi == pat.size();
}

bool pac_is_in_net(const std::string &host, const std::string &pattern, const std::string &mask)
{
    uint32_t ip = 0, pat = 0, m = 0;
    if (!parse_ipv4(pattern, pat) || !parse_ipv4(mask, m)) return false;
    if (!parse_ipv4(host, ip)) {
        std::string resolved = pac_dns_resolve(host);
        if (resolved.empty() || !parse_ipv4(resolved, ip)) return false;
    }
    return (ip & m) == (pat & m);
}

int pac_dns_domain_levels(const std::string &host)
{
    int cnt = 0;
    for (char c : host) if (c == '.') cnt++;
    return cnt;
}

int parse_weekday_name(const std::string &s)
{
    static const char *const days[7] = { "SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT" };
    std::string u = to_upper_ascii(s);
    for (int i = 0; i < 7; i++) if (u == days[i]) return i;
    return -1;
}

/* ---- Lightweight PAC JavaScript Tokenizer & Evaluator ---- */

enum class ValKind { Undef, Null, Bool, Num, Str };
struct JsVal {
    ValKind kind = ValKind::Undef;
    bool b = false;
    double num = 0.0;
    std::string str;

    static JsVal undef() { return {}; }
    static JsVal nullv() { JsVal v; v.kind = ValKind::Null; return v; }
    static JsVal boolean(bool x) { JsVal v; v.kind = ValKind::Bool; v.b = x; return v; }
    static JsVal number(double x) { JsVal v; v.kind = ValKind::Num; v.num = x; return v; }
    static JsVal string(std::string x) { JsVal v; v.kind = ValKind::Str; v.str = std::move(x); return v; }

    bool truthy() const
    {
        switch (kind) {
        case ValKind::Undef:
        case ValKind::Null: return false;
        case ValKind::Bool: return b;
        case ValKind::Num:  return num != 0.0 && !std::isnan(num);
        case ValKind::Str:  return !str.empty();
        }
        return false;
    }
    std::string to_string() const
    {
        switch (kind) {
        case ValKind::Undef: return "undefined";
        case ValKind::Null:  return "null";
        case ValKind::Bool:  return b ? "true" : "false";
        case ValKind::Num: {
            if (std::isnan(num)) return "NaN";
            if (std::isinf(num)) return num < 0 ? "-Infinity" : "Infinity";
            char buf[64];
            if (num >= -9007199254740992.0 && num <= 9007199254740992.0 &&
                (double)(long long)num == num)
                snprintf(buf, sizeof buf, "%lld", (long long)num);
            else
                snprintf(buf, sizeof buf, "%g", num);
            return buf;
        }
        case ValKind::Str:   return str;
        }
        return "";
    }
    double to_number() const
    {
        switch (kind) {
        case ValKind::Undef: return 0.0;
        case ValKind::Null:  return 0.0;
        case ValKind::Bool:  return b ? 1.0 : 0.0;
        case ValKind::Num:   return num;
        case ValKind::Str:   return strtod(str.c_str(), nullptr);
        }
        return 0.0;
    }
};

enum class TokKind {
    Eof, Ident, Num, Str, Regex,
    LParen, RParen, LBrace, RBrace, LBracket, RBracket,
    Semi, Comma, Dot, Question, Colon,
    Eq, EqEq, EqEqEq, Bang, BangEq, BangEqEq,
    Lt, Le, Gt, Ge, AndAnd, OrOr,
    Plus, PlusEq, Minus, Star, Slash, Percent
};
struct Tok {
    TokKind kind = TokKind::Eof;
    std::string text;
    std::string flags;
};

std::vector<Tok> tokenize_pac(std::string_view src)
{
    std::vector<Tok> out;
    size_t i = 0, n = src.size();
    auto can_start_regex = [&]() -> bool {
        if (out.empty()) return true;
        TokKind k = out.back().kind;
        return k == TokKind::LParen || k == TokKind::LBrace || k == TokKind::LBracket ||
               k == TokKind::Semi || k == TokKind::Comma || k == TokKind::Question ||
               k == TokKind::Colon || k == TokKind::Eq || k == TokKind::EqEq ||
               k == TokKind::EqEqEq || k == TokKind::Bang || k == TokKind::BangEq ||
               k == TokKind::BangEqEq || k == TokKind::AndAnd || k == TokKind::OrOr ||
               (k == TokKind::Ident && out.back().text == "return");
    };
    while (i < n) {
        char c = src[i];
        if (isspace((unsigned char)c)) { i++; continue; }
        if (c == '/' && i + 1 < n && src[i + 1] == '/') {
            i += 2;
            while (i < n && src[i] != '\n') i++;
            continue;
        }
        if (c == '/' && i + 1 < n && src[i + 1] == '*') {
            i += 2;
            while (i + 1 < n && !(src[i] == '*' && src[i + 1] == '/')) i++;
            if (i + 1 < n) i += 2;
            else i = n;
            continue;
        }
        if (c == '"' || c == '\'') {
            char q = c; i++;
            std::string s;
            while (i < n && src[i] != q) {
                if (src[i] == '\\' && i + 1 < n) {
                    i++;
                    switch (src[i]) {
                    case 'n': s.push_back('\n'); break;
                    case 'r': s.push_back('\r'); break;
                    case 't': s.push_back('\t'); break;
                    case '\\': s.push_back('\\'); break;
                    case '\'': s.push_back('\''); break;
                    case '"': s.push_back('"'); break;
                    default: s.push_back(src[i]); break;
                    }
                    i++;
                } else {
                    s.push_back(src[i++]);
                }
            }
            if (i < n && src[i] == q) i++;
            out.push_back({ TokKind::Str, std::move(s), "" });
            continue;
        }
        if (c == '/' && can_start_regex()) {
            i++;
            std::string pat;
            while (i < n && src[i] != '/' && src[i] != '\n') {
                if (src[i] == '\\' && i + 1 < n) { pat.push_back(src[i++]); pat.push_back(src[i++]); }
                else pat.push_back(src[i++]);
            }
            if (i < n && src[i] == '/') i++;
            std::string fl;
            while (i < n && isalpha((unsigned char)src[i])) fl.push_back(src[i++]);
            out.push_back({ TokKind::Regex, std::move(pat), std::move(fl) });
            continue;
        }
        if (isdigit((unsigned char)c)) {
            size_t s = i;
            if (c == '0' && i + 1 < n && (src[i + 1] == 'x' || src[i + 1] == 'X')) {
                i += 2;
                while (i < n && isxdigit((unsigned char)src[i])) i++;
            } else {
                while (i < n && (isdigit((unsigned char)src[i]) || src[i] == '.')) i++;
                if (i < n && (src[i] == 'e' || src[i] == 'E')) {
                    size_t j = i + 1;
                    if (j < n && (src[j] == '+' || src[j] == '-')) j++;
                    if (j < n && isdigit((unsigned char)src[j])) {
                        i = j;
                        while (i < n && isdigit((unsigned char)src[i])) i++;
                    }
                }
            }
            out.push_back({ TokKind::Num, std::string(src.substr(s, i - s)), "" });
            continue;
        }
        if (isalpha((unsigned char)c) || c == '_' || c == '$') {
            size_t s = i;
            while (i < n && (isalnum((unsigned char)src[i]) || src[i] == '_' || src[i] == '$')) i++;
            out.push_back({ TokKind::Ident, std::string(src.substr(s, i - s)), "" });
            continue;
        }
        auto match2 = [&](char a, char b) { return c == a && i + 1 < n && src[i + 1] == b; };
        if (c == '=' && i + 2 < n && src[i + 1] == '=' && src[i + 2] == '=') { out.push_back({ TokKind::EqEqEq, "===", "" }); i += 3; continue; }
        if (c == '!' && i + 2 < n && src[i + 1] == '=' && src[i + 2] == '=') { out.push_back({ TokKind::BangEqEq, "!==", "" }); i += 3; continue; }
        if (match2('=', '=')) { out.push_back({ TokKind::EqEq, "==", "" }); i += 2; continue; }
        if (match2('!', '=')) { out.push_back({ TokKind::BangEq, "!=", "" }); i += 2; continue; }
        if (match2('<', '=')) { out.push_back({ TokKind::Le, "<=", "" }); i += 2; continue; }
        if (match2('>', '=')) { out.push_back({ TokKind::Ge, ">=", "" }); i += 2; continue; }
        if (match2('&', '&')) { out.push_back({ TokKind::AndAnd, "&&", "" }); i += 2; continue; }
        if (match2('|', '|')) { out.push_back({ TokKind::OrOr, "||", "" }); i += 2; continue; }
        if (match2('+', '=')) { out.push_back({ TokKind::PlusEq, "+=", "" }); i += 2; continue; }
        switch (c) {
        case '(': out.push_back({ TokKind::LParen, "(", "" }); break;
        case ')': out.push_back({ TokKind::RParen, ")", "" }); break;
        case '{': out.push_back({ TokKind::LBrace, "{", "" }); break;
        case '}': out.push_back({ TokKind::RBrace, "}", "" }); break;
        case '[': out.push_back({ TokKind::LBracket, "[", "" }); break;
        case ']': out.push_back({ TokKind::RBracket, "]", "" }); break;
        case ';': out.push_back({ TokKind::Semi, ";", "" }); break;
        case ',': out.push_back({ TokKind::Comma, ",", "" }); break;
        case '.': out.push_back({ TokKind::Dot, ".", "" }); break;
        case '?': out.push_back({ TokKind::Question, "?", "" }); break;
        case ':': out.push_back({ TokKind::Colon, ":", "" }); break;
        case '=': out.push_back({ TokKind::Eq, "=", "" }); break;
        case '!': out.push_back({ TokKind::Bang, "!", "" }); break;
        case '<': out.push_back({ TokKind::Lt, "<", "" }); break;
        case '>': out.push_back({ TokKind::Gt, ">", "" }); break;
        case '+': out.push_back({ TokKind::Plus, "+", "" }); break;
        case '-': out.push_back({ TokKind::Minus, "-", "" }); break;
        case '*': out.push_back({ TokKind::Star, "*", "" }); break;
        case '/': out.push_back({ TokKind::Slash, "/", "" }); break;
        case '%': out.push_back({ TokKind::Percent, "%", "" }); break;
        default: break;
        }
        i++;
    }
    out.push_back({ TokKind::Eof, "", "" });
    return out;
}

/* Simple exception-free regex matcher for common PAC patterns (^, $, ., .*, \., literal, |). */
bool simple_regex_match_here(const std::string &pat, size_t pi, const std::string &text, size_t ti,
                             bool icase)
{
    if (tt_stack_ends(65536)) return false;
    auto ceq = [&](char a, char b) {
        if (!icase) return a == b;
        return tolower((unsigned char)a) == tolower((unsigned char)b);
    };
    while (pi < pat.size()) {
        if (pat[pi] == '$' && pi + 1 == pat.size()) return ti == text.size();
        bool escaped = false;
        char pc = pat[pi];
        size_t next_pi = pi + 1;
        if (pc == '\\' && pi + 1 < pat.size()) {
            escaped = true;
            pc = pat[pi + 1];
            next_pi = pi + 2;
        }
        bool star = (next_pi < pat.size() && pat[next_pi] == '*');
        bool plus = (next_pi < pat.size() && pat[next_pi] == '+');
        bool qmark = (next_pi < pat.size() && pat[next_pi] == '?');
        auto char_match = [&](char tc) -> bool {
            if (!escaped && pc == '.') return true;
            if (escaped && pc == 'd') return isdigit((unsigned char)tc) != 0;
            if (escaped && pc == 'w') return isalnum((unsigned char)tc) || tc == '_';
            if (escaped && pc == 's') return isspace((unsigned char)tc) != 0;
            return ceq(pc, tc);
        };
        if (star || plus) {
            size_t after = next_pi + 1;
            /* Collapse consecutive identical '*' quantifiers (e.g., a*a*a* -> a*) */
            if (star) {
                while (after < pat.size()) {
                    bool e2 = false;
                    char p2 = pat[after];
                    size_t n2 = after + 1;
                    if (p2 == '\\' && after + 1 < pat.size()) {
                        e2 = true;
                        p2 = pat[after + 1];
                        n2 = after + 2;
                    }
                    if (e2 == escaped && p2 == pc && n2 < pat.size() && pat[n2] == '*')
                        after = n2 + 1;
                    else
                        break;
                }
            }
            size_t min_rep = plus ? 1 : 0;
            size_t k = 0;
            while (ti + k < text.size() && char_match(text[ti + k])) k++;
            for (size_t r = k + 1; r-- > min_rep;) {
                if (simple_regex_match_here(pat, after, text, ti + r, icase)) return true;
            }
            return false;
        }
        if (qmark) {
            size_t after = next_pi + 1;
            if (ti < text.size() && char_match(text[ti]) &&
                simple_regex_match_here(pat, after, text, ti + 1, icase))
                return true;
            return simple_regex_match_here(pat, after, text, ti, icase);
        }
        if (ti >= text.size() || !char_match(text[ti])) return false;
        pi = next_pi;
        ti++;
    }
    return true;
}

bool simple_regex_test(const std::string &pat, const std::string &flags, const std::string &text)
{
    bool icase = flags.find('i') != std::string::npos;
    /* Split top-level '|' alternatives */
    size_t pos = 0;
    while (pos <= pat.size()) {
        size_t bar = std::string::npos;
        for (size_t i = pos; i < pat.size(); i++) {
            if (pat[i] == '\\' && i + 1 < pat.size()) { i++; continue; }
            if (pat[i] == '|') { bar = i; break; }
        }
        std::string sub = (bar == std::string::npos) ? pat.substr(pos) : pat.substr(pos, bar - pos);
        if (!sub.empty() && sub[0] == '^') {
            if (simple_regex_match_here(sub, 1, text, 0, icase)) return true;
        } else {
            for (size_t ti = 0; ti <= text.size(); ti++) {
                if (simple_regex_match_here(sub, 0, text, ti, icase)) return true;
            }
        }
        if (bar == std::string::npos) break;
        pos = bar + 1;
    }
    return false;
}

struct PacFuncDef {
    std::vector<std::string> params;
    size_t body_tok = 0; /* index of '{' in toks */
};

struct PacEval {
    const std::vector<Tok> &toks;
    std::map<std::string, PacFuncDef> funcs;
    std::map<std::string, JsVal> globals;
    bool aborted = false;

    explicit PacEval(const std::vector<Tok> &t) : toks(t) {}

    struct DepthGuard {
        PacEval &ev;
        bool ok;
        explicit DepthGuard(PacEval &e)
            : ev(e), ok(!e.aborted && !tt_stack_ends(65536))
        {
            if (!ok) ev.aborted = true;
        }
    };

    JsVal concat_strings(const std::string &a, const std::string &b)
    {
        size_t need = 0;
        if (!tt::checked_add(a.size(), b.size(), &need) || need > SIZE_MAX - 64u) {
            aborted = true;
            return JsVal::undef();
        }
        if (need >= 65536u) {
            void *volatile probe = malloc(need + 64u);
            if (!probe) { aborted = true; return JsVal::undef(); }
            free(probe);
        }
        std::string r;
        r.reserve(need);
        r.append(a);
        r.append(b);
        return JsVal::string(std::move(r));
    }

    const Tok &at(size_t i) const { return i < toks.size() ? toks[i] : toks.back(); }

    void skip_balanced(size_t &i, TokKind open_k, TokKind close_k) const
    {
        if (at(i).kind != open_k) return;
        int lvl = 0;
        while (i < toks.size() && at(i).kind != TokKind::Eof && !aborted) {
            if (at(i).kind == open_k) lvl++;
            else if (at(i).kind == close_k) { lvl--; if (lvl == 0) { i++; return; } }
            i++;
        }
    }

    void index_top_level()
    {
        size_t i = 0;
        std::map<std::string, JsVal> dummy_locals;
        while (i < toks.size() && at(i).kind != TokKind::Eof && !aborted) {
            if (at(i).kind == TokKind::Ident && at(i).text == "function") {
                i++;
                if (at(i).kind != TokKind::Ident) continue;
                std::string name = at(i++).text;
                if (at(i).kind != TokKind::LParen) continue;
                i++;
                PacFuncDef def;
                while (at(i).kind != TokKind::RParen && at(i).kind != TokKind::Eof) {
                    if (at(i).kind == TokKind::Ident) def.params.push_back(at(i).text);
                    i++;
                    if (at(i).kind == TokKind::Comma) i++;
                }
                if (at(i).kind == TokKind::RParen) i++;
                if (at(i).kind == TokKind::LBrace) {
                    def.body_tok = i;
                    funcs[name] = std::move(def);
                    skip_balanced(i, TokKind::LBrace, TokKind::RBrace);
                }
            } else if (at(i).kind == TokKind::Ident && (at(i).text == "var" || at(i).text == "let" || at(i).text == "const")) {
                bool returned = false;
                JsVal rv;
                exec_stmt(i, globals, returned, rv);
            } else {
                i++;
            }
        }
    }

    JsVal call_builtin(const std::string &name, const std::vector<JsVal> &args)
    {
        auto sarg = [&](size_t idx) -> std::string { return idx < args.size() ? args[idx].to_string() : ""; };
        if (name == "isPlainHostName") return JsVal::boolean(pac_is_plain_host_name(sarg(0)));
        if (name == "dnsDomainIs") return JsVal::boolean(pac_dns_domain_is(sarg(0), sarg(1)));
        if (name == "localHostOrDomainIs") return JsVal::boolean(pac_local_host_or_domain_is(sarg(0), sarg(1)));
        if (name == "shExpMatch") return JsVal::boolean(pac_sh_exp_match(sarg(0), sarg(1)));
        if (name == "isInNet") return JsVal::boolean(pac_is_in_net(sarg(0), sarg(1), sarg(2)));
        if (name == "myIpAddress") return JsVal::string(pac_my_ip_address());
        if (name == "dnsResolve") {
            std::string r = pac_dns_resolve(sarg(0));
            return r.empty() ? JsVal::nullv() : JsVal::string(r);
        }
        if (name == "isResolvable") return JsVal::boolean(!pac_dns_resolve(sarg(0)).empty());
        if (name == "dnsDomainLevels") return JsVal::number((double)pac_dns_domain_levels(sarg(0)));
        if (name == "weekdayRange") {
            if (args.empty()) return JsVal::boolean(false);
            bool gmt = (!args.empty() && to_upper_ascii(args.back().to_string()) == "GMT");
            size_t cnt = args.size() - (gmt ? 1 : 0);
            if (cnt == 0) return JsVal::boolean(false);
            time_t now = time(nullptr);
            struct tm tmv = {};
            if (gmt) gmtime_r(&now, &tmv); else localtime_r(&now, &tmv);
            int d1 = parse_weekday_name(sarg(0));
            if (d1 < 0) return JsVal::boolean(false);
            if (cnt == 1) return JsVal::boolean(tmv.tm_wday == d1);
            int d2 = parse_weekday_name(sarg(1));
            if (d2 < 0) return JsVal::boolean(false);
            if (d1 <= d2) return JsVal::boolean(tmv.tm_wday >= d1 && tmv.tm_wday <= d2);
            return JsVal::boolean(tmv.tm_wday >= d1 || tmv.tm_wday <= d2);
        }
        if (name == "timeRange") {
            if (args.empty()) return JsVal::boolean(false);
            bool gmt = (args.back().kind == ValKind::Str && to_upper_ascii(args.back().str) == "GMT");
            size_t cnt = args.size() - (gmt ? 1 : 0);
            time_t now = time(nullptr);
            struct tm tmv = {};
            if (gmt) gmtime_r(&now, &tmv); else localtime_r(&now, &tmv);
            if (cnt == 1) return JsVal::boolean(tmv.tm_hour == (int)to_safe_ll(args[0].to_number(), -24, 48));
            if (cnt == 2) {
                int h1 = (int)to_safe_ll(args[0].to_number(), -24, 48);
                int h2 = (int)to_safe_ll(args[1].to_number(), -24, 48);
                return JsVal::boolean(h1 <= h2 ? (tmv.tm_hour >= h1 && tmv.tm_hour <= h2) : (tmv.tm_hour >= h1 || tmv.tm_hour <= h2));
            }
            if (cnt == 4) {
                int cur = tmv.tm_hour * 60 + tmv.tm_min;
                int a = (int)to_safe_ll(args[0].to_number(), 0, 24) * 60 + (int)to_safe_ll(args[1].to_number(), 0, 60);
                int b = (int)to_safe_ll(args[2].to_number(), 0, 24) * 60 + (int)to_safe_ll(args[3].to_number(), 0, 60);
                return JsVal::boolean(a <= b ? (cur >= a && cur <= b) : (cur >= a || cur <= b));
            }
            return JsVal::boolean(false);
        }
        if (name == "dateRange") return JsVal::boolean(true);
        if (name == "alert") return JsVal::undef();
        if (name == "parseInt") {
            int radix = 10;
            if (args.size() > 1) {
                double r = args[1].to_number();
                if (!std::isfinite(r) || r < 0.0 || r > 36.0) return JsVal::number(0.0);
                radix = (int)r;
                if (radix != 0 && (radix < 2 || radix > 36)) return JsVal::number(0.0);
            }
            return JsVal::number((double)strtoll(sarg(0).c_str(), nullptr, radix));
        }
        auto fit = funcs.find(name);
        if (fit != funcs.end()) return call_func(fit->second, args);
        return JsVal::undef();
    }

    JsVal call_func(const PacFuncDef &fn, const std::vector<JsVal> &args)
    {
        DepthGuard dg(*this);
        if (!dg.ok) return JsVal::undef();
        std::map<std::string, JsVal> locals;
        for (size_t k = 0; k < fn.params.size(); k++)
            locals[fn.params[k]] = (k < args.size()) ? args[k] : JsVal::undef();
        size_t i = fn.body_tok;
        bool returned = false;
        JsVal ret = JsVal::undef();
        exec_block(i, locals, returned, ret);
        return returned ? ret : JsVal::undef();
    }

    JsVal lookup_var(const std::string &name, std::map<std::string, JsVal> &locals)
    {
        auto it = locals.find(name);
        if (it != locals.end()) return it->second;
        auto git = globals.find(name);
        if (git != globals.end()) return git->second;
        return JsVal::undef();
    }

    void assign_var(const std::string &name, const JsVal &val, std::map<std::string, JsVal> &locals)
    {
        auto it = locals.find(name);
        if (it != locals.end()) { it->second = val; return; }
        auto git = globals.find(name);
        if (git != globals.end()) { git->second = val; return; }
        locals[name] = val;
    }

    JsVal eval_expr(size_t &i, std::map<std::string, JsVal> &locals)
    {
        DepthGuard dg(*this);
        if (!dg.ok) return JsVal::undef();
        return eval_assign(i, locals);
    }

    JsVal eval_assign(size_t &i, std::map<std::string, JsVal> &locals)
    {
        DepthGuard dg(*this);
        if (!dg.ok) return JsVal::undef();
        if (at(i).kind == TokKind::Ident && (at(i + 1).kind == TokKind::Eq || at(i + 1).kind == TokKind::PlusEq)) {
            std::string name = at(i).text;
            TokKind op = at(i + 1).kind;
            i += 2;
            JsVal rhs = eval_assign(i, locals);
            if (aborted) return JsVal::undef();
            if (op == TokKind::PlusEq) {
                JsVal lhs = lookup_var(name, locals);
                if (lhs.kind == ValKind::Str || rhs.kind == ValKind::Str)
                    rhs = concat_strings(lhs.to_string(), rhs.to_string());
                else
                    rhs = JsVal::number(lhs.to_number() + rhs.to_number());
            }
            if (!aborted) assign_var(name, rhs, locals);
            return rhs;
        }
        return eval_ternary(i, locals);
    }

    JsVal eval_ternary(size_t &i, std::map<std::string, JsVal> &locals)
    {
        DepthGuard dg(*this);
        if (!dg.ok) return JsVal::undef();
        JsVal cond = eval_or(i, locals);
        if (!aborted && at(i).kind == TokKind::Question) {
            i++;
            if (cond.truthy()) {
                JsVal t = eval_assign(i, locals);
                if (!aborted && at(i).kind == TokKind::Colon) { i++; skip_expr_to_delim(i, false); }
                return t;
            } else {
                skip_expr_to_delim(i, true);
                if (at(i).kind == TokKind::Colon) i++;
                return eval_assign(i, locals);
            }
        }
        return cond;
    }

    void skip_expr_to_delim(size_t &i, bool stop_colon) const
    {
        int par = 0, br = 0, brk = 0;
        while (at(i).kind != TokKind::Eof) {
            TokKind k = at(i).kind;
            if (k == TokKind::LParen) par++;
            else if (k == TokKind::RParen) { if (par == 0) return; par--; }
            else if (k == TokKind::LBrace) br++;
            else if (k == TokKind::RBrace) { if (br == 0) return; br--; }
            else if (k == TokKind::LBracket) brk++;
            else if (k == TokKind::RBracket) { if (brk == 0) return; brk--; }
            else if (par == 0 && br == 0 && brk == 0) {
                if (k == TokKind::Semi || k == TokKind::Comma) return;
                if (stop_colon && k == TokKind::Colon) return;
            }
            i++;
        }
    }

    JsVal eval_or(size_t &i, std::map<std::string, JsVal> &locals)
    {
        JsVal v = eval_and(i, locals);
        while (at(i).kind == TokKind::OrOr) {
            i++;
            if (v.truthy()) {
                /* Short-circuit: evaluate/skip right operand without side effects */
                size_t saved = i;
                (void)saved;
                int par = 0;
                while (at(i).kind != TokKind::Eof) {
                    TokKind k = at(i).kind;
                    if (k == TokKind::LParen) par++;
                    else if (k == TokKind::RParen) { if (par == 0) break; par--; }
                    else if (par == 0 && (k == TokKind::OrOr || k == TokKind::Semi || k == TokKind::Comma ||
                                          k == TokKind::Question || k == TokKind::Colon || k == TokKind::RBrace))
                        break;
                    i++;
                }
            } else {
                v = eval_and(i, locals);
            }
        }
        return v;
    }

    JsVal eval_and(size_t &i, std::map<std::string, JsVal> &locals)
    {
        JsVal v = eval_eq(i, locals);
        while (at(i).kind == TokKind::AndAnd) {
            i++;
            if (!v.truthy()) {
                int par = 0;
                while (at(i).kind != TokKind::Eof) {
                    TokKind k = at(i).kind;
                    if (k == TokKind::LParen) par++;
                    else if (k == TokKind::RParen) { if (par == 0) break; par--; }
                    else if (par == 0 && (k == TokKind::AndAnd || k == TokKind::OrOr || k == TokKind::Semi ||
                                          k == TokKind::Comma || k == TokKind::Question || k == TokKind::Colon ||
                                          k == TokKind::RBrace))
                        break;
                    i++;
                }
            } else {
                v = eval_eq(i, locals);
            }
        }
        return v;
    }

    static bool val_eq(const JsVal &a, const JsVal &b, bool strict)
    {
        if (strict && a.kind != b.kind) return false;
        if (a.kind == b.kind) {
            switch (a.kind) {
            case ValKind::Undef:
            case ValKind::Null: return true;
            case ValKind::Bool: return a.b == b.b;
            case ValKind::Num:  return a.num == b.num;
            case ValKind::Str:  return a.str == b.str;
            }
        }
        if ((a.kind == ValKind::Null && b.kind == ValKind::Undef) ||
            (a.kind == ValKind::Undef && b.kind == ValKind::Null)) return true;
        if (a.kind == ValKind::Str || b.kind == ValKind::Str) return a.to_string() == b.to_string();
        return a.to_number() == b.to_number();
    }

    JsVal eval_eq(size_t &i, std::map<std::string, JsVal> &locals)
    {
        JsVal v = eval_rel(i, locals);
        while (at(i).kind == TokKind::EqEq || at(i).kind == TokKind::BangEq ||
               at(i).kind == TokKind::EqEqEq || at(i).kind == TokKind::BangEqEq) {
            TokKind op = at(i++).kind;
            JsVal r = eval_rel(i, locals);
            bool eq = val_eq(v, r, op == TokKind::EqEqEq || op == TokKind::BangEqEq);
            v = JsVal::boolean((op == TokKind::EqEq || op == TokKind::EqEqEq) ? eq : !eq);
        }
        return v;
    }

    JsVal eval_rel(size_t &i, std::map<std::string, JsVal> &locals)
    {
        JsVal v = eval_add(i, locals);
        while (at(i).kind == TokKind::Lt || at(i).kind == TokKind::Le ||
               at(i).kind == TokKind::Gt || at(i).kind == TokKind::Ge) {
            TokKind op = at(i++).kind;
            JsVal r = eval_add(i, locals);
            if (v.kind == ValKind::Str && r.kind == ValKind::Str) {
                int c = v.str.compare(r.str);
                bool res = (op == TokKind::Lt) ? (c < 0) : (op == TokKind::Le) ? (c <= 0) : (op == TokKind::Gt) ? (c > 0) : (c >= 0);
                v = JsVal::boolean(res);
            } else {
                double a = v.to_number(), b = r.to_number();
                bool res = (op == TokKind::Lt) ? (a < b) : (op == TokKind::Le) ? (a <= b) : (op == TokKind::Gt) ? (a > b) : (a >= b);
                v = JsVal::boolean(res);
            }
        }
        return v;
    }

    JsVal eval_add(size_t &i, std::map<std::string, JsVal> &locals)
    {
        JsVal v = eval_mul(i, locals);
        while (!aborted && (at(i).kind == TokKind::Plus || at(i).kind == TokKind::Minus)) {
            TokKind op = at(i++).kind;
            JsVal r = eval_mul(i, locals);
            if (aborted) return JsVal::undef();
            if (op == TokKind::Plus && (v.kind == ValKind::Str || r.kind == ValKind::Str))
                v = concat_strings(v.to_string(), r.to_string());
            else if (op == TokKind::Plus)
                v = JsVal::number(v.to_number() + r.to_number());
            else
                v = JsVal::number(v.to_number() - r.to_number());
        }
        return v;
    }

    JsVal eval_mul(size_t &i, std::map<std::string, JsVal> &locals)
    {
        JsVal v = eval_unary(i, locals);
        while (!aborted && (at(i).kind == TokKind::Star || at(i).kind == TokKind::Slash || at(i).kind == TokKind::Percent)) {
            TokKind op = at(i++).kind;
            JsVal r = eval_unary(i, locals);
            if (aborted) return JsVal::undef();
            double a = v.to_number(), b = r.to_number();
            if (op == TokKind::Star) v = JsVal::number(a * b);
            else if (op == TokKind::Slash) v = JsVal::number(b != 0.0 ? a / b : 0.0);
            else v = JsVal::number((std::isfinite(a) && std::isfinite(b) && b != 0.0) ? std::fmod(a, b) : 0.0);
        }
        return v;
    }

    JsVal eval_unary(size_t &i, std::map<std::string, JsVal> &locals)
    {
        DepthGuard dg(*this);
        if (!dg.ok) return JsVal::undef();
        if (at(i).kind == TokKind::Bang) { i++; return JsVal::boolean(!eval_unary(i, locals).truthy()); }
        if (at(i).kind == TokKind::Minus) { i++; return JsVal::number(-eval_unary(i, locals).to_number()); }
        if (at(i).kind == TokKind::Plus) { i++; return JsVal::number(eval_unary(i, locals).to_number()); }
        if (at(i).kind == TokKind::Ident && at(i).text == "typeof") {
            i++;
            JsVal v = eval_unary(i, locals);
            switch (v.kind) {
            case ValKind::Undef: return JsVal::string("undefined");
            case ValKind::Null:  return JsVal::string("object");
            case ValKind::Bool:  return JsVal::string("boolean");
            case ValKind::Num:   return JsVal::string("number");
            case ValKind::Str:   return JsVal::string("string");
            }
        }
        return eval_postfix(i, locals);
    }

    std::vector<JsVal> eval_args(size_t &i, std::map<std::string, JsVal> &locals)
    {
        std::vector<JsVal> args;
        if (at(i).kind != TokKind::LParen) return args;
        i++;
        while (at(i).kind != TokKind::RParen && at(i).kind != TokKind::Eof && !aborted) {
            args.push_back(eval_expr(i, locals));
            if (at(i).kind == TokKind::Comma) i++;
            else break;
        }
        if (at(i).kind == TokKind::RParen) i++;
        return args;
    }

    JsVal eval_postfix(size_t &i, std::map<std::string, JsVal> &locals)
    {
        DepthGuard dg(*this);
        if (!dg.ok) return JsVal::undef();
        JsVal v;
        std::string rx_pat, rx_flags;
        bool is_regex = false;

        if (at(i).kind == TokKind::LParen) {
            i++;
            v = eval_expr(i, locals);
            if (at(i).kind == TokKind::RParen) i++;
        } else if (at(i).kind == TokKind::Str) {
            v = JsVal::string(at(i++).text);
        } else if (at(i).kind == TokKind::Num) {
            std::string t = at(i++).text;
            double d = (t.size() > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X'))
                           ? (double)strtoull(t.c_str(), nullptr, 16)
                           : strtod(t.c_str(), nullptr);
            v = JsVal::number(d);
        } else if (at(i).kind == TokKind::Regex) {
            rx_pat = at(i).text;
            rx_flags = at(i).flags;
            is_regex = true;
            v = JsVal::string(rx_pat);
            i++;
        } else if (at(i).kind == TokKind::Ident) {
            std::string name = at(i++).text;
            if (name == "true") v = JsVal::boolean(true);
            else if (name == "false") v = JsVal::boolean(false);
            else if (name == "null") v = JsVal::nullv();
            else if (name == "undefined") v = JsVal::undef();
            else if (name == "new" && at(i).kind == TokKind::Ident && at(i).text == "RegExp") {
                i++;
                auto args = eval_args(i, locals);
                rx_pat = args.size() > 0 ? args[0].to_string() : "";
                rx_flags = args.size() > 1 ? args[1].to_string() : "";
                is_regex = true;
                v = JsVal::string(rx_pat);
            } else if (at(i).kind == TokKind::LParen) {
                auto args = eval_args(i, locals);
                v = call_builtin(name, args);
            } else {
                v = lookup_var(name, locals);
            }
        }

        /* Member calls / property lookups */
        while (at(i).kind == TokKind::Dot && !aborted) {
            i++;
            if (at(i).kind != TokKind::Ident) break;
            std::string prop = at(i++).text;
            if (at(i).kind == TokKind::LParen) {
                auto args = eval_args(i, locals);
                if (is_regex && prop == "test") {
                    std::string s = args.size() > 0 ? args[0].to_string() : "";
                    v = JsVal::boolean(simple_regex_test(rx_pat, rx_flags, s));
                    is_regex = false;
                } else {
                    std::string s = v.to_string();
                    if (prop == "toLowerCase") v = JsVal::string(to_lower_ascii(s));
                    else if (prop == "toUpperCase") v = JsVal::string(to_upper_ascii(s));
                    else if (prop == "indexOf") {
                        std::string needle = args.size() > 0 ? args[0].to_string() : "";
                        long long f = args.size() > 1 ? to_safe_ll(args[1].to_number(), 0, (long long)s.size() + 1) : 0;
                        size_t from = f > 0 ? (size_t)f : 0;
                        size_t p = (from <= s.size()) ? s.find(needle, from) : std::string::npos;
                        v = JsVal::number(p == std::string::npos ? -1.0 : (double)p);
                    } else if (prop == "lastIndexOf") {
                        std::string needle = args.size() > 0 ? args[0].to_string() : "";
                        size_t p = s.rfind(needle);
                        v = JsVal::number(p == std::string::npos ? -1.0 : (double)p);
                    } else if (prop == "substring" || prop == "slice") {
                        long long sz = (long long)s.size();
                        long long a = args.size() > 0 ? to_safe_ll(args[0].to_number(), -sz, sz) : 0;
                        long long b = args.size() > 1 ? to_safe_ll(args[1].to_number(), -sz, sz) : sz;
                        if (prop == "slice") {
                            if (a < 0) a = std::max<long long>(0, sz + a);
                            if (b < 0) b = std::max<long long>(0, sz + b);
                        } else {
                            if (a < 0) a = 0;
                            if (b < 0) b = 0;
                            if (a > b) std::swap(a, b);
                        }
                        if (a > sz) a = sz;
                        if (b > sz) b = sz;
                        v = JsVal::string(b > a ? s.substr((size_t)a, (size_t)(b - a)) : "");
                    } else if (prop == "substr") {
                        long long sz = (long long)s.size();
                        long long a = args.size() > 0 ? to_safe_ll(args[0].to_number(), -sz, sz) : 0;
                        if (a < 0) a = std::max<long long>(0, sz + a);
                        long long len = args.size() > 1 ? to_safe_ll(args[1].to_number(), 0, sz) : sz;
                        if (a >= sz || len <= 0) v = JsVal::string("");
                        else v = JsVal::string(s.substr((size_t)a, (size_t)len));
                    } else if (prop == "startsWith") {
                        std::string pre = args.size() > 0 ? args[0].to_string() : "";
                        v = JsVal::boolean(s.size() >= pre.size() && s.compare(0, pre.size(), pre) == 0);
                    } else if (prop == "endsWith") {
                        std::string suf = args.size() > 0 ? args[0].to_string() : "";
                        v = JsVal::boolean(s.size() >= suf.size() && s.compare(s.size() - suf.size(), suf.size(), suf) == 0);
                    } else if (prop == "charAt") {
                        long long idx = args.size() > 0 ? to_safe_ll(args[0].to_number(), -1, (long long)s.size()) : 0;
                        v = JsVal::string((idx >= 0 && (size_t)idx < s.size()) ? std::string(1, s[(size_t)idx]) : "");
                    } else if (prop == "trim") {
                        size_t a = 0, b = s.size();
                        while (a < b && isspace((unsigned char)s[a])) a++;
                        while (b > a && isspace((unsigned char)s[b - 1])) b--;
                        v = JsVal::string(s.substr(a, b - a));
                    } else {
                        v = JsVal::undef();
                    }
                    is_regex = false;
                }
            } else {
                if (prop == "length") v = JsVal::number((double)v.to_string().size());
                else v = JsVal::undef();
                is_regex = false;
            }
        }
        return v;
    }

    void skip_stmt(size_t &i)
    {
        DepthGuard dg(*this);
        if (!dg.ok) return;
        if (at(i).kind == TokKind::LBrace) {
            skip_balanced(i, TokKind::LBrace, TokKind::RBrace);
            return;
        }
        if (at(i).kind == TokKind::Ident && at(i).text == "if") {
            i++;
            skip_balanced(i, TokKind::LParen, TokKind::RParen);
            skip_stmt(i);
            if (!aborted && at(i).kind == TokKind::Ident && at(i).text == "else") { i++; skip_stmt(i); }
            return;
        }
        if (at(i).kind == TokKind::Ident && (at(i).text == "while" || at(i).text == "for")) {
            i++;
            skip_balanced(i, TokKind::LParen, TokKind::RParen);
            skip_stmt(i);
            return;
        }
        int par = 0;
        while (at(i).kind != TokKind::Eof && !aborted) {
            TokKind k = at(i).kind;
            if (k == TokKind::LParen) par++;
            else if (k == TokKind::RParen && par > 0) par--;
            else if (par == 0 && k == TokKind::Semi) { i++; return; }
            else if (par == 0 && k == TokKind::RBrace) return;
            i++;
        }
    }

    void exec_block(size_t &i, std::map<std::string, JsVal> &locals, bool &returned, JsVal &ret)
    {
        DepthGuard dg(*this);
        if (!dg.ok) return;
        if (at(i).kind != TokKind::LBrace) return;
        i++;
        while (at(i).kind != TokKind::RBrace && at(i).kind != TokKind::Eof && !returned && !aborted) {
            exec_stmt(i, locals, returned, ret);
        }
        if (at(i).kind == TokKind::RBrace) i++;
    }

    void exec_stmt(size_t &i, std::map<std::string, JsVal> &locals, bool &returned, JsVal &ret)
    {
        DepthGuard dg(*this);
        if (!dg.ok) return;
        if (at(i).kind == TokKind::Semi) { i++; return; }
        if (at(i).kind == TokKind::LBrace) { exec_block(i, locals, returned, ret); return; }
        if (at(i).kind == TokKind::Ident && at(i).text == "return") {
            i++;
            if (at(i).kind != TokKind::Semi && at(i).kind != TokKind::RBrace && at(i).kind != TokKind::Eof)
                ret = eval_expr(i, locals);
            else
                ret = JsVal::undef();
            if (at(i).kind == TokKind::Semi) i++;
            returned = true;
            return;
        }
        if (at(i).kind == TokKind::Ident && (at(i).text == "var" || at(i).text == "let" || at(i).text == "const")) {
            i++;
            while (at(i).kind == TokKind::Ident && !aborted) {
                std::string vname = at(i++).text;
                JsVal val = JsVal::undef();
                if (at(i).kind == TokKind::Eq) { i++; val = eval_expr(i, locals); }
                locals[vname] = val;
                if (at(i).kind == TokKind::Comma) i++;
                else break;
            }
            if (at(i).kind == TokKind::Semi) i++;
            return;
        }
        if (at(i).kind == TokKind::Ident && at(i).text == "if") {
            i++;
            JsVal cond = JsVal::boolean(false);
            if (at(i).kind == TokKind::LParen) {
                i++;
                cond = eval_expr(i, locals);
                if (at(i).kind == TokKind::RParen) i++;
            }
            if (cond.truthy()) {
                exec_stmt(i, locals, returned, ret);
                if (!returned && at(i).kind == TokKind::Ident && at(i).text == "else") {
                    i++;
                    skip_stmt(i);
                }
            } else {
                skip_stmt(i);
                if (at(i).kind == TokKind::Ident && at(i).text == "else") {
                    i++;
                    exec_stmt(i, locals, returned, ret);
                }
            }
            return;
        }
        if (at(i).kind == TokKind::Ident && at(i).text == "while") {
            i++;
            size_t cond_tok = i;
            skip_balanced(i, TokKind::LParen, TokKind::RParen);
            size_t body_tok = i;
            skip_stmt(i);
            size_t end_tok = i;
            while (!returned && !aborted) {
                size_t ci = cond_tok;
                if (at(ci).kind == TokKind::LParen) ci++;
                JsVal cond = eval_expr(ci, locals);
                if (!cond.truthy()) break;
                size_t bi = body_tok;
                exec_stmt(bi, locals, returned, ret);
            }
            i = end_tok;
            return;
        }
        if (at(i).kind == TokKind::Ident && at(i).text == "function") {
            i++;
            if (at(i).kind == TokKind::Ident) i++;
            skip_balanced(i, TokKind::LParen, TokKind::RParen);
            skip_balanced(i, TokKind::LBrace, TokKind::RBrace);
            return;
        }
        (void)eval_expr(i, locals);
        if (at(i).kind == TokKind::Semi) i++;
    }
};

std::string win_or_host_env(const char *name)
{
    if (char *v = tt_env_get(name)) {
        std::string r = v;
        free(v);
        if (!r.empty()) return r;
    }
    const char *e = getenv(name);
    return (e && *e) ? std::string(e) : std::string();
}

/* Honor system http_proxy / https_proxy / no_proxy env vars as fallback */
bool host_in_no_proxy(const std::string &host)
{
    std::string np_s = win_or_host_env("no_proxy");
    if (np_s.empty()) np_s = win_or_host_env("NO_PROXY");
    return tt_proxy_bypassed(host, np_s, true, true);
}

std::string proxy_from_env(const std::string &url, const std::string &host)
{
    if (!host.empty() && host_in_no_proxy(host)) return "DIRECT";
    bool is_https = url.size() >= 8 && !strncasecmp(url.c_str(), "https://", 8);
    std::string s = win_or_host_env(is_https ? "https_proxy" : "http_proxy");
    if (s.empty()) s = win_or_host_env(is_https ? "HTTPS_PROXY" : "HTTP_PROXY");
    if (s.empty()) s = win_or_host_env("all_proxy");
    if (s.empty()) s = win_or_host_env("ALL_PROXY");
    if (s.empty()) return "DIRECT";
    std::string kind = "PROXY";
    if (!strncasecmp(s.c_str(), "socks5://", 9) || !strncasecmp(s.c_str(), "socks4://", 9) || !strncasecmp(s.c_str(), "socks://", 8)) {
        kind = "SOCKS";
    }
    size_t scheme_end = s.find("://");
    if (scheme_end != std::string::npos) s = s.substr(scheme_end + 3);
    size_t at_pos = s.rfind('@');
    if (at_pos != std::string::npos) s = s.substr(at_pos + 1);
    while (!s.empty() && s.back() == '/') s.pop_back();
    if (s.empty()) return "DIRECT";
    return kind + " " + s;
}

std::string extract_host_from_url(const std::string &url)
{
    size_t s = url.find("://");
    size_t p = (s == std::string::npos) ? 0 : s + 3;
    size_t e = url.find_first_of("/?#", p);
    std::string auth = (e == std::string::npos) ? url.substr(p) : url.substr(p, e - p);
    size_t at_p = auth.rfind('@');
    if (at_p != std::string::npos) auth = auth.substr(at_p + 1);
    if (!auth.empty() && auth[0] == '[') {
        size_t rb = auth.find(']');
        return rb == std::string::npos ? auth : auth.substr(1, rb - 1);
    }
    size_t col = auth.find(':');
    return col == std::string::npos ? auth : auth.substr(0, col);
}

bool evaluate_pac_script(std::string_view script, const std::string &url, const std::string &host, std::string &result_out)
{
    std::vector<Tok> toks = tokenize_pac(script);
    PacEval ev(toks);
    ev.index_top_level();
    if (ev.aborted) return false;
    auto it = ev.funcs.find("FindProxyForURL");
    if (it == ev.funcs.end()) return false;
    std::string h = host.empty() ? extract_host_from_url(url) : host;
    JsVal res = ev.call_func(it->second, { JsVal::string(url), JsVal::string(h) });
    if (ev.aborted || res.kind != ValKind::Str || res.str.empty()) return false;
    result_out = res.str;
    return true;
}

bool read_guest_cstr_buf(const char *p, DWORD max_len, bool has_len, tt::TryBuf &out, DWORD *err_out)
{
    out.drop_front(out.size());
    size_t scan = 0;
    if (has_len) {
        if (!tt_mem_readable(p, max_len)) { *err_out = ERROR_INVALID_PARAMETER; return false; }
        scan = max_len;
    } else {
        if (!tt_peek_len(p, &scan)) { *err_out = ERROR_INVALID_PARAMETER; return false; }
    }
    char chunk[2048];
    size_t off = 0;
    while (off < scan) {
        size_t take = std::min(sizeof(chunk), scan - off);
        if (!tt_peek_copy(chunk, p + off, take)) { *err_out = ERROR_INVALID_PARAMETER; return false; }
        const void *nul = memchr(chunk, '\0', take);
        size_t keep = nul ? (size_t)((const char *)nul - chunk) : take;
        if (keep && !out.append(chunk, keep)) { *err_out = ERROR_NOT_ENOUGH_MEMORY; return false; }
        if (nul) break;
        off += take;
    }
    return true;
}

bool read_pac_file(const char *win_path, tt::TryBuf &out, DWORD *err_out)
{
    *err_out = ERROR_FILE_NOT_FOUND;
    if (!win_path) return false;
    size_t plen = 0;
    if (!tt_peek_len(win_path, &plen) || plen == 0) return false;
    tt::TryBuf pbuf;
    char chunk[2048];
    size_t poff = 0;
    while (poff < plen) {
        size_t take = std::min(sizeof(chunk), plen - poff);
        if (!tt_peek_copy(chunk, win_path + poff, take)) return false;
        if (!pbuf.append(chunk, take)) { *err_out = ERROR_NOT_ENOUGH_MEMORY; return false; }
        poff += take;
    }
    char z = '\0';
    if (!pbuf.append(&z, 1)) { *err_out = ERROR_NOT_ENOUGH_MEMORY; return false; }
    char *u = tt_win_to_unix(tt::AU(pbuf.data()));
    if (!u) return false;
    int fd;
    do {
        fd = open(u, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
    free(u);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        return false;
    }
    for (;;) {
        ssize_t r = read(fd, chunk, sizeof(chunk));
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (r == 0) break;
        if (!out.append(chunk, (size_t)r)) {
            close(fd);
            *err_out = ERROR_NOT_ENOUGH_MEMORY;
            return false;
        }
    }
    close(fd);
    return true;
}

BOOL init_autoproxy_impl(DWORD version, char *tmpfile, char *mime, void *callbacks, AutoProxyScriptBuffer *buf)
{
    (void)version; (void)mime; (void)callbacks;
    auto *script = new (std::nothrow) PacScriptBuf();
    if (!script) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (buf) {
        if (!tt_mem_readable(buf, sizeof *buf)) {
            script->release();
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        AutoProxyScriptBuffer snap{};
        tt_read_once(snap, buf);
        if (snap.dwStructSize != sizeof snap ||
            !snap.lpszScriptBuffer || snap.dwScriptBufferSize == 0) {
            script->release();
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        DWORD err = ERROR_INVALID_PARAMETER;
        if (!read_guest_cstr_buf(snap.lpszScriptBuffer, snap.dwScriptBufferSize, true, script->data, &err)) {
            script->release();
            tt_set_last_error(err);
            return FALSE;
        }
    } else if (tmpfile) {
        DWORD err = ERROR_FILE_NOT_FOUND;
        if (!read_pac_file(tmpfile, script->data, &err)) {
            script->release();
            tt_set_last_error(err);
            return FALSE;
        }
    } else {
        script->release();
        return FALSE;
    }
    PacScriptBuf *old = nullptr;
    pthread_mutex_lock(&g_pac_mu);
    old = g_pac_script;
    g_pac_script = script;
    g_pac_loaded = true;
    pthread_mutex_unlock(&g_pac_mu);
    if (old) old->release();
    return TRUE;
}

BOOL deinit_autoproxy_impl(char *mime, DWORD reserved)
{
    (void)mime; (void)reserved;
    PacScriptBuf *old = nullptr;
    pthread_mutex_lock(&g_pac_mu);
    old = g_pac_script;
    g_pac_script = nullptr;
    g_pac_loaded = false;
    pthread_mutex_unlock(&g_pac_mu);
    if (old) old->release();
    return TRUE;
}

BOOL get_proxy_info_impl(const char *url, DWORD url_len, char *host, DWORD host_len, char **out_proxy, DWORD *out_len, bool allow_env_fallback)
{
    if (!url || !out_proxy || !out_len ||
        !tt_mem_writable(out_proxy, sizeof *out_proxy) ||
        !tt_mem_writable(out_len, sizeof *out_len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::TryBuf url_buf;
    DWORD err = ERROR_INVALID_PARAMETER;
    if (!read_guest_cstr_buf(url, url_len, url_len > 0, url_buf, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (url_buf.size() >= 65536u) {
        size_t probe_sz = 0;
        if (!tt::checked_add(url_buf.size(), 64u, &probe_sz)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        void *volatile probe = malloc(probe_sz);
        if (!probe) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        free(probe);
    }
    std::string url_s(url_buf.data() ? url_buf.data() : "", url_buf.size());
    std::string host_s;
    if (host) {
        tt::TryBuf host_buf;
        if (!read_guest_cstr_buf(host, host_len, host_len > 0, host_buf, &err)) {
            tt_set_last_error(err);
            return FALSE;
        }
        if (host_buf.size() >= 65536u) {
            size_t probe_sz = 0;
            if (!tt::checked_add(host_buf.size(), 64u, &probe_sz)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            void *volatile probe = malloc(probe_sz);
            if (!probe) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            free(probe);
        }
        host_s.assign(host_buf.data() ? host_buf.data() : "", host_buf.size());
    } else {
        host_s = extract_host_from_url(url_s);
    }

    PacScriptBuf *script = nullptr;
    bool loaded = false;
    pthread_mutex_lock(&g_pac_mu);
    loaded = g_pac_loaded;
    if (loaded && g_pac_script) {
        script = g_pac_script;
        script->add_ref();
    }
    pthread_mutex_unlock(&g_pac_mu);

    std::string result;
    if (loaded) {
        std::string_view sv(script && script->data.data() ? script->data.data() : "",
                            script ? script->data.size() : 0);
        bool ok = evaluate_pac_script(sv, url_s, host_s, result);
        if (script) script->release();
        if (!ok) {
            if (allow_env_fallback) result = proxy_from_env(url_s, host_s);
            else { tt_set_last_error(ERR_CAN_NOT_COMPLETE); return FALSE; }
        }
    } else {
        if (script) script->release();
        if (!allow_env_fallback) {
            tt_set_last_error(ERR_CAN_NOT_COMPLETE);
            return FALSE;
        }
        result = proxy_from_env(url_s, host_s);
    }

    size_t alloc_len = 0;
    if (!tt::checked_add(result.size(), (size_t)1, &alloc_len) || alloc_len > 0xFFFFFFFFu) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    char *mem = (char *)tt_global_alloc(0x0040 /* GPTR = GMEM_FIXED | GMEM_ZEROINIT */, alloc_len);
    if (!mem) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    memcpy(mem, result.c_str(), alloc_len);
    *out_proxy = mem;
    *out_len = (DWORD)alloc_len;
    return TRUE;
}

} // namespace

static WINAPI BOOL tt_InternetInitializeAutoProxyDll(DWORD version, char *tmpfile, char *mime, void *callbacks, AutoProxyScriptBuffer *buf)
{
    return init_autoproxy_impl(version, tmpfile, mime, callbacks, buf);
}
static WINAPI BOOL tt_InternetDeInitializeAutoProxyDll(char *mime, DWORD reserved)
{
    return deinit_autoproxy_impl(mime, reserved);
}
static WINAPI BOOL tt_InternetGetProxyInfo(const char *url, DWORD url_len, char *host, DWORD host_len, char **out_proxy, DWORD *out_len)
{
    return get_proxy_info_impl(url, url_len, host, host_len, out_proxy, out_len, false);
}
static WINAPI BOOL tt_InternetInitializeAutoProxyDllEx(DWORD version, char *tmpfile, char *mime, void *callbacks, AutoProxyScriptBuffer *buf)
{
    return init_autoproxy_impl(version, tmpfile, mime, callbacks, buf);
}
static WINAPI BOOL tt_InternetDeInitializeAutoProxyDllEx(char *mime, DWORD reserved)
{
    return deinit_autoproxy_impl(mime, reserved);
}
static WINAPI BOOL tt_InternetGetProxyInfoEx(const char *url, DWORD url_len, char *host, DWORD host_len, char **out_proxy, DWORD *out_len)
{
    return get_proxy_info_impl(url, url_len, host, host_len, out_proxy, out_len, true);
}

TT_EXPORTS("jsproxy", jsproxy,
    TT_X(InternetInitializeAutoProxyDll),     { "#101", (void *)tt_InternetInitializeAutoProxyDll },
    TT_X(InternetDeInitializeAutoProxyDll),   { "#102", (void *)tt_InternetDeInitializeAutoProxyDll },
    TT_X(InternetGetProxyInfo),               { "#103", (void *)tt_InternetGetProxyInfo },
    TT_X(InternetInitializeAutoProxyDllEx),   { "#104", (void *)tt_InternetInitializeAutoProxyDllEx },
    TT_X(InternetDeInitializeAutoProxyDllEx), { "#105", (void *)tt_InternetDeInitializeAutoProxyDllEx },
    TT_X(InternetGetProxyInfoEx),             { "#106", (void *)tt_InternetGetProxyInfoEx })
