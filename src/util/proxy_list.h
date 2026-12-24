/* Proxy lists of WinINet and WinHTTP: "host:port" for every scheme, or "http=host:port;https=host:port" (also apart by blanks),
 * and the lists of hosts that go past the proxy: "name;*.name;<local>". */
#ifndef TT_PROXY_LIST_H
#define TT_PROXY_LIST_H

#include <string>

/* the list's proxy for an https (secure) or http URL, with its own "scheme://" if it has one; "": none */
static inline std::string tt_proxy_pick(const std::string &list, bool secure)
{
    std::string pick;
    for (size_t a = 0, e; a <= list.size(); a = e + 1) {
        e = list.find_first_of("; ", a);
        if (e == std::string::npos) e = list.size();
        std::string item = list.substr(a, e - a);
        size_t eq = item.find('=');
        if (eq == std::string::npos || eq > item.find("://")) { if (pick.empty()) pick = item; }   /* (a '=' in "http://name:pass=word@host") */
        else if (item.compare(0, eq, secure ? "https" : "http") == 0) pick = item.substr(eq + 1);
    }
    return pick;
}

/* host (without port and brackets) is in the bypass list; <local>: a name without a dot.
 * star_end: "10.*", too (WinINet; for WinHTTP not recorded).
 * bare_suffix: "example.com" also matches "sub.example.com" (no_proxy semantics). */
static inline bool tt_proxy_bypassed(const std::string &host, const std::string &bypass_list, bool star_end = false, bool bare_suffix = false)
{
    if (bypass_list.empty() || host.empty()) return false;
    auto lower = [](std::string s) { for (char &c : s) if (c >= 'A' && c <= 'Z') c += 32; return s; };
    std::string lh = lower(host);
    for (size_t a = 0, e; a <= bypass_list.size(); a = e + 1) {
        e = bypass_list.find_first_of(";, \t", a);
        if (e == std::string::npos) e = bypass_list.size();
        std::string tok = bypass_list.substr(a, e - a);
        if (tok.empty()) continue;
        tok = lower(tok);
        if (tok == "<local>" && lh.find('.') == std::string::npos) return true;
        if (tok == "*" || tok == lh) return true;
        std::string end = tok[0] == '*' ? tok.substr(1) : tok[0] == '.' ? tok : "";
        if (!end.empty() && lh.size() >= end.size() && lh.compare(lh.size() - end.size(), end.size(), end) == 0) return true;
        if (bare_suffix && tok[0] != '.' && tok[0] != '*' && lh.size() > tok.size() &&
            lh[lh.size() - tok.size() - 1] == '.' && lh.compare(lh.size() - tok.size(), tok.size(), tok) == 0) return true;
        if (star_end && tok.back() == '*' && lh.compare(0, tok.size() - 1, tok, 0, tok.size() - 1) == 0) return true;
    }
    return false;
}

#endif
