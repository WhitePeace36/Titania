/* Proxy lists of WinINet and WinHTTP: "host:port" for every scheme, or "http=host:port;https=host:port" (also apart by blanks). */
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

#endif
