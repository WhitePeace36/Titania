#pragma once
/* Canonical HTTP/HTTPS URL normalization (scheme/host case, default port, dot-segments,
 * fragment stripping) shared by WinHTTP and WinINet redirect detection. */
#include "ascii.h"
#include <string>
#include <vector>

static inline std::string tt_canonical_http_url(const std::string &u)
{
    size_t sp = u.find("://");
    if (sp == std::string::npos) return u;
    std::string scheme;
    scheme.reserve(sp);
    for (size_t i = 0; i < sp; i++) scheme += (char)tt_ascii_tolower((unsigned char)u[i]);
    size_t auth_s = sp + 3;
    size_t hash = u.find('#', auth_s);
    size_t end = (hash == std::string::npos) ? u.size() : hash;
    size_t path_s = u.find_first_of("/?", auth_s);
    if (path_s == std::string::npos || path_s > end) path_s = end;
    std::string auth;
    for (size_t i = auth_s; i < path_s; i++) auth += (char)tt_ascii_tolower((unsigned char)u[i]);
    if (scheme == "http" && auth.size() > 3 && auth.compare(auth.size() - 3, 3, ":80") == 0)
        auth.resize(auth.size() - 3);
    else if (scheme == "https" && auth.size() > 4 && auth.compare(auth.size() - 4, 4, ":443") == 0)
        auth.resize(auth.size() - 4);
    size_t q_s = u.find('?', path_s);
    if (q_s == std::string::npos || q_s > end) q_s = end;
    std::string raw_path = (path_s < q_s) ? u.substr(path_s, q_s - path_s) : "/";
    if (raw_path.empty() || raw_path[0] != '/') raw_path.insert(raw_path.begin(), '/');
    std::vector<std::string> segs;
    bool trail_slash = raw_path.size() > 1 && raw_path.back() == '/';
    size_t p = 1;
    while (p <= raw_path.size()) {
        size_t sl = raw_path.find('/', p);
        if (sl == std::string::npos) sl = raw_path.size();
        std::string seg = raw_path.substr(p, sl - p);
        if (seg == "..") {
            if (!segs.empty()) segs.pop_back();
            if (sl == raw_path.size()) trail_slash = true;
        } else if (seg == ".") {
            if (sl == raw_path.size()) trail_slash = true;
        } else if (!seg.empty()) {
            segs.push_back(std::move(seg));
        }
        p = sl + 1;
    }
    std::string norm_path = "/";
    for (size_t i = 0; i < segs.size(); i++) {
        if (i) norm_path += '/';
        norm_path += segs[i];
    }
    if (trail_slash && norm_path.size() > 1) norm_path += '/';
    return scheme + "://" + auth + norm_path + u.substr(q_s, end - q_s);
}
