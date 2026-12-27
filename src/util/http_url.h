#pragma once
/* Canonical HTTP/HTTPS URL normalization (scheme/host case, default port, dot-segments,
 * fragment stripping) shared by WinHTTP and WinINet redirect detection. */
#include "ascii.h"
#include "try_alloc.h"
#include <string>
#include <string_view>
#include <vector>

static inline std::string tt_canonical_http_url(const std::string &u)
{
    std::string_view uv(u);
    size_t sp = uv.find("://");
    if (sp == std::string_view::npos) {
        std::string out;
        if (uv.size() > out.capacity()) {
            size_t bytes = 0;
            if (uv.size() > out.max_size() || __builtin_add_overflow(uv.size(), (size_t)1, &bytes) ||
                !tt::try_alloc_probe(bytes))
                return {};
        }
        return u;
    }
    std::string_view scheme = uv.substr(0, sp);
    size_t auth_s = sp + 3;
    size_t hash = uv.find('#', auth_s);
    size_t end = (hash == std::string_view::npos) ? uv.size() : hash;
    size_t path_s = uv.find_first_of("/?", auth_s);
    if (path_s == std::string_view::npos || path_s > end) path_s = end;
    std::string_view auth = uv.substr(auth_s, path_s - auth_s);
    if (tt_ascii_ieq(scheme, "http") && auth.size() > 3 && auth.substr(auth.size() - 3) == ":80")
        auth.remove_suffix(3);
    else if (tt_ascii_ieq(scheme, "https") && auth.size() > 4 && auth.substr(auth.size() - 4) == ":443")
        auth.remove_suffix(4);
    size_t q_s = uv.find('?', path_s);
    if (q_s == std::string_view::npos || q_s > end) q_s = end;
    std::string_view raw_path = (path_s < q_s) ? uv.substr(path_s, q_s - path_s) : std::string_view("/");
    std::vector<std::string_view> segs;
    bool trail_slash = raw_path.size() > 1 && raw_path.back() == '/';
    size_t p = (!raw_path.empty() && raw_path[0] == '/') ? 1 : 0;
    while (p <= raw_path.size()) {
        size_t sl = raw_path.find('/', p);
        if (sl == std::string_view::npos) sl = raw_path.size();
        std::string_view seg = raw_path.substr(p, sl - p);
        if (seg == "..") {
            if (!segs.empty()) segs.pop_back();
            if (sl == raw_path.size()) trail_slash = true;
        } else if (seg == ".") {
            if (sl == raw_path.size()) trail_slash = true;
        } else if (!seg.empty()) {
            if (segs.size() == segs.capacity()) {
                size_t cap = segs.capacity();
                size_t min_cap = segs.size() + 1u;
                size_t grow = cap ? (cap <= segs.max_size() / 2 ? cap * 2 : min_cap) : 16u;
                if (grow < min_cap) grow = min_cap;
                size_t bytes = 0;
                if (grow > segs.max_size() || __builtin_mul_overflow(grow, sizeof(std::string_view), &bytes) ||
                    !tt::try_alloc_probe(bytes)) {
                    grow = min_cap;
                    if (grow > segs.max_size() || __builtin_mul_overflow(grow, sizeof(std::string_view), &bytes) ||
                        !tt::try_alloc_probe(bytes))
                        return {};
                }
                segs.reserve(grow);
            }
            segs.push_back(seg);
        }
        p = sl + 1;
    }
    std::string_view query = uv.substr(q_s, end - q_s);
    size_t norm_len = 1;
    for (size_t i = 0; i < segs.size(); i++) {
        if (i && __builtin_add_overflow(norm_len, (size_t)1, &norm_len)) return {};
        if (__builtin_add_overflow(norm_len, segs[i].size(), &norm_len)) return {};
    }
    if (trail_slash && norm_len > 1 && __builtin_add_overflow(norm_len, (size_t)1, &norm_len)) return {};
    size_t total = 0;
    if (__builtin_add_overflow(scheme.size(), (size_t)3, &total) ||
        __builtin_add_overflow(total, auth.size(), &total) ||
        __builtin_add_overflow(total, norm_len, &total) ||
        __builtin_add_overflow(total, query.size(), &total))
        return {};
    std::string out;
    if (total > out.capacity()) {
        const size_t cap = out.capacity();
        const size_t alloc_chars = (cap <= out.max_size() / 2 && total < cap * 2) ? cap * 2 : total;
        size_t bytes = 0;
        if (total > out.max_size() || alloc_chars > out.max_size() ||
            __builtin_add_overflow(alloc_chars, (size_t)1, &bytes) ||
            !tt::try_alloc_probe(bytes))
            return {};
        out.reserve(total);
    }
    for (char c : scheme) out.push_back((char)tt_ascii_tolower((unsigned char)c));
    out.append("://", 3);
    for (char c : auth) out.push_back((char)tt_ascii_tolower((unsigned char)c));
    out.push_back('/');
    for (size_t i = 0; i < segs.size(); i++) {
        if (i) out.push_back('/');
        out.append(segs[i].data(), segs[i].size());
    }
    if (trail_slash && norm_len > 1) out.push_back('/');
    out.append(query.data(), query.size());
    return out;
}
