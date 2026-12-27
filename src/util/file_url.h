#pragma once
/*
 * Canonical file: URL / local path normalization helpers (implemented in src/p2_web_ifaces.cpp).
 */
#include "titania.h"
#include "ascii.h"
#include "try_alloc.h"
#include <string>
#include <string_view>
#include <unistd.h>

bool tt_file_url_to_win_path(const std::u16string &url, std::u16string *decoded_out,
                             std::u16string *raw_out = nullptr, bool *is_file_url_out = nullptr);
bool tt_file_url_to_win_path_u8(const std::string &url, std::string *decoded_out,
                                std::string *raw_out = nullptr, bool *is_file_url_out = nullptr);
HANDLE tt_open_local_url_file(const std::u16string &url, bool require_file_scheme = false,
                              std::u16string *opened_path = nullptr);

/* Decode a local POSIX file://[host]/path URI (clipboard text/uri-list, XDG portal responses).
 * Rejects non-local hosts, malformed % escapes, %00 / raw NUL, and invalid UTF-8. */
static inline bool tt_posix_file_uri_to_path(std::string_view uri, std::string &out)
{
    out.clear();
    if (uri.size() < 8 || uri.compare(0, 7, "file://") != 0) return false;
    size_t s = uri.find('/', 7);
    if (s == std::string_view::npos) return false;
    std::string_view host = uri.substr(7, s - 7);
    if (!host.empty()) {
        if (host.find('\0') != std::string_view::npos) return false;
        auto ieq = [](std::string_view a, std::string_view b) {
            if (a.size() != b.size()) return false;
            for (size_t i = 0; i < a.size(); i++)
                if (tt_ascii_tolower(a[i]) != tt_ascii_tolower(b[i])) return false;
            return true;
        };
        if (!ieq(host, "localhost")) {
            char me[256] = "";
            if (gethostname(me, sizeof me - 1) != 0 || !ieq(host, me)) return false;
        }
    }
    auto hex = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    const size_t rem = uri.size() - s;
    std::string path;
    if (rem > path.capacity()) {
        const size_t cap = path.capacity();
        const size_t alloc_chars = (cap <= path.max_size() / 2 && rem < cap * 2) ? cap * 2 : rem;
        size_t bytes = 0;
        if (rem > path.max_size() || alloc_chars > path.max_size() ||
            __builtin_add_overflow(alloc_chars, (size_t)1, &bytes) ||
            !tt::try_alloc_probe(bytes))
            return false;
        path.reserve(rem);
    }
    for (size_t i = s; i < uri.size(); i++) {
        char ch = uri[i];
        if (ch == '\0') return false;
        if (ch != '%') { path.push_back(ch); continue; }
        if (i + 2 >= uri.size()) return false;
        int hi = hex(uri[i + 1]), lo = hex(uri[i + 2]);
        if (hi < 0 || lo < 0 || (hi | lo) == 0) return false;
        path.push_back((char)((hi << 4) | lo));
        i += 2;
    }
    for (size_t i = 0; i < path.size(); ) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x80) { i++; continue; }
        size_t n = 0;
        uint32_t cp = 0, min_cp = 0;
        if (c >= 0xC2 && c <= 0xDF) { n = 1; cp = c & 0x1Fu; min_cp = 0x80u; }
        else if (c >= 0xE0 && c <= 0xEF) { n = 2; cp = c & 0x0Fu; min_cp = 0x800u; }
        else if (c >= 0xF0 && c <= 0xF4) { n = 3; cp = c & 0x07u; min_cp = 0x10000u; }
        else return false;
        if (i + n >= path.size()) return false;
        for (size_t k = 1; k <= n; k++) {
            unsigned char cc = (unsigned char)path[i + k];
            if ((cc & 0xC0u) != 0x80u) return false;
            cp = (cp << 6) | (cc & 0x3Fu);
        }
        if (cp < min_cp || cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)) return false;
        i += n + 1;
    }
    out = std::move(path);
    return true;
}
