#pragma once
/* The order in which Windows lists a folder (NtQueryDirectoryFile, FindNextFile) */
#include "titania.h"
#include "nls.h"
#include "try_alloc.h"
#include <algorithm>
#include <limits.h>
#include <string.h>
#include <string>
#include <vector>

int tt_wtf8_to_utf16(const char *s, int slen, WCHAR *out, int outlen);   /* process.cpp */

/* NTFS order: "." and ".." first, then ascending as RtlCompareUnicodeString(ci) compares, that is by upcased UTF-16 units (bug: strcasecmp
 * folded to lower case, so '_' and the others between 'Z' and 'a' sorted before the letters, and nothing above ASCII was folded). */
static inline void tt_dir_sort(std::vector<std::string> &names)
{
    size_t dots = 0;
    for (size_t i = 0; i < names.size() && dots < 2; i++) if (names[i] == "." || names[i] == "..") std::swap(names[i], names[dots++]);
    if (dots == 2 && names[0] == "..") std::swap(names[0], names[1]);
    const size_t count = names.size() - dots;
    if (count < 2) return;
    /* the keys, one after the other: a byte per character, or two (high one first) when a name is not ASCII; memcmp gives the order of the units */
    const bool ascii = std::all_of(names.begin() + (ptrdiff_t)dots, names.end(), [](const std::string &n) { return std::all_of(n.begin(), n.end(), [](char c) { return (signed char)c >= 0; }); });
    auto fallback_sort = [&]() {
        std::sort(names.begin() + (ptrdiff_t)dots, names.end(), [ascii](const std::string &a, const std::string &b) {
            if (ascii) {
                const size_t m = std::min(a.size(), b.size());
                for (size_t k = 0; k < m; k++) {
                    unsigned char ca = (unsigned char)(a[k] - ((unsigned char)(a[k] - 'a') < 26 ? 32 : 0));
                    unsigned char cb = (unsigned char)(b[k] - ((unsigned char)(b[k] - 'a') < 26 ? 32 : 0));
                    if (ca != cb) return ca < cb;
                }
                return a.size() != b.size() ? a.size() < b.size() : a < b;
            }
            WCHAR wa[260], wb[260];
            if (a.size() <= 260 && b.size() <= 260) {
                const int la = tt_wtf8_to_utf16(a.c_str(), (int)a.size(), wa, 260);
                const int lb = tt_wtf8_to_utf16(b.c_str(), (int)b.size(), wb, 260);
                const int lm = la < lb ? la : lb;
                for (int k = 0; k < lm; k++) {
                    const WCHAR ca = tt_upcase16(wa[k]), cb = tt_upcase16(wb[k]);
                    if (ca != cb) return ca < cb;
                }
                return la != lb ? la < lb : a < b;
            }
            return a < b;
        });
    };
    struct entry { uint64_t head; size_t at, len, i; };
    size_t total_keys = 0, max_len = 0, all_bytes = 0;
    for (size_t i = dots; i < names.size(); i++) {
        const size_t ns = names[i].size();
        if (!ascii && ns > (size_t)INT_MAX) { fallback_sort(); return; }
        if (ns > max_len) max_len = ns;
        size_t ksz = ns;
        if (!ascii && __builtin_mul_overflow(ns, (size_t)2, &ksz)) { fallback_sort(); return; }
        if (__builtin_add_overflow(total_keys, ksz, &total_keys)) { fallback_sort(); return; }
    }
    std::vector<entry> all;
    if (count > all.max_size() || __builtin_mul_overflow(count, sizeof(entry), &all_bytes) ||
        !tt::try_alloc_probe(all_bytes)) { fallback_sort(); return; }
    all.reserve(count);
    std::string keys;
    if (total_keys > keys.capacity()) {
        const size_t cap = keys.capacity();
        const size_t alloc_chars = (cap <= keys.max_size() / 2 && total_keys < cap * 2) ? cap * 2 : total_keys;
        size_t kbytes = 0;
        if (total_keys > keys.max_size() || alloc_chars > keys.max_size() ||
            __builtin_add_overflow(alloc_chars, (size_t)1, &kbytes) ||
            !tt::try_alloc_probe(kbytes)) { fallback_sort(); return; }
        keys.reserve(total_keys);
    }
    std::u16string w;
    if (!ascii && max_len > w.capacity()) {
        const size_t cap = w.capacity();
        const size_t alloc_chars = (cap <= w.max_size() / 2 && max_len < cap * 2) ? cap * 2 : max_len;
        size_t n1 = 0, wbytes = 0;
        if (max_len > w.max_size() || alloc_chars > w.max_size() ||
            __builtin_add_overflow(alloc_chars, (size_t)1, &n1) ||
            __builtin_mul_overflow(n1, sizeof(char16_t), &wbytes) ||
            !tt::try_alloc_probe(wbytes)) { fallback_sort(); return; }
        w.reserve(max_len);
    }
    for (size_t i = dots; i < names.size(); i++) {
        const std::string &n = names[i];
        const size_t at = keys.size();
        if (ascii) {
            keys.resize(at + n.size());
            for (size_t k = 0; k < n.size(); k++) keys[at + k] = (char)(n[k] - ((unsigned char)(n[k] - 'a') < 26 ? 32 : 0));
        } else {
            w.resize(n.size());   /* (never more units than bytes) */
            const int l = tt_wtf8_to_utf16(n.c_str(), (int)n.size(), (WCHAR *)w.data(), (int)w.size());
            for (int k = 0; k < l; k++) { const WCHAR c = tt_upcase16(w[(size_t)k]); keys.push_back((char)(c >> 8)); keys.push_back((char)c); }
        }
        all.push_back({ 0, at, keys.size() - at, i });
    }
    /* what all have in common says nothing; the next eight bytes decide most comparisons */
    size_t common = all[0].len;
    for (const entry &e : all) common = (size_t)(std::mismatch(&keys[all[0].at], &keys[all[0].at] + std::min(common, e.len), &keys[e.at]).first - &keys[all[0].at]);
    for (entry &e : all) for (size_t k = 0; k < 8; k++) e.head = e.head << 8 | (common + k < e.len ? (unsigned char)keys[e.at + common + k] : 0u);
    std::sort(all.begin(), all.end(), [&](const entry &a, const entry &b) {
        if (a.head != b.head) return a.head < b.head;
        const int c = memcmp(&keys[a.at], &keys[b.at], std::min(a.len, b.len));
        return c ? c < 0 : a.len != b.len ? a.len < b.len : names[a.i] < names[b.i];
    });
    for (size_t i = 0; i < count; i++) {
        if (all[i].i == SIZE_MAX || all[i].i == dots + i) { all[i].i = SIZE_MAX; continue; }
        size_t cur = i;
        std::string tmp = std::move(names[dots + cur]);
        for (;;) {
            size_t src = all[cur].i - dots;
            all[cur].i = SIZE_MAX;
            if (src == i) { names[dots + cur] = std::move(tmp); break; }
            names[dots + cur] = std::move(names[dots + src]);
            cur = src;
        }
    }
}
