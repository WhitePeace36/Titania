#pragma once
/* The order in which Windows lists a folder (NtQueryDirectoryFile, FindNextFile) */
#include "titania.h"
#include "nls.h"
#include <algorithm>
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
    if (names.size() - dots < 2) return;
    /* the keys, one after the other: a byte per character, or two (high one first) when a name is not ASCII; memcmp gives the order of the units */
    const bool ascii = std::all_of(names.begin(), names.end(), [](const std::string &n) { return std::all_of(n.begin(), n.end(), [](char c) { return (signed char)c >= 0; }); });
    struct entry { uint64_t head; size_t at, len, i; };
    std::vector<entry> all;
    all.reserve(names.size() - dots);
    std::string keys;
    std::u16string w;
    for (size_t i = dots; i < names.size(); i++) {
        const std::string &n = names[i];
        const size_t at = keys.size();
        if (ascii) {
            keys.resize(at + n.size());
            for (size_t k = 0; k < n.size(); k++) keys[at + k] = (char)(n[k] - ((unsigned char)(n[k] - 'a') < 26 ? 32 : 0));
        } else {
            w.resize(n.size());   /* (never more units than bytes) */
            const int l = tt_wtf8_to_utf16(n.c_str(), (int)n.size(), (WCHAR *)w.data(), (int)w.size());
            for (int k = 0; k < l; k++) { const WCHAR c = tt_upcase16(w[(size_t)k]); keys += (char)(c >> 8); keys += (char)c; }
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
    std::vector<std::string> sorted;
    sorted.reserve(names.size());
    for (size_t i = 0; i < dots; i++) sorted.push_back(std::move(names[i]));
    for (const entry &e : all) sorted.push_back(std::move(names[e.i]));
    names.swap(sorted);
}
