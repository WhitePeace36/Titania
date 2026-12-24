#pragma once
/* Valve VDF/ACF text KeyValues tokenizer ("key" "value" pairs and "key" { ... } nesting). */
#include <string>
#include <utility>
#include <vector>

struct tt_vdf_pair {
    int depth;
    std::string key;
    std::string value;
};

static inline std::vector<tt_vdf_pair> tt_vdf_parse_kv(const std::string &s)
{
    std::vector<tt_vdf_pair> out;
    int depth = 0;
    std::string pending;
    bool have_key = false;
    for (size_t i = 0; i < s.size();) {
        char c = s[i];
        if (c == '/' && i + 1 < s.size() && s[i + 1] == '/') {
            while (i < s.size() && s[i] != '\n') i++;
            continue;
        }
        if (c == '{') { depth++; have_key = false; i++; continue; }
        if (c == '}') { if (depth) depth--; have_key = false; i++; continue; }
        if (c != '"') { i++; continue; }
        std::string tok;
        for (i++; i < s.size() && s[i] != '"'; i++) {
            if (s[i] == '\\' && i + 1 < s.size()) {
                char n = s[++i];
                tok += n == 'n' ? '\n' : n == 't' ? '\t' : n;
            } else {
                tok += s[i];
            }
        }
        if (i < s.size()) i++;   /* closing quote */
        if (!have_key) {
            pending = std::move(tok);
            have_key = true;
        } else {
            out.push_back({ depth, std::move(pending), std::move(tok) });
            have_key = false;
        }
    }
    return out;
}
