/* A pattern in which only "*" is special (any text, also none); "?" and the DOS characters of dos_wild.h stand for themselves.
 * Exact comparison: fold both sides first where case does not count. */
#pragma once
#include <string_view>

template <class C> bool tt_star_match(std::basic_string_view<C> pat, std::basic_string_view<C> s)
{
    size_t p = 0, i = 0, star = pat.npos, from = 0;
    while (i < s.size()) {
        if (p < pat.size() && pat[p] == '*') { star = p++; from = i; }
        else if (p < pat.size() && pat[p] == s[i]) { p++; i++; }
        else if (star != pat.npos) { p = star + 1; i = ++from; }
        else return false;
    }
    while (p < pat.size() && pat[p] == '*') p++;
    return p == pat.size();
}
