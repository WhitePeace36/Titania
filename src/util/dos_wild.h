/*
 * Shared Windows NT/DOS wildcard matching engine (*, ?, <, >, ").
 * Used by both NtQueryDirectoryFile (src/ntdll.cpp, dir_dots=true) and
 * RtlIsNameInExpression (src/ntdll_nls_ext.cpp, dir_dots=false).
 */
#pragma once
#include "titania.h"
#include "nls.h"
#include <stdint.h>
#include <string.h>
#include <vector>

static inline bool tt_dos_wild_match(const WCHAR *expr, size_t elen,
                                     const WCHAR *name, size_t nlen,
                                     bool ignore_case = true, bool dir_dots = false)
{
    if (!elen) return nlen == 0;
    if (elen == 1 && expr[0] == u'*') return true;
    /* Directory enumeration special-cases ".." as "." for DOS wildcard matching */
    if (dir_dots && nlen == 2 && name[0] == u'.' && name[1] == u'.') nlen = 1;

    int last_dot = -1;
    for (size_t i = 0; i < nlen; i++) if (name[i] == u'.') last_dot = (int)i;

    bool leading_dots_only = false;
    size_t last_non_gt = elen;
    if (dir_dots) {
        leading_dots_only = (last_dot >= 0);
        for (int k = 0; k < last_dot; k++)
            if (name[(size_t)k] != u'.') { leading_dots_only = false; break; }
        while (last_non_gt > 0 && expr[last_non_gt - 1] == u'>') last_non_gt--;
    }

    /* O(N*M) iterative DP with zero-allocation stack buffer for typical path lengths */
    uint8_t stack_buf[512];
    std::vector<uint8_t> heap_buf;
    uint8_t *cur, *nxt;
    if (nlen < 256) {
        cur = stack_buf;
        nxt = stack_buf + (nlen + 1);
    } else {
        heap_buf.resize((nlen + 1) * 2);
        cur = heap_buf.data();
        nxt = cur + (nlen + 1);
    }
    memset(cur, 0, nlen + 1);
    cur[0] = 1;

    for (size_t j = 0; j < elen; j++) {
        WCHAR mc = expr[j];
        memset(nxt, 0, nlen + 1);
        if (mc == u'*') {
            bool seen = false;
            for (size_t i = 0; i <= nlen; i++) {
                if (cur[i]) seen = true;
                if (seen) nxt[i] = 1;
            }
        } else if (mc == u'<') {
            /* DOS_STAR: 0+ chars up to and including the last '.' in name */
            bool match_all = false;
            if (dir_dots && j == 0 && leading_dots_only) {
                match_all = true;
                for (size_t k = j + 1; k < elen; k++)
                    if (expr[k] != u'"') { match_all = false; break; }
            }
            bool seen = false;
            for (size_t i = 0; i <= nlen; i++) {
                if (cur[i]) seen = true;
                if (seen) nxt[i] = 1;
                if (!match_all && last_dot >= 0 && i == (size_t)(last_dot + 1)) seen = cur[i] != 0;
            }
        } else if (mc == u'?') {
            for (size_t i = 0; i < nlen; i++) if (cur[i]) nxt[i + 1] = 1;
        } else if (mc == u'>') {
            /* DOS_QM */
            for (size_t i = 0; i <= nlen; i++) {
                if (!cur[i]) continue;
                if (i == nlen) nxt[nlen] = 1;
                else if (dir_dots) {
                    if (name[i] == u'.') {
                        if (j >= last_non_gt) {
                            if (i + 1 == nlen) nxt[nlen] = 1;
                        } else {
                            nxt[i] = 1;
                        }
                    } else {
                        nxt[i + 1] = 1;
                    }
                } else {
                    if (name[i] == u'.' && (int)i == last_dot) nxt[i] = 1;
                    else nxt[i + 1] = 1;
                }
            }
        } else if (mc == u'"') {
            /* DOS_DOT: '.' or end of string */
            for (size_t i = 0; i <= nlen; i++) {
                if (!cur[i]) continue;
                if (i == nlen) nxt[nlen] = 1;
                else if (name[i] == u'.') nxt[i + 1] = 1;
            }
        } else {
            WCHAR cu = ignore_case ? tt_upcase16(mc) : mc;
            for (size_t i = 0; i < nlen; i++)
                if (cur[i] && (ignore_case ? tt_upcase16_hot(name[i]) : name[i]) == cu) nxt[i + 1] = 1;
        }
        uint8_t *tmp = cur; cur = nxt; nxt = tmp;
    }
    return cur[nlen] != 0;
}
