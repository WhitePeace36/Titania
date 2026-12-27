/*
 * Shared Windows NT/DOS wildcard matching engine (*, ?, <, >, ").
 * Used by both NtQueryDirectoryFile (src/ntdll.cpp, dir_dots=true) and
 * RtlIsNameInExpression (src/ntdll_nls_ext.cpp, dir_dots=false).
 */
#pragma once
#include "titania.h"
#include "nls.h"
#include "try_alloc.h"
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

    size_t last_dot = (size_t)-1;
    for (size_t i = 0; i < nlen; i++) if (name[i] == u'.') last_dot = i;

    bool leading_dots_only = false;
    size_t last_non_gt = elen;
    if (dir_dots) {
        leading_dots_only = (last_dot != (size_t)-1);
        if (leading_dots_only) {
            for (size_t k = 0; k < last_dot; k++)
                if (name[k] != u'.') { leading_dots_only = false; break; }
        }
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
        size_t row = 0, need = 0;
        if (__builtin_add_overflow(nlen, (size_t)1, &row) ||
            __builtin_mul_overflow(row, (size_t)2, &need) ||
            need > heap_buf.max_size() ||
            !tt::try_alloc_probe(need))
            return false;
        heap_buf.resize(need);
        cur = heap_buf.data();
        nxt = cur + row;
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
                if (!match_all && last_dot != (size_t)-1 && i == last_dot + 1) seen = cur[i] != 0;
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
                    if (name[i] == u'.' && i == last_dot) nxt[i] = 1;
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

int tt_wtf8_to_utf16(const char *s, int slen, WCHAR *out, int outlen);   /* process.cpp: half a surrogate pair stays one, as in tt_u2w */
static inline bool tt_dos_wild_match_u8(const char *expr, const char *name,
                                        bool ignore_case = true, bool dir_dots = true)
{
    if (!expr || !name) return false;
    if (expr[0] == '*' && expr[1] == '\0') return true;
    WCHAR ebuf[260], nbuf[260];
    WCHAR *we = ebuf, *wn = nbuf;
    int en = tt_wtf8_to_utf16(expr, -1, ebuf, 260);
    if (en <= 0) {
        we = tt_u2w(expr, -1);
        if (!we) return false;
        en = (int)tt_wcslen(we) + 1;
    }
    int nn = tt_wtf8_to_utf16(name, -1, nbuf, 260);
    if (nn <= 0) {
        wn = tt_u2w(name, -1);
        if (!wn) { if (we != ebuf) free(we); return false; }
        nn = (int)tt_wcslen(wn) + 1;
    }
    bool res = tt_dos_wild_match(we, (size_t)(en - 1), wn, (size_t)(nn - 1), ignore_case, dir_dots);
    if (we != ebuf) free(we);
    if (wn != nbuf) free(wn);
    return res;
}
