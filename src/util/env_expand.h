#pragma once
#include "titania.h"
#include "nls.h"
#include "try_alloc.h"
#include <stddef.h>

/* Expand %VAR% references in UTF-16 src[0..n) against a double-NUL UTF-16 environment block env,
 * appending the expanded UTF-16 string and trailing NUL into out. */
static inline bool tt_expand_env_block_w(const WCHAR *env, const WCHAR *src, size_t n, tt::TryBuf &out)
{
    auto eq_ci = [](const WCHAR *a, const WCHAR *b, size_t k) {
        for (size_t i = 0; i < k; i++) if (tt_upcase16(a[i]) != tt_upcase16(b[i])) return false;
        return true;
    };
    auto find_var = [&](const WCHAR *name, size_t nl, const WCHAR **val, size_t *vl) -> bool {
        if (!env || !nl) return false;
        for (const WCHAR *p = env; *p; ) {
            size_t len = tt_wcslen(p);
            if (len > nl && p[nl] == '=' && eq_ci(p, name, nl)) {
                *val = p + nl + 1;
                *vl = len - nl - 1;
                return true;
            }
            p += len + 1;
        }
        return false;
    };
    for (size_t i = 0; i < n; ) {
        size_t j = i + 1;
        if (src[i] != '%') {
            while (j < n && src[j] != '%') j++;
            if (!out.append(src + i, (j - i) * sizeof(WCHAR))) return false;
            i = j;
            continue;
        }
        while (j < n && src[j] != '%') j++;
        if (j >= n) {
            if (!out.append(src + i, (n - i) * sizeof(WCHAR))) return false;
            break;
        }
        const WCHAR *val = nullptr; size_t vl = 0;
        if (j > i + 1 && find_var(src + i + 1, j - i - 1, &val, &vl)) {
            if (!out.append(val, vl * sizeof(WCHAR))) return false;
            i = j + 1;
            continue;
        }
        if (!out.append(src + i, (j - i) * sizeof(WCHAR))) return false;
        i = j;   /* keep "%name"; the closing % may open the next variable */
    }
    static const WCHAR nul = 0;
    return out.append(&nul, sizeof(WCHAR));
}
