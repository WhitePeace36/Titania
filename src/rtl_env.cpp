/*
 * ntdll's environment blocks (tests/rtl.c test_env): a block is "NAME=value\0...\0\0" on the process
 * heap, as on Windows since Vista (programs take HeapSize of a block and HeapReAlloc it; RtlDestroyEnvironment
 * is RtlFreeHeap). A NULL block means the process environment (kernel32's: Get/SetEnvironmentVariableW).
 *
 *   RtlCreateEnvironment, RtlDestroyEnvironment, RtlSetCurrentEnvironment,
 *   RtlQueryEnvironmentVariable(_U), RtlSetEnvironmentVariable,
 *   RtlExpandEnvironmentStrings(_U)
 * Names compare without case (Unicode case mapping); a name may start with '=' ("=C:").
 */
#include "titania.h"
#include "util/keep_last_error.h"
#include "nt_internal.h"
#include "nls.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include <string>
#include <vector>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

bool tt_env_peb_get_w(const WCHAR *name, size_t nl, WCHAR **val_out);   /* process_env.cpp */
WINAPI bool tt_env_peb_get_w_sbo(const WCHAR *name, size_t nl, WCHAR *sbuf, size_t scap, WCHAR **val_out, size_t *len_out);   /* process_env.cpp */

namespace {

constexpr NTSTATUS ST_SUCCESS = 0, ST_ACCESS_VIOLATION = (NTSTATUS)0xC0000005, ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D,
    ST_NO_MEMORY = (NTSTATUS)0xC0000017, ST_BUFFER_TOO_SMALL = (NTSTATUS)0xC0000023, ST_VARIABLE_NOT_FOUND = (NTSTATUS)0xC0000100;
constexpr size_t MAX_USTR_CHARS = 32767;   /* UNICODE_STRING_MAX_CHARS */

#define API(var, dll, name, ...) typedef __VA_ARGS__; static void *var##_slot_; name##_t var = (name##_t)tt_cached_builtin(&var##_slot_, "" dll, #name)
using tt::KeepLastError;

typedef std::u16string ustring;
WCHAR up(WCHAR c)
{
    return tt_upcase16(c);
}
bool name_eq(const char16_t *a, const char16_t *b, size_t n) { for (size_t i = 0; i < n; i++) if (up((WCHAR)a[i]) != up((WCHAR)b[i])) return false; return true; }

/* Probe and snapshot all entries of an environment block (or the process environment) in one pass. */
bool entries(const WCHAR *env, std::vector<ustring> &out)
{
    out.clear();
    const WCHAR *p;
    WCHAR *snap = NULL;
    API(ges, "kernel32", GetEnvironmentStringsW, WCHAR *(WINAPI *GetEnvironmentStringsW_t)(void));
    API(fes, "kernel32", FreeEnvironmentStringsW, BOOL (WINAPI *FreeEnvironmentStringsW_t)(WCHAR *));
    if (!env) { KeepLastError keep; snap = ges(); p = snap; }
    else p = env;
    if (!p) return !env;
    bool ok = true;
    constexpr size_t CHUNK = 65536u;
    for (;;) {
        ustring item;
        for (;;) {
            size_t n = 0;
            if (!tt_safe_wcsnlen(p, CHUNK, &n)) { ok = false; break; }
            if (n > 0) item.append((const char16_t *)p, n);
            p += n;
            if (n < CHUNK) { p++; break; }
        }
        if (!ok || item.empty()) break;
        out.push_back(std::move(item));
    }
    if (snap) { KeepLastError keep; fes(snap); }
    return ok;
}
/* the value of name in pre-snapshotted entries, or false */
bool find_in(const std::vector<ustring> &es, const char16_t *name, size_t n, ustring &value)
{
    if (!n) return false;
    for (const ustring &e : es)
        if (e.size() > n && e[n] == u'=' && name_eq(e.data(), name, n)) { value = e.substr(n + 1); return true; }
    return false;
}
/* the value of name in a block, or false (*bad_env set on unreadable guest block) */
bool find(const WCHAR *env, const char16_t *name, size_t n, ustring &value, bool *bad_env = nullptr)
{
    if (WCHAR *v = nullptr; !env && n && std::char_traits<char16_t>::find(name + 1, n - 1, u'=') == nullptr && tt_env_peb_get_w((const WCHAR *)name, n, &v)) {
        if (!v) return false;
        value.assign((const char16_t *)v);
        free(v);
        return true;
    }
    std::vector<ustring> es;
    if (!entries(env, es)) { if (bad_env) *bad_env = true; return false; }
    return find_in(es, name, n, value);
}
size_t block_bytes(const std::vector<ustring> &es)
{
    size_t chars = es.empty() ? 2 : 1;
    for (const ustring &e : es) chars += e.size() + 1;
    return chars * sizeof(WCHAR);
}
void write_block(WCHAR *block, const std::vector<ustring> &es)   /* block: block_bytes(es) */
{
    char16_t *p = (char16_t *)block;
    for (const ustring &e : es) { memcpy(p, e.data(), e.size() * 2); p += e.size(); *p++ = 0; }
    *p++ = 0;
    if (es.empty()) *p = 0;
}
/* a block on the process heap: NULL when out of memory */
WCHAR *alloc_block(const std::vector<ustring> &es)
{
    WCHAR *b = (WCHAR *)tt_heap_alloc(block_bytes(es), false);
    if (b) write_block(b, es);
    return b;
}
NTSTATUS free_block(WCHAR *env)
{
    if (env) tt_heap_free(env);
    return ST_SUCCESS;
}
} // namespace

extern int tt_env_clone_peb_block(WCHAR **out_block);   /* process_env.cpp */

static WINAPI NTSTATUS tt_RtlCreateEnvironment(BOOLEAN inherit, WCHAR **env)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(env, sizeof *env, &pst)) return pst;
    if (inherit) {
        WCHAR *b = NULL;
        int rc = tt_env_clone_peb_block(&b);
        if (rc == 1) {
            if (!tt_poke(env, b)) { free_block(b); return ST_ACCESS_VIOLATION; }
            return ST_SUCCESS;
        }
        if (rc == -1) tt_raise_av(false);
        if (rc == -2) return ST_NO_MEMORY;
    }
    std::vector<ustring> es;
    if (inherit) entries(NULL, es);
    WCHAR *b = alloc_block(es);
    if (!b) return ST_NO_MEMORY;
    if (!tt_poke(env, b)) { free_block(b); return ST_ACCESS_VIOLATION; }
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_RtlDestroyEnvironment(WCHAR *env) { return free_block(env); }

extern bool tt_env_adopt_peb_block(WCHAR *env, WCHAR **old_out);   /* process_env.cpp */

static WINAPI NTSTATUS tt_RtlSetCurrentEnvironment(WCHAR *env, WCHAR **old)
{
    if (!env) return ST_INVALID_PARAMETER;
    {
        std::vector<ustring> chk;
        if (!entries(env, chk)) return ST_ACCESS_VIOLATION;
    }
    WCHAR *prev = NULL;
    if (!tt_env_adopt_peb_block(env, old ? &prev : NULL)) return ST_NO_MEMORY;
    /* the block is the current one also when old cannot be written (Win11 26100, sweep130 env2.RtlSetCurrentEnvironment.old_*) */
    if (old && !tt_poke(old, prev)) tt_raise_guest_fault(true);
    return ST_SUCCESS;
}

static WINAPI __attribute__((noinline, cold)) void rtl_env_free_cold(WCHAR *p)
{
    free(p);
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS rtl_query_env_u_slow_cold(const WCHAR *env, const UNICODE_STRING *nu, const UNICODE_STRING *vu, UNICODE_STRING *value)
{
    NTSTATUS pst = 0;
    ustring nstr((const char16_t *)nu->Buffer, nu->Length / 2);
    ustring v;
    bool bad_env = false;
    if (!find(env, nstr.data(), nstr.size(), v, &bad_env)) return bad_env ? ST_ACCESS_VIOLATION : ST_VARIABLE_NOT_FOUND;
    if (v.size() * 2 > 0xFFFF) return ST_BUFFER_TOO_SMALL;
    const USHORT need = (USHORT)(v.size() * 2);
    value->Length = need;
    if (need > vu->MaximumLength) return ST_BUFFER_TOO_SMALL;
    if (need && !tt_probe_write_range(vu->Buffer, need, &pst)) return pst;
    if (need) memcpy(vu->Buffer, v.data(), need);
    if (need + sizeof(WCHAR) <= vu->MaximumLength && tt_probe_write_range(vu->Buffer + v.size(), sizeof(WCHAR), &pst))
        vu->Buffer[v.size()] = 0;
    return ST_SUCCESS;
}
/* value too small: Length is the size needed (no NUL), STATUS_BUFFER_TOO_SMALL */
static WINAPI TT_NOSP NTSTATUS tt_RtlQueryEnvironmentVariable_U(const WCHAR *env, const UNICODE_STRING *name, UNICODE_STRING *value)
{
    NTSTATUS pst = 0;
    UNICODE_STRING nu = {}, vu = {};
    if (!tt_probe_read_val(name, &nu, &pst)) return pst;
    if (!tt_probe_read_val(value, &vu, &pst) || !tt_probe_write_range(value, sizeof *value, &pst)) return pst;
    if (nu.Length < sizeof(WCHAR)) return ST_VARIABLE_NOT_FOUND;
    if (!tt_probe_read_range(nu.Buffer, nu.Length, &pst)) return pst;
    const size_t nlen = nu.Length / 2;
    if (__builtin_expect(!env && nlen <= 128, 1)) {
        WCHAR kstack[128], vstack[256];
        bool has_eq = false;
        for (size_t i = 0; i < nlen; i++) {
            uint16_t c = 0;
            if (!tt_peek_u16(nu.Buffer + i, &c)) return ST_ACCESS_VIOLATION;
            if (i && c == '=') { has_eq = true; break; }
            kstack[i] = c;
        }
        if (__builtin_expect(!has_eq, 1)) {
            WCHAR *vw = nullptr;
            size_t vlen = 0;
            if (__builtin_expect(tt_env_peb_get_w_sbo(kstack, nlen, vstack, 256, &vw, &vlen), 1)) {
                if (!vw) return ST_VARIABLE_NOT_FOUND;
                if (__builtin_expect(vlen * 2 > 0xFFFF, 0)) {
                    if (__builtin_expect(vw != vstack, 0)) rtl_env_free_cold(vw);
                    return ST_BUFFER_TOO_SMALL;
                }
                const USHORT need = (USHORT)(vlen * 2);
                value->Length = need;
                if (need > vu.MaximumLength) {
                    if (__builtin_expect(vw != vstack, 0)) rtl_env_free_cold(vw);
                    return ST_BUFFER_TOO_SMALL;
                }
                if (need && !tt_probe_write_range(vu.Buffer, need, &pst)) {
                    if (__builtin_expect(vw != vstack, 0)) rtl_env_free_cold(vw);
                    return pst;
                }
                if (need && !tt_poke_copy_raw(vu.Buffer, vw, need)) {
                    if (__builtin_expect(vw != vstack, 0)) rtl_env_free_cold(vw);
                    return ST_ACCESS_VIOLATION;
                }
                if (need + sizeof(WCHAR) <= vu.MaximumLength && tt_probe_write_range(vu.Buffer + vlen, sizeof(WCHAR), &pst))
                    tt_probe_poke_u16(vu.Buffer + vlen, 0);
                if (__builtin_expect(vw != vstack, 0)) rtl_env_free_cold(vw);
                return ST_SUCCESS;
            }
        }
    }
    return rtl_query_env_u_slow_cold(env, &nu, &vu, value);
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS rtl_query_env_slow_cold(const WCHAR *env, const WCHAR *name, SIZE_T name_len, WCHAR *value, SIZE_T value_len, SIZE_T *ret)
{
    NTSTATUS pst = ST_ACCESS_VIOLATION;
    ustring nstr((const char16_t *)name, name_len);
    ustring v;
    bool bad_env = false;
    if (!find(env, nstr.data(), nstr.size(), v, &bad_env)) return bad_env ? ST_ACCESS_VIOLATION : ST_VARIABLE_NOT_FOUND;
    *ret = v.size();
    if (v.size() >= value_len || !value) { *ret = v.size() + 1; return ST_BUFFER_TOO_SMALL; }
    if (!tt_probe_write_range(value, (v.size() + 1) * sizeof(WCHAR), &pst)) return pst;
    memcpy(value, v.data(), v.size() * 2);
    value[v.size()] = 0;
    return ST_SUCCESS;
}
/* lengths in characters; too small: *ret is the size needed with the NUL */
static WINAPI TT_NOSP NTSTATUS tt_RtlQueryEnvironmentVariable(const WCHAR *env, const WCHAR *name, SIZE_T name_len, WCHAR *value, SIZE_T value_len, SIZE_T *ret)
{
    NTSTATUS pst = ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(ret, sizeof *ret, &pst)) return pst;
    if (name_len && (!name || name_len > SIZE_MAX / sizeof(WCHAR) || !tt_probe_read_range(name, name_len * sizeof(WCHAR), &pst)))
        return name ? pst : ST_ACCESS_VIOLATION;
    if (!name_len) return ST_VARIABLE_NOT_FOUND;
    if (__builtin_expect(!env && name_len <= 128, 1)) {
        WCHAR kstack[128], vstack[256];
        bool has_eq = false;
        for (size_t i = 0; i < name_len; i++) {
            uint16_t c = 0;
            if (!tt_peek_u16(name + i, &c)) return ST_ACCESS_VIOLATION;
            if (i && c == '=') { has_eq = true; break; }
            kstack[i] = c;
        }
        if (__builtin_expect(!has_eq, 1)) {
            WCHAR *vw = nullptr;
            size_t vlen = 0;
            if (__builtin_expect(tt_env_peb_get_w_sbo(kstack, name_len, vstack, 256, &vw, &vlen), 1)) {
                if (!vw) return ST_VARIABLE_NOT_FOUND;
                *ret = vlen;
                if (vlen >= value_len || !value) {
                    *ret = vlen + 1;
                    if (__builtin_expect(vw != vstack, 0)) rtl_env_free_cold(vw);
                    return ST_BUFFER_TOO_SMALL;
                }
                if (!tt_probe_write_range(value, (vlen + 1) * sizeof(WCHAR), &pst)) {
                    if (__builtin_expect(vw != vstack, 0)) rtl_env_free_cold(vw);
                    return pst;
                }
                if (!tt_poke_copy_raw(value, vw, (vlen + 1) * sizeof(WCHAR))) {
                    if (__builtin_expect(vw != vstack, 0)) rtl_env_free_cold(vw);
                    return ST_ACCESS_VIOLATION;
                }
                if (__builtin_expect(vw != vstack, 0)) rtl_env_free_cold(vw);
                return ST_SUCCESS;
            }
        }
    }
    return rtl_query_env_slow_cold(env, name, name_len, value, value_len, ret);
}
/* does the name of the entry e come after n? */
static bool sorts_after(const ustring &e, const ustring &n)
{
    const size_t el = std::min(e.find(u'=', 1), e.size());
    for (size_t i = 0; i < el && i < n.size(); i++)
        if (up((WCHAR)e[i]) != up((WCHAR)n[i])) return up((WCHAR)e[i]) > up((WCHAR)n[i]);
    return el > n.size();
}
static NTSTATUS set_variable(WCHAR **env, const UNICODE_STRING *name, const UNICODE_STRING *value, bool *bad_env)
{
    NTSTATUS pst = 0;
    if (!name) return ST_INVALID_PARAMETER;
    UNICODE_STRING nu = {};
    if (!tt_probe_read_val(name, &nu, &pst)) return pst;
    if (!nu.Buffer || nu.Length < sizeof(WCHAR)) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(nu.Buffer, nu.Length, &pst)) return pst;
    ustring n((const char16_t *)nu.Buffer, nu.Length / 2);
    if (n.find(u'=', 1) != ustring::npos) return ST_INVALID_PARAMETER;
    ustring v;
    if (value) {
        UNICODE_STRING vu = {};
        if (!tt_probe_read_val(value, &vu, &pst)) return pst;
        if (vu.Length && !vu.Buffer) return ST_INVALID_PARAMETER;
        if (vu.Length) {
            if (!tt_probe_read_range(vu.Buffer, vu.Length, &pst)) return pst;
            v.assign((const char16_t *)vu.Buffer, vu.Length / 2);
        }
    }
    WCHAR *cur_env = NULL;
    if (env) {
        if (!tt_probe_read_val(env, &cur_env, &pst) || !tt_probe_write_range(env, sizeof *env, &pst)) return pst;
    }
    if (!cur_env) {
        API(sev, "kernel32", SetEnvironmentVariableW, BOOL (WINAPI *SetEnvironmentVariableW_t)(const WCHAR *, const WCHAR *));
        KeepLastError keep;
        if (sev((const WCHAR *)n.c_str(), value ? (const WCHAR *)v.c_str() : NULL) || !value) return ST_SUCCESS;   /* removing a missing one is fine */
        return ST_NO_MEMORY;
    }
    std::vector<ustring> es;
    if (!entries(cur_env, es)) { *bad_env = true; return ST_ACCESS_VIOLATION; }
    /* of equal names the first one, and a new name goes to its place in the order (Win11 26100, sweep130 env2.twice; "=C:" goes
     * to the end as before: not recorded) */
    size_t at = 0;
    while (at < es.size() && !(es[at].size() > n.size() && es[at][n.size()] == u'=' && name_eq(es[at].data(), n.data(), n.size()))) at++;
    if (at < es.size()) {
        if (value) es[at].replace(n.size() + 1, ustring::npos, v);   /* keeps the name's spelling */
        else es.erase(es.begin() + (ptrdiff_t)at);
    } else {
        if (!value) return ST_SUCCESS;   /* nothing to remove (as Windows) */
        if (n[0] != u'=') for (at = 0; at < es.size() && !sorts_after(es[at], n); ) at++;
        es.insert(es.begin() + (ptrdiff_t)at, n + u"=" + v);
    }
    WCHAR *b = alloc_block(es);
    if (!b) return ST_NO_MEMORY;
    free_block(cur_env);
    *env = b;
    return ST_SUCCESS;
}
/* env NULL or *env NULL: the process environment; else the block, replaced by a new one (the old
 * one is freed). value NULL removes the variable. A '=' past the name's first character is invalid.
 * An unreadable block raises; RtlQueryEnvironmentVariable returns the status (Win11 26100). */
static WINAPI NTSTATUS tt_RtlSetEnvironmentVariable(WCHAR **env, const UNICODE_STRING *name, const UNICODE_STRING *value)
{
    bool bad_env = false;
    const NTSTATUS st = set_variable(env, name, value, &bad_env);
    if (bad_env) tt_raise_av(false);
    return st;
}

/* %NAME% replaced by its value (unknown names and an unfinished % stay as they are), into dst (count characters)
 * the way Windows fills a buffer that is too small: text is cut one character
 * short without a NUL, a variable's value goes in whole or not at all with a NUL right after it (or where it would
 * start). count: what is left of dst. Returns the size needed in characters with the NUL.
 * An unreadable block has no variables: the text stays, no error (Win11 26100, own-tests run6). */
static size_t expand_into(const WCHAR *env, const char16_t *s, size_t n, WCHAR *dst, size_t &count)
{
    size_t total = 1;
    ustring v;
    bool loaded = false;
    std::vector<ustring> es;
    auto put = [&](const char16_t *p, size_t len, bool var) {
        total += len;
        if (!count) return;
        size_t copy = len;
        if (var) { if (count <= copy) copy = 0; if (dst) dst[copy] = 0; }
        else if (count <= copy) copy = count - 1;
        if (dst) { memcpy(dst, p, copy * 2); dst += copy; }
        count -= len < count ? len : count;
    };
    for (size_t i = 0; i < n; ) {
        size_t j = i + 1;
        if (s[i] != u'%') {
            while (j < n && s[j] != u'%') j++;
            put(s + i, j - i, false);
            i = j;
            continue;
        }
        while (j < n && s[j] != u'%') j++;
        if (j >= n) { put(s + i, n - i, false); break; }
        if (j > i + 1) {
            if (!loaded) {
                loaded = true;
                if (!entries(env, es)) es.clear();
            }
            if (find_in(es, s + i + 1, j - i - 1, v)) { put(v.data(), v.size(), true); i = j + 1; continue; }
        }
        put(s + i, j - i, false); i = j;   /* keep "%name"; the closing % may open the next one */
    }
    if (count && dst) *dst = 0;
    return total;
}

/* count, *len: characters with the NUL; too small: what fits (expand_into), STATUS_BUFFER_TOO_SMALL */
static WINAPI NTSTATUS tt_RtlExpandEnvironmentStrings(const WCHAR *env, const WCHAR *src, SIZE_T src_len, WCHAR *dst, SIZE_T count, SIZE_T *len)
{
    NTSTATUS pst = ST_ACCESS_VIOLATION;
    if (len && !tt_probe_write_range(len, sizeof *len, &pst)) return pst;
    if (src_len && (!src || src_len > SIZE_MAX / sizeof(WCHAR) || !tt_probe_read_range(src, src_len * sizeof(WCHAR), &pst)))
        return src ? pst : ST_ACCESS_VIOLATION;
    if (count && (!dst || count > SIZE_MAX / sizeof(WCHAR) || !tt_probe_write_range(dst, count * sizeof(WCHAR), &pst)))
        return dst ? pst : ST_ACCESS_VIOLATION;
    ustring s(src_len ? (const char16_t *)src : u"", src_len);
    size_t left = count;
    size_t need = expand_into(env, s.data(), s.size(), dst, left);
    if (len) *len = need;
    return left ? ST_SUCCESS : ST_BUFFER_TOO_SMALL;
}
/* *len: bytes with the NUL; dst->Length without it */
static WINAPI NTSTATUS tt_RtlExpandEnvironmentStrings_U(const WCHAR *env, const UNICODE_STRING *src, UNICODE_STRING *dst, ULONG *len)
{
    NTSTATUS pst = 0;
    UNICODE_STRING su = {}, du = {};
    if (!tt_probe_read_val(src, &su, &pst)) return pst;
    if (!tt_probe_read_val(dst, &du, &pst) || !tt_probe_write_range(dst, sizeof *dst, &pst)) return pst;
    if (len && !tt_probe_write_range(len, sizeof *len, &pst)) return pst;
    if (su.Length && !tt_probe_read_range(su.Buffer, su.Length, &pst)) return pst;
    if (du.MaximumLength && (!du.Buffer || !tt_probe_write_range(du.Buffer, du.MaximumLength, &pst)))
        return du.Buffer ? pst : ST_ACCESS_VIOLATION;
    ustring s(su.Length ? (const char16_t *)su.Buffer : u"", su.Length / 2);
    size_t left = du.MaximumLength / 2;
    size_t need = expand_into(env, s.data(), s.size(), du.Buffer, left);
    if (len) *len = (ULONG)(need * 2);
    if (!left || need > MAX_USTR_CHARS) return ST_BUFFER_TOO_SMALL;
    dst->Length = (USHORT)((need - 1) * 2);
    return ST_SUCCESS;
}

TT_EXPORTS("ntdll", rtl_env,
    TT_X(RtlCreateEnvironment), TT_X(RtlDestroyEnvironment), TT_X(RtlSetCurrentEnvironment), TT_X(RtlQueryEnvironmentVariable_U),
    TT_X(RtlQueryEnvironmentVariable), TT_X(RtlSetEnvironmentVariable), TT_X(RtlExpandEnvironmentStrings), TT_X(RtlExpandEnvironmentStrings_U))
