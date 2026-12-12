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
#include "nt_internal.h"
#include "nls.h"
#include <string>
#include <vector>

namespace {

constexpr NTSTATUS ST_SUCCESS = 0, ST_ACCESS_VIOLATION = (NTSTATUS)0xC0000005, ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D,
    ST_NO_MEMORY = (NTSTATUS)0xC0000017, ST_BUFFER_TOO_SMALL = (NTSTATUS)0xC0000023, ST_VARIABLE_NOT_FOUND = (NTSTATUS)0xC0000100;
constexpr size_t MAX_USTR_CHARS = 32767;   /* UNICODE_STRING_MAX_CHARS */

template <class F> F api(const char *dll, const char *name) { return (F)tt_builtin_lookup(dll, name); }
#define API(var, dll, name, ...) typedef __VA_ARGS__; static name##_t var = api<name##_t>(dll, #name)
struct KeepLastError { DWORD e; KeepLastError() : e(tt_get_last_error()) {} ~KeepLastError() { tt_set_last_error(e); } };

typedef std::u16string ustring;
WCHAR up(WCHAR c)
{
    return tt_upcase16(c);
}
bool name_eq(const char16_t *a, const char16_t *b, size_t n) { for (size_t i = 0; i < n; i++) if (up((WCHAR)a[i]) != up((WCHAR)b[i])) return false; return true; }
size_t blen(const char16_t *s) { size_t n = 0; while (s[n]) n++; return n; }

/* the entries of a block (or of the process environment) */
std::vector<ustring> entries(const WCHAR *env)
{
    std::vector<ustring> out;
    const char16_t *p;
    WCHAR *snap = NULL;
    API(ges, "kernel32", GetEnvironmentStringsW, WCHAR *(WINAPI *GetEnvironmentStringsW_t)(void));
    API(fes, "kernel32", FreeEnvironmentStringsW, BOOL (WINAPI *FreeEnvironmentStringsW_t)(WCHAR *));
    if (!env) { KeepLastError keep; snap = ges(); p = (const char16_t *)snap; }
    else p = (const char16_t *)env;
    for (; p && *p; p += blen(p) + 1) out.emplace_back(p);
    if (snap) { KeepLastError keep; fes(snap); }
    return out;
}
/* the value of name in a block, or false */
bool find(const WCHAR *env, const char16_t *name, size_t n, ustring &value)
{
    for (const ustring &e : entries(env))
        if (e.size() > n && e[n] == u'=' && name_eq(e.data(), name, n)) { value = e.substr(n + 1); return true; }
    return false;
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

static WINAPI NTSTATUS tt_RtlCreateEnvironment(BOOLEAN inherit, WCHAR **env)
{
    if (!env) return ST_ACCESS_VIOLATION;
    WCHAR *b = alloc_block(inherit ? entries(NULL) : std::vector<ustring>());
    if (!b) return ST_NO_MEMORY;
    *env = b;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_RtlDestroyEnvironment(WCHAR *env) { return free_block(env); }

/* the process environment becomes a copy of env; old: a block with the previous environment, the caller's from then
 * on. On Windows env itself becomes the process's block and stays valid, and callers go on reading it, so it stays
 * until the next set, which hands it back through old or, without old, frees it (bug: freed in both cases, so a
 * caller that destroyed the block it had set before freed it twice).
 * shortcut: the PEB's Environment is a copy, not env itself; upgrade when PEB blocks live on the process heap. */
static pthread_mutex_t adopted_lock = PTHREAD_MUTEX_INITIALIZER;
static WCHAR *adopted;
static WINAPI NTSTATUS tt_RtlSetCurrentEnvironment(WCHAR *env, WCHAR **old)
{
    if (!env) return ST_INVALID_PARAMETER;
    if (old) *old = NULL;   /* (the program's memory is touched before the lock: a fault there goes to its handler) */
    std::vector<ustring> next = entries(env);
    tt::ScopedLock l(adopted_lock);   /* two sets do not interleave */
    /* (its owner moved or freed it: not ours any more; checked before anything here is allocated in its place) */
    WCHAR *last = adopted && tt_heap_size(adopted) != (size_t)-1 ? adopted : NULL;
    std::vector<ustring> prev = entries(NULL);
    /* what old gets: the adopted block itself with today's variables, or a copy if they no longer fit in it */
    bool back = old && last && (last == env || block_bytes(prev) <= tt_heap_size(last));
    WCHAR *copy = NULL;
    if (old && !back && !(copy = alloc_block(prev))) return ST_NO_MEMORY;
    std::vector<WCHAR> block;
    for (const ustring &e : next) {
        size_t eq = e.find(u'=', 1);
        if (eq == ustring::npos) continue;
        block.insert(block.end(), (const WCHAR *)e.data(), (const WCHAR *)e.data() + e.size());
        block.push_back(0);
    }
    block.push_back(0);
    if (block.size() == 1) block.push_back(0);
    API(ses, "kernel32", SetEnvironmentStringsW, BOOL (WINAPI *SetEnvironmentStringsW_t)(LPWSTR));
    KeepLastError keep;
    if (!ses || !ses(block.data())) { free_block(copy); return ST_NO_MEMORY; }
    adopted = env;
    if (back && last != env) write_block(last, prev);
    if (old) *old = back ? last : copy;
    if (!back && last != env) free_block(last);
    return ST_SUCCESS;
}

/* value too small: Length is the size needed (no NUL), STATUS_BUFFER_TOO_SMALL */
static WINAPI NTSTATUS tt_RtlQueryEnvironmentVariable_U(const WCHAR *env, const UNICODE_STRING *name, UNICODE_STRING *value)
{
    if (!name || !value) return ST_ACCESS_VIOLATION;
    ustring v;
    if (!name->Length || !find(env, (const char16_t *)name->Buffer, name->Length / 2, v)) return ST_VARIABLE_NOT_FOUND;
    if (v.size() * 2 > 0xFFFF) return ST_BUFFER_TOO_SMALL;
    value->Length = (USHORT)(v.size() * 2);
    if (value->Length > value->MaximumLength) return ST_BUFFER_TOO_SMALL;
    memcpy(value->Buffer, v.data(), v.size() * 2);
    if (value->Length < value->MaximumLength) value->Buffer[v.size()] = 0;
    return ST_SUCCESS;
}
/* lengths in characters; too small: *ret is the size needed with the NUL */
static WINAPI NTSTATUS tt_RtlQueryEnvironmentVariable(const WCHAR *env, const WCHAR *name, SIZE_T name_len, WCHAR *value, SIZE_T value_len, SIZE_T *ret)
{
    if (!ret || (name_len && !name)) return ST_ACCESS_VIOLATION;
    ustring v;
    if (!name_len || !find(env, (const char16_t *)name, name_len, v)) return ST_VARIABLE_NOT_FOUND;
    *ret = v.size();
    if (v.size() >= value_len || !value) { *ret = v.size() + 1; return ST_BUFFER_TOO_SMALL; }
    memcpy(value, v.data(), v.size() * 2);
    value[v.size()] = 0;
    return ST_SUCCESS;
}
/* env NULL or *env NULL: the process environment; else the block, replaced by a new one (the old
 * one is freed). value NULL removes the variable. A '=' past the name's first character is invalid. */
static WINAPI NTSTATUS tt_RtlSetEnvironmentVariable(WCHAR **env, const UNICODE_STRING *name, const UNICODE_STRING *value)
{
    if (!name || !name->Buffer || !name->Length) return ST_INVALID_PARAMETER;
    ustring n((const char16_t *)name->Buffer, name->Length / 2);
    if (n.find(u'=', 1) != ustring::npos) return ST_INVALID_PARAMETER;
    if (value && value->Length && !value->Buffer) return ST_INVALID_PARAMETER;
    ustring v = value && value->Buffer ? ustring((const char16_t *)value->Buffer, value->Length / 2) : ustring();
    if (!env || !*env) {
        API(sev, "kernel32", SetEnvironmentVariableW, BOOL (WINAPI *SetEnvironmentVariableW_t)(const WCHAR *, const WCHAR *));
        KeepLastError keep;
        if (sev((const WCHAR *)n.c_str(), value ? (const WCHAR *)v.c_str() : NULL) || !value) return ST_SUCCESS;   /* removing a missing one is fine */
        return ST_NO_MEMORY;
    }
    std::vector<ustring> es = entries(*env), out;
    bool found = false;
    for (const ustring &e : es) {
        if (e.size() > n.size() && e[n.size()] == u'=' && name_eq(e.data(), n.data(), n.size())) {
            found = true;
            if (value) out.push_back(e.substr(0, n.size() + 1) + v);   /* keeps the name's spelling */
        } else out.push_back(e);
    }
    if (!found && !value) return ST_SUCCESS;   /* nothing to remove (as Windows) */
    if (!found) out.push_back(n + u"=" + v);
    WCHAR *b = alloc_block(out);
    if (!b) return ST_NO_MEMORY;
    free_block(*env);
    *env = b;
    return ST_SUCCESS;
}

/* %NAME% replaced by its value (unknown names and an unfinished % stay as they are), into dst (count characters)
 * the way Windows fills a buffer that is too small: text is cut one character
 * short without a NUL, a variable's value goes in whole or not at all with a NUL right after it (or where it would
 * start). count: what is left of dst. Returns the size needed in characters with the NUL. */
static size_t expand_into(const WCHAR *env, const char16_t *s, size_t n, WCHAR *dst, size_t &count)
{
    size_t total = 1;
    ustring v;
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
        if (j > i + 1 && find(env, s + i + 1, j - i - 1, v)) { put(v.data(), v.size(), true); i = j + 1; }
        else { put(s + i, j - i, false); i = j; }   /* keep "%name"; the closing % may open the next one */
    }
    if (count && dst) *dst = 0;
    return total;
}

/* count, *len: characters with the NUL; too small: what fits (expand_into), STATUS_BUFFER_TOO_SMALL */
static WINAPI NTSTATUS tt_RtlExpandEnvironmentStrings(const WCHAR *env, const WCHAR *src, SIZE_T src_len, WCHAR *dst, SIZE_T count, SIZE_T *len)
{
    if (src_len && !src) return ST_ACCESS_VIOLATION;
    size_t left = count;
    size_t need = expand_into(env, (const char16_t *)src, src_len, dst, left);
    if (len) *len = need;
    return left ? ST_SUCCESS : ST_BUFFER_TOO_SMALL;
}
/* *len: bytes with the NUL; dst->Length without it */
static WINAPI NTSTATUS tt_RtlExpandEnvironmentStrings_U(const WCHAR *env, const UNICODE_STRING *src, UNICODE_STRING *dst, ULONG *len)
{
    if (!src || !dst) return ST_ACCESS_VIOLATION;
    size_t left = dst->MaximumLength / 2;
    size_t need = expand_into(env, (const char16_t *)src->Buffer, src->Length / 2, dst->Buffer, left);
    if (len) *len = (ULONG)(need * 2);
    if (!left || need > MAX_USTR_CHARS) return ST_BUFFER_TOO_SMALL;
    dst->Length = (USHORT)((need - 1) * 2);
    return ST_SUCCESS;
}

TT_EXPORTS("ntdll", rtl_env,
    TT_X(RtlCreateEnvironment), TT_X(RtlDestroyEnvironment), TT_X(RtlSetCurrentEnvironment), TT_X(RtlQueryEnvironmentVariable_U),
    TT_X(RtlQueryEnvironmentVariable), TT_X(RtlSetEnvironmentVariable), TT_X(RtlExpandEnvironmentStrings), TT_X(RtlExpandEnvironmentStrings_U))
