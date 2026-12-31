/*
 * The runtime a parser harness links instead of Titania's (tests/fuzz/*_fuzz.cpp, make fuzz): plain
 * malloc heaps, UTF-8/UTF-16 and Latin-1 code page conversions, identity paths, a log that is silent
 * unless FUZZ_LOG is set, and the builtin export table (tt_builtin_lookup) with the TT_EXPORTS of the
 * linked sources plus the few kernel32/user32 functions the parsers look up. Every definition is weak:
 * a harness can define its own. fuzz_init() puts a fake TEB behind %gs (x86-64) or %fs (i386), so
 * tt_set_last_error / tt_get_last_error work on the fuzzer's thread.
 */
#include "fuzz_common.h"
#include "nls.h"
#include "util/told_version.h"
#include "util/traced.h"
#include "util/unwind_undo.h"
#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifdef __x86_64__
#include <asm/prctl.h>
#else
#include <asm/ldt.h>
#endif

#define WEAK __attribute__((weak))

/* ---- the TEB ---- */
static __attribute__((aligned(4096))) uint8_t fake_teb[0x2000];
WEAK void fuzz_init(void)
{
    static bool done;
    if (done) return;
    done = true;
#ifdef __x86_64__
    *(uint8_t **)(fake_teb + 0x30) = fake_teb;
    syscall(SYS_arch_prctl, ARCH_SET_GS, (unsigned long)fake_teb);
#else
    *(uint8_t **)(fake_teb + 0x18) = fake_teb;
    struct user_desc d;
    memset(&d, 0, sizeof d);
    d.entry_number = 0; d.base_addr = (unsigned)(uintptr_t)fake_teb; d.limit = 0xFFFFF; d.seg_32bit = 1; d.limit_in_pages = 1; d.useable = 1;
    if (syscall(SYS_modify_ldt, 1, &d, sizeof d)) { perror("modify_ldt"); abort(); }
    unsigned short sel = (unsigned short)(d.entry_number << 3 | 7);
    __asm__ volatile("movw %0, %%fs" : : "r"(sel));
#endif
}

/* ---- globals ---- */
WEAK __thread int tt_nosuspend, tt_suspend_pending, tt_ns_blocked, tt_peek_fault_vm;
WEAK void tt_nosuspend_leave_slow(void) {}
/* syscall.cpp's (titania.h inlines reference them from code no harness runs) */
WEAK __thread uintptr_t tt_sys_stack_lo, tt_sys_stack_top, tt_sys_stack_cur;
WEAK uint8_t tt_trace_syscalls;
WEAK WINAPI unsigned tt_thread_acp(void) { return 1252; }
WEAK uint64_t tt_region_filter;
WEAK bool tt_mutex_region_named(const pthread_mutex_t *) { return false; }
WEAK int tt_mutex_lock_blocked(pthread_mutex_t *m) { return pthread_mutex_lock(m); }
WEAK unsigned tt_acp = 1252, tt_oemcp = 437;
WEAK const struct cp_table *tt_acp_table = (const struct cp_table *)1;   /* not UTF-8: Latin-1 below */
WEAK bool tt_acp_ascii = true;
WEAK bool tt_file_apis_oem;
WEAK int tt_debug;
WEAK char *tt_prefix = (char *)"/nonexistent-fuzz-prefix";

/* ---- memory ---- */
WEAK void *tt_heap_alloc(size_t n, bool zero) { return zero ? calloc(1, n ? n : 1) : malloc(n ? n : 1); }
WEAK void *tt_heap_realloc(void *p, size_t n, bool) { return realloc(p, n ? n : 1); }
WEAK void tt_heap_free(void *p) { free(p); }
WEAK size_t tt_heap_size(const void *) { return 0; }
WEAK WINAPI void *tt_local_alloc(size_t n, bool zero) { return tt_heap_alloc(n, zero); }
WEAK bool tt_mem_readable(const void *p, size_t) { return p != nullptr; }
WEAK bool tt_mem_writable(void *p, size_t) { return p != nullptr; }

/* ---- log ---- */
WEAK void tt_log(const char *fmt, ...)
{
    static int on = getenv("FUZZ_LOG") ? 1 : 0;
    if (!on) return;
    va_list a;
    va_start(a, fmt);
    vfprintf(stderr, fmt, a);
    va_end(a);
}

/* ---- strings ---- */
WEAK WINAPI size_t tt_wcslen(const WCHAR *w) { size_t n = 0; while (w[n]) n++; return n; }
WEAK WINAPI int tt_utf8_to_utf16(const char *s, int slen, WCHAR *out, int outlen)
{
    size_t n = slen < 0 ? strlen(s) + 1 : (size_t)slen;
    const uint8_t *p = (const uint8_t *)s, *e = p + n;
    int k = 0;
    auto put = [&](uint32_t c) -> bool {
        int need = c >= 0x10000 ? 2 : 1;
        if (out) { if (k + need > outlen) return false; if (need == 2) { c -= 0x10000; out[k] = (WCHAR)(0xD800 | c >> 10); out[k + 1] = (WCHAR)(0xDC00 | (c & 0x3FF)); } else out[k] = (WCHAR)c; }
        k += need;
        return true;
    };
    while (p < e) {
        uint32_t c = *p++;
        int more = c < 0x80 ? 0 : (c & 0xE0) == 0xC0 ? 1 : (c & 0xF0) == 0xE0 ? 2 : (c & 0xF8) == 0xF0 ? 3 : -1;
        if (more < 0) c = 0xFFFD;
        else {
            if (more) c &= 0x3F >> more;
            for (int i = 0; i < more; i++) {
                if (p >= e || (*p & 0xC0) != 0x80) { c = 0xFFFD; more = -1; break; }
                c = c << 6 | (*p++ & 0x3F);
            }
            if (more > 0 && (c > 0x10FFFF || (c >= 0xD800 && c < 0xE000))) c = 0xFFFD;
        }
        if (!put(c)) return 0;
    }
    return k;
}
WEAK WINAPI int tt_utf16_to_utf8(const WCHAR *w, int wlen, char *out, int outlen)
{
    size_t n = wlen < 0 ? tt_wcslen(w) + 1 : (size_t)wlen;
    int k = 0;
    for (size_t i = 0; i < n; i++) {
        uint32_t c = w[i];
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < n && w[i + 1] >= 0xDC00 && w[i + 1] < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (w[i + 1] - 0xDC00); i++; }
        else if (c >= 0xD800 && c < 0xE000) c = 0xFFFD;
        uint8_t b[4]; int m;
        if (c < 0x80) { b[0] = (uint8_t)c; m = 1; }
        else if (c < 0x800) { b[0] = (uint8_t)(0xC0 | c >> 6); b[1] = (uint8_t)(0x80 | (c & 0x3F)); m = 2; }
        else if (c < 0x10000) { b[0] = (uint8_t)(0xE0 | c >> 12); b[1] = (uint8_t)(0x80 | (c >> 6 & 0x3F)); b[2] = (uint8_t)(0x80 | (c & 0x3F)); m = 3; }
        else { b[0] = (uint8_t)(0xF0 | c >> 18); b[1] = (uint8_t)(0x80 | (c >> 12 & 0x3F)); b[2] = (uint8_t)(0x80 | (c >> 6 & 0x3F)); b[3] = (uint8_t)(0x80 | (c & 0x3F)); m = 4; }
        if (out) { if (k + m > outlen) return 0; memcpy(out + k, b, (size_t)m); }
        k += m;
    }
    return k;
}
WEAK WINAPI char *tt_w2u(const WCHAR *w, int len)
{
    if (!w) return nullptr;
    int n = tt_utf16_to_utf8(w, len, nullptr, 0);
    char *s = (char *)malloc((size_t)n + 1);
    tt_utf16_to_utf8(w, len, s, n);
    s[n] = 0;
    return s;
}
WEAK WINAPI WCHAR *tt_u2w(const char *s, int len)
{
    if (!s) return nullptr;
    int n = tt_utf8_to_utf16(s, len, nullptr, 0);
    WCHAR *w = (WCHAR *)malloc(((size_t)n + 1) * sizeof(WCHAR));
    tt_utf8_to_utf16(s, len, w, n);
    w[n] = 0;
    return w;
}
/* every code page but UTF-8 is Latin-1 here */
WEAK WINAPI int tt_mb_to_utf16(unsigned cp, const char *s, int slen, WCHAR *out, int outlen)
{
    if (cp == 65001) return tt_utf8_to_utf16(s, slen, out, outlen);
    size_t n = slen < 0 ? strlen(s) + 1 : (size_t)slen;
    if (!out) return (int)n;
    if (n > (size_t)outlen) return -1;
    for (size_t i = 0; i < n; i++) out[i] = (uint8_t)s[i];
    return (int)n;
}
WEAK WINAPI int tt_utf16_to_mb(unsigned cp, const WCHAR *w, int wlen, char *out, int outlen)
{
    if (cp == 65001) return tt_utf16_to_utf8(w, wlen, out, outlen);
    size_t n = wlen < 0 ? tt_wcslen(w) + 1 : (size_t)wlen;
    if (!out) return (int)n;
    if (n > (size_t)outlen) return -1;
    for (size_t i = 0; i < n; i++) out[i] = w[i] < 0x100 ? (char)w[i] : '?';
    return (int)n;
}
WEAK WINAPI WCHAR *tt_a2w(const char *s, int len, unsigned cp)
{
    if (!s) return nullptr;
    int n = tt_mb_to_utf16(cp, s, len, nullptr, 0);
    WCHAR *w = (WCHAR *)malloc(((size_t)n + 1) * sizeof(WCHAR));
    tt_mb_to_utf16(cp, s, len, w, n);
    w[n] = 0;
    return w;
}
WEAK char *tt_w2a(const WCHAR *w, int len, unsigned cp)
{
    if (!w) return nullptr;
    int n = tt_utf16_to_mb(cp, w, len, nullptr, 0);
    char *s = (char *)malloc((size_t)n * 4 + 1);
    n = tt_utf16_to_mb(cp, w, len, s, n * 4);
    s[n < 0 ? 0 : n] = 0;
    return s;
}
WEAK WINAPI bool tt_cp_ascii(unsigned) { return true; }
WEAK WINAPI bool tt_str_ascii(const char *s) { for (; *s; s++) if ((uint8_t)*s >= 0x80) return false; return true; }
WEAK WINAPI bool tt_acp_lead(unsigned char) { return false; }
WEAK bool tt_acp_dbcs(void) { return false; }

/* ---- paths: Windows paths are Unix paths here ---- */
WEAK char *tt_win_to_unix(const char *win) { return win ? strdup(win) : nullptr; }
WEAK char *tt_unix_to_win(const char *p) { return p ? strdup(p) : nullptr; }
WEAK DWORD tt_errno_to_win(int e) { return e == ENOENT ? 2 : e == EACCES ? 5 : 31; }

/* ---- builtin exports ---- */
static tt_export_table *tables;
WEAK void tt_register_exports(tt_export_table *t) { t->next = tables; tables = t; }

namespace {
WINAPI DWORD k_GetLastError(void) { return tt_get_last_error(); }
WINAPI void k_SetLastError(DWORD e) { tt_set_last_error(e); }
WINAPI DWORD k_GetFullPathNameW(const WCHAR *p, DWORD n, WCHAR *out, WCHAR **file)
{
    size_t l = tt_wcslen(p);
    if (l + 1 > n) return (DWORD)l + 1;
    memcpy(out, p, (l + 1) * sizeof(WCHAR));
    if (file) { *file = out; for (size_t i = 0; i < l; i++) if (out[i] == '\\' || out[i] == '/') *file = out + i + 1; }
    return (DWORD)l;
}
WINAPI int k_MultiByteToWideChar(UINT cp, DWORD, const char *s, int n, WCHAR *out, int outn)
{
    int r = tt_mb_to_utf16(cp == 0 ? tt_acp : cp, s, n, out, outn);
    return r < 0 ? 0 : r;
}
WINAPI int k_WideCharToMultiByte(UINT cp, DWORD, const WCHAR *w, int n, char *out, int outn, const char *, BOOL *used)
{
    if (used) *used = FALSE;
    int r = tt_utf16_to_mb(cp == 0 ? tt_acp : cp, w, n, out, outn);
    return r < 0 ? 0 : r;
}
WINAPI DWORD k_ExpandEnvironmentStringsW(const WCHAR *s, WCHAR *out, DWORD n)
{
    size_t l = tt_wcslen(s) + 1;
    if (out && l <= n) memcpy(out, s, l * sizeof(WCHAR));
    return (DWORD)l;
}
WINAPI void *k_LocalReAlloc(void *p, size_t n, UINT) { return realloc(p, n ? n : 1); }
WINAPI WCHAR *u_CharUpperW(WCHAR *s)
{
    if ((uintptr_t)s >> 16 == 0) { WCHAR c = (WCHAR)(uintptr_t)s; return (WCHAR *)(uintptr_t)(c >= 'a' && c <= 'z' ? c - 32 : c); }
    for (WCHAR *p = s; *p; p++) if (*p >= 'a' && *p <= 'z') *p -= 32;
    return s;
}
const tt_export shim_k32[] = {
    { "GetLastError", (void *)k_GetLastError }, { "SetLastError", (void *)k_SetLastError }, { "GetFullPathNameW", (void *)k_GetFullPathNameW },
    { "MultiByteToWideChar", (void *)k_MultiByteToWideChar }, { "WideCharToMultiByte", (void *)k_WideCharToMultiByte },
    { "ExpandEnvironmentStringsW", (void *)k_ExpandEnvironmentStringsW }, { "LocalReAlloc", (void *)k_LocalReAlloc },
};
const tt_export shim_u32[] = { { "CharUpperW", (void *)u_CharUpperW } };
tt_export_table shim_tables[] = {
    { "kernel32", shim_k32, sizeof shim_k32 / sizeof shim_k32[0], nullptr },
    { "user32", shim_u32, sizeof shim_u32 / sizeof shim_u32[0], nullptr },
};
}

/* a harness may answer other lookups (fuzz_common.h) */
WEAK void *fuzz_lookup_hook(const char *, const char *) { return nullptr; }

WEAK void *tt_builtin_lookup(const char *dll, const char *fn)
{
    if (void *f = fuzz_lookup_hook(dll, fn)) return f;
    for (tt_export_table *t = tables; t; t = t->next)
        if (!strcmp(t->dll, dll))
            for (size_t i = 0; i < t->count; i++) if (!strcmp(t->exports[i].name, fn)) return t->exports[i].fn;
    for (auto &t : shim_tables)
        if (!strcmp(t.dll, dll))
            for (size_t i = 0; i < t.count; i++) if (!strcmp(t.exports[i].name, fn)) return t.exports[i].fn;
    if (getenv("FUZZ_LOG")) fprintf(stderr, "fuzz: no builtin %s!%s\n", dll, fn);
    return nullptr;
}
WEAK WINAPI void *tt_builtin_lookup_slot(void **slot, const char *dll, const char *fn)
{
    void *f = tt_builtin_lookup(dll, fn);
    __atomic_store_n(slot, f, __ATOMIC_RELAXED);
    return f;
}
struct tt_com_class;
WEAK void tt_com_register(tt_com_class *) {}
WEAK extern "C" void __attribute__((noreturn)) tt_real_siglongjmp(struct __jmp_buf_tag *env, int val) { siglongjmp(env, val); }
/* src/util/res_lang.h: a PC and a thread in US English */
WEAK bool tt_thread_has_teb(void) { return false; }
WEAK int tt_ui_languages(const WORD **list) { static const WORD l[] = { 0x409, 0x9 }; *list = l; return 2; }
WEAK extern "C" DWORD tt_nls_user_lcid(void) { return 0x409; }
/* what the lists of locks and undos (titania.h tt_unwind_entry, src/util/unwind_undo.h) need where nothing unwinds and no thread is ended */
WEAK DWORD tt_self_pid_cache;
WEAK uint8_t tt_syscall_record;
WEAK __thread uintptr_t tt_sud_last_guest_rsp;
WEAK __thread tt_unwind_list tt_unwind_locks;
WEAK __thread tt_undo_list tt_undos;
static __thread tt_undo_list::entry undo_room[256];
WEAK extern "C" WINAPI tt_undo_list::entry *tt_undo_grow(uintptr_t, uintptr_t)
{
    if (!tt_undos.e) { undo_room[0].frame = ~(uintptr_t)0; tt_undos.top = tt_undos.e = undo_room + 1; tt_undos.limit = undo_room + 256; }
    if (tt_undos.top == tt_undos.limit) abort();
    return tt_undos.top;
}
WEAK extern "C" WINAPI void tt_undo_back(uintptr_t self, bool pop)
{
    for (auto *t = tt_undos.top; pop && t-- != tt_undos.e;) if (t->self == self) { tt_undos.top = t; break; }
}
/* nls.cpp's names, Latin-1; loader.cpp's and actctx.cpp's: all code is the runtime's, no other version is told */
WEAK WCHAR tt_upcase16(WCHAR c) { return c < 0x80 ? (WCHAR)toupper(c) : (c >= 0xE0 && c <= 0xFE && c != 0xF7) ? (WCHAR)(c - 0x20) : c; }
WEAK bool tt_name_eq(const char *a, size_t na, const char *b, size_t nb) { return na == nb && !strncasecmp(a, b, na); }
WEAK WINAPI bool tt_code_is_titania(const void *) { return true; }
WEAK tt_version3 tt_told_version;
