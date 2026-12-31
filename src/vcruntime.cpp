/*
 * vcruntime140 beyond exceptions (both architectures): RTTI (__RTtypeid, __RTDynamicCast,
 * __RTCastToVoid), the type_info helpers (__std_type_info_name/compare/hash/destroy_list) with an
 * undecorator for type names (also __unDName/__unDNameEx for type names), std::exception's data
 * (__std_exception_copy/destroy), __std_terminate, unexpected/set_unexpected, the __vcrt_* loader
 * wrappers and the telemetry hooks, in the msvcrt group (vcruntime140.dll itself is Microsoft's, from the
 * VC++ redistributable: Titania has no builtin of it).
 *
 * __RTDynamicCast honours the vfptr offset (vfdelta) that Wine ignores: the complete object is found
 * from the vtable at obj + vfdelta, so classes whose vfptr is not at offset 0 cast correctly.
 */
#include "titania.h"
#include "util/code_ptr.h"
#include "util/fnv1a.h"
#include "util/guest_copy.h"
#include "util/peek_len.h"
#include "util/stack_room.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/leaf.h"
#ifdef __x86_64__
#include "cxx_throw.h"
#endif
#include <mutex>
#include <string>
#include <unordered_set>
#include <vector>

namespace {

struct type_info_data { char *undecorated; char decorated[1]; };     /* type_info after its vtable */
struct type_info_ { const void *vtable; type_info_data data; };
struct this_ptr_offsets { int this_offset, vbase_descr, vbase_offset; };

#ifdef __x86_64__
struct col_t { UINT signature; int offset; UINT cd_offset; UINT type_descriptor; UINT hierarchy; UINT self; };
struct hierarchy_t { UINT signature, attributes, count; UINT bases; };
struct base_desc_t { UINT type_descriptor, num_contained; this_ptr_offsets where; UINT attributes; UINT hierarchy; };
template <class T> const T *R(ULONG_PTR base, UINT v) { return (const T *)(base + v); }
#else
struct col_t { UINT signature; int offset; UINT cd_offset; const type_info_ *type_descriptor; const struct hierarchy_t *hierarchy; };
struct hierarchy_t { UINT signature, attributes, count; const struct base_desc_t *const *bases; };
struct base_desc_t { const type_info_ *type_descriptor; UINT num_contained; this_ptr_offsets where; UINT attributes; };
#endif

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
static inline int ascii_cmp(const char *a, const char *b)
{
    const unsigned char *p = (const unsigned char *)a;
    const unsigned char *q = (const unsigned char *)b;
    while (*p && *p == *q) { p++; q++; }
    return (int)*p - (int)*q;
}
static inline bool same_type(const type_info_ *a, const type_info_ *b) { return a == b || ascii_cmp(a->data.decorated, b->data.decorated) == 0; }

void __attribute__((noreturn)) terminate_now()
{
    auto t = (void (CDECL *)(void))tt_builtin_lookup("msvcrt", "terminate");
    if (t) t();
    abort();
}

static bool dem_append(std::string &dst, const char *s, size_t n)
{
    if (!n) return true;
    size_t need = 0;
    if (__builtin_add_overflow(dst.size(), n, &need) || !tt::try_str_reserve(dst, need))
        return false;
    dst.append(s, n);
    return true;
}
static bool dem_append(std::string &dst, const std::string &s)
{
    return dem_append(dst, s.data(), s.size());
}
static bool dem_append(std::string &dst, const char *s)
{
    return s ? dem_append(dst, s, strlen(s)) : true;
}
static bool dem_append_ch(std::string &dst, char c)
{
    return dem_append(dst, &c, 1u);
}
static bool dem_copy(std::string &dst, const std::string &src)
{
    dst.clear();
    return dem_append(dst, src);
}
static bool dem_add_space(std::string &s, const char *tok, size_t n)
{
    if (!n) return true;
    if (!s.empty() && s.back() != ' ' && s.back() != '(' && tok[0] != ' ')
        if (!dem_append_ch(s, ' ')) return false;
    return dem_append(s, tok, n);
}
static bool dem_add_space(std::string &s, const std::string &tok)
{
    return dem_add_space(s, tok.data(), tok.size());
}
static bool dem_add_space(std::string &s, const char *tok)
{
    return tok ? dem_add_space(s, tok, strlen(tok)) : true;
}
static bool dem_push_cache(std::vector<std::string> &v, const std::string &s)
{
    if (v.size() >= 10u) return true;
    std::string copy;
    if (!dem_copy(copy, s)) return false;
    if (!tt::try_vec_grow(v, 10u)) return false;
    v.push_back(std::move(copy));
    return true;
}

/* ---- undecorating type names (".?AVname@ns@@" and template arguments) ---- */
struct undecorator {
    const char *p;
    std::vector<std::string> names;                /* back references 0-9 */
    bool ok = true;
    std::string fail() { ok = false; return ""; }
    std::string number()
    {
        bool neg = false;
        if (*p == '?') { neg = true; p++; }
        long long v;
        if (*p >= '0' && *p <= '9') v = *p++ - '0' + 1;
        else { v = 0; while (*p >= 'A' && *p <= 'P') v = v * 16 + (*p++ - 'A'); if (*p != '@') return fail(); p++; }
        return std::to_string(neg ? -v : v);
    }
    std::string fragment()
    {
        if (tt_stack_ends(32768)) return fail();
        if (*p >= '0' && *p <= '9') { size_t i = (size_t)(*p++ - '0'); return i < names.size() ? names[i] : fail(); }
        if (p[0] == '?' && p[1] == '$') {          /* template: ?$name@args@ */
            p += 2;
            undecorator sub{ p, {}, true };
            std::string name = sub.identifier();
            if (!sub.ok) return fail();
            std::string args;
            while (*sub.p && *sub.p != '@') {
                const char *before = sub.p;
                if (!args.empty()) args += ',';
                args += sub.type();
                if (!sub.ok || sub.p == before) return fail();
            }
            if (*sub.p != '@') return fail();
            p = sub.p + 1;
            std::string r = name + "<" + args + (args.size() && args.back() == '>' ? " >" : ">");
            if (names.size() < 10) names.push_back(r);
            return r;
        }
        std::string id = identifier();
        if (ok && names.size() < 10) names.push_back(id);
        return id;
    }
    std::string identifier()
    {
        const char *s = p;
        while (*p && *p != '@') p++;
        if (*p != '@' || p == s) return fail();
        std::string r;
        if (!dem_append(r, s, (size_t)(p - s))) return fail();
        p++;
        return r;
    }
    std::string qualified()                        /* fragments innermost first, ended by '@' */
    {
        if (tt_stack_ends(32768)) return fail();
        std::vector<std::string> parts;
        while (*p && *p != '@') {
            const char *before = p;
            parts.push_back(fragment());
            if (!ok || p == before) return fail();
        }
        if (*p != '@') return fail();
        p++;
        std::string r;
        for (size_t i = parts.size(); i-- > 0;) { r += parts[i]; if (i) r += "::"; }
        return r;
    }
    std::string type()
    {
        if (tt_stack_ends(32768)) return fail();
        if (!*p) return fail();
        char c = *p++;
        switch (c) {
        case 'C': return "signed char"; case 'D': return "char"; case 'E': return "unsigned char"; case 'F': return "short";
        case 'G': return "unsigned short"; case 'H': return "int"; case 'I': return "unsigned int"; case 'J': return "long";
        case 'K': return "unsigned long"; case 'M': return "float"; case 'N': return "double"; case 'O': return "long double";
        case 'X': return "void";
        case '_': {
            if (!*p) return fail();
            char d = *p++;
            switch (d) { case 'J': return "__int64"; case 'K': return "unsigned __int64"; case 'N': return "bool"; case 'W': return "wchar_t";
                         case 'S': return "char16_t"; case 'U': return "char32_t"; case 'Q': return "char8_t"; }
            return fail();
        }
        case 'V': return "class " + qualified();
        case 'U': return "struct " + qualified();
        case 'T': return "union " + qualified();
        case 'W': if (*p >= '0' && *p <= '7') p++; return "enum " + qualified();
        case 'P': case 'Q': case 'A': {                        /* pointer / const pointer / reference */
            if (*p == 'E') p++;                                 /* __ptr64 */
            if (!*p) return fail();
            char q = *p++;
            std::string base = type();
            std::string cv = q == 'B' ? " const" : q == 'C' ? " volatile" : q == 'D' ? " const volatile" : "";
            return base + cv + (c == 'A' ? " &" : " *");
        }
        case '$': {
            if (*p == '0') { p++; return number(); }            /* integer template argument */
            if (*p == '$' && p[1] == 'Q') { p += 2; std::string b = type(); return b + " &&"; }
            if (*p == '$' && (p[1] == 'B' || p[1] == 'C')) { p += 2; return type(); }
            return fail();
        }
        }
        return fail();
    }
};
std::string undecorate_type(const char *mangled)
{
    const char *m = mangled;
    if (m[0] == '.') m++;
    if (m[0] != '?' || m[1] != 'A') return mangled;
    undecorator u{ m + 2 };
    std::string r = u.type();
    return u.ok && !*u.p ? r : std::string(mangled);
}

pthread_mutex_t names_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<char *> name_cache;                        /* fallback undecorated RTTI names freed on dtor */

} // namespace

/* ---- RTTI ----
 * Failures throw as on Windows: typeid of a NULL pointer bad_typeid, a failed dynamic_cast to a reference
 * bad_cast, an object without RTTI data __non_rtti_object (src/msvcrt_cxx.cpp): msvcrt.dll's global-namespace
 * classes (bug: they terminated the process). On x64 the exports are guarded (cxx_throw.h): the throw is raised
 * from the program's frame. */
#ifdef __x86_64__
void tt_rt_throw(int what, const char *msg);
#else
void __attribute__((noreturn)) tt_rt_throw(int what, const char *msg);
#endif
enum { RT_TYPEID, RT_CAST, RT_NONRTTI };
namespace {
/* Fault-safe reads (tt_peek_word: no cost when the read succeeds, the fault handlers resume a faulting
 * read in its fixup): typeid and dynamic_cast on a stale pointer, or on an object whose vftable or
 * locator is unreadable, throw __non_rtti_object as Windows does from its __except around the reads
 * (bug: such objects killed the process with SIGSEGV; only pointers below 64 KiB were caught). Called
 * through inline assembly so the ms_abi callers do not save xmm6-15 for a SysV call. */
inline bool peek_word(const void *p, size_t *out)
{
    unsigned r;
#ifdef __x86_64__
    const void *a = p; size_t *o = out;
    __asm__ volatile("leaq -128(%%rsp), %%rsp\n\tcall tt_peek_word\n\tleaq 128(%%rsp), %%rsp" : "=a"(r), "+D"(a), "+S"(o) : : "memory", "cc");
#else
    __asm__ volatile("pushl %2\n\tpushl %1\n\tcall tt_peek_word\n\taddl $8, %%esp" : "=a"(r) : "r"(p), "r"(out) : "memory", "cc", "edx");
#endif
    return r != 0;
}
/* n bytes at p into out (the last word overlaps instead of reading past the end) */
bool peek_bytes(const void *p, void *out, size_t n)
{
    if ((ULONG_PTR)p < 0x10000) return false;
    const char *s = (const char *)p; char *d = (char *)out;
    size_t w;
    for (size_t off = 0; off < n; off += sizeof w) {
        size_t at = off + sizeof w <= n ? off : n - sizeof w;
        if (!peek_word(s + at, &w)) return false;
        memcpy(d + at, &w, sizeof w);
    }
    return true;
}
template <class T> bool peek(const void *p, T *out) { static_assert(sizeof(T) >= sizeof(size_t), ""); return peek_bytes(p, out, sizeof(T)); }
bool peek_ptr(const void *p, const void **out) { size_t w; if ((ULONG_PTR)p < 0x10000 || !peek_word(p, &w)) return false; *out = (const void *)w; return true; }
/* a type descriptor that can be compared: its first word and NUL-terminated name are readable */
bool td_readable(const type_info_ *t)
{
    size_t w, len;
    return (ULONG_PTR)t >= 0x10000 && peek_word(t, &w) && tt_peek_len(t->data.decorated, &len);
}
/* The RTTI of a vftable is static data in its module: once its whole walk (locator, type descriptor,
 * hierarchy, base descriptors and their type descriptors) was read safely, the vftable goes into a small
 * process-wide cache and later casts read it directly; only the object's own vfptr is read safely every
 * time (dynamic_cast stays at ~20 ns instead of ~45 with every read guarded). A module unloaded while
 * its vftables are cached is not detected. */
const void *rtti_validated[256];                  /* vftables whose RTTI walk was read safely (one word each: no torn pairs) */
#ifdef __x86_64__
static WINAPI __attribute__((noinline, cold)) ULONG_PTR col_base_slow(const void *cp, const col_t *c)
{
    typedef void *(WINAPI *rtlpctfh_t)(void *, void **);
    static void *slot;
    rtlpctfh_t f = (rtlpctfh_t)tt_ntdll_export_in_image(&slot, "RtlPcToFileHeader");
    if (!f) f = (rtlpctfh_t)tt_builtin_lookup("ntdll", "RtlPcToFileHeader");
    void *base = nullptr;
    if (f && f((void *)cp, &base) && base) return (ULONG_PTR)base;
    return (ULONG_PTR)cp - c->self;
}
static inline ULONG_PTR col_base(const void *cp, const col_t *c)
{
    if (__builtin_expect(c->signature != 0, 1)) return (ULONG_PTR)cp - c->self;
    return col_base_slow(cp, c);
}
#endif
static WINAPI __attribute__((noinline, cold)) bool validate_vftable(const void *vt, const col_t **colp)
{
    const void *cp; col_t c;
    if (!peek_ptr((const void *const *)vt - 1, &cp)) return false;
#ifdef __x86_64__
    if (!cp) { cxxthrow::init(); if (!peek_ptr((const void *const *)vt - 1, &cp)) return false; }   /* Titania's own classes: filled on first use */
#endif
    if (!peek(cp, &c)) return false;
    hierarchy_t h;
#ifdef __x86_64__
    ULONG_PTR base = col_base(cp, &c);
    if (!td_readable(R<type_info_>(base, c.type_descriptor)) || !peek(R<hierarchy_t>(base, c.hierarchy), &h)) return false;
    const UINT *bases = R<UINT>(base, h.bases);
    size_t arr_bytes = 0;
    if (h.count && ((ULONG_PTR)bases < 0x10000 || __builtin_mul_overflow((size_t)h.count, sizeof(UINT), &arr_bytes) || !tt_mem_readable(bases, arr_bytes))) return false;
#else
    if (!td_readable(c.type_descriptor) || !peek(c.hierarchy, &h)) return false;
    size_t arr_bytes = 0;
    if (h.count && ((ULONG_PTR)h.bases < 0x10000 || __builtin_mul_overflow((size_t)h.count, sizeof(const void *), &arr_bytes) || !tt_mem_readable(h.bases, arr_bytes))) return false;
#endif
    for (UINT i = 0; i < h.count; i++) {
        base_desc_t bd;
#ifdef __x86_64__
        UINT rv;
        if ((ULONG_PTR)(bases + i) < 0x10000 || !tt_peek_u32(bases + i, &rv) || !peek(R<base_desc_t>(base, rv), &bd) || !td_readable(R<type_info_>(base, bd.type_descriptor))) return false;
#else
        const void *bp;
        if (!peek_ptr(h.bases + i, &bp) || !peek(bp, &bd) || !td_readable(bd.type_descriptor)) return false;
#endif
    }
    *colp = (const col_t *)cp;
    return true;
}
static WINAPI __attribute__((noinline, cold)) const col_t *locator_validate_slow(const void *vt, const void **slot)
{
    const col_t *c;
    if (!validate_vftable(vt, &c)) return nullptr;
    __atomic_store_n(slot, vt, __ATOMIC_RELAXED);
    return c;
}
/* the object's locator; NULL when the object has none or its RTTI cannot be read */
static inline const col_t *locator_checked(const void *vfptr_at)
{
    size_t w;
    if (__builtin_expect((ULONG_PTR)vfptr_at < 0x10000 || !peek_word(vfptr_at, &w) || w < 0x10000, 0)) return nullptr;
    const void *vt = (const void *)w;
    const void **slot = &rtti_validated[(w >> 3) & 255];
    if (__builtin_expect(__atomic_load_n(slot, __ATOMIC_RELAXED) == vt, 1)) return ((const col_t *const *)vt)[-1];
    return locator_validate_slow(vt, slot);
}
const type_info_ *col_type(const col_t *c)
{
#ifdef __x86_64__
    return R<type_info_>(col_base(c, c), c->type_descriptor);
#else
    return c->type_descriptor;
#endif
}
static WINAPI __attribute__((noinline, cold)) bool checked_vbase_this_pointer(const this_ptr_offsets *off, char *complete, void **out)
{
    const void *vbt; uint32_t udisp;
    if (!peek_ptr(complete + off->vbase_descr, &vbt)) return false;
    const char *dp = (const char *)vbt + off->vbase_offset;
    if ((ULONG_PTR)vbt < 0x10000 || (ULONG_PTR)dp < 0x10000 || !tt_peek_u32(dp, &udisp)) return false;
    *out = complete + off->vbase_descr + (int)udisp + off->this_offset;
    return true;
}
#ifdef __x86_64__
static WINAPI __attribute__((noinline, cold)) void rt_throw_cold(int what, const char *msg) { tt_rt_throw(what, msg); }
#define RT_FAIL(what, msg, ret) do { rt_throw_cold(what, msg); return ret; } while (0)
#else
#define RT_FAIL(what, msg, ret) tt_rt_throw(what, msg)
#endif
#define NONRTTI(ret) RT_FAIL(RT_NONRTTI, "Access violation - no RTTI data!", ret)
WINAPI TT_NOSP const type_info_ *rt_typeid(void *obj)
{
    if (__builtin_expect(!obj, 0)) RT_FAIL(RT_TYPEID, "Attempted a typeid of NULL pointer!", nullptr);
    const col_t *c = locator_checked(obj);
    if (__builtin_expect(!c, 0)) NONRTTI(nullptr);
    return col_type(c);
}
WINAPI TT_NOSP void *rt_cast_to_void(void *obj)
{
    if (__builtin_expect(!obj, 0)) return nullptr;
    const col_t *c = locator_checked(obj);
    if (__builtin_expect(!c, 0)) NONRTTI(nullptr);
    return (char *)obj - c->offset;
}
WINAPI TT_NOSP void *rt_dynamic_cast(void *obj, int vfdelta, const type_info_ *src, const type_info_ *dst, BOOL is_ref)
{
    (void)src;
    if (__builtin_expect(!obj, 0)) return nullptr;
    char *vfp = (char *)obj + vfdelta;
    const col_t *c = locator_checked(vfp);
    if (__builtin_expect(!c, 0)) NONRTTI(nullptr);
    char *complete = vfp - c->offset;
#ifdef __x86_64__
    ULONG_PTR base = col_base(c, c);
    const hierarchy_t *h = R<hierarchy_t>(base, c->hierarchy);
    const UINT *bases = R<UINT>(base, h->bases);
    for (UINT i = 0; i < h->count; i++) {
        const base_desc_t *b = R<base_desc_t>(base, bases[i]);
        if (!same_type(R<type_info_>(base, b->type_descriptor), dst)) continue;
#else
    const hierarchy_t *h = c->hierarchy;
    for (UINT i = 0; i < h->count; i++) {
        const base_desc_t *b = h->bases[i];
        if (!same_type(b->type_descriptor, dst)) continue;
#endif
        if (__builtin_expect(b->where.vbase_descr < 0, 1)) return complete + b->where.this_offset;
        void *r;
        if (!checked_vbase_this_pointer(&b->where, complete, &r)) NONRTTI(nullptr);
        return r;
    }
    if (is_ref) RT_FAIL(RT_CAST, "Bad dynamic_cast!", nullptr);
    return nullptr;
}
} // namespace
#ifdef __x86_64__
/* one or five arguments: the fifth (is_ref) is on the stack, copied into the impl's argument area */
#define RT_GUARD1(sym, impl) CXX_GUARDED(sym, impl)
#define RT_GUARD5(sym, impl)                                                                     \
    extern "C" WINAPI void sym(void);                                                            \
    __asm__(".text\n\t.globl " #sym "\n\t.type " #sym ",@function\n" #sym ":\n\t"               \
            "pushq %rbp\n\tmovq %rsp, %rbp\n\tandq $-16, %rsp\n\tsubq $0x30, %rsp\n\t"           \
            "movq 0x30(%rbp), %rax\n\tmovq %rax, 0x20(%rsp)\n\t"                                 \
            "call " impl "\n\tmovq %rax, 0x28(%rsp)\n\t"                                         \
            "call tt_cxxthrow_take_pending\n\ttestq %rax, %rax\n\tjnz 1f\n\t"                    \
            "movq 0x28(%rsp), %rax\n\tmovq %rbp, %rsp\n\tpopq %rbp\n\tret\n"                     \
            "1:\n\tmovq %rbp, %rsp\n\tpopq %rbp\n\tjmp tt_cxxthrow_entry\n");
extern "C" WINAPI TT_NOSP const type_info_ *tt_rt_typeid_m(void *o) { return rt_typeid(o); }
extern "C" WINAPI TT_NOSP void *tt_rt_cast_to_void_m(void *o) { return rt_cast_to_void(o); }
extern "C" WINAPI TT_NOSP void *tt_rt_dynamic_cast_m(void *o, int d, const type_info_ *s, const type_info_ *t, BOOL r) { return rt_dynamic_cast(o, d, s, t, r); }
RT_GUARD1(tt___RTtypeid, tt_rt_typeid_m)
RT_GUARD1(tt___RTCastToVoid, tt_rt_cast_to_void_m)
RT_GUARD5(tt___RTDynamicCast, "tt_rt_dynamic_cast_m")
#else
static CDECL const type_info_ *tt___RTtypeid(void *o) { return rt_typeid(o); }
static CDECL void *tt___RTCastToVoid(void *o) { return rt_cast_to_void(o); }
static CDECL void *tt___RTDynamicCast(void *o, int d, const type_info_ *s, const type_info_ *t, BOOL r) { return rt_dynamic_cast(o, d, s, t, r); }
#endif

/* ---- type_info ---- */
struct ti_slist_node {
    void *next;
#ifdef __x86_64__
    void *pad; /* SLIST_ENTRY is 16 bytes on x64 */
#endif
    char name[1];
};
static bool ti_slist_aligned(void *list)
{
#ifdef __x86_64__
    return list && (((uintptr_t)list & 15u) == 0);
#else
    return list != nullptr;
#endif
}
static void *(WINAPI *ti_slist_push_fn())(void *, void *)
{
    typedef void *(WINAPI *fn_t)(void *, void *);
    static void *s_hk;
    if (void *h = tt_ntdll_hooked(&s_hk, "RtlInterlockedPushEntrySList")) return (fn_t)h;   /* a program's hook on it */
    static fn_t cached;
    fn_t f = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
    if (!f) {
        f = (fn_t)tt_builtin_lookup("ntdll", "RtlInterlockedPushEntrySList");
        if (f) __atomic_store_n(&cached, f, __ATOMIC_RELEASE);
    }
    return f;
}
static void *(WINAPI *ti_slist_flush_fn())(void *)
{
    typedef void *(WINAPI *fn_t)(void *);
    static void *s_hk;
    if (void *h = tt_ntdll_hooked(&s_hk, "RtlInterlockedFlushSList")) return (fn_t)h;
    static fn_t cached;
    fn_t f = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
    if (!f) {
        f = (fn_t)tt_builtin_lookup("ntdll", "RtlInterlockedFlushSList");
        if (f) __atomic_store_n(&cached, f, __ATOMIC_RELEASE);
    }
    return f;
}
static CDECL const char *tt___std_type_info_name(type_info_data *d, void *list)
{
    if (!d) return nullptr;
    char *cur = __atomic_load_n(&d->undecorated, __ATOMIC_ACQUIRE);
    if (cur) return cur;
    std::string n = undecorate_type(d->decorated);
    if (ti_slist_aligned(list)) {
        if (auto slist_push = ti_slist_push_fn()) {
            size_t sz = offsetof(ti_slist_node, name) + n.size() + 1;
            auto *node = (ti_slist_node *)tt_heap_alloc(sz, false);
            if (!node) return nullptr;
            node->next = nullptr;
#ifdef __x86_64__
            node->pad = nullptr;
#endif
            memcpy(node->name, n.c_str(), n.size() + 1);
            char *expected = nullptr;
            char *nptr = node->name;
            if (!__atomic_compare_exchange_n(&d->undecorated, &expected, nptr, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                tt_heap_free(node);
                return expected;
            }
            slist_push(list, node);
            return nptr;
        }
    }
    char *s = (char *)tt_heap_alloc(n.size() + 1, false);
    if (!s) return nullptr;
    memcpy(s, n.c_str(), n.size() + 1);
    char *expected = nullptr;
    bool inserted = false;
    {
        tt::ScopedLock l(names_lock);
        if (tt::try_hash_insert_probe(name_cache) &&
            __atomic_compare_exchange_n(&d->undecorated, &expected, s, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            name_cache.insert(s);
            inserted = true;
        }
    }
    if (!inserted) {
        tt_heap_free(s);
        return expected;
    }
    return s;
}
static CDECL void tt___std_type_info_destroy_list(void *list)
{
    if (!ti_slist_aligned(list)) return;
    auto slist_flush = ti_slist_flush_fn();
    if (!slist_flush) return;
    void *entry = slist_flush(list);
    while (entry) {
        void *next = *(void **)entry;
        tt_heap_free(entry);
        entry = next;
    }
}
static CDECL TT_NOSP int tt___std_type_info_compare(const type_info_data *a, const type_info_data *b)
{
    TT_LEAF();
    if (a == b) return 0;
    return ascii_cmp(a->decorated + 1, b->decorated + 1);
}
static CDECL size_t tt___std_type_info_hash(const type_info_data *d)
{
    /* FNV-1a over the decorated name without its leading '.', as the Microsoft runtime */
#ifdef __x86_64__
    uint64_t h = TT_FNV1A_64_OFFSET; const uint64_t prime = TT_FNV1A_64_PRIME;
#else
    uint32_t h = TT_FNV1A_32_OFFSET; const uint32_t prime = TT_FNV1A_32_PRIME;
#endif
    for (const char *p = d->decorated + 1; *p; p++) { h ^= (unsigned char)*p; h *= prime; }
#ifdef __x86_64__
    h ^= h >> 32;
#endif
    return (size_t)h;
}
/* ---- Full MSVC C++ symbol undecorator (__unDName / __unDNameEx) ---- */
namespace {
constexpr unsigned UNDF_NO_LEADING_UNDERSCORES = 0x0001;
constexpr unsigned UNDF_NO_MS_KEYWORDS         = 0x0002;
constexpr unsigned UNDF_NO_FUNCTION_RETURNS    = 0x0004;
constexpr unsigned UNDF_NO_ALLOCATION_LANGUAGE = 0x0010;
constexpr unsigned UNDF_NO_MS_THISTYPE         = 0x0020;
constexpr unsigned UNDF_NO_CV_THISTYPE         = 0x0040;
constexpr unsigned UNDF_NO_THISTYPE            = 0x0060;
constexpr unsigned UNDF_NO_ACCESS_SPECIFIERS   = 0x0080;
constexpr unsigned UNDF_NO_MEMBER_TYPE         = 0x0200;
constexpr unsigned UNDF_NAME_ONLY              = 0x1000;
constexpr unsigned UNDF_NO_ARGUMENTS           = 0x2000;

struct DType {
    std::string left, right;
    bool format_into(std::string &r, const std::string &inner = std::string()) const
    {
        r.clear();
        if (!dem_append(r, left)) return false;
        if (!inner.empty()) {
            if (!r.empty() && r.back() != ' ' && r.back() != '(' &&
                inner.front() != ' ' && inner.front() != ')' && inner.front() != '[')
                if (!dem_append_ch(r, ' ')) return false;
            if (!dem_append(r, inner)) return false;
        }
        return dem_append(r, right);
    }
};

struct MsvcDemangler {
    const char *p;
    unsigned flags;
    bool ok = true;
    bool truncated = false;
    std::vector<std::string> names;
    std::vector<std::string> types;

    static bool append_qq(std::string &s)
    {
        return (!s.empty() && s.back() == ' ') ? dem_append(s, "?? ", 3) : dem_append(s, " ?? ", 4);
    }
    static bool prepend_qq(std::string &s)
    {
        std::string t;
        const char *pfx = (!s.empty() && s[0] == ' ') ? " ??" : " ?? ";
        if (!dem_append(t, pfx, (!s.empty() && s[0] == ' ') ? 3u : 4u) || !dem_append(t, s)) return false;
        s = std::move(t);
        return true;
    }

    static bool safe_push_part(std::vector<std::string> &v, std::string &&s)
    {
        if (!tt::try_vec_grow(v, v.size() + 1u)) return false;
        v.push_back(std::move(s));
        return true;
    }

    std::string fail() { ok = false; return {}; }
    DType fail_t() { ok = false; return {}; }
    std::string fmt_dt(const DType &dt, const std::string &inner = std::string())
    {
        std::string r;
        if (!dt.format_into(r, inner)) return fail();
        return r;
    }

    std::string kw(const char *s) const
    {
        if (flags & UNDF_NO_MS_KEYWORDS) return {};
        if ((flags & UNDF_NO_LEADING_UNDERSCORES) && s[0] == '_' && s[1] == '_') return s + 2;
        return s;
    }
    std::string call_conv(char c) const
    {
        if (flags & (UNDF_NO_MS_KEYWORDS | UNDF_NO_ALLOCATION_LANGUAGE)) return {};
        switch (c) {
        case 'A': case 'B': return kw("__cdecl");
        case 'C': case 'D': return kw("__pascal");
        case 'E': case 'F': return kw("__thiscall");
        case 'G': case 'H': return kw("__stdcall");
        case 'I': case 'J': return kw("__fastcall");
        case 'M': case 'N': return kw("__clrcall");
        case 'Q': case 'R': return kw("__vectorcall");
        default: return {};
        }
    }
    static bool valid_cc(char c)
    {
        return (c >= 'A' && c <= 'J') || c == 'M' || c == 'N' || c == 'Q' || c == 'R';
    }
    std::string parse_number(bool &neg)
    {
        neg = false;
        if (*p == '?') { neg = true; p++; }
        if (*p >= '0' && *p <= '9') {
            int v = (*p++ - '0') + 1;
            return (neg ? "-" : "") + std::to_string(v);
        }
        uint64_t val = 0;
        if (*p < 'A' || *p > 'P') return fail();
        while (*p >= 'A' && *p <= 'P') {
            val = (val << 4) | (uint64_t)(*p++ - 'A');
        }
        if (*p != '@') return fail();
        p++;
        return (neg ? "-" : "") + std::to_string(val);
    }
    std::string parse_uint()
    {
        bool neg = false;
        return parse_number(neg);
    }
    std::string identifier()
    {
        const char *s = p;
        while (*p && *p != '@') {
            unsigned char ch = (unsigned char)*p;
            if (ch == '.' || ch == 0xFFu || ch < 0x20u) return fail();
            p++;
        }
        if (*p != '@' || p == s) return fail();
        std::string r;
        if (!dem_append(r, s, (size_t)(p - s))) return fail();
        p++;
        return r;
    }
    const char *op_name(bool under, char c) const
    {
        if (!under) {
            switch (c) {
            case '2': return "operator new";
            case '3': return "operator delete";
            case '4': return "operator=";
            case '5': return "operator>>";
            case '6': return "operator<<";
            case '7': return "operator!";
            case '8': return "operator==";
            case '9': return "operator!=";
            case 'A': return "operator[]";
            case 'C': return "operator->";
            case 'D': return "operator*";
            case 'E': return "operator++";
            case 'F': return "operator--";
            case 'G': return "operator-";
            case 'H': return "operator+";
            case 'I': return "operator&";
            case 'J': return "operator->*";
            case 'K': return "operator/";
            case 'L': return "operator%";
            case 'M': return "operator<";
            case 'N': return "operator<=";
            case 'O': return "operator>";
            case 'P': return "operator>=";
            case 'Q': return "operator,";
            case 'R': return "operator()";
            case 'S': return "operator~";
            case 'T': return "operator^";
            case 'U': return "operator|";
            case 'V': return "operator&&";
            case 'W': return "operator||";
            case 'X': return "operator*=";
            case 'Y': return "operator+=";
            case 'Z': return "operator-=";
            default: return nullptr;
            }
        }
        switch (c) {
        case '0': return "operator/=";
        case '1': return "operator%=";
        case '2': return "operator>>=";
        case '3': return "operator<<=";
        case '4': return "operator&=";
        case '5': return "operator|=";
        case '6': return "operator^=";
        case '7': return "`vftable'";
        case '8': return "`vbtable'";
        case '9': return "`vcall'";
        case 'A': return "`typeof'";
        case 'B': return "`local static guard'";
        case 'C': return "`string'";
        case 'D': return "`vbase destructor'";
        case 'E': return "`vector deleting destructor'";
        case 'F': return "`default constructor closure'";
        case 'G': return "`scalar deleting destructor'";
        case 'H': return "`vector constructor iterator'";
        case 'I': return "`vector destructor iterator'";
        case 'J': return "`vector vbase constructor iterator'";
        case 'K': return "`virtual displacement map'";
        case 'L': return "`eh vector constructor iterator'";
        case 'M': return "`eh vector destructor iterator'";
        case 'N': return "`eh vector vbase constructor iterator'";
        case 'O': return "`copy constructor closure'";
        case 'S': return "`local vftable'";
        case 'T': return "`local vftable constructor closure'";
        case 'U': return "operator new[]";
        case 'V': return "operator delete[]";
        default: return nullptr;
        }
    }
    struct Quals {
        bool c = false, v = false, ptr64 = false, unaligned = false, restrict_ = false;
        int ref = 0; /* 0 none, 1 &, 2 && */
    };
    bool parse_ext_and_cv(Quals &q, bool allow_ref = false)
    {
        while (*p == 'E' || *p == 'F' || *p == 'I' || (allow_ref && (*p == 'G' || *p == 'H'))) {
            if (*p == 'E') q.ptr64 = true;
            else if (*p == 'F') q.unaligned = true;
            else if (*p == 'I') q.restrict_ = true;
            else if (*p == 'G') q.ref = 1;
            else if (*p == 'H') q.ref = 2;
            p++;
        }
        if (*p >= 'A' && *p <= 'P') {
            char cv = *p++;
            q.c = (((cv - 'A') & 1) != 0);
            q.v = (((cv - 'A') & 2) != 0);
            return true;
        }
        return false;
    }
    std::string fmt_cv(bool c, bool v) const
    {
        std::string r;
        if (c) r += "const";
        if (v) dem_add_space(r, "volatile");
        return r;
    }
    std::string fmt_this_quals(const Quals &q) const
    {
        if ((flags & UNDF_NO_THISTYPE) == UNDF_NO_THISTYPE) return {};
        std::string r;
        if (!(flags & UNDF_NO_CV_THISTYPE)) {
            if (q.c) r += "const ";
            if (q.v) r += "volatile ";
        }
        if (!(flags & UNDF_NO_MS_THISTYPE)) {
            std::string u = q.unaligned ? kw("__unaligned") : std::string();
            if (!u.empty()) r += u + " ";
            std::string p64 = q.ptr64 ? kw("__ptr64") : std::string();
            if (!p64.empty()) {
                if (q.ref) {
                    if (r.empty()) r += " ";
                    r += p64;
                } else {
                    if (r.empty() || r.back() != ' ') r += " ";
                    r += p64;
                }
            }
        }
        if (q.ref == 1) r += "& ";
        else if (q.ref == 2) r += "&& ";
        return r;
    }
    std::string parse_template(bool record_name, bool allow_eof = false, bool *is_ctor_out = nullptr, bool *is_dtor_out = nullptr, bool *is_conv_out = nullptr, std::string *conv_targs = nullptr)
    {
        if (tt_stack_ends(32768)) return fail();
        MsvcDemangler sub{ p, flags };
        std::string base;
        bool is_ctor = false, is_dtor = false, is_conv = false;
        if (sub.p[0] == '?') {
            sub.p++;
            if (!*sub.p) return fail();
            char c = *sub.p++;
            if (c == '0') { is_ctor = true; base = "`ctor'"; }
            else if (c == '1') { is_dtor = true; base = "`dtor'"; }
            else if (c == 'B') { is_conv = true; base = "operator"; }
            else if (c == '_') {
                if (!*sub.p) return fail();
                char c2 = *sub.p++;
                const char *nm = sub.op_name(true, c2);
                if (!nm) return fail();
                base = nm;
            } else {
                const char *nm = sub.op_name(false, c);
                if (!nm) return fail();
                base = nm;
            }
        } else {
            base = sub.identifier();
            if (!sub.ok) {
                if (!(flags & UNDF_NO_ARGUMENTS) && record_name && !allow_eof && sub.p > p && (sub.truncated || !*sub.p)) {
                    truncated = true;
                    while (*p) p++;
                    return " ?? ";
                }
                return fail();
            }
            if (!dem_push_cache(sub.names, base)) return fail();
        }
        std::string args;
        while (*sub.p && *sub.p != '@') {
            const char *before = sub.p;
            if (sub.p[0] == '$' && sub.p[1] == '$' && sub.p[2] == 'V') { sub.p += 3; continue; }
            std::string a;
            if (sub.p[0] == '$' && sub.p[1] == '0') {
                sub.p += 2;
                bool neg = false;
                a = sub.parse_number(neg);
            } else if (sub.p[0] == '$' && sub.p[1] == 'D') {
                sub.p += 2;
                bool neg = false;
                a = "`template-parameter" + sub.parse_number(neg) + "'";
            } else if (sub.p[0] == '?' && sub.p[1] >= 'A' && sub.p[1] <= 'P') {
                sub.p++;
                bool neg = false;
                a = "`template-parameter-" + sub.parse_number(neg) + "'";
            } else if (sub.p[0] == '$' && sub.p[1] == '1') {
                sub.p += 2;
                if (*sub.p == '?') {
                    MsvcDemangler sym{ sub.p, flags };
                    std::string s = sym.demangle_symbol_inner();
                    if (!sym.ok || !dem_append_ch(a, '&') || !dem_append(a, s)) return fail();
                    sub.p = sym.p;
                } else return fail();
            } else if (sub.p[0] == '$' && sub.p[1] == '$' && sub.p[2] == 'B') {
                sub.p += 3;
                a = sub.fmt_dt(sub.parse_datatype());
            } else {
                a = sub.fmt_dt(sub.parse_datatype());
            }
            if (!sub.ok || sub.p == before) {
                if (!(flags & UNDF_NO_ARGUMENTS) && record_name && !allow_eof && (sub.truncated || !*sub.p)) {
                    truncated = true;
                    while (*p) p++;
                    return " ?? ";
                }
                return fail();
            }
            if (!args.empty() && !dem_append_ch(args, ',')) return fail();
            if (!dem_append(args, a)) return fail();
        }
        if (*sub.p == '@') { p = sub.p + 1; }
        else if (allow_eof && *sub.p == '\0') { p = sub.p; }
        else if (!(flags & UNDF_NO_ARGUMENTS) && record_name && !allow_eof && !*sub.p) {
            truncated = true;
            p = sub.p;
            return " ?? ";
        }
        else return fail();
        if (is_ctor_out) *is_ctor_out = is_ctor;
        if (is_dtor_out) *is_dtor_out = is_dtor;
        if (is_conv_out) *is_conv_out = is_conv;
        std::string tail;
        if (!dem_append_ch(tail, '<') || !dem_append(tail, args) ||
            !dem_append(tail, (!args.empty() && args.back() == '>') ? " >" : ">",
                        (!args.empty() && args.back() == '>') ? 2u : 1u))
            return fail();
        if (is_conv && conv_targs && !dem_copy(*conv_targs, tail)) return fail();
        std::string r;
        if (!dem_append(r, base) || !dem_append(r, tail)) return fail();
        if (record_name && !dem_push_cache(names, r)) return fail();
        return r;
    }
    std::string parse_fragment()
    {
        if (tt_stack_ends(32768)) return fail();
        if (*p >= '0' && *p <= '9') {
            size_t idx = (size_t)(*p++ - '0');
            if (idx >= names.size()) return fail();
            std::string r;
            if (!dem_copy(r, names[idx])) return fail();
            return r;
        }
        if (p[0] == '?' && p[1] == '$') {
            p += 2;
            return parse_template(true);
        }
        if (p[0] == '?' && p[1] == 'A' && p[2] == '0' && p[3] == 'x') {
            p += 2;
            (void)identifier();
            if (!ok) return fail();
            std::string r = "`anonymous namespace'";
            if (!dem_push_cache(names, r)) return fail();
            return r;
        }
        if (p[0] == '?' && p[1] == '?') {
            /* local function scope: ??<mangled_func>@ shares name/type backref tables */
            p++;
            unsigned saved_flags = flags;
            flags &= ~UNDF_NO_ARGUMENTS;
            std::string fn = demangle_symbol_inner();
            flags = saved_flags;
            if (!ok) return fail();
            std::string r;
            if (!dem_append_ch(r, '`') || !dem_append(r, fn) || !dem_append_ch(r, '\'')) return fail();
            return r;
        }
        if (p[0] == '?' && p[1] >= '0' && p[1] <= '9') {
            p++;
            bool neg = false;
            std::string n = parse_number(neg);
            if (!ok) return fail();
            return "`" + n + "'";
        }
        if (p[0] == '?' && p[1] >= 'A' && p[1] <= 'P') {
            p++;
            bool neg = false;
            std::string n = parse_number(neg);
            if (!ok) return fail();
            return "`" + n + "'";
        }
        if (*p == '?') return fail();
        std::string id = identifier();
        if (ok && !dem_push_cache(names, id)) return fail();
        return id;
    }
    std::string parse_scope(std::string *first_part = nullptr)
    {
        std::vector<std::string> parts;
        size_t total = 0;
        while (*p && *p != '@') {
            const char *before = p;
            std::string f = parse_fragment();
            size_t add = 0;
            if (!ok || p == before || __builtin_add_overflow(f.size(), (size_t)2u, &add) ||
                __builtin_add_overflow(total, add, &total) ||
                !safe_push_part(parts, std::move(f)))
                return fail();
        }
        bool trunc_scope = false;
        if (*p == '@') {
            p++;
        } else if (!(flags & UNDF_NO_ARGUMENTS) && !*p && !parts.empty()) {
            truncated = true;
            trunc_scope = true;
        } else {
            return fail();
        }
        if (first_part && !parts.empty() && !dem_copy(*first_part, parts[0])) return fail();
        std::string r;
        if (trunc_scope && !dem_append(r, " ?? ::", 6)) return fail();
        for (size_t i = parts.size(); i-- > 0; ) {
            if (!r.empty() && !(trunc_scope && i == parts.size() - 1u) && !dem_append(r, "::", 2)) return fail();
            if (!dem_append(r, parts[i])) return fail();
        }
        return r;
    }
    std::string parse_arglist()
    {
        if (*p == 'X') { p++; return "void"; }
        if (*p == 'Z') { p++; return "..."; }
        std::string args;
        while (*p && *p != '@' && *p != 'Z') {
            if (*p >= '0' && *p <= '9') {
                /* Pre-check consecutive backref runs in O(1) to avoid incremental OOM thrashing. */
                size_t run_bytes = 0;
                const char *q = p;
                while (*q >= '0' && *q <= '9') {
                    size_t idx = (size_t)(*q - '0');
                    if (idx >= types.size()) return fail();
                    size_t step = 0;
                    if (__builtin_add_overflow(types[idx].size(), (size_t)1u, &step) ||
                        __builtin_add_overflow(run_bytes, step, &run_bytes))
                        return fail();
                    q++;
                }
                size_t need = 0;
                if (__builtin_add_overflow(args.size(), run_bytes, &need) ||
                    !tt::try_str_reserve(args, need))
                    return fail();
                while (p < q) {
                    size_t idx = (size_t)(*p++ - '0');
                    if (!args.empty()) args.push_back(',');
                    args.append(types[idx]);
                }
            } else {
                const char *start = p;
                std::string a = fmt_dt(parse_datatype());
                if (!ok || p == start) return fail();
                /* non-primitive types (> 1 char, excluding _W etc. primitives) are cached */
                size_t consumed = (size_t)(p - start);
                if (consumed > 1 && !(consumed == 2 && start[0] == '_')) {
                    if (!dem_push_cache(types, a)) return fail();
                }
                if (!args.empty() && !dem_append_ch(args, ',')) return fail();
                if (!dem_append(args, a)) return fail();
            }
        }
        if (*p == '@') { p++; }
        else if (*p == 'Z') {
            p++;
            if (!args.empty() && !dem_append_ch(args, ',')) return fail();
            if (!dem_append(args, "...", 3)) return fail();
        } else if (!(flags & UNDF_NO_ARGUMENTS) && !*p) {
            truncated = true;
            if (!args.empty() && !dem_append_ch(args, ',')) return fail();
            if (!append_qq(args)) return fail();
        }
        else return fail();
        return args;
    }
    DType parse_ptr_or_ref(char kind)
    {
        /* kind: 'P' ptr, 'Q' const ptr, 'R' vol ptr, 'S' cv ptr, 'A' ref, 'B' vol ref, 'q' rvalue ref */
        bool outer_c = (kind == 'Q' || kind == 'S');
        bool outer_v = (kind == 'R' || kind == 'S' || kind == 'B');
        bool is_ref = (kind == 'A' || kind == 'B' || kind == 'q');
        std::string sym = (kind == 'q') ? "&&" : (is_ref ? "&" : "*");

        Quals q;
        while (*p == 'E' || *p == 'F' || *p == 'I') {
            if (*p == 'E') q.ptr64 = true;
            else if (*p == 'F') q.unaligned = true;
            else if (*p == 'I') q.restrict_ = true;
            p++;
        }
        /* C++/CLI ^ / % */
        if (p[0] == '$' && p[1] == 'A') {
            p += 2;
            sym = is_ref ? "%" : "^";
            while (*p == 'E' || *p == 'F' || *p == 'I') {
                if (*p == 'E') q.ptr64 = true;
                else if (*p == 'F') q.unaligned = true;
                else if (*p == 'I') q.restrict_ = true;
                p++;
            }
        }
        /* Function pointer: P6... */
        if (*p == '6') {
            p++;
            if (!valid_cc(*p)) return fail_t();
            std::string cc = call_conv(*p++);
            DType ret = (*p == '@') ? (p++, DType{ "", "" }) : parse_datatype();
            if (!ok) return fail_t();
            std::string args = parse_arglist();
            if (!ok) return fail_t();
            if (*p == 'Z') p++;
            std::string decl = cc + sym;
            if (q.ptr64 && !dem_add_space(decl, kw("__ptr64"))) return fail_t();
            if (outer_c && !dem_append(decl, "const", 5)) return fail_t();
            if (outer_v && kind != 'R' && !dem_add_space(decl, "volatile")) return fail_t();
            if (q.restrict_ && !dem_add_space(decl, kw("__restrict"))) return fail_t();
            std::string l = std::move(ret.left);
            if (!l.empty() && l.back() != ' ' && !dem_append_ch(l, ' ')) return fail_t();
            if (!dem_append_ch(l, '(') || !dem_append(l, decl)) return fail_t();
            std::string r;
            if (!dem_append(r, ")(", 2) || !dem_append(r, args) ||
                !dem_append_ch(r, ')') || !dem_append(r, ret.right))
                return fail_t();
            return { std::move(l), std::move(r) };
        }
        /* Member function pointer: P8<scope>@<cv><cc><ret><args>Z */
        if (*p == '8') {
            p++;
            std::string cls = parse_scope();
            if (!ok) return fail_t();
            Quals mq;
            if (!parse_ext_and_cv(mq, true)) return fail_t();
            if (!valid_cc(*p)) return fail_t();
            std::string cc = call_conv(*p++);
            DType ret = (*p == '@') ? (p++, DType{ "", "" }) : parse_datatype();
            if (!ok) return fail_t();
            std::string args = parse_arglist();
            if (!ok) return fail_t();
            if (*p == 'Z') p++;
            std::string mdecl = std::move(cc);
            if (!dem_add_space(mdecl, cls) || !dem_append(mdecl, "::", 2) || !dem_append(mdecl, sym)) return fail_t();
            if (q.ptr64 && !dem_add_space(mdecl, kw("__ptr64"))) return fail_t();
            if (outer_c && !dem_add_space(mdecl, "const")) return fail_t();
            if (outer_v && !dem_add_space(mdecl, "volatile")) return fail_t();
            std::string l = std::move(ret.left);
            if (!l.empty() && l.back() != ' ' && !dem_append_ch(l, ' ')) return fail_t();
            if (!dem_append_ch(l, '(') || !dem_append(l, mdecl)) return fail_t();
            std::string r;
            if (!dem_append(r, ")(", 2) || !dem_append(r, args) || !dem_append_ch(r, ')') ||
                !dem_append(r, fmt_this_quals(mq)) || !dem_append(r, ret.right))
                return fail_t();
            return { std::move(l), std::move(r) };
        }
        /* Pointer to data member: PQ/PR/PS/PT <scope>@<type> */
        if (*p == 'Q' || *p == 'R' || *p == 'S' || *p == 'T') {
            char mcv = *p++;
            bool mc = (mcv == 'R' || mcv == 'T');
            bool mv = (mcv == 'S' || mcv == 'T');
            std::string cls = parse_scope();
            if (!ok) return fail_t();
            DType base = parse_datatype();
            if (!ok) return fail_t();
            std::string left = std::move(base.left);
            if (mc && !dem_add_space(left, "const")) return fail_t();
            if (mv && !dem_add_space(left, "volatile")) return fail_t();
            if (!dem_add_space(left, cls) || !dem_append(left, "::", 2) || !dem_append(left, sym)) return fail_t();
            if (q.ptr64 && !dem_add_space(left, kw("__ptr64"))) return fail_t();
            if (outer_c && kind != 'R' && !dem_add_space(left, "const")) return fail_t();
            if (outer_v && kind != 'R' && !dem_add_space(left, "volatile")) return fail_t();
            return { std::move(left), std::move(base.right) };
        }
        /* Pointee CV + optional array 'Y' (near A..D, legacy far E..H / huge I..L) */
        bool pc = false, pv = false;
        if (*p >= 'A' && *p <= 'L') {
            char cv = *p++;
            pc = (((cv - 'A') & 1) != 0);
            pv = (((cv - 'A') & 2) != 0);
        } else if (*p && (unsigned char)*p != 0xFFu && !(*p >= 'A' && *p <= 'Z') && !(*p >= '0' && *p <= '9')) {
            /* Win11 MSVC undname getDataIndirectType quirk (msvcrt:cpp:1111): out-of-range byte
             * (e.g. 'l' in "BlaBla") with based bits (0x0C) consumes 1 based-type char, then
             * parses a truncated scope into " ?? ::<scope>" when hitting NUL before '@'. */
            unsigned char dit = (unsigned char)*p++;
            if ((dit & 0x0Cu) == 0x0Cu && *p) p++;
            if (dit >= (unsigned char)'Q' && *p) {
                std::vector<std::string> parts;
                size_t total = 0;
                while (*p && *p != '@') {
                    const char *s = p;
                    while (*p && *p != '@') p++;
                    size_t slen = (size_t)(p - s), add = 0;
                    if (slen == 0 || __builtin_add_overflow(slen, (size_t)2u, &add) ||
                        __builtin_add_overflow(total, add, &total))
                        return fail_t();
                    std::string part;
                    if (!dem_append(part, s, slen) || !safe_push_part(parts, std::move(part)))
                        return fail_t();
                    if (*p == '@') p++;
                }
                if (*p == '\0' && !parts.empty()) {
                    std::string r = " ?? ";
                    for (size_t i = parts.size(); i-- > 0; ) {
                        if (!dem_append(r, "::", 2) || !dem_append(r, parts[i]))
                            return fail_t();
                    }
                    return { std::move(r), "" };
                }
            }
            if (dit >= 0x80u) truncated = true;
            return fail_t();
        } else {
            if (!*p && (q.ptr64 || q.unaligned || q.restrict_)) p--;   /* PE<EOF> is invalid, not truncated */
            return fail_t();
        }
        if (*p == 'Y') {
            /* Pointer to array: Y<ndims><dim0>...<elem> */
            p++;
            std::string nd_s = parse_uint();
            if (!ok) return fail_t();
            int nd = atoi(nd_s.c_str());
            if (nd < 0 || nd > 16) return fail_t();
            std::string dims;
            for (int i = 0; i < nd; i++) {
                std::string d = parse_uint();
                if (!ok) return fail_t();
                dims += "[" + d + "]";
            }
            DType elem = parse_datatype();
            if (!ok) return fail_t();
            std::string decl;
            if (pc && !dem_add_space(decl, "const")) return fail_t();
            if (pv && !dem_add_space(decl, "volatile")) return fail_t();
            if (!dem_add_space(decl, sym)) return fail_t();
            if (q.ptr64 && !dem_add_space(decl, kw("__ptr64"))) return fail_t();
            if (outer_c && !dem_add_space(decl, "const")) return fail_t();
            if (outer_v && !dem_add_space(decl, "volatile")) return fail_t();
            if (q.restrict_ && !dem_add_space(decl, kw("__restrict"))) return fail_t();
            std::string left = std::move(elem.left);
            if (elem.right.empty()) {
                if (!left.empty() && left.back() != ' ' && !dem_append_ch(left, ' ')) return fail_t();
                if (!dem_append_ch(left, '(') || !dem_append(left, decl)) return fail_t();
                std::string right;
                if (!dem_append_ch(right, ')') || !dem_append(right, dims)) return fail_t();
                return { std::move(left), std::move(right) };
            }
            if (!dem_append_ch(left, '(') || !dem_append(left, decl)) return fail_t();
            std::string right;
            if (!dem_append_ch(right, ')') || !dem_append(right, dims) || !dem_append(right, elem.right)) return fail_t();
            return { std::move(left), std::move(right) };
        }
        char next_ch = *p;
        bool next_is_ptr = (next_ch == 'P' || next_ch == 'Q' || next_ch == 'R' || next_ch == 'S');
        DType base = parse_datatype();
        if (!ok) return fail_t();
        std::string decl;
        if (q.unaligned && !dem_add_space(decl, kw("__unaligned"))) return fail_t();
        if (base.right.empty()) {
            std::string left = std::move(base.left);
            if (pc && !(next_is_ptr && (next_ch == 'Q' || next_ch == 'S')) && !dem_add_space(left, "const")) return fail_t();
            if (pv && !(next_is_ptr && (next_ch == 'R' || next_ch == 'S')) && !dem_add_space(left, "volatile")) return fail_t();
            if (!dem_add_space(left, decl) || !dem_add_space(left, sym)) return fail_t();
            if (q.ptr64 && !dem_add_space(left, kw("__ptr64"))) return fail_t();
            if (outer_c && !dem_add_space(left, "const")) return fail_t();
            if (outer_v && !dem_add_space(left, "volatile")) return fail_t();
            if (q.restrict_ && !dem_add_space(left, kw("__restrict"))) return fail_t();
            return { std::move(left), "" };
        }
        if (!dem_add_space(decl, sym)) return fail_t();
        if (q.ptr64 && !dem_add_space(decl, kw("__ptr64"))) return fail_t();
        if (outer_c && !dem_add_space(decl, "const")) return fail_t();
        if (outer_v && !dem_add_space(decl, "volatile")) return fail_t();
        if (q.restrict_ && !dem_add_space(decl, kw("__restrict"))) return fail_t();
        std::string left = std::move(base.left);
        if (!left.empty() && left.back() == '*') {
            if (left.size() >= 2 && left[left.size() - 2] == '*' && !dem_append_ch(left, ' ')) return fail_t();
            if (!dem_append(left, decl)) return fail_t();
            return { std::move(left), std::move(base.right) };
        }
        if (!dem_append_ch(left, '(') || !dem_append(left, decl)) return fail_t();
        std::string right;
        if (!dem_append_ch(right, ')') || !dem_append(right, base.right)) return fail_t();
        return { std::move(left), std::move(right) };
    }
    DType parse_datatype()
    {
        if (tt_stack_ends(32768)) return fail_t();
        if (p[0] == '$' && p[1] == '$') {
            if (p[2] == 'Q') { p += 3; return parse_ptr_or_ref('q'); }
            if (p[2] == 'T') { p += 3; return { "std::nullptr_t", "" }; }
            if (p[2] == 'C') {
                p += 3;
                Quals q;
                if (!parse_ext_and_cv(q, false)) return fail_t();
                DType b = parse_datatype();
                if (!ok) return fail_t();
                if (q.c && !dem_add_space(b.left, "const")) return fail_t();
                if (q.v && !dem_add_space(b.left, "volatile")) return fail_t();
                return b;
            }
            if (p[2] == 'A' && p[3] == '6') {
                p += 4;
                if (!valid_cc(*p)) return fail_t();
                std::string cc = call_conv(*p++);
                DType ret = (*p == '@') ? (p++, DType{ "", "" }) : parse_datatype();
                if (!ok) return fail_t();
                std::string args = parse_arglist();
                if (!ok) return fail_t();
                if (*p == 'Z') p++;
                std::string l = std::move(ret.left);
                if (!dem_add_space(l, cc)) return fail_t();
                std::string r;
                if (!dem_append_ch(r, '(') || !dem_append(r, args) ||
                    !dem_append_ch(r, ')') || !dem_append(r, ret.right))
                    return fail_t();
                return { std::move(l), std::move(r) };
            }
        }
        if (*p == '?') {
            p++;
            Quals q;
            if (!parse_ext_and_cv(q, false)) return fail_t();
            DType b = parse_datatype();
            if (!ok) return fail_t();
            if (q.c && !dem_add_space(b.left, "const")) return fail_t();
            if (q.v && !dem_add_space(b.left, "volatile")) return fail_t();
            return b;
        }
        if (*p == 'Y') {
            p++;
            std::string nd_s = parse_uint();
            if (!ok) return fail_t();
            int nd = atoi(nd_s.c_str());
            if (nd < 0 || nd > 16) return fail_t();
            std::string dims;
            for (int i = 0; i < nd; i++) {
                std::string d = parse_uint();
                if (!ok) return fail_t();
                dims += "[" + d + "]";
            }
            DType elem = parse_datatype();
            if (!ok) return fail_t();
            if (!dem_append_ch(elem.left, ' ')) return fail_t();
            std::string r;
            if (!dem_append(r, dims) || !dem_append(r, elem.right)) return fail_t();
            return { std::move(elem.left), std::move(r) };
        }
        if (!*p) return fail_t();
        char c = *p++;
        switch (c) {
        case 'C': return { "signed char", "" };
        case 'D': return { "char", "" };
        case 'E': return { "unsigned char", "" };
        case 'F': return { "short", "" };
        case 'G': return { "unsigned short", "" };
        case 'H': return { "int", "" };
        case 'I': return { "unsigned int", "" };
        case 'J': return { "long", "" };
        case 'K': return { "unsigned long", "" };
        case 'M': return { "float", "" };
        case 'N': return { "double", "" };
        case 'O': return { "long double", "" };
        case 'X': return { "void", "" };
        case '_':
            if (!*p) return fail_t();
            switch (*p++) {
            case 'D': return { "__int8", "" };
            case 'E': return { "unsigned __int8", "" };
            case 'F': return { "__int16", "" };
            case 'G': return { "unsigned __int16", "" };
            case 'H': return { "__int32", "" };
            case 'I': return { "unsigned __int32", "" };
            case 'J': return { "__int64", "" };
            case 'K': return { "unsigned __int64", "" };
            case 'L': return { "__int128", "" };
            case 'M': return { "unsigned __int128", "" };
            case 'N': return { "bool", "" };
            case 'S': return { "char16_t", "" };
            case 'U': return { "char32_t", "" };
            case 'W': return { "wchar_t", "" };
            default: return fail_t();
            }
        case 'T': case 'U': case 'V': {
            const char *tag = (flags & (UNDF_NAME_ONLY | 0x8000u)) ? "" : (c == 'T') ? "union " : (c == 'U') ? "struct " : "class ";
            std::string sc = parse_scope();
            if (!ok) return fail_t();
            std::string l;
            size_t skip = (tag[0] && !sc.empty() && sc[0] == ' ') ? 1u : 0u;
            if (!dem_append(l, tag) || !dem_append(l, sc.data() + skip, sc.size() - skip)) return fail_t();
            return { std::move(l), "" };
        }
        case 'W': {
            if (!*p) return fail_t();
            p++; /* enum underlying type code (4 = int, etc.) */
            std::string sc = parse_scope();
            if (!ok) return fail_t();
            const char *tag = (flags & (UNDF_NAME_ONLY | 0x8000u)) ? "" : "enum ";
            std::string l;
            size_t skip = (tag[0] && !sc.empty() && sc[0] == ' ') ? 1u : 0u;
            if (!dem_append(l, tag) || !dem_append(l, sc.data() + skip, sc.size() - skip)) return fail_t();
            return { std::move(l), "" };
        }
        case 'P': case 'Q': case 'R': case 'S': case 'A': case 'B':
            return parse_ptr_or_ref(c);
        default:
            return fail_t();
        }
    }
    std::string demangle_symbol_inner()
    {
        if (tt_stack_ends(32768)) return fail();
        if (p[0] == '?' && p[1] == '$') {
            p += 2;
            return parse_template(false, true);
        }
        if (*p != '?') return fail();
        p++;

        /* Symbol base name */
        std::string sym_name, conv_targs;
        bool is_ctor = false, is_dtor = false, is_conv = false;
        if (*p == '?') {
            p++;
            if (!*p) return " ?? ?? ";
            char c = *p++;
            if (c == '$') {
                sym_name = parse_template(false, false, &is_ctor, &is_dtor, &is_conv, &conv_targs);
                if (!ok) return fail();
            } else if (c == '0') { is_ctor = true; }
            else if (c == '1') { is_dtor = true; }
            else if (c == 'B') { is_conv = true; }
            else if (c == '_') {
                if (!*p) return fail();
                char c2 = *p++;
                if (c2 == 'R') {
                    if (!*p) return fail();
                    char r = *p++;
                    if (r == '0') {
                        DType dt = parse_datatype();
                        if (!ok) return fail();
                        if (*p == '@') p++;
                        if (*p == '8') p++;
                        std::string out = fmt_dt(dt);
                        if (!ok || !dem_append(out, " `RTTI Type Descriptor'")) return fail();
                        return out;
                    }
                    if (r == '2') sym_name = "`RTTI Base Class Array'";
                    else if (r == '3') sym_name = "`RTTI Class Hierarchy Descriptor'";
                    else if (r == '4') sym_name = "`RTTI Complete Object Locator'";
                    else return fail();
                } else if (c2 == '_') {
                    if (!*p) return fail();
                    char c3 = *p++;
                    if (c3 == 'K') {
                        std::string lit = identifier();
                        if (!ok) return fail();
                        if (!dem_append(sym_name, "operator \"\" ") || !dem_append(sym_name, lit)) return fail();
                    } else if (c3 == 'E' || c3 == 'F') {
                        std::string inner = parse_fragment();
                        if (!ok) return fail();
                        if (!dem_append(sym_name, c3 == 'E' ? "`dynamic initializer for '" : "`dynamic atexit destructor for '") ||
                            !dem_append(sym_name, inner) || !dem_append_ch(sym_name, '\''))
                            return fail();
                    } else return fail();
                } else {
                    const char *nm = op_name(true, c2);
                    if (!nm) return fail();
                    sym_name = nm;
                }
            } else {
                const char *nm = op_name(false, c);
                if (!nm) return fail();
                sym_name = nm;
            }
        } else {
            sym_name = parse_fragment();
            if (!ok) return fail();
        }

        if ((is_ctor || is_dtor) && !*p) return {};
        std::string cls_short;
        std::string scope = parse_scope(&cls_short);
        if (!ok) return fail();

        if (is_ctor) {
            std::string t;
            if (!dem_append(t, cls_short)) return fail();
            if (sym_name.rfind("`ctor'", 0) == 0 && !dem_append(t, sym_name.data() + 6, sym_name.size() - 6)) return fail();
            sym_name = std::move(t);
        } else if (is_dtor) {
            std::string t;
            if (!dem_append_ch(t, '~') || !dem_append(t, cls_short)) return fail();
            if (sym_name.rfind("`dtor'", 0) == 0 && !dem_append(t, sym_name.data() + 6, sym_name.size() - 6)) return fail();
            sym_name = std::move(t);
        }
        std::string full_name;
        if (scope.empty()) {
            full_name = std::move(sym_name);
        } else {
            if (!dem_append(full_name, scope) || !dem_append(full_name, "::", 2) || !dem_append(full_name, sym_name))
                return fail();
        }
        if (flags & UNDF_NAME_ONLY) return full_name;

        /* Storage / access class */
        if (!*p) {
            if (!prepend_qq(full_name)) return fail();
            return full_name;
        }
        char sc = *p++;
        /* Data members / globals: '0'..'4', '6', '7' */
        if (sc >= '0' && sc <= '4') {
            std::string prefix;
            if (sc <= '2') {
                if (!(flags & UNDF_NO_ACCESS_SPECIFIERS))
                    prefix += (sc == '0') ? "private: " : (sc == '1') ? "protected: " : "public: ";
                if (!(flags & UNDF_NO_MEMBER_TYPE))
                    prefix += "static ";
            }
            DType dt = parse_datatype();
            if (!ok) return fail();
            Quals dq;
            while (*p == 'E' || *p == 'F' || *p == 'I') {
                if (*p == 'E') dq.ptr64 = true;
                else if (*p == 'F') dq.unaligned = true;
                else if (*p == 'I') dq.restrict_ = true;
                p++;
            }
            if (*p == 'Q' || *p == 'R' || *p == 'S' || *p == 'T') {
                char mcv = *p++;
                dq.c = (mcv == 'R' || mcv == 'T');
                dq.v = (mcv == 'S' || mcv == 'T');
                (void)parse_scope();
                if (!ok) return fail();
                if (dq.c && !dem_add_space(dt.left, "const")) return fail();
                if (dq.v && !dem_add_space(dt.left, "volatile")) return fail();
                if (dq.ptr64 && !dem_add_space(dt.left, kw("__ptr64"))) return fail();
            } else if (*p >= 'A' && *p <= 'D') {
                char cv = *p++;
                dq.c = (cv == 'B' || cv == 'D');
                dq.v = (cv == 'C' || cv == 'D');
                if (dq.c && !dem_add_space(dt.left, "const")) return fail();
                if (dq.v && !dem_add_space(dt.left, "volatile")) return fail();
                if (dq.ptr64 && !dem_add_space(dt.left, kw("__ptr64"))) return fail();
            }
            std::string fmt = fmt_dt(dt, full_name);
            if (!ok || !dem_append(prefix, fmt)) return fail();
            return prefix;
        }
        if (sc == '6' || sc == '7') {
            /* vftable / vbtable */
            Quals vq;
            std::string prefix;
            if (parse_ext_and_cv(vq, false)) {
                if (vq.c) prefix += "const ";
                if (vq.v) prefix += "volatile ";
            }
            std::string fors;
            while (*p && *p != '@') {
                std::string f = parse_scope();
                if (!ok) return fail();
                if (!fors.empty() && !dem_append(fors, "s ", 2)) return fail();
                if (!dem_append_ch(fors, '`') || !dem_append(fors, f) || !dem_append_ch(fors, '\'')) return fail();
            }
            if (*p == '@') p++;
            if (!dem_append(prefix, full_name)) return fail();
            if (!fors.empty()) {
                if (!dem_append(prefix, "{for ", 5) || !dem_append(prefix, fors) || !dem_append_ch(prefix, '}'))
                    return fail();
            }
            return prefix;
        }

        /* Function / thunk */
        std::string access, mtype;
        bool has_this = false, is_thunk = false;
        if (sc == '$') {
            is_thunk = true;
            if (!*p) return fail();
            char tc = *p++;
            if (tc == 'B') {
                std::string off = parse_uint();
                if (!ok) return fail();
                if (*p == 'A') p++;
                if (!valid_cc(*p)) return fail();
                std::string cc = call_conv(*p++);
                std::string out = "[thunk]: ";
                if (!cc.empty() && (!dem_append(out, cc) || !dem_append_ch(out, ' '))) return fail();
                if (!dem_append(out, full_name) || !dem_append_ch(out, '{') ||
                    !dem_append(out, off) || !dem_append(out, ",{flat}}' }'"))
                    return fail();
                return out;
            }
            if (tc >= '0' && tc <= '5') {
                access = (tc <= '1') ? "private: " : (tc <= '3') ? "protected: " : "public: ";
                mtype = "virtual ";
                has_this = true;
                std::string n1 = parse_uint(), n2 = parse_uint();
                if (!ok) return fail();
                if (!dem_append(full_name, "`vtordisp{") || !dem_append(full_name, n1) ||
                    !dem_append_ch(full_name, ',') || !dem_append(full_name, n2) ||
                    !dem_append(full_name, "}' "))
                    return fail();
            } else if (tc == 'R' && *p >= '0' && *p <= '5') {
                char tc2 = *p++;
                access = (tc2 <= '1') ? "private: " : (tc2 <= '3') ? "protected: " : "public: ";
                mtype = "virtual ";
                has_this = true;
                std::string n1 = parse_uint(), n2 = parse_uint(), n3 = parse_uint(), n4 = parse_uint();
                if (!ok) return fail();
                if (!dem_append(full_name, "`vtordispex{") || !dem_append(full_name, n1) ||
                    !dem_append_ch(full_name, ',') || !dem_append(full_name, n2) ||
                    !dem_append_ch(full_name, ',') || !dem_append(full_name, n3) ||
                    !dem_append_ch(full_name, ',') || !dem_append(full_name, n4) ||
                    !dem_append(full_name, "}' "))
                    return fail();
            } else {
                return fail();
            }
        } else {
            switch (sc) {
            case 'A': case 'B': access = "private: "; has_this = true; break;
            case 'C': case 'D': access = "private: "; mtype = "static "; break;
            case 'E': case 'F': access = "private: "; mtype = "virtual "; has_this = true; break;
            case 'I': case 'J': access = "protected: "; has_this = true; break;
            case 'K': case 'L': access = "protected: "; mtype = "static "; break;
            case 'M': case 'N': access = "protected: "; mtype = "virtual "; has_this = true; break;
            case 'Q': case 'R': access = "public: "; has_this = true; break;
            case 'S': case 'T': access = "public: "; mtype = "static "; break;
            case 'U': case 'V': access = "public: "; mtype = "virtual "; has_this = true; break;
            case 'Y': case 'Z': break;
            default: return fail();
            }
        }

        Quals tq;
        if (has_this) {
            if (!parse_ext_and_cv(tq, true)) return fail();
        }
        std::string cc;
        bool bad_cc = false;
        if (valid_cc(*p)) {
            cc = call_conv(*p++);
        } else if (*p >= 'A' && *p <= 'Z') {
            p++;
            bad_cc = true;
        } else {
            return fail();
        }

        DType ret;
        bool has_ret = false;
        if (*p == '@') {
            p++;
        } else {
            has_ret = true;
            ret = parse_datatype();
            if (!ok) return fail();
        }
        std::string args = parse_arglist();
        if (bad_cc) {
            /* Invalid calling convention + truncated arglist at EOF still yields partial
             * access/return prefix on Win11 26100 (e.g. "?foo@@INVALID"). */
            if (has_ret && *p == '\0' && (!ok || truncated)) {
                ok = true;
                std::string partial;
                if (!(flags & UNDF_NO_ACCESS_SPECIFIERS) && !dem_append(partial, access)) return fail();
                if (!(flags & UNDF_NO_MEMBER_TYPE) && !dem_append(partial, mtype)) return fail();
                std::string rf = fmt_dt(ret);
                if (!ok || !dem_append(partial, rf) || !dem_append_ch(partial, ' ')) return fail();
                return partial;
            }
            return fail();
        }
        if (!ok) return fail();
        bool trunc_throw = false;
        if (*p == 'Z') p++;
        else if (!*p && truncated) trunc_throw = true;

        if (is_conv) {
            std::string op_conv, rf = fmt_dt(ret);
            if (!ok || !dem_append(op_conv, "operator") || !dem_append(op_conv, conv_targs) ||
                !dem_append_ch(op_conv, ' ') || !dem_append(op_conv, rf))
                return fail();
            if (!ret.left.empty() && ret.left.size() >= 5 && ret.left.compare(ret.left.size() - 5, 5, "const") == 0)
                if (!dem_append_ch(op_conv, ' ')) return fail();
            full_name.clear();
            if (scope.empty()) {
                full_name = std::move(op_conv);
            } else {
                if (!dem_append(full_name, scope) || !dem_append(full_name, "::", 2) || !dem_append(full_name, op_conv))
                    return fail();
            }
            has_ret = false;
        }

        std::string out = is_thunk ? "[thunk]:" : "";
        if (!(flags & UNDF_NO_ACCESS_SPECIFIERS) && !dem_append(out, access)) return fail();
        if (!(flags & UNDF_NO_MEMBER_TYPE) && !dem_append(out, mtype)) return fail();
        if (has_ret && !(flags & UNDF_NO_FUNCTION_RETURNS)) {
            if (ret.right.empty()) {
                if (!dem_append(out, ret.left)) return fail();
                if (!out.empty() && out.back() != ' ' && !dem_append_ch(out, ' ')) return fail();
                if (!cc.empty() && (!dem_append(out, cc) || !dem_append_ch(out, ' '))) return fail();
                if (!dem_append(out, full_name) || !dem_append_ch(out, '(') ||
                    !dem_append(out, args) || !dem_append_ch(out, ')'))
                    return fail();
                if (has_this && !dem_append(out, fmt_this_quals(tq))) return fail();
                if (trunc_throw && !dem_append(out, " throw( ?? )", 12)) return fail();
            } else {
                std::string inner = std::move(cc);
                if (!dem_add_space(inner, full_name) || !dem_append_ch(inner, '(') ||
                    !dem_append(inner, args) || !dem_append_ch(inner, ')'))
                    return fail();
                if (has_this && !dem_append(inner, fmt_this_quals(tq))) return fail();
                if (trunc_throw && !dem_append(inner, " throw( ?? )", 12)) return fail();
                if (!ret.left.empty() && ret.left.back() == '*') {
                    if (!dem_append(out, ret.left) || !dem_append(out, inner) || !dem_append(out, ret.right))
                        return fail();
                } else {
                    std::string rf = fmt_dt(ret, inner);
                    if (!ok || !dem_append(out, rf)) return fail();
                }
            }
        } else {
            if (!cc.empty() && (!dem_append(out, cc) || !dem_append_ch(out, ' '))) return fail();
            if (!dem_append(out, full_name) || !dem_append_ch(out, '(') ||
                !dem_append(out, args) || !dem_append_ch(out, ')'))
                return fail();
            if (has_this && !dem_append(out, fmt_this_quals(tq))) return fail();
            if (trunc_throw && !dem_append(out, " throw( ?? )", 12)) return fail();
        }
        return out;
    }
};

static bool undecorate_symbol(const char *mangled, unsigned flags, std::string &out)
{
    out.clear();
    if (!mangled) return true;
    if (!*mangled) return dem_append(out, " ?? ", 4);
    auto fallback = [&]() -> bool {
        out.clear();
        return dem_append(out, mangled, strlen(mangled));
    };
    if (flags & UNDF_NO_ARGUMENTS) {
        const char *s = (*mangled == '.') ? mangled + 1 : mangled;
        MsvcDemangler d{ s, flags };
        DType dt = d.parse_datatype();
        if (d.ok && *d.p == '\0' && dt.format_into(out)) return true;
        return fallback();
    }
    if (mangled[0] == '.') {
        std::string r = undecorate_type(mangled);
        out = std::move(r);
        return true;
    }
    if (mangled[0] != '?') return fallback();
    MsvcDemangler d{ mangled, flags };
    std::string r = d.demangle_symbol_inner();
    if (d.ok && (*d.p == '\0' || (flags & UNDF_NAME_ONLY))) {
        out = std::move(r);
        return true;
    }
    return fallback();
}
} // namespace

static CDECL char *tt___unDNameEx(char *buf, const char *mangled, int len, void *(CDECL *alloc)(size_t), void (CDECL *freef)(void *), void *getparam, unsigned flags)
{
    (void)freef; (void)getparam;
    if (!mangled) return nullptr;
    if (mangled[0] == '?' && mangled[1] == '\0') return nullptr;
    if (!buf) {
        if (!alloc || !tt_code_callable((const void *)alloc)) return nullptr;
        auto *box = new (std::nothrow) std::string();
        if (!box) return nullptr;
        struct BoxGuard { std::string *p; ~BoxGuard() { delete p; } } guard{ box };
        if (!undecorate_symbol(mangled, flags, *box) || box->size() == SIZE_MAX) return nullptr;
        {
            tt::UnwindUndo undo(box, [](void *p) { delete (std::string *)p; });
            if (tt_code_is_titania((const void *)alloc)) {
                buf = (char *)alloc(box->size() + 1);
            } else {
                tt::AppCall app;
                buf = (char *)alloc(box->size() + 1);
            }
        }
        if (!buf) return nullptr;
        if (!tt_poke_copy(buf, box->c_str(), box->size() + 1)) return nullptr;
        return buf;
    }
    if (len <= 0) return nullptr;
    std::string n;
    if (!undecorate_symbol(mangled, flags, n)) return nullptr;
    snprintf(buf, (size_t)len, "%s", n.c_str());
    return buf;
}
static CDECL char *tt___unDName(char *buf, const char *mangled, int len, void *(CDECL *alloc)(size_t), void (CDECL *freef)(void *), unsigned flags)
{ return tt___unDNameEx(buf, mangled, len, alloc, freef, nullptr, flags); }

/* ---- std::exception's data ---- */
struct exception_data { const char *what; bool do_free; };
static int8_t g_vcrt_hooks = -1;
static WINAPI __attribute__((noinline, cold)) bool vcrt_exc_copy_test_oom_cold(void)
{
    int8_t h = __atomic_load_n(&g_vcrt_hooks, __ATOMIC_RELAXED);
    if (h < 0) {
        const char *e = getenv("TITANIA_TEST_HOOKS");
        h = (e && !strcmp(e, "1")) ? 1 : 0;
        __atomic_store_n(&g_vcrt_hooks, h, __ATOMIC_RELAXED);
    }
    if (!h) return false;
    char b[4];
    static void *get_env_slot;
    auto get_env = (DWORD (WINAPI *)(const char *, char *, DWORD))tt_cached_builtin(&get_env_slot, "kernel32", "GetEnvironmentVariableA");
    return getenv("TITANIA_TEST_VCRT_OOM") != nullptr || (get_env && get_env("TITANIA_TEST_VCRT_OOM", b, sizeof b) != 0);
}
static CDECL void tt___std_exception_copy(const exception_data *src, exception_data *dst)
{
    if (!src || !dst) return;
    if (src->do_free && src->what) {
        bool fail_oom = __builtin_expect(__atomic_load_n(&g_vcrt_hooks, __ATOMIC_RELAXED) == 0, 1)
            ? false : vcrt_exc_copy_test_oom_cold();
        size_t n = strlen(src->what) + 1;
        char *s = __builtin_expect(fail_oom, 0) ? nullptr : (char *)TT_BUILTIN_CDECL("msvcrt", malloc, void *, size_t)(n);
        if (s) { memcpy(s, src->what, n); dst->what = s; dst->do_free = true; return; }
        dst->what = nullptr;
        dst->do_free = false;
        return;
    }
    dst->what = src->what;
    dst->do_free = false;
}
static CDECL void tt___std_exception_destroy(exception_data *d)
{
    if (!d) return;
    if (d->do_free) TT_BUILTIN_CDECL("msvcrt", free, void, void *)((void *)d->what);
    d->what = nullptr; d->do_free = false;
}
static CDECL void __attribute__((noreturn)) tt___std_terminate(void) { terminate_now(); }
typedef void (CDECL *unexpected_t)(void);
static unexpected_t unexpected_handler;
static CDECL unexpected_t tt_set_unexpected(unexpected_t h) { return __atomic_exchange_n(&unexpected_handler, h, __ATOMIC_ACQ_REL); }
static CDECL unexpected_t tt__get_unexpected(void) { return __atomic_load_n(&unexpected_handler, __ATOMIC_ACQUIRE); }
static CDECL void tt_unexpected(void)
{
    unexpected_t h = __atomic_load_n(&unexpected_handler, __ATOMIC_ACQUIRE);
    if (h && tt_code_callable((const void *)h)) { tt::AppCall app; h(); }
    terminate_now();
}
static void *winrt_oom_callback;
static CDECL void *tt__SetWinRTOutOfMemoryExceptionCallback(void *cb) { void *o = winrt_oom_callback; winrt_oom_callback = cb; return o; }
static CDECL void tt___telemetry_main_invoke_trigger(void *mod) { (void)mod; }
static CDECL void tt___telemetry_main_return_trigger(void *mod) { (void)mod; }

/* ---- loader wrappers vcruntime uses for itself ---- */
/* kernel32's exports as vcruntime140's imports reach them: a program's inline hooks there (and on kernelbase) run */
extern WINAPI void *tt_builtin_export_hookable(void **slot, const char *dll, const char *name);   /* loader.cpp */
#define VCRT_K32(name, ret, ...) ((ret (WINAPI *)(__VA_ARGS__))[] { static void *s_; return tt_builtin_export_hookable(&s_, "kernel32", #name); }())
static CDECL DWORD tt___vcrt_GetModuleFileNameW(HMODULE m, WCHAR *b, DWORD n) { return VCRT_K32(GetModuleFileNameW, DWORD, HMODULE, WCHAR *, DWORD)(m, b, n); }
static CDECL HMODULE tt___vcrt_GetModuleHandleW(const WCHAR *n) { return VCRT_K32(GetModuleHandleW, HMODULE, const WCHAR *)(n); }
static CDECL HMODULE tt___vcrt_LoadLibraryExW(const WCHAR *n, HANDLE f, DWORD fl) { return VCRT_K32(LoadLibraryExW, HMODULE, const WCHAR *, HANDLE, DWORD)(n, f, fl); }
static CDECL BOOL tt___vcrt_InitializeCriticalSectionEx(void *cs, DWORD spin, DWORD fl) { return VCRT_K32(InitializeCriticalSectionEx, BOOL, void *, DWORD, DWORD)(cs, spin, fl); }
#undef VCRT_K32

/* type_info's vftable (data export "??_7type_info@@6B@"): the RTTI descriptors of every MSVC program point at
 * it. One virtual function, the scalar deleting destructor, which frees the cached undecorated name. */
#ifdef __x86_64__
#define TI_THISCALL __attribute__((ms_abi))   /* bug: was SysV, called by programs with the Windows convention */
#else
#define TI_THISCALL __attribute__((thiscall))
#endif
/* type_info::~type_info (msvcrt's "??1type_info@@..." too): frees the undecorated name whichever name()
 * cached it -- __std_type_info_name (Titania's heap, listed for __std_type_info_destroy_list) or msvcrt's
 * ?name@type_info (src/msvcrt_eh32.cpp). One destructor for all of them (bug: msvcrt_eh32.cpp, msvcrt_extra.cpp
 * and this file each exported their own, each freeing with another allocator and leaving the others' lists) */
static TI_THISCALL void type_info_dtor(type_info_ *self)
{
    char *n = __atomic_exchange_n(&self->data.undecorated, (char *)nullptr, __ATOMIC_ACQ_REL);
    if (n) {
        bool owned = false;
        {
            tt::ScopedLock l(names_lock);
            owned = name_cache.erase(n) != 0;
        }
        if (owned) tt_heap_free(n);
    }
}
static TI_THISCALL void *type_info_deleting_dtor(type_info_ *self, unsigned flags)
{
    (void)flags;                                                   /* type_info objects are never heap objects */
    type_info_dtor(self);
    return self;
}
/* [0]: the locator (type_info is polymorphic itself; filled by src/msvcrt_cxx.cpp), [1]: the vftable proper; src/msvcrt_cxx.cpp's type descriptors point at it */
#ifdef __x86_64__
extern "C" { const void *tt_type_info_vtable[2] = { nullptr, (const void *)type_info_deleting_dtor }; }
#else
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
static const void **g_type_info_vtable_low;
extern "C" const void **tt_type_info_vtable_low(void)
{
    const void **cur = __atomic_load_n(&g_type_info_vtable_low, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    auto *p = static_cast<const void **>(tt_low_data_alloc(2 * sizeof(const void *), alignof(const void *)));
    if (!p) return nullptr;
    p[0] = nullptr;
    p[1] = (const void *)type_info_deleting_dtor;
    const void **expected = nullptr;
    if (!__atomic_compare_exchange_n(&g_type_info_vtable_low, &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return expected;
    return p;
}
#endif

/* msvcrt's type_info members: names compare without their leading '.', as Windows' */
static TI_THISCALL const char *ti_raw_name(const type_info_ *ti) { return ti->data.decorated; }
static TI_THISCALL const char *ti_name(type_info_ *ti) { return tt___std_type_info_name(&ti->data, nullptr); }
static TI_THISCALL int ti_eq(const type_info_ *a, const type_info_ *b) { return a == b || !strcmp(a->data.decorated + 1, b->data.decorated + 1); }
static TI_THISCALL int ti_ne(const type_info_ *a, const type_info_ *b) { return !ti_eq(a, b); }
/* msvcr80+'s type_info::_name_internal_method(__type_info_node *): name() with the module's list
 * (__type_info_node is 8-byte aligned on x64, not an SLIST_HEADER, so track in name_cache) */
static TI_THISCALL const char *ti_name_internal(type_info_ *ti, void *) { return tt___std_type_info_name(&ti->data, nullptr); }
static TI_THISCALL int ti_before(const type_info_ *a, const type_info_ *b) { return strcmp(a->data.decorated + 1, b->data.decorated + 1) < 0; }

TT_EXPORTS("msvcrt", vcruntime,
    TT_X(__RTtypeid), TT_X(__RTCastToVoid), TT_X(__RTDynamicCast), TT_X(__std_type_info_name), TT_X(__std_type_info_destroy_list),
    TT_X(__std_type_info_compare), TT_X(__std_type_info_hash), TT_X(__unDNameEx), TT_X(__unDName), TT_X(__std_exception_copy),
    TT_X(__std_exception_destroy), TT_X(__std_terminate), TT_X(set_unexpected), TT_X(_get_unexpected), TT_X(unexpected),
    { "?set_unexpected@@YAP6AXXZP6AXXZ@Z", (void *)tt_set_unexpected }, { "?unexpected@@YAXXZ", (void *)tt_unexpected },
    TT_X(_SetWinRTOutOfMemoryExceptionCallback), TT_X(__telemetry_main_invoke_trigger), TT_X(__telemetry_main_return_trigger),
    TT_X(__vcrt_GetModuleFileNameW), TT_X(__vcrt_GetModuleHandleW), TT_X(__vcrt_LoadLibraryExW), TT_X(__vcrt_InitializeCriticalSectionEx),
#ifdef __x86_64__
    { "??_7type_info@@6B@", (void *)&tt_type_info_vtable[1] },
    { "??1type_info@@UEAA@XZ", (void *)type_info_dtor },
    { "?raw_name@type_info@@QEBAPEBDXZ", (void *)ti_raw_name },
    { "?name@type_info@@QEBAPEBDXZ", (void *)ti_name },
    { "??8type_info@@QEBAHAEBV0@@Z", (void *)ti_eq },
    { "??9type_info@@QEBAHAEBV0@@Z", (void *)ti_ne },
    { "?before@type_info@@QEBAHAEBV1@@Z", (void *)ti_before },
    { "?_name_internal_method@type_info@@QEBAPEBDPEAU__type_info_node@@@Z", (void *)ti_name_internal }
#else
    { "??1type_info@@UAE@XZ", (void *)type_info_dtor },
    { "?raw_name@type_info@@QBEPBDXZ", (void *)ti_raw_name },
    { "?name@type_info@@QBEPBDXZ", (void *)ti_name },
    { "??8type_info@@QBEHABV0@@Z", (void *)ti_eq },
    { "??9type_info@@QBEHABV0@@Z", (void *)ti_ne },
    { "?before@type_info@@QBEHABV1@@Z", (void *)ti_before },
    { "?_name_internal_method@type_info@@QBEPBDPAU__type_info_node@@@Z", (void *)ti_name_internal }
#endif
)

#ifndef __x86_64__
static tt_export vcruntime_data_exp[1];
static tt_export_table vcruntime_data_tab = { "msvcrt", vcruntime_data_exp, 1, NULL };
__attribute__((constructor)) static void vcruntime_data_init(void)
{
    const void **vt = tt_type_info_vtable_low();
    if (!vt) return;
    vcruntime_data_exp[0] = { "??_7type_info@@6B@", (void *)&vt[1] };
    tt_register_exports(&vcruntime_data_tab);
}
#endif
