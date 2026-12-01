/*
 * vcruntime140 beyond exceptions (both architectures): RTTI (__RTtypeid, __RTDynamicCast,
 * __RTCastToVoid), the type_info helpers (__std_type_info_name/compare/hash/destroy_list) with an
 * undecorator for type names (also __unDName/__unDNameEx for type names), std::exception's data
 * (__std_exception_copy/destroy), __std_terminate, unexpected/set_unexpected, the __vcrt_* loader
 * wrappers and the telemetry hooks. vcruntime140(_1) are fallback builtins in the msvcrt group: a
 * copy shipped with the program wins.
 *
 * __RTDynamicCast honours the vfptr offset (vfdelta) that Wine ignores: the complete object is found
 * from the vtable at obj + vfdelta, so classes whose vfptr is not at offset 0 cast correctly.
 */
#include "titania.h"
#ifdef __x86_64__
#include "msvcp.h"
#endif
#include <mutex>
#include <string>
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

bool same_type(const type_info_ *a, const type_info_ *b) { return a == b || !strcmp(a->data.decorated, b->data.decorated); }

void __attribute__((noreturn)) terminate_now()
{
    auto t = (void (CDECL *)(void))tt_builtin_lookup("msvcrt", "terminate");
    if (t) t();
    abort();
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
        if (*p >= '0' && *p <= '9') { size_t i = (size_t)(*p++ - '0'); return i < names.size() ? names[i] : fail(); }
        if (p[0] == '?' && p[1] == '$') {          /* template: ?$name@args@ */
            p += 2;
            undecorator sub{ p };
            std::string name = sub.identifier();
            if (!sub.ok) return fail();
            std::string args;
            while (*sub.p && *sub.p != '@') { if (!args.empty()) args += ','; args += sub.type(); if (!sub.ok) return fail(); }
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
        std::string r(s, (size_t)(p - s));
        p++;
        return r;
    }
    std::string qualified()                        /* fragments innermost first, ended by '@' */
    {
        std::vector<std::string> parts;
        while (*p && *p != '@') { parts.push_back(fragment()); if (!ok) return ""; }
        if (*p != '@') return fail();
        p++;
        std::string r;
        for (size_t i = parts.size(); i-- > 0;) { r += parts[i]; if (i) r += "::"; }
        return r;
    }
    std::string type()
    {
        char c = *p++;
        switch (c) {
        case 'C': return "signed char"; case 'D': return "char"; case 'E': return "unsigned char"; case 'F': return "short";
        case 'G': return "unsigned short"; case 'H': return "int"; case 'I': return "unsigned int"; case 'J': return "long";
        case 'K': return "unsigned long"; case 'M': return "float"; case 'N': return "double"; case 'O': return "long double";
        case 'X': return "void";
        case '_': {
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

std::mutex names_lock;
struct cached_name { void *list; type_info_data *owner; char *name; };
std::vector<cached_name> name_cache;                          /* for __std_type_info_destroy_list */

} // namespace

/* ---- RTTI ----
 * Failures throw as on Windows: typeid of a NULL pointer bad_typeid, a failed dynamic_cast to a reference
 * bad_cast, an object without RTTI data __non_rtti_object (src/msvcrt_cxx.cpp). msvcrt.dll throws its
 * global-namespace classes, vcruntime140 and msvcr80+ the std:: ones (bug: all of them terminated the
 * process). On x64 the exports are guarded (msvcp.h): the throw is raised from the program's frame. */
#ifdef __x86_64__
void tt_rt_throw(bool std_ns, int what, const char *msg);
#else
void __attribute__((noreturn)) tt_rt_throw(bool std_ns, int what, const char *msg);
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
/* a type descriptor that can be compared: its first word and the start of its name are readable */
bool td_readable(const type_info_ *t)
{
    size_t w;
    return (ULONG_PTR)t >= 0x10000 && peek_word(t, &w) && peek_word(t->data.decorated, &w);
}
/* The RTTI of a vftable is static data in its module: once its whole walk (locator, type descriptor,
 * hierarchy, base descriptors and their type descriptors) was read safely, the vftable goes into a small
 * process-wide cache and later casts read it directly; only the object's own vfptr is read safely every
 * time (dynamic_cast stays at ~20 ns instead of ~45 with every read guarded). A module unloaded while
 * its vftables are cached is not detected. */
const void *rtti_validated[256];                  /* vftables whose RTTI walk was read safely (one word each: no torn pairs) */
bool validate_vftable(const void *vt, const col_t **colp)
{
    const void *cp; col_t c;
    if (!peek_ptr((const void *const *)vt - 1, &cp)) return false;
#ifdef __x86_64__
    if (!cp) { msvcp::init(); if (!peek_ptr((const void *const *)vt - 1, &cp)) return false; }   /* Titania's own classes: filled on first use */
#endif
    if (!peek(cp, &c)) return false;
    hierarchy_t h;
#ifdef __x86_64__
    ULONG_PTR base = (ULONG_PTR)cp - c.self;
    if (!td_readable(R<type_info_>(base, c.type_descriptor)) || !peek(R<hierarchy_t>(base, c.hierarchy), &h)) return false;
    const UINT *bases = R<UINT>(base, h.bases);
#else
    if (!td_readable(c.type_descriptor) || !peek(c.hierarchy, &h)) return false;
#endif
    if (h.count > 4096) return false;
    for (UINT i = 0; i < h.count; i++) {
        base_desc_t bd;
#ifdef __x86_64__
        UINT rv[2];
        if (!peek_bytes(bases + i, rv, sizeof(size_t)) || !peek(R<base_desc_t>(base, rv[0]), &bd) || !td_readable(R<type_info_>(base, bd.type_descriptor))) return false;
#else
        const void *bp;
        if (!peek_ptr(h.bases + i, &bp) || !peek(bp, &bd) || !td_readable(bd.type_descriptor)) return false;
#endif
    }
    *colp = (const col_t *)cp;
    return true;
}
/* the object's locator; NULL when the object has none or its RTTI cannot be read */
const col_t *locator_checked(const void *vfptr_at)
{
    const void *vt;
    if (!peek_ptr(vfptr_at, &vt) || (ULONG_PTR)vt < 0x10000) return nullptr;
    const void **slot = &rtti_validated[((ULONG_PTR)vt >> 3) & 255];
    if (__atomic_load_n(slot, __ATOMIC_RELAXED) == vt) return ((const col_t *const *)vt)[-1];
    const col_t *c;
    if (!validate_vftable(vt, &c)) return nullptr;
    __atomic_store_n(slot, vt, __ATOMIC_RELAXED);
    return c;
}
const type_info_ *col_type(const col_t *c)
{
#ifdef __x86_64__
    return R<type_info_>((ULONG_PTR)c - c->self, c->type_descriptor);
#else
    return c->type_descriptor;
#endif
}
/* this_pointer through a virtual base table, which lives in the object: read safely */
bool checked_this_pointer(const this_ptr_offsets *off, char *complete, void **out)
{
    char *p = complete;
    if (off->vbase_descr >= 0) {
        const void *vbt; int disp[2];
        if (!peek_ptr(p + off->vbase_descr, &vbt)) return false;
        if (!peek_bytes((const char *)vbt + off->vbase_offset, disp, sizeof(size_t) > sizeof(int) ? sizeof(size_t) : sizeof(int))) return false;
        p += off->vbase_descr + disp[0];
    }
    *out = p + off->this_offset;
    return true;
}
#ifdef __x86_64__
#define RT_FAIL(std_ns, what, msg, ret) do { tt_rt_throw(std_ns, what, msg); return ret; } while (0)
#else
#define RT_FAIL(std_ns, what, msg, ret) tt_rt_throw(std_ns, what, msg)
#endif
#define NONRTTI(STD, ret) RT_FAIL(STD, RT_NONRTTI, "Access violation - no RTTI data!", ret)
template <bool STD> WINAPI const type_info_ *rt_typeid(void *obj)
{
    if (!obj) RT_FAIL(STD, RT_TYPEID, STD ? "Attempted a typeid of nullptr pointer!" : "Attempted a typeid of NULL pointer!", nullptr);
    const col_t *c = locator_checked(obj);
    if (!c) NONRTTI(STD, nullptr);
    return col_type(c);
}
template <bool STD> WINAPI void *rt_cast_to_void(void *obj)
{
    if (!obj) return nullptr;
    const col_t *c = locator_checked(obj);
    if (!c) NONRTTI(STD, nullptr);
    return (char *)obj - c->offset;
}
template <bool STD> WINAPI void *rt_dynamic_cast(void *obj, int vfdelta, const type_info_ *src, const type_info_ *dst, BOOL is_ref)
{
    (void)src;
    if (!obj) return nullptr;
    char *vfp = (char *)obj + vfdelta;
    const col_t *c = locator_checked(vfp);
    if (!c) NONRTTI(STD, nullptr);
    char *complete = vfp - c->offset;
#ifdef __x86_64__
    ULONG_PTR base = (ULONG_PTR)c - c->self;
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
        void *r;
        if (!checked_this_pointer(&b->where, complete, &r)) NONRTTI(STD, nullptr);
        return r;
    }
    if (is_ref) RT_FAIL(STD, RT_CAST, "Bad dynamic_cast!", nullptr);
    return nullptr;
}
} // namespace
#ifdef __x86_64__
/* one or five arguments: the fifth (is_ref) is on the stack, copied into the impl's argument area */
#define RT_GUARD1(sym, impl) MSVCP_GUARDED(sym, impl)
#define RT_GUARD5(sym, impl)                                                                     \
    extern "C" WINAPI void sym(void);                                                            \
    __asm__(".text\n\t.globl " #sym "\n\t.type " #sym ",@function\n" #sym ":\n\t"               \
            "subq $0x38, %rsp\n\tmovq 0x60(%rsp), %rax\n\tmovq %rax, 0x20(%rsp)\n\t"              \
            "call " impl "\n\tmovq %rax, 0x28(%rsp)\n\t"                                        \
            "call tt_msvcp_take_pending\n\ttestq %rax, %rax\n\tjnz 1f\n\t"                       \
            "movq 0x28(%rsp), %rax\n\taddq $0x38, %rsp\n\tret\n"                                  \
            "1:\n\taddq $0x38, %rsp\n\tjmp tt_msvcp_throw_entry\n");
extern "C" WINAPI const type_info_ *tt_rt_typeid_m(void *o) { return rt_typeid<false>(o); }
extern "C" WINAPI const type_info_ *tt_rt_typeid_s(void *o) { return rt_typeid<true>(o); }
extern "C" WINAPI void *tt_rt_cast_to_void_m(void *o) { return rt_cast_to_void<false>(o); }
extern "C" WINAPI void *tt_rt_cast_to_void_s(void *o) { return rt_cast_to_void<true>(o); }
extern "C" WINAPI void *tt_rt_dynamic_cast_m(void *o, int d, const type_info_ *s, const type_info_ *t, BOOL r) { return rt_dynamic_cast<false>(o, d, s, t, r); }
extern "C" WINAPI void *tt_rt_dynamic_cast_s(void *o, int d, const type_info_ *s, const type_info_ *t, BOOL r) { return rt_dynamic_cast<true>(o, d, s, t, r); }
RT_GUARD1(tt___RTtypeid, tt_rt_typeid_m) RT_GUARD1(tt_std___RTtypeid, tt_rt_typeid_s)
RT_GUARD1(tt___RTCastToVoid, tt_rt_cast_to_void_m) RT_GUARD1(tt_std___RTCastToVoid, tt_rt_cast_to_void_s)
RT_GUARD5(tt___RTDynamicCast, "tt_rt_dynamic_cast_m") RT_GUARD5(tt_std___RTDynamicCast, "tt_rt_dynamic_cast_s")
#else
static CDECL const type_info_ *tt___RTtypeid(void *o) { return rt_typeid<false>(o); }
static CDECL const type_info_ *tt_std___RTtypeid(void *o) { return rt_typeid<true>(o); }
static CDECL void *tt___RTCastToVoid(void *o) { return rt_cast_to_void<false>(o); }
static CDECL void *tt_std___RTCastToVoid(void *o) { return rt_cast_to_void<true>(o); }
static CDECL void *tt___RTDynamicCast(void *o, int d, const type_info_ *s, const type_info_ *t, BOOL r) { return rt_dynamic_cast<false>(o, d, s, t, r); }
static CDECL void *tt_std___RTDynamicCast(void *o, int d, const type_info_ *s, const type_info_ *t, BOOL r) { return rt_dynamic_cast<true>(o, d, s, t, r); }
#endif

/* ---- type_info ---- */
static CDECL const char *tt___std_type_info_name(type_info_data *d, void *list)
{
    if (!d) return nullptr;
    char *cur = __atomic_load_n(&d->undecorated, __ATOMIC_ACQUIRE);
    if (cur) return cur;
    std::string n = undecorate_type(d->decorated);
    char *s = (char *)tt_heap_alloc(n.size() + 1, false);
    if (!s) return nullptr;
    memcpy(s, n.c_str(), n.size() + 1);
    char *expected = nullptr;
    if (!__atomic_compare_exchange_n(&d->undecorated, &expected, s, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { tt_heap_free(s); return expected; }
    std::lock_guard<std::mutex> l(names_lock);
    name_cache.push_back({ list, d, s });
    return s;
}
static CDECL void tt___std_type_info_destroy_list(void *list)
{
    std::lock_guard<std::mutex> l(names_lock);
    for (size_t i = 0; i < name_cache.size();)
        if (name_cache[i].list == list) {
            char *expected = name_cache[i].name;                           /* the type_info forgets the name it no longer owns */
            __atomic_compare_exchange_n(&name_cache[i].owner->undecorated, &expected, (char *)nullptr, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
            tt_heap_free(name_cache[i].name);
            name_cache.erase(name_cache.begin() + (long)i);
        } else i++;
}
static CDECL int tt___std_type_info_compare(const type_info_data *a, const type_info_data *b)
{
    if (a == b) return 0;
    return strcmp(a->decorated + 1, b->decorated + 1);
}
static CDECL size_t tt___std_type_info_hash(const type_info_data *d)
{
    /* FNV-1a over the decorated name without its leading '.', as the Microsoft runtime */
#ifdef __x86_64__
    uint64_t h = 0xcbf29ce484222325ull; const uint64_t prime = 0x100000001b3ull;
#else
    uint32_t h = 0x811c9dc5u; const uint32_t prime = 0x01000193u;
#endif
    for (const char *p = d->decorated + 1; *p; p++) { h ^= (unsigned char)*p; h *= prime; }
    return (size_t)h;
}
/* __unDName for type names; other symbols come back undecorated as given */
static CDECL char *tt___unDNameEx(char *buf, const char *mangled, int len, void *(CDECL *alloc)(size_t), void (CDECL *freef)(void *), void *getparam, unsigned flags)
{
    (void)freef; (void)getparam; (void)flags;
    if (!mangled) return nullptr;
    std::string n = undecorate_type(mangled);
    if (!buf) {
        if (!alloc) return nullptr;
        buf = (char *)alloc(n.size() + 1);
        if (!buf) return nullptr;
        len = (int)n.size() + 1;
    }
    if (len <= 0) return nullptr;
    snprintf(buf, (size_t)len, "%s", n.c_str());
    return buf;
}
static CDECL char *tt___unDName(char *buf, const char *mangled, int len, void *(CDECL *alloc)(size_t), void (CDECL *freef)(void *), unsigned flags)
{ return tt___unDNameEx(buf, mangled, len, alloc, freef, nullptr, flags); }

/* ---- std::exception's data ---- */
struct exception_data { const char *what; bool do_free; };
static CDECL void tt___std_exception_copy(const exception_data *src, exception_data *dst)
{
    if (!src || !dst) return;
    if (src->do_free && src->what) {
        size_t n = strlen(src->what) + 1;
        char *s = (char *)((void *(CDECL *)(size_t))tt_builtin_lookup("msvcrt", "malloc"))(n);
        if (s) { memcpy(s, src->what, n); dst->what = s; dst->do_free = true; return; }
    }
    dst->what = src->what;
    dst->do_free = false;
}
static CDECL void tt___std_exception_destroy(exception_data *d)
{
    if (!d) return;
    if (d->do_free) ((void (CDECL *)(void *))tt_builtin_lookup("msvcrt", "free"))((void *)d->what);
    d->what = nullptr; d->do_free = false;
}
static CDECL void __attribute__((noreturn)) tt___std_terminate(void) { terminate_now(); }
typedef void (CDECL *unexpected_t)(void);
static unexpected_t unexpected_handler;
static CDECL unexpected_t tt_set_unexpected(unexpected_t h) { unexpected_t o = unexpected_handler; unexpected_handler = h; return o; }
static CDECL unexpected_t tt__get_unexpected(void) { return unexpected_handler; }
static CDECL void tt_unexpected(void) { if (unexpected_handler) unexpected_handler(); terminate_now(); }
static void *winrt_oom_callback;
static CDECL void *tt__SetWinRTOutOfMemoryExceptionCallback(void *cb) { void *o = winrt_oom_callback; winrt_oom_callback = cb; return o; }
static CDECL void tt___telemetry_main_invoke_trigger(void *mod) { (void)mod; }
static CDECL void tt___telemetry_main_return_trigger(void *mod) { (void)mod; }

/* ---- loader wrappers vcruntime uses for itself ---- */
static CDECL DWORD tt___vcrt_GetModuleFileNameW(HMODULE m, WCHAR *b, DWORD n) { return ((DWORD (WINAPI *)(HMODULE, WCHAR *, DWORD))tt_builtin_lookup("kernel32", "GetModuleFileNameW"))(m, b, n); }
static CDECL HMODULE tt___vcrt_GetModuleHandleW(const WCHAR *n) { return ((HMODULE (WINAPI *)(const WCHAR *))tt_builtin_lookup("kernel32", "GetModuleHandleW"))(n); }
static CDECL HMODULE tt___vcrt_LoadLibraryExW(const WCHAR *n, HANDLE f, DWORD fl) { return ((HMODULE (WINAPI *)(const WCHAR *, HANDLE, DWORD))tt_builtin_lookup("kernel32", "LoadLibraryExW"))(n, f, fl); }
static CDECL BOOL tt___vcrt_InitializeCriticalSectionEx(void *cs, DWORD spin, DWORD fl) { return ((BOOL (WINAPI *)(void *, DWORD, DWORD))tt_builtin_lookup("kernel32", "InitializeCriticalSectionEx"))(cs, spin, fl); }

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
        std::lock_guard<std::mutex> l(names_lock);
        for (size_t i = 0; i < name_cache.size(); i++) if (name_cache[i].name == n) { name_cache.erase(name_cache.begin() + (long)i); break; }
        tt_heap_free(n);
    }
}
static TI_THISCALL void *type_info_deleting_dtor(type_info_ *self, unsigned flags)
{
    (void)flags;                                                   /* type_info objects are never heap objects */
    type_info_dtor(self);
    return self;
}
/* [0]: the (absent) locator, [1]: the vftable proper; src/msvcrt_cxx.cpp's type descriptors point at it */
extern "C" const void *const tt_type_info_vtable[2] = { nullptr, (const void *)type_info_deleting_dtor };

/* msvcrt's type_info members: names compare without their leading '.', as Windows' */
static TI_THISCALL const char *ti_raw_name(const type_info_ *ti) { return ti->data.decorated; }
static TI_THISCALL const char *ti_name(type_info_ *ti) { return tt___std_type_info_name(&ti->data, nullptr); }
static TI_THISCALL int ti_eq(const type_info_ *a, const type_info_ *b) { return a == b || !strcmp(a->data.decorated + 1, b->data.decorated + 1); }
static TI_THISCALL int ti_ne(const type_info_ *a, const type_info_ *b) { return !ti_eq(a, b); }
/* msvcr80+'s type_info::_name_internal_method(__type_info_node *): name() with the module's list */
static TI_THISCALL const char *ti_name_internal(type_info_ *ti, void *node) { return tt___std_type_info_name(&ti->data, node); }
static TI_THISCALL int ti_before(const type_info_ *a, const type_info_ *b) { return strcmp(a->data.decorated + 1, b->data.decorated + 1) < 0; }

TT_EXPORTS("msvcrt", vcruntime,
    TT_X(__RTtypeid), TT_X(__RTCastToVoid), TT_X(__RTDynamicCast), TT_X(__std_type_info_name), TT_X(__std_type_info_destroy_list),
    TT_X(__std_type_info_compare), TT_X(__std_type_info_hash), TT_X(__unDNameEx), TT_X(__unDName), TT_X(__std_exception_copy),
    TT_X(__std_exception_destroy), TT_X(__std_terminate), TT_X(set_unexpected), TT_X(_get_unexpected), TT_X(unexpected),
    { "?set_unexpected@@YAP6AXXZP6AXXZ@Z", (void *)tt_set_unexpected }, { "?unexpected@@YAXXZ", (void *)tt_unexpected },
    TT_X(_SetWinRTOutOfMemoryExceptionCallback), TT_X(__telemetry_main_invoke_trigger), TT_X(__telemetry_main_return_trigger),
    TT_X(__vcrt_GetModuleFileNameW), TT_X(__vcrt_GetModuleHandleW), TT_X(__vcrt_LoadLibraryExW), TT_X(__vcrt_InitializeCriticalSectionEx),
    { "??_7type_info@@6B@", (void *)&tt_type_info_vtable[1] }, { TT_64 ? "??1type_info@@UEAA@XZ" : "??1type_info@@UAE@XZ", (void *)type_info_dtor },
    { TT_64 ? "?raw_name@type_info@@QEBAPEBDXZ" : "?raw_name@type_info@@QBEPBDXZ", (void *)ti_raw_name },
    { TT_64 ? "?name@type_info@@QEBAPEBDXZ" : "?name@type_info@@QBEPBDXZ", (void *)ti_name },
    { TT_64 ? "??8type_info@@QEBAHAEBV0@@Z" : "??8type_info@@QBEHABV0@@Z", (void *)ti_eq },
    { TT_64 ? "??9type_info@@QEBAHAEBV0@@Z" : "??9type_info@@QBEHABV0@@Z", (void *)ti_ne },
    { TT_64 ? "?before@type_info@@QEBAHAEBV1@@Z" : "?before@type_info@@QBEHABV1@@Z", (void *)ti_before },
    { TT_64 ? "?_name_internal_method@type_info@@QEBAPEBDPEAU__type_info_node@@@Z" : "?_name_internal_method@type_info@@QBEPBDPAU__type_info_node@@@Z", (void *)ti_name_internal })
/* vcruntime140 and msvcr80+ throw the std:: classes */
#define STD_RTTI(dll, tag) TT_EXPORTS(dll, tag, { "__RTtypeid", (void *)tt_std___RTtypeid }, { "__RTCastToVoid", (void *)tt_std___RTCastToVoid }, \
                                      { "__RTDynamicCast", (void *)tt_std___RTDynamicCast })
STD_RTTI("vcruntime140", rtti_vcrt) STD_RTTI("msvcr80", rtti_80) STD_RTTI("msvcr90", rtti_90) STD_RTTI("msvcr100", rtti_100)
STD_RTTI("msvcr110", rtti_110) STD_RTTI("msvcr120", rtti_120)
