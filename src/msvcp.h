/*
 * Shared pieces of the builtin msvcp140 (x86-64 only): MSVC RTTI descriptors for the objects Titania
 * creates (exceptions, facets, streams), throwing MSVC C++ exceptions from builtin code, and the MSVC
 * std::string layout.
 *
 * Throwing from builtin code: Titania frames have no unwind information, so an exception raised in a
 * builtin function must start its stack walk in the PE frame that called the export. Exports that
 * always throw are tiny assembly entries (MSVCP_THROWER) that capture the caller's context and call
 * a builder, which constructs the exception object in the raising frame. Exports that throw only
 * sometimes are wrapped (MSVCP_GUARDED): the implementation asks for a throw with msvcp_throw_later()
 * and returns; the wrapper sees the request and raises with the caller's context.
 */
#pragma once
#ifdef __x86_64__
#include "titania.h"

namespace msvcp {

constexpr DWORD CXX_EXCEPTION = 0xE06D7363;
constexpr UINT CLASS_IS_SIMPLE_TYPE = 1, CLASS_HAS_VIRTUAL_BASE_CLASS = 4;

/* image-relative MSVC RTTI and throw descriptors (x64) */
struct rtti_type { const void *vtable; char *undecorated; char mangled[64]; };
struct this_ptr_offsets { int this_offset, vbase_descr, vbase_offset; };
struct cxx_type_info { UINT flags; UINT type_info; this_ptr_offsets offsets; UINT size; UINT copy_ctor; };
struct cxx_exception_type { UINT flags; UINT destructor; UINT custom_handler; UINT type_info_table; };
struct col_t { UINT signature; int offset; UINT cd_offset; UINT type_descriptor; UINT hierarchy; UINT self; };
struct hierarchy_t { UINT signature, attributes, count; UINT bases; };
struct base_desc_t { UINT type_descriptor, num_contained; this_ptr_offsets where; UINT attributes; UINT hierarchy; };

/* One class with single inheritance. Descriptors are filled on first use (msvcp_init): RVAs are
 * relative to Titania's own ELF image, which holds every descriptor. vtable (optional) is the
 * class's vftable array with the complete object locator in slot 0. */
struct rtti_class {
    const char *mangled;
    rtti_class *base;
    UINT size;
    void *copy_ctor, *dtor;
    const void **vtable;
    rtti_type td;
    cxx_type_info cti;
    base_desc_t bd;
    hierarchy_t hier; UINT bases[8];
    col_t col;
    struct { UINT count; UINT info[8]; } cta;
    cxx_exception_type ti;
    rtti_class *next;
};
void rtti_register(rtti_class *c);               /* from constructors: only links c into a list */
#define MSVCP_RTTI(c) __attribute__((constructor)) static void reg_##c(void) { msvcp::rtti_register(&c); }
#define MSVCP_RTTI_T(tag, c) __attribute__((constructor)) static void reg_##tag(void) { msvcp::rtti_register(&c); }

void init_slow();
extern int init_done;
static inline void init() { if (__builtin_expect(!__atomic_load_n(&init_done, __ATOMIC_ACQUIRE), 0)) init_slow(); }
ULONG_PTR image_base();

/* an object of class c (vtable set) */
inline const void *vptr_of(const rtti_class &c) { return &c.vtable[1]; }

/* ---- throwing ---- */
typedef const cxx_exception_type *(WINAPI *builder_t)(void *obj, ULONG_PTR a0, ULONG_PTR a1);
/* the builder fills obj (at most 256 bytes) and returns the throw descriptor */
#define MSVCP_THROWER(sym, builder)                                                              \
    extern "C" WINAPI void sym(void);                                                            \
    __asm__(".text\n\t.globl " #sym "\n\t.type " #sym ",@function\n" #sym ":\n\t"               \
            "leaq " #builder "(%rip), %rax\n\tjmp tt_msvcp_throw_entry\n");
/* sym calls impl (at most four register arguments); a throw requested during the call is raised
 * from sym's caller */
#define MSVCP_GUARDED(sym, impl)                                                                 \
    extern "C" WINAPI void sym(void);                                                            \
    __asm__(".text\n\t.globl " #sym "\n\t.type " #sym ",@function\n" #sym ":\n\t"               \
            "subq $0x28, %rsp\n\tcall " #impl "\n\tmovq %rax, 0x20(%rsp)\n\t"                    \
            "call tt_msvcp_take_pending\n\ttestq %rax, %rax\n\tjnz 1f\n\t"                       \
            "movq 0x20(%rsp), %rax\n\taddq $0x28, %rsp\n\tret\n"                                  \
            "1:\n\taddq $0x28, %rsp\n\tjmp tt_msvcp_throw_entry\n");
void throw_later(builder_t b, ULONG_PTR a0, ULONG_PTR a1);     /* inside a MSVCP_GUARDED call */
bool throw_pending();

/* exception objects (MSVC layouts) */
struct exception_obj { const void *vptr; const char *what; bool do_free; };
struct error_code { int value; const void *category; };
struct system_error_obj : exception_obj { error_code code; };
void exception_init(exception_obj *e, const rtti_class &c, const char *msg, bool copy);
/* the predefined error categories */
const void *generic_category();
const void *system_category();
const void *iostream_category();
extern rtti_class rtti_runtime_error, rtti_system_error, rtti_bad_cast;
/* builders for builtin code (with throw_later): a0 = message */
extern "C" WINAPI const cxx_exception_type *tt_msvcp_build_runtime_error(void *obj, ULONG_PTR msg, ULONG_PTR);
extern "C" WINAPI const cxx_exception_type *tt_msvcp_build_bad_cast(void *obj, ULONG_PTR msg, ULONG_PTR);
extern "C" WINAPI const cxx_exception_type *tt_msvcp_build_failure(void *obj, ULONG_PTR msg, ULONG_PTR);
extern "C" WINAPI const cxx_exception_type *tt_msvcp_build_rethrow(void *obj, ULONG_PTR, ULONG_PTR);

/* ---- MSVC std::basic_string (x64 release layout) ---- */
template <class C> struct basic_string {
    union { C buf[16 / sizeof(C)]; C *ptr; };
    size_t size, res;
    const C *data() const { return res >= 16 / sizeof(C) ? ptr : buf; }
};
void *string_alloc(size_t bytes);                    /* std::allocator's scheme (big blocks aligned, back pointer) */
void string_free(void *p, size_t bytes);
template <class C> void string_init(basic_string<C> *s, const C *p, size_t n)
{
    const size_t sso = 16 / sizeof(C) - 1;
    if (n <= sso) { s->res = sso; for (size_t i = 0; i < n; i++) s->buf[i] = p[i]; s->buf[n] = 0; }
    else {
        size_t cap = n | (16 / sizeof(C) - 1);
        s->ptr = (C *)string_alloc((cap + 1) * sizeof(C));
        for (size_t i = 0; i < n; i++) s->ptr[i] = p[i];
        s->ptr[n] = 0; s->res = cap;
    }
    s->size = n;
}
template <class C> void string_destroy(basic_string<C> *s)
{
    if (s->res >= 16 / sizeof(C)) string_free(s->ptr, (s->res + 1) * sizeof(C));
    s->res = 16 / sizeof(C) - 1; s->size = 0; s->buf[0] = 0;
}

/* builtin functions of other DLLs */
template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
/* ... looked up once: the export tables are fixed after startup. The slow path is a separate ms_abi
 * function, so exports using this do not spill xmm6-15 for a SysV call (docs/arch/process.md). */
WINAPI void *lookup_slow(void **slot, const char *dll, const char *name);
inline void *cached_api(void **slot, const char *dll, const char *name)
{
    void *f = __atomic_load_n(slot, __ATOMIC_RELAXED);
    return f ? f : lookup_slow(slot, dll, name);
}
#define MSVCP_API(dll, name, ...) ({ static void *slot_; (__VA_ARGS__)msvcp::cached_api(&slot_, dll, name); })
/* the _Lockit locks (0 locale, 2 stream, ...) */
struct locale_obj; struct facet;
facet *make_with_locinfo(const locale_obj *loc, facet *(*make)(const char *));
WINAPI void lockit_enter(int kind);
WINAPI void lockit_leave(int kind);

/* ---- decorated export names for the three character types of the STL ----
 * '#' stands for the element type: D (char), _W (wchar_t) or G (unsigned short), '%' for its int_type
 * (H for char, G for the others). Windows' wchar_t is
 * char16_t here; unsigned short is uint16_t, a distinct type with the same representation. */
template <size_t N> struct mpat {
    char s[N];
    constexpr mpat(const char (&p)[N]) { for (size_t i = 0; i < N; i++) s[i] = p[i]; }
};
template <mpat P, int K> struct mname {
    static constexpr size_t size() { size_t n = 0; for (char c : P.s) n += c == '#' && K == 1 ? 2 : 1; return n; }
    struct buf { char s[size()]; };
    static constexpr buf make()
    {
        buf b{}; size_t j = 0;
        for (char c : P.s) {
            if (c == '%') b.s[j++] = K == 0 ? 'H' : 'G';
            else if (c != '#') b.s[j++] = c;
            else if (K == 0) b.s[j++] = 'D';
            else if (K == 1) { b.s[j++] = '_'; b.s[j++] = 'W'; }
            else b.s[j++] = 'G';
        }
        return b;
    }
    static constexpr buf value = make();
};
#define MSVCP_N(pat, k) (msvcp::mname<pat, k>::value.s)
/* one export per character type, from the function template fn<C> */
#define MSVCP_X3(pat, fn) { MSVCP_N(pat, 0), (void *)fn<char> }, { MSVCP_N(pat, 1), (void *)fn<char16_t> }, { MSVCP_N(pat, 2), (void *)fn<uint16_t> }
#define MSVCP_X1(pat, fn) { MSVCP_N(pat, 0), (void *)fn }

template <class C> struct chars;
template <> struct chars<char> { typedef int int_type; static constexpr int eof = -1; static int to_int(char c) { return (unsigned char)c; } };
template <> struct chars<char16_t> { typedef uint16_t int_type; static constexpr uint16_t eof = 0xFFFF; static uint16_t to_int(char16_t c) { return c; } };
template <> struct chars<uint16_t> { typedef uint16_t int_type; static constexpr uint16_t eof = 0xFFFF; static uint16_t to_int(uint16_t c) { return c; } };
template <class C> using int_type = typename chars<C>::int_type;
template <class C> constexpr int kind_of() { return sizeof(C) == 1 ? 0 : __is_same(C, char16_t) ? 1 : 2; }

/* virtual calls on MSVC objects: the vftable pointer is at offset 0 of the subobject */
template <class R, class... A> inline R vcall(const void *obj, int slot, A... a)
{
    return ((R (WINAPI *)(const void *, A...))((*(void *const *const *)obj)[slot]))(obj, a...);
}

/* ---- locales (layouts of the Microsoft STL, x64) ---- */
template <class C> struct yarn { C *ptr; C nul; };
struct locinfo { int lock; yarn<char> days, months; yarn<char16_t> wdays, wmonths; yarn<char> oldname, newname; };
struct facet { const void *vptr; uint32_t refs; };
struct locimp : facet { facet **vec; size_t count; int catmask; bool xparent; yarn<char> name; };
struct locale_obj { void *pad; locimp *ptr; };                 /* two empty bases make the first 8 bytes */
struct locale_id { size_t id; };
struct ctypevec { uint32_t page; const short *table; int delfl; char16_t *name; };
struct cvtvec { uint32_t page, mbcurmax; int isclocale; unsigned char isleadbyte[32]; };
struct mbstate { uint32_t wchar; uint16_t byte, state; };
static_assert(sizeof(locinfo) == 104 && sizeof(locimp) == 56 && sizeof(locale_obj) == 16, "locale layouts");
enum { CAT_COLLATE = 1, CAT_CTYPE = 2, CAT_MONETARY = 3, CAT_NUMERIC = 4, CAT_TIME = 5, CAT_MESSAGES = 6 };
enum { M_COLLATE = 1, M_CTYPE = 2, M_MONETARY = 4, M_NUMERIC = 8, M_TIME = 0x10, M_MESSAGES = 0x20, M_ALL = 0x3f };

WINAPI size_t locale_id_index(locale_id *id);                 /* locale::id::operator size_t */
WINAPI locimp *global_locimp_get();                            /* locale::_Getgloballocale */
void facet_incref(facet *f);
void facet_decref_delete(facet *f);                           /* delete f->_Decref() */
locale_obj *locale_new_copy(const locale_obj *l);              /* new locale(*l) (ios_base's _Ploc) */
locale_obj *locale_new_global();                               /* new locale (the global one) */
void locale_destroy(locale_obj *l);                            /* ~locale() */
void locale_free(locale_obj *l);                               /* delete l */
void locale_copy(locale_obj *dst, const locale_obj *src);      /* placement copy construction */
void locale_assign(locale_obj *dst, const locale_obj *src);
/* use_facet<F>(*loc) for the STL's standard facets */
template <class C> const facet *use_ctype(const locale_obj *loc);
template <class C> const facet *use_numpunct(const locale_obj *loc);
template <class C> const facet *use_num_put(const locale_obj *loc);
template <class C> const facet *use_num_get(const locale_obj *loc);
template <class C> const facet *use_codecvt(const locale_obj *loc);
/* ctype<C> through the facet's virtual functions */
template <class C> C ctype_widen(const facet *ct, char c);
template <class C> char ctype_narrow(const facet *ct, C c, char dflt);
template <class C> bool ctype_is(const facet *ct, short mask, C c);

/* ---- streams ---- */
enum { F_SKIPWS = 1, F_UNITBUF = 2, F_UPPERCASE = 4, F_SHOWBASE = 8, F_SHOWPOINT = 0x10, F_SHOWPOS = 0x20, F_LEFT = 0x40,
       F_RIGHT = 0x80, F_INTERNAL = 0x100, F_DEC = 0x200, F_OCT = 0x400, F_HEX = 0x800, F_SCIENTIFIC = 0x1000, F_FIXED = 0x2000,
       F_BOOLALPHA = 0x4000, F_ADJUSTFIELD = 0x1c0, F_BASEFIELD = 0xe00, F_FLOATFIELD = 0x3000 };
enum { S_GOOD = 0, S_EOF = 1, S_FAIL = 2, S_BAD = 4, S_HARDFAIL = 0x10 };
struct ios_base_obj {
    const void *vptr;
    size_t stdstr;
    int state, except, fmtfl;
    int64_t prec, wide;
    void *arr, *calls;
    locale_obj *ploc;
};
static_assert(sizeof(ios_base_obj) == 72 && __builtin_offsetof(ios_base_obj, prec) == 32, "ios_base layout");
template <class C> struct streambuf_obj {
    const void *vptr;
    C *gfirst, *pfirst; C **igfirst, **ipfirst; C *gnext, *pnext; C **ignext, **ipnext;
    int gcount, pcount; int *igcount, *ipcount;
    locale_obj *ploc;
};
static_assert(sizeof(streambuf_obj<char>) == 104, "basic_streambuf layout");
/* basic_streambuf's vftable slots */
enum { SB_DTOR, SB_LOCK, SB_UNLOCK, SB_OVERFLOW, SB_PBACKFAIL, SB_SHOWMANYC, SB_UNDERFLOW, SB_UFLOW, SB_XSGETN, SB_XSPUTN,
       SB_SEEKOFF, SB_SEEKPOS, SB_SETBUF, SB_SYNC, SB_IMBUE };
template <class C> inline int_type<C> sb_sputc(streambuf_obj<C> *sb, C c)
{
    if (*sb->ipnext && *sb->ipcount > 0) { --*sb->ipcount; *(*sb->ipnext)++ = c; return chars<C>::to_int(c); }
    return vcall<int_type<C>>(sb, SB_OVERFLOW, chars<C>::to_int(c));
}
template <class C> inline int_type<C> sb_sgetc(streambuf_obj<C> *sb)
{
    if (*sb->ignext && *sb->igcount > 0) return chars<C>::to_int(**sb->ignext);
    return vcall<int_type<C>>(sb, SB_UNDERFLOW);
}
template <class C> inline int_type<C> sb_sbumpc(streambuf_obj<C> *sb)
{
    if (*sb->ignext && *sb->igcount > 0) { --*sb->igcount; return chars<C>::to_int(*(*sb->ignext)++); }
    return vcall<int_type<C>>(sb, SB_UFLOW);
}
template <class C> struct ostreambuf_iter { bool failed; streambuf_obj<C> *sb; };
template <class C> struct istreambuf_iter { streambuf_obj<C> *sb; bool got; C val; };
static_assert(sizeof(ostreambuf_iter<char>) == 16 && sizeof(istreambuf_iter<char16_t>) == 16, "stream iterators");

} // namespace msvcp
#endif
