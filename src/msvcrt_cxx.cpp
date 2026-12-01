/*
 * msvcrt.dll's C++ classes (both architectures): exception, bad_cast, bad_typeid and __non_rtti_object
 * with the members msvcrt exports (constructors, destructors, operator=, what, the vftables and the
 * i386 deleting destructors), and the RTTI and throw descriptors of these classes and of their std::
 * twins (vcruntime140 and msvcr80+ throw std::bad_cast etc.), so the runtime's own throws
 * (__RTtypeid on NULL, a failed dynamic_cast to a reference, an object without RTTI) are caught by
 * type like on Windows. Also the decorated new-handler exports (?_set_new_handler, ?set_new_handler,
 * ?_query_new_handler/_mode, ?_set_new_mode), the debug operator new and ?_set_se_translator.
 *
 * Layout (as Windows): { vftable, const char *name, int do_free }; the vftable has the complete object
 * locator in slot -1, then the deleting destructor and what(). The constructor that takes a string
 * copies it (do_free); exception(const char *const &, int) keeps the pointer; the copy constructor
 * copies an owned string and shares a borrowed one; operator= keeps the vftable.
 */
#include "titania.h"
#ifdef __x86_64__
#include "msvcp.h"
#define MEMBER WINAPI                              /* x64: members are ordinary functions, this in rcx */
#else
#define MEMBER __attribute__((thiscall))
#endif

namespace {

struct exc_obj { const void *vptr; const char *name; int do_free; };

enum { K_EXC, K_CAST, K_TYPEID, K_NONRTTI, K_STD_EXC, K_STD_CAST, K_STD_TYPEID, K_STD_NONRTTI, K_COUNT };
const char *const mangled_names[K_COUNT] = {
    ".?AVexception@@", ".?AVbad_cast@@", ".?AVbad_typeid@@", ".?AV__non_rtti_object@@",
    ".?AVexception@std@@", ".?AVbad_cast@std@@", ".?AVbad_typeid@std@@", ".?AV__non_rtti_object@std@@" };
const int base_class[K_COUNT] = { -1, K_EXC, K_EXC, K_TYPEID, -1, K_STD_EXC, K_STD_EXC, K_STD_TYPEID };

void *crt_alloc(size_t n) { return tt_heap_alloc(n ? n : 1, false); }
void crt_free(void *p) { if (p) tt_heap_free(p); }

MEMBER void exc_dtor(exc_obj *e)
{
    if (e->do_free & 0xFF) crt_free((void *)e->name);   /* low byte: the std:: classes keep a bool there */
}
/* the vector deleting destructor (vftable slot 0): flags 1 = free, 2 = an array with its count before it */
MEMBER void *exc_vdtor(exc_obj *e, unsigned flags)
{
    if (flags & 2) {
        INT_PTR *count = (INT_PTR *)e - 1;
        for (INT_PTR i = *count; i-- > 0;) exc_dtor(e + i);
        if (flags & 1) crt_free(count);
        return count;
    }
    exc_dtor(e);
    if (flags & 1) crt_free(e);
    return e;
}
#ifndef __x86_64__
MEMBER void *exc_sdtor(exc_obj *e, unsigned flags)    /* the scalar deleting destructor (i386 ??_G) */
{
    exc_dtor(e);
    if (flags & 1) crt_free(e);
    return e;
}
#endif
MEMBER const char *exc_what(const exc_obj *e) { return e->name ? e->name : "Unknown exception"; }

const void *vtables[K_COUNT][3];                   /* { locator, deleting destructor, what } */
const void *vptr(int k) { return &vtables[k][1]; }

void init_obj(exc_obj *e, int k, const char *name, bool copy)
{
    e->vptr = vptr(k);
    e->name = name; e->do_free = 0;
    if (copy && name) {
        size_t n = strlen(name) + 1;
        char *s = (char *)crt_alloc(n);
        if (s) { memcpy(s, name, n); e->name = s; e->do_free = 1; }
        else e->name = nullptr;
    }
}
void copy_obj(exc_obj *d, const exc_obj *s, int k)
{
    if (s->do_free & 0xFF) init_obj(d, k, s->name, true);
    else { d->vptr = vptr(k); d->name = s->name; d->do_free = 0; }
}
template <int K> MEMBER exc_obj *copy_ctor(exc_obj *d, const exc_obj *s) { copy_obj(d, s, K); return d; }
MEMBER exc_obj *exc_assign(exc_obj *d, const exc_obj *s)
{
    if (d == s) return d;
    const void *keep = d->vptr;
    exc_dtor(d);
    copy_obj(d, s, K_EXC);
    d->vptr = keep;
    return d;
}

#ifdef __x86_64__
/* x64: msvcp's image-relative RTTI (filled on first use, relative to Titania's ELF image) */
#define CLS(k) msvcp::rtti_class rtti_##k = { mangled_names[k], nullptr, sizeof(exc_obj), (void *)copy_ctor<k>, (void *)exc_dtor, vtables[k] };
CLS(K_EXC) CLS(K_CAST) CLS(K_TYPEID) CLS(K_NONRTTI) CLS(K_STD_EXC) CLS(K_STD_CAST) CLS(K_STD_TYPEID) CLS(K_STD_NONRTTI)
msvcp::rtti_class *const classes[K_COUNT] = { &rtti_K_EXC, &rtti_K_CAST, &rtti_K_TYPEID, &rtti_K_NONRTTI,
                                               &rtti_K_STD_EXC, &rtti_K_STD_CAST, &rtti_K_STD_TYPEID, &rtti_K_STD_NONRTTI };
__attribute__((constructor)) void register_classes()
{
    for (int k = K_COUNT; k-- > 0;) {
        classes[k]->base = base_class[k] >= 0 ? classes[base_class[k]] : nullptr;
        vtables[k][1] = (const void *)exc_vdtor; vtables[k][2] = (const void *)exc_what;
        msvcp::rtti_register(classes[k]);
    }
}
inline void ensure_rtti() { msvcp::init(); }
#else
/* i386: descriptors with absolute pointers, filled at startup */
struct td32 { const void *vtable; char *undecorated; char mangled[32]; };
struct offs32 { int this_offset, vbase_descr, vbase_offset; };
struct cti32 { UINT flags; const td32 *ti; offs32 off; UINT size; const void *copy_ctor; };
struct hier32;
struct bcd32 { const td32 *td; UINT contained; offs32 where; UINT attributes; const hier32 *hier; };
struct hier32 { UINT signature, attributes, count; const bcd32 *const *bases; };
struct col32 { UINT signature; int offset; UINT cd_offset; const td32 *td; const hier32 *hier; };
struct cta32 { UINT count; const cti32 *info[4]; };
struct throw32 { UINT flags; const void *dtor; const void *custom; const cta32 *cta; };
struct cls32 { td32 td; cti32 cti; bcd32 bd; hier32 hier; const bcd32 *bases[4]; col32 col; cta32 cta; throw32 ti; };
cls32 cls[K_COUNT];
extern "C" const void *const tt_type_info_vtable[2];    /* src/vcruntime.cpp */
__attribute__((constructor)) void register_classes()
{
    for (int k = 0; k < K_COUNT; k++) {
        cls32 &c = cls[k];
        c.td = { &tt_type_info_vtable[1], nullptr, {} };
        snprintf(c.td.mangled, sizeof c.td.mangled, "%s", mangled_names[k]);
        c.cti = { 0, &c.td, { 0, -1, 0 }, sizeof(exc_obj), nullptr };
        UINT n = 0;
        for (int b = k; b >= 0 && n < 4; b = base_class[b]) { c.bases[n] = &cls[b].bd; c.cta.info[n] = &cls[b].cti; n++; }
        c.bd = { &c.td, n - 1, { 0, -1, 0 }, 0x40 /* BCD_HASPCHD */, &c.hier };
        c.hier = { 0, 0, n, c.bases };
        c.cta.count = n;
        c.col = { 0, 0, 0, &c.td, &c.hier };
        c.ti = { 0, (const void *)exc_dtor, nullptr, &c.cta };
        vtables[k][0] = &c.col; vtables[k][1] = (const void *)exc_vdtor; vtables[k][2] = (const void *)exc_what;
    }
    cls[K_EXC].cti.copy_ctor = (const void *)copy_ctor<K_EXC>; cls[K_CAST].cti.copy_ctor = (const void *)copy_ctor<K_CAST>;
    cls[K_TYPEID].cti.copy_ctor = (const void *)copy_ctor<K_TYPEID>; cls[K_NONRTTI].cti.copy_ctor = (const void *)copy_ctor<K_NONRTTI>;
    cls[K_STD_EXC].cti.copy_ctor = (const void *)copy_ctor<K_STD_EXC>; cls[K_STD_CAST].cti.copy_ctor = (const void *)copy_ctor<K_STD_CAST>;
    cls[K_STD_TYPEID].cti.copy_ctor = (const void *)copy_ctor<K_STD_TYPEID>; cls[K_STD_NONRTTI].cti.copy_ctor = (const void *)copy_ctor<K_STD_NONRTTI>;
}
inline void ensure_rtti() {}
#endif

/* ---- exported members (K: the class; the global ones for msvcrt.dll, the std:: ones for msvcr80+) ---- */
template <int K> MEMBER exc_obj *ctor_pp(exc_obj *e, const char *const *name) { ensure_rtti(); init_obj(e, K, name ? *name : nullptr, true); return e; }
template <int K> MEMBER exc_obj *ctor_noalloc(exc_obj *e, const char *const *name, int) { ensure_rtti(); init_obj(e, K, name ? *name : nullptr, false); return e; }
template <int K> MEMBER exc_obj *ctor_default(exc_obj *e) { ensure_rtti(); init_obj(e, K, nullptr, false); return e; }
template <int K> MEMBER exc_obj *ctor_p(exc_obj *e, const char *name) { ensure_rtti(); init_obj(e, K, name, true); return e; }
template <int K> MEMBER exc_obj *ctor_closure(exc_obj *e)                /* ??_F: the default constructor closure */
{
    ensure_rtti();
    init_obj(e, K, K == K_CAST || K == K_STD_CAST ? "bad cast" : "bad typeid", true);
    return e;
}
template <int K> MEMBER exc_obj *copy_export(exc_obj *d, const exc_obj *s) { ensure_rtti(); return copy_ctor<K>(d, s); }
/* ---- operator new and handlers (the state lives in src/msvcrt.cpp) ---- */
typedef int (CDECL *new_handler_t)(size_t);
template <class F> F crt(const char *n) { return (F)tt_builtin_lookup("msvcrt", n); }
CDECL void *operator_new_dbg(size_t n, int, const char *, int) { return crt<void *(CDECL *)(size_t)>(TT_64 ? "??2@YAPEAX_K@Z" : "??2@YAPAXI@Z")(n); }
/* std::set_new_handler in msvcrt.dll: only NULL can be set; it clears the handler and returns NULL */
CDECL void *std_set_new_handler(void *f) { (void)f; crt<new_handler_t (CDECL *)(new_handler_t)>("_set_new_handler")(nullptr); return nullptr; }

} // namespace

/* ---- the runtime's own throws (src/vcruntime.cpp) ---- */
enum { RT_TYPEID, RT_CAST, RT_NONRTTI };
static int rt_class(bool std_ns, int what)
{
    static const int k[2][3] = { { K_TYPEID, K_CAST, K_NONRTTI }, { K_STD_TYPEID, K_STD_CAST, K_STD_NONRTTI } };
    return k[std_ns][what];
}
#ifdef __x86_64__
#define BUILDER(name, k)                                                                                   \
    extern "C" WINAPI const msvcp::cxx_exception_type *name(void *obj, ULONG_PTR msg, ULONG_PTR)           \
    { init_obj((exc_obj *)obj, k, (const char *)msg, true); return &classes[k]->ti; }
BUILDER(build_typeid, K_TYPEID) BUILDER(build_cast, K_CAST) BUILDER(build_nonrtti, K_NONRTTI)
BUILDER(build_std_typeid, K_STD_TYPEID) BUILDER(build_std_cast, K_STD_CAST) BUILDER(build_std_nonrtti, K_STD_NONRTTI)
/* inside a guarded export: the throw happens when it returns to the program */
void tt_rt_throw(bool std_ns, int what, const char *msg)
{
    static const msvcp::builder_t b[K_COUNT] = { nullptr, build_cast, build_typeid, build_nonrtti, nullptr, build_std_cast, build_std_typeid, build_std_nonrtti };
    msvcp::throw_later(b[rt_class(std_ns, what)], (ULONG_PTR)msg, 0);
}
#else
extern "C" void tt_cxx_throw32(void *obj, const void *throw_info);   /* src/msvcrt_eh32.cpp */
void __attribute__((noreturn)) tt_rt_throw(bool std_ns, int what, const char *msg)
{
    int k = rt_class(std_ns, what);
    exc_obj obj;
    init_obj(&obj, k, msg, true);
    tt_cxx_throw32(&obj, &cls[k].ti);
    abort();
}
#endif

#define M(x64, x86) (TT_64 ? x64 : x86)
/* one class family under a namespace: NS "" or "@std", BR the back reference of the class in its own
 * copy constructor ("0", or "01" inside std) */
#ifdef __x86_64__
#define DTORS32(NS, KE, KC, KT, KN)
#else
#define DTORS32(NS, KE, KC, KT, KN)                                                                              \
    { "??_Eexception" NS "@@UAEPAXI@Z", (void *)exc_vdtor }, { "??_Gexception" NS "@@UAEPAXI@Z", (void *)exc_sdtor },     \
    { "??_Ebad_cast" NS "@@UAEPAXI@Z", (void *)exc_vdtor }, { "??_Gbad_cast" NS "@@UAEPAXI@Z", (void *)exc_sdtor },       \
    { "??_Ebad_typeid" NS "@@UAEPAXI@Z", (void *)exc_vdtor }, { "??_Gbad_typeid" NS "@@UAEPAXI@Z", (void *)exc_sdtor },   \
    { "??_E__non_rtti_object" NS "@@UAEPAXI@Z", (void *)exc_vdtor }, { "??_G__non_rtti_object" NS "@@UAEPAXI@Z", (void *)exc_sdtor },
#endif
#define CLASS_EXPORTS(NS, BR, KE, KC, KT, KN)                                                                                         \
    { M("??0exception" NS "@@QEAA@AEBQEBD@Z", "??0exception" NS "@@QAE@ABQBD@Z"), (void *)ctor_pp<KE> },                              \
    { M("??0exception" NS "@@QEAA@AEBQEBDH@Z", "??0exception" NS "@@QAE@ABQBDH@Z"), (void *)ctor_noalloc<KE> },                       \
    { M("??0exception" NS "@@QEAA@AEBV" BR "@@Z", "??0exception" NS "@@QAE@ABV" BR "@@Z"), (void *)copy_export<KE> },                 \
    { M("??0exception" NS "@@QEAA@XZ", "??0exception" NS "@@QAE@XZ"), (void *)ctor_default<KE> },                                     \
    { M("??1exception" NS "@@UEAA@XZ", "??1exception" NS "@@UAE@XZ"), (void *)exc_dtor },                                             \
    { M("??4exception" NS "@@QEAAAEAV" BR "@AEBV" BR "@@Z", "??4exception" NS "@@QAEAAV" BR "@ABV" BR "@@Z"), (void *)exc_assign },   \
    { M("?what@exception" NS "@@UEBAPEBDXZ", "?what@exception" NS "@@UBEPBDXZ"), (void *)exc_what },                                  \
    { "??_7exception" NS "@@6B@", (void *)&vtables[KE][1] },                                                                          \
    { M("??0bad_cast" NS "@@AEAA@PEBQEBD@Z", "??0bad_cast" NS "@@AAE@PBQBD@Z"), (void *)ctor_pp<KC> },                                \
    { M("??0bad_cast" NS "@@QEAA@AEBQEBD@Z", "??0bad_cast" NS "@@QAE@ABQBD@Z"), (void *)ctor_pp<KC> },                                \
    { M("??0bad_cast" NS "@@QEAA@AEBV" BR "@@Z", "??0bad_cast" NS "@@QAE@ABV" BR "@@Z"), (void *)copy_export<KC> },                   \
    { M("??0bad_cast" NS "@@QEAA@PEBD@Z", "??0bad_cast" NS "@@QAE@PBD@Z"), (void *)ctor_p<KC> },                                      \
    { M("??1bad_cast" NS "@@UEAA@XZ", "??1bad_cast" NS "@@UAE@XZ"), (void *)exc_dtor },                                               \
    { M("??4bad_cast" NS "@@QEAAAEAV" BR "@AEBV" BR "@@Z", "??4bad_cast" NS "@@QAEAAV" BR "@ABV" BR "@@Z"), (void *)exc_assign },     \
    { M("??_Fbad_cast" NS "@@QEAAXXZ", "??_Fbad_cast" NS "@@QAEXXZ"), (void *)ctor_closure<KC> },                                     \
    { "??_7bad_cast" NS "@@6B@", (void *)&vtables[KC][1] },                                                                           \
    { M("??0bad_typeid" NS "@@QEAA@AEBV" BR "@@Z", "??0bad_typeid" NS "@@QAE@ABV" BR "@@Z"), (void *)copy_export<KT> },               \
    { M("??0bad_typeid" NS "@@QEAA@PEBD@Z", "??0bad_typeid" NS "@@QAE@PBD@Z"), (void *)ctor_p<KT> },                                  \
    { M("??1bad_typeid" NS "@@UEAA@XZ", "??1bad_typeid" NS "@@UAE@XZ"), (void *)exc_dtor },                                           \
    { M("??4bad_typeid" NS "@@QEAAAEAV" BR "@AEBV" BR "@@Z", "??4bad_typeid" NS "@@QAEAAV" BR "@ABV" BR "@@Z"), (void *)exc_assign }, \
    { M("??_Fbad_typeid" NS "@@QEAAXXZ", "??_Fbad_typeid" NS "@@QAEXXZ"), (void *)ctor_closure<KT> },                                 \
    { "??_7bad_typeid" NS "@@6B@", (void *)&vtables[KT][1] },                                                                         \
    { M("??0__non_rtti_object" NS "@@QEAA@AEBV" BR "@@Z", "??0__non_rtti_object" NS "@@QAE@ABV" BR "@@Z"), (void *)copy_export<KN> }, \
    { M("??0__non_rtti_object" NS "@@QEAA@PEBD@Z", "??0__non_rtti_object" NS "@@QAE@PBD@Z"), (void *)ctor_p<KN> },                    \
    { M("??1__non_rtti_object" NS "@@UEAA@XZ", "??1__non_rtti_object" NS "@@UAE@XZ"), (void *)exc_dtor },                             \
    { M("??4__non_rtti_object" NS "@@QEAAAEAV" BR "@AEBV" BR "@@Z", "??4__non_rtti_object" NS "@@QAEAAV" BR "@ABV" BR "@@Z"), (void *)exc_assign }, \
    { "??_7__non_rtti_object" NS "@@6B@", (void *)&vtables[KN][1] },                                                                  \
    DTORS32(NS, KE, KC, KT, KN)

TT_EXPORTS("msvcrt", msvcrt_cxx,
    CLASS_EXPORTS("", "0", K_EXC, K_CAST, K_TYPEID, K_NONRTTI)
    { M("??2@YAPEAX_KHPEBDH@Z", "??2@YAPAXIHPBDH@Z"), (void *)operator_new_dbg },
    { M("??_U@YAPEAX_KHPEBDH@Z", "??_U@YAPAXIHPBDH@Z"), (void *)operator_new_dbg },
    { "?set_new_handler@@YAP6AXXZP6AXXZ@Z", (void *)std_set_new_handler })
/* msvcr80 to msvcr120 have the classes in namespace std (bug: none of these resolved) */
#define STD_CLASSES(dll, tag) TT_EXPORTS(dll, tag, CLASS_EXPORTS("@std", "01", K_STD_EXC, K_STD_CAST, K_STD_TYPEID, K_STD_NONRTTI) \
                                                    { "?set_new_handler@@YAP6AXXZP6AXXZ@Z", (void *)std_set_new_handler })
STD_CLASSES("msvcr80", std_cxx_80) STD_CLASSES("msvcr90", std_cxx_90) STD_CLASSES("msvcr100", std_cxx_100)
STD_CLASSES("msvcr110", std_cxx_110) STD_CLASSES("msvcr120", std_cxx_120)
