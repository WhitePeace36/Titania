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
#include "util/measured_copy.h"
#ifdef __x86_64__
#include "cxx_throw.h"
#define MEMBER WINAPI                              /* x64: members are ordinary functions, this in rcx */
#else
#define MEMBER __attribute__((thiscall))
#endif

namespace {

struct exc_obj { const void *vptr; const char *name; int do_free; };

/* msvcrt.dll's (and msvcr70/71's) exception classes, in the global namespace (the std:: ones were msvcr80-120's,
 * Microsoft's redistributables, which Titania has no builtin of) */
enum { K_EXC, K_CAST, K_TYPEID, K_NONRTTI, K_COUNT };
const char *const mangled_names[K_COUNT] = { ".?AVexception@@", ".?AVbad_cast@@", ".?AVbad_typeid@@", ".?AV__non_rtti_object@@" };
const int base_class[K_COUNT] = { -1, K_EXC, K_EXC, K_TYPEID };

void *crt_alloc(size_t n) { return tt_heap_alloc(n ? n : 1, false); }
void crt_free(void *p) { if (p) tt_heap_free(p); }

MEMBER void exc_dtor(exc_obj *e)
{
    if (e->do_free) crt_free((void *)e->name);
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

#ifdef __x86_64__
const void *vtables[K_COUNT][3];                   /* { locator, deleting destructor, what } */
const void *vptr(int k) { return &vtables[k][1]; }
#else
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
extern "C" const void **tt_type_info_vtable_low(void);   /* src/vcruntime.cpp */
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
struct CxxLowData {
    const void *vtables[K_COUNT][3];
    cls32 cls[K_COUNT];
    struct { td32 td; bcd32 bd; hier32 hier; const bcd32 *bases[1]; col32 col; } type_info_rtti;
};
CxxLowData *g_cxx_low = nullptr;
const void *vptr(int k) { return g_cxx_low ? &g_cxx_low->vtables[k][1] : nullptr; }
#endif

void init_obj(exc_obj *e, int k, const char *name, bool copy)
{
    e->vptr = vptr(k);
    e->name = name; e->do_free = 0;
    if (copy && name) {
        size_t n = strlen(name);
        char *s = (char *)crt_alloc(n + 1);
        if (s) { tt_copy_measured(s, name, n); e->name = s; e->do_free = 1; }
        else e->name = nullptr;
    }
}
void copy_obj(exc_obj *d, const exc_obj *s, int k)
{
    if (s->do_free) init_obj(d, k, s->name, true);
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
/* x64: image-relative RTTI (src/cxx_throw.h) (filled on first use, relative to Titania's ELF image) */
#define CLS(k) cxxthrow::rtti_class rtti_##k = { mangled_names[k], nullptr, sizeof(exc_obj), (void *)copy_ctor<k>, (void *)exc_dtor, vtables[k] };
CLS(K_EXC) CLS(K_CAST) CLS(K_TYPEID) CLS(K_NONRTTI)
cxxthrow::rtti_class *const classes[K_COUNT] = { &rtti_K_EXC, &rtti_K_CAST, &rtti_K_TYPEID, &rtti_K_NONRTTI };
extern "C" const void *tt_type_info_vtable[2];    /* src/vcruntime.cpp */
cxxthrow::rtti_class rtti_type_info = { ".?AVtype_info@@", nullptr, 2 * sizeof(void *), nullptr, nullptr, tt_type_info_vtable };
__attribute__((constructor)) void register_classes()
{
    cxxthrow::rtti_register(&rtti_type_info);
    for (int k = K_COUNT; k-- > 0;) {
        classes[k]->base = base_class[k] >= 0 ? classes[base_class[k]] : nullptr;
        vtables[k][1] = (const void *)exc_vdtor; vtables[k][2] = (const void *)exc_what;
        cxxthrow::rtti_register(classes[k]);
    }
}
inline void ensure_rtti() { cxxthrow::init(); }
#else
/* i386: descriptors + vftables in < 2 GiB tt_low_data_alloc storage, filled at startup */
tt_export msvcrt_cxx_data_exp[4];
tt_export_table msvcrt_cxx_data_tab = { "msvcrt", msvcrt_cxx_data_exp, 4, NULL };
__attribute__((constructor)) void register_classes()
{
    const void **ti_vt = tt_type_info_vtable_low();
    auto *low = static_cast<CxxLowData *>(tt_low_data_alloc(sizeof(CxxLowData), alignof(CxxLowData)));
    if (!ti_vt || !low) return;
    auto &ti = low->type_info_rtti;   /* type_info's own RTTI */
    ti.td = { &ti_vt[1], nullptr, ".?AVtype_info@@" };
    ti.bases[0] = &ti.bd;
    ti.bd = { &ti.td, 0, { 0, -1, 0 }, 0x40 /* BCD_HASPCHD */, &ti.hier };
    ti.hier = { 0, 0, 1, ti.bases };
    ti.col = { 0, 0, 0, &ti.td, &ti.hier };
    ti_vt[0] = &ti.col;
    for (int k = 0; k < K_COUNT; k++) {
        cls32 &c = low->cls[k];
        c.td = { &ti_vt[1], nullptr, {} };
        snprintf(c.td.mangled, sizeof c.td.mangled, "%s", mangled_names[k]);
        c.cti = { 0, &c.td, { 0, -1, 0 }, sizeof(exc_obj), nullptr };
        UINT n = 0;
        for (int b = k; b >= 0 && n < 4; b = base_class[b]) { c.bases[n] = &low->cls[b].bd; c.cta.info[n] = &low->cls[b].cti; n++; }
        c.bd = { &c.td, n - 1, { 0, -1, 0 }, 0x40 /* BCD_HASPCHD */, &c.hier };
        c.hier = { 0, 0, n, c.bases };
        c.cta.count = n;
        c.col = { 0, 0, 0, &c.td, &c.hier };
        c.ti = { 0, (const void *)exc_dtor, nullptr, &c.cta };
        low->vtables[k][0] = &c.col; low->vtables[k][1] = (const void *)exc_vdtor; low->vtables[k][2] = (const void *)exc_what;
    }
    low->cls[K_EXC].cti.copy_ctor = (const void *)copy_ctor<K_EXC>; low->cls[K_CAST].cti.copy_ctor = (const void *)copy_ctor<K_CAST>;
    low->cls[K_TYPEID].cti.copy_ctor = (const void *)copy_ctor<K_TYPEID>; low->cls[K_NONRTTI].cti.copy_ctor = (const void *)copy_ctor<K_NONRTTI>;
    __atomic_store_n(&g_cxx_low, low, __ATOMIC_RELEASE);
    msvcrt_cxx_data_exp[0] = { "??_7exception@@6B@",         (void *)&low->vtables[K_EXC][1] };
    msvcrt_cxx_data_exp[1] = { "??_7bad_cast@@6B@",          (void *)&low->vtables[K_CAST][1] };
    msvcrt_cxx_data_exp[2] = { "??_7bad_typeid@@6B@",        (void *)&low->vtables[K_TYPEID][1] };
    msvcrt_cxx_data_exp[3] = { "??_7__non_rtti_object@@6B@", (void *)&low->vtables[K_NONRTTI][1] };
    tt_register_exports(&msvcrt_cxx_data_tab);
}
inline void ensure_rtti() {}
#endif

/* ---- exported members (K: the class) ---- */
template <int K> MEMBER exc_obj *ctor_pp(exc_obj *e, const char *const *name) { ensure_rtti(); init_obj(e, K, name ? *name : nullptr, true); return e; }
template <int K> MEMBER exc_obj *ctor_noalloc(exc_obj *e, const char *const *name, int) { ensure_rtti(); init_obj(e, K, name ? *name : nullptr, false); return e; }
template <int K> MEMBER exc_obj *ctor_default(exc_obj *e) { ensure_rtti(); init_obj(e, K, nullptr, false); return e; }
template <int K> MEMBER exc_obj *ctor_p(exc_obj *e, const char *name) { ensure_rtti(); init_obj(e, K, name, true); return e; }
template <int K> MEMBER exc_obj *ctor_closure(exc_obj *e)                /* ??_F: the default constructor closure */
{
    ensure_rtti();
    init_obj(e, K, K == K_CAST ? "bad cast" : "bad typeid", true);
    return e;
}
template <int K> MEMBER exc_obj *copy_export(exc_obj *d, const exc_obj *s) { ensure_rtti(); return copy_ctor<K>(d, s); }
/* ---- operator new and handlers (the state lives in src/msvcrt.cpp) ---- */
typedef int (CDECL *new_handler_t)(size_t);
#define CRT_FN(name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "msvcrt", "" name); })
CDECL void *operator_new_dbg(size_t n, int, const char *, int)
{
    if constexpr (TT_64) return CRT_FN("??2@YAPEAX_K@Z", void *(CDECL *)(size_t))(n);
    else return CRT_FN("??2@YAPAXI@Z", void *(CDECL *)(size_t))(n);
}
/* std::set_new_handler in msvcrt.dll: only NULL can be set; it clears the handler and returns NULL */
CDECL void *std_set_new_handler(void *f) { (void)f; CRT_FN("_set_new_handler", new_handler_t (CDECL *)(new_handler_t))(nullptr); return nullptr; }

} // namespace

/* ---- the runtime's own throws (src/vcruntime.cpp) ---- */
enum { RT_TYPEID, RT_CAST, RT_NONRTTI };
static int rt_class(int what)
{
    static const int k[3] = { K_TYPEID, K_CAST, K_NONRTTI };
    return k[what];
}
#ifdef __x86_64__
#define BUILDER(name, k)                                                                                   \
    extern "C" WINAPI const cxxthrow::cxx_exception_type *name(void *obj, ULONG_PTR msg, ULONG_PTR)           \
    { init_obj((exc_obj *)obj, k, (const char *)msg, true); return &classes[k]->ti; }
BUILDER(build_typeid, K_TYPEID) BUILDER(build_cast, K_CAST) BUILDER(build_nonrtti, K_NONRTTI)
/* inside a guarded export: the throw happens when it returns to the program */
void tt_rt_throw(int what, const char *msg)
{
    static const cxxthrow::builder_t b[K_COUNT] = { nullptr, build_cast, build_typeid, build_nonrtti };
    cxxthrow::throw_later(b[rt_class(what)], (ULONG_PTR)msg, 0);
}
#else
extern "C" void tt_cxx_throw32(void *obj, const void *throw_info);   /* src/msvcrt_eh32.cpp */
void __attribute__((noreturn)) tt_rt_throw(int what, const char *msg)
{
    int k = rt_class(what);
    exc_obj obj;
    init_obj(&obj, k, msg, true);
    if (g_cxx_low) tt_cxx_throw32(&obj, &g_cxx_low->cls[k].ti);
    abort();
}
#endif

TT_EXPORTS("msvcrt", msvcrt_cxx,
#ifdef __x86_64__
    { "??0exception@@QEAA@AEBQEBD@Z", (void *)ctor_pp<K_EXC> },
    { "??0exception@@QEAA@AEBQEBDH@Z", (void *)ctor_noalloc<K_EXC> },
    { "??0exception@@QEAA@AEBV0@@Z", (void *)copy_export<K_EXC> },
    { "??0exception@@QEAA@XZ", (void *)ctor_default<K_EXC> },
    { "??1exception@@UEAA@XZ", (void *)exc_dtor },
    { "??4exception@@QEAAAEAV0@AEBV0@@Z", (void *)exc_assign },
    { "?what@exception@@UEBAPEBDXZ", (void *)exc_what },
    { "??_7exception@@6B@", (void *)&vtables[K_EXC][1] },
    { "??0bad_cast@@AEAA@PEBQEBD@Z", (void *)ctor_pp<K_CAST> },
    { "??0bad_cast@@QEAA@AEBQEBD@Z", (void *)ctor_pp<K_CAST> },
    { "??0bad_cast@@QEAA@AEBV0@@Z", (void *)copy_export<K_CAST> },
    { "??0bad_cast@@QEAA@PEBD@Z", (void *)ctor_p<K_CAST> },
    { "??1bad_cast@@UEAA@XZ", (void *)exc_dtor },
    { "??4bad_cast@@QEAAAEAV0@AEBV0@@Z", (void *)exc_assign },
    { "??_Fbad_cast@@QEAAXXZ", (void *)ctor_closure<K_CAST> },
    { "??_7bad_cast@@6B@", (void *)&vtables[K_CAST][1] },
    { "??0bad_typeid@@QEAA@AEBV0@@Z", (void *)copy_export<K_TYPEID> },
    { "??0bad_typeid@@QEAA@PEBD@Z", (void *)ctor_p<K_TYPEID> },
    { "??1bad_typeid@@UEAA@XZ", (void *)exc_dtor },
    { "??4bad_typeid@@QEAAAEAV0@AEBV0@@Z", (void *)exc_assign },
    { "??_Fbad_typeid@@QEAAXXZ", (void *)ctor_closure<K_TYPEID> },
    { "??_7bad_typeid@@6B@", (void *)&vtables[K_TYPEID][1] },
    { "??0__non_rtti_object@@QEAA@AEBV0@@Z", (void *)copy_export<K_NONRTTI> },
    { "??0__non_rtti_object@@QEAA@PEBD@Z", (void *)ctor_p<K_NONRTTI> },
    { "??1__non_rtti_object@@UEAA@XZ", (void *)exc_dtor },
    { "??4__non_rtti_object@@QEAAAEAV0@AEBV0@@Z", (void *)exc_assign },
    { "??_7__non_rtti_object@@6B@", (void *)&vtables[K_NONRTTI][1] },
    { "??2@YAPEAX_KHPEBDH@Z", (void *)operator_new_dbg },
    { "??_U@YAPEAX_KHPEBDH@Z", (void *)operator_new_dbg },
#else
    { "??0exception@@QAE@ABQBD@Z", (void *)ctor_pp<K_EXC> },
    { "??0exception@@QAE@ABQBDH@Z", (void *)ctor_noalloc<K_EXC> },
    { "??0exception@@QAE@ABV0@@Z", (void *)copy_export<K_EXC> },
    { "??0exception@@QAE@XZ", (void *)ctor_default<K_EXC> },
    { "??1exception@@UAE@XZ", (void *)exc_dtor },
    { "??4exception@@QAEAAV0@ABV0@@Z", (void *)exc_assign },
    { "?what@exception@@UBEPBDXZ", (void *)exc_what },
    { "??0bad_cast@@AAE@PBQBD@Z", (void *)ctor_pp<K_CAST> },
    { "??0bad_cast@@QAE@ABQBD@Z", (void *)ctor_pp<K_CAST> },
    { "??0bad_cast@@QAE@ABV0@@Z", (void *)copy_export<K_CAST> },
    { "??0bad_cast@@QAE@PBD@Z", (void *)ctor_p<K_CAST> },
    { "??1bad_cast@@UAE@XZ", (void *)exc_dtor },
    { "??4bad_cast@@QAEAAV0@ABV0@@Z", (void *)exc_assign },
    { "??_Fbad_cast@@QAEXXZ", (void *)ctor_closure<K_CAST> },
    { "??0bad_typeid@@QAE@ABV0@@Z", (void *)copy_export<K_TYPEID> },
    { "??0bad_typeid@@QAE@PBD@Z", (void *)ctor_p<K_TYPEID> },
    { "??1bad_typeid@@UAE@XZ", (void *)exc_dtor },
    { "??4bad_typeid@@QAEAAV0@ABV0@@Z", (void *)exc_assign },
    { "??_Fbad_typeid@@QAEXXZ", (void *)ctor_closure<K_TYPEID> },
    { "??0__non_rtti_object@@QAE@ABV0@@Z", (void *)copy_export<K_NONRTTI> },
    { "??0__non_rtti_object@@QAE@PBD@Z", (void *)ctor_p<K_NONRTTI> },
    { "??1__non_rtti_object@@UAE@XZ", (void *)exc_dtor },
    { "??4__non_rtti_object@@QAEAAV0@ABV0@@Z", (void *)exc_assign },
    { "??_Eexception@@UAEPAXI@Z", (void *)exc_vdtor }, { "??_Gexception@@UAEPAXI@Z", (void *)exc_sdtor },
    { "??_Ebad_cast@@UAEPAXI@Z", (void *)exc_vdtor }, { "??_Gbad_cast@@UAEPAXI@Z", (void *)exc_sdtor },
    { "??_Ebad_typeid@@UAEPAXI@Z", (void *)exc_vdtor }, { "??_Gbad_typeid@@UAEPAXI@Z", (void *)exc_sdtor },
    { "??_E__non_rtti_object@@UAEPAXI@Z", (void *)exc_vdtor }, { "??_G__non_rtti_object@@UAEPAXI@Z", (void *)exc_sdtor },
    { "??2@YAPAXIHPBDH@Z", (void *)operator_new_dbg },
    { "??_U@YAPAXIHPBDH@Z", (void *)operator_new_dbg },
#endif
    { "?set_new_handler@@YAP6AXXZP6AXXZ@Z", (void *)std_set_new_handler })
