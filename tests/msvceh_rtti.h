/* Shared by msvceh64.cpp and msvceh32.cpp (included after their CHECK, Guard and raii): the C++ runtime's
 * own throws (typeid of NULL, a failed dynamic_cast to a reference, an object without RTTI) and msvcrt.dll's
 * exception classes (src/msvcrt_cxx.cpp, src/vcruntime.cpp). The x64 program imports the RTTI helpers from
 * vcruntime140 (std:: classes), the x86 one from msvcrt.dll (global classes). */
extern "C" {
__declspec(dllimport) void *__stdcall GetProcAddress(void *, const char *);
__declspec(dllimport) void *__stdcall LoadLibraryA(const char *);
__declspec(dllimport) void *__stdcall VirtualAlloc(void *, decltype(sizeof 0), unsigned long, unsigned long);
int __cdecl strcmp(const char *, const char *);
void *__cdecl malloc(decltype(sizeof 0));
}
#ifdef _WIN64
#define MEMBER_CC
#define DEC(x64, x86) x64
#define RT_NS std::
#define TYPEID_NULL_MSG "Attempted a typeid of nullptr pointer!"
#else
extern "C" __declspec(dllimport) void *__stdcall GetModuleHandleA(const char *);
extern "C" int __cdecl __std_type_info_compare(const void *, const void *);
class type_info { public: virtual ~type_info(); private: mutable void *data; char name[1]; };
namespace std { using ::type_info; }
#define MEMBER_CC __thiscall
#define DEC(x64, x86) x86
#define RT_NS ::
#define TYPEID_NULL_MSG "Attempted a typeid of NULL pointer!"
#endif

/* the classes as the headers declare them (only caught by reference here) */
namespace std {
class exception { public: virtual ~exception(); virtual const char *what() const; private: const char *w_; bool f_; };
class bad_cast : public exception {};
class bad_typeid : public exception {};
class __non_rtti_object : public bad_typeid {};
}
class exception { public: virtual ~exception(); virtual const char *what() const; private: const char *w_; int f_; };
class bad_cast : public exception {};
class bad_typeid : public exception {};
class __non_rtti_object : public bad_typeid {};

struct Poly { virtual ~Poly() {} int x = 1; };
struct PolyD : Poly { int y = 2; };
static Poly *volatile null_poly;

/* objects whose vftable or locator lies in an unreadable page (stale pointers): __non_rtti_object, also
 * inside __try (bug: the process died with SIGSEGV) */
/* compilers treat typeid of a non-null object and pointer dynamic_casts as not throwing and set up no
 * catch around them, so the helpers are called through pointers here */
typedef const void *(__cdecl *rt_typeid_t)(void *);
typedef void *(__cdecl *rt_dyn_t)(void *, long, const void *, const void *, int);
static rt_typeid_t p_typeid, p_cast_void;
static rt_dyn_t p_dyn;
__declspec(noinline) static int typeid_of(Poly *p) { int r = 0; try { r = p_typeid(p) ? 1 : 5; } catch (RT_NS __non_rtti_object &e) { r = !strcmp(e.what(), "Access violation - no RTTI data!") ? 2 : 3; } catch (...) { r = 4; } return r; }
__declspec(noinline) static int dyn_of(Poly *p) { int r = 0; try { r = p_dyn(p, 0, &typeid(Poly), &typeid(PolyD), 0) ? 1 : 5; } catch (RT_NS __non_rtti_object &) { r = 2; } return r; }
__declspec(noinline) static int void_of(Poly *p) { int r = 0; try { r = p_cast_void(p) ? 1 : 5; } catch (RT_NS __non_rtti_object &) { r = 2; } return r; }
__declspec(noinline) static int typeid_seh(Poly *p) { int r = 0; __try { r = typeid_of(p); } __except (1) { r = 100; } return r; }
static void unreadable_rtti_tests(void)
{
#ifdef _WIN64
    void *rt = GetModuleHandleA("vcruntime140.dll");
#else
    void *rt = GetModuleHandleA("msvcrt.dll");
#endif
    p_typeid = (rt_typeid_t)GetProcAddress(rt, "__RTtypeid"); p_cast_void = (rt_typeid_t)GetProcAddress(rt, "__RTCastToVoid");
    p_dyn = (rt_dyn_t)GetProcAddress(rt, "__RTDynamicCast");
    char *na = (char *)VirtualAlloc(nullptr, 0x10000, 0x3000, 1 /* PAGE_NOACCESS */);
    CHECK(na != nullptr);
    if (!na) return;
    struct { void *vt; int x; } bad_vt = { na + 0x8000, 0 };            /* the vftable is unreadable */
    static void *vt_bad_col[2]; vt_bad_col[0] = na + 0x100;              /* the locator is unreadable */
    struct { void *vt; int x; } bad_col = { &vt_bad_col[1], 0 };
    struct { void *vt; int x; } *gone = (decltype(gone))(na + 0x40);     /* the object itself is gone */
    PolyD good;
    CHECK(typeid_of(&good) == 1 && dyn_of(&good) == 1 && void_of(&good) == 1);
    CHECK(typeid_of((Poly *)&bad_vt) == 2 && typeid_seh((Poly *)&bad_vt) == 2);
    CHECK(typeid_of((Poly *)&bad_col) == 2 && dyn_of((Poly *)&bad_col) == 2 && void_of((Poly *)&bad_col) == 2);
    CHECK(dyn_of((Poly *)&bad_vt) == 2 && void_of((Poly *)&bad_vt) == 2);
    CHECK(typeid_of((Poly *)gone) == 2 && dyn_of((Poly *)gone) == 2);
}

static void rtti_throw_tests(void)
{
    unreadable_rtti_tests();
    int r = 0;                                            /* bug: these terminated the process */
    try { Poly *np = null_poly; (void)typeid(*np); } catch (RT_NS bad_typeid &e) { r = !strcmp(e.what(), TYPEID_NULL_MSG); }
    CHECK(r == 1);
    r = 0;
    try { Poly *np = null_poly; (void)typeid(*np); } catch (RT_NS exception &e) { r = 1; (void)e; }
    CHECK(r == 1);
    Poly p; Poly &pr = p;
    r = 0; raii = 0;
    try { Guard g; PolyD &d = dynamic_cast<PolyD &>(pr); (void)d; r = -1; }
    catch (RT_NS bad_cast &e) { r = !strcmp(e.what(), "Bad dynamic_cast!"); }
    CHECK(r == 1 && raii == 1);
    CHECK(dynamic_cast<PolyD *>(&pr) == nullptr);         /* a pointer cast does not throw */
    PolyD pd; Poly &pdr = pd;
    CHECK(&dynamic_cast<PolyD &>(pdr) == &pd);
    /* an object without a vftable / without RTTI in its vftable */
    struct { void *vt; int x; } fake = { nullptr, 0 };
    r = 0;
    try { (void)typeid(*(Poly *)&fake); } catch (RT_NS __non_rtti_object &e) { r = !strcmp(e.what(), "Access violation - no RTTI data!"); }
    CHECK(r == 1);
    static void *vt_noloc[2] = { nullptr, nullptr };
    struct { void *vt; int x; } fake2 = { &vt_noloc[1], 0 };
    r = 0;
    try { (void)dynamic_cast<PolyD *>((Poly *)&fake2); } catch (RT_NS bad_typeid &e) { r = 1; (void)e; }
    CHECK(r == 1);
}

struct exc_layout { const void *vt; const char *name; int do_free; };
typedef exc_layout *(MEMBER_CC *ctor_pp_t)(exc_layout *, const char *const *);
typedef exc_layout *(MEMBER_CC *ctor_noalloc_t)(exc_layout *, const char *const *, int);
typedef exc_layout *(MEMBER_CC *ctor_p_t)(exc_layout *, const char *);
typedef exc_layout *(MEMBER_CC *ctor0_t)(exc_layout *);
typedef exc_layout *(MEMBER_CC *copy_t)(exc_layout *, const exc_layout *);
typedef void (MEMBER_CC *dtor_t)(exc_layout *);
typedef void *(MEMBER_CC *vdtor_t)(exc_layout *, unsigned);
typedef const char *(MEMBER_CC *what_t)(const exc_layout *);
typedef const char *(MEMBER_CC *ti_str_t)(const void *);
typedef int (MEMBER_CC *ti_cmp_t)(const void *, const void *);
typedef const void *(__cdecl *rttypeid_t)(void *);
typedef void *(__cdecl *rtcast_t)(void *, long, const void *, const void *, int);

static void class_export_tests(void)
{
    void *m = GetModuleHandleA("msvcrt.dll");
#define GP(t, n64, n32) ((t)GetProcAddress(m, DEC(n64, n32)))
    ctor_pp_t exc_ctor = GP(ctor_pp_t, "??0exception@@QEAA@AEBQEBD@Z", "??0exception@@QAE@ABQBD@Z");
    ctor_noalloc_t exc_noalloc = GP(ctor_noalloc_t, "??0exception@@QEAA@AEBQEBDH@Z", "??0exception@@QAE@ABQBDH@Z");
    copy_t exc_copy = GP(copy_t, "??0exception@@QEAA@AEBV0@@Z", "??0exception@@QAE@ABV0@@Z");
    ctor0_t exc_default = GP(ctor0_t, "??0exception@@QEAA@XZ", "??0exception@@QAE@XZ");
    dtor_t exc_dtor = GP(dtor_t, "??1exception@@UEAA@XZ", "??1exception@@UAE@XZ");
    copy_t exc_assign = GP(copy_t, "??4exception@@QEAAAEAV0@AEBV0@@Z", "??4exception@@QAEAAV0@ABV0@@Z");
    what_t exc_what = GP(what_t, "?what@exception@@UEBAPEBDXZ", "?what@exception@@UBEPBDXZ");
    ctor_p_t cast_ctor = GP(ctor_p_t, "??0bad_cast@@QEAA@PEBD@Z", "??0bad_cast@@QAE@PBD@Z");
    ctor_pp_t cast_ctor_pp = GP(ctor_pp_t, "??0bad_cast@@QEAA@AEBQEBD@Z", "??0bad_cast@@QAE@ABQBD@Z");
    ctor0_t cast_default = GP(ctor0_t, "??_Fbad_cast@@QEAAXXZ", "??_Fbad_cast@@QAEXXZ");
    copy_t cast_copy = GP(copy_t, "??0bad_cast@@QEAA@AEBV0@@Z", "??0bad_cast@@QAE@ABV0@@Z");
    ctor_p_t typeid_ctor = GP(ctor_p_t, "??0bad_typeid@@QEAA@PEBD@Z", "??0bad_typeid@@QAE@PBD@Z");
    ctor0_t typeid_default = GP(ctor0_t, "??_Fbad_typeid@@QEAAXXZ", "??_Fbad_typeid@@QAEXXZ");
    ctor_p_t nonrtti_ctor = GP(ctor_p_t, "??0__non_rtti_object@@QEAA@PEBD@Z", "??0__non_rtti_object@@QAE@PBD@Z");
    ti_str_t ti_raw = GP(ti_str_t, "?raw_name@type_info@@QEBAPEBDXZ", "?raw_name@type_info@@QBEPBDXZ");
    ti_str_t ti_name = GP(ti_str_t, "?name@type_info@@QEBAPEBDXZ", "?name@type_info@@QBEPBDXZ");
    ti_cmp_t ti_eq = GP(ti_cmp_t, "??8type_info@@QEBAHAEBV0@@Z", "??8type_info@@QBEHABV0@@Z");
    ti_cmp_t ti_ne = GP(ti_cmp_t, "??9type_info@@QEBAHAEBV0@@Z", "??9type_info@@QBEHABV0@@Z");
    ti_cmp_t ti_before = GP(ti_cmp_t, "?before@type_info@@QEBAHAEBV1@@Z", "?before@type_info@@QBEHABV1@@Z");
    const void *vt_exc = GetProcAddress(m, "??_7exception@@6B@"), *vt_cast = GetProcAddress(m, "??_7bad_cast@@6B@");
    const void *vt_typeid = GetProcAddress(m, "??_7bad_typeid@@6B@"), *vt_nonrtti = GetProcAddress(m, "??_7__non_rtti_object@@6B@");
    rttypeid_t rt_typeid = (rttypeid_t)GetProcAddress(m, "__RTtypeid");
    rtcast_t rt_cast = (rtcast_t)GetProcAddress(m, "__RTDynamicCast");
    CHECK(exc_ctor && exc_noalloc && exc_copy && exc_default && exc_dtor && exc_assign && exc_what && cast_ctor && cast_ctor_pp &&
          cast_default && cast_copy && typeid_ctor && typeid_default && nonrtti_ctor && ti_raw && ti_name && ti_eq && ti_ne && ti_before &&
          vt_exc && vt_cast && vt_typeid && vt_nonrtti && rt_typeid && rt_cast);
    if (!exc_ctor || !exc_noalloc || !exc_copy || !exc_default || !exc_dtor || !exc_assign || !exc_what || !cast_ctor || !cast_ctor_pp ||
        !cast_default || !cast_copy || !typeid_ctor || !typeid_default || !nonrtti_ctor || !ti_raw || !ti_name || !ti_eq || !ti_ne ||
        !ti_before || !vt_exc || !vt_cast || !vt_typeid || !vt_nonrtti || !rt_typeid || !rt_cast)
        return;

    const char *msg = "boom";
    exc_layout e, c, n, c2, d, z, b, f, t, nr;
    CHECK(exc_ctor(&e, &msg) == &e && e.vt == vt_exc && e.name != msg && !strcmp(e.name, "boom") && e.do_free == 1);   /* the string is copied */
    CHECK(exc_what(&e) == e.name && ((what_t *)e.vt)[1](&e) == e.name);                                              /* what() through the vftable */
    CHECK(exc_copy(&c, &e) == &c && c.vt == vt_exc && c.name != e.name && !strcmp(c.name, "boom") && c.do_free == 1);
    CHECK(exc_noalloc(&n, &msg, 1) == &n && n.name == msg && n.do_free == 0);                                       /* kept, not copied */
    CHECK(exc_copy(&c2, &n) == &c2 && c2.name == msg && c2.do_free == 0);                                            /* a borrowed string is shared */
    CHECK(exc_default(&d) == &d && d.vt == vt_exc && !d.name && !strcmp(exc_what(&d), "Unknown exception"));
    const char *nul = nullptr;
    CHECK(exc_ctor(&z, &nul) == &z && !z.name && z.do_free == 0 && !strcmp(exc_what(&z), "Unknown exception"));
    CHECK(cast_ctor(&b, "bc") == &b && b.vt == vt_cast && !strcmp(exc_what(&b), "bc") && b.do_free == 1);
    CHECK(cast_default(&f) == &f && f.vt == vt_cast && !strcmp(exc_what(&f), "bad cast"));
    CHECK(typeid_default(&t) == &t && t.vt == vt_typeid && !strcmp(exc_what(&t), "bad typeid"));
    CHECK(nonrtti_ctor(&nr, "nr") == &nr && nr.vt == vt_nonrtti && !strcmp(exc_what(&nr), "nr"));
    exc_layout b2;
    CHECK(cast_ctor_pp(&b2, &msg) == &b2 && b2.vt == vt_cast && b2.name != msg);
    exc_layout b3;
    CHECK(cast_copy(&b3, &b) == &b3 && b3.vt == vt_cast && !strcmp(b3.name, "bc") && b3.name != b.name);
    /* operator= copies the message and keeps the object's own vftable */
    CHECK(exc_assign(&b, &e) == &b && b.vt == vt_cast && !strcmp(b.name, "boom") && b.name != e.name && b.do_free == 1);
    const char *keep = e.name;
    CHECK(exc_assign(&e, &e) == &e && e.name == keep);    /* self-assignment */
    CHECK(exc_assign(&b, &n) == &b && b.name == msg && b.do_free == 0);

    /* RTTI of the runtime's objects */
    const void *ti_b = rt_typeid(&b), *ti_t = rt_typeid(&t), *ti_nr = rt_typeid(&nr);
    CHECK(ti_b && !strcmp(ti_raw(ti_b), ".?AVbad_cast@@") && !strcmp(ti_name(ti_b), "class bad_cast"));
    CHECK(ti_nr && !strcmp(ti_raw(ti_nr), ".?AV__non_rtti_object@@"));
    CHECK(ti_eq(ti_b, &typeid(::bad_cast)) && !ti_ne(ti_b, &typeid(::bad_cast)) && ti_ne(ti_b, ti_t) && ti_before(ti_b, ti_t));
    CHECK(rt_cast(&nr, 0, ti_nr, &typeid(::exception), 0) == &nr);        /* a base class */
    CHECK(rt_cast(&nr, 0, ti_nr, &typeid(::bad_typeid), 0) == &nr);
    CHECK(rt_cast(&b, 0, ti_b, &typeid(::bad_typeid), 0) == nullptr);     /* unrelated */

    /* msvcrt.dll throws its global classes */
    int r = 0;
    try { rt_cast(&b, 0, ti_b, &typeid(::bad_typeid), 1); r = -1; }
    catch (::bad_cast &x) { r = !strcmp(x.what(), "Bad dynamic_cast!"); }
    CHECK(r == 1);
    r = 0;
    try { rt_typeid(nullptr); r = -1; } catch (::exception &x) { r = !strcmp(x.what(), "Attempted a typeid of NULL pointer!"); }
    CHECK(r == 1);

    /* msvcr80+ export the same classes in namespace std (bug: none resolved) */
    void *m100 = LoadLibraryA("msvcr100.dll");
    ctor_pp_t sexc_ctor = (ctor_pp_t)GetProcAddress(m100, DEC("??0exception@std@@QEAA@AEBQEBD@Z", "??0exception@std@@QAE@ABQBD@Z"));
    copy_t sexc_copy = (copy_t)GetProcAddress(m100, DEC("??0exception@std@@QEAA@AEBV01@@Z", "??0exception@std@@QAE@ABV01@@Z"));
    copy_t sexc_assign = (copy_t)GetProcAddress(m100, DEC("??4exception@std@@QEAAAEAV01@AEBV01@@Z", "??4exception@std@@QAEAAV01@ABV01@@Z"));
    what_t sexc_what = (what_t)GetProcAddress(m100, DEC("?what@exception@std@@UEBAPEBDXZ", "?what@exception@std@@UBEPBDXZ"));
    dtor_t sexc_dtor = (dtor_t)GetProcAddress(m100, DEC("??1exception@std@@UEAA@XZ", "??1exception@std@@UAE@XZ"));
    ctor0_t scast_default = (ctor0_t)GetProcAddress(m100, DEC("??_Fbad_cast@std@@QEAAXXZ", "??_Fbad_cast@std@@QAEXXZ"));
    ti_str_t sname_internal = (ti_str_t)GetProcAddress(m100, DEC("?_name_internal_method@type_info@@QEBAPEBDPEAU__type_info_node@@@Z", "?_name_internal_method@type_info@@QBEPBDPAU__type_info_node@@@Z"));
    const void *svt_exc = GetProcAddress(m100, "??_7exception@std@@6B@"), *svt_cast = GetProcAddress(m100, "??_7bad_cast@std@@6B@");
    CHECK(m100 && sexc_ctor && sexc_copy && sexc_assign && sexc_what && sexc_dtor && scast_default && sname_internal && svt_exc && svt_cast);
    if (sexc_ctor && sexc_copy && sexc_assign && sexc_what && sexc_dtor && scast_default && sname_internal && svt_exc && svt_cast) {
        exc_layout se, sc, sf;
        CHECK(sexc_ctor(&se, &msg) == &se && se.vt == svt_exc && se.vt != vt_exc && !strcmp(sexc_what(&se), "boom") && se.name != msg);
        CHECK(sexc_copy(&sc, &se) == &sc && sc.vt == svt_exc && !strcmp(sc.name, "boom"));
        CHECK(scast_default(&sf) == &sf && sf.vt == svt_cast && !strcmp(sexc_what(&sf), "bad cast"));
        CHECK(sexc_assign(&sf, &se) == &sf && sf.vt == svt_cast && !strcmp(sf.name, "boom"));
        const void *ti_s = rt_typeid(&sf);
        CHECK(ti_s && !strcmp(ti_raw(ti_s), ".?AVbad_cast@std@@") && !strcmp(sname_internal(ti_s), "class std::bad_cast"));
        CHECK(rt_cast(&sf, 0, ti_s, &typeid(std::exception), 0) == &sf);   /* std::bad_cast is a std::exception */
        sexc_dtor(&se); sexc_dtor(&sc); sexc_dtor(&sf);
    }

    /* destructors: the deleting destructor frees a heap object */
    exc_layout *h = (exc_layout *)malloc(sizeof *h);
    CHECK(exc_ctor(h, &msg) == h);
    CHECK(((vdtor_t *)h->vt)[0](h, 1) == h);
    exc_dtor(&e); exc_dtor(&c); exc_dtor(&n); exc_dtor(&c2); exc_dtor(&d); exc_dtor(&z); exc_dtor(&b); exc_dtor(&f); exc_dtor(&t);
    exc_dtor(&nr); exc_dtor(&b2); exc_dtor(&b3);
#undef GP
}
