/*
 * msvcp140's locales (x86-64): _Yarn, _Locinfo, locale::facet/_Facet_base/id, locale::_Locimp and the
 * global/classic locales, and the standard facets programs fetch with use_facet: ctype, codecvt,
 * numpunct, num_put and num_get, for char, wchar_t and unsigned short (Windows' wchar_t is char16_t
 * here). Also the C helpers of <xlocinfo.h> (_Getctype, _Getcvt, _Mbrtowc, _Wcrtomb, _Tolower, ...)
 * and msvcp140_codecvt_ids.
 *
 * The STL headers inline much of this (use_facet, locale's copy and destruction, ctype::is), so every
 * object has the layout the headers read: _Locimp's facet vector, ctype's _Ctypevec table, and so on.
 * Named locales work as in Microsoft's STL: _Locinfo switches the C runtime to the name (for its own
 * thread only, here) and the facets read the CRT's current locale. In "C", bytes map to U+0000..U+00FF
 * and case mapping is ASCII-only; a named locale converts UTF-8 (Titania's ANSI page), maps Unicode
 * case and collates linguistically. Wide classification is Unicode in both. Unknown names are "bad
 * locale names", which the headers turn into std::runtime_error.
 */
#ifdef __x86_64__
#include "msvcp.h"
#include "codepage.h"
#include <string>
/* include/crt_locale.h (its CRT_LC_* names clash with this file's) */
int crt_mb_char(unsigned cp, const char *s, size_t n, WCHAR *w);
int crt_wc_char(unsigned cp, WCHAR c, char *out);
std::u16string crt_to_wide(unsigned cp, const char *s, size_t n);
#include "nls.h"
#include <errno.h>
#include <math.h>
#include <stdlib.h>
#include <string>

using namespace msvcp;

namespace {
void *crt_malloc(size_t n) { return tt_heap_alloc(n ? n : 1, false); }
void crt_free(void *p) { tt_heap_free(p); }
template <class T> T *crt_new() { return (T *)tt_heap_alloc(sizeof(T), true); }
inline void lock_locale() { lockit_enter(0); }
inline void unlock_locale() { lockit_leave(0); }
template <class C> size_t slen(const C *s) { size_t n = 0; while (s[n]) n++; return n; }
WINAPI void purecall_(void) { tt_log("msvcp140: pure virtual function call\n"); abort(); }
}

/* ------------------------------------------------------------------ _Yarn */
template <class C> static WINAPI void yarn_tidy(yarn<C> *y) { if (y->ptr) crt_free(y->ptr); y->ptr = nullptr; }
template <class C> static WINAPI yarn<C> *yarn_assign_str(yarn<C> *y, const C *s)
{
    if (y->ptr == s && s) return y;
    yarn_tidy(y);
    if (s) {
        size_t n = (slen(s) + 1) * sizeof(C);
        y->ptr = (C *)crt_malloc(n);
        if (y->ptr) memcpy(y->ptr, s, n);
    }
    return y;
}
template <class C> static WINAPI yarn<C> *yarn_ctor(yarn<C> *y) { y->ptr = nullptr; y->nul = 0; return y; }
template <class C> static WINAPI yarn<C> *yarn_ctor_str(yarn<C> *y, const C *s) { yarn_ctor(y); return yarn_assign_str(y, s); }
template <class C> static WINAPI yarn<C> *yarn_copy(yarn<C> *y, const yarn<C> *o) { yarn_ctor(y); return yarn_assign_str(y, o->ptr); }
template <class C> static WINAPI yarn<C> *yarn_assign(yarn<C> *y, const yarn<C> *o) { return yarn_assign_str(y, o->ptr); }
template <class C> static WINAPI void yarn_dtor(yarn<C> *y) { yarn_tidy(y); }
template <class C> static WINAPI const C *yarn_c_str(const yarn<C> *y) { return y->ptr ? y->ptr : &y->nul; }
template <class C> static WINAPI bool yarn_empty(const yarn<C> *y) { return !y->ptr; }

/* ------------------------------------------------------------------ the C helpers */
/* They describe the C runtime's current locale, which _Locinfo switches to the locale being built
 * (as Microsoft's STL does): the "C" locale's tables and conversions, or a named locale's code page,
 * Unicode case mapping and linguistic collation (CompareString on the locale's name). */
namespace {
/* Windows' "C" locale classification for bytes (_pctype) */
const short *c_table() { return (const short *)MSVCP_API("msvcrt", "__pctype_func", const WORD *(CDECL *)(void))(); }
constexpr int WEOF_ = 0xFFFF;
constexpr int CRT_LC_COLLATE = 1, CRT_LC_CTYPE = 2, CRT_LC_TIME = 5;
const char16_t *crt_locale_name(int cat) { return MSVCP_API("msvcrt", "___lc_locale_name_func", char16_t **(CDECL *)(void))()[cat]; }
unsigned crt_codepage() { return MSVCP_API("msvcrt", "___lc_codepage_func", unsigned (CDECL *)(void))(); }
char16_t *wdup(const char16_t *s)
{
    if (!s) return nullptr;
    size_t n = slen(s) + 1;
    char16_t *d = (char16_t *)crt_malloc(n * sizeof(char16_t));
    if (d) memcpy(d, s, n * sizeof(char16_t));
    return d;
}
const tt_nls_locale *nls_of(const char16_t *name) { return name ? tt_nls_from_name((const WCHAR *)name) : nullptr; }
}
struct collvec { uint32_t page; char16_t *name; };
static WINAPI ctypevec *tt_Getctype(ctypevec *ret)
{
    ret->page = crt_codepage();
    ret->name = wdup(crt_locale_name(CRT_LC_CTYPE));
    short *t = (short *)crt_malloc(256 * sizeof(short));
    if (t) { memcpy(t, c_table(), 256 * sizeof(short)); ret->table = t; ret->delfl = 1; }
    else { ret->table = c_table(); ret->delfl = 0; }
    return ret;
}
static WINAPI cvtvec *tt_Getcvt(cvtvec *ret)
{
    memset(ret, 0, sizeof *ret);
    const char16_t *name = crt_locale_name(CRT_LC_CTYPE);
    ret->isclocale = !name;
    ret->page = name ? crt_codepage() : 0;
    ret->mbcurmax = name ? (uint32_t)MSVCP_API("msvcrt", "___mb_cur_max_func", int (CDECL *)(void))() : 1;
    if (name && ret->page == 65001) for (int b = 0xC2; b <= 0xF4; b++) ret->isleadbyte[b >> 3] |= (unsigned char)(1 << (b & 7));
    return ret;
}
static WINAPI collvec *tt_Getcoll(collvec *ret)
{
    ret->page = MSVCP_API("msvcrt", "___lc_collate_cp_func", unsigned (CDECL *)(void))();
    ret->name = wdup(crt_locale_name(CRT_LC_COLLATE));
    return ret;
}
/* time_base::dateorder from the LC_TIME locale's long date (LOCALE_ILDATE): mdy in "C" */
static WINAPI int tt_Getdateorder(void)
{
    const tt_nls_locale *l = nls_of(crt_locale_name(CRT_LC_TIME));
    if (!l) return 2;
    WCHAR v = tt_nls_str(l, 0x22)[0];
    return v == '1' ? 1 /* dmy */ : v == '2' ? 3 /* ymd */ : 2 /* mdy */;
}
static WINAPI int tt_Tolower(int c, const ctypevec *) { return c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c; }
static WINAPI int tt_Toupper(int c, const ctypevec *) { return c >= 'a' && c <= 'z' ? c - 'a' + 'A' : c; }
/* ASCII only in "C", Unicode in a named locale */
static char16_t wide_case(char16_t c, bool upper, const ctypevec *ct)
{
    if (c < 0x80 || !ct || !ct->name) {
        if (upper) return c >= 'a' && c <= 'z' ? (char16_t)(c - 'a' + 'A') : c;
        return c >= 'A' && c <= 'Z' ? (char16_t)(c - 'A' + 'a') : c;
    }
    WCHAR in = c, out = c;
    tt_nls_case(nullptr, upper, &in, 1, &out, 1);
    return (char16_t)out;
}
static WINAPI char16_t tt_Towlower(char16_t c, const ctypevec *ct) { return wide_case(c, false, ct); }
static WINAPI char16_t tt_Towupper(char16_t c, const ctypevec *ct) { return wide_case(c, true, ct); }
/* wide classification is Unicode (iswctype) */
static WINAPI short tt_Getwctype(char16_t c, const ctypevec *)
{
    auto isw = MSVCP_API("msvcrt", "iswctype", int (CDECL *)(char16_t, WORD));
    return (short)isw(c, 0x1ff);
}
static WINAPI const char16_t *tt_Getwctypes(const char16_t *first, const char16_t *last, short *dest, const ctypevec *cv)
{
    for (; first < last; first++) *dest++ = tt_Getwctype(*first, cv);
    return first;
}
static int *crt_errno_ptr() { return MSVCP_API("msvcrt", "_errno", int *(CDECL *)(void))(); }
/* bytes are code points U+0000..U+00FF in the "C" locale; a named one's code page (a lead byte waits in
 * the state; bug: Latin-1) or UTF-8 (state across calls) */
static WINAPI int tt_Mbrtowc(char16_t *dst, const char *src, size_t n, mbstate *st, const cvtvec *cv)
{
    if (!src) { if (st) st->state = 0; return 0; }
    if (!n) return -2;
    if (cv && !cv->isclocale && cv->page != 65001 && tt_cp_find(cv->page)) {
        WCHAR w; int l;
        if (st && st->state) {
            char b[2] = { (char)st->wchar, src[0] };
            st->state = 0;
            if (crt_mb_char(cv->page, b, 2, &w) != 2) { *crt_errno_ptr() = 42; return -1; }
            if (dst) *dst = w;
            return 1;
        }
        l = crt_mb_char(cv->page, src, n, &w);
        if (l == -2) { if (st) { st->wchar = (unsigned char)src[0]; st->state = 1; } return -2; }
        if (l < 0) { *crt_errno_ptr() = 42; return -1; }
        if (dst) *dst = w;
        return l;
    }
    if (!cv || cv->isclocale || cv->page != 65001) {
        char16_t c = (unsigned char)*src;
        if (dst) *dst = c;
        return c ? 1 : 0;
    }
    uint32_t cp = st ? st->wchar : 0;
    int need = st ? st->state : 0, used = 0;
    const unsigned char *p = (const unsigned char *)src;
    if (!need) {
        unsigned char b = p[used++];
        if (b < 0x80) { if (dst) *dst = b; return b ? 1 : 0; }
        if (b < 0xC2 || b > 0xF4) { *crt_errno_ptr() = 42; return -1; }
        need = b >= 0xF0 ? 3 : b >= 0xE0 ? 2 : 1;
        cp = b & (0x3F >> need);
    }
    for (; need && (size_t)used < n; used++, need--) {
        if ((p[used] & 0xC0) != 0x80) { if (st) st->state = 0; *crt_errno_ptr() = 42; return -1; }
        cp = cp << 6 | (p[used] & 0x3F);
    }
    if (need) { if (st) { st->wchar = cp; st->state = (uint16_t)need; } return -2; }
    if (st) st->state = 0;
    if (cp > 0xFFFF || (cp >= 0xD800 && cp <= 0xDFFF)) { *crt_errno_ptr() = 42; return -1; }
    if (dst) *dst = (char16_t)cp;
    return used;
}
static WINAPI int tt_Wcrtomb(char *dst, char16_t c, mbstate *st, const cvtvec *cv)
{
    (void)st;
    if (cv && !cv->isclocale && cv->page != 65001 && tt_cp_find(cv->page)) {
        char b[4]; int l = crt_wc_char(cv->page, c, b);
        if (l < 0) { *crt_errno_ptr() = 42; return -1; }
        memcpy(dst, b, (size_t)l);
        return l;
    }
    if (!cv || cv->isclocale || cv->page != 65001) {
        if (c > 0xFF) { *crt_errno_ptr() = 42; /* EILSEQ */ return -1; }
        *dst = (char)c;
        return 1;
    }
    if (c >= 0xD800 && c <= 0xDFFF) { *crt_errno_ptr() = 42; return -1; }
    if (c < 0x80) { dst[0] = (char)c; return 1; }
    if (c < 0x800) { dst[0] = (char)(0xC0 | c >> 6); dst[1] = (char)(0x80 | (c & 0x3F)); return 2; }
    dst[0] = (char)(0xE0 | c >> 12); dst[1] = (char)(0x80 | ((c >> 6) & 0x3F)); dst[2] = (char)(0x80 | (c & 0x3F));
    return 3;
}
static WINAPI int tt___Wcrtomb_lk(char *dst, char16_t c, mbstate *st, const cvtvec *cv) { return tt_Wcrtomb(dst, c, st, cv); }
/* "C" collation: by code unit; a named locale collates like CompareString(SORT_STRINGSORT) */
template <class C> static int coll(const C *f1, const C *l1, const C *f2, const C *l2)
{
    for (; f1 < l1 && f2 < l2; f1++, f2++) {
        unsigned a = (unsigned)(std::make_unsigned_t<C>)*f1, b = (unsigned)(std::make_unsigned_t<C>)*f2;
        if (a != b) return a < b ? -1 : 1;
    }
    return f1 < l1 ? 1 : f2 < l2 ? -1 : 0;
}
static const tt_nls_locale *coll_locale(const collvec *cv) { return nls_of(cv ? cv->name : crt_locale_name(CRT_LC_COLLATE)); }
namespace {
/* narrow text in the collation locale's code page (bug: always UTF-8) */
struct wtext { std::u16string s; wtext(const char *f, const char *l, unsigned cp) : s(crt_to_wide(cp, f, (size_t)(l - f))) {} };
unsigned coll_cp(const collvec *cv) { return cv ? cv->page : MSVCP_API("msvcrt", "___lc_collate_cp_func", unsigned (CDECL *)(void))(); }
}
static WINAPI int tt_Strcoll(const char *f1, const char *l1, const char *f2, const char *l2, const collvec *cv)
{
    const tt_nls_locale *l = coll_locale(cv);
    if (!l) return coll(f1, l1, f2, l2);
    wtext a(f1, l1, coll_cp(cv)), b(f2, l2, coll_cp(cv));
    return tt_nls_compare(l, 0x1000 /* SORT_STRINGSORT */, (const WCHAR *)a.s.data(), (int)a.s.size(), (const WCHAR *)b.s.data(), (int)b.s.size()) - 2;
}
static WINAPI int tt_Wcscoll(const char16_t *f1, const char16_t *l1, const char16_t *f2, const char16_t *l2, const collvec *cv)
{
    const tt_nls_locale *l = coll_locale(cv);
    if (!l) return coll(f1, l1, f2, l2);
    return tt_nls_compare(l, 0x1000, (const WCHAR *)f1, (int)(l1 - f1), (const WCHAR *)f2, (int)(l2 - f2)) - 2;
}
/* the transformed string: the string itself in "C", the LCMAP_SORTKEY bytes in a named locale (one per
 * element for wchar_t); returns its size, written only when it fits */
template <class C> static size_t xfrm(C *d1, C *e1, const WCHAR *s, int n, const tt_nls_locale *l)
{
    int need = tt_nls_sortkey(l, 0, s, n, nullptr, 0);
    if (!need) return (size_t)-1;
    if ((size_t)need <= (size_t)(e1 - d1)) {
        std::string k((size_t)need, '\0');
        tt_nls_sortkey(l, 0, s, n, (BYTE *)k.data(), need);
        for (int i = 0; i < need; i++) d1[i] = (C)(unsigned char)k[i];
    }
    return (size_t)need;
}
static WINAPI size_t tt_Strxfrm(char *d1, char *e1, const char *s2, const char *e2, const collvec *cv)
{
    const tt_nls_locale *l = coll_locale(cv);
    size_t n = (size_t)(e2 - s2);
    if (!l) { if (n <= (size_t)(e1 - d1)) memcpy(d1, s2, n); return n; }
    wtext w(s2, e2, coll_cp(cv));
    return xfrm(d1, e1, (const WCHAR *)w.s.data(), (int)w.s.size(), l);
}
static WINAPI size_t tt_Wcsxfrm(char16_t *d1, char16_t *e1, const char16_t *s2, const char16_t *e2, const collvec *cv)
{
    const tt_nls_locale *l = coll_locale(cv);
    size_t n = (size_t)(e2 - s2);
    if (!l) { if (n <= (size_t)(e1 - d1)) memcpy(d1, s2, n * sizeof(char16_t)); return n; }
    return xfrm(d1, e1, (const WCHAR *)s2, (int)n, l);
}

/* ------------------------------------------------------------------ _Locinfo, _Timevec */
struct timevec { void *ptr; };
/* _Locinfo switches the C runtime to the locale it describes and restores the previous one when it
 * goes, as Microsoft's STL does (xlocale.cpp, locale0.cpp); the getters read the CRT's current locale */
namespace {
template <class F> F crt_fn(const char *n) { return (F)tt_builtin_lookup("msvcrt", n); }
const char *crt_setlocale(int cat, const char *name) { return MSVCP_API("msvcrt", "setlocale", const char *(CDECL *)(int, const char *))(cat, name); }
const char16_t *crt_wsetlocale(int cat, const char16_t *name) { return MSVCP_API("msvcrt", "_wsetlocale", const char16_t *(CDECL *)(int, const char16_t *))(cat, name); }
void save_old_name(locinfo *li)
{
    /* _Oldlocname holds the wide name in a char _Yarn (Microsoft's ABI) */
    const char16_t *w = crt_wsetlocale(0, nullptr);
    yarn_tidy(&li->oldname);
    if (w) { size_t n = (slen(w) + 1) * sizeof(char16_t); li->oldname.ptr = (char *)crt_malloc(n); if (li->oldname.ptr) memcpy(li->oldname.ptr, w, n); }
}
/* the switch stays in this thread: the outermost _Locinfo makes the CRT locale per-thread for its
 * lifetime, so other threads never see it (Microsoft's STL switches the global locale) */
__thread int locinfo_depth, locinfo_saved_mode;
void enter_thread_locale()
{
    if (locinfo_depth++) return;
    auto cfg = MSVCP_API("msvcrt", "_configthreadlocale", int (CDECL *)(int));
    locinfo_saved_mode = cfg(1);
}
void leave_thread_locale()
{
    if (!locinfo_depth || --locinfo_depth) return;
    if (locinfo_saved_mode == 2) MSVCP_API("msvcrt", "_configthreadlocale", int (CDECL *)(int))(2);
}
void bad_locale_name() { MSVCP_API("msvcp140", "?_Xruntime_error@std@@YAXPEBD@Z", void (WINAPI *)(const char *))("bad locale name"); }
}
static WINAPI locinfo *tt_Locinfo_Addcats_static(locinfo *li, int cat, const char *name)
{
    if (!name) bad_locale_name();
    const char *old = nullptr;
    if (name[0] != '*' || name[1]) {
        if (cat == 0) old = crt_setlocale(0, nullptr);
        else if (cat == M_ALL) old = crt_setlocale(0, name);
        else {
            /* Microsoft's STL then sets every category to the name (setlocale(LC_ALL, locname)), which
             * defeats locale(loc, name, cat); here only the selected categories change */
            bool ok = true;
            for (int i = 1; i <= 5; i++) if (((1 << i) >> 1) & cat) ok = crt_setlocale(i, name) && ok;
            old = ok ? crt_setlocale(0, nullptr) : nullptr;
        }
    }
    if (!old) yarn_assign_str(&li->newname, "*");
    else if (strcmp(yarn_c_str(&li->newname), "*")) yarn_assign_str(&li->newname, old);
    return li;
}
static WINAPI locinfo *tt_Locinfo_Addcats(locinfo *li, int cat, const char *name) { return tt_Locinfo_Addcats_static(li, cat, name); }
static WINAPI void tt_Locinfo_ctor_cat_static(locinfo *li, int cat, const char *name)
{
    yarn_ctor(&li->days); yarn_ctor(&li->months); yarn_ctor(&li->wdays); yarn_ctor(&li->wmonths);
    yarn_ctor(&li->oldname); yarn_ctor(&li->newname);
    enter_thread_locale();
    save_old_name(li);
    tt_Locinfo_Addcats_static(li, cat, name);
}
static WINAPI void tt_Locinfo_ctor_static(locinfo *li, const char *name)
{
    yarn_ctor(&li->days); yarn_ctor(&li->months); yarn_ctor(&li->wdays); yarn_ctor(&li->wmonths);
    yarn_ctor(&li->oldname); yarn_ctor(&li->newname);
    enter_thread_locale();
    save_old_name(li);
    if (name) name = crt_setlocale(0, name);
    yarn_assign_str(&li->newname, name ? name : "*");
}
static WINAPI void tt_Locinfo_dtor_static(locinfo *li)
{
    static const char16_t empty[1] = { 0 };
    crt_wsetlocale(0, li->oldname.ptr ? (const char16_t *)li->oldname.ptr : empty);
    leave_thread_locale();
    yarn_dtor(&li->days); yarn_dtor(&li->months); yarn_dtor(&li->wdays); yarn_dtor(&li->wmonths);
    yarn_dtor(&li->oldname); yarn_dtor(&li->newname);
}
/* the locale is locked while a _Locinfo exists, as in the STL */
static WINAPI locinfo *tt_Locinfo_ctor(locinfo *li, const char *name)
{
    li->lock = 0;
    lock_locale();
    tt_Locinfo_ctor_static(li, name);
    return li;
}
static WINAPI locinfo *tt_Locinfo_ctor_default(locinfo *li) { return tt_Locinfo_ctor(li, "C"); }
static WINAPI locinfo *tt_Locinfo_ctor_cat(locinfo *li, int cat, const char *name)
{
    li->lock = 0;
    lock_locale();
    tt_Locinfo_ctor_cat_static(li, cat, name);
    return li;
}
static WINAPI void tt_Locinfo_dtor(locinfo *li) { tt_Locinfo_dtor_static(li); unlock_locale(); }
static WINAPI const char *tt_Locinfo_Getname(const locinfo *li) { return yarn_c_str(&li->newname); }
static WINAPI ctypevec *tt_Locinfo_Getctype(const locinfo *, ctypevec *ret) { return tt_Getctype(ret); }
static WINAPI cvtvec *tt_Locinfo_Getcvt(const locinfo *, cvtvec *ret) { return tt_Getcvt(ret); }
static WINAPI collvec *tt_Locinfo_Getcoll(const locinfo *, collvec *ret) { return tt_Getcoll(ret); }
static WINAPI int tt_Locinfo_Getdateorder(const locinfo *) { return tt_Getdateorder(); }
/* the CRT's names (":Sun:Sunday:...") of the current LC_TIME, copied into the _Locinfo */
template <class C> static const C *locinfo_names(yarn<C> *y, const char *fn)
{
    C *p = crt_fn<C *(CDECL *)(void)>(fn)();
    if (p) { yarn_assign_str(y, p); crt_free(p); }
    return yarn_c_str(y);
}
static WINAPI const char *tt_Locinfo_Getdays(locinfo *li) { return locinfo_names(&li->days, "_Getdays"); }
static WINAPI const char *tt_Locinfo_Getmonths(locinfo *li) { return locinfo_names(&li->months, "_Getmonths"); }
static WINAPI const char16_t *tt_Locinfo_W_Getdays(locinfo *li) { return locinfo_names(&li->wdays, "_W_Getdays"); }
static WINAPI const char16_t *tt_Locinfo_W_Getmonths(locinfo *li) { return locinfo_names(&li->wmonths, "_W_Getmonths"); }
static WINAPI const char *tt_Locinfo_Getfalse(const locinfo *) { return "false"; }
static WINAPI const char *tt_Locinfo_Gettrue(const locinfo *) { return "true"; }
static WINAPI void *tt_Locinfo_Getlconv(const locinfo *) { return api<void *(CDECL *)(void)>("msvcrt", "localeconv")(); }
static WINAPI timevec *tt_Locinfo_Gettnames(const locinfo *, timevec *ret) { ret->ptr = api<void *(CDECL *)(void)>("msvcrt", "_Gettnames")(); return ret; }
static WINAPI timevec *tt_Locinfo_W_Gettnames(const locinfo *, timevec *ret) { ret->ptr = api<void *(CDECL *)(void)>("msvcrt", "_W_Gettnames")(); return ret; }
static WINAPI timevec *tt_Timevec_ctor(timevec *t, void *p) { t->ptr = p; return t; }
static WINAPI timevec *tt_Timevec_assign(timevec *t, timevec *o)            /* takes ownership, as the STL */
{
    if (t != o) { crt_free(t->ptr); t->ptr = o->ptr; o->ptr = nullptr; }
    return t;
}
static WINAPI timevec *tt_Timevec_copy(timevec *t, timevec *o) { t->ptr = nullptr; return tt_Timevec_assign(t, o); }
static WINAPI void tt_Timevec_dtor(timevec *t) { crt_free(t->ptr); t->ptr = nullptr; }
static WINAPI timevec *tt_Timevec_ctor_default(timevec *t) { t->ptr = nullptr; return t; }
static WINAPI void *tt_Timevec_Getptr(const timevec *t) { return t->ptr; }

/* ------------------------------------------------------------------ facet, _Facet_base, id */
static WINAPI void facet_incref_(facet *f) { __atomic_add_fetch(&f->refs, 1, __ATOMIC_RELAXED); }
static WINAPI facet *facet_decref_(facet *f) { return __atomic_sub_fetch(&f->refs, 1, __ATOMIC_ACQ_REL) == 0 ? f : nullptr; }
static WINAPI void *facet_vdtor(facet *f, unsigned flags) { if (flags & 1) crt_free(f); return f; }
static const void *facet_vtable[4] = { nullptr, (const void *)facet_vdtor, (const void *)facet_incref_, (const void *)facet_decref_ };
static const void *facet_base_vtable[4] = { nullptr, (const void *)facet_vdtor, (const void *)purecall_, (const void *)purecall_ };
namespace msvcp {
rtti_class rtti_facet_base = { ".?AV_Facet_base@std@@", nullptr, sizeof(facet), nullptr, nullptr, facet_base_vtable };
rtti_class rtti_facet = { ".?AVfacet@locale@std@@", &rtti_facet_base, sizeof(facet), nullptr, nullptr, facet_vtable };
void facet_incref(facet *f) { vcall<void>(f, 1); }
void facet_decref_delete(facet *f)
{
    facet *d = vcall<facet *>(f, 2);
    if (d) vcall<void *>(d, 0, 1u);
}
}
MSVCP_RTTI(rtti_facet_base) MSVCP_RTTI(rtti_facet)
static WINAPI facet *tt_facet_ctor(facet *f, size_t refs) { init(); f->vptr = vptr_of(rtti_facet); f->refs = (uint32_t)refs; return f; }
static WINAPI facet *tt_facet_ctor_default(facet *f) { return tt_facet_ctor(f, 0); }
static WINAPI void tt_facet_dtor(facet *) {}
static WINAPI size_t tt_facet_Getcat(const facet **, const void *) { return (size_t)-1; }
static WINAPI facet *tt_Facet_base_ctor(facet *f) { init(); f->vptr = vptr_of(rtti_facet_base); return f; }
static WINAPI facet *tt_Facet_base_copy(facet *f, const facet *) { return tt_Facet_base_ctor(f); }
static WINAPI void tt_Facet_base_dtor(facet *) {}
static WINAPI facet *tt_Facet_base_assign(facet *f, const facet *) { return f; }

static int tt_Id_cnt;
static WINAPI locale_id *tt_id_ctor(locale_id *id, size_t v) { id->id = v; return id; }
static WINAPI locale_id *tt_id_ctor_default(locale_id *id) { id->id = 0; return id; }
/* the first use numbers the id */
static WINAPI size_t tt_id_value(locale_id *id)
{
    size_t v = __atomic_load_n(&id->id, __ATOMIC_ACQUIRE);
    if (v) return v;
    lock_locale();
    if (!id->id) __atomic_store_n(&id->id, (size_t)__atomic_add_fetch(&tt_Id_cnt, 1, __ATOMIC_RELAXED), __ATOMIC_RELEASE);
    v = id->id;
    unlock_locale();
    return v;
}

/* ------------------------------------------------------------------ _Locimp and locale */
static WINAPI void *locimp_vdtor(locimp *l, unsigned flags);
static const void *locimp_vtable[4] = { nullptr, (const void *)locimp_vdtor, (const void *)facet_incref_, (const void *)facet_decref_ };
namespace msvcp { rtti_class rtti_locimp = { ".?AV_Locimp@locale@std@@", &rtti_facet, sizeof(locimp), nullptr, nullptr, locimp_vtable }; }
MSVCP_RTTI(rtti_locimp)
/* the classic locale is static: the standard streams refer to it before the program runs */
namespace msvcp { locimp classic_locimp = { { &locimp_vtable[1], 1u << 30 }, nullptr, 0, M_ALL, false, { (char *)"C", 0 } }; }
static locimp *global_locimp = &classic_locimp;
static locimp *tt_Clocptr = &classic_locimp;
static locale_obj classic_locale = { nullptr, &classic_locimp };

static WINAPI void tt_Locimp_ctor_static(locimp *l, const locimp *o);
static locimp *locimp_construct(locimp *l, bool transparent)
{
    init();
    l->vptr = vptr_of(rtti_locimp);
    l->refs = 1;
    l->vec = nullptr; l->count = 0; l->catmask = 0; l->xparent = transparent;
    yarn_ctor_str(&l->name, "*");
    return l;
}
static WINAPI locimp *tt_Locimp_ctor(locimp *l, bool transparent) { return locimp_construct(l, transparent); }
static WINAPI void tt_Locimp_ctor_static(locimp *l, const locimp *o)
{
    locimp_construct(l, false);
    lock_locale();
    l->catmask = o->catmask;
    l->xparent = o->xparent;
    yarn_assign(&l->name, &o->name);
    if (o->count) {
        l->vec = (facet **)crt_malloc(o->count * sizeof(facet *));
        if (l->vec) {
            l->count = o->count;
            for (size_t i = 0; i < o->count; i++) { l->vec[i] = o->vec[i]; if (l->vec[i]) facet_incref(l->vec[i]); }
        }
    }
    unlock_locale();
}
static WINAPI locimp *tt_Locimp_copy(locimp *l, const locimp *o) { tt_Locimp_ctor_static(l, o); return l; }
static WINAPI void tt_Locimp_dtor_static(locimp *l)
{
    lock_locale();
    for (size_t i = 0; i < l->count; i++) if (l->vec[i]) facet_decref_delete(l->vec[i]);
    crt_free(l->vec);
    l->vec = nullptr; l->count = 0;
    unlock_locale();
    yarn_dtor(&l->name);
}
static WINAPI void tt_Locimp_dtor(locimp *l) { tt_Locimp_dtor_static(l); }
static WINAPI void *locimp_vdtor(locimp *l, unsigned flags)
{
    tt_Locimp_dtor_static(l);
    if (flags & 1) crt_free(l);
    return l;
}
static WINAPI void tt_Locimp_Addfac_static(locimp *l, facet *f, size_t id)
{
    lock_locale();
    if (id >= l->count) {
        size_t n = id + 1 < 40 ? 40 : id + 1;
        facet **v = (facet **)tt_heap_realloc(l->vec, n * sizeof(facet *), false);
        if (!v) { unlock_locale(); tt_log("msvcp140: out of memory adding a facet\n"); return; }
        for (size_t i = l->count; i < n; i++) v[i] = nullptr;
        l->vec = v; l->count = n;
    }
    facet_incref(f);
    if (l->vec[id]) facet_decref_delete(l->vec[id]);
    l->vec[id] = f;
    unlock_locale();
}
static WINAPI void tt_Locimp_Addfac(locimp *l, facet *f, size_t id) { tt_Locimp_Addfac_static(l, f, id); }
static WINAPI locimp *tt_New_Locimp(bool transparent)
{
    locimp *l = crt_new<locimp>();
    return l ? locimp_construct(l, transparent) : nullptr;
}
static WINAPI locimp *tt_New_Locimp_copy(const locimp *o)
{
    locimp *l = crt_new<locimp>();
    if (l) tt_Locimp_ctor_static(l, o);
    return l;
}
static WINAPI locimp *tt_Getgloballocale(void) { return __atomic_load_n(&global_locimp, __ATOMIC_ACQUIRE); }
namespace msvcp {
WINAPI size_t locale_id_index(locale_id *id) { return tt_id_value(id); }
WINAPI locimp *global_locimp_get() { return tt_Getgloballocale(); }
}
static WINAPI void tt_Setgloballocale(void *p) { __atomic_store_n(&global_locimp, (locimp *)p, __ATOMIC_RELEASE); }
static WINAPI locimp *tt_locale_Init(bool incref)
{
    init();
    lock_locale();
    locimp *l = tt_Getgloballocale();
    if (incref) facet_incref(l);
    unlock_locale();
    return l;
}
static WINAPI const locale_obj *tt_locale_classic(void) { tt_locale_Init(false); return &classic_locale; }
static WINAPI locale_obj *tt_locale_empty(locale_obj *ret)
{
    tt_locale_Init(false);
    ret->pad = nullptr;
    ret->ptr = tt_New_Locimp(true);
    return ret;
}
/* locale::global: installs loc and returns the previous global locale */
static WINAPI locale_obj *tt_locale_global(locale_obj *ret, const locale_obj *loc)
{
    ret->pad = nullptr;
    ret->ptr = tt_locale_Init(true);
    lock_locale();
    locimp *cur = tt_Getgloballocale();
    if (cur != loc->ptr) {
        facet_decref_delete(cur);
        tt_Setgloballocale(loc->ptr);
        facet_incref(loc->ptr);
    }
    unlock_locale();
    return ret;
}

namespace msvcp {
void locale_copy(locale_obj *dst, const locale_obj *src) { dst->pad = nullptr; dst->ptr = src->ptr; facet_incref(dst->ptr); }
void locale_destroy(locale_obj *l) { if (l->ptr) facet_decref_delete(l->ptr); l->ptr = nullptr; }
void locale_assign(locale_obj *dst, const locale_obj *src)
{
    if (dst->ptr == src->ptr) return;
    facet_incref(src->ptr);
    if (dst->ptr) facet_decref_delete(dst->ptr);
    dst->ptr = src->ptr;
}
locale_obj *locale_new_copy(const locale_obj *src)
{
    locale_obj *l = crt_new<locale_obj>();
    if (l) locale_copy(l, src);
    return l;
}
locale_obj *locale_new_global()
{
    locale_obj *l = crt_new<locale_obj>();
    if (l) { l->pad = nullptr; l->ptr = tt_locale_Init(true); }
    return l;
}
void locale_free(locale_obj *l) { if (l) { locale_destroy(l); crt_free(l); } }
}

/* a facet built from the named locale's data, as _Getcat does with _Locinfo(_Ploc->c_str()); "C" for
 * unnamed ("*") locales and Titania's own fallbacks */
namespace msvcp {
facet *make_with_locinfo(const locale_obj *loc, facet *(*make)(const char *))
{
    const char *name = loc && loc->ptr ? yarn_c_str(&loc->ptr->name) : "C";
    if (!*name || !strcmp(name, "*")) name = "C";
    locinfo li;
    tt_Locinfo_ctor_static(&li, name);
    facet *f = make(name);
    tt_Locinfo_dtor_static(&li);
    return f;
}
}
/* locale::_Getfacet, inline in the headers */
static const facet *getfacet(const locale_obj *loc, size_t id)
{
    const locimp *l = loc->ptr;
    const facet *f = id < l->count ? l->vec[id] : nullptr;
    if (f || !l->xparent) return f;
    const locimp *g = tt_Getgloballocale();
    return g && id < g->count ? g->vec[id] : nullptr;
}
/* use_facet: the locale's facet, else one made on demand and kept for the whole process */
static const facet *use_facet_(const locale_obj *loc, locale_id *id, facet **cache, facet *(*make)(const char *))
{
    size_t i = tt_id_value(id);
    lock_locale();
    const facet *f = getfacet(loc, i);
    if (!f) {
        if (!*cache) {
            *cache = make_with_locinfo(nullptr, make);   /* the "C" facet */
            if (*cache) facet_incref(*cache);
        }
        f = *cache;
    }
    unlock_locale();
    return f;
}

/* ------------------------------------------------------------------ ctype_base, ctype<char> */
namespace {
struct ctype_char : facet { ctypevec ct; };
template <class C> struct ctype_wide : facet { ctypevec ct; cvtvec cvt; };
static_assert(sizeof(ctype_char) == 48 && sizeof(ctype_wide<char16_t>) == 96, "ctype layouts");
}
static const void *ctype_base_vtable[4] = { nullptr, (const void *)facet_vdtor, (const void *)facet_incref_, (const void *)facet_decref_ };
namespace msvcp { rtti_class rtti_ctype_base = { ".?AUctype_base@std@@", &rtti_facet, sizeof(facet), nullptr, nullptr, ctype_base_vtable }; }
MSVCP_RTTI(rtti_ctype_base)
static WINAPI facet *tt_ctype_base_ctor(facet *f, size_t refs) { init(); f->vptr = vptr_of(rtti_ctype_base); f->refs = (uint32_t)refs; return f; }
static WINAPI facet *tt_ctype_base_ctor_default(facet *f) { return tt_ctype_base_ctor(f, 0); }
static WINAPI void tt_ctype_base_dtor(facet *) {}
/* time_base: a facet with only the dateorder enumeration */
static const void *time_base_vtable[4] = { nullptr, (const void *)facet_vdtor, (const void *)facet_incref_, (const void *)facet_decref_ };
namespace msvcp { rtti_class rtti_time_base = { ".?AUtime_base@std@@", &rtti_facet, sizeof(facet), nullptr, nullptr, time_base_vtable }; }
MSVCP_RTTI(rtti_time_base)
static WINAPI facet *tt_time_base_ctor(facet *f, size_t refs) { init(); f->vptr = vptr_of(rtti_time_base); f->refs = (uint32_t)refs; return f; }
static WINAPI facet *tt_time_base_ctor_default(facet *f) { return tt_time_base_ctor(f, 0); }
static WINAPI void tt_time_base_dtor(facet *) {}

static locale_id tt_ctype_char_id, tt_ctype_wchar_id, tt_ctype_short_id;
static WINAPI void ctype_char_Tidy(ctype_char *c)
{
    if (c->ct.delfl > 0) crt_free((void *)c->ct.table);
    else if (c->ct.delfl < 0) crt_free((void *)c->ct.table);   /* delete[] of the program's table: same heap */
    crt_free(c->ct.name);
    c->ct.table = nullptr; c->ct.name = nullptr; c->ct.delfl = 0;
}
static WINAPI void ctype_char_Init(ctype_char *c, const locinfo *) { tt_Getctype(&c->ct); }
static WINAPI void *ctype_char_vdtor(ctype_char *c, unsigned flags) { ctype_char_Tidy(c); if (flags & 1) crt_free(c); return c; }
static WINAPI char ctype_char_do_tolower_ch(const ctype_char *c, char ch) { return (char)tt_Tolower((unsigned char)ch, &c->ct); }
static WINAPI const char *ctype_char_do_tolower(const ctype_char *c, char *f, const char *l) { for (; f < l; f++) *f = ctype_char_do_tolower_ch(c, *f); return f; }
static WINAPI char ctype_char_do_toupper_ch(const ctype_char *c, char ch) { return (char)tt_Toupper((unsigned char)ch, &c->ct); }
static WINAPI const char *ctype_char_do_toupper(const ctype_char *c, char *f, const char *l) { for (; f < l; f++) *f = ctype_char_do_toupper_ch(c, *f); return f; }
static WINAPI char ctype_char_do_widen_ch(const ctype_char *, char ch) { return ch; }
static WINAPI const char *ctype_char_do_widen(const ctype_char *, const char *f, const char *l, char *d) { memcpy(d, f, (size_t)(l - f)); return l; }
static WINAPI char ctype_char_do_narrow_ch(const ctype_char *, char ch, char) { return ch; }
static WINAPI const char *ctype_char_do_narrow(const ctype_char *, const char *f, const char *l, char, char *d) { memcpy(d, f, (size_t)(l - f)); return l; }
/* MSVC orders overloaded virtual functions in reverse: the range forms come first */
static const void *ctype_char_vtable[12] = { nullptr, (const void *)ctype_char_vdtor, (const void *)facet_incref_, (const void *)facet_decref_,
    (const void *)ctype_char_do_tolower, (const void *)ctype_char_do_tolower_ch, (const void *)ctype_char_do_toupper, (const void *)ctype_char_do_toupper_ch,
    (const void *)ctype_char_do_widen, (const void *)ctype_char_do_widen_ch, (const void *)ctype_char_do_narrow, (const void *)ctype_char_do_narrow_ch };
namespace msvcp { rtti_class rtti_ctype_char = { ".?AV?$ctype@D@std@@", &rtti_ctype_base, sizeof(ctype_char), nullptr, nullptr, ctype_char_vtable }; }
MSVCP_RTTI(rtti_ctype_char)
enum { CT_TOLOWER_R = 3, CT_TOLOWER, CT_TOUPPER_R, CT_TOUPPER, CT_WIDEN_R, CT_WIDEN, CT_NARROW_R, CT_NARROW };

static WINAPI ctype_char *tt_ctype_char_ctor_locinfo(ctype_char *c, const locinfo *li, size_t refs)
{
    tt_ctype_base_ctor(c, refs);
    c->vptr = vptr_of(rtti_ctype_char);
    ctype_char_Init(c, li);
    return c;
}
static WINAPI ctype_char *tt_ctype_char_ctor_table(ctype_char *c, const short *table, bool del, size_t refs)
{
    tt_ctype_base_ctor(c, refs);
    c->vptr = vptr_of(rtti_ctype_char);
    ctype_char_Init(c, nullptr);
    if (table) { ctype_char_Tidy(c); c->ct.table = table; c->ct.delfl = del ? -1 : 0; }
    return c;
}
static WINAPI ctype_char *tt_ctype_char_ctor_default(ctype_char *c) { return tt_ctype_char_ctor_table(c, nullptr, false, 0); }
static WINAPI void tt_ctype_char_dtor(ctype_char *c) { ctype_char_Tidy(c); }
static facet *make_ctype_char(const char *)
{
    ctype_char *c = crt_new<ctype_char>();
    return c ? tt_ctype_char_ctor_table(c, nullptr, false, 0) : nullptr;
}
static WINAPI size_t tt_ctype_char_Getcat(const facet **pp, const locale_obj *loc)
{
    if (pp && !*pp) *pp = make_with_locinfo(loc, make_ctype_char);
    return CAT_CTYPE;
}
static facet *ctype_char_cache;
static WINAPI const short *tt_ctype_char_classic_table(void)
{
    return ((const ctype_char *)use_facet_(tt_locale_classic(), &tt_ctype_char_id, &ctype_char_cache, make_ctype_char))->ct.table;
}
static WINAPI const short *tt_ctype_char_table(const ctype_char *c) { return c->ct.table; }
static const size_t tt_ctype_char_table_size = 256;
static WINAPI bool tt_ctype_char_is_ch(const ctype_char *c, short m, char ch) { return (c->ct.table[(unsigned char)ch] & m) != 0; }
static WINAPI const char *tt_ctype_char_is(const ctype_char *c, const char *f, const char *l, short *dest)
{
    for (; f < l; f++) *dest++ = c->ct.table[(unsigned char)*f];
    return f;
}
static WINAPI const char *tt_ctype_char_scan_is(const ctype_char *c, short m, const char *f, const char *l)
{
    while (f < l && !(c->ct.table[(unsigned char)*f] & m)) f++;
    return f;
}
static WINAPI const char *tt_ctype_char_scan_not(const ctype_char *c, short m, const char *f, const char *l)
{
    while (f < l && (c->ct.table[(unsigned char)*f] & m)) f++;
    return f;
}
static WINAPI char tt_ctype_char_tolower_ch(const ctype_char *c, char ch) { return vcall<char>(c, CT_TOLOWER, ch); }
static WINAPI const char *tt_ctype_char_tolower(const ctype_char *c, char *f, const char *l) { return vcall<const char *>(c, CT_TOLOWER_R, f, l); }
static WINAPI char tt_ctype_char_toupper_ch(const ctype_char *c, char ch) { return vcall<char>(c, CT_TOUPPER, ch); }
static WINAPI const char *tt_ctype_char_toupper(const ctype_char *c, char *f, const char *l) { return vcall<const char *>(c, CT_TOUPPER_R, f, l); }
static WINAPI char tt_ctype_char_widen_ch(const ctype_char *c, char ch) { return vcall<char>(c, CT_WIDEN, ch); }
static WINAPI const char *tt_ctype_char_widen(const ctype_char *c, const char *f, const char *l, char *d) { return vcall<const char *>(c, CT_WIDEN_R, f, l, d); }
static WINAPI char tt_ctype_char_narrow_ch(const ctype_char *c, char ch, char d) { return vcall<char>(c, CT_NARROW, ch, d); }
static WINAPI const char *tt_ctype_char_narrow(const ctype_char *c, const char *f, const char *l, char d, char *dst) { return vcall<const char *>(c, CT_NARROW_R, f, l, d, dst); }

/* ------------------------------------------------------------------ ctype<wchar_t>, ctype<unsigned short> */
template <class C> static WINAPI void ctype_wide_Tidy(ctype_wide<C> *c)
{
    if (c->ct.delfl > 0) crt_free((void *)c->ct.table);
    crt_free(c->ct.name);
    c->ct.table = nullptr; c->ct.name = nullptr; c->ct.delfl = 0;
}
template <class C> static WINAPI void ctype_wide_Init(ctype_wide<C> *c, const locinfo *) { tt_Getctype(&c->ct); tt_Getcvt(&c->cvt); }
template <class C> static WINAPI void *ctype_wide_vdtor(ctype_wide<C> *c, unsigned flags) { ctype_wide_Tidy(c); if (flags & 1) crt_free(c); return c; }
template <class C> static WINAPI bool ctype_wide_do_is_ch(const ctype_wide<C> *c, short m, C ch) { return (tt_Getwctype((char16_t)ch, &c->ct) & m) != 0; }
template <class C> static WINAPI const C *ctype_wide_do_is(const ctype_wide<C> *c, const C *f, const C *l, short *d)
{
    for (; f < l; f++) *d++ = tt_Getwctype((char16_t)*f, &c->ct);
    return f;
}
template <class C> static WINAPI const C *ctype_wide_do_scan_is(const ctype_wide<C> *c, short m, const C *f, const C *l)
{
    while (f < l && !ctype_wide_do_is_ch(c, m, *f)) f++;
    return f;
}
template <class C> static WINAPI const C *ctype_wide_do_scan_not(const ctype_wide<C> *c, short m, const C *f, const C *l)
{
    while (f < l && ctype_wide_do_is_ch(c, m, *f)) f++;
    return f;
}
template <class C> static WINAPI C ctype_wide_do_tolower_ch(const ctype_wide<C> *c, C ch) { return (C)tt_Towlower((char16_t)ch, &c->ct); }
template <class C> static WINAPI const C *ctype_wide_do_tolower(const ctype_wide<C> *c, C *f, const C *l) { for (; f < l; f++) *f = ctype_wide_do_tolower_ch(c, *f); return f; }
template <class C> static WINAPI C ctype_wide_do_toupper_ch(const ctype_wide<C> *c, C ch) { return (C)tt_Towupper((char16_t)ch, &c->ct); }
template <class C> static WINAPI const C *ctype_wide_do_toupper(const ctype_wide<C> *c, C *f, const C *l) { for (; f < l; f++) *f = ctype_wide_do_toupper_ch(c, *f); return f; }
/* _Dowiden/_Donarrow: through the conversion state of the facet's _Cvtvec */
template <class C> static WINAPI C ctype_wide_Dowiden(const ctype_wide<C> *c, char b)
{
    mbstate st = {}; char16_t w;
    return tt_Mbrtowc(&w, &b, 1, &st, &c->cvt) < 0 ? (C)WEOF_ : (C)w;
}
template <class C> static WINAPI char ctype_wide_Donarrow(const ctype_wide<C> *c, C ch, char dflt)
{
    mbstate st = {}; char buf[8];
    return tt_Wcrtomb(buf, (char16_t)ch, &st, &c->cvt) == 1 ? buf[0] : dflt;
}
template <class C> static WINAPI C ctype_wide_do_widen_ch(const ctype_wide<C> *c, char b) { return ctype_wide_Dowiden(c, b); }
template <class C> static WINAPI const char *ctype_wide_do_widen(const ctype_wide<C> *c, const char *f, const char *l, C *d) { for (; f < l; f++) *d++ = ctype_wide_Dowiden(c, *f); return f; }
template <class C> static WINAPI char ctype_wide_do_narrow_ch(const ctype_wide<C> *c, C ch, char dflt) { return ctype_wide_Donarrow(c, ch, dflt); }
template <class C> static WINAPI const C *ctype_wide_do_narrow(const ctype_wide<C> *c, const C *f, const C *l, char dflt, char *d) { for (; f < l; f++) *d++ = ctype_wide_Donarrow(c, *f, dflt); return f; }
template <class C> struct ctype_wide_class {
    static inline const void *vtable[16] = { nullptr, (const void *)ctype_wide_vdtor<C>, (const void *)facet_incref_, (const void *)facet_decref_,
        (const void *)ctype_wide_do_is<C>, (const void *)ctype_wide_do_is_ch<C>, (const void *)ctype_wide_do_scan_is<C>, (const void *)ctype_wide_do_scan_not<C>,
        (const void *)ctype_wide_do_tolower<C>, (const void *)ctype_wide_do_tolower_ch<C>, (const void *)ctype_wide_do_toupper<C>, (const void *)ctype_wide_do_toupper_ch<C>,
        (const void *)ctype_wide_do_widen<C>, (const void *)ctype_wide_do_widen_ch<C>, (const void *)ctype_wide_do_narrow<C>, (const void *)ctype_wide_do_narrow_ch<C> };
    static inline rtti_class rtti = { kind_of<C>() == 1 ? ".?AV?$ctype@_W@std@@" : ".?AV?$ctype@G@std@@", &rtti_ctype_base, sizeof(ctype_wide<C>), nullptr, nullptr, vtable };
    static inline facet *cache;
};
MSVCP_RTTI_T(ctype_w, ctype_wide_class<char16_t>::rtti) MSVCP_RTTI_T(ctype_s, ctype_wide_class<uint16_t>::rtti)
enum { CW_IS_R = 3, CW_IS, CW_SCAN_IS, CW_SCAN_NOT, CW_TOLOWER_R, CW_TOLOWER, CW_TOUPPER_R, CW_TOUPPER, CW_WIDEN_R, CW_WIDEN, CW_NARROW_R, CW_NARROW };
template <class C> static WINAPI ctype_wide<C> *ctype_wide_ctor_locinfo(ctype_wide<C> *c, const locinfo *li, size_t refs)
{
    tt_ctype_base_ctor(c, refs);
    c->vptr = vptr_of(ctype_wide_class<C>::rtti);
    ctype_wide_Init(c, li);
    return c;
}
template <class C> static WINAPI ctype_wide<C> *ctype_wide_ctor(ctype_wide<C> *c, size_t refs) { return ctype_wide_ctor_locinfo(c, nullptr, refs); }
template <class C> static WINAPI ctype_wide<C> *ctype_wide_ctor_default(ctype_wide<C> *c) { return ctype_wide_ctor(c, 0); }
template <class C> static WINAPI void ctype_wide_dtor(ctype_wide<C> *c) { ctype_wide_Tidy(c); }
template <class C> static facet *make_ctype_wide(const char *)
{
    ctype_wide<C> *c = crt_new<ctype_wide<C>>();
    return c ? ctype_wide_ctor(c, 0) : nullptr;
}
template <class C> static WINAPI size_t ctype_wide_Getcat(const facet **pp, const locale_obj *loc)
{
    if (pp && !*pp) *pp = make_with_locinfo(loc, make_ctype_wide<C>);
    return CAT_CTYPE;
}
template <class C> static WINAPI bool ctype_wide_is_ch(const ctype_wide<C> *c, short m, C ch) { return vcall<bool>(c, CW_IS, m, ch); }
template <class C> static WINAPI const C *ctype_wide_is(const ctype_wide<C> *c, const C *f, const C *l, short *d) { return vcall<const C *>(c, CW_IS_R, f, l, d); }
template <class C> static WINAPI const C *ctype_wide_scan_is(const ctype_wide<C> *c, short m, const C *f, const C *l) { return vcall<const C *>(c, CW_SCAN_IS, m, f, l); }
template <class C> static WINAPI const C *ctype_wide_scan_not(const ctype_wide<C> *c, short m, const C *f, const C *l) { return vcall<const C *>(c, CW_SCAN_NOT, m, f, l); }
template <class C> static WINAPI C ctype_wide_tolower_ch(const ctype_wide<C> *c, C ch) { return vcall<C>(c, CW_TOLOWER, ch); }
template <class C> static WINAPI const C *ctype_wide_tolower(const ctype_wide<C> *c, C *f, const C *l) { return vcall<const C *>(c, CW_TOLOWER_R, f, l); }
template <class C> static WINAPI C ctype_wide_toupper_ch(const ctype_wide<C> *c, C ch) { return vcall<C>(c, CW_TOUPPER, ch); }
template <class C> static WINAPI const C *ctype_wide_toupper(const ctype_wide<C> *c, C *f, const C *l) { return vcall<const C *>(c, CW_TOUPPER_R, f, l); }
template <class C> static WINAPI C ctype_wide_widen_ch(const ctype_wide<C> *c, char b) { return vcall<C>(c, CW_WIDEN, b); }
template <class C> static WINAPI const char *ctype_wide_widen(const ctype_wide<C> *c, const char *f, const char *l, C *d) { return vcall<const char *>(c, CW_WIDEN_R, f, l, d); }
template <class C> static WINAPI char ctype_wide_narrow_ch(const ctype_wide<C> *c, C ch, char d) { return vcall<char>(c, CW_NARROW, ch, d); }
template <class C> static WINAPI const C *ctype_wide_narrow(const ctype_wide<C> *c, const C *f, const C *l, char d, char *dst) { return vcall<const C *>(c, CW_NARROW_R, f, l, d, dst); }

/* ------------------------------------------------------------------ codecvt_base, codecvt<char>, codecvt<wchar_t/unsigned short> */
namespace {
template <class C> struct codecvt_wide : facet { cvtvec cvt; };
enum { CV_OK = 0, CV_PARTIAL = 1, CV_ERROR = 2, CV_NOCONV = 3 };
enum { CC_ALWAYS_NOCONV = 3, CC_MAX_LENGTH, CC_ENCODING, CC_IN, CC_OUT, CC_UNSHIFT, CC_LENGTH };
}
static WINAPI bool codecvt_base_do_always_noconv(const facet *) { return true; }
static WINAPI int codecvt_base_do_max_length(const facet *) { return 1; }
static WINAPI int codecvt_base_do_encoding(const facet *) { return 1; }
static const void *codecvt_base_vtable[7] = { nullptr, (const void *)facet_vdtor, (const void *)facet_incref_, (const void *)facet_decref_,
    (const void *)codecvt_base_do_always_noconv, (const void *)codecvt_base_do_max_length, (const void *)codecvt_base_do_encoding };
namespace msvcp { rtti_class rtti_codecvt_base = { ".?AVcodecvt_base@std@@", &rtti_facet, sizeof(facet), nullptr, nullptr, codecvt_base_vtable }; }
MSVCP_RTTI(rtti_codecvt_base)
static WINAPI facet *tt_codecvt_base_ctor(facet *f, size_t refs) { init(); f->vptr = vptr_of(rtti_codecvt_base); f->refs = (uint32_t)refs; return f; }
static WINAPI facet *tt_codecvt_base_ctor_default(facet *f) { return tt_codecvt_base_ctor(f, 0); }
static WINAPI void tt_codecvt_base_dtor(facet *) {}
static WINAPI bool tt_codecvt_base_always_noconv(const facet *f) { return vcall<bool>(f, CC_ALWAYS_NOCONV); }
static WINAPI int tt_codecvt_base_max_length(const facet *f) { return vcall<int>(f, CC_MAX_LENGTH); }
static WINAPI int tt_codecvt_base_encoding(const facet *f) { return vcall<int>(f, CC_ENCODING); }

/* codecvt<char, char, _Mbstatet>: no conversion */
static WINAPI int codecvt_char_do_in(const facet *, mbstate *, const char *f1, const char *, const char **m1, char *f2, char *, char **m2)
{ *m1 = f1; *m2 = f2; return CV_NOCONV; }
static WINAPI int codecvt_char_do_out(const facet *, mbstate *, const char *f1, const char *, const char **m1, char *f2, char *, char **m2)
{ *m1 = f1; *m2 = f2; return CV_NOCONV; }
static WINAPI int codecvt_char_do_unshift(const facet *, mbstate *, char *f2, char *, char **m2) { *m2 = f2; return CV_NOCONV; }
static WINAPI int codecvt_char_do_length(const facet *, mbstate *, const char *f1, const char *l1, size_t n)
{
    size_t avail = (size_t)(l1 - f1);
    return (int)(n < avail ? n : avail);
}
static const void *codecvt_char_vtable[11] = { nullptr, (const void *)facet_vdtor, (const void *)facet_incref_, (const void *)facet_decref_,
    (const void *)codecvt_base_do_always_noconv, (const void *)codecvt_base_do_max_length, (const void *)codecvt_base_do_encoding,
    (const void *)codecvt_char_do_in, (const void *)codecvt_char_do_out, (const void *)codecvt_char_do_unshift, (const void *)codecvt_char_do_length };
namespace msvcp { rtti_class rtti_codecvt_char = { ".?AV?$codecvt@DDU_Mbstatet@@@std@@", &rtti_codecvt_base, sizeof(facet), nullptr, nullptr, codecvt_char_vtable }; }
MSVCP_RTTI(rtti_codecvt_char)
static locale_id tt_codecvt_char_id;
static WINAPI void tt_codecvt_char_Init(facet *, const locinfo *) {}
static WINAPI facet *tt_codecvt_char_ctor_locinfo(facet *f, const locinfo *, size_t refs) { tt_codecvt_base_ctor(f, refs); f->vptr = vptr_of(rtti_codecvt_char); return f; }
static WINAPI facet *tt_codecvt_char_ctor(facet *f, size_t refs) { return tt_codecvt_char_ctor_locinfo(f, nullptr, refs); }
static WINAPI facet *tt_codecvt_char_ctor_default(facet *f) { return tt_codecvt_char_ctor(f, 0); }
static WINAPI void tt_codecvt_char_dtor(facet *) {}
static facet *make_codecvt_char(const char *) { facet *f = crt_new<facet>(); return f ? tt_codecvt_char_ctor(f, 0) : nullptr; }
static WINAPI size_t tt_codecvt_char_Getcat(const facet **pp, const locale_obj *loc) { if (pp && !*pp) *pp = make_with_locinfo(loc, make_codecvt_char); return CAT_CTYPE; }
static WINAPI int tt_codecvt_char_in(const facet *f, mbstate *s, const char *f1, const char *l1, const char **m1, char *f2, char *l2, char **m2)
{ return vcall<int>(f, CC_IN, s, f1, l1, m1, f2, l2, m2); }
static WINAPI int tt_codecvt_char_out(const facet *f, mbstate *s, const char *f1, const char *l1, const char **m1, char *f2, char *l2, char **m2)
{ return vcall<int>(f, CC_OUT, s, f1, l1, m1, f2, l2, m2); }
static WINAPI int tt_codecvt_char_unshift(const facet *f, mbstate *s, char *f2, char *l2, char **m2) { return vcall<int>(f, CC_UNSHIFT, s, f2, l2, m2); }
static WINAPI int tt_codecvt_char_length(const facet *f, mbstate *s, const char *f1, const char *l1, size_t n) { return vcall<int>(f, CC_LENGTH, s, f1, l1, n); }

template <class C> static WINAPI bool codecvt_wide_do_always_noconv(const codecvt_wide<C> *) { return false; }
template <class C> static WINAPI int codecvt_wide_do_max_length(const codecvt_wide<C> *c) { return (int)c->cvt.mbcurmax; }
template <class C> static WINAPI int codecvt_wide_do_encoding(const codecvt_wide<C> *c) { return c->cvt.mbcurmax == 1 ? 1 : 0; }
/* bytes -> wide characters */
template <class C> static WINAPI int codecvt_wide_do_in(const codecvt_wide<C> *c, mbstate *st, const char *f1, const char *l1, const char **m1, C *f2, C *l2, C **m2)
{
    *m1 = f1; *m2 = f2;
    while (*m1 < l1 && *m2 < l2) {
        char16_t w;
        int n = tt_Mbrtowc(&w, *m1, (size_t)(l1 - *m1), st, &c->cvt);
        if (n == -2) { *m1 = l1; return CV_PARTIAL; }
        if (n < 0) return CV_ERROR;
        if (n == 0) n = 1;                                 /* a NUL byte */
        *m1 += n;
        *(*m2)++ = (C)w;
    }
    return CV_OK;
}
/* wide characters -> bytes */
template <class C> static WINAPI int codecvt_wide_do_out(const codecvt_wide<C> *c, mbstate *st, const C *f1, const C *l1, const C **m1, char *f2, char *l2, char **m2)
{
    *m1 = f1; *m2 = f2;
    while (*m1 < l1 && *m2 < l2) {
        char buf[8];
        int n = tt_Wcrtomb(buf, (char16_t)**m1, st, &c->cvt);
        if (n < 0) return CV_ERROR;
        if (n > l2 - *m2) return CV_PARTIAL;
        memcpy(*m2, buf, (size_t)n);
        *m2 += n; (*m1)++;
    }
    return *m1 == l1 ? CV_OK : CV_PARTIAL;
}
template <class C> static WINAPI int codecvt_wide_do_unshift(const codecvt_wide<C> *, mbstate *, char *f2, char *, char **m2) { *m2 = f2; return CV_NOCONV; }
/* how many bytes of [f1, l1) make at most n wide characters */
template <class C> static WINAPI int codecvt_wide_do_length(const codecvt_wide<C> *c, mbstate *st, const char *f1, const char *l1, size_t n)
{
    const char *p = f1;
    for (; n && p < l1; n--) {
        char16_t w;
        int k = tt_Mbrtowc(&w, p, (size_t)(l1 - p), st, &c->cvt);
        if (k < 0) break;
        p += k ? k : 1;
    }
    return (int)(p - f1);
}
template <class C> static WINAPI void *codecvt_wide_vdtor(codecvt_wide<C> *c, unsigned flags) { if (flags & 1) crt_free(c); return c; }
template <class C> struct codecvt_wide_class {
    static inline const void *vtable[11] = { nullptr, (const void *)codecvt_wide_vdtor<C>, (const void *)facet_incref_, (const void *)facet_decref_,
        (const void *)codecvt_wide_do_always_noconv<C>, (const void *)codecvt_wide_do_max_length<C>, (const void *)codecvt_wide_do_encoding<C>,
        (const void *)codecvt_wide_do_in<C>, (const void *)codecvt_wide_do_out<C>, (const void *)codecvt_wide_do_unshift<C>, (const void *)codecvt_wide_do_length<C> };
    static inline rtti_class rtti = { kind_of<C>() == 1 ? ".?AV?$codecvt@_WDU_Mbstatet@@@std@@" : ".?AV?$codecvt@GDU_Mbstatet@@@std@@", &rtti_codecvt_base,
        sizeof(codecvt_wide<C>), nullptr, nullptr, vtable };
    static inline locale_id id;
    static inline facet *cache;
};
MSVCP_RTTI_T(codecvt_w, codecvt_wide_class<char16_t>::rtti) MSVCP_RTTI_T(codecvt_s, codecvt_wide_class<uint16_t>::rtti)
template <class C> static WINAPI void codecvt_wide_Init(codecvt_wide<C> *c, const locinfo *) { tt_Getcvt(&c->cvt); }
template <class C> static WINAPI codecvt_wide<C> *codecvt_wide_ctor_locinfo(codecvt_wide<C> *c, const locinfo *li, size_t refs)
{
    tt_codecvt_base_ctor(c, refs);
    c->vptr = vptr_of(codecvt_wide_class<C>::rtti);
    codecvt_wide_Init(c, li);
    return c;
}
template <class C> static WINAPI codecvt_wide<C> *codecvt_wide_ctor(codecvt_wide<C> *c, size_t refs) { return codecvt_wide_ctor_locinfo(c, nullptr, refs); }
template <class C> static WINAPI codecvt_wide<C> *codecvt_wide_ctor_default(codecvt_wide<C> *c) { return codecvt_wide_ctor(c, 0); }
template <class C> static WINAPI void codecvt_wide_dtor(codecvt_wide<C> *) {}
template <class C> static facet *make_codecvt_wide(const char *) { codecvt_wide<C> *c = crt_new<codecvt_wide<C>>(); return c ? codecvt_wide_ctor(c, 0) : nullptr; }
template <class C> static WINAPI size_t codecvt_wide_Getcat(const facet **pp, const locale_obj *loc) { if (pp && !*pp) *pp = make_with_locinfo(loc, make_codecvt_wide<C>); return CAT_CTYPE; }
template <class C> static WINAPI int codecvt_wide_in(const codecvt_wide<C> *f, mbstate *s, const char *f1, const char *l1, const char **m1, C *f2, C *l2, C **m2)
{ return vcall<int>(f, CC_IN, s, f1, l1, m1, f2, l2, m2); }
template <class C> static WINAPI int codecvt_wide_out(const codecvt_wide<C> *f, mbstate *s, const C *f1, const C *l1, const C **m1, char *f2, char *l2, char **m2)
{ return vcall<int>(f, CC_OUT, s, f1, l1, m1, f2, l2, m2); }
template <class C> static WINAPI int codecvt_wide_unshift(const codecvt_wide<C> *f, mbstate *s, char *f2, char *l2, char **m2) { return vcall<int>(f, CC_UNSHIFT, s, f2, l2, m2); }
template <class C> static WINAPI int codecvt_wide_length(const codecvt_wide<C> *f, mbstate *s, const char *f1, const char *l1, size_t n) { return vcall<int>(f, CC_LENGTH, s, f1, l1, n); }


/* ------------------------------------------------------------------ codecvt<char16_t/char32_t, char>: UTF-8 */
namespace {
template <class T> struct codecvt_utf : facet { uint32_t maxcode; int mode; };
enum { CONSUME_HEADER = 4, GENERATE_HEADER = 2 };
/* one UTF-8 sequence: its length, 0 when incomplete, -1 when invalid */
int utf8_decode(const unsigned char *p, size_t n, uint32_t *cp)
{
    unsigned char c = p[0];
    int len = c < 0x80 ? 1 : (c & 0xE0) == 0xC0 ? 2 : (c & 0xF0) == 0xE0 ? 3 : (c & 0xF8) == 0xF0 ? 4 : -1;
    if (len < 0) return -1;
    if ((size_t)len > n) return 0;
    uint32_t v = len == 1 ? c : len == 2 ? c & 0x1F : len == 3 ? c & 0x0F : c & 0x07;
    for (int i = 1; i < len; i++) { if ((p[i] & 0xC0) != 0x80) return -1; v = v << 6 | (p[i] & 0x3F); }
    static const uint32_t minimum[5] = { 0, 0, 0x80, 0x800, 0x10000 };
    if (v < minimum[len]) return -1;                           /* overlong */
    *cp = v;
    return len;
}
int utf8_encode(uint32_t cp, unsigned char *out)
{
    if (cp < 0x80) { out[0] = (unsigned char)cp; return 1; }
    if (cp < 0x800) { out[0] = (unsigned char)(0xC0 | cp >> 6); out[1] = (unsigned char)(0x80 | (cp & 0x3F)); return 2; }
    if (cp < 0x10000) { out[0] = (unsigned char)(0xE0 | cp >> 12); out[1] = (unsigned char)(0x80 | (cp >> 6 & 0x3F)); out[2] = (unsigned char)(0x80 | (cp & 0x3F)); return 3; }
    out[0] = (unsigned char)(0xF0 | cp >> 18); out[1] = (unsigned char)(0x80 | (cp >> 12 & 0x3F)); out[2] = (unsigned char)(0x80 | (cp >> 6 & 0x3F)); out[3] = (unsigned char)(0x80 | (cp & 0x3F));
    return 4;
}
}
template <class T> static WINAPI void *codecvt_utf_vdtor(codecvt_utf<T> *c, unsigned flags) { if (flags & 1) crt_free(c); return c; }
template <class T> static WINAPI bool codecvt_utf_do_always_noconv(const codecvt_utf<T> *) { return false; }
template <class T> static WINAPI int codecvt_utf_do_max_length(const codecvt_utf<T> *c) { return (sizeof(T) == 2 ? 3 : 4) + (c->mode & CONSUME_HEADER ? 3 : 0); }
template <class T> static WINAPI int codecvt_utf_do_encoding(const codecvt_utf<T> *) { return 0; }
/* the state's _State counts whether the byte-order mark was handled */
template <class T> static WINAPI int codecvt_utf_do_in(const codecvt_utf<T> *c, mbstate *st, const char *f1, const char *l1, const char **m1, T *f2, T *l2, T **m2)
{
    *m1 = f1; *m2 = f2;
    if ((c->mode & CONSUME_HEADER) && !st->state) {
        size_t n = (size_t)(l1 - f1);
        if (n < 3 && !memcmp(f1, "\xEF\xBB\xBF", n)) return CV_PARTIAL;
        if (!memcmp(f1, "\xEF\xBB\xBF", 3)) *m1 += 3;
        st->state = 1;
    }
    while (*m1 < l1 && *m2 < l2) {
        uint32_t cp;
        int n = utf8_decode((const unsigned char *)*m1, (size_t)(l1 - *m1), &cp);
        if (n == 0) return CV_PARTIAL;
        if (n < 0 || cp > c->maxcode || cp > 0x10FFFF) return CV_ERROR;
        if (sizeof(T) == 2 && cp >= 0x10000) {
            if (l2 - *m2 < 2) return CV_PARTIAL;
            cp -= 0x10000;
            *(*m2)++ = (T)(0xD800 | cp >> 10);
            *(*m2)++ = (T)(0xDC00 | (cp & 0x3FF));
        } else *(*m2)++ = (T)cp;
        *m1 += n;
    }
    return *m1 == l1 ? CV_OK : CV_PARTIAL;
}
template <class T> static WINAPI int codecvt_utf_do_out(const codecvt_utf<T> *c, mbstate *st, const T *f1, const T *l1, const T **m1, char *f2, char *l2, char **m2)
{
    *m1 = f1; *m2 = f2;
    if ((c->mode & GENERATE_HEADER) && !st->state) {
        if (l2 - f2 < 3) return CV_PARTIAL;
        memcpy(*m2, "\xEF\xBB\xBF", 3); *m2 += 3;
        st->state = 1;
    }
    while (*m1 < l1) {
        uint32_t cp = (uint32_t)**m1;
        int units = 1;
        if (sizeof(T) == 2 && cp >= 0xD800 && cp < 0xDC00) {         /* a surrogate pair */
            if (l1 - *m1 < 2) return CV_PARTIAL;
            uint32_t lo = (uint32_t)(*m1)[1];
            if (lo < 0xDC00 || lo >= 0xE000) return CV_ERROR;
            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
            units = 2;
        } else if (sizeof(T) == 2 && cp >= 0xDC00 && cp < 0xE000) return CV_ERROR;
        if (cp > c->maxcode || cp > 0x10FFFF) return CV_ERROR;
        unsigned char buf[4];
        int n = utf8_encode(cp, buf);
        if (l2 - *m2 < n) return CV_PARTIAL;
        memcpy(*m2, buf, (size_t)n);
        *m2 += n; *m1 += units;
    }
    return CV_OK;
}
template <class T> static WINAPI int codecvt_utf_do_unshift(const codecvt_utf<T> *, mbstate *, char *f2, char *, char **m2) { *m2 = f2; return CV_NOCONV; }
/* bytes making at most n units */
template <class T> static WINAPI int codecvt_utf_do_length(const codecvt_utf<T> *c, mbstate *st, const char *f1, const char *l1, size_t n)
{
    const char *p = f1;
    if ((c->mode & CONSUME_HEADER) && !st->state && l1 - p >= 3 && !memcmp(p, "\xEF\xBB\xBF", 3)) p += 3;
    while (p < l1 && n) {
        uint32_t cp;
        int k = utf8_decode((const unsigned char *)p, (size_t)(l1 - p), &cp);
        if (k <= 0 || cp > c->maxcode) break;
        size_t units = sizeof(T) == 2 && cp >= 0x10000 ? 2 : 1;
        if (units > n) break;
        n -= units; p += k;
    }
    return (int)(p - f1);
}
template <class T> struct codecvt_utf_class {
    static inline const void *vtable[11] = { nullptr, (const void *)codecvt_utf_vdtor<T>, (const void *)facet_incref_, (const void *)facet_decref_,
        (const void *)codecvt_utf_do_always_noconv<T>, (const void *)codecvt_utf_do_max_length<T>, (const void *)codecvt_utf_do_encoding<T>,
        (const void *)codecvt_utf_do_in<T>, (const void *)codecvt_utf_do_out<T>, (const void *)codecvt_utf_do_unshift<T>, (const void *)codecvt_utf_do_length<T> };
    static inline rtti_class rtti = { sizeof(T) == 2 ? ".?AV?$codecvt@_SDU_Mbstatet@@@std@@" : ".?AV?$codecvt@_UDU_Mbstatet@@@std@@", &rtti_codecvt_base,
        sizeof(codecvt_utf<T>), nullptr, nullptr, vtable };
};
MSVCP_RTTI_T(codecvt_utf16, codecvt_utf_class<char16_t>::rtti) MSVCP_RTTI_T(codecvt_utf32, codecvt_utf_class<char32_t>::rtti)
template <class T> static WINAPI codecvt_utf<T> *codecvt_utf_ctor_mode(codecvt_utf<T> *c, const locinfo *, uint32_t maxcode, int mode, size_t refs)
{
    tt_codecvt_base_ctor(c, refs);
    c->vptr = vptr_of(codecvt_utf_class<T>::rtti);
    c->maxcode = maxcode; c->mode = mode;
    return c;
}
template <class T> static WINAPI codecvt_utf<T> *codecvt_utf_ctor_locinfo(codecvt_utf<T> *c, const locinfo *li, size_t refs) { return codecvt_utf_ctor_mode(c, li, 0x10FFFF, 0, refs); }
template <class T> static WINAPI codecvt_utf<T> *codecvt_utf_ctor(codecvt_utf<T> *c, size_t refs) { return codecvt_utf_ctor_mode(c, nullptr, 0x10FFFF, 0, refs); }
template <class T> static WINAPI codecvt_utf<T> *codecvt_utf_ctor_default(codecvt_utf<T> *c) { return codecvt_utf_ctor(c, 0); }
template <class T> static WINAPI void codecvt_utf_dtor(codecvt_utf<T> *) {}
template <class T> static WINAPI void codecvt_utf_Init(codecvt_utf<T> *, const locinfo *) {}
template <class T> static WINAPI size_t codecvt_utf_Getcat(const facet **pp, const locale_obj *)
{
    if (pp && !*pp) { codecvt_utf<T> *c = crt_new<codecvt_utf<T>>(); if (c) *pp = codecvt_utf_ctor(c, 0); }
    return CAT_CTYPE;
}
template <class T> static WINAPI int codecvt_utf_in(const codecvt_utf<T> *f, mbstate *s, const char *f1, const char *l1, const char **m1, T *f2, T *l2, T **m2)
{ return vcall<int>(f, CC_IN, s, f1, l1, m1, f2, l2, m2); }
template <class T> static WINAPI int codecvt_utf_out(const codecvt_utf<T> *f, mbstate *s, const T *f1, const T *l1, const T **m1, char *f2, char *l2, char **m2)
{ return vcall<int>(f, CC_OUT, s, f1, l1, m1, f2, l2, m2); }
template <class T> static WINAPI int codecvt_utf_unshift(const codecvt_utf<T> *f, mbstate *s, char *f2, char *l2, char **m2) { return vcall<int>(f, CC_UNSHIFT, s, f2, l2, m2); }
template <class T> static WINAPI int codecvt_utf_length(const codecvt_utf<T> *f, mbstate *s, const char *f1, const char *l1, size_t n) { return vcall<int>(f, CC_LENGTH, s, f1, l1, n); }
#define CU(s, u, fn) { s, (void *)fn<char16_t> }, { u, (void *)fn<char32_t> }
#define CVS "?$codecvt@_SDU_Mbstatet@@@std@@"
#define CVU "?$codecvt@_UDU_Mbstatet@@@std@@"
TT_EXPORTS("msvcp140", msvcp_codecvt_utf,
    CU("??0" CVS "QEAA@AEBV_Locinfo@1@KW4_Codecvt_mode@1@_K@Z", "??0" CVU "QEAA@AEBV_Locinfo@1@KW4_Codecvt_mode@1@_K@Z", codecvt_utf_ctor_mode),
    CU("??0" CVS "QEAA@AEBV_Locinfo@1@_K@Z", "??0" CVU "QEAA@AEBV_Locinfo@1@_K@Z", codecvt_utf_ctor_locinfo),
    CU("??0" CVS "QEAA@_K@Z", "??0" CVU "QEAA@_K@Z", codecvt_utf_ctor), CU("??_F" CVS "QEAAXXZ", "??_F" CVU "QEAAXXZ", codecvt_utf_ctor_default),
    CU("??1" CVS "MEAA@XZ", "??1" CVU "MEAA@XZ", codecvt_utf_dtor), CU("?_Init@" CVS "IEAAXAEBV_Locinfo@2@@Z", "?_Init@" CVU "IEAAXAEBV_Locinfo@2@@Z", codecvt_utf_Init),
    CU("?_Getcat@" CVS "SA_KPEAPEBVfacet@locale@2@PEBV42@@Z", "?_Getcat@" CVU "SA_KPEAPEBVfacet@locale@2@PEBV42@@Z", codecvt_utf_Getcat),
    { "??_7" CVS "6B@", (void *)&codecvt_utf_class<char16_t>::vtable[1] }, { "??_7" CVU "6B@", (void *)&codecvt_utf_class<char32_t>::vtable[1] },
    CU("?do_always_noconv@" CVS "MEBA_NXZ", "?do_always_noconv@" CVU "MEBA_NXZ", codecvt_utf_do_always_noconv),
    CU("?do_encoding@" CVS "MEBAHXZ", "?do_encoding@" CVU "MEBAHXZ", codecvt_utf_do_encoding),
    CU("?do_max_length@" CVS "MEBAHXZ", "?do_max_length@" CVU "MEBAHXZ", codecvt_utf_do_max_length),
    CU("?do_in@" CVS "MEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEA_S3AEAPEA_S@Z", "?do_in@" CVU "MEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEA_U3AEAPEA_U@Z", codecvt_utf_do_in),
    CU("?do_out@" CVS "MEBAHAEAU_Mbstatet@@PEB_S1AEAPEB_SPEAD3AEAPEAD@Z", "?do_out@" CVU "MEBAHAEAU_Mbstatet@@PEB_U1AEAPEB_UPEAD3AEAPEAD@Z", codecvt_utf_do_out),
    CU("?do_unshift@" CVS "MEBAHAEAU_Mbstatet@@PEAD1AEAPEAD@Z", "?do_unshift@" CVU "MEBAHAEAU_Mbstatet@@PEAD1AEAPEAD@Z", codecvt_utf_do_unshift),
    CU("?do_length@" CVS "MEBAHAEAU_Mbstatet@@PEBD1_K@Z", "?do_length@" CVU "MEBAHAEAU_Mbstatet@@PEBD1_K@Z", codecvt_utf_do_length),
    CU("?in@" CVS "QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEA_S3AEAPEA_S@Z", "?in@" CVU "QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEA_U3AEAPEA_U@Z", codecvt_utf_in),
    CU("?out@" CVS "QEBAHAEAU_Mbstatet@@PEB_S1AEAPEB_SPEAD3AEAPEAD@Z", "?out@" CVU "QEBAHAEAU_Mbstatet@@PEB_U1AEAPEB_UPEAD3AEAPEAD@Z", codecvt_utf_out),
    CU("?unshift@" CVS "QEBAHAEAU_Mbstatet@@PEAD1AEAPEAD@Z", "?unshift@" CVU "QEBAHAEAU_Mbstatet@@PEAD1AEAPEAD@Z", codecvt_utf_unshift),
    CU("?length@" CVS "QEBAHAEAU_Mbstatet@@PEBD1_K@Z", "?length@" CVU "QEBAHAEAU_Mbstatet@@PEBD1_K@Z", codecvt_utf_length))

/* ------------------------------------------------------------------ numpunct (the headers' facet; Titania's copy for its own use) */
namespace {
template <class C> struct numpunct_obj : facet { const char *grouping; C dp, sep; const C *falsename, *truename; };
template <class C> const C *dup_widened(const char *s)
{
    size_t n = strlen(s) + 1;
    C *d = (C *)crt_malloc(n * sizeof(C));
    for (size_t i = 0; i < n; i++) d[i] = (C)(unsigned char)s[i];
    return d;
}
}
template <class C> static WINAPI void *numpunct_vdtor(numpunct_obj<C> *n, unsigned flags)
{
    crt_free((void *)n->grouping); crt_free((void *)n->falsename); crt_free((void *)n->truename);
    if (flags & 1) crt_free(n);
    return n;
}
template <class C> static WINAPI C numpunct_do_decimal_point(const numpunct_obj<C> *n) { return n->dp; }
template <class C> static WINAPI C numpunct_do_thousands_sep(const numpunct_obj<C> *n) { return n->sep; }
template <class C> static WINAPI basic_string<char> *numpunct_do_grouping(const numpunct_obj<C> *n, basic_string<char> *ret) { string_init(ret, n->grouping, strlen(n->grouping)); return ret; }
template <class C> static WINAPI basic_string<C> *numpunct_do_falsename(const numpunct_obj<C> *n, basic_string<C> *ret) { string_init(ret, n->falsename, slen(n->falsename)); return ret; }
template <class C> static WINAPI basic_string<C> *numpunct_do_truename(const numpunct_obj<C> *n, basic_string<C> *ret) { string_init(ret, n->truename, slen(n->truename)); return ret; }
template <class C> struct numpunct_class {
    static inline const void *vtable[9] = { nullptr, (const void *)numpunct_vdtor<C>, (const void *)facet_incref_, (const void *)facet_decref_,
        (const void *)numpunct_do_decimal_point<C>, (const void *)numpunct_do_thousands_sep<C>, (const void *)numpunct_do_grouping<C>,
        (const void *)numpunct_do_falsename<C>, (const void *)numpunct_do_truename<C> };
    static inline rtti_class rtti = { kind_of<C>() == 0 ? ".?AV?$numpunct@D@std@@" : kind_of<C>() == 1 ? ".?AV?$numpunct@_W@std@@" : ".?AV?$numpunct@G@std@@",
        &rtti_facet, sizeof(numpunct_obj<C>), nullptr, nullptr, vtable };
    static inline locale_id id;
    static inline facet *cache;
};
MSVCP_RTTI_T(numpunct_c, numpunct_class<char>::rtti) MSVCP_RTTI_T(numpunct_w, numpunct_class<char16_t>::rtti) MSVCP_RTTI_T(numpunct_s, numpunct_class<uint16_t>::rtti)
/* the punctuation of the C runtime's current LC_NUMERIC (the locale a _Locinfo switched to), as
 * numpunct<_Elem>::_Init reads it: '.' and ',' with no grouping in "C" */
template <class C> static facet *make_numpunct(const char *)
{
    numpunct_obj<C> *n = crt_new<numpunct_obj<C>>();
    if (!n) return nullptr;
    tt_facet_ctor(n, 0);
    n->vptr = vptr_of(numpunct_class<C>::rtti);
    struct lconv_ { char *decimal_point, *thousands_sep, *grouping, *x[7]; char f[8]; char16_t *W_decimal_point, *W_thousands_sep; };
    const lconv_ *lc = MSVCP_API("msvcrt", "localeconv", const lconv_ *(CDECL *)(void))();
    bool named = MSVCP_API("msvcrt", "___lc_locale_name_func", char16_t **(CDECL *)(void))()[4] != nullptr;
    const char *grp = named ? lc->grouping : "";
    char *g = (char *)crt_malloc(strlen(grp) + 1); strcpy(g, grp);
    n->grouping = g;
    if (!named) { n->dp = '.'; n->sep = ','; }
    else if (kind_of<C>() == 0) { n->dp = lc->decimal_point[0]; n->sep = lc->thousands_sep[0]; }
    else { n->dp = (C)lc->W_decimal_point[0]; n->sep = (C)lc->W_thousands_sep[0]; }
    n->falsename = dup_widened<C>("false");
    n->truename = dup_widened<C>("true");
    return n;
}

/* ------------------------------------------------------------------ use_facet for Titania's own code */
namespace msvcp {
template <> const facet *use_ctype<char>(const locale_obj *l) { return use_facet_(l, &tt_ctype_char_id, &ctype_char_cache, make_ctype_char); }
template <> const facet *use_ctype<char16_t>(const locale_obj *l) { return use_facet_(l, &tt_ctype_wchar_id, &ctype_wide_class<char16_t>::cache, make_ctype_wide<char16_t>); }
template <> const facet *use_ctype<uint16_t>(const locale_obj *l) { return use_facet_(l, &tt_ctype_short_id, &ctype_wide_class<uint16_t>::cache, make_ctype_wide<uint16_t>); }
template <class C> const facet *use_numpunct(const locale_obj *l) { return use_facet_(l, &numpunct_class<C>::id, &numpunct_class<C>::cache, make_numpunct<C>); }
template const facet *use_numpunct<char>(const locale_obj *);
template const facet *use_numpunct<char16_t>(const locale_obj *);
template const facet *use_numpunct<uint16_t>(const locale_obj *);
template <> const facet *use_codecvt<char>(const locale_obj *l) { static facet *cache; return use_facet_(l, &tt_codecvt_char_id, &cache, make_codecvt_char); }
template <> const facet *use_codecvt<char16_t>(const locale_obj *l) { return use_facet_(l, &codecvt_wide_class<char16_t>::id, &codecvt_wide_class<char16_t>::cache, make_codecvt_wide<char16_t>); }
template <> const facet *use_codecvt<uint16_t>(const locale_obj *l) { return use_facet_(l, &codecvt_wide_class<uint16_t>::id, &codecvt_wide_class<uint16_t>::cache, make_codecvt_wide<uint16_t>); }
template <> char ctype_widen<char>(const facet *ct, char c) { return vcall<char>(ct, CT_WIDEN, c); }
template <> char16_t ctype_widen<char16_t>(const facet *ct, char c) { return vcall<char16_t>(ct, CW_WIDEN, c); }
template <> uint16_t ctype_widen<uint16_t>(const facet *ct, char c) { return vcall<uint16_t>(ct, CW_WIDEN, c); }
template <> char ctype_narrow<char>(const facet *ct, char c, char d) { return vcall<char>(ct, CT_NARROW, c, d); }
template <> char ctype_narrow<char16_t>(const facet *ct, char16_t c, char d) { return vcall<char>(ct, CW_NARROW, c, d); }
template <> char ctype_narrow<uint16_t>(const facet *ct, uint16_t c, char d) { return vcall<char>(ct, CW_NARROW, c, d); }
template <> bool ctype_is<char>(const facet *ct, short m, char c) { return (((const ctype_char *)ct)->ct.table[(unsigned char)c] & m) != 0; }
template <> bool ctype_is<char16_t>(const facet *ct, short m, char16_t c) { return vcall<bool>(ct, CW_IS, m, c); }
template <> bool ctype_is<uint16_t>(const facet *ct, short m, uint16_t c) { return vcall<bool>(ct, CW_IS, m, c); }
}

/* the num_put/num_get facets: src/msvcp_ios.cpp (they format for the streams) */
namespace msvcp { template <class C> extern locale_id num_put_id; template <class C> extern locale_id num_get_id; }

/* ------------------------------------------------------------------ _Locimp::_Makeloc */
template <class C> static void add_ctype_facets(locimp *l)
{
    if (kind_of<C>() == 0) { tt_Locimp_Addfac_static(l, make_ctype_char("C"), tt_id_value(&tt_ctype_char_id)); tt_Locimp_Addfac_static(l, make_codecvt_char("C"), tt_id_value(&tt_codecvt_char_id)); }
    else {
        tt_Locimp_Addfac_static(l, make_ctype_wide<C>("C"), tt_id_value(kind_of<C>() == 1 ? &tt_ctype_wchar_id : &tt_ctype_short_id));
        tt_Locimp_Addfac_static(l, make_codecvt_wide<C>("C"), tt_id_value(&codecvt_wide_class<C>::id));
    }
}
namespace msvcp { template <class C> facet *make_num_put(const char *); template <class C> facet *make_num_get(const char *); }
template <class C> static void make_loc_facets(const locinfo *li, int cat, locimp *l)
{
    (void)li;
    if (cat & M_CTYPE) add_ctype_facets<C>(l);
    if (cat & M_NUMERIC) {
        tt_Locimp_Addfac_static(l, make_numpunct<C>("C"), tt_id_value(&numpunct_class<C>::id));
        tt_Locimp_Addfac_static(l, make_num_put<C>("C"), tt_id_value(&num_put_id<C>));
        tt_Locimp_Addfac_static(l, make_num_get<C>("C"), tt_id_value(&num_get_id<C>));
    }
}
static WINAPI void tt_Makewloc(const locinfo *li, int cat, locimp *l, const locale_obj *) { make_loc_facets<char16_t>(li, cat, l); }
static WINAPI void tt_Makeushloc(const locinfo *li, int cat, locimp *l, const locale_obj *) { make_loc_facets<uint16_t>(li, cat, l); }
static WINAPI void tt_Makexloc(const locinfo *, int, locimp *, const locale_obj *) {}   /* char16_t/char32_t codecvts come from the headers */
static WINAPI locimp *tt_Makeloc(const locinfo *li, int cat, locimp *l, const locale_obj *from)
{
    make_loc_facets<char>(li, cat, l);
    tt_Makewloc(li, cat, l, from);
    tt_Makeushloc(li, cat, l, from);
    tt_Makexloc(li, cat, l, from);
    l->catmask |= cat;
    yarn_assign_str(&l->name, tt_Locinfo_Getname(li));
    return l;
}

/* ------------------------------------------------------------------ msvcp140_codecvt_ids: codecvt<char16_t/char32_t, char8_t> ids */
static locale_id tt_codecvt_s8_id, tt_codecvt_u8_id, tt_codecvt_sd_id, tt_codecvt_ud_id;
/* msvcp140's own ids for codecvt<char16_t/char32_t, char> (their facets live in the headers) */
static locale_id tt_codecvt_s_id, tt_codecvt_u_id;

TT_EXPORTS("msvcp140", msvcp_locale,
    /* _Yarn */
    { "??0?$_Yarn@D@std@@QEAA@XZ", (void *)yarn_ctor<char> }, { "??0?$_Yarn@D@std@@QEAA@PEBD@Z", (void *)yarn_ctor_str<char> },
    { "??0?$_Yarn@D@std@@QEAA@AEBV01@@Z", (void *)yarn_copy<char> }, { "??1?$_Yarn@D@std@@QEAA@XZ", (void *)yarn_dtor<char> },
    { "??4?$_Yarn@D@std@@QEAAAEAV01@AEBV01@@Z", (void *)yarn_assign<char> }, { "??4?$_Yarn@D@std@@QEAAAEAV01@PEBD@Z", (void *)yarn_assign_str<char> },
    { "?_C_str@?$_Yarn@D@std@@QEBAPEBDXZ", (void *)yarn_c_str<char> }, { "?c_str@?$_Yarn@D@std@@QEBAPEBDXZ", (void *)yarn_c_str<char> },
    { "?_Empty@?$_Yarn@D@std@@QEBA_NXZ", (void *)yarn_empty<char> }, { "?empty@?$_Yarn@D@std@@QEBA_NXZ", (void *)yarn_empty<char> },
    { "?_Tidy@?$_Yarn@D@std@@AEAAXXZ", (void *)yarn_tidy<char> },
    { "??0?$_Yarn@_W@std@@QEAA@XZ", (void *)yarn_ctor<char16_t> }, { "??0?$_Yarn@_W@std@@QEAA@PEB_W@Z", (void *)yarn_ctor_str<char16_t> },
    { "??0?$_Yarn@_W@std@@QEAA@AEBV01@@Z", (void *)yarn_copy<char16_t> }, { "??1?$_Yarn@_W@std@@QEAA@XZ", (void *)yarn_dtor<char16_t> },
    { "??4?$_Yarn@_W@std@@QEAAAEAV01@AEBV01@@Z", (void *)yarn_assign<char16_t> }, { "??4?$_Yarn@_W@std@@QEAAAEAV01@PEB_W@Z", (void *)yarn_assign_str<char16_t> },
    { "?_C_str@?$_Yarn@_W@std@@QEBAPEB_WXZ", (void *)yarn_c_str<char16_t> }, { "?c_str@?$_Yarn@_W@std@@QEBAPEB_WXZ", (void *)yarn_c_str<char16_t> },
    { "?_Empty@?$_Yarn@_W@std@@QEBA_NXZ", (void *)yarn_empty<char16_t> }, { "?empty@?$_Yarn@_W@std@@QEBA_NXZ", (void *)yarn_empty<char16_t> },
    { "?_Tidy@?$_Yarn@_W@std@@AEAAXXZ", (void *)yarn_tidy<char16_t> },
    { "??0?$_Yarn@G@std@@QEAA@XZ", (void *)yarn_ctor<uint16_t> }, { "??0?$_Yarn@G@std@@QEAA@PEBG@Z", (void *)yarn_ctor_str<uint16_t> },
    { "??0?$_Yarn@G@std@@QEAA@AEBV01@@Z", (void *)yarn_copy<uint16_t> }, { "??1?$_Yarn@G@std@@QEAA@XZ", (void *)yarn_dtor<uint16_t> },
    { "??4?$_Yarn@G@std@@QEAAAEAV01@AEBV01@@Z", (void *)yarn_assign<uint16_t> }, { "??4?$_Yarn@G@std@@QEAAAEAV01@PEBG@Z", (void *)yarn_assign_str<uint16_t> },
    { "?_C_str@?$_Yarn@G@std@@QEBAPEBGXZ", (void *)yarn_c_str<uint16_t> }, { "?c_str@?$_Yarn@G@std@@QEBAPEBGXZ", (void *)yarn_c_str<uint16_t> },
    { "?_Empty@?$_Yarn@G@std@@QEBA_NXZ", (void *)yarn_empty<uint16_t> }, { "?empty@?$_Yarn@G@std@@QEBA_NXZ", (void *)yarn_empty<uint16_t> },
    { "?_Tidy@?$_Yarn@G@std@@AEAAXXZ", (void *)yarn_tidy<uint16_t> },
    /* C helpers */
    { "_Getctype", (void *)tt_Getctype }, { "_Getcvt", (void *)tt_Getcvt }, { "_Getcoll", (void *)tt_Getcoll }, { "_Getdateorder", (void *)tt_Getdateorder },
    { "_Getwctype", (void *)tt_Getwctype }, { "_Getwctypes", (void *)tt_Getwctypes }, { "_Mbrtowc", (void *)tt_Mbrtowc }, { "_Wcrtomb", (void *)tt_Wcrtomb },
    { "__Wcrtomb_lk", (void *)tt___Wcrtomb_lk }, { "_Tolower", (void *)tt_Tolower }, { "_Toupper", (void *)tt_Toupper }, { "_Towlower", (void *)tt_Towlower },
    { "_Towupper", (void *)tt_Towupper }, { "_Strcoll", (void *)tt_Strcoll }, { "_Strxfrm", (void *)tt_Strxfrm }, { "_Wcscoll", (void *)tt_Wcscoll },
    { "_Wcsxfrm", (void *)tt_Wcsxfrm },
    /* _Locinfo, _Timevec */
    { "??0_Locinfo@std@@QEAA@PEBD@Z", (void *)tt_Locinfo_ctor }, { "??0_Locinfo@std@@QEAA@HPEBD@Z", (void *)tt_Locinfo_ctor_cat },
    { "??_F_Locinfo@std@@QEAAXXZ", (void *)tt_Locinfo_ctor_default }, { "??1_Locinfo@std@@QEAA@XZ", (void *)tt_Locinfo_dtor },
    { "?_Locinfo_ctor@_Locinfo@std@@SAXPEAV12@PEBD@Z", (void *)tt_Locinfo_ctor_static }, { "?_Locinfo_ctor@_Locinfo@std@@SAXPEAV12@HPEBD@Z", (void *)tt_Locinfo_ctor_cat_static },
    { "?_Locinfo_dtor@_Locinfo@std@@SAXPEAV12@@Z", (void *)tt_Locinfo_dtor_static }, { "?_Locinfo_Addcats@_Locinfo@std@@SAAEAV12@PEAV12@HPEBD@Z", (void *)tt_Locinfo_Addcats_static },
    { "?_Addcats@_Locinfo@std@@QEAAAEAV12@HPEBD@Z", (void *)tt_Locinfo_Addcats }, { "?_Getname@_Locinfo@std@@QEBAPEBDXZ", (void *)tt_Locinfo_Getname },
    { "?_Getctype@_Locinfo@std@@QEBA?AU_Ctypevec@@XZ", (void *)tt_Locinfo_Getctype }, { "?_Getcvt@_Locinfo@std@@QEBA?AU_Cvtvec@@XZ", (void *)tt_Locinfo_Getcvt },
    { "?_Getcoll@_Locinfo@std@@QEBA?AU_Collvec@@XZ", (void *)tt_Locinfo_Getcoll }, { "?_Getdateorder@_Locinfo@std@@QEBAHXZ", (void *)tt_Locinfo_Getdateorder },
    { "?_Getdays@_Locinfo@std@@QEBAPEBDXZ", (void *)tt_Locinfo_Getdays }, { "?_Getmonths@_Locinfo@std@@QEBAPEBDXZ", (void *)tt_Locinfo_Getmonths },
    { "?_W_Getdays@_Locinfo@std@@QEBAPEBGXZ", (void *)tt_Locinfo_W_Getdays }, { "?_W_Getmonths@_Locinfo@std@@QEBAPEBGXZ", (void *)tt_Locinfo_W_Getmonths },
    { "?_Getfalse@_Locinfo@std@@QEBAPEBDXZ", (void *)tt_Locinfo_Getfalse }, { "?_Gettrue@_Locinfo@std@@QEBAPEBDXZ", (void *)tt_Locinfo_Gettrue },
    { "?_Getlconv@_Locinfo@std@@QEBAPEBUlconv@@XZ", (void *)tt_Locinfo_Getlconv }, { "?_Gettnames@_Locinfo@std@@QEBA?AV_Timevec@2@XZ", (void *)tt_Locinfo_Gettnames },
    { "?_W_Gettnames@_Locinfo@std@@QEBA?AV_Timevec@2@XZ", (void *)tt_Locinfo_W_Gettnames },
    { "??0_Timevec@std@@QEAA@PEAX@Z", (void *)tt_Timevec_ctor }, { "??0_Timevec@std@@QEAA@AEBV01@@Z", (void *)tt_Timevec_copy },
    { "??1_Timevec@std@@QEAA@XZ", (void *)tt_Timevec_dtor }, { "??4_Timevec@std@@QEAAAEAV01@AEBV01@@Z", (void *)tt_Timevec_assign },
    { "??_F_Timevec@std@@QEAAXXZ", (void *)tt_Timevec_ctor_default }, { "?_Getptr@_Timevec@std@@QEBAPEAXXZ", (void *)tt_Timevec_Getptr },
    /* facet, _Facet_base, id */
    { "??0facet@locale@std@@IEAA@_K@Z", (void *)tt_facet_ctor }, { "??_Ffacet@locale@std@@QEAAXXZ", (void *)tt_facet_ctor_default },
    { "??1facet@locale@std@@MEAA@XZ", (void *)tt_facet_dtor }, { "?_Incref@facet@locale@std@@UEAAXXZ", (void *)facet_incref_ },
    { "?_Decref@facet@locale@std@@UEAAPEAV_Facet_base@3@XZ", (void *)facet_decref_ }, { "?_Getcat@facet@locale@std@@SA_KPEAPEBV123@PEBV23@@Z", (void *)tt_facet_Getcat },
    { "??_7facet@locale@std@@6B@", (void *)&facet_vtable[1] },
    { "??0_Facet_base@std@@QEAA@XZ", (void *)tt_Facet_base_ctor }, { "??0_Facet_base@std@@QEAA@AEBV01@@Z", (void *)tt_Facet_base_copy },
    { "??1_Facet_base@std@@UEAA@XZ", (void *)tt_Facet_base_dtor }, { "??4_Facet_base@std@@QEAAAEAV01@AEBV01@@Z", (void *)tt_Facet_base_assign },
    { "??_7_Facet_base@std@@6B@", (void *)&facet_base_vtable[1] },
    { "??0id@locale@std@@QEAA@_K@Z", (void *)tt_id_ctor }, { "??_Fid@locale@std@@QEAAXXZ", (void *)tt_id_ctor_default },
    { "??Bid@locale@std@@QEAA_KXZ", (void *)tt_id_value }, { "?_Id_cnt@id@locale@std@@0HA", (void *)&tt_Id_cnt },
    /* _Locimp, locale */
    { "??0_Locimp@locale@std@@AEAA@_N@Z", (void *)tt_Locimp_ctor }, { "??0_Locimp@locale@std@@AEAA@AEBV012@@Z", (void *)tt_Locimp_copy },
    { "??1_Locimp@locale@std@@MEAA@XZ", (void *)tt_Locimp_dtor }, { "?_Locimp_ctor@_Locimp@locale@std@@CAXPEAV123@AEBV123@@Z", (void *)tt_Locimp_ctor_static },
    { "?_Locimp_dtor@_Locimp@locale@std@@CAXPEAV123@@Z", (void *)tt_Locimp_dtor_static },
    { "?_Addfac@_Locimp@locale@std@@AEAAXPEAVfacet@23@_K@Z", (void *)tt_Locimp_Addfac },
    { "?_Locimp_Addfac@_Locimp@locale@std@@CAXPEAV123@PEAVfacet@23@_K@Z", (void *)tt_Locimp_Addfac_static },
    { "?_New_Locimp@_Locimp@locale@std@@CAPEAV123@_N@Z", (void *)tt_New_Locimp }, { "?_New_Locimp@_Locimp@locale@std@@CAPEAV123@AEBV123@@Z", (void *)tt_New_Locimp_copy },
    { "?_Makeloc@_Locimp@locale@std@@CAPEAV123@AEBV_Locinfo@3@HPEAV123@PEBV23@@Z", (void *)tt_Makeloc },
    { "?_Makewloc@_Locimp@locale@std@@CAXAEBV_Locinfo@3@HPEAV123@PEBV23@@Z", (void *)tt_Makewloc },
    { "?_Makeushloc@_Locimp@locale@std@@CAXAEBV_Locinfo@3@HPEAV123@PEBV23@@Z", (void *)tt_Makeushloc },
    { "?_Makexloc@_Locimp@locale@std@@CAXAEBV_Locinfo@3@HPEAV123@PEBV23@@Z", (void *)tt_Makexloc },
    { "?_Clocptr@_Locimp@locale@std@@0PEAV123@EA", (void *)&tt_Clocptr }, { "??_7_Locimp@locale@std@@6B@", (void *)&locimp_vtable[1] },
    { "?_Init@locale@std@@CAPEAV_Locimp@12@_N@Z", (void *)tt_locale_Init }, { "?_Getgloballocale@locale@std@@CAPEAV_Locimp@12@XZ", (void *)tt_Getgloballocale },
    { "?_Setgloballocale@locale@std@@CAXPEAX@Z", (void *)tt_Setgloballocale }, { "?classic@locale@std@@SAAEBV12@XZ", (void *)tt_locale_classic },
    { "?empty@locale@std@@SA?AV12@XZ", (void *)tt_locale_empty }, { "?global@locale@std@@SA?AV12@AEBV12@@Z", (void *)tt_locale_global },
    /* ctype_base, ctype<char> */
    { "??0ctype_base@std@@QEAA@_K@Z", (void *)tt_ctype_base_ctor }, { "??_Fctype_base@std@@QEAAXXZ", (void *)tt_ctype_base_ctor_default },
    { "??1ctype_base@std@@UEAA@XZ", (void *)tt_ctype_base_dtor }, { "??_7ctype_base@std@@6B@", (void *)&ctype_base_vtable[1] },
    { "??0time_base@std@@QEAA@_K@Z", (void *)tt_time_base_ctor }, { "??_Ftime_base@std@@QEAAXXZ", (void *)tt_time_base_ctor_default },
    { "??1time_base@std@@UEAA@XZ", (void *)tt_time_base_dtor }, { "??_7time_base@std@@6B@", (void *)&time_base_vtable[1] },
    { "??0?$ctype@D@std@@QEAA@AEBV_Locinfo@1@_K@Z", (void *)tt_ctype_char_ctor_locinfo }, { "??0?$ctype@D@std@@QEAA@PEBF_N_K@Z", (void *)tt_ctype_char_ctor_table },
    { "??_F?$ctype@D@std@@QEAAXXZ", (void *)tt_ctype_char_ctor_default }, { "??1?$ctype@D@std@@MEAA@XZ", (void *)tt_ctype_char_dtor },
    { "??_7?$ctype@D@std@@6B@", (void *)&ctype_char_vtable[1] }, { "?id@?$ctype@D@std@@2V0locale@2@A", (void *)&tt_ctype_char_id },
    { "?_Getcat@?$ctype@D@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z", (void *)tt_ctype_char_Getcat },
    { "?_Init@?$ctype@D@std@@IEAAXAEBV_Locinfo@2@@Z", (void *)ctype_char_Init }, { "?_Tidy@?$ctype@D@std@@IEAAXXZ", (void *)ctype_char_Tidy },
    { "?classic_table@?$ctype@D@std@@SAPEBFXZ", (void *)tt_ctype_char_classic_table }, { "?table@?$ctype@D@std@@QEBAPEBFXZ", (void *)tt_ctype_char_table },
    { "?table_size@?$ctype@D@std@@2_KB", (void *)&tt_ctype_char_table_size },
    { "?is@?$ctype@D@std@@QEBA_NFD@Z", (void *)tt_ctype_char_is_ch }, { "?is@?$ctype@D@std@@QEBAPEBDPEBD0PEAF@Z", (void *)tt_ctype_char_is },
    { "?scan_is@?$ctype@D@std@@QEBAPEBDFPEBD0@Z", (void *)tt_ctype_char_scan_is }, { "?scan_not@?$ctype@D@std@@QEBAPEBDFPEBD0@Z", (void *)tt_ctype_char_scan_not },
    { "?tolower@?$ctype@D@std@@QEBADD@Z", (void *)tt_ctype_char_tolower_ch }, { "?tolower@?$ctype@D@std@@QEBAPEBDPEADPEBD@Z", (void *)tt_ctype_char_tolower },
    { "?toupper@?$ctype@D@std@@QEBADD@Z", (void *)tt_ctype_char_toupper_ch }, { "?toupper@?$ctype@D@std@@QEBAPEBDPEADPEBD@Z", (void *)tt_ctype_char_toupper },
    { "?widen@?$ctype@D@std@@QEBADD@Z", (void *)tt_ctype_char_widen_ch }, { "?widen@?$ctype@D@std@@QEBAPEBDPEBD0PEAD@Z", (void *)tt_ctype_char_widen },
    { "?narrow@?$ctype@D@std@@QEBADDD@Z", (void *)tt_ctype_char_narrow_ch }, { "?narrow@?$ctype@D@std@@QEBAPEBDPEBD0DPEAD@Z", (void *)tt_ctype_char_narrow },
    { "?do_tolower@?$ctype@D@std@@MEBADD@Z", (void *)ctype_char_do_tolower_ch }, { "?do_tolower@?$ctype@D@std@@MEBAPEBDPEADPEBD@Z", (void *)ctype_char_do_tolower },
    { "?do_toupper@?$ctype@D@std@@MEBADD@Z", (void *)ctype_char_do_toupper_ch }, { "?do_toupper@?$ctype@D@std@@MEBAPEBDPEADPEBD@Z", (void *)ctype_char_do_toupper },
    { "?do_widen@?$ctype@D@std@@MEBADD@Z", (void *)ctype_char_do_widen_ch }, { "?do_widen@?$ctype@D@std@@MEBAPEBDPEBD0PEAD@Z", (void *)ctype_char_do_widen },
    { "?do_narrow@?$ctype@D@std@@MEBADDD@Z", (void *)ctype_char_do_narrow_ch }, { "?do_narrow@?$ctype@D@std@@MEBAPEBDPEBD0DPEAD@Z", (void *)ctype_char_do_narrow },
    /* codecvt_base, codecvt<char> */
    { "??0codecvt_base@std@@QEAA@_K@Z", (void *)tt_codecvt_base_ctor }, { "??_Fcodecvt_base@std@@QEAAXXZ", (void *)tt_codecvt_base_ctor_default },
    { "??1codecvt_base@std@@UEAA@XZ", (void *)tt_codecvt_base_dtor }, { "??_7codecvt_base@std@@6B@", (void *)&codecvt_base_vtable[1] },
    { "?always_noconv@codecvt_base@std@@QEBA_NXZ", (void *)tt_codecvt_base_always_noconv }, { "?max_length@codecvt_base@std@@QEBAHXZ", (void *)tt_codecvt_base_max_length },
    { "?encoding@codecvt_base@std@@QEBAHXZ", (void *)tt_codecvt_base_encoding }, { "?do_always_noconv@codecvt_base@std@@MEBA_NXZ", (void *)codecvt_base_do_always_noconv },
    { "?do_max_length@codecvt_base@std@@MEBAHXZ", (void *)codecvt_base_do_max_length }, { "?do_encoding@codecvt_base@std@@MEBAHXZ", (void *)codecvt_base_do_encoding },
    { "??0?$codecvt@DDU_Mbstatet@@@std@@QEAA@AEBV_Locinfo@1@_K@Z", (void *)tt_codecvt_char_ctor_locinfo }, { "??0?$codecvt@DDU_Mbstatet@@@std@@QEAA@_K@Z", (void *)tt_codecvt_char_ctor },
    { "??_F?$codecvt@DDU_Mbstatet@@@std@@QEAAXXZ", (void *)tt_codecvt_char_ctor_default }, { "??1?$codecvt@DDU_Mbstatet@@@std@@MEAA@XZ", (void *)tt_codecvt_char_dtor },
    { "??_7?$codecvt@DDU_Mbstatet@@@std@@6B@", (void *)&codecvt_char_vtable[1] }, { "?id@?$codecvt@DDU_Mbstatet@@@std@@2V0locale@2@A", (void *)&tt_codecvt_char_id },
    { "?_Getcat@?$codecvt@DDU_Mbstatet@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z", (void *)tt_codecvt_char_Getcat },
    { "?_Init@?$codecvt@DDU_Mbstatet@@@std@@IEAAXAEBV_Locinfo@2@@Z", (void *)tt_codecvt_char_Init },
    { "?do_always_noconv@?$codecvt@DDU_Mbstatet@@@std@@MEBA_NXZ", (void *)codecvt_base_do_always_noconv },
    { "?do_in@?$codecvt@DDU_Mbstatet@@@std@@MEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z", (void *)codecvt_char_do_in },
    { "?do_out@?$codecvt@DDU_Mbstatet@@@std@@MEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z", (void *)codecvt_char_do_out },
    { "?do_unshift@?$codecvt@DDU_Mbstatet@@@std@@MEBAHAEAU_Mbstatet@@PEAD1AEAPEAD@Z", (void *)codecvt_char_do_unshift },
    { "?do_length@?$codecvt@DDU_Mbstatet@@@std@@MEBAHAEAU_Mbstatet@@PEBD1_K@Z", (void *)codecvt_char_do_length },
    { "?in@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z", (void *)tt_codecvt_char_in },
    { "?out@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z", (void *)tt_codecvt_char_out },
    { "?unshift@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEAD1AEAPEAD@Z", (void *)tt_codecvt_char_unshift },
    { "?length@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1_K@Z", (void *)tt_codecvt_char_length },
    /* numpunct ids (the facet itself is header code) */
    { "?id@?$numpunct@D@std@@2V0locale@2@A", (void *)&numpunct_class<char>::id }, { "?id@?$numpunct@_W@std@@2V0locale@2@A", (void *)&numpunct_class<char16_t>::id },
    { "?id@?$numpunct@G@std@@2V0locale@2@A", (void *)&numpunct_class<uint16_t>::id },
    { "?id@?$codecvt@_SDU_Mbstatet@@@std@@2V0locale@2@A", (void *)&tt_codecvt_s_id }, { "?id@?$codecvt@_UDU_Mbstatet@@@std@@2V0locale@2@A", (void *)&tt_codecvt_u_id })

#define WIDE(pat, fn) { MSVCP_N(pat, 1), (void *)fn<char16_t> }, { MSVCP_N(pat, 2), (void *)fn<uint16_t> }
TT_EXPORTS("msvcp140", msvcp_locale_wide,
    /* ctype<wchar_t>, ctype<unsigned short> */
    WIDE("??0?$ctype@#@std@@QEAA@AEBV_Locinfo@1@_K@Z", ctype_wide_ctor_locinfo), WIDE("??0?$ctype@#@std@@QEAA@_K@Z", ctype_wide_ctor),
    WIDE("??_F?$ctype@#@std@@QEAAXXZ", ctype_wide_ctor_default), WIDE("??1?$ctype@#@std@@MEAA@XZ", ctype_wide_dtor),
    { "??_7?$ctype@_W@std@@6B@", (void *)&ctype_wide_class<char16_t>::vtable[1] }, { "??_7?$ctype@G@std@@6B@", (void *)&ctype_wide_class<uint16_t>::vtable[1] },
    { "?id@?$ctype@_W@std@@2V0locale@2@A", (void *)&tt_ctype_wchar_id }, { "?id@?$ctype@G@std@@2V0locale@2@A", (void *)&tt_ctype_short_id },
    WIDE("?_Getcat@?$ctype@#@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z", ctype_wide_Getcat), WIDE("?_Init@?$ctype@#@std@@IEAAXAEBV_Locinfo@2@@Z", ctype_wide_Init),
    WIDE("?_Dowiden@?$ctype@#@std@@IEBA#D@Z", ctype_wide_Dowiden), WIDE("?_Donarrow@?$ctype@#@std@@IEBAD#D@Z", ctype_wide_Donarrow),
    WIDE("?is@?$ctype@#@std@@QEBA_NF#@Z", ctype_wide_is_ch), WIDE("?is@?$ctype@#@std@@QEBAPEB#PEB#0PEAF@Z", ctype_wide_is),
    WIDE("?scan_is@?$ctype@#@std@@QEBAPEB#FPEB#0@Z", ctype_wide_scan_is), WIDE("?scan_not@?$ctype@#@std@@QEBAPEB#FPEB#0@Z", ctype_wide_scan_not),
    WIDE("?tolower@?$ctype@#@std@@QEBA##@Z", ctype_wide_tolower_ch), WIDE("?tolower@?$ctype@#@std@@QEBAPEB#PEA#PEB#@Z", ctype_wide_tolower),
    WIDE("?toupper@?$ctype@#@std@@QEBA##@Z", ctype_wide_toupper_ch), WIDE("?toupper@?$ctype@#@std@@QEBAPEB#PEA#PEB#@Z", ctype_wide_toupper),
    WIDE("?widen@?$ctype@#@std@@QEBA#D@Z", ctype_wide_widen_ch), WIDE("?widen@?$ctype@#@std@@QEBAPEBDPEBD0PEA#@Z", ctype_wide_widen),
    WIDE("?narrow@?$ctype@#@std@@QEBAD#D@Z", ctype_wide_narrow_ch), WIDE("?narrow@?$ctype@#@std@@QEBAPEB#PEB#0DPEAD@Z", ctype_wide_narrow),
    WIDE("?do_is@?$ctype@#@std@@MEBA_NF#@Z", ctype_wide_do_is_ch), WIDE("?do_is@?$ctype@#@std@@MEBAPEB#PEB#0PEAF@Z", ctype_wide_do_is),
    WIDE("?do_scan_is@?$ctype@#@std@@MEBAPEB#FPEB#0@Z", ctype_wide_do_scan_is), WIDE("?do_scan_not@?$ctype@#@std@@MEBAPEB#FPEB#0@Z", ctype_wide_do_scan_not),
    WIDE("?do_tolower@?$ctype@#@std@@MEBA##@Z", ctype_wide_do_tolower_ch), WIDE("?do_tolower@?$ctype@#@std@@MEBAPEB#PEA#PEB#@Z", ctype_wide_do_tolower),
    WIDE("?do_toupper@?$ctype@#@std@@MEBA##@Z", ctype_wide_do_toupper_ch), WIDE("?do_toupper@?$ctype@#@std@@MEBAPEB#PEA#PEB#@Z", ctype_wide_do_toupper),
    WIDE("?do_widen@?$ctype@#@std@@MEBA#D@Z", ctype_wide_do_widen_ch), WIDE("?do_widen@?$ctype@#@std@@MEBAPEBDPEBD0PEA#@Z", ctype_wide_do_widen),
    WIDE("?do_narrow@?$ctype@#@std@@MEBAD#D@Z", ctype_wide_do_narrow_ch), WIDE("?do_narrow@?$ctype@#@std@@MEBAPEB#PEB#0DPEAD@Z", ctype_wide_do_narrow),
    /* codecvt<wchar_t>, codecvt<unsigned short> */
    WIDE("??0?$codecvt@#DU_Mbstatet@@@std@@QEAA@AEBV_Locinfo@1@_K@Z", codecvt_wide_ctor_locinfo), WIDE("??0?$codecvt@#DU_Mbstatet@@@std@@QEAA@_K@Z", codecvt_wide_ctor),
    WIDE("??_F?$codecvt@#DU_Mbstatet@@@std@@QEAAXXZ", codecvt_wide_ctor_default), WIDE("??1?$codecvt@#DU_Mbstatet@@@std@@MEAA@XZ", codecvt_wide_dtor),
    { "??_7?$codecvt@_WDU_Mbstatet@@@std@@6B@", (void *)&codecvt_wide_class<char16_t>::vtable[1] }, { "??_7?$codecvt@GDU_Mbstatet@@@std@@6B@", (void *)&codecvt_wide_class<uint16_t>::vtable[1] },
    { "?id@?$codecvt@_WDU_Mbstatet@@@std@@2V0locale@2@A", (void *)&codecvt_wide_class<char16_t>::id }, { "?id@?$codecvt@GDU_Mbstatet@@@std@@2V0locale@2@A", (void *)&codecvt_wide_class<uint16_t>::id },
    WIDE("?_Getcat@?$codecvt@#DU_Mbstatet@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z", codecvt_wide_Getcat),
    WIDE("?_Init@?$codecvt@#DU_Mbstatet@@@std@@IEAAXAEBV_Locinfo@2@@Z", codecvt_wide_Init),
    WIDE("?do_always_noconv@?$codecvt@#DU_Mbstatet@@@std@@MEBA_NXZ", codecvt_wide_do_always_noconv),
    WIDE("?do_max_length@?$codecvt@#DU_Mbstatet@@@std@@MEBAHXZ", codecvt_wide_do_max_length), WIDE("?do_encoding@?$codecvt@#DU_Mbstatet@@@std@@MEBAHXZ", codecvt_wide_do_encoding),
    WIDE("?do_in@?$codecvt@#DU_Mbstatet@@@std@@MEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEA#3AEAPEA#@Z", codecvt_wide_do_in),
    WIDE("?do_out@?$codecvt@#DU_Mbstatet@@@std@@MEBAHAEAU_Mbstatet@@PEB#1AEAPEB#PEAD3AEAPEAD@Z", codecvt_wide_do_out),
    WIDE("?do_unshift@?$codecvt@#DU_Mbstatet@@@std@@MEBAHAEAU_Mbstatet@@PEAD1AEAPEAD@Z", codecvt_wide_do_unshift),
    WIDE("?do_length@?$codecvt@#DU_Mbstatet@@@std@@MEBAHAEAU_Mbstatet@@PEBD1_K@Z", codecvt_wide_do_length),
    WIDE("?in@?$codecvt@#DU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEA#3AEAPEA#@Z", codecvt_wide_in),
    WIDE("?out@?$codecvt@#DU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEB#1AEAPEB#PEAD3AEAPEAD@Z", codecvt_wide_out),
    WIDE("?unshift@?$codecvt@#DU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEAD1AEAPEAD@Z", codecvt_wide_unshift),
    WIDE("?length@?$codecvt@#DU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1_K@Z", codecvt_wide_length))

TT_EXPORTS("msvcp140_codecvt_ids", msvcp140_codecvt_ids,
    { "?id@?$codecvt@_SDU_Mbstatet@@@std@@2V0locale@2@A", (void *)&tt_codecvt_sd_id }, { "?id@?$codecvt@_S_QU_Mbstatet@@@std@@2V0locale@2@A", (void *)&tt_codecvt_s8_id },
    { "?id@?$codecvt@_UDU_Mbstatet@@@std@@2V0locale@2@A", (void *)&tt_codecvt_ud_id }, { "?id@?$codecvt@_U_QU_Mbstatet@@@std@@2V0locale@2@A", (void *)&tt_codecvt_u8_id })
/* collate, messages, money_get, money_put and moneypunct are header-only templates in Microsoft's
 * STL: msvcp140 exports only their locale::id objects (and moneypunct<_, Intl>::intl) */
static locale_id header_facet_ids[18];
static const bool moneypunct_intl_true = true, moneypunct_intl_false = false;
TT_EXPORTS("msvcp140", msvcp_header_facet_ids,
    { "?id@?$collate@D@std@@2V0locale@2@A", (void *)&header_facet_ids[0] },
    { "?id@?$messages@D@std@@2V0locale@2@A", (void *)&header_facet_ids[1] },
    { "?id@?$money_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@2V0locale@2@A", (void *)&header_facet_ids[2] },
    { "?id@?$money_put@DV?$ostreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@2V0locale@2@A", (void *)&header_facet_ids[3] },
    { "?id@?$moneypunct@D$00@std@@2V0locale@2@A", (void *)&header_facet_ids[4] },
    { "?id@?$moneypunct@D$0A@@std@@2V0locale@2@A", (void *)&header_facet_ids[5] },
    { "?id@?$collate@G@std@@2V0locale@2@A", (void *)&header_facet_ids[6] },
    { "?id@?$messages@G@std@@2V0locale@2@A", (void *)&header_facet_ids[7] },
    { "?id@?$money_get@GV?$istreambuf_iterator@GU?$char_traits@G@std@@@std@@@std@@2V0locale@2@A", (void *)&header_facet_ids[8] },
    { "?id@?$money_put@GV?$ostreambuf_iterator@GU?$char_traits@G@std@@@std@@@std@@2V0locale@2@A", (void *)&header_facet_ids[9] },
    { "?id@?$moneypunct@G$00@std@@2V0locale@2@A", (void *)&header_facet_ids[10] },
    { "?id@?$moneypunct@G$0A@@std@@2V0locale@2@A", (void *)&header_facet_ids[11] },
    { "?id@?$collate@_W@std@@2V0locale@2@A", (void *)&header_facet_ids[12] },
    { "?id@?$messages@_W@std@@2V0locale@2@A", (void *)&header_facet_ids[13] },
    { "?id@?$money_get@_WV?$istreambuf_iterator@_WU?$char_traits@_W@std@@@std@@@std@@2V0locale@2@A", (void *)&header_facet_ids[14] },
    { "?id@?$money_put@_WV?$ostreambuf_iterator@_WU?$char_traits@_W@std@@@std@@@std@@2V0locale@2@A", (void *)&header_facet_ids[15] },
    { "?id@?$moneypunct@_W$00@std@@2V0locale@2@A", (void *)&header_facet_ids[16] },
    { "?id@?$moneypunct@_W$0A@@std@@2V0locale@2@A", (void *)&header_facet_ids[17] },
    { "?intl@?$moneypunct@D$00@std@@2_NB", (void *)&moneypunct_intl_true },
    { "?intl@?$moneypunct@D$0A@@std@@2_NB", (void *)&moneypunct_intl_false },
    { "?intl@?$moneypunct@G$00@std@@2_NB", (void *)&moneypunct_intl_true },
    { "?intl@?$moneypunct@G$0A@@std@@2_NB", (void *)&moneypunct_intl_false },
    { "?intl@?$moneypunct@_W$00@std@@2_NB", (void *)&moneypunct_intl_true },
    { "?intl@?$moneypunct@_W$0A@@std@@2_NB", (void *)&moneypunct_intl_false })
#endif
