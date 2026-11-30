/*
 * Smaller msvcp140 exports (x86-64): the <iomanip> manipulators (setw, setprecision, setbase,
 * setiosflags, resetiosflags), std::set_new_handler/get_new_handler, <random>'s multiprecision
 * helpers (_MP_*) and _Rng_abort, the shared_ptr spin lock, the legacy mutexes (_Mtxinit...,
 * stdext::threads), the wide _WSto* conversions and _To_byte/_To_wide.
 */
#ifdef __x86_64__
#include "msvcp.h"
#include <stdlib.h>

using namespace msvcp;

namespace {
template <class F> F k32(const char *n) { return api<F>("kernel32", n); }
}

/* ------------------------------------------------------------------ <iomanip> */
namespace {
/* _Smanip<T>: { void (*pfn)(ios_base &, T); T arg } (16 bytes, returned through a hidden pointer) */
template <class T> struct smanip { void (CDECL *fn)(ios_base_obj *, T); T arg; };
CDECL void do_setw(ios_base_obj *b, int64_t n) { b->wide = n; }
CDECL void do_setprecision(ios_base_obj *b, int64_t n) { b->prec = n; }
CDECL void do_setbase(ios_base_obj *b, int base)
{
    int f = base == 8 ? F_OCT : base == 10 ? F_DEC : base == 16 ? F_HEX : 0;
    b->fmtfl = (b->fmtfl & ~F_BASEFIELD) | f;
}
CDECL void do_setiosflags(ios_base_obj *b, int mask) { b->fmtfl |= mask & 0xffff; }
CDECL void do_resetiosflags(ios_base_obj *b, int mask) { b->fmtfl &= ~mask; }
}
static WINAPI smanip<int64_t> *tt_setw(smanip<int64_t> *ret, int64_t n) { ret->fn = do_setw; ret->arg = n; return ret; }
static WINAPI smanip<int64_t> *tt_setprecision(smanip<int64_t> *ret, int64_t n) { ret->fn = do_setprecision; ret->arg = n; return ret; }
static WINAPI smanip<int> *tt_setbase(smanip<int> *ret, int base) { ret->fn = do_setbase; ret->arg = base; return ret; }
static WINAPI smanip<int> *tt_setiosflags(smanip<int> *ret, int mask) { ret->fn = do_setiosflags; ret->arg = mask; return ret; }
static WINAPI smanip<int> *tt_resetiosflags(smanip<int> *ret, int mask) { ret->fn = do_resetiosflags; ret->arg = mask; return ret; }

/* ------------------------------------------------------------------ new_handler */
namespace {
typedef void (CDECL *new_handler_t)(void);
new_handler_t new_handler;
/* the C runtime's _PNH: retry the allocation when a handler ran */
CDECL int new_handler_interface(size_t) { new_handler_t h = __atomic_load_n(&new_handler, __ATOMIC_ACQUIRE); if (!h) return 0; h(); return 1; }
}
static WINAPI new_handler_t tt_set_new_handler(new_handler_t h)
{
    new_handler_t old = __atomic_exchange_n(&new_handler, h, __ATOMIC_ACQ_REL);
    api<void *(CDECL *)(void *)>("msvcrt", "_set_new_handler")(h ? (void *)new_handler_interface : nullptr);
    return old;
}
static WINAPI new_handler_t tt_get_new_handler(void) { return __atomic_load_n(&new_handler, __ATOMIC_ACQUIRE); }

/* ------------------------------------------------------------------ <random> helpers */
/* _MP_arr is unsigned long long[5] that only these functions read: here a 192-bit number in its
 * first three words (low first) */
static WINAPI void tt_MP_Mul(uint64_t *w, uint64_t u, uint64_t v)
{
    unsigned __int128 p = (unsigned __int128)u * v;
    w[0] = (uint64_t)p; w[1] = (uint64_t)(p >> 64); w[2] = 0; w[3] = 0; w[4] = 0;
}
static WINAPI void tt_MP_Add(uint64_t *u, uint64_t v)
{
    unsigned __int128 s = (unsigned __int128)u[0] + v;
    u[0] = (uint64_t)s;
    s = (unsigned __int128)u[1] + (uint64_t)(s >> 64);
    u[1] = (uint64_t)s;
    u[2] += (uint64_t)(s >> 64);
}
static WINAPI void tt_MP_Rem(uint64_t *u, uint64_t v)
{
    if (!v) return;
    unsigned __int128 r = u[2] % v;
    r = ((r << 64) | u[1]) % v;
    r = ((r << 64) | u[0]) % v;
    u[0] = (uint64_t)r; u[1] = 0; u[2] = 0;
}
static WINAPI uint64_t tt_MP_Get(uint64_t *u) { return u[0]; }
static WINAPI void tt_Rng_abort(const char *msg) { tt_log("%s\n", msg ? msg : "random number generator failure"); abort(); }

/* ------------------------------------------------------------------ locks */
static int shared_ptr_spin;
static WINAPI void tt_Lock_shared_ptr_spin_lock(void)
{
    while (__atomic_exchange_n(&shared_ptr_spin, 1, __ATOMIC_ACQUIRE)) k32<BOOL (WINAPI *)(void)>("SwitchToThread")();
}
static WINAPI void tt_Unlock_shared_ptr_spin_lock(void) { __atomic_store_n(&shared_ptr_spin, 0, __ATOMIC_RELEASE); }
/* _Rmtx is a CRITICAL_SECTION */
static WINAPI void tt_Mtxinit(void *m) { k32<void (WINAPI *)(void *)>("InitializeCriticalSection")(m); }
static WINAPI void tt_Mtxdst(void *m) { k32<void (WINAPI *)(void *)>("DeleteCriticalSection")(m); }
static WINAPI void tt_Mtxlock(void *m) { k32<void (WINAPI *)(void *)>("EnterCriticalSection")(m); }
static WINAPI void tt_Mtxunlock(void *m) { k32<void (WINAPI *)(void *)>("LeaveCriticalSection")(m); }
static WINAPI void tt_stdext_Mtx_new(void **p)
{
    *p = tt_heap_alloc(40 /* CRITICAL_SECTION */, true);
    if (*p) tt_Mtxinit(*p);
}
static WINAPI void tt_stdext_Mtx_delete(void *p) { if (p) { tt_Mtxdst(p); tt_heap_free(p); } }
static WINAPI void tt_stdext_Mtx_lock(void *p) { tt_Mtxlock(p); }
static WINAPI void tt_stdext_Mtx_unlock(void *p) { tt_Mtxunlock(p); }

/* ------------------------------------------------------------------ wide conversions */
/* the number's characters are ASCII: convert those, then map the end back */
namespace {
template <class T, class F> T wsto(F narrow_fn, const char16_t *s, char16_t **end, int32_t pten, int *perr)
{
    char buf[512]; size_t n = 0;
    while (s[n] && s[n] < 0x80 && n + 1 < sizeof buf) { buf[n] = (char)s[n]; n++; }
    buf[n] = 0;
    char *e;
    T v = narrow_fn(buf, &e, pten, perr);
    if (end) *end = (char16_t *)s + (e - buf);
    return v;
}
}
#define WSTO(name, T)                                                                              \
    static WINAPI T tt_W##name##x(const char16_t *s, char16_t **e, int32_t p, int *err)              \
    { return wsto<T>(api<T (WINAPI *)(const char *, char **, int32_t, int *)>("msvcp140", "_" #name "x"), s, e, p, err); } \
    static WINAPI T tt_W##name(const char16_t *s, char16_t **e, int32_t p)                           \
    { auto f = api<T (WINAPI *)(const char *, char **, int32_t)>("msvcp140", "_" #name);               \
      return wsto<T>([f](const char *b, char **en, int32_t pt, int *) { return f(b, en, pt); }, s, e, p, nullptr); }
WSTO(Stod, double) WSTO(Stof, float) WSTO(Stold, double)

/* _To_byte/_To_wide: path conversions in the ANSI code page (MAX_PATH buffers); like Microsoft's they
 * return the converted length with the terminator (bug: the builtin returned the buffer) */
static WINAPI int tt_To_byte(const char16_t *src, char *dst)
{
    return k32<int (WINAPI *)(UINT, DWORD, const char16_t *, int, char *, int, const char *, BOOL *)>("WideCharToMultiByte")(0, 0, src, -1, dst, 260, nullptr, nullptr);
}
static WINAPI int tt_To_wide(const char *src, char16_t *dst)
{
    return k32<int (WINAPI *)(UINT, DWORD, const char *, int, char16_t *, int)>("MultiByteToWideChar")(0, 0, src, -1, dst, 260);
}
static WINAPI void *tt_Crt_new_delete_assign(void *self, const void *) { return self; }

TT_EXPORTS("msvcp140", msvcp_misc,
    { "?setw@std@@YA?AU?$_Smanip@_J@1@_J@Z", (void *)tt_setw }, { "?setprecision@std@@YA?AU?$_Smanip@_J@1@_J@Z", (void *)tt_setprecision },
    { "?setbase@std@@YA?AU?$_Smanip@H@1@H@Z", (void *)tt_setbase }, { "?setiosflags@std@@YA?AU?$_Smanip@H@1@H@Z", (void *)tt_setiosflags },
    { "?resetiosflags@std@@YA?AU?$_Smanip@H@1@H@Z", (void *)tt_resetiosflags },
    { "?set_new_handler@std@@YAP6AXXZP6AXXZ@Z", (void *)tt_set_new_handler }, { "?get_new_handler@std@@YAP6AXXZXZ", (void *)tt_get_new_handler },
    { "?_MP_Mul@std@@YAXQEA_K_K1@Z", (void *)tt_MP_Mul }, { "?_MP_Add@std@@YAXQEA_K_K@Z", (void *)tt_MP_Add },
    { "?_MP_Rem@std@@YAXQEA_K_K@Z", (void *)tt_MP_Rem }, { "?_MP_Get@std@@YA_KQEA_K@Z", (void *)tt_MP_Get },
    { "?_Rng_abort@std@@YAXPEBD@Z", (void *)tt_Rng_abort },
    { "_Lock_shared_ptr_spin_lock", (void *)tt_Lock_shared_ptr_spin_lock }, { "_Unlock_shared_ptr_spin_lock", (void *)tt_Unlock_shared_ptr_spin_lock },
    { "_Mtxinit", (void *)tt_Mtxinit }, { "_Mtxdst", (void *)tt_Mtxdst }, { "_Mtxlock", (void *)tt_Mtxlock }, { "_Mtxunlock", (void *)tt_Mtxunlock },
    { "?_Mtx_new@threads@stdext@@YAXAEAPEAX@Z", (void *)tt_stdext_Mtx_new }, { "?_Mtx_delete@threads@stdext@@YAXPEAX@Z", (void *)tt_stdext_Mtx_delete },
    { "?_Mtx_lock@threads@stdext@@YAXPEAX@Z", (void *)tt_stdext_Mtx_lock }, { "?_Mtx_unlock@threads@stdext@@YAXPEAX@Z", (void *)tt_stdext_Mtx_unlock },
    { "_WStod", (void *)tt_WStod }, { "_WStodx", (void *)tt_WStodx }, { "_WStof", (void *)tt_WStof }, { "_WStofx", (void *)tt_WStofx },
    { "_WStold", (void *)tt_WStold }, { "_WStoldx", (void *)tt_WStoldx },
    { "_To_byte", (void *)tt_To_byte }, { "_To_wide", (void *)tt_To_wide },
    { "??4_Crt_new_delete@std@@QEAAAEAU01@AEBU01@@Z", (void *)tt_Crt_new_delete_assign },
    { "??4_Crt_new_delete@std@@QEAAAEAU01@$$QEAU01@@Z", (void *)tt_Crt_new_delete_assign })
#endif
