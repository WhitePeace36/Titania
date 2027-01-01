/*
 * Interface descriptions and the marshaller of out-of-process COM (include/orpc.h):
 *
 *  - put/get/release: a value of a type tree to and from Titania's wire format (little-endian, sizes
 *    independent of the architecture: pointer-sized integers travel as 8 bytes, pointers as a presence
 *    byte, strings and arrays with their length, interfaces as object references).
 *  - lookup(iid): the description of an interface, in this order
 *      1. builtin: IClassFactory, IDispatch (DISPPARAMS with by-reference arguments, EXCEPINFO), the
 *         connection-point and enumerator interfaces automation uses, IServiceProvider, IOleWindow and
 *         the shell interfaces of Explorer's ShellWindows (src/explorer.cpp);
 *      2. Interface\{iid}\ProxyStubClsid32 naming a MIDL proxy/stub DLL: the /Oicf procedure and type
 *         format strings of its ProxyFileInfo tables (base types, pointers, strings, interface pointers
 *         with constant IIDs or iid_is, conformant arrays, flat and complex structures, BSTR/VARIANT/
 *         SAFEARRAY/HWND user marshals); methods inherited from IDispatch or another delegated base come
 *         from the base's description;
 *      3. Interface\{iid}\TypeLib (oleautomation and dual interfaces, ProxyStubClsid32 = the type
 *         library marshaller): the MSFT type library's FUNCDESCs, base interfaces, records and aliases;
 *         a pure dispinterface is called through IDispatch.
 *    What none of them can describe (unions, pipes, transmit_as, SLTG type libraries) has no marshaller:
 *    a QueryInterface for it fails with E_NOINTERFACE, as on Windows when no proxy is registered.
 */
#include "titania.h"
#include "orpc.h"
#include "util/box_vec.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/fd_io.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/guid_hash.h"
#include "util/rwlock.h"
#include "util/stack_room.h"
#include "util/oleaut_decl.h"
#include "util/read_once.h"
#include "util/try_alloc.h"
#include <atomic>
#include <new>
#include <time.h>
#include <unordered_map>
#include <pthread.h>
#include <string>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace orpc;

namespace {
#define ORPC_API(dll, name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "" dll, "" name); })
constexpr HRESULT BAD_STUB_DATA = (HRESULT)0x800706F7, DISP_E_BADVARTYPE_ = (HRESULT)0x80020008;
constexpr uint32_t PTR = sizeof(void *);

struct Api {
    void *(WINAPI *sacreate)(USHORT, UINT, void *);
    HRESULT (WINAPI *savt)(void *, USHORT *);
    HRESULT (WINAPI *sadestroy)(void *);
};
Api api_;
bool api_ok;
const Api &A()
{
    if (!__atomic_load_n(&api_ok, __ATOMIC_ACQUIRE)) {   /* idempotent: racing threads store the same values */
        api_.sacreate = ORPC_API("oleaut32", "SafeArrayCreate", void *(WINAPI *)(USHORT, UINT, void *));
        api_.savt = ORPC_API("oleaut32", "SafeArrayGetVartype", HRESULT (WINAPI *)(void *, USHORT *));
        api_.sadestroy = ORPC_API("oleaut32", "SafeArrayDestroy", HRESULT (WINAPI *)(void *));
        __atomic_store_n(&api_ok, true, __ATOMIC_RELEASE);
    }
    return api_;
}
void *zalloc(size_t n) { void *p = tt_CoTaskMemAlloc(n ? n : 1); if (p) memset(p, 0, n ? n : 1); return p; }

TT_GUID(IID_IDispatch_, 0x00020400, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

/* VARIANT and SAFEARRAY as the marshaller sees them */
struct VAR { USHORT vt, r1, r2, r3; union { int8_t i1; int16_t i2; int32_t i4; int64_t i8; void *p; WCHAR *bstr; tt::IUnknown *unk; struct { void *pv, *rec; } r; }; };
static_assert(sizeof(VAR) == (TT_64 ? 24 : 16));
struct SABOUND { ULONG cElements; LONG lLbound; };
struct SA { USHORT cDims, fFeatures; ULONG cbElements, cLocks; void *pvData; SABOUND rgsabound[1]; };
struct DISPPARAMS_ { VAR *rgvarg; LONG *rgdispidNamedArgs; UINT cArgs, cNamedArgs; };
struct EXCEPINFO_ { WORD wCode, wReserved; WCHAR *bstrSource, *bstrDescription, *bstrHelpFile; DWORD dwHelpContext; void *pvReserved, *pfnDeferredFillIn; LONG scode; };

/* ---- primitive types ---- */
constexpr Type mk(uint8_t k, uint32_t mem) { Type t; t.kind = k; t.mem = mem; t.align = mem > 8 ? 8 : mem; return t; }
const Type T_I1 = mk(K_I1, 1), T_I2 = mk(K_I2, 2), T_I4 = mk(K_I4, 4), T_I8 = mk(K_I8, 8), T_R4 = mk(K_R4, 4), T_R8 = mk(K_R8, 8),
           T_PTRINT = mk(K_PTRINT, PTR), T_BSTR = mk(K_BSTR, PTR), T_WSTR = mk(K_WSTR, PTR), T_CSTR = mk(K_CSTR, PTR),
           T_VARIANT = mk(K_VARIANT, sizeof(VAR)), T_GUID = mk(K_FLAT, 16), T_SKIP = mk(K_SKIP, PTR), T_SA = mk(K_SAFEARRAY, PTR),
           T_DECIMAL = mk(K_FLAT, 16);

/* type nodes made at run time live as long as the process (descriptions are cached) */
Type *newtype(const Type &t) { return new (std::nothrow) Type(t); }
const Type *ptr_to(const Type *sub, bool unique = false) { if (!sub) return nullptr; Type t = mk(K_PTR, PTR); t.sub = sub; t.unique = unique; return newtype(t); }
const Type *iface(const GUID *iid) { Type t = mk(K_IFACE, PTR); t.iid = iid; return newtype(t); }
const Type *iface_is(int16_t param) { Type t = mk(K_IFACE, PTR); t.iid_is.src = param; return newtype(t); }
const Type *carray(const Type *sub, int16_t param, bool deref = false) { if (!sub) return nullptr; Type t = mk(K_CARRAY, PTR); t.sub = sub; t.size_is.src = param; t.size_is.deref = deref; return newtype(t); }
}

/* ================================================================== serialisation */

uint32_t orpc::eval(const Corr &k, const Ctx &c)
{
    if (k.constant >= 0) return (uint32_t)k.constant;
    if (k.src < 0) return 0;
    const uint8_t *p;
    if (k.field) { if (!c.parent) return 0; p = c.parent + k.src; }
    else { if (!c.m || k.src >= c.m->n || !c.frame) return 0; p = c.frame + c.m->p[k.src].off; }
    if (k.deref) { p = *(const uint8_t *const *)p; if (!p) return 0; }
    int64_t v = k.width == 1 ? *(const int8_t *)p : k.width == 2 ? *(const int16_t *)p : k.width == 8 ? *(const int64_t *)p : *(const int32_t *)p;
    switch (k.op) {   /* NDR's FC_DIV_2, FC_MULT_2, FC_ADD_1, FC_SUB_1 */
    case 0x55: v /= 2; break;
    case 0x56: v *= 2; break;
    case 0x57: v += 1; break;
    case 0x58: v -= 1; break;
    }
    return v < 0 ? 0 : (uint32_t)v;
}
static const GUID &iid_of(const Type *t, const Ctx &c)
{
    if (t->iid) return *t->iid;
    const Corr &k = t->iid_is;
    const uint8_t *p = nullptr;
    if (k.field && c.parent) p = c.parent + k.src;
    else if (!k.field && c.m && k.src >= 0 && k.src < c.m->n && c.frame) p = c.frame + c.m->p[k.src].off;
    const GUID *g = p ? *(const GUID *const *)p : nullptr;
    return g ? *g : IID_IUnknown;
}

static void put_bstr(Wr &w, WCHAR *s)
{
    if (!s) { w.v<uint32_t>(~0u); return; }
    uint32_t n = tt_SysStringByteLen(s);
    if (n == ~0u) n = 0;
    w.v(n); w.put(s, n);
}
static WCHAR *get_bstr(Rd &r)
{
    uint32_t n = r.v<uint32_t>();
    if (n == ~0u || r.err) return nullptr;
    if (n > (size_t)(r.e - r.p)) { r.err = BAD_STUB_DATA; return nullptr; }
    WCHAR *s = tt_SysAllocStringByteLen((const char *)r.p, n);
    r.p += n;
    return s;
}
static void put_iface(Wr &w, tt::IUnknown *u, const GUID &iid)
{
    if (!u) { w.v<uint8_t>(0); return; }
    ObjRef ref;
    HRESULT hr = export_itf(u, iid, w.peer, &ref);
    if (hr < 0) { if (w.err >= 0) w.err = hr; w.v<uint8_t>(0); return; }
    if (w.exported && ((ref.pid == (DWORD)getpid() && !(ref.flags & REF_NOREF)) || (ref.flags & REF_SENDER))) {
        if (!tt::try_vec_grow(*w.exported, w.exported->size() + 1)) {
            unexport_ref(ref, w.peer);
            if (w.err >= 0) w.err = E_OUTOFMEMORY;
            w.v<uint8_t>(0);
            return;
        }
        w.exported->push_back(ref);
    }
    w.v<uint8_t>(1); w.v(ref);
}
static tt::IUnknown *get_iface(Rd &r, const GUID &iid)
{
    if (!r.v<uint8_t>() || r.err) return nullptr;
    ObjRef ref = r.v<ObjRef>();
    if (r.err) return nullptr;
    void *out = nullptr;
    HRESULT hr = import_itf(ref, iid, &out, r.peer);
    if (hr < 0 && r.err >= 0) r.err = hr;
    return (tt::IUnknown *)out;
}

/* the element type of a SAFEARRAY / scalar size of a variant type; null: not marshallable */
static const Type *vt_type(USHORT vt)
{
    static const Type unk = [] { Type t = mk(K_IFACE, PTR); t.iid = &IID_IUnknown; return t; }();
    static const Type disp = [] { Type t = mk(K_IFACE, PTR); t.iid = &IID_IDispatch_; return t; }();
    switch (vt) {
    case VT_I1: case VT_UI1: return &T_I1;
    case VT_I2: case VT_UI2: case VT_BOOL: return &T_I2;
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_R4: case VT_ERROR: case VT_HRESULT: return &T_I4;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: return &T_I8;
    case VT_BSTR: return &T_BSTR;
    case VT_VARIANT: return &T_VARIANT;
    case VT_UNKNOWN: return &unk;
    case VT_DISPATCH: return &disp;
    case VT_DECIMAL: return &T_DECIMAL;
    case VT_INT_PTR: case VT_UINT_PTR: return &T_PTRINT;
    }
    return nullptr;
}

/* nesting of variants and arrays in one value: bound by real stack room rather than an artificial depth cap */
struct DepthW { Wr &w; bool ok; DepthW(Wr &x) : w(x), ok(!tt_stack_ends(65536)) { if (!ok && w.err >= 0) w.err = BAD_STUB_DATA; } };
struct DepthR { Rd &r; bool ok; DepthR(Rd &x) : r(x), ok(!tt_stack_ends(65536)) { if (!ok) r.err = BAD_STUB_DATA; } };

static void put_sa(Wr &w, SA *sa, const Ctx &c)
{
    if (!sa) { w.v<uint8_t>(0); return; }
    DepthW dg(w);
    if (!dg.ok) { w.v<uint8_t>(0); return; }
    if (!tt_mem_readable(sa, sizeof(SA))) { if (w.err >= 0) w.err = BAD_STUB_DATA; w.v<uint8_t>(0); return; }
    USHORT dims = 0;
    ULONG cb = 0;
    void *pv_raw = nullptr;
    tt_read_once(dims, &sa->cDims);
    tt_read_once(cb, &sa->cbElements);
    tt_read_once(pv_raw, &sa->pvData);
    const uint8_t *p = (const uint8_t *)pv_raw;
    if (dims > 1) {
        size_t extra = 0, hdr_sz = 0;
        if (__builtin_mul_overflow((size_t)(dims - 1), sizeof(SABOUND), &extra) ||
            __builtin_add_overflow(sizeof(SA), extra, &hdr_sz) ||
            !tt_mem_readable(sa, hdr_sz)) {
            if (w.err >= 0) w.err = BAD_STUB_DATA;
            w.v<uint8_t>(0);
            return;
        }
    }
    USHORT vt = 0;
    if (A().savt(sa, &vt) < 0) vt = 0;
    const Type *et = vt_type(vt);
    if (!et) { if (w.err >= 0) w.err = DISP_E_BADVARTYPE_; w.v<uint8_t>(0); return; }
    w.v<uint8_t>(1); w.v(vt); w.v(dims);
    uint64_t n = dims ? 1 : 0;
    for (int d = 0; d < dims; d++) {   /* natural order: rgsabound holds the last dimension first */
        SABOUND b{};
        if (!tt_peek_copy(&b, &sa->rgsabound[dims - 1 - d], sizeof(b))) {
            if (w.err >= 0) w.err = BAD_STUB_DATA;
            return;
        }
        w.v<uint32_t>(b.cElements); w.v<int32_t>(b.lLbound);
        if (__builtin_mul_overflow(n, (uint64_t)b.cElements, &n)) { if (w.err >= 0) w.err = BAD_STUB_DATA; return; }
    }
    if (!p) n = 0;
    uint64_t bytes = 0;
    if (__builtin_mul_overflow(n, (uint64_t)cb, &bytes) || bytes > SIZE_MAX) {
        if (w.err >= 0) w.err = BAD_STUB_DATA;
        return;
    }
    bool is_flat = (et->kind == K_FLAT || (et->kind >= K_I1 && et->kind <= K_R8));
    if (!is_flat && n > 0 && cb < et->mem) { if (w.err >= 0) w.err = BAD_STUB_DATA; return; }
    if (bytes > 0 && !tt_mem_readable(p, (size_t)bytes)) { if (w.err >= 0) w.err = BAD_STUB_DATA; return; }
    if (is_flat) { if (bytes) w.put(p, (size_t)bytes); return; }
    for (uint64_t i = 0; i < n && w.err >= 0; i++) {
        const uint8_t *el = p + i * cb;
        if (!tt_mem_readable(el, et->mem)) { w.err = BAD_STUB_DATA; return; }
        put(w, et, el, c);
    }
}
/* want: the element type the receiver declared (0: any); an array of another kind is refused (the callee
 * would read BSTRs as integers or the other way round) */
static SA *get_sa(Rd &r, const Ctx &c, USHORT want)
{
    if (!r.v<uint8_t>() || r.err) return nullptr;
    DepthR dg(r);
    if (!dg.ok) return nullptr;
    USHORT vt = r.v<USHORT>(), dims = r.v<USHORT>();
    const Type *et = vt_type(vt);
    if (!et || !dims || dims > 64 || (want && vt_type(want) != et)) { r.err = BAD_STUB_DATA; return nullptr; }
    SABOUND b[64];
    uint64_t n = 1;
    for (int d = 0; d < dims; d++) {
        b[d].cElements = r.v<uint32_t>();
        b[d].lLbound = r.v<int32_t>();
        if (__builtin_mul_overflow(n, (uint64_t)b[d].cElements, &n)) { r.err = BAD_STUB_DATA; return nullptr; }
    }
    const bool is_flat = (et->kind == K_FLAT || (et->kind >= K_I1 && et->kind <= K_R8));
    uint64_t min_wire = 0;
    if (r.err || (is_flat ? (__builtin_mul_overflow(n, (uint64_t)et->mem, &min_wire) || min_wire > (uint64_t)(r.e - r.p))
                          : n > (uint64_t)(r.e - r.p))) { r.err = BAD_STUB_DATA; return nullptr; }
    SA *sa = (SA *)A().sacreate(vt, dims, b);
    if (!sa) { r.err = E_OUTOFMEMORY; return nullptr; }
    uint8_t *p = (uint8_t *)sa->pvData;
    if (is_flat) {
        uint64_t bytes = 0;
        if (__builtin_mul_overflow(n, (uint64_t)sa->cbElements, &bytes) || bytes > SIZE_MAX) { r.err = BAD_STUB_DATA; return sa; }
        r.get(p, (size_t)bytes);
    } else for (uint64_t i = 0; i < n && !r.err; i++) get(r, et, p + i * sa->cbElements, c);
    return sa;
}

static void put_variant(Wr &w, const VAR *v, const Ctx &c);
static void get_variant(Rd &r, VAR *v, const Ctx &c);
/* a VARIANT's type: only VT_BYREF and VT_ARRAY as flags, and VT_VARIANT only by reference or in an array
 * (bug: a plain VT_VARIANT was read as a whole VARIANT into the 16-byte value of the outer one, a heap
 * overflow on the receiver and an over-read on the sender) */
static bool vt_valid(USHORT vt)
{
    if (vt & ~(VT_BYREF | VT_ARRAY | VT_TYPEMASK)) return false;
    return (vt & (VT_BYREF | VT_ARRAY)) || (vt & VT_TYPEMASK) != VT_VARIANT;
}
/* the value a variant holds (or points at with VT_BYREF), by its type */
static void put_vval(Wr &w, USHORT vt, const void *p, const Ctx &c)
{
    if (vt & VT_ARRAY) { put_sa(w, *(SA *const *)p, c); return; }
    switch (vt) {
    case VT_EMPTY: case VT_NULL: return;
    case VT_VARIANT: put_variant(w, (const VAR *)p, c); return;
    case VT_DECIMAL: w.put((const uint8_t *)p + 2, 14); return;   /* in a VARIANT the DECIMAL's wReserved is vt */
    case VT_RECORD: if (w.err >= 0) w.err = DISP_E_BADVARTYPE_; return;
    }
    const Type *t = vt_type(vt);
    if (!t) { if (w.err >= 0) w.err = DISP_E_BADVARTYPE_; return; }
    put(w, t, p, c);
}
static void get_vval(Rd &r, USHORT vt, void *p, const Ctx &c)
{
    if (vt & VT_ARRAY) { *(SA **)p = get_sa(r, c, vt & VT_TYPEMASK); return; }
    switch (vt) {
    case VT_EMPTY: case VT_NULL: return;
    case VT_VARIANT: get_variant(r, (VAR *)p, c); return;
    case VT_DECIMAL: r.get((uint8_t *)p + 2, 14); return;
    }
    const Type *t = vt_type(vt);
    if (!t) { r.err = BAD_STUB_DATA; return; }
    get(r, t, p, c);
}
static size_t vval_size(USHORT vt) { if (vt & VT_ARRAY) return PTR; if (vt == VT_VARIANT) return sizeof(VAR); const Type *t = vt_type(vt); return t ? t->mem : 0; }
static void put_variant(Wr &w, const VAR *v, const Ctx &c)
{
    DepthW dg(w);
    if (!dg.ok) { w.v<USHORT>(VT_EMPTY); return; }
    USHORT vt = v->vt;
    if (!vt_valid(vt)) { if (w.err >= 0) w.err = DISP_E_BADVARTYPE_; w.v<USHORT>(VT_EMPTY); return; }
    w.v(vt);
    if (vt & VT_BYREF) {
        const void *p = v->p;
        w.v<uint8_t>(p != nullptr);
        if (p) put_vval(w, vt & ~VT_BYREF, p, c);
        return;
    }
    if (vt == VT_DECIMAL) { put_vval(w, vt, v, c); return; }
    put_vval(w, vt, &v->i8, c);
}
static void get_variant(Rd &r, VAR *v, const Ctx &c)
{
    memset(v, 0, sizeof *v);
    DepthR dg(r);
    if (!dg.ok) return;
    USHORT vt = r.v<USHORT>();
    if (r.err) return;
    if (!vt_valid(vt)) { r.err = BAD_STUB_DATA; return; }
    if (vt & VT_BYREF) {
        /* the receiver owns the storage it points at (release() frees it) */
        if (!r.v<uint8_t>()) { v->vt = vt; return; }
        size_t n = vval_size(vt & ~VT_BYREF);
        if (!n) { r.err = BAD_STUB_DATA; return; }
        void *p = zalloc(n);
        if (!p) { r.err = E_OUTOFMEMORY; return; }
        get_vval(r, vt & ~VT_BYREF, p, c);
        v->vt = vt; v->p = p;
        return;
    }
    if (vt == VT_DECIMAL) { get_vval(r, vt, v, c); v->vt = vt; return; }
    get_vval(r, vt, &v->i8, c);
    v->vt = vt;
}
static void release_vval(USHORT vt, void *p)
{
    if (vt & VT_ARRAY) { if (*(SA **)p) A().sadestroy(*(SA **)p); *(SA **)p = nullptr; return; }
    if (vt == VT_VARIANT) { release(&T_VARIANT, p); return; }
    if (const Type *t = vt_type(vt)) release(t, p);
}

void orpc::put(Wr &w, const Type *t, const void *mem, const Ctx &c)
{
    switch (t->kind) {
    case K_I1: w.put(mem, 1); break;
    case K_I2: w.put(mem, 2); break;
    case K_I4: case K_R4: w.put(mem, 4); break;
    case K_I8: case K_R8: w.put(mem, 8); break;
    case K_PTRINT: w.v<int64_t>((intptr_t)*(void *const *)mem); break;
    case K_BSTR: put_bstr(w, *(WCHAR *const *)mem); break;
    case K_WSTR: {
        const WCHAR *s = *(const WCHAR *const *)mem;
        if (!s) { w.v<uint32_t>(~0u); break; }
        size_t len = 0, n = 0, bytes = 0;
        const size_t max_chars = (size_t)(~0u - 1u) < SIZE_MAX / sizeof(WCHAR) ? (size_t)(~0u - 1u) : SIZE_MAX / sizeof(WCHAR);
        if (!tt_safe_cwcsnlen(s, max_chars, &len) ||
            __builtin_add_overflow(len, (size_t)1, &n) || n >= ~0u ||
            !tt::checked_mul(n, sizeof(WCHAR), &bytes)) {
            if (w.err >= 0) w.err = BAD_STUB_DATA;
            break;
        }
        w.v<uint32_t>((uint32_t)n); w.put(s, bytes);
        break;
    }
    case K_CSTR: {
        const char *s = *(const char *const *)mem;
        if (!s) { w.v<uint32_t>(~0u); break; }
        size_t len = 0, n = 0;
        if (!tt_safe_cstrnlen(s, (size_t)(~0u - 1u), &len) ||
            __builtin_add_overflow(len, (size_t)1, &n) || n >= ~0u) {
            if (w.err >= 0) w.err = BAD_STUB_DATA;
            break;
        }
        w.v<uint32_t>((uint32_t)n); w.put(s, n);
        break;
    }
    case K_VARIANT: put_variant(w, (const VAR *)mem, c); break;
    case K_IFACE: put_iface(w, *(tt::IUnknown *const *)mem, iid_of(t, c)); break;
    case K_PTR: {
        const void *p = *(const void *const *)mem;
        w.v<uint8_t>(p != nullptr);
        if (p) put(w, t->sub, p, c);
        break;
    }
    case K_STRUCT: {
        Ctx cc = c; cc.parent = (const uint8_t *)mem;
        for (uint32_t i = 0; i < t->count && w.err >= 0; i++) put(w, t->fields[i].t, (const uint8_t *)mem + t->fields[i].off, cc);
        break;
    }
    case K_CARRAY: {
        const uint8_t *p = *(const uint8_t *const *)mem;
        if (!p) { w.v<uint8_t>(0); break; }
        uint32_t n = eval(t->size_is, c);
        const Type *e = t->sub;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, (size_t)e->mem, &bytes) ||
            (bytes && !tt_mem_readable(p, bytes))) {
            if (w.err >= 0) w.err = BAD_STUB_DATA;
            break;
        }
        w.v<uint8_t>(1);
        w.v(n);
        if (e->kind == K_FLAT || (e->kind >= K_I1 && e->kind <= K_R8)) {
            w.put(p, bytes);
        } else {
            for (uint32_t i = 0; i < n && w.err >= 0; i++) put(w, e, p + (size_t)i * e->mem, c);
        }
        break;
    }
    case K_FLAT: w.put(mem, t->mem); break;
    case K_SAFEARRAY: put_sa(w, *(SA *const *)mem, c); break;
    case K_DISPPARAMS: {
        const DISPPARAMS_ *dp = *(const DISPPARAMS_ *const *)mem;
        if (!dp) { w.v<uint8_t>(0); break; }
        DISPPARAMS_ d{};
        if (!tt_peek_copy(&d, dp, sizeof d)) { if (w.err >= 0) w.err = BAD_STUB_DATA; break; }
        uint32_t na = d.rgvarg ? d.cArgs : 0, nn = d.rgdispidNamedArgs ? d.cNamedArgs : 0;
        size_t vbytes = 0, nbytes = 0;
        if (!tt::checked_mul((size_t)na, sizeof(VAR), &vbytes) ||
            !tt::checked_mul((size_t)nn, sizeof(LONG), &nbytes) ||
            (vbytes && !tt_mem_readable(d.rgvarg, vbytes)) ||
            (nbytes && !tt_mem_readable(d.rgdispidNamedArgs, nbytes))) {
            if (w.err >= 0) w.err = BAD_STUB_DATA;
            break;
        }
        w.v<uint8_t>(1);
        w.v(na); w.v(nn);
        for (uint32_t i = 0; i < na && w.err >= 0; i++) {
            VAR v{};
            if (!tt_peek_copy(&v, &d.rgvarg[i], sizeof v)) { if (w.err >= 0) w.err = BAD_STUB_DATA; break; }
            put_variant(w, &v, c);
        }
        if (nbytes && w.err >= 0) {
            if (!tt_mem_readable(d.rgdispidNamedArgs, nbytes)) { w.err = BAD_STUB_DATA; break; }
            w.put(d.rgdispidNamedArgs, nbytes);
        }
        break;
    }
    case K_SKIP: break;
    }
}

void orpc::get(Rd &r, const Type *t, void *mem, const Ctx &c)
{
    if (r.err) return;
    switch (t->kind) {
    case K_I1: r.get(mem, 1); break;
    case K_I2: r.get(mem, 2); break;
    case K_I4: case K_R4: r.get(mem, 4); break;
    case K_I8: case K_R8: r.get(mem, 8); break;
    case K_PTRINT: *(intptr_t *)mem = (intptr_t)r.v<int64_t>(); break;
    case K_BSTR: *(WCHAR **)mem = get_bstr(r); break;
    case K_WSTR: case K_CSTR: {
        uint32_t n = r.v<uint32_t>();
        size_t unit = t->kind == K_WSTR ? 2 : 1;
        if (n == ~0u || r.err) { *(void **)mem = nullptr; break; }
        if (!n || n > (size_t)(r.e - r.p) / unit) { r.err = BAD_STUB_DATA; *(void **)mem = nullptr; break; }
        uint8_t *s = (uint8_t *)tt_CoTaskMemAlloc(n * unit);
        if (!s) { r.err = E_OUTOFMEMORY; *(void **)mem = nullptr; break; }
        r.get(s, n * unit);
        memset(s + (n - 1) * unit, 0, unit);   /* terminated whatever the sender wrote */
        *(void **)mem = s;
        break;
    }
    case K_VARIANT: get_variant(r, (VAR *)mem, c); break;
    case K_IFACE: *(tt::IUnknown **)mem = get_iface(r, iid_of(t, c)); break;
    case K_PTR: {
        void *p = nullptr;
        if (r.v<uint8_t>() && !r.err) {
            p = zalloc(t->sub->mem);
            if (!p) r.err = E_OUTOFMEMORY;
            else get(r, t->sub, p, c);
        }
        *(void **)mem = p;
        break;
    }
    case K_STRUCT: {
        Ctx cc = c; cc.parent = (const uint8_t *)mem;
        tt::BoxVec<std::pair<uint32_t, uint32_t>> counts;   /* (field, count on the wire) of the conformant arrays */
        if (!counts.v) { r.err = E_OUTOFMEMORY; break; }
        for (uint32_t i = 0; i < t->count && !r.err; i++) {
            const Type *ft = t->fields[i].t;
            if (ft->kind == K_CARRAY && r.e - r.p >= 5 && r.p[0]) {
                if (!tt::try_vec_grow(*counts.v, counts.v->size() + 1)) { r.err = E_OUTOFMEMORY; break; }
                uint32_t n; memcpy(&n, r.p + 1, 4);
                counts.v->push_back({ i, n });
            }
            get(r, ft, (uint8_t *)mem + t->fields[i].off, cc);
        }
        /* bug (review 103 F4): an array longer or shorter than its size_is field reached the callee, which
         * reads or writes as many elements as the field says */
        for (auto &k : *counts.v) if (r.err >= 0 && eval(t->fields[k.first].t->size_is, cc) != k.second) r.err = BAD_STUB_DATA;
        break;
    }
    case K_CARRAY: {
        *(void **)mem = nullptr;
        if (!r.v<uint8_t>() || r.err) break;
        uint32_t n = r.v<uint32_t>();
        const Type *e = t->sub;
        const bool flat = (e->kind == K_FLAT || (e->kind >= K_I1 && e->kind <= K_R8));
        size_t bytes = 0;
        if (r.err || !tt::checked_mul((size_t)n, (size_t)e->mem, &bytes) ||
            (flat ? bytes > (size_t)(r.e - r.p) : (e->kind != K_SKIP && n > (size_t)(r.e - r.p)))) {
            r.err = BAD_STUB_DATA; break;
        }
        uint8_t *p = (uint8_t *)zalloc(bytes);
        if (!p) { r.err = E_OUTOFMEMORY; break; }
        if (flat) r.get(p, bytes);
        else for (uint32_t i = 0; i < n && !r.err; i++) get(r, e, p + (size_t)i * e->mem, c);
        *(void **)mem = p;
        break;
    }
    case K_FLAT: r.get(mem, t->mem); break;
    case K_SAFEARRAY: *(SA **)mem = get_sa(r, c, t->vt); break;
    case K_DISPPARAMS: {
        *(void **)mem = nullptr;
        if (!r.v<uint8_t>() || r.err) break;
        uint32_t na = r.v<uint32_t>(), nn = r.v<uint32_t>();
        size_t vbytes = 0, nbytes = 0;
        if (r.err || nn > na ||
            (uint64_t)na * 2u + (uint64_t)nn * 4u > (uint64_t)(r.e - r.p) ||
            !tt::checked_mul((size_t)na, sizeof(VAR), &vbytes) ||
            !tt::checked_mul((size_t)nn, sizeof(LONG), &nbytes)) { r.err = BAD_STUB_DATA; break; }
        DISPPARAMS_ *d = (DISPPARAMS_ *)zalloc(sizeof *d);
        if (!d) { r.err = E_OUTOFMEMORY; break; }
        d->cArgs = na; d->cNamedArgs = nn;
        if (na) {
            d->rgvarg = (VAR *)zalloc(vbytes);
            if (!d->rgvarg) { tt_CoTaskMemFree(d); r.err = E_OUTOFMEMORY; break; }
        }
        for (uint32_t i = 0; i < na && !r.err; i++) get_variant(r, &d->rgvarg[i], c);
        if (nn && !r.err) {
            d->rgdispidNamedArgs = (LONG *)zalloc(nbytes);
            if (!d->rgdispidNamedArgs) {
                for (uint32_t i = 0; i < na; i++) release(&T_VARIANT, &d->rgvarg[i]);
                tt_CoTaskMemFree(d->rgvarg); tt_CoTaskMemFree(d);
                r.err = E_OUTOFMEMORY; break;
            }
            r.get(d->rgdispidNamedArgs, nbytes);
        }
        *(void **)mem = d;
        break;
    }
    case K_SKIP: *(void **)mem = nullptr; break;
    }
}

void orpc::release(const Type *t, void *mem)
{
    switch (t->kind) {
    case K_BSTR: if (*(WCHAR **)mem) tt_SysFreeString(*(WCHAR **)mem); *(WCHAR **)mem = nullptr; break;
    case K_WSTR: case K_CSTR: if (*(void **)mem) tt_CoTaskMemFree(*(void **)mem); *(void **)mem = nullptr; break;
    case K_IFACE: if (*(tt::IUnknown **)mem) { tt::IUnknown *u = *(tt::IUnknown **)mem; *(void **)mem = nullptr; tt::com_release_safe(u); } break;
    case K_VARIANT: {
        VAR *v = (VAR *)mem;
        if (v->vt & VT_BYREF) {   /* a by-reference variant the marshaller made: it owns the target */
            if (v->p) { release_vval(v->vt & ~VT_BYREF, v->p); tt_CoTaskMemFree(v->p); }
            memset(v, 0, sizeof *v);
        } else tt_VariantClear((VARIANT *)v);
        break;
    }
    case K_PTR: {
        void *p = *(void **)mem;
        if (p) { release(t->sub, p); tt_CoTaskMemFree(p); }
        *(void **)mem = nullptr;
        break;
    }
    case K_STRUCT:
        for (uint32_t i = 0; i < t->count; i++) release(t->fields[i].t, (uint8_t *)mem + t->fields[i].off);
        break;
    case K_CARRAY: {
        /* elements that own something were zeroed when they were allocated: releasing past the
         * filled ones is harmless, so the allocation's own size bounds the walk */
        uint8_t *p = *(uint8_t **)mem;
        if (!p) break;
        const Type *e = t->sub;
        if (!(e->kind == K_FLAT || (e->kind >= K_I1 && e->kind <= K_R8) || e->kind == K_PTRINT || e->kind == K_SKIP)) {
            SIZE_T bytes = tt_CoTaskMemGetSize(p);   /* bug: tt_heap_size's -1 for a block an IMallocSpy moved was a length: far past its end */
            if (bytes == (SIZE_T)-1) bytes = 0;
            for (size_t o = 0; e->mem && o + e->mem <= bytes; o += e->mem) release(e, p + o);
        }
        tt_CoTaskMemFree(p);
        *(void **)mem = nullptr;
        break;
    }
    case K_SAFEARRAY: if (*(SA **)mem) A().sadestroy(*(SA **)mem); *(void **)mem = nullptr; break;
    case K_DISPPARAMS: {
        DISPPARAMS_ *d = *(DISPPARAMS_ **)mem;
        if (!d) break;
        for (uint32_t i = 0; i < d->cArgs && d->rgvarg; i++) release(&T_VARIANT, &d->rgvarg[i]);
        tt_CoTaskMemFree(d->rgvarg); tt_CoTaskMemFree(d->rgdispidNamedArgs); tt_CoTaskMemFree(d);
        *(void **)mem = nullptr;
        break;
    }
    default: break;
    }
}

/* IDispatch::Invoke: the by-reference arguments travel back to the caller's variables */
void tt_orpc_put_byref_args(Wr &w, const void *dp, const Ctx &c)
{
    const DISPPARAMS_ *d = (const DISPPARAMS_ *)dp;
    uint32_t n = d && d->rgvarg ? d->cArgs : 0;
    for (uint32_t i = 0; i < n; i++)
        if ((d->rgvarg[i].vt & VT_BYREF) && d->rgvarg[i].p) put_vval(w, d->rgvarg[i].vt & ~VT_BYREF, d->rgvarg[i].p, c);
}
void tt_orpc_get_byref_args(Rd &r, void *dp, const Ctx &c)
{
    DISPPARAMS_ *d = (DISPPARAMS_ *)dp;
    uint32_t n = d && d->rgvarg ? d->cArgs : 0;
    for (uint32_t i = 0; i < n && !r.err; i++) {
        VAR &v = d->rgvarg[i];
        if (!(v.vt & VT_BYREF) || !v.p) continue;
        USHORT vt = v.vt & ~VT_BYREF;
        release_vval(vt, v.p);   /* the callee replaced the value: the old one is the caller's to drop, as Windows' proxy does */
        get_vval(r, vt, v.p, c);
    }
}

/* ================================================================== builtin descriptions */

namespace {
struct P { const Type *t; uint8_t in, out; };
constexpr uint8_t I = 1, O = 2, IO = 3;

/* argument frame layout: x64 one 8-byte slot per argument (larger by-value arguments by reference),
 * i386 the argument's size rounded to 4 bytes */
void layout(Method &m)
{
    uint32_t off = PTR;
    for (uint16_t i = 0; i < m.n; i++) {
        Param &p = m.p[i];
        const Type *t = p.t;
        bool byval_big = (t->kind == K_VARIANT || t->kind == K_STRUCT || t->kind == K_FLAT) && !(t->mem == 1 || t->mem == 2 || t->mem == 4 || t->mem == 8);
        p.fp = t->kind == K_R4 || t->kind == K_R8;
        p.off = (uint16_t)off;
        if (TT_64) { p.indirect = byval_big; off += 8; }
        else { p.indirect = 0; off += (t->kind == K_PTR || t->kind == K_CARRAY || t->kind == K_DISPPARAMS) ? 4 : (t->mem + 3) & ~3u; }
    }
    m.stack = (uint16_t)off;
    m.ok = true;
}
Method method(std::initializer_list<P> ps)
{
    Method m;
    m.n = (uint16_t)ps.size();
    if (m.n) {
        m.p = new (std::nothrow) Param[m.n];
        if (!m.p) { m.n = 0; return m; }
    }
    int i = 0;
    for (const P &x : ps) {
        if (!x.t) { delete[] m.p; m.p = nullptr; m.n = 0; return m; }
        m.p[i++] = Param{ x.t, x.in, x.out, 0, 0, 0 };
    }
    layout(m);
    return m;
}
Iface *iface_new(const GUID &iid, uint32_t n)
{
    Iface *f = new (std::nothrow) Iface;
    if (!f) return nullptr;
    f->iid = iid; f->nmethods = n;
    f->m = n ? new (std::nothrow) Method[n]() : nullptr;
    if (n && !f->m) { delete f; return nullptr; }
    return f;
}
/* the i386 argument bytes (this included) of slots first.. that have no description: their proxies
 * return E_NOTIMPL and must pop what the caller pushed (review 103 F2) */
void stack_sizes(Iface *f, uint32_t first, std::initializer_list<uint16_t> bytes)
{
    uint32_t i = first;
    for (uint16_t b : bytes) { if (i < f->nmethods && !f->m[i].ok) f->m[i].stack = b; i++; }
}

TT_GUID(IID_IConnectionPointContainer_, 0xB196B284, 0xBAB4, 0x101A, 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07);
TT_GUID(IID_IConnectionPoint_, 0xB196B286, 0xBAB4, 0x101A, 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07);
TT_GUID(IID_IEnumVARIANT_, 0x00020404, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumUnknown_, 0x00000100, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IServiceProvider_, 0x6D5140C1, 0x7436, 0x11CE, 0x80, 0x34, 0x00, 0xAA, 0x00, 0x60, 0x09, 0xFA);
TT_GUID(IID_IOleWindow_, 0x00000114, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ITypeInfo_, 0x00020401, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellWindows_, 0x85CB6900, 0x4D95, 0x11CF, 0x96, 0x0C, 0x00, 0x80, 0xC7, 0xF4, 0xEE, 0x85);
TT_GUID(IID_IShellBrowser_, 0x000214E2, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellView_, 0x000214E3, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellFolderViewDual_, 0xE7A1AF80, 0x4D96, 0x11CF, 0x96, 0x0C, 0x00, 0x80, 0xC7, 0xF4, 0xEE, 0x85);
TT_GUID(IID_IShellFolderViewDual2_, 0x31C147B6, 0x0ADE, 0x4A3C, 0xB5, 0x14, 0xDD, 0xF9, 0x32, 0xEF, 0x6D, 0x17);
TT_GUID(IID_IShellFolderViewDual3_, 0x29EC8E6C, 0x46D3, 0x411F, 0xBA, 0xAA, 0x61, 0x1A, 0x6C, 0x9C, 0xAC, 0x66);
TT_GUID(IID_IWebBrowser2_, 0xD30C1661, 0xCDAF, 0x11D0, 0x8A, 0x3E, 0x00, 0xC0, 0x4F, 0xC9, 0xE2, 0x6E);
TT_GUID(IID_IShellDispatch_, 0xD8F015C0, 0xC278, 0x11CE, 0xA4, 0x9E, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(IID_IShellDispatch2_, 0xA4C6892C, 0x3BA9, 0x11D2, 0x9D, 0xEA, 0x00, 0xC0, 0x4F, 0xB1, 0x61, 0x62);

TT_GUID(IID_IStream_o, 0x0000000C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ISequentialStream_o, 0x0C733A30, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
TT_GUID(IID_IPersist_o, 0x0000010C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistStream_o, 0x00000109, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

const Type *refiid() { static const Type *const t = ptr_to(&T_GUID); return t; }
const Type *out_i4() { static const Type *const t = ptr_to(&T_I4); return t; }

/* IDispatch's four methods at 3-6 (also the start of every dual interface) */
void dispatch_methods(Iface *f)
{
    static const Field eif[9] = {
        { &T_I2, 0 }, { &T_I2, 2 },
        { &T_BSTR, offsetof(EXCEPINFO_, bstrSource) }, { &T_BSTR, offsetof(EXCEPINFO_, bstrDescription) },
        { &T_BSTR, offsetof(EXCEPINFO_, bstrHelpFile) }, { &T_I4, offsetof(EXCEPINFO_, dwHelpContext) },
        { &T_SKIP, offsetof(EXCEPINFO_, pvReserved) }, { &T_SKIP, offsetof(EXCEPINFO_, pfnDeferredFillIn) },
        { &T_I4, offsetof(EXCEPINFO_, scode) },
    };
    static const Type ei = [] {
        Type t;
        t.kind = K_STRUCT; t.mem = sizeof(EXCEPINFO_); t.align = PTR; t.count = 9; t.fields = eif;
        return t;
    }();
    static const Type dp = mk(K_DISPPARAMS, PTR);
    f->m[3] = method({ { out_i4(), 0, O } });
    f->m[4] = method({ { &T_I4, I, 0 }, { &T_I4, I, 0 }, { ptr_to(iface(&IID_ITypeInfo_)), 0, O } });
    f->m[5] = method({ { refiid(), I, 0 }, { carray(&T_WSTR, 2), I, 0 }, { &T_I4, I, 0 }, { &T_I4, I, 0 }, { carray(&T_I4, 2), 0, O } });
    f->m[6] = method({ { &T_I4, I, 0 }, { refiid(), I, 0 }, { &T_I4, I, 0 }, { &T_I2, I, 0 }, { &dp, IO, 0 },
                       { ptr_to(&T_VARIANT, true), 0, O }, { ptr_to(&ei, true), 0, O }, { ptr_to(&T_I4, true), 0, O } });
}

Iface *builtin(const GUID &iid)
{
    const Type *unk = iface(&IID_IUnknown), *disp = iface(&IID_IDispatch_);
    if (iid == IID_IUnknown) return iface_new(iid, 3);
    if (iid == IID_IClassFactory) {
        Iface *f = iface_new(iid, 5);
        if (!f) return nullptr;
        f->m[3] = method({ { unk, I, 0 }, { refiid(), I, 0 }, { ptr_to(iface_is(1)), 0, O } });
        f->m[4] = method({ { &T_I4, I, 0 } });
        return f;
    }
    static constexpr GUID IID_IClassFactory2_ = { 0xB196B28F, 0xBAB4, 0x101A, { 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07 } };
    if (iid == IID_IClassFactory2_) {
        static const Type licinfo = mk(K_FLAT, 12);
        Iface *f = iface_new(iid, 8);
        if (!f) return nullptr;
        f->m[3] = method({ { unk, I, 0 }, { refiid(), I, 0 }, { ptr_to(iface_is(1)), 0, O } });
        f->m[4] = method({ { &T_I4, I, 0 } });
        f->m[5] = method({ { ptr_to(&licinfo), I, O } });                                              /* GetLicInfo */
        f->m[6] = method({ { &T_I4, I, 0 }, { ptr_to(&T_BSTR), 0, O } });                              /* RequestLicKey */
        f->m[7] = method({ { unk, I, 0 }, { unk, I, 0 }, { refiid(), I, 0 }, { &T_BSTR, I, 0 }, { ptr_to(iface_is(2)), 0, O } }); /* CreateInstanceLic */
        return f;
    }
    if (iid == IID_IDispatch_) { Iface *f = iface_new(iid, 7); if (f) dispatch_methods(f); return f; }
    if (iid == IID_IPersist_o || iid == IID_IPersistStream_o) {
        Iface *f = iface_new(iid, iid == IID_IPersist_o ? 4 : 8);
        if (!f) return nullptr;
        f->m[3] = method({ { ptr_to(&T_GUID), 0, O } });                                 /* GetClassID */
        if (iid == IID_IPersist_o) return f;
        f->m[4] = method({});                                                            /* IsDirty */
        f->m[5] = method({ { iface(&IID_IStream_o), I, 0 } });                           /* Load */
        f->m[6] = method({ { iface(&IID_IStream_o), I, 0 }, { &T_I4, I, 0 } });          /* Save */
        f->m[7] = method({ { ptr_to(&T_I8), 0, O } });                                   /* GetSizeMax */
        return f;
    }
    if (iid == IID_IStream_o || iid == IID_ISequentialStream_o) {
        /* Windows' ole32 carries the proxy of these itself (a medium's or a moniker's stream crosses processes) */
        bool stm = iid == IID_IStream_o;
        const Type *opt_i4 = ptr_to(&T_I4, true), *opt_i8 = ptr_to(&T_I8, true);
        Iface *f = iface_new(iid, stm ? 14 : 5);
        if (!f) return nullptr;
        f->m[3] = method({ { carray(&T_I1, 1), 0, O }, { &T_I4, I, 0 }, { opt_i4, 0, O } });   /* Read */
        f->m[4] = method({ { carray(&T_I1, 1), I, 0 }, { &T_I4, I, 0 }, { opt_i4, 0, O } });   /* Write */
        if (!stm) return f;
        f->m[5] = method({ { &T_I8, I, 0 }, { &T_I4, I, 0 }, { opt_i8, 0, O } });               /* Seek */
        f->m[6] = method({ { &T_I8, I, 0 } });                                                  /* SetSize */
        f->m[7] = method({ { iface(&IID_IStream_o), I, 0 }, { &T_I8, I, 0 }, { opt_i8, 0, O }, { opt_i8, 0, O } });   /* CopyTo */
        f->m[8] = method({ { &T_I4, I, 0 } });                                                  /* Commit */
        f->m[9] = method({});                                                                   /* Revert */
        f->m[10] = method({ { &T_I8, I, 0 }, { &T_I8, I, 0 }, { &T_I4, I, 0 } });               /* LockRegion */
        f->m[11] = method({ { &T_I8, I, 0 }, { &T_I8, I, 0 }, { &T_I4, I, 0 } });               /* UnlockRegion */
        struct STATSTG_ { WCHAR *pwcsName; DWORD type; uint64_t cbSize, mtime, ctime, atime; DWORD grfMode, grfLocksSupported; GUID clsid; DWORD grfStateBits, reserved; };
        static_assert(sizeof(STATSTG_) == (TT_64 ? 80 : 72), "STATSTG ABI size");
        static const Field stgf[11] = {
            { &T_WSTR, offsetof(STATSTG_, pwcsName) },
            { &T_I4, offsetof(STATSTG_, type) },
            { &T_I8, offsetof(STATSTG_, cbSize) },
            { &T_I8, offsetof(STATSTG_, mtime) },
            { &T_I8, offsetof(STATSTG_, ctime) },
            { &T_I8, offsetof(STATSTG_, atime) },
            { &T_I4, offsetof(STATSTG_, grfMode) },
            { &T_I4, offsetof(STATSTG_, grfLocksSupported) },
            { &T_GUID, offsetof(STATSTG_, clsid) },
            { &T_I4, offsetof(STATSTG_, grfStateBits) },
            { &T_I4, offsetof(STATSTG_, reserved) },
        };
        static const Type stg = [] {
            Type t;
            t.kind = K_STRUCT; t.mem = sizeof(STATSTG_); t.align = 8; t.count = 11; t.fields = stgf;
            return t;
        }();
        f->m[12] = method({ { ptr_to(&stg), 0, O }, { &T_I4, I, 0 } });                         /* Stat */
        f->m[13] = method({ { ptr_to(iface(&IID_IStream_o)), 0, O } });                         /* Clone */
        return f;
    }
    if (iid == IID_IConnectionPointContainer_) {
        Iface *f = iface_new(iid, 5);
        if (!f) return nullptr;
        f->m[3] = method({ { ptr_to(unk), 0, O } });                                     /* EnumConnectionPoints: IEnumConnectionPoints as IUnknown */
        f->m[4] = method({ { refiid(), I, 0 }, { ptr_to(iface(&IID_IConnectionPoint_)), 0, O } });
        return f;
    }
    if (iid == IID_IConnectionPoint_) {
        Iface *f = iface_new(iid, 8);
        if (!f) return nullptr;
        f->m[3] = method({ { ptr_to(&T_GUID), 0, O } });
        f->m[4] = method({ { ptr_to(iface(&IID_IConnectionPointContainer_)), 0, O } });
        f->m[5] = method({ { unk, I, 0 }, { out_i4(), 0, O } });
        f->m[6] = method({ { &T_I4, I, 0 } });
        f->m[7] = method({ { ptr_to(unk), 0, O } });
        return f;
    }
    if (iid == IID_IEnumVARIANT_ || iid == IID_IEnumUnknown_) {
        bool var = iid == IID_IEnumVARIANT_;
        Iface *f = iface_new(iid, 7);
        if (!f) return nullptr;
        f->m[3] = method({ { &T_I4, I, 0 }, { carray(var ? &T_VARIANT : unk, 0), 0, O }, { ptr_to(&T_I4, true), 0, O } });
        f->m[4] = method({ { &T_I4, I, 0 } });
        f->m[5] = method({});
        f->m[6] = method({ { ptr_to(iface(var ? &IID_IEnumVARIANT_ : &IID_IEnumUnknown_)), 0, O } });
        return f;
    }
    if (iid == IID_IServiceProvider_) {
        Iface *f = iface_new(iid, 4);
        if (!f) return nullptr;
        f->m[3] = method({ { refiid(), I, 0 }, { refiid(), I, 0 }, { ptr_to(iface_is(1)), 0, O } });
        return f;
    }
    if (iid == IID_IOleWindow_ || iid == IID_IShellBrowser_ || iid == IID_IShellView_) {
        Iface *f = iface_new(iid, iid == IID_IOleWindow_ ? 5 : iid == IID_IShellBrowser_ ? 18 : 16);
        if (!f) return nullptr;
        f->m[3] = method({ { ptr_to(&T_PTRINT), 0, O } });                               /* GetWindow */
        f->m[4] = method({ { &T_I4, I, 0 } });                                            /* ContextSensitiveHelp */
        if (iid == IID_IShellBrowser_) {
            f->m[15] = method({ { ptr_to(iface(&IID_IShellView_)), 0, O } });           /* QueryActiveShellView */
            /* InsertMenusSB SetMenuSB RemoveMenusSB SetStatusTextSB EnableModelessSB TranslateAcceleratorSB
             * BrowseObject GetViewStateStream GetControlWindow SendControlMsg; OnViewWindowActive SetToolbarItems */
            stack_sizes(f, 5, { 12, 16, 8, 8, 8, 12, 12, 12, 12, 24 });
            stack_sizes(f, 16, { 8, 16 });
        }
        if (iid == IID_IShellView_) {
            f->m[8] = method({});                                                         /* Refresh */
            f->m[15] = method({ { &T_I4, I, 0 }, { refiid(), I, 0 }, { ptr_to(iface_is(1)), 0, O } });   /* GetItemObject */
            /* TranslateAccelerator EnableModeless UIActivate; CreateViewWindow DestroyViewWindow GetCurrentInfo
             * AddPropertySheetPages SaveViewState SelectItem */
            stack_sizes(f, 5, { 8, 8, 8 });
            stack_sizes(f, 9, { 24, 4, 8, 16, 4, 12 });
        }
        return f;
    }
    if (iid == IID_IShellWindows_) {
        Iface *f = iface_new(iid, 18);
        if (!f) return nullptr;
        dispatch_methods(f);
        const Type *vptr = ptr_to(&T_VARIANT, true);
        f->m[7] = method({ { out_i4(), 0, O } });                                                       /* get_Count */
        f->m[8] = method({ { &T_VARIANT, I, 0 }, { ptr_to(disp), 0, O } });                             /* Item */
        f->m[9] = method({ { ptr_to(unk), 0, O } });                                                    /* _NewEnum */
        f->m[10] = method({ { disp, I, 0 }, { &T_I4, I, 0 }, { &T_I4, I, 0 }, { out_i4(), 0, O } });   /* Register */
        f->m[11] = method({ { &T_I4, I, 0 }, { vptr, I, 0 }, { vptr, I, 0 }, { &T_I4, I, 0 }, { out_i4(), 0, O } });
        f->m[12] = method({ { &T_I4, I, 0 } });                                                         /* Revoke */
        f->m[13] = method({ { &T_I4, I, 0 }, { vptr, I, 0 } });
        f->m[14] = method({ { &T_I4, I, 0 }, { &T_I2, I, 0 } });
        f->m[15] = method({ { vptr, I, 0 }, { vptr, I, 0 }, { &T_I4, I, 0 }, { ptr_to(&T_I4, true), 0, O }, { &T_I4, I, 0 }, { ptr_to(disp), 0, O } });   /* FindWindowSW */
        f->m[16] = method({ { &T_I4, I, 0 }, { unk, I, 0 } });
        f->m[17] = method({ { &T_I2, I, 0 } });
        return f;
    }
    if (iid == IID_ITypeInfo_) {
        struct TYPEATTR_o {
            GUID guid; DWORD lcid, dwReserved; LONG memidConstructor, memidDestructor; WCHAR *lpstrSchema;
            DWORD cbSizeInstance; int32_t typekind; WORD cFuncs, cVars, cImplTypes, cbSizeVft, cbAlignment, wTypeFlags;
            WORD wMajorVerNum, wMinorVerNum; uintptr_t td0; WORD td1, td2; uintptr_t idl0; WORD idl1, idl2;
        };
        static_assert(sizeof(TYPEATTR_o) == (TT_64 ? 96 : 76), "TYPEATTR ABI size");
        static const Field taf[17] = {
            { &T_GUID, offsetof(TYPEATTR_o, guid) },
            { &T_I4,   offsetof(TYPEATTR_o, lcid) },
            { &T_I4,   offsetof(TYPEATTR_o, dwReserved) },
            { &T_I4,   offsetof(TYPEATTR_o, memidConstructor) },
            { &T_I4,   offsetof(TYPEATTR_o, memidDestructor) },
            { &T_SKIP, offsetof(TYPEATTR_o, lpstrSchema) },
            { &T_I4,   offsetof(TYPEATTR_o, cbSizeInstance) },
            { &T_I4,   offsetof(TYPEATTR_o, typekind) },
            { &T_I2,   offsetof(TYPEATTR_o, cFuncs) },
            { &T_I2,   offsetof(TYPEATTR_o, cVars) },
            { &T_I2,   offsetof(TYPEATTR_o, cImplTypes) },
            { &T_I2,   offsetof(TYPEATTR_o, cbSizeVft) },
            { &T_I2,   offsetof(TYPEATTR_o, cbAlignment) },
            { &T_I2,   offsetof(TYPEATTR_o, wTypeFlags) },
            { &T_I2,   offsetof(TYPEATTR_o, wMajorVerNum) },
            { &T_I2,   offsetof(TYPEATTR_o, wMinorVerNum) },
            { &T_SKIP, offsetof(TYPEATTR_o, td0) },
        };
        static const Type ta = { .kind = K_STRUCT, .mem = sizeof(TYPEATTR_o), .align = PTR, .count = 17, .fields = taf };
        Iface *f = iface_new(iid, 22);
        if (!f) return nullptr;
        f->m[3] = method({ { ptr_to(ptr_to(&ta, true)), 0, O } });                       /* GetTypeAttr */
        stack_sizes(f, 4, { 8, 12, 12, 20, 12, 12, 16, 32, 24, 24, 12, 16, 16, 12, 12 });
        stack_sizes(f, 19, { 8, 8, 8 }); /* ReleaseTypeAttr ([local] in proxy_call), ReleaseFuncDesc, ReleaseVarDesc */
        return f;
    }
    if (iid == IID_IShellFolderViewDual_ || iid == IID_IShellFolderViewDual2_ || iid == IID_IShellFolderViewDual3_) {
        Iface *f = iface_new(iid, iid == IID_IShellFolderViewDual_ ? 16 : iid == IID_IShellFolderViewDual2_ ? 19 : 28);
        if (!f) return nullptr;
        dispatch_methods(f);
        f->m[7] = method({ { ptr_to(disp), 0, O } });                                   /* get_Application */
        f->m[8] = method({ { ptr_to(disp), 0, O } });                                   /* get_Parent */
        if (iid != IID_IShellFolderViewDual_) f->m[16] = method({ { out_i4(), 0, O } });   /* get_CurrentViewMode */
        /* get_Folder SelectedItems get_FocusedItem SelectItem PopupItemMenu get_Script get_ViewOptions;
         * put_CurrentViewMode SelectItemRelative; IShellFolderViewDual3 slots 19..27 */
        stack_sizes(f, 9, { 8, 8, 8, 12, 44, 8, 8 });
        stack_sizes(f, 17, { 8, 8 });
        if (iid == IID_IShellFolderViewDual3_) stack_sizes(f, 19, { 8, 8, 8, 8, 8, 8, 8, 8, 8 });
        return f;
    }
    if (iid == IID_IWebBrowser2_) {
        Iface *f = iface_new(iid, 71);
        if (!f) return nullptr;
        dispatch_methods(f);
        f->m[12] = method({});                                                           /* Refresh */
        f->m[15] = method({ { ptr_to(disp), 0, O } });                                   /* get_Application */
        f->m[16] = method({ { ptr_to(disp), 0, O } });                                   /* get_Parent */
        f->m[17] = method({ { ptr_to(disp), 0, O } });                                   /* get_Container */
        f->m[18] = method({ { ptr_to(disp), 0, O } });                                   /* get_Document */
        f->m[34] = method({ { &T_BSTR, I, 0 }, { &T_VARIANT, I, 0 } });                  /* PutProperty */
        f->m[35] = method({ { &T_BSTR, I, 0 }, { ptr_to(&T_VARIANT), 0, O } });          /* GetProperty */
        f->m[37] = method({ { ptr_to(&T_PTRINT), 0, O } });                              /* get_HWND */
        stack_sizes(f, 7, { 4, 4, 4, 4, 24 });
        stack_sizes(f, 13, { 8, 4 });
        stack_sizes(f, 19, { 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 4, 12, 24, 12, 8 });
        stack_sizes(f, 38, { 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 24, 12, 20, 16,
                             8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8 });
        return f;
    }
    if (iid == IID_IShellDispatch_ || iid == IID_IShellDispatch2_) {
        Iface *f = iface_new(iid, iid == IID_IShellDispatch_ ? 30 : 39);
        if (!f) return nullptr;
        dispatch_methods(f);
        f->m[7] = method({ { ptr_to(disp), 0, O } });                                   /* get_Application */
        f->m[8] = method({ { ptr_to(disp), 0, O } });                                   /* get_Parent */
        f->m[12] = method({ { &T_VARIANT, I, 0 } });                                    /* Open */
        f->m[13] = method({ { &T_VARIANT, I, 0 } });                                    /* Explore */
        if (iid == IID_IShellDispatch2_)
            f->m[31] = method({ { &T_BSTR, I, 0 }, { &T_VARIANT, I, 0 }, { &T_VARIANT, I, 0 }, { &T_VARIANT, I, 0 }, { &T_VARIANT, I, 0 } });   /* ShellExecute */
        /* NameSpace(VARIANT, Folder **) BrowseForFolder Windows; MinimizeAll .. RefreshMenu (no arguments)
         * ControlPanelItem; IShellDispatch2: IsRestricted; FindPrinter GetSystemInformation ServiceStart
         * ServiceStop IsServiceRunning CanStartStopService ShowBrowserBar */
        stack_sizes(f, 9, { 24, 36, 8 });
        stack_sizes(f, 14, { 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 8, 16 });
        stack_sizes(f, 32, { 16, 12, 28, 28, 12, 12, 28 });
        return f;
    }
    return nullptr;
}
}

/* ================================================================== MIDL proxy/stub DLLs */

/* the interface's proxy/stub factory: its proxies and stubs marshal (NDR, src/ndr_call.cpp), orpc carries the
 * bytes (src/orpc.cpp, exec_ndr). The factory stays referenced for the process (so does its DLL). */
namespace {
TT_GUID(IID_IPSFactoryBuffer, 0xD5F569D0, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);
}
HRESULT tt_co_get_class_object(const GUID &, DWORD, const GUID &, void **);
namespace {
Iface *from_proxy_dll(const GUID &iid, const GUID &psclsid)
{
    tt::IUnknown *ps = nullptr;
    if (tt_co_get_class_object(psclsid, 1 /* CLSCTX_INPROC_SERVER */, IID_IPSFactoryBuffer, (void **)&ps) < 0 || !ps) return nullptr;
    Iface *f = iface_new(iid, 3);
    if (!f) { ps->Release(); return nullptr; }
    f->ps = ps;
    return f;
}
}

/* ================================================================== type libraries (MSFT) */

namespace {
struct Tlb {
    tt::TryBuf d;
    int32_t ntypes = 0, ti_off = 0, ref_off = 0, ref_len = 0, guid_off = 0, td_off = 0, td_len = 0, ad_off = 0, ad_len = 0, imp_off = 0, impfile_off = 0;
    int syskind = 1;
    std::unordered_map<int32_t, const Type *> memo;
    bool ok(size_t off, size_t n) const { return off <= d.size() && n <= d.size() - off; }
    int32_t i32(size_t off) const { int32_t v = 0; if (ok(off, 4)) memcpy(&v, d.data() + off, 4); return v; }
    uint16_t u16(size_t off) const { uint16_t v = 0; if (ok(off, 2)) memcpy(&v, d.data() + off, 2); return v; }
    bool guid(int32_t off, GUID *g) const
    {
        size_t pos = 0;
        if (guid_off < 0 || off < 0 || !tt::checked_add((size_t)guid_off, (size_t)off, &pos) || !ok(pos, 16)) return false;
        memcpy(g, d.data() + pos, 16);
        return true;
    }
};
bool tlb_parse(Tlb &t)
{
    if (t.d.size() < 0x54 || t.i32(0) != 0x5446534D) return false;   /* "MSFT"; SLTG libraries are not read */
    int32_t varflags = t.i32(0x14);
    t.syskind = varflags & 0xF;
    t.ntypes = t.i32(0x20);
    size_t tdir_bytes = 0, ti_bytes = 0, seg = 0;
    if (t.ntypes < 0 || !tt::checked_mul((size_t)t.ntypes, (size_t)4, &tdir_bytes) ||
        !tt::checked_add((size_t)0x54 + ((varflags & 0x100) ? 4u : 0u), tdir_bytes, &seg) ||
        !tt::checked_mul((size_t)t.ntypes, (size_t)0x64, &ti_bytes)) return false;
    t.ti_off = t.i32(seg);              /* pTypeInfoTab */
    t.imp_off = t.i32(seg + 16);        /* pImpInfo */
    int32_t imp_len = t.i32(seg + 16 + 4);
    t.impfile_off = t.i32(seg + 2 * 16);   /* pImpFiles */
    int32_t impfile_len = t.i32(seg + 2 * 16 + 4);
    t.ref_off = t.i32(seg + 3 * 16);       /* pRefTab */
    t.ref_len = t.i32(seg + 3 * 16 + 4);
    t.guid_off = t.i32(seg + 5 * 16);   /* pGuidTab */
    int32_t guid_len = t.i32(seg + 5 * 16 + 4);
    t.td_off = t.i32(seg + 9 * 16);     /* pTypdescTab */
    t.td_len = t.i32(seg + 9 * 16 + 4);
    t.ad_off = t.i32(seg + 10 * 16);    /* pArrayDescriptions */
    t.ad_len = t.i32(seg + 10 * 16 + 4);
    if (t.ti_off < 0 || t.guid_off < -1 || t.imp_off < -1 || t.impfile_off < -1 ||
        t.ref_off < -1 || t.td_off < -1 || t.ad_off < -1) return false;
    if ((t.guid_off < 0 && guid_len > 0) || (t.imp_off < 0 && imp_len > 0) ||
        (t.impfile_off < 0 && impfile_len > 0) || (t.ref_off < 0 && t.ref_len > 0) ||
        (t.td_off < 0 && t.td_len > 0) || (t.ad_off < 0 && t.ad_len > 0)) return false;
    return t.ok((size_t)t.ti_off, ti_bytes);
}
int tlb_find(const Tlb &t, const GUID &g)
{
    for (int i = 0; i < t.ntypes; i++) {
        GUID x;
        if (t.guid(t.i32((size_t)t.ti_off + (size_t)i * 0x64 + 0x2c), &x) && x == g) return i;
    }
    return -1;
}
bool tlb_iface(Tlb &t, int idx, Iface *f);
const Type *tlb_type(Tlb &t, int32_t td, bool byptr, bool is_param = false);
bool tlb_load(const WCHAR *spec, Tlb &t);
bool reg_sz(const char *key, const WCHAR *value, WCHAR *out, DWORD bytes);
bool reg_sz_str(const char *key, const WCHAR *value, std::u16string &out);
void guid_str(const GUID &g, char *b);
const Type T_BUSY = mk(K_SKIP, 0);   /* a record being described: met again, it is a cycle */

/* the library an imported hreftype comes from (ImpInfo -> ImpFile: the LIBID and version, found in the
 * registry as LoadRegTypeLib does) and the index of the type in it; false: not available */
bool tlb_import(const Tlb &t, int32_t href, Tlb &lib, int *idx)
{
    size_t ii = 0, fi = 0;
    if (t.imp_off < 0 || t.impfile_off < 0 || href < 0 ||
        !tt::checked_add((size_t)t.imp_off, (size_t)(href & ~3), &ii) || !t.ok(ii, 12)) return false;
    int32_t flags = t.i32(ii), ofile = t.i32(ii + 4), oguid = t.i32(ii + 8);
    GUID libid;
    if (ofile < 0 || !tt::checked_add((size_t)t.impfile_off, (size_t)ofile, &fi) ||
        !t.ok(fi, 12) || !t.guid(t.i32(fi), &libid)) return false;
    uint32_t ver = (uint32_t)t.i32(fi + 8);
    char gs[40], key[200];
    guid_str(libid, gs);
    std::u16string path;
    bool found = false;
    const char *arch[2] = { TT_64 ? "win64" : "win32", TT_64 ? "win32" : "win64" };
    for (const char *a : arch) {
        snprintf(key, sizeof key, "TypeLib\\%s\\%x.%x\\0\\%s", gs, ver & 0xFFFF, ver >> 16, a);
        if ((found = reg_sz_str(key, nullptr, path))) break;
    }
    if (!found || !tlb_load((const WCHAR *)path.c_str(), lib)) return false;
    if (flags & 0x10000) {   /* oGuid: the type's GUID */
        GUID g;
        if (!t.guid(oguid, &g)) return false;
        *idx = tlb_find(lib, g);
    } else *idx = oguid;     /* oGuid: the type's index in that library */
    return *idx >= 0 && *idx < lib.ntypes;
}
/* the TKIND of an imported hreftype (ImpInfo flags bits 24-31) */
int tlb_import_kind(const Tlb &t, int32_t href)
{
    size_t ii = 0;
    if (t.imp_off < 0 || href < 0 || !tt::checked_add((size_t)t.imp_off, (size_t)(href & ~3), &ii) || !t.ok(ii, 4)) return -1;
    return (int)((uint32_t)t.i32(ii) >> 24) & 0xF;
}

/* a user-defined type (hreftype): interface, record, enum or alias; byptr: it is the target of a VT_PTR
 * (an interface is only ever passed by pointer) */
const Type *tlb_href(Tlb &t, int32_t href, bool byptr, bool is_param = false)
{
    if (tt_stack_ends(65536)) return nullptr;
    if (href & 1) {   /* imported */
        int kind = tlb_import_kind(t, href);
        if (kind < 0) return nullptr;
        if (kind == 0) return &T_I4;                                           /* TKIND_ENUM */
        if (kind == 3 || kind == 4) {                                          /* interfaces */
            if (!byptr && !is_param) return nullptr;
            size_t ii = 0;
            if (t.imp_off >= 0 && href >= 0 && tt::checked_add((size_t)t.imp_off, (size_t)(href & ~3), &ii) && t.ok(ii, 12)) {
                int32_t flags = t.i32(ii);
                if (flags & 0x10000) {
                    GUID *g = new (std::nothrow) GUID{};
                    if (!g) return nullptr;
                    if (t.guid(t.i32(ii + 8), g)) {
                        if (const Type *itf = iface(g)) return itf;
                    }
                    delete g;
                }
            }
        }
        /* bug (review 103 F9): an imported alias/record/enum (OLE_COLOR, OLE_HANDLE, ...) was taken for an
         * interface pointer, and the proxy called through an integer: resolve it in its own library */
        Tlb lib; int idx = -1;
        if (!tlb_import(t, href, lib, &idx)) return nullptr;
        return tlb_href(lib, idx * 0x64, byptr, is_param);
    }
    int idx = href / 0x64;
    if (href % 0x64 || idx < 0 || idx >= t.ntypes) return nullptr;
    size_t ti = (size_t)t.ti_off + (size_t)idx * 0x64;
    int kind = t.i32(ti) & 0xF;
    switch (kind) {
    case 3: case 4: {                                                   /* TKIND_INTERFACE, TKIND_DISPATCH */
        if (!byptr && !is_param) return nullptr;
        GUID *g = new (std::nothrow) GUID{};
        if (!g) return nullptr;
        if (!t.guid(t.i32(ti + 0x2c), g)) { delete g; return nullptr; }
        const Type *itf = iface(g);
        if (!itf) { delete g; return nullptr; }
        return itf;
    }
    case 5: {                                                           /* TKIND_COCLASS: default non-source interface */
        if (!byptr && !is_param) return nullptr;
        WORD nimpl = t.u16(ti + 0x4c);
        int32_t r = t.i32(ti + 0x54);
        int32_t def_href = -1, first_href = -1;
        for (int i = 0; i < nimpl && r != -1; i++) {
            if (t.ref_off < 0 || t.ref_len < 0 || r < 0 || (r % 4) ||
                (uint64_t)r + 16 > (uint64_t)t.ref_len || !t.ok((size_t)t.ref_off + (size_t)r, 16))
                return nullptr;
            size_t at = (size_t)t.ref_off + (size_t)r;
            int32_t hr = t.i32(at), fl = t.i32(at + 4);
            if (!(fl & 2 /* IMPLTYPEFLAG_FSOURCE */)) {
                if (first_href == -1) first_href = hr;
                if (fl & 1 /* IMPLTYPEFLAG_FDEFAULT */) { def_href = hr; break; }
            }
            r = t.i32(at + 12);
        }
        int32_t target = def_href != -1 ? def_href : first_href;
        return target != -1 ? tlb_href(t, target, true, false) : iface(&IID_IUnknown);
    }
    case 0: return &T_I4;                                              /* TKIND_ENUM */
    case 6: return tlb_type(t, t.i32(ti + 0x54), byptr, is_param);    /* TKIND_ALIAS: datatype1 */
    case 1: {                                                          /* TKIND_RECORD: its fields */
        auto it = t.memo.find(href | 0x40000000);
        if (it != t.memo.end()) return it->second == &T_BUSY ? nullptr : it->second;   /* a cycle: not marshallable */
        if (!tt::try_hash_insert_probe(t.memo)) return nullptr;
        t.memo[href | 0x40000000] = &T_BUSY;
        int nvars = (int)((uint32_t)t.i32(ti + 0x18) >> 16);
        int32_t rec_off = t.i32(ti + 4);
        uint32_t size = (uint32_t)t.i32(ti + 0x50);
        size_t rec = 0, min_bytes = 0;
        if (nvars > 0 && (rec_off < 0 || !tt::checked_add((size_t)rec_off, (size_t)4, &rec) ||
            !tt::checked_mul((size_t)nvars, (size_t)20, &min_bytes) || !t.ok(rec, min_bytes))) {
            t.memo[href | 0x40000000] = nullptr; return nullptr;
        }
        Type rt; rt.kind = K_STRUCT; rt.mem = size; rt.align = PTR;
        Field *ff = new (std::nothrow) Field[nvars ? nvars : 1];
        if (!ff) { t.memo[href | 0x40000000] = nullptr; return nullptr; }
        bool flat = true, good = true;
        for (int i = 0; i < nvars && good; i++) {
            int32_t len = t.i32(rec) & 0xFFFF;
            if (len < 20 || !t.ok(rec, (size_t)len)) { good = false; break; }
            const Type *ft = tlb_type(t, t.i32(rec + 4), false);
            uint32_t off = (uint32_t)t.i32(rec + 16);   /* OffsValue (+12 is VarKind and the record size: every record failed) */
            if (!ft || off > size || ft->mem > size - off) { good = false; break; }   /* the field must lie inside the record */
            if (t.i32(rec + 12) & 0xFFFF) { good = false; break; }   /* VarKind: only VAR_PERINSTANCE is a field */
            bool plain = (ft->kind >= K_I1 && ft->kind <= K_R8) || ft->kind == K_FLAT;
            if (!plain && (t.syskind == 3) != (PTR == 8)) { good = false; break; }   /* pointer-sized fields: offsets of the other arch */
            ff[i] = { ft, off };
            if (!plain) flat = false;
            rec += (size_t)len;
        }
        const Type *res = nullptr;
        if (good) {
            if (flat) {
                delete[] ff;
                res = newtype(mk(K_FLAT, rt.mem));
            } else {
                rt.count = (uint32_t)nvars;
                rt.fields = ff;
                res = newtype(rt);
                if (!res) delete[] ff;
            }
        } else {
            delete[] ff;
        }
        t.memo[href | 0x40000000] = res;
        return res;
    }
    }
    return nullptr;
}
/* the element type of a typedesc that VT_PTR / VT_SAFEARRAY point at */
int32_t tlb_inner(int32_t ref) { return ref < 0 ? (int32_t)(0x80000000u | (uint32_t)(ref & 0xFFFF)) : ref; }
uint16_t tlb_vt(const Tlb &t, int32_t td)
{
    if (td < 0) return (uint16_t)(td & VT_TYPEMASK);
    if (t.td_off < 0 || td >= t.td_len) return 0;
    return (uint16_t)(t.u16((size_t)t.td_off + td) & VT_TYPEMASK);
}
const Type *tlb_type(Tlb &t, int32_t td, bool byptr, bool is_param)
{
    if (tt_stack_ends(65536)) return nullptr;
    uint16_t vt;
    int32_t ref = 0;
    if (td < 0) vt = (uint16_t)(td & VT_TYPEMASK);
    else {
        if (t.td_off < 0 || td % 8 || td >= t.td_len) return nullptr;
        size_t e = (size_t)t.td_off + td;
        vt = t.u16(e) & VT_TYPEMASK;
        ref = t.i32(e + 4);
    }
    switch (vt) {
    case VT_I1: case VT_UI1: return &T_I1;
    case VT_I2: case VT_UI2: case VT_BOOL: return &T_I2;
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_ERROR: case VT_HRESULT: return &T_I4;
    case VT_R4: return &T_R4;
    case VT_R8: case VT_DATE: return &T_R8;
    case VT_I8: case VT_UI8: case VT_CY: return &T_I8;
    case VT_BSTR: return &T_BSTR;
    case VT_VARIANT: return &T_VARIANT;
    case VT_UNKNOWN: return iface(&IID_IUnknown);
    case VT_DISPATCH: return iface(&IID_IDispatch_);
    case VT_LPWSTR: case VT_LPSTR: { Type x = vt == VT_LPWSTR ? T_WSTR : T_CSTR; x.unique = 1; return newtype(x); }   /* may be null */
    case VT_DECIMAL: return &T_DECIMAL;
    case VT_INT_PTR: case VT_UINT_PTR: return &T_PTRINT;
    case VT_SAFEARRAY: {   /* SAFEARRAY(T): the receiver checks the array's element type */
        if (td < 0) return &T_SA;
        uint16_t ev = tlb_vt(t, tlb_inner(ref));
        if (!vt_type(ev) || ev == VT_VARIANT) return &T_SA;   /* user-defined elements: the array's own type decides */
        Type a = T_SA; a.vt = ev;
        return newtype(a);
    }
    case VT_CARRAY: {
        if (td < 0 || ref < 0 || t.ad_off <= 0 || t.ad_len <= 0 || (uint64_t)ref + 8 > (uint64_t)t.ad_len) return nullptr;
        size_t a = (size_t)t.ad_off + (size_t)ref;
        if (!t.ok(a, 8)) return nullptr;
        uint16_t dims = t.u16(a + 4);
        if (!dims || dims > 64 || (uint64_t)ref + 8 + (uint64_t)dims * 8 > (uint64_t)t.ad_len || !t.ok(a + 8, (size_t)dims * 8))
            return nullptr;
        uint64_t total = 1;
        for (uint16_t k = 0; k < dims; k++) {
            uint32_t ce = (uint32_t)t.i32(a + 8 + (size_t)k * 8);
            if (!ce || !tt::checked_mul(total, (uint64_t)ce, &total) || total > UINT32_MAX) return nullptr;
        }
        const Type *el = tlb_type(t, t.i32(a), false, false);
        uint64_t bytes = 0;
        if (!el || !el->mem || !tt::checked_mul(total, (uint64_t)el->mem, &bytes) || bytes > UINT32_MAX) return nullptr;
        bool plain = (el->kind >= K_I1 && el->kind <= K_R8) || el->kind == K_FLAT;
        const Type *arr = nullptr;
        if (plain) {
            Type ft = mk(K_FLAT, (uint32_t)bytes);
            ft.align = el->align;
            arr = newtype(ft);
        } else {
            size_t fbytes = 0;
            if (!tt::checked_mul((size_t)total, sizeof(Field), &fbytes)) return nullptr;
            Type st{};
            st.kind = K_STRUCT;
            st.mem = (uint32_t)bytes;
            st.align = el->align;
            st.count = (uint32_t)total;
            Field *ff = new (std::nothrow) Field[(size_t)total];
            if (!ff) return nullptr;
            for (uint64_t k = 0; k < total; k++) ff[k] = { el, (uint32_t)(k * el->mem) };
            st.fields = ff;
            arr = newtype(st);
            if (!arr) { delete[] ff; return nullptr; }
        }
        if (!arr) return nullptr;
        return is_param ? ptr_to(arr) : arr;
    }
    case VT_USERDEFINED: return td < 0 ? nullptr : tlb_href(t, ref, byptr, is_param);
    case VT_PTR: {
        if (td < 0) return nullptr;
        int32_t inner = tlb_inner(ref);
        const Type *sub = tlb_type(t, inner, true, false);
        if (!sub) return nullptr;
        /* IFoo* (VT_PTR to a user-defined interface) is the interface pointer itself */
        if (inner >= 0 && tlb_vt(t, inner) == VT_USERDEFINED && sub->kind == K_IFACE) return sub;
        return ptr_to(sub, !is_param);
    }
    }
    return nullptr;
}
/* the size of a by-value argument of typedesc td (i386 stack bytes before rounding); 0: unknown */
uint32_t tlb_arg_size(Tlb &t, int32_t td)
{
    if (tt_stack_ends(65536)) return 0;
    uint16_t vt = tlb_vt(t, td);
    switch (vt) {
    case VT_I1: case VT_UI1: return 1;
    case VT_I2: case VT_UI2: case VT_BOOL: return 2;
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_ERROR: case VT_HRESULT: case VT_R4: return 4;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: return 8;
    case VT_VARIANT: return sizeof(VAR);
    case VT_DECIMAL: return 16;
    case VT_BSTR: case VT_UNKNOWN: case VT_DISPATCH: case VT_LPWSTR: case VT_LPSTR: case VT_INT_PTR: case VT_UINT_PTR:
    case VT_PTR: case VT_SAFEARRAY: case VT_CARRAY: return PTR;
    case VT_USERDEFINED: {
        if (td < 0 || t.td_off < 0 || td % 8 || td >= t.td_len) return 0;
        int32_t href = t.i32((size_t)t.td_off + td + 4);
        if (href & 1) {
            int kind = tlb_import_kind(t, href);
            if (kind == 0) return 4;
            if (kind == 3 || kind == 4 || kind == 5) return PTR;
            Tlb lib; int idx = -1;
            if (!tlb_import(t, href, lib, &idx)) return 0;
            size_t ti = lib.ti_off + (size_t)idx * 0x64;
            int k = lib.i32(ti) & 0xF;
            if (k == 6) return tlb_arg_size(lib, lib.i32(ti + 0x54));
            if (k == 3 || k == 4 || k == 5) return PTR;
            return k == 0 ? 4 : (k == 1 || k == 7) ? (uint32_t)lib.i32(ti + 0x50) : 0;
        }
        int idx = href / 0x64;
        if (href % 0x64 || idx < 0 || idx >= t.ntypes) return 0;
        size_t ti = t.ti_off + (size_t)idx * 0x64;
        int k = t.i32(ti) & 0xF;
        if (k == 6) return tlb_arg_size(t, t.i32(ti + 0x54));   /* alias */
        if (k == 0) return 4;                                    /* enum */
        if (k == 3 || k == 4 || k == 5) return PTR;              /* interface, dispatch, coclass */
        if (k == 1 || k == 7) { uint32_t n = (uint32_t)t.i32(ti + 0x50); return n <= 0xFFFF ? n : 0; }   /* record, union */
        return 0;
    }
    }
    return 0;
}
/* the functions of TKIND_INTERFACE / dual TKIND_DISPATCH idx and its bases into f (iterative, cycle-checked) */
bool tlb_iface(Tlb &t, int start_idx, Iface *f)
{
    std::vector<int> chain;
    std::unordered_set<int> seen;
    int cur = start_idx;
    while (cur >= 0) {
        if (cur >= t.ntypes || seen.count(cur)) return false;
        if (!tt::try_vec_grow(chain, chain.size() + 1) || !tt::try_hash_insert_probe(seen)) return false;
        seen.insert(cur);
        chain.push_back(cur);
        size_t ti = t.ti_off + (size_t)cur * 0x64;
        int kind = t.i32(ti) & 0xF;
        int32_t flags = t.i32(ti + 0x30);
        if (kind == 4 && !(flags & 0x40 /* TYPEFLAG_FDUAL */)) break;
        int32_t base = t.i32(ti + 0x54);
        if (base == -1 || (base & 1)) break;
        if (base < 0) return false;
        if (base % 0x64 != 0 || base / 0x64 >= t.ntypes) break;
        cur = base / 0x64;
    }
    for (size_t ci = chain.size(); ci-- > 0;) {
        int idx = chain[ci];
        size_t ti = t.ti_off + (size_t)idx * 0x64;
        int kind = t.i32(ti) & 0xF;
        int32_t flags = t.i32(ti + 0x30);
        if (kind == 4 && !(flags & 0x40 /* TYPEFLAG_FDUAL */)) { dispatch_methods(f); continue; }   /* pure dispinterface */
        int32_t base = t.i32(ti + 0x54);   /* datatype1: the inherited interface */
        if (base != -1) {
            if (base < 0) return false;
            if (base & 1) {
                if (t.imp_off < 0) return false;
                size_t io = 0;
                if (!tt::checked_add((size_t)t.imp_off, (size_t)(base & ~3), &io)) return false;
                GUID g; if (!t.guid(t.i32(io + 8), &g)) return false;
                if (g == IID_IDispatch_) dispatch_methods(f);
                else if (!(g == IID_IUnknown)) {
                    const Iface *b = lookup(g);
                    if (!b) return false;
                    for (uint32_t i = 3; i < b->nmethods && i < f->nmethods; i++) f->m[i] = b->m[i];
                }
            }
        } else if (kind == 4) dispatch_methods(f);
        int nfuncs = t.i32(ti + 0x18) & 0xFFFF;
        int32_t rec_off = t.i32(ti + 4);
        if (nfuncs > 0 && rec_off < 0) return false;
        size_t rec = (size_t)rec_off + 4;
        uint32_t vsize = t.syskind == 3 ? 8 : 4;
        for (int i = 0; i < nfuncs; i++) {
            int32_t len = t.i32(rec) & 0xFFFF;
            if (len < 24 || !t.ok(rec, (size_t)len)) return false;
            uint32_t slot = t.u16(rec + 12) / vsize;
            int nargs = t.u16(rec + 20);
            int32_t fkccic = t.i32(rec + 16);
            if ((fkccic & 7) == 4 /* FUNC_DISPATCH */) { rec += (size_t)len; continue; }
            if ((size_t)nargs * 12 > (size_t)len - 24) return false;
            size_t pi = rec + (size_t)len - (size_t)nargs * 12;
            if (slot < f->nmethods && slot >= 3) {
                Method m;
                m.n = (uint16_t)nargs;
                m.p = new (std::nothrow) Param[nargs ? nargs : 1];
                if (!m.p) return false;
                bool good = true;
                uint32_t bytes = PTR;   /* this */
                for (int a = 0; a < nargs; a++) {   /* the argument bytes first: they are needed even when a type is not marshallable */
                    uint32_t sz = tlb_arg_size(t, t.i32(pi + a * 12));
                    if (!sz || !bytes) { bytes = 0; continue; }
                    bytes += (sz + 3) & ~3u;
                }
                for (int a = 0; a < nargs && good; a++) {
                    int32_t pflags = t.i32(pi + a * 12 + 8);
                    const Type *pt = tlb_type(t, t.i32(pi + a * 12), false, true);
                    if (!pt) { good = false; break; }
                    bool out = pflags & 0x2, in = (pflags & 0x1) || !out;
                    if (out && pt->kind == K_PTR && pt->unique) {
                        pt = ptr_to(pt->sub);   /* a top-level [out] pointer is a reference pointer */
                        if (!pt) { good = false; break; }
                    }
                    m.p[a] = Param{ pt, (uint8_t)in, (uint8_t)out, 0, 0, 0 };
                }
                if (good) { layout(m); f->m[slot] = m; }
                else {
                    TT_TRACE("orpc: type library function %d of {%08x-...}: types not supported\n", i, f->iid.d1);
                    delete[] m.p;
                    f->m[slot] = Method();
                    f->m[slot].stack = (uint16_t)(bytes <= 0xFFFF ? bytes : 0);
                }
            }
            rec += (size_t)len;
        }
    }
    return true;
}
std::u16string full_win_path(const WCHAR *path)
{
    auto gfp = ORPC_API("kernel32", "GetFullPathNameW", DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **));
    DWORD need = gfp ? gfp(path, 0, nullptr, nullptr) : 0;
    if (!need) return std::u16string();
    std::u16string out;
    if (!tt::try_str_reset_resize(out, need)) return std::u16string();
    DWORD got = gfp(path, need, (WCHAR *)out.data(), nullptr);
    if (!got || got >= need) return std::u16string();
    out.resize(got);
    return out;
}
bool read_file(const WCHAR *path, tt::TryBuf &out)
{
    std::u16string full = full_win_path(path);
    if (!full.empty()) path = (const WCHAR *)full.c_str();
    char *u = tt_w2u(path, -1);
    if (!u) return false;
    char *unix_path = tt_win_to_unix(u);
    free(u);
    if (!unix_path) return false;
    int fd = tt_open_regular_ro(unix_path);
    free(unix_path);
    if (fd < 0) return false;
    uint8_t buf[2048];
    ssize_t n;
    bool ok = true;
    while ((n = tt_read_some_fd(fd, buf, sizeof buf)) > 0) {
        if (!out.append(buf, (size_t)n)) { ok = false; break; }
    }
    if (n < 0) ok = false;
    close(fd);
    return ok && out.size() > 0;
}
/* a type library: a .tlb file or the TYPELIB resource of a PE file ("file.dll\2" picks resource 2) */
bool tlb_load(const WCHAR *spec, Tlb &t)
{
    size_t n = tt_wcslen(spec);
    std::u16string path;
    if (!tt::try_str_reserve(path, n)) return false;
    path.assign((const char16_t *)spec, n);
    int res = 1;
    for (size_t i = n; i > 0; i--) if (path[i - 1] == u'\\') {
        bool digits = i < n;
        for (size_t j = i; j < n; j++) digits &= path[j] >= u'0' && path[j] <= u'9';
        if (digits) { res = 0; for (size_t j = i; j < n; j++) res = res * 10 + (int)(path[j] - u'0'); path.resize(i - 1); }
        break;
    }
    if (!read_file((const WCHAR *)path.c_str(), t.d)) return false;
    if (t.d.size() > 2 && t.d.data()[0] == 'M' && t.d.data()[1] == 'Z') {
        typedef HMODULE (WINAPI *ll_t)(const WCHAR *, HANDLE, DWORD);
        std::u16string full = full_win_path((const WCHAR *)path.c_str());
        if (full.empty()) return false;
        HMODULE m = ORPC_API("kernel32", "LoadLibraryExW", ll_t)((const WCHAR *)full.c_str(), nullptr, 0x22 /* AS_DATAFILE | AS_IMAGE_RESOURCE */);
        t.d = tt::TryBuf();
        if (!m) return false;
        WCHAR type[] = { 'T', 'Y', 'P', 'E', 'L', 'I', 'B', 0 };
        void *r = ORPC_API("kernel32", "FindResourceW", void *(WINAPI *)(HMODULE, const WCHAR *, const WCHAR *))(m, (const WCHAR *)(uintptr_t)res, type);
        bool ok = true;
        if (r) {
            DWORD sz = ORPC_API("kernel32", "SizeofResource", DWORD (WINAPI *)(HMODULE, void *))(m, r);
            void *h = ORPC_API("kernel32", "LoadResource", void *(WINAPI *)(HMODULE, void *))(m, r);
            const uint8_t *p = (const uint8_t *)ORPC_API("kernel32", "LockResource", void *(WINAPI *)(void *))(h);
            if (p && sz) ok = t.d.append(p, sz);
        }
        ORPC_API("kernel32", "FreeLibrary", BOOL (WINAPI *)(HMODULE))(m);
        if (!ok) return false;
    }
    return tlb_parse(t);
}

typedef LONG (WINAPI *reggetvalue_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
bool reg_sz(const char *key, const WCHAR *value, WCHAR *out, DWORD bytes)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    reggetvalue_t rgv = ORPC_API("advapi32", "RegGetValueW", reggetvalue_t);
    WCHAR k[300]; tt_utf8_to_utf16(key, -1, k, 300);
    DWORD n = bytes;   /* HKCR: the merged view, per-user registrations first (src/registry.cpp) */
    HANDLE hkcr = (HANDLE)(ULONG_PTR)0x80000000;
    if (!rgv(hkcr, k, value, 0x2, nullptr, out, &n) && out[0]) return true;
    n = bytes;
    return !rgv(hkcr, k, value, 0x2u | (TT_64 ? 0x00020000u /* RRF_SUBKEY_WOW6432KEY */ : 0x00010000u /* RRF_SUBKEY_WOW6464KEY */), nullptr, out, &n) && out[0];
}
bool reg_sz_str(const char *key, const WCHAR *value, std::u16string &out)
{
    tt_reg_system reg_sys_;
    reggetvalue_t rgv = ORPC_API("advapi32", "RegGetValueW", reggetvalue_t);
    WCHAR k[300]; tt_utf8_to_utf16(key, -1, k, 300);
    HANDLE hkcr = (HANDLE)(ULONG_PTR)0x80000000;
    const DWORD flags[2] = { 0x2u, 0x2u | (TT_64 ? 0x00020000u : 0x00010000u) };
    for (DWORD f : flags) {
        DWORD n = 0;
        if (rgv(hkcr, k, value, f, nullptr, nullptr, &n) || n <= sizeof(WCHAR)) continue;
        size_t cch = ((size_t)n + 1u) / 2u;
        size_t ab = 0;
        if (!tt::checked_mul(cch + 1u, sizeof(WCHAR), &ab)) continue;
        WCHAR *buf = (WCHAR *)malloc(ab);
        if (!buf) continue;
        buf[0] = 0; buf[cch] = 0;
        if (!rgv(hkcr, k, value, f, nullptr, buf, &n) && buf[0]) {
            buf[cch] = 0;
            size_t wlen = tt_wcslen(buf);
            if (!tt::try_str_reserve(out, wlen)) { free(buf); continue; }
            out.assign((const char16_t *)buf, wlen);
            free(buf);
            return true;
        }
        free(buf);
    }
    return false;
}
void guid_str(const GUID &g, char *b) { tt_guid_format_a(g, b, 40, true, true); }
bool parse_guid(const WCHAR *s, GUID *g) { return !ORPC_API("ole32", "CLSIDFromString", HRESULT (WINAPI *)(const WCHAR *, GUID *))(s, g); }

Iface *from_typelib(const GUID &iid)
{
    char gs[40], key[200];
    guid_str(iid, gs);
    WCHAR lib[64], ver[32] = { '1', '.', '0', 0 };
    snprintf(key, sizeof key, "Interface\\%s\\TypeLib", gs);
    if (!reg_sz(key, nullptr, lib, sizeof lib)) return nullptr;
    WCHAR vv[] = { 'V', 'e', 'r', 's', 'i', 'o', 'n', 0 };
    reg_sz(key, vv, ver, sizeof ver);
    char libs[64], vers[32];
    tt_utf16_to_utf8(lib, -1, libs, sizeof libs); tt_utf16_to_utf8(ver, -1, vers, sizeof vers);
    std::u16string path;
    const char *arch[2] = { TT_64 ? "win64" : "win32", TT_64 ? "win32" : "win64" };
    bool found = false;
    for (const char *a : arch) {
        snprintf(key, sizeof key, "TypeLib\\%s\\%s\\0\\%s", libs, vers, a);
        if ((found = reg_sz_str(key, nullptr, path))) break;
    }
    if (!found) return nullptr;
    Tlb t;
    if (!tlb_load((const WCHAR *)path.c_str(), t)) { TT_TRACE("orpc: type library of {%08x-...} not readable\n", iid.d1); return nullptr; }
    int idx = tlb_find(t, iid);
    if (idx < 0) return nullptr;
    size_t ti = t.ti_off + (size_t)idx * 0x64;
    int kind = t.i32(ti) & 0xF;
    if (kind != 3 && kind != 4) return nullptr;
    uint32_t vsize = t.syskind == 3 ? 8 : 4;
    uint32_t n = (uint32_t)t.u16(ti + 0x4e) / vsize;   /* cbSizeVft */
    if ((t.i32(ti + 0x30) & 0x40) == 0 && kind == 4) n = 7;
    if (n < 3) n = 7;
    Iface *f = iface_new(iid, n);
    if (!f) return nullptr;
    if (!tlb_iface(t, idx, f)) {
        TT_TRACE("orpc: type library interface {%08x-...} not supported\n", iid.d1);
        delete[] f->m;
        delete f;
        return nullptr;
    }
    return f;
}
}

/* ================================================================== lookup */

namespace {
pthread_rwlock_t cache_lock = PTHREAD_RWLOCK_INITIALIZER;
struct NegEntry { uint64_t gen; uint64_t reg_gen; uint64_t ts_ms; };
std::unordered_map<GUID, const Iface *, tt::GuidHash> *pos_cache;
std::unordered_map<GUID, NegEntry, tt::GuidHash> *neg_cache;
std::atomic<uint64_t> neg_gen{1};
constexpr uint64_t kOrpcNegTtlMs = 2000ULL;
constexpr size_t kOrpcNegMax = 4096u;
uint64_t orpc_mono_ms(void)
{
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}
TT_GUID(CLSID_PSOAInterface, 0x00020424, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_PSDispatch, 0x00020420, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
}

extern uint64_t tt_reg_generation(void);   /* src/registry.cpp: moves with every local/cross-process registry write */

void orpc::invalidate_neg_cache(void)
{
    neg_gen.fetch_add(1, std::memory_order_release);
}

const Iface *orpc::lookup(const GUID &iid)
{
    uint64_t g0 = neg_gen.load(std::memory_order_acquire);
    uint64_t r0 = tt_reg_generation();
    uint64_t now = orpc_mono_ms();
    {
        tt::ScopedRdLock l(cache_lock);
        if (pos_cache) {
            auto it = pos_cache->find(iid);
            if (it != pos_cache->end()) return it->second;
        }
        if (neg_cache) {
            auto it = neg_cache->find(iid);
            if (it != neg_cache->end() && it->second.gen == g0 && it->second.reg_gen == r0 &&
                (now - it->second.ts_ms) < kOrpcNegTtlMs)
                return nullptr;
        }
    }
    /* outside the lock: loading a proxy DLL runs its code, a base interface recurses */
    Iface *f = builtin(iid);
    if (!f) {
        GUID ps{};
        bool have = false;
        typedef HRESULT (WINAPI *get_ps_t)(const GUID *, GUID *);
        if (auto get_ps = ORPC_API("ole32", "CoGetPSClsid", get_ps_t)) {
            if (get_ps(&iid, &ps) >= 0) have = true;
        }
        if (!have) {
            char gs[40], key[200]; WCHAR v[64];
            guid_str(iid, gs);
            snprintf(key, sizeof key, "Interface\\%s\\ProxyStubClsid32", gs);
            have = reg_sz(key, nullptr, v, sizeof v) && parse_guid(v, &ps);
        }
        if (have && !(ps == CLSID_PSOAInterface) && !(ps == CLSID_PSDispatch)) f = from_proxy_dll(iid, ps);
        if (!f) f = from_typelib(iid);
        if (!f && have && ps == CLSID_PSDispatch) { f = iface_new(iid, 7); if (f) dispatch_methods(f); }   /* a dispinterface */
    }
    if (f && !f->ps && !TT_64)   /* i386: every slot's proxy must know what to pop (review 103 F2) */
        for (uint32_t i = 3; i < f->nmethods; i++) if (!f->m[i].stack) {
            f->proxyable = false;
            TT_TRACE("orpc: %s method %u: argument size unknown, no proxy\n", tt_guid_format_a(iid, false, true).c_str(), i);
            break;
        }
    if (!f) {
        TT_TRACE("orpc: no marshaller for %s\n", tt_guid_format_a(iid, false, true).c_str());
        if (neg_gen.load(std::memory_order_acquire) == g0 && tt_reg_generation() == r0) {
            tt::ScopedWrLock l(cache_lock);
            if (neg_gen.load(std::memory_order_acquire) == g0 && tt_reg_generation() == r0) {
                if (!neg_cache) neg_cache = new (std::nothrow) std::unordered_map<GUID, NegEntry, tt::GuidHash>;
                if (neg_cache) {
                    if (neg_cache->size() >= kOrpcNegMax) neg_cache->clear();
                    if (tt::try_hash_insert_probe(*neg_cache)) (*neg_cache)[iid] = { g0, r0, now };
                }
            }
        }
        return nullptr;
    }
    tt::ScopedWrLock l(cache_lock);
    if (!pos_cache) pos_cache = new (std::nothrow) std::unordered_map<GUID, const Iface *, tt::GuidHash>;
    if (!pos_cache) return nullptr;
    if (auto it = pos_cache->find(iid); it != pos_cache->end()) return it->second;   /* another thread was first */
    if (!tt::try_hash_insert_probe(*pos_cache)) return nullptr;
    pos_cache->emplace(iid, f);
    if (neg_cache) neg_cache->erase(iid);
    return f;
}
