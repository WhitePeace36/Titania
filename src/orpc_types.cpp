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
#include <pthread.h>
#include <string>
#include <unistd.h>
#include <unordered_map>
#include <vector>

using namespace orpc;

namespace {
template <class F> F fn(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
constexpr HRESULT BAD_STUB_DATA = (HRESULT)0x800706F7, DISP_E_BADVARTYPE_ = (HRESULT)0x80020008;
constexpr uint32_t PTR = sizeof(void *);

struct Api {
    void *(WINAPI *alloc)(SIZE_T);
    void (WINAPI *free)(void *);
    WCHAR *(WINAPI *sysbytes)(const char *, UINT);
    void (WINAPI *sysfree)(WCHAR *);
    UINT (WINAPI *syslen)(WCHAR *);
    HRESULT (WINAPI *varclear)(void *);
    void *(WINAPI *sacreate)(USHORT, UINT, void *);
    HRESULT (WINAPI *savt)(void *, USHORT *);
    HRESULT (WINAPI *sadestroy)(void *);
};
Api api_;
bool api_ok;
const Api &A()
{
    if (!__atomic_load_n(&api_ok, __ATOMIC_ACQUIRE)) {   /* idempotent: racing threads store the same values */
        api_.alloc = fn<void *(WINAPI *)(SIZE_T)>("ole32", "CoTaskMemAlloc");
        api_.free = fn<void (WINAPI *)(void *)>("ole32", "CoTaskMemFree");
        api_.sysbytes = fn<WCHAR *(WINAPI *)(const char *, UINT)>("oleaut32", "SysAllocStringByteLen");
        api_.sysfree = fn<void (WINAPI *)(WCHAR *)>("oleaut32", "SysFreeString");
        api_.syslen = fn<UINT (WINAPI *)(WCHAR *)>("oleaut32", "SysStringByteLen");
        api_.varclear = fn<HRESULT (WINAPI *)(void *)>("oleaut32", "VariantClear");
        api_.sacreate = fn<void *(WINAPI *)(USHORT, UINT, void *)>("oleaut32", "SafeArrayCreate");
        api_.savt = fn<HRESULT (WINAPI *)(void *, USHORT *)>("oleaut32", "SafeArrayGetVartype");
        api_.sadestroy = fn<HRESULT (WINAPI *)(void *)>("oleaut32", "SafeArrayDestroy");
        __atomic_store_n(&api_ok, true, __ATOMIC_RELEASE);
    }
    return api_;
}
void *zalloc(size_t n) { void *p = A().alloc(n ? n : 1); if (p) memset(p, 0, n ? n : 1); return p; }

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
Type *newtype(const Type &t) { return new Type(t); }
const Type *ptr_to(const Type *sub, bool unique = false) { Type t = mk(K_PTR, PTR); t.sub = sub; t.unique = unique; return newtype(t); }
const Type *iface(const GUID *iid) { Type t = mk(K_IFACE, PTR); t.iid = iid; return newtype(t); }
const Type *iface_is(int16_t param) { Type t = mk(K_IFACE, PTR); t.iid_is.src = param; return newtype(t); }
const Type *carray(const Type *sub, int16_t param, bool deref = false) { Type t = mk(K_CARRAY, PTR); t.sub = sub; t.size_is.src = param; t.size_is.deref = deref; return newtype(t); }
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
    uint32_t n = A().syslen(s);
    if (n == ~0u) n = 0;
    w.v(n); w.put(s, n);
}
static WCHAR *get_bstr(Rd &r)
{
    uint32_t n = r.v<uint32_t>();
    if (n == ~0u || r.err) return nullptr;
    if (n > (size_t)(r.e - r.p)) { r.err = BAD_STUB_DATA; return nullptr; }
    WCHAR *s = A().sysbytes((const char *)r.p, n);
    r.p += n;
    return s;
}
static void put_iface(Wr &w, tt::IUnknown *u, const GUID &iid)
{
    if (!u) { w.v<uint8_t>(0); return; }
    ObjRef ref;
    HRESULT hr = export_itf(u, iid, w.peer, &ref);
    if (hr < 0) { if (w.err >= 0) w.err = hr; w.v<uint8_t>(0); return; }
    if (w.exported && ((ref.pid == (DWORD)getpid() && !(ref.flags & REF_NOREF)) || (ref.flags & REF_SENDER))) w.exported->push_back(ref);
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
    static Type unk = mk(K_IFACE, PTR), disp = mk(K_IFACE, PTR);
    unk.iid = &IID_IUnknown; disp.iid = &IID_IDispatch_;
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

/* nesting of variants and arrays in one value: a deeper one (or a cycle of by-reference variants)
 * fails the call instead of overflowing the stack */
struct DepthW { Wr &w; bool ok; DepthW(Wr &x) : w(x), ok(++x.depth <= MAX_DEPTH) { if (!ok && w.err >= 0) w.err = BAD_STUB_DATA; } ~DepthW() { w.depth--; } };
struct DepthR { Rd &r; bool ok; DepthR(Rd &x) : r(x), ok(++x.depth <= MAX_DEPTH) { if (!ok) r.err = BAD_STUB_DATA; } ~DepthR() { r.depth--; } };

static void put_sa(Wr &w, SA *sa, const Ctx &c)
{
    if (!sa) { w.v<uint8_t>(0); return; }
    DepthW dg(w);
    if (!dg.ok) { w.v<uint8_t>(0); return; }
    USHORT vt = 0;
    if (A().savt(sa, &vt) < 0) vt = 0;
    const Type *et = vt_type(vt);
    if (!et) { if (w.err >= 0) w.err = DISP_E_BADVARTYPE_; w.v<uint8_t>(0); return; }
    w.v<uint8_t>(1); w.v(vt); w.v(sa->cDims);
    uint64_t n = 1;
    for (int d = 0; d < sa->cDims; d++) {   /* natural order: rgsabound holds the last dimension first */
        const SABOUND &b = sa->rgsabound[sa->cDims - 1 - d];
        w.v<uint32_t>(b.cElements); w.v<int32_t>(b.lLbound);
        n *= b.cElements;
    }
    const uint8_t *p = (const uint8_t *)sa->pvData;
    if (!p) n = 0;
    if (et->kind == K_FLAT || (et->kind >= K_I1 && et->kind <= K_R8)) { w.put(p, (size_t)n * sa->cbElements); return; }
    for (uint64_t i = 0; i < n; i++) put(w, et, p + i * sa->cbElements, c);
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
    for (int d = 0; d < dims; d++) { b[d].cElements = r.v<uint32_t>(); b[d].lLbound = r.v<int32_t>(); n *= b[d].cElements; }
    if (r.err || n > (uint64_t)(r.e - r.p) * 8 + 1 || n > (1u << 28)) { r.err = BAD_STUB_DATA; return nullptr; }
    SA *sa = (SA *)A().sacreate(vt, dims, b);
    if (!sa) { r.err = E_OUTOFMEMORY; return nullptr; }
    uint8_t *p = (uint8_t *)sa->pvData;
    if (et->kind == K_FLAT || (et->kind >= K_I1 && et->kind <= K_R8)) r.get(p, (size_t)n * sa->cbElements);
    else for (uint64_t i = 0; i < n && !r.err; i++) get(r, et, p + i * sa->cbElements, c);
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
        uint32_t n = (uint32_t)tt_wcslen(s) + 1;
        w.v(n); w.put(s, n * 2);
        break;
    }
    case K_CSTR: {
        const char *s = *(const char *const *)mem;
        if (!s) { w.v<uint32_t>(~0u); break; }
        uint32_t n = (uint32_t)strlen(s) + 1;
        w.v(n); w.put(s, n);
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
        for (uint32_t i = 0; i < t->count; i++) put(w, t->fields[i].t, (const uint8_t *)mem + t->fields[i].off, cc);
        break;
    }
    case K_CARRAY: {
        const uint8_t *p = *(const uint8_t *const *)mem;
        w.v<uint8_t>(p != nullptr);
        if (!p) break;
        uint32_t n = eval(t->size_is, c);
        w.v(n);
        const Type *e = t->sub;
        if (e->kind == K_FLAT || (e->kind >= K_I1 && e->kind <= K_R8)) w.put(p, (size_t)n * e->mem);
        else for (uint32_t i = 0; i < n; i++) put(w, e, p + (size_t)i * e->mem, c);
        break;
    }
    case K_FLAT: w.put(mem, t->mem); break;
    case K_SAFEARRAY: put_sa(w, *(SA *const *)mem, c); break;
    case K_DISPPARAMS: {
        const DISPPARAMS_ *d = *(const DISPPARAMS_ *const *)mem;
        w.v<uint8_t>(d != nullptr);
        if (!d) break;
        uint32_t na = d->rgvarg ? d->cArgs : 0, nn = d->rgdispidNamedArgs ? d->cNamedArgs : 0;
        w.v(na); w.v(nn);
        for (uint32_t i = 0; i < na; i++) put_variant(w, &d->rgvarg[i], c);
        w.put(d->rgdispidNamedArgs, nn * 4);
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
        uint8_t *s = (uint8_t *)A().alloc(n * unit);
        r.get(s, n * unit);
        memset(s + (n - 1) * unit, 0, unit);   /* terminated whatever the sender wrote */
        *(void **)mem = s;
        break;
    }
    case K_VARIANT: get_variant(r, (VAR *)mem, c); break;
    case K_IFACE: *(tt::IUnknown **)mem = get_iface(r, iid_of(t, c)); break;
    case K_PTR: {
        void *p = nullptr;
        if (r.v<uint8_t>() && !r.err) { p = zalloc(t->sub->mem); get(r, t->sub, p, c); }
        *(void **)mem = p;
        break;
    }
    case K_STRUCT: {
        Ctx cc = c; cc.parent = (const uint8_t *)mem;
        std::vector<std::pair<uint32_t, uint32_t>> counts;   /* (field, count on the wire) of the conformant arrays */
        for (uint32_t i = 0; i < t->count; i++) {
            const Type *ft = t->fields[i].t;
            if (ft->kind == K_CARRAY && r.e - r.p >= 5 && r.p[0]) { uint32_t n; memcpy(&n, r.p + 1, 4); counts.push_back({ i, n }); }
            get(r, ft, (uint8_t *)mem + t->fields[i].off, cc);
        }
        /* bug (review 103 F4): an array longer or shorter than its size_is field reached the callee, which
         * reads or writes as many elements as the field says */
        for (auto &k : counts) if (r.err >= 0 && eval(t->fields[k.first].t->size_is, cc) != k.second) r.err = BAD_STUB_DATA;
        break;
    }
    case K_CARRAY: {
        *(void **)mem = nullptr;
        if (!r.v<uint8_t>() || r.err) break;
        uint32_t n = r.v<uint32_t>();
        const Type *e = t->sub;
        if (r.err || (uint64_t)n * e->mem > (256u << 20) || (e->kind != K_SKIP && n > (size_t)(r.e - r.p))) { r.err = BAD_STUB_DATA; break; }
        uint8_t *p = (uint8_t *)zalloc((size_t)n * e->mem);
        if (e->kind == K_FLAT || (e->kind >= K_I1 && e->kind <= K_R8)) r.get(p, (size_t)n * e->mem);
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
        if (r.err || na > 65536 || nn > na) { r.err = BAD_STUB_DATA; break; }
        DISPPARAMS_ *d = (DISPPARAMS_ *)zalloc(sizeof *d);
        d->cArgs = na; d->cNamedArgs = nn;
        d->rgvarg = na ? (VAR *)zalloc(na * sizeof(VAR)) : nullptr;
        for (uint32_t i = 0; i < na && !r.err; i++) get_variant(r, &d->rgvarg[i], c);
        if (nn) { d->rgdispidNamedArgs = (LONG *)zalloc(nn * 4); r.get(d->rgdispidNamedArgs, nn * 4); }
        *(void **)mem = d;
        break;
    }
    case K_SKIP: *(void **)mem = nullptr; break;
    }
}

void orpc::release(const Type *t, void *mem)
{
    switch (t->kind) {
    case K_BSTR: if (*(WCHAR **)mem) A().sysfree(*(WCHAR **)mem); *(WCHAR **)mem = nullptr; break;
    case K_WSTR: case K_CSTR: if (*(void **)mem) A().free(*(void **)mem); *(void **)mem = nullptr; break;
    case K_IFACE: if (*(tt::IUnknown **)mem) (*(tt::IUnknown **)mem)->Release(); *(void **)mem = nullptr; break;
    case K_VARIANT: {
        VAR *v = (VAR *)mem;
        if (v->vt & VT_BYREF) {   /* a by-reference variant the marshaller made: it owns the target */
            if (v->p) { release_vval(v->vt & ~VT_BYREF, v->p); A().free(v->p); }
            memset(v, 0, sizeof *v);
        } else A().varclear(v);
        break;
    }
    case K_PTR: {
        void *p = *(void **)mem;
        if (p) { release(t->sub, p); A().free(p); }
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
            size_t bytes = tt_heap_size(p);
            for (size_t o = 0; e->mem && o + e->mem <= bytes; o += e->mem) release(e, p + o);
        }
        A().free(p);
        *(void **)mem = nullptr;
        break;
    }
    case K_SAFEARRAY: if (*(SA **)mem) A().sadestroy(*(SA **)mem); *(void **)mem = nullptr; break;
    case K_DISPPARAMS: {
        DISPPARAMS_ *d = *(DISPPARAMS_ **)mem;
        if (!d) break;
        for (uint32_t i = 0; i < d->cArgs && d->rgvarg; i++) release(&T_VARIANT, &d->rgvarg[i]);
        A().free(d->rgvarg); A().free(d->rgdispidNamedArgs); A().free(d);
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
    m.p = m.n ? new Param[m.n] : nullptr;
    int i = 0;
    for (const P &x : ps) m.p[i++] = Param{ x.t, x.in, x.out, 0, 0, 0 };
    layout(m);
    return m;
}
Iface *iface_new(const GUID &iid, uint32_t n) { Iface *f = new Iface; f->iid = iid; f->nmethods = n; f->m = new Method[n](); return f; }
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
TT_GUID(IID_IShellDispatch_, 0xD8F015C0, 0xC278, 0x11CE, 0xA4, 0x9E, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(IID_IShellDispatch2_, 0xA4C6892C, 0x3BA9, 0x11D2, 0x9D, 0xEA, 0x00, 0xC0, 0x4F, 0xB1, 0x61, 0x62);

const Type *refiid() { static const Type *t; if (!t) t = ptr_to(&T_GUID); return t; }
const Type *out_i4() { static const Type *t; if (!t) t = ptr_to(&T_I4); return t; }

/* IDispatch's four methods at 3-6 (also the start of every dual interface) */
void dispatch_methods(Iface *f)
{
    static Type ei; static Field eif[9];
    if (!ei.kind) {
        eif[0] = { &T_I2, 0 }; eif[1] = { &T_I2, 2 };
        eif[2] = { &T_BSTR, offsetof(EXCEPINFO_, bstrSource) }; eif[3] = { &T_BSTR, offsetof(EXCEPINFO_, bstrDescription) };
        eif[4] = { &T_BSTR, offsetof(EXCEPINFO_, bstrHelpFile) }; eif[5] = { &T_I4, offsetof(EXCEPINFO_, dwHelpContext) };
        eif[6] = { &T_SKIP, offsetof(EXCEPINFO_, pvReserved) }; eif[7] = { &T_SKIP, offsetof(EXCEPINFO_, pfnDeferredFillIn) };
        eif[8] = { &T_I4, offsetof(EXCEPINFO_, scode) };
        ei.kind = K_STRUCT; ei.mem = sizeof(EXCEPINFO_); ei.align = PTR; ei.count = 9; ei.fields = eif;
    }
    static Type dp = mk(K_DISPPARAMS, PTR);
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
        f->m[3] = method({ { unk, I, 0 }, { refiid(), I, 0 }, { ptr_to(iface_is(1)), 0, O } });
        f->m[4] = method({ { &T_I4, I, 0 } });
        return f;
    }
    if (iid == IID_IDispatch_) { Iface *f = iface_new(iid, 7); dispatch_methods(f); return f; }
    if (iid == IID_IConnectionPointContainer_) {
        Iface *f = iface_new(iid, 5);
        f->m[3] = method({ { ptr_to(unk), 0, O } });                                     /* EnumConnectionPoints: IEnumConnectionPoints as IUnknown */
        f->m[4] = method({ { refiid(), I, 0 }, { ptr_to(iface(&IID_IConnectionPoint_)), 0, O } });
        return f;
    }
    if (iid == IID_IConnectionPoint_) {
        Iface *f = iface_new(iid, 8);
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
        f->m[3] = method({ { &T_I4, I, 0 }, { carray(var ? &T_VARIANT : unk, 0), 0, O }, { ptr_to(&T_I4, true), 0, O } });
        f->m[4] = method({ { &T_I4, I, 0 } });
        f->m[5] = method({});
        f->m[6] = method({ { ptr_to(iface(var ? &IID_IEnumVARIANT_ : &IID_IEnumUnknown_)), 0, O } });
        return f;
    }
    if (iid == IID_IServiceProvider_) {
        Iface *f = iface_new(iid, 4);
        f->m[3] = method({ { refiid(), I, 0 }, { refiid(), I, 0 }, { ptr_to(iface_is(1)), 0, O } });
        return f;
    }
    if (iid == IID_IOleWindow_ || iid == IID_IShellBrowser_ || iid == IID_IShellView_) {
        Iface *f = iface_new(iid, iid == IID_IOleWindow_ ? 5 : iid == IID_IShellBrowser_ ? 18 : 16);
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
    if (iid == IID_IShellFolderViewDual_ || iid == IID_IShellFolderViewDual2_) {
        Iface *f = iface_new(iid, iid == IID_IShellFolderViewDual_ ? 16 : 19);
        dispatch_methods(f);
        f->m[7] = method({ { ptr_to(disp), 0, O } });                                   /* get_Application */
        f->m[8] = method({ { ptr_to(disp), 0, O } });                                   /* get_Parent */
        if (iid == IID_IShellFolderViewDual2_) f->m[16] = method({ { out_i4(), 0, O } });   /* get_CurrentViewMode */
        /* get_Folder SelectedItems get_FocusedItem SelectItem PopupItemMenu get_Script get_ViewOptions;
         * put_CurrentViewMode SelectItemRelative */
        stack_sizes(f, 9, { 8, 8, 8, 12, 44, 8, 8 });
        stack_sizes(f, 17, { 8, 8 });
        return f;
    }
    if (iid == IID_IShellDispatch_ || iid == IID_IShellDispatch2_) {
        Iface *f = iface_new(iid, iid == IID_IShellDispatch_ ? 30 : 39);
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

/* ================================================================== MIDL proxy/stub DLLs (/Oicf format strings) */

namespace {
struct UserMarshalQuad { void *size, *marshal, *unmarshal, *free; };
struct StubDesc {
    void *RpcInterfaceInformation, *pfnAllocate, *pfnFree, *implicit, *rundown, *binding, *expreval, *xmit;
    const uint8_t *pFormatTypes;
    int fCheckBounds; ULONG Version; void *pMallocFreeStruct; LONG MIDLVersion; void *CommFaultOffsets;
    const UserMarshalQuad *aUserMarshalQuadruple;
};
struct ServerInfo { const StubDesc *pStubDesc; const void *DispatchTable; const uint8_t *ProcString; const unsigned short *FmtStringOffset; };
struct StubHeader { const GUID *piid; const ServerInfo *pServerInfo; ULONG DispatchTableCount; const void *pDispatchTable; };
struct StubVtbl { StubHeader header; void *vtbl[10]; };
struct ProxyFileInfo { void *const *pProxyVtblList; StubVtbl *const *pStubVtblList; const char *const *pNamesArray; const GUID **pDelegatedIIDs;
                       int (WINAPI *pIIDLookupRtn)(const GUID *, int *); USHORT TableSize, TableVersion; };
struct PSFactory { const void *lpVtbl; LONG RefCount; const ProxyFileInfo **pProxyFileList; };

enum : uint8_t {
    FC_BYTE = 1, FC_CHAR, FC_SMALL, FC_USMALL, FC_WCHAR, FC_SHORT, FC_USHORT, FC_LONG, FC_ULONG, FC_FLOAT, FC_HYPER, FC_DOUBLE,
    FC_ENUM16, FC_ENUM32, FC_IGNORE, FC_ERROR_STATUS_T, FC_RP, FC_UP, FC_OP, FC_FP, FC_STRUCT, FC_PSTRUCT, FC_CSTRUCT,
    FC_BOGUS_STRUCT = 0x1a, FC_CARRAY = 0x1b, FC_CVARRAY = 0x1c, FC_SMFARRAY = 0x1d, FC_LGFARRAY = 0x1e, FC_BOGUS_ARRAY = 0x21,
    FC_C_CSTRING = 0x22, FC_C_WSTRING = 0x25, FC_IP = 0x2f, FC_POINTER = 0x36, FC_ALIGNM2 = 0x37, FC_ALIGNM4, FC_ALIGNM8,
    FC_STRUCTPAD1 = 0x3d, FC_STRUCTPAD7 = 0x43, FC_PP = 0x4b, FC_EMBEDDED_COMPLEX = 0x4c,
    FC_DEREFERENCE = 0x54, FC_DIV_2 = 0x55, FC_MULT_2 = 0x56, FC_ADD_1 = 0x57, FC_SUB_1 = 0x58, FC_CALLBACK = 0x59,
    FC_CONSTANT_IID = 0x5a, FC_END = 0x5b,
    FC_PAD = 0x5c, FC_USER_MARSHAL = 0xb4, FC_RANGE = 0xb7, FC_INT3264 = 0xb8, FC_UINT3264 = 0xb9,
};

struct Ndr {
    const uint8_t *types;
    const StubDesc *desc;
    bool newcorr;              /* robust correlation descriptors (6 bytes) */
    const Method *m;           /* the method being built (top-level correlation: stack offset -> parameter) */
    std::unordered_map<uint32_t, const Type *> memo;
    bool bad = false;
};
const Type *base_type(uint8_t fc)
{
    switch (fc) {
    case FC_BYTE: case FC_CHAR: case FC_SMALL: case FC_USMALL: return &T_I1;
    case FC_WCHAR: case FC_SHORT: case FC_USHORT: return &T_I2;
    case FC_LONG: case FC_ULONG: case FC_ENUM16: case FC_ENUM32: case FC_ERROR_STATUS_T: return &T_I4;
    case FC_HYPER: return &T_I8;
    case FC_FLOAT: return &T_R4;
    case FC_DOUBLE: return &T_R8;
    case FC_INT3264: case FC_UINT3264: return &T_PTRINT;
    }
    return nullptr;
}
uint8_t corr_width(uint8_t fc) { const Type *t = base_type(fc); return t ? (uint8_t)t->mem : 4; }
/* a correlation descriptor at p; top: offsets are stack offsets (else structure offsets) */
const uint8_t *corr(Ndr &n, const uint8_t *p, Corr &k, bool top_ok)
{
    uint8_t type = p[0], op = p[1];
    int16_t off = *(const int16_t *)(p + 2);
    const uint8_t *next = p + (n.newcorr ? 6 : 4);
    if (type == 0xFF && op == 0xFF) return next;        /* no correlation */
    uint8_t kind = type & 0xF0;
    if (kind == 0x40) { k.constant = (int32_t)((uint32_t)p[1] << 16 | (uint16_t)off); return next; }   /* FC_CONSTANT_CONFORMANCE */
    k.width = corr_width(type & 0x0F);
    /* bug (review 103 F1): the operator was compared against 1..5 instead of NDR's FC_* values, so
     * size_is(*p) used the pointer itself as the count and n/2, n*2, n+1, n-1 were ignored */
    switch (op) {
    case 0: break;
    case FC_DEREFERENCE: k.deref = 1; break;
    case FC_DIV_2: case FC_MULT_2: case FC_ADD_1: case FC_SUB_1: k.op = op; break;
    default: n.bad = true; return next;                  /* FC_CALLBACK (MIDL's expression evaluator) and the unknown */
    }
    if (kind == 0x20 || kind == 0x80) {                  /* FC_TOP_LEVEL_CONFORMANCE: a parameter by stack offset */
        if (!top_ok || !n.m) { n.bad = true; return next; }
        k.src = -1;
        for (uint16_t i = 0; i < n.m->n; i++) if (n.m->p[i].off == (uint16_t)off) k.src = (int16_t)i;
        if (k.src < 0) n.bad = true;
        return next;
    }
    /* FC_NORMAL_CONFORMANCE (a conformant structure's field) and FC_POINTER_CONFORMANCE (a field of the
     * structure that holds the pointer): both an offset into the enclosing structure */
    if (kind == 0x00 || kind == 0x10) { k.field = 1; k.src = off; return next; }
    n.bad = true;
    return next;
}
const Type *ndr_type(Ndr &n, const uint8_t *p);
const Type *user_marshal(Ndr &n, const uint8_t *p)
{
    uint16_t idx = *(const uint16_t *)(p + 2);
    if (!n.desc->aUserMarshalQuadruple) { n.bad = true; return nullptr; }
    void *size = n.desc->aUserMarshalQuadruple[idx].size;
    /* follow an import thunk (jmp [import]) to the function it calls */
    const uint8_t *c = (const uint8_t *)size;
    if (c && c[0] == 0xFF && c[1] == 0x25) size = TT_64 ? *(void **)(c + 6 + *(const int32_t *)(c + 2)) : **(void ***)(c + 2);
    struct { const char *dll, *fn; const Type *t; } known[] = {
        { "oleaut32", "BSTR_UserSize", &T_BSTR }, { "oleaut32", "VARIANT_UserSize", &T_VARIANT }, { "oleaut32", "LPSAFEARRAY_UserSize", &T_SA },
        { "ole32", "HWND_UserSize", &T_PTRINT }, { "ole32", "HMENU_UserSize", &T_PTRINT }, { "ole32", "HACCEL_UserSize", &T_PTRINT },
        { "ole32", "HBRUSH_UserSize", &T_PTRINT }, { "ole32", "HDC_UserSize", &T_PTRINT }, { "ole32", "HICON_UserSize", &T_PTRINT },
        { "ole32", "CLIPFORMAT_UserSize", &T_I2 } };
    for (auto &k : known) if (size && tt_builtin_lookup(k.dll, k.fn) == size) return k.t;
    n.bad = true;
    return nullptr;
}
/* a simple base type, a pointer description (4 bytes inline) or an embedded complex type: one member */
/* a complex type stored inline (in a structure or array element): arrays are inline storage there, while
 * the type tree's K_CARRAY is a pointer (bug, review 103 R2: BSTR names[4] in a structure was read as a
 * pointer field): not supported */
const Type *embedded(Ndr &n, const uint8_t *target)
{
    uint8_t k = *target;
    if (k == FC_BOGUS_ARRAY || k == FC_CARRAY || k == FC_CVARRAY || k == FC_C_WSTRING || k == FC_C_CSTRING) { n.bad = true; return nullptr; }
    return ndr_type(n, target);
}
const uint8_t *member(Ndr &n, const uint8_t *p, const Type **out)
{
    if (*p == FC_EMBEDDED_COMPLEX) { *out = embedded(n, p + 2 + *(const int16_t *)(p + 2)); return p + 4; }
    if (*p >= FC_RP && *p <= FC_FP) { *out = ndr_type(n, p); return p + 4; }
    *out = base_type(*p);
    if (!*out) n.bad = true;
    return p + 1;
}
const Type *ndr_pointer(Ndr &n, const uint8_t *p)
{
    bool unique = p[0] != FC_RP;
    const Type *sub;
    if (p[1] & 0x08) {   /* FC_SIMPLE_POINTER */
        if (p[2] == FC_C_WSTRING || p[2] == FC_C_CSTRING) { Type t = p[2] == FC_C_WSTRING ? T_WSTR : T_CSTR; t.unique = unique; return newtype(t); }
        sub = base_type(p[2]);
        if (!sub) { n.bad = true; return nullptr; }
    } else {
        const uint8_t *target = p + 2 + *(const int16_t *)(p + 2);
        if (*target == FC_C_WSTRING || *target == FC_C_CSTRING) {
            if (target[1] != FC_PAD) { n.bad = true; return nullptr; }   /* sized strings: not supported */
            Type t = *target == FC_C_WSTRING ? T_WSTR : T_CSTR; t.unique = unique; return newtype(t);
        }
        sub = ndr_type(n, target);
        if (!sub) return nullptr;
        /* a pointer to a conformant array: the array is the pointer. Only when it points at the array itself:
         * T ** (FC_RP -> FC_UP -> FC_CARRAY, size_is(, n)) keeps its outer pointer (bug, review 103 R1: it
         * was taken for T *, and the callee's *pp overwrote the array) */
        if (sub->kind == K_CARRAY && (*target == FC_CARRAY || *target == FC_CVARRAY || *target == FC_BOGUS_ARRAY)) {
            if (unique) { Type t = *sub; t.unique = 1; return newtype(t); }
            return sub;
        }
    }
    return ptr_to(sub, unique);
}
const Type *ndr_struct_fields(Ndr &n, const uint8_t *members, const uint8_t *ptr_layout, uint32_t mem, uint32_t align)
{
    std::vector<Field> f;
    uint32_t off = 0;
    const uint8_t *pl = ptr_layout;
    for (const uint8_t *p = members; *p != FC_END && !n.bad;) {
        uint8_t c = *p;
        if (c == FC_PAD) { p++; continue; }
        if (c == FC_ALIGNM2 || c == FC_ALIGNM4 || c == FC_ALIGNM8) { uint32_t a = c == FC_ALIGNM2 ? 2 : c == FC_ALIGNM4 ? 4 : 8; off = (off + a - 1) & ~(a - 1); p++; continue; }
        if (c >= FC_STRUCTPAD1 && c <= FC_STRUCTPAD7) { off += c - FC_STRUCTPAD1 + 1; p++; continue; }
        const Type *t = nullptr;
        if (c == FC_POINTER) {
            if (!pl) { n.bad = true; break; }
            off = (off + PTR - 1) & ~(PTR - 1);
            t = ndr_type(n, pl); pl += 4; p++;
        } else if (c == FC_EMBEDDED_COMPLEX) {
            off += p[1];   /* memory pad */
            t = embedded(n, p + 2 + *(const int16_t *)(p + 2)); p += 4;
        } else {
            t = base_type(c);
            if (!t) { n.bad = true; break; }
            off = (off + t->align - 1) & ~(t->align - 1);
            p++;
        }
        if (!t) { n.bad = true; break; }
        f.push_back({ t, off });
        off += t->mem;
    }
    if (n.bad) return nullptr;
    Type t; t.kind = K_STRUCT; t.mem = mem; t.align = align; t.count = (uint32_t)f.size();
    Field *ff = new Field[f.size() ? f.size() : 1];
    for (size_t i = 0; i < f.size(); i++) ff[i] = f[i];
    t.fields = ff;
    return newtype(t);
}
const Type *ndr_type(Ndr &n, const uint8_t *p)
{
    if (n.bad) return nullptr;
    uint32_t key = (uint32_t)(p - n.types);
    auto it = n.memo.find(key);
    if (it != n.memo.end()) return it->second;
    const Type *r = nullptr;
    if (const Type *b = base_type(*p)) r = b;
    else switch (*p) {
    case FC_RP: case FC_UP: case FC_OP: case FC_FP: r = ndr_pointer(n, p); break;
    case FC_IP:
        if (p[1] == FC_CONSTANT_IID) { GUID *g = new GUID; memcpy(g, p + 2, 16); r = iface(g); }
        else { Type t = mk(K_IFACE, PTR); corr(n, p + 2, t.iid_is, true); r = newtype(t); }
        break;
    case FC_USER_MARSHAL: r = user_marshal(n, p); break;
    case FC_RANGE: r = base_type(p[1] & 0x0F); break;
    case FC_C_WSTRING: case FC_C_CSTRING: r = *p == FC_C_WSTRING ? &T_WSTR : &T_CSTR; break;
    case FC_STRUCT: { Type t = mk(K_FLAT, *(const uint16_t *)(p + 2)); t.align = p[1] + 1u; r = newtype(t); break; }
    case FC_PSTRUCT: {
        /* [FC_PSTRUCT align size FC_PP FC_PAD {FC_NO_REPEAT FC_PAD memoff bufoff ptrdesc}... FC_END members FC_END] */
        uint32_t size = *(const uint16_t *)(p + 2);
        const uint8_t *q = p + 4;
        if (*q != FC_PP) { n.bad = true; break; }
        std::vector<Field> f; uint32_t covered = 0;
        for (q += 2; *q != FC_END;) {
            if (*q != 0x46 /* FC_NO_REPEAT */) { n.bad = true; break; }
            uint32_t moff = (uint16_t)*(const int16_t *)(q + 2);
            if (moff > covered) { Type g = mk(K_FLAT, moff - covered); f.push_back({ newtype(g), covered }); }
            f.push_back({ ndr_type(n, q + 6), moff });
            covered = moff + PTR;
            q += 10;
        }
        if (n.bad) break;
        if (size > covered) { Type g = mk(K_FLAT, size - covered); f.push_back({ newtype(g), covered }); }
        Type t; t.kind = K_STRUCT; t.mem = size; t.align = p[1] + 1u; t.count = (uint32_t)f.size();
        Field *ff = new Field[f.size()]; for (size_t i = 0; i < f.size(); i++) ff[i] = f[i];
        t.fields = ff; r = newtype(t);
        break;
    }
    case FC_BOGUS_STRUCT: {
        uint32_t size = *(const uint16_t *)(p + 2);
        if (*(const int16_t *)(p + 4)) { n.bad = true; break; }   /* conformant array at the end: not supported */
        int16_t po = *(const int16_t *)(p + 6);
        n.memo[key] = nullptr;
        r = ndr_struct_fields(n, p + 8, po ? p + 6 + po : nullptr, size, p[1] + 1u);
        break;
    }
    case FC_CARRAY: case FC_CVARRAY: {
        Type t = mk(K_CARRAY, PTR);
        uint32_t esize = *(const uint16_t *)(p + 2);
        const uint8_t *q = corr(n, p + 4, t.size_is, true);
        if (*p == FC_CVARRAY) { Corr dummy; q = corr(n, q, dummy, true); }
        if (*q == FC_PP) { n.bad = true; break; }   /* elements with pointers: not supported */
        Type e = mk(K_FLAT, esize); e.align = p[1] + 1u;
        const Type *bt = base_type(*q);
        t.sub = bt && bt->mem == esize ? bt : newtype(e);
        r = newtype(t);
        break;
    }
    case FC_BOGUS_ARRAY: {
        uint16_t count = *(const uint16_t *)(p + 2);
        Type t = mk(K_CARRAY, PTR);
        const uint8_t *q = corr(n, p + 4, t.size_is, true);
        Corr var; q = corr(n, q, var, true);
        if (t.size_is.src < 0 && t.size_is.constant < 0) t.size_is.constant = count;
        const Type *e = nullptr;
        member(n, q, &e);
        if (!e) { n.bad = true; break; }
        t.sub = e;
        r = newtype(t);
        break;
    }
    case FC_SMFARRAY: case FC_LGFARRAY: {
        uint32_t size = *p == FC_SMFARRAY ? *(const uint16_t *)(p + 2) : *(const uint32_t *)(p + 2);
        const uint8_t *q = p + (*p == FC_SMFARRAY ? 4 : 6);
        if (*q == FC_PP) { n.bad = true; break; }
        Type t = mk(K_FLAT, size); t.align = p[1] + 1u; r = newtype(t);
        break;
    }
    default: n.bad = true; break;
    }
    if (!r) n.bad = true;
    n.memo[key] = r;
    return r;
}

/* one procedure of /Oicf format: header, parameters */
bool ndr_method(const StubDesc *desc, const uint8_t *f, Method &m)
{
    uint8_t oiflags = f[1];
    const uint8_t *q = f + ((oiflags & 0x08) ? 10 : 6);
    uint16_t stack = *(const uint16_t *)(f + ((oiflags & 0x08) ? 8 : 4));
    /* the argument bytes even when the method cannot be marshalled (its proxy pops them, review 103 F2):
     * the header's stack size includes the HRESULT's slot */
    m.stack = stack > PTR ? (uint16_t)(stack - PTR) : stack;
    if (f[0] != 0x33 /* FC_AUTO_HANDLE */) return false;  /* explicit handles do not occur in object interfaces */
    if (!(oiflags & 0x20)) return false;                  /* Oi2 (/Oicf) only */
    uint8_t oi2 = q[4], nparams = q[5];
    q += 6;
    bool newcorr = false;
    if (oi2 & 0x40) { newcorr = q[1] & 0x01; q += q[0]; } /* extensions: Flags2.HasNewCorrDesc */
    struct Raw { uint16_t attr, off, type; };
    std::vector<Raw> raw;
    for (int i = 0; i < nparams; i++, q += 6) raw.push_back({ *(const uint16_t *)q, *(const uint16_t *)(q + 2), *(const uint16_t *)(q + 4) });
    std::vector<Param> ps;
    for (const Raw &r : raw) if (!(r.attr & 0x20)) ps.push_back(Param{ nullptr, (uint8_t)((r.attr >> 3) & 1), (uint8_t)((r.attr >> 4) & 1), 0, 0, r.off });
    for (const Raw &r : raw) if (r.attr & 0x20) m.stack = r.off;   /* the frame ends where the return value's slot starts */
    m.n = (uint16_t)ps.size();
    m.p = new Param[m.n ? m.n : 1];
    for (uint16_t i = 0; i < m.n; i++) m.p[i] = ps[i];
    Ndr n{ desc->pFormatTypes, desc, newcorr, &m, {} };
    uint16_t pi = 0;
    for (const Raw &r : raw) {
        if (r.attr & 0x20) continue;                      /* the return value */
        Param &p = m.p[pi++];
        if (r.attr & 0x04) return false;                  /* pipes */
        const Type *t;
        if (r.attr & 0x40) {                              /* IsBasetype: the format char in the low byte */
            t = base_type((uint8_t)r.type);
            if (!t) return false;
            if (r.attr & 0x100) t = ptr_to(t);            /* IsSimpleRef */
        } else {
            const uint8_t *tp = n.types + r.type;
            t = ndr_type(n, tp);
            if (!t || n.bad) return false;
            if (r.attr & 0x100) {                         /* a reference pointer to the type */
                if (t->kind == K_CARRAY || t->kind == K_WSTR || t->kind == K_CSTR) {}
                else t = ptr_to(t);
            }
        }
        p.t = t;
        p.fp = t->kind == K_R4 || t->kind == K_R8;
        p.indirect = TT_64 && (r.attr & 0x80) && !(t->mem == 1 || t->mem == 2 || t->mem == 4 || t->mem == 8);
    }
    m.ok = true;
    return true;
}

/* the description from the proxy/stub DLL registered for the interface */
TT_GUID(IID_IPSFactoryBuffer, 0xD5F569D0, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);
}
HRESULT tt_co_get_class_object(const GUID &, DWORD, const GUID &, void **);
namespace {
Iface *from_proxy_dll(const GUID &iid, const GUID &psclsid)
{
    PSFactory *ps = nullptr;
    if (tt_co_get_class_object(psclsid, 1 /* CLSCTX_INPROC_SERVER */, IID_IPSFactoryBuffer, (void **)&ps) < 0 || !ps) return nullptr;
    const ProxyFileInfo **list = ps->pProxyFileList;   /* the CStdPSFactoryBuffer of rpcproxy.h; the DLL stays loaded */
    Iface *res = nullptr;
    for (; list && *list && !res; list++) {
        const ProxyFileInfo *pf = *list;
        int idx = -1;
        if (pf->pIIDLookupRtn) { if (!pf->pIIDLookupRtn(&iid, &idx)) idx = -1; }
        else for (int i = 0; i < pf->TableSize; i++) if (*pf->pStubVtblList[i]->header.piid == iid) idx = i;
        if (idx < 0) continue;
        const StubHeader &h = pf->pStubVtblList[idx]->header;
        const ServerInfo *si = h.pServerInfo;
        if (!si || !si->ProcString || !si->FmtStringOffset) break;
        Iface *f = iface_new(iid, h.DispatchTableCount);
        const Iface *base = nullptr;
        if (pf->pDelegatedIIDs && pf->pDelegatedIIDs[idx]) base = lookup(*pf->pDelegatedIIDs[idx]);
        for (uint32_t i = 3; i < f->nmethods; i++) {
            if (base && i < base->nmethods && (base->m[i].ok || base->m[i].stack)) { f->m[i] = base->m[i]; continue; }
            unsigned short o = si->FmtStringOffset[i];
            if (o == 0xFFFF) continue;
            if (!ndr_method(si->pStubDesc, si->ProcString + o, f->m[i])) {
                TT_TRACE("orpc: method %u of {%08x-...}: format not supported\n", i, iid.d1);
                uint16_t stack = f->m[i].stack;
                f->m[i] = Method();
                f->m[i].stack = stack;
            }
        }
        res = f;
    }
    ((tt::IUnknown *)ps)->Release();
    return res;
}
}

/* ================================================================== type libraries (MSFT) */

namespace {
struct Tlb {
    std::vector<uint8_t> d;
    int32_t ntypes = 0, ti_off = 0, guid_off = 0, td_off = 0, td_len = 0, imp_off = 0, impfile_off = 0;
    int syskind = 1;
    std::unordered_map<int32_t, const Type *> memo;
    bool ok(size_t off, size_t n) const { return off <= d.size() && n <= d.size() - off; }
    int32_t i32(size_t off) const { int32_t v = 0; if (ok(off, 4)) memcpy(&v, &d[off], 4); return v; }
    uint16_t u16(size_t off) const { uint16_t v = 0; if (ok(off, 2)) memcpy(&v, &d[off], 2); return v; }
    bool guid(int32_t off, GUID *g) const { if (off < 0 || !ok((size_t)guid_off + off, 16)) return false; memcpy(g, &d[guid_off + off], 16); return true; }
};
bool tlb_parse(Tlb &t)
{
    if (t.d.size() < 0x54 || t.i32(0) != 0x5446534D) return false;   /* "MSFT"; SLTG libraries are not read */
    int32_t varflags = t.i32(0x14);
    t.syskind = varflags & 0xF;
    t.ntypes = t.i32(0x20);
    if (t.ntypes < 0 || t.ntypes > 100000) return false;
    size_t seg = 0x54 + ((varflags & 0x100) ? 4 : 0) + (size_t)t.ntypes * 4;
    t.ti_off = t.i32(seg);              /* pTypeInfoTab */
    t.imp_off = t.i32(seg + 16);        /* pImpInfo */
    t.impfile_off = t.i32(seg + 2 * 16);   /* pImpFiles */
    t.guid_off = t.i32(seg + 5 * 16);   /* pGuidTab */
    t.td_off = t.i32(seg + 9 * 16);     /* pTypdescTab */
    t.td_len = t.i32(seg + 9 * 16 + 4);
    return t.ok(t.ti_off, (size_t)t.ntypes * 0x64);
}
int tlb_find(const Tlb &t, const GUID &g)
{
    for (int i = 0; i < t.ntypes; i++) {
        GUID x;
        if (t.guid(t.i32(t.ti_off + i * 0x64 + 0x2c), &x) && x == g) return i;
    }
    return -1;
}
bool tlb_iface(Tlb &t, int idx, Iface *f, int depth);
const Type *tlb_type(Tlb &t, int32_t td, bool byptr, int depth);
bool tlb_load(const WCHAR *spec, Tlb &t);
bool reg_sz(const char *key, const WCHAR *value, WCHAR *out, DWORD bytes);
void guid_str(const GUID &g, char *b);
const Type T_BUSY = mk(K_SKIP, 0);   /* a record being described: met again, it is a cycle */
constexpr int TLB_DEPTH = 16;        /* aliases, imports and nested records */

/* the library an imported hreftype comes from (ImpInfo -> ImpFile: the LIBID and version, found in the
 * registry as LoadRegTypeLib does) and the index of the type in it; false: not available */
bool tlb_import(const Tlb &t, int32_t href, Tlb &lib, int *idx)
{
    size_t ii = (size_t)t.imp_off + (size_t)(href & ~3);
    int32_t flags = t.i32(ii), ofile = t.i32(ii + 4), oguid = t.i32(ii + 8);
    size_t fi = (size_t)t.impfile_off + (size_t)ofile;
    GUID libid;
    if (ofile < 0 || !t.ok(fi, 12) || !t.guid(t.i32(fi), &libid)) return false;
    uint32_t ver = (uint32_t)t.i32(fi + 8);
    char gs[40], key[200];
    guid_str(libid, gs);
    WCHAR path[1024];
    bool found = false;
    const char *arch[2] = { TT_64 ? "win64" : "win32", TT_64 ? "win32" : "win64" };
    for (const char *a : arch) {
        snprintf(key, sizeof key, "Software\\Classes\\TypeLib\\%s\\%x.%x\\0\\%s", gs, ver & 0xFFFF, ver >> 16, a);
        if ((found = reg_sz(key, nullptr, path, sizeof path))) break;
    }
    if (!found || !tlb_load(path, lib)) return false;
    if (flags & 0x10000) {   /* oGuid: the type's GUID */
        GUID g;
        if (!t.guid(oguid, &g)) return false;
        *idx = tlb_find(lib, g);
    } else *idx = oguid;     /* oGuid: the type's index in that library */
    return *idx >= 0 && *idx < lib.ntypes;
}
/* the TKIND of an imported hreftype (ImpInfo flags bits 24-31) */
int tlb_import_kind(const Tlb &t, int32_t href) { return (int)((uint32_t)t.i32((size_t)t.imp_off + (size_t)(href & ~3)) >> 24) & 0xF; }

/* a user-defined type (hreftype): interface, record, enum or alias; byptr: it is the target of a VT_PTR
 * (an interface is only ever passed by pointer) */
const Type *tlb_href(Tlb &t, int32_t href, bool byptr, int depth)
{
    if (depth > TLB_DEPTH) return nullptr;
    if (href & 1) {   /* imported */
        int kind = tlb_import_kind(t, href);
        if (kind == 0) return &T_I4;                                           /* TKIND_ENUM */
        if (kind == 3 || kind == 4) {                                          /* interfaces: by pointer only */
            if (!byptr) return nullptr;
            int32_t flags = t.i32((size_t)t.imp_off + (size_t)(href & ~3));
            GUID *g = new GUID;
            if ((flags & 0x10000) && t.guid(t.i32((size_t)t.imp_off + (href & ~3) + 8), g)) return iface(g);
            delete g;
        }
        /* bug (review 103 F9): an imported alias/record/enum (OLE_COLOR, OLE_HANDLE, ...) was taken for an
         * interface pointer, and the proxy called through an integer: resolve it in its own library */
        Tlb lib; int idx = -1;
        if (!tlb_import(t, href, lib, &idx)) return nullptr;
        return tlb_href(lib, idx * 0x64, byptr, depth + 1);
    }
    int idx = href / 0x64;
    if (href % 0x64 || idx < 0 || idx >= t.ntypes) return nullptr;
    size_t ti = t.ti_off + (size_t)idx * 0x64;
    int kind = t.i32(ti) & 0xF;
    switch (kind) {
    case 3: case 4: {                                                   /* TKIND_INTERFACE, TKIND_DISPATCH */
        if (!byptr) return nullptr;
        GUID *g = new GUID;
        t.guid(t.i32(ti + 0x2c), g);
        return iface(g);
    }
    case 0: return &T_I4;                                              /* TKIND_ENUM */
    case 6: return tlb_type(t, t.i32(ti + 0x54), byptr, depth + 1);    /* TKIND_ALIAS: datatype1 */
    case 1: {                                                          /* TKIND_RECORD: its fields */
        auto it = t.memo.find(href | 0x40000000);
        if (it != t.memo.end()) return it->second == &T_BUSY ? nullptr : it->second;   /* a cycle: not marshallable */
        t.memo[href | 0x40000000] = &T_BUSY;
        int nvars = (int)((uint32_t)t.i32(ti + 0x18) >> 16);
        size_t rec = (size_t)t.i32(ti + 4) + 4;
        uint32_t size = (uint32_t)t.i32(ti + 0x50);
        if (size > (1u << 20) || nvars > 4096) { t.memo[href | 0x40000000] = nullptr; return nullptr; }
        Type rt; rt.kind = K_STRUCT; rt.mem = size; rt.align = PTR;
        Field *ff = new Field[nvars ? nvars : 1];
        bool flat = true, good = true;
        for (int i = 0; i < nvars && good; i++) {
            int32_t len = t.i32(rec) & 0xFFFF;
            if (len < 20 || !t.ok(rec, (size_t)len)) { good = false; break; }
            const Type *ft = tlb_type(t, t.i32(rec + 4), false, depth + 1);
            uint32_t off = (uint32_t)t.i32(rec + 12);   /* OffsValue: the field's offset */
            if (!ft || off > size || ft->mem > size - off) { good = false; break; }   /* the field must lie inside the record */
            ff[i] = { ft, off };
            if (!(ft->kind >= K_I1 && ft->kind <= K_R8) && ft->kind != K_FLAT) flat = false;
            rec += (size_t)len;
        }
        const Type *res = nullptr;
        if (good) { rt.count = (uint32_t)nvars; rt.fields = ff; res = flat ? newtype(mk(K_FLAT, rt.mem)) : newtype(rt); }
        else delete[] ff;
        t.memo[href | 0x40000000] = res;
        return res;
    }
    }
    return nullptr;
}
/* the element type of a typedesc that VT_PTR / VT_SAFEARRAY point at */
int32_t tlb_inner(int32_t ref) { return ref < 0 ? (int32_t)(0x80000000u | (uint32_t)(ref & 0xFFFF)) : ref; }
uint16_t tlb_vt(const Tlb &t, int32_t td) { return td < 0 ? (uint16_t)(td & VT_TYPEMASK) : (uint16_t)(t.u16((size_t)t.td_off + td) & VT_TYPEMASK); }
const Type *tlb_type(Tlb &t, int32_t td, bool byptr, int depth)
{
    if (depth > TLB_DEPTH) return nullptr;
    uint16_t vt;
    int32_t ref = 0;
    if (td < 0) vt = (uint16_t)(td & VT_TYPEMASK);
    else {
        if (td % 8 || td >= t.td_len) return nullptr;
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
    case VT_USERDEFINED: return td < 0 ? nullptr : tlb_href(t, ref, byptr, depth + 1);
    case VT_PTR: {
        if (td < 0) return nullptr;
        int32_t inner = tlb_inner(ref);
        const Type *sub = tlb_type(t, inner, true, depth + 1);
        if (!sub) return nullptr;
        /* IFoo* (VT_PTR to a user-defined interface) is the interface pointer itself */
        if (inner >= 0 && tlb_vt(t, inner) == VT_USERDEFINED && sub->kind == K_IFACE) return sub;
        return ptr_to(sub, true);
    }
    }
    return nullptr;
}
/* the size of a by-value argument of typedesc td (i386 stack bytes before rounding); 0: unknown */
uint32_t tlb_arg_size(Tlb &t, int32_t td, int depth)
{
    if (depth > TLB_DEPTH) return 0;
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
        if (td < 0) return 0;
        int32_t href = t.i32((size_t)t.td_off + td + 4);
        if (href & 1) {
            int kind = tlb_import_kind(t, href);
            if (kind == 0) return 4;
            Tlb lib; int idx = -1;
            if (kind == 3 || kind == 4 || !tlb_import(t, href, lib, &idx)) return 0;
            size_t ti = lib.ti_off + (size_t)idx * 0x64;
            int k = lib.i32(ti) & 0xF;
            if (k == 6) return tlb_arg_size(lib, lib.i32(ti + 0x54), depth + 1);
            return k == 0 ? 4 : (k == 1 || k == 7) ? (uint32_t)lib.i32(ti + 0x50) : 0;
        }
        int idx = href / 0x64;
        if (href % 0x64 || idx < 0 || idx >= t.ntypes) return 0;
        size_t ti = t.ti_off + (size_t)idx * 0x64;
        int k = t.i32(ti) & 0xF;
        if (k == 6) return tlb_arg_size(t, t.i32(ti + 0x54), depth + 1);   /* alias */
        if (k == 0) return 4;                                               /* enum */
        if (k == 1 || k == 7) { uint32_t n = (uint32_t)t.i32(ti + 0x50); return n <= 0xFFFF ? n : 0; }   /* record, union */
        return 0;
    }
    }
    return 0;
}
/* the functions of TKIND_INTERFACE / dual TKIND_DISPATCH idx and its bases into f */
bool tlb_iface(Tlb &t, int idx, Iface *f, int depth)
{
    if (depth > 16) return false;
    size_t ti = t.ti_off + (size_t)idx * 0x64;
    int kind = t.i32(ti) & 0xF;
    int32_t flags = t.i32(ti + 0x30);
    if (kind == 4 && !(flags & 0x40 /* TYPEFLAG_FDUAL */)) { dispatch_methods(f); return true; }   /* pure dispinterface */
    int32_t base = t.i32(ti + 0x54);   /* datatype1: the inherited interface */
    if (base != -1) {
        if (base & 1) {
            GUID g; if (!t.guid(t.i32(t.imp_off + (base & ~3) + 8), &g)) return false;
            if (g == IID_IDispatch_) dispatch_methods(f);
            else if (!(g == IID_IUnknown)) {
                const Iface *b = lookup(g);
                if (!b) return false;
                for (uint32_t i = 3; i < b->nmethods && i < f->nmethods; i++) f->m[i] = b->m[i];
            }
        } else if (base % 0x64 == 0 && base / 0x64 < t.ntypes && !tlb_iface(t, base / 0x64, f, depth + 1)) return false;
    } else if (kind == 4) dispatch_methods(f);
    int nfuncs = t.i32(ti + 0x18) & 0xFFFF;
    size_t rec = (size_t)t.i32(ti + 4) + 4;
    uint32_t vsize = t.syskind == 3 ? 8 : 4;
    for (int i = 0; i < nfuncs; i++) {
        int32_t len = t.i32(rec) & 0xFFFF;
        if (len < 24 || !t.ok(rec, (size_t)len)) return false;
        uint32_t slot = t.u16(rec + 12) / vsize;
        int nargs = t.u16(rec + 20);
        int32_t fkccic = t.i32(rec + 16);
        if ((fkccic & 7) == 4 /* FUNC_DISPATCH */) { rec += len; continue; }
        size_t pi = rec + (size_t)len - (size_t)nargs * 12;
        if (slot < f->nmethods && slot >= 3) {
            Method m;
            m.n = (uint16_t)nargs;
            m.p = new Param[nargs ? nargs : 1];
            bool good = true;
            uint32_t bytes = PTR;   /* this */
            for (int a = 0; a < nargs; a++) {   /* the argument bytes first: they are needed even when a type is not marshallable */
                uint32_t sz = tlb_arg_size(t, t.i32(pi + a * 12), 0);
                if (!sz || !bytes) { bytes = 0; continue; }
                bytes += (sz + 3) & ~3u;
            }
            for (int a = 0; a < nargs && good; a++) {
                int32_t pflags = t.i32(pi + a * 12 + 8);
                const Type *pt = tlb_type(t, t.i32(pi + a * 12), false, 0);
                if (!pt) { good = false; break; }
                bool out = pflags & 0x2, in = (pflags & 0x1) || !out;
                if (out && pt->kind == K_PTR && pt->unique) pt = ptr_to(pt->sub);   /* a top-level [out] pointer is a reference pointer */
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
    return true;
}
bool read_file(const WCHAR *path, std::vector<uint8_t> &out)
{
    WCHAR full[1024];   /* "dir\..\x.tlb" as LoadTypeLib takes it */
    if (fn<DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **)>("kernel32", "GetFullPathNameW")(path, 1024, full, nullptr) - 1u < 1023u) path = full;
    char *u = tt_w2u(path, -1);
    if (!u) return false;
    char *unix_path = tt_win_to_unix(u);
    free(u);
    if (!unix_path) return false;
    FILE *fp = fopen(unix_path, "rbe");
    free(unix_path);
    if (!fp) return false;
    uint8_t buf[65536]; size_t n;
    while ((n = fread(buf, 1, sizeof buf, fp)) > 0 && out.size() < (64u << 20)) out.insert(out.end(), buf, buf + n);
    fclose(fp);
    return !out.empty();
}
/* a type library: a .tlb file or the TYPELIB resource of a PE file ("file.dll\2" picks resource 2) */
bool tlb_load(const WCHAR *spec, Tlb &t)
{
    WCHAR path[1024]; size_t n = tt_wcslen(spec);
    if (n >= 1024) return false;
    memcpy(path, spec, (n + 1) * 2);
    int res = 1;
    for (size_t i = n; i > 0; i--) if (path[i - 1] == '\\') {
        bool digits = i < n;
        for (size_t j = i; j < n; j++) digits &= path[j] >= '0' && path[j] <= '9';
        if (digits) { res = 0; for (size_t j = i; j < n; j++) res = res * 10 + (path[j] - '0'); path[i - 1] = 0; }
        break;
    }
    if (!read_file(path, t.d)) return false;
    if (t.d.size() > 2 && t.d[0] == 'M' && t.d[1] == 'Z') {
        typedef HMODULE (WINAPI *ll_t)(const WCHAR *, HANDLE, DWORD);
        WCHAR full[1024];
        if (fn<DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **)>("kernel32", "GetFullPathNameW")(path, 1024, full, nullptr) - 1u >= 1023u) return false;
        HMODULE m = fn<ll_t>("kernel32", "LoadLibraryExW")(full, nullptr, 0x22 /* AS_DATAFILE | AS_IMAGE_RESOURCE */);
        t.d.clear();
        if (!m) return false;
        WCHAR type[] = { 'T', 'Y', 'P', 'E', 'L', 'I', 'B', 0 };
        void *r = fn<void *(WINAPI *)(HMODULE, const WCHAR *, const WCHAR *)>("kernel32", "FindResourceW")(m, (const WCHAR *)(uintptr_t)res, type);
        if (r) {
            DWORD sz = fn<DWORD (WINAPI *)(HMODULE, void *)>("kernel32", "SizeofResource")(m, r);
            void *h = fn<void *(WINAPI *)(HMODULE, void *)>("kernel32", "LoadResource")(m, r);
            const uint8_t *p = (const uint8_t *)fn<void *(WINAPI *)(void *)>("kernel32", "LockResource")(h);
            if (p && sz) t.d.assign(p, p + sz);
        }
        fn<BOOL (WINAPI *)(HMODULE)>("kernel32", "FreeLibrary")(m);
    }
    return tlb_parse(t);
}

typedef LONG (WINAPI *reggetvalue_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
bool reg_sz(const char *key, const WCHAR *value, WCHAR *out, DWORD bytes)
{
    reggetvalue_t rgv = fn<reggetvalue_t>("advapi32", "RegGetValueW");
    WCHAR k[300]; tt_utf8_to_utf16(key, -1, k, 300);
    const HANDLE roots[2] = { (HANDLE)(ULONG_PTR)0x80000001, (HANDLE)(ULONG_PTR)0x80000002 };
    for (HANDLE r : roots) { DWORD n = bytes; if (!rgv(r, k, value, 0x2, nullptr, out, &n) && out[0]) return true; }
    return false;
}
void guid_str(const GUID &g, char *b)
{
    snprintf(b, 40, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", g.d1, g.d2, g.d3, g.d4[0], g.d4[1], g.d4[2], g.d4[3], g.d4[4], g.d4[5], g.d4[6], g.d4[7]);
}
bool parse_guid(const WCHAR *s, GUID *g) { return !fn<HRESULT (WINAPI *)(const WCHAR *, GUID *)>("ole32", "CLSIDFromString")(s, g); }

Iface *from_typelib(const GUID &iid)
{
    char gs[40], key[200];
    guid_str(iid, gs);
    WCHAR lib[64], ver[32] = { '1', '.', '0', 0 };
    snprintf(key, sizeof key, "Software\\Classes\\Interface\\%s\\TypeLib", gs);
    if (!reg_sz(key, nullptr, lib, sizeof lib)) return nullptr;
    WCHAR vv[] = { 'V', 'e', 'r', 's', 'i', 'o', 'n', 0 };
    reg_sz(key, vv, ver, sizeof ver);
    char libs[64], vers[32];
    tt_utf16_to_utf8(lib, -1, libs, sizeof libs); tt_utf16_to_utf8(ver, -1, vers, sizeof vers);
    WCHAR path[1024];
    const char *arch[2] = { TT_64 ? "win64" : "win32", TT_64 ? "win32" : "win64" };
    bool found = false;
    for (const char *a : arch) {
        snprintf(key, sizeof key, "Software\\Classes\\TypeLib\\%s\\%s\\0\\%s", libs, vers, a);
        if ((found = reg_sz(key, nullptr, path, sizeof path))) break;
    }
    if (!found) return nullptr;
    Tlb t;
    if (!tlb_load(path, t)) { TT_TRACE("orpc: type library of {%08x-...} not readable\n", iid.d1); return nullptr; }
    int idx = tlb_find(t, iid);
    if (idx < 0) return nullptr;
    size_t ti = t.ti_off + (size_t)idx * 0x64;
    int kind = t.i32(ti) & 0xF;
    if (kind != 3 && kind != 4) return nullptr;
    uint32_t vsize = t.syskind == 3 ? 8 : 4;
    uint32_t n = (uint32_t)t.u16(ti + 0x4e) / vsize;   /* cbSizeVft */
    if ((t.i32(ti + 0x30) & 0x40) == 0 && kind == 4) n = 7;
    if (n < 3 || n > 1024) n = n < 3 ? 7 : 1024;
    Iface *f = iface_new(iid, n);
    if (!tlb_iface(t, idx, f, 0)) { TT_TRACE("orpc: type library interface {%08x-...} not supported\n", iid.d1); return nullptr; }
    return f;
}
}

/* ================================================================== lookup */

namespace {
pthread_mutex_t cache_lock = PTHREAD_MUTEX_INITIALIZER;
struct CacheEntry { GUID iid; const Iface *f; };
std::vector<CacheEntry> *cache;
TT_GUID(CLSID_PSOAInterface, 0x00020424, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_PSDispatch, 0x00020420, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
}

const Iface *orpc::lookup(const GUID &iid)
{
    {
        tt::ScopedLock l(cache_lock);
        if (!cache) cache = new std::vector<CacheEntry>;
        for (const CacheEntry &e : *cache) if (e.iid == iid) return e.f;
    }
    /* outside the lock: loading a proxy DLL runs its code, a base interface recurses */
    Iface *f = builtin(iid);
    if (!f) {
        char gs[40], key[200]; WCHAR v[64];
        guid_str(iid, gs);
        snprintf(key, sizeof key, "Software\\Classes\\Interface\\%s\\ProxyStubClsid32", gs);
        GUID ps;
        bool have = reg_sz(key, nullptr, v, sizeof v) && parse_guid(v, &ps);
        if (have && !(ps == CLSID_PSOAInterface) && !(ps == CLSID_PSDispatch)) f = from_proxy_dll(iid, ps);
        if (!f) f = from_typelib(iid);
        if (!f && have && ps == CLSID_PSDispatch) { f = iface_new(iid, 7); dispatch_methods(f); }   /* a dispinterface */
    }
    if (f && !TT_64)   /* i386: every slot's proxy must know what to pop (review 103 F2) */
        for (uint32_t i = 3; i < f->nmethods; i++) if (!f->m[i].stack) { f->proxyable = false; TT_TRACE("orpc: {%08x-...} method %u: argument size unknown, no proxy\n", iid.d1, i); break; }
    tt::ScopedLock l(cache_lock);
    for (const CacheEntry &e : *cache) if (e.iid == iid) return e.f;   /* another thread was first */
    cache->push_back({ iid, f });
    if (!f) TT_TRACE("orpc: no marshaller for {%08x-%04x-...}\n", iid.d1, iid.d2);
    return f;
}
