/*
 * Objects that scripts call by name: IDispatch::GetIDsOfNames and Invoke from a table of the interface's own methods.
 *
 *     static constexpr tt::DispMember kStream[] = {
 *         TT_DISP_GET(_Stream_, Size, 1), TT_DISP_PROP(_Stream_, Position, 3),      // get_Size; get_Position and put_Position
 *         TT_DISP_METHOD(_Stream_, SaveToFile, " FileName Options=1", 17), ... };
 *     static constexpr tt::DispTable kStreamTable = { kStream, std::size(kStream) };
 *     class Stream : _Stream_ { TT_DISPATCH_BY_NAME(_Stream_, kStreamTable) ... };
 *
 * Argument types and the result come from the method's signature: a last parameter that points to a value is the result. Behind
 * the member's name stand its arguments' names: "Arg?" may be left out, "Arg=N" and "Arg=" (an empty string) have a default.
 * Rules and error codes are ITypeInfo::Invoke's. Methods are reached through the object's first (single inheritance) vtable.
 */
#pragma once
#include <cstddef>
#include <iterator>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include "oleauto.h"
#include "ascii.h"
#include "com_box.h"
#include "guest_copy.h"
#include "guest_probe.h"
#include "oleaut_decl.h"
#include "unwind_undo.h"

namespace tt {

inline constexpr GUID kDispIidDispatch = { 0x00020400, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
struct DispStackGuid {
    GUID g;
    __attribute__((always_inline)) DispStackGuid(const GUID &src) : g(src) { asm volatile("" : "+m"(g)); }
    __attribute__((always_inline)) operator const GUID &() const { return g; }
};
/* The IID of an interface that a method takes as an argument: specialise it next to the table. */
template <typename I> inline constexpr const GUID *disp_iid = nullptr;
template <> inline constexpr const GUID *disp_iid<IUnknown> = &IID_IUnknown;
template <> inline constexpr const GUID *disp_iid<IDispatch> = &kDispIidDispatch;

/* VARIANT, or the same structure under a file's own name: specialise it for that one */
template <typename T> inline constexpr bool disp_variant = std::is_same_v<T, VARIANT>;

enum : WORD { DISP_METHOD = 1, DISP_GET = 2, DISP_PUT = 4, DISP_PUTREF = 8 };
inline constexpr HRESULT DISP_E_PARAMNOTFOUND_ = (HRESULT)0x80020004, DISP_E_BADPARAMCOUNT_ = (HRESULT)0x8002000E,
                         DISP_E_PARAMNOTOPTIONAL_ = (HRESULT)0x8002000F, DISP_E_EXCEPTION_ = (HRESULT)0x80020009,
                         DISP_E_NOTACOLLECTION_ = (HRESULT)0x80020011;
inline constexpr DISPID DISPID_NEWENUM_ = -4, DISPID_PROPERTYPUT_ = -3, DISPID_UNKNOWN_ = -1;
inline constexpr size_t kDispMaxArgs = 8;

/* args: the program's VARIANTs in the order of the declaration. *bad: the argument that did not convert. */
typedef HRESULT (*DispCallFn)(void *self, VARIANT *const *args, VARIANT *res, DISPID id, size_t *bad);
struct DispMember { const char *sig; DISPID id; WORD kind, nargs; DispCallFn call; };
/* raw: a failed method's HRESULT is Invoke's own result (msxml, recorded), not DISP_E_EXCEPTION with the code in EXCEPINFO */
struct DispTable { const DispMember *m; size_t n; const DispTable *base = nullptr; bool raw = false; };

/* ---- one argument ---- */
template <typename T> consteval VARTYPE disp_vt()
{
    if constexpr (std::is_same_v<T, BSTR>) return VT_BSTR;
    else if constexpr (std::is_same_v<T, VARIANT_BOOL>) return VT_BOOL;
    else if constexpr (std::is_same_v<T, double /* DATE */>) return VT_DATE;
    else if constexpr (std::is_same_v<T, BYTE>) return VT_UI1;
    else if constexpr (std::is_same_v<T, DWORD>) return VT_UI4;
    else if constexpr (std::is_same_v<T, LONG> || std::is_enum_v<T>) return VT_I4;
    else { static_assert(sizeof(T) == 8 && std::is_signed_v<T>, "a method with this argument needs a call function of its own"); return VT_I8; }
}

/* Guest-heap backing for return + DispArg VARIANT slots so SEH unwinds clear all loaded args and any return value. */
struct DispVarBox {
    size_t n;
    VARIANT v[kDispMaxArgs + 1];   /* v[0]: return VARIANT; v[1..n-1]: input DispArg slots */
    static DispVarBox *alloc(size_t count)
    {
        auto *b = static_cast<DispVarBox *>(tt_heap_alloc(offsetof(DispVarBox, v) + count * sizeof(VARIANT), false));
        if (!b) return nullptr;
        b->n = count;
        for (size_t i = 0; i < count; i++) tt_VariantInit(&b->v[i]);
        return b;
    }
    static void clear_slots(DispVarBox *b, size_t keep = 0)
    {
        while (b->n > keep) {
            VARIANT tmp = b->v[--b->n];
            tt_VariantInit(&b->v[b->n]);
            tt_VariantClear(&tmp);
        }
    }
    static void unwind_drop(void *p)
    {
        auto *b = static_cast<DispVarBox *>(p);
        if (!b) return;
        clear_slots(b, 0);
        tt_heap_free(b);
    }
};

/* Non-COMDAT out-of-line peek/poke helpers (tt_peek_copy/tt_poke_copy emit tt_peek_table relocations invalid in COMDAT). */
[[gnu::noinline, gnu::used]] static bool disp_peek_copy(void *dst, const void *src, size_t n) { return tt_peek_copy(dst, src, n); }
[[gnu::noinline, gnu::used]] static bool disp_poke_copy(void *dst, const void *src, size_t n) { return tt_poke_copy(dst, src, n); }

template <typename T> struct DispArg {
    VARIANT *v = nullptr;
    T val{};
    DispArg() = default;
    DispArg(const DispArg &) = delete;
    DispArg &operator=(const DispArg &) = delete;
    HRESULT load(VARIANT *src, VARIANT *slot)
    {
        v = slot;
        if constexpr (std::is_pointer_v<T> && disp_variant<std::remove_cv_t<std::remove_pointer_t<T>>>) {   /* the caller's own variable when it passed one */
            if (src->vt == (VT_BYREF | VT_VARIANT)) {
                if (!src->pvarVal) return S_OK;                   /* MFC VTS_PVARIANT NULL -> nullptr */
                VARIANT inner;
                if (!disp_peek_copy(&inner, src->pvarVal, sizeof inner)) return E_POINTER;
                val = reinterpret_cast<T>(src->pvarVal);
                return S_OK;
            }
            HRESULT hr = tt_VariantCopyInd(v, src);
            if (hr < 0) return hr;
            if (v->vt == VT_ERROR && v->scode == DISP_E_PARAMNOTFOUND_) return S_OK;
            val = reinterpret_cast<T>(v);
            return S_OK;
        } else {
            HRESULT hr = tt_VariantCopyInd(v, src);
            if (hr < 0) return hr;
            const bool missing = v->vt == VT_ERROR && v->scode == DISP_E_PARAMNOTFOUND_;
            if constexpr (disp_variant<T>) { memcpy(&val, v, sizeof *v); return S_OK; }
            else {
                if (missing) return DISP_E_PARAMNOTOPTIONAL_;
                if constexpr (std::is_pointer_v<T> && !std::is_same_v<T, BSTR>) {
                    using I = std::remove_pointer_t<T>;
                    static_assert(disp_iid<I> != nullptr, "specialise tt::disp_iid for this interface");
                    if (v->vt != VT_DISPATCH && v->vt != VT_UNKNOWN) return DISP_E_TYPEMISMATCH;
                    if (!v->punkVal) return S_OK;   /* Nothing */
                    if (!tt_probe_com_iface(v->punkVal, 3, true)) return E_POINTER;
                    void *p = nullptr;
                    { AppCall app; hr = v->punkVal->QueryInterface(DispStackGuid(*disp_iid<I>), &p); }
                    if (hr < 0 || !p) return DISP_E_TYPEMISMATCH;
                    VARIANT old = *v;
                    val = static_cast<T>(p);
                    v->vt = VT_UNKNOWN;
                    v->punkVal = val;
                    tt_VariantClear(&old);
                    return S_OK;
                } else {
                    if ((hr = tt_VariantChangeType(v, v, 0, disp_vt<T>())) < 0) return hr;
                    if constexpr (std::is_enum_v<T>) val = static_cast<T>(v->lVal);
                    else memcpy(&val, &v->llVal, sizeof val);
                    return S_OK;
                }
            }
        }
    }
    T get() { return val; }
    void store(VARIANT *, DISPID) {}
};

/* ---- the result ---- */
template <typename T> struct DispRet {
    std::remove_pointer_t<T> val{};
    HRESULT load(VARIANT *, VARIANT *) { return S_OK; }
    T get() { return &val; }
    void store(VARIANT *r, DISPID id)
    {
        using V = std::remove_pointer_t<T>;
        if constexpr (disp_variant<V>) memcpy(r, &val, sizeof *r);
        else if constexpr (std::is_pointer_v<V> && !std::is_same_v<V, BSTR>) {
            r->vt = VT_DISPATCH;
            if constexpr (std::is_base_of_v<IDispatch, std::remove_pointer_t<V>>) r->pdispVal = val;
            else {
                /* declared as IUnknown here, although a script can call it; an enumerator stays one */
                IDispatch *d = nullptr;
                if (val && id != DISPID_NEWENUM_ && tt_probe_com_iface(val, 3, true)) {
                    UnwindUndo val_u(val, [](void *p) { com_release_safe(static_cast<IUnknown *>(p)); });
                    HRESULT qhr;
                    { AppCall app; qhr = val->QueryInterface(DispStackGuid(kDispIidDispatch), (void **)&d); }
                    val_u.end();
                    if (qhr >= 0 && d) {
                        UnwindUndo d_u(d, [](void *p) { com_release_safe(static_cast<IDispatch *>(p)); });
                        com_release_safe(val);
                        d_u.end();
                        r->pdispVal = d;
                        return;
                    }
                }
                r->vt = VT_UNKNOWN; r->punkVal = val;
            }
        } else if constexpr (sizeof(V) == 8 && std::is_integral_v<V> && std::is_signed_v<V>) {   /* an ADO LONG_PTR (long on LP64, long long on LLP64): VBScript has no 64-bit integer */
            if (val == (LONG)val) { r->vt = VT_I4; r->lVal = (LONG)val; } else { r->vt = VT_I8; r->llVal = val; }
        } else { r->vt = disp_vt<V>(); memcpy(&r->llVal, &val, sizeof val); }
    }
};

template <typename T> consteval bool disp_is_out()
{
    if constexpr (!std::is_pointer_v<T> || std::is_same_v<T, BSTR>) return false;
    else return !std::is_class_v<std::remove_pointer_t<T>> || disp_variant<std::remove_pointer_t<T>>;
}
template <bool Ret, typename... A> consteval bool disp_has_ret()
{
    if constexpr (!Ret || sizeof...(A) == 0) return false;
    else return disp_is_out<std::tuple_element_t<sizeof...(A) - 1, std::tuple<A...>>>();
}

/* one body for all methods of a signature, whatever the method */
template <bool Ret, class C, typename... A, size_t... I>
HRESULT disp_run(HRESULT (WINAPI C::*fn)(A...), [[maybe_unused]] std::index_sequence<I...>, void *self, [[maybe_unused]] VARIANT *const *args,
                 [[maybe_unused]] VARIANT *res, [[maybe_unused]] DISPID id, [[maybe_unused]] size_t *bad)
{
    constexpr size_t in = sizeof...(A) - (disp_has_ret<Ret, A...>() ? 1 : 0);
    [[maybe_unused]] std::tuple<std::conditional_t<(I < in), DispArg<A>, DispRet<A>>...> s;
    if constexpr (in == 0) {
        HRESULT hr = (static_cast<C *>(self)->*fn)(std::get<I>(s).get()...);
        (std::get<I>(s).store(res, id), ...);
        return hr;
    } else {
        DispVarBox *box = DispVarBox::alloc(in + 1);
        if (!box) return E_OUTOFMEMORY;
        UnwindUndo box_undo(box, DispVarBox::unwind_drop);
        HRESULT hr = S_OK;
        ((void)(hr >= 0 && (hr = std::get<I>(s).load(I < in ? args[I] : nullptr, I < in ? &box->v[1 + I] : nullptr)) < 0 && (*bad = I)), ...);
        if (hr >= 0) {
            hr = (static_cast<C *>(self)->*fn)(std::get<I>(s).get()...);
            (std::get<I>(s).store(&box->v[0], id), ...);
        }
        DispVarBox::clear_slots(box, 1);
        *res = box->v[0];
        tt_VariantInit(&box->v[0]);
        box_undo.end();
        tt_heap_free(box);
        return hr;
    }
}
template <bool Ret, class C, typename... A> consteval size_t disp_nargs(HRESULT (WINAPI C::*)(A...)) { return sizeof...(A) - (disp_has_ret<Ret, A...>() ? 1 : 0); }
template <bool Ret, class C, typename... A>
HRESULT disp_unpack(HRESULT (WINAPI C::*fn)(A...), void *self, VARIANT *const *args, VARIANT *res, DISPID id, size_t *bad)
{
    return disp_run<Ret, C, A...>(fn, std::index_sequence_for<A...>(), self, args, res, id, bad);
}
template <auto M, bool Ret> HRESULT disp_call(void *self, VARIANT *const *args, VARIANT *res, DISPID id, size_t *bad)
{
    return disp_unpack<Ret>(M, self, args, res, id, bad);
}

/* ---- table rows ---- */
inline void disp_names_do_not_match_the_signature() {}
constexpr size_t disp_sig_args(std::string_view sig) { size_t n = 0; for (char c : sig) n += c == ' '; return n; }
constexpr std::string_view disp_sig_part(std::string_view sig, size_t i)   /* 0: the member's name, with "?" or "=..." an argument */
{
    for (; i; i--) sig.remove_prefix(sig.find(' ') + 1);
    return sig.substr(0, sig.find(' '));
}
/* a method with a second result or the like: call is the caller's own function */
consteval DispMember disp_custom(const char *sig, DISPID id, WORD kind, DispCallFn call)
{
    if (disp_sig_args(sig) > kDispMaxArgs) disp_names_do_not_match_the_signature();
    return { sig, id, kind, (WORD)disp_sig_args(sig), call };
}
template <auto M, bool Ret = true> consteval DispMember disp_member(const char *sig, DISPID id, WORD kind)
{
    if (disp_sig_args(sig) != disp_nargs<Ret>(M)) disp_names_do_not_match_the_signature();
    return disp_custom(sig, id, kind, &disp_call<M, Ret>);
}
template <auto M> consteval DispMember disp_method(const char *sig, DISPID id) { return disp_member<M>(sig, id, DISP_METHOD); }
/* without a result: every VARIANT * is the caller's variable */
template <auto M> consteval DispMember disp_method_out(const char *sig, DISPID id) { return disp_member<M, false>(sig, id, DISP_METHOD); }
template <auto M> consteval DispMember disp_get(const char *sig, DISPID id) { return disp_member<M>(sig, id, DISP_GET); }
/* the new value needs no name */
template <auto M> consteval DispMember disp_put(const char *sig, DISPID id, WORD kind = DISP_PUT)
{
    if (disp_sig_args(sig) + 1 != disp_nargs<false>(M) || disp_nargs<false>(M) > kDispMaxArgs) disp_names_do_not_match_the_signature();
    return { sig, id, kind, (WORD)disp_nargs<false>(M), &disp_call<M, false> };
}
template <auto M> consteval DispMember disp_putref(const char *sig, DISPID id) { return disp_put<M>(sig, id, DISP_PUTREF); }

inline bool disp_name_is(std::string_view part, const std::u16string &name)
{
    part = part.substr(0, part.find_first_of("?="));
    if (part.size() != name.size()) return false;
    for (size_t i = 0; i < part.size(); i++)
        if (tt_ascii_tolower(name[i]) != tt_ascii_tolower((unsigned char)part[i])) return false;
    return true;
}

/* The first name is the member, the others are arguments of it. */
inline HRESULT WINAPI disp_get_ids(const DispTable &t, WCHAR **names, UINT n, DISPID *ids)
{
    if (!n) return S_OK;
    if (!tt_probe_write_array(ids, n, sizeof *ids) || !tt_probe_read_array(names, n, sizeof *names)) return E_POINTER;
    std::u16string name;
    HRESULT hr = S_OK;
    for (UINT k = 0; k < n; k++) {
        ids[k] = DISPID_UNKNOWN_;
        if (!tt_read_guest_wstr(names[k], name)) return E_POINTER;
        for (const DispTable *b = &t; b && ids[k] == DISPID_UNKNOWN_; b = b->base)
            for (size_t i = 0; i < b->n && ids[k] == DISPID_UNKNOWN_; i++) {
                const DispMember &m = b->m[i];
                if (!k) { if (disp_name_is(disp_sig_part(m.sig, 0), name)) ids[0] = m.id; }
                else if (m.id == ids[0])
                    for (size_t a = 0; a < disp_sig_args(m.sig); a++)
                        if (disp_name_is(disp_sig_part(m.sig, a + 1), name)) ids[k] = (DISPID)a;
            }
        if (ids[k] == DISPID_UNKNOWN_) hr = DISP_E_UNKNOWNNAME;
    }
    return hr;
}

inline HRESULT WINAPI disp_invoke(const DispTable &t, void *self, DISPID id, LCID lcid, WORD flags, DISPPARAMS *params,
                                  VARIANT *res, EXCEPINFO *ei, UINT *argerr)
{
    if ((res && !tt_probe_write_obj(res)) || (ei && !tt_probe_write_obj(ei)) || (argerr && !tt_probe_write_obj(argerr))) return E_POINTER;
    if (ei) memset(ei, 0, sizeof *ei);
    const DispMember *f = nullptr;
    for (const DispTable *b = &t; b && !f; b = b->base)
        for (size_t i = 0; i < b->n && !f; i++)
            if (b->m[i].id == id && (b->m[i].kind & flags)) f = &b->m[i];
    if (!f) return DISP_E_MEMBERNOTFOUND;
    if (!tt_probe_read_obj(params)) return E_INVALIDARG;
    const DISPPARAMS dp = *params;
    if (dp.cNamedArgs > dp.cArgs || !tt_probe_read_array(dp.rgvarg, dp.cArgs, sizeof *dp.rgvarg) ||
        !tt_probe_read_array(dp.rgdispidNamedArgs, dp.cNamedArgs, sizeof *dp.rgdispidNamedArgs)) return E_INVALIDARG;
    const bool put = f->kind & (DISP_PUT | DISP_PUTREF);
    VARIANT r, def[kDispMaxArgs], *src[kDispMaxArgs] = {};
    size_t bad = kDispMaxArgs;
    tt_VariantInit(&r);

    if (dp.cArgs > f->nargs) {
        if (f->kind != DISP_GET || f->nargs) return DISP_E_BADPARAMCOUNT_;
        /* list(3): the property's object is asked for its default member with these arguments */
        HRESULT hr = f->call(self, src, &r, id, &bad);
        IDispatch *d = hr >= 0 && r.vt == VT_DISPATCH ? r.pdispVal : nullptr;
        if (d) {
            r.vt = VT_EMPTY;
            r.pdispVal = nullptr;
            UnwindUndo d_undo(d, [](void *p) { com_release_safe(static_cast<IDispatch *>(p)); });
            { AppCall app; hr = d->Invoke(0, DispStackGuid(GUID{}), lcid, flags, params, res, ei, argerr); }
            d_undo.end();
            com_release_safe(d);
        } else if (hr >= 0) hr = DISP_E_NOTACOLLECTION_;
        tt_VariantClear(&r);
        return hr;
    }
    bool has_put = false;
    for (UINT i = 0; i < dp.cNamedArgs; i++) {
        const DISPID nd = dp.rgdispidNamedArgs[i];
        const bool value = put && nd == DISPID_PROPERTYPUT_;
        const size_t a = value ? f->nargs - 1u : (size_t)(DWORD)nd;
        if (a >= f->nargs || src[a]) { if (argerr) *argerr = i; return DISP_E_PARAMNOTFOUND_; }
        src[a] = &dp.rgvarg[i];
        has_put |= value;
    }
    if (put && !has_put) return DISP_E_PARAMNOTFOUND_;
    for (UINT i = dp.cArgs, a = 0; i > dp.cNamedArgs; a++)   /* by position: the last one first */
        if (!src[a]) src[a] = &dp.rgvarg[--i];
    for (size_t a = 0; a < f->nargs; a++) {
        const std::string_view part = put && a + 1u == f->nargs ? std::string_view() : disp_sig_part(f->sig, a + 1);
        const size_t opt = part.find_first_of("?=");
        VARIANT *s = src[a], inner;
        if (s && s->vt == (VT_BYREF | VT_VARIANT) && s->pvarVal && disp_peek_copy(&inner, s->pvarVal, sizeof inner)) s = &inner;
        if (s && (opt == part.npos || s->vt != VT_ERROR || s->scode != DISP_E_PARAMNOTFOUND_)) continue;
        if (opt == part.npos) return DISP_E_BADPARAMCOUNT_;
        tt_VariantInit(&def[a]);
        if (part[opt] == '?') { def[a].vt = VT_ERROR; def[a].scode = DISP_E_PARAMNOTFOUND_; }
        else if (opt + 1 == part.size()) def[a].vt = VT_BSTR;
        else { def[a].vt = VT_I4; def[a].lVal = (LONG)strtol(part.data() + opt + 1, nullptr, 10); }
        src[a] = &def[a];
    }
    HRESULT hr = f->call(self, src, &r, id, &bad);
    if (hr < 0 && bad < f->nargs) {
        if (argerr && src[bad] != &def[bad]) { UINT ae = (UINT)(src[bad] - dp.rgvarg); disp_poke_copy(argerr, &ae, sizeof ae); }
        return hr;
    }
    if (hr < 0 && !t.raw) {
        tt_VariantClear(&r);
        if (ei) disp_poke_copy(&ei->scode, &hr, sizeof hr);
        hr = DISP_E_EXCEPTION_;
    }
    if (res) {
        if (!disp_poke_copy(res, &r, sizeof r)) { tt_VariantClear(&r); return E_POINTER; }
    } else tt_VariantClear(&r);
    return hr < 0 ? hr : S_OK;
}

}

#define TT_DISP_METHOD(I, name, args, id) tt::disp_method<&I::name>(#name args, id)
#define TT_DISP_GET(I, name, id) tt::disp_get<&I::get_##name>(#name, id)
#define TT_DISP_PROP_OF(I, name, args, id) tt::disp_get<&I::get_##name>(#name args, id), tt::disp_put<&I::put_##name>(#name args, id)
#define TT_DISP_PROP(I, name, id) TT_DISP_PROP_OF(I, name, "", id)

/* IDispatch's two by-name methods for a class whose methods stand in table; I: the table's interface */
#define TT_DISPATCH_BY_NAME(I, table)                                                                                          \
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override                              \
    { return tt::disp_get_ids(table, names, n, ids); }                                                                         \
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID lcid, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override \
    { return tt::disp_invoke(table, static_cast<I *>(this), id, lcid, flags, dp, res, ei, ae); }
