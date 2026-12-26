/* COM enumerators over a snapshot: connection points, connections, VARIANTs, GUIDs */
#pragma once
#include "com.h"
#include "oleauto.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include <new>
#include <string.h>
#include <vector>

namespace tt_snap {
struct CONNECTDATA_ { tt::IUnknown *unk; DWORD cookie; };
template <class Item> struct IEnumBase : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, Item *out, ULONG *got) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumBase **out) = 0;
};

/* a COM enumerator over a snapshot (IEnumVARIANT, IEnumConnections, IEnumConnectionPoints): holds a
 * reference to each item, hands out another */
inline tt::IUnknown *unk_of(const CONNECTDATA_ &c) { return c.unk; }
inline tt::IUnknown *unk_of(tt::IUnknown *u) { return u; }
inline tt::IUnknown *unk_of(const VARIANT &v) { return (v.vt == VT_DISPATCH || v.vt == VT_UNKNOWN) ? v.pdispVal : nullptr; }
template <class T> tt::IUnknown *unk_of(const T &) { return nullptr; }   /* plain data: GUIDs, structures */

/* Non-COMDAT out-of-line poke helper: tt_poke_copy emits tt_peek_table relocations which
 * cannot live inside COMDAT template member sections shared across translation units. */
[[gnu::noinline]] static bool snap_poke_copy(void *dst, const void *src, size_t n)
{
    return tt_poke_copy(dst, src, n);
}

template <class Item> struct SnapEnum final : IEnumBase<Item> {
    LONG refs_ = 1;
    std::vector<Item> items; ULONG at = 0; const GUID *iid;
    explicit SnapEnum(const GUID *i) : iid(i) {}
    SnapEnum(const std::vector<Item> &v, const GUID *i) : iid(i)
    {
        items.reserve(v.size());
        tt::CallRefs refs;
        for (const Item &x : v) {
            if (auto *u = unk_of(x)) {
                if (!tt::com_addref_safe(u)) continue;
                refs.hold(u, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            }
            items.push_back(x);
        }
        for (const Item &x : items)
            if (auto *u = unk_of(x)) refs.give(u);
    }
    ~SnapEnum()
    {
        for (const Item &x : items) if (auto *u = unk_of(x)) tt::com_release_safe(u);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) {
            tt::CallRefs refs;
            for (size_t i = items.size(); i--;) {
                if (auto *u = unk_of(items[i]))
                    refs.hold(u, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            }
            items.clear();
            delete this;
        }
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &i, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(i);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == *iid) { AddRef(); *out = this; return S_OK; }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Next(ULONG n, Item *out, ULONG *got) override
    {
        if (!out) return E_POINTER;
        if (n != 1 && !got) return E_INVALIDARG;
        const ULONG base = at < (ULONG)items.size() ? at : (ULONG)items.size();
        const ULONG left = (ULONG)items.size() - base, todo = n < left ? n : left;
        /* only what is written is probed (a short buffer for the last items is fine), before any reference is taken */
        if (!tt_probe_write_array(out, todo, sizeof(Item)) || (got && !tt_mem_writable(got, sizeof *got)))
            return E_POINTER;
        tt::CallRefs refs;
        this->AddRef();
        refs.hold(this, [](void *p) { static_cast<SnapEnum *>(p)->Release(); });
        ULONG done = 0;
        for (ULONG k = 0; k < todo; k++) {
            const Item &x = items[base + k];
            if (auto *u = unk_of(x)) {
                if (!tt::com_addref_safe(u)) {
                    if (got) { ULONG zero = 0; (void)snap_poke_copy(got, &zero, sizeof zero); }
                    return (HRESULT)0x8000FFFF /* E_UNEXPECTED */;
                }
                refs.hold(u, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            }
            if (!snap_poke_copy(out + k, &x, sizeof(Item))) {
                if (got) { ULONG zero = 0; (void)snap_poke_copy(got, &zero, sizeof zero); }
                return E_POINTER;
            }
            done++;
        }
        if (got && !snap_poke_copy(got, &done, sizeof done)) return E_POINTER;
        for (ULONG k = 0; k < done; k++)
            if (auto *u = unk_of(items[base + k])) refs.give(u);
        const ULONG next_at = base + done;
        at = next_at <= (ULONG)items.size() ? next_at : (ULONG)items.size();
        return done == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override
    {
        const ULONG cur = at < (ULONG)items.size() ? at : (ULONG)items.size();
        const ULONG left = (ULONG)items.size() - cur;
        at = cur + (n < left ? n : left);
        return n <= left ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Reset() override { at = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumBase<Item> **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        tt::CallRefs refs;
        this->AddRef();
        refs.hold(this, [](void *p) { static_cast<SnapEnum *>(p)->Release(); });
        auto *c = new (std::nothrow) SnapEnum(iid);
        if (!c) return E_OUTOFMEMORY;
        refs.hold(c, [](void *p) { static_cast<SnapEnum *>(p)->Release(); });
        c->items.reserve(items.size());
        for (const Item &x : items) {
            if (auto *u = unk_of(x)) {
                if (!tt::com_addref_safe(u)) return (HRESULT)0x8000FFFF /* E_UNEXPECTED */;
            }
            c->items.push_back(x);
        }
        c->at = at;
        IEnumBase<Item> *cp = c;
        if (!snap_poke_copy(out, &cp, sizeof(cp))) return E_POINTER;
        refs.give(c);
        return S_OK;
    }
};
} // namespace tt_snap
