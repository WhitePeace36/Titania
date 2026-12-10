/* COM enumerators over a snapshot: connection points, connections, VARIANTs */
#pragma once
#include "com.h"
#include "oleauto.h"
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
inline tt::IUnknown *unk_of(const VARIANT &v) { return v.pdispVal; }
template <class Item> struct SnapEnum final : tt::Com<SnapEnum<Item>, IEnumBase<Item>> {
    std::vector<Item> items; ULONG at = 0; const GUID *iid;
    SnapEnum(const std::vector<Item> &v, const GUID *i) : items(v), iid(i) { for (const Item &x : items) unk_of(x)->AddRef(); }
    ~SnapEnum() { for (const Item &x : items) unk_of(x)->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &i, void **out) override { return this->qi(i, out, { iid }); }
    HRESULT WINAPI Next(ULONG n, Item *out, ULONG *got) override
    {
        if (!out) return E_POINTER;
        if (n != 1 && !got) return E_INVALIDARG;
        ULONG k = 0;
        for (; k < n && at < items.size(); k++, at++) { out[k] = items[at]; unk_of(out[k])->AddRef(); }
        if (got) *got = k;
        return k == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override { ULONG left = (ULONG)items.size() - at; at += n < left ? n : left; return n <= left ? S_OK : S_FALSE; }
    HRESULT WINAPI Reset() override { at = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumBase<Item> **out) override { if (!out) return E_POINTER; auto *c = new SnapEnum(items, iid); c->at = at; *out = c; return S_OK; }
};
} // namespace tt_snap
