/*
 * uia_patterns.inc: UI Automation client pattern wrappers, TextRange/Array,
 * ProxyFactoryEntry/Mapping, EventHandlerGroup, and PatternInstance.
 *
 * Included in src/uiautomation.cpp after ComElement / acquire_node_from_com_element.
 * All COM classes live inside `namespace tt_uia` (external linkage per Check 10).
 */

#include "util/call_refs.h"
#include "util/peek_len.h"

namespace tt_uia {

static IUIAutomationElementArray_ *uia_make_elem_array(std::vector<IUIAutomationElement_ *> &&elems);
static IUIAutomationElement_ *uia_wrap_raw_prov(IRawElementProviderSimple_ *prov, bool is_v8);
static IRawElementProviderSimple_ *uia_extract_raw_prov(IUIAutomationElement_ *el);
static HRESULT uia_prov_sa_to_elem_array(SAFEARRAY *sa, bool is_v8, IUIAutomationElementArray_ **out);

/* ---- Shared guest COM call / staging helpers ---- */

static void uia_release_com(void *p) { tt::com_release_safe(static_cast<IUnknown *>(p)); }
static void uia_destroy_sa(void *p) { if (p) sa_destroy(static_cast<SAFEARRAY *>(p)); }
static void uia_free_var_box(void *p)
{
    auto *v = static_cast<VARIANT *>(p);
    if (!v) return;
    VARIANT tmp = *v;
    tt_heap_free(v);
    if (!tt_unwind_ending) { tt::AppCall app; tt_VariantClear(&tmp); }
}

static HRESULT uia_qi_safe(IUnknown *unk, const GUID &iid, void **out)
{
    *out = nullptr;
    if (!tt_probe_com_slots(unk, { 0 })) return E_NOINTERFACE;
    struct QiStage { GUID iid; void *out; };
    auto *st = static_cast<QiStage *>(tt_heap_alloc(sizeof(QiStage), true));
    if (!st) return E_OUTOFMEMORY;
    tt::UnwindUndo st_u(st, tt_heap_free);
    st->iid = iid;
    HRESULT hr;
    { tt::AppCall app; hr = unk->QueryInterface(st->iid, &st->out); }
    *out = st->out;
    st_u.end();
    tt_heap_free(st);
    return hr;
}

template <class Self, class Prov, class Fn>
static HRESULT uia_prov_call(Self *self, Prov *prov, size_t slot, Fn &&fn)
{
    if (!prov) return UIA_E_NOTSUPPORTED_;
    if (!tt_probe_com_slots(prov, { slot })) return E_FAIL;
    UiaSelfPin<Self> pin(self);
    tt::AppCall app;
    return fn(prov);
}

static HRESULT uia_wrap_elem_out(IRawElementProviderSimple_ *rp, bool is_v8, IUIAutomationElement_ **out)
{
    tt::CallRefs refs;
    refs.hold(rp, uia_release_com);
    IUIAutomationElement_ *el = uia_wrap_raw_prov(rp, is_v8);
    refs.undo(rp);
    if (!el) return E_OUTOFMEMORY;
    if (!uia_poke(out, el)) { el->Release(); return E_POINTER; }
    return S_OK;
}

static HRESULT uia_wrap_tr_out(ITextRangeProvider_ *trp, bool is_v8, IUIAutomationTextRange_ **out)
{
    tt::CallRefs refs;
    refs.hold(trp, uia_release_com);
    IUIAutomationTextRange_ *r = make_com_text_range(trp, is_v8);
    refs.undo(trp);
    if (!r) return E_OUTOFMEMORY;
    if (!uia_poke(out, r)) { r->Release(); return E_POINTER; }
    return S_OK;
}

/* ---- Live tracking for ComTextRange & ComEventHandlerGroup ---- */

class ComTextRange;
class ComEventHandlerGroup;

static std::unordered_set<ComTextRange *> g_live_com_textranges;
static std::unordered_set<ComEventHandlerGroup *> g_live_handler_groups;

/* ---- ComTextRange (IUIAutomationTextRange + IUIAutomationTextRange2) ---- */

class ComTextRange final : public IUIAutomationTextRange2_ {
    LONG refs_ = 1;
    ITextRangeProvider_ *prov_ = nullptr;
    ITextRangeProvider2_ *prov2_ = nullptr;
    bool is_v8_ = false;
    /* Adopts already-retained provider references (zero guest calls inside ctor). */
    ComTextRange(ITextRangeProvider_ *p, ITextRangeProvider2_ *p2, bool is_v8)
        : prov_(p), prov2_(p2), is_v8_(is_v8) {}
public:
    static ComTextRange *create(ITextRangeProvider_ *p, bool is_v8)
    {
        tt::CallRefs refs;
        ITextRangeProvider_ *p1 = nullptr;
        ITextRangeProvider2_ *p2 = nullptr;
        if (p) {
            if (!tt::com_addref_safe(p)) return nullptr;
            p1 = p;
            refs.hold(p1, uia_release_com);
            if (uia_qi_safe(p1, IID_ITextRangeProvider2_, (void **)&p2) == S_OK && p2)
                refs.hold(p2, uia_release_com);
            else
                p2 = nullptr;
        }
        auto *obj = new (std::nothrow) ComTextRange(p1, p2, is_v8);
        if (!obj) return nullptr;
        bool reg_ok = false;
        {
            tt::SysvScopedLock lk(g_uia_lock);
            if (tt::try_hash_insert_probe(g_live_com_textranges)) {
                g_live_com_textranges.insert(obj);
                reg_ok = true;
            }
        }
        if (!reg_ok) {
            obj->prov_ = nullptr;
            obj->prov2_ = nullptr;
            delete obj;
            return nullptr;
        }
        if (p2) refs.give(p2);
        if (p1) refs.give(p1);
        return obj;
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        ITextRangeProvider_ *old_p = nullptr;
        ITextRangeProvider2_ *old_p2 = nullptr;
        pthread_mutex_lock(&g_uia_lock);
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) {
            g_live_com_textranges.erase(this);
            old_p = prov_; prov_ = nullptr;
            old_p2 = prov2_; prov2_ = nullptr;
        }
        pthread_mutex_unlock(&g_uia_lock);
        if (r == 0) {
            delete this;
            tt::CallRefs refs;
            if (old_p) refs.hold(old_p, uia_release_com);
            if (old_p2) refs.hold(old_p2, uia_release_com);
        }
        return (ULONG)r;
    }
    ~ComTextRange() = default;
    ITextRangeProvider_ *provider() const { return prov_; }

    static ITextRangeProvider_ *extract_provider(IUIAutomationTextRange_ *tr)
    {
        if (!tr) return nullptr;
        ComTextRange *held = nullptr;
        pthread_mutex_lock(&g_uia_lock);
        auto *cand = static_cast<ComTextRange *>(tr);
        if (g_live_com_textranges.find(cand) != g_live_com_textranges.end() && cand->prov_ && cand->try_addref())
            held = cand;
        pthread_mutex_unlock(&g_uia_lock);
        if (!held) return nullptr;
        tt::CallRefs refs;
        refs.hold(held, [](void *p) { static_cast<ComTextRange *>(p)->Release(); });
        ITextRangeProvider_ *ret = held->prov_;
        if (ret && !tt::com_addref_safe(ret)) ret = nullptr;
        return ret;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown || *piid == IID_IUIAutomationTextRange_ ||
            ((is_v8_ || prov2_) && *piid == IID_IUIAutomationTextRange2_)) {
            AddRef();
            *out = static_cast<IUIAutomationTextRange2_ *>(this);
            return S_OK;
        }
        return tt_com_qi_ftm(this, *piid, out);
    }
    HRESULT WINAPI Clone(IUIAutomationTextRange_ **cloned) override
    {
        if (!cloned || !tt_mem_writable(cloned, sizeof *cloned)) return E_POINTER;
        *cloned = nullptr;
        UiaSelfPin<ComTextRange> self_pin(this);
        ITextRangeProvider_ *cp = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 3, [&](auto *p) { return p->Clone(&cp); });
        if (hr < 0 || !cp) return hr;
        return uia_wrap_tr_out(cp, is_v8_, cloned);
    }
    HRESULT WINAPI Compare(IUIAutomationTextRange_ *range, BOOL *areSame) override
    {
        if (!areSame || !tt_mem_writable(areSame, sizeof *areSame)) return E_POINTER;
        *areSame = FALSE;
        if (!range) return E_INVALIDARG;
        if (!prov_) return UIA_E_NOTSUPPORTED_;
        UiaSelfPin<ComTextRange> self_pin(this);
        ITextRangeProvider_ *tp = extract_provider(range);
        if (!tp) return E_INVALIDARG;
        tt::CallRefs refs;
        refs.hold(tp, uia_release_com);
        return uia_prov_call(this, prov_, 4, [&](auto *p) { return p->Compare(tp, areSame); });
    }
    HRESULT WINAPI CompareEndpoints(int srcEndPoint, IUIAutomationTextRange_ *range, int targetEndPoint, int *compValue) override
    {
        if (!compValue || !tt_mem_writable(compValue, sizeof *compValue)) return E_POINTER;
        *compValue = 0;
        if (!range) return E_INVALIDARG;
        if (!prov_) return UIA_E_NOTSUPPORTED_;
        UiaSelfPin<ComTextRange> self_pin(this);
        ITextRangeProvider_ *tp = extract_provider(range);
        if (!tp) return E_INVALIDARG;
        tt::CallRefs refs;
        refs.hold(tp, uia_release_com);
        return uia_prov_call(this, prov_, 5, [&](auto *p) { return p->CompareEndpoints(srcEndPoint, tp, targetEndPoint, compValue); });
    }
    HRESULT WINAPI ExpandToEnclosingUnit(int textUnit) override
    {
        return uia_prov_call(this, prov_, 6, [&](auto *p) { return p->ExpandToEnclosingUnit(textUnit); });
    }
    HRESULT WINAPI FindAttribute(int attr, VARIANT val, BOOL backward, IUIAutomationTextRange_ **found) override
    {
        if (!found || !tt_mem_writable(found, sizeof *found)) return E_POINTER;
        *found = nullptr;
        UiaSelfPin<ComTextRange> self_pin(this);
        ITextRangeProvider_ *fp = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 7, [&](auto *p) { return p->FindAttribute(attr, val, backward, &fp); });
        if (hr < 0 || !fp) return hr;
        return uia_wrap_tr_out(fp, is_v8_, found);
    }
    HRESULT WINAPI FindText(BSTR text, BOOL backward, BOOL ignoreCase, IUIAutomationTextRange_ **found) override
    {
        if (!found || !tt_mem_writable(found, sizeof *found)) return E_POINTER;
        *found = nullptr;
        UiaSelfPin<ComTextRange> self_pin(this);
        ITextRangeProvider_ *fp = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 8, [&](auto *p) { return p->FindText(text, backward, ignoreCase, &fp); });
        if (hr < 0 || !fp) return hr;
        return uia_wrap_tr_out(fp, is_v8_, found);
    }
    HRESULT WINAPI GetAttributeValue(int attr, VARIANT *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof *value)) return E_POINTER;
        tt_VariantInit(value);
        return uia_prov_call(this, prov_, 9, [&](auto *p) { return p->GetAttributeValue(attr, value); });
    }
    HRESULT WINAPI GetBoundingRectangles(SAFEARRAY **boundingRects) override
    {
        if (!boundingRects || !tt_mem_writable(boundingRects, sizeof *boundingRects)) return E_POINTER;
        *boundingRects = nullptr;
        return uia_prov_call(this, prov_, 10, [&](auto *p) { return p->GetBoundingRectangles(boundingRects); });
    }
    HRESULT WINAPI GetEnclosingElement(IUIAutomationElement_ **enclosingElement) override
    {
        if (!enclosingElement || !tt_mem_writable(enclosingElement, sizeof *enclosingElement)) return E_POINTER;
        *enclosingElement = nullptr;
        UiaSelfPin<ComTextRange> self_pin(this);
        IRawElementProviderSimple_ *ep = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 11, [&](auto *p) { return p->GetEnclosingElement(&ep); });
        if (hr < 0 || !ep) return hr;
        return uia_wrap_elem_out(ep, is_v8_, enclosingElement);
    }
    HRESULT WINAPI GetText(int maxLength, BSTR *text) override
    {
        if (!text || !tt_mem_writable(text, sizeof *text)) return E_POINTER;
        *text = nullptr;
        return uia_prov_call(this, prov_, 12, [&](auto *p) { return p->GetText(maxLength, text); });
    }
    HRESULT WINAPI Move(int unit, int count, int *moved) override
    {
        if (!moved || !tt_mem_writable(moved, sizeof *moved)) return E_POINTER;
        *moved = 0;
        return uia_prov_call(this, prov_, 13, [&](auto *p) { return p->Move(unit, count, moved); });
    }
    HRESULT WINAPI MoveEndpointByUnit(int endpoint, int unit, int count, int *moved) override
    {
        if (!moved || !tt_mem_writable(moved, sizeof *moved)) return E_POINTER;
        *moved = 0;
        return uia_prov_call(this, prov_, 14, [&](auto *p) { return p->MoveEndpointByUnit(endpoint, unit, count, moved); });
    }
    HRESULT WINAPI MoveEndpointByRange(int srcEndPoint, IUIAutomationTextRange_ *range, int targetEndPoint) override
    {
        if (!range) return E_INVALIDARG;
        if (!prov_) return UIA_E_NOTSUPPORTED_;
        UiaSelfPin<ComTextRange> self_pin(this);
        ITextRangeProvider_ *tp = extract_provider(range);
        if (!tp) return E_INVALIDARG;
        tt::CallRefs refs;
        refs.hold(tp, uia_release_com);
        return uia_prov_call(this, prov_, 15, [&](auto *p) { return p->MoveEndpointByRange(srcEndPoint, tp, targetEndPoint); });
    }
    HRESULT WINAPI Select() override { return uia_prov_call(this, prov_, 16, [](auto *p) { return p->Select(); }); }
    HRESULT WINAPI AddToSelection() override { return uia_prov_call(this, prov_, 17, [](auto *p) { return p->AddToSelection(); }); }
    HRESULT WINAPI RemoveFromSelection() override { return uia_prov_call(this, prov_, 18, [](auto *p) { return p->RemoveFromSelection(); }); }
    HRESULT WINAPI ScrollIntoView(BOOL alignToTop) override { return uia_prov_call(this, prov_, 19, [&](auto *p) { return p->ScrollIntoView(alignToTop); }); }
    HRESULT WINAPI GetChildren(IUIAutomationElementArray_ **children) override
    {
        if (!children || !tt_mem_writable(children, sizeof *children)) return E_POINTER;
        *children = nullptr;
        UiaSelfPin<ComTextRange> self_pin(this);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 20, [&](auto *p) { return p->GetChildren(&sa); });
        if (hr < 0) return hr;
        return uia_prov_sa_to_elem_array(sa, is_v8_, children);
    }
    /* IUIAutomationTextRange2 */
    HRESULT WINAPI ShowContextMenu() override
    {
        return uia_prov_call(this, prov2_, 21, [](auto *p) { return p->ShowContextMenu(); });
    }
};

static IUIAutomationTextRange_ *make_com_text_range(ITextRangeProvider_ *p, bool is_v8)
{
    return p ? ComTextRange::create(p, is_v8) : nullptr;
}

/* Unwind-safe COM base for UIA pattern wrappers: Release() routes zero-ref
 * teardown through Derived::destroy(void *) so guest Release() never runs in ~T(). */
template <class Derived, class I>
class UiaCom : public I {
    LONG refs_ = 1;
    static uintptr_t TT_COLD_FN __attribute__((no_stack_protector, visibility("hidden"))) destroy_cold(uintptr_t self, uintptr_t)
    {
        Derived::destroy(static_cast<Derived *>(reinterpret_cast<UiaCom *>(self)));
        return 0;
    }
public:
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) return (ULONG)TT_COLD_CALL(destroy_cold, this, 0);
        return (ULONG)r;
    }
protected:
    HRESULT qi(const GUID &iid, void **out, std::initializer_list<const GUID *> iids)
    {
        const GUID *piid = tt_refiid_ptr(iid);
        HRESULT hr = iids.size() <= 1
            ? tt_com_qi_check1(piid, out, iids.size() ? *iids.begin() : nullptr, true)
            : tt_com_qi_check(piid, out, iids.begin(), iids.size(), true);
        if (hr != S_OK) return hr;
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<I *>(this), static_cast<I *>(this));
    }
};

template <class T, auto M>
static void uia_destroy_pat1(void *p)
{
    auto *self = static_cast<T *>(p);
    if (!self || tt_unwind_ending) return;
    if (auto *pr = self->*M) {
        tt::UnwindUndo retry(self, uia_destroy_pat1<T, M>);
        self->*M = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt::com_release_safe(pr);
        retry.end();
    }
    delete self;
}

template <class T, auto M1, auto M2>
static void uia_destroy_pat2(void *p)
{
    auto *self = static_cast<T *>(p);
    if (!self || tt_unwind_ending) return;
    if (self->*M2 || self->*M1) {
        tt::UnwindUndo retry(self, uia_destroy_pat2<T, M1, M2>);
        if (auto *p2 = self->*M2) {
            self->*M2 = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(p2);
        }
        if (auto *p1 = self->*M1) {
            self->*M1 = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(p1);
        }
        retry.end();
    }
    delete self;
}

class ComTextRangeArray final : public UiaCom<ComTextRangeArray, IUIAutomationTextRangeArray_> {
    std::vector<IUIAutomationTextRange_ *> items_;
public:
    explicit ComTextRangeArray(std::vector<IUIAutomationTextRange_ *> items) : items_(std::move(items)) {}
    ~ComTextRangeArray() = default;
    static void destroy(void *p)
    {
        auto *self = static_cast<ComTextRangeArray *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->items_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->items_.empty()) {
                auto *r = self->items_.back();
                self->items_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(r);
            }
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationTextRangeArray_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI get_Length(int *length) override
    {
        if (!length || !tt_mem_writable(length, sizeof *length)) return E_POINTER;
        *length = (int)items_.size();
        return S_OK;
    }
    HRESULT WINAPI GetElement(int index, IUIAutomationTextRange_ **element) override
    {
        if (!element || !tt_mem_writable(element, sizeof *element)) return E_POINTER;
        *element = nullptr;
        if (index < 0 || (size_t)index >= items_.size()) return E_INVALIDARG;
        IUIAutomationTextRange_ *r = items_[(size_t)index];
        if (r) {
            UiaSelfPin<ComTextRangeArray> self_pin(this);
            if (!tt::com_addref_safe(r)) return E_FAIL;
            if (!uia_poke(element, r)) { tt::com_release_safe(r); return E_POINTER; }
        }
        return S_OK;
    }
};

template <typename T>
static void uia_drain_com_vec(void *p)
{
    auto *v = static_cast<std::vector<T *> *>(p);
    if (!v) return;
    if (!tt_unwind_ending) {
        tt::UnwindUndo rearm(v, uia_drain_com_vec<T>);
        while (!v->empty()) {
            T *e = v->back();
            v->pop_back();
            tt::com_release_safe(e);
        }
        rearm.end();
    }
    delete v;
}

static HRESULT uia_prov_sa_to_tr_array(SAFEARRAY *sa, bool is_v8, IUIAutomationTextRangeArray_ **out)
{
    tt::CallRefs refs;
    if (sa) refs.hold(sa, uia_destroy_sa);
    auto *ranges = new (std::nothrow) std::vector<IUIAutomationTextRange_ *>();
    if (!ranges) return E_OUTOFMEMORY;
    refs.hold(ranges, uia_drain_com_vec<IUIAutomationTextRange_>);
    if (sa) {
        VARTYPE vt = VT_EMPTY;
        LONG lb = 0, ub = -1;
        if (sa_get_vartype(sa, &vt) == S_OK && sa_get_lbound(sa, 1, &lb) == S_OK &&
            sa_get_ubound(sa, 1, &ub) == S_OK && ub >= lb) {
            size_t cnt = (size_t)((int64_t)ub - (int64_t)lb + 1);
            for (size_t i = 0; i < cnt; ++i) {
                LONG idx = lb + (LONG)i;
                IUnknown *unk = nullptr;
                if (vt == VT_VARIANT) {
                    auto *v = static_cast<VARIANT *>(tt_heap_alloc(sizeof(VARIANT), true));
                    if (!v) return E_OUTOFMEMORY;
                    refs.hold(v, uia_free_var_box);
                    if (sa_get_elem(sa, &idx, v) == S_OK) {
                        if ((v->vt == VT_UNKNOWN || v->vt == VT_DISPATCH) && v->punkVal && tt::com_addref_safe(v->punkVal)) {
                            unk = v->punkVal;
                            refs.hold(unk, uia_release_com);
                        }
                    }
                    refs.undo(v);
                } else if (vt == VT_UNKNOWN || vt == VT_DISPATCH) {
                    if (sa_get_elem(sa, &idx, &unk) == S_OK && unk)
                        refs.hold(unk, uia_release_com);
                    else
                        unk = nullptr;
                }
                if (unk) {
                    ITextRangeProvider_ *trp = nullptr;
                    if (uia_qi_safe(unk, IID_ITextRangeProvider_, (void **)&trp) == S_OK && trp) {
                        refs.hold(trp, uia_release_com);
                        if (auto *r = ComTextRange::create(trp, is_v8)) ranges->push_back(r);
                        refs.undo(trp);
                    }
                    refs.undo(unk);
                }
            }
        }
        refs.undo(sa);
    }
    IUIAutomationTextRangeArray_ *arr = new (std::nothrow) ComTextRangeArray(std::move(*ranges));
    if (!arr) return E_OUTOFMEMORY;
    ranges->clear();
    if (!uia_poke(out, arr)) { arr->Release(); return E_POINTER; }
    return S_OK;
}

static HRESULT uia_prov_sa_to_elem_array(SAFEARRAY *sa, bool is_v8, IUIAutomationElementArray_ **out)
{
    tt::CallRefs refs;
    if (sa) refs.hold(sa, uia_destroy_sa);
    auto *elems = new (std::nothrow) std::vector<IUIAutomationElement_ *>();
    if (!elems) return E_OUTOFMEMORY;
    refs.hold(elems, uia_drain_com_vec<IUIAutomationElement_>);
    if (sa) {
        VARTYPE vt = VT_EMPTY;
        LONG lb = 0, ub = -1;
        if (sa_get_vartype(sa, &vt) == S_OK && sa_get_lbound(sa, 1, &lb) == S_OK &&
            sa_get_ubound(sa, 1, &ub) == S_OK && ub >= lb) {
            size_t cnt = (size_t)((int64_t)ub - (int64_t)lb + 1);
            for (size_t i = 0; i < cnt; ++i) {
                LONG idx = lb + (LONG)i;
                IUnknown *unk = nullptr;
                if (vt == VT_VARIANT) {
                    auto *v = static_cast<VARIANT *>(tt_heap_alloc(sizeof(VARIANT), true));
                    if (!v) return E_OUTOFMEMORY;
                    refs.hold(v, uia_free_var_box);
                    if (sa_get_elem(sa, &idx, v) == S_OK) {
                        if ((v->vt == VT_UNKNOWN || v->vt == VT_DISPATCH) && v->punkVal && tt::com_addref_safe(v->punkVal)) {
                            unk = v->punkVal;
                            refs.hold(unk, uia_release_com);
                        }
                    }
                    refs.undo(v);
                } else if (vt == VT_UNKNOWN || vt == VT_DISPATCH) {
                    if (sa_get_elem(sa, &idx, &unk) == S_OK && unk)
                        refs.hold(unk, uia_release_com);
                    else
                        unk = nullptr;
                }
                if (unk) {
                    IRawElementProviderSimple_ *rp = nullptr;
                    if (uia_qi_safe(unk, IID_IRawElementProviderSimple_, (void **)&rp) == S_OK && rp) {
                        refs.hold(rp, uia_release_com);
                        if (IUIAutomationElement_ *el = uia_wrap_raw_prov(rp, is_v8)) elems->push_back(el);
                        refs.undo(rp);
                    }
                    refs.undo(unk);
                }
            }
        }
        refs.undo(sa);
    }
    IUIAutomationElementArray_ *arr = uia_make_elem_array(std::move(*elems));
    if (!arr) return E_OUTOFMEMORY;
    elems->clear();
    if (!uia_poke(out, arr)) { arr->Release(); return E_POINTER; }
    return S_OK;
}

/* ---- Client Pattern Wrappers (ctors adopt already-retained provider refs) ---- */

#define UIA_PAT_PROLOG(out, zero_val) \
    if (!(out) || !tt_mem_writable((out), sizeof *(out))) return E_POINTER; \
    *(out) = (zero_val); \
    if (!prov_) return UIA_E_NOTSUPPORTED_;

class ComInvokePattern final : public UiaCom<ComInvokePattern, IUIAutomationInvokePattern_> {
    IInvokeProvider_ *prov_;
public:
    explicit ComInvokePattern(IInvokeProvider_ *p) : prov_(p) {}
    ~ComInvokePattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComInvokePattern, &ComInvokePattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationInvokePattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI Invoke() override { return uia_prov_call(this, prov_, 3, [](auto *p) { return p->Invoke(); }); }
};

class ComDockPattern final : public UiaCom<ComDockPattern, IUIAutomationDockPattern_> {
    IDockProvider_ *prov_;
public:
    explicit ComDockPattern(IDockProvider_ *p) : prov_(p) {}
    ~ComDockPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComDockPattern, &ComDockPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationDockPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI SetDockPosition(int dockPos) override { return uia_prov_call(this, prov_, 3, [&](auto *p) { return p->SetDockPosition(dockPos); }); }
    HRESULT WINAPI get_CurrentDockPosition(int *r) override { UIA_PAT_PROLOG(r, 5); return uia_prov_call(this, prov_, 4, [&](auto *p) { return p->get_DockPosition(r); }); }
    HRESULT WINAPI get_CachedDockPosition(int *r) override { return get_CurrentDockPosition(r); }
};

class ComExpandCollapsePattern final : public UiaCom<ComExpandCollapsePattern, IUIAutomationExpandCollapsePattern_> {
    IExpandCollapseProvider_ *prov_;
public:
    explicit ComExpandCollapsePattern(IExpandCollapseProvider_ *p) : prov_(p) {}
    ~ComExpandCollapsePattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComExpandCollapsePattern, &ComExpandCollapsePattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationExpandCollapsePattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI Expand() override { return uia_prov_call(this, prov_, 3, [](auto *p) { return p->Expand(); }); }
    HRESULT WINAPI Collapse() override { return uia_prov_call(this, prov_, 4, [](auto *p) { return p->Collapse(); }); }
    HRESULT WINAPI get_CurrentExpandCollapseState(int *r) override { UIA_PAT_PROLOG(r, 0); return uia_prov_call(this, prov_, 5, [&](auto *p) { return p->get_ExpandCollapseState(r); }); }
    HRESULT WINAPI get_CachedExpandCollapseState(int *r) override { return get_CurrentExpandCollapseState(r); }
};

class ComGridPattern final : public UiaCom<ComGridPattern, IUIAutomationGridPattern_> {
    IGridProvider_ *prov_;
    bool is_v8_;
public:
    ComGridPattern(IGridProvider_ *p, bool v8) : prov_(p), is_v8_(v8) {}
    ~ComGridPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComGridPattern, &ComGridPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationGridPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI GetItem(int row, int col, IUIAutomationElement_ **el) override
    {
        UIA_PAT_PROLOG(el, nullptr);
        UiaSelfPin<ComGridPattern> self_pin(this);
        IRawElementProviderSimple_ *rp = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 3, [&](auto *p) { return p->GetItem(row, col, &rp); });
        if (hr < 0 || !rp) return hr;
        return uia_wrap_elem_out(rp, is_v8_, el);
    }
    HRESULT WINAPI get_CurrentRowCount(int *r) override { UIA_PAT_PROLOG(r, 0); return uia_prov_call(this, prov_, 4, [&](auto *p) { return p->get_RowCount(r); }); }
    HRESULT WINAPI get_CurrentColumnCount(int *r) override { UIA_PAT_PROLOG(r, 0); return uia_prov_call(this, prov_, 5, [&](auto *p) { return p->get_ColumnCount(r); }); }
    HRESULT WINAPI get_CachedRowCount(int *r) override { return get_CurrentRowCount(r); }
    HRESULT WINAPI get_CachedColumnCount(int *r) override { return get_CurrentColumnCount(r); }
};

class ComGridItemPattern final : public UiaCom<ComGridItemPattern, IUIAutomationGridItemPattern_> {
    IGridItemProvider_ *prov_;
    bool is_v8_;
public:
    ComGridItemPattern(IGridItemProvider_ *p, bool v8) : prov_(p), is_v8_(v8) {}
    ~ComGridItemPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComGridItemPattern, &ComGridItemPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationGridItemPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI get_CurrentContainingGrid(IUIAutomationElement_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        UiaSelfPin<ComGridItemPattern> self_pin(this);
        IRawElementProviderSimple_ *rp = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 7, [&](auto *p) { return p->get_ContainingGrid(&rp); });
        if (hr < 0 || !rp) return hr;
        return uia_wrap_elem_out(rp, is_v8_, r);
    }
    HRESULT WINAPI get_CurrentRow(int *r) override { UIA_PAT_PROLOG(r, 0); return uia_prov_call(this, prov_, 3, [&](auto *p) { return p->get_Row(r); }); }
    HRESULT WINAPI get_CurrentColumn(int *r) override { UIA_PAT_PROLOG(r, 0); return uia_prov_call(this, prov_, 4, [&](auto *p) { return p->get_Column(r); }); }
    HRESULT WINAPI get_CurrentRowSpan(int *r) override { UIA_PAT_PROLOG(r, 1); return uia_prov_call(this, prov_, 5, [&](auto *p) { return p->get_RowSpan(r); }); }
    HRESULT WINAPI get_CurrentColumnSpan(int *r) override { UIA_PAT_PROLOG(r, 1); return uia_prov_call(this, prov_, 6, [&](auto *p) { return p->get_ColumnSpan(r); }); }
    HRESULT WINAPI get_CachedContainingGrid(IUIAutomationElement_ **r) override { return get_CurrentContainingGrid(r); }
    HRESULT WINAPI get_CachedRow(int *r) override { return get_CurrentRow(r); }
    HRESULT WINAPI get_CachedColumn(int *r) override { return get_CurrentColumn(r); }
    HRESULT WINAPI get_CachedRowSpan(int *r) override { return get_CurrentRowSpan(r); }
    HRESULT WINAPI get_CachedColumnSpan(int *r) override { return get_CurrentColumnSpan(r); }
};

class ComMultipleViewPattern final : public UiaCom<ComMultipleViewPattern, IUIAutomationMultipleViewPattern_> {
    IMultipleViewProvider_ *prov_;
public:
    explicit ComMultipleViewPattern(IMultipleViewProvider_ *p) : prov_(p) {}
    ~ComMultipleViewPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComMultipleViewPattern, &ComMultipleViewPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationMultipleViewPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI GetViewName(int view, BSTR *name) override { UIA_PAT_PROLOG(name, nullptr); return uia_prov_call(this, prov_, 3, [&](auto *p) { return p->GetViewName(view, name); }); }
    HRESULT WINAPI SetCurrentView(int view) override { return uia_prov_call(this, prov_, 4, [&](auto *p) { return p->SetCurrentView(view); }); }
    HRESULT WINAPI get_CurrentCurrentView(int *r) override { UIA_PAT_PROLOG(r, 0); return uia_prov_call(this, prov_, 5, [&](auto *p) { return p->get_CurrentView(r); }); }
    HRESULT WINAPI GetCurrentSupportedViews(SAFEARRAY **r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 6, [&](auto *p) { return p->GetSupportedViews(r); }); }
    HRESULT WINAPI get_CachedCurrentView(int *r) override { return get_CurrentCurrentView(r); }
    HRESULT WINAPI GetCachedSupportedViews(SAFEARRAY **r) override { return GetCurrentSupportedViews(r); }
};

class ComObjectModelPattern final : public UiaCom<ComObjectModelPattern, IUIAutomationObjectModelPattern_> {
    IObjectModelProvider_ *prov_;
public:
    explicit ComObjectModelPattern(IObjectModelProvider_ *p) : prov_(p) {}
    ~ComObjectModelPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComObjectModelPattern, &ComObjectModelPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationObjectModelPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI GetUnderlyingObjectModel(IUnknown **r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 3, [&](auto *p) { return p->GetUnderlyingObjectModel(r); }); }
};

class ComRangeValuePattern final : public UiaCom<ComRangeValuePattern, IUIAutomationRangeValuePattern_> {
    IRangeValueProvider_ *prov_;
public:
    explicit ComRangeValuePattern(IRangeValueProvider_ *p) : prov_(p) {}
    ~ComRangeValuePattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComRangeValuePattern, &ComRangeValuePattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationRangeValuePattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI SetValue(double val) override { return uia_prov_call(this, prov_, 3, [&](auto *p) { return p->SetValue(val); }); }
    HRESULT WINAPI get_CurrentValue(double *r) override { UIA_PAT_PROLOG(r, 0.0); return uia_prov_call(this, prov_, 4, [&](auto *p) { return p->get_Value(r); }); }
    HRESULT WINAPI get_CurrentIsReadOnly(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return uia_prov_call(this, prov_, 5, [&](auto *p) { return p->get_IsReadOnly(r); }); }
    HRESULT WINAPI get_CurrentMaximum(double *r) override { UIA_PAT_PROLOG(r, 0.0); return uia_prov_call(this, prov_, 6, [&](auto *p) { return p->get_Maximum(r); }); }
    HRESULT WINAPI get_CurrentMinimum(double *r) override { UIA_PAT_PROLOG(r, 0.0); return uia_prov_call(this, prov_, 7, [&](auto *p) { return p->get_Minimum(r); }); }
    HRESULT WINAPI get_CurrentLargeChange(double *r) override { UIA_PAT_PROLOG(r, 0.0); return uia_prov_call(this, prov_, 8, [&](auto *p) { return p->get_LargeChange(r); }); }
    HRESULT WINAPI get_CurrentSmallChange(double *r) override { UIA_PAT_PROLOG(r, 0.0); return uia_prov_call(this, prov_, 9, [&](auto *p) { return p->get_SmallChange(r); }); }
    HRESULT WINAPI get_CachedValue(double *r) override { return get_CurrentValue(r); }
    HRESULT WINAPI get_CachedIsReadOnly(BOOL *r) override { return get_CurrentIsReadOnly(r); }
    HRESULT WINAPI get_CachedMaximum(double *r) override { return get_CurrentMaximum(r); }
    HRESULT WINAPI get_CachedMinimum(double *r) override { return get_CurrentMinimum(r); }
    HRESULT WINAPI get_CachedLargeChange(double *r) override { return get_CurrentLargeChange(r); }
    HRESULT WINAPI get_CachedSmallChange(double *r) override { return get_CurrentSmallChange(r); }
};

class ComScrollPattern final : public UiaCom<ComScrollPattern, IUIAutomationScrollPattern_> {
    IScrollProvider_ *prov_;
public:
    explicit ComScrollPattern(IScrollProvider_ *p) : prov_(p) {}
    ~ComScrollPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComScrollPattern, &ComScrollPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationScrollPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI Scroll(int h, int v) override { return uia_prov_call(this, prov_, 3, [&](auto *p) { return p->Scroll(h, v); }); }
    HRESULT WINAPI SetScrollPercent(double h, double v) override { return uia_prov_call(this, prov_, 4, [&](auto *p) { return p->SetScrollPercent(h, v); }); }
    HRESULT WINAPI get_CurrentHorizontalScrollPercent(double *r) override { UIA_PAT_PROLOG(r, -1.0); return uia_prov_call(this, prov_, 5, [&](auto *p) { return p->get_HorizontalScrollPercent(r); }); }
    HRESULT WINAPI get_CurrentVerticalScrollPercent(double *r) override { UIA_PAT_PROLOG(r, -1.0); return uia_prov_call(this, prov_, 6, [&](auto *p) { return p->get_VerticalScrollPercent(r); }); }
    HRESULT WINAPI get_CurrentHorizontalViewSize(double *r) override { UIA_PAT_PROLOG(r, 100.0); return uia_prov_call(this, prov_, 7, [&](auto *p) { return p->get_HorizontalViewSize(r); }); }
    HRESULT WINAPI get_CurrentVerticalViewSize(double *r) override { UIA_PAT_PROLOG(r, 100.0); return uia_prov_call(this, prov_, 8, [&](auto *p) { return p->get_VerticalViewSize(r); }); }
    HRESULT WINAPI get_CurrentHorizontallyScrollable(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return uia_prov_call(this, prov_, 9, [&](auto *p) { return p->get_HorizontallyScrollable(r); }); }
    HRESULT WINAPI get_CurrentVerticallyScrollable(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return uia_prov_call(this, prov_, 10, [&](auto *p) { return p->get_VerticallyScrollable(r); }); }
    HRESULT WINAPI get_CachedHorizontalScrollPercent(double *r) override { return get_CurrentHorizontalScrollPercent(r); }
    HRESULT WINAPI get_CachedVerticalScrollPercent(double *r) override { return get_CurrentVerticalScrollPercent(r); }
    HRESULT WINAPI get_CachedHorizontalViewSize(double *r) override { return get_CurrentHorizontalViewSize(r); }
    HRESULT WINAPI get_CachedVerticalViewSize(double *r) override { return get_CurrentVerticalViewSize(r); }
    HRESULT WINAPI get_CachedHorizontallyScrollable(BOOL *r) override { return get_CurrentHorizontallyScrollable(r); }
    HRESULT WINAPI get_CachedVerticallyScrollable(BOOL *r) override { return get_CurrentVerticallyScrollable(r); }
};

class ComScrollItemPattern final : public UiaCom<ComScrollItemPattern, IUIAutomationScrollItemPattern_> {
    IScrollItemProvider_ *prov_;
public:
    explicit ComScrollItemPattern(IScrollItemProvider_ *p) : prov_(p) {}
    ~ComScrollItemPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComScrollItemPattern, &ComScrollItemPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationScrollItemPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI ScrollIntoView() override { return uia_prov_call(this, prov_, 3, [](auto *p) { return p->ScrollIntoView(); }); }
};

class ComSelectionPattern final : public UiaCom<ComSelectionPattern, IUIAutomationSelectionPattern_> {
    ISelectionProvider_ *prov_;
    bool is_v8_;
public:
    ComSelectionPattern(ISelectionProvider_ *p, bool v8) : prov_(p), is_v8_(v8) {}
    ~ComSelectionPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComSelectionPattern, &ComSelectionPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationSelectionPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI GetCurrentSelection(IUIAutomationElementArray_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        UiaSelfPin<ComSelectionPattern> self_pin(this);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 3, [&](auto *p) { return p->GetSelection(&sa); });
        if (hr < 0) return hr;
        return uia_prov_sa_to_elem_array(sa, is_v8_, r);
    }
    HRESULT WINAPI get_CurrentCanSelectMultiple(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return uia_prov_call(this, prov_, 4, [&](auto *p) { return p->get_CanSelectMultiple(r); }); }
    HRESULT WINAPI get_CurrentIsSelectionRequired(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return uia_prov_call(this, prov_, 5, [&](auto *p) { return p->get_IsSelectionRequired(r); }); }
    HRESULT WINAPI GetCachedSelection(IUIAutomationElementArray_ **r) override { return GetCurrentSelection(r); }
    HRESULT WINAPI get_CachedCanSelectMultiple(BOOL *r) override { return get_CurrentCanSelectMultiple(r); }
    HRESULT WINAPI get_CachedIsSelectionRequired(BOOL *r) override { return get_CurrentIsSelectionRequired(r); }
};

class ComSelectionItemPattern final : public UiaCom<ComSelectionItemPattern, IUIAutomationSelectionItemPattern_> {
    ISelectionItemProvider_ *prov_;
    bool is_v8_;
public:
    ComSelectionItemPattern(ISelectionItemProvider_ *p, bool v8) : prov_(p), is_v8_(v8) {}
    ~ComSelectionItemPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComSelectionItemPattern, &ComSelectionItemPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationSelectionItemPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI Select() override { return uia_prov_call(this, prov_, 3, [](auto *p) { return p->Select(); }); }
    HRESULT WINAPI AddToSelection() override { return uia_prov_call(this, prov_, 4, [](auto *p) { return p->AddToSelection(); }); }
    HRESULT WINAPI RemoveFromSelection() override { return uia_prov_call(this, prov_, 5, [](auto *p) { return p->RemoveFromSelection(); }); }
    HRESULT WINAPI get_CurrentIsSelected(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return uia_prov_call(this, prov_, 6, [&](auto *p) { return p->get_IsSelected(r); }); }
    HRESULT WINAPI get_CurrentSelectionContainer(IUIAutomationElement_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        UiaSelfPin<ComSelectionItemPattern> self_pin(this);
        IRawElementProviderSimple_ *rp = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 7, [&](auto *p) { return p->get_SelectionContainer(&rp); });
        if (hr < 0 || !rp) return hr;
        return uia_wrap_elem_out(rp, is_v8_, r);
    }
    HRESULT WINAPI get_CachedIsSelected(BOOL *r) override { return get_CurrentIsSelected(r); }
    HRESULT WINAPI get_CachedSelectionContainer(IUIAutomationElement_ **r) override { return get_CurrentSelectionContainer(r); }
};

class ComSynchronizedInputPattern final : public UiaCom<ComSynchronizedInputPattern, IUIAutomationSynchronizedInputPattern_> {
    ISynchronizedInputProvider_ *prov_;
public:
    explicit ComSynchronizedInputPattern(ISynchronizedInputProvider_ *p) : prov_(p) {}
    ~ComSynchronizedInputPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComSynchronizedInputPattern, &ComSynchronizedInputPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationSynchronizedInputPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI StartListening(int inputType) override { return uia_prov_call(this, prov_, 3, [&](auto *p) { return p->StartListening(inputType); }); }
    HRESULT WINAPI Cancel() override { return uia_prov_call(this, prov_, 4, [](auto *p) { return p->Cancel(); }); }
};

class ComTablePattern final : public UiaCom<ComTablePattern, IUIAutomationTablePattern_> {
    ITableProvider_ *prov_;
    bool is_v8_;
public:
    ComTablePattern(ITableProvider_ *p, bool v8) : prov_(p), is_v8_(v8) {}
    ~ComTablePattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComTablePattern, &ComTablePattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationTablePattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI GetCurrentRowHeaders(IUIAutomationElementArray_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        UiaSelfPin<ComTablePattern> self_pin(this);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 3, [&](auto *p) { return p->GetRowHeaders(&sa); });
        if (hr < 0) return hr;
        return uia_prov_sa_to_elem_array(sa, is_v8_, r);
    }
    HRESULT WINAPI GetCurrentColumnHeaders(IUIAutomationElementArray_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        UiaSelfPin<ComTablePattern> self_pin(this);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 4, [&](auto *p) { return p->GetColumnHeaders(&sa); });
        if (hr < 0) return hr;
        return uia_prov_sa_to_elem_array(sa, is_v8_, r);
    }
    HRESULT WINAPI get_CurrentRowOrColumnMajor(int *r) override { UIA_PAT_PROLOG(r, 2); return uia_prov_call(this, prov_, 5, [&](auto *p) { return p->get_RowOrColumnMajor(r); }); }
    HRESULT WINAPI GetCachedRowHeaders(IUIAutomationElementArray_ **r) override { return GetCurrentRowHeaders(r); }
    HRESULT WINAPI GetCachedColumnHeaders(IUIAutomationElementArray_ **r) override { return GetCurrentColumnHeaders(r); }
    HRESULT WINAPI get_CachedRowOrColumnMajor(int *r) override { return get_CurrentRowOrColumnMajor(r); }
};

class ComTableItemPattern final : public UiaCom<ComTableItemPattern, IUIAutomationTableItemPattern_> {
    ITableItemProvider_ *prov_;
    bool is_v8_;
public:
    ComTableItemPattern(ITableItemProvider_ *p, bool v8) : prov_(p), is_v8_(v8) {}
    ~ComTableItemPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComTableItemPattern, &ComTableItemPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationTableItemPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI GetCurrentRowHeaderItems(IUIAutomationElementArray_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        UiaSelfPin<ComTableItemPattern> self_pin(this);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 3, [&](auto *p) { return p->GetRowHeaderItems(&sa); });
        if (hr < 0) return hr;
        return uia_prov_sa_to_elem_array(sa, is_v8_, r);
    }
    HRESULT WINAPI GetCurrentColumnHeaderItems(IUIAutomationElementArray_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        UiaSelfPin<ComTableItemPattern> self_pin(this);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 4, [&](auto *p) { return p->GetColumnHeaderItems(&sa); });
        if (hr < 0) return hr;
        return uia_prov_sa_to_elem_array(sa, is_v8_, r);
    }
    HRESULT WINAPI GetCachedRowHeaderItems(IUIAutomationElementArray_ **r) override { return GetCurrentRowHeaderItems(r); }
    HRESULT WINAPI GetCachedColumnHeaderItems(IUIAutomationElementArray_ **r) override { return GetCurrentColumnHeaderItems(r); }
};

class ComTogglePattern final : public UiaCom<ComTogglePattern, IUIAutomationTogglePattern_> {
    IToggleProvider_ *prov_;
public:
    explicit ComTogglePattern(IToggleProvider_ *p) : prov_(p) {}
    ~ComTogglePattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComTogglePattern, &ComTogglePattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationTogglePattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI Toggle() override { return uia_prov_call(this, prov_, 3, [](auto *p) { return p->Toggle(); }); }
    HRESULT WINAPI get_CurrentToggleState(int *r) override { UIA_PAT_PROLOG(r, 0); return uia_prov_call(this, prov_, 4, [&](auto *p) { return p->get_ToggleState(r); }); }
    HRESULT WINAPI get_CachedToggleState(int *r) override { return get_CurrentToggleState(r); }
};

class ComTransformPattern final : public UiaCom<ComTransformPattern, IUIAutomationTransformPattern2_> {
    ITransformProvider_ *prov_ = nullptr;
    ITransformProvider2_ *prov2_ = nullptr;
    bool expose_v2_ = false;
public:
    ComTransformPattern(ITransformProvider_ *p, ITransformProvider2_ *p2, bool v2)
        : prov_(p), prov2_(p2), expose_v2_(v2 || p2 != nullptr) {}
    ~ComTransformPattern() = default;
    static void destroy(void *p) { uia_destroy_pat2<ComTransformPattern, &ComTransformPattern::prov_, &ComTransformPattern::prov2_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = expose_v2_
            ? qi(iid, out, { &IID_IUIAutomationTransformPattern_, &IID_IUIAutomationTransformPattern2_ })
            : qi(iid, out, { &IID_IUIAutomationTransformPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI Move(double x, double y) override { return uia_prov_call(this, prov_, 3, [&](auto *p) { return p->Move(x, y); }); }
    HRESULT WINAPI Resize(double w, double h) override { return uia_prov_call(this, prov_, 4, [&](auto *p) { return p->Resize(w, h); }); }
    HRESULT WINAPI Rotate(double deg) override { return uia_prov_call(this, prov_, 5, [&](auto *p) { return p->Rotate(deg); }); }
    HRESULT WINAPI get_CurrentCanMove(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return uia_prov_call(this, prov_, 6, [&](auto *p) { return p->get_CanMove(r); }); }
    HRESULT WINAPI get_CurrentCanResize(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return uia_prov_call(this, prov_, 7, [&](auto *p) { return p->get_CanResize(r); }); }
    HRESULT WINAPI get_CurrentCanRotate(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return uia_prov_call(this, prov_, 8, [&](auto *p) { return p->get_CanRotate(r); }); }
    HRESULT WINAPI get_CachedCanMove(BOOL *r) override { return get_CurrentCanMove(r); }
    HRESULT WINAPI get_CachedCanResize(BOOL *r) override { return get_CurrentCanResize(r); }
    HRESULT WINAPI get_CachedCanRotate(BOOL *r) override { return get_CurrentCanRotate(r); }
    /* IUIAutomationTransformPattern2 */
    HRESULT WINAPI Zoom(double z) override { return uia_prov_call(this, prov2_, 9, [&](auto *p) { return p->Zoom(z); }); }
    HRESULT WINAPI ZoomByUnit(int u) override { return uia_prov_call(this, prov2_, 14, [&](auto *p) { return p->ZoomByUnit(u); }); }
    HRESULT WINAPI get_CurrentCanZoom(BOOL *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof *r)) return E_POINTER;
        *r = FALSE;
        return uia_prov_call(this, prov2_, 10, [&](auto *p) { return p->get_CanZoom(r); });
    }
    HRESULT WINAPI get_CachedCanZoom(BOOL *r) override { return get_CurrentCanZoom(r); }
    HRESULT WINAPI get_CurrentZoomLevel(double *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof *r)) return E_POINTER;
        *r = 1.0;
        return uia_prov_call(this, prov2_, 11, [&](auto *p) { return p->get_ZoomLevel(r); });
    }
    HRESULT WINAPI get_CachedZoomLevel(double *r) override { return get_CurrentZoomLevel(r); }
    HRESULT WINAPI get_CurrentZoomMinimum(double *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof *r)) return E_POINTER;
        *r = 1.0;
        return uia_prov_call(this, prov2_, 12, [&](auto *p) { return p->get_ZoomMinimum(r); });
    }
    HRESULT WINAPI get_CachedZoomMinimum(double *r) override { return get_CurrentZoomMinimum(r); }
    HRESULT WINAPI get_CurrentZoomMaximum(double *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof *r)) return E_POINTER;
        *r = 1.0;
        return uia_prov_call(this, prov2_, 13, [&](auto *p) { return p->get_ZoomMaximum(r); });
    }
    HRESULT WINAPI get_CachedZoomMaximum(double *r) override { return get_CurrentZoomMaximum(r); }
};

class ComValuePattern final : public UiaCom<ComValuePattern, IUIAutomationValuePattern_> {
    IValueProvider_ *prov_;
public:
    explicit ComValuePattern(IValueProvider_ *p) : prov_(p) {}
    ~ComValuePattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComValuePattern, &ComValuePattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationValuePattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI SetValue(BSTR val) override
    {
        if (val && !tt_mem_readable(val, sizeof(WCHAR))) return E_INVALIDARG;
        return uia_prov_call(this, prov_, 3, [&](auto *p) { return p->SetValue(val); });
    }
    HRESULT WINAPI get_CurrentValue(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 4, [&](auto *p) { return p->get_Value(r); }); }
    HRESULT WINAPI get_CurrentIsReadOnly(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return uia_prov_call(this, prov_, 5, [&](auto *p) { return p->get_IsReadOnly(r); }); }
    HRESULT WINAPI get_CachedValue(BSTR *r) override { return get_CurrentValue(r); }
    HRESULT WINAPI get_CachedIsReadOnly(BOOL *r) override { return get_CurrentIsReadOnly(r); }
};

class ComWindowPattern final : public UiaCom<ComWindowPattern, IUIAutomationWindowPattern_> {
    IWindowProvider_ *prov_;
public:
    explicit ComWindowPattern(IWindowProvider_ *p) : prov_(p) {}
    ~ComWindowPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComWindowPattern, &ComWindowPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationWindowPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI Close() override { return uia_prov_call(this, prov_, 4, [](auto *p) { return p->Close(); }); }
    HRESULT WINAPI WaitForInputIdle(int ms, BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return uia_prov_call(this, prov_, 5, [&](auto *p) { return p->WaitForInputIdle(ms, r); }); }
    HRESULT WINAPI SetWindowVisualState(int st) override { return uia_prov_call(this, prov_, 3, [&](auto *p) { return p->SetVisualState(st); }); }
    HRESULT WINAPI get_CurrentCanMaximize(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return uia_prov_call(this, prov_, 6, [&](auto *p) { return p->get_CanMaximize(r); }); }
    HRESULT WINAPI get_CurrentCanMinimize(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return uia_prov_call(this, prov_, 7, [&](auto *p) { return p->get_CanMinimize(r); }); }
    HRESULT WINAPI get_CurrentIsModal(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return uia_prov_call(this, prov_, 8, [&](auto *p) { return p->get_IsModal(r); }); }
    HRESULT WINAPI get_CurrentIsTopmost(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return uia_prov_call(this, prov_, 11, [&](auto *p) { return p->get_IsTopmost(r); }); }
    HRESULT WINAPI get_CurrentWindowVisualState(int *r) override { UIA_PAT_PROLOG(r, 0); return uia_prov_call(this, prov_, 9, [&](auto *p) { return p->get_WindowVisualState(r); }); }
    HRESULT WINAPI get_CurrentWindowInteractionState(int *r) override { UIA_PAT_PROLOG(r, 0); return uia_prov_call(this, prov_, 10, [&](auto *p) { return p->get_WindowInteractionState(r); }); }
    HRESULT WINAPI get_CachedCanMaximize(BOOL *r) override { return get_CurrentCanMaximize(r); }
    HRESULT WINAPI get_CachedCanMinimize(BOOL *r) override { return get_CurrentCanMinimize(r); }
    HRESULT WINAPI get_CachedIsModal(BOOL *r) override { return get_CurrentIsModal(r); }
    HRESULT WINAPI get_CachedIsTopmost(BOOL *r) override { return get_CurrentIsTopmost(r); }
    HRESULT WINAPI get_CachedWindowVisualState(int *r) override { return get_CurrentWindowVisualState(r); }
    HRESULT WINAPI get_CachedWindowInteractionState(int *r) override { return get_CurrentWindowInteractionState(r); }
};

class ComTextPattern final : public UiaCom<ComTextPattern, IUIAutomationTextPattern2_> {
    ITextProvider_ *prov_ = nullptr;
    ITextProvider2_ *prov2_ = nullptr;
    bool expose_v2_ = false;
    bool is_v8_ = false;
public:
    ComTextPattern(ITextProvider_ *p, ITextProvider2_ *p2, bool v2, bool is_v8)
        : prov_(p), prov2_(p2), expose_v2_(v2 || p2 != nullptr), is_v8_(is_v8) {}
    ~ComTextPattern() = default;
    static void destroy(void *p) { uia_destroy_pat2<ComTextPattern, &ComTextPattern::prov_, &ComTextPattern::prov2_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = expose_v2_
            ? qi(iid, out, { &IID_IUIAutomationTextPattern_, &IID_IUIAutomationTextPattern2_ })
            : qi(iid, out, { &IID_IUIAutomationTextPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI RangeFromPoint(POINT pt, IUIAutomationTextRange_ **range) override
    {
        UIA_PAT_PROLOG(range, nullptr);
        UiaSelfPin<ComTextPattern> self_pin(this);
        ITextRangeProvider_ *trp = nullptr;
        UiaPoint_ up = { (double)pt.x, (double)pt.y };
        HRESULT hr = uia_prov_call(this, prov_, 6, [&](auto *p) { return p->RangeFromPoint(up, &trp); });
        if (hr < 0 || !trp) return hr;
        return uia_wrap_tr_out(trp, is_v8_, range);
    }
    HRESULT WINAPI RangeFromChild(IUIAutomationElement_ *child, IUIAutomationTextRange_ **range) override
    {
        UIA_PAT_PROLOG(range, nullptr);
        UiaSelfPin<ComTextPattern> self_pin(this);
        IRawElementProviderSimple_ *cp = child ? uia_extract_raw_prov(child) : nullptr;
        if (child && !cp) return E_INVALIDARG;
        tt::CallRefs refs;
        if (cp) refs.hold(cp, uia_release_com);
        ITextRangeProvider_ *trp = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 5, [&](auto *p) { return p->RangeFromChild(cp, &trp); });
        if (cp) refs.undo(cp);
        if (hr < 0 || !trp) return hr;
        return uia_wrap_tr_out(trp, is_v8_, range);
    }
    HRESULT WINAPI GetSelection(IUIAutomationTextRangeArray_ **ranges) override
    {
        UIA_PAT_PROLOG(ranges, nullptr);
        UiaSelfPin<ComTextPattern> self_pin(this);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 3, [&](auto *p) { return p->GetSelection(&sa); });
        if (hr < 0) return hr;
        return uia_prov_sa_to_tr_array(sa, is_v8_, ranges);
    }
    HRESULT WINAPI GetVisibleRanges(IUIAutomationTextRangeArray_ **ranges) override
    {
        UIA_PAT_PROLOG(ranges, nullptr);
        UiaSelfPin<ComTextPattern> self_pin(this);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 4, [&](auto *p) { return p->GetVisibleRanges(&sa); });
        if (hr < 0) return hr;
        return uia_prov_sa_to_tr_array(sa, is_v8_, ranges);
    }
    HRESULT WINAPI get_DocumentRange(IUIAutomationTextRange_ **range) override
    {
        UIA_PAT_PROLOG(range, nullptr);
        UiaSelfPin<ComTextPattern> self_pin(this);
        ITextRangeProvider_ *trp = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 7, [&](auto *p) { return p->get_DocumentRange(&trp); });
        if (hr < 0 || !trp) return hr;
        return uia_wrap_tr_out(trp, is_v8_, range);
    }
    HRESULT WINAPI get_SupportedTextSelection(int *r) override
    {
        UIA_PAT_PROLOG(r, 0);
        return uia_prov_call(this, prov_, 8, [&](auto *p) { return p->get_SupportedTextSelection(r); });
    }
    /* IUIAutomationTextPattern2 */
    HRESULT WINAPI RangeFromAnnotation(IUIAutomationElement_ *annotation, IUIAutomationTextRange_ **range) override
    {
        if (!range || !tt_mem_writable(range, sizeof *range)) return E_POINTER;
        *range = nullptr;
        if (!prov2_) return UIA_E_NOTSUPPORTED_;
        UiaSelfPin<ComTextPattern> self_pin(this);
        IRawElementProviderSimple_ *ap = annotation ? uia_extract_raw_prov(annotation) : nullptr;
        if (annotation && !ap) return E_INVALIDARG;
        tt::CallRefs refs;
        if (ap) refs.hold(ap, uia_release_com);
        ITextRangeProvider_ *trp = nullptr;
        HRESULT hr = uia_prov_call(this, prov2_, 9, [&](auto *p) { return p->RangeFromAnnotation(ap, &trp); });
        if (ap) refs.undo(ap);
        if (hr < 0 || !trp) return hr;
        return uia_wrap_tr_out(trp, is_v8_, range);
    }
    HRESULT WINAPI GetCaretRange(BOOL *isActive, IUIAutomationTextRange_ **range) override
    {
        if (isActive && tt_mem_writable(isActive, sizeof *isActive)) *isActive = FALSE;
        if (range && tt_mem_writable(range, sizeof *range)) *range = nullptr;
        if (!isActive || !range || !tt_mem_writable(isActive, sizeof *isActive) || !tt_mem_writable(range, sizeof *range))
            return E_POINTER;
        if (!prov2_) return UIA_E_NOTSUPPORTED_;
        UiaSelfPin<ComTextPattern> self_pin(this);
        ITextRangeProvider_ *trp = nullptr;
        HRESULT hr = uia_prov_call(this, prov2_, 10, [&](auto *p) { return p->GetCaretRange(isActive, &trp); });
        if (hr < 0 || !trp) return hr;
        return uia_wrap_tr_out(trp, is_v8_, range);
    }
};

class ComTextEditPattern final : public UiaCom<ComTextEditPattern, IUIAutomationTextEditPattern_> {
    ITextEditProvider_ *prov_;
    bool is_v8_;
public:
    ComTextEditPattern(ITextEditProvider_ *p, bool v8) : prov_(p), is_v8_(v8) {}
    ~ComTextEditPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComTextEditPattern, &ComTextEditPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationTextPattern_, &IID_IUIAutomationTextEditPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI RangeFromPoint(POINT pt, IUIAutomationTextRange_ **range) override
    {
        UIA_PAT_PROLOG(range, nullptr);
        UiaSelfPin<ComTextEditPattern> self_pin(this);
        ITextRangeProvider_ *trp = nullptr;
        UiaPoint_ up = { (double)pt.x, (double)pt.y };
        HRESULT hr = uia_prov_call(this, prov_, 6, [&](auto *p) { return p->RangeFromPoint(up, &trp); });
        if (hr < 0 || !trp) return hr;
        return uia_wrap_tr_out(trp, is_v8_, range);
    }
    HRESULT WINAPI RangeFromChild(IUIAutomationElement_ *child, IUIAutomationTextRange_ **range) override
    {
        UIA_PAT_PROLOG(range, nullptr);
        UiaSelfPin<ComTextEditPattern> self_pin(this);
        IRawElementProviderSimple_ *cp = child ? uia_extract_raw_prov(child) : nullptr;
        if (child && !cp) return E_INVALIDARG;
        tt::CallRefs refs;
        if (cp) refs.hold(cp, uia_release_com);
        ITextRangeProvider_ *trp = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 5, [&](auto *p) { return p->RangeFromChild(cp, &trp); });
        if (cp) refs.undo(cp);
        if (hr < 0 || !trp) return hr;
        return uia_wrap_tr_out(trp, is_v8_, range);
    }
    HRESULT WINAPI GetSelection(IUIAutomationTextRangeArray_ **ranges) override
    {
        UIA_PAT_PROLOG(ranges, nullptr);
        UiaSelfPin<ComTextEditPattern> self_pin(this);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 3, [&](auto *p) { return p->GetSelection(&sa); });
        if (hr < 0) return hr;
        return uia_prov_sa_to_tr_array(sa, is_v8_, ranges);
    }
    HRESULT WINAPI GetVisibleRanges(IUIAutomationTextRangeArray_ **ranges) override
    {
        UIA_PAT_PROLOG(ranges, nullptr);
        UiaSelfPin<ComTextEditPattern> self_pin(this);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 4, [&](auto *p) { return p->GetVisibleRanges(&sa); });
        if (hr < 0) return hr;
        return uia_prov_sa_to_tr_array(sa, is_v8_, ranges);
    }
    HRESULT WINAPI get_DocumentRange(IUIAutomationTextRange_ **range) override
    {
        UIA_PAT_PROLOG(range, nullptr);
        UiaSelfPin<ComTextEditPattern> self_pin(this);
        ITextRangeProvider_ *trp = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 7, [&](auto *p) { return p->get_DocumentRange(&trp); });
        if (hr < 0 || !trp) return hr;
        return uia_wrap_tr_out(trp, is_v8_, range);
    }
    HRESULT WINAPI get_SupportedTextSelection(int *r) override { UIA_PAT_PROLOG(r, 0); return uia_prov_call(this, prov_, 8, [&](auto *p) { return p->get_SupportedTextSelection(r); }); }
    HRESULT WINAPI GetActiveComposition(IUIAutomationTextRange_ **range) override
    {
        UIA_PAT_PROLOG(range, nullptr);
        UiaSelfPin<ComTextEditPattern> self_pin(this);
        ITextRangeProvider_ *trp = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 9, [&](auto *p) { return p->GetActiveComposition(&trp); });
        if (hr < 0 || !trp) return hr;
        return uia_wrap_tr_out(trp, is_v8_, range);
    }
    HRESULT WINAPI GetConversionTarget(IUIAutomationTextRange_ **range) override
    {
        UIA_PAT_PROLOG(range, nullptr);
        UiaSelfPin<ComTextEditPattern> self_pin(this);
        ITextRangeProvider_ *trp = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 10, [&](auto *p) { return p->GetConversionTarget(&trp); });
        if (hr < 0 || !trp) return hr;
        return uia_wrap_tr_out(trp, is_v8_, range);
    }
};

class ComCustomNavigationPattern final : public UiaCom<ComCustomNavigationPattern, IUIAutomationCustomNavigationPattern_> {
    ICustomNavigationProvider_ *prov_;
    bool is_v8_;
public:
    ComCustomNavigationPattern(ICustomNavigationProvider_ *p, bool v8) : prov_(p), is_v8_(v8) {}
    ~ComCustomNavigationPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComCustomNavigationPattern, &ComCustomNavigationPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationCustomNavigationPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI Navigate(int dir, IUIAutomationElement_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        UiaSelfPin<ComCustomNavigationPattern> self_pin(this);
        IRawElementProviderSimple_ *rp = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 3, [&](auto *p) { return p->Navigate(dir, &rp); });
        if (hr < 0 || !rp) return hr;
        return uia_wrap_elem_out(rp, is_v8_, r);
    }
};

class ComLegacyIAccessiblePattern final : public UiaCom<ComLegacyIAccessiblePattern, IUIAutomationLegacyIAccessiblePattern_> {
    ILegacyIAccessibleProvider_ *prov_;
    bool is_v8_;
public:
    ComLegacyIAccessiblePattern(ILegacyIAccessibleProvider_ *p, bool v8) : prov_(p), is_v8_(v8) {}
    ~ComLegacyIAccessiblePattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComLegacyIAccessiblePattern, &ComLegacyIAccessiblePattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationLegacyIAccessiblePattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI Select(LONG flagsSelect) override { return uia_prov_call(this, prov_, 3, [&](auto *p) { return p->Select(flagsSelect); }); }
    HRESULT WINAPI DoDefaultAction() override { return uia_prov_call(this, prov_, 4, [](auto *p) { return p->DoDefaultAction(); }); }
    HRESULT WINAPI SetValue(const WCHAR *szValue) override
    {
        if (szValue && !tt_mem_readable(szValue, sizeof(WCHAR))) return E_INVALIDARG;
        return uia_prov_call(this, prov_, 5, [&](auto *p) { return p->SetValue(szValue); });
    }
    HRESULT WINAPI get_CurrentChildId(int *r) override { UIA_PAT_PROLOG(r, 0); return uia_prov_call(this, prov_, 7, [&](auto *p) { return p->get_ChildId(r); }); }
    HRESULT WINAPI get_CurrentName(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 8, [&](auto *p) { return p->get_Name(r); }); }
    HRESULT WINAPI get_CurrentValue(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 9, [&](auto *p) { return p->get_Value(r); }); }
    HRESULT WINAPI get_CurrentDescription(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 10, [&](auto *p) { return p->get_Description(r); }); }
    HRESULT WINAPI get_CurrentRole(DWORD *r) override { UIA_PAT_PROLOG(r, 0); return uia_prov_call(this, prov_, 11, [&](auto *p) { return p->get_Role(r); }); }
    HRESULT WINAPI get_CurrentState(DWORD *r) override { UIA_PAT_PROLOG(r, 0); return uia_prov_call(this, prov_, 12, [&](auto *p) { return p->get_State(r); }); }
    HRESULT WINAPI get_CurrentHelp(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 13, [&](auto *p) { return p->get_Help(r); }); }
    HRESULT WINAPI get_CurrentKeyboardShortcut(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 14, [&](auto *p) { return p->get_KeyboardShortcut(r); }); }
    HRESULT WINAPI GetCurrentSelection(IUIAutomationElementArray_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        UiaSelfPin<ComLegacyIAccessiblePattern> self_pin(this);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 15, [&](auto *p) { return p->GetSelection(&sa); });
        if (hr < 0) return hr;
        return uia_prov_sa_to_elem_array(sa, is_v8_, r);
    }
    HRESULT WINAPI get_CurrentDefaultAction(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 16, [&](auto *p) { return p->get_DefaultAction(r); }); }
    HRESULT WINAPI get_CachedChildId(int *r) override { return get_CurrentChildId(r); }
    HRESULT WINAPI get_CachedName(BSTR *r) override { return get_CurrentName(r); }
    HRESULT WINAPI get_CachedValue(BSTR *r) override { return get_CurrentValue(r); }
    HRESULT WINAPI get_CachedDescription(BSTR *r) override { return get_CurrentDescription(r); }
    HRESULT WINAPI get_CachedRole(DWORD *r) override { return get_CurrentRole(r); }
    HRESULT WINAPI get_CachedState(DWORD *r) override { return get_CurrentState(r); }
    HRESULT WINAPI get_CachedHelp(BSTR *r) override { return get_CurrentHelp(r); }
    HRESULT WINAPI get_CachedKeyboardShortcut(BSTR *r) override { return get_CurrentKeyboardShortcut(r); }
    HRESULT WINAPI GetCachedSelection(IUIAutomationElementArray_ **r) override { return GetCurrentSelection(r); }
    HRESULT WINAPI get_CachedDefaultAction(BSTR *r) override { return get_CurrentDefaultAction(r); }
    HRESULT WINAPI GetIAccessible(IAccessible_uia_ **r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 6, [&](auto *p) { return p->GetIAccessible(r); }); }
};

class ComItemContainerPattern final : public UiaCom<ComItemContainerPattern, IUIAutomationItemContainerPattern_> {
    IItemContainerProvider_ *prov_;
    bool is_v8_;
public:
    ComItemContainerPattern(IItemContainerProvider_ *p, bool v8) : prov_(p), is_v8_(v8) {}
    ~ComItemContainerPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComItemContainerPattern, &ComItemContainerPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationItemContainerPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI FindItemByProperty(IUIAutomationElement_ *startAfter, int propId, VARIANT val, IUIAutomationElement_ **found) override
    {
        UIA_PAT_PROLOG(found, nullptr);
        UiaSelfPin<ComItemContainerPattern> self_pin(this);
        IRawElementProviderSimple_ *sp = startAfter ? uia_extract_raw_prov(startAfter) : nullptr;
        if (startAfter && !sp) return E_INVALIDARG;
        tt::CallRefs refs;
        if (sp) refs.hold(sp, uia_release_com);
        IRawElementProviderSimple_ *fp = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 3, [&](auto *p) { return p->FindItemByProperty(sp, propId, val, &fp); });
        if (sp) refs.undo(sp);
        if (hr < 0 || !fp) return hr;
        return uia_wrap_elem_out(fp, is_v8_, found);
    }
};

class ComVirtualizedItemPattern final : public UiaCom<ComVirtualizedItemPattern, IUIAutomationVirtualizedItemPattern_> {
    IVirtualizedItemProvider_ *prov_;
public:
    explicit ComVirtualizedItemPattern(IVirtualizedItemProvider_ *p) : prov_(p) {}
    ~ComVirtualizedItemPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComVirtualizedItemPattern, &ComVirtualizedItemPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationVirtualizedItemPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI Realize() override { return uia_prov_call(this, prov_, 3, [](auto *p) { return p->Realize(); }); }
};

class ComAnnotationPattern final : public UiaCom<ComAnnotationPattern, IUIAutomationAnnotationPattern_> {
    IAnnotationProvider_ *prov_;
    bool is_v8_;
public:
    ComAnnotationPattern(IAnnotationProvider_ *p, bool v8) : prov_(p), is_v8_(v8) {}
    ~ComAnnotationPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComAnnotationPattern, &ComAnnotationPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationAnnotationPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI get_CurrentAnnotationTypeId(int *r) override { UIA_PAT_PROLOG(r, 60000); return uia_prov_call(this, prov_, 3, [&](auto *p) { return p->get_AnnotationTypeId(r); }); }
    HRESULT WINAPI get_CurrentAnnotationTypeName(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 4, [&](auto *p) { return p->get_AnnotationTypeName(r); }); }
    HRESULT WINAPI get_CurrentAuthor(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 5, [&](auto *p) { return p->get_Author(r); }); }
    HRESULT WINAPI get_CurrentDateTime(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 6, [&](auto *p) { return p->get_DateTime(r); }); }
    HRESULT WINAPI get_CurrentTarget(IUIAutomationElement_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        UiaSelfPin<ComAnnotationPattern> self_pin(this);
        IRawElementProviderSimple_ *rp = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 7, [&](auto *p) { return p->get_Target(&rp); });
        if (hr < 0 || !rp) return hr;
        return uia_wrap_elem_out(rp, is_v8_, r);
    }
    HRESULT WINAPI get_CachedAnnotationTypeId(int *r) override { return get_CurrentAnnotationTypeId(r); }
    HRESULT WINAPI get_CachedAnnotationTypeName(BSTR *r) override { return get_CurrentAnnotationTypeName(r); }
    HRESULT WINAPI get_CachedAuthor(BSTR *r) override { return get_CurrentAuthor(r); }
    HRESULT WINAPI get_CachedDateTime(BSTR *r) override { return get_CurrentDateTime(r); }
    HRESULT WINAPI get_CachedTarget(IUIAutomationElement_ **r) override { return get_CurrentTarget(r); }
};

class ComStylesPattern final : public UiaCom<ComStylesPattern, IUIAutomationStylesPattern_> {
    IStylesProvider_ *prov_;
public:
    explicit ComStylesPattern(IStylesProvider_ *p) : prov_(p) {}
    ~ComStylesPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComStylesPattern, &ComStylesPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationStylesPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI get_CurrentStyleId(int *r) override { UIA_PAT_PROLOG(r, 70000); return uia_prov_call(this, prov_, 3, [&](auto *p) { return p->get_StyleId(r); }); }
    HRESULT WINAPI get_CurrentStyleName(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 4, [&](auto *p) { return p->get_StyleName(r); }); }
    HRESULT WINAPI get_CurrentFillColor(int *r) override { UIA_PAT_PROLOG(r, 0); return uia_prov_call(this, prov_, 5, [&](auto *p) { return p->get_FillColor(r); }); }
    HRESULT WINAPI get_CurrentFillPatternStyle(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 6, [&](auto *p) { return p->get_FillPatternStyle(r); }); }
    HRESULT WINAPI get_CurrentShape(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 7, [&](auto *p) { return p->get_Shape(r); }); }
    HRESULT WINAPI get_CurrentFillPatternColor(int *r) override { UIA_PAT_PROLOG(r, 0); return uia_prov_call(this, prov_, 8, [&](auto *p) { return p->get_FillPatternColor(r); }); }
    HRESULT WINAPI get_CurrentExtendedProperties(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 9, [&](auto *p) { return p->get_ExtendedProperties(r); }); }
    HRESULT WINAPI GetCurrentExtendedPropertiesAsArray(ExtendedProperty_ **arr, int *cnt) override
    {
        if (arr && tt_mem_writable(arr, sizeof *arr)) *arr = nullptr;
        if (cnt && tt_mem_writable(cnt, sizeof *cnt)) *cnt = 0;
        if (!arr || !cnt || !tt_mem_writable(arr, sizeof *arr) || !tt_mem_writable(cnt, sizeof *cnt)) return E_POINTER;
        if (!prov_) return UIA_E_NOTSUPPORTED_;
        UiaSelfPin<ComStylesPattern> self_pin(this);
        BSTR raw = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 9, [&](auto *p) { return p->get_ExtendedProperties(&raw); });
        if (hr < 0) return hr;
        if (!raw) return S_OK;
        size_t len = 0, bytes = 0;
        bool ok_str = uia_peek_wlen(raw, &len) && !__builtin_mul_overflow(len, sizeof(WCHAR), &bytes);
        WCHAR *tmp = nullptr;
        if (ok_str && len) {
            tmp = (WCHAR *)malloc(bytes);
            if (!tmp) {
                if ((uintptr_t)raw >= 4 && tt_mem_readable((const uint8_t *)raw - 4, 4)) tt_SysFreeString(raw);
                return E_OUTOFMEMORY;
            }
            if (!tt_probe_peek_copy(tmp, raw, bytes)) ok_str = false;
        }
        if (ok_str && (uintptr_t)raw >= 4 && tt_mem_readable((const uint8_t *)raw - 4, 4))
            tt_SysFreeString(raw);
        if (!ok_str) { free(tmp); return E_FAIL; }
        if (!len) { free(tmp); return S_OK; }
        std::vector<std::pair<std::u16string, std::u16string>> pairs;
        const char16_t *p = reinterpret_cast<const char16_t *>(tmp);
        const char16_t *end = p + len;
        while (p < end) {
            const char16_t *semi = p;
            while (semi < end && *semi != u';') ++semi;
            const char16_t *eq = p;
            while (eq < semi && *eq != u'=') ++eq;
            if (eq < semi && eq > p)
                pairs.emplace_back(std::u16string(p, eq), std::u16string(eq + 1, semi));
            p = (semi < end) ? (semi + 1) : end;
        }
        free(tmp);
        if (pairs.empty()) return S_OK;
        size_t nb = 0;
        if (pairs.size() > (size_t)INT_MAX || __builtin_mul_overflow(pairs.size(), sizeof(ExtendedProperty_), &nb))
            return E_OUTOFMEMORY;
        auto *buf = (ExtendedProperty_ *)tt_CoTaskMemAlloc(nb);
        if (!buf) return E_OUTOFMEMORY;
        memset(buf, 0, nb);
        auto free_buf = [&]() {
            for (size_t j = 0; j < pairs.size(); ++j) {
                tt_SysFreeString(buf[j].PropertyName);
                tt_SysFreeString(buf[j].PropertyValue);
            }
            tt_CoTaskMemFree(buf);
        };
        for (size_t i = 0; i < pairs.size(); ++i) {
            buf[i].PropertyName = tt_SysAllocString(reinterpret_cast<const WCHAR *>(pairs[i].first.c_str()));
            buf[i].PropertyValue = tt_SysAllocString(reinterpret_cast<const WCHAR *>(pairs[i].second.c_str()));
            if (!buf[i].PropertyName || !buf[i].PropertyValue) { free_buf(); return E_OUTOFMEMORY; }
        }
        int n = (int)pairs.size();
        if (!uia_poke(arr, buf) || !uia_poke(cnt, n)) {
            ExtendedProperty_ *z = nullptr;
            int zc = 0;
            uia_poke(arr, z);
            uia_poke(cnt, zc);
            free_buf();
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI get_CachedStyleId(int *r) override { return get_CurrentStyleId(r); }
    HRESULT WINAPI get_CachedStyleName(BSTR *r) override { return get_CurrentStyleName(r); }
    HRESULT WINAPI get_CachedFillColor(int *r) override { return get_CurrentFillColor(r); }
    HRESULT WINAPI get_CachedFillPatternStyle(BSTR *r) override { return get_CurrentFillPatternStyle(r); }
    HRESULT WINAPI get_CachedShape(BSTR *r) override { return get_CurrentShape(r); }
    HRESULT WINAPI get_CachedFillPatternColor(int *r) override { return get_CurrentFillPatternColor(r); }
    HRESULT WINAPI get_CachedExtendedProperties(BSTR *r) override { return get_CurrentExtendedProperties(r); }
    HRESULT WINAPI GetCachedExtendedPropertiesAsArray(ExtendedProperty_ **arr, int *cnt) override { return GetCurrentExtendedPropertiesAsArray(arr, cnt); }
};

class ComSpreadsheetPattern final : public UiaCom<ComSpreadsheetPattern, IUIAutomationSpreadsheetPattern_> {
    ISpreadsheetProvider_ *prov_;
    bool is_v8_;
public:
    ComSpreadsheetPattern(ISpreadsheetProvider_ *p, bool v8) : prov_(p), is_v8_(v8) {}
    ~ComSpreadsheetPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComSpreadsheetPattern, &ComSpreadsheetPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationSpreadsheetPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI GetItemByName(BSTR name, IUIAutomationElement_ **el) override
    {
        UIA_PAT_PROLOG(el, nullptr);
        if (name && !tt_mem_readable(name, sizeof(WCHAR))) return E_INVALIDARG;
        UiaSelfPin<ComSpreadsheetPattern> self_pin(this);
        IRawElementProviderSimple_ *rp = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 3, [&](auto *p) { return p->GetItemByName(name, &rp); });
        if (hr < 0 || !rp) return hr;
        return uia_wrap_elem_out(rp, is_v8_, el);
    }
};

class ComSpreadsheetItemPattern final : public UiaCom<ComSpreadsheetItemPattern, IUIAutomationSpreadsheetItemPattern_> {
    ISpreadsheetItemProvider_ *prov_;
    bool is_v8_;
public:
    ComSpreadsheetItemPattern(ISpreadsheetItemProvider_ *p, bool v8) : prov_(p), is_v8_(v8) {}
    ~ComSpreadsheetItemPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComSpreadsheetItemPattern, &ComSpreadsheetItemPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationSpreadsheetItemPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI get_CurrentFormula(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 3, [&](auto *p) { return p->get_Formula(r); }); }
    HRESULT WINAPI GetCurrentAnnotationObjects(IUIAutomationElementArray_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        UiaSelfPin<ComSpreadsheetItemPattern> self_pin(this);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 4, [&](auto *p) { return p->GetAnnotationObjects(&sa); });
        if (hr < 0) return hr;
        return uia_prov_sa_to_elem_array(sa, is_v8_, r);
    }
    HRESULT WINAPI GetCurrentAnnotationTypes(SAFEARRAY **r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 5, [&](auto *p) { return p->GetAnnotationTypes(r); }); }
    HRESULT WINAPI get_CachedFormula(BSTR *r) override { return get_CurrentFormula(r); }
    HRESULT WINAPI GetCachedAnnotationObjects(IUIAutomationElementArray_ **r) override { return GetCurrentAnnotationObjects(r); }
    HRESULT WINAPI GetCachedAnnotationTypes(SAFEARRAY **r) override { return GetCurrentAnnotationTypes(r); }
};

class ComTextChildPattern final : public UiaCom<ComTextChildPattern, IUIAutomationTextChildPattern_> {
    ITextChildProvider_ *prov_;
    bool is_v8_;
public:
    ComTextChildPattern(ITextChildProvider_ *p, bool v8) : prov_(p), is_v8_(v8) {}
    ~ComTextChildPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComTextChildPattern, &ComTextChildPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationTextChildPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI get_TextContainer(IUIAutomationElement_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        UiaSelfPin<ComTextChildPattern> self_pin(this);
        IRawElementProviderSimple_ *rp = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 3, [&](auto *p) { return p->get_TextContainer(&rp); });
        if (hr < 0 || !rp) return hr;
        return uia_wrap_elem_out(rp, is_v8_, r);
    }
    HRESULT WINAPI get_TextRange(IUIAutomationTextRange_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        UiaSelfPin<ComTextChildPattern> self_pin(this);
        ITextRangeProvider_ *trp = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 4, [&](auto *p) { return p->get_TextRange(&trp); });
        if (hr < 0 || !trp) return hr;
        return uia_wrap_tr_out(trp, is_v8_, r);
    }
};

class ComDragPattern final : public UiaCom<ComDragPattern, IUIAutomationDragPattern_> {
    IDragProvider_ *prov_;
    bool is_v8_;
public:
    ComDragPattern(IDragProvider_ *p, bool v8) : prov_(p), is_v8_(v8) {}
    ~ComDragPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComDragPattern, &ComDragPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationDragPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI get_CurrentIsGrabbed(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return uia_prov_call(this, prov_, 3, [&](auto *p) { return p->get_IsGrabbed(r); }); }
    HRESULT WINAPI get_CachedIsGrabbed(BOOL *r) override { return get_CurrentIsGrabbed(r); }
    HRESULT WINAPI get_CurrentDropEffect(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 4, [&](auto *p) { return p->get_DropEffect(r); }); }
    HRESULT WINAPI get_CachedDropEffect(BSTR *r) override { return get_CurrentDropEffect(r); }
    HRESULT WINAPI get_CurrentDropEffects(SAFEARRAY **r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 5, [&](auto *p) { return p->get_DropEffects(r); }); }
    HRESULT WINAPI get_CachedDropEffects(SAFEARRAY **r) override { return get_CurrentDropEffects(r); }
    HRESULT WINAPI GetCurrentGrabbedItems(IUIAutomationElementArray_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        UiaSelfPin<ComDragPattern> self_pin(this);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = uia_prov_call(this, prov_, 6, [&](auto *p) { return p->GetGrabbedItems(&sa); });
        if (hr < 0) return hr;
        return uia_prov_sa_to_elem_array(sa, is_v8_, r);
    }
    HRESULT WINAPI GetCachedGrabbedItems(IUIAutomationElementArray_ **r) override { return GetCurrentGrabbedItems(r); }
};

class ComDropTargetPattern final : public UiaCom<ComDropTargetPattern, IUIAutomationDropTargetPattern_> {
    IDropTargetProvider_ *prov_;
public:
    explicit ComDropTargetPattern(IDropTargetProvider_ *p) : prov_(p) {}
    ~ComDropTargetPattern() = default;
    static void destroy(void *p) { uia_destroy_pat1<ComDropTargetPattern, &ComDropTargetPattern::prov_>(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationDropTargetPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI get_CurrentDropTargetEffect(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 3, [&](auto *p) { return p->get_DropTargetEffect(r); }); }
    HRESULT WINAPI get_CachedDropTargetEffect(BSTR *r) override { return get_CurrentDropTargetEffect(r); }
    HRESULT WINAPI get_CurrentDropTargetEffects(SAFEARRAY **r) override { UIA_PAT_PROLOG(r, nullptr); return uia_prov_call(this, prov_, 4, [&](auto *p) { return p->get_DropTargetEffects(r); }); }
    HRESULT WINAPI get_CachedDropTargetEffects(SAFEARRAY **r) override { return get_CurrentDropTargetEffects(r); }
};

#undef UIA_PAT_PROLOG

/* ---- Pattern provider -> client pattern wrapper dispatch ---- */

template <class ProvIface, class WrapClass, const GUID *ProvIID>
static HRESULT wrap_simple_pat(IUnknown *prov_pat, IUnknown **out)
{
    tt::CallRefs refs;
    ProvIface *tp = nullptr;
    if (uia_qi_safe(prov_pat, *ProvIID, (void **)&tp) != S_OK || !tp) return S_FALSE;
    refs.hold(tp, uia_release_com);
    auto *w = new (std::nothrow) WrapClass(tp);
    if (!w) return E_OUTOFMEMORY;
    refs.give(tp);
    IUnknown *res = static_cast<IUnknown *>(w);
    if (!uia_poke(out, res)) { w->Release(); return E_POINTER; }
    return S_OK;
}

template <class ProvIface, class WrapClass, const GUID *ProvIID>
static HRESULT wrap_v8_pat(IUnknown *prov_pat, bool is_v8, IUnknown **out)
{
    tt::CallRefs refs;
    ProvIface *tp = nullptr;
    if (uia_qi_safe(prov_pat, *ProvIID, (void **)&tp) != S_OK || !tp) return S_FALSE;
    refs.hold(tp, uia_release_com);
    auto *w = new (std::nothrow) WrapClass(tp, is_v8);
    if (!w) return E_OUTOFMEMORY;
    refs.give(tp);
    IUnknown *res = static_cast<IUnknown *>(w);
    if (!uia_poke(out, res)) { w->Release(); return E_POINTER; }
    return S_OK;
}

static HRESULT wrap_pattern_provider(int pid, IUnknown *prov_pat, bool is_v8, IUnknown **out)
{
    IUnknown *z = nullptr;
    if (!out || !uia_poke(out, z)) { tt::com_release_safe(prov_pat); return E_POINTER; }
    if (!prov_pat) return S_OK;
    tt::CallRefs refs;
    refs.hold(prov_pat, uia_release_com);
    HRESULT hr = S_FALSE;
    switch (pid) {
    case 10000: hr = wrap_simple_pat<IInvokeProvider_, ComInvokePattern, &IID_IInvokeProvider_>(prov_pat, out); break;
    case 10001: hr = wrap_v8_pat<ISelectionProvider_, ComSelectionPattern, &IID_ISelectionProvider_>(prov_pat, is_v8, out); break;
    case 10002: hr = wrap_simple_pat<IValueProvider_, ComValuePattern, &IID_IValueProvider_>(prov_pat, out); break;
    case 10003: hr = wrap_simple_pat<IRangeValueProvider_, ComRangeValuePattern, &IID_IRangeValueProvider_>(prov_pat, out); break;
    case 10004: hr = wrap_simple_pat<IScrollProvider_, ComScrollPattern, &IID_IScrollProvider_>(prov_pat, out); break;
    case 10005: hr = wrap_simple_pat<IExpandCollapseProvider_, ComExpandCollapsePattern, &IID_IExpandCollapseProvider_>(prov_pat, out); break;
    case 10006: hr = wrap_v8_pat<IGridProvider_, ComGridPattern, &IID_IGridProvider_>(prov_pat, is_v8, out); break;
    case 10007: hr = wrap_v8_pat<IGridItemProvider_, ComGridItemPattern, &IID_IGridItemProvider_>(prov_pat, is_v8, out); break;
    case 10008: hr = wrap_simple_pat<IMultipleViewProvider_, ComMultipleViewPattern, &IID_IMultipleViewProvider_>(prov_pat, out); break;
    case 10009: hr = wrap_simple_pat<IWindowProvider_, ComWindowPattern, &IID_IWindowProvider_>(prov_pat, out); break;
    case 10010: hr = wrap_v8_pat<ISelectionItemProvider_, ComSelectionItemPattern, &IID_ISelectionItemProvider_>(prov_pat, is_v8, out); break;
    case 10011: hr = wrap_simple_pat<IDockProvider_, ComDockPattern, &IID_IDockProvider_>(prov_pat, out); break;
    case 10012: hr = wrap_v8_pat<ITableProvider_, ComTablePattern, &IID_ITableProvider_>(prov_pat, is_v8, out); break;
    case 10013: hr = wrap_v8_pat<ITableItemProvider_, ComTableItemPattern, &IID_ITableItemProvider_>(prov_pat, is_v8, out); break;
    case 10014:
    case 10024: {
        ITextProvider_ *p1 = nullptr;
        ITextProvider2_ *p2 = nullptr;
        if (uia_qi_safe(prov_pat, IID_ITextProvider2_, (void **)&p2) == S_OK && p2) {
            refs.hold(p2, uia_release_com);
            if (tt::com_addref_safe(p2)) { p1 = p2; refs.hold(p1, uia_release_com); }
        } else {
            p2 = nullptr;
            if (uia_qi_safe(prov_pat, IID_ITextProvider_, (void **)&p1) == S_OK && p1)
                refs.hold(p1, uia_release_com);
            else
                p1 = nullptr;
        }
        if (p1 || p2) {
            auto *w = new (std::nothrow) ComTextPattern(p1, p2, pid == 10024, is_v8);
            if (!w) return E_OUTOFMEMORY;
            if (p1) refs.give(p1);
            if (p2) refs.give(p2);
            IUnknown *res = static_cast<IUnknown *>(w);
            if (!uia_poke(out, res)) { w->Release(); return E_POINTER; }
            hr = S_OK;
        }
        break;
    }
    case 10015: hr = wrap_simple_pat<IToggleProvider_, ComTogglePattern, &IID_IToggleProvider_>(prov_pat, out); break;
    case 10016:
    case 10028: {
        ITransformProvider_ *p1 = nullptr;
        ITransformProvider2_ *p2 = nullptr;
        if (uia_qi_safe(prov_pat, IID_ITransformProvider2_, (void **)&p2) == S_OK && p2) {
            refs.hold(p2, uia_release_com);
            if (tt::com_addref_safe(p2)) { p1 = p2; refs.hold(p1, uia_release_com); }
        } else {
            p2 = nullptr;
            if (uia_qi_safe(prov_pat, IID_ITransformProvider_, (void **)&p1) == S_OK && p1)
                refs.hold(p1, uia_release_com);
            else
                p1 = nullptr;
        }
        if (p1 || p2) {
            auto *w = new (std::nothrow) ComTransformPattern(p1, p2, pid == 10028);
            if (!w) return E_OUTOFMEMORY;
            if (p1) refs.give(p1);
            if (p2) refs.give(p2);
            IUnknown *res = static_cast<IUnknown *>(w);
            if (!uia_poke(out, res)) { w->Release(); return E_POINTER; }
            hr = S_OK;
        }
        break;
    }
    case 10017: hr = wrap_simple_pat<IScrollItemProvider_, ComScrollItemPattern, &IID_IScrollItemProvider_>(prov_pat, out); break;
    case 10018: hr = wrap_v8_pat<ILegacyIAccessibleProvider_, ComLegacyIAccessiblePattern, &IID_ILegacyIAccessibleProvider_>(prov_pat, is_v8, out); break;
    case 10019: hr = wrap_v8_pat<IItemContainerProvider_, ComItemContainerPattern, &IID_IItemContainerProvider_>(prov_pat, is_v8, out); break;
    case 10020: hr = wrap_simple_pat<IVirtualizedItemProvider_, ComVirtualizedItemPattern, &IID_IVirtualizedItemProvider_>(prov_pat, out); break;
    case 10021: hr = wrap_simple_pat<ISynchronizedInputProvider_, ComSynchronizedInputPattern, &IID_ISynchronizedInputProvider_>(prov_pat, out); break;
    case 10022: hr = wrap_simple_pat<IObjectModelProvider_, ComObjectModelPattern, &IID_IObjectModelProvider_>(prov_pat, out); break;
    case 10023: hr = wrap_v8_pat<IAnnotationProvider_, ComAnnotationPattern, &IID_IAnnotationProvider_>(prov_pat, is_v8, out); break;
    case 10025: hr = wrap_simple_pat<IStylesProvider_, ComStylesPattern, &IID_IStylesProvider_>(prov_pat, out); break;
    case 10026: hr = wrap_v8_pat<ISpreadsheetProvider_, ComSpreadsheetPattern, &IID_ISpreadsheetProvider_>(prov_pat, is_v8, out); break;
    case 10027: hr = wrap_v8_pat<ISpreadsheetItemProvider_, ComSpreadsheetItemPattern, &IID_ISpreadsheetItemProvider_>(prov_pat, is_v8, out); break;
    case 10029: hr = wrap_v8_pat<ITextChildProvider_, ComTextChildPattern, &IID_ITextChildProvider_>(prov_pat, is_v8, out); break;
    case 10030: hr = wrap_v8_pat<IDragProvider_, ComDragPattern, &IID_IDragProvider_>(prov_pat, is_v8, out); break;
    case 10031: hr = wrap_simple_pat<IDropTargetProvider_, ComDropTargetPattern, &IID_IDropTargetProvider_>(prov_pat, out); break;
    case 10032: hr = wrap_v8_pat<ITextEditProvider_, ComTextEditPattern, &IID_ITextEditProvider_>(prov_pat, is_v8, out); break;
    case 10033: hr = wrap_v8_pat<ICustomNavigationProvider_, ComCustomNavigationPattern, &IID_ICustomNavigationProvider_>(prov_pat, is_v8, out); break;
    default: break;
    }
    if (hr == S_OK || hr < 0) return hr;
    /* Custom pattern or already-client-wrapped provider: pass through owned reference */
    if (!uia_poke(out, prov_pat)) return E_POINTER;
    refs.give(prov_pat);
    return S_OK;
}

/* ---- Proxy Factory Entry & Mapping ---- */

class ComProxyFactoryEntry final : public IUIAutomationProxyFactoryEntry_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    IUIAutomationProxyFactory_ *factory_ = nullptr;
    std::u16string class_name_;
    std::u16string image_name_;
    BOOL allow_substr_ = FALSE;
    BOOL can_check_base_ = FALSE;
    BOOL needs_advise_ = FALSE;
    std::unordered_map<uint64_t, std::vector<UINT>> winevents_;

    static uint64_t ev_key(int eventId, int propId)
    {
        return ((uint64_t)(uint32_t)eventId << 32) | (uint32_t)propId;
    }
    static bool read_guest_wstr_copy(const WCHAR *s, std::u16string &val)
    {
        if (!s) return true;
        size_t len = 0, bytes = 0;
        if (!uia_peek_wlen(s, &len) || __builtin_mul_overflow(len, sizeof(WCHAR), &bytes)) return false;
        if (!len) return true;
        WCHAR *tmp = (WCHAR *)malloc(bytes);
        if (!tmp) return false;
        bool ok = tt_probe_peek_copy(tmp, s, bytes);
        if (ok) val.assign(reinterpret_cast<const char16_t *>(tmp), len);
        free(tmp);
        return ok;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(ComProxyFactoryEntry *self)
    {
        IUIAutomationProxyFactory_ *f = self->factory_;
        self->factory_ = nullptr;
        delete self;
        if (!tt_unwind_ending) tt::com_release_safe(f);
    }
public:
    explicit ComProxyFactoryEntry(IUIAutomationProxyFactory_ *f) : factory_(nullptr)
    {
        if (f) {
            tt::UnwindUndo self_u(this, [](void *p) {
                if (p && !tt_unwind_ending) delete static_cast<ComProxyFactoryEntry *>(p);
            });
            if (tt::com_addref_safe(f)) factory_ = f;
            self_u.end();
        }
    }
    ~ComProxyFactoryEntry()
    {
        pthread_mutex_destroy(&mu_);
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_cold(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID g;
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IUIAutomationProxyFactoryEntry_) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IUIAutomationProxyFactoryEntry_ *>(this),
                                         static_cast<IUIAutomationProxyFactoryEntry_ *>(this));
        }
        return tt_com_qi_ftm(this, iid, out);
    }
    HRESULT WINAPI get_ProxyFactory(IUIAutomationProxyFactory_ **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        if (!factory_) return S_OK;
        UiaSelfPin<ComProxyFactoryEntry> self_pin(this);
        if (!tt::com_addref_safe(factory_)) return E_FAIL;
        if (!uia_poke(out, factory_)) { tt::com_release_safe(factory_); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI get_ClassName(BSTR *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        std::u16string copy = class_name_;
        pthread_mutex_unlock(&mu_);
        BSTR b = tt_SysAllocString(reinterpret_cast<const WCHAR *>(copy.c_str()));
        if (!b) return E_OUTOFMEMORY;
        if (!uia_poke(out, b)) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI get_ImageName(BSTR *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        std::u16string copy = image_name_;
        pthread_mutex_unlock(&mu_);
        BSTR b = tt_SysAllocString(reinterpret_cast<const WCHAR *>(copy.c_str()));
        if (!b) return E_OUTOFMEMORY;
        if (!uia_poke(out, b)) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI get_AllowSubstringMatch(BOOL *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        pthread_mutex_lock(&mu_); BOOL v = allow_substr_; pthread_mutex_unlock(&mu_);
        *out = v;
        return S_OK;
    }
    HRESULT WINAPI get_CanCheckBaseClass(BOOL *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        pthread_mutex_lock(&mu_); BOOL v = can_check_base_; pthread_mutex_unlock(&mu_);
        *out = v;
        return S_OK;
    }
    HRESULT WINAPI get_NeedsAdviseEvents(BOOL *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        pthread_mutex_lock(&mu_); BOOL v = needs_advise_; pthread_mutex_unlock(&mu_);
        *out = v;
        return S_OK;
    }
    HRESULT WINAPI put_ClassName(const WCHAR *s) override
    {
        std::u16string val;
        if (!read_guest_wstr_copy(s, val)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); class_name_ = std::move(val); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_ImageName(const WCHAR *s) override
    {
        std::u16string val;
        if (!read_guest_wstr_copy(s, val)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); image_name_ = std::move(val); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_AllowSubstringMatch(BOOL v) override
    {
        pthread_mutex_lock(&mu_); allow_substr_ = v ? TRUE : FALSE; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_CanCheckBaseClass(BOOL v) override
    {
        pthread_mutex_lock(&mu_); can_check_base_ = v ? TRUE : FALSE; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_NeedsAdviseEvents(BOOL v) override
    {
        pthread_mutex_lock(&mu_); needs_advise_ = v ? TRUE : FALSE; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetWinEventsForAutomationEvent(int eventId, int propertyId, SAFEARRAY *winEvents) override
    {
        std::vector<UINT> evs;
        if (winEvents) {
            size_t cnt = 0, bytes = 0;
            if (!sa_validate_1d(winEvents, sizeof(UINT), VT_EMPTY, false, &cnt, &bytes))
                return E_INVALIDARG;
            if (cnt > 0) {
                if (!tt::try_alloc_probe(bytes)) return E_OUTOFMEMORY;
                UINT *data = nullptr;
                if (sa_access(winEvents, (void **)&data) < 0 || !data) {
                    if (data) sa_unaccess(winEvents);
                    return E_INVALIDARG;
                }
                evs.resize(cnt);
                bool ok = tt_probe_peek_copy(evs.data(), data, bytes);
                sa_unaccess(winEvents);
                if (!ok) return E_INVALIDARG;
            }
        }
        pthread_mutex_lock(&mu_);
        if (evs.empty()) winevents_.erase(ev_key(eventId, propertyId));
        else winevents_[ev_key(eventId, propertyId)] = std::move(evs);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetWinEventsForAutomationEvent(int eventId, int propertyId, SAFEARRAY **winEvents) override
    {
        if (!winEvents || !tt_mem_writable(winEvents, sizeof *winEvents)) return E_POINTER;
        *winEvents = nullptr;
        std::vector<UINT> evs;
        pthread_mutex_lock(&mu_);
        auto it = winevents_.find(ev_key(eventId, propertyId));
        if (it != winevents_.end()) evs = it->second;
        pthread_mutex_unlock(&mu_);
        SAFEARRAY *sa = sa_create_vec(VT_UI4, 0, (ULONG)evs.size());
        if (!sa) return E_OUTOFMEMORY;
        if (!evs.empty()) {
            UINT *data = nullptr;
            if (sa_access(sa, (void **)&data) == S_OK && data) {
                memcpy(data, evs.data(), evs.size() * sizeof(UINT));
                sa_unaccess(sa);
            }
        }
        if (!uia_poke(winEvents, sa)) { sa_destroy(sa); return E_POINTER; }
        return S_OK;
    }
};

class ComProxyFactoryMapping final : public UiaCom<ComProxyFactoryMapping, IUIAutomationProxyFactoryMapping_> {
    struct EntrySlot {
        LONG refs = 1;
        IUIAutomationProxyFactoryEntry_ *e = nullptr;
        explicit EntrySlot(IUIAutomationProxyFactoryEntry_ *p) : e(p) {}
        void inc() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
        void dec()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                IUIAutomationProxyFactoryEntry_ *p = e;
                delete this;
                tt::com_release_safe(p);
            }
        }
    };
    static void drop_slot_vec(void *p)
    {
        auto *v = static_cast<std::vector<EntrySlot *> *>(p);
        if (!v || tt_unwind_ending) return;
        if (!v->empty()) {
            tt::UnwindUndo retry(v, drop_slot_vec);
            while (!v->empty()) {
                EntrySlot *s = v->back();
                v->pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (s) s->dec();
            }
            retry.end();
        }
        delete v;
    }
    static void drop_slot_one(void *p) { if (p) static_cast<EntrySlot *>(p)->dec(); }

    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<EntrySlot *> entries_;

    /* Snapshot SAFEARRAY pointers and immediately unlock BEFORE any guest QI. */
    static HRESULT extract_entries(SAFEARRAY *sa, std::vector<EntrySlot *> &out)
    {
        if (!sa) return S_OK;
        size_t cnt = 0, bytes = 0;
        if (!sa_validate_1d(sa, sizeof(IUnknown *), VT_EMPTY, true, &cnt, &bytes))
            return E_INVALIDARG;
        if (cnt == 0) return S_OK;
        size_t staged_bytes = 0, slots_bytes = 0, total_bytes = 0;
        if (cnt > std::vector<IUnknown *>().max_size() ||
            cnt > std::vector<EntrySlot *>().max_size() ||
            __builtin_mul_overflow(cnt, sizeof(EntrySlot *), &staged_bytes) ||
            __builtin_mul_overflow(cnt, sizeof(EntrySlot), &slots_bytes) ||
            __builtin_add_overflow(bytes, staged_bytes, &total_bytes) ||
            __builtin_add_overflow(total_bytes, slots_bytes, &total_bytes) ||
            !tt::try_alloc_probe(total_bytes))
            return E_OUTOFMEMORY;
        tt::CallRefs refs;
        auto *raw_ptrs = new (std::nothrow) std::vector<IUnknown *>();
        auto *staged = new (std::nothrow) std::vector<EntrySlot *>();
        if (!raw_ptrs || !staged) { delete raw_ptrs; delete staged; return E_OUTOFMEMORY; }
        refs.hold(raw_ptrs, [](void *p) { delete static_cast<std::vector<IUnknown *> *>(p); });
        refs.hold(staged, drop_slot_vec);
        raw_ptrs->resize(cnt);
        if (!tt::try_alloc_probe(staged_bytes)) return E_OUTOFMEMORY;
        staged->reserve(cnt);
        IUnknown **data = nullptr;
        if (sa_access(sa, (void **)&data) < 0 || !data) {
            if (data) sa_unaccess(sa);
            return E_INVALIDARG;
        }
        bool ok_copy = tt_probe_peek_copy(raw_ptrs->data(), data, bytes);
        sa_unaccess(sa);
        if (!ok_copy) return E_INVALIDARG;
        for (size_t i = 0; i < cnt; ++i) {
            IUnknown *elem = (*raw_ptrs)[i];
            IUIAutomationProxyFactoryEntry_ *e = nullptr;
            if (!elem || uia_qi_safe(elem, IID_IUIAutomationProxyFactoryEntry_, (void **)&e) != S_OK || !e)
                return E_INVALIDARG;
            refs.hold(e, uia_release_com);
            EntrySlot *s = new (std::nothrow) EntrySlot(e);
            if (!s) return E_OUTOFMEMORY;
            refs.give(e);
            staged->push_back(s);
        }
        out.swap(*staged);
        return S_OK;
    }
public:
    static void destroy(void *p)
    {
        auto *self = static_cast<ComProxyFactoryMapping *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->entries_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->entries_.empty()) {
                EntrySlot *s = self->entries_.back();
                self->entries_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (s) s->dec();
            }
            retry.end();
        }
        delete self;
    }
    ~ComProxyFactoryMapping()
    {
        pthread_mutex_destroy(&mu_);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationProxyFactoryMapping_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI get_Count(UINT *count) override
    {
        if (!count || !tt_mem_writable(count, sizeof *count)) return E_POINTER;
        pthread_mutex_lock(&mu_); UINT n = (UINT)entries_.size(); pthread_mutex_unlock(&mu_);
        *count = n;
        return S_OK;
    }
    HRESULT WINAPI GetTable(SAFEARRAY **table) override
    {
        if (!table || !tt_mem_writable(table, sizeof *table)) return E_POINTER;
        *table = nullptr;
        UiaSelfPin<ComProxyFactoryMapping> self_pin(this);
        tt::CallRefs refs;
        auto *snap = new (std::nothrow) std::vector<EntrySlot *>();
        if (!snap) return E_OUTOFMEMORY;
        refs.hold(snap, drop_slot_vec);
        pthread_mutex_lock(&mu_);
        *snap = entries_;
        for (auto *s : *snap) if (s) s->inc();
        pthread_mutex_unlock(&mu_);
        SAFEARRAY *sa = sa_create_vec(VT_UNKNOWN, 0, (ULONG)snap->size());
        if (!sa) return E_OUTOFMEMORY;
        refs.hold(sa, uia_destroy_sa);
        for (size_t i = 0; i < snap->size(); ++i) {
            LONG idx = (LONG)i;
            EntrySlot *s = (*snap)[i];
            if (s) {
                HRESULT phr = sa_put_elem(sa, &idx, s->e);
                if (phr < 0) return phr;
            }
        }
        if (!uia_poke(table, sa)) return E_POINTER;
        refs.give(sa);
        return S_OK;
    }
    HRESULT WINAPI GetEntry(UINT index, IUIAutomationProxyFactoryEntry_ **entry) override
    {
        if (!entry || !tt_mem_writable(entry, sizeof *entry)) return E_POINTER;
        *entry = nullptr;
        UiaSelfPin<ComProxyFactoryMapping> self_pin(this);
        EntrySlot *slot = nullptr;
        pthread_mutex_lock(&mu_);
        if (index >= entries_.size()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        slot = entries_[index];
        if (slot) slot->inc();
        pthread_mutex_unlock(&mu_);
        if (slot) {
            tt::CallRefs refs;
            refs.hold(slot, drop_slot_one);
            IUIAutomationProxyFactoryEntry_ *e = slot->e;
            if (e) {
                if (!tt::com_addref_safe(e)) return E_FAIL;
                if (!uia_poke(entry, e)) { tt::com_release_safe(e); return E_POINTER; }
            }
        }
        return S_OK;
    }
    HRESULT WINAPI SetTable(SAFEARRAY *factoryList) override
    {
        UiaSelfPin<ComProxyFactoryMapping> self_pin(this);
        tt::CallRefs refs;
        auto *old = new (std::nothrow) std::vector<EntrySlot *>();
        if (!old) return E_OUTOFMEMORY;
        refs.hold(old, drop_slot_vec);
        std::vector<EntrySlot *> incoming;
        HRESULT hr = extract_entries(factoryList, incoming);
        if (hr < 0) return hr;
        pthread_mutex_lock(&mu_);
        old->swap(entries_);
        entries_ = std::move(incoming);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI InsertEntries(UINT before, SAFEARRAY *factoryList) override
    {
        UiaSelfPin<ComProxyFactoryMapping> self_pin(this);
        tt::CallRefs refs;
        auto *incoming = new (std::nothrow) std::vector<EntrySlot *>();
        if (!incoming) return E_OUTOFMEMORY;
        refs.hold(incoming, drop_slot_vec);
        HRESULT hr = extract_entries(factoryList, *incoming);
        if (hr < 0) return hr;
        pthread_mutex_lock(&mu_);
        if (before > entries_.size()) {
            pthread_mutex_unlock(&mu_);
            return E_INVALIDARG;
        }
        size_t need = 0;
        if (__builtin_add_overflow(entries_.size(), incoming->size(), &need) ||
            need > entries_.max_size()) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        size_t cap = entries_.capacity();
        if (need > cap) {
            size_t grow_cap = (cap <= entries_.max_size() / 2 && cap * 2 > need) ? cap * 2 : need;
            size_t grow_bytes = 0;
            bool ok = !__builtin_mul_overflow(grow_cap, sizeof(EntrySlot *), &grow_bytes) &&
                      tt::try_alloc_probe(grow_bytes);
            if (!ok && grow_cap > need) {
                grow_cap = need;
                ok = !__builtin_mul_overflow(grow_cap, sizeof(EntrySlot *), &grow_bytes) &&
                     tt::try_alloc_probe(grow_bytes);
            }
            if (!ok) {
                pthread_mutex_unlock(&mu_);
                return E_OUTOFMEMORY;
            }
            entries_.reserve(grow_cap);
        }
        entries_.insert(entries_.begin() + (ptrdiff_t)before, incoming->begin(), incoming->end());
        incoming->clear();
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI InsertEntry(UINT before, IUIAutomationProxyFactoryEntry_ *factory) override
    {
        if (!factory) return E_INVALIDARG;
        UiaSelfPin<ComProxyFactoryMapping> self_pin(this);
        tt::CallRefs refs;
        IUIAutomationProxyFactoryEntry_ *qi_e = nullptr;
        if (uia_qi_safe(factory, IID_IUIAutomationProxyFactoryEntry_, (void **)&qi_e) != S_OK || !qi_e)
            return E_INVALIDARG;
        refs.hold(qi_e, uia_release_com);
        EntrySlot *slot = new (std::nothrow) EntrySlot(qi_e);
        if (!slot) return E_OUTOFMEMORY;
        refs.give(qi_e);
        refs.hold(slot, drop_slot_one);
        pthread_mutex_lock(&mu_);
        if (before > entries_.size()) {
            pthread_mutex_unlock(&mu_);
            return E_INVALIDARG;
        }
        if (!tt::try_vec_grow(entries_, entries_.size() + 1u)) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        entries_.insert(entries_.begin() + (ptrdiff_t)before, slot);
        pthread_mutex_unlock(&mu_);
        refs.give(slot);
        return S_OK;
    }
    HRESULT WINAPI RemoveEntry(UINT index) override
    {
        EntrySlot *old = nullptr;
        pthread_mutex_lock(&mu_);
        if (index >= entries_.size()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        old = entries_[index];
        entries_.erase(entries_.begin() + (ptrdiff_t)index);
        pthread_mutex_unlock(&mu_);
        if (old) old->dec();
        return S_OK;
    }
    HRESULT WINAPI ClearTable() override
    {
        tt::CallRefs refs;
        auto *old = new (std::nothrow) std::vector<EntrySlot *>();
        if (!old) return E_OUTOFMEMORY;
        refs.hold(old, drop_slot_vec);
        pthread_mutex_lock(&mu_);
        old->swap(entries_);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI RestoreDefaultTable() override
    {
        return ClearTable();
    }
};

/* ---- Event Handler Group (IUIAutomationEventHandlerGroup) ---- */

class ComEventHandlerGroup final : public IUIAutomationEventHandlerGroup_ {
    LONG refs_ = 1;
public:
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        pthread_mutex_lock(&g_uia_lock);
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) g_live_handler_groups.erase(this);
        pthread_mutex_unlock(&g_uia_lock);
        if (r == 0) destroy_cold(this);
        return (ULONG)r;
    }
    struct EvItem { int eventId; int scope; IUIAutomationEventHandler_ *h; };
    struct PropItem { int scope; IUIAutomationPropertyChangedEventHandler_ *h; std::vector<int> props; };
    struct StructItem { int scope; IUIAutomationStructureChangedEventHandler_ *h; };
    struct TextEditItem { int scope; int changeType; IUIAutomationTextEditTextChangedEventHandler_ *h; };
    struct ChangesItem { int scope; std::vector<int> types; IUIAutomationChangesEventHandler_ *h; };
    struct NotifItem { int scope; IUIAutomationNotificationEventHandler_ *h; };
    struct ActiveTextItem { int scope; IUIAutomationActiveTextPositionChangedEventHandler_ *h; };

    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::vector<EvItem> ev_items;
    std::vector<PropItem> prop_items;
    std::vector<StructItem> struct_items;
    std::vector<TextEditItem> textedit_items;
    std::vector<ChangesItem> changes_items;
    std::vector<NotifItem> notif_items;
    std::vector<ActiveTextItem> activetext_items;

private:
    ComEventHandlerGroup() = default;
public:
    static ComEventHandlerGroup *create()
    {
        auto *obj = new (std::nothrow) ComEventHandlerGroup();
        if (!obj) return nullptr;
        bool reg_ok = false;
        {
            tt::SysvScopedLock lk(g_uia_lock);
            if (tt::try_hash_insert_probe(g_live_handler_groups)) {
                g_live_handler_groups.insert(obj);
                reg_ok = true;
            }
        }
        if (!reg_ok) {
            delete obj;
            return nullptr;
        }
        return obj;
    }
    static void destroy_cb(void *x)
    {
        auto *self = static_cast<ComEventHandlerGroup *>(x);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(self, destroy_cb);
            auto drain = [](auto &vec) {
                while (!vec.empty()) {
                    auto *h = vec.back().h;
                    vec.pop_back();
                    if (h) tt::com_release_safe(h);
                }
            };
            drain(self->ev_items);
            drain(self->prop_items);
            drain(self->struct_items);
            drain(self->textedit_items);
            drain(self->changes_items);
            drain(self->notif_items);
            drain(self->activetext_items);
            cont.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(ComEventHandlerGroup *p) { destroy_cb(p); }
    ~ComEventHandlerGroup()
    {
        pthread_mutex_destroy(&mu);
    }
    static ComEventHandlerGroup *acquire_group(IUIAutomationEventHandlerGroup_ *g)
    {
        if (!g) return nullptr;
        ComEventHandlerGroup *ret = nullptr;
        pthread_mutex_lock(&g_uia_lock);
        auto *cand = static_cast<ComEventHandlerGroup *>(g);
        if (g_live_handler_groups.find(cand) != g_live_handler_groups.end() && cand->try_addref())
            ret = cand;
        pthread_mutex_unlock(&g_uia_lock);
        return ret;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown || *piid == IID_IUIAutomationEventHandlerGroup_) {
            AddRef();
            *out = static_cast<IUIAutomationEventHandlerGroup_ *>(this);
            return S_OK;
        }
        return tt_com_qi_ftm(this, *piid, out);
    }
    HRESULT WINAPI AddActiveTextPositionChangedEventHandler(int scope, IUIAutomationCacheRequest_ *,
                                                            IUIAutomationActiveTextPositionChangedEventHandler_ *h) override
    {
        if (!h) return E_POINTER;
        UiaSelfPin<ComEventHandlerGroup> self_pin(this);
        if (!tt::com_addref_safe(h)) return E_INVALIDARG;
        tt::CallRefs refs;
        refs.hold(h, uia_release_com);
        {
            tt::SysvScopedLock lk(mu);
            if (!tt::try_vec_grow(activetext_items, activetext_items.size() + 1u)) return E_OUTOFMEMORY;
            activetext_items.push_back({ scope, h });
        }
        refs.give(h);
        return S_OK;
    }
    HRESULT WINAPI AddAutomationEventHandler(int eventId, int scope, IUIAutomationCacheRequest_ *,
                                             IUIAutomationEventHandler_ *h) override
    {
        if (!h) return E_POINTER;
        if (eventId == EVT_AutomationFocusChanged) return E_INVALIDARG;
        UiaSelfPin<ComEventHandlerGroup> self_pin(this);
        if (!tt::com_addref_safe(h)) return E_INVALIDARG;
        tt::CallRefs refs;
        refs.hold(h, uia_release_com);
        {
            tt::SysvScopedLock lk(mu);
            if (!tt::try_vec_grow(ev_items, ev_items.size() + 1u)) return E_OUTOFMEMORY;
            ev_items.push_back({ eventId, scope, h });
        }
        refs.give(h);
        return S_OK;
    }
    HRESULT WINAPI AddChangesEventHandler(int scope, int *changeTypes, int changesCount,
                                          IUIAutomationCacheRequest_ *,
                                          IUIAutomationChangesEventHandler_ *h) override
    {
        if (!h) return E_POINTER;
        size_t bytes = 0;
        if (changesCount < 0 ||
            (changesCount > 0 && (__builtin_mul_overflow((size_t)changesCount, sizeof(int), &bytes) || !changeTypes || !tt_mem_readable(changeTypes, bytes))))
            return E_INVALIDARG;
        UiaSelfPin<ComEventHandlerGroup> self_pin(this);
        if (!tt::com_addref_safe(h)) return E_INVALIDARG;
        tt::CallRefs refs;
        refs.hold(h, uia_release_com);
        std::vector<int> tv;
        if (changesCount > 0) {
            if (!tt::try_vec_grow(tv, (size_t)changesCount)) return E_OUTOFMEMORY;
            tv.resize((size_t)changesCount);
            if (!tt_probe_peek_copy(tv.data(), changeTypes, bytes)) return E_INVALIDARG;
        }
        {
            tt::SysvScopedLock lk(mu);
            if (!tt::try_vec_grow(changes_items, changes_items.size() + 1u)) return E_OUTOFMEMORY;
            changes_items.push_back({ scope, std::move(tv), h });
        }
        refs.give(h);
        return S_OK;
    }
    HRESULT WINAPI AddNotificationEventHandler(int scope, IUIAutomationCacheRequest_ *,
                                               IUIAutomationNotificationEventHandler_ *h) override
    {
        if (!h) return E_POINTER;
        UiaSelfPin<ComEventHandlerGroup> self_pin(this);
        if (!tt::com_addref_safe(h)) return E_INVALIDARG;
        tt::CallRefs refs;
        refs.hold(h, uia_release_com);
        {
            tt::SysvScopedLock lk(mu);
            if (!tt::try_vec_grow(notif_items, notif_items.size() + 1u)) return E_OUTOFMEMORY;
            notif_items.push_back({ scope, h });
        }
        refs.give(h);
        return S_OK;
    }
    HRESULT WINAPI AddPropertyChangedEventHandler(int scope, IUIAutomationCacheRequest_ *,
                                                  IUIAutomationPropertyChangedEventHandler_ *h,
                                                  int *props, int cnt) override
    {
        if (!h) return E_POINTER;
        size_t bytes = 0;
        if (cnt < 0 ||
            (cnt > 0 && (__builtin_mul_overflow((size_t)cnt, sizeof(int), &bytes) || !props || !tt_mem_readable(props, bytes))))
            return E_INVALIDARG;
        UiaSelfPin<ComEventHandlerGroup> self_pin(this);
        if (!tt::com_addref_safe(h)) return E_INVALIDARG;
        tt::CallRefs refs;
        refs.hold(h, uia_release_com);
        std::vector<int> pv;
        if (cnt > 0) {
            if (!tt::try_vec_grow(pv, (size_t)cnt)) return E_OUTOFMEMORY;
            pv.resize((size_t)cnt);
            if (!tt_probe_peek_copy(pv.data(), props, bytes)) return E_INVALIDARG;
        }
        {
            tt::SysvScopedLock lk(mu);
            if (!tt::try_vec_grow(prop_items, prop_items.size() + 1u)) return E_OUTOFMEMORY;
            prop_items.push_back({ scope, h, std::move(pv) });
        }
        refs.give(h);
        return S_OK;
    }
    HRESULT WINAPI AddStructureChangedEventHandler(int scope, IUIAutomationCacheRequest_ *,
                                                   IUIAutomationStructureChangedEventHandler_ *h) override
    {
        if (!h) return E_POINTER;
        UiaSelfPin<ComEventHandlerGroup> self_pin(this);
        if (!tt::com_addref_safe(h)) return E_INVALIDARG;
        tt::CallRefs refs;
        refs.hold(h, uia_release_com);
        {
            tt::SysvScopedLock lk(mu);
            if (!tt::try_vec_grow(struct_items, struct_items.size() + 1u)) return E_OUTOFMEMORY;
            struct_items.push_back({ scope, h });
        }
        refs.give(h);
        return S_OK;
    }
    HRESULT WINAPI AddTextEditTextChangedEventHandler(int scope, int changeType, IUIAutomationCacheRequest_ *,
                                                      IUIAutomationTextEditTextChangedEventHandler_ *h) override
    {
        if (!h) return E_POINTER;
        UiaSelfPin<ComEventHandlerGroup> self_pin(this);
        if (!tt::com_addref_safe(h)) return E_INVALIDARG;
        tt::CallRefs refs;
        refs.hold(h, uia_release_com);
        {
            tt::SysvScopedLock lk(mu);
            if (!tt::try_vec_grow(textedit_items, textedit_items.size() + 1u)) return E_OUTOFMEMORY;
            textedit_items.push_back({ scope, changeType, h });
        }
        refs.give(h);
        return S_OK;
    }
};

/* ---- Custom Pattern Instance (IUIAutomationPatternInstance) ---- */

class ComPatternInstance final : public IUIAutomationPatternInstance_ {
    LONG refs_ = 1;
    IUnknown *target_ = nullptr;
    IUIAutomationPatternHandler_ *handler_ = nullptr;
    static size_t uia_type_size(int type)
    {
        if (type & 0x00010000 /* Array */) return sizeof(SAFEARRAY *);
        switch (type & 0xFFFF) {
        case 0x1: /* Int */
        case 0x2: /* Bool */ return sizeof(int);
        case 0x3: /* String */
        case 0x7: /* Element */ return sizeof(void *);
        case 0x4: /* Double */ return sizeof(double);
        case 0x5: /* Point */ return sizeof(UiaPoint_);
        case 0x6: /* Rect */ return 4 * sizeof(double);
        default: return sizeof(int);
        }
    }
public:
    ComPatternInstance(IUnknown *target, IUIAutomationPatternHandler_ *handler)
    {
        tt::UnwindUndo self_u(this, destroy_cb);
        if (target && tt::com_addref_safe(target)) target_ = target;
        if (handler && tt::com_addref_safe(handler)) handler_ = handler;
        self_u.end();
    }
    static void destroy_cb(void *x)
    {
        auto *self = static_cast<ComPatternInstance *>(x);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(self, destroy_cb);
            if (auto *h = self->handler_) { self->handler_ = nullptr; tt::com_release_safe(h); }
            if (auto *t = self->target_) { self->target_ = nullptr; tt::com_release_safe(t); }
            cont.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(ComPatternInstance *p) { destroy_cb(p); }
    ~ComPatternInstance() = default;
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_cold(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = tt_com_qi_check1(tt_refiid_ptr(iid), out, &IID_IUIAutomationPatternInstance_, true);
        if (hr == S_OK) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IUIAutomationPatternInstance_ *>(this),
                                         static_cast<IUIAutomationPatternInstance_ *>(this));
        }
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI GetProperty(UINT index, BOOL cached, int type, void *pPtr) override
    {
        (void)cached;
        if (!pPtr || !tt_mem_writable(pPtr, uia_type_size(type))) return E_POINTER;
        if (!handler_ || !target_) return UIA_E_NOTSUPPORTED_;
        tt::GuestScratch<UIAutomationParameter_> param;
        if (!param) return E_OUTOFMEMORY;
        tt::UnwindUndo p_u(param.heap ? (void *)param.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        param.get()->type = type | 0x00020000 /* Out */;
        param.get()->pData = pPtr;
        HRESULT hr = uia_prov_call(this, handler_, 4, [&](auto *h) { return h->Dispatch(target_, index, param.get(), 1); });
        p_u.end();
        return hr;
    }
    HRESULT WINAPI CallMethod(UINT index, const UIAutomationParameter_ *pParams, UINT cParams) override
    {
        size_t bytes = 0;
        if (cParams > 0 && (__builtin_mul_overflow((size_t)cParams, sizeof(UIAutomationParameter_), &bytes) ||
                            !pParams || !tt_mem_readable(pParams, bytes)))
            return E_INVALIDARG;
        if (!handler_ || !target_) return UIA_E_NOTSUPPORTED_;
        return uia_prov_call(this, handler_, 4, [&](auto *h) { return h->Dispatch(target_, index, pParams, cParams); });
    }
};

} /* namespace tt_uia */
