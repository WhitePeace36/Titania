/*
 * uia_patterns.inc: UI Automation client pattern wrappers, TextRange/Array,
 * ProxyFactoryEntry/Mapping, EventHandlerGroup, and PatternInstance.
 *
 * Included in src/uiautomation.cpp after ComElement / acquire_node_from_com_element.
 * All COM classes live inside `namespace tt_uia` (external linkage per Check 10).
 */

namespace tt_uia {

static IUIAutomationElementArray_ *uia_make_elem_array(std::vector<IUIAutomationElement_ *> &&elems);
static IUIAutomationElement_ *uia_wrap_raw_prov(IRawElementProviderSimple_ *prov, bool is_v8);
static IRawElementProviderSimple_ *uia_extract_raw_prov(IUIAutomationElement_ *el);
static HRESULT uia_prov_sa_to_elem_array(SAFEARRAY *sa, bool is_v8, IUIAutomationElementArray_ **out);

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
            tt::com_release_safe(old_p2);
            tt::com_release_safe(old_p);
        }
        return (ULONG)r;
    }
    ComTextRange(ITextRangeProvider_ *p, bool is_v8) : prov_(p), is_v8_(is_v8)
    {
        if (prov_) {
            prov_->AddRef();
            prov_->QueryInterface(IID_ITextRangeProvider2_, (void **)&prov2_);
        }
        pthread_mutex_lock(&g_uia_lock);
        g_live_com_textranges.insert(this);
        pthread_mutex_unlock(&g_uia_lock);
    }
    ~ComTextRange()
    {
        if (prov2_) prov2_->Release();
        if (prov_) prov_->Release();
    }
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
        ITextRangeProvider_ *ret = held->prov_;
        if (ret) ret->AddRef();
        held->Release();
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
        if (!prov_) return UIA_E_NOTSUPPORTED_;
        ITextRangeProvider_ *cp = nullptr;
        HRESULT hr = prov_->Clone(&cp);
        if (hr < 0 || !cp) return hr;
        *cloned = new (std::nothrow) ComTextRange(cp, is_v8_);
        cp->Release();
        return *cloned ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI Compare(IUIAutomationTextRange_ *range, BOOL *areSame) override
    {
        if (!areSame || !tt_mem_writable(areSame, sizeof *areSame)) return E_POINTER;
        *areSame = FALSE;
        if (!range) return E_INVALIDARG;
        if (!prov_) return UIA_E_NOTSUPPORTED_;
        ITextRangeProvider_ *tp = extract_provider(range);
        if (!tp) return E_INVALIDARG;
        HRESULT hr = prov_->Compare(tp, areSame);
        tp->Release();
        return hr;
    }
    HRESULT WINAPI CompareEndpoints(int srcEndPoint, IUIAutomationTextRange_ *range, int targetEndPoint, int *compValue) override
    {
        if (!compValue || !tt_mem_writable(compValue, sizeof *compValue)) return E_POINTER;
        *compValue = 0;
        if (!range) return E_INVALIDARG;
        if (!prov_) return UIA_E_NOTSUPPORTED_;
        ITextRangeProvider_ *tp = extract_provider(range);
        if (!tp) return E_INVALIDARG;
        HRESULT hr = prov_->CompareEndpoints(srcEndPoint, tp, targetEndPoint, compValue);
        tp->Release();
        return hr;
    }
    HRESULT WINAPI ExpandToEnclosingUnit(int textUnit) override
    {
        return prov_ ? prov_->ExpandToEnclosingUnit(textUnit) : UIA_E_NOTSUPPORTED_;
    }
    HRESULT WINAPI FindAttribute(int attr, VARIANT val, BOOL backward, IUIAutomationTextRange_ **found) override
    {
        if (!found || !tt_mem_writable(found, sizeof *found)) return E_POINTER;
        *found = nullptr;
        if (!prov_) return UIA_E_NOTSUPPORTED_;
        ITextRangeProvider_ *fp = nullptr;
        HRESULT hr = prov_->FindAttribute(attr, val, backward, &fp);
        if (hr < 0 || !fp) return hr;
        *found = new (std::nothrow) ComTextRange(fp, is_v8_);
        fp->Release();
        return *found ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI FindText(BSTR text, BOOL backward, BOOL ignoreCase, IUIAutomationTextRange_ **found) override
    {
        if (!found || !tt_mem_writable(found, sizeof *found)) return E_POINTER;
        *found = nullptr;
        if (!prov_) return UIA_E_NOTSUPPORTED_;
        ITextRangeProvider_ *fp = nullptr;
        HRESULT hr = prov_->FindText(text, backward, ignoreCase, &fp);
        if (hr < 0 || !fp) return hr;
        *found = new (std::nothrow) ComTextRange(fp, is_v8_);
        fp->Release();
        return *found ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetAttributeValue(int attr, VARIANT *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof *value)) return E_POINTER;
        tt_VariantInit(value);
        return prov_ ? prov_->GetAttributeValue(attr, value) : UIA_E_NOTSUPPORTED_;
    }
    HRESULT WINAPI GetBoundingRectangles(SAFEARRAY **boundingRects) override
    {
        if (!boundingRects || !tt_mem_writable(boundingRects, sizeof *boundingRects)) return E_POINTER;
        *boundingRects = nullptr;
        return prov_ ? prov_->GetBoundingRectangles(boundingRects) : UIA_E_NOTSUPPORTED_;
    }
    HRESULT WINAPI GetEnclosingElement(IUIAutomationElement_ **enclosingElement) override
    {
        if (!enclosingElement || !tt_mem_writable(enclosingElement, sizeof *enclosingElement)) return E_POINTER;
        *enclosingElement = nullptr;
        if (!prov_) return UIA_E_NOTSUPPORTED_;
        IRawElementProviderSimple_ *ep = nullptr;
        HRESULT hr = prov_->GetEnclosingElement(&ep);
        if (hr < 0 || !ep) return hr;
        *enclosingElement = uia_wrap_raw_prov(ep, is_v8_);
        ep->Release();
        return *enclosingElement ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetText(int maxLength, BSTR *text) override
    {
        if (!text || !tt_mem_writable(text, sizeof *text)) return E_POINTER;
        *text = nullptr;
        return prov_ ? prov_->GetText(maxLength, text) : UIA_E_NOTSUPPORTED_;
    }
    HRESULT WINAPI Move(int unit, int count, int *moved) override
    {
        if (!moved || !tt_mem_writable(moved, sizeof *moved)) return E_POINTER;
        *moved = 0;
        return prov_ ? prov_->Move(unit, count, moved) : UIA_E_NOTSUPPORTED_;
    }
    HRESULT WINAPI MoveEndpointByUnit(int endpoint, int unit, int count, int *moved) override
    {
        if (!moved || !tt_mem_writable(moved, sizeof *moved)) return E_POINTER;
        *moved = 0;
        return prov_ ? prov_->MoveEndpointByUnit(endpoint, unit, count, moved) : UIA_E_NOTSUPPORTED_;
    }
    HRESULT WINAPI MoveEndpointByRange(int srcEndPoint, IUIAutomationTextRange_ *range, int targetEndPoint) override
    {
        if (!range) return E_INVALIDARG;
        if (!prov_) return UIA_E_NOTSUPPORTED_;
        ITextRangeProvider_ *tp = extract_provider(range);
        if (!tp) return E_INVALIDARG;
        HRESULT hr = prov_->MoveEndpointByRange(srcEndPoint, tp, targetEndPoint);
        tp->Release();
        return hr;
    }
    HRESULT WINAPI Select() override { return prov_ ? prov_->Select() : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI AddToSelection() override { return prov_ ? prov_->AddToSelection() : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI RemoveFromSelection() override { return prov_ ? prov_->RemoveFromSelection() : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI ScrollIntoView(BOOL alignToTop) override { return prov_ ? prov_->ScrollIntoView(alignToTop) : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI GetChildren(IUIAutomationElementArray_ **children) override
    {
        if (!children || !tt_mem_writable(children, sizeof *children)) return E_POINTER;
        *children = nullptr;
        if (!prov_) return UIA_E_NOTSUPPORTED_;
        SAFEARRAY *sa = nullptr;
        HRESULT hr = prov_->GetChildren(&sa);
        if (hr < 0) return hr;
        return uia_prov_sa_to_elem_array(sa, is_v8_, children);
    }
    /* IUIAutomationTextRange2 */
    HRESULT WINAPI ShowContextMenu() override
    {
        return prov2_ ? prov2_->ShowContextMenu() : UIA_E_NOTSUPPORTED_;
    }
};

static IUIAutomationTextRange_ *make_com_text_range(ITextRangeProvider_ *p, bool is_v8)
{
    return p ? new (std::nothrow) ComTextRange(p, is_v8) : nullptr;
}

class ComTextRangeArray final : public tt::Com<ComTextRangeArray, IUIAutomationTextRangeArray_> {
    std::vector<IUIAutomationTextRange_ *> items_;
public:
    explicit ComTextRangeArray(std::vector<IUIAutomationTextRange_ *> items) : items_(std::move(items)) {}
    ~ComTextRangeArray() { for (auto *r : items_) if (r) r->Release(); }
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
        *element = items_[(size_t)index];
        if (*element) (*element)->AddRef();
        return S_OK;
    }
};

static HRESULT uia_prov_sa_to_tr_array(SAFEARRAY *sa, bool is_v8, IUIAutomationTextRangeArray_ **out)
{
    std::vector<IUIAutomationTextRange_ *> ranges;
    if (sa) {
        VARTYPE vt = VT_EMPTY;
        LONG lb = 0, ub = -1;
        if (sa_get_vartype(sa, &vt) == S_OK && sa_get_lbound(sa, 1, &lb) == S_OK &&
            sa_get_ubound(sa, 1, &ub) == S_OK && ub >= lb) {
            size_t cnt = (size_t)((int64_t)ub - (int64_t)lb + 1);
            if (cnt > 4096) cnt = 4096;
            for (size_t i = 0; i < cnt; ++i) {
                LONG idx = lb + (LONG)i;
                IUnknown *unk = nullptr;
                if (vt == VT_VARIANT) {
                    VARIANT v = {};
                    if (sa_get_elem(sa, &idx, &v) == S_OK) {
                        if ((v.vt == VT_UNKNOWN || v.vt == VT_DISPATCH) && v.punkVal) {
                            unk = v.punkVal;
                            unk->AddRef();
                        }
                        tt_VariantClear(&v);
                    }
                } else if (vt == VT_UNKNOWN || vt == VT_DISPATCH) {
                    sa_get_elem(sa, &idx, &unk);
                }
                if (unk) {
                    ITextRangeProvider_ *trp = nullptr;
                    if (unk->QueryInterface(IID_ITextRangeProvider_, (void **)&trp) == S_OK && trp) {
                        if (auto *r = new (std::nothrow) ComTextRange(trp, is_v8)) ranges.push_back(r);
                        trp->Release();
                    }
                    unk->Release();
                }
            }
        }
        sa_destroy(sa);
    }
    *out = new (std::nothrow) ComTextRangeArray(std::move(ranges));
    if (!*out) { for (auto *r : ranges) if (r) r->Release(); return E_OUTOFMEMORY; }
    return S_OK;
}

static HRESULT uia_prov_sa_to_elem_array(SAFEARRAY *sa, bool is_v8, IUIAutomationElementArray_ **out)
{
    std::vector<IUIAutomationElement_ *> elems;
    if (sa) {
        VARTYPE vt = VT_EMPTY;
        LONG lb = 0, ub = -1;
        if (sa_get_vartype(sa, &vt) == S_OK && sa_get_lbound(sa, 1, &lb) == S_OK &&
            sa_get_ubound(sa, 1, &ub) == S_OK && ub >= lb) {
            size_t cnt = (size_t)((int64_t)ub - (int64_t)lb + 1);
            if (cnt > 4096) cnt = 4096;
            for (size_t i = 0; i < cnt; ++i) {
                LONG idx = lb + (LONG)i;
                IUnknown *unk = nullptr;
                if (vt == VT_VARIANT) {
                    VARIANT v = {};
                    if (sa_get_elem(sa, &idx, &v) == S_OK) {
                        if ((v.vt == VT_UNKNOWN || v.vt == VT_DISPATCH) && v.punkVal) {
                            unk = v.punkVal;
                            unk->AddRef();
                        }
                        tt_VariantClear(&v);
                    }
                } else if (vt == VT_UNKNOWN || vt == VT_DISPATCH) {
                    sa_get_elem(sa, &idx, &unk);
                }
                if (unk) {
                    IRawElementProviderSimple_ *rp = nullptr;
                    if (unk->QueryInterface(IID_IRawElementProviderSimple_, (void **)&rp) == S_OK && rp) {
                        if (IUIAutomationElement_ *el = uia_wrap_raw_prov(rp, is_v8)) elems.push_back(el);
                        rp->Release();
                    }
                    unk->Release();
                }
            }
        }
        sa_destroy(sa);
    }
    *out = uia_make_elem_array(std::move(elems));
    if (!*out) { for (auto *e : elems) if (e) e->Release(); return E_OUTOFMEMORY; }
    return S_OK;
}

/* ---- Client Pattern Wrappers ---- */

#define UIA_PAT_PROLOG(out, zero_val) \
    if (!(out) || !tt_mem_writable((out), sizeof *(out))) return E_POINTER; \
    *(out) = (zero_val); \
    if (!prov_) return UIA_E_NOTSUPPORTED_;

class ComInvokePattern final : public tt::Com<ComInvokePattern, IUIAutomationInvokePattern_> {
    IInvokeProvider_ *prov_;
public:
    explicit ComInvokePattern(IInvokeProvider_ *p) : prov_(p) { if (prov_) prov_->AddRef(); }
    ~ComInvokePattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationInvokePattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI Invoke() override { return prov_ ? prov_->Invoke() : UIA_E_NOTSUPPORTED_; }
};

class ComDockPattern final : public tt::Com<ComDockPattern, IUIAutomationDockPattern_> {
    IDockProvider_ *prov_;
public:
    explicit ComDockPattern(IDockProvider_ *p) : prov_(p) { if (prov_) prov_->AddRef(); }
    ~ComDockPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationDockPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI SetDockPosition(int dockPos) override { return prov_ ? prov_->SetDockPosition(dockPos) : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI get_CurrentDockPosition(int *r) override { UIA_PAT_PROLOG(r, 5); return prov_->get_DockPosition(r); }
    HRESULT WINAPI get_CachedDockPosition(int *r) override { return get_CurrentDockPosition(r); }
};

class ComExpandCollapsePattern final : public tt::Com<ComExpandCollapsePattern, IUIAutomationExpandCollapsePattern_> {
    IExpandCollapseProvider_ *prov_;
public:
    explicit ComExpandCollapsePattern(IExpandCollapseProvider_ *p) : prov_(p) { if (prov_) prov_->AddRef(); }
    ~ComExpandCollapsePattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationExpandCollapsePattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI Expand() override { return prov_ ? prov_->Expand() : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI Collapse() override { return prov_ ? prov_->Collapse() : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI get_CurrentExpandCollapseState(int *r) override { UIA_PAT_PROLOG(r, 0); return prov_->get_ExpandCollapseState(r); }
    HRESULT WINAPI get_CachedExpandCollapseState(int *r) override { return get_CurrentExpandCollapseState(r); }
};

class ComGridPattern final : public tt::Com<ComGridPattern, IUIAutomationGridPattern_> {
    IGridProvider_ *prov_;
    bool is_v8_;
public:
    ComGridPattern(IGridProvider_ *p, bool v8) : prov_(p), is_v8_(v8) { if (prov_) prov_->AddRef(); }
    ~ComGridPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationGridPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI GetItem(int row, int col, IUIAutomationElement_ **el) override
    {
        UIA_PAT_PROLOG(el, nullptr);
        IRawElementProviderSimple_ *rp = nullptr;
        HRESULT hr = prov_->GetItem(row, col, &rp);
        if (hr < 0 || !rp) return hr;
        *el = uia_wrap_raw_prov(rp, is_v8_);
        rp->Release();
        return *el ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_CurrentRowCount(int *r) override { UIA_PAT_PROLOG(r, 0); return prov_->get_RowCount(r); }
    HRESULT WINAPI get_CurrentColumnCount(int *r) override { UIA_PAT_PROLOG(r, 0); return prov_->get_ColumnCount(r); }
    HRESULT WINAPI get_CachedRowCount(int *r) override { return get_CurrentRowCount(r); }
    HRESULT WINAPI get_CachedColumnCount(int *r) override { return get_CurrentColumnCount(r); }
};

class ComGridItemPattern final : public tt::Com<ComGridItemPattern, IUIAutomationGridItemPattern_> {
    IGridItemProvider_ *prov_;
    bool is_v8_;
public:
    ComGridItemPattern(IGridItemProvider_ *p, bool v8) : prov_(p), is_v8_(v8) { if (prov_) prov_->AddRef(); }
    ~ComGridItemPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationGridItemPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI get_CurrentContainingGrid(IUIAutomationElement_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        IRawElementProviderSimple_ *rp = nullptr;
        HRESULT hr = prov_->get_ContainingGrid(&rp);
        if (hr < 0 || !rp) return hr;
        *r = uia_wrap_raw_prov(rp, is_v8_);
        rp->Release();
        return *r ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_CurrentRow(int *r) override { UIA_PAT_PROLOG(r, 0); return prov_->get_Row(r); }
    HRESULT WINAPI get_CurrentColumn(int *r) override { UIA_PAT_PROLOG(r, 0); return prov_->get_Column(r); }
    HRESULT WINAPI get_CurrentRowSpan(int *r) override { UIA_PAT_PROLOG(r, 1); return prov_->get_RowSpan(r); }
    HRESULT WINAPI get_CurrentColumnSpan(int *r) override { UIA_PAT_PROLOG(r, 1); return prov_->get_ColumnSpan(r); }
    HRESULT WINAPI get_CachedContainingGrid(IUIAutomationElement_ **r) override { return get_CurrentContainingGrid(r); }
    HRESULT WINAPI get_CachedRow(int *r) override { return get_CurrentRow(r); }
    HRESULT WINAPI get_CachedColumn(int *r) override { return get_CurrentColumn(r); }
    HRESULT WINAPI get_CachedRowSpan(int *r) override { return get_CurrentRowSpan(r); }
    HRESULT WINAPI get_CachedColumnSpan(int *r) override { return get_CurrentColumnSpan(r); }
};

class ComMultipleViewPattern final : public tt::Com<ComMultipleViewPattern, IUIAutomationMultipleViewPattern_> {
    IMultipleViewProvider_ *prov_;
public:
    explicit ComMultipleViewPattern(IMultipleViewProvider_ *p) : prov_(p) { if (prov_) prov_->AddRef(); }
    ~ComMultipleViewPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationMultipleViewPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI GetViewName(int view, BSTR *name) override { UIA_PAT_PROLOG(name, nullptr); return prov_->GetViewName(view, name); }
    HRESULT WINAPI SetCurrentView(int view) override { return prov_ ? prov_->SetCurrentView(view) : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI get_CurrentCurrentView(int *r) override { UIA_PAT_PROLOG(r, 0); return prov_->get_CurrentView(r); }
    HRESULT WINAPI GetCurrentSupportedViews(SAFEARRAY **r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->GetSupportedViews(r); }
    HRESULT WINAPI get_CachedCurrentView(int *r) override { return get_CurrentCurrentView(r); }
    HRESULT WINAPI GetCachedSupportedViews(SAFEARRAY **r) override { return GetCurrentSupportedViews(r); }
};

class ComObjectModelPattern final : public tt::Com<ComObjectModelPattern, IUIAutomationObjectModelPattern_> {
    IObjectModelProvider_ *prov_;
public:
    explicit ComObjectModelPattern(IObjectModelProvider_ *p) : prov_(p) { if (prov_) prov_->AddRef(); }
    ~ComObjectModelPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationObjectModelPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI GetUnderlyingObjectModel(IUnknown **r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->GetUnderlyingObjectModel(r); }
};

class ComRangeValuePattern final : public tt::Com<ComRangeValuePattern, IUIAutomationRangeValuePattern_> {
    IRangeValueProvider_ *prov_;
public:
    explicit ComRangeValuePattern(IRangeValueProvider_ *p) : prov_(p) { if (prov_) prov_->AddRef(); }
    ~ComRangeValuePattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationRangeValuePattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI SetValue(double val) override { return prov_ ? prov_->SetValue(val) : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI get_CurrentValue(double *r) override { UIA_PAT_PROLOG(r, 0.0); return prov_->get_Value(r); }
    HRESULT WINAPI get_CurrentIsReadOnly(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return prov_->get_IsReadOnly(r); }
    HRESULT WINAPI get_CurrentMaximum(double *r) override { UIA_PAT_PROLOG(r, 0.0); return prov_->get_Maximum(r); }
    HRESULT WINAPI get_CurrentMinimum(double *r) override { UIA_PAT_PROLOG(r, 0.0); return prov_->get_Minimum(r); }
    HRESULT WINAPI get_CurrentLargeChange(double *r) override { UIA_PAT_PROLOG(r, 0.0); return prov_->get_LargeChange(r); }
    HRESULT WINAPI get_CurrentSmallChange(double *r) override { UIA_PAT_PROLOG(r, 0.0); return prov_->get_SmallChange(r); }
    HRESULT WINAPI get_CachedValue(double *r) override { return get_CurrentValue(r); }
    HRESULT WINAPI get_CachedIsReadOnly(BOOL *r) override { return get_CurrentIsReadOnly(r); }
    HRESULT WINAPI get_CachedMaximum(double *r) override { return get_CurrentMaximum(r); }
    HRESULT WINAPI get_CachedMinimum(double *r) override { return get_CurrentMinimum(r); }
    HRESULT WINAPI get_CachedLargeChange(double *r) override { return get_CurrentLargeChange(r); }
    HRESULT WINAPI get_CachedSmallChange(double *r) override { return get_CurrentSmallChange(r); }
};

class ComScrollPattern final : public tt::Com<ComScrollPattern, IUIAutomationScrollPattern_> {
    IScrollProvider_ *prov_;
public:
    explicit ComScrollPattern(IScrollProvider_ *p) : prov_(p) { if (prov_) prov_->AddRef(); }
    ~ComScrollPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationScrollPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI Scroll(int h, int v) override { return prov_ ? prov_->Scroll(h, v) : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI SetScrollPercent(double h, double v) override { return prov_ ? prov_->SetScrollPercent(h, v) : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI get_CurrentHorizontalScrollPercent(double *r) override { UIA_PAT_PROLOG(r, -1.0); return prov_->get_HorizontalScrollPercent(r); }
    HRESULT WINAPI get_CurrentVerticalScrollPercent(double *r) override { UIA_PAT_PROLOG(r, -1.0); return prov_->get_VerticalScrollPercent(r); }
    HRESULT WINAPI get_CurrentHorizontalViewSize(double *r) override { UIA_PAT_PROLOG(r, 100.0); return prov_->get_HorizontalViewSize(r); }
    HRESULT WINAPI get_CurrentVerticalViewSize(double *r) override { UIA_PAT_PROLOG(r, 100.0); return prov_->get_VerticalViewSize(r); }
    HRESULT WINAPI get_CurrentHorizontallyScrollable(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return prov_->get_HorizontallyScrollable(r); }
    HRESULT WINAPI get_CurrentVerticallyScrollable(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return prov_->get_VerticallyScrollable(r); }
    HRESULT WINAPI get_CachedHorizontalScrollPercent(double *r) override { return get_CurrentHorizontalScrollPercent(r); }
    HRESULT WINAPI get_CachedVerticalScrollPercent(double *r) override { return get_CurrentVerticalScrollPercent(r); }
    HRESULT WINAPI get_CachedHorizontalViewSize(double *r) override { return get_CurrentHorizontalViewSize(r); }
    HRESULT WINAPI get_CachedVerticalViewSize(double *r) override { return get_CurrentVerticalViewSize(r); }
    HRESULT WINAPI get_CachedHorizontallyScrollable(BOOL *r) override { return get_CurrentHorizontallyScrollable(r); }
    HRESULT WINAPI get_CachedVerticallyScrollable(BOOL *r) override { return get_CurrentVerticallyScrollable(r); }
};

class ComScrollItemPattern final : public tt::Com<ComScrollItemPattern, IUIAutomationScrollItemPattern_> {
    IScrollItemProvider_ *prov_;
public:
    explicit ComScrollItemPattern(IScrollItemProvider_ *p) : prov_(p) { if (prov_) prov_->AddRef(); }
    ~ComScrollItemPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationScrollItemPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI ScrollIntoView() override { return prov_ ? prov_->ScrollIntoView() : UIA_E_NOTSUPPORTED_; }
};

class ComSelectionPattern final : public tt::Com<ComSelectionPattern, IUIAutomationSelectionPattern_> {
    ISelectionProvider_ *prov_;
    bool is_v8_;
public:
    ComSelectionPattern(ISelectionProvider_ *p, bool v8) : prov_(p), is_v8_(v8) { if (prov_) prov_->AddRef(); }
    ~ComSelectionPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationSelectionPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI GetCurrentSelection(IUIAutomationElementArray_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = prov_->GetSelection(&sa);
        if (hr < 0) return hr;
        return uia_prov_sa_to_elem_array(sa, is_v8_, r);
    }
    HRESULT WINAPI get_CurrentCanSelectMultiple(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return prov_->get_CanSelectMultiple(r); }
    HRESULT WINAPI get_CurrentIsSelectionRequired(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return prov_->get_IsSelectionRequired(r); }
    HRESULT WINAPI GetCachedSelection(IUIAutomationElementArray_ **r) override { return GetCurrentSelection(r); }
    HRESULT WINAPI get_CachedCanSelectMultiple(BOOL *r) override { return get_CurrentCanSelectMultiple(r); }
    HRESULT WINAPI get_CachedIsSelectionRequired(BOOL *r) override { return get_CurrentIsSelectionRequired(r); }
};

class ComSelectionItemPattern final : public tt::Com<ComSelectionItemPattern, IUIAutomationSelectionItemPattern_> {
    ISelectionItemProvider_ *prov_;
    bool is_v8_;
public:
    ComSelectionItemPattern(ISelectionItemProvider_ *p, bool v8) : prov_(p), is_v8_(v8) { if (prov_) prov_->AddRef(); }
    ~ComSelectionItemPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationSelectionItemPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI Select() override { return prov_ ? prov_->Select() : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI AddToSelection() override { return prov_ ? prov_->AddToSelection() : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI RemoveFromSelection() override { return prov_ ? prov_->RemoveFromSelection() : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI get_CurrentIsSelected(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return prov_->get_IsSelected(r); }
    HRESULT WINAPI get_CurrentSelectionContainer(IUIAutomationElement_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        IRawElementProviderSimple_ *rp = nullptr;
        HRESULT hr = prov_->get_SelectionContainer(&rp);
        if (hr < 0 || !rp) return hr;
        *r = uia_wrap_raw_prov(rp, is_v8_);
        rp->Release();
        return *r ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_CachedIsSelected(BOOL *r) override { return get_CurrentIsSelected(r); }
    HRESULT WINAPI get_CachedSelectionContainer(IUIAutomationElement_ **r) override { return get_CurrentSelectionContainer(r); }
};

class ComSynchronizedInputPattern final : public tt::Com<ComSynchronizedInputPattern, IUIAutomationSynchronizedInputPattern_> {
    ISynchronizedInputProvider_ *prov_;
public:
    explicit ComSynchronizedInputPattern(ISynchronizedInputProvider_ *p) : prov_(p) { if (prov_) prov_->AddRef(); }
    ~ComSynchronizedInputPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationSynchronizedInputPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI StartListening(int inputType) override { return prov_ ? prov_->StartListening(inputType) : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI Cancel() override { return prov_ ? prov_->Cancel() : UIA_E_NOTSUPPORTED_; }
};

class ComTablePattern final : public tt::Com<ComTablePattern, IUIAutomationTablePattern_> {
    ITableProvider_ *prov_;
    bool is_v8_;
public:
    ComTablePattern(ITableProvider_ *p, bool v8) : prov_(p), is_v8_(v8) { if (prov_) prov_->AddRef(); }
    ~ComTablePattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationTablePattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI GetCurrentRowHeaders(IUIAutomationElementArray_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = prov_->GetRowHeaders(&sa);
        if (hr < 0) return hr;
        return uia_prov_sa_to_elem_array(sa, is_v8_, r);
    }
    HRESULT WINAPI GetCurrentColumnHeaders(IUIAutomationElementArray_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = prov_->GetColumnHeaders(&sa);
        if (hr < 0) return hr;
        return uia_prov_sa_to_elem_array(sa, is_v8_, r);
    }
    HRESULT WINAPI get_CurrentRowOrColumnMajor(int *r) override { UIA_PAT_PROLOG(r, 2); return prov_->get_RowOrColumnMajor(r); }
    HRESULT WINAPI GetCachedRowHeaders(IUIAutomationElementArray_ **r) override { return GetCurrentRowHeaders(r); }
    HRESULT WINAPI GetCachedColumnHeaders(IUIAutomationElementArray_ **r) override { return GetCurrentColumnHeaders(r); }
    HRESULT WINAPI get_CachedRowOrColumnMajor(int *r) override { return get_CurrentRowOrColumnMajor(r); }
};

class ComTableItemPattern final : public tt::Com<ComTableItemPattern, IUIAutomationTableItemPattern_> {
    ITableItemProvider_ *prov_;
    bool is_v8_;
public:
    ComTableItemPattern(ITableItemProvider_ *p, bool v8) : prov_(p), is_v8_(v8) { if (prov_) prov_->AddRef(); }
    ~ComTableItemPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationTableItemPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI GetCurrentRowHeaderItems(IUIAutomationElementArray_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = prov_->GetRowHeaderItems(&sa);
        if (hr < 0) return hr;
        return uia_prov_sa_to_elem_array(sa, is_v8_, r);
    }
    HRESULT WINAPI GetCurrentColumnHeaderItems(IUIAutomationElementArray_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = prov_->GetColumnHeaderItems(&sa);
        if (hr < 0) return hr;
        return uia_prov_sa_to_elem_array(sa, is_v8_, r);
    }
    HRESULT WINAPI GetCachedRowHeaderItems(IUIAutomationElementArray_ **r) override { return GetCurrentRowHeaderItems(r); }
    HRESULT WINAPI GetCachedColumnHeaderItems(IUIAutomationElementArray_ **r) override { return GetCurrentColumnHeaderItems(r); }
};

class ComTogglePattern final : public tt::Com<ComTogglePattern, IUIAutomationTogglePattern_> {
    IToggleProvider_ *prov_;
public:
    explicit ComTogglePattern(IToggleProvider_ *p) : prov_(p) { if (prov_) prov_->AddRef(); }
    ~ComTogglePattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationTogglePattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI Toggle() override { return prov_ ? prov_->Toggle() : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI get_CurrentToggleState(int *r) override { UIA_PAT_PROLOG(r, 0); return prov_->get_ToggleState(r); }
    HRESULT WINAPI get_CachedToggleState(int *r) override { return get_CurrentToggleState(r); }
};

class ComTransformPattern final : public tt::Com<ComTransformPattern, IUIAutomationTransformPattern2_> {
    ITransformProvider_ *prov_ = nullptr;
    ITransformProvider2_ *prov2_ = nullptr;
    bool expose_v2_ = false;
public:
    ComTransformPattern(ITransformProvider_ *p, ITransformProvider2_ *p2, bool v2)
        : prov_(p), prov2_(p2), expose_v2_(v2 || p2 != nullptr)
    {
        if (prov_) prov_->AddRef();
        if (prov2_) prov2_->AddRef();
        if (!prov_ && prov2_) { prov_ = prov2_; prov_->AddRef(); }
        if (!prov2_ && prov_) prov_->QueryInterface(IID_ITransformProvider2_, (void **)&prov2_);
        if (prov2_) expose_v2_ = true;
    }
    ~ComTransformPattern() { if (prov2_) prov2_->Release(); if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = expose_v2_
            ? qi(iid, out, { &IID_IUIAutomationTransformPattern_, &IID_IUIAutomationTransformPattern2_ })
            : qi(iid, out, { &IID_IUIAutomationTransformPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI Move(double x, double y) override { return prov_ ? prov_->Move(x, y) : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI Resize(double w, double h) override { return prov_ ? prov_->Resize(w, h) : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI Rotate(double deg) override { return prov_ ? prov_->Rotate(deg) : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI get_CurrentCanMove(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return prov_->get_CanMove(r); }
    HRESULT WINAPI get_CurrentCanResize(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return prov_->get_CanResize(r); }
    HRESULT WINAPI get_CurrentCanRotate(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return prov_->get_CanRotate(r); }
    HRESULT WINAPI get_CachedCanMove(BOOL *r) override { return get_CurrentCanMove(r); }
    HRESULT WINAPI get_CachedCanResize(BOOL *r) override { return get_CurrentCanResize(r); }
    HRESULT WINAPI get_CachedCanRotate(BOOL *r) override { return get_CurrentCanRotate(r); }
    /* IUIAutomationTransformPattern2 */
    HRESULT WINAPI Zoom(double z) override { return prov2_ ? prov2_->Zoom(z) : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI ZoomByUnit(int u) override { return prov2_ ? prov2_->ZoomByUnit(u) : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI get_CurrentCanZoom(BOOL *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof *r)) return E_POINTER;
        *r = FALSE;
        return prov2_ ? prov2_->get_CanZoom(r) : UIA_E_NOTSUPPORTED_;
    }
    HRESULT WINAPI get_CachedCanZoom(BOOL *r) override { return get_CurrentCanZoom(r); }
    HRESULT WINAPI get_CurrentZoomLevel(double *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof *r)) return E_POINTER;
        *r = 1.0;
        return prov2_ ? prov2_->get_ZoomLevel(r) : UIA_E_NOTSUPPORTED_;
    }
    HRESULT WINAPI get_CachedZoomLevel(double *r) override { return get_CurrentZoomLevel(r); }
    HRESULT WINAPI get_CurrentZoomMinimum(double *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof *r)) return E_POINTER;
        *r = 1.0;
        return prov2_ ? prov2_->get_ZoomMinimum(r) : UIA_E_NOTSUPPORTED_;
    }
    HRESULT WINAPI get_CachedZoomMinimum(double *r) override { return get_CurrentZoomMinimum(r); }
    HRESULT WINAPI get_CurrentZoomMaximum(double *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof *r)) return E_POINTER;
        *r = 1.0;
        return prov2_ ? prov2_->get_ZoomMaximum(r) : UIA_E_NOTSUPPORTED_;
    }
    HRESULT WINAPI get_CachedZoomMaximum(double *r) override { return get_CurrentZoomMaximum(r); }
};

class ComValuePattern final : public tt::Com<ComValuePattern, IUIAutomationValuePattern_> {
    IValueProvider_ *prov_;
public:
    explicit ComValuePattern(IValueProvider_ *p) : prov_(p) { if (prov_) prov_->AddRef(); }
    ~ComValuePattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationValuePattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI SetValue(BSTR val) override
    {
        if (val && !tt_mem_readable(val, sizeof(WCHAR))) return E_INVALIDARG;
        return prov_ ? prov_->SetValue(val) : UIA_E_NOTSUPPORTED_;
    }
    HRESULT WINAPI get_CurrentValue(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->get_Value(r); }
    HRESULT WINAPI get_CurrentIsReadOnly(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return prov_->get_IsReadOnly(r); }
    HRESULT WINAPI get_CachedValue(BSTR *r) override { return get_CurrentValue(r); }
    HRESULT WINAPI get_CachedIsReadOnly(BOOL *r) override { return get_CurrentIsReadOnly(r); }
};

class ComWindowPattern final : public tt::Com<ComWindowPattern, IUIAutomationWindowPattern_> {
    IWindowProvider_ *prov_;
public:
    explicit ComWindowPattern(IWindowProvider_ *p) : prov_(p) { if (prov_) prov_->AddRef(); }
    ~ComWindowPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationWindowPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI Close() override { return prov_ ? prov_->Close() : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI WaitForInputIdle(int ms, BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return prov_->WaitForInputIdle(ms, r); }
    HRESULT WINAPI SetWindowVisualState(int st) override { return prov_ ? prov_->SetVisualState(st) : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI get_CurrentCanMaximize(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return prov_->get_CanMaximize(r); }
    HRESULT WINAPI get_CurrentCanMinimize(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return prov_->get_CanMinimize(r); }
    HRESULT WINAPI get_CurrentIsModal(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return prov_->get_IsModal(r); }
    HRESULT WINAPI get_CurrentIsTopmost(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return prov_->get_IsTopmost(r); }
    HRESULT WINAPI get_CurrentWindowVisualState(int *r) override { UIA_PAT_PROLOG(r, 0); return prov_->get_WindowVisualState(r); }
    HRESULT WINAPI get_CurrentWindowInteractionState(int *r) override { UIA_PAT_PROLOG(r, 0); return prov_->get_WindowInteractionState(r); }
    HRESULT WINAPI get_CachedCanMaximize(BOOL *r) override { return get_CurrentCanMaximize(r); }
    HRESULT WINAPI get_CachedCanMinimize(BOOL *r) override { return get_CurrentCanMinimize(r); }
    HRESULT WINAPI get_CachedIsModal(BOOL *r) override { return get_CurrentIsModal(r); }
    HRESULT WINAPI get_CachedIsTopmost(BOOL *r) override { return get_CurrentIsTopmost(r); }
    HRESULT WINAPI get_CachedWindowVisualState(int *r) override { return get_CurrentWindowVisualState(r); }
    HRESULT WINAPI get_CachedWindowInteractionState(int *r) override { return get_CurrentWindowInteractionState(r); }
};

class ComTextPattern final : public tt::Com<ComTextPattern, IUIAutomationTextPattern2_> {
    ITextProvider_ *prov_ = nullptr;
    ITextProvider2_ *prov2_ = nullptr;
    bool expose_v2_ = false;
    bool is_v8_ = false;
public:
    ComTextPattern(ITextProvider_ *p, ITextProvider2_ *p2, bool v2, bool is_v8)
        : prov_(p), prov2_(p2), expose_v2_(v2 || p2 != nullptr), is_v8_(is_v8)
    {
        if (prov_) prov_->AddRef();
        if (prov2_) prov2_->AddRef();
        if (!prov_ && prov2_) { prov_ = prov2_; prov_->AddRef(); }
        if (!prov2_ && prov_) prov_->QueryInterface(IID_ITextProvider2_, (void **)&prov2_);
        if (prov2_) expose_v2_ = true;
    }
    ~ComTextPattern() { if (prov2_) prov2_->Release(); if (prov_) prov_->Release(); }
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
        ITextRangeProvider_ *trp = nullptr;
        UiaPoint_ up = { (double)pt.x, (double)pt.y };
        HRESULT hr = prov_->RangeFromPoint(up, &trp);
        if (hr < 0 || !trp) return hr;
        *range = new (std::nothrow) ComTextRange(trp, is_v8_);
        trp->Release();
        return *range ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI RangeFromChild(IUIAutomationElement_ *child, IUIAutomationTextRange_ **range) override
    {
        UIA_PAT_PROLOG(range, nullptr);
        IRawElementProviderSimple_ *cp = child ? uia_extract_raw_prov(child) : nullptr;
        if (child && !cp) return E_INVALIDARG;
        ITextRangeProvider_ *trp = nullptr;
        HRESULT hr = prov_->RangeFromChild(cp, &trp);
        if (cp) cp->Release();
        if (hr < 0 || !trp) return hr;
        *range = new (std::nothrow) ComTextRange(trp, is_v8_);
        trp->Release();
        return *range ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetSelection(IUIAutomationTextRangeArray_ **ranges) override
    {
        UIA_PAT_PROLOG(ranges, nullptr);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = prov_->GetSelection(&sa);
        if (hr < 0) return hr;
        return uia_prov_sa_to_tr_array(sa, is_v8_, ranges);
    }
    HRESULT WINAPI GetVisibleRanges(IUIAutomationTextRangeArray_ **ranges) override
    {
        UIA_PAT_PROLOG(ranges, nullptr);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = prov_->GetVisibleRanges(&sa);
        if (hr < 0) return hr;
        return uia_prov_sa_to_tr_array(sa, is_v8_, ranges);
    }
    HRESULT WINAPI get_DocumentRange(IUIAutomationTextRange_ **range) override
    {
        UIA_PAT_PROLOG(range, nullptr);
        ITextRangeProvider_ *trp = nullptr;
        HRESULT hr = prov_->get_DocumentRange(&trp);
        if (hr < 0 || !trp) return hr;
        *range = new (std::nothrow) ComTextRange(trp, is_v8_);
        trp->Release();
        return *range ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_SupportedTextSelection(int *r) override
    {
        UIA_PAT_PROLOG(r, 0);
        return prov_->get_SupportedTextSelection(r);
    }
    /* IUIAutomationTextPattern2 */
    HRESULT WINAPI RangeFromAnnotation(IUIAutomationElement_ *annotation, IUIAutomationTextRange_ **range) override
    {
        if (!range || !tt_mem_writable(range, sizeof *range)) return E_POINTER;
        *range = nullptr;
        if (!prov2_) return UIA_E_NOTSUPPORTED_;
        IRawElementProviderSimple_ *ap = annotation ? uia_extract_raw_prov(annotation) : nullptr;
        if (annotation && !ap) return E_INVALIDARG;
        ITextRangeProvider_ *trp = nullptr;
        HRESULT hr = prov2_->RangeFromAnnotation(ap, &trp);
        if (ap) ap->Release();
        if (hr < 0 || !trp) return hr;
        *range = new (std::nothrow) ComTextRange(trp, is_v8_);
        trp->Release();
        return *range ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetCaretRange(BOOL *isActive, IUIAutomationTextRange_ **range) override
    {
        if (isActive && tt_mem_writable(isActive, sizeof *isActive)) *isActive = FALSE;
        if (range && tt_mem_writable(range, sizeof *range)) *range = nullptr;
        if (!isActive || !range || !tt_mem_writable(isActive, sizeof *isActive) || !tt_mem_writable(range, sizeof *range))
            return E_POINTER;
        if (!prov2_) return UIA_E_NOTSUPPORTED_;
        ITextRangeProvider_ *trp = nullptr;
        HRESULT hr = prov2_->GetCaretRange(isActive, &trp);
        if (hr < 0 || !trp) return hr;
        *range = new (std::nothrow) ComTextRange(trp, is_v8_);
        trp->Release();
        return *range ? S_OK : E_OUTOFMEMORY;
    }
};

class ComTextEditPattern final : public tt::Com<ComTextEditPattern, IUIAutomationTextEditPattern_> {
    ITextEditProvider_ *prov_;
    bool is_v8_;
public:
    ComTextEditPattern(ITextEditProvider_ *p, bool v8) : prov_(p), is_v8_(v8) { if (prov_) prov_->AddRef(); }
    ~ComTextEditPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationTextPattern_, &IID_IUIAutomationTextEditPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI RangeFromPoint(POINT pt, IUIAutomationTextRange_ **range) override
    {
        UIA_PAT_PROLOG(range, nullptr);
        ITextRangeProvider_ *trp = nullptr;
        HRESULT hr = prov_->RangeFromPoint(UiaPoint_{ (double)pt.x, (double)pt.y }, &trp);
        if (hr < 0 || !trp) return hr;
        *range = new (std::nothrow) ComTextRange(trp, is_v8_);
        trp->Release();
        return *range ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI RangeFromChild(IUIAutomationElement_ *child, IUIAutomationTextRange_ **range) override
    {
        UIA_PAT_PROLOG(range, nullptr);
        IRawElementProviderSimple_ *cp = child ? uia_extract_raw_prov(child) : nullptr;
        if (child && !cp) return E_INVALIDARG;
        ITextRangeProvider_ *trp = nullptr;
        HRESULT hr = prov_->RangeFromChild(cp, &trp);
        if (cp) cp->Release();
        if (hr < 0 || !trp) return hr;
        *range = new (std::nothrow) ComTextRange(trp, is_v8_);
        trp->Release();
        return *range ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetSelection(IUIAutomationTextRangeArray_ **ranges) override
    {
        UIA_PAT_PROLOG(ranges, nullptr);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = prov_->GetSelection(&sa);
        if (hr < 0) return hr;
        return uia_prov_sa_to_tr_array(sa, is_v8_, ranges);
    }
    HRESULT WINAPI GetVisibleRanges(IUIAutomationTextRangeArray_ **ranges) override
    {
        UIA_PAT_PROLOG(ranges, nullptr);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = prov_->GetVisibleRanges(&sa);
        if (hr < 0) return hr;
        return uia_prov_sa_to_tr_array(sa, is_v8_, ranges);
    }
    HRESULT WINAPI get_DocumentRange(IUIAutomationTextRange_ **range) override
    {
        UIA_PAT_PROLOG(range, nullptr);
        ITextRangeProvider_ *trp = nullptr;
        HRESULT hr = prov_->get_DocumentRange(&trp);
        if (hr < 0 || !trp) return hr;
        *range = new (std::nothrow) ComTextRange(trp, is_v8_);
        trp->Release();
        return *range ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_SupportedTextSelection(int *r) override { UIA_PAT_PROLOG(r, 0); return prov_->get_SupportedTextSelection(r); }
    HRESULT WINAPI GetActiveComposition(IUIAutomationTextRange_ **range) override
    {
        UIA_PAT_PROLOG(range, nullptr);
        ITextRangeProvider_ *trp = nullptr;
        HRESULT hr = prov_->GetActiveComposition(&trp);
        if (hr < 0 || !trp) return hr;
        *range = new (std::nothrow) ComTextRange(trp, is_v8_);
        trp->Release();
        return *range ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetConversionTarget(IUIAutomationTextRange_ **range) override
    {
        UIA_PAT_PROLOG(range, nullptr);
        ITextRangeProvider_ *trp = nullptr;
        HRESULT hr = prov_->GetConversionTarget(&trp);
        if (hr < 0 || !trp) return hr;
        *range = new (std::nothrow) ComTextRange(trp, is_v8_);
        trp->Release();
        return *range ? S_OK : E_OUTOFMEMORY;
    }
};

class ComCustomNavigationPattern final : public tt::Com<ComCustomNavigationPattern, IUIAutomationCustomNavigationPattern_> {
    ICustomNavigationProvider_ *prov_;
    bool is_v8_;
public:
    ComCustomNavigationPattern(ICustomNavigationProvider_ *p, bool v8) : prov_(p), is_v8_(v8) { if (prov_) prov_->AddRef(); }
    ~ComCustomNavigationPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationCustomNavigationPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI Navigate(int dir, IUIAutomationElement_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        IRawElementProviderSimple_ *rp = nullptr;
        HRESULT hr = prov_->Navigate(dir, &rp);
        if (hr < 0 || !rp) return hr;
        *r = uia_wrap_raw_prov(rp, is_v8_);
        rp->Release();
        return *r ? S_OK : E_OUTOFMEMORY;
    }
};

class ComLegacyIAccessiblePattern final : public tt::Com<ComLegacyIAccessiblePattern, IUIAutomationLegacyIAccessiblePattern_> {
    ILegacyIAccessibleProvider_ *prov_;
    bool is_v8_;
public:
    ComLegacyIAccessiblePattern(ILegacyIAccessibleProvider_ *p, bool v8) : prov_(p), is_v8_(v8) { if (prov_) prov_->AddRef(); }
    ~ComLegacyIAccessiblePattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationLegacyIAccessiblePattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI Select(LONG flagsSelect) override { return prov_ ? prov_->Select(flagsSelect) : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI DoDefaultAction() override { return prov_ ? prov_->DoDefaultAction() : UIA_E_NOTSUPPORTED_; }
    HRESULT WINAPI SetValue(const WCHAR *szValue) override
    {
        if (szValue && !tt_mem_readable(szValue, sizeof(WCHAR))) return E_INVALIDARG;
        return prov_ ? prov_->SetValue(szValue) : UIA_E_NOTSUPPORTED_;
    }
    HRESULT WINAPI get_CurrentChildId(int *r) override { UIA_PAT_PROLOG(r, 0); return prov_->get_ChildId(r); }
    HRESULT WINAPI get_CurrentName(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->get_Name(r); }
    HRESULT WINAPI get_CurrentValue(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->get_Value(r); }
    HRESULT WINAPI get_CurrentDescription(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->get_Description(r); }
    HRESULT WINAPI get_CurrentRole(DWORD *r) override { UIA_PAT_PROLOG(r, 0); return prov_->get_Role(r); }
    HRESULT WINAPI get_CurrentState(DWORD *r) override { UIA_PAT_PROLOG(r, 0); return prov_->get_State(r); }
    HRESULT WINAPI get_CurrentHelp(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->get_Help(r); }
    HRESULT WINAPI get_CurrentKeyboardShortcut(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->get_KeyboardShortcut(r); }
    HRESULT WINAPI GetCurrentSelection(IUIAutomationElementArray_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = prov_->GetSelection(&sa);
        if (hr < 0) return hr;
        return uia_prov_sa_to_elem_array(sa, is_v8_, r);
    }
    HRESULT WINAPI get_CurrentDefaultAction(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->get_DefaultAction(r); }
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
    HRESULT WINAPI GetIAccessible(IAccessible_uia_ **r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->GetIAccessible(r); }
};

class ComItemContainerPattern final : public tt::Com<ComItemContainerPattern, IUIAutomationItemContainerPattern_> {
    IItemContainerProvider_ *prov_;
    bool is_v8_;
public:
    ComItemContainerPattern(IItemContainerProvider_ *p, bool v8) : prov_(p), is_v8_(v8) { if (prov_) prov_->AddRef(); }
    ~ComItemContainerPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationItemContainerPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI FindItemByProperty(IUIAutomationElement_ *startAfter, int propId, VARIANT val, IUIAutomationElement_ **found) override
    {
        UIA_PAT_PROLOG(found, nullptr);
        IRawElementProviderSimple_ *sp = startAfter ? uia_extract_raw_prov(startAfter) : nullptr;
        if (startAfter && !sp) return E_INVALIDARG;
        IRawElementProviderSimple_ *fp = nullptr;
        HRESULT hr = prov_->FindItemByProperty(sp, propId, val, &fp);
        if (sp) sp->Release();
        if (hr < 0 || !fp) return hr;
        *found = uia_wrap_raw_prov(fp, is_v8_);
        fp->Release();
        return *found ? S_OK : E_OUTOFMEMORY;
    }
};

class ComVirtualizedItemPattern final : public tt::Com<ComVirtualizedItemPattern, IUIAutomationVirtualizedItemPattern_> {
    IVirtualizedItemProvider_ *prov_;
public:
    explicit ComVirtualizedItemPattern(IVirtualizedItemProvider_ *p) : prov_(p) { if (prov_) prov_->AddRef(); }
    ~ComVirtualizedItemPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationVirtualizedItemPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI Realize() override { return prov_ ? prov_->Realize() : UIA_E_NOTSUPPORTED_; }
};

class ComAnnotationPattern final : public tt::Com<ComAnnotationPattern, IUIAutomationAnnotationPattern_> {
    IAnnotationProvider_ *prov_;
    bool is_v8_;
public:
    ComAnnotationPattern(IAnnotationProvider_ *p, bool v8) : prov_(p), is_v8_(v8) { if (prov_) prov_->AddRef(); }
    ~ComAnnotationPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationAnnotationPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI get_CurrentAnnotationTypeId(int *r) override { UIA_PAT_PROLOG(r, 60000); return prov_->get_AnnotationTypeId(r); }
    HRESULT WINAPI get_CurrentAnnotationTypeName(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->get_AnnotationTypeName(r); }
    HRESULT WINAPI get_CurrentAuthor(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->get_Author(r); }
    HRESULT WINAPI get_CurrentDateTime(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->get_DateTime(r); }
    HRESULT WINAPI get_CurrentTarget(IUIAutomationElement_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        IRawElementProviderSimple_ *rp = nullptr;
        HRESULT hr = prov_->get_Target(&rp);
        if (hr < 0 || !rp) return hr;
        *r = uia_wrap_raw_prov(rp, is_v8_);
        rp->Release();
        return *r ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_CachedAnnotationTypeId(int *r) override { return get_CurrentAnnotationTypeId(r); }
    HRESULT WINAPI get_CachedAnnotationTypeName(BSTR *r) override { return get_CurrentAnnotationTypeName(r); }
    HRESULT WINAPI get_CachedAuthor(BSTR *r) override { return get_CurrentAuthor(r); }
    HRESULT WINAPI get_CachedDateTime(BSTR *r) override { return get_CurrentDateTime(r); }
    HRESULT WINAPI get_CachedTarget(IUIAutomationElement_ **r) override { return get_CurrentTarget(r); }
};

class ComStylesPattern final : public tt::Com<ComStylesPattern, IUIAutomationStylesPattern_> {
    IStylesProvider_ *prov_;
public:
    explicit ComStylesPattern(IStylesProvider_ *p) : prov_(p) { if (prov_) prov_->AddRef(); }
    ~ComStylesPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationStylesPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI get_CurrentStyleId(int *r) override { UIA_PAT_PROLOG(r, 70000); return prov_->get_StyleId(r); }
    HRESULT WINAPI get_CurrentStyleName(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->get_StyleName(r); }
    HRESULT WINAPI get_CurrentFillColor(int *r) override { UIA_PAT_PROLOG(r, 0); return prov_->get_FillColor(r); }
    HRESULT WINAPI get_CurrentFillPatternStyle(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->get_FillPatternStyle(r); }
    HRESULT WINAPI get_CurrentShape(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->get_Shape(r); }
    HRESULT WINAPI get_CurrentFillPatternColor(int *r) override { UIA_PAT_PROLOG(r, 0); return prov_->get_FillPatternColor(r); }
    HRESULT WINAPI get_CurrentExtendedProperties(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->get_ExtendedProperties(r); }
    HRESULT WINAPI GetCurrentExtendedPropertiesAsArray(ExtendedProperty_ **arr, int *cnt) override
    {
        if (arr && tt_mem_writable(arr, sizeof *arr)) *arr = nullptr;
        if (cnt && tt_mem_writable(cnt, sizeof *cnt)) *cnt = 0;
        if (!arr || !cnt || !tt_mem_writable(arr, sizeof *arr) || !tt_mem_writable(cnt, sizeof *cnt)) return E_POINTER;
        if (!prov_) return UIA_E_NOTSUPPORTED_;
        BSTR raw = nullptr;
        HRESULT hr = prov_->get_ExtendedProperties(&raw);
        if (hr < 0) return hr;
        if (!raw || !raw[0]) { if (raw) tt_SysFreeString(raw); return S_OK; }
        std::vector<std::pair<std::u16string, std::u16string>> pairs;
        const char16_t *p = reinterpret_cast<const char16_t *>(raw);
        while (*p && pairs.size() < 4096) {
            const char16_t *semi = p;
            while (*semi && *semi != u';') ++semi;
            const char16_t *eq = p;
            while (eq < semi && *eq != u'=') ++eq;
            if (eq < semi && eq > p)
                pairs.emplace_back(std::u16string(p, eq), std::u16string(eq + 1, semi));
            p = *semi ? (semi + 1) : semi;
        }
        tt_SysFreeString(raw);
        if (pairs.empty()) return S_OK;
        size_t nb = pairs.size() * sizeof(ExtendedProperty_);
        auto *buf = (ExtendedProperty_ *)tt_CoTaskMemAlloc(nb);
        if (!buf) return E_OUTOFMEMORY;
        memset(buf, 0, nb);
        for (size_t i = 0; i < pairs.size(); ++i) {
            buf[i].PropertyName = tt_SysAllocString(reinterpret_cast<const WCHAR *>(pairs[i].first.c_str()));
            buf[i].PropertyValue = tt_SysAllocString(reinterpret_cast<const WCHAR *>(pairs[i].second.c_str()));
        }
        *arr = buf;
        *cnt = (int)pairs.size();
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

class ComSpreadsheetPattern final : public tt::Com<ComSpreadsheetPattern, IUIAutomationSpreadsheetPattern_> {
    ISpreadsheetProvider_ *prov_;
    bool is_v8_;
public:
    ComSpreadsheetPattern(ISpreadsheetProvider_ *p, bool v8) : prov_(p), is_v8_(v8) { if (prov_) prov_->AddRef(); }
    ~ComSpreadsheetPattern() { if (prov_) prov_->Release(); }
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
        IRawElementProviderSimple_ *rp = nullptr;
        HRESULT hr = prov_->GetItemByName(name, &rp);
        if (hr < 0 || !rp) return hr;
        *el = uia_wrap_raw_prov(rp, is_v8_);
        rp->Release();
        return *el ? S_OK : E_OUTOFMEMORY;
    }
};

class ComSpreadsheetItemPattern final : public tt::Com<ComSpreadsheetItemPattern, IUIAutomationSpreadsheetItemPattern_> {
    ISpreadsheetItemProvider_ *prov_;
    bool is_v8_;
public:
    ComSpreadsheetItemPattern(ISpreadsheetItemProvider_ *p, bool v8) : prov_(p), is_v8_(v8) { if (prov_) prov_->AddRef(); }
    ~ComSpreadsheetItemPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationSpreadsheetItemPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI get_CurrentFormula(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->get_Formula(r); }
    HRESULT WINAPI GetCurrentAnnotationObjects(IUIAutomationElementArray_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = prov_->GetAnnotationObjects(&sa);
        if (hr < 0) return hr;
        return uia_prov_sa_to_elem_array(sa, is_v8_, r);
    }
    HRESULT WINAPI GetCurrentAnnotationTypes(SAFEARRAY **r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->GetAnnotationTypes(r); }
    HRESULT WINAPI get_CachedFormula(BSTR *r) override { return get_CurrentFormula(r); }
    HRESULT WINAPI GetCachedAnnotationObjects(IUIAutomationElementArray_ **r) override { return GetCurrentAnnotationObjects(r); }
    HRESULT WINAPI GetCachedAnnotationTypes(SAFEARRAY **r) override { return GetCurrentAnnotationTypes(r); }
};

class ComTextChildPattern final : public tt::Com<ComTextChildPattern, IUIAutomationTextChildPattern_> {
    ITextChildProvider_ *prov_;
    bool is_v8_;
public:
    ComTextChildPattern(ITextChildProvider_ *p, bool v8) : prov_(p), is_v8_(v8) { if (prov_) prov_->AddRef(); }
    ~ComTextChildPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationTextChildPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI get_TextContainer(IUIAutomationElement_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        IRawElementProviderSimple_ *rp = nullptr;
        HRESULT hr = prov_->get_TextContainer(&rp);
        if (hr < 0 || !rp) return hr;
        *r = uia_wrap_raw_prov(rp, is_v8_);
        rp->Release();
        return *r ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_TextRange(IUIAutomationTextRange_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        ITextRangeProvider_ *trp = nullptr;
        HRESULT hr = prov_->get_TextRange(&trp);
        if (hr < 0 || !trp) return hr;
        *r = new (std::nothrow) ComTextRange(trp, is_v8_);
        trp->Release();
        return *r ? S_OK : E_OUTOFMEMORY;
    }
};

class ComDragPattern final : public tt::Com<ComDragPattern, IUIAutomationDragPattern_> {
    IDragProvider_ *prov_;
    bool is_v8_;
public:
    ComDragPattern(IDragProvider_ *p, bool v8) : prov_(p), is_v8_(v8) { if (prov_) prov_->AddRef(); }
    ~ComDragPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationDragPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI get_CurrentIsGrabbed(BOOL *r) override { UIA_PAT_PROLOG(r, FALSE); return prov_->get_IsGrabbed(r); }
    HRESULT WINAPI get_CachedIsGrabbed(BOOL *r) override { return get_CurrentIsGrabbed(r); }
    HRESULT WINAPI get_CurrentDropEffect(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->get_DropEffect(r); }
    HRESULT WINAPI get_CachedDropEffect(BSTR *r) override { return get_CurrentDropEffect(r); }
    HRESULT WINAPI get_CurrentDropEffects(SAFEARRAY **r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->get_DropEffects(r); }
    HRESULT WINAPI get_CachedDropEffects(SAFEARRAY **r) override { return get_CurrentDropEffects(r); }
    HRESULT WINAPI GetCurrentGrabbedItems(IUIAutomationElementArray_ **r) override
    {
        UIA_PAT_PROLOG(r, nullptr);
        SAFEARRAY *sa = nullptr;
        HRESULT hr = prov_->GetGrabbedItems(&sa);
        if (hr < 0) return hr;
        return uia_prov_sa_to_elem_array(sa, is_v8_, r);
    }
    HRESULT WINAPI GetCachedGrabbedItems(IUIAutomationElementArray_ **r) override { return GetCurrentGrabbedItems(r); }
};

class ComDropTargetPattern final : public tt::Com<ComDropTargetPattern, IUIAutomationDropTargetPattern_> {
    IDropTargetProvider_ *prov_;
public:
    explicit ComDropTargetPattern(IDropTargetProvider_ *p) : prov_(p) { if (prov_) prov_->AddRef(); }
    ~ComDropTargetPattern() { if (prov_) prov_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationDropTargetPattern_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI get_CurrentDropTargetEffect(BSTR *r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->get_DropTargetEffect(r); }
    HRESULT WINAPI get_CachedDropTargetEffect(BSTR *r) override { return get_CurrentDropTargetEffect(r); }
    HRESULT WINAPI get_CurrentDropTargetEffects(SAFEARRAY **r) override { UIA_PAT_PROLOG(r, nullptr); return prov_->get_DropTargetEffects(r); }
    HRESULT WINAPI get_CachedDropTargetEffects(SAFEARRAY **r) override { return get_CurrentDropTargetEffects(r); }
};

#undef UIA_PAT_PROLOG

/* ---- Pattern provider -> client pattern wrapper dispatch ---- */

template <class ProvIface, class WrapClass, const GUID *ProvIID>
static HRESULT wrap_simple_pat(IUnknown *prov_pat, IUnknown **out)
{
    ProvIface *tp = nullptr;
    if (prov_pat->QueryInterface(*ProvIID, (void **)&tp) != S_OK || !tp) return S_FALSE;
    auto *w = new (std::nothrow) WrapClass(tp);
    tp->Release();
    if (!w) return E_OUTOFMEMORY;
    *out = static_cast<IUnknown *>(w);
    return S_OK;
}

template <class ProvIface, class WrapClass, const GUID *ProvIID>
static HRESULT wrap_v8_pat(IUnknown *prov_pat, bool is_v8, IUnknown **out)
{
    ProvIface *tp = nullptr;
    if (prov_pat->QueryInterface(*ProvIID, (void **)&tp) != S_OK || !tp) return S_FALSE;
    auto *w = new (std::nothrow) WrapClass(tp, is_v8);
    tp->Release();
    if (!w) return E_OUTOFMEMORY;
    *out = static_cast<IUnknown *>(w);
    return S_OK;
}

static HRESULT wrap_pattern_provider(int pid, IUnknown *prov_pat, bool is_v8, IUnknown **out)
{
    *out = nullptr;
    if (!prov_pat) return S_OK;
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
        prov_pat->QueryInterface(IID_ITextProvider2_, (void **)&p2);
        if (!p2) prov_pat->QueryInterface(IID_ITextProvider_, (void **)&p1);
        if (p1 || p2) {
            auto *w = new (std::nothrow) ComTextPattern(p1, p2, pid == 10024, is_v8);
            if (p1) p1->Release();
            if (p2) p2->Release();
            if (!w) return E_OUTOFMEMORY;
            *out = static_cast<IUnknown *>(w);
            hr = S_OK;
        }
        break;
    }
    case 10015: hr = wrap_simple_pat<IToggleProvider_, ComTogglePattern, &IID_IToggleProvider_>(prov_pat, out); break;
    case 10016:
    case 10028: {
        ITransformProvider_ *p1 = nullptr;
        ITransformProvider2_ *p2 = nullptr;
        prov_pat->QueryInterface(IID_ITransformProvider2_, (void **)&p2);
        if (!p2) prov_pat->QueryInterface(IID_ITransformProvider_, (void **)&p1);
        if (p1 || p2) {
            auto *w = new (std::nothrow) ComTransformPattern(p1, p2, pid == 10028);
            if (p1) p1->Release();
            if (p2) p2->Release();
            if (!w) return E_OUTOFMEMORY;
            *out = static_cast<IUnknown *>(w);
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
    if (hr == S_OK) {
        prov_pat->Release();
        return S_OK;
    }
    if (hr < 0) {
        prov_pat->Release();
        return hr;
    }
    /* Custom pattern or already-client-wrapped provider: pass through owned reference */
    *out = prov_pat;
    return S_OK;
}

/* ---- Proxy Factory Entry & Mapping ---- */

class ComProxyFactoryEntry final : public tt::Com<ComProxyFactoryEntry, IUIAutomationProxyFactoryEntry_> {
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
public:
    explicit ComProxyFactoryEntry(IUIAutomationProxyFactory_ *f) : factory_(f) { if (factory_) factory_->AddRef(); }
    ~ComProxyFactoryEntry()
    {
        if (factory_) factory_->Release();
        pthread_mutex_destroy(&mu_);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationProxyFactoryEntry_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI get_ProxyFactory(IUIAutomationProxyFactory_ **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = factory_;
        if (factory_) factory_->AddRef();
        return S_OK;
    }
    HRESULT WINAPI get_ClassName(BSTR *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        std::u16string copy = class_name_;
        pthread_mutex_unlock(&mu_);
        *out = tt_SysAllocString(reinterpret_cast<const WCHAR *>(copy.c_str()));
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_ImageName(BSTR *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        std::u16string copy = image_name_;
        pthread_mutex_unlock(&mu_);
        *out = tt_SysAllocString(reinterpret_cast<const WCHAR *>(copy.c_str()));
        return *out ? S_OK : E_OUTOFMEMORY;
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
        if (s) {
            if (!tt_mem_readable(s, sizeof(WCHAR))) return E_INVALIDARG;
            size_t len = 0;
            while (len < 4096 && tt_mem_readable(s + len, sizeof(WCHAR)) && s[len]) ++len;
            val.assign(reinterpret_cast<const char16_t *>(s), len);
        }
        pthread_mutex_lock(&mu_); class_name_ = std::move(val); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_ImageName(const WCHAR *s) override
    {
        std::u16string val;
        if (s) {
            if (!tt_mem_readable(s, sizeof(WCHAR))) return E_INVALIDARG;
            size_t len = 0;
            while (len < 4096 && tt_mem_readable(s + len, sizeof(WCHAR)) && s[len]) ++len;
            val.assign(reinterpret_cast<const char16_t *>(s), len);
        }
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
            if (!sa_validate_1d(winEvents, sizeof(UINT), VT_EMPTY, false, 4096, &cnt, &bytes))
                return E_INVALIDARG;
            if (cnt > 0) {
                UINT *data = nullptr;
                if (sa_access(winEvents, (void **)&data) < 0 || !data || !tt_mem_readable(data, bytes)) {
                    if (data) sa_unaccess(winEvents);
                    return E_INVALIDARG;
                }
                evs.assign(data, data + cnt);
                sa_unaccess(winEvents);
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
        *winEvents = sa;
        return S_OK;
    }
};

class ComProxyFactoryMapping final : public tt::Com<ComProxyFactoryMapping, IUIAutomationProxyFactoryMapping_> {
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
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<EntrySlot *> entries_;

    static HRESULT extract_entries(SAFEARRAY *sa, std::vector<EntrySlot *> &out)
    {
        if (!sa) return S_OK;
        size_t cnt = 0, bytes = 0;
        if (!sa_validate_1d(sa, sizeof(IUnknown *), VT_EMPTY, true, 1024, &cnt, &bytes))
            return E_INVALIDARG;
        if (cnt == 0) return S_OK;
        IUnknown **data = nullptr;
        if (sa_access(sa, (void **)&data) < 0 || !data || !tt_mem_readable(data, bytes)) {
            if (data) sa_unaccess(sa);
            return E_INVALIDARG;
        }
        for (size_t i = 0; i < cnt; ++i) {
            IUIAutomationProxyFactoryEntry_ *e = nullptr;
            if (!data[i] || data[i]->QueryInterface(IID_IUIAutomationProxyFactoryEntry_, (void **)&e) != S_OK || !e) {
                sa_unaccess(sa);
                for (auto *x : out) x->dec();
                out.clear();
                return E_INVALIDARG;
            }
            EntrySlot *s = new (std::nothrow) EntrySlot(e);
            if (!s) {
                e->Release();
                sa_unaccess(sa);
                for (auto *x : out) x->dec();
                out.clear();
                return E_OUTOFMEMORY;
            }
            out.push_back(s);
        }
        sa_unaccess(sa);
        return S_OK;
    }
public:
    ~ComProxyFactoryMapping()
    {
        for (auto *s : entries_) if (s) s->dec();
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
        std::vector<EntrySlot *> snap;
        pthread_mutex_lock(&mu_);
        snap = entries_;
        for (auto *s : snap) if (s) s->inc();
        pthread_mutex_unlock(&mu_);
        SAFEARRAY *sa = sa_create_vec(VT_UNKNOWN, 0, (ULONG)snap.size());
        if (!sa) { for (auto *s : snap) if (s) s->dec(); return E_OUTOFMEMORY; }
        for (size_t i = 0; i < snap.size(); ++i) {
            LONG idx = (LONG)i;
            sa_put_elem(sa, &idx, snap[i]->e);
            snap[i]->dec();
        }
        *table = sa;
        return S_OK;
    }
    HRESULT WINAPI GetEntry(UINT index, IUIAutomationProxyFactoryEntry_ **entry) override
    {
        if (!entry || !tt_mem_writable(entry, sizeof *entry)) return E_POINTER;
        *entry = nullptr;
        EntrySlot *slot = nullptr;
        pthread_mutex_lock(&mu_);
        if (index >= entries_.size()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        slot = entries_[index];
        if (slot) slot->inc();
        pthread_mutex_unlock(&mu_);
        if (slot) {
            *entry = slot->e;
            if (*entry) (*entry)->AddRef();
            slot->dec();
        }
        return S_OK;
    }
    HRESULT WINAPI SetTable(SAFEARRAY *factoryList) override
    {
        std::vector<EntrySlot *> incoming;
        HRESULT hr = extract_entries(factoryList, incoming);
        if (hr < 0) return hr;
        std::vector<EntrySlot *> old;
        pthread_mutex_lock(&mu_);
        old.swap(entries_);
        entries_ = std::move(incoming);
        pthread_mutex_unlock(&mu_);
        for (auto *s : old) if (s) s->dec();
        return S_OK;
    }
    HRESULT WINAPI InsertEntries(UINT before, SAFEARRAY *factoryList) override
    {
        std::vector<EntrySlot *> incoming;
        HRESULT hr = extract_entries(factoryList, incoming);
        if (hr < 0) return hr;
        pthread_mutex_lock(&mu_);
        if (before > entries_.size()) {
            pthread_mutex_unlock(&mu_);
            for (auto *s : incoming) if (s) s->dec();
            return E_INVALIDARG;
        }
        entries_.insert(entries_.begin() + (ptrdiff_t)before, incoming.begin(), incoming.end());
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI InsertEntry(UINT before, IUIAutomationProxyFactoryEntry_ *factory) override
    {
        if (!factory) return E_INVALIDARG;
        IUIAutomationProxyFactoryEntry_ *qi_e = nullptr;
        if (factory->QueryInterface(IID_IUIAutomationProxyFactoryEntry_, (void **)&qi_e) != S_OK || !qi_e)
            return E_INVALIDARG;
        EntrySlot *slot = new (std::nothrow) EntrySlot(qi_e);
        if (!slot) { qi_e->Release(); return E_OUTOFMEMORY; }
        pthread_mutex_lock(&mu_);
        if (before > entries_.size()) {
            pthread_mutex_unlock(&mu_);
            slot->dec();
            return E_INVALIDARG;
        }
        entries_.insert(entries_.begin() + (ptrdiff_t)before, slot);
        pthread_mutex_unlock(&mu_);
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
        std::vector<EntrySlot *> old;
        pthread_mutex_lock(&mu_);
        old.swap(entries_);
        pthread_mutex_unlock(&mu_);
        for (auto *s : old) if (s) s->dec();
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
        if (r == 0) delete this;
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

    ComEventHandlerGroup()
    {
        pthread_mutex_lock(&g_uia_lock);
        g_live_handler_groups.insert(this);
        pthread_mutex_unlock(&g_uia_lock);
    }
    ~ComEventHandlerGroup()
    {
        for (auto &x : ev_items) if (x.h) x.h->Release();
        for (auto &x : prop_items) if (x.h) x.h->Release();
        for (auto &x : struct_items) if (x.h) x.h->Release();
        for (auto &x : textedit_items) if (x.h) x.h->Release();
        for (auto &x : changes_items) if (x.h) x.h->Release();
        for (auto &x : notif_items) if (x.h) x.h->Release();
        for (auto &x : activetext_items) if (x.h) x.h->Release();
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
        h->AddRef();
        pthread_mutex_lock(&mu);
        activetext_items.push_back({ scope, h });
        pthread_mutex_unlock(&mu);
        return S_OK;
    }
    HRESULT WINAPI AddAutomationEventHandler(int eventId, int scope, IUIAutomationCacheRequest_ *,
                                             IUIAutomationEventHandler_ *h) override
    {
        if (!h) return E_POINTER;
        if (eventId == EVT_AutomationFocusChanged) return E_INVALIDARG;
        h->AddRef();
        pthread_mutex_lock(&mu);
        ev_items.push_back({ eventId, scope, h });
        pthread_mutex_unlock(&mu);
        return S_OK;
    }
    HRESULT WINAPI AddChangesEventHandler(int scope, int *changeTypes, int changesCount,
                                          IUIAutomationCacheRequest_ *,
                                          IUIAutomationChangesEventHandler_ *h) override
    {
        if (!h) return E_POINTER;
        size_t bytes = 0;
        if (changesCount < 0 || changesCount > 512 ||
            (changesCount > 0 && (__builtin_mul_overflow((size_t)changesCount, sizeof(int), &bytes) || !changeTypes || !tt_mem_readable(changeTypes, bytes))))
            return E_INVALIDARG;
        std::vector<int> tv;
        if (changesCount > 0) { tv.resize((size_t)changesCount); memcpy(tv.data(), changeTypes, bytes); }
        h->AddRef();
        pthread_mutex_lock(&mu);
        changes_items.push_back({ scope, std::move(tv), h });
        pthread_mutex_unlock(&mu);
        return S_OK;
    }
    HRESULT WINAPI AddNotificationEventHandler(int scope, IUIAutomationCacheRequest_ *,
                                               IUIAutomationNotificationEventHandler_ *h) override
    {
        if (!h) return E_POINTER;
        h->AddRef();
        pthread_mutex_lock(&mu);
        notif_items.push_back({ scope, h });
        pthread_mutex_unlock(&mu);
        return S_OK;
    }
    HRESULT WINAPI AddPropertyChangedEventHandler(int scope, IUIAutomationCacheRequest_ *,
                                                  IUIAutomationPropertyChangedEventHandler_ *h,
                                                  int *props, int cnt) override
    {
        if (!h) return E_POINTER;
        size_t bytes = 0;
        if (cnt < 0 || cnt > 512 ||
            (cnt > 0 && (__builtin_mul_overflow((size_t)cnt, sizeof(int), &bytes) || !props || !tt_mem_readable(props, bytes))))
            return E_INVALIDARG;
        std::vector<int> pv;
        if (cnt > 0) { pv.resize((size_t)cnt); memcpy(pv.data(), props, bytes); }
        h->AddRef();
        pthread_mutex_lock(&mu);
        prop_items.push_back({ scope, h, std::move(pv) });
        pthread_mutex_unlock(&mu);
        return S_OK;
    }
    HRESULT WINAPI AddStructureChangedEventHandler(int scope, IUIAutomationCacheRequest_ *,
                                                   IUIAutomationStructureChangedEventHandler_ *h) override
    {
        if (!h) return E_POINTER;
        h->AddRef();
        pthread_mutex_lock(&mu);
        struct_items.push_back({ scope, h });
        pthread_mutex_unlock(&mu);
        return S_OK;
    }
    HRESULT WINAPI AddTextEditTextChangedEventHandler(int scope, int changeType, IUIAutomationCacheRequest_ *,
                                                      IUIAutomationTextEditTextChangedEventHandler_ *h) override
    {
        if (!h) return E_POINTER;
        h->AddRef();
        pthread_mutex_lock(&mu);
        textedit_items.push_back({ scope, changeType, h });
        pthread_mutex_unlock(&mu);
        return S_OK;
    }
};

/* ---- Custom Pattern Instance (IUIAutomationPatternInstance) ---- */

class ComPatternInstance final : public tt::Com<ComPatternInstance, IUIAutomationPatternInstance_> {
    IUnknown *target_ = nullptr;
    IUIAutomationPatternHandler_ *handler_ = nullptr;
public:
    ComPatternInstance(IUnknown *target, IUIAutomationPatternHandler_ *handler) : target_(target), handler_(handler)
    {
        if (target_) target_->AddRef();
        if (handler_) handler_->AddRef();
    }
    ~ComPatternInstance()
    {
        if (handler_) handler_->Release();
        if (target_) target_->Release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = qi(iid, out, { &IID_IUIAutomationPatternInstance_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI GetProperty(UINT index, BOOL cached, int type, void *pPtr) override
    {
        (void)cached;
        if (!pPtr || !tt_mem_writable(pPtr, sizeof(int))) return E_POINTER;
        if (!handler_ || !target_) return UIA_E_NOTSUPPORTED_;
        UIAutomationParameter_ param = { type | 0x00020000 /* Out */, pPtr };
        return handler_->Dispatch(target_, index, &param, 1);
    }
    HRESULT WINAPI CallMethod(UINT index, const UIAutomationParameter_ *pParams, UINT cParams) override
    {
        size_t bytes = 0;
        if (cParams > 0 && (__builtin_mul_overflow((size_t)cParams, sizeof(UIAutomationParameter_), &bytes) ||
                            !pParams || !tt_mem_readable(pParams, bytes)))
            return E_INVALIDARG;
        if (!handler_ || !target_) return UIA_E_NOTSUPPORTED_;
        return handler_->Dispatch(target_, index, pParams, cParams);
    }
};

} /* namespace tt_uia */
