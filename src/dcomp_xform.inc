/* dcomp.cpp's animation, transform and effect group objects. */

/* IDCompositionAnimation: builds a curve; a property that follows it keeps the curve as it was then */
struct Animation final : Obj<IDCompAnimation, DCompKind::Animation> {
    std::shared_ptr<Curve> c;
    using Obj::Obj;
    void destroy() override { delete this; }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return answer(iid, out, { &IID_IDCompositionAnimation }); }
    WINAPI __attribute__((noinline, cold)) Curve *edit_cow(size_t extra)
    {
        auto nc = tt::try_make_shared<Curve>();
        size_t need = 0;
        if (!nc || __builtin_add_overflow(c->segs.size(), extra, &need) || !tt::try_vec_grow(nc->segs, need))
            return nullptr;
        nc->segs.assign(c->segs.begin(), c->segs.end());
        nc->begin = c->begin;
        c = std::move(nc);
        return c.get();
    }
    inline __attribute__((always_inline)) Curve *edit(size_t extra = 0)   /* under the lock */
    {
        if (__builtin_expect(c.use_count() > 1, 0)) return edit_cow(extra);
        return c.get();
    }
    HRESULT WINAPI add(Curve::Kind kind, double at, double a, double b = 0, double d = 0, double e = 0)
    {
        if (!isfinite(at) || !isfinite(a) || !isfinite(b) || !isfinite(d) || !isfinite(e) || at < 0) return E_INVALIDARG;
        SysvLock l;
        /* in ascending order, nothing after the end, which may cut the last one to nothing (an animation of length 0); a
         * repeat needs something before it to repeat */
        if (!c->segs.empty() && (at < c->segs.back().at || (at == c->segs.back().at && kind != Curve::END) || c->segs.back().kind == Curve::END)) return E_INVALIDARG;
        if (kind == Curve::REPEAT && (c->segs.empty() || a <= 0 || a > at)) return E_INVALIDARG;
        Curve *cv = edit(1);
        if (!cv) return E_OUTOFMEMORY;
        if (cv->segs.size() == cv->segs.capacity() && !tt::try_vec_grow(cv->segs, cv->segs.size() + 1u))
            return E_OUTOFMEMORY;
        cv->segs.push_back({ at, kind, { a, b, d, e } });
        return S_OK;
    }
    HRESULT WINAPI Reset() override
    {
        auto nc = tt::try_make_shared<Curve>();
        if (!nc) return E_OUTOFMEMORY;
        SysvLock l;
        c = std::move(nc);
        return S_OK;
    }
    HRESULT WINAPI SetAbsoluteBeginTime(int64_t qpc) override
    {
        Lock l;
        Curve *cv = edit();
        if (!cv) return E_OUTOFMEMORY;
        cv->begin = qpc;
        return S_OK;
    }
    HRESULT WINAPI AddCubic(double at, float c0, float c1, float c2, float c3) override { return add(Curve::CUBIC, at, c0, c1, c2, c3); }
    HRESULT WINAPI AddSinusoidal(double at, float bias, float amplitude, float frequency, float phase) override { return add(Curve::SINUS, at, bias, amplitude, frequency, phase); }
    HRESULT WINAPI AddRepeat(double at, double duration) override { return add(Curve::REPEAT, at, duration); }
    HRESULT WINAPI End(double at, float value) override { return add(Curve::END, at, value); }
};
HRESULT WINAPI core_animation(Core *c, void **out)
{
    void *null_p = NULL;
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_probe_poke_copy(out, &null_p, sizeof null_p)) return E_INVALIDARG;
    auto cv = tt::try_make_shared<Curve>();
    if (!cv) return E_OUTOFMEMORY;
    auto *a = new (std::nothrow) Animation(c);
    if (!a) return E_OUTOFMEMORY;
    a->c = std::move(cv);
    a->publish();
    void *res = static_cast<IDCompAnimation *>(a);
    if (!tt_probe_poke_copy(out, &res, sizeof res)) { a->Release(); return E_POINTER; }
    return S_OK;
}
/* the curve of an animation object the program hands in (snapshot under lock); NULL: not ours or empty */
std::shared_ptr<const Curve> curve_of(void *animation, Core *c)
{
    Animation *a = static_cast<Animation *>(dcomp_live_ref<IDCompAnimation>(animation, DCompKind::Animation));
    if (!a) return NULL;
    std::shared_ptr<const Curve> cv;
    if (a->core == c) {
        SysvLock l;
        if (!a->c->segs.empty()) cv = a->c;
    }
    a->Release();
    return cv;
}

/* Transforms. One kind of object behind all of them (Xform: its kind, its properties, its 4x4
 * matrix); the COM classes below only name the properties. A visual or a group holds references to the objects it
 * uses and sees their changes at the next Commit. A group takes its members when it is made, so there are no
 * loops; members may be shared (matrix() runs once per object and Commit, however often it is used). */
M44 xform_matrix(XKind kind, const float *p)
{
    M44 m = ident44;
    switch (kind) {
    case X_TRANSLATE: return translate44(p[0], p[1], p[2]);
    case X_SCALE: m.m[0][0] = p[0]; m.m[1][1] = p[1]; m.m[2][2] = p[2]; return about(m, p[3], p[4], p[5]);
    case X_ROTATE: return about(rotate44(p[0], p[1], p[2], p[3]), p[4], p[5], p[6]);
    case X_SKEW:   /* D2D's Matrix3x2F::Skew */
        m.m[0][1] = (float)tan(p[1] * M_PI / 180); m.m[1][0] = (float)tan(p[0] * M_PI / 180);
        return about(m, p[3], p[4], p[5]);
    case X_MATRIX: memcpy(m.m, p, sizeof m.m); return m;
    case X_GROUP: break;   /* (its members') */
    }
    return m;
}
struct Frozen;
struct Begin;
struct Xform {
    tt::IUnknown *self;          /* the COM object (its reference count) */
    Core *owner;
    XKind kind;
    bool d3;                     /* an IDCompositionTransform3D that is no IDCompositionTransform */
    /* translate: x y z; scale: x y z, centre x y z; rotate: angle, axis x y z, centre x y z; skew: angle x y, -,
     * centre x y z; matrix: m[row][column]. A 2D object leaves the defaults in the rest. */
    Val p[16];
    struct Members {
        std::unique_ptr<Xform *[]> data;
        UINT count = 0;
        Xform **begin() { return data.get(); }
        Xform **end() { return data.get() + count; }
        Xform *const *begin() const { return data.get(); }
        Xform *const *end() const { return data.get() + count; }
        bool empty() const { return count == 0; }
        UINT size() const { return count; }
    } members;   /* a group's, in the order they apply; referenced */
    uint64_t seen = 0;           /* the snapshot m and moves are of */
    M44 m; bool moves = false;   /* moves: something is animated, here or in a member; m is then its state without */
    uint64_t frozen_in = 0; int frozen = 0;   /* the snapshot it is in as Frozen, and where */
    Xform(tt::IUnknown *s, Core *c, XKind k, bool d) : self(s), owner(c), kind(k), d3(d)
    {
        if (k == X_SCALE) p[0].v = p[1].v = p[2].v = 1;
        if (k == X_ROTATE) p[3].v = 1;
        if (k == X_MATRIX) p[0].v = p[5].v = p[10].v = p[15].v = 1;
    }
    const M44 &matrix(uint64_t snapshot)
    {
        if (seen == snapshot) return m;
        if (members.empty()) {
            seen = snapshot;
            float f[16];
            moves = false;
            for (int i = 0; i < 16; i++) { f[i] = p[i].v; moves |= p[i].c != NULL; }
            m = xform_matrix(kind, f);
            return m;
        }
        struct Frame { Xform *x; UINT idx; };
        Frame sbo[32];
        std::vector<Frame> heap;
        size_t n = 1;
        sbo[0] = { this, 0 };
        auto at = [&](size_t i) -> Frame & { return heap.empty() ? sbo[i] : heap[i]; };
        while (n) {
            Frame &top = at(n - 1);
            Xform *cur = top.x;
            if (cur->seen == snapshot) { n--; continue; }
            if (top.idx == 0) {
                float f[16];
                cur->moves = false;
                for (int i = 0; i < 16; i++) { f[i] = cur->p[i].v; cur->moves |= cur->p[i].c != NULL; }
                cur->m = xform_matrix(cur->kind, f);
            }
            if (top.idx < cur->members.size()) {
                Xform *ch = cur->members.data[top.idx];
                if (ch->seen != snapshot) {
                    if (heap.empty()) {
                        if (n < 32) {
                            sbo[n++] = { ch, 0 };
                            continue;
                        }
                        if (!tt::try_vec_grow(heap, 64)) break;
                        heap.assign(sbo, sbo + 32);
                    }
                    if (!tt::try_vec_grow(heap, n + 1)) break;
                    if (heap.size() == n) heap.push_back({ ch, 0 });
                    else heap[n] = { ch, 0 };
                    n++;
                    continue;
                }
                cur->m = then(cur->m, ch->m);
                cur->moves |= ch->moves;
                top.idx++;
            } else {
                cur->seen = snapshot;
                n--;
            }
        }
        return m;
    }
    int freeze(std::vector<Frozen> &out, uint64_t snapshot, Begin &begin);   /* (dcomp.cpp, at Scene) */
};
/* the transform behind an object the program hands in, with an owned COM ref on self; NULL: not ours or another device's */
Xform *as_xform_ref(tt::IUnknown *o, Core *c)
{
    Xform *xf = dcomp_live_ref<Xform>(o, DCompKind::Xform);
    if (xf && xf->owner != c) { xf->self->Release(); return NULL; }
    return xf;
}
struct XformDrain {
    std::vector<Xform *> q;
    XformDrain *prev = nullptr;
};
static thread_local XformDrain *xform_drain_cur = nullptr;
static void xform_drain_run(void *p)
{
    auto *d = static_cast<XformDrain *>(p);
    XformDrain *prev = d->prev;
    tt::UnwindUndo retry(d, xform_drain_run, false, true);
    while (!d->q.empty()) {
        Xform *x = d->q.back();
        d->q.pop_back();
        xform_drain_cur = d;
        x->self->Release();
    }
    xform_drain_cur = prev;
    retry.end();
    delete d;
}
template <class I> struct XObj : Obj<I, DCompKind::None>, Xform {
    const GUID *iid;
    XObj(Core *c, XKind k, const GUID *g, bool d = false)
        : Obj<I, DCompKind::None>(c), Xform(static_cast<I *>(this), c, k, d), iid(g) {}
    void publish() { dcomp_live_reg(static_cast<I *>(this), static_cast<Xform *>(this), &this->refs, DCompKind::Xform); }
    virtual ~XObj() {}
    static void destroy_cb(void *p)
    {
        auto *self = static_cast<XObj *>(p);
        tt::UnwindUndo retry(self, destroy_cb, false, true);
        while (self->members.count > 0) {
            Xform *x = self->members.data[--self->members.count];
            x->self->Release();
        }
        retry.end();
        delete self;
    }
    void destroy() override
    {
        if (members.empty()) { delete this; return; }
        if (xform_drain_cur) {
            while (members.count > 0) {
                if (tt::try_vec_grow(xform_drain_cur->q, xform_drain_cur->q.size() + 1)) {
                    xform_drain_cur->q.push_back(members.data[--members.count]);
                } else {
                    destroy_cb(this);
                    return;
                }
            }
            delete this;
            return;
        }
        auto *d = new (std::nothrow) XformDrain();
        if (!d || !tt::try_vec_grow(d->q, members.count)) {
            delete d;
            destroy_cb(this);
            return;
        }
        d->q.assign(members.begin(), members.end());
        members.count = 0;
        d->prev = xform_drain_cur;
        delete this;
        xform_drain_run(d);
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &g, void **out) override
    {
        return this->answer(g, out, { &IID_IDCompositionEffect, &IID_IDCompositionTransform3D, d3 ? iid : &IID_IDCompositionTransform, iid });
    }
};
#define TT_XPROP(n, i) HRESULT WINAPI n##A(void *a) override { return follow(p[i], a); } HRESULT WINAPI n(float v) override { return set(p[i], v); }
struct Translate2 final : XObj<IDCompTranslateTransform> {
    explicit Translate2(Core *c) : XObj(c, X_TRANSLATE, &IID_IDCompositionTranslateTransform) {}
    TT_XPROP(SetOffsetX, 0) TT_XPROP(SetOffsetY, 1)
};
struct Scale2 final : XObj<IDCompScaleTransform> {
    explicit Scale2(Core *c) : XObj(c, X_SCALE, &IID_IDCompositionScaleTransform) {}
    TT_XPROP(SetScaleX, 0) TT_XPROP(SetScaleY, 1) TT_XPROP(SetCenterX, 3) TT_XPROP(SetCenterY, 4)
};
struct Rotate2 final : XObj<IDCompRotateTransform> {
    explicit Rotate2(Core *c) : XObj(c, X_ROTATE, &IID_IDCompositionRotateTransform) {}
    TT_XPROP(SetAngle, 0) TT_XPROP(SetCenterX, 4) TT_XPROP(SetCenterY, 5)
};
struct Skew2 final : XObj<IDCompSkewTransform> {
    explicit Skew2(Core *c) : XObj(c, X_SKEW, &IID_IDCompositionSkewTransform) {}
    TT_XPROP(SetAngleX, 0) TT_XPROP(SetAngleY, 1) TT_XPROP(SetCenterX, 3) TT_XPROP(SetCenterY, 4)
};
struct Translate3 final : XObj<IDCompTranslateTransform3D> {
    explicit Translate3(Core *c) : XObj(c, X_TRANSLATE, &IID_IDCompositionTranslateTransform3D, true) {}
    TT_XPROP(SetOffsetX, 0) TT_XPROP(SetOffsetY, 1) TT_XPROP(SetOffsetZ, 2)
};
struct Scale3 final : XObj<IDCompScaleTransform3D> {
    explicit Scale3(Core *c) : XObj(c, X_SCALE, &IID_IDCompositionScaleTransform3D, true) {}
    TT_XPROP(SetScaleX, 0) TT_XPROP(SetScaleY, 1) TT_XPROP(SetScaleZ, 2) TT_XPROP(SetCenterX, 3) TT_XPROP(SetCenterY, 4) TT_XPROP(SetCenterZ, 5)
};
struct Rotate3 final : XObj<IDCompRotateTransform3D> {
    explicit Rotate3(Core *c) : XObj(c, X_ROTATE, &IID_IDCompositionRotateTransform3D, true) {}
    TT_XPROP(SetAngle, 0) TT_XPROP(SetAxisX, 1) TT_XPROP(SetAxisY, 2) TT_XPROP(SetAxisZ, 3) TT_XPROP(SetCenterX, 4) TT_XPROP(SetCenterY, 5) TT_XPROP(SetCenterZ, 6)
};
#undef TT_XPROP
struct Matrix2 final : XObj<IDCompMatrixTransform> {
    explicit Matrix2(Core *c) : XObj(c, X_MATRIX, &IID_IDCompositionMatrixTransform) {}
    static int at(int row, int col) { return row < 0 || row > 2 || col < 0 || col > 1 ? -1 : (row == 2 ? 3 : row) * 4 + col; }
    HRESULT WINAPI SetMatrix(const M3x2 &v) override
    {
        M3x2 mv;
        if (!dcomp_read_ref(v, &mv) || !all_finite(&mv.m11, 6)) return E_INVALIDARG;
        SysvLock l; touch();
        for (int r = 0; r < 3; r++) for (int c = 0; c < 2; c++) p[at(r, c)].set((&mv.m11)[r * 2 + c]);
        return S_OK;
    }
    HRESULT WINAPI SetMatrixElementA(int row, int col, void *a) override { int i = at(row, col); return i < 0 ? E_INVALIDARG : follow(p[i], a); }
    HRESULT WINAPI SetMatrixElement(int row, int col, float v) override { int i = at(row, col); return i < 0 ? E_INVALIDARG : set(p[i], v); }
};
struct Matrix3 final : XObj<IDCompMatrixTransform3D> {
    explicit Matrix3(Core *c) : XObj(c, X_MATRIX, &IID_IDCompositionMatrixTransform3D, true) {}
    static int at(int row, int col) { return row < 0 || row > 3 || col < 0 || col > 3 ? -1 : row * 4 + col; }
    HRESULT WINAPI SetMatrix(const M44 &v) override
    {
        M44 mv;
        if (!dcomp_read_ref(v, &mv) || !all_finite(&mv.m[0][0], 16)) return E_INVALIDARG;
        SysvLock l; touch();
        for (int i = 0; i < 16; i++) p[i].set((&mv.m[0][0])[i]);
        return S_OK;
    }
    HRESULT WINAPI SetMatrixElementA(int row, int col, void *a) override { int i = at(row, col); return i < 0 ? E_INVALIDARG : follow(p[i], a); }
    HRESULT WINAPI SetMatrixElement(int row, int col, float v) override { int i = at(row, col); return i < 0 ? E_INVALIDARG : set(p[i], v); }
};
struct Group final : XObj<IDCompTransform> { Group(Core *c, bool d) : XObj(c, X_GROUP, d ? &IID_IDCompositionTransform3D : &IID_IDCompositionTransform, d) {} };

/* IDCompositionEffectGroup: an opacity and a 3D transform for a visual's subtree */
struct EffectGroup final : Obj<IDCompEffectGroup, DCompKind::EffectGroup> {
    Val opacity = { 1 };
    Xform *xf = NULL;   /* referenced */
    using Obj::Obj;
    static void destroy_cb(void *p)
    {
        auto *self = static_cast<EffectGroup *>(p);
        tt::UnwindUndo retry(self, destroy_cb, false, true);
        if (Xform *x = self->xf) { self->xf = NULL; x->self->Release(); }
        retry.end();
        delete self;
    }
    void destroy() override { destroy_cb(this); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return answer(iid, out, { &IID_IDCompositionEffect, &IID_IDCompositionEffectGroup }); }
    HRESULT WINAPI SetOpacityA(void *a) override { return follow(opacity, a); }
    HRESULT WINAPI SetOpacity(float v) override { return set(opacity, v); }
    HRESULT WINAPI SetTransform3D(tt::IUnknown *t) override
    {
        Xform *x = t ? as_xform_ref(t, core) : NULL;
        if (t && !x) return E_INVALIDARG;
        Xform *old = NULL;
        { Lock l; touch(); old = xf; xf = x; }
        if (old) old->self->Release();
        return S_OK;
    }
};
HRESULT WINAPI core_effect_group(Core *c, void **out)
{
    void *null_p = NULL;
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_probe_poke_copy(out, &null_p, sizeof null_p)) return E_INVALIDARG;
    auto *eg = new (std::nothrow) EffectGroup(c);
    if (!eg) return E_OUTOFMEMORY;
    eg->publish();
    void *res = static_cast<IDCompEffectGroup *>(eg);
    if (!tt_probe_poke_copy(out, &res, sizeof res)) { eg->Release(); return E_POINTER; }
    return S_OK;
}
/* the effect group the program hands in, with an owned COM ref; NULL: not one of this device */
EffectGroup *as_effect_group_ref(tt::IUnknown *o, Core *c)
{
    EffectGroup *g = static_cast<EffectGroup *>(dcomp_live_ref<IDCompEffectGroup>(o, DCompKind::EffectGroup));
    if (g && g->core != c) { g->Release(); return NULL; }
    return g;
}

template <class T> IDCompTransform *make_xform(Core *c)
{
    T *o = new (std::nothrow) T(c);
    if (!o) return NULL;
    o->publish();
    return o;
}
HRESULT WINAPI __attribute__((noinline, noipa)) core_xform(Core *c, XKind kind, bool d3, void **out)
{
    void *null_p = NULL;
    if (!out || !tt_probe_poke_copy(out, &null_p, sizeof null_p)) return E_INVALIDARG;
    IDCompTransform *x = NULL;
    switch (kind) {
    case X_TRANSLATE: x = d3 ? make_xform<Translate3>(c) : make_xform<Translate2>(c); break;
    case X_SCALE:     x = d3 ? make_xform<Scale3>(c)     : make_xform<Scale2>(c);     break;
    case X_ROTATE:    x = d3 ? make_xform<Rotate3>(c)    : make_xform<Rotate2>(c);    break;
    case X_SKEW:      x = make_xform<Skew2>(c); break;
    case X_MATRIX:    x = d3 ? make_xform<Matrix3>(c)    : make_xform<Matrix2>(c);    break;
    case X_GROUP: return E_NOTIMPL;   /* core_xform_group */
    }
    if (!x) return E_OUTOFMEMORY;
    void *res = x;
    if (!tt_probe_poke_copy(out, &res, sizeof res)) { x->Release(); return E_POINTER; }
    return S_OK;
}
HRESULT WINAPI __attribute__((noinline, noipa)) core_xform_group(Core *c, tt::IUnknown **in, UINT n, bool d3, void **out)
{
    void *null_p = NULL;
    if (!out || !tt_probe_poke_copy(out, &null_p, sizeof null_p)) return E_INVALIDARG;
    size_t in_bytes = 0;
    if (n && (!in || !tt::checked_mul((size_t)n, sizeof(tt::IUnknown *), &in_bytes) || !tt_mem_readable(in, in_bytes)))
        return E_INVALIDARG;
    auto ptrs = n ? tt::try_make_unique<tt::IUnknown *[]>(n) : nullptr;
    if (n && !ptrs) return E_OUTOFMEMORY;
    if (n && !dcomp_copy_in(ptrs.get(), in, in_bytes)) return E_INVALIDARG;
    auto raw = n ? tt::try_make_unique<Xform *[]>(n) : nullptr;
    if (n && !raw) return E_OUTOFMEMORY;
    UINT count = 0;
    for (UINT i = 0; i < n; i++) {
        Xform *x = as_xform_ref(ptrs[i], c);
        if (!x || (x->d3 && !d3)) {
            if (x) x->self->Release();
            for (UINT j = 0; j < count; j++) raw[j]->self->Release();
            return E_INVALIDARG;
        }
        raw[count++] = x;
    }
    ptrs.reset();
    Group *g = new (std::nothrow) Group(c, d3);
    if (!g) {
        for (UINT j = 0; j < count; j++) raw[j]->self->Release();
        return E_OUTOFMEMORY;
    }
    g->members.data = std::move(raw); g->members.count = count;
    g->publish();
    void *res = static_cast<IDCompTransform *>(g);
    if (!tt_probe_poke_copy(out, &res, sizeof res)) { g->Release(); return E_POINTER; }
    return S_OK;
}
