/* dcomp.cpp's transform objects. One kind of object behind all of them (Xform: its kind, its properties, its 4x4
 * matrix); the COM classes below only name the properties. A visual or a group holds references to the objects it
 * uses and sees their changes at the next Commit. A group takes its members when it is made, so there are no
 * loops; members may be shared (matrix() runs once per object and Commit, however often it is used). */
struct Xform {
    tt::IUnknown *self;          /* the COM object (its reference count) */
    Core *owner;
    XKind kind;
    /* translate: x y z; scale: x y z, centre x y z; rotate: angle, axis x y z, centre x y z; skew: angle x y, -,
     * centre x y z; matrix: m[row][column]. A 2D object leaves the defaults in the rest. */
    float p[16] = {};
    std::vector<Xform *> members;   /* a group's, in the order they apply; referenced */
    int depth = 0;               /* of groups within groups */
    uint64_t seen = 0;           /* the Commit m was computed for */
    M44 m;
    Xform(tt::IUnknown *s, Core *c, XKind k) : self(s), owner(c), kind(k)
    {
        if (k == X_SCALE2) p[0] = p[1] = p[2] = 1;
        if (k == X_ROTATE2) p[3] = 1;
        if (k == X_MATRIX2) p[0] = p[5] = p[10] = p[15] = 1;
    }
    const M44 &matrix(uint64_t commit)
    {
        if (seen == commit) return m;
        seen = commit;
        switch (kind) {
        case X_TRANSLATE2: m = translate44(p[0], p[1], p[2]); break;
        case X_SCALE2: m = ident44; m.m[0][0] = p[0]; m.m[1][1] = p[1]; m.m[2][2] = p[2]; m = about(m, p[3], p[4], p[5]); break;
        case X_ROTATE2: m = about(rotate44(p[0], p[1], p[2], p[3]), p[4], p[5], p[6]); break;
        case X_SKEW2:
            m = ident44;   /* D2D's Matrix3x2F::Skew */
            m.m[0][1] = (float)tan(p[1] * M_PI / 180); m.m[1][0] = (float)tan(p[0] * M_PI / 180);
            m = about(m, p[3], p[4], p[5]);
            break;
        case X_MATRIX2: memcpy(m.m, p, sizeof m.m); break;
        case X_GROUP2: m = ident44; for (Xform *x : members) m = then(m, x->matrix(commit)); break;
        }
        return m;
    }
};
/* the transform behind an object the program hands in; NULL: not one of ours, or another device's */
Xform *as_xform(tt::IUnknown *o, Core *c)
{
    void *x = NULL;
    if (!o || o->QueryInterface(IID_tt_dcomp_xform, &x) < 0 || !x) return NULL;
    o->Release();   /* (the caller's reference keeps it) */
    return ((Xform *)x)->owner == c ? (Xform *)x : NULL;
}
template <class I> struct XObj : Obj<I>, Xform {
    const GUID *iid;
    XObj(Core *c, XKind k, const GUID *g) : Obj<I>(c), Xform(static_cast<I *>(this), c, k), iid(g) {}
    virtual ~XObj() {}
    void destroy() override { Lock l; for (Xform *x : members) x->self->Release(); delete this; }
    HRESULT WINAPI QueryInterface(const GUID &g, void **out) override
    {
        if (out && g == IID_tt_dcomp_xform) { this->AddRef(); *out = static_cast<Xform *>(this); return S_OK; }
        return this->answer(g, out, { &IID_IDCompositionEffect, &IID_IDCompositionTransform3D, &IID_IDCompositionTransform, iid });
    }
    HRESULT set(int i, float v) { if (!isfinite(v)) return E_INVALIDARG; Lock l; this->touch(); p[i] = v; return S_OK; }
};
#define TT_XPROP(n, i) HRESULT WINAPI n##A(void *) override { return E_NOTIMPL; } HRESULT WINAPI n(float v) override { return set(i, v); }
struct Translate2 final : XObj<IDCompTranslateTransform> {
    explicit Translate2(Core *c) : XObj(c, X_TRANSLATE2, &IID_IDCompositionTranslateTransform) {}
    TT_XPROP(SetOffsetX, 0) TT_XPROP(SetOffsetY, 1)
};
struct Scale2 final : XObj<IDCompScaleTransform> {
    explicit Scale2(Core *c) : XObj(c, X_SCALE2, &IID_IDCompositionScaleTransform) {}
    TT_XPROP(SetScaleX, 0) TT_XPROP(SetScaleY, 1) TT_XPROP(SetCenterX, 3) TT_XPROP(SetCenterY, 4)
};
struct Rotate2 final : XObj<IDCompRotateTransform> {
    explicit Rotate2(Core *c) : XObj(c, X_ROTATE2, &IID_IDCompositionRotateTransform) {}
    TT_XPROP(SetAngle, 0) TT_XPROP(SetCenterX, 4) TT_XPROP(SetCenterY, 5)
};
struct Skew2 final : XObj<IDCompSkewTransform> {
    explicit Skew2(Core *c) : XObj(c, X_SKEW2, &IID_IDCompositionSkewTransform) {}
    TT_XPROP(SetAngleX, 0) TT_XPROP(SetAngleY, 1) TT_XPROP(SetCenterX, 3) TT_XPROP(SetCenterY, 4)
};
#undef TT_XPROP
struct Matrix2 final : XObj<IDCompMatrixTransform> {
    explicit Matrix2(Core *c) : XObj(c, X_MATRIX2, &IID_IDCompositionMatrixTransform) {}
    static int at(int row, int col) { return row < 0 || row > 2 || col < 0 || col > 1 ? -1 : (row == 2 ? 3 : row) * 4 + col; }
    HRESULT WINAPI SetMatrix(const M3x2 &v) override
    {
        if (!all_finite(&v.m11, 6)) return E_INVALIDARG;
        Lock l; touch();
        for (int r = 0; r < 3; r++) for (int c = 0; c < 2; c++) p[at(r, c)] = (&v.m11)[r * 2 + c];
        return S_OK;
    }
    HRESULT WINAPI SetMatrixElementA(int, int, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetMatrixElement(int row, int col, float v) override { int i = at(row, col); return i < 0 ? E_INVALIDARG : set(i, v); }
};
struct Group2 final : XObj<IDCompTransform> { explicit Group2(Core *c) : XObj(c, X_GROUP2, &IID_IDCompositionTransform) {} };

HRESULT core_xform(Core *c, XKind kind, void **out)
{
    if (!out) return E_INVALIDARG;
    switch (kind) {
    case X_TRANSLATE2: *out = static_cast<IDCompTransform *>(new Translate2(c)); break;
    case X_SCALE2: *out = static_cast<IDCompTransform *>(new Scale2(c)); break;
    case X_ROTATE2: *out = static_cast<IDCompTransform *>(new Rotate2(c)); break;
    case X_SKEW2: *out = static_cast<IDCompTransform *>(new Skew2(c)); break;
    case X_MATRIX2: *out = static_cast<IDCompTransform *>(new Matrix2(c)); break;
    default: *out = NULL; return E_NOTIMPL;
    }
    return S_OK;
}
HRESULT core_xform_group(Core *c, tt::IUnknown **in, UINT n, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = NULL;
    if (n && !in) return E_INVALIDARG;
    Lock l;
    std::vector<Xform *> m;
    int depth = 0;
    for (UINT i = 0; i < n; i++) {
        Xform *x = as_xform(in[i], c);
        if (!x || x->depth >= 256) return E_INVALIDARG;   /* 256: matrix() and destroy() recurse */
        depth = std::max(depth, x->depth + 1);
        m.push_back(x);
    }
    Group2 *g = new Group2(c);
    for (Xform *x : m) x->self->AddRef();
    g->members = std::move(m); g->depth = depth;
    *out = static_cast<IDCompTransform *>(g);
    return S_OK;
}
