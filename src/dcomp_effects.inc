/* dcomp.cpp's DirectComposition filter effect objects (IDCompositionFilterEffect and all 13 concrete effects). */

struct FilterBase {
    tt::IUnknown *self;
    Core *owner;
    FilterKind kind;
    UINT max_inputs;
    std::vector<tt::IUnknown *> inputs;       /* referenced COM inputs */
    std::vector<FilterBase *> filter_inputs;  /* non-null when inputs[i] is a FilterBase */

    FilterBase(tt::IUnknown *s, Core *c, FilterKind k, UINT max_in)
        : self(s), owner(c), kind(k), max_inputs(max_in) {}

    void release_inputs()
    {
        std::vector<tt::IUnknown *> old;
        {
            Lock l;
            old.swap(inputs);
            filter_inputs.clear();
        }
        for (tt::IUnknown *u : old) if (u) u->Release();
    }
};

FilterBase *as_filter_effect_ref(tt::IUnknown *o, Core *c)
{
    void *x = NULL;
    if (!dcomp_vtable_ok(o) || o->QueryInterface(IID_tt_dcomp_filter_effect, &x) < 0 || !x) return NULL;
    FilterBase *f = (FilterBase *)x;
    if (f->owner != c) { f->self->Release(); return NULL; }
    return f;
}

/* under Lock: true if `from` reaches `target` through filter_inputs (cycle prevention) */
bool filter_reaches_locked(const FilterBase *from, const FilterBase *target)
{
    if (!from) return false;
    if (from == target) return true;
    std::vector<const FilterBase *> stack;
    std::vector<const FilterBase *> seen;
    stack.push_back(from);
    while (!stack.empty()) {
        const FilterBase *cur = stack.back();
        stack.pop_back();
        if (cur == target) return true;
        if (std::find(seen.begin(), seen.end(), cur) != seen.end()) continue;
        if (seen.size() >= 512) return true;
        seen.push_back(cur);
        for (const FilterBase *nx : cur->filter_inputs)
            if (nx) stack.push_back(nx);
    }
    return false;
}

template <class I> struct FilterObj : Obj<I>, FilterBase {
    const GUID *iid;
    FilterObj(Core *c, FilterKind k, const GUID *g, UINT max_in)
        : Obj<I>(c), FilterBase(static_cast<I *>(this), c, k, max_in), iid(g) {}
    virtual ~FilterObj() {}
    void destroy() override { release_inputs(); delete this; }
    HRESULT WINAPI QueryInterface(const GUID &g, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        GUID gid;
        if (!dcomp_read_ref(g, &gid)) { *out = NULL; return E_POINTER; }
        if (gid == IID_tt_dcomp_filter_effect) { this->AddRef(); *out = static_cast<FilterBase *>(this); return S_OK; }
        return this->answer(gid, out, { &IID_IDCompositionEffect, &IID_IDCompositionFilterEffect, iid });
    }
    HRESULT WINAPI SetInput(UINT index, tt::IUnknown *input, UINT flags) override
    {
        if (flags != 0 || index >= max_inputs) return E_INVALIDARG;
        tt::IUnknown *in_ref = NULL;
        FilterBase *in_fe = NULL;
        if (input) {
            if (!dcomp_vtable_ok(input)) return E_INVALIDARG;
            in_fe = as_filter_effect_ref(input, owner);
            if (in_fe) {
                in_ref = in_fe->self;
            } else {
                void *x = NULL;
                if (input->QueryInterface(IID_IDCompositionSurface, &x) >= 0 && x) {
                    ((tt::IUnknown *)x)->Release();
                    Surface *s = static_cast<Surface *>(ours_ref<IDCompVirtualSurface>(input));
                    if (!s || s->core != owner) { if (s) s->Release(); return E_INVALIDARG; }
                    in_ref = s;
                } else if (input->QueryInterface(IID_tt_dcomp_surface_handle, &x) >= 0 && x) {
                    SurfaceHandleContent *hc = static_cast<SurfaceHandleContent *>(x);
                    if (hc->core != owner) { hc->Release(); return E_INVALIDARG; }
                    in_ref = hc;
                } else if (as_swapchain(input)) {
                    input->AddRef();
                    in_ref = input;
                } else {
                    return E_INVALIDARG;
                }
            }
        }
        tt::IUnknown *old = NULL;
        bool cycle = false;
        {
            Lock l;
            if (in_fe && filter_reaches_locked(in_fe, this)) {
                /* Win11 dcomp.dll accepts self/cyclic inputs in SetInput (returning S_OK) and defers
                 * cycle checks to Commit(). Drop the cyclic reference without storing a cycle edge so
                 * COM refcounts never leak and graph traversal stays acyclic. */
                cycle = true;
                if (index < inputs.size()) {
                    old = inputs[index];
                    inputs[index] = NULL;
                    filter_inputs[index] = NULL;
                }
                this->touch();
            } else {
                if (index >= inputs.size()) {
                    inputs.resize((size_t)index + 1, NULL);
                    filter_inputs.resize((size_t)index + 1, NULL);
                }
                old = inputs[index];
                inputs[index] = in_ref;
                filter_inputs[index] = in_fe;
                this->touch();
            }
        }
        if (cycle) { in_ref->Release(); }
        if (old) old->Release();
        return S_OK;
    }
    HRESULT set_nonneg(Val &p, float v) { return (!isfinite(v) || v < 0.0f) ? E_INVALIDARG : this->set(p, v); }
    HRESULT set_unit(Val &p, float v) { return (!isfinite(v) || v < 0.0f || v > 1.0f) ? E_INVALIDARG : this->set(p, v); }
    HRESULT set_bool(bool &dst, BOOL v) { Lock l; this->touch(); dst = v != FALSE; return S_OK; }
    HRESULT set_enum(UINT &dst, UINT v, UINT lo, UINT hi)
    {
        if (v < lo || v > hi) return E_INVALIDARG;
        Lock l; this->touch(); dst = v; return S_OK;
    }
};

struct GaussianBlurEffect final : FilterObj<IDCompGaussianBlurEffect> {
    Val std_dev = { 3.0f };
    UINT border_mode = 0;
    explicit GaussianBlurEffect(Core *c) : FilterObj(c, F_GAUSSIAN_BLUR, &IID_IDCompositionGaussianBlurEffect, 1) {}
    HRESULT WINAPI SetStandardDeviationA(void *a) override { return follow(std_dev, a); }
    /* Win11 dcomp.dll accepts negative finite floats and out-of-range border modes in setter calls (S_OK). */
    HRESULT WINAPI SetStandardDeviation(float amount) override
    {
        if (!isfinite(amount)) return E_INVALIDARG;
        return this->set(std_dev, amount < 0.0f ? 0.0f : amount);
    }
    HRESULT WINAPI SetBorderMode(UINT mode) override { Lock l; this->touch(); border_mode = mode; return S_OK; }
};

struct BrightnessEffect final : FilterObj<IDCompBrightnessEffect> {
    Val white_x = { 1.0f }, white_y = { 1.0f }, black_x = { 0.0f }, black_y = { 0.0f };
    explicit BrightnessEffect(Core *c) : FilterObj(c, F_BRIGHTNESS, &IID_IDCompositionBrightnessEffect, 1) {}
    HRESULT set_pt(Val &vx, Val &vy, const Vec2F &pt)
    {
        Vec2F v;
        if (!dcomp_read_ref(pt, &v) || !isfinite(v.x) || !isfinite(v.y) ||
            v.x < 0.0f || v.x > 1.0f || v.y < 0.0f || v.y > 1.0f) return E_INVALIDARG;
        Lock l; touch(); vx.set(v.x); vy.set(v.y); return S_OK;
    }
    HRESULT WINAPI SetWhitePoint(const Vec2F &pt) override { return set_pt(white_x, white_y, pt); }
    HRESULT WINAPI SetBlackPoint(const Vec2F &pt) override { return set_pt(black_x, black_y, pt); }
    HRESULT WINAPI SetWhitePointXA(void *a) override { return follow(white_x, a); }
    HRESULT WINAPI SetWhitePointX(float v) override { return set_unit(white_x, v); }
    HRESULT WINAPI SetWhitePointYA(void *a) override { return follow(white_y, a); }
    HRESULT WINAPI SetWhitePointY(float v) override { return set_unit(white_y, v); }
    HRESULT WINAPI SetBlackPointXA(void *a) override { return follow(black_x, a); }
    HRESULT WINAPI SetBlackPointX(float v) override { return set_unit(black_x, v); }
    HRESULT WINAPI SetBlackPointYA(void *a) override { return follow(black_y, a); }
    HRESULT WINAPI SetBlackPointY(float v) override { return set_unit(black_y, v); }
};

struct ColorMatrixEffect final : FilterObj<IDCompColorMatrixEffect> {
    Val mat[20];
    UINT alpha_mode = 1;
    bool clamp = false;
    explicit ColorMatrixEffect(Core *c) : FilterObj(c, F_COLOR_MATRIX, &IID_IDCompositionColorMatrixEffect, 1)
    {
        mat[0].v = mat[5].v = mat[10].v = mat[15].v = 1.0f;
    }
    static int at(int row, int col) { return (row < 0 || row > 4 || col < 0 || col > 3) ? -1 : row * 4 + col; }
    HRESULT WINAPI SetMatrix(const M5x4 &m) override
    {
        M5x4 mv;
        if (!dcomp_read_ref(m, &mv) || !all_finite(&mv.m[0][0], 20)) return E_INVALIDARG;
        Lock l; touch();
        for (int i = 0; i < 20; i++) mat[i].set((&mv.m[0][0])[i]);
        return S_OK;
    }
    HRESULT WINAPI SetMatrixElementA(int row, int col, void *a) override { int i = at(row, col); return i < 0 ? E_INVALIDARG : follow(mat[i], a); }
    HRESULT WINAPI SetMatrixElement(int row, int col, float v) override { int i = at(row, col); return i < 0 ? E_INVALIDARG : set(mat[i], v); }
    HRESULT WINAPI SetAlphaMode(UINT mode) override { return set_enum(alpha_mode, mode, 1, 2); }
    HRESULT WINAPI SetClampOutput(BOOL c) override { return set_bool(clamp, c); }
};

struct ShadowEffect final : FilterObj<IDCompShadowEffect> {
    Val std_dev = { 3.0f }, r = { 0.0f }, g = { 0.0f }, b = { 0.0f }, a = { 1.0f };
    explicit ShadowEffect(Core *c) : FilterObj(c, F_SHADOW, &IID_IDCompositionShadowEffect, 1) {}
    HRESULT WINAPI SetStandardDeviationA(void *anim) override { return follow(std_dev, anim); }
    HRESULT WINAPI SetStandardDeviation(float amount) override { return set_nonneg(std_dev, amount); }
    HRESULT WINAPI SetColor(const Vec4F &color) override
    {
        Vec4F cv;
        if (!dcomp_read_ref(color, &cv) || !all_finite(&cv.x, 4)) return E_INVALIDARG;
        Lock l; touch(); r.set(cv.x); g.set(cv.y); b.set(cv.z); a.set(cv.w); return S_OK;
    }
    HRESULT WINAPI SetRedA(void *anim) override { return follow(r, anim); }
    HRESULT WINAPI SetRed(float v) override { return set(r, v); }
    HRESULT WINAPI SetGreenA(void *anim) override { return follow(g, anim); }
    HRESULT WINAPI SetGreen(float v) override { return set(g, v); }
    HRESULT WINAPI SetBlueA(void *anim) override { return follow(b, anim); }
    HRESULT WINAPI SetBlue(float v) override { return set(b, v); }
    HRESULT WINAPI SetAlphaA(void *anim) override { return follow(a, anim); }
    HRESULT WINAPI SetAlpha(float v) override { return set(a, v); }
};

struct HueRotationEffect final : FilterObj<IDCompHueRotationEffect> {
    Val angle = { 0.0f };
    explicit HueRotationEffect(Core *c) : FilterObj(c, F_HUE_ROTATION, &IID_IDCompositionHueRotationEffect, 1) {}
    HRESULT WINAPI SetAngleA(void *a) override { return follow(angle, a); }
    HRESULT WINAPI SetAngle(float degrees) override { return set(angle, degrees); }
};

struct SaturationEffect final : FilterObj<IDCompSaturationEffect> {
    Val saturation = { 0.5f };
    explicit SaturationEffect(Core *c) : FilterObj(c, F_SATURATION, &IID_IDCompositionSaturationEffect, 1) {}
    HRESULT WINAPI SetSaturationA(void *a) override { return follow(saturation, a); }
    HRESULT WINAPI SetSaturation(float ratio) override { return set_nonneg(saturation, ratio); }
};

struct TurbulenceEffect final : FilterObj<IDCompTurbulenceEffect> {
    Vec2F offset = { 0.0f, 0.0f }, base_freq = { 0.01f, 0.01f }, size = { 512.0f, 512.0f };
    UINT octaves = 1, seed = 0, noise = 0;
    bool stitchable = false;
    explicit TurbulenceEffect(Core *c) : FilterObj(c, F_TURBULENCE, &IID_IDCompositionTurbulenceEffect, 0) {}
    HRESULT WINAPI SetOffset(const Vec2F &o) override
    {
        Vec2F v;
        if (!dcomp_read_ref(o, &v) || !all_finite(&v.x, 2)) return E_INVALIDARG;
        Lock l; touch(); offset = v; return S_OK;
    }
    HRESULT WINAPI SetBaseFrequency(const Vec2F &f) override
    {
        Vec2F v;
        if (!dcomp_read_ref(f, &v) || !all_finite(&v.x, 2) || v.x < 0.0f || v.y < 0.0f) return E_INVALIDARG;
        Lock l; touch(); base_freq = v; return S_OK;
    }
    HRESULT WINAPI SetSize(const Vec2F &s) override
    {
        Vec2F v;
        if (!dcomp_read_ref(s, &v) || !all_finite(&v.x, 2) || v.x < 0.0f || v.y < 0.0f) return E_INVALIDARG;
        Lock l; touch(); size = v; return S_OK;
    }
    HRESULT WINAPI SetNumOctaves(UINT n) override { return set_enum(octaves, n, 1, 15); }
    HRESULT WINAPI SetSeed(UINT s) override { Lock l; touch(); seed = s; return S_OK; }
    HRESULT WINAPI SetNoise(UINT n) override { return set_enum(noise, n, 0, 1); }
    HRESULT WINAPI SetStitchable(BOOL s) override { return set_bool(stitchable, s); }
};

struct LinearTransferEffect final : FilterObj<IDCompLinearTransferEffect> {
    Val y_int[4] = {};
    Val slope[4] = { { 1.0f }, { 1.0f }, { 1.0f }, { 1.0f } };
    bool disable[4] = {};
    bool clamp = false;
    explicit LinearTransferEffect(Core *c) : FilterObj(c, F_LINEAR_TRANSFER, &IID_IDCompositionLinearTransferEffect, 1) {}
#define TT_LT_CH(Ch, idx) \
    HRESULT WINAPI Set##Ch##YInterceptA(void *a) override { return follow(y_int[idx], a); } \
    HRESULT WINAPI Set##Ch##YIntercept(float v) override { return set(y_int[idx], v); } \
    HRESULT WINAPI Set##Ch##SlopeA(void *a) override { return follow(slope[idx], a); } \
    HRESULT WINAPI Set##Ch##Slope(float v) override { return set(slope[idx], v); } \
    HRESULT WINAPI Set##Ch##Disable(BOOL d) override { return set_bool(disable[idx], d); }
    TT_LT_CH(Red, 0) TT_LT_CH(Green, 1) TT_LT_CH(Blue, 2) TT_LT_CH(Alpha, 3)
#undef TT_LT_CH
    HRESULT WINAPI SetClampOutput(BOOL c) override { return set_bool(clamp, c); }
};

struct TableTransferEffect final : FilterObj<IDCompTableTransferEffect> {
    std::vector<Val> tables[4];
    bool disable[4] = {};
    bool clamp = false;
    explicit TableTransferEffect(Core *c) : FilterObj(c, F_TABLE_TRANSFER, &IID_IDCompositionTableTransferEffect, 1)
    {
        for (int i = 0; i < 4; i++) {
            tables[i].resize(2);
            tables[i][0].v = 0.0f;
            tables[i][1].v = 1.0f;
        }
    }
    HRESULT set_table(int ch, const float *vals, UINT count)
    {
        if (!vals || !count || count > 65536u) return E_INVALIDARG;
        std::vector<float> tmp(count);
        if (!dcomp_copy_in(tmp.data(), vals, (size_t)count * sizeof(float)) || !all_finite(tmp.data(), (int)count))
            return E_INVALIDARG;
        std::vector<Val> nv(count);
        for (UINT i = 0; i < count; i++) nv[i].set(tmp[i]);
        { Lock l; touch(); tables[ch].swap(nv); }
        return S_OK;
    }
    HRESULT set_table_val(int ch, UINT idx, float v)
    {
        if (!isfinite(v)) return E_INVALIDARG;
        Lock l;
        if (idx >= tables[ch].size()) return E_INVALIDARG;
        touch();
        tables[ch][idx].set(v);
        return S_OK;
    }
    HRESULT set_table_val_a(int ch, UINT idx, void *anim)
    {
        std::shared_ptr<const Curve> cv = curve_of(anim, core);
        if (!cv) return E_INVALIDARG;
        int64_t nf = next_frame();
        Lock l;
        if (idx >= tables[ch].size()) return E_INVALIDARG;
        touch();
        tables[ch][idx].set(std::move(cv), nf);
        return S_OK;
    }
    HRESULT WINAPI SetRedTable(const float *v, UINT n) override { return set_table(0, v, n); }
    HRESULT WINAPI SetGreenTable(const float *v, UINT n) override { return set_table(1, v, n); }
    HRESULT WINAPI SetBlueTable(const float *v, UINT n) override { return set_table(2, v, n); }
    HRESULT WINAPI SetAlphaTable(const float *v, UINT n) override { return set_table(3, v, n); }
    HRESULT WINAPI SetRedDisable(BOOL d) override { return set_bool(disable[0], d); }
    HRESULT WINAPI SetGreenDisable(BOOL d) override { return set_bool(disable[1], d); }
    HRESULT WINAPI SetBlueDisable(BOOL d) override { return set_bool(disable[2], d); }
    HRESULT WINAPI SetAlphaDisable(BOOL d) override { return set_bool(disable[3], d); }
    HRESULT WINAPI SetClampOutput(BOOL c) override { return set_bool(clamp, c); }
    HRESULT WINAPI SetRedTableValueA(UINT i, void *a) override { return set_table_val_a(0, i, a); }
    HRESULT WINAPI SetRedTableValue(UINT i, float v) override { return set_table_val(0, i, v); }
    HRESULT WINAPI SetGreenTableValueA(UINT i, void *a) override { return set_table_val_a(1, i, a); }
    HRESULT WINAPI SetGreenTableValue(UINT i, float v) override { return set_table_val(1, i, v); }
    HRESULT WINAPI SetBlueTableValueA(UINT i, void *a) override { return set_table_val_a(2, i, a); }
    HRESULT WINAPI SetBlueTableValue(UINT i, float v) override { return set_table_val(2, i, v); }
    HRESULT WINAPI SetAlphaTableValueA(UINT i, void *a) override { return set_table_val_a(3, i, a); }
    HRESULT WINAPI SetAlphaTableValue(UINT i, float v) override { return set_table_val(3, i, v); }
};

struct CompositeEffect final : FilterObj<IDCompCompositeEffect> {
    UINT mode = 0;
    explicit CompositeEffect(Core *c) : FilterObj(c, F_COMPOSITE, &IID_IDCompositionCompositeEffect, 64) {}
    HRESULT WINAPI SetMode(UINT m) override { return set_enum(mode, m, 0, 12); }
};

struct BlendEffect final : FilterObj<IDCompBlendEffect> {
    UINT mode = 0;
    explicit BlendEffect(Core *c) : FilterObj(c, F_BLEND, &IID_IDCompositionBlendEffect, 2) {}
    HRESULT WINAPI SetMode(UINT m) override { return set_enum(mode, m, 0, 25); }
};

struct ArithmeticCompositeEffect final : FilterObj<IDCompArithmeticCompositeEffect> {
    Val coeff[4] = { { 1.0f }, { 0.0f }, { 0.0f }, { 0.0f } };
    bool clamp = false;
    explicit ArithmeticCompositeEffect(Core *c) : FilterObj(c, F_ARITHMETIC_COMPOSITE, &IID_IDCompositionArithmeticCompositeEffect, 2) {}
    HRESULT WINAPI SetCoefficients(const Vec4F &c) override
    {
        Vec4F cv;
        if (!dcomp_read_ref(c, &cv) || !all_finite(&cv.x, 4)) return E_INVALIDARG;
        Lock l; touch();
        coeff[0].set(cv.x); coeff[1].set(cv.y); coeff[2].set(cv.z); coeff[3].set(cv.w);
        return S_OK;
    }
    HRESULT WINAPI SetClampOutput(BOOL c) override { return set_bool(clamp, c); }
    HRESULT WINAPI SetCoefficient1A(void *a) override { return follow(coeff[0], a); }
    HRESULT WINAPI SetCoefficient1(float v) override { return set(coeff[0], v); }
    HRESULT WINAPI SetCoefficient2A(void *a) override { return follow(coeff[1], a); }
    HRESULT WINAPI SetCoefficient2(float v) override { return set(coeff[1], v); }
    HRESULT WINAPI SetCoefficient3A(void *a) override { return follow(coeff[2], a); }
    HRESULT WINAPI SetCoefficient3(float v) override { return set(coeff[2], v); }
    HRESULT WINAPI SetCoefficient4A(void *a) override { return follow(coeff[3], a); }
    HRESULT WINAPI SetCoefficient4(float v) override { return set(coeff[3], v); }
};

struct AffineTransform2DEffect final : FilterObj<IDCompAffineTransform2DEffect> {
    UINT interp_mode = 1, border_mode = 0;
    Val mat[6] = { { 1.0f }, { 0.0f }, { 0.0f }, { 1.0f }, { 0.0f }, { 0.0f } };
    Val sharpness = { 0.0f };
    explicit AffineTransform2DEffect(Core *c) : FilterObj(c, F_AFFINE_TRANSFORM_2D, &IID_IDCompositionAffineTransform2DEffect, 1) {}
    static int at(int row, int col) { return (row < 0 || row > 2 || col < 0 || col > 1) ? -1 : row * 2 + col; }
    HRESULT WINAPI SetInterpolationMode(UINT m) override { return set_enum(interp_mode, m, 0, 5); }
    HRESULT WINAPI SetBorderMode(UINT m) override { return set_enum(border_mode, m, 0, 1); }
    HRESULT WINAPI SetTransformMatrix(const M3x2 &m) override
    {
        M3x2 mv;
        if (!dcomp_read_ref(m, &mv) || !all_finite(&mv.m11, 6)) return E_INVALIDARG;
        Lock l; touch();
        for (int i = 0; i < 6; i++) mat[i].set((&mv.m11)[i]);
        return S_OK;
    }
    HRESULT WINAPI SetTransformMatrixElementA(int row, int col, void *a) override { int i = at(row, col); return i < 0 ? E_INVALIDARG : follow(mat[i], a); }
    HRESULT WINAPI SetTransformMatrixElement(int row, int col, float v) override { int i = at(row, col); return i < 0 ? E_INVALIDARG : set(mat[i], v); }
    HRESULT WINAPI SetSharpnessA(void *a) override { return follow(sharpness, a); }
    HRESULT WINAPI SetSharpness(float v) override { return set_unit(sharpness, v); }
};

HRESULT core_filter_effect(Core *c, FilterKind kind, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    *out = NULL;
    IDCompFilterEffect *fx = NULL;
    switch (kind) {
    case F_GAUSSIAN_BLUR:       fx = new (std::nothrow) GaussianBlurEffect(c); break;
    case F_BRIGHTNESS:          fx = new (std::nothrow) BrightnessEffect(c); break;
    case F_COLOR_MATRIX:        fx = new (std::nothrow) ColorMatrixEffect(c); break;
    case F_SHADOW:              fx = new (std::nothrow) ShadowEffect(c); break;
    case F_HUE_ROTATION:        fx = new (std::nothrow) HueRotationEffect(c); break;
    case F_SATURATION:          fx = new (std::nothrow) SaturationEffect(c); break;
    case F_TURBULENCE:          fx = new (std::nothrow) TurbulenceEffect(c); break;
    case F_LINEAR_TRANSFER:     fx = new (std::nothrow) LinearTransferEffect(c); break;
    case F_TABLE_TRANSFER:      fx = new (std::nothrow) TableTransferEffect(c); break;
    case F_COMPOSITE:           fx = new (std::nothrow) CompositeEffect(c); break;
    case F_BLEND:               fx = new (std::nothrow) BlendEffect(c); break;
    case F_ARITHMETIC_COMPOSITE:fx = new (std::nothrow) ArithmeticCompositeEffect(c); break;
    case F_AFFINE_TRANSFORM_2D: fx = new (std::nothrow) AffineTransform2DEffect(c); break;
    }
    if (!fx) return E_OUTOFMEMORY;
    *out = fx;
    return S_OK;
}
