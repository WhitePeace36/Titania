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
    FilterBase *f = dcomp_live_ref<FilterBase>(o, DCompKind::FilterEffect);
    if (f && f->owner != c) { f->self->Release(); return NULL; }
    return f;
}

/* under Lock: 1 if `from` reaches `target` through filter_inputs, 0 if not, -1 on OOM */
int filter_reaches_locked(const FilterBase *from, const FilterBase *target)
{
    if (!from) return 0;
    if (from == target) return 1;
    std::vector<const FilterBase *> stack;
    std::unordered_set<const FilterBase *> seen;
    if (!tt::try_vec_grow(stack, 1)) return -1;
    stack.push_back(from);
    while (!stack.empty()) {
        const FilterBase *cur = stack.back();
        stack.pop_back();
        if (cur == target) return 1;
        if (seen.find(cur) != seen.end()) continue;
        size_t need = sizeof(const FilterBase *) + 64u, next_sz = 0;
        if (!tt::checked_add(seen.size(), (size_t)1u, &next_sz)) return -1;
        size_t bc = seen.bucket_count();
        if (bc == 0 || next_sz >= bc) {
            size_t rb = 0;
            if (!tt::checked_mul(bc >= 16u ? bc : (size_t)16u, (size_t)3u * sizeof(void *), &rb) ||
                !tt::checked_add(need, rb, &need))
                return -1;
        }
        if (!tt::try_alloc_probe(need)) return -1;
        seen.insert(cur);
        for (const FilterBase *nx : cur->filter_inputs) {
            if (!nx) continue;
            if (!tt::try_vec_grow(stack, stack.size() + 1)) return -1;
            stack.push_back(nx);
        }
    }
    return 0;
}

template <class I> struct FilterObj : Obj<I, DCompKind::None>, FilterBase {
    const GUID *iid;
    FilterObj(Core *c, FilterKind k, const GUID *g, UINT max_in)
        : Obj<I, DCompKind::None>(c), FilterBase(static_cast<I *>(this), c, k, max_in), iid(g) {}
    void publish() { dcomp_live_reg(static_cast<I *>(this), static_cast<FilterBase *>(this), &this->refs, DCompKind::FilterEffect); }
    virtual ~FilterObj() {}
    static void destroy_cb(void *p)
    {
        auto *self = static_cast<FilterObj *>(p);
        tt::UnwindUndo retry(self, destroy_cb, false, true);
        while (!self->inputs.empty()) {
            tt::IUnknown *u = self->inputs.back();
            self->inputs.pop_back();
            if (u) u->Release();
        }
        retry.end();
        delete self;
    }
    void destroy() override
    {
        { Lock l; filter_inputs.clear(); }
        destroy_cb(this);
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &g, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        return this->answer(g, out, { &IID_IDCompositionEffect, &IID_IDCompositionFilterEffect, iid });
    }
    HRESULT WINAPI SetInput(UINT index, tt::IUnknown *input, UINT flags) override
    {
        if (flags != 0 || index >= max_inputs) return E_INVALIDARG;
        tt::IUnknown *in_ref = NULL;
        FilterBase *in_fe = NULL;
        if (input) {
            if ((in_fe = as_filter_effect_ref(input, owner))) {
                in_ref = in_fe->self;
            } else if (Surface *s = as_surface_ref(input, owner)) {
                in_ref = static_cast<IDCompVirtualSurface *>(s);
            } else if (SurfaceHandleContent *hc = as_surface_handle_ref(input, owner)) {
                in_ref = static_cast<tt::IUnknown *>(hc);
            } else if (SwapChain *sw = as_swapchain_ref(input)) {
                in_ref = static_cast<IDXGISwapChain4_ *>(sw);
            } else {
                return E_INVALIDARG;
            }
        }
        tt::IUnknown *old = NULL;
        bool cycle = false, oom = false;
        {
            Lock l;
            int reach = in_fe ? filter_reaches_locked(in_fe, this) : 0;
            if (reach < 0) {
                oom = true;
            } else if (reach > 0) {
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
                    size_t want = (size_t)index + 1;
                    if (!tt::try_vec_grow(inputs, want) || !tt::try_vec_grow(filter_inputs, want)) {
                        oom = true;
                    } else {
                        inputs.resize(want, NULL);
                        filter_inputs.resize(want, NULL);
                    }
                }
                if (!oom) {
                    old = inputs[index];
                    inputs[index] = in_ref;
                    filter_inputs[index] = in_fe;
                    this->touch();
                }
            }
        }
        if (oom) { if (in_ref) in_ref->Release(); return E_OUTOFMEMORY; }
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
    HRESULT WINAPI TT_NOSP SetOffset(const Vec2F &o) override
    {
        Vec2F v;
        if (!dcomp_read_ref(o, &v) || !all_finite(&v.x, 2)) return E_INVALIDARG;
        Lock l; touch(); offset = v; return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetBaseFrequency(const Vec2F &f) override
    {
        Vec2F v;
        if (!dcomp_read_ref(f, &v) || !all_finite(&v.x, 2) || v.x < 0.0f || v.y < 0.0f) return E_INVALIDARG;
        Lock l; touch(); base_freq = v; return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetSize(const Vec2F &s) override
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
    std::unique_ptr<Val[]> tables[4];
    UINT table_len[4] = {};
    bool disable[4] = {};
    bool clamp = false;
    explicit TableTransferEffect(Core *c) : FilterObj(c, F_TABLE_TRANSFER, &IID_IDCompositionTableTransferEffect, 1)
    {
        for (int i = 0; i < 4; i++) {
            tables[i].reset(new (std::nothrow) Val[2]);
            if (tables[i]) {
                table_len[i] = 2;
                tables[i][0].v = 0.0f;
                tables[i][1].v = 1.0f;
            }
        }
    }
    HRESULT set_table(int ch, const float *vals, UINT count)
    {
        if (!vals || !count) return E_INVALIDARG;
        size_t bytes = 0;
        if (__builtin_mul_overflow((size_t)count, sizeof(float), &bytes)) return E_OUTOFMEMORY;
        tt::guest_array<float, 256> tmp(count);
        if (!tmp.p) return E_OUTOFMEMORY;
        if (!dcomp_copy_in(tmp.p, vals, bytes)) return E_INVALIDARG;
        for (UINT i = 0; i < count; i++) if (!isfinite(tmp.p[i])) return E_INVALIDARG;
        std::unique_ptr<Val[]> nv(new (std::nothrow) Val[count]);
        if (!nv) return E_OUTOFMEMORY;
        for (UINT i = 0; i < count; i++) nv[i].set(tmp.p[i]);
        { Lock l; touch(); tables[ch] = std::move(nv); table_len[ch] = count; }
        return S_OK;
    }
    HRESULT set_table_val(int ch, UINT idx, float v)
    {
        if (!isfinite(v)) return E_INVALIDARG;
        Lock l;
        if (idx >= table_len[ch]) return E_INVALIDARG;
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
        if (idx >= table_len[ch]) return E_INVALIDARG;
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

template <class T> IDCompFilterEffect *make_filter(Core *c)
{
    T *o = new (std::nothrow) T(c);
    if (o) o->publish();
    return o;
}

HRESULT WINAPI core_filter_effect(Core *c, FilterKind kind, void **out)
{
    void *z = nullptr;
    if (!out || !tt_probe_poke_copy(out, &z, sizeof z)) return E_INVALIDARG;
    IDCompFilterEffect *fx = NULL;
    switch (kind) {
    case F_GAUSSIAN_BLUR:       fx = make_filter<GaussianBlurEffect>(c); break;
    case F_BRIGHTNESS:          fx = make_filter<BrightnessEffect>(c); break;
    case F_COLOR_MATRIX:        fx = make_filter<ColorMatrixEffect>(c); break;
    case F_SHADOW:              fx = make_filter<ShadowEffect>(c); break;
    case F_HUE_ROTATION:        fx = make_filter<HueRotationEffect>(c); break;
    case F_SATURATION:          fx = make_filter<SaturationEffect>(c); break;
    case F_TURBULENCE:          fx = make_filter<TurbulenceEffect>(c); break;
    case F_LINEAR_TRANSFER:     fx = make_filter<LinearTransferEffect>(c); break;
    case F_TABLE_TRANSFER:      fx = make_filter<TableTransferEffect>(c); break;
    case F_COMPOSITE:           fx = make_filter<CompositeEffect>(c); break;
    case F_BLEND:               fx = make_filter<BlendEffect>(c); break;
    case F_ARITHMETIC_COMPOSITE:fx = make_filter<ArithmeticCompositeEffect>(c); break;
    case F_AFFINE_TRANSFORM_2D: fx = make_filter<AffineTransform2DEffect>(c); break;
    }
    if (!fx) return E_OUTOFMEMORY;
    void *pub = fx;
    if (!tt_probe_poke_copy(out, &pub, sizeof pub)) { fx->Release(); return E_INVALIDARG; }
    return S_OK;
}
