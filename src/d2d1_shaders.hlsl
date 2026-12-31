/* Direct2D's shaders (src/d2d1.cpp): every draw is a quad (or instanced quads); the pixel shader
 * evaluates the brush and multiplies it by the coverage. Compiled to SM4 DXBC by
 * `make d2d1-shaders` (vkd3d-compiler), which writes src/d2d1_shaders.h; nothing is compiled at
 * run time. */
cbuffer cb : register(b0) {
    float4 vp;      /* xy: 2/width, -2/height of the target; zw: mask texture origin in device pixels */
    float4 quad;    /* the quad: left, top, right, bottom in device pixels */
    float4 color;   /* solid colour, premultiplied; bitmap (mode.z != 0): UV clamp rect (umin, vmin, umax, vmax) */
    float4 m0;      /* brush space u = dot(m0.xy, p) + m0.z (p: device pixel centre) */
    float4 m1;      /* v = dot(m1.xy, p) + m1.z */
    float4 grad;    /* radial: xy gradient origin in unit-circle space; bitmap: 1 - the premultiplied colour it is
                       multiplied with (sprites), so 0 leaves it as it is */
    float4 rect;    /* analytic coverage of an axis-aligned rectangle (device pixels) */
    float4 clip;    /* antialiased axis-aligned clip (device pixels) */
    uint4 mode;     /* x brush: 0 solid, 1 linear, 2 radial, 3 bitmap; y coverage: 0 full, 1 mask, 2 rect,
                       3 aliased rect, 4 rounded rectangle/ellipse, 5 glyphs (instanced, from the atlas);
                       z gradient extend mode (bitmap: 1 clamps UV to color); w 1: antialiased clip */
    float4 misc;    /* x opacity; y 1: the bitmap's alpha is ignored (opaque); z 1: the target stores
                       linear light (sRGB or float formats); w 1: the source texture gives linear light */
    float4 shp0;    /* rounded rectangle: centre xy, half size zw (device pixels) */
    float4 shp1;    /* xy corner radii, z half stroke width (0: fill), w 1: aliased */
};
/* ps_op only: the opacity brush, as a second brush (the same layout as cb, set up like any brush) */
cbuffer cb_op : register(b1) {
    float4 unused0[3];
    float4 om0, om1, ograd;
    float4 unused1[2];
    uint4 omode;
    float4 omisc;
};
Texture2D tex : register(t0);
Texture2D<float> mask : register(t1);
Buffer<float4> glyphs : register(t2);   /* per instance: quad (device pixels), then xy mask origin */
SamplerState smp : register(s0);
Texture2D otex : register(t3);
SamplerState osmp : register(s1);

struct VOut {
    float4 pos : SV_Position;
    float2 org : TEXCOORD0;   /* where the coverage mask's (0, 0) is, in device pixels */
};

VOut vs(uint id : SV_VertexID, uint inst : SV_InstanceID)
{
    float4 q = quad;
    VOut o;
    o.org = vp.zw;
    if (mode.y == 5) {
        q = glyphs.Load(inst * 2);
        o.org = glyphs.Load(inst * 2 + 1).xy;
    }
    float2 p = float2((id & 1) ? q.z : q.x, (id & 2) ? q.w : q.y);
    o.pos = float4(p.x * vp.x - 1, p.y * vp.y + 1, 0, 1);
    return o;
}

float extend(float t, uint m)
{
    if (m == 1) return frac(t);
    if (m == 2) return 1 - abs(frac(t * 0.5) * 2 - 1);
    return saturate(t);
}

float box(float2 p, float4 r)
{
    float2 lo = max(p - 0.5, r.xy), hi = min(p + 0.5, r.zw);
    return saturate(hi.x - lo.x) * saturate(hi.y - lo.y);
}

/* signed distance (approximately, in pixels) from p to the outline of the rounded rectangle */
float shape_dist(float2 p)
{
    float2 q = abs(p - shp0.xy), h = shp0.zw, r = shp1.xy, c = h - r;
    if (q.x <= c.x || q.y <= c.y || r.x <= 0 || r.y <= 0)
        return max(q.x - h.x, q.y - h.y);
    /* in a corner: first-order distance to the corner ellipse, f / |grad f| */
    float2 v = (q - c) / r;
    float f = dot(v, v) - 1;
    float2 g = 2 * v / r;
    return f / max(length(g), 1e-6);
}

float shape_cov(float2 p)
{
    float d = shape_dist(p), hw = shp1.z;
    if (hw > 0) {
        if (shp1.w > 0) return abs(d) <= hw ? 1 : 0;
        return max(0, min(d + 0.5, hw) - max(d - 0.5, -hw));   /* the pixel's span across the stroke */
    }
    if (shp1.w > 0) return d <= 0 ? 1 : 0;
    return saturate(0.5 - d);
}

float3 to_linear(float3 c)
{
    return c <= 0.04045 ? c / 12.92 : pow((c + 0.055) / 1.055, 2.4);
}

float3 to_srgb(float3 c)
{
    c = saturate(c);
    return c <= 0.0031308 ? c * 12.92 : 1.055 * pow(c, 1 / 2.4) - 0.055;
}

float4 shade(VOut i)
{
    float2 p = i.pos.xy;
    float2 b = float2(dot(m0.xy, p) + m0.z, dot(m1.xy, p) + m1.z);
    float4 c = color;
    if (mode.x == 1) {
        c = tex.SampleLevel(smp, float2(extend(b.x, mode.z) * (255.0 / 256.0) + 0.5 / 256.0, 0.5), 0);
    } else if (mode.x == 2) {
        float2 d = b - grad.xy;
        float a = dot(d, d), h = dot(grad.xy, d), k = dot(grad.xy, grad.xy) - 1;
        float s = (-h + sqrt(max(h * h - a * k, 0))) / a;
        float t = a > 0 ? 1 / s : 0;
        c = tex.SampleLevel(smp, float2(extend(t, mode.z) * (255.0 / 256.0) + 0.5 / 256.0, 0.5), 0);
    } else if (mode.x == 3) {
        if (mode.z != 0) b = clamp(b, color.xy, color.zw);
        c = tex.SampleLevel(smp, b, 0);
        if (misc.y > 0) c.a = 1;
        c *= 1 - grad;
    }
    if (misc.z != misc.w && c.a > 0) {
        /* sRGB colours onto a linear target, or linear texels onto an sRGB-coded one */
        float3 u = c.rgb / c.a;
        u = misc.z > misc.w ? to_linear(u) : to_srgb(u);
        c.rgb = u * c.a;
    }
    float cov = misc.x;
    if (mode.y == 1 || mode.y == 5) cov *= mask.Load(int3(int2(p - i.org), 0));
    else if (mode.y == 2) cov *= box(p, rect);
    else if (mode.y == 3) cov *= all(p >= rect.xy) && all(p < rect.zw) ? 1 : 0;
    else if (mode.y == 4) cov *= shape_cov(p);
    if (mode.w == 1) cov *= box(p, clip);
    return c * cov;
}

float4 ps(VOut i) : SV_Target { return shade(i); }

/* the brush times the alpha of a second one (never solid: that is a factor in misc.x): FillGeometry's
 * and layers' opacity brushes, FillOpacityMask */
float4 ps_op(VOut i) : SV_Target
{
    float2 p = i.pos.xy;
    float2 b = float2(dot(om0.xy, p) + om0.z, dot(om1.xy, p) + om1.z);
    float a = 1;
    if (omode.x == 3) {
        if (omisc.y == 0) a = otex.SampleLevel(osmp, b, 0).a;
    } else {
        float t = b.x;
        if (omode.x == 2) {
            float2 d = b - ograd.xy;
            float q = dot(d, d), h = dot(ograd.xy, d), k = dot(ograd.xy, ograd.xy) - 1;
            float s = (-h + sqrt(max(h * h - q * k, 0))) / q;
            t = q > 0 ? 1 / s : 0;
        }
        a = otex.SampleLevel(osmp, float2(extend(t, omode.z) * (255.0 / 256.0) + 0.5 / 256.0, 0.5), 0).a;
    }
    return shade(i) * (a * omisc.x);
}
