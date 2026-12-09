/* The pixel shaders of Direct2D's effects (src/d2d1_effect.cpp); the vertex shader is the one of
 * src/d2d1_shaders.hlsl. Compiled to SM4 DXBC by `make d2d1-shaders` into src/d2d1_effect_shaders.h. Colours are
 * premultiplied unless an effect says otherwise, in whatever space the graph's inputs have. */
cbuffer fx : register(b1) {
    float4 a0, a1, a2;   /* output texel p to input 0: u = dot(a0.xyz, p1), v = dot(a1.xyz, p1), both divided by
                            dot(a2.xyz, p1) when flags & 1; w: the texture's width, height */
    float4 b0, b1;       /* the same for input 1, never divided */
    float4 c[5];         /* the effect's parameters */
    float4 rect;         /* in output texels */
    uint4 op;            /* x: what to do, y: mode, z: flags, w: samples per axis and output texel */
};
static const uint F_PERSPECTIVE = 1, F_HARD = 2, F_CUBIC = 4, F_STRAIGHT = 8, F_CLAMP = 16;
Texture2D tex : register(t0);
SamplerState smp : register(s0);
Texture2D tex1 : register(t3);
SamplerState smp1 : register(s1);

struct VOut {
    float4 pos : SV_Position;
    float2 org : TEXCOORD0;
};

float4 texel_cubic(float2 uv)
{
    /* Catmull-Rom: 16 texels as 4 x 4 samples (the sampler's address mode still applies) */
    float2 size = float2(a0.w, a1.w), q = uv * size - 0.5, f = frac(q), o = floor(q) + 0.5;
    float4 wx = float4(((-0.5 * f.x + 1) * f.x - 0.5) * f.x, (1.5 * f.x - 2.5) * f.x * f.x + 1, ((-1.5 * f.x + 2) * f.x + 0.5) * f.x, (0.5 * f.x - 0.5) * f.x * f.x);
    float4 wy = float4(((-0.5 * f.y + 1) * f.y - 0.5) * f.y, (1.5 * f.y - 2.5) * f.y * f.y + 1, ((-1.5 * f.y + 2) * f.y + 0.5) * f.y, (0.5 * f.y - 0.5) * f.y * f.y);
    float4 s = 0;
    for (int j = 0; j < 4; j++) {
        float2 at = float2(o.x, o.y + j - 1);
        float4 r = tex.SampleLevel(smp, (at - float2(1, 0)) / size, 0) * wx.x + tex.SampleLevel(smp, at / size, 0) * wx.y
                 + tex.SampleLevel(smp, (at + float2(1, 0)) / size, 0) * wx.z + tex.SampleLevel(smp, (at + float2(2, 0)) / size, 0) * wx.w;
        s += r * (j == 0 ? wy.x : j == 1 ? wy.y : j == 2 ? wy.z : wy.w);
    }
    return s;
}

float4 in0(float2 p, bool cubic = true)
{
    float3 q = float3(p, 1);
    float2 uv = float2(dot(a0.xyz, q), dot(a1.xyz, q));
    if (op.z & F_PERSPECTIVE) {
        float w = dot(a2.xyz, q);
        if (w <= 0) return 0;
        uv /= w;
    }
    /* without soft edges: the input's own edge pixels up to its edge, nothing behind it */
    if ((op.z & F_HARD) && (any(uv < 0) || any(uv > 1))) return 0;
    if (cubic && (op.z & F_CUBIC)) return texel_cubic(uv);
    return tex.SampleLevel(smp, uv, 0);
}

float4 in1(float2 p)
{
    float3 q = float3(p, 1);
    return tex1.SampleLevel(smp1, float2(dot(b0.xyz, q), dot(b1.xyz, q)), 0);
}

/* input 0 averaged over n x n samples of the output texel. The loops in this file have a fixed bound whatever the
 * constants say: an endless shader hangs the GPU for the whole desktop */
float4 sampled(float2 p)
{
    uint n = min(op.w, 8u);
    if (n <= 1) return in0(p);
    float4 s = 0;
    [loop] for (uint j = 0; j < 8; j++) {
        if (j >= n) break;
        [loop] for (uint i = 0; i < 8; i++) {
            if (i >= n) break;
            s += in0(p + (float2(i, j) + 0.5) / n - 0.5, false);   /* bilinear: at most 64 fetches */
        }
    }
    return s / (n * n);
}

float4 unpremultiply(float4 c) { return c.a > 0 ? float4(c.rgb / c.a, c.a) : float4(0, 0, 0, 0); }
float4 premultiply(float4 c) { return float4(c.rgb * c.a, c.a); }

float3 curve(float3 x)   /* brightness: straight lines (0, 0) - black point - white point - (1, 1) */
{
    float2 k = c[0].xy, w = c[0].zw;
    x = saturate(x);
    return x < k.x ? x * (k.y / max(k.x, 1e-6)) : x < w.x ? k.y + (x - k.x) * ((w.y - k.y) / max(w.x - k.x, 1e-6)) : w.y + (x - w.x) * ((1 - w.y) / max(1 - w.x, 1e-6));
}

float3 to_linear(float3 v)
{
    float3 m = abs(v);
    return sign(v) * (m <= 0.04045 ? m / 12.92 : pow((m + 0.055) / 1.055, 2.4));
}
float3 to_srgb(float3 v)
{
    float3 m = abs(v);
    return sign(v) * (m <= 0.0031308 ? m * 12.92 : 1.055 * pow(m, 1 / 2.4) - 0.055);
}

/* ---- blend: s over d, both not premultiplied ---- */
float3 burn(float3 s, float3 d) { return d >= 1 ? 1 : s <= 0 ? 0 : 1 - min(1, (1 - d) / max(s, 1e-6)); }
float3 dodge(float3 s, float3 d) { return d <= 0 ? 0 : s >= 1 ? 1 : min(1, d / max(1 - s, 1e-6)); }
float3 hard_light(float3 s, float3 d) { return s <= 0.5 ? 2 * s * d : 1 - 2 * (1 - s) * (1 - d); }
float3 soft_light(float3 s, float3 d)
{
    float3 g = d <= 0.25 ? ((16 * d - 12) * d + 4) * d : sqrt(max(d, 0));
    return d + (s <= 0.5 ? (2 * s - 1) * d * (1 - d) : (2 * s - 1) * (g - d));
}
float lum(float3 v) { return dot(v, float3(0.3, 0.59, 0.11)); }
float sat(float3 v) { return max(v.r, max(v.g, v.b)) - min(v.r, min(v.g, v.b)); }
float3 set_lum(float3 v, float l)
{
    v += l - lum(v);
    float n = min(v.r, min(v.g, v.b)), x = max(v.r, max(v.g, v.b));
    if (n < 0) v = l + (v - l) * (l / (l - n));
    if (x > 1) v = l + (v - l) * ((1 - l) / (x - l));
    return v;
}
float3 set_sat(float3 v, float s)
{
    float n = min(v.r, min(v.g, v.b)), w = sat(v);
    return w > 0 ? (v - n) * (s / w) : float3(0, 0, 0);
}
float3 blend3(uint m, float3 s, float3 d)   /* D2D1_BLEND_MODE */
{
    if (m == 0) return s * d;
    if (m == 1) return s + d - s * d;
    if (m == 2) return min(s, d);
    if (m == 3) return max(s, d);
    if (m == 5) return burn(s, d);
    if (m == 6) return max(s + d - 1, 0);
    if (m == 7) return lum(s) <= lum(d) ? s : d;    /* darker colour */
    if (m == 8) return lum(s) > lum(d) ? s : d;     /* lighter colour */
    if (m == 9) return dodge(s, d);
    if (m == 10) return min(s + d, 1);
    if (m == 11) return hard_light(d, s);           /* overlay */
    if (m == 12) return soft_light(s, d);
    if (m == 13) return hard_light(s, d);
    if (m == 14) return s <= 0.5 ? burn(2 * s, d) : dodge(2 * s - 1, d);    /* vivid light */
    if (m == 15) return saturate(d + 2 * s - 1);                            /* linear light */
    if (m == 16) return s <= 0.5 ? min(d, 2 * s) : max(d, 2 * s - 1);       /* pin light */
    if (m == 17) return s + d > 1 ? 1 : 0;                                  /* hard mix */
    if (m == 18) return abs(s - d);
    if (m == 19) return s + d - 2 * s * d;
    if (m == 24) return max(d - s, 0);
    if (m == 25) return d <= 0 ? 0 : s <= 0 ? 1 : min(d / max(s, 1e-6), 1);
    /* 20 to 23: the hue, saturation, colour or luminosity of the source, the rest of the destination */
    float3 v = m == 20 ? set_sat(s, sat(d)) : m == 21 ? set_sat(d, sat(s)) : m == 22 ? s : d;
    return set_lum(v, m == 23 ? lum(s) : lum(d));
}
float4 blend(float2 p, float4 d, float4 s)
{
    if (op.y == 4) {
        /* dissolve: the source's alpha is the chance that the pixel is the source's; c[0].xy: the first texel,
         * so a pixel keeps its number wherever the rendered part begins */
        float r = frac(sin(dot(floor(p) + c[0].xy, float2(12.9898, 78.233))) * 43758.5453);
        return r < s.a ? float4(s.rgb / s.a, 1) : d;
    }
    float3 f = blend3(op.y, unpremultiply(s).rgb, unpremultiply(d).rgb);
    return float4(s.rgb * (1 - d.a) + d.rgb * (1 - s.a) + f * (s.a * d.a), s.a + d.a * (1 - s.a));
}

float box(float2 p, float4 r)
{
    float2 lo = max(p - 0.5, r.xy), hi = min(p + 0.5, r.zw);
    return saturate(hi.x - lo.x) * saturate(hi.y - lo.y);
}

/* everything without a loop over a kernel; numbers as in enum FxOp of src/d2d1_effect.cpp */
float4 ps_fx(VOut i) : SV_Target
{
    float2 p = i.pos.xy;
    uint o = op.x;
    if (o == 1) return c[0];                                                    /* flood */
    float4 v = sampled(o == 6 ? rect.xy + frac((p - rect.xy) / rect.zw) * rect.zw : p), w;
    if (o == 0 || o == 6) return v;                                             /* copy; tile: rect.xy origin, zw size */
    if (o == 5) return v * box(p, rect);                                        /* crop */
    if (o == 7) return c[0] * v.a;                                              /* shadow without a blur */
    if (o == 8) {                                                               /* opacity, tint */
        v *= c[0];
        return op.z & F_CLAMP ? saturate(v) : v;
    }
    if (o == 9) return premultiply(v);
    if (o == 10) return unpremultiply(v);
    if (o >= 11 && o <= 13) {
        w = in1(p);
        if (o == 11) return v * w.a;                                            /* alpha mask */
        if (o == 12) return blend(p, v, w);
        v = c[0].x * v * w + c[0].y * v + c[0].z * w + c[0].w;                  /* arithmetic composite */
        return op.z & F_CLAMP ? saturate(v) : v;
    }
    /* the rest works on colours that are not premultiplied */
    if (!(op.z & F_STRAIGHT)) v = unpremultiply(v);
    if (o == 2) v = v.r * c[0] + v.g * c[1] + v.b * c[2] + v.a * c[3] + c[4];   /* colour matrix, by rows */
    else if (o == 3) v = (c[1] == 1 ? v : pow(max(v, 0), c[1])) * c[0] + c[2];  /* transfer: factor, exponent, offset */
    else if (o == 4) v.rgb = curve(v.rgb);
    else v.rgb = op.y ? to_srgb(v.rgb) : to_linear(v.rgb);                      /* 14: sRGB to linear light (mode 0) or back */
    if (op.z & F_CLAMP) v = saturate(v);
    return op.z & F_STRAIGHT ? v : premultiply(v);
}

/* kernels along a line: c[0].xy from one sample to the next (texture coordinates), z how many on each side, w the
 * factor in the Gaussian's exponent; c[1]: the shadow's colour */
float4 ps_kernel(VOut i) : SV_Target
{
    float3 q = float3(i.pos.xy, 1);
    float2 uv = float2(dot(a0.xyz, q), dot(a1.xyz, q)), d = c[0].xy;
    float4 s = tex.SampleLevel(smp, uv, 0);
    int n = clamp((int)c[0].z, 0, 256), k;
    if (op.x == 0 || op.x == 1) {
        /* Gaussian: two samples at once, between them where the linear filter gives both their weight */
        float sum = 1;
        [loop] for (k = 1; k <= 256; k += 2) {
            if (k > n) break;
            float w0 = exp(c[0].w * k * k), w1 = k + 1 <= n ? exp(c[0].w * (k + 1) * (k + 1)) : 0, w = w0 + w1;
            float2 o = d * (k + w1 / w);
            s += (tex.SampleLevel(smp, uv + o, 0) + tex.SampleLevel(smp, uv - o, 0)) * w;
            sum += 2 * w;
        }
        s /= sum;
        return op.x == 1 ? c[1] * s.a : s;
    }
    if (op.x == 2) {   /* the average of n samples, centred */
        s = 0;
        [loop] for (k = 0; k < 256; k++) {
            if (k >= n) break;
            s += tex.SampleLevel(smp, uv + d * (k - (n - 1) * 0.5), 0);
        }
        return s / max(n, 1);
    }
    /* morphology: 3 the smallest, 4 the largest of the c[0].w samples from -n */
    s = tex.SampleLevel(smp, uv - d * n, 0);
    int m = clamp((int)c[0].w, 1, 256);
    [loop] for (k = 1; k < 256; k++) {
        if (k >= m) break;
        float4 v = tex.SampleLevel(smp, uv + d * (k - n), 0);
        s = op.x == 3 ? min(s, v) : max(s, v);
    }
    return s;
}
