/*
 * dcomp.cpp's matrices: 4x4 ones for DirectComposition's transform objects (row vectors, as D3DMATRIX and
 * D2D_MATRIX_3X2_F: x' = x * M) and the 3x3 ones composing works with. A visual is flat (z = 0) and so is what its
 * parent sees of it, so of a 4x4 matrix only the x, y and w rows and columns reach the target: a homography,
 * which is affine (third column 0 0 1) for every 2D transform.
 */
#pragma once
#include <math.h>

namespace tt_dcomp {

struct M44 { float m[4][4]; };
struct Hom { float m[3][3]; };
constexpr M44 ident44 = { { { 1, 0, 0, 0 }, { 0, 1, 0, 0 }, { 0, 0, 1, 0 }, { 0, 0, 0, 1 } } };
constexpr Hom ident33 = { { { 1, 0, 0 }, { 0, 1, 0 }, { 0, 0, 1 } } };

template <class M> M then(const M &a, const M &b)   /* a first, then b */
{
    constexpr int n = sizeof(a.m) / sizeof(a.m[0]);
    M r;
    for (int i = 0; i < n; i++)
        for (int j = 0; j < n; j++) {
            float s = 0;
            for (int k = 0; k < n; k++) s += a.m[i][k] * b.m[k][j];
            r.m[i][j] = s;
        }
    return r;
}
inline bool all_finite(const float *f, int n) { for (int i = 0; i < n; i++) if (!isfinite(f[i])) return false; return true; }
inline M44 translate44(float x, float y, float z) { M44 r = ident44; r.m[3][0] = x; r.m[3][1] = y; r.m[3][2] = z; return r; }
inline M44 about(const M44 &m, float x, float y, float z) { return then(then(translate44(-x, -y, -z), m), translate44(x, y, z)); }
/* degrees about an axis (D3DXMatrixRotationAxis; about z: D2D's Matrix3x2F::Rotation); no axis: no rotation */
inline M44 rotate44(float deg, float x, float y, float z)
{
    double len = sqrt((double)x * x + (double)y * y + (double)z * z);
    if (!(len > 0)) return ident44;
    /* quarter turns exactly: sin(pi) is not 0, and content turned by them stays on whole pixels */
    double q = fmod(deg, 360.0) / 90, s, c;
    if (q == floor(q)) { int i = ((int)q + 4) & 3; s = i == 1 ? 1 : i == 3 ? -1 : 0; c = i == 0 ? 1 : i == 2 ? -1 : 0; }
    else { s = sin(q * M_PI_2); c = cos(q * M_PI_2); }
    double X = x / len, Y = y / len, Z = z / len, k = 1 - c;
    return { { { (float)(c + X * X * k), (float)(X * Y * k + Z * s), (float)(X * Z * k - Y * s), 0 },
               { (float)(X * Y * k - Z * s), (float)(c + Y * Y * k), (float)(Y * Z * k + X * s), 0 },
               { (float)(X * Z * k + Y * s), (float)(Y * Z * k - X * s), (float)(c + Z * Z * k), 0 },
               { 0, 0, 0, 1 } } };
}
inline Hom flat(const M44 &m)
{
    return { { { m.m[0][0], m.m[0][1], m.m[0][3] }, { m.m[1][0], m.m[1][1], m.m[1][3] }, { m.m[3][0], m.m[3][1], m.m[3][3] } } };
}
inline Hom affine(float m11, float m12, float m21, float m22, float dx, float dy) { return { { { m11, m12, 0 }, { m21, m22, 0 }, { dx, dy, 1 } } }; }
inline bool is_affine(const Hom &h) { return h.m[0][2] == 0 && h.m[1][2] == 0 && h.m[2][2] == 1; }
/* h, then moved by x, y */
inline Hom moved(Hom h, float x, float y) { for (auto &r : h.m) { r[0] += x * r[2]; r[1] += y * r[2]; } return h; }
/* (x, y, 1) * h: the point is x' / w', y' / w' where w' > 0 (behind the viewer otherwise) */
inline void apply(const Hom &h, float x, float y, float out[3]) { for (int j = 0; j < 3; j++) out[j] = h.m[0][j] * x + h.m[1][j] * y + h.m[2][j]; }
/* whether a plane shows its back after m: the image of z = 0 is mirrored on the screen and m itself mirrors nothing (a
 * half turn about y), or the other way round; a mirroring 2D scale is no turn */
inline bool turned(const M44 &a)
{
    const auto &m = a.m;
    if (m[0][2] == 0 && m[1][2] == 0 && m[2][0] == 0 && m[2][1] == 0 && m[2][2] > 0 && m[2][3] == 0 && m[3][2] == 0) return false;   /* a 2D one */
    auto d2 = [&](int r, int i, int j) { return (double)m[r][i] * m[r + 1][j] - (double)m[r][j] * m[r + 1][i]; };
    double det = d2(0, 0, 1) * d2(2, 2, 3) - d2(0, 0, 2) * d2(2, 1, 3) + d2(0, 0, 3) * d2(2, 1, 2)
               + d2(0, 1, 2) * d2(2, 0, 3) - d2(0, 1, 3) * d2(2, 0, 2) + d2(0, 2, 3) * d2(2, 0, 1);
    Hom h = flat(a);
    double f = h.m[0][0] * ((double)h.m[1][1] * h.m[2][2] - (double)h.m[1][2] * h.m[2][1])
             - h.m[0][1] * ((double)h.m[1][0] * h.m[2][2] - (double)h.m[1][2] * h.m[2][0])
             + h.m[0][2] * ((double)h.m[1][0] * h.m[2][1] - (double)h.m[1][1] * h.m[2][0]);
    return det * f < 0;
}
/* false: h has no inverse (a plane seen edge-on) */
inline bool invert(const Hom &h, Hom *out)
{
    double c[3][3], det = 0;
    for (int i = 0; i < 3; i++)
        for (int j = 0; j < 3; j++) {
            int a = (i + 1) % 3, b = (i + 2) % 3, e = (j + 1) % 3, f = (j + 2) % 3;
            c[i][j] = (double)h.m[a][e] * h.m[b][f] - (double)h.m[a][f] * h.m[b][e];
        }
    for (int j = 0; j < 3; j++) det += h.m[0][j] * c[0][j];
    for (int i = 0; i < 3; i++) for (int j = 0; j < 3; j++) out->m[j][i] = (float)(c[i][j] / det);
    return det != 0 && all_finite(&out->m[0][0], 9);
}
} // namespace tt_dcomp
