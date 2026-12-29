/*
 * DX8VB Math, Color, Buffer & Vertex/Index Helpers (src/dx8vb.cpp):
 * Implements all 135 DirectX 8 for Visual Basic (dx8vb.dll) C/VB exports:
 *   - VB_D3DXVec2* (17), VB_D3DXVec3* (19), VB_D3DXVec4* (15)
 *   - VB_D3DXMatrix* (30)
 *   - VB_D3DXQuaternion* (18)
 *   - VB_D3DXPlane* (8)
 *   - VB_D3DColor* (4) & VB_D3DXColor* (8)
 *   - DXCopyMemory, DXLockArray8, DXUnlockArray8, VB_*Buffer (8)
 *   - D3DVertexBuffer8*, D3DIndexBuffer8*, D3DXMesh*Buffer8* (8)
 *
 * All COM interfaces live in named namespace `tt_dx8vb` (never anonymous
 * namespace) to avoid GCC IPA devirtualization on guest COM objects.
 */
#include "titania.h"
#include "com.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/oleaut_decl.h"
#include <math.h>
#include <stdint.h>
#include <string.h>
#include <algorithm>

namespace tt_dx8vb {

#ifndef FAILED
#define FAILED(hr) (((HRESULT)(hr)) < 0)
#endif

struct D3DVECTOR2_ { float x, y; };
struct D3DVECTOR3_ { float x, y, z; };
struct D3DVECTOR4_ { float x, y, z, w; };
struct D3DMATRIX_  { float m[4][4]; };
struct D3DQUAT_    { float x, y, z, w; };
struct D3DPLANE_   { float a, b, c, d; };
struct D3DCOLOR4_  { float r, g, b, a; };
struct D3DVIEWPORT8_ {
    DWORD X, Y, Width, Height;
    float MinZ, MaxZ;
};

struct SAFEARRAYBOUND_ { ULONG cElements; LONG lLbound; };
struct SAFEARRAY_ {
    USHORT cDims;
    USHORT fFeatures;
    ULONG cbElements;
    ULONG cLocks;
    PVOID pvData;
    SAFEARRAYBOUND_ rgsabound[1];
};

/* Direct3D8 buffer COM layouts (IUnknown 0..2, IDirect3DResource8 3..10, Lock 11, Unlock 12) */
struct IDirect3DBuffer8_ : tt::IUnknown {
    virtual HRESULT WINAPI GetDevice(void **ppDevice) = 0;
    virtual HRESULT WINAPI SetPrivateData(const GUID *refguid, const void *pData, DWORD SizeOfData, DWORD Flags) = 0;
    virtual HRESULT WINAPI GetPrivateData(const GUID *refguid, void *pData, DWORD *pSizeOfData) = 0;
    virtual HRESULT WINAPI FreePrivateData(const GUID *refguid) = 0;
    virtual DWORD   WINAPI SetPriority(DWORD PriorityNew) = 0;
    virtual DWORD   WINAPI GetPriority() = 0;
    virtual void    WINAPI PreLoad() = 0;
    virtual DWORD   WINAPI GetType() = 0;
    virtual HRESULT WINAPI Lock(UINT OffsetToLock, UINT SizeToLock, BYTE **ppbData, DWORD Flags) = 0;
    virtual HRESULT WINAPI Unlock() = 0;
};

/* ID3DXBaseMesh layout (IUnknown 0..2, methods 3..13: LockVertexBuffer=10, UnlockVertexBuffer=11, LockIndexBuffer=12, UnlockIndexBuffer=13) */
struct ID3DXBaseMesh8_ : tt::IUnknown {
    virtual HRESULT WINAPI DrawSubset(DWORD AttribId) = 0;
    virtual DWORD   WINAPI GetNumFaces() = 0;
    virtual DWORD   WINAPI GetNumVertices() = 0;
    virtual DWORD   WINAPI GetFVF() = 0;
    virtual HRESULT WINAPI GetDeclaration(DWORD *Declaration) = 0;
    virtual DWORD   WINAPI GetOptions() = 0;
    virtual HRESULT WINAPI GetDevice(void **ppDevice) = 0;
    virtual HRESULT WINAPI CloneMeshFVF(DWORD Options, DWORD FVF, void *pDevice, void **ppCloneMesh) = 0;
    virtual HRESULT WINAPI CloneMesh(DWORD Options, const DWORD *pDeclaration, void *pDevice, void **ppCloneMesh) = 0;
    virtual HRESULT WINAPI GetVertexBuffer(IDirect3DBuffer8_ **ppVB) = 0;
    virtual HRESULT WINAPI GetIndexBuffer(IDirect3DBuffer8_ **ppIB) = 0;
    virtual HRESULT WINAPI LockVertexBuffer(DWORD Flags, BYTE **ppData) = 0;
    virtual HRESULT WINAPI UnlockVertexBuffer() = 0;
    virtual HRESULT WINAPI LockIndexBuffer(DWORD Flags, BYTE **ppData) = 0;
    virtual HRESULT WINAPI UnlockIndexBuffer() = 0;
};

static inline float clamp01(float v) { return v > 0.0f ? (v < 1.0f ? v : 1.0f) : 0.0f; }
static inline uint32_t clamp255_i(LONG v) { return (uint32_t)(v < 0 ? 0 : (v > 255 ? 255 : v)); }

template <class T>
static inline bool rd_ok(const T *p) { return p && tt_mem_readable(p, sizeof(T)); }
template <class T>
static inline bool wr_ok(T *p) { return p && tt_mem_writable(p, sizeof(T)); }

static inline void mat_identity(D3DMATRIX_ &o)
{
    memset(&o, 0, sizeof(o));
    o.m[0][0] = o.m[1][1] = o.m[2][2] = o.m[3][3] = 1.0f;
}

static inline void mat_mul(D3DMATRIX_ &o, const D3DMATRIX_ &a, const D3DMATRIX_ &b)
{
    D3DMATRIX_ r{};
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++)
            r.m[i][j] = a.m[i][0] * b.m[0][j] + a.m[i][1] * b.m[1][j] +
                        a.m[i][2] * b.m[2][j] + a.m[i][3] * b.m[3][j];
    o = r;
}

static float mat_det(const D3DMATRIX_ &a)
{
    const float *m = &a.m[0][0];
    float s0 = m[0] * m[5] - m[4] * m[1];
    float s1 = m[0] * m[6] - m[4] * m[2];
    float s2 = m[0] * m[7] - m[4] * m[3];
    float s3 = m[1] * m[6] - m[5] * m[2];
    float s4 = m[1] * m[7] - m[5] * m[3];
    float s5 = m[2] * m[7] - m[6] * m[3];
    float c5 = m[10] * m[15] - m[14] * m[11];
    float c4 = m[9] * m[15] - m[13] * m[11];
    float c3 = m[9] * m[14] - m[13] * m[10];
    float c2 = m[8] * m[15] - m[12] * m[11];
    float c1 = m[8] * m[14] - m[12] * m[10];
    float c0 = m[8] * m[13] - m[12] * m[9];
    return s0 * c5 - s1 * c4 + s2 * c3 + s3 * c2 - s4 * c1 + s5 * c0;
}

static bool mat_inv(D3DMATRIX_ &o, float *det_out, const D3DMATRIX_ &a)
{
    const float *m = &a.m[0][0];
    float s0 = m[0] * m[5] - m[4] * m[1];
    float s1 = m[0] * m[6] - m[4] * m[2];
    float s2 = m[0] * m[7] - m[4] * m[3];
    float s3 = m[1] * m[6] - m[5] * m[2];
    float s4 = m[1] * m[7] - m[5] * m[3];
    float s5 = m[2] * m[7] - m[6] * m[3];
    float c5 = m[10] * m[15] - m[14] * m[11];
    float c4 = m[9] * m[15] - m[13] * m[11];
    float c3 = m[9] * m[14] - m[13] * m[10];
    float c2 = m[8] * m[15] - m[12] * m[11];
    float c1 = m[8] * m[14] - m[12] * m[10];
    float c0 = m[8] * m[13] - m[12] * m[9];
    float det = s0 * c5 - s1 * c4 + s2 * c3 + s3 * c2 - s4 * c1 + s5 * c0;
    if (det_out) *det_out = det;
    if (fabsf(det) < 1e-20f) return false;
    float invd = 1.0f / det;
    D3DMATRIX_ r{};
    float *d = &r.m[0][0];
    d[0]  = ( m[5] * c5 - m[6] * c4 + m[7] * c3) * invd;
    d[1]  = (-m[1] * c5 + m[2] * c4 - m[3] * c3) * invd;
    d[2]  = ( m[13] * s5 - m[14] * s4 + m[15] * s3) * invd;
    d[3]  = (-m[9] * s5 + m[10] * s4 - m[11] * s3) * invd;
    d[4]  = (-m[4] * c5 + m[6] * c2 - m[7] * c1) * invd;
    d[5]  = ( m[0] * c5 - m[2] * c2 + m[3] * c1) * invd;
    d[6]  = (-m[12] * s5 + m[14] * s2 - m[15] * s1) * invd;
    d[7]  = ( m[8] * s5 - m[10] * s2 + m[11] * s1) * invd;
    d[8]  = ( m[4] * c4 - m[5] * c2 + m[7] * c0) * invd;
    d[9]  = (-m[0] * c4 + m[1] * c2 - m[3] * c0) * invd;
    d[10] = ( m[12] * s4 - m[13] * s2 + m[15] * s0) * invd;
    d[11] = (-m[8] * s4 + m[9] * s2 - m[11] * s0) * invd;
    d[12] = (-m[4] * c3 + m[5] * c1 - m[6] * c0) * invd;
    d[13] = ( m[0] * c3 - m[1] * c1 + m[2] * c0) * invd;
    d[14] = (-m[12] * s3 + m[13] * s1 - m[14] * s0) * invd;
    d[15] = ( m[8] * s3 - m[9] * s1 + m[10] * s0) * invd;
    o = r;
    return true;
}

static inline void quat_to_mat(D3DMATRIX_ &o, const D3DQUAT_ &q)
{
    mat_identity(o);
    float xx = q.x * q.x, yy = q.y * q.y, zz = q.z * q.z;
    float xy = q.x * q.y, xz = q.x * q.z, yz = q.y * q.z;
    float wx = q.w * q.x, wy = q.w * q.y, wz = q.w * q.z;
    o.m[0][0] = 1.0f - 2.0f * (yy + zz);
    o.m[0][1] = 2.0f * (xy + wz);
    o.m[0][2] = 2.0f * (xz - wy);
    o.m[1][0] = 2.0f * (xy - wz);
    o.m[1][1] = 1.0f - 2.0f * (xx + zz);
    o.m[1][2] = 2.0f * (yz + wx);
    o.m[2][0] = 2.0f * (xz + wy);
    o.m[2][1] = 2.0f * (yz - wx);
    o.m[2][2] = 1.0f - 2.0f * (xx + yy);
}

static inline void quat_slerp(D3DQUAT_ &o, const D3DQUAT_ &q1, const D3DQUAT_ &q2, float t)
{
    float dot = q1.x * q2.x + q1.y * q2.y + q1.z * q2.z + q1.w * q2.w;
    float sign = 1.0f;
    if (dot < 0.0f) { dot = -dot; sign = -1.0f; }
    float s1, s2;
    if (1.0f - dot > 1e-6f) {
        float theta = acosf(dot > 1.0f ? 1.0f : dot);
        float invs = 1.0f / sinf(theta);
        s1 = sinf((1.0f - t) * theta) * invs;
        s2 = sinf(t * theta) * invs * sign;
    } else {
        s1 = 1.0f - t;
        s2 = t * sign;
    }
    o = { s1 * q1.x + s2 * q2.x, s1 * q1.y + s2 * q2.y, s1 * q1.z + s2 * q2.z, s1 * q1.w + s2 * q2.w };
}

static inline void vec3_transform_coord(D3DVECTOR3_ &o, const D3DVECTOR3_ &v, const D3DMATRIX_ &m)
{
    float x = v.x * m.m[0][0] + v.y * m.m[1][0] + v.z * m.m[2][0] + m.m[3][0];
    float y = v.x * m.m[0][1] + v.y * m.m[1][1] + v.z * m.m[2][1] + m.m[3][1];
    float z = v.x * m.m[0][2] + v.y * m.m[1][2] + v.z * m.m[2][2] + m.m[3][2];
    float w = v.x * m.m[0][3] + v.y * m.m[1][3] + v.z * m.m[2][3] + m.m[3][3];
    if (fabsf(w) > 1e-20f) { float iw = 1.0f / w; x *= iw; y *= iw; z *= iw; }
    o = { x, y, z };
}

/* SafeArray helpers via oleaut32 */
template <class F> static inline F dx8_oa(const char *n) { return (F)tt_builtin_lookup("oleaut32", n); }

static HRESULT sa_access(SAFEARRAY_ *sa, void **pp)
{
    typedef HRESULT (WINAPI *fn_t)(SAFEARRAY_ *, void **);
    auto fn = dx8_oa<fn_t>("SafeArrayAccessData");
    return fn ? fn(sa, pp) : E_FAIL;
}
static HRESULT sa_unaccess(SAFEARRAY_ *sa)
{
    typedef HRESULT (WINAPI *fn_t)(SAFEARRAY_ *);
    auto fn = dx8_oa<fn_t>("SafeArrayUnaccessData");
    return fn ? fn(sa) : E_FAIL;
}
static SAFEARRAY_ *sa_create_vec(USHORT vt, LONG lbound, ULONG count)
{
    typedef SAFEARRAY_ *(WINAPI *fn_t)(USHORT, LONG, ULONG);
    auto fn = dx8_oa<fn_t>("SafeArrayCreateVector");
    return fn ? fn(vt, lbound, count) : nullptr;
}
static HRESULT sa_redim(SAFEARRAY_ *sa, const SAFEARRAYBOUND_ *b)
{
    typedef HRESULT (WINAPI *fn_t)(SAFEARRAY_ *, const SAFEARRAYBOUND_ *);
    auto fn = dx8_oa<fn_t>("SafeArrayRedim");
    return fn ? fn(sa, b) : E_FAIL;
}
static HRESULT sa_destroy(SAFEARRAY_ *sa)
{
    typedef HRESULT (WINAPI *fn_t)(SAFEARRAY_ *);
    auto fn = dx8_oa<fn_t>("SafeArrayDestroy");
    return fn ? fn(sa) : E_FAIL;
}

} // namespace tt_dx8vb

using namespace tt_dx8vb;

/* ==================================================================
 * 1. D3DXVec2 (17 exports)
 * ================================================================== */
static WINAPI float tt_VB_D3DXVec2LengthSq(const D3DVECTOR2_ *v)
{
    if (!rd_ok(v)) return 0.0f;
    return v->x * v->x + v->y * v->y;
}
static WINAPI float tt_VB_D3DXVec2Length(const D3DVECTOR2_ *v)
{
    if (!rd_ok(v)) return 0.0f;
    return sqrtf(v->x * v->x + v->y * v->y);
}
static WINAPI float tt_VB_D3DXVec2Dot(const D3DVECTOR2_ *v1, const D3DVECTOR2_ *v2)
{
    if (!rd_ok(v1) || !rd_ok(v2)) return 0.0f;
    return v1->x * v2->x + v1->y * v2->y;
}
static WINAPI float tt_VB_D3DXVec2CCW(const D3DVECTOR2_ *v1, const D3DVECTOR2_ *v2)
{
    if (!rd_ok(v1) || !rd_ok(v2)) return 0.0f;
    return v1->x * v2->y - v1->y * v2->x;
}
static WINAPI D3DVECTOR2_ *tt_VB_D3DXVec2Add(D3DVECTOR2_ *o, const D3DVECTOR2_ *v1, const D3DVECTOR2_ *v2)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(v2)) return nullptr;
    D3DVECTOR2_ r{ v1->x + v2->x, v1->y + v2->y };
    *o = r; return o;
}
static WINAPI D3DVECTOR2_ *tt_VB_D3DXVec2Subtract(D3DVECTOR2_ *o, const D3DVECTOR2_ *v1, const D3DVECTOR2_ *v2)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(v2)) return nullptr;
    D3DVECTOR2_ r{ v1->x - v2->x, v1->y - v2->y };
    *o = r; return o;
}
static WINAPI D3DVECTOR2_ *tt_VB_D3DXVec2Minimize(D3DVECTOR2_ *o, const D3DVECTOR2_ *v1, const D3DVECTOR2_ *v2)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(v2)) return nullptr;
    D3DVECTOR2_ r{ v1->x < v2->x ? v1->x : v2->x, v1->y < v2->y ? v1->y : v2->y };
    *o = r; return o;
}
static WINAPI D3DVECTOR2_ *tt_VB_D3DXVec2Maximize(D3DVECTOR2_ *o, const D3DVECTOR2_ *v1, const D3DVECTOR2_ *v2)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(v2)) return nullptr;
    D3DVECTOR2_ r{ v1->x > v2->x ? v1->x : v2->x, v1->y > v2->y ? v1->y : v2->y };
    *o = r; return o;
}
static WINAPI D3DVECTOR2_ *tt_VB_D3DXVec2Scale(D3DVECTOR2_ *o, const D3DVECTOR2_ *v, float s)
{
    if (!wr_ok(o) || !rd_ok(v)) return nullptr;
    D3DVECTOR2_ r{ v->x * s, v->y * s };
    *o = r; return o;
}
static WINAPI D3DVECTOR2_ *tt_VB_D3DXVec2Lerp(D3DVECTOR2_ *o, const D3DVECTOR2_ *v1, const D3DVECTOR2_ *v2, float s)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(v2)) return nullptr;
    D3DVECTOR2_ r{ v1->x + s * (v2->x - v1->x), v1->y + s * (v2->y - v1->y) };
    *o = r; return o;
}
static WINAPI D3DVECTOR2_ *tt_VB_D3DXVec2Normalize(D3DVECTOR2_ *o, const D3DVECTOR2_ *v)
{
    if (!wr_ok(o) || !rd_ok(v)) return nullptr;
    float l = sqrtf(v->x * v->x + v->y * v->y);
    D3DVECTOR2_ r = l > 1e-20f ? D3DVECTOR2_{ v->x / l, v->y / l } : D3DVECTOR2_{ 0.0f, 0.0f };
    *o = r; return o;
}
static WINAPI D3DVECTOR2_ *tt_VB_D3DXVec2Hermite(D3DVECTOR2_ *o, const D3DVECTOR2_ *v1, const D3DVECTOR2_ *t1,
                                                 const D3DVECTOR2_ *v2, const D3DVECTOR2_ *t2, float s)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(t1) || !rd_ok(v2) || !rd_ok(t2)) return nullptr;
    float s2 = s * s, s3 = s2 * s;
    float h1 = 2.0f * s3 - 3.0f * s2 + 1.0f;
    float h2 = s3 - 2.0f * s2 + s;
    float h3 = -2.0f * s3 + 3.0f * s2;
    float h4 = s3 - s2;
    D3DVECTOR2_ r{
        h1 * v1->x + h2 * t1->x + h3 * v2->x + h4 * t2->x,
        h1 * v1->y + h2 * t1->y + h3 * v2->y + h4 * t2->y
    };
    *o = r; return o;
}
static WINAPI D3DVECTOR2_ *tt_VB_D3DXVec2CatmullRom(D3DVECTOR2_ *o, const D3DVECTOR2_ *v0, const D3DVECTOR2_ *v1,
                                                    const D3DVECTOR2_ *v2, const D3DVECTOR2_ *v3, float s)
{
    if (!wr_ok(o) || !rd_ok(v0) || !rd_ok(v1) || !rd_ok(v2) || !rd_ok(v3)) return nullptr;
    float s2 = s * s, s3 = s2 * s;
    auto cr = [&](float a, float b, float c, float d) {
        return 0.5f * (2.0f * b + (-a + c) * s + (2.0f * a - 5.0f * b + 4.0f * c - d) * s2 +
                       (-a + 3.0f * b - 3.0f * c + d) * s3);
    };
    D3DVECTOR2_ r{ cr(v0->x, v1->x, v2->x, v3->x), cr(v0->y, v1->y, v2->y, v3->y) };
    *o = r; return o;
}
static WINAPI D3DVECTOR2_ *tt_VB_D3DXVec2BaryCentric(D3DVECTOR2_ *o, const D3DVECTOR2_ *v1, const D3DVECTOR2_ *v2,
                                                     const D3DVECTOR2_ *v3, float f, float g)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(v2) || !rd_ok(v3)) return nullptr;
    D3DVECTOR2_ r{
        v1->x + f * (v2->x - v1->x) + g * (v3->x - v1->x),
        v1->y + f * (v2->y - v1->y) + g * (v3->y - v1->y)
    };
    *o = r; return o;
}
static WINAPI D3DVECTOR4_ *tt_VB_D3DXVec2Transform(D3DVECTOR4_ *o, const D3DVECTOR2_ *v, const D3DMATRIX_ *m)
{
    if (!wr_ok(o) || !rd_ok(v) || !rd_ok(m)) return nullptr;
    D3DVECTOR4_ r{
        v->x * m->m[0][0] + v->y * m->m[1][0] + m->m[3][0],
        v->x * m->m[0][1] + v->y * m->m[1][1] + m->m[3][1],
        v->x * m->m[0][2] + v->y * m->m[1][2] + m->m[3][2],
        v->x * m->m[0][3] + v->y * m->m[1][3] + m->m[3][3]
    };
    *o = r; return o;
}
static WINAPI D3DVECTOR2_ *tt_VB_D3DXVec2TransformCoord(D3DVECTOR2_ *o, const D3DVECTOR2_ *v, const D3DMATRIX_ *m)
{
    if (!wr_ok(o) || !rd_ok(v) || !rd_ok(m)) return nullptr;
    float x = v->x * m->m[0][0] + v->y * m->m[1][0] + m->m[3][0];
    float y = v->x * m->m[0][1] + v->y * m->m[1][1] + m->m[3][1];
    float w = v->x * m->m[0][3] + v->y * m->m[1][3] + m->m[3][3];
    if (fabsf(w) > 1e-20f) { x /= w; y /= w; }
    *o = { x, y }; return o;
}
static WINAPI D3DVECTOR2_ *tt_VB_D3DXVec2TransformNormal(D3DVECTOR2_ *o, const D3DVECTOR2_ *v, const D3DMATRIX_ *m)
{
    if (!wr_ok(o) || !rd_ok(v) || !rd_ok(m)) return nullptr;
    D3DVECTOR2_ r{
        v->x * m->m[0][0] + v->y * m->m[1][0],
        v->x * m->m[0][1] + v->y * m->m[1][1]
    };
    *o = r; return o;
}

/* ==================================================================
 * 2. D3DXVec3 (19 exports)
 * ================================================================== */
static WINAPI float tt_VB_D3DXVec3LengthSq(const D3DVECTOR3_ *v)
{
    if (!rd_ok(v)) return 0.0f;
    return v->x * v->x + v->y * v->y + v->z * v->z;
}
static WINAPI float tt_VB_D3DXVec3Length(const D3DVECTOR3_ *v)
{
    if (!rd_ok(v)) return 0.0f;
    return sqrtf(v->x * v->x + v->y * v->y + v->z * v->z);
}
static WINAPI float tt_VB_D3DXVec3Dot(const D3DVECTOR3_ *v1, const D3DVECTOR3_ *v2)
{
    if (!rd_ok(v1) || !rd_ok(v2)) return 0.0f;
    return v1->x * v2->x + v1->y * v2->y + v1->z * v2->z;
}
static WINAPI D3DVECTOR3_ *tt_VB_D3DXVec3Cross(D3DVECTOR3_ *o, const D3DVECTOR3_ *v1, const D3DVECTOR3_ *v2)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(v2)) return nullptr;
    D3DVECTOR3_ r{
        v1->y * v2->z - v1->z * v2->y,
        v1->z * v2->x - v1->x * v2->z,
        v1->x * v2->y - v1->y * v2->x
    };
    *o = r; return o;
}
static WINAPI D3DVECTOR3_ *tt_VB_D3DXVec3Add(D3DVECTOR3_ *o, const D3DVECTOR3_ *v1, const D3DVECTOR3_ *v2)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(v2)) return nullptr;
    D3DVECTOR3_ r{ v1->x + v2->x, v1->y + v2->y, v1->z + v2->z };
    *o = r; return o;
}
static WINAPI D3DVECTOR3_ *tt_VB_D3DXVec3Subtract(D3DVECTOR3_ *o, const D3DVECTOR3_ *v1, const D3DVECTOR3_ *v2)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(v2)) return nullptr;
    D3DVECTOR3_ r{ v1->x - v2->x, v1->y - v2->y, v1->z - v2->z };
    *o = r; return o;
}
static WINAPI D3DVECTOR3_ *tt_VB_D3DXVec3Minimize(D3DVECTOR3_ *o, const D3DVECTOR3_ *v1, const D3DVECTOR3_ *v2)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(v2)) return nullptr;
    D3DVECTOR3_ r{
        v1->x < v2->x ? v1->x : v2->x,
        v1->y < v2->y ? v1->y : v2->y,
        v1->z < v2->z ? v1->z : v2->z
    };
    *o = r; return o;
}
static WINAPI D3DVECTOR3_ *tt_VB_D3DXVec3Maximize(D3DVECTOR3_ *o, const D3DVECTOR3_ *v1, const D3DVECTOR3_ *v2)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(v2)) return nullptr;
    D3DVECTOR3_ r{
        v1->x > v2->x ? v1->x : v2->x,
        v1->y > v2->y ? v1->y : v2->y,
        v1->z > v2->z ? v1->z : v2->z
    };
    *o = r; return o;
}
static WINAPI D3DVECTOR3_ *tt_VB_D3DXVec3Scale(D3DVECTOR3_ *o, const D3DVECTOR3_ *v, float s)
{
    if (!wr_ok(o) || !rd_ok(v)) return nullptr;
    D3DVECTOR3_ r{ v->x * s, v->y * s, v->z * s };
    *o = r; return o;
}
static WINAPI D3DVECTOR3_ *tt_VB_D3DXVec3Lerp(D3DVECTOR3_ *o, const D3DVECTOR3_ *v1, const D3DVECTOR3_ *v2, float s)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(v2)) return nullptr;
    D3DVECTOR3_ r{
        v1->x + s * (v2->x - v1->x),
        v1->y + s * (v2->y - v1->y),
        v1->z + s * (v2->z - v1->z)
    };
    *o = r; return o;
}
static WINAPI D3DVECTOR3_ *tt_VB_D3DXVec3Normalize(D3DVECTOR3_ *o, const D3DVECTOR3_ *v)
{
    if (!wr_ok(o) || !rd_ok(v)) return nullptr;
    float l = sqrtf(v->x * v->x + v->y * v->y + v->z * v->z);
    D3DVECTOR3_ r = l > 1e-20f ? D3DVECTOR3_{ v->x / l, v->y / l, v->z / l } : D3DVECTOR3_{ 0.0f, 0.0f, 0.0f };
    *o = r; return o;
}
static WINAPI D3DVECTOR3_ *tt_VB_D3DXVec3Hermite(D3DVECTOR3_ *o, const D3DVECTOR3_ *v1, const D3DVECTOR3_ *t1,
                                                 const D3DVECTOR3_ *v2, const D3DVECTOR3_ *t2, float s)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(t1) || !rd_ok(v2) || !rd_ok(t2)) return nullptr;
    float s2 = s * s, s3 = s2 * s;
    float h1 = 2.0f * s3 - 3.0f * s2 + 1.0f;
    float h2 = s3 - 2.0f * s2 + s;
    float h3 = -2.0f * s3 + 3.0f * s2;
    float h4 = s3 - s2;
    D3DVECTOR3_ r{
        h1 * v1->x + h2 * t1->x + h3 * v2->x + h4 * t2->x,
        h1 * v1->y + h2 * t1->y + h3 * v2->y + h4 * t2->y,
        h1 * v1->z + h2 * t1->z + h3 * v2->z + h4 * t2->z
    };
    *o = r; return o;
}
static WINAPI D3DVECTOR3_ *tt_VB_D3DXVec3CatmullRom(D3DVECTOR3_ *o, const D3DVECTOR3_ *v0, const D3DVECTOR3_ *v1,
                                                    const D3DVECTOR3_ *v2, const D3DVECTOR3_ *v3, float s)
{
    if (!wr_ok(o) || !rd_ok(v0) || !rd_ok(v1) || !rd_ok(v2) || !rd_ok(v3)) return nullptr;
    float s2 = s * s, s3 = s2 * s;
    auto cr = [&](float a, float b, float c, float d) {
        return 0.5f * (2.0f * b + (-a + c) * s + (2.0f * a - 5.0f * b + 4.0f * c - d) * s2 +
                       (-a + 3.0f * b - 3.0f * c + d) * s3);
    };
    D3DVECTOR3_ r{ cr(v0->x, v1->x, v2->x, v3->x), cr(v0->y, v1->y, v2->y, v3->y), cr(v0->z, v1->z, v2->z, v3->z) };
    *o = r; return o;
}
static WINAPI D3DVECTOR3_ *tt_VB_D3DXVec3BaryCentric(D3DVECTOR3_ *o, const D3DVECTOR3_ *v1, const D3DVECTOR3_ *v2,
                                                     const D3DVECTOR3_ *v3, float f, float g)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(v2) || !rd_ok(v3)) return nullptr;
    D3DVECTOR3_ r{
        v1->x + f * (v2->x - v1->x) + g * (v3->x - v1->x),
        v1->y + f * (v2->y - v1->y) + g * (v3->y - v1->y),
        v1->z + f * (v2->z - v1->z) + g * (v3->z - v1->z)
    };
    *o = r; return o;
}
static WINAPI D3DVECTOR4_ *tt_VB_D3DXVec3Transform(D3DVECTOR4_ *o, const D3DVECTOR3_ *v, const D3DMATRIX_ *m)
{
    if (!wr_ok(o) || !rd_ok(v) || !rd_ok(m)) return nullptr;
    D3DVECTOR4_ r{
        v->x * m->m[0][0] + v->y * m->m[1][0] + v->z * m->m[2][0] + m->m[3][0],
        v->x * m->m[0][1] + v->y * m->m[1][1] + v->z * m->m[2][1] + m->m[3][1],
        v->x * m->m[0][2] + v->y * m->m[1][2] + v->z * m->m[2][2] + m->m[3][2],
        v->x * m->m[0][3] + v->y * m->m[1][3] + v->z * m->m[2][3] + m->m[3][3]
    };
    *o = r; return o;
}
static WINAPI D3DVECTOR3_ *tt_VB_D3DXVec3TransformCoord(D3DVECTOR3_ *o, const D3DVECTOR3_ *v, const D3DMATRIX_ *m)
{
    if (!wr_ok(o) || !rd_ok(v) || !rd_ok(m)) return nullptr;
    D3DVECTOR3_ r;
    vec3_transform_coord(r, *v, *m);
    *o = r; return o;
}
static WINAPI D3DVECTOR3_ *tt_VB_D3DXVec3TransformNormal(D3DVECTOR3_ *o, const D3DVECTOR3_ *v, const D3DMATRIX_ *m)
{
    if (!wr_ok(o) || !rd_ok(v) || !rd_ok(m)) return nullptr;
    D3DVECTOR3_ r{
        v->x * m->m[0][0] + v->y * m->m[1][0] + v->z * m->m[2][0],
        v->x * m->m[0][1] + v->y * m->m[1][1] + v->z * m->m[2][1],
        v->x * m->m[0][2] + v->y * m->m[1][2] + v->z * m->m[2][2]
    };
    *o = r; return o;
}
static WINAPI D3DVECTOR3_ *tt_VB_D3DXVec3Project(D3DVECTOR3_ *o, const D3DVECTOR3_ *v, const D3DVIEWPORT8_ *vp,
                                                 const D3DMATRIX_ *proj, const D3DMATRIX_ *view, const D3DMATRIX_ *world)
{
    if (!wr_ok(o) || !rd_ok(v)) return nullptr;
    D3DMATRIX_ m; mat_identity(m);
    if (world) { if (!rd_ok(world)) return nullptr; mat_mul(m, m, *world); }
    if (view)  { if (!rd_ok(view))  return nullptr; mat_mul(m, m, *view); }
    if (proj)  { if (!rd_ok(proj))  return nullptr; mat_mul(m, m, *proj); }
    D3DVECTOR3_ r;
    vec3_transform_coord(r, *v, m);
    if (vp) {
        if (!rd_ok(vp)) return nullptr;
        r.x = (float)vp->X + (1.0f + r.x) * (float)vp->Width * 0.5f;
        r.y = (float)vp->Y + (1.0f - r.y) * (float)vp->Height * 0.5f;
        r.z = vp->MinZ + r.z * (vp->MaxZ - vp->MinZ);
    }
    *o = r; return o;
}
static WINAPI D3DVECTOR3_ *tt_VB_D3DXVec3Unproject(D3DVECTOR3_ *o, const D3DVECTOR3_ *v, const D3DVIEWPORT8_ *vp,
                                                   const D3DMATRIX_ *proj, const D3DMATRIX_ *view, const D3DMATRIX_ *world)
{
    if (!wr_ok(o) || !rd_ok(v)) return nullptr;
    D3DMATRIX_ m; mat_identity(m);
    if (world) { if (!rd_ok(world)) return nullptr; mat_mul(m, m, *world); }
    if (view)  { if (!rd_ok(view))  return nullptr; mat_mul(m, m, *view); }
    if (proj)  { if (!rd_ok(proj))  return nullptr; mat_mul(m, m, *proj); }
    D3DMATRIX_ inv;
    if (!mat_inv(inv, nullptr, m)) return nullptr;
    D3DVECTOR3_ p = *v;
    if (vp) {
        if (!rd_ok(vp)) return nullptr;
        float w = vp->Width ? (float)vp->Width : 1.0f;
        float h = vp->Height ? (float)vp->Height : 1.0f;
        float dz = (vp->MaxZ - vp->MinZ);
        if (fabsf(dz) < 1e-20f) dz = 1.0f;
        p.x = 2.0f * (p.x - (float)vp->X) / w - 1.0f;
        p.y = 1.0f - 2.0f * (p.y - (float)vp->Y) / h;
        p.z = (p.z - vp->MinZ) / dz;
    }
    D3DVECTOR3_ r;
    vec3_transform_coord(r, p, inv);
    *o = r; return o;
}

/* ==================================================================
 * 3. D3DXVec4 (15 exports)
 * ================================================================== */
static WINAPI float tt_VB_D3DXVec4LengthSq(const D3DVECTOR4_ *v)
{
    if (!rd_ok(v)) return 0.0f;
    return v->x * v->x + v->y * v->y + v->z * v->z + v->w * v->w;
}
static WINAPI float tt_VB_D3DXVec4Length(const D3DVECTOR4_ *v)
{
    if (!rd_ok(v)) return 0.0f;
    return sqrtf(v->x * v->x + v->y * v->y + v->z * v->z + v->w * v->w);
}
static WINAPI float tt_VB_D3DXVec4Dot(const D3DVECTOR4_ *v1, const D3DVECTOR4_ *v2)
{
    if (!rd_ok(v1) || !rd_ok(v2)) return 0.0f;
    return v1->x * v2->x + v1->y * v2->y + v1->z * v2->z + v1->w * v2->w;
}
static WINAPI D3DVECTOR4_ *tt_VB_D3DXVec4Add(D3DVECTOR4_ *o, const D3DVECTOR4_ *v1, const D3DVECTOR4_ *v2)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(v2)) return nullptr;
    D3DVECTOR4_ r{ v1->x + v2->x, v1->y + v2->y, v1->z + v2->z, v1->w + v2->w };
    *o = r; return o;
}
static WINAPI D3DVECTOR4_ *tt_VB_D3DXVec4Subtract(D3DVECTOR4_ *o, const D3DVECTOR4_ *v1, const D3DVECTOR4_ *v2)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(v2)) return nullptr;
    D3DVECTOR4_ r{ v1->x - v2->x, v1->y - v2->y, v1->z - v2->z, v1->w - v2->w };
    *o = r; return o;
}
static WINAPI D3DVECTOR4_ *tt_VB_D3DXVec4Minimize(D3DVECTOR4_ *o, const D3DVECTOR4_ *v1, const D3DVECTOR4_ *v2)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(v2)) return nullptr;
    D3DVECTOR4_ r{
        v1->x < v2->x ? v1->x : v2->x, v1->y < v2->y ? v1->y : v2->y,
        v1->z < v2->z ? v1->z : v2->z, v1->w < v2->w ? v1->w : v2->w
    };
    *o = r; return o;
}
static WINAPI D3DVECTOR4_ *tt_VB_D3DXVec4Maximize(D3DVECTOR4_ *o, const D3DVECTOR4_ *v1, const D3DVECTOR4_ *v2)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(v2)) return nullptr;
    D3DVECTOR4_ r{
        v1->x > v2->x ? v1->x : v2->x, v1->y > v2->y ? v1->y : v2->y,
        v1->z > v2->z ? v1->z : v2->z, v1->w > v2->w ? v1->w : v2->w
    };
    *o = r; return o;
}
static WINAPI D3DVECTOR4_ *tt_VB_D3DXVec4Scale(D3DVECTOR4_ *o, const D3DVECTOR4_ *v, float s)
{
    if (!wr_ok(o) || !rd_ok(v)) return nullptr;
    D3DVECTOR4_ r{ v->x * s, v->y * s, v->z * s, v->w * s };
    *o = r; return o;
}
static WINAPI D3DVECTOR4_ *tt_VB_D3DXVec4Lerp(D3DVECTOR4_ *o, const D3DVECTOR4_ *v1, const D3DVECTOR4_ *v2, float s)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(v2)) return nullptr;
    D3DVECTOR4_ r{
        v1->x + s * (v2->x - v1->x), v1->y + s * (v2->y - v1->y),
        v1->z + s * (v2->z - v1->z), v1->w + s * (v2->w - v1->w)
    };
    *o = r; return o;
}
static WINAPI D3DVECTOR4_ *tt_VB_D3DXVec4Cross(D3DVECTOR4_ *o, const D3DVECTOR4_ *v1, const D3DVECTOR4_ *v2, const D3DVECTOR4_ *v3)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(v2) || !rd_ok(v3)) return nullptr;
    D3DVECTOR4_ r{
        v1->y * (v2->z * v3->w - v3->z * v2->w) - v1->z * (v2->y * v3->w - v3->y * v2->w) + v1->w * (v2->y * v3->z - v3->y * v2->z),
        -(v1->x * (v2->z * v3->w - v3->z * v2->w) - v1->z * (v2->x * v3->w - v3->x * v2->w) + v1->w * (v2->x * v3->z - v3->x * v2->z)),
        v1->x * (v2->y * v3->w - v3->y * v2->w) - v1->y * (v2->x * v3->w - v3->x * v2->w) + v1->w * (v2->x * v3->y - v3->x * v2->y),
        -(v1->x * (v2->y * v3->z - v3->y * v2->z) - v1->y * (v2->x * v3->z - v3->x * v2->z) + v1->z * (v2->x * v3->y - v3->x * v2->y))
    };
    *o = r; return o;
}
static WINAPI D3DVECTOR4_ *tt_VB_D3DXVec4Normalize(D3DVECTOR4_ *o, const D3DVECTOR4_ *v)
{
    if (!wr_ok(o) || !rd_ok(v)) return nullptr;
    float l = sqrtf(v->x * v->x + v->y * v->y + v->z * v->z + v->w * v->w);
    D3DVECTOR4_ r = l > 1e-20f ? D3DVECTOR4_{ v->x / l, v->y / l, v->z / l, v->w / l } : D3DVECTOR4_{ 0.0f, 0.0f, 0.0f, 0.0f };
    *o = r; return o;
}
static WINAPI D3DVECTOR4_ *tt_VB_D3DXVec4Hermite(D3DVECTOR4_ *o, const D3DVECTOR4_ *v1, const D3DVECTOR4_ *t1,
                                                 const D3DVECTOR4_ *v2, const D3DVECTOR4_ *t2, float s)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(t1) || !rd_ok(v2) || !rd_ok(t2)) return nullptr;
    float s2 = s * s, s3 = s2 * s;
    float h1 = 2.0f * s3 - 3.0f * s2 + 1.0f;
    float h2 = s3 - 2.0f * s2 + s;
    float h3 = -2.0f * s3 + 3.0f * s2;
    float h4 = s3 - s2;
    D3DVECTOR4_ r{
        h1 * v1->x + h2 * t1->x + h3 * v2->x + h4 * t2->x,
        h1 * v1->y + h2 * t1->y + h3 * v2->y + h4 * t2->y,
        h1 * v1->z + h2 * t1->z + h3 * v2->z + h4 * t2->z,
        h1 * v1->w + h2 * t1->w + h3 * v2->w + h4 * t2->w
    };
    *o = r; return o;
}
static WINAPI D3DVECTOR4_ *tt_VB_D3DXVec4CatmullRom(D3DVECTOR4_ *o, const D3DVECTOR4_ *v0, const D3DVECTOR4_ *v1,
                                                    const D3DVECTOR4_ *v2, const D3DVECTOR4_ *v3, float s)
{
    if (!wr_ok(o) || !rd_ok(v0) || !rd_ok(v1) || !rd_ok(v2) || !rd_ok(v3)) return nullptr;
    float s2 = s * s, s3 = s2 * s;
    auto cr = [&](float a, float b, float c, float d) {
        return 0.5f * (2.0f * b + (-a + c) * s + (2.0f * a - 5.0f * b + 4.0f * c - d) * s2 +
                       (-a + 3.0f * b - 3.0f * c + d) * s3);
    };
    D3DVECTOR4_ r{
        cr(v0->x, v1->x, v2->x, v3->x), cr(v0->y, v1->y, v2->y, v3->y),
        cr(v0->z, v1->z, v2->z, v3->z), cr(v0->w, v1->w, v2->w, v3->w)
    };
    *o = r; return o;
}
static WINAPI D3DVECTOR4_ *tt_VB_D3DXVec4BaryCentric(D3DVECTOR4_ *o, const D3DVECTOR4_ *v1, const D3DVECTOR4_ *v2,
                                                     const D3DVECTOR4_ *v3, float f, float g)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(v2) || !rd_ok(v3)) return nullptr;
    D3DVECTOR4_ r{
        v1->x + f * (v2->x - v1->x) + g * (v3->x - v1->x),
        v1->y + f * (v2->y - v1->y) + g * (v3->y - v1->y),
        v1->z + f * (v2->z - v1->z) + g * (v3->z - v1->z),
        v1->w + f * (v2->w - v1->w) + g * (v3->w - v1->w)
    };
    *o = r; return o;
}
static WINAPI D3DVECTOR4_ *tt_VB_D3DXVec4Transform(D3DVECTOR4_ *o, const D3DVECTOR4_ *v, const D3DMATRIX_ *m)
{
    if (!wr_ok(o) || !rd_ok(v) || !rd_ok(m)) return nullptr;
    D3DVECTOR4_ r{
        v->x * m->m[0][0] + v->y * m->m[1][0] + v->z * m->m[2][0] + v->w * m->m[3][0],
        v->x * m->m[0][1] + v->y * m->m[1][1] + v->z * m->m[2][1] + v->w * m->m[3][1],
        v->x * m->m[0][2] + v->y * m->m[1][2] + v->z * m->m[2][2] + v->w * m->m[3][2],
        v->x * m->m[0][3] + v->y * m->m[1][3] + v->z * m->m[2][3] + v->w * m->m[3][3]
    };
    *o = r; return o;
}

/* ==================================================================
 * 4. D3DXMatrix (30 exports)
 * ================================================================== */
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixIdentity(D3DMATRIX_ *o)
{
    if (!wr_ok(o)) return nullptr;
    mat_identity(*o);
    return o;
}
static WINAPI BOOL tt_VB_D3DXMatrixIsIdentity(const D3DMATRIX_ *m)
{
    if (!rd_ok(m)) return FALSE;
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++)
            if (m->m[i][j] != (i == j ? 1.0f : 0.0f)) return FALSE;
    return TRUE;
}
static WINAPI float tt_VB_D3DXMatrixfDeterminant(const D3DMATRIX_ *m)
{
    if (!rd_ok(m)) return 0.0f;
    return mat_det(*m);
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixMultiply(D3DMATRIX_ *o, const D3DMATRIX_ *m1, const D3DMATRIX_ *m2)
{
    if (!wr_ok(o) || !rd_ok(m1) || !rd_ok(m2)) return nullptr;
    mat_mul(*o, *m1, *m2);
    return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixTranspose(D3DMATRIX_ *o, const D3DMATRIX_ *m)
{
    if (!wr_ok(o) || !rd_ok(m)) return nullptr;
    D3DMATRIX_ r{};
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++)
            r.m[i][j] = m->m[j][i];
    *o = r; return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixInverse(D3DMATRIX_ *o, float *pdet, const D3DMATRIX_ *m)
{
    if (!wr_ok(o) || !rd_ok(m)) return nullptr;
    if (pdet && !wr_ok(pdet)) return nullptr;
    float det = 0.0f;
    D3DMATRIX_ r{};
    bool ok = mat_inv(r, &det, *m);
    if (pdet) *pdet = det;
    if (!ok) return nullptr;
    *o = r; return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixScaling(D3DMATRIX_ *o, float sx, float sy, float sz)
{
    if (!wr_ok(o)) return nullptr;
    mat_identity(*o);
    o->m[0][0] = sx; o->m[1][1] = sy; o->m[2][2] = sz;
    return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixTranslation(D3DMATRIX_ *o, float x, float y, float z)
{
    if (!wr_ok(o)) return nullptr;
    mat_identity(*o);
    o->m[3][0] = x; o->m[3][1] = y; o->m[3][2] = z;
    return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixRotationX(D3DMATRIX_ *o, float a)
{
    if (!wr_ok(o)) return nullptr;
    float c = cosf(a), s = sinf(a);
    mat_identity(*o);
    o->m[1][1] = c; o->m[1][2] = s;
    o->m[2][1] = -s; o->m[2][2] = c;
    return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixRotationY(D3DMATRIX_ *o, float a)
{
    if (!wr_ok(o)) return nullptr;
    float c = cosf(a), s = sinf(a);
    mat_identity(*o);
    o->m[0][0] = c; o->m[0][2] = -s;
    o->m[2][0] = s; o->m[2][2] = c;
    return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixRotationZ(D3DMATRIX_ *o, float a)
{
    if (!wr_ok(o)) return nullptr;
    float c = cosf(a), s = sinf(a);
    mat_identity(*o);
    o->m[0][0] = c; o->m[0][1] = s;
    o->m[1][0] = -s; o->m[1][1] = c;
    return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixRotationAxis(D3DMATRIX_ *o, const D3DVECTOR3_ *v, float a)
{
    if (!wr_ok(o) || !rd_ok(v)) return nullptr;
    float l = sqrtf(v->x * v->x + v->y * v->y + v->z * v->z);
    if (l < 1e-20f) { mat_identity(*o); return o; }
    float x = v->x / l, y = v->y / l, z = v->z / l;
    float c = cosf(a), s = sinf(a), t = 1.0f - c;
    D3DMATRIX_ r{};
    mat_identity(r);
    r.m[0][0] = t * x * x + c;     r.m[0][1] = t * x * y + s * z; r.m[0][2] = t * x * z - s * y;
    r.m[1][0] = t * x * y - s * z; r.m[1][1] = t * y * y + c;     r.m[1][2] = t * y * z + s * x;
    r.m[2][0] = t * x * z + s * y; r.m[2][1] = t * y * z - s * x; r.m[2][2] = t * z * z + c;
    *o = r; return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixRotationQuaternion(D3DMATRIX_ *o, const D3DQUAT_ *q)
{
    if (!wr_ok(o) || !rd_ok(q)) return nullptr;
    D3DMATRIX_ r{};
    quat_to_mat(r, *q);
    *o = r; return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixRotationYawPitchRoll(D3DMATRIX_ *o, float yaw, float pitch, float roll)
{
    if (!wr_ok(o)) return nullptr;
    D3DMATRIX_ rz, rx, ry, tmp;
    tt_VB_D3DXMatrixRotationZ(&rz, roll);
    tt_VB_D3DXMatrixRotationX(&rx, pitch);
    tt_VB_D3DXMatrixRotationY(&ry, yaw);
    mat_mul(tmp, rz, rx);
    mat_mul(*o, tmp, ry);
    return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixTransformation(D3DMATRIX_ *o, const D3DVECTOR3_ *sc_center,
                                                         const D3DQUAT_ *sc_rot, const D3DVECTOR3_ *scaling,
                                                         const D3DVECTOR3_ *rot_center, const D3DQUAT_ *rot,
                                                         const D3DVECTOR3_ *trans)
{
    if (!wr_ok(o)) return nullptr;
    D3DMATRIX_ m; mat_identity(m);
    if (scaling) {
        if (!rd_ok(scaling)) return nullptr;
        D3DVECTOR3_ sc{ 0.0f, 0.0f, 0.0f };
        if (sc_center) { if (!rd_ok(sc_center)) return nullptr; sc = *sc_center; }
        D3DMATRIX_ t_neg, sr, sr_inv, ms, t_pos;
        tt_VB_D3DXMatrixTranslation(&t_neg, -sc.x, -sc.y, -sc.z);
        tt_VB_D3DXMatrixTranslation(&t_pos,  sc.x,  sc.y,  sc.z);
        tt_VB_D3DXMatrixScaling(&ms, scaling->x, scaling->y, scaling->z);
        if (sc_rot) {
            if (!rd_ok(sc_rot)) return nullptr;
            quat_to_mat(sr, *sc_rot);
            tt_VB_D3DXMatrixTranspose(&sr_inv, &sr);
            mat_mul(m, t_neg, sr_inv);
            mat_mul(m, m, ms);
            mat_mul(m, m, sr);
            mat_mul(m, m, t_pos);
        } else {
            mat_mul(m, t_neg, ms);
            mat_mul(m, m, t_pos);
        }
    }
    if (rot) {
        if (!rd_ok(rot)) return nullptr;
        D3DVECTOR3_ rc{ 0.0f, 0.0f, 0.0f };
        if (rot_center) { if (!rd_ok(rot_center)) return nullptr; rc = *rot_center; }
        D3DMATRIX_ t_neg, mr, t_pos;
        tt_VB_D3DXMatrixTranslation(&t_neg, -rc.x, -rc.y, -rc.z);
        tt_VB_D3DXMatrixTranslation(&t_pos,  rc.x,  rc.y,  rc.z);
        quat_to_mat(mr, *rot);
        mat_mul(m, m, t_neg);
        mat_mul(m, m, mr);
        mat_mul(m, m, t_pos);
    }
    if (trans) {
        if (!rd_ok(trans)) return nullptr;
        D3DMATRIX_ mt;
        tt_VB_D3DXMatrixTranslation(&mt, trans->x, trans->y, trans->z);
        mat_mul(m, m, mt);
    }
    *o = m; return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixAffineTransformation(D3DMATRIX_ *o, float scaling,
                                                               const D3DVECTOR3_ *rot_center,
                                                               const D3DQUAT_ *rot, const D3DVECTOR3_ *trans)
{
    D3DVECTOR3_ sv{ scaling, scaling, scaling };
    return tt_VB_D3DXMatrixTransformation(o, nullptr, nullptr, &sv, rot_center, rot, trans);
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixLookAtLH(D3DMATRIX_ *o, const D3DVECTOR3_ *eye,
                                                   const D3DVECTOR3_ *at, const D3DVECTOR3_ *up)
{
    if (!wr_ok(o) || !rd_ok(eye) || !rd_ok(at) || !rd_ok(up)) return nullptr;
    D3DVECTOR3_ zaxis, xaxis, yaxis;
    tt_VB_D3DXVec3Subtract(&zaxis, at, eye);
    tt_VB_D3DXVec3Normalize(&zaxis, &zaxis);
    tt_VB_D3DXVec3Cross(&xaxis, up, &zaxis);
    tt_VB_D3DXVec3Normalize(&xaxis, &xaxis);
    tt_VB_D3DXVec3Cross(&yaxis, &zaxis, &xaxis);
    D3DMATRIX_ r{};
    r.m[0][0] = xaxis.x; r.m[0][1] = yaxis.x; r.m[0][2] = zaxis.x; r.m[0][3] = 0.0f;
    r.m[1][0] = xaxis.y; r.m[1][1] = yaxis.y; r.m[1][2] = zaxis.y; r.m[1][3] = 0.0f;
    r.m[2][0] = xaxis.z; r.m[2][1] = yaxis.z; r.m[2][2] = zaxis.z; r.m[2][3] = 0.0f;
    r.m[3][0] = -tt_VB_D3DXVec3Dot(&xaxis, eye);
    r.m[3][1] = -tt_VB_D3DXVec3Dot(&yaxis, eye);
    r.m[3][2] = -tt_VB_D3DXVec3Dot(&zaxis, eye);
    r.m[3][3] = 1.0f;
    *o = r; return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixLookAtRH(D3DMATRIX_ *o, const D3DVECTOR3_ *eye,
                                                   const D3DVECTOR3_ *at, const D3DVECTOR3_ *up)
{
    if (!wr_ok(o) || !rd_ok(eye) || !rd_ok(at) || !rd_ok(up)) return nullptr;
    D3DVECTOR3_ zaxis, xaxis, yaxis;
    tt_VB_D3DXVec3Subtract(&zaxis, eye, at);
    tt_VB_D3DXVec3Normalize(&zaxis, &zaxis);
    tt_VB_D3DXVec3Cross(&xaxis, up, &zaxis);
    tt_VB_D3DXVec3Normalize(&xaxis, &xaxis);
    tt_VB_D3DXVec3Cross(&yaxis, &zaxis, &xaxis);
    D3DMATRIX_ r{};
    r.m[0][0] = xaxis.x; r.m[0][1] = yaxis.x; r.m[0][2] = zaxis.x; r.m[0][3] = 0.0f;
    r.m[1][0] = xaxis.y; r.m[1][1] = yaxis.y; r.m[1][2] = zaxis.y; r.m[1][3] = 0.0f;
    r.m[2][0] = xaxis.z; r.m[2][1] = yaxis.z; r.m[2][2] = zaxis.z; r.m[2][3] = 0.0f;
    r.m[3][0] = -tt_VB_D3DXVec3Dot(&xaxis, eye);
    r.m[3][1] = -tt_VB_D3DXVec3Dot(&yaxis, eye);
    r.m[3][2] = -tt_VB_D3DXVec3Dot(&zaxis, eye);
    r.m[3][3] = 1.0f;
    *o = r; return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixPerspectiveLH(D3DMATRIX_ *o, float w, float h, float zn, float zf)
{
    if (!wr_ok(o)) return nullptr;
    memset(o, 0, sizeof(*o));
    o->m[0][0] = 2.0f * zn / w;
    o->m[1][1] = 2.0f * zn / h;
    o->m[2][2] = zf / (zf - zn);
    o->m[2][3] = 1.0f;
    o->m[3][2] = zn * zf / (zn - zf);
    return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixPerspectiveRH(D3DMATRIX_ *o, float w, float h, float zn, float zf)
{
    if (!wr_ok(o)) return nullptr;
    memset(o, 0, sizeof(*o));
    o->m[0][0] = 2.0f * zn / w;
    o->m[1][1] = 2.0f * zn / h;
    o->m[2][2] = zf / (zn - zf);
    o->m[2][3] = -1.0f;
    o->m[3][2] = zn * zf / (zn - zf);
    return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixPerspectiveFovLH(D3DMATRIX_ *o, float fovy, float aspect, float zn, float zf)
{
    if (!wr_ok(o)) return nullptr;
    float ys = 1.0f / tanf(fovy * 0.5f);
    float xs = ys / aspect;
    memset(o, 0, sizeof(*o));
    o->m[0][0] = xs;
    o->m[1][1] = ys;
    o->m[2][2] = zf / (zf - zn);
    o->m[2][3] = 1.0f;
    o->m[3][2] = -zn * zf / (zf - zn);
    return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixPerspectiveFovRH(D3DMATRIX_ *o, float fovy, float aspect, float zn, float zf)
{
    if (!wr_ok(o)) return nullptr;
    float ys = 1.0f / tanf(fovy * 0.5f);
    float xs = ys / aspect;
    memset(o, 0, sizeof(*o));
    o->m[0][0] = xs;
    o->m[1][1] = ys;
    o->m[2][2] = zf / (zn - zf);
    o->m[2][3] = -1.0f;
    o->m[3][2] = zn * zf / (zn - zf);
    return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixPerspectiveOffCenterLH(D3DMATRIX_ *o, float l, float r, float b, float t, float zn, float zf)
{
    if (!wr_ok(o)) return nullptr;
    memset(o, 0, sizeof(*o));
    o->m[0][0] = 2.0f * zn / (r - l);
    o->m[1][1] = 2.0f * zn / (t - b);
    o->m[2][0] = (l + r) / (l - r);
    o->m[2][1] = (t + b) / (b - t);
    o->m[2][2] = zf / (zf - zn);
    o->m[2][3] = 1.0f;
    o->m[3][2] = zn * zf / (zn - zf);
    return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixPerspectiveOffCenterRH(D3DMATRIX_ *o, float l, float r, float b, float t, float zn, float zf)
{
    if (!wr_ok(o)) return nullptr;
    memset(o, 0, sizeof(*o));
    o->m[0][0] = 2.0f * zn / (r - l);
    o->m[1][1] = 2.0f * zn / (t - b);
    o->m[2][0] = (l + r) / (r - l);
    o->m[2][1] = (t + b) / (t - b);
    o->m[2][2] = zf / (zn - zf);
    o->m[2][3] = -1.0f;
    o->m[3][2] = zn * zf / (zn - zf);
    return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixOrthoLH(D3DMATRIX_ *o, float w, float h, float zn, float zf)
{
    if (!wr_ok(o)) return nullptr;
    mat_identity(*o);
    o->m[0][0] = 2.0f / w;
    o->m[1][1] = 2.0f / h;
    o->m[2][2] = 1.0f / (zf - zn);
    o->m[3][2] = zn / (zn - zf);
    return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixOrthoRH(D3DMATRIX_ *o, float w, float h, float zn, float zf)
{
    if (!wr_ok(o)) return nullptr;
    mat_identity(*o);
    o->m[0][0] = 2.0f / w;
    o->m[1][1] = 2.0f / h;
    o->m[2][2] = 1.0f / (zn - zf);
    o->m[3][2] = zn / (zn - zf);
    return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixOrthoOffCenterLH(D3DMATRIX_ *o, float l, float r, float b, float t, float zn, float zf)
{
    if (!wr_ok(o)) return nullptr;
    mat_identity(*o);
    o->m[0][0] = 2.0f / (r - l);
    o->m[1][1] = 2.0f / (t - b);
    o->m[2][2] = 1.0f / (zf - zn);
    o->m[3][0] = (l + r) / (l - r);
    o->m[3][1] = (t + b) / (b - t);
    o->m[3][2] = zn / (zn - zf);
    return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixOrthoOffCenterRH(D3DMATRIX_ *o, float l, float r, float b, float t, float zn, float zf)
{
    if (!wr_ok(o)) return nullptr;
    mat_identity(*o);
    o->m[0][0] = 2.0f / (r - l);
    o->m[1][1] = 2.0f / (t - b);
    o->m[2][2] = 1.0f / (zn - zf);
    o->m[3][0] = (l + r) / (l - r);
    o->m[3][1] = (t + b) / (b - t);
    o->m[3][2] = zn / (zn - zf);
    return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixShadow(D3DMATRIX_ *o, const D3DVECTOR4_ *light, const D3DPLANE_ *plane)
{
    if (!wr_ok(o) || !rd_ok(light) || !rd_ok(plane)) return nullptr;
    float plen = sqrtf(plane->a * plane->a + plane->b * plane->b + plane->c * plane->c);
    D3DPLANE_ p = plen > 1e-20f ? D3DPLANE_{ plane->a / plen, plane->b / plen, plane->c / plen, plane->d / plen } : *plane;
    float d = p.a * light->x + p.b * light->y + p.c * light->z + p.d * light->w;
    D3DMATRIX_ r{};
    r.m[0][0] = d - p.a * light->x; r.m[0][1] =    -p.a * light->y; r.m[0][2] =    -p.a * light->z; r.m[0][3] =    -p.a * light->w;
    r.m[1][0] =    -p.b * light->x; r.m[1][1] = d - p.b * light->y; r.m[1][2] =    -p.b * light->z; r.m[1][3] =    -p.b * light->w;
    r.m[2][0] =    -p.c * light->x; r.m[2][1] =    -p.c * light->y; r.m[2][2] = d - p.c * light->z; r.m[2][3] =    -p.c * light->w;
    r.m[3][0] =    -p.d * light->x; r.m[3][1] =    -p.d * light->y; r.m[3][2] =    -p.d * light->z; r.m[3][3] = d - p.d * light->w;
    *o = r; return o;
}
static WINAPI D3DMATRIX_ *tt_VB_D3DXMatrixReflect(D3DMATRIX_ *o, const D3DPLANE_ *plane)
{
    if (!wr_ok(o) || !rd_ok(plane)) return nullptr;
    float plen = sqrtf(plane->a * plane->a + plane->b * plane->b + plane->c * plane->c);
    D3DPLANE_ p = plen > 1e-20f ? D3DPLANE_{ plane->a / plen, plane->b / plen, plane->c / plen, plane->d / plen } : *plane;
    D3DMATRIX_ r{};
    r.m[0][0] = 1.0f - 2.0f * p.a * p.a; r.m[0][1] =       -2.0f * p.a * p.b; r.m[0][2] =       -2.0f * p.a * p.c; r.m[0][3] = 0.0f;
    r.m[1][0] =       -2.0f * p.b * p.a; r.m[1][1] = 1.0f - 2.0f * p.b * p.b; r.m[1][2] =       -2.0f * p.b * p.c; r.m[1][3] = 0.0f;
    r.m[2][0] =       -2.0f * p.c * p.a; r.m[2][1] =       -2.0f * p.c * p.b; r.m[2][2] = 1.0f - 2.0f * p.c * p.c; r.m[2][3] = 0.0f;
    r.m[3][0] =       -2.0f * p.d * p.a; r.m[3][1] =       -2.0f * p.d * p.b; r.m[3][2] =       -2.0f * p.d * p.c; r.m[3][3] = 1.0f;
    *o = r; return o;
}

/* ==================================================================
 * 5. D3DXQuaternion (18 exports)
 * ================================================================== */
static WINAPI float tt_VB_D3DXQuaternionLengthSq(const D3DQUAT_ *q)
{
    if (!rd_ok(q)) return 0.0f;
    return q->x * q->x + q->y * q->y + q->z * q->z + q->w * q->w;
}
static WINAPI float tt_VB_D3DXQuaternionLength(const D3DQUAT_ *q)
{
    if (!rd_ok(q)) return 0.0f;
    return sqrtf(q->x * q->x + q->y * q->y + q->z * q->z + q->w * q->w);
}
static WINAPI float tt_VB_D3DXQuaternionDot(const D3DQUAT_ *q1, const D3DQUAT_ *q2)
{
    if (!rd_ok(q1) || !rd_ok(q2)) return 0.0f;
    return q1->x * q2->x + q1->y * q2->y + q1->z * q2->z + q1->w * q2->w;
}
static WINAPI D3DQUAT_ *tt_VB_D3DXQuaternionIdentity(D3DQUAT_ *o)
{
    if (!wr_ok(o)) return nullptr;
    *o = { 0.0f, 0.0f, 0.0f, 1.0f }; return o;
}
static WINAPI BOOL tt_VB_D3DXQuaternionIsIdentity(const D3DQUAT_ *q)
{
    if (!rd_ok(q)) return FALSE;
    return (q->x == 0.0f && q->y == 0.0f && q->z == 0.0f && q->w == 1.0f) ? TRUE : FALSE;
}
static WINAPI D3DQUAT_ *tt_VB_D3DXQuaternionConjugate(D3DQUAT_ *o, const D3DQUAT_ *q)
{
    if (!wr_ok(o) || !rd_ok(q)) return nullptr;
    D3DQUAT_ r{ -q->x, -q->y, -q->z, q->w };
    *o = r; return o;
}
static WINAPI void tt_VB_D3DXQuaternionToAxisAngle(const D3DQUAT_ *q, D3DVECTOR3_ *axis, float *angle)
{
    if (!rd_ok(q)) return;
    if (axis && wr_ok(axis)) *axis = { q->x, q->y, q->z };
    if (angle && wr_ok(angle)) {
        float w = q->w < -1.0f ? -1.0f : (q->w > 1.0f ? 1.0f : q->w);
        *angle = 2.0f * acosf(w);
    }
}
static WINAPI D3DQUAT_ *tt_VB_D3DXQuaternionRotationMatrix(D3DQUAT_ *o, const D3DMATRIX_ *m)
{
    if (!wr_ok(o) || !rd_ok(m)) return nullptr;
    float tr = m->m[0][0] + m->m[1][1] + m->m[2][2];
    D3DQUAT_ r{};
    if (tr > 0.0f) {
        float s = sqrtf(tr + 1.0f) * 2.0f;
        r.w = 0.25f * s;
        r.x = (m->m[1][2] - m->m[2][1]) / s;
        r.y = (m->m[2][0] - m->m[0][2]) / s;
        r.z = (m->m[0][1] - m->m[1][0]) / s;
    } else if (m->m[0][0] > m->m[1][1] && m->m[0][0] > m->m[2][2]) {
        float s = sqrtf(1.0f + m->m[0][0] - m->m[1][1] - m->m[2][2]) * 2.0f;
        r.w = (m->m[1][2] - m->m[2][1]) / s;
        r.x = 0.25f * s;
        r.y = (m->m[0][1] + m->m[1][0]) / s;
        r.z = (m->m[0][2] + m->m[2][0]) / s;
    } else if (m->m[1][1] > m->m[2][2]) {
        float s = sqrtf(1.0f + m->m[1][1] - m->m[0][0] - m->m[2][2]) * 2.0f;
        r.w = (m->m[2][0] - m->m[0][2]) / s;
        r.x = (m->m[0][1] + m->m[1][0]) / s;
        r.y = 0.25f * s;
        r.z = (m->m[1][2] + m->m[2][1]) / s;
    } else {
        float s = sqrtf(1.0f + m->m[2][2] - m->m[0][0] - m->m[1][1]) * 2.0f;
        r.w = (m->m[0][1] - m->m[1][0]) / s;
        r.x = (m->m[0][2] + m->m[2][0]) / s;
        r.y = (m->m[1][2] + m->m[2][1]) / s;
        r.z = 0.25f * s;
    }
    *o = r; return o;
}
static WINAPI D3DQUAT_ *tt_VB_D3DXQuaternionRotationAxis(D3DQUAT_ *o, const D3DVECTOR3_ *v, float a)
{
    if (!wr_ok(o) || !rd_ok(v)) return nullptr;
    D3DVECTOR3_ n;
    tt_VB_D3DXVec3Normalize(&n, v);
    float s = sinf(a * 0.5f), c = cosf(a * 0.5f);
    *o = { n.x * s, n.y * s, n.z * s, c };
    return o;
}
static WINAPI D3DQUAT_ *tt_VB_D3DXQuaternionRotationYawPitchRoll(D3DQUAT_ *o, float yaw, float pitch, float roll)
{
    if (!wr_ok(o)) return nullptr;
    float sy = sinf(yaw * 0.5f), cy = cosf(yaw * 0.5f);
    float sp = sinf(pitch * 0.5f), cp = cosf(pitch * 0.5f);
    float sr = sinf(roll * 0.5f), cr = cosf(roll * 0.5f);
    *o = {
        cy * sp * cr + sy * cp * sr,
        sy * cp * cr - cy * sp * sr,
        cy * cp * sr - sy * sp * cr,
        cy * cp * cr + sy * sp * sr
    };
    return o;
}
static WINAPI D3DQUAT_ *tt_VB_D3DXQuaternionMultiply(D3DQUAT_ *o, const D3DQUAT_ *q1, const D3DQUAT_ *q2)
{
    if (!wr_ok(o) || !rd_ok(q1) || !rd_ok(q2)) return nullptr;
    /* DirectX convention: Q1 * Q2 applies Q1 then Q2 */
    D3DQUAT_ r{
        q2->w * q1->x + q2->x * q1->w + q2->y * q1->z - q2->z * q1->y,
        q2->w * q1->y - q2->x * q1->z + q2->y * q1->w + q2->z * q1->x,
        q2->w * q1->z + q2->x * q1->y - q2->y * q1->x + q2->z * q1->w,
        q2->w * q1->w - q2->x * q1->x - q2->y * q1->y - q2->z * q1->z
    };
    *o = r; return o;
}
static WINAPI D3DQUAT_ *tt_VB_D3DXQuaternionNormalize(D3DQUAT_ *o, const D3DQUAT_ *q)
{
    if (!wr_ok(o) || !rd_ok(q)) return nullptr;
    float l = sqrtf(q->x * q->x + q->y * q->y + q->z * q->z + q->w * q->w);
    D3DQUAT_ r = l > 1e-20f ? D3DQUAT_{ q->x / l, q->y / l, q->z / l, q->w / l } : D3DQUAT_{ 0.0f, 0.0f, 0.0f, 0.0f };
    *o = r; return o;
}
static WINAPI D3DQUAT_ *tt_VB_D3DXQuaternionInverse(D3DQUAT_ *o, const D3DQUAT_ *q)
{
    if (!wr_ok(o) || !rd_ok(q)) return nullptr;
    float nsq = q->x * q->x + q->y * q->y + q->z * q->z + q->w * q->w;
    if (nsq < 1e-20f) { *o = { 0.0f, 0.0f, 0.0f, 0.0f }; return o; }
    float inv = 1.0f / nsq;
    D3DQUAT_ r{ -q->x * inv, -q->y * inv, -q->z * inv, q->w * inv };
    *o = r; return o;
}
static WINAPI D3DQUAT_ *tt_VB_D3DXQuaternionLn(D3DQUAT_ *o, const D3DQUAT_ *q)
{
    if (!wr_ok(o) || !rd_ok(q)) return nullptr;
    D3DQUAT_ r{ q->x, q->y, q->z, 0.0f };
    if (fabsf(q->w) < 1.0f) {
        float a = acosf(q->w);
        float sa = sinf(a);
        if (fabsf(sa) > 1e-20f) {
            float k = a / sa;
            r.x *= k; r.y *= k; r.z *= k;
        }
    }
    *o = r; return o;
}
static WINAPI D3DQUAT_ *tt_VB_D3DXQuaternionExp(D3DQUAT_ *o, const D3DQUAT_ *q)
{
    if (!wr_ok(o) || !rd_ok(q)) return nullptr;
    float n = sqrtf(q->x * q->x + q->y * q->y + q->z * q->z);
    float s = sinf(n), c = cosf(n);
    D3DQUAT_ r;
    if (n > 1e-20f) {
        float k = s / n;
        r = { q->x * k, q->y * k, q->z * k, c };
    } else {
        r = { q->x, q->y, q->z, c };
    }
    *o = r; return o;
}
static WINAPI D3DQUAT_ *tt_VB_D3DXQuaternionSlerp(D3DQUAT_ *o, const D3DQUAT_ *q1, const D3DQUAT_ *q2, float t)
{
    if (!wr_ok(o) || !rd_ok(q1) || !rd_ok(q2)) return nullptr;
    D3DQUAT_ r;
    quat_slerp(r, *q1, *q2, t);
    *o = r; return o;
}
static WINAPI D3DQUAT_ *tt_VB_D3DXQuaternionSquad(D3DQUAT_ *o, const D3DQUAT_ *q1, const D3DQUAT_ *a,
                                                  const D3DQUAT_ *b, const D3DQUAT_ *c, float t)
{
    if (!wr_ok(o) || !rd_ok(q1) || !rd_ok(a) || !rd_ok(b) || !rd_ok(c)) return nullptr;
    D3DQUAT_ s1, s2, r;
    quat_slerp(s1, *q1, *c, t);
    quat_slerp(s2, *a, *b, t);
    quat_slerp(r, s1, s2, 2.0f * t * (1.0f - t));
    *o = r; return o;
}
static WINAPI D3DQUAT_ *tt_VB_D3DXQuaternionBaryCentric(D3DQUAT_ *o, const D3DQUAT_ *q1, const D3DQUAT_ *q2,
                                                        const D3DQUAT_ *q3, float f, float g)
{
    if (!wr_ok(o) || !rd_ok(q1) || !rd_ok(q2) || !rd_ok(q3)) return nullptr;
    float s = f + g;
    if (fabsf(s) < 1e-20f) { *o = *q1; return o; }
    D3DQUAT_ t1, t2, r;
    quat_slerp(t1, *q1, *q2, s);
    quat_slerp(t2, *q1, *q3, s);
    quat_slerp(r, t1, t2, g / s);
    *o = r; return o;
}

/* ==================================================================
 * 6. D3DXPlane (8 exports)
 * ================================================================== */
static WINAPI float tt_VB_D3DXPlaneDot(const D3DPLANE_ *p, const D3DVECTOR4_ *v)
{
    if (!rd_ok(p) || !rd_ok(v)) return 0.0f;
    return p->a * v->x + p->b * v->y + p->c * v->z + p->d * v->w;
}
static WINAPI float tt_VB_D3DXPlaneDotCoord(const D3DPLANE_ *p, const D3DVECTOR3_ *v)
{
    if (!rd_ok(p) || !rd_ok(v)) return 0.0f;
    return p->a * v->x + p->b * v->y + p->c * v->z + p->d;
}
static WINAPI float tt_VB_D3DXPlaneDotNormal(const D3DPLANE_ *p, const D3DVECTOR3_ *v)
{
    if (!rd_ok(p) || !rd_ok(v)) return 0.0f;
    return p->a * v->x + p->b * v->y + p->c * v->z;
}
static WINAPI D3DPLANE_ *tt_VB_D3DXPlaneNormalize(D3DPLANE_ *o, const D3DPLANE_ *p)
{
    if (!wr_ok(o) || !rd_ok(p)) return nullptr;
    float l = sqrtf(p->a * p->a + p->b * p->b + p->c * p->c);
    D3DPLANE_ r = l > 1e-20f ? D3DPLANE_{ p->a / l, p->b / l, p->c / l, p->d / l } : D3DPLANE_{ 0.0f, 0.0f, 0.0f, 0.0f };
    *o = r; return o;
}
static WINAPI D3DVECTOR3_ *tt_VB_D3DXPlaneIntersectLine(D3DVECTOR3_ *o, const D3DPLANE_ *p,
                                                        const D3DVECTOR3_ *v1, const D3DVECTOR3_ *v2)
{
    if (!wr_ok(o) || !rd_ok(p) || !rd_ok(v1) || !rd_ok(v2)) return nullptr;
    D3DVECTOR3_ dir{ v2->x - v1->x, v2->y - v1->y, v2->z - v1->z };
    float denom = p->a * dir.x + p->b * dir.y + p->c * dir.z;
    if (fabsf(denom) < 1e-20f) return nullptr;
    float t = -(p->a * v1->x + p->b * v1->y + p->c * v1->z + p->d) / denom;
    *o = { v1->x + t * dir.x, v1->y + t * dir.y, v1->z + t * dir.z };
    return o;
}
static WINAPI D3DPLANE_ *tt_VB_D3DXPlaneFromPointNormal(D3DPLANE_ *o, const D3DVECTOR3_ *pt, const D3DVECTOR3_ *n)
{
    if (!wr_ok(o) || !rd_ok(pt) || !rd_ok(n)) return nullptr;
    D3DPLANE_ r{ n->x, n->y, n->z, -(n->x * pt->x + n->y * pt->y + n->z * pt->z) };
    *o = r; return o;
}
static WINAPI D3DPLANE_ *tt_VB_D3DXPlaneFromPoints(D3DPLANE_ *o, const D3DVECTOR3_ *v1,
                                                   const D3DVECTOR3_ *v2, const D3DVECTOR3_ *v3)
{
    if (!wr_ok(o) || !rd_ok(v1) || !rd_ok(v2) || !rd_ok(v3)) return nullptr;
    D3DVECTOR3_ e1{ v2->x - v1->x, v2->y - v1->y, v2->z - v1->z };
    D3DVECTOR3_ e2{ v3->x - v1->x, v3->y - v1->y, v3->z - v1->z };
    D3DVECTOR3_ n;
    tt_VB_D3DXVec3Cross(&n, &e1, &e2);
    tt_VB_D3DXVec3Normalize(&n, &n);
    return tt_VB_D3DXPlaneFromPointNormal(o, v1, &n);
}
static WINAPI D3DPLANE_ *tt_VB_D3DXPlaneTransform(D3DPLANE_ *o, const D3DPLANE_ *p, const D3DMATRIX_ *m)
{
    if (!wr_ok(o) || !rd_ok(p) || !rd_ok(m)) return nullptr;
    D3DPLANE_ r{
        p->a * m->m[0][0] + p->b * m->m[1][0] + p->c * m->m[2][0] + p->d * m->m[3][0],
        p->a * m->m[0][1] + p->b * m->m[1][1] + p->c * m->m[2][1] + p->d * m->m[3][1],
        p->a * m->m[0][2] + p->b * m->m[1][2] + p->c * m->m[2][2] + p->d * m->m[3][2],
        p->a * m->m[0][3] + p->b * m->m[1][3] + p->c * m->m[2][3] + p->d * m->m[3][3]
    };
    *o = r; return o;
}

/* ==================================================================
 * 7. D3DColor & D3DXColor (12 exports)
 * ================================================================== */
static WINAPI DWORD tt_VB_D3DColorRGBA(LONG r, LONG g, LONG b, LONG a)
{
    return (clamp255_i(a) << 24) | (clamp255_i(r) << 16) | (clamp255_i(g) << 8) | clamp255_i(b);
}
static WINAPI DWORD tt_VB_D3DColorARGB(LONG a, LONG r, LONG g, LONG b)
{
    return (clamp255_i(a) << 24) | (clamp255_i(r) << 16) | (clamp255_i(g) << 8) | clamp255_i(b);
}
static WINAPI DWORD tt_VB_D3DColorXRGB(LONG r, LONG g, LONG b)
{
    return 0xFF000000u | (clamp255_i(r) << 16) | (clamp255_i(g) << 8) | clamp255_i(b);
}
static WINAPI DWORD tt_VB_D3DColorMake(float r, float g, float b, float a)
{
    uint32_t ar = (uint32_t)(clamp01(a) * 255.0f + 0.5f);
    uint32_t rr = (uint32_t)(clamp01(r) * 255.0f + 0.5f);
    uint32_t gr = (uint32_t)(clamp01(g) * 255.0f + 0.5f);
    uint32_t br = (uint32_t)(clamp01(b) * 255.0f + 0.5f);
    return (ar << 24) | (rr << 16) | (gr << 8) | br;
}
static WINAPI D3DCOLOR4_ *tt_VB_D3DXColorNegative(D3DCOLOR4_ *o, const D3DCOLOR4_ *c)
{
    if (!wr_ok(o) || !rd_ok(c)) return nullptr;
    D3DCOLOR4_ r{ 1.0f - c->r, 1.0f - c->g, 1.0f - c->b, c->a };
    *o = r; return o;
}
static WINAPI D3DCOLOR4_ *tt_VB_D3DXColorAdd(D3DCOLOR4_ *o, const D3DCOLOR4_ *c1, const D3DCOLOR4_ *c2)
{
    if (!wr_ok(o) || !rd_ok(c1) || !rd_ok(c2)) return nullptr;
    D3DCOLOR4_ r{ c1->r + c2->r, c1->g + c2->g, c1->b + c2->b, c1->a + c2->a };
    *o = r; return o;
}
static WINAPI D3DCOLOR4_ *tt_VB_D3DXColorSubtract(D3DCOLOR4_ *o, const D3DCOLOR4_ *c1, const D3DCOLOR4_ *c2)
{
    if (!wr_ok(o) || !rd_ok(c1) || !rd_ok(c2)) return nullptr;
    D3DCOLOR4_ r{ c1->r - c2->r, c1->g - c2->g, c1->b - c2->b, c1->a - c2->a };
    *o = r; return o;
}
static WINAPI D3DCOLOR4_ *tt_VB_D3DXColorScale(D3DCOLOR4_ *o, const D3DCOLOR4_ *c, float s)
{
    if (!wr_ok(o) || !rd_ok(c)) return nullptr;
    D3DCOLOR4_ r{ c->r * s, c->g * s, c->b * s, c->a * s };
    *o = r; return o;
}
static WINAPI D3DCOLOR4_ *tt_VB_D3DXColorModulate(D3DCOLOR4_ *o, const D3DCOLOR4_ *c1, const D3DCOLOR4_ *c2)
{
    if (!wr_ok(o) || !rd_ok(c1) || !rd_ok(c2)) return nullptr;
    D3DCOLOR4_ r{ c1->r * c2->r, c1->g * c2->g, c1->b * c2->b, c1->a * c2->a };
    *o = r; return o;
}
static WINAPI D3DCOLOR4_ *tt_VB_D3DXColorLerp(D3DCOLOR4_ *o, const D3DCOLOR4_ *c1, const D3DCOLOR4_ *c2, float s)
{
    if (!wr_ok(o) || !rd_ok(c1) || !rd_ok(c2)) return nullptr;
    D3DCOLOR4_ r{
        c1->r + s * (c2->r - c1->r), c1->g + s * (c2->g - c1->g),
        c1->b + s * (c2->b - c1->b), c1->a + s * (c2->a - c1->a)
    };
    *o = r; return o;
}
static WINAPI D3DCOLOR4_ *tt_VB_D3DXColorAdjustSaturation(D3DCOLOR4_ *o, const D3DCOLOR4_ *c, float s)
{
    if (!wr_ok(o) || !rd_ok(c)) return nullptr;
    float grey = c->r * 0.2125f + c->g * 0.7154f + c->b * 0.0721f;
    D3DCOLOR4_ r{ grey + s * (c->r - grey), grey + s * (c->g - grey), grey + s * (c->b - grey), c->a };
    *o = r; return o;
}
static WINAPI D3DCOLOR4_ *tt_VB_D3DXColorAdjustContrast(D3DCOLOR4_ *o, const D3DCOLOR4_ *c, float k)
{
    if (!wr_ok(o) || !rd_ok(c)) return nullptr;
    D3DCOLOR4_ r{ 0.5f + k * (c->r - 0.5f), 0.5f + k * (c->g - 0.5f), 0.5f + k * (c->b - 0.5f), c->a };
    *o = r; return o;
}

/* ==================================================================
 * 8. DXCopyMemory, DXLockArray8/UnlockArray8, VB_*Buffer, D3D*Buffer8* (16 exports)
 * ================================================================== */
static WINAPI HRESULT tt_DXCopyMemory(void *dst, const void *src, LONG len)
{
    if (len < 0) return E_INVALIDARG;
    if (len == 0) return S_OK;
    if (!dst || !src || !tt_mem_writable(dst, (size_t)len) || !tt_mem_readable(src, (size_t)len))
        return E_POINTER;
    memmove(dst, src, (size_t)len);
    return S_OK;
}

static WINAPI HRESULT tt_DXLockArray8(SAFEARRAY_ **ppsa, void **ppData)
{
    if (!ppsa || !ppData || !tt_mem_readable(ppsa, sizeof(void *)) || !tt_mem_writable(ppData, sizeof(void *)))
        return E_POINTER;
    *ppData = nullptr;
    if (!*ppsa) return E_INVALIDARG;
    return sa_access(*ppsa, ppData);
}

static WINAPI HRESULT tt_DXUnlockArray8(SAFEARRAY_ **ppsa)
{
    if (!ppsa || !tt_mem_readable(ppsa, sizeof(void *)) || !*ppsa) return E_INVALIDARG;
    return sa_unaccess(*ppsa);
}

static WINAPI HRESULT tt_VB_NewBuffer(SAFEARRAY_ **ppsa, LONG *offset)
{
    if (!ppsa || !tt_mem_writable(ppsa, sizeof(void *))) return E_POINTER;
    if (offset && !tt_mem_writable(offset, sizeof(LONG))) return E_POINTER;
    if (*ppsa) { sa_destroy(*ppsa); *ppsa = nullptr; }
    SAFEARRAY_ *sa = sa_create_vec(17 /* VT_UI1 */, 0, 0);
    if (!sa) return E_OUTOFMEMORY;
    *ppsa = sa;
    if (offset) *offset = 0;
    return S_OK;
}

static WINAPI HRESULT tt_VB_AddDataToBuffer(SAFEARRAY_ **ppsa, const void *data, LONG size, LONG *offset)
{
    if (!ppsa || !offset || !tt_mem_writable(ppsa, sizeof(void *)) || !tt_mem_writable(offset, sizeof(LONG)))
        return E_POINTER;
    if (size < 0 || *offset < 0) return E_INVALIDARG;
    if (size > 0 && (!data || !tt_mem_readable(data, (size_t)size))) return E_POINTER;
    SAFEARRAY_ *sa = *ppsa;
    bool created = false;
    if (!sa) {
        sa = sa_create_vec(17 /* VT_UI1 */, 0, 0);
        if (!sa) return E_OUTOFMEMORY;
        created = true;
    }
    if (!tt_mem_readable(sa, sizeof(SAFEARRAY_)) || sa->cDims != 1 || sa->cbElements != 1) {
        if (created) sa_destroy(sa);
        return E_INVALIDARG;
    }
    ULONG cur_off = (ULONG)*offset;
    ULONG need = 0;
    if (__builtin_add_overflow(cur_off, (ULONG)size, &need) || need > 0x7FFFFFFFu) {
        if (created) sa_destroy(sa);
        return E_INVALIDARG;
    }
    if (need > sa->rgsabound[0].cElements) {
        SAFEARRAYBOUND_ b{ need, sa->rgsabound[0].lLbound };
        HRESULT hr = sa_redim(sa, &b);
        if (FAILED(hr)) {
            if (created) sa_destroy(sa);
            return hr;
        }
    }
    void *pv = nullptr;
    HRESULT hr = sa_access(sa, &pv);
    if (FAILED(hr)) {
        if (created) sa_destroy(sa);
        return hr;
    }
    if (size > 0) {
        if (!pv || !tt_mem_writable((BYTE *)pv + cur_off, (size_t)size)) {
            sa_unaccess(sa);
            if (created) sa_destroy(sa);
            return E_POINTER;
        }
        memcpy((BYTE *)pv + cur_off, data, (size_t)size);
    }
    sa_unaccess(sa);
    if (created) *ppsa = sa;
    *offset = (LONG)need;
    return S_OK;
}

static WINAPI HRESULT tt_VB_GetDataFromBuffer(SAFEARRAY_ **ppsa, void *data, LONG size, LONG *offset)
{
    if (!ppsa || !offset || !tt_mem_readable(ppsa, sizeof(void *)) || !tt_mem_writable(offset, sizeof(LONG)))
        return E_POINTER;
    SAFEARRAY_ *sa = *ppsa;
    if (!sa || !tt_mem_readable(sa, sizeof(SAFEARRAY_)) || sa->cDims != 1 || sa->cbElements != 1 || size < 0 || *offset < 0)
        return E_INVALIDARG;
    if (size > 0 && (!data || !tt_mem_writable(data, (size_t)size))) return E_POINTER;
    ULONG cur_off = (ULONG)*offset;
    ULONG end_off = 0;
    if (__builtin_add_overflow(cur_off, (ULONG)size, &end_off) || end_off > 0x7FFFFFFFu ||
        end_off > sa->rgsabound[0].cElements)
        return E_INVALIDARG;
    void *pv = nullptr;
    HRESULT hr = sa_access(sa, &pv);
    if (FAILED(hr)) return hr;
    if (size > 0) {
        if (!pv || !tt_mem_readable((const BYTE *)pv + cur_off, (size_t)size)) {
            sa_unaccess(sa);
            return E_POINTER;
        }
        memcpy(data, (const BYTE *)pv + cur_off, (size_t)size);
    }
    sa_unaccess(sa);
    *offset = (LONG)end_off;
    return S_OK;
}

static WINAPI HRESULT tt_VB_AddStringToBuffer(SAFEARRAY_ **ppsa, WCHAR *bstr, LONG *offset)
{
    if (!ppsa || !offset || !tt_mem_writable(ppsa, sizeof(void *)) || !tt_mem_writable(offset, sizeof(LONG)))
        return E_POINTER;
    ULONG chars = 0;
    ULONG bytes = 0;
    if (bstr) {
        if ((uintptr_t)bstr < 4 || !tt_mem_readable((const uint8_t *)bstr - 4, 4))
            return E_POINTER;
        chars = tt_SysStringLen(bstr);
        if (__builtin_mul_overflow(chars, (ULONG)sizeof(WCHAR), &bytes) || bytes > 0x7FFFFFFFu)
            return E_INVALIDARG;
        if (bytes > 0 && !tt_mem_readable(bstr, bytes))
            return E_POINTER;
    }
    LONG tmp_off = *offset;
    HRESULT hr = tt_VB_AddDataToBuffer(ppsa, &chars, (LONG)sizeof(ULONG), &tmp_off);
    if (FAILED(hr)) return hr;
    if (bytes > 0) {
        hr = tt_VB_AddDataToBuffer(ppsa, bstr, (LONG)bytes, &tmp_off);
        if (FAILED(hr)) return hr;
    }
    *offset = tmp_off;
    return S_OK;
}

static WINAPI HRESULT tt_VB_GetStringFromBuffer(SAFEARRAY_ **ppsa, LONG *offset, WCHAR **out_bstr)
{
    if (!ppsa || !offset || !out_bstr || !tt_mem_writable(offset, sizeof(LONG)) || !tt_mem_writable(out_bstr, sizeof(WCHAR *)))
        return E_POINTER;
    *out_bstr = nullptr;
    LONG tmp_off = *offset;
    ULONG chars = 0;
    HRESULT hr = tt_VB_GetDataFromBuffer(ppsa, &chars, (LONG)sizeof(ULONG), &tmp_off);
    if (FAILED(hr)) return hr;
    ULONG bytes = 0;
    if (__builtin_mul_overflow(chars, (ULONG)sizeof(WCHAR), &bytes) || bytes > 0x7FFFFFFFu)
        return E_INVALIDARG;
    SAFEARRAY_ *sa = *ppsa;
    ULONG end_off = 0;
    if (!sa || !tt_mem_readable(sa, sizeof(SAFEARRAY_)) || sa->cDims != 1 || sa->cbElements != 1 ||
        __builtin_add_overflow((ULONG)tmp_off, bytes, &end_off) || end_off > 0x7FFFFFFFu ||
        end_off > sa->rgsabound[0].cElements)
        return E_INVALIDARG;
    WCHAR *s = tt_SysAllocStringLen(nullptr, chars);
    if (!s) return E_OUTOFMEMORY;
    if (bytes > 0) {
        hr = tt_VB_GetDataFromBuffer(ppsa, s, (LONG)bytes, &tmp_off);
        if (FAILED(hr)) { tt_SysFreeString(s); return hr; }
    }
    *offset = tmp_off;
    *out_bstr = s;
    return S_OK;
}

static HRESULT d3d_buf_xfer(IDirect3DBuffer8_ *buf, LONG offset, LONG size, DWORD flags, void *data, bool is_set)
{
    if (!tt_probe_com_iface(buf, 13, true)) return E_INVALIDARG;
    if (offset < 0 || size < 0) return E_INVALIDARG;
    if (size == 0) return S_OK;
    if (!data || !(is_set ? tt_mem_readable(data, (size_t)size) : tt_mem_writable(data, (size_t)size)))
        return E_POINTER;
    BYTE *locked = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = buf->Lock((UINT)offset, (UINT)size, &locked, flags); }
    if (FAILED(hr)) return hr;
    HRESULT ret = S_OK;
    if (!locked ||
        !(is_set ? (tt_mem_writable(locked, (size_t)size) && tt_mem_readable(data, (size_t)size))
                 : (tt_mem_readable(locked, (size_t)size) && tt_mem_writable(data, (size_t)size)))) {
        ret = E_POINTER;
    } else if (!(is_set ? tt_poke_copy(locked, data, (size_t)size)
                        : tt_poke_copy(data, locked, (size_t)size))) {
        ret = E_POINTER;
    }
    if (tt_probe_com_slots(buf, { 12 }, false)) { tt::AppCall app; buf->Unlock(); }
    return ret;
}

static WINAPI HRESULT tt_D3DVertexBuffer8SetData(IDirect3DBuffer8_ *vb, LONG offset, LONG size, DWORD flags, void *data)
{
    return d3d_buf_xfer(vb, offset, size, flags, data, true);
}
static WINAPI HRESULT tt_D3DVertexBuffer8GetData(IDirect3DBuffer8_ *vb, LONG offset, LONG size, DWORD flags, void *data)
{
    return d3d_buf_xfer(vb, offset, size, flags, data, false);
}
static WINAPI HRESULT tt_D3DIndexBuffer8SetData(IDirect3DBuffer8_ *ib, LONG offset, LONG size, DWORD flags, void *data)
{
    return d3d_buf_xfer(ib, offset, size, flags, data, true);
}
static WINAPI HRESULT tt_D3DIndexBuffer8GetData(IDirect3DBuffer8_ *ib, LONG offset, LONG size, DWORD flags, void *data)
{
    return d3d_buf_xfer(ib, offset, size, flags, data, false);
}

static HRESULT d3dx_mesh_xfer(ID3DXBaseMesh8_ *mesh, LONG offset, LONG size, DWORD flags, void *data, bool is_ib, bool is_set)
{
    if (!tt_probe_com_iface(mesh, 18, true)) return E_INVALIDARG;
    if (offset < 0 || size < 0) return E_INVALIDARG;
    ULONG end_off = 0;
    if (__builtin_add_overflow((ULONG)offset, (ULONG)size, &end_off)) return E_INVALIDARG;
    if (size == 0) return S_OK;
    if (!data || !(is_set ? tt_mem_readable(data, (size_t)size) : tt_mem_writable(data, (size_t)size)))
        return E_POINTER;
    BYTE *locked = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = is_ib ? mesh->LockIndexBuffer(flags, &locked) : mesh->LockVertexBuffer(flags, &locked); }
    if (FAILED(hr)) return hr;
    HRESULT ret = S_OK;
    if (!locked || (uintptr_t)locked > UINTPTR_MAX - (uintptr_t)(ULONG)offset ||
        !(is_set ? (tt_mem_writable(locked + (ULONG)offset, (size_t)size) && tt_mem_readable(data, (size_t)size))
                 : (tt_mem_readable(locked + (ULONG)offset, (size_t)size) && tt_mem_writable(data, (size_t)size)))) {
        ret = E_POINTER;
    } else if (!(is_set ? tt_poke_copy(locked + (ULONG)offset, data, (size_t)size)
                        : tt_poke_copy(data, locked + (ULONG)offset, (size_t)size))) {
        ret = E_POINTER;
    }
    if (tt_probe_com_slots(mesh, { is_ib ? 17u : 15u }, false)) {
        tt::AppCall app;
        if (is_ib) mesh->UnlockIndexBuffer(); else mesh->UnlockVertexBuffer();
    }
    return ret;
}

static WINAPI HRESULT tt_D3DXMeshVertexBuffer8SetData(ID3DXBaseMesh8_ *m, LONG offset, LONG size, DWORD flags, void *data)
{
    return d3dx_mesh_xfer(m, offset, size, flags, data, false, true);
}
static WINAPI HRESULT tt_D3DXMeshVertexBuffer8GetData(ID3DXBaseMesh8_ *m, LONG offset, LONG size, DWORD flags, void *data)
{
    return d3dx_mesh_xfer(m, offset, size, flags, data, false, false);
}
static WINAPI HRESULT tt_D3DXMeshIndexBuffer8SetData(ID3DXBaseMesh8_ *m, LONG offset, LONG size, DWORD flags, void *data)
{
    return d3dx_mesh_xfer(m, offset, size, flags, data, true, true);
}
static WINAPI HRESULT tt_D3DXMeshIndexBuffer8GetData(ID3DXBaseMesh8_ *m, LONG offset, LONG size, DWORD flags, void *data)
{
    return d3dx_mesh_xfer(m, offset, size, flags, data, true, false);
}

TT_EXPORTS("dx8vb", dx8vb_math,
    TT_X(VB_D3DXVec2Length), TT_X(VB_D3DXVec2LengthSq), TT_X(VB_D3DXVec2Dot), TT_X(VB_D3DXVec2CCW),
    TT_X(VB_D3DXVec2Add), TT_X(VB_D3DXVec2Subtract), TT_X(VB_D3DXVec2Minimize), TT_X(VB_D3DXVec2Maximize),
    TT_X(VB_D3DXVec2Scale), TT_X(VB_D3DXVec2Lerp), TT_X(VB_D3DXVec2Normalize), TT_X(VB_D3DXVec2Hermite),
    TT_X(VB_D3DXVec2CatmullRom), TT_X(VB_D3DXVec2BaryCentric),
    TT_X(VB_D3DXVec2Transform), TT_X(VB_D3DXVec2TransformCoord), TT_X(VB_D3DXVec2TransformNormal),
    TT_X(VB_D3DXVec3Length), TT_X(VB_D3DXVec3LengthSq), TT_X(VB_D3DXVec3Dot), TT_X(VB_D3DXVec3Cross),
    TT_X(VB_D3DXVec3Add), TT_X(VB_D3DXVec3Subtract), TT_X(VB_D3DXVec3Minimize), TT_X(VB_D3DXVec3Maximize),
    TT_X(VB_D3DXVec3Scale), TT_X(VB_D3DXVec3Lerp), TT_X(VB_D3DXVec3Normalize), TT_X(VB_D3DXVec3Hermite),
    TT_X(VB_D3DXVec3CatmullRom), TT_X(VB_D3DXVec3BaryCentric),
    TT_X(VB_D3DXVec3Transform), TT_X(VB_D3DXVec3TransformCoord), TT_X(VB_D3DXVec3TransformNormal),
    TT_X(VB_D3DXVec3Project), TT_X(VB_D3DXVec3Unproject),
    TT_X(VB_D3DXVec4Length), TT_X(VB_D3DXVec4LengthSq), TT_X(VB_D3DXVec4Dot), TT_X(VB_D3DXVec4Cross),
    TT_X(VB_D3DXVec4Add), TT_X(VB_D3DXVec4Subtract), TT_X(VB_D3DXVec4Minimize), TT_X(VB_D3DXVec4Maximize),
    TT_X(VB_D3DXVec4Scale), TT_X(VB_D3DXVec4Lerp), TT_X(VB_D3DXVec4Normalize), TT_X(VB_D3DXVec4Hermite),
    TT_X(VB_D3DXVec4CatmullRom), TT_X(VB_D3DXVec4BaryCentric), TT_X(VB_D3DXVec4Transform),
    TT_X(VB_D3DXMatrixIdentity), TT_X(VB_D3DXMatrixIsIdentity), TT_X(VB_D3DXMatrixfDeterminant),
    TT_X(VB_D3DXMatrixMultiply), TT_X(VB_D3DXMatrixTranspose), TT_X(VB_D3DXMatrixInverse),
    TT_X(VB_D3DXMatrixScaling), TT_X(VB_D3DXMatrixTranslation),
    TT_X(VB_D3DXMatrixRotationX), TT_X(VB_D3DXMatrixRotationY), TT_X(VB_D3DXMatrixRotationZ),
    TT_X(VB_D3DXMatrixRotationAxis), TT_X(VB_D3DXMatrixRotationQuaternion), TT_X(VB_D3DXMatrixRotationYawPitchRoll),
    TT_X(VB_D3DXMatrixTransformation), TT_X(VB_D3DXMatrixAffineTransformation),
    TT_X(VB_D3DXMatrixLookAtRH), TT_X(VB_D3DXMatrixLookAtLH),
    TT_X(VB_D3DXMatrixPerspectiveRH), TT_X(VB_D3DXMatrixPerspectiveLH),
    TT_X(VB_D3DXMatrixPerspectiveFovRH), TT_X(VB_D3DXMatrixPerspectiveFovLH),
    TT_X(VB_D3DXMatrixPerspectiveOffCenterRH), TT_X(VB_D3DXMatrixPerspectiveOffCenterLH),
    TT_X(VB_D3DXMatrixOrthoRH), TT_X(VB_D3DXMatrixOrthoLH),
    TT_X(VB_D3DXMatrixOrthoOffCenterRH), TT_X(VB_D3DXMatrixOrthoOffCenterLH),
    TT_X(VB_D3DXMatrixShadow), TT_X(VB_D3DXMatrixReflect),
    TT_X(VB_D3DXQuaternionLength), TT_X(VB_D3DXQuaternionLengthSq), TT_X(VB_D3DXQuaternionDot),
    TT_X(VB_D3DXQuaternionIdentity), TT_X(VB_D3DXQuaternionIsIdentity), TT_X(VB_D3DXQuaternionConjugate),
    TT_X(VB_D3DXQuaternionToAxisAngle), TT_X(VB_D3DXQuaternionRotationMatrix),
    TT_X(VB_D3DXQuaternionRotationAxis), TT_X(VB_D3DXQuaternionRotationYawPitchRoll),
    TT_X(VB_D3DXQuaternionMultiply), TT_X(VB_D3DXQuaternionNormalize), TT_X(VB_D3DXQuaternionInverse),
    TT_X(VB_D3DXQuaternionLn), TT_X(VB_D3DXQuaternionExp),
    TT_X(VB_D3DXQuaternionSlerp), TT_X(VB_D3DXQuaternionSquad), TT_X(VB_D3DXQuaternionBaryCentric),
    TT_X(VB_D3DXPlaneDot), TT_X(VB_D3DXPlaneDotCoord), TT_X(VB_D3DXPlaneDotNormal),
    TT_X(VB_D3DXPlaneNormalize), TT_X(VB_D3DXPlaneIntersectLine),
    TT_X(VB_D3DXPlaneFromPointNormal), TT_X(VB_D3DXPlaneFromPoints), TT_X(VB_D3DXPlaneTransform),
    TT_X(VB_D3DColorRGBA), TT_X(VB_D3DColorARGB), TT_X(VB_D3DColorXRGB), TT_X(VB_D3DColorMake),
    TT_X(VB_D3DXColorNegative), TT_X(VB_D3DXColorAdd), TT_X(VB_D3DXColorSubtract), TT_X(VB_D3DXColorScale),
    TT_X(VB_D3DXColorModulate), TT_X(VB_D3DXColorLerp),
    TT_X(VB_D3DXColorAdjustSaturation), TT_X(VB_D3DXColorAdjustContrast),
    TT_X(DXCopyMemory), TT_X(DXLockArray8), TT_X(DXUnlockArray8),
    TT_X(VB_NewBuffer), TT_X(VB_AddDataToBuffer), TT_X(VB_AddStringToBuffer),
    TT_X(VB_GetDataFromBuffer), TT_X(VB_GetStringFromBuffer),
    TT_X(D3DVertexBuffer8SetData), TT_X(D3DVertexBuffer8GetData),
    TT_X(D3DIndexBuffer8SetData), TT_X(D3DIndexBuffer8GetData),
    TT_X(D3DXMeshVertexBuffer8SetData), TT_X(D3DXMeshVertexBuffer8GetData),
    TT_X(D3DXMeshIndexBuffer8SetData), TT_X(D3DXMeshIndexBuffer8GetData))
