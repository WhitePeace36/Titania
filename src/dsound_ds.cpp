/* dsound_ds.cpp: IDirectSoundNotify, IDirectSound3DBuffer/3DListener, IDirectSound8, enumeration (split from dsound.cpp) */
#include "dsound_internal.h"
#include "util/code_ptr.h"
#include "util/com_alloc.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include <algorithm>
#include <new>

namespace tt_ds {

/* ------------------------------------------------------------------ IDirectSoundNotify */

HRESULT notify_positions_sorted(DWORD count, const DSBPOSITIONNOTIFY *pos, std::vector<DSBPOSITIONNOTIFY> &out)
{
    if (count && !pos) return DSERR_INVALIDPARAM;
    if (count > 100000 /* DSBNOTIFICATIONS_MAX */) return DSERR_INVALIDPARAM;
    out.clear();
    if (count) {
        if (!tt::try_vec_grow(out, count)) return DSERR_OUTOFMEMORY;
        out.resize(count);
        if (!tt_peek_copy(out.data(), pos, (size_t)count * sizeof(*pos))) {
            out.clear();
            return DSERR_INVALIDPARAM;
        }
    }
    std::stable_sort(out.begin(), out.end(), [](const DSBPOSITIONNOTIFY &a, const DSBPOSITIONNOTIFY &c) {
        return a.dwOffset + 1 < c.dwOffset + 1;   /* OFFSETSTOP wraps to 0 */
    });
    return DS_OK_;
}

HRESULT WINAPI Notify::SetNotificationPositions(DWORD count, const DSBPOSITIONNOTIFY *pos)
{
    std::vector<DSBPOSITIONNOTIFY> n;
    if (HRESULT hr = notify_positions_sorted(count, pos, n); hr < 0) return hr;
    Buffer *b = o_;
    DsGuard l(b->dev->lock);
    if (b->playing) return DSERR_INVALIDCALL;
    for (const DSBPOSITIONNOTIFY &x : n) if (x.dwOffset != DSBPN_OFFSETSTOP && x.dwOffset >= b->data->len) return DSERR_INVALIDPARAM;
    b->notifies.swap(n);
    return DS_OK_;
}

/* ------------------------------------------------------------------ IDirectSound3DBuffer */

bool vec_ok(float x, float y, float z) { return x == x && y == y && z == z; }   /* no NaN */

template <class F> HRESULT Buffer3D::set(DWORD apply, F f)
{
    if (apply > DS3D_DEFERRED) return DSERR_INVALIDPARAM;
    Buffer *b = o_;
    DsGuard l(b->dev->lock);
    f(b->pend3d);
    if (apply == DS3D_IMMEDIATE) { f(b->cur3d); b->stale3d = true; }
    else b->dirty3d = true;
    return DS_OK_;
}
static inline __attribute__((always_inline)) bool poke_f32(float *p, float v)
{
    uint32_t u;
    memcpy(&u, &v, sizeof u);
    return tt_poke((uint32_t *)p, u);
}
HRESULT WINAPI TT_NOSP Buffer3D::GetAllParameters(DS3DBUFFER *p)
{
    uint32_t sz = 0;
    if (!p || !tt_peek_u32(&p->dwSize, &sz) || sz != sizeof(DS3DBUFFER) || !tt_mem_writable(p, sizeof *p)) return DSERR_INVALIDPARAM;
    DS3DBUFFER v;
    { DsGuard l(o_->dev->lock); v = o_->pend3d; }
    v.dwSize = sizeof v;
    return tt_poke_copy(p, &v, sizeof v) ? DS_OK_ : DSERR_INVALIDPARAM;
}
/* the outputs are the program's memory: written without the lock via inline tt_poke/tt_poke_copy (0 XMM spills) */
HRESULT WINAPI TT_NOSP Buffer3D::GetConeAngles(DWORD *in, DWORD *out)
{
    if ((!in && !out) || (in && !tt_mem_writable(in, sizeof *in)) || (out && !tt_mem_writable(out, sizeof *out))) return DSERR_INVALIDPARAM;
    DWORD a, b;
    { DsGuard l(o_->dev->lock); a = o_->pend3d.dwInsideConeAngle; b = o_->pend3d.dwOutsideConeAngle; }
    if (in && !tt_poke(in, a)) return DSERR_INVALIDPARAM;
    if (out && !tt_poke(out, b)) return DSERR_INVALIDPARAM;
    return DS_OK_;
}
HRESULT WINAPI TT_NOSP Buffer3D::GetConeOrientation(D3DVECTOR *v)
{
    if (!v || !tt_mem_writable(v, sizeof *v)) return DSERR_INVALIDPARAM;
    D3DVECTOR r;
    { DsGuard l(o_->dev->lock); r = o_->pend3d.vConeOrientation; }
    return tt_poke_copy(v, &r, sizeof r) ? DS_OK_ : DSERR_INVALIDPARAM;
}
HRESULT WINAPI TT_NOSP Buffer3D::GetConeOutsideVolume(LONG *v)
{
    if (!v) return DSERR_INVALIDPARAM;
    LONG r;
    { DsGuard l(o_->dev->lock); r = o_->pend3d.lConeOutsideVolume; }
    return tt_poke(v, r) ? DS_OK_ : DSERR_INVALIDPARAM;
}
HRESULT WINAPI TT_NOSP Buffer3D::GetMaxDistance(float *d)
{
    if (!d) return DSERR_INVALIDPARAM;
    float r;
    { DsGuard l(o_->dev->lock); r = o_->pend3d.flMaxDistance; }
    return poke_f32(d, r) ? DS_OK_ : DSERR_INVALIDPARAM;
}
HRESULT WINAPI TT_NOSP Buffer3D::GetMinDistance(float *d)
{
    if (!d) return DSERR_INVALIDPARAM;
    float r;
    { DsGuard l(o_->dev->lock); r = o_->pend3d.flMinDistance; }
    return poke_f32(d, r) ? DS_OK_ : DSERR_INVALIDPARAM;
}
HRESULT WINAPI TT_NOSP Buffer3D::GetMode(DWORD *m)
{
    if (!m) return DSERR_INVALIDPARAM;
    DWORD r;
    { DsGuard l(o_->dev->lock); r = o_->pend3d.dwMode; }
    return tt_poke(m, r) ? DS_OK_ : DSERR_INVALIDPARAM;
}
HRESULT WINAPI TT_NOSP Buffer3D::GetPosition(D3DVECTOR *v)
{
    if (!v || !tt_mem_writable(v, sizeof *v)) return DSERR_INVALIDPARAM;
    D3DVECTOR r;
    { DsGuard l(o_->dev->lock); r = o_->pend3d.vPosition; }
    return tt_poke_copy(v, &r, sizeof r) ? DS_OK_ : DSERR_INVALIDPARAM;
}
HRESULT WINAPI TT_NOSP Buffer3D::GetVelocity(D3DVECTOR *v)
{
    if (!v || !tt_mem_writable(v, sizeof *v)) return DSERR_INVALIDPARAM;
    D3DVECTOR r;
    { DsGuard l(o_->dev->lock); r = o_->pend3d.vVelocity; }
    return tt_poke_copy(v, &r, sizeof r) ? DS_OK_ : DSERR_INVALIDPARAM;
}
static inline bool params3d_ok(const DS3DBUFFER &p)
{
    return p.dwInsideConeAngle <= 360 && p.dwOutsideConeAngle <= 360 && p.dwInsideConeAngle <= p.dwOutsideConeAngle &&
           p.lConeOutsideVolume >= DSBVOLUME_MIN && p.lConeOutsideVolume <= DSBVOLUME_MAX && p.flMinDistance > 0 &&
           p.flMaxDistance > 0 && p.dwMode <= DS3DMODE_DISABLE && vec_ok(p.vPosition.x, p.vPosition.y, p.vPosition.z) &&
           vec_ok(p.vVelocity.x, p.vVelocity.y, p.vVelocity.z) && vec_ok(p.vConeOrientation.x, p.vConeOrientation.y, p.vConeOrientation.z);
}
HRESULT WINAPI TT_NOSP Buffer3D::SetAllParameters(const DS3DBUFFER *p, DWORD apply)
{
    if (!p || p->dwSize != sizeof(DS3DBUFFER)) return DSERR_INVALIDPARAM;
    DS3DBUFFER v = *p;
    __asm__ volatile("" : "+m"(v));
    if (!params3d_ok(v)) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DBUFFER &b) { b = v; });
}
HRESULT WINAPI Buffer3D::SetConeAngles(DWORD in, DWORD out, DWORD apply)
{
    if (in > 360 || out > 360 || in > out) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DBUFFER &b) { b.dwInsideConeAngle = in; b.dwOutsideConeAngle = out; });
}
HRESULT WINAPI Buffer3D::SetConeOrientation(float x, float y, float z, DWORD apply)
{
    if (!vec_ok(x, y, z)) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DBUFFER &b) { b.vConeOrientation = { x, y, z }; });
}
HRESULT WINAPI Buffer3D::SetConeOutsideVolume(LONG v, DWORD apply)
{
    if (v < DSBVOLUME_MIN || v > DSBVOLUME_MAX) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DBUFFER &b) { b.lConeOutsideVolume = v; });
}
HRESULT WINAPI Buffer3D::SetMaxDistance(float d, DWORD apply)
{
    if (!(d > 0)) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DBUFFER &b) { b.flMaxDistance = d; });
}
HRESULT WINAPI Buffer3D::SetMinDistance(float d, DWORD apply)
{
    if (!(d > 0)) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DBUFFER &b) { b.flMinDistance = d; });
}
HRESULT WINAPI Buffer3D::SetMode(DWORD m, DWORD apply)
{
    if (m > DS3DMODE_DISABLE) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DBUFFER &b) { b.dwMode = m; });
}
/* positions may be NaN (Windows takes and returns them, Wine's ds3d.c; bug: DSERR_INVALIDPARAM) */
HRESULT WINAPI Buffer3D::SetPosition(float x, float y, float z, DWORD apply)
{
    return set(apply, [&](DS3DBUFFER &b) { b.vPosition = { x, y, z }; });
}
HRESULT WINAPI Buffer3D::SetVelocity(float x, float y, float z, DWORD apply)
{
    if (!vec_ok(x, y, z)) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DBUFFER &b) { b.vVelocity = { x, y, z }; });
}

/* ------------------------------------------------------------------ IDirectSound3DListener */

template <class F> HRESULT Listener3D::set(DWORD apply, F f)
{
    if (apply > DS3D_DEFERRED) return DSERR_INVALIDPARAM;
    Device *d = o_->dev;
    DsGuard l(d->lock);
    f(d->lis.pend);
    if (apply == DS3D_IMMEDIATE) {
        f(d->lis.cur);
        d->lis.basis_dirty = true;
        for (Buffer *b : d->buffers) if (b->flags & DSBCAPS_CTRL3D) b->stale3d = true;
    } else d->lis.dirty = true;
    return DS_OK_;
}
HRESULT WINAPI TT_NOSP Listener3D::GetAllParameters(DS3DLISTENER *p)
{
    uint32_t sz = 0;
    if (!p || !tt_peek_u32(&p->dwSize, &sz) || sz != sizeof(DS3DLISTENER) || !tt_mem_writable(p, sizeof *p)) return DSERR_INVALIDPARAM;
    DS3DLISTENER L;
    { DsGuard l(o_->dev->lock); L = o_->dev->lis.pend; }
    L.dwSize = sizeof L;
    return tt_poke_copy(p, &L, sizeof L) ? DS_OK_ : DSERR_INVALIDPARAM;
}
HRESULT WINAPI TT_NOSP Listener3D::GetDistanceFactor(float *f)
{
    if (!f) return DSERR_INVALIDPARAM;
    float r;
    { DsGuard l(o_->dev->lock); r = o_->dev->lis.pend.flDistanceFactor; }
    return poke_f32(f, r) ? DS_OK_ : DSERR_INVALIDPARAM;
}
HRESULT WINAPI TT_NOSP Listener3D::GetDopplerFactor(float *f)
{
    if (!f) return DSERR_INVALIDPARAM;
    float r;
    { DsGuard l(o_->dev->lock); r = o_->dev->lis.pend.flDopplerFactor; }
    return poke_f32(f, r) ? DS_OK_ : DSERR_INVALIDPARAM;
}
HRESULT WINAPI TT_NOSP Listener3D::GetOrientation(D3DVECTOR *front, D3DVECTOR *top)
{
    if (!front || !top || !tt_mem_writable(front, sizeof *front) || !tt_mem_writable(top, sizeof *top)) return DSERR_INVALIDPARAM;
    D3DVECTOR f, t;
    { DsGuard l(o_->dev->lock); f = o_->dev->lis.pend.vOrientFront; t = o_->dev->lis.pend.vOrientTop; }
    return (tt_poke_copy(front, &f, sizeof f) && tt_poke_copy(top, &t, sizeof t)) ? DS_OK_ : DSERR_INVALIDPARAM;
}
HRESULT WINAPI TT_NOSP Listener3D::GetPosition(D3DVECTOR *v)
{
    if (!v || !tt_mem_writable(v, sizeof *v)) return DSERR_INVALIDPARAM;
    D3DVECTOR r;
    { DsGuard l(o_->dev->lock); r = o_->dev->lis.pend.vPosition; }
    return tt_poke_copy(v, &r, sizeof r) ? DS_OK_ : DSERR_INVALIDPARAM;
}
HRESULT WINAPI TT_NOSP Listener3D::GetRolloffFactor(float *f)
{
    if (!f) return DSERR_INVALIDPARAM;
    float r;
    { DsGuard l(o_->dev->lock); r = o_->dev->lis.pend.flRolloffFactor; }
    return poke_f32(f, r) ? DS_OK_ : DSERR_INVALIDPARAM;
}
HRESULT WINAPI TT_NOSP Listener3D::GetVelocity(D3DVECTOR *v)
{
    if (!v || !tt_mem_writable(v, sizeof *v)) return DSERR_INVALIDPARAM;
    D3DVECTOR r;
    { DsGuard l(o_->dev->lock); r = o_->dev->lis.pend.vVelocity; }
    return tt_poke_copy(v, &r, sizeof r) ? DS_OK_ : DSERR_INVALIDPARAM;
}
static inline bool orient_ok(const D3DVECTOR &f, const D3DVECTOR &t)
{
    if (!vec_ok(f.x, f.y, f.z) || !vec_ok(t.x, t.y, t.z)) return false;
    double da = (double)f.x * f.x + (double)f.y * f.y + (double)f.z * f.z;
    if (!(da > 0.0)) return false;
    double db = (double)t.x * t.x + (double)t.y * t.y + (double)t.z * t.z;
    if (!(db > 0.0)) return false;
    double thr = 1e-12 * da * db;
    __asm__ volatile("" : "+m"(thr));
    double c = (double)f.y * t.z - (double)f.z * t.y;
    double c2 = c * c;
    __asm__ volatile("" : "+m"(c2));
    c = (double)f.z * t.x - (double)f.x * t.z;
    c2 += c * c;
    __asm__ volatile("" : "+m"(c2));
    c = (double)f.x * t.y - (double)f.y * t.x;
    c2 += c * c;
    return c2 > thr;
}
static inline bool listener_ok(const DS3DLISTENER &l)
{
    return l.flDistanceFactor > 0 && l.flRolloffFactor >= 0 && l.flRolloffFactor <= 10 && l.flDopplerFactor >= 0 && l.flDopplerFactor <= 10 &&
           vec_ok(l.vPosition.x, l.vPosition.y, l.vPosition.z) && vec_ok(l.vVelocity.x, l.vVelocity.y, l.vVelocity.z) &&
           orient_ok(l.vOrientFront, l.vOrientTop);
}
HRESULT WINAPI TT_NOSP Listener3D::SetAllParameters(const DS3DLISTENER *p, DWORD apply)
{
    if (!p || p->dwSize != sizeof(DS3DLISTENER)) return DSERR_INVALIDPARAM;
    DS3DLISTENER v = *p;
    __asm__ volatile("" : "+m"(v));
    if (!listener_ok(v)) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DLISTENER &l) { l = v; });
}
HRESULT WINAPI Listener3D::SetDistanceFactor(float f, DWORD apply)
{
    if (!(f > 0)) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DLISTENER &l) { l.flDistanceFactor = f; });
}
HRESULT WINAPI Listener3D::SetDopplerFactor(float f, DWORD apply)
{
    if (!(f >= 0 && f <= 10)) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DLISTENER &l) { l.flDopplerFactor = f; });
}
HRESULT WINAPI TT_NOSP Listener3D::SetOrientation(float xf, float yf, float zf, float xt, float yt, float zt, DWORD apply)
{
    D3DVECTOR f = { xf, yf, zf }, t = { xt, yt, zt };
    __asm__ volatile("" : "+m"(f), "+m"(t));
    if (!orient_ok(f, t)) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DLISTENER &l) { l.vOrientFront = f; l.vOrientTop = t; });
}
HRESULT WINAPI Listener3D::SetPosition(float x, float y, float z, DWORD apply)
{
    return set(apply, [&](DS3DLISTENER &l) { l.vPosition = { x, y, z }; });
}
HRESULT WINAPI Listener3D::SetRolloffFactor(float f, DWORD apply)
{
    if (!(f >= 0 && f <= 10)) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DLISTENER &l) { l.flRolloffFactor = f; });
}
HRESULT WINAPI Listener3D::SetVelocity(float x, float y, float z, DWORD apply)
{
    if (!vec_ok(x, y, z)) return DSERR_INVALIDPARAM;
    return set(apply, [&](DS3DLISTENER &l) { l.vVelocity = { x, y, z }; });
}
/* applies every deferred listener and buffer setting of the device at once */
HRESULT WINAPI Listener3D::CommitDeferredSettings()
{
    Device *d = o_->dev;
    DsGuard l(d->lock);
    bool all = d->lis.dirty;
    if (all) { d->lis.cur = d->lis.pend; d->lis.dirty = false; d->lis.basis_dirty = true; }
    for (Buffer *b : d->buffers) {
        if (!(b->flags & DSBCAPS_CTRL3D)) continue;
        if (b->dirty3d) { b->cur3d = b->pend3d; b->dirty3d = false; b->stale3d = true; }
        else if (all) b->stale3d = true;
    }
    return DS_OK_;
}

/* ------------------------------------------------------------------ IDirectSound8 */


HRESULT WINAPI DSound::Initialize(const GUID *guid)
{
    ds_drain_retired_mta_cookies();
    if (dev) return DSERR_ALREADYINITIALIZED;
    IMMDevice_ *mm = nullptr;
    GUID g;
    HRESULT hr = find_endpoint(0 /* eRender */, guid, &mm, &g);
    if (hr != DS_OK_) return hr;
    Device *d = new (std::nothrow) Device();
    if (!d) { if (mm) mm->Release(); return DSERR_OUTOFMEMORY; }
    d->ds8 = ds8;
    d->guid = g;
    WAVEFORMATEX pf = { 1, 2, 22050, 22050 * 2, 2, 8, 0 };   /* Windows' initial primary format: 22.05 kHz 8-bit stereo */
    if (!copy_format(&pf, d->primary_fmt)) { d->release(); if (mm) mm->Release(); return DSERR_OUTOFMEMORY; }
    hr = d->open(mm, default_role(0, guid));
    mm->Release();
    if (hr != DS_OK_) { d->shutdown(); d->release(); return hr; }
    dev = d;
    /* an initialized DirectSound object keeps the multithreaded apartment alive, so uninitialized
     * threads are in the implicit MTA meanwhile (Windows; Wine's dsound.c apartment checks) */
    typedef HRESULT (WINAPI *inc_t)(void **);
    static void *inc_slot_ = nullptr;
    if (auto inc = (inc_t)tt_cached_builtin(&inc_slot_, "ole32", "CoIncrementMTAUsage")) {
        DsMtaCookieNode *node = new (std::nothrow) DsMtaCookieNode{ nullptr, nullptr };
        if (inc(&mta_cookie) >= 0 && mta_cookie) {
            if (node) { node->cookie = mta_cookie; mta_node = node; }
        } else {
            delete node;
        }
    }
    return DS_OK_;
}

HRESULT WINAPI TT_NOSP DSound::GetCaps(DSCAPS *c)
{
    ds_drain_retired_mta_cookies();
    if (!dev) return DSERR_UNINITIALIZED;
    DWORD size = 0;
    if (!c || !tt_peek_u32(&c->dwSize, &size) || size < sizeof(DSCAPS)) return DSERR_INVALIDPARAM;
    DSCAPS caps = {};
    caps.dwSize = size;
    caps.dwFlags = DSCAPS_PRIMARYMONO | DSCAPS_PRIMARYSTEREO | DSCAPS_PRIMARY8BIT | DSCAPS_PRIMARY16BIT | DSCAPS_CONTINUOUSRATE |
                   DSCAPS_CERTIFIED | DSCAPS_SECONDARYMONO | DSCAPS_SECONDARYSTEREO | DSCAPS_SECONDARY8BIT | DSCAPS_SECONDARY16BIT;
    caps.dwMinSecondarySampleRate = DSBFREQUENCY_MIN;
    caps.dwMaxSecondarySampleRate = DSBFREQUENCY_MAX;
    caps.dwPrimaryBuffers = 1;
    caps.dwMaxHwMixingAllBuffers = caps.dwMaxHwMixingStaticBuffers = caps.dwMaxHwMixingStreamingBuffers = 1;
    return tt_poke_copy(c, &caps, sizeof caps) ? DS_OK_ : DSERR_INVALIDPARAM;
}

HRESULT WINAPI DSound::CreateSoundBuffer(const DSBUFFERDESC *desc, IDirectSoundBuffer **out, tt::IUnknown *outer)
{
    ds_drain_retired_mta_cookies();
    if (!dev) return DSERR_UNINITIALIZED;
    if (!desc || !out) return DSERR_INVALIDPARAM;
    DWORD dsz = 0;
    if (!tt_peek_u32(&desc->dwSize, &dsz)) return DSERR_INVALIDPARAM;
    if (dsz != sizeof(DSBUFFERDESC) && dsz != sizeof(DSBUFFERDESC1)) return DSERR_INVALIDPARAM;
    DSBUFFERDESC d = {};
    if (!tt_peek_copy(&d, desc, dsz)) return DSERR_INVALIDPARAM;
    d.dwSize = dsz;
    IDirectSoundBuffer *null_out = nullptr;
    if (!tt_poke_copy(out, &null_out, sizeof null_out)) return DSERR_INVALIDPARAM;
    if (outer) return DSERR_NOAGGREGATION;
    DWORD fl = d.dwFlags;
    if ((fl & DSBCAPS_LOCHARDWARE) && (fl & DSBCAPS_LOCSOFTWARE)) return DSERR_INVALIDPARAM;
    if ((fl & DSBCAPS_LOCDEFER) && (fl & (DSBCAPS_LOCHARDWARE | DSBCAPS_LOCSOFTWARE))) return DSERR_INVALIDPARAM;
    if (fl & DSBCAPS_PRIMARYBUFFER) {
        if (d.lpwfxFormat || (fl & DSBCAPS_CTRLFX)) return DSERR_INVALIDPARAM;
        Buffer *prim;
        {
            DsGuard l(dev->lock);
            if (!dev->primary) {
                Buffer *p = new (std::nothrow) Buffer(dev, true);
                if (!p) return DSERR_OUTOFMEMORY;
                p->ref_ = 0; p->ifaces_ = 1;   /* DSound's owner ref, released in ~DSound() */
                p->flags = (fl & ~(DSBCAPS_LOCHARDWARE | DSBCAPS_LOCSOFTWARE)) | DSBCAPS_LOCSOFTWARE;
                Fmt pf;
                if (parse_format((const WAVEFORMATEX *)dev->primary_fmt.data(), &pf) != DS_OK_) pf = Fmt();
                if (p->alloc_primary(pf) != DS_OK_) { delete p; return DSERR_OUTOFMEMORY; }
                p->recalc();
                dev->primary = p;
            } else if (!__atomic_load_n(&dev->primary->ref_, __ATOMIC_ACQUIRE)) {   /* re-created after the last release: takes the new description's controls */
                dev->primary->flags = (fl & ~(DSBCAPS_LOCHARDWARE | DSBCAPS_LOCSOFTWARE)) | DSBCAPS_LOCSOFTWARE;
            }
            prim = dev->primary;
            prim->addref_internal();
        }
        IDirectSoundBuffer *iface = prim;
        if (!tt_poke_copy(out, &iface, sizeof iface)) {
            prim->Release();
            return DSERR_INVALIDPARAM;
        }
        return DS_OK_;
    }
    if (fl & DSBCAPS_LOCHARDWARE) return DSERR_UNSUPPORTED;   /* no hardware mixing since Vista */
    std::vector<BYTE> wf_copy;
    HRESULT hr = snapshot_format(d.lpwfxFormat, wf_copy, false);
    if (hr != DS_OK_) return hr;
    const WAVEFORMATEX *w = (const WAVEFORMATEX *)wf_copy.data();
    Fmt f;
    hr = parse_format(w, &f);
    if (hr != DS_OK_) return hr;
    if (d.dwBufferBytes < DSBSIZE_MIN || d.dwBufferBytes > DSBSIZE_MAX) return DSERR_INVALIDPARAM;
    if (ds8 && (fl & DSBCAPS_CTRL3D) && f.ch != 1) return DSERR_INVALIDPARAM;
    if (ds8 && (fl & DSBCAPS_CTRL3D) && (fl & DSBCAPS_CTRLPAN)) return DSERR_INVALIDPARAM;
    if (fl & DSBCAPS_CTRLFX) {
        if (!ds8) return DSERR_DS8_REQUIRED;
        if ((uint64_t)d.dwBufferBytes * 1000 < (uint64_t)w->nAvgBytesPerSec * 150 /* DSBSIZE_FX_MIN ms */) return DSERR_BUFFERTOOSMALL;
    }
    normalize_format(wf_copy);
    HRESULT ok = DS_OK_;
    if ((fl & DSBCAPS_CTRL3D) && d.dwSize == sizeof(DSBUFFERDESC) &&
        (d.guid3DAlgorithm == DS3DALG_HRTF_FULL || d.guid3DAlgorithm == DS3DALG_HRTF_LIGHT))
        ok = DS_NO_VIRTUALIZATION;   /* the HRTF algorithms are gone since Vista: plain panning instead */
    DWORD len = (d.dwBufferBytes + f.block - 1) / f.block * f.block;
    BYTE *mem = (BYTE *)calloc(1, len);
    if (!mem) return DSERR_OUTOFMEMORY;
    if (f.kind == K_U8) memset(mem, 0x80, len);
    Shared *sh = new (std::nothrow) Shared();
    if (!sh) { free(mem); return DSERR_OUTOFMEMORY; }
    Buffer *b = new (std::nothrow) Buffer(dev, false);
    if (!b) { delete sh; free(mem); return DSERR_OUTOFMEMORY; }
    b->data = sh;
    b->data->mem = mem;
    b->data->len = len;
    b->flags = fl;
    b->wfx = std::move(wf_copy);
    b->fmt = f;
    b->freq = f.rate;
    bool oom = false;
    {
        DsGuard l(dev->lock);
        if (!tt::try_vec_grow(dev->buffers, dev->buffers.size() + 1)) {
            oom = true;
        } else {
            b->lost = dev->level == DSSCL_WRITEPRIMARY;
            b->recalc();
            dev->buffers.push_back(b);
        }
    }
    if (oom) { delete b; return DSERR_OUTOFMEMORY; }
    IDirectSoundBuffer *iface = b;
    if (!tt_poke_copy(out, &iface, sizeof iface)) {
        b->Release();
        return DSERR_INVALIDPARAM;
    }
    return ok;
}

HRESULT WINAPI DSound::DuplicateSoundBuffer(IDirectSoundBuffer *src, IDirectSoundBuffer **out)
{
    ds_drain_retired_mta_cookies();
    if (!dev) return DSERR_UNINITIALIZED;
    if (!src || !out) return DSERR_INVALIDPARAM;
    IDirectSoundBuffer *null_out = nullptr;
    if (!tt_poke_copy(out, &null_out, sizeof null_out)) return DSERR_INVALIDPARAM;
    Buffer *b = nullptr;
    bool wfx_oom = false;
    {
        DsGuard l(dev->lock);
        Buffer *s = nullptr;
        for (Buffer *x : dev->buffers) if (static_cast<IDirectSoundBuffer *>(x) == src) s = x;
        if (!s) return DSERR_INVALIDCALL;   /* the primary buffer, or a buffer of another device */
        if (s->flags & DSBCAPS_CTRLFX) return DSERR_INVALIDCALL;
        if (!tt::try_vec_grow(dev->buffers, dev->buffers.size() + 1)) return DSERR_OUTOFMEMORY;
        b = new (std::nothrow) Buffer(dev, false);
        if (!b) return DSERR_OUTOFMEMORY;
        if (!tt::try_vec_grow(b->wfx, s->wfx.size())) {
            wfx_oom = true;
        } else {
            b->data = s->data;
            __atomic_add_fetch(&s->data->refs, 1, __ATOMIC_ACQ_REL);
            b->flags = s->flags;
            b->wfx = s->wfx;
            b->fmt = s->fmt;
            b->freq = s->freq;
            b->vol = s->vol;
            b->pan = s->pan;
            b->cur3d = s->cur3d;
            b->pend3d = s->pend3d;
            b->dirty3d = s->dirty3d;
            b->lost = s->lost;
            b->recalc();
            dev->buffers.push_back(b);
        }
    }
    if (wfx_oom) { delete b; return DSERR_OUTOFMEMORY; }
    IDirectSoundBuffer *iface = b;
    if (!tt_poke_copy(out, &iface, sizeof iface)) {
        b->Release();
        return DSERR_INVALIDPARAM;
    }
    return DS_OK_;
}

HRESULT WINAPI DSound::SetCooperativeLevel(HWND hwnd, DWORD level)
{
    (void)hwnd;
    ds_drain_retired_mta_cookies();
    if (!dev) return DSERR_UNINITIALIZED;
    if (level < DSSCL_NORMAL || level > DSSCL_WRITEPRIMARY) return DSERR_INVALIDPARAM;
    DsGuard l(dev->lock);
    if (level == DSSCL_WRITEPRIMARY && dev->level != DSSCL_WRITEPRIMARY) {
        /* the application takes over the primary buffer: secondary buffers stop and are lost */
        for (Buffer *b : dev->buffers) { b->stop_locked(false); b->lost = true; }
        if (dev->primary) {
            dev->primary->playing = false;
            memset(dev->primary->data->mem, dev->primary->fmt.kind == K_U8 ? 0x80 : 0, dev->primary->data->len);
            dev->primary->pos = 0;
        }
    } else if (level != DSSCL_WRITEPRIMARY && dev->level == DSSCL_WRITEPRIMARY && dev->primary) {
        dev->primary->playing = false;
        dev->primary->lost = true;   /* its memory is no longer the device's (Restore succeeds) */
    }
    dev->level = level;
    if (dev->npend) dev->flush_events();
    return DS_OK_;
}

/* ------------------------------------------------------------------ enumeration */


HRESULT enumerate(int flow, DSENUMCALLBACKW cb, void *ctx)
{
    ds_drain_retired_mta_cookies();
    if (!cb || !tt_code_callable((void *)cb)) return DSERR_INVALIDPARAM;
    IMMDeviceEnumerator_ *en = enumerator();
    if (!en) return DS_OK_;
    IMMDeviceCollection_ *c = nullptr;
    UINT n = 0;
    if (en->EnumAudioEndpoints(flow, 1 /* DEVICE_STATE_ACTIVE */, &c) != S_OK || c->GetCount(&n) != S_OK || !n) {
        if (c) c->Release();
        en->Release();
        return DS_OK_;
    }
    struct Dev { GUID guid; WCHAR *name, *id; };
    struct EnumState {
        std::vector<Dev> list;
        GUID *g_guid = nullptr;
        WCHAR *g_primary = nullptr;
        WCHAR *g_empty = nullptr;
        void drain_list() {
            while (!list.empty()) {
                Dev &e = list.back();
                if (WCHAR *nm = e.name) {
                    e.name = nullptr;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    tt_CoTaskMemFree(nm);
                }
                if (WCHAR *id = e.id) {
                    e.id = nullptr;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    tt_CoTaskMemFree(id);
                }
                list.pop_back();
            }
        }
        ~EnumState() {
            tt_heap_free(g_guid);
            tt_heap_free(g_primary);
            tt_heap_free(g_empty);
        }
        static void free_state(void *p) {
            auto *s = static_cast<EnumState *>(p);
            if (!s) return;
            if (!tt_unwind_ending && !s->list.empty()) {
                tt::UnwindUndo retry(s, free_state);
                s->drain_list();
                retry.end();
            }
            delete s;
        }
    };
    auto *st = new (std::nothrow) EnumState();
    if (!st) { c->Release(); en->Release(); return DSERR_OUTOFMEMORY; }
    const WCHAR *primary_src = flow ? (const WCHAR *)u"Primary Sound Capture Driver" : (const WCHAR *)u"Primary Sound Driver";
    size_t primary_len = 0;
    while (primary_src[primary_len]) primary_len++;
    st->g_guid = (GUID *)tt_heap_alloc(sizeof(GUID), true);
    st->g_primary = (WCHAR *)tt_heap_alloc((primary_len + 1) * sizeof(WCHAR), false);
    st->g_empty = (WCHAR *)tt_heap_alloc(sizeof(WCHAR), true);
    if (!st->g_guid || !st->g_primary || !st->g_empty) {
        delete st; c->Release(); en->Release();
        return DSERR_OUTOFMEMORY;
    }
    memcpy(st->g_primary, primary_src, (primary_len + 1) * sizeof(WCHAR));
    IMMDevice_ *def = nullptr;
    GUID defguid = {};
    bool have_def = en->GetDefaultAudioEndpoint(flow, 1 /* eMultimedia */, &def) == S_OK && endpoint_guid(def, &defguid, nullptr);
    for (UINT i = 0; i < n; i++) {
        IMMDevice_ *d = nullptr;
        Dev e = {};
        if (c->Item(i, &d) != S_OK) continue;
        if (endpoint_guid(d, &e.guid, &e.name) && d->GetId(&e.id) == S_OK) {
            if (!tt::try_vec_grow(st->list, st->list.size() + 1u)) {
                tt_CoTaskMemFree(e.name);
                tt_CoTaskMemFree(e.id);
                d->Release();
                if (def) def->Release();
                c->Release();
                en->Release();
                st->drain_list();
                delete st;
                return DSERR_OUTOFMEMORY;
            }
            if (have_def && e.guid == defguid) st->list.insert(st->list.begin(), e);   /* the default device comes first */
            else st->list.push_back(e);
        } else tt_CoTaskMemFree(e.name);
        d->Release();
    }
    if (def) def->Release();
    c->Release();
    en->Release();
    tt::UnwindUndo undo(st, EnumState::free_state);
    bool is_internal = (cb == enum_a);
    BOOL go;
    if (is_internal) go = cb(nullptr, st->g_primary, st->g_empty, ctx);
    else { tt::AppCall app; go = cb(nullptr, st->g_primary, st->g_empty, ctx); }
    for (size_t i = 0; go && i < st->list.size(); i++) {
        Dev &e = st->list[i];
        *st->g_guid = e.guid;
        if (is_internal) go = cb(st->g_guid, e.name ? e.name : st->g_empty, e.id ? e.id : st->g_empty, ctx);
        else { tt::AppCall app; go = cb(st->g_guid, e.name ? e.name : st->g_empty, e.id ? e.id : st->g_empty, ctx); }
    }
    st->drain_list();
    undo.end();
    delete st;
    return DS_OK_;
}

BOOL WINAPI enum_a(GUID *guid, const WCHAR *desc, const WCHAR *module, void *ctx)
{
    EnumA *e = (EnumA *)ctx;
    char *d = (char *)tt_heap_alloc(512, true);
    char *m = (char *)tt_heap_alloc(512, true);
    if (!d || !m) { tt_heap_free(d); tt_heap_free(m); return FALSE; }
    tt::UnwindUndo du(d, tt_heap_free);
    tt::UnwindUndo mu(m, tt_heap_free);
    if (desc) {
        int n = k32().WideCharToMultiByte(0 /* CP_ACP */, 0, desc, -1, d, 511, nullptr, nullptr);
        if (n <= 0) d[511] = 0;
    }
    if (module) {
        int n = k32().WideCharToMultiByte(0 /* CP_ACP */, 0, module, -1, m, 511, nullptr, nullptr);
        if (n <= 0) m[511] = 0;
    }
    BOOL go;
    { tt::AppCall app; go = e->cb(guid, d, m, e->ctx); }
    mu.end();
    du.end();
    tt_heap_free(m);
    tt_heap_free(d);
    return go;
}

} // namespace tt_ds
