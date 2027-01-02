/*
 * Direct2D (d2d1.dll) on Direct3D 11 (DXVK). Design: docs/arch/graphics.md, "Direct2D".
 * Files: d2d1_internal.h (GUIDs, D3D11/DXGI and D2D interfaces, the factory, device and resource classes),
 * d2d1.cpp (their code, exports), d2d1_target.cpp (render targets and their interfaces), d2d1_list.cpp (command lists),
 * d2d1_geom.cpp (geometries, strokes, masks), d2d1_clip.cpp (boolean operations), d2d1_mesh.cpp,
 * d2d1_ink.cpp (ink, sprite batches, WIC image sources),
 * d2d1_effect.h, d2d1_effect.cpp (effects and their properties), d2d1_effect_render.cpp (drawing them).
 *
 * Every drawing call becomes one quad on the target's D3D11 device: geometry (shapes, paths,
 * strokes, glyph outlines) is flattened and rasterised on the CPU into an 8-bit coverage mask
 * (src/d2d1_geom.cpp) that the pixel shader multiplies with the brush (solid, linear or radial
 * gradient through a 256-texel ramp, bitmap); axis-aligned rectangles and bitmaps get their
 * coverage analytically in the shader. The shaders are precompiled DXBC (src/d2d1_shaders.h).
 * On an application's device (DXGI surface targets, ID2D1DeviceContext) the drawing runs in
 * Direct2D's own ID3DDeviceContextState, swapped in for the first draw and out at EndDraw/Flush,
 * so the application's pipeline state is untouched. HWND, DC and WIC targets render on a D3D11
 * device the factory creates (DXVK's d3d11.dll) and present (swap chain), blit (DIB) or copy
 * (IWICBitmap::Lock) at EndDraw.
 *
 * Text: DrawGlyphRun fills the glyph outlines DirectWrite gives (IDWriteFontFace::GetGlyphRunOutline);
 * DrawText/DrawTextLayout go through IDWriteTextLayout::Draw with Titania's text renderer. DirectWrite
 * is used through its COM interfaces only.
 *
 * Not yet: custom effects (ID2D1EffectImpl), printing, SVG glyphs, gradient meshes, DXGI and transformed image sources, colour glyphs
 * (their ID2D1DeviceContext2..6 methods say E_NOTIMPL).
 */
#include "d2d1_effect.h"
#define D2D_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#include "util/call_refs.h"
#include "util/guest_copy.h"
#include "util/nosuspend.h"
#include "util/plain_lock.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/guest_probe.h"
#include "util/host_io.h"
#include <unordered_map>
namespace d2d {

struct alignas(64) LiveShard {
    tt::FastRwLock lock;
    std::unordered_map<const void *, LiveEntry> map;
};
static LiveShard *s_live_shards = nullptr;
static WINAPI __attribute__((noinline, cold)) LiveShard *live_shards_init()
{
    LiveShard *shards = new (std::nothrow) LiveShard[64]();
    if (!shards) return nullptr;
    LiveShard *exp = nullptr;
    if (!__atomic_compare_exchange_n(&s_live_shards, &exp, shards, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        delete[] shards;
        return exp;
    }
    return shards;
}
static inline LiveShard *live_shard(const void *iface, bool create)
{
    LiveShard *shards = __atomic_load_n(&s_live_shards, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!shards, 0)) {
        if (!create) return nullptr;
        shards = live_shards_init();
        if (!shards) return nullptr;
    }
    uintptr_t h = (uintptr_t)iface >> 4;
    h ^= h >> 6;
    return &shards[h & 63];
}
void WINAPI live_reg(const void *iface, LiveEntry e)
{
    LiveShard *s = live_shard(iface, true);
    if (!s) return;
    tt::ScopedFastWrLock l(s->lock);
    auto it = s->map.find(iface);
    if (it != s->map.end()) { it->second = e; return; }
    if (!tt::try_hash_insert_probe(s->map)) return;
    s->map.emplace(iface, e);
}
void WINAPI live_unreg(const void *iface)
{
    LiveShard *s = live_shard(iface, false);
    if (!s) return;
    tt::ScopedFastWrLock l(s->lock);
    s->map.erase(iface);
}
tt::FiberVal<Factory *> t_flock_factory;
tt::FiberVal<QiScope *> t_qi_top;

void WINAPI __attribute__((noinline, cold)) qi_note_addref(void *iface)
{
    for (QiScope *s = t_qi_top.get(); s; s = s->prev)
        if (s->token == iface) s->net_refs++;
}
void WINAPI __attribute__((noinline, cold)) qi_note_release(void *iface)
{
    for (QiScope *s = t_qi_top.get(); s; s = s->prev)
        if (s->token == iface && --s->net_refs <= 0) {
            s->token = nullptr;
            s->released = iface;
        }
}
bool WINAPI TT_NOSP __attribute__((noinline)) d2d_peek_copy_ms(void *dst, const void *src, size_t n)
{
    return src && tt_peek_copy(dst, src, n);
}
bool WINAPI TT_NOSP __attribute__((noinline)) d2d_poke_copy_ms(void *dst, const void *src, size_t n)
{
    if (!n) return true;
    if (!dst) return false;
    uintptr_t a = (uintptr_t)dst;
    uintptr_t last = a + n - 1u;
    if (__builtin_expect(last < a || ((a ^ last) >> 12) != 0, 0)) {
        if (last < a) return false;
        uintptr_t p = a & ~(uintptr_t)4095u;
        uintptr_t end_p = last & ~(uintptr_t)4095u;
        for (;;) {
            if (!tt_touch_write_byte((void *)(p == (a & ~(uintptr_t)4095u) ? a : p))) return false;
            if (p == end_p) break;
            p += 4096u;
        }
    }
    return tt_poke_copy(dst, src, n);
}
bool WINAPI TT_NOSP __attribute__((noinline)) d2d_poke_ptr_ms(void *dst, void *val)
{
    return dst && tt_mem_writable(dst, sizeof(void *)) && tt_poke(reinterpret_cast<void **>(dst), val);
}
void WINAPI TT_NOSP __attribute__((noinline)) d2d_get_iface_ms(tt::IUnknown *obj, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return;
    if (obj) obj->AddRef();
    if (!tt_poke(out, static_cast<void *>(obj)) && obj) obj->Release();
}
HRESULT WINAPI TT_NOSP __attribute__((noinline)) d2d_qi_ms(tt::IUnknown *self, const GUID *piid, void **out,
                                                           const GUID *const *iids, size_t n_iids,
                                                           const GUID *qi_token_iid)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<void *>(nullptr))) return E_POINTER;
    GUID gval;
    if (!piid || !tt_peek_copy(&gval, piid, sizeof gval)) return E_POINTER;
    bool match = gval == IID_IUnknown;
    for (size_t i = 0; !match && i < n_iids; i++) match = (gval == *iids[i]);
    if (!match) return E_NOINTERFACE;
    self->AddRef();
    if (!tt_poke(out, static_cast<void *>(self))) { self->Release(); return E_POINTER; }
    if (QiScope *qs = t_qi_top.get(); __builtin_expect(qi_token_iid != nullptr && qs != nullptr, 0) && gval == *qi_token_iid) {
        qs->token = self;
        qs->net_refs = 1;
    }
    return S_OK;
}
static void WINAPI __attribute__((noinline, cold)) pin_release_deferred(Factory *ff, tt::IUnknown *u)
{
    if (u == static_cast<ID2D1Factory8 *>(ff)) {
        if (!ff->try_release_nonlast()) ff->self_drop_refs++;
        return;
    }
    if (tt::try_vec_grow(ff->dropped_faces, ff->dropped_faces.size() + 1)) {
        ff->dropped_faces.push_back(u);
        return;
    }
    ff->AddRef();
    {
        FUnlock unl(ff, /*defer_drain=*/true);
        tt::UnwindUndo ff_u(ff, [](void *q) { if (q && !tt_unwind_ending) static_cast<Factory *>(q)->Release(); });
        tt::UnwindUndo u_u(u, [](void *q) { if (q && !tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(q)); });
        unl.drain();
        u_u.end();
        u->Release();
        ff_u.end();
    }
    if (!ff->try_release_nonlast()) ff->self_drop_refs++;
}
void WINAPI TT_NOSP pin_release(tt::IUnknown *u)
{
    if (!u) return;
    if (Factory *ff = t_flock_factory.get(); __builtin_expect(ff != nullptr, 0)) {
        pin_release_deferred(ff, u);
        return;
    }
    u->Release();
}
bool WINAPI TT_NOSP live_pin_raw(const void *iface, ObjKind kind, LiveEntry *out)
{
    if (!iface) return false;
    LiveShard *s = live_shard(iface, false);
    if (__builtin_expect(!s, 0)) return false;
    tt::ScopedFastRdLock l(s->lock);
    auto it = s->map.find(iface);
    if (it == s->map.end() || it->second.kind != kind) return false;
    if (!it->second.try_ref(it->second.ref_obj)) return false;
    if (__builtin_expect(t_qi_top.get() != nullptr, 0)) qi_note_addref(const_cast<void *>(iface));
    *out = it->second;
    return true;
}
bool WINAPI TT_NOSP live_contains(const void *iface)
{
    if (!iface) return false;
    LiveShard *s = live_shard(iface, false);
    if (__builtin_expect(!s, 0)) return false;
    tt::ScopedFastRdLock l(s->lock);
    return s->map.count(iface) != 0;
}

/* Release drained guest font-face refs under UnwindUndo so an SEH unwind neither leaks the vector nor drops remaining refs. */
struct FaceDrain {
    std::vector<tt::IUnknown *> v;
    size_t i = 0;
};
static void face_drain_run(void *p)
{
    auto *dr = static_cast<FaceDrain *>(p);
    if (dr->i < dr->v.size()) {
        tt::UnwindUndo u(dr, face_drain_run);
        while (dr->i < dr->v.size()) {
            tt::IUnknown *f = dr->v[dr->i++];
            tt::com_release_safe(f);
        }
        u.end();
    }
    delete dr;
}
void __attribute__((noinline, cold)) release_dropped_faces(std::vector<tt::IUnknown *> &src)
{
    auto *d = new (std::nothrow) FaceDrain();
    if (!d) {
        for (size_t i = 0; i < src.size(); i++) tt::com_release_safe(src[i]);
        std::vector<tt::IUnknown *>().swap(src);
        return;
    }
    d->v.swap(src);
    face_drain_run(d);
}
void WINAPI __attribute__((noinline)) FUnlock::unlock_mt(bool defer_drain)
{
    if (t_flock_factory.get() != f) { f = nullptr; return; }
    prev_f = nullptr;
    saved_prev_flock = nullptr;
    saved_depth = 0;
    mask = 0;
    new (saved_nested_raw.buf) NestedVec();
    new (pending_drop_raw.buf) DropVec();
    {
        tt::NoStop ns;
        static_assert(sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e <= 32);
        unsigned lim = std::min(tt_unwind_locks.n, (unsigned)(sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e));
        for (unsigned i = 0; i < lim; i++)
            if (tt_unwind_locks.e[i].obj == f) { tt_unwind_locks.e[i].obj = nullptr; mask |= 1u << i; }
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        prev_f = t_flock_factory.get();
        saved_prev_flock = f->prev_flock;
        f->prev_flock = nullptr;
        saved_nested().swap(f->nested_prev);
        saved_depth = f->flock_depth;
        f->flock_depth = 0;
        t_flock_factory.set(nullptr);
        if (saved_depth && !f->dropped_faces.empty()) pending_drop().swap(f->dropped_faces);
        for (uint32_t k = 0; k < saved_depth; k++) f->lock.unlock();
    }
    if (!defer_drain) drain_mt();
}
void WINAPI __attribute__((noinline)) FUnlock::drain_mt()
{
    auto &pd = pending_drop();
    if (__builtin_expect(!pd.empty(), 0)) release_dropped_faces(pd);
}
void WINAPI __attribute__((noinline)) FUnlock::relock_mt()
{
    drain_mt();
    auto finish = [&]() {
        for (uint32_t k = 1; k < saved_depth; k++) f->lock.try_lock();
        f->flock_depth = saved_depth;
        f->prev_flock = saved_prev_flock;
        f->nested_prev.swap(saved_nested());
        t_flock_factory.set(prev_f);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        for (uint32_t m = mask; m; m &= m - 1) tt_unwind_locks.e[__builtin_ctz(m)].obj = f;
    };
    if (saved_depth) {
        {
            tt::NoStop ns;
            if (f->lock.try_lock()) { finish(); goto done; }
        }
        tt::may_end();
        for (;;) {
            tt::NoStop ns;
            if (f->lock.wait()) { finish(); goto done; }
        }
    } else {
        tt::NoStop ns;
        finish();
    }
done:
    pending_drop().~DropVec();
    saved_nested().~NestedVec();
    f = nullptr;
}
static void WINAPI __attribute__((noinline, cold)) flock_push_nested_ms(Factory *f, Factory *prev)
{
    if (tt::try_vec_grow(f->nested_prev, f->nested_prev.size() + 1))
        f->nested_prev.push_back({ f->flock_depth, prev });
}
static void flock_unwind_drop(void *p)
{
    if (p) {
        Factory *ff = (Factory *)p;
        std::vector<tt::IUnknown *> v;
        uint32_t sd = 0;
        if (!--ff->flock_depth) {
            if (t_flock_factory.get() == ff) t_flock_factory.set(ff->prev_flock);
            ff->prev_flock = nullptr;
            if (!tt_unwind_ending && !ff->nested_prev.empty()) ff->nested_prev.clear();
            if (!tt_unwind_ending && !ff->dropped_faces.empty()) v.swap(ff->dropped_faces);
            if (!tt_unwind_ending && ff->self_drop_refs) { sd = ff->self_drop_refs; ff->self_drop_refs = 0; }
        } else if (!tt_unwind_ending && !ff->nested_prev.empty() && ff->nested_prev.back().first == ff->flock_depth) {
            t_flock_factory.set(ff->nested_prev.back().second);
            ff->nested_prev.pop_back();
        }
        ff->lock.unlock();
        if (sd > 1) __atomic_sub_fetch(&ff->own_refs_, (LONG)(sd - 1), __ATOMIC_ACQ_REL);
        if (!v.empty()) {
            tt::UnwindUndo f_u(sd ? ff : nullptr, [](void *q) { if (q && !tt_unwind_ending) static_cast<Factory *>(q)->Release(); });
            release_dropped_faces(v);
            f_u.end();
        }
        if (sd) ff->Release();
    }
}
static inline __attribute__((always_inline)) unsigned flock_publish(Factory *f, uintptr_t fp)
{
    Factory *prev = t_flock_factory.get();
    if (f->flock_depth == 0) {
        f->prev_flock = prev;
        if (__builtin_expect(!f->nested_prev.empty(), 0)) f->nested_prev.clear();
    } else if (__builtin_expect(prev != f, 0)) {
        flock_push_nested_ms(f, prev);
    }
    f->flock_depth++;
    t_flock_factory.set(f);
    unsigned n = tt_unwind_locks.n;
    if (__builtin_expect(n < sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e, 1)) {
        tt_unwind_locks.e[n] = { fp, f, flock_unwind_drop, ++tt_unwind_seq };
        tt_unwind_locks.n = n + 1;
    }
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    return n;
}
unsigned WINAPI TT_NOSP __attribute__((noinline)) flock_enter_ms(Factory *f, uintptr_t fp)
{
    {
        tt::NoStop ns;
        if (__builtin_expect(f->lock.try_lock(), 1)) return flock_publish(f, fp);
    }
    tt::may_end();
    for (;;) {
        tt::NoStop ns;
        if (f->lock.wait()) return flock_publish(f, fp);
    }
}
static void WINAPI __attribute__((noinline, cold)) flock_leave_drain_ms(Factory *f, unsigned at)
{
    std::vector<tt::IUnknown *> v;
    uint32_t sd = 0;
    {
        tt::NoStop ns;
        if (!--f->flock_depth) {
            t_flock_factory.set(f->prev_flock);
            f->prev_flock = nullptr;
            if (!f->nested_prev.empty()) f->nested_prev.clear();
            v.swap(f->dropped_faces);
            sd = f->self_drop_refs;
            f->self_drop_refs = 0;
        }
        f->lock.unlock();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (at < tt_unwind_locks.n) tt_unwind_locks.n = at;
    }
    if (sd > 1) __atomic_sub_fetch(&f->own_refs_, (LONG)(sd - 1), __ATOMIC_ACQ_REL);
    if (!v.empty()) {
        tt::UnwindUndo f_u(sd ? f : nullptr, [](void *q) { if (q && !tt_unwind_ending) static_cast<Factory *>(q)->Release(); });
        release_dropped_faces(v);
        f_u.end();
    }
    if (sd) f->Release();
}
static void WINAPI __attribute__((noinline, cold)) flock_pop_nested_ms(Factory *f)
{
    if (!f->nested_prev.empty() && f->nested_prev.back().first == f->flock_depth) {
        t_flock_factory.set(f->nested_prev.back().second);
        f->nested_prev.pop_back();
    }
}
void WINAPI TT_NOSP __attribute__((noinline)) flock_leave_ms(Factory *f, unsigned at)
{
    if (__builtin_expect(f->flock_depth == 1 && (!f->dropped_faces.empty() || f->self_drop_refs != 0), 0)) {
        flock_leave_drain_ms(f, at);
        return;
    }
    tt::NoStop ns;
    if (!--f->flock_depth) {
        t_flock_factory.set(f->prev_flock);
        f->prev_flock = nullptr;
        if (__builtin_expect(!f->nested_prev.empty(), 0)) f->nested_prev.clear();
    } else if (__builtin_expect(!f->nested_prev.empty(), 0)) {
        flock_pop_nested_ms(f);
    }
    f->lock.unlock();
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (at < tt_unwind_locks.n) tt_unwind_locks.n = at;
}
/* ---- the factory ---- */
void WINAPI TT_NOSP factory_addref(Factory *f) { f->AddRef(); }
void WINAPI TT_NOSP factory_release(Factory *f) { f->Release(); }
ID2D1Factory *WINAPI TT_NOSP factory_iface(Factory *f) { return f; }

static HRESULT WINAPI __attribute__((noinline, cold)) factory_qi_multithread_ms(Factory *f, void **out)
{
    auto *mt = new (std::nothrow) Multithread(f);
    if (!mt) return E_OUTOFMEMORY;
    void *p = static_cast<ID2D1Multithread *>(mt);
    if (!d2d_poke_ptr_ms(out, p)) { mt->Release(); return E_POINTER; }
    return S_OK;
}
HRESULT WINAPI TT_NOSP Factory::QueryInterface(const GUID &iid, void **out)
{
    if (!d2d_poke_ptr_ms(out, nullptr)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    GUID g;
    if (!piid || !tt_peek_copy(&g, piid, sizeof g)) return E_POINTER;
    if (__builtin_expect(g == IID_ID2D1Multithread, 0))
        return factory_qi_multithread_ms(this, out);
    static constexpr const GUID *const k_iids[] = {
        &IID_ID2D1Factory, &IID_ID2D1Factory1, &IID_ID2D1Factory2, &IID_ID2D1Factory3, &IID_ID2D1Factory4,
        &IID_ID2D1Factory5, &IID_ID2D1Factory6, &IID_ID2D1Factory7, &IID_ID2D1Factory8
    };
    return d2d_qi_ms(static_cast<ID2D1Factory8 *>(this), &g, out, k_iids, sizeof(k_iids) / sizeof(k_iids[0]));
}
HRESULT WINAPI TT_NOSP Multithread::QueryInterface(const GUID &iid, void **out) { return f->QueryInterface(iid, out); }

UINT system_dpi()
{
    typedef UINT (WINAPI *fn_t)(void);
    fn_t fn = D2D_API("user32", "GetDpiForSystem", fn_t);
    UINT d = fn ? fn() : 96;
    return d ? d : 96;
}
void WINAPI Factory::GetDesktopDpi(FLOAT *x, FLOAT *y)
{
    UINT d = system_dpi();
    if (x && tt_mem_writable(x, sizeof(*x))) tt_poke(x, (float)d);
    if (y && tt_mem_writable(y, sizeof(*y))) tt_poke(y, (float)d);
}

/* DXVK's d3d11.dll (as d3d10.cpp finds d3d10core) */
static void *native_proc(const char *dll, const char *fn)
{
    DWORD err;
    tt_module *m = tt_load_library(dll, &err);
    if (m) {
        ::tt_process_attach_module(m);
        if (m->init_failed) { tt_free_library((HMODULE)m->base); m = nullptr; }
    }
    void *p = m ? tt_get_proc_address(m, fn, 0) : nullptr;
    if (!p) TT_FIXME("d2d1: %s!%s not available: put DXVK's %s next to the program or in TITANIA_DLL_PATH\n", dll, fn, dll);
    return p;
}
struct InternalD3dSlot {
    void *dev;
    uint32_t holders;
};
static pthread_mutex_t g_internal_d3d_mu = PTHREAD_MUTEX_INITIALIZER;
static InternalD3dSlot *g_internal_d3d = nullptr;
static tt::CallMutex g_internal_ctx_mu;
static void d2d_ctx_unlock_cb(void *p) { (p ? static_cast<tt::CallMutex *>(p) : &g_internal_ctx_mu)->unlock(); }
void d2d_ctx_lock_enter(tt::CallMutex *mu, uintptr_t fp, unsigned *at_out)
{
    tt::CallMutex *m = mu ? mu : &g_internal_ctx_mu;
    auto publish = [&]() {
        unsigned n = tt_unwind_locks.n;
        *at_out = n;
        if (n < sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e) {
            tt_unwind_locks.e[n] = { fp, mu, d2d_ctx_unlock_cb, ++tt_unwind_seq };
            tt_unwind_locks.n = n + 1;
        }
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
    };
    {
        tt::NoStop ns;
        if (m->try_lock()) { publish(); return; }
    }
    tt::may_end();
    for (;;) {
        tt::NoStop ns;
        if (m->wait()) { publish(); return; }
    }
}
void d2d_ctx_lock_leave(tt::CallMutex *mu, unsigned at)
{
    tt::NoStop ns;
    (mu ? mu : &g_internal_ctx_mu)->unlock();
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (at < tt_unwind_locks.n) tt_unwind_locks.n = at;
}

static void internal_d3d_detach(InternalD3dSlot *slot, bool removed)
{
    if (!slot) return;
    InternalD3dSlot *drop = nullptr;
    {
        tt::SysvScopedLock l(g_internal_d3d_mu);
        if (removed && slot == g_internal_d3d) g_internal_d3d = nullptr;
        if (--slot->holders == 0) {
            if (slot == g_internal_d3d) g_internal_d3d = nullptr;
            drop = slot;
        }
    }
    if (drop) {
        d3d::release(drop->dev);
        delete drop;
    }
}

[[gnu::noinline, gnu::cold]] void Factory::destroy(void *p)
{
    auto *self = static_cast<Factory *>(p);
    if (!self || tt_unwind_ending) return;
    if (self->custom_effects || !self->effect_props.empty() || !self->dropped_faces.empty() || self->d3d_slot) {
        tt::UnwindUndo retry(self, destroy);
        if (void *ce = self->custom_effects) {
            self->custom_effects = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            custom_effects_destroy(ce);
        }
        while (!self->effect_props.empty()) {
            tt::IUnknown *ep = self->effect_props.back();
            self->effect_props.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            d3d::release(ep);
        }
        while (!self->dropped_faces.empty()) {
            tt::IUnknown *df = self->dropped_faces.back();
            self->dropped_faces.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(df);
        }
        if (InternalD3dSlot *slot = self->d3d_slot) {
            self->d3d_slot = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            internal_d3d_detach(slot, false);
        }
        retry.end();
    }
    delete self;
}

Factory::~Factory() = default;

static void internal_d3d_detach_keep(void *p) { internal_d3d_detach(static_cast<InternalD3dSlot *>(p), false); }

HRESULT Factory::internal_device(void **out)
{
    tt::SelfPin<ID2D1Factory1> self_pin(static_cast<ID2D1Factory1 *>(this));
    InternalD3dSlot *cur = nullptr;
    {
        FLock l(this);
        if (d3d_slot) {
            tt::SysvScopedLock gl(g_internal_d3d_mu);
            cur = d3d_slot;
            cur->holders++;
        }
    }
    if (cur) {
        tt::UnwindUndo cur_u(cur, internal_d3d_detach_keep);
        if (d3d::removed_reason(cur->dev) == S_OK) {
            d3d::addref(cur->dev);
            *out = cur->dev;
            cur_u.end();
            internal_d3d_detach(cur, false);
            return S_OK;
        }
        InternalD3dSlot *stale = nullptr;
        {
            FLock l(this);
            if (d3d_slot == cur) { stale = d3d_slot; d3d_slot = nullptr; }
        }
        cur_u.end();
        if (stale) internal_d3d_detach(stale, true);
        internal_d3d_detach(cur, true);
    }

    /* Share one process-wide refcounted internal D3D11 device across factories while alive so
     * parallel DC/HWND/WIC render targets do not multiply Vulkan/DXVK instances on 32-bit. */
    InternalD3dSlot *cand = nullptr;
    {
        tt::SysvScopedLock l(g_internal_d3d_mu);
        if (g_internal_d3d) {
            cand = g_internal_d3d;
            cand->holders++;
        }
    }
    tt::UnwindUndo cand_u(cand, internal_d3d_detach_keep);
    if (cand && d3d::removed_reason(cand->dev) != S_OK) {
        cand_u.held(nullptr);
        internal_d3d_detach(cand, true);
        cand = nullptr;
    }
    if (!cand) {
        /* Load d3d11.dll and create the D3D11 device outside FLock to avoid AB/BA with tt_loader_lock. */
        typedef HRESULT (WINAPI *create_t)(void *, UINT, HMODULE, UINT, const UINT *, UINT, UINT, void **, UINT *, void **);
        auto create = (create_t)native_proc("d3d11.dll", "D3D11CreateDevice");
        if (!create) return D2DERR_NO_HARDWARE_DEVICE;
        static const UINT levels[] = { 0xb000, 0xa100, 0xa000 };
        UINT fl = 0;
        void *fresh = nullptr;
        HRESULT hr;
        {
            tt::AppCall ac;
            hr = create(nullptr, 1 /* HARDWARE */, nullptr, 0x20 /* BGRA_SUPPORT */, levels, 3, 7, &fresh, &fl, nullptr);
        }
        if (FAILED(hr) || !fresh) return FAILED(hr) ? hr : E_FAIL;
        tt::UnwindUndo fresh_u(fresh, d3d::rel_unwind);
        /* Enable D3D11 multithread protection so concurrent IDXGISwapChain::Present/ResizeBuffers
         * across factories sharing this internal device safely synchronize with Device::ctx calls. */
        static const GUID IID_ID3D10Multithread_ = { 0x9b7e4e00, 0x342c, 0x4106, { 0xa1, 0x9f, 0x4f, 0x27, 0x04, 0xf6, 0x89, 0xf0 } };
        void *mt = nullptr;
        if (SUCCEEDED(d3d::qi(fresh, IID_ID3D10Multithread_, &mt)) && mt) {
            tt::UnwindUndo mt_u(mt, d3d::rel_unwind);
            d3d::call<BOOL>(mt, 5, (BOOL)TRUE);
            mt_u.end();
            d3d::release(mt);
        }
        auto *ns = new (std::nothrow) InternalD3dSlot{ fresh, 1 };
        if (!ns) { fresh_u.end(); d3d::release(fresh); return E_OUTOFMEMORY; }
        void *loser = nullptr;
        {
            tt::SysvScopedLock l(g_internal_d3d_mu);
            if (g_internal_d3d) {
                cand = g_internal_d3d;
                cand->holders++;
                loser = fresh;
            } else {
                g_internal_d3d = ns;
                cand = ns;
                ns = nullptr;
            }
        }
        fresh_u.end();
        cand_u.held(cand);
        if (ns) delete ns;
        if (loser) d3d::release(loser);
    }
    InternalD3dSlot *use = nullptr;
    InternalD3dSlot *drop_cand = nullptr;
    {
        FLock l(this);
        if (d3d_slot) {
            tt::SysvScopedLock gl(g_internal_d3d_mu);
            use = d3d_slot;
            use->holders++;
            drop_cand = cand;
        } else {
            d3d_slot = cand;
            tt::SysvScopedLock gl(g_internal_d3d_mu);
            use = cand;
            use->holders++;   /* temporary pin for off-lock AddRef below */
        }
    }
    cand_u.end();
    tt::UnwindUndo use_u(use, internal_d3d_detach_keep);
    tt::UnwindUndo drop_u(drop_cand, internal_d3d_detach_keep);
    d3d::addref(use->dev);
    *out = use->dev;
    drop_u.end();
    use_u.end();
    internal_d3d_detach(use, false);
    if (drop_cand) internal_d3d_detach(drop_cand, false);
    return S_OK;
}

/* ---- the device: Direct2D's pipeline objects on one D3D11 device ---- */
HRESULT Device::init(void *d3d_dev)
{
    dev = d3d_dev;
    d3d::addref(dev);
    ctx = d3d::immediate_context(dev);
    if (!ctx) return E_FAIL;
    HRESULT hr = d3d::create_vs(dev, d2d1_vs, sizeof d2d1_vs, &vs);
    if (SUCCEEDED(hr)) hr = d3d::create_ps(dev, d2d1_ps, sizeof d2d1_ps, &ps);
    if (FAILED(hr)) return hr;
    d3d::BUFFER_DESC bd = { sizeof(Params), d3d::USAGE_DYNAMIC, d3d::BIND_CONSTANT_BUFFER, d3d::CPU_WRITE, 0, 0 };
    if (FAILED(hr = d3d::create_buffer(dev, &bd, &cb))) return hr;
    d3d::RASTERIZER_DESC rd = { 3 /* SOLID */, 1 /* CULL_NONE */, FALSE, 0, 0, 0, TRUE, TRUE, FALSE, FALSE };
    if (FAILED(hr = d3d::create_rs(dev, &rd, &rs))) return hr;
    enum { ZERO = 1, ONE = 2, INV_SRC_ALPHA = 6, ADD = 1, MIN = 4, MAX = 5 };
    static const UINT modes[5][3] = { { ONE, INV_SRC_ALPHA, ADD }, { ONE, ZERO, ADD }, { ONE, ONE, MIN }, { ONE, ONE, ADD }, { ONE, ONE, MAX } };
    for (int i = 0; i < 5; i++) {
        d3d::BLEND_DESC b = {};
        b.RenderTarget[0] = { i != 1, modes[i][0], modes[i][1], modes[i][2], modes[i][0], modes[i][1], modes[i][2], 0xf };
        if (FAILED(hr = d3d::create_blend(dev, &b, &blend[i]))) return hr;
    }
    d3d::TEX2D_DESC td = { MASK_SIZE, MASK_SIZE, 1, 1, DXGI_FORMAT_R8_UNORM_, 1, 0, d3d::USAGE_DEFAULT, d3d::BIND_SHADER_RESOURCE, 0, 0 };
    if (FAILED(hr = d3d::create_tex2d(dev, &td, nullptr, &mask))) return hr;
    if (FAILED(hr = d3d::create_srv(dev, mask, &mask_srv))) return hr;
    td.Width = td.Height = ATLAS_SIZE;
    if (FAILED(hr = d3d::create_tex2d(dev, &td, nullptr, &atlas))) return hr;
    if (FAILED(hr = d3d::create_srv(dev, atlas, &atlas_srv))) return hr;
    d3d::BUFFER_DESC gd = { GLYPH_BATCH * 32, d3d::USAGE_DYNAMIC, d3d::BIND_SHADER_RESOURCE, d3d::CPU_WRITE, 0, 0 };
    if (FAILED(hr = d3d::create_buffer(dev, &gd, &gbuf))) return hr;
    d3d::SRV_DESC sd = { 2 /* R32G32B32A32_FLOAT */, 1 /* BUFFER */, { 0, GLYPH_BATCH * 2, 0, 0 } };
    if (FAILED(hr = d3d::create_srv_desc(dev, gbuf, &sd, &gbuf_srv))) return hr;
    if (!own) {
        /* Direct2D's own pipeline state on the application's device */
        void *dev1 = nullptr;
        if (SUCCEEDED(d3d::qi(dev, IID_ID3D11Device1_, &dev1)) && dev1) {
            tt::UnwindUndo dev1_u(dev1, d3d::rel_unwind);
            if (SUCCEEDED(d3d::qi(ctx, IID_ID3D11DeviceContext1_, &ctx1)) && ctx1 && FAILED(d3d::create_state(dev1, d3d::feature_level(dev), &state)))
                state = nullptr;
            dev1_u.end();
            d3d::release(dev1);
        }
        if (!state) TT_FIXME("d2d1: no ID3DDeviceContextState: Direct2D changes the application's D3D11 state\n");
    }
    return S_OK;
}
void Device::setup_pipeline()
{
    /* D2D's own state object keeps the pipeline between batches; anywhere else it is bound for
     * every batch (a few calls), whatever else used the context in between */
    if (__atomic_load_n(&pipeline_set, __ATOMIC_ACQUIRE)) return;
    void *c = ctx;
    d3d::ia_topology(c, 5 /* TRIANGLESTRIP */);
    d3d::ia_layout(c);
    d3d::vs_shader(c, vs);
    d3d::ps_shader(c, ps);
    d3d::gs_shader(c);
    if (d3d::feature_level(dev) >= 0xb000) { d3d::hs_shader(c); d3d::ds_shader(c); }
    d3d::vs_cb(c, cb);
    d3d::ps_cb(c, cb);
    d3d::rs_state(c, rs);
    d3d::om_ds(c);
    if (state) __atomic_store_n(&pipeline_set, true, __ATOMIC_RELEASE);
}
/* the shader for draws with an opacity brush and its constants, on first use */
bool Device::opacity_pipeline()
{
    if (ps_op && cb_op) return true;
    bool need_ps = !ps_op, need_cb = !cb_op;
    void *nps = nullptr, *ncb = nullptr;
    AddRef();
    {
        FUnlock unl(factory, /*defer_drain=*/true);
        tt::UnwindUndo self_u(static_cast<ID2D1Device7 *>(this),
                              [](void *p) { if (p && !tt_unwind_ending) static_cast<ID2D1Device7 *>(p)->Release(); });
        tt::UnwindUndo ps_u(nullptr, d3d::rel_unwind), cb_u(nullptr, d3d::rel_unwind);
        unl.drain();
        if (need_ps) {
            if (SUCCEEDED(d3d::create_ps(dev, d2d1_ps_op, sizeof d2d1_ps_op, &nps)) && nps) ps_u.held(nps);
            else nps = nullptr;
        }
        if (need_cb) {
            d3d::BUFFER_DESC bd = { sizeof(Params), d3d::USAGE_DYNAMIC, d3d::BIND_CONSTANT_BUFFER, d3d::CPU_WRITE, 0, 0 };
            if (SUCCEEDED(d3d::create_buffer(dev, &bd, &ncb)) && ncb) cb_u.held(ncb);
            else ncb = nullptr;
        }
        cb_u.end();
        ps_u.end();
        self_u.end();
    }
    void *drop_ps = nullptr, *drop_cb = nullptr;
    if (nps) { if (!ps_op) ps_op = nps; else drop_ps = nps; }
    if (ncb) { if (!cb_op) cb_op = ncb; else drop_cb = ncb; }
    if (drop_ps || drop_cb) {
        size_t cnt = (drop_ps ? 1u : 0u) + (drop_cb ? 1u : 0u);
        Factory *fl = t_flock_factory.get();
        if (fl && tt::try_vec_grow(fl->dropped_faces, fl->dropped_faces.size() + cnt)) {
            if (drop_ps) fl->dropped_faces.push_back(static_cast<tt::IUnknown *>(drop_ps));
            if (drop_cb) fl->dropped_faces.push_back(static_cast<tt::IUnknown *>(drop_cb));
        } else {
            FUnlock unl(fl, /*defer_drain=*/true);
            tt::UnwindUndo self_u(static_cast<ID2D1Device7 *>(this),
                                  [](void *p) { if (p && !tt_unwind_ending) static_cast<ID2D1Device7 *>(p)->Release(); });
            tt::UnwindUndo ps_ru(drop_ps, d3d::rel_unwind), cb_ru(drop_cb, d3d::rel_unwind);
            unl.drain();
            ps_ru.end();
            if (drop_ps) d3d::release(drop_ps);
            cb_ru.end();
            if (drop_cb) d3d::release(drop_cb);
            self_u.end();
        }
    }
    bool ok = ps_op && cb_op;
    pin_release(static_cast<ID2D1Device7 *>(this));
    return ok;
}
/* the blend state of a composite mode (premultiplied source and destination); plain source over on failure */
UINT Device::composite_blend(UINT32 mode)
{
    enum { ZERO = 1, ONE = 2, SRC_A = 5, INV_SRC_A = 6, DST_A = 7, INV_DST_A = 8, INV_DST_COLOR = 10 };
    static const UINT f[13][2] = { { ONE, INV_SRC_A }, { INV_DST_A, ONE }, { DST_A, ZERO }, { ZERO, SRC_A }, { INV_DST_A, ZERO }, { ZERO, INV_SRC_A },
        { DST_A, INV_SRC_A }, { INV_DST_A, SRC_A }, { INV_DST_A, INV_SRC_A }, { ONE, ONE }, { ONE, ZERO }, { ONE, ZERO }, { INV_DST_COLOR, INV_SRC_A } };
    if (mode == 0 || mode >= 13) return 0;
    if (blend[5 + mode]) return 5 + mode;
    bool invert_mode = mode == D2D1_COMPOSITE_MODE_MASK_INVERT;   /* changes colours only */
    d3d::BLEND_DESC b = {};
    b.RenderTarget[0] = { TRUE, f[mode][0], f[mode][1], 1 /* ADD */, invert_mode ? (UINT)ZERO : f[mode][0], invert_mode ? (UINT)ONE : f[mode][1], 1, 0xf };
    void *nb = nullptr;
    AddRef();
    {
        FUnlock unl(factory, /*defer_drain=*/true);
        tt::UnwindUndo self_u(static_cast<ID2D1Device7 *>(this),
                              [](void *p) { if (p && !tt_unwind_ending) static_cast<ID2D1Device7 *>(p)->Release(); });
        unl.drain();
        if (FAILED(d3d::create_blend(dev, &b, &nb))) nb = nullptr;
        self_u.end();
    }
    if (nb) {
        if (!blend[5 + mode]) blend[5 + mode] = nb;
        else {
            Factory *fl = t_flock_factory.get();
            if (fl && tt::try_vec_grow(fl->dropped_faces, fl->dropped_faces.size() + 1u)) {
                fl->dropped_faces.push_back(static_cast<tt::IUnknown *>(nb));
            } else {
                FUnlock unl(fl, /*defer_drain=*/true);
                tt::UnwindUndo self_u(static_cast<ID2D1Device7 *>(this),
                                      [](void *p) { if (p && !tt_unwind_ending) static_cast<ID2D1Device7 *>(p)->Release(); });
                tt::UnwindUndo nb_u(nb, d3d::rel_unwind);
                unl.drain();
                nb_u.end();
                d3d::release(nb);
                self_u.end();
            }
        }
    }
    UINT res = blend[5 + mode] ? (5 + mode) : 0;
    pin_release(static_cast<ID2D1Device7 *>(this));
    return res;
}
struct SubmitBatch {
    SubmitBatch *next = nullptr;
    Device *dev = nullptr;
    std::vector<Device::Cmd> cmds;
    std::vector<uint8_t> data;
    std::vector<tt::IUnknown *> owners;
    std::vector<void *> retire;
    void *blends[5 + 13] = {};
    void *prev_state = nullptr;
    void *mapped_res = nullptr;
    bool state_swapped = false;
    bool counted = false;
    size_t owner_i = 0;
    size_t retire_i = 0;
};
static void submit_batch_retire_at_end(void *p);
static void submit_batch_cleanup(void *p);
static void submit_batch_cleanup_handoff(SubmitBatch *b, tt::UnwindUndo *outer_end, tt::UnwindUndo *outer_undo)
{
    if (!b) return;
    tt::UnwindUndo again(nullptr, submit_batch_cleanup);
    tt::UnwindUndo again_end(nullptr, submit_batch_retire_at_end, /*at_end=*/true);
    {
        tt::NoStop ns;
        again.held(b);
        again_end.held(b);
        if (outer_end) outer_end->end();
        if (outer_undo) outer_undo->end();
    }
    if (b->mapped_res) {
        void *mr = b->mapped_res;
        b->mapped_res = nullptr;
        if (!tt_unwind_ending && b->dev) { OwnCtxLock cl(b->dev); d3d::unmap(b->dev->ctx, mr); }
    }
    if (b->state_swapped) {
        b->state_swapped = false;
        if (!tt_unwind_ending && b->dev) { OwnCtxLock cl(b->dev); d3d::swap_state(b->dev->ctx1, b->prev_state, nullptr); }
    }
    if (b->prev_state) {
        void *ps = b->prev_state;
        b->prev_state = nullptr;
        if (!tt_unwind_ending) d3d::release(ps);
    }
    while (b->owner_i < b->owners.size()) {
        tt::IUnknown *o = b->owners[b->owner_i++];
        if (o && !tt_unwind_ending) o->Release();
    }
    if (b->dev) {
        tt::SysvScopedLock ql(b->dev->q_mu);
        if (b->counted) {
            b->counted = false;
            if (b->dev->active_submits) __atomic_store_n(&b->dev->active_submits, b->dev->active_submits - 1, __ATOMIC_RELEASE);
        }
        if (b->dev->active_submits == 0 && !b->dev->has_cmds && !b->dev->mask_retire.empty())
            b->retire.swap(b->dev->mask_retire);
    }
    while (b->retire_i < b->retire.size()) {
        void *r = b->retire[b->retire_i++];
        if (r && !tt_unwind_ending) d3d::release(r);
    }
    Device *d = b->dev;
    b->dev = nullptr;
    bool pooled = false;
    {
        tt::NoStop ns;
        again_end.end();
        again.end();
        if (d && !tt_unwind_ending && b->owner_i >= b->owners.size() && b->retire_i >= b->retire.size()) {
            b->cmds.clear();
            if (b->cmds.capacity() > 32768u) std::vector<Device::Cmd>().swap(b->cmds);
            b->data.clear();
            if (b->data.capacity() > (64u << 20)) std::vector<uint8_t>().swap(b->data);
            b->owners.clear();
            if (b->owners.capacity() > 16384u) std::vector<tt::IUnknown *>().swap(b->owners);
            b->retire.clear();
            if (b->retire.capacity() > 4096u) std::vector<void *>().swap(b->retire);
            b->owner_i = 0;
            b->retire_i = 0;
            b->next = nullptr;
            b->state_swapped = false;
            b->counted = false;
            tt::SysvScopedLock ql(d->q_mu);
            if (d->batch_pool_n < 4u) {
                b->next = d->batch_pool;
                d->batch_pool = b;
                d->batch_pool_n++;
                pooled = true;
            }
        }
        if (!pooled) delete b;
    }
    if (d && !tt_unwind_ending) d->Release();
}
static void submit_batch_cleanup(void *p) { submit_batch_cleanup_handoff(static_cast<SubmitBatch *>(p), nullptr, nullptr); }
SubmitBatch *g_d2d_retired_batches = nullptr;
[[gnu::noinline]] void WINAPI d2d_drain_retired_batches_slow();
static inline void d2d_drain_retired_batches()
{
    if (__builtin_expect(__atomic_load_n(&g_d2d_retired_batches, __ATOMIC_ACQUIRE) != nullptr, 0))
        d2d_drain_retired_batches_slow();
}
static void submit_batch_retire_at_end(void *p)
{
    if (!tt_unwind_ending || !p) return;
    auto *b = static_cast<SubmitBatch *>(p);
    if (b->counted && b->dev) {
        tt::PlainLock ql(b->dev->q_mu);
        if (b->counted) {
            b->counted = false;
            if (b->dev->active_submits) __atomic_store_n(&b->dev->active_submits, b->dev->active_submits - 1, __ATOMIC_RELEASE);
        }
    }
    SubmitBatch *h = __atomic_load_n(&g_d2d_retired_batches, __ATOMIC_RELAXED);
    do { b->next = h; }
    while (!__atomic_compare_exchange_n(&g_d2d_retired_batches, &h, b, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
/* Drained strictly from unlocked D2D1 entry points (never inside TT_RETIRE_DRAIN_HOOK, as submit_batch_cleanup acquires OwnCtxLock and invokes D3D11/COM). */
[[gnu::noinline]] void WINAPI d2d_drain_retired_batches_slow()
{
    if (__builtin_expect(!__atomic_load_n(&g_d2d_retired_batches, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb() || t_flock_factory.get() != nullptr, 0))
        return;
    tt::UnwindUndo repush(nullptr, [](void *p) {
        auto *rem = static_cast<SubmitBatch *>(p);
        if (!rem) return;
        SubmitBatch *tail = rem;
        while (tail->next) tail = tail->next;
        SubmitBatch *h = __atomic_load_n(&g_d2d_retired_batches, __ATOMIC_RELAXED);
        do { tail->next = h; }
        while (!__atomic_compare_exchange_n(&g_d2d_retired_batches, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    }, /*at_end=*/true);
    SubmitBatch *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_d2d_retired_batches, (SubmitBatch *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        SubmitBatch *cur = list;
        {
            tt::NoStop ns;
            list = cur->next;
            repush.held(list);
            cur->next = nullptr;
        }
        submit_batch_cleanup(cur);
    }
    repush.end();
}
void d2d_drop_submit_queue(SubmitBatch *head)
{
    while (head) {
        SubmitBatch *b = head;
        head = b->next;
        b->next = nullptr;
        b->counted = false;
        b->dev = nullptr;
        submit_batch_cleanup(b);
    }
}
[[gnu::noinline, gnu::cold]] void Device::destroy(void *p)
{
    auto *self = static_cast<Device *>(p);
    if (!self || tt_unwind_ending) return;
    tt::UnwindUndo retry(self, destroy, false, true);
    while (!self->loaded_shaders.empty()) {
        void *ps = self->loaded_shaders.back().ps;
        self->loaded_shaders.pop_back();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        d3d::release(ps);
    }
    while (!self->resource_textures.empty()) {
        auto it = self->resource_textures.begin();
        tt::IUnknown *u = it->second;
        self->resource_textures.erase(it);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (u) u->Release();
    }
    while (!self->vertex_buffers.empty()) {
        auto it = self->vertex_buffers.begin();
        tt::IUnknown *u = it->second;
        self->vertex_buffers.erase(it);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (u) u->Release();
    }
    if (tt::IUnknown *c = self->cpu_stg_cache) {
        self->cpu_stg_cache = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        c->Release();
    }
    void **slots[] = { &self->state, &self->vs, &self->ps, &self->ps_op, &self->cb_op, &self->ps_fx, &self->ps_kernel,
                       &self->rs, &self->cb, &self->mask, &self->mask_srv };
    for (void **sp : slots) {
        if (void *v = *sp) { *sp = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); d3d::release(v); }
    }
    for (void *&b : self->blend) {
        if (void *v = b) { b = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); d3d::release(v); }
    }
    for (auto &a : self->samplers)
        for (auto &b : a)
            for (void *&s : b)
                if (void *v = s) { s = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); d3d::release(v); }
    for (;;) {
        SubmitBatch *b = nullptr;
        {
            tt::SysvScopedLock ql(self->q_mu);
            b = self->submit_head;
            if (b) {
                __atomic_store_n(&self->submit_head, b->next, __ATOMIC_RELEASE);
                if (!self->submit_head) self->submit_tail = nullptr;
                b->next = nullptr;
            }
            __atomic_store_n(&self->active_submits, 0u, __ATOMIC_RELEASE);
            self->has_cmds = false;
        }
        if (!b) break;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        d2d_drop_submit_queue(b);
    }
    self->cmds.clear();
    self->data.clear();
    self->batch_oom = false;
    self->mask_x = self->mask_y = self->mask_h = 0;
    self->bound = nullptr;
    {
        SubmitBatch *pl = nullptr;
        {
            tt::SysvScopedLock ql(self->q_mu);
            pl = self->batch_pool;
            self->batch_pool = nullptr;
            self->batch_pool_n = 0;
        }
        while (pl) {
            SubmitBatch *nxt = pl->next;
            pl->next = nullptr;
            delete pl;
            pl = nxt;
        }
    }
    while (!self->batch_owners.empty()) {
        tt::IUnknown *o = self->batch_owners.back();
        self->batch_owners.pop_back();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (o) o->Release();
    }
    while (!self->mask_retire.empty()) {
        void *v = self->mask_retire.back();
        self->mask_retire.pop_back();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        d3d::release(v);
    }
    self->glyph_slots.clear();
    self->shelf_x = self->shelf_y = self->shelf_h = 0;
    while (!self->faces.empty()) {
        tt::IUnknown *f = self->faces.back();
        self->faces.pop_back();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt::com_release_safe(f);
    }
    self->tiles = 0;
    while (!self->lru.empty()) {
        auto it = self->masks.find(self->lru.front());
        self->lru.pop_front();
        if (it == self->masks.end()) continue;
        self->mask_bytes = (self->mask_bytes >= it->second.bytes()) ? (self->mask_bytes - it->second.bytes()) : 0;
        void *srv = it->second.srv, *tex = it->second.tex;
        self->masks.erase(it);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt::UnwindUndo tex_u(tex, d3d::rel_unwind);
        d3d::release(srv);
        tex_u.end();
        d3d::release(tex);
    }
    self->masks.clear();
    self->mask_bytes = 0;
    void **tail_slots[] = { &self->atlas_srv, &self->atlas, &self->gbuf_srv, &self->gbuf, &self->ctx1, &self->ctx, &self->dev };
    for (void **sp : tail_slots) {
        if (void *v = *sp) { *sp = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); d3d::release(v); }
    }
    if (Factory *f = self->factory) {
        self->factory = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        f->Release();
    }
    retry.end();
    delete self;
    d2d_drain_retired_batches();
}
[[gnu::noinline, gnu::cold]] static WINAPI void device_submit_ms(Device *self) { self->submit(); }
void WINAPI Device::FlushDeviceContexts(ID2D1Bitmap *)
{
    bool need_submit = false;
    {
        FLock l(factory);
        fx_work = 0;
        fx_bytes = 0;
        bound = nullptr;
        need_submit = batch_oom || !cmds.empty() ||
                      __atomic_load_n(&submit_head, __ATOMIC_ACQUIRE) != nullptr ||
                      __atomic_load_n(&active_submits, __ATOMIC_ACQUIRE) != 0;
    }
    if (__builtin_expect(need_submit, 0)) {
        device_submit_ms(this);
        return;
    }
    d2d_drain_retired_batches();
}
/* H81-DLK-04: off-lock re-arming drain for Device::drop_cmds owners & retired mask textures. */
struct DropDrain {
    std::vector<tt::IUnknown *> owners;
    std::vector<void *> retire;
    size_t oi = 0, ri = 0;
};
static void drop_drain_run(void *p)
{
    auto *dr = static_cast<DropDrain *>(p);
    if (!dr) return;
    if (!tt_unwind_ending && (dr->oi < dr->owners.size() || dr->ri < dr->retire.size())) {
        tt::UnwindUndo u(dr, drop_drain_run);
        while (dr->oi < dr->owners.size()) {
            tt::IUnknown *o = dr->owners[dr->oi++];
            if (o) tt::com_release_safe(o);
        }
        while (dr->ri < dr->retire.size()) {
            void *r = dr->retire[dr->ri++];
            if (r) d3d::release(r);
        }
        u.end();
    }
    delete dr;
}
void Device::submit()
{
    bool need_drain = false;
    std::vector<tt::IUnknown *> drop_owners;
    std::vector<void *> drop_retire;
    {
        FLock l(factory);
        fx_work = 0;
        fx_bytes = 0;
        if (batch_oom) {
            drop_cmds(drop_owners, drop_retire);
            tt::SysvScopedLock ql(q_mu);
            need_drain = (submit_head != nullptr || active_submits > 0);
        } else if (!cmds.empty()) {
            SubmitBatch *b = nullptr;
            {
                tt::SysvScopedLock ql(q_mu);
                if (batch_pool) {
                    b = batch_pool;
                    batch_pool = b->next;
                    b->next = nullptr;
                    batch_pool_n--;
                }
            }
            if (!b) b = new (std::nothrow) SubmitBatch();
            if (!b) {
                drop_cmds(drop_owners, drop_retire);
            } else {
                b->cmds.swap(cmds);
                b->data.swap(data);
                b->owners.swap(batch_owners);
                memcpy(b->blends, blend, sizeof blend);
                b->counted = true;
                mask_x = mask_y = mask_h = 0;
                bound = nullptr;
                tt::SysvScopedLock ql(q_mu);
                if (submit_tail) submit_tail->next = b;
                else __atomic_store_n(&submit_head, b, __ATOMIC_RELEASE);
                submit_tail = b;
                __atomic_store_n(&active_submits, active_submits + 1, __ATOMIC_RELEASE);
                has_cmds = false;
                need_drain = true;
            }
        } else {
            bound = nullptr;
            tt::SysvScopedLock ql(q_mu);
            need_drain = (submit_head != nullptr || active_submits > 0);
        }
    }
    if (!need_drain && drop_owners.empty() && drop_retire.empty()) {
        d2d_drain_retired_batches();
        return;
    }
    AddRef();
    {
        FUnlock unl(factory, /*defer_drain=*/true);
        tt::UnwindUndo dev_u(static_cast<ID2D1Device7 *>(this),
                             [](void *p) { if (p && !tt_unwind_ending) static_cast<ID2D1Device7 *>(p)->Release(); });
        DropDrain *dr = nullptr;
        if (__builtin_expect(!drop_owners.empty() || !drop_retire.empty(), 0)) {
            dr = new (std::nothrow) DropDrain();
            if (dr) {
                dr->owners.swap(drop_owners);
                dr->retire.swap(drop_retire);
            }
        }
        tt::UnwindUndo dr_u(dr, drop_drain_run);
        unl.drain();
        if (__builtin_expect(dr != nullptr, 0)) {
            dr_u.end();
            drop_drain_run(dr);
        } else if (__builtin_expect(!drop_owners.empty() || !drop_retire.empty(), 0)) {
            for (tt::IUnknown *o : drop_owners) if (o) tt::com_release_safe(o);
            for (void *r : drop_retire) if (r) d3d::release(r);
        }
        d2d_drain_retired_batches();
        for (; need_drain;) {
            SubmitBatch *b = nullptr;
            tt::UnwindUndo bu(nullptr, submit_batch_cleanup);
            tt::UnwindUndo bu_end(nullptr, submit_batch_retire_at_end, /*at_end=*/true);
            {
                OwnCtxLock cl(this);
                {
                    tt::SysvScopedLock ql(q_mu);
                    b = submit_head;
                    if (b) {
                        __atomic_store_n(&submit_head, b->next, __ATOMIC_RELEASE);
                        if (!submit_head) submit_tail = nullptr;
                        b->next = nullptr;
                        b->dev = this;
                        AddRef();
                        bu.held(b);
                        bu_end.held(b);
                    }
                }
                if (!b) break;
                void *c = ctx;
                if (state) {
                    d3d::swap_state(ctx1, state, &b->prev_state);
                    b->state_swapped = true;
                }
                setup_pipeline();
                void *cur_blend = nullptr, *cur_samp = nullptr;
                bool no_constants = false;   /* until C_OPACITY_END: the shader would run with stale ones (an effect's loop counts) */
                for (Cmd &k : b->cmds) {
                    if (no_constants && k.op == C_DRAW) continue;
                    switch (k.op) {
                    case C_TARGET: {
                        d3d::ps_srv(c, nullptr, nullptr);
                        d3d::om_rt(c, k.res);
                        d3d::VIEWPORT vp = { 0, 0, (float)k.x1, (float)k.y1, 0, 1 };
                        d3d::rs_viewport(c, &vp);
                        break;
                    }
                    case C_CLEAR: d3d::clear_rtv(c, k.res, k.col); break;
                    case C_UPDATE: {
                        d3d::BOX box = { (UINT)k.x0, (UINT)k.y0, 0, (UINT)k.x1, (UINT)k.y1, 1 };
                        d3d::update(c, k.res, &box, &b->data[k.off], k.inst);
                        break;
                    }
                    case C_DRAW: {
                        d3d::MAPPED m;
                        if (FAILED(d3d::map(c, cb, d3d::MAP_WRITE_DISCARD, &m))) break;
                        b->mapped_res = cb;
                        memcpy(m.pData, &b->data[k.off], sizeof(Params));
                        b->mapped_res = nullptr;
                        d3d::unmap(c, cb);
                        if (k.inst) {
                            if (FAILED(d3d::map(c, gbuf, d3d::MAP_WRITE_DISCARD, &m))) break;
                            b->mapped_res = gbuf;
                            memcpy(m.pData, &b->data[k.off + sizeof(Params)], k.len);
                            b->mapped_res = nullptr;
                            d3d::unmap(c, gbuf);
                        }
                        d3d::ps_srv(c, k.srv, k.mask);
                        if (k.samp != cur_samp) { d3d::ps_sampler(c, k.samp); cur_samp = k.samp; }
                        if (b->blends[k.blend] != cur_blend) { d3d::om_blend(c, b->blends[k.blend]); cur_blend = b->blends[k.blend]; }
                        d3d::D3DRECT r = { k.x0, k.y0, k.x1, k.y1 };
                        d3d::rs_scissor(c, &r);
                        if (k.inst) { d3d::vs_srv(c, gbuf_srv); d3d::draw_instanced(c, 4, k.inst); }
                        else d3d::draw(c, 4);
                        break;
                    }
                    case C_OPACITY: {
                        d3d::MAPPED m;
                        no_constants = FAILED(d3d::map(c, cb_op, d3d::MAP_WRITE_DISCARD, &m));
                        if (no_constants) break;
                        b->mapped_res = cb_op;
                        memcpy(m.pData, &b->data[k.off], sizeof(Params));
                        b->mapped_res = nullptr;
                        d3d::unmap(c, cb_op);
                        d3d::ps_shader(c, k.res ? k.res : ps_op);   /* an effect's shader has its constants and second input there too */
                        d3d::ps_opacity(c, cb_op, k.srv, k.samp);
                        break;
                    }
                    case C_OPACITY_END:
                        no_constants = false;
                        d3d::ps_shader(c, ps);
                        d3d::ps_opacity(c, cb_op, nullptr, nullptr);
                        break;
                    }
                }
                d3d::ps_srv(c, nullptr, nullptr);
                d3d::vs_srv(c, nullptr);
                d3d::om_rt(c, nullptr);
                if (b->state_swapped) {
                    b->state_swapped = false;
                    d3d::swap_state(ctx1, b->prev_state, nullptr);
                }
            }
            submit_batch_cleanup_handoff(b, &bu_end, &bu);
        }
        dev_u.end();
    }
    pin_release(static_cast<ID2D1Device7 *>(this));
}
void *Device::sampler(bool linear, UINT ex, UINT ey)
{
    ex = std::min(ex, 3u); ey = std::min(ey, 3u);
    if (void *s = samplers[linear][ex][ey]) return s;
    static const UINT addr[4] = { 3 /* CLAMP */, 1 /* WRAP */, 2 /* MIRROR */, 4 /* BORDER */ };
    d3d::SAMPLER_DESC d = { linear ? 0x15u : 0u, addr[ex], addr[ey], 3, 0, 1, 1 /* NEVER */, { 0, 0, 0, 0 }, 0, 0 };
    void *ns = nullptr;
    AddRef();
    {
        FUnlock unl(factory, /*defer_drain=*/true);
        tt::UnwindUndo self_u(static_cast<ID2D1Device7 *>(this),
                              [](void *p) { if (p && !tt_unwind_ending) static_cast<ID2D1Device7 *>(p)->Release(); });
        unl.drain();
        if (FAILED(d3d::create_sampler(dev, &d, &ns))) ns = nullptr;
        self_u.end();
    }
    if (ns) {
        if (!samplers[linear][ex][ey]) samplers[linear][ex][ey] = ns;
        else {
            Factory *fl = t_flock_factory.get();
            if (fl && tt::try_vec_grow(fl->dropped_faces, fl->dropped_faces.size() + 1u)) {
                fl->dropped_faces.push_back(static_cast<tt::IUnknown *>(ns));
            } else {
                FUnlock unl(fl, /*defer_drain=*/true);
                tt::UnwindUndo self_u(static_cast<ID2D1Device7 *>(this),
                                      [](void *p) { if (p && !tt_unwind_ending) static_cast<ID2D1Device7 *>(p)->Release(); });
                tt::UnwindUndo ns_u(ns, d3d::rel_unwind);
                unl.drain();
                ns_u.end();
                d3d::release(ns);
                self_u.end();
            }
        }
    }
    void *res = samplers[linear][ex][ey];
    pin_release(static_cast<ID2D1Device7 *>(this));
    return res;
}
HRESULT make_device(Factory *f, void *d3d_dev, bool own, Device **out)
{
    *out = nullptr;
    auto *d = new (std::nothrow) Device(f, own);
    if (!d) return E_OUTOFMEMORY;
    tt::UnwindUndo d_u(static_cast<ID2D1Device7 *>(d), [](void *p) { static_cast<ID2D1Device7 *>(p)->Release(); });
    HRESULT hr = d->init(d3d_dev);
    d_u.end();
    if (FAILED(hr)) { d->Release(); return hr; }
    *out = d;
    return S_OK;
}
/* the device of HWND, DC and WIC targets: one per factory and D3D11 device, so its targets share
 * the batch, the pipeline, the glyph atlas and the mask cache */
HRESULT Factory::shared_device(Device **out)
{
    *out = nullptr;
    void *d3dev = nullptr;
    HRESULT hr = internal_device(&d3dev);
    if (FAILED(hr)) return hr;
    tt::UnwindUndo d3dev_u(d3dev, d3d::rel_unwind);
    {
        FLock l(this);
        if (idev && idev->dev == d3dev) {
            idev->AddRef();
            *out = idev;
        }
    }
    if (!*out) {
        Device *cand = nullptr;
        hr = make_device(this, d3dev, true, &cand);
        if (SUCCEEDED(hr)) {
            Device *loser = nullptr;
            {
                FLock l(this);
                if (idev && idev->dev == d3dev) {
                    idev->AddRef();
                    *out = idev;
                    loser = cand;
                } else {
                    idev = cand;
                    *out = cand;
                }
            }
            if (loser) loser->Release();
        }
    }
    d3dev_u.end();
    d3d::release(d3dev);
    return hr;
}

/* ---- bitmaps ---- */
bool format_ok(const D2D1_PIXEL_FORMAT &pf)
{
    switch (pf.format) {
    case DXGI_FORMAT_B8G8R8A8_UNORM_: case DXGI_FORMAT_R8G8B8A8_UNORM_:
    case FMT_BGRA8_SRGB: case FMT_RGBA8_SRGB: case FMT_RGBA16F:
        return pf.alphaMode == D2D1_ALPHA_MODE_PREMULTIPLIED || pf.alphaMode == D2D1_ALPHA_MODE_IGNORE;
    case DXGI_FORMAT_B8G8R8X8_UNORM_: return pf.alphaMode == D2D1_ALPHA_MODE_IGNORE;
    case DXGI_FORMAT_A8_UNORM_: return pf.alphaMode == D2D1_ALPHA_MODE_PREMULTIPLIED || pf.alphaMode == D2D1_ALPHA_MODE_STRAIGHT;
    default: return false;
    }
}
static UINT bpp_of(UINT32 fmt) { return fmt == DXGI_FORMAT_A8_UNORM_ ? 1 : fmt == FMT_RGBA16F ? 8 : 4; }
/* a bitmap with its own texture; data may be NULL */
HRESULT bitmap_create(Device *d, D2D1_SIZE_U size, const void *data, UINT32 pitch, D2D1_PIXEL_FORMAT pf, float dx, float dy,
                             UINT32 options, Bitmap **out)
{
    *out = nullptr;
    if (!format_ok(pf)) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    if (size.width > MAX_BITMAP || size.height > MAX_BITMAP) return D2DERR_EXCEEDS_MAX_BITMAP_SIZE;
    if (options & ~0xFu) return E_INVALIDARG;
    if ((options & D2D1_BITMAP_OPTIONS_CPU_READ) && !(options & D2D1_BITMAP_OPTIONS_CANNOT_DRAW)) return E_INVALIDARG;
    if ((options & D2D1_BITMAP_OPTIONS_CPU_READ) && (options & D2D1_BITMAP_OPTIONS_TARGET)) return E_INVALIDARG;
    if ((options & D2D1_BITMAP_OPTIONS_CANNOT_DRAW) && !(options & (D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CPU_READ))) return E_INVALIDARG;
    if ((options & D2D1_BITMAP_OPTIONS_GDI_COMPATIBLE) && !(options & D2D1_BITMAP_OPTIONS_TARGET)) return E_INVALIDARG;
    if (data && pitch < size.width * bpp_of(pf.format)) return E_INVALIDARG;
    auto *b = new (std::nothrow) Bitmap(d);
    if (!b) return E_OUTOFMEMORY;
    b->w = size.width; b->h = size.height; b->pf = pf; b->dpix = dx; b->dpiy = dy; b->options = options;
    if (size.width && size.height) {
        d3d::TEX2D_DESC td = { size.width, size.height, 1, 1, pf.format, 1, 0, d3d::USAGE_DEFAULT, 0, 0, 0 };
        if (options & D2D1_BITMAP_OPTIONS_CPU_READ) { td.Usage = d3d::USAGE_STAGING; td.CPUAccessFlags = d3d::CPU_READ; }
        else {
            if (!(options & D2D1_BITMAP_OPTIONS_CANNOT_DRAW)) td.BindFlags |= d3d::BIND_SHADER_RESOURCE;
            if (options & D2D1_BITMAP_OPTIONS_TARGET) td.BindFlags |= d3d::BIND_RENDER_TARGET;
            if (options & D2D1_BITMAP_OPTIONS_GDI_COMPATIBLE) td.MiscFlags |= 0x200;
        }
        d3d::SUBRESOURCE_DATA init = { data, pitch, 0 };
        HRESULT hr;
        {
            FUnlock unl(d->factory, /*defer_drain=*/true);
            tt::UnwindUndo b_u(static_cast<ID2D1Bitmap1 *>(b), [](void *p) { static_cast<ID2D1Bitmap1 *>(p)->Release(); });
            unl.drain();
            hr = d3d::create_tex2d(d->dev, &td, data ? &init : nullptr, &b->tex);
            if (SUCCEEDED(hr) && (td.BindFlags & d3d::BIND_SHADER_RESOURCE)) hr = d3d::create_srv(d->dev, b->tex, &b->srv);
            if (SUCCEEDED(hr) && (td.BindFlags & d3d::BIND_RENDER_TARGET)) hr = d3d::create_rtv(d->dev, b->tex, &b->rtv);
            b_u.end();
            if (FAILED(hr)) b->Release();
        }
        if (FAILED(hr)) return hr;
    }
    return d2d_publish_out(out, b);
}
/* a bitmap over an existing texture (DXGI surfaces, swap chain buffers) */
HRESULT bitmap_wrap(Device *d, void *tex, D2D1_PIXEL_FORMAT pf, float dx, float dy, Bitmap **out)
{
    *out = nullptr;
    d->AddRef();
    Bitmap *b = nullptr;
    HRESULT hr = S_OK;
    {
        FUnlock unl(d->factory, /*defer_drain=*/true);
        tt::UnwindUndo d_u(static_cast<ID2D1Device7 *>(d), [](void *p) { static_cast<ID2D1Device7 *>(p)->Release(); });
        unl.drain();
        d3d::TEX2D_DESC td = {};
        d3d::tex_desc(tex, &td);
        if (pf.format == DXGI_FORMAT_UNKNOWN_) pf.format = td.Format;
        if (pf.alphaMode == D2D1_ALPHA_MODE_UNKNOWN) pf.alphaMode = pf.format == DXGI_FORMAT_B8G8R8X8_UNORM_ ? D2D1_ALPHA_MODE_IGNORE : D2D1_ALPHA_MODE_PREMULTIPLIED;
        if (pf.format != td.Format || !format_ok(pf) || td.SampleCount > 1) {
            hr = D2DERR_UNSUPPORTED_PIXEL_FORMAT;
        } else {
            b = new (std::nothrow) Bitmap(d);
            if (!b) {
                hr = E_OUTOFMEMORY;
            } else {
                tt::UnwindUndo b_u(static_cast<ID2D1Bitmap1 *>(b), [](void *p) { static_cast<ID2D1Bitmap1 *>(p)->Release(); });
                d3d::addref(tex);
                b->tex = tex;
                b->w = td.Width; b->h = td.Height; b->pf = pf; b->dpix = dx; b->dpiy = dy;
                if (td.BindFlags & d3d::BIND_SHADER_RESOURCE) hr = d3d::create_srv(d->dev, tex, &b->srv);
                else b->options |= D2D1_BITMAP_OPTIONS_CANNOT_DRAW;
                if (SUCCEEDED(hr) && (td.BindFlags & d3d::BIND_RENDER_TARGET)) { hr = d3d::create_rtv(d->dev, tex, &b->rtv); b->options |= D2D1_BITMAP_OPTIONS_TARGET; }
                if (td.Usage == d3d::USAGE_STAGING && (td.CPUAccessFlags & d3d::CPU_READ)) b->options |= D2D1_BITMAP_OPTIONS_CPU_READ | D2D1_BITMAP_OPTIONS_CANNOT_DRAW;
                b_u.end();
                if (FAILED(hr)) { b->Release(); b = nullptr; }
            }
        }
        d_u.end();
        d->Release();
    }
    if (FAILED(hr)) return hr;
    return d2d_publish_out(out, b);
}
namespace {
struct ComPin {
    tt::IUnknown *u;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) explicit ComPin(tt::IUnknown *x)
        : u(x), undo(x, [](void *p) { if (p) ((tt::IUnknown *)p)->Release(); }) { if (u) u->AddRef(); }
    __attribute__((always_inline)) ~ComPin() { undo.end(); if (u) u->Release(); }
    ComPin(const ComPin &) = delete;
    ComPin &operator=(const ComPin &) = delete;
};
} // namespace
HRESULT WINAPI Bitmap::CopyFromMemory(const D2D1_RECT_U *dst, const void *data, UINT32 pitch)
{
    ComPin self_pin(static_cast<ID2D1Bitmap1 *>(this));
    if (!data) return E_INVALIDARG;
    D2D1_RECT_U r = { 0, 0, w, h };
    if (dst && !tt_peek_copy(&r, dst, sizeof r)) return E_INVALIDARG;
    if (r.left >= r.right || r.top >= r.bottom) return S_OK;
    if (r.right > w || r.bottom > h) return E_INVALIDARG;
    UINT32 row_bytes = (r.right - r.left) * bpp_of(pf.format);
    UINT32 rows = r.bottom - r.top;
    if (pitch < row_bytes && rows > 1) return E_INVALIDARG;
    if (options & D2D1_BITMAP_OPTIONS_CPU_READ) return D2DERR_INVALID_CALL;   /* staging: read-only */
    uint64_t need = (uint64_t)(rows - 1) * pitch + row_bytes;
    if (need > (uint64_t)SIZE_MAX || !tt_mem_readable(data, (size_t)need)) return E_INVALIDARG;
    d3d::BOX box = { r.left, r.top, 0, r.right, r.bottom, 1 };
    dev->submit();   /* after the recorded draws that read the old pixels */
    { OwnCtxLock cl(dev); d3d::update(dev->ctx, tex, &box, data, pitch); }
    return S_OK;
}
HRESULT Bitmap::copy_in(UINT x, UINT y, const d3d::BOX &box, void *src_tex)
{
    if (box.right > box.left && box.bottom > box.top) {
        FUnlock unl(dev->factory);
        dev->submit();
        OwnCtxLock cl(dev);
        d3d::copy_region(dev->ctx, tex, x, y, src_tex, &box);
    }
    return S_OK;
}
HRESULT WINAPI Bitmap::CopyFromBitmap(const D2D1_POINT_2U *dst, ID2D1Bitmap *bmp, const D2D1_RECT_U *src)
{
    ComPin self_pin(static_cast<ID2D1Bitmap1 *>(this));
    D2D1_POINT_2U p = { 0, 0 };
    if (dst && !tt_peek_copy(&p, dst, sizeof p)) return E_INVALIDARG;
    D2D1_RECT_U sr = {};
    if (src && !tt_peek_copy(&sr, src, sizeof sr)) return E_INVALIDARG;
    auto s = bitmap_of(bmp);
    if (!s) return E_INVALIDARG;
    ComPin src_pin(static_cast<ID2D1Bitmap1 *>(s.get()));
    s.reset();
    Bitmap *sb = static_cast<Bitmap *>(src_pin.u);
    if (sb->dev->factory != dev->factory) return D2DERR_WRONG_FACTORY;
    if (sb->dev->dev != dev->dev) return D2DERR_WRONG_RESOURCE_DOMAIN;
    if (sb->pf.format != pf.format) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    D2D1_RECT_U r = src ? sr : D2D1_RECT_U{ 0, 0, sb->w, sb->h };
    if (r.left >= r.right || r.top >= r.bottom) return S_OK;
    if (r.right > sb->w || r.bottom > sb->h || p.x > w || p.y > h) return E_INVALIDARG;
    if (src && (r.right - r.left > w - p.x || r.bottom - r.top > h - p.y)) return E_INVALIDARG;
    UINT32 cw = std::min(r.right - r.left, w - p.x);
    UINT32 ch = std::min(r.bottom - r.top, h - p.y);
    if (!cw || !ch || !tex || !sb->tex) return S_OK;
    return copy_in(p.x, p.y, { r.left, r.top, 0, r.left + cw, r.top + ch, 1 }, sb->tex);
}
HRESULT WINAPI Bitmap::Map(UINT32 opts, D2D1_MAPPED_RECT *m)
{
    ComPin self_pin(static_cast<ID2D1Bitmap1 *>(this));
    D2D1_MAPPED_RECT zero = {};
    if (!m || !tt_poke_copy(m, &zero, sizeof zero)) return E_INVALIDARG;
    if (!(options & D2D1_BITMAP_OPTIONS_CPU_READ) || !tex) return E_INVALIDARG;
    if (!opts || (opts & ~7u)) return E_INVALIDARG;
    if (opts & 4u /* D2D1_MAP_OPTIONS_DISCARD */) return E_INVALIDARG;   /* staging textures do not support DISCARD */
    d3d::TEX2D_DESC td = {};
    d3d::tex_desc(tex, &td);
    if ((opts & D2D1_MAP_OPTIONS_READ) && !(td.CPUAccessFlags & d3d::CPU_READ)) return E_INVALIDARG;
    if ((opts & D2D1_MAP_OPTIONS_WRITE) && !(td.CPUAccessFlags & d3d::CPU_WRITE)) return E_INVALIDARG;
    UINT d3d_map = (opts == (D2D1_MAP_OPTIONS_READ | D2D1_MAP_OPTIONS_WRITE)) ? 3u /* MAP_READ_WRITE */
                 : (opts == D2D1_MAP_OPTIONS_WRITE) ? (UINT)d3d::MAP_WRITE : (UINT)d3d::MAP_READ;
    tt::UnwindUndo map_undo(nullptr, [](void *p) {
        if (!p || tt_unwind_ending) return;
        auto *bm = static_cast<Bitmap *>(p);
        FLock l(bm->dev->factory);
        if (__atomic_load_n(&bm->map_state, __ATOMIC_ACQUIRE) == 1)
            __atomic_store_n(&bm->map_state, (uint8_t)0, __ATOMIC_RELEASE);
    });
    tt::UnwindUndo map_end_undo(nullptr, [](void *p) {
        if (!p || !tt_unwind_ending) return;
        auto *bm = static_cast<Bitmap *>(p);
        uint8_t expected = 1;
        __atomic_compare_exchange_n(&bm->map_state, &expected, (uint8_t)0, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    }, /*at_end=*/true);
    {
        FLock l(dev->factory);
        if (__atomic_load_n(&map_state, __ATOMIC_ACQUIRE) != 0) return D2DERR_WRONG_STATE;
        tt::NoStop ns;
        __atomic_store_n(&map_state, (uint8_t)1, __ATOMIC_RELEASE);
        map_undo.held(this);
        map_end_undo.held(this);
    }
    d3d::MAPPED mp = {};
    HRESULT hr;
    dev->submit();
    { OwnCtxLock cl(dev); hr = d3d::map(dev->ctx, tex, d3d_map, &mp); }
    if (FAILED(hr)) {
        FLock l(dev->factory);
        tt::NoStop ns;
        map_end_undo.end();
        map_undo.end();
        __atomic_store_n(&map_state, (uint8_t)0, __ATOMIC_RELEASE);
        return hr;
    }
    D2D1_MAPPED_RECT out;
    memset(&out, 0, sizeof out);
    out.pitch = mp.RowPitch;
    out.bits = (BYTE *)mp.pData;
    if (!tt_poke_copy(m, &out, sizeof out)) {
        { OwnCtxLock cl(dev); d3d::unmap(dev->ctx, tex); }
        FLock l(dev->factory);
        tt::NoStop ns;
        map_end_undo.end();
        map_undo.end();
        __atomic_store_n(&map_state, (uint8_t)0, __ATOMIC_RELEASE);
        return E_INVALIDARG;
    }
    {
        FLock l(dev->factory);
        tt::NoStop ns;
        map_end_undo.end();
        map_undo.end();
        __atomic_store_n(&map_state, (uint8_t)2, __ATOMIC_RELEASE);
    }
    return S_OK;
}
HRESULT WINAPI Bitmap::Unmap()
{
    ComPin self_pin(static_cast<ID2D1Bitmap1 *>(this));
    tt::UnwindUndo unmap_undo(nullptr, [](void *p) {
        if (!p || tt_unwind_ending) return;
        auto *bm = static_cast<Bitmap *>(p);
        FLock l(bm->dev->factory);
        if (__atomic_load_n(&bm->map_state, __ATOMIC_ACQUIRE) == 1)
            __atomic_store_n(&bm->map_state, (uint8_t)0, __ATOMIC_RELEASE);
    });
    tt::UnwindUndo unmap_end_undo(nullptr, [](void *p) {
        if (!p || !tt_unwind_ending) return;
        auto *bm = static_cast<Bitmap *>(p);
        uint8_t expected = 1;
        __atomic_compare_exchange_n(&bm->map_state, &expected, (uint8_t)0, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    }, /*at_end=*/true);
    {
        FLock l(dev->factory);
        if (__atomic_load_n(&map_state, __ATOMIC_ACQUIRE) != 2) return D2DERR_WRONG_STATE;
        tt::NoStop ns;
        __atomic_store_n(&map_state, (uint8_t)1, __ATOMIC_RELEASE);
        unmap_undo.held(this);
        unmap_end_undo.held(this);
    }
    { OwnCtxLock cl(dev); d3d::unmap(dev->ctx, tex); }
    {
        FLock l(dev->factory);
        tt::NoStop ns;
        unmap_end_undo.end();
        unmap_undo.end();
        __atomic_store_n(&map_state, (uint8_t)0, __ATOMIC_RELEASE);
    }
    return S_OK;
}

/* ---- gradient stop collections: a 256-texel premultiplied ramp per D3D device ---- */
HRESULT create_stops(Factory *f, const D2D1_GRADIENT_STOP *s, UINT32 n, UINT32 gamma, UINT32 extend, GradientStops **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<GradientStops *>(nullptr))) return E_POINTER;
    size_t sbytes = 0;
    if (!s || !n || gamma > 1 || extend > 2 || !tt::checked_mul((size_t)n, sizeof(*s), &sbytes)) return E_INVALIDARG;
    if (!tt_mem_readable(s, sbytes)) return E_INVALIDARG;
    auto *g = new (std::nothrow) GradientStops(f);
    if (!g) return E_OUTOFMEMORY;
    if (!g->stops.resize(n)) { g->Release(); return E_OUTOFMEMORY; }
    if (!tt_peek_copy(g->stops.data(), s, sbytes)) { g->Release(); return E_INVALIDARG; }
    std::stable_sort(g->stops.begin(), g->stops.end(), [](const D2D1_GRADIENT_STOP &a, const D2D1_GRADIENT_STOP &b) {
        bool na = std::isnan(a.position), nb = std::isnan(b.position);
        if (na != nb) return nb;
        return !na && a.position < b.position;
    });
    g->gamma = gamma;
    g->extend = extend;
    g->publish();
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, g)) { g->Release(); return E_POINTER; }
    return S_OK;
}

/* ---- brushes ---- */
bool WINAPI live_pin_or_qi_raw(tt::IUnknown *u, const GUID &public_iid, ObjKind kind, LiveEntry *out)
{
    if (live_pin_raw(u, kind, out)) return true;
    /* Never invoke untrusted guest QI/Release while holding any Factory FLock. */
    if (t_flock_factory.get()) return false;
    /* Standard COM delegating-wrapper fallback via public IID + intrusive TLS provenance stack. */
    if (!u || !tt_probe_com_iface(u, 3, true)) return false;
    QiScope scope{ nullptr, nullptr, nullptr, 0 };
    struct QiBuf { GUID iid; void *raw; };
    auto *qb = (QiBuf *)tt_heap_alloc(sizeof(QiBuf), true);
    if (!qb) return false;
    qb->iid = public_iid;
    void *raw = nullptr;
    HRESULT qhr;
    {
        tt::UnwindUndo qb_undo(qb, tt_heap_free);
        tt::UnwindUndo on_unwind([&] { return (void *)(scope.prev = t_qi_top.get()); }, [](void *p) { t_qi_top.set((QiScope *)p); });
        t_qi_top.set(&scope);
        tt::AppCall ac;
        qhr = u->QueryInterface(qb->iid, &qb->raw);
    }
    raw = qb->raw;
    tt_heap_free(qb);
    t_qi_top.set(scope.prev);
    if (FAILED(qhr) || !raw) return false;
    if (raw == scope.token) {
        bool ok = live_pin_raw(raw, kind, out);
        static_cast<tt::IUnknown *>(raw)->Release();
        return ok;
    }
    /* Never Release() a rejected live host pointer (non-AddRef proxy) or a host pointer already released in QI. */
    if (raw != scope.released && !live_contains(raw) && tt_probe_com_iface(raw, 3, true)) {
        tt::AppCall ac;
        static_cast<tt::IUnknown *>(raw)->Release();
    }
    return false;
}
/* a brush of its own with the same properties (the application may change or release the original) */
bool is_image(ID2D1Image *img) { return bitmap_of(img) || list_of(img) || effect_of(img) || is_custom_effect(img) || image_source_bitmap(img, nullptr, nullptr) == S_OK; }
/* Atomically pins img in live_map if it is any live Titania image kind; caller owns the returned ref. */
static bool live_pin_image_direct(ID2D1Image *img)
{
    static const ObjKind kinds[] = {
        ObjKind::Bitmap, ObjKind::CommandList, ObjKind::Effect, ObjKind::CustomEffect, ObjKind::ImageSource
    };
    LiveEntry e{};
    for (ObjKind k : kinds)
        if (live_pin_raw(img, k, &e)) return true;
    return false;
}
static WINAPI __attribute__((noinline, cold)) ID2D1Image *image_retain_or_qi_slow(tt::IUnknown *self, ID2D1Image *img)
{
    if (t_flock_factory.get() || !tt_probe_com_iface(img, 3, true)) return nullptr;
    tt::SelfPin<tt::IUnknown> self_pin(self);
    QiScope scope{ nullptr, nullptr, nullptr, 0 };
    struct QiBuf { GUID iid; void *raw; };
    auto *qb = (QiBuf *)tt_heap_alloc(sizeof(QiBuf), true);
    if (!qb) return nullptr;
    qb->iid = IID_ID2D1Image;
    void *raw = nullptr;
    HRESULT qhr;
    {
        tt::UnwindUndo qb_undo(qb, tt_heap_free);
        tt::UnwindUndo on_unwind([&] { return (void *)(scope.prev = t_qi_top.get()); }, [](void *p) { t_qi_top.set((QiScope *)p); });
        t_qi_top.set(&scope);
        tt::AppCall ac;
        qhr = img->QueryInterface(qb->iid, &qb->raw);
    }
    raw = qb->raw;
    tt_heap_free(qb);
    t_qi_top.set(scope.prev);
    if (FAILED(qhr) || !raw) return nullptr;
    if (raw == scope.token && is_image(static_cast<ID2D1Image *>(raw)))
        return static_cast<ID2D1Image *>(raw);
    if (raw == scope.token) {
        static_cast<tt::IUnknown *>(raw)->Release();
    } else if (raw != scope.released && !live_contains(raw) && tt_probe_com_iface(raw, 3, true)) {
        tt::AppCall ac;
        static_cast<tt::IUnknown *>(raw)->Release();
    }
    return nullptr;
}
WINAPI ID2D1Image *image_retain_or_qi_pinned(tt::IUnknown *self, ID2D1Image *img)
{
    if (!img) return nullptr;
    if (__builtin_expect(live_pin_image_direct(img), 1)) return img;
    return image_retain_or_qi_slow(self, img);
}
WINAPI ID2D1Image *image_retain_or_qi(ID2D1Image *img)
{
    return image_retain_or_qi_pinned(nullptr, img);
}
ID2D1Brush *brush_clone(const BrushCore &c)
{
    D2D1_BRUSH_PROPERTIES p = { c.opacity, c.xf };
    switch (c.kind) {
    case BR_SOLID: { auto *b = new (std::nothrow) SolidBrush(c.factory, c.color, &p); if (b) b->publish(); return b; }
    case BR_LINEAR: { auto *b = new (std::nothrow) LinearBrush(c.factory, { c.p0, c.p1 }, &p, c.stops); if (b) b->publish(); return b; }
    case BR_RADIAL: { auto *b = new (std::nothrow) RadialBrush(c.factory, { c.p0, c.p1, c.rx, c.ry }, &p, c.stops); if (b) b->publish(); return b; }
    case BR_IMAGE: { auto *b = new (std::nothrow) ImageBrush(c.factory, c.img, { c.src, c.exx, c.exy, c.interp }, &p); if (b) b->publish(); return b; }
    default: { auto *b = new (std::nothrow) BitmapBrush(c.factory, c.bmp, c.exx, c.exy, c.interp, &p); if (b) b->publish(); return b; }
    }
}
/* ---- colour contexts ---- */
static HRESULT color_context_adopt(Factory *f, UINT32 space, std::unique_ptr<BYTE[]> p, UINT32 n, ID2D1ColorContext **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<ID2D1ColorContext *>(nullptr))) return E_POINTER;
    if (space == D2D1_COLOR_SPACE_CUSTOM) {
        if (!p || n < 128) return E_INVALIDARG;   /* no ICC header */
        if (memcmp(p.get() + 36, "acsp", 4)) return E_INVALIDARG;
        /* documented: the header's model field tells sRGB and scRGB profiles. 'sRGB' is what the usual sRGB profile
         * has there; what Windows takes for scRGB is not documented, so such a profile stays custom */
        if (!memcmp(p.get() + 52, "sRGB", 4)) space = D2D1_COLOR_SPACE_SRGB;
    } else if (space > D2D1_COLOR_SPACE_SCRGB) {
        return E_INVALIDARG;
    } else {
        p.reset();
        n = 0;
    }
    auto *c = new (std::nothrow) ColorContext(f, space, std::move(p), n);
    if (!c) return E_OUTOFMEMORY;
    c->publish();
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<ID2D1ColorContext *>(c))) {
        c->Release();
        return E_POINTER;
    }
    return S_OK;
}
HRESULT color_context_create(Factory *f, UINT32 space, const BYTE *profile, UINT32 n, ID2D1ColorContext **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<ID2D1ColorContext *>(nullptr))) return E_POINTER;
    std::unique_ptr<BYTE[]> p;
    UINT32 pn = 0;
    if (space == D2D1_COLOR_SPACE_CUSTOM) {
        if (!profile || n < 128) return E_INVALIDARG;   /* no ICC header */
        char tag[4];
        if (!tt_mem_readable(profile, n) || !tt_peek_copy(tag, profile + 36, 4) || memcmp(tag, "acsp", 4)) return E_INVALIDARG;
        p.reset(new (std::nothrow) BYTE[n]);
        if (!p) return E_OUTOFMEMORY;
        if (!tt_peek_copy(p.get(), profile, n)) return E_INVALIDARG;
        pn = n;
    } else if (space > D2D1_COLOR_SPACE_SCRGB) return E_INVALIDARG;   /* the others ignore the profile */
    return color_context_adopt(f, space, std::move(p), pn, out);
}
/* ID2D1DeviceContext5: colour contexts without an ICC profile (GetProfileSize 0); drawing ignores them like the others */
HRESULT color_context_from_dxgi(Factory *f, UINT32 space, ID2D1ColorContext1 **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<ID2D1ColorContext1 *>(nullptr))) return E_POINTER;
    /* documented: RGB colour spaces only (DXGI_COLOR_SPACE_RGB_*); YCbCr, reserved and custom ones are refused */
    const UINT32 rgb = 1u << 0 | 1u << 1 | 1u << 2 | 1u << 3 | 1u << 12 | 1u << 14 | 1u << 17 | 1u << 20 | 1u << 21;
    if (space > 31 || !(rgb >> space & 1)) return E_INVALIDARG;
    UINT32 d2d_space = space == DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709_ ? D2D1_COLOR_SPACE_SRGB
                     : space == DXGI_COLOR_SPACE_RGB_FULL_G10_NONE_P709_ ? D2D1_COLOR_SPACE_SCRGB : D2D1_COLOR_SPACE_CUSTOM;
    auto *c = new (std::nothrow) ColorContext(f, d2d_space, {});
    if (!c) return E_OUTOFMEMORY;
    c->type = D2D1_COLOR_CONTEXT_TYPE_DXGI;
    c->dxgi = space;
    c->publish();
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<ID2D1ColorContext1 *>(c))) {
        c->Release();
        return E_POINTER;
    }
    return S_OK;
}
HRESULT color_context_simple(Factory *f, const D2D1_SIMPLE_COLOR_PROFILE *p, ID2D1ColorContext1 **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<ID2D1ColorContext1 *>(nullptr))) return E_POINTER;
    D2D1_SIMPLE_COLOR_PROFILE sp;
    if (!p || !tt_peek_copy(&sp, p, sizeof sp)) return E_INVALIDARG;
    if (sp.gamma > D2D1_GAMMA1_G2084) return E_INVALIDARG;
    auto *c = new (std::nothrow) ColorContext(f, D2D1_COLOR_SPACE_CUSTOM, {});
    if (!c) return E_OUTOFMEMORY;
    c->type = D2D1_COLOR_CONTEXT_TYPE_SIMPLE;
    c->simple = sp;
    c->publish();
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<ID2D1ColorContext1 *>(c))) {
        c->Release();
        return E_POINTER;
    }
    return S_OK;
}
HRESULT color_context_from_file(Factory *f, const WCHAR *name, ID2D1ColorContext **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<ID2D1ColorContext *>(nullptr))) return E_POINTER;
    std::u16string nsnap;
    bool oom = false;
    if (!name || !tt_peek_guest_wstr(name, nsnap, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    auto create = D2D_API("kernel32", "CreateFileW", HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
    auto size_of = D2D_API("kernel32", "GetFileSizeEx", BOOL (WINAPI *)(HANDLE, int64_t *));
    auto close = D2D_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE));
    auto last_error = D2D_API("kernel32", "GetLastError", DWORD (WINAPI *)(void));
    auto failure = [&] { DWORD e = last_error(); return e ? (HRESULT)(0x80070000u | (e & 0xffff)) : E_FAIL; };
    HANDLE h = create((const WCHAR *)nsnap.c_str(), 0x80000000u /* GENERIC_READ */, 1 /* FILE_SHARE_READ */, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    if (h == (HANDLE)(intptr_t)-1) return failure();
    int64_t n = 0;
    DWORD got = 0;
    HRESULT hr = S_OK;
    std::unique_ptr<BYTE[]> p;
    if (!size_of(h, &n)) hr = failure();
    else if (n < 128 || n > (int64_t)UINT32_MAX || (uint64_t)n > (uint64_t)SIZE_MAX) hr = E_INVALIDARG;   /* no profile / UINT32 API width */
    else {
        p.reset(new (std::nothrow) BYTE[(size_t)n]);
        if (!p) hr = E_OUTOFMEMORY;
        else {
            uint64_t off = 0;
            while (off < (uint64_t)n) {
                DWORD want = (uint64_t)n - off > (16u << 20) ? (16u << 20) : (DWORD)((uint64_t)n - off);
                DWORD chunk = 0;
                if (!tt_file_read_host(h, p.get() + off, want, &chunk, nullptr)) { hr = failure(); break; }
                if (!chunk) break;
                off += chunk;
            }
            got = (DWORD)off;
        }
    }
    close(h);
    return FAILED(hr) ? hr : color_context_adopt(f, D2D1_COLOR_SPACE_CUSTOM, std::move(p), got, out);
}
HRESULT color_context_from_wic(Factory *f, IWICColorContext_ *wic, ID2D1ColorContext **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<ID2D1ColorContext *>(nullptr))) return E_POINTER;
    if (!wic || !tt_probe_com_iface(wic, 9, true)) return E_INVALIDARG;
    tt::SelfPin<Factory> f_pin(f);
    struct WicCCBuf { DWORD type; UINT n; UINT got; UINT exif; };
    auto *wb = (WicCCBuf *)tt_heap_alloc(sizeof(WicCCBuf), true);
    if (!wb) return E_OUTOFMEMORY;
    tt::UnwindUndo wb_undo(wb, tt_heap_free);
    HRESULT hr;
    { tt::AppCall ac; hr = wic->GetType(&wb->type); }
    if (FAILED(hr)) { wb_undo.end(); tt_heap_free(wb); return hr; }
    if (wb->type == 1 /* WICColorContextProfile */) {
        { tt::AppCall ac; hr = wic->GetProfileBytes(0, nullptr, &wb->n); }
        UINT n = wb->n;
        if (FAILED(hr)) { wb_undo.end(); tt_heap_free(wb); return hr; }
        if (n < 128) { wb_undo.end(); tt_heap_free(wb); return E_INVALIDARG; }
        BYTE *gbuf = (BYTE *)tt_heap_alloc(n, false);
        if (!gbuf) { wb_undo.end(); tt_heap_free(wb); return E_OUTOFMEMORY; }
        {
            tt::UnwindUndo gbuf_undo(gbuf, tt_heap_free);
            tt::AppCall ac;
            hr = wic->GetProfileBytes(n, gbuf, &wb->got);
        }
        UINT got = wb->got;
        wb_undo.end();
        tt_heap_free(wb);
        if (FAILED(hr)) { tt_heap_free(gbuf); return hr; }
        std::unique_ptr<BYTE[]> p(new (std::nothrow) BYTE[n]);
        if (!p) { tt_heap_free(gbuf); return E_OUTOFMEMORY; }
        UINT copy_n = std::min(n, got);
        memcpy(p.get(), gbuf, copy_n);
        tt_heap_free(gbuf);
        return color_context_adopt(f, D2D1_COLOR_SPACE_CUSTOM, std::move(p), copy_n, out);
    }
    if (wb->type != 2 /* WICColorContextExifColorSpace */) { wb_undo.end(); tt_heap_free(wb); return E_INVALIDARG; }
    { tt::AppCall ac; hr = wic->GetExifColorSpace(&wb->exif); }
    UINT exif = wb->exif;
    wb_undo.end();
    tt_heap_free(wb);
    if (FAILED(hr)) return hr;
    if (exif == 1) return color_context_adopt(f, D2D1_COLOR_SPACE_SRGB, {}, 0, out);
    if (exif == 2) {
        /* Standard Adobe RGB (1998) ICC v2.1 profile (D50-adapted primaries, D65 wtpt, gamma 563/256) */
        constexpr UINT32 kSize = 468;
        std::unique_ptr<BYTE[]> p(new (std::nothrow) BYTE[kSize]());
        if (!p) return E_OUTOFMEMORY;
        BYTE *b = p.get();
        auto be32 = [&](UINT32 off, uint32_t v) {
            b[off] = (BYTE)(v >> 24); b[off + 1] = (BYTE)(v >> 16); b[off + 2] = (BYTE)(v >> 8); b[off + 3] = (BYTE)v;
        };
        auto be16 = [&](UINT32 off, uint16_t v) { b[off] = (BYTE)(v >> 8); b[off + 1] = (BYTE)v; };
        be32(0, kSize);
        be32(8, 0x02100000u);
        memcpy(b + 12, "mntrRGB XYZ ", 12);
        memcpy(b + 36, "acsp", 4);
        be32(68, 0x0000F6D6u); be32(72, 0x00010000u); be32(76, 0x0000D32Du); /* D50 PCS illuminant */
        /* 9 tags: desc, cprt, wtpt, rXYZ, gXYZ, bXYZ, rTRC, gTRC, bTRC */
        be32(128, 9);
        struct Tag { const char *id; UINT32 off, sz; };
        static const Tag tags[9] = {
            { "desc", 240, 107 }, { "cprt", 348, 22 }, { "wtpt", 372, 20 },
            { "rXYZ", 392, 20 },  { "gXYZ", 412, 20 }, { "bXYZ", 432, 20 },
            { "rTRC", 452, 14 },  { "gTRC", 452, 14 }, { "bTRC", 452, 14 },
        };
        for (int i = 0; i < 9; i++) {
            UINT32 to = 132u + (UINT32)i * 12u;
            memcpy(b + to, tags[i].id, 4);
            be32(to + 4, tags[i].off);
            be32(to + 8, tags[i].sz);
        }
        memcpy(b + 240, "desc", 4); be32(248, 17); memcpy(b + 252, "Adobe RGB (1998)", 17);
        memcpy(b + 348, "text", 4); memcpy(b + 356, "Public Domain", 14);
        auto xyz = [&](UINT32 off, uint32_t x, uint32_t y, uint32_t z) {
            memcpy(b + off, "XYZ ", 4); be32(off + 8, x); be32(off + 12, y); be32(off + 16, z);
        };
        xyz(372, 0x0000F351u, 0x00010000u, 0x000116CCu); /* wtpt D65 */
        xyz(392, 0x00009C18u, 0x00004FA5u, 0x000004FCu); /* rXYZ Adobe RGB D50 */
        xyz(412, 0x0000348Du, 0x0000A02Cu, 0x00000F95u); /* gXYZ Adobe RGB D50 */
        xyz(432, 0x00002631u, 0x0000102Fu, 0x0000BE9Cu); /* bXYZ Adobe RGB D50 */
        memcpy(b + 452, "curv", 4); be32(460, 1); be16(464, 0x0233u); /* gamma 2.19921875 */
        return color_context_adopt(f, D2D1_COLOR_SPACE_CUSTOM, std::move(p), kSize, out);
    }
    TT_FIXME("d2d1: no colour context for EXIF colour space %u\n", exif);
    return E_INVALIDARG;
}
HRESULT bitmap_color(HRESULT hr, const D2D1_BITMAP_PROPERTIES1 *props, ID2D1Bitmap1 **b)
{
    if (FAILED(hr) || !props || !props->colorContext) return hr;
    auto *bm = (Bitmap *)*b;
    auto c = live_pin<ColorContext>(props->colorContext, ObjKind::ColorContext);
    if (!c) hr = E_INVALIDARG;
    else if (c->factory != bm->dev->factory) hr = D2DERR_WRONG_FACTORY;
    else { bm->color = c.detach(); return hr; }
    bm->Release();
    *b = nullptr;
    return hr;
}
/* ---- layers and drawing state blocks ---- */
HRESULT WINAPI Factory::CreateDrawingStateBlock(const D2D1_DRAWING_STATE_DESCRIPTION *d, IDWriteRenderingParams *p, ID2D1DrawingStateBlock **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    if (!tt_poke(out, (ID2D1DrawingStateBlock *)nullptr)) return E_POINTER;
    D2D1_DRAWING_STATE_DESCRIPTION dv;
    if (d && !tt_peek_copy(&dv, d, sizeof dv)) return E_INVALIDARG;
    if (p && !tt_probe_com_iface(p, 3, true)) return E_INVALIDARG;
    auto *s = new (std::nothrow) StateBlock(this);
    if (!s) return E_OUTOFMEMORY;
    tt::UnwindUndo s_u(static_cast<ID2D1DrawingStateBlock1 *>(s), [](void *q) { static_cast<ID2D1DrawingStateBlock1 *>(q)->Release(); });
    if (d) s->SetDescription(&dv);
    if (p) s->SetTextRenderingParams(p);
    s_u.end();
    s->publish();
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<ID2D1DrawingStateBlock *>(s))) {
        s->Release();
        return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI Factory::CreateDrawingStateBlock1(const D2D1_DRAWING_STATE_DESCRIPTION1 *d, IDWriteRenderingParams *p, ID2D1DrawingStateBlock1 **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    if (!tt_poke(out, (ID2D1DrawingStateBlock1 *)nullptr)) return E_POINTER;
    D2D1_DRAWING_STATE_DESCRIPTION1 dv;
    if (d && !tt_peek_copy(&dv, d, sizeof dv)) return E_INVALIDARG;
    if (p && !tt_probe_com_iface(p, 3, true)) return E_INVALIDARG;
    auto *s = new (std::nothrow) StateBlock(this);
    if (!s) return E_OUTOFMEMORY;
    tt::UnwindUndo s_u(static_cast<ID2D1DrawingStateBlock1 *>(s), [](void *q) { static_cast<ID2D1DrawingStateBlock1 *>(q)->Release(); });
    if (d) s->SetDescription1(&dv);
    if (p) s->SetTextRenderingParams(p);
    s_u.end();
    s->publish();
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<ID2D1DrawingStateBlock1 *>(s))) {
        s->Release();
        return E_POINTER;
    }
    return S_OK;
}

/* ---- ID2D1SvgGlyphStyle ---- */
struct SvgGlyphStyle final : Com<SvgGlyphStyle, ID2D1SvgGlyphStyle> {
    Factory *factory;
    tt::ComBox<ID2D1Brush> fill;
    tt::ComBox<ID2D1Brush> stroke;
    float stroke_width = 1.0f;
    FallibleVec<float> dashes;
    float dash_offset = 0.0f;
    explicit SvgGlyphStyle(Factory *f) : factory(f) { f->AddRef(); }
    void publish() { live_reg_obj(static_cast<ID2D1SvgGlyphStyle *>(this), this, this, ObjKind::SvgGlyphStyle); }
    void unpublish() { live_unreg(static_cast<ID2D1SvgGlyphStyle *>(this)); }
    ~SvgGlyphStyle() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SvgGlyphStyle *>(p);
        if (!self || tt_unwind_ending) return;
        self->unpublish();
        if (self->fill || self->stroke || self->factory) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *fn = self->fill.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); fn->release(); }
            if (auto *sn = self->stroke.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); sn->release(); }
            if (Factory *f = self->factory) { self->factory = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); f->Release(); }
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        static constexpr const GUID *const k_iids[] = { &IID_ID2D1Resource_, &IID_ID2D1SvgGlyphStyle };
        return d2d_qi_ms(static_cast<ID2D1SvgGlyphStyle *>(this), tt_refiid_ptr(iid), out, k_iids, 2);
    }
    void WINAPI GetFactory(ID2D1Factory **f) override
    {
        d2d_get_iface_ms(factory, reinterpret_cast<void **>(f));
    }
    HRESULT WINAPI SetFill(ID2D1Brush *b) override
    {
        ComPin self_pin(static_cast<ID2D1SvgGlyphStyle *>(this));
        tt::ComBox<ID2D1Brush> next, old;
        if (b) {
            auto c = brush_core(b);
            if (!c) return E_INVALIDARG;
            if (c->factory != factory) return D2DERR_WRONG_FACTORY;
            next = tt::ComBox<ID2D1Brush>::retain(b);
            if (!next) return E_OUTOFMEMORY;
        }
        { FLock l(factory); old = std::move(fill); fill = std::move(next); }
        return S_OK;
    }
    void WINAPI GetFill(ID2D1Brush **b) override
    {
        if (!b || !tt_mem_writable(b, sizeof(*b))) return;
        tt::ComBoxPin<ID2D1Brush> cur;
        {
            FLock l(factory);
            if (auto *n = fill.node()) { n->pin(); cur.set(n); }
        }
        ID2D1Brush *raw = cur.get();
        if (raw) {
            tt::com_addref_safe(raw);
            if (!tt_probe_poke_copy(b, &raw, sizeof(raw))) tt::com_release_safe(raw);
        } else {
            tt_probe_poke_copy(b, &raw, sizeof(raw));
        }
    }
    HRESULT WINAPI SetStroke(ID2D1Brush *b, FLOAT w, const FLOAT *d, UINT32 n, FLOAT off) override
    {
        ComPin self_pin(static_cast<ID2D1SvgGlyphStyle *>(this));
        if (!(w >= 0.0f) || !isfinite(w) || !isfinite(off)) return E_INVALIDARG;
        size_t dbytes = 0;
        if (n && (!d || !tt::checked_mul((size_t)n, sizeof(FLOAT), &dbytes) || !tt_mem_readable(d, dbytes))) return E_INVALIDARG;
        FallibleVec<float> *nd = nullptr;
        tt::UnwindUndo nd_u(nullptr, [](void *p) { if (p && !tt_unwind_ending) delete static_cast<FallibleVec<float> *>(p); });
        if (n) {
            nd = new (std::nothrow) FallibleVec<float>();
            if (!nd || !nd->resize(n)) { delete nd; return E_OUTOFMEMORY; }
            nd_u.held(nd);
            if (!tt_probe_peek_copy(nd->data(), d, dbytes)) { nd_u.end(); delete nd; return E_INVALIDARG; }
            for (float v : *nd) if (!(v >= 0.0f) || !isfinite(v)) { nd_u.end(); delete nd; return E_INVALIDARG; }
        }
        tt::ComBox<ID2D1Brush> next, old;
        if (b) {
            auto c = brush_core(b);
            if (!c) { nd_u.end(); delete nd; return E_INVALIDARG; }
            if (c->factory != factory) { nd_u.end(); delete nd; return D2DERR_WRONG_FACTORY; }
            next = tt::ComBox<ID2D1Brush>::retain(b);
            if (!next) { nd_u.end(); delete nd; return E_OUTOFMEMORY; }
        }
        {
            FLock l(factory);
            old = std::move(stroke);
            stroke = std::move(next);
            stroke_width = w;
            if (nd) dashes = std::move(*nd);
            else dashes.clear();
            dash_offset = off;
        }
        nd_u.end();
        delete nd;
        return S_OK;
    }
    UINT32 WINAPI GetStrokeDashesCount() override
    {
        FLock l(factory);
        return (UINT32)dashes.size();
    }
    void WINAPI GetStroke(ID2D1Brush **b, FLOAT *w, FLOAT *d, UINT32 n, FLOAT *off) override
    {
        size_t dbytes = 0;
        bool write_d = d && n && tt::checked_mul((size_t)n, sizeof(FLOAT), &dbytes) && tt_mem_writable(d, dbytes);
        bool write_b = b && tt_mem_writable(b, sizeof(*b));
        bool write_w = w && tt_mem_writable(w, sizeof(*w));
        bool write_off = off && tt_mem_writable(off, sizeof(*off));
        tt::ComBoxPin<ID2D1Brush> cur;
        float sw = 1.0f, doff = 0.0f;
        {
            FallibleVec<float> ds;
            {
                FLock l(factory);
                if (write_b) {
                    if (auto *n = stroke.node()) { n->pin(); cur.set(n); }
                }
                if (write_w) sw = stroke_width;
                if (write_d && !ds.copy_from(dashes)) write_d = false;
                if (write_off) doff = dash_offset;
            }
            if (write_w) tt_probe_poke_copy(w, &sw, sizeof(sw));
            if (write_d) {
                UINT32 copy = std::min(n, (UINT32)ds.size());
                if (copy) tt_probe_poke_copy(d, ds.data(), (size_t)copy * sizeof(FLOAT));
                float zero = 0.0f;
                for (UINT32 i = copy; i < n; i++) tt_probe_poke_copy(d + i, &zero, sizeof(zero));
            }
            if (write_off) tt_probe_poke_copy(off, &doff, sizeof(doff));
        } /* ds freed before guest AppCall in com_addref_safe */
        if (write_b) {
            ID2D1Brush *raw = cur.get();
            if (raw) {
                tt::com_addref_safe(raw);
                if (!tt_probe_poke_copy(b, &raw, sizeof(raw))) tt::com_release_safe(raw);
            } else {
                tt_probe_poke_copy(b, &raw, sizeof(raw));
            }
        }
    }
};

HRESULT svg_glyph_style_create(Factory *f, tt::IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<tt::IUnknown *>(nullptr))) return E_POINTER;
    auto *s = new (std::nothrow) SvgGlyphStyle(f);
    if (!s) return E_OUTOFMEMORY;
    s->publish();
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<tt::IUnknown *>(s))) { s->Release(); return E_POINTER; }
    return S_OK;
}
HRESULT svg_glyph_style_check(tt::IUnknown *style, Factory *f, ID2D1Brush **fill_out)
{
    if (fill_out) *fill_out = nullptr;
    if (!style) return S_OK;
    auto s = live_pin<SvgGlyphStyle>(style, ObjKind::SvgGlyphStyle);
    if (!s) return E_INVALIDARG;
    HRESULT hr = (f && s->factory != f) ? D2DERR_WRONG_FACTORY : S_OK;
    if (SUCCEEDED(hr) && fill_out) s->GetFill(fill_out);
    return hr;
}

/* ---- ID2D1GradientMesh ---- */
struct GradientMesh final : Com<GradientMesh, ID2D1GradientMesh> {
    Device *dev;
    FallibleVec<D2D1_GRADIENT_MESH_PATCH> patches;
    GradientMesh(Device *d, FallibleVec<D2D1_GRADIENT_MESH_PATCH> &&p) : dev(d), patches(std::move(p)) { d->AddRef(); }
    void publish() { live_reg_obj(static_cast<ID2D1GradientMesh *>(this), this, this, ObjKind::GradientMesh); }
    void unpublish() { live_unreg(static_cast<ID2D1GradientMesh *>(this)); }
    ~GradientMesh() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<GradientMesh *>(p);
        if (!self || tt_unwind_ending) return;
        self->unpublish();
        if (Device *d = self->dev) {
            self->dev = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::UnwindUndo retry(self, destroy);
            d->Release();
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        static constexpr const GUID *const k_iids[] = { &IID_ID2D1Resource_, &IID_ID2D1GradientMesh };
        return d2d_qi_ms(static_cast<ID2D1GradientMesh *>(this), tt_refiid_ptr(iid), out, k_iids, 2);
    }
    void WINAPI GetFactory(ID2D1Factory **f) override
    {
        d2d_get_iface_ms(dev->factory, reinterpret_cast<void **>(f));
    }
    UINT32 WINAPI GetPatchCount() override { return (UINT32)patches.size(); }
    HRESULT WINAPI GetPatches(UINT32 start, D2D1_GRADIENT_MESH_PATCH *out, UINT32 n) override
    {
        if (start > patches.size() || n > patches.size() - start) return E_INVALIDARG;
        size_t bytes = 0;
        if (n && (!out || !tt::checked_mul((size_t)n, sizeof(D2D1_GRADIENT_MESH_PATCH), &bytes) ||
                  !d2d_poke_copy_ms(out, patches.data() + start, bytes)))
            return E_INVALIDARG;
        return S_OK;
    }
};

HRESULT gradient_mesh_create(Device *d, const D2D1_GRADIENT_MESH_PATCH *patches, UINT32 n, tt::IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<tt::IUnknown *>(nullptr))) return E_POINTER;
    size_t pbytes = 0;
    if (!patches || !n || !tt::checked_mul((size_t)n, sizeof(*patches), &pbytes) || !tt_mem_readable(patches, pbytes)) return E_INVALIDARG;
    FallibleVec<D2D1_GRADIENT_MESH_PATCH> vec;
    if (!vec.resize(n)) return E_OUTOFMEMORY;
    if (!tt_peek_copy(vec.data(), patches, pbytes)) return E_INVALIDARG;
    for (const auto &p : vec) {
        if (p.topEdgeMode > 2u || p.leftEdgeMode > 2u || p.bottomEdgeMode > 2u || p.rightEdgeMode > 2u) return E_INVALIDARG;
    }
    auto *gm = new (std::nothrow) GradientMesh(d, std::move(vec));
    if (!gm) return E_OUTOFMEMORY;
    gm->publish();
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<tt::IUnknown *>(gm))) { gm->Release(); return E_POINTER; }
    return S_OK;
}
HRESULT gradient_mesh_patches(tt::IUnknown *mesh, Device *d, const D2D1_GRADIENT_MESH_PATCH **out, UINT32 *count,
                              tt::ComPtr<tt::IUnknown> *pin)
{
    if (out) *out = nullptr;
    if (count) *count = 0;
    if (pin) *pin = tt::ComPtr<tt::IUnknown>();
    auto gm = live_pin<GradientMesh>(mesh, ObjKind::GradientMesh);
    if (!gm) return E_INVALIDARG;
    HRESULT hr = S_OK;
    if (d) {
        if (gm->dev->factory != d->factory) hr = D2DERR_WRONG_FACTORY;
        else if (gm->dev->dev != d->dev) hr = D2DERR_WRONG_RESOURCE_DOMAIN;
    }
    if (SUCCEEDED(hr)) {
        if (out) *out = gm->patches.data();
        if (count) *count = (UINT32)gm->patches.size();
        if (pin) { *pin = tt::ComPtr<tt::IUnknown>(gm.detach()); return S_OK; }
    }
    return hr;
}
static D2D1_POINT_2F eval_bicubic(const D2D1_POINT_2F cp[16], float u, float v)
{
    float bu[4] = { (1 - u) * (1 - u) * (1 - u), 3 * u * (1 - u) * (1 - u), 3 * u * u * (1 - u), u * u * u };
    float bv[4] = { (1 - v) * (1 - v) * (1 - v), 3 * v * (1 - v) * (1 - v), 3 * v * v * (1 - v), v * v * v };
    float x = 0, y = 0;
    for (int r = 0; r < 4; r++) {
        for (int c = 0; c < 4; c++) {
            float w = bv[r] * bu[c];
            x += cp[r * 4 + c].x * w;
            y += cp[r * 4 + c].y * w;
        }
    }
    return { x, y };
}
HRESULT gradient_mesh_bounds(tt::IUnknown *mesh, Device *d, const Mat &xf, D2D1_RECT_F *bounds)
{
    if (!bounds || !tt_mem_writable(bounds, sizeof(*bounds))) return E_POINTER;
    const D2D1_GRADIENT_MESH_PATCH *ps = nullptr;
    UINT32 n = 0;
    tt::ComPtr<tt::IUnknown> pin;
    HRESULT hr = gradient_mesh_patches(mesh, d, &ps, &n, &pin);
    if (FAILED(hr)) return hr;
    D2D1_RECT_F r = { INFINITY, INFINITY, -INFINITY, -INFINITY };
    for (UINT32 i = 0; i < n; i++) {
        const D2D1_POINT_2F *cp = &ps[i].point00;
        for (int iy = 0; iy <= 8; iy++) {
            float v = iy / 8.0f;
            for (int ix = 0; ix <= 8; ix++) {
                D2D1_POINT_2F pt = eval_bicubic(cp, ix / 8.0f, v);
                Pt tp = apply(xf, { pt.x, pt.y });
                if (isfinite(tp.x) && isfinite(tp.y)) {
                    r.left = fminf(r.left, tp.x); r.top = fminf(r.top, tp.y);
                    r.right = fmaxf(r.right, tp.x); r.bottom = fmaxf(r.bottom, tp.y);
                }
            }
        }
    }
    D2D1_RECT_F res = r.left <= r.right ? r : D2D1_RECT_F{ 0, 0, 0, 0 };
    if (!tt_mem_writable(bounds, sizeof(*bounds)) || !tt_poke_copy(bounds, &res, sizeof res)) return E_POINTER;
    return S_OK;
}

/* ---- ID2D1GdiMetafile / ID2D1GdiMetafileSink ---- */
TT_GUID(IID_ISequentialStream_, 0x0c733a30, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IStream_, 0x0000000c, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
struct D2DStream_ : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *buf, ULONG n, ULONG *got) = 0;
    virtual HRESULT WINAPI Write(const void *buf, ULONG n, ULONG *put) = 0;
};
struct GdiMetafile final : Com<GdiMetafile, ID2D1GdiMetafile1> {
    struct Rec { size_t off; DWORD type, size; };
    Factory *factory;
    FallibleVec<BYTE> data;
    FallibleVec<Rec> recs;
    D2D1_RECT_F bounds = {};
    float dpix = 96.0f, dpiy = 96.0f;
    GdiMetafile(Factory *f, FallibleVec<BYTE> &&d, FallibleVec<Rec> &&r, D2D1_RECT_F b, float dx, float dy)
        : factory(f), data(std::move(d)), recs(std::move(r)), bounds(b), dpix(dx), dpiy(dy) { f->AddRef(); }
    void publish() { live_reg_obj(static_cast<ID2D1GdiMetafile1 *>(this), this, this, ObjKind::GdiMetafile); }
    void unpublish() { live_unreg(static_cast<ID2D1GdiMetafile1 *>(this)); }
    ~GdiMetafile() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<GdiMetafile *>(p);
        if (!self || tt_unwind_ending) return;
        self->unpublish();
        if (Factory *f = self->factory) {
            self->factory = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::UnwindUndo retry(self, destroy);
            f->Release();
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        static constexpr const GUID *const k_iids[] = { &IID_ID2D1Resource_, &IID_ID2D1GdiMetafile, &IID_ID2D1GdiMetafile1 };
        return d2d_qi_ms(static_cast<ID2D1GdiMetafile1 *>(this), tt_refiid_ptr(iid), out, k_iids, 3);
    }
    void WINAPI GetFactory(ID2D1Factory **f) override
    {
        d2d_get_iface_ms(factory, reinterpret_cast<void **>(f));
    }
    HRESULT WINAPI Stream(ID2D1GdiMetafileSink *sink) override
    {
        if (!sink || !tt_probe_com_iface(sink, 4, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<ID2D1GdiMetafile1 *>(this));
        struct SinkQiBuf { GUID iid; ID2D1GdiMetafileSink1 *sink1; };
        auto *sq = (SinkQiBuf *)tt_heap_alloc(sizeof(SinkQiBuf), true);
        if (!sq) return E_OUTOFMEMORY;
        refs.hold(sq, [](void *p) { tt_heap_free(p); });
        sq->iid = IID_ID2D1GdiMetafileSink1;
        DWORD max_pay = 0;
        for (const Rec &rec : recs) {
            DWORD psz = rec.size > 8 ? rec.size - 8 : 0;
            if (psz > max_pay) max_pay = psz;
        }
        BYTE *g_pay = nullptr;
        if (max_pay > 0) {
            g_pay = (BYTE *)tt_heap_alloc(max_pay, false);
            if (!g_pay) return E_OUTOFMEMORY;
            refs.hold(g_pay, [](void *p) { tt_heap_free(p); });
        }
        HRESULT hr = S_OK;
        {
            tt::AppCall ac;
            ID2D1GdiMetafileSink1 *sink1 = nullptr;
            if (SUCCEEDED(sink->QueryInterface(sq->iid, (void **)&sq->sink1)) && sq->sink1) {
                sink1 = sq->sink1;
                if (!tt_probe_com_iface(sink1, 5, true)) {
                    if (tt_probe_com_iface(sink1, 3, true)) sink1->Release();
                    return E_INVALIDARG;
                }
                refs.hold(sink1, [](void *p) { if (tt_probe_com_iface(p, 3, true)) { tt::AppCall ac; ((ID2D1GdiMetafileSink1 *)p)->Release(); } });
            } else {
                sink1 = nullptr;
            }
            for (const Rec &rec : recs) {
                DWORD payload_sz = rec.size > 8 ? rec.size - 8 : 0;
                const void *payload = nullptr;
                if (payload_sz) {
                    memcpy(g_pay, data.data() + rec.off + 8, payload_sz);
                    payload = g_pay;
                }
                hr = sink1 ? sink1->ProcessRecord1(rec.type, payload, payload_sz, 0)
                           : sink->ProcessRecord(rec.type, payload, payload_sz);
                if (FAILED(hr)) break;
            }
        }
        return hr;
    }
    HRESULT WINAPI GetBounds(D2D1_RECT_F *b) override
    {
        if (!b || !d2d_poke_copy_ms(b, &bounds, sizeof bounds)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetDpi(FLOAT *x, FLOAT *y) override
    {
        if (!x || !y || !tt_mem_writable(x, sizeof(*x)) || !tt_mem_writable(y, sizeof(*y))) return E_INVALIDARG;
        if (!d2d_poke_copy_ms(x, &dpix, sizeof dpix) || !d2d_poke_copy_ms(y, &dpiy, sizeof dpiy)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI GetSourceBounds(D2D1_RECT_F *b) override { return GetBounds(b); }
};
struct MetafileNullSink final : tt::Com<MetafileNullSink, ID2D1GdiMetafileSink> {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID2D1GdiMetafileSink }); }
    HRESULT WINAPI ProcessRecord(DWORD, const void *, DWORD) override { return S_OK; }
};

HRESULT WINAPI Factory::CreateGdiMetafile(tt::IUnknown *stream, tt::IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    if (!tt_poke(out, (tt::IUnknown *)nullptr)) return E_POINTER;
    if (!stream || !safe_com_vtable(stream)) return E_INVALIDARG;
    tt::CallRefs self_ref;
    AddRef();
    self_ref.hold(static_cast<ID2D1Factory1 *>(this));
    FallibleVec<BYTE> raw;
    HRESULT read_hr = S_OK;
    {
        auto *raw_heap = new (std::nothrow) FallibleVec<BYTE>();
        if (!raw_heap) return E_OUTOFMEMORY;
        tt::CallRefs refs;
        refs.hold(raw_heap, [](void *p) { delete (FallibleVec<BYTE> *)p; });
        struct MfReadBuf {
            BYTE chunk[4096];
            GUID iid_seq;
            GUID iid_stm;
            D2DStream_ *s;
            ULONG got;
        };
        auto *rb = (MfReadBuf *)tt_heap_alloc(sizeof(MfReadBuf), true);
        if (!rb) return E_OUTOFMEMORY;
        refs.hold(rb, [](void *p) { tt_heap_free(p); });
        rb->iid_seq = IID_ISequentialStream_;
        rb->iid_stm = IID_IStream_;
        D2DStream_ *s = nullptr;
        {
            tt::AppCall ac;
            if (FAILED(stream->QueryInterface(rb->iid_seq, (void **)&rb->s)) || !(s = rb->s)) {
                rb->s = nullptr;
                if (FAILED(stream->QueryInterface(rb->iid_stm, (void **)&rb->s)) || !(s = rb->s)) return E_INVALIDARG;
            }
            if (!tt_probe_com_iface(s, 5, true)) {
                if (tt_probe_com_iface(s, 3, true)) s->Release();
                return E_INVALIDARG;
            }
            refs.hold(s, [](void *p) { if (tt_probe_com_iface(p, 3, true)) { tt::AppCall ac; ((D2DStream_ *)p)->Release(); } });
            for (;;) {
                rb->got = 0;
                read_hr = s->Read(rb->chunk, (ULONG)sizeof(rb->chunk), &rb->got);
                if (FAILED(read_hr)) break;
                ULONG got = rb->got;
                if (got > sizeof(rb->chunk)) { read_hr = E_FAIL; break; }
                if (got && !raw_heap->append(rb->chunk, got)) { read_hr = E_OUTOFMEMORY; break; }
                if (!got) break;
            }
        }
        refs.undo(s);
        raw = std::move(*raw_heap);
    }
    if (FAILED(read_hr)) return read_hr;
    if (raw.size() < 88) return E_INVALIDARG;
    DWORD htype = 0, hsize = 0, sig = 0;
    memcpy(&htype, raw.data(), 4);
    memcpy(&hsize, raw.data() + 4, 4);
    memcpy(&sig, raw.data() + 40, 4);
    if (htype != 1u /* EMR_HEADER */ || hsize < 88u || (hsize & 3u) || hsize > raw.size() || sig != 0x464d4520u /* " EMF" */)
        return E_INVALIDARG;
    FallibleVec<GdiMetafile::Rec> recs;
    size_t pos = 0;
    while (pos < raw.size()) {
        if (raw.size() - pos < 8) return E_INVALIDARG;
        DWORD rtype = 0, rsize = 0;
        memcpy(&rtype, raw.data() + pos, 4);
        memcpy(&rsize, raw.data() + pos + 4, 4);
        if (rsize < 8u || (rsize & 3u) || rsize > raw.size() - pos) return E_INVALIDARG;
        if (!recs.push_back({ pos, rtype, rsize })) return E_OUTOFMEMORY;
        pos += rsize;
        if (rtype == 14u /* EMR_EOF */) break;
    }
    int32_t rclBounds[4] = {}, rclFrame[4] = {}, szlDev[2] = {}, szlMm[2] = {};
    memcpy(rclBounds, raw.data() + 8, 16);
    memcpy(rclFrame, raw.data() + 24, 16);
    memcpy(szlDev, raw.data() + 72, 8);
    memcpy(szlMm, raw.data() + 80, 8);
    float dx = (szlDev[0] > 0 && szlMm[0] > 0) ? (szlDev[0] * 25.4f / szlMm[0]) : 96.0f;
    float dy = (szlDev[1] > 0 && szlMm[1] > 0) ? (szlDev[1] * 25.4f / szlMm[1]) : 96.0f;
    if (!isfinite(dx) || !(dx > 0.0f)) dx = 96.0f;
    if (!isfinite(dy) || !(dy > 0.0f)) dy = 96.0f;
    D2D1_RECT_F b;
    if (rclFrame[2] > rclFrame[0] && rclFrame[3] > rclFrame[1]) {
        const float k = 96.0f / 2540.0f;
        b = { rclFrame[0] * k, rclFrame[1] * k, rclFrame[2] * k, rclFrame[3] * k };
    } else {
        b = { rclBounds[0] * 96.0f / dx, rclBounds[1] * 96.0f / dy, rclBounds[2] * 96.0f / dx, rclBounds[3] * 96.0f / dy };
    }
    auto *mf = new (std::nothrow) GdiMetafile(this, std::move(raw), std::move(recs), b, dx, dy);
    if (!mf) return E_OUTOFMEMORY;
    mf->publish();
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<tt::IUnknown *>(mf))) {
        mf->Release();
        return E_POINTER;
    }
    return S_OK;
}
HRESULT gdi_metafile_check(tt::IUnknown *mf, Factory *f, D2D1_RECT_F *bounds)
{
    auto g = live_pin<GdiMetafile>(mf, ObjKind::GdiMetafile);
    if (!g) return E_INVALIDARG;
    HRESULT hr = (f && g->factory != f) ? D2DERR_WRONG_FACTORY : S_OK;
    if (SUCCEEDED(hr) && bounds) *bounds = g->bounds;
    return hr;
}
HRESULT gdi_metafile_play(tt::IUnknown *mf, Factory *f)
{
    auto g = live_pin<GdiMetafile>(mf, ObjKind::GdiMetafile);
    if (!g) return E_INVALIDARG;
    if (f && g->factory != f) return D2DERR_WRONG_FACTORY;
    auto *sink = new (std::nothrow) MetafileNullSink();
    if (!sink) return E_OUTOFMEMORY;
    HRESULT hr = g->Stream(sink);
    sink->Release();
    return hr;
}

/* ---- ID2D1PrintControl ---- */
struct PrintTagSink final : tt::Com<PrintTagSink, ID2D1CommandSink4> {
    D2D1_TAG t1 = 0, t2 = 0;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { return qi(iid, out, { &IID_ID2D1CommandSink, &IID_ID2D1CommandSink1, &IID_ID2D1CommandSink2, &IID_ID2D1CommandSink3, &IID_ID2D1CommandSink4 }); }
    HRESULT WINAPI BeginDraw() override { return S_OK; }
    HRESULT WINAPI EndDraw() override { return S_OK; }
    HRESULT WINAPI SetAntialiasMode(UINT32) override { return S_OK; }
    HRESULT WINAPI SetTags(D2D1_TAG a, D2D1_TAG b) override { t1 = a; t2 = b; return S_OK; }
    HRESULT WINAPI SetTextAntialiasMode(UINT32) override { return S_OK; }
    HRESULT WINAPI SetTextRenderingParams(IDWriteRenderingParams *) override { return S_OK; }
    HRESULT WINAPI SetTransform(const D2D1_MATRIX_3X2_F *) override { return S_OK; }
    HRESULT WINAPI SetPrimitiveBlend(UINT32) override { return S_OK; }
    HRESULT WINAPI SetUnitMode(UINT32) override { return S_OK; }
    HRESULT WINAPI Clear(const D2D1_COLOR_F *) override { return S_OK; }
    HRESULT WINAPI DrawGlyphRun(D2D1_POINT_2F, const DWRITE_GLYPH_RUN *, const DWRITE_GLYPH_RUN_DESCRIPTION *, ID2D1Brush *, UINT32) override { return S_OK; }
    HRESULT WINAPI DrawLine(D2D1_POINT_2F, D2D1_POINT_2F, ID2D1Brush *, FLOAT, ID2D1StrokeStyle *) override { return S_OK; }
    HRESULT WINAPI DrawGeometry(ID2D1Geometry *, ID2D1Brush *, FLOAT, ID2D1StrokeStyle *) override { return S_OK; }
    HRESULT WINAPI DrawRectangle(const D2D1_RECT_F *, ID2D1Brush *, FLOAT, ID2D1StrokeStyle *) override { return S_OK; }
    HRESULT WINAPI DrawBitmap(ID2D1Bitmap *, const D2D1_RECT_F *, FLOAT, UINT32, const D2D1_RECT_F *, const D2D1_MATRIX_4X4_F *) override { return S_OK; }
    HRESULT WINAPI DrawImage(ID2D1Image *, const D2D1_POINT_2F *, const D2D1_RECT_F *, UINT32, UINT32) override { return S_OK; }
    HRESULT WINAPI DrawGdiMetafile(tt::IUnknown *, const D2D1_POINT_2F *) override { return S_OK; }
    HRESULT WINAPI FillMesh(tt::IUnknown *, ID2D1Brush *) override { return S_OK; }
    HRESULT WINAPI FillOpacityMask(ID2D1Bitmap *, ID2D1Brush *, const D2D1_RECT_F *, const D2D1_RECT_F *) override { return S_OK; }
    HRESULT WINAPI FillGeometry(ID2D1Geometry *, ID2D1Brush *, ID2D1Brush *) override { return S_OK; }
    HRESULT WINAPI FillRectangle(const D2D1_RECT_F *, ID2D1Brush *) override { return S_OK; }
    HRESULT WINAPI PushAxisAlignedClip(const D2D1_RECT_F *, UINT32) override { return S_OK; }
    HRESULT WINAPI PushLayer(const D2D1_LAYER_PARAMETERS *, ID2D1Layer *) override { return S_OK; }
    HRESULT WINAPI PopAxisAlignedClip() override { return S_OK; }
    HRESULT WINAPI PopLayer() override { return S_OK; }
    HRESULT WINAPI SetPrimitiveBlend1(UINT32) override { return S_OK; }
    HRESULT WINAPI DrawInk(tt::IUnknown *, ID2D1Brush *, tt::IUnknown *) override { return S_OK; }
    HRESULT WINAPI DrawGradientMesh(tt::IUnknown *) override { return S_OK; }
    HRESULT WINAPI DrawGdiMetafile1(tt::IUnknown *, const D2D1_RECT_F *, const D2D1_RECT_F *) override { return S_OK; }
    HRESULT WINAPI DrawSpriteBatch(tt::IUnknown *, UINT32, UINT32, ID2D1Bitmap *, UINT32, UINT32) override { return S_OK; }
    HRESULT WINAPI SetPrimitiveBlend2(UINT32) override { return S_OK; }
};
struct PrintControl final : ID2D1PrintControl {
    LONG refs_ = 1;
    Device *dev;
    tt::IUnknown *wic = nullptr;
    tt::IUnknown *doc_target = nullptr;
    D2D1_PRINT_CONTROL_PROPERTIES props;
    UINT32 pages = 0;
    bool closed = false;
    PrintControl(Device *d, tt::IUnknown *w, tt::IUnknown *t, const D2D1_PRINT_CONTROL_PROPERTIES &p)
        : dev(d), wic(w), doc_target(t), props(p)
    {
        /* Adopts caller-AddRef'd w and t so constructor never runs guest AppCalls. */
        d->AddRef();
    }
    ~PrintControl() = default;
    static void destroy(void *p)
    {
        auto *self = static_cast<PrintControl *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::UnwindUndo rearm(self, destroy);
            if (tt::IUnknown *t = self->doc_target) { self->doc_target = nullptr; tt::com_release_safe(t); }
            if (tt::IUnknown *w = self->wic) { self->wic = nullptr; tt::com_release_safe(w); }
            if (Device *d = self->dev) { self->dev = nullptr; d->Release(); }
            rearm.end();
        }
        delete self;
    }
    static uintptr_t TT_COLD_FN __attribute__((no_stack_protector, visibility("hidden"))) destroy_cold(uintptr_t self, uintptr_t)
    {
        destroy(reinterpret_cast<void *>(self));
        return 0;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) return (ULONG)TT_COLD_CALL(destroy_cold, this, 0);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        const GUID *piid = tt_refiid_ptr(iid);
        HRESULT hr = tt_com_qi_check1(piid, out, &IID_ID2D1PrintControl, true);
        if (hr != S_OK) return hr;
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<ID2D1PrintControl *>(this), static_cast<ID2D1PrintControl *>(this));
    }
    HRESULT WINAPI AddPage(ID2D1CommandList *cl_iface, D2D1_SIZE_F page_size, tt::IUnknown *ticket, D2D1_TAG *tag1, D2D1_TAG *tag2) override;
    HRESULT WINAPI TT_NOSP Close() override
    {
        tt::IUnknown *w = nullptr, *t = nullptr;
        {
            FLock l(dev->factory);
            if (closed) return D2DERR_PRINT_JOB_CLOSED;
            closed = true;
            w = wic; wic = nullptr;
            t = doc_target; doc_target = nullptr;
        }
        if (t || w) {
            tt::CallRefs refs;
            if (w) refs.hold(w, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
            if (t) tt::com_release_safe(t);
        }
        return S_OK;
    }
};
HRESULT WINAPI PrintControl::AddPage(ID2D1CommandList *cl_iface, D2D1_SIZE_F page_size, tt::IUnknown *ticket, D2D1_TAG *tag1, D2D1_TAG *tag2)
{
    ComPin self_pin(static_cast<ID2D1PrintControl *>(this));
    D2D1_TAG zero = 0;
    if (tag1 && (!tt_mem_writable(tag1, sizeof(*tag1)) || !tt_poke_copy(tag1, &zero, sizeof zero))) return E_INVALIDARG;
    if (tag2 && (!tt_mem_writable(tag2, sizeof(*tag2)) || !tt_poke_copy(tag2, &zero, sizeof zero))) return E_INVALIDARG;
    {
        FLock l(dev->factory);
        if (closed) return D2DERR_PRINT_JOB_CLOSED;
    }
    if (!cl_iface) return E_INVALIDARG;
    if (!(page_size.width > 0.0f && page_size.height > 0.0f) || !isfinite(page_size.width) || !isfinite(page_size.height))
        return E_INVALIDARG;
    if (ticket && !safe_com_vtable(ticket)) return E_INVALIDARG;
    auto cl = list_of(cl_iface);
    if (!cl) return E_INVALIDARG;
    if (cl->dev->factory != dev->factory) return D2DERR_WRONG_FACTORY;
    if (cl->dev->dev != dev->dev) return D2DERR_WRONG_RESOURCE_DOMAIN;
    HRESULT hr = cl->usable();
    if (FAILED(hr)) return hr;
    auto *sink = new (std::nothrow) PrintTagSink();
    if (!sink) return E_OUTOFMEMORY;
    hr = cl->Stream(sink);
    D2D1_TAG t1 = sink->t1, t2 = sink->t2;
    sink->Release();
    if (FAILED(hr)) return hr;
    {
        FLock l(dev->factory);
        if (closed) return D2DERR_PRINT_JOB_CLOSED;
        pages++;
    }
    if (tag1 && (!tt_mem_writable(tag1, sizeof(*tag1)) || !tt_poke_copy(tag1, &t1, sizeof t1))) return E_INVALIDARG;
    if (tag2 && (!tt_mem_writable(tag2, sizeof(*tag2)) || !tt_poke_copy(tag2, &t2, sizeof t2))) return E_INVALIDARG;
    return S_OK;
}
HRESULT WINAPI Device::CreatePrintControl(tt::IUnknown *wic, tt::IUnknown *target, const void *props_raw, tt::IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    if (!tt_poke(out, (tt::IUnknown *)nullptr)) return E_POINTER;
    if (!wic || !target || !safe_com_vtable(wic) || !safe_com_vtable(target)) return E_INVALIDARG;
    D2D1_PRINT_CONTROL_PROPERTIES p = { 0, 150.0f, D2D1_COLOR_SPACE_SRGB };
    if (props_raw) {
        if (!tt_mem_readable(props_raw, sizeof(p)) || !tt_peek_copy(&p, props_raw, sizeof(p))) return E_INVALIDARG;
        if (p.fontSubset > 2u || !(p.rasterDPI >= 0.0f) || !isfinite(p.rasterDPI) || p.colorSpace > 2u) return E_INVALIDARG;
    }
    tt::CallRefs refs;
    AddRef();
    refs.hold(this);
    { tt::AppCall ac; wic->AddRef(); }
    refs.hold(wic, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
    { tt::AppCall ac; target->AddRef(); }
    refs.hold(target, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
    auto *pc = new (std::nothrow) PrintControl(this, wic, target, p);
    if (!pc) return E_OUTOFMEMORY;
    refs.give(target);
    refs.give(wic);
    tt::IUnknown *res = pc;
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, res)) { pc->Release(); return E_POINTER; }
    return S_OK;
}

} // namespace d2d
using namespace d2d;

/* ---- exports ---- */
static WINAPI HRESULT tt_D2D1CreateFactory(UINT32 type, const GUID *iid, const D2D1_FACTORY_OPTIONS *opts, void **out)
{
    (void)opts;
    d2d_drain_retired_batches();
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)nullptr)) return E_INVALIDARG;
    GUID giid;
    if (!iid || type > D2D1_FACTORY_TYPE_MULTI_THREADED || !tt_peek_copy(&giid, iid, sizeof giid)) return E_INVALIDARG;
    auto *f = new (std::nothrow) Factory(type == D2D1_FACTORY_TYPE_MULTI_THREADED);
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->QueryInterface(giid, out);
    f->Release();
    return hr;
}
static WINAPI HRESULT tt_D2D1CreateDevice(tt::IUnknown *dxgi_device, const D2D1_CREATION_PROPERTIES *props, ID2D1Device **out)
{
    d2d_drain_retired_batches();
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<ID2D1Device *>(nullptr))) return E_INVALIDARG;
    if (!dxgi_device) return E_INVALIDARG;
    D2D1_CREATION_PROPERTIES pv = {};
    if (props) {
        if (!tt_peek_copy(&pv, props, sizeof pv)) return E_INVALIDARG;
        if (pv.threadingMode > 1) return E_INVALIDARG;
    }
    auto *f = new (std::nothrow) Factory(props && pv.threadingMode == 1);
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->CreateDevice(dxgi_device, out);
    f->Release();
    return hr;
}
static WINAPI HRESULT tt_D2D1CreateDeviceContext(tt::IUnknown *surface, const D2D1_CREATION_PROPERTIES *props, ID2D1DeviceContext **out)
{
    d2d_drain_retired_batches();
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<ID2D1DeviceContext *>(nullptr))) return E_INVALIDARG;
    if (!surface || !tt_probe_com_iface(surface, 8, true)) return E_INVALIDARG;
    D2D1_CREATION_PROPERTIES pv = {};
    if (props && !tt_peek_copy(&pv, props, sizeof pv)) return E_INVALIDARG;
    tt::CallRefs refs;
    tt::IUnknown *dxgidev = nullptr;
    HRESULT hr = d3d::surface_device(surface, IID_IDXGIDevice_, (void **)&dxgidev);
    if (FAILED(hr) || !dxgidev) return FAILED(hr) ? hr : E_INVALIDARG;
    refs.hold(dxgidev, d3d::rel_unwind);
    ID2D1Device *dev = nullptr;
    hr = tt_D2D1CreateDevice(dxgidev, props ? &pv : nullptr, &dev);
    refs.undo(dxgidev);
    if (FAILED(hr)) return hr;
    refs.hold(dev);
    ID2D1DeviceContext *ctx = nullptr;
    hr = dev->CreateDeviceContext(props ? pv.options : 0, &ctx);
    refs.undo(dev);
    if (FAILED(hr)) return hr;
    refs.hold(ctx);
    ID2D1Bitmap1 *b = nullptr;
    hr = ctx->CreateBitmapFromDxgiSurface(surface, nullptr, &b);
    if (FAILED(hr)) return hr;
    ctx->SetTarget(b);
    b->Release();
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, ctx)) return E_INVALIDARG;
    refs.give(ctx);
    return S_OK;
}
static WINAPI __attribute__((noinline, cold)) void d2d_sincos_slow(float x, float *s, float *c) { *s = sinf(x); *c = cosf(x); }
static WINAPI __attribute__((noinline, cold)) float d2d_tan_slow(float x) { return tanf(x); }
static inline bool d2d_sincos_d(float x, double *s, double *c)
{
    double q = x * 0.63661977236758134, aq = q < 0 ? -q : q;
    if (__builtin_expect(!(aq < 1048576.0), 0)) return false;
    int k = (int)(q + (q < 0 ? -0.5 : 0.5));
    double r = (x - k * 0x1.921fb544p+0) - k * 0x1.0b4611a626331p-34, r2 = r * r;
    double sn = r * (1 + r2 * (-1.0 / 6 + r2 * (1.0 / 120 + r2 * (-1.0 / 5040 + r2 * (1.0 / 362880 + r2 * (-1.0 / 39916800))))));
    double cs = 1 + r2 * (-0.5 + r2 * (1.0 / 24 + r2 * (-1.0 / 720 + r2 * (1.0 / 40320 + r2 * (-1.0 / 3628800 + r2 * (1.0 / 479001600))))));
    double sv = (k & 1) ? cs : sn, cv = (k & 1) ? sn : cs;
    if (k & 2) sv = -sv;
    if ((k + 1) & 2) cv = -cv;
    *s = sv;
    *c = cv;
    return true;
}
static inline void d2d_sincos(float x, float *s, float *c)
{
    double sv, cv;
    if (__builtin_expect(d2d_sincos_d(x, &sv, &cv), 1)) { *s = (float)sv; *c = (float)cv; return; }
    d2d_sincos_slow(x, s, c);
}
static inline float d2d_tan(float x)
{
    double sv, cv;
    if (__builtin_expect(d2d_sincos_d(x, &sv, &cv) && (cv < -1e-6 || cv > 1e-6), 1)) return (float)(sv / cv);
    return d2d_tan_slow(x);
}
static WINAPI TT_NOSP void tt_D2D1MakeRotateMatrix(FLOAT angle, D2D1_POINT_2F c, D2D1_MATRIX_3X2_F *m)
{
    if (!m) return;
    float s, co;
    d2d_sincos(angle * 3.14159265358979f / 180, &s, &co);
    D2D1_MATRIX_3X2_F r = { co, s, -s, co, c.x - c.x * co + c.y * s, c.y - c.x * s - c.y * co };
    tt_poke_copy(m, &r, sizeof r);
}
static WINAPI TT_NOSP void tt_D2D1MakeSkewMatrix(FLOAT ax, FLOAT ay, D2D1_POINT_2F c, D2D1_MATRIX_3X2_F *m)
{
    if (!m) return;
    float tx = d2d_tan(ax * 3.14159265358979f / 180), ty = d2d_tan(ay * 3.14159265358979f / 180);
    D2D1_MATRIX_3X2_F r = { 1, ty, tx, 1, -c.y * tx, -c.x * ty };
    tt_poke_copy(m, &r, sizeof r);
}
static WINAPI TT_NOSP BOOL tt_D2D1IsMatrixInvertible(const D2D1_MATRIX_3X2_F *m)
{
    D2D1_MATRIX_3X2_F v;
    if (!m || !tt_peek_copy(&v, m, sizeof v)) return FALSE;
    Mat i;
    return invert(v, &i);
}
static WINAPI TT_NOSP BOOL tt_D2D1InvertMatrix(D2D1_MATRIX_3X2_F *m)
{
    D2D1_MATRIX_3X2_F v;
    if (!m || !tt_peek_copy(&v, m, sizeof v)) return FALSE;
    Mat i;
    if (!invert(v, &i)) return FALSE;
    D2D1_MATRIX_3X2_F r = i;
    return tt_poke_copy(m, &r, sizeof r) ? TRUE : FALSE;
}
static WINAPI TT_NOSP void tt_D2D1SinCos(FLOAT a, FLOAT *s, FLOAT *c)
{
    float sv, cv;
    d2d_sincos(a, &sv, &cv);
    if (s) tt_poke(s, sv);
    if (c) tt_poke(c, cv);
}
static WINAPI TT_NOSP FLOAT tt_D2D1Tan(FLOAT a) { return d2d_tan(a); }
static WINAPI FLOAT tt_D2D1Vec3Length(FLOAT x, FLOAT y, FLOAT z) { return fast_sqrtf(x * x + y * y + z * z); }
static WINAPI TT_NOSP FLOAT tt_D2D1ComputeMaximumScaleFactor(const D2D1_MATRIX_3X2_F *m)
{
    D2D1_MATRIX_3X2_F v;
    if (!m || !tt_peek_copy(&v, m, sizeof v)) return 0;
    return max_scale(v);
}
static WINAPI D2D1_COLOR_F tt_D2D1ConvertColorSpace(UINT32 src, UINT32 dst, const D2D1_COLOR_F *c)
{
    /* D2D1_COLOR_SPACE_SRGB 1, SCRGB 2 (linear) */
    D2D1_COLOR_F r;
    if (!c || src < 1 || src > 2 || dst < 1 || dst > 2 || !tt_peek_copy(&r, c, sizeof r)) return { 0, 0, 0, 0 };
    if (src == dst) return r;
    float *ch[3] = { &r.r, &r.g, &r.b };
    for (float *v : ch) {
        float c0 = fminf(fmaxf(*v, 0.f), 1.f);
        *v = src == 1 ? srgb_to_linear(c0) : linear_to_srgb(c0);
    }
    return r;
}

static WINAPI void tt_D2D1GetGradientMeshInteriorPointsFromCoonsPatch(
    const D2D1_POINT_2F *p0, const D2D1_POINT_2F *p1, const D2D1_POINT_2F *p2, const D2D1_POINT_2F *p3,
    const D2D1_POINT_2F *p4, const D2D1_POINT_2F *p5, const D2D1_POINT_2F *p6, const D2D1_POINT_2F *p7,
    const D2D1_POINT_2F *p8, const D2D1_POINT_2F *p9, const D2D1_POINT_2F *p10, const D2D1_POINT_2F *p11,
    D2D1_POINT_2F *t11, D2D1_POINT_2F *t12, D2D1_POINT_2F *t21, D2D1_POINT_2F *t22)
{
    const D2D1_POINT_2F *in[12] = { p0, p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11 };
    D2D1_POINT_2F pt[12];
    for (int i = 0; i < 12; i++) if (!in[i] || !tt_peek_copy(&pt[i], in[i], sizeof pt[i])) return;
    auto coons = [](const D2D1_POINT_2F &c0, const D2D1_POINT_2F &a1, const D2D1_POINT_2F &a2,
                    const D2D1_POINT_2F &c1, const D2D1_POINT_2F &c2, const D2D1_POINT_2F &b1,
                    const D2D1_POINT_2F &b2, const D2D1_POINT_2F &c3) -> D2D1_POINT_2F {
        return {
            (-4.f * c0.x + 6.f * (a1.x + a2.x) - 2.f * (c1.x + c2.x) + 3.f * (b1.x + b2.x) - c3.x) / 9.f,
            (-4.f * c0.y + 6.f * (a1.y + a2.y) - 2.f * (c1.y + c2.y) + 3.f * (b1.y + b2.y) - c3.y) / 9.f
        };
    };
    auto put = [](D2D1_POINT_2F *dst, D2D1_POINT_2F v) {
        if (dst && tt_mem_writable(dst, sizeof(*dst))) tt_poke_copy(dst, &v, sizeof v);
    };
    put(t11, coons(pt[0], pt[11], pt[1], pt[9], pt[3], pt[8], pt[4], pt[6]));
    put(t12, coons(pt[3], pt[2], pt[4], pt[0], pt[6], pt[11], pt[7], pt[9]));
    put(t21, coons(pt[9], pt[10], pt[8], pt[0], pt[6], pt[1], pt[5], pt[3]));
    put(t22, coons(pt[6], pt[5], pt[7], pt[3], pt[9], pt[2], pt[10], pt[0]));
}

TT_EXPORTS("d2d1", d2d1, TT_X(D2D1CreateFactory), TT_X(D2D1CreateDevice), TT_X(D2D1CreateDeviceContext), TT_X(D2D1MakeRotateMatrix),
    TT_X(D2D1MakeSkewMatrix), TT_X(D2D1IsMatrixInvertible), TT_X(D2D1InvertMatrix), TT_X(D2D1SinCos), TT_X(D2D1Tan), TT_X(D2D1Vec3Length),
    TT_X(D2D1ComputeMaximumScaleFactor), TT_X(D2D1ConvertColorSpace), TT_X(D2D1GetGradientMeshInteriorPointsFromCoonsPatch))
