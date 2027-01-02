/* xaudio2_voice.cpp: the voice interfaces and IXAudio2 (split from xaudio2.cpp) */
#include "xaudio2_internal.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include <memory>
#include <new>
#define TT_NOSP __attribute__((no_stack_protector))

namespace tt_xa2 {

static WINAPI TT_NOSP __attribute__((noinline, noipa, used, section(".text"))) bool xa2_peek_guid(GUID *dst, const GUID *src) { return tt_peek_copy(dst, src, sizeof(GUID)); }
static WINAPI TT_NOSP __attribute__((noinline, noipa, used, section(".text"))) bool xa2_poke_copy(void *dst, const void *src, size_t n) { return tt_poke_copy(dst, src, n); }
static WINAPI TT_NOSP __attribute__((noinline, noipa, used, section(".text"))) bool xa2_poke_u32(void *dst, UINT32 val) { return tt_poke((UINT32 *)dst, val); }
static WINAPI TT_NOSP __attribute__((noinline, noipa, used, section(".text"))) bool wr_ptr(void *dst, void *val) { return tt_poke_copy(dst, &val, sizeof(val)); }

static WINAPI __attribute__((noinline, cold)) void com_release_cold(tt::IUnknown *u) { u->Release(); }

static WINAPI __attribute__((noinline, cold)) Pending *push_pending_ms(Engine *en, UINT32 opset, Voice *v, Voice *d, PendingOp op)
{
    return en->push_pending(opset, v, d, op);
}

static inline __attribute__((always_inline)) Send *voice_find_send(Voice *v, IXAudio2Voice *dst)
{
    if (!dst) return v->sends.size() == 1 ? &v->sends[0] : nullptr;
    for (Send &s : v->sends) if (s.dst->iface == dst) return &s;
    return nullptr;
}

static inline __attribute__((always_inline)) bool filter_ok_fast(const XAUDIO2_FILTER_PARAMETERS *p)
{
    return p && p->Type >= 0 && p->Type <= HighPassOnePoleFilter && p->Frequency >= 0.0f && p->Frequency <= 1.0f &&
           p->OneOverQ > 0.0f && p->OneOverQ <= 1.5f;
}

/* ------------------------------------------------------------------ voice interfaces */

static HRESULT lock_fx_list(std::vector<Fx> &list, UINT32 in_ch, UINT32 rate)
{
    tt_program_call prog;
    UINT32 ch = in_ch, maxf = rate / 100 + 2;
    for (Fx &f : list) if (f.locked) { f.locked = false; { tt::AppCall app; f.xapo->UnlockForProcess(); } }
    for (size_t i = 0; i < list.size(); i++) {
        Fx &f = list[i];
        WAVEFORMATEXTENSIBLE in = {}, out;
        in.Format.wFormatTag = 3; in.Format.nChannels = (WORD)ch; in.Format.nSamplesPerSec = rate; in.Format.wBitsPerSample = 32;
        in.Format.nBlockAlign = (WORD)(4 * ch); in.Format.nAvgBytesPerSec = rate * 4 * ch;
        out = in;
        out.Format.nChannels = (WORD)f.out_ch; out.Format.nBlockAlign = (WORD)(4 * f.out_ch); out.Format.nAvgBytesPerSec = rate * 4 * f.out_ch;
        XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS li = { &in.Format, maxf }, lo = { &out.Format, maxf };
        HRESULT hr;
        { tt::AppCall app; hr = f.xapo->LockForProcess(1, &li, 1, &lo); }
        if (hr != S_OK) {
            for (size_t j = 0; j < i; j++) {
                if (list[j].locked) { list[j].locked = false; { tt::AppCall app; list[j].xapo->UnlockForProcess(); } }
            }
            return XAUDIO2_E_INVALID_CALL;
        }
        f.locked = true;
        ch = f.out_ch;
    }
    return S_OK;
}

/* Builds and locks an effect chain WITHOUT Engine::lock; caller holds nfx in FxHold so SEH unwinds clean up. */
static HRESULT build_and_lock_fx(const XAUDIO2_EFFECT_CHAIN *chain, UINT32 in_ch, UINT32 rate, std::vector<Fx> &nfx, UINT32 *out_ch)
{
    nfx.clear();
    XAUDIO2_EFFECT_CHAIN c = {};
    if (chain) {
        if (!tt_mem_readable(chain, sizeof c) || !tt_peek_copy(&c, chain, sizeof c)) return XAUDIO2_E_INVALID_CALL;
        if (c.EffectCount) {
            size_t bytes = 0;
            if (!c.pEffectDescriptors || !tt::checked_mul((size_t)c.EffectCount, sizeof(XAUDIO2_EFFECT_DESCRIPTOR), &bytes) ||
                !tt_mem_readable(c.pEffectDescriptors, bytes))
                return XAUDIO2_E_INVALID_CALL;
        }
    }
    UINT32 ch = in_ch;
    HRESULT hr = S_OK;
    for (UINT32 i = 0; i < c.EffectCount; i++) {
        XAUDIO2_EFFECT_DESCRIPTOR d = {};
        if (!tt_peek_copy(&d, &c.pEffectDescriptors[i], sizeof d)) { hr = XAUDIO2_E_INVALID_CALL; break; }
        Fx f = {};
        if (!d.pEffect || !tt_probe_com_slots(d.pEffect, { 0 }, false) ||
            !d.OutputChannels || d.OutputChannels > XAUDIO2_MAX_AUDIO_CHANNELS) { hr = XAUDIO2_E_INVALID_CALL; break; }
        if (!tt::try_vec_grow(nfx, nfx.size() + 1)) { hr = E_OUTOFMEMORY; break; }
        HRESULT qhr;
        GUID iid_xapo = IID_IXAPO;
        asm volatile("" : "+m"(iid_xapo));
        { tt_program_call prog; tt::AppCall app; qhr = d.pEffect->QueryInterface(iid_xapo, (void **)&f.xapo); }
        if (qhr != S_OK || !f.xapo) { hr = XAUDIO2_E_INVALID_CALL; break; }
        if (!tt_probe_com_slots(f.xapo, { 2, 3, 8, 9, 10 }, false)) {
            tt::com_release_safe(f.xapo);
            hr = XAUDIO2_E_INVALID_CALL;
            break;
        }
        /* Push immediately so FxHold's unwind guard owns f.xapo across subsequent guest COM calls. */
        nfx.push_back(f);
        Fx &slot = nfx.back();
        XAPO_REGISTRATION_PROPERTIES *rp = nullptr;
        UINT32 fl = 0;
        HRESULT rhr;
        { tt_program_call prog; tt::AppCall app; rhr = slot.xapo->GetRegistrationProperties(&rp); }
        if (rhr == S_OK && rp) {
            XAPO_REGISTRATION_PROPERTIES rp_snap = {};
            if (tt_mem_readable(rp, sizeof(rp_snap)) && tt_peek_copy(&rp_snap, rp, sizeof(rp_snap))) fl = rp_snap.Flags;
            tt_CoTaskMemFree(rp);
        }
        if ((fl & XAPO_FLAG_CHANNELS_MUST_MATCH) && d.OutputChannels != ch) {
            hr = XAUDIO2_E_INVALID_CALL;
            break;
        }
        slot.inplace = fl & (XAPO_FLAG_INPLACE_SUPPORTED | XAPO_FLAG_INPLACE_REQUIRED);
        slot.enabled = d.InitialState;
        slot.out_ch = d.OutputChannels;
        IXAPOParameters *raw_params = nullptr;
        GUID iid_params = IID_IXAPOParameters;
        asm volatile("" : "+m"(iid_params));
        { tt_program_call prog; tt::AppCall app; qhr = d.pEffect->QueryInterface(iid_params, (void **)&raw_params); }
        if (qhr == S_OK && raw_params) {
            if (!tt_probe_com_slots(raw_params, { 2, 3, 4 }, false)) {
                tt::com_release_safe(raw_params);
                hr = XAUDIO2_E_INVALID_CALL;
                break;
            }
            slot.params = new (std::nothrow) FxParamsBox(raw_params);
            if (!slot.params) {
                tt::com_release_safe(raw_params);
                hr = E_OUTOFMEMORY;
                break;
            }
        }
        ch = d.OutputChannels;
    }
    if (hr != S_OK || (!nfx.empty() && (hr = lock_fx_list(nfx, in_ch, rate)) != S_OK)) {
        release_fx_list(nfx);
        return hr;
    }
    *out_ch = ch;
    return S_OK;
}

struct SendSnapIn {
    bool has = false;
    UINT32 count = 0;
    XAUDIO2_SEND_DESCRIPTOR sbo[8];
    std::unique_ptr<XAUDIO2_SEND_DESCRIPTOR[]> heap;
    const XAUDIO2_SEND_DESCRIPTOR *data() const { return heap ? heap.get() : sbo; }
};

/* Snapshot guest XAUDIO2_VOICE_SENDS off Engine::lock so concurrent VirtualFree/VirtualProtect cannot fault under lock. */
static HRESULT snap_sends(const XAUDIO2_VOICE_SENDS *sends, SendSnapIn *out)
{
    if (!sends) return S_OK;
    XAUDIO2_VOICE_SENDS vs = {};
    if (!tt_peek_copy(&vs, sends, sizeof vs)) return XAUDIO2_E_INVALID_CALL;
    out->has = true;
    out->count = vs.SendCount;
    if (!vs.SendCount) return S_OK;
    size_t bytes = 0;
    if (!vs.pSends || !tt::checked_mul((size_t)vs.SendCount, sizeof(XAUDIO2_SEND_DESCRIPTOR), &bytes))
        return XAUDIO2_E_INVALID_CALL;
    XAUDIO2_SEND_DESCRIPTOR *dst = out->sbo;
    if (vs.SendCount > sizeof(out->sbo) / sizeof(out->sbo[0])) {
        if (!tt_mem_readable(vs.pSends, bytes)) return XAUDIO2_E_INVALID_CALL;
        out->heap.reset(new (std::nothrow) XAUDIO2_SEND_DESCRIPTOR[vs.SendCount]);
        if (!out->heap) return E_OUTOFMEMORY;
        dst = out->heap.get();
    }
    if (!tt_peek_copy(dst, vs.pSends, bytes)) return XAUDIO2_E_INVALID_CALL;
    return S_OK;
}

HRESULT set_sends(Engine *e, Voice *v, const SendSnapIn &sends, std::vector<Send> *old_sends = nullptr)
{
    std::vector<Send> ns;
    if (!sends.has) {   /* default: the mastering voice */
        if (v->kind == MASTER) return S_OK;
        if (!e->master || e->master->dead) return XAUDIO2_E_INVALID_CALL;
        if (!tt::try_vec_grow(ns, ns.size() + 1)) return E_OUTOFMEMORY;
        ns.push_back({ e->master, 0, {} });
    } else {
        if (v->kind == MASTER && sends.count) return XAUDIO2_E_INVALID_CALL;
        const XAUDIO2_SEND_DESCRIPTOR *sd_arr = sends.data();
        for (UINT32 i = 0; i < sends.count; i++) {
            const XAUDIO2_SEND_DESCRIPTOR &sd = sd_arr[i];
            Voice *d = e->find(sd.pOutputVoice);
            if (!d || d->dead || d == v || d->kind == SOURCE) return XAUDIO2_E_INVALID_CALL;
            /* 2.8+: only to a later processing stage */
            if (v->kind == SUBMIX && d->kind == SUBMIX && d->stage <= v->stage)
                return XAUDIO2_E_INVALID_CALL;
            for (Send &s : ns) if (s.dst == d) return XAUDIO2_E_INVALID_CALL;
            if (!ns.empty() && ns[0].dst->in_rate != d->in_rate) return XAUDIO2_E_INVALID_CALL;   /* one output rate */
            if (!tt::try_vec_grow(ns, ns.size() + 1)) return E_OUTOFMEMORY;
            ns.push_back({ d, sd.Flags, {} });   /* (a {} for the filter made it one that lets nothing through) */
        }
    }
    if (v->kind == SOURCE && (v->flags & XAUDIO2_VOICE_NOSRC) && !ns.empty() && ns[0].dst->in_rate != v->in_rate) return XAUDIO2_E_INVALID_CALL;
    UINT32 och = v->out_ch ? v->out_ch : v->in_ch;
    DWORD smask = och == v->in_ch && v->in_mask ? v->in_mask : default_mask(och);
    size_t total_mat = 0;
    for (Send &s : ns) {   /* matrices of kept outputs stay */
        size_t msz = (size_t)och * s.dst->in_ch;
        total_mat += msz;
        bool kept = false;
        for (Send &o : v->sends) if (o.dst == s.dst && o.m.size() == msz) {
            if (!tt::try_vec_grow(s.m, msz)) return E_OUTOFMEMORY;
            s.m.assign(o.m.begin(), o.m.end());
            s.filt = o.filt;
            if ((s.flags & XAUDIO2_SEND_USEFILTER) && o.fstate.size() == och) {
                if (!tt::try_vec_grow(s.fstate, och)) return E_OUTOFMEMORY;
                s.fstate.assign(o.fstate.begin(), o.fstate.end());
            }
            kept = true;
            break;
        }
        if (!kept) {
            if (!tt::try_vec_grow(s.m, msz)) return E_OUTOFMEMORY;
            s.m.resize(msz);
            default_matrix(och, smask, s.dst->in_ch, s.dst->in_mask, s.m.data());
        }
        if ((s.flags & XAUDIO2_SEND_USEFILTER) && s.fstate.size() < och) {
            if (!tt::try_vec_grow(s.fstate, och)) return E_OUTOFMEMORY;
            s.fstate.assign(och, Svf{});
        }
    }
    if (!e->reserve_snap(ns.size(), total_mat)) return E_OUTOFMEMORY;
    v->sends.swap(ns);
    if (old_sends) old_sends->swap(ns);
    return S_OK;
}

static WINAPI TT_NOSP __attribute__((noinline)) HRESULT voice_push_vol_pending(Voice *v, float vol, UINT32 opset)
{
    uint32_t vol_bits;
    memcpy(&vol_bits, &vol, sizeof vol_bits);
    EngineHold l(v->e->lock);
    Pending *pd = push_pending_ms(v->e, opset, v, nullptr, OP_VOL);
    if (__builtin_expect(!pd, 0)) return E_OUTOFMEMORY;
    memcpy(&pd->fval, &vol_bits, sizeof vol_bits);
    return S_OK;
}
static WINAPI TT_NOSP __attribute__((noinline)) HRESULT voice_push_filter_pending(Voice *v, const XAUDIO2_FILTER_PARAMETERS *fp, UINT32 opset)
{
    EngineHold l(v->e->lock);
    if (__builtin_expect(v->kind == MASTER || !(v->flags & XAUDIO2_VOICE_USEFILTER), 0)) return XAUDIO2_E_INVALID_CALL;
    Pending *pd = push_pending_ms(v->e, opset, v, nullptr, OP_FILTER);
    if (__builtin_expect(!pd, 0)) return E_OUTOFMEMORY;
    pd->filt = *fp;
    return S_OK;
}
static WINAPI TT_NOSP __attribute__((noinline)) HRESULT voice_push_out_filter_pending(Voice *v, IXAudio2Voice *dst, const XAUDIO2_FILTER_PARAMETERS *fp, UINT32 opset)
{
    EngineHold l(v->e->lock);
    Send *s = voice_find_send(v, dst);
    if (__builtin_expect(!s || !(s->flags & XAUDIO2_SEND_USEFILTER), 0)) return XAUDIO2_E_INVALID_CALL;
    Pending *pd = push_pending_ms(v->e, opset, v, s->dst, OP_OUT_FILTER);
    if (__builtin_expect(!pd, 0)) return E_OUTOFMEMORY;
    pd->filt = *fp;
    return S_OK;
}
static WINAPI TT_NOSP __attribute__((noinline)) HRESULT voice_push_chvol_pending(Voice *v, UINT32 n, const float *lv, UINT32 opset)
{
    EngineHold l(v->e->lock);
    UINT32 ch = v->out_ch ? v->out_ch : v->in_ch;
    if (__builtin_expect(n != ch, 0)) return XAUDIO2_E_INVALID_CALL;
    Pending *pd = push_pending_ms(v->e, opset, v, nullptr, OP_CHVOL);
    if (__builtin_expect(!pd, 0)) return E_OUTOFMEMORY;
    pd->idx = n;
    for (UINT32 i = 0; i < n; i++) { pd->fbuf[i] = lv[i]; __asm__ volatile("" : : : "memory"); }
    return S_OK;
}
static WINAPI TT_NOSP __attribute__((noinline)) HRESULT voice_push_matrix_pending(Voice *v, IXAudio2Voice *dst, UINT32 sch, UINT32 dch, const float *sbuf, UINT32 opset)
{
    EngineHold l(v->e->lock);
    Send *s = voice_find_send(v, dst);
    UINT32 och = v->out_ch ? v->out_ch : v->in_ch;
    if (__builtin_expect(!s || sch != och || dch != s->dst->in_ch, 0)) return XAUDIO2_E_INVALID_CALL;
    UINT32 cnt = sch * dch;
    Pending *pd = push_pending_ms(v->e, opset, v, s->dst, OP_MATRIX);
    if (__builtin_expect(!pd, 0)) return E_OUTOFMEMORY;
    pd->idx = cnt;
    for (UINT32 i = 0; i < cnt; i++) { pd->fbuf[i] = sbuf[i]; __asm__ volatile("" : : : "memory"); }
    return S_OK;
}
static WINAPI TT_NOSP __attribute__((noinline)) HRESULT voice_set_filter(Voice *v, const XAUDIO2_FILTER_PARAMETERS *p, UINT32 opset)
{
    uint32_t raw[3];
    if (__builtin_expect(!tt_peek_copy(raw, p, sizeof raw), 0)) return XAUDIO2_E_INVALID_CALL;
    XAUDIO2_FILTER_PARAMETERS fp;
    memcpy(&fp, raw, sizeof fp);
    if (__builtin_expect(!filter_ok_fast(&fp), 0)) return XAUDIO2_E_INVALID_CALL;
    if (__builtin_expect(opset != XAUDIO2_COMMIT_NOW, 0)) return voice_push_filter_pending(v, &fp, opset);
    EngineHold l(v->e->lock);
    if (__builtin_expect(v->kind == MASTER || !(v->flags & XAUDIO2_VOICE_USEFILTER), 0)) return XAUDIO2_E_INVALID_CALL;
    memcpy(&v->filt, raw, sizeof raw);
    return S_OK;
}
static WINAPI TT_NOSP __attribute__((noinline)) HRESULT voice_set_out_filter(Voice *v, IXAudio2Voice *dst, const XAUDIO2_FILTER_PARAMETERS *p, UINT32 opset)
{
    uint32_t raw[3];
    if (__builtin_expect(!tt_peek_copy(raw, p, sizeof raw), 0)) return XAUDIO2_E_INVALID_CALL;
    XAUDIO2_FILTER_PARAMETERS fp;
    memcpy(&fp, raw, sizeof fp);
    if (__builtin_expect(!filter_ok_fast(&fp), 0)) return XAUDIO2_E_INVALID_CALL;
    if (__builtin_expect(opset != XAUDIO2_COMMIT_NOW, 0)) return voice_push_out_filter_pending(v, dst, &fp, opset);
    EngineHold l(v->e->lock);
    Send *s = voice_find_send(v, dst);
    if (__builtin_expect(!s || !(s->flags & XAUDIO2_SEND_USEFILTER), 0)) return XAUDIO2_E_INVALID_CALL;
    memcpy(&s->filt, raw, sizeof raw);
    return S_OK;
}
static WINAPI TT_NOSP __attribute__((noinline)) HRESULT voice_enable_effect(Voice *v, UINT32 i, bool on, UINT32 opset)
{
    EngineHold l(v->e->lock);
    if (__builtin_expect(i >= v->fx.size(), 0)) return XAUDIO2_E_INVALID_CALL;
    if (__builtin_expect(opset == XAUDIO2_COMMIT_NOW, 1)) { v->fx[i].enabled = on; return S_OK; }
    Pending *pd = push_pending_ms(v->e, opset, v, nullptr, OP_FX_ENABLE);
    if (__builtin_expect(!pd, 0)) return E_OUTOFMEMORY;
    pd->idx = i; pd->flag = on;
    return S_OK;
}
static WINAPI __attribute__((noinline, cold)) HRESULT voice_set_output_matrix_slow(Voice *v, IXAudio2Voice *dst, UINT32 sch, UINT32 dch, const float *m, UINT32 opset)
{
    size_t cnt_sz = 0, bytes = 0;
    if (!tt::checked_mul((size_t)sch, (size_t)dch, &cnt_sz) || cnt_sz > UINT32_MAX ||
        !tt::checked_mul(cnt_sz, sizeof(float), &bytes))
        return XAUDIO2_E_INVALID_CALL;
    UINT32 cnt = (UINT32)cnt_sz;
    if (!tt_mem_readable(m, bytes)) return XAUDIO2_E_INVALID_CALL;
    float sbuf[XAUDIO2_MAX_AUDIO_CHANNELS];
    std::vector<float> lbig;
    const float *src = sbuf;
    if (cnt <= XAUDIO2_MAX_AUDIO_CHANNELS) {
        if (bytes && !tt_peek_copy(sbuf, m, bytes)) return XAUDIO2_E_INVALID_CALL;
    } else {
        if (!tt::try_vec_grow(lbig, cnt)) return E_OUTOFMEMORY;
        lbig.resize(cnt);
        if (!tt_peek_copy(lbig.data(), m, bytes)) return XAUDIO2_E_INVALID_CALL;
        src = lbig.data();
    }
    for (UINT32 i = 0; i < cnt; i++) if (!(fabsf(src[i]) <= XAUDIO2_MAX_VOLUME_LEVEL)) return XAUDIO2_E_INVALID_CALL;
    EngineHold l(v->e->lock);
    Send *s = voice_find_send(v, dst);
    UINT32 och = v->out_ch ? v->out_ch : v->in_ch;
    if (!s || sch != och || dch != s->dst->in_ch) return XAUDIO2_E_INVALID_CALL;
    if (opset == XAUDIO2_COMMIT_NOW) {
        if (s->m.size() == cnt && bytes) memcpy(s->m.data(), src, bytes);
        return S_OK;
    }
    Pending *pd = v->e->push_pending(opset, v, s->dst, OP_MATRIX);
    if (!pd) return E_OUTOFMEMORY;
    pd->idx = cnt;
    if (cnt <= XAUDIO2_MAX_AUDIO_CHANNELS) { if (bytes) memcpy(pd->fbuf, sbuf, bytes); }
    else pd->fbig.swap(lbig);
    return S_OK;
}
static WINAPI __attribute__((noinline, cold)) void voice_get_output_matrix_slow(Voice *v, IXAudio2Voice *dst, UINT32 sch, UINT32 dch, float *m)
{
    size_t cnt = 0, bytes = 0;
    if (!tt::checked_mul((size_t)sch, (size_t)dch, &cnt) || !tt::checked_mul(cnt, sizeof(float), &bytes))
        return;
    if (!tt_mem_writable(m, bytes)) return;
    std::vector<float> lbig;
    if (cnt) {
        if (!tt::try_vec_grow(lbig, cnt)) return;
        lbig.resize(cnt);
    }
    bool ok = false;
    {
        EngineHold l(v->e->lock);
        Send *s = voice_find_send(v, dst);
        UINT32 och = v->out_ch ? v->out_ch : v->in_ch;
        if (s && sch == och && dch == s->dst->in_ch && s->m.size() == cnt) {
            if (bytes) memcpy(lbig.data(), s->m.data(), bytes);
            ok = true;
        }
    }
    if (ok && bytes) (void)tt_poke_copy(m, lbig.data(), bytes);
}
static WINAPI __attribute__((noinline, cold)) HRESULT voice_set_output_voices(Voice *v, const XAUDIO2_VOICE_SENDS *sends)
{
    Engine *en = v->e;
    SendSnapIn ssnap;
    if (HRESULT sh = snap_sends(sends, &ssnap); sh != S_OK) return sh;
    struct SendHold {
        std::vector<Send> *v;
        tt::UnwindUndo undo;
        static void drop(void *p) { if (p && !tt_unwind_ending) delete static_cast<std::vector<Send> *>(p); }
        __attribute__((always_inline)) SendHold() : v(new (std::nothrow) std::vector<Send>()), undo(v, drop) {}
        ~SendHold() { if (v) { undo.end(); delete v; } }
        explicit operator bool() const { return v != nullptr; }
        std::vector<Send> &vec() { return *v; }
    } old_sends;
    if (!old_sends) return E_OUTOFMEMORY;
    FxHold relock_fx;
    if (!relock_fx) return E_OUTOFMEMORY;
    UINT32 old_rate = 0, new_rate = 0, in_ch = 0;
    {
        EngineHold l(en->lock);
        en->wait_idle(v, false, true, true);   /* wait unconditionally on fx_busy too: SetEffectChain may attach FX while waiting on dsp_busy (review 359 M1) */
        if (!en->alive(v)) return XAUDIO2_E_INVALID_CALL;
        old_rate = v->fx_rate;
        HRESULT hr = set_sends(en, v, ssnap, &old_sends.vec());
        if (hr != S_OK) return hr;
        if (v->kind != SOURCE || v->fx_rate == en->out_rate(v) || v->fx.empty()) return S_OK;
        new_rate = en->out_rate(v);
        in_ch = v->in_ch;
        relock_fx.vec().swap(v->fx);
    }
    ssnap.heap.reset();
    HRESULT hr = S_OK;
    for (;;) {
        hr = lock_fx_list(relock_fx.vec(), in_ch, new_rate);
        bool restored_ok = (hr != S_OK && old_rate && lock_fx_list(relock_fx.vec(), in_ch, old_rate) == S_OK);
        UINT32 next_rate = 0;
        {
            EngineHold l(en->lock);
            if (!en->alive(v)) break;
            en->wait_idle(v, false, true, true);   /* wait for unlocked mix_to_sends before mutating sends/fx */
            if (!en->alive(v)) break;
            if (hr != S_OK) {
                std::vector<Send> restored;
                for (Send &s : old_sends.vec()) if (en->alive(s.dst) && tt::try_vec_grow(restored, restored.size() + 1)) restored.push_back(std::move(s));
                UINT32 target_rate = restored.empty() ? v->in_rate : restored[0].dst->in_rate;
                bool keep_fx = restored_ok && v->fx.empty() && target_rate == old_rate;
                if (!keep_fx && v->fx.empty()) v->out_ch = v->in_ch;
                UINT32 och = v->out_ch ? v->out_ch : v->in_ch;
                DWORD smask = och == v->in_ch && v->in_mask ? v->in_mask : default_mask(och);
                size_t keep = 0, total_mat = 0;
                for (size_t si = 0; si < restored.size(); si++) {
                    Send &s = restored[si];
                    size_t msz = (size_t)och * s.dst->in_ch;
                    if (s.m.size() != msz) {
                        if (!tt::try_vec_grow(s.m, msz)) continue;
                        s.m.resize(msz);
                        default_matrix(och, smask, s.dst->in_ch, s.dst->in_mask, s.m.data());
                    }
                    if ((s.flags & XAUDIO2_SEND_USEFILTER) && s.fstate.size() < och) {
                        if (tt::try_vec_grow(s.fstate, och)) s.fstate.resize(och);
                    }
                    total_mat += s.m.size();
                    if (keep != si) restored[keep] = std::move(s);
                    keep++;
                }
                restored.resize(keep);
                (void)en->reserve_snap(restored.size(), total_mat);
                v->sends.swap(restored);
                if (keep_fx) {
                    v->fx.swap(relock_fx.vec());
                    v->fx_rate = old_rate;
                }
                break;
            }
            if (!v->fx.empty()) break;   /* concurrent SetEffectChain replaced fx */
            UINT32 cur_rate = en->out_rate(v);
            if (cur_rate != new_rate) {
                next_rate = cur_rate;
            } else {
                v->fx.swap(relock_fx.vec());
                v->fx_rate = new_rate;
                break;
            }
        }
        new_rate = next_rate;
    }
    return hr;
}
static WINAPI __attribute__((noinline, cold)) HRESULT voice_set_effect_chain(Voice *v, const XAUDIO2_EFFECT_CHAIN *chain)
{
    Engine *en = v->e;
    UINT32 in_ch = 0, rate = 0;
    {
        EngineHold l(en->lock);
        if (!en->alive(v)) return XAUDIO2_E_INVALID_CALL;
        in_ch = v->in_ch;
        rate = v->kind == SOURCE ? en->out_rate(v) : v->in_rate;
    }
    FxHold nfx, old_fx;
    if (!nfx || !old_fx) return E_OUTOFMEMORY;
    UINT32 out_ch = in_ch;
    HRESULT hr = build_and_lock_fx(chain, in_ch, rate, nfx.vec(), &out_ch);
    if (hr != S_OK) return hr;
    for (;;) {
        UINT32 relock_rate = 0;
        {
            EngineHold l(en->lock);
            if (!en->alive(v)) { hr = XAUDIO2_E_INVALID_CALL; break; }
            en->wait_idle(v, false, true, true);   /* the engine thread may be running the old chain or unlocked DSP */
            if (!en->alive(v)) { hr = XAUDIO2_E_INVALID_CALL; break; }
            UINT32 cur_rate = v->kind == SOURCE ? en->out_rate(v) : v->in_rate;
            if (!nfx.vec().empty() && cur_rate != rate) {
                relock_rate = cur_rate;
            } else {
                bool mats_ok = true;
                size_t total_mat = 0;
                for (Send &s : v->sends) {
                    size_t msz = (size_t)out_ch * s.dst->in_ch;
                    total_mat += msz;
                    if (s.m.size() != msz && !tt::try_vec_grow(s.m, msz)) { mats_ok = false; break; }
                    if ((s.flags & XAUDIO2_SEND_USEFILTER) && s.fstate.size() < out_ch && !tt::try_vec_grow(s.fstate, out_ch)) { mats_ok = false; break; }
                }
                if (!mats_ok || !en->reserve_snap(v->sends.size(), total_mat)) { hr = E_OUTOFMEMORY; break; }
                old_fx.vec().swap(v->fx);
                v->fx.swap(nfx.vec());
                v->fx_rate = rate;
                v->out_ch = out_ch;
                for (Send &s : v->sends) {   /* the output channel count may have changed */
                    if (s.m.size() != (size_t)v->out_ch * s.dst->in_ch) {
                        s.m.resize((size_t)v->out_ch * s.dst->in_ch);
                        default_matrix(v->out_ch, default_mask(v->out_ch), s.dst->in_ch, s.dst->in_mask, s.m.data());
                    }
                    if ((s.flags & XAUDIO2_SEND_USEFILTER) && s.fstate.size() < v->out_ch)
                        s.fstate.resize(v->out_ch);
                }
                v->presize_dsp(cur_rate, !v->fx.empty());
                hr = S_OK;
                break;
            }
        }
        rate = relock_rate;
        if ((hr = lock_fx_list(nfx.vec(), in_ch, rate)) != S_OK) break;
    }
    return hr;
}
static WINAPI __attribute__((noinline, cold)) HRESULT voice_set_effect_params(Voice *v, UINT32 i, const void *p, UINT32 size, UINT32 opset)
{
    if (size && (!p || !tt_mem_readable(p, size))) return XAUDIO2_E_INVALID_CALL;
    BYTE sbuf[XAUDIO2_MAX_AUDIO_CHANNELS * sizeof(float)];
    tt::TryBuf lbig;
    if (opset != XAUDIO2_COMMIT_NOW && size) {
        if (size <= sizeof sbuf) {
            if (!tt_probe_peek_copy(sbuf, p, size)) return XAUDIO2_E_INVALID_CALL;
        } else {
            BYTE chunk[2048];
            for (UINT32 off = 0; off < size; ) {
                UINT32 take = size - off < (UINT32)sizeof chunk ? size - off : (UINT32)sizeof chunk;
                if (!tt_probe_peek_copy(chunk, (const BYTE *)p + off, take)) return XAUDIO2_E_INVALID_CALL;
                if (!lbig.append(chunk, take)) return E_OUTOFMEMORY;
                off += take;
            }
        }
    }
    FxParamsBox *params = nullptr;
    {
        EngineHold l(v->e->lock);
        if (i >= v->fx.size() || !v->fx[i].params) return XAUDIO2_E_INVALID_CALL;
        if (opset != XAUDIO2_COMMIT_NOW) {
            Pending *pd = v->e->push_pending(opset, v, nullptr, OP_FX_PARAMS);
            if (!pd) return E_OUTOFMEMORY;
            pd->idx = i; pd->size = size;
            if (size <= sizeof pd->bbuf) { if (size) memcpy(pd->bbuf, sbuf, size); }
            else pd->bbig.swap(lbig);
            return S_OK;
        }
        params = v->fx[i].params;
        params->pin();
    }
    FxParamsPin pin(params);
    { tt_program_call prog; tt::AppCall app; params->p->SetParameters(p, size); }
    return S_OK;
}
static WINAPI __attribute__((noinline, cold)) HRESULT voice_get_effect_params(Voice *v, UINT32 i, void *p, UINT32 size)
{
    if (!p || (size && !tt_mem_writable(p, size))) return XAUDIO2_E_INVALID_CALL;
    FxParamsBox *params = nullptr;
    {
        EngineHold l(v->e->lock);
        if (i >= v->fx.size() || !v->fx[i].params) return XAUDIO2_E_INVALID_CALL;
        params = v->fx[i].params;
        params->pin();
    }
    FxParamsPin pin(params);
    { tt_program_call prog; tt::AppCall app; params->p->GetParameters(p, size); }
    return S_OK;
}
static WINAPI __attribute__((noinline, cold)) void voice_destroy(Voice *v, IXAudio2Voice *self)
{
    Engine *en = v->e;
    FxHold fx_hold;
    std::vector<Fx> fx_fallback;
    std::vector<Fx> &old_fx = fx_hold ? fx_hold.vec() : fx_fallback;
    MasterClient old_client = {};
    {
        EngineHold l(en->lock);
        if (!en->alive(v) || v->iface != self) return;
        if (en->used_as_output(v)) { TT_TRACE("xaudio2: DestroyVoice on a voice other voices still send to; ignored\n"); return; }
        if (v->kind == MASTER && en->has_other_voices(v)) { TT_TRACE("xaudio2: DestroyVoice on the mastering voice while other voices exist; ignored\n"); return; }
        /* Mark dead first so the engine skips further callbacks/effects/processing, while keeping v in
         * en->voices until wait_idle finishes so downstream/master voices cannot be destroyed while v's
         * unlocked DSP is still writing to their input buffers. */
        IXAudio2VoiceCallback *saved_cb = v->cb;
        bool saved_started = v->started;
        v->dead = true;
        v->cb = nullptr;
        v->started = false;
        en->wait_idle(v, true, true, true);
        if (!en->voices.contains(v)) return;
        if (en->used_as_output(v) || (v->kind == MASTER && en->has_other_voices(v))) {
            v->dead = false;
            v->cb = saved_cb;
            v->started = saved_started;
            return;
        }
        if (!v->fx.empty() && __atomic_load_n(&en->fx_busy, __ATOMIC_ACQUIRE) != v)
            old_fx.swap(v->fx);
        en->destroy_locked(v, false, old_fx, old_client);   /* frees this object too, unless in_pass defers to doomed */
    }
    release_master_client(old_client);
    if (!fx_hold) release_fx_list(fx_fallback);
}

template <class I> class VoiceImpl : public I {
protected:
    Voice *v_;
    Engine *e() { return v_->e; }
public:
    explicit VoiceImpl(Voice *v) : v_(v) { v->iface = this; }
    Voice *voice() { return v_; }
    void WINAPI TT_NOSP GetVoiceDetails(XAUDIO2_VOICE_DETAILS *d) override
    {
        if (__builtin_expect(!d || !probe_w(d, sizeof *d), 0)) return;
        XAUDIO2_VOICE_DETAILS snap;
        {
            EngineHold l(e()->lock);
            snap.CreationFlags = v_->flags; snap.ActiveFlags = v_->flags & XAUDIO2_VOICE_USEFILTER;
            snap.InputChannels = v_->in_ch; snap.InputSampleRate = v_->in_rate;
        }
        xa2_poke_copy(d, &snap, sizeof snap);
    }
    HRESULT WINAPI TT_NOSP SetOutputVoices(const XAUDIO2_VOICE_SENDS *sends) override { return voice_set_output_voices(v_, sends); }
    HRESULT WINAPI TT_NOSP SetEffectChain(const XAUDIO2_EFFECT_CHAIN *chain) override { return voice_set_effect_chain(v_, chain); }
    HRESULT WINAPI TT_NOSP EnableEffect(UINT32 i, UINT32 opset) override { return voice_enable_effect(v_, i, true, opset); }
    HRESULT WINAPI TT_NOSP DisableEffect(UINT32 i, UINT32 opset) override { return voice_enable_effect(v_, i, false, opset); }
    void WINAPI TT_NOSP GetEffectState(UINT32 i, BOOL *en) override
    {
        if (__builtin_expect(!en || !probe_w(en, sizeof *en), 0)) return;
        BOOL val = FALSE;
        bool ok = false;
        {
            EngineHold l(e()->lock);
            if (i < v_->fx.size()) { val = v_->fx[i].enabled; ok = true; }
        }
        if (ok) xa2_poke_u32(en, (UINT32)val);
    }
    HRESULT WINAPI TT_NOSP SetEffectParameters(UINT32 i, const void *p, UINT32 size, UINT32 opset) override
    {
        if (__builtin_expect(size && !p, 0)) return XAUDIO2_E_INVALID_CALL;
        return voice_set_effect_params(v_, i, p, size, opset);
    }
    HRESULT WINAPI TT_NOSP GetEffectParameters(UINT32 i, void *p, UINT32 size) override
    {
        if (__builtin_expect(!p, 0)) return XAUDIO2_E_INVALID_CALL;
        return voice_get_effect_params(v_, i, p, size);
    }
    HRESULT WINAPI TT_NOSP SetFilterParameters(const XAUDIO2_FILTER_PARAMETERS *p, UINT32 opset) override
    {
        if (__builtin_expect(!p, 0)) return XAUDIO2_E_INVALID_CALL;
        return voice_set_filter(v_, p, opset);
    }
    void WINAPI TT_NOSP GetFilterParameters(XAUDIO2_FILTER_PARAMETERS *p) override
    {
        if (__builtin_expect(!p || !probe_w(p, sizeof *p), 0)) return;
        XAUDIO2_FILTER_PARAMETERS fp;
        { EngineHold l(e()->lock); fp = v_->filt; }
        xa2_poke_copy(p, &fp, sizeof fp);
    }
    HRESULT WINAPI TT_NOSP SetOutputFilterParameters(IXAudio2Voice *dst, const XAUDIO2_FILTER_PARAMETERS *p, UINT32 opset) override
    {
        if (__builtin_expect(!p, 0)) return XAUDIO2_E_INVALID_CALL;
        return voice_set_out_filter(v_, dst, p, opset);
    }
    void WINAPI TT_NOSP GetOutputFilterParameters(IXAudio2Voice *dst, XAUDIO2_FILTER_PARAMETERS *p) override
    {
        if (__builtin_expect(!p || !probe_w(p, sizeof *p), 0)) return;
        XAUDIO2_FILTER_PARAMETERS fp = {};
        bool ok = false;
        {
            EngineHold l(e()->lock);
            Send *s = find_send(dst);
            if (s) { fp = s->filt; ok = true; }
        }
        if (ok) xa2_poke_copy(p, &fp, sizeof fp);
    }
    HRESULT WINAPI TT_NOSP SetVolume(float vol, UINT32 opset) override
    {
        if (__builtin_expect(!(fabsf(vol) <= XAUDIO2_MAX_VOLUME_LEVEL), 0)) return XAUDIO2_E_INVALID_CALL;
        if (__builtin_expect(opset != XAUDIO2_COMMIT_NOW, 0)) return voice_push_vol_pending(v_, vol, opset);
        EngineHold l(e()->lock);
        v_->vol = vol;
        return S_OK;
    }
    void WINAPI TT_NOSP GetVolume(float *vol) override
    {
        if (__builtin_expect(!vol || !probe_w(vol, sizeof *vol), 0)) return;
        uint32_t bits;
        { EngineHold l(e()->lock); memcpy(&bits, &v_->vol, sizeof bits); }
        xa2_poke_u32(vol, bits);
    }
    WINAPI TT_NOSP __attribute__((noinline)) HRESULT set_chvol_body(UINT32 n, const float *vols, UINT32 opset)
    {
        float lv[XAUDIO2_MAX_AUDIO_CHANNELS];
        if (__builtin_expect(!tt_peek_copy(lv, vols, (size_t)n * sizeof(float)), 0)) return XAUDIO2_E_INVALID_CALL;
        for (UINT32 i = 0; i < n; i++) {
            if (__builtin_expect(!(fabsf(lv[i]) <= XAUDIO2_MAX_VOLUME_LEVEL), 0)) return XAUDIO2_E_INVALID_CALL;
        }
        if (__builtin_expect(opset != XAUDIO2_COMMIT_NOW, 0)) return voice_push_chvol_pending(v_, n, lv, opset);
        EngineHold l(e()->lock);
        UINT32 ch = v_->out_ch ? v_->out_ch : v_->in_ch;
        if (__builtin_expect(n != ch, 0)) return XAUDIO2_E_INVALID_CALL;
        for (UINT32 i = 0; i < n; i++) v_->chvol[i] = lv[i];
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetChannelVolumes(UINT32 n, const float *vols, UINT32 opset) override
    {
        if (__builtin_expect(!vols || !n || n > XAUDIO2_MAX_AUDIO_CHANNELS, 0))
            return XAUDIO2_E_INVALID_CALL;
        return set_chvol_body(n, vols, opset);
    }
    void WINAPI TT_NOSP GetChannelVolumes(UINT32 n, float *vols) override
    {
        if (__builtin_expect(!vols || !n || n > XAUDIO2_MAX_AUDIO_CHANNELS || !probe_w(vols, (size_t)n * sizeof(float)), 0))
            return;
        float tmp[XAUDIO2_MAX_AUDIO_CHANNELS];
        {
            EngineHold l(e()->lock);
            for (UINT32 i = 0; i < n; i++) tmp[i] = v_->chvol[i];
        }
        xa2_poke_copy(vols, tmp, (size_t)n * sizeof(float));
    }
    HRESULT WINAPI TT_NOSP SetOutputMatrix(IXAudio2Voice *dst, UINT32 sch, UINT32 dch, const float *m, UINT32 opset) override
    {
        if (__builtin_expect(!m || !sch || !dch || sch > XAUDIO2_MAX_AUDIO_CHANNELS || dch > XAUDIO2_MAX_AUDIO_CHANNELS, 0))
            return XAUDIO2_E_INVALID_CALL;
        UINT32 cnt = sch * dch;
        if (__builtin_expect(cnt > XAUDIO2_MAX_AUDIO_CHANNELS, 0))
            return voice_set_output_matrix_slow(v_, dst, sch, dch, m, opset);
        float sbuf[XAUDIO2_MAX_AUDIO_CHANNELS];
        if (__builtin_expect(!tt_peek_copy(sbuf, m, (size_t)cnt * sizeof(float)), 0)) return XAUDIO2_E_INVALID_CALL;
        for (UINT32 i = 0; i < cnt; i++) {
            if (__builtin_expect(!(fabsf(sbuf[i]) <= XAUDIO2_MAX_VOLUME_LEVEL), 0)) return XAUDIO2_E_INVALID_CALL;
        }
        if (__builtin_expect(opset != XAUDIO2_COMMIT_NOW, 0))
            return voice_push_matrix_pending(v_, dst, sch, dch, sbuf, opset);
        EngineHold l(e()->lock);
        Send *s = find_send(dst);
        UINT32 och = v_->out_ch ? v_->out_ch : v_->in_ch;
        if (__builtin_expect(!s || sch != och || dch != s->dst->in_ch, 0)) return XAUDIO2_E_INVALID_CALL;
        if (__builtin_expect(s->m.size() == cnt, 1)) {
            float *dm = s->m.data();
            for (UINT32 i = 0; i < cnt; i++) dm[i] = sbuf[i];
        }
        return S_OK;
    }
    void WINAPI TT_NOSP GetOutputMatrix(IXAudio2Voice *dst, UINT32 sch, UINT32 dch, float *m) override
    {
        if (__builtin_expect(!m || !sch || !dch || sch > XAUDIO2_MAX_AUDIO_CHANNELS || dch > XAUDIO2_MAX_AUDIO_CHANNELS, 0))
            return;
        size_t cnt = (size_t)sch * (size_t)dch;
        if (__builtin_expect(cnt > XAUDIO2_MAX_AUDIO_CHANNELS, 0)) { voice_get_output_matrix_slow(v_, dst, sch, dch, m); return; }
        if (__builtin_expect(!probe_w(m, cnt * sizeof(float)), 0)) return;
        float sbuf[XAUDIO2_MAX_AUDIO_CHANNELS];
        bool ok = false;
        {
            EngineHold l(e()->lock);
            Send *s = find_send(dst);
            if (s && s->m.size() == cnt) {
                const float *sm = s->m.data();
                for (size_t i = 0; i < cnt; i++) sbuf[i] = sm[i];
                ok = true;
            }
        }
        if (ok) xa2_poke_copy(m, sbuf, cnt * sizeof(float));
    }
    void WINAPI TT_NOSP DestroyVoice() override { voice_destroy(v_, this); }
protected:
    /* dst NULL: the only output */
    __attribute__((always_inline)) Send *find_send(IXAudio2Voice *dst) { return voice_find_send(v_, dst); }
};

template <class I> class SourceVoiceT : public VoiceImpl<I> {
protected:
    using VoiceImpl<I>::v_;
    using VoiceImpl<I>::e;
    WINAPI TT_NOSP __attribute__((noinline, cold)) void get_state_locked(void **ctx_out, UINT32 *qsz_out, UINT64 *played_out)
    {
        EngineHold l(e()->lock);
        *ctx_out = v_->q.empty() ? nullptr : v_->q.front().b.pContext;
        *qsz_out = (UINT32)v_->q.size();
        *played_out = v_->played;
    }
    TT_NOSP void get_state(XAUDIO2_VOICE_STATE *st, UINT32 flags)
    {
        if (__builtin_expect(!st || !probe_w(st, sizeof *st), 0)) return;
        void *ctx = nullptr;
        UINT32 qsz = 0;
        UINT64 played = 0;
        bool ok = false;
        for (int tries = 0; tries < 8; tries++) {
            uint32_t s1 = __atomic_load_n(&v_->state_seq, __ATOMIC_ACQUIRE);
            if (__builtin_expect(s1 & 1u, 0)) { __builtin_ia32_pause(); continue; }
            ctx = __atomic_load_n(&v_->state_ctx, __ATOMIC_RELAXED);
            qsz = __atomic_load_n(&v_->state_qsz, __ATOMIC_RELAXED);
            if (!(flags & XAUDIO2_VOICE_NOSAMPLESPLAYED))
                played = __atomic_load_n(&v_->state_played, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__builtin_expect(__atomic_load_n(&v_->state_seq, __ATOMIC_RELAXED) == s1, 1)) {
                ok = true;
                break;
            }
            __builtin_ia32_pause();
        }
        if (__builtin_expect(!ok, 0)) get_state_locked(&ctx, &qsz, &played);
        st->pCurrentBufferContext = ctx;
        st->BuffersQueued = qsz;
        if (!(flags & XAUDIO2_VOICE_NOSAMPLESPLAYED)) st->SamplesPlayed = played;
    }
    WINAPI TT_NOSP __attribute__((noinline)) HRESULT push_start_pending(UINT32 opset)
    {
        EngineHold l(e()->lock);
        if (__builtin_expect(!push_pending_ms(e(), opset, v_, nullptr, OP_START), 0)) return E_OUTOFMEMORY;
        return S_OK;
    }
    WINAPI TT_NOSP __attribute__((noinline)) HRESULT push_stop_pending(UINT32 flags, UINT32 opset)
    {
        EngineHold l(e()->lock);
        Pending *pd = push_pending_ms(e(), opset, v_, nullptr, OP_STOP);
        if (__builtin_expect(!pd, 0)) return E_OUTOFMEMORY;
        pd->flag = flags;
        return S_OK;
    }
    WINAPI TT_NOSP __attribute__((noinline)) HRESULT push_exit_loop_pending(UINT32 opset)
    {
        EngineHold l(e()->lock);
        if (__builtin_expect(!push_pending_ms(e(), opset, v_, nullptr, OP_EXIT_LOOP), 0)) return E_OUTOFMEMORY;
        return S_OK;
    }
    WINAPI TT_NOSP __attribute__((noinline)) HRESULT push_ratio_pending(float r, UINT32 opset)
    {
        EngineHold l(e()->lock);
        if (__builtin_expect((v_->flags & XAUDIO2_VOICE_NOPITCH) != 0, 0)) return XAUDIO2_E_INVALID_CALL;
        if (!(r >= XAUDIO2_MIN_FREQ_RATIO)) r = XAUDIO2_MIN_FREQ_RATIO;
        if (r > v_->max_ratio) r = v_->max_ratio;
        uint32_t r_bits;
        memcpy(&r_bits, &r, sizeof r_bits);
        Pending *pd = push_pending_ms(e(), opset, v_, nullptr, OP_RATIO);
        if (__builtin_expect(!pd, 0)) return E_OUTOFMEMORY;
        memcpy(&pd->fval, &r_bits, sizeof r_bits);
        return S_OK;
    }
    /* H11G-9: validate xWMA voice, block alignment, and exact PacketCount == AudioBytes / f.block BEFORE fallible allocation. */
    WINAPI __attribute__((noinline, cold)) HRESULT submit_wma_slow(const XAUDIO2_BUFFER *blp, const XAUDIO2_BUFFER_WMA *wma)
    {
        const SrcFormat &f = v_->fmt;   /* tag, block, ch are immutable after CreateSourceVoice */
        if (blp->AudioBytes % f.block) return XAUDIO2_E_INVALID_CALL;
        XAUDIO2_BUFFER_WMA wl = {};
        if (!tt_mem_readable(wma, sizeof wl) || !tt_peek_copy(&wl, wma, sizeof wl)) return XAUDIO2_E_INVALID_CALL;
        UINT32 expected_pkts = blp->AudioBytes / f.block;
        size_t pbytes = 0;
        if (!wl.pDecodedPacketCumulativeBytes || !wl.PacketCount || wl.PacketCount != expected_pkts ||
            !tt::checked_mul((size_t)wl.PacketCount, sizeof(UINT32), &pbytes) ||
            !tt_mem_readable(wl.pDecodedPacketCumulativeBytes, pbytes))
            return XAUDIO2_E_INVALID_CALL;
        DpdsBuf dpds_copy;
        bool bad_mem = false;
        if (!dpds_copy.assign_copy(wl.pDecodedPacketCumulativeBytes, wl.PacketCount, &bad_mem))
            return bad_mem ? XAUDIO2_E_INVALID_CALL : E_OUTOFMEMORY;
        for (UINT32 i = 0; i < wl.PacketCount; i++)
            if ((i && dpds_copy[i] < dpds_copy[i - 1]) || dpds_copy[i] % (2u * f.ch)) return XAUDIO2_E_INVALID_CALL;
        wl.pDecodedPacketCumulativeBytes = dpds_copy.data();
        EngineHold l(e()->lock);
        if (v_->q.size() >= XAUDIO2_MAX_QUEUED_BUFFERS) return XAUDIO2_E_INVALID_CALL;
        QBuf q = {};
        q.b = *blp;
        q.total = wl.PacketCount ? dpds_copy[wl.PacketCount - 1] / (2u * f.ch) : 0;
        q.play_end = blp->PlayLength ? blp->PlayBegin + blp->PlayLength : q.total;
        if (blp->PlayBegin >= q.total || q.play_end > q.total || q.play_end <= blp->PlayBegin) return XAUDIO2_E_INVALID_CALL;
        if (blp->LoopCount) {
            if (blp->LoopCount > XAUDIO2_MAX_LOOP_COUNT && blp->LoopCount != XAUDIO2_LOOP_INFINITE) return XAUDIO2_E_INVALID_CALL;
            q.loop_begin = blp->LoopBegin;
            q.loop_end = blp->LoopLength ? blp->LoopBegin + blp->LoopLength : q.play_end;
            if (q.loop_begin >= q.play_end || q.loop_end > q.play_end || q.loop_end <= blp->PlayBegin) return XAUDIO2_E_INVALID_CALL;
            if (q.loop_end > q.total || q.loop_begin >= q.loop_end) return XAUDIO2_E_INVALID_CALL;
        } else if (blp->LoopBegin || blp->LoopLength) return XAUDIO2_E_INVALID_CALL;
        q.dpds.swap(dpds_copy);
        if (!v_->q.try_push_back(std::move(q))) return E_OUTOFMEMORY;
        v_->publish_state();
        return S_OK;
    }
public:
    using VoiceImpl<I>::VoiceImpl;
    HRESULT WINAPI TT_NOSP Start(UINT32 flags, UINT32 opset) override
    {
        if (__builtin_expect(flags != 0, 0)) return XAUDIO2_E_INVALID_CALL;
        if (__builtin_expect(opset != XAUDIO2_COMMIT_NOW, 0)) return push_start_pending(opset);
        EngineHold l(e()->lock);
        v_->started = true; v_->tails = 0;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP Stop(UINT32 flags, UINT32 opset) override
    {
        if (__builtin_expect((flags & ~XAUDIO2_PLAY_TAILS) != 0, 0)) return XAUDIO2_E_INVALID_CALL;
        if (__builtin_expect(opset != XAUDIO2_COMMIT_NOW, 0)) return push_stop_pending(flags, opset);
        EngineHold l(e()->lock);
        v_->started = false; v_->tails = flags ? TAIL_PASSES : 0;
        return S_OK;
    }
    WINAPI TT_NOSP __attribute__((noinline)) HRESULT submit_source_body(const XAUDIO2_BUFFER *b, const XAUDIO2_BUFFER_WMA *wma)
    {
        XAUDIO2_BUFFER bl = *b;
        if (__builtin_expect(!bl.pAudioData || !bl.AudioBytes || bl.AudioBytes > 0x80000000u || (bl.Flags & ~XAUDIO2_END_OF_STREAM) ||
                             !probe_r_bounds(bl.pAudioData, bl.AudioBytes), 0))
            return XAUDIO2_E_INVALID_CALL;
        const SrcFormat &f = v_->fmt;   /* tag, block, spb, ch are immutable after CreateSourceVoice */
        bool xwma = f.tag == WAVE_FORMAT_WMAUDIO2 || f.tag == WAVE_FORMAT_WMAUDIO3;
        if (__builtin_expect(!!wma != xwma, 0)) return XAUDIO2_E_INVALID_CALL;
        if (__builtin_expect(wma != nullptr, 0)) return submit_wma_slow(&bl, wma);
        UINT32 blk = compressed(f) ? packet_bytes(f) : f.block;
        if (__builtin_expect(bl.AudioBytes % blk != 0, 0)) return XAUDIO2_E_INVALID_CALL;
        if (__builtin_expect(f.tag == WAVE_FORMAT_XMA2 && (bl.PlayBegin % 128 || bl.PlayLength % 128 || bl.LoopBegin % 128 || bl.LoopLength % 128), 0))
            return XAUDIO2_E_INVALID_CALL;
        UINT32 total;
        if (f.tag == WAVE_FORMAT_XMA2) {
            total = 0x7FFFFFFFu;
        } else if (f.tag == 2) {
            uint64_t tot64 = (uint64_t)(bl.AudioBytes / f.block) * (uint64_t)f.spb;
            if (__builtin_expect(!tot64 || tot64 > 0xFFFFFFFFu, 0)) return XAUDIO2_E_INVALID_CALL;
            total = (UINT32)tot64;
        } else {
            total = bl.AudioBytes / f.block;
        }
        UINT32 play_end = bl.PlayLength ? bl.PlayBegin + bl.PlayLength : total;
        if (__builtin_expect(bl.PlayBegin >= total || play_end > total || play_end <= bl.PlayBegin, 0)) return XAUDIO2_E_INVALID_CALL;
        UINT32 loop_begin = 0, loop_end = 0;
        if (bl.LoopCount) {
            if (__builtin_expect(bl.LoopCount > XAUDIO2_MAX_LOOP_COUNT && bl.LoopCount != XAUDIO2_LOOP_INFINITE, 0)) return XAUDIO2_E_INVALID_CALL;
            loop_begin = bl.LoopBegin;
            loop_end = bl.LoopLength ? bl.LoopBegin + bl.LoopLength : play_end;
            if (__builtin_expect(loop_begin >= play_end || loop_end > play_end || loop_end <= bl.PlayBegin || loop_end > total || loop_begin >= loop_end, 0))
                return XAUDIO2_E_INVALID_CALL;
        } else if (__builtin_expect(bl.LoopBegin || bl.LoopLength, 0)) return XAUDIO2_E_INVALID_CALL;
        EngineHold l(e()->lock);
        if (__builtin_expect(v_->q.size() >= XAUDIO2_MAX_QUEUED_BUFFERS, 0)) return XAUDIO2_E_INVALID_CALL;
        QBuf q = {};
        q.b = bl;
        q.total = total;
        q.play_end = play_end;
        q.loop_begin = loop_begin;
        q.loop_end = loop_end;
        if (__builtin_expect(!v_->q.try_push_back(std::move(q)), 0)) return E_OUTOFMEMORY;
        v_->publish_state();
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SubmitSourceBuffer(const XAUDIO2_BUFFER *b, const XAUDIO2_BUFFER_WMA *wma) override
    {
        if (__builtin_expect(!b || !probe_r(b, sizeof *b), 0)) return XAUDIO2_E_INVALID_CALL;
        return submit_source_body(b, wma);
    }
    HRESULT WINAPI FlushSourceBuffers() override
    {
        EngineHold l(e()->lock);
        e()->wait_idle(v_, false, false, true);   /* do not mutate q/rs while unlocked decode/resample runs */
        size_t keep = v_->started && !v_->q.empty() && v_->q.front().started ? 1 : 0;   /* a running voice keeps the buffer it plays */
        size_t old = v_->flushed.size();   /* entries already reported (a flush from OnBufferEnd) keep their place */
        size_t add = v_->q.size() > keep ? v_->q.size() - keep : 0;
        if (add && !tt::try_vec_grow(v_->flushed, old + add)) return E_OUTOFMEMORY;
        while (v_->q.size() > keep) {
            QBuf &bk = v_->q.back();
            void *ctx = bk.b.pContext;
            if (__builtin_expect(bk.dpds.p != nullptr, 0)) { free(bk.dpds.p); bk.dpds.p = nullptr; bk.dpds.n = 0; }
            v_->q.len--;
            v_->flushed.push_back(ctx);
        }
        v_->publish_state();
        std::reverse(v_->flushed.begin() + (ptrdiff_t)old, v_->flushed.end());   /* in queue order */
        if (!v_->started) { v_->was.started = false; v_->was.tails = v_->tails; }   /* HELD: what comes now is not for the pass that runs */
        if (!keep) {
            v_->rs.reset(v_->in_ch);
            v_->cdata = v_->cached_data = nullptr;
            for (Svf &s : v_->fstate) s = Svf{};
            for (Send &s : v_->sends) for (Svf &sf : s.fstate) sf = Svf{};
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP Discontinuity() override
    {
        EngineHold l(e()->lock);
        if (!v_->q.empty()) v_->q.back().b.Flags |= XAUDIO2_END_OF_STREAM;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP ExitLoop(UINT32 opset) override
    {
        if (__builtin_expect(opset != XAUDIO2_COMMIT_NOW, 0)) return push_exit_loop_pending(opset);
        EngineHold l(e()->lock);
        if (!v_->q.empty()) v_->q.front().exit_loop = true;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetFrequencyRatio(float r, UINT32 opset) override
    {
        if (__builtin_expect(opset != XAUDIO2_COMMIT_NOW, 0)) return push_ratio_pending(r, opset);
        EngineHold l(e()->lock);
        if (__builtin_expect((v_->flags & XAUDIO2_VOICE_NOPITCH) != 0, 0)) return XAUDIO2_E_INVALID_CALL;
        if (!(r >= XAUDIO2_MIN_FREQ_RATIO)) r = XAUDIO2_MIN_FREQ_RATIO;
        if (r > v_->max_ratio) r = v_->max_ratio;
        v_->ratio = r;
        return S_OK;
    }
    void WINAPI TT_NOSP GetFrequencyRatio(float *r) override
    {
        if (__builtin_expect(!r || !probe_w(r, sizeof *r), 0)) return;
        uint32_t bits;
        { EngineHold l(e()->lock); memcpy(&bits, &v_->ratio, sizeof bits); }
        xa2_poke_u32(r, bits);
    }
    static WINAPI __attribute__((noinline, cold)) HRESULT set_source_sample_rate_slow(Engine *en, Voice *v, UINT32 rate)
    {
        FxHold relock_fx;
        if (!relock_fx) return E_OUTOFMEMORY;
        UINT32 old_in_rate = 0, old_fx_rate = 0, new_rate = 0, in_ch = 0;
        {
            EngineHold l(en->lock);
            en->wait_idle(v, false, true, true);
            if (!en->alive(v) || !v->q.empty()) return XAUDIO2_E_INVALID_CALL;   /* only with no buffers queued */
            if ((v->flags & XAUDIO2_VOICE_NOSRC) && rate != en->out_rate(v)) return XAUDIO2_E_INVALID_CALL;
            old_in_rate = v->in_rate;
            old_fx_rate = v->fx_rate;
            v->in_rate = v->fmt.rate = rate;
            if (v->fx.empty() || v->fx_rate == en->out_rate(v)) return S_OK;
            new_rate = en->out_rate(v);
            in_ch = v->in_ch;
            relock_fx.vec().swap(v->fx);
        }
        HRESULT hr = S_OK;
        for (;;) {
            hr = lock_fx_list(relock_fx.vec(), in_ch, new_rate);
            bool restored_ok = (hr != S_OK && old_fx_rate && lock_fx_list(relock_fx.vec(), in_ch, old_fx_rate) == S_OK);
            UINT32 next_rate = 0;
            {
                EngineHold l(en->lock);
                if (!en->alive(v)) break;
                en->wait_idle(v, false, true, true);
                if (!en->alive(v)) break;
                if (hr != S_OK) {
                    if (v->in_rate == rate) v->in_rate = v->fmt.rate = old_in_rate;
                    if (restored_ok && v->fx.empty() && en->out_rate(v) == old_fx_rate) {
                        v->fx.swap(relock_fx.vec());
                        v->fx_rate = old_fx_rate;
                    } else if (v->fx.empty()) {
                        v->out_ch = v->in_ch;
                    }
                    break;
                }
                if (!v->fx.empty()) break;   /* concurrent SetEffectChain replaced fx */
                UINT32 cur_rate = en->out_rate(v);
                if (cur_rate != new_rate) {
                    next_rate = cur_rate;
                } else {
                    v->fx.swap(relock_fx.vec());
                    v->fx_rate = new_rate;
                    break;
                }
            }
            new_rate = next_rate;
        }
        return hr;
    }
    HRESULT WINAPI TT_NOSP SetSourceSampleRate(UINT32 rate) override
    {
        if (__builtin_expect(rate < XAUDIO2_MIN_SAMPLE_RATE || rate > XAUDIO2_MAX_SAMPLE_RATE, 0)) return XAUDIO2_E_INVALID_CALL;
        Engine *en = e();
        Voice *v = v_;
        {
            EngineHold l(en->lock);
            if (__builtin_expect(__atomic_load_n(&en->fx_busy, __ATOMIC_ACQUIRE) != v &&
                                 __atomic_load_n(&en->dsp_busy, __ATOMIC_ACQUIRE) != v && !v->dead, 1)) {
                if (__builtin_expect(!v->q.empty(), 0)) return XAUDIO2_E_INVALID_CALL;
                UINT32 orate = en->out_rate(v);
                if (__builtin_expect((v->flags & XAUDIO2_VOICE_NOSRC) && rate != orate, 0)) return XAUDIO2_E_INVALID_CALL;
                UINT32 post_orate = v->sends.empty() ? rate : orate;
                if (__builtin_expect(v->fx.empty() || v->fx_rate == post_orate, 1)) {
                    v->in_rate = v->fmt.rate = rate;
                    return S_OK;
                }
            }
        }
        return set_source_sample_rate_slow(en, v, rate);
    }
};
class SourceVoice final : public SourceVoiceT<IXAudio2SourceVoice> {
public:
    using SourceVoiceT::SourceVoiceT;
    void WINAPI TT_NOSP GetState(XAUDIO2_VOICE_STATE *st, UINT32 flags) override { get_state(st, flags); }
};
class SubmixVoice final : public VoiceImpl<IXAudio2SubmixVoice> { public: using VoiceImpl::VoiceImpl; };
class MasteringVoice final : public VoiceImpl<IXAudio2MasteringVoice> {
public:
    using VoiceImpl::VoiceImpl;
    HRESULT WINAPI TT_NOSP GetChannelMask(DWORD *mask) override
    {
        if (__builtin_expect(!mask || !probe_w(mask, sizeof *mask), 0)) return XAUDIO2_E_INVALID_CALL;
        DWORD m = 0;
        { EngineHold l(e()->lock); m = v_->in_mask; }
        return xa2_poke_u32(mask, m) ? S_OK : XAUDIO2_E_INVALID_CALL;
    }
};

/* ------------------------------------------------------------------ IXAudio2 */

class Core {
    static void drop_uncommitted_voice(void *p)
    {
        auto *v = static_cast<Voice *>(p);
        if (!v) return;
        MasterClient mc = { v->client, v->render };
        if (!tt_unwind_ending) release_master_client(mc);
        tt_xa_codec_close(v->codec);
        delete v;
    }
public:
    Engine *e = nullptr;
    bool init()
    {
        e = new (std::nothrow) Engine();
        if (!e) return false;
        if (!e->init()) { Engine::destroy(e); e = nullptr; return false; }
        return true;
    }
    ~Core() { if (e) e->close(); }

    HRESULT register_cb(IXAudio2EngineCallback *cb)
    {
        if (!cb || !tt_probe_com_slots(cb, { 0, 1, 2 }, false)) return XAUDIO2_E_INVALID_CALL;
        EngineHold l(e->lock);
        for (auto *c : e->cbs) if (c == cb) return S_OK;
        if (!tt::try_vec_grow(e->cbs, e->cbs.size() + 1) ||
            !tt::try_vec_grow(e->pass_cbs, e->cbs.size() + 1)) return E_OUTOFMEMORY;
        e->cbs.push_back(cb);
        return S_OK;
    }
    void unregister_cb(IXAudio2EngineCallback *cb)
    {
        EngineHold l(e->lock);
        for (size_t i = 0; i < e->cbs.size(); i++) if (e->cbs[i] == cb) { if (i + 1 < e->cbs.size()) e->cbs[i] = e->cbs.back(); e->cbs.pop_back(); break; }
        e->wait_idle(cb, true, false);   /* the application may free it once this returns */
    }
    HRESULT create_source(IXAudio2SourceVoice **out, const WAVEFORMATEX *wf, UINT32 flags, float max_ratio, IXAudio2VoiceCallback *cb,
                          const XAUDIO2_VOICE_SENDS *sends, const XAUDIO2_EFFECT_CHAIN *chain)
    {
        if (!out || !tt_mem_writable(out, sizeof *out) || !wf) return XAUDIO2_E_INVALID_CALL;
        *out = nullptr;
        if (flags & ~(XAUDIO2_VOICE_NOPITCH | XAUDIO2_VOICE_NOSRC | XAUDIO2_VOICE_USEFILTER | XAUDIO2_VOICE_MUSIC)) return XAUDIO2_E_INVALID_CALL;
        if (!(max_ratio >= XAUDIO2_MIN_FREQ_RATIO && max_ratio <= XAUDIO2_MAX_FREQ_RATIO)) return XAUDIO2_E_INVALID_CALL;
        if (chain && !tt_mem_readable(chain, sizeof *chain)) return XAUDIO2_E_INVALID_CALL;
        SendSnapIn ssnap;
        if (HRESULT sh = snap_sends(sends, &ssnap); sh != S_OK) return sh;
        if (cb && !tt_probe_com_slots(cb, { 0, 1, 2, 3, 4, 5, 6 }, false)) return XAUDIO2_E_INVALID_CALL;
        Voice *v = new (std::nothrow) Voice();
        if (!v) return E_OUTOFMEMORY;
        tt::UnwindUndo v_undo(v, drop_uncommitted_voice);
        if (!parse_src_format(wf, &v->fmt)) { v_undo.end(); delete v; return XAUDIO2_E_INVALID_CALL; }
        if (compressed(v->fmt)) {
            const SrcFormat &f = v->fmt;
            v->codec = tt_xa_codec_open(f.tag, f.ch, f.rate, f.block, f.avg, f.bits, f.mask, f.extra.data(), (unsigned)f.extra.size());
            if (!v->codec) { v_undo.end(); delete v; return XAUDIO2_E_INVALID_CALL; }
        }
        v->kind = SOURCE; v->e = e; v->flags = flags; v->cb = cb; v->max_ratio = max_ratio;
        v->in_ch = v->out_ch = v->fmt.ch; v->in_rate = v->fmt.rate; v->in_mask = v->fmt.mask;
        if (!v->rs.reset(v->in_ch)) { v_undo.end(); tt_xa_codec_close(v->codec); delete v; return E_OUTOFMEMORY; }
        FxHold nfx;
        if (!nfx) { v_undo.end(); tt_xa_codec_close(v->codec); delete v; return E_OUTOFMEMORY; }
        UINT32 fx_rate = v->in_rate, out_ch = v->in_ch;
        if (chain && chain->EffectCount) {
            IXAudio2Voice *first_dst = (ssnap.has && ssnap.count) ? ssnap.data()[0].pOutputVoice : nullptr;
            {
                EngineHold l(e->lock);
                if (!ssnap.has) {
                    if (e->master && !e->master->dead) fx_rate = e->master->in_rate;
                } else if (first_dst) {
                    if (Voice *d = e->find(first_dst)) fx_rate = d->in_rate;
                }
            }
            HRESULT hr = build_and_lock_fx(chain, v->in_ch, fx_rate, nfx.vec(), &out_ch);
            if (hr != S_OK) { v_undo.end(); tt_xa_codec_close(v->codec); delete v; return hr; }
        }
        HRESULT hr = S_OK;
        IXAudio2SourceVoice *impl = nullptr;
        for (;;) {
            UINT32 relock_rate = 0;
            {
                EngineHold l(e->lock);
                if (e->master && e->master->dead) { hr = XAUDIO2_E_INVALID_CALL; break; }
                v->out_ch = out_ch;
                hr = set_sends(e, v, ssnap);
                if (hr != S_OK) break;
                UINT32 cur_rate = e->out_rate(v);
                if (!nfx.vec().empty() && cur_rate != fx_rate) {
                    v->sends.clear();
                    relock_rate = cur_rate;
                } else {
                    impl = new (std::nothrow) SourceVoice(v);
                    if (!impl || !tt::try_vec_grow(e->order, e->voices.size() + 1) || !e->voices.try_push_back(v)) {
                        delete static_cast<SourceVoice *>(impl);
                        v->sends.clear();
                        hr = E_OUTOFMEMORY;
                        break;
                    }
                    v->free_iface = [](IXAudio2Voice *i) { delete static_cast<SourceVoice *>(i); };
                    v->fx.swap(nfx.vec());
                    v->fx_rate = fx_rate;
                    v->presize_dsp(cur_rate, !v->fx.empty());
                    v_undo.end();
                    break;
                }
            }
            fx_rate = relock_rate;
            if ((hr = lock_fx_list(nfx.vec(), v->in_ch, fx_rate)) != S_OK) break;
        }
        if (hr != S_OK) {
            v_undo.end();
            tt_xa_codec_close(v->codec);
            delete v;
            return hr;
        }
        if (!tt_probe_poke_copy(out, &impl, sizeof(impl))) {
            impl->DestroyVoice();
            return XAUDIO2_E_INVALID_CALL;
        }
        return S_OK;
    }
    HRESULT create_submix(IXAudio2SubmixVoice **out, UINT32 ch, UINT32 rate, UINT32 flags, UINT32 stage, const XAUDIO2_VOICE_SENDS *sends,
                          const XAUDIO2_EFFECT_CHAIN *chain)
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return XAUDIO2_E_INVALID_CALL;
        *out = nullptr;
        if (!ch || ch > XAUDIO2_MAX_AUDIO_CHANNELS || rate < XAUDIO2_MIN_SAMPLE_RATE || rate > XAUDIO2_MAX_SAMPLE_RATE ||
            (flags & ~XAUDIO2_VOICE_USEFILTER))
            return XAUDIO2_E_INVALID_CALL;
        if (chain && !tt_mem_readable(chain, sizeof *chain)) return XAUDIO2_E_INVALID_CALL;
        SendSnapIn ssnap;
        if (HRESULT sh = snap_sends(sends, &ssnap); sh != S_OK) return sh;
        FxHold nfx;
        if (!nfx) return E_OUTOFMEMORY;
        UINT32 out_ch = ch;
        if (chain && chain->EffectCount) {
            HRESULT hr = build_and_lock_fx(chain, ch, rate, nfx.vec(), &out_ch);
            if (hr != S_OK) return hr;
        }
        HRESULT hr = S_OK;
        IXAudio2SubmixVoice *impl = nullptr;
        {
            EngineHold l(e->lock);
            Voice *v = (e->master && e->master->dead) ? nullptr : new (std::nothrow) Voice();
            if (!v) {
                hr = (e->master && e->master->dead) ? XAUDIO2_E_INVALID_CALL : E_OUTOFMEMORY;
            } else {
                v->kind = SUBMIX; v->e = e; v->flags = flags; v->stage = stage;
                v->in_ch = ch; v->out_ch = out_ch; v->in_rate = rate; v->in_mask = default_mask(ch);
                hr = set_sends(e, v, ssnap);
                if (hr == S_OK) {
                    impl = new (std::nothrow) SubmixVoice(v);
                    if (!impl || !tt::try_vec_grow(e->sorted_subs, e->sorted_subs.size() + 1) ||
                        !tt::try_vec_grow(e->subs, e->sorted_subs.size() + 1) ||
                        !tt::try_vec_grow(e->order, e->voices.size() + 1) ||
                        !e->voices.try_push_back(v)) {
                        delete static_cast<SubmixVoice *>(impl);
                        delete v;
                        hr = E_OUTOFMEMORY;
                    } else {
                        v->free_iface = [](IXAudio2Voice *i) { delete static_cast<SubmixVoice *>(i); };
                        v->fx.swap(nfx.vec());
                        v->fx_rate = rate;
                        v->presize_dsp(e->out_rate(v), !v->fx.empty());
                        e->add_submix_sorted(v);
                    }
                } else {
                    delete v;
                }
            }
        }
        if (hr != S_OK) return hr;
        if (!tt_probe_poke_copy(out, &impl, sizeof(impl))) {
            impl->DestroyVoice();
            return XAUDIO2_E_INVALID_CALL;
        }
        return S_OK;
    }
    HRESULT create_master(IXAudio2MasteringVoice **out, UINT32 ch, UINT32 rate, UINT32 flags, LPCWSTR device, const XAUDIO2_EFFECT_CHAIN *chain)
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) { TT_TRACE("xaudio2: CreateMasteringVoice failed (out=NULL)\n"); return XAUDIO2_E_INVALID_CALL; }
        *out = nullptr;
        if (ch > XAUDIO2_MAX_AUDIO_CHANNELS || (rate && (rate < XAUDIO2_MIN_SAMPLE_RATE || rate > XAUDIO2_MAX_SAMPLE_RATE)) || flags) {
            TT_TRACE("xaudio2: CreateMasteringVoice rejected ch=%u rate=%u flags=0x%x\n", ch, rate, flags);
            return XAUDIO2_E_INVALID_CALL;
        }
        bool has_chain = false;
        if (chain) {
            if (!tt_mem_readable(chain, sizeof *chain)) return XAUDIO2_E_INVALID_CALL;
            has_chain = chain->EffectCount != 0;
        }
        {
            EngineHold l(e->lock);
            if (e->master) { TT_TRACE("xaudio2: CreateMasteringVoice rejected (master already exists)\n"); return XAUDIO2_E_INVALID_CALL; }   /* one mastering voice per engine */
        }
        Voice *v = new (std::nothrow) Voice();
        if (!v) return E_OUTOFMEMORY;
        tt::UnwindUndo v_undo(v, drop_uncommitted_voice);
        v->kind = MASTER; v->e = e;
        HRESULT hr = open_device(v, device, ch, rate);
        if (hr != S_OK) { TT_TRACE("xaudio2: CreateMasteringVoice open_device failed hr=0x%08x\n", (unsigned)hr); v_undo.end(); delete v; return hr; }
        FxHold nfx;
        if (!nfx) {
            v_undo.end();
            MasterClient mc = { v->client, v->render };
            release_master_client(mc);
            delete v;
            return E_OUTOFMEMORY;
        }
        UINT32 out_ch = v->in_ch;
        if (has_chain) {
            hr = build_and_lock_fx(chain, v->in_ch, v->in_rate, nfx.vec(), &out_ch);
            if (hr != S_OK) {
                TT_TRACE("xaudio2: CreateMasteringVoice set_chain failed hr=0x%08x\n", (unsigned)hr);
                v_undo.end();
                MasterClient mc = { v->client, v->render };
                release_master_client(mc);
                delete v;
                return hr;
            }
        }
        IXAudio2MasteringVoice *impl = nullptr;
        bool need_sync = false;
        {
            EngineHold l(e->lock);
            if (e->master) {
                hr = XAUDIO2_E_INVALID_CALL;
            } else {
                v->out_ch = out_ch;
                impl = new (std::nothrow) MasteringVoice(v);
                if (!impl || !tt::try_vec_grow(e->order, e->voices.size() + 1) || !e->voices.try_push_back(v)) {
                    delete static_cast<MasteringVoice *>(impl);
                    hr = E_OUTOFMEMORY;
                } else {
                    v->free_iface = [](IXAudio2Voice *i) { delete static_cast<MasteringVoice *>(i); };
                    if (has_chain) {
                        v->fx.swap(nfx.vec());
                        v->fx_rate = v->in_rate;
                    }
                    v->presize_dsp(v->in_rate, !v->fx.empty());
                    e->master = v;
                    need_sync = e->running;
                    v_undo.end();
                }
            }
        }
        if (hr != S_OK) {
            v_undo.end();
            MasterClient mc = { v->client, v->render };
            release_master_client(mc);
            delete v;
            return hr;
        }
        if (!tt_probe_poke_copy(out, &impl, sizeof(impl))) {
            impl->DestroyVoice();
            return XAUDIO2_E_INVALID_CALL;
        }
        if (need_sync) e->sync_master_stream();
        k32_set_event(e->wake);
        return S_OK;
    }
    static WINAPI __attribute__((noinline, cold)) void sync_master_stream_slow(Engine *en) { en->sync_master_stream(); }
    static WINAPI __attribute__((noinline, cold)) void wake_engine_slow(Engine *en) { k32_set_event(en->wake); }
    HRESULT WINAPI TT_NOSP start()
    {
        bool changed;
        { EngineHold l(e->lock); changed = !e->running; e->running = true; }
        if (__builtin_expect(changed, 0)) sync_master_stream_slow(e);
        wake_engine_slow(e);
        return S_OK;
    }
    void WINAPI TT_NOSP stop()
    {
        bool changed;
        { EngineHold l(e->lock); changed = e->running; e->running = false; }
        if (__builtin_expect(changed, 0)) sync_master_stream_slow(e);
    }
    void WINAPI TT_NOSP perf(XAUDIO2_PERFORMANCE_DATA *p)
    {
        if (__builtin_expect(!p || !probe_w(p, sizeof *p), 0)) return;
        XAUDIO2_PERFORMANCE_DATA snap = {};
        {
            EngineHold l(e->lock);
            for (Voice *v : e->voices) {
                if (v->kind == SOURCE) { snap.TotalSourceVoiceCount++; if (v->started) snap.ActiveSourceVoiceCount++; }
                if (v->kind == SUBMIX) snap.ActiveSubmixVoiceCount++;
                if (v->kind != MASTER && !v->sends.empty()) snap.ActiveMatrixMixCount++;
                if (v->kind == SOURCE && v->started && (v->in_rate != e->out_rate(v) || v->ratio != 1.0f)) snap.ActiveResamplerCount++;
            }
            snap.GlitchesSinceEngineStarted = e->glitches;
            if (e->master) snap.CurrentLatencyInSamples = e->master->bufsize;
            if (e->pass_tsc) e->count_pass();
            UINT64 t = __builtin_ia32_rdtsc();
            UINT64 total = t > e->perf_since ? t - e->perf_since : 1;   /* (programs divide by it) */
            snap.TotalCyclesSinceLastQuery = total;
            snap.AudioCyclesSinceLastQuery = e->pass_cycles < total ? e->pass_cycles : total;
            snap.MinimumCyclesPerQuantum = e->pass_min ? e->pass_min : 1;
            snap.MaximumCyclesPerQuantum = e->pass_max ? e->pass_max : 1;
            e->perf_since = t; e->pass_cycles = 0; e->pass_min = e->pass_max = 0;
        }
        xa2_poke_copy(p, &snap, sizeof snap);
    }
};

using tt::SelfPin;

class XAudio2Ext;
class XAudio2 final : public tt::Com<XAudio2, IXAudio2> {
    Core c_;
    WINAPI __attribute__((noinline, cold)) HRESULT commit_slow(UINT32 opset)
    {
        SelfPin<XAudio2> pin(this);
        return c_.e->commit(opset);
    }
public:
    XAudio2() = default;
    bool init() { return c_.init(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI TT_NOSP RegisterForCallbacks(IXAudio2EngineCallback *cb) override
    {
        if (__builtin_expect(!cb, 0)) return XAUDIO2_E_INVALID_CALL;
        return c_.register_cb(cb);
    }
    void WINAPI TT_NOSP UnregisterForCallbacks(IXAudio2EngineCallback *cb) override
    {
        if (__builtin_expect(!cb, 0)) return;
        c_.unregister_cb(cb);
    }
    HRESULT WINAPI CreateSourceVoice(IXAudio2SourceVoice **out, const WAVEFORMATEX *fmt, UINT32 flags, float max_ratio, IXAudio2VoiceCallback *cb,
                                     const XAUDIO2_VOICE_SENDS *sends, const XAUDIO2_EFFECT_CHAIN *chain) override
    {
        if (__builtin_expect(!out || !fmt, 0)) return XAUDIO2_E_INVALID_CALL;
        SelfPin<XAudio2> pin(this);
        return c_.create_source(out, fmt, flags, max_ratio, cb, sends, chain);
    }
    HRESULT WINAPI CreateSubmixVoice(IXAudio2SubmixVoice **out, UINT32 ch, UINT32 rate, UINT32 flags, UINT32 stage, const XAUDIO2_VOICE_SENDS *sends,
                                     const XAUDIO2_EFFECT_CHAIN *chain) override
    {
        if (__builtin_expect(!out, 0)) return XAUDIO2_E_INVALID_CALL;
        SelfPin<XAudio2> pin(this);
        return c_.create_submix(out, ch, rate, flags, stage, sends, chain);
    }
    HRESULT WINAPI CreateMasteringVoice(IXAudio2MasteringVoice **out, UINT32 ch, UINT32 rate, UINT32 flags, LPCWSTR device,
                                        const XAUDIO2_EFFECT_CHAIN *chain, int) override
    {
        if (__builtin_expect(!out, 0)) return XAUDIO2_E_INVALID_CALL;
        SelfPin<XAudio2> pin(this);
        return c_.create_master(out, ch, rate, flags, device, chain);
    }
    HRESULT WINAPI TT_NOSP StartEngine() override { return c_.start(); }
    void WINAPI TT_NOSP StopEngine() override { c_.stop(); }
    HRESULT WINAPI TT_NOSP CommitChanges(UINT32 opset) override
    {
        {
            EngineHold l(c_.e->lock);
            if (__builtin_expect(c_.e->pending_count == 0, 1)) return S_OK;
        }
        return commit_slow(opset);
    }
    void WINAPI TT_NOSP GetPerformanceData(XAUDIO2_PERFORMANCE_DATA *p) override { c_.perf(p); }
    void WINAPI SetDebugConfiguration(const void *, void *) override {}
};

/* IXAudio2Extension (2.9): a tear-off */
class XAudio2Ext final : public tt::Com<XAudio2Ext, IXAudio2Extension> {
    XAudio2 *x_;
public:
    explicit XAudio2Ext(XAudio2 *x) : x_(x) { x_->AddRef(); }
    ~XAudio2Ext() { x_->Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (__builtin_expect(!out || !probe_w(out, sizeof(*out)) || !wr_ptr(out, nullptr), 0)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g;
        if (__builtin_expect(!piid || !probe_r(piid, sizeof(GUID)) || !xa2_peek_guid(&g, piid), 0)) return E_POINTER;
        if (g == IID_IXAudio2Extension) {
            AddRef();
            if (__builtin_expect(!wr_ptr(out, static_cast<IXAudio2Extension *>(this)), 0)) { com_release_cold(this); return E_POINTER; }
            return S_OK;
        }
        return x_->QueryInterface(g, out);
    }
    void WINAPI TT_NOSP GetProcessingQuantum(UINT32 *num, UINT32 *den) override { if (num) xa2_poke_u32(num, 1); if (den) xa2_poke_u32(den, 100); }
    void WINAPI TT_NOSP GetProcessor(UINT32 *p) override { if (p) xa2_poke_u32(p, 1); }
};
static WINAPI __attribute__((noinline, cold)) XAudio2Ext *alloc_xa2_ext(XAudio2 *x) { return new (std::nothrow) XAudio2Ext(x); }
HRESULT WINAPI TT_NOSP XAudio2::QueryInterface(const GUID &iid, void **out)
{
    if (__builtin_expect(!out || !probe_w(out, sizeof(*out)) || !wr_ptr(out, nullptr), 0)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    GUID g;
    if (__builtin_expect(!piid || !probe_r(piid, sizeof(GUID)) || !xa2_peek_guid(&g, piid), 0)) return E_POINTER;
    if (g == IID_IXAudio2Extension) {
        auto *ext = alloc_xa2_ext(this);
        if (!ext) return E_OUTOFMEMORY;
        if (__builtin_expect(!wr_ptr(out, static_cast<IXAudio2Extension *>(ext)), 0)) { com_release_cold(ext); return E_POINTER; }
        return S_OK;
    }
    if (g == IID_IUnknown || g == IID_IXAudio2_29) {
        AddRef();
        if (__builtin_expect(!wr_ptr(out, static_cast<IXAudio2 *>(this)), 0)) { com_release_cold(this); return E_POINTER; }
        return S_OK;
    }
    return E_NOINTERFACE;
}

HRESULT xa2_create(IXAudio2 **out, UINT32 flags)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !wr_ptr(out, nullptr)) return XAUDIO2_E_INVALID_CALL;
    constexpr UINT32 XA2_VALID_FLAGS = XAUDIO2_DEBUG_ENGINE | 0x2000u /* STOP_ENGINE_WHEN_IDLE */ | 0x8000u /* 1024_QUANTUM */;
    if (flags & ~XA2_VALID_FLAGS) return XAUDIO2_E_INVALID_CALL;
    auto *x = new (std::nothrow) XAudio2();
    if (!x) return E_OUTOFMEMORY;
    if (!x->init()) { x->Release(); return E_OUTOFMEMORY; }
    if (!wr_ptr(out, static_cast<IXAudio2 *>(x))) { x->Release(); return XAUDIO2_E_INVALID_CALL; }
    return S_OK;
}
} // namespace tt_xa2
