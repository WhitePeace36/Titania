/* xaudio2_voice.cpp: the voice interfaces and IXAudio2 (split from xaudio2.cpp) */
#include "xaudio2_internal.h"
#include "util/com_alloc.h"
#include "util/guest_probe.h"
#include <new>
#define TT_NOSP __attribute__((no_stack_protector))

namespace tt_xa2 {

/* ------------------------------------------------------------------ voice interfaces */

static HRESULT lock_fx_list(std::vector<Fx> &list, UINT32 in_ch, UINT32 rate)
{
    tt_program_call prog;
    UINT32 ch = in_ch, maxf = rate / 100 + 2;
    for (Fx &f : list) if (f.locked) { { tt::AppCall app; f.xapo->UnlockForProcess(); } f.locked = false; }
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
                if (list[j].locked) { { tt::AppCall app; list[j].xapo->UnlockForProcess(); } list[j].locked = false; }
            }
            return XAUDIO2_E_INVALID_CALL;
        }
        f.locked = true;
        ch = f.out_ch;
    }
    return S_OK;
}

/* Builds and locks an effect chain WITHOUT Engine::lock; on failure list is cleared and released. */
static HRESULT build_and_lock_fx(const XAUDIO2_EFFECT_CHAIN *chain, UINT32 in_ch, UINT32 rate, std::vector<Fx> &nfx, UINT32 *out_ch)
{
    nfx.clear();
    XAUDIO2_EFFECT_CHAIN c = {};
    if (chain) {
        if (!tt_mem_readable(chain, sizeof c)) return XAUDIO2_E_INVALID_CALL;
        memcpy(&c, chain, sizeof c);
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
        memcpy(&d, &c.pEffectDescriptors[i], sizeof d);
        Fx f = {};
        if (!d.pEffect || !tt_mem_readable(d.pEffect, sizeof(void *)) ||
            !d.OutputChannels || d.OutputChannels > XAUDIO2_MAX_AUDIO_CHANNELS) { hr = XAUDIO2_E_INVALID_CALL; break; }
        HRESULT qhr;
        { tt_program_call prog; tt::AppCall app; qhr = d.pEffect->QueryInterface(IID_IXAPO, (void **)&f.xapo); }
        if (qhr != S_OK || !f.xapo) { hr = XAUDIO2_E_INVALID_CALL; break; }
        XAPO_REGISTRATION_PROPERTIES *rp = nullptr;
        UINT32 fl = 0;
        HRESULT rhr;
        { tt_program_call prog; tt::AppCall app; rhr = f.xapo->GetRegistrationProperties(&rp); }
        if (rhr == S_OK && rp) { fl = rp->Flags; tt_CoTaskMemFree(rp); }
        if ((fl & XAPO_FLAG_CHANNELS_MUST_MATCH) && d.OutputChannels != ch) {
            { tt_program_call prog; tt::AppCall app; f.xapo->Release(); }
            hr = XAUDIO2_E_INVALID_CALL;
            break;
        }
        f.inplace = fl & (XAPO_FLAG_INPLACE_SUPPORTED | XAPO_FLAG_INPLACE_REQUIRED);
        f.enabled = d.InitialState;
        f.out_ch = d.OutputChannels;
        IXAPOParameters *raw_params = nullptr;
        { tt_program_call prog; tt::AppCall app; qhr = d.pEffect->QueryInterface(IID_IXAPOParameters, (void **)&raw_params); }
        if (qhr == S_OK && raw_params) {
            f.params = new (std::nothrow) FxParamsBox(raw_params);
            if (!f.params) {
                { tt_program_call prog; tt::AppCall app; raw_params->Release(); }
                { tt_program_call prog; tt::AppCall app; f.xapo->Release(); }
                hr = E_OUTOFMEMORY;
                break;
            }
        }
        nfx.push_back(f);
        ch = d.OutputChannels;
    }
    if (hr != S_OK || (!nfx.empty() && (hr = lock_fx_list(nfx, in_ch, rate)) != S_OK)) {
        release_fx_list(nfx);
        return hr;
    }
    *out_ch = ch;
    return S_OK;
}

HRESULT set_sends(Engine *e, Voice *v, const XAUDIO2_VOICE_SENDS *sends, std::vector<Send> *old_sends = nullptr)
{
    std::vector<Send> ns;
    if (!sends) {   /* default: the mastering voice */
        if (v->kind == MASTER) return S_OK;
        if (!e->master) return XAUDIO2_E_INVALID_CALL;
        ns.push_back({ e->master, 0, {} });
    } else {
        if (!tt_mem_readable(sends, sizeof *sends)) return XAUDIO2_E_INVALID_CALL;
        XAUDIO2_VOICE_SENDS vs = {};
        memcpy(&vs, sends, sizeof vs);
        if (vs.SendCount) {
            size_t bytes = 0;
            if (!vs.pSends || !tt::checked_mul((size_t)vs.SendCount, sizeof(XAUDIO2_SEND_DESCRIPTOR), &bytes) ||
                !tt_mem_readable(vs.pSends, bytes))
                return XAUDIO2_E_INVALID_CALL;
        }
        if (v->kind == MASTER && vs.SendCount) return XAUDIO2_E_INVALID_CALL;
        for (UINT32 i = 0; i < vs.SendCount; i++) {
            XAUDIO2_SEND_DESCRIPTOR sd = {};
            memcpy(&sd, &vs.pSends[i], sizeof sd);
            Voice *d = e->find(sd.pOutputVoice);
            if (!d || d == v || d->kind == SOURCE) return XAUDIO2_E_INVALID_CALL;
            /* 2.8+: only to a later processing stage */
            if (v->kind == SUBMIX && d->kind == SUBMIX && d->stage <= v->stage)
                return XAUDIO2_E_INVALID_CALL;
            for (Send &s : ns) if (s.dst == d) return XAUDIO2_E_INVALID_CALL;
            if (!ns.empty() && ns[0].dst->in_rate != d->in_rate) return XAUDIO2_E_INVALID_CALL;   /* one output rate */
            ns.push_back({ d, sd.Flags, {} });   /* (a {} for the filter made it one that lets nothing through) */
        }
    }
    if (v->kind == SOURCE && (v->flags & XAUDIO2_VOICE_NOSRC) && !ns.empty() && ns[0].dst->in_rate != v->in_rate) return XAUDIO2_E_INVALID_CALL;
    UINT32 och = v->out_ch ? v->out_ch : v->in_ch;
    DWORD smask = och == v->in_ch && v->in_mask ? v->in_mask : default_mask(och);
    for (Send &s : ns) {   /* matrices of kept outputs stay */
        bool kept = false;
        for (Send &o : v->sends) if (o.dst == s.dst && o.m.size() == (size_t)och * s.dst->in_ch) { s.m = o.m; s.filt = o.filt; kept = true; }
        if (!kept) { s.m.resize((size_t)och * s.dst->in_ch); default_matrix(och, smask, s.dst->in_ch, s.dst->in_mask, s.m.data()); }
    }
    v->sends.swap(ns);
    if (old_sends) old_sends->swap(ns);
    return S_OK;
}

template <class I> class VoiceImpl : public I {
protected:
    Voice *v_;
    Engine *e() { return v_->e; }
public:
    explicit VoiceImpl(Voice *v) : v_(v) { v->iface = this; }
    Voice *voice() { return v_; }
    void WINAPI GetVoiceDetails(XAUDIO2_VOICE_DETAILS *d) override
    {
        if (!d || !tt_mem_writable(d, sizeof *d)) return;
        XAUDIO2_VOICE_DETAILS snap = {};
        {
            EngineHold l(e()->lock);
            snap.CreationFlags = v_->flags; snap.ActiveFlags = v_->flags & XAUDIO2_VOICE_USEFILTER;
            snap.InputChannels = v_->in_ch; snap.InputSampleRate = v_->in_rate;
        }
        memcpy(d, &snap, sizeof snap);
    }
    HRESULT WINAPI SetOutputVoices(const XAUDIO2_VOICE_SENDS *sends) override
    {
        Engine *en = e();
        Voice *v = v_;
        std::vector<Send> old_sends;
        std::vector<Fx> relock_fx;
        UINT32 old_rate = 0, new_rate = 0, in_ch = 0;
        {
            EngineHold l(en->lock);
            en->wait_idle(v, false, true, true);   /* wait unconditionally on fx_busy too: SetEffectChain may attach FX while waiting on dsp_busy (review 359 M1) */
            if (!en->alive(v)) return XAUDIO2_E_INVALID_CALL;
            old_rate = v->fx_rate;
            HRESULT hr = set_sends(en, v, sends, &old_sends);
            if (hr != S_OK) return hr;
            if (v->kind != SOURCE || v->fx_rate == en->out_rate(v) || v->fx.empty()) return S_OK;
            new_rate = en->out_rate(v);
            in_ch = v->in_ch;
            relock_fx.swap(v->fx);
        }
        HRESULT hr = S_OK;
        for (;;) {
            hr = lock_fx_list(relock_fx, in_ch, new_rate);
            if (hr != S_OK && old_rate) lock_fx_list(relock_fx, in_ch, old_rate);
            UINT32 next_rate = 0;
            {
                EngineHold l(en->lock);
                if (!en->alive(v)) break;
                en->wait_idle(v, false, true, true);   /* wait for unlocked mix_to_sends before mutating sends/fx */
                if (!en->alive(v)) break;
                if (hr != S_OK) {
                    UINT32 och = v->out_ch ? v->out_ch : v->in_ch;
                    DWORD smask = och == v->in_ch && v->in_mask ? v->in_mask : default_mask(och);
                    std::vector<Send> restored;
                    for (Send &s : old_sends) {
                        if (!en->alive(s.dst)) continue;
                        if (s.m.size() != (size_t)och * s.dst->in_ch) {
                            s.m.resize((size_t)och * s.dst->in_ch);
                            default_matrix(och, smask, s.dst->in_ch, s.dst->in_mask, s.m.data());
                        }
                        restored.push_back(std::move(s));
                    }
                    v->sends.swap(restored);
                    if (v->fx.empty()) {
                        v->fx.swap(relock_fx);
                        v->fx_rate = old_rate;
                    }
                    break;
                }
                if (!v->fx.empty()) break;   /* concurrent SetEffectChain replaced fx */
                UINT32 cur_rate = en->out_rate(v);
                if (cur_rate != new_rate) {
                    next_rate = cur_rate;
                } else {
                    v->fx.swap(relock_fx);
                    v->fx_rate = new_rate;
                    break;
                }
            }
            new_rate = next_rate;
        }
        release_fx_list(relock_fx);
        return hr;
    }
    HRESULT WINAPI SetEffectChain(const XAUDIO2_EFFECT_CHAIN *chain) override
    {
        Engine *en = e();
        Voice *v = v_;
        UINT32 in_ch = 0, rate = 0;
        {
            EngineHold l(en->lock);
            if (!en->alive(v)) return XAUDIO2_E_INVALID_CALL;
            in_ch = v->in_ch;
            rate = v->kind == SOURCE ? en->out_rate(v) : v->in_rate;
        }
        std::vector<Fx> nfx, old_fx;
        UINT32 out_ch = in_ch;
        HRESULT hr = build_and_lock_fx(chain, in_ch, rate, nfx, &out_ch);
        if (hr != S_OK) return hr;
        for (;;) {
            UINT32 relock_rate = 0;
            {
                EngineHold l(en->lock);
                if (!en->alive(v)) { hr = XAUDIO2_E_INVALID_CALL; break; }
                en->wait_idle(v, false, true, true);   /* the engine thread may be running the old chain or unlocked DSP */
                if (!en->alive(v)) { hr = XAUDIO2_E_INVALID_CALL; break; }
                UINT32 cur_rate = v->kind == SOURCE ? en->out_rate(v) : v->in_rate;
                if (!nfx.empty() && cur_rate != rate) {
                    relock_rate = cur_rate;
                } else {
                    old_fx.swap(v->fx);
                    v->fx.swap(nfx);
                    v->fx_rate = rate;
                    v->out_ch = out_ch;
                    for (Send &s : v->sends) {   /* the output channel count may have changed */
                        if (s.m.size() != (size_t)v->out_ch * s.dst->in_ch) {
                            s.m.resize((size_t)v->out_ch * s.dst->in_ch);
                            default_matrix(v->out_ch, default_mask(v->out_ch), s.dst->in_ch, s.dst->in_mask, s.m.data());
                        }
                    }
                    hr = S_OK;
                    break;
                }
            }
            rate = relock_rate;
            if ((hr = lock_fx_list(nfx, in_ch, rate)) != S_OK) break;
        }
        release_fx_list(old_fx);
        release_fx_list(nfx);
        return hr;
    }
    HRESULT WINAPI EnableEffect(UINT32 i, UINT32 opset) override { return enable(i, true, opset); }
    HRESULT WINAPI DisableEffect(UINT32 i, UINT32 opset) override { return enable(i, false, opset); }
    void WINAPI GetEffectState(UINT32 i, BOOL *en) override
    {
        if (!en || !tt_mem_writable(en, sizeof *en)) return;
        BOOL val = FALSE;
        bool ok = false;
        {
            EngineHold l(e()->lock);
            if (i < v_->fx.size()) { val = v_->fx[i].enabled; ok = true; }
        }
        if (ok) memcpy(en, &val, sizeof val);
    }
    HRESULT WINAPI SetEffectParameters(UINT32 i, const void *p, UINT32 size, UINT32 opset) override
    {
        constexpr UINT32 MAX_FX_PARAMS = 16u * 1024u * 1024u;
        if (size > MAX_FX_PARAMS || (size && (!p || !tt_mem_readable(p, size)))) return XAUDIO2_E_INVALID_CALL;
        BYTE sbuf[XAUDIO2_MAX_AUDIO_CHANNELS * sizeof(float)];
        std::vector<BYTE> lbig;
        if (opset != XAUDIO2_COMMIT_NOW && size) {
            if (size <= sizeof sbuf) memcpy(sbuf, p, size);
            else lbig.assign((const BYTE *)p, (const BYTE *)p + size);
        }
        FxParamsBox *params = nullptr;
        {
            EngineHold l(e()->lock);
            if (i >= v_->fx.size() || !v_->fx[i].params) return XAUDIO2_E_INVALID_CALL;
            if (opset != XAUDIO2_COMMIT_NOW) {
                Pending &pd = e()->push_pending(opset, v_, nullptr, OP_FX_PARAMS);
                pd.idx = i; pd.size = size;
                if (size <= sizeof pd.bbuf) { if (size) memcpy(pd.bbuf, sbuf, size); }
                else pd.bbig.swap(lbig);
                return S_OK;
            }
            params = v_->fx[i].params;
            params->pin();
        }
        FxParamsPin pin(params);
        { tt_program_call prog; tt::AppCall app; params->p->SetParameters(p, size); }
        return S_OK;
    }
    HRESULT WINAPI GetEffectParameters(UINT32 i, void *p, UINT32 size) override
    {
        if (!p || (size && !tt_mem_writable(p, size))) return XAUDIO2_E_INVALID_CALL;
        FxParamsBox *params = nullptr;
        {
            EngineHold l(e()->lock);
            if (i >= v_->fx.size() || !v_->fx[i].params) return XAUDIO2_E_INVALID_CALL;
            params = v_->fx[i].params;
            params->pin();
        }
        FxParamsPin pin(params);
        { tt_program_call prog; tt::AppCall app; params->p->GetParameters(p, size); }
        return S_OK;
    }
    HRESULT WINAPI SetFilterParameters(const XAUDIO2_FILTER_PARAMETERS *p, UINT32 opset) override
    {
        if (!p || !tt_mem_readable(p, sizeof *p)) return XAUDIO2_E_INVALID_CALL;
        XAUDIO2_FILTER_PARAMETERS fp = *p;
        if (!filter_ok(&fp)) return XAUDIO2_E_INVALID_CALL;
        EngineHold l(e()->lock);
        if (v_->kind == MASTER || !(v_->flags & XAUDIO2_VOICE_USEFILTER)) return XAUDIO2_E_INVALID_CALL;
        if (opset == XAUDIO2_COMMIT_NOW) { v_->filt = fp; return S_OK; }
        Pending &pd = e()->push_pending(opset, v_, nullptr, OP_FILTER);
        pd.filt = fp;
        return S_OK;
    }
    void WINAPI GetFilterParameters(XAUDIO2_FILTER_PARAMETERS *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof *p)) return;
        XAUDIO2_FILTER_PARAMETERS fp = {};
        { EngineHold l(e()->lock); fp = v_->filt; }
        memcpy(p, &fp, sizeof fp);
    }
    HRESULT WINAPI SetOutputFilterParameters(IXAudio2Voice *dst, const XAUDIO2_FILTER_PARAMETERS *p, UINT32 opset) override
    {
        if (!p || !tt_mem_readable(p, sizeof *p)) return XAUDIO2_E_INVALID_CALL;
        XAUDIO2_FILTER_PARAMETERS fp = *p;
        if (!filter_ok(&fp)) return XAUDIO2_E_INVALID_CALL;
        EngineHold l(e()->lock);
        Send *s = find_send(dst);
        if (!s || !(s->flags & XAUDIO2_SEND_USEFILTER)) return XAUDIO2_E_INVALID_CALL;
        if (opset == XAUDIO2_COMMIT_NOW) { s->filt = fp; return S_OK; }
        Pending &pd = e()->push_pending(opset, v_, s->dst, OP_OUT_FILTER);
        pd.filt = fp;
        return S_OK;
    }
    void WINAPI GetOutputFilterParameters(IXAudio2Voice *dst, XAUDIO2_FILTER_PARAMETERS *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof *p)) return;
        XAUDIO2_FILTER_PARAMETERS fp = {};
        bool ok = false;
        {
            EngineHold l(e()->lock);
            Send *s = find_send(dst);
            if (s) { fp = s->filt; ok = true; }
        }
        if (ok) memcpy(p, &fp, sizeof fp);
    }
    HRESULT WINAPI SetVolume(float vol, UINT32 opset) override
    {
        if (!(fabsf(vol) <= XAUDIO2_MAX_VOLUME_LEVEL)) return XAUDIO2_E_INVALID_CALL;
        EngineHold l(e()->lock);
        if (opset == XAUDIO2_COMMIT_NOW) { v_->vol = vol; return S_OK; }
        Pending &pd = e()->push_pending(opset, v_, nullptr, OP_VOL);
        pd.fval = vol;
        return S_OK;
    }
    void WINAPI GetVolume(float *vol) override
    {
        if (!vol || !tt_mem_writable(vol, sizeof *vol)) return;
        float v = 1.0f;
        { EngineHold l(e()->lock); v = v_->vol; }
        memcpy(vol, &v, sizeof v);
    }
    HRESULT WINAPI SetChannelVolumes(UINT32 n, const float *vols, UINT32 opset) override
    {
        if (!vols || !n || n > XAUDIO2_MAX_AUDIO_CHANNELS || !tt_mem_readable(vols, (size_t)n * sizeof(float))) return XAUDIO2_E_INVALID_CALL;
        float lv[XAUDIO2_MAX_AUDIO_CHANNELS];
        memcpy(lv, vols, (size_t)n * sizeof(float));
        for (UINT32 i = 0; i < n; i++) if (!(fabsf(lv[i]) <= XAUDIO2_MAX_VOLUME_LEVEL)) return XAUDIO2_E_INVALID_CALL;
        EngineHold l(e()->lock);
        UINT32 ch = v_->out_ch ? v_->out_ch : v_->in_ch;
        if (n != ch) return XAUDIO2_E_INVALID_CALL;
        if (opset == XAUDIO2_COMMIT_NOW) { memcpy(v_->chvol, lv, (size_t)n * sizeof(float)); return S_OK; }
        Pending &pd = e()->push_pending(opset, v_, nullptr, OP_CHVOL);
        pd.idx = n;
        memcpy(pd.fbuf, lv, (size_t)n * sizeof(float));
        return S_OK;
    }
    void WINAPI GetChannelVolumes(UINT32 n, float *vols) override
    {
        if (!vols || !n || n > XAUDIO2_MAX_AUDIO_CHANNELS || !tt_mem_writable(vols, (size_t)n * sizeof(float))) return;
        float tmp[XAUDIO2_MAX_AUDIO_CHANNELS];
        {
            EngineHold l(e()->lock);
            memcpy(tmp, v_->chvol, (size_t)n * sizeof(float));
        }
        memcpy(vols, tmp, (size_t)n * sizeof(float));
    }
    HRESULT WINAPI SetOutputMatrix(IXAudio2Voice *dst, UINT32 sch, UINT32 dch, const float *m, UINT32 opset) override
    {
        if (!m || !sch || !dch || sch > XAUDIO2_MAX_AUDIO_CHANNELS || dch > XAUDIO2_MAX_AUDIO_CHANNELS) return XAUDIO2_E_INVALID_CALL;
        UINT32 cnt = sch * dch;
        if (!tt_mem_readable(m, (size_t)cnt * sizeof(float))) return XAUDIO2_E_INVALID_CALL;
        float sbuf[XAUDIO2_MAX_AUDIO_CHANNELS];
        std::vector<float> lbig;
        const float *src = sbuf;
        if (cnt <= XAUDIO2_MAX_AUDIO_CHANNELS) memcpy(sbuf, m, (size_t)cnt * sizeof(float));
        else { lbig.assign(m, m + cnt); src = lbig.data(); }
        for (UINT32 i = 0; i < cnt; i++) if (!(fabsf(src[i]) <= XAUDIO2_MAX_VOLUME_LEVEL)) return XAUDIO2_E_INVALID_CALL;
        EngineHold l(e()->lock);
        Send *s = find_send(dst);
        UINT32 och = v_->out_ch ? v_->out_ch : v_->in_ch;
        if (!s || sch != och || dch != s->dst->in_ch) return XAUDIO2_E_INVALID_CALL;
        if (opset == XAUDIO2_COMMIT_NOW) {
            if (s->m.size() == cnt) memcpy(s->m.data(), src, (size_t)cnt * sizeof(float));
            return S_OK;
        }
        Pending &pd = e()->push_pending(opset, v_, s->dst, OP_MATRIX);
        pd.idx = cnt;
        if (cnt <= XAUDIO2_MAX_AUDIO_CHANNELS) memcpy(pd.fbuf, sbuf, (size_t)cnt * sizeof(float));
        else pd.fbig.swap(lbig);
        return S_OK;
    }
    void WINAPI GetOutputMatrix(IXAudio2Voice *dst, UINT32 sch, UINT32 dch, float *m) override
    {
        if (!m || !sch || !dch || sch > XAUDIO2_MAX_AUDIO_CHANNELS || dch > XAUDIO2_MAX_AUDIO_CHANNELS) return;
        size_t cnt = (size_t)sch * (size_t)dch;
        if (!tt_mem_writable(m, cnt * sizeof(float))) return;
        float sbuf[XAUDIO2_MAX_AUDIO_CHANNELS];
        std::vector<float> lbig;
        bool ok = false;
        {
            EngineHold l(e()->lock);
            Send *s = find_send(dst);
            if (s && s->m.size() == cnt) {
                if (cnt <= XAUDIO2_MAX_AUDIO_CHANNELS) memcpy(sbuf, s->m.data(), cnt * sizeof(float));
                else lbig = s->m;
                ok = true;
            }
        }
        if (ok) memcpy(m, cnt <= XAUDIO2_MAX_AUDIO_CHANNELS ? sbuf : lbig.data(), cnt * sizeof(float));
    }
    void WINAPI DestroyVoice() override
    {
        Engine *en = e();
        std::vector<Fx> old_fx;
        std::vector<MasterClient> old_clients;
        {
            EngineHold l(en->lock);
            if (!en->find(this)) return;
            Voice *v = v_;
            if (en->used_as_output(v)) { TT_TRACE("xaudio2: DestroyVoice on a voice other voices still send to; ignored\n"); return; }
            if (v->kind == MASTER && en->has_other_voices(v)) { TT_TRACE("xaudio2: DestroyVoice on the mastering voice while other voices exist; ignored\n"); return; }
            /* Mark dead first so the engine skips further callbacks/effects/processing, while keeping v in
             * en->voices until wait_idle finishes so downstream/master voices cannot be destroyed while v's
             * unlocked DSP is still writing to their input buffers. */
            v->dead = true;
            v->cb = nullptr;
            v->started = false;
            en->wait_idle(v, true, true, true);
            if (!v->fx.empty() && __atomic_load_n(&en->fx_busy, __ATOMIC_ACQUIRE) != v)
                old_fx.swap(v->fx);
            en->destroy_locked(v, false, old_fx, old_clients);   /* frees this object too, unless in_pass defers to doomed */
        }
        for (MasterClient &mc : old_clients) release_master_client(mc);
        release_fx_list(old_fx);
    }
protected:
    HRESULT enable(UINT32 i, bool on, UINT32 opset)
    {
        EngineHold l(e()->lock);
        if (i >= v_->fx.size()) return XAUDIO2_E_INVALID_CALL;
        if (opset == XAUDIO2_COMMIT_NOW) { v_->fx[i].enabled = on; return S_OK; }
        Pending &pd = e()->push_pending(opset, v_, nullptr, OP_FX_ENABLE);
        pd.idx = i; pd.flag = on;
        return S_OK;
    }
    /* dst NULL: the only output */
    Send *find_send(IXAudio2Voice *dst)
    {
        if (!dst) return v_->sends.size() == 1 ? &v_->sends[0] : nullptr;
        for (Send &s : v_->sends) if (s.dst->iface == dst) return &s;
        return nullptr;
    }
};

template <class I> class SourceVoiceT : public VoiceImpl<I> {
protected:
    using VoiceImpl<I>::v_;
    using VoiceImpl<I>::e;
    WINAPI __attribute__((noinline, cold)) void get_state_locked(void **ctx_out, UINT32 *qsz_out, UINT64 *played_out)
    {
        EngineHold l(e()->lock);
        *ctx_out = v_->q.empty() ? nullptr : v_->q.front().b.pContext;
        *qsz_out = (UINT32)v_->q.size();
        *played_out = v_->played;
    }
    TT_NOSP void get_state(XAUDIO2_VOICE_STATE *st, UINT32 flags)
    {
        NTSTATUS pst = 0;
        if (__builtin_expect(!st || !tt_probe_write_range(st, sizeof *st, &pst), 0)) return;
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
public:
    using VoiceImpl<I>::VoiceImpl;
    HRESULT WINAPI Start(UINT32 flags, UINT32 opset) override
    {
        if (flags) return XAUDIO2_E_INVALID_CALL;
        EngineHold l(e()->lock);
        if (opset == XAUDIO2_COMMIT_NOW) { v_->started = true; v_->tails = 0; return S_OK; }
        e()->push_pending(opset, v_, nullptr, OP_START);
        return S_OK;
    }
    HRESULT WINAPI Stop(UINT32 flags, UINT32 opset) override
    {
        if (flags & ~XAUDIO2_PLAY_TAILS) return XAUDIO2_E_INVALID_CALL;
        EngineHold l(e()->lock);
        if (opset == XAUDIO2_COMMIT_NOW) { v_->started = false; v_->tails = flags ? TAIL_PASSES : 0; return S_OK; }
        e()->push_pending(opset, v_, nullptr, OP_STOP).flag = flags;
        return S_OK;
    }
    HRESULT WINAPI SubmitSourceBuffer(const XAUDIO2_BUFFER *b, const XAUDIO2_BUFFER_WMA *wma) override
    {
        if (!b || !tt_mem_readable(b, sizeof *b)) return XAUDIO2_E_INVALID_CALL;
        XAUDIO2_BUFFER bl = {};
        memcpy(&bl, b, sizeof bl);
        if (!bl.pAudioData || !bl.AudioBytes || bl.AudioBytes > 0x80000000u || (bl.Flags & ~XAUDIO2_END_OF_STREAM) ||
            !tt_mem_readable(bl.pAudioData, bl.AudioBytes))
            return XAUDIO2_E_INVALID_CALL;
        XAUDIO2_BUFFER_WMA wl = {};
        std::vector<UINT32> dpds_copy;
        if (wma) {
            if (!tt_mem_readable(wma, sizeof wl)) return XAUDIO2_E_INVALID_CALL;
            memcpy(&wl, wma, sizeof wl);
            size_t pbytes = 0;
            if (!wl.pDecodedPacketCumulativeBytes || !wl.PacketCount ||
                !tt::checked_mul((size_t)wl.PacketCount, sizeof(UINT32), &pbytes) ||
                !tt_mem_readable(wl.pDecodedPacketCumulativeBytes, pbytes))
                return XAUDIO2_E_INVALID_CALL;
            dpds_copy.resize(wl.PacketCount);
            memcpy(dpds_copy.data(), wl.pDecodedPacketCumulativeBytes, pbytes);
            wl.pDecodedPacketCumulativeBytes = dpds_copy.data();
        }
        EngineHold l(e()->lock);
        const SrcFormat &f = v_->fmt;
        bool xwma = f.tag == WAVE_FORMAT_WMAUDIO2 || f.tag == WAVE_FORMAT_WMAUDIO3;
        if (!!wma != xwma) return XAUDIO2_E_INVALID_CALL;   /* the packet table comes with xWMA buffers, and only with them */
        if (v_->q.size() >= XAUDIO2_MAX_QUEUED_BUFFERS || bl.AudioBytes % (compressed(f) ? packet_bytes(f) : f.block)) return XAUDIO2_E_INVALID_CALL;
        if (wma) {
            if (wl.PacketCount != bl.AudioBytes / f.block) return XAUDIO2_E_INVALID_CALL;
            for (UINT32 i = 0; i < wl.PacketCount; i++)
                if ((i && dpds_copy[i] < dpds_copy[i - 1]) || dpds_copy[i] % (2u * f.ch)) return XAUDIO2_E_INVALID_CALL;
        }
        if (f.tag == WAVE_FORMAT_XMA2 && (bl.PlayBegin % 128 || bl.PlayLength % 128 || bl.LoopBegin % 128 || bl.LoopLength % 128))
            return XAUDIO2_E_INVALID_CALL;   /* XMA regions are whole 128-sample blocks */
        QBuf q = {};
        q.b = bl;
        if (wma) q.dpds.swap(dpds_copy);
        q.total = buffer_frames(f, bl.AudioBytes, wma ? &wl : nullptr);
        q.play_end = bl.PlayLength ? bl.PlayBegin + bl.PlayLength : q.total;
        if (bl.PlayBegin >= q.total || q.play_end > q.total || q.play_end <= bl.PlayBegin) return XAUDIO2_E_INVALID_CALL;
        if (bl.LoopCount) {
            if (bl.LoopCount > XAUDIO2_MAX_LOOP_COUNT && bl.LoopCount != XAUDIO2_LOOP_INFINITE) return XAUDIO2_E_INVALID_CALL;
            q.loop_begin = bl.LoopBegin;
            q.loop_end = bl.LoopLength ? bl.LoopBegin + bl.LoopLength : q.play_end;
            if ((q.loop_begin >= q.play_end || q.loop_end > q.play_end || q.loop_end <= bl.PlayBegin)) return XAUDIO2_E_INVALID_CALL;
            if (q.loop_end > q.total || q.loop_begin >= q.loop_end) return XAUDIO2_E_INVALID_CALL;
        } else if (bl.LoopBegin || bl.LoopLength) return XAUDIO2_E_INVALID_CALL;
        v_->q.push_back(std::move(q));
        v_->publish_state();
        return S_OK;
    }
    HRESULT WINAPI FlushSourceBuffers() override
    {
        EngineHold l(e()->lock);
        e()->wait_idle(v_, false, false, true);   /* do not mutate q/rs while unlocked decode/resample runs */
        size_t keep = v_->started && !v_->q.empty() && v_->q.front().started ? 1 : 0;   /* a running voice keeps the buffer it plays */
        size_t old = v_->flushed.size();   /* entries already reported (a flush from OnBufferEnd) keep their place */
        while (v_->q.size() > keep) { void *ctx = v_->q.back().b.pContext; v_->flushed.push_back(ctx); v_->q.pop_back(); }
        v_->publish_state();
        std::reverse(v_->flushed.begin() + (ptrdiff_t)old, v_->flushed.end());   /* in queue order */
        if (!v_->started) { v_->was.started = false; v_->was.tails = v_->tails; }   /* HELD: what comes now is not for the pass that runs */
        if (!keep) {
            v_->rs.reset(v_->in_ch);
            v_->cdata = v_->cached_data = nullptr;
            v_->fstate.clear();
            for (Send &s : v_->sends) s.fstate.clear();
        }
        return S_OK;
    }
    HRESULT WINAPI Discontinuity() override
    {
        EngineHold l(e()->lock);
        if (!v_->q.empty()) v_->q.back().b.Flags |= XAUDIO2_END_OF_STREAM;
        return S_OK;
    }
    HRESULT WINAPI ExitLoop(UINT32 opset) override
    {
        EngineHold l(e()->lock);
        if (opset == XAUDIO2_COMMIT_NOW) { if (!v_->q.empty()) v_->q.front().exit_loop = true; return S_OK; }
        e()->push_pending(opset, v_, nullptr, OP_EXIT_LOOP);
        return S_OK;
    }
    HRESULT WINAPI SetFrequencyRatio(float r, UINT32 opset) override
    {
        EngineHold l(e()->lock);
        if (v_->flags & XAUDIO2_VOICE_NOPITCH) return XAUDIO2_E_INVALID_CALL;
        if (!(r >= XAUDIO2_MIN_FREQ_RATIO)) r = XAUDIO2_MIN_FREQ_RATIO;
        if (r > v_->max_ratio) r = v_->max_ratio;
        if (opset == XAUDIO2_COMMIT_NOW) { v_->ratio = r; return S_OK; }
        Pending &pd = e()->push_pending(opset, v_, nullptr, OP_RATIO);
        pd.fval = r;
        return S_OK;
    }
    void WINAPI GetFrequencyRatio(float *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof *r)) return;
        float val = 1.0f;
        { EngineHold l(e()->lock); val = v_->ratio; }
        memcpy(r, &val, sizeof val);
    }
    HRESULT WINAPI SetSourceSampleRate(UINT32 rate) override
    {
        EngineHold l(e()->lock);
        if (rate < XAUDIO2_MIN_SAMPLE_RATE || rate > XAUDIO2_MAX_SAMPLE_RATE) return XAUDIO2_E_INVALID_CALL;
        e()->wait_idle(v_, false, false, true);
        if (v_->dead || !v_->q.empty()) return XAUDIO2_E_INVALID_CALL;   /* only with no buffers queued */
        v_->in_rate = v_->fmt.rate = rate;
        return S_OK;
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
    HRESULT WINAPI GetChannelMask(DWORD *mask) override
    {
        if (!mask || !tt_mem_writable(mask, sizeof *mask)) return XAUDIO2_E_INVALID_CALL;
        DWORD m = 0;
        { EngineHold l(e()->lock); m = v_->in_mask; }
        memcpy(mask, &m, sizeof m);
        return S_OK;
    }
};

/* ------------------------------------------------------------------ IXAudio2 */

class Core {
public:
    Engine *e;
    Core() : e(new Engine()) {}
    ~Core() { e->close(); }

    HRESULT register_cb(IXAudio2EngineCallback *cb)
    {
        if (!cb) return XAUDIO2_E_INVALID_CALL;
        EngineHold l(e->lock);
        for (auto *c : e->cbs) if (c == cb) return S_OK;
        e->cbs.push_back(cb);
        return S_OK;
    }
    void unregister_cb(IXAudio2EngineCallback *cb)
    {
        EngineHold l(e->lock);
        for (size_t i = 0; i < e->cbs.size(); i++) if (e->cbs[i] == cb) { e->cbs.erase(e->cbs.begin() + i); break; }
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
        if (sends && !tt_mem_readable(sends, sizeof *sends)) return XAUDIO2_E_INVALID_CALL;
        Voice *v = new Voice();
        if (!parse_src_format(wf, &v->fmt)) { delete v; return XAUDIO2_E_INVALID_CALL; }
        if (compressed(v->fmt)) {
            const SrcFormat &f = v->fmt;
            v->codec = tt_xa_codec_open(f.tag, f.ch, f.rate, f.block, f.avg, f.bits, f.mask, f.extra.data(), (unsigned)f.extra.size());
            if (!v->codec) { delete v; return XAUDIO2_E_INVALID_CALL; }
        }
        v->kind = SOURCE; v->e = e; v->flags = flags; v->cb = cb; v->max_ratio = max_ratio;
        v->in_ch = v->out_ch = v->fmt.ch; v->in_rate = v->fmt.rate; v->in_mask = v->fmt.mask;
        v->rs.reset(v->in_ch);
        std::vector<Fx> nfx;
        UINT32 fx_rate = v->in_rate, out_ch = v->in_ch;
        if (chain && chain->EffectCount) {
            IXAudio2Voice *first_dst = nullptr;
            if (sends && sends->SendCount && sends->pSends && tt_mem_readable(sends->pSends, sizeof(XAUDIO2_SEND_DESCRIPTOR)))
                first_dst = sends->pSends[0].pOutputVoice;
            {
                EngineHold l(e->lock);
                if (!sends) {
                    if (e->master) fx_rate = e->master->in_rate;
                } else if (first_dst) {
                    if (Voice *d = e->find(first_dst)) fx_rate = d->in_rate;
                }
            }
            HRESULT hr = build_and_lock_fx(chain, v->in_ch, fx_rate, nfx, &out_ch);
            if (hr != S_OK) { tt_xa_codec_close(v->codec); delete v; return hr; }
        }
        HRESULT hr = S_OK;
        IXAudio2SourceVoice *impl = nullptr;
        for (;;) {
            UINT32 relock_rate = 0;
            {
                EngineHold l(e->lock);
                v->out_ch = out_ch;
                hr = set_sends(e, v, sends);
                if (hr != S_OK) break;
                UINT32 cur_rate = e->out_rate(v);
                if (!nfx.empty() && cur_rate != fx_rate) {
                    v->sends.clear();
                    relock_rate = cur_rate;
                } else {
                    impl = new SourceVoice(v);
                    v->free_iface = [](IXAudio2Voice *i) { delete static_cast<SourceVoice *>(i); };
                    v->fx.swap(nfx);
                    v->fx_rate = fx_rate;
                    e->voices.push_back(v);
                    break;
                }
            }
            fx_rate = relock_rate;
            if ((hr = lock_fx_list(nfx, v->in_ch, fx_rate)) != S_OK) break;
        }
        if (hr != S_OK) {
            release_fx_list(nfx);
            tt_xa_codec_close(v->codec);
            delete v;
            return hr;
        }
        *out = impl;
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
        std::vector<Fx> nfx;
        UINT32 out_ch = ch;
        if (chain && chain->EffectCount) {
            HRESULT hr = build_and_lock_fx(chain, ch, rate, nfx, &out_ch);
            if (hr != S_OK) return hr;
        }
        HRESULT hr = S_OK;
        IXAudio2SubmixVoice *impl = nullptr;
        {
            EngineHold l(e->lock);
            Voice *v = new Voice();
            v->kind = SUBMIX; v->e = e; v->flags = flags; v->stage = stage;
            v->in_ch = ch; v->out_ch = out_ch; v->in_rate = rate; v->in_mask = default_mask(ch);
            hr = set_sends(e, v, sends);
            if (hr == S_OK) {
                impl = new SubmixVoice(v);
                v->free_iface = [](IXAudio2Voice *i) { delete static_cast<SubmixVoice *>(i); };
                v->fx.swap(nfx);
                v->fx_rate = rate;
                e->voices.push_back(v);
            } else {
                delete v;
            }
        }
        if (hr != S_OK) { release_fx_list(nfx); return hr; }
        *out = impl;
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
        Voice *v = new Voice();
        v->kind = MASTER; v->e = e;
        HRESULT hr = open_device(v, device, ch, rate);
        if (hr != S_OK) { TT_TRACE("xaudio2: CreateMasteringVoice open_device failed hr=0x%08x\n", (unsigned)hr); delete v; return hr; }
        std::vector<Fx> nfx;
        UINT32 out_ch = v->in_ch;
        if (has_chain) {
            hr = build_and_lock_fx(chain, v->in_ch, v->in_rate, nfx, &out_ch);
            if (hr != S_OK) {
                TT_TRACE("xaudio2: CreateMasteringVoice set_chain failed hr=0x%08x\n", (unsigned)hr);
                MasterClient mc = { v->client, v->render };
                release_master_client(mc);
                delete v;
                return hr;
            }
        }
        IXAudio2MasteringVoice *impl = nullptr;
        {
            EngineHold l(e->lock);
            if (e->master) {
                hr = XAUDIO2_E_INVALID_CALL;
            } else {
                v->out_ch = out_ch;
                impl = new MasteringVoice(v);
                v->free_iface = [](IXAudio2Voice *i) { delete static_cast<MasteringVoice *>(i); };
                if (has_chain) {
                    v->fx.swap(nfx);
                    v->fx_rate = v->in_rate;
                }
                e->voices.push_back(v);
                e->master = v;
                if (e->running) v->client->Start();
                api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")(e->wake);
            }
        }
        if (hr != S_OK) {
            MasterClient mc = { v->client, v->render };
            release_master_client(mc);
            release_fx_list(nfx);
            delete v;
            return hr;
        }
        *out = impl;
        return S_OK;
    }
    HRESULT start()
    {
        EngineHold l(e->lock);
        if (!e->running && e->master) e->master->client->Start();
        e->running = true;
        api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")(e->wake);
        return S_OK;
    }
    void stop()
    {
        EngineHold l(e->lock);
        if (e->running && e->master) e->master->client->Stop();
        e->running = false;
    }
    void perf(XAUDIO2_PERFORMANCE_DATA *p)
    {
        if (!p || !tt_mem_writable(p, sizeof *p)) return;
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
            snap.AudioCyclesSinceLastQuery = std::min(e->pass_cycles, total);
            snap.MinimumCyclesPerQuantum = e->pass_min ? e->pass_min : 1;
            snap.MaximumCyclesPerQuantum = e->pass_max ? e->pass_max : 1;
            e->perf_since = t; e->pass_cycles = 0; e->pass_min = e->pass_max = 0;
        }
        memcpy(p, &snap, sizeof snap);
    }
};

class XAudio2Ext;
class XAudio2 final : public tt::Com<XAudio2, IXAudio2> {
    Core c_;
public:
    XAudio2() = default;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI RegisterForCallbacks(IXAudio2EngineCallback *cb) override { return c_.register_cb(cb); }
    void WINAPI UnregisterForCallbacks(IXAudio2EngineCallback *cb) override { c_.unregister_cb(cb); }
    HRESULT WINAPI CreateSourceVoice(IXAudio2SourceVoice **out, const WAVEFORMATEX *fmt, UINT32 flags, float max_ratio, IXAudio2VoiceCallback *cb,
                                     const XAUDIO2_VOICE_SENDS *sends, const XAUDIO2_EFFECT_CHAIN *chain) override
    { return c_.create_source(out, fmt, flags, max_ratio, cb, sends, chain); }
    HRESULT WINAPI CreateSubmixVoice(IXAudio2SubmixVoice **out, UINT32 ch, UINT32 rate, UINT32 flags, UINT32 stage, const XAUDIO2_VOICE_SENDS *sends,
                                     const XAUDIO2_EFFECT_CHAIN *chain) override
    { return c_.create_submix(out, ch, rate, flags, stage, sends, chain); }
    HRESULT WINAPI CreateMasteringVoice(IXAudio2MasteringVoice **out, UINT32 ch, UINT32 rate, UINT32 flags, LPCWSTR device,
                                        const XAUDIO2_EFFECT_CHAIN *chain, int) override
    { return c_.create_master(out, ch, rate, flags, device, chain); }
    HRESULT WINAPI StartEngine() override { return c_.start(); }
    void WINAPI StopEngine() override { c_.stop(); }
    HRESULT WINAPI CommitChanges(UINT32 opset) override { return c_.e->commit(opset); }
    void WINAPI GetPerformanceData(XAUDIO2_PERFORMANCE_DATA *p) override { c_.perf(p); }
    void WINAPI SetDebugConfiguration(const void *, void *) override {}
};
/* IXAudio2Extension (2.9): a tear-off */
class XAudio2Ext final : public tt::Com<XAudio2Ext, IXAudio2Extension> {
    XAudio2 *x_;
public:
    explicit XAudio2Ext(XAudio2 *x) : x_(x) { x_->AddRef(); }
    ~XAudio2Ext() { x_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_IXAudio2Extension) { AddRef(); *out = this; return S_OK; }
        return x_->QueryInterface(*piid, out);
    }
    void WINAPI GetProcessingQuantum(UINT32 *num, UINT32 *den) override { if (num) *num = 1; if (den) *den = 100; }
    void WINAPI GetProcessor(UINT32 *p) override { if (p) *p = 1; }
};
HRESULT WINAPI XAudio2::QueryInterface(const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid) { *out = nullptr; return E_POINTER; }
    if (*piid == IID_IXAudio2Extension) { *out = static_cast<IXAudio2Extension *>(new (std::nothrow) XAudio2Ext(this)); return *out ? S_OK : E_OUTOFMEMORY; }
    return qi(*piid, out, { &IID_IXAudio2_29 });
}

HRESULT xa2_create(IXAudio2 **out, UINT32 flags)
{
    if (!out) return XAUDIO2_E_INVALID_CALL;
    *out = nullptr;
    if (flags & ~XAUDIO2_DEBUG_ENGINE) return XAUDIO2_E_INVALID_CALL;
    *out = new (std::nothrow) XAudio2();
    return *out ? S_OK : E_OUTOFMEMORY;
}
} // namespace tt_xa2
