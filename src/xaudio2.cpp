/*
 * Builtin XAudio2 2.8/2.9 (xaudio2_9, xaudio2_8, xaudio2_9redist) with X3DAudio, the OS's XAudio2 since
 * Windows 8. A copy of xaudio2_9redist.dll next to the game still wins. XAudio2 2.0-2.7, X3DAudio 1.x and
 * XAPOFX 1.x are the DirectX End-User Runtime's (2010): Titania installs Microsoft's (src/redist.cpp).
 *
 * Engine: one Windows thread per IXAudio2 renders 10 ms processing passes into a shared-mode
 * IAudioClient (float, the mastering voice's channels and rate; the sound server converts) and
 * runs the callbacks. A pass runs every voice in the order XAudio2 defines: source voices
 * (decode -> sample-rate conversion -> filter -> effect chain -> volume -> sends with their output
 * matrices and send filters), submix voices by processing stage (mix -> filter -> effects ->
 * volume -> rate conversion -> sends), then the mastering voice (effects -> volume -> device).
 * Rates that are not a multiple of 100 Hz get passes of alternating length, so voices at the same
 * rate always agree on a pass's frame count.
 *
 * Source voices decode PCM (8/16/24/32-bit, float, extensible), MS ADPCM, and through FFmpeg
 * (src/xaudio2_codec.cpp) xWMA (WMA v2 and WMA Pro, with the XAUDIO2_BUFFER_WMA packet tables) and
 * XMA2 when FFmpeg has that decoder; compressed buffers decode packet by packet into a small cache
 * and seek through the packet tables for play and loop regions. Buffers support play
 * regions, loop regions and counts, ExitLoop, END_OF_STREAM, Flush and Discontinuity with the
 * callbacks Windows makes. Rate conversion is 4-point Catmull-Rom interpolation (exact when the
 * rates match). Operation sets (CommitChanges) defer calls. Effects are XAPOs: the application's,
 * and the builtin volume meter and reverb (CreateAudioVolumeMeter/CreateAudioReverb).
 *
 * The engine lock is recursive and held during a pass, so callbacks may call back into XAudio2
 * (SubmitSourceBuffer from OnBufferEnd, as games do). CreateFX makes the xapofx effects (FXEQ,
 * FXEcho, FXMasteringLimiter, FXReverb) and the 2.9 meter and reverb by their 2.8/2.9 CLSIDs.
 */
#include "xaudio2_internal.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/muldiv64.h"
#include "util/retire_drain.h"
extern "C" bool tt_audio_exiting(void);
namespace tt_xa2 {
FxParamsBox *g_fx_params_retire_head = nullptr;
tt_retire_drain_hook g_fx_params_retire_hook = { drain_retired_fx_params, nullptr, 0u, 0u };
__attribute__((constructor)) static void g_fx_params_retire_hook_reg(void)
{
    tt_retire_drain_register(&g_fx_params_retire_hook);
}

static void repush_retired_fx_params(void *p)
{
    auto *rem = static_cast<FxParamsBox *>(p);
    if (!rem) return;
    FxParamsBox *tail = rem;
    while (tail->retired_next) tail = tail->retired_next;
    FxParamsBox *h = __atomic_load_n(&g_fx_params_retire_head, __ATOMIC_RELAXED);
    do { tail->retired_next = h; }
    while (!__atomic_compare_exchange_n(&g_fx_params_retire_head, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_fx_params_retire_hook);
}

WINAPI __attribute__((noinline, cold)) void drain_retired_fx_params_slow()
{
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_fx_params_retire_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_fx_params, /*at_end=*/true);
    FxParamsBox *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_fx_params_retire_head, (FxParamsBox *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        FxParamsBox *next = nullptr;
        {
            tt::NoStop ns;
            next = list->retired_next;
            repush.held(next);
            list->retired_next = nullptr;
        }
        delete list;
        list = next;
    }
    repush.end();
}

static Engine::CommitScope *g_retired_commit_scopes = nullptr;
static void drain_retired_commit_scopes(void);
TT_RETIRE_DRAIN_HOOK(g_xa2_commit_drain_hook, drain_retired_commit_scopes)

static void drain_retired_commit_scopes(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_commit_scopes, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_xa2_commit_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, [](void *p) {
        auto *rem = static_cast<Engine::CommitScope *>(p);
        if (!rem) return;
        Engine::CommitScope *tail = rem;
        while (tail->prev) tail = tail->prev;
        Engine::CommitScope *h = __atomic_load_n(&g_retired_commit_scopes, __ATOMIC_RELAXED);
        do { tail->prev = h; }
        while (!__atomic_compare_exchange_n(&g_retired_commit_scopes, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_xa2_commit_drain_hook);
    }, /*at_end=*/true);
    Engine::CommitScope *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_commit_scopes, (Engine::CommitScope *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        Engine::CommitScope *cur = list;
        {
            tt::NoStop ns;
            list = cur->prev;
            repush.held(list);
            cur->prev = nullptr;
        }
        delete cur;
    }
    repush.end();
}

void Engine::retire_commit_scope(CommitScope *scope)
{
    if (!scope) return;
    CommitScope *head = __atomic_load_n(&g_retired_commit_scopes, __ATOMIC_RELAXED);
    do { scope->prev = head; }
    while (!__atomic_compare_exchange_n(&g_retired_commit_scopes, &head, scope, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_xa2_commit_drain_hook);
}
/* ------------------------------------------------------------------ formats */

const short adpcm_std_coef[7][2] = { { 256, 0 }, { 512, -256 }, { 0, 0 }, { 192, 64 }, { 240, 0 }, { 460, -208 }, { 392, -232 } };

DWORD default_mask(unsigned ch)
{
    static const DWORD m[] = { 0, 0x4, 0x3, 0x7, 0x33, 0x37, 0x3F, 0x13F, 0x63F };
    return ch < 9 ? m[ch] : 0;
}

bool parse_src_format(const WAVEFORMATEX *wf, SrcFormat *f)
{
    if (!wf || !tt_mem_readable(wf, 16)) return false;
    WAVEFORMATEX hdr = {};
    if (!tt_probe_peek_copy(&hdr, wf, 16)) return false;
    WORD tag = hdr.wFormatTag;
    f->ch = hdr.nChannels; f->rate = hdr.nSamplesPerSec; f->bits = hdr.wBitsPerSample; f->block = hdr.nBlockAlign;
    f->mask = default_mask(f->ch);
    WORD cbSize = 0;
    std::vector<BYTE> tail;
    bool need_cb = (tag == 0xFFFE || tag == WAVE_FORMAT_WMAUDIO2 || tag == WAVE_FORMAT_WMAUDIO3 ||
                    tag == WAVE_FORMAT_XMA2 || tag == 2);
    if (need_cb) {
        if (!tt_mem_readable(wf, sizeof(WAVEFORMATEX)) ||
            !tt_probe_peek_copy(&cbSize, (const BYTE *)wf + 16, sizeof(WORD))) return false;
        if (cbSize) {
            if (!tt_mem_readable((const BYTE *)(wf + 1), cbSize)) return false;
            if (!tt::try_vec_grow(tail, cbSize)) return false;
            tail.resize(cbSize);
            if (!tt_probe_peek_copy(tail.data(), (const BYTE *)(wf + 1), cbSize)) return false;
        }
    }
    size_t ext_off = 0;
    if (tag == 0xFFFE) {
        if (cbSize < 22) return false;
        WAVEFORMATEXTENSIBLE x = {};
        x.Format = hdr;
        x.Format.cbSize = cbSize;
        memcpy((BYTE *)&x + sizeof(WAVEFORMATEX), tail.data(), 22);
        static const GUID sub_adpcm = { 0x0002, 0, 0x10, { 0x80, 0, 0, 0xAA, 0, 0x38, 0x9B, 0x71 } };
        static const GUID sub_wma2  = { 0x0161, 0, 0x10, { 0x80, 0, 0, 0xAA, 0, 0x38, 0x9B, 0x71 } };
        static const GUID sub_wma3  = { 0x0162, 0, 0x10, { 0x80, 0, 0, 0xAA, 0, 0x38, 0x9B, 0x71 } };
        if (x.SubFormat == KSDATAFORMAT_SUBTYPE_PCM_) tag = 1;
        else if (x.SubFormat == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT_) tag = 3;
        else if (x.SubFormat == sub_adpcm) tag = 2;
        else if (x.SubFormat == sub_wma2) tag = WAVE_FORMAT_WMAUDIO2;
        else if (x.SubFormat == sub_wma3) tag = WAVE_FORMAT_WMAUDIO3;
        else return false;
        if ((unsigned)__builtin_popcount(x.dwChannelMask) == f->ch) f->mask = x.dwChannelMask;
        ext_off = 22;
    }
    if (!f->ch || f->ch > XAUDIO2_MAX_AUDIO_CHANNELS || f->rate < XAUDIO2_MIN_SAMPLE_RATE || f->rate > XAUDIO2_MAX_SAMPLE_RATE) return false;
    f->tag = tag;
    f->avg = hdr.nAvgBytesPerSec;
    if (tag == WAVE_FORMAT_WMAUDIO2 || tag == WAVE_FORMAT_WMAUDIO3) {   /* xWMA: whole packets of nBlockAlign bytes */
        if (!f->block || !f->avg || f->ch > 8) return false;
        if (ext_off == 0) {
            f->extra = std::move(tail);
        } else {
            size_t rem = cbSize - ext_off;
            f->extra.clear();
            if (rem) {
                if (!tt::try_vec_grow(f->extra, rem)) return false;
                f->extra.assign(tail.data() + ext_off, tail.data() + cbSize);
            }
        }
        return true;
    }
    if (tag == WAVE_FORMAT_XMA2) {   /* XMA2WAVEFORMATEX: the 34-byte tail is the decoder's setup */
        if (cbSize < 34) return false;
        const BYTE *x = tail.data();
        DWORD m = x[2] | x[3] << 8 | x[4] << 16 | (DWORD)x[5] << 24;
        if ((unsigned)__builtin_popcount(m) == f->ch) f->mask = m;
        f->extra.clear();
        if (!tt::try_vec_grow(f->extra, 34)) return false;
        f->extra.assign(x, x + 34);
        return true;
    }
    if (tag == 1) return (f->bits == 8 || f->bits == 16 || f->bits == 24 || f->bits == 32) && f->block == f->ch * f->bits / 8;
    if (tag == 3) return f->bits == 32 && f->block == f->ch * 4;
    if (tag == 2) {   /* ADPCMWAVEFORMAT: wSamplesPerBlock, wNumCoef, the standard coefficients */
        if (cbSize < ext_off + 32 || f->ch > 2 || f->bits != 4) return false;
        const BYTE *x = tail.data() + ext_off;
        f->spb = x[0] | x[1] << 8;
        unsigned ncoef = x[2] | x[3] << 8;
        if (ncoef < 7 || f->spb < 2 || (((f->spb - 2) * f->ch) & 1) || f->block != (f->spb - 2) * f->ch / 2 + 7 * f->ch) return false;
        for (int i = 0; i < 7; i++) { f->coef[i][0] = (short)(x[4 + i * 4] | x[5 + i * 4] << 8); f->coef[i][1] = (short)(x[6 + i * 4] | x[7 + i * 4] << 8); }
        return true;
    }
    return false;
}

/* one MS ADPCM block -> samples (interleaved) */
void adpcm_decode(const SrcFormat &f, const BYTE *in, float *out)
{
    int ch = f.ch, pred[2], delta[2], s1[2], s2[2];
    const BYTE *p = in;
    for (int c = 0; c < ch; c++) pred[c] = *p++ > 6 ? 0 : p[-1];
    for (int c = 0; c < ch; c++) { delta[c] = (short)(p[0] | p[1] << 8); p += 2; }
    for (int c = 0; c < ch; c++) { s1[c] = (short)(p[0] | p[1] << 8); p += 2; }
    for (int c = 0; c < ch; c++) { s2[c] = (short)(p[0] | p[1] << 8); p += 2; }
    for (int c = 0; c < ch; c++) { out[c] = s2[c] / 32768.0f; out[ch + c] = s1[c] / 32768.0f; }
    static const int adapt[16] = { 230, 230, 230, 230, 307, 409, 512, 614, 768, 614, 512, 409, 307, 230, 230, 230 };
    UINT32 n = (f.spb - 2) * ch;
    for (UINT32 i = 0; i < n; i++) {
        int c = i % ch, nib = (i & 1) ? (p[i / 2] & 0xF) : (p[i / 2] >> 4);
        int snib = nib & 8 ? nib - 16 : nib;
        int pr = (s1[c] * f.coef[pred[c]][0] + s2[c] * f.coef[pred[c]][1]) / 256 + snib * delta[c];
        if (pr > 32767) pr = 32767;
        if (pr < -32768) pr = -32768;
        s2[c] = s1[c]; s1[c] = pr;
        delta[c] = adapt[nib] * delta[c] / 256;
        if (delta[c] < 16) delta[c] = 16;
        out[2 * ch + i] = pr / 32768.0f;
    }
}

/* ------------------------------------------------------------------ filters */

/* the state-variable filter of the XAudio2 documentation (Frequency = 2 sin(pi f / rate)); one-pole types in 2.8+ */
void run_filter(const XAUDIO2_FILTER_PARAMETERS &p, std::vector<Svf> &st, float *buf, UINT32 frames, UINT32 ch)
{
    if (__builtin_expect(st.size() < ch, 0)) {
        if (!tt::try_vec_grow(st, ch)) return;
        st.resize(ch);
    }
    if (p.Type == LowPassFilter && p.Frequency >= 1.0f) {   /* the default: no filtering. Closed later, the filter goes on from here */
        if (frames) for (UINT32 c = 0; c < ch; c++) {
            float v = buf[(size_t)(frames - 1) * ch + c];
            st[c] = { isfinite(v) ? v : 0.0f, 0.0f };
        }
        return;
    }
    const float freq = p.Frequency, q = p.OneOverQ;
    for (UINT32 c = 0; c < ch; c++) {
        Svf &s = st[c];
        float low = s.low, band = s.band;
        float *dst = buf + c;
        switch (p.Type) {
        case LowPassOnePoleFilter:
            for (UINT32 i = 0; i < frames; i++, dst += ch) { low += freq * (*dst - low); *dst = low; }
            break;
        case HighPassOnePoleFilter:
            for (UINT32 i = 0; i < frames; i++, dst += ch) { float x = *dst; low += freq * (x - low); *dst = x - low; }
            break;
        case LowPassFilter:
            for (UINT32 i = 0; i < frames; i++, dst += ch) {
                low += freq * band;
                float high = *dst - low - q * band;
                band += freq * high;
                *dst = low;
            }
            break;
        case BandPassFilter:
            for (UINT32 i = 0; i < frames; i++, dst += ch) {
                low += freq * band;
                float high = *dst - low - q * band;
                band += freq * high;
                *dst = band;
            }
            break;
        case HighPassFilter:
            for (UINT32 i = 0; i < frames; i++, dst += ch) {
                low += freq * band;
                float high = *dst - low - q * band;
                band += freq * high;
                *dst = high;
            }
            break;
        default:   /* notch */
            for (UINT32 i = 0; i < frames; i++, dst += ch) {
                low += freq * band;
                float high = *dst - low - q * band;
                band += freq * high;
                *dst = high + low;
            }
            break;
        }
        s.low = isfinite(low) ? low : 0.0f;
        s.band = isfinite(band) ? band : 0.0f;
    }
}
bool filter_ok(const XAUDIO2_FILTER_PARAMETERS *p)
{
    XAUDIO2_FILTER_PARAMETERS fp{};
    if (!p || !tt_peek_copy(&fp, p, sizeof(fp))) return false;
    return fp.Type >= 0 && fp.Type <= HighPassOnePoleFilter && fp.Frequency >= 0.0f && fp.Frequency <= 1.0f &&
           fp.OneOverQ > 0.0f && fp.OneOverQ <= 1.5f;
}

/* ------------------------------------------------------------------ default output matrix */
/* same layout: identity; mono: front left/right; to mono: the average; otherwise by speaker
 * position, with the usual downmix weights for missing speakers. m[d * src + s] */
void default_matrix(UINT32 sch, DWORD smask, UINT32 dch, DWORD dmask, float *m)
{
    memset(m, 0, sizeof(float) * sch * dch);
    if (sch == dch) { for (UINT32 i = 0; i < sch; i++) m[i * sch + i] = 1.0f; return; }
    auto pos = [](DWORD mask, DWORD bit) -> int {   /* channel index of a speaker bit, -1 if absent */
        if (!(mask & bit)) return -1;
        return __builtin_popcount(mask & (bit - 1));
    };
    if (sch == 1) {
        int l = pos(dmask, 1), r = pos(dmask, 2), c = pos(dmask, 4);
        if (l >= 0 && r >= 0) { m[l] = 1.0f; m[r] = 1.0f; }
        else if (c >= 0) m[c] = 1.0f;
        else m[0] = 1.0f;
        return;
    }
    if (dch == 1) {
        int lfe = pos(smask, 8);
        UINT32 n = sch - (lfe >= 0);
        for (UINT32 s = 0; s < sch; s++) if ((int)s != lfe) m[s] = 1.0f / n;
        return;
    }
    const float h = 0.70710678f;
    for (int bit = 0; bit < 18; bit++) {
        int s = pos(smask, 1u << bit);
        if (s < 0 || (UINT32)s >= sch) continue;
        auto put = [&](DWORD b, float g) { int d = pos(dmask, b); if (d >= 0 && (UINT32)d < dch) { m[d * sch + s] += g; return true; } return false; };
        if (put(1u << bit, 1.0f)) continue;
        switch (1u << bit) {
        case 0x4: if (!(put(1, h) | put(2, h))) put(1, 1.0f); break;                 /* center */
        case 0x8: break;                                                             /* LFE: dropped */
        case 0x10: if (!put(0x200, 1.0f)) put(1, h); break;                          /* back left */
        case 0x20: if (!put(0x400, 1.0f)) put(2, h); break;
        case 0x200: if (!put(0x10, 1.0f)) put(1, h); break;                          /* side left */
        case 0x400: if (!put(0x20, 1.0f)) put(2, h); break;
        case 0x100: if (!(put(0x10, h) | put(0x20, h))) { put(1, 0.5f); put(2, 0.5f); } break;   /* back center */
        case 0x40: put(1, 1.0f); break;
        case 0x80: put(2, 1.0f); break;
        default: break;
        }
    }
}

/* ------------------------------------------------------------------ resampler */
/* Catmull-Rom over a frame FIFO at the input rate; one history frame stays at fifo[0].
 * A starved source voice pads the FIFO with silence (`pad` frames at the tail) so its last frames,
 * which the interpolator needs two frames of lookahead for, still play and count as played;
 * the padding goes again when real data follows (bug: they waited for the next buffer, and
 * SamplesPlayed stopped short of the frames submitted after a rate change). */

/* ------------------------------------------------------------------ voices */


/* ------------------------------------------------------------------ engine */

UINT32 pass_frames(UINT32 rate, UINT64 pass) { return (UINT32)(((pass + 1) * rate) / 100 - (pass * rate) / 100); }


/* a mastering voice's device stream */
HRESULT open_device(Voice *v, LPCWSTR device, UINT32 ch, UINT32 rate)
{
    IMMDeviceEnumerator_ *en = nullptr;
    IMMDevice_ *dev = nullptr;
    HRESULT hr = tt_com_create(CLSID_MMDeviceEnumerator_, IID_IMMDeviceEnumerator_, (void **)&en);
    if (hr == S_OK) hr = tt_wasapi::resolve_render_device(en, device, 0 /* eConsole */, &dev);
    if (hr == S_OK) hr = dev->Activate(IID_IAudioClient_, 1, nullptr, (void **)&v->client);
    if (dev) dev->Release();
    if (en) en->Release();
    if (hr != S_OK) {
        if (__builtin_expect(tt_debug, 0)) {
            tt::U8 dev_u8(device ? device : (const WCHAR *)u"");
            TT_TRACE("xaudio2: open_device('%s') failed hr=0x%08x\n", (device && dev_u8.c_str()) ? dev_u8.c_str() : "", (unsigned)hr);
        }
        return XAUDIO2_E_DEVICE_INVALIDATED;
    }
    WAVEFORMATEX *mix = nullptr;
    v->client->GetMixFormat(&mix);
    DWORD mask = 0;
    if (mix && mix->wFormatTag == 0xFFFE) mask = ((WAVEFORMATEXTENSIBLE *)mix)->dwChannelMask;
    v->in_ch = ch ? ch : mix ? mix->nChannels : 2;
    v->in_rate = rate ? rate : mix ? mix->nSamplesPerSec : 48000;
    v->in_mask = !ch && mask && (UINT32)__builtin_popcount(mask) == v->in_ch ? mask : default_mask(v->in_ch);
    tt_CoTaskMemFree(mix);
    WAVEFORMATEXTENSIBLE f = {};
    f.Format.wFormatTag = 0xFFFE; f.Format.nChannels = (WORD)v->in_ch; f.Format.nSamplesPerSec = v->in_rate;
    f.Format.wBitsPerSample = 32; f.Format.nBlockAlign = (WORD)(4 * v->in_ch); f.Format.nAvgBytesPerSec = v->in_rate * 4 * v->in_ch;
    f.Format.cbSize = 22; f.wValidBitsPerSample = 32; f.dwChannelMask = v->in_mask; f.SubFormat = KSDATAFORMAT_SUBTYPE_IEEE_FLOAT_;
    hr = v->client->Initialize(0, 0x80040000u /* AUTOCONVERTPCM | EVENTCALLBACK */, 400000 /* 40 ms */, 0, &f.Format, nullptr);
    if (hr == S_OK) hr = v->client->SetEventHandle(v->e->dev_event);
    if (hr == S_OK) tt_audio_client_rests(v->client);
    if (hr == S_OK) hr = v->client->GetBufferSize(&v->bufsize);
    if (hr == S_OK) hr = v->client->GetService(IID_IAudioRenderClient_, (void **)&v->render);
    if (hr != S_OK) {
        TT_TRACE("xaudio2: open_device stream init failed (%u ch %u Hz) hr=0x%08x\n", v->in_ch, v->in_rate, (unsigned)hr);
        v->client->Release(); v->client = nullptr;
        return XAUDIO2_E_DEVICE_INVALIDATED;
    }
    return S_OK;
}

/* Runs WITHOUT Engine::lock: guest XAPO UnlockForProcess / Release may acquire app locks or call XAudio2.
 * Each field is cleared before its guest call so an SEH unwind into FxHold::drop finishes remaining work without double-unlock/release. */
void release_fx_list(std::vector<Fx> &list)
{
    tt_program_call prog;
    for (Fx &f : list) {
        if (f.locked) {
            f.locked = false;
            if (f.xapo && tt_probe_com_slots(f.xapo, { 9 })) { tt::AppCall app; f.xapo->UnlockForProcess(); }
        }
        if (FxParamsBox *p = f.params) {
            f.params = nullptr;
            p->unpin();
        }
        if (IXAPO *x = f.xapo) {
            f.xapo = nullptr;
            tt::com_release_safe(x);
        }
    }
    list.clear();
}

/* Runs WITHOUT Engine::lock: AudioClient::Release joins its stream thread. */
void release_master_client(MasterClient &mc)
{
    if (!mc.client) return;
    mc.client->Stop();
    if (mc.render) mc.render->Release();
    mc.client->Release();
    mc.client = nullptr;
    mc.render = nullptr;
}

static void release_fx_list_unwind(void *p)
{
    auto *list = static_cast<std::vector<Fx> *>(p);
    if (!list) return;
    if (!tt_unwind_ending) {
        tt::UnwindUndo rearm(list, release_fx_list_unwind);
        release_fx_list(*list);
        rearm.end();
    }
    std::vector<Fx>().swap(*list);
}

static void detach_voice_resources(Voice *v, std::vector<Fx> &fx_out, MasterClient &client_out, std::vector<Fx> &fx_overflow)
{
    if (!v->fx.empty()) {
        if (fx_out.empty()) fx_out.swap(v->fx);
        else if (tt::try_vec_grow(fx_out, fx_out.size() + v->fx.size())) {
            fx_out.insert(fx_out.end(), v->fx.begin(), v->fx.end());
            v->fx.clear();
        } else {
            fx_overflow.swap(v->fx);
        }
    }
    if (v->kind == MASTER && v->client) {
        client_out = { v->client, v->render };
        v->client = nullptr;
        v->render = nullptr;
    }
}

/* DestroyVoice: synchronous, as on Windows: once it returns the voice makes no callbacks and its
 * pending operations are gone (bug: CommitChanges ran them on the freed voice). During a pass (from a
 * callback on the engine thread, which Windows forbids and games do, or from another thread while the
 * engine runs application code without the lock) the voice leaves the engine at once and its memory
 * goes at the end of the pass, so the pass never reads a freed voice; another thread then waits for a
 * callback of the voice still running (VoiceImpl::DestroyVoice, wait_idle). */
void Engine::destroy_locked(Voice *v, bool force, std::vector<Fx> &fx_out, MasterClient &client_out)
{
    if (!voices.contains(v)) return;
    /* (traces only: a log line per misuse under the lock the mixer takes every period stalled the audio thread
     * behind a full stderr pipe) */
    if (!force && used_as_output(v)) { TT_TRACE("xaudio2: DestroyVoice on a voice other voices still send to; ignored\n"); return; }
    if (!force && v->kind == MASTER && has_other_voices(v)) { TT_TRACE("xaudio2: DestroyVoice on the mastering voice while other voices exist; ignored\n"); return; }
    voices.swap_pop(v);
    if (v->kind == SUBMIX) remove_submix_sorted(v);
    if (v != (Voice *)__atomic_load_n(&dsp_busy, __ATOMIC_ACQUIRE)) v->sends.clear();
    if (v->send_refcount != 0) {   /* forced: nobody sends to it any more */
        auto scrub = [v](Voice *o) {
            for (size_t i = 0; i < o->sends.size(); i++)
                if (o->sends[i].dst == v) { o->sends.erase_at(i); i--; }
        };
        for (Voice *o : voices) scrub(o);
        for (Voice *o = doomed; o; o = o->next_doomed) scrub(o);
    }
    if (v->pending_refs != 0 && pending_count != 0) {   /* its operation sets: as a source and as a destination */
        for (auto it = pending_by_opset.begin(); it != pending_by_opset.end(); ) {
            auto &vec = it->second;
            size_t k = 0;
            for (size_t i = 0; i < vec.size(); i++) {
                if (vec[i].v != v && vec[i].d != v) {
                    if (k != i) vec[k] = std::move(vec[i]);
                    k++;
                } else {
                    if (vec[i].v && vec[i].v->pending_refs) vec[i].v->pending_refs--;
                    if (vec[i].d && vec[i].d->pending_refs) vec[i].d->pending_refs--;
                    pending_count--;
                }
            }
            if (k == 0) it = pending_by_opset.erase(it);
            else { vec.resize(k); ++it; }
        }
    }
    {
        tt::SysvScopedLock cl(commit_mx);
        for (CommitScope *c = committing; c; c = c->prev)
            for (Pending &p : c->due) if (p.v == v || p.d == v) p.dropped = true;
    }
    if (v->kind == MASTER) master = nullptr;
    if (in_pass) {
        v->dead = true;
        v->cb = nullptr;
        v->started = false;
        v->next_doomed = doomed;
        doomed = v;
        return;
    }
    std::vector<Fx> fx_overflow;
    detach_voice_resources(v, fx_out, client_out, fx_overflow);
    free_voice_mem(v);
    if (__builtin_expect(!fx_overflow.empty(), 0)) {
        auto drain = [&]() {
            tt::UnwindUndo u(&fx_overflow, release_fx_list_unwind);
            release_fx_list(fx_overflow);
            u.end();
        };
        if (lock.depth == 1) callout(drain);
        else drain();
    }
}

void Engine::destroy(Voice *v, bool force)
{
    FxHold fx_hold;
    std::vector<Fx> fx_fallback;
    std::vector<Fx> &fx = fx_hold ? fx_hold.vec() : fx_fallback;
    MasterClient client = {};
    {
        EngineHold l(lock);
        destroy_locked(v, force, fx, client);
    }
    release_master_client(client);
    if (!fx_hold) release_fx_list(fx_fallback);
}

void Engine::free_voice_mem(Voice *v)
{
    if (v->free_iface) v->free_iface(v->iface);
    tt_xa_codec_close(v->codec);
    delete v;
}

void Engine::drain_doomed()
{
    if (lock.depth != 1) return;
    while (doomed) {
        Voice *v = doomed;
        doomed = v->next_doomed;
        v->next_doomed = nullptr;
        std::vector<Fx> fx;
        MasterClient mc = {};
        if (!v->fx.empty()) fx.swap(v->fx);
        if (v->kind == MASTER && v->client) {
            mc = { v->client, v->render };
            v->client = nullptr;
            v->render = nullptr;
        }
        free_voice_mem(v);
        if (mc.client || !fx.empty()) {
            callout([&]() {
                FxHold fx_hold;
                if (fx_hold) fx_hold.vec().swap(fx);
                if (mc.client) release_master_client(mc);
                if (!fx_hold) release_fx_list(fx);
            });
        }
    }
}

/* XAPO effect chain: in place when the effect allows it and keeps the channel count. Process runs
 * without the lock (application XAPOs may wait for the application); fx_busy keeps the chain itself
 * (and the voice) until the whole chain is done. Stops after the final Release. True: every effect says that nothing is
 * left to hear. A silent buffer may hold anything: it is cleared. The next effect gets silence as samples: whether it has a
 * tail is not known. */
bool Engine::apply_fx(Voice *v, FloatBuf *&buf, UINT32 frames, UINT32 *ch)
{
    if (v->fx.empty()) return true;
    bool all_silent = true;
    set_busy(&fx_busy, v);
    for (size_t i = 0; i < v->fx.size() && !quit && !v->dead; i++) {   /* DestroyVoice meanwhile: the rest of the chain is skipped (review 238 L2) */
        Fx &f = v->fx[i];
        FloatBuf *outb = buf == &v->a ? &v->b : &v->a;
        XAPO_PROCESS_BUFFER_PARAMETERS in = { buf->data(), 1 /* XAPO_BUFFER_VALID */, frames }, out;
        if (f.inplace && f.out_ch == *ch) out = in;
        else {
            size_t osz = 0;
            if (!tt::checked_mul((size_t)frames, (size_t)f.out_ch, &osz) || !outb->assign_zero(osz)) {
                if (buf->size()) memset(buf->data(), 0, buf->size() * sizeof(float));
                all_silent = true;
                break;
            }
            out = { outb->data(), 1, frames };
        }
        IXAPO *x = f.xapo;
        BOOL en = v->walk & Voice::HELD && f.was >= 0 ? f.was : f.enabled;
        UINT32 och = f.out_ch;
        void *out_buf = out.pBuffer;
        callout([&]() {
            if (tt_probe_com_slots(x, { 10 })) {
                tt_program_call prog;
                tt::AppCall app;
                x->Process(1, &in, 1, &out, en);
            } else {
                out.BufferFlags = 0;
            }
            if (out.BufferFlags == 0 /* XAPO_BUFFER_SILENT */) memset(out_buf, 0, (size_t)frames * och * sizeof(float));
            else all_silent = false;
        });
        if (out.pBuffer != in.pBuffer) buf = outb;
        *ch = och;
    }
    clear_busy(&fx_busy);
    return all_silent;
}

/* the volumes of a voice, taken under the lock */
struct Gain {
    float g[XAUDIO2_MAX_AUDIO_CHANNELS];
    bool unity = true;
    Gain(const Voice *v, UINT32 c) { const Settings &s = v->now(); for (UINT32 k = 0; k < c; k++) { g[k] = s.vol * s.chvol[k]; if (g[k] != 1.0f) unity = false; } }
};
static void apply_gain_unlocked(float *p, UINT32 n, UINT32 c, const Gain &gain)
{
    const float *g = gain.g;
    if (gain.unity) return;
    if (c == 1) { float g0 = g[0]; for (UINT32 i = 0; i < n; i++) p[i] *= g0; }
    else if (c == 2) { float g0 = g[0], g1 = g[1]; for (UINT32 i = 0; i < n; i++) { p[(size_t)i * 2] *= g0; p[(size_t)i * 2 + 1] *= g1; } }
    else for (UINT32 i = 0; i < n; i++, p += c) for (UINT32 k = 0; k < c; k++) p[k] *= g[k];
}

void Engine::snapshot_sends(Voice *v)
{
    snap_sends.clear();
    snap_mat.clear();
    size_t need_sends = v->sends.size(), need_mat = 0;
    for (const Send &s : v->sends) {
        const bool was = v->walk & Voice::HELD && s.was_m.size() == s.m.size();
        need_mat += (was ? s.was_m : s.m).size();
    }
    if (__builtin_expect(need_sends > snap_sends.capacity() || need_mat > snap_mat.capacity(), 0)) {
        if (!reserve_snap(need_sends, need_mat)) return;
    }
    for (size_t i = 0; i < v->sends.size(); i++) {
        const Send &s = v->sends[i];
        size_t off = snap_mat.size();
        const bool was = v->walk & Voice::HELD && s.was_m.size() == s.m.size();
        const std::vector<float> &m = was ? s.was_m : s.m;
        snap_mat.insert(snap_mat.end(), m.begin(), m.end());
        snap_sends.push_back({ s.dst, s.flags, was ? s.was_filt : s.filt, off, m.size(), i });
    }
}

void Engine::mix_to_sends_unlocked(Voice *v, float *buf, UINT32 frames, UINT32 ch)
{
    for (const SendSnap &sn : snap_sends) {
        Voice *d = sn.dst;
        const float *src = buf;
        if (sn.flags & XAUDIO2_SEND_USEFILTER) {
            size_t tsz = 0;
            if (!tt::checked_mul((size_t)frames, (size_t)ch, &tsz) || !v->tmp.assign_copy(buf, tsz))
                continue;
            run_filter(sn.filt, v->sends[sn.send_idx].fstate, v->tmp.data(), frames, ch);
            src = v->tmp.data();
        }
        UINT32 dch = d->in_ch, n = frames;
        if ((size_t)n * dch > d->in.size()) n = (UINT32)(d->in.size() / dch);
        if (sn.m_len < (size_t)dch * ch) continue;
        const float *mat = snap_mat.data() + sn.m_off;
        float *dst0 = d->in.data();
        if (ch == 2 && dch == 2) {
            float g00 = mat[0], g01 = mat[1], g10 = mat[2], g11 = mat[3];
            if (g01 == 0.0f && g10 == 0.0f) {
                if (g00 == 1.0f && g11 == 1.0f) {
                    size_t total = (size_t)n * 2;
                    for (size_t i = 0; i < total; i++) dst0[i] += src[i];
                } else if (g00 != 0.0f && g11 != 0.0f) {
                    for (UINT32 i = 0; i < n; i++) {
                        dst0[(size_t)i * 2] += src[(size_t)i * 2] * g00;
                        dst0[(size_t)i * 2 + 1] += src[(size_t)i * 2 + 1] * g11;
                    }
                } else if (g00 != 0.0f) {
                    for (UINT32 i = 0; i < n; i++) dst0[(size_t)i * 2] += src[(size_t)i * 2] * g00;
                } else if (g11 != 0.0f) {
                    for (UINT32 i = 0; i < n; i++) dst0[(size_t)i * 2 + 1] += src[(size_t)i * 2 + 1] * g11;
                }
            } else {
                for (UINT32 i = 0; i < n; i++) {
                    float s0 = src[(size_t)i * 2], s1 = src[(size_t)i * 2 + 1];
                    dst0[(size_t)i * 2] += s0 * g00 + s1 * g01;
                    dst0[(size_t)i * 2 + 1] += s0 * g10 + s1 * g11;
                }
            }
            continue;
        }
        if (ch == 1 && dch == 2) {
            float g0 = mat[0], g1 = mat[1];
            if (g0 != 0.0f && g1 != 0.0f) {
                for (UINT32 i = 0; i < n; i++) {
                    float s = src[i];
                    dst0[(size_t)i * 2] += s * g0;
                    dst0[(size_t)i * 2 + 1] += s * g1;
                }
            } else if (g0 != 0.0f) {
                for (UINT32 i = 0; i < n; i++) dst0[(size_t)i * 2] += src[i] * g0;
            } else if (g1 != 0.0f) {
                for (UINT32 i = 0; i < n; i++) dst0[(size_t)i * 2 + 1] += src[i] * g1;
            }
            continue;
        }
        if (ch == 1 && dch == 1) {
            float g = mat[0];
            if (g == 1.0f) { for (UINT32 i = 0; i < n; i++) dst0[i] += src[i]; }
            else if (g != 0.0f) { for (UINT32 i = 0; i < n; i++) dst0[i] += src[i] * g; }
            continue;
        }
        for (UINT32 dc = 0; dc < dch; dc++) {
            const float *row = &mat[(size_t)dc * ch];
            bool any = false;
            for (UINT32 sc = 0; sc < ch; sc++) any = any || row[sc] != 0.0f;
            if (!any) continue;
            float *dst = dst0 + dc;
            if (ch == 1) {
                float g = row[0];
                for (UINT32 i = 0; i < n; i++) dst[(size_t)i * dch] += src[i] * g;
            } else if (ch == 2) {
                float g0 = row[0], g1 = row[1];
                for (UINT32 i = 0; i < n; i++) dst[(size_t)i * dch] += src[(size_t)i * 2] * g0 + src[(size_t)i * 2 + 1] * g1;
            } else {
                for (UINT32 i = 0; i < n; i++) {
                    float acc = 0;
                    for (UINT32 sc = 0; sc < ch; sc++) acc += src[(size_t)i * ch + sc] * row[sc];
                    dst[(size_t)i * dch] += acc;
                }
            }
        }
    }
}

/* total frames of a buffer, from its byte size (xWMA: from the packet table; XMA: known once decoded) */
UINT32 buffer_frames(const SrcFormat &f, UINT32 bytes, const XAUDIO2_BUFFER_WMA *wma)
{
    if (f.tag == WAVE_FORMAT_XMA2) return 0x7FFFFFFF;
    if (compressed(f)) {
        XAUDIO2_BUFFER_WMA ws{};
        UINT32 last = 0;
        if (!wma || !tt_peek_copy(&ws, wma, sizeof(ws)) || !ws.PacketCount || !ws.pDecodedPacketCumulativeBytes)
            return 0;
        size_t off = 0;
        if (!tt::checked_mul((size_t)(ws.PacketCount - 1u), sizeof(UINT32), &off))
            return 0;
        uintptr_t base = reinterpret_cast<uintptr_t>(ws.pDecodedPacketCumulativeBytes);
        uintptr_t addr = base + off;
        if (addr < base || addr + sizeof(UINT32) - 1u < addr)
            return 0;
        if (!tt_peek_copy(&last, reinterpret_cast<const void *>(addr), sizeof(last)))
            return 0;
        return last / (2u * f.ch);
    }
    return f.tag == 2 ? bytes / f.block * f.spb : bytes / f.block;
}

/* frames [s, s + n) of a compressed buffer into dst, decoding packets as needed; returns the frames
 * there are (fewer when the data ends first). A jump backwards (a loop, PlayBegin) or another buffer
 * restarts the decoder at the packet the table says holds frame s. Runs unlocked (dsp_busy == v). */
static UINT32 fetch_compressed(Voice *v, const SrcFormat &f, const BYTE *audio_data, UINT32 audio_bytes,
                               const UINT32 *dpds, size_t dpds_n, UINT32 s, UINT32 n, float *dst, bool *err)
{
    const UINT32 ch = f.ch, pkt = packet_bytes(f), npkt = audio_bytes / pkt;
    auto cached = [&]() { return (UINT64)(v->cache.size() / ch); };
    if (v->cdata != audio_data || s < v->cbase) {
        tt_xa_codec_flush(v->codec);
        UINT32 k = 0;
        if (dpds_n && npkt > 1) {
            size_t lim = std::min<size_t>(dpds_n, (size_t)(npkt - 1));
            const UINT32 *it = std::upper_bound(dpds, dpds + lim, s,
                [ch](UINT32 target, UINT32 bytes) { return target < bytes / (2u * ch); });
            k = (UINT32)(it - dpds);
        }
        v->next_pkt = k;
        v->cbase = k && k <= dpds_n ? dpds[k - 1] / (2 * ch) : 0;
        v->cache.shrink_len(0);
        v->ceof = false;
        v->cdata = audio_data;
    }
    while (!v->ceof && s + (UINT64)n > v->cbase + cached()) {
        if (s > v->cbase) {   /* amortized O(1) prefix drop: O(1) clear when fully consumed, compact only once >= half consumed */
            UINT64 cur = cached(), consumed = s - v->cbase;
            if (consumed >= cur) {
                v->cache.shrink_len(0);
                v->cbase += cur;
            } else if (consumed >= 4096 && consumed >= cur / 2) {
                size_t keep = (size_t)(cur - consumed) * ch;
                memmove(v->cache.data(), v->cache.data() + (size_t)consumed * ch, keep * sizeof(float));
                v->cache.shrink_len(keep);
                v->cbase += consumed;
            }
        }
        int r;
        if (v->next_pkt >= npkt) { tt_xa_codec_decode(v->codec, nullptr, 0, &v->cache.p, &v->cache.n, &v->cache.cap); v->ceof = true; break; }   /* drain the decoder */
        const BYTE *src_pkt = audio_data + (size_t)v->next_pkt * pkt;
        BYTE pkt_stack[4096];
        std::vector<BYTE> pkt_heap;
        BYTE *pkt_buf = pkt_stack;
        if (pkt > sizeof(pkt_stack)) {
            if (!tt::try_vec_grow(pkt_heap, pkt)) { *err = true; v->ceof = true; break; }
            pkt_heap.resize(pkt);
            pkt_buf = pkt_heap.data();
        }
        if (!tt_peek_copy(pkt_buf, src_pkt, pkt)) {
            *err = true;
            v->ceof = true;
            break;
        }
        r = tt_xa_codec_decode(v->codec, pkt_buf, pkt, &v->cache.p, &v->cache.n, &v->cache.cap);
        v->next_pkt++;
        if (r < 0) {
            TT_FIXME("xaudio2: undecodable packet in a compressed buffer\n");
            *err = true;   /* OnVoiceError from decode, once qb is no longer used */
            v->ceof = true;
        }
    }
    if (s < v->cbase) return 0;
    UINT64 off = s - v->cbase, have = cached() > off ? cached() - off : 0;
    UINT32 got = (UINT32)(have < n ? have : n);
    if (got) memcpy(dst, v->cache.data() + (size_t)off * ch, (size_t)got * ch * sizeof(float));
    return got;
}

static void decode_pcm_adpcm(Voice *v, const SrcFormat &f, const BYTE *data, UINT32 pos, UINT32 n, float *dst)
{
    UINT32 ch = f.ch;
    if (f.tag != 2) {
        /* Incremental per-quantum read probe (PH1-AUD-05): guards interior pages not touched at SubmitSourceBuffer. */
        if (!probe_r(data + (size_t)pos * f.block, (size_t)n * f.block)) {
            memset(dst, 0, (size_t)n * ch * sizeof(float));
            return;
        }
    }
    switch (f.tag == 2 ? 0 : f.tag == 3 ? 32 + 1 : f.bits) {
    case 8: for (UINT32 i = 0; i < n * ch; i++) dst[i] = (data[(size_t)pos * ch + i] - 128) / 128.0f; break;
    case 16: {
        const int16_t *s = (const int16_t *)data + (size_t)pos * ch;
        UINT32 i = 0, m = n * ch;
        for (; i + 8 <= m; i += 8) {
            __m128i x = _mm_loadu_si128((const __m128i *)(s + i));
            _mm_storeu_ps(dst + i, _mm_cvtepi32_ps(_mm_srai_epi32(_mm_unpacklo_epi16(x, x), 16)) / 32768.0f);
            _mm_storeu_ps(dst + i + 4, _mm_cvtepi32_ps(_mm_srai_epi32(_mm_unpackhi_epi16(x, x), 16)) / 32768.0f);
        }
        for (; i < m; i++) dst[i] = s[i] / 32768.0f;
        break;
    }
    case 24: {
        const BYTE *s = data + (size_t)pos * ch * 3;
        for (UINT32 i = 0; i < n * ch; i++) dst[i] = (int32_t)((uint32_t)s[i * 3] << 8 | (uint32_t)s[i * 3 + 1] << 16 | (uint32_t)s[i * 3 + 2] << 24) / 2147483648.0f;
        break;
    }
    case 32: { const int32_t *s = (const int32_t *)data + (size_t)pos * ch; for (UINT32 i = 0; i < n * ch; i++) dst[i] = s[i] / 2147483648.0f; break; }
    case 33: memcpy(dst, (const float *)data + (size_t)pos * ch, (size_t)n * ch * sizeof(float)); break;
    case 0:   /* MS ADPCM, a block at a time */
        for (UINT32 i = 0; i < n;) {
            UINT32 s = pos + i, blk = s / f.spb, off = s % f.spb, k = f.spb - off;
            if (k > n - i) k = n - i;
            if (v->cached_block != (int)blk || v->cached_data != data) {
                size_t bsz = 0;
                if (!probe_r(data + (size_t)blk * f.block, f.block) ||
                    !tt::checked_mul((size_t)f.spb, (size_t)ch, &bsz) || !v->blockbuf.resize(bsz)) {
                    memset(dst + (size_t)i * ch, 0, (size_t)(n - i) * ch * sizeof(float));
                    break;
                }
                adpcm_decode(f, data + (size_t)blk * f.block, v->blockbuf.data());
                v->cached_block = (int)blk; v->cached_data = data;
            }
            memcpy(dst + (size_t)i * ch, &v->blockbuf[(size_t)off * ch], (size_t)k * ch * sizeof(float));
            i += k;
        }
        break;
    }
}

static bool leaves_loop(const Voice *v, const QBuf &qb) { return v->walk & Voice::HELD ? qb.was_exit : qb.exit_loop; }
static bool loops(const Voice *v, const QBuf &qb)
{
    return qb.b.LoopCount && !leaves_loop(v, qb) && (qb.b.LoopCount == XAUDIO2_LOOP_INFINITE || qb.loops < qb.b.LoopCount);
}

/* decodes queued data into the resampler FIFO until it holds `need` frames; makes the buffer callbacks.
 * Each decode chunk runs unlocked under dsp_busy == v, committing qb.pos under lock before clearing dsp_busy. */
bool Engine::decode(Voice *v, UINT32 need)
{
    UINT32 empty = 0;   /* reads that gave no frame */
    while (v->rs.frames < need && !v->q.empty() && !v->dead && !quit) {
        QBuf &qb = v->q.front();
        void *ctx = qb.b.pContext;
        if (!qb.started) {
            qb.started = true;
            qb.pos = qb.b.PlayBegin;
            voice_cb(v, [&](IXAudio2VoiceCallback *cb) { tt::AppCall app; cb->OnBufferStart(ctx); });
            if (v->dead || quit) return false;
            continue;   /* Stop+FlushSourceBuffers (from the callback or another thread) may have freed qb: read the front again */
        }
        bool looping = loops(v, qb);
        UINT32 end = looping ? qb.loop_end : qb.play_end;
        if (qb.pos < end) {
            UINT32 n = need - v->rs.frames;
            if (n > end - qb.pos) n = end - qb.pos;
            const SrcFormat &f = v->fmt;   /* pinned immutable while dsp_busy == v (review 359 L1: avoid copying extra) */
            const BYTE *data = qb.b.pAudioData;
            UINT32 audio_bytes = qb.b.AudioBytes;
            UINT32 pos = qb.pos;
            const UINT32 *dpds = qb.dpds.data();
            size_t dpds_n = qb.dpds.size();
            bool is_comp = compressed(f);
            bool err = false;
            bool oom = false;
            UINT32 got = n;
            set_busy(&dsp_busy, v);
            callout([&]() {
                float *dst = v->rs.push_space(n);
                if (!dst) { got = 0; oom = true; return; }
                if (is_comp) {
                    got = fetch_compressed(v, f, data, audio_bytes, dpds, dpds_n, pos, n, dst, &err);
                    if (got < n) {
                        v->rs.frames -= n - got;
                        v->rs.fifo.shrink_len((size_t)v->rs.frames * f.ch);
                    }
                } else {
                    decode_pcm_adpcm(v, f, data, pos, n, dst);
                }
            });
            if (!v->dead && !v->q.empty()) {
                QBuf &qb2 = v->q.front();
                if (!oom && is_comp && got < n) {
                    qb2.total = qb2.play_end = qb2.pos + got;
                    if (qb2.loop_end > qb2.total) qb2.loop_end = qb2.total;
                    if (qb2.loop_begin >= qb2.loop_end) qb2.loop_begin = 0;
                    if (!qb2.loop_end) qb2.b.LoopCount = 0;   /* nothing to loop (a loop for ever never came out of this pass) */
                }
                qb2.pos += got;
            }
            clear_busy(&dsp_busy);
            if (v->dead || quit) return false;
            if (oom) return true;
            if (err) voice_cb(v, [&](IXAudio2VoiceCallback *cb) { tt::AppCall app; cb->OnVoiceError(ctx, (HRESULT)0x88960002 /* XAUDIO2_E_XMA_DECODER_ERROR */); });
            /* OnBufferEnd may submit a broken buffer again and again: the pass goes on without this voice */
            if (!got && ++empty == XAUDIO2_MAX_QUEUED_BUFFERS) return true;
            continue;
        }
        if (looping) {   /* end of the loop region */
            qb.loops++;
            qb.pos = qb.loop_begin;
            voice_cb(v, [&](IXAudio2VoiceCallback *cb) { tt::AppCall app; cb->OnLoopEnd(ctx); });
            continue;
        }
        bool eos = qb.b.Flags & XAUDIO2_END_OF_STREAM;
        v->q.pop_front();
        v->publish_state();
        v->cdata = v->cached_data = nullptr;   /* the next buffer may reuse the memory: decode it afresh */
        voice_cb(v, [&](IXAudio2VoiceCallback *cb) { tt::AppCall app; cb->OnBufferEnd(ctx); });
        if (eos) {
            voice_cb(v, [&](IXAudio2VoiceCallback *cb) { tt::AppCall app; cb->OnStreamEnd(); });
            return false;   /* the stream ends here: no data from later buffers in this pass */
        }
    }
    return true;
}

UINT32 Engine::bytes_required(Voice *v, UINT32 need)
{
    UINT64 have = v->rs.frames;
    for (QBuf &qb : v->q) {
        if (qb.b.LoopCount == XAUDIO2_LOOP_INFINITE && !leaves_loop(v, qb)) return 0;
        UINT32 pos = qb.started ? qb.pos : qb.b.PlayBegin, loops_left = qb.b.LoopCount > qb.loops ? qb.b.LoopCount - qb.loops : 0;
        if (leaves_loop(v, qb)) loops_left = 0;
        UINT64 rest = loops_left ? (UINT64)(qb.loop_end > pos ? qb.loop_end - pos : 0) + (UINT64)(loops_left - 1) * (qb.loop_end - qb.loop_begin) +
                                   (qb.play_end - qb.loop_begin)
                                 : (qb.play_end > pos ? qb.play_end - pos : 0);
        have += rest;
        if (have >= need) return 0;
    }
    UINT64 missing = need - have;
    uint32_t rem;
    if (compressed(v->fmt)) return (UINT32)tt_div64_32(missing * v->fmt.avg + v->fmt.rate - 1, v->fmt.rate, &rem);
    if (v->fmt.tag == 2) return (UINT32)tt_div64_32(missing + v->fmt.spb - 1, v->fmt.spb, &rem) * v->fmt.block;
    return (UINT32)(missing * v->fmt.block);
}

/* the voice's effects on v->a, then its volume and its sends */
void Engine::mix_fx(Voice *v, UINT32 n)
{
    FloatBuf *buf = &v->a;
    UINT32 c = v->in_ch;
    const bool tail = !v->now().started;
    const bool silent = apply_fx(v, buf, n, &c);
    if (v->dead || quit || buf->size() < (size_t)n * c) return;   /* destroyed or OOM while effects ran */
    if (tail && v->tails) {
        bool heard = false;
        for (size_t i = 0; !silent && !heard && i < (size_t)n * c; i++) heard = fabsf((*buf)[i]) > 1e-6f;
        v->tails = silent ? 0 : heard ? TAIL_PASSES : v->tails - 1;
    }
    const Gain gain(v, c);
    snapshot_sends(v);
    set_busy(&dsp_busy, v);
    callout([&]() {
        apply_gain_unlocked(buf->data(), n, c, gain);
        mix_to_sends_unlocked(v, buf->data(), n, c);
    });
    clear_busy(&dsp_busy);
}

void Engine::process_source(Voice *v)
{
    v->walk &= (uint8_t)~Voice::TO_COME;
    for (size_t i = 0; i < v->flushed.size() && v->cb && !v->dead && !quit; i++) {   /* may flush again */
        void *ctx = v->flushed[i];
        voice_cb(v, [&](IXAudio2VoiceCallback *cb) { tt::AppCall app; cb->OnBufferEnd(ctx); });
    }
    v->flushed.clear();
    if (v->dead || quit) return;   /* also destroyed from the callback */
    if (!v->now().started) {
        if (!v->now().tails || v->fx.empty()) return;
        UINT32 n = pass_frames(out_rate(v), pass);   /* Stop(XAUDIO2_PLAY_TAILS): silence for the effects */
        size_t asz = 0;
        if (!tt::checked_mul((size_t)n, (size_t)v->in_ch, &asz) || !v->a.assign_zero(asz)) return;
        mix_fx(v, n);
        return;
    }
    UINT32 orate = out_rate(v), n = pass_frames(orate, pass), ch = v->in_ch;
    double step = (double)v->in_rate * v->now().ratio / orate;
    UINT32 need = v->rs.need(n, step);
    if (v->cb) {
        UINT32 req = bytes_required(v, need);
        voice_cb(v, [&](IXAudio2VoiceCallback *cb) { tt::AppCall app; cb->OnVoiceProcessingPassStart(req); });
        if (v->dead || quit) return;
        if (!v->now().started) { voice_cb(v, [&](IXAudio2VoiceCallback *cb) { tt::AppCall app; cb->OnVoiceProcessingPassEnd(); }); return; }   /* stopped meanwhile */
        orate = out_rate(v); n = pass_frames(orate, pass);
        step = (double)v->in_rate * v->now().ratio / orate;
        need = v->rs.need(n, step);
    }
    v->rs.unpad();

    /* Fast path (99% of active voice passes): single already-started uncompressed buffer covers `need`,
     * no XAPO effects -> combine decode + resample + filter + gain + mix into ONE unlocked DSP call! */
    if (!v->q.empty() && v->q.front().started && !compressed(v->fmt) && v->fx.empty()) {
        QBuf &qb = v->q.front();
        bool looping = loops(v, qb);
        UINT32 end = looping ? qb.loop_end : qb.play_end;
        UINT32 dec_n = v->rs.frames < need ? need - v->rs.frames : 0;
        if (dec_n <= (end > qb.pos ? end - qb.pos : 0)) {
            const SrcFormat &f = v->fmt;   /* pinned immutable while dsp_busy == v (review 359 L1: avoid copying extra) */
            const BYTE *data = qb.b.pAudioData;
            UINT32 pos = qb.pos;
            const Gain gain(v, ch);
            bool use_filt = (v->flags & XAUDIO2_VOICE_USEFILTER) != 0;
            XAUDIO2_FILTER_PARAMETERS filt = v->now().filt;
            bool unity = v->rs.is_unity(step);
            snapshot_sends(v);
            UINT32 used = 0;
            set_busy(&dsp_busy, v);
            callout([&]() {
                size_t asz = 0;
                if (!tt::checked_mul((size_t)n, (size_t)ch, &asz) || !v->a.resize(asz)) {
                    dec_n = 0;
                    return;
                }
                if (unity && dec_n && v->rs.pos >= 0.0 && v->rs.pos <= (double)v->rs.frames && v->rs.frames <= (UINT32)INT32_MAX) {
                    /* Unity-pitch direct decode: write straight into v->a, skipping rs.fifo copy & memmove,
                     * and keep only the final frame at fifo[0] as history in case ratio changes next pass. */
                    UINT32 i0 = (UINT32)(int)v->rs.pos;
                    UINT32 avail = v->rs.frames - i0;
                    if (avail && v->rs.fifo.data()) memcpy(v->a.data(), v->rs.fifo.data() + (size_t)i0 * ch, (size_t)avail * ch * sizeof(float));
                    else if (avail) memset(v->a.data(), 0, (size_t)avail * ch * sizeof(float));
                    decode_pcm_adpcm(v, f, data, pos, dec_n, v->a.data() + (size_t)avail * ch);
                    if (v->rs.fifo.resize(ch)) {
                        memcpy(v->rs.fifo.data(), v->a.data() + (size_t)(n - 1) * ch, (size_t)ch * sizeof(float));
                        v->rs.frames = 1;
                    } else {
                        v->rs.frames = 0;
                    }
                    v->rs.pos = 1.0;
                    v->rs.pad = 0;
                    used = n;
                } else {
                    if (dec_n) {
                        float *dst = v->rs.push_space(dec_n);
                        if (dst) decode_pcm_adpcm(v, f, data, pos, dec_n, dst);
                        else dec_n = 0;
                    }
                    UINT32 made = need ? v->rs.run(v->a.data(), n, step, &used) : 0;
                    if (made < n) memset(v->a.data() + (size_t)made * ch, 0, (size_t)(n - made) * ch * sizeof(float));
                }
                if (use_filt) run_filter(filt, v->fstate, v->a.data(), n, ch);
                apply_gain_unlocked(v->a.data(), n, ch, gain);
                mix_to_sends_unlocked(v, v->a.data(), n, ch);
            });
            if (!v->dead) {
                if (dec_n && !v->q.empty()) v->q.front().pos += dec_n;
                v->played += used;
                v->publish_state();
            }
            clear_busy(&dsp_busy);
            if (!v->dead && !quit) voice_cb(v, [&](IXAudio2VoiceCallback *cb) { tt::AppCall app; cb->OnVoiceProcessingPassEnd(); });
            return;
        }
    }

    bool more = decode(v, need);
    if (v->dead || quit) return;   /* destroyed from a buffer callback: its buffers may be gone */
    bool pad_needed = (!more || v->q.empty()) && v->rs.frames < need;
    UINT32 run_need = need;
    if (pad_needed && !v->rs.unplayed()) run_need = 0;
    bool use_filt = (v->flags & XAUDIO2_VOICE_USEFILTER) != 0;
    XAUDIO2_FILTER_PARAMETERS filt = v->now().filt;
    UINT32 used = 0;
    if (v->fx.empty()) {
        const Gain gain(v, ch);
        snapshot_sends(v);
        set_busy(&dsp_busy, v);
        callout([&]() {
            size_t asz = 0;
            if (!tt::checked_mul((size_t)n, (size_t)ch, &asz) || !v->a.resize(asz)) {
                if (!more) v->rs.reset(ch);
                return;
            }
            if (pad_needed && run_need) v->rs.pad_to(run_need);
            UINT32 made = run_need ? v->rs.run(v->a.data(), n, step, &used) : 0;
            if (made < n) memset(v->a.data() + (size_t)made * ch, 0, (size_t)(n - made) * ch * sizeof(float));
            if (!more) v->rs.reset(ch);
            if (use_filt) run_filter(filt, v->fstate, v->a.data(), n, ch);
            apply_gain_unlocked(v->a.data(), n, ch, gain);
            mix_to_sends_unlocked(v, v->a.data(), n, ch);
        });
        if (!v->dead) { v->played = more ? v->played + used : 0; v->publish_state(); }
        clear_busy(&dsp_busy);
        if (!v->dead && !quit) voice_cb(v, [&](IXAudio2VoiceCallback *cb) { tt::AppCall app; cb->OnVoiceProcessingPassEnd(); });
        return;
    }

    /* Voice has XAPO effects: unlock resample+filter -> run XAPO (unlocked) -> unlock gain+mix */
    bool a_ok = true;
    set_busy(&dsp_busy, v);
    callout([&]() {
        size_t asz = 0;
        if (!tt::checked_mul((size_t)n, (size_t)ch, &asz) || !v->a.resize(asz)) {
            a_ok = false;
            if (!more) v->rs.reset(ch);
            return;
        }
        if (pad_needed && run_need) v->rs.pad_to(run_need);
        UINT32 made = run_need ? v->rs.run(v->a.data(), n, step, &used) : 0;
        if (made < n) memset(v->a.data() + (size_t)made * ch, 0, (size_t)(n - made) * ch * sizeof(float));
        if (!more) v->rs.reset(ch);
        if (use_filt) run_filter(filt, v->fstate, v->a.data(), n, ch);
    });
    if (!v->dead) { v->played = more ? v->played + used : 0; v->publish_state(); }
    clear_busy(&dsp_busy);
    if (v->dead || quit) return;
    if (a_ok) mix_fx(v, n);
    if (!v->dead && !quit) voice_cb(v, [&](IXAudio2VoiceCallback *cb) { tt::AppCall app; cb->OnVoiceProcessingPassEnd(); });
}

static inline float clamp_sample(float s)
{
    return !(s >= -1.0f) ? (s < -1.0f ? -1.0f : 0.0f) : (s > 1.0f ? 1.0f : s);
}

static void clamp_to_master(float *master_out, UINT32 master_frames, UINT32 in_ch, const FloatBuf &buf, UINT32 m_och)
{
    size_t total = (size_t)master_frames * in_ch;
    if (m_och == in_ch && total <= buf.size()) {
        const float *src = buf.data();
        for (size_t i = 0; i < total; i++)
            master_out[i] = clamp_sample(src[i]);
        return;
    }
    for (UINT32 i = 0; i < master_frames; i++)
        for (UINT32 k = 0; k < in_ch; k++) {
            float s = k < m_och && (size_t)i * m_och + k < buf.size() ? buf[(size_t)i * m_och + k] : 0.0f;
            master_out[(size_t)i * in_ch + k] = clamp_sample(s);
        }
}

/* submix and mastering voices: their mixed input -> filter -> effects -> volume -> rate conversion -> sends/clamp */
void Engine::process_mix(Voice *v, float *master_out, UINT32 master_frames)
{
    v->walk &= (uint8_t)~Voice::TO_COME;
    UINT32 n = pass_frames(v->in_rate, pass), c = v->in_ch;
    FloatBuf *buf = &v->in;
    if (buf->size() < (size_t)n * c) {
        if (v->kind == MASTER && master_out) memset(master_out, 0, (size_t)master_frames * v->in_ch * sizeof(float));
        return;
    }
    bool use_filt = v->kind == SUBMIX && (v->flags & XAUDIO2_VOICE_USEFILTER);
    if (v->fx.empty()) {
        XAUDIO2_FILTER_PARAMETERS filt = v->now().filt;
        const Gain gain(v, c);
        UINT32 orate = v->kind == SUBMIX ? out_rate(v) : v->in_rate;
        UINT32 on = v->kind == SUBMIX && orate != v->in_rate ? pass_frames(orate, pass) : n;
        UINT32 m_och = v->kind == MASTER ? (v->out_ch ? v->out_ch : v->in_ch) : c;
        if (v->kind == SUBMIX) snapshot_sends(v);
        set_busy(&dsp_busy, v);
        callout([&]() {
            if (use_filt) run_filter(filt, v->fstate, buf->data(), n, c);
            apply_gain_unlocked(buf->data(), n, c, gain);
            if (v->kind == MASTER) {
                clamp_to_master(master_out, master_frames, v->in_ch, *buf, m_och);
            } else if (orate == v->in_rate) {
                mix_to_sends_unlocked(v, buf->data(), n, c);
            } else {
                size_t msz = 0;
                if (tt::checked_mul((size_t)on, (size_t)c, &msz) && v->mix_buf.resize(msz)) {
                    if (v->rs.ch != c) v->rs.reset(c);
                    v->rs.push(buf->data(), n);
                    UINT32 made = v->rs.run(v->mix_buf.data(), on, (double)v->in_rate / orate, nullptr);
                    if (made < on) memset(v->mix_buf.data() + (size_t)made * c, 0, (size_t)(on - made) * c * sizeof(float));
                    mix_to_sends_unlocked(v, v->mix_buf.data(), on, c);
                }
            }
        });
        clear_busy(&dsp_busy);
        return;
    }
    if (use_filt) {
        XAUDIO2_FILTER_PARAMETERS filt = v->now().filt;
        set_busy(&dsp_busy, v);
        callout([&]() { run_filter(filt, v->fstate, buf->data(), n, c); });
        clear_busy(&dsp_busy);
        if (v->dead || quit) return;
    }
    apply_fx(v, buf, n, &c);
    if (v->dead || quit) return;   /* destroyed by another thread while its effects ran */
    const Gain gain(v, c);
    UINT32 orate = v->kind == SUBMIX ? out_rate(v) : v->in_rate;
    UINT32 on = v->kind == SUBMIX && orate != v->in_rate ? pass_frames(orate, pass) : n;
    UINT32 m_och = v->kind == MASTER ? (v->out_ch ? v->out_ch : v->in_ch) : c;
    if (v->kind == SUBMIX) snapshot_sends(v);
    set_busy(&dsp_busy, v);
    callout([&]() {
        apply_gain_unlocked(buf->data(), n, c, gain);
        if (v->kind == MASTER) {
            clamp_to_master(master_out, master_frames, v->in_ch, *buf, m_och);
        } else if (orate == v->in_rate) {
            mix_to_sends_unlocked(v, buf->data(), n, c);
        } else {
            size_t msz = 0;
            if (tt::checked_mul((size_t)on, (size_t)c, &msz) && v->mix_buf.resize(msz)) {
                if (v->rs.ch != c) v->rs.reset(c);
                v->rs.push(buf->data(), n);
                UINT32 made = v->rs.run(v->mix_buf.data(), on, (double)v->in_rate / orate, nullptr);
                if (made < on) memset(v->mix_buf.data() + (size_t)made * c, 0, (size_t)(on - made) * c * sizeof(float));
                mix_to_sends_unlocked(v, v->mix_buf.data(), on, c);
            }
        }
    });
    clear_busy(&dsp_busy);
}

/* callbacks may create and destroy voices (destroyed ones stay allocated until the end: Engine::destroy),
 * register and unregister engine callbacks, or release the engine (quit); other threads may do the same
 * whenever application code or unlocked DSP runs (the lock is dropped there): everything is re-checked after it */
void Engine::process_pass(float *out, UINT32 frames)
{
    const UINT64 t0 = pass_tsc = __builtin_ia32_rdtsc();
    Voice *m = master;   /* a mastering voice made by a callback starts with the next pass (no input, no device buffer) */
    /* engine callbacks: from a copy, one unregistered during the pass is neither skipped nor called afterwards */
    auto engine_cbs = [this](bool start) {
        if (!tt::try_vec_grow(pass_cbs, cbs.size())) return;
        pass_cbs.assign(cbs.begin(), cbs.end());
        for (size_t i = 0; i < pass_cbs.size(); i++) {
            IXAudio2EngineCallback *cb = pass_cbs[i];
            if (quit) return;   /* released from a callback: the application may have freed the others */
            if (std::find(cbs.begin(), cbs.end(), cb) == cbs.end()) continue;
            set_busy(&cb_busy, cb);
            callout([&]() {
                if (!tt_probe_com_slots(cb, { start ? 0u : 1u }, false)) return;
                tt_program_call prog; tt::AppCall app; if (start) cb->OnProcessingPassStart(); else cb->OnProcessingPassEnd();
            });
            clear_busy(&cb_busy);
        }
    };
    engine_cbs(true);
    if (tt::try_vec_grow(order, voices.size())) order.assign(voices.begin(), voices.end());   /* voices created by callbacks start with the next pass */
    else order.clear();
    if (tt::try_vec_grow(subs, sorted_subs.size())) subs.assign(sorted_subs.begin(), sorted_subs.end());   /* submixes already kept in stage order */
    else subs.clear();
    for (Voice *v : order) {
        v->walk = Voice::TO_COME;
        if (v->kind != SOURCE && !v->dead) {
            size_t isz = 0;
            if (!tt::checked_mul((size_t)pass_frames(v->in_rate, pass), (size_t)v->in_ch, &isz) || !v->in.assign_zero(isz))
                v->in.shrink_len(0);
        }
    }
    for (size_t i = 0; i < order.size(); i++) {
        Voice *v = order[i];
        if (v->kind == SOURCE && !v->dead && !quit) process_source(v);
    }
    if (!quit) {   /* after the final Release no effect (XAPO) and no callback runs */
        for (size_t i = 0; i < subs.size(); i++) {
            Voice *v = subs[i];
            if (!v->dead && !quit) process_mix(v, nullptr, 0);
        }
        if (m && master == m && !m->dead && !quit) process_mix(m, out, frames);
        engine_cbs(false);
    }
    count_pass();
    UINT32 took = (UINT32)std::min<UINT64>(pass_tsc - t0, 0xFFFFFFFF);
    if (!pass_min || took < pass_min) pass_min = took;
    if (took > pass_max) pass_max = took;
    pass_tsc = 0;
    pass++;
}

/* the endpoint went away (unplugged, disabled): Windows' XAudio2 reports it once and stops; the
 * application recreates the mastering voice (or the engine). Until then nothing is processed. */
void Engine::device_lost()
{
    if (!master) return;
    master->lost = true;
    if (tt_audio_exiting()) return;
    tt_log("xaudio2: the audio device was invalidated; OnCriticalError\n");
    if (!tt::try_vec_grow(pass_cbs, cbs.size())) return;
    pass_cbs.assign(cbs.begin(), cbs.end());   /* callbacks (and other threads meanwhile) may unregister */
    for (size_t i = 0; i < pass_cbs.size(); i++) {
        IXAudio2EngineCallback *cb = pass_cbs[i];
        if (quit) break;   /* released meanwhile: the application may have freed the others */
        if (std::find(cbs.begin(), cbs.end(), cb) == cbs.end()) continue;
        set_busy(&cb_busy, cb);
        callout([&]() {
            if (!tt_probe_com_slots(cb, { 2u }, false)) return;
            tt_program_call prog; tt::AppCall app; cb->OnCriticalError(XAUDIO2_E_DEVICE_INVALIDATED);
        });
        clear_busy(&cb_busy);
    }
}

void Engine::run()
{
    tt_mmcss_scope mmcss("Audio");
    auto wait_multi = api<DWORD (WINAPI *)(DWORD, const HANDLE *, BOOL, DWORD)>("kernel32", "WaitForMultipleObjects");
    for (tt_own_thread own;;) {
        HANDLE hs[2] = { wake, dev_event };
        DWORD n = dev_event ? 2 : 1, ms = 50;
        {
            EngineHold l(lock);
            if (quit) return;
            if (!running || !master || !master->client || master->lost) ms = 0xFFFFFFFF;   /* until StartEngine or a mastering voice (wake) */
        }
        wait_multi(n, hs, FALSE, ms);
        EngineHold l(lock);
        if (quit) return;
        if (!running || !master || !master->client || master->lost) continue;
        in_pass = true;
        Voice *m = master;
        IAudioClient_ *client = m->client;
        IAudioRenderClient_ *render = m->render;
        UINT32 pad = 0;
        HRESULT hr = S_OK;
        set_busy(&dsp_busy, m);
        callout([&]() { hr = client->GetCurrentPadding(&pad); });
        clear_busy(&dsp_busy);
        if (quit || master != m || m->dead) { in_pass = false; drain_doomed(); if (quit) return; continue; }
        if (hr != S_OK) { if (hr == AUDCLNT_E_DEVICE_INVALIDATED_) device_lost(); in_pass = false; drain_doomed(); continue; }
        if (pad == 0 && pass) glitches++;
        for (;;) {
            if (quit || !running || master != m || m->dead || m->lost) break;
            UINT32 frames = pass_frames(m->in_rate, pass);
            if (m->bufsize - pad < frames) break;
            BYTE *p = nullptr;
            set_busy(&dsp_busy, m);
            callout([&]() { hr = render->GetBuffer(frames, &p); });
            clear_busy(&dsp_busy);
            if (hr != S_OK) { if (hr == AUDCLNT_E_DEVICE_INVALIDATED_ && master == m && !m->dead) device_lost(); break; }
            if (quit || master != m || m->dead) {
                set_busy(&dsp_busy, m);
                callout([&]() { render->ReleaseBuffer(0, 0); });
                clear_busy(&dsp_busy);
                break;
            }
            process_pass((float *)p, frames);
            if (master != m || m->dead || quit) break;   /* destroyed or replaced, or the engine released, from a callback */
            set_busy(&dsp_busy, m);
            callout([&]() { render->ReleaseBuffer(frames, 0); });
            clear_busy(&dsp_busy);
            pad += frames;
        }
        in_pass = false;
        drain_doomed();
    }
}

} // namespace tt_xa2
