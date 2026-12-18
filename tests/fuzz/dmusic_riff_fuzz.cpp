/* DirectMusic RIFF / SMF MIDI / Band / Sequence / Wave binary parsers (src/dmusic.cpp):
 * exercises DirectMusicSegmentObj::on_segment_loaded (MThd/MTrk MIDI + RIFF WAVE),
 * DirectMusicTrackObj::on_track_loaded (DMBT/DMBD Band & Seq evtl chunks),
 * DirectMusicSimpleObject::on_wave_load (RIFF WAVE fmt/data), and DmObjectCore::parse_descriptor. */
#define FUZZ_NO_EXPORTS
#define FUZZ_NO_COM
#include "fuzz_common.h"
#include "dmusic.cpp"
#include <stdlib.h>

namespace {
class MemDmStream final : public IStream_ {
    std::atomic<LONG> refs_{ 1 };
    const uint8_t *data_;
    size_t size_;
    size_t pos_ = 0;
public:
    MemDmStream(const uint8_t *d, size_t n) : data_(d), size_(n) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!ppv) return E_POINTER;
        if (guid_eq(riid, IID_IUnknown) || guid_eq(riid, IID_IStream_)) {
            AddRef(); *ppv = this; return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)refs_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override
    {
        LONG r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override
    {
        if (!pv && cb) return E_POINTER;
        size_t avail = pos_ < size_ ? size_ - pos_ : 0;
        size_t take = cb < avail ? cb : avail;
        if (take) memcpy(pv, data_ + pos_, take);
        pos_ += take;
        if (pcbRead) *pcbRead = (ULONG)take;
        return take < cb ? S_FALSE : S_OK;
    }
    HRESULT WINAPI Write(const void *, ULONG cb, ULONG *pcbWritten) override
    {
        if (pcbWritten) *pcbWritten = cb;
        return S_OK;
    }
    HRESULT WINAPI Seek(int64_t dlibMove, DWORD dwOrigin, uint64_t *plibNewPosition) override
    {
        int64_t base = dwOrigin == 0 ? 0 : dwOrigin == 1 ? (int64_t)pos_ : (int64_t)size_;
        int64_t np = base + dlibMove;
        if (np < 0) return E_INVALIDARG;
        pos_ = (size_t)np;
        if (plibNewPosition) *plibNewPosition = (uint64_t)pos_;
        return S_OK;
    }
    HRESULT WINAPI SetSize(uint64_t) override { return E_NOTIMPL; }
    HRESULT WINAPI CopyTo(IStream_ *, uint64_t, uint64_t *, uint64_t *) override { return E_NOTIMPL; }
    HRESULT WINAPI Commit(DWORD) override { return S_OK; }
    HRESULT WINAPI Revert() override { return E_NOTIMPL; }
    HRESULT WINAPI LockRegion(uint64_t, uint64_t, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI UnlockRegion(uint64_t, uint64_t, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI Stat(STATSTG_ *pstatstg, DWORD) override
    {
        if (!pstatstg) return E_POINTER;
        memset(pstatstg, 0, sizeof *pstatstg);
        pstatstg->cbSize = size_;
        return S_OK;
    }
    HRESULT WINAPI Clone(IStream_ **ppstm) override
    {
        if (!ppstm) return E_POINTER;
        auto *c = new (std::nothrow) MemDmStream(data_, size_);
        if (!c) return E_OUTOFMEMORY;
        c->pos_ = pos_;
        *ppstm = c;
        return S_OK;
    }
};
} // namespace

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    if (in.n > 65536) in.n = 65536;
    std::vector<uint8_t> buf(in.p, in.p + in.n);
    auto *stm = new (std::nothrow) MemDmStream(buf.data(), buf.size());
    if (!stm) return 0;

    switch (mode & 3) {
    case 0: {
        auto *seg = new (std::nothrow) DirectMusicSegmentObj(CLSID_DirectMusicSegment_);
        if (seg) {
            DMPersistStream *ps = nullptr;
            if (seg->QueryInterface(&IID_IPersistStream_, (void **)&ps) >= 0 && ps) {
                ps->Load(stm);
                ps->Release();
            }
            seg->Release();
        }
        break;
    }
    case 1: {
        DmTrackKind kind = (mode & 4) ? DmTrackKind::Band : DmTrackKind::Seq;
        auto *tr = new (std::nothrow) DirectMusicTrackObj(kind);
        if (tr) {
            DMPersistStream *ps = nullptr;
            if (tr->QueryInterface(&IID_IPersistStream_, (void **)&ps) >= 0 && ps) {
                ps->Load(stm);
                ps->Release();
            }
            tr->Release();
        }
        break;
    }
    case 2: {
        auto *wv = new (std::nothrow) DirectMusicSimpleObject(CLSID_DirectSoundWave_);
        if (wv) {
            DMPersistStream *ps = nullptr;
            if (wv->QueryInterface(&IID_IPersistStream_, (void **)&ps) >= 0 && ps) {
                ps->Load(stm);
                ps->Release();
            }
            DMUS_OBJECTDESC_ desc{};
            desc.dwSize = sizeof desc;
            stm->Seek(0, 0, nullptr);
            wv->ParseDescriptor(stm, &desc);
            wv->Release();
        }
        break;
    }
    default: {
        DmObjectCore core(CLSID_DirectMusicSegment_);
        DMUS_OBJECTDESC_ desc{};
        desc.dwSize = sizeof desc;
        core.parse_descriptor(stm, &desc);
        break;
    }
    }
    stm->Release();
    return 0;
}
