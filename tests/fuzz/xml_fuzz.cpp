/* XMLLite pull parser & writer (src/xmllite.cpp): IXmlReader over an in-memory ISequentialStream,
 * exercising auto/explicit codepage decoding (UTF-8, UTF-16LE, UTF-16BE, Latin-1), conformance levels,
 * DTD/entity handling, attributes, namespaces, value chunks, and IXmlWriter round-trip. */
#define FUZZ_NO_EXPORTS
#define FUZZ_NO_COM
#include "fuzz_common.h"
#include "xmllite.cpp"
#include <stdlib.h>

namespace {

class MemSeqStream final : public ISequentialStream_xl {
    LONG ref_ = 1;
    const uint8_t *data_;
    size_t size_;
    size_t pos_ = 0;
    size_t max_chunk_;
public:
    MemSeqStream(const uint8_t *d, size_t n, size_t chunk)
        : data_(d), size_(n), max_chunk_(chunk ? chunk : 65536) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!ppv) return E_INVALIDARG_;
        if (guid_eq_xl(riid, IID_IUnknown_xl) || guid_eq_xl(riid, IID_ISequentialStream_xl)) {
            *ppv = static_cast<ISequentialStream_xl *>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&ref_, 1, __ATOMIC_RELAXED); }
    ULONG WINAPI Release() override
    {
        ULONG r = (ULONG)__atomic_sub_fetch(&ref_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return r;
    }
    HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override
    {
        if (!pv && cb) return E_INVALIDARG_;
        size_t avail = pos_ < size_ ? size_ - pos_ : 0;
        size_t take = cb < avail ? cb : avail;
        if (take > max_chunk_) take = max_chunk_;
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
};

static volatile unsigned sink;
static void touch_w(const WCHAR *p, UINT len)
{
    if (!p) return;
    for (UINT i = 0; i < len; i++) sink += (unsigned)p[i];
}

} /* namespace */

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t flags = in.byte();
    std::vector<uint8_t> copy(in.p, in.p + in.n);

    static const UINT cps[] = { 0, 65001, 1200, 1201, 1252, 28591 };
    UINT cp = cps[flags % 6];
    size_t chunk = (flags & 0x40) ? 7 : 4096;   /* exercise small incremental stream reads too */

    IXmlReader_ *reader = nullptr;
    if (FAILED(tt_CreateXmlReader(&IID_IXmlReader_, (void **)&reader, nullptr)) || !reader)
        return 0;

    reader->SetProperty(XMLRPROP_ConformanceLevel, (LONG_PTR)((flags >> 3) % 3));
    reader->SetProperty(XMLRPROP_DtdProcessing, (flags & 0x80) ? XMLDTD_Parse : XMLDTD_Prohibit);
    reader->SetProperty(XMLRPROP_MaxElementDepth, 64);
    reader->SetProperty(XMLRPROP_MaxEntityExpansion, 128);

    auto *stm = new MemSeqStream(copy.data(), copy.size(), chunk);
    tt::IUnknown *input = nullptr;
    if (cp) {
        if (SUCCEEDED(tt_CreateXmlReaderInputWithEncodingCodePage(stm, nullptr, cp, (flags & 0x20) ? TRUE : FALSE, nullptr, &input)) && input) {
            reader->SetInput(input);
            input->Release();
        }
    } else {
        reader->SetInput(stm);
    }
    stm->Release();

    /* Also exercise XmlWriter round-trip via WriteNodeShallow on a dummy stream */
    IXmlWriter_ *writer = nullptr;
    auto *out_stm = new MemSeqStream(nullptr, 0, 0);
    if (SUCCEEDED(tt_CreateXmlWriter(&IID_IXmlWriter_, (void **)&writer, nullptr)) && writer)
        writer->SetOutput(out_stm);
    out_stm->Release();

    UINT nt = XMLNODE_None;
    for (int step = 0; step < 512 && reader->Read(&nt) == S_OK; step++) {
        const WCHAR *s = nullptr;
        UINT slen = 0;
        if (SUCCEEDED(reader->GetLocalName(&s, &slen))) touch_w(s, slen);
        if (SUCCEEDED(reader->GetQualifiedName(&s, &slen))) touch_w(s, slen);
        if (SUCCEEDED(reader->GetPrefix(&s, &slen))) touch_w(s, slen);
        if (SUCCEEDED(reader->GetNamespaceUri(&s, &slen))) touch_w(s, slen);
        if (step & 1) {
            if (SUCCEEDED(reader->GetValue(&s, &slen))) touch_w(s, slen);
        } else {
            WCHAR buf[32];
            UINT got = 0;
            for (int c = 0; c < 16 && reader->ReadValueChunk(buf, 32, &got) == S_OK && got; c++)
                touch_w(buf, got);
        }
        UINT ac = 0, depth = 0, line = 0, col = 0;
        reader->GetAttributeCount(&ac);
        reader->GetDepth(&depth);
        reader->GetLineNumber(&line);
        reader->GetLinePosition(&col);
        reader->IsEmptyElement();
        if (reader->MoveToFirstAttribute() == S_OK) {
            for (int a = 0; a < 64; a++) {
                if (SUCCEEDED(reader->GetLocalName(&s, &slen))) touch_w(s, slen);
                if (SUCCEEDED(reader->GetValue(&s, &slen))) touch_w(s, slen);
                if (reader->MoveToNextAttribute() != S_OK) break;
            }
            reader->MoveToElement();
        }
        if (writer && step < 64)
            writer->WriteNodeShallow(reader, FALSE);
    }

    if (writer) {
        writer->Flush();
        writer->Release();
    }
    reader->Release();
    return 0;
}
