#pragma once
/* IStream::CopyTo to a clone or to a second stream on the same bytes: as if all n bytes were read before the first one is written
 * (Win11 26100). To the stream itself Windows' own streams do other things (their CopyTo has it); this is for those not recorded. */
#include "titania.h"
#include <algorithm>
#include <vector>

/* S: any declaration of IStream (LONG: HRESULT); rd and wr: null or writable, as the caller has checked. Both positions end up behind
 * their bytes (src == dst: read n, then written n); after an error they are where they were */
template <class S> LONG tt_copy_in_stream(S *src, S *dst, uint64_t n, uint64_t *rd, uint64_t *wr)
{
    uint64_t from = 0, to = 0, end = 0, done = 0;
    LONG hr;
    if (rd) *rd = 0;
    if (wr) *wr = 0;
    if ((hr = dst->Seek(0, 1 /* STREAM_SEEK_CUR */, &to)) < 0 || (hr = src->Seek(0, 1, &from)) < 0 ||
        (hr = src->Seek(0, 2 /* STREAM_SEEK_END */, &end)) < 0) return hr;
    const uint64_t old = to;
    n = std::min(n, end > from ? end - from : 0);
    if (src == dst) to = from + n;
    std::vector<uint8_t> buf((size_t)std::min<uint64_t>(n, 65536));
    while (done < n && hr >= 0) {
        ULONG k = (ULONG)std::min<uint64_t>(n - done, buf.size()), got = 0, put = 0;
        uint64_t at = to > from ? n - done - k : done;   /* the target lies behind the source: from the end */
        if ((hr = src->Seek((int64_t)(from + at), 0 /* STREAM_SEEK_SET */, nullptr)) < 0 || (hr = src->Read(buf.data(), k, &got)) < 0) break;
        if (got != k) { hr = (LONG)0x8003001E; break; }   /* STG_E_READFAULT: cut meanwhile */
        if ((hr = dst->Seek((int64_t)(to + at), 0, nullptr)) < 0 || (hr = dst->Write(buf.data(), k, &put)) < 0) break;
        if (put != k) { hr = (LONG)0x80030070; break; }   /* STG_E_MEDIUMFULL */
        done += k;
    }
    src->Seek((int64_t)(hr < 0 ? from : from + n), 0, nullptr);
    dst->Seek((int64_t)(hr < 0 ? old : to + n), 0, nullptr);
    if (rd) *rd = done;
    if (wr) *wr = done;
    return hr < 0 ? hr : 0;
}
