/*
 * Media Foundation helpers without objects of their own (mfplat): attribute stores as blobs, wrapped
 * media types and partial-type comparison.
 */
#include "mf.h"
#include "mf_attr.h"
#include <vector>

using namespace tt_mfattr;

/* ================================================================== attribute blobs */

/* Windows' layout: a header ('IMFA', item count), one 32-byte item per attribute (key, type, then the
 * value or, for GUIDs, strings and blobs, size and offset of the data, which fills the blob from its end
 * backwards). IUnknown attributes are counted in the size but not written. */
namespace {
constexpr DWORD BLOB_MAGIC = 0x494d4641;
constexpr UINT BLOB_HEADER = 8, BLOB_ITEM = 32;

/* the data an item carries after its header (GUID, string with NUL, blob), 0 for the rest */
UINT item_data_size(IMFAttributes_ *a, const GUID &key, DWORD vt)
{
    UINT n = 0;
    switch (vt) {
    case T_GUID: return sizeof(GUID);
    case T_STRING: if (a->GetStringLength(key, &n) < 0) return 0; return (n + 1) * 2;
    case T_BLOB: if (a->GetBlobSize(key, &n) < 0) return 0; return n;
    }
    return 0;
}
}   /* namespace */

static HRESULT blob_size_locked(IMFAttributes_ *a, UINT *size)
{
    UINT count = 0;
    HRESULT hr = a->GetCount(&count);
    uint64_t total = BLOB_HEADER;   /* 64-bit: a huge store must not wrap the UINT size */
    for (UINT i = 0; i < count; i++) {
        GUID key; DWORD vt = 0;
        if ((hr = a->GetItemByIndex(i, &key, nullptr)) < 0) break;
        a->GetItemType(key, &vt);
        total += BLOB_ITEM + (uint64_t)item_data_size(a, key, vt);
    }
    if (hr >= 0 && total > 0xFFFFFFFFu) hr = (HRESULT)0x80070216;   /* INTSAFE_E_ARITHMETIC_OVERFLOW */
    *size = (UINT)total;
    return hr;
}

static WINAPI HRESULT tt_MFGetAttributesAsBlobSize(IMFAttributes_ *a, UINT *size)
{
    if (!a || !size) return E_POINTER;
    a->LockStore();
    HRESULT hr = blob_size_locked(a, size);
    a->UnlockStore();
    return hr;
}

static WINAPI HRESULT tt_MFGetAttributesAsBlob(IMFAttributes_ *a, BYTE *buf, UINT size)
{
    if (!a) return E_POINTER;
    a->LockStore();
    UINT need = 0, count = 0, written = 0;
    HRESULT hr = blob_size_locked(a, &need);
    if (hr >= 0 && need > size) hr = MF_E_BUFFERTOOSMALL;
    if (hr >= 0 && !buf) hr = E_POINTER;
    if (hr < 0) { a->UnlockStore(); return hr; }
    a->GetCount(&count);
    BYTE *item = buf + BLOB_HEADER;
    UINT tail = need;   /* data blocks grow down from the end of the blob */
    for (UINT i = 0; i < count; i++) {
        GUID key; PROPVARIANT pv;
        if ((hr = a->GetItemByIndex(i, &key, &pv)) < 0) break;
        ULONGLONG type = pv.vt;
        BYTE value[8] = {};
        const void *data = nullptr; UINT len = 0;
        switch (pv.vt) {
        case T_UINT32: memcpy(value, &pv.ulVal, 4); break;
        case T_UINT64: memcpy(value, &pv.uhVal, 8); break;
        case T_DOUBLE: memcpy(value, &pv.dblVal, 8); break;
        case T_GUID: data = pv.puuid; len = sizeof(GUID); break;
        case T_STRING: data = pv.pwszVal; len = (UINT)(tt_wcslen(pv.pwszVal) + 1) * 2; break;
        case T_BLOB: data = pv.blob.pBlobData; len = pv.blob.cbSize; break;
        default: prop_clear(&pv); continue;   /* IUnknown: not serialised */
        }
        if (data || pv.vt == T_BLOB) {
            /* a foreign store may disagree with the sizes counted above: never write below the items */
            if (len > tail || tail - len < (UINT)(item - buf) + BLOB_ITEM) { prop_clear(&pv); hr = MF_E_BUFFERTOOSMALL; break; }
            tail -= len;
            if (len) memcpy(buf + tail, data, len);
            memcpy(value, &len, 4); memcpy(value + 4, &tail, 4);
        }
        memcpy(item, &key, 16); memcpy(item + 16, &type, 8); memcpy(item + 24, value, 8);
        item += BLOB_ITEM;
        written++;
        prop_clear(&pv);
    }
    memcpy(buf, &BLOB_MAGIC, 4); memcpy(buf + 4, &written, 4);
    a->UnlockStore();
    return hr < 0 ? hr : S_OK;
}

static WINAPI HRESULT tt_MFInitAttributesFromBlob(IMFAttributes_ *dest, const BYTE *buf, UINT size)
{
    if (!dest || !buf) return E_POINTER;
    if (size < BLOB_HEADER) return E_INVALIDARG;
    DWORD magic, count;
    memcpy(&magic, buf, 4); memcpy(&count, buf + 4, 4);
    if (magic != BLOB_MAGIC) return E_UNEXPECTED_;
    IMFAttributes_ *tmp = nullptr;
    HRESULT hr = tt_mf_create_attributes(&tmp);
    if (hr < 0) return hr;
    const BYTE *item = buf + BLOB_HEADER;
    for (DWORD i = 0; i < count && hr >= 0; i++, item += BLOB_ITEM) {
        if ((size_t)(item - buf) + BLOB_ITEM > size) { hr = E_INVALIDARG; break; }
        GUID key; ULONGLONG type; UINT u32, len, off; ULONGLONG u64; double d;
        memcpy(&key, item, 16); memcpy(&type, item + 16, 8);
        memcpy(&u32, item + 24, 4); memcpy(&u64, item + 24, 8); memcpy(&d, item + 24, 8);
        len = u32; memcpy(&off, item + 28, 4);
        bool in_range = (ULONGLONG)off + len <= size;
        hr = E_UNEXPECTED_;
        switch (type) {
        case T_UINT32: hr = tmp->SetUINT32(key, u32); break;
        case T_UINT64: hr = tmp->SetUINT64(key, u64); break;
        case T_DOUBLE: hr = tmp->SetDouble(key, d); break;
        case T_GUID: if (len == sizeof(GUID) && in_range) { GUID g; memcpy(&g, buf + off, 16); hr = tmp->SetGUID(key, g); } break;
        case T_STRING:
            if (len >= 2 && !(len & 1) && in_range) {
                std::vector<WCHAR> s(len / 2 + 1, 0);
                memcpy(s.data(), buf + off, len);
                hr = tmp->SetString(key, s.data());
            }
            break;
        case T_BLOB:   /* an empty blob is legal and round-trips */
            if (!len) { static const BYTE none = 0; hr = tmp->SetBlob(key, &none, 0); }
            else if (in_range) hr = tmp->SetBlob(key, buf + off, len);
            break;
        }
    }
    if (hr >= 0) { dest->DeleteAllItems(); hr = tmp->CopyAllItems(dest); }
    tmp->Release();
    return hr;
}

/* ================================================================== wrapped media types */


static WINAPI HRESULT tt_MFWrapMediaType(IMFMediaType_ *orig, const GUID *major, const GUID *sub, IMFMediaType_ **out)
{
    if (!orig || !major || !sub || !out) return E_POINTER;
    UINT size = 0;
    HRESULT hr = tt_MFGetAttributesAsBlobSize(orig, &size);
    if (hr < 0) return hr;
    std::vector<BYTE> blob(size);
    if ((hr = tt_MFGetAttributesAsBlob(orig, blob.data(), size)) < 0) return hr;
    IMFMediaType_ *t = nullptr;
    if ((hr = tt_mf_create_media_type(&t)) < 0) return hr;
    if ((hr = t->SetGUID(MF_MT_MAJOR_TYPE, *major)) >= 0 && (hr = t->SetGUID(MF_MT_SUBTYPE, *sub)) >= 0)
        hr = t->SetBlob(MF_MT_WRAPPED_TYPE, blob.data(), size);
    if (hr < 0) { t->Release(); return hr; }
    *out = t;
    return S_OK;
}

static WINAPI HRESULT tt_MFUnwrapMediaType(IMFMediaType_ *wrapper, IMFMediaType_ **out)
{
    if (!wrapper || !out) return E_POINTER;
    BYTE *blob = nullptr; UINT size = 0;
    HRESULT hr = wrapper->GetAllocatedBlob(MF_MT_WRAPPED_TYPE, &blob, &size);
    if (hr < 0) return hr;
    IMFMediaType_ *t = nullptr;
    if ((hr = tt_mf_create_media_type(&t)) >= 0) {
        hr = tt_MFInitAttributesFromBlob(t, blob, size);
        if (hr < 0) t->Release(); else *out = t;
    }
    tt_heap_free(blob);
    return hr;
}

/* every item of the partial type is in the full one with the same value (MF_ATTRIBUTES_MATCH_OUR_ITEMS) */
static WINAPI BOOL tt_MFCompareFullToPartialMediaType(IMFMediaType_ *full, IMFMediaType_ *partial)
{
    if (!full || !partial) return FALSE;
    GUID major;
    BOOL eq = FALSE;
    if (partial->GetMajorType(&major) < 0) return FALSE;
    if (partial->Compare(full, 0 /* MF_ATTRIBUTES_MATCH_OUR_ITEMS */, &eq) < 0) return FALSE;
    return eq;
}

TT_EXPORTS("mfplat", mfplat_format,
    TT_X(MFGetAttributesAsBlobSize), TT_X(MFGetAttributesAsBlob), TT_X(MFInitAttributesFromBlob), TT_X(MFWrapMediaType),
    TT_X(MFUnwrapMediaType), TT_X(MFCompareFullToPartialMediaType))
