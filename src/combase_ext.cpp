/*
 * combase.dll extensions (the combase-only WinRT & COM internal APIs; shared COM APIs live in
 * ole32 and are surfaced through combase.dll automatically by loader.cpp):
 *  - WinRT string buffers & manipulation (WindowsPreallocateStringBuffer, WindowsPromoteStringBuffer,
 *    WindowsDeleteStringBuffer, WindowsSubstring, WindowsSubstringWithSpecifiedLength,
 *    WindowsTrimStringStart, WindowsTrimStringEnd)
 *  - HSTRING user marshaling (HSTRING_UserSize, HSTRING_UserMarshal, HSTRING_UserUnmarshal, HSTRING_UserFree)
 *  - WinRT error reporting & activation (RoGetErrorReportingFlags, RoSetErrorReportingFlags,
 *    RoReportUnhandledError, RoFailFastWithErrorContext, RoFailFastWithErrorContextInternal2,
 *    RoGetServerActivatableClasses)
 *  - COM proxy decoding, error info forwarding, TLS/process helpers, standard marshal, and internal IROT
 *    (CoDecodeProxy, CoCreateErrorInfo, CoGetErrorInfo, CoSetErrorInfo, CleanupTlsOleState,
 *    InternalTlsAllocData, InternalIsProcessInitialized, InternalCoStdMarshalObject, InternalIrot*)
 */
#include "titania.h"
#include "winrt.h"
#include "com.h"
#include "orpc.h"
#include "ndr.h"
#include <pthread.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <string>
#include <unordered_map>
#include <vector>

long tt_com_apartment(void); /* misc.cpp */

namespace {

template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

/* Must match src/session.cpp's hstr layout identically */
struct hstr_ {
    uint32_t flags;
    uint32_t len;
    uint32_t reserved[2];
    const WCHAR *buf;
    int refs;
};
static_assert(offsetof(hstr_, buf) == 16 && offsetof(hstr_, refs) == (TT_64 ? 24 : 20), "HSTRING layout");
constexpr uint32_t HSTR_FLAG_REF = 1u;
constexpr uint32_t HSTR_FLAG_BUFFER = 0x80000000u;

constexpr HRESULT E_BOUNDS_ = (HRESULT)0x8000000B;
constexpr HRESULT MK_E_UNAVAILABLE_ = (HRESULT)0x800401E3;
constexpr DWORD WDT_INPROC_CALL_ = 0x48746457u;
constexpr DWORD WDT_REMOTE_CALL_ = 0x52746457u;

struct ServerInformation_ {
    DWORD dwServerPid;
    DWORD dwServerTid;
    uint64_t ui64ServerAddress;
};
static_assert(sizeof(ServerInformation_) == 16 && offsetof(ServerInformation_, ui64ServerAddress) == 8);

struct FILETIME_ { DWORD dwLowDateTime, dwHighDateTime; };

/* IROT RPC wire structures (irot.idl) */
struct MonikerComparisonData_ {
    ULONG ulCntData;
    BYTE abData[1];
};
struct InterfaceData_ {
    ULONG ulCntData;
    BYTE abData[1];
};
struct InterfaceList_ {
    ULONG size;
    InterfaceData_ *interfaces[1];
};

struct IrotEntry {
    DWORD cookie;
    std::vector<BYTE> key;
    std::vector<BYTE> object;
    std::vector<BYTE> moniker;
    FILETIME_ time;
    DWORD flags;
};

pthread_mutex_t g_irot_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<IrotEntry> g_irot_entries;
DWORD g_irot_next_cookie = 1;

uint32_t g_ro_error_flags = 0x4u; /* RO_ERROR_REPORTING_USESETERRORINFO */

InterfaceData_ *alloc_iface_data(const std::vector<BYTE> &v)
{
    size_t sz = sizeof(ULONG) + (v.empty() ? 1 : v.size());
    InterfaceData_ *d = (InterfaceData_ *)api<void *(WINAPI *)(SIZE_T)>("ole32", "CoTaskMemAlloc")(sz);
    if (!d) return nullptr;
    d->ulCntData = (ULONG)v.size();
    if (!v.empty()) memcpy(d->abData, v.data(), v.size());
    return d;
}

void raise_rpc(DWORD st)
{
    api<void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *)>("kernel32", "RaiseException")(st, 0, 0, nullptr);
}

inline unsigned char *um_align(unsigned char *p, ULONG mask) { return (unsigned char *)(((uintptr_t)p + mask) & ~(uintptr_t)mask); }
inline ULONG um_align_sz(ULONG sz, ULONG mask) { return (sz + mask) & ~mask; }
inline DWORD um_ctx(const ULONG *flags) { return flags ? (*flags & 0xFFu) : 0; }
template <class T> void um_put(unsigned char *&p, T v) { memcpy(p, &v, sizeof v); p += sizeof v; }
template <class T> T um_get(unsigned char *&p) { T v{}; memcpy(&v, p, sizeof v); p += sizeof v; return v; }

} // namespace

/* ================================================================== CoDecodeProxy */

static WINAPI HRESULT tt_CoDecodeProxy(DWORD client_pid, uint64_t proxy_addr, ServerInformation_ *info)
{
    if (!info || !proxy_addr) return E_INVALIDARG;
    memset(info, 0, sizeof *info);
    DWORD cur_pid = api<DWORD (WINAPI *)(void)>("kernel32", "GetCurrentProcessId")();
    if (client_pid && client_pid != cur_pid) return E_INVALIDARG;
    tt::IUnknown *u = (tt::IUnknown *)(uintptr_t)proxy_addr;
    DWORD pid = 0;
    uint64_t oid = 0;
    if (!orpc::is_proxy(u, &pid, &oid)) return E_INVALIDARG;
    info->dwServerPid = pid;
    info->dwServerTid = 0;
    info->ui64ServerAddress = oid;
    return S_OK;
}

/* ================================================================== HSTRING User Marshaling */

static WINAPI ULONG tt_HSTRING_UserSize(ULONG *flags, ULONG start, HSTRING *ph)
{
    ULONG sz = um_align_sz(start, 3) + 4; /* context tag */
    if (um_ctx(flags) == 3 /* MSHCTX_INPROC */) {
        sz = um_align_sz(sz, 7) + 8;
        return sz;
    }
    uint32_t len = 0;
    if (ph && *ph) api<const WCHAR *(WINAPI *)(HSTRING, uint32_t *)>("combase", "WindowsGetStringRawBuffer")(*ph, &len);
    sz += 4 + len * 2;
    return sz;
}

static WINAPI unsigned char *tt_HSTRING_UserMarshal(ULONG *flags, unsigned char *buf, HSTRING *ph)
{
    buf = um_align(buf, 3);
    HSTRING h = ph ? *ph : nullptr;
    if (um_ctx(flags) == 3 /* MSHCTX_INPROC */) {
        um_put<DWORD>(buf, WDT_INPROC_CALL_);
        buf = um_align(buf, 7);
        HSTRING dup = nullptr;
        if (h) api<HRESULT (WINAPI *)(HSTRING, HSTRING *)>("combase", "WindowsDuplicateString")(h, &dup);
        uint64_t raw = (uint64_t)(uintptr_t)dup;
        um_put<uint64_t>(buf, raw);
        return buf;
    }
    um_put<DWORD>(buf, WDT_REMOTE_CALL_);
    uint32_t len = 0;
    const WCHAR *s = h ? api<const WCHAR *(WINAPI *)(HSTRING, uint32_t *)>("combase", "WindowsGetStringRawBuffer")(h, &len) : nullptr;
    um_put<DWORD>(buf, len);
    if (len && s) {
        memcpy(buf, s, (size_t)len * 2);
        buf += (size_t)len * 2;
    }
    return buf;
}

static WINAPI unsigned char *tt_HSTRING_UserUnmarshal(ULONG *flags, unsigned char *buf, HSTRING *ph)
{
    (void)flags;
    buf = um_align(buf, 3);
    DWORD tag = um_get<DWORD>(buf);
    if (tag == WDT_INPROC_CALL_) {
        buf = um_align(buf, 7);
        uint64_t raw = um_get<uint64_t>(buf);
        if (ph) {
            if (*ph) api<HRESULT (WINAPI *)(HSTRING)>("combase", "WindowsDeleteString")(*ph);
            *ph = (HSTRING)(uintptr_t)raw;
        }
        return buf;
    }
    if (tag != WDT_REMOTE_CALL_) { raise_rpc(ndr::RPC_S_INVALID_TAG); return buf; }
    DWORD len = um_get<DWORD>(buf);
    if (len > (16u << 20)) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return buf; }
    HSTRING out = nullptr;
    if (len) {
        HRESULT hr = api<HRESULT (WINAPI *)(const WCHAR *, uint32_t, HSTRING *)>("combase", "WindowsCreateString")((const WCHAR *)buf, len, &out);
        if (hr < 0) { raise_rpc(ndr::RPC_S_OUT_OF_MEMORY); return buf; }
        buf += (size_t)len * 2;
    }
    if (ph) {
        if (*ph) api<HRESULT (WINAPI *)(HSTRING)>("combase", "WindowsDeleteString")(*ph);
        *ph = out;
    } else if (out) {
        api<HRESULT (WINAPI *)(HSTRING)>("combase", "WindowsDeleteString")(out);
    }
    return buf;
}

static WINAPI void tt_HSTRING_UserFree(ULONG *flags, HSTRING *ph)
{
    (void)flags;
    if (ph && *ph) {
        api<HRESULT (WINAPI *)(HSTRING)>("combase", "WindowsDeleteString")(*ph);
        *ph = nullptr;
    }
}

/* ================================================================== WinRT String Buffers & Operations */

static WINAPI HRESULT tt_WindowsPreallocateStringBuffer(uint32_t length, WCHAR **char_buf, void **buf_handle)
{
    if (!char_buf || !buf_handle) return E_POINTER;
    *char_buf = nullptr;
    *buf_handle = nullptr;
    if (length > 0x7FFFFFF0u / sizeof(WCHAR)) return E_OUTOFMEMORY;
    hstr_ *h = (hstr_ *)tt_heap_alloc(offsetof(hstr_, refs) + sizeof(int) + ((size_t)length + 1) * sizeof(WCHAR), false);
    if (!h) return E_OUTOFMEMORY;
    WCHAR *d = (WCHAR *)((char *)h + offsetof(hstr_, refs) + sizeof(int));
    memset(d, 0, ((size_t)length + 1) * sizeof(WCHAR));
    h->flags = HSTR_FLAG_BUFFER;
    h->len = length;
    h->reserved[0] = h->reserved[1] = 0;
    h->buf = d;
    h->refs = 1;
    *char_buf = d;
    *buf_handle = h;
    return S_OK;
}

static WINAPI HRESULT tt_WindowsPromoteStringBuffer(void *buf_handle, HSTRING *out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!buf_handle) return S_OK;
    hstr_ *h = (hstr_ *)buf_handle;
    if (h->flags != HSTR_FLAG_BUFFER) return E_INVALIDARG;
    WCHAR *d = (WCHAR *)((char *)h + offsetof(hstr_, refs) + sizeof(int));
    if (h->len == 0) {
        h->flags = 0;
        tt_heap_free(h);
        *out = nullptr;
        return S_OK;
    }
    d[h->len] = 0;
    h->flags = 0;
    h->refs = 1;
    *out = (HSTRING)h;
    return S_OK;
}

static WINAPI HRESULT tt_WindowsDeleteStringBuffer(void *buf_handle)
{
    if (!buf_handle) return S_OK;
    hstr_ *h = (hstr_ *)buf_handle;
    if (h->flags != HSTR_FLAG_BUFFER) return E_INVALIDARG;
    h->flags = 0;
    tt_heap_free(h);
    return S_OK;
}

static WINAPI HRESULT tt_WindowsSubstring(HSTRING s, uint32_t start, HSTRING *out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    uint32_t len = 0;
    const WCHAR *p = s ? api<const WCHAR *(WINAPI *)(HSTRING, uint32_t *)>("combase", "WindowsGetStringRawBuffer")(s, &len) : nullptr;
    if (start > len) return E_BOUNDS_;
    if (start == len) return S_OK;
    return api<HRESULT (WINAPI *)(const WCHAR *, uint32_t, HSTRING *)>("combase", "WindowsCreateString")(p + start, len - start, out);
}

static WINAPI HRESULT tt_WindowsSubstringWithSpecifiedLength(HSTRING s, uint32_t start, uint32_t sub_len, HSTRING *out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    uint32_t len = 0;
    const WCHAR *p = s ? api<const WCHAR *(WINAPI *)(HSTRING, uint32_t *)>("combase", "WindowsGetStringRawBuffer")(s, &len) : nullptr;
    if (start > len || sub_len > len - start) return E_BOUNDS_;
    if (!sub_len) return S_OK;
    return api<HRESULT (WINAPI *)(const WCHAR *, uint32_t, HSTRING *)>("combase", "WindowsCreateString")(p + start, sub_len, out);
}

static WINAPI HRESULT tt_WindowsTrimStringStart(HSTRING s, HSTRING trim, HSTRING *out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    uint32_t slen = 0, tlen = 0;
    const WCHAR *sp = s ? api<const WCHAR *(WINAPI *)(HSTRING, uint32_t *)>("combase", "WindowsGetStringRawBuffer")(s, &slen) : nullptr;
    const WCHAR *tp = trim ? api<const WCHAR *(WINAPI *)(HSTRING, uint32_t *)>("combase", "WindowsGetStringRawBuffer")(trim, &tlen) : nullptr;
    if (!tlen) return E_INVALIDARG;
    if (!slen) return S_OK;
    uint32_t pos = 0;
    while (pos + tlen <= slen && memcmp(sp + pos, tp, (size_t)tlen * sizeof(WCHAR)) == 0) pos += tlen;
    if (pos == slen) return S_OK;
    return api<HRESULT (WINAPI *)(const WCHAR *, uint32_t, HSTRING *)>("combase", "WindowsCreateString")(sp + pos, slen - pos, out);
}

static WINAPI HRESULT tt_WindowsTrimStringEnd(HSTRING s, HSTRING trim, HSTRING *out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    uint32_t slen = 0, tlen = 0;
    const WCHAR *sp = s ? api<const WCHAR *(WINAPI *)(HSTRING, uint32_t *)>("combase", "WindowsGetStringRawBuffer")(s, &slen) : nullptr;
    const WCHAR *tp = trim ? api<const WCHAR *(WINAPI *)(HSTRING, uint32_t *)>("combase", "WindowsGetStringRawBuffer")(trim, &tlen) : nullptr;
    if (!tlen) return E_INVALIDARG;
    if (!slen) return S_OK;
    uint32_t end = slen;
    while (end >= tlen && memcmp(sp + end - tlen, tp, (size_t)tlen * sizeof(WCHAR)) == 0) end -= tlen;
    if (!end) return S_OK;
    return api<HRESULT (WINAPI *)(const WCHAR *, uint32_t, HSTRING *)>("combase", "WindowsCreateString")(sp, end, out);
}

/* ================================================================== WinRT Error & Activation */

static WINAPI HRESULT tt_RoGetErrorReportingFlags(uint32_t *flags)
{
    if (!flags) return E_POINTER;
    *flags = __atomic_load_n(&g_ro_error_flags, __ATOMIC_ACQUIRE);
    return S_OK;
}
static WINAPI HRESULT tt_RoSetErrorReportingFlags(uint32_t flags)
{
    if (flags & ~0xFu) return E_INVALIDARG;
    __atomic_store_n(&g_ro_error_flags, flags, __ATOMIC_RELEASE);
    return S_OK;
}
static WINAPI HRESULT tt_RoReportUnhandledError(tt::IUnknown *err_info)
{
    if (!err_info) return E_INVALIDARG;
    return S_OK;
}
static WINAPI void tt_RoFailFastWithErrorContext(HRESULT hr)
{
    (void)hr;
    api<void (WINAPI *)(void *, void *, DWORD)>("kernel32", "RaiseFailFastException")(nullptr, nullptr, 0);
}
static WINAPI void tt_RoFailFastWithErrorContextInternal2(HRESULT hr, ULONG count, void *info)
{
    (void)hr; (void)count; (void)info;
    api<void (WINAPI *)(void *, void *, DWORD)>("kernel32", "RaiseFailFastException")(nullptr, nullptr, 0);
}
static WINAPI HRESULT tt_RoGetServerActivatableClasses(HSTRING server_name, HSTRING **classes, DWORD *count)
{
    if (!classes || !count) return E_POINTER;
    *classes = nullptr;
    *count = 0;
    if (!server_name) return E_INVALIDARG;
    return S_OK;
}

/* ================================================================== ErrorInfo Forwarding & TLS / Process Internals */

static WINAPI HRESULT tt_CoCreateErrorInfo(void **out)
{
    return api<HRESULT (WINAPI *)(void **)>("oleaut32", "CreateErrorInfo")(out);
}
static WINAPI HRESULT tt_CoGetErrorInfo(ULONG reserved, void **out)
{
    return api<HRESULT (WINAPI *)(ULONG, void **)>("oleaut32", "GetErrorInfo")(reserved, out);
}
static WINAPI HRESULT tt_CoSetErrorInfo(ULONG reserved, void *err)
{
    return api<HRESULT (WINAPI *)(ULONG, void *)>("oleaut32", "SetErrorInfo")(reserved, err);
}

static WINAPI BOOL tt_InternalIsProcessInitialized(void)
{
    return tt_com_apartment() >= 0 ? TRUE : FALSE;
}

struct OleTlsMin_ {
    void *pvThreadBase;
    void *pSmAllocator;
    DWORD dwApartmentID;
    DWORD dwFlags;
    LONG TlsMapIndex;
    void **ppTlsSlot;
    DWORD cComInits;
};
static WINAPI HRESULT tt_InternalTlsAllocData(void **data)
{
    if (!data) return E_POINTER;
    void *cur = TEB_FIELD(void *, TEB_ReservedForOle);
    if (cur) { *data = cur; return S_OK; }
    OleTlsMin_ *p = (OleTlsMin_ *)calloc(1, 256);
    if (!p) { *data = nullptr; return E_OUTOFMEMORY; }
    p->dwApartmentID = (DWORD)syscall(SYS_gettid);
    TEB_FIELD(void *, TEB_ReservedForOle) = p;
    *data = p;
    return S_OK;
}
static WINAPI void tt_CleanupTlsOleState(void *tls)
{
    if (!tls) return;
    void *cur = TEB_FIELD(void *, TEB_ReservedForOle);
    if (cur == tls) TEB_FIELD(void *, TEB_ReservedForOle) = nullptr;
    free(tls);
}

static WINAPI HRESULT tt_InternalCoStdMarshalObject(const GUID *riid, DWORD dest_ctx, void *dest_data, void **out)
{
    if (!riid || !out) return E_INVALIDARG;
    return api<HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, void *, DWORD, void **)>("ole32", "CoGetStandardMarshal")(
        riid, nullptr, dest_ctx, dest_data, 0, out);
}

/* ================================================================== InternalIrot* */

static WINAPI HRESULT tt_InternalIrotRegister(const MonikerComparisonData_ *mk_data, const InterfaceData_ *obj,
                                              const InterfaceData_ *mk, const FILETIME_ *ft, DWORD flags,
                                              DWORD *cookie, void **ctxt_handle)
{
    if (!mk_data || !obj || !mk || !cookie) return E_INVALIDARG;
    if (mk_data->ulCntData > (4u << 20) || obj->ulCntData > (4u << 20) || mk->ulCntData > (4u << 20))
        return E_INVALIDARG;
    IrotEntry e{};
    e.key.assign(mk_data->abData, mk_data->abData + mk_data->ulCntData);
    e.object.assign(obj->abData, obj->abData + obj->ulCntData);
    e.moniker.assign(mk->abData, mk->abData + mk->ulCntData);
    if (ft) e.time = *ft;
    else api<void (WINAPI *)(FILETIME_ *)>("kernel32", "GetSystemTimeAsFileTime")(&e.time);
    e.flags = flags;
    bool dup = false;
    {
        tt::ScopedLock l(g_irot_lock);
        for (const auto &ex : g_irot_entries) if (ex.key == e.key) { dup = true; break; }
        e.cookie = g_irot_next_cookie++;
        if (!e.cookie) e.cookie = g_irot_next_cookie++;
        *cookie = e.cookie;
        g_irot_entries.push_back(std::move(e));
    }
    if (ctxt_handle) *ctxt_handle = (void *)(uintptr_t)*cookie;
    return dup ? (HRESULT)0x000401E7 /* MK_S_MONIKERALREADYREGISTERED */ : S_OK;
}

static WINAPI HRESULT tt_InternalIrotRevoke(DWORD cookie, void **ctxt_handle, InterfaceData_ **obj, InterfaceData_ **mk)
{
    if (obj) *obj = nullptr;
    if (mk) *mk = nullptr;
    if (ctxt_handle) *ctxt_handle = nullptr;
    IrotEntry found{};
    bool ok = false;
    {
        tt::ScopedLock l(g_irot_lock);
        for (size_t i = 0; i < g_irot_entries.size(); i++) {
            if (g_irot_entries[i].cookie == cookie) {
                found = std::move(g_irot_entries[i]);
                g_irot_entries.erase(g_irot_entries.begin() + (long)i);
                ok = true;
                break;
            }
        }
    }
    if (!ok) return E_INVALIDARG;
    if (obj) *obj = alloc_iface_data(found.object);
    if (mk) *mk = alloc_iface_data(found.moniker);
    return S_OK;
}

static WINAPI HRESULT tt_InternalIrotIsRunning(const MonikerComparisonData_ *mk_data)
{
    if (!mk_data || mk_data->ulCntData > (4u << 20)) return E_INVALIDARG;
    tt::ScopedLock l(g_irot_lock);
    for (const auto &e : g_irot_entries) {
        if (e.key.size() == mk_data->ulCntData && (e.key.empty() || memcmp(e.key.data(), mk_data->abData, e.key.size()) == 0))
            return S_OK;
    }
    return S_FALSE;
}

static WINAPI HRESULT tt_InternalIrotGetObject(const MonikerComparisonData_ *mk_data, InterfaceData_ **obj, DWORD *cookie)
{
    if (!mk_data || !obj) return E_INVALIDARG;
    *obj = nullptr;
    if (cookie) *cookie = 0;
    if (mk_data->ulCntData > (4u << 20)) return E_INVALIDARG;
    std::vector<BYTE> data;
    DWORD ck = 0;
    bool ok = false;
    {
        tt::ScopedLock l(g_irot_lock);
        for (const auto &e : g_irot_entries) {
            if (e.key.size() == mk_data->ulCntData && (e.key.empty() || memcmp(e.key.data(), mk_data->abData, e.key.size()) == 0)) {
                data = e.object;
                ck = e.cookie;
                ok = true;
                break;
            }
        }
    }
    if (!ok) return MK_E_UNAVAILABLE_;
    *obj = alloc_iface_data(data);
    if (!*obj) return E_OUTOFMEMORY;
    if (cookie) *cookie = ck;
    return S_OK;
}

static WINAPI HRESULT tt_InternalIrotNoteChangeTime(DWORD cookie, const FILETIME_ *ft)
{
    if (!ft) return E_INVALIDARG;
    tt::ScopedLock l(g_irot_lock);
    for (auto &e : g_irot_entries) {
        if (e.cookie == cookie) { e.time = *ft; return S_OK; }
    }
    return E_INVALIDARG;
}

static WINAPI HRESULT tt_InternalIrotGetTimeOfLastChange(const MonikerComparisonData_ *mk_data, FILETIME_ *ft)
{
    if (!mk_data || !ft || mk_data->ulCntData > (4u << 20)) return E_INVALIDARG;
    tt::ScopedLock l(g_irot_lock);
    for (const auto &e : g_irot_entries) {
        if (e.key.size() == mk_data->ulCntData && (e.key.empty() || memcmp(e.key.data(), mk_data->abData, e.key.size()) == 0)) {
            *ft = e.time;
            return S_OK;
        }
    }
    return MK_E_UNAVAILABLE_;
}

static WINAPI HRESULT tt_InternalIrotEnumRunning(InterfaceList_ **list_out)
{
    if (!list_out) return E_POINTER;
    *list_out = nullptr;
    std::vector<std::vector<BYTE>> mks;
    {
        tt::ScopedLock l(g_irot_lock);
        for (const auto &e : g_irot_entries) mks.push_back(e.moniker);
    }
    size_t sz = sizeof(ULONG) + (mks.empty() ? 1 : mks.size()) * sizeof(InterfaceData_ *);
    InterfaceList_ *lst = (InterfaceList_ *)api<void *(WINAPI *)(SIZE_T)>("ole32", "CoTaskMemAlloc")(sz);
    if (!lst) return E_OUTOFMEMORY;
    lst->size = (ULONG)mks.size();
    for (size_t i = 0; i < mks.size(); i++) lst->interfaces[i] = alloc_iface_data(mks[i]);
    *list_out = lst;
    return S_OK;
}

TT_EXPORTS("combase", combase_ext,
    TT_X(CoDecodeProxy),
    TT_X(HSTRING_UserSize), TT_X(HSTRING_UserMarshal), TT_X(HSTRING_UserUnmarshal), TT_X(HSTRING_UserFree),
    TT_X(WindowsPreallocateStringBuffer), TT_X(WindowsPromoteStringBuffer), TT_X(WindowsDeleteStringBuffer),
    TT_X(WindowsSubstring), TT_X(WindowsSubstringWithSpecifiedLength),
    TT_X(WindowsTrimStringStart), TT_X(WindowsTrimStringEnd),
    TT_X(RoGetErrorReportingFlags), TT_X(RoSetErrorReportingFlags),
    TT_X(RoReportUnhandledError), TT_X(RoFailFastWithErrorContext), TT_X(RoFailFastWithErrorContextInternal2),
    TT_X(RoGetServerActivatableClasses),
    TT_X(CoCreateErrorInfo), TT_X(CoGetErrorInfo), TT_X(CoSetErrorInfo),
    TT_X(InternalIsProcessInitialized), TT_X(InternalTlsAllocData), TT_X(CleanupTlsOleState),
    TT_X(InternalCoStdMarshalObject),
    TT_X(InternalIrotRegister), TT_X(InternalIrotRevoke), TT_X(InternalIrotIsRunning),
    TT_X(InternalIrotGetObject), TT_X(InternalIrotNoteChangeTime),
    TT_X(InternalIrotGetTimeOfLastChange), TT_X(InternalIrotEnumRunning))
