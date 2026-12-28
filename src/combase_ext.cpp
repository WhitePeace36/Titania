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
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/win_id.h"
#include "winrt.h"
#include "com.h"
#include "com_server.h"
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
void *tt_ole_tls_alloc(void); /* misc.cpp */
void tt_ole_tls_cleanup(void *tls); /* misc.cpp */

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
constexpr uint32_t HSTRING_MAX_CHARS_ = 0x7FFFFFF0u / sizeof(WCHAR);

bool probe_hstring_valid(HSTRING h, bool need_ref_write, const WCHAR **buf_out = nullptr, uint32_t *len_out = nullptr)
{
    if (buf_out) *buf_out = nullptr;
    if (len_out) *len_out = 0;
    if (!h) return true;
    NTSTATUS st = 0;
    hstr_ hdr{};
    if (!tt_probe_read_range(h, offsetof(hstr_, refs), &st)) return false;
    memcpy(&hdr, h, offsetof(hstr_, refs));
    if (hdr.len > HSTRING_MAX_CHARS_) return false;
    if (hdr.len && (!hdr.buf || !tt_probe_read_range(hdr.buf, (size_t)hdr.len * sizeof(WCHAR), &st))) return false;
    if (need_ref_write && !(hdr.flags & HSTR_FLAG_REF)) {
        if (!tt_probe_write_range((char *)h + offsetof(hstr_, refs), sizeof(int), &st)) return false;
    }
    if (buf_out) *buf_out = hdr.buf;
    if (len_out) *len_out = hdr.len;
    return true;
}

bool probe_flags_ctx(const ULONG *flags, DWORD *ctx_out)
{
    *ctx_out = 0;
    if (!flags) return true;
    NTSTATUS st = 0;
    ULONG v = 0;
    if (!tt_probe_read_val(flags, &v, &st)) return false;
    *ctx_out = v & 0xFFFFu;
    return true;
}

constexpr HRESULT E_BOUNDS_ = (HRESULT)0x8000000B;
constexpr HRESULT MK_E_UNAVAILABLE_ = (HRESULT)0x800401E3;
constexpr DWORD WDT_INPROC_CALL_ = 0x48746457u;
constexpr DWORD WDT_INPROC64_CALL_ = 0x50746457u;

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

uint32_t g_ro_error_flags = 0x4u; /* RO_ERROR_REPORTING_USESETERRORINFO */

void raise_rpc(DWORD st)
{
    api<void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *)>("kernel32", "RaiseException")(st, 0, 0, nullptr);
}

inline unsigned char *um_align(unsigned char *p, ULONG mask) { return (unsigned char *)(((uintptr_t)p + mask) & ~(uintptr_t)mask); }
inline ULONG align_len_checked(ULONG n, ULONG a, DWORD *err)
{
    if (*err) return n;
    if (n > 0xFFFFFFFFu - a) { *err = ndr::RPC_S_INVALID_BOUND; return n; }
    return (n + a) & ~a;
}
inline ULONG add_len_checked(ULONG n, uint64_t add, DWORD *err)
{
    if (*err) return n;
    if (add > 0xFFFFFFFFull - n) { *err = ndr::RPC_S_INVALID_BOUND; return n; }
    return n + (ULONG)add;
}
template <class T> void um_put(unsigned char *&p, T v) { memcpy(p, &v, sizeof v); p += sizeof v; }

struct Wire {
    unsigned char *p;
    unsigned char *end;
    DWORD err = 0;
    bool fail(DWORD code) { if (!err) err = code; return false; }
    bool align(ULONG a)
    {
        if (!p) return fail(ndr::RPC_X_BAD_STUB_DATA);
        uintptr_t cur = (uintptr_t)p;
        uintptr_t next = (cur + a) & ~(uintptr_t)a;
        if (next < cur || (end && (unsigned char *)next > end)) return fail(ndr::RPC_X_BAD_STUB_DATA);
        p = (unsigned char *)next;
        return true;
    }
    bool need(size_t n)
    {
        if (!p) return fail(ndr::RPC_X_BAD_STUB_DATA);
        if (end) {
            if (p > end || (size_t)(end - p) < n) return fail(ndr::RPC_X_BAD_STUB_DATA);
        } else if (n > (~(uintptr_t)0) - (uintptr_t)p) {
            return fail(ndr::RPC_X_BAD_STUB_DATA);
        }
        NTSTATUS st = 0;
        if (n && !tt_probe_read_range(p, n, &st)) return fail(ndr::RPC_X_BAD_STUB_DATA);
        return true;
    }
    template <class T> bool get(T &v)
    {
        if (!need(sizeof v)) return false;
        memcpy(&v, p, sizeof v);
        p += sizeof v;
        return true;
    }
};
bool read_user_marshal_cb(const ULONG *flags, USER_MARSHAL_CB_ *out)
{
    if (!flags || !tt_mem_readable(flags, sizeof(USER_MARSHAL_CB_))) return false;
    memcpy(out, flags, sizeof(*out));
    return out->Signature == 0x55535243u && out->pStubMsg &&
           tt_mem_readable(out->pStubMsg, sizeof(MIDL_STUB_MESSAGE_));
}
unsigned char *buffer_end_of(const ULONG *flags, unsigned char *buf)
{
    USER_MARSHAL_CB_ cb;
    if (!buf || !read_user_marshal_cb(flags, &cb)) return nullptr;
    unsigned char *bs = cb.pStubMsg->BufferStart, *be = cb.pStubMsg->BufferEnd;
    if (!be || (bs && (be < bs || buf < bs))) return nullptr;
    return be;
}
Wire make_wire(const ULONG *flags, unsigned char *buf) { return Wire{ buf, buffer_end_of(flags, buf), 0 }; }

bool in_charset(WCHAR c, const WCHAR *set, uint32_t len)
{
    for (uint32_t i = 0; i < len; i++) {
        if (set[i] == c) return true;
    }
    return false;
}

} // namespace

/* ================================================================== CoDecodeProxy */

static WINAPI HRESULT tt_CoDecodeProxy(DWORD client_pid, uint64_t proxy_addr, ServerInformation_ *info)
{
    if (!info || !proxy_addr || !tt_mem_writable(info, sizeof *info)) return E_INVALIDARG;
#if !TT_64
    if (proxy_addr >> 32) return E_INVALIDARG;
#endif
    DWORD cur_pid = api<DWORD (WINAPI *)(void)>("kernel32", "GetCurrentProcessId")();
    if (client_pid && client_pid != cur_pid) return (HRESULT)0x80010113u /* RPC_E_INVALID_IPID */;
    tt::IUnknown *u = (tt::IUnknown *)(uintptr_t)proxy_addr;
    void *vtbl = nullptr, *fn0 = nullptr;
    if (!tt_peek_ptr(u, &vtbl) || !vtbl || !tt_peek_ptr(vtbl, &fn0) || !fn0) return E_INVALIDARG;
    DWORD pid = 0;
    uint64_t oid = 0;
    if (!orpc::is_proxy(u, &pid, &oid)) return (HRESULT)0x80010113u /* RPC_E_INVALID_IPID */;
    memset(info, 0, sizeof *info);
    info->dwServerPid = tt_win_id(pid);
    info->dwServerTid = 0;
    info->ui64ServerAddress = oid;
    return S_OK;
}

/* ================================================================== HSTRING User Marshaling */

/* The wire form Windows writes (observed): aligned to 8; a ULONG WDT_INPROC64_CALL (64-bit) or WDT_INPROC_CALL
 * (32-bit) whatever the context; then for MSHCTX_INPROC the HSTRING itself with a reference of its own
 * (struct { ULONG; HSTRING; }), else a ULONG byte count and the characters. Unmarshalling goes by the context in
 * the flags and does not validate the tag.
 * wide: the form of the HSTRING_User*64 entry points (combase_proxy_ext.cpp), an 8-byte handle in every process;
 * on x64 that is the plain form, so one implementation serves both and what one writes the other reads. */
static inline ULONG hstr_ptr_size(bool wide) { return wide ? 8 : (ULONG)sizeof(void *); }   /* also the handle's offset after the tag */

WINAPI ULONG tt_hstring_user_size(ULONG *flags, ULONG start, HSTRING *ph, bool wide)
{
    DWORD ctx = 0;
    if (!probe_flags_ctx(flags, &ctx)) {
        raise_rpc(ndr::RPC_X_NULL_REF_POINTER);
        return start;
    }
    if (!ph) return start;
    NTSTATUS st = 0;
    HSTRING h = nullptr;
    if (!tt_probe_read_val(ph, &h, &st)) {
        raise_rpc(ndr::RPC_X_NULL_REF_POINTER);
        return start;
    }
    uint32_t len = 0;
    if (h && !probe_hstring_valid(h, false, nullptr, &len)) {
        raise_rpc(ndr::RPC_X_BAD_STUB_DATA);
        return start;
    }
    DWORD err = 0;
    ULONG sz = align_len_checked(start, 7, &err);
    if (ctx == 3 /* MSHCTX_INPROC */) sz = add_len_checked(sz, 2ull * hstr_ptr_size(wide), &err);
    else sz = add_len_checked(sz, 8ull + (uint64_t)len * 2ull, &err);
    if (err) raise_rpc(err);
    return sz;
}
static WINAPI ULONG tt_HSTRING_UserSize(ULONG *flags, ULONG start, HSTRING *ph) { return tt_hstring_user_size(flags, start, ph, false); }

WINAPI unsigned char *tt_hstring_user_marshal(ULONG *flags, unsigned char *buf, HSTRING *ph, bool wide)
{
    DWORD ctx = 0;
    if (!probe_flags_ctx(flags, &ctx)) {
        raise_rpc(ndr::RPC_X_NULL_REF_POINTER);
        return buf;
    }
    if (!ph) return buf;
    if (!buf) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
    NTSTATUS st = 0;
    HSTRING h = nullptr;
    if (!tt_probe_read_val(ph, &h, &st)) {
        raise_rpc(ndr::RPC_X_NULL_REF_POINTER);
        return buf;
    }
    bool inproc = (ctx == 3 /* MSHCTX_INPROC */);
    const WCHAR *s = nullptr;
    uint32_t len = 0;
    if (h && !probe_hstring_valid(h, inproc, &s, &len)) {
        raise_rpc(ndr::RPC_X_BAD_STUB_DATA);
        return buf;
    }
    const ULONG ptr = hstr_ptr_size(wide);
    unsigned char *base = um_align(buf, 7);
    if ((uintptr_t)base < (uintptr_t)buf) { raise_rpc(ndr::RPC_X_BAD_STUB_DATA); return nullptr; }
    buf = base;
    if (inproc) {
        USER_MARSHAL_CB_ cb;
        if (!read_user_marshal_cb(flags, &cb)) {
            raise_rpc(0x8007000Eu /* E_OUTOFMEMORY */);
            return base;
        }
        if (!tt_probe_write_range(base, (size_t)2 * ptr, &st)) {
            raise_rpc(ndr::RPC_X_BAD_STUB_DATA);
            return nullptr;
        }
        HSTRING dup = nullptr;
        if (h && api<HRESULT (WINAPI *)(HSTRING, HSTRING *)>("combase", "WindowsDuplicateString")(h, &dup) < 0) {
            raise_rpc(ndr::RPC_S_OUT_OF_MEMORY);
            return base;
        }
        um_put<DWORD>(buf, ptr == 8 ? WDT_INPROC64_CALL_ : WDT_INPROC_CALL_);
        uint64_t raw = (uintptr_t)dup;
        memset(buf, 0, ptr - 4);   /* the padding before an 8-byte handle */
        memcpy(base + ptr, &raw, ptr);
        return base + 2 * ptr;
    }
    if (!tt_probe_write_range(base, 8u + (size_t)len * 2u, &st)) {
        raise_rpc(ndr::RPC_X_BAD_STUB_DATA);
        return nullptr;
    }
    um_put<DWORD>(buf, ptr == 8 ? WDT_INPROC64_CALL_ : WDT_INPROC_CALL_);
    um_put<DWORD>(buf, len * 2);
    if (len && s) {
        memcpy(buf, s, (size_t)len * 2);
        buf += (size_t)len * 2;
    }
    return buf;
}
static WINAPI unsigned char *tt_HSTRING_UserMarshal(ULONG *flags, unsigned char *buf, HSTRING *ph) { return tt_hstring_user_marshal(flags, buf, ph, false); }

static void hstring_unmarshal_w(Wire &w, bool inproc, HSTRING *ph, bool wide)
{
    NTSTATUS st = 0;
    if (ph && !tt_probe_write_range(ph, sizeof(HSTRING), &st)) {
        w.fail(ndr::RPC_X_NULL_REF_POINTER);
        return;
    }
    DWORD tag = 0, bytes = 0;
    HSTRING out = nullptr;
    if (!w.align(7) || !w.get(tag)) return;
    if (inproc) {
        const ULONG ptr = hstr_ptr_size(wide);
        uint64_t raw = 0;
        if (!w.need(2 * ptr - 4)) return;
        memcpy(&raw, w.p + ptr - 4, ptr);
        if ((uint64_t)(uintptr_t)raw != raw) { w.fail(ndr::RPC_X_BAD_STUB_DATA); return; }   /* a 64-bit handle in a 32-bit process */
        out = (HSTRING)(uintptr_t)raw;   /* the reference the marshaller took */
        if (out && !probe_hstring_valid(out, true)) { w.fail(ndr::RPC_X_BAD_STUB_DATA); return; }
        w.p += 2 * ptr - 4;
    } else {
        if (!w.get(bytes)) return;
        if ((bytes & 1) || !w.need(bytes)) { w.fail(ndr::RPC_X_BAD_STUB_DATA); return; }
        if (bytes && api<HRESULT (WINAPI *)(const WCHAR *, uint32_t, HSTRING *)>("combase", "WindowsCreateString")((const WCHAR *)w.p, bytes / 2, &out) < 0) {
            w.fail(ndr::RPC_S_OUT_OF_MEMORY);
            return;
        }
        w.p += bytes;
    }
    if (ph) {
        HSTRING old = *ph;
        if (old && probe_hstring_valid(old, true))
            api<HRESULT (WINAPI *)(HSTRING)>("combase", "WindowsDeleteString")(old);
        *ph = out;
    } else if (out) {
        if (probe_hstring_valid(out, true))
            api<HRESULT (WINAPI *)(HSTRING)>("combase", "WindowsDeleteString")(out);
    }
}

WINAPI unsigned char *tt_hstring_user_unmarshal(ULONG *flags, unsigned char *buf, HSTRING *ph, bool wide)
{
    DWORD ctx = 0;
    if (!probe_flags_ctx(flags, &ctx)) {
        raise_rpc(ndr::RPC_X_NULL_REF_POINTER);
        return buf;
    }
    Wire w = make_wire(flags, buf);
    hstring_unmarshal_w(w, ctx == 3 /* MSHCTX_INPROC */, ph, wide);
    if (w.err) raise_rpc(w.err);
    return w.p;
}
static WINAPI unsigned char *tt_HSTRING_UserUnmarshal(ULONG *flags, unsigned char *buf, HSTRING *ph) { return tt_hstring_user_unmarshal(flags, buf, ph, false); }

static WINAPI void tt_HSTRING_UserFree(ULONG *flags, HSTRING *ph)
{
    (void)flags;
    if (!ph) return;
    NTSTATUS st = 0;
    if (!tt_probe_write_range(ph, sizeof(HSTRING), &st)) return;
    HSTRING h = *ph;
    if (h) {
        if (probe_hstring_valid(h, true))
            api<HRESULT (WINAPI *)(HSTRING)>("combase", "WindowsDeleteString")(h);
        *ph = nullptr;
    }
}

/* ================================================================== WinRT String Buffers & Operations */

static WINAPI HRESULT tt_WindowsPreallocateStringBuffer(uint32_t length, WCHAR **char_buf, void **buf_handle)
{
    NTSTATUS st = 0;
    if (!char_buf || !buf_handle ||
        !tt_probe_write_range(char_buf, sizeof(*char_buf), &st) ||
        !tt_probe_write_range(buf_handle, sizeof(*buf_handle), &st))
        return E_POINTER;
    *char_buf = nullptr;
    *buf_handle = nullptr;
    if (length > HSTRING_MAX_CHARS_) return E_OUTOFMEMORY;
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
    NTSTATUS st = 0;
    if (!out || !tt_probe_write_range(out, sizeof(*out), &st)) return E_POINTER;
    *out = nullptr;
    if (!buf_handle) return S_OK;
    if (!tt_probe_write_range(buf_handle, offsetof(hstr_, refs) + sizeof(int), &st)) return E_INVALIDARG;
    hstr_ *h = (hstr_ *)buf_handle;
    uint32_t flags = h->flags;
    uint32_t len = h->len;
    const WCHAR *buf = h->buf;
    WCHAR *d = (WCHAR *)((char *)h + offsetof(hstr_, refs) + sizeof(int));
    if (flags != HSTR_FLAG_BUFFER || len > HSTRING_MAX_CHARS_ || buf != d) return E_INVALIDARG;
    if (!tt_probe_read_range(d, ((size_t)len + 1) * sizeof(WCHAR), &st)) return E_INVALIDARG;
    if (d[len]) return E_INVALIDARG;   /* the program wrote over the terminator; the buffer stays the caller's */
    if (len == 0) {
        h->flags = 0;
        tt_heap_free(h);
        *out = nullptr;
        return S_OK;
    }
    h->flags = 0;
    h->len = len;
    h->buf = d;
    h->refs = 1;
    *out = (HSTRING)h;
    return S_OK;
}

static WINAPI HRESULT tt_WindowsDeleteStringBuffer(void *buf_handle)
{
    if (!buf_handle) return S_OK;
    NTSTATUS st = 0;
    if (!tt_probe_write_range(buf_handle, offsetof(hstr_, refs) + sizeof(int), &st)) return E_INVALIDARG;
    hstr_ *h = (hstr_ *)buf_handle;
    if (h->flags != HSTR_FLAG_BUFFER) return E_INVALIDARG;
    h->flags = 0;
    tt_heap_free(h);
    return S_OK;
}

static WINAPI HRESULT tt_WindowsSubstring(HSTRING s, uint32_t start, HSTRING *out)
{
    NTSTATUS st = 0;
    if (!out || !tt_probe_write_range(out, sizeof(*out), &st)) return E_INVALIDARG;
    *out = nullptr;
    const WCHAR *p = nullptr;
    uint32_t len = 0;
    if (s && !probe_hstring_valid(s, false, &p, &len)) return E_INVALIDARG;
    if (start > len) return E_BOUNDS_;
    if (start == len) return S_OK;
    return api<HRESULT (WINAPI *)(const WCHAR *, uint32_t, HSTRING *)>("combase", "WindowsCreateString")(p + start, len - start, out);
}

static WINAPI HRESULT tt_WindowsSubstringWithSpecifiedLength(HSTRING s, uint32_t start, uint32_t sub_len, HSTRING *out)
{
    NTSTATUS st = 0;
    if (!out || !tt_probe_write_range(out, sizeof(*out), &st)) return E_INVALIDARG;
    *out = nullptr;
    const WCHAR *p = nullptr;
    uint32_t len = 0;
    if (s && !probe_hstring_valid(s, false, &p, &len)) return E_INVALIDARG;
    if (start > len || sub_len > len - start) return E_BOUNDS_;
    if (!sub_len) return S_OK;
    return api<HRESULT (WINAPI *)(const WCHAR *, uint32_t, HSTRING *)>("combase", "WindowsCreateString")(p + start, sub_len, out);
}

static WINAPI HRESULT tt_WindowsTrimStringStart(HSTRING s, HSTRING trim, HSTRING *out)
{
    NTSTATUS st = 0;
    if (!out || !tt_probe_write_range(out, sizeof(*out), &st)) return E_INVALIDARG;
    *out = nullptr;
    const WCHAR *sp = nullptr, *tp = nullptr;
    uint32_t slen = 0, tlen = 0;
    if ((s && !probe_hstring_valid(s, true, &sp, &slen)) || (trim && !probe_hstring_valid(trim, false, &tp, &tlen)))
        return E_INVALIDARG;
    if (!tlen) return E_INVALIDARG;
    if (!slen) return S_OK;
    uint32_t pos = 0;
    while (pos < slen && in_charset(sp[pos], tp, tlen)) pos++;
    if (pos == slen) return S_OK;
    if (!pos) return api<HRESULT (WINAPI *)(HSTRING, HSTRING *)>("combase", "WindowsDuplicateString")(s, out);   /* nothing trimmed: the same string, as Windows */
    return api<HRESULT (WINAPI *)(const WCHAR *, uint32_t, HSTRING *)>("combase", "WindowsCreateString")(sp + pos, slen - pos, out);
}

static WINAPI HRESULT tt_WindowsTrimStringEnd(HSTRING s, HSTRING trim, HSTRING *out)
{
    NTSTATUS st = 0;
    if (!out || !tt_probe_write_range(out, sizeof(*out), &st)) return E_INVALIDARG;
    *out = nullptr;
    const WCHAR *sp = nullptr, *tp = nullptr;
    uint32_t slen = 0, tlen = 0;
    if ((s && !probe_hstring_valid(s, true, &sp, &slen)) || (trim && !probe_hstring_valid(trim, false, &tp, &tlen)))
        return E_INVALIDARG;
    if (!tlen) return E_INVALIDARG;
    if (!slen) return S_OK;
    uint32_t end = slen;
    while (end > 0 && in_charset(sp[end - 1], tp, tlen)) end--;
    if (!end) return S_OK;
    if (end == slen) return api<HRESULT (WINAPI *)(HSTRING, HSTRING *)>("combase", "WindowsDuplicateString")(s, out);   /* nothing trimmed: the same string, as Windows */
    return api<HRESULT (WINAPI *)(const WCHAR *, uint32_t, HSTRING *)>("combase", "WindowsCreateString")(sp, end, out);
}

/* ================================================================== WinRT Error & Activation */

static WINAPI HRESULT tt_RoGetErrorReportingFlags(uint32_t *flags)
{
    if (!tt_probe_write_obj(flags)) return E_POINTER;
    *flags = __atomic_load_n(&g_ro_error_flags, __ATOMIC_ACQUIRE);
    return S_OK;
}
static WINAPI HRESULT tt_RoSetErrorReportingFlags(uint32_t flags)
{
    if (flags & ~0xFu) return E_INVALIDARG;
    __atomic_store_n(&g_ro_error_flags, flags, __ATOMIC_RELEASE);
    return S_OK;
}
static constexpr GUID IID_IRestrictedErrorInfo_cb = {
    0x82BA7092, 0x4C88, 0x427D, { 0xA7, 0xBC, 0x16, 0xDD, 0x93, 0xFE, 0xB6, 0x7E }
};

static WINAPI HRESULT tt_RoReportUnhandledError(tt::IUnknown *err_info)
{
    if (!err_info || !tt_probe_com_iface(err_info, 3, true)) return E_INVALIDARG;
    void *rei = nullptr;
    GUID giid = IID_IRestrictedErrorInfo_cb;
    HRESULT hr = E_NOINTERFACE;
    { tt::AppCall app; hr = err_info->QueryInterface(giid, &rei); }
    if (hr < 0 || !rei) return hr < 0 ? hr : E_NOINTERFACE;
    /* Win11 26100: reports without installing rei into thread TLS (GetRestrictedErrorInfo stays S_FALSE). */
    tt::com_release_safe(static_cast<tt::IUnknown *>(rei));
    return S_OK;
}
static void ro_failfast_with_record(HRESULT hr, ULONG count, void *info, void *ret_addr)
{
    EXCEPTION_RECORD rec{};
    rec.ExceptionCode = hr ? (DWORD)hr : 0xC000027Bu /* STATUS_STOWED_EXCEPTION */;
    rec.ExceptionFlags = 1u; /* EXCEPTION_NONCONTINUABLE */
    rec.ExceptionAddress = ret_addr;
    if (count && info) {
        NTSTATUS st = 0;
        if (tt_probe_read_range(info, sizeof(void *), &st)) {
            rec.NumberParameters = 2;
            rec.ExceptionInformation[0] = (ULONG_PTR)info;
            rec.ExceptionInformation[1] = (ULONG_PTR)count;
        }
    }
    auto ff = api<void (WINAPI *)(void *, void *, DWORD)>("kernel32", "RaiseFailFastException");
    if (ff) ff(&rec, nullptr, 0);
}
static WINAPI void tt_RoFailFastWithErrorContext(HRESULT hr)
{
    ro_failfast_with_record(hr, 0, nullptr, __builtin_return_address(0));
}
static WINAPI void tt_RoFailFastWithErrorContextInternal2(HRESULT hr, ULONG count, void *info)
{
    ro_failfast_with_record(hr, count, info, __builtin_return_address(0));
}
static WINAPI HRESULT tt_RoGetServerActivatableClasses(HSTRING server_name, HSTRING **classes, DWORD *count)
{
    (void)server_name;
    NTSTATUS st = 0;
    if (!classes || !count ||
        !tt_probe_write_range(classes, sizeof(*classes), &st) ||
        !tt_probe_write_range(count, sizeof(*count), &st))
        return E_POINTER;
    *classes = nullptr;
    *count = 0;
    tt_set_last_error(0);
    return E_INVALIDARG;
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

static WINAPI HRESULT tt_InternalTlsAllocData(void **data)
{
    NTSTATUS st = 0;
    if (!data || !tt_probe_write_range(data, sizeof(*data), &st)) return E_POINTER;
    void *p = tt_ole_tls_alloc();
    if (!p) { *data = nullptr; return E_OUTOFMEMORY; }
    *data = p;
    return S_OK;
}
static WINAPI void tt_CleanupTlsOleState(void *tls)
{
    tt_ole_tls_cleanup(tls);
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
    if (tt_com_apartment() < 0) return (HRESULT)0x80080003u /* CO_E_OBJSRV_RPC_FAILURE */;
    if (!mk_data || !obj || !mk || !cookie) return E_INVALIDARG;
    if (!tt_mem_readable(mk_data, sizeof(ULONG)) || !tt_mem_readable(obj, sizeof(ULONG)) ||
        !tt_mem_readable(mk, sizeof(ULONG)) || !tt_mem_writable(cookie, sizeof(*cookie)))
        return E_INVALIDARG;
    if (ft && !tt_mem_readable(ft, sizeof(*ft))) return E_INVALIDARG;
    if (ctxt_handle && !tt_mem_writable(ctxt_handle, sizeof(*ctxt_handle))) return E_INVALIDARG;
    ULONG klen = mk_data->ulCntData, olen = obj->ulCntData, mlen = mk->ulCntData;
    if ((klen && !tt_mem_readable(mk_data->abData, klen)) ||
        (olen && !tt_mem_readable(obj->abData, olen)) ||
        (mlen && !tt_mem_readable(mk->abData, mlen)))
        return E_INVALIDARG;
    tt::TryBuf kbuf, obuf, mbuf;
    if (!kbuf.append(mk_data->abData, klen) ||
        !obuf.append(obj->abData, olen) ||
        !mbuf.append(mk->abData, mlen))
        return E_OUTOFMEMORY;
    tt_irot_filetime ft_copy{};
    if (ft) { ft_copy.dwLowDateTime = ft->dwLowDateTime; ft_copy.dwHighDateTime = ft->dwHighDateTime; }
    DWORD ck = 0;
    HRESULT hr = tt_rot_irot_register((const BYTE *)kbuf.data(), kbuf.size(), (const BYTE *)obuf.data(), obuf.size(),
                                      (const BYTE *)mbuf.data(), mbuf.size(), ft ? &ft_copy : nullptr, flags, &ck);
    if (hr < 0) return hr;
    if (!tt_poke(cookie, ck) || (ctxt_handle && !tt_poke(ctxt_handle, (void *)(uintptr_t)ck))) {
        tt_rot_irot_revoke(ck, nullptr, nullptr, nullptr, nullptr);
        return E_INVALIDARG;
    }
    return hr;
}

static WINAPI HRESULT tt_InternalIrotRevoke(DWORD cookie, void **ctxt_handle, InterfaceData_ **obj, InterfaceData_ **mk)
{
    if (tt_com_apartment() < 0) return (HRESULT)0x80080003u /* CO_E_OBJSRV_RPC_FAILURE */;
    if (ctxt_handle && !tt_mem_writable(ctxt_handle, sizeof(*ctxt_handle))) return E_INVALIDARG;
    if (obj && !tt_mem_writable(obj, sizeof(*obj))) return E_INVALIDARG;
    if (mk && !tt_mem_writable(mk, sizeof(*mk))) return E_INVALIDARG;
    if (obj) *obj = nullptr;
    if (mk) *mk = nullptr;
    if (ctxt_handle) *ctxt_handle = nullptr;
    BYTE *od = nullptr, *md = nullptr;
    HRESULT hr = tt_rot_irot_revoke(cookie, obj ? &od : nullptr, nullptr, mk ? &md : nullptr, nullptr);
    if (hr < 0) return hr;
    if (obj) *obj = (InterfaceData_ *)od;
    if (mk) *mk = (InterfaceData_ *)md;
    return S_OK;
}

static WINAPI HRESULT tt_InternalIrotIsRunning(const MonikerComparisonData_ *mk_data)
{
    if (tt_com_apartment() < 0) return E_NOTIMPL;
    if (!mk_data || !tt_mem_readable(mk_data, sizeof(ULONG))) return E_INVALIDARG;
    ULONG klen = mk_data->ulCntData;
    if (klen && !tt_mem_readable(mk_data->abData, klen)) return E_INVALIDARG;
    tt::TryBuf key;
    if (!key.append(mk_data->abData, klen)) return E_OUTOFMEMORY;
    return tt_rot_irot_is_running(0, (const BYTE *)key.data(), key.size());
}

static WINAPI HRESULT tt_InternalIrotGetObject(const MonikerComparisonData_ *mk_data, InterfaceData_ **obj, DWORD *cookie,
                                               DWORD dwReserved1, DWORD dwReserved2)
{
    (void)dwReserved1; (void)dwReserved2;
    if (tt_com_apartment() < 0) return E_NOTIMPL;
    if (!mk_data || !obj || !tt_mem_writable(obj, sizeof(*obj))) return E_INVALIDARG;
    *obj = nullptr;
    if (cookie) {
        if (!tt_mem_writable(cookie, sizeof(*cookie))) return E_INVALIDARG;
        *cookie = 0;
    }
    if (!tt_mem_readable(mk_data, sizeof(ULONG))) return E_INVALIDARG;
    ULONG klen = mk_data->ulCntData;
    if (klen && !tt_mem_readable(mk_data->abData, klen)) return E_INVALIDARG;
    tt::TryBuf key;
    if (!key.append(mk_data->abData, klen)) return E_OUTOFMEMORY;
    BYTE *od = nullptr;
    DWORD ck = 0;
    HRESULT hr = tt_rot_irot_get_object(0, (const BYTE *)key.data(), key.size(), &od, nullptr, &ck);
    if (hr < 0) return hr;
    *obj = (InterfaceData_ *)od;
    if (cookie) *cookie = ck;
    return S_OK;
}

static WINAPI HRESULT tt_InternalIrotNoteChangeTime(DWORD cookie, const FILETIME_ *ft)
{
    if (tt_com_apartment() < 0) { tt_set_last_error(0); return (HRESULT)0x80080003u /* CO_E_OBJSRV_RPC_FAILURE */; }
    if (!ft || !tt_mem_readable(ft, sizeof(*ft))) return E_INVALIDARG;
    tt_irot_filetime t{ ft->dwLowDateTime, ft->dwHighDateTime };
    return tt_rot_irot_note_change_time(cookie, &t);
}

static WINAPI HRESULT tt_InternalIrotGetTimeOfLastChange(const MonikerComparisonData_ *mk_data, FILETIME_ *ft)
{
    if (tt_com_apartment() < 0) return E_NOTIMPL;
    if (!mk_data || !ft || !tt_mem_readable(mk_data, sizeof(ULONG)) || !tt_mem_writable(ft, sizeof(*ft))) return E_INVALIDARG;
    ULONG klen = mk_data->ulCntData;
    if (klen && !tt_mem_readable(mk_data->abData, klen)) return E_INVALIDARG;
    tt::TryBuf key;
    if (!key.append(mk_data->abData, klen)) return E_OUTOFMEMORY;
    tt_irot_filetime found_time{};
    HRESULT hr = tt_rot_irot_get_time(0, (const BYTE *)key.data(), key.size(), &found_time);
    if (hr < 0) return hr;
    ft->dwLowDateTime = found_time.dwLowDateTime;
    ft->dwHighDateTime = found_time.dwHighDateTime;
    return S_OK;
}

static WINAPI HRESULT tt_InternalIrotEnumRunning(InterfaceList_ **list_out)
{
    if (tt_com_apartment() < 0) return E_NOTIMPL;
    if (!list_out || !tt_mem_writable(list_out, sizeof(*list_out))) return E_POINTER;
    *list_out = nullptr;
    void **lst = nullptr;
    size_t cnt = 0;
    HRESULT hr = tt_rot_irot_enum_running(&lst, &cnt);
    if (hr < 0) return hr;
    *list_out = (InterfaceList_ *)lst;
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
