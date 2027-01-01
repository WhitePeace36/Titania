/*
 * shlwapi file streams (SHCreateStreamOnFile, SHCreateStreamOnFileEx), the IStream_* helpers and the
 * data block lists (SHAddDataBlock & co., ordinals 17-22).
 * File streams sit on a kernel32 file handle, so sharing modes, attributes and error codes are
 * Windows'; the method results follow Windows as Wine's istream tests observe them (writes to a
 * read-only stream fail with STG_E_ACCESSDENIED, Revert/Clone are E_NOTIMPL, a bad seek origin is
 * E_INVALIDARG). Memory streams (SHCreateMemStream, CreateStreamOnHGlobal) live in src/shlwapi.cpp.
 */
#include "shlwapi_int.h"
#include "istream.h"
#include "util/com_cold.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/k32_alloc.h"
#include "util/com_alloc.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/str_conv.h"
#include "util/code_ptr.h"
#include "util/call_refs.h"
#include "util/istream_read.h"
#include "util/try_alloc.h"
#include <new>
#include <vector>

using namespace shl;

namespace {
constexpr HRESULT STG_E_INVALIDFUNCTION_ = (HRESULT)0x80030001, STG_E_ACCESSDENIED_ = (HRESULT)0x80030005,
                  STG_E_INVALIDPOINTER_ = (HRESULT)0x80030009, STG_E_LOCKVIOLATION_ = (HRESULT)0x80030021,
                  STG_E_MEDIUMFULL_ = (HRESULT)0x80030070;
constexpr DWORD GENERIC_READ_ = 0x80000000, GENERIC_WRITE_ = 0x40000000;
constexpr DWORD STGM_WRITE_ = 1, STGM_READWRITE_ = 2, STGM_SHARE_EXCLUSIVE_ = 0x10, STGM_SHARE_DENY_WRITE_ = 0x20,
                STGM_SHARE_DENY_READ_ = 0x30, STGM_SHARE_DENY_NONE_ = 0x40, STGM_CREATE_ = 0x1000, STGM_CONVERT_ = 0x20000,
                STGM_TRANSACTED_ = 0x10000, STGM_DELETEONRELEASE_ = 0x4000000;
const GUID IID_ISequentialStream_ = { 0x0c733a30, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };
struct FT_ { DWORD lo, hi; };
struct FILE_INFO_ { DWORD attr; FT_ c, a, w; DWORD serial, size_hi, size_lo, links, idx_hi, idx_lo; };
inline int64_t ft64(const FT_ &t) { return (int64_t)((uint64_t)t.hi << 32 | t.lo); }
inline bool FAILED(HRESULT h) { return h < 0; }
inline bool SUCCEEDED(HRESULT h) { return h >= 0; }

#define K32(name, ret, ...) SHL_API("kernel32", name, ret, __VA_ARGS__)
HRESULT hr_last()
{
    DWORD e = K32(GetLastError, DWORD, void)();
    return e ? (HRESULT)((e & 0xFFFF) | 0x80070000u) : E_FAIL;
}

struct FileStream final : IStream_ {
    LONG refs = 1;
    HANDLE h;
    DWORD mode;
    wstr name;
    FileStream(HANDLE h_, DWORD m) : h(h_), mode(m) {}
    bool writable() const { return (mode & 3) == STGM_WRITE_ || (mode & 3) == STGM_READWRITE_; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown || *piid == IID_ISequentialStream_ || *piid == IID_IStream_) { AddRef(); *out = this; return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(K32(CloseHandle, BOOL, HANDLE)(h); delete this);
        return (ULONG)r;
    }
    HRESULT WINAPI Read(void *buf, ULONG n, ULONG *got) override
    {
        if (got && !tt_mem_writable(got, sizeof(*got))) return STG_E_INVALIDPOINTER_;
        if (n && (!buf || !tt_mem_writable(buf, n))) {
            if (got) tt_poke(got, (ULONG)0);
            return STG_E_INVALIDPOINTER_;
        }
        DWORD r = 0;
        if (n && !K32(ReadFile, BOOL, HANDLE, void *, DWORD, DWORD *, void *)(h, buf, n, &r, nullptr)) {
            if (got) tt_poke(got, (ULONG)0);
            return STG_E_ACCESSDENIED_;
        }
        if (got && !tt_poke(got, (ULONG)r)) return STG_E_INVALIDPOINTER_;
        return r < n ? S_FALSE : S_OK;
    }
    HRESULT WINAPI Write(const void *buf, ULONG n, ULONG *put_) override
    {
        if (put_ && !tt_mem_writable(put_, sizeof(*put_))) return STG_E_INVALIDPOINTER_;
        if (!writable()) return STG_E_ACCESSDENIED_;
        if (n && (!buf || !tt_mem_readable(buf, n))) return STG_E_INVALIDPOINTER_;
        DWORD w = 0;
        if (n && !K32(WriteFile, BOOL, HANDLE, const void *, DWORD, DWORD *, void *)(h, buf, n, &w, nullptr))
            return K32(GetLastError, DWORD, void)() == 5 ? STG_E_ACCESSDENIED_ : STG_E_MEDIUMFULL_;
        if (put_ && !tt_poke(put_, (ULONG)w)) return STG_E_INVALIDPOINTER_;
        return S_OK;
    }
    HRESULT WINAPI Seek(int64_t off, DWORD origin, uint64_t *newpos) override
    {
        if (newpos && !tt_mem_writable(newpos, sizeof(*newpos))) return STG_E_INVALIDPOINTER_;
        if (origin > 2) return E_INVALIDARG;
        int64_t np = 0;
        if (!K32(SetFilePointerEx, BOOL, HANDLE, int64_t, int64_t *, DWORD)(h, off, &np, origin)) return hr_last();
        if (newpos) {
            uint64_t upos = (uint64_t)np;
            if (!tt_poke_copy(newpos, &upos, sizeof upos)) return STG_E_INVALIDPOINTER_;
        }
        return S_OK;
    }
    HRESULT WINAPI SetSize(uint64_t n) override
    {
        if (!writable()) {
            K32(SetFilePointerEx, BOOL, HANDLE, int64_t, int64_t *, DWORD)(h, (int64_t)n, nullptr, 0);
            return S_OK;
        }
        int64_t cur = 0;
        K32(SetFilePointerEx, BOOL, HANDLE, int64_t, int64_t *, DWORD)(h, 0, &cur, 1);
        bool ok = K32(SetFilePointerEx, BOOL, HANDLE, int64_t, int64_t *, DWORD)(h, (int64_t)n, nullptr, 0) && K32(SetEndOfFile, BOOL, HANDLE)(h);
        K32(SetFilePointerEx, BOOL, HANDLE, int64_t, int64_t *, DWORD)(h, cur, nullptr, 0);
        return ok ? S_OK : STG_E_MEDIUMFULL_;
    }
    HRESULT WINAPI CopyTo(IStream_ *dst, uint64_t n, uint64_t *rd, uint64_t *wr) override
    {
        if (rd && !tt_mem_writable(rd, sizeof(*rd))) return STG_E_INVALIDPOINTER_;
        if (wr && !tt_mem_writable(wr, sizeof(*wr))) return STG_E_INVALIDPOINTER_;
        if (!dst || !tt_probe_com_iface(dst, 5, true)) return STG_E_INVALIDPOINTER_;
        uint64_t in = 0, out = 0;
        constexpr size_t CHUNK = 65536;
        BYTE *buf = (BYTE *)tt_heap_alloc(CHUNK, false);   /* (seen by a stream copied onto itself: it reads what it has written, Win11 26100) */
        if (!buf) return E_OUTOFMEMORY;
        HRESULT hr = S_OK;
        tt::CallRefs refs;
        refs.hold(buf, tt_heap_free);
        AddRef(); refs.hold(this);   /* the target can drop the last reference */
        while (in < n) {
            ULONG want = (ULONG)(n - in < CHUNK ? n - in : CHUNK), got = 0;
            if (FAILED(hr = Read(buf, want, &got)) || !got) break;
            in += got;
            size_t put = 0;
            hr = tt_istream_write_exact(dst, buf, got, &put, E_FAIL, false, true);
            out += put;
            if (FAILED(hr) || put < got) break;
        }
        if (rd && !tt_poke_copy(rd, &in, sizeof in)) return STG_E_INVALIDPOINTER_;
        if (wr && !tt_poke_copy(wr, &out, sizeof out)) return STG_E_INVALIDPOINTER_;
        return FAILED(hr) ? hr : S_OK;
    }
    HRESULT WINAPI Commit(DWORD) override { K32(FlushFileBuffers, BOOL, HANDLE)(h); return S_OK; }
    HRESULT WINAPI Revert() override { return E_NOTIMPL; }
    /* byte-range locks through LockFileEx/UnlockFileEx, failing at once: LOCK_WRITE alone (others
     * may still read) is a shared lock, LOCK_EXCLUSIVE and LOCK_ONLYONCE an exclusive one. A range
     * someone else holds, or an unlock of a range that is not locked, is STG_E_LOCKVIOLATION
     * (Windows' SHCreateStreamOnFile stream; Wine's istream.c) */
    static HRESULT lock_error()
    {
        DWORD e = K32(GetLastError, DWORD, void)();
        return e == 33 /* ERROR_LOCK_VIOLATION */ || e == 158 /* ERROR_NOT_LOCKED */ ? STG_E_LOCKVIOLATION_ : hr_last();
    }
    struct OVL_ { ULONG_PTR internal, internal_high; DWORD off_lo, off_hi; HANDLE event; };
    HRESULT WINAPI LockRegion(uint64_t off, uint64_t n, DWORD type) override
    {
        OVL_ o = { 0, 0, (DWORD)off, (DWORD)(off >> 32), nullptr };
        DWORD flags = 1 /* LOCKFILE_FAIL_IMMEDIATELY */ | (type == 1 /* LOCK_WRITE */ ? 0 : 2 /* LOCKFILE_EXCLUSIVE_LOCK */);
        if (!K32(LockFileEx, BOOL, HANDLE, DWORD, DWORD, DWORD, DWORD, OVL_ *)(h, flags, 0, (DWORD)n, (DWORD)(n >> 32), &o)) return lock_error();
        return S_OK;
    }
    HRESULT WINAPI UnlockRegion(uint64_t off, uint64_t n, DWORD) override
    {
        OVL_ o = { 0, 0, (DWORD)off, (DWORD)(off >> 32), nullptr };
        if (!K32(UnlockFileEx, BOOL, HANDLE, DWORD, DWORD, DWORD, OVL_ *)(h, 0, (DWORD)n, (DWORD)(n >> 32), &o)) return lock_error();
        return S_OK;
    }
    HRESULT WINAPI Stat(STATSTG_ *st, DWORD flags) override
    {
        if (!st || !tt_mem_writable(st, sizeof *st)) return STG_E_INVALIDPOINTER_;
        STATSTG_ local = {};
        FILE_INFO_ fi;
        if (!K32(GetFileInformationByHandle, BOOL, HANDLE, FILE_INFO_ *)(h, &fi)) {
            tt_poke_copy(st, &local, sizeof local);
            return hr_last();
        }
        local.type = 2;   /* STGTY_STREAM */
        local.cbSize = (uint64_t)fi.size_hi << 32 | fi.size_lo;
        local.mtime = ft64(fi.w);
        local.ctime = ft64(fi.c);
        local.atime = ft64(fi.a);
        local.grfMode = mode;
        if (!(flags & 1 /* STATFLAG_NONAME */)) {
            size_t chars = 0, bytes = 0;
            if (!tt::checked_add(name.size(), (size_t)1, &chars) || !tt::checked_mul(chars, sizeof(WCHAR), &bytes))
                return E_OUTOFMEMORY;
            WCHAR *n = (WCHAR *)tt_CoTaskMemAlloc(bytes);
            if (!n) return E_OUTOFMEMORY;
            put(n, name.c_str(), name.size(), chars);
            local.pwcsName = n;
        }
        if (!tt_poke_copy(st, &local, sizeof local)) {
            if (local.pwcsName) tt_CoTaskMemFree(local.pwcsName);
            return STG_E_INVALIDPOINTER_;
        }
        return S_OK;
    }
    HRESULT WINAPI Clone(IStream_ **out) override
    {
        if (out) {
            if (!tt_mem_writable(out, sizeof(*out))) return STG_E_INVALIDPOINTER_;
            *out = nullptr;
        }
        return E_NOTIMPL;
    }
};

HRESULT create_on_file(const WCHAR *file, DWORD mode, DWORD attrs, BOOL create, IStream_ *tmpl, IStream_ **out)
{
    (void)tmpl;
    if (!out) return E_INVALIDARG;
    if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
    if (!file) return E_INVALIDARG;
    std::u16string fcopy;
    bool oom = false;
    if (!tt_peek_guest_wstr(file, fcopy, false, &oom))
        return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    const WCHAR *fw = reinterpret_cast<const WCHAR *>(fcopy.c_str());
    /* reads work on a STGM_WRITE stream too (Windows opens it for reading as well) */
    DWORD access = (mode & 3) == STGM_WRITE_ || (mode & 3) == STGM_READWRITE_ ? GENERIC_READ_ | GENERIC_WRITE_ : GENERIC_READ_;
    if ((mode & 0xF) > 2 || (mode & 0xF0) > STGM_SHARE_DENY_NONE_ || (mode & 0xF000 & ~STGM_CREATE_)) return E_INVALIDARG;
    DWORD share;
    switch (mode & 0x70) {
    case STGM_SHARE_EXCLUSIVE_: share = 0; break;
    case STGM_SHARE_DENY_WRITE_: share = 1; break;   /* FILE_SHARE_READ */
    case STGM_SHARE_DENY_READ_: share = 2; break;    /* FILE_SHARE_WRITE */
    default: share = 3; break;
    }
    DWORD disp = mode & STGM_CREATE_ ? 2 /* CREATE_ALWAYS */ : create ? 1 /* CREATE_NEW */ : 3 /* OPEN_EXISTING */;
    DWORD fl = attrs ? attrs : 0x80 /* FILE_ATTRIBUTE_NORMAL */;
    /* STGM_DELETEONRELEASE is accepted and reported by Stat, but the file stays (Windows) */
    HANDLE h = K32(CreateFileW, HANDLE, const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)(
        fw, access, share, nullptr, disp, fl, nullptr);
    if (h == INVALID_HANDLE_VALUE) return hr_last();
    auto *s = new (std::nothrow) FileStream(h, mode);
    if (!s) {
        K32(CloseHandle, BOOL, HANDLE)(h);
        return E_OUTOFMEMORY;
    }
    if (!tt::try_str_reserve(s->name, fcopy.size())) {
        s->Release();
        return E_OUTOFMEMORY;
    }
    s->name.assign(fw, fcopy.size());
    if (!tt_poke_copy(out, &s, sizeof s)) {
        s->Release();
        return E_POINTER;
    }
    return S_OK;
}
} // namespace

static WINAPI HRESULT tt_SHCreateStreamOnFileEx(const WCHAR *file, DWORD mode, DWORD attrs, BOOL create, IStream_ *tmpl, IStream_ **out)
{
    return create_on_file(file, mode, attrs, create, tmpl, out);
}
/* SHCreateStreamOnFile: no conversion, transactions or delete-on-release */
static WINAPI HRESULT tt_SHCreateStreamOnFileW(const WCHAR *file, DWORD mode, IStream_ **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
    if (mode & (STGM_CONVERT_ | STGM_TRANSACTED_ | STGM_DELETEONRELEASE_)) return E_INVALIDARG;
    return create_on_file(file, mode, 0, FALSE, nullptr, out);
}
static WINAPI HRESULT tt_SHCreateStreamOnFileA(const char *file, DWORD mode, IStream_ **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
    if (!file) return (HRESULT)0x80070003;   /* HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND) */
    std::string fcopy;
    bool oom = false;
    if (!tt_peek_guest_astr(file, fcopy, false, &oom))
        return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    std::u16string w;
    if (!tt_acp_to_u16(fcopy, w)) return E_OUTOFMEMORY;
    return tt_SHCreateStreamOnFileW(reinterpret_cast<const WCHAR *>(w.c_str()), mode, out);
}

/* IStream_Read / IStream_Write: all of it or E_FAIL */
static inline __attribute__((always_inline)) bool shl_peek_byte(uintptr_t a)
{
    __asm__ goto("1: cmpb $0, (%0)\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[bad] - .\n.popsection\n"
                 : : "r"(a) : "cc" : bad);
    return true;
bad:
    return false;
}
static inline __attribute__((always_inline)) bool shl_poke_byte(uintptr_t a)
{
    __asm__ goto("1: lock orb $0, (%0)\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[bad] - .\n.popsection\n"
                 : : "r"(a) : "cc", "memory" : bad);
    return true;
bad:
    return false;
}
static inline bool shl_probe_pages(const void *p, size_t n, bool write)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, end = a + (n - 1);
    if (end < a) return false;
    for (;;) {
        if (!(write ? shl_poke_byte(a) : shl_peek_byte(a))) return false;
        uintptr_t next = (a | 4095u) + 1u;
        if (!next || next > end) return true;
        a = next;
    }
}
static inline bool istream_slot_ok(const IStream_ *s, size_t slot)
{
    void *vt = nullptr, *fn = nullptr;
    if (!s || !tt_peek_ptr(s, &vt) || !vt) return false;
    size_t off = slot * sizeof(void *);
    if ((uintptr_t)vt > UINTPTR_MAX - (off + sizeof(void *))) return false;
    return tt_peek_ptr((const char *)vt + off, &fn) && tt_code_callable(fn);
}
static WINAPI HRESULT tt_IStream_Read(IStream_ *s, void *buf, ULONG n)
{
    if (!istream_slot_ok(s, 3)) return E_INVALIDARG;
    if (n && (!buf || !shl_probe_pages(buf, n, true))) return E_INVALIDARG;
    return tt_istream_read_exact(s, buf, n, nullptr, E_FAIL, true, false, true, 3, /*clamp_overread=*/true);
}
static WINAPI HRESULT tt_IStream_Write(IStream_ *s, const void *buf, ULONG n)
{
    if (!istream_slot_ok(s, 4)) return E_INVALIDARG;
    if (n && (!buf || !shl_probe_pages(buf, n, false))) return E_INVALIDARG;
    return tt_istream_write_exact(s, buf, n, nullptr, E_FAIL, true);
}
static WINAPI HRESULT tt_IStream_Reset(IStream_ *s)
{
    if (!istream_slot_ok(s, 5)) return E_INVALIDARG;
    return tt_istream_seek(s, 0, 0);
}
static WINAPI HRESULT tt_IStream_Size(IStream_ *s, uint64_t *size)
{
    if (!istream_slot_ok(s, 12)) return E_INVALIDARG;
    if (size && !shl_probe_pages(size, sizeof *size, true)) return E_POINTER;
    STATSTG_ st{};
    HRESULT hr = tt_istream_stat(s, &st, sizeof st, 1 /* STATFLAG_NONAME */);
    if (SUCCEEDED(hr) && size && !tt_poke_copy(size, &st.cbSize, sizeof st.cbSize)) return E_POINTER;
    return hr;
}
/* SHIsEmptyStream: TRUE for a zero-sized stream, or one that cannot say and has no DWORD to read;
 * after a successful read the stream is rewound to its start (Windows; Wine's clist.c) */
static WINAPI BOOL tt_SHIsEmptyStream(IStream_ *s)
{
    if (!istream_slot_ok(s, 12)) return FALSE;
    STATSTG_ st{};
    if (SUCCEEDED(tt_istream_stat(s, &st, sizeof st, 1))) return st.cbSize == 0;
    if (!istream_slot_ok(s, 3)) return TRUE;
    DWORD d = 0;
    if (FAILED(tt_istream_read_exact(s, &d, sizeof d, nullptr, E_FAIL, false, false, false))) return TRUE;
    if (istream_slot_ok(s, 5)) (void)tt_istream_seek(s, 0, 0 /* STREAM_SEEK_SET */);
    return FALSE;
}

/* ------------------------------------------------------------------ data block lists (shell links' extra data)
 * A list is one LocalAlloc'd block of { DWORD cbSize; DWORD dwSignature; data } items ending in a
 * zero DWORD. An item whose size is not a multiple of 4 is stored inside a container item
 * (signature ~0) rounded up to 4 bytes, as Windows does; Find and Remove look through containers. */
namespace {
struct DBH { DWORD size, sig; };
constexpr DWORD DB_CONTAINER = ~0u;
/* the bytes in use up to (not including) the terminator; returns false on corrupt/unreadable chain */
bool db_used_safe(DBH *l, size_t *out)
{
    size_t n = 0;
    const BYTE *p = (const BYTE *)l;
    for (;;) {
        if (!tt_mem_readable(p, 4)) return false;
        DWORD sz = 0;
        memcpy(&sz, p, 4);
        if (!sz) { *out = n; return true; }
        if (sz < sizeof(DBH) || !tt_mem_readable(p, sz)) return false;
        DWORD sig = 0;
        memcpy(&sig, p + 4, 4);
        if (sig == DB_CONTAINER) {
            if (sz < 2 * sizeof(DBH)) return false;
            DWORD inner_sz = 0;
            memcpy(&inner_sz, p + sizeof(DBH), 4);
            if (inner_sz < sizeof(DBH) || inner_sz > sz - sizeof(DBH)) return false;
        }
        if (!tt::checked_add(n, (size_t)sz, &n) || n > (size_t)SIZE_MAX - 4u) return false;
        p += sz;
    }
}
bool db_read_hdr(const BYTE *base, size_t off, size_t used, DWORD *outer_sz, DWORD *item_sig, size_t *it_off, DWORD *it_sz)
{
    size_t rem = used - off;
    if (rem < sizeof(DBH) || !tt_mem_readable(base + off, sizeof(DBH))) return false;
    DBH hdr{};
    memcpy(&hdr, base + off, sizeof(hdr));
    if (hdr.size < sizeof(DBH) || hdr.size > rem || !tt_mem_readable(base + off, hdr.size)) return false;
    *outer_sz = hdr.size;
    if (hdr.sig == DB_CONTAINER) {
        if (hdr.size < 2 * sizeof(DBH)) return false;
        DBH inner{};
        memcpy(&inner, base + off + sizeof(DBH), sizeof(inner));
        if (inner.size < sizeof(DBH) || inner.size > hdr.size - sizeof(DBH)) return false;
        *it_off = off + sizeof(DBH);
        *it_sz = inner.size;
        *item_sig = inner.sig;
    } else {
        *it_off = off;
        *it_sz = hdr.size;
        *item_sig = hdr.sig;
    }
    return true;
}
} // namespace

static WINAPI BOOL tt_SHAddDataBlock(DBH **list, const DBH *item)
{
    if (!list || !item || !tt_mem_writable(list, sizeof *list) || !tt_mem_readable(item, sizeof(DBH))) return FALSE;
    DBH hdr;
    memcpy(&hdr, item, sizeof hdr);
    if (hdr.size < sizeof(DBH) || hdr.sig == DB_CONTAINER) return FALSE;
    DWORD size = hdr.size;
    if (hdr.size & 3u) {
        if (hdr.size > UINT32_MAX - 3u - (DWORD)sizeof(DBH)) return FALSE;
        size = ((hdr.size + 3u) & ~3u) + (DWORD)sizeof(DBH);
    }
    if (!tt_mem_readable(item, hdr.size)) return FALSE;
    DBH *cur = nullptr;
    memcpy(&cur, list, sizeof cur);
    size_t used = 0;
    if (cur && !db_used_safe(cur, &used)) return FALSE;
    size_t total = 0;
    if (!tt::checked_add(used, (size_t)size, &total) || !tt::checked_add(total, (size_t)4, &total))
        return FALSE;
    DBH *l = cur
        ? (DBH *)tt_LocalReAlloc(cur, total, 0x42 /* LMEM_MOVEABLE | LMEM_ZEROINIT */)
        : (DBH *)tt_LocalAlloc(0x40 /* LMEM_ZEROINIT */, total);
    if (!l) return FALSE;
    memcpy(list, &l, sizeof l);
    DBH *at = (DBH *)((BYTE *)l + used), *dst = at;
    memset(at, 0, (size_t)size + 4u);
    if (size != hdr.size) { at->size = size; at->sig = DB_CONTAINER; dst = at + 1; }
    memcpy(dst, item, hdr.size);
    dst->size = hdr.size;
    dst->sig = hdr.sig;
    return TRUE;
}
static WINAPI DBH *tt_SHFindDataBlock(DBH *list, DWORD sig)
{
    size_t used = 0;
    if (!list || !db_used_safe(list, &used)) return nullptr;
    const BYTE *base = (const BYTE *)list;
    for (size_t off = 0; off < used; ) {
        DWORD sz = 0, item_sig = 0, it_sz = 0;
        size_t it_off = 0;
        if (!db_read_hdr(base, off, used, &sz, &item_sig, &it_off, &it_sz)) return nullptr;
        if (item_sig == sig) return (DBH *)(base + it_off);
        off += sz;
    }
    return nullptr;
}
/* removes the first item with that signature; the list is freed (and NULL) when it becomes empty */
static WINAPI BOOL tt_SHRemoveDataBlock(DBH **list, DWORD sig)
{
    if (!list || !tt_mem_writable(list, sizeof(*list))) return FALSE;
    DBH *cur = *list;
    size_t used = 0;
    if (!cur || !db_used_safe(cur, &used) || !tt_mem_writable(cur, used + 4)) return FALSE;
    BYTE *base = (BYTE *)cur;
    for (size_t off = 0; off < used; ) {
        DWORD gone = 0, item_sig = 0, it_sz = 0;
        size_t it_off = 0;
        if (!db_read_hdr(base, off, used, &gone, &item_sig, &it_off, &it_sz)) return FALSE;
        if (item_sig == sig) {
            size_t tail = used + 4 - (off + gone);
            memmove(base + off, base + off + gone, tail);
            if (used - gone == 0) { tt_LocalFree(cur); *list = nullptr; return TRUE; }
            if (DBH *l = (DBH *)tt_LocalReAlloc(cur, used - gone + 4, 0x42)) *list = l;
            return TRUE;
        }
        off += gone;
    }
    return FALSE;
}
static WINAPI void tt_SHFreeDataBlockList(DBH *list) { if (list) tt_LocalFree(list); }
/* each item as is (a contained item without its container), then a zero DWORD; a short write is E_FAIL (Win7..Win11 26100) */
static WINAPI HRESULT tt_SHWriteDataBlockList(IStream_ *s, DBH *list)
{
    if (!tt_probe_com_iface(s, 5, true)) return E_INVALIDARG;
    size_t used = 0;
    if (list && !db_used_safe(list, &used)) return E_INVALIDARG;
    if (list) {
        const BYTE *base = (const BYTE *)list;
        for (size_t off = 0; off < used; ) {
            DWORD outer_sz = 0, item_sig = 0, it_sz = 0;
            size_t it_off = 0;
            if (!db_read_hdr(base, off, used, &outer_sz, &item_sig, &it_off, &it_sz)) return E_INVALIDARG;
            HRESULT hr = tt_istream_write_exact(s, base + it_off, it_sz, nullptr, E_FAIL, true);
            if (FAILED(hr)) return hr;
            off += outer_sz;
        }
    }
    DWORD zero = 0;
    return tt_istream_write_exact(s, &zero, sizeof zero, nullptr, E_FAIL);
}
/* reads items up to a zero size, a short read or an item over 64 KB (the stream is put back before
 * its size, which is left for the caller); a read error is returned. Any list in *list is freed. */
static WINAPI HRESULT tt_SHReadDataBlockList(IStream_ *s, DBH **list)
{
    if (!tt_probe_com_iface(s, 4, true) || !list || !tt_mem_writable(list, sizeof(*list))) return E_INVALIDARG;
    if (*list) { tt_LocalFree(*list); *list = nullptr; }
    /* the items are laid out as SHAddDataBlock would (containers for odd sizes, ~0 signatures
     * dropped) in one fallible buffer and allocated once at the end: linear in the item count */
    tt::CallRefs refs;
    auto *out = new (std::nothrow) tt::TryBuf();
    if (!out) return E_OUTOFMEMORY;
    refs.hold(out, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
    BYTE *scratch = nullptr;
    HRESULT hr = S_OK;
    for (;;) {
        DWORD size = 0;
        size_t got = 0;
        hr = tt_istream_read_exact(s, &size, sizeof size, &got, S_FALSE);
        if (FAILED(hr) || got != sizeof size || !size) break;
        if (size > 0xffff) {
            if (tt_probe_com_iface(s, 6, true)) {
                uint64_t pos = 0;
                if (SUCCEEDED(tt_istream_seek(s, 0, 1 /* STREAM_SEEK_CUR */, &pos)))
                    (void)tt_istream_seek(s, pos >= 4 ? (int64_t)(pos - 4) : 0, 0 /* STREAM_SEEK_SET */);
            }
            break;
        }
        if (size < sizeof(DBH)) continue;
        if (!scratch) {
            scratch = (BYTE *)tt_heap_alloc(sizeof(DBH) + 0x10000u, false);
            if (!scratch) { hr = E_OUTOFMEMORY; break; }
            refs.hold(scratch, tt_heap_free);
        }
        BYTE *item = scratch + sizeof(DBH);
        memcpy(item, &size, sizeof size);
        hr = tt_istream_read_exact(s, item + 4, size - 4, &got, S_FALSE);
        if (FAILED(hr) || got != size - 4) break;
        DWORD sig = 0;
        memcpy(&sig, item + 4, sizeof sig);
        if (sig == DB_CONTAINER) continue;   /* SHAddDataBlock refuses these */
        DWORD slot = size & 3 ? ((size + 3) & ~3u) + (DWORD)sizeof(DBH) : size;
        size_t next_sz = 0, with_term = 0;
        if (!tt::checked_add(out->size(), (size_t)slot, &next_sz) ||
            !tt::checked_add(next_sz, (size_t)4, &with_term)) {
            hr = E_OUTOFMEMORY; break;
        }
        if (slot != size) {
            DBH c = { slot, DB_CONTAINER };
            memcpy(scratch, &c, sizeof c);
            size_t pad = (size_t)slot - sizeof(DBH) - size;
            if (pad) memset(item + size, 0, pad);
            if (!out->append(scratch, slot)) { hr = E_OUTOFMEMORY; break; }
        } else {
            if (!out->append(item, size)) { hr = E_OUTOFMEMORY; break; }
        }
    }
    if (hr != E_OUTOFMEMORY && out->size()) {
        size_t alloc_sz = 0;
        if (tt::checked_add(out->size(), (size_t)4, &alloc_sz)) {
            if (DBH *l = (DBH *)tt_LocalAlloc(0x40 /* LMEM_ZEROINIT */, alloc_sz)) {
                memcpy(l, out->data(), out->size());
                if (!tt_poke(list, l)) {
                    tt_LocalFree(l);
                    return E_POINTER;
                }
            } else if (SUCCEEDED(hr)) hr = E_OUTOFMEMORY;
        } else if (SUCCEEDED(hr)) hr = E_OUTOFMEMORY;
    }
    return hr;
}

TT_EXPORTS("shlwapi", shlwapi_stream,
    TT_X(SHCreateStreamOnFileEx), TT_X(SHCreateStreamOnFileW), TT_X(SHCreateStreamOnFileA), TT_X(IStream_Read), TT_X(IStream_Write),
    TT_X(IStream_Reset), TT_X(IStream_Size), TT_X(SHIsEmptyStream),
    TT_X(SHAddDataBlock), TT_X(SHFindDataBlock), TT_X(SHRemoveDataBlock), TT_X(SHFreeDataBlockList), TT_X(SHWriteDataBlockList), TT_X(SHReadDataBlockList))
