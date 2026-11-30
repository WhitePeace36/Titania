/*
 * shlwapi file streams (SHCreateStreamOnFile, SHCreateStreamOnFileEx) and the IStream_* helpers.
 * File streams sit on a kernel32 file handle, so sharing modes, attributes and error codes are
 * Windows'; the method results follow Windows as Wine's istream tests observe them (writes to a
 * read-only stream fail with STG_E_ACCESSDENIED, Revert/Clone are E_NOTIMPL, a bad seek origin is
 * E_INVALIDARG). Memory streams (SHCreateMemStream, CreateStreamOnHGlobal) live in src/shlwapi.cpp.
 */
#include "shlwapi_int.h"
#include "istream.h"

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
    FileStream(HANDLE h_, DWORD m, const WCHAR *n) : h(h_), mode(m), name(n) {}
    bool writable() const { return (mode & 3) == STGM_WRITE_ || (mode & 3) == STGM_READWRITE_; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_ISequentialStream_ || iid == IID_IStream_) { AddRef(); *out = this; return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (!r) { K32(CloseHandle, BOOL, HANDLE)(h); delete this; }
        return (ULONG)r;
    }
    HRESULT WINAPI Read(void *buf, ULONG n, ULONG *got) override
    {
        DWORD r = 0;
        if (n && !K32(ReadFile, BOOL, HANDLE, void *, DWORD, DWORD *, void *)(h, buf, n, &r, nullptr)) {
            if (got) *got = 0;
            return STG_E_ACCESSDENIED_;
        }
        if (got) *got = r;
        return r < n ? S_FALSE : S_OK;
    }
    HRESULT WINAPI Write(const void *buf, ULONG n, ULONG *put_) override
    {
        if (!writable()) return STG_E_ACCESSDENIED_;
        DWORD w = 0;
        if (n && !K32(WriteFile, BOOL, HANDLE, const void *, DWORD, DWORD *, void *)(h, buf, n, &w, nullptr))
            return K32(GetLastError, DWORD, void)() == 5 ? STG_E_ACCESSDENIED_ : STG_E_MEDIUMFULL_;
        if (put_) *put_ = w;
        return S_OK;
    }
    HRESULT WINAPI Seek(int64_t off, DWORD origin, uint64_t *newpos) override
    {
        if (origin > 2) return E_INVALIDARG;
        int64_t np = 0;
        if (!K32(SetFilePointerEx, BOOL, HANDLE, int64_t, int64_t *, DWORD)(h, off, &np, origin)) return STG_E_INVALIDFUNCTION_;
        if (newpos) *newpos = (uint64_t)np;
        return S_OK;
    }
    HRESULT WINAPI SetSize(uint64_t n) override
    {
        if (!writable()) return STG_E_ACCESSDENIED_;
        int64_t cur = 0;
        K32(SetFilePointerEx, BOOL, HANDLE, int64_t, int64_t *, DWORD)(h, 0, &cur, 1);
        bool ok = K32(SetFilePointerEx, BOOL, HANDLE, int64_t, int64_t *, DWORD)(h, (int64_t)n, nullptr, 0) && K32(SetEndOfFile, BOOL, HANDLE)(h);
        K32(SetFilePointerEx, BOOL, HANDLE, int64_t, int64_t *, DWORD)(h, cur, nullptr, 0);
        return ok ? S_OK : STG_E_MEDIUMFULL_;
    }
    HRESULT WINAPI CopyTo(IStream_ *dst, uint64_t n, uint64_t *rd, uint64_t *wr) override
    {
        uint64_t in = 0, out = 0;
        BYTE buf[65536];
        HRESULT hr = S_OK;
        while (in < n && dst) {
            ULONG want = (ULONG)(n - in < sizeof buf ? n - in : sizeof buf), got = 0, put_ = 0;
            if (FAILED(hr = Read(buf, want, &got)) || !got) break;
            in += got;
            if (FAILED(hr = dst->Write(buf, got, &put_))) break;
            out += put_;
            if (put_ < got) break;
        }
        if (rd) *rd = in;
        if (wr) *wr = out;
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
        if (!st) return STG_E_INVALIDPOINTER_;
        memset(st, 0, sizeof *st);
        FILE_INFO_ fi;
        if (!K32(GetFileInformationByHandle, BOOL, HANDLE, FILE_INFO_ *)(h, &fi)) return hr_last();
        st->type = 2;   /* STGTY_STREAM */
        st->cbSize = (uint64_t)fi.size_hi << 32 | fi.size_lo;
        st->mtime = ft64(fi.w);
        st->ctime = ft64(fi.c);
        st->atime = ft64(fi.a);
        st->grfMode = mode;
        if (!(flags & 1 /* STATFLAG_NONAME */)) {
            WCHAR *n = (WCHAR *)SHL_API("ole32", CoTaskMemAlloc, void *, size_t)((name.size() + 1) * sizeof(WCHAR));
            if (!n) return E_OUTOFMEMORY;
            put(n, name.c_str(), name.size(), name.size() + 1);
            st->pwcsName = n;
        }
        return S_OK;
    }
    HRESULT WINAPI Clone(IStream_ **out) override { if (out) *out = nullptr; return E_NOTIMPL; }
};

HRESULT create_on_file(const WCHAR *file, DWORD mode, DWORD attrs, BOOL create, IStream_ *tmpl, IStream_ **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!file || tmpl) return E_INVALIDARG;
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
    /* STGM_DELETEONRELEASE: the file goes away with the stream's handle, at the final Release */
    if (mode & STGM_DELETEONRELEASE_) fl |= 0x04000000 /* FILE_FLAG_DELETE_ON_CLOSE */;
    HANDLE h = K32(CreateFileW, HANDLE, const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)(
        file, access, share, nullptr, disp, fl, nullptr);
    if (h == INVALID_HANDLE_VALUE) return hr_last();
    *out = new FileStream(h, mode, file);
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
    *out = nullptr;
    if (mode & (STGM_CONVERT_ | STGM_TRANSACTED_ | STGM_DELETEONRELEASE_)) return E_INVALIDARG;
    return create_on_file(file, mode, 0, FALSE, nullptr, out);
}
static WINAPI HRESULT tt_SHCreateStreamOnFileA(const char *file, DWORD mode, IStream_ **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!file) return E_INVALIDARG;
    wstr w = to_w(file);
    return tt_SHCreateStreamOnFileW(w.c_str(), mode, out);
}

/* IStream_Read / IStream_Write: all of it or E_FAIL */
static WINAPI HRESULT tt_IStream_Read(IStream_ *s, void *buf, ULONG n)
{
    ULONG got = 0;
    HRESULT hr = s->Read(buf, n, &got);
    return SUCCEEDED(hr) && got != n ? E_FAIL : hr;
}
static WINAPI HRESULT tt_IStream_Write(IStream_ *s, const void *buf, ULONG n)
{
    ULONG put_ = 0;
    HRESULT hr = s->Write(buf, n, &put_);
    return SUCCEEDED(hr) && put_ != n ? E_FAIL : hr;
}
static WINAPI HRESULT tt_IStream_Reset(IStream_ *s) { return s->Seek(0, 0, nullptr); }
static WINAPI HRESULT tt_IStream_Size(IStream_ *s, uint64_t *size)
{
    STATSTG_ st;
    HRESULT hr = s->Stat(&st, 1 /* STATFLAG_NONAME */);
    if (SUCCEEDED(hr) && size) *size = st.cbSize;
    return hr;
}
/* SHIsEmptyStream: TRUE for a zero-sized stream, or one that cannot say and has no DWORD to read;
 * after a successful read the stream is rewound to its start (Windows; Wine's clist.c) */
static WINAPI BOOL tt_SHIsEmptyStream(IStream_ *s)
{
    if (!s) return FALSE;
    STATSTG_ st;
    if (SUCCEEDED(s->Stat(&st, 1))) return st.cbSize == 0;
    DWORD d; ULONG got = 0;
    if (FAILED(s->Read(&d, sizeof d, &got)) || got != sizeof d) return TRUE;
    s->Seek(0, 0 /* STREAM_SEEK_SET */, nullptr);
    return FALSE;
}

TT_EXPORTS("shlwapi", shlwapi_stream,
    TT_X(SHCreateStreamOnFileEx), TT_X(SHCreateStreamOnFileW), TT_X(SHCreateStreamOnFileA), TT_X(IStream_Read), TT_X(IStream_Write),
    TT_X(IStream_Reset), TT_X(IStream_Size), TT_X(SHIsEmptyStream))
