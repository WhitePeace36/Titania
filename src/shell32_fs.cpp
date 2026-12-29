/*
 * shell32: environment substitution, drives/directories/paths, XDG Recycle Bin query/empty
 * (strictly scoped to Titania prefix paths), FindExecutable/SHEvaluateSystemCommandTemplate/UNC,
 * SHReg* legacy registry wrappers, SHPropStg* property set helpers, and SHCoCreateInstance/moniker.
 */
#include "com.h"
#include "nls.h"
#include "titania.h"
#include "util/box_vec.h"
#include "util/dir_rm.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/guid.h"
#include "util/url_pct.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/unwind_undo.h"
#include "util/readdir.h"
#include "util/trash.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <wctype.h>
#include <string>
#include <vector>
#include <memory>
#include <new>

using wstr = std::basic_string<WCHAR>;
typedef void *HKEY;
#define W(s) ((const WCHAR *)(s))
#ifndef ERROR_INVALID_DRIVE
#define ERROR_INVALID_DRIVE 15u
#endif
#ifndef ERROR_BAD_NETPATH
#define ERROR_BAD_NETPATH 53u
#endif

/* ------------------------------------------------------------------ GUIDs & ABI structs */

TT_GUID(CLSID_QueryCancelAutoPlay_s32, 0x331f1768, 0x05a9, 0x4ddd, 0xb8, 0x6e, 0xda, 0xe3, 0x4d, 0xdc, 0x99, 0x8a);
TT_GUID(CLSID_ClassMoniker_s32,        0x0000031a, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersist_fs,               0x0000010c, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistStream_fs,         0x00000109, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMoniker_fs,               0x0000000f, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IParseDisplayName_fs,      0x0000011a, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IClassActivator_fs,        0x00000140, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

#if defined(__i386__)
#pragma pack(push, 1)   /* shellapi.h: pshpack1 on 32-bit */
#endif
struct SHQUERYRBINFO_s32 {
    DWORD cbSize;
    int64_t i64Size;
    int64_t i64NumItems;
};
#if defined(__i386__)
#pragma pack(pop)
#endif
static_assert(sizeof(SHQUERYRBINFO_s32) == (TT_64 ? 24 : 20));
static_assert(__builtin_offsetof(SHQUERYRBINFO_s32, i64Size) == (TT_64 ? 8 : 4));
static_assert(__builtin_offsetof(SHQUERYRBINFO_s32, i64NumItems) == (TT_64 ? 16 : 12));

struct PROPSPEC_s32 {
    ULONG ulKind;
    union {
        ULONG propid;
        WCHAR *lpwstr;
    };
};
static_assert(sizeof(PROPSPEC_s32) == (TT_64 ? 16 : 8));

struct FILETIME_fs { DWORD dwLowDateTime, dwHighDateTime; };

struct STATPROPSETSTG_s32 {
    GUID fmtid;
    GUID clsid;
    DWORD grfFlags;
    FILETIME_fs mtime;
    FILETIME_fs ctime;
    FILETIME_fs atime;
    DWORD dwOSVersion;
};
static_assert(sizeof(STATPROPSETSTG_s32) == 64);

/* ------------------------------------------------------------------ COM interfaces (outside anon namespace) */

struct IStream_fs : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
};

struct IMoniker_fs;
struct IParseDisplayName_fs : tt::IUnknown {
    virtual HRESULT WINAPI ParseDisplayName(void *pbc, WCHAR *pszDisplayName, ULONG *pchEaten, IMoniker_fs **ppmkOut) = 0;
};

struct IClassActivator_fs : tt::IUnknown {
    virtual HRESULT WINAPI GetClassObject(const GUID &rclsid, DWORD dwClassContext, DWORD locale, const GUID &riid, void **ppv) = 0;
};

struct IPropertyStorage_s32 : tt::IUnknown {
    virtual HRESULT WINAPI ReadMultiple(ULONG cpspec, const PROPSPEC_s32 *rgpspec, PROPVARIANT *rgpropvar) = 0;
    virtual HRESULT WINAPI WriteMultiple(ULONG cpspec, const PROPSPEC_s32 *rgpspec, const PROPVARIANT *rgpropvar, ULONG propidNameFirst) = 0;
    virtual HRESULT WINAPI DeleteMultiple(ULONG cpspec, const PROPSPEC_s32 *rgpspec) = 0;
    virtual HRESULT WINAPI ReadPropertyNames(ULONG cpropid, const ULONG *rgpropid, WCHAR **rglpwstrName) = 0;
    virtual HRESULT WINAPI WritePropertyNames(ULONG cpropid, const ULONG *rgpropid, const WCHAR *const *rglpwstrName) = 0;
    virtual HRESULT WINAPI DeletePropertyNames(ULONG cpropid, const ULONG *rgpropid) = 0;
    virtual HRESULT WINAPI Commit(DWORD grfCommitFlags) = 0;
    virtual HRESULT WINAPI Revert() = 0;
    virtual HRESULT WINAPI Enum(void **ppenum) = 0;
    virtual HRESULT WINAPI SetTimes(const FILETIME_fs *pctime, const FILETIME_fs *patime, const FILETIME_fs *pmtime) = 0;
    virtual HRESULT WINAPI SetClass(const GUID &clsid) = 0;
    virtual HRESULT WINAPI Stat(STATPROPSETSTG_s32 *pstatpsstg) = 0;
};

struct IPropertySetStorage_s32 : tt::IUnknown {
    virtual HRESULT WINAPI Create(const GUID &rfmtid, const GUID *pclsid, DWORD grfFlags, DWORD grfMode, IPropertyStorage_s32 **ppprstg) = 0;
    virtual HRESULT WINAPI Open(const GUID &rfmtid, DWORD grfMode, IPropertyStorage_s32 **ppprstg) = 0;
    virtual HRESULT WINAPI Delete(const GUID &rfmtid) = 0;
    virtual HRESULT WINAPI Enum(void **ppenum) = 0;
};

struct IMoniker_fs : tt::IUnknown {
    /* IPersist */
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    /* IPersistStream */
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(void *pStm) = 0;
    virtual HRESULT WINAPI Save(void *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(ULONGLONG *pcbSize) = 0;
    /* IMoniker */
    virtual HRESULT WINAPI BindToObject(void *pbc, IMoniker_fs *pmkToLeft, const GUID &riidResult, void **ppvResult) = 0;
    virtual HRESULT WINAPI BindToStorage(void *pbc, IMoniker_fs *pmkToLeft, const GUID &riid, void **ppvObj) = 0;
    virtual HRESULT WINAPI Reduce(void *pbc, DWORD dwReduceHowFar, IMoniker_fs **ppmkToLeft, IMoniker_fs **ppmkReduced) = 0;
    virtual HRESULT WINAPI ComposeWith(IMoniker_fs *pmkRight, BOOL fOnlyIfNotGeneric, IMoniker_fs **ppmkComposite) = 0;
    virtual HRESULT WINAPI Enum(BOOL fForward, void **ppenumMoniker) = 0;
    virtual HRESULT WINAPI IsEqual(IMoniker_fs *pmkOtherMoniker) = 0;
    virtual HRESULT WINAPI Hash(DWORD *pdwHash) = 0;
    virtual HRESULT WINAPI IsRunning(void *pbc, IMoniker_fs *pmkToLeft, IMoniker_fs *pmkNewlyRunning) = 0;
    virtual HRESULT WINAPI GetTimeOfLastChange(void *pbc, IMoniker_fs *pmkToLeft, FILETIME_fs *pFileTime) = 0;
    virtual HRESULT WINAPI Inverse(IMoniker_fs **ppmk) = 0;
    virtual HRESULT WINAPI CommonPrefixWith(IMoniker_fs *pmkOther, IMoniker_fs **ppmkPrefix) = 0;
    virtual HRESULT WINAPI RelativePathTo(IMoniker_fs *pmkOther, IMoniker_fs **ppmkRelPath) = 0;
    virtual HRESULT WINAPI GetDisplayName(void *pbc, IMoniker_fs *pmkToLeft, WCHAR **ppszDisplayName) = 0;
    virtual HRESULT WINAPI ParseDisplayName(void *pbc, IMoniker_fs *pmkToLeft, WCHAR *pszDisplayName, ULONG *pchEaten, IMoniker_fs **ppmkOut) = 0;
    virtual HRESULT WINAPI IsSystemMoniker(DWORD *pdwMksys) = 0;
};

/* ------------------------------------------------------------------ helpers */

namespace {

bool safe_read_w(const WCHAR *p, wstr &out, size_t max_chars = 0)
{
    (void)max_chars;
    out.clear();
    std::u16string tmp;
    if (!tt_peek_guest_wstr(p, tmp)) return false;
    if (!tt::try_str_reset_resize(out, tmp.size())) return false;
    if (!tmp.empty()) memcpy(&out[0], tmp.data(), tmp.size() * sizeof(WCHAR));
    return true;
}

bool safe_read_a(const char *p, std::string &out, size_t max_chars = 0)
{
    (void)max_chars;
    return tt_peek_guest_astr(p, out);
}

WCHAR *co_dup_w(const wstr &s)
{
    size_t bytes = 0;
    if (!tt::checked_mul(s.size() + 1, sizeof(WCHAR), &bytes)) return nullptr;
    WCHAR *p = (WCHAR *)tt_CoTaskMemAlloc(bytes);
    if (p) memcpy(p, s.c_str(), bytes);
    return p;
}

wstr acp_to_wstr(const char *s)
{
    if (!s || !*s) return {};
    WCHAR *w = tt_acp2w(s, -1);
    if (!w) return {};
    wstr r(w);
    free(w);
    return r;
}

bool wstr_to_acp_buf(const wstr &w, char *dst, size_t cap)
{
    if (!dst || !cap) return false;
    auto fn = TT_BUILTIN_FN("kernel32", WideCharToMultiByte, int, UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    if (!fn) { dst[0] = 0; return false; }
    int n = fn(0 /* CP_ACP */, 0, w.c_str(), -1, dst, (int)cap, nullptr, nullptr);
    if (n <= 0) { dst[0] = 0; return false; }
    return true;
}

bool file_exists_w(const wstr &p)
{
    auto fn = TT_BUILTIN_FN("kernel32", GetFileAttributesW, DWORD, const WCHAR *);
    return fn && !p.empty() && fn(p.c_str()) != 0xFFFFFFFFu;
}

bool ends_with_ci(const wstr &s, const WCHAR *suffix)
{
    size_t slen = tt_wcslen(suffix);
    if (s.size() < slen) return false;
    size_t off = s.size() - slen;
    for (size_t i = 0; i < slen; i++) {
        if (tt_downcase16_hot(s[off + i]) != tt_downcase16_hot(suffix[i])) return false;
    }
    return true;
}

/* ClassMoniker implementation for SHCreateQueryCancelAutoPlayMoniker */
class ClassMonikerImpl final : public tt::Com<ClassMonikerImpl, IMoniker_fs> {
    GUID clsid_;
    std::vector<uint8_t> extra_;
    bool dirty_ = false;
    mutable pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
public:
    explicit ClassMonikerImpl(const GUID &c) : clsid_(c) {}
    ~ClassMonikerImpl() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IMoniker_fs, &IID_IPersistStream_fs, &IID_IPersist_fs });
    }
    HRESULT WINAPI GetClassID(GUID *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
        *p = CLSID_ClassMoniker_s32;
        return S_OK;
    }
    HRESULT WINAPI IsDirty() override
    {
        tt::ScopedLock lk(mu_);
        return dirty_ ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Load(void *pStm) override
    {
        if (!pStm || !tt_probe_com_slots(pStm, { 3 }, false)) return E_INVALIDARG;
        SelfPin pin(this);
        auto *stm = static_cast<IStream_fs *>(pStm);
        struct { GUID clsid; DWORD cb; } hdr{};
        static_assert(sizeof(hdr) == 20);
        void *ghdr = tt_heap_alloc(sizeof(hdr), false);
        if (!ghdr) return E_OUTOFMEMORY;
        ULONG got = 0;
        HRESULT hr = E_FAIL;
        {
            tt::UnwindUndo u(ghdr, [](void *x) { tt_heap_free(x); });
            { tt::AppCall app; hr = stm->Read(ghdr, (ULONG)sizeof(hdr), &got); }
            if (hr >= 0 && got >= sizeof(GUID)) memcpy(&hdr, ghdr, got < sizeof(hdr) ? got : sizeof(hdr));
            u.end();
        }
        tt_heap_free(ghdr);
        if (hr < 0) return hr;
        if (got < sizeof(GUID)) return (HRESULT)0x8003001Eu /* STG_E_READFAULT */;
        DWORD cb_extra = (got >= sizeof(hdr)) ? hdr.cb : 0;
        tt::BoxVec<uint8_t> box;   /* lives across the stream's Read */
        if (!box.v) return E_OUTOFMEMORY;
        std::vector<uint8_t> &extra = *box.v;
        if (cb_extra > 0) {
            size_t chunk_cap = cb_extra < 65536u ? (size_t)cb_extra : 65536u;
            uint8_t *gchunk = (uint8_t *)tt_heap_alloc(chunk_cap, false);
            if (!gchunk) return E_OUTOFMEMORY;
            DWORD left = cb_extra;
            HRESULT lhr = S_OK;
            {
                tt::UnwindUndo u(gchunk, [](void *x) { tt_heap_free(x); });
                while (left > 0) {
                    ULONG want = left > (DWORD)chunk_cap ? (ULONG)chunk_cap : (ULONG)left;
                    ULONG rd = 0;
                    { tt::AppCall app; hr = stm->Read(gchunk, want, &rd); }
                    if (hr < 0 || rd == 0 || rd > want) {
                        lhr = hr < 0 ? hr : (HRESULT)0x8003001Eu;
                        break;
                    }
                    size_t want_sz = 0;
                    if (!tt::checked_add(extra.size(), (size_t)rd, &want_sz) || !tt::try_vec_grow(extra, want_sz)) {
                        lhr = E_OUTOFMEMORY;
                        break;
                    }
                    extra.insert(extra.end(), gchunk, gchunk + rd);
                    left -= rd;
                }
                u.end();
            }
            tt_heap_free(gchunk);
            if (lhr < 0) return lhr;
        }
        tt::ScopedLock lk(mu_);
        clsid_ = hdr.clsid;
        extra_ = std::move(extra);
        dirty_ = false;
        return S_OK;
    }
    HRESULT WINAPI Save(void *pStm, BOOL fClearDirty) override
    {
        if (!pStm || !tt_probe_com_slots(pStm, { 4 }, false)) return E_INVALIDARG;
        SelfPin pin(this);
        auto *stm = static_cast<IStream_fs *>(pStm);
        GUID cur_clsid{};
        tt::BoxVec<uint8_t> box;   /* lives across the stream's Write */
        if (!box.v) return E_OUTOFMEMORY;
        std::vector<uint8_t> &snap = *box.v;
        {
            tt::ScopedLock lk(mu_);
            cur_clsid = clsid_;
            if (!extra_.empty()) {
                if (!tt::try_vec_grow(snap, extra_.size())) return E_OUTOFMEMORY;
                snap.assign(extra_.begin(), extra_.end());
            }
        }
        if (snap.size() > UINT32_MAX - 20u) return E_OUTOFMEMORY;
        struct { GUID clsid; DWORD cb; } hdr{ cur_clsid, (DWORD)snap.size() };
        void *ghdr = tt_heap_alloc(sizeof(hdr), false);
        if (!ghdr) return E_OUTOFMEMORY;
        memcpy(ghdr, &hdr, sizeof(hdr));
        ULONG put = 0;
        HRESULT hr = E_FAIL;
        {
            tt::UnwindUndo u(ghdr, [](void *x) { tt_heap_free(x); });
            { tt::AppCall app; hr = stm->Write(ghdr, (ULONG)sizeof(hdr), &put); }
            u.end();
        }
        tt_heap_free(ghdr);
        if (hr < 0) return hr;
        if (put != sizeof(hdr)) return (HRESULT)0x8003001Du /* STG_E_WRITEFAULT */;
        if (!snap.empty()) {
            size_t chunk_cap = snap.size() < 65536u ? snap.size() : 65536u;
            uint8_t *gchunk = (uint8_t *)tt_heap_alloc(chunk_cap, false);
            if (!gchunk) return E_OUTOFMEMORY;
            size_t off = 0;
            HRESULT lhr = S_OK;
            {
                tt::UnwindUndo u(gchunk, [](void *x) { tt_heap_free(x); });
                while (off < snap.size()) {
                    size_t n = snap.size() - off;
                    if (n > chunk_cap) n = chunk_cap;
                    memcpy(gchunk, snap.data() + off, n);
                    put = 0;
                    { tt::AppCall app; hr = stm->Write(gchunk, (ULONG)n, &put); }
                    if (hr < 0 || put != n) {
                        lhr = hr < 0 ? hr : (HRESULT)0x8003001Du;
                        break;
                    }
                    off += n;
                }
                u.end();
            }
            tt_heap_free(gchunk);
            if (lhr < 0) return lhr;
        }
        if (fClearDirty) { tt::ScopedLock lk(mu_); dirty_ = false; }
        return S_OK;
    }
    HRESULT WINAPI GetSizeMax(ULONGLONG *pcb) override
    {
        if (!pcb || !tt_mem_writable(pcb, sizeof(*pcb))) return E_POINTER;
        size_t esz = 0;
        { tt::ScopedLock lk(mu_); esz = extra_.size(); }
        *pcb = (ULONGLONG)(sizeof(GUID) + sizeof(DWORD)) + (ULONGLONG)esz;
        return S_OK;
    }
    struct SelfPin {
        static ClassMonikerImpl *pin_add(ClassMonikerImpl *p) { p->AddRef(); return p; }
        ClassMonikerImpl *s;
        tt::UnwindUndo undo;
        __attribute__((always_inline)) explicit SelfPin(ClassMonikerImpl *p)
            : s(pin_add(p)), undo(s, [](void *x) { static_cast<ClassMonikerImpl *>(x)->Release(); }) {}
        __attribute__((always_inline)) ~SelfPin() { undo.end(); s->Release(); }
    };
    HRESULT WINAPI BindToObject(void *pbc, IMoniker_fs *pmkToLeft, const GUID &riid, void **ppv) override
    {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
        *ppv = nullptr;
        GUID iid;
        if (!tt_probe_guid_ref(riid, &iid)) return E_POINTER;
        GUID clsid;
        { tt::ScopedLock lk(mu_); clsid = clsid_; }
        SelfPin pin(this);
        if (pmkToLeft) {
            if (!tt_probe_com_slots(pmkToLeft, { 8 })) return E_INVALIDARG;
            IClassActivator_fs *act = nullptr;
            HRESULT hr;
            GUID act_iid = IID_IClassActivator_fs;
            { tt::AppCall app; hr = pmkToLeft->BindToObject(pbc, nullptr, act_iid, (void **)&act); }
            if (hr < 0) return hr;
            if (!act) return E_FAIL;
            if (!tt_probe_com_slots(act, { 2, 3 })) {
                tt::com_release_safe(act);
                return E_FAIL;
            }
            {
                tt::UnwindUndo undo_act(act, [](void *x) { tt::com_release_safe(static_cast<IClassActivator_fs *>(x)); });
                { tt::AppCall app; hr = act->GetClassObject(clsid, 23 /* CLSCTX_ALL */, 0, iid, ppv); }
                undo_act.end();
            }
            tt::com_release_safe(act);
            return hr;
        }
        auto fn = TT_BUILTIN_FN("ole32", CoGetClassObject, HRESULT, const GUID *, DWORD, void *, const GUID *, void **);
        return fn ? fn(&clsid, 23 /* CLSCTX_ALL */, nullptr, &iid, ppv) : E_FAIL;
    }
    HRESULT WINAPI BindToStorage(void *pbc, IMoniker_fs *pmkToLeft, const GUID &riid, void **ppv) override
    {
        return BindToObject(pbc, pmkToLeft, riid, ppv);
    }
    HRESULT WINAPI Reduce(void *, DWORD, IMoniker_fs **, IMoniker_fs **ppmkReduced) override
    {
        if (!ppmkReduced || !tt_mem_writable(ppmkReduced, sizeof(*ppmkReduced))) return E_POINTER;
        AddRef();
        *ppmkReduced = this;
        return (HRESULT)0x000401E2 /* MK_S_REDUCED_TO_SELF */;
    }
    HRESULT WINAPI ComposeWith(IMoniker_fs *, BOOL, IMoniker_fs **pp) override
    {
        if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr;
        return (HRESULT)0x800401E2 /* MK_E_NEEDGENERIC */;
    }
    /* Non-composite (atomic) moniker returns S_OK with *pp = NULL per MSDN IMoniker::Enum. */
    static HRESULT enum_atomic_moniker(void **pp)
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        return S_OK;
    }
    HRESULT WINAPI Enum(BOOL, void **pp) override
    {
        return enum_atomic_moniker(pp);
    }
    HRESULT WINAPI IsEqual(IMoniker_fs *other) override
    {
        if (!other) return E_INVALIDARG;
        if (!tt_probe_com_slots(other, { 3, 20 }, false)) return E_INVALIDARG;
        SelfPin pin(this);
        GUID g = {};
        HRESULT hr;
        { tt::AppCall app; hr = other->GetClassID(&g); }
        if (hr != S_OK || !(g == CLSID_ClassMoniker_s32)) return S_FALSE;
        WCHAR *a = nullptr, *b = nullptr;
        if (GetDisplayName(nullptr, nullptr, &a) != S_OK || !a) {
            if (a) tt_CoTaskMemFree(a);
            return S_FALSE;
        }
        {
            tt::UnwindUndo undo_a(a, [](void *x) { tt_CoTaskMemFree(x); });
            { tt::AppCall app; hr = other->GetDisplayName(nullptr, nullptr, &b); }
            undo_a.end();
        }
        if (hr != S_OK || !b) {
            tt_CoTaskMemFree(a);
            return S_FALSE;
        }
        size_t blen = 0;
        bool b_ok = tt_safe_cwcsnlen(b, 4096, &blen);
        bool eq = b_ok && (wstr(a) == wstr(b, blen));
        tt_CoTaskMemFree(a);
        if (b_ok) tt_CoTaskMemFree(b);
        return eq ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Hash(DWORD *pdwHash) override
    {
        if (!pdwHash || !tt_mem_writable(pdwHash, sizeof(*pdwHash))) return E_POINTER;
        DWORD h = 0;
        { tt::ScopedLock lk(mu_); h = clsid_.d1; }
        *pdwHash = h;
        return S_OK;
    }
    HRESULT WINAPI IsRunning(void *, IMoniker_fs *, IMoniker_fs *) override { return S_FALSE; }
    HRESULT WINAPI GetTimeOfLastChange(void *, IMoniker_fs *, FILETIME_fs *) override { return (HRESULT)0x800401E3 /* MK_E_UNAVAILABLE */; }
    HRESULT WINAPI Inverse(IMoniker_fs **pp) override
    {
        if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr;
        return (HRESULT)0x800401EC /* MK_E_NOINVERSE */;
    }
    HRESULT WINAPI CommonPrefixWith(IMoniker_fs *other, IMoniker_fs **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        SelfPin pin(this);
        if (IsEqual(other) == S_OK) { AddRef(); *pp = this; return (HRESULT)0x000401E6 /* MK_S_US */; }
        return (HRESULT)0x800401EE /* MK_E_NOPREFIX */;
    }
    HRESULT WINAPI RelativePathTo(IMoniker_fs *other, IMoniker_fs **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        if (!other || !tt_probe_com_slots(other, { 1, 2 }, false)) return E_INVALIDARG;
        SelfPin pin(this);
        auto fn = TT_BUILTIN_FN("ole32", MonikerRelativePathTo, HRESULT, IMoniker_fs *, IMoniker_fs *, IMoniker_fs **, BOOL);
        if (fn) return fn(this, other, pp, TRUE);
        if (!tt::com_addref_safe(other)) return E_INVALIDARG;
        *pp = other;
        return (HRESULT)0x000401E5 /* MK_S_HIM */;
    }
    HRESULT WINAPI GetDisplayName(void *, IMoniker_fs *, WCHAR **ppsz) override
    {
        if (!ppsz || !tt_mem_writable(ppsz, sizeof(*ppsz))) return E_POINTER;
        *ppsz = nullptr;
        GUID c{};
        { tt::ScopedLock lk(mu_); c = clsid_; }
        char g[40], buf[64];
        tt_guid_format_a(c, g, sizeof g, true, false);
        snprintf(buf, sizeof(buf), "clsid:%s:", g);
        wstr w;
        for (char *ch = buf; *ch; ch++) w.push_back((WCHAR)(unsigned char)*ch);
        *ppsz = co_dup_w(w);
        return *ppsz ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI ParseDisplayName(void *pbc, IMoniker_fs *pmkToLeft, WCHAR *pszDisplayName, ULONG *pchEaten, IMoniker_fs **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
        *pp = nullptr;
        if (!pchEaten || !tt_mem_writable(pchEaten, sizeof(*pchEaten))) return E_POINTER;
        *pchEaten = 0;
        if (!pszDisplayName || !tt_mem_readable(pszDisplayName, sizeof(WCHAR))) return E_INVALIDARG;
        SelfPin pin(this);
        IParseDisplayName_fs *pdn = nullptr;
        GUID pdn_iid = IID_IParseDisplayName_fs;
        HRESULT hr = BindToObject(pbc, pmkToLeft, pdn_iid, (void **)&pdn);
        if (hr < 0 || !pdn) return hr < 0 ? hr : E_NOINTERFACE;
        if (!tt_probe_com_slots(pdn, { 2, 3 })) {
            tt::com_release_safe(pdn);
            return E_FAIL;
        }
        {
            tt::UnwindUndo u(pdn, [](void *x) { tt::com_release_safe(static_cast<IParseDisplayName_fs *>(x)); });
            { tt::AppCall app; hr = pdn->ParseDisplayName(pbc, pszDisplayName, pchEaten, pp); }
            u.end();
        }
        tt::com_release_safe(pdn);
        return hr;
    }
    HRESULT WINAPI IsSystemMoniker(DWORD *pdw) override
    {
        if (!pdw || !tt_mem_writable(pdw, sizeof(*pdw))) return E_POINTER;
        *pdw = 7 /* MKSYS_CLASSMONIKER */;
        return S_OK;
    }
};

/* ---- XDG Trash helpers (strictly scoped to Titania prefix paths) ---- */

bool url_decode_safe(const std::string &s, std::string &out)
{
    out.clear();
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '\0') return false;
        uint8_t ch = 0;
        if (tt_pct_decode_byte(s.data(), s.size(), i, &ch)) {
            if (ch == 0) return false;   /* reject embedded NUL (%00) */
            out.push_back((char)ch);
            i += 2;
        } else {
            out.push_back(s[i]);
        }
    }
    return true;
}

/* Lexically normalize an absolute Unix path, rejecting non-absolute paths, NULs, and ".." segments. */
bool canonicalize_abs_unix_lexical(const std::string &in, std::string &out)
{
    out.clear();
    if (in.empty() || in[0] != '/' || in.find('\0') != std::string::npos) return false;
    std::vector<std::string> parts;
    size_t i = 0;
    while (i < in.size()) {
        while (i < in.size() && in[i] == '/') i++;
        if (i >= in.size()) break;
        size_t j = in.find('/', i);
        std::string seg = (j == std::string::npos) ? in.substr(i) : in.substr(i, j - i);
        if (seg == "..") return false;
        if (seg != ".") parts.push_back(std::move(seg));
        if (j == std::string::npos) break;
        i = j + 1;
    }
    if (parts.empty()) { out = "/"; return true; }
    for (const auto &p : parts) { out.push_back('/'); out += p; }
    return true;
}

bool is_safe_trash_item_name(const std::string &item)
{
    if (item.empty() || item == "." || item == "..") return false;
    if (item.find('/') != std::string::npos || item.find('\0') != std::string::npos) return false;
    return true;
}

bool path_has_prefix(const std::string &path, const std::string &prefix)
{
    if (prefix.empty() || path.size() < prefix.size()) return false;
    if (path.compare(0, prefix.size(), prefix) != 0) return false;
    return path.size() == prefix.size() || prefix.back() == '/' || path[prefix.size()] == '/';
}

int64_t recursive_path_size(const std::string &p)
{
    return tt_dir_tree_size(p.c_str(), 32);
}

void recursive_unlink(const std::string &p)
{
    tt_dir_remove_tree(p.c_str(), 32);
}

/* Compute safe Unix prefix filter for Recycle Bin ops: ALWAYS confined to Titania C:\ prefix!
 * Caller must already have probed root_w into root_str (empty means whole C:\ prefix). */
std::string recycle_scope_unix_prefix(const wstr &root_str)
{
    char *c_root = tt_win_to_unix("C:\\");
    if (!c_root) return {};
    char *c_real = realpath(c_root, nullptr);
    std::string raw_prefix = c_real ? c_real : c_root;
    free(c_real);
    free(c_root);
    std::string prefix_root;
    if (!canonicalize_abs_unix_lexical(raw_prefix, prefix_root) || prefix_root == "/") return {};
    if (root_str.empty()) return prefix_root;
    tt::U8 u(root_str.c_str());
    char *u_root = tt_win_to_unix(u.c_str());
    if (!u_root) return {};
    char *u_real = realpath(u_root, nullptr);
    std::string raw_req = u_real ? u_real : u_root;
    free(u_real);
    free(u_root);
    std::string req;
    if (!canonicalize_abs_unix_lexical(raw_req, req)) return {};
    /* Safety invariant: never scope to host / or anything outside Titania's prefix C:\! */
    if (!path_has_prefix(req, prefix_root)) return {};
    return req;
}

/* top: tt_trash::top */
bool read_trashinfo_orig_path(const std::string &info_path, const std::string &top, std::string &orig_path)
{
    int fd;
    do {
        fd = open(info_path.c_str(), O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    struct stat st = {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return false;
    }
    FILE *f = fdopen(fd, "rb");
    if (!f) { close(fd); return false; }
    char *line = nullptr;
    size_t cap = 0;
    bool found = false;
    while (getline(&line, &cap, f) >= 0) {
        if (strncmp(line, "Path=", 5) == 0) {
            size_t n = strlen(line);
            while (n > 5 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = 0;
            std::string decoded;
            if (url_decode_safe(std::string(line + 5), decoded)) {
                if (!top.empty() && decoded[0] != '/') decoded = top + "/" + decoded;
                found = canonicalize_abs_unix_lexical(decoded, orig_path);
            }
            break;
        }
    }
    free(line);
    fclose(f);
    return found;
}

void clear_propvar_fs(PROPVARIANT *pv)
{
    if (!pv) return;
    if (auto fn = TT_BUILTIN_FN("ole32", PropVariantClear, HRESULT, PROPVARIANT *))
        fn(pv);
    else
        memset(pv, 0, sizeof(*pv));
}

}   /* namespace */

/* ------------------------------------------------------------------ Environment & Escapes */

static bool expand_env_w_unbounded(const wstr &src, wstr &out)
{
    auto gev = TT_BUILTIN_FN("kernel32", GetEnvironmentVariableW, DWORD, const WCHAR *, WCHAR *, DWORD);
    if (!gev) return false;
    out.clear();
    if (!tt::try_str_reserve(out, src.size())) return false;
    DWORD saved_gle = tt_get_last_error();
    wstr name, val;
    for (size_t i = 0; i < src.size(); ) {
        if (src[i] == '%') {
            size_t j = src.find((WCHAR)'%', i + 1);
            if (j != wstr::npos && j > i + 1) {
                size_t nlen = j - i - 1;
                if (!tt::try_str_reset_resize(name, nlen)) { tt_set_last_error(saved_gle); return false; }
                memcpy(name.data(), src.data() + i + 1, nlen * sizeof(WCHAR));
                tt_set_last_error(0);
                DWORD need = gev(name.c_str(), nullptr, 0);
                if (need > 0) {
                    if (!tt::try_str_reset_resize(val, need)) { tt_set_last_error(saved_gle); return false; }
                    tt_set_last_error(0);
                    DWORD got = gev(name.c_str(), val.data(), need);
                    if (got < need && (got > 0 || (need == 1 && tt_get_last_error() == 0))) {
                        if (got > 0) {
                            size_t next_sz = 0;
                            if (__builtin_add_overflow(out.size(), (size_t)got, &next_sz) || !tt::try_str_reserve(out, next_sz)) {
                                tt_set_last_error(saved_gle);
                                return false;
                            }
                            out.append(val.data(), got);
                        }
                        i = j + 1;
                        continue;
                    }
                }
            }
        }
        size_t next_sz = 0;
        if (__builtin_add_overflow(out.size(), (size_t)1, &next_sz) || !tt::try_str_reserve(out, next_sz)) {
            tt_set_last_error(saved_gle);
            return false;
        }
        out.push_back(src[i++]);
    }
    tt_set_last_error(saved_gle);
    return true;
}

static WINAPI DWORD tt_DoEnvironmentSubstW(WCHAR *pszSrc, UINT cchSrc)
{
    if (!pszSrc || !cchSrc || cchSrc >= 0x7FFFFFFFu) return (DWORD)(cchSrc & 0xFFFFu);
    size_t slen = 0;
    if (!tt_safe_wcsnlen(pszSrc, cchSrc, &slen)) return (DWORD)(cchSrc & 0xFFFFu);
    wstr src;
    if (!tt::try_str_reset_resize(src, slen)) return (DWORD)(cchSrc & 0xFFFFu);
    if (slen && !tt_peek_copy(src.data(), pszSrc, slen * sizeof(WCHAR))) return (DWORD)(cchSrc & 0xFFFFu);
    auto fn = TT_BUILTIN_FN("kernel32", ExpandEnvironmentStringsW, DWORD, const WCHAR *, WCHAR *, DWORD);
    if (!fn) return (DWORD)(cchSrc & 0xFFFFu);
    DWORD need = fn(src.c_str(), nullptr, 0);
    if (!need || need > cchSrc) return (DWORD)(cchSrc & 0xFFFFu);
    if (need > 0x7FFFu) {
        /* ExpandEnvironmentStringsW clamps dst capacity to UNICODE_STRING_MAX_CHARS (0x7FFF). */
        wstr out;
        if (!expand_env_w_unbounded(src, out) || out.size() + 1 > cchSrc) return (DWORD)(cchSrc & 0xFFFFu);
        size_t write_bytes = 0;
        if (!tt::checked_mul(out.size() + 1, sizeof(WCHAR), &write_bytes) ||
            !tt_mem_writable(pszSrc, write_bytes) ||
            !tt_poke_copy(pszSrc, out.c_str(), write_bytes))
            return (DWORD)(cchSrc & 0xFFFFu);
        return ((DWORD)1 << 16) | ((DWORD)(out.size() + 1) & 0xFFFFu);
    }
    size_t write_bytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &write_bytes) || !tt_mem_writable(pszSrc, write_bytes))
        return (DWORD)(cchSrc & 0xFFFFu);
    std::unique_ptr<WCHAR[]> tmp(new (std::nothrow) WCHAR[need]);
    if (!tmp) return (DWORD)(cchSrc & 0xFFFFu);
    DWORD len = fn(src.c_str(), tmp.get(), need);
    if (len && len <= need && tt_poke_copy(pszSrc, tmp.get(), (size_t)len * sizeof(WCHAR)))
        return ((DWORD)1 << 16) | (len & 0xFFFFu);
    return (DWORD)(cchSrc & 0xFFFFu);
}

static WINAPI DWORD tt_DoEnvironmentSubstA(char *pszSrc, UINT cchSrc)
{
    if (!pszSrc || !cchSrc || cchSrc >= 0x7FFFFFFFu) return (DWORD)(cchSrc & 0xFFFFu);
    size_t slen = 0;
    if (!tt_safe_strnlen(pszSrc, 1, cchSrc, &slen)) return (DWORD)(cchSrc & 0xFFFFu);
    std::string src;
    if (!tt::try_str_reset_resize(src, slen)) return (DWORD)(cchSrc & 0xFFFFu);
    if (slen && !tt_peek_copy(src.data(), pszSrc, slen)) return (DWORD)(cchSrc & 0xFFFFu);
    auto fn = TT_BUILTIN_FN("kernel32", ExpandEnvironmentStringsA, DWORD, const char *, char *, DWORD);
    if (!fn) return (DWORD)(cchSrc & 0xFFFFu);
    DWORD need = fn(src.c_str(), nullptr, 0);
    if (!need || need > cchSrc) return (DWORD)(cchSrc & 0xFFFFu);
    if (!tt_mem_writable(pszSrc, need)) return (DWORD)(cchSrc & 0xFFFFu);
    std::unique_ptr<char[]> tmp(new (std::nothrow) char[need]);
    if (!tmp) return (DWORD)(cchSrc & 0xFFFFu);
    DWORD len = fn(src.c_str(), tmp.get(), need);
    if (len && len <= need && tt_poke_copy(pszSrc, tmp.get(), len))
        return ((DWORD)1 << 16) | (len & 0xFFFFu);
    return (DWORD)(cchSrc & 0xFFFFu);
}

static WINAPI DWORD tt_DoEnvironmentSubst(WCHAR *pszSrc, UINT cchSrc)
{
    return tt_DoEnvironmentSubstW(pszSrc, cchSrc);
}

static WINAPI DWORD tt_CheckEscapesW(WCHAR *psz, DWORD cch)
{
    size_t bytes = 0;
    if (!psz || !cch || !tt::checked_mul((size_t)cch, sizeof(WCHAR), &bytes)) return 0;
    if (!tt_mem_writable(psz, bytes)) return 0;
    size_t len = 0;
    if (!tt_safe_wcsnlen(psz, cch, &len)) return 0;
    bool needs_quote = false;
    for (size_t i = 0; i < len; i++) {
        WCHAR c = psz[i];
        if (c == u' ' || c == u'"' || c == u',' || c == u';' || c == u'^') { needs_quote = true; break; }
    }
    if (needs_quote && len + 3 <= cch) {
        memmove(psz + 1, psz, len * sizeof(WCHAR));
        psz[0] = u'"';
        psz[len + 1] = u'"';
        psz[len + 2] = 0;
        return (DWORD)(len + 2);
    }
    return (DWORD)len;
}

static WINAPI DWORD tt_CheckEscapesA(char *psz, DWORD cch)
{
    if (!psz || !cch) return 0;
    if (!tt_mem_writable(psz, cch)) return 0;
    size_t len = 0;
    if (!tt_safe_strnlen(psz, 1, cch, &len)) return 0;
    bool needs_quote = false;
    for (size_t i = 0; i < len; i++) {
        char c = psz[i];
        if (c == ' ' || c == '"' || c == ',' || c == ';' || c == '^') { needs_quote = true; break; }
    }
    if (needs_quote && len + 3 <= cch) {
        memmove(psz + 1, psz, len);
        psz[0] = '"';
        psz[len + 1] = '"';
        psz[len + 2] = 0;
        return (DWORD)(len + 2);
    }
    return (DWORD)len;
}

static WINAPI BOOL tt_RegenerateUserEnvironment(void **ppEnv, BOOL bSetCurrentEnv)
{
    if (ppEnv) {
        if (!tt_mem_writable(ppEnv, sizeof(*ppEnv))) return FALSE;
        auto get_env = TT_BUILTIN_FN("kernel32", GetEnvironmentStringsW, WCHAR *);
        auto free_env = TT_BUILTIN_FN("kernel32", FreeEnvironmentStringsW, BOOL, WCHAR *);
        if (get_env && free_env) {
            WCHAR *src = get_env();
            if (src) {
                size_t n = 0;
                while (!(src[n] == 0 && src[n + 1] == 0) && n < 262144) n++;
                size_t bytes = (n + 2) * sizeof(WCHAR);
                WCHAR *copy = (WCHAR *)tt_heap_alloc(bytes, false);
                if (copy) {
                    memcpy(copy, src, n * sizeof(WCHAR));
                    copy[n] = 0;
                    copy[n + 1] = 0;
                }
                free_env(src);
                *ppEnv = copy;
                return copy != nullptr ? TRUE : FALSE;
            }
        }
        *ppEnv = nullptr;
    }
    (void)bSetCurrentEnv;
    return TRUE;
}

/* ------------------------------------------------------------------ Drives, Directories, Files */

static WINAPI int tt_DriveType(int iDrive)
{
    if (iDrive < 0 || iDrive > 25) return 1 /* DRIVE_NO_ROOT_DIR */;
    WCHAR root[4] = { (WCHAR)(u'A' + iDrive), u':', u'\\', 0 };
    auto fn = TT_BUILTIN_FN("kernel32", GetDriveTypeW, UINT, const WCHAR *);
    return fn ? (int)fn(root) : 0;
}

static WINAPI int tt_RealDriveType(int iDrive, BOOL fOKToHitNet)
{
    (void)fOKToHitNet;
    return tt_DriveType(iDrive);
}

static WINAPI int tt_IsNetDrive(int iDrive)
{
    if (tt_DriveType(iDrive) == 4 /* DRIVE_REMOTE */) return 1;
    if (iDrive >= 0 && iDrive < 26) tt_set_last_error(2250 /* ERROR_NOT_CONNECTED */);
    return 0;
}

static WINAPI BOOL tt_IsLFNDriveW(const WCHAR *pszPath)
{
    auto fn = TT_BUILTIN_FN("kernel32", GetVolumeInformationW, BOOL, const WCHAR *, WCHAR *, DWORD, DWORD *, DWORD *, DWORD *, WCHAR *, DWORD);
    if (!fn) return TRUE;
    WCHAR root[4] = { 0 };
    const WCHAR *use = nullptr;
    if (pszPath) {
        wstr p;
        if (!safe_read_w(pszPath, p)) return FALSE;
        if (p.size() >= 2 && p[1] == u':') {
            root[0] = p[0]; root[1] = u':'; root[2] = u'\\'; root[3] = 0;
            use = root;
        } else if (!p.empty()) {
            use = p.c_str();
        }
    }
    DWORD max_comp = 0;
    if (!fn(use, nullptr, 0, nullptr, &max_comp, nullptr, nullptr, 0)) return FALSE;
    return max_comp > 12 ? TRUE : FALSE;
}

static WINAPI BOOL tt_IsLFNDriveA(const char *pszPath)
{
    if (!pszPath) return tt_IsLFNDriveW(nullptr);
    std::string s;
    if (!safe_read_a(pszPath, s)) return FALSE;
    wstr w = acp_to_wstr(s.c_str());
    return tt_IsLFNDriveW(w.c_str());
}

static WINAPI BOOL tt_IsLFNDrive(const WCHAR *pszPath) { return tt_IsLFNDriveW(pszPath); }

static WINAPI DWORD tt_SheChangeDirW(WCHAR *pszPath)
{
    if (!pszPath) return ERROR_INVALID_PARAMETER;
    wstr p;
    if (!safe_read_w(pszPath, p)) return ERROR_INVALID_PARAMETER;
    auto fn = TT_BUILTIN_FN("kernel32", SetCurrentDirectoryW, BOOL, const WCHAR *);
    if (!fn) return ERROR_CALL_NOT_IMPLEMENTED;
    return fn(p.c_str()) ? 0 : tt_get_last_error();
}

static WINAPI DWORD tt_SheChangeDirA(char *pszPath)
{
    if (!pszPath) return ERROR_INVALID_PARAMETER;
    std::string p;
    if (!safe_read_a(pszPath, p)) return ERROR_INVALID_PARAMETER;
    auto fn = TT_BUILTIN_FN("kernel32", SetCurrentDirectoryA, BOOL, const char *);
    if (!fn) return ERROR_CALL_NOT_IMPLEMENTED;
    return fn(p.c_str()) ? 0 : tt_get_last_error();
}

static WINAPI DWORD tt_SheGetDirW(DWORD iDrive, WCHAR *pszBuf)
{
    if (!pszBuf || !tt_mem_writable(pszBuf, 260 * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
    if (iDrive == 0) {
        auto gcd = TT_BUILTIN_FN("kernel32", GetCurrentDirectoryW, DWORD, DWORD, WCHAR *);
        if (!gcd) return ERROR_CALL_NOT_IMPLEMENTED;
        DWORD ret = gcd(260, pszBuf);
        if (ret == 0) return tt_get_last_error() ? tt_get_last_error() : ERROR_PATH_NOT_FOUND;
        if (ret >= 260) return ERROR_INSUFFICIENT_BUFFER;
        return 0;
    }
    if (iDrive > 26) return ERROR_INVALID_DRIVE;
    if (tt_DriveType((int)(iDrive - 1)) == 1 /* DRIVE_NO_ROOT_DIR */) return ERROR_INVALID_DRIVE;
    /* Query per-drive current directory without mutating process-wide CWD (thread-safe). */
    WCHAR spec[4] = { (WCHAR)(u'A' + (iDrive - 1)), u':', u'.', 0 };
    auto gfp = TT_BUILTIN_FN("kernel32", GetFullPathNameW, DWORD, const WCHAR *, DWORD, WCHAR *, WCHAR **);
    if (!gfp) return ERROR_CALL_NOT_IMPLEMENTED;
    DWORD ret = gfp(spec, 260, pszBuf, nullptr);
    if (ret == 0) return tt_get_last_error() ? tt_get_last_error() : ERROR_PATH_NOT_FOUND;
    if (ret >= 260) return ERROR_INSUFFICIENT_BUFFER;
    return 0;
}

static WINAPI DWORD tt_SheGetDirA(DWORD iDrive, char *pszBuf)
{
    if (!pszBuf || !tt_mem_writable(pszBuf, 260)) return ERROR_INVALID_PARAMETER;
    WCHAR wbuf[260] = { 0 };
    DWORD rc = tt_SheGetDirW(iDrive, wbuf);
    if (rc != 0) return rc;
    return wstr_to_acp_buf(wbuf, pszBuf, 260) ? 0 : ERROR_INSUFFICIENT_BUFFER;
}

static WINAPI BOOL tt_Win32DeleteFile(const WCHAR *pszPath)
{
    if (!pszPath) return FALSE;
    wstr p;
    if (!safe_read_w(pszPath, p)) return FALSE;
    auto fn = TT_BUILTIN_FN("kernel32", DeleteFileW, BOOL, const WCHAR *);
    return fn ? fn(p.c_str()) : FALSE;
}

static WINAPI HRESULT tt_SHIsFileAvailableOffline(const WCHAR *pwszPath, DWORD *pdwStatus)
{
    if (!pwszPath) return E_INVALIDARG;
    wstr p;
    if (!safe_read_w(pwszPath, p) || p.empty()) return E_INVALIDARG;
    if (pdwStatus) {
        if (!tt_mem_writable(pdwStatus, sizeof(*pdwStatus))) return E_INVALIDARG;
        *pdwStatus = 0;
    }
    /* Local files / non-CSC paths return E_FAIL / S_OK with 0 status (not offline-cached share) */
    if (p.size() >= 2 && p[0] == u'\\' && p[1] == u'\\')
        return (HRESULT)0x80070002 /* ERROR_FILE_NOT_FOUND */;
    return S_OK;
}

/* ------------------------------------------------------------------ Path Helpers */

static WINAPI int tt_PathCleanupSpec(const WCHAR *pszDir, WCHAR *pszSpec)
{
    if (!pszSpec) return (int)0x80000000u /* PCS_FATAL */;
    wstr spec;
    if (!safe_read_w(pszSpec, spec, 260)) return (int)0x80000000u;
    size_t dir_len = 0;
    if (pszDir) {
        wstr dir;
        if (!safe_read_w(pszDir, dir, 260)) return (int)0x80000000u;
        dir_len = dir.size();
    }
    if (!tt_mem_writable(pszSpec, (spec.size() + 1) * sizeof(WCHAR))) return (int)0x80000000u;

    int rc = 0;
    size_t out_i = 0;
    for (size_t i = 0; i < spec.size(); i++) {
        WCHAR c = spec[i];
        bool bad = (c < 0x20 || c == u'\\' || c == u'/' || c == u':' || c == u'*' ||
                    c == u'?' || c == u'"' || c == u'<' || c == u'>' || c == u'|');
        if (bad) {
            rc |= 0x00000002 /* PCS_REMOVEDCHAR */;
            continue;
        }
        if (dir_len + out_i >= 259) {
            rc |= 0x80000000 /* PCS_FATAL */ | 0x00000008 /* PCS_PATHTOOLONG */;
            break;
        }
        pszSpec[out_i++] = c;
    }
    pszSpec[out_i] = 0;
    return rc;
}

static WINAPI void tt_PathGetShortPath(WCHAR *pszLongPath)
{
    if (!pszLongPath) { tt_set_last_error(ERROR_INVALID_PARAMETER); return; }
    wstr src;
    if (!safe_read_w(pszLongPath, src, 260) || src.empty()) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return; }
    auto fn = TT_BUILTIN_FN("kernel32", GetShortPathNameW, DWORD, const WCHAR *, WCHAR *, DWORD);
    if (!fn) return;
    WCHAR out[260] = { 0 };
    DWORD n = fn(src.c_str(), out, 260);
    if (n > 0 && n < 260 && tt_mem_writable(pszLongPath, (size_t)(n + 1) * sizeof(WCHAR)))
        memcpy(pszLongPath, out, (size_t)(n + 1) * sizeof(WCHAR));
}

static WINAPI BOOL tt_PathIsExe(const WCHAR *szfile)
{
    if (!szfile) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    wstr s;
    if (!safe_read_w(szfile, s)) return FALSE;
    return (ends_with_ci(s, (const WCHAR *)u".exe") || ends_with_ci(s, (const WCHAR *)u".com") ||
            ends_with_ci(s, (const WCHAR *)u".bat") || ends_with_ci(s, (const WCHAR *)u".cmd") ||
            ends_with_ci(s, (const WCHAR *)u".pif")) ? TRUE : FALSE;
}

static bool make_unique_path_impl(WCHAR *pszUniqueName, UINT cchMax, const WCHAR *pszDir, const WCHAR *pszShort, const WCHAR *pszLong, bool split_path = false)
{
    size_t bytes = 0;
    if (!pszUniqueName || !cchMax || !pszDir || !tt::checked_mul((size_t)cchMax, sizeof(WCHAR), &bytes) || !tt_mem_writable(pszUniqueName, bytes))
        return false;
    size_t read_lim = (size_t)cchMax < 32760u ? (size_t)cchMax : 32760u;
    wstr dir, sname, lname;
    if (!safe_read_w(pszDir, dir, read_lim)) return false;
    if (pszLong && !safe_read_w(pszLong, lname, read_lim)) return false;
    if (lname.empty() && pszShort) {
        if (!safe_read_w(pszShort, sname, read_lim)) return false;
        lname = std::move(sname);
    }
    if (lname.empty()) {
        if (!split_path) return false;
        size_t sep = dir.find_last_of((const WCHAR *)u"\\/");
        if (sep != wstr::npos) {
            lname = dir.substr(sep + 1);
            dir.resize(sep + 1);
        } else {
            lname = std::move(dir);
            dir.clear();
        }
        if (lname.empty()) return false;
    }
    wstr base = dir;
    if (!base.empty() && base.back() != u'\\' && base.back() != u'/') base.push_back(u'\\');
    size_t dot = lname.rfind(u'.');
    wstr stem = (dot != wstr::npos && dot > 0) ? lname.substr(0, dot) : lname;
    wstr ext  = (dot != wstr::npos && dot > 0) ? lname.substr(dot) : wstr{};
    wstr cand = base + lname;
    if (cand.size() >= (size_t)cchMax) return false;
    for (int idx = 2; file_exists_w(cand) && idx < 10000; idx++) {
        char num[32];
        snprintf(num, sizeof(num), " (%d)", idx);
        wstr wnum;
        for (char *c = num; *c; c++) wnum.push_back((WCHAR)(unsigned char)*c);
        cand = base + stem + wnum + ext;
        if (cand.size() >= (size_t)cchMax) return false;
    }
    memcpy(pszUniqueName, cand.c_str(), (cand.size() + 1) * sizeof(WCHAR));
    return true;
}

static WINAPI BOOL tt_PathYetAnotherMakeUniqueName(WCHAR *pszUniqueName, const WCHAR *pszPath, const WCHAR *pszShort, const WCHAR *pszFileSpec)
{
    return make_unique_path_impl(pszUniqueName, 260u, pszPath, pszShort, pszFileSpec, true) ? TRUE : FALSE;
}

static WINAPI BOOL tt_PathMakeUniqueName(WCHAR *pszUniqueName, UINT cchMax, const WCHAR *pszTemplate, const WCHAR *pszLongPlate, const WCHAR *pszDir)
{
    return make_unique_path_impl(pszUniqueName, cchMax, pszDir, pszTemplate, pszLongPlate) ? TRUE : FALSE;
}

static WINAPI void tt_PathQualify(WCHAR *psz)
{
    if (!psz) return;
    wstr s;
    if (!safe_read_w(psz, s, 260) || s.empty()) return;
    auto gfp = TT_BUILTIN_FN("kernel32", GetFullPathNameW, DWORD, const WCHAR *, DWORD, WCHAR *, WCHAR **);
    if (!gfp) return;
    WCHAR out[260] = { 0 };
    DWORD n = gfp(s.c_str(), 260, out, nullptr);
    if (n > 0 && n < 260 && tt_mem_writable(psz, (size_t)(n + 1) * sizeof(WCHAR)))
        memcpy(psz, out, (size_t)(n + 1) * sizeof(WCHAR));
}

static WINAPI int tt_PathResolve(WCHAR *pszPath, const WCHAR **dirs, UINT fFlags)
{
    if (!pszPath) return FALSE;
    wstr p;
    if (!safe_read_w(pszPath, p, 260) || p.empty()) return FALSE;
    if (!tt_mem_writable(pszPath, 260 * sizeof(WCHAR))) return FALSE;

    bool qualified = (p.size() >= 2 && p[1] == u':') || (p.size() >= 2 && p[0] == u'\\' && p[1] == u'\\');
    /* Without PRF_VERIFYEXISTS (which PRF_TRYPROGRAMEXTENSIONS includes), PathResolve does not touch disk */
    if (!(fFlags & 0x0001 /* PRF_VERIFYEXISTS */)) {
        if (qualified) return TRUE;
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }

    /* Normalize trailing dots on filename components (e.g. "shellpath.lnk." -> "shellpath.lnk") */
    while (p.size() > 1 && p.back() == u'.' && p[p.size() - 2] != u'\\' && p[p.size() - 2] != u'/' && p[p.size() - 2] != u'.')
        p.pop_back();

    bool no_lnk = (fFlags & 0x0008 /* PRF_DONTFINDLNK */) != 0;
    static const WCHAR *const exts_all[] = {
        (const WCHAR *)u"", (const WCHAR *)u".pif", (const WCHAR *)u".com",
        (const WCHAR *)u".exe", (const WCHAR *)u".bat", (const WCHAR *)u".lnk", (const WCHAR *)u".cmd"
    };
    /* Windows PRF_DONTFINDLNK skips .lnk and .cmd */
    static const WCHAR *const exts_nolnk[] = {
        (const WCHAR *)u"", (const WCHAR *)u".pif", (const WCHAR *)u".com",
        (const WCHAR *)u".exe", (const WCHAR *)u".bat"
    };
    const WCHAR *const *exts = no_lnk ? exts_nolnk : exts_all;
    size_t ext_cnt = no_lnk ? (sizeof(exts_nolnk) / sizeof(exts_nolnk[0])) : (sizeof(exts_all) / sizeof(exts_all[0]));

    auto try_candidate = [&](const wstr &base) -> bool {
        bool has_ext = false;
        size_t sl = base.find_last_of(W(u"\\/"));
        size_t dt = base.rfind(u'.');
        if (dt != wstr::npos && (sl == wstr::npos || dt > sl)) has_ext = true;
        size_t limit = has_ext ? 1 : ext_cnt;
        for (size_t i = 0; i < limit; i++) {
            wstr c = base + exts[i];
            if (file_exists_w(c) && c.size() < 260) {
                memcpy(pszPath, c.c_str(), (c.size() + 1) * sizeof(WCHAR));
                return true;
            }
        }
        return false;
    };

    /* 1. Fully qualified path */
    if (qualified) {
        if (try_candidate(p)) return TRUE;
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }

    /* 2. Explicit search dirs (never implicitly search current directory) */
    if (dirs) {
        for (size_t i = 0; ; i++) {
            void *dp_raw = nullptr;
            if (!tt_peek_ptr(dirs + i, &dp_raw) || !dp_raw) break;
            const WCHAR *dp = (const WCHAR *)dp_raw;
            size_t dlen = 0;
            if (!tt_peek_len(dp, &dlen) || dlen == 0) continue;
            wstr d;
            if (!tt::try_str_reset_resize(d, dlen)) continue;
            if (!tt_peek_copy(d.data(), dp, dlen * sizeof(WCHAR))) continue;
            if (d.back() != u'\\' && d.back() != u'/') d.push_back(u'\\');
            if (try_candidate(d + p)) return TRUE;
        }
    }

    /* 3. PATH environment variable */
    auto ge = TT_BUILTIN_FN("kernel32", GetEnvironmentVariableW, DWORD, const WCHAR *, WCHAR *, DWORD);
    if (ge) {
        DWORD need = ge((const WCHAR *)u"PATH", nullptr, 0);
        for (int tries = 0; tries < 4 && need > 0; tries++) {
            std::unique_ptr<WCHAR[]> penv(new (std::nothrow) WCHAR[need]);
            if (!penv) break;
            DWORD got = ge((const WCHAR *)u"PATH", penv.get(), need);
            if (got > 0 && got < need) {
                wstr all;
                if (tt::try_str_reset_resize(all, got)) {
                    memcpy(all.data(), penv.get(), got * sizeof(WCHAR));
                    size_t pos = 0;
                    while (pos < all.size()) {
                        size_t semi = all.find(u';', pos);
                        wstr d = (semi == wstr::npos) ? all.substr(pos) : all.substr(pos, semi - pos);
                        if (!d.empty()) {
                            if (d.back() != u'\\' && d.back() != u'/') d.push_back(u'\\');
                            if (try_candidate(d + p)) return TRUE;
                        }
                        if (semi == wstr::npos) break;
                        pos = semi + 1;
                    }
                }
                break;
            }
            if (got >= need) { need = got; continue; }
            break;
        }
    }

    tt_set_last_error(ERROR_FILE_NOT_FOUND);
    return FALSE;
}

static WINAPI HRESULT tt_SHPathPrepareForWriteW(HWND hwnd, tt::IUnknown *punkEnableModless, const WCHAR *pszPath, DWORD dwFlags)
{
    (void)hwnd; (void)punkEnableModless;
    if (!pszPath) return E_INVALIDARG;
    wstr p;
    if (!safe_read_w(pszPath, p) || p.empty()) return E_INVALIDARG;

    /* Strip filename component FIRST when SHPPFW_IGNOREFILENAME is set */
    if (dwFlags & 0x00000004 /* SHPPFW_IGNOREFILENAME */) {
        size_t pos = p.find_last_of(W(u"\\/"));
        if (pos == wstr::npos) return E_INVALIDARG;
        p = p.substr(0, pos);
        if (p.size() == 2 && p[1] == u':') p.push_back(u'\\');
        if (p.empty()) return E_INVALIDARG;
    }

    auto gfa = TT_BUILTIN_FN("kernel32", GetFileAttributesW, DWORD, const WCHAR *);
    if (!gfa) return E_FAIL;
    DWORD attr = gfa(p.c_str());
    if (attr != 0xFFFFFFFFu) {
        if (attr & 0x10 /* FILE_ATTRIBUTE_DIRECTORY */) return S_OK;
        return (HRESULT)0x8007010B /* HRESULT_FROM_WIN32(ERROR_DIRECTORY) */;
    }
    if (dwFlags & 0x00000001 /* SHPPFW_DIRCREATE */) {
        bool qualified = (p.size() >= 3 && p[1] == u':' && (p[2] == u'\\' || p[2] == u'/')) ||
                         (p.size() >= 2 && p[0] == u'\\' && p[1] == u'\\');
        if (!qualified) return (HRESULT)0x80070003 /* HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND) */;
        auto scd = TT_BUILTIN_FN("shell32", SHCreateDirectoryExW, int, HWND, const WCHAR *, void *);
        if (!scd) return E_FAIL;
        int rc = scd(hwnd, p.c_str(), nullptr);
        if (rc == 0 || rc == ERROR_ALREADY_EXISTS || rc == ERROR_FILE_EXISTS) return S_OK;
        return (HRESULT)(0x80070000u | (rc & 0xFFFFu));
    }
    return (HRESULT)0x80070003 /* HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND) */;
}

static WINAPI HRESULT tt_SHPathPrepareForWriteA(HWND hwnd, tt::IUnknown *punkEnableModless, const char *pszPath, DWORD dwFlags)
{
    if (!pszPath) return E_INVALIDARG;
    std::string s;
    if (!safe_read_a(pszPath, s)) return E_INVALIDARG;
    wstr w = acp_to_wstr(s.c_str());
    return tt_SHPathPrepareForWriteW(hwnd, punkEnableModless, w.c_str(), dwFlags);
}

/* ------------------------------------------------------------------ Recycle Bin (strictly prefix-scoped) */

/* the bin could not be listed, or not to its end */
static HRESULT list_hr(int e) { return (HRESULT)(0x80070000u | tt_errno_to_win(e)); }
struct bin_item { std::string file, info; };
/* what lies in the bin and comes from scope; S_OK or the first folder's error, with what was found all the same */
static HRESULT bin_items(const std::string &scope, std::vector<bin_item> &items)
{
    HRESULT hr = S_OK;
    for (const tt_trash &t : tt_trash_places(scope)) {
        const std::string info_dir = t.dir + "/info/";
        DIR *d = opendir(info_dir.c_str());
        if (!d) { if (errno != ENOENT && hr == S_OK) hr = list_hr(errno); continue; }
        while (struct dirent *e = tt_readdir(d)) {
            std::string nm(e->d_name);
            if (nm.size() <= 10 || nm.compare(nm.size() - 10, 10, ".trashinfo") != 0) continue;
            std::string item_name = nm.substr(0, nm.size() - 10);
            if (!is_safe_trash_item_name(item_name)) continue;
            std::string orig;
            if (!read_trashinfo_orig_path(info_dir + nm, t.top, orig)) continue;
            if (!path_has_prefix(orig, scope)) continue;
            items.push_back({ t.dir + "/files/" + item_name, info_dir + nm });
        }
        if (errno && hr == S_OK) hr = list_hr(errno);
        closedir(d);
    }
    return hr;
}
static WINAPI HRESULT tt_SHQueryRecycleBinW(const WCHAR *pszRootPath, SHQUERYRBINFO_s32 *pSHQueryRBInfo)
{
    if (!pSHQueryRBInfo || !tt_mem_writable(pSHQueryRBInfo, sizeof(DWORD))) return E_INVALIDARG;
    if (pSHQueryRBInfo->cbSize < sizeof(SHQUERYRBINFO_s32) || !tt_mem_writable(pSHQueryRBInfo, sizeof(SHQUERYRBINFO_s32)))
        return E_INVALIDARG;
    wstr root_str;
    if (pszRootPath && !safe_read_w(pszRootPath, root_str)) return E_INVALIDARG;
    pSHQueryRBInfo->i64Size = 0;
    pSHQueryRBInfo->i64NumItems = 0;

    std::string scope = recycle_scope_unix_prefix(root_str);
    if (scope.empty()) return S_OK;

    std::vector<bin_item> items;
    if (HRESULT hr = bin_items(scope, items)) return hr;
    int64_t total_size = 0, total_items = (int64_t)items.size();
    for (const bin_item &i : items) total_size += recursive_path_size(i.file);
    pSHQueryRBInfo->i64Size = total_size;
    pSHQueryRBInfo->i64NumItems = total_items;
    return S_OK;
}

static WINAPI HRESULT tt_SHQueryRecycleBinA(const char *pszRootPath, SHQUERYRBINFO_s32 *pSHQueryRBInfo)
{
    if (!pszRootPath) return tt_SHQueryRecycleBinW(nullptr, pSHQueryRBInfo);
    std::string s;
    if (!safe_read_a(pszRootPath, s)) return E_INVALIDARG;
    wstr w = acp_to_wstr(s.c_str());
    return tt_SHQueryRecycleBinW(w.c_str(), pSHQueryRBInfo);
}

static WINAPI HRESULT tt_SHEmptyRecycleBinW(HWND hwnd, const WCHAR *pszRootPath, DWORD dwFlags)
{
    (void)hwnd; (void)dwFlags;
    wstr root_str;
    if (pszRootPath && !safe_read_w(pszRootPath, root_str)) return E_INVALIDARG;
    std::string scope = recycle_scope_unix_prefix(root_str);
    if (scope.empty()) return S_OK;

    std::vector<bin_item> doomed;
    const HRESULT hr = bin_items(scope, doomed);
    for (const bin_item &i : doomed) {
        recursive_unlink(i.file);
        unlink(i.info.c_str());
    }
    return hr;
}

static WINAPI HRESULT tt_SHEmptyRecycleBinA(HWND hwnd, const char *pszRootPath, DWORD dwFlags)
{
    if (!pszRootPath) return tt_SHEmptyRecycleBinW(hwnd, nullptr, dwFlags);
    std::string s;
    if (!safe_read_a(pszRootPath, s)) return E_INVALIDARG;
    wstr w = acp_to_wstr(s.c_str());
    return tt_SHEmptyRecycleBinW(hwnd, w.c_str(), dwFlags);
}

static WINAPI HRESULT tt_SHUpdateRecycleBinIcon()
{
    auto notify = TT_BUILTIN_FN("shell32", SHChangeNotify, void, LONG, UINT, const void *, const void *);
    if (notify) notify(0x00008000L /* SHCNE_UPDATEIMAGE */, 0u, nullptr, nullptr);
    return 1 /* S_FALSE (Win11 26100) */;
}

/* ------------------------------------------------------------------ FindExecutable / Command Template / UNC / WOWShellExecute */

static WINAPI HINSTANCE tt_FindExecutableW(const WCHAR *lpFile, const WCHAR *lpDirectory, WCHAR *lpResult)
{
    if (!lpResult || !tt_mem_writable(lpResult, 260 * sizeof(WCHAR))) return (HINSTANCE)(uintptr_t)2 /* SE_ERR_FNF */;
    lpResult[0] = 0;
    if (!lpFile) return (HINSTANCE)(uintptr_t)2 /* SE_ERR_FNF */;
    wstr file;
    if (!safe_read_w(lpFile, file) || file.empty()) return (HINSTANCE)(uintptr_t)2;

    wstr cand = file;
    if (lpDirectory) {
        wstr dir;
        if (safe_read_w(lpDirectory, dir) && !dir.empty() &&
            !(file.size() >= 2 && file[1] == u':') && !(file.size() >= 2 && file[0] == u'\\' && file[1] == u'\\')) {
            if (dir.back() != u'\\' && dir.back() != u'/') dir.push_back(u'\\');
            cand = dir + file;
        }
    }
    auto gfp = TT_BUILTIN_FN("kernel32", GetFullPathNameW, DWORD, const WCHAR *, DWORD, WCHAR *, WCHAR **);
    if (gfp) {
        DWORD need = gfp(cand.c_str(), 0, nullptr, nullptr);
        for (int tries = 0; tries < 4 && need > 0; tries++) {
            wstr full_buf;
            if (!tt::try_str_reset_resize(full_buf, need)) break;
            DWORD n = gfp(cand.c_str(), need, full_buf.data(), nullptr);
            if (n > 0 && n < need) { full_buf.resize(n); cand = std::move(full_buf); break; }
            if (n >= need) { need = n; continue; }
            break;
        }
    }

    if (!file_exists_w(cand)) {
        /* Search lpDirectory, CWD, System32, Windows, and PATH — NOT the calling EXE's directory (Windows FindExecutable) */
        auto sp = TT_BUILTIN_FN("kernel32", SearchPathW, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, DWORD, WCHAR *, WCHAR **);
        auto gcd = TT_BUILTIN_FN("kernel32", GetCurrentDirectoryW, DWORD, DWORD, WCHAR *);
        auto gsd = TT_BUILTIN_FN("kernel32", GetSystemDirectoryW, UINT, WCHAR *, UINT);
        auto gwd = TT_BUILTIN_FN("kernel32", GetWindowsDirectoryW, UINT, WCHAR *, UINT);
        auto gev = TT_BUILTIN_FN("kernel32", GetEnvironmentVariableW, DWORD, const WCHAR *, WCHAR *, DWORD);
        wstr spath;
        auto add_dir = [&](const wstr &d) { if (!d.empty()) { if (!spath.empty()) spath.push_back(u';'); spath += d; } };
        if (lpDirectory) { wstr d; if (safe_read_w(lpDirectory, d)) add_dir(d); }
        if (gcd) {
            DWORD cn = gcd(0, nullptr);
            for (int tries = 0; tries < 4 && cn > 0; tries++) {
                wstr cv;
                if (!tt::try_str_reset_resize(cv, cn)) break;
                DWORD got = gcd(cn, cv.data());
                if (got > 0 && got < cn) { cv.resize(got); add_dir(cv); break; }
                if (got >= cn) { cn = got; continue; }
                break;
            }
        }
        WCHAR tmp[512];
        if (gsd) { UINT n = gsd(tmp, 512); if (n > 0 && n < 512) add_dir(wstr(tmp, n)); }
        if (gwd) { UINT n = gwd(tmp, 512); if (n > 0 && n < 512) add_dir(wstr(tmp, n)); }
        if (gev) {
            DWORD pn = gev((const WCHAR *)u"PATH", nullptr, 0);
            for (int tries = 0; tries < 4 && pn > 0; tries++) {
                wstr pv;
                if (!tt::try_str_reset_resize(pv, pn)) break;
                DWORD got = gev((const WCHAR *)u"PATH", pv.data(), pn);
                if (got > 0 && got < pn) { pv.resize(got); add_dir(pv); break; }
                if (got >= pn) { pn = got; continue; }
                break;
            }
        }
        bool got_path = false;
        if (sp && !spath.empty()) {
            DWORD need = sp(spath.c_str(), file.c_str(), (const WCHAR *)u".exe", 0, nullptr, nullptr);
            for (int tries = 0; tries < 4 && need > 0; tries++) {
                wstr found;
                if (!tt::try_str_reset_resize(found, need)) break;
                DWORD n = sp(spath.c_str(), file.c_str(), (const WCHAR *)u".exe", need, found.data(), nullptr);
                if (n > 0 && n < need) { found.resize(n); cand = std::move(found); got_path = true; break; }
                if (n >= need) { need = n; continue; }
                break;
            }
        }
        if (!got_path) return (HINSTANCE)(uintptr_t)2 /* SE_ERR_FNF */;
    }

    if (tt_PathIsExe(cand.c_str())) {
        size_t n = cand.size() < 259 ? cand.size() : 259;
        memcpy(lpResult, cand.c_str(), n * sizeof(WCHAR));
        lpResult[n] = 0;
        return (HINSTANCE)(uintptr_t)42; /* > 32 indicates success */
    }

    /* Look up file extension association via shlwapi!AssocQueryStringW */
    size_t slash = cand.find_last_of((const WCHAR *)u"\\/");
    size_t dot = cand.rfind(u'.');
    if (dot != wstr::npos && (slash == wstr::npos || dot > slash)) {
        wstr ext = cand.substr(dot);
        auto aqs = TT_BUILTIN_FN("shlwapi", AssocQueryStringW, HRESULT, DWORD, DWORD, const WCHAR *, const WCHAR *, WCHAR *, DWORD *);
        if (aqs) {
            DWORD len = 260;
            if (aqs(0x400 /* ASSOCF_INIT_IGNOREUNKNOWN */, 2 /* ASSOCSTR_EXECUTABLE */, ext.c_str(), (const WCHAR *)u"open", lpResult, &len) == S_OK && lpResult[0])
                return (HINSTANCE)(uintptr_t)42;
            len = 260;
            if (aqs(0x400 /* ASSOCF_INIT_IGNOREUNKNOWN */, 2 /* ASSOCSTR_EXECUTABLE */, ext.c_str(), nullptr, lpResult, &len) == S_OK && lpResult[0])
                return (HINSTANCE)(uintptr_t)42;
        }
    }
    return (HINSTANCE)(uintptr_t)31 /* SE_ERR_NOASSOC */;
}

static WINAPI HINSTANCE tt_FindExecutableA(const char *lpFile, const char *lpDirectory, char *lpResult)
{
    if (!lpResult || !tt_mem_writable(lpResult, 260)) return (HINSTANCE)(uintptr_t)2;
    lpResult[0] = 0;
    if (!lpFile) return (HINSTANCE)(uintptr_t)2;
    std::string sf, sd;
    if (!safe_read_a(lpFile, sf)) return (HINSTANCE)(uintptr_t)2;
    wstr wf = acp_to_wstr(sf.c_str());
    wstr wd;
    if (lpDirectory && safe_read_a(lpDirectory, sd)) wd = acp_to_wstr(sd.c_str());
    WCHAR wres[260] = { 0 };
    HINSTANCE h = tt_FindExecutableW(wf.c_str(), lpDirectory ? wd.c_str() : nullptr, wres);
    if ((uintptr_t)h > 32) wstr_to_acp_buf(wres, lpResult, 260);
    return h;
}

static WINAPI HRESULT tt_SHEvaluateSystemCommandTemplate(const WCHAR *pszCmdTemplate, WCHAR **ppszApplication, WCHAR **ppszCommandLine, WCHAR **ppszParameters)
{
    if (!ppszApplication || !tt_mem_writable(ppszApplication, sizeof(*ppszApplication)))
        return E_POINTER;
    if (ppszCommandLine && !tt_mem_writable(ppszCommandLine, sizeof(*ppszCommandLine)))
        return E_POINTER;
    if (ppszParameters && !tt_mem_writable(ppszParameters, sizeof(*ppszParameters)))
        return E_POINTER;
    *ppszApplication = nullptr;
    if (ppszCommandLine) *ppszCommandLine = nullptr;
    if (ppszParameters) *ppszParameters = nullptr;
    if (!pszCmdTemplate) return E_INVALIDARG;

    wstr raw;
    if (!safe_read_w(pszCmdTemplate, raw)) return E_INVALIDARG;
    /* Expand environment variables if present */
    auto exp = TT_BUILTIN_FN("kernel32", ExpandEnvironmentStringsW, DWORD, const WCHAR *, WCHAR *, DWORD);
    wstr expanded = raw;
    if (exp && raw.find(u'%') != wstr::npos) {
        DWORD need = exp(raw.c_str(), nullptr, 0);
        for (int tries = 0; tries < 4 && need > 0; tries++) {
            std::unique_ptr<WCHAR[]> tmp(new (std::nothrow) WCHAR[need]);
            if (!tmp) return E_OUTOFMEMORY;
            DWORD got = exp(raw.c_str(), tmp.get(), need);
            if (got > 0 && got <= need) {
                size_t elen = got > 0 && tmp[got - 1] == 0 ? (size_t)(got - 1) : (size_t)got;
                if (!tt::try_str_reset_resize(expanded, elen)) return E_OUTOFMEMORY;
                if (elen) memcpy(expanded.data(), tmp.get(), elen * sizeof(WCHAR));
                break;
            }
            if (got > need) { need = got; continue; }
            break;
        }
    }
    /* Skip leading spaces */
    size_t pos = 0;
    while (pos < expanded.size() && (expanded[pos] == u' ' || expanded[pos] == u'\t')) pos++;
    if (pos >= expanded.size()) { tt_set_last_error(18 /* ERROR_NO_MORE_FILES */); return (HRESULT)0x800401F5u; /* CO_E_APPNOTFOUND */ }

    wstr app, params;
    if (expanded[pos] == u'"') {
        size_t close = expanded.find(u'"', pos + 1);
        if (close == wstr::npos) { tt_set_last_error(18 /* ERROR_NO_MORE_FILES */); return (HRESULT)0x800401F5u; }
        app = expanded.substr(pos + 1, close - pos - 1);
        size_t pstart = close + 1;
        while (pstart < expanded.size() && (expanded[pstart] == u' ' || expanded[pstart] == u'\t')) pstart++;
        params = expanded.substr(pstart);
    } else {
        size_t sp = expanded.find_first_of(W(u" \t"), pos);
        if (sp == wstr::npos) {
            app = expanded.substr(pos);
        } else {
            app = expanded.substr(pos, sp - pos);
            size_t pstart = sp + 1;
            while (pstart < expanded.size() && (expanded[pstart] == u' ' || expanded[pstart] == u'\t')) pstart++;
            params = expanded.substr(pstart);
        }
    }
    if (app.empty()) { tt_set_last_error(18 /* ERROR_NO_MORE_FILES */); return (HRESULT)0x800401F5u; }

    /* Resolve via SearchPathW if not already an absolute existing path */
    if (!file_exists_w(app)) {
        auto sp = TT_BUILTIN_FN("kernel32", SearchPathW, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, DWORD, WCHAR *, WCHAR **);
        if (sp) {
            WCHAR resolved[1024] = { 0 };
            DWORD got = sp(nullptr, app.c_str(), (const WCHAR *)u".exe", 1024, resolved, nullptr);
            if (got > 0 && got < 1024) {
                app.assign(resolved, got);
            } else if (got >= 1024) {
                std::vector<WCHAR> big;
                for (int tries = 0; tries < 4 && got > 0; tries++) {
                    size_t need = (size_t)got + 1u;
                    if (need > (size_t)UINT32_MAX || !tt::try_vec_grow(big, need)) break;
                    big.resize(need);
                    DWORD got2 = sp(nullptr, app.c_str(), (const WCHAR *)u".exe", (DWORD)big.size(), big.data(), nullptr);
                    if (got2 > 0 && got2 < big.size()) { app.assign(big.data(), got2); break; }
                    if (got2 < big.size()) break;
                    got = got2;
                }
            }
        }
    }

    wstr cmdline = wstr(W(u"\"")) + app + W(u"\"");
    if (!params.empty()) { cmdline.push_back(u' '); cmdline += params; }

    WCHAR *out_app = co_dup_w(app);
    WCHAR *out_cmd = ppszCommandLine ? co_dup_w(cmdline) : nullptr;
    WCHAR *out_par = ppszParameters  ? co_dup_w(params)  : nullptr;
    if (!out_app || (ppszCommandLine && !out_cmd) || (ppszParameters && !out_par)) {
        if (out_app) tt_CoTaskMemFree(out_app);
        if (out_cmd) tt_CoTaskMemFree(out_cmd);
        if (out_par) tt_CoTaskMemFree(out_par);
        return E_OUTOFMEMORY;
    }
    *ppszApplication = out_app;
    if (ppszCommandLine) *ppszCommandLine = out_cmd;
    if (ppszParameters)  *ppszParameters  = out_par;
    return S_OK;
}

static WINAPI BOOL tt_SHValidateUNC(HWND hwndOwner, WCHAR *pszFile, UINT fConnect)
{
    (void)hwndOwner; (void)fConnect;
    if (!pszFile) return FALSE;
    wstr p;
    if (!safe_read_w(pszFile, p) || p.size() < 3 || p[0] != u'\\' || p[1] != u'\\') {
        tt_set_last_error(ERROR_BAD_NETPATH);
        return FALSE;
    }
    if (file_exists_w(p)) return TRUE;
    tt_set_last_error(ERROR_BAD_NETPATH);
    return FALSE;
}

static WINAPI HINSTANCE tt_WOWShellExecute(HWND hwnd, const char *lpOperation, const char *lpFile,
                                           const char *lpParameters, const char *lpDirectory, int nShowCmd, void *lpfnCBWinExec)
{
    (void)lpfnCBWinExec;
    auto fn = TT_BUILTIN_FN("shell32", ShellExecuteA, HINSTANCE, HWND, const char *, const char *, const char *, const char *, int);
    return fn ? fn(hwnd, lpOperation, lpFile, lpParameters, lpDirectory, nShowCmd) : (HINSTANCE)(uintptr_t)2;
}

/* ------------------------------------------------------------------ Shell Registry (SHReg*) */

static WINAPI LONG tt_SHRegOpenKeyA(HKEY hKey, const char *lpSubKey, HKEY *phkResult)
{
    auto fn = TT_BUILTIN_FN("advapi32", RegOpenKeyA, LONG, HKEY, const char *, HKEY *);
    return fn ? fn(hKey, lpSubKey, phkResult) : ERROR_CALL_NOT_IMPLEMENTED;
}

static WINAPI LONG tt_SHRegOpenKeyW(HKEY hKey, const WCHAR *lpSubKey, HKEY *phkResult)
{
    auto fn = TT_BUILTIN_FN("advapi32", RegOpenKeyW, LONG, HKEY, const WCHAR *, HKEY *);
    return fn ? fn(hKey, lpSubKey, phkResult) : ERROR_CALL_NOT_IMPLEMENTED;
}

static WINAPI LONG tt_SHRegCloseKey(HKEY hKey)
{
    auto fn = TT_BUILTIN_FN("advapi32", RegCloseKey, LONG, HKEY);
    return fn ? fn(hKey) : ERROR_CALL_NOT_IMPLEMENTED;
}

static WINAPI LONG tt_SHRegDeleteKeyW(HKEY hKey, const WCHAR *pszSubKey)
{
    auto fn = TT_BUILTIN_FN("advapi32", RegDeleteKeyW, LONG, HKEY, const WCHAR *);
    return fn ? fn(hKey, pszSubKey) : ERROR_CALL_NOT_IMPLEMENTED;
}

static WINAPI LONG tt_SHRegQueryValueA(HKEY hKey, const char *lpSubKey, char *lpValue, LONG *lpcbValue)
{
    auto fn = TT_BUILTIN_FN("advapi32", RegQueryValueA, LONG, HKEY, const char *, char *, LONG *);
    return fn ? fn(hKey, lpSubKey, lpValue, lpcbValue) : ERROR_CALL_NOT_IMPLEMENTED;
}

static WINAPI LONG tt_SHRegQueryValueW(HKEY hKey, const WCHAR *lpSubKey, WCHAR *lpValue, LONG *lpcbValue)
{
    auto fn = TT_BUILTIN_FN("advapi32", RegQueryValueW, LONG, HKEY, const WCHAR *, WCHAR *, LONG *);
    return fn ? fn(hKey, lpSubKey, lpValue, lpcbValue) : ERROR_CALL_NOT_IMPLEMENTED;
}

static WINAPI LONG tt_SHRegQueryValueExA(HKEY hKey, const char *lpValueName, DWORD *lpReserved, DWORD *lpType, BYTE *lpData, DWORD *lpcbData)
{
    auto fn = TT_BUILTIN_FN("advapi32", RegQueryValueExA, LONG, HKEY, const char *, DWORD *, DWORD *, BYTE *, DWORD *);
    return fn ? fn(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData) : ERROR_CALL_NOT_IMPLEMENTED;
}

static WINAPI LONG tt_SHRegQueryValueExW(HKEY hKey, const WCHAR *lpValueName, DWORD *lpReserved, DWORD *lpType, BYTE *lpData, DWORD *lpcbData)
{
    auto fn = TT_BUILTIN_FN("advapi32", RegQueryValueExW, LONG, HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    return fn ? fn(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData) : ERROR_CALL_NOT_IMPLEMENTED;
}

/* ------------------------------------------------------------------ SHPropStg* */

static WINAPI HRESULT tt_SHPropStgCreate(IPropertySetStorage_s32 *psstg, const GUID *fmtid, const GUID *pclsid,
                                         DWORD grfFlags, DWORD grfMode, DWORD dwDisposition,
                                         IPropertyStorage_s32 **ppstg, UINT *puCodePage)
{
    if (!psstg || !fmtid || !ppstg || !tt_probe_com_slots(psstg, { 3, 4, 5 }) ||
        !tt_mem_readable(fmtid, sizeof(GUID)) || !tt_mem_writable(ppstg, sizeof(*ppstg)))
        return E_INVALIDARG;
    *ppstg = nullptr;
    if (pclsid && !tt_mem_readable(pclsid, sizeof(GUID))) return E_INVALIDARG;
    if (puCodePage && !tt_mem_writable(puCodePage, sizeof(*puCodePage))) return E_INVALIDARG;
    if (dwDisposition < 1 || dwDisposition > 4) return E_INVALIDARG;

    GUID fid = *fmtid;
    IPropertyStorage_s32 *stg = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = psstg->Open(fid, grfMode, &stg); }
    switch (dwDisposition) {
    case 1 /* CREATE_NEW */:
        if (hr >= 0 && stg) {
            tt::com_release_safe(stg);
            return (HRESULT)0x80030050 /* STG_E_FILEALREADYEXISTS */;
        }
        stg = nullptr;
        { tt::AppCall app; hr = psstg->Create(fid, pclsid, grfFlags, grfMode, &stg); }
        break;
    case 2 /* CREATE_ALWAYS */:
        if (hr >= 0 && stg) {
            tt::com_release_safe(stg);
            stg = nullptr;
            { tt::AppCall app; hr = psstg->Delete(fid); }
            if (hr < 0) return hr;
            hr = E_FAIL;
        }
        /* fallthrough */
    case 4 /* OPEN_ALWAYS */:
        if (hr < 0) {
            stg = nullptr;
            tt::AppCall app;
            hr = psstg->Create(fid, pclsid, grfFlags, grfMode, &stg);
        }
        break;
    case 3 /* OPEN_EXISTING */:
        break;
    }

    if (hr < 0) return hr;
    if (stg) {
        tt::UnwindUndo undo_stg(stg, [](void *x) { tt::com_release_safe(static_cast<IPropertyStorage_s32 *>(x)); });
        if (puCodePage) {
            if (!tt_probe_com_slots(stg, { 3 })) {
                undo_stg.end();
                tt::com_release_safe(stg);
                return E_INVALIDARG;
            }
            PROPSPEC_s32 spec = { 1 /* PRSPEC_PROPID */, { 1 /* PID_CODEPAGE */ } };
            PROPVARIANT pv = {};
            HRESULT rhr;
            { tt::AppCall app; rhr = stg->ReadMultiple(1, &spec, &pv); }
            UINT cp = (rhr == S_OK && pv.vt == VT_I2) ? (UINT)(USHORT)pv.boolVal : 1200u /* CP_WINUNICODE */;
            clear_propvar_fs(&pv);
            if (!tt_poke(puCodePage, cp)) {
                undo_stg.end();
                tt::com_release_safe(stg);
                return E_INVALIDARG;
            }
        }
        if (!tt_poke(ppstg, stg)) {
            undo_stg.end();
            tt::com_release_safe(stg);
            return E_INVALIDARG;
        }
        undo_stg.end();
    } else if (!tt_poke(ppstg, stg)) {
        return E_INVALIDARG;
    }
    return hr;
}

static WINAPI HRESULT tt_SHPropStgReadMultiple(IPropertyStorage_s32 *pps, UINT uCodePage, ULONG cpspec,
                                               const PROPSPEC_s32 *rgpspec, PROPVARIANT *rgvar)
{
    if (!pps || !tt_probe_com_slots(pps, { 3, 14 }) || (cpspec > 0 && (!rgpspec || !rgvar))) return E_INVALIDARG;
    size_t vbytes = 0;
    if (cpspec > 0 && (!tt::checked_mul((size_t)cpspec, sizeof(PROPVARIANT), &vbytes) || !tt_mem_writable(rgvar, vbytes)))
        return E_POINTER;
    STATPROPSETSTG_s32 st = {};
    HRESULT hr;
    { tt::AppCall app; hr = pps->Stat(&st); }
    if (hr < 0) return hr;
    if (!uCodePage) {
        PROPSPEC_s32 spec = { 1 /* PRSPEC_PROPID */, { 1 /* PID_CODEPAGE */ } };
        PROPVARIANT pv = {};
        HRESULT rhr;
        { tt::AppCall app; rhr = pps->ReadMultiple(1, &spec, &pv); }
        if (rhr == S_OK && pv.vt == VT_I2)
            uCodePage = (UINT)(USHORT)pv.boolVal;
        else
            uCodePage = 1200;
        clear_propvar_fs(&pv);
    }
    if (cpspec > 0) {
        if (!tt_mem_writable(rgvar, vbytes) || !tt_poke_zero(rgvar, vbytes))
            return E_POINTER;
    }
    { tt::AppCall app; hr = pps->ReadMultiple(cpspec, rgpspec, rgvar); }
    return hr;
}

static WINAPI HRESULT tt_SHPropStgWriteMultiple(IPropertyStorage_s32 *pps, UINT *puCodePage, ULONG cpspec,
                                                const PROPSPEC_s32 *rgpspec, const PROPVARIANT *rgvar, ULONG propidNameFirst)
{
    if (!pps || !tt_probe_com_slots(pps, { 4, 14 }) || (cpspec > 0 && (!rgpspec || !rgvar))) return E_INVALIDARG;
    if (puCodePage && !tt_mem_writable(puCodePage, sizeof(*puCodePage))) return E_INVALIDARG;
    bool need_cp = !puCodePage || !*puCodePage;
    if (need_cp && !tt_probe_com_slots(pps, { 3 })) return E_INVALIDARG;
    STATPROPSETSTG_s32 st = {};
    HRESULT hr;
    { tt::AppCall app; hr = pps->Stat(&st); }
    if (hr < 0) return hr;
    if (need_cp) {
        PROPSPEC_s32 spec = { 1 /* PRSPEC_PROPID */, { 1 /* PID_CODEPAGE */ } };
        PROPVARIANT pv = {};
        UINT cp = 1200;
        HRESULT rhr;
        { tt::AppCall app; rhr = pps->ReadMultiple(1, &spec, &pv); }
        if (rhr == S_OK && pv.vt == VT_I2)
            cp = (UINT)(USHORT)pv.boolVal;
        clear_propvar_fs(&pv);
        if (puCodePage && !tt_poke(puCodePage, cp)) return E_INVALIDARG;
    }
    { tt::AppCall app; hr = pps->WriteMultiple(cpspec, rgpspec, rgvar, propidNameFirst); }
    return hr;
}

/* ------------------------------------------------------------------ COM / OLE helpers */

static WINAPI HRESULT tt_SHCLSIDFromString(const WCHAR *psz, GUID *pclsid)
{
    if (!psz || !pclsid || !tt_mem_writable(pclsid, sizeof(GUID))) return E_INVALIDARG;
    wstr s;
    if (!safe_read_w(psz, s, 64)) return E_INVALIDARG;
    auto fn = TT_BUILTIN_FN("ole32", CLSIDFromString, HRESULT, const WCHAR *, GUID *);
    return fn ? fn(s.c_str(), pclsid) : E_FAIL;
}

static WINAPI HRESULT tt_SHCoCreateInstance(const WCHAR *pszCLSID, const GUID *pclsid, tt::IUnknown *pUnkOuter, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    GUID g = {};
    if (pszCLSID) {
        HRESULT hr = tt_SHCLSIDFromString(pszCLSID, &g);
        if (hr < 0) return hr;
        pclsid = &g;
    }
    if (!pclsid || !tt_mem_readable(pclsid, sizeof(GUID))) return E_INVALIDARG;
    auto fn = TT_BUILTIN_FN("ole32", CoCreateInstance, HRESULT, const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
    return fn ? fn(pclsid, pUnkOuter, 1 /* CLSCTX_INPROC_SERVER */, riid, ppv) : E_FAIL;
}

static WINAPI HRESULT tt_SHLoadInProc(const GUID *rclsid)
{
    if (!rclsid || !tt_mem_readable(rclsid, sizeof(GUID))) return E_INVALIDARG;
    tt::IUnknown *unk = nullptr;
    auto fn = TT_BUILTIN_FN("ole32", CoCreateInstance, HRESULT, const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
    if (!fn) return (HRESULT)0x80020003 /* DISP_E_MEMBERNOTFOUND */;
    HRESULT hr = fn(rclsid, nullptr, 1 /* CLSCTX_INPROC_SERVER */, &IID_IUnknown, (void **)&unk);
    if (hr >= 0 && unk) {
        tt::com_release_safe(unk);
        return S_OK;
    }
    return (HRESULT)0x80020003 /* DISP_E_MEMBERNOTFOUND */;
}

static WINAPI HRESULT tt_SHCreateQueryCancelAutoPlayMoniker(IMoniker_fs **ppmoniker)
{
    if (!ppmoniker || !tt_mem_writable(ppmoniker, sizeof(*ppmoniker))) return E_INVALIDARG;
    *ppmoniker = new (std::nothrow) ClassMonikerImpl(CLSID_QueryCancelAutoPlay_s32);
    return *ppmoniker ? S_OK : E_OUTOFMEMORY;
}

/* ------------------------------------------------------------------ Win26100 FS / Drive / Path / EFS Exports (25) */

static WINAPI DWORD tt_SheChangeDirExW(WCHAR *path) { return tt_SheChangeDirW(path); }
static WINAPI DWORD tt_SheSetCurDrive(int drive)
{
    if (drive < 0 || drive > 25) return ERROR_INVALID_DRIVE;
    WCHAR root[4] = { (WCHAR)('A' + drive), ':', '\\', 0 };
    auto scd = TT_BUILTIN_FN("kernel32", SetCurrentDirectoryW, BOOL, const WCHAR *);
    return (scd && scd(root)) ? 0 : tt_get_last_error();
}
static WINAPI DWORD tt_SheChangeDirExA(char *path) { return tt_SheChangeDirA(path); }
/* the current directory's drive, 0 for A: (SheSetCurDrive's numbering); -1 for a UNC current directory */
static WINAPI int tt_SheGetCurDrive(void)
{
    auto gcd = TT_BUILTIN_FN("kernel32", GetCurrentDirectoryW, DWORD, DWORD, WCHAR *);
    if (!gcd) return -1;
    WCHAR stack[MAX_PATH + 1];
    std::vector<WCHAR> heap;
    WCHAR *cwd = stack;
    DWORD cap = MAX_PATH + 1, n = 0;
    for (int tries = 0; tries < 4; tries++) {
        n = gcd(cap, cwd);
        if (!n) return -1;
        if (n < cap) break;
        size_t want = 0;
        if (!tt::checked_add((size_t)n, (size_t)1u, &want) || want > UINT32_MAX || !tt::try_vec_grow(heap, want))
            return -1;
        heap.resize(want);
        cwd = heap.data();
        cap = (DWORD)heap.size();
    }
    if (n >= cap) return -1;
    const WCHAR *p = cwd;
    if (n >= 6 && p[0] == '\\' && p[1] == '\\' && p[2] == '?' && p[3] == '\\' && p[5] == ':') { p += 4; n -= 4; }
    if (n < 2 || p[1] != ':') return -1;
    WCHAR c = p[0] >= 'a' && p[0] <= 'z' ? (WCHAR)(p[0] - 32) : p[0];
    return c >= 'A' && c <= 'Z' ? c - 'A' : -1;
}
/* SHInitRestricted (#244): starts SHRestricted over (Titania reads the policy keys on every call, nothing is
 * cached); a key other than the policy root ("...\CurrentVersion\Policies" or "Policy") is refused */
static WINAPI BOOL tt_SHInitRestricted(const void *unused, const WCHAR *key)
{
    (void)unused;
    if (!key) return TRUE;
    wstr k;
    if (!safe_read_w(key, k, 1024)) return FALSE;
    auto cmp = TT_BUILTIN_FN("kernel32", lstrcmpiW, int, const WCHAR *, const WCHAR *);
    if (!cmp) return FALSE;
    return !cmp(k.c_str(), W(u"Software\\Microsoft\\Windows\\CurrentVersion\\Policies")) || !cmp(k.c_str(), W(u"Policy"));
}

/* PathIsTemporaryW (#714): a file with FILE_ATTRIBUTE_TEMPORARY, or a path inside the temporary directory or
 * the Internet cache */
static bool path_under(const wstr &full, const WCHAR *dir)
{
    auto cso = TT_BUILTIN_FN("kernel32", CompareStringOrdinal, int, const WCHAR *, int, const WCHAR *, int, BOOL);
    size_t n = 0;
    while (dir[n]) n++;
    while (n > 3 && dir[n - 1] == '\\') n--;   /* "C:\Temp\" -> "C:\Temp" */
    if (!cso || !n || full.size() < n) return false;
    if (cso(full.c_str(), (int)n, dir, (int)n, TRUE) != 2 /* CSTR_EQUAL */) return false;
    return full.size() == n || full[n] == '\\' || dir[n - 1] == '\\';
}
static WINAPI BOOL tt_PathIsTemporaryW(const WCHAR *path)
{
    if (!path) return FALSE;
    size_t plen = 0;
    if (!tt_peek_len(path, &plen) || !plen) return FALSE;
    wstr p;
    if (!tt::try_str_reset_resize(p, plen) || !tt_peek_copy(p.data(), path, plen * sizeof(WCHAR))) return FALSE;
    auto ga = TT_BUILTIN_FN("kernel32", GetFileAttributesW, DWORD, const WCHAR *);
    DWORD attr = ga ? ga(p.c_str()) : 0xFFFFFFFFu;
    if (attr != 0xFFFFFFFFu && (attr & 0x100 /* FILE_ATTRIBUTE_TEMPORARY */)) return TRUE;
    auto gfp = TT_BUILTIN_FN("kernel32", GetFullPathNameW, DWORD, const WCHAR *, DWORD, WCHAR *, WCHAR **);
    if (!gfp) return FALSE;
    WCHAR sbuf[512];
    wstr f;
    DWORD n = gfp(p.c_str(), 512, sbuf, nullptr);
    if (!n) return FALSE;
    if (n < 512) {
        f.assign(sbuf, n);
    } else {
        if (!tt::try_str_reset_resize(f, n)) return FALSE;
        DWORD n2 = gfp(p.c_str(), n, f.data(), nullptr);
        if (!n2 || n2 >= n) return FALSE;
        f.resize(n2);
    }
    auto gtp = TT_BUILTIN_FN("kernel32", GetTempPathW, DWORD, DWORD, WCHAR *);
    if (gtp) {
        DWORD t = gtp(512, sbuf);
        if (t && t < 512) {
            if (path_under(f, sbuf)) return TRUE;
        } else if (t >= 512) {
            wstr tdir;
            if (tt::try_str_reset_resize(tdir, t)) {
                DWORD t2 = gtp(t, tdir.data());
                if (t2 && t2 < t) {
                    tdir.resize(t2);
                    if (path_under(f, tdir.c_str())) return TRUE;
                }
            }
        }
    }
    auto sgfp = TT_BUILTIN_FN("shell32", SHGetFolderPathW, HRESULT, HWND, int, HANDLE, DWORD, WCHAR *);
    if (sgfp && sgfp(nullptr, 0x20 /* CSIDL_INTERNET_CACHE */, nullptr, 0, sbuf) == S_OK && path_under(f, sbuf)) return TRUE;
    return FALSE;
}

/* LinkWindow_RegisterClass (#258): "Link Window", the class name shell dialogs used for hyperlink text before
 * comctl32 v6, as a global superclass of SysLink; LinkWindow_UnregisterClass (#259) removes it */
static const WCHAR k_link_window[] = { 'L','i','n','k',' ','W','i','n','d','o','w',0 };
struct WNDCLASSEXW_ { UINT cbSize, style; void *proc; int cls_extra, wnd_extra; HINSTANCE inst; HANDLE icon, cursor, brush; const WCHAR *menu, *name; HANDLE icon_sm; };
static HINSTANCE shell32_module()
{
    auto gmh = TT_BUILTIN_FN("kernel32", GetModuleHandleW, HMODULE, const WCHAR *);
    return gmh ? (HINSTANCE)gmh(W(u"shell32.dll")) : nullptr;
}
extern void *tt_comctl32_syslink_proc(void);
static WINAPI BOOL tt_LinkWindow_RegisterClass(void)
{
    struct { DWORD size, icc; } icc = { 8, 0x8000 /* ICC_LINK_CLASS */ };
    auto init = TT_BUILTIN_FN("comctl32", InitCommonControlsEx, BOOL, const void *);
    auto gci = TT_BUILTIN_FN("user32", GetClassInfoExW, BOOL, HINSTANCE, const WCHAR *, WNDCLASSEXW_ *);
    auto reg = TT_BUILTIN_FN("user32", RegisterClassExW, WORD, const WNDCLASSEXW_ *);
    if (!init || !gci || !reg) return FALSE;
    init(&icc);
    WNDCLASSEXW_ wc = {};
    wc.cbSize = sizeof wc;
    if (!gci(nullptr, W(u"SysLink"), &wc)) {
        auto lc = TT_BUILTIN_FN("user32", LoadCursorW, HANDLE, HINSTANCE, const WCHAR *);
        void *proc = tt_comctl32_syslink_proc();
        if (!proc) return FALSE;
        wc.proc = proc;
        wc.wnd_extra = sizeof(void *);
        wc.cursor = lc ? lc(nullptr, (const WCHAR *)(ULONG_PTR)32512 /* IDC_ARROW */) : nullptr;
    }
    wc.cbSize = sizeof wc;
    wc.style |= 0x4000 /* CS_GLOBALCLASS */;
    wc.inst = shell32_module();
    wc.name = k_link_window;
    wc.menu = nullptr;
    if (reg(&wc)) return TRUE;
    return tt_get_last_error() == 1410 /* ERROR_CLASS_ALREADY_EXISTS */;
}
static WINAPI BOOL tt_LinkWindow_UnregisterClass(void)
{
    auto unreg = TT_BUILTIN_FN("user32", UnregisterClassW, BOOL, const WCHAR *, HINSTANCE);
    return unreg ? unreg(k_link_window, shell32_module()) : FALSE;
}
static WINAPI HRESULT tt_SHCoCreateInstanceWorker(const WCHAR *pszCLSID, const GUID *pclsid, tt::IUnknown *pUnkOuter,
    const GUID *riid, void **ppv)
{
    return tt_SHCoCreateInstance(pszCLSID, pclsid, pUnkOuter, riid, ppv);
}
static WINAPI BOOL tt_PathIsSlowW(const WCHAR *pszFile, DWORD dwAttr)
{
    (void)dwAttr;
    if (!pszFile || !tt_mem_readable(pszFile, sizeof(WCHAR))) return FALSE;
    if (pszFile[0] == '\\' && tt_mem_readable(pszFile + 1, sizeof(WCHAR)) && pszFile[1] == '\\') return TRUE;
    if (tt_mem_readable(pszFile + 1, sizeof(WCHAR)) && pszFile[1] == ':') {
        WCHAR c = pszFile[0];
        if (c >= 'a' && c <= 'z') c = (WCHAR)(c - 'a' + 'A');
        if (c >= 'A' && c <= 'Z') return tt_IsNetDrive(c - 'A') ? TRUE : FALSE;
    }
    return FALSE;
}
static WINAPI BOOL tt_PathIsSlowA(const char *pszFile, DWORD dwAttr)
{
    (void)dwAttr;
    if (!pszFile || !tt_mem_readable(pszFile, 1)) return FALSE;
    if (pszFile[0] == '\\' && tt_mem_readable(pszFile + 1, 1) && pszFile[1] == '\\') return TRUE;
    if (tt_mem_readable(pszFile + 1, 1) && pszFile[1] == ':') {
        char c = pszFile[0];
        if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
        if (c >= 'A' && c <= 'Z') return tt_IsNetDrive(c - 'A') ? TRUE : FALSE;
    }
    return FALSE;
}
static WINAPI HRESULT tt_SHGetDriveMedia(const WCHAR *pszDrive, DWORD *pdwMediaContent)
{
    if (!pdwMediaContent || !tt_mem_writable(pdwMediaContent, sizeof(*pdwMediaContent))) return E_POINTER;
    *pdwMediaContent = 0;
    if (!pszDrive || !tt_mem_readable(pszDrive, sizeof(WCHAR))) return E_INVALIDARG;
    return S_OK;
}
static WINAPI HRESULT tt_StgMakeUniqueName(tt::IUnknown *pstgParent, const WCHAR *pszFileSpec, DWORD grfMode,
    const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!pstgParent || !pszFileSpec || !riid || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    struct IStgVtbl_fs {
        HRESULT (WINAPI *QI)(void *, const GUID &, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *CreateStream)(void *, const WCHAR *, DWORD, DWORD, DWORD, void **);
        HRESULT (WINAPI *OpenStream)(void *, const WCHAR *, void *, DWORD, DWORD, void **);
        HRESULT (WINAPI *CreateStorage)(void *, const WCHAR *, DWORD, DWORD, DWORD, void **);
    };
    if (!tt_probe_com_iface(pstgParent, 6, false)) return E_INVALIDARG;
    IStgVtbl_fs *vt = nullptr;
    memcpy(&vt, pstgParent, sizeof(vt));
    size_t spec_len = 0;
    if (!tt_safe_cwcsnlen(pszFileSpec, 241, &spec_len) || spec_len == 0 || spec_len > 240) return E_INVALIDARG;
    static constexpr GUID kIStream = { 0x0000000c, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    static constexpr GUID kIStorage = { 0x0000000b, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    GUID giid{};
    memcpy(&giid, riid, sizeof(giid));
    bool want_stream = (giid == kIStream);
    bool want_storage = (giid == kIStorage);
    if (!want_stream && !want_storage) return E_NOINTERFACE;
    if (!tt_probe_com_slots(pstgParent, { want_stream ? 3u : 5u }, false)) return E_INVALIDARG;
    WCHAR name[260] = {};
    memcpy(name, pszFileSpec, spec_len * sizeof(WCHAR));
    size_t len = spec_len;
    name[len] = 0;
    for (int idx = 0; idx < 100; idx++) {
        WCHAR cand[260] = {};
        if (idx == 0) {
            memcpy(cand, name, (len + 1) * sizeof(WCHAR));
        } else {
            char sfx[16];
            snprintf(sfx, sizeof sfx, " (%d)", idx);
            memcpy(cand, name, len * sizeof(WCHAR));
            for (size_t k = 0; sfx[k] && len + k < 259; k++) cand[len + k] = (WCHAR)sfx[k];
        }
        HRESULT hr;
        {
            tt::AppCall app;
            hr = want_stream ? vt->CreateStream(pstgParent, cand, grfMode, 0, 0, ppv)
                             : vt->CreateStorage(pstgParent, cand, grfMode, 0, 0, ppv);
        }
        if (hr >= 0) return hr;
        if (hr != (HRESULT)0x80030050u /* STG_E_FILEALREADYEXISTS */) return hr;
    }
    return (HRESULT)0x80030050u;
}
template <class C>
static const C *str_rstr_impl(const C *lpSource, const C *lpLast, const C *lpSrch)
{
    if (!lpSource || !lpSrch) return nullptr;
    size_t slen = 0;
    if (!tt_peek_len(lpSrch, &slen) || !slen) return nullptr;
    size_t src_len = 0, max_start = 0;
    if (lpLast) {
        if ((uintptr_t)lpLast <= (uintptr_t)lpSource) return nullptr;
        size_t dist = ((uintptr_t)lpLast - (uintptr_t)lpSource) / sizeof(C);
        if (!dist) return nullptr;
        size_t max_scan = 0;
        if (__builtin_add_overflow(dist, slen - 1, &max_scan)) max_scan = SIZE_MAX / sizeof(C);
        if (!tt_safe_strnlen(lpSource, sizeof(C), max_scan, &src_len) || src_len < slen)
            return nullptr;
        max_start = src_len - slen;
        if (dist - 1 < max_start) max_start = dist - 1;
    } else {
        if (!tt_peek_len(lpSource, &src_len) || src_len < slen) return nullptr;
        max_start = src_len - slen;
    }
    for (size_t i = max_start + 1; i-- > 0;) {
        if (memcmp(lpSource + i, lpSrch, slen * sizeof(C)) == 0) return lpSource + i;
    }
    return nullptr;
}
static WINAPI const char *tt_StrRStrA(const char *lpSource, const char *lpLast, const char *lpSrch)
{
    return str_rstr_impl(lpSource, lpLast, lpSrch);
}
static WINAPI const WCHAR *tt_StrRStrW(const WCHAR *lpSource, const WCHAR *lpLast, const WCHAR *lpSrch)
{
    return str_rstr_impl(lpSource, lpLast, lpSrch);
}
static WINAPI int tt_CallFileCopyHook(HWND, UINT, WORD, const WCHAR *, DWORD, const WCHAR *, DWORD) { return 6 /* IDYES */; }
static WINAPI int tt_SHELL32_CallFileCopyHooks(HWND h, UINT f, WORD fl, const WCHAR *s, DWORD sa, const WCHAR *d, DWORD da)
{
    return tt_CallFileCopyHook(h, f, fl, s, sa, d, da);
}
static WINAPI BOOL tt_SHELL32_SHGetUserNameW(WCHAR *buf, DWORD *pcch)
{
    auto fn = TT_BUILTIN_FN("advapi32", GetUserNameW, BOOL, WCHAR *, DWORD *);
    return fn ? fn(buf, pcch) : FALSE;
}
static WINAPI DWORD tt_SHELL32_SHDuplicateEncryptionInfoFile(const WCHAR *src, const WCHAR *dst, DWORD disp, DWORD attrs, void *sa)
{
    auto fn = TT_BUILTIN_FN("advapi32", DuplicateEncryptionInfoFile, DWORD, const WCHAR *, const WCHAR *, DWORD, DWORD, void *);
    return fn ? fn(src, dst, disp, attrs, sa) : ERROR_CALL_NOT_IMPLEMENTED;
}
static WINAPI BOOL tt_SHELL32_SHEncryptFile(const WCHAR *path, DWORD flags)
{
    (void)flags;
    auto fn = TT_BUILTIN_FN("advapi32", EncryptFileW, BOOL, const WCHAR *);
    return fn ? fn(path) : FALSE;
}
static WINAPI BOOL tt_SHELL32_EncryptDirectory(const WCHAR *path) { return tt_SHELL32_SHEncryptFile(path, 0); }
static WINAPI DWORD tt_SHELL32_EncryptedFileKeyInfo(const WCHAR *path, DWORD flags, void **ppInfo)
{
    (void)path; (void)flags;
    if (ppInfo && tt_mem_writable(ppInfo, sizeof(*ppInfo))) *ppInfo = nullptr;
    return ERROR_NOT_SUPPORTED;
}
static WINAPI void tt_SHELL32_FreeEncryptedFileKeyInfo(void *pInfo)
{
    if (pInfo) tt_heap_free(pInfo);
}
static WINAPI BOOL tt_SHELL32_SHIsVirtualDevice(const WCHAR *path)
{
    wstr w;
    if (!safe_read_w(path, w, 4096) || w.empty()) return FALSE;
    return FALSE;
}
static WINAPI HRESULT tt_SHELL32_VerifySaferTrust(const WCHAR *path, HANDLE hFile, HWND hwnd, DWORD flags, DWORD *pdwTrust)
{
    (void)path; (void)hFile; (void)hwnd; (void)flags;
    if (pdwTrust && tt_mem_writable(pdwTrust, sizeof(*pdwTrust))) *pdwTrust = 0;
    return S_OK;
}
static WINAPI HRESULT tt_SHELL32_TryVirtualDiscImageDriveEject(const WCHAR *path, HWND hwnd)
{
    (void)hwnd;
    return path ? E_NOTIMPL : E_INVALIDARG;
}
static WINAPI HRESULT tt_SHELL32_HandleUnrecognizedFileSystem(HWND, tt::IUnknown *, const WCHAR *, void *) { return S_FALSE; }
static WINAPI HRESULT tt_SHELL32_GetDiskCleanupPath(WCHAR *buf, UINT cch)
{
    size_t bytes = 0;
    if (!buf || !cch || !tt::checked_mul((size_t)cch, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
        return E_INVALIDARG;
    const WCHAR kClean[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\','c','l','e','a','n','m','g','r','.','e','x','e',0 };
    size_t n = sizeof(kClean) / sizeof(WCHAR);
    if (cch < n) { buf[0] = 0; return (HRESULT)0x8007007Au; /* ERROR_INSUFFICIENT_BUFFER */ }
    memcpy(buf, kClean, sizeof(kClean));
    return S_OK;
}
static WINAPI HRESULT tt_SHELL32_GetSqmableFileName(const WCHAR *path, WCHAR *out, UINT cch)
{
    size_t bytes = 0;
    if (!out || !cch || !tt::checked_mul((size_t)cch, sizeof(WCHAR), &bytes) || !tt_mem_writable(out, bytes))
        return E_INVALIDARG;
    out[0] = 0;
    size_t len = 0;
    if (!path || !tt_safe_cwcsnlen(path, 32768, &len)) return E_INVALIDARG;
    WCHAR sbuf[260];
    WCHAR *snap = sbuf;
    if (len + 1 > sizeof(sbuf) / sizeof(sbuf[0])) {
        snap = (WCHAR *)malloc((len + 1) * sizeof(WCHAR));
        if (!snap) return E_OUTOFMEMORY;
    }
    if (len && !tt_peek_copy(snap, path, len * sizeof(WCHAR))) {
        if (snap != sbuf) free(snap);
        return E_INVALIDARG;
    }
    snap[len] = 0;
    auto fn = TT_BUILTIN_FN("shlwapi", PathFindFileNameW, const WCHAR *, const WCHAR *);
    const WCHAR *name = fn ? fn(snap) : snap;
    size_t i = 0;
    while (i + 1 < cch && name[i]) { out[i] = name[i]; i++; }
    out[i] = 0;
    if (snap != sbuf) free(snap);
    return S_OK;
}
static WINAPI HRESULT tt_SHELL32_NotifyLinkTrackingServiceOfMove(HANDLE, HANDLE, const WCHAR *, const WCHAR *) { return S_OK; }

TT_EXPORTS("shell32", shell32_fs,
    TT_X(DoEnvironmentSubstA), TT_X(DoEnvironmentSubstW), TT_X(DoEnvironmentSubst),
    TT_X(CheckEscapesA), TT_X(CheckEscapesW), TT_X(RegenerateUserEnvironment),
    { "SHELL32_RegenerateUserEnvironment", (void *)tt_RegenerateUserEnvironment },
    TT_X(DriveType), TT_X(RealDriveType), TT_X(IsNetDrive),
    TT_X(IsLFNDrive), TT_X(IsLFNDriveA), TT_X(IsLFNDriveW),
    TT_X(SheChangeDirA), TT_X(SheChangeDirW), TT_X(SheChangeDirExW), TT_X(SheSetCurDrive), TT_X(SheGetDirA), TT_X(SheGetDirW),
    TT_X(SheChangeDirExA), TT_X(SheGetCurDrive),
    /* Win11 26100 has no SheRemoveQuotes/SheShortenPath, and PathIsTemporaryW only by ordinal */
    TT_X(SHInitRestricted), { "#714", (void *)tt_PathIsTemporaryW }, TT_X(LinkWindow_RegisterClass), TT_X(LinkWindow_UnregisterClass),
    TT_X(Win32DeleteFile), TT_X(SHIsFileAvailableOffline),
    TT_X(PathCleanupSpec), TT_X(PathGetShortPath), TT_X(PathIsExe),
    TT_X(PathIsSlowA), TT_X(PathIsSlowW), TT_X(SHGetDriveMedia), TT_X(StgMakeUniqueName),
    TT_X(StrRStrA), TT_X(StrRStrW),
    TT_X(PathMakeUniqueName), TT_X(PathQualify), TT_X(PathResolve), TT_X(PathYetAnotherMakeUniqueName),
    TT_X(SHPathPrepareForWriteA), TT_X(SHPathPrepareForWriteW),
    TT_X(SHQueryRecycleBinA), TT_X(SHQueryRecycleBinW),
    TT_X(SHEmptyRecycleBinA), TT_X(SHEmptyRecycleBinW), TT_X(SHUpdateRecycleBinIcon),
    TT_X(FindExecutableA), TT_X(FindExecutableW), TT_X(SHEvaluateSystemCommandTemplate),
    TT_X(SHValidateUNC), TT_X(WOWShellExecute),
    TT_X(SHRegOpenKeyA), TT_X(SHRegOpenKeyW), TT_X(SHRegCloseKey), TT_X(SHRegDeleteKeyW),
    TT_X(SHRegQueryValueA), TT_X(SHRegQueryValueW), TT_X(SHRegQueryValueExA), TT_X(SHRegQueryValueExW),
    TT_X(SHPropStgCreate), TT_X(SHPropStgReadMultiple), TT_X(SHPropStgWriteMultiple),
    TT_X(SHCLSIDFromString), TT_X(SHCoCreateInstance), TT_X(SHCoCreateInstanceWorker), TT_X(SHLoadInProc),
    TT_X(SHCreateQueryCancelAutoPlayMoniker),
    TT_X(CallFileCopyHook), TT_X(SHELL32_CallFileCopyHooks),
    TT_X(SHELL32_SHGetUserNameW), TT_X(SHELL32_SHDuplicateEncryptionInfoFile),
    TT_X(SHELL32_SHEncryptFile), TT_X(SHELL32_EncryptDirectory),
    TT_X(SHELL32_EncryptedFileKeyInfo), TT_X(SHELL32_FreeEncryptedFileKeyInfo),
    TT_X(SHELL32_SHIsVirtualDevice), TT_X(SHELL32_VerifySaferTrust),
    TT_X(SHELL32_TryVirtualDiscImageDriveEject), TT_X(SHELL32_HandleUnrecognizedFileSystem),
    TT_X(SHELL32_GetDiskCleanupPath), TT_X(SHELL32_GetSqmableFileName),
    TT_X(SHELL32_NotifyLinkTrackingServiceOfMove))
