/*
 * CLSID_ShellLink: IShellLinkW, IShellLinkA, IPersistFile, IPersistStream on real .lnk files
 * (src/lnk.cpp has the format). The object holds the link's fields; the target path is kept as an
 * absolute Windows path (plus the unexpanded %VARIABLE% form when it was given that way) and the
 * ID list is derived from it, except for lists that name no file system path (kept as given).
 *
 * Interfaces other than IShellLinkW are tear-offs embedded in the object (one identity, one
 * reference count). Saving a .lnk tells the desktop integration (src/shortcuts.cpp) that the
 * shortcuts changed.
 */
#include "com.h"
#include "com_server.h"
#include "istream.h"
#include "lnk.h"
#include "nls.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/istream_read.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/k32_alloc.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/file_save.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <climits>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

extern void tt_shortcuts_changed(const WCHAR *path);   /* shortcuts.cpp */
extern void *tt_pidl_from_path(const WCHAR *path);      /* shell32_pidl.cpp: an item ID list for any path */

namespace tt_shelllink_com {

struct FILETIME_ { DWORD lo, hi; };
struct FIND_DATAW { DWORD attrs; FILETIME_ ct, at, wt; DWORD size_hi, size_lo, r0, r1; WCHAR name[260], alt[14]; };
struct FIND_DATAA { DWORD attrs; FILETIME_ ct, at, wt; DWORD size_hi, size_lo, r0, r1; char name[260], alt[14]; };
static_assert(sizeof(FIND_DATAW) == 592 && sizeof(FIND_DATAA) == 320, "WIN32_FIND_DATA");

struct IShellLinkW_ : tt::IUnknown {
    virtual HRESULT WINAPI GetPath(WCHAR *file, int cch, FIND_DATAW *fd, DWORD flags) = 0;
    virtual HRESULT WINAPI GetIDList(void **pidl) = 0;
    virtual HRESULT WINAPI SetIDList(const void *pidl) = 0;
    virtual HRESULT WINAPI GetDescription(WCHAR *s, int cch) = 0;
    virtual HRESULT WINAPI SetDescription(const WCHAR *s) = 0;
    virtual HRESULT WINAPI GetWorkingDirectory(WCHAR *s, int cch) = 0;
    virtual HRESULT WINAPI SetWorkingDirectory(const WCHAR *s) = 0;
    virtual HRESULT WINAPI GetArguments(WCHAR *s, int cch) = 0;
    virtual HRESULT WINAPI SetArguments(const WCHAR *s) = 0;
    virtual HRESULT WINAPI GetHotkey(WORD *k) = 0;
    virtual HRESULT WINAPI SetHotkey(WORD k) = 0;
    virtual HRESULT WINAPI GetShowCmd(int *c) = 0;
    virtual HRESULT WINAPI SetShowCmd(int c) = 0;
    virtual HRESULT WINAPI GetIconLocation(WCHAR *s, int cch, int *idx) = 0;
    virtual HRESULT WINAPI SetIconLocation(const WCHAR *s, int idx) = 0;
    virtual HRESULT WINAPI SetRelativePath(const WCHAR *s, DWORD reserved) = 0;
    virtual HRESULT WINAPI Resolve(HWND h, DWORD flags) = 0;
    virtual HRESULT WINAPI SetPath(const WCHAR *s) = 0;
};
struct IShellLinkA_ : tt::IUnknown {
    virtual HRESULT WINAPI GetPath(char *file, int cch, FIND_DATAA *fd, DWORD flags) = 0;
    virtual HRESULT WINAPI GetIDList(void **pidl) = 0;
    virtual HRESULT WINAPI SetIDList(const void *pidl) = 0;
    virtual HRESULT WINAPI GetDescription(char *s, int cch) = 0;
    virtual HRESULT WINAPI SetDescription(const char *s) = 0;
    virtual HRESULT WINAPI GetWorkingDirectory(char *s, int cch) = 0;
    virtual HRESULT WINAPI SetWorkingDirectory(const char *s) = 0;
    virtual HRESULT WINAPI GetArguments(char *s, int cch) = 0;
    virtual HRESULT WINAPI SetArguments(const char *s) = 0;
    virtual HRESULT WINAPI GetHotkey(WORD *k) = 0;
    virtual HRESULT WINAPI SetHotkey(WORD k) = 0;
    virtual HRESULT WINAPI GetShowCmd(int *c) = 0;
    virtual HRESULT WINAPI SetShowCmd(int c) = 0;
    virtual HRESULT WINAPI GetIconLocation(char *s, int cch, int *idx) = 0;
    virtual HRESULT WINAPI SetIconLocation(const char *s, int idx) = 0;
    virtual HRESULT WINAPI SetRelativePath(const char *s, DWORD reserved) = 0;
    virtual HRESULT WINAPI Resolve(HWND h, DWORD flags) = 0;
    virtual HRESULT WINAPI SetPath(const char *s) = 0;
};
struct IPersistFile_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *clsid) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(const WCHAR *name, DWORD mode) = 0;
    virtual HRESULT WINAPI Save(const WCHAR *name, BOOL remember) = 0;
    virtual HRESULT WINAPI SaveCompleted(const WCHAR *name) = 0;
    virtual HRESULT WINAPI GetCurFile(WCHAR **name) = 0;
};
struct IPersistStream_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *clsid) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(IStream_ *s) = 0;
    virtual HRESULT WINAPI Save(IStream_ *s, BOOL clear_dirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *size) = 0;
};

struct IPropertyStore_sl : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(DWORD *cProps) = 0;
    virtual HRESULT WINAPI GetAt(DWORD iProp, void *pkey) = 0;
    virtual HRESULT WINAPI GetValue(const void *key, void *pv) = 0;
    virtual HRESULT WINAPI SetValue(const void *key, const void *pv) = 0;
    virtual HRESULT WINAPI Commit() = 0;
};

struct IResolveShellLink : tt::IUnknown {
    virtual HRESULT WINAPI ResolveShellLink(tt::IUnknown *punk, HWND hwnd, DWORD fFlags) = 0;
};

} // namespace tt_shelllink_com

struct IShellLinkDataList_ : tt::IUnknown {
    virtual HRESULT WINAPI AddDataBlock(void *block) = 0;
    virtual HRESULT WINAPI CopyDataBlock(DWORD sig, void **block) = 0;
    virtual HRESULT WINAPI RemoveDataBlock(DWORD sig) = 0;
    virtual HRESULT WINAPI GetFlags(DWORD *flags) = 0;
    virtual HRESULT WINAPI SetFlags(DWORD flags) = 0;
};

namespace {
using namespace tt_shelllink_com;

TT_GUID(CLSID_ShellLink_, 0x00021401, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellLinkA_, 0x000214EE, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellLinkW_, 0x000214F9, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersist_, 0x0000010C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistFile_, 0x0000010B, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellLinkDataList_, 0x45e2b4ae, 0xb1c3, 0x11d0, 0xb9, 0x2f, 0x00, 0xa0, 0xc9, 0x03, 0x12, 0xe1);
TT_GUID(IID_IPersistStream_, 0x00000109, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPropertyStore_, 0x886d8eeb, 0x8cf2, 0x4446, 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99);
TT_GUID(IID_IResolveShellLink, 0x5cd52983, 0x9449, 0x11d2, 0x96, 0x3a, 0x00, 0xc0, 0x4f, 0x79, 0xad, 0xf0);

#define HR_WIN32(e) ((HRESULT)(0x80070000u | ((e) & 0xFFFF)))
#define SLGP_RAWPATH 0x4
#define INFOTIPSIZE 1024

struct FILE_ATTR_DATA { DWORD attrs; FILETIME_ ct, at, wt; DWORD size_hi, size_lo; };

#define API_FN(dll, name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "" dll, "" name); })
#define K32_FN(name, ...) API_FN("kernel32", name, __VA_ARGS__)
void set_error(DWORD e) { K32_FN("SetLastError", void (WINAPI *)(DWORD))(e); }
DWORD last_error() { return K32_FN("GetLastError", DWORD (WINAPI *)(void))(); }
void *co_alloc(size_t n) { return tt_CoTaskMemAlloc(n); }

bool peek_wstr(const WCHAR *s, tt_wstr &out, bool allow_null, bool *oom)
{
    if (oom) *oom = false;
    out.clear();
    std::u16string tmp;
    if (!tt_peek_guest_wstr(s, tmp, allow_null, oom)) return false;
    if (!tmp.empty()) {
        if (!tt::try_str_reserve(out, tmp.size())) { if (oom) *oom = true; return false; }
        out.assign(reinterpret_cast<const WCHAR *>(tmp.data()), tmp.size());
    }
    return true;
}
bool get_attrs(const tt_wstr &p, FILE_ATTR_DATA &d)
{
    return K32_FN("GetFileAttributesExW", BOOL (WINAPI *)(const WCHAR *, int, void *))(p.c_str(), 0, &d);
}
bool exists(const tt_wstr &p) { FILE_ATTR_DATA d; return !p.empty() && get_attrs(p, d); }
tt_wstr full_path(const tt_wstr &p)
{
    auto fn = K32_FN("GetFullPathNameW", DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **));
    WCHAR b[1024];
    DWORD n = fn(p.c_str(), 1024, b, nullptr);
    if (!n) return tt_wstr();
    if (n < 1024) return tt_wstr(b, n);
    size_t bytes = 0;
    if (!tt::checked_mul<size_t>(n, sizeof(WCHAR), &bytes)) return tt_wstr();
    WCHAR *dyn = (WCHAR *)malloc(bytes);
    if (!dyn) return tt_wstr();
    DWORD n2 = fn(p.c_str(), n, dyn, nullptr);
    tt_wstr r = (n2 && n2 < n) ? tt_wstr(dyn, n2) : tt_wstr();
    free(dyn);
    return r;
}
tt_wstr long_path(const tt_wstr &p)
{
    auto fn = K32_FN("GetLongPathNameW", DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD));
    WCHAR b[1024];
    DWORD n = fn(p.c_str(), b, 1024);
    if (!n) return p;
    if (n < 1024) return tt_wstr(b, n);
    size_t bytes = 0;
    if (!tt::checked_mul<size_t>(n, sizeof(WCHAR), &bytes)) return p;
    WCHAR *dyn = (WCHAR *)malloc(bytes);
    if (!dyn) return p;
    DWORD n2 = fn(p.c_str(), dyn, n);
    tt_wstr r = (n2 && n2 < n) ? tt_wstr(dyn, n2) : p;
    free(dyn);
    return r;
}
tt_wstr search_path(const tt_wstr &p, const WCHAR *ext)
{
    auto fn = K32_FN("SearchPathW", DWORD (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, WCHAR *, WCHAR **));
    WCHAR b[1024];
    DWORD n = fn(nullptr, p.c_str(), ext, 1024, b, nullptr);
    if (!n) return tt_wstr();
    if (n < 1024) return tt_wstr(b, n);
    size_t bytes = 0;
    if (!tt::checked_mul<size_t>(n, sizeof(WCHAR), &bytes)) return tt_wstr();
    WCHAR *dyn = (WCHAR *)malloc(bytes);
    if (!dyn) return tt_wstr();
    DWORD n2 = fn(nullptr, p.c_str(), ext, n, dyn, nullptr);
    tt_wstr r = (n2 && n2 < n) ? tt_wstr(dyn, n2) : tt_wstr();
    free(dyn);
    return r;
}
tt_wstr expand(const tt_wstr &s)
{
    auto fn = K32_FN("ExpandEnvironmentStringsW", DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD));
    WCHAR b[512];
    DWORD n = fn(s.c_str(), b, 512);
    if (!n) return s;
    if (n <= 512) return tt_wstr(b, n - 1);
    size_t bytes = 0;
    if (!tt::checked_mul<size_t>(n, sizeof(WCHAR), &bytes)) return s;
    WCHAR *dyn = (WCHAR *)malloc(bytes);
    if (!dyn) return s;
    DWORD n2 = fn(s.c_str(), dyn, n);
    tt_wstr r = (n2 && n2 <= n) ? tt_wstr(dyn, n2 - 1) : s;
    free(dyn);
    return r;
}
bool has_ext(const tt_wstr &p)
{
    size_t dot = p.rfind(u'.'), sl = p.rfind(u'\\');
    return dot != tt_wstr::npos && (sl == tt_wstr::npos || dot > sl);
}
bool is_absolute(const tt_wstr &p) { return (p.size() >= 2 && p[1] == ':') || (p.size() >= 2 && p[0] == '\\' && p[1] == '\\'); }
void copy_out_host(WCHAR *dst, int cch, const tt_wstr &s)
{
    if (!dst || cch <= 0) return;
    size_t n = s.size() < (size_t)cch - 1 ? s.size() : (size_t)cch - 1;
    memcpy(dst, s.data(), n * 2);
    dst[n] = 0;
}
bool copy_out_safe(WCHAR *dst, int cch, const tt_wstr &s)
{
    if (!dst || cch <= 0) return true;
    size_t n = s.size() < (size_t)cch - 1 ? s.size() : (size_t)cch - 1;
    if (n == s.size()) return tt_poke_copy(dst, s.c_str(), (n + 1) * sizeof(WCHAR));
    if (!tt_mem_writable(dst, (n + 1) * sizeof(WCHAR))) return false;
    WCHAR nul = 0;
    return (!n || tt_poke_copy(dst, s.data(), n * sizeof(WCHAR))) && tt_poke_copy(dst + n, &nul, sizeof nul);
}
/* the A interface's strings are in the ANSI code page */
bool from_a_safe(const char *s, tt_wstr &out, bool allow_null, bool *oom)
{
    if (oom) *oom = false;
    out.clear();
    std::string a;
    if (!tt_peek_guest_astr(s, a, allow_null, oom)) return false;
    if (a.empty()) return true;
    auto mb = K32_FN("MultiByteToWideChar", int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int));
    int n = mb(0 /* CP_ACP */, 0, a.c_str(), -1, nullptr, 0);
    if (n <= 0) return true;
    if (!tt::try_str_reset_resize(out, (size_t)n)) { if (oom) *oom = true; return false; }
    mb(0, 0, a.c_str(), -1, &out[0], n);
    out.resize((size_t)n - 1);
    return true;
}
int to_a_safe(char *dst, int cch, const tt_wstr &s)   /* 0=ok, 1=fault, 2=oom */
{
    if (!dst || cch <= 0) return 0;
    auto wc = K32_FN("WideCharToMultiByte", int (WINAPI *)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *));
    int need = wc(0, 0, s.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (need <= 0) {
        char z = 0;
        return tt_poke_copy(dst, &z, 1) ? 0 : 1;
    }
    size_t cap = need <= cch ? (size_t)need : (size_t)cch;
    std::vector<char> buf;
    if (!tt::try_vec_grow(buf, cap)) return 2;
    buf.assign(cap, 0);
    int n = wc(0, 0, s.c_str(), -1, buf.data(), (int)cap, nullptr, nullptr);
    if (n <= 0) { /* truncated: WideCharToMultiByte wrote nothing usable */
        tt_wstr t = s;
        while (!t.empty() && (n = wc(0, 0, t.c_str(), -1, buf.data(), (int)cap, nullptr, nullptr)) <= 0) t.pop_back();
        if (n <= 0) { buf[0] = 0; n = 1; }
    }
    buf[(size_t)n - 1] = 0;
    return tt_poke_copy(dst, buf.data(), (size_t)n) ? 0 : 1;
}

class ShellLink;
/* tear-off base: identity and reference count are the link's */
template <class I> struct TearOff : I {
    ShellLink *o;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
};

struct LinkA final : TearOff<IShellLinkA_> {
    HRESULT WINAPI GetPath(char *file, int cch, FIND_DATAA *fd, DWORD flags) override;
    HRESULT WINAPI GetIDList(void **pidl) override;
    HRESULT WINAPI SetIDList(const void *pidl) override;
    HRESULT WINAPI GetDescription(char *s, int cch) override;
    HRESULT WINAPI SetDescription(const char *s) override;
    HRESULT WINAPI GetWorkingDirectory(char *s, int cch) override;
    HRESULT WINAPI SetWorkingDirectory(const char *s) override;
    HRESULT WINAPI GetArguments(char *s, int cch) override;
    HRESULT WINAPI SetArguments(const char *s) override;
    HRESULT WINAPI GetHotkey(WORD *k) override;
    HRESULT WINAPI SetHotkey(WORD k) override;
    HRESULT WINAPI GetShowCmd(int *c) override;
    HRESULT WINAPI SetShowCmd(int c) override;
    HRESULT WINAPI GetIconLocation(char *s, int cch, int *idx) override;
    HRESULT WINAPI SetIconLocation(const char *s, int idx) override;
    HRESULT WINAPI SetRelativePath(const char *s, DWORD reserved) override;
    HRESULT WINAPI Resolve(HWND h, DWORD flags) override;
    HRESULT WINAPI SetPath(const char *s) override;
};
struct DataList final : TearOff<IShellLinkDataList_> {
    HRESULT WINAPI AddDataBlock(void *block) override;
    HRESULT WINAPI CopyDataBlock(DWORD sig, void **block) override;
    HRESULT WINAPI RemoveDataBlock(DWORD sig) override;
    HRESULT WINAPI GetFlags(DWORD *flags) override;
    HRESULT WINAPI SetFlags(DWORD flags) override;
};
struct PersistFile final : TearOff<IPersistFile_> {
    HRESULT WINAPI GetClassID(GUID *clsid) override;
    HRESULT WINAPI IsDirty() override;
    HRESULT WINAPI Load(const WCHAR *name, DWORD mode) override;
    HRESULT WINAPI Save(const WCHAR *name, BOOL remember) override;
    HRESULT WINAPI SaveCompleted(const WCHAR *name) override { return S_OK; }
    HRESULT WINAPI GetCurFile(WCHAR **name) override;
};
struct PersistStream final : TearOff<IPersistStream_> {
    HRESULT WINAPI GetClassID(GUID *clsid) override;
    HRESULT WINAPI IsDirty() override;
    HRESULT WINAPI Load(IStream_ *s) override;
    HRESULT WINAPI Save(IStream_ *s, BOOL clear_dirty) override;
    HRESULT WINAPI GetSizeMax(uint64_t *size) override;
};

struct PropStore final : TearOff<IPropertyStore_sl> {
    HRESULT WINAPI GetCount(DWORD *cProps) override;
    HRESULT WINAPI GetAt(DWORD iProp, void *pkey) override;
    HRESULT WINAPI GetValue(const void *key, void *pv) override;
    HRESULT WINAPI SetValue(const void *key, const void *pv) override;
    HRESULT WINAPI Commit() override;
};

struct ResolveLink final : TearOff<IResolveShellLink> {
    HRESULT WINAPI ResolveShellLink(tt::IUnknown *punk, HWND hwnd, DWORD fFlags) override;
};

class ShellLink final : public tt::Com<ShellLink, IShellLinkW_> {
public:
    tt_lnk l;
    tt_wstr cur_file;   /* as the program named it */
    tt_wstr cur_full;   /* the same file, also after SetCurrentDirectory */
    bool dirty = false;
    LinkA a;
    PersistFile pf;
    PersistStream ps;
    DataList dl;
    PropStore props;
    ResolveLink rsl;
    IPropertyStore_sl *inner_props = nullptr;
    uint32_t props_readers = 0;
    std::vector<IPropertyStore_sl *> props_retired;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

    ShellLink() { a.o = this; pf.o = this; ps.o = this; dl.o = this; props.o = this; rsl.o = this; }
    ~ShellLink()
    {
        IPropertyStore_sl *p = __atomic_exchange_n(&inner_props, nullptr, __ATOMIC_ACQ_REL);
        if (p) p->Release();
        for (IPropertyStore_sl *q : props_retired) q->Release();
        pthread_mutex_destroy(&lock);
    }

    /* the in-memory property store, AddRef'd (the caller releases it). parse() drops it on a reload: one it drops
     * while a caller is between reading the pointer and its AddRef waits in props_retired for the last such caller */
    IPropertyStore_sl *ensure_prop_store()
    {
        IPropertyStore_sl *p, *fresh = nullptr;
        for (;;) {
            {
                tt::SysvScopedLock g(lock);
                if (!inner_props && fresh) { inner_props = fresh; fresh = nullptr; }
                if ((p = inner_props)) props_readers++;
            }
            if (p) break;
            auto fn = API_FN("propsys", "PSCreateMemoryPropertyStore", HRESULT (WINAPI *)(const GUID *, void **));
            void *pv = nullptr;
            if (!fn || fn(&IID_IPropertyStore_, &pv) < 0 || !pv) return nullptr;
            fresh = static_cast<IPropertyStore_sl *>(pv);
        }
        if (fresh) fresh->Release();   /* another thread's store won */
        p->AddRef();
        std::vector<IPropertyStore_sl *> drain;
        { tt::SysvScopedLock g(lock); if (!--props_readers) drain.swap(props_retired); }
        for (IPropertyStore_sl *q : drain) q->Release();
        return p;
    }

    [[gnu::noinline]] HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID id{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &id)) return E_POINTER;
        void *r = nullptr;
        if (id == IID_IUnknown || id == IID_IShellLinkW_) r = static_cast<IShellLinkW_ *>(this);
        else if (id == IID_IShellLinkA_) r = static_cast<IShellLinkA_ *>(&a);
        else if (id == IID_IPersistFile_ || id == IID_IPersist_) r = static_cast<IPersistFile_ *>(&pf);
        else if (id == IID_IPersistStream_) r = static_cast<IPersistStream_ *>(&ps);
        else if (id == IID_IShellLinkDataList_) r = static_cast<IShellLinkDataList_ *>(&dl);
        else if (id == IID_IPropertyStore_) r = static_cast<IPropertyStore_sl *>(&props);
        else if (id == IID_IResolveShellLink) r = static_cast<IResolveShellLink *>(&rsl);
        if (!r) return tt_com_qi_ftm(static_cast<IShellLinkW_ *>(this), id, out);
        AddRef();
        return tt_com_qi_publish_ref(out, r, static_cast<IShellLinkW_ *>(this));
    }

    /* ---- IShellLinkW ---- */
    HRESULT WINAPI GetPath(WCHAR *file, int cch, FIND_DATAW *fd, DWORD flags) override
    {
        size_t file_bytes = 0;
        if (!file || cch <= 0 || !tt::checked_mul((size_t)cch, sizeof(WCHAR), &file_bytes) || !tt_mem_writable(file, file_bytes)) return E_INVALIDARG;
        if (fd && !tt_mem_writable(fd, sizeof *fd)) return E_INVALIDARG;
        tt_wstr p, path_copy;
        {
            tt::SysvScopedLock g(lock);
            const tt_wstr &psrc = (flags & SLGP_RAWPATH) && !l.env_target.empty() ? l.env_target : l.path;
            if (!tt::try_str_reserve(path_copy, l.path.size()) || !tt::try_str_reserve(p, psrc.size()))
                return E_OUTOFMEMORY;
            path_copy = l.path;
            p = psrc;
        }
        FIND_DATAW fd_local;
        if (fd) {
            memset(&fd_local, 0, sizeof fd_local);
            if (!path_copy.empty()) {
                size_t sl = path_copy.rfind(u'\\');
                copy_out_host(fd_local.name, 260, sl == tt_wstr::npos ? path_copy : path_copy.substr(sl + 1));
                FILE_ATTR_DATA d;
                if (get_attrs(path_copy, d)) {
                    fd_local.attrs = d.attrs; fd_local.ct = d.ct; fd_local.at = d.at; fd_local.wt = d.wt;
                    fd_local.size_hi = d.size_hi; fd_local.size_lo = d.size_lo;
                }
            }
            if (!tt_mem_writable(fd, sizeof *fd)) return E_INVALIDARG;
        }
        if (!copy_out_safe(file, cch, p)) return E_INVALIDARG;
        if (fd && !tt_poke_copy(fd, &fd_local, sizeof fd_local)) return E_INVALIDARG;
        if (path_copy.empty()) return S_FALSE;
        /* Windows: a truncated path is HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */
        return p.size() >= (size_t)cch ? (HRESULT)0x8007007A : S_OK;
    }
    HRESULT WINAPI GetIDList(void **pidl) override
    {
        if (!pidl || !tt_poke_zero(pidl, sizeof *pidl)) return E_INVALIDARG;
        tt_wstr path_copy;
        std::vector<uint8_t> idlist_copy;
        {
            tt::SysvScopedLock g(lock);
            if (!tt::try_str_reserve(path_copy, l.path.size())) return E_OUTOFMEMORY;
            path_copy = l.path;
            if (path_copy.empty()) {
                if (!tt::try_vec_grow(idlist_copy, l.idlist.size())) return E_OUTOFMEMORY;
                idlist_copy = l.idlist;
            }
        }
        void *res = nullptr;
        if (!path_copy.empty()) res = tt_pidl_from_path(path_copy.c_str());
        else if (!idlist_copy.empty()) {
            res = co_alloc(idlist_copy.size());
            if (res) memcpy(res, idlist_copy.data(), idlist_copy.size());
        }
        if (!tt::com_poke_ptr_ms(pidl, res)) {
            if (res) tt_CoTaskMemFree(res);
            return E_POINTER;
        }
        return res ? S_OK : S_FALSE;
    }
    HRESULT WINAPI SetIDList(const void *pidl) override
    {
        if (!pidl) return SetPath((const WCHAR *)u"");   /* no target any more */
        WCHAR b[1024] = { 0 };
        auto p_path = TT_BUILTIN_FN("shell32", SHGetPathFromIDListEx, BOOL, const void *, WCHAR *, DWORD, int);
        auto p_size = TT_BUILTIN_FN("shell32", ILGetSize, UINT, const void *);
        bool fs = p_path && p_path(pidl, b, 1024, 0);
        UINT sz = p_size ? p_size(pidl) : 0;
        if (!sz) return E_INVALIDARG;
        std::vector<uint8_t> idcopy;
        if (!fs) {
            if (!tt_mem_readable(pidl, sz)) return E_INVALIDARG;
            if (!tt::try_vec_grow(idcopy, sz)) return E_OUTOFMEMORY;
            idcopy.resize(sz);
            if (!tt_peek_copy(idcopy.data(), pidl, sz)) return E_INVALIDARG;
        }
        tt_wstr fspath = fs ? tt_wstr(b) : tt_wstr();
        tt::SysvScopedLock g(lock);
        l.env_target.clear();
        l.idlist.clear();
        tt_lnk_new_target(l);
        l.path = std::move(fspath);
        if (!fs) l.idlist = std::move(idcopy);
        dirty = true;
        return S_OK;
    }
    HRESULT str_set(tt_wstr &f, const WCHAR *s, size_t max)
    {
        tt_wstr v;
        bool oom = false;
        if (!peek_wstr(s, v, true, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (v.size() > max) v.resize(max);
        tt::SysvScopedLock g(lock);
        if (v != f) { f = std::move(v); dirty = true; }
        return S_OK;
    }
    HRESULT str_get(const tt_wstr &f, WCHAR *s, int cch)
    {
        size_t bytes = 0;
        if (!s || cch < 0 || (cch && (!tt::checked_mul((size_t)cch, sizeof(WCHAR), &bytes) || !tt_mem_writable(s, bytes)))) return E_INVALIDARG;
        tt_wstr v;
        {
            tt::SysvScopedLock g(lock);
            if (!tt::try_str_reserve(v, f.size())) return E_OUTOFMEMORY;
            v = f;
        }
        return copy_out_safe(s, cch, v) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetDescription(WCHAR *s, int cch) override { return str_get(l.desc, s, cch); }
    HRESULT WINAPI SetDescription(const WCHAR *s) override { return str_set(l.desc, s, INFOTIPSIZE - 1); }
    HRESULT WINAPI GetWorkingDirectory(WCHAR *s, int cch) override { return str_get(l.workdir, s, cch); }
    HRESULT WINAPI SetWorkingDirectory(const WCHAR *s) override { return str_set(l.workdir, s, 0xFFFF); }
    HRESULT WINAPI GetArguments(WCHAR *s, int cch) override { return str_get(l.args, s, cch); }
    HRESULT WINAPI SetArguments(const WCHAR *s) override { return str_set(l.args, s, 0xFFFF); }
    HRESULT WINAPI GetHotkey(WORD *k) override
    {
        if (!k || !tt_mem_writable(k, sizeof *k)) return E_INVALIDARG;
        WORD v;
        { tt::SysvScopedLock g(lock); v = l.hotkey; }
        return tt_poke_copy(k, &v, sizeof v) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI SetHotkey(WORD k) override { tt::ScopedLock g(lock); l.hotkey = k; dirty = true; return S_OK; }
    HRESULT WINAPI GetShowCmd(int *c) override
    {
        if (!c || !tt_mem_writable(c, sizeof *c)) return E_INVALIDARG;
        int v;
        { tt::SysvScopedLock g(lock); v = l.show; }
        return tt_poke_copy(c, &v, sizeof v) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI SetShowCmd(int c) override { tt::ScopedLock g(lock); l.show = c; dirty = true; return S_OK; }
    HRESULT WINAPI GetIconLocation(WCHAR *s, int cch, int *idx) override
    {
        size_t bytes = 0;
        if (!s || !idx || cch < 0 || (cch && (!tt::checked_mul((size_t)cch, sizeof(WCHAR), &bytes) || !tt_mem_writable(s, bytes))) || !tt_mem_writable(idx, sizeof *idx)) return E_INVALIDARG;
        tt_wstr icon_copy;
        int idx_copy = 0;
        {
            tt::SysvScopedLock g(lock);
            const tt_wstr &isrc = l.icon_env.empty() ? l.icon : l.icon_env;
            if (!tt::try_str_reserve(icon_copy, isrc.size())) return E_OUTOFMEMORY;
            icon_copy = isrc;
            idx_copy = l.icon_index;
        }
        int prev_idx = 0;
        bool have_prev = tt_peek_copy(&prev_idx, idx, sizeof prev_idx);
        if (cch && !tt_mem_writable(s, bytes)) return E_INVALIDARG;
        if (!tt_probe_poke_copy(idx, &idx_copy, sizeof idx_copy)) return E_INVALIDARG;
        if (!copy_out_safe(s, cch, icon_copy)) {
            if (have_prev) (void)tt_probe_poke_copy(idx, &prev_idx, sizeof prev_idx);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI SetIconLocation(const WCHAR *s, int idx) override
    {
        tt_wstr v;
        bool oom = false;
        if (!peek_wstr(s, v, true, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        bool has_env = v.find(u'%') != tt_wstr::npos;
        tt_wstr exp = has_env ? expand(v) : tt_wstr();
        tt::SysvScopedLock g(lock);
        if (has_env) { l.icon_env = std::move(v); l.icon = std::move(exp); }
        else { l.icon_env.clear(); l.icon = std::move(v); }
        l.icon_index = idx;
        dirty = true;
        return S_OK;
    }
    HRESULT WINAPI SetRelativePath(const WCHAR *s, DWORD) override { return str_set(l.relpath, s, 0xFFFF); }
    HRESULT WINAPI Resolve(HWND, DWORD) override
    {
        tt_wstr orig_path, rel, base_full;
        {
            tt::SysvScopedLock g(lock);
            if (l.path.empty() || l.relpath.empty() || cur_full.empty()) return S_OK;
            if (!tt::try_str_reserve(orig_path, l.path.size()) ||
                !tt::try_str_reserve(rel, l.relpath.size()) ||
                !tt::try_str_reserve(base_full, cur_full.size()))
                return E_OUTOFMEMORY;
            orig_path = l.path;
            rel = l.relpath;
            base_full = cur_full;
        }
        if (exists(orig_path)) return S_OK;
        /* the target moved together with the link: try the relative path from the link's folder */
        size_t sl = base_full.rfind(u'\\');
        if (sl == tt_wstr::npos) return S_OK;
        tt_wstr c = full_path(base_full.substr(0, sl + 1) + rel);
        if (!c.empty() && exists(c)) {
            tt_wstr lp = long_path(c);
            tt::SysvScopedLock g(lock);
            if (l.path == orig_path) {
                l.path = std::move(lp);
                l.env_target.clear();
                dirty = true;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI SetPath(const WCHAR *s) override
    {
        tt_wstr p;
        bool oom = false;
        if (!peek_wstr(s, p, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (p.size() >= 2 && p.front() == '"' && p.back() == '"') p = p.substr(1, p.size() - 2);
        /* "::{9db1186e-40df-11d1-aa8c-00c04fb67863}:descriptor::": an advertised shortcut's Windows Installer descriptor */
        static const char16_t MSI[] = u"::{9db1186e-40df-11d1-aa8c-00c04fb67863}:";
        const size_t msi = sizeof MSI / 2 - 1;
        bool advertised = p.size() > msi;
        for (size_t i = 0; advertised && i < msi; i++) advertised = tt_downcase16_hot(p[i]) == (WCHAR)MSI[i];
        if (advertised) {
            tt_wstr d = p.substr(msi);
            size_t e = d.find((const WCHAR *)u"::");
            tt_wstr dar = d.substr(0, e);
            tt::SysvScopedLock g(lock);
            l.darwin = std::move(dar);
            dirty = true;
            return S_OK;
        }
        if (p.find(u'"') != tt_wstr::npos) return E_INVALIDARG;
        tt_wstr env;
        if (p.find(u'%') != tt_wstr::npos) { env = p; p = expand(p); }
        tt_wstr r;
        if (!p.empty()) {
            if (is_absolute(p)) r = full_path(p);
            else {
                tt_wstr f = full_path(p);
                r = exists(f) ? f : search_path(p, nullptr);
                if (r.empty()) r = search_path(p, (const WCHAR *)u".exe");
                if (r.empty()) r = f;
            }
            if (r.empty()) return E_FAIL;
            while (r.size() > 3 && r.back() == '\\') r.pop_back();
            if (!exists(r) && !has_ext(r)) {
                /* "C:\dir\program" names program.exe (or a batch file) when that exists */
                for (const char16_t *e : { u".exe", u".com", u".bat", u".cmd" }) {
                    tt_wstr c = r + (const WCHAR *)e;
                    if (exists(c)) { r = c; break; }
                }
            }
            if (exists(r)) r = long_path(r);
            if (r.size() >= 2 && r[1] == u':' && r[0] >= u'a' && r[0] <= u'z') r[0] = (WCHAR)(r[0] - u'a' + u'A');
        }
        tt::SysvScopedLock g(lock);
        l.path = std::move(r);
        l.env_target = std::move(env);
        l.idlist.clear();
        tt_lnk_new_target(l);
        l.darwin.clear();
        dirty = true;
        return S_OK;
    }

    /* ---- serialisation ---- */
    bool image(std::vector<uint8_t> *out)
    {
        tt_lnk snap;
        {
            tt::SysvScopedLock g(lock);
            auto cp_str = [](const tt_wstr &src, tt_wstr &dst) -> bool {
                if (!tt::try_str_reserve(dst, src.size())) return false;
                dst = src;
                return true;
            };
            if (!cp_str(l.path, snap.path) || !cp_str(l.env_target, snap.env_target) ||
                !cp_str(l.desc, snap.desc) || !cp_str(l.relpath, snap.relpath) ||
                !cp_str(l.workdir, snap.workdir) || !cp_str(l.args, snap.args) ||
                !cp_str(l.icon, snap.icon) || !cp_str(l.icon_env, snap.icon_env) ||
                !cp_str(l.darwin, snap.darwin) ||
                !tt::try_vec_grow(snap.idlist, l.idlist.size()) ||
                !tt::try_vec_grow(snap.blocks, l.blocks.size()))
                return false;
            snap.idlist = l.idlist;
            for (const auto &blk : l.blocks) {
                std::vector<uint8_t> bc;
                if (!tt::try_vec_grow(bc, blk.size())) return false;
                bc = blk;
                snap.blocks.push_back(std::move(bc));
            }
            snap.icon_index = l.icon_index; snap.show = l.show; snap.hotkey = l.hotkey;
            snap.attrs = l.attrs; snap.size = l.size; snap.extra_flags = l.extra_flags;
            snap.ctime = l.ctime; snap.atime = l.atime; snap.wtime = l.wtime;
        }
        FILE_ATTR_DATA d;
        if (!snap.path.empty() && get_attrs(snap.path, d)) {
            snap.attrs = d.attrs; snap.size = d.size_lo;
            snap.ctime = (uint64_t)d.ct.hi << 32 | d.ct.lo;
            snap.atime = (uint64_t)d.at.hi << 32 | d.at.lo;
            snap.wtime = (uint64_t)d.wt.hi << 32 | d.wt.lo;
            tt::SysvScopedLock g(lock);
            if (l.path == snap.path) {
                l.attrs = snap.attrs; l.size = snap.size;
                l.ctime = snap.ctime; l.atime = snap.atime; l.wtime = snap.wtime;
            }
        }
        *out = tt_lnk_build(snap);
        return true;
    }
    /* Windows reads the header straight into the link: a load that fails keeps what it read of it */
    void keep_header(const uint8_t *h, size_t n)
    {
        if (!h || n < 0x3C) return;
        tt::SysvScopedLock g(lock);
        if (n >= 0x3C) memcpy(&l.icon_index, h + 0x38, 4);
        if (n >= 0x40) memcpy(&l.show, h + 0x3C, 4);
        if (n >= 0x42) memcpy(&l.hotkey, h + 0x40, 2);
    }
    HRESULT parse(const uint8_t *data, size_t n)
    {
        tt_lnk nl;
        if (!tt_lnk_parse(data, n, nl)) return E_FAIL;
        if (!nl.env_target.empty()) nl.path = expand(nl.env_target);
        if (!nl.icon_env.empty()) nl.icon = expand(nl.icon_env);
        tt_lnk old_l;
        IPropertyStore_sl *old = nullptr;
        {
            tt::SysvScopedLock g(lock);
            if (inner_props && props_readers && !tt::try_vec_grow(props_retired, props_retired.size() + 1u))
                return E_OUTOFMEMORY;
            old_l = std::move(l);
            l = std::move(nl);
            dirty = false;
            old = inner_props;   /* the properties set before belong to the link loaded before */
            inner_props = nullptr;
            if (old && props_readers) { props_retired.push_back(old); old = nullptr; }
        }
        if (old) old->Release();
        return S_OK;
    }
};

static bool copy_locked_wstr(pthread_mutex_t &lock, const tt_wstr &src, tt_wstr &dst)
{
    tt::SysvScopedLock g(lock);
    if (!tt::try_str_reserve(dst, src.size())) return false;
    dst = src;
    return true;
}
static tt_wstr *lnk_env_field(tt_lnk &l, DWORD sig)
{
    return sig == 0xA0000001u ? &l.env_target : sig == 0xA0000007u ? &l.icon_env : sig == 0xA0000006u ? &l.darwin : nullptr;
}
static inline bool size_exceeds_ptrdiff(DWORD n)
{
    if constexpr (sizeof(ptrdiff_t) <= sizeof(DWORD)) return n > (DWORD)PTRDIFF_MAX;
    return false;
}
template <class I> HRESULT WINAPI TearOff<I>::QueryInterface(const GUID &iid, void **out) { return o->QueryInterface(iid, out); }
HRESULT WINAPI DataList::AddDataBlock(void *block)
{
    DWORD n = 0;
    if (!block || !tt_peek_copy(&n, block, 4)) return E_INVALIDARG;
    if (n < 8 || size_exceeds_ptrdiff(n) || !tt_mem_readable(block, n)) return E_INVALIDARG;
    std::vector<uint8_t> b;
    if (!tt::try_vec_grow(b, n)) return E_OUTOFMEMORY;
    b.resize(n);
    if (!tt_peek_copy(b.data(), block, n)) return E_INVALIDARG;
    memcpy(b.data(), &n, 4);
    DWORD sig = 0;
    memcpy(&sig, b.data() + 4, 4);
    tt_lnk env_tmp;
    if (tt_wstr *ev = lnk_env_field(env_tmp, sig)) {
        if (!tt_lnk_set_block(env_tmp, b.data(), n)) return E_FAIL;
        tt_wstr old_v;
        {
            tt::SysvScopedLock g(o->lock);
            tt_wstr *dst = lnk_env_field(o->l, sig);
            old_v = std::move(*dst);
            *dst = std::move(*ev);
            o->dirty = true;
        }
        return S_OK;
    }
    std::vector<uint8_t> old_blk;
    {
        tt::SysvScopedLock g(o->lock);
        size_t found = o->l.blocks.size();
        for (size_t i = 0; i < o->l.blocks.size(); i++) {
            if (o->l.blocks[i].size() >= 8) {
                DWORD bsig = 0;
                memcpy(&bsig, o->l.blocks[i].data() + 4, 4);
                if (bsig == sig) { found = i; break; }
            }
        }
        if (found == o->l.blocks.size() && !tt::try_vec_grow(o->l.blocks, o->l.blocks.size() + 1u))
            return E_OUTOFMEMORY;
        if (found != o->l.blocks.size()) {
            old_blk = std::move(o->l.blocks[found]);
            o->l.blocks.erase(o->l.blocks.begin() + (ptrdiff_t)found);
        }
        o->l.blocks.push_back(std::move(b));
        o->dirty = true;
    }
    return S_OK;
}
HRESULT WINAPI DataList::CopyDataBlock(DWORD sig, void **block)
{
    if (!block || !tt_poke_zero(block, sizeof *block)) return E_INVALIDARG;
    std::vector<uint8_t> b;
    tt_lnk env_tmp;
    if (tt_wstr *ev = lnk_env_field(env_tmp, sig)) {
        {
            tt::SysvScopedLock g(o->lock);
            const tt_wstr *src = lnk_env_field(o->l, sig);
            if (!src->empty()) {
                if (!tt::try_str_reserve(*ev, src->size())) return E_OUTOFMEMORY;
                *ev = *src;
            }
        }
        if (!ev->empty()) b = tt_lnk_block(env_tmp, sig);
    } else {
        tt::SysvScopedLock g(o->lock);
        for (const auto &blk : o->l.blocks) {
            if (blk.size() >= 8) {
                DWORD bsig = 0;
                memcpy(&bsig, blk.data() + 4, 4);
                if (bsig == sig) {
                    if (!tt::try_vec_grow(b, blk.size())) return E_OUTOFMEMORY;
                    b = blk;
                    break;
                }
            }
        }
    }
    if (b.empty()) return E_FAIL;
    void *p = tt_LocalAlloc(0, b.size());
    if (!p) return E_OUTOFMEMORY;
    memcpy(p, b.data(), b.size());
    if (!tt::com_poke_ptr_ms(block, p)) { tt_LocalFree(p); return E_POINTER; }
    return S_OK;
}
HRESULT WINAPI DataList::RemoveDataBlock(DWORD sig)
{
    tt::SysvScopedLock g(o->lock);
    if (!tt_lnk_remove_block(o->l, sig)) return S_FALSE;
    o->dirty = true;
    return S_OK;
}
HRESULT WINAPI DataList::GetFlags(DWORD *flags)
{
    if (!flags || !tt_mem_writable(flags, sizeof *flags)) return E_INVALIDARG;
    DWORD f;
    {
        tt::SysvScopedLock g(o->lock);
        f = tt_lnk_flags(o->l);
    }
    return tt::com_poke_u32_ms(flags, f) ? S_OK : E_POINTER;
}
HRESULT WINAPI DataList::SetFlags(DWORD flags)
{
    tt::ScopedLock g(o->lock);
    if (o->l.extra_flags == (flags & (LNK_SEPARATE_PROCESS | LNK_RUNAS | LNK_FORCE_NO_LINKINFO))) return S_FALSE;
    o->l.extra_flags = flags & (LNK_SEPARATE_PROCESS | LNK_RUNAS | LNK_FORCE_NO_LINKINFO);
    o->dirty = true;
    return S_OK;
}
template <class I> ULONG WINAPI TearOff<I>::AddRef() { return o->AddRef(); }
template <class I> ULONG WINAPI TearOff<I>::Release() { return o->Release(); }

/* ---- IShellLinkA: the W methods with ANSI code page strings ---- */
HRESULT WINAPI LinkA::GetPath(char *file, int cch, FIND_DATAA *fd, DWORD flags)
{
    if (!file || cch < 0 || (cch && !tt_mem_writable(file, (size_t)cch))) return E_INVALIDARG;
    if (fd && !tt_mem_writable(fd, sizeof *fd)) return E_INVALIDARG;
    size_t want = 1024;
    {
        tt::SysvScopedLock g(o->lock);
        size_t p = (flags & SLGP_RAWPATH) && !o->l.env_target.empty() ? o->l.env_target.size() : o->l.path.size();
        if (p + 1 > want) want = p + 1;
    }
    if (want > (size_t)INT_MAX) want = (size_t)INT_MAX;
    std::vector<WCHAR> w;
    if (!tt::try_vec_grow(w, want)) return E_OUTOFMEMORY;
    w.resize(want, 0);
    FIND_DATAW fw;
    memset(&fw, 0, sizeof fw);
    HRESULT hr = o->GetPath(w.data(), (int)w.size(), fd ? &fw : nullptr, flags);
    if (hr < 0 && hr != (HRESULT)0x8007007A) return hr;
    FIND_DATAA fa;
    if (fd) {
        memset(&fa, 0, sizeof fa);
        fa.attrs = fw.attrs; fa.ct = fw.ct; fa.at = fw.at; fa.wt = fw.wt; fa.size_hi = fw.size_hi; fa.size_lo = fw.size_lo;
        (void)to_a_safe(fa.name, 260, fw.name);
        if (!tt_mem_writable(fd, sizeof *fd)) return E_INVALIDARG;
    }
    int rc = to_a_safe(file, cch, w.data());   /* cut short without an error, unlike the W method */
    if (rc) return rc == 2 ? E_OUTOFMEMORY : E_INVALIDARG;
    if (fd && !tt_probe_poke_copy(fd, &fa, sizeof fa)) return E_INVALIDARG;
    return hr;
}
HRESULT WINAPI LinkA::GetIDList(void **pidl) { return o->GetIDList(pidl); }
HRESULT WINAPI LinkA::SetIDList(const void *pidl) { return o->SetIDList(pidl); }
#define A_GET(m, field) HRESULT WINAPI LinkA::m(char *s, int cch) { \
    if (!s || cch < 0 || (cch && !tt_mem_writable(s, (size_t)cch))) return E_INVALIDARG; \
    tt_wstr v; \
    if (!copy_locked_wstr(o->lock, o->l.field, v)) return E_OUTOFMEMORY; \
    int rc = to_a_safe(s, cch, v); \
    return rc ? (rc == 2 ? E_OUTOFMEMORY : E_INVALIDARG) : S_OK; \
}
#define A_SET(m) HRESULT WINAPI LinkA::m(const char *s) { \
    if (!s) return o->m(nullptr); \
    tt_wstr w; bool oom = false; \
    if (!from_a_safe(s, w, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG; \
    return o->m(w.c_str()); \
}
A_GET(GetDescription, desc) A_SET(SetDescription)
A_GET(GetWorkingDirectory, workdir) A_SET(SetWorkingDirectory)
A_SET(SetArguments)
HRESULT WINAPI LinkA::GetArguments(char *s, int cch)
{
    /* keep off-lock guest AV on unwritable s for Win11 parity (test_locked_reads_1440) */
    if (!s || cch < 0) return E_INVALIDARG;
    tt_wstr v;
    if (!copy_locked_wstr(o->lock, o->l.args, v)) return E_OUTOFMEMORY;
    int rc = to_a_safe(s, cch, v);
    if (rc == 2) return E_OUTOFMEMORY;
    if (rc == 1) tt_raise_av(true, s);
    return S_OK;
}
HRESULT WINAPI LinkA::GetHotkey(WORD *k) { return o->GetHotkey(k); }
HRESULT WINAPI LinkA::SetHotkey(WORD k) { return o->SetHotkey(k); }
HRESULT WINAPI LinkA::GetShowCmd(int *c) { return o->GetShowCmd(c); }
HRESULT WINAPI LinkA::SetShowCmd(int c) { return o->SetShowCmd(c); }
HRESULT WINAPI LinkA::GetIconLocation(char *s, int cch, int *idx)
{
    if (!s || !idx || cch < 0 || (cch && !tt_mem_writable(s, (size_t)cch)) || !tt_mem_writable(idx, sizeof *idx)) return E_INVALIDARG;
    size_t want = 1024;
    {
        tt::SysvScopedLock g(o->lock);
        size_t n = o->l.icon_env.empty() ? o->l.icon.size() : o->l.icon_env.size();
        if (n + 1 > want) want = n + 1;
    }
    if (want > (size_t)INT_MAX) want = (size_t)INT_MAX;
    std::vector<WCHAR> w;
    if (!tt::try_vec_grow(w, want)) return E_OUTOFMEMORY;
    w.resize(want, 0);
    int idx_local = 0;
    HRESULT hr = o->GetIconLocation(w.data(), (int)w.size(), &idx_local);
    if (hr < 0) return hr;
    int prev_idx = 0;
    bool have_prev = tt_peek_copy(&prev_idx, idx, sizeof prev_idx);
    if (cch && !tt_mem_writable(s, (size_t)cch)) return E_INVALIDARG;
    if (!tt_probe_poke_copy(idx, &idx_local, sizeof idx_local)) return E_INVALIDARG;
    int rc = to_a_safe(s, cch, w.data());
    if (rc) {
        if (have_prev) (void)tt_probe_poke_copy(idx, &prev_idx, sizeof prev_idx);
        return rc == 2 ? E_OUTOFMEMORY : E_INVALIDARG;
    }
    return hr;
}
HRESULT WINAPI LinkA::SetIconLocation(const char *s, int idx)
{
    if (!s) return o->SetIconLocation(nullptr, idx);
    tt_wstr w; bool oom = false;
    if (!from_a_safe(s, w, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    return o->SetIconLocation(w.c_str(), idx);
}
HRESULT WINAPI LinkA::SetRelativePath(const char *s, DWORD r)
{
    if (!s) return o->SetRelativePath(nullptr, r);
    tt_wstr w; bool oom = false;
    if (!from_a_safe(s, w, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    return o->SetRelativePath(w.c_str(), r);
}
HRESULT WINAPI LinkA::Resolve(HWND h, DWORD f) { return o->Resolve(h, f); }
HRESULT WINAPI LinkA::SetPath(const char *s)
{
    tt_wstr w; bool oom = false;
    if (!from_a_safe(s, w, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    return o->SetPath(w.c_str());
}

HRESULT WINAPI ResolveLink::ResolveShellLink(tt::IUnknown *punk, HWND hwnd, DWORD fFlags)
{
    if (!punk) return o->Resolve(hwnd, fFlags);
    if (!tt_probe_com_slots(punk, {})) return E_INVALIDARG;
    IShellLinkW_ *sl = nullptr;
    HRESULT hr = tt::com_qi_guest(punk, IID_IShellLinkW_, reinterpret_cast<void **>(&sl));
    if (hr < 0 || !sl) return hr < 0 ? hr : E_NOINTERFACE;
    if (!tt_probe_com_slots(sl, { 19 })) {
        tt::com_release_safe(sl);
        return E_NOINTERFACE;
    }
    tt::UnwindUndo sl_undo(sl, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<IShellLinkW_ *>(p)); }, false);
    {
        tt::AppCall app;
        hr = sl->Resolve(hwnd, fFlags);
    }
    sl_undo.end();
    tt::com_release_safe(sl);
    return hr;
}

/* ---- IPersistFile ---- */
HRESULT WINAPI PersistFile::GetClassID(GUID *c) { if (!c || !tt_poke_copy(c, &CLSID_ShellLink_, sizeof CLSID_ShellLink_)) return E_POINTER; return S_OK; }
HRESULT WINAPI PersistFile::IsDirty() { tt::ScopedLock g(o->lock); return o->dirty ? S_OK : S_FALSE; }
HRESULT WINAPI PersistFile::Load(const WCHAR *name, DWORD mode)
{
    if (!name) return E_INVALIDARG;
    tt_wstr given;
    bool oom = false;
    if (!peek_wstr(name, given, false, &oom)) return oom ? E_OUTOFMEMORY : HR_WIN32(998 /* ERROR_NOACCESS */);
    auto create = K32_FN("CreateFileW", HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
    auto read = K32_FN("ReadFile", BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *));
    auto close = K32_FN("CloseHandle", BOOL (WINAPI *)(HANDLE));
    HANDLE h = create(given.c_str(), 0x80000000 /* GENERIC_READ */, 3 /* FILE_SHARE_READ | WRITE */, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    if (h == (HANDLE)(LONG_PTR)-1) return HR_WIN32(last_error());
    tt::TryBuf buf;
    uint8_t chunk[2048];
    DWORD got = 0;
    while (read(h, chunk, sizeof chunk, &got, nullptr) && got) {
        if (!buf.append(chunk, got)) { close(h); return E_OUTOFMEMORY; }
    }
    close(h);
    HRESULT phr = o->parse(buf.size() ? (const uint8_t *)buf.data() : nullptr, buf.size());
    if (phr < 0) return phr;
    tt_wstr full = full_path(given);
    tt::SysvScopedLock g(o->lock);
    o->cur_file = std::move(given);   /* as given: GetCurFile answers just this */
    o->cur_full = std::move(full);
    (void)mode;
    return S_OK;
}
HRESULT WINAPI PersistFile::Save(const WCHAR *name, BOOL remember)
{
    const tt_wstr given = name ? tt_wstr(name) : tt_wstr();   /* a bad pointer faults here, not under the lock */
    tt_wstr target;
    if (name) {
        target = full_path(given);
    } else if (!copy_locked_wstr(o->lock, o->cur_full, target)) {
        return E_OUTOFMEMORY;
    }
    if (name && target.empty()) target = given;
    if (target.empty()) return name ? E_INVALIDARG : S_OK;   /* a link without a file has nowhere to go: S_OK (Windows 7+) */
    std::vector<uint8_t> img;
    if (!o->image(&img)) return E_OUTOFMEMORY;
    if (DWORD err = tt_save_file(target.c_str(), img.data(), img.size(), 1 /* FILE_SHARE_READ */)) return HR_WIN32(err);
    tt_wstr new_file, new_full;
    if (name && remember) {
        if (!tt::try_str_reserve(new_file, given.size()) || !tt::try_str_reserve(new_full, target.size()))
            return E_OUTOFMEMORY;
        new_file = given;
        new_full = target;
    }
    {
        tt::SysvScopedLock g(o->lock);
        if (remember || !name) {
            if (name) { o->cur_file = std::move(new_file); o->cur_full = std::move(new_full); }
            o->dirty = false;
        }
    }
    tt_shortcuts_changed(target.c_str());
    set_error(0);
    return S_OK;
}
HRESULT WINAPI PersistFile::GetCurFile(WCHAR **name)
{
    if (!tt::com_clear(name)) return E_POINTER;
    std::basic_string<WCHAR> cur;
    {
        tt::SysvScopedLock g(o->lock);
        if (!tt::try_str_reserve(cur, o->cur_file.size())) return E_OUTOFMEMORY;
        cur = o->cur_file;
    }
    if (cur.empty()) return S_FALSE;
    WCHAR *res = tt_co_wcsdup(cur.c_str());
    if (!res) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(name), res)) { tt_CoTaskMemFree(res); return E_POINTER; }
    return S_OK;
}

/* ---- IPersistStream ---- */
HRESULT WINAPI PersistStream::GetClassID(GUID *c)
{
    if (!c || !tt_poke_copy(c, &CLSID_ShellLink_, sizeof CLSID_ShellLink_)) return E_POINTER;
    return S_OK;
}
HRESULT WINAPI PersistStream::IsDirty()
{
    tt::ScopedLock g(o->lock);
    return o->dirty ? S_OK : S_FALSE;
}
/* Windows reads exactly the link's structure ([MS-SHLLINK]: header, IDList, LinkInfo, strings, extra data up to the
 * terminal block) and leaves the stream right after it: a link can be one object of several in a stream (OLE
 * serialisation, compound documents). Bug: Titania read 4 KiB parts to the end of the stream, consuming what followed
 * the link and reading at the end of the program's stream (the Guild Wars 2 crash class). The structure's own sizes
 * say what to read; the size from Stat only tells whether the optional extra data (and its terminal block) is there,
 * so a link at the very end of a stream without a terminal block does not read at the end either. */
namespace {
using LinkSelfPin = tt::SelfPin<ShellLink>;
struct LinkReader {
    IStream_ *s;
    tt::TryBuf *lb;
    uint64_t left = ~0ull;   /* bytes up to the end of the stream (~0: unknown) */
    HRESULT hr = S_OK;
    bool at_end = false;     /* the last take found nothing at all (no error) */
    bool take(uint64_t n)
    {
        if (!n) return true;
        size_t at = lb->size();
        if (n > left) left = ~0ull;   /* the structure goes on past the claimed size: Stat is wrong, Windows ignores it */
        HRESULT r = tt_istream_read_all(s, *lb, n, /*append=*/true);
        uint64_t total_got = lb->size() >= at ? (uint64_t)(lb->size() - at) : 0;
        if (left != ~0ull) left = left > total_got ? left - total_got : 0;
        if (r < 0) { hr = r; return false; }
        if (total_got != n) { hr = E_FAIL; at_end = !total_got; return false; }
        return true;
    }
    uint32_t at32(size_t o) const { uint32_t v; memcpy(&v, lb->bytes() + o, 4); return v; }
    uint16_t at16(size_t o) const { uint16_t v; memcpy(&v, lb->bytes() + o, 2); return v; }
};
}
HRESULT WINAPI PersistStream::Load(IStream_ *s)
{
    if (!s) return E_POINTER;
    if (!tt_probe_com_slots(s, { 3, 5, 12 }, false)) return E_INVALIDARG;
    LinkSelfPin pin(o);
    tt::Box<tt::TryBuf> lb;
    if (!lb) return E_OUTOFMEMORY;
    LinkReader r{ s, &*lb };
    STATSTG_ st = {};
    uint64_t pos = 0;
    if (tt_istream_stat(s, &st, sizeof(st), 1 /* STATFLAG_NONAME */) >= 0) {
        if (tt_istream_seek(s, 0, 1 /* STREAM_SEEK_CUR */, &pos) >= 0)
            r.left = st.cbSize > pos ? st.cbSize - pos : 0;
    }
    if (!r.left) return E_FAIL;   /* an empty stream (or one at its end) is no link: nothing to read */
    if (!r.take(0x4C)) { o->keep_header(lb->bytes(), lb->size()); return r.hr; }
    if (r.at32(0) != 0x4C) { o->keep_header(lb->bytes(), lb->size()); return E_FAIL; }
    DWORD flags = r.at32(20);
    if (flags & LNK_HAS_IDLIST) {
        if (!r.take(2) || !r.take(r.at16(lb->size() - 2))) return r.hr;
    }
    if (flags & LNK_HAS_LINKINFO) {
        if (!r.take(4)) return r.hr;
        uint32_t sz = r.at32(lb->size() - 4);
        if (sz < 4 || !r.take(sz - 4)) return r.hr != S_OK ? r.hr : E_FAIL;
    }
    static const DWORD sflags[] = { LNK_HAS_NAME, LNK_HAS_RELPATH, LNK_HAS_WORKDIR, LNK_HAS_ARGS, LNK_HAS_ICON };
    for (DWORD f : sflags) {
        if (!(flags & f)) continue;
        if (!r.take(2)) return r.hr;
        size_t cnt = r.at16(lb->size() - 2);
        if (!r.take((flags & LNK_UNICODE) ? cnt * 2 : cnt)) return r.hr;
    }
    /* extra data blocks up to the terminal block (size < 4); a link that ends without one (older writers) ends there */
    for (;;) {
        if (!r.left) break;
        if (!r.take(4)) { if (r.at_end) break; return r.hr; }
        uint32_t bs = r.at32(lb->size() - 4);
        if (bs < 4) break;
        if (!r.take(bs - 4)) return r.hr;
    }
    return o->parse(lb->bytes(), lb->size());
}
HRESULT WINAPI PersistStream::Save(IStream_ *s, BOOL clear_dirty)
{
    if (!s) return E_POINTER;
    if (!tt_probe_com_slots(s, { 4 }, false)) return E_INVALIDARG;
    LinkSelfPin pin(o);
    tt::Box<std::vector<uint8_t>> img;
    if (!img || !o->image(&*img)) return E_OUTOFMEMORY;
    HRESULT hr = tt_istream_write_exact(s, img->data(), img->size(), nullptr, (HRESULT)0x8003001D /* STG_E_WRITEFAULT */);
    if (hr < 0) return hr;
    if (clear_dirty) {
        tt::SysvScopedLock g(o->lock);
        o->dirty = false;
    }
    return S_OK;
}
HRESULT WINAPI PersistStream::GetSizeMax(uint64_t *size)
{
    uint64_t z = 0;
    if (!size || !tt_poke_copy(size, &z, sizeof z)) return E_POINTER;
    std::vector<uint8_t> img;
    if (!o->image(&img)) return E_OUTOFMEMORY;
    uint64_t sz = img.size();
    return tt_poke_copy(size, &sz, sizeof sz) ? S_OK : E_POINTER;
}

HRESULT WINAPI PropStore::GetCount(DWORD *cProps)
{
    IPropertyStore_sl *p = o->ensure_prop_store();
    if (!p) return E_OUTOFMEMORY;
    HRESULT hr = p->GetCount(cProps);
    p->Release();
    return hr;
}
HRESULT WINAPI PropStore::GetAt(DWORD iProp, void *pkey)
{
    IPropertyStore_sl *p = o->ensure_prop_store();
    if (!p) return E_OUTOFMEMORY;
    HRESULT hr = p->GetAt(iProp, pkey);
    p->Release();
    return hr;
}
HRESULT WINAPI PropStore::GetValue(const void *key, void *pv)
{
    IPropertyStore_sl *p = o->ensure_prop_store();
    if (!p) return E_OUTOFMEMORY;
    HRESULT hr = p->GetValue(key, pv);
    p->Release();
    return hr;
}
HRESULT WINAPI PropStore::SetValue(const void *key, const void *pv)
{
    IPropertyStore_sl *p = o->ensure_prop_store();
    if (!p) return E_OUTOFMEMORY;
    HRESULT hr = p->SetValue(key, pv);
    p->Release();
    if (hr >= 0) { tt::SysvScopedLock g(o->lock); o->dirty = true; }
    return hr;
}
HRESULT WINAPI PropStore::Commit()
{
    IPropertyStore_sl *p = o->ensure_prop_store();
    if (!p) return E_OUTOFMEMORY;
    HRESULT hr = p->Commit();
    p->Release();
    if (hr >= 0) { tt::SysvScopedLock g(o->lock); o->dirty = true; }
    return hr;
}

HRESULT create_shelllink(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    ShellLink *l = new (std::nothrow) ShellLink();
    if (!l) return E_OUTOFMEMORY;
    HRESULT hr = l->QueryInterface(iid, out);
    l->Release();
    return hr;
}

} // namespace

TT_COM_CLASS(ShellLink, CLSID_ShellLink_, create_shelllink)
