/*
 * shell32: the shell's context menu, for items of a folder (open, cut, copy, paste, delete, properties) and for the
 * folder itself (paste, properties): SHCreateDefaultContextMenu, CDefFolderMenu_Create2 and through them
 * IShellFolder::GetUIObjectOf / CreateViewObject.
 *
 * Files travel over the OLE clipboard: the items' data object with "Preferred DropEffect" (cut = move), pasted with
 * SHFileOperation from its CF_HDROP.
 */
#include "shell32_ns.h"
#include "util/code_ptr.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/k32_alloc.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <limits.h>
#include <new>

#include <pthread.h>
#include <string.h>

TT_GUID(IID_IContextMenu_, 0x000214e4, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IContextMenu2_, 0x000214f4, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IContextMenu3_, 0xbcfce0a0, 0xec17, 0x11d0, 0x8d, 0x10, 0x00, 0xa0, 0xc9, 0x0f, 0x27, 0x19);
TT_GUID(IID_IShellExtInit_, 0x000214e8, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IObjectWithSite_, 0xfc4801a3, 0x2ba9, 0x11cf, 0xa2, 0x29, 0x00, 0xaa, 0x00, 0x3d, 0x73, 0x52);

struct CMINVOKECOMMANDINFO_ {
    DWORD cbSize, fMask;
    HWND hwnd;
    const char *lpVerb, *lpParameters, *lpDirectory;
    int nShow;
    DWORD dwHotKey;
    HANDLE hIcon;
};
static_assert(sizeof(CMINVOKECOMMANDINFO_) == (TT_64 ? 56 : 36));
struct CMINVOKECOMMANDINFOEX_ {
    DWORD cbSize, fMask;
    HWND hwnd;
    const char *lpVerb, *lpParameters, *lpDirectory;
    int nShow;
    DWORD dwHotKey;
    HANDLE hIcon;
    const char *lpTitle;
    const WCHAR *lpVerbW, *lpParametersW, *lpDirectoryW, *lpTitleW;
    struct { LONG x, y; } ptInvoke;
};
static_assert(sizeof(CMINVOKECOMMANDINFOEX_) == (TT_64 ? 104 : 64));
struct DEFCONTEXTMENU_ {
    HWND hwnd;
    tt::IUnknown *pcmcb;
    const void *pidlFolder;
    IShellFolder_s32 *psf;
    UINT cidl;
    const void **apidl;
    tt::IUnknown *punkAssociationInfo;
    UINT cKeys;
    const void *aKeys;
};
static_assert(sizeof(DEFCONTEXTMENU_) == (TT_64 ? 72 : 36));
struct QCMINFO_ { HANDLE hmenu; UINT indexMenu, idCmdFirst, idCmdLast; const void *pIdMap; };
static_assert(sizeof(QCMINFO_) == (TT_64 ? 32 : 20));
struct SHELLEXECUTEINFOW_ {
    DWORD cbSize; ULONG fMask; HWND hwnd; const WCHAR *lpVerb, *lpFile, *lpParameters, *lpDirectory; int nShow;
    void *hInstApp; const void *lpIDList; const WCHAR *lpClass; HANDLE hkeyClass; DWORD dwHotKey; HANDLE hIcon, hProcess;
};
static_assert(sizeof(SHELLEXECUTEINFOW_) == (TT_64 ? 112 : 60));
#if !TT_64
#pragma pack(push, 1)   /* shellapi.h: packed on 32-bit Windows */
#endif
struct SHFILEOPSTRUCTW_ {
    HWND hwnd; UINT wFunc; const WCHAR *pFrom, *pTo; WORD fFlags; BOOL fAnyOperationsAborted; void *hNameMappings; const WCHAR *lpszProgressTitle;
};
#if !TT_64
#pragma pack(pop)
#endif
static_assert(sizeof(SHFILEOPSTRUCTW_) == (TT_64 ? 56 : 30));

/* interfaces called on, or by, program objects: not in an anonymous namespace */
struct IContextMenu3_ : tt::IUnknown {
    virtual HRESULT WINAPI QueryContextMenu(HANDLE hmenu, UINT indexMenu, UINT idCmdFirst, UINT idCmdLast, UINT uFlags) = 0;
    virtual HRESULT WINAPI InvokeCommand(CMINVOKECOMMANDINFO_ *pici) = 0;
    virtual HRESULT WINAPI GetCommandString(UINT_PTR idCmd, UINT uType, UINT *pReserved, char *pszName, UINT cchMax) = 0;
    virtual HRESULT WINAPI HandleMenuMsg(UINT, WPARAM, LPARAM) = 0;
    virtual HRESULT WINAPI HandleMenuMsg2(UINT, WPARAM, LPARAM, LRESULT *) = 0;
};
struct IShellExtInit_ : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(const void *pidlFolder, IDataObject_s32 *data, HANDLE progid) = 0;
};
struct IObjectWithSite_ : tt::IUnknown {
    virtual HRESULT WINAPI SetSite(tt::IUnknown *site) = 0;
    virtual HRESULT WINAPI GetSite(const GUID &riid, void **out) = 0;
};
struct IContextMenuCB_ : tt::IUnknown {
    virtual HRESULT WINAPI CallBack(IShellFolder_s32 *psf, HWND hwnd, IDataObject_s32 *data, UINT msg, WPARAM w, LPARAM l) = 0;
};
using IContextMenuCB = IContextMenuCB_;
TT_GUID(IID_IContextMenuCB, 0x3409e930, 0x5a39, 0x11d1, 0x83, 0xfa, 0x00, 0xa0, 0xc9, 0x0d, 0xc8, 0x49);
typedef HRESULT (WINAPI *LPFNDFMCALLBACK_)(IShellFolder_s32 *psf, HWND hwnd, IDataObject_s32 *data, UINT msg, WPARAM w, LPARAM l);

namespace {

using tt_shell::Pidl;
using tt_shell::Loc;
using tt_shell::Ns;

template <class T>
bool sh_vec_grow(std::vector<T> &v, size_t add)
{
    size_t need = 0;
    if (!tt::checked_add(v.size(), add, &need) || need > v.max_size()) return false;
    if (need <= v.capacity()) return true;
    size_t cap = v.capacity();
    size_t want = (cap && cap <= v.max_size() - cap) ? std::max(need, cap * 2) : need;
    auto probe = [](size_t k) {
        size_t bytes = 0;
        return tt::checked_mul(k, sizeof(T), &bytes) && tt::try_alloc_probe(bytes);
    };
    if (!probe(want)) {
        if (want == need || !probe(need)) return false;
        want = need;
    }
    v.reserve(want);
    return true;
}

template <class S>
bool sh_str_grow(S &s, size_t add)
{
    size_t need = 0;
    if (!tt::checked_add(s.size(), add, &need) || need > s.max_size()) return false;
    if (need <= s.capacity()) return true;
    size_t cap = s.capacity();
    size_t want = (cap && cap <= s.max_size() - cap) ? std::max(need, cap * 2) : need;
    if (tt::try_str_reserve(s, want)) return true;
    return want != need && tt::try_str_reserve(s, need);
}

enum : UINT { ID_OPEN = 0, ID_DELETE = 17, ID_PROPERTIES = 19, ID_CUT = 24, ID_COPY = 25, ID_PASTE = 26, ID_CALLBACK = 64, ID_NONE = ~0u };
enum : DWORD { EFFECT_COPY = 1, EFFECT_MOVE = 2, EFFECT_LINK = 4 };
enum : DWORD { CAN_COPY = 1, CAN_MOVE = 2, CAN_DELETE = 0x20, HAS_PROPERTIES = 0x40 };   /* SFGAO_* */
constexpr WORD CF_HDROP_ = 15;

/* the verbs with Windows' own command ids, help descriptions, and the DFM_CMD_* a callback knows them by */
struct Verb { UINT id; const char *name; const char16_t *text; const char *help; WPARAM dfm; };
const Verb verbs[] = {
    { ID_OPEN, "open", u"&Open", "Opens the selected item.", 0 },
    { ID_CUT, "cut", u"Cu&t", "Removes the selected items and copies them onto the Clipboard.", (WPARAM)-2 },
    { ID_COPY, "copy", u"&Copy", "Copies the selected items to the Clipboard.", (WPARAM)-3 },
    { ID_PASTE, "paste", u"&Paste", "Inserts the items you have copied or cut into the selected location.", (WPARAM)-7 },
    { ID_DELETE, "delete", u"&Delete", "Deletes the selected items.", (WPARAM)-1 },
    { ID_PROPERTIES, "properties", u"P&roperties", "Displays the properties of the selected items.", (WPARAM)-5 },
};
const Verb *verb_of(UINT_PTR id)
{
    for (const Verb &v : verbs) if (v.id == id) return &v;
    return nullptr;
}

void init_format(FORMATETC_s32 &f, WORD cf)
{
    memset(&f, 0, sizeof f);
    f.cfFormat = cf;
    f.ptd = nullptr;
    f.dwAspect = 1 /* DVASPECT_CONTENT */;
    f.lindex = -1;
    f.tymed = 1 /* TYMED_HGLOBAL */;
}
WORD drop_effect_format()
{
    auto fn = TT_BUILTIN_FN("user32", RegisterClipboardFormatW, UINT, const WCHAR *);
    return fn ? (WORD)fn((const WCHAR *)u"Preferred DropEffect") : 0;
}

class ContextMenu final : public tt::Com<ContextMenu, IContextMenu3_> {
    HWND hwnd_;
    tt::ComBoxNode<IShellFolder_s32> *psf_ = nullptr;
    Pidl folder_;               /* empty = ask psf_ */
    std::vector<Pidl> items_;
    LPFNDFMCALLBACK_ cb_fn_;
    IContextMenuCB_ *cb_obj_;
    tt::ComBoxNode<IDataObject_s32> *data_ = nullptr;   /* the items', for the callback */
    UINT cb_count_ = 0;                 /* commands the callback added */
    mutable pthread_mutex_t site_mu_ = PTHREAD_MUTEX_INITIALIZER;
    tt::ComBoxNode<tt::IUnknown> *site_ = nullptr;

    tt::ComBoxNode<IShellFolder_s32> *pin_psf() const
    {
        tt::SysvScopedLock l(site_mu_);
        if (psf_) psf_->pin();
        return psf_;
    }
    tt::ComBoxNode<IDataObject_s32> *pin_data() const
    {
        tt::SysvScopedLock l(site_mu_);
        if (data_) data_->pin();
        return data_;
    }
    Pidl snapshot_folder() const
    {
        tt::SysvScopedLock l(site_mu_);
        Pidl out;
        if (!folder_.empty() && tt::try_vec_grow(out, folder_.size()))
            out.assign(folder_.begin(), folder_.end());
        return out;
    }

    struct ExtInit final : IShellExtInit_ {
        ContextMenu *o;
        HRESULT WINAPI __attribute__((no_stack_protector)) QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI Initialize(const void *pidlFolder, IDataObject_s32 *data, HANDLE) override
        {
            tt::SelfPin<ContextMenu> pin(o);
            Pidl dir;
            if (pidlFolder) {
                dir = tt_shell::pidl_copy(pidlFolder);
                if (dir.empty()) return E_INVALIDARG;
            }
            tt::ComBoxNode<IDataObject_s32> *next_data = nullptr;
            if (data) {
                if (!tt_probe_com_iface(data, 3, true)) return E_INVALIDARG;
                if (!tt::com_addref_safe(data)) return E_INVALIDARG;
                next_data = tt::ComBoxNode<IDataObject_s32>::adopt(data);
                if (!next_data) return E_OUTOFMEMORY;
            }
            tt::ComBoxNode<IShellFolder_s32> *next_sf = nullptr;
            if (!dir.empty()) {
                IShellFolder_s32 *raw_sf = tt_shell::new_folder(dir);
                if (!raw_sf) {
                    if (next_data) next_data->release();
                    return E_OUTOFMEMORY;
                }
                next_sf = tt::ComBoxNode<IShellFolder_s32>::adopt(raw_sf);
                if (!next_sf) {
                    if (next_data) next_data->release();
                    return E_OUTOFMEMORY;
                }
            }
            tt::ComBoxNode<IDataObject_s32> *old_data = nullptr;
            tt::ComBoxNode<IShellFolder_s32> *old_sf = nullptr;
            {
                tt::SysvScopedLock l(o->site_mu_);
                if (!dir.empty()) o->folder_ = std::move(dir);
                if (next_sf) { old_sf = o->psf_; o->psf_ = next_sf; }
                old_data = o->data_;
                o->data_ = next_data;
                o->cb_count_ = 0;
            }
            if (old_data) old_data->release();
            if (old_sf) old_sf->release();
            return S_OK;
        }
    } ext_init_;
    struct Site final : IObjectWithSite_ {
        ContextMenu *o;
        HRESULT WINAPI __attribute__((no_stack_protector)) QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI SetSite(tt::IUnknown *site) override
        {
            tt::SelfPin<ContextMenu> pin(o);
            tt::ComBoxNode<tt::IUnknown> *next = nullptr, *old = nullptr;
            if (site) {
                if (!tt_probe_com_iface(site, 3, true)) return E_INVALIDARG;
                next = tt::ComBoxNode<tt::IUnknown>::retain(site);
                if (!next) return E_OUTOFMEMORY;
            }
            {
                tt::SysvScopedLock l(o->site_mu_);
                old = o->site_;
                o->site_ = next;
            }
            if (old) old->release();
            return S_OK;
        }
        HRESULT WINAPI GetSite(const GUID &riid, void **out) override
        {
            if (!tt::com_clear(out)) return E_POINTER;
            GUID giid{};
            if (!tt_probe_read_guid(tt_refiid_ptr(riid), &giid)) return E_POINTER;
            tt::SelfPin<ContextMenu> pin(o);
            tt::ComBoxNode<tt::IUnknown> *cur = nullptr;
            {
                tt::SysvScopedLock l(o->site_mu_);
                cur = o->site_;
                if (cur) cur->pin();
            }
            if (!cur) return E_FAIL;
            void *res = nullptr;
            HRESULT hr = E_FAIL;
            {
                tt::UnwindUndo undo_cur(cur, [](void *x) {
                    if (!tt_unwind_ending && x) static_cast<tt::ComBoxNode<tt::IUnknown> *>(x)->release();
                });
                hr = tt::com_qi_guest(cur->ptr, giid, &res);
                undo_cur.end();
            }
            cur->release();
            if (hr < 0) return hr;
            HRESULT pub = tt::com_publish_guest_owned(out, res);
            return pub < 0 ? pub : hr;
        }
    } object_site_;
    struct CbTearOff final : IContextMenuCB_ {
        ContextMenu *o;
        HRESULT WINAPI __attribute__((no_stack_protector)) QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI CallBack(IShellFolder_s32 *psf, HWND hwnd, IDataObject_s32 *data, UINT msg, WPARAM w, LPARAM l) override
        {
            if (!o->cb_obj_) return E_NOTIMPL;
            if (!tt_probe_com_slots(o->cb_obj_, { 3 }, false)) return E_INVALIDARG;
            tt::SelfPin<ContextMenu> pin(o);
            tt::AppCall app;
            return o->cb_obj_->CallBack(psf, hwnd, data, msg, w, l);
        }
    } cb_tearoff_;

    LONG own_refs_ = 1;
public:
    ContextMenu(HWND hwnd, IShellFolder_s32 *psf, Pidl folder, std::vector<Pidl> items, LPFNDFMCALLBACK_ fn, IContextMenuCB_ *cb)
        : hwnd_(hwnd), folder_(std::move(folder)), items_(std::move(items)), cb_fn_(fn), cb_obj_(cb)
    {
        ext_init_.o = object_site_.o = cb_tearoff_.o = this;
        IShellFolder_s32 *owned_sf = nullptr;
        if (!psf && !folder_.empty()) owned_sf = tt_shell::new_folder(folder_);
        else if (psf && tt::com_addref_safe(psf)) owned_sf = psf;
        psf_ = tt::ComBoxNode<IShellFolder_s32>::adopt(owned_sf);
        if (cb_obj_ && !tt::com_addref_safe(cb_obj_)) cb_obj_ = nullptr;
    }
    ~ContextMenu() { pthread_mutex_destroy(&site_mu_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ContextMenu *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::UnwindUndo rearm(self, destroy);
            if (auto *s = self->site_) { self->site_ = nullptr; s->release(); }
            if (auto *d = self->data_) { self->data_ = nullptr; d->release(); }
            if (auto *f = self->psf_) { self->psf_ = nullptr; f->release(); }
            if (auto *cb = self->cb_obj_) { self->cb_obj_ = nullptr; tt::com_release_safe(cb); }
            rearm.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static WINAPI void destroy_ms(ContextMenu *p) { destroy(p); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        void *iface = nullptr;
        if (g == IID_IShellExtInit_) iface = static_cast<IShellExtInit_ *>(&ext_init_);
        else if (g == IID_IObjectWithSite_) iface = static_cast<IObjectWithSite_ *>(&object_site_);
        else if (g == IID_IContextMenuCB && cb_obj_) iface = static_cast<IContextMenuCB_ *>(&cb_tearoff_);
        else if (g == IID_IUnknown || g == IID_IContextMenu_ || g == IID_IContextMenu2_ || g == IID_IContextMenu3_)
            iface = static_cast<IContextMenu3_ *>(this);
        else return E_NOINTERFACE;
        AddRef();
        return tt_com_qi_publish_ref(out, iface, static_cast<IContextMenu3_ *>(this));
    }

    HRESULT WINAPI QueryContextMenu(HANDLE menu, UINT index, UINT first, UINT last, UINT flags) override
    {
        tt::SelfPin<ContextMenu> pin(this);
        auto insert = TT_BUILTIN_FN("user32", InsertMenuW, BOOL, HANDLE, UINT, UINT, UINT_PTR, const WCHAR *);
        auto set_default = TT_BUILTIN_FN("user32", SetMenuDefaultItem, BOOL, HANDLE, UINT, UINT);
        if (!menu || !insert) return E_INVALIDARG;
        const DWORD can = attributes();
        UINT end = 0, group = 0;   /* one past the last id used; the group of the last line */
        auto add = [&](UINT id, UINT in_group) {
            if (first > last || id > last - first) return;
            if (group && group != in_group && insert(menu, index, 0xC00 /* MF_BYPOSITION | MF_SEPARATOR */, 0, nullptr) && index != ~0u) index++;
            group = in_group;
            if (!insert(menu, index, 0x400 /* MF_BYPOSITION */, first + id, (const WCHAR *)verb_of(id)->text)) return;
            if (index != ~0u) index++;
            if (id + 1 > end) end = id + 1;
        };
        const bool rest = !(flags & 1 /* CMF_DEFAULTONLY */);
        if (!items_.empty() && !(flags & 8 /* CMF_NOVERBS */)) {
            add(ID_OPEN, 1);
            if (set_default && end) set_default(menu, first + ID_OPEN, FALSE);
        }
        {
            tt::SysvScopedLock l(site_mu_);
            cb_count_ = 0;
        }
        if (rest && cb()) {
            QCMINFO_ q = { menu, index, first + ID_CALLBACK, last, nullptr };
            if (first <= last && last - first >= ID_CALLBACK && ask(1 /* DFM_MERGECONTEXTMENU */, flags, (LPARAM)&q) >= 0 && q.idCmdFirst > first + ID_CALLBACK) {
                index = q.indexMenu;
                UINT added = q.idCmdFirst - first - ID_CALLBACK;
                {
                    tt::SysvScopedLock l(site_mu_);
                    cb_count_ = added;
                }
                end = ID_CALLBACK + added;
                group = 2;
            }
        }
        if (rest && !items_.empty()) {
            if (can & CAN_MOVE) add(ID_CUT, 3);
            if (can & CAN_COPY) add(ID_COPY, 3);
        }
        wstr to;
        if (rest && target(to) && clipboard_has_files()) add(ID_PASTE, 3);
        if (rest && !items_.empty() && (can & CAN_DELETE)) add(ID_DELETE, 4);
        if (rest && (can & HAS_PROPERTIES)) add(ID_PROPERTIES, 5);
        return (HRESULT)(end & 0xFFFF);
    }

    HRESULT WINAPI InvokeCommand(CMINVOKECOMMANDINFO_ *ci) override
    {
        tt::SelfPin<ContextMenu> pin(this);
        CMINVOKECOMMANDINFO_ snap = {};
        if (!ci || !tt_peek_copy(&snap, ci, sizeof snap) || snap.cbSize < sizeof snap) return E_INVALIDARG;
        CMINVOKECOMMANDINFOEX_ snapex = {};
        const bool is_unicode = (snap.cbSize >= sizeof snapex) && ((snap.fMask & 0x00004000u /* CMIC_MASK_UNICODE */) != 0);
        if (is_unicode && !tt_peek_copy(&snapex, ci, sizeof snapex)) return E_INVALIDARG;
        UINT id = ID_NONE;
        if (is_unicode && (uintptr_t)snapex.lpVerbW >= 0x10000) {
            std::u16string wbuf;
            bool oom = false;
            if (!tt_peek_guest_wstr(snapex.lpVerbW, wbuf, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            bool ascii = true;
            std::string vbuf;
            if (!tt::try_str_reserve(vbuf, wbuf.size())) return E_OUTOFMEMORY;
            for (char16_t ch : wbuf) {
                if (ch > 0x7Fu) { ascii = false; break; }
                vbuf.push_back((char)ch);
            }
            if (ascii) for (const Verb &v : verbs) if (!strcasecmp(v.name, vbuf.c_str())) id = v.id;
        } else if (is_unicode && snapex.lpVerbW) {
            id = (UINT)(uintptr_t)snapex.lpVerbW;
        } else if ((uintptr_t)snap.lpVerb < 0x10000) {
            id = (UINT)(uintptr_t)snap.lpVerb;
        } else {
            std::string vbuf;
            bool oom = false;
            if (!tt_peek_guest_astr(snap.lpVerb, vbuf, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            for (const Verb &v : verbs) if (!strcasecmp(v.name, vbuf.c_str())) id = v.id;
        }
        LPARAM cb_params = (is_unicode && snapex.lpParametersW) ? (LPARAM)snapex.lpParametersW : (LPARAM)snap.lpParameters;
        UINT cb_cnt = 0;
        {
            tt::SysvScopedLock l(site_mu_);
            cb_cnt = cb_count_;
        }
        if (cb() && id >= ID_CALLBACK && id - ID_CALLBACK < cb_cnt)
            return ask(2 /* DFM_INVOKECOMMAND */, id - ID_CALLBACK, cb_params);
        const Verb *v = id == ID_NONE ? nullptr : verb_of(id);
        if (!v || (items_.empty() && id != ID_PASTE && id != ID_PROPERTIES)) return E_INVALIDARG;
        if (cb() && v->dfm) {
            HRESULT hr = ask(2 /* DFM_INVOKECOMMAND */, v->dfm, cb_params);
            if (hr != S_FALSE && hr != E_NOTIMPL) return hr;   /* else: the default */
        }
        HWND hwnd = snap.hwnd ? snap.hwnd : hwnd_;
        switch (id) {
        case ID_OPEN: {
            const wstr params = (is_unicode && snapex.lpParametersW) ? wide(snapex.lpParametersW) : ansi(snap.lpParameters);
            const wstr dir = (is_unicode && snapex.lpDirectoryW) ? wide(snapex.lpDirectoryW) : ansi(snap.lpDirectory);
            return open(hwnd, snap, params, dir);
        }
        case ID_CUT: return attributes() & CAN_MOVE ? to_clipboard(hwnd, EFFECT_MOVE) : E_FAIL;
        case ID_COPY: return attributes() & CAN_COPY ? to_clipboard(hwnd, EFFECT_COPY | EFFECT_LINK) : E_FAIL;
        case ID_PASTE: return paste(hwnd, snap.fMask);
        case ID_DELETE: return remove(hwnd, snap.fMask);
        case ID_PROPERTIES: return properties(hwnd);
        }
        return E_INVALIDARG;
    }

    HRESULT WINAPI GetCommandString(UINT_PTR id, UINT type, UINT *, char *name, UINT size) override
    {
        const bool wide = (type & 4u /* GCS_UNICODE */) != 0;
        const UINT base_type = type & ~4u;
        UINT cb_cnt = 0;
        {
            tt::SysvScopedLock l(site_mu_);
            cb_cnt = cb_count_;
        }
        if (cb() && id >= ID_CALLBACK && id - ID_CALLBACK < cb_cnt) {
            tt::SelfPin<ContextMenu> pin(this);
            UINT dfm_msg = 0;
            if (base_type == 1 /* GCS_HELPTEXT */) dfm_msg = wide ? 11u /* DFM_GETHELPTEXTW */ : 5u /* DFM_GETHELPTEXT */;
            else if (base_type == 0 /* GCS_VERB */) dfm_msg = wide ? 14u /* DFM_GETVERBW */ : 15u /* DFM_GETVERBA */;
            if (dfm_msg) {
                if (!name || size == 0) return E_INVALIDARG;
                UINT cch = size > 0xFFFFu ? 0xFFFFu : size;
                HRESULT hr = ask(dfm_msg, ((WPARAM)cch << 16) | (WPARAM)((id - ID_CALLBACK) & 0xFFFFu), (LPARAM)name);
                if (hr != E_NOTIMPL) return hr;
            }
        }
        const Verb *v = verb_of(id);
        const char *src = nullptr;
        switch (base_type) {
        case 2 /* GCS_VALIDATE */: return v ? S_OK : S_FALSE;
        case 0 /* GCS_VERB */:     src = v ? v->name : nullptr; break;
        case 1 /* GCS_HELPTEXT */: src = v ? v->help : nullptr; break;
        default: return E_NOTIMPL;
        }
        if (!src || !name || size == 0) return E_INVALIDARG;
        size_t slen = strlen(src), unit = wide ? 2 : 1;
        size_t copy_n = (base_type == 1) ? std::min<size_t>(slen, (size_t)size - 1) : slen;
        if (base_type == 0 && (size_t)size < slen + 1) return E_INVALIDARG;
        size_t bytes = 0;
        if (!tt::checked_mul(copy_n + 1, unit, &bytes) || !tt_shell::can_write(name, bytes)) return E_INVALIDARG;
        if (wide) {
            WCHAR wtmp[128];
            size_t off = 0;
            while (off < copy_n) {
                size_t chunk = std::min<size_t>(copy_n - off, 128u);
                for (size_t i = 0; i < chunk; i++) wtmp[i] = (unsigned char)src[off + i];
                if (!tt_probe_poke_copy((WCHAR *)name + off, wtmp, chunk * sizeof(WCHAR))) return E_INVALIDARG;
                off += chunk;
            }
            WCHAR nul = 0;
            if (!tt_probe_poke_copy((WCHAR *)name + copy_n, &nul, sizeof(nul))) return E_INVALIDARG;
        } else {
            if (copy_n && !tt_probe_poke_copy(name, src, copy_n)) return E_INVALIDARG;
            char nul = 0;
            if (!tt_probe_poke_copy(name + copy_n, &nul, 1)) return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI HandleMenuMsg(UINT msg, WPARAM wp, LPARAM lp) override
    {
        return HandleMenuMsg2(msg, wp, lp, nullptr);
    }
    HRESULT WINAPI HandleMenuMsg2(UINT msg, WPARAM wp, LPARAM lp, LRESULT *pres) override
    {
        if (pres) {
            LRESULT z = 0;
            if (!tt_shell::can_write(pres, sizeof(*pres)) || !tt_probe_poke_copy(pres, &z, sizeof(z))) return E_POINTER;
        }
        if (msg != 0x0117u /* WM_INITMENUPOPUP */ && msg != 0x002Bu /* WM_DRAWITEM */ &&
            msg != 0x002Cu /* WM_MEASUREITEM */ && msg != 0x0120u /* WM_MENUCHAR */)
            return E_NOTIMPL;
        if (cb()) {
            tt::SelfPin<ContextMenu> pin(this);
            HRESULT hr = ask(msg, wp, lp);
            if (hr != E_NOTIMPL) return hr;
        }
        return msg == 0x0120u /* WM_MENUCHAR */ ? E_FAIL : S_OK;
    }

private:
    bool cb() const { return cb_fn_ || cb_obj_; }
    HRESULT ask(UINT msg, WPARAM w, LPARAM l)
    {
        tt::ComBoxNode<IDataObject_s32> *d = pin_data();
        if (!d && !items_.empty()) {
            IDataObject_s32 *raw = data_object(hwnd_);
            tt::ComBoxNode<IDataObject_s32> *created = tt::ComBoxNode<IDataObject_s32>::adopt(raw);
            if (created) {
                tt::ComBoxNode<IDataObject_s32> *discard = nullptr;
                {
                    tt::SysvScopedLock lk(site_mu_);
                    if (!data_) {
                        data_ = created;
                        data_->pin();
                        d = data_;
                    } else {
                        d = data_;
                        d->pin();
                        discard = created;
                    }
                }
                if (discard) discard->release();
            }
        }
        tt::ComBoxNode<IShellFolder_s32> *sf = pin_psf();
        HRESULT hr = E_INVALIDARG;
        {
            tt::UnwindUndo undo_d(d, [](void *x) { if (!tt_unwind_ending && x) static_cast<tt::ComBoxNode<IDataObject_s32> *>(x)->release(); });
            tt::UnwindUndo undo_sf(sf, [](void *x) { if (!tt_unwind_ending && x) static_cast<tt::ComBoxNode<IShellFolder_s32> *>(x)->release(); });
            IShellFolder_s32 *sfp = sf ? sf->ptr : nullptr;
            IDataObject_s32 *dp = d ? d->ptr : nullptr;
            if (cb_fn_) {
                if (tt_code_callable((const void *)cb_fn_)) {
                    tt::AppCall app;
                    hr = cb_fn_(sfp, hwnd_, dp, msg, w, l);
                }
            } else if (cb_obj_ && tt_probe_com_slots(cb_obj_, { 3 }, false)) {
                tt::AppCall app;
                hr = cb_obj_->CallBack(sfp, hwnd_, dp, msg, w, l);
            }
            undo_sf.end();
            undo_d.end();
        }
        if (sf) sf->release();
        if (d) d->release();
        return hr;
    }

    const void **stage_pidls(UINT *out_n) const
    {
        *out_n = (UINT)items_.size();
        if (items_.empty()) return nullptr;
        size_t hdr = 0;
        if (!tt::checked_mul(items_.size(), sizeof(const void *), &hdr) || !tt::checked_add(hdr, (size_t)7u, &hdr)) return nullptr;
        hdr &= ~(size_t)7u;
        size_t total = hdr;
        for (const Pidl &i : items_) {
            size_t sz = 0;
            if (!tt::checked_add(i.size(), (size_t)7u, &sz)) return nullptr;
            sz &= ~(size_t)7u;
            if (!sz) sz = 8u;
            if (!tt::checked_add(total, sz, &total)) return nullptr;
        }
        BYTE *blk = (BYTE *)tt_heap_alloc(total, true);
        if (!blk) return nullptr;
        auto **ptrs = (const void **)blk;
        size_t off = hdr;
        for (size_t k = 0; k < items_.size(); k++) {
            const Pidl &i = items_[k];
            ptrs[k] = blk + off;
            if (!i.empty()) memcpy(blk + off, i.data(), i.size());
            size_t sz = (i.size() + 7u) & ~(size_t)7u;
            off += sz ? sz : 8u;
        }
        return ptrs;
    }
    /* what can be done with all the items, or with the folder */
    DWORD attributes() const
    {
        tt::ComBoxNode<IShellFolder_s32> *sf = pin_psf();
        if (!sf) return 0;
        if (!tt_probe_com_slots(sf->ptr, { 9 }, false)) { sf->release(); return 0; }
        ULONG a = CAN_COPY | CAN_MOVE | CAN_DELETE | HAS_PROPERTIES;
        UINT cnt = 0;
        const void **p = stage_pidls(&cnt);
        if (cnt && !p) { sf->release(); return 0; }
        HRESULT hr;
        {
            tt::UnwindUndo undo_sf(sf, [](void *x) { if (!tt_unwind_ending && x) static_cast<tt::ComBoxNode<IShellFolder_s32> *>(x)->release(); });
            tt::UnwindUndo undo_p((void *)p, [](void *x) { if (!tt_unwind_ending && x) tt_heap_free(x); });
            { tt::AppCall app; hr = sf->ptr->GetAttributesOf(cnt, p, &a); }
            undo_p.end();
            undo_sf.end();
        }
        if (p) tt_heap_free((void *)p);
        sf->release();
        return hr >= 0 ? a : 0;
    }
    Pidl folder()
    {
        Pidl cur = snapshot_folder();
        if (!cur.empty()) return cur;
        tt::ComBoxNode<IShellFolder_s32> *sf = pin_psf();
        if (!sf) return cur;
        if (tt_probe_com_slots(sf->ptr, { 0 }, false)) {
            IPersistFolder2_s32 *pf = nullptr;
            HRESULT qhr = E_FAIL;
            {
                tt::UnwindUndo undo_sf(sf, [](void *x) { if (!tt_unwind_ending && x) static_cast<tt::ComBoxNode<IShellFolder_s32> *>(x)->release(); });
                qhr = tt::com_qi_guest(sf->ptr, IID_IPersistFolder2_s32, reinterpret_cast<void **>(&pf));
                undo_sf.end();
            }
            if (qhr >= 0 && pf) {
                if (tt_probe_com_slots(pf, { 5 }, false)) {
                    void *p = nullptr;
                    HRESULT ghr = E_FAIL;
                    {
                        tt::UnwindUndo undo_sf(sf, [](void *x) { if (!tt_unwind_ending && x) static_cast<tt::ComBoxNode<IShellFolder_s32> *>(x)->release(); });
                        tt::UnwindUndo undo_pf(pf, [](void *x) { if (!tt_unwind_ending && x) tt::com_release_safe(static_cast<IPersistFolder2_s32 *>(x)); });
                        { tt::AppCall app; ghr = pf->GetCurFolder(&p); }
                        undo_pf.end();
                        undo_sf.end();
                    }
                    if (ghr >= 0 && p) {
                        cur = tt_shell::pidl_copy(p);
                        tt_CoTaskMemFree(p);
                        if (!cur.empty()) {
                            tt::SysvScopedLock l(site_mu_);
                            if (folder_.empty() && tt::try_vec_grow(folder_, cur.size()))
                                folder_.assign(cur.begin(), cur.end());
                        }
                    }
                }
                tt::com_release_safe(pf);
            }
        }
        sf->release();
        return cur;
    }
    Loc item(size_t i) { return tt_shell::walk(Loc(), tt_shell::pidl_concat(folder(), items_[i].data()).data()); }
    static DWORD file_attrs(const wstr &p)
    {
        auto fn = TT_BUILTIN_FN("kernel32", GetFileAttributesW, DWORD, const WCHAR *);
        return fn ? fn(p.c_str()) : ~0u;
    }
    /* where paste goes: the first item (shlfolder.c: of several, too), or the folder. What the list says may be long ago */
    bool target(wstr &path)
    {
        Loc l = items_.empty() ? tt_shell::walk(Loc(), folder().data()) : item(0);
        if (!l.dir || !l.fs_path(path)) return false;
        DWORD a = file_attrs(path);
        return a != ~0u && (a & 0x10 /* FILE_ATTRIBUTE_DIRECTORY */);
    }
    /* a path SHFileOperation takes for this file and no other: a part that ends in a dot or a space loses it, and a
     * name with * or ? that is gone is a pattern */
    static bool means_itself(const wstr &p)
    {
        size_t from = 0;
        for (size_t i = 0; i <= p.size(); i++) {
            if (i < p.size() && p[i] != u'\\' && p[i] != u'/') continue;
            size_t n = i - from;
            if (n && (p[i - 1] == u'.' || p[i - 1] == u' ') && !(p[i - 1] == u'.' && (n == 1 || (n == 2 && p[from] == u'.')))) return false;
            from = i + 1;
        }
        return p.find_first_of((const WCHAR *)u"*?") == wstr::npos || file_attrs(p) != ~0u;
    }
    /* the items' paths, each with its terminator, and one more; "" = not all of them are files */
    wstr file_list()
    {
        wstr all;
        for (size_t i = 0; i < items_.size(); i++) {
            Loc l = item(i);
            if (l.kind != Ns::Fs || !l.file || !means_itself(l.path)) return wstr();
            if (!sh_str_grow(all, l.path.size() + 1)) return wstr();
            all.append(l.path.c_str(), l.path.size() + 1);
        }
        if (!sh_str_grow(all, 1)) return wstr();
        all += u'\0';
        return all;
    }
    IDataObject_s32 *data_object(HWND hwnd) const
    {
        tt::ComBoxNode<IShellFolder_s32> *sf = pin_psf();
        if (!sf) return nullptr;
        if (!tt_probe_com_slots(sf->ptr, { 10 }, false)) { sf->release(); return nullptr; }
        UINT cnt = 0;
        const void **p = stage_pidls(&cnt);
        if (cnt && !p) { sf->release(); return nullptr; }
        GUID do_iid = IID_IDataObject_s32;
        IDataObject_s32 *d = nullptr;
        HRESULT hr;
        {
            tt::UnwindUndo undo_sf(sf, [](void *x) { if (!tt_unwind_ending && x) static_cast<tt::ComBoxNode<IShellFolder_s32> *>(x)->release(); });
            tt::UnwindUndo undo_p((void *)p, [](void *x) { if (!tt_unwind_ending && x) tt_heap_free(x); });
            { tt::AppCall app; hr = sf->ptr->GetUIObjectOf(hwnd, cnt, p, do_iid, nullptr, (void **)&d); }
            undo_p.end();
            undo_sf.end();
        }
        if (p) tt_heap_free((void *)p);
        sf->release();
        return hr >= 0 ? d : nullptr;
    }

    /* SHFileOperation's result */
    static HRESULT result(int r, BOOL aborted)
    {
        constexpr HRESULT cancelled = (HRESULT)0x800704C7u;   /* ERROR_CANCELLED */
        return r == 1223 || (!r && aborted) ? cancelled : r ? E_FAIL : S_OK;
    }
    static WORD quiet(DWORD mask) { return mask & 0x400 /* CMIC_MASK_FLAG_NO_UI */ ? 0x404 /* FOF_NOERRORUI | FOF_SILENT */ : 0; }
    static wstr ansi(const char *s)
    {
        size_t n = 0;
        if (!s || !tt_peek_len(s, &n) || n > (size_t)INT_MAX) return wstr();
        std::string tmp;
        if (!tt::try_str_reset_resize(tmp, n)) return wstr();
        if (n && !tt_peek_copy(&tmp[0], s, n)) return wstr();
        WCHAR *w = tt_acp2w(tmp.c_str(), -1);
        std::string().swap(tmp);
        if (!w) return wstr();
        size_t wn = tt_wcslen(w);
        wstr r;
        if (tt::try_str_reserve(r, wn)) r.assign(w, wn);
        free(w);
        return r;
    }
    static wstr wide(const WCHAR *s)
    {
        size_t n = 0, bytes = 0;
        if (!s || !tt_peek_len(s, &n) || !tt::checked_mul(n, sizeof(WCHAR), &bytes)) return wstr();
        wstr r;
        if (!tt::try_str_reset_resize(r, n)) return wstr();
        if (n && !tt_peek_copy(&r[0], s, bytes)) return wstr();
        return r;
    }
    HRESULT open(HWND hwnd, const CMINVOKECOMMANDINFO_ &ci, const wstr &params, const wstr &dir)
    {
        auto exec = TT_BUILTIN_FN("shell32", ShellExecuteExW, BOOL, SHELLEXECUTEINFOW_ *);
        auto err = TT_BUILTIN_FN("kernel32", GetLastError, DWORD);
        HRESULT hr = exec ? S_OK : E_FAIL;
        for (const Pidl &i : items_) {
            Pidl abs = tt_shell::pidl_concat(folder(), i.data());
            SHELLEXECUTEINFOW_ se = {};
            se.cbSize = sizeof se;
            se.fMask = 4 /* SEE_MASK_IDLIST */ | (ci.fMask & 0x400 /* CMIC_MASK_FLAG_NO_UI */);
            se.hwnd = hwnd;
            if (!params.empty()) se.lpParameters = params.c_str();
            if (!dir.empty()) se.lpDirectory = dir.c_str();
            se.lpIDList = abs.data();
            se.nShow = ci.nShow ? ci.nShow : 1;
            if (abs.empty() || !exec || !exec(&se)) hr = (HRESULT)(0x80070000u | (err ? err() & 0xFFFF : 2));
        }
        return hr;
    }
    HRESULT to_clipboard(HWND hwnd, DWORD effect)
    {
        auto set = TT_BUILTIN_FN("ole32", OleSetClipboard, HRESULT, IDataObject_s32 *);
        IDataObject_s32 *d = set ? data_object(hwnd) : nullptr;
        if (!d) return E_FAIL;
        if (!tt_probe_com_slots(d, { 7 }, false)) { tt::com_release_safe(d); return E_FAIL; }
        FORMATETC_s32 f;
        init_format(f, drop_effect_format());
        STGMEDIUM_s32 m;
        memset(&m, 0, sizeof m);
        m.tymed = 1 /* TYMED_HGLOBAL */;
        m.hGlobal = tt_GlobalAlloc(0 /* GMEM_FIXED */, sizeof effect);
        HRESULT hr = m.hGlobal ? S_OK : E_OUTOFMEMORY;
        {
            tt::UnwindUndo undo_d(d, [](void *x) { if (!tt_unwind_ending && x) tt::com_release_safe(static_cast<IDataObject_s32 *>(x)); });
            if (m.hGlobal) {
                memcpy(m.hGlobal, &effect, sizeof effect);
                {
                    tt::UnwindUndo undo_hg(m.hGlobal, [](void *x) { if (!tt_unwind_ending && x) tt_GlobalFree(x); });
                    { tt::AppCall app; hr = d->SetData(&f, &m, TRUE); }
                    undo_hg.end();
                }
                if (hr < 0) tt_GlobalFree(m.hGlobal);
            }
            if (hr >= 0) hr = set(d);
            undo_d.end();
        }
        tt::com_release_safe(d);
        return hr;
    }
    static bool clipboard_has_files()
    {
        auto has = TT_BUILTIN_FN("user32", IsClipboardFormatAvailable, BOOL, UINT);
        return has && has(CF_HDROP_);
    }
    HRESULT paste(HWND hwnd, DWORD mask)
    {
        wstr to, from, source;   /* source: the first file's folder */
        if (!target(to)) return E_FAIL;
        auto get = TT_BUILTIN_FN("ole32", OleGetClipboard, HRESULT, IDataObject_s32 **);
        auto set = TT_BUILTIN_FN("ole32", OleSetClipboard, HRESULT, IDataObject_s32 *);
        auto release = TT_BUILTIN_FN("ole32", ReleaseStgMedium, void, STGMEDIUM_s32 *);
        auto query = TT_BUILTIN_FN("shell32", DragQueryFileW, UINT, HANDLE, UINT, WCHAR *, UINT);
        auto op = TT_BUILTIN_FN("shell32", SHFileOperationW, int, SHFILEOPSTRUCTW_ *);
        auto seq = TT_BUILTIN_FN("user32", GetClipboardSequenceNumber, DWORD);
        auto compare = TT_BUILTIN_FN("kernel32", lstrcmpiW, int, const WCHAR *, const WCHAR *);
        IDataObject_s32 *d = nullptr;
        HRESULT hr = get && set && release && query && op ? get(&d) : E_FAIL;
        if (hr < 0 || !d) return hr < 0 ? hr : E_FAIL;
        if (!tt_probe_com_slots(d, { 3 }, false)) { tt::com_release_safe(d); return E_FAIL; }
        FORMATETC_s32 f;
        init_format(f, CF_HDROP_);
        STGMEDIUM_s32 m;
        memset(&m, 0, sizeof m);
        bool good = true, oom = false;
        DWORD effect = EFFECT_COPY;
        {
            tt::UnwindUndo undo_d(d, [](void *x) { if (!tt_unwind_ending && x) tt::com_release_safe(static_cast<IDataObject_s32 *>(x)); });
            HRESULT ghr;
            { tt::AppCall app; ghr = d->GetData(&f, &m); }
            if (ghr >= 0) {
                std::vector<WCHAR> name;
                UINT n = m.tymed == 1 /* TYMED_HGLOBAL */ ? query(m.hGlobal, ~0u, nullptr, 0) : 0;
                if (n == ~0u) n = 0;
                for (UINT i = 0; i < n; i++) {
                    UINT len = query(m.hGlobal, i, nullptr, 0);
                    if (len == 0 || len == ~0u) continue;
                    size_t need = 0;
                    if (!tt::checked_add((size_t)len, (size_t)1, &need) || need > UINT32_MAX) { oom = true; break; }
                    name.clear();
                    if (!sh_vec_grow(name, need)) { oom = true; break; }
                    name.assign(need, 0);
                    query(m.hGlobal, i, name.data(), (UINT)name.size());
                    size_t flen = tt_wcslen(name.data());
                    if (!flen) continue;
                    wstr file;
                    if (!tt::try_str_reserve(file, flen)) { oom = true; break; }
                    file.assign(name.data(), flen);
                    good &= means_itself(file);
                    if (from.empty()) {
                        size_t slash = file.find_last_of(u'\\');
                        size_t slen = slash == wstr::npos ? file.size() : slash;
                        if (!tt::try_str_reserve(source, slen)) { oom = true; break; }
                        source.assign(file, 0, slen);
                    }
                    if (!sh_str_grow(from, file.size() + 1)) { oom = true; break; }
                    from.append(file.c_str(), file.size() + 1);
                }
                release(&m);
            }
            if (!oom && good && !from.empty()) {
                init_format(f, drop_effect_format());
                memset(&m, 0, sizeof m);
                { tt::AppCall app; ghr = d->GetData(&f, &m); }
                if (ghr >= 0) {
                    const void *p = m.tymed == 1 && tt_GlobalSize(m.hGlobal) >= sizeof effect ? tt_GlobalLock(m.hGlobal) : nullptr;
                    if (p) { memcpy(&effect, p, sizeof effect); tt_GlobalUnlock(m.hGlobal); }
                    release(&m);
                }
            }
            undo_d.end();
        }
        tt::com_release_safe(d);
        if (oom) return E_OUTOFMEMORY;
        if (!good) return E_FAIL;
        if (from.empty()) return S_OK;   /* nothing to paste */
        if (!sh_str_grow(from, 1)) return E_OUTOFMEMORY;
        from += u'\0';
        const bool move = (effect & EFFECT_MOVE) && !(effect & EFFECT_COPY);
        if (source.size() == 2) {
            if (!sh_str_grow(source, 1)) return E_OUTOFMEMORY;
            source += u'\\';   /* a drive */
        }
        const bool same = !move && compare && !compare(source.c_str(), to.c_str());   /* "x - Copy" */
        if (!sh_str_grow(to, 1)) return E_OUTOFMEMORY;
        to += u'\0';
        SHFILEOPSTRUCTW_ o = {};
        o.hwnd = hwnd;
        o.wFunc = move ? 1 /* FO_MOVE */ : 2 /* FO_COPY */;
        o.pFrom = from.c_str();
        o.pTo = to.c_str();
        o.fFlags = (WORD)(0x40 /* FOF_ALLOWUNDO */ | (same ? 8 /* FOF_RENAMEONCOLLISION */ : 0) | quiet(mask));
        const DWORD before = seq ? seq() : 0;
        const int r = op(&o);
        hr = result(r, o.fAnyOperationsAborted);
        /* what was cut is pasted once; what came onto the clipboard meanwhile stays */
        if (move && hr == S_OK && seq && seq() == before) set(nullptr);
        return hr;
    }
    HRESULT remove(HWND hwnd, DWORD mask)
    {
        wstr from = attributes() & CAN_DELETE ? file_list() : wstr();
        auto op = TT_BUILTIN_FN("shell32", SHFileOperationW, int, SHFILEOPSTRUCTW_ *);
        if (from.empty() || !op) return E_FAIL;
        SHFILEOPSTRUCTW_ o = {};
        o.hwnd = hwnd;
        o.wFunc = 3 /* FO_DELETE */;
        o.pFrom = from.c_str();
        o.fFlags = (WORD)((mask & 0x10000000 /* CMIC_MASK_SHIFT_DOWN */ ? 0 : 0x40 /* FOF_ALLOWUNDO */) | quiet(mask));
        const int r = op(&o);
        return result(r, o.fAnyOperationsAborted);
    }
    HRESULT properties(HWND hwnd)
    {
        auto fn = TT_BUILTIN_FN("shell32", SHObjectProperties, BOOL, HWND, DWORD, const WCHAR *, const WCHAR *);
        Loc l = items_.empty() ? tt_shell::walk(Loc(), folder().data()) : item(0);
        wstr p;
        return fn && l.fs_path(p) && fn(hwnd, 2 /* SHOP_FILEPATH */, p.c_str(), nullptr) ? S_OK : E_FAIL;
    }
};

HRESULT make_menu(HWND hwnd, const void *folder, UINT n, const void **pidls, IShellFolder_s32 *psf, LPFNDFMCALLBACK_ fn, IContextMenuCB_ *cb,
                  const GUID &riid, void **out)
{
    if (psf && !tt_probe_com_slots(psf, { 9, 10 }, true)) return E_INVALIDARG;
    if (fn && !tt_code_callable((const void *)fn)) return E_INVALIDARG;
    if (cb && !tt_probe_com_slots(cb, { 1, 2, 3 }, false)) return E_INVALIDARG;
    Pidl dir = tt_shell::pidl_copy(folder);
    if (folder && dir.empty()) return E_INVALIDARG;
    size_t bytes = 0;
    if (n && (!pidls || !tt::checked_mul((size_t)n, sizeof(void *), &bytes) || !tt_shell::can_read(pidls, bytes))) return E_INVALIDARG;
    std::vector<Pidl> items;
    if (n && !sh_vec_grow(items, std::min<size_t>((size_t)n, 64u))) return E_OUTOFMEMORY;
    for (UINT i = 0; i < n; i++) {
        void *el = nullptr;
        if (!tt_peek_ptr(pidls + i, &el)) return E_INVALIDARG;
        Pidl p = tt_shell::pidl_copy(el);
        if (p.empty()) return E_INVALIDARG;
        if (!sh_vec_grow(items, 1)) return E_OUTOFMEMORY;
        items.push_back(std::move(p));
    }
    auto *m = new (std::nothrow) ContextMenu(hwnd, psf, std::move(dir), std::move(items), fn, cb);
    if (!m) return E_OUTOFMEMORY;
    HRESULT hr = m->QueryInterface(riid, out);
    m->Release();
    return hr;
}

} // namespace

static WINAPI HRESULT tt_CDefFolderMenu_Create2(const void *folder, HWND hwnd, UINT n, const void **pidls, IShellFolder_s32 *psf, LPFNDFMCALLBACK_ fn,
                                                UINT, const HANDLE *, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    return make_menu(hwnd, folder, n, pidls, psf, fn, nullptr, IID_IContextMenu_, out);
}
static WINAPI HRESULT tt_SHCreateDefaultContextMenu(const DEFCONTEXTMENU_ *d, const GUID *riid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    DEFCONTEXTMENU_ snap{};
    GUID g{};
    if (!d || !tt_shell::can_read(d, sizeof(*d)) || !tt_probe_peek_copy(&snap, d, sizeof(snap)) || !tt_probe_read_guid(riid, &g))
        return E_INVALIDARG;
    return make_menu(snap.hwnd, snap.pidlFolder, snap.cidl, snap.apidl, snap.psf, nullptr, (IContextMenuCB_ *)snap.pcmcb, g, out);
}

static WINAPI HRESULT tt_SHELL32_CDefFolderMenu_Create2Ex(const void *folder, HWND hwnd, UINT n, const void **pidls,
    IShellFolder_s32 *psf, IContextMenuCB_ *cb, UINT, const HANDLE *, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    return make_menu(hwnd, folder, n, pidls, psf, nullptr, cb, IID_IContextMenu_, out);
}
static WINAPI UINT tt_SHELL32_CDefFolderMenu_MergeMenu(HINSTANCE hinst, UINT idMainMerge, UINT idPopupMerge, void *pqcm)
{
    QCMINFO_ q{};
    if (!pqcm || !tt_shell::can_read(pqcm, sizeof(q)) || !tt_shell::can_write(pqcm, sizeof(q)) ||
        !tt_peek_copy(&q, pqcm, sizeof(q)) || !q.hmenu || q.idCmdFirst > q.idCmdLast)
        return 0;
    auto load_menu = TT_BUILTIN_FN("user32", LoadMenuW, HANDLE, HINSTANCE, const WCHAR *);
    auto get_sub = TT_BUILTIN_FN("user32", GetSubMenu, HANDLE, HANDLE, int);
    auto destroy_menu = TT_BUILTIN_FN("user32", DestroyMenu, BOOL, HANDLE);
    auto merge_menus = TT_BUILTIN_FN("shell32", Shell_MergeMenus, UINT, HANDLE, HANDLE, UINT, UINT, UINT, ULONG);
    if (!load_menu || !destroy_menu || !merge_menus) return 0;
    bool merged_any = false;
    auto merge_one = [&](UINT res_id, UINT ins_pos) {
        if (!res_id || q.idCmdFirst > q.idCmdLast) return;
        HANDLE hm = load_menu(hinst, (const WCHAR *)(uintptr_t)(res_id & 0xFFFFu));
        if (!hm) return;
        HANDLE sub = get_sub ? get_sub(hm, 0) : nullptr;
        if (!sub) {
            destroy_menu(hm);
            return;
        }
        UINT next_id = merge_menus(q.hmenu, sub, ins_pos, q.idCmdFirst, q.idCmdLast,
                                   1u /* MM_ADDSEPARATOR */ | 4u /* MM_SUBMENUSHAVEIDS */ | 8u /* MM_DONTREMOVESEPS */);
        bool in_range = (next_id >= q.idCmdFirst) &&
                        (next_id <= q.idCmdLast || (q.idCmdLast < UINT_MAX && next_id == q.idCmdLast + 1u));
        if (in_range) {
            q.idCmdFirst = next_id;
            merged_any = true;
        }
        destroy_menu(hm);
    };
    merge_one(idMainMerge, q.indexMenu);
    merge_one(idPopupMerge, ~0u);
    if (!tt_probe_poke_copy(pqcm, &q, sizeof(q))) return 0u;
    return merged_any ? 1u : 0u;
}
static WINAPI HRESULT tt_SHELL32_CDrivesContextMenu_Create(HWND hwnd, ULONG_PTR a2, ULONG_PTR a3,
    const GUID *riid, void **out)
{
    (void)a2; (void)a3;
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    return make_menu(hwnd, nullptr, 0, nullptr, nullptr, nullptr, nullptr, g, out);
}
static WINAPI HRESULT tt_SHELL32_CLocationContextMenu_Create(HWND hwnd, ULONG_PTR a2,
    const GUID *riid, void **out)
{
    return tt_SHELL32_CDrivesContextMenu_Create(hwnd, a2, 0, riid, out);
}
static WINAPI HRESULT tt_SHELL32_CRecentDocsContextMenu_CreateInstance(tt::IUnknown *outer, const GUID *riid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (outer) return (HRESULT)0x80040110u; /* CLASS_E_NOAGGREGATION */
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    return make_menu(nullptr, nullptr, 0, nullptr, nullptr, nullptr, nullptr, g, out);
}
static WINAPI HRESULT tt_SHELL32_CreateFileFolderContextMenu(HWND hwnd, ULONG_PTR a2, ULONG_PTR a3,
    const GUID *riid, void **out)
{
    return tt_SHELL32_CDrivesContextMenu_Create(hwnd, a2, a3, riid, out);
}
static WINAPI HRESULT tt_SHELL32_SendToMenu_InvokeTargetedCommand(void *pCtxMenu, void *pSite, void *pDataObj, const WCHAR *pszVerb)
{
    (void)pSite; (void)pszVerb;
    if (!pCtxMenu || !pDataObj) return E_INVALIDARG;
    return E_NOTIMPL;
}
static WINAPI HRESULT tt_SHELL32_SendToMenu_VerifyTargetedCommand(void *pCtxMenu, void *pDataObj, const WCHAR *pszVerb, ULONG_PTR /* unknown */)
{
    (void)pszVerb;
    if (!pCtxMenu || !pDataObj) return E_INVALIDARG;
    return E_NOTIMPL;
}

TT_EXPORTS("shell32", shell32_menu,
    TT_X(CDefFolderMenu_Create2), TT_X(SHCreateDefaultContextMenu),
    { "SHELL32_CDefFolderMenu_Create2", (void *)tt_CDefFolderMenu_Create2 },
    { "SHELL32_SHCreateDefaultContextMenu", (void *)tt_SHCreateDefaultContextMenu },
    TT_X(SHELL32_CDefFolderMenu_Create2Ex),
    TT_X(SHELL32_CDefFolderMenu_MergeMenu),
    TT_X(SHELL32_CDrivesContextMenu_Create),
    TT_X(SHELL32_CLocationContextMenu_Create),
    TT_X(SHELL32_CRecentDocsContextMenu_CreateInstance),
    TT_X(SHELL32_CreateFileFolderContextMenu),
    TT_X(SHELL32_SendToMenu_InvokeTargetedCommand),
    TT_X(SHELL32_SendToMenu_VerifyTargetedCommand))
