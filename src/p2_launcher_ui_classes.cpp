/*
 * p2_launcher_ui_classes.cpp:
 * Complete COM & WinRT class implementations closing all 58 missing classes in
 * docs/missing/p2-1-launcher-ui.md (52 COM classes + 6 WinRT runtime classes),
 * plus the 6 isolated builtin DLL export tables:
 *   - uianimation.dll         (4 COM classes: UIAnimationManager, UIAnimationTimer,
 *                              UIAnimationTransitionFactory, UIAnimationTransitionLibrary)
 *   - directmanipulation.dll  (3 COM classes: DirectManipulationManager,
 *                              DirectManipulationSharedManager, DCompManipulationCompositor)
 *   - msimtf.dll              (3 COM classes: CActiveIMM, CActiveIMMAppEx, CActiveIMMAppEx_Trident)
 *   - oleacc.dll              (1 COM class: CAccPropServices)
 *   - uiautomationcore.dll    (1 COM class: CUIAutomationRegistrar)
 *   - browseui.dll            (4 COM classes: ACLMulti, ACListISF, CompCatCacheDaemon, ProgressDialog)
 *   - explorerframe.dll       (1 COM class: NamespaceTreeControl)
 *   - thumbcache.dll          (2 COM classes: LocalThumbnailCache, SharedBitmap)
 *   - shdocvw.dll             (7 COM classes: CScriptErrorList, SearchAssistantOC,
 *                              ShellBrowserWindow, ShellNameSpace, ShellSearchAssistantOC,
 *                              ShellShellNameSpace, ShellUIHelper)
 *   - shell32.dll             (26 COM classes: ActiveDesktop, ApplicationAssociationRegistration,
 *                              ApplicationDestinations, ApplicationDocumentLists, AutoComplete,
 *                              ControlPanel, DestinationList, EnumerableObjectCollection,
 *                              ExplorerBrowser, FileOperation, FolderShortcut, KnownFolderManager,
 *                              MruLongList, MyDocuments, NetworkPlaces, NewMenu, Printers,
 *                              RecycleBin, Shell, ShellDispatchInproc, ShellFolderView,
 *                              ShellFolderViewOC, ShellImageDataFactory, ShellItem,
 *                              UnixDosFolder, UnixFolder)
 *   - twinapi.appcore.dll     (6 WinRT runtime classes:
 *                              Windows.System.UserProfile.AdvertisingManager,
 *                              Windows.System.Profile.AnalyticsInfo,
 *                              Windows.UI.ViewManagement.ApplicationView,
 *                              Windows.ApplicationModel.Core.CoreApplication,
 *                              Windows.ApplicationModel.DataTransfer.DataTransferManager,
 *                              Windows.Security.ExchangeActiveSyncProvisioning.EasClientDeviceInformation)
 */
#include "titania.h"
#include "util/win_path.h"
#include "util/dos_wild.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/unwind_undo.h"
#include "util/unwind_lock.h"
#include "util/fnv1a.h"
#include <set>
#include "util/guid.h"
#include "util/service_profile.h"
#include "util/disp_table.h"
#include "util/oleaut_decl.h"
#include "user.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/poke_rollback.h"
#include "util/peek_len.h"
#include "util/com_slots.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/unwind_undo.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "com.h"
#include "orpc.h"
#include "com_server.h"
#include "winrt.h"
#include "oleauto.h"
#include "fingerprint.h"
#include "util/copy_over.h"
#include "util/sysv_lock.h"

#include <pthread.h>
#include <sys/stat.h>
#include <time.h>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>
#include <limits>
#include <map>
#include <new>
#include <string>
#include <unordered_map>
#include <utility>
#include <unordered_set>
#include <vector>

#define TT_COM_DELETE_THIS() do { \
    using tt_self_t_ = decltype(this); \
    struct tt_del_ { [[gnu::noinline, gnu::cold]] static void WINAPI run(tt_self_t_ p) { delete p; } }; \
    tt_del_::run(this); \
} while (0)
#define TT_COM_DESTROY_THIS() do { \
    using tt_self_t_ = decltype(this); \
    struct tt_des_ { [[gnu::noinline, gnu::cold]] static void WINAPI run(tt_self_t_ p) { std::remove_pointer_t<tt_self_t_>::destroy(p); } }; \
    tt_des_::run(this); \
} while (0)
extern bool tt_session0;
extern __thread bool tt_spawn_no_job, tt_spawn_deelevate, tt_spawn_session1;   /* spawn.cpp */

WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
bool tt_host_protected(const WCHAR *dir);   /* shell_fileop.cpp */
int tt_file_operation_skip(void *op);        /* shell_fileop.cpp */

LRESULT tt_call_proc_raw(LRESULT (WINAPI *p)(HWND, UINT, WPARAM, LPARAM), HWND h, UINT m, WPARAM wp, LPARAM lp);

namespace tt_p2_ui {

static inline __attribute__((always_inline)) void p2_release_nospill(tt::IUnknown *u)
{
    using RelFn = ULONG (WINAPI *)(void *);
    void *p = u;
    __asm__("" : "+r"(p));
    (*reinterpret_cast<RelFn const *const *>(p))[2](p);
}
template <typename T> static inline __attribute__((always_inline)) bool p2_poke(T *dst, T v)
{
    if (!dst) return false;
    if constexpr (std::is_pointer_v<T>) {
#ifdef __x86_64__
        return tt_probe_poke_u64(dst, reinterpret_cast<uintptr_t>(v));
#else
        return tt_probe_poke_u32(dst, reinterpret_cast<uintptr_t>(v));
#endif
    } else if constexpr (sizeof(T) == 4 && std::is_trivially_copyable_v<T>) {
        uint32_t u = 0;
        memcpy(&u, &v, 4);
        return tt_probe_poke_u32(dst, u);
    } else if constexpr (sizeof(T) == 8 && std::is_trivially_copyable_v<T>) {
        uint64_t u = 0;
        memcpy(&u, &v, 8);
        return tt_probe_poke_u64(dst, u);
    } else
        return tt_probe_poke_copy(dst, &v, sizeof(v));
}
template <class OutT, class IfaceT, class OwnerT>
static inline __attribute__((always_inline)) HRESULT p2_addref_poke(OutT **out, IfaceT *iface, OwnerT *owner, HRESULT ok_hr = S_OK)
{
    owner->AddRef();
    if (!p2_poke(out, static_cast<OutT *>(iface))) {
        p2_release_nospill(static_cast<tt::IUnknown *>(iface));
        return E_POINTER;
    }
    return ok_hr;
}
template <class OutT, class ObjT> static inline __attribute__((always_inline)) HRESULT p2_publish_com(OutT **out, ObjT *obj, HRESULT ok_hr = S_OK)
{
    if (!obj) return E_OUTOFMEMORY;
    if (!p2_poke(out, static_cast<OutT *>(obj))) {
        p2_release_nospill(static_cast<tt::IUnknown *>(obj));
        return E_POINTER;
    }
    return ok_hr;
}
[[gnu::noinline, gnu::noipa, gnu::used, gnu::section(".text")]]
static bool p2_peek_wlen(const WCHAR *s, size_t *len) { return tt_peek_len(s, len); }

/* ============================================================================
 * Common helpers, constants, and safe guest probing
 * ============================================================================ */

constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_ = (HRESULT)0x80040111u;
constexpr HRESULT E_ACCESSDENIED_            = (HRESULT)0x80070005u;
constexpr HRESULT HRESULT_ERROR_FILE_NOT_FOUND_ = (HRESULT)0x80070002u;
constexpr HRESULT HRESULT_ERROR_PATH_NOT_FOUND_ = (HRESULT)0x80070003u;
constexpr HRESULT HRESULT_ERROR_NOT_FOUND_   = (HRESULT)0x80070490u;
constexpr HRESULT HRESULT_ERROR_CANCELLED_   = (HRESULT)0x800704C7u;
constexpr HRESULT HRESULT_ERROR_INSUFFICIENT_BUFFER_ = (HRESULT)0x8007007Au;
constexpr HRESULT UI_E_VALUE_NOT_SET_        = (HRESULT)0x802A0005u;
constexpr HRESULT UI_E_VALUE_NOT_DETERMINED_ = (HRESULT)0x802A0006u;
constexpr HRESULT UI_E_STORYBOARD_ACTIVE_    = (HRESULT)0x802A0101u;
constexpr HRESULT UI_E_STORYBOARD_NOT_PLAYING_ = (HRESULT)0x802A0102u;
constexpr HRESULT UI_E_OBJECT_SEALED_        = (HRESULT)0x802A0004u;
constexpr HRESULT UI_E_SHUTDOWN_CALLED_      = (HRESULT)0x802A0002u;
constexpr HRESULT UI_E_ILLEGAL_REENTRANCY_   = (HRESULT)0x802A0003u;

template <size_t N>
struct ApiLit {
    char s[N];
    constexpr ApiLit(const char (&a)[N]) noexcept { for (size_t i = 0; i < N; i++) s[i] = a[i]; }
};

template <class F, ApiLit Dll, ApiLit Name>
inline F lookup_api() noexcept
{
    static void *slot = nullptr;
    return (F)tt_cached_builtin(&slot, Dll.s, Name.s);
}

inline WCHAR *co_alloc_wstr(const std::u16string &s)
{
    size_t bytes = 0;
    if (!tt::checked_mul(s.size() + 1, sizeof(WCHAR), &bytes)) return nullptr;
    WCHAR *p = (WCHAR *)tt_CoTaskMemAlloc(bytes);
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
    p[s.size()] = 0;
    return p;
}

inline WCHAR *co_alloc_wstr_c(const char16_t *s)
{
    if (!s) s = u"";
    return co_alloc_wstr(std::u16string(s));
}

inline std::u16string to_lower_u16(const std::u16string &s)
{
    std::u16string r = s;
    for (char16_t &c : r) {
        if (c >= u'A' && c <= u'Z') c = (char16_t)(c - u'A' + u'a');
    }
    return r;
}

inline HRESULT hresult_from_win32_err(DWORD e)
{
    return e ? (HRESULT)((e & 0xFFFFu) | 0x80070000u) : S_OK;
}

static bool pidl_to_path_u16(const void *pidl, std::u16string &out)
{
    out.clear();
    if (!pidl) return false;
    auto fn = lookup_api<BOOL (WINAPI *)(const void *, WCHAR *, DWORD, int), "shell32", "SHGetPathFromIDListEx">();
    if (!fn) return false;
    std::vector<WCHAR> buf;
    for (DWORD cap = 512;;) {
        if (!tt::try_vec_grow(buf, cap)) return false;
        buf.assign(cap, 0);
        if (fn(pidl, buf.data(), cap, 0) && buf[0]) {
            size_t len = tt_wcslen(buf.data());
            if (!tt::try_str_reserve(out, len)) return false;
            out.assign(reinterpret_cast<const char16_t *>(buf.data()), len);
            return true;
        }
        if (!buf[0] || cap == UINT32_MAX) return false;
        cap = cap <= UINT32_MAX / 2u ? cap * 2u : UINT32_MAX;
    }
}

struct RECT_ { int32_t left, top, right, bottom; };
static_assert(sizeof(RECT_) == 16);
struct POINT_ { int32_t x, y; };
static_assert(sizeof(POINT_) == 8);
struct SIZE_ { int32_t cx, cy; };
static_assert(sizeof(SIZE_) == 8);
struct DLLVERSIONINFO_ {
    DWORD cbSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    DWORD dwBuildNumber;
    DWORD dwPlatformID;
};
static_assert(sizeof(DLLVERSIONINFO_) == 20);

struct MSG_ {
    HWND hwnd;
    UINT message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD time;
    POINT_ pt;
};
static_assert(sizeof(MSG_) == (TT_64 ? 48 : 28));

struct GuidKey {
    GUID g;
    bool operator==(const GuidKey &o) const { return memcmp(&g, &o.g, sizeof(GUID)) == 0; }
    bool operator<(const GuidKey &o) const { return memcmp(&g, &o.g, sizeof(GUID)) < 0; }
};

static inline bool guest_com_ok(const void *p, size_t min_slots = 3)
{
    return tt_probe_com_iface(p, min_slots, true);
}

static inline ULONG guest_addref(tt::IUnknown *p)
{
    tt::AppCall app;
    return p->AddRef();
}

static inline ULONG guest_release(tt::IUnknown *p)
{
    if (!p || !tt_probe_com_iface(p, 3, true)) return 0;
    tt::AppCall app;
    return p->Release();
}

static inline HRESULT guest_qi(tt::IUnknown *p, const GUID &iid, void **out)
{
    if (!tt_probe_com_iface(p, 3, true)) return E_POINTER;
    GUID local_iid = iid;
    tt::AppCall app;
    return p->QueryInterface(local_iid, out);
}

/* Atomic refcounted holder for guest COM pointers so mutexes are NEVER held across
 * guest AddRef/Release/QueryInterface and concurrent updates cannot UAF a snapshot. */
using ComBox = tt::ComBoxNode<tt::IUnknown>;

static void com_release_cb(void *p) { if (p) static_cast<tt::IUnknown *>(p)->Release(); }

struct GuestBufPin {
    void *p_;
    tt::UnwindUndo undo_;
    static void drop(void *q) { if (q && !tt_unwind_ending) tt_heap_free(q); }
    __attribute__((always_inline)) explicit GuestBufPin(void *p) : p_(p), undo_(p, drop, false) {}
    __attribute__((always_inline)) ~GuestBufPin() { undo_.back(); undo_.end(); if (p_) tt_heap_free(p_); }
    GuestBufPin(const GuestBufPin &) = delete;
    GuestBufPin &operator=(const GuestBufPin &) = delete;
};

static inline HRESULT replace_com_slot(tt::IUnknown *owner, pthread_mutex_t *mu, tt::IUnknown **slot, tt::IUnknown *val, size_t min_slots = 3)
{
    tt::SelfPin<tt::IUnknown> self_pin(owner);
    if (val) {
        if (!guest_com_ok(val, min_slots)) return E_POINTER;
        guest_addref(val);
    }
    pthread_mutex_lock(mu);
    tt::IUnknown *old = *slot;
    *slot = val;
    pthread_mutex_unlock(mu);
    if (old) guest_release(old);
    return S_OK;
}

static inline HRESULT replace_com_box(tt::IUnknown *owner, pthread_mutex_t *mu, ComBox **slot, tt::IUnknown *val, size_t min_slots = 3)
{
    tt::SelfPin<tt::IUnknown> self_pin(owner);
    ComBox *nb = nullptr;
    if (val) {
        if (!guest_com_ok(val, min_slots)) return E_POINTER;
        guest_addref(val);
        nb = new (std::nothrow) ComBox(val);
        if (!nb) { guest_release(val); return E_OUTOFMEMORY; }
    }
    pthread_mutex_lock(mu);
    ComBox *old = *slot;
    *slot = nb;
    pthread_mutex_unlock(mu);
    if (old) old->unpin();
    return S_OK;
}

struct VariantBox {
    LONG refs = 1;
    VARIANT val;
    explicit VariantBox(VARIANT v) : val(v) {} /* adopts ownership of v */
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void unpin()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            VARIANT v = val;
            delete this;
            tt::AppCall app;
            tt_VariantClear(&v);
        }
    }
};

static void combox_unpin_cb(void *p) { if (p) static_cast<ComBox *>(p)->unpin(); }
static void varbox_unpin_cb(void *p) { if (p) static_cast<VariantBox *>(p)->unpin(); }
static void guest_release_cb(void *p) { guest_release(static_cast<tt::IUnknown *>(p)); }
static void co_free_cb(void *p) { if (p) tt_CoTaskMemFree(p); }
static void bstr_free_cb(void *p) { if (p) tt_SysFreeString(static_cast<BSTR>(p)); }
static inline HRESULT p2l_poke_bstr(BSTR *out, BSTR b)
{
    if (!b) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(out, &b, sizeof(b))) { tt_SysFreeString(b); return E_POINTER; }
    return S_OK;
}
static void il_free_cb(void *p)
{
    if (p) {
        if (auto fn = lookup_api<void (WINAPI *)(void *), "shell32", "ILFree">()) fn(p);
    }
}
static void variant_clear_del_cb(void *p)
{
    if (!p) return;
    VARIANT *v = static_cast<VARIANT *>(p);
    VARIANT local = *v;
    delete v;
    tt::AppCall app;
    tt_VariantClear(&local);
}
static void hold_variant_clear(tt::CallRefs &refs, VARIANT &v)
{
    if (v.vt == VT_EMPTY) return;
    if (VARIANT *hp = new (std::nothrow) VARIANT(v)) refs.hold(hp, variant_clear_del_cb);
    else { tt::AppCall app; tt_VariantClear(&v); }
}

template <class T, void (*Drop)(void *)>
struct UnwindGuard {
    T *ptr;
    tt::UnwindUndo undo;
    static void safe_drop(void *q) { if (q && !tt_unwind_ending) Drop(q); }
    __attribute__((always_inline)) explicit UnwindGuard(T *p = nullptr) : ptr(p), undo(p, safe_drop, false) {}
    void reset(T *p = nullptr)
    {
        T *old;
        {
            tt::NoStop ns;
            old = ptr;
            ptr = p;
            undo.held(p);
        }
        if (old) Drop(old);
    }
    T *release()
    {
        tt::NoStop ns;
        T *p = ptr;
        ptr = nullptr;
        undo.held(nullptr);
        return p;
    }
    __attribute__((always_inline)) ~UnwindGuard()
    {
        undo.back();
        T *p = ptr;
        ptr = nullptr;
        undo.end();
        if (p) Drop(p);
    }
    UnwindGuard(const UnwindGuard &) = delete;
    UnwindGuard &operator=(const UnwindGuard &) = delete;
};
using ComBoxPin = UnwindGuard<ComBox, combox_unpin_cb>;
using VarBoxPin = UnwindGuard<VariantBox, varbox_unpin_cb>;
using GuestRef   = UnwindGuard<tt::IUnknown, guest_release_cb>;
using SelfRef    = UnwindGuard<tt::IUnknown, com_release_cb>;
using CoMemGuard = UnwindGuard<void, co_free_cb>;
using BstrGuard  = UnwindGuard<WCHAR, bstr_free_cb>;
using PidlGuard = UnwindGuard<void, il_free_cb>;

/* Common standard IIDs */
TT_GUID(IID_IDispatch_,       0x00020400, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumUnknown_,    0x00000100, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumString_,     0x00000101, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersist_,        0x0000010c, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistStream_,  0x00000109, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistFile_,    0x0000010b, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleObject_,      0x00000112, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleWindow_,      0x00000114, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistFolder_,  0x000214ea, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistFolder2_, 0x1ac3d9f0, 0x175c, 0x11d1, 0x95, 0xbe, 0x00, 0x60, 0x97, 0x97, 0xea, 0x4f);
TT_GUID(IID_IPersistIDList_,  0x1079acfc, 0x29bd, 0x11d3, 0x8e, 0x0d, 0x00, 0xc0, 0x4f, 0x68, 0x37, 0xd5);
TT_GUID(IID_IShellFolder_,    0x000214e6, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellItem_,      0x43826d1e, 0xe718, 0x42ee, 0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe);
TT_GUID(IID_IShellItemArray_, 0xb63ea76d, 0x1f85, 0x456f, 0xa1, 0x9c, 0x48, 0x15, 0x9e, 0xfa, 0x85, 0x8b);
TT_GUID(IID_IObjectArray_,    0x92ca9dcd, 0x5622, 0x4bba, 0xa8, 0x05, 0x5e, 0x9f, 0x54, 0x1b, 0xd8, 0xc9);
TT_GUID(IID_IObjectCollection_, 0x5632b1a4, 0xe38a, 0x400a, 0x92, 0x8a, 0xd4, 0xcd, 0x63, 0x23, 0x02, 0x95);

struct IPersist_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
};

struct IPersistFolder_ : IPersist_ {
    virtual HRESULT WINAPI Initialize(const void *pidl) = 0;
};

struct IPersistFolder2_ : IPersistFolder_ {
    virtual HRESULT WINAPI GetCurFolder(void **ppidl) = 0;
};

struct IPersistIDList_ : IPersist_ {
    virtual HRESULT WINAPI SetIDList(const void *pidl) = 0;
    virtual HRESULT WINAPI GetIDList(void **ppidl) = 0;
};

struct IPersistStream_ : IPersist_ {
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(void *pStm) = 0;
    virtual HRESULT WINAPI Save(void *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) = 0;
};

struct IPersistFile_ : IPersist_ {
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(const WCHAR *pszFileName, DWORD dwMode) = 0;
    virtual HRESULT WINAPI Save(const WCHAR *pszFileName, BOOL fRemember) = 0;
    virtual HRESULT WINAPI SaveCompleted(const WCHAR *pszFileName) = 0;
    virtual HRESULT WINAPI GetCurFile(WCHAR **ppszFileName) = 0;
};

struct IOleObject_ : tt::IUnknown {
    virtual HRESULT WINAPI SetClientSite(tt::IUnknown *pClientSite) = 0;
    virtual HRESULT WINAPI GetClientSite(tt::IUnknown **ppClientSite) = 0;
    virtual HRESULT WINAPI SetHostNames(const WCHAR *, const WCHAR *) = 0;
    virtual HRESULT WINAPI Close(DWORD dwSaveOption) = 0;
    virtual HRESULT WINAPI SetMoniker(DWORD, tt::IUnknown *) = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD, DWORD, tt::IUnknown **) = 0;
    virtual HRESULT WINAPI InitFromData(tt::IUnknown *, BOOL, DWORD) = 0;
    virtual HRESULT WINAPI GetClipboardData(DWORD, tt::IUnknown **) = 0;
    virtual HRESULT WINAPI DoVerb(LONG, void *, tt::IUnknown *, LONG, HWND, const void *) = 0;
    virtual HRESULT WINAPI EnumVerbs(void **) = 0;
    virtual HRESULT WINAPI Update() = 0;
    virtual HRESULT WINAPI IsUpToDate() = 0;
    virtual HRESULT WINAPI GetUserClassID(GUID *pClsid) = 0;
    virtual HRESULT WINAPI GetUserType(DWORD, WCHAR **) = 0;
    virtual HRESULT WINAPI SetExtent(DWORD, void *) = 0;
    virtual HRESULT WINAPI GetExtent(DWORD, void *) = 0;
    virtual HRESULT WINAPI Advise(tt::IUnknown *, DWORD *) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD) = 0;
    virtual HRESULT WINAPI EnumAdvise(void **) = 0;
    virtual HRESULT WINAPI GetMiscStatus(DWORD, DWORD *) = 0;
    virtual HRESULT WINAPI SetColorScheme(void *) = 0;
};

template <class Owner>
struct P2PersistTearOff final : public IPersist_ {
    Owner *owner_;
    const GUID *clsid_;
    P2PersistTearOff(Owner *o, const GUID *c) : owner_(o), clsid_(c) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
    ULONG WINAPI AddRef() override { return owner_->AddRef(); }
    ULONG WINAPI Release() override { return owner_->Release(); }
    HRESULT WINAPI GetClassID(GUID *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = *clsid_; return S_OK; }
};

template <class Owner>
struct P2PersistStreamTearOff final : public IPersistStream_ {
    Owner *owner_;
    const GUID *clsid_;
    P2PersistStreamTearOff(Owner *o, const GUID *c) : owner_(o), clsid_(c) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
    ULONG WINAPI AddRef() override { return owner_->AddRef(); }
    ULONG WINAPI Release() override { return owner_->Release(); }
    HRESULT WINAPI GetClassID(GUID *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = *clsid_; return S_OK; }
    HRESULT WINAPI IsDirty() override { return S_FALSE; }
    HRESULT WINAPI Load(void *pStm) override { return pStm ? S_OK : E_POINTER; }
    HRESULT WINAPI Save(void *pStm, BOOL) override { return pStm ? S_OK : E_POINTER; }
    HRESULT WINAPI GetSizeMax(uint64_t *pcb) override { if (!tt_probe_write_obj(pcb)) return E_POINTER; *pcb = 0; return S_OK; }
};

template <class Owner>
struct P2PersistFileTearOff final : public IPersistFile_ {
    Owner *owner_;
    const GUID *clsid_;
    P2PersistFileTearOff(Owner *o, const GUID *c) : owner_(o), clsid_(c) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
    ULONG WINAPI AddRef() override { return owner_->AddRef(); }
    ULONG WINAPI Release() override { return owner_->Release(); }
    HRESULT WINAPI GetClassID(GUID *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = *clsid_; return S_OK; }
    HRESULT WINAPI IsDirty() override { return S_FALSE; }
    HRESULT WINAPI Load(const WCHAR *p, DWORD) override { return p ? S_OK : E_POINTER; }
    HRESULT WINAPI Save(const WCHAR *, BOOL) override { return S_OK; }
    HRESULT WINAPI SaveCompleted(const WCHAR *) override { return S_OK; }
    HRESULT WINAPI GetCurFile(WCHAR **pp) override { if (!tt_probe_out_ptr((void **)pp)) return E_POINTER; return S_FALSE; }
};

template <class Owner>
struct P2NullDispatchTearOff final : public IDispatch {
    Owner *owner_;
    explicit P2NullDispatchTearOff(Owner *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
    ULONG WINAPI AddRef() override { return owner_->AddRef(); }
    ULONG WINAPI Release() override { return owner_->Release(); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!tt_probe_write_obj(n)) return E_POINTER; *n = 0; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return tt_probe_out_ptr((void **)ti) ? E_NOTIMPL : E_POINTER; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT cNames, LCID, DISPID *rg) override
    {
        if (cNames) {
            size_t bytes = 0;
            if (!rg || !tt::checked_mul((size_t)cNames, sizeof(DISPID), &bytes) || !tt_mem_writable(rg, bytes))
                return E_POINTER;
            for (UINT i = 0; i < cNames; i++) rg[i] = -1;
        }
        return (HRESULT)0x80020006 /* DISP_E_UNKNOWNNAME */;
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return (HRESULT)0x80020003; }
};

template <class Owner>
struct P2OleObjectTearOff final : public IOleObject_ {
    struct IOleAdviseHolder_p2 : tt::IUnknown {
        virtual HRESULT WINAPI Advise(tt::IUnknown *pAdvise, DWORD *pdwConnection) = 0;
        virtual HRESULT WINAPI Unadvise(DWORD dwConnection) = 0;
        virtual HRESULT WINAPI EnumAdvise(void **ppenumAdvise) = 0;
        virtual HRESULT WINAPI SendOnRename(tt::IUnknown *pmk) = 0;
        virtual HRESULT WINAPI SendOnSave() = 0;
        virtual HRESULT WINAPI SendOnClose() = 0;
    };
    Owner *owner_;
    const GUID *clsid_;
    pthread_mutex_t site_mu_ = PTHREAD_MUTEX_INITIALIZER;
    ComBox *site_ = nullptr;
    ComBox *moniker_ = nullptr;
    IOleAdviseHolder_p2 *adv_holder_ = nullptr;
    LONG ext_cx_ = 1000;
    LONG ext_cy_ = 1000;
    P2OleObjectTearOff(Owner *o, const GUID *c) : owner_(o), clsid_(c) {}
    bool has_refs() const { return site_ || moniker_ || adv_holder_; }
    void drain_refs()
    {
        if (ComBox *s = site_) { site_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); s->unpin(); }
        if (ComBox *m = moniker_) { moniker_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); m->unpin(); }
        if (IOleAdviseHolder_p2 *h = adv_holder_) { adv_holder_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); h->Release(); }
    }
    ~P2OleObjectTearOff()
    {
        pthread_mutex_destroy(&site_mu_);
    }
    IOleAdviseHolder_p2 *ensure_adv_holder()
    {
        IOleAdviseHolder_p2 *h = __atomic_load_n(&adv_holder_, __ATOMIC_ACQUIRE);
        if (h) { h->AddRef(); return h; }
        auto fn = lookup_api<HRESULT (WINAPI *)(void **), "ole32", "CreateOleAdviseHolder">();
        IOleAdviseHolder_p2 *created = nullptr;
        if (!fn || fn((void **)&created) < 0 || !created) return nullptr;
        IOleAdviseHolder_p2 *expected = nullptr;
        if (__atomic_compare_exchange_n(&adv_holder_, &expected, created, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            created->AddRef();
            return created;
        }
        created->Release();
        if (expected) expected->AddRef();
        return expected;
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
    ULONG WINAPI AddRef() override { return owner_->AddRef(); }
    ULONG WINAPI Release() override { return owner_->Release(); }
    HRESULT WINAPI SetClientSite(tt::IUnknown *s) override
    {
        return replace_com_box(owner_, &site_mu_, &site_, s, 3);
    }
    HRESULT WINAPI GetClientSite(tt::IUnknown **pp) override
    {
        if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
        pthread_mutex_lock(&site_mu_);
        ComBox *b = site_;
        if (b) b->pin();
        pthread_mutex_unlock(&site_mu_);
        if (b) {
            ComBoxPin pin(b);
            if (b->ptr && guest_com_ok(b->ptr, 3)) {
                guest_addref(b->ptr);
                if (!p2_poke(pp, b->ptr)) { guest_release(b->ptr); return E_POINTER; }
            }
        }
        return S_OK;
    }
    HRESULT WINAPI SetHostNames(const WCHAR *, const WCHAR *) override { return S_OK; }
    HRESULT WINAPI Close(DWORD) override { return S_OK; }
    HRESULT WINAPI SetMoniker(DWORD, tt::IUnknown *pmk) override
    {
        return replace_com_box(owner_, &site_mu_, &moniker_, pmk, 3);
    }
    HRESULT WINAPI GetMoniker(DWORD, DWORD, tt::IUnknown **pp) override
    {
        if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
        pthread_mutex_lock(&site_mu_);
        ComBox *b = moniker_;
        if (b) b->pin();
        pthread_mutex_unlock(&site_mu_);
        if (b) {
            bool wrote = false;
            {
                ComBoxPin pin(b);
                tt::IUnknown *ptr = b->ptr;
                if (ptr && guest_com_ok(ptr, 3)) {
                    guest_addref(ptr);
                    if (!p2_poke(pp, ptr)) { guest_release(ptr); return E_POINTER; }
                    wrote = true;
                }
            }
            if (wrote) return S_OK;
        }
        return (HRESULT)0x800401E3 /* MK_E_UNAVAILABLE */;
    }
    HRESULT WINAPI InitFromData(tt::IUnknown *, BOOL, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI GetClipboardData(DWORD, tt::IUnknown **pp) override { if (tt_probe_out_ptr((void **)pp)) {} return E_NOTIMPL; }
    HRESULT WINAPI DoVerb(LONG, void *, tt::IUnknown *, LONG, HWND, const void *) override { return S_OK; }
    HRESULT WINAPI EnumVerbs(void **pp) override
    {
        if (!tt_probe_out_ptr(pp)) return E_POINTER;
        auto fn = lookup_api<HRESULT (WINAPI *)(const GUID *, void **), "ole32", "OleRegEnumVerbs">();
        return fn ? fn(clsid_, pp) : (HRESULT)0x80040154 /* REGDB_E_CLASSNOTREG */;
    }
    HRESULT WINAPI Update() override { return S_OK; }
    HRESULT WINAPI IsUpToDate() override { return S_OK; }
    HRESULT WINAPI GetUserClassID(GUID *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = *clsid_; return S_OK; }
    HRESULT WINAPI GetUserType(DWORD form, WCHAR **pp) override
    {
        if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
        auto fn = lookup_api<HRESULT (WINAPI *)(const GUID *, DWORD, WCHAR **), "ole32", "OleRegGetUserType">();
        return fn ? fn(clsid_, form, pp) : (HRESULT)0x80040154;
    }
    HRESULT WINAPI SetExtent(DWORD dwAspect, void *pSizel) override
    {
        if (dwAspect != 1 /* DVASPECT_CONTENT */) return (HRESULT)0x8004006B /* DV_E_DVASPECT */;
        if (!pSizel || !tt_mem_readable(pSizel, sizeof(LONG) * 2)) return E_POINTER;
        LONG sz[2];
        memcpy(sz, pSizel, sizeof sz);
        pthread_mutex_lock(&site_mu_);
        ext_cx_ = sz[0]; ext_cy_ = sz[1];
        pthread_mutex_unlock(&site_mu_);
        return S_OK;
    }
    HRESULT WINAPI GetExtent(DWORD dwAspect, void *pSizel) override
    {
        if (dwAspect != 1 /* DVASPECT_CONTENT */) return (HRESULT)0x8004006B;
        if (!pSizel || !tt_mem_writable(pSizel, sizeof(LONG) * 2)) return E_POINTER;
        pthread_mutex_lock(&site_mu_);
        LONG sz[2] = { ext_cx_, ext_cy_ };
        pthread_mutex_unlock(&site_mu_);
        memcpy(pSizel, sz, sizeof sz);
        return S_OK;
    }
    HRESULT WINAPI Advise(tt::IUnknown *pAdvSink, DWORD *c) override
    {
        if (!tt_probe_write_obj(c)) return E_POINTER;
        *c = 0;
        IOleAdviseHolder_p2 *h = ensure_adv_holder();
        if (!h) return E_OUTOFMEMORY;
        tt::CallRefs refs;
        refs.hold(h);
        return h->Advise(pAdvSink, c);
    }
    HRESULT WINAPI Unadvise(DWORD dwConnection) override
    {
        IOleAdviseHolder_p2 *h = ensure_adv_holder();
        if (!h) return (HRESULT)0x80040004 /* OLE_E_NOCONNECTION */;
        tt::CallRefs refs;
        refs.hold(h);
        return h->Unadvise(dwConnection);
    }
    HRESULT WINAPI EnumAdvise(void **pp) override
    {
        if (!tt_probe_out_ptr(pp)) return E_POINTER;
        IOleAdviseHolder_p2 *h = ensure_adv_holder();
        if (!h) return E_OUTOFMEMORY;
        tt::CallRefs refs;
        refs.hold(h);
        return h->EnumAdvise(pp);
    }
    HRESULT WINAPI GetMiscStatus(DWORD, DWORD *st) override { if (!tt_probe_write_obj(st)) return E_POINTER; *st = 0; return S_OK; }
    HRESULT WINAPI SetColorScheme(void *) override { return S_OK; }
};

struct IOleWindow_ : tt::IUnknown {
    virtual HRESULT WINAPI GetWindow(HWND *phwnd) = 0;
    virtual HRESULT WINAPI ContextSensitiveHelp(BOOL fEnterMode) = 0;
};

struct IEnumUnknown_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, tt::IUnknown **rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumUnknown_ **ppenum) = 0;
};

struct IEnumString_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, WCHAR **rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumString_ **ppenum) = 0;
};

struct IShellItem_ : tt::IUnknown {
    virtual HRESULT WINAPI BindToHandler(void *pbc, const GUID &bhid, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetParent(IShellItem_ **ppsi) = 0;
    virtual HRESULT WINAPI GetDisplayName(DWORD sigdnName, WCHAR **ppszName) = 0;
    virtual HRESULT WINAPI GetAttributes(DWORD sfgaoMask, DWORD *psfgaoAttribs) = 0;
    virtual HRESULT WINAPI Compare(IShellItem_ *psi, DWORD hint, int32_t *piOrder) = 0;
};

struct IShellItemArray_ : tt::IUnknown {
    virtual HRESULT WINAPI BindToHandler(void *pbc, const GUID &bhid, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetPropertyStore(int32_t flags, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetPropertyDescriptionList(const PROPERTYKEY &keyType, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetAttributes(int32_t AttribFlags, DWORD sfgaoMask, DWORD *psfgaoAttribs) = 0;
    virtual HRESULT WINAPI GetCount(DWORD *pdwNumItems) = 0;
    virtual HRESULT WINAPI GetItemAt(DWORD dwIndex, IShellItem_ **ppsi) = 0;
    virtual HRESULT WINAPI EnumItems(void **ppenumShellItems) = 0;
};

struct IObjectArray_ : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(UINT *pcObjects) = 0;
    virtual HRESULT WINAPI GetAt(UINT uiIndex, const GUID &riid, void **ppv) = 0;
};

struct IObjectCollection_ : IObjectArray_ {
    virtual HRESULT WINAPI AddObject(tt::IUnknown *punk) = 0;
    virtual HRESULT WINAPI AddFromArray(IObjectArray_ *poaSource) = 0;
    virtual HRESULT WINAPI RemoveObjectAt(UINT uiIndex) = 0;
    virtual HRESULT WINAPI Clear() = 0;
};

/* ============================================================================
 * 1. uianimation.dll (4 COM classes)
 *    UIAnimationManager, UIAnimationTimer,
 *    UIAnimationTransitionFactory, UIAnimationTransitionLibrary
 * ============================================================================ */

TT_GUID(CLSID_UIAnimationManager_,           0x4c1fc63a, 0x695c, 0x47e8, 0xa3, 0x39, 0x1a, 0x19, 0x4b, 0xe3, 0xd0, 0xb8);
TT_GUID(CLSID_UIAnimationTimer_,             0xbfcd4a0c, 0x06b6, 0x4384, 0xb7, 0x68, 0x0d, 0xaa, 0x79, 0x2c, 0x38, 0x0e);
TT_GUID(CLSID_UIAnimationTransitionFactory_, 0x8a9b1cdd, 0xfcd7, 0x419c, 0x8b, 0x44, 0x42, 0xfd, 0x17, 0xdb, 0x18, 0x87);
TT_GUID(CLSID_UIAnimationTransitionLibrary_, 0x1d6322ad, 0xaa85, 0x4ef5, 0xa8, 0x28, 0x86, 0xd7, 0x10, 0x67, 0xd1, 0x45);

TT_GUID(IID_IUIAnimationManager_,            0x9169896c, 0xac8d, 0x4e7d, 0x94, 0xe5, 0x67, 0xfa, 0x4d, 0xc2, 0xf2, 0xe8);
TT_GUID(IID_IUIAnimationManager2_,           0xd8b6f7d4, 0x4109, 0x4d3f, 0xac, 0xee, 0x87, 0x99, 0x26, 0x96, 0x8c, 0xb1);
TT_GUID(IID_IUIAnimationTimer_,              0x6b0efad1, 0xa053, 0x41d6, 0x90, 0x85, 0x33, 0xa6, 0x89, 0x14, 0x46, 0x65);
TT_GUID(IID_IUIAnimationTransitionFactory_,  0xfcd91e03, 0x3e3b, 0x45ad, 0xbb, 0xb1, 0x6d, 0xfc, 0x81, 0x53, 0x74, 0x3d);
TT_GUID(IID_IUIAnimationTransitionLibrary_,  0xca5a14b1, 0xd24f, 0x48b8, 0x8f, 0xe4, 0xc7, 0x81, 0x69, 0xba, 0x95, 0x4e);
TT_GUID(IID_IUIAnimationVariable_,           0x8ceeb155, 0x2849, 0x4ce5, 0x94, 0x48, 0x91, 0xff, 0x70, 0xe1, 0xe4, 0xd9);
TT_GUID(IID_IUIAnimationVariable2_,          0x4914b304, 0x96ab, 0x44d9, 0x9e, 0x77, 0xd5, 0x10, 0x9b, 0x7e, 0x74, 0x66);
TT_GUID(IID_IUIAnimationStoryboard_,         0xa8ff128f, 0x9bf9, 0x4af1, 0x9e, 0x67, 0xe5, 0xe4, 0x10, 0xde, 0xfb, 0x84);
TT_GUID(IID_IUIAnimationStoryboard2_,        0xae289cd2, 0x12d4, 0x4945, 0x94, 0x19, 0x9e, 0x41, 0xbe, 0x03, 0x4d, 0xf2);
TT_GUID(IID_IUIAnimationTransition_,         0xdc6ce252, 0xf731, 0x41cf, 0xb6, 0x10, 0x61, 0x4b, 0x6c, 0xa0, 0x49, 0xad);
TT_GUID(IID_IUIAnimationTransition2_,        0x62ff9123, 0xa85a, 0x4e9b, 0xa2, 0x18, 0x43, 0x5a, 0x93, 0xe2, 0x68, 0xfd);

class UIAnimationVariableImpl;
class UIAnimationTransitionImpl;
static pthread_mutex_t g_uianim_live_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<const void *, UIAnimationVariableImpl *> g_live_uianim_vars;
static std::unordered_map<const void *, UIAnimationTransitionImpl *> g_live_uianim_trans;

template <typename M>
static bool uianim_probe_two_inserts(const M &m) noexcept
{
    size_t per = 0, need = 0, next_all = 0;
    if (__builtin_add_overflow(sizeof(typename M::value_type), (size_t)64u, &per) ||
        __builtin_mul_overflow((size_t)2u, per, &need) ||
        __builtin_add_overflow(m.size(), (size_t)2u, &next_all))
        return false;
    size_t bc = m.bucket_count();
    if (next_all >= bc) {
        size_t rbc = bc < 16u ? 16u : bc;
        if (next_all > rbc) rbc = next_all;
        size_t rb = 0;
        if (__builtin_mul_overflow(rbc, (size_t)(3u * sizeof(void *)), &rb) ||
            __builtin_add_overflow(need, rb, &need))
            return false;
    }
    return tt::try_alloc_probe(need);
}

struct IUIAnimationStoryboard_;
struct IUIAnimationStoryboard2_;
struct IUIAnimationVariable_;
struct IUIAnimationVariable2_;
struct IUIAnimationTransition_;
struct IUIAnimationTransition2_;

typedef void *UI_ANIMATION_KEYFRAME_;

struct IUIAnimationTransition_ : tt::IUnknown {
    virtual HRESULT WINAPI SetInitialValue(double value) = 0;
    virtual HRESULT WINAPI SetInitialVelocity(double velocity) = 0;
    virtual HRESULT WINAPI IsDurationKnown() = 0;
    virtual HRESULT WINAPI GetDuration(double *duration) = 0;
};

struct IUIAnimationTransition2_ : tt::IUnknown {
    virtual HRESULT WINAPI GetDimension(UINT *dimension) = 0;
    virtual HRESULT WINAPI SetInitialValue(double value) = 0;
    virtual HRESULT WINAPI SetInitialVectorValue(double *value, UINT cDimension) = 0;
    virtual HRESULT WINAPI SetInitialVelocity(double velocity) = 0;
    virtual HRESULT WINAPI SetInitialVectorVelocity(double *velocity, UINT cDimension) = 0;
    virtual HRESULT WINAPI IsDurationKnown() = 0;
    virtual HRESULT WINAPI GetDuration(double *duration) = 0;
};

struct IUIAnimationVariable_ : tt::IUnknown {
    virtual HRESULT WINAPI GetValue(double *value) = 0;
    virtual HRESULT WINAPI GetFinalValue(double *finalValue) = 0;
    virtual HRESULT WINAPI GetPreviousValue(double *previousValue) = 0;
    virtual HRESULT WINAPI GetIntegerValue(int32_t *value) = 0;
    virtual HRESULT WINAPI GetFinalIntegerValue(int32_t *finalValue) = 0;
    virtual HRESULT WINAPI GetPreviousIntegerValue(int32_t *previousValue) = 0;
    virtual HRESULT WINAPI GetCurrentStoryboard(IUIAnimationStoryboard_ **storyboard) = 0;
    virtual HRESULT WINAPI SetLowerBound(double bound) = 0;
    virtual HRESULT WINAPI SetUpperBound(double bound) = 0;
    virtual HRESULT WINAPI SetRoundingMode(int32_t mode) = 0;
    virtual HRESULT WINAPI SetTag(tt::IUnknown *object, UINT id) = 0;
    virtual HRESULT WINAPI GetTag(tt::IUnknown **object, UINT *id) = 0;
    virtual HRESULT WINAPI SetVariableChangeHandler(tt::IUnknown *handler) = 0;
    virtual HRESULT WINAPI SetVariableIntegerChangeHandler(tt::IUnknown *handler) = 0;
};

struct IUIAnimationVariable2_ : tt::IUnknown {
    virtual HRESULT WINAPI GetDimension(UINT *dimension) = 0;
    virtual HRESULT WINAPI GetValue(double *value) = 0;
    virtual HRESULT WINAPI GetVectorValue(double *value, UINT cDimension) = 0;
    virtual HRESULT WINAPI GetCurve(tt::IUnknown *animation) = 0;
    virtual HRESULT WINAPI GetVectorCurve(tt::IUnknown **animation, UINT cDimension) = 0;
    virtual HRESULT WINAPI GetFinalValue(double *finalValue) = 0;
    virtual HRESULT WINAPI GetFinalVectorValue(double *finalValue, UINT cDimension) = 0;
    virtual HRESULT WINAPI GetPreviousValue(double *previousValue) = 0;
    virtual HRESULT WINAPI GetPreviousVectorValue(double *previousValue, UINT cDimension) = 0;
    virtual HRESULT WINAPI GetIntegerValue(int32_t *value) = 0;
    virtual HRESULT WINAPI GetIntegerVectorValue(int32_t *value, UINT cDimension) = 0;
    virtual HRESULT WINAPI GetFinalIntegerValue(int32_t *finalValue) = 0;
    virtual HRESULT WINAPI GetFinalIntegerVectorValue(int32_t *finalValue, UINT cDimension) = 0;
    virtual HRESULT WINAPI GetPreviousIntegerValue(int32_t *previousValue) = 0;
    virtual HRESULT WINAPI GetPreviousIntegerVectorValue(int32_t *previousValue, UINT cDimension) = 0;
    virtual HRESULT WINAPI GetCurrentStoryboard(IUIAnimationStoryboard2_ **storyboard) = 0;
    virtual HRESULT WINAPI SetLowerBound(double bound) = 0;
    virtual HRESULT WINAPI SetLowerBoundVector(double *bound, UINT cDimension) = 0;
    virtual HRESULT WINAPI SetUpperBound(double bound) = 0;
    virtual HRESULT WINAPI SetUpperBoundVector(double *bound, UINT cDimension) = 0;
    virtual HRESULT WINAPI SetRoundingMode(int32_t mode) = 0;
    virtual HRESULT WINAPI SetTag(tt::IUnknown *object, UINT id) = 0;
    virtual HRESULT WINAPI GetTag(tt::IUnknown **object, UINT *id) = 0;
    virtual HRESULT WINAPI SetVariableChangeHandler(tt::IUnknown *handler, LONG fRegisterForNextAnimationEvent) = 0;
    virtual HRESULT WINAPI SetVariableIntegerChangeHandler(tt::IUnknown *handler, LONG fRegisterForNextAnimationEvent) = 0;
    virtual HRESULT WINAPI SetVariableCurveChangeHandler(tt::IUnknown *handler) = 0;
};

struct IUIAnimationStoryboard_ : tt::IUnknown {
    virtual HRESULT WINAPI AddTransition(IUIAnimationVariable_ *variable, IUIAnimationTransition_ *transition) = 0;
    virtual HRESULT WINAPI AddKeyframeAtOffset(UI_ANIMATION_KEYFRAME_ existingKeyframe, double offset, UI_ANIMATION_KEYFRAME_ *keyframe) = 0;
    virtual HRESULT WINAPI AddKeyframeAfterTransition(IUIAnimationTransition_ *transition, UI_ANIMATION_KEYFRAME_ *keyframe) = 0;
    virtual HRESULT WINAPI AddTransitionAtKeyframe(IUIAnimationVariable_ *variable, IUIAnimationTransition_ *transition, UI_ANIMATION_KEYFRAME_ startKeyframe) = 0;
    virtual HRESULT WINAPI AddTransitionBetweenKeyframes(IUIAnimationVariable_ *variable, IUIAnimationTransition_ *transition, UI_ANIMATION_KEYFRAME_ startKeyframe, UI_ANIMATION_KEYFRAME_ endKeyframe) = 0;
    virtual HRESULT WINAPI RepeatBetweenKeyframes(UI_ANIMATION_KEYFRAME_ startKeyframe, UI_ANIMATION_KEYFRAME_ endKeyframe, int32_t repetitionCount) = 0;
    virtual HRESULT WINAPI HoldVariable(IUIAnimationVariable_ *variable) = 0;
    virtual HRESULT WINAPI SetLongestAcceptableDelay(double delay) = 0;
    virtual HRESULT WINAPI Schedule(double timeNow, int32_t *schedulingResult) = 0;
    virtual HRESULT WINAPI Conclude() = 0;
    virtual HRESULT WINAPI Finish(double completionDeadline) = 0;
    virtual HRESULT WINAPI Abandon() = 0;
    virtual HRESULT WINAPI SetTag(tt::IUnknown *object, UINT id) = 0;
    virtual HRESULT WINAPI GetTag(tt::IUnknown **object, UINT *id) = 0;
    virtual HRESULT WINAPI GetStatus(int32_t *status) = 0;
    virtual HRESULT WINAPI GetElapsedTime(double *elapsedTime) = 0;
    virtual HRESULT WINAPI SetStoryboardEventHandler(tt::IUnknown *handler) = 0;
};

struct IUIAnimationStoryboard2_ : tt::IUnknown {
    virtual HRESULT WINAPI AddTransition(IUIAnimationVariable2_ *variable, IUIAnimationTransition2_ *transition) = 0;
    virtual HRESULT WINAPI AddKeyframeAtOffset(UI_ANIMATION_KEYFRAME_ existingKeyframe, double offset, UI_ANIMATION_KEYFRAME_ *keyframe) = 0;
    virtual HRESULT WINAPI AddKeyframeAfterTransition(IUIAnimationTransition2_ *transition, UI_ANIMATION_KEYFRAME_ *keyframe) = 0;
    virtual HRESULT WINAPI AddTransitionAtKeyframe(IUIAnimationVariable2_ *variable, IUIAnimationTransition2_ *transition, UI_ANIMATION_KEYFRAME_ startKeyframe) = 0;
    virtual HRESULT WINAPI AddTransitionBetweenKeyframes(IUIAnimationVariable2_ *variable, IUIAnimationTransition2_ *transition, UI_ANIMATION_KEYFRAME_ startKeyframe, UI_ANIMATION_KEYFRAME_ endKeyframe) = 0;
    virtual HRESULT WINAPI RepeatBetweenKeyframes(UI_ANIMATION_KEYFRAME_ startKeyframe, UI_ANIMATION_KEYFRAME_ endKeyframe, double cRepetition, int32_t repeatMode, tt::IUnknown *pIterationChangeHandler, uintptr_t id, LONG fRegisterForNextAnimationEvent) = 0;
    virtual HRESULT WINAPI HoldVariable(IUIAnimationVariable2_ *variable) = 0;
    virtual HRESULT WINAPI SetLongestAcceptableDelay(double delay) = 0;
    virtual HRESULT WINAPI SetSkipDuration(double secondsDuration) = 0;
    virtual HRESULT WINAPI Schedule(double timeNow, int32_t *schedulingResult) = 0;
    virtual HRESULT WINAPI Conclude() = 0;
    virtual HRESULT WINAPI Finish(double completionDeadline) = 0;
    virtual HRESULT WINAPI Abandon() = 0;
    virtual HRESULT WINAPI SetTag(tt::IUnknown *object, UINT id) = 0;
    virtual HRESULT WINAPI GetTag(tt::IUnknown **object, UINT *id) = 0;
    virtual HRESULT WINAPI GetStatus(int32_t *status) = 0;
    virtual HRESULT WINAPI GetElapsedTime(double *elapsedTime) = 0;
    virtual HRESULT WINAPI SetStoryboardEventHandler(tt::IUnknown *handler, LONG fRegisterStatusChangeForNextAnimationEvent, LONG fRegisterUpdateForNextAnimationEvent) = 0;
};

struct IUIAnimationManager_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateAnimationVariable(double initialValue, IUIAnimationVariable_ **variable) = 0;
    virtual HRESULT WINAPI ScheduleTransition(IUIAnimationVariable_ *variable, IUIAnimationTransition_ *transition, double timeNow) = 0;
    virtual HRESULT WINAPI CreateStoryboard(IUIAnimationStoryboard_ **storyboard) = 0;
    virtual HRESULT WINAPI FinishAllStoryboards(double completionDeadline) = 0;
    virtual HRESULT WINAPI AbandonAllStoryboards() = 0;
    virtual HRESULT WINAPI Update(double timeNow, int32_t *updateResult) = 0;
    virtual HRESULT WINAPI GetVariableFromTag(tt::IUnknown *object, UINT32 id, IUIAnimationVariable_ **variable) = 0;
    virtual HRESULT WINAPI GetStoryboardFromTag(tt::IUnknown *object, UINT32 id, IUIAnimationStoryboard_ **storyboard) = 0;
    virtual HRESULT WINAPI GetStatus(int32_t *status) = 0;
    virtual HRESULT WINAPI SetAnimationMode(int32_t mode) = 0;
    virtual HRESULT WINAPI Pause() = 0;
    virtual HRESULT WINAPI Resume() = 0;
    virtual HRESULT WINAPI SetManagerEventHandler(tt::IUnknown *handler) = 0;
    virtual HRESULT WINAPI SetCancelPriorityComparison(tt::IUnknown *comparison) = 0;
    virtual HRESULT WINAPI SetTrimPriorityComparison(tt::IUnknown *comparison) = 0;
    virtual HRESULT WINAPI SetCompressPriorityComparison(tt::IUnknown *comparison) = 0;
    virtual HRESULT WINAPI SetConcludePriorityComparison(tt::IUnknown *comparison) = 0;
    virtual HRESULT WINAPI SetDefaultLongestAcceptableDelay(double delay) = 0;
    virtual HRESULT WINAPI Shutdown() = 0;
};

struct IUIAnimationManager2_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateAnimationVectorVariable(double *initialValue, UINT cDimension, IUIAnimationVariable2_ **variable) = 0;
    virtual HRESULT WINAPI CreateAnimationVariable(double initialValue, IUIAnimationVariable2_ **variable) = 0;
    virtual HRESULT WINAPI ScheduleTransition(IUIAnimationVariable2_ *variable, IUIAnimationTransition2_ *transition, double timeNow) = 0;
    virtual HRESULT WINAPI CreateStoryboard(IUIAnimationStoryboard2_ **storyboard) = 0;
    virtual HRESULT WINAPI FinishAllStoryboards(double completionDeadline) = 0;
    virtual HRESULT WINAPI AbandonAllStoryboards() = 0;
    virtual HRESULT WINAPI Update(double timeNow, int32_t *updateResult) = 0;
    virtual HRESULT WINAPI GetVariableFromTag(tt::IUnknown *object, UINT32 id, IUIAnimationVariable2_ **variable) = 0;
    virtual HRESULT WINAPI GetStoryboardFromTag(tt::IUnknown *object, UINT id, IUIAnimationStoryboard2_ **storyboard) = 0;
    virtual HRESULT WINAPI EstimateNextEventTime(double *seconds) = 0;
    virtual HRESULT WINAPI GetStatus(int32_t *status) = 0;
    virtual HRESULT WINAPI SetAnimationMode(int32_t mode) = 0;
    virtual HRESULT WINAPI Pause() = 0;
    virtual HRESULT WINAPI Resume() = 0;
    virtual HRESULT WINAPI SetManagerEventHandler(tt::IUnknown *handler, LONG fRegisterForNextAnimationEvent) = 0;
    virtual HRESULT WINAPI SetCancelPriorityComparison(tt::IUnknown *comparison) = 0;
    virtual HRESULT WINAPI SetTrimPriorityComparison(tt::IUnknown *comparison) = 0;
    virtual HRESULT WINAPI SetCompressPriorityComparison(tt::IUnknown *comparison) = 0;
    virtual HRESULT WINAPI SetConcludePriorityComparison(tt::IUnknown *comparison) = 0;
    virtual HRESULT WINAPI SetDefaultLongestAcceptableDelay(double delay) = 0;
    virtual HRESULT WINAPI Shutdown() = 0;
};

struct IUIAnimationTimer_ : tt::IUnknown {
    virtual HRESULT WINAPI SetTimerUpdateHandler(tt::IUnknown *updateHandler, int32_t idleBehavior) = 0;
    virtual HRESULT WINAPI SetTimerEventHandler(tt::IUnknown *handler) = 0;
    virtual HRESULT WINAPI Enable() = 0;
    virtual HRESULT WINAPI Disable() = 0;
    virtual HRESULT WINAPI IsEnabled() = 0;
    virtual HRESULT WINAPI GetTime(double *seconds) = 0;
    virtual HRESULT WINAPI SetFrameRateThreshold(UINT framesPerSecond) = 0;
};

struct IUIAnimationTransitionFactory_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateTransition(tt::IUnknown *interpolator, IUIAnimationTransition_ **transition) = 0;
};

struct IUIAnimationTransitionLibrary_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstantaneousTransition(double finalValue, IUIAnimationTransition_ **transition) = 0;
    virtual HRESULT WINAPI CreateConstantTransition(double duration, IUIAnimationTransition_ **transition) = 0;
    virtual HRESULT WINAPI CreateDiscreteTransition(double delay, double finalValue, double hold, IUIAnimationTransition_ **transition) = 0;
    virtual HRESULT WINAPI CreateLinearTransition(double duration, double finalValue, IUIAnimationTransition_ **transition) = 0;
    virtual HRESULT WINAPI CreateLinearTransitionFromSpeed(double speed, double finalValue, IUIAnimationTransition_ **transition) = 0;
    virtual HRESULT WINAPI CreateSinusoidalTransitionFromVelocity(double duration, double period, IUIAnimationTransition_ **transition) = 0;
    virtual HRESULT WINAPI CreateSinusoidalTransitionFromRange(double duration, double minimumValue, double maximumValue, double period, int32_t slope, IUIAnimationTransition_ **transition) = 0;
    virtual HRESULT WINAPI CreateAccelerateDecelerateTransition(double duration, double finalValue, double accelerationRatio, double decelerationRatio, IUIAnimationTransition_ **transition) = 0;
    virtual HRESULT WINAPI CreateReversalTransition(double duration, IUIAnimationTransition_ **transition) = 0;
    virtual HRESULT WINAPI CreateCubicTransition(double duration, double finalValue, double finalVelocity, IUIAnimationTransition_ **transition) = 0;
    virtual HRESULT WINAPI CreateSmoothStopTransition(double maximumDuration, double finalValue, IUIAnimationTransition_ **transition) = 0;
    virtual HRESULT WINAPI CreateParabolicTransitionFromAcceleration(double finalValue, double finalVelocity, double acceleration, IUIAnimationTransition_ **transition) = 0;
};

enum UIAnimTransKind {
    UIA_T_INSTANT, UIA_T_CONSTANT, UIA_T_DISCRETE, UIA_T_LINEAR,
    UIA_T_LINEAR_SPEED, UIA_T_SIN_VEL, UIA_T_SIN_RANGE, UIA_T_ACCEL_DECEL,
    UIA_T_REVERSAL, UIA_T_CUBIC, UIA_T_SMOOTH_STOP, UIA_T_PARABOLIC, UIA_T_CUSTOM
};

class UIAnimationTransitionImpl final : public IUIAnimationTransition_ {
    struct Trans2TearOff final : public IUIAnimationTransition2_ {
        UIAnimationTransitionImpl *owner_;
        explicit Trans2TearOff(UIAnimationTransitionImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetDimension(UINT *dimension) override
        {
            if (!tt_probe_write_obj(dimension)) return E_POINTER;
            *dimension = 1;
            return S_OK;
        }
        HRESULT WINAPI SetInitialValue(double value) override { return owner_->SetInitialValue(value); }
        HRESULT WINAPI SetInitialVectorValue(double *value, UINT cDimension) override
        {
            size_t bytes = 0;
            if (!cDimension || !value || !tt::checked_mul((size_t)cDimension, sizeof(double), &bytes) || !tt_mem_readable(value, bytes))
                return E_INVALIDARG;
            return owner_->SetInitialValue(value[0]);
        }
        HRESULT WINAPI SetInitialVelocity(double velocity) override { return owner_->SetInitialVelocity(velocity); }
        HRESULT WINAPI SetInitialVectorVelocity(double *velocity, UINT cDimension) override
        {
            size_t bytes = 0;
            if (!cDimension || !velocity || !tt::checked_mul((size_t)cDimension, sizeof(double), &bytes) || !tt_mem_readable(velocity, bytes))
                return E_INVALIDARG;
            return owner_->SetInitialVelocity(velocity[0]);
        }
        HRESULT WINAPI IsDurationKnown() override { return owner_->IsDurationKnown(); }
        HRESULT WINAPI GetDuration(double *duration) override { return owner_->GetDuration(duration); }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    Trans2TearOff trans2_;
    UIAnimTransKind kind_;
    double initial_val_ = 0.0;
    double initial_vel_ = 0.0;
    double final_val_ = 0.0;
    double duration_ = 0.0;
    double delay_ = 0.0;
    double speed_ = 0.0;
    double min_val_ = 0.0;
    double max_val_ = 0.0;
    double period_ = 1.0;
    bool has_initial_ = false;
    bool duration_known_ = true;
    tt::IUnknown *custom_interp_ = nullptr;

    bool unlinked_ = false;
    static void destroy(void *p)
    {
        auto *self = static_cast<UIAnimationTransitionImpl *>(p);
        if (!self) return;
        if (!self->unlinked_) {
            self->unlinked_ = true;
            pthread_mutex_lock(&g_uianim_live_mu);
            g_live_uianim_trans.erase(static_cast<const void *>(static_cast<IUIAnimationTransition_ *>(self)));
            g_live_uianim_trans.erase(static_cast<const void *>(static_cast<IUIAnimationTransition2_ *>(&self->trans2_)));
            pthread_mutex_unlock(&g_uianim_live_mu);
        }
        if (!tt_unwind_ending && self->custom_interp_) {
            tt::UnwindUndo retry(self, destroy, false, true);
            tt::IUnknown *ci = self->custom_interp_;
            self->custom_interp_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            guest_release(ci);
            retry.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(UIAnimationTransitionImpl *p) { destroy(p); }
    ~UIAnimationTransitionImpl()
    {
        pthread_mutex_destroy(&mu_);
    }

public:
    UIAnimationTransitionImpl(UIAnimTransKind k, double dur, double fin, bool known = true)
        : trans2_(this), kind_(k), final_val_(fin), duration_(dur < 0.0 ? 0.0 : dur), duration_known_(known)
    {
    }
    bool publish()
    {
        pthread_mutex_lock(&g_uianim_live_mu);
        if (!uianim_probe_two_inserts(g_live_uianim_trans)) {
            pthread_mutex_unlock(&g_uianim_live_mu);
            return false;
        }
        g_live_uianim_trans[static_cast<const void *>(static_cast<IUIAnimationTransition_ *>(this))] = this;
        g_live_uianim_trans[static_cast<const void *>(static_cast<IUIAnimationTransition2_ *>(&trans2_))] = this;
        pthread_mutex_unlock(&g_uianim_live_mu);
        return true;
    }

    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }

    void set_delay(double d) { delay_ = d; }
    void set_speed(double s) { speed_ = s; }
    void set_range(double mn, double mx, double per) { min_val_ = mn; max_val_ = mx; period_ = per > 0.0 ? per : 1.0; }
    void set_custom(tt::IUnknown *p) { if (p) guest_addref(p); custom_interp_ = p; }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IUIAnimationTransition_) {
            return p2_addref_poke(ppv, static_cast<IUIAnimationTransition_ *>(this), this);
        }
        if (id == IID_IUIAnimationTransition2_) {
            return p2_addref_poke(ppv, static_cast<IUIAnimationTransition2_ *>(&trans2_), this);
        }
        return E_NOINTERFACE;
    }
    void addref_internal() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy_cold(this);
        return (ULONG)r;
    }

    HRESULT WINAPI SetInitialValue(double value) override
    {
        if (std::isnan(value) || std::isinf(value)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        initial_val_ = value;
        has_initial_ = true;
        if (kind_ == UIA_T_CONSTANT) final_val_ = value;
        if (kind_ == UIA_T_LINEAR_SPEED && speed_ > 0.0) {
            duration_ = std::fabs(final_val_ - initial_val_) / speed_;
            duration_known_ = true;
        } else if (kind_ == UIA_T_PARABOLIC) {
            duration_known_ = true;
        }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetInitialVelocity(double velocity) override
    {
        if (std::isnan(velocity) || std::isinf(velocity)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        initial_vel_ = velocity;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI IsDurationKnown() override
    {
        pthread_mutex_lock(&mu_);
        bool k = duration_known_;
        pthread_mutex_unlock(&mu_);
        return k ? S_OK : S_FALSE;
    }
    HRESULT WINAPI GetDuration(double *duration) override
    {
        if (!tt_probe_write_obj(duration)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        bool known = duration_known_;
        double d = duration_;
        pthread_mutex_unlock(&mu_);
        if (!known) {
            *duration = 0.0;
            return UI_E_VALUE_NOT_DETERMINED_;
        }
        *duration = d;
        return S_OK;
    }

    double eval_at(double elapsed, double start_val, double *out_dur, double *out_final)
    {
        pthread_mutex_lock(&mu_);
        double v0 = has_initial_ ? initial_val_ : start_val;
        double fin = (kind_ == UIA_T_CONSTANT) ? v0 : final_val_;
        double dur = duration_;
        if (kind_ == UIA_T_LINEAR_SPEED && speed_ > 0.0) dur = std::fabs(fin - v0) / speed_;
        UIAnimTransKind k = kind_;
        double del = delay_;
        double mn = min_val_, mx = max_val_, per = period_;
        pthread_mutex_unlock(&mu_);

        if (out_dur) *out_dur = dur;
        if (out_final) *out_final = fin;
        if (elapsed < 0.0) return v0;
        if (dur <= 0.0 || elapsed >= dur) return fin;
        if (elapsed == 0.0) return v0;
        double t = elapsed / dur;
        switch (k) {
        case UIA_T_INSTANT: return fin;
        case UIA_T_CONSTANT: return v0;
        case UIA_T_DISCRETE: return (elapsed < del) ? v0 : fin;
        case UIA_T_ACCEL_DECEL: {
            double s = t * t * (3.0 - 2.0 * t);
            return v0 + (fin - v0) * s;
        }
        case UIA_T_SMOOTH_STOP: {
            double s = 1.0 - (1.0 - t) * (1.0 - t);
            return v0 + (fin - v0) * s;
        }
        case UIA_T_SIN_RANGE: {
            double mid = 0.5 * (mn + mx);
            double amp = 0.5 * (mx - mn);
            return mid + amp * std::sin(2.0 * 3.14159265358979323846 * elapsed / per);
        }
        default:
            return v0 + (fin - v0) * t;
        }
    }
};

class UIAnimationVariableImpl final : public IUIAnimationVariable_ {
    struct Var2TearOff final : public IUIAnimationVariable2_ {
        UIAnimationVariableImpl *owner_;
        explicit Var2TearOff(UIAnimationVariableImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetDimension(UINT *dimension) override
        {
            if (!tt_probe_write_obj(dimension)) return E_POINTER;
            pthread_mutex_lock(&owner_->mu_);
            UINT dim = (UINT)owner_->values_.size();
            pthread_mutex_unlock(&owner_->mu_);
            *dimension = dim;
            return S_OK;
        }
        HRESULT WINAPI GetValue(double *value) override { return owner_->GetValue(value); }
        HRESULT WINAPI GetVectorValue(double *value, UINT cDimension) override { return owner_->get_vec_dbl(0, value, cDimension); }
        struct IDCompositionAnimation_p2 : tt::IUnknown {
            virtual HRESULT WINAPI Reset() = 0;
            virtual HRESULT WINAPI SetAbsoluteBeginTime(int64_t beginTime) = 0;
            virtual HRESULT WINAPI AddCubic(double beginOffset, float c0, float c1, float c2, float c3) = 0;
            virtual HRESULT WINAPI AddSinusoidal(double beginOffset, float bias, float amplitude, float freq, float phase) = 0;
            virtual HRESULT WINAPI AddRepeat(double beginOffset, double dur) = 0;
            virtual HRESULT WINAPI End(double endOffset, float endVal) = 0;
        };
        HRESULT fill_curve_one(tt::IUnknown *unk, double val)
        {
            if (!unk) return E_POINTER;
            if (!guest_com_ok(unk, 9)) return E_INVALIDARG;
            auto *anim = static_cast<IDCompositionAnimation_p2 *>(unk);
            HRESULT hr;
            {
                tt::AppCall app;
                hr = anim->Reset();
                if (hr >= 0) hr = anim->AddCubic(0.0, (float)val, 0.0f, 0.0f, 0.0f);
                if (hr >= 0) hr = anim->End(0.0, (float)val);
            }
            return hr;
        }
        HRESULT WINAPI GetCurve(tt::IUnknown *animation) override
        {
            double val = 0.0;
            owner_->GetValue(&val);
            return fill_curve_one(animation, val);
        }
        HRESULT WINAPI GetVectorCurve(tt::IUnknown **animations, UINT cDimension) override
        {
            if (cDimension == 0) return E_INVALIDARG;
            struct CurveSnap {
                std::vector<double> vals;
                std::vector<tt::IUnknown *> ptrs;
            };
            auto *snap = new (std::nothrow) CurveSnap();
            if (!snap) return E_OUTOFMEMORY;
            tt::UnwindUndo snap_undo(snap, [](void *p) { delete static_cast<CurveSnap *>(p); });
            bool vals_ok = false;
            {
                pthread_mutex_lock(&owner_->mu_);
                vals_ok = tt::try_vec_grow(snap->vals, owner_->values_.size());
                if (vals_ok) snap->vals = owner_->values_;
                pthread_mutex_unlock(&owner_->mu_);
            }
            if (!vals_ok) { snap_undo.end(); delete snap; return E_OUTOFMEMORY; }
            if (cDimension != snap->vals.size()) { snap_undo.end(); delete snap; return E_INVALIDARG; }
            if (!tt::try_vec_grow(snap->ptrs, (size_t)cDimension)) {
                snap_undo.end();
                delete snap;
                return E_OUTOFMEMORY;
            }
            size_t bytes = 0;
            snap->ptrs.resize(cDimension);
            if (!animations || !tt::checked_mul((size_t)cDimension, sizeof(tt::IUnknown *), &bytes) ||
                !tt_mem_readable(animations, bytes) || !tt_peek_copy(snap->ptrs.data(), animations, bytes)) {
                snap_undo.end();
                delete snap;
                return E_POINTER;
            }
            HRESULT hr = S_OK;
            for (UINT i = 0; i < cDimension; i++) {
                hr = fill_curve_one(snap->ptrs[i], snap->vals[i]);
                if (hr < 0) break;
            }
            snap_undo.end();
            delete snap;
            return hr;
        }
        HRESULT WINAPI GetFinalValue(double *finalValue) override { return owner_->GetFinalValue(finalValue); }
        HRESULT WINAPI GetFinalVectorValue(double *finalValue, UINT cDimension) override { return owner_->get_vec_dbl(1, finalValue, cDimension); }
        HRESULT WINAPI GetPreviousValue(double *previousValue) override { return owner_->GetPreviousValue(previousValue); }
        HRESULT WINAPI GetPreviousVectorValue(double *previousValue, UINT cDimension) override { return owner_->get_vec_dbl(2, previousValue, cDimension); }
        HRESULT WINAPI GetIntegerValue(int32_t *value) override { return owner_->GetIntegerValue(value); }
        HRESULT WINAPI GetIntegerVectorValue(int32_t *value, UINT cDimension) override { return owner_->get_vec_int(0, value, cDimension); }
        HRESULT WINAPI GetFinalIntegerValue(int32_t *finalValue) override { return owner_->GetFinalIntegerValue(finalValue); }
        HRESULT WINAPI GetFinalIntegerVectorValue(int32_t *finalValue, UINT cDimension) override { return owner_->get_vec_int(1, finalValue, cDimension); }
        HRESULT WINAPI GetPreviousIntegerValue(int32_t *previousValue) override { return owner_->GetPreviousIntegerValue(previousValue); }
        HRESULT WINAPI GetPreviousIntegerVectorValue(int32_t *previousValue, UINT cDimension) override { return owner_->get_vec_int(2, previousValue, cDimension); }
        HRESULT WINAPI GetCurrentStoryboard(IUIAnimationStoryboard2_ **storyboard) override
        {
            if (!tt_probe_out_ptr((void **)storyboard)) return E_POINTER;
            IUIAnimationStoryboard_ *sb = nullptr;
            HRESULT hr = owner_->GetCurrentStoryboard(&sb);
            if (hr != S_OK || !sb) return hr;
            hr = sb->QueryInterface(IID_IUIAnimationStoryboard2_, (void **)storyboard);
            sb->Release();
            return hr;
        }
        HRESULT WINAPI SetLowerBound(double bound) override { return owner_->SetLowerBound(bound); }
        HRESULT WINAPI SetLowerBoundVector(double *bound, UINT cDimension) override { return owner_->set_bound_vec(true, bound, cDimension); }
        HRESULT WINAPI SetUpperBound(double bound) override { return owner_->SetUpperBound(bound); }
        HRESULT WINAPI SetUpperBoundVector(double *bound, UINT cDimension) override { return owner_->set_bound_vec(false, bound, cDimension); }
        HRESULT WINAPI SetRoundingMode(int32_t mode) override { return owner_->SetRoundingMode(mode); }
        HRESULT WINAPI SetTag(tt::IUnknown *object, UINT id) override { return owner_->SetTag(object, id); }
        HRESULT WINAPI GetTag(tt::IUnknown **object, UINT *id) override { return owner_->GetTag(object, id); }
        HRESULT WINAPI SetVariableChangeHandler(tt::IUnknown *handler, LONG) override { return owner_->SetVariableChangeHandler(handler); }
        HRESULT WINAPI SetVariableIntegerChangeHandler(tt::IUnknown *handler, LONG) override { return owner_->SetVariableIntegerChangeHandler(handler); }
        HRESULT WINAPI SetVariableCurveChangeHandler(tt::IUnknown *) override { return S_OK; }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    Var2TearOff var2_;
    double value_;
    double prev_value_;
    double final_value_;
    double lower_bound_ = -std::numeric_limits<double>::max();
    double upper_bound_ =  std::numeric_limits<double>::max();
    std::vector<double> values_;
    std::vector<double> prev_values_;
    std::vector<double> final_values_;
    std::vector<double> lower_bounds_;
    std::vector<double> upper_bounds_;
    int32_t rounding_mode_ = 0; /* UI_ANIMATION_ROUNDING_NEAREST */
    ComBox *tag_box_ = nullptr;
    UINT tag_id_ = 0;
    bool has_tag_ = false;
    ComBox *cur_sb_box_ = nullptr;
    tt::IUnknown *change_handler_ = nullptr;
    tt::IUnknown *int_change_handler_ = nullptr;

    ~UIAnimationVariableImpl() { pthread_mutex_destroy(&mu_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<UIAnimationVariableImpl *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::SysvScopedLock l(g_uianim_live_mu);
            g_live_uianim_vars.erase(static_cast<const void *>(static_cast<IUIAnimationVariable_ *>(self)));
            g_live_uianim_vars.erase(static_cast<const void *>(static_cast<IUIAnimationVariable2_ *>(&self->var2_)));
        }
        tt::UnwindUndo retry(self, destroy, false, true);
        if (auto *b = self->tag_box_) { self->tag_box_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); b->unpin(); }
        if (auto *b = self->cur_sb_box_) { self->cur_sb_box_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); b->unpin(); }
        if (auto *h = self->change_handler_) { self->change_handler_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); guest_release(h); }
        if (auto *h = self->int_change_handler_) { self->int_change_handler_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); guest_release(h); }
        retry.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(UIAnimationVariableImpl *self) { destroy(self); }

    double clamp_idx_locked(double v, size_t idx) const
    {
        double lo = idx < lower_bounds_.size() ? lower_bounds_[idx] : lower_bound_;
        double hi = idx < upper_bounds_.size() ? upper_bounds_[idx] : upper_bound_;
        if (v < lo) v = lo;
        if (v > hi) v = hi;
        return v;
    }

    double clamp_locked(double v) const { return clamp_idx_locked(v, 0); }

    int32_t round_idx_locked(double v, size_t idx) const
    {
        double c = clamp_idx_locked(v, idx);
        if (rounding_mode_ == 1) c = std::floor(c);
        else if (rounding_mode_ == 2) c = std::ceil(c);
        else c = std::floor(c + 0.5);
        if (c > (double)INT32_MAX) return INT32_MAX;
        if (c < (double)INT32_MIN) return INT32_MIN;
        return (int32_t)c;
    }

    int32_t round_locked(double v) const { return round_idx_locked(v, 0); }

    HRESULT get_vec_dbl(int which, double *out, UINT cDimension)
    {
        size_t bytes = 0;
        if (!cDimension || !out || !tt::checked_mul((size_t)cDimension, sizeof(double), &bytes) || !tt_mem_writable(out, bytes))
            return E_INVALIDARG;
        std::vector<double> tmp;
        pthread_mutex_lock(&mu_);
        if (cDimension != (UINT)values_.size()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        const std::vector<double> &src = (which == 0) ? values_ : (which == 1 ? final_values_ : prev_values_);
        if (!tt::try_vec_grow(tmp, src.size())) { pthread_mutex_unlock(&mu_); return E_OUTOFMEMORY; }
        tmp.resize(src.size());
        for (size_t i = 0; i < src.size(); i++) tmp[i] = clamp_idx_locked(src[i], i);
        pthread_mutex_unlock(&mu_);
        return tt_probe_poke_copy(out, tmp.data(), bytes) ? S_OK : E_POINTER;
    }

    HRESULT get_vec_int(int which, int32_t *out, UINT cDimension)
    {
        size_t bytes = 0;
        if (!cDimension || !out || !tt::checked_mul((size_t)cDimension, sizeof(int32_t), &bytes) || !tt_mem_writable(out, bytes))
            return E_INVALIDARG;
        std::vector<int32_t> tmp;
        pthread_mutex_lock(&mu_);
        if (cDimension != (UINT)values_.size()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        const std::vector<double> &src = (which == 0) ? values_ : (which == 1 ? final_values_ : prev_values_);
        if (!tt::try_vec_grow(tmp, src.size())) { pthread_mutex_unlock(&mu_); return E_OUTOFMEMORY; }
        tmp.resize(src.size());
        for (size_t i = 0; i < src.size(); i++) tmp[i] = round_idx_locked(src[i], i);
        pthread_mutex_unlock(&mu_);
        return tt_probe_poke_copy(out, tmp.data(), bytes) ? S_OK : E_POINTER;
    }

    HRESULT set_bound_vec(bool is_lower, const double *bound, UINT cDimension)
    {
        if (!cDimension || !bound) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        size_t dim = values_.size();
        pthread_mutex_unlock(&mu_);
        if ((size_t)cDimension != dim) return E_INVALIDARG;
        size_t bytes = 0;
        if (!tt::checked_mul(dim, sizeof(double), &bytes) || !tt_mem_readable(bound, bytes))
            return E_INVALIDARG;
        std::vector<double> copy;
        if (!tt::try_vec_grow(copy, dim)) return E_OUTOFMEMORY;
        copy.resize(dim);
        if (!tt_probe_peek_copy(copy.data(), bound, bytes)) return E_INVALIDARG;
        for (double d : copy) if (std::isnan(d)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (is_lower) { lower_bounds_ = std::move(copy); lower_bound_ = lower_bounds_[0]; }
        else { upper_bounds_ = std::move(copy); upper_bound_ = upper_bounds_[0]; }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }

public:
    explicit UIAnimationVariableImpl(double init)
        : var2_(this), value_(init), prev_value_(init), final_value_(init),
          values_(1, init), prev_values_(1, init), final_values_(1, init),
          lower_bounds_(1, -std::numeric_limits<double>::max()),
          upper_bounds_(1,  std::numeric_limits<double>::max())
    {
    }

    UIAnimationVariableImpl(const double *init, UINT dim)
        : var2_(this), value_(init[0]), prev_value_(init[0]), final_value_(init[0]),
          values_(init, init + dim), prev_values_(init, init + dim), final_values_(init, init + dim),
          lower_bounds_(dim, -std::numeric_limits<double>::max()),
          upper_bounds_(dim,  std::numeric_limits<double>::max())
    {
    }

    bool publish()
    {
        pthread_mutex_lock(&g_uianim_live_mu);
        if (!uianim_probe_two_inserts(g_live_uianim_vars)) {
            pthread_mutex_unlock(&g_uianim_live_mu);
            return false;
        }
        g_live_uianim_vars[static_cast<const void *>(static_cast<IUIAnimationVariable_ *>(this))] = this;
        g_live_uianim_vars[static_cast<const void *>(static_cast<IUIAnimationVariable2_ *>(&var2_))] = this;
        pthread_mutex_unlock(&g_uianim_live_mu);
        return true;
    }

    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IUIAnimationVariable_) {
            return p2_addref_poke(ppv, static_cast<IUIAnimationVariable_ *>(this), this);
        }
        if (id == IID_IUIAnimationVariable2_) {
            return p2_addref_poke(ppv, static_cast<IUIAnimationVariable2_ *>(&var2_), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }

    HRESULT WINAPI GetValue(double *value) override
    {
        if (!tt_probe_write_obj(value)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        double v = clamp_locked(value_);
        pthread_mutex_unlock(&mu_);
        *value = v;
        return S_OK;
    }
    HRESULT WINAPI GetFinalValue(double *finalValue) override
    {
        if (!tt_probe_write_obj(finalValue)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        double v = clamp_locked(final_value_);
        pthread_mutex_unlock(&mu_);
        *finalValue = v;
        return S_OK;
    }
    HRESULT WINAPI GetPreviousValue(double *previousValue) override
    {
        if (!tt_probe_write_obj(previousValue)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        double v = clamp_locked(prev_value_);
        pthread_mutex_unlock(&mu_);
        *previousValue = v;
        return S_OK;
    }
    HRESULT WINAPI GetIntegerValue(int32_t *value) override
    {
        if (!tt_probe_write_obj(value)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        int32_t v = round_locked(value_);
        pthread_mutex_unlock(&mu_);
        *value = v;
        return S_OK;
    }
    HRESULT WINAPI GetFinalIntegerValue(int32_t *finalValue) override
    {
        if (!tt_probe_write_obj(finalValue)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        int32_t v = round_locked(final_value_);
        pthread_mutex_unlock(&mu_);
        *finalValue = v;
        return S_OK;
    }
    HRESULT WINAPI GetPreviousIntegerValue(int32_t *previousValue) override
    {
        if (!tt_probe_write_obj(previousValue)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        int32_t v = round_locked(prev_value_);
        pthread_mutex_unlock(&mu_);
        *previousValue = v;
        return S_OK;
    }
    HRESULT WINAPI GetCurrentStoryboard(IUIAnimationStoryboard_ **storyboard) override
    {
        if (!tt_probe_out_ptr((void **)storyboard)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        ComBox *b = cur_sb_box_;
        if (b) b->pin();
        pthread_mutex_unlock(&mu_);
        ComBoxPin pin(b);
        if (b && b->ptr)
            return p2_addref_poke(storyboard, static_cast<IUIAnimationStoryboard_ *>(b->ptr), b->ptr);
        return S_OK;
    }
    HRESULT WINAPI SetLowerBound(double bound) override
    {
        if (std::isnan(bound)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        lower_bound_ = bound;
        if (!lower_bounds_.empty()) lower_bounds_[0] = bound;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetUpperBound(double bound) override
    {
        if (std::isnan(bound)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        upper_bound_ = bound;
        if (!upper_bounds_.empty()) upper_bounds_[0] = bound;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetRoundingMode(int32_t mode) override
    {
        if (mode < 0 || mode > 2) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        rounding_mode_ = mode;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetTag(tt::IUnknown *object, UINT id) override
    {
        tt::SelfPin<tt::IUnknown> self_pin(this);
        ComBox *nb = nullptr;
        if (object) {
            if (!guest_com_ok(object, 3)) return E_POINTER;
            guest_addref(object);
            nb = new (std::nothrow) ComBox(object);
            if (!nb) { guest_release(object); return E_OUTOFMEMORY; }
        }
        pthread_mutex_lock(&mu_);
        ComBox *old = tag_box_;
        tag_box_ = nb;
        tag_id_ = id;
        has_tag_ = true;
        pthread_mutex_unlock(&mu_);
        if (old) old->unpin();
        return S_OK;
    }
    HRESULT WINAPI GetTag(tt::IUnknown **object, UINT *id) override
    {
        if (object && !tt_probe_out_ptr((void **)object)) return E_POINTER;
        if (id && !tt_probe_write_obj(id)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        if (!has_tag_) {
            pthread_mutex_unlock(&mu_);
            return UI_E_VALUE_NOT_SET_;
        }
        ComBox *b = tag_box_;
        if (b && object) b->pin();
        UINT tid = tag_id_;
        pthread_mutex_unlock(&mu_);
        if (object) {
            ComBoxPin pin(b);
            if (b && b->ptr && guest_com_ok(b->ptr, 3)) {
                guest_addref(b->ptr);
                if (id && !p2_poke(id, tid)) { guest_release(b->ptr); return E_POINTER; }
                if (!p2_poke(object, b->ptr)) { guest_release(b->ptr); return E_POINTER; }
                return S_OK;
            }
        }
        if (id && !p2_poke(id, tid)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetVariableChangeHandler(tt::IUnknown *handler) override
    {
        return replace_com_slot(this, &mu_, &change_handler_, handler, 3);
    }
    HRESULT WINAPI SetVariableIntegerChangeHandler(tt::IUnknown *handler) override
    {
        return replace_com_slot(this, &mu_, &int_change_handler_, handler, 3);
    }

    bool matches_tag(tt::IUnknown *object, UINT32 id)
    {
        pthread_mutex_lock(&mu_);
        tt::IUnknown *cur = tag_box_ ? tag_box_->ptr : nullptr;
        bool m = has_tag_ && cur == object && tag_id_ == id;
        pthread_mutex_unlock(&mu_);
        return m;
    }

    bool apply_step(double new_val, double new_final, IUIAnimationStoryboard_ *sb)
    {
        ComBox *nb = nullptr;
        if (sb) {
            sb->AddRef();
            nb = new (std::nothrow) ComBox(sb);
            if (!nb) sb->Release();
        }
        pthread_mutex_lock(&mu_);
        double old_v = clamp_locked(value_);
        prev_value_ = value_;
        value_ = clamp_locked(new_val);
        final_value_ = clamp_locked(new_final);
        if (!values_.empty()) {
            prev_values_[0] = prev_value_;
            values_[0] = value_;
            final_values_[0] = final_value_;
        }
        ComBox *old_sb = cur_sb_box_;
        cur_sb_box_ = nb;
        bool changed = (value_ != old_v);
        pthread_mutex_unlock(&mu_);
        if (old_sb) old_sb->unpin();
        return changed;
    }

    void clear_storyboard(IUIAnimationStoryboard_ *sb)
    {
        pthread_mutex_lock(&mu_);
        ComBox *old = nullptr;
        if (cur_sb_box_ && cur_sb_box_->ptr == static_cast<tt::IUnknown *>(sb)) {
            old = cur_sb_box_;
            cur_sb_box_ = nullptr;
        }
        pthread_mutex_unlock(&mu_);
        if (old) old->unpin();
    }

    void addref_internal() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }

    double current_raw()
    {
        pthread_mutex_lock(&mu_);
        double v = value_;
        pthread_mutex_unlock(&mu_);
        return v;
    }

    LONG ref_count() const { return __atomic_load_n(&refs_, __ATOMIC_ACQUIRE); }
    bool has_tag()
    {
        pthread_mutex_lock(&mu_);
        bool t = has_tag_;
        pthread_mutex_unlock(&mu_);
        return t;
    }
};

class UIAnimationStoryboardImpl final : public IUIAnimationStoryboard_ {
    struct Entry {
        UIAnimationVariableImpl *var;
        UIAnimationTransitionImpl *trans;
        double start_offset;
        double start_val;
    };

    struct Sb2TearOff final : public IUIAnimationStoryboard2_ {
        UIAnimationStoryboardImpl *owner_;
        explicit Sb2TearOff(UIAnimationStoryboardImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI AddTransition(IUIAnimationVariable2_ *variable, IUIAnimationTransition2_ *transition) override
        {
            return owner_->add_transition_at(variable, transition, 0.0);
        }
        HRESULT WINAPI AddKeyframeAtOffset(UI_ANIMATION_KEYFRAME_ existingKeyframe, double offset, UI_ANIMATION_KEYFRAME_ *keyframe) override
        {
            return owner_->AddKeyframeAtOffset(existingKeyframe, offset, keyframe);
        }
        HRESULT WINAPI AddKeyframeAfterTransition(IUIAnimationTransition2_ *transition, UI_ANIMATION_KEYFRAME_ *keyframe) override
        {
            if (!tt_probe_write_obj(keyframe)) return E_POINTER;
            if (!guest_com_ok(transition, 10)) return E_POINTER;
            tt::SelfPin<tt::IUnknown> self_pin(owner_);
            double dur = 0.0;
            { tt::AppCall app; transition->GetDuration(&dur); }
            if (!std::isfinite(dur) || dur < 0.0) dur = 0.0;
            pthread_mutex_lock(&owner_->mu_);
            if (!tt::try_vec_grow(owner_->keyframe_offsets_, owner_->keyframe_offsets_.size() + 1)) {
                pthread_mutex_unlock(&owner_->mu_);
                return E_OUTOFMEMORY;
            }
            owner_->keyframe_offsets_.push_back(dur);
            UI_ANIMATION_KEYFRAME_ kf = (UI_ANIMATION_KEYFRAME_)(intptr_t)owner_->keyframe_offsets_.size();
            pthread_mutex_unlock(&owner_->mu_);
            return p2_poke(keyframe, kf) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI AddTransitionAtKeyframe(IUIAnimationVariable2_ *variable, IUIAnimationTransition2_ *transition, UI_ANIMATION_KEYFRAME_ startKeyframe) override
        {
            pthread_mutex_lock(&owner_->mu_);
            double off = owner_->keyframe_time_locked(startKeyframe);
            pthread_mutex_unlock(&owner_->mu_);
            return owner_->add_transition_at(variable, transition, off);
        }
        HRESULT WINAPI AddTransitionBetweenKeyframes(IUIAnimationVariable2_ *variable, IUIAnimationTransition2_ *transition, UI_ANIMATION_KEYFRAME_ startKeyframe, UI_ANIMATION_KEYFRAME_) override
        {
            return AddTransitionAtKeyframe(variable, transition, startKeyframe);
        }
        HRESULT WINAPI RepeatBetweenKeyframes(UI_ANIMATION_KEYFRAME_, UI_ANIMATION_KEYFRAME_, double cRepetition, int32_t, tt::IUnknown *, uintptr_t, LONG) override
        {
            if (std::isnan(cRepetition)) return E_INVALIDARG;
            return S_OK;
        }
        HRESULT WINAPI HoldVariable(IUIAnimationVariable2_ *variable) override { return guest_com_ok(variable, 3) ? S_OK : E_POINTER; }
        HRESULT WINAPI SetLongestAcceptableDelay(double delay) override { return owner_->SetLongestAcceptableDelay(delay); }
        HRESULT WINAPI SetSkipDuration(double secondsDuration) override
        {
            if (!std::isfinite(secondsDuration) || secondsDuration < 0.0) return E_INVALIDARG;
            pthread_mutex_lock(&owner_->mu_);
            owner_->skip_duration_ = secondsDuration;
            pthread_mutex_unlock(&owner_->mu_);
            return S_OK;
        }
        HRESULT WINAPI Schedule(double timeNow, int32_t *schedulingResult) override { return owner_->Schedule(timeNow, schedulingResult); }
        HRESULT WINAPI Conclude() override { return owner_->Conclude(); }
        HRESULT WINAPI Finish(double completionDeadline) override { return owner_->Finish(completionDeadline); }
        HRESULT WINAPI Abandon() override { return owner_->Abandon(); }
        HRESULT WINAPI SetTag(tt::IUnknown *object, UINT id) override { return owner_->SetTag(object, id); }
        HRESULT WINAPI GetTag(tt::IUnknown **object, UINT *id) override { return owner_->GetTag(object, id); }
        HRESULT WINAPI GetStatus(int32_t *status) override { return owner_->GetStatus(status); }
        HRESULT WINAPI GetElapsedTime(double *elapsedTime) override { return owner_->GetElapsedTime(elapsedTime); }
        HRESULT WINAPI SetStoryboardEventHandler(tt::IUnknown *handler, LONG, LONG) override { return owner_->SetStoryboardEventHandler(handler); }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    Sb2TearOff sb2_;
    std::vector<Entry> entries_;
    std::vector<double> keyframe_offsets_;
    int32_t status_ = 0; /* 0=BUILDING, 1=SCHEDULED, 2=CANCELLED, 3=PLAYING, 4=TRUNCATED, 5=FINISHED, 6=READY */
    double start_time_ = 0.0;
    double elapsed_time_ = 0.0;
    double longest_delay_ = 0.0;
    double skip_duration_ = 0.0;
    ComBox *tag_box_ = nullptr;
    UINT tag_id_ = 0;
    bool has_tag_ = false;
    tt::IUnknown *event_handler_ = nullptr;

    ~UIAnimationStoryboardImpl() { pthread_mutex_destroy(&mu_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<UIAnimationStoryboardImpl *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        while (!self->entries_.empty()) {
            auto &e = self->entries_.back();
            if (auto *v = e.var) { e.var = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); v->Release(); }
            if (auto *tr = e.trans) { e.trans = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tr->Release(); }
            self->entries_.pop_back();
        }
        if (auto *b = self->tag_box_) { self->tag_box_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); b->unpin(); }
        if (auto *h = self->event_handler_) { self->event_handler_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); guest_release(h); }
        retry.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(UIAnimationStoryboardImpl *self) { destroy(self); }

    double keyframe_time_locked(UI_ANIMATION_KEYFRAME_ kf) const
    {
        intptr_t idx = (intptr_t)kf;
        if (idx == -1) return 0.0; /* UI_ANIMATION_KEYFRAME_STORYBOARD_START */
        if (idx >= 1 && (size_t)idx <= keyframe_offsets_.size()) return keyframe_offsets_[(size_t)idx - 1];
        return 0.0;
    }

public:
    UIAnimationStoryboardImpl() : sb2_(this) {}

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IUIAnimationStoryboard_) {
            return p2_addref_poke(ppv, static_cast<IUIAnimationStoryboard_ *>(this), this);
        }
        if (id == IID_IUIAnimationStoryboard2_) {
            return p2_addref_poke(ppv, static_cast<IUIAnimationStoryboard2_ *>(&sb2_), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }

    static UIAnimationVariableImpl *try_acquire_uianim_var(const void *p)
    {
        if (!p) return nullptr;
        pthread_mutex_lock(&g_uianim_live_mu);
        UIAnimationVariableImpl *out = nullptr;
        auto it = g_live_uianim_vars.find(p);
        if (it != g_live_uianim_vars.end() && it->second->try_addref()) out = it->second;
        pthread_mutex_unlock(&g_uianim_live_mu);
        return out;
    }
    static UIAnimationTransitionImpl *try_acquire_uianim_trans(const void *p)
    {
        if (!p) return nullptr;
        pthread_mutex_lock(&g_uianim_live_mu);
        UIAnimationTransitionImpl *out = nullptr;
        auto it = g_live_uianim_trans.find(p);
        if (it != g_live_uianim_trans.end() && it->second->try_addref()) out = it->second;
        pthread_mutex_unlock(&g_uianim_live_mu);
        return out;
    }

    HRESULT add_transition_at(tt::IUnknown *variable, tt::IUnknown *transition, double offset)
    {
        if (!guest_com_ok(variable, 3) || !guest_com_ok(transition, 3)) return E_POINTER;
        UIAnimationVariableImpl *v = try_acquire_uianim_var(variable);
        if (!v) return E_INVALIDARG;
        UIAnimationTransitionImpl *t = try_acquire_uianim_trans(transition);
        if (!t) {
            v->Release();
            return E_INVALIDARG;
        }
        double cur_v = v->current_raw();
        pthread_mutex_lock(&mu_);
        if (status_ != 0) {
            pthread_mutex_unlock(&mu_);
            v->Release();
            t->Release();
            return UI_E_OBJECT_SEALED_;
        }
        if (!tt::try_vec_grow(entries_, entries_.size() + 1u)) {
            pthread_mutex_unlock(&mu_);
            v->Release();
            t->Release();
            return E_OUTOFMEMORY;
        }
        entries_.push_back({ v, t, (!std::isfinite(offset) || offset < 0.0) ? 0.0 : offset, cur_v });
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }

    HRESULT WINAPI AddTransition(IUIAnimationVariable_ *variable, IUIAnimationTransition_ *transition) override
    {
        return add_transition_at(variable, transition, 0.0);
    }
    HRESULT WINAPI AddKeyframeAtOffset(UI_ANIMATION_KEYFRAME_ existingKeyframe, double offset, UI_ANIMATION_KEYFRAME_ *keyframe) override
    {
        if (!tt_probe_write_obj(keyframe)) return E_POINTER;
        if (std::isnan(offset) || std::isinf(offset)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        double base = keyframe_time_locked(existingKeyframe);
        double t = base + offset;
        if (!std::isfinite(t) || t < 0.0) t = 0.0;
        if (!tt::try_vec_grow(keyframe_offsets_, keyframe_offsets_.size() + 1)) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        keyframe_offsets_.push_back(t);
        UI_ANIMATION_KEYFRAME_ kf = (UI_ANIMATION_KEYFRAME_)(intptr_t)keyframe_offsets_.size();
        pthread_mutex_unlock(&mu_);
        *keyframe = kf;
        return S_OK;
    }
    HRESULT WINAPI AddKeyframeAfterTransition(IUIAnimationTransition_ *transition, UI_ANIMATION_KEYFRAME_ *keyframe) override
    {
        if (!tt_probe_write_obj(keyframe)) return E_POINTER;
        if (!guest_com_ok(transition, 7)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        double dur = 0.0;
        { tt::AppCall app; transition->GetDuration(&dur); }
        if (!std::isfinite(dur) || dur < 0.0) dur = 0.0;
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(keyframe_offsets_, keyframe_offsets_.size() + 1)) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        keyframe_offsets_.push_back(dur);
        UI_ANIMATION_KEYFRAME_ kf = (UI_ANIMATION_KEYFRAME_)(intptr_t)keyframe_offsets_.size();
        pthread_mutex_unlock(&mu_);
        return p2_poke(keyframe, kf) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI AddTransitionAtKeyframe(IUIAnimationVariable_ *variable, IUIAnimationTransition_ *transition, UI_ANIMATION_KEYFRAME_ startKeyframe) override
    {
        pthread_mutex_lock(&mu_);
        double off = keyframe_time_locked(startKeyframe);
        pthread_mutex_unlock(&mu_);
        return add_transition_at(variable, transition, off);
    }
    HRESULT WINAPI AddTransitionBetweenKeyframes(IUIAnimationVariable_ *variable, IUIAnimationTransition_ *transition, UI_ANIMATION_KEYFRAME_ startKeyframe, UI_ANIMATION_KEYFRAME_) override
    {
        return AddTransitionAtKeyframe(variable, transition, startKeyframe);
    }
    HRESULT WINAPI RepeatBetweenKeyframes(UI_ANIMATION_KEYFRAME_, UI_ANIMATION_KEYFRAME_, int32_t) override { return S_OK; }
    HRESULT WINAPI HoldVariable(IUIAnimationVariable_ *variable) override { return guest_com_ok(variable, 3) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetLongestAcceptableDelay(double delay) override
    {
        if (std::isnan(delay)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        longest_delay_ = delay;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Schedule(double timeNow, int32_t *schedulingResult) override
    {
        if (schedulingResult && !tt_probe_write_obj(schedulingResult)) return E_POINTER;
        if (std::isnan(timeNow) || std::isinf(timeNow)) return E_INVALIDARG;
        std::vector<Entry> snap;
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(snap, entries_.size())) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        start_time_ = timeNow;
        elapsed_time_ = 0.0;
        status_ = 3; /* UI_ANIMATION_STORYBOARD_PLAYING */
        snap.assign(entries_.begin(), entries_.end());
        for (auto &e : snap) {
            e.var->addref_internal();
            e.trans->addref_internal();
        }
        pthread_mutex_unlock(&mu_);

        for (auto &e : snap) {
            double start_v = e.var->current_raw();
            double dur = 0.0, fin = start_v;
            double v0 = e.trans->eval_at(-e.start_offset, start_v, &dur, &fin);
            e.var->apply_step(v0, fin, this);
            e.var->Release();
            e.trans->Release();
        }
        if (schedulingResult) *schedulingResult = 3; /* UI_ANIMATION_SCHEDULING_SUCCEEDED */
        return S_OK;
    }
    HRESULT WINAPI Conclude() override
    {
        pthread_mutex_lock(&mu_);
        if (status_ == 3 || status_ == 1) status_ = 5; /* FINISHED */
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Finish(double) override
    {
        std::vector<Entry> snap;
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(snap, entries_.size())) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        status_ = 5; /* FINISHED */
        snap.assign(entries_.begin(), entries_.end());
        for (auto &e : snap) {
            e.var->addref_internal();
            e.trans->addref_internal();
        }
        pthread_mutex_unlock(&mu_);
        for (auto &e : snap) {
            double dur = 0.0, fin = e.start_val;
            e.trans->eval_at(1e9, e.start_val, &dur, &fin);
            e.var->apply_step(fin, fin, nullptr);
            e.var->Release();
            e.trans->Release();
        }
        return S_OK;
    }
    HRESULT WINAPI Abandon() override
    {
        std::vector<UIAnimationVariableImpl *> vars;
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(vars, entries_.size())) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        status_ = 2; /* CANCELLED */
        for (auto &e : entries_) {
            e.var->addref_internal();
            vars.push_back(e.var);
        }
        pthread_mutex_unlock(&mu_);
        for (auto *v : vars) {
            v->clear_storyboard(this);
            v->Release();
        }
        return S_OK;
    }
    HRESULT WINAPI SetTag(tt::IUnknown *object, UINT id) override
    {
        tt::SelfPin<tt::IUnknown> self_pin(this);
        ComBox *nb = nullptr;
        if (object) {
            if (!guest_com_ok(object, 3)) return E_POINTER;
            guest_addref(object);
            nb = new (std::nothrow) ComBox(object);
            if (!nb) { guest_release(object); return E_OUTOFMEMORY; }
        }
        pthread_mutex_lock(&mu_);
        ComBox *old = tag_box_;
        tag_box_ = nb;
        tag_id_ = id;
        has_tag_ = true;
        pthread_mutex_unlock(&mu_);
        if (old) old->unpin();
        return S_OK;
    }
    HRESULT WINAPI GetTag(tt::IUnknown **object, UINT *id) override
    {
        if (object && !tt_probe_out_ptr((void **)object)) return E_POINTER;
        if (id && !tt_probe_write_obj(id)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        if (!has_tag_) {
            pthread_mutex_unlock(&mu_);
            return UI_E_VALUE_NOT_SET_;
        }
        ComBox *b = tag_box_;
        if (b && object) b->pin();
        UINT tid = tag_id_;
        pthread_mutex_unlock(&mu_);
        if (object) {
            ComBoxPin pin(b);
            if (b && b->ptr && guest_com_ok(b->ptr, 3)) {
                guest_addref(b->ptr);
                if (id && !p2_poke(id, tid)) { guest_release(b->ptr); return E_POINTER; }
                if (!p2_poke(object, b->ptr)) { guest_release(b->ptr); return E_POINTER; }
                return S_OK;
            }
        }
        if (id && !p2_poke(id, tid)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetStatus(int32_t *status) override
    {
        if (!tt_probe_write_obj(status)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        int32_t st = status_;
        pthread_mutex_unlock(&mu_);
        *status = st;
        return S_OK;
    }
    HRESULT WINAPI GetElapsedTime(double *elapsedTime) override
    {
        if (!tt_probe_write_obj(elapsedTime)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        double et = elapsed_time_;
        pthread_mutex_unlock(&mu_);
        *elapsedTime = et;
        return S_OK;
    }
    HRESULT WINAPI SetStoryboardEventHandler(tt::IUnknown *handler) override
    {
        return replace_com_slot(this, &mu_, &event_handler_, handler, 3);
    }

    bool matches_tag(tt::IUnknown *object, UINT32 id)
    {
        pthread_mutex_lock(&mu_);
        tt::IUnknown *cur = tag_box_ ? tag_box_->ptr : nullptr;
        bool m = has_tag_ && cur == object && tag_id_ == id;
        pthread_mutex_unlock(&mu_);
        return m;
    }

    bool is_active()
    {
        pthread_mutex_lock(&mu_);
        bool a = (status_ == 1 || status_ == 3);
        pthread_mutex_unlock(&mu_);
        return a;
    }

    bool is_terminal()
    {
        pthread_mutex_lock(&mu_);
        bool t = (status_ == 2 || status_ == 5 || status_ == 6);
        pthread_mutex_unlock(&mu_);
        return t;
    }

    bool has_tag()
    {
        pthread_mutex_lock(&mu_);
        bool t = has_tag_;
        pthread_mutex_unlock(&mu_);
        return t;
    }

    void addref_internal() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    LONG ref_count() const { return __atomic_load_n(&refs_, __ATOMIC_ACQUIRE); }

    bool update_at(double timeNow)
    {
        std::vector<Entry> snap;
        double st = 0.0;
        pthread_mutex_lock(&mu_);
        if (status_ != 3 && status_ != 1) {
            pthread_mutex_unlock(&mu_);
            return false;
        }
        st = start_time_;
        double el = timeNow - st;
        if (el < 0.0) el = 0.0;
        elapsed_time_ = el;
        snap = entries_;
        for (auto &e : snap) {
            e.var->addref_internal();
            e.trans->addref_internal();
        }
        pthread_mutex_unlock(&mu_);

        bool any_changed = false;
        bool all_done = true;
        for (auto &e : snap) {
            double local_t = (timeNow - st) - e.start_offset;
            double dur = 0.0, fin = e.start_val;
            double v = e.trans->eval_at(local_t, e.start_val, &dur, &fin);
            bool done = (local_t >= dur);
            if (!done) all_done = false;
            if (e.var->apply_step(v, fin, done ? nullptr : this)) any_changed = true;
            e.var->Release();
            e.trans->Release();
        }
        if (all_done) {
            pthread_mutex_lock(&mu_);
            if (status_ == 3 || status_ == 1) status_ = 6; /* READY */
            pthread_mutex_unlock(&mu_);
        }
        return any_changed;
    }
};

class UIAnimationManagerImpl final : public IUIAnimationManager_ {
    struct Mgr2TearOff final : public IUIAnimationManager2_ {
        UIAnimationManagerImpl *owner_;
        explicit Mgr2TearOff(UIAnimationManagerImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI CreateAnimationVectorVariable(double *init, UINT dim, IUIAnimationVariable2_ **var) override
        {
            if (!tt_probe_out_ptr((void **)var)) return E_POINTER;
            size_t bytes = 0;
            if (!dim || !init || !tt::checked_mul((size_t)dim, sizeof(double), &bytes) || !tt_mem_readable(init, bytes))
                return E_INVALIDARG;
            std::vector<double> copy;
            if (!tt::try_vec_grow(copy, (size_t)dim)) return E_OUTOFMEMORY;
            copy.resize(dim);
            if (!tt_probe_peek_copy(copy.data(), init, bytes)) return E_INVALIDARG;
            for (double d : copy) {
                if (!std::isfinite(d)) return E_INVALIDARG;
            }
            size_t var_bytes = 0;
            if (!tt::checked_mul(bytes, (size_t)5, &var_bytes) ||
                !tt::checked_add(var_bytes, sizeof(UIAnimationVariableImpl) + 256u, &var_bytes))
                return E_OUTOFMEMORY;
            owner_->prune_dead();
            pthread_mutex_lock(&owner_->mu_);
            if (owner_->shutdown_) { pthread_mutex_unlock(&owner_->mu_); return UI_E_SHUTDOWN_CALLED_; }
            if (!tt::try_vec_grow(owner_->vars_, owner_->vars_.size() + 1) || !tt::try_alloc_probe(var_bytes)) {
                pthread_mutex_unlock(&owner_->mu_);
                return E_OUTOFMEMORY;
            }
            auto *v = new (std::nothrow) UIAnimationVariableImpl(copy.data(), dim);
            if (!v) { pthread_mutex_unlock(&owner_->mu_); return E_OUTOFMEMORY; }
            if (!v->publish()) { pthread_mutex_unlock(&owner_->mu_); v->Release(); return E_OUTOFMEMORY; }
            v->addref_internal(); /* internal table ref */
            owner_->vars_.push_back(v);
            pthread_mutex_unlock(&owner_->mu_);
            HRESULT hr = v->QueryInterface(IID_IUIAnimationVariable2_, (void **)var);
            v->Release();
            return hr;
        }
        HRESULT WINAPI CreateAnimationVariable(double init, IUIAnimationVariable2_ **var) override
        {
            if (!tt_probe_out_ptr((void **)var)) return E_POINTER;
            IUIAnimationVariable_ *v = nullptr;
            HRESULT hr = owner_->CreateAnimationVariable(init, &v);
            if (hr != S_OK) return hr;
            hr = v->QueryInterface(IID_IUIAnimationVariable2_, (void **)var);
            v->Release();
            return hr;
        }
        HRESULT WINAPI ScheduleTransition(IUIAnimationVariable2_ *v, IUIAnimationTransition2_ *t, double now) override
        {
            if (!v || !t) return E_POINTER;
            IUIAnimationStoryboard_ *sb_raw = nullptr;
            HRESULT hr = owner_->CreateStoryboard(&sb_raw);
            if (hr != S_OK) return hr;
            auto *sb = static_cast<UIAnimationStoryboardImpl *>(sb_raw);
            hr = sb->add_transition_at(v, t, 0.0);
            if (hr == S_OK) {
                int32_t res = 0;
                hr = sb->Schedule(now, &res);
            }
            sb->Release();
            return hr;
        }
        HRESULT WINAPI CreateStoryboard(IUIAnimationStoryboard2_ **sb) override
        {
            if (!tt_probe_out_ptr((void **)sb)) return E_POINTER;
            IUIAnimationStoryboard_ *s = nullptr;
            HRESULT hr = owner_->CreateStoryboard(&s);
            if (hr != S_OK) return hr;
            hr = s->QueryInterface(IID_IUIAnimationStoryboard2_, (void **)sb);
            s->Release();
            return hr;
        }
        HRESULT WINAPI FinishAllStoryboards(double d) override { return owner_->FinishAllStoryboards(d); }
        HRESULT WINAPI AbandonAllStoryboards() override { return owner_->AbandonAllStoryboards(); }
        HRESULT WINAPI Update(double now, int32_t *res) override { return owner_->Update(now, res); }
        HRESULT WINAPI GetVariableFromTag(tt::IUnknown *o, UINT32 id, IUIAnimationVariable2_ **v) override
        {
            if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
            IUIAnimationVariable_ *iv = nullptr;
            HRESULT hr = owner_->GetVariableFromTag(o, id, &iv);
            if (hr != S_OK) return hr;
            hr = iv->QueryInterface(IID_IUIAnimationVariable2_, (void **)v);
            iv->Release();
            return hr;
        }
        HRESULT WINAPI GetStoryboardFromTag(tt::IUnknown *o, UINT id, IUIAnimationStoryboard2_ **sb) override
        {
            if (!tt_probe_out_ptr((void **)sb)) return E_POINTER;
            IUIAnimationStoryboard_ *isb = nullptr;
            HRESULT hr = owner_->GetStoryboardFromTag(o, id, &isb);
            if (hr != S_OK) return hr;
            hr = isb->QueryInterface(IID_IUIAnimationStoryboard2_, (void **)sb);
            isb->Release();
            return hr;
        }
        HRESULT WINAPI EstimateNextEventTime(double *seconds) override
        {
            if (!tt_probe_write_obj(seconds)) return E_POINTER;
            *seconds = -1.0; /* UI_ANIMATION_SECONDS_EVENTUALLY */
            return S_OK;
        }
        HRESULT WINAPI GetStatus(int32_t *st) override { return owner_->GetStatus(st); }
        HRESULT WINAPI SetAnimationMode(int32_t m) override { return owner_->SetAnimationMode(m); }
        HRESULT WINAPI Pause() override { return owner_->Pause(); }
        HRESULT WINAPI Resume() override { return owner_->Resume(); }
        HRESULT WINAPI SetManagerEventHandler(tt::IUnknown *h, LONG) override { return owner_->SetManagerEventHandler(h); }
        HRESULT WINAPI SetCancelPriorityComparison(tt::IUnknown *c) override { return owner_->SetCancelPriorityComparison(c); }
        HRESULT WINAPI SetTrimPriorityComparison(tt::IUnknown *c) override { return owner_->SetTrimPriorityComparison(c); }
        HRESULT WINAPI SetCompressPriorityComparison(tt::IUnknown *c) override { return owner_->SetCompressPriorityComparison(c); }
        HRESULT WINAPI SetConcludePriorityComparison(tt::IUnknown *c) override { return owner_->SetConcludePriorityComparison(c); }
        HRESULT WINAPI SetDefaultLongestAcceptableDelay(double d) override { return owner_->SetDefaultLongestAcceptableDelay(d); }
        HRESULT WINAPI Shutdown() override { return owner_->Shutdown(); }
    };

    void prune_dead()
    {
        std::vector<UIAnimationStoryboardImpl *> sdrop;
        std::vector<UIAnimationVariableImpl *> vdrop;
        pthread_mutex_lock(&mu_);
        if (storyboards_.size() >= next_sb_prune_) {
            size_t sw = 0;
            for (size_t i = 0; i < storyboards_.size(); i++) {
                auto *s = storyboards_[i];
                if (s->ref_count() == 1 && s->is_terminal() && !s->has_tag() &&
                    tt::try_vec_grow(sdrop, sdrop.size() + 1u)) {
                    sdrop.push_back(s);
                } else {
                    storyboards_[sw++] = s;
                }
            }
            storyboards_.resize(sw);
            next_sb_prune_ = std::max<size_t>(64u, sw <= SIZE_MAX / 2u ? sw * 2u : SIZE_MAX);
        }
        if (vars_.size() >= next_var_prune_) {
            size_t vw = 0;
            for (size_t i = 0; i < vars_.size(); i++) {
                auto *v = vars_[i];
                if (v->ref_count() == 1 && !v->has_tag() &&
                    tt::try_vec_grow(vdrop, vdrop.size() + 1u)) {
                    vdrop.push_back(v);
                } else {
                    vars_[vw++] = v;
                }
            }
            vars_.resize(vw);
            next_var_prune_ = std::max<size_t>(64u, vw <= SIZE_MAX / 2u ? vw * 2u : SIZE_MAX);
        }
        pthread_mutex_unlock(&mu_);
        for (auto *s : sdrop) s->Release();
        for (auto *v : vdrop) v->Release();
    }

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    Mgr2TearOff mgr2_;
    std::vector<UIAnimationVariableImpl *> vars_;
    std::vector<UIAnimationStoryboardImpl *> storyboards_;
    size_t next_var_prune_ = 64u;
    size_t next_sb_prune_ = 64u;
    int32_t mode_ = 1; /* UI_ANIMATION_MODE_SYSTEM_DEFAULT */
    bool paused_ = false;
    bool shutdown_ = false;
    double default_delay_ = 0.0;
    tt::IUnknown *handler_ = nullptr;
    tt::IUnknown *prio_cancel_ = nullptr;
    tt::IUnknown *prio_trim_ = nullptr;
    tt::IUnknown *prio_compress_ = nullptr;
    tt::IUnknown *prio_conclude_ = nullptr;

    ~UIAnimationManagerImpl()
    {
        Shutdown();
        pthread_mutex_destroy(&mu_);
    }

public:
    UIAnimationManagerImpl() : mgr2_(this) {}

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IUIAnimationManager_) {
            return p2_addref_poke(ppv, static_cast<IUIAnimationManager_ *>(this), this);
        }
        if (id == IID_IUIAnimationManager2_) {
            return p2_addref_poke(ppv, static_cast<IUIAnimationManager2_ *>(&mgr2_), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }

    HRESULT WINAPI CreateAnimationVariable(double initialValue, IUIAnimationVariable_ **variable) override
    {
        if (!tt_probe_out_ptr((void **)variable)) return E_POINTER;
        if (std::isnan(initialValue) || std::isinf(initialValue)) return E_INVALIDARG;
        prune_dead();
        pthread_mutex_lock(&mu_);
        if (shutdown_) { pthread_mutex_unlock(&mu_); return UI_E_SHUTDOWN_CALLED_; }
        if (!tt::try_vec_grow(vars_, vars_.size() + 1u)) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        UIAnimationVariableImpl *v = new (std::nothrow) UIAnimationVariableImpl(initialValue);
        if (!v) { pthread_mutex_unlock(&mu_); return E_OUTOFMEMORY; }
        if (!v->publish()) { pthread_mutex_unlock(&mu_); v->Release(); return E_OUTOFMEMORY; }
        v->addref_internal(); /* internal table ref */
        vars_.push_back(v);
        pthread_mutex_unlock(&mu_);
        return p2_publish_com(variable, v);
    }
    HRESULT WINAPI ScheduleTransition(IUIAnimationVariable_ *variable, IUIAnimationTransition_ *transition, double timeNow) override
    {
        if (!variable || !transition) return E_POINTER;
        IUIAnimationStoryboard_ *sb = nullptr;
        HRESULT hr = CreateStoryboard(&sb);
        if (hr != S_OK) return hr;
        hr = sb->AddTransition(variable, transition);
        if (hr == S_OK) {
            int32_t res = 0;
            hr = sb->Schedule(timeNow, &res);
        }
        sb->Release();
        return hr;
    }
    HRESULT WINAPI CreateStoryboard(IUIAnimationStoryboard_ **storyboard) override
    {
        if (!tt_probe_out_ptr((void **)storyboard)) return E_POINTER;
        prune_dead();
        pthread_mutex_lock(&mu_);
        if (shutdown_) { pthread_mutex_unlock(&mu_); return UI_E_SHUTDOWN_CALLED_; }
        if (!tt::try_vec_grow(storyboards_, storyboards_.size() + 1u)) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        UIAnimationStoryboardImpl *sb = new (std::nothrow) UIAnimationStoryboardImpl();
        if (!sb) { pthread_mutex_unlock(&mu_); return E_OUTOFMEMORY; }
        sb->addref_internal(); /* internal table ref */
        storyboards_.push_back(sb);
        pthread_mutex_unlock(&mu_);
        return p2_publish_com(storyboard, sb);
    }
    HRESULT WINAPI FinishAllStoryboards(double completionDeadline) override
    {
        std::vector<UIAnimationStoryboardImpl *> snap;
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(snap, storyboards_.size())) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        snap.assign(storyboards_.begin(), storyboards_.end());
        for (auto *s : snap) s->addref_internal();
        pthread_mutex_unlock(&mu_);
        for (auto *s : snap) {
            s->Finish(completionDeadline);
            s->Release();
        }
        return S_OK;
    }
    HRESULT WINAPI AbandonAllStoryboards() override
    {
        std::vector<UIAnimationStoryboardImpl *> snap;
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(snap, storyboards_.size())) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        snap.assign(storyboards_.begin(), storyboards_.end());
        for (auto *s : snap) s->addref_internal();
        pthread_mutex_unlock(&mu_);
        for (auto *s : snap) {
            s->Abandon();
            s->Release();
        }
        return S_OK;
    }
    HRESULT WINAPI Update(double timeNow, int32_t *updateResult) override
    {
        if (updateResult && !tt_probe_write_obj(updateResult)) return E_POINTER;
        if (std::isnan(timeNow) || std::isinf(timeNow)) return E_INVALIDARG;
        std::vector<UIAnimationStoryboardImpl *> snap;
        pthread_mutex_lock(&mu_);
        if (shutdown_) { pthread_mutex_unlock(&mu_); return UI_E_SHUTDOWN_CALLED_; }
        if (paused_ || mode_ == 0 /* DISABLED */) {
            pthread_mutex_unlock(&mu_);
            if (updateResult) *updateResult = 0; /* NOCHANGE */
            return S_OK;
        }
        if (!tt::try_vec_grow(snap, storyboards_.size())) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        snap.assign(storyboards_.begin(), storyboards_.end());
        for (auto *s : snap) s->addref_internal();
        pthread_mutex_unlock(&mu_);

        bool changed = false;
        for (auto *s : snap) {
            if (s->update_at(timeNow)) changed = true;
            s->Release();
        }
        prune_dead();
        if (updateResult) *updateResult = changed ? 1 : 0; /* VARIABLES_CHANGED : NOCHANGE */
        return S_OK;
    }
    HRESULT WINAPI GetVariableFromTag(tt::IUnknown *object, UINT32 id, IUIAnimationVariable_ **variable) override
    {
        if (!tt_probe_out_ptr((void **)variable)) return E_POINTER;
        std::vector<UIAnimationVariableImpl *> snap;
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(snap, vars_.size())) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        snap.assign(vars_.begin(), vars_.end());
        for (auto *v : snap) v->addref_internal();
        pthread_mutex_unlock(&mu_);
        IUIAnimationVariable_ *found = nullptr;
        for (auto *v : snap) {
            if (!found && v->matches_tag(object, id)) {
                v->AddRef();
                found = v;
            }
            v->Release();
        }
        if (!found) return E_FAIL;
        return p2_publish_com(variable, found);
    }
    HRESULT WINAPI GetStoryboardFromTag(tt::IUnknown *object, UINT32 id, IUIAnimationStoryboard_ **storyboard) override
    {
        if (!tt_probe_out_ptr((void **)storyboard)) return E_POINTER;
        std::vector<UIAnimationStoryboardImpl *> snap;
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(snap, storyboards_.size())) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        snap.assign(storyboards_.begin(), storyboards_.end());
        for (auto *s : snap) s->addref_internal();
        pthread_mutex_unlock(&mu_);
        IUIAnimationStoryboard_ *found = nullptr;
        for (auto *s : snap) {
            if (!found && s->matches_tag(object, id)) {
                s->AddRef();
                found = s;
            }
            s->Release();
        }
        if (!found) return E_FAIL;
        return p2_publish_com(storyboard, found);
    }
    HRESULT WINAPI GetStatus(int32_t *status) override
    {
        if (!tt_probe_write_obj(status)) return E_POINTER;
        std::vector<UIAnimationStoryboardImpl *> snap;
        pthread_mutex_lock(&mu_);
        snap = storyboards_;
        for (auto *s : snap) s->addref_internal();
        pthread_mutex_unlock(&mu_);
        bool busy = false;
        for (auto *s : snap) {
            if (s->is_active()) busy = true;
            s->Release();
        }
        *status = busy ? 1 : 0; /* BUSY : IDLE */
        return S_OK;
    }
    HRESULT WINAPI SetAnimationMode(int32_t mode) override
    {
        if (mode < 0 || mode > 2) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        mode_ = mode;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Pause() override
    {
        pthread_mutex_lock(&mu_);
        paused_ = true;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Resume() override
    {
        pthread_mutex_lock(&mu_);
        paused_ = false;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetManagerEventHandler(tt::IUnknown *handler) override
    {
        return replace_com_slot(this, &mu_, &handler_, handler, 3);
    }
    HRESULT WINAPI SetCancelPriorityComparison(tt::IUnknown *c) override
    {
        return replace_com_slot(this, &mu_, &prio_cancel_, c, 3);
    }
    HRESULT WINAPI SetTrimPriorityComparison(tt::IUnknown *c) override
    {
        return replace_com_slot(this, &mu_, &prio_trim_, c, 3);
    }
    HRESULT WINAPI SetCompressPriorityComparison(tt::IUnknown *c) override
    {
        return replace_com_slot(this, &mu_, &prio_compress_, c, 3);
    }
    HRESULT WINAPI SetConcludePriorityComparison(tt::IUnknown *c) override
    {
        return replace_com_slot(this, &mu_, &prio_conclude_, c, 3);
    }
    HRESULT WINAPI SetDefaultLongestAcceptableDelay(double delay) override
    {
        if (std::isnan(delay)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        default_delay_ = delay;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Shutdown() override
    {
        std::vector<UIAnimationVariableImpl *> vdrop;
        std::vector<UIAnimationStoryboardImpl *> sdrop;
        tt::IUnknown *d0, *d1, *d2, *d3, *d4;
        pthread_mutex_lock(&mu_);
        shutdown_ = true;
        vdrop.swap(vars_);
        sdrop.swap(storyboards_);
        next_var_prune_ = 64u;
        next_sb_prune_ = 64u;
        d0 = handler_; handler_ = nullptr;
        d1 = prio_cancel_; prio_cancel_ = nullptr;
        d2 = prio_trim_; prio_trim_ = nullptr;
        d3 = prio_compress_; prio_compress_ = nullptr;
        d4 = prio_conclude_; prio_conclude_ = nullptr;
        pthread_mutex_unlock(&mu_);
        tt::CallRefs refs;
        if (d4) refs.hold(d4, guest_release_cb);
        if (d3) refs.hold(d3, guest_release_cb);
        if (d2) refs.hold(d2, guest_release_cb);
        if (d1) refs.hold(d1, guest_release_cb);
        if (d0) refs.hold(d0, guest_release_cb);
        for (auto *v : vdrop) refs.hold(v, com_release_cb);
        for (auto *s : sdrop) refs.hold(s, com_release_cb);
        for (auto *s : sdrop) s->Abandon();
        return S_OK;
    }
};

class UIAnimationTimerImpl final : public IUIAnimationTimer_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    bool enabled_ = false;
    UINT fps_threshold_ = 60;
    double origin_sec_ = 0.0;
    tt::IUnknown *update_handler_ = nullptr;
    tt::IUnknown *event_handler_ = nullptr;

    static double now_sec()
    {
        struct timespec ts = {};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
    }

    ~UIAnimationTimerImpl()
    {
        pthread_mutex_destroy(&mu_);
    }

public:
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<UIAnimationTimerImpl *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        if (tt::IUnknown *u = self->update_handler_) {
            self->update_handler_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            guest_release(u);
        }
        if (tt::IUnknown *e = self->event_handler_) {
            self->event_handler_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            guest_release(e);
        }
        retry.end();
        delete self;
    }
    UIAnimationTimerImpl() : origin_sec_(now_sec()) {}

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IUIAnimationTimer_) {
            return p2_addref_poke(ppv, static_cast<IUIAnimationTimer_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DESTROY_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI SetTimerUpdateHandler(tt::IUnknown *updateHandler, int32_t) override
    {
        return replace_com_slot(this, &mu_, &update_handler_, updateHandler, 3);
    }
    HRESULT WINAPI SetTimerEventHandler(tt::IUnknown *handler) override
    {
        return replace_com_slot(this, &mu_, &event_handler_, handler, 3);
    }
    HRESULT WINAPI Enable() override
    {
        pthread_mutex_lock(&mu_);
        bool was = enabled_;
        enabled_ = true;
        pthread_mutex_unlock(&mu_);
        return was ? S_FALSE : S_OK;
    }
    HRESULT WINAPI Disable() override
    {
        pthread_mutex_lock(&mu_);
        bool was = enabled_;
        enabled_ = false;
        pthread_mutex_unlock(&mu_);
        return was ? S_OK : S_FALSE;
    }
    HRESULT WINAPI IsEnabled() override
    {
        pthread_mutex_lock(&mu_);
        bool e = enabled_;
        pthread_mutex_unlock(&mu_);
        return e ? S_OK : S_FALSE;
    }
    HRESULT WINAPI GetTime(double *seconds) override
    {
        if (!tt_probe_write_obj(seconds)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        double o = origin_sec_;
        pthread_mutex_unlock(&mu_);
        double t = now_sec() - o;
        *seconds = t < 0.0 ? 0.0 : t;
        return S_OK;
    }
    HRESULT WINAPI SetFrameRateThreshold(UINT framesPerSecond) override
    {
        pthread_mutex_lock(&mu_);
        fps_threshold_ = framesPerSecond;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
};

class UIAnimationTransitionFactoryImpl final : public IUIAnimationTransitionFactory_ {
    LONG refs_ = 1;
    ~UIAnimationTransitionFactoryImpl() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IUIAnimationTransitionFactory_) {
            return p2_addref_poke(ppv, static_cast<IUIAnimationTransitionFactory_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI CreateTransition(tt::IUnknown *interpolator, IUIAnimationTransition_ **transition) override
    {
        if (!tt_probe_out_ptr((void **)transition)) return E_POINTER;
        if (!guest_com_ok(interpolator, 3)) return E_POINTER;
        auto *t = new (std::nothrow) UIAnimationTransitionImpl(UIA_T_CUSTOM, 0.0, 0.0, true);
        if (!t) return E_OUTOFMEMORY;
        SelfRef t_g(t);
        t->set_custom(interpolator);
        if (!t->publish()) return E_OUTOFMEMORY;
        if (!p2_poke(transition, static_cast<IUIAnimationTransition_ *>(t))) return E_POINTER;
        t_g.release();
        return S_OK;
    }
};

class UIAnimationTransitionLibraryImpl final : public IUIAnimationTransitionLibrary_ {
    LONG refs_ = 1;
    ~UIAnimationTransitionLibraryImpl() = default;
    static HRESULT make_t(UIAnimTransKind k, double dur, double fin, IUIAnimationTransition_ **out, bool known = true, UIAnimationTransitionImpl **raw = nullptr)
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        if (std::isnan(dur) || std::isinf(dur) || dur < 0.0 || std::isnan(fin) || std::isinf(fin)) return E_INVALIDARG;
        auto *t = new (std::nothrow) UIAnimationTransitionImpl(k, dur, fin, known);
        if (!t) return E_OUTOFMEMORY;
        if (raw) {
            *raw = t;
        } else {
            if (!t->publish()) { t->Release(); return E_OUTOFMEMORY; }
            IUIAnimationTransition_ *res = t;
            if (!tt_probe_poke_copy(out, &res, sizeof res)) { t->Release(); return E_POINTER; }
        }
        return S_OK;
    }
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IUIAnimationTransitionLibrary_) {
            return p2_addref_poke(ppv, static_cast<IUIAnimationTransitionLibrary_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI CreateInstantaneousTransition(double finalValue, IUIAnimationTransition_ **t) override
    {
        return make_t(UIA_T_INSTANT, 0.0, finalValue, t);
    }
    HRESULT WINAPI CreateConstantTransition(double duration, IUIAnimationTransition_ **t) override
    {
        return make_t(UIA_T_CONSTANT, duration, 0.0, t);
    }
    HRESULT WINAPI CreateDiscreteTransition(double delay, double finalValue, double hold, IUIAnimationTransition_ **t) override
    {
        if (!std::isfinite(delay) || delay < 0.0 || !std::isfinite(hold) || hold < 0.0 || !std::isfinite(delay + hold))
            return E_INVALIDARG;
        UIAnimationTransitionImpl *raw = nullptr;
        HRESULT hr = make_t(UIA_T_DISCRETE, delay + hold, finalValue, t, true, &raw);
        if (hr == S_OK && raw) {
            raw->set_delay(delay);
            if (!raw->publish()) { raw->Release(); return E_OUTOFMEMORY; }
            IUIAnimationTransition_ *res = raw;
            if (!tt_probe_poke_copy(t, &res, sizeof res)) { raw->Release(); return E_POINTER; }
        }
        return hr;
    }
    HRESULT WINAPI CreateLinearTransition(double duration, double finalValue, IUIAnimationTransition_ **t) override
    {
        return make_t(UIA_T_LINEAR, duration, finalValue, t);
    }
    HRESULT WINAPI CreateLinearTransitionFromSpeed(double speed, double finalValue, IUIAnimationTransition_ **t) override
    {
        if (!std::isfinite(speed) || speed <= 0.0) return E_INVALIDARG;
        UIAnimationTransitionImpl *raw = nullptr;
        HRESULT hr = make_t(UIA_T_LINEAR_SPEED, 0.0, finalValue, t, false, &raw);
        if (hr == S_OK && raw) {
            raw->set_speed(speed);
            if (!raw->publish()) { raw->Release(); return E_OUTOFMEMORY; }
            IUIAnimationTransition_ *res = raw;
            if (!tt_probe_poke_copy(t, &res, sizeof res)) { raw->Release(); return E_POINTER; }
        }
        return hr;
    }
    HRESULT WINAPI CreateSinusoidalTransitionFromVelocity(double duration, double period, IUIAnimationTransition_ **t) override
    {
        if (!std::isfinite(period) || period <= 0.0) return E_INVALIDARG;
        return make_t(UIA_T_SIN_VEL, duration, 0.0, t);
    }
    HRESULT WINAPI CreateSinusoidalTransitionFromRange(double duration, double minVal, double maxVal, double period, int32_t, IUIAnimationTransition_ **t) override
    {
        if (!std::isfinite(minVal) || !std::isfinite(maxVal) || !std::isfinite(period) || period <= 0.0)
            return E_INVALIDARG;
        UIAnimationTransitionImpl *raw = nullptr;
        HRESULT hr = make_t(UIA_T_SIN_RANGE, duration, maxVal, t, true, &raw);
        if (hr == S_OK && raw) {
            raw->set_range(minVal, maxVal, period);
            if (!raw->publish()) { raw->Release(); return E_OUTOFMEMORY; }
            IUIAnimationTransition_ *res = raw;
            if (!tt_probe_poke_copy(t, &res, sizeof res)) { raw->Release(); return E_POINTER; }
        }
        return hr;
    }
    HRESULT WINAPI CreateAccelerateDecelerateTransition(double duration, double finalValue, double accel, double decel, IUIAnimationTransition_ **t) override
    {
        if (!std::isfinite(accel) || !std::isfinite(decel) || accel < 0.0 || decel < 0.0 || accel + decel > 1.0 + 1e-9)
            return E_INVALIDARG;
        return make_t(UIA_T_ACCEL_DECEL, duration, finalValue, t);
    }
    HRESULT WINAPI CreateReversalTransition(double duration, IUIAnimationTransition_ **t) override
    {
        return make_t(UIA_T_REVERSAL, duration, 0.0, t);
    }
    HRESULT WINAPI CreateCubicTransition(double duration, double finalValue, double finalVelocity, IUIAnimationTransition_ **t) override
    {
        if (!std::isfinite(finalVelocity)) return E_INVALIDARG;
        return make_t(UIA_T_CUBIC, duration, finalValue, t);
    }
    HRESULT WINAPI CreateSmoothStopTransition(double maximumDuration, double finalValue, IUIAnimationTransition_ **t) override
    {
        return make_t(UIA_T_SMOOTH_STOP, maximumDuration, finalValue, t);
    }
    HRESULT WINAPI CreateParabolicTransitionFromAcceleration(double finalValue, double finalVelocity, double acceleration, IUIAnimationTransition_ **t) override
    {
        if (!std::isfinite(finalVelocity) || !std::isfinite(acceleration) || acceleration <= 0.0)
            return E_INVALIDARG;
        return make_t(UIA_T_PARABOLIC, 0.0, finalValue, t, false);
    }
};

/* ============================================================================
 * 2. directmanipulation.dll (3 COM classes)
 *    DirectManipulationManager, DirectManipulationSharedManager,
 *    DCompManipulationCompositor
 * ============================================================================ */

TT_GUID(CLSID_DirectManipulationManager_,       0x54e211b6, 0x3650, 0x4f75, 0x83, 0x34, 0xfa, 0x35, 0x95, 0x98, 0xe1, 0xc5);
TT_GUID(CLSID_DirectManipulationSharedManager_, 0x99793286, 0x77cc, 0x4b57, 0x96, 0xdb, 0x3b, 0x35, 0x4f, 0x6f, 0x9f, 0xb5);
TT_GUID(CLSID_DCompManipulationCompositor_,     0x79dea627, 0xa08a, 0x43ac, 0x8e, 0xf5, 0x69, 0x00, 0xb9, 0x29, 0x91, 0x26);

TT_GUID(IID_IDirectManipulationManager_,        0xfbf5d3b4, 0x70c7, 0x4163, 0x93, 0x22, 0x5a, 0x6f, 0x66, 0x0d, 0x6f, 0xbc);
TT_GUID(IID_IDirectManipulationManager2_,       0xfa1005e9, 0x3d16, 0x484c, 0xbf, 0xc9, 0x62, 0xb6, 0x1e, 0x56, 0xec, 0x4e);
TT_GUID(IID_IDirectManipulationViewport_,       0x28b85a3d, 0x60a0, 0x48bd, 0x9b, 0xa1, 0x5c, 0xe8, 0xd9, 0xea, 0x3a, 0x6d);
TT_GUID(IID_IDirectManipulationUpdateManager_,  0xb0ae62fd, 0xbe34, 0x46e7, 0x9c, 0xaa, 0xd3, 0x61, 0xfa, 0xcb, 0xb9, 0xcc);
TT_GUID(IID_IDirectManipulationCompositor_,     0x537a0825, 0x0387, 0x4efa, 0xb6, 0x2f, 0x71, 0xeb, 0x1f, 0x08, 0x5a, 0x7e);
TT_GUID(IID_IDirectManipulationContent_,        0xb89962cb, 0x3d89, 0x442b, 0xbb, 0x58, 0x50, 0x98, 0xfa, 0x0f, 0x9f, 0x16);

struct IDirectManipulationContent_ : tt::IUnknown {
    virtual HRESULT WINAPI GetContentRect(RECT_ *size) = 0;
    virtual HRESULT WINAPI SetContentRect(const RECT_ *size) = 0;
    virtual HRESULT WINAPI GetViewport(const GUID &riid, void **object) = 0;
    virtual HRESULT WINAPI GetTag(const GUID &riid, void **object, UINT32 *id) = 0;
    virtual HRESULT WINAPI SetTag(tt::IUnknown *object, UINT32 id) = 0;
    virtual HRESULT WINAPI GetOutputTransform(float *matrix, DWORD count) = 0;
    virtual HRESULT WINAPI GetContentTransform(float *matrix, DWORD count) = 0;
    virtual HRESULT WINAPI SyncContentTransform(const float *matrix, DWORD count) = 0;
};

struct IDirectManipulationViewport_ : tt::IUnknown {
    virtual HRESULT WINAPI Enable() = 0;
    virtual HRESULT WINAPI Disable() = 0;
    virtual HRESULT WINAPI SetContact(UINT32 id) = 0;
    virtual HRESULT WINAPI ReleaseContact(UINT32 id) = 0;
    virtual HRESULT WINAPI ReleaseAllContacts() = 0;
    virtual HRESULT WINAPI GetStatus(int32_t *status) = 0;
    virtual HRESULT WINAPI GetTag(const GUID &riid, void **object, UINT32 *id) = 0;
    virtual HRESULT WINAPI SetTag(tt::IUnknown *object, UINT32 id) = 0;
    virtual HRESULT WINAPI GetViewportRect(RECT_ *viewport) = 0;
    virtual HRESULT WINAPI SetViewportRect(const RECT_ *viewport) = 0;
    virtual HRESULT WINAPI ZoomToRect(float left, float top, float right, float bottom, BOOL animate) = 0;
    virtual HRESULT WINAPI SetViewportTransform(const float *matrix, DWORD count) = 0;
    virtual HRESULT WINAPI SyncDisplayTransform(const float *matrix, DWORD count) = 0;
    virtual HRESULT WINAPI GetPrimaryContent(const GUID &riid, void **object) = 0;
    virtual HRESULT WINAPI AddContent(IDirectManipulationContent_ *content) = 0;
    virtual HRESULT WINAPI RemoveContent(IDirectManipulationContent_ *content) = 0;
    virtual HRESULT WINAPI SetViewportOptions(int32_t options) = 0;
    virtual HRESULT WINAPI AddConfiguration(int32_t configuration) = 0;
    virtual HRESULT WINAPI RemoveConfiguration(int32_t configuration) = 0;
    virtual HRESULT WINAPI ActivateConfiguration(int32_t configuration) = 0;
    virtual HRESULT WINAPI SetManualGesture(int32_t configuration) = 0;
    virtual HRESULT WINAPI SetChaining(int32_t enabledTypes) = 0;
    virtual HRESULT WINAPI AddEventHandler(HWND window, tt::IUnknown *eventHandler, DWORD *cookie) = 0;
    virtual HRESULT WINAPI RemoveEventHandler(DWORD cookie) = 0;
    virtual HRESULT WINAPI SetInputMode(int32_t mode) = 0;
    virtual HRESULT WINAPI SetUpdateMode(int32_t mode) = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI Abandon() = 0;
};

struct IDirectManipulationUpdateManager_ : tt::IUnknown {
    virtual HRESULT WINAPI RegisterWaitHandleCallback(HANDLE handle, tt::IUnknown *handler, DWORD *cookie) = 0;
    virtual HRESULT WINAPI UnregisterWaitHandleCallback(DWORD cookie) = 0;
    virtual HRESULT WINAPI Update(tt::IUnknown *provider) = 0;
};

struct IDirectManipulationManager_ : tt::IUnknown {
    virtual HRESULT WINAPI Activate(HWND window) = 0;
    virtual HRESULT WINAPI Deactivate(HWND window) = 0;
    virtual HRESULT WINAPI RegisterHitTestTarget(HWND window, HWND hittest, int32_t type) = 0;
    virtual HRESULT WINAPI ProcessInput(const MSG_ *msg, BOOL *handled) = 0;
    virtual HRESULT WINAPI GetUpdateManager(const GUID &riid, void **obj) = 0;
    virtual HRESULT WINAPI CreateViewport(tt::IUnknown *frame, HWND window, const GUID &riid, void **obj) = 0;
    virtual HRESULT WINAPI CreateContent(tt::IUnknown *frame, const GUID &clsid, const GUID &riid, void **obj) = 0;
};

struct IDirectManipulationManager2_ : IDirectManipulationManager_ {
    virtual HRESULT WINAPI CreateBehavior(const GUID &clsid, const GUID &riid, void **obj) = 0;
};

struct IDirectManipulationCompositor_ : tt::IUnknown {
    virtual HRESULT WINAPI AddContent(IDirectManipulationContent_ *content, tt::IUnknown *device, tt::IUnknown *parent, tt::IUnknown *child) = 0;
    virtual HRESULT WINAPI RemoveContent(IDirectManipulationContent_ *content) = 0;
    virtual HRESULT WINAPI SetUpdateManager(IDirectManipulationUpdateManager_ *manager) = 0;
    virtual HRESULT WINAPI Flush() = 0;
};

class DirectManipulationViewportImpl;

class DirectManipulationContentImpl final : public IDirectManipulationContent_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    RECT_ rect_ = { 0, 0, 0, 0 };
    float xform_[6] = { 1.f, 0.f, 0.f, 1.f, 0.f, 0.f };
    ComBox *tag_box_ = nullptr;
    UINT32 tag_id_ = 0;
    DirectManipulationViewportImpl *viewport_ = nullptr; /* non-owning weak link cleared on viewport destroy */

    ~DirectManipulationContentImpl()
    {
        pthread_mutex_destroy(&mu_);
    }
    static void destroy(void *p)
    {
        auto *self = static_cast<DirectManipulationContentImpl *>(p);
        ComBox *tb = self->tag_box_;
        self->tag_box_ = nullptr;
        delete self;
        if (tb && !tt_unwind_ending) tb->unpin();
    }

public:
    explicit DirectManipulationContentImpl(DirectManipulationViewportImpl *vp = nullptr) : viewport_(vp) {}
    void detach_viewport() { pthread_mutex_lock(&mu_); viewport_ = nullptr; pthread_mutex_unlock(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IDirectManipulationContent_) {
            return p2_addref_poke(ppv, static_cast<IDirectManipulationContent_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DESTROY_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI GetContentRect(RECT_ *size) override
    {
        if (!tt_probe_write_obj(size)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        RECT_ r = rect_;
        pthread_mutex_unlock(&mu_);
        *size = r;
        return S_OK;
    }
    HRESULT WINAPI SetContentRect(const RECT_ *size) override
    {
        if (!tt_probe_read_obj(size)) return E_POINTER;
        RECT_ r = *size;
        pthread_mutex_lock(&mu_);
        rect_ = r;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetViewport(const GUID &riid, void **object) override;
    HRESULT WINAPI GetTag(const GUID &riid, void **object, UINT32 *id) override
    {
        if (object && !tt_probe_out_ptr(object)) return E_POINTER;
        if (id && !tt_probe_write_obj(id)) return E_POINTER;
        GUID iid = {};
        if (object && !tt_probe_guid_ref(riid, &iid)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        ComBox *b = tag_box_;
        if (b && object) b->pin();
        UINT32 tid = tag_id_;
        pthread_mutex_unlock(&mu_);
        if (id) *id = tid;
        if (object && b) {
            ComBoxPin pin(b);
            return b->ptr ? guest_qi(b->ptr, iid, object) : S_OK;
        }
        return S_OK;
    }
    HRESULT WINAPI SetTag(tt::IUnknown *object, UINT32 id) override
    {
        tt::SelfPin<tt::IUnknown> self_pin(this);
        ComBox *nb = nullptr;
        if (object) {
            if (!guest_com_ok(object, 3)) return E_POINTER;
            guest_addref(object);
            nb = new (std::nothrow) ComBox(object);
            if (!nb) { guest_release(object); return E_OUTOFMEMORY; }
        }
        pthread_mutex_lock(&mu_);
        ComBox *old = tag_box_;
        tag_box_ = nb;
        tag_id_ = id;
        pthread_mutex_unlock(&mu_);
        if (old) old->unpin();
        return S_OK;
    }
    HRESULT WINAPI GetOutputTransform(float *matrix, DWORD count) override
    {
        if (!matrix || count < 6 || !tt_mem_writable(matrix, 6 * sizeof(float))) return E_INVALIDARG;
        float tmp[6];
        pthread_mutex_lock(&mu_);
        memcpy(tmp, xform_, sizeof(tmp));
        pthread_mutex_unlock(&mu_);
        memcpy(matrix, tmp, sizeof(tmp));
        return S_OK;
    }
    HRESULT WINAPI GetContentTransform(float *matrix, DWORD count) override { return GetOutputTransform(matrix, count); }
    HRESULT WINAPI SyncContentTransform(const float *matrix, DWORD count) override
    {
        if (!matrix || count < 6 || !tt_mem_readable(matrix, 6 * sizeof(float))) return E_INVALIDARG;
        float tmp[6];
        memcpy(tmp, matrix, sizeof(tmp));
        pthread_mutex_lock(&mu_);
        memcpy(xform_, tmp, sizeof(xform_));
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
};

class DirectManipulationViewportImpl final : public IDirectManipulationViewport_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    int32_t status_ = 5; /* DIRECTMANIPULATION_READY */
    RECT_ rect_ = { 0, 0, 0, 0 };
    float xform_[6] = { 1.f, 0.f, 0.f, 1.f, 0.f, 0.f };
    int32_t options_ = 0;
    int32_t config_ = 0;
    int32_t input_mode_ = 0;
    int32_t update_mode_ = 0;
    DWORD next_cookie_ = 1;
    std::map<DWORD, tt::IUnknown *> handlers_;
    ComBox *tag_box_ = nullptr;
    UINT32 tag_id_ = 0;
    DirectManipulationContentImpl *primary_ = nullptr;

    ~DirectManipulationViewportImpl() { pthread_mutex_destroy(&mu_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DirectManipulationViewportImpl *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->primary_ || self->tag_box_ || !self->handlers_.empty()) {
            tt::UnwindUndo retry(self, destroy, false, true);
            if (DirectManipulationContentImpl *pr = self->primary_) {
                self->primary_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                pr->detach_viewport();
                pr->Release();
            }
            if (ComBox *tb = self->tag_box_) {
                self->tag_box_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tb->unpin();
            }
            while (!self->handlers_.empty()) {
                auto it = self->handlers_.begin();
                tt::IUnknown *h = it->second;
                self->handlers_.erase(it);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (h) guest_release(h);
            }
            retry.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(void *p) { destroy(p); }

public:
    DirectManipulationViewportImpl()
    {
        primary_ = new (std::nothrow) DirectManipulationContentImpl(this);
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IDirectManipulationViewport_) {
            return p2_addref_poke(ppv, static_cast<IDirectManipulationViewport_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    bool try_add_ref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI Enable() override { pthread_mutex_lock(&mu_); status_ = 1 /* DIRECTMANIPULATION_ENABLED */; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI Disable() override { pthread_mutex_lock(&mu_); status_ = 2 /* DIRECTMANIPULATION_DISABLED */; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI SetContact(UINT32) override { return S_OK; }
    HRESULT WINAPI ReleaseContact(UINT32) override { return S_OK; }
    HRESULT WINAPI ReleaseAllContacts() override { return S_OK; }
    HRESULT WINAPI GetStatus(int32_t *status) override
    {
        if (!tt_probe_write_obj(status)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        int32_t st = status_;
        pthread_mutex_unlock(&mu_);
        *status = st;
        return S_OK;
    }
    HRESULT WINAPI GetTag(const GUID &riid, void **object, UINT32 *id) override
    {
        if (object && !tt_probe_out_ptr(object)) return E_POINTER;
        if (id && !tt_probe_write_obj(id)) return E_POINTER;
        GUID iid = {};
        if (object && !tt_probe_guid_ref(riid, &iid)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        ComBox *b = tag_box_;
        if (b && object) b->pin();
        UINT32 tid = tag_id_;
        pthread_mutex_unlock(&mu_);
        if (id) *id = tid;
        if (object && b) {
            ComBoxPin pin(b);
            return b->ptr ? guest_qi(b->ptr, iid, object) : S_OK;
        }
        return S_OK;
    }
    HRESULT WINAPI SetTag(tt::IUnknown *object, UINT32 id) override
    {
        tt::SelfPin<tt::IUnknown> self_pin(this);
        ComBox *nb = nullptr;
        if (object) {
            if (!guest_com_ok(object, 3)) return E_POINTER;
            guest_addref(object);
            nb = new (std::nothrow) ComBox(object);
            if (!nb) { guest_release(object); return E_OUTOFMEMORY; }
        }
        pthread_mutex_lock(&mu_);
        ComBox *old = tag_box_;
        tag_box_ = nb;
        tag_id_ = id;
        pthread_mutex_unlock(&mu_);
        if (old) old->unpin();
        return S_OK;
    }
    HRESULT WINAPI GetViewportRect(RECT_ *viewport) override
    {
        if (!tt_probe_write_obj(viewport)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        RECT_ r = rect_;
        pthread_mutex_unlock(&mu_);
        *viewport = r;
        return S_OK;
    }
    HRESULT WINAPI SetViewportRect(const RECT_ *viewport) override
    {
        if (!tt_probe_read_obj(viewport)) return E_POINTER;
        RECT_ r = *viewport;
        pthread_mutex_lock(&mu_);
        rect_ = r;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI ZoomToRect(float, float, float, float, BOOL) override { return S_OK; }
    HRESULT WINAPI SetViewportTransform(const float *matrix, DWORD count) override
    {
        if (!matrix || count < 6 || !tt_mem_readable(matrix, 6 * sizeof(float))) return E_INVALIDARG;
        float tmp[6];
        memcpy(tmp, matrix, sizeof(tmp));
        pthread_mutex_lock(&mu_);
        memcpy(xform_, tmp, sizeof(xform_));
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SyncDisplayTransform(const float *matrix, DWORD count) override { return SetViewportTransform(matrix, count); }
    HRESULT WINAPI GetPrimaryContent(const GUID &riid, void **object) override
    {
        if (!tt_probe_out_ptr(object)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (!primary_) return E_OUTOFMEMORY;
        return primary_->QueryInterface(id, object);
    }
    HRESULT WINAPI AddContent(IDirectManipulationContent_ *content) override { return content ? S_OK : E_POINTER; }
    HRESULT WINAPI RemoveContent(IDirectManipulationContent_ *content) override { return content ? S_OK : E_POINTER; }
    HRESULT WINAPI SetViewportOptions(int32_t options) override { pthread_mutex_lock(&mu_); options_ = options; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI AddConfiguration(int32_t c) override { pthread_mutex_lock(&mu_); config_ |= c; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI RemoveConfiguration(int32_t c) override { pthread_mutex_lock(&mu_); config_ &= ~c; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI ActivateConfiguration(int32_t c) override { pthread_mutex_lock(&mu_); config_ = c; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI SetManualGesture(int32_t) override { return S_OK; }
    HRESULT WINAPI SetChaining(int32_t) override { return S_OK; }
    HRESULT WINAPI AddEventHandler(HWND, tt::IUnknown *eventHandler, DWORD *cookie) override
    {
        if (!tt_probe_write_obj(cookie)) return E_POINTER;
        *cookie = 0;
        if (!guest_com_ok(eventHandler, 3)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        guest_addref(eventHandler);
        pthread_mutex_lock(&mu_);
        if (!tt::try_alloc_probe(sizeof(decltype(handlers_)::value_type) + sizeof(void *) * 4u + 64u)) {
            pthread_mutex_unlock(&mu_);
            guest_release(eventHandler);
            return E_OUTOFMEMORY;
        }
        DWORD c = next_cookie_++;
        handlers_[c] = eventHandler;
        pthread_mutex_unlock(&mu_);
        if (!p2_poke(cookie, c)) { RemoveEventHandler(c); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI RemoveEventHandler(DWORD cookie) override
    {
        tt::IUnknown *old = nullptr;
        pthread_mutex_lock(&mu_);
        auto it = handlers_.find(cookie);
        if (it == handlers_.end()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        old = it->second;
        handlers_.erase(it);
        pthread_mutex_unlock(&mu_);
        if (old) guest_release(old);
        return S_OK;
    }
    HRESULT WINAPI SetInputMode(int32_t mode) override { pthread_mutex_lock(&mu_); input_mode_ = mode; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI SetUpdateMode(int32_t mode) override { pthread_mutex_lock(&mu_); update_mode_ = mode; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI Stop() override { pthread_mutex_lock(&mu_); status_ = 5 /* DIRECTMANIPULATION_READY */; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI Abandon() override
    {
        decltype(handlers_) drop;
        pthread_mutex_lock(&mu_);
        status_ = 0; /* BUILDING */
        drop.swap(handlers_);
        pthread_mutex_unlock(&mu_);
        tt::CallRefs refs;
        for (auto &kv : drop) if (kv.second) refs.hold(kv.second, guest_release_cb);
        return S_OK;
    }
};

inline HRESULT WINAPI DirectManipulationContentImpl::GetViewport(const GUID &riid, void **object)
{
    if (!tt_probe_out_ptr(object)) return E_POINTER;
    GUID id;
    if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
    pthread_mutex_lock(&mu_);
    DirectManipulationViewportImpl *vp = viewport_;
    if (vp && !vp->try_add_ref()) vp = nullptr;
    pthread_mutex_unlock(&mu_);
    if (!vp) return E_FAIL;
    HRESULT hr = vp->QueryInterface(id, object);
    vp->Release();
    return hr;
}

class DirectManipulationUpdateManagerImpl final : public IDirectManipulationUpdateManager_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    DWORD next_cookie_ = 1;
    std::map<DWORD, tt::IUnknown *> cbs_;
    ~DirectManipulationUpdateManagerImpl()
    {
        pthread_mutex_destroy(&mu_);
    }
public:
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DirectManipulationUpdateManagerImpl *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        while (!self->cbs_.empty()) {
            auto it = self->cbs_.begin();
            tt::IUnknown *cb = it->second;
            self->cbs_.erase(it);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (cb) guest_release(cb);
        }
        retry.end();
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IDirectManipulationUpdateManager_) {
            return p2_addref_poke(ppv, static_cast<IDirectManipulationUpdateManager_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DESTROY_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI RegisterWaitHandleCallback(HANDLE handle, tt::IUnknown *handler, DWORD *cookie) override
    {
        if (!tt_probe_write_obj(cookie)) return E_POINTER;
        *cookie = 0;
        if (!handle || !handler) return E_INVALIDARG;
        if (!guest_com_ok(handler, 3)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        guest_addref(handler);
        pthread_mutex_lock(&mu_);
        if (!tt::try_alloc_probe(sizeof(decltype(cbs_)::value_type) + sizeof(void *) * 4u + 64u)) {
            pthread_mutex_unlock(&mu_);
            guest_release(handler);
            return E_OUTOFMEMORY;
        }
        DWORD c = next_cookie_++;
        cbs_[c] = handler;
        pthread_mutex_unlock(&mu_);
        if (!p2_poke(cookie, c)) { UnregisterWaitHandleCallback(c); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI UnregisterWaitHandleCallback(DWORD cookie) override
    {
        tt::IUnknown *old = nullptr;
        pthread_mutex_lock(&mu_);
        auto it = cbs_.find(cookie);
        if (it == cbs_.end()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        old = it->second;
        cbs_.erase(it);
        pthread_mutex_unlock(&mu_);
        if (old) guest_release(old);
        return S_OK;
    }
    HRESULT WINAPI Update(tt::IUnknown *) override { return S_OK; }
};

class DirectManipulationManagerImpl final : public IDirectManipulationManager2_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    DirectManipulationUpdateManagerImpl *upd_ = nullptr;
    ~DirectManipulationManagerImpl()
    {
        pthread_mutex_destroy(&mu_);
    }
public:
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DirectManipulationManagerImpl *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        if (DirectManipulationUpdateManagerImpl *u = self->upd_) {
            self->upd_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            u->Release();
        }
        retry.end();
        delete self;
    }
    DirectManipulationManagerImpl()
    {
        upd_ = new (std::nothrow) DirectManipulationUpdateManagerImpl();
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IDirectManipulationManager_ || id == IID_IDirectManipulationManager2_) {
            return p2_addref_poke(ppv, static_cast<IDirectManipulationManager2_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DESTROY_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI Activate(HWND) override { return S_OK; }
    HRESULT WINAPI Deactivate(HWND) override { return S_OK; }
    HRESULT WINAPI RegisterHitTestTarget(HWND, HWND, int32_t) override { return S_OK; }
    HRESULT WINAPI ProcessInput(const MSG_ *msg, BOOL *handled) override
    {
        if (!tt_probe_read_obj(msg) || !tt_probe_write_obj(handled)) return E_POINTER;
        *handled = FALSE;
        return S_OK;
    }
    HRESULT WINAPI GetUpdateManager(const GUID &riid, void **obj) override
    {
        if (!tt_probe_out_ptr(obj)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (!upd_) return E_OUTOFMEMORY;
        return upd_->QueryInterface(id, obj);
    }
    HRESULT WINAPI CreateViewport(tt::IUnknown *, HWND, const GUID &riid, void **obj) override
    {
        if (!tt_probe_out_ptr(obj)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        auto *vp = new (std::nothrow) DirectManipulationViewportImpl();
        if (!vp) return E_OUTOFMEMORY;
        HRESULT hr = vp->QueryInterface(id, obj);
        vp->Release();
        return hr;
    }
    HRESULT WINAPI CreateContent(tt::IUnknown *, const GUID &, const GUID &riid, void **obj) override
    {
        if (!tt_probe_out_ptr(obj)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        auto *c = new (std::nothrow) DirectManipulationContentImpl();
        if (!c) return E_OUTOFMEMORY;
        HRESULT hr = c->QueryInterface(id, obj);
        c->Release();
        return hr;
    }
    HRESULT WINAPI CreateBehavior(const GUID &, const GUID &riid, void **obj) override
    {
        if (!tt_probe_out_ptr(obj)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        return E_NOINTERFACE;
    }
};

class DirectManipulationCompositorImpl final : public IDirectManipulationCompositor_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    IDirectManipulationUpdateManager_ *upd_ = nullptr;
    ~DirectManipulationCompositorImpl()
    {
        pthread_mutex_destroy(&mu_);
    }
public:
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DirectManipulationCompositorImpl *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        if (IDirectManipulationUpdateManager_ *u = self->upd_) {
            self->upd_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            guest_release(u);
        }
        retry.end();
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IDirectManipulationCompositor_) {
            return p2_addref_poke(ppv, static_cast<IDirectManipulationCompositor_ *>(this), this);
        }
        return tt_com_qi_ftm(this, id, ppv, true);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DESTROY_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI AddContent(IDirectManipulationContent_ *content, tt::IUnknown *, tt::IUnknown *, tt::IUnknown *) override
    {
        return content ? S_OK : E_POINTER;
    }
    HRESULT WINAPI RemoveContent(IDirectManipulationContent_ *content) override
    {
        return content ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetUpdateManager(IDirectManipulationUpdateManager_ *manager) override
    {
        tt::SelfPin<tt::IUnknown> self_pin(this);
        if (manager) {
            if (!guest_com_ok(manager, 3)) return E_POINTER;
            guest_addref(manager);
        }
        pthread_mutex_lock(&mu_);
        IDirectManipulationUpdateManager_ *old = upd_;
        upd_ = manager;
        pthread_mutex_unlock(&mu_);
        if (old) guest_release(old);
        return S_OK;
    }
    HRESULT WINAPI Flush() override { return S_OK; }
};

/* ============================================================================
 * 3. msimtf.dll (3 COM classes)
 *    CActiveIMM, CActiveIMMAppEx, CActiveIMMAppEx_Trident
 * ============================================================================ */

TT_GUID(CLSID_CActiveIMM_,               0x4955dd33, 0xb159, 0x11d0, 0x8f, 0xcf, 0x00, 0xaa, 0x00, 0x6b, 0xcc, 0x59);
TT_GUID(CLSID_CActiveIMMAppEx_,          0xc1ee01f2, 0xb3b6, 0x4a6a, 0x9d, 0xdd, 0xe9, 0x88, 0xc0, 0x88, 0xec, 0x82);
TT_GUID(CLSID_CActiveIMMAppEx_Trident_,  0x50d5107a, 0xd278, 0x4871, 0x89, 0x89, 0xf4, 0xce, 0xaa, 0xf5, 0x9c, 0xfc);

TT_GUID(IID_IActiveIMMApp_,              0x08c0e040, 0x62d1, 0x11d1, 0x93, 0x26, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e);
TT_GUID(IID_IActiveIMMMessagePumpOwner_, 0xb5cf2cfa, 0x8aeb, 0x11d1, 0x93, 0x64, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e);

typedef HANDLE HIMC_;
typedef HANDLE HKL_;

struct IActiveIMMApp_ : tt::IUnknown {
    virtual HRESULT WINAPI AssociateContext(HWND hWnd, HIMC_ hIME, HIMC_ *phPrev) = 0;
    virtual HRESULT WINAPI ConfigureIMEA(HKL_ hKL, HWND hWnd, DWORD dwMode, void *pData) = 0;
    virtual HRESULT WINAPI ConfigureIMEW(HKL_ hKL, HWND hWnd, DWORD dwMode, void *pData) = 0;
    virtual HRESULT WINAPI CreateContext(HIMC_ *phIMC) = 0;
    virtual HRESULT WINAPI DestroyContext(HIMC_ hIME) = 0;
    virtual HRESULT WINAPI EnumRegisterWordA(HKL_ hKL, char *szReading, DWORD dwStyle, char *szRegister, void *pData, void **pEnum) = 0;
    virtual HRESULT WINAPI EnumRegisterWordW(HKL_ hKL, WCHAR *szReading, DWORD dwStyle, WCHAR *szRegister, void *pData, void **pEnum) = 0;
    virtual HRESULT WINAPI EscapeA(HKL_ hKL, HIMC_ hIMC, UINT uEscape, void *pData, LRESULT *plResult) = 0;
    virtual HRESULT WINAPI EscapeW(HKL_ hKL, HIMC_ hIMC, UINT uEscape, void *pData, LRESULT *plResult) = 0;
    virtual HRESULT WINAPI GetCandidateListA(HIMC_ hIMC, DWORD dwIndex, UINT uBufLen, void *pCandList, UINT *puCopied) = 0;
    virtual HRESULT WINAPI GetCandidateListW(HIMC_ hIMC, DWORD dwIndex, UINT uBufLen, void *pCandList, UINT *puCopied) = 0;
    virtual HRESULT WINAPI GetCandidateListCountA(HIMC_ hIMC, DWORD *pdwListSize, DWORD *pdwBufLen) = 0;
    virtual HRESULT WINAPI GetCandidateListCountW(HIMC_ hIMC, DWORD *pdwListSize, DWORD *pdwBufLen) = 0;
    virtual HRESULT WINAPI GetCandidateWindow(HIMC_ hIMC, DWORD dwIndex, void *pCandidate) = 0;
    virtual HRESULT WINAPI GetCompositionFontA(HIMC_ hIMC, void *plf) = 0;
    virtual HRESULT WINAPI GetCompositionFontW(HIMC_ hIMC, void *plf) = 0;
    virtual HRESULT WINAPI GetCompositionStringA(HIMC_ hIMC, DWORD dwIndex, DWORD dwBufLen, LONG *plCopied, void *pBuf) = 0;
    virtual HRESULT WINAPI GetCompositionStringW(HIMC_ hIMC, DWORD dwIndex, DWORD dwBufLen, LONG *plCopied, void *pBuf) = 0;
    virtual HRESULT WINAPI GetCompositionWindow(HIMC_ hIMC, void *pCompForm) = 0;
    virtual HRESULT WINAPI GetContext(HWND hWnd, HIMC_ *phIMC) = 0;
    virtual HRESULT WINAPI GetConversionListA(HKL_ hKL, HIMC_ hIMC, char *pSrc, UINT uBufLen, UINT uFlag, void *pDst, UINT *puCopied) = 0;
    virtual HRESULT WINAPI GetConversionListW(HKL_ hKL, HIMC_ hIMC, WCHAR *pSrc, UINT uBufLen, UINT uFlag, void *pDst, UINT *puCopied) = 0;
    virtual HRESULT WINAPI GetConversionStatus(HIMC_ hIMC, DWORD *pfdwConversion, DWORD *pfdwSentence) = 0;
    virtual HRESULT WINAPI GetDefaultIMEWnd(HWND hWnd, HWND *phDefWnd) = 0;
    virtual HRESULT WINAPI GetDescriptionA(HKL_ hKL, UINT uBufLen, char *szDescription, UINT *puCopied) = 0;
    virtual HRESULT WINAPI GetDescriptionW(HKL_ hKL, UINT uBufLen, WCHAR *szDescription, UINT *puCopied) = 0;
    virtual HRESULT WINAPI GetGuideLineA(HIMC_ hIMC, DWORD dwIndex, DWORD dwBufLen, char *pBuf, DWORD *pdwResult) = 0;
    virtual HRESULT WINAPI GetGuideLineW(HIMC_ hIMC, DWORD dwIndex, DWORD dwBufLen, WCHAR *pBuf, DWORD *pdwResult) = 0;
    virtual HRESULT WINAPI GetIMEFileNameA(HKL_ hKL, UINT uBufLen, char *szFileName, UINT *puCopied) = 0;
    virtual HRESULT WINAPI GetIMEFileNameW(HKL_ hKL, UINT uBufLen, WCHAR *szFileName, UINT *puCopied) = 0;
    virtual HRESULT WINAPI GetOpenStatus(HIMC_ hIMC) = 0;
    virtual HRESULT WINAPI GetProperty(HKL_ hKL, DWORD fdwIndex, DWORD *pdwProperty) = 0;
    virtual HRESULT WINAPI GetRegisterWordStyleA(HKL_ hKL, UINT nItem, void *pStyleBuf, UINT *puCopied) = 0;
    virtual HRESULT WINAPI GetRegisterWordStyleW(HKL_ hKL, UINT nItem, void *pStyleBuf, UINT *puCopied) = 0;
    virtual HRESULT WINAPI GetStatusWindowPos(HIMC_ hIMC, POINT_ *pptPos) = 0;
    virtual HRESULT WINAPI GetVirtualKey(HWND hWnd, UINT *puVirtualKey) = 0;
    virtual HRESULT WINAPI InstallIMEA(char *szIMEFileName, char *szLayoutText, HKL_ *phKL) = 0;
    virtual HRESULT WINAPI InstallIMEW(WCHAR *szIMEFileName, WCHAR *szLayoutText, HKL_ *phKL) = 0;
    virtual HRESULT WINAPI IsIME(HKL_ hKL) = 0;
    virtual HRESULT WINAPI IsUIMessageA(HWND hWndIME, UINT msg, WPARAM wParam, LPARAM lParam) = 0;
    virtual HRESULT WINAPI IsUIMessageW(HWND hWndIME, UINT msg, WPARAM wParam, LPARAM lParam) = 0;
    virtual HRESULT WINAPI NotifyIME(HIMC_ hIMC, DWORD dwAction, DWORD dwIndex, DWORD dwValue) = 0;
    virtual HRESULT WINAPI RegisterWordA(HKL_ hKL, char *szReading, DWORD dwStyle, char *szRegister) = 0;
    virtual HRESULT WINAPI RegisterWordW(HKL_ hKL, WCHAR *szReading, DWORD dwStyle, WCHAR *szRegister) = 0;
    virtual HRESULT WINAPI ReleaseContext(HWND hWnd, HIMC_ hIMC) = 0;
    virtual HRESULT WINAPI SetCandidateWindow(HIMC_ hIMC, void *pCandidate) = 0;
    virtual HRESULT WINAPI SetCompositionFontA(HIMC_ hIMC, void *plf) = 0;
    virtual HRESULT WINAPI SetCompositionFontW(HIMC_ hIMC, void *plf) = 0;
    virtual HRESULT WINAPI SetCompositionStringA(HIMC_ hIMC, DWORD dwIndex, void *pComp, DWORD dwCompLen, void *pRead, DWORD dwReadLen) = 0;
    virtual HRESULT WINAPI SetCompositionStringW(HIMC_ hIMC, DWORD dwIndex, void *pComp, DWORD dwCompLen, void *pRead, DWORD dwReadLen) = 0;
    virtual HRESULT WINAPI SetCompositionWindow(HIMC_ hIMC, void *pCompForm) = 0;
    virtual HRESULT WINAPI SetConversionStatus(HIMC_ hIMC, DWORD fdwConversion, DWORD fdwSentence) = 0;
    virtual HRESULT WINAPI SetOpenStatus(HIMC_ hIMC, BOOL fOpen) = 0;
    virtual HRESULT WINAPI SetStatusWindowPos(HIMC_ hIMC, POINT_ *pptPos) = 0;
    virtual HRESULT WINAPI SimulateHotKey(HWND hWnd, DWORD dwHotKeyID) = 0;
    virtual HRESULT WINAPI UnregisterWordA(HKL_ hKL, char *szReading, DWORD dwStyle, char *szUnregister) = 0;
    virtual HRESULT WINAPI UnregisterWordW(HKL_ hKL, WCHAR *szReading, DWORD dwStyle, WCHAR *szUnregister) = 0;
    virtual HRESULT WINAPI Activate(BOOL fRestoreLayout) = 0;
    virtual HRESULT WINAPI Deactivate() = 0;
    virtual HRESULT WINAPI OnDefWindowProc(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam, LRESULT *plResult) = 0;
    virtual HRESULT WINAPI FilterClientWindows(WORD *aaClassList, UINT uSize) = 0;
    virtual HRESULT WINAPI GetCodePageA(HKL_ hKL, UINT *uCodePage) = 0;
    virtual HRESULT WINAPI GetLangId(HKL_ hKL, WORD *plid) = 0;
    virtual HRESULT WINAPI AssociateContextEx(HWND hWnd, HIMC_ hIMC, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI DisableIME(DWORD idThread) = 0;
    virtual HRESULT WINAPI GetImeMenuItemsA(HIMC_ hIMC, DWORD dwFlags, DWORD dwType, void *pImeParentMenu, void *pImeMenu, DWORD dwSize, DWORD *pdwResult) = 0;
    virtual HRESULT WINAPI GetImeMenuItemsW(HIMC_ hIMC, DWORD dwFlags, DWORD dwType, void *pImeParentMenu, void *pImeMenu, DWORD dwSize, DWORD *pdwResult) = 0;
    virtual HRESULT WINAPI EnumInputContext(DWORD idThread, void **ppEnum) = 0;
};

struct IActiveIMMMessagePumpOwner_ : tt::IUnknown {
    virtual HRESULT WINAPI Start() = 0;
    virtual HRESULT WINAPI End() = 0;
    virtual HRESULT WINAPI OnTranslateMessage(const MSG_ *pMsg) = 0;
    virtual HRESULT WINAPI Pause(DWORD *pdwCookie) = 0;
    virtual HRESULT WINAPI Resume(DWORD dwCookie) = 0;
};

class ActiveIMMAppImpl;
static pthread_mutex_t g_aimm_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<ActiveIMMAppImpl *> g_live_aimms;
static std::atomic<size_t> g_live_aimms_count{0};

class ActiveIMMAppImpl final : public IActiveIMMApp_ {
    struct PumpTearOff final : public IActiveIMMMessagePumpOwner_ {
        ActiveIMMAppImpl *owner_;
        explicit PumpTearOff(ActiveIMMAppImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI Start() override { pthread_mutex_lock(&owner_->mu_); owner_->pump_started_ = true; pthread_mutex_unlock(&owner_->mu_); return S_OK; }
        HRESULT WINAPI End() override { pthread_mutex_lock(&owner_->mu_); owner_->pump_started_ = false; pthread_mutex_unlock(&owner_->mu_); return S_OK; }
        HRESULT WINAPI OnTranslateMessage(const MSG_ *pMsg) override { return tt_probe_read_obj(pMsg) ? S_FALSE : E_INVALIDARG; }
        HRESULT WINAPI Pause(DWORD *pdwCookie) override
        {
            if (!tt_probe_write_obj(pdwCookie)) return E_POINTER;
            pthread_mutex_lock(&owner_->mu_);
            DWORD c = owner_->next_cookie_++;
            pthread_mutex_unlock(&owner_->mu_);
            *pdwCookie = c;
            return S_OK;
        }
        HRESULT WINAPI Resume(DWORD) override { return S_OK; }
    };

    struct ImcState {
        BOOL open = FALSE;
        DWORD conv = 0;
        DWORD sent = 0;
        POINT_ status_pos = { 0, 0 };
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    PumpTearOff pump_;
    bool active_ = false;
    bool pump_started_ = false;
    DWORD next_cookie_ = 1;
    uintptr_t next_imc_ = 0x51000;
    struct RegWordEntry {
        HKL_ hkl = nullptr;
        DWORD style = 0;
        std::u16string reading;
        std::u16string word;
    };
    struct EnumRegWordAImpl final : tt::IUnknown {
        struct REGISTERWORDA_ { char *lpReading; char *lpWord; };
        LONG refs_ = 1;
        pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
        std::vector<RegWordEntry> entries_;
        size_t pos_ = 0;
        explicit EnumRegWordAImpl(std::vector<RegWordEntry> e, size_t p = 0) : entries_(std::move(e)), pos_(p) {}
        ~EnumRegWordAImpl() { pthread_mutex_destroy(&mu_); }
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
        {
            if (!tt_probe_out_ptr(ppv)) return E_POINTER;
            GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
            static constexpr GUID kIID = { 0x08c03412, 0xf96b, 0x11d0, { 0xa4, 0x75, 0x00, 0xaa, 0x00, 0x6b, 0xcc, 0x59 } };
            if (id == IID_IUnknown || id == kIID) { return p2_addref_poke(ppv, this, this); }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
        virtual HRESULT WINAPI Clone(void **ppEnum)
        {
            if (!tt_probe_out_ptr(ppEnum)) return E_POINTER;
            size_t p = 0;
            { tt::SysvScopedLock lk(mu_); p = pos_; }
            return p2_publish_com(ppEnum, new (std::nothrow) EnumRegWordAImpl(entries_, p));
        }
        static void cotask_free_cb(void *p) { tt_CoTaskMemFree(p); }
        struct CursorRollback {
            pthread_mutex_t *mu;
            size_t *pos;
            size_t start;
            size_t end;
            static void rollback(void *p) {
                auto *r = static_cast<CursorRollback *>(p);
                if (!tt_unwind_ending) {
                    tt::SysvScopedLock lk(*r->mu);
                    if (*r->pos == r->end) *r->pos = r->start;
                }
                delete r;
            }
        };
        virtual HRESULT WINAPI Next(ULONG ulCount, REGISTERWORDA_ *rg, ULONG *pcFetched)
        {
            if (ulCount > 1 && !pcFetched) return E_INVALIDARG;
            if (pcFetched && !p2_poke(pcFetched, (ULONG)0)) return E_POINTER;
            if (ulCount) {
                size_t bytes = 0;
                if (!rg || !tt::checked_mul((size_t)ulCount, sizeof(REGISTERWORDA_), &bytes) || !tt_mem_writable(rg, bytes))
                    return E_POINTER;
            }
            tt::SelfPin<tt::IUnknown> self_pin(this);
            tt::BoxVec<REGISTERWORDA_> out;
            tt::Box<std::pair<std::string, std::string>> tmp_strs;
            auto *rb = new (std::nothrow) CursorRollback{ &mu_, &pos_, 0, 0 };
            if (!out.v || !tmp_strs.p || !rb) { delete rb; return E_OUTOFMEMORY; }
            bool oom = false;
            size_t start = 0, take = 0, end = 0;
            {
                tt::SysvScopedLock lk(mu_);
                start = pos_;
                size_t avail = pos_ < entries_.size() ? entries_.size() - pos_ : 0;
                take = (size_t)ulCount < avail ? (size_t)ulCount : avail;
                if (take && !tt::try_vec_grow(*out.v, take)) {
                    oom = true;
                } else {
                    pos_ += take;
                    end = pos_;
                }
            }
            if (oom) { delete rb; return E_OUTOFMEMORY; }
            if (!take) { delete rb; return ulCount == 0 ? S_OK : S_FALSE; }
            rb->start = start;
            rb->end = end;
            tt::CallRefs refs;
            refs.hold(rb, CursorRollback::rollback);
            for (size_t i = 0; i < take; i++) {
                const auto &e = entries_[start + i];
                tmp_strs->first = tt_u16_to_acp(e.reading);
                tmp_strs->second = tt_u16_to_acp(e.word);
                char *pr = (char *)tt_CoTaskMemAlloc(tmp_strs->first.size() + 1);
                if (!pr) return E_OUTOFMEMORY;
                refs.hold(pr, cotask_free_cb);
                char *pw = (char *)tt_CoTaskMemAlloc(tmp_strs->second.size() + 1);
                if (!pw) return E_OUTOFMEMORY;
                refs.hold(pw, cotask_free_cb);
                memcpy(pr, tmp_strs->first.c_str(), tmp_strs->first.size() + 1);
                memcpy(pw, tmp_strs->second.c_str(), tmp_strs->second.size() + 1);
                out.v->push_back({ pr, pw });
            }
            ULONG got = (ULONG)out.v->size();
            const size_t copy_bytes = out.v->size() * sizeof(REGISTERWORDA_);
            bool ok = !pcFetched || p2_poke(pcFetched, got);
            bool wrote_out = false;
            if (ok && copy_bytes) {
                wrote_out = true;
                ok = tt_poke_copy(rg, out.v->data(), copy_bytes);
            }
            if (!ok) {
                refs.give(rb);
                CursorRollback::rollback(rb);
                if (wrote_out) tt_poke_zero_rollback(rg, copy_bytes);
                if (pcFetched) (void)p2_poke(pcFetched, (ULONG)0);
                return E_POINTER;
            }
            refs.give(rb);
            delete rb;
            for (const auto &x : *out.v) { refs.give(x.lpReading); refs.give(x.lpWord); }
            return got == ulCount ? S_OK : S_FALSE;
        }
        virtual HRESULT WINAPI Reset() { pthread_mutex_lock(&mu_); pos_ = 0; pthread_mutex_unlock(&mu_); return S_OK; }
        virtual HRESULT WINAPI Skip(ULONG ulCount)
        {
            pthread_mutex_lock(&mu_);
            bool ok = ulCount <= entries_.size() - pos_;
            pos_ = ok ? pos_ + ulCount : entries_.size();
            pthread_mutex_unlock(&mu_);
            return ok ? S_OK : S_FALSE;
        }
    };
    struct EnumRegWordWImpl final : tt::IUnknown {
        struct REGISTERWORDW_ { WCHAR *lpReading; WCHAR *lpWord; };
        LONG refs_ = 1;
        pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
        std::vector<RegWordEntry> entries_;
        size_t pos_ = 0;
        explicit EnumRegWordWImpl(std::vector<RegWordEntry> e, size_t p = 0) : entries_(std::move(e)), pos_(p) {}
        ~EnumRegWordWImpl() { pthread_mutex_destroy(&mu_); }
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
        {
            if (!tt_probe_out_ptr(ppv)) return E_POINTER;
            GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
            static constexpr GUID kIID = { 0x4955dd31, 0xb159, 0x11d0, { 0x8f, 0xcf, 0x00, 0xaa, 0x00, 0x6b, 0xcc, 0x59 } };
            if (id == IID_IUnknown || id == kIID) { return p2_addref_poke(ppv, this, this); }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
        virtual HRESULT WINAPI Clone(void **ppEnum)
        {
            if (!tt_probe_out_ptr(ppEnum)) return E_POINTER;
            size_t p = 0;
            { tt::SysvScopedLock lk(mu_); p = pos_; }
            return p2_publish_com(ppEnum, new (std::nothrow) EnumRegWordWImpl(entries_, p));
        }
        virtual HRESULT WINAPI Next(ULONG ulCount, REGISTERWORDW_ *rg, ULONG *pcFetched)
        {
            if (ulCount > 1 && !pcFetched) return E_INVALIDARG;
            if (pcFetched && !p2_poke(pcFetched, (ULONG)0)) return E_POINTER;
            if (ulCount) {
                size_t bytes = 0;
                if (!rg || !tt::checked_mul((size_t)ulCount, sizeof(REGISTERWORDW_), &bytes) || !tt_mem_writable(rg, bytes))
                    return E_POINTER;
            }
            tt::SelfPin<tt::IUnknown> self_pin(this);
            tt::BoxVec<REGISTERWORDW_> out;
            auto *rb = new (std::nothrow) EnumRegWordAImpl::CursorRollback{ &mu_, &pos_, 0, 0 };
            if (!out.v || !rb) { delete rb; return E_OUTOFMEMORY; }
            bool oom = false;
            size_t start = 0, take = 0, end = 0;
            {
                tt::SysvScopedLock lk(mu_);
                start = pos_;
                size_t avail = pos_ < entries_.size() ? entries_.size() - pos_ : 0;
                take = (size_t)ulCount < avail ? (size_t)ulCount : avail;
                if (take && !tt::try_vec_grow(*out.v, take)) {
                    oom = true;
                } else {
                    pos_ += take;
                    end = pos_;
                }
            }
            if (oom) { delete rb; return E_OUTOFMEMORY; }
            if (!take) { delete rb; return ulCount == 0 ? S_OK : S_FALSE; }
            rb->start = start;
            rb->end = end;
            tt::CallRefs refs;
            refs.hold(rb, EnumRegWordAImpl::CursorRollback::rollback);
            for (size_t i = 0; i < take; i++) {
                const auto &e = entries_[start + i];
                WCHAR *pr = (WCHAR *)tt_CoTaskMemAlloc((e.reading.size() + 1) * sizeof(WCHAR));
                if (!pr) return E_OUTOFMEMORY;
                refs.hold(pr, EnumRegWordAImpl::cotask_free_cb);
                WCHAR *pw = (WCHAR *)tt_CoTaskMemAlloc((e.word.size() + 1) * sizeof(WCHAR));
                if (!pw) return E_OUTOFMEMORY;
                refs.hold(pw, EnumRegWordAImpl::cotask_free_cb);
                memcpy(pr, e.reading.c_str(), (e.reading.size() + 1) * sizeof(WCHAR));
                memcpy(pw, e.word.c_str(), (e.word.size() + 1) * sizeof(WCHAR));
                out.v->push_back({ pr, pw });
            }
            ULONG got = (ULONG)out.v->size();
            const size_t copy_bytes = out.v->size() * sizeof(REGISTERWORDW_);
            bool ok = !pcFetched || p2_poke(pcFetched, got);
            bool wrote_out = false;
            if (ok && copy_bytes) {
                wrote_out = true;
                ok = tt_poke_copy(rg, out.v->data(), copy_bytes);
            }
            if (!ok) {
                refs.give(rb);
                EnumRegWordAImpl::CursorRollback::rollback(rb);
                if (wrote_out) tt_poke_zero_rollback(rg, copy_bytes);
                if (pcFetched) (void)p2_poke(pcFetched, (ULONG)0);
                return E_POINTER;
            }
            refs.give(rb);
            delete rb;
            for (const auto &x : *out.v) { refs.give(x.lpReading); refs.give(x.lpWord); }
            return got == ulCount ? S_OK : S_FALSE;
        }
        virtual HRESULT WINAPI Reset() { pthread_mutex_lock(&mu_); pos_ = 0; pthread_mutex_unlock(&mu_); return S_OK; }
        virtual HRESULT WINAPI Skip(ULONG ulCount)
        {
            pthread_mutex_lock(&mu_);
            bool ok = ulCount <= entries_.size() - pos_;
            pos_ = ok ? pos_ + ulCount : entries_.size();
            pthread_mutex_unlock(&mu_);
            return ok ? S_OK : S_FALSE;
        }
    };
    struct EnumInputContextImpl final : tt::IUnknown {
        LONG refs_ = 1;
        pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
        std::vector<HIMC_> handles_;
        size_t pos_ = 0;
        explicit EnumInputContextImpl(std::vector<HIMC_> h, size_t p = 0) : handles_(std::move(h)), pos_(p) {}
        ~EnumInputContextImpl() { pthread_mutex_destroy(&mu_); }
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
        {
            if (!tt_probe_out_ptr(ppv)) return E_POINTER;
            GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
            static constexpr GUID kIID = { 0x09b5eab0, 0xf997, 0x11d1, { 0x93, 0xd4, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e } };
            if (id == IID_IUnknown || id == kIID) { return p2_addref_poke(ppv, this, this); }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
        virtual HRESULT WINAPI Clone(void **ppEnum)
        {
            if (!tt_probe_out_ptr(ppEnum)) return E_POINTER;
            size_t p = 0;
            { tt::SysvScopedLock lk(mu_); p = pos_; }
            return p2_publish_com(ppEnum, new (std::nothrow) EnumInputContextImpl(handles_, p));
        }
        virtual HRESULT WINAPI Next(ULONG ulCount, HIMC_ *rg, ULONG *pcFetched)
        {
            if (ulCount > 1 && !pcFetched) return E_INVALIDARG;
            if (pcFetched && !p2_poke(pcFetched, (ULONG)0)) return E_POINTER;
            if (ulCount) {
                size_t bytes = 0;
                if (!rg || !tt::checked_mul((size_t)ulCount, sizeof(HIMC_), &bytes) || !tt_mem_writable(rg, bytes))
                    return E_POINTER;
            }
            size_t start = 0, take = 0, end = 0;
            {
                tt::SysvScopedLock lk(mu_);
                start = pos_;
                size_t avail = pos_ < handles_.size() ? handles_.size() - pos_ : 0;
                take = (size_t)ulCount < avail ? (size_t)ulCount : avail;
                pos_ += take;
                end = pos_;
            }
            ULONG got = (ULONG)take;
            const size_t copy_bytes = take * sizeof(HIMC_);
            bool ok = !pcFetched || p2_poke(pcFetched, got);
            bool wrote_out = false;
            if (ok && copy_bytes) {
                wrote_out = true;
                ok = tt_poke_copy(rg, handles_.data() + start, copy_bytes);
            }
            if (!ok) {
                if (take) {
                    tt::SysvScopedLock lk(mu_);
                    if (pos_ == end) pos_ = start;
                }
                if (wrote_out) tt_poke_zero_rollback(rg, copy_bytes);
                if (pcFetched) (void)p2_poke(pcFetched, (ULONG)0);
                return E_POINTER;
            }
            return got == ulCount ? S_OK : S_FALSE;
        }
        virtual HRESULT WINAPI Reset() { pthread_mutex_lock(&mu_); pos_ = 0; pthread_mutex_unlock(&mu_); return S_OK; }
        virtual HRESULT WINAPI Skip(ULONG ulCount)
        {
            pthread_mutex_lock(&mu_);
            bool ok = ulCount <= handles_.size() - pos_;
            pos_ = ok ? pos_ + ulCount : handles_.size();
            pthread_mutex_unlock(&mu_);
            return ok ? S_OK : S_FALSE;
        }
    };

    std::unordered_map<uintptr_t, ImcState> imcs_;
    std::unordered_map<uintptr_t, HIMC_> hwnd_imc_;
    std::vector<RegWordEntry> reg_words_;

    ~ActiveIMMAppImpl()
    {
        pthread_mutex_lock(&g_aimm_lock);
        g_live_aimms.erase(this);
        g_live_aimms_count.store(g_live_aimms.size(), std::memory_order_release);
        pthread_mutex_unlock(&g_aimm_lock);
        pthread_mutex_destroy(&mu_);
    }

public:
    ActiveIMMAppImpl() : pump_(this)
    {
        pthread_mutex_lock(&g_aimm_lock);
        if (tt::try_hash_insert_probe(g_live_aimms)) {
            g_live_aimms.insert(this);
            g_live_aimms_count.store(g_live_aimms.size(), std::memory_order_release);
        }
        pthread_mutex_unlock(&g_aimm_lock);
    }

    void erase_hwnd(HWND h)
    {
        pthread_mutex_lock(&mu_);
        hwnd_imc_.erase((uintptr_t)h);
        pthread_mutex_unlock(&mu_);
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IActiveIMMApp_) {
            return p2_addref_poke(ppv, static_cast<IActiveIMMApp_ *>(this), this);
        }
        if (id == IID_IActiveIMMMessagePumpOwner_) {
            return p2_addref_poke(ppv, static_cast<IActiveIMMMessagePumpOwner_ *>(&pump_), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }

    HRESULT WINAPI AssociateContext(HWND hWnd, HIMC_ hIME, HIMC_ *phPrev) override
    {
        if (!tt_probe_write_obj(phPrev)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        HIMC_ prev = nullptr;
        auto it = hwnd_imc_.find((uintptr_t)hWnd);
        if (it != hwnd_imc_.end()) {
            prev = it->second;
            it->second = hIME;
        } else {
            if (!tt::try_hash_insert_probe(hwnd_imc_)) {
                pthread_mutex_unlock(&mu_);
                return E_OUTOFMEMORY;
            }
            hwnd_imc_.emplace((uintptr_t)hWnd, hIME);
        }
        pthread_mutex_unlock(&mu_);
        *phPrev = prev;
        return S_OK;
    }
    HRESULT WINAPI ConfigureIMEA(HKL_, HWND, DWORD, void *) override { return S_OK; }
    HRESULT WINAPI ConfigureIMEW(HKL_, HWND, DWORD, void *) override { return S_OK; }
    HRESULT WINAPI CreateContext(HIMC_ *phIMC) override
    {
        if (!tt_probe_write_obj(phIMC)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        if (!tt::try_hash_insert_probe(imcs_)) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        uintptr_t h = next_imc_;
        next_imc_ += 4;
        imcs_.emplace(h, ImcState{});
        pthread_mutex_unlock(&mu_);
        *phIMC = (HIMC_)h;
        return S_OK;
    }
    HRESULT WINAPI DestroyContext(HIMC_ hIME) override
    {
        pthread_mutex_lock(&mu_);
        size_t n = imcs_.erase((uintptr_t)hIME);
        pthread_mutex_unlock(&mu_);
        return n ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI EnumRegisterWordA(HKL_ hkl, char *szReading, DWORD dwStyle, char *szRegister, void *, void **pEnum) override
    {
        if (!tt_probe_out_ptr(pEnum)) return E_POINTER;
        std::string r, w;
        if (szReading && !tt_read_guest_astr(szReading, r)) return E_INVALIDARG;
        if (szRegister && !tt_read_guest_astr(szRegister, w)) return E_INVALIDARG;
        std::u16string ru = szReading ? tt_acp_to_u16(r) : std::u16string();
        std::u16string wu = szRegister ? tt_acp_to_u16(w) : std::u16string();
        std::vector<RegWordEntry> matched;
        {
            tt::SysvScopedLock lk(mu_);
            for (const auto &e : reg_words_) {
                if (hkl && e.hkl && e.hkl != hkl) continue;
                if (dwStyle && e.style != dwStyle) continue;
                if (szReading && !ru.empty() && e.reading != ru) continue;
                if (szRegister && !wu.empty() && e.word != wu) continue;
                RegWordEntry cp;
                cp.hkl = e.hkl;
                cp.style = e.style;
                if (!tt::try_str_reserve(cp.reading, e.reading.size()) ||
                    !tt::try_str_reserve(cp.word, e.word.size()) ||
                    !tt::try_vec_grow(matched, matched.size() + 1u))
                    return E_OUTOFMEMORY;
                cp.reading = e.reading;
                cp.word = e.word;
                matched.push_back(std::move(cp));
            }
        }
        return p2_publish_com(pEnum, new (std::nothrow) EnumRegWordAImpl(std::move(matched)));
    }
    HRESULT WINAPI EnumRegisterWordW(HKL_ hkl, WCHAR *szReading, DWORD dwStyle, WCHAR *szRegister, void *, void **pEnum) override
    {
        if (!tt_probe_out_ptr(pEnum)) return E_POINTER;
        std::u16string ru, wu;
        if (szReading && !tt_read_guest_wstr(szReading, ru)) return E_INVALIDARG;
        if (szRegister && !tt_read_guest_wstr(szRegister, wu)) return E_INVALIDARG;
        std::vector<RegWordEntry> matched;
        {
            tt::SysvScopedLock lk(mu_);
            for (const auto &e : reg_words_) {
                if (hkl && e.hkl && e.hkl != hkl) continue;
                if (dwStyle && e.style != dwStyle) continue;
                if (szReading && !ru.empty() && e.reading != ru) continue;
                if (szRegister && !wu.empty() && e.word != wu) continue;
                RegWordEntry cp;
                cp.hkl = e.hkl;
                cp.style = e.style;
                if (!tt::try_str_reserve(cp.reading, e.reading.size()) ||
                    !tt::try_str_reserve(cp.word, e.word.size()) ||
                    !tt::try_vec_grow(matched, matched.size() + 1u))
                    return E_OUTOFMEMORY;
                cp.reading = e.reading;
                cp.word = e.word;
                matched.push_back(std::move(cp));
            }
        }
        return p2_publish_com(pEnum, new (std::nothrow) EnumRegWordWImpl(std::move(matched)));
    }
    HRESULT WINAPI EscapeA(HKL_, HIMC_, UINT, void *, LRESULT *plResult) override { if (plResult) { if (!tt_probe_write_obj(plResult)) return E_POINTER; *plResult = 0; } return S_OK; }
    HRESULT WINAPI EscapeW(HKL_, HIMC_, UINT, void *, LRESULT *plResult) override { if (plResult) { if (!tt_probe_write_obj(plResult)) return E_POINTER; *plResult = 0; } return S_OK; }
    HRESULT WINAPI GetCandidateListA(HIMC_, DWORD, UINT, void *, UINT *puCopied) override { if (puCopied) { if (!tt_probe_write_obj(puCopied)) return E_POINTER; *puCopied = 0; } return S_OK; }
    HRESULT WINAPI GetCandidateListW(HIMC_, DWORD, UINT, void *, UINT *puCopied) override { if (puCopied) { if (!tt_probe_write_obj(puCopied)) return E_POINTER; *puCopied = 0; } return S_OK; }
    HRESULT WINAPI GetCandidateListCountA(HIMC_, DWORD *ls, DWORD *bl) override { if (ls && !tt_probe_write_obj(ls)) return E_POINTER; if (bl && !tt_probe_write_obj(bl)) return E_POINTER; if (ls) *ls = 0; if (bl) *bl = 0; return S_OK; }
    HRESULT WINAPI GetCandidateListCountW(HIMC_, DWORD *ls, DWORD *bl) override { if (ls && !tt_probe_write_obj(ls)) return E_POINTER; if (bl && !tt_probe_write_obj(bl)) return E_POINTER; if (ls) *ls = 0; if (bl) *bl = 0; return S_OK; }
    HRESULT WINAPI GetCandidateWindow(HIMC_, DWORD, void *) override { return E_FAIL; }
    HRESULT WINAPI GetCompositionFontA(HIMC_, void *) override { return E_FAIL; }
    HRESULT WINAPI GetCompositionFontW(HIMC_, void *) override { return E_FAIL; }
    HRESULT WINAPI GetCompositionStringA(HIMC_, DWORD, DWORD, LONG *plCopied, void *) override { if (plCopied) { if (!tt_probe_write_obj(plCopied)) return E_POINTER; *plCopied = 0; } return S_OK; }
    HRESULT WINAPI GetCompositionStringW(HIMC_, DWORD, DWORD, LONG *plCopied, void *) override { if (plCopied) { if (!tt_probe_write_obj(plCopied)) return E_POINTER; *plCopied = 0; } return S_OK; }
    HRESULT WINAPI GetCompositionWindow(HIMC_, void *) override { return E_FAIL; }
    HRESULT WINAPI GetContext(HWND hWnd, HIMC_ *phIMC) override
    {
        if (!tt_probe_write_obj(phIMC)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        auto it = hwnd_imc_.find((uintptr_t)hWnd);
        HIMC_ imc = (it != hwnd_imc_.end()) ? it->second : nullptr;
        pthread_mutex_unlock(&mu_);
        *phIMC = imc;
        return S_OK;
    }
    HRESULT WINAPI GetConversionListA(HKL_, HIMC_, char *, UINT, UINT, void *, UINT *c) override { if (c) { if (!tt_probe_write_obj(c)) return E_POINTER; *c = 0; } return S_OK; }
    HRESULT WINAPI GetConversionListW(HKL_, HIMC_, WCHAR *, UINT, UINT, void *, UINT *c) override { if (c) { if (!tt_probe_write_obj(c)) return E_POINTER; *c = 0; } return S_OK; }
    HRESULT WINAPI GetConversionStatus(HIMC_ hIMC, DWORD *pConv, DWORD *pSent) override
    {
        if (pConv && !tt_probe_write_obj(pConv)) return E_POINTER;
        if (pSent && !tt_probe_write_obj(pSent)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        auto it = imcs_.find((uintptr_t)hIMC);
        DWORD c = (it != imcs_.end()) ? it->second.conv : 0;
        DWORD s = (it != imcs_.end()) ? it->second.sent : 0;
        pthread_mutex_unlock(&mu_);
        if (pConv) *pConv = c;
        if (pSent) *pSent = s;
        return S_OK;
    }
    HRESULT WINAPI GetDefaultIMEWnd(HWND hWnd, HWND *phDefWnd) override
    {
        if (!tt_probe_write_obj(phDefWnd)) return E_POINTER;
        typedef HWND (WINAPI *imm_def_t)(HWND);
        imm_def_t fn = lookup_api<imm_def_t, "imm32", "ImmGetDefaultIMEWnd">();
        *phDefWnd = fn ? fn(hWnd) : nullptr;
        return S_OK;
    }
    HRESULT WINAPI GetDescriptionA(HKL_, UINT, char *, UINT *c) override { if (c) { if (!tt_probe_write_obj(c)) return E_POINTER; *c = 0; } return S_OK; }
    HRESULT WINAPI GetDescriptionW(HKL_, UINT, WCHAR *, UINT *c) override { if (c) { if (!tt_probe_write_obj(c)) return E_POINTER; *c = 0; } return S_OK; }
    HRESULT WINAPI GetGuideLineA(HIMC_, DWORD, DWORD, char *, DWORD *r) override { if (r) { if (!tt_probe_write_obj(r)) return E_POINTER; *r = 0; } return S_OK; }
    HRESULT WINAPI GetGuideLineW(HIMC_, DWORD, DWORD, WCHAR *, DWORD *r) override { if (r) { if (!tt_probe_write_obj(r)) return E_POINTER; *r = 0; } return S_OK; }
    HRESULT WINAPI GetIMEFileNameA(HKL_, UINT, char *, UINT *c) override { if (c) { if (!tt_probe_write_obj(c)) return E_POINTER; *c = 0; } return S_OK; }
    HRESULT WINAPI GetIMEFileNameW(HKL_, UINT, WCHAR *, UINT *c) override { if (c) { if (!tt_probe_write_obj(c)) return E_POINTER; *c = 0; } return S_OK; }
    HRESULT WINAPI GetOpenStatus(HIMC_ hIMC) override
    {
        pthread_mutex_lock(&mu_);
        auto it = imcs_.find((uintptr_t)hIMC);
        BOOL o = (it != imcs_.end()) ? it->second.open : FALSE;
        pthread_mutex_unlock(&mu_);
        return o ? S_OK : S_FALSE;
    }
    HRESULT WINAPI GetProperty(HKL_, DWORD, DWORD *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI GetRegisterWordStyleA(HKL_, UINT, void *, UINT *c) override { if (c) { if (!tt_probe_write_obj(c)) return E_POINTER; *c = 0; } return S_OK; }
    HRESULT WINAPI GetRegisterWordStyleW(HKL_, UINT, void *, UINT *c) override { if (c) { if (!tt_probe_write_obj(c)) return E_POINTER; *c = 0; } return S_OK; }
    HRESULT WINAPI GetStatusWindowPos(HIMC_ hIMC, POINT_ *ppt) override
    {
        if (!tt_probe_write_obj(ppt)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        auto it = imcs_.find((uintptr_t)hIMC);
        POINT_ pt = (it != imcs_.end()) ? it->second.status_pos : POINT_{ 0, 0 };
        pthread_mutex_unlock(&mu_);
        *ppt = pt;
        return S_OK;
    }
    HRESULT WINAPI GetVirtualKey(HWND, UINT *vk) override { if (!tt_probe_write_obj(vk)) return E_POINTER; *vk = 0; return S_OK; }
    HRESULT WINAPI InstallIMEA(char *szIMEFileName, char *szLayoutText, HKL_ *h) override
    {
        if (!tt_probe_write_obj(h)) return E_POINTER;
        *h = nullptr;
        std::string fn, lt;
        if (!szIMEFileName || !tt_read_guest_astr(szIMEFileName, fn) || fn.empty()) return E_INVALIDARG;
        if (!szLayoutText || !tt_read_guest_astr(szLayoutText, lt) || lt.empty()) return E_INVALIDARG;
        auto pInst = lookup_api<HKL_ (WINAPI *)(const char *, const char *), "imm32", "ImmInstallIMEA">();
        if (!pInst) return E_FAIL;
        HKL_ res = pInst(fn.c_str(), lt.c_str());
        if (!res) return E_FAIL;
        *h = res;
        return S_OK;
    }
    HRESULT WINAPI InstallIMEW(WCHAR *szIMEFileName, WCHAR *szLayoutText, HKL_ *h) override
    {
        if (!tt_probe_write_obj(h)) return E_POINTER;
        *h = nullptr;
        std::u16string fn, lt;
        if (!szIMEFileName || !tt_read_guest_wstr(szIMEFileName, fn) || fn.empty()) return E_INVALIDARG;
        if (!szLayoutText || !tt_read_guest_wstr(szLayoutText, lt) || lt.empty()) return E_INVALIDARG;
        auto pInst = lookup_api<HKL_ (WINAPI *)(const WCHAR *, const WCHAR *), "imm32", "ImmInstallIMEW">();
        if (!pInst) return E_FAIL;
        HKL_ res = pInst((const WCHAR *)fn.c_str(), (const WCHAR *)lt.c_str());
        if (!res) return E_FAIL;
        *h = res;
        return S_OK;
    }
    HRESULT WINAPI IsIME(HKL_) override { return S_FALSE; }
    HRESULT WINAPI IsUIMessageA(HWND, UINT, WPARAM, LPARAM) override { return S_FALSE; }
    HRESULT WINAPI IsUIMessageW(HWND, UINT, WPARAM, LPARAM) override { return S_FALSE; }
    HRESULT WINAPI NotifyIME(HIMC_, DWORD, DWORD, DWORD) override { return S_OK; }
    HRESULT WINAPI RegisterWordA(HKL_ hkl, char *szReading, DWORD dwStyle, char *szRegister) override
    {
        std::string r, w;
        if (szReading && !tt_read_guest_astr(szReading, r)) return E_INVALIDARG;
        if (!szRegister || !tt_read_guest_astr(szRegister, w) || w.empty()) return E_INVALIDARG;
        RegWordEntry e{ hkl, dwStyle, tt_acp_to_u16(r), tt_acp_to_u16(w) };
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(reg_words_, reg_words_.size() + 1u)) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        reg_words_.push_back(std::move(e));
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI RegisterWordW(HKL_ hkl, WCHAR *szReading, DWORD dwStyle, WCHAR *szRegister) override
    {
        std::u16string r, w;
        if (szReading && !tt_read_guest_wstr(szReading, r)) return E_INVALIDARG;
        if (!szRegister || !tt_read_guest_wstr(szRegister, w) || w.empty()) return E_INVALIDARG;
        RegWordEntry e{ hkl, dwStyle, std::move(r), std::move(w) };
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(reg_words_, reg_words_.size() + 1u)) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        reg_words_.push_back(std::move(e));
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI ReleaseContext(HWND, HIMC_) override { return S_OK; }
    HRESULT WINAPI SetCandidateWindow(HIMC_, void *) override { return S_OK; }
    HRESULT WINAPI SetCompositionFontA(HIMC_, void *) override { return S_OK; }
    HRESULT WINAPI SetCompositionFontW(HIMC_, void *) override { return S_OK; }
    HRESULT WINAPI SetCompositionStringA(HIMC_, DWORD, void *, DWORD, void *, DWORD) override { return S_OK; }
    HRESULT WINAPI SetCompositionStringW(HIMC_, DWORD, void *, DWORD, void *, DWORD) override { return S_OK; }
    HRESULT WINAPI SetCompositionWindow(HIMC_, void *) override { return S_OK; }
    HRESULT WINAPI SetConversionStatus(HIMC_ hIMC, DWORD c, DWORD s) override
    {
        pthread_mutex_lock(&mu_);
        auto it = imcs_.find((uintptr_t)hIMC);
        if (it != imcs_.end()) { it->second.conv = c; it->second.sent = s; }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetOpenStatus(HIMC_ hIMC, BOOL fOpen) override
    {
        pthread_mutex_lock(&mu_);
        auto it = imcs_.find((uintptr_t)hIMC);
        if (it != imcs_.end()) it->second.open = fOpen ? TRUE : FALSE;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetStatusWindowPos(HIMC_ hIMC, POINT_ *ppt) override
    {
        if (!tt_probe_read_obj(ppt)) return E_POINTER;
        POINT_ pt = *ppt;
        pthread_mutex_lock(&mu_);
        auto it = imcs_.find((uintptr_t)hIMC);
        if (it != imcs_.end()) it->second.status_pos = pt;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SimulateHotKey(HWND, DWORD) override { return S_OK; }
    HRESULT WINAPI UnregisterWordA(HKL_ hkl, char *szReading, DWORD dwStyle, char *szRegister) override
    {
        std::string r, w;
        if (szReading && !tt_read_guest_astr(szReading, r)) return E_INVALIDARG;
        if (!szRegister || !tt_read_guest_astr(szRegister, w) || w.empty()) return E_INVALIDARG;
        std::u16string ru = tt_acp_to_u16(r), wu = tt_acp_to_u16(w);
        bool removed = false;
        pthread_mutex_lock(&mu_);
        for (auto it = reg_words_.begin(); it != reg_words_.end(); ) {
            if ((!hkl || !it->hkl || it->hkl == hkl) && (!dwStyle || it->style == dwStyle) &&
                (!szReading || it->reading == ru) && it->word == wu) {
                it = reg_words_.erase(it);
                removed = true;
            } else ++it;
        }
        pthread_mutex_unlock(&mu_);
        return removed ? S_OK : S_FALSE;
    }
    HRESULT WINAPI UnregisterWordW(HKL_ hkl, WCHAR *szReading, DWORD dwStyle, WCHAR *szRegister) override
    {
        std::u16string ru, wu;
        if (szReading && !tt_read_guest_wstr(szReading, ru)) return E_INVALIDARG;
        if (!szRegister || !tt_read_guest_wstr(szRegister, wu) || wu.empty()) return E_INVALIDARG;
        bool removed = false;
        pthread_mutex_lock(&mu_);
        for (auto it = reg_words_.begin(); it != reg_words_.end(); ) {
            if ((!hkl || !it->hkl || it->hkl == hkl) && (!dwStyle || it->style == dwStyle) &&
                (!szReading || it->reading == ru) && it->word == wu) {
                it = reg_words_.erase(it);
                removed = true;
            } else ++it;
        }
        pthread_mutex_unlock(&mu_);
        return removed ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Activate(BOOL) override { pthread_mutex_lock(&mu_); active_ = true; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI Deactivate() override { pthread_mutex_lock(&mu_); active_ = false; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI OnDefWindowProc(HWND, UINT, WPARAM, LPARAM, LRESULT *plResult) override { if (plResult) { if (!tt_probe_write_obj(plResult)) return E_POINTER; *plResult = 0; } return S_FALSE; }
    HRESULT WINAPI FilterClientWindows(WORD *, UINT) override { return S_OK; }
    HRESULT WINAPI GetCodePageA(HKL_, UINT *cp) override { if (!tt_probe_write_obj(cp)) return E_POINTER; *cp = 1252; return S_OK; }
    HRESULT WINAPI GetLangId(HKL_, WORD *lid) override { if (!tt_probe_write_obj(lid)) return E_POINTER; *lid = 0x0409; return S_OK; }
    HRESULT WINAPI AssociateContextEx(HWND hWnd, HIMC_ hIMC, DWORD) override
    {
        pthread_mutex_lock(&mu_);
        auto it = hwnd_imc_.find((uintptr_t)hWnd);
        if (it != hwnd_imc_.end()) {
            it->second = hIMC;
        } else {
            if (!tt::try_hash_insert_probe(hwnd_imc_)) {
                pthread_mutex_unlock(&mu_);
                return E_OUTOFMEMORY;
            }
            hwnd_imc_.emplace((uintptr_t)hWnd, hIMC);
        }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI DisableIME(DWORD) override { return S_OK; }
    HRESULT WINAPI GetImeMenuItemsA(HIMC_, DWORD, DWORD, void *, void *, DWORD, DWORD *r) override { if (r) { if (!tt_probe_write_obj(r)) return E_POINTER; *r = 0; } return S_OK; }
    HRESULT WINAPI GetImeMenuItemsW(HIMC_, DWORD, DWORD, void *, void *, DWORD, DWORD *r) override { if (r) { if (!tt_probe_write_obj(r)) return E_POINTER; *r = 0; } return S_OK; }
    HRESULT WINAPI EnumInputContext(DWORD, void **ppEnum) override
    {
        if (!tt_probe_out_ptr(ppEnum)) return E_POINTER;
        std::vector<HIMC_> handles;
        {
            tt::SysvScopedLock lk(mu_);
            if (!tt::try_vec_grow(handles, imcs_.size())) return E_OUTOFMEMORY;
            for (const auto &kv : imcs_) handles.push_back((HIMC_)kv.first);
        }
        return p2_publish_com(ppEnum, new (std::nothrow) EnumInputContextImpl(std::move(handles)));
    }
};

/* ============================================================================
 * 4. oleacc (CAccPropServices) & uiautomationcore (CUIAutomationRegistrar)
 * ============================================================================ */

TT_GUID(CLSID_CAccPropServices_,       0xb5f8350b, 0x0548, 0x48b1, 0xa6, 0xee, 0x88, 0xbd, 0x00, 0xb4, 0xa5, 0xe7);
TT_GUID(IID_IAccPropServices_,         0x6e26e776, 0x04f0, 0x495d, 0x80, 0xe4, 0x33, 0x30, 0x35, 0x2e, 0x31, 0x69);

TT_GUID(CLSID_CUIAutomationRegistrar_, 0x6e29fabf, 0x9977, 0x42d1, 0x8d, 0x0e, 0xca, 0x7e, 0x61, 0xad, 0x87, 0xe6);
TT_GUID(IID_IUIAutomationRegistrar_,   0x8609c4ec, 0x4a1a, 0x4d88, 0xa3, 0x57, 0x5a, 0x66, 0xe0, 0x60, 0xe1, 0xcf);

struct IAccPropServices_ : tt::IUnknown {
    virtual HRESULT WINAPI SetPropValue(const BYTE *pIDString, DWORD dwIDStringLen, GUID idProp, VARIANT var) = 0;
    virtual HRESULT WINAPI SetPropServer(const BYTE *pIDString, DWORD dwIDStringLen, const GUID *paProps, int32_t cProps, tt::IUnknown *pServer, int32_t annoScope) = 0;
    virtual HRESULT WINAPI ClearProps(const BYTE *pIDString, DWORD dwIDStringLen, const GUID *paProps, int32_t cProps) = 0;
    virtual HRESULT WINAPI SetHwndProp(HWND hwnd, DWORD idObject, DWORD idChild, GUID idProp, VARIANT var) = 0;
    virtual HRESULT WINAPI SetHwndPropStr(HWND hwnd, DWORD idObject, DWORD idChild, GUID idProp, const WCHAR *str) = 0;
    virtual HRESULT WINAPI SetHwndPropServer(HWND hwnd, DWORD idObject, DWORD idChild, const GUID *paProps, int32_t cProps, tt::IUnknown *pServer, int32_t annoScope) = 0;
    virtual HRESULT WINAPI ClearHwndProps(HWND hwnd, DWORD idObject, DWORD idChild, const GUID *paProps, int32_t cProps) = 0;
    virtual HRESULT WINAPI ComposeHwndIdentityString(HWND hwnd, DWORD idObject, DWORD idChild, BYTE **ppIDString, DWORD *pdwIDStringLen) = 0;
    virtual HRESULT WINAPI DecomposeHwndIdentityString(const BYTE *pIDString, DWORD dwIDStringLen, HWND *phwnd, DWORD *pidObject, DWORD *pidChild) = 0;
    virtual HRESULT WINAPI SetHmenuProp(HANDLE hmenu, DWORD idChild, GUID idProp, VARIANT var) = 0;
    virtual HRESULT WINAPI SetHmenuPropStr(HANDLE hmenu, DWORD idChild, GUID idProp, const WCHAR *str) = 0;
    virtual HRESULT WINAPI SetHmenuPropServer(HANDLE hmenu, DWORD idChild, const GUID *paProps, int32_t cProps, tt::IUnknown *pServer, int32_t annoScope) = 0;
    virtual HRESULT WINAPI ClearHmenuProps(HANDLE hmenu, DWORD idChild, const GUID *paProps, int32_t cProps) = 0;
    virtual HRESULT WINAPI ComposeHmenuIdentityString(HANDLE hmenu, DWORD idChild, BYTE **ppIDString, DWORD *pdwIDStringLen) = 0;
    virtual HRESULT WINAPI DecomposeHmenuIdentityString(const BYTE *pIDString, DWORD dwIDStringLen, HANDLE *phmenu, DWORD *pidChild) = 0;
};

struct alignas(8) HwndIdentityWire {
    uint32_t magic; /* 1 for HWND */
    uint32_t pad;
    uint64_t hwnd;
    uint32_t idObject;
    uint32_t idChild;
};
static_assert(sizeof(HwndIdentityWire) == 24, "HwndIdentityWire cross-arch size");
static_assert(offsetof(HwndIdentityWire, magic) == 0 && offsetof(HwndIdentityWire, hwnd) == 8 &&
              offsetof(HwndIdentityWire, idObject) == 16 && offsetof(HwndIdentityWire, idChild) == 20,
              "HwndIdentityWire cross-arch offsets");
struct alignas(8) HmenuIdentityWire {
    uint32_t magic; /* 2 for HMENU */
    uint32_t pad;
    uint64_t hmenu;
    uint32_t idChild;
    uint32_t pad2;
};
static_assert(sizeof(HmenuIdentityWire) == 24, "HmenuIdentityWire cross-arch size");
static_assert(offsetof(HmenuIdentityWire, magic) == 0 && offsetof(HmenuIdentityWire, hmenu) == 8 &&
              offsetof(HmenuIdentityWire, idChild) == 16,
              "HmenuIdentityWire cross-arch offsets");

class AccPropServicesImpl final : public IAccPropServices_ {
    struct PropEntry {
        VARIANT val;
        tt::IUnknown *server = nullptr;
        int32_t scope = 0;
        PropEntry() { tt_VariantInit(&val); }
    };
    struct Key {
        std::string id_str;
        GuidKey prop;
        bool operator<(const Key &o) const
        {
            if (id_str != o.id_str) return id_str < o.id_str;
            return prop < o.prop;
        }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::map<Key, PropEntry> props_;

    static std::string make_hwnd_id(HWND hwnd, DWORD idObject, DWORD idChild)
    {
        HwndIdentityWire w;
        memset(&w, 0, sizeof(w));
        w.magic = 1u;
        w.hwnd = (uint64_t)(uintptr_t)hwnd;
        w.idObject = idObject;
        w.idChild = idChild;
        return std::string((const char *)&w, sizeof(w));
    }
    static std::string make_hmenu_id(HANDLE hmenu, DWORD idChild)
    {
        HmenuIdentityWire w;
        memset(&w, 0, sizeof(w));
        w.magic = 2u;
        w.hmenu = (uint64_t)(uintptr_t)hmenu;
        w.idChild = idChild;
        return std::string((const char *)&w, sizeof(w));
    }

    HRESULT store_value(const std::string &id_str, const GUID &idProp, const VARIANT &var)
    {
        tt::SelfPin<tt::IUnknown> self_pin(this);
        VARIANT copy;
        tt_VariantInit(&copy);
        HRESULT hr;
        { tt::AppCall app; hr = tt_VariantCopy(&copy, &var); }
        if (hr < 0) return hr;
        VARIANT old_val;
        tt_VariantInit(&old_val);
        tt::IUnknown *old_srv = nullptr;
        Key k;
        if (!tt::try_str_reserve(k.id_str, id_str.size())) {
            { tt::AppCall app; tt_VariantClear(&copy); }
            return E_OUTOFMEMORY;
        }
        k.id_str = id_str;
        k.prop = GuidKey{ idProp };
        pthread_mutex_lock(&mu_);
        auto it = props_.find(k);
        if (it == props_.end()) {
            if (!tt::try_alloc_probe(sizeof(decltype(props_)::value_type) + sizeof(void *) * 4u + 64u)) {
                pthread_mutex_unlock(&mu_);
                { tt::AppCall app; tt_VariantClear(&copy); }
                return E_OUTOFMEMORY;
            }
            it = props_.emplace(std::move(k), PropEntry{}).first;
        }
        auto &e = it->second;
        old_val = e.val;
        old_srv = e.server;
        e.val = copy;
        e.server = nullptr;
        e.scope = 0;
        pthread_mutex_unlock(&mu_);
        GuestRef old_srv_g(old_srv);
        { tt::AppCall app; tt_VariantClear(&old_val); }
        return S_OK;
    }

    HRESULT store_server(const std::string &id_str, const GUID *paProps, int32_t cProps, tt::IUnknown *pServer, int32_t annoScope)
    {
        if (cProps <= 0 || !paProps || !pServer) return E_INVALIDARG;
        if (!guest_com_ok(pServer, 3)) return E_POINTER;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)cProps, sizeof(GUID), &bytes) || !tt_mem_readable(paProps, bytes)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        auto *gids = new (std::nothrow) std::vector<GUID>();
        if (!gids) return E_OUTOFMEMORY;
        tt::UnwindUndo gids_undo(gids, [](void *p) { delete static_cast<std::vector<GUID> *>(p); });
        if (!tt::try_vec_grow(*gids, (size_t)cProps)) { gids_undo.end(); delete gids; return E_OUTOFMEMORY; }
        gids->resize((size_t)cProps);
        memcpy(gids->data(), paProps, bytes);

        tt::CallRefs refs;
        for (size_t i = 0; i < gids->size(); i++) {
            guest_addref(pServer);
            refs.hold(pServer, guest_release_cb);
        }
        {
            std::vector<VARIANT> old_vals;
            std::vector<tt::IUnknown *> old_srvs;
            if (!tt::try_vec_grow(old_vals, gids->size()) || !tt::try_vec_grow(old_srvs, gids->size())) {
                gids_undo.end();
                delete gids;
                return E_OUTOFMEMORY;
            }
            std::vector<Key> keys;
            if (!tt::try_vec_grow(keys, gids->size())) {
                gids_undo.end();
                delete gids;
                return E_OUTOFMEMORY;
            }
            for (const GUID &g : *gids) {
                Key k;
                if (!tt::try_str_reserve(k.id_str, id_str.size())) {
                    gids_undo.end();
                    delete gids;
                    return E_OUTOFMEMORY;
                }
                k.id_str = id_str;
                k.prop = GuidKey{ g };
                keys.push_back(std::move(k));
            }
            {
                tt::SysvScopedLock lk(mu_);
                size_t n_new = 0;
                for (const Key &k : keys) if (props_.find(k) == props_.end()) n_new++;
                size_t total = 0;
                const size_t node_bytes = sizeof(decltype(props_)::value_type) + sizeof(void *) * 4u + 64u;
                if (n_new && (!tt::checked_mul(n_new, node_bytes, &total) || !tt::try_alloc_probe(total))) {
                    lk.unlock();
                    gids_undo.end();
                    delete gids;
                    return E_OUTOFMEMORY;
                }
                for (Key &k : keys) {
                    auto it = props_.find(k);
                    if (it == props_.end()) it = props_.emplace(std::move(k), PropEntry{}).first;
                    auto &e = it->second;
                    old_vals.push_back(e.val);
                    if (e.server) old_srvs.push_back(e.server);
                    tt_VariantInit(&e.val);
                    e.server = pServer;
                    e.scope = annoScope;
                }
            }
            size_t nprops = gids->size();
            gids_undo.end();
            delete gids;
            for (size_t i = 0; i < nprops; i++) refs.give(pServer);
            for (auto *s : old_srvs) refs.hold(s, guest_release_cb);
            old_srvs.clear(); old_srvs.shrink_to_fit();
            for (auto &v : old_vals) hold_variant_clear(refs, v);
        }
        return S_OK;
    }

    HRESULT clear_keys(const std::string &id_str, const GUID *paProps, int32_t cProps)
    {
        if (cProps <= 0 || !paProps) return E_INVALIDARG;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)cProps, sizeof(GUID), &bytes) || !tt_mem_readable(paProps, bytes)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        tt::CallRefs refs;
        {
            std::vector<GUID> gids;
            if (!tt::try_vec_grow(gids, (size_t)cProps)) return E_OUTOFMEMORY;
            gids.resize((size_t)cProps);
            memcpy(gids.data(), paProps, bytes);

            std::vector<VARIANT> old_vals;
            std::vector<tt::IUnknown *> old_srvs;
            if (!tt::try_vec_grow(old_vals, gids.size()) || !tt::try_vec_grow(old_srvs, gids.size()))
                return E_OUTOFMEMORY;
            {
                tt::SysvScopedLock lk(mu_);
                for (const GUID &g : gids) {
                    Key k{ id_str, GuidKey{ g } };
                    auto it = props_.find(k);
                    if (it != props_.end()) {
                        old_vals.push_back(it->second.val);
                        if (it->second.server) old_srvs.push_back(it->second.server);
                        props_.erase(it);
                    }
                }
            }
            gids.clear(); gids.shrink_to_fit();
            for (auto *s : old_srvs) refs.hold(s, guest_release_cb);
            old_srvs.clear(); old_srvs.shrink_to_fit();
            for (auto &v : old_vals) hold_variant_clear(refs, v);
        }
        return S_OK;
    }

    static void destroy_cb(void *x)
    {
        auto *self = static_cast<AccPropServicesImpl *>(x);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(self, destroy_cb);
            while (!self->props_.empty()) {
                auto it = self->props_.begin();
                VARIANT v = it->second.val;
                tt::IUnknown *srv = it->second.server;
                if (v.vt != VT_EMPTY) {
                    tt_VariantInit(&it->second.val);
                    if (!srv) self->props_.erase(it);
                    { tt::AppCall app; tt_VariantClear(&v); }
                } else {
                    self->props_.erase(it);
                    if (srv) guest_release(srv);
                }
            }
            cont.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(AccPropServicesImpl *p) { destroy_cb(p); }

    ~AccPropServicesImpl()
    {
        pthread_mutex_destroy(&mu_);
    }

public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IAccPropServices_) {
            return p2_addref_poke(ppv, static_cast<IAccPropServices_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy_cold(this);
        return (ULONG)r;
    }

    HRESULT WINAPI SetPropValue(const BYTE *pIDString, DWORD dwIDStringLen, GUID idProp, VARIANT var) override
    {
        if (!pIDString || dwIDStringLen == 0 || !tt_mem_readable(pIDString, dwIDStringLen))
            return E_INVALIDARG;
        std::string id;
        if (!tt::try_str_reserve(id, dwIDStringLen)) return E_OUTOFMEMORY;
        id.assign((const char *)pIDString, dwIDStringLen);
        return store_value(std::move(id), idProp, var);
    }
    HRESULT WINAPI SetPropServer(const BYTE *pIDString, DWORD dwIDStringLen, const GUID *paProps, int32_t cProps, tt::IUnknown *pServer, int32_t annoScope) override
    {
        if (!pIDString || dwIDStringLen == 0 || !tt_mem_readable(pIDString, dwIDStringLen))
            return E_INVALIDARG;
        std::string id;
        if (!tt::try_str_reserve(id, dwIDStringLen)) return E_OUTOFMEMORY;
        id.assign((const char *)pIDString, dwIDStringLen);
        return store_server(std::move(id), paProps, cProps, pServer, annoScope);
    }
    HRESULT WINAPI ClearProps(const BYTE *pIDString, DWORD dwIDStringLen, const GUID *paProps, int32_t cProps) override
    {
        if (!pIDString || dwIDStringLen == 0 || !tt_mem_readable(pIDString, dwIDStringLen))
            return E_INVALIDARG;
        std::string id;
        if (!tt::try_str_reserve(id, dwIDStringLen)) return E_OUTOFMEMORY;
        id.assign((const char *)pIDString, dwIDStringLen);
        return clear_keys(std::move(id), paProps, cProps);
    }
    HRESULT WINAPI SetHwndProp(HWND hwnd, DWORD idObject, DWORD idChild, GUID idProp, VARIANT var) override
    {
        return store_value(make_hwnd_id(hwnd, idObject, idChild), idProp, var);
    }
    HRESULT WINAPI SetHwndPropStr(HWND hwnd, DWORD idObject, DWORD idChild, GUID idProp, const WCHAR *str) override
    {
        std::u16string s;
        if (!tt_read_guest_wstr(str, s)) return E_INVALIDARG;
        VARIANT v;
        tt_VariantInit(&v);
        v.vt = VT_BSTR;
        v.bstrVal = tt_alloc_bstr(s);
        if (!v.bstrVal) return E_OUTOFMEMORY;
        HRESULT hr = store_value(make_hwnd_id(hwnd, idObject, idChild), idProp, v);
        tt_VariantClear(&v);
        return hr;
    }
    HRESULT WINAPI SetHwndPropServer(HWND hwnd, DWORD idObject, DWORD idChild, const GUID *paProps, int32_t cProps, tt::IUnknown *pServer, int32_t annoScope) override
    {
        return store_server(make_hwnd_id(hwnd, idObject, idChild), paProps, cProps, pServer, annoScope);
    }
    HRESULT WINAPI ClearHwndProps(HWND hwnd, DWORD idObject, DWORD idChild, const GUID *paProps, int32_t cProps) override
    {
        return clear_keys(make_hwnd_id(hwnd, idObject, idChild), paProps, cProps);
    }
    HRESULT WINAPI ComposeHwndIdentityString(HWND hwnd, DWORD idObject, DWORD idChild, BYTE **ppIDString, DWORD *pdwIDStringLen) override
    {
        if (!tt_probe_out_ptr((void **)ppIDString) || !tt_probe_write_obj(pdwIDStringLen)) return E_POINTER;
        *pdwIDStringLen = 0;
        HwndIdentityWire *w = (HwndIdentityWire *)tt_CoTaskMemAlloc(sizeof(HwndIdentityWire));
        if (!w) return E_OUTOFMEMORY;
        memset(w, 0, sizeof(*w));
        w->magic = 1u;
        w->hwnd = (uint64_t)(uintptr_t)hwnd;
        w->idObject = idObject;
        w->idChild = idChild;
        DWORD len = (DWORD)sizeof(HwndIdentityWire);
        if (!p2_poke(pdwIDStringLen, len) || !p2_poke(ppIDString, (BYTE *)w)) {
            tt_CoTaskMemFree(w);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI DecomposeHwndIdentityString(const BYTE *pIDString, DWORD dwIDStringLen, HWND *phwnd, DWORD *pidObject, DWORD *pidChild) override
    {
        if (!tt_probe_write_obj(phwnd) || !tt_probe_write_obj(pidObject) || !tt_probe_write_obj(pidChild)) return E_POINTER;
        if (!pIDString || dwIDStringLen != sizeof(HwndIdentityWire) || !tt_mem_readable(pIDString, sizeof(HwndIdentityWire)))
            return E_INVALIDARG;
        HwndIdentityWire w;
        memcpy(&w, pIDString, sizeof(w));
        if (w.magic != 1u) return E_INVALIDARG;
        *phwnd = (HWND)(uintptr_t)w.hwnd;
        *pidObject = w.idObject;
        *pidChild = w.idChild;
        return S_OK;
    }
    HRESULT WINAPI SetHmenuProp(HANDLE hmenu, DWORD idChild, GUID idProp, VARIANT var) override
    {
        return store_value(make_hmenu_id(hmenu, idChild), idProp, var);
    }
    HRESULT WINAPI SetHmenuPropStr(HANDLE hmenu, DWORD idChild, GUID idProp, const WCHAR *str) override
    {
        std::u16string s;
        if (!tt_read_guest_wstr(str, s)) return E_INVALIDARG;
        VARIANT v;
        tt_VariantInit(&v);
        v.vt = VT_BSTR;
        v.bstrVal = tt_alloc_bstr(s);
        if (!v.bstrVal) return E_OUTOFMEMORY;
        HRESULT hr = store_value(make_hmenu_id(hmenu, idChild), idProp, v);
        tt_VariantClear(&v);
        return hr;
    }
    HRESULT WINAPI SetHmenuPropServer(HANDLE hmenu, DWORD idChild, const GUID *paProps, int32_t cProps, tt::IUnknown *pServer, int32_t annoScope) override
    {
        return store_server(make_hmenu_id(hmenu, idChild), paProps, cProps, pServer, annoScope);
    }
    HRESULT WINAPI ClearHmenuProps(HANDLE hmenu, DWORD idChild, const GUID *paProps, int32_t cProps) override
    {
        return clear_keys(make_hmenu_id(hmenu, idChild), paProps, cProps);
    }
    HRESULT WINAPI ComposeHmenuIdentityString(HANDLE hmenu, DWORD idChild, BYTE **ppIDString, DWORD *pdwIDStringLen) override
    {
        if (!tt_probe_out_ptr((void **)ppIDString) || !tt_probe_write_obj(pdwIDStringLen)) return E_POINTER;
        *pdwIDStringLen = 0;
        HmenuIdentityWire *w = (HmenuIdentityWire *)tt_CoTaskMemAlloc(sizeof(HmenuIdentityWire));
        if (!w) return E_OUTOFMEMORY;
        memset(w, 0, sizeof(*w));
        w->magic = 2u;
        w->hmenu = (uint64_t)(uintptr_t)hmenu;
        w->idChild = idChild;
        DWORD len = (DWORD)sizeof(HmenuIdentityWire);
        if (!p2_poke(pdwIDStringLen, len) || !p2_poke(ppIDString, (BYTE *)w)) {
            tt_CoTaskMemFree(w);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI DecomposeHmenuIdentityString(const BYTE *pIDString, DWORD dwIDStringLen, HANDLE *phmenu, DWORD *pidChild) override
    {
        if (!tt_probe_write_obj(phmenu) || !tt_probe_write_obj(pidChild)) return E_POINTER;
        if (!pIDString || dwIDStringLen != sizeof(HmenuIdentityWire) || !tt_mem_readable(pIDString, sizeof(HmenuIdentityWire)))
            return E_INVALIDARG;
        HmenuIdentityWire w;
        memcpy(&w, pIDString, sizeof(w));
        if (w.magic != 2u) return E_INVALIDARG;
        *phmenu = (HANDLE)(uintptr_t)w.hmenu;
        *pidChild = w.idChild;
        return S_OK;
    }
};

struct UIAutomationPropertyInfo_ {
    GUID guid;
    const WCHAR *pProgrammaticName;
    int32_t type;
};
struct UIAutomationEventInfo_ {
    GUID guid;
    const WCHAR *pProgrammaticName;
};
struct UIAutomationPatternInfo_ {
    GUID guid;
    const WCHAR *pProgrammaticName;
    GUID providerInterfaceId;
    GUID clientInterfaceId;
    UINT cProperties;
    const UIAutomationPropertyInfo_ *pProperties;
    UINT cMethods;
    const void *pMethods;
    UINT cEvents;
    const UIAutomationEventInfo_ *pEvents;
    tt::IUnknown *pPatternHandler;
};

struct IUIAutomationRegistrar_ : tt::IUnknown {
    virtual HRESULT WINAPI RegisterProperty(const UIAutomationPropertyInfo_ *property, int32_t *propertyId) = 0;
    virtual HRESULT WINAPI RegisterEvent(const UIAutomationEventInfo_ *event, int32_t *eventId) = 0;
    virtual HRESULT WINAPI RegisterPattern(const UIAutomationPatternInfo_ *pattern, int32_t *pPatternId,
                                           int32_t *pPatternAvailablePropertyId, UINT propertyIdCount,
                                           int32_t *pPropertyIds, UINT eventIdCount, int32_t *pEventIds) = 0;
};

class UIAutomationRegistrarImpl final : public IUIAutomationRegistrar_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::map<GuidKey, int32_t> prop_ids_;
    std::map<GuidKey, int32_t> event_ids_;
    std::map<GuidKey, std::pair<int32_t, int32_t>> pattern_ids_;
    int32_t next_prop_ = 50000;
    int32_t next_event_ = 60000;
    int32_t next_pattern_ = 70000;

    ~UIAutomationRegistrarImpl() { pthread_mutex_destroy(&mu_); }

public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IUIAutomationRegistrar_) {
            return p2_addref_poke(ppv, static_cast<IUIAutomationRegistrar_ *>(this), this);
        }
        return tt_com_qi_ftm(this, id, ppv);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }

    HRESULT WINAPI RegisterProperty(const UIAutomationPropertyInfo_ *property, int32_t *propertyId) override
    {
        if (!tt_probe_read_obj(property) || !tt_probe_write_obj(propertyId)) return E_INVALIDARG;
        std::u16string nm;
        if (!tt_read_guest_wstr(property->pProgrammaticName, nm)) return E_INVALIDARG;
        GuidKey k{ property->guid };
        pthread_mutex_lock(&mu_);
        auto it = prop_ids_.find(k);
        int32_t id = (it != prop_ids_.end()) ? it->second : (prop_ids_[k] = next_prop_++);
        pthread_mutex_unlock(&mu_);
        *propertyId = id;
        return S_OK;
    }
    HRESULT WINAPI RegisterEvent(const UIAutomationEventInfo_ *event, int32_t *eventId) override
    {
        if (!tt_probe_read_obj(event) || !tt_probe_write_obj(eventId)) return E_INVALIDARG;
        std::u16string nm;
        if (!tt_read_guest_wstr(event->pProgrammaticName, nm)) return E_INVALIDARG;
        GuidKey k{ event->guid };
        pthread_mutex_lock(&mu_);
        auto it = event_ids_.find(k);
        int32_t id = (it != event_ids_.end()) ? it->second : (event_ids_[k] = next_event_++);
        pthread_mutex_unlock(&mu_);
        *eventId = id;
        return S_OK;
    }
    HRESULT WINAPI RegisterPattern(const UIAutomationPatternInfo_ *pattern, int32_t *pPatternId,
                                   int32_t *pPatternAvailablePropertyId, UINT propertyIdCount,
                                   int32_t *pPropertyIds, UINT eventIdCount, int32_t *pEventIds) override
    {
        if (!tt_probe_read_obj(pattern) || !tt_probe_write_obj(pPatternId) || !tt_probe_write_obj(pPatternAvailablePropertyId))
            return E_INVALIDARG;
        if (propertyIdCount > 0) {
            size_t b = 0;
            if (!pPropertyIds || !tt::checked_mul((size_t)propertyIdCount, sizeof(int32_t), &b) || !tt_mem_writable(pPropertyIds, b))
                return E_INVALIDARG;
        }
        if (eventIdCount > 0) {
            size_t b = 0;
            if (!pEventIds || !tt::checked_mul((size_t)eventIdCount, sizeof(int32_t), &b) || !tt_mem_writable(pEventIds, b))
                return E_INVALIDARG;
        }
        GuidKey k{ pattern->guid };
        int32_t prop_base = 0, ev_base = 0;
        std::pair<int32_t, int32_t> pids;
        pthread_mutex_lock(&mu_);
        auto it = pattern_ids_.find(k);
        bool is_new = (it == pattern_ids_.end());
        uint64_t need_prop = (uint64_t)(uint32_t)next_prop_ + (is_new ? 1u : 0u) + (uint64_t)propertyIdCount;
        uint64_t need_ev = (uint64_t)(uint32_t)next_event_ + (uint64_t)eventIdCount;
        if (next_prop_ < 0 || next_event_ < 0 || next_pattern_ < 0 ||
            (is_new && next_pattern_ >= INT32_MAX) ||
            need_prop > (uint64_t)INT32_MAX || need_ev > (uint64_t)INT32_MAX) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        if (!is_new) {
            pids = it->second;
        } else {
            pids = { next_pattern_++, next_prop_++ };
            pattern_ids_[k] = pids;
        }
        prop_base = next_prop_;
        next_prop_ = (int32_t)((uint32_t)next_prop_ + propertyIdCount);
        ev_base = next_event_;
        next_event_ = (int32_t)((uint32_t)next_event_ + eventIdCount);
        pthread_mutex_unlock(&mu_);
        for (UINT i = 0; i < propertyIdCount; i++) pPropertyIds[i] = (int32_t)((uint32_t)prop_base + i);
        for (UINT i = 0; i < eventIdCount; i++) pEventIds[i] = (int32_t)((uint32_t)ev_base + i);
        *pPatternId = pids.first;
        *pPatternAvailablePropertyId = pids.second;
        return S_OK;
    }
};

/* ============================================================================
 * 5. browseui.dll (4 COM classes) & explorerframe.dll (1 COM class)
 *    ACLMulti, ACListISF, CompCatCacheDaemon, ProgressDialog,
 *    NamespaceTreeControl
 * ============================================================================ */

TT_GUID(CLSID_ACLMulti_,             0x00bb2765, 0x6a77, 0x11d0, 0xa5, 0x35, 0x00, 0xc0, 0x4f, 0xd7, 0xd0, 0x62);
TT_GUID(CLSID_ACListISF_,            0x03c036f1, 0xa186, 0x11d0, 0x82, 0x4a, 0x00, 0xaa, 0x00, 0x5b, 0x43, 0x83);
TT_GUID(CLSID_CompCatCacheDaemon_,   0x8c7461ef, 0x2b13, 0x11d2, 0xbe, 0x35, 0x30, 0x78, 0x30, 0x2c, 0x20, 0x30);
TT_GUID(CLSID_ProgressDialog_,       0xf8383852, 0xfcd3, 0x11d1, 0xa6, 0xb9, 0x00, 0x60, 0x97, 0xdf, 0x5b, 0xd4);
TT_GUID(CLSID_NamespaceTreeControl_, 0xae054212, 0x3535, 0x4430, 0x83, 0xed, 0xd5, 0x01, 0xaa, 0x66, 0x80, 0xe6);
TT_GUID(CLSID_TaskbarList_,          0x56fdf344, 0xfd6d, 0x11d0, 0x95, 0x8a, 0x00, 0x60, 0x97, 0xc9, 0xa0, 0x90);
TT_GUID(IID_ITaskbarList_,           0x56fdf342, 0xfd6d, 0x11d0, 0x95, 0x8a, 0x00, 0x60, 0x97, 0xc9, 0xa0, 0x90);
TT_GUID(IID_ITaskbarList2_,          0x602d4995, 0xb13a, 0x429b, 0xa6, 0x6e, 0x19, 0x35, 0xe4, 0x4f, 0x43, 0x17);
TT_GUID(IID_ITaskbarList3_,          0xea1afb91, 0x9e28, 0x4b86, 0x90, 0xe9, 0x9e, 0x9f, 0x8a, 0x5e, 0xef, 0xaf);
TT_GUID(IID_ITaskbarList4_,          0xc43dc798, 0x95d1, 0x4bea, 0x90, 0x30, 0xbb, 0x99, 0xe2, 0x98, 0x3a, 0x1a);
TT_GUID(IID_IShellItem_p2,           0x43826d1e, 0xe718, 0x42ee, 0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe);
TT_GUID(IID_IShellItemArray_p2,      0xb63ea76d, 0x1f85, 0x456f, 0xa1, 0x9c, 0x48, 0x15, 0x9e, 0xfa, 0x85, 0x8b);

TT_GUID(IID_IObjMgr_,                0x00bb2761, 0x6a77, 0x11d0, 0xa5, 0x35, 0x00, 0xc0, 0x4f, 0xd7, 0xd0, 0x62);
TT_GUID(IID_IACList_,                0x77a130b0, 0x94fd, 0x11d0, 0xa5, 0x44, 0x00, 0xc0, 0x4f, 0xd7, 0xd0, 0x62);
TT_GUID(IID_IACList2_,               0x470141a0, 0x5186, 0x11d2, 0xbb, 0xb6, 0x00, 0x60, 0x97, 0x7b, 0x46, 0x4c);
TT_GUID(IID_IProgressDialog_,        0xebbc7c04, 0x315e, 0x11d2, 0xb6, 0x2f, 0x00, 0x60, 0x97, 0xdf, 0x5b, 0xd4);
TT_GUID(IID_IOperationsProgressDialog, 0x0c9fb851, 0xe5c9, 0x43eb, 0xa3, 0x70, 0xf0, 0x67, 0x7b, 0x13, 0x87, 0x4c);
TT_GUID(IID_IRunnableTask_,          0x85788d00, 0x6807, 0x11d0, 0xb8, 0x10, 0x00, 0xc0, 0x4f, 0xd7, 0x06, 0xec);
TT_GUID(IID_INameSpaceTreeControl_,  0x028212a3, 0xb627, 0x47e9, 0x88, 0x56, 0xc1, 0x42, 0x65, 0x55, 0x4e, 0x4f);
TT_GUID(IID_INameSpaceTreeControl2_, 0x7cc7aed8, 0x290e, 0x49bc, 0x89, 0x45, 0xc1, 0x40, 0x1c, 0xc9, 0x30, 0x6c);
TT_GUID(IID_INameSpaceTreeControlEvents_, 0x93d77985, 0xb3d8, 0x4484, 0x83, 0x18, 0x67, 0x2c, 0xdd, 0xa0, 0x02, 0xce);
TT_GUID(IID_INameSpaceTreeControlCustomDraw_, 0x2d3ba758, 0x33ee, 0x42d5, 0xbb, 0x7b, 0x5f, 0x34, 0x31, 0xd8, 0x6c, 0x78);
TT_GUID(IID_INameSpaceTreeControlDropHandler, 0xf9c665d6, 0xc2f2, 0x4c19, 0xbf, 0x33, 0x83, 0x22, 0xd7, 0x35, 0x2f, 0x51);
TT_GUID(IID_IDropTarget_p2,          0x00000122, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ISearchContext,          0x09f656a2, 0x41af, 0x480c, 0x88, 0xf7, 0x16, 0xcc, 0x0d, 0x16, 0x46, 0x15);
TT_GUID(IID_IEnumObjects,            0x2c1c7e2e, 0x2d0e, 0x4059, 0x83, 0x1e, 0x1e, 0x6f, 0x82, 0x33, 0x5c, 0x2e);
TT_GUID(IID_IDockingWindow,          0x012dd920, 0x7b26, 0x11d0, 0x8c, 0xa9, 0x00, 0xa0, 0xc9, 0x2d, 0xbf, 0xe8);
TT_GUID(IID_IDockingWindowFrame,     0x47d2657a, 0x7b27, 0x11d0, 0x8c, 0xa9, 0x00, 0xa0, 0xc9, 0x2d, 0xbf, 0xe8);
TT_GUID(IID_INewWindowManager,       0xd2bc4c84, 0x3f72, 0x4a52, 0xa6, 0x04, 0x7b, 0xcb, 0xf3, 0x98, 0x2c, 0xbb);
TT_GUID(IID_IPreviewHandler,         0x8895b1c6, 0xb41f, 0x4c1c, 0xa5, 0x62, 0x0d, 0x56, 0x42, 0x50, 0x83, 0x6f);
TT_GUID(IID_IPreviewHandlerVisuals,  0x196bf9a5, 0xb346, 0x4ef0, 0xaa, 0x1e, 0x5d, 0xcd, 0xb7, 0x67, 0x68, 0xb1);
TT_GUID(IID_IPreviewHandlerFrame,    0xfec87aaf, 0x35f9, 0x447a, 0xad, 0xb7, 0x20, 0x23, 0x44, 0x91, 0x40, 0x1a);
TT_GUID(IID_IApplicationActivationManager, 0x2e941141, 0x7f97, 0x4756, 0xba, 0x1d, 0x9d, 0xec, 0xde, 0x89, 0x4a, 0x3d);
TT_GUID(IID_IQueryCancelAutoPlay,    0xddefe873, 0x6997, 0x4e68, 0xbe, 0x26, 0x39, 0xb6, 0x33, 0xad, 0xbe, 0x12);
TT_GUID(CLSID_ApplicationActivationManager_, 0x45ba127d, 0x10a8, 0x46ea, 0x8a, 0xb7, 0x56, 0xea, 0x90, 0x78, 0x94, 0x3c);
TT_GUID(CLSID_QueryCancelAutoPlay_,  0x331f1768, 0x05a9, 0x4ddd, 0xb8, 0x6e, 0xda, 0xe3, 0x4d, 0xdc, 0x99, 0x8a);
TT_GUID(CLSID_TxtPreviewHandler_,    0x1531d583, 0x8375, 0x4d3f, 0xb5, 0xfb, 0xd2, 0x3b, 0xbd, 0x16, 0x9f, 0x22);
TT_GUID(BHID_EnumItems_nstc_, 0x94f60519, 0x2850, 0x4924, 0xaa, 0x5a, 0xd1, 0x5e, 0x84, 0x86, 0x80, 0x39);
TT_GUID(IID_IEnumShellItems_nstc_, 0x70629033, 0xe363, 0x4a28, 0xa5, 0x67, 0x0d, 0xb7, 0x80, 0x06, 0xe6, 0xd7);

struct IEnumShellItems_nstc_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, IShellItem_ **rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumShellItems_nstc_ **ppenum) = 0;
};

struct INameSpaceTreeControlEvents_ : tt::IUnknown {
    virtual HRESULT WINAPI OnItemClick(IShellItem_ *psi, DWORD hitTest, DWORD clickType) = 0;
    virtual HRESULT WINAPI OnPropertyItemCommit(IShellItem_ *psi) = 0;
    virtual HRESULT WINAPI OnItemStateChanging(IShellItem_ *psi, DWORD mask, DWORD state) = 0;
    virtual HRESULT WINAPI OnItemStateChanged(IShellItem_ *psi, DWORD mask, DWORD state) = 0;
    virtual HRESULT WINAPI OnSelectionChanged(IShellItemArray_ *psiaSelection) = 0;
    virtual HRESULT WINAPI OnKeyboardInput(UINT uMsg, WPARAM wp, LPARAM lp) = 0;
    virtual HRESULT WINAPI OnBeforeExpand(IShellItem_ *psi) = 0;
    virtual HRESULT WINAPI OnAfterExpand(IShellItem_ *psi) = 0;
    virtual HRESULT WINAPI OnBeginLabelEdit(IShellItem_ *psi) = 0;
    virtual HRESULT WINAPI OnEndLabelEdit(IShellItem_ *psi) = 0;
    virtual HRESULT WINAPI OnGetToolTip(IShellItem_ *psi, WCHAR *pszTip, int cchTip) = 0;
    virtual HRESULT WINAPI OnBeforeItemDelete(IShellItem_ *psi) = 0;
    virtual HRESULT WINAPI OnItemAdded(IShellItem_ *psi, BOOL fIsRoot) = 0;
    virtual HRESULT WINAPI OnItemDeleted(IShellItem_ *psi, BOOL fIsRoot) = 0;
    virtual HRESULT WINAPI OnBeforeContextMenu(IShellItem_ *psi, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI OnAfterContextMenu(IShellItem_ *psi, tt::IUnknown *pcmIn, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI OnBeforeStateImageChange(IShellItem_ *psi) = 0;
    virtual HRESULT WINAPI OnGetDefaultIconIndex(IShellItem_ *psi, int *piDef, int *piOpen) = 0;
};

struct IObjMgr_ : tt::IUnknown {
    virtual HRESULT WINAPI Append(tt::IUnknown *punk) = 0;
    virtual HRESULT WINAPI Remove(tt::IUnknown *punk) = 0;
};

struct IACList_ : tt::IUnknown {
    virtual HRESULT WINAPI Expand(const WCHAR *pszExpand) = 0;
};

struct IACList2_ : IACList_ {
    virtual HRESULT WINAPI SetOptions(DWORD dwFlag) = 0;
    virtual HRESULT WINAPI GetOptions(DWORD *pdwFlag) = 0;
};

struct IRunnableTask_ : tt::IUnknown {
    virtual HRESULT WINAPI Run() = 0;
    virtual HRESULT WINAPI Kill(BOOL bWait) = 0;
    virtual HRESULT WINAPI Suspend() = 0;
    virtual HRESULT WINAPI Resume() = 0;
    virtual ULONG WINAPI IsRunning() = 0;
};

struct IProgressDialog_ : tt::IUnknown {
    virtual HRESULT WINAPI StartProgressDialog(HWND hwndParent, tt::IUnknown *punkEnableModless, DWORD dwFlags, const void *pvReserved) = 0;
    virtual HRESULT WINAPI StopProgressDialog() = 0;
    virtual HRESULT WINAPI SetTitle(const WCHAR *pwzTitle) = 0;
    virtual HRESULT WINAPI SetAnimation(HINSTANCE hInstAnimation, UINT idAnimation) = 0;
    virtual BOOL WINAPI HasUserCancelled() = 0;
    virtual HRESULT WINAPI SetProgress(DWORD dwCompleted, DWORD dwTotal) = 0;
    virtual HRESULT WINAPI SetProgress64(ULONGLONG ullCompleted, ULONGLONG ullTotal) = 0;
    virtual HRESULT WINAPI SetLine(DWORD dwLineNum, const WCHAR *pwzString, BOOL fCompactPath, const void *pvReserved) = 0;
    virtual HRESULT WINAPI SetCancelMsg(const WCHAR *pwzCancelMsg, const void *pvReserved) = 0;
    virtual HRESULT WINAPI Timer(DWORD dwTimerAction, const void *pvReserved) = 0;
};

struct IOperationsProgressDialog : tt::IUnknown {
    virtual HRESULT WINAPI StartProgressDialog(HWND owner, DWORD flags) = 0;
    virtual HRESULT WINAPI StopProgressDialog() = 0;
    virtual HRESULT WINAPI SetOperation(DWORD action) = 0;
    virtual HRESULT WINAPI SetMode(DWORD mode) = 0;
    virtual HRESULT WINAPI UpdateProgress(ULONGLONG current_points, ULONGLONG total_points,
                                          ULONGLONG current_size, ULONGLONG total_size,
                                          ULONGLONG current_item, ULONGLONG total_item) = 0;
    virtual HRESULT WINAPI UpdateLocations(IShellItem_ *source, IShellItem_ *target, IShellItem_ *item) = 0;
    virtual HRESULT WINAPI ResetTimer() = 0;
    virtual HRESULT WINAPI PauseTimer() = 0;
    virtual HRESULT WINAPI ResumeTimer() = 0;
    virtual HRESULT WINAPI GetMilliseconds(ULONGLONG *elapsed, ULONGLONG *remaining) = 0;
    virtual HRESULT WINAPI GetOperationStatus(DWORD *status) = 0;
};

struct INameSpaceTreeControlDropHandler : tt::IUnknown {
    virtual HRESULT WINAPI OnDragEnter(IShellItem_ *psiOver, IShellItemArray_ *psiaData, BOOL fOutsideSource, DWORD grfKeyState, DWORD *pdwEffect) = 0;
    virtual HRESULT WINAPI OnDragOver(IShellItem_ *psiOver, IShellItemArray_ *psiaData, DWORD grfKeyState, DWORD *pdwEffect) = 0;
    virtual HRESULT WINAPI OnDragPosition(IShellItem_ *psiOver, IShellItemArray_ *psiaData, int iNewPosition, int iOldPosition) = 0;
    virtual HRESULT WINAPI OnDrop(IShellItem_ *psiOver, IShellItemArray_ *psiaData, int iPosition, DWORD grfKeyState, DWORD *pdwEffect) = 0;
    virtual HRESULT WINAPI OnDropPosition(IShellItem_ *psiOver, IShellItemArray_ *psiaData, int iNewPosition, int iOldPosition) = 0;
    virtual HRESULT WINAPI OnDragLeave(IShellItem_ *psiOver) = 0;
};

struct IDropTarget_p2 : tt::IUnknown {
    virtual HRESULT WINAPI DragEnter(tt::IUnknown *pDataObj, DWORD grfKeyState, POINT_ pt, DWORD *pdwEffect) = 0;
    virtual HRESULT WINAPI DragOver(DWORD grfKeyState, POINT_ pt, DWORD *pdwEffect) = 0;
    virtual HRESULT WINAPI DragLeave() = 0;
    virtual HRESULT WINAPI Drop(tt::IUnknown *pDataObj, DWORD grfKeyState, POINT_ pt, DWORD *pdwEffect) = 0;
};

struct ISearchContext : tt::IUnknown {
    virtual HRESULT WINAPI GetSearchUrl(BSTR *pbstrSearchUrl) = 0;
    virtual HRESULT WINAPI GetSearchText(BSTR *pbstrSearchText) = 0;
    virtual HRESULT WINAPI GetSearchStyle(DWORD *pdwSearchStyle) = 0;
};

struct IEnumObjects : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, const GUID &riid, void **rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumObjects **ppenum) = 0;
};

struct IDockingWindow : IOleWindow_ {
    virtual HRESULT WINAPI ShowDW(BOOL fShow) = 0;
    virtual HRESULT WINAPI CloseDW(DWORD dwReserved) = 0;
    virtual HRESULT WINAPI ResizeBorderDW(const RECT_ *prcBorder, tt::IUnknown *punkToolbarSite, BOOL fReserved) = 0;
};

struct IDockingWindowFrame : IOleWindow_ {
    virtual HRESULT WINAPI AddToolbar(tt::IUnknown *punkSrc, const WCHAR *pwszItem, DWORD dwAddFlags) = 0;
    virtual HRESULT WINAPI RemoveToolbar(tt::IUnknown *punkSrc, DWORD dwRemoveFlags) = 0;
    virtual HRESULT WINAPI FindToolbar(const WCHAR *pwszItem, const GUID &riid, void **ppvObj) = 0;
};

struct INewWindowManager : tt::IUnknown {
    virtual HRESULT WINAPI EvaluateNewWindow(const WCHAR *pszUrl, const WCHAR *pszName, const WCHAR *pszUrlContext,
                                             const WCHAR *pszFeatures, BOOL fReplace, DWORD dwFlags, DWORD dwUserActionTime) = 0;
};

struct PREVIEWHANDLERFRAMEINFO_ {
    HANDLE haccel;
    UINT cAccelEntries;
};

struct IPreviewHandlerFrame : tt::IUnknown {
    virtual HRESULT WINAPI GetWindowContext(PREVIEWHANDLERFRAMEINFO_ *info) = 0;
    virtual HRESULT WINAPI TranslateAccelerator(MSG_ *msg) = 0;
};

struct IPreviewHandler : tt::IUnknown {
    virtual HRESULT WINAPI SetWindow(HWND hwnd, const RECT_ *rect) = 0;
    virtual HRESULT WINAPI SetRect(const RECT_ *rect) = 0;
    virtual HRESULT WINAPI DoPreview() = 0;
    virtual HRESULT WINAPI Unload() = 0;
    virtual HRESULT WINAPI SetFocus() = 0;
    virtual HRESULT WINAPI QueryFocus(HWND *hwnd) = 0;
    virtual HRESULT WINAPI TranslateAccelerator(MSG_ *msg) = 0;
};

struct IPreviewHandlerVisuals : tt::IUnknown {
    virtual HRESULT WINAPI SetBackgroundColor(DWORD color) = 0;
    virtual HRESULT WINAPI SetFont(const void *logfont) = 0;
    virtual HRESULT WINAPI SetTextColor(DWORD color) = 0;
};

struct IApplicationActivationManager : tt::IUnknown {
    virtual HRESULT WINAPI ActivateApplication(const WCHAR *appusermodelid, const WCHAR *arguments, DWORD options, DWORD *processid) = 0;
    virtual HRESULT WINAPI ActivateForFile(const WCHAR *appusermodelid, IShellItemArray_ *itemarray, const WCHAR *verb, DWORD *processid) = 0;
    virtual HRESULT WINAPI ActivateForProtocol(const WCHAR *appusermodelid, IShellItemArray_ *itemarray, DWORD *processid) = 0;
};

struct IQueryCancelAutoPlay : tt::IUnknown {
    virtual HRESULT WINAPI AllowAutoPlay(const WCHAR *path, DWORD content_type, const WCHAR *label, DWORD serial_number) = 0;
};

struct INameSpaceTreeControl_ : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(HWND hwndParent, RECT_ *prc, DWORD nsctsFlags) = 0;
    virtual HRESULT WINAPI TreeAdvise(tt::IUnknown *punk, DWORD *pdwCookie) = 0;
    virtual HRESULT WINAPI TreeUnadvise(DWORD dwCookie) = 0;
    virtual HRESULT WINAPI AppendRoot(IShellItem_ *psiRoot, DWORD grfEnumFlags, DWORD grfRootStyle, tt::IUnknown *pif) = 0;
    virtual HRESULT WINAPI InsertRoot(int32_t iIndex, IShellItem_ *psiRoot, DWORD grfEnumFlags, DWORD grfRootStyle, tt::IUnknown *pif) = 0;
    virtual HRESULT WINAPI RemoveRoot(IShellItem_ *psiRoot) = 0;
    virtual HRESULT WINAPI RemoveAllRoots() = 0;
    virtual HRESULT WINAPI GetRootItems(IShellItemArray_ **ppsiaRootItems) = 0;
    virtual HRESULT WINAPI SetItemState(IShellItem_ *psi, DWORD nstcisMask, DWORD nstcisFlags) = 0;
    virtual HRESULT WINAPI GetItemState(IShellItem_ *psi, DWORD nstcisMask, DWORD *pnstcisFlags) = 0;
    virtual HRESULT WINAPI GetSelectedItems(IShellItemArray_ **psiaItems) = 0;
    virtual HRESULT WINAPI GetItemCustomState(IShellItem_ *psi, int32_t *piStateNumber) = 0;
    virtual HRESULT WINAPI SetItemCustomState(IShellItem_ *psi, int32_t iStateNumber) = 0;
    virtual HRESULT WINAPI EnsureItemVisible(IShellItem_ *psi) = 0;
    virtual HRESULT WINAPI SetTheme(const WCHAR *pszTheme) = 0;
    virtual HRESULT WINAPI GetNextItem(IShellItem_ *psi, int32_t nstcgi, IShellItem_ **ppsiNext) = 0;
    virtual HRESULT WINAPI HitTest(POINT_ *ppt, IShellItem_ **ppsiOut) = 0;
    virtual HRESULT WINAPI GetItemRect(IShellItem_ *psi, RECT_ *prect) = 0;
    virtual HRESULT WINAPI CollapseAll() = 0;
};

struct INameSpaceTreeControl2_ : INameSpaceTreeControl_ {
    virtual HRESULT WINAPI SetControlStyle(DWORD nstcsMask, DWORD nstcsStyle) = 0;
    virtual HRESULT WINAPI GetControlStyle(DWORD nstcsMask, DWORD *pnstcsStyle) = 0;
    virtual HRESULT WINAPI SetControlStyle2(DWORD nstcsMask, DWORD nstcsStyle) = 0;
    virtual HRESULT WINAPI GetControlStyle2(DWORD nstcsMask, DWORD *pnstcsStyle) = 0;
};

class ACLMultiImpl final : public IACList_ {
    struct ObjMgrTearOff final : public IObjMgr_ {
        ACLMultiImpl *owner_;
        explicit ObjMgrTearOff(ACLMultiImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI Append(tt::IUnknown *punk) override
        {
            if (!punk) return E_FAIL;
            if (!guest_com_ok(punk, 3)) return E_POINTER;
            tt::SelfPin<tt::IUnknown> self_pin(owner_);
            guest_addref(punk);
            ComBox *b = new (std::nothrow) ComBox(punk);
            if (!b) { guest_release(punk); return E_OUTOFMEMORY; }
            pthread_mutex_lock(&owner_->mu_);
            if (!tt::try_vec_grow(owner_->items_, owner_->items_.size() + 1)) {
                pthread_mutex_unlock(&owner_->mu_);
                b->unpin();
                return E_OUTOFMEMORY;
            }
            owner_->items_.push_back(b);
            pthread_mutex_unlock(&owner_->mu_);
            return S_OK;
        }
        HRESULT WINAPI Remove(tt::IUnknown *punk) override
        {
            if (!punk) return E_INVALIDARG;
            ComBox *drop = nullptr;
            pthread_mutex_lock(&owner_->mu_);
            for (auto it = owner_->items_.begin(); it != owner_->items_.end(); ++it) {
                if ((*it)->ptr == punk) {
                    drop = *it;
                    owner_->items_.erase(it);
                    break;
                }
            }
            pthread_mutex_unlock(&owner_->mu_);
            if (drop) { drop->unpin(); return S_OK; }
            return E_INVALIDARG;
        }
    };

    struct EnumTearOff final : public IEnumString_ {
        ACLMultiImpl *owner_;
        explicit EnumTearOff(ACLMultiImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI Next(ULONG celt, WCHAR **rgelt, ULONG *pceltFetched) override
        {
            if (celt > 1 && !pceltFetched) return E_INVALIDARG;
            if (pceltFetched && !p2_poke(pceltFetched, (ULONG)0)) return E_POINTER;
            if (celt > 0 && (!rgelt || !tt_mem_writable(rgelt, sizeof(WCHAR *))))
                return E_POINTER;
            if (celt == 0) return S_OK;
            tt::SelfPin<tt::IUnknown> self_pin(owner_);

            /* Windows ACLMulti::Next fetches at most 1 string per call (even when celt > 1)
             * and never touches unfetched slots of rgelt. */
            for (;;) {
                ComBox *b = nullptr;
                size_t idx = 0;
                pthread_mutex_lock(&owner_->mu_);
                idx = owner_->cur_idx_;
                if (idx < owner_->items_.size()) {
                    b = owner_->items_[idx];
                    if (b) b->pin();
                }
                pthread_mutex_unlock(&owner_->mu_);
                if (!b) break;

                WCHAR *item = nullptr;
                CoMemGuard item_g;
                ULONG sub_got = 0;
                HRESULT shr = S_FALSE;
                {
                    ComBoxPin pin(b);
                    IEnumString_ *es = nullptr;
                    if (b->ptr && guest_qi(b->ptr, IID_IEnumString_, (void **)&es) == S_OK && es) {
                        GuestRef es_g(es);
                        if (guest_com_ok(es, 4)) {
                            tt::AppCall app;
                            shr = es->Next(1, &item, &sub_got);
                        }
                        if (item) item_g.reset(item);
                    }
                }
                if (shr >= 0 && sub_got >= 1) {
                    WCHAR *res = static_cast<WCHAR *>(item_g.ptr);
                    bool ok = !pceltFetched || p2_poke(pceltFetched, (ULONG)1);
                    if (ok) ok = p2_poke(rgelt, res);
                    if (!ok) {
                        if (pceltFetched) (void)p2_poke(pceltFetched, (ULONG)0);
                        return E_POINTER;
                    }
                    item_g.release();
                    return S_OK;
                }

                pthread_mutex_lock(&owner_->mu_);
                if (owner_->cur_idx_ == idx) owner_->cur_idx_++;
                pthread_mutex_unlock(&owner_->mu_);
            }
            return S_FALSE;
        }
        HRESULT WINAPI Skip(ULONG celt) override
        {
            (void)celt;
            return E_NOTIMPL;
        }
        HRESULT WINAPI Reset() override
        {
            tt::SelfPin<tt::IUnknown> self_pin(owner_);
            tt::CallRefs refs;
            ComBox **snap = nullptr;
            size_t count = 0;
            pthread_mutex_lock(&owner_->mu_);
            owner_->cur_idx_ = 0;
            count = owner_->items_.size();
            if (count) {
                snap = new (std::nothrow) ComBox *[count];
                if (!snap) {
                    pthread_mutex_unlock(&owner_->mu_);
                    return E_OUTOFMEMORY;
                }
                for (size_t i = 0; i < count; i++) {
                    snap[i] = owner_->items_[i];
                    if (snap[i]) snap[i]->pin();
                }
            }
            pthread_mutex_unlock(&owner_->mu_);
            if (snap) refs.hold(snap, [](void *p) { delete[] static_cast<ComBox **>(p); });
            for (size_t i = 0; i < count; i++) if (snap[i]) refs.hold(snap[i], combox_unpin_cb);
            for (size_t i = 0; i < count; i++) {
                ComBox *b = snap[i];
                IEnumString_ *es = nullptr;
                if (b && b->ptr && guest_qi(b->ptr, IID_IEnumString_, (void **)&es) == S_OK && es) {
                    GuestRef es_g(es);
                    if (guest_com_ok(es, 6)) { tt::AppCall app; es->Reset(); }
                }
            }
            return S_OK;
        }
        HRESULT WINAPI Clone(IEnumString_ **ppenum) override
        {
            if (!tt_probe_out_ptr((void **)ppenum)) return E_POINTER;
            return E_OUTOFMEMORY;
        }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    ObjMgrTearOff objmgr_;
    EnumTearOff enumstr_;
    P2PersistTearOff<ACLMultiImpl> persist_;
    std::vector<ComBox *> items_;
    size_t cur_idx_ = 0;

    ~ACLMultiImpl()
    {
        pthread_mutex_destroy(&mu_);
    }
    static void destroy(void *p)
    {
        auto *self = static_cast<ACLMultiImpl *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->items_.empty()) {
                ComBox *b = self->items_.back();
                self->items_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (b) b->unpin();
            }
            retry.end();
        }
        delete self;
    }

public:
    ACLMultiImpl() : objmgr_(this), enumstr_(this), persist_(this, &CLSID_ACLMulti_) {}

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IACList_) {
            return p2_addref_poke(ppv, static_cast<IACList_ *>(this), this);
        }
        if (id == IID_IObjMgr_) {
            return p2_addref_poke(ppv, static_cast<IObjMgr_ *>(&objmgr_), this);
        }
        if (id == IID_IEnumString_) {
            return p2_addref_poke(ppv, static_cast<IEnumString_ *>(&enumstr_), this);
        }
        if (id == IID_IPersist_) {
            return p2_addref_poke(ppv, static_cast<IPersist_ *>(&persist_), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DESTROY_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI Expand(const WCHAR *pszExpand) override
    {
        if (pszExpand) {
            size_t elen = 0;
            if (!p2_peek_wlen(pszExpand, &elen)) return E_INVALIDARG;
        }
        tt::SelfPin<tt::IUnknown> self_pin(this);
        tt::CallRefs refs;
        ComBox **snap = nullptr;
        size_t count = 0;
        pthread_mutex_lock(&mu_);
        count = items_.size();
        if (count) {
            snap = new (std::nothrow) ComBox *[count];
            if (!snap) {
                pthread_mutex_unlock(&mu_);
                return E_OUTOFMEMORY;
            }
            for (size_t i = 0; i < count; i++) {
                snap[i] = items_[i];
                if (snap[i]) snap[i]->pin();
            }
        }
        pthread_mutex_unlock(&mu_);
        if (snap) refs.hold(snap, [](void *p) { delete[] static_cast<ComBox **>(p); });
        for (size_t i = 0; i < count; i++) if (snap[i]) refs.hold(snap[i], combox_unpin_cb);
        for (size_t i = 0; i < count; i++) {
            ComBox *b = snap[i];
            IACList_ *acl = nullptr;
            if (b && b->ptr && guest_qi(b->ptr, IID_IACList_, (void **)&acl) == S_OK && acl) {
                HRESULT hr = E_POINTER;
                {
                    GuestRef acl_g(acl);
                    if (guest_com_ok(acl, 4)) { tt::AppCall app; hr = acl->Expand(pszExpand); }
                }
                if (hr != S_OK && hr != S_FALSE && hr != E_NOTIMPL) return hr;
            }
        }
        return S_OK;
    }
};

class ACListISFImpl final : public IACList2_ {
    struct EnumTearOff final : public IEnumString_ {
        ACListISFImpl *owner_;
        explicit EnumTearOff(ACListISFImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI Next(ULONG celt, WCHAR **rgelt, ULONG *pceltFetched) override
        {
            if (celt > 1 && !pceltFetched) return E_INVALIDARG;
            if (pceltFetched && !p2_poke(pceltFetched, (ULONG)0)) return E_POINTER;
            if (celt > 0) {
                size_t bytes = 0;
                if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(WCHAR *), &bytes) || !tt_mem_writable(rgelt, bytes))
                    return E_POINTER;
            }
            return celt == 0 ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Skip(ULONG celt) override { return celt == 0 ? S_OK : S_FALSE; }
        HRESULT WINAPI Reset() override { return S_OK; }
        HRESULT WINAPI Clone(IEnumString_ **ppenum) override
        {
            if (!tt_probe_out_ptr((void **)ppenum)) return E_POINTER;
            auto *c = new (std::nothrow) ACListISFImpl();
            if (!c) return E_OUTOFMEMORY;
            pthread_mutex_lock(&owner_->mu_);
            c->options_ = owner_->options_;
            c->last_expand_ = owner_->last_expand_;
            pthread_mutex_unlock(&owner_->mu_);
            HRESULT hr = c->QueryInterface(IID_IEnumString_, (void **)ppenum);
            c->Release();
            return hr;
        }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    EnumTearOff enumstr_;
    DWORD options_ = 0x7u; /* ACLO_CURRENTDIR | ACLO_MYCOMPUTER | ACLO_DESKTOP */
    std::u16string last_expand_;

    ~ACListISFImpl() { pthread_mutex_destroy(&mu_); }

public:
    ACListISFImpl() : enumstr_(this) {}

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IACList_ || id == IID_IACList2_) {
            return p2_addref_poke(ppv, static_cast<IACList2_ *>(this), this);
        }
        if (id == IID_IEnumString_) {
            return p2_addref_poke(ppv, static_cast<IEnumString_ *>(&enumstr_), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI Expand(const WCHAR *pszExpand) override
    {
        std::u16string s;
        if (pszExpand && !tt_read_guest_wstr(pszExpand, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        last_expand_ = std::move(s);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetOptions(DWORD dwFlag) override
    {
        pthread_mutex_lock(&mu_);
        options_ = dwFlag;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetOptions(DWORD *pdwFlag) override
    {
        if (!tt_probe_write_obj(pdwFlag)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        DWORD f = options_;
        pthread_mutex_unlock(&mu_);
        *pdwFlag = f;
        return S_OK;
    }
};

class CompCatCacheDaemonImpl final : public IRunnableTask_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    LONG state_ = 0;    /* IRTIR_TASK_NOT_RUNNING (0), RUNNING (1), SUSPENDED (2), FINISHED (4) */
    ~CompCatCacheDaemonImpl() { pthread_mutex_destroy(&mu_); }
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IRunnableTask_) {
            return p2_addref_poke(ppv, static_cast<IRunnableTask_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI Run() override
    {
        tt::ScopedLock lk(mu_);
        state_ = 4 /* IRTIR_TASK_FINISHED */;
        return S_OK;
    }
    HRESULT WINAPI Kill(BOOL) override
    {
        tt::ScopedLock lk(mu_);
        state_ = 4 /* IRTIR_TASK_FINISHED */;
        return S_OK;
    }
    HRESULT WINAPI Suspend() override
    {
        /* Win11 26100 CompCatCacheDaemon does not set RTF_SUPPORTKILLSUSPEND: Suspend -> E_NOTIMPL, Resume -> E_FAIL. */
        return E_NOTIMPL;
    }
    HRESULT WINAPI Resume() override
    {
        return E_FAIL;
    }
    ULONG WINAPI IsRunning() override
    {
        tt::ScopedLock lk(mu_);
        return (ULONG)state_;
    }
};

class ProgressDialogImpl final : public IProgressDialog_ {
    struct OleWinTearOff final : public IOleWindow_ {
        ProgressDialogImpl *owner_;
        explicit OleWinTearOff(ProgressDialogImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetWindow(HWND *phwnd) override
        {
            if (!tt_probe_write_obj(phwnd)) return E_POINTER;
            pthread_mutex_lock(&owner_->mu_);
            HWND hw = owner_->parent_;
            pthread_mutex_unlock(&owner_->mu_);
            *phwnd = hw;
            return S_OK;
        }
        HRESULT WINAPI ContextSensitiveHelp(BOOL) override { return E_NOTIMPL; }
    };

    struct OpsProgressTearOff final : public IOperationsProgressDialog {
        ProgressDialogImpl *owner_;
        explicit OpsProgressTearOff(ProgressDialogImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI StartProgressDialog(HWND owner, DWORD flags) override
        {
            return owner_->StartProgressDialog(owner, nullptr, flags, nullptr);
        }
        HRESULT WINAPI StopProgressDialog() override { return owner_->StopProgressDialog(); }
        HRESULT WINAPI SetOperation(DWORD action) override
        {
            pthread_mutex_lock(&owner_->mu_);
            owner_->op_action_ = action;
            pthread_mutex_unlock(&owner_->mu_);
            return S_OK;
        }
        HRESULT WINAPI SetMode(DWORD mode) override
        {
            pthread_mutex_lock(&owner_->mu_);
            owner_->op_mode_ = mode;
            pthread_mutex_unlock(&owner_->mu_);
            return S_OK;
        }
        HRESULT WINAPI UpdateProgress(ULONGLONG current_points, ULONGLONG total_points,
                                      ULONGLONG current_size, ULONGLONG total_size,
                                      ULONGLONG current_item, ULONGLONG total_item) override
        {
            pthread_mutex_lock(&owner_->mu_);
            owner_->completed_ = current_points;
            owner_->total_ = total_points;
            owner_->cur_size_ = current_size;
            owner_->tot_size_ = total_size;
            owner_->cur_item_ = current_item;
            owner_->tot_item_ = total_item;
            pthread_mutex_unlock(&owner_->mu_);
            return S_OK;
        }
        HRESULT WINAPI UpdateLocations(IShellItem_ *source, IShellItem_ *target, IShellItem_ *item) override
        {
            (void)source; (void)target; (void)item;
            return S_OK;
        }
        HRESULT WINAPI ResetTimer() override { return owner_->Timer(1, nullptr); }
        HRESULT WINAPI PauseTimer() override { return owner_->Timer(2, nullptr); }
        HRESULT WINAPI ResumeTimer() override { return owner_->Timer(3, nullptr); }
        HRESULT WINAPI GetMilliseconds(ULONGLONG *elapsed, ULONGLONG *remaining) override
        {
            if (elapsed && !tt_probe_write_obj(elapsed)) return E_POINTER;
            if (remaining && !tt_probe_write_obj(remaining)) return E_POINTER;
            ULONGLONG now = owner_->now_ms();
            pthread_mutex_lock(&owner_->mu_);
            ULONGLONG el = owner_->start_ms_ ? (now >= owner_->start_ms_ ? now - owner_->start_ms_ : 0) : 0;
            ULONGLONG rem = 0;
            if (owner_->completed_ > 0 && owner_->total_ > owner_->completed_)
                rem = (el * (owner_->total_ - owner_->completed_)) / owner_->completed_;
            pthread_mutex_unlock(&owner_->mu_);
            if (elapsed) *elapsed = el;
            if (remaining) *remaining = rem;
            return S_OK;
        }
        HRESULT WINAPI GetOperationStatus(DWORD *status) override
        {
            if (!tt_probe_write_obj(status)) return E_POINTER;
            pthread_mutex_lock(&owner_->mu_);
            DWORD st = owner_->cancelled_ ? 3u /* PDOPS_CANCELLED */
                     : !owner_->running_  ? 4u /* PDOPS_STOPPED */
                     : owner_->paused_    ? 2u /* PDOPS_PAUSED */
                                          : 1u /* PDOPS_RUNNING */;
            pthread_mutex_unlock(&owner_->mu_);
            *status = st;
            return S_OK;
        }
    };

    static ULONGLONG now_ms()
    {
        auto gtc = lookup_api<ULONGLONG (WINAPI *)(), "kernel32", "GetTickCount64">();
        return gtc ? gtc() : 0;
    }

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    OleWinTearOff olewin_;
    OpsProgressTearOff ops_prog_;
    HWND parent_ = nullptr;
    DWORD flags_ = 0;
    DWORD op_action_ = 0;
    DWORD op_mode_ = 0;
    bool running_ = false;
    bool cancelled_ = false;
    bool paused_ = false;
    ULONGLONG start_ms_ = 0;
    ULONGLONG completed_ = 0;
    ULONGLONG total_ = 0;
    ULONGLONG cur_size_ = 0;
    ULONGLONG tot_size_ = 0;
    ULONGLONG cur_item_ = 0;
    ULONGLONG tot_item_ = 0;
    std::u16string title_;
    std::u16string cancel_msg_;
    std::u16string lines_[3];

    ~ProgressDialogImpl() { pthread_mutex_destroy(&mu_); }

public:
    ProgressDialogImpl() : olewin_(this), ops_prog_(this) {}

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IProgressDialog_) {
            return p2_addref_poke(ppv, static_cast<IProgressDialog_ *>(this), this);
        }
        if (id == IID_IOperationsProgressDialog) {
            return p2_addref_poke(ppv, static_cast<IOperationsProgressDialog *>(&ops_prog_), this);
        }
        if (id == IID_IOleWindow_) {
            return p2_addref_poke(ppv, static_cast<IOleWindow_ *>(&olewin_), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }

    HRESULT WINAPI StartProgressDialog(HWND hwndParent, tt::IUnknown *, DWORD dwFlags, const void *pvReserved) override
    {
        if (pvReserved != nullptr) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        parent_ = hwndParent;
        flags_ = dwFlags;
        running_ = true;
        cancelled_ = false;
        paused_ = false;
        start_ms_ = now_ms();
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI StopProgressDialog() override
    {
        pthread_mutex_lock(&mu_);
        running_ = false;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetTitle(const WCHAR *pwzTitle) override
    {
        std::u16string s;
        if (pwzTitle && !tt_read_guest_wstr(pwzTitle, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        title_ = std::move(s);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetAnimation(HINSTANCE, UINT) override { return S_OK; }
    BOOL WINAPI HasUserCancelled() override
    {
        pthread_mutex_lock(&mu_);
        BOOL c = cancelled_ ? TRUE : FALSE;
        pthread_mutex_unlock(&mu_);
        return c;
    }
    HRESULT WINAPI SetProgress(DWORD dwCompleted, DWORD dwTotal) override
    {
        return SetProgress64((ULONGLONG)dwCompleted, (ULONGLONG)dwTotal);
    }
    HRESULT WINAPI SetProgress64(ULONGLONG ullCompleted, ULONGLONG ullTotal) override
    {
        pthread_mutex_lock(&mu_);
        completed_ = ullCompleted;
        total_ = ullTotal;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetLine(DWORD dwLineNum, const WCHAR *pwzString, BOOL, const void *pvReserved) override
    {
        if (pvReserved != nullptr) return E_INVALIDARG;
        if (dwLineNum < 1 || dwLineNum > 3) return E_INVALIDARG;
        std::u16string s;
        if (pwzString && !tt_read_guest_wstr(pwzString, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        lines_[dwLineNum - 1] = std::move(s);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetCancelMsg(const WCHAR *pwzCancelMsg, const void *pvReserved) override
    {
        if (pvReserved != nullptr) return E_INVALIDARG;
        std::u16string s;
        if (pwzCancelMsg && !tt_read_guest_wstr(pwzCancelMsg, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        cancel_msg_ = std::move(s);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Timer(DWORD dwTimerAction, const void *pvReserved) override
    {
        if (pvReserved != nullptr) return E_INVALIDARG;
        if (dwTimerAction < 1 || dwTimerAction > 3) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (dwTimerAction == 1 /* PDTIMER_RESET */) { paused_ = false; start_ms_ = now_ms(); }
        else if (dwTimerAction == 2 /* PDTIMER_PAUSE */) paused_ = true;
        else if (dwTimerAction == 3 /* PDTIMER_RESUME */) paused_ = false;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
};

struct ITaskbarList_ : tt::IUnknown {
    virtual HRESULT WINAPI HrInit() = 0;
    virtual HRESULT WINAPI AddTab(HWND hwnd) = 0;
    virtual HRESULT WINAPI DeleteTab(HWND hwnd) = 0;
    virtual HRESULT WINAPI ActivateTab(HWND hwnd) = 0;
    virtual HRESULT WINAPI SetActiveAlt(HWND hwnd) = 0;
};

struct ITaskbarList2_ : ITaskbarList_ {
    virtual HRESULT WINAPI MarkFullscreenWindow(HWND hwnd, BOOL fFullscreen) = 0;
};

struct ITaskbarList3_ : ITaskbarList2_ {
    virtual HRESULT WINAPI SetProgressValue(HWND hwnd, ULONGLONG ullCompleted, ULONGLONG ullTotal) = 0;
    virtual HRESULT WINAPI SetProgressState(HWND hwnd, DWORD tbpFlags) = 0;
    virtual HRESULT WINAPI RegisterTab(HWND hwndTab, HWND hwndMDI) = 0;
    virtual HRESULT WINAPI UnregisterTab(HWND hwndTab) = 0;
    virtual HRESULT WINAPI SetTabOrder(HWND hwndTab, HWND hwndInsertBefore) = 0;
    virtual HRESULT WINAPI SetTabActive(HWND hwndTab, HWND hwndMDI, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI ThumbBarAddButtons(HWND hwnd, UINT cButtons, const void *pButton) = 0;
    virtual HRESULT WINAPI ThumbBarUpdateButtons(HWND hwnd, UINT cButtons, const void *pButton) = 0;
    virtual HRESULT WINAPI ThumbBarSetImageList(HWND hwnd, HANDLE himl) = 0;
    virtual HRESULT WINAPI SetOverlayIcon(HWND hwnd, HANDLE hIcon, const WCHAR *pszDescription) = 0;
    virtual HRESULT WINAPI SetThumbnailTooltip(HWND hwnd, const WCHAR *pszTip) = 0;
    virtual HRESULT WINAPI SetThumbnailClip(HWND hwnd, RECT_ *prcClip) = 0;
};

struct ITaskbarList4_ : ITaskbarList3_ {
    virtual HRESULT WINAPI SetTabProperties(HWND hwndTab, DWORD stpFlags) = 0;
};

class TaskbarListImpl final : public ITaskbarList4_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    bool inited_ = false;
    std::vector<HWND> tabs_;
    HWND active_ = nullptr;
    ~TaskbarListImpl() { pthread_mutex_destroy(&mu_); }
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_ITaskbarList_ || id == IID_ITaskbarList2_ ||
            id == IID_ITaskbarList3_ || id == IID_ITaskbarList4_) {
            return p2_addref_poke(ppv, static_cast<ITaskbarList4_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI HrInit() override { pthread_mutex_lock(&mu_); inited_ = true; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI AddTab(HWND hwnd) override
    {
        HRESULT hr = S_OK;
        pthread_mutex_lock(&mu_);
        if (hwnd && std::find(tabs_.begin(), tabs_.end(), hwnd) == tabs_.end()) {
            if (tt::try_vec_grow(tabs_, tabs_.size() + 1u)) tabs_.push_back(hwnd);
            else hr = E_OUTOFMEMORY;
        }
        pthread_mutex_unlock(&mu_);
        return hr;
    }
    HRESULT WINAPI DeleteTab(HWND hwnd) override
    {
        pthread_mutex_lock(&mu_);
        tabs_.erase(std::remove(tabs_.begin(), tabs_.end(), hwnd), tabs_.end());
        if (active_ == hwnd) active_ = nullptr;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI ActivateTab(HWND hwnd) override { pthread_mutex_lock(&mu_); active_ = hwnd; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI SetActiveAlt(HWND hwnd) override { pthread_mutex_lock(&mu_); active_ = hwnd; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI MarkFullscreenWindow(HWND, BOOL) override { return S_OK; }
    HRESULT WINAPI SetProgressValue(HWND, ULONGLONG, ULONGLONG) override { return S_OK; }
    HRESULT WINAPI SetProgressState(HWND, DWORD) override { return S_OK; }
    HRESULT WINAPI RegisterTab(HWND hwndTab, HWND) override { return AddTab(hwndTab); }
    HRESULT WINAPI UnregisterTab(HWND hwndTab) override { return DeleteTab(hwndTab); }
    HRESULT WINAPI SetTabOrder(HWND, HWND) override { return S_OK; }
    HRESULT WINAPI SetTabActive(HWND hwndTab, HWND, DWORD) override { return ActivateTab(hwndTab); }
    HRESULT WINAPI ThumbBarAddButtons(HWND, UINT cButtons, const void *pButton) override { return (cButtons && !pButton) ? E_INVALIDARG : S_OK; }
    HRESULT WINAPI ThumbBarUpdateButtons(HWND, UINT cButtons, const void *pButton) override { return (cButtons && !pButton) ? E_INVALIDARG : S_OK; }
    HRESULT WINAPI ThumbBarSetImageList(HWND, HANDLE) override { return S_OK; }
    HRESULT WINAPI SetOverlayIcon(HWND, HANDLE, const WCHAR *) override { return S_OK; }
    HRESULT WINAPI SetThumbnailTooltip(HWND, const WCHAR *) override { return S_OK; }
    HRESULT WINAPI SetThumbnailClip(HWND, RECT_ *) override { return S_OK; }
    HRESULT WINAPI SetTabProperties(HWND, DWORD) override { return S_OK; }
};

class NstcItemArrayImpl final : public IShellItemArray_ {
    LONG refs_ = 1;
    std::vector<IShellItem_ *> items_;
    ~NstcItemArrayImpl() = default;
public:
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<NstcItemArrayImpl *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        while (!self->items_.empty()) {
            IShellItem_ *it = self->items_.back();
            self->items_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (it) guest_release(it);
        }
        retry.end();
        delete self;
    }
    explicit NstcItemArrayImpl(std::vector<IShellItem_ *> v) : items_(std::move(v)) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IShellItemArray_p2) {
            return p2_addref_poke(ppv, static_cast<IShellItemArray_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DESTROY_THIS(); return (ULONG)r; }
    struct EnumShellItemsImpl final : tt::IUnknown {
        LONG refs_ = 1;
        pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
        std::vector<IShellItem_ *> items_;
        size_t pos_ = 0;
        explicit EnumShellItemsImpl(std::vector<IShellItem_ *> owned, size_t pos = 0)
            : items_(std::move(owned)), pos_(pos) {}
        static EnumShellItemsImpl *create(const std::vector<IShellItem_ *> &src, size_t pos = 0)
        {
            tt::CallRefs refs;
            auto *copy = new (std::nothrow) std::vector<IShellItem_ *>();
            if (!copy) return nullptr;
            tt::UnwindUndo copy_undo(copy, [](void *p) { delete static_cast<std::vector<IShellItem_ *> *>(p); });
            copy->reserve(src.size());
            for (IShellItem_ *it : src) {
                if (it && guest_com_ok(it, 3)) {
                    guest_addref(it);
                    refs.hold(it, guest_release_cb);
                    copy->push_back(it);
                }
            }
            auto *en = new (std::nothrow) EnumShellItemsImpl(std::move(*copy), pos);
            copy_undo.end();
            delete copy;
            if (!en) return nullptr;
            for (IShellItem_ *it : en->items_) refs.give(it);
            return en;
        }
        ~EnumShellItemsImpl()
        {
            pthread_mutex_destroy(&mu_);
        }
        [[gnu::noinline, gnu::cold]] static void destroy(void *p)
        {
            auto *self = static_cast<EnumShellItemsImpl *>(p);
            if (!self || tt_unwind_ending) return;
            tt::UnwindUndo retry(self, destroy, false, true);
            while (!self->items_.empty()) {
                IShellItem_ *it = self->items_.back();
                self->items_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (it) guest_release(it);
            }
            retry.end();
            delete self;
        }
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
        {
            if (!tt_probe_out_ptr(ppv)) return E_POINTER;
            GUID id;
            if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
            static constexpr GUID kIID_IEnumShellItems = { 0x70629033, 0xe363, 0x4a28, { 0xa5, 0x67, 0x0d, 0xb7, 0x80, 0x06, 0xe6, 0xd7 } };
            if (id == IID_IUnknown || id == kIID_IEnumShellItems) { return p2_addref_poke(ppv, this, this); }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DESTROY_THIS(); return (ULONG)r; }
        virtual HRESULT WINAPI Next(ULONG celt, IShellItem_ **rgelt, ULONG *pceltFetched)
        {
            if (celt > 1 && !pceltFetched) return E_INVALIDARG;
            if (pceltFetched && !p2_poke(pceltFetched, (ULONG)0)) return E_POINTER;
            if (celt) {
                size_t bytes = 0;
                if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(IShellItem_ *), &bytes) || !tt_mem_writable(rgelt, bytes))
                    return E_POINTER;
            }
            tt::SelfPin<tt::IUnknown> self_pin(this);
            struct RollbackVec {
                pthread_mutex_t *mu;
                size_t *pos;
                size_t start;
                size_t end;
                bool armed;
                std::vector<IShellItem_ *> v;
                static void cleanup(void *p) {
                    auto *r = static_cast<RollbackVec *>(p);
                    if (r->armed && !tt_unwind_ending) {
                        tt::SysvScopedLock lk(*r->mu);
                        if (*r->pos == r->end) *r->pos = r->start;
                    }
                    delete r;
                }
            };
            auto *out = new (std::nothrow) RollbackVec{ &mu_, &pos_, 0, 0, false, {} };
            if (!out) return E_OUTOFMEMORY;
            tt::UnwindUndo out_undo(out, RollbackVec::cleanup);
            size_t start = 0, take = 0, end = 0;
            {
                tt::SysvScopedLock lk(mu_);
                start = pos_;
                size_t avail = pos_ < items_.size() ? items_.size() - pos_ : 0;
                take = (size_t)celt < avail ? (size_t)celt : avail;
                if (take && !tt::try_vec_grow(out->v, take)) {
                    lk.unlock();
                    out_undo.end();
                    delete out;
                    return E_OUTOFMEMORY;
                }
                pos_ += take;
                end = pos_;
            }
            if (take) {
                out->start = start;
                out->end = end;
                out->armed = true;
            }
            tt::CallRefs refs;
            for (size_t i = 0; i < take; i++) {
                IShellItem_ *it = items_[start + i];
                if (it && guest_com_ok(it, 3)) {
                    guest_addref(it);
                    refs.hold(it, guest_release_cb);
                    out->v.push_back(it);
                }
            }
            ULONG n = (ULONG)out->v.size();
            const size_t copy_bytes = (size_t)n * sizeof(IShellItem_ *);
            bool ok = !pceltFetched || p2_poke(pceltFetched, n);
            bool wrote_out = false;
            if (ok && copy_bytes) {
                wrote_out = true;
                ok = tt_poke_copy(rgelt, out->v.data(), copy_bytes);
            }
            if (!ok) {
                if (out->armed) {
                    out->armed = false;
                    tt::SysvScopedLock lk(mu_);
                    if (pos_ == end) pos_ = start;
                }
                if (wrote_out) tt_poke_zero_rollback(rgelt, copy_bytes);
                if (pceltFetched) (void)p2_poke(pceltFetched, (ULONG)0);
                out_undo.end();
                delete out;
                return E_POINTER;
            }
            out->armed = false;
            for (IShellItem_ *it : out->v) refs.give(it);
            out_undo.end();
            delete out;
            return n == celt ? S_OK : S_FALSE;
        }
        virtual HRESULT WINAPI Skip(ULONG celt)
        {
            pthread_mutex_lock(&mu_);
            bool ok = celt <= items_.size() - pos_;
            pos_ = ok ? pos_ + celt : items_.size();
            pthread_mutex_unlock(&mu_);
            return ok ? S_OK : S_FALSE;
        }
        virtual HRESULT WINAPI Reset() { pthread_mutex_lock(&mu_); pos_ = 0; pthread_mutex_unlock(&mu_); return S_OK; }
        virtual HRESULT WINAPI Clone(void **ppenum)
        {
            if (!tt_probe_out_ptr(ppenum)) return E_POINTER;
            tt::SelfPin<tt::IUnknown> self_pin(this);
            pthread_mutex_lock(&mu_);
            size_t p = pos_;
            pthread_mutex_unlock(&mu_);
            auto *en = create(items_, p);
            if (!en) return E_OUTOFMEMORY;
            if (!p2_poke(ppenum, static_cast<void *>(en))) { en->Release(); return E_POINTER; }
            return S_OK;
        }
    };
    HRESULT WINAPI BindToHandler(void *pbc, const GUID &bhid, const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID bid, rid;
        if (!tt_probe_guid_ref(bhid, &bid) || !tt_probe_guid_ref(riid, &rid)) return E_INVALIDARG;
        static constexpr GUID kBHID_EnumItems = { 0x94f60519, 0x2850, 0x4924, { 0xaa, 0x5a, 0xd1, 0x5e, 0x84, 0x86, 0x80, 0x39 } };
        static constexpr GUID kBHID_PropertyStore = { 0x0384e1a4, 0x1523, 0x439c, { 0xa4, 0xc8, 0xab, 0x91, 0x10, 0x52, 0xf5, 0x86 } };
        if (bid == kBHID_EnumItems) {
            tt::SelfPin<tt::IUnknown> self_pin(this);
            auto *en = EnumShellItemsImpl::create(items_);
            if (!en) return E_OUTOFMEMORY;
            HRESULT hr = en->QueryInterface(rid, ppv);
            en->Release();
            return hr;
        }
        if (bid == kBHID_PropertyStore) return GetPropertyStore(0, rid, ppv);
        if (!items_.empty() && items_[0] && guest_com_ok(items_[0], 4)) {
            tt::AppCall app;
            return items_[0]->BindToHandler(pbc, bid, rid, ppv);
        }
        return (HRESULT)0x800401E5u; /* MK_E_NOOBJECT */
    }
    HRESULT WINAPI GetPropertyStore(int32_t, const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        auto fn = lookup_api<HRESULT (WINAPI *)(const GUID *, void **), "propsys", "PSCreateMemoryPropertyStore">();
        return fn ? fn(&id, ppv) : E_FAIL;
    }
    HRESULT WINAPI GetPropertyDescriptionList(const PROPERTYKEY &keyType, const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        if (!tt_mem_readable(&keyType, sizeof(PROPERTYKEY))) return E_INVALIDARG;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        auto fn = lookup_api<HRESULT (WINAPI *)(const WCHAR *, const GUID *, void **), "propsys", "PSGetPropertyDescriptionListFromString">();
        return fn ? fn((const WCHAR *)u"prop:", &id, ppv) : E_FAIL;
    }
    HRESULT WINAPI GetAttributes(int32_t, DWORD, DWORD *out) override { if (!tt_probe_write_obj(out)) return E_POINTER; *out = 0; return S_OK; }
    HRESULT WINAPI GetCount(DWORD *n) override { if (!tt_probe_write_obj(n)) return E_POINTER; *n = (DWORD)items_.size(); return S_OK; }
    HRESULT WINAPI GetItemAt(DWORD i, IShellItem_ **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        if (i >= items_.size()) return E_INVALIDARG;
        IShellItem_ *it = items_[i];
        if (!guest_com_ok(it, 3)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        guest_addref(it);
        if (!p2_poke(out, it)) {
            guest_release(it);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI EnumItems(void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        auto *en = EnumShellItemsImpl::create(items_);
        if (!en) return E_OUTOFMEMORY;
        if (!p2_poke(out, static_cast<void *>(en))) {
            en->Release();
            return E_POINTER;
        }
        return S_OK;
    }
};

class NameSpaceTreeControlImpl final : public INameSpaceTreeControl2_ {
    struct OleWindowTearOff final : public IOleWindow_ {
        NameSpaceTreeControlImpl *owner_;
        explicit OleWindowTearOff(NameSpaceTreeControlImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetWindow(HWND *phwnd) override
        {
            if (!tt_probe_write_obj(phwnd)) return E_POINTER;
            pthread_mutex_lock(&owner_->mu_);
            HWND hw = owner_->hwnd_host_;
            pthread_mutex_unlock(&owner_->mu_);
            *phwnd = hw;
            return S_OK;
        }
        HRESULT WINAPI ContextSensitiveHelp(BOOL) override { return E_NOTIMPL; }
    };
    struct DropTargetTearOff final : public IDropTarget_p2 {
        NameSpaceTreeControlImpl *owner_;
        explicit DropTargetTearOff(NameSpaceTreeControlImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI DragEnter(tt::IUnknown *, DWORD grfKeyState, POINT_, DWORD *pdwEffect) override
        {
            if (!tt_probe_write_obj(pdwEffect)) return E_POINTER;
            ComBoxPin dh_pin(owner_->acquire_drop_handler());
            HRESULT hr = S_OK;
            if (dh_pin.ptr && dh_pin.ptr->ptr && guest_com_ok(dh_pin.ptr->ptr, 9)) {
                auto *dh = static_cast<INameSpaceTreeControlDropHandler *>(dh_pin.ptr->ptr);
                tt::AppCall app;
                hr = dh->OnDragEnter(nullptr, nullptr, TRUE, grfKeyState, pdwEffect);
            } else {
                if (!p2_poke(pdwEffect, (DWORD)0)) return E_POINTER;
            }
            return hr;
        }
        HRESULT WINAPI DragOver(DWORD grfKeyState, POINT_, DWORD *pdwEffect) override
        {
            if (!tt_probe_write_obj(pdwEffect)) return E_POINTER;
            ComBoxPin dh_pin(owner_->acquire_drop_handler());
            HRESULT hr = S_OK;
            if (dh_pin.ptr && dh_pin.ptr->ptr && guest_com_ok(dh_pin.ptr->ptr, 9)) {
                auto *dh = static_cast<INameSpaceTreeControlDropHandler *>(dh_pin.ptr->ptr);
                tt::AppCall app;
                hr = dh->OnDragOver(nullptr, nullptr, grfKeyState, pdwEffect);
            } else {
                if (!p2_poke(pdwEffect, (DWORD)0)) return E_POINTER;
            }
            return hr;
        }
        HRESULT WINAPI DragLeave() override
        {
            ComBoxPin dh_pin(owner_->acquire_drop_handler());
            HRESULT hr = S_OK;
            if (dh_pin.ptr && dh_pin.ptr->ptr && guest_com_ok(dh_pin.ptr->ptr, 9)) {
                auto *dh = static_cast<INameSpaceTreeControlDropHandler *>(dh_pin.ptr->ptr);
                tt::AppCall app;
                hr = dh->OnDragLeave(nullptr);
            }
            return hr;
        }
        HRESULT WINAPI Drop(tt::IUnknown *, DWORD grfKeyState, POINT_, DWORD *pdwEffect) override
        {
            if (!tt_probe_write_obj(pdwEffect)) return E_POINTER;
            ComBoxPin dh_pin(owner_->acquire_drop_handler());
            HRESULT hr = S_OK;
            if (dh_pin.ptr && dh_pin.ptr->ptr && guest_com_ok(dh_pin.ptr->ptr, 9)) {
                auto *dh = static_cast<INameSpaceTreeControlDropHandler *>(dh_pin.ptr->ptr);
                tt::AppCall app;
                hr = dh->OnDrop(nullptr, nullptr, 0, grfKeyState, pdwEffect);
            } else {
                if (!p2_poke(pdwEffect, (DWORD)0)) return E_POINTER;
            }
            return hr;
        }
    };
    struct TreeNode {
        ComBox *box = nullptr;
        int parent = -1;
        HANDLE hti = nullptr;
        bool expanded = false;
        bool populated = false;
        DWORD state = 0;
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    OleWindowTearOff ow_{ this };
    DropTargetTearOff dt_{ this };
    HWND parent_ = nullptr;
    HWND hwnd_host_ = nullptr;
    HWND hwnd_tv_ = nullptr;
    void *orig_tv_proc_ = nullptr;
    HANDLE last_caret_hti_ = nullptr;
    RECT_ rect_ = { 0, 0, 0, 0 };
    DWORD style_ = 0;
    DWORD style2_ = 0;
    std::u16string theme_;
    ComBox *events_box_ = nullptr;
    ComBox *drop_handler_box_ = nullptr;
    std::vector<TreeNode> nodes_;
    std::unordered_map<uintptr_t, int32_t> item_custom_;

    ComBox *acquire_drop_handler()
    {
        pthread_mutex_lock(&mu_);
        ComBox *b = drop_handler_box_;
        if (b) b->pin();
        pthread_mutex_unlock(&mu_);
        return b;
    }

    ComBox *acquire_events()
    {
        pthread_mutex_lock(&mu_);
        ComBox *b = events_box_;
        if (b) b->pin();
        pthread_mutex_unlock(&mu_);
        return b;
    }

    static void co_free(void *p)
    {
        if (p) tt_CoTaskMemFree(p);
    }

    static std::u16string item_display_name(IShellItem_ *psi, DWORD sigdn)
    {
        if (!guest_com_ok(psi, 6)) return {};
        WCHAR *s = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = psi->GetDisplayName(sigdn, &s); }
        if (hr < 0 || !s) return {};
        std::u16string r;
        tt_read_guest_wstr(s, r);
        co_free(s);
        return r;
    }

    static bool items_match(IShellItem_ *a, IShellItem_ *b)
    {
        if (a == b) return true;
        if (!guest_com_ok(a, 8) || !b) return false;
        int32_t cmp = 1;
        HRESULT hr;
        { tt::AppCall app; hr = a->Compare(b, 0 /* SICHINT_DISPLAY */, &cmp); }
        return hr == S_OK && cmp == 0;
    }

    static pthread_mutex_t &tv_map_mu() { static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER; return m; }
    using TvMap = std::unordered_map<HWND, NameSpaceTreeControlImpl *>;
    static inline TvMap *s_tv_map_ = nullptr;
    static WINAPI __attribute__((noinline, cold)) TvMap *tv_map_init_slow()
    {
        alignas(TvMap) static unsigned char storage[sizeof(TvMap)];
        static auto *m = new (storage) TvMap();
        __atomic_store_n(&s_tv_map_, m, __ATOMIC_RELEASE);
        return m;
    }
    static inline TvMap &tv_map()
    {
        TvMap *m = __atomic_load_n(&s_tv_map_, __ATOMIC_ACQUIRE);
        return __builtin_expect(m != nullptr, 1) ? *m : *tv_map_init_slow();
    }
    static NameSpaceTreeControlImpl *acquire_tv_owner(HWND hwnd)
    {
        pthread_mutex_lock(&tv_map_mu());
        auto it = tv_map().find(hwnd);
        NameSpaceTreeControlImpl *r = (it != tv_map().end()) ? it->second : nullptr;
        if (r) __atomic_add_fetch(&r->refs_, 1, __ATOMIC_ACQ_REL);
        pthread_mutex_unlock(&tv_map_mu());
        return r;
    }
    static void erase_tv_owner(NameSpaceTreeControlImpl *owner, HWND keep_tv = nullptr)
    {
        pthread_mutex_lock(&tv_map_mu());
        for (auto it = tv_map().begin(); it != tv_map().end(); ) {
            if (it->second == owner && it->first != keep_tv) it = tv_map().erase(it);
            else ++it;
        }
        pthread_mutex_unlock(&tv_map_mu());
    }

public:
    static LRESULT WINAPI nstc_tv_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
    {
        auto cwp = lookup_api<LRESULT (WINAPI *)(void *, HWND, UINT, WPARAM, LPARAM), "user32", "CallWindowProcW">();
        auto def = lookup_api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "DefWindowProcW">();
        NameSpaceTreeControlImpl *self = acquire_tv_owner(hwnd);
        void *orig = nullptr;
        if (self) {
            SelfRef self_guard(self);
            pthread_mutex_lock(&self->mu_);
            orig = self->orig_tv_proc_;
            pthread_mutex_unlock(&self->mu_);
            if (msg == 0x0100 || msg == 0x0101 || msg == 0x0102 ||
                msg == 0x0104 || msg == 0x0105 || msg == 0x0106) {
                ComBoxPin ev_pin(self->acquire_events());
                if (ev_pin.ptr) {
                    auto *ev = static_cast<INameSpaceTreeControlEvents_ *>(ev_pin.ptr->ptr);
                    if (ev && guest_com_ok(ev, 9)) { tt::AppCall app; ev->OnKeyboardInput(msg, wp, lp); }
                }
            }
            if (msg == 0x0082 /* WM_NCDESTROY */) {
                pthread_mutex_lock(&tv_map_mu());
                tv_map().erase(hwnd);
                pthread_mutex_unlock(&tv_map_mu());
            }
            return (orig && cwp) ? cwp(orig, hwnd, msg, wp, lp) : (def ? def(hwnd, msg, wp, lp) : 0);
        }
        return def ? def(hwnd, msg, wp, lp) : 0;
    }

    static LRESULT WINAPI nstc_host_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
    {
        auto gwl = lookup_api<LONG_PTR (WINAPI *)(HWND, int), "user32", "GetWindowLongPtrW">();
        auto swl = lookup_api<LONG_PTR (WINAPI *)(HWND, int, LONG_PTR), "user32", "SetWindowLongPtrW">();
        auto def = lookup_api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "DefWindowProcW">();
        if (msg == 0x004E /* WM_NOTIFY */ && lp) {
            NameSpaceTreeControlImpl *self = gwl ? (NameSpaceTreeControlImpl *)gwl(hwnd, -21 /* GWLP_USERDATA */) : nullptr;
            if (self) {
                self->AddRef();
                SelfRef self_guard(self);
                struct NMHDR_ { HWND hwndFrom; UINT_PTR idFrom; UINT code; };
                struct TVITEMW_n { UINT mask; HANDLE hItem; UINT state, stateMask; WCHAR *pszText; int cchTextMax, iImage, iSelectedImage, cChildren; LPARAM lParam; };
                struct NMTREEVIEWW_n { NMHDR_ hdr; UINT action; TVITEMW_n itemOld, itemNew; POINT_ ptDrag; };
                bool call_def = false;
                if (tt_mem_readable((const void *)lp, sizeof(NMHDR_))) {
                    const NMHDR_ *hdr = (const NMHDR_ *)lp;
                    if (hdr->hwndFrom != self->get_tv_hwnd()) {
                        call_def = true;
                    } else if (hdr->code == (UINT)-454 /* TVN_ITEMEXPANDINGW */ ||
                               hdr->code == (UINT)-455 /* TVN_ITEMEXPANDEDW */ ||
                               hdr->code == (UINT)-451 /* TVN_SELCHANGEDW */) {
                        if (tt_mem_readable((const void *)lp, sizeof(NMTREEVIEWW_n))) {
                            const NMTREEVIEWW_n *nm = (const NMTREEVIEWW_n *)lp;
                            if (hdr->code == (UINT)-454) {
                                if ((nm->action & 3u) == 2u /* TVE_EXPAND */) self->handle_tv_expanding(nm->itemNew.hItem);
                            } else if (hdr->code == (UINT)-455) {
                                if ((nm->action & 3u) == 2u /* TVE_EXPAND */) self->handle_tv_expanded(nm->itemNew.hItem);
                                else if ((nm->action & 3u) == 1u /* TVE_COLLAPSE */) self->handle_tv_collapsed(nm->itemNew.hItem);
                            } else {
                                self->handle_tv_selchanged(nm->itemNew.hItem);
                            }
                        }
                    }
                }
                return call_def ? (def ? def(hwnd, msg, wp, lp) : 0) : 0;
            }
        }
        if (msg == 0x0082 /* WM_NCDESTROY */ && swl) {
            NameSpaceTreeControlImpl *self = (NameSpaceTreeControlImpl *)swl(hwnd, -21 /* GWLP_USERDATA */, 0);
            if (self) {
                HWND keep_tv = nullptr;
                pthread_mutex_lock(&self->mu_);
                if (self->hwnd_host_ == hwnd) { self->hwnd_host_ = nullptr; self->hwnd_tv_ = nullptr; }
                else keep_tv = self->hwnd_tv_;
                pthread_mutex_unlock(&self->mu_);
                erase_tv_owner(self, keep_tv);
                self->Release();
            }
        }
        return def ? def(hwnd, msg, wp, lp) : 0;
    }
private:

    static void destroy_host_hwnd(HWND hw)
    {
        if (!hw) return;
        auto iw = lookup_api<BOOL (WINAPI *)(HWND), "user32", "IsWindow">();
        auto dw = lookup_api<BOOL (WINAPI *)(HWND), "user32", "DestroyWindow">();
        if (iw && !iw(hw)) return;
        if (dw) dw(hw);
    }

    HWND get_tv_hwnd()
    {
        pthread_mutex_lock(&mu_);
        HWND tv = hwnd_tv_;
        pthread_mutex_unlock(&mu_);
        return tv;
    }

    HANDLE tv_insert(HANDLE parent_hti, const std::u16string &text, HANDLE insert_after = (HANDLE)(uintptr_t)-0x0FFFE /* TVI_LAST */, int cChildren = 0)
    {
        HWND tv = get_tv_hwnd();
        if (!tv) return nullptr;
        auto sm = lookup_api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "SendMessageW">();
        if (!sm) return nullptr;
        struct TVITEMW_ { UINT mask; HANDLE hItem; UINT state, stateMask; WCHAR *pszText; int cchTextMax, iImage, iSelectedImage, cChildren; LPARAM lParam; };
        struct TVINSERTSTRUCTW_ { HANDLE hParent, hInsertAfter; TVITEMW_ item; };
        size_t text_bytes = 0, total_bytes = 0;
        if (__builtin_mul_overflow(text.size() + 1u, sizeof(WCHAR), &text_bytes) ||
            __builtin_add_overflow(sizeof(TVINSERTSTRUCTW_), text_bytes, &total_bytes))
            return nullptr;
        auto *buf = static_cast<uint8_t *>(tt_heap_alloc(total_bytes, true));
        if (!buf) return nullptr;
        tt::UnwindUndo free_buf(buf, [](void *p) { tt_heap_free(p); }, false);
        auto *tvis = reinterpret_cast<TVINSERTSTRUCTW_ *>(buf);
        auto *gtext = reinterpret_cast<WCHAR *>(buf + sizeof(TVINSERTSTRUCTW_));
        if (!text.empty()) memcpy(gtext, text.data(), text.size() * sizeof(WCHAR));
        gtext[text.size()] = 0;
        tvis->hParent = parent_hti ? parent_hti : (HANDLE)(uintptr_t)-0x10000 /* TVI_ROOT */;
        tvis->hInsertAfter = insert_after;
        tvis->item.mask = 0x0001 /* TVIF_TEXT */ | (cChildren ? 0x0040u /* TVIF_CHILDREN */ : 0u);
        tvis->item.pszText = gtext;
        tvis->item.cChildren = cChildren;
        HANDLE res = (HANDLE)(uintptr_t)sm(tv, 0x1132 /* TVM_INSERTITEMW */, 0, (LPARAM)tvis);
        free_buf.end();
        tt_heap_free(buf);
        return res;
    }

    void handle_tv_expanding(HANDLE hti)
    {
        if (!hti) return;
        ComBox *cb = nullptr;
        bool need_pop = false;
        pthread_mutex_lock(&mu_);
        for (auto &n : nodes_) {
            if (n.hti == hti) {
                if (!n.populated) {
                    n.populated = true;
                    need_pop = true;
                    cb = n.box;
                    if (cb) cb->pin();
                }
                n.expanded = true;
                n.state |= 0x0002u;
                break;
            }
        }
        pthread_mutex_unlock(&mu_);
        ComBoxPin cb_pin(cb);
        if (need_pop && cb && cb->ptr) {
            IShellItem_ *psi = static_cast<IShellItem_ *>(cb->ptr);
            ComBoxPin ev_pin(acquire_events());
            auto *ev = ev_pin.ptr ? static_cast<INameSpaceTreeControlEvents_ *>(ev_pin.ptr->ptr) : nullptr;
            if (ev && guest_com_ok(ev, 10)) { tt::AppCall app; ev->OnBeforeExpand(psi); }
            int nkids = populate_children(cb, psi, false);
            HWND tv = get_tv_hwnd();
            if (tv) {
                if (auto sm = lookup_api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "SendMessageW">()) {
                    struct TVITEMEXW_ { UINT mask; HANDLE hItem; UINT state, stateMask; WCHAR *pszText; int cchTextMax, iImage, iSelectedImage, cChildren; LPARAM lParam; int iIntegral; UINT uStateEx; HWND hwnd; int iExpandedImage; int iReserved; };
                    tt::GuestScratch<TVITEMEXW_> tvi;
                    if (tvi) {
                        tvi->mask = 0x0050u; /* TVIF_HANDLE | TVIF_CHILDREN */
                        tvi->hItem = hti;
                        tvi->cChildren = nkids > 0 ? 1 : 0;
                        sm(tv, 0x113F /* TVM_SETITEMW */, 0, (LPARAM)tvi.get());
                    }
                }
            }
        }
    }

    void handle_tv_expanded(HANDLE hti)
    {
        if (!hti) return;
        ComBox *cb = nullptr;
        bool any_sel = false;
        bool is_root = false;
        pthread_mutex_lock(&mu_);
        for (auto &n : nodes_) {
            if (n.state & 0x0001u) any_sel = true;
            if (n.hti == hti) {
                n.expanded = true;
                n.state |= 0x0002u;
                is_root = (n.parent == -1);
                cb = n.box;
                if (cb) cb->pin();
            }
        }
        bool no_caret = (last_caret_hti_ == nullptr);
        pthread_mutex_unlock(&mu_);
        ComBoxPin cb_pin(cb);
        if (cb && cb->ptr) {
            {
                ComBoxPin ev_pin(acquire_events());
                auto *ev = ev_pin.ptr ? static_cast<INameSpaceTreeControlEvents_ *>(ev_pin.ptr->ptr) : nullptr;
                if (ev && guest_com_ok(ev, 11)) { tt::AppCall app; ev->OnAfterExpand(static_cast<IShellItem_ *>(cb->ptr)); }
            }
            if (is_root && !any_sel && no_caret) {
                HWND tv = get_tv_hwnd();
                if (tv) {
                    if (auto sm = lookup_api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "SendMessageW">())
                        sm(tv, 0x110B /* TVM_SELECTITEM */, 9 /* TVGN_CARET */, (LPARAM)hti);
                }
            }
        }
    }

    void handle_tv_collapsed(HANDLE hti)
    {
        if (!hti) return;
        pthread_mutex_lock(&mu_);
        for (auto &n : nodes_) {
            if (n.hti == hti) { n.expanded = false; n.state &= ~0x0002u; break; }
        }
        pthread_mutex_unlock(&mu_);
    }

    void handle_tv_selchanged(HANDLE new_hti)
    {
        bool changed = false;
        pthread_mutex_lock(&mu_);
        for (auto &n : nodes_) {
            if (n.hti == new_hti && (n.state & 0x0008u /* NSTCIS_DISABLED */)) {
                pthread_mutex_unlock(&mu_);
                return;
            }
        }
        last_caret_hti_ = new_hti;
        for (auto &n : nodes_) {
            bool want = (new_hti != nullptr && n.hti == new_hti);
            bool had = (n.state & 0x0001u) != 0;
            if (want != had) {
                if (want) n.state |= 0x0001u;
                else n.state &= ~0x0001u;
                changed = true;
            }
        }
        pthread_mutex_unlock(&mu_);
        if (changed && new_hti) {
            ComBoxPin ev_pin(acquire_events());
            auto *ev = ev_pin.ptr ? static_cast<INameSpaceTreeControlEvents_ *>(ev_pin.ptr->ptr) : nullptr;
            if (ev && guest_com_ok(ev, 8)) {
                IShellItemArray_ *arr = nullptr;
                if (GetSelectedItems(&arr) == S_OK && arr) {
                    SelfRef arr_g(arr);
                    tt::AppCall app;
                    ev->OnSelectionChanged(arr);
                }
            }
        }
    }

    void tv_clear()
    {
        HWND tv = get_tv_hwnd();
        if (!tv) return;
        if (auto sm = lookup_api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "SendMessageW">())
            sm(tv, 0x1101 /* TVM_DELETEITEM */, 0, (LPARAM)(uintptr_t)-0x10000 /* TVI_ROOT */);
    }

    int populate_children(ComBox *parent_box, IShellItem_ *parent_item, bool send_expand = true)
    {
        if (!parent_box || !parent_item) return 0;
        tt::CallRefs refs;
        tt::BoxVec<std::pair<std::u16string, ComBox *>> kids_box;
        if (!kids_box.v) return 0;
        auto &kids = *kids_box.v;
        IEnumShellItems_nstc_ *es = nullptr;
        HRESULT bhr = E_FAIL;
        if (guest_com_ok(parent_item, 4)) {
            GUID bhid = BHID_EnumItems_nstc_, iid = IID_IEnumShellItems_nstc_;
            asm volatile("" : "+m"(bhid), "+m"(iid));
            tt::AppCall app;
            bhr = parent_item->BindToHandler(nullptr, bhid, iid, (void **)&es);
        }
        if (bhr == S_OK && es) {
            GuestRef es_g(es);
            if (guest_com_ok(es, 4)) {
                IShellItem_ *child = nullptr;
                ULONG got = 0;
                for (;;) {
                    HRESULT nhr;
                    { tt::AppCall app; nhr = es->Next(1, &child, &got); }
                    if (nhr != S_OK || got != 1 || !child) break;
                    GuestRef child_g(child);
                    std::u16string nm = item_display_name(child, 0 /* SIGDN_NORMALDISPLAY */);
                    ComBox *cb = new (std::nothrow) ComBox(child);
                    if (cb) {
                        if (!tt::try_vec_grow(kids, kids.size() + 1)) {
                            delete cb;
                            break;
                        }
                        child_g.release();
                        refs.hold(cb, combox_unpin_cb);
                        kids.push_back({ std::move(nm), cb });
                    }
                    child = nullptr;
                }
            }
        }
        if (kids.empty()) {
            std::u16string path = item_display_name(parent_item, 0x80058000 /* SIGDN_FILESYSPATH */);
            if (!path.empty()) {
                std::u16string pat = path;
                if (pat.back() != u'\\' && pat.back() != u'/') pat.push_back(u'\\');
                pat.push_back(u'*');
                struct WFD_ {
                    DWORD attrs; DWORD ftc[2], fta[2], ftw[2]; DWORD szh, szl, r0, r1;
                    WCHAR name[260]; WCHAR alt[14];
                } fd = {};
                typedef HANDLE (WINAPI *fff_t)(const WCHAR *, void *);
                typedef BOOL (WINAPI *fnf_t)(HANDLE, void *);
                typedef BOOL (WINAPI *fc_t)(HANDLE);
                typedef HRESULT (WINAPI *scipn_t)(const WCHAR *, void *, const GUID *, void **);
                auto fff = lookup_api<fff_t, "kernel32", "FindFirstFileW">();
                auto fnf = lookup_api<fnf_t, "kernel32", "FindNextFileW">();
                auto fc = lookup_api<fc_t, "kernel32", "FindClose">();
                auto scipn = lookup_api<scipn_t, "shell32", "SHCreateItemFromParsingName">();
                if (fff && fnf && fc && scipn) {
                    HANDLE h = fff((const WCHAR *)pat.c_str(), &fd);
                    if (h != (HANDLE)(uintptr_t)-1) {
                        do {
                            const char16_t *n = (const char16_t *)fd.name;
                            if ((n[0] == u'.' && n[1] == 0) || (n[0] == u'.' && n[1] == u'.' && n[2] == 0)) continue;
                            std::u16string full = path;
                            if (full.back() != u'\\' && full.back() != u'/') full.push_back(u'\\');
                            full += n;
                            IShellItem_ *child = nullptr;
                            if (scipn((const WCHAR *)full.c_str(), nullptr, &IID_IShellItem_p2, (void **)&child) == S_OK && child) {
                                ComBox *cb = new (std::nothrow) ComBox(child);
                                if (cb) {
                                    if (!tt::try_vec_grow(kids, kids.size() + 1)) {
                                        cb->unpin();
                                        break;
                                    }
                                    refs.hold(cb, combox_unpin_cb);
                                    kids.push_back({ n, cb });
                                } else {
                                    child->Release();
                                }
                            }
                        } while (fnf(h, &fd));
                        fc(h);
                    }
                }
            }
        }
        if (kids.empty()) return 0;

        /* Re-resolve parent_box under mu_ to avoid TOCTOU stale parent_idx or self-cycle. */
        HANDLE parent_hti = nullptr;
        tt::BoxVec<std::pair<std::u16string, ComBox *>> tv_pending_box;
        if (!tv_pending_box.v) return 0;
        auto &tv_pending = *tv_pending_box.v;
        pthread_mutex_lock(&mu_);
        int cur_idx = -1;
        for (size_t i = 0; i < nodes_.size(); i++) {
            if (nodes_[i].box == parent_box) { cur_idx = (int)i; parent_hti = nodes_[i].hti; break; }
        }
        if (cur_idx >= 0) {
            for (auto &k : kids) {
                if (!tt::try_vec_grow(nodes_, nodes_.size() + 1) ||
                    !tt::try_vec_grow(tv_pending, tv_pending.size() + 1))
                    break;
                TreeNode cn;
                cn.box = k.second;
                cn.parent = cur_idx;
                nodes_.push_back(cn);
                k.second->pin(); /* 1 ref owned by nodes_, 1 ref still held in `refs` for tv_pending */
                tv_pending.push_back(std::move(k));
            }
        }
        HWND tv = hwnd_tv_;
        pthread_mutex_unlock(&mu_);

        {
            ComBoxPin ev_pin(acquire_events());
            auto *ev = ev_pin.ptr ? static_cast<INameSpaceTreeControlEvents_ *>(ev_pin.ptr->ptr) : nullptr;
            for (auto &k : tv_pending) {
                DWORD attrs = 0;
                int has_kids = 0;
                if (k.second->ptr && guest_com_ok(k.second->ptr, 7)) {
                    HRESULT ahr;
                    { tt::AppCall app; ahr = static_cast<IShellItem_ *>(k.second->ptr)->GetAttributes(0x20000000u /* SFGAO_FOLDER */, &attrs); }
                    if (ahr == S_OK && (attrs & 0x20000000u)) has_kids = 1;
                }
                HANDLE chti = tv_insert(parent_hti, k.first, (HANDLE)(uintptr_t)-0x0FFFE /* TVI_LAST */, has_kids);
                if (chti) {
                    pthread_mutex_lock(&mu_);
                    for (auto &n : nodes_) {
                        if (n.box == k.second) { n.hti = chti; break; }
                    }
                    pthread_mutex_unlock(&mu_);
                }
                if (ev && k.second->ptr && guest_com_ok(ev, 16)) {
                    tt::AppCall app;
                    ev->OnItemAdded(static_cast<IShellItem_ *>(k.second->ptr), FALSE);
                }
            }
        }
        if (send_expand && tv && parent_hti) {
            if (auto sm = lookup_api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "SendMessageW">())
                sm(tv, 0x1102 /* TVM_EXPAND */, 2 /* TVE_EXPAND */, (LPARAM)parent_hti);
        }
        return (int)tv_pending.size();
    }

    int find_node_index(IShellItem_ *psi)
    {
        std::vector<ComBox *> snap;
        pthread_mutex_lock(&mu_);
        if (tt::try_vec_grow(snap, nodes_.size())) {
            for (auto &n : nodes_) {
                if (n.box) n.box->pin();
                snap.push_back(n.box);
            }
        }
        pthread_mutex_unlock(&mu_);
        tt::CallRefs refs;
        for (auto *b : snap) if (b) refs.hold(b, combox_unpin_cb);
        for (size_t i = 0; i < snap.size(); i++) {
            if (snap[i] && items_match(static_cast<IShellItem_ *>(snap[i]->ptr), psi)) return (int)i;
        }
        return -1;
    }

    std::vector<int> visible_order_locked() const
    {
        std::vector<int> out;
        auto visit = [&](auto &&self, int parent) -> void {
            for (size_t i = 0; i < nodes_.size(); i++) {
                if (nodes_[i].parent == parent) {
                    if (!tt::try_vec_grow(out, out.size() + 1u)) return;
                    out.push_back((int)i);
                    if (nodes_[i].expanded) self(self, (int)i);
                }
            }
        };
        visit(visit, -1);
        return out;
    }

    ~NameSpaceTreeControlImpl()
    {
        pthread_mutex_destroy(&mu_);
    }
    static void destroy(void *p)
    {
        auto *self = static_cast<NameSpaceTreeControlImpl *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy);
            if (self->hwnd_tv_ && self->orig_tv_proc_) {
                HWND htv = self->hwnd_tv_;
                auto op = self->orig_tv_proc_;
                self->hwnd_tv_ = nullptr;
                self->orig_tv_proc_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                auto iw = lookup_api<BOOL (WINAPI *)(HWND), "user32", "IsWindow">();
                auto swl = lookup_api<LONG_PTR (WINAPI *)(HWND, int, LONG_PTR), "user32", "SetWindowLongPtrW">();
                if (swl && (!iw || iw(htv)))
                    swl(htv, -4 /* GWLP_WNDPROC */, (LONG_PTR)op);
            }
            erase_tv_owner(self);
            if (self->hwnd_host_) {
                HWND hh = self->hwnd_host_;
                self->hwnd_host_ = nullptr;
                self->hwnd_tv_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                destroy_host_hwnd(hh);
            }
            if (ComBox *eb = self->events_box_) {
                self->events_box_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                eb->unpin();
            }
            if (ComBox *db = self->drop_handler_box_) {
                self->drop_handler_box_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                db->unpin();
            }
            while (!self->nodes_.empty()) {
                ComBox *b = self->nodes_.back().box;
                self->nodes_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (b) b->unpin();
            }
            retry.end();
        } else {
            erase_tv_owner(self);
        }
        delete self;
    }

public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_INameSpaceTreeControl_ || id == IID_INameSpaceTreeControl2_) {
            return p2_addref_poke(ppv, static_cast<INameSpaceTreeControl2_ *>(this), this);
        }
        if (id == IID_IOleWindow_) {
            return p2_addref_poke(ppv, static_cast<IOleWindow_ *>(&ow_), this);
        }
        if (id == IID_IDropTarget_p2) {
            return p2_addref_poke(ppv, static_cast<IDropTarget_p2 *>(&dt_), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DESTROY_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI Initialize(HWND hwndParent, RECT_ *prc, DWORD nsctsFlags) override
    {
        if (!hwndParent) return (HRESULT)0x8007057E /* HRESULT_FROM_WIN32(ERROR_TLW_WITH_WSCHILD) */;
        auto iw = lookup_api<BOOL (WINAPI *)(HWND), "user32", "IsWindow">();
        if (iw && !iw(hwndParent)) return (HRESULT)0x80070578 /* HRESULT_FROM_WIN32(ERROR_INVALID_WINDOW_HANDLE) */;
        if (prc && !tt_probe_read_obj(prc)) return E_POINTER;

        RECT_ rc = { 0, 0, 200, 200 };
        if (prc) rc = *prc;
        static const WCHAR host_cls[] = { 'N','a','m','e','s','p','a','c','e','T','r','e','e','C','o','n','t','r','o','l',0 };
        static const WCHAR tv_cls[] = { 'S','y','s','T','r','e','e','V','i','e','w','3','2',0 };
        static bool ef_loaded_nstc;
        if (!__atomic_load_n(&ef_loaded_nstc, __ATOMIC_ACQUIRE)) {
            if (tt_load_library("explorerframe.dll", nullptr))
                __atomic_store_n(&ef_loaded_nstc, true, __ATOMIC_RELEASE);
        }
        static bool s_host_regged = false;
        struct NstcRegInit {
            static WINAPI __attribute__((noinline, cold)) void init()
            {
                static const bool once = []() {
                    struct { UINT style; void *proc; int c, w; HANDLE inst, ico, cur, br; const WCHAR *menu, *name; } wc = {};
                    wc.proc = (void *)nstc_host_wndproc;
                    wc.name = host_cls;
                    if (auto rfn = lookup_api<WORD (WINAPI *)(const void *), "user32", "RegisterClassW">()) rfn(&wc);
                    __atomic_store_n(&s_host_regged, true, __ATOMIC_RELEASE);
                    return true;
                }();
                (void)once;
            }
        };
        if (__builtin_expect(!__atomic_load_n(&s_host_regged, __ATOMIC_ACQUIRE), 0))
            NstcRegInit::init();
        typedef HWND (WINAPI *cw_t)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HANDLE, HANDLE, void *);
        auto cw = lookup_api<cw_t, "user32", "CreateWindowExW">();
        auto swl = lookup_api<LONG_PTR (WINAPI *)(HWND, int, LONG_PTR), "user32", "SetWindowLongPtrW">();
        auto gwl = lookup_api<LONG_PTR (WINAPI *)(HWND, int), "user32", "GetWindowLongPtrW">();
        auto sm = lookup_api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "SendMessageW">();
        AddRef();
        SelfRef pin(this);
        HWND host = nullptr, tv = nullptr, old_host = nullptr;
        if (cw) {
            int w = rc.right - rc.left, h = rc.bottom - rc.top;
            DWORD hstyle = 0x40000000u /* WS_CHILD */ | 0x10000000u /* WS_VISIBLE */ | 0x04000000u /* WS_CLIPSIBLINGS */ | 0x02000000u /* WS_CLIPCHILDREN */;
            host = cw(0, host_cls, (const WCHAR *)u"", hstyle, rc.left, rc.top, w, h, hwndParent, nullptr, nullptr, nullptr);
            if (host && iw && !iw(host)) host = nullptr;
            if (host) {
                /* Hold the host-window COM ref before publishing `this` in GWLP_USERDATA, and record
                 * hwnd_host_ before creating the child treeview so a hook destroying `host` clears it. */
                if (swl) {
                    AddRef();
                    swl(host, -21 /* GWLP_USERDATA */, (LONG_PTR)this);
                }
                pthread_mutex_lock(&mu_);
                old_host = hwnd_host_;
                parent_ = hwndParent;
                hwnd_host_ = host;
                hwnd_tv_ = nullptr;
                last_caret_hti_ = nullptr;
                rect_ = rc;
                style_ = nsctsFlags;
                pthread_mutex_unlock(&mu_);
                if (old_host && old_host != host) {
                    erase_tv_owner(this);
                    destroy_host_hwnd(old_host);
                }
                DWORD tvstyle = hstyle | 0x00010000u /* WS_TABSTOP */ | 0x8000u /* TVS_NOHSCROLL */ | 0x4000u /* TVS_NONEVENHEIGHT */ |
                                0x0800u /* TVS_INFOTIP */ | 0x0200u /* TVS_TRACKSELECT */ | 0x0008u /* TVS_EDITLABELS */;
                tv = cw(0, tv_cls, (const WCHAR *)u"", tvstyle, 0, 0, w, h, host, (HANDLE)100, nullptr, nullptr);
                if (tv) {
                    bool host_alive = false;
                    pthread_mutex_lock(&mu_);
                    host_alive = (hwnd_host_ == host);
                    if (host_alive) hwnd_tv_ = tv;
                    pthread_mutex_unlock(&mu_);
                    if (host_alive) {
                        if (sm) sm(tv, 0x112C /* TVM_SETEXTENDEDSTYLE */, 0x0415u, 0x0415u);
                        if (swl) {
                            void *orig = gwl ? (void *)gwl(tv, -4 /* GWLP_WNDPROC */) : nullptr;
                            bool still_alive = false;
                            pthread_mutex_lock(&mu_);
                            still_alive = (hwnd_host_ == host && hwnd_tv_ == tv);
                            if (still_alive) orig_tv_proc_ = orig;
                            pthread_mutex_unlock(&mu_);
                            if (still_alive) {
                                pthread_mutex_lock(&tv_map_mu());
                                tv_map()[tv] = this;
                                pthread_mutex_unlock(&tv_map_mu());
                                swl(tv, -4 /* GWLP_WNDPROC */, (LONG_PTR)nstc_tv_wndproc);
                            }
                        }
                    }
                }
                return S_OK;
            }
        }
        pthread_mutex_lock(&mu_);
        old_host = hwnd_host_;
        parent_ = hwndParent;
        hwnd_host_ = nullptr;
        hwnd_tv_ = nullptr;
        last_caret_hti_ = nullptr;
        rect_ = rc;
        style_ = nsctsFlags;
        pthread_mutex_unlock(&mu_);
        if (old_host) {
            erase_tv_owner(this);
            destroy_host_hwnd(old_host);
        }
        return S_OK;
    }
    HRESULT WINAPI TreeAdvise(tt::IUnknown *punk, DWORD *pdwCookie) override
    {
        if (!tt_probe_write_obj(pdwCookie)) return E_POINTER;
        *pdwCookie = 0;
        if (!guest_com_ok(punk, 3)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        pthread_mutex_lock(&mu_);
        bool already = (events_box_ != nullptr);
        pthread_mutex_unlock(&mu_);
        if (already) return E_FAIL;
        INameSpaceTreeControlEvents_ *ev = nullptr;
        INameSpaceTreeControlDropHandler *dh = nullptr;
        tt::IUnknown *cd = nullptr;
        GuestRef ev_g, dh_g;
        (void)guest_qi(punk, IID_INameSpaceTreeControlEvents_, (void **)&ev);
        if (ev && guest_com_ok(ev, 3)) ev_g.reset(ev); else ev = nullptr;
        (void)guest_qi(punk, IID_INameSpaceTreeControlDropHandler, (void **)&dh);
        if (dh && guest_com_ok(dh, 9)) dh_g.reset(dh);
        else { if (dh) guest_release(dh); dh = nullptr; }
        (void)guest_qi(punk, IID_INameSpaceTreeControlCustomDraw_, (void **)&cd);
        if (cd) guest_release(cd);
        if (!ev && !dh) return E_FAIL;
        ComBox *box = ev ? new (std::nothrow) ComBox(ev) : nullptr;
        if (ev && !box) return E_OUTOFMEMORY;
        ev_g.release();
        ComBoxPin box_g(box);
        ComBox *dhbox = dh ? new (std::nothrow) ComBox(dh) : nullptr;
        if (dh && !dhbox) return E_OUTOFMEMORY;
        dh_g.release();
        ComBoxPin dhbox_g(dhbox);
        pthread_mutex_lock(&mu_);
        if (events_box_ || drop_handler_box_) {
            pthread_mutex_unlock(&mu_);
            return E_FAIL;
        }
        events_box_ = box_g.release();
        drop_handler_box_ = dhbox_g.release();
        pthread_mutex_unlock(&mu_);
        if (!p2_poke(pdwCookie, (DWORD)1)) { TreeUnadvise(1); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI TreeUnadvise(DWORD) override
    {
        ComBox *old = nullptr;
        ComBox *old_dh = nullptr;
        pthread_mutex_lock(&mu_);
        old = events_box_;
        events_box_ = nullptr;
        old_dh = drop_handler_box_;
        drop_handler_box_ = nullptr;
        pthread_mutex_unlock(&mu_);
        ComBoxPin old_dh_g(old_dh);
        ComBoxPin old_g(old);
        return S_OK;
    }
    HRESULT insert_root_at(int32_t iIndex, bool append, IShellItem_ *psiRoot, DWORD grfRootStyle)
    {
        if (!guest_com_ok(psiRoot, 6)) return E_POINTER;
        if (!get_tv_hwnd()) return E_FAIL;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        guest_addref(psiRoot);
        ComBox *cb = new (std::nothrow) ComBox(psiRoot);
        if (!cb) { guest_release(psiRoot); return E_OUTOFMEMORY; }
        ComBoxPin cb_pin(cb);
        std::u16string name = item_display_name(psiRoot, 0 /* SIGDN_NORMALDISPLAY */);

        HANDLE insert_after = (HANDLE)(uintptr_t)-0x0FFFE /* TVI_LAST */;
        size_t insert_pos = 0;
        pthread_mutex_lock(&mu_);
        std::vector<size_t> root_idxs;
        if (!tt::try_vec_grow(root_idxs, nodes_.size())) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        for (size_t i = 0; i < nodes_.size(); i++) {
            if (nodes_[i].parent == -1) root_idxs.push_back(i);
        }
        if (append || iIndex >= (int32_t)root_idxs.size()) {
            insert_pos = nodes_.size();
            insert_after = (HANDLE)(uintptr_t)-0x0FFFE /* TVI_LAST */;
        } else if (iIndex <= 0) {
            insert_pos = root_idxs.empty() ? nodes_.size() : root_idxs[0];
            insert_after = (HANDLE)(uintptr_t)-0x0FFFF /* TVI_FIRST */;
        } else {
            insert_pos = root_idxs[(size_t)iIndex];
            insert_after = nodes_[root_idxs[(size_t)iIndex - 1]].hti;
            if (!insert_after) insert_after = (HANDLE)(uintptr_t)-0x0FFFE /* TVI_LAST */;
        }
        pthread_mutex_unlock(&mu_);

        HANDLE hti = tv_insert(nullptr, name, insert_after, 1);
        bool expand = (grfRootStyle & 0x0002u /* NSTCRS_EXPANDED */) != 0;
        if (expand) cb->pin();
        bool select_expanded = false;
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(nodes_, nodes_.size() + 1u)) {
            pthread_mutex_unlock(&mu_);
            if (expand) cb->unpin();
            return E_OUTOFMEMORY;
        }
        if (insert_pos > nodes_.size()) insert_pos = nodes_.size();
        bool any_sel = false;
        for (auto &en : nodes_) if (en.state & 0x0001u) any_sel = true;
        select_expanded = expand && !any_sel && (last_caret_hti_ == nullptr);
        TreeNode n;
        n.box = cb;
        n.parent = -1;
        n.hti = hti;
        n.expanded = false;
        n.populated = false;
        n.state = 0;
        nodes_.insert(nodes_.begin() + (ptrdiff_t)insert_pos, n);
        for (size_t i = 0; i < nodes_.size(); i++) {
            if (nodes_[i].parent >= (int)insert_pos) nodes_[i].parent++;
        }
        pthread_mutex_unlock(&mu_);
        if (!expand) cb_pin.release(); /* ownership transferred to nodes_; if expand, cb_pin holds the extra pin */

        {
            ComBoxPin ev_pin(acquire_events());
            auto *ev = ev_pin.ptr ? static_cast<INameSpaceTreeControlEvents_ *>(ev_pin.ptr->ptr) : nullptr;
            if (ev && guest_com_ok(ev, 16)) { tt::AppCall app; ev->OnItemAdded(psiRoot, TRUE); }
        }
        if (expand) {
            HWND tv = get_tv_hwnd();
            if (tv && hti) {
                if (auto sm = lookup_api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "SendMessageW">()) {
                    sm(tv, 0x1102 /* TVM_EXPAND */, 2 /* TVE_EXPAND */, (LPARAM)hti);
                    if (select_expanded) {
                        bool now_sel = false;
                        pthread_mutex_lock(&mu_);
                        for (auto &nd : nodes_) if (nd.hti == hti && (nd.state & 0x0001u)) now_sel = true;
                        pthread_mutex_unlock(&mu_);
                        if (!now_sel) sm(tv, 0x110B /* TVM_SELECTITEM */, 9 /* TVGN_CARET */, (LPARAM)hti);
                    }
                }
            }
        }
        return S_OK;
    }
    HRESULT WINAPI AppendRoot(IShellItem_ *psiRoot, DWORD, DWORD grfRootStyle, tt::IUnknown *) override
    {
        return insert_root_at(0, true, psiRoot, grfRootStyle);
    }
    HRESULT WINAPI InsertRoot(int32_t iIndex, IShellItem_ *psiRoot, DWORD, DWORD grfRootStyle, tt::IUnknown *) override
    {
        return insert_root_at(iIndex, false, psiRoot, grfRootStyle);
    }
    HRESULT WINAPI RemoveRoot(IShellItem_ *psiRoot) override
    {
        if (!psiRoot) return E_NOINTERFACE;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        int idx = find_node_index(psiRoot);
        if (idx < 0) return E_FAIL;
        tt::BoxVec<ComBox *> drop;
        if (!drop.v) return E_OUTOFMEMORY;
        HANDLE del_hti = nullptr;
        HWND tv = nullptr;
        pthread_mutex_lock(&mu_);
        if (idx < (int)nodes_.size() && nodes_[idx].parent == -1) {
            if (!tt::try_vec_grow(*drop.v, nodes_.size())) {
                pthread_mutex_unlock(&mu_);
                return E_OUTOFMEMORY;
            }
            del_hti = nodes_[idx].hti;
            tv = hwnd_tv_;
            std::vector<uint8_t> rm;
            std::vector<int> remap;
            std::vector<TreeNode> keep;
            if (!tt::try_vec_grow(rm, nodes_.size()) ||
                !tt::try_vec_grow(remap, nodes_.size()) ||
                !tt::try_vec_grow(keep, nodes_.size())) {
                pthread_mutex_unlock(&mu_);
                return E_OUTOFMEMORY;
            }
            rm.assign(nodes_.size(), 0);
            rm[(size_t)idx] = 1;
            bool changed = true;
            while (changed) {
                changed = false;
                for (size_t i = 0; i < nodes_.size(); i++) {
                    if (!rm[i] && nodes_[i].parent >= 0 && (size_t)nodes_[i].parent < nodes_.size() && rm[(size_t)nodes_[i].parent]) {
                        rm[i] = 1;
                        changed = true;
                    }
                }
            }
            remap.assign(nodes_.size(), -1);
            for (size_t i = 0; i < nodes_.size(); i++) {
                if (rm[i]) {
                    if (nodes_[i].hti && nodes_[i].hti == last_caret_hti_) last_caret_hti_ = nullptr;
                    drop.v->push_back(nodes_[i].box);
                } else {
                    remap[i] = (int)keep.size();
                    keep.push_back(nodes_[i]);
                }
            }
            for (auto &tn : keep) {
                if (tn.parent >= 0) tn.parent = remap[(size_t)tn.parent];
            }
            nodes_.swap(keep);
        }
        pthread_mutex_unlock(&mu_);
        tt::CallRefs refs;
        for (auto *b : *drop.v) if (b) refs.hold(b, combox_unpin_cb);
        if (tv && del_hti) {
            if (auto sm = lookup_api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "SendMessageW">())
                sm(tv, 0x1101 /* TVM_DELETEITEM */, 0, (LPARAM)del_hti);
        }
        ComBoxPin ev_pin(acquire_events());
        auto *ev = ev_pin.ptr ? static_cast<INameSpaceTreeControlEvents_ *>(ev_pin.ptr->ptr) : nullptr;
        for (size_t i = drop.v->size(); i-- > 0;) {
            ComBox *b = (*drop.v)[i];
            if (ev && b && b->ptr && guest_com_ok(ev, 17)) {
                tt::AppCall app;
                ev->OnItemDeleted(static_cast<IShellItem_ *>(b->ptr), i == 0 ? TRUE : FALSE);
            }
        }
        return drop.v->empty() ? E_FAIL : S_OK;
    }
    HRESULT WINAPI RemoveAllRoots() override
    {
        if (!get_tv_hwnd()) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        tt::BoxVec<TreeNode> drop;
        if (!drop.v) return E_OUTOFMEMORY;
        pthread_mutex_lock(&mu_);
        if (nodes_.empty()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        drop.v->swap(nodes_);
        last_caret_hti_ = nullptr;
        pthread_mutex_unlock(&mu_);
        tt::CallRefs refs;
        for (auto &n : *drop.v) if (n.box) refs.hold(n.box, combox_unpin_cb);
        tv_clear();
        ComBoxPin ev_pin(acquire_events());
        auto *ev = ev_pin.ptr ? static_cast<INameSpaceTreeControlEvents_ *>(ev_pin.ptr->ptr) : nullptr;
        for (auto &n : *drop.v) {
            if (ev && n.parent == -1 && n.box && n.box->ptr && guest_com_ok(ev, 17)) {
                tt::AppCall app;
                ev->OnItemDeleted(static_cast<IShellItem_ *>(n.box->ptr), TRUE);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI GetRootItems(IShellItemArray_ **ppsiaRootItems) override
    {
        if (!tt_probe_out_ptr((void **)ppsiaRootItems)) return E_POINTER;
        std::vector<ComBox *> snap;
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(snap, nodes_.size())) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        for (auto &n : nodes_) {
            if (n.parent == -1 && n.box) { n.box->pin(); snap.push_back(n.box); }
        }
        pthread_mutex_unlock(&mu_);
        if (snap.empty()) return E_INVALIDARG;
        tt::CallRefs refs;
        for (auto *b : snap) refs.hold(b, combox_unpin_cb);
        std::vector<IShellItem_ *> roots;
        if (!tt::try_vec_grow(roots, snap.size())) return E_OUTOFMEMORY;
        for (auto *b : snap) {
            IShellItem_ *it = static_cast<IShellItem_ *>(b->ptr);
            if (it && guest_com_ok(it, 3)) {
                guest_addref(it);
                refs.hold(it, guest_release_cb);
                roots.push_back(it);
            }
        }
        auto *arr = new (std::nothrow) NstcItemArrayImpl(roots);
        if (!arr) return E_OUTOFMEMORY;
        for (auto *it : roots) refs.give(it);
        if (!p2_poke(ppsiaRootItems, static_cast<IShellItemArray_ *>(arr))) { arr->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI SetItemState(IShellItem_ *psi, DWORD mask, DWORD flags) override
    {
        if (!psi) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        int idx = find_node_index(psi);
        if (idx < 0) {
            /* If psi is a descendant of an unexpanded root, populate that ancestor first. */
            std::u16string target_path = item_display_name(psi, 0x80058000 /* SIGDN_FILESYSPATH */);
            auto path_is_ancestor = [](const std::u16string &anc, const std::u16string &child) -> bool {
                size_t n = anc.size();
                while (n > 0 && (anc[n - 1] == u'\\' || anc[n - 1] == u'/')) n--;
                if (n == 0 || child.size() <= n) return false;
                for (size_t i = 0; i < n; i++) {
                    char16_t a = anc[i], b = child[i];
                    if (a == u'/') a = u'\\';
                    if (b == u'/') b = u'\\';
                    if (a >= u'A' && a <= u'Z') a = (char16_t)(a + 32);
                    if (b >= u'A' && b <= u'Z') b = (char16_t)(b + 32);
                    if (a != b) return false;
                }
                return child[n] == u'\\' || child[n] == u'/';
            };
            if (!target_path.empty()) {
                for (int pass = 0; pass < 4 && idx < 0; pass++) {
                    std::vector<std::pair<ComBox *, HANDLE>> cands;
                    pthread_mutex_lock(&mu_);
                    if (tt::try_vec_grow(cands, nodes_.size())) {
                        for (size_t i = 0; i < nodes_.size(); i++) {
                            if (!nodes_[i].populated && nodes_[i].box) {
                                nodes_[i].box->pin();
                                cands.push_back({ nodes_[i].box, nodes_[i].hti });
                            }
                        }
                    }
                    pthread_mutex_unlock(&mu_);
                    HANDLE anc_hti = nullptr;
                    {
                        tt::CallRefs crefs;
                        for (auto &c : cands) crefs.hold(c.first, combox_unpin_cb);
                        for (auto &c : cands) {
                            if (!anc_hti && c.first->ptr) {
                                std::u16string ap = item_display_name(static_cast<IShellItem_ *>(c.first->ptr), 0x80058000);
                                if (path_is_ancestor(ap, target_path)) anc_hti = c.second;
                            }
                        }
                    }
                    if (!anc_hti) break;
                    handle_tv_expanding(anc_hti);
                    idx = find_node_index(psi);
                }
            }
        }
        if (idx < 0) return E_INVALIDARG;

        HANDLE hti = nullptr;
        HWND tv = nullptr;
        pthread_mutex_lock(&mu_);
        if (idx >= (int)nodes_.size()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        hti = nodes_[idx].hti;
        tv = hwnd_tv_;
        pthread_mutex_unlock(&mu_);

        auto sm = tv ? lookup_api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "SendMessageW">() : nullptr;
        if (sm && tv && hti) {
            if ((mask & flags) & 0x0001u /* NSTCIS_SELECTED */) {
                sm(tv, 0x110B /* TVM_SELECTITEM */, 9 /* TVGN_CARET */, (LPARAM)hti);
                sm(tv, 0x1114 /* TVM_ENSUREVISIBLE */, 0, (LPARAM)hti);
            }
            if ((mask & flags) & 0x0010u /* NSTCIS_SELECTEDNOEXPAND */) {
                sm(tv, 0x110B /* TVM_SELECTITEM */, 9 /* TVGN_CARET */, (LPARAM)hti);
            }
            struct TVITEMEXW_ { UINT mask; HANDLE hItem; UINT state, stateMask; WCHAR *pszText; int cchTextMax, iImage, iSelectedImage, cChildren; LPARAM lParam; int iIntegral; UINT uStateEx; HWND hwnd; int iExpandedImage; int iReserved; };
            TVITEMEXW_ tvi = {};
            if (mask & 0x0008u /* NSTCIS_DISABLED */)
                tvi.mask = 0x0008u /* TVIF_STATE */ | 0x0100u /* TVIF_STATEEX */;
            else if (((mask ^ flags) & (0x0001u | 0x0002u | 0x0010u)) ||
                     ((mask | flags) & 0x0004u /* NSTCIS_BOLD */) ||
                     (flags & 0x0008u /* NSTCIS_DISABLED */))
                tvi.mask = 0x0008u /* TVIF_STATE */;
            if (tvi.mask) {
                tvi.hItem = hti;
                tvi.stateMask = (((mask ^ flags) & 0x0001u) ? 0x0002u /* TVIS_SELECTED */ : 0u) |
                                (((mask | flags) & 0x0004u) ? 0x0010u /* TVIS_BOLD */ : 0u);
                tvi.state = ((mask & flags) & 0x0004u) ? 0x0010u /* TVIS_BOLD */ : 0u;
                if ((mask & 0x0002u) ^ (flags & 0x0002u)) tvi.stateMask = 0;
                tvi.uStateEx = ((flags & mask) & 0x0008u) ? 0x0002u /* TVIS_EX_DISABLED */ : 0u;
                tt::GuestScratch<TVITEMEXW_> gtvi;
                if (gtvi) {
                    *gtvi.get() = tvi;
                    sm(tv, 0x113F /* TVM_SETITEMW */, 0, (LPARAM)gtvi.get());
                }
                pthread_mutex_lock(&mu_);
                for (auto &n : nodes_) {
                    if (n.hti == hti) {
                        if (tvi.mask & 0x0008u) {
                            if (tvi.stateMask & 0x0002u /* TVIS_SELECTED */) {
                                if (tvi.state & 0x0002u) n.state |= 0x0001u;
                                else n.state &= ~0x0001u;
                            }
                            if (tvi.stateMask & 0x0010u /* TVIS_BOLD */) {
                                if (tvi.state & 0x0010u) n.state |= 0x0004u;
                                else n.state &= ~0x0004u;
                            }
                        }
                        if (tvi.mask & 0x0100u /* TVIF_STATEEX */) {
                            if (tvi.uStateEx & 0x0002u) { n.state |= 0x0008u; n.state &= ~0x0001u; }
                            else n.state &= ~0x0008u;
                        }
                        break;
                    }
                }
                pthread_mutex_unlock(&mu_);
            }
            /* after the state: a first expansion selects a root with no selection, even when the flags leave
             * NSTCIS_SELECTED clear (Windows: SELECTED | EXPANDED); a later call with them deselects it */
            if ((mask | flags) & 0x0002u /* NSTCIS_EXPANDED */) {
                WPARAM tve = ((mask & flags) & 0x0002u) ? 2u /* TVE_EXPAND */ : 1u /* TVE_COLLAPSE */;
                sm(tv, 0x1102 /* TVM_EXPAND */, tve, (LPARAM)hti);
                pthread_mutex_lock(&mu_);
                for (auto &n : nodes_) {
                    if (n.hti == hti) {
                        if (tve == 2u) { n.expanded = true; n.state |= 0x0002u; }
                        else { n.expanded = false; n.state &= ~0x0002u; }
                        break;
                    }
                }
                pthread_mutex_unlock(&mu_);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI GetItemState(IShellItem_ *psi, DWORD mask, DWORD *pFlags) override
    {
        if (!psi || !tt_probe_write_obj(pFlags)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        int idx = find_node_index(psi);
        if (idx < 0) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (idx >= (int)nodes_.size()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        DWORD f = nodes_[idx].state & mask;
        pthread_mutex_unlock(&mu_);
        return p2_poke(pFlags, f) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetSelectedItems(IShellItemArray_ **psiaItems) override
    {
        if (!tt_probe_out_ptr((void **)psiaItems)) return E_POINTER;
        std::vector<ComBox *> snap;
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(snap, nodes_.size())) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        for (auto &n : nodes_) {
            if ((n.state & 0x0001u /* NSTCIS_SELECTED */) && n.box) { n.box->pin(); snap.push_back(n.box); }
        }
        pthread_mutex_unlock(&mu_);
        if (snap.empty()) return E_FAIL;
        tt::CallRefs refs;
        for (auto *b : snap) refs.hold(b, combox_unpin_cb);
        std::vector<IShellItem_ *> sel;
        if (!tt::try_vec_grow(sel, snap.size())) return E_OUTOFMEMORY;
        for (auto *b : snap) {
            IShellItem_ *it = static_cast<IShellItem_ *>(b->ptr);
            if (it && guest_com_ok(it, 3)) {
                guest_addref(it);
                refs.hold(it, guest_release_cb);
                sel.push_back(it);
            }
        }
        auto *arr = new (std::nothrow) NstcItemArrayImpl(sel);
        if (!arr) return E_OUTOFMEMORY;
        for (auto *it : sel) refs.give(it);
        if (!p2_poke(psiaItems, static_cast<IShellItemArray_ *>(arr))) { arr->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetItemCustomState(IShellItem_ *psi, int32_t *piState) override
    {
        if (!psi || !tt_probe_write_obj(piState)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        auto it = item_custom_.find((uintptr_t)psi);
        int32_t st = (it != item_custom_.end()) ? it->second : 0;
        pthread_mutex_unlock(&mu_);
        *piState = st;
        return S_OK;
    }
    HRESULT WINAPI SetItemCustomState(IShellItem_ *psi, int32_t iState) override
    {
        if (!psi) return E_POINTER;
        pthread_mutex_lock(&mu_);
        auto it = item_custom_.find((uintptr_t)psi);
        if (it != item_custom_.end()) {
            it->second = iState & 0xF;
        } else {
            if (!tt::try_hash_insert_probe(item_custom_)) {
                pthread_mutex_unlock(&mu_);
                return E_OUTOFMEMORY;
            }
            item_custom_.emplace((uintptr_t)psi, iState & 0xF);
        }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI EnsureItemVisible(IShellItem_ *psi) override
    {
        if (!psi) return E_POINTER;
        return find_node_index(psi) >= 0 ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI SetTheme(const WCHAR *pszTheme) override
    {
        std::u16string s;
        if (pszTheme && !tt_read_guest_wstr(pszTheme, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        theme_ = std::move(s);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetNextItem(IShellItem_ *psi, int32_t nstcgi, IShellItem_ **ppsiNext) override
    {
        if (!tt_probe_out_ptr((void **)ppsiNext)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        int idx = psi ? find_node_index(psi) : -1;
        if (psi && idx < 0) return E_INVALIDARG;
        ComBox *found = nullptr;
        pthread_mutex_lock(&mu_);
        if (idx >= 0 && idx < (int)nodes_.size()) {
            if (nstcgi == 5 /* NSTCGNI_CHILD */) {
                for (size_t i = 0; i < nodes_.size(); i++) {
                    if (nodes_[i].parent == idx) { found = nodes_[i].box; break; }
                }
            } else if (nstcgi == 4 /* NSTCGNI_PARENT */ && nodes_[idx].parent >= 0) {
                found = nodes_[nodes_[idx].parent].box;
            } else if (nstcgi == 0 /* NSTCGNI_NEXT */) {
                for (size_t i = (size_t)idx + 1; i < nodes_.size(); i++)
                    if (nodes_[i].parent == nodes_[idx].parent) { found = nodes_[i].box; break; }
            } else if (nstcgi == 2 /* NSTCGNI_PREV */) {
                for (int i = idx - 1; i >= 0; i--)
                    if (nodes_[i].parent == nodes_[idx].parent) { found = nodes_[i].box; break; }
            }
        }
        if (found) found->pin();
        pthread_mutex_unlock(&mu_);
        if (!found) return E_FAIL;
        ComBoxPin found_pin(found);
        IShellItem_ *it = static_cast<IShellItem_ *>(found->ptr);
        if (it && guest_com_ok(it, 3)) guest_addref(it);
        else it = nullptr;
        if (!it) return E_FAIL;
        if (!p2_poke(ppsiNext, it)) { guest_release(it); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI HitTest(POINT_ *ppt, IShellItem_ **ppsiOut) override
    {
        if (!tt_probe_out_ptr((void **)ppsiOut)) return E_POINTER;
        if (!tt_probe_read_obj(ppt)) return E_POINTER;
        POINT_ pt = *ppt;
        int row_h = 20;
        HWND tv = get_tv_hwnd();
        if (tv) {
            if (auto sm = lookup_api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "SendMessageW">()) {
                LRESULT h = sm(tv, 0x111C /* TVM_GETITEMHEIGHT */, 0, 0);
                if (h > 0 && h < 200) row_h = (int)h;
            }
        }
        ComBox *hit = nullptr;
        pthread_mutex_lock(&mu_);
        auto vis = visible_order_locked();
        if (!vis.empty() && pt.y >= 0) {
            size_t row = (size_t)(pt.y / row_h);
            if (row < vis.size()) {
                hit = nodes_[vis[row]].box;
                if (hit) hit->pin();
            }
        }
        pthread_mutex_unlock(&mu_);
        if (!hit) return S_FALSE;
        ComBoxPin hit_pin(hit);
        IShellItem_ *it = static_cast<IShellItem_ *>(hit->ptr);
        if (it && guest_com_ok(it, 3)) guest_addref(it);
        else it = nullptr;
        if (!it) return S_FALSE;
        if (!p2_poke(ppsiOut, it)) { guest_release(it); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetItemRect(IShellItem_ *psi, RECT_ *prect) override
    {
        if (!psi || !tt_probe_write_obj(prect)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        int idx = find_node_index(psi);
        if (idx < 0) return E_INVALIDARG;
        HANDLE hti = nullptr;
        int row = 0;
        HWND tv = nullptr;
        pthread_mutex_lock(&mu_);
        tv = hwnd_tv_;
        if (idx < (int)nodes_.size()) hti = nodes_[idx].hti;
        auto vis = visible_order_locked();
        for (size_t i = 0; i < vis.size(); i++) if (vis[i] == idx) { row = (int)i; break; }
        pthread_mutex_unlock(&mu_);

        RECT_ rc = { 0, row * 20, 120, (row + 1) * 20 };
        if (tv && hti) {
            if (auto sm = lookup_api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "SendMessageW">()) {
                tt::GuestScratch<RECT_> tr;
                if (tr) {
                    memcpy(tr.get(), &hti, sizeof(hti));
                    if (sm(tv, 0x1104 /* TVM_GETITEMRECT */, FALSE, (LPARAM)tr.get()) && tr->bottom > tr->top && tr->right > tr->left)
                        rc = *tr.get();
                }
            }
        }
        if (tv) {
            if (auto mwp = lookup_api<int (WINAPI *)(HWND, HWND, POINT_ *, UINT), "user32", "MapWindowPoints">())
                mwp(tv, nullptr, (POINT_ *)&rc, 2);
        }
        return tt_probe_poke_copy(prect, &rc, sizeof(rc)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI CollapseAll() override
    {
        pthread_mutex_lock(&mu_);
        for (auto &n : nodes_) n.expanded = false;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetControlStyle(DWORD mask, DWORD st) override
    {
        pthread_mutex_lock(&mu_);
        style_ = (style_ & ~mask) | (st & mask);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetControlStyle(DWORD mask, DWORD *pSt) override
    {
        if (!tt_probe_write_obj(pSt)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        DWORD st = style_ & mask;
        pthread_mutex_unlock(&mu_);
        *pSt = st;
        return S_OK;
    }
    HRESULT WINAPI SetControlStyle2(DWORD mask, DWORD st) override
    {
        pthread_mutex_lock(&mu_);
        style2_ = (style2_ & ~mask) | (st & mask);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetControlStyle2(DWORD mask, DWORD *pSt) override
    {
        if (!tt_probe_write_obj(pSt)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        DWORD st = style2_ & mask;
        pthread_mutex_unlock(&mu_);
        *pSt = st;
        return S_OK;
    }
};
TT_IMAGE_PROCS("explorerframe", wndproc_nstc_host, (void *)NameSpaceTreeControlImpl::nstc_host_wndproc)
TT_IMAGE_PROCS("explorerframe", wndproc_nstc_tv,   (void *)NameSpaceTreeControlImpl::nstc_tv_wndproc)

/* ============================================================================
 * 6. thumbcache.dll (2 COM classes)
 *    LocalThumbnailCache, SharedBitmap
 * ============================================================================ */

TT_GUID(CLSID_LocalThumbnailCache_, 0x50ef4544, 0xac9f, 0x4a8e, 0xb2, 0x1b, 0x8a, 0x26, 0x18, 0x0d, 0xb1, 0x3f);
TT_GUID(CLSID_SharedBitmap_,        0x4db26476, 0x6787, 0x4046, 0xb8, 0x36, 0xe8, 0x41, 0x2a, 0x9e, 0x8a, 0x27);
TT_GUID(IID_IThumbnailCache_,       0xf676c15d, 0x596a, 0x4ce2, 0x82, 0x34, 0x33, 0x99, 0x6f, 0x44, 0x5d, 0xb1);
TT_GUID(IID_ISharedBitmap_,         0x091162a4, 0xbc96, 0x411f, 0xaa, 0xe8, 0xc5, 0x12, 0x2c, 0xd0, 0x33, 0x63);

struct WTS_THUMBNAILID_ { BYTE rgbKey[16]; };
static_assert(sizeof(WTS_THUMBNAILID_) == 16);

struct ISharedBitmap_ : tt::IUnknown {
    virtual HRESULT WINAPI GetSharedBitmap(HANDLE *phbm) = 0;
    virtual HRESULT WINAPI GetSize(SIZE_ *pSize) = 0;
    virtual HRESULT WINAPI GetFormat(int32_t *pat) = 0;
    virtual HRESULT WINAPI InitializeBitmap(HANDLE hbm, int32_t wtsAT) = 0;
    virtual HRESULT WINAPI Detach(HANDLE *phbm) = 0;
};

struct IThumbnailCache_ : tt::IUnknown {
    virtual HRESULT WINAPI GetThumbnail(IShellItem_ *pShellItem, UINT cxyRequestedThumbSize, DWORD flags,
                                        ISharedBitmap_ **ppvThumb, DWORD *pOutFlags, WTS_THUMBNAILID_ *pThumbnailID) = 0;
    virtual HRESULT WINAPI GetThumbnailByID(WTS_THUMBNAILID_ thumbnailID, UINT cxyRequestedThumbSize,
                                            ISharedBitmap_ **ppvThumb, DWORD *pOutFlags) = 0;
};

struct BITMAP_HEADER_ {
    int32_t bmType, bmWidth, bmHeight, bmWidthBytes;
    WORD bmPlanes, bmBitsPixel;
    void *bmBits;
};

struct BITMAPINFOHEADER_TC_ {
    DWORD biSize;
    int32_t biWidth, biHeight;
    WORD biPlanes, biBitCount;
    DWORD biCompression, biSizeImage;
    int32_t biXPelsPerMeter, biYPelsPerMeter;
    DWORD biClrUsed, biClrImportant;
};
static_assert(sizeof(BITMAPINFOHEADER_TC_) == 40);

class SharedBitmapImpl final : public ISharedBitmap_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    HANDLE hbm_ = nullptr;
    int32_t alpha_ = 0; /* WTSAT_UNKNOWN */
    SIZE_ size_ = { 0, 0 };

    ~SharedBitmapImpl()
    {
        if (hbm_) {
            auto del_obj = lookup_api<BOOL (WINAPI *)(HANDLE), "gdi32", "DeleteObject">();
            if (del_obj) del_obj(hbm_);
        }
        pthread_mutex_destroy(&mu_);
    }

public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_ISharedBitmap_) {
            return p2_addref_poke(ppv, static_cast<ISharedBitmap_ *>(this), this);
        }
        return tt_com_qi_ftm(this, id, ppv);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI GetSharedBitmap(HANDLE *phbm) override
    {
        if (!tt_probe_write_obj(phbm)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        HANDLE h = hbm_;
        pthread_mutex_unlock(&mu_);
        if (!p2_poke(phbm, h)) return E_POINTER;
        return h ? S_OK : E_FAIL;
    }
    HRESULT WINAPI GetSize(SIZE_ *pSize) override
    {
        if (!tt_probe_write_obj(pSize)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        SIZE_ sz = size_;
        pthread_mutex_unlock(&mu_);
        return p2_poke(pSize, sz) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetFormat(int32_t *pat) override
    {
        if (!tt_probe_write_obj(pat)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        int32_t a = alpha_;
        pthread_mutex_unlock(&mu_);
        return p2_poke(pat, a) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI InitializeBitmap(HANDLE hbm, int32_t wtsAT) override
    {
        if (!hbm) return E_INVALIDARG;
        SIZE_ sz = { 0, 0 };
        auto get_obj = lookup_api<int32_t (WINAPI *)(HANDLE, int32_t, void *), "gdi32", "GetObjectW">();
        if (get_obj) {
            BITMAP_HEADER_ bm = {};
            if (get_obj(hbm, (int32_t)sizeof(bm), &bm) > 0) {
                sz.cx = bm.bmWidth;
                sz.cy = bm.bmHeight < 0 ? -bm.bmHeight : bm.bmHeight;
            }
        }
        HANDLE old = nullptr;
        pthread_mutex_lock(&mu_);
        old = hbm_;
        hbm_ = hbm;
        alpha_ = wtsAT;
        size_ = sz;
        pthread_mutex_unlock(&mu_);
        if (old && old != hbm) {
            auto del_obj = lookup_api<BOOL (WINAPI *)(HANDLE), "gdi32", "DeleteObject">();
            if (del_obj) del_obj(old);
        }
        return S_OK;
    }
    HRESULT WINAPI Detach(HANDLE *phbm) override
    {
        if (!tt_probe_write_obj(phbm)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        HANDLE h = hbm_;
        SIZE_ sz = size_;
        hbm_ = nullptr;
        size_ = { 0, 0 };
        pthread_mutex_unlock(&mu_);
        if (!p2_poke(phbm, h)) {
            if (h) {
                bool restored = false;
                pthread_mutex_lock(&mu_);
                if (!hbm_) { hbm_ = h; size_ = sz; restored = true; }
                pthread_mutex_unlock(&mu_);
                if (!restored) {
                    auto del_obj = lookup_api<BOOL (WINAPI *)(HANDLE), "gdi32", "DeleteObject">();
                    if (del_obj) del_obj(h);
                }
            }
            return E_POINTER;
        }
        return h ? S_OK : E_FAIL;
    }
};

class LocalThumbnailCacheImpl final : public IThumbnailCache_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::map<std::string, UINT> cache_;

    static HANDLE create_dib(UINT cxy)
    {
        UINT dim = (cxy == 0) ? 32u : (cxy > 1024u ? 1024u : cxy);
        auto fn = lookup_api<HANDLE (WINAPI *)(HANDLE, const void *, UINT, void **, HANDLE, DWORD), "gdi32", "CreateDIBSection">();
        if (!fn) return nullptr;
        BITMAPINFOHEADER_TC_ bi = {};
        bi.biSize = sizeof(bi);
        bi.biWidth = (int32_t)dim;
        bi.biHeight = -(int32_t)dim;
        bi.biPlanes = 1;
        bi.biBitCount = 32;
        bi.biCompression = 0; /* BI_RGB */
        void *bits = nullptr;
        HANDLE hbm = fn(nullptr, &bi, 0, &bits, nullptr, 0);
        if (hbm && bits) {
            size_t px = (size_t)dim * (size_t)dim * 4u;
            memset(bits, 0xCC, px);
        }
        return hbm;
    }

    static WTS_THUMBNAILID_ hash_key(const std::u16string &s, UINT cxy)
    {
        uint64_t h1 = TT_FNV1A_64_OFFSET ^ (uint64_t)cxy;
        uint64_t h2 = TT_FNV1A_64_PRIME ^ ((uint64_t)cxy << 32);
        for (char16_t c : s) {
            h1 ^= (uint64_t)c; h1 *= TT_FNV1A_64_PRIME;
            h2 ^= (uint64_t)(c + 1); h2 *= 0x9e3779b97f4a7c15ull;
        }
        WTS_THUMBNAILID_ id = {};
        memcpy(id.rgbKey, &h1, 8);
        memcpy(id.rgbKey + 8, &h2, 8);
        return id;
    }

    ~LocalThumbnailCacheImpl() { pthread_mutex_destroy(&mu_); }

public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IThumbnailCache_) {
            return p2_addref_poke(ppv, static_cast<IThumbnailCache_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }

    HRESULT WINAPI GetThumbnail(IShellItem_ *pShellItem, UINT cxyRequestedThumbSize, DWORD,
                                ISharedBitmap_ **ppvThumb, DWORD *pOutFlags, WTS_THUMBNAILID_ *pThumbnailID) override
    {
        if (ppvThumb && !tt_probe_out_ptr((void **)ppvThumb)) return E_POINTER;
        if (pOutFlags && !tt_probe_write_obj(pOutFlags)) return E_POINTER;
        if (pThumbnailID && !tt_probe_write_obj(pThumbnailID)) return E_POINTER;
        if (!pShellItem) return E_INVALIDARG;
        if (!guest_com_ok(pShellItem, 6)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);

        std::u16string path;
        WCHAR *raw = nullptr;
        HRESULT dhr;
        { tt::AppCall app; dhr = pShellItem->GetDisplayName(0x80058000u /* SIGDN_FILESYSPATH */, &raw); }
        if (dhr == S_OK && raw) {
            tt_read_guest_wstr(raw, path);
            tt_CoTaskMemFree(raw);
        }
        WTS_THUMBNAILID_ tid = hash_key(path, cxyRequestedThumbSize);
        UINT dim = cxyRequestedThumbSize ? (cxyRequestedThumbSize > 1024u ? 1024u : cxyRequestedThumbSize) : 32u;

        std::string key;
        if (!tt::try_str_reserve(key, 16u)) return E_OUTOFMEMORY;
        key.assign((const char *)tid.rgbKey, 16u);
        pthread_mutex_lock(&mu_);
        auto it = cache_.find(key);
        if (it != cache_.end()) {
            it->second = dim;
        } else {
            if (!tt::try_alloc_probe(sizeof(decltype(cache_)::value_type) + sizeof(void *) * 4u + 64u)) {
                pthread_mutex_unlock(&mu_);
                return E_OUTOFMEMORY;
            }
            cache_.emplace(std::move(key), dim);
        }
        pthread_mutex_unlock(&mu_);

        if (pThumbnailID && !tt_probe_poke_copy(pThumbnailID, &tid, sizeof(tid))) return E_POINTER;
        if (pOutFlags && !p2_poke(pOutFlags, (DWORD)0)) return E_POINTER;
        if (ppvThumb) {
            auto *sb = new (std::nothrow) SharedBitmapImpl();
            if (!sb) return E_OUTOFMEMORY;
            HANDLE hbm = create_dib(dim);
            if (hbm) sb->InitializeBitmap(hbm, 2 /* WTSAT_ARGB */);
            if (!p2_poke(ppvThumb, static_cast<ISharedBitmap_ *>(sb))) { sb->Release(); return E_POINTER; }
        }
        return S_OK;
    }

    HRESULT WINAPI GetThumbnailByID(WTS_THUMBNAILID_ thumbnailID, UINT cxyRequestedThumbSize,
                                    ISharedBitmap_ **ppvThumb, DWORD *pOutFlags) override
    {
        if (ppvThumb && !tt_probe_out_ptr((void **)ppvThumb)) return E_POINTER;
        if (pOutFlags && !tt_probe_write_obj(pOutFlags)) return E_POINTER;

        std::string key((const char *)thumbnailID.rgbKey, 16);
        UINT dim = 0;
        pthread_mutex_lock(&mu_);
        auto it = cache_.find(key);
        if (it != cache_.end()) dim = it->second;
        pthread_mutex_unlock(&mu_);
        if (dim == 0) return HRESULT_ERROR_NOT_FOUND_;
        if (cxyRequestedThumbSize) dim = cxyRequestedThumbSize > 1024u ? 1024u : cxyRequestedThumbSize;

        if (pOutFlags && !p2_poke(pOutFlags, (DWORD)1)) return E_POINTER; /* WTS_LOWQUALITY / cached */
        if (ppvThumb) {
            auto *sb = new (std::nothrow) SharedBitmapImpl();
            if (!sb) return E_OUTOFMEMORY;
            HANDLE hbm = create_dib(dim);
            if (hbm) sb->InitializeBitmap(hbm, 2);
            return p2_publish_com(ppvThumb, sb);
        }
        return S_OK;
    }
};

/* ============================================================================
 * 7. shdocvw.dll (7 COM classes — registered via TT_COM_CLASS without touching src/shdocvw.cpp)
 *    CScriptErrorList, SearchAssistantOC, ShellBrowserWindow, ShellNameSpace,
 *    ShellSearchAssistantOC, ShellShellNameSpace, ShellUIHelper
 * ============================================================================ */

TT_GUID(CLSID_CScriptErrorList_,       0xefd01300, 0x160f, 0x11d2, 0xbb, 0x2e, 0x00, 0x80, 0x5f, 0xf7, 0xef, 0xca);
TT_GUID(CLSID_SearchAssistantOC_,      0xb45ff030, 0x4447, 0x11d2, 0x85, 0xde, 0x00, 0xc0, 0x4f, 0xa3, 0x5c, 0x89);
TT_GUID(CLSID_ShellBrowserWindow_,     0xc08afd90, 0xf2a1, 0x11d1, 0x84, 0x55, 0x00, 0xa0, 0xc9, 0x1f, 0x38, 0x80);
TT_GUID(CLSID_ShellNameSpace_,         0x55136805, 0xb2de, 0x11d1, 0xb9, 0xf2, 0x00, 0xa0, 0xc9, 0x8b, 0xc5, 0x47);
TT_GUID(CLSID_ShellSearchAssistantOC_, 0x2e71fd0f, 0xaab1, 0x42c0, 0x91, 0x46, 0x6d, 0x2c, 0x4e, 0xdc, 0xf0, 0x7d);
TT_GUID(CLSID_ShellShellNameSpace_,    0x2f2f1f96, 0x2bc1, 0x4b1c, 0xbe, 0x28, 0xea, 0x37, 0x74, 0xf4, 0x67, 0x6a);
TT_GUID(CLSID_ShellUIHelper_,          0x64ab4bb7, 0x111e, 0x11d1, 0x8f, 0x79, 0x00, 0xc0, 0x4f, 0xc2, 0xfb, 0xe1);

TT_GUID(IID_IScriptErrorList_,         0xf3470f24, 0x15fd, 0x11d2, 0xbb, 0x2e, 0x00, 0x80, 0x5f, 0xf7, 0xef, 0xca);
TT_GUID(IID_ISearchAssistantOC_,       0x72423e8f, 0x8011, 0x11d2, 0xbe, 0x79, 0x00, 0xa0, 0xc9, 0xa8, 0x3d, 0xa1);
TT_GUID(IID_IWebBrowser_,              0xeab22ac1, 0x30c1, 0x11cf, 0xa7, 0xeb, 0x00, 0x00, 0xc0, 0x5b, 0xae, 0x0b);
TT_GUID(IID_IWebBrowserApp_,           0x0002df05, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IWebBrowser2_,             0xd30c1661, 0xcdaf, 0x11d0, 0x8a, 0x3e, 0x00, 0xc0, 0x4f, 0xc9, 0xe2, 0x6e);
TT_GUID(IID_IShellFavoritesNameSpace_, 0x55136804, 0xb2de, 0x11d1, 0xb9, 0xf2, 0x00, 0xa0, 0xc9, 0x8b, 0xc5, 0x47);
TT_GUID(IID_IShellNameSpace_,          0xe572d3c9, 0x37be, 0x4ae2, 0x82, 0x5d, 0xd5, 0x21, 0x76, 0x3e, 0x31, 0x08);
TT_GUID(IID_IShellUIHelper_,           0x729fe2f8, 0x1ea8, 0x11d1, 0x8f, 0x85, 0x00, 0xc0, 0x4f, 0xc2, 0xfb, 0xe1);

struct IScriptErrorList_ : IDispatch {
    virtual HRESULT WINAPI advanceError() = 0;
    virtual HRESULT WINAPI retreatError() = 0;
    virtual HRESULT WINAPI canAdvanceError(LONG *pfCanAdvance) = 0;
    virtual HRESULT WINAPI canRetreatError(LONG *pfCanRetreat) = 0;
    virtual HRESULT WINAPI getErrorLine(LONG *plLine) = 0;
    virtual HRESULT WINAPI getErrorChar(LONG *plChar) = 0;
    virtual HRESULT WINAPI getErrorCode(LONG *plCode) = 0;
    virtual HRESULT WINAPI getErrorMsg(BSTR *pstr) = 0;
    virtual HRESULT WINAPI getErrorUrl(BSTR *pstr) = 0;
    virtual HRESULT WINAPI getAlwaysShowLockState(LONG *pfAlwaysShowLocked) = 0;
    virtual HRESULT WINAPI getDetailsPaneOpen(LONG *pfDetailsPaneOpen) = 0;
    virtual HRESULT WINAPI setDetailsPaneOpen(LONG fDetailsPaneOpen) = 0;
    virtual HRESULT WINAPI getPerErrorDisplay(LONG *pfPerErrorDisplay) = 0;
    virtual HRESULT WINAPI setPerErrorDisplay(LONG fPerErrorDisplay) = 0;
};

struct ISearchAssistantOC_ : IDispatch {
    virtual HRESULT WINAPI AddNextMenuItem(BSTR bstrText, LONG idItem) = 0;
    virtual HRESULT WINAPI SetDefaultSearchUrl(BSTR bstrUrl) = 0;
    virtual HRESULT WINAPI NavigateToDefaultSearch() = 0;
    virtual HRESULT WINAPI IsRestricted(BSTR bstrGuid, VARIANT_BOOL *pVal) = 0;
    virtual HRESULT WINAPI get_ShellFeaturesEnabled(VARIANT_BOOL *pVal) = 0;
    virtual HRESULT WINAPI get_SearchAssistantDefault(VARIANT_BOOL *pVal) = 0;
    virtual HRESULT WINAPI get_Searches(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI get_InWebFolder(VARIANT_BOOL *pVal) = 0;
    virtual HRESULT WINAPI PutProperty(VARIANT_BOOL bPerLocale, BSTR bstrName, BSTR bstrValue) = 0;
    virtual HRESULT WINAPI GetProperty(VARIANT_BOOL bPerLocale, BSTR bstrName, BSTR *pbstrValue) = 0;
    virtual HRESULT WINAPI put_EventHandled(VARIANT_BOOL rhs) = 0;
    virtual HRESULT WINAPI ResetNextMenu() = 0;
    virtual HRESULT WINAPI FindOnWeb() = 0;
    virtual HRESULT WINAPI FindFilesOrFolders() = 0;
    virtual HRESULT WINAPI FindComputer() = 0;
    virtual HRESULT WINAPI FindPrinter() = 0;
    virtual HRESULT WINAPI FindPeople() = 0;
    virtual HRESULT WINAPI GetSearchAssistantURL(VARIANT_BOOL bSubstitute, VARIANT_BOOL bCustomize, BSTR *pbstrValue) = 0;
    virtual HRESULT WINAPI NotifySearchSettingsChanged() = 0;
    virtual HRESULT WINAPI put_ASProvider(BSTR pProvider) = 0;
    virtual HRESULT WINAPI get_ASProvider(BSTR *pProvider) = 0;
    virtual HRESULT WINAPI put_ASSetting(int32_t pSetting) = 0;
    virtual HRESULT WINAPI get_ASSetting(int32_t *pSetting) = 0;
    virtual HRESULT WINAPI NETDetectNextNavigate() = 0;
    virtual HRESULT WINAPI PutFindText(BSTR FindText) = 0;
    virtual HRESULT WINAPI get_Version(int32_t *pVersion) = 0;
    virtual HRESULT WINAPI EncodeString(BSTR bstrValue, BSTR bstrCharSet, VARIANT_BOOL bUseUTF8, BSTR *pbstrResult) = 0;
};

struct IWebBrowser_ : IDispatch {
    virtual HRESULT WINAPI GoBack() = 0;
    virtual HRESULT WINAPI GoForward() = 0;
    virtual HRESULT WINAPI GoHome() = 0;
    virtual HRESULT WINAPI GoSearch() = 0;
    virtual HRESULT WINAPI Navigate(BSTR URL, VARIANT *Flags, VARIANT *TargetFrameName, VARIANT *PostData, VARIANT *Headers) = 0;
    virtual HRESULT WINAPI Refresh() = 0;
    virtual HRESULT WINAPI Refresh2(VARIANT *Level) = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI get_Application(IDispatch **ppDisp) = 0;
    virtual HRESULT WINAPI get_Parent(IDispatch **ppDisp) = 0;
    virtual HRESULT WINAPI get_Container(IDispatch **ppDisp) = 0;
    virtual HRESULT WINAPI get_Document(IDispatch **ppDisp) = 0;
    virtual HRESULT WINAPI get_TopLevelContainer(VARIANT_BOOL *pBool) = 0;
    virtual HRESULT WINAPI get_Type(BSTR *Type) = 0;
    virtual HRESULT WINAPI get_Left(LONG *pl) = 0;
    virtual HRESULT WINAPI put_Left(LONG Left) = 0;
    virtual HRESULT WINAPI get_Top(LONG *pl) = 0;
    virtual HRESULT WINAPI put_Top(LONG Top) = 0;
    virtual HRESULT WINAPI get_Width(LONG *pl) = 0;
    virtual HRESULT WINAPI put_Width(LONG Width) = 0;
    virtual HRESULT WINAPI get_Height(LONG *pl) = 0;
    virtual HRESULT WINAPI put_Height(LONG Height) = 0;
    virtual HRESULT WINAPI get_LocationName(BSTR *LocationName) = 0;
    virtual HRESULT WINAPI get_LocationURL(BSTR *LocationURL) = 0;
    virtual HRESULT WINAPI get_Busy(VARIANT_BOOL *pBool) = 0;
};

struct IWebBrowserApp_ : IWebBrowser_ {
    virtual HRESULT WINAPI Quit() = 0;
    virtual HRESULT WINAPI ClientToWindow(int32_t *pcx, int32_t *pcy) = 0;
    virtual HRESULT WINAPI PutProperty(BSTR Property, VARIANT vtValue) = 0;
    virtual HRESULT WINAPI GetProperty(BSTR Property, VARIANT *pvtValue) = 0;
    virtual HRESULT WINAPI get_Name(BSTR *Name) = 0;
    virtual HRESULT WINAPI get_HWND(intptr_t *pHWND) = 0;
    virtual HRESULT WINAPI get_FullName(BSTR *FullName) = 0;
    virtual HRESULT WINAPI get_Path(BSTR *Path) = 0;
    virtual HRESULT WINAPI get_Visible(VARIANT_BOOL *pBool) = 0;
    virtual HRESULT WINAPI put_Visible(VARIANT_BOOL Value) = 0;
    virtual HRESULT WINAPI get_StatusBar(VARIANT_BOOL *pBool) = 0;
    virtual HRESULT WINAPI put_StatusBar(VARIANT_BOOL Value) = 0;
    virtual HRESULT WINAPI get_StatusText(BSTR *StatusText) = 0;
    virtual HRESULT WINAPI put_StatusText(BSTR StatusText) = 0;
    virtual HRESULT WINAPI get_ToolBar(int32_t *Value) = 0;
    virtual HRESULT WINAPI put_ToolBar(int32_t Value) = 0;
    virtual HRESULT WINAPI get_MenuBar(VARIANT_BOOL *Value) = 0;
    virtual HRESULT WINAPI put_MenuBar(VARIANT_BOOL Value) = 0;
    virtual HRESULT WINAPI get_FullScreen(VARIANT_BOOL *pbFullScreen) = 0;
    virtual HRESULT WINAPI put_FullScreen(VARIANT_BOOL bFullScreen) = 0;
};

struct IWebBrowser2_ : IWebBrowserApp_ {
    virtual HRESULT WINAPI Navigate2(VARIANT *URL, VARIANT *Flags, VARIANT *TargetFrameName, VARIANT *PostData, VARIANT *Headers) = 0;
    virtual HRESULT WINAPI QueryStatusWB(int32_t cmdID, int32_t *pcmdf) = 0;
    virtual HRESULT WINAPI ExecWB(int32_t cmdID, int32_t cmdexecopt, VARIANT *pvaIn, VARIANT *pvaOut) = 0;
    virtual HRESULT WINAPI ShowBrowserBar(VARIANT *pvaClsid, VARIANT *pvarShow, VARIANT *pvarSize) = 0;
    virtual HRESULT WINAPI get_ReadyState(int32_t *plReadyState) = 0;
    virtual HRESULT WINAPI get_Offline(VARIANT_BOOL *pbOffline) = 0;
    virtual HRESULT WINAPI put_Offline(VARIANT_BOOL bOffline) = 0;
    virtual HRESULT WINAPI get_Silent(VARIANT_BOOL *pbSilent) = 0;
    virtual HRESULT WINAPI put_Silent(VARIANT_BOOL bSilent) = 0;
    virtual HRESULT WINAPI get_RegisterAsBrowser(VARIANT_BOOL *pbRegister) = 0;
    virtual HRESULT WINAPI put_RegisterAsBrowser(VARIANT_BOOL bRegister) = 0;
    virtual HRESULT WINAPI get_RegisterAsDropTarget(VARIANT_BOOL *pbRegister) = 0;
    virtual HRESULT WINAPI put_RegisterAsDropTarget(VARIANT_BOOL bRegister) = 0;
    virtual HRESULT WINAPI get_TheaterMode(VARIANT_BOOL *pbRegister) = 0;
    virtual HRESULT WINAPI put_TheaterMode(VARIANT_BOOL bRegister) = 0;
    virtual HRESULT WINAPI get_AddressBar(VARIANT_BOOL *Value) = 0;
    virtual HRESULT WINAPI put_AddressBar(VARIANT_BOOL Value) = 0;
    virtual HRESULT WINAPI get_Resizable(VARIANT_BOOL *Value) = 0;
    virtual HRESULT WINAPI put_Resizable(VARIANT_BOOL Value) = 0;
};

struct IShellFavoritesNameSpace_ : IDispatch {
    virtual HRESULT WINAPI MoveSelectionUp() = 0;
    virtual HRESULT WINAPI MoveSelectionDown() = 0;
    virtual HRESULT WINAPI ResetSort() = 0;
    virtual HRESULT WINAPI NewFolder() = 0;
    virtual HRESULT WINAPI Synchronize() = 0;
    virtual HRESULT WINAPI Import() = 0;
    virtual HRESULT WINAPI Export() = 0;
    virtual HRESULT WINAPI InvokeContextMenuCommand(BSTR strCommand) = 0;
    virtual HRESULT WINAPI MoveSelectionTo() = 0;
    virtual HRESULT WINAPI get_SubscriptionsEnabled(VARIANT_BOOL *pBool) = 0;
    virtual HRESULT WINAPI CreateSubscriptionForSelection(VARIANT_BOOL *pBool) = 0;
    virtual HRESULT WINAPI DeleteSubscriptionForSelection(VARIANT_BOOL *pBool) = 0;
    virtual HRESULT WINAPI SetRoot(BSTR bstrFullPath) = 0;
};

struct IShellNameSpace_ : IShellFavoritesNameSpace_ {
    virtual HRESULT WINAPI get_EnumOptions(LONG *pgrfEnumFlags) = 0;
    virtual HRESULT WINAPI put_EnumOptions(LONG pgrfEnumFlags) = 0;
    virtual HRESULT WINAPI get_SelectedItem(IDispatch **pItem) = 0;
    virtual HRESULT WINAPI put_SelectedItem(IDispatch *pItem) = 0;
    virtual HRESULT WINAPI get_Root(VARIANT *pvar) = 0;
    virtual HRESULT WINAPI put_Root(VARIANT pvar) = 0;
    virtual HRESULT WINAPI get_Depth(int32_t *piDepth) = 0;
    virtual HRESULT WINAPI put_Depth(int32_t piDepth) = 0;
    virtual HRESULT WINAPI get_Mode(UINT *puMode) = 0;
    virtual HRESULT WINAPI put_Mode(UINT puMode) = 0;
    virtual HRESULT WINAPI get_Flags(ULONG *pdwFlags) = 0;
    virtual HRESULT WINAPI put_Flags(ULONG pdwFlags) = 0;
    virtual HRESULT WINAPI put_TVFlags(ULONG dwFlags) = 0;
    virtual HRESULT WINAPI get_TVFlags(ULONG *dwFlags) = 0;
    virtual HRESULT WINAPI get_Columns(BSTR *bstrColumns) = 0;
    virtual HRESULT WINAPI put_Columns(BSTR bstrColumns) = 0;
    virtual HRESULT WINAPI get_CountViewTypes(int32_t *piTypes) = 0;
    virtual HRESULT WINAPI SetViewType(int32_t iType) = 0;
    virtual HRESULT WINAPI SelectedItems(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI Expand(VARIANT var, int32_t iDepth) = 0;
    virtual HRESULT WINAPI UnselectAll() = 0;
};

struct IShellUIHelper_ : IDispatch {
    virtual HRESULT WINAPI ResetFirstBootMode() = 0;
    virtual HRESULT WINAPI ResetSafeMode() = 0;
    virtual HRESULT WINAPI RefreshOfflineDesktop() = 0;
    virtual HRESULT WINAPI AddFavorite(BSTR URL, VARIANT *Title) = 0;
    virtual HRESULT WINAPI AddChannel(BSTR URL) = 0;
    virtual HRESULT WINAPI AddDesktopComponent(BSTR URL, BSTR Type, VARIANT *Left, VARIANT *Top, VARIANT *Width, VARIANT *Height) = 0;
    virtual HRESULT WINAPI IsSubscribed(BSTR URL, VARIANT_BOOL *pBool) = 0;
    virtual HRESULT WINAPI NavigateAndFind(BSTR URL, BSTR strQuery, VARIANT *varTargetFrame) = 0;
    virtual HRESULT WINAPI ImportExportFavorites(VARIANT_BOOL fImport, BSTR strImpExpPath) = 0;
    virtual HRESULT WINAPI AutoCompleteSaveForm(VARIANT *Form) = 0;
    virtual HRESULT WINAPI AutoScan(BSTR strSearch, BSTR strFailureUrl, VARIANT *pvarTargetFrame) = 0;
    virtual HRESULT WINAPI AutoCompleteAttach(VARIANT *Reserved) = 0;
    virtual HRESULT WINAPI ShowBrowserUI(BSTR bstrName, VARIANT *pvarIn, VARIANT *pvarOut) = 0;
};

#define TT_DISPATCH_NO_TYPEINFO                                                                         \
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override                                                   \
    { if (!tt_probe_write_obj(n)) return E_POINTER; *n = 0; return S_OK; }                                     \
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override                                     \
    { if (tt_probe_out_ptr((void **)ti)) return E_NOTIMPL; return E_POINTER; }

#define TT_DISPATCH_BOILERPLATE                                                                         \
    TT_DISPATCH_NO_TYPEINFO                                                                             \
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override                 \
    { return DISP_E_UNKNOWNNAME; }                                                                      \
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override \
    { return DISP_E_MEMBERNOTFOUND; }

class ScriptErrorListImpl final : public IScriptErrorList_ {
    LONG refs_ = 1;
    LONG details_open_ = 0;
    LONG per_err_ = 0;
    ~ScriptErrorListImpl() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IDispatch_ || id == IID_IScriptErrorList_) {
            return p2_addref_poke(ppv, static_cast<IScriptErrorList_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    TT_DISPATCH_BOILERPLATE
    HRESULT WINAPI advanceError() override { return S_OK; }
    HRESULT WINAPI retreatError() override { return S_OK; }
    HRESULT WINAPI canAdvanceError(LONG *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI canRetreatError(LONG *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI getErrorLine(LONG *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI getErrorChar(LONG *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI getErrorCode(LONG *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI getErrorMsg(BSTR *p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return p2l_poke_bstr(p, tt_SysAllocString((const WCHAR *)u"")); }
    HRESULT WINAPI getErrorUrl(BSTR *p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return p2l_poke_bstr(p, tt_SysAllocString((const WCHAR *)u"")); }
    HRESULT WINAPI getAlwaysShowLockState(LONG *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI getDetailsPaneOpen(LONG *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = __atomic_load_n(&details_open_, __ATOMIC_ACQUIRE); return S_OK; }
    HRESULT WINAPI setDetailsPaneOpen(LONG v) override { __atomic_store_n(&details_open_, v, __ATOMIC_RELEASE); return S_OK; }
    HRESULT WINAPI getPerErrorDisplay(LONG *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = __atomic_load_n(&per_err_, __ATOMIC_ACQUIRE); return S_OK; }
    HRESULT WINAPI setPerErrorDisplay(LONG v) override { __atomic_store_n(&per_err_, v, __ATOMIC_RELEASE); return S_OK; }
};

class SearchAssistantOCImpl final : public ISearchAssistantOC_ {
    struct SearchContextTearOff final : public ISearchContext {
        SearchAssistantOCImpl *owner_;
        explicit SearchContextTearOff(SearchAssistantOCImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetSearchUrl(BSTR *pbstrSearchUrl) override
        {
            if (!tt_probe_out_ptr((void **)pbstrSearchUrl)) return E_POINTER;
            pthread_mutex_lock(&owner_->mu_);
            std::u16string s = owner_->search_url_;
            pthread_mutex_unlock(&owner_->mu_);
            return p2l_poke_bstr(pbstrSearchUrl, tt_alloc_bstr(s));
        }
        HRESULT WINAPI GetSearchText(BSTR *pbstrSearchText) override
        {
            if (!tt_probe_out_ptr((void **)pbstrSearchText)) return E_POINTER;
            pthread_mutex_lock(&owner_->mu_);
            std::u16string s = owner_->find_text_;
            pthread_mutex_unlock(&owner_->mu_);
            return p2l_poke_bstr(pbstrSearchText, tt_alloc_bstr(s));
        }
        HRESULT WINAPI GetSearchStyle(DWORD *pdwSearchStyle) override
        {
            if (!tt_probe_write_obj(pdwSearchStyle)) return E_POINTER;
            pthread_mutex_lock(&owner_->mu_);
            DWORD st = (DWORD)owner_->as_setting_;
            pthread_mutex_unlock(&owner_->mu_);
            *pdwSearchStyle = st;
            return S_OK;
        }
    };
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    SearchContextTearOff ctx_{ this };
    int32_t as_setting_ = 0;
    std::u16string provider_;
    std::u16string search_url_;
    std::u16string find_text_;
    std::map<std::u16string, std::u16string> props_;
    ~SearchAssistantOCImpl() { pthread_mutex_destroy(&mu_); }
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IDispatch_ || id == IID_ISearchAssistantOC_) {
            return p2_addref_poke(ppv, static_cast<ISearchAssistantOC_ *>(this), this);
        }
        if (id == IID_ISearchContext) {
            return p2_addref_poke(ppv, static_cast<ISearchContext *>(&ctx_), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    TT_DISPATCH_BOILERPLATE
    HRESULT WINAPI AddNextMenuItem(BSTR, LONG) override { return S_OK; }
    HRESULT WINAPI SetDefaultSearchUrl(BSTR u) override
    {
        std::u16string s;
        if (u && !tt_read_guest_wstr(u, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); search_url_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI NavigateToDefaultSearch() override { return S_OK; }
    HRESULT WINAPI IsRestricted(BSTR, VARIANT_BOOL *pVal) override { if (!tt_probe_write_obj(pVal)) return E_POINTER; *pVal = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI get_ShellFeaturesEnabled(VARIANT_BOOL *pVal) override { if (!tt_probe_write_obj(pVal)) return E_POINTER; *pVal = VARIANT_TRUE; return S_OK; }
    HRESULT WINAPI get_SearchAssistantDefault(VARIANT_BOOL *pVal) override { if (!tt_probe_write_obj(pVal)) return E_POINTER; *pVal = VARIANT_FALSE; return S_OK; }
    struct SearchesImpl final : IDispatch {
        LONG refs_ = 1;
        std::u16string def_id_;
        explicit SearchesImpl(std::u16string d) : def_id_(std::move(d)) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
        {
            if (!tt_probe_out_ptr(ppv)) return E_POINTER;
            GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
            static constexpr GUID kIID_ISearches = { 0x47c922a2, 0x3dd5, 0x11d2, { 0xbf, 0x8b, 0x00, 0xc0, 0x4f, 0xb9, 0x36, 0x61 } };
            if (id == IID_IUnknown || id == IID_IDispatch_ || id == kIID_ISearches) { return p2_addref_poke(ppv, this, this); }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
        TT_DISPATCH_BOILERPLATE
        virtual HRESULT WINAPI get_Count(LONG *plCount)
        {
            if (!tt_probe_write_obj(plCount)) return E_POINTER;
            *plCount = 0;
            return S_OK;
        }
        virtual HRESULT WINAPI get_Default(BSTR *pbstrDefault)
        {
            if (!tt_probe_out_ptr((void **)pbstrDefault)) return E_POINTER;
            return p2l_poke_bstr(pbstrDefault, tt_alloc_bstr(def_id_));
        }
        virtual HRESULT WINAPI Item(VARIANT, IDispatch **ppid)
        {
            if (!tt_probe_out_ptr((void **)ppid)) return E_POINTER;
            return S_FALSE;
        }
        virtual HRESULT WINAPI _NewEnum(tt::IUnknown **ppunk)
        {
            if (!tt_probe_out_ptr((void **)ppunk)) return E_POINTER;
            return E_FAIL;
        }
    };
    HRESULT WINAPI get_Searches(IDispatch **ppid) override
    {
        if (!tt_probe_out_ptr((void **)ppid)) return E_POINTER;
        std::u16string p;
        {
            tt::SysvScopedLock lk(mu_);
            if (!tt::try_str_reserve(p, provider_.size())) return E_OUTOFMEMORY;
            p = provider_;
        }
        return p2_publish_com(ppid, new (std::nothrow) SearchesImpl(std::move(p)));
    }
    HRESULT WINAPI get_InWebFolder(VARIANT_BOOL *pVal) override { if (!tt_probe_write_obj(pVal)) return E_POINTER; *pVal = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI PutProperty(VARIANT_BOOL, BSTR name, BSTR val) override
    {
        std::u16string k, v;
        if (!tt_read_guest_wstr(name, k)) return E_INVALIDARG;
        if (val && !tt_read_guest_wstr(val, v)) return E_INVALIDARG;
        HRESULT hr = S_OK;
        pthread_mutex_lock(&mu_);
        auto it = props_.find(k);
        if (it != props_.end()) {
            it->second = std::move(v);
        } else if (tt::try_alloc_probe(sizeof(std::pair<const std::u16string, std::u16string>) + 64u)) {
            props_.emplace(std::move(k), std::move(v));
        } else {
            hr = E_OUTOFMEMORY;
        }
        pthread_mutex_unlock(&mu_);
        return hr;
    }
    HRESULT WINAPI GetProperty(VARIANT_BOOL, BSTR name, BSTR *out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        std::u16string k, v;
        if (!tt_read_guest_wstr(name, k)) return E_INVALIDARG;
        HRESULT hr = S_OK;
        pthread_mutex_lock(&mu_);
        auto it = props_.find(k);
        if (it != props_.end()) {
            if (tt::try_str_reserve(v, it->second.size())) v = it->second;
            else hr = E_OUTOFMEMORY;
        }
        pthread_mutex_unlock(&mu_);
        if (hr < 0) return hr;
        return p2l_poke_bstr(out, tt_alloc_bstr(v));
    }
    HRESULT WINAPI put_EventHandled(VARIANT_BOOL) override { return S_OK; }
    HRESULT WINAPI ResetNextMenu() override { return S_OK; }
    HRESULT WINAPI FindOnWeb() override { return S_OK; }
    HRESULT WINAPI FindFilesOrFolders() override { return S_OK; }
    HRESULT WINAPI FindComputer() override { return S_OK; }
    HRESULT WINAPI FindPrinter() override { return S_OK; }
    HRESULT WINAPI FindPeople() override { return S_OK; }
    HRESULT WINAPI GetSearchAssistantURL(VARIANT_BOOL, VARIANT_BOOL, BSTR *out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        return p2l_poke_bstr(out, tt_SysAllocString((const WCHAR *)u""));
    }
    HRESULT WINAPI NotifySearchSettingsChanged() override { return S_OK; }
    HRESULT WINAPI put_ASProvider(BSTR p) override
    {
        std::u16string s;
        if (p && !tt_read_guest_wstr(p, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); provider_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_ASProvider(BSTR *out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        pthread_mutex_lock(&mu_); std::u16string s = provider_; pthread_mutex_unlock(&mu_);
        return p2l_poke_bstr(out, tt_alloc_bstr(s));
    }
    HRESULT WINAPI put_ASSetting(int32_t s) override { pthread_mutex_lock(&mu_); as_setting_ = s; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_ASSetting(int32_t *s) override { if (!tt_probe_write_obj(s)) return E_POINTER; pthread_mutex_lock(&mu_); int32_t v = as_setting_; pthread_mutex_unlock(&mu_); *s = v; return S_OK; }
    HRESULT WINAPI NETDetectNextNavigate() override { return S_OK; }
    HRESULT WINAPI PutFindText(BSTR t) override
    {
        std::u16string s;
        if (t && !tt_read_guest_wstr(t, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); find_text_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_Version(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 6; return S_OK; }
    HRESULT WINAPI EncodeString(BSTR val, BSTR, VARIANT_BOOL, BSTR *out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        std::u16string s;
        if (val && !tt_read_guest_wstr(val, s)) return E_INVALIDARG;
        return p2l_poke_bstr(out, tt_alloc_bstr(s));
    }
};

class NewWindowManagerImpl final : public INewWindowManager {
    LONG refs_ = 1;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_INewWindowManager) {
            return p2_addref_poke(ppv, static_cast<INewWindowManager *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI EvaluateNewWindow(const WCHAR *pszUrl, const WCHAR *, const WCHAR *, const WCHAR *, BOOL, DWORD dwFlags, DWORD) override
    {
        std::u16string u;
        if (!pszUrl || !tt_read_guest_wstr(pszUrl, u) || u.empty()) return E_INVALIDARG;
        /* NWMF_USERALLOWED (0x10) / NWMF_FORCEWINDOW (0x20) / default allow -> S_OK; NWMF_SUGGESTWINDOW / popup block if unsupported -> S_OK */
        (void)dwFlags;
        return S_OK;
    }
};

class ShellBrowserWindowImpl final : public IWebBrowser2_ {
    struct NewWinMgrTearOff final : public INewWindowManager {
        ShellBrowserWindowImpl *owner_;
        explicit NewWinMgrTearOff(ShellBrowserWindowImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI EvaluateNewWindow(const WCHAR *pszUrl, const WCHAR *, const WCHAR *, const WCHAR *, BOOL, DWORD, DWORD) override
        {
            std::u16string u;
            if (!pszUrl || !tt_read_guest_wstr(pszUrl, u) || u.empty()) return E_INVALIDARG;
            return S_OK;
        }
    };
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    NewWinMgrTearOff nwm_{ this };
    LONG left_ = 0, top_ = 0, width_ = 800, height_ = 600;
    VARIANT_BOOL visible_ = VARIANT_FALSE, statusbar_ = VARIANT_TRUE, menubar_ = VARIANT_TRUE;
    VARIANT_BOOL fullscreen_ = VARIANT_FALSE, offline_ = VARIANT_FALSE, silent_ = VARIANT_FALSE;
    VARIANT_BOOL reg_browser_ = VARIANT_FALSE, reg_drop_ = VARIANT_FALSE, theater_ = VARIANT_FALSE;
    VARIANT_BOOL addrbar_ = VARIANT_TRUE, resizable_ = VARIANT_TRUE;
    int32_t toolbar_ = 1;
    std::u16string url_;
    std::u16string status_text_;
    std::map<std::u16string, VariantBox *> props_;
    ~ShellBrowserWindowImpl()
    {
        pthread_mutex_destroy(&mu_);
    }
    static void destroy(void *p)
    {
        auto *self = static_cast<ShellBrowserWindowImpl *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->props_.empty()) {
                auto it = self->props_.begin();
                VariantBox *b = it->second;
                self->props_.erase(it);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (b) b->unpin();
            }
            retry.end();
        }
        delete self;
    }
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IDispatch_ || id == IID_IWebBrowser_ ||
            id == IID_IWebBrowserApp_ || id == IID_IWebBrowser2_ || id == orpc::IID_TitaniaInprocProxy /* Explorer's on Windows */) {
            return p2_addref_poke(ppv, static_cast<IWebBrowser2_ *>(this), this);
        }
        if (id == IID_INewWindowManager) {
            return p2_addref_poke(ppv, static_cast<INewWindowManager *>(&nwm_), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DESTROY_THIS(); return (ULONG)r; }
    TT_DISPATCH_BOILERPLATE
    HRESULT WINAPI GoBack() override { return S_OK; }
    HRESULT WINAPI GoForward() override { return S_OK; }
    HRESULT WINAPI GoHome() override { return S_OK; }
    HRESULT WINAPI GoSearch() override { return S_OK; }
    HRESULT WINAPI Navigate(BSTR url, VARIANT *, VARIANT *, VARIANT *, VARIANT *) override
    {
        std::u16string s;
        if (url && !tt_read_guest_wstr(url, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); url_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Refresh() override { return S_OK; }
    HRESULT WINAPI Refresh2(VARIANT *) override { return S_OK; }
    HRESULT WINAPI Stop() override { return S_OK; }
    HRESULT WINAPI get_Application(IDispatch **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return p2_addref_poke(p, this, this); }
    HRESULT WINAPI get_Parent(IDispatch **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return p2_addref_poke(p, this, this); }
    HRESULT WINAPI get_Container(IDispatch **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return E_NOINTERFACE; }
    HRESULT WINAPI get_Document(IDispatch **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return S_FALSE; }
    HRESULT WINAPI get_TopLevelContainer(VARIANT_BOOL *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = VARIANT_TRUE; return S_OK; }
    HRESULT WINAPI get_Type(BSTR *p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return p2l_poke_bstr(p, tt_SysAllocString((const WCHAR *)u"HTML Document")); }
    HRESULT WINAPI get_Left(LONG *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; pthread_mutex_lock(&mu_); LONG v = left_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI put_Left(LONG v) override { pthread_mutex_lock(&mu_); left_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Top(LONG *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; pthread_mutex_lock(&mu_); LONG v = top_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI put_Top(LONG v) override { pthread_mutex_lock(&mu_); top_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Width(LONG *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; pthread_mutex_lock(&mu_); LONG v = width_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI put_Width(LONG v) override { pthread_mutex_lock(&mu_); width_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Height(LONG *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; pthread_mutex_lock(&mu_); LONG v = height_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI put_Height(LONG v) override { pthread_mutex_lock(&mu_); height_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_LocationName(BSTR *p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; pthread_mutex_lock(&mu_); std::u16string s = url_; pthread_mutex_unlock(&mu_); return p2l_poke_bstr(p, tt_alloc_bstr(s)); }
    HRESULT WINAPI get_LocationURL(BSTR *p) override { return get_LocationName(p); }
    HRESULT WINAPI get_Busy(VARIANT_BOOL *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI Quit() override { return S_OK; }
    HRESULT WINAPI ClientToWindow(int32_t *cx, int32_t *cy) override { if (!tt_probe_write_obj(cx) || !tt_probe_write_obj(cy)) return E_POINTER; return S_OK; }
    HRESULT WINAPI PutProperty(BSTR prop, VARIANT val) override
    {
        auto *kp = new (std::nothrow) std::u16string();
        if (!kp) return E_OUTOFMEMORY;
        if (!tt_read_guest_wstr(prop, *kp)) { delete kp; return E_INVALIDARG; }
        tt::SelfPin<tt::IUnknown> self_pin(this);
        tt::UnwindUndo kp_undo(kp, [](void *p) { delete static_cast<std::u16string *>(p); });
        VARIANT copy; tt_VariantInit(&copy);
        HRESULT hr;
        { tt::AppCall app; hr = tt_VariantCopy(&copy, &val); }
        if (hr < 0) { kp_undo.end(); delete kp; return hr; }
        VariantBox *nb = new (std::nothrow) VariantBox(copy);
        if (!nb) {
            kp_undo.end();
            delete kp;
            { tt::AppCall app; tt_VariantClear(&copy); }
            return E_OUTOFMEMORY;
        }
        VariantBox *old = nullptr;
        pthread_mutex_lock(&mu_);
        auto it = props_.find(*kp);
        if (it != props_.end()) {
            old = it->second;
            it->second = nb;
        } else {
            if (!tt::try_alloc_probe(sizeof(decltype(props_)::value_type) + sizeof(void *) * 4u + 64u)) {
                pthread_mutex_unlock(&mu_);
                kp_undo.end();
                delete kp;
                nb->unpin();
                return E_OUTOFMEMORY;
            }
            props_.emplace(std::move(*kp), nb);
        }
        pthread_mutex_unlock(&mu_);
        kp_undo.end();
        delete kp;
        if (old) old->unpin();
        return S_OK;
    }
    HRESULT WINAPI GetProperty(BSTR prop, VARIANT *out) override
    {
        if (!tt_probe_write_obj(out)) return E_POINTER;
        tt_VariantInit(out);
        VariantBox *b = nullptr;
        {
            std::u16string k;
            if (!tt_read_guest_wstr(prop, k)) return E_INVALIDARG;
            pthread_mutex_lock(&mu_);
            auto it = props_.find(k);
            if (it != props_.end()) { b = it->second; if (b) b->pin(); }
            pthread_mutex_unlock(&mu_);
        }
        HRESULT hr = S_OK;
        if (b) {
            VarBoxPin pin(b);
            tt::AppCall app;
            hr = tt_VariantCopy(out, &b->val);
        }
        return hr;
    }
    HRESULT WINAPI get_Name(BSTR *p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return p2l_poke_bstr(p, tt_SysAllocString((const WCHAR *)u"File Explorer")); }
    HRESULT WINAPI get_HWND(intptr_t *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI get_FullName(BSTR *p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return p2l_poke_bstr(p, tt_SysAllocString((const WCHAR *)u"C:\\windows\\explorer.exe")); }
    HRESULT WINAPI get_Path(BSTR *p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return p2l_poke_bstr(p, tt_SysAllocString((const WCHAR *)u"C:\\windows\\")); }
    HRESULT WINAPI get_Visible(VARIANT_BOOL *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; pthread_mutex_lock(&mu_); VARIANT_BOOL v = visible_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI put_Visible(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); visible_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_StatusBar(VARIANT_BOOL *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; pthread_mutex_lock(&mu_); VARIANT_BOOL v = statusbar_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI put_StatusBar(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); statusbar_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_StatusText(BSTR *p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; pthread_mutex_lock(&mu_); std::u16string s = status_text_; pthread_mutex_unlock(&mu_); return p2l_poke_bstr(p, tt_alloc_bstr(s)); }
    HRESULT WINAPI put_StatusText(BSTR s) override { std::u16string tmp; if (s && !tt_read_guest_wstr(s, tmp)) return E_INVALIDARG; pthread_mutex_lock(&mu_); status_text_ = std::move(tmp); pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_ToolBar(int32_t *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; pthread_mutex_lock(&mu_); int32_t v = toolbar_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI put_ToolBar(int32_t v) override { pthread_mutex_lock(&mu_); toolbar_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_MenuBar(VARIANT_BOOL *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; pthread_mutex_lock(&mu_); VARIANT_BOOL v = menubar_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI put_MenuBar(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); menubar_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_FullScreen(VARIANT_BOOL *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; pthread_mutex_lock(&mu_); VARIANT_BOOL v = fullscreen_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI put_FullScreen(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); fullscreen_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI Navigate2(VARIANT *url, VARIANT *f, VARIANT *t, VARIANT *p, VARIANT *h) override
    {
        if (url && tt_probe_read_obj(url) && url->vt == VT_BSTR) return Navigate(url->bstrVal, f, t, p, h);
        return S_OK;
    }
    HRESULT WINAPI QueryStatusWB(int32_t, int32_t *pcmdf) override { if (!tt_probe_write_obj(pcmdf)) return E_POINTER; *pcmdf = 0; return S_OK; }
    HRESULT WINAPI ExecWB(int32_t, int32_t, VARIANT *, VARIANT *) override { return S_OK; }
    HRESULT WINAPI ShowBrowserBar(VARIANT *, VARIANT *, VARIANT *) override { return S_OK; }
    HRESULT WINAPI get_ReadyState(int32_t *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = 4 /* READYSTATE_COMPLETE */; return S_OK; }
    HRESULT WINAPI get_Offline(VARIANT_BOOL *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; pthread_mutex_lock(&mu_); VARIANT_BOOL v = offline_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI put_Offline(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); offline_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Silent(VARIANT_BOOL *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; pthread_mutex_lock(&mu_); VARIANT_BOOL v = silent_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI put_Silent(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); silent_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_RegisterAsBrowser(VARIANT_BOOL *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; pthread_mutex_lock(&mu_); VARIANT_BOOL v = reg_browser_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI put_RegisterAsBrowser(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); reg_browser_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_RegisterAsDropTarget(VARIANT_BOOL *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; pthread_mutex_lock(&mu_); VARIANT_BOOL v = reg_drop_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI put_RegisterAsDropTarget(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); reg_drop_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_TheaterMode(VARIANT_BOOL *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; pthread_mutex_lock(&mu_); VARIANT_BOOL v = theater_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI put_TheaterMode(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); theater_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_AddressBar(VARIANT_BOOL *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; pthread_mutex_lock(&mu_); VARIANT_BOOL v = addrbar_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI put_AddressBar(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); addrbar_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Resizable(VARIANT_BOOL *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; pthread_mutex_lock(&mu_); VARIANT_BOOL v = resizable_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI put_Resizable(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); resizable_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
};

class ShellNameSpaceImpl final : public IShellNameSpace_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    LONG enum_opts_ = 0;
    int32_t depth_ = 0;
    UINT mode_ = 0;
    ULONG flags_ = 0;
    ULONG tv_flags_ = 0;
    std::u16string cols_;
    VariantBox *root_ = nullptr;
    P2OleObjectTearOff<ShellNameSpaceImpl> ole_obj_{ this, &CLSID_ShellNameSpace_ };
    static void destroy(void *p)
    {
        auto *self = static_cast<ShellNameSpaceImpl *>(p);
        if (!self) return;
        if (!tt_unwind_ending && (self->root_ || self->ole_obj_.has_refs())) {
            tt::UnwindUndo retry(self, destroy, false, true);
            if (VariantBox *r = self->root_) { self->root_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); r->unpin(); }
            self->ole_obj_.drain_refs();
            retry.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(ShellNameSpaceImpl *p) { destroy(p); }
    ~ShellNameSpaceImpl() { pthread_mutex_destroy(&mu_); }
public:
    ShellNameSpaceImpl() = default;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IDispatch_ || id == IID_IShellFavoritesNameSpace_ || id == IID_IShellNameSpace_) {
            return p2_addref_poke(ppv, static_cast<IShellNameSpace_ *>(this), this);
        }
        if (id == IID_IOleObject_) {
            return p2_addref_poke(ppv, static_cast<IOleObject_ *>(&ole_obj_), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) destroy_cold(this); return (ULONG)r; }
    TT_DISPATCH_BOILERPLATE
    HRESULT WINAPI MoveSelectionUp() override { return S_OK; }
    HRESULT WINAPI MoveSelectionDown() override { return S_OK; }
    HRESULT WINAPI ResetSort() override { return S_OK; }
    HRESULT WINAPI NewFolder() override { return S_OK; }
    HRESULT WINAPI Synchronize() override { return S_OK; }
    HRESULT WINAPI Import() override { return S_OK; }
    HRESULT WINAPI Export() override { return S_OK; }
    HRESULT WINAPI InvokeContextMenuCommand(BSTR) override { return S_OK; }
    HRESULT WINAPI MoveSelectionTo() override { return S_OK; }
    HRESULT WINAPI get_SubscriptionsEnabled(VARIANT_BOOL *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI CreateSubscriptionForSelection(VARIANT_BOOL *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI DeleteSubscriptionForSelection(VARIANT_BOOL *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI SetRoot(BSTR path) override
    {
        std::u16string s;
        if (path && !tt_read_guest_wstr(path, s)) return E_INVALIDARG;
        VARIANT nv; tt_VariantInit(&nv);
        nv.vt = VT_BSTR;
        nv.bstrVal = tt_alloc_bstr(s);
        if (!nv.bstrVal) return E_OUTOFMEMORY;
        VariantBox *nb = new (std::nothrow) VariantBox(nv);
        if (!nb) { tt_VariantClear(&nv); return E_OUTOFMEMORY; }
        VariantBox *old = nullptr;
        pthread_mutex_lock(&mu_); old = root_; root_ = nb; pthread_mutex_unlock(&mu_);
        if (old) old->unpin();
        return S_OK;
    }
    HRESULT WINAPI get_EnumOptions(LONG *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; pthread_mutex_lock(&mu_); LONG v = enum_opts_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI put_EnumOptions(LONG v) override { pthread_mutex_lock(&mu_); enum_opts_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_SelectedItem(IDispatch **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return S_FALSE; }
    HRESULT WINAPI put_SelectedItem(IDispatch *) override { return S_OK; }
    HRESULT WINAPI get_Root(VARIANT *p) override
    {
        if (!tt_probe_write_obj(p)) return E_POINTER;
        tt_VariantInit(p);
        VariantBox *b = nullptr;
        pthread_mutex_lock(&mu_);
        b = root_;
        if (b) b->pin();
        pthread_mutex_unlock(&mu_);
        HRESULT hr = S_OK;
        if (b) {
            VarBoxPin pin(b);
            tt::AppCall app;
            hr = tt_VariantCopy(p, &b->val);
        }
        return hr;
    }
    HRESULT WINAPI put_Root(VARIANT v) override
    {
        tt::SelfPin<tt::IUnknown> self_pin(this);
        VARIANT copy; tt_VariantInit(&copy);
        HRESULT hr;
        { tt::AppCall app; hr = tt_VariantCopy(&copy, &v); }
        if (hr < 0) return hr;
        VariantBox *nb = new (std::nothrow) VariantBox(copy);
        if (!nb) { { tt::AppCall app; tt_VariantClear(&copy); } return E_OUTOFMEMORY; }
        VariantBox *old = nullptr;
        pthread_mutex_lock(&mu_); old = root_; root_ = nb; pthread_mutex_unlock(&mu_);
        if (old) old->unpin();
        return S_OK;
    }
    HRESULT WINAPI get_Depth(int32_t *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; pthread_mutex_lock(&mu_); int32_t v = depth_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI put_Depth(int32_t v) override { pthread_mutex_lock(&mu_); depth_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Mode(UINT *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; pthread_mutex_lock(&mu_); UINT v = mode_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI put_Mode(UINT v) override { pthread_mutex_lock(&mu_); mode_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Flags(ULONG *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; pthread_mutex_lock(&mu_); ULONG v = flags_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI put_Flags(ULONG v) override { pthread_mutex_lock(&mu_); flags_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI put_TVFlags(ULONG v) override { pthread_mutex_lock(&mu_); tv_flags_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_TVFlags(ULONG *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; pthread_mutex_lock(&mu_); ULONG v = tv_flags_; pthread_mutex_unlock(&mu_); *p = v; return S_OK; }
    HRESULT WINAPI get_Columns(BSTR *p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; pthread_mutex_lock(&mu_); std::u16string s = cols_; pthread_mutex_unlock(&mu_); return p2l_poke_bstr(p, tt_alloc_bstr(s)); }
    HRESULT WINAPI put_Columns(BSTR s) override { std::u16string tmp; if (s && !tt_read_guest_wstr(s, tmp)) return E_INVALIDARG; pthread_mutex_lock(&mu_); cols_ = std::move(tmp); pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_CountViewTypes(int32_t *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI SetViewType(int32_t) override { return S_OK; }
    HRESULT WINAPI SelectedItems(IDispatch **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return S_FALSE; }
    HRESULT WINAPI Expand(VARIANT, int32_t) override { return S_OK; }
    HRESULT WINAPI UnselectAll() override { return S_OK; }
};

class ShellUIHelperImpl final : public IShellUIHelper_ {
    LONG refs_ = 1;
    ~ShellUIHelperImpl() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IDispatch_ || id == IID_IShellUIHelper_) {
            return p2_addref_poke(ppv, static_cast<IShellUIHelper_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    TT_DISPATCH_BOILERPLATE
    HRESULT WINAPI ResetFirstBootMode() override { return S_OK; }
    HRESULT WINAPI ResetSafeMode() override { return S_OK; }
    HRESULT WINAPI RefreshOfflineDesktop() override { return S_OK; }
    HRESULT WINAPI AddFavorite(BSTR, VARIANT *) override { return S_OK; }
    HRESULT WINAPI AddChannel(BSTR) override { return S_OK; }
    HRESULT WINAPI AddDesktopComponent(BSTR, BSTR, VARIANT *, VARIANT *, VARIANT *, VARIANT *) override { return S_OK; }
    HRESULT WINAPI IsSubscribed(BSTR, VARIANT_BOOL *pBool) override { if (!tt_probe_write_obj(pBool)) return E_POINTER; *pBool = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI NavigateAndFind(BSTR, BSTR, VARIANT *) override { return S_OK; }
    HRESULT WINAPI ImportExportFavorites(VARIANT_BOOL, BSTR) override { return S_OK; }
    HRESULT WINAPI AutoCompleteSaveForm(VARIANT *) override { return S_OK; }
    HRESULT WINAPI AutoScan(BSTR, BSTR, VARIANT *) override { return S_OK; }
    HRESULT WINAPI AutoCompleteAttach(VARIANT *) override { return S_OK; }
    HRESULT WINAPI ShowBrowserUI(BSTR, VARIANT *, VARIANT *) override { return S_OK; }
};

/* ============================================================================
 * 8. shell32.dll (26 COM classes)
 * ============================================================================ */

TT_GUID(CLSID_ActiveDesktop_,                     0x75048700, 0xef1f, 0x11d0, 0x98, 0x88, 0x00, 0x60, 0x97, 0xde, 0xac, 0xf9);
TT_GUID(CLSID_ApplicationAssociationRegistration_,0x591209c7, 0x767b, 0x42b2, 0x9f, 0xba, 0x44, 0xee, 0x46, 0x15, 0xf2, 0xc7);
TT_GUID(CLSID_ApplicationDestinations_,           0x86c14003, 0x4d6b, 0x4ef3, 0xa7, 0xb4, 0x05, 0x06, 0x66, 0x3b, 0x2e, 0x68);
TT_GUID(CLSID_ApplicationDocumentLists_,          0x86bec222, 0x30f2, 0x47e0, 0x9f, 0x25, 0x60, 0xd1, 0x1c, 0xd7, 0x5c, 0x28);
TT_GUID(CLSID_AutoComplete_,                      0x00bb2763, 0x6a77, 0x11d0, 0xa5, 0x35, 0x00, 0xc0, 0x4f, 0xd7, 0xd0, 0x62);
TT_GUID(CLSID_ControlPanel_,                      0x21ec2020, 0x3aea, 0x1069, 0xa2, 0xdd, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d);
TT_GUID(CLSID_DestinationList_,                   0x77f10cf0, 0x3db5, 0x4966, 0xb5, 0x20, 0xb7, 0xc5, 0x4f, 0xd3, 0x5e, 0xd6);
TT_GUID(CLSID_EnumerableObjectCollection_,        0x2d3468c1, 0x36a7, 0x43b6, 0xac, 0x24, 0xd3, 0xf0, 0x2f, 0xd9, 0x60, 0x7a);
TT_GUID(CLSID_ExplorerBrowser_,                   0x71f96385, 0xddd6, 0x48d3, 0xa0, 0xc1, 0xae, 0x06, 0xe8, 0xb0, 0x55, 0xfb);
TT_GUID(CLSID_FileOperation_,                     0x3ad05575, 0x8857, 0x4850, 0x92, 0x77, 0x11, 0xb8, 0x5b, 0xdb, 0x8e, 0x09);
TT_GUID(CLSID_FolderShortcut_,                    0x0afaced1, 0xe828, 0x11d1, 0x91, 0x87, 0xb5, 0x32, 0xf1, 0xe9, 0x57, 0x5d);
TT_GUID(CLSID_KnownFolderManager_,                0x4df0c730, 0xdf9d, 0x4ae3, 0x91, 0x53, 0xaa, 0x6b, 0x82, 0xe9, 0x79, 0x5a);
TT_GUID(CLSID_MruLongList_,                       0x53bd6b4e, 0x3780, 0x4693, 0xaf, 0xc3, 0x71, 0x61, 0xc2, 0xf3, 0xee, 0x9c);
TT_GUID(CLSID_MyDocuments_,                       0x450d8fba, 0xad25, 0x11d0, 0x98, 0xa8, 0x08, 0x00, 0x36, 0x1b, 0x11, 0x03);
TT_GUID(CLSID_NetworkPlaces_,                     0x208d2c60, 0x3aea, 0x1069, 0xa2, 0xd7, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d);
TT_GUID(CLSID_NewMenu_,                           0xd969a300, 0xe7ff, 0x11d0, 0xa9, 0x3b, 0x00, 0xa0, 0xc9, 0x0f, 0x27, 0x19);
TT_GUID(CLSID_Printers_,                          0x2227a280, 0x3aea, 0x1069, 0xa2, 0xde, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d);
TT_GUID(CLSID_RecycleBin_,                        0x645ff040, 0x5081, 0x101b, 0x9f, 0x08, 0x00, 0xaa, 0x00, 0x2f, 0x95, 0x4e);
TT_GUID(CLSID_Shell_,                             0x13709620, 0xc279, 0x11ce, 0xa4, 0x9e, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(CLSID_ShellDispatchInproc_,               0x0a89a860, 0xd7b1, 0x11ce, 0x83, 0x50, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(CLSID_ShellFolderView_,                   0x62112aa1, 0xebe4, 0x11cf, 0xa5, 0xfb, 0x00, 0x20, 0xaf, 0xe7, 0x29, 0x2d);
TT_GUID(CLSID_ShellFolderViewOC_,                 0x9ba05971, 0xf6a8, 0x11cf, 0xa4, 0x42, 0x00, 0xa0, 0xc9, 0x0a, 0x8f, 0x39);
TT_GUID(CLSID_ShellImageDataFactory_,             0x66e4e4fb, 0xf385, 0x4dd0, 0x8d, 0x74, 0xa2, 0xef, 0xd1, 0xbc, 0x61, 0x78);
TT_GUID(CLSID_ShellItem_,                         0x9ac9fbe1, 0xe0a2, 0x4ad6, 0xb4, 0xee, 0xe2, 0x12, 0x01, 0x3e, 0xa9, 0x17);
TT_GUID(CLSID_UnixDosFolder_,                     0x9d20aae8, 0x0625, 0x44b0, 0x9c, 0xa7, 0x71, 0x88, 0x9c, 0x22, 0x54, 0xd9);
TT_GUID(CLSID_UnixFolder_,                        0xcc702eb2, 0x7dc5, 0x11d9, 0xc6, 0x87, 0x00, 0x04, 0x23, 0x8a, 0x01, 0xcd);

TT_GUID(IID_IActiveDesktop_,                      0xf490eb00, 0x1240, 0x11d1, 0x98, 0x88, 0x00, 0x60, 0x97, 0xde, 0xac, 0xf9);
TT_GUID(IID_IApplicationAssociationRegistration_, 0x4e530b0a, 0xe611, 0x4c77, 0xa3, 0xac, 0x90, 0x31, 0xd0, 0x22, 0x28, 0x1b);
TT_GUID(IID_IApplicationDestinations_,            0x12337d35, 0x94c6, 0x48a0, 0xbc, 0xe7, 0x6a, 0x9c, 0x69, 0xd4, 0xd6, 0x00);
TT_GUID(IID_IApplicationDocumentLists_,           0x3c594f9f, 0x9f30, 0x47a1, 0x97, 0x9a, 0xc9, 0xe8, 0x3d, 0x3d, 0x0a, 0x06);
TT_GUID(IID_IAutoComplete_,                       0x00bb2762, 0x6a77, 0x11d0, 0xa5, 0x35, 0x00, 0xc0, 0x4f, 0xd7, 0xd0, 0x62);
TT_GUID(IID_IAutoComplete2_,                      0xeac04bc0, 0x3791, 0x11d2, 0xbb, 0x95, 0x00, 0x60, 0x97, 0x7b, 0x46, 0x4c);
TT_GUID(IID_IAutoCompleteDropDown_,               0x3cd141f4, 0x3c6a, 0x11d2, 0xbc, 0xaa, 0x00, 0xc0, 0x4f, 0xd9, 0x29, 0xdb);
TT_GUID(IID_ICustomDestinationList_,              0x6332debf, 0x87b5, 0x4670, 0x90, 0xc0, 0x5e, 0x57, 0xb4, 0x08, 0xa4, 0x9e);
TT_GUID(IID_IExplorerBrowser_,                    0xdfd3b6b5, 0xc10c, 0x4be9, 0x85, 0xf6, 0xa6, 0x69, 0x69, 0xf4, 0x02, 0xf6);
TT_GUID(IID_IShellBrowser_p2,                     0x000214e2, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellView_p2,                        0x000214e3, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellFolder_p2,                      0x000214e6, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IObjectWithSite_p2,                   0xfc4801a3, 0x2ba9, 0x11cf, 0xa2, 0x29, 0x00, 0xaa, 0x00, 0x3d, 0x73, 0x52);
TT_GUID(IID_IInputObject_p2,                      0x68284faa, 0x6a48, 0x11d0, 0x8c, 0x78, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0xb4);
TT_GUID(IID_IConnectionPointContainer_p2,         0xb196b284, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);
TT_GUID(IID_IShellExtInit_p2,                     0x000214e8, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IContextMenu_p2,                      0x000214e4, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IContextMenu2_p2,                     0x000214f4, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IContextMenu3_p2,                     0xbcfce0a0, 0xec17, 0x11d0, 0x8d, 0x10, 0x00, 0xa0, 0xc9, 0x0f, 0x27, 0x19);
TT_GUID(IID_IFileOperation_,                      0x947aab5f, 0x0a5c, 0x4c13, 0xb4, 0xd6, 0x4b, 0xf7, 0x83, 0x6f, 0xc9, 0xf8);
TT_GUID(IID_IKnownFolder_,                        0x3aa7af7e, 0x9b36, 0x420c, 0xa8, 0xe3, 0xf7, 0x7d, 0x46, 0x74, 0xa4, 0x88);
TT_GUID(IID_IKnownFolderManager_,                 0x8be2d872, 0x86aa, 0x4d47, 0xb7, 0x76, 0x32, 0xcc, 0xa4, 0x0c, 0x70, 0x18);
TT_GUID(IID_IShellDispatch_,                      0xd8f015c0, 0xc278, 0x11ce, 0xa4, 0x9e, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(IID_IShellDispatch2_,                     0xa4c6892c, 0x3ba9, 0x11d2, 0x9d, 0xea, 0x00, 0xc0, 0x4f, 0xb1, 0x61, 0x62);
TT_GUID(IID_IShellFolderViewDual_,                0xe7a1af80, 0x4d96, 0x11cf, 0x96, 0x0c, 0x00, 0x80, 0xc7, 0xf4, 0xee, 0x85);
TT_GUID(IID_IShellFolderViewDual2_,               0x31c147b6, 0x0ade, 0x4a3c, 0xb5, 0x14, 0xdd, 0xf9, 0x32, 0xef, 0x6d, 0x17);
TT_GUID(IID_IShellFolderViewDual3_,               0x29ec8e6c, 0x46d3, 0x411f, 0xba, 0xaa, 0x61, 0x1a, 0x6c, 0x9c, 0xac, 0x66);
TT_GUID(IID_Folder_p2,                            0xbbcbde60, 0xc3ff, 0x11ce, 0x83, 0x50, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(IID_Folder2_p2,                           0xf0d2d8ef, 0x3890, 0x11d2, 0xbf, 0x8b, 0x00, 0xc0, 0x4f, 0xb9, 0x36, 0x61);
TT_GUID(IID_Folder3_p2,                           0xa7ae5f64, 0xc4d7, 0x4d7f, 0x93, 0x07, 0x4d, 0x24, 0xee, 0x54, 0xb8, 0x41);
TT_GUID(IID_FolderItems_p2,                       0x744129e0, 0xcbe5, 0x11ce, 0x83, 0x50, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(IID_FolderItems2_p2,                      0xc94f0ad0, 0xf363, 0x11d2, 0xa3, 0x27, 0x00, 0xc0, 0x4f, 0x8e, 0xec, 0x7f);
TT_GUID(IID_FolderItems3_p2,                      0xeaa7c309, 0xbbec, 0x49d5, 0x82, 0x1d, 0x64, 0xd9, 0x66, 0xcb, 0x66, 0x7f);
TT_GUID(IID_FolderItem_p2,                        0xfac32c80, 0xcbe4, 0x11ce, 0x83, 0x50, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(IID_FolderItem2_p2,                       0xedc817aa, 0x92b8, 0x11d1, 0xb0, 0x75, 0x00, 0xc0, 0x4f, 0xc3, 0x3a, 0xa5);
TT_GUID(IID_FolderItemVerbs_p2,                   0x1f8352c0, 0x50b0, 0x11cf, 0x96, 0x0c, 0x00, 0x80, 0xc7, 0xf4, 0xee, 0x85);
TT_GUID(IID_FolderItemVerb_p2,                    0x08ec3e00, 0x50b0, 0x11cf, 0x96, 0x0c, 0x00, 0x80, 0xc7, 0xf4, 0xee, 0x85);
TT_GUID(IID_IShellLinkDual_p2,                    0x88a05c00, 0xf000, 0x11ce, 0x83, 0x50, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(IID_IShellLinkDual2_p2,                   0x317ee249, 0xf12e, 0x11d2, 0xb1, 0xe4, 0x00, 0xc0, 0x4f, 0x8e, 0xeb, 0x3e);
TT_GUID(IID_ITypeInfo_p2,                         0x00020401, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumVARIANT_p2,                      0x00020404, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_ShellLink_p2,                       0x00021401, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellLinkW_p2,                       0x000214f9, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistFile_p2,                      0x0000010b, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

/* ---- 8.1 EnumerableObjectCollection (IObjectCollection + IObjectArray + IEnumUnknown) ---- */

class ObjectCollectionImpl final : public IObjectCollection_ {
    struct CursorRollback {
        pthread_mutex_t *mu;
        size_t *pos;
        size_t start;
        size_t end;
        static void rollback(void *p)
        {
            auto *r = static_cast<CursorRollback *>(p);
            if (!r) return;
            if (!tt_unwind_ending) {
                tt::SysvScopedLock lk(*r->mu);
                if (*r->pos == r->end) *r->pos = r->start;
            }
            delete r;
        }
    };

    struct EnumTearOff final : public IEnumUnknown_ {
        ObjectCollectionImpl *owner_;
        size_t pos_ = 0;
        explicit EnumTearOff(ObjectCollectionImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI Next(ULONG celt, tt::IUnknown **rgelt, ULONG *pceltFetched) override
        {
            if (celt > 1 && !pceltFetched) return E_INVALIDARG;
            ULONG zero = 0;
            if (pceltFetched && !tt_probe_poke_copy(pceltFetched, &zero, sizeof(zero))) return E_POINTER;
            size_t bytes = 0;
            if (celt > 0) {
                if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(tt::IUnknown *), &bytes) || !tt_mem_writable(rgelt, bytes) ||
                    !tt_poke_zero(rgelt, bytes))
                    return E_POINTER;
            }
            if (!celt) return S_OK;
            tt::BoxVec<ComBox *> out;
            tt::BoxVec<tt::IUnknown *> staged;
            auto *rb = new (std::nothrow) CursorRollback{ &owner_->mu_, &pos_, 0, 0 };
            if (!out.v || !staged.v || !rb) { delete rb; return E_OUTOFMEMORY; }
            tt::CallRefs refs;
            owner_->AddRef();
            refs.hold(owner_, com_release_cb);
            pthread_mutex_lock(&owner_->mu_);
            size_t avail = pos_ < owner_->items_.size() ? owner_->items_.size() - pos_ : 0;
            size_t take = (size_t)celt < avail ? (size_t)celt : avail;
            if (!take) {
                pthread_mutex_unlock(&owner_->mu_);
                delete rb;
                return S_FALSE;
            }
            if (!tt::try_vec_grow(*out.v, take) || !tt::try_vec_grow(*staged.v, take)) {
                pthread_mutex_unlock(&owner_->mu_);
                delete rb;
                return E_OUTOFMEMORY;
            }
            size_t start = pos_;
            while (out.v->size() < take) {
                ComBox *b = owner_->items_[pos_++];
                b->pin();
                out.v->push_back(b);
            }
            rb->start = start;
            rb->end = pos_;
            pthread_mutex_unlock(&owner_->mu_);
            refs.hold(rb, CursorRollback::rollback);
            for (auto *b : *out.v) refs.hold(b, combox_unpin_cb);
            for (size_t i = 0; i < out.v->size(); i++) {
                tt::IUnknown *ptr = (*out.v)[i]->ptr;
                if (ptr && guest_com_ok(ptr, 3)) {
                    guest_addref(ptr);
                    refs.hold(ptr, guest_release_cb);
                    staged.v->push_back(ptr);
                } else {
                    staged.v->push_back(nullptr);
                }
            }
            ULONG fetched = (ULONG)staged.v->size();
            size_t copy_bytes = staged.v->size() * sizeof(tt::IUnknown *);
            bool ok = !pceltFetched || tt_poke_copy(pceltFetched, &fetched, sizeof(fetched));
            bool poked_out = false;
            if (ok && copy_bytes) {
                poked_out = true;
                ok = tt_poke_copy(rgelt, staged.v->data(), copy_bytes);
            }
            if (!ok) {
                refs.give(rb);
                CursorRollback::rollback(rb);
                if (poked_out) tt_poke_zero_rollback(rgelt, copy_bytes);
                if (pceltFetched) tt_poke_copy(pceltFetched, &zero, sizeof(zero));
                return E_POINTER;
            }
            refs.give(rb);
            delete rb;
            for (tt::IUnknown *p : *staged.v) if (p) refs.give(p);
            return fetched == celt ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Skip(ULONG celt) override
        {
            pthread_mutex_lock(&owner_->mu_);
            size_t avail = pos_ < owner_->items_.size() ? owner_->items_.size() - pos_ : 0;
            bool ok = (size_t)celt <= avail;
            pos_ += ok ? (size_t)celt : avail;
            pthread_mutex_unlock(&owner_->mu_);
            return ok ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Reset() override
        {
            pthread_mutex_lock(&owner_->mu_);
            pos_ = 0;
            pthread_mutex_unlock(&owner_->mu_);
            return S_OK;
        }
        HRESULT WINAPI Clone(IEnumUnknown_ **ppenum) override
        {
            if (!tt_probe_out_ptr((void **)ppenum)) return E_POINTER;
            auto *clone = new (std::nothrow) ObjectCollectionImpl();
            if (!clone) return E_OUTOFMEMORY;
            std::vector<ComBox *> snap;
            size_t cur_pos = 0;
            pthread_mutex_lock(&owner_->mu_);
            if (!tt::try_vec_grow(snap, owner_->items_.size())) {
                pthread_mutex_unlock(&owner_->mu_);
                clone->Release();
                return E_OUTOFMEMORY;
            }
            snap.assign(owner_->items_.begin(), owner_->items_.end());
            for (auto *b : snap) b->pin();
            cur_pos = pos_;
            pthread_mutex_unlock(&owner_->mu_);
            clone->items_ = std::move(snap);
            clone->enum_unk_.pos_ = cur_pos;
            HRESULT hr = clone->QueryInterface(IID_IEnumUnknown_, (void **)ppenum);
            clone->Release();
            return hr;
        }
    };

    struct EnumObjectsTearOff final : public IEnumObjects {
        ObjectCollectionImpl *owner_;
        size_t pos_ = 0;
        explicit EnumObjectsTearOff(ObjectCollectionImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI Next(ULONG celt, const GUID &riid, void **rgelt, ULONG *pceltFetched) override
        {
            if (celt > 1 && !pceltFetched) return E_INVALIDARG;
            ULONG zero = 0;
            if (pceltFetched && !tt_probe_poke_copy(pceltFetched, &zero, sizeof(zero))) return E_POINTER;
            GUID id;
            if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
            size_t bytes = 0;
            if (celt > 0) {
                if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(void *), &bytes) || !tt_mem_writable(rgelt, bytes) ||
                    !tt_poke_zero(rgelt, bytes))
                    return E_POINTER;
            }
            if (!celt) return S_OK;
            tt::BoxVec<ComBox *> snap;
            tt::BoxVec<void *> staged;
            auto *rb = new (std::nothrow) CursorRollback{ &owner_->mu_, &pos_, 0, 0 };
            if (!snap.v || !staged.v || !rb) { delete rb; return E_OUTOFMEMORY; }
            tt::CallRefs refs;
            owner_->AddRef();
            refs.hold(owner_, com_release_cb);
            pthread_mutex_lock(&owner_->mu_);
            size_t avail = pos_ < owner_->items_.size() ? owner_->items_.size() - pos_ : 0;
            size_t take = (size_t)celt < avail ? (size_t)celt : avail;
            if (!take) {
                pthread_mutex_unlock(&owner_->mu_);
                delete rb;
                return S_FALSE;
            }
            if (!tt::try_vec_grow(*snap.v, take) || !tt::try_vec_grow(*staged.v, take)) {
                pthread_mutex_unlock(&owner_->mu_);
                delete rb;
                return E_OUTOFMEMORY;
            }
            size_t start = pos_;
            while (snap.v->size() < take) {
                ComBox *b = owner_->items_[pos_++];
                b->pin();
                snap.v->push_back(b);
            }
            rb->start = start;
            rb->end = pos_;
            pthread_mutex_unlock(&owner_->mu_);
            refs.hold(rb, CursorRollback::rollback);
            for (auto *b : *snap.v) refs.hold(b, combox_unpin_cb);
            for (size_t i = 0; i < snap.v->size(); i++) {
                void *qi_out = nullptr;
                if ((*snap.v)[i]->ptr && guest_qi((*snap.v)[i]->ptr, id, &qi_out) == S_OK && qi_out) {
                    refs.hold(qi_out, guest_release_cb);
                    staged.v->push_back(qi_out);
                }
            }
            ULONG got = (ULONG)staged.v->size();
            size_t copy_bytes = staged.v->size() * sizeof(void *);
            bool ok = !pceltFetched || tt_poke_copy(pceltFetched, &got, sizeof(got));
            bool poked_out = false;
            if (ok && copy_bytes) {
                poked_out = true;
                ok = tt_poke_copy(rgelt, staged.v->data(), copy_bytes);
            }
            if (!ok) {
                refs.give(rb);
                CursorRollback::rollback(rb);
                if (poked_out) tt_poke_zero_rollback(rgelt, copy_bytes);
                if (pceltFetched) tt_poke_copy(pceltFetched, &zero, sizeof(zero));
                return E_POINTER;
            }
            refs.give(rb);
            delete rb;
            for (void *p : *staged.v) refs.give(p);
            return got == celt ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Skip(ULONG celt) override
        {
            pthread_mutex_lock(&owner_->mu_);
            size_t avail = pos_ < owner_->items_.size() ? owner_->items_.size() - pos_ : 0;
            bool ok = (size_t)celt <= avail;
            pos_ += ok ? (size_t)celt : avail;
            pthread_mutex_unlock(&owner_->mu_);
            return ok ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Reset() override
        {
            pthread_mutex_lock(&owner_->mu_);
            pos_ = 0;
            pthread_mutex_unlock(&owner_->mu_);
            return S_OK;
        }
        HRESULT WINAPI Clone(IEnumObjects **ppenum) override
        {
            if (!tt_probe_out_ptr((void **)ppenum)) return E_POINTER;
            auto *clone = new (std::nothrow) ObjectCollectionImpl();
            if (!clone) return E_OUTOFMEMORY;
            std::vector<ComBox *> snap;
            size_t cur_pos = 0;
            pthread_mutex_lock(&owner_->mu_);
            if (!tt::try_vec_grow(snap, owner_->items_.size())) {
                pthread_mutex_unlock(&owner_->mu_);
                clone->Release();
                return E_OUTOFMEMORY;
            }
            snap.assign(owner_->items_.begin(), owner_->items_.end());
            for (auto *b : snap) b->pin();
            cur_pos = pos_;
            pthread_mutex_unlock(&owner_->mu_);
            clone->items_ = std::move(snap);
            clone->enum_objs_.pos_ = cur_pos;
            HRESULT hr = clone->QueryInterface(IID_IEnumObjects, (void **)ppenum);
            clone->Release();
            return hr;
        }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    EnumTearOff enum_unk_;
    EnumObjectsTearOff enum_objs_;
    std::vector<ComBox *> items_;

    ~ObjectCollectionImpl()
    {
        pthread_mutex_destroy(&mu_);
    }
    static void destroy(void *p)
    {
        auto *self = static_cast<ObjectCollectionImpl *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->items_.empty()) {
                ComBox *b = self->items_.back();
                self->items_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (b) b->unpin();
            }
            retry.end();
        }
        delete self;
    }

public:
    ObjectCollectionImpl() : enum_unk_(this), enum_objs_(this) {}

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IObjectArray_ || id == IID_IObjectCollection_) {
            return p2_addref_poke(ppv, static_cast<IObjectCollection_ *>(this), this);
        }
        if (id == IID_IEnumUnknown_) {
            return p2_addref_poke(ppv, static_cast<IEnumUnknown_ *>(&enum_unk_), this);
        }
        if (id == IID_IEnumObjects) {
            return p2_addref_poke(ppv, static_cast<IEnumObjects *>(&enum_objs_), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DESTROY_THIS();
        return (ULONG)r;
    }

    HRESULT WINAPI GetCount(UINT *pcObjects) override
    {
        if (!tt_probe_write_obj(pcObjects)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        UINT n = (UINT)items_.size();
        pthread_mutex_unlock(&mu_);
        *pcObjects = n;
        return S_OK;
    }
    HRESULT WINAPI GetAt(UINT uiIndex, const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        ComBox *b = nullptr;
        pthread_mutex_lock(&mu_);
        if (uiIndex < items_.size()) {
            b = items_[uiIndex];
            if (b) b->pin();
        }
        pthread_mutex_unlock(&mu_);
        if (!b || !b->ptr) { if (b) b->unpin(); return E_INVALIDARG; }
        ComBoxPin pin(b);
        return guest_qi(b->ptr, id, ppv);
    }
    HRESULT WINAPI AddObject(tt::IUnknown *punk) override
    {
        if (!punk) return E_INVALIDARG;
        if (!guest_com_ok(punk, 3)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        guest_addref(punk);
        ComBox *b = new (std::nothrow) ComBox(punk);
        if (!b) { guest_release(punk); return E_OUTOFMEMORY; }
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(items_, items_.size() + 1u)) {
            pthread_mutex_unlock(&mu_);
            b->unpin();
            return E_OUTOFMEMORY;
        }
        items_.push_back(b);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI AddFromArray(IObjectArray_ *poaSource) override
    {
        if (!poaSource) return E_INVALIDARG;
        if (!guest_com_ok(poaSource, 5)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        UINT cnt = 0;
        HRESULT hr;
        { tt::AppCall app; hr = poaSource->GetCount(&cnt); }
        if (hr < 0) return hr;
        tt::CallRefs refs;
        tt::BoxVec<ComBox *> fetched;
        if (!fetched.v) return E_OUTOFMEMORY;
        for (UINT i = 0; i < cnt; i++) {
            tt::IUnknown *u = nullptr;
            GUID g_unk = IID_IUnknown;
            { tt::AppCall app; hr = poaSource->GetAt(i, g_unk, (void **)&u); }
            if (hr < 0) return hr;
            if (u) {
                if (!guest_com_ok(u, 3)) return E_POINTER;
                ComBox *b = new (std::nothrow) ComBox(u);
                if (!b) { guest_release(u); return E_OUTOFMEMORY; }
                refs.hold(b, combox_unpin_cb);
                if (!tt::try_vec_grow(*fetched.v, fetched.v->size() + 1)) return E_OUTOFMEMORY;
                fetched.v->push_back(b);
            }
        }
        {
            tt::SysvScopedLock l(mu_);
            if (!tt::try_vec_grow(items_, items_.size() + fetched.v->size())) return E_OUTOFMEMORY;
            items_.insert(items_.end(), fetched.v->begin(), fetched.v->end());
        }
        for (auto *b : *fetched.v) refs.give(b);
        return S_OK;
    }
    HRESULT WINAPI RemoveObjectAt(UINT uiIndex) override
    {
        ComBox *drop = nullptr;
        pthread_mutex_lock(&mu_);
        if (uiIndex >= items_.size()) {
            pthread_mutex_unlock(&mu_);
            return E_INVALIDARG;
        }
        drop = items_[uiIndex];
        items_.erase(items_.begin() + (ptrdiff_t)uiIndex);
        if (enum_unk_.pos_ > items_.size()) enum_unk_.pos_ = items_.size();
        pthread_mutex_unlock(&mu_);
        if (drop) drop->unpin();
        return S_OK;
    }
    HRESULT WINAPI Clear() override
    {
        std::vector<ComBox *> drop;
        pthread_mutex_lock(&mu_);
        drop.swap(items_);
        enum_unk_.pos_ = 0;
        pthread_mutex_unlock(&mu_);
        tt::CallRefs refs;
        for (auto *b : drop) if (b) refs.hold(b, combox_unpin_cb);
        return S_OK;
    }
};

/* ---- 8.2 ActiveDesktop ---- */

struct WALLPAPEROPT_ { DWORD dwSize; DWORD dwStyle; };
struct COMPONENTSOPT_ { DWORD dwSize; BOOL fEnableComponents; BOOL fActiveDesktop; };

struct IActiveDesktop_ : tt::IUnknown {
    virtual HRESULT WINAPI ApplyChanges(DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetWallpaper(WCHAR *pwszWallpaper, UINT cchWallpaper, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI SetWallpaper(const WCHAR *pwszWallpaper, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI GetWallpaperOptions(WALLPAPEROPT_ *pwpo, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI SetWallpaperOptions(const WALLPAPEROPT_ *pwpo, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI GetPattern(WCHAR *pwszPattern, UINT cchPattern, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI SetPattern(const WCHAR *pwszPattern, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI GetDesktopItemOptions(COMPONENTSOPT_ *pco, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI SetDesktopItemOptions(const COMPONENTSOPT_ *pco, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI AddDesktopItem(const void *pcomp, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI AddDesktopItemWithUI(HWND hwnd, void *pcomp, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI ModifyDesktopItem(const void *pcomp, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI RemoveDesktopItem(const void *pcomp, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI GetDesktopItemCount(int32_t *pcItems, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI GetDesktopItem(int32_t nComponent, void *pcomp, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI GetDesktopItemByID(uintptr_t dwID, void *pcomp, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI GenerateDesktopItemHtml(const WCHAR *pwszFileName, void *pcomp, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI AddUrl(HWND hwnd, const WCHAR *pszSource, void *pcomp, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetDesktopItemBySource(const WCHAR *pwszSource, void *pcomp, DWORD dwReserved) = 0;
};

class ActiveDesktopImpl final : public IActiveDesktop_ {
    struct CompEntry {
        DWORD id = 0;
        std::u16string source;
        std::vector<uint8_t> blob;
    };
    static constexpr size_t kMinCompSz = 24 + 44 + 260 * 2 + 2084 * 2;
    static constexpr size_t kSourceOff = 24 + 44 + 260 * 2;
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string wallpaper_;
    std::u16string pattern_;
    DWORD wp_style_ = 2; /* WPSTYLE_STRETCH */
    BOOL enable_comp_ = FALSE;
    BOOL active_desk_ = FALSE;
    DWORD next_comp_id_ = 1;
    std::vector<CompEntry> comps_;
    ~ActiveDesktopImpl() { pthread_mutex_destroy(&mu_); }
    static std::u16string read_comp_source(const uint8_t *blob, size_t sz)
    {
        if (sz < kSourceOff + 2) return {};
        size_t maxc = std::min<size_t>((sz - kSourceOff) / 2, 2084);
        std::u16string out;
        out.reserve(std::min<size_t>(maxc, 64));
        for (size_t i = 0; i < maxc; ++i) {
            char16_t ch = 0;
            memcpy(&ch, blob + kSourceOff + i * 2, sizeof ch);
            if (!ch) break;
            out.push_back(ch);
        }
        return out;
    }
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IActiveDesktop_) {
            return p2_addref_poke(ppv, static_cast<IActiveDesktop_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI ApplyChanges(DWORD) override { return S_OK; }
    HRESULT WINAPI GetWallpaper(WCHAR *buf, UINT cch, DWORD) override
    {
        size_t bytes = 0;
        if (!buf || cch == 0 || !tt::checked_mul((size_t)cch, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
            return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        std::u16string s = wallpaper_;
        pthread_mutex_unlock(&mu_);
        size_t n = std::min(s.size(), (size_t)cch - 1);
        if (n) memcpy(buf, s.data(), n * sizeof(WCHAR));
        buf[n] = 0;
        return S_OK;
    }
    HRESULT WINAPI SetWallpaper(const WCHAR *wp, DWORD) override
    {
        std::u16string s;
        if (wp && !tt_read_guest_wstr(wp, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); wallpaper_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetWallpaperOptions(WALLPAPEROPT_ *pwpo, DWORD) override
    {
        if (!tt_probe_write_obj(pwpo) || pwpo->dwSize < sizeof(WALLPAPEROPT_)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); DWORD st = wp_style_; pthread_mutex_unlock(&mu_);
        pwpo->dwStyle = st;
        return S_OK;
    }
    HRESULT WINAPI SetWallpaperOptions(const WALLPAPEROPT_ *pwpo, DWORD) override
    {
        if (!tt_probe_read_obj(pwpo) || pwpo->dwSize < sizeof(WALLPAPEROPT_)) return E_INVALIDARG;
        DWORD st = pwpo->dwStyle;
        pthread_mutex_lock(&mu_); wp_style_ = st; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetPattern(WCHAR *buf, UINT cch, DWORD) override
    {
        size_t bytes = 0;
        if (!buf || cch == 0 || !tt::checked_mul((size_t)cch, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
            return E_INVALIDARG;
        pthread_mutex_lock(&mu_); std::u16string s = pattern_; pthread_mutex_unlock(&mu_);
        size_t n = std::min(s.size(), (size_t)cch - 1);
        if (n) memcpy(buf, s.data(), n * sizeof(WCHAR));
        buf[n] = 0;
        return S_OK;
    }
    HRESULT WINAPI SetPattern(const WCHAR *pat, DWORD) override
    {
        std::u16string s;
        if (pat && !tt_read_guest_wstr(pat, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); pattern_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetDesktopItemOptions(COMPONENTSOPT_ *pco, DWORD) override
    {
        if (!tt_probe_write_obj(pco) || pco->dwSize < sizeof(COMPONENTSOPT_)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        BOOL ec = enable_comp_;
        BOOL ad = active_desk_;
        pthread_mutex_unlock(&mu_);
        pco->fEnableComponents = ec;
        pco->fActiveDesktop = ad;
        return S_OK;
    }
    HRESULT WINAPI SetDesktopItemOptions(const COMPONENTSOPT_ *pco, DWORD) override
    {
        if (!tt_probe_read_obj(pco) || pco->dwSize < sizeof(COMPONENTSOPT_)) return E_INVALIDARG;
        BOOL ec = pco->fEnableComponents;
        BOOL ad = pco->fActiveDesktop;
        pthread_mutex_lock(&mu_);
        enable_comp_ = ec;
        active_desk_ = ad;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI AddDesktopItem(const void *pcomp, DWORD) override
    {
        DWORD sz = 0;
        if (!pcomp || !tt_peek_copy(&sz, pcomp, sizeof sz)) return E_INVALIDARG;
        if (sz < 24 || !tt_mem_readable(pcomp, sz)) return E_INVALIDARG;
        CompEntry e;
        if (!tt::try_vec_grow(e.blob, sz)) return E_OUTOFMEMORY;
        e.blob.resize(sz);
        if (!tt_peek_copy(e.blob.data(), pcomp, sz)) return E_INVALIDARG;
        e.source = read_comp_source(e.blob.data(), e.blob.size());
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(comps_, comps_.size() + 1u)) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        DWORD id = next_comp_id_++;
        e.id = id;
        memcpy(e.blob.data() + 4, &id, sizeof id);
        comps_.push_back(std::move(e));
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI AddDesktopItemWithUI(HWND, void *pcomp, DWORD) override
    {
        return AddDesktopItem(pcomp, 0);
    }
    HRESULT WINAPI ModifyDesktopItem(const void *pcomp, DWORD) override
    {
        DWORD hdr[2] = {};
        if (!pcomp || !tt_peek_copy(hdr, pcomp, sizeof hdr)) return E_INVALIDARG;
        DWORD sz = hdr[0], id = hdr[1];
        if (sz < 24 || !tt_mem_readable(pcomp, sz)) return E_INVALIDARG;
        std::vector<uint8_t> blob;
        if (!tt::try_vec_grow(blob, sz)) return E_OUTOFMEMORY;
        blob.resize(sz);
        if (!tt_peek_copy(blob.data(), pcomp, sz)) return E_INVALIDARG;
        std::u16string src = read_comp_source(blob.data(), blob.size());
        pthread_mutex_lock(&mu_);
        for (auto &c : comps_) {
            if (c.id == id || (!src.empty() && c.source == src)) {
                c.blob = std::move(blob);
                c.source = std::move(src);
                memcpy(c.blob.data() + 4, &c.id, sizeof c.id);
                pthread_mutex_unlock(&mu_);
                return S_OK;
            }
        }
        pthread_mutex_unlock(&mu_);
        return E_FAIL;
    }
    HRESULT WINAPI RemoveDesktopItem(const void *pcomp, DWORD) override
    {
        if (!pcomp || !tt_mem_readable(pcomp, sizeof(DWORD) * 2)) return E_INVALIDARG;
        DWORD sz = 0, id = 0;
        memcpy(&sz, pcomp, sizeof sz);
        memcpy(&id, (const uint8_t *)pcomp + 4, sizeof id);
        std::u16string src;
        if (sz >= kSourceOff + 2 && tt_mem_readable(pcomp, sz))
            src = read_comp_source((const uint8_t *)pcomp, sz);
        pthread_mutex_lock(&mu_);
        for (auto it = comps_.begin(); it != comps_.end(); ++it) {
            if (it->id == id || (!src.empty() && it->source == src)) {
                comps_.erase(it);
                pthread_mutex_unlock(&mu_);
                return S_OK;
            }
        }
        pthread_mutex_unlock(&mu_);
        return E_FAIL;
    }
    HRESULT WINAPI GetDesktopItemCount(int32_t *pcItems, DWORD) override
    {
        if (!tt_probe_write_obj(pcItems)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        int32_t n = (int32_t)comps_.size();
        pthread_mutex_unlock(&mu_);
        *pcItems = n;
        return S_OK;
    }
    HRESULT WINAPI GetDesktopItem(int32_t idx, void *pcomp, DWORD) override
    {
        if (!pcomp || !tt_mem_readable(pcomp, sizeof(DWORD))) return E_INVALIDARG;
        DWORD sz = 0;
        memcpy(&sz, pcomp, sizeof sz);
        if (sz < 24 || !tt_mem_writable(pcomp, sz)) return E_INVALIDARG;
        std::vector<uint8_t> snap;
        pthread_mutex_lock(&mu_);
        if (idx >= 0 && (size_t)idx < comps_.size()) {
            const auto &blob = comps_[(size_t)idx].blob;
            size_t copy_n = std::min<size_t>(sz, blob.size());
            if (!tt::try_vec_grow(snap, copy_n)) {
                pthread_mutex_unlock(&mu_);
                return E_OUTOFMEMORY;
            }
            snap.assign(blob.data(), blob.data() + copy_n);
        }
        pthread_mutex_unlock(&mu_);
        if (snap.empty()) return E_FAIL;
        memcpy(pcomp, snap.data(), snap.size());
        memcpy(pcomp, &sz, sizeof sz);
        return S_OK;
    }
    HRESULT WINAPI GetDesktopItemByID(uintptr_t dwID, void *pcomp, DWORD) override
    {
        if (!pcomp || !tt_mem_readable(pcomp, sizeof(DWORD))) return E_INVALIDARG;
        DWORD sz = 0;
        memcpy(&sz, pcomp, sizeof sz);
        if (sz < 24 || !tt_mem_writable(pcomp, sz)) return E_INVALIDARG;
        std::vector<uint8_t> snap;
        pthread_mutex_lock(&mu_);
        for (const auto &c : comps_) {
            if ((uintptr_t)c.id == dwID) {
                size_t copy_n = std::min<size_t>(sz, c.blob.size());
                if (!tt::try_vec_grow(snap, copy_n)) {
                    pthread_mutex_unlock(&mu_);
                    return E_OUTOFMEMORY;
                }
                snap.assign(c.blob.data(), c.blob.data() + copy_n);
                break;
            }
        }
        pthread_mutex_unlock(&mu_);
        if (snap.empty()) return E_FAIL;
        memcpy(pcomp, snap.data(), snap.size());
        memcpy(pcomp, &sz, sizeof sz);
        return S_OK;
    }
    HRESULT WINAPI GenerateDesktopItemHtml(const WCHAR *pwszFileName, void *pcomp, DWORD) override
    {
        if (!pwszFileName || !pcomp) return E_INVALIDARG;
        std::u16string fn;
        if (!tt_read_guest_wstr(pwszFileName, fn) || fn.empty()) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI AddUrl(HWND, const WCHAR *pszSource, void *pcomp, DWORD) override
    {
        std::u16string url;
        if (!pszSource || !tt_read_guest_wstr(pszSource, url) || url.empty()) return E_INVALIDARG;
        if (pcomp) return AddDesktopItem(pcomp, 0);
        CompEntry e;
        if (!tt::try_vec_grow(e.blob, kMinCompSz)) return E_OUTOFMEMORY;
        e.blob.assign(kMinCompSz, 0);
        DWORD sz = (DWORD)kMinCompSz;
        memcpy(e.blob.data(), &sz, sizeof sz);
        size_t cpy = std::min<size_t>(url.size(), 2083);
        if (cpy) memcpy(e.blob.data() + kSourceOff, url.data(), cpy * 2);
        e.source = std::move(url);
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(comps_, comps_.size() + 1u)) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        DWORD id = next_comp_id_++;
        e.id = id;
        memcpy(e.blob.data() + 4, &id, sizeof id);
        comps_.push_back(std::move(e));
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetDesktopItemBySource(const WCHAR *pwszSource, void *pcomp, DWORD) override
    {
        std::u16string src;
        if (!pwszSource || !tt_read_guest_wstr(pwszSource, src) || src.empty()) return E_INVALIDARG;
        if (!pcomp || !tt_mem_readable(pcomp, sizeof(DWORD))) return E_INVALIDARG;
        DWORD sz = 0;
        memcpy(&sz, pcomp, sizeof sz);
        if (sz < 24 || !tt_mem_writable(pcomp, sz)) return E_INVALIDARG;
        std::vector<uint8_t> snap;
        pthread_mutex_lock(&mu_);
        for (const auto &c : comps_) {
            if (c.source == src) {
                size_t copy_n = std::min<size_t>(sz, c.blob.size());
                if (!tt::try_vec_grow(snap, copy_n)) {
                    pthread_mutex_unlock(&mu_);
                    return E_OUTOFMEMORY;
                }
                snap.assign(c.blob.data(), c.blob.data() + copy_n);
                break;
            }
        }
        pthread_mutex_unlock(&mu_);
        if (snap.empty()) return E_FAIL;
        memcpy(pcomp, snap.data(), snap.size());
        memcpy(pcomp, &sz, sizeof sz);
        return S_OK;
    }
};

/* ---- 8.3 ApplicationAssociationRegistration, ApplicationDestinations, ApplicationDocumentLists, DestinationList ---- */

struct IApplicationAssociationRegistration_ : tt::IUnknown {
    virtual HRESULT WINAPI QueryCurrentDefault(const WCHAR *pszQuery, int32_t atQueryType, int32_t alQueryLevel, WCHAR **ppszAssociation) = 0;
    virtual HRESULT WINAPI QueryAppIsDefault(const WCHAR *pszQuery, int32_t atQueryType, int32_t alQueryLevel, const WCHAR *pszAppRegistryName, BOOL *pfDefault) = 0;
    virtual HRESULT WINAPI QueryAppIsDefaultAll(int32_t alQueryLevel, const WCHAR *pszAppRegistryName, BOOL *pfDefault) = 0;
    virtual HRESULT WINAPI SetAppAsDefault(const WCHAR *pszAppRegistryName, const WCHAR *pszSet, int32_t atSetType) = 0;
    virtual HRESULT WINAPI SetAppAsDefaultAll(const WCHAR *pszAppRegistryName) = 0;
    virtual HRESULT WINAPI ClearUserAssociations() = 0;
};

class AppAssocRegImpl final : public IApplicationAssociationRegistration_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::map<std::pair<int32_t, std::u16string>, std::u16string> assocs_;
    ~AppAssocRegImpl() { pthread_mutex_destroy(&mu_); }
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IApplicationAssociationRegistration_) {
            return p2_addref_poke(ppv, static_cast<IApplicationAssociationRegistration_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI QueryCurrentDefault(const WCHAR *pszQuery, int32_t atQueryType, int32_t, WCHAR **ppszAssociation) override
    {
        if (!ppszAssociation) return E_INVALIDARG;
        if (!tt_probe_out_ptr((void **)ppszAssociation)) return E_POINTER;
        std::u16string q;
        if (!tt_read_guest_wstr(pszQuery, q)) return E_INVALIDARG;
        if (q.empty()) {
            if (atQueryType == 2 /* AT_STARTMENUCLIENT */ || atQueryType == 3 /* AT_MIMETYPE */)
                return (HRESULT)0x80070483 /* HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION) */;
            return E_INVALIDARG;
        }
        if (atQueryType == 0 /* AT_FILEEXTENSION */ && q[0] != u'.') return E_INVALIDARG;
        std::u16string lq = to_lower_u16(q);
        pthread_mutex_lock(&mu_);
        auto it = assocs_.find({ atQueryType, lq });
        std::u16string found;
        bool has = (it != assocs_.end());
        if (has) found = it->second;
        pthread_mutex_unlock(&mu_);
        if (!has) {
            if (lq == u"http" || lq == u"https") found = u"http";
            else if (lq == u".txt") found = u"txtfile";
            else if (lq == u".html" || lq == u".htm") found = u"htmlfile";
            else return HRESULT_ERROR_NOT_FOUND_;
        }
        WCHAR *res = co_alloc_wstr(found);
        if (!res) return E_OUTOFMEMORY;
        if (!p2_poke(ppszAssociation, res)) { tt_CoTaskMemFree(res); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI QueryAppIsDefault(const WCHAR *pszQuery, int32_t atQueryType, int32_t alQueryLevel, const WCHAR *pszApp, BOOL *pfDefault) override
    {
        if (!tt_probe_write_obj(pfDefault)) return E_POINTER;
        *pfDefault = FALSE;
        std::u16string app;
        if (!tt_read_guest_wstr(pszApp, app) || app.empty()) return E_INVALIDARG;
        WCHAR *cur = nullptr;
        HRESULT hr = QueryCurrentDefault(pszQuery, atQueryType, alQueryLevel, &cur);
        if (hr == S_OK && cur) {
            std::u16string cs((const char16_t *)cur);
            tt_CoTaskMemFree(cur);
            if (to_lower_u16(cs) == to_lower_u16(app)) *pfDefault = TRUE;
        }
        return S_OK;
    }
    HRESULT WINAPI QueryAppIsDefaultAll(int32_t, const WCHAR *pszApp, BOOL *pfDefault) override
    {
        if (!tt_probe_write_obj(pfDefault)) return E_POINTER;
        *pfDefault = FALSE;
        std::u16string app;
        if (!tt_read_guest_wstr(pszApp, app)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI SetAppAsDefault(const WCHAR *pszApp, const WCHAR *pszSet, int32_t atSetType) override
    {
        std::u16string app, set;
        if (!tt_read_guest_wstr(pszApp, app) || !tt_read_guest_wstr(pszSet, set) || app.empty() || set.empty())
            return E_INVALIDARG;
        std::pair<int32_t, std::u16string> key{ atSetType, to_lower_u16(set) };
        pthread_mutex_lock(&mu_);
        auto it = assocs_.find(key);
        if (it != assocs_.end()) {
            it->second = std::move(app);
        } else {
            if (!tt::try_alloc_probe(sizeof(decltype(assocs_)::value_type) + 64u)) {
                pthread_mutex_unlock(&mu_);
                return E_OUTOFMEMORY;
            }
            assocs_.emplace(std::move(key), std::move(app));
        }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetAppAsDefaultAll(const WCHAR *pszApp) override
    {
        std::u16string app;
        return tt_read_guest_wstr(pszApp, app) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI ClearUserAssociations() override
    {
        pthread_mutex_lock(&mu_); assocs_.clear(); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
};

struct IApplicationDestinations_ : tt::IUnknown {
    virtual HRESULT WINAPI SetAppID(const WCHAR *pszAppID) = 0;
    virtual HRESULT WINAPI RemoveDestination(tt::IUnknown *punk) = 0;
    virtual HRESULT WINAPI RemoveAllDestinations() = 0;
};

class AppDestinationsImpl final : public IApplicationDestinations_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string app_id_;
    ~AppDestinationsImpl() { pthread_mutex_destroy(&mu_); }
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IApplicationDestinations_) {
            return p2_addref_poke(ppv, static_cast<IApplicationDestinations_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI SetAppID(const WCHAR *id) override
    {
        std::u16string s;
        if (!tt_read_guest_wstr(id, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); app_id_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI RemoveDestination(tt::IUnknown *punk) override { return punk ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI RemoveAllDestinations() override { return S_OK; }
};

struct IApplicationDocumentLists_ : tt::IUnknown {
    virtual HRESULT WINAPI SetAppID(const WCHAR *pszAppID) = 0;
    virtual HRESULT WINAPI GetList(int32_t listtype, UINT cItemsDesired, const GUID &riid, void **ppv) = 0;
};

class AppDocumentListsImpl final : public IApplicationDocumentLists_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string app_id_;
    ~AppDocumentListsImpl() { pthread_mutex_destroy(&mu_); }
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IApplicationDocumentLists_) {
            return p2_addref_poke(ppv, static_cast<IApplicationDocumentLists_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI SetAppID(const WCHAR *id) override
    {
        std::u16string s;
        if (!tt_read_guest_wstr(id, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); app_id_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetList(int32_t, UINT, const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        auto *col = new (std::nothrow) ObjectCollectionImpl();
        if (!col) return E_OUTOFMEMORY;
        HRESULT hr = col->QueryInterface(id, ppv);
        col->Release();
        return hr;
    }
};

struct ICustomDestinationList_ : tt::IUnknown {
    virtual HRESULT WINAPI SetAppID(const WCHAR *pszAppID) = 0;
    virtual HRESULT WINAPI BeginList(UINT *pcMinSlots, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI AppendCategory(const WCHAR *pszCategory, IObjectArray_ *poa) = 0;
    virtual HRESULT WINAPI AppendKnownCategory(int32_t category) = 0;
    virtual HRESULT WINAPI AddUserTasks(IObjectArray_ *poa) = 0;
    virtual HRESULT WINAPI CommitList() = 0;
    virtual HRESULT WINAPI GetRemovedDestinations(const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI DeleteList(const WCHAR *pszAppID) = 0;
    virtual HRESULT WINAPI AbortList() = 0;
};

class DestinationListImpl final : public ICustomDestinationList_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string app_id_;
    bool in_list_ = false;
    ~DestinationListImpl() { pthread_mutex_destroy(&mu_); }
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_ICustomDestinationList_) {
            return p2_addref_poke(ppv, static_cast<ICustomDestinationList_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI SetAppID(const WCHAR *id) override
    {
        std::u16string s;
        if (!tt_read_guest_wstr(id, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); app_id_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI BeginList(UINT *pcMinSlots, const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        if (!tt_probe_write_obj(pcMinSlots)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        auto *col = new (std::nothrow) ObjectCollectionImpl();
        if (!col) return E_OUTOFMEMORY;
        HRESULT hr = col->QueryInterface(id, ppv);
        col->Release();
        if (hr == S_OK) {
            *pcMinSlots = 10;
            pthread_mutex_lock(&mu_); in_list_ = true; pthread_mutex_unlock(&mu_);
        }
        return hr;
    }
    HRESULT WINAPI AppendCategory(const WCHAR *cat, IObjectArray_ *poa) override
    {
        std::u16string s;
        if (!tt_read_guest_wstr(cat, s) || !poa) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI AppendKnownCategory(int32_t) override { return S_OK; }
    HRESULT WINAPI AddUserTasks(IObjectArray_ *poa) override { return poa ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI CommitList() override { pthread_mutex_lock(&mu_); in_list_ = false; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI GetRemovedDestinations(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        auto *col = new (std::nothrow) ObjectCollectionImpl();
        if (!col) return E_OUTOFMEMORY;
        HRESULT hr = col->QueryInterface(id, ppv);
        col->Release();
        return hr;
    }
    HRESULT WINAPI DeleteList(const WCHAR *id) override
    {
        std::u16string s;
        if (id && !tt_read_guest_wstr(id, s)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI AbortList() override { pthread_mutex_lock(&mu_); in_list_ = false; pthread_mutex_unlock(&mu_); return S_OK; }
};

/* ---- 8.4 AutoComplete & ExplorerBrowser ---- */

struct IAutoComplete_ : tt::IUnknown {
    virtual HRESULT WINAPI Init(HWND hwndEdit, tt::IUnknown *punkACL, const WCHAR *pwszRegKeyPath, const WCHAR *pwszQuickComplete) = 0;
    virtual HRESULT WINAPI Enable(BOOL fEnable) = 0;
};

struct IAutoComplete2_ : IAutoComplete_ {
    virtual HRESULT WINAPI SetOptions(DWORD dwFlag) = 0;
    virtual HRESULT WINAPI GetOptions(DWORD *pdwFlag) = 0;
};

struct IAutoCompleteDropDown_ : tt::IUnknown {
    virtual HRESULT WINAPI GetDropDownStatus(DWORD *pdwFlags, WCHAR **ppwszString) = 0;
    virtual HRESULT WINAPI ResetEnumerator() = 0;
};

struct IEnumString_ac : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, WCHAR **rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumString_ac **ppenum) = 0;
};

struct IACList_ac : tt::IUnknown {
    virtual HRESULT WINAPI Expand(const WCHAR *pszExpand) = 0;
};

class AutoCompleteImpl;
static pthread_mutex_t g_ac_map_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<HWND, AutoCompleteImpl *> g_ac_map;

class AutoCompleteImpl final : public IAutoComplete2_ {
    struct MatchEntry {
        std::u16string full;
        std::u16string tail;
        std::u16string tail_low;
    };
    struct DropDownTearOff final : public IAutoCompleteDropDown_ {
        AutoCompleteImpl *owner_;
        explicit DropDownTearOff(AutoCompleteImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetDropDownStatus(DWORD *pdwFlags, WCHAR **ppwszString) override
        {
            pthread_mutex_lock(&owner_->mu_);
            DWORD flags = owner_->dd_visible_ ? 1u /* ACDD_VISIBLE */ : 0u;
            std::u16string sel = owner_->dd_selected_;
            pthread_mutex_unlock(&owner_->mu_);
            if (pdwFlags) {
                if (!tt_probe_write_obj(pdwFlags)) return E_POINTER;
                *pdwFlags = flags;
            }
            if (ppwszString) {
                if (!tt_probe_out_ptr((void **)ppwszString)) return E_POINTER;
                if (flags && !sel.empty()) {
                    WCHAR *buf = (WCHAR *)tt_CoTaskMemAlloc((sel.size() + 1) * sizeof(WCHAR));
                    if (!buf) return E_OUTOFMEMORY;
                    memcpy(buf, sel.c_str(), (sel.size() + 1) * sizeof(WCHAR));
                    if (!p2_poke(ppwszString, buf)) { tt_CoTaskMemFree(buf); return E_POINTER; }
                }
            }
            return S_OK;
        }
        HRESULT WINAPI ResetEnumerator() override
        {
            pthread_mutex_lock(&owner_->mu_);
            owner_->dd_visible_ = false;
            owner_->dd_sel_ = -1;
            owner_->dd_selected_.clear();
            owner_->matches_.clear();
            owner_->items_.clear();
            owner_->needs_reset_ = true;
            owner_->enumerated_ = false;
            pthread_mutex_unlock(&owner_->mu_);
            return S_OK;
        }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    DropDownTearOff dd_{ this };
    P2NullDispatchTearOff<AutoCompleteImpl> disp_{ this };
    HWND edit_ = nullptr;
    void *orig_proc_ = nullptr;
    bool edit_unicode_ = true;
    bool inited_ = false;
    tt::IUnknown *acl_ = nullptr;
    ComBox *enum_box_ = nullptr;
    ComBox *ac_box_ = nullptr;
    std::u16string reg_path_;
    std::u16string quick_;
    BOOL enabled_ = TRUE;
    DWORD options_ = 1; /* ACO_AUTOSUGGEST */
    bool dd_visible_ = false;
    int dd_sel_ = -1;
    std::u16string dd_selected_;
    std::u16string user_text_;
    std::vector<std::u16string> items_;
    std::vector<MatchEntry> matches_;
    std::u16string last_expand_;
    bool has_expand_ = false;
    bool enumerated_ = false;
    bool needs_reset_ = true;

    void detach_subclass()
    {
        HWND hw = nullptr;
        void *orig = nullptr;
        bool is_u = true;
        pthread_mutex_lock(&g_ac_map_mu);
        if (edit_) {
            auto it = g_ac_map.find(edit_);
            if (it != g_ac_map.end() && it->second == this) {
                g_ac_map.erase(it);
                hw = edit_;
                orig = orig_proc_;
                is_u = edit_unicode_;
            }
        }
        pthread_mutex_unlock(&g_ac_map_mu);
        if (hw && orig) {
            auto iw  = lookup_api<BOOL (WINAPI *)(HWND), "user32", "IsWindow">();
            auto gwl = (is_u ? lookup_api<LONG_PTR (WINAPI *)(HWND, int), "user32", "GetWindowLongPtrW">() : lookup_api<LONG_PTR (WINAPI *)(HWND, int), "user32", "GetWindowLongPtrA">());
            auto swl = (is_u ? lookup_api<LONG_PTR (WINAPI *)(HWND, int, LONG_PTR), "user32", "SetWindowLongPtrW">() : lookup_api<LONG_PTR (WINAPI *)(HWND, int, LONG_PTR), "user32", "SetWindowLongPtrA">());
            if ((!iw || iw(hw)) && gwl && swl) {
                void *cur = (void *)gwl(hw, -4 /* GWLP_WNDPROC */);
                if (cur == (void *)ac_edit_wndproc || tt_builtin_thunk_target(cur) == (void *)ac_edit_wndproc)
                    swl(hw, -4, (LONG_PTR)orig);
            }
        }
    }

    void enumerate_items(const WCHAR *text_buf, size_t text_len)
    {
        ComBox *es_box = nullptr;
        ComBox *al_box = nullptr;
        WCHAR *garg = nullptr;
        bool do_expand = false;
        bool do_enum = false;
        {
            std::u16string text(reinterpret_cast<const char16_t *>(text_buf), text_len);
            size_t bs = text.rfind(u'\\');
            bool cur_has_bs = (bs != std::u16string::npos);
            std::u16string cur_prefix = cur_has_bs ? text.substr(0, bs + 1) : std::u16string();
            std::u16string expand_arg;

            pthread_mutex_lock(&mu_);
            if (cur_has_bs) {
                if (!has_expand_ || !tt_u16_ieq(cur_prefix, last_expand_) || needs_reset_) {
                    if (tt::try_str_reserve(last_expand_, cur_prefix.size())) {
                        last_expand_ = cur_prefix;
                        has_expand_ = true;
                        expand_arg = std::move(cur_prefix);
                        do_expand = true;
                        do_enum = true;
                    }
                }
            } else {
                if (has_expand_ || !enumerated_ || needs_reset_) {
                    last_expand_.clear();
                    has_expand_ = false;
                    do_enum = true;
                }
            }
            if (do_enum) {
                needs_reset_ = false;
                enumerated_ = true;
                es_box = enum_box_;
                if (es_box) es_box->pin();
                if (do_expand && ac_box_) { al_box = ac_box_; al_box->pin(); }
            }
            pthread_mutex_unlock(&mu_);
            if (do_enum && al_box && al_box->ptr) {
                size_t bytes = (expand_arg.size() + 1) * sizeof(WCHAR);
                garg = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
                if (garg) memcpy(garg, expand_arg.c_str(), bytes);
            }
        }

        if (!do_enum) return;
        ComBoxPin es_pin(es_box);
        {
            GuestBufPin garg_pin(garg);
            ComBoxPin al_pin(al_box);
            if (al_box && al_box->ptr && garg && guest_com_ok(al_box->ptr, 4)) {
                tt::AppCall app;
                static_cast<IACList_ac *>(al_box->ptr)->Expand(garg);
            }
        }
        tt::Box<std::vector<std::u16string>> fetched_items;
        if (!fetched_items) return;
        if (es_box) {
            auto *es = static_cast<IEnumString_ac *>(es_box->ptr);
            if (es && guest_com_ok(es, 6)) {
                { tt::AppCall app; es->Reset(); }
                for (int guard = 0; guard < 4096; ++guard) {
                    WCHAR *s = nullptr;
                    ULONG got = 0;
                    HRESULT hr;
                    { tt::AppCall app; hr = es->Next(1, &s, &got); }
                    if (hr != S_OK) {
                        if (s) tt_CoTaskMemFree(s);
                        break;
                    }
                    if (s) {
                        std::u16string u;
                        if (tt_read_guest_wstr(s, u)) fetched_items->push_back(std::move(u));
                        tt_CoTaskMemFree(s);
                    } else {
                        break;
                    }
                }
            }
        }
        pthread_mutex_lock(&mu_);
        items_ = std::move(*fetched_items);
        pthread_mutex_unlock(&mu_);
    }

    static bool match_item(const std::u16string &full, const std::u16string &t_low, bool filter_prefixes, std::u16string &out_tail)
    {
        if (t_low.empty()) return false;
        std::u16string f_low = to_lower_u16(full);
        if (!filter_prefixes) {
            if (f_low.size() >= t_low.size() && f_low.compare(0, t_low.size(), t_low) == 0) {
                out_tail = full;
                return true;
            }
            return false;
        }
        static const char16_t *const kStrippable[] = {
            u"https://www.", u"http://www.", u"https://", u"http://", u"www."
        };
        /* Determine longest strippable prefix of full */
        size_t full_strip = 0;
        for (const char16_t *p : kStrippable) {
            size_t pl = std::char_traits<char16_t>::length(p);
            if (f_low.size() >= pl && f_low.compare(0, pl, p) == 0) {
                full_strip = pl;
                break;
            }
        }
        /* Direct match at offset 0: allowed unless t_low is strictly shorter than the item's scheme/www prefix */
        if (f_low.size() >= t_low.size() && f_low.compare(0, t_low.size(), t_low) == 0) {
            /* Check shortest strippable prefix of full (e.g. "http://" or "www.") */
            size_t min_strip = 0;
            static const char16_t *const kBase[] = { u"https://", u"http://", u"www." };
            for (const char16_t *p : kBase) {
                size_t pl = std::char_traits<char16_t>::length(p);
                if (f_low.size() >= pl && f_low.compare(0, pl, p) == 0) { min_strip = pl; break; }
            }
            if (min_strip == 0 || t_low.size() >= min_strip) {
                out_tail = full;
                return true;
            }
        }
        /* Match after stripping scheme and/or www. */
        if (full_strip > 0) {
            /* Try stripping just scheme ("https://" / "http://") first if full starts with scheme + "www." */
            static const char16_t *const kSchemes[] = { u"https://", u"http://" };
            for (const char16_t *sc : kSchemes) {
                size_t sl = std::char_traits<char16_t>::length(sc);
                if (f_low.size() > sl && f_low.compare(0, sl, sc) == 0) {
                    std::u16string rem = f_low.substr(sl);
                    bool rem_www = (rem.size() >= 4 && rem.compare(0, 4, u"www.") == 0);
                    if (rem.size() >= t_low.size() && rem.compare(0, t_low.size(), t_low) == 0) {
                        if (!rem_www || t_low.size() >= 4) {
                            out_tail = full.substr(sl);
                            return true;
                        }
                    }
                    break;
                }
            }
            /* Try full stripped prefix (e.g. "https://www.", "http://www.", "www.") */
            if (f_low.size() > full_strip && f_low.compare(full_strip, t_low.size(), t_low) == 0) {
                out_tail = full.substr(full_strip);
                return true;
            }
        }
        return false;
    }

    static LRESULT call_orig(void *orig, HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, bool orig_u)
    {
        using wproc_t = LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM);
        if (((uintptr_t)orig & ~(uintptr_t)0xFFFFu) == 0xFFFF0000u) {
            bool use_w = orig_u || msg == 0x0102 /* WM_CHAR: runtime_takes_unicode delivers UTF-16 */;
            auto cwp = (use_w ? lookup_api<LRESULT (WINAPI *)(void *, HWND, UINT, WPARAM, LPARAM), "user32", "CallWindowProcW">() : lookup_api<LRESULT (WINAPI *)(void *, HWND, UINT, WPARAM, LPARAM), "user32", "CallWindowProcA">());
            if (cwp) return cwp(orig, hwnd, msg, wp, lp);
        }
        return ::tt_call_proc_raw((wproc_t)orig, hwnd, msg, wp, lp);
    }

    static void set_orig_text(void *orig, HWND hwnd, const std::u16string &txt, size_t sel_start_u16, size_t sel_end_u16, bool orig_unicode)
    {
        if (orig_unicode) {
            auto cwp = lookup_api<LRESULT (WINAPI *)(void *, HWND, UINT, WPARAM, LPARAM), "user32", "CallWindowProcW">();
            if (!cwp) return;
            size_t bytes = 0;
            if (__builtin_mul_overflow(txt.size() + 1u, sizeof(WCHAR), &bytes)) return;
            WCHAR *gw = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
            if (!gw) return;
            tt::UnwindUndo free_gw(gw, [](void *p) { tt_heap_free(p); }, false);
            if (!txt.empty()) memcpy(gw, txt.data(), txt.size() * sizeof(WCHAR));
            gw[txt.size()] = 0;
            cwp(orig, hwnd, 0x000C /* WM_SETTEXT */, 0, (LPARAM)gw);
            free_gw.end();
            tt_heap_free(gw);
            cwp(orig, hwnd, 0x00B1 /* EM_SETSEL */, (WPARAM)sel_start_u16, (LPARAM)sel_end_u16);
            return;
        }
        auto cwp = lookup_api<LRESULT (WINAPI *)(void *, HWND, UINT, WPARAM, LPARAM), "user32", "CallWindowProcA">();
        if (!cwp) return;
        char *a = tt_w2acp((const WCHAR *)txt.c_str(), -1);
        if (!a) return;
        size_t alen = strlen(a) + 1u;
        char *ga = static_cast<char *>(tt_heap_alloc(alen, false));
        if (ga) memcpy(ga, a, alen);
        free(a);
        if (!ga) return;
        tt::UnwindUndo free_ga(ga, [](void *p) { tt_heap_free(p); }, false);
        cwp(orig, hwnd, 0x000C /* WM_SETTEXT */, 0, (LPARAM)ga);
        free_ga.end();
        tt_heap_free(ga);
        cwp(orig, hwnd, 0x00B1 /* EM_SETSEL */, (WPARAM)sel_start_u16, (LPARAM)sel_end_u16);
    }

    void handle_char(HWND hwnd, WPARAM wp, void *orig, bool orig_u)
    {
        auto smw = lookup_api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "SendMessageW">();
        pthread_mutex_lock(&mu_);
        BOOL en = enabled_;
        DWORD opts = options_;
        pthread_mutex_unlock(&mu_);
        auto cwp = (orig_u ? lookup_api<LRESULT (WINAPI *)(void *, HWND, UINT, WPARAM, LPARAM), "user32", "CallWindowProcW">() : lookup_api<LRESULT (WINAPI *)(void *, HWND, UINT, WPARAM, LPARAM), "user32", "CallWindowProcA">());
        if (!en || !smw || !cwp || !orig) return;
        if (wp < 0x20 || wp == 0x7F) {
            pthread_mutex_lock(&mu_);
            dd_visible_ = false;
            dd_sel_ = -1;
            dd_selected_.clear();
            matches_.clear();
            pthread_mutex_unlock(&mu_);
            return;
        }
        tt::GuestScratch<WCHAR[1024]> gbuf;
        if (!gbuf) return;
        WCHAR *buf = *gbuf.get();
        LRESULT len = smw(hwnd, 0x000D /* WM_GETTEXT */, 1024, (LPARAM)buf);
        size_t text_len = len > 0 ? (size_t)(len < 1023 ? len : 1023) : 0;   /* (an ANSI window gives its whole length) */
        if (text_len == 0) {
            pthread_mutex_lock(&mu_);
            dd_visible_ = false;
            dd_sel_ = -1;
            dd_selected_.clear();
            matches_.clear();
            pthread_mutex_unlock(&mu_);
            return;
        }
        enumerate_items(buf, text_len);
        std::u16string text((const char16_t *)buf, text_len);
        std::u16string t_low = to_lower_u16(text);
        bool filter_pfx = (opts & 0x8u /* ACO_FILTERPREFIXES */) != 0;

        pthread_mutex_lock(&mu_);
        std::vector<std::u16string> snap = items_;
        pthread_mutex_unlock(&mu_);

        std::vector<MatchEntry> found;
        for (const auto &it : snap) {
            std::u16string tail;
            if (match_item(it, t_low, filter_pfx, tail))
                found.push_back({ it, tail, to_lower_u16(tail) });
        }
        std::sort(found.begin(), found.end(), [](const MatchEntry &a, const MatchEntry &b) {
            if (a.tail_low != b.tail_low) return a.tail_low < b.tail_low;
            return a.full < b.full;
        });

        tt::GuestScratch<DWORD[2]> gsel;
        DWORD sel_start = 0, sel_end = 0;
        if (gsel) {
            DWORD *sel = *gsel.get();
            cwp(orig, hwnd, 0x00B0 /* EM_GETSEL */, (WPARAM)&sel[0], (LPARAM)&sel[1]);
            sel_start = sel[0];
            sel_end = sel[1];
        }
        bool at_end = (sel_start == sel_end && sel_end == text.size());

        if (!found.empty() && (opts & 0x2u /* ACO_AUTOAPPEND */) && at_end) {
            std::u16string comp = found[0].tail;
            if (comp.size() > text.size())
                set_orig_text(orig, hwnd, comp, text.size(), comp.size(), orig_u);
        }
        pthread_mutex_lock(&mu_);
        user_text_ = text;
        matches_ = std::move(found);
        dd_visible_ = ((opts & 0x1u /* ACO_AUTOSUGGEST */) != 0) && !matches_.empty();
        dd_sel_ = -1;
        dd_selected_.clear();
        pthread_mutex_unlock(&mu_);
    }

    ~AutoCompleteImpl() { pthread_mutex_destroy(&mu_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<AutoCompleteImpl *>(p);
        if (!self || tt_unwind_ending) return;
        self->detach_subclass();
        tt::UnwindUndo retry(self, destroy, false, true);
        if (auto *b = self->ac_box_) { self->ac_box_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); b->unpin(); }
        if (auto *b = self->enum_box_) { self->enum_box_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); b->unpin(); }
        if (auto *a = self->acl_) { self->acl_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); guest_release(a); }
        retry.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(AutoCompleteImpl *self) { destroy(self); }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
public:
    static LRESULT WINAPI ac_edit_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
    {
        using wproc_t = LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM);
        auto def = lookup_api<wproc_t, "user32", "DefWindowProcW">();
        AutoCompleteImpl *self = nullptr;
        void *orig = nullptr;
        bool orig_u = true;
        pthread_mutex_lock(&g_ac_map_mu);
        auto it = g_ac_map.find(hwnd);
        if (it != g_ac_map.end()) {
            AutoCompleteImpl *cand = it->second;
            if (cand && cand->orig_proc_ && cand->try_addref()) {
                self = cand;
                orig = cand->orig_proc_;
                orig_u = cand->edit_unicode_;
            }
        }
        pthread_mutex_unlock(&g_ac_map_mu);
        if (!self || !orig) return def ? def(hwnd, msg, wp, lp) : 0;
        SelfRef self_guard(self);

        if (msg == 0x0082 /* WM_NCDESTROY */) {
            self->detach_subclass();
            return call_orig(orig, hwnd, msg, wp, lp, orig_u);
        }
        if (msg == 0x000C /* WM_SETTEXT */) {
            LRESULT r = call_orig(orig, hwnd, msg, wp, lp, orig_u);
            pthread_mutex_lock(&self->mu_);
            self->dd_visible_ = false;
            self->dd_sel_ = -1;
            self->dd_selected_.clear();
            pthread_mutex_unlock(&self->mu_);
            return r;
        }
        if (msg == 0x0100 /* WM_KEYDOWN */ && (wp == 0x28 /* VK_DOWN */ || wp == 0x26 /* VK_UP */)) {
            bool handled = false;
            std::u16string set_txt;
            pthread_mutex_lock(&self->mu_);
            if (self->dd_visible_ && !self->matches_.empty()) {
                int n = (int)self->matches_.size();
                if (wp == 0x28) {
                    self->dd_sel_ = (self->dd_sel_ + 1 >= n) ? -1 : (self->dd_sel_ + 1);
                } else {
                    self->dd_sel_ = (self->dd_sel_ <= -1) ? (n - 1) : (self->dd_sel_ - 1);
                }
                if (self->dd_sel_ >= 0 && self->dd_sel_ < n) {
                    self->dd_selected_ = self->matches_[self->dd_sel_].full;
                    set_txt = self->matches_[self->dd_sel_].tail;
                } else {
                    self->dd_selected_.clear();
                    set_txt = self->user_text_;
                }
                handled = true;
            }
            pthread_mutex_unlock(&self->mu_);
            if (handled) {
                set_orig_text(orig, hwnd, set_txt, set_txt.size(), set_txt.size(), orig_u);
                return 0;
            }
            return call_orig(orig, hwnd, msg, wp, lp, orig_u);
        }
        if (msg == 0x0102 /* WM_CHAR */) {
            LRESULT r = call_orig(orig, hwnd, msg, wp, lp, orig_u);
            self->handle_char(hwnd, wp, orig, orig_u);
            return r;
        }
        return call_orig(orig, hwnd, msg, wp, lp, orig_u);
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IAutoComplete_ || id == IID_IAutoComplete2_) {
            return p2_addref_poke(ppv, static_cast<IAutoComplete2_ *>(this), this);
        }
        if (id == IID_IAutoCompleteDropDown_) {
            return p2_addref_poke(ppv, static_cast<IAutoCompleteDropDown_ *>(&dd_), this);
        }
        if (id == IID_IDispatch_) {
            return p2_addref_poke(ppv, static_cast<IDispatch *>(&disp_), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) destroy_ms(this); return (ULONG)r; }
    HRESULT WINAPI Init(HWND hwndEdit, tt::IUnknown *punkACL, const WCHAR *regPath, const WCHAR *quick) override
    {
        if (!hwndEdit || !punkACL) return E_INVALIDARG;
        if (!guest_com_ok(punkACL, 3)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        std::u16string rp, qc;
        if (regPath && !tt_read_guest_wstr(regPath, rp)) return E_INVALIDARG;
        if (quick && !tt_read_guest_wstr(quick, qc)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (inited_) { pthread_mutex_unlock(&mu_); return E_FAIL; }
        inited_ = true;
        edit_ = hwndEdit;
        reg_path_ = std::move(rp);
        quick_ = std::move(qc);
        pthread_mutex_unlock(&mu_);

        static const GUID kIID_IEnumString = { 0x00000101, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        static const GUID kIID_IACList     = { 0x77A130B0, 0x94FD, 0x11D0, { 0xA5, 0x44, 0x00, 0xC0, 0x4F, 0xD7, 0xD0, 0x62 } };
        IEnumString_ac *es = nullptr;
        IACList_ac *al = nullptr;
        GuestRef es_g, al_g;
        (void)guest_qi(punkACL, kIID_IEnumString, (void **)&es);
        if (es) es_g.reset(es);
        (void)guest_qi(punkACL, kIID_IACList, (void **)&al);
        if (al) al_g.reset(al);
        guest_addref(punkACL);

        ComBox *es_box = es ? new (std::nothrow) ComBox(es) : nullptr;
        if (es_box) es_g.release();
        ComBox *al_box = al ? new (std::nothrow) ComBox(al) : nullptr;
        if (al_box) al_g.release();

        pthread_mutex_lock(&mu_);
        tt::IUnknown *old = acl_;
        ComBox *old_es = enum_box_;
        ComBox *old_al = ac_box_;
        acl_ = punkACL;
        enum_box_ = es_box;
        ac_box_ = al_box;
        pthread_mutex_unlock(&mu_);
        {
            GuestRef old_g(old);
            ComBoxPin old_al_g(old_al);
            ComBoxPin old_es_g(old_es);
        }

        auto iwu = lookup_api<BOOL (WINAPI *)(HWND), "user32", "IsWindowUnicode">();
        tt_window *tw = tt_window_get(hwndEdit);
        /* ac_edit_wndproc is a runtime proc (TT_IMAGE_PROCS), so for dual system classes like Edit
         * user32 delivers messages in w->unicode; match that kind when subclassing so cross-kind
         * guest subclasses receive a WNDPROC handle and translate cleanly. */
        bool is_u = (tw && tw->cls && tw->cls->dual) ? tw->unicode : (iwu ? (iwu(hwndEdit) != 0) : true);
        static bool sh32_loaded;
        if (!__atomic_load_n(&sh32_loaded, __ATOMIC_ACQUIRE) && tt_load_library("shell32.dll", nullptr))
            __atomic_store_n(&sh32_loaded, true, __ATOMIC_RELEASE);
        auto swl = (is_u ? lookup_api<LONG_PTR (WINAPI *)(HWND, int, LONG_PTR), "user32", "SetWindowLongPtrW">() : lookup_api<LONG_PTR (WINAPI *)(HWND, int, LONG_PTR), "user32", "SetWindowLongPtrA">());
        bool need_subclass = false;
        pthread_mutex_lock(&g_ac_map_mu);
        auto it = g_ac_map.find(hwndEdit);
        if (it != g_ac_map.end() && it->second != this) {
            orig_proc_ = it->second->orig_proc_;
            edit_unicode_ = it->second->edit_unicode_;
            it->second = this;
        } else if (it == g_ac_map.end()) {
            need_subclass = true;
        }
        pthread_mutex_unlock(&g_ac_map_mu);
        if (need_subclass) {
            /* Subclass off-lock to avoid AB-BA inversion between g_ac_map_mu and user32 win_lock. */
            void *prev = swl ? (void *)swl(hwndEdit, -4 /* GWLP_WNDPROC */, (LONG_PTR)ac_edit_wndproc) : nullptr;
            bool prev_is_orig = (prev != nullptr && prev != (void *)ac_edit_wndproc && tt_builtin_thunk_target(prev) != (void *)ac_edit_wndproc);
            pthread_mutex_lock(&g_ac_map_mu);
            auto it2 = g_ac_map.find(hwndEdit);
            if (it2 != g_ac_map.end() && it2->second != this) {
                if (it2->second->orig_proc_) {
                    orig_proc_ = it2->second->orig_proc_;
                    edit_unicode_ = it2->second->edit_unicode_;
                } else if (prev_is_orig) {
                    orig_proc_ = prev;
                    edit_unicode_ = is_u;
                }
                it2->second = this;
            } else {
                if (it2 == g_ac_map.end() && !tt::try_hash_insert_probe(g_ac_map)) {
                    pthread_mutex_unlock(&g_ac_map_mu);
                    if (swl && prev_is_orig) swl(hwndEdit, -4 /* GWLP_WNDPROC */, (LONG_PTR)prev);
                    return E_OUTOFMEMORY;
                }
                if (prev_is_orig) {
                    orig_proc_ = prev;
                    edit_unicode_ = is_u;
                }
                if (it2 != g_ac_map.end()) it2->second = this;
                else g_ac_map.emplace(hwndEdit, this);
            }
            pthread_mutex_unlock(&g_ac_map_mu);
        }
        return S_OK;
    }
    HRESULT WINAPI Enable(BOOL fEnable) override { pthread_mutex_lock(&mu_); enabled_ = fEnable; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI SetOptions(DWORD dwFlag) override { pthread_mutex_lock(&mu_); options_ = dwFlag; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI GetOptions(DWORD *pdwFlag) override { if (!tt_probe_write_obj(pdwFlag)) return E_POINTER; pthread_mutex_lock(&mu_); DWORD f = options_; pthread_mutex_unlock(&mu_); *pdwFlag = f; return S_OK; }
};
TT_IMAGE_PROCS("shell32", wndproc_ac_edit, (void *)AutoCompleteImpl::ac_edit_wndproc)

struct FOLDERSETTINGS_ { UINT ViewMode; UINT fFlags; };
static_assert(sizeof(FOLDERSETTINGS_) == 8);

struct IShellBrowser_p2 : IOleWindow_ {
    virtual HRESULT WINAPI InsertMenusSB(HANDLE hmenuShared, void *lpMenuWidths) = 0;
    virtual HRESULT WINAPI SetMenuSB(HANDLE hmenuShared, HANDLE holemenuReserved, HWND hwndActiveObject) = 0;
    virtual HRESULT WINAPI RemoveMenusSB(HANDLE hmenuShared) = 0;
    virtual HRESULT WINAPI SetStatusTextSB(const WCHAR *pszStatusText) = 0;
    virtual HRESULT WINAPI EnableModelessSB(BOOL fEnable) = 0;
    virtual HRESULT WINAPI TranslateAcceleratorSB(void *pmsg, WORD wID) = 0;
    virtual HRESULT WINAPI BrowseObject(const void *pidl, UINT wFlags) = 0;
    virtual HRESULT WINAPI GetViewStateStream(DWORD grfMode, void **ppStrm) = 0;
    virtual HRESULT WINAPI GetControlWindow(UINT id, HWND *phwnd) = 0;
    virtual HRESULT WINAPI SendControlMsg(UINT id, UINT uMsg, WPARAM wParam, LPARAM lParam, LRESULT *pret) = 0;
    virtual HRESULT WINAPI QueryActiveShellView(tt::IUnknown **ppshv) = 0;
    virtual HRESULT WINAPI OnViewWindowActive(tt::IUnknown *pshv) = 0;
    virtual HRESULT WINAPI SetToolbarItems(void *lpButtons, UINT nButtons, UINT uFlags) = 0;
};

struct IObjectWithSite_p2 : tt::IUnknown {
    virtual HRESULT WINAPI SetSite(tt::IUnknown *pUnkSite) = 0;
    virtual HRESULT WINAPI GetSite(const GUID &riid, void **ppvSite) = 0;
};

struct IInputObject_p2 : tt::IUnknown {
    virtual HRESULT WINAPI UIActivateIO(BOOL fActivate, void *pMsg) = 0;
    virtual HRESULT WINAPI HasFocusIO() = 0;
    virtual HRESULT WINAPI TranslateAcceleratorIO(void *pMsg) = 0;
};

struct IConnectionPointContainer_p2 : tt::IUnknown {
    virtual HRESULT WINAPI EnumConnectionPoints(void **ppEnum) = 0;
    virtual HRESULT WINAPI FindConnectionPoint(const GUID &riid, void **ppCP) = 0;
};

struct IShellFolder_p2 : tt::IUnknown {
    virtual HRESULT WINAPI ParseDisplayName(HWND, void *, WCHAR *, ULONG *, void **, ULONG *) = 0;
    virtual HRESULT WINAPI EnumObjects(HWND, DWORD, void **) = 0;
    virtual HRESULT WINAPI BindToObject(const void *, void *, const GUID &, void **) = 0;
    virtual HRESULT WINAPI BindToStorage(const void *, void *, const GUID &, void **) = 0;
    virtual HRESULT WINAPI CompareIDs(LPARAM, const void *, const void *) = 0;
    virtual HRESULT WINAPI CreateViewObject(HWND, const GUID &, void **) = 0;
    virtual HRESULT WINAPI GetAttributesOf(UINT, const void **, ULONG *) = 0;
    virtual HRESULT WINAPI GetUIObjectOf(HWND, UINT, const void **, const GUID &, UINT *, void **) = 0;
    virtual HRESULT WINAPI GetDisplayNameOf(const void *, DWORD, void *) = 0;
    virtual HRESULT WINAPI SetNameOf(HWND, const void *, const WCHAR *, DWORD, void **) = 0;
};

struct IShellView_p2 : IOleWindow_ {
    virtual HRESULT WINAPI TranslateAccelerator(void *) = 0;
    virtual HRESULT WINAPI EnableModeless(BOOL) = 0;
    virtual HRESULT WINAPI UIActivate(UINT) = 0;
    virtual HRESULT WINAPI Refresh() = 0;
    virtual HRESULT WINAPI CreateViewWindow(IShellView_p2 *, const FOLDERSETTINGS_ *, tt::IUnknown *, RECT_ *, HWND *) = 0;
    virtual HRESULT WINAPI DestroyViewWindow() = 0;
    virtual HRESULT WINAPI GetCurrentInfo(FOLDERSETTINGS_ *) = 0;
    virtual HRESULT WINAPI AddPropertySheetPages(DWORD, void *, LPARAM) = 0;
    virtual HRESULT WINAPI SaveViewState() = 0;
    virtual HRESULT WINAPI SelectItem(const void *, UINT) = 0;
    virtual HRESULT WINAPI GetItemObject(UINT, const GUID &, void **) = 0;
};

struct IFolderView2Min_p2 : tt::IUnknown {
    virtual HRESULT WINAPI GetCurrentViewMode(UINT *) = 0;
    virtual HRESULT WINAPI SetCurrentViewMode(UINT) = 0;
    virtual HRESULT WINAPI s2() = 0; virtual HRESULT WINAPI s3() = 0; virtual HRESULT WINAPI s4() = 0;
    virtual HRESULT WINAPI s5() = 0; virtual HRESULT WINAPI s6() = 0; virtual HRESULT WINAPI s7() = 0;
    virtual HRESULT WINAPI s8() = 0; virtual HRESULT WINAPI s9() = 0; virtual HRESULT WINAPI s10() = 0;
    virtual HRESULT WINAPI s11() = 0; virtual HRESULT WINAPI s12() = 0; virtual HRESULT WINAPI s13() = 0;
    virtual HRESULT WINAPI s14() = 0; virtual HRESULT WINAPI s15() = 0; virtual HRESULT WINAPI s16() = 0;
    virtual HRESULT WINAPI s17() = 0; virtual HRESULT WINAPI s18() = 0; virtual HRESULT WINAPI s19() = 0;
    virtual HRESULT WINAPI s20() = 0;
    virtual HRESULT WINAPI SetCurrentFolderFlags(DWORD, DWORD) = 0;
};

struct IExplorerBrowser_ : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(HWND hwndParent, const RECT_ *prc, const FOLDERSETTINGS_ *pfs) = 0;
    virtual HRESULT WINAPI Destroy() = 0;
    virtual HRESULT WINAPI SetRect(HANDLE *phdwp, RECT_ rcBrowser) = 0;
    virtual HRESULT WINAPI SetPropertyBag(const WCHAR *pszPropertyBag) = 0;
    virtual HRESULT WINAPI SetEmptyText(const WCHAR *pszEmptyText) = 0;
    virtual HRESULT WINAPI SetFolderSettings(const FOLDERSETTINGS_ *pfs) = 0;
    virtual HRESULT WINAPI Advise(tt::IUnknown *psbe, DWORD *pdwCookie) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD dwCookie) = 0;
    virtual HRESULT WINAPI SetOptions(int32_t dwFlag) = 0;
    virtual HRESULT WINAPI GetOptions(int32_t *pdwFlag) = 0;
    virtual HRESULT WINAPI BrowseToIDList(const void *pidl, UINT uFlags) = 0;
    virtual HRESULT WINAPI BrowseToObject(tt::IUnknown *punk, UINT uFlags) = 0;
    virtual HRESULT WINAPI FillFromObject(tt::IUnknown *punk, int32_t dwFlags) = 0;
    virtual HRESULT WINAPI RemoveAll() = 0;
    virtual HRESULT WINAPI GetCurrentView(const GUID &riid, void **ppv) = 0;
};

struct ICommDlgBrowser_p2 : tt::IUnknown {
    virtual HRESULT WINAPI OnDefaultCommand(tt::IUnknown *ppshv) = 0;
    virtual HRESULT WINAPI OnStateChange(tt::IUnknown *ppshv, ULONG uChange) = 0;
    virtual HRESULT WINAPI IncludeObject(tt::IUnknown *ppshv, const void *pidl) = 0;
};
struct ICommDlgBrowser2_p2 : ICommDlgBrowser_p2 {
    virtual HRESULT WINAPI Notify(tt::IUnknown *ppshv, DWORD dwNotifyType) = 0;
    virtual HRESULT WINAPI GetDefaultMenuText(tt::IUnknown *ppshv, WCHAR *pszText, int cchMax) = 0;
    virtual HRESULT WINAPI GetViewFlags(DWORD *pdwFlags) = 0;
};
struct ICommDlgBrowser3_p2 : ICommDlgBrowser2_p2 {
    virtual HRESULT WINAPI OnColumnClicked(tt::IUnknown *ppshv, int iColumn) = 0;
    virtual HRESULT WINAPI GetCurrentFilter(WCHAR *pszFileSpec, int cchFileSpec) = 0;
    virtual HRESULT WINAPI OnPreviewCreated(tt::IUnknown *ppshv) = 0;
};
struct IServiceProvider_p2 : tt::IUnknown {
    virtual HRESULT WINAPI QueryService(const GUID &guidService, const GUID &riid, void **ppvObject) = 0;
};
struct IExplorerBrowserEvents_p2 : tt::IUnknown {
    virtual HRESULT WINAPI OnNavigationPending(const void *pidlFolder) = 0;
    virtual HRESULT WINAPI OnViewCreated(tt::IUnknown *psv) = 0;
    virtual HRESULT WINAPI OnNavigationComplete(const void *pidlFolder) = 0;
    virtual HRESULT WINAPI OnNavigationFailed(const void *pidlFolder) = 0;
};
struct IExplorerPaneVisibility_p2 : tt::IUnknown {
    virtual HRESULT WINAPI GetPaneState(const GUID &ep, DWORD *peps) = 0;
};
struct IPersistFolder2_eb : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI Initialize(const void *pidl) = 0;
    virtual HRESULT WINAPI GetCurFolder(void **ppidl) = 0;
};

class ExplorerBrowserImpl final : public IExplorerBrowser_ {
    struct ShellBrowserTearOff final : public IShellBrowser_p2 {
        ExplorerBrowserImpl *owner_;
        explicit ShellBrowserTearOff(ExplorerBrowserImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetWindow(HWND *phwnd) override
        {
            if (!tt_probe_write_obj(phwnd)) return E_POINTER;
            pthread_mutex_lock(&owner_->mu_);
            HWND hw = owner_->hwnd_;
            pthread_mutex_unlock(&owner_->mu_);
            if (!hw) return E_FAIL;
            *phwnd = hw;
            return S_OK;
        }
        HRESULT WINAPI ContextSensitiveHelp(BOOL) override { return S_OK; }
        HRESULT WINAPI InsertMenusSB(HANDLE, void *) override { return E_NOTIMPL; }
        HRESULT WINAPI SetMenuSB(HANDLE, HANDLE, HWND) override { return E_NOTIMPL; }
        HRESULT WINAPI RemoveMenusSB(HANDLE) override { return E_NOTIMPL; }
        HRESULT WINAPI SetStatusTextSB(const WCHAR *) override { return S_OK; }
        HRESULT WINAPI EnableModelessSB(BOOL) override { return S_OK; }
        HRESULT WINAPI TranslateAcceleratorSB(void *, WORD) override { return S_FALSE; }
        HRESULT WINAPI BrowseObject(const void *pidl, UINT wFlags) override { return owner_->BrowseToIDList(pidl, wFlags); }
        HRESULT WINAPI GetViewStateStream(DWORD, void **ppStrm) override
        {
            if (!tt_probe_out_ptr(ppStrm)) return E_POINTER;
            auto fn = lookup_api<HRESULT (WINAPI *)(HANDLE, BOOL, void **), "ole32", "CreateStreamOnHGlobal">();
            return fn ? fn(nullptr, TRUE, ppStrm) : E_FAIL;
        }
        HRESULT WINAPI GetControlWindow(UINT, HWND *phwnd) override { if (!tt_probe_write_obj(phwnd)) return E_POINTER; *phwnd = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI SendControlMsg(UINT, UINT, WPARAM, LPARAM, LRESULT *pret) override
        {
            if (pret && tt_probe_write_obj(pret)) *pret = 0;
            return S_OK;
        }
        HRESULT WINAPI QueryActiveShellView(tt::IUnknown **ppshv) override { return owner_->GetCurrentView(IID_IShellView_p2, (void **)ppshv); }
        HRESULT WINAPI OnViewWindowActive(tt::IUnknown *) override { return S_OK; }
        HRESULT WINAPI SetToolbarItems(void *, UINT, UINT) override { return S_OK; }
    };
    struct CommDlgTearOff final : public ICommDlgBrowser3_p2 {
        ExplorerBrowserImpl *owner_;
        explicit CommDlgTearOff(ExplorerBrowserImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI OnDefaultCommand(tt::IUnknown *) override { return S_FALSE; }
        HRESULT WINAPI OnStateChange(tt::IUnknown *, ULONG) override { return S_OK; }
        HRESULT WINAPI IncludeObject(tt::IUnknown *, const void *) override { return S_OK; }
        HRESULT WINAPI Notify(tt::IUnknown *, DWORD) override { return S_OK; }
        HRESULT WINAPI GetDefaultMenuText(tt::IUnknown *, WCHAR *, int) override { return S_FALSE; }
        HRESULT WINAPI GetViewFlags(DWORD *pdw) override { if (pdw && tt_probe_write_obj(pdw)) *pdw = 0; return S_OK; }
        HRESULT WINAPI OnColumnClicked(tt::IUnknown *, int) override { return S_OK; }
        HRESULT WINAPI GetCurrentFilter(WCHAR *psz, int cch) override
        {
            if (psz && cch > 0) {
                if (!tt_mem_writable(psz, sizeof(WCHAR))) return E_POINTER;
                psz[0] = 0;
            }
            return S_OK;
        }
        HRESULT WINAPI OnPreviewCreated(tt::IUnknown *) override { return S_OK; }
    };
    struct ServiceProviderTearOff final : public IServiceProvider_p2 {
        ExplorerBrowserImpl *owner_;
        explicit ServiceProviderTearOff(ExplorerBrowserImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI QueryService(const GUID &guidService, const GUID &riid, void **ppv) override
        {
            if (!tt_probe_out_ptr(ppv)) return E_POINTER;
            GUID svc, id;
            if (!tt_probe_guid_ref(guidService, &svc) || !tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
            if (svc == IID_INewWindowManager || id == IID_INewWindowManager) {
                auto *nwm = new (std::nothrow) NewWindowManagerImpl();
                if (!nwm) return E_OUTOFMEMORY;
                HRESULT nhr = nwm->QueryInterface(id, ppv);
                nwm->Release();
                return nhr;
            }
            if (svc == IID_IPreviewHandlerFrame || id == IID_IPreviewHandlerFrame)
                return owner_->QueryInterface(id, ppv);
            if (svc == IID_IDockingWindowFrame || id == IID_IDockingWindowFrame)
                return owner_->QueryInterface(id, ppv);
            pthread_mutex_lock(&owner_->mu_);
            ComBox *b = owner_->site_;
            if (b) b->pin();
            pthread_mutex_unlock(&owner_->mu_);
            ComBoxPin pin(b);
            HRESULT hr = E_NOINTERFACE;
            if (b && b->ptr) {
                static const GUID kIID_SP = { 0x6d5140c1, 0x7436, 0x11ce, { 0x80, 0x34, 0x00, 0xaa, 0x00, 0x60, 0x09, 0xfa } };
                IServiceProvider_p2 *sp = nullptr;
                if (guest_qi(b->ptr, kIID_SP, (void **)&sp) == S_OK && sp) {
                    GuestRef sp_g(sp);
                    if (guest_com_ok(sp, 4)) { tt::AppCall app; hr = sp->QueryService(svc, id, ppv); }
                }
            }
            return hr;
        }
    };
    struct SiteTearOff final : public IObjectWithSite_p2 {
        ExplorerBrowserImpl *owner_;
        explicit SiteTearOff(ExplorerBrowserImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI SetSite(tt::IUnknown *pSite) override
        {
            return replace_com_box(owner_, &owner_->mu_, &owner_->site_, pSite, 3);
        }
        HRESULT WINAPI GetSite(const GUID &riid, void **ppvSite) override
        {
            if (!tt_probe_out_ptr(ppvSite)) return E_POINTER;
            GUID id;
            if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
            pthread_mutex_lock(&owner_->mu_);
            ComBox *b = owner_->site_;
            if (b) b->pin();
            pthread_mutex_unlock(&owner_->mu_);
            if (!b) return E_FAIL;
            ComBoxPin pin(b);
            return b->ptr ? guest_qi(b->ptr, id, ppvSite) : E_FAIL;
        }
    };
    struct InputTearOff final : public IInputObject_p2 {
        ExplorerBrowserImpl *owner_;
        explicit InputTearOff(ExplorerBrowserImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI UIActivateIO(BOOL fActivate, void *) override
        {
            pthread_mutex_lock(&owner_->mu_);
            if (fActivate && owner_->view_ != nullptr) owner_->focused_ = true;
            pthread_mutex_unlock(&owner_->mu_);
            return S_OK;
        }
        HRESULT WINAPI HasFocusIO() override
        {
            pthread_mutex_lock(&owner_->mu_);
            bool f = owner_->focused_ && owner_->view_ != nullptr;
            pthread_mutex_unlock(&owner_->mu_);
            return f ? S_OK : E_FAIL;
        }
        HRESULT WINAPI TranslateAcceleratorIO(void *pMsg) override
        {
            pthread_mutex_lock(&owner_->mu_);
            bool has_view = (owner_->view_ != nullptr);
            pthread_mutex_unlock(&owner_->mu_);
            if (!has_view) return E_FAIL;
            if (!pMsg || !tt_mem_readable(pMsg, sizeof(MSG_))) return E_INVALIDARG;
            MSG_ msg{};
            memcpy(&msg, pMsg, sizeof(msg));
            if (msg.message == 0x0100 /* WM_KEYDOWN */) {
                switch (msg.wParam) {
                case 0x0D: /* VK_RETURN */
                case 0x21: /* VK_PRIOR */
                case 0x22: /* VK_NEXT */
                case 0x23: /* VK_END */
                case 0x24: /* VK_HOME */
                case 0x25: /* VK_LEFT */
                case 0x26: /* VK_UP */
                case 0x27: /* VK_RIGHT */
                case 0x28: /* VK_DOWN */
                case 0x2E: /* VK_DELETE */
                case 0x70: /* VK_F1 */
                case 0x71: /* VK_F2 */
                case 0x79: /* VK_F10 */
                    return S_OK;
                default:
                    break;
                }
            }
            return S_FALSE;
        }
    };
    struct CpcTearOff final : public IConnectionPointContainer_p2 {
        struct EmptyEnumCP final : tt::IUnknown {
            LONG refs_ = 1;
            HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
            {
                if (!tt_probe_out_ptr(ppv)) return E_POINTER;
                GUID id;
                if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
                static constexpr GUID kIID_EnumCP = { 0xb196b285, 0xbab4, 0x101a, { 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07 } };
                if (id == IID_IUnknown || id == kIID_EnumCP) { return p2_addref_poke(ppv, this, this); }
                return E_NOINTERFACE;
            }
            ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
            ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
            virtual HRESULT WINAPI Next(ULONG celt, void **rg, ULONG *fetched)
            {
                if (celt > 1 && !fetched) return E_INVALIDARG;
                if (fetched && !p2_poke(fetched, (ULONG)0)) return E_POINTER;
                size_t bytes = 0;
                if (celt && (!rg || !tt::checked_mul((size_t)celt, sizeof(void *), &bytes) || !tt_mem_writable(rg, bytes))) return E_POINTER;
                return celt == 0 ? S_OK : S_FALSE;
            }
            virtual HRESULT WINAPI Skip(ULONG celt) { return celt == 0 ? S_OK : S_FALSE; }
            virtual HRESULT WINAPI Reset() { return S_OK; }
            virtual HRESULT WINAPI Clone(void **pp)
            {
                if (!tt_probe_out_ptr(pp)) return E_POINTER;
                return p2_publish_com(pp, new (std::nothrow) EmptyEnumCP());
            }
        };
        ExplorerBrowserImpl *owner_;
        explicit CpcTearOff(ExplorerBrowserImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI EnumConnectionPoints(void **pp) override
        {
            if (!tt_probe_out_ptr(pp)) return E_POINTER;
            return p2_publish_com(pp, new (std::nothrow) EmptyEnumCP());
        }
        HRESULT WINAPI FindConnectionPoint(const GUID &, void **pp) override { (void)tt_probe_out_ptr(pp); return (HRESULT)0x80040200 /* CONNECT_E_NOCONNECTION */; }
    };
    struct DockingWinTearOff final : public IDockingWindow {
        ExplorerBrowserImpl *owner_;
        bool shown_ = false;
        explicit DockingWinTearOff(ExplorerBrowserImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetWindow(HWND *phwnd) override { return owner_->sb_.GetWindow(phwnd); }
        HRESULT WINAPI ContextSensitiveHelp(BOOL f) override { return owner_->sb_.ContextSensitiveHelp(f); }
        HRESULT WINAPI ShowDW(BOOL fShow) override
        {
            pthread_mutex_lock(&owner_->mu_);
            shown_ = fShow != FALSE;
            HWND hw = owner_->hwnd_;
            pthread_mutex_unlock(&owner_->mu_);
            if (hw) {
                if (auto sw = lookup_api<BOOL (WINAPI *)(HWND, int), "user32", "ShowWindow">())
                    sw(hw, fShow ? 5 /* SW_SHOW */ : 0 /* SW_HIDE */);
            }
            return S_OK;
        }
        HRESULT WINAPI CloseDW(DWORD) override
        {
            pthread_mutex_lock(&owner_->mu_);
            shown_ = false;
            pthread_mutex_unlock(&owner_->mu_);
            return S_OK;
        }
        HRESULT WINAPI ResizeBorderDW(const RECT_ *prcBorder, tt::IUnknown *, BOOL) override
        {
            if (prcBorder && tt_probe_read_obj(prcBorder)) {
                RECT_ rc = *prcBorder;
                pthread_mutex_lock(&owner_->mu_);
                owner_->rect_ = rc;
                pthread_mutex_unlock(&owner_->mu_);
            }
            return S_OK;
        }
    };
    struct DockingFrameTearOff final : public IDockingWindowFrame {
        ExplorerBrowserImpl *owner_;
        explicit DockingFrameTearOff(ExplorerBrowserImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetWindow(HWND *phwnd) override { return owner_->sb_.GetWindow(phwnd); }
        HRESULT WINAPI ContextSensitiveHelp(BOOL f) override { return owner_->sb_.ContextSensitiveHelp(f); }
        HRESULT WINAPI AddToolbar(tt::IUnknown *punkSrc, const WCHAR *pwszItem, DWORD) override
        {
            if (!punkSrc) return E_INVALIDARG;
            if (!guest_com_ok(punkSrc, 3)) return E_POINTER;
            tt::SelfPin<tt::IUnknown> self_pin(owner_);
            std::u16string nm;
            if (!pwszItem || !tt_read_guest_wstr(pwszItem, nm) || nm.empty()) return E_INVALIDARG;
            guest_addref(punkSrc);
            ComBox *box = new (std::nothrow) ComBox(punkSrc);
            if (!box) { guest_release(punkSrc); return E_OUTOFMEMORY; }
            ComBox *old = nullptr;
            bool oom = false;
            pthread_mutex_lock(&owner_->mu_);
            auto it = owner_->toolbars_.find(nm);
            if (it != owner_->toolbars_.end()) { old = it->second; it->second = box; }
            else if (!tt::try_alloc_probe(sizeof(decltype(owner_->toolbars_)::value_type) + sizeof(void *) * 4u + 64u)) oom = true;
            else owner_->toolbars_.emplace(std::move(nm), box);
            pthread_mutex_unlock(&owner_->mu_);
            if (oom) { box->unpin(); return E_OUTOFMEMORY; }
            if (old) old->unpin();
            return S_OK;
        }
        HRESULT WINAPI RemoveToolbar(tt::IUnknown *punkSrc, DWORD) override
        {
            if (!punkSrc) return E_INVALIDARG;
            ComBox *drop = nullptr;
            pthread_mutex_lock(&owner_->mu_);
            for (auto it = owner_->toolbars_.begin(); it != owner_->toolbars_.end(); ++it) {
                if (it->second && it->second->ptr == punkSrc) {
                    drop = it->second;
                    owner_->toolbars_.erase(it);
                    break;
                }
            }
            pthread_mutex_unlock(&owner_->mu_);
            if (!drop) return E_FAIL;
            drop->unpin();
            return S_OK;
        }
        HRESULT WINAPI FindToolbar(const WCHAR *pwszItem, const GUID &riid, void **ppvObj) override
        {
            if (!tt_probe_out_ptr(ppvObj)) return E_POINTER;
            std::u16string nm;
            if (!pwszItem || !tt_read_guest_wstr(pwszItem, nm) || nm.empty()) return E_INVALIDARG;
            GUID id;
            if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
            ComBox *b = nullptr;
            pthread_mutex_lock(&owner_->mu_);
            auto it = owner_->toolbars_.find(nm);
            if (it != owner_->toolbars_.end() && it->second) { b = it->second; b->pin(); }
            pthread_mutex_unlock(&owner_->mu_);
            if (!b) return E_FAIL;
            ComBoxPin pin(b);
            return b->ptr ? guest_qi(b->ptr, id, ppvObj) : E_FAIL;
        }
    };
    struct PreviewFrameTearOff final : public IPreviewHandlerFrame {
        ExplorerBrowserImpl *owner_;
        explicit PreviewFrameTearOff(ExplorerBrowserImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetWindowContext(PREVIEWHANDLERFRAMEINFO_ *info) override
        {
            if (!tt_probe_write_obj(info)) return E_POINTER;
            info->haccel = nullptr;
            info->cAccelEntries = 0;
            return S_OK;
        }
        HRESULT WINAPI TranslateAccelerator(MSG_ *msg) override
        {
            if (!tt_probe_read_obj(msg)) return E_INVALIDARG;
            return S_FALSE;
        }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    ShellBrowserTearOff sb_{ this };
    CommDlgTearOff cdb_{ this };
    ServiceProviderTearOff sp_{ this };
    SiteTearOff site_if_{ this };
    InputTearOff input_if_{ this };
    CpcTearOff cpc_if_{ this };
    DockingWinTearOff dw_if_{ this };
    DockingFrameTearOff dwf_if_{ this };
    PreviewFrameTearOff phf_if_{ this };
    P2PersistTearOff<ExplorerBrowserImpl> persist_if_{ this, &CLSID_ExplorerBrowser_ };
    std::map<std::u16string, ComBox *> toolbars_;
    HWND parent_ = nullptr;
    HWND hwnd_ = nullptr;
    RECT_ rect_ = { 0, 0, 0, 0 };
    FOLDERSETTINGS_ fs_ = { 1 /* FVM_ICON */, 0x40200200u /* FWF_USESEARCHFOLDER|FWF_FULLROWSELECT|FWF_NOCLIENTEDGE */ };
    bool has_fs_ = false;
    bool ever_inited_ = false;
    bool destroyed_ = false;
    bool has_browsed_ = false;
    int32_t opts_ = 0;
    bool focused_ = false;
    std::u16string propbag_;
    std::u16string empty_text_;
    DWORD next_cookie_ = 1;
    std::map<DWORD, ComBox *> sinks_;
    ComBox *site_ = nullptr;
    ComBox *view_ = nullptr;
    std::vector<std::vector<uint8_t>> history_;
    int hist_idx_ = -1;

    static std::vector<uint8_t> copy_pidl_bytes(const void *pidl)
    {
        if (!pidl) return { 0, 0 };
        auto ilsz = lookup_api<UINT (WINAPI *)(const void *), "shell32", "ILGetSize">();
        UINT sz = ilsz ? ilsz(pidl) : 0;
        if (sz < 2 || !tt_mem_readable(pidl, sz)) return { 0, 0 };
        std::vector<uint8_t> out;
        if (!tt::try_vec_grow(out, sz)) return { 0, 0 };
        out.resize(sz);
        memcpy(out.data(), pidl, sz);
        return out;
    }
    static bool pidl_bytes_equal(const std::vector<uint8_t> &a, const std::vector<uint8_t> &b)
    {
        if (a.size() == b.size() && memcmp(a.data(), b.data(), a.size()) == 0) return true;
        auto ileq = lookup_api<BOOL (WINAPI *)(const void *, const void *), "shell32", "ILIsEqual">();
        return ileq && !a.empty() && !b.empty() && ileq(a.data(), b.data());
    }
    static std::vector<uint8_t> parent_pidl_bytes(const std::vector<uint8_t> &cur)
    {
        std::vector<uint8_t> p = cur;
        if (p.size() <= 2) return p;
        auto rl = lookup_api<BOOL (WINAPI *)(void *), "shell32", "ILRemoveLastID">();
        if (rl && rl(p.data())) return copy_pidl_bytes(p.data());
        return { 0, 0 };
    }
    static std::vector<uint8_t> combine_pidl_bytes(const std::vector<uint8_t> &base, const void *rel)
    {
        auto ilc = lookup_api<void *(WINAPI *)(const void *, const void *), "shell32", "ILCombine">();
        auto ilf = lookup_api<void (WINAPI *)(void *), "shell32", "ILFree">();
        if (!ilc) return copy_pidl_bytes(rel);
        void *comb = ilc(base.data(), rel);
        if (!comb) return {};
        auto res = copy_pidl_bytes(comb);
        if (ilf) ilf(comb);
        return res;
    }

    std::vector<ComBox *> snap_sinks()
    {
        std::vector<ComBox *> out;
        pthread_mutex_lock(&mu_);
        if (tt::try_vec_grow(out, sinks_.size())) {
            for (auto &kv : sinks_) {
                if (!kv.second) continue;
                kv.second->pin();
                out.push_back(kv.second);
            }
        }
        pthread_mutex_unlock(&mu_);
        return out;
    }

    void notify_site_on_browse(IShellView_p2 *sv, IShellFolder_p2 *sf)
    {
        pthread_mutex_lock(&mu_);
        ComBox *b = site_;
        if (b) b->pin();
        pthread_mutex_unlock(&mu_);
        ComBoxPin b_pin(b);
        if (!b || !b->ptr) return;

        static const GUID kIID_SP   = { 0x6d5140c1, 0x7436, 0x11ce, { 0x80, 0x34, 0x00, 0xaa, 0x00, 0x60, 0x09, 0xfa } };
        static const GUID kIID_CDB  = { 0x000214f1, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        static const GUID kIID_CDB3 = { 0xc8ad25a1, 0x3294, 0x41ee, { 0x81, 0x65, 0x71, 0x17, 0x4b, 0xd0, 0x1c, 0x57 } };
        static const GUID kIID_EPV  = { 0xe07010ec, 0xbc17, 0x44c0, { 0x97, 0xb0, 0x46, 0xc7, 0xc9, 0x5b, 0x9e, 0xdc } };
        IServiceProvider_p2 *sp = nullptr;
        if (guest_qi(b->ptr, kIID_SP, (void **)&sp) == S_OK && sp) {
            GuestRef sp_g(sp);
            if (guest_com_ok(sp, 4)) {
                ICommDlgBrowser3_p2 *cdb3 = nullptr;
                HRESULT qhr1;
                { GUID g_cdb = kIID_CDB, g_cdb3 = kIID_CDB3; tt::AppCall app; qhr1 = sp->QueryService(g_cdb, g_cdb3, (void **)&cdb3); }
                if (qhr1 == S_OK && cdb3) {
                    GuestRef cdb3_g(cdb3);
                    if (guest_com_ok(cdb3, 12)) {
                        DWORD vf = 0;
                        BYTE dummy_pidl[2] = { 0, 0 };
                        tt::AppCall app;
                        cdb3->GetViewFlags(&vf);
                        cdb3->IncludeObject(sv, dummy_pidl);
                        cdb3->OnPreviewCreated(sv);
                        cdb3->OnStateChange(sv, 2 /* CDBOSC_SELCHANGE */);
                    }
                }
                IExplorerPaneVisibility_p2 *epv = nullptr;
                HRESULT qhr2;
                { GUID g_epv = kIID_EPV; tt::AppCall app; qhr2 = sp->QueryService(g_epv, g_epv, (void **)&epv); }
                if (qhr2 == S_OK && epv) {
                    GuestRef epv_g(epv);
                    static const GUID kPanes[] = {
                        { 0xCB316B22, 0x25F7, 0x42B8, { 0x8A, 0x09, 0x54, 0x0D, 0x23, 0xA4, 0x3C, 0x2F } }, /* EP_NavPane */
                        { 0xD9745868, 0xCA5F, 0x4A76, { 0x91, 0xCD, 0xF5, 0xA1, 0x29, 0xFB, 0xB0, 0x76 } }, /* EP_Commands */
                        { 0x72E81700, 0xE3EC, 0x4660, { 0xBF, 0x24, 0x3C, 0x3B, 0x7B, 0x64, 0x88, 0x06 } }, /* EP_Commands_Organize */
                        { 0x21F7C32D, 0xEEAA, 0x439B, { 0xBB, 0x51, 0x37, 0xB9, 0x6F, 0xD6, 0xA9, 0x43 } }, /* EP_Commands_View */
                        { 0x43ABF98B, 0x89B8, 0x472D, { 0xB9, 0xCE, 0xE6, 0x9B, 0x82, 0x29, 0xF0, 0x19 } }, /* EP_DetailsPane */
                        { 0x893C63D1, 0x45C8, 0x4D17, { 0xBE, 0x19, 0x22, 0x3B, 0xE7, 0x1B, 0xE3, 0x65 } }, /* EP_PreviewPane */
                    };
                    if (guest_com_ok(epv, 4)) {
                        tt::AppCall app;
                        for (GUID pg : kPanes) {
                            DWORD st = 0;
                            epv->GetPaneState(pg, &st);
                        }
                    }
                }
            }
        }
        (void)sf;
    }

public:
    static LRESULT WINAPI eb_host_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
    {
        auto swl = lookup_api<LONG_PTR (WINAPI *)(HWND, int, LONG_PTR), "user32", "SetWindowLongPtrW">();
        auto def = lookup_api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "DefWindowProcW">();
        if (msg == 0x0082 /* WM_NCDESTROY */ && swl) {
            ExplorerBrowserImpl *self = (ExplorerBrowserImpl *)swl(hwnd, -21 /* GWLP_USERDATA */, 0);
            if (self) {
                pthread_mutex_lock(&self->mu_);
                if (self->hwnd_ == hwnd) self->hwnd_ = nullptr;
                pthread_mutex_unlock(&self->mu_);
                self->Release();
            }
        }
        return def ? def(hwnd, msg, wp, lp) : 0;
    }
private:

    static void destroy_eb_hwnd(HWND hw)
    {
        if (!hw) return;
        auto iw = lookup_api<BOOL (WINAPI *)(HWND), "user32", "IsWindow">();
        auto dw = lookup_api<BOOL (WINAPI *)(HWND), "user32", "DestroyWindow">();
        if (iw && !iw(hw)) return;
        if (dw) dw(hw);
    }

    HRESULT create_view_for_folder(IShellFolder_p2 *sf, IShellView_p2 **out_sv = nullptr)
    {
        if (!guest_com_ok(sf, 9)) return E_FAIL;
        pthread_mutex_lock(&mu_);
        FOLDERSETTINGS_ fs = fs_;
        RECT_ rc = rect_;
        HWND hw = hwnd_;
        pthread_mutex_unlock(&mu_);
        IShellView_p2 *sv = nullptr;
        HRESULT hr;
        { GUID g_sv = IID_IShellView_p2; tt::AppCall app; hr = sf->CreateViewObject(hw, g_sv, (void **)&sv); }
        if (hr < 0 || !sv) return hr < 0 ? hr : E_FAIL;
        GuestRef sv_g(sv);
        if (!guest_com_ok(sv, 11)) return E_FAIL;
        if (hw) {
            HWND vh = nullptr;
            RECT_ vrc = { 0, 0, rc.right - rc.left, rc.bottom - rc.top };
            tt::AppCall app;
            sv->CreateViewWindow(nullptr, &fs, static_cast<IShellBrowser_p2 *>(&sb_), &vrc, &vh);
        }
        ComBox *nb = new (std::nothrow) ComBox(sv);
        if (!nb) return E_OUTOFMEMORY;
        sv_g.release();
        ComBoxPin nb_g(nb);
        GuestRef out_sv_g;
        if (out_sv) { guest_addref(sv); out_sv_g.reset(sv); }
        pthread_mutex_lock(&mu_);
        ComBox *old = view_;
        view_ = nb_g.release();
        pthread_mutex_unlock(&mu_);
        if (old) {
            ComBoxPin old_pin(old);
            if (old->ptr && guest_com_ok(old->ptr, 11)) {
                tt::AppCall app;
                static_cast<IShellView_p2 *>(old->ptr)->DestroyViewWindow();
            }
        }
        if (out_sv) *out_sv = static_cast<IShellView_p2 *>(out_sv_g.release());
        return S_OK;
    }

    void destroy_impl()
    {
        decltype(sinks_) drop;
        ComBox *old_view = nullptr;
        HWND hw = nullptr;
        pthread_mutex_lock(&mu_);
        destroyed_ = true;
        drop.swap(sinks_);
        old_view = view_;
        view_ = nullptr;
        hw = hwnd_;
        hwnd_ = nullptr;
        parent_ = nullptr;
        focused_ = false;
        pthread_mutex_unlock(&mu_);
        tt::CallRefs refs;
        for (auto &kv : drop) if (kv.second) refs.hold(kv.second, combox_unpin_cb);
        drop.clear();
        if (old_view) {
            ComBoxPin ov_pin(old_view);
            if (old_view->ptr && guest_com_ok(old_view->ptr, 11)) {
                tt::AppCall app;
                static_cast<IShellView_p2 *>(old_view->ptr)->DestroyViewWindow();
            }
        }
        if (hw) destroy_eb_hwnd(hw);
    }

    ~ExplorerBrowserImpl()
    {
        pthread_mutex_destroy(&mu_);
    }
    static void destroy(void *p)
    {
        auto *self = static_cast<ExplorerBrowserImpl *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy);
            self->destroy_impl();
            while (!self->toolbars_.empty()) {
                auto it = self->toolbars_.begin();
                ComBox *b = it->second;
                self->toolbars_.erase(it);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (b) b->unpin();
            }
            if (ComBox *sb = self->site_) {
                self->site_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                sb->unpin();
            }
            retry.end();
        }
        delete self;
    }
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IExplorerBrowser_) {
            return p2_addref_poke(ppv, static_cast<IExplorerBrowser_ *>(this), this);
        }
        if (id == IID_IShellBrowser_p2 || id == IID_IOleWindow_) {
            return p2_addref_poke(ppv, static_cast<IShellBrowser_p2 *>(&sb_), this);
        }
        static const GUID kIID_CDB  = { 0x000214f1, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        static const GUID kIID_CDB2 = { 0x10339516, 0x2894, 0x11d2, { 0x90, 0x39, 0x00, 0xc0, 0x4f, 0x8e, 0xeb, 0x3e } };
        static const GUID kIID_CDB3 = { 0xc8ad25a1, 0x3294, 0x41ee, { 0x81, 0x65, 0x71, 0x17, 0x4b, 0xd0, 0x1c, 0x57 } };
        static const GUID kIID_SP   = { 0x6d5140c1, 0x7436, 0x11ce, { 0x80, 0x34, 0x00, 0xaa, 0x00, 0x60, 0x09, 0xfa } };
        if (id == kIID_CDB || id == kIID_CDB2 || id == kIID_CDB3) {
            return p2_addref_poke(ppv, static_cast<ICommDlgBrowser3_p2 *>(&cdb_), this);
        }
        if (id == kIID_SP) {
            return p2_addref_poke(ppv, static_cast<IServiceProvider_p2 *>(&sp_), this);
        }
        if (id == IID_IObjectWithSite_p2) {
            return p2_addref_poke(ppv, static_cast<IObjectWithSite_p2 *>(&site_if_), this);
        }
        if (id == IID_IInputObject_p2) {
            return p2_addref_poke(ppv, static_cast<IInputObject_p2 *>(&input_if_), this);
        }
        if (id == IID_IConnectionPointContainer_p2) {
            return p2_addref_poke(ppv, static_cast<IConnectionPointContainer_p2 *>(&cpc_if_), this);
        }
        if (id == IID_IPersist_) {
            return p2_addref_poke(ppv, static_cast<IPersist_ *>(&persist_if_), this);
        }
        if (id == IID_IDockingWindow) {
            return p2_addref_poke(ppv, static_cast<IDockingWindow *>(&dw_if_), this);
        }
        if (id == IID_IDockingWindowFrame) {
            return p2_addref_poke(ppv, static_cast<IDockingWindowFrame *>(&dwf_if_), this);
        }
        if (id == IID_IPreviewHandlerFrame) {
            return p2_addref_poke(ppv, static_cast<IPreviewHandlerFrame *>(&phf_if_), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DESTROY_THIS(); return (ULONG)r; }
    HRESULT WINAPI Initialize(HWND hwndParent, const RECT_ *prc, const FOLDERSETTINGS_ *pfs) override
    {
        if (!hwndParent || !tt_probe_read_obj(prc)) return E_INVALIDARG;
        if (pfs && !tt_probe_read_obj(pfs)) return E_INVALIDARG;
        RECT_ in_rc = *prc;
        FOLDERSETTINGS_ in_fs = pfs ? *pfs : FOLDERSETTINGS_{};
        auto iw = lookup_api<BOOL (WINAPI *)(HWND), "user32", "IsWindow">();
        if (iw && !iw(hwndParent)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (ever_inited_) { pthread_mutex_unlock(&mu_); return (HRESULT)0x8000FFFFu; /* E_UNEXPECTED */ }
        ever_inited_ = true;
        int32_t opts = opts_;
        pthread_mutex_unlock(&mu_);

        static const WCHAR cls[] = { 'E','x','p','l','o','r','e','r','B','r','o','w','s','e','r','C','o','n','t','r','o','l',0 };
        static bool ef_loaded_eb;
        if (!__atomic_load_n(&ef_loaded_eb, __ATOMIC_ACQUIRE)) {
            if (tt_load_library("explorerframe.dll", nullptr))
                __atomic_store_n(&ef_loaded_eb, true, __ATOMIC_RELEASE);
        }
        static bool s_eb_regged = false;
        struct EbRegInit {
            static WINAPI __attribute__((noinline, cold)) void init()
            {
                static const bool once = []() {
                    struct { UINT style; void *proc; int c, w; HANDLE inst, ico, cur, br; const WCHAR *menu, *name; } wc = {};
                    wc.proc = (void *)eb_host_wndproc;
                    wc.name = cls;
                    if (auto rfn = lookup_api<WORD (WINAPI *)(const void *), "user32", "RegisterClassW">()) rfn(&wc);
                    __atomic_store_n(&s_eb_regged, true, __ATOMIC_RELEASE);
                    return true;
                }();
                (void)once;
            }
        };
        if (__builtin_expect(!__atomic_load_n(&s_eb_regged, __ATOMIC_ACQUIRE), 0))
            EbRegInit::init();
        typedef HWND (WINAPI *cw_t)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HANDLE, HANDLE, void *);
        auto cw = lookup_api<cw_t, "user32", "CreateWindowExW">();
        auto swl = lookup_api<LONG_PTR (WINAPI *)(HWND, int, LONG_PTR), "user32", "SetWindowLongPtrW">();
        AddRef();
        SelfRef pin(this);
        HWND hw = nullptr;
        if (cw) {
            int w = in_rc.right - in_rc.left, h = in_rc.bottom - in_rc.top;
            DWORD st = 0x40000000u /* WS_CHILD */ | 0x10000000u /* WS_VISIBLE */ | 0x04000000u | 0x02000000u;
            if (!(opts & 0x00000040 /* EBO_NOBORDER */)) st |= 0x00800000u /* WS_BORDER */;
            hw = cw(0x00010000u /* WS_EX_CONTROLPARENT */, cls, (const WCHAR *)u"", st, in_rc.left, in_rc.top, w, h, hwndParent, nullptr, nullptr, nullptr);
            if (hw && iw && !iw(hw)) hw = nullptr;
            if (hw && swl) {
                AddRef(); /* owned by hw's GWLP_USERDATA until WM_NCDESTROY */
                swl(hw, -21 /* GWLP_USERDATA */, (LONG_PTR)this);
            }
        }
        pthread_mutex_lock(&mu_);
        HWND old_hw = hwnd_;
        parent_ = hwndParent;
        hwnd_ = hw;
        rect_ = in_rc;
        if (pfs) { fs_ = in_fs; has_fs_ = true; }
        pthread_mutex_unlock(&mu_);
        if (old_hw && old_hw != hw) destroy_eb_hwnd(old_hw);
        return S_OK;
    }
    HRESULT WINAPI Destroy() override
    {
        AddRef();
        SelfRef pin(this);
        destroy_impl();
        return S_OK;
    }
    HRESULT WINAPI SetRect(HANDLE *phdwp, RECT_ rc) override
    {
        if (phdwp && !tt_probe_write_obj(phdwp)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        HWND hw = hwnd_;
        pthread_mutex_unlock(&mu_);
        int w = rc.right - rc.left, h = rc.bottom - rc.top;
        if (w < 0) w = 0;
        if (h < 0) h = 0;
        if (hw) {
            if (phdwp && *phdwp) {
                auto dwp = lookup_api<HANDLE (WINAPI *)(HANDLE, HWND, HWND, int, int, int, int, UINT), "user32", "DeferWindowPos">();
                if (!dwp) return E_FAIL;
                HANDLE nh = dwp(*phdwp, hw, nullptr, rc.left, rc.top, w, h, 0x0014u /* SWP_NOZORDER|SWP_NOACTIVATE */);
                if (!nh) return E_FAIL;
                *phdwp = nh;
            } else {
                auto swp = lookup_api<BOOL (WINAPI *)(HWND, HWND, int, int, int, int, UINT), "user32", "SetWindowPos">();
                if (swp) swp(hw, nullptr, rc.left, rc.top, w, h, 0x0014u /* SWP_NOZORDER|SWP_NOACTIVATE */);
            }
        }
        pthread_mutex_lock(&mu_);
        rect_ = rc;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetPropertyBag(const WCHAR *s) override
    {
        std::u16string tmp;
        if (!tt_read_guest_wstr(s, tmp)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); propbag_ = std::move(tmp); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetEmptyText(const WCHAR *s) override
    {
        std::u16string tmp;
        if (!tt_read_guest_wstr(s, tmp)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); empty_text_ = std::move(tmp); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetFolderSettings(const FOLDERSETTINGS_ *pfs) override
    {
        if (!tt_probe_read_obj(pfs)) return E_INVALIDARG;
        FOLDERSETTINGS_ in_fs = *pfs;
        pthread_mutex_lock(&mu_);
        ComBox *vb = view_;
        if (!vb) {
            if (in_fs.ViewMode != 0) {
                fs_.ViewMode = (in_fs.ViewMode == (UINT)-1) ? 1u : in_fs.ViewMode;
                fs_.fFlags = in_fs.fFlags | 0x40200200u; /* FWF_USESEARCHFOLDER|FWF_FULLROWSELECT|FWF_NOCLIENTEDGE */
                has_fs_ = true;
            }
            pthread_mutex_unlock(&mu_);
            return E_INVALIDARG;
        }
        vb->pin();
        if (in_fs.ViewMode == (UINT)-1 /* FVM_AUTO */) fs_.ViewMode = 1 /* FVM_ICON */;
        else if (in_fs.ViewMode >= 1 && in_fs.ViewMode <= 8 /* FVM_LAST */) fs_.ViewMode = in_fs.ViewMode;
        fs_.fFlags = in_fs.fFlags;
        has_fs_ = true;
        FOLDERSETTINGS_ applied = fs_;
        pthread_mutex_unlock(&mu_);
        ComBoxPin vb_pin(vb);
        static const GUID IID_FV2 = { 0x1af3a467, 0x214f, 0x4298, { 0x90, 0x8e, 0x06, 0xb0, 0x3e, 0x0b, 0x39, 0xf9 } };
        IFolderView2Min_p2 *fv2 = nullptr;
        if (vb->ptr && guest_qi(vb->ptr, IID_FV2, (void **)&fv2) == S_OK && fv2) {
            GuestRef fv2_g(fv2);
            if (guest_com_ok(fv2, 25)) {
                tt::AppCall app;
                fv2->SetCurrentViewMode(applied.ViewMode);
                fv2->SetCurrentFolderFlags(~0u, applied.fFlags);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI Advise(tt::IUnknown *psbe, DWORD *pdwCookie) override
    {
        if (!tt_probe_write_obj(pdwCookie)) return E_POINTER;
        *pdwCookie = 0;
        if (!psbe) return E_INVALIDARG;
        if (!guest_com_ok(psbe, 7)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        guest_addref(psbe);
        ComBox *box = new (std::nothrow) ComBox(psbe);
        if (!box) { guest_release(psbe); return E_OUTOFMEMORY; }
        pthread_mutex_lock(&mu_);
        if (!tt::try_alloc_probe(sizeof(decltype(sinks_)::value_type) + sizeof(void *) * 4u + 64u)) {
            pthread_mutex_unlock(&mu_);
            box->unpin();
            return E_OUTOFMEMORY;
        }
        DWORD c = next_cookie_++;
        sinks_[c] = box;
        pthread_mutex_unlock(&mu_);
        if (!p2_poke(pdwCookie, c)) { Unadvise(c); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI Unadvise(DWORD dwCookie) override
    {
        ComBox *old = nullptr;
        pthread_mutex_lock(&mu_);
        auto it = sinks_.find(dwCookie);
        if (it == sinks_.end()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        old = it->second;
        sinks_.erase(it);
        pthread_mutex_unlock(&mu_);
        if (old) old->unpin();
        return S_OK;
    }
    HRESULT WINAPI SetOptions(int32_t dwFlag) override { pthread_mutex_lock(&mu_); opts_ = dwFlag; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI GetOptions(int32_t *pdwFlag) override { if (!tt_probe_write_obj(pdwFlag)) return E_POINTER; pthread_mutex_lock(&mu_); int32_t o = opts_; pthread_mutex_unlock(&mu_); *pdwFlag = o; return S_OK; }
    HRESULT WINAPI BrowseToIDList(const void *pidl, UINT uFlags) override
    {
        tt::SelfPin<tt::IUnknown> self_pin(this);
        std::vector<uint8_t> cur_pidl;
        pthread_mutex_lock(&mu_);
        bool dead = destroyed_;
        bool browsed = has_browsed_;
        int32_t opts = opts_;
        int cur_idx = hist_idx_;
        if (cur_idx >= 0 && cur_idx < (int)history_.size()) {
            const auto &src = history_[cur_idx];
            if (!tt::try_vec_grow(cur_pidl, src.size())) {
                pthread_mutex_unlock(&mu_);
                return E_OUTOFMEMORY;
            }
            cur_pidl.assign(src.begin(), src.end());
        }
        size_t hist_sz = history_.size();
        pthread_mutex_unlock(&mu_);

        if (dead) return (HRESULT)0x800700AAu; /* HRESULT_FROM_WIN32(ERROR_BUSY) */
        if (uFlags & 0x0020u /* SBSP_EXPLOREMODE */) return E_INVALIDARG;
        if ((opts & 0x00000001 /* EBO_NAVIGATEONCE */) && browsed) return E_FAIL;

        UINT nav_mode = uFlags & 0xF000u; /* SBSP_RELATIVE|SBSP_PARENT|SBSP_NAVIGATEBACK|SBSP_NAVIGATEFORWARD */
        std::vector<uint8_t> target_pidl;
        bool is_hist_nav = false;
        int new_hist_idx = cur_idx;

        if (nav_mode == 0x4000u /* SBSP_NAVIGATEBACK */) {
            if (!browsed) return E_FAIL;
            if (cur_idx <= 0) return S_OK;
            is_hist_nav = true;
            new_hist_idx = cur_idx - 1;
            pthread_mutex_lock(&mu_);
            if (new_hist_idx >= 0 && new_hist_idx < (int)history_.size()) {
                const auto &src = history_[new_hist_idx];
                if (!tt::try_vec_grow(target_pidl, src.size())) { pthread_mutex_unlock(&mu_); return E_OUTOFMEMORY; }
                target_pidl.assign(src.begin(), src.end());
            }
            pthread_mutex_unlock(&mu_);
        } else if (nav_mode == 0x8000u /* SBSP_NAVIGATEFORWARD */) {
            if (!browsed) return E_FAIL;
            if (cur_idx + 1 >= (int)hist_sz) return S_OK;
            is_hist_nav = true;
            new_hist_idx = cur_idx + 1;
            pthread_mutex_lock(&mu_);
            if (new_hist_idx >= 0 && new_hist_idx < (int)history_.size()) {
                const auto &src = history_[new_hist_idx];
                if (!tt::try_vec_grow(target_pidl, src.size())) { pthread_mutex_unlock(&mu_); return E_OUTOFMEMORY; }
                target_pidl.assign(src.begin(), src.end());
            }
            pthread_mutex_unlock(&mu_);
        } else if (nav_mode == 0x2000u /* SBSP_PARENT */) {
            if (!browsed) return E_FAIL;
            target_pidl = parent_pidl_bytes(cur_pidl);
        } else if (nav_mode == 0x1000u /* SBSP_RELATIVE */) {
            if (!browsed || !pidl) return E_FAIL;
            target_pidl = combine_pidl_bytes(cur_pidl, pidl);
            if (target_pidl.empty()) return E_FAIL;
        } else if (nav_mode != 0) {
            return E_FAIL;
        } else {
            /* SBSP_ABSOLUTE (0) */
            if (!pidl) {
                return browsed ? S_OK : E_INVALIDARG;
            }
            target_pidl = copy_pidl_bytes(pidl);
        }

        bool same_loc = browsed && !cur_pidl.empty() && pidl_bytes_equal(cur_pidl, target_pidl);
        std::vector<uint8_t>().swap(cur_pidl);
        size_t pidl_len = target_pidl.size();
        size_t alloc_len = pidl_len >= 2 ? pidl_len : 2;
        uint8_t *g_pidl = static_cast<uint8_t *>(tt_heap_alloc(alloc_len, true));
        if (!g_pidl) return E_OUTOFMEMORY;
        if (pidl_len > 0) memcpy(g_pidl, target_pidl.data(), pidl_len);
        std::vector<uint8_t>().swap(target_pidl);
        GuestBufPin g_pidl_pin(g_pidl);

        tt::Box<std::vector<ComBox *>> sinks;
        if (!sinks) return E_OUTOFMEMORY;
        *sinks = snap_sinks();
        tt::CallRefs refs;
        for (auto *b : *sinks) refs.hold(b, combox_unpin_cb);
        for (auto *b : *sinks) {
            if (b->ptr && guest_com_ok(b->ptr, 7)) {
                HRESULT phr;
                { tt::AppCall app; phr = static_cast<IExplorerBrowserEvents_p2 *>(b->ptr)->OnNavigationPending(g_pidl); }
                if (phr < 0) return (HRESULT)0x800704C7u; /* HRESULT_FROM_WIN32(ERROR_CANCELLED) */
            }
        }

        IShellView_p2 *new_sv = nullptr;
        IShellFolder_p2 *sf = nullptr;
        GuestRef sf_g, sv_g;
        if (!same_loc) {
            auto sgdf = lookup_api<HRESULT (WINAPI *)(void **), "shell32", "SHGetDesktopFolder">();
            if (!sgdf || sgdf((void **)&sf) < 0 || !sf) {
                for (auto *b : *sinks) if (b->ptr && guest_com_ok(b->ptr, 7)) { tt::AppCall app; static_cast<IExplorerBrowserEvents_p2 *>(b->ptr)->OnNavigationFailed(g_pidl); }
                return E_FAIL;
            }
            sf_g.reset(sf);
            if (pidl_len > 2) {
                auto sbo = lookup_api<HRESULT (WINAPI *)(void *, const void *, void *, const GUID *, void **), "shell32", "SHBindToObject">();
                IShellFolder_p2 *target_sf = nullptr;
                if (sbo && sbo(sf, g_pidl, nullptr, &IID_IShellFolder_p2, (void **)&target_sf) == S_OK && target_sf) {
                    sf = target_sf;
                    sf_g.reset(sf);
                }
            }
            HRESULT hr = create_view_for_folder(sf, &new_sv);
            if (new_sv) sv_g.reset(new_sv);
            if (hr < 0) {
                sf_g.reset(nullptr);
                for (auto *b : *sinks) if (b->ptr && guest_com_ok(b->ptr, 7)) { tt::AppCall app; static_cast<IExplorerBrowserEvents_p2 *>(b->ptr)->OnNavigationFailed(g_pidl); }
                return hr;
            }
        }

        std::vector<uint8_t> hist_entry;
        if (!is_hist_nav && !same_loc && pidl_len > 0) {
            if (!tt::try_vec_grow(hist_entry, pidl_len)) return E_OUTOFMEMORY;
            hist_entry.assign(g_pidl, g_pidl + pidl_len);
        }
        pthread_mutex_lock(&mu_);
        has_browsed_ = true;
        if (is_hist_nav) {
            hist_idx_ = new_hist_idx;
        } else if (!same_loc) {
            if (hist_idx_ + 1 < (int)history_.size()) history_.resize((size_t)(hist_idx_ + 1));
            if (tt::try_vec_grow(history_, history_.size() + 1u)) {
                history_.push_back(std::move(hist_entry));
                hist_idx_ = (int)history_.size() - 1;
            }
        }
        pthread_mutex_unlock(&mu_);

        if (new_sv) {
            for (auto *b : *sinks) if (b->ptr && guest_com_ok(b->ptr, 7)) { tt::AppCall app; static_cast<IExplorerBrowserEvents_p2 *>(b->ptr)->OnViewCreated(new_sv); }
            notify_site_on_browse(new_sv, sf);
            sv_g.reset(nullptr);
        }
        sf_g.reset(nullptr);
        for (auto *b : *sinks) if (b->ptr && guest_com_ok(b->ptr, 7)) { tt::AppCall app; static_cast<IExplorerBrowserEvents_p2 *>(b->ptr)->OnNavigationComplete(g_pidl); }
        return S_OK;
    }
    HRESULT WINAPI BrowseToObject(tt::IUnknown *punk, UINT uFlags) override
    {
        tt::SelfPin<tt::IUnknown> pin(this);
        if (!punk) return BrowseToIDList(nullptr, uFlags);
        if (!guest_com_ok(punk, 3)) return E_POINTER;
        static const GUID kIID_PF2 = { 0x1ac3d9f0, 0x175c, 0x11d1, { 0x95, 0xbe, 0x00, 0x60, 0x97, 0x97, 0xea, 0x4f } };
        IPersistFolder2_eb *pf2 = nullptr;
        if (guest_qi(punk, kIID_PF2, (void **)&pf2) == S_OK && pf2) {
            GuestRef pf2_g(pf2);
            void *pidl = nullptr;
            HRESULT ghr = E_FAIL;
            if (guest_com_ok(pf2, 6)) { tt::AppCall app; ghr = pf2->GetCurFolder(&pidl); }
            if (ghr == S_OK && pidl) {
                PidlGuard pidl_g(pidl);
                return BrowseToIDList(pidl, uFlags);
            }
        }
        BYTE desk[2] = { 0, 0 };
        return BrowseToIDList(desk, uFlags);
    }
    HRESULT WINAPI FillFromObject(tt::IUnknown *, int32_t) override { return S_OK; }
    HRESULT WINAPI RemoveAll() override { return S_OK; }
    HRESULT WINAPI GetCurrentView(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        pthread_mutex_lock(&mu_);
        ComBox *vb = view_;
        if (vb) vb->pin();
        pthread_mutex_unlock(&mu_);
        if (!vb) return E_FAIL;
        ComBoxPin vb_pin(vb);
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        return vb->ptr ? guest_qi(vb->ptr, id, ppv) : E_FAIL;
    }
};
TT_IMAGE_PROCS("explorerframe", wndproc_eb_host, (void *)ExplorerBrowserImpl::eb_host_wndproc)

struct IShellExtInit_p2 : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(const void *pidlFolder, tt::IUnknown *pdtobj, HANDLE hkeyProgID) = 0;
};

struct IContextMenu_p2 : tt::IUnknown {
    virtual HRESULT WINAPI QueryContextMenu(HANDLE hmenu, UINT indexMenu, UINT idCmdFirst, UINT idCmdLast, UINT uFlags) = 0;
    virtual HRESULT WINAPI InvokeCommand(const void *pici) = 0;
    virtual HRESULT WINAPI GetCommandString(UINT_PTR idCmd, UINT uType, UINT *pReserved, char *pszName, UINT cchMax) = 0;
};

struct IContextMenu2_p2 : IContextMenu_p2 {
    virtual HRESULT WINAPI HandleMenuMsg(UINT uMsg, WPARAM wParam, LPARAM lParam) = 0;
};

struct IContextMenu3_p2 : IContextMenu2_p2 {
    virtual HRESULT WINAPI HandleMenuMsg2(UINT uMsg, WPARAM wParam, LPARAM lParam, LRESULT *plResult) = 0;
};

class NewMenuImpl final : public IShellExtInit_p2 {
    struct CtxMenuTearOff final : public IContextMenu3_p2 {
        NewMenuImpl *owner_;
        explicit CtxMenuTearOff(NewMenuImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI QueryContextMenu(HANDLE hmenu, UINT indexMenu, UINT idCmdFirst, UINT idCmdLast, UINT uFlags) override
        {
            (void)uFlags;
            if (!hmenu) return E_INVALIDARG;
            if (idCmdLast < idCmdFirst || (idCmdLast - idCmdFirst) < 1u) return 0;
            pthread_mutex_lock(&owner_->mu_);
            bool is_fs = owner_->is_fs_;
            pthread_mutex_unlock(&owner_->mu_);
            if (!is_fs) return 0;
            auto cpm = lookup_api<HANDLE (WINAPI *)(), "user32", "CreatePopupMenu">();
            auto dm = lookup_api<BOOL (WINAPI *)(HANDLE), "user32", "DestroyMenu">();
            auto imi = lookup_api<BOOL (WINAPI *)(HANDLE, UINT, BOOL, const void *), "user32", "InsertMenuItemW">();
            if (!cpm || !imi) return 0;
            HANDLE sub = cpm();
            if (!sub) return E_FAIL;
            struct MIIW_ {
                UINT cbSize, fMask, fType, fState, wID;
                HANDLE hSubMenu, hbmpChecked, hbmpUnchecked;
                ULONG_PTR dwItemData;
                const WCHAR *dwTypeData;
                UINT cch;
                HANDLE hbmpItem;
            };
            MIIW_ fi = {};
            fi.cbSize = sizeof(fi);
            fi.fMask = 0x0002 /* MIIM_ID */ | 0x0040 /* MIIM_STRING */;
            fi.wID = idCmdFirst + 1;
            fi.dwTypeData = (const WCHAR *)u"&Folder";
            if (!imi(sub, 0, TRUE, &fi)) {
                if (dm) dm(sub);
                return E_FAIL;
            }
            MIIW_ top = {};
            top.cbSize = sizeof(top);
            top.fMask = 0x0002 /* MIIM_ID */ | 0x0004 /* MIIM_SUBMENU */ | 0x0040 /* MIIM_STRING */;
            top.wID = idCmdFirst;
            top.hSubMenu = sub;
            top.dwTypeData = (const WCHAR *)u"Ne&w";
            if (!imi(hmenu, indexMenu, TRUE, &top)) {
                if (dm) dm(sub);
                return E_FAIL;
            }
            UINT avail = idCmdLast >= idCmdFirst ? (idCmdLast - idCmdFirst + 1u) : 0u;
            return (HRESULT)(avail < 0x40u ? avail : 0x40u);
        }
        HRESULT WINAPI InvokeCommand(const void *pici) override
        {
            if (!pici || !tt_mem_readable(pici, sizeof(DWORD) * 4)) return E_INVALIDARG;
            return E_FAIL;
        }
        HRESULT WINAPI GetCommandString(UINT_PTR idCmd, UINT uType, UINT *, char *psz, UINT cch) override
        {
            if (idCmd > 1u) return E_INVALIDARG;
            if (uType == 2u /* GCS_VALIDATEA */ || uType == 6u /* GCS_VALIDATEW */) return S_OK;
            if (!psz || cch == 0) return E_INVALIDARG;
            const bool is_w = (uType & 4u /* GCS_UNICODE */) != 0;
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)cch, is_w ? sizeof(WCHAR) : sizeof(char), &bytes) || !tt_mem_writable(psz, bytes))
                return E_POINTER;
            const bool is_help = (uType == 1u /* GCS_HELPTEXTA */ || uType == 5u /* GCS_HELPTEXTW */);
            const char *txt = is_help ? (idCmd == 0 ? "Creates a new item." : "Creates a new empty folder.")
                                      : (idCmd == 0 ? "new" : "newfolder");
            size_t len = strlen(txt);
            size_t copy = len < (size_t)(cch - 1u) ? len : (size_t)(cch - 1u);
            if (is_w) {
                WCHAR *wp = reinterpret_cast<WCHAR *>(psz);
                for (size_t i = 0; i < copy; i++) wp[i] = (WCHAR)(unsigned char)txt[i];
                wp[copy] = 0;
            } else {
                memcpy(psz, txt, copy);
                psz[copy] = 0;
            }
            return S_OK;
        }
        HRESULT WINAPI HandleMenuMsg(UINT, WPARAM, LPARAM) override { return S_OK; }
        HRESULT WINAPI HandleMenuMsg2(UINT, WPARAM, LPARAM, LRESULT *pl) override
        {
            if (pl && tt_probe_write_obj(pl)) *pl = 0;
            return S_OK;
        }
    };
    struct SiteTearOff final : public IObjectWithSite_p2 {
        NewMenuImpl *owner_;
        explicit SiteTearOff(NewMenuImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI SetSite(tt::IUnknown *pSite) override
        {
            return replace_com_box(owner_, &owner_->mu_, &owner_->site_, pSite, 3);
        }
        HRESULT WINAPI GetSite(const GUID &riid, void **ppvSite) override
        {
            if (!tt_probe_out_ptr(ppvSite)) return E_POINTER;
            GUID id;
            if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
            pthread_mutex_lock(&owner_->mu_);
            ComBox *b = owner_->site_;
            if (b) b->pin();
            pthread_mutex_unlock(&owner_->mu_);
            if (!b) return E_FAIL;
            ComBoxPin pin(b);
            return b->ptr ? guest_qi(b->ptr, id, ppvSite) : E_FAIL;
        }
    };

    struct PersistTearOff final : public IPersist_ {
        NewMenuImpl *owner_;
        explicit PersistTearOff(NewMenuImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetClassID(GUID *pClassID) override
        {
            if (!tt_probe_write_obj(pClassID)) return E_POINTER;
            *pClassID = CLSID_NewMenu_;
            return S_OK;
        }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    CtxMenuTearOff cm_{ this };
    SiteTearOff site_if_{ this };
    PersistTearOff persist_if_{ this };
    ComBox *site_ = nullptr;
    bool is_fs_ = false;
    std::u16string path_;
    ~NewMenuImpl()
    {
        pthread_mutex_destroy(&mu_);
    }
    static void destroy(void *p)
    {
        auto *self = static_cast<NewMenuImpl *>(p);
        ComBox *sb = self->site_;
        self->site_ = nullptr;
        delete self;
        if (sb && !tt_unwind_ending) sb->unpin();
    }
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IShellExtInit_p2) {
            return p2_addref_poke(ppv, static_cast<IShellExtInit_p2 *>(this), this);
        }
        if (id == IID_IContextMenu_p2 || id == IID_IContextMenu2_p2 || id == IID_IContextMenu3_p2) {
            return p2_addref_poke(ppv, static_cast<IContextMenu3_p2 *>(&cm_), this);
        }
        if (id == IID_IObjectWithSite_p2) {
            return p2_addref_poke(ppv, static_cast<IObjectWithSite_p2 *>(&site_if_), this);
        }
        if (id == IID_IPersist_) {
            return p2_addref_poke(ppv, static_cast<IPersist_ *>(&persist_if_), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DESTROY_THIS(); return (ULONG)r; }
    HRESULT WINAPI Initialize(const void *pidlFolder, tt::IUnknown *, HANDLE) override
    {
        if (!pidlFolder) return E_INVALIDARG;
        std::u16string path;
        bool ok = pidl_to_path_u16(pidlFolder, path);
        pthread_mutex_lock(&mu_);
        is_fs_ = ok;
        path_ = ok ? std::move(path) : std::u16string();
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
};

/* ---- 8.5 FileOperation (IFileOperation — REAL file copy/move/delete/rename/new queue!) ---- */

struct IFileOperation_ : tt::IUnknown {
    virtual HRESULT WINAPI Advise(tt::IUnknown *pfops, DWORD *pdwCookie) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD dwCookie) = 0;
    virtual HRESULT WINAPI SetOperationFlags(DWORD dwOperationFlags) = 0;
    virtual HRESULT WINAPI SetProgressMessage(const WCHAR *pszMessage) = 0;
    virtual HRESULT WINAPI SetProgressDialog(tt::IUnknown *popd) = 0;
    virtual HRESULT WINAPI SetProperties(tt::IUnknown *pproparray) = 0;
    virtual HRESULT WINAPI SetOwnerWindow(HWND hwndOwner) = 0;
    virtual HRESULT WINAPI ApplyPropertiesToItem(IShellItem_ *psiItem) = 0;
    virtual HRESULT WINAPI ApplyPropertiesToItems(tt::IUnknown *punkItems) = 0;
    virtual HRESULT WINAPI RenameItem(IShellItem_ *psiItem, const WCHAR *pszNewName, tt::IUnknown *pfopsItem) = 0;
    virtual HRESULT WINAPI RenameItems(tt::IUnknown *pUnkItems, const WCHAR *pszNewName) = 0;
    virtual HRESULT WINAPI MoveItem(IShellItem_ *psiItem, IShellItem_ *psiDestinationFolder, const WCHAR *pszNewName, tt::IUnknown *pfopsItem) = 0;
    virtual HRESULT WINAPI MoveItems(tt::IUnknown *punkItems, IShellItem_ *psiDestinationFolder) = 0;
    virtual HRESULT WINAPI CopyItem(IShellItem_ *psiItem, IShellItem_ *psiDestinationFolder, const WCHAR *pszCopyName, tt::IUnknown *pfopsItem) = 0;
    virtual HRESULT WINAPI CopyItems(tt::IUnknown *punkItems, IShellItem_ *psiDestinationFolder) = 0;
    virtual HRESULT WINAPI DeleteItem(IShellItem_ *psiItem, tt::IUnknown *pfopsItem) = 0;
    virtual HRESULT WINAPI DeleteItems(tt::IUnknown *punkItems) = 0;
    virtual HRESULT WINAPI NewItem(IShellItem_ *psiDestinationFolder, DWORD dwFileAttributes, const WCHAR *pszName, const WCHAR *pszTemplateName, tt::IUnknown *pfopsItem) = 0;
    virtual HRESULT WINAPI PerformOperations() = 0;
    virtual HRESULT WINAPI GetAnyOperationsAborted(BOOL *pfAnyOperationsAborted) = 0;
};

struct IFileOperationProgressSink_ : tt::IUnknown {
    virtual HRESULT WINAPI StartOperations() = 0;
    virtual HRESULT WINAPI FinishOperations(HRESULT hrResult) = 0;
    virtual HRESULT WINAPI PreRenameItem(DWORD dwFlags, IShellItem_ *psiItem, const WCHAR *pszNewName) = 0;
    virtual HRESULT WINAPI PostRenameItem(DWORD dwFlags, IShellItem_ *psiItem, const WCHAR *pszNewName, HRESULT hrRename, IShellItem_ *psiNewlyCreated) = 0;
    virtual HRESULT WINAPI PreMoveItem(DWORD dwFlags, IShellItem_ *psiItem, IShellItem_ *psiDestinationFolder, const WCHAR *pszNewName) = 0;
    virtual HRESULT WINAPI PostMoveItem(DWORD dwFlags, IShellItem_ *psiItem, IShellItem_ *psiDestinationFolder, const WCHAR *pszNewName, HRESULT hrMove, IShellItem_ *psiNewlyCreated) = 0;
    virtual HRESULT WINAPI PreCopyItem(DWORD dwFlags, IShellItem_ *psiItem, IShellItem_ *psiDestinationFolder, const WCHAR *pszNewName) = 0;
    virtual HRESULT WINAPI PostCopyItem(DWORD dwFlags, IShellItem_ *psiItem, IShellItem_ *psiDestinationFolder, const WCHAR *pszNewName, HRESULT hrCopy, IShellItem_ *psiNewlyCreated) = 0;
    virtual HRESULT WINAPI PreDeleteItem(DWORD dwFlags, IShellItem_ *psiItem) = 0;
    virtual HRESULT WINAPI PostDeleteItem(DWORD dwFlags, IShellItem_ *psiItem, HRESULT hrDelete, IShellItem_ *psiNewlyCreated) = 0;
    virtual HRESULT WINAPI PreNewItem(DWORD dwFlags, IShellItem_ *psiDestinationFolder, const WCHAR *pszNewName) = 0;
    virtual HRESULT WINAPI PostNewItem(DWORD dwFlags, IShellItem_ *psiDestinationFolder, const WCHAR *pszNewName, const WCHAR *pszTemplateName, DWORD dwFileAttributes, HRESULT hrNew, IShellItem_ *psiNewItem) = 0;
    virtual HRESULT WINAPI UpdateProgress(UINT iWorkTotal, UINT iWorkSoFar) = 0;
    virtual HRESULT WINAPI ResetTimer() = 0;
    virtual HRESULT WINAPI PauseTimer() = 0;
    virtual HRESULT WINAPI ResumeTimer() = 0;
};

class FileOperationImpl final : public IFileOperation_ {
    enum OpKind { OP_COPY, OP_MOVE, OP_DELETE, OP_RENAME, OP_NEW };
    struct QueuedOp {
        OpKind kind;
        std::u16string src_path;
        std::u16string dst_path;
        IShellItem_ *dst_folder = nullptr;
        std::u16string name;
        DWORD attrs = 0;
        IFileOperationProgressSink_ *sink = nullptr;
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    DWORD flags_ = 0;
    HWND owner_ = nullptr;
    BOOL aborted_ = FALSE;
    std::u16string progress_msg_;
    ComBox *progress_dlg_ = nullptr;
    tt::IUnknown *props_ = nullptr;
    DWORD next_cookie_ = 1;
    std::map<DWORD, ComBox *> sinks_;
    std::vector<QueuedOp> queue_;
    std::vector<IShellItem_ *> cached_dsts_;

    static HRESULT last_err_hr()
    {
        DWORD e = tt_get_last_error();
        return e ? hresult_from_win32_err(e) : E_FAIL;
    }

    static bool extract_item_path(IShellItem_ *item, std::u16string &out)
    {
        out.clear();
        if (!guest_com_ok(item, 6)) return false;
        WCHAR *p = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = item->GetDisplayName(0x80058000u /* SIGDN_FILESYSPATH */, &p); }
        if (hr != S_OK || !p) return false;
        bool ok = tt_read_guest_wstr(p, out) && !out.empty();
        tt_CoTaskMemFree(p);
        while (ok && out.size() > 3 && (out.back() == u'\\' || out.back() == u'/')) out.pop_back();
        return ok;
    }

    static IShellItem_ *make_item_for_path(const std::u16string &path)
    {
        if (path.empty()) return nullptr;
        auto fn = lookup_api<HRESULT (WINAPI *)(const WCHAR *, void *, const GUID *, void **), "shell32", "SHCreateItemFromParsingName">();
        IShellItem_ *si = nullptr;
        if (fn && fn((const WCHAR *)path.c_str(), nullptr, &IID_IShellItem_, (void **)&si) == S_OK && si)
            return si;
        /* Fallback for nonexistent paths: create ShellItem via PIDL (ILCreateFromPath/SHSimpleIDListFromPath) */
        auto simp = lookup_api<void *(WINAPI *)(const WCHAR *), "shell32", "SHSimpleIDListFromPath">();
        auto from_il = lookup_api<HRESULT (WINAPI *)(const void *, const GUID *, void **), "shell32", "SHCreateItemFromIDList">();
        auto ilfree = lookup_api<void (WINAPI *)(void *), "shell32", "ILFree">();
        if (simp && from_il) {
            void *pidl = simp((const WCHAR *)path.c_str());
            if (pidl) {
                if (from_il(pidl, &IID_IShellItem_, (void **)&si) != S_OK) si = nullptr;
                if (ilfree) ilfree(pidl);
            }
        }
        return si;
    }

    static IFileOperationProgressSink_ *qi_sink(tt::IUnknown *u)
    {
        if (!guest_com_ok(u, 3)) return nullptr;
        static const GUID kIID_FOPS = { 0x04B0F1A7, 0x9490, 0x44BC, { 0x96, 0xE1, 0x42, 0x96, 0xA3, 0x12, 0x52, 0xE2 } };
        IFileOperationProgressSink_ *s = nullptr;
        if (guest_qi(u, kIID_FOPS, (void **)&s) == S_OK && s) {
            if (guest_com_ok(s, 17)) return s;
            guest_release(s);
            return nullptr;
        }
        if (!guest_com_ok(u, 17)) return nullptr;
        guest_addref(u);
        return static_cast<IFileOperationProgressSink_ *>(u);
    }

    static std::u16string path_leaf(const std::u16string &p)
    {
        size_t pos = p.find_last_of(u"\\/");
        return pos == std::u16string::npos ? p : p.substr(pos + 1);
    }

    static std::u16string path_parent(const std::u16string &p)
    {
        size_t pos = p.find_last_of(u"\\/");
        return pos == std::u16string::npos ? std::u16string() : p.substr(0, pos);
    }

    static std::u16string path_join(const std::u16string &dir, const std::u16string &leaf)
    {
        if (dir.empty()) return leaf;
        if (dir.back() == u'\\' || dir.back() == u'/') return dir + leaf;
        return dir + u"\\" + leaf;
    }

    static bool is_valid_leaf_name(const std::u16string &n)
    {
        if (n.empty() || n == u"." || n == u"..") return false;
        for (char16_t c : n) {
            if (c < 0x20 || c == u'\\' || c == u'/' || c == u':' || c == u'*' ||
                c == u'?' || c == u'"' || c == u'<' || c == u'>' || c == u'|')
                return false;
        }
        return true;
    }

    HRESULT collect_items(tt::IUnknown *punkItems, std::vector<IShellItem_ *> &out)
    {
        if (!punkItems) return E_INVALIDARG;
        if (!guest_com_ok(punkItems, 3)) return E_POINTER;
        IShellItemArray_ *sia = nullptr;
        if (guest_qi(punkItems, IID_IShellItemArray_, (void **)&sia) == S_OK && sia) {
            tt::CallRefs refs;
            {
                GuestRef sia_g(sia);
                if (guest_com_ok(sia, 9)) {
                    DWORD cnt = 0;
                    HRESULT hr;
                    { tt::AppCall app; hr = sia->GetCount(&cnt); }
                    if (hr == S_OK) {
                        for (DWORD i = 0; i < cnt; i++) {
                            IShellItem_ *it = nullptr;
                            HRESULT ihr;
                            { tt::AppCall app; ihr = sia->GetItemAt(i, &it); }
                            if (ihr == S_OK && it) {
                                if (!tt::try_vec_grow(out, out.size() + 1u)) {
                                    guest_release(it);
                                    return E_OUTOFMEMORY;
                                }
                                refs.hold(it, guest_release_cb);
                                out.push_back(it);
                            }
                        }
                    }
                }
            }
            for (auto *it : out) refs.give(it);
            return S_OK;
        }
        IObjectArray_ *oa = nullptr;
        if (guest_qi(punkItems, IID_IObjectArray_, (void **)&oa) == S_OK && oa) {
            tt::CallRefs refs;
            {
                GuestRef oa_g(oa);
                if (guest_com_ok(oa, 5)) {
                    UINT cnt = 0;
                    HRESULT hr;
                    { tt::AppCall app; hr = oa->GetCount(&cnt); }
                    if (hr == S_OK) {
                        for (UINT i = 0; i < cnt; i++) {
                            IShellItem_ *it = nullptr;
                            HRESULT ihr;
                            { GUID g_si = IID_IShellItem_; tt::AppCall app; ihr = oa->GetAt(i, g_si, (void **)&it); }
                            if (ihr == S_OK && it) {
                                if (!tt::try_vec_grow(out, out.size() + 1u)) {
                                    guest_release(it);
                                    return E_OUTOFMEMORY;
                                }
                                refs.hold(it, guest_release_cb);
                                out.push_back(it);
                            }
                        }
                    }
                }
            }
            for (auto *it : out) refs.give(it);
            return S_OK;
        }
        IShellItem_ *single = nullptr;
        if (guest_qi(punkItems, IID_IShellItem_, (void **)&single) == S_OK && single) {
            out.push_back(single);
            return S_OK;
        }
        return E_INVALIDARG;
    }

    void release_ops(std::vector<QueuedOp> &ops)
    {
        for (auto &op : ops) {
            if (op.dst_folder) guest_release(op.dst_folder);
            if (op.sink) guest_release(op.sink);
        }
        ops.clear();
    }

    ~FileOperationImpl()
    {
        pthread_mutex_destroy(&mu_);
    }

public:
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<FileOperationImpl *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        while (!self->queue_.empty()) {
            QueuedOp &op = self->queue_.back();
            if (auto *df = op.dst_folder) {
                op.dst_folder = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                guest_release(df);
            }
            if (auto *sk = op.sink) {
                op.sink = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                guest_release(sk);
            }
            self->queue_.pop_back();
        }
        while (!self->cached_dsts_.empty()) {
            auto *d = self->cached_dsts_.back();
            self->cached_dsts_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (d) guest_release(d);
        }
        if (auto *dlg = self->progress_dlg_) {
            self->progress_dlg_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            dlg->unpin();
        }
        if (auto *pr = self->props_) {
            self->props_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            guest_release(pr);
        }
        while (!self->sinks_.empty()) {
            auto it = self->sinks_.begin();
            auto *box = it->second;
            self->sinks_.erase(it);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (box) box->unpin();
        }
        retry.end();
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IFileOperation_) {
            return p2_addref_poke(ppv, static_cast<IFileOperation_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DESTROY_THIS(); return (ULONG)r; }

    HRESULT WINAPI Advise(tt::IUnknown *pfops, DWORD *pdwCookie) override
    {
        if (!tt_probe_write_obj(pdwCookie)) return E_POINTER;
        *pdwCookie = 0;
        if (!pfops) return E_INVALIDARG;
        if (!guest_com_ok(pfops, 3)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        IFileOperationProgressSink_ *s = qi_sink(pfops);
        if (!s) return E_NOINTERFACE;
        ComBox *box = new (std::nothrow) ComBox(s);
        if (!box) { guest_release(s); return E_OUTOFMEMORY; }
        pthread_mutex_lock(&mu_);
        if (!tt::try_alloc_probe(sizeof(decltype(sinks_)::value_type) + sizeof(void *) * 4u + 64u)) {
            pthread_mutex_unlock(&mu_);
            box->unpin();
            return E_OUTOFMEMORY;
        }
        DWORD c = next_cookie_++;
        sinks_[c] = box;
        pthread_mutex_unlock(&mu_);
        if (!p2_poke(pdwCookie, c)) { Unadvise(c); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI Unadvise(DWORD dwCookie) override
    {
        ComBox *old = nullptr;
        pthread_mutex_lock(&mu_);
        auto it = sinks_.find(dwCookie);
        if (it != sinks_.end()) {
            old = it->second;
            sinks_.erase(it);
        }
        pthread_mutex_unlock(&mu_);
        if (old) old->unpin();
        return S_OK;
    }
    HRESULT WINAPI SetOperationFlags(DWORD f) override { pthread_mutex_lock(&mu_); flags_ = f; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI SetProgressMessage(const WCHAR *msg) override
    {
        std::u16string s;
        if (msg && !tt_read_guest_wstr(msg, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); progress_msg_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetProgressDialog(tt::IUnknown *popd) override
    {
        return replace_com_box(this, &mu_, &progress_dlg_, popd, 3);
    }
    HRESULT WINAPI SetProperties(tt::IUnknown *p) override
    {
        return replace_com_slot(this, &mu_, &props_, p, 3);
    }
    HRESULT WINAPI SetOwnerWindow(HWND h) override { pthread_mutex_lock(&mu_); owner_ = h; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI ApplyPropertiesToItem(IShellItem_ *it) override { return it ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI ApplyPropertiesToItems(tt::IUnknown *it) override { return it ? S_OK : E_INVALIDARG; }

    HRESULT WINAPI RenameItem(IShellItem_ *psiItem, const WCHAR *pszNewName, tt::IUnknown *pfopsItem) override
    {
        if (!psiItem) return E_INVALIDARG;
        if (pfopsItem && !guest_com_ok(pfopsItem, 3)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        std::u16string sp, nm;
        if (!extract_item_path(psiItem, sp)) return E_INVALIDARG;
        if (!tt_read_guest_wstr(pszNewName, nm) || !is_valid_leaf_name(nm)) return E_INVALIDARG;
        IFileOperationProgressSink_ *s = qi_sink(pfopsItem);
        if (pfopsItem && !s) return E_NOINTERFACE;
        GuestRef s_g(s);
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(queue_, queue_.size() + 1u)) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        queue_.push_back({ OP_RENAME, std::move(sp), {}, nullptr, std::move(nm), 0, s });
        pthread_mutex_unlock(&mu_);
        s_g.release();
        return S_OK;
    }
    HRESULT WINAPI RenameItems(tt::IUnknown *pUnkItems, const WCHAR *pszNewName) override
    {
        std::u16string nm;
        if (!tt_read_guest_wstr(pszNewName, nm) || !is_valid_leaf_name(nm)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        std::vector<IShellItem_ *> items;
        HRESULT hr = collect_items(pUnkItems, items);
        if (hr < 0) return hr;
        tt::CallRefs refs;
        for (auto *it : items) refs.hold(it, guest_release_cb);
        std::vector<QueuedOp> pending;
        if (!tt::try_vec_grow(pending, items.size())) return E_OUTOFMEMORY;
        for (auto *it : items) {
            std::u16string sp;
            if (extract_item_path(it, sp)) pending.push_back({ OP_RENAME, std::move(sp), {}, nullptr, nm, 0, nullptr });
        }
        pthread_mutex_lock(&mu_);
        size_t need = 0;
        if (!tt::checked_add(queue_.size(), pending.size(), &need) || !tt::try_vec_grow(queue_, need)) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        for (auto &op : pending) queue_.push_back(std::move(op));
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI MoveItem(IShellItem_ *psiItem, IShellItem_ *psiDest, const WCHAR *pszNewName, tt::IUnknown *pfopsItem) override
    {
        if (!psiItem || !psiDest) return E_INVALIDARG;
        if (pfopsItem && !guest_com_ok(pfopsItem, 3)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        std::u16string sp, dp, nm;
        if (!extract_item_path(psiItem, sp) || !extract_item_path(psiDest, dp)) return E_INVALIDARG;
        if (pszNewName) {
            if (!tt_read_guest_wstr(pszNewName, nm) || !is_valid_leaf_name(nm)) return E_INVALIDARG;
        }
        IFileOperationProgressSink_ *s = qi_sink(pfopsItem);
        if (pfopsItem && !s) return E_NOINTERFACE;
        GuestRef s_g(s);
        guest_addref(psiDest);
        GuestRef dst_g(psiDest);
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(queue_, queue_.size() + 1u)) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        queue_.push_back({ OP_MOVE, std::move(sp), std::move(dp), psiDest, std::move(nm), 0, s });
        pthread_mutex_unlock(&mu_);
        dst_g.release();
        s_g.release();
        return S_OK;
    }
    HRESULT WINAPI MoveItems(tt::IUnknown *punkItems, IShellItem_ *psiDest) override
    {
        if (!psiDest) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        std::u16string dp;
        if (!extract_item_path(psiDest, dp)) return E_INVALIDARG;
        std::vector<IShellItem_ *> items;
        HRESULT hr = collect_items(punkItems, items);
        if (hr < 0) return hr;
        tt::CallRefs refs;
        for (auto *it : items) refs.hold(it, guest_release_cb);
        std::vector<QueuedOp> pending;
        if (!tt::try_vec_grow(pending, items.size())) return E_OUTOFMEMORY;
        for (auto *it : items) {
            std::u16string sp;
            if (extract_item_path(it, sp)) {
                guest_addref(psiDest);
                refs.hold(psiDest, guest_release_cb);
                pending.push_back({ OP_MOVE, std::move(sp), dp, psiDest, {}, 0, nullptr });
            }
        }
        pthread_mutex_lock(&mu_);
        size_t need = 0;
        if (!tt::checked_add(queue_.size(), pending.size(), &need) || !tt::try_vec_grow(queue_, need)) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        for (auto &op : pending) queue_.push_back(std::move(op));
        pthread_mutex_unlock(&mu_);
        for (size_t i = 0; i < pending.size(); i++) refs.give(psiDest);
        return S_OK;
    }
    HRESULT WINAPI CopyItem(IShellItem_ *psiItem, IShellItem_ *psiDest, const WCHAR *pszCopyName, tt::IUnknown *pfopsItem) override
    {
        if (!psiItem || !psiDest) return E_INVALIDARG;
        if (pfopsItem && !guest_com_ok(pfopsItem, 3)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        std::u16string sp, dp, nm;
        if (!extract_item_path(psiItem, sp) || !extract_item_path(psiDest, dp)) return E_INVALIDARG;
        if (pszCopyName) {
            if (!tt_read_guest_wstr(pszCopyName, nm) || !is_valid_leaf_name(nm)) return E_INVALIDARG;
        }
        IFileOperationProgressSink_ *s = qi_sink(pfopsItem);
        if (pfopsItem && !s) return E_NOINTERFACE;
        GuestRef s_g(s);
        guest_addref(psiDest);
        GuestRef dst_g(psiDest);
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(queue_, queue_.size() + 1u)) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        queue_.push_back({ OP_COPY, std::move(sp), std::move(dp), psiDest, std::move(nm), 0, s });
        pthread_mutex_unlock(&mu_);
        dst_g.release();
        s_g.release();
        return S_OK;
    }
    HRESULT WINAPI CopyItems(tt::IUnknown *punkItems, IShellItem_ *psiDest) override
    {
        if (!psiDest) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        std::u16string dp;
        if (!extract_item_path(psiDest, dp)) return E_INVALIDARG;
        std::vector<IShellItem_ *> items;
        HRESULT hr = collect_items(punkItems, items);
        if (hr < 0) return hr;
        tt::CallRefs refs;
        for (auto *it : items) refs.hold(it, guest_release_cb);
        std::vector<QueuedOp> pending;
        if (!tt::try_vec_grow(pending, items.size())) return E_OUTOFMEMORY;
        for (auto *it : items) {
            std::u16string sp;
            if (extract_item_path(it, sp)) {
                guest_addref(psiDest);
                refs.hold(psiDest, guest_release_cb);
                pending.push_back({ OP_COPY, std::move(sp), dp, psiDest, {}, 0, nullptr });
            }
        }
        pthread_mutex_lock(&mu_);
        size_t need = 0;
        if (!tt::checked_add(queue_.size(), pending.size(), &need) || !tt::try_vec_grow(queue_, need)) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        for (auto &op : pending) queue_.push_back(std::move(op));
        pthread_mutex_unlock(&mu_);
        for (size_t i = 0; i < pending.size(); i++) refs.give(psiDest);
        return S_OK;
    }
    HRESULT WINAPI DeleteItem(IShellItem_ *psiItem, tt::IUnknown *pfopsItem) override
    {
        if (!psiItem) return E_INVALIDARG;
        if (pfopsItem && !guest_com_ok(pfopsItem, 3)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        std::u16string sp;
        if (!extract_item_path(psiItem, sp)) return E_INVALIDARG;
        IFileOperationProgressSink_ *s = qi_sink(pfopsItem);
        if (pfopsItem && !s) return E_NOINTERFACE;
        GuestRef s_g(s);
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(queue_, queue_.size() + 1u)) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        queue_.push_back({ OP_DELETE, std::move(sp), {}, nullptr, {}, 0, s });
        pthread_mutex_unlock(&mu_);
        s_g.release();
        return S_OK;
    }
    HRESULT WINAPI DeleteItems(tt::IUnknown *punkItems) override
    {
        tt::SelfPin<tt::IUnknown> self_pin(this);
        std::vector<IShellItem_ *> items;
        HRESULT hr = collect_items(punkItems, items);
        if (hr < 0) return hr;
        tt::CallRefs refs;
        for (auto *it : items) refs.hold(it, guest_release_cb);
        std::vector<QueuedOp> pending;
        if (!tt::try_vec_grow(pending, items.size())) return E_OUTOFMEMORY;
        for (auto *it : items) {
            std::u16string sp;
            if (extract_item_path(it, sp)) pending.push_back({ OP_DELETE, std::move(sp), {}, nullptr, {}, 0, nullptr });
        }
        pthread_mutex_lock(&mu_);
        size_t need = 0;
        if (!tt::checked_add(queue_.size(), pending.size(), &need) || !tt::try_vec_grow(queue_, need)) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        for (auto &op : pending) queue_.push_back(std::move(op));
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI NewItem(IShellItem_ *psiDest, DWORD dwFileAttributes, const WCHAR *pszName, const WCHAR *, tt::IUnknown *pfopsItem) override
    {
        if (!psiDest) return E_INVALIDARG;
        if (pfopsItem && !guest_com_ok(pfopsItem, 3)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        std::u16string dp, nm;
        if (!extract_item_path(psiDest, dp)) return E_INVALIDARG;
        if (!tt_read_guest_wstr(pszName, nm) || !is_valid_leaf_name(nm)) return E_INVALIDARG;
        IFileOperationProgressSink_ *s = qi_sink(pfopsItem);
        if (pfopsItem && !s) return E_NOINTERFACE;
        GuestRef s_g(s);
        guest_addref(psiDest);
        GuestRef dst_g(psiDest);
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(queue_, queue_.size() + 1u)) {
            pthread_mutex_unlock(&mu_);
            return E_OUTOFMEMORY;
        }
        queue_.push_back({ OP_NEW, {}, std::move(dp), psiDest, std::move(nm), dwFileAttributes, s });
        pthread_mutex_unlock(&mu_);
        dst_g.release();
        s_g.release();
        return S_OK;
    }
    HRESULT WINAPI PerformOperations() override
    {
        tt::SelfPin<tt::IUnknown> self_pin(this);
        struct PerformState {
            std::vector<QueuedOp> ops;
            std::vector<ComBox *> global_sink_boxes;
            std::vector<IFileOperationProgressSink_ *> global_sinks;
        };
        tt::CallRefs refs;
        auto *pst = new (std::nothrow) PerformState();
        if (!pst) return E_OUTOFMEMORY;
        refs.hold(pst, [](void *p) { delete static_cast<PerformState *>(p); });
        DWORD op_flags = 0;
        HWND owner = nullptr;
        ComBox *pd_box = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            if (queue_.empty()) return (HRESULT)0x8000FFFFu; /* E_UNEXPECTED */
            if (!tt::try_vec_grow(pst->global_sink_boxes, sinks_.size()) ||
                !tt::try_vec_grow(pst->global_sinks, sinks_.size()))
                return E_OUTOFMEMORY;
            pst->ops.swap(queue_);
            op_flags = flags_;
            owner = owner_;
            if (progress_dlg_) { pd_box = progress_dlg_; pd_box->pin(); }
            for (auto &kv : sinks_) {
                if (kv.second) { kv.second->pin(); pst->global_sink_boxes.push_back(kv.second); }
            }
        }
        for (auto &op : pst->ops) {
            if (op.dst_folder) refs.hold(op.dst_folder, guest_release_cb);
            if (op.sink) refs.hold(op.sink, guest_release_cb);
        }
        for (auto *b : pst->global_sink_boxes) refs.hold(b, combox_unpin_cb);
        IOperationsProgressDialog *opd = nullptr;
        GuestRef opd_g;
        if (pd_box) {
            ComBoxPin pd_pin(pd_box);
            if (pd_box->ptr && guest_qi(pd_box->ptr, IID_IOperationsProgressDialog, (void **)&opd) == S_OK && opd)
                opd_g.reset(opd);
            else
                opd = nullptr;
        }
        if (opd && !guest_com_ok(opd, 8)) { opd_g.reset(nullptr); opd = nullptr; }
        if (opd) {
            tt::AppCall app;
            opd->StartProgressDialog(owner, 0);
            opd->UpdateProgress(0, (ULONGLONG)pst->ops.size(), 0, 0, 0, (ULONGLONG)pst->ops.size());
        }
        for (auto *b : pst->global_sink_boxes) {
            if (b->ptr && guest_com_ok(b->ptr, 17)) pst->global_sinks.push_back(static_cast<IFileOperationProgressSink_ *>(b->ptr));
        }

        static constexpr DWORD kDefaultTsf = 0x200u | 0x20u | 0x10u | 0x2u; /* TSF_COPY_LOCALIZED_NAME|COPY_WRITE_TIME|COPY_CREATION_TIME|OVERWRITE_EXIST */
        static constexpr DWORD kMergeTsf   = 0x20u | 0x10u | 0x2u;
        static constexpr HRESULT kCopyEngineNotHandled = (HRESULT)0x00270003u;
        static constexpr HRESULT kCopyEngineDontProcessChildren = (HRESULT)0x00270008u;
        static constexpr HRESULT kCopyEngineFldIsFileDest = (HRESULT)0x8027000Bu;

#if defined(__i386__)
#pragma pack(push, 1)
#endif
        struct SHFILEOPSTRUCTW_ {
            HWND hwnd;
            UINT wFunc;
            const WCHAR *pFrom;
            const WCHAR *pTo;
            WORD fFlags;
            BOOL fAnyOperationsAborted;
            void *hNameMappings;
            const WCHAR *lpszProgressTitle;
        };
#if defined(__i386__)
#pragma pack(pop)
        static_assert(sizeof(SHFILEOPSTRUCTW_) == 30 && offsetof(SHFILEOPSTRUCTW_, fAnyOperationsAborted) == 18);
#else
        static_assert(sizeof(SHFILEOPSTRUCTW_) == 56 && offsetof(SHFILEOPSTRUCTW_, fAnyOperationsAborted) == 36);
#endif
        auto fn_gfa  = lookup_api<DWORD (WINAPI *)(const WCHAR *), "kernel32", "GetFileAttributesW">();
        auto fn_mkd  = lookup_api<BOOL (WINAPI *)(const WCHAR *, void *), "kernel32", "CreateDirectoryW">();
        auto fn_rmd  = lookup_api<BOOL (WINAPI *)(const WCHAR *), "kernel32", "RemoveDirectoryW">();
        auto fn_cf   = lookup_api<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE), "kernel32", "CreateFileW">();
        auto fn_ch   = lookup_api<BOOL (WINAPI *)(HANDLE), "kernel32", "CloseHandle">();
        auto fn_fff  = lookup_api<HANDLE (WINAPI *)(const WCHAR *, void *), "kernel32", "FindFirstFileW">();
        auto fn_fnf  = lookup_api<BOOL (WINAPI *)(HANDLE, void *), "kernel32", "FindNextFileW">();
        auto fn_fc   = lookup_api<BOOL (WINAPI *)(HANDLE), "kernel32", "FindClose">();

        for (auto *s : pst->global_sinks) { tt::AppCall app; s->StartOperations(); }
        for (auto *s : pst->global_sinks) { tt::AppCall app; s->ResetTimer(); }

        BOOL any_aborted = FALSE;
        auto run_shfo = [&](UINT func, const std::u16string &src, const std::u16string *dst) -> HRESULT {
            auto has_wild = [](const std::u16string &p) {
                size_t off = (!p.compare(0, 4, u"\\\\?\\") || !p.compare(0, 4, u"//?/")) ? 4 : 0;
                return p.find_first_of(u"*?", off) != std::u16string::npos;
            };
            if (src.empty() || has_wild(src)) return E_INVALIDARG;
            if (dst && (dst->empty() || has_wild(*dst))) return E_INVALIDARG;
            std::u16string from = src;
            from.push_back(0);
            std::u16string to;
            if (dst) { to = *dst; to.push_back(0); }
            WORD fl = (WORD)((op_flags & 0xBFDFu) |
                             0x0004u /* FOF_SILENT */ | 0x0010u /* FOF_NOCONFIRMATION */ |
                             0x0200u /* FOF_NOCONFIRMMKDIR */ | 0x0400u /* FOF_NOERRORUI */);
            if (op_flags & 0x00080000u /* FOFX_RECYCLEONDELETE */) fl |= 0x0040u /* FOF_ALLOWUNDO */;
            if (func == 1u /* FO_MOVE */ || func == 2u /* FO_COPY */) fl |= 0x0001u /* FOF_MULTIDESTFILES */;
            SHFILEOPSTRUCTW_ s = {};
            s.hwnd = owner;
            s.wFunc = func;
            s.pFrom = reinterpret_cast<const WCHAR *>(from.c_str());
            s.pTo = dst ? reinterpret_cast<const WCHAR *>(to.c_str()) : nullptr;
            s.fFlags = fl;
            int r = tt_file_operation_skip(&s);   /* what may not be listed stays, the rest is done */
            if (s.fAnyOperationsAborted) any_aborted = TRUE;
            if (r == 0) return S_OK;
            if (r == 0x74 /* DE_ROOTDIR */ || r == 0x78 /* DE_ACCESSDENIEDSRC */ || r == 5 /* ERROR_ACCESS_DENIED */) return E_ACCESSDENIED_;
            if (r == 0x7C /* DE_INVALIDFILES */ || r == 2 /* ERROR_FILE_NOT_FOUND */) return HRESULT_ERROR_FILE_NOT_FOUND_;
            return hresult_from_win32_err((DWORD)r);
        };

        auto notify_pre_move = [&](DWORD tsf, IShellItem_ *src_it, IShellItem_ *dst_it, const WCHAR *new_name, IFileOperationProgressSink_ *item_sink) {
            for (auto *s : pst->global_sinks) { tt::AppCall app; s->PreMoveItem(tsf, src_it, dst_it, new_name); }
            if (item_sink && guest_com_ok(item_sink, 9)) { tt::AppCall app; item_sink->PreMoveItem(tsf, src_it, dst_it, new_name); }
        };
        auto notify_post_move = [&](DWORD tsf, IShellItem_ *src_it, IShellItem_ *dst_it, const WCHAR *new_name, HRESULT hr, IShellItem_ *created, IFileOperationProgressSink_ *item_sink) {
            if (item_sink && guest_com_ok(item_sink, 9)) { tt::AppCall app; item_sink->PostMoveItem(tsf, src_it, dst_it, new_name, hr, created); }
            for (auto *s : pst->global_sinks) { tt::AppCall app; s->PostMoveItem(tsf, src_it, dst_it, new_name, hr, created); }
        };

        auto do_move_item = [&](const std::u16string &root_sp, const std::u16string &root_dp, IShellItem_ *root_dst_folder_it,
                                const std::u16string &root_req_name, DWORD root_tsf, IFileOperationProgressSink_ *root_item_sink) -> HRESULT {
            struct MoveTask {
                bool post_rmd = false;
                bool has_devino = false;
                bool broke = false;
                bool is_merge_child = false;
                bool own_dst = false;
                dev_t dev = 0;
                ino_t ino = 0;
                std::u16string sp, dp, req_name;
                IShellItem_ *dst_folder_it = nullptr;
                DWORD tsf = 0;
                IFileOperationProgressSink_ *item_sink = nullptr;
            };
            struct MoveState {
                MoveTask cur;
                std::u16string leaf, target;
                std::vector<std::pair<bool, std::u16string>> kids;
                std::vector<MoveTask> stack;
                std::set<std::pair<dev_t, ino_t>> active_dirs;
                static void drop(MoveState *s) {
                    for (auto &t : s->stack) {
                        if (t.own_dst && t.dst_folder_it) {
                            IShellItem_ *it = t.dst_folder_it;
                            t.dst_folder_it = nullptr;
                            t.own_dst = false;
                            guest_release(it);
                        }
                    }
                    s->stack.clear();
                }
            };
            tt::Box<MoveState, MoveState::drop> ms;
            if (!ms) return E_OUTOFMEMORY;
            if (!tt::try_vec_grow(ms->stack, ms->stack.size() + 1)) return E_OUTOFMEMORY;
            MoveTask init;
            init.sp = root_sp;
            init.dp = root_dp;
            init.req_name = root_req_name;
            init.dst_folder_it = root_dst_folder_it;
            init.tsf = root_tsf;
            init.item_sink = root_item_sink;
            ms->stack.push_back(std::move(init));

            while (!ms->stack.empty()) {
                ms->cur = std::move(ms->stack.back());
                ms->stack.pop_back();
                GuestRef owned_dst_g(ms->cur.own_dst ? ms->cur.dst_folder_it : nullptr);
                if (ms->cur.own_dst) {
                    ms->cur.dst_folder_it = nullptr;
                    ms->cur.own_dst = false;
                }
                if (ms->cur.post_rmd) {
                    if (ms->cur.has_devino) ms->active_dirs.erase({ ms->cur.dev, ms->cur.ino });
                    if (fn_rmd && !fn_rmd((const WCHAR *)ms->cur.sp.c_str()) && ms->cur.broke) any_aborted = TRUE;   /* the rest stays */
                    continue;
                }
                ms->leaf = ms->cur.req_name.empty() ? path_leaf(ms->cur.sp) : ms->cur.req_name;
                ms->target = path_join(ms->cur.dp, ms->leaf);
                IShellItem_ *src_it = make_item_for_path(ms->cur.sp);
                GuestRef src_g(src_it);
                IShellItem_ *dst_it = (ms->cur.dst_folder_it && guest_com_ok(ms->cur.dst_folder_it, 3))
                    ? (guest_addref(ms->cur.dst_folder_it), ms->cur.dst_folder_it)
                    : make_item_for_path(ms->cur.dp);
                GuestRef dst_g(dst_it);
                const WCHAR *pre_name = (const WCHAR *)ms->cur.req_name.c_str();
                const WCHAR *post_name = (const WCHAR *)ms->leaf.c_str();
                DWORD post_tsf = ms->cur.is_merge_child ? (ms->cur.tsf | 0x1000u) : ms->cur.tsf;
                notify_pre_move(ms->cur.tsf, src_it, dst_it, pre_name, ms->cur.item_sink);

                DWORD sa = fn_gfa ? fn_gfa((const WCHAR *)ms->cur.sp.c_str()) : 0xFFFFFFFFu;
                if (sa == 0xFFFFFFFFu) {
                    any_aborted = TRUE;
                    notify_post_move(post_tsf, src_it, dst_it, post_name, HRESULT_ERROR_FILE_NOT_FOUND_, nullptr, ms->cur.item_sink);
                    continue;
                }
                DWORD ta = fn_gfa ? fn_gfa((const WCHAR *)ms->target.c_str()) : 0xFFFFFFFFu;
                bool src_dir = (sa & 0x10u) != 0;
                bool tgt_exists = (ta != 0xFFFFFFFFu);
                bool tgt_dir = tgt_exists && (ta & 0x10u) != 0;
                if (src_dir && tgt_exists && !tgt_dir) {
                    any_aborted = TRUE;
                    notify_post_move(post_tsf, src_it, dst_it, post_name, kCopyEngineFldIsFileDest, nullptr, ms->cur.item_sink);
                    continue;
                }
                if (src_dir && tgt_dir) {
                    /* Guard against host-protected dirs, symlinks/reparse points, target-inside-source, and directory cycles */
                    bool tgt_in_src = false;
                    {
                        auto norm_cmp = [](std::u16string s) {
                            for (char16_t &c : s) if (c == u'/') c = u'\\';
                            while (s.size() > 3 && s.back() == u'\\') s.pop_back();
                            return to_lower_u16(s);
                        };
                        std::u16string nsrc = norm_cmp(ms->cur.sp), ntgt = norm_cmp(ms->target);
                        tgt_in_src = !nsrc.empty() && !ntgt.empty() &&
                            (ntgt == nsrc || (ntgt.size() > nsrc.size() && ntgt.compare(0, nsrc.size(), nsrc) == 0 &&
                                              (nsrc.back() == u'\\' || ntgt[nsrc.size()] == u'\\')));
                    }
                    bool has_devino = false, cycle = false;
                    dev_t sdev = 0;
                    ino_t sino = 0;
                    if (char *usp = tt_win_to_unix(tt_u16_to_utf8(ms->cur.sp).c_str())) {
                        struct stat sst;
                        if (stat(usp, &sst) == 0) {
                            has_devino = true;
                            sdev = sst.st_dev;
                            sino = sst.st_ino;
                            cycle = ms->active_dirs.find({ sdev, sino }) != ms->active_dirs.end();
                        }
                        free(usp);
                    }
                    if (cycle || tt_host_protected((const WCHAR *)ms->cur.sp.c_str()) ||
                        (sa & 0x400u /* FILE_ATTRIBUTE_REPARSE_POINT */) ||
                        (ta & 0x400u /* FILE_ATTRIBUTE_REPARSE_POINT */) || tgt_in_src) {
                        any_aborted = TRUE;
                        notify_post_move(post_tsf, src_it, dst_it, post_name, (HRESULT)0x80070005u /* E_ACCESSDENIED */, nullptr, ms->cur.item_sink);
                        continue;
                    }
                    /* Directory merge: PostMoveItem with COPYENGINE_S_NOT_HANDLED, then move children (files before subdirs, sorted) */
                    IShellItem_ *tgt_it = make_item_for_path(ms->target);
                    GuestRef tgt_g(tgt_it);
                    notify_post_move(post_tsf, src_it, dst_it, post_name, kCopyEngineNotHandled, tgt_it, ms->cur.item_sink);
                    bool broke = false;   /* not all of it was listed */
                    ms->kids.clear();
                    if (fn_fff && fn_fnf && fn_fc) {
                        struct FindDataW_ {
                            DWORD attrs; DWORD ft[6]; DWORD sz_hi, sz_lo, r0, r1; WCHAR name[260]; WCHAR alt[14];
                        } fd = {};
                        std::u16string pat = ms->cur.sp + u"\\*";
                        HANDLE h = fn_fff((const WCHAR *)pat.c_str(), &fd);
                        if (h != INVALID_HANDLE_VALUE) {
                            do {
                                std::u16string nm((const char16_t *)fd.name);
                                if (nm == u"." || nm == u"..") continue;
                                if (!tt_is_safe_win_child_name(nm) || (fd.attrs & 0x400u /* FILE_ATTRIBUTE_REPARSE_POINT */)) {
                                    any_aborted = TRUE;
                                    continue;
                                }
                                if (!tt::try_vec_grow(ms->kids, ms->kids.size() + 1)) { fn_fc(h); return E_OUTOFMEMORY; }
                                ms->kids.push_back({ (fd.attrs & 0x10u) != 0, std::move(nm) });
                            } while (fn_fnf(h, &fd));
                            broke = tt_get_last_error() != ERROR_NO_MORE_FILES;
                            fn_fc(h);
                        } else broke = tt_get_last_error() != ERROR_FILE_NOT_FOUND;
                        std::sort(ms->kids.begin(), ms->kids.end());
                    }
                    if (ms->kids.empty()) {
                        if (fn_rmd && !fn_rmd((const WCHAR *)ms->cur.sp.c_str()) && broke) any_aborted = TRUE;
                        continue;
                    }
                    if (!tt::try_vec_grow(ms->stack, ms->stack.size() + ms->kids.size() + 1)) return E_OUTOFMEMORY;
                    if (has_devino) {
                        if (!tt::try_alloc_probe(sizeof(std::pair<dev_t, ino_t>) + 64u)) return E_OUTOFMEMORY;
                        ms->active_dirs.insert({ sdev, sino });
                    }
                    MoveTask post;
                    post.post_rmd = true;
                    post.has_devino = has_devino;
                    post.dev = sdev;
                    post.ino = sino;
                    post.broke = broke;
                    post.sp = ms->cur.sp;
                    post.dst_folder_it = static_cast<IShellItem_ *>(tgt_g.release());
                    post.own_dst = (post.dst_folder_it != nullptr);
                    ms->stack.push_back(std::move(post));
                    for (size_t i = ms->kids.size(); i-- > 0; ) {
                        MoveTask ch;
                        ch.sp = path_join(ms->cur.sp, ms->kids[i].second);
                        ch.dp = ms->target;
                        ch.dst_folder_it = tgt_it;
                        ch.tsf = kMergeTsf;
                        ch.is_merge_child = true;
                        ch.item_sink = ms->cur.item_sink;
                        ms->stack.push_back(std::move(ch));
                    }
                    continue;
                }
                HRESULT hr = run_shfo(1u /* FO_MOVE */, ms->cur.sp, &ms->target);
                if (hr < 0) {
                    any_aborted = TRUE;
                    notify_post_move(post_tsf, src_it, dst_it, post_name, hr, nullptr, ms->cur.item_sink);
                } else {
                    IShellItem_ *created = make_item_for_path(ms->target);
                    GuestRef created_g(created);
                    notify_post_move(post_tsf, src_it, dst_it, post_name, kCopyEngineDontProcessChildren, created, ms->cur.item_sink);
                }
            }
            return S_OK;
        };

        HRESULT final_hr = S_OK;
        for (auto &op : pst->ops) {
            if (op.dst_folder && guest_com_ok(op.dst_folder, 3)) {
                guest_addref(op.dst_folder);
                pthread_mutex_lock(&mu_);
                cached_dsts_.push_back(op.dst_folder);
                pthread_mutex_unlock(&mu_);
            }
            if (op.kind == OP_MOVE) {
                final_hr = do_move_item(op.src_path, op.dst_path, op.dst_folder, op.name, kDefaultTsf, op.sink);
                if (final_hr < 0) break;
            } else if (op.kind == OP_COPY) {
                std::u16string leaf = op.name.empty() ? path_leaf(op.src_path) : op.name;
                if (leaf.empty()) { final_hr = E_INVALIDARG; break; }
                std::u16string target = path_join(op.dst_path, leaf);
                final_hr = run_shfo(2u /* FO_COPY */, op.src_path, &target);
                if (final_hr < 0) break;
            } else if (op.kind == OP_RENAME) {
                std::u16string par = path_parent(op.src_path);
                if (par.empty()) { final_hr = E_INVALIDARG; break; }
                std::u16string target = path_join(par, op.name);
                final_hr = run_shfo(4u /* FO_RENAME */, op.src_path, &target);
                if (final_hr < 0) break;
            } else if (op.kind == OP_DELETE) {
                final_hr = run_shfo(3u /* FO_DELETE */, op.src_path, nullptr);
                if (final_hr < 0) break;
            } else if (op.kind == OP_NEW) {
                std::u16string target = path_join(op.dst_path, op.name);
                if (op.attrs & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */) {
                    if (!fn_mkd || !fn_mkd((const WCHAR *)target.c_str(), nullptr)) {
                        final_hr = fn_mkd ? last_err_hr() : E_FAIL;
                        break;
                    }
                } else {
                    HANDLE h = fn_cf ? fn_cf((const WCHAR *)target.c_str(), 0x40000000u /* GENERIC_WRITE */, 0, nullptr, 2 /* CREATE_ALWAYS */, op.attrs ? op.attrs : 0x80u, nullptr) : INVALID_HANDLE_VALUE;
                    if (h == INVALID_HANDLE_VALUE) {
                        final_hr = fn_cf ? last_err_hr() : E_FAIL;
                        break;
                    }
                    if (fn_ch) fn_ch(h);
                }
            }
        }
        if (final_hr < 0 || any_aborted) {
            pthread_mutex_lock(&mu_);
            aborted_ = TRUE;
            pthread_mutex_unlock(&mu_);
        }
        if (opd) {
            {
                tt::AppCall app;
                opd->UpdateProgress((ULONGLONG)pst->ops.size(), (ULONGLONG)pst->ops.size(), 0, 0, (ULONGLONG)pst->ops.size(), (ULONGLONG)pst->ops.size());
                opd->StopProgressDialog();
            }
            opd_g.reset(nullptr);
        }
        for (auto *s : pst->global_sinks) { tt::AppCall app; s->FinishOperations(final_hr); }
        return final_hr;
    }
    HRESULT WINAPI GetAnyOperationsAborted(BOOL *pf) override
    {
        if (!tt_probe_write_obj(pf)) return E_POINTER;
        pthread_mutex_lock(&mu_); BOOL a = aborted_; pthread_mutex_unlock(&mu_);
        *pf = a;
        return S_OK;
    }
};

/* ---- 8.5b ApplicationActivationManager, QueryCancelAutoPlay, TxtPreviewHandler ---- */

class ApplicationActivationManagerImpl final : public IApplicationActivationManager {
    LONG refs_ = 1;
    const bool server_;   /* made for CLSCTX_LOCAL_SERVER alone (src/com_runtime.cpp) */

    static HRESULT launch_target(const std::u16string &exe, const std::u16string &args, DWORD *pid_out)
    {
        auto gfa = lookup_api<DWORD (WINAPI *)(const WCHAR *), "kernel32", "GetFileAttributesW">();
        if (!gfa || gfa((const WCHAR *)exe.c_str()) == 0xFFFFFFFFu)
            return (HRESULT)0x80070002u /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */;
        struct STARTUPINFOW_p2 {
            DWORD cb; WCHAR *r1, *desk, *title;
            DWORD x, y, xs, ys, xcc, ycc, fill, flags;
            WORD show, r2; BYTE *r3; HANDLE in, out, err;
        };
        struct PROCESS_INFORMATION_p2 { HANDLE hProc, hThread; DWORD pid, tid; };
        auto cp = lookup_api<BOOL (WINAPI *)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *), "kernel32", "CreateProcessW">();
        auto ch = lookup_api<BOOL (WINAPI *)(HANDLE), "kernel32", "CloseHandle">();
        if (!cp) return E_FAIL;
        std::u16string cmd = u"\"" + exe + u"\"";
        if (!args.empty()) { cmd += u" "; cmd += args; }
        std::vector<WCHAR> cmdbuf(cmd.size() + 1);
        memcpy(cmdbuf.data(), cmd.data(), cmd.size() * sizeof(WCHAR));
        cmdbuf[cmd.size()] = 0;
        STARTUPINFOW_p2 si = {};
        si.cb = sizeof(si);
        PROCESS_INFORMATION_p2 pi = {};
        const bool prev_no_job = tt_spawn_no_job;
        const bool prev_s1 = tt_spawn_session1;
        const bool prev_de = tt_spawn_deelevate;
        tt_spawn_no_job = true;   /* a system process activates it (its job is not recorded: in doubt nobody ends it) */
        if (tt_session0) { tt_spawn_session1 = true; tt_spawn_deelevate = true; }
        const BOOL ok = cp((const WCHAR *)exe.c_str(), cmdbuf.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi);
        tt_spawn_no_job = prev_no_job;
        tt_spawn_session1 = prev_s1;
        tt_spawn_deelevate = prev_de;
        if (!ok) {
            DWORD e = tt_get_last_error();
            return e ? hresult_from_win32_err(e) : E_FAIL;
        }
        if (ch) { ch(pi.hThread); ch(pi.hProc); }
        return p2_poke(pid_out, pi.pid) ? S_OK : E_POINTER;
    }

public:
    explicit ApplicationActivationManagerImpl(bool server = false) : server_(server) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IApplicationActivationManager || (server_ && id == orpc::IID_TitaniaInprocProxy)) {
            return p2_addref_poke(ppv, static_cast<IApplicationActivationManager *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI ActivateApplication(const WCHAR *appusermodelid, const WCHAR *arguments, DWORD, DWORD *processid) override
    {
        if (!tt_probe_write_obj(processid)) return E_POINTER;
        *processid = 0;
        std::u16string aumid, args;
        if (!appusermodelid || !tt_read_guest_wstr(appusermodelid, aumid) || aumid.empty()) return E_INVALIDARG;
        if (arguments && !tt_read_guest_wstr(arguments, args)) return E_INVALIDARG;
        return launch_target(aumid, args, processid);
    }
    HRESULT WINAPI ActivateForFile(const WCHAR *appusermodelid, IShellItemArray_ *itemarray, const WCHAR *verb, DWORD *processid) override
    {
        if (!tt_probe_write_obj(processid)) return E_POINTER;
        *processid = 0;
        struct ActArgs { std::u16string aumid, arg; };
        tt::Box<ActArgs> aa;
        if (!aa) return E_OUTOFMEMORY;
        if (!appusermodelid || !tt_read_guest_wstr(appusermodelid, aa->aumid) || aa->aumid.empty()) return E_INVALIDARG;
        if (!itemarray) return E_INVALIDARG;
        if (!guest_com_ok(itemarray, 9)) return E_POINTER;
        if (verb) {
            std::u16string v;
            if (!tt_read_guest_wstr(verb, v)) return E_INVALIDARG;
        }
        DWORD cnt = 0;
        HRESULT gchr;
        { tt::AppCall app; gchr = itemarray->GetCount(&cnt); }
        if (gchr == S_OK && cnt > 0) {
            IShellItem_ *it = nullptr;
            HRESULT ihr;
            { tt::AppCall app; ihr = itemarray->GetItemAt(0, &it); }
            if (ihr == S_OK && it) {
                GuestRef it_g(it);
                if (guest_com_ok(it, 6)) {
                    WCHAR *p = nullptr;
                    HRESULT dhr;
                    { tt::AppCall app; dhr = it->GetDisplayName(0x80058000u /* SIGDN_FILESYSPATH */, &p); }
                    if (dhr == S_OK && p) {
                        std::u16string fp;
                        if (tt_read_guest_wstr(p, fp)) aa->arg = u"\"" + fp + u"\"";
                        tt_CoTaskMemFree(p);
                    }
                }
            }
        }
        return launch_target(aa->aumid, aa->arg, processid);
    }
    HRESULT WINAPI ActivateForProtocol(const WCHAR *appusermodelid, IShellItemArray_ *itemarray, DWORD *processid) override
    {
        if (!tt_probe_write_obj(processid)) return E_POINTER;
        *processid = 0;
        struct ActArgs { std::u16string aumid, arg; };
        tt::Box<ActArgs> aa;
        if (!aa) return E_OUTOFMEMORY;
        if (!appusermodelid || !tt_read_guest_wstr(appusermodelid, aa->aumid) || aa->aumid.empty()) return E_INVALIDARG;
        if (!itemarray) return E_INVALIDARG;
        if (!guest_com_ok(itemarray, 9)) return E_POINTER;
        DWORD cnt = 0;
        HRESULT gchr;
        { tt::AppCall app; gchr = itemarray->GetCount(&cnt); }
        if (gchr == S_OK && cnt > 0) {
            IShellItem_ *it = nullptr;
            HRESULT ihr;
            { tt::AppCall app; ihr = itemarray->GetItemAt(0, &it); }
            if (ihr == S_OK && it) {
                GuestRef it_g(it);
                if (guest_com_ok(it, 6)) {
                    WCHAR *p = nullptr;
                    HRESULT dhr;
                    { tt::AppCall app; dhr = it->GetDisplayName(0x80068000u /* SIGDN_URL */, &p); }
                    if (dhr == S_OK && p) {
                        tt_read_guest_wstr(p, aa->arg);
                        tt_CoTaskMemFree(p);
                    }
                }
            }
        }
        return launch_target(aa->aumid, aa->arg, processid);
    }
};

class QueryCancelAutoPlayImpl final : public IQueryCancelAutoPlay {
    LONG refs_ = 1;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IQueryCancelAutoPlay) {
            return p2_addref_poke(ppv, static_cast<IQueryCancelAutoPlay *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI AllowAutoPlay(const WCHAR *path, DWORD, const WCHAR *label, DWORD) override
    {
        std::u16string p, l;
        if (!path || !tt_read_guest_wstr(path, p) || p.empty()) return E_INVALIDARG;
        if (label && !tt_read_guest_wstr(label, l)) return E_INVALIDARG;
        return S_OK;
    }
};

struct IInitializeWithFile_ph : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(const WCHAR *pszFilePath, DWORD grfMode) = 0;
};
struct IInitializeWithStream_ph : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(tt::IUnknown *pstream, DWORD grfMode) = 0;
};
TT_GUID(IID_IInitializeWithFile_ph,   0xb7d14566, 0x0509, 0x4cce, 0xa7, 0x1f, 0x0a, 0x55, 0x42, 0x33, 0xbd, 0x9b);
TT_GUID(IID_IInitializeWithStream_ph, 0xb824b49d, 0x22ac, 0x4161, 0xac, 0x8a, 0x99, 0x16, 0xe8, 0xfa, 0x3f, 0x7f);

class TxtPreviewHandlerImpl final : public IPreviewHandler {
    struct VisualsTearOff final : public IPreviewHandlerVisuals {
        TxtPreviewHandlerImpl *owner_;
        explicit VisualsTearOff(TxtPreviewHandlerImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI SetBackgroundColor(DWORD color) override
        {
            pthread_mutex_lock(&owner_->mu_); owner_->bg_color_ = color; pthread_mutex_unlock(&owner_->mu_);
            return S_OK;
        }
        HRESULT WINAPI SetFont(const void *lf) override
        {
            if (!lf || !tt_mem_readable(lf, 92)) return E_INVALIDARG;
            pthread_mutex_lock(&owner_->mu_); owner_->has_font_ = true; pthread_mutex_unlock(&owner_->mu_);
            return S_OK;
        }
        HRESULT WINAPI SetTextColor(DWORD color) override
        {
            pthread_mutex_lock(&owner_->mu_); owner_->fg_color_ = color; pthread_mutex_unlock(&owner_->mu_);
            return S_OK;
        }
    };
    struct SiteTearOff final : public IObjectWithSite_p2 {
        TxtPreviewHandlerImpl *owner_;
        explicit SiteTearOff(TxtPreviewHandlerImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI SetSite(tt::IUnknown *pSite) override
        {
            return replace_com_box(owner_, &owner_->mu_, &owner_->site_, pSite, 3);
        }
        HRESULT WINAPI GetSite(const GUID &riid, void **ppvSite) override
        {
            if (!tt_probe_out_ptr(ppvSite)) return E_POINTER;
            GUID id;
            if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
            pthread_mutex_lock(&owner_->mu_);
            ComBox *b = owner_->site_;
            if (b) b->pin();
            pthread_mutex_unlock(&owner_->mu_);
            if (!b) return E_FAIL;
            ComBoxPin pin(b);
            return b->ptr ? guest_qi(b->ptr, id, ppvSite) : E_FAIL;
        }
    };
    struct InitFileTearOff final : public IInitializeWithFile_ph {
        TxtPreviewHandlerImpl *owner_;
        explicit InitFileTearOff(TxtPreviewHandlerImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI Initialize(const WCHAR *pszFilePath, DWORD) override
        {
            std::u16string p;
            if (!pszFilePath || !tt_read_guest_wstr(pszFilePath, p) || p.empty()) return E_INVALIDARG;
            pthread_mutex_lock(&owner_->mu_);
            owner_->file_path_ = std::move(p);
            owner_->initialized_ = true;
            pthread_mutex_unlock(&owner_->mu_);
            return S_OK;
        }
    };
    struct InitStreamTearOff final : public IInitializeWithStream_ph {
        TxtPreviewHandlerImpl *owner_;
        explicit InitStreamTearOff(TxtPreviewHandlerImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI Initialize(tt::IUnknown *pstream, DWORD) override
        {
            if (!pstream) return E_INVALIDARG;
            if (!guest_com_ok(pstream, 3)) return E_POINTER;
            tt::SelfPin<tt::IUnknown> self_pin(owner_);
            guest_addref(pstream);
            ComBox *nb = new (std::nothrow) ComBox(pstream);
            if (!nb) { guest_release(pstream); return E_OUTOFMEMORY; }
            pthread_mutex_lock(&owner_->mu_);
            ComBox *old = owner_->stream_;
            owner_->stream_ = nb;
            owner_->initialized_ = true;
            pthread_mutex_unlock(&owner_->mu_);
            if (old) old->unpin();
            return S_OK;
        }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    VisualsTearOff visuals_{ this };
    SiteTearOff site_if_{ this };
    InitFileTearOff init_file_{ this };
    InitStreamTearOff init_stream_{ this };
    HWND parent_ = nullptr;
    HWND preview_hwnd_ = nullptr;
    RECT_ rect_ = { 0, 0, 0, 0 };
    DWORD bg_color_ = 0x00FFFFFFu;
    DWORD fg_color_ = 0x00000000u;
    bool has_font_ = false;
    bool initialized_ = false;
    bool previewing_ = false;
    std::u16string file_path_;
    ComBox *stream_ = nullptr;
    ComBox *site_ = nullptr;

    ~TxtPreviewHandlerImpl()
    {
        pthread_mutex_destroy(&mu_);
    }
    static void destroy(void *p)
    {
        auto *self = static_cast<TxtPreviewHandlerImpl *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy);
            if (self->preview_hwnd_ || self->stream_) self->Unload();
            if (ComBox *sb = self->site_) {
                self->site_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                sb->unpin();
            }
            retry.end();
        }
        delete self;
    }

public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IPreviewHandler) {
            return p2_addref_poke(ppv, static_cast<IPreviewHandler *>(this), this);
        }
        if (id == IID_IPreviewHandlerVisuals) {
            return p2_addref_poke(ppv, static_cast<IPreviewHandlerVisuals *>(&visuals_), this);
        }
        if (id == IID_IObjectWithSite_p2) {
            return p2_addref_poke(ppv, static_cast<IObjectWithSite_p2 *>(&site_if_), this);
        }
        if (id == IID_IInitializeWithFile_ph) {
            return p2_addref_poke(ppv, static_cast<IInitializeWithFile_ph *>(&init_file_), this);
        }
        if (id == IID_IInitializeWithStream_ph) {
            return p2_addref_poke(ppv, static_cast<IInitializeWithStream_ph *>(&init_stream_), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DESTROY_THIS(); return (ULONG)r; }
    HRESULT WINAPI SetWindow(HWND hwnd, const RECT_ *rect) override
    {
        if (!hwnd || !rect || !tt_probe_read_obj(rect)) return E_INVALIDARG;
        RECT_ rc = *rect;
        pthread_mutex_lock(&mu_);
        parent_ = hwnd;
        rect_ = rc;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetRect(const RECT_ *rect) override
    {
        if (!rect || !tt_probe_read_obj(rect)) return E_INVALIDARG;
        RECT_ rc = *rect;
        pthread_mutex_lock(&mu_);
        rect_ = rc;
        HWND hw = preview_hwnd_;
        pthread_mutex_unlock(&mu_);
        if (hw) {
            if (auto mv = lookup_api<BOOL (WINAPI *)(HWND, int, int, int, int, BOOL), "user32", "MoveWindow">())
                mv(hw, rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top, TRUE);
        }
        return S_OK;
    }
    HRESULT WINAPI DoPreview() override
    {
        pthread_mutex_lock(&mu_);
        if (!parent_ || !initialized_) { pthread_mutex_unlock(&mu_); return E_FAIL; }
        previewing_ = true;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Unload() override
    {
        ComBox *old_s = nullptr;
        HWND hw = nullptr;
        pthread_mutex_lock(&mu_);
        previewing_ = false;
        initialized_ = false;
        file_path_.clear();
        old_s = stream_;
        stream_ = nullptr;
        hw = preview_hwnd_;
        preview_hwnd_ = nullptr;
        pthread_mutex_unlock(&mu_);
        ComBoxPin old_pin(old_s);
        if (hw) {
            if (auto dw = lookup_api<BOOL (WINAPI *)(HWND), "user32", "DestroyWindow">()) dw(hw);
        }
        return S_OK;
    }
    HRESULT WINAPI SetFocus() override
    {
        pthread_mutex_lock(&mu_);
        HWND hw = preview_hwnd_ ? preview_hwnd_ : parent_;
        pthread_mutex_unlock(&mu_);
        if (!hw) return E_FAIL;
        if (auto sf = lookup_api<HWND (WINAPI *)(HWND), "user32", "SetFocus">()) sf(hw);
        return S_OK;
    }
    HRESULT WINAPI QueryFocus(HWND *hwnd) override
    {
        if (!tt_probe_write_obj(hwnd)) return E_POINTER;
        auto gf = lookup_api<HWND (WINAPI *)(), "user32", "GetFocus">();
        *hwnd = gf ? gf() : nullptr;
        return S_OK;
    }
    HRESULT WINAPI TranslateAccelerator(MSG_ *msg) override
    {
        if (!msg || !tt_probe_read_obj(msg)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        ComBox *b = site_;
        if (b) b->pin();
        pthread_mutex_unlock(&mu_);
        ComBoxPin pin(b);
        HRESULT hr = S_FALSE;
        if (b && b->ptr) {
            IPreviewHandlerFrame *frame = nullptr;
            if (guest_qi(b->ptr, IID_IPreviewHandlerFrame, (void **)&frame) == S_OK && frame) {
                GuestRef frame_g(frame);
                if (guest_com_ok(frame, 5)) { tt::AppCall app; hr = frame->TranslateAccelerator(msg); }
            }
        }
        return hr;
    }
};

/* ---- 8.6 KnownFolderManager + KnownFolder ---- */

struct KNOWNFOLDER_DEFINITION_ {
    int32_t category;
    WCHAR *pszName;
    WCHAR *pszDescription;
    GUID fidParent;
    WCHAR *pszRelativePath;
    WCHAR *pszParsingName;
    WCHAR *pszTooltip;
    WCHAR *pszLocalizedName;
    WCHAR *pszIcon;
    WCHAR *pszSecurity;
    DWORD dwAttributes;
    DWORD kfdFlags;
    GUID ftidType;
};

struct IKnownFolder_ : tt::IUnknown {
    virtual HRESULT WINAPI GetId(GUID *pkfid) = 0;
    virtual HRESULT WINAPI GetCategory(int32_t *pCategory) = 0;
    virtual HRESULT WINAPI GetShellItem(DWORD dwFlags, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetPath(DWORD dwFlags, WCHAR **ppszPath) = 0;
    virtual HRESULT WINAPI SetPath(DWORD dwFlags, const WCHAR *pszPath) = 0;
    virtual HRESULT WINAPI GetIDList(DWORD dwFlags, void **ppidl) = 0;
    virtual HRESULT WINAPI GetFolderType(GUID *pftid) = 0;
    virtual HRESULT WINAPI GetRedirectionCapabilities(DWORD *pCapabilities) = 0;
    virtual HRESULT WINAPI GetFolderDefinition(KNOWNFOLDER_DEFINITION_ *pKFD) = 0;
};

struct IKnownFolderManager_ : tt::IUnknown {
    virtual HRESULT WINAPI FolderIdFromCsidl(int32_t nCsidl, GUID *pfid) = 0;
    virtual HRESULT WINAPI FolderIdToCsidl(const GUID &rfid, int32_t *pnCsidl) = 0;
    virtual HRESULT WINAPI GetFolderIds(GUID **ppKFId, UINT *pCount) = 0;
    virtual HRESULT WINAPI GetFolder(const GUID &rfid, IKnownFolder_ **ppkf) = 0;
    virtual HRESULT WINAPI GetFolderByName(const WCHAR *pszCanonicalName, IKnownFolder_ **ppkf) = 0;
    virtual HRESULT WINAPI RegisterFolder(const GUID &rfid, const KNOWNFOLDER_DEFINITION_ *pKFD) = 0;
    virtual HRESULT WINAPI UnregisterFolder(const GUID &rfid) = 0;
    virtual HRESULT WINAPI FindFolderFromPath(const WCHAR *pszPath, int32_t mode, IKnownFolder_ **ppkf) = 0;
    virtual HRESULT WINAPI FindFolderFromIDList(const void *pidl, IKnownFolder_ **ppkf) = 0;
    virtual HRESULT WINAPI Redirect(const GUID &rfid, HWND hwnd, DWORD flags, const WCHAR *pszTargetPath, UINT cFolders, const GUID *pExclusion, WCHAR **ppszError) = 0;
};

struct KnownFolderDesc {
    GUID id;
    int32_t csidl; /* -1 if none */
    int32_t category; /* 1=VIRTUAL, 2=FIXED, 3=COMMON, 4=PERUSER */
    const char16_t *name;
    const char16_t *rel_path;
    const char16_t *parsing_name;
    DWORD attrs;
    GUID parent;
};

static const GUID kKF_Null             = {};
static const GUID kKF_Profile          = { 0x5E6C858F, 0x0E22, 0x4760, { 0x9A, 0xFE, 0xEA, 0x33, 0x17, 0xB6, 0x71, 0x73 } };
static const GUID kKF_RoamingAppData   = { 0x3EB685DB, 0x65F9, 0x4CF6, { 0xA0, 0x3A, 0xE3, 0xEF, 0x65, 0x72, 0x9F, 0x3D } };
static const GUID kKF_LocalAppData     = { 0xF1B32785, 0x6FBA, 0x4FCF, { 0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91 } };
static const GUID kKF_ProgramData      = { 0x62AB5D82, 0xFDC1, 0x4DC3, { 0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97 } };
static const GUID kKF_Public           = { 0xDFDF76A2, 0xC82A, 0x4D63, { 0x90, 0x6A, 0x56, 0x44, 0xAC, 0x45, 0x73, 0x85 } };
static const GUID kKF_StartMenu        = { 0x625B53C3, 0xAB48, 0x4EC1, { 0xBA, 0x1F, 0xA1, 0xEF, 0x41, 0x46, 0xFC, 0x19 } };
static const GUID kKF_CommonStartMenu  = { 0xA4115719, 0xD62E, 0x491D, { 0xAA, 0x7C, 0xE7, 0x4B, 0x8B, 0xE3, 0xB0, 0x67 } };
static const GUID kKF_Programs         = { 0xA77F5D77, 0x2E2B, 0x44C3, { 0xA6, 0xA2, 0xAB, 0xA6, 0x01, 0x05, 0x4A, 0x51 } };
static const GUID kKF_CommonPrograms   = { 0x0139D44E, 0x6AFE, 0x49F2, { 0x86, 0x90, 0x3D, 0xAF, 0xCA, 0xE6, 0xFF, 0xB8 } };
static const GUID kKF_UserProgramFiles = { 0x5CD7AEE2, 0x2219, 0x4A67, { 0xB8, 0x5D, 0x6C, 0x9C, 0xE1, 0x56, 0x60, 0xCB } };

static const KnownFolderDesc kKnownFolders[] = {
    { { 0xB4BFCC3A, 0xDB2C, 0x424C, { 0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41 } }, 0x00, 4, u"Desktop", u"Desktop", nullptr, 0x1, kKF_Profile },
    { { 0xFDD39AD0, 0x238F, 0x46AF, { 0xAD, 0xB4, 0x6C, 0x85, 0x48, 0x03, 0x69, 0xC7 } }, 0x05, 4, u"Personal", u"Documents", u"::{59031a47-3f72-44a7-89c5-5595fe6b30ee}\\{FDD39AD0-238F-46AF-ADB4-6C85480369C7}", 0x1, kKF_Profile },
    { { 0x3EB685DB, 0x65F9, 0x4CF6, { 0xA0, 0x3A, 0xE3, 0xEF, 0x65, 0x72, 0x9F, 0x3D } }, 0x1A, 4, u"AppData", u"AppData\\Roaming", nullptr, 0x0, kKF_Profile },
    { { 0xF1B32785, 0x6FBA, 0x4FCF, { 0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91 } }, 0x1C, 4, u"Local AppData", u"AppData\\Local", nullptr, 0x0, kKF_Profile },
    { { 0xA520A1A4, 0x1780, 0x4FF6, { 0xBD, 0x18, 0x16, 0x73, 0x43, 0xC5, 0xAF, 0x16 } }, -1,   4, u"LocalAppDataLow", u"AppData\\LocalLow", nullptr, 0x2000, kKF_Profile },
    { { 0x4C5C32FF, 0xBB9D, 0x43B0, { 0xB5, 0xB4, 0x2D, 0x72, 0xE5, 0x4E, 0xAA, 0xA4 } }, -1,   4, u"SavedGames", u"Saved Games", u"::{59031a47-3f72-44a7-89c5-5595fe6b30ee}\\{4C5C32FF-BB9D-43b0-B5B4-2D72E54EAAA4}", 0x1, kKF_Profile },
    { { 0x62AB5D82, 0xFDC1, 0x4DC3, { 0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97 } }, 0x23, 2, u"Common AppData", nullptr, nullptr, 0x0, kKF_Null },
    { { 0x5E6C858F, 0x0E22, 0x4760, { 0x9A, 0xFE, 0xEA, 0x33, 0x17, 0xB6, 0x71, 0x73 } }, 0x28, 2, u"Profile", nullptr, nullptr, 0x0, kKF_Null },
    { { 0x374DE290, 0x123F, 0x4565, { 0x91, 0x64, 0x39, 0xC4, 0x92, 0x5E, 0x46, 0x7B } }, -1,   4, u"Downloads", u"Downloads", nullptr, 0x1, kKF_Profile },
    { { 0x905E63B6, 0xC1BF, 0x494E, { 0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A } }, 0x26, 2, u"ProgramFiles", nullptr, nullptr, 0x1, kKF_Null },
    { { 0x7C5A40EF, 0xA0FB, 0x4BFC, { 0x87, 0x4A, 0xC0, 0xF2, 0xE0, 0xB9, 0xFA, 0x8E } }, 0x2A, 2, u"ProgramFilesX86", nullptr, nullptr, 0x1, kKF_Null },
    { { 0x6D809377, 0x6AF0, 0x444B, { 0x89, 0x57, 0xA3, 0x77, 0x3F, 0x02, 0x20, 0x0E } }, -1,   2, u"ProgramFilesX64", nullptr, nullptr, 0x0, kKF_Null },
    { { 0xF7F1ED05, 0x9F6D, 0x47A2, { 0xAA, 0xAE, 0x29, 0xD3, 0x17, 0xC6, 0xF0, 0x66 } }, 0x2B, 2, u"ProgramFilesCommon", nullptr, nullptr, 0x0, kKF_Null },
    { { 0xDE974D24, 0xD9C6, 0x4D3E, { 0xBF, 0x91, 0xF4, 0x45, 0x51, 0x20, 0xB9, 0x17 } }, 0x2C, 2, u"ProgramFilesCommonX86", nullptr, nullptr, 0x0, kKF_Null },
    { { 0x6365D5A7, 0x0F0D, 0x45E5, { 0x87, 0xF6, 0x0D, 0xA5, 0x6B, 0x6A, 0x4F, 0x7D } }, -1,   2, u"ProgramFilesCommonX64", nullptr, nullptr, 0x0, kKF_Null },
    { { 0xF38BF404, 0x1D43, 0x42F2, { 0x93, 0x05, 0x67, 0xDE, 0x0B, 0x28, 0xFC, 0x23 } }, 0x24, 2, u"Windows", nullptr, nullptr, 0x0, kKF_Null },
    { { 0x1AC14E77, 0x02E7, 0x4E5D, { 0xB7, 0x44, 0x2E, 0xB1, 0xAE, 0x51, 0x98, 0xB7 } }, 0x25, 2, u"System", nullptr, nullptr, 0x0, kKF_Null },
    { { 0xD65231B0, 0xB2F1, 0x4857, { 0xA4, 0xCE, 0xA8, 0xE7, 0xC6, 0xEA, 0x7D, 0x27 } }, 0x29, 2, u"SystemX86", nullptr, nullptr, 0x0, kKF_Null },
    { { 0x33E28130, 0x4E1E, 0x4676, { 0x83, 0x5A, 0x98, 0x39, 0x5C, 0x3B, 0xC3, 0xBB } }, 0x27, 4, u"My Pictures", u"Pictures", u"::{59031a47-3f72-44a7-89c5-5595fe6b30ee}\\{33E28130-4E1E-4676-835A-98395C3BC3BB}", 0x1, kKF_Profile },
    { { 0x4BD8D571, 0x6D19, 0x48D3, { 0xBE, 0x97, 0x42, 0x22, 0x20, 0x08, 0x0E, 0x43 } }, 0x0D, 4, u"My Music", u"Music", u"::{59031a47-3f72-44a7-89c5-5595fe6b30ee}\\{4BD8D571-6D19-48D3-BE97-422220080E43}", 0x1, kKF_Profile },
    { { 0x18989B1D, 0x99B5, 0x455B, { 0x84, 0x1C, 0xAB, 0x7C, 0x74, 0xE4, 0xDD, 0xFC } }, 0x0E, 4, u"My Video", u"Videos", u"::{59031a47-3f72-44a7-89c5-5595fe6b30ee}\\{18989B1D-99B5-455B-841C-AB7C74E4DDFC}", 0x1, kKF_Profile },
    { { 0xFD228CB7, 0xAE11, 0x4AE3, { 0x86, 0x4C, 0x16, 0xF3, 0x91, 0x0A, 0xB8, 0xFE } }, 0x14, 2, u"Fonts", nullptr, nullptr, 0x0, kKF_Null },
    { { 0xA77F5D77, 0x2E2B, 0x44C3, { 0xA6, 0xA2, 0xAB, 0xA6, 0x01, 0x05, 0x4A, 0x51 } }, 0x02, 4, u"Programs", u"Programs", nullptr, 0x1, kKF_StartMenu },
    { { 0x0139D44E, 0x6AFE, 0x49F2, { 0x86, 0x90, 0x3D, 0xAF, 0xCA, 0xE6, 0xFF, 0xB8 } }, 0x17, 3, u"Common Programs", u"Programs", nullptr, 0x1, kKF_CommonStartMenu },
    { { 0x625B53C3, 0xAB48, 0x4EC1, { 0xBA, 0x1F, 0xA1, 0xEF, 0x41, 0x46, 0xFC, 0x19 } }, 0x0B, 4, u"Start Menu", u"Microsoft\\Windows\\Start Menu", nullptr, 0x1, kKF_RoamingAppData },
    { { 0xA4115719, 0xD62E, 0x491D, { 0xAA, 0x7C, 0xE7, 0x4B, 0x8B, 0xE3, 0xB0, 0x67 } }, 0x16, 3, u"Common Start Menu", u"Microsoft\\Windows\\Start Menu", nullptr, 0x1, kKF_ProgramData },
    { { 0xB97D20BB, 0xF46A, 0x4C97, { 0xBA, 0x10, 0x5E, 0x36, 0x08, 0x43, 0x08, 0x54 } }, 0x07, 4, u"Startup", u"StartUp", nullptr, 0x1, kKF_Programs },
    { { 0x82A5EA35, 0xD9CD, 0x47C5, { 0x96, 0x29, 0xE1, 0x5D, 0x2F, 0x71, 0x4E, 0x6E } }, 0x18, 3, u"Common Startup", u"StartUp", nullptr, 0x1, kKF_CommonPrograms },
    { { 0xC4AA340D, 0xF20F, 0x4863, { 0xAF, 0xEF, 0xF8, 0x7E, 0xF2, 0xE6, 0xBA, 0x25 } }, 0x19, 3, u"Common Desktop", u"Desktop", nullptr, 0x3, kKF_Public },
    { { 0xED4824AF, 0xDCE4, 0x45A8, { 0x81, 0xE2, 0xFC, 0x79, 0x65, 0x08, 0x36, 0x34 } }, 0x2E, 3, u"Common Documents", u"Documents", nullptr, 0x1, kKF_Public },
    { { 0x3D644C9B, 0x1FB8, 0x4F30, { 0x9B, 0x45, 0xF6, 0x70, 0x23, 0x5F, 0x79, 0xC0 } }, -1,   3, u"CommonDownloads", u"Downloads", nullptr, 0x1, kKF_Public },
    { { 0xDEBF2536, 0xE1A8, 0x4C59, { 0xB6, 0xA2, 0x41, 0x45, 0x86, 0x47, 0x6A, 0xEA } }, -1,   3, u"PublicGameTasks", u"Microsoft\\Windows\\GameExplorer", nullptr, 0x0, kKF_ProgramData },
    { { 0x48DAF80B, 0xE6CF, 0x4F4E, { 0xB8, 0x00, 0x0E, 0x69, 0xD8, 0x4E, 0xE3, 0x84 } }, -1,   3, u"PublicLibraries", u"Libraries", nullptr, 0x3, kKF_Public },
    { { 0x3214FAB5, 0x9757, 0x4298, { 0xBB, 0x61, 0x92, 0xA9, 0xDE, 0xAA, 0x44, 0xFF } }, 0x35, 3, u"CommonMusic", u"Music", nullptr, 0x1, kKF_Public },
    { { 0xB6EBFB86, 0x6907, 0x413C, { 0x9A, 0xF7, 0x4F, 0xC2, 0xAB, 0xF0, 0x7C, 0xC5 } }, 0x36, 3, u"CommonPictures", u"Pictures", nullptr, 0x1, kKF_Public },
    { { 0xE555AB60, 0x153B, 0x4D17, { 0x9F, 0x04, 0xA5, 0xFE, 0x99, 0xFC, 0x15, 0xEC } }, -1,   3, u"CommonRingtones", u"Microsoft\\Windows\\Ringtones", nullptr, 0x0, kKF_ProgramData },
    { { 0x2400183A, 0x6185, 0x49FB, { 0xA2, 0xD8, 0x4A, 0x39, 0x2A, 0x60, 0x2B, 0xA3 } }, 0x37, 3, u"CommonVideo", u"Videos", nullptr, 0x1, kKF_Public },
    { { 0xDFDF76A2, 0xC82A, 0x4D63, { 0x90, 0x6A, 0x56, 0x44, 0xAC, 0x45, 0x73, 0x85 } }, -1,   2, u"Public", nullptr, nullptr, 0x1, kKF_Null },
    { { 0x0762D272, 0xC50A, 0x4BB0, { 0xA3, 0x82, 0x69, 0x7D, 0xCD, 0x72, 0x9B, 0x80 } }, -1,   2, u"UserProfiles", nullptr, nullptr, 0x1, kKF_Null },
    { { 0x5CD7AEE2, 0x2219, 0x4A67, { 0xB8, 0x5D, 0x6C, 0x9C, 0xE1, 0x56, 0x60, 0xCB } }, -1,   4, u"UserProgramFiles", u"Programs", nullptr, 0x0, kKF_LocalAppData },
    { { 0xBCBD3057, 0xCA5C, 0x4622, { 0xB4, 0x2D, 0xBC, 0x56, 0xDB, 0x0A, 0xE5, 0x16 } }, -1,   4, u"UserProgramFilesCommon", u"Common", nullptr, 0x0, kKF_UserProgramFiles },
    { { 0xC5ABBF53, 0xE17F, 0x4121, { 0x89, 0x00, 0x86, 0x62, 0x6F, 0xC2, 0xC9, 0x73 } }, 0x13, 4, u"NetHood", u"Microsoft\\Windows\\Network Shortcuts", nullptr, 0x0, kKF_RoamingAppData },
    { { 0x9274BD8D, 0xCFD1, 0x41C3, { 0xB3, 0x5E, 0xB1, 0x3F, 0x55, 0xA7, 0x58, 0xF4 } }, 0x1B, 4, u"PrintHood", u"Microsoft\\Windows\\Printer Shortcuts", nullptr, 0x0, kKF_RoamingAppData },
};

struct CustomKnownFolderEntry {
    int32_t category = 4;
    std::u16string name;
    std::u16string desc;
    GUID fid_parent = {};
    std::u16string rel_path;
    std::u16string parsing_name;
    DWORD attrs = 0;
    std::u16string current_path;   /* explicit path set via SetPath / Redirect */
    std::u16string verified_parent;/* cached parent path when child dir was verified to exist */
    std::u16string verified_path;  /* cached resolved path for child */
};

static pthread_mutex_t g_kf_mu = PTHREAD_MUTEX_INITIALIZER;
static std::map<GuidKey, CustomKnownFolderEntry> g_custom_kfs;

static bool guid_is_zero(const GUID &g)
{
    static const GUID z = {};
    return memcmp(&g, &z, sizeof(GUID)) == 0;
}

static bool kf_dir_exists(const std::u16string &p)
{
    auto gfa = lookup_api<DWORD (WINAPI *)(const WCHAR *), "kernel32", "GetFileAttributesW">();
    if (!gfa || p.empty()) return false;
    DWORD a = gfa((const WCHAR *)p.c_str());
    return a != 0xFFFFFFFFu && (a & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */) != 0;
}

static void kf_ensure_dir(const std::u16string &p)
{
    auto cdw = lookup_api<BOOL (WINAPI *)(const WCHAR *, void *), "kernel32", "CreateDirectoryW">();
    if (!cdw || p.empty()) return;
    for (size_t i = 3; i < p.size(); i++) {
        if (p[i] == u'\\' || p[i] == u'/') {
            std::u16string sub = p.substr(0, i);
            cdw((const WCHAR *)sub.c_str(), nullptr);
        }
    }
    cdw((const WCHAR *)p.c_str(), nullptr);
}

/* one of the two folders is the other or lies in it on the disk, whatever the spelling and the links; also when that cannot be told */
static bool kf_nested(const std::u16string &a, const std::u16string &b)
{
    auto inside = [](std::string c, const std::string &parent) {
        struct stat p, s;
        if (stat(parent.c_str(), &p)) return errno != ENOENT && errno != ENOTDIR;   /* not there: nothing lies in it */
        char *r;
        while (!(r = realpath(c.c_str(), nullptr))) {   /* what is not there yet: the nearest folder above that is */
            const size_t sl = c.rfind('/');
            if (errno != ENOENT || !sl || sl == c.npos) return true;
            c.resize(sl);
        }
        c = r;
        free(r);
        for (;;) {
            if (stat(c.c_str(), &s) || (s.st_dev == p.st_dev && s.st_ino == p.st_ino)) return true;
            if (c == "/") return false;
            c.resize(std::max<size_t>(c.rfind('/'), 1));
        }
    };
    char *ua = tt_win_to_unix(tt_u16_to_utf8(a).c_str()), *ub = tt_win_to_unix(tt_u16_to_utf8(b).c_str());
    const bool r = !ua || !ub || inside(ua, ub) || inside(ub, ua);
    free(ua);
    free(ub);
    return r;
}

struct KfItem { std::u16string rel; bool is_dir; };   /* rel: "\name" below the folder */

/* what is in src\rel, a folder before its content; false when something cannot be listed, is a link/cycle or would meet a file in dst */
static bool kf_list_tree(const std::u16string &src, const std::u16string &dst, const std::u16string &root_rel, std::vector<KfItem> &items)
{
    auto fff = lookup_api<HANDLE (WINAPI *)(const WCHAR *, void *), "kernel32", "FindFirstFileW">();
    auto fnf = lookup_api<BOOL (WINAPI *)(HANDLE, void *), "kernel32", "FindNextFileW">();
    auto fc  = lookup_api<BOOL (WINAPI *)(HANDLE), "kernel32", "FindClose">();
    auto gfa = lookup_api<DWORD (WINAPI *)(const WCHAR *), "kernel32", "GetFileAttributesW">();
    auto gle = lookup_api<DWORD (WINAPI *)(void), "kernel32", "GetLastError">();
    if (!fff || !fnf || !fc || !gfa || !gle) return false;
    struct FindDataW_ {
        DWORD attrs; DWORD ft[6]; DWORD sz_hi, sz_lo, r0, r1; WCHAR name[260]; WCHAR alt[14];
    };
    std::vector<std::u16string> work;
    std::vector<std::u16string> subdirs;
    std::set<std::pair<dev_t, ino_t>> visited;
    if (!tt::try_vec_grow(work, 1)) return false;
    work.push_back(root_rel);
    while (!work.empty()) {
        std::u16string rel = std::move(work.back());
        work.pop_back();
        if (char *up = tt_win_to_unix(tt_u16_to_utf8(src + rel).c_str())) {
            struct stat st;
            bool dup = false;
            if (stat(up, &st) == 0) {
                if (visited.find({ st.st_dev, st.st_ino }) != visited.end()) {
                    dup = true;
                } else {
                    if (!tt::try_alloc_probe(sizeof(std::pair<dev_t, ino_t>) + 64u)) { free(up); return false; }
                    visited.insert({ st.st_dev, st.st_ino });
                }
            }
            free(up);
            if (dup) return false;
        }
        FindDataW_ fd = {};
        HANDLE h = fff((const WCHAR *)(src + rel + u"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) return false;
        bool ok = true;
        subdirs.clear();
        do {
            std::u16string nm((const char16_t *)fd.name);
            if (nm == u"." || nm == u"..") continue;
            const std::u16string r = rel + u"\\" + nm;
            const DWORD there = gfa((const WCHAR *)(dst + r).c_str());
            ok = tt_is_safe_win_child_name(nm) && !(fd.attrs & 0x400u /* FILE_ATTRIBUTE_REPARSE_POINT */) &&
                 (there == 0xFFFFFFFFu || (fd.attrs & there & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */));
            if (!ok) break;
            if (!tt::try_vec_grow(items, items.size() + 1)) { ok = false; break; }
            items.push_back({ r, (fd.attrs & 0x10u) != 0 });
            if (fd.attrs & 0x10u) {
                if (!tt::try_vec_grow(subdirs, subdirs.size() + 1)) { ok = false; break; }
                subdirs.push_back(r);
            }
        } while (fnf(h, &fd));
        if (ok && gle() != 18u /* ERROR_NO_MORE_FILES */) ok = false;   /* the listing broke off */
        fc(h);
        if (!ok) return false;
        if (!subdirs.empty()) {
            if (!tt::try_vec_grow(work, work.size() + subdirs.size())) return false;
            for (size_t i = subdirs.size(); i-- > 0; ) work.push_back(std::move(subdirs[i]));
        }
    }
    return true;
}

/* true: everything in src is in dst too; nothing in dst was overwritten */
static bool kf_copy_tree(const std::u16string &src, const std::u16string &dst)
{
    std::vector<KfItem> items;
    if (tt_host_protected((const WCHAR *)src.c_str()) || tt_host_protected((const WCHAR *)dst.c_str()) || kf_nested(src, dst)) return false;
    auto cfw = tt_copy_file_over;
    if (!cfw || !kf_list_tree(src, dst, {}, items)) return false;
    kf_ensure_dir(dst);
    if (!kf_dir_exists(dst)) return false;
    for (const KfItem &i : items) {
        const std::u16string to = dst + i.rel;
        if (i.is_dir) {
            kf_ensure_dir(to);
            if (!kf_dir_exists(to)) return false;
        } else if (!cfw((const WCHAR *)(src + i.rel).c_str(), (const WCHAR *)to.c_str(), TRUE /* fail if it exists */)) return false;
    }
    return true;
}

static HRESULT kf_resolve_path_locked(const GUID &id, DWORD flags, std::u16string &out)
{
    struct ChainStep {
        GUID id;
        std::u16string rel_path;
    };
    std::vector<ChainStep> chain;
    std::set<GuidKey> visited;
    GUID cur_id = id;
    DWORD cur_flags = flags;
    std::u16string resolved;
    for (;;) {
        if (visited.find(GuidKey{ cur_id }) != visited.end()) return HRESULT_ERROR_FILE_NOT_FOUND_;
        if (!tt::try_alloc_probe(sizeof(GuidKey) + 64u)) return E_OUTOFMEMORY;
        visited.insert(GuidKey{ cur_id });
        auto it = g_custom_kfs.find(GuidKey{ cur_id });
        if (it == g_custom_kfs.end()) {
            /* Try builtin via SHGetKnownFolderPath (unlock around external call) */
            pthread_mutex_unlock(&g_kf_mu);
            auto fn = lookup_api<HRESULT (WINAPI *)(const GUID *, DWORD, HANDLE, WCHAR **), "shell32", "SHGetKnownFolderPath">();
            WCHAR *p = nullptr;
            HRESULT hr = fn ? fn(&cur_id, cur_flags, nullptr, &p) : E_FAIL;
            if (hr >= 0 && p) { resolved = (const char16_t *)p; tt_CoTaskMemFree(p); }
            pthread_mutex_lock(&g_kf_mu);
            if (hr < 0) return hr;
            if (chain.empty()) { out = std::move(resolved); return hr; }
            if (resolved.empty()) return HRESULT_ERROR_FILE_NOT_FOUND_;
            break;
        }
        if (!it->second.current_path.empty()) {
            resolved = it->second.current_path;
            if (cur_flags & 0x8000u /* KF_FLAG_CREATE */) kf_ensure_dir(resolved);
            if (chain.empty()) { out = std::move(resolved); return S_OK; }
            break;
        }
        if (!guid_is_zero(it->second.fid_parent)) {
            if (!tt::try_vec_grow(chain, chain.size() + 1)) return E_OUTOFMEMORY;
            chain.push_back({ cur_id, it->second.rel_path });
            cur_id = it->second.fid_parent;
            cur_flags = flags & ~0x8000u;
            continue;
        }
        if (!it->second.rel_path.empty()) {
            resolved = it->second.rel_path;
            if (cur_flags & 0x8000u) kf_ensure_dir(resolved);
            if (chain.empty()) { out = std::move(resolved); return S_OK; }
            break;
        }
        return HRESULT_ERROR_FILE_NOT_FOUND_;
    }
    for (size_t i = chain.size(); i-- > 0; ) {
        if (resolved.empty()) return HRESULT_ERROR_FILE_NOT_FOUND_;
        auto it = g_custom_kfs.find(GuidKey{ chain[i].id });
        if (it == g_custom_kfs.end()) return HRESULT_ERROR_FILE_NOT_FOUND_;
        CustomKnownFolderEntry &e = it->second;
        const std::u16string &parent = resolved;
        std::u16string combined = parent;
        if (!chain[i].rel_path.empty()) {
            if (!combined.empty() && combined.back() != u'\\' && combined.back() != u'/') combined.push_back(u'\\');
            combined += chain[i].rel_path;
        }
        DWORD step_flags = (i == 0) ? flags : (flags & ~0x8000u);
        if (step_flags & 0x8000u /* KF_FLAG_CREATE */) {
            kf_ensure_dir(combined);
            e.verified_parent = parent;
            e.verified_path = combined;
            resolved = std::move(combined);
            continue;
        }
        /* Windows caches verified child path per parent location; if parent moved and child doesn't exist, fail with ERROR_FILE_NOT_FOUND */
        if (!e.verified_path.empty() && e.verified_parent == parent) {
            resolved = e.verified_path;
            continue;
        }
        if (!(step_flags & 0x4000u /* KF_FLAG_DONT_VERIFY */) && !kf_dir_exists(combined))
            return HRESULT_ERROR_FILE_NOT_FOUND_;
        e.verified_parent = parent;
        e.verified_path = combined;
        resolved = std::move(combined);
    }
    out = std::move(resolved);
    return S_OK;
}

static void kf_invalidate_children_locked(const GUID &parent_id)
{
    for (auto &kv : g_custom_kfs) {
        if (kv.second.fid_parent == parent_id) {
            kv.second.verified_parent.clear();
            kv.second.verified_path.clear();
        }
    }
}

extern "C" bool tt_custom_kf_get_path(const GUID *id, DWORD flags, WCHAR **out, HRESULT *out_hr)
{
    if (!id || !out || !out_hr) return false;
    GUID gid = *id;
    pthread_mutex_lock(&g_kf_mu);
    auto it = g_custom_kfs.find(GuidKey{ gid });
    if (it == g_custom_kfs.end()) { pthread_mutex_unlock(&g_kf_mu); return false; }
    std::u16string path;
    HRESULT hr = kf_resolve_path_locked(gid, flags, path);
    pthread_mutex_unlock(&g_kf_mu);
    if (hr < 0) { *out = nullptr; *out_hr = hr; return true; }
    WCHAR *res = co_alloc_wstr(path);
    if (!res) { WCHAR *nil = nullptr; (void)tt_probe_poke_copy(out, &nil, sizeof(nil)); *out_hr = E_OUTOFMEMORY; return true; }
    if (!tt_probe_poke_copy(out, &res, sizeof(res))) { tt_CoTaskMemFree(res); *out_hr = E_POINTER; return true; }
    *out_hr = S_OK;
    return true;
}

/* a folder Windows knows: its value in "User Shell Folders" (read by SHGetFolderPath and SHGetKnownFolderPath) and the resolved
 * copy in "Shell Folders". Only a folder that has such a value can move; Windows, System and Program Files cannot. */
static HRESULT kf_set_builtin_path(const KnownFolderDesc &kf, HANDLE tok, const std::u16string &path)
{
    static constexpr char16_t usf[] = u"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders";
    static constexpr char16_t sf[] = u"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders";
    char profile[260 * 4];
    if (kf.category == 1 || kf.category == 2 || tok == (HANDLE)(LONG_PTR)-1 /* the Default User */ ||
        tt_service_profile_root_u8(tok ? tok : (HANDLE)(LONG_PTR)-6, profile, sizeof profile))   /* its folders are not in the registry */
        return (HRESULT)0x80070005u;   /* E_ACCESSDENIED */
    auto get = lookup_api<LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *), "advapi32", "RegGetValueW">();
    auto set = lookup_api<LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, const void *, DWORD), "advapi32", "RegSetKeyValueW">();
    auto expand = lookup_api<DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD), "kernel32", "ExpandEnvironmentStringsW">();
    if (!get || !set || !expand) return E_FAIL;
    WCHAR full[260];
    const DWORD n = expand((const WCHAR *)path.c_str(), full, 260);
    if (!n || n > 260) return (HRESULT)0x800700CEu;   /* ERROR_FILENAME_EXCED_RANGE: SHGetFolderPath could not return it */
    const std::u16string name = kf.csidl >= 0 ? kf.name : tt_guid_format_w(kf.id);
    HANDLE root = (HANDLE)(ULONG_PTR)(kf.category == 3 ? 0x80000002u : 0x80000001u);
    tt_reg_system reg_sys_;   /* the shell's own keys, as its lookup reads them */
    if (get(root, (const WCHAR *)usf, (const WCHAR *)name.c_str(), 0xFFFF, nullptr, nullptr, nullptr)) return (HRESULT)0x80070005u;
    LONG e = set(root, (const WCHAR *)usf, (const WCHAR *)name.c_str(), 2 /* REG_EXPAND_SZ */, path.c_str(), (DWORD)((path.size() + 1) * sizeof(WCHAR)));
    if (e) return (HRESULT)(0x80070000u | ((DWORD)e & 0xFFFF));
    set(root, (const WCHAR *)sf, (const WCHAR *)name.c_str(), 1 /* REG_SZ */, full, n * (DWORD)sizeof(WCHAR));
    return S_OK;
}
/* the one setter of SHSetKnownFolderPath, SHSetFolderPath (id nullptr: csidl), IKnownFolder::SetPath and IKnownFolderManager::Redirect */
extern "C" HRESULT tt_kf_set_path(const GUID *id, int csidl, HANDLE tok, const WCHAR *pszPath)
{
    std::u16string s;
    if (!tt_read_guest_wstr(pszPath, s) || s.empty()) return E_INVALIDARG;
    if (csidl == 0x10 /* CSIDL_DESKTOPDIRECTORY */) csidl = 0;
    GUID gid = id ? *id : GUID{};
    for (const auto &kf : kKnownFolders)
        if (id ? kf.id == gid : kf.csidl == csidl) {
            HRESULT hr = kf_set_builtin_path(kf, tok, s);
            pthread_mutex_lock(&g_kf_mu);
            if (hr >= 0) kf_invalidate_children_locked(kf.id);
            pthread_mutex_unlock(&g_kf_mu);
            return hr;
        }
    HRESULT hr = (HRESULT)0x80070005u;   /* E_ACCESSDENIED */
    pthread_mutex_lock(&g_kf_mu);
    auto it = id ? g_custom_kfs.find(GuidKey{ gid }) : g_custom_kfs.end();
    if (it != g_custom_kfs.end()) {
        if (it->second.category == 1 || it->second.category == 2) hr = E_INVALIDARG;
        else {
            it->second.current_path = std::move(s);
            kf_invalidate_children_locked(gid);
            hr = S_OK;
        }
    }
    pthread_mutex_unlock(&g_kf_mu);
    return hr;
}

class KnownFolderImpl final : public IKnownFolder_ {
    LONG refs_ = 1;
    GUID id_;
    int32_t category_;
    std::u16string name_;
    std::u16string rel_path_;
    std::u16string parsing_name_;
    DWORD attrs_;
    GUID parent_;
    bool is_custom_;
    ~KnownFolderImpl() = default;
public:
    KnownFolderImpl(const GUID &id, int32_t cat, std::u16string nm, std::u16string rel = {},
                    std::u16string parsing = {}, DWORD attrs = 0, const GUID &parent = {}, bool is_custom = false)
        : id_(id), category_(cat), name_(std::move(nm)), rel_path_(std::move(rel)),
          parsing_name_(std::move(parsing)), attrs_(attrs), parent_(parent), is_custom_(is_custom) {}

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IKnownFolder_) {
            return p2_addref_poke(ppv, static_cast<IKnownFolder_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }

    HRESULT WINAPI GetId(GUID *pkfid) override
    {
        if (!tt_probe_write_obj(pkfid)) return E_POINTER;
        *pkfid = id_;
        return S_OK;
    }
    HRESULT WINAPI GetCategory(int32_t *pCategory) override
    {
        if (!tt_probe_write_obj(pCategory)) return E_POINTER;
        *pCategory = category_;
        return S_OK;
    }
    HRESULT WINAPI GetPath(DWORD dwFlags, WCHAR **ppszPath) override
    {
        if (!tt_probe_out_ptr((void **)ppszPath)) return E_POINTER;
        if (is_custom_) {
            HRESULT hr = HRESULT_ERROR_FILE_NOT_FOUND_;
            tt_custom_kf_get_path(&id_, dwFlags, ppszPath, &hr);
            return hr;
        }
        auto fn = lookup_api<HRESULT (WINAPI *)(const GUID *, DWORD, HANDLE, WCHAR **), "shell32", "SHGetKnownFolderPath">();
        if (!fn) return E_FAIL;
        return fn(&id_, dwFlags, nullptr, ppszPath);
    }
    HRESULT WINAPI SetPath(DWORD, const WCHAR *pszPath) override
    {
        if (category_ == 1 || category_ == 2) return E_INVALIDARG;
        std::u16string s;
        if (!tt_read_guest_wstr(pszPath, s) || s.empty()) return E_INVALIDARG;
        return tt_kf_set_path(&id_, 0, nullptr, pszPath);
    }
    HRESULT WINAPI GetShellItem(DWORD dwFlags, const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        WCHAR *path = nullptr;
        HRESULT hr = GetPath(dwFlags, &path);
        if (hr < 0 || !path) return hr < 0 ? hr : E_FAIL;
        auto fn = lookup_api<HRESULT (WINAPI *)(const WCHAR *, void *, const GUID *, void **), "shell32", "SHCreateItemFromParsingName">();
        hr = fn ? fn(path, nullptr, &id, ppv) : E_NOTIMPL;
        tt_CoTaskMemFree(path);
        return hr;
    }
    HRESULT WINAPI GetIDList(DWORD dwFlags, void **ppidl) override
    {
        if (!tt_probe_out_ptr(ppidl)) return E_POINTER;
        auto fn = lookup_api<HRESULT (WINAPI *)(const GUID *, DWORD, HANDLE, void **), "shell32", "SHGetKnownFolderIDList">();
        return fn ? fn(&id_, dwFlags, nullptr, ppidl) : E_NOTIMPL;
    }
    HRESULT WINAPI GetFolderType(GUID *pftid) override
    {
        if (!tt_probe_write_obj(pftid)) return E_POINTER;
        memset(pftid, 0, sizeof(GUID));
        return S_OK;
    }
    HRESULT WINAPI GetRedirectionCapabilities(DWORD *pCaps) override
    {
        if (!tt_probe_write_obj(pCaps)) return E_POINTER;
        *pCaps = (category_ == 3 || category_ == 4) ? 0x1u /* KF_REDIRECTION_CAPABILITIES_ALLOW_ALL */ : 0u;
        return S_OK;
    }
    HRESULT WINAPI GetFolderDefinition(KNOWNFOLDER_DEFINITION_ *pKFD) override
    {
        if (!tt_probe_write_obj(pKFD)) return E_POINTER;
        memset(pKFD, 0, sizeof(*pKFD));
        WCHAR *nm = co_alloc_wstr(name_);
        if (!nm) return E_OUTOFMEMORY;
        WCHAR *desc = co_alloc_wstr(name_);
        if (!desc) { tt_CoTaskMemFree(nm); return E_OUTOFMEMORY; }
        pKFD->category = category_;
        pKFD->pszName = nm;
        pKFD->pszDescription = desc;
        if (!rel_path_.empty()) pKFD->pszRelativePath = co_alloc_wstr(rel_path_);
        if (!parsing_name_.empty()) pKFD->pszParsingName = co_alloc_wstr(parsing_name_);
        pKFD->dwAttributes = attrs_;
        GUID fp = parent_;
        if (is_custom_) {
            pthread_mutex_lock(&g_kf_mu);
            auto it = g_custom_kfs.find(GuidKey{ id_ });
            if (it != g_custom_kfs.end()) fp = it->second.fid_parent;
            pthread_mutex_unlock(&g_kf_mu);
        }
        pKFD->fidParent = fp;
        return S_OK;
    }
};

class KnownFolderManagerImpl final : public IKnownFolderManager_ {
    LONG refs_ = 1;
    ~KnownFolderManagerImpl() = default;
    static KnownFolderImpl *make_builtin(const KnownFolderDesc &kf)
    {
        return new (std::nothrow) KnownFolderImpl(
            kf.id, kf.category, kf.name,
            kf.rel_path ? std::u16string(kf.rel_path) : std::u16string(),
            kf.parsing_name ? std::u16string(kf.parsing_name) : std::u16string(),
            kf.attrs, kf.parent, false);
    }
    static KnownFolderImpl *make_custom(const GUID &id, const CustomKnownFolderEntry &cf)
    {
        return new (std::nothrow) KnownFolderImpl(id, cf.category, cf.name, cf.rel_path, cf.parsing_name, cf.attrs, cf.fid_parent, true);
    }
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IKnownFolderManager_) {
            return p2_addref_poke(ppv, static_cast<IKnownFolderManager_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }

    HRESULT WINAPI FolderIdFromCsidl(int32_t nCsidl, GUID *pfid) override
    {
        if (!tt_probe_write_obj(pfid)) return E_POINTER;
        int32_t base = nCsidl & 0x00FF;
        if (base == 0x10) base = 0x00; /* CSIDL_DESKTOPDIRECTORY -> FOLDERID_Desktop */
        for (const auto &kf : kKnownFolders) {
            if (kf.csidl >= 0 && kf.csidl == base) {
                *pfid = kf.id;
                return S_OK;
            }
        }
        return E_INVALIDARG;
    }
    HRESULT WINAPI FolderIdToCsidl(const GUID &rfid, int32_t *pnCsidl) override
    {
        if (!tt_probe_write_obj(pnCsidl)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(rfid, &id)) return E_INVALIDARG;
        for (const auto &kf : kKnownFolders) {
            if (kf.id == id && kf.csidl >= 0) {
                *pnCsidl = kf.csidl;
                return S_OK;
            }
        }
        return E_INVALIDARG;
    }
    HRESULT WINAPI GetFolderIds(GUID **ppKFId, UINT *pCount) override
    {
        if (!tt_probe_out_ptr((void **)ppKFId) || !tt_probe_write_obj(pCount)) return E_POINTER;
        *pCount = 0;
        std::vector<GUID> ids;
        constexpr size_t kBuiltinCount = sizeof(kKnownFolders) / sizeof(kKnownFolders[0]);
        pthread_mutex_lock(&g_kf_mu);
        size_t total_ids = 0;
        if (!tt::checked_add(kBuiltinCount, g_custom_kfs.size(), &total_ids) || !tt::try_vec_grow(ids, total_ids)) {
            pthread_mutex_unlock(&g_kf_mu);
            return E_OUTOFMEMORY;
        }
        for (const auto &kf : kKnownFolders) ids.push_back(kf.id);
        for (const auto &kv : g_custom_kfs) ids.push_back(kv.first.g);
        pthread_mutex_unlock(&g_kf_mu);
        size_t bytes = 0;
        if (!tt::checked_mul(ids.size(), sizeof(GUID), &bytes)) return E_OUTOFMEMORY;
        GUID *arr = (GUID *)tt_CoTaskMemAlloc(bytes ? bytes : sizeof(GUID));
        if (!arr) return E_OUTOFMEMORY;
        if (bytes) memcpy(arr, ids.data(), bytes);
        UINT cnt = (UINT)ids.size();
        if (!p2_poke(pCount, cnt) || !p2_poke(ppKFId, arr)) {
            tt_CoTaskMemFree(arr);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetFolder(const GUID &rfid, IKnownFolder_ **ppkf) override
    {
        if (!tt_probe_out_ptr((void **)ppkf)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(rfid, &id)) return E_INVALIDARG;
        for (const auto &kf : kKnownFolders) {
            if (kf.id == id) {
                return p2_publish_com(ppkf, make_builtin(kf));
            }
        }
        pthread_mutex_lock(&g_kf_mu);
        auto it = g_custom_kfs.find(GuidKey{ id });
        if (it != g_custom_kfs.end()) {
            auto cf = it->second;
            pthread_mutex_unlock(&g_kf_mu);
            return p2_publish_com(ppkf, make_custom(id, cf));
        }
        pthread_mutex_unlock(&g_kf_mu);
        return HRESULT_ERROR_FILE_NOT_FOUND_;
    }
    HRESULT WINAPI GetFolderByName(const WCHAR *pszCanonicalName, IKnownFolder_ **ppkf) override
    {
        if (!tt_probe_out_ptr((void **)ppkf)) return E_POINTER;
        std::u16string nm;
        if (!tt_read_guest_wstr(pszCanonicalName, nm) || nm.empty()) return E_INVALIDARG;
        std::u16string low = to_lower_u16(nm);
        for (const auto &kf : kKnownFolders) {
            if (to_lower_u16(kf.name) == low || (low == u"documents" && kf.csidl == 0x05)) {
                return p2_publish_com(ppkf, make_builtin(kf));
            }
        }
        pthread_mutex_lock(&g_kf_mu);
        for (const auto &kv : g_custom_kfs) {
            if (tt_u16_ieq(kv.second.name, low)) {
                GUID id = kv.first.g;
                auto cf = kv.second;
                pthread_mutex_unlock(&g_kf_mu);
                return p2_publish_com(ppkf, make_custom(id, cf));
            }
        }
        pthread_mutex_unlock(&g_kf_mu);
        return HRESULT_ERROR_FILE_NOT_FOUND_;
    }
    HRESULT WINAPI RegisterFolder(const GUID &rfid, const KNOWNFOLDER_DEFINITION_ *pKFD) override
    {
        GUID id;
        if (!tt_probe_guid_ref(rfid, &id) || !tt_probe_read_obj(pKFD)) return E_INVALIDARG;
        std::u16string nm, desc, rp, pn;
        if (!tt_read_guest_wstr(pKFD->pszName, nm) || nm.empty()) return E_INVALIDARG;
        if (pKFD->pszDescription && !tt_read_guest_wstr(pKFD->pszDescription, desc)) return E_INVALIDARG;
        if (pKFD->pszRelativePath && !tt_read_guest_wstr(pKFD->pszRelativePath, rp)) return E_INVALIDARG;
        if (pKFD->pszParsingName && !tt_read_guest_wstr(pKFD->pszParsingName, pn)) return E_INVALIDARG;
        CustomKnownFolderEntry entry;
        entry.category = pKFD->category;
        entry.name = std::move(nm);
        entry.desc = std::move(desc);
        entry.fid_parent = pKFD->fidParent;
        entry.rel_path = std::move(rp);
        entry.parsing_name = std::move(pn);
        entry.attrs = pKFD->dwAttributes;
        pthread_mutex_lock(&g_kf_mu);
        auto it = g_custom_kfs.find(GuidKey{ id });
        if (it != g_custom_kfs.end()) {
            it->second = std::move(entry);
        } else {
            if (!tt::try_alloc_probe(sizeof(decltype(g_custom_kfs)::value_type) + sizeof(void *) * 4u + 64u)) {
                pthread_mutex_unlock(&g_kf_mu);
                return E_OUTOFMEMORY;
            }
            g_custom_kfs.emplace(GuidKey{ id }, std::move(entry));
        }
        pthread_mutex_unlock(&g_kf_mu);
        return S_OK;
    }
    HRESULT WINAPI UnregisterFolder(const GUID &rfid) override
    {
        GUID id;
        if (!tt_probe_guid_ref(rfid, &id)) return E_INVALIDARG;
        pthread_mutex_lock(&g_kf_mu);
        size_t n = g_custom_kfs.erase(GuidKey{ id });
        pthread_mutex_unlock(&g_kf_mu);
        return n ? S_OK : HRESULT_ERROR_FILE_NOT_FOUND_;
    }
    static bool try_normalize_kf_path(const std::u16string &src, std::u16string &out)
    {
        size_t n = src.size();
        while (n > 3 && (src[n - 1] == u'\\' || src[n - 1] == u'/')) n--;
        out.clear();
        if (!tt::try_str_reserve(out, n)) return false;
        out.resize(n);
        for (size_t i = 0; i < n; i++) {
            char16_t c = src[i];
            if (c == u'/') c = u'\\';
            else if (c >= u'A' && c <= u'Z') c = (char16_t)(c - u'A' + u'a');
            out[i] = c;
        }
        return true;
    }
    static std::u16string normalize_kf_path(std::u16string s)
    {
        std::u16string out;
        (void)try_normalize_kf_path(s, out);
        return out;
    }

    HRESULT WINAPI FindFolderFromPath(const WCHAR *pszPath, int32_t mode, IKnownFolder_ **ppkf) override
    {
        if (!tt_probe_out_ptr((void **)ppkf)) return E_POINTER;
        std::u16string target;
        if (!tt_read_guest_wstr(pszPath, target) || target.empty()) return E_INVALIDARG;
        std::u16string ltarget = normalize_kf_path(std::move(target));
        auto fn = lookup_api<HRESULT (WINAPI *)(const GUID *, DWORD, HANDLE, WCHAR **), "shell32", "SHGetKnownFolderPath">();

        bool has_best = false;
        size_t best_len = 0;
        const KnownFolderDesc *best_builtin = nullptr;
        GUID best_custom_id = {};
        CustomKnownFolderEntry best_custom;

        if (fn) {
            for (const auto &kf : kKnownFolders) {
                WCHAR *p = nullptr;
                if (fn(&kf.id, 0, nullptr, &p) == S_OK && p) {
                    std::u16string kp((const char16_t *)p);
                    tt_CoTaskMemFree(p);
                    std::u16string lkp = normalize_kf_path(std::move(kp));
                    if (lkp == ltarget) {
                        return p2_publish_com(ppkf, make_builtin(kf));
                    }
                    if (mode == 1 /* FFFP_NEARESTPARENTMATCH */ && ltarget.size() > lkp.size() &&
                        ltarget.compare(0, lkp.size(), lkp) == 0 && ltarget[lkp.size()] == u'\\') {
                        if (lkp.size() > best_len) {
                            has_best = true; best_len = lkp.size();
                            best_builtin = &kf;
                        }
                    }
                }
            }
        }

        auto copy_kf_entry = [](const CustomKnownFolderEntry &src, CustomKnownFolderEntry &dst) -> bool {
            dst.category = src.category;
            dst.fid_parent = src.fid_parent;
            dst.attrs = src.attrs;
            if (!tt::try_str_reserve(dst.name, src.name.size()) ||
                !tt::try_str_reserve(dst.desc, src.desc.size()) ||
                !tt::try_str_reserve(dst.rel_path, src.rel_path.size()) ||
                !tt::try_str_reserve(dst.parsing_name, src.parsing_name.size()) ||
                !tt::try_str_reserve(dst.current_path, src.current_path.size()) ||
                !tt::try_str_reserve(dst.verified_parent, src.verified_parent.size()) ||
                !tt::try_str_reserve(dst.verified_path, src.verified_path.size()))
                return false;
            dst.name = src.name;
            dst.desc = src.desc;
            dst.rel_path = src.rel_path;
            dst.parsing_name = src.parsing_name;
            dst.current_path = src.current_path;
            dst.verified_parent = src.verified_parent;
            dst.verified_path = src.verified_path;
            return true;
        };
        std::vector<std::pair<GUID, std::pair<CustomKnownFolderEntry, std::u16string>>> custom_snap;
        pthread_mutex_lock(&g_kf_mu);
        if (!tt::try_vec_grow(custom_snap, g_custom_kfs.size())) {
            pthread_mutex_unlock(&g_kf_mu);
            return E_OUTOFMEMORY;
        }
        for (const auto &kv : g_custom_kfs) {
            std::u16string resolved;
            if (kf_resolve_path_locked(kv.first.g, 0x4000u /* KF_FLAG_DONT_VERIFY */, resolved) >= 0 && !resolved.empty()) {
                CustomKnownFolderEntry cp;
                if (!copy_kf_entry(kv.second, cp)) {
                    pthread_mutex_unlock(&g_kf_mu);
                    return E_OUTOFMEMORY;
                }
                custom_snap.push_back({ kv.first.g, { std::move(cp), std::move(resolved) } });
            }
        }
        pthread_mutex_unlock(&g_kf_mu);
        for (const auto &kv : custom_snap) {
            std::u16string lkp = normalize_kf_path(kv.second.second);
            if (lkp == ltarget) {
                return p2_publish_com(ppkf, make_custom(kv.first, kv.second.first));
            }
            if (mode == 1 /* FFFP_NEARESTPARENTMATCH */ && ltarget.size() > lkp.size() &&
                ltarget.compare(0, lkp.size(), lkp) == 0 && ltarget[lkp.size()] == u'\\') {
                if (lkp.size() > best_len) {
                    has_best = true; best_len = lkp.size();
                    best_builtin = nullptr;
                    best_custom_id = kv.first;
                    best_custom = kv.second.first;
                }
            }
        }

        if (has_best) {
            auto *obj = best_builtin ? make_builtin(*best_builtin) : make_custom(best_custom_id, best_custom);
            return p2_publish_com(ppkf, obj);
        }
        return HRESULT_ERROR_FILE_NOT_FOUND_;
    }
    HRESULT WINAPI FindFolderFromIDList(const void *pidl, IKnownFolder_ **ppkf) override
    {
        if (!tt_probe_out_ptr((void **)ppkf)) return E_POINTER;
        if (!pidl) return E_INVALIDARG;
        std::u16string path;
        if (pidl_to_path_u16(pidl, path)) return FindFolderFromPath(reinterpret_cast<const WCHAR *>(path.c_str()), 0, ppkf);
        return HRESULT_ERROR_FILE_NOT_FOUND_;
    }
    HRESULT WINAPI Redirect(const GUID &rfid, HWND, DWORD flags, const WCHAR *pszTargetPath, UINT, const GUID *, WCHAR **ppszError) override
    {
        if (ppszError && !tt_probe_out_ptr((void **)ppszError)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(rfid, &id)) return E_INVALIDARG;
        std::u16string target;
        if (!tt_read_guest_wstr(pszTargetPath, target) || target.empty()) return E_INVALIDARG;
        auto expand = lookup_api<DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD), "kernel32", "ExpandEnvironmentStringsW">();
        auto full = lookup_api<DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **), "kernel32", "GetFullPathNameW">();
        std::vector<WCHAR> exp;
        DWORD n = 0;
        if (expand) {
            DWORD cap = expand(reinterpret_cast<const WCHAR *>(target.c_str()), nullptr, 0);
            for (int tries = 0; tries < 4 && cap > 0; tries++) {
                if (!tt::try_vec_grow(exp, cap)) return E_OUTOFMEMORY;
                exp.resize(cap);
                DWORD got = expand(reinterpret_cast<const WCHAR *>(target.c_str()), exp.data(), cap);
                if (!got) { n = 0; break; }
                if (got <= cap) { n = got; break; }
                cap = got;
            }
        }

        pthread_mutex_lock(&g_kf_mu);
        auto it = g_custom_kfs.find(GuidKey{ id });
        const bool custom = it != g_custom_kfs.end();
        int32_t category = custom ? it->second.category : 0;
        for (const auto &kf : kKnownFolders) if (kf.id == id) category = kf.category;
        if (!category || category == 1 || category == 2) {
            pthread_mutex_unlock(&g_kf_mu);
            return category ? E_INVALIDARG : HRESULT_ERROR_FILE_NOT_FOUND_;
        }
        std::u16string old_path;
        kf_resolve_path_locked(id, 0x4000u /* KF_FLAG_DONT_VERIFY */, old_path);
        pthread_mutex_unlock(&g_kf_mu);
        if (!n || (!custom && n > 260u)) return (HRESULT)0x800700CEu;   /* ERROR_FILENAME_EXCED_RANGE, as the setter says */

        if ((flags & 0x200u /* KF_REDIRECT_COPY_CONTENTS */) && kf_dir_exists(old_path)) {
            const bool absolute = (n > 3 && exp[1] == ':' && (exp[2] == '\\' || exp[2] == '/')) || (n > 2 && exp[0] == '\\' && exp[1] == '\\');
            std::vector<WCHAR> dir;
            DWORD len = 0;
            if (absolute && full) {
                DWORD cap = full(exp.data(), 0, nullptr, nullptr);
                for (int tries = 0; tries < 4 && cap > 0; tries++) {
                    if (!tt::try_vec_grow(dir, cap)) return E_OUTOFMEMORY;
                    dir.resize(cap);
                    DWORD got = full(exp.data(), cap, dir.data(), nullptr);
                    if (!got) { len = 0; break; }
                    if (got < cap) { len = got; break; }
                    cap = got;
                }
            }
            if (!len) return E_FAIL;
            std::u16string to, norm_old, norm_to;
            if (!tt::try_str_reserve(to, len)) return E_OUTOFMEMORY;
            to.assign(reinterpret_cast<const char16_t *>(dir.data()), len);
            if (!try_normalize_kf_path(old_path, norm_old) || !try_normalize_kf_path(to, norm_to)) return E_OUTOFMEMORY;
            if (norm_old != norm_to && !kf_copy_tree(old_path, to)) return E_FAIL;   /* the folder stays where its files are */
        }
        /* KF_REDIRECT_DEL_SOURCE_CONTENTS (0x400) deletes nothing: CopyFileW neither syncs nor keeps named streams, so the originals stay (KF-DEL in scans/bugs.tsv) */
        return tt_kf_set_path(&id, 0, nullptr, custom ? exp.data() : (const WCHAR *)target.c_str());
    }
};

/* ---- 8.7 Shell / ShellDispatchInproc, ShellFolderView / ShellFolderViewOC, ShellItem, Virtual Shell Folders ---- */

struct ITypeInfo_p2 : tt::IUnknown {
    virtual HRESULT WINAPI GetTypeAttr(void **ppTypeAttr) = 0;
    virtual HRESULT WINAPI GetTypeComp(void **ppTComp) = 0;
    virtual HRESULT WINAPI GetFuncDesc(UINT index, void **ppFuncDesc) = 0;
    virtual HRESULT WINAPI GetVarDesc(UINT index, void **ppVarDesc) = 0;
    virtual HRESULT WINAPI GetNames(LONG memid, BSTR *rgBstrNames, UINT cMaxNames, UINT *pcNames) = 0;
    virtual HRESULT WINAPI GetRefTypeOfImplType(UINT index, DWORD *pRefType) = 0;
    virtual HRESULT WINAPI GetImplTypeFlags(UINT index, int *pImplTypeFlags) = 0;
    virtual HRESULT WINAPI GetIDsOfNames(WCHAR **rgszNames, UINT cNames, LONG *pMemId) = 0;
    virtual HRESULT WINAPI Invoke(void *pvInstance, LONG memid, WORD wFlags, void *pDispParams, VARIANT *pVarResult, void *pExcepInfo, UINT *puArgErr) = 0;
    virtual HRESULT WINAPI GetDocumentation(LONG memid, BSTR *pBstrName, BSTR *pBstrDocString, DWORD *pdwHelpContext, BSTR *pBstrHelpFile) = 0;
    virtual HRESULT WINAPI GetDllEntry(LONG memid, int invKind, BSTR *pBstrDllName, BSTR *pBstrName, WORD *pwOrdinal) = 0;
    virtual HRESULT WINAPI GetRefTypeInfo(DWORD hRefType, ITypeInfo_p2 **ppTInfo) = 0;
    virtual HRESULT WINAPI AddressOfMember(LONG memid, int invKind, void **ppv) = 0;
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *pUnkOuter, const GUID &riid, void **ppvObj) = 0;
    virtual HRESULT WINAPI GetMops(LONG memid, BSTR *pBstrMops) = 0;
    virtual HRESULT WINAPI GetContainingTypeLib(void **ppTLib, UINT *pIndex) = 0;
    virtual void WINAPI ReleaseTypeAttr(void *pTypeAttr) = 0;
    virtual void WINAPI ReleaseFuncDesc(void *pFuncDesc) = 0;
    virtual void WINAPI ReleaseVarDesc(void *pVarDesc) = 0;
};

struct TYPEATTR_p2 {
    GUID guid;
    LCID lcid;
    DWORD dwReserved;
    LONG memidConstructor;
    LONG memidDestructor;
    WCHAR *lpstrSchema;
    ULONG cbSizeInstance;
    int typekind;
    WORD cFuncs, cVars, cImplTypes, cbSizeVft, cbAlignment, wTypeFlags, wMajorVerNum, wMinorVerNum;
    struct { void *ptr; WORD vt; } tdescAlias;
    struct { ULONG_PTR dwReserved; WORD wIDLFlags; } idldescType;
};
static_assert(sizeof(TYPEATTR_p2) == (TT_64 ? 96 : 76));

class MinimalTypeInfoImpl final : public ITypeInfo_p2 {
    struct TypeCompTearOff final : tt::IUnknown {
        MinimalTypeInfoImpl *owner_;
        explicit TypeCompTearOff(MinimalTypeInfoImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        virtual HRESULT WINAPI Bind(WCHAR *szName, ULONG, WORD, void **ppTInfo, int *pDescKind, void *pBindPtr)
        {
            if (!szName || !tt_probe_out_ptr(ppTInfo) || !tt_probe_write_obj(pDescKind)) return E_INVALIDARG;
            if (!pBindPtr || !tt_mem_writable(pBindPtr, sizeof(void *))) return E_INVALIDARG;
            *pDescKind = 0; /* DESCKIND_NONE */
            memset(pBindPtr, 0, sizeof(void *));
            return S_OK;
        }
        virtual HRESULT WINAPI BindType(WCHAR *szName, ULONG, void **ppTInfo, void **ppTComp)
        {
            if (!szName || !tt_probe_out_ptr(ppTInfo) || !tt_probe_out_ptr(ppTComp)) return E_INVALIDARG;
            return S_OK;
        }
    };
    LONG refs_ = 1;
    GUID guid_;
    const char16_t *name_;
    const tt::DispTable *table_;
    TypeCompTearOff tc_{ this };
    ~MinimalTypeInfoImpl() = default;
public:
    explicit MinimalTypeInfoImpl(const GUID &g, const char16_t *name = u"IShellDispatch",
                                 const tt::DispTable *table = nullptr)
        : guid_(g), name_(name ? name : u"IShellDispatch"), table_(table) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        static constexpr GUID kIID_ITypeComp = { 0x00020403, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        if (id == IID_IUnknown || id == IID_ITypeInfo_p2) {
            return p2_addref_poke(ppv, static_cast<ITypeInfo_p2 *>(this), this);
        }
        if (id == kIID_ITypeComp) {
            return p2_addref_poke(ppv, &tc_, this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetTypeAttr(void **ppTypeAttr) override
    {
        if (!tt_probe_out_ptr(ppTypeAttr)) return E_POINTER;
        TYPEATTR_p2 *ta = (TYPEATTR_p2 *)tt_heap_alloc(sizeof(TYPEATTR_p2), true);
        if (!ta) return E_OUTOFMEMORY;
        ta->guid = guid_;
        ta->memidConstructor = -1 /* MEMBERID_NIL */;
        ta->memidDestructor = -1 /* MEMBERID_NIL */;
        ta->typekind = 4 /* TKIND_DISPATCH */;
        ta->cbAlignment = (WORD)sizeof(void *);
        if (!tt_probe_poke_copy(ppTypeAttr, &ta, sizeof(ta))) {
            tt_heap_free(ta);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetTypeComp(void **p) override
    {
        if (!tt_probe_out_ptr(p)) return E_POINTER;
        void *tc_ptr = &tc_;
        AddRef();
        if (!tt_probe_poke_copy(p, &tc_ptr, sizeof(tc_ptr))) {
            Release();
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetFuncDesc(UINT, void **p) override { if (!tt_probe_out_ptr(p)) return E_POINTER; return (HRESULT)0x8002802Bu; /* TYPE_E_ELEMENTNOTFOUND */ }
    HRESULT WINAPI GetVarDesc(UINT, void **p) override { if (!tt_probe_out_ptr(p)) return E_POINTER; return (HRESULT)0x8002802Bu; }
    HRESULT WINAPI GetNames(LONG, BSTR *, UINT, UINT *pcNames) override
    {
        if (pcNames) { if (!tt_probe_write_obj(pcNames)) return E_POINTER; *pcNames = 0; }
        return (HRESULT)0x8002802Bu;
    }
    HRESULT WINAPI GetRefTypeOfImplType(UINT, DWORD *pRef) override
    {
        if (pRef) { if (!tt_probe_write_obj(pRef)) return E_POINTER; *pRef = 0; }
        return (HRESULT)0x8002802Bu;
    }
    HRESULT WINAPI GetImplTypeFlags(UINT, int *pFlags) override
    {
        if (pFlags) { if (!tt_probe_write_obj(pFlags)) return E_POINTER; *pFlags = 0; }
        return (HRESULT)0x8002802Bu;
    }
    HRESULT WINAPI GetIDsOfNames(WCHAR **names, UINT cNames, LONG *rgMemId) override
    {
        if (!names || !rgMemId || cNames == 0) return E_INVALIDARG;
        if (table_) return tt::disp_get_ids(*table_, names, cNames, rgMemId);
        if (!tt_probe_read_array(names, cNames, sizeof(WCHAR *)) ||
            !tt_probe_write_array(rgMemId, cNames, sizeof(LONG)))
            return E_POINTER;
        for (UINT i = 0; i < cNames; i++) rgMemId[i] = -1;
        return DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI Invoke(void *pvInstance, LONG memid, WORD wFlags, void *pDispParams, VARIANT *pVarResult, void *pExcepInfo, UINT *puArgErr) override
    {
        if (!pvInstance || !pDispParams) return E_INVALIDARG;
        auto *unk = static_cast<tt::IUnknown *>(pvInstance);
        if (!guest_com_ok(unk, 3)) return E_INVALIDARG;
        IDispatch *disp = nullptr;
        HRESULT qhr = guest_qi(unk, IID_IDispatch_, (void **)&disp);
        if (qhr < 0 || !disp) return DISP_E_MEMBERNOTFOUND;
        GuestRef disp_g(disp);
        HRESULT hr = DISP_E_MEMBERNOTFOUND;
        if (guest_com_ok(disp, 7)) {
            GUID kIID_Null = {};
            tt::AppCall app;
            hr = disp->Invoke(memid, kIID_Null, 0, wFlags, (DISPPARAMS *)pDispParams, pVarResult, (EXCEPINFO *)pExcepInfo, puArgErr);
        }
        return hr;
    }
    HRESULT WINAPI GetDocumentation(LONG memid, BSTR *pName, BSTR *pDoc, DWORD *pHelp, BSTR *pHelpFile) override
    {
        if (pName && !tt_probe_out_ptr((void **)pName)) return E_POINTER;
        if (pDoc && !tt_probe_out_ptr((void **)pDoc)) return E_POINTER;
        if (pHelp) { if (!tt_probe_write_obj(pHelp)) return E_POINTER; *pHelp = 0; }
        if (pHelpFile && !tt_probe_out_ptr((void **)pHelpFile)) return E_POINTER;
        if (memid != -1 /* MEMBERID_NIL */) return (HRESULT)0x8002802Bu;
        if (pName) {
            BSTR b = tt_SysAllocString((const WCHAR *)name_);
            if (!b) return E_OUTOFMEMORY;
            if (!tt_probe_poke_copy(pName, &b, sizeof(b))) {
                tt_SysFreeString(b);
                return E_POINTER;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI GetDllEntry(LONG, int, BSTR *pDll, BSTR *pName, WORD *pOrd) override
    {
        if (pDll && !tt_probe_out_ptr((void **)pDll)) return E_POINTER;
        if (pName && !tt_probe_out_ptr((void **)pName)) return E_POINTER;
        if (pOrd) { if (!tt_probe_write_obj(pOrd)) return E_POINTER; *pOrd = 0; }
        return (HRESULT)0x800288BDu; /* TYPE_E_BADMODULEKIND */
    }
    HRESULT WINAPI GetRefTypeInfo(DWORD, ITypeInfo_p2 **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return (HRESULT)0x8002802Bu; }
    HRESULT WINAPI AddressOfMember(LONG, int, void **p) override { if (!tt_probe_out_ptr(p)) return E_POINTER; return (HRESULT)0x800288BDu; }
    HRESULT WINAPI CreateInstance(tt::IUnknown *, const GUID &, void **p) override { if (!tt_probe_out_ptr(p)) return E_POINTER; return (HRESULT)0x800288BDu; }
    HRESULT WINAPI GetMops(LONG memid, BSTR *p) override
    {
        if (!tt_probe_out_ptr((void **)p)) return E_POINTER;
        return memid == -1 ? S_OK : (HRESULT)0x8002802Bu;
    }
    HRESULT WINAPI GetContainingTypeLib(void **p, UINT *idx) override
    {
        if (p && !tt_probe_out_ptr(p)) return E_POINTER;
        if (idx) { if (!tt_probe_write_obj(idx)) return E_POINTER; *idx = 0; }
        return (HRESULT)0x8002802Bu;
    }
    void WINAPI ReleaseTypeAttr(void *p) override { if (p) tt_heap_free(p); }
    void WINAPI ReleaseFuncDesc(void *) override {}
    void WINAPI ReleaseVarDesc(void *) override {}
};

struct IEnumVARIANT_p2 : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumVARIANT_p2 **ppEnum) = 0;
};

struct FolderItemVerb_p2 : IDispatch {
    virtual HRESULT WINAPI get_Application(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI get_Parent(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI get_Name(BSTR *pbs) = 0;
    virtual HRESULT WINAPI DoIt() = 0;
};

struct FolderItemVerbs_p2 : IDispatch {
    virtual HRESULT WINAPI get_Count(LONG *plCount) = 0;
    virtual HRESULT WINAPI get_Application(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI get_Parent(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI Item(VARIANT index, FolderItemVerb_p2 **ppid) = 0;
    virtual HRESULT WINAPI _NewEnum(tt::IUnknown **ppunk) = 0;
};

struct FolderItem_p2 : IDispatch {
    virtual HRESULT WINAPI get_Application(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI get_Parent(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI get_Name(BSTR *pbs) = 0;
    virtual HRESULT WINAPI put_Name(BSTR bs) = 0;
    virtual HRESULT WINAPI get_Path(BSTR *pbs) = 0;
    virtual HRESULT WINAPI get_GetLink(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI get_GetFolder(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI get_IsLink(VARIANT_BOOL *pb) = 0;
    virtual HRESULT WINAPI get_IsFolder(VARIANT_BOOL *pb) = 0;
    virtual HRESULT WINAPI get_IsFileSystem(VARIANT_BOOL *pb) = 0;
    virtual HRESULT WINAPI get_IsBrowsable(VARIANT_BOOL *pb) = 0;
    virtual HRESULT WINAPI get_ModifyDate(DATE *pdt) = 0;
    virtual HRESULT WINAPI put_ModifyDate(DATE dt) = 0;
    virtual HRESULT WINAPI get_Size(LONG *pul) = 0;
    virtual HRESULT WINAPI get_Type(BSTR *pbs) = 0;
    virtual HRESULT WINAPI Verbs(FolderItemVerbs_p2 **ppfic) = 0;
    virtual HRESULT WINAPI InvokeVerb(VARIANT vVerb) = 0;
};

struct FolderItem2_p2 : FolderItem_p2 {
    virtual HRESULT WINAPI InvokeVerbEx(VARIANT verb, VARIANT args) = 0;
    virtual HRESULT WINAPI ExtendedProperty(BSTR propname, VARIANT *ret) = 0;
};

struct FolderItems_p2 : IDispatch {
    virtual HRESULT WINAPI get_Count(LONG *plCount) = 0;
    virtual HRESULT WINAPI get_Application(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI get_Parent(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI Item(VARIANT index, FolderItem_p2 **ppid) = 0;
    virtual HRESULT WINAPI _NewEnum(tt::IUnknown **ppunk) = 0;
};

struct FolderItems2_p2 : FolderItems_p2 {
    virtual HRESULT WINAPI InvokeVerbEx(VARIANT verb, VARIANT args) = 0;
};

struct FolderItems3_p2 : FolderItems2_p2 {
    virtual HRESULT WINAPI Filter(LONG flags, BSTR spec) = 0;
    virtual HRESULT WINAPI get_Verbs(FolderItemVerbs_p2 **ppfic) = 0;
};

struct Folder_p2 : IDispatch {
    virtual HRESULT WINAPI get_Title(BSTR *pbs) = 0;
    virtual HRESULT WINAPI get_Application(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI get_Parent(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI get_ParentFolder(Folder_p2 **ppsf) = 0;
    virtual HRESULT WINAPI Items(FolderItems_p2 **ppid) = 0;
    virtual HRESULT WINAPI ParseName(BSTR bName, FolderItem_p2 **ppid) = 0;
    virtual HRESULT WINAPI NewFolder(BSTR bName, VARIANT vOptions) = 0;
    virtual HRESULT WINAPI MoveHere(VARIANT vItem, VARIANT vOptions) = 0;
    virtual HRESULT WINAPI CopyHere(VARIANT vItem, VARIANT vOptions) = 0;
    virtual HRESULT WINAPI GetDetailsOf(VARIANT vItem, int iColumn, BSTR *pbs) = 0;
};

struct Folder2_p2 : Folder_p2 {
    virtual HRESULT WINAPI get_Self(FolderItem_p2 **ppfi) = 0;
    virtual HRESULT WINAPI get_OfflineStatus(LONG *pul) = 0;
    virtual HRESULT WINAPI Synchronize() = 0;
    virtual HRESULT WINAPI get_HaveToShowWebViewBarricade(VARIANT_BOOL *pb) = 0;
    virtual HRESULT WINAPI DismissedWebViewBarricade() = 0;
};

struct Folder3_p2 : Folder2_p2 {
    virtual HRESULT WINAPI get_ShowWebViewBarricade(VARIANT_BOOL *pb) = 0;
    virtual HRESULT WINAPI put_ShowWebViewBarricade(VARIANT_BOOL b) = 0;
};

struct IShellLinkDual_p2 : IDispatch {
    virtual HRESULT WINAPI get_Path(BSTR *pbs) = 0;
    virtual HRESULT WINAPI put_Path(BSTR bs) = 0;
    virtual HRESULT WINAPI get_Description(BSTR *pbs) = 0;
    virtual HRESULT WINAPI put_Description(BSTR bs) = 0;
    virtual HRESULT WINAPI get_WorkingDirectory(BSTR *pbs) = 0;
    virtual HRESULT WINAPI put_WorkingDirectory(BSTR bs) = 0;
    virtual HRESULT WINAPI get_Arguments(BSTR *pbs) = 0;
    virtual HRESULT WINAPI put_Arguments(BSTR bs) = 0;
    virtual HRESULT WINAPI get_Hotkey(int *piHK) = 0;
    virtual HRESULT WINAPI put_Hotkey(int iHK) = 0;
    virtual HRESULT WINAPI get_ShowCommand(int *piShowCommand) = 0;
    virtual HRESULT WINAPI put_ShowCommand(int iShowCommand) = 0;
    virtual HRESULT WINAPI Resolve(int fFlags) = 0;
    virtual HRESULT WINAPI GetIconLocation(BSTR *pbs, int *piIcon) = 0;
    virtual HRESULT WINAPI SetIconLocation(BSTR bs, int iIcon) = 0;
    virtual HRESULT WINAPI Save(VARIANT vWhere) = 0;
};

struct IShellLinkDual2_p2 : IShellLinkDual_p2 {
    virtual HRESULT WINAPI get_Target(FolderItem_p2 **ppfi) = 0;
};

/* names, numbers and argument names of the interfaces (shldisp.h); a member without a number of its own has 0x60020000 (a
 * derived interface: 0x60030000, ...) + its place in the interface */
/* the path goes to the caller's variable, the icon's index is the result */
static HRESULT link_icon_location_by_name(void *self, VARIANT *const *args, VARIANT *res, DISPID, size_t *bad)
{
    VARIANT *out = args[0]->vt == (VT_BYREF | VT_VARIANT) ? args[0]->pvarVal : nullptr;
    BSTR *str = args[0]->vt == (VT_BYREF | VT_BSTR) ? args[0]->pbstrVal : nullptr, path = nullptr;
    if (!(out ? tt_probe_write_obj(out) : tt_probe_write_obj(str))) { *bad = 0; return DISP_E_TYPEMISMATCH; }
    int icon = 0;
    HRESULT hr = static_cast<IShellLinkDual_p2 *>(self)->GetIconLocation(&path, &icon);
    if (hr < 0) return hr;
    if (str) { tt_SysFreeString(*str); *str = path; }
    else { tt_VariantClear(out); out->vt = VT_BSTR; out->bstrVal = path; }
    res->vt = VT_I4;
    res->lVal = icon;
    return hr;
}
static constexpr tt::DispMember kFolderItemVerb[] = {
    TT_DISP_GET(FolderItemVerb_p2, Application, 0x60020000), TT_DISP_GET(FolderItemVerb_p2, Parent, 0x60020001),
    TT_DISP_GET(FolderItemVerb_p2, Name, 0), TT_DISP_METHOD(FolderItemVerb_p2, DoIt, "", 0x60020003),
};
static constexpr tt::DispTable kFolderItemVerbT = { kFolderItemVerb, std::size(kFolderItemVerb) };
static constexpr tt::DispMember kFolderItemVerbs[] = {
    TT_DISP_GET(FolderItemVerbs_p2, Count, 0x60020000), TT_DISP_GET(FolderItemVerbs_p2, Application, 0x60020001),
    TT_DISP_GET(FolderItemVerbs_p2, Parent, 0x60020002), TT_DISP_METHOD(FolderItemVerbs_p2, Item, " index?", 0x60020003),
    TT_DISP_METHOD(FolderItemVerbs_p2, _NewEnum, "", -4),
};
static constexpr tt::DispTable kFolderItemVerbsT = { kFolderItemVerbs, std::size(kFolderItemVerbs) };
static constexpr tt::DispMember kFolderItem[] = {
    TT_DISP_GET(FolderItem_p2, Application, 0x60020000), TT_DISP_GET(FolderItem_p2, Parent, 0x60020001),
    TT_DISP_PROP(FolderItem_p2, Name, 0), TT_DISP_GET(FolderItem_p2, Path, 0x60020004),
    TT_DISP_GET(FolderItem_p2, GetLink, 0x60020005), TT_DISP_GET(FolderItem_p2, GetFolder, 0x60020006),
    TT_DISP_GET(FolderItem_p2, IsLink, 0x60020007), TT_DISP_GET(FolderItem_p2, IsFolder, 0x60020008),
    TT_DISP_GET(FolderItem_p2, IsFileSystem, 0x60020009), TT_DISP_GET(FolderItem_p2, IsBrowsable, 0x6002000a),
    TT_DISP_PROP(FolderItem_p2, ModifyDate, 0x6002000b), TT_DISP_GET(FolderItem_p2, Size, 0x6002000d),
    TT_DISP_GET(FolderItem_p2, Type, 0x6002000e), TT_DISP_METHOD(FolderItem_p2, Verbs, "", 0x6002000f),
    TT_DISP_METHOD(FolderItem_p2, InvokeVerb, " vVerb?", 0x60020010),
};
static constexpr tt::DispTable kFolderItemT = { kFolderItem, std::size(kFolderItem) };
static constexpr tt::DispMember kFolderItem2[] = {
    TT_DISP_METHOD(FolderItem2_p2, InvokeVerbEx, " verb? args?", 0x60030000),
    TT_DISP_METHOD(FolderItem2_p2, ExtendedProperty, " propname", 0x60030001),
};
static constexpr tt::DispTable kFolderItem2T = { kFolderItem2, std::size(kFolderItem2), &kFolderItemT };
static constexpr tt::DispMember kFolderItems[] = {
    TT_DISP_GET(FolderItems_p2, Count, 0x60020000), TT_DISP_GET(FolderItems_p2, Application, 0x60020001),
    TT_DISP_GET(FolderItems_p2, Parent, 0x60020002), TT_DISP_METHOD(FolderItems_p2, Item, " index?", 0x60020003),
    TT_DISP_METHOD(FolderItems_p2, _NewEnum, "", -4),
};
static constexpr tt::DispTable kFolderItemsT = { kFolderItems, std::size(kFolderItems) };
static constexpr tt::DispMember kFolderItems2[] = {
    TT_DISP_METHOD(FolderItems2_p2, InvokeVerbEx, " verb? args?", 0x60030000),
};
static constexpr tt::DispTable kFolderItems2T = { kFolderItems2, std::size(kFolderItems2), &kFolderItemsT };
static constexpr tt::DispMember kFolderItems3[] = {
    TT_DISP_METHOD(FolderItems3_p2, Filter, " flags spec", 0x60040000), TT_DISP_GET(FolderItems3_p2, Verbs, 0),
};
static constexpr tt::DispTable kFolderItems3T = { kFolderItems3, std::size(kFolderItems3), &kFolderItems2T };
static constexpr tt::DispMember kFolder[] = {
    TT_DISP_GET(Folder_p2, Title, 0), TT_DISP_GET(Folder_p2, Application, 0x60020001),
    TT_DISP_GET(Folder_p2, Parent, 0x60020002), TT_DISP_GET(Folder_p2, ParentFolder, 0x60020003),
    TT_DISP_METHOD(Folder_p2, Items, "", 0x60020004), TT_DISP_METHOD(Folder_p2, ParseName, " bName", 0x60020005),
    TT_DISP_METHOD(Folder_p2, NewFolder, " bName vOptions?", 0x60020006),
    TT_DISP_METHOD(Folder_p2, MoveHere, " vItem vOptions?", 0x60020007),
    TT_DISP_METHOD(Folder_p2, CopyHere, " vItem vOptions?", 0x60020008),
    TT_DISP_METHOD(Folder_p2, GetDetailsOf, " vItem iColumn", 0x60020009),
};
static constexpr tt::DispTable kFolderT = { kFolder, std::size(kFolder) };
static constexpr tt::DispMember kFolder2[] = {
    TT_DISP_GET(Folder2_p2, Self, 0x60030000), TT_DISP_GET(Folder2_p2, OfflineStatus, 0x60030001),
    TT_DISP_METHOD(Folder2_p2, Synchronize, "", 0x60030002), TT_DISP_GET(Folder2_p2, HaveToShowWebViewBarricade, 1),
    TT_DISP_METHOD(Folder2_p2, DismissedWebViewBarricade, "", 0x60030004),
};
static constexpr tt::DispTable kFolder2T = { kFolder2, std::size(kFolder2), &kFolderT };
static constexpr tt::DispMember kFolder3[] = {
    TT_DISP_PROP(Folder3_p2, ShowWebViewBarricade, 2),
};
static constexpr tt::DispTable kFolder3T = { kFolder3, std::size(kFolder3), &kFolder2T };
static constexpr tt::DispMember kIShellLinkDual[] = {
    TT_DISP_PROP(IShellLinkDual_p2, Path, 0x60020000), TT_DISP_PROP(IShellLinkDual_p2, Description, 0x60020002),
    TT_DISP_PROP(IShellLinkDual_p2, WorkingDirectory, 0x60020004), TT_DISP_PROP(IShellLinkDual_p2, Arguments, 0x60020006),
    TT_DISP_PROP(IShellLinkDual_p2, Hotkey, 0x60020008), TT_DISP_PROP(IShellLinkDual_p2, ShowCommand, 0x6002000a),
    TT_DISP_METHOD(IShellLinkDual_p2, Resolve, " fFlags", 0x6002000c),
    tt::disp_custom("GetIconLocation pbs", 0x6002000d, tt::DISP_METHOD, &link_icon_location_by_name),
    TT_DISP_METHOD(IShellLinkDual_p2, SetIconLocation, " bs iIcon", 0x6002000e),
    TT_DISP_METHOD(IShellLinkDual_p2, Save, " vWhere?", 0x6002000f),
};
static constexpr tt::DispTable kIShellLinkDualT = { kIShellLinkDual, std::size(kIShellLinkDual) };
static constexpr tt::DispMember kIShellLinkDual2[] = {
    TT_DISP_GET(IShellLinkDual2_p2, Target, 0x60030000),
};
static constexpr tt::DispTable kIShellLinkDual2T = { kIShellLinkDual2, std::size(kIShellLinkDual2), &kIShellLinkDualT };

struct IShellLinkW_p2 : tt::IUnknown {
    virtual HRESULT WINAPI GetPath(WCHAR *pszFile, int cch, void *pfd, DWORD fFlags) = 0;
    virtual HRESULT WINAPI GetIDList(void **ppidl) = 0;
    virtual HRESULT WINAPI SetIDList(const void *pidl) = 0;
    virtual HRESULT WINAPI GetDescription(WCHAR *pszName, int cch) = 0;
    virtual HRESULT WINAPI SetDescription(const WCHAR *pszName) = 0;
    virtual HRESULT WINAPI GetWorkingDirectory(WCHAR *pszDir, int cch) = 0;
    virtual HRESULT WINAPI SetWorkingDirectory(const WCHAR *pszDir) = 0;
    virtual HRESULT WINAPI GetArguments(WCHAR *pszArgs, int cch) = 0;
    virtual HRESULT WINAPI SetArguments(const WCHAR *pszArgs) = 0;
    virtual HRESULT WINAPI GetHotkey(WORD *pwHotkey) = 0;
    virtual HRESULT WINAPI SetHotkey(WORD wHotkey) = 0;
    virtual HRESULT WINAPI GetShowCmd(int *piShowCmd) = 0;
    virtual HRESULT WINAPI SetShowCmd(int iShowCmd) = 0;
    virtual HRESULT WINAPI GetIconLocation(WCHAR *pszIconPath, int cch, int *piIcon) = 0;
    virtual HRESULT WINAPI SetIconLocation(const WCHAR *pszIconPath, int iIcon) = 0;
    virtual HRESULT WINAPI SetRelativePath(const WCHAR *pszPathRel, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI Resolve(HWND hwnd, DWORD fFlags) = 0;
    virtual HRESULT WINAPI SetPath(const WCHAR *pszFile) = 0;
};

struct IPersistFile_p2 : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(const WCHAR *pszFileName, DWORD dwMode) = 0;
    virtual HRESULT WINAPI Save(const WCHAR *pszFileName, BOOL fRemember) = 0;
    virtual HRESULT WINAPI SaveCompleted(const WCHAR *pszFileName) = 0;
    virtual HRESULT WINAPI GetCurFile(WCHAR **ppszFileName) = 0;
};

static bool unwrap_var_snap(const VARIANT *v, VARIANT *out)
{
    VARIANT cur{};
    if (!v || !tt_peek_copy(&cur, v, sizeof(cur))) return false;
    for (int depth = 0; depth < 16 && cur.vt == (0x4000 /* VT_BYREF */ | 12 /* VT_VARIANT */); ++depth) {
        const VARIANT *next = cur.pvarVal;
        if (!next || !tt_peek_copy(&cur, next, sizeof(cur))) return false;
    }
    if (cur.vt == (0x4000 /* VT_BYREF */ | 12 /* VT_VARIANT */)) return false;
    *out = cur;
    return true;
}

static bool var_to_long(const VARIANT *v, LONG *out)
{
    VARIANT snap{};
    if (!unwrap_var_snap(v, &snap)) return false;
    switch (snap.vt) {
    case 2 /* VT_I2 */: *out = snap.iVal; return true;
    case 3 /* VT_I4 */: *out = snap.lVal; return true;
    case 4 /* VT_R4 */:
        if (!(snap.fltVal >= -2147483648.0f && snap.fltVal < 2147483648.0f)) return false;
        *out = (LONG)snap.fltVal; return true;
    case 5 /* VT_R8 */:
        if (!(snap.dblVal >= -2147483648.0 && snap.dblVal <= 2147483647.0)) return false;
        *out = (LONG)snap.dblVal; return true;
    case 16 /* VT_I1 */: *out = (LONG)(signed char)snap.cVal; return true;
    case 17 /* VT_UI1 */: *out = (LONG)snap.bVal; return true;
    case 18 /* VT_UI2 */: *out = (LONG)snap.uiVal; return true;
    case 19 /* VT_UI4 */: *out = (LONG)snap.ulVal; return true;
    case 20 /* VT_I8 */:
        if (snap.llVal < (-2147483647LL - 1) || snap.llVal > 2147483647LL) return false;
        *out = (LONG)snap.llVal; return true;
    case 21 /* VT_UI8 */:
        if (snap.ullVal > 2147483647ULL) return false;
        *out = (LONG)snap.ullVal; return true;
    case 22 /* VT_INT */: *out = (LONG)snap.intVal; return true;
    case 23 /* VT_UINT */: *out = (LONG)snap.uintVal; return true;
    case 0x4000 | 2 /* VT_BYREF|VT_I2 */: {
        void *ref = snap.byref;
        SHORT tmp;
        if (!ref || !tt_peek_copy(&tmp, ref, sizeof(tmp))) return false;
        *out = tmp; return true;
    }
    case 0x4000 | 3 /* VT_BYREF|VT_I4 */: {
        void *ref = snap.byref;
        LONG tmp;
        if (!ref || !tt_peek_copy(&tmp, ref, sizeof(tmp))) return false;
        *out = tmp; return true;
    }
    case 0x4000 | 16 /* VT_BYREF|VT_I1 */: {
        void *ref = snap.byref;
        signed char tmp;
        if (!ref || !tt_peek_copy(&tmp, ref, sizeof(tmp))) return false;
        *out = (LONG)tmp; return true;
    }
    case 0x4000 | 17 /* VT_BYREF|VT_UI1 */: {
        void *ref = snap.byref;
        BYTE tmp;
        if (!ref || !tt_peek_copy(&tmp, ref, sizeof(tmp))) return false;
        *out = (LONG)tmp; return true;
    }
    case 0x4000 | 18 /* VT_BYREF|VT_UI2 */: {
        void *ref = snap.byref;
        USHORT tmp;
        if (!ref || !tt_peek_copy(&tmp, ref, sizeof(tmp))) return false;
        *out = (LONG)tmp; return true;
    }
    case 0x4000 | 19 /* VT_BYREF|VT_UI4 */: {
        void *ref = snap.byref;
        ULONG tmp;
        if (!ref || !tt_peek_copy(&tmp, ref, sizeof(tmp))) return false;
        *out = (LONG)tmp; return true;
    }
    default: return false;
    }
}

static IDispatch *create_shell_dispatch_p2();

static bool ends_with_lnk(const std::u16string &p)
{
    if (p.size() < 4) return false;
    size_t n = p.size();
    auto lc = [](char16_t c) { return (c >= u'A' && c <= u'Z') ? (char16_t)(c + 32) : c; };
    return p[n - 4] == u'.' && lc(p[n - 3]) == u'l' && lc(p[n - 2]) == u'n' && lc(p[n - 1]) == u'k';
}

class ShellLinkDualImpl final : public IShellLinkDual2_p2 {
    LONG refs_ = 1;
    IShellLinkW_p2 *sl_;
    ~ShellLinkDualImpl() { if (sl_) sl_->Release(); }
public:
    explicit ShellLinkDualImpl(IShellLinkW_p2 *sl) : sl_(sl) { if (sl_) sl_->AddRef(); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IDispatch_ || id == IID_IShellLinkDual_p2 || id == IID_IShellLinkDual2_p2) {
            return p2_addref_poke(ppv, static_cast<IShellLinkDual2_p2 *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    TT_DISPATCH_NO_TYPEINFO
    TT_DISPATCH_BY_NAME(IShellLinkDual2_p2, kIShellLinkDual2T)
    template <typename Fn>
    static HRESULT read_sl_str(Fn &&fn, std::u16string &out)
    {
        size_t cap = 1024;
        std::vector<WCHAR> buf;
        for (;;) {
            if (!tt::try_vec_grow(buf, cap + 1u)) return E_OUTOFMEMORY;
            buf.assign(cap + 1u, 0);
            HRESULT hr = fn(buf.data(), (int)cap);
            buf[cap] = 0;
            size_t len = tt_wcslen(buf.data());
            if (hr == (HRESULT)0x8007007Au || (hr >= 0 && len + 1u >= cap)) {
                if (cap > (size_t)INT_MAX / 2u) return E_OUTOFMEMORY;
                cap *= 2u;
                continue;
            }
            if (hr < 0) return hr;
            if (!tt::try_str_reset_resize(out, len)) return E_OUTOFMEMORY;
            if (len) memcpy(&out[0], buf.data(), len * sizeof(WCHAR));
            return hr;
        }
    }
    HRESULT WINAPI get_Path(BSTR *pbs) override
    {
        if (!tt_probe_out_ptr((void **)pbs)) return E_POINTER;
        if (!sl_) return E_FAIL;
        std::u16string s;
        HRESULT hr = read_sl_str([&](WCHAR *b, int c) { return sl_->GetPath(b, c, nullptr, 0); }, s);
        if (hr < 0) return hr;
        return p2l_poke_bstr(pbs, tt_alloc_bstr(s));
    }
    HRESULT WINAPI put_Path(BSTR bs) override
    {
        std::u16string s;
        if (bs && !tt_read_guest_wstr(bs, s)) return E_INVALIDARG;
        return sl_ ? sl_->SetPath((const WCHAR *)s.c_str()) : E_FAIL;
    }
    HRESULT WINAPI get_Description(BSTR *pbs) override
    {
        if (!tt_probe_out_ptr((void **)pbs)) return E_POINTER;
        if (!sl_) return E_FAIL;
        std::u16string s;
        HRESULT hr = read_sl_str([&](WCHAR *b, int c) { return sl_->GetDescription(b, c); }, s);
        if (hr < 0) return hr;
        return p2l_poke_bstr(pbs, tt_alloc_bstr(s));
    }
    HRESULT WINAPI put_Description(BSTR bs) override
    {
        std::u16string s;
        if (bs && !tt_read_guest_wstr(bs, s)) return E_INVALIDARG;
        return sl_ ? sl_->SetDescription((const WCHAR *)s.c_str()) : E_FAIL;
    }
    HRESULT WINAPI get_WorkingDirectory(BSTR *pbs) override
    {
        if (!tt_probe_out_ptr((void **)pbs)) return E_POINTER;
        if (!sl_) return E_FAIL;
        std::u16string s;
        HRESULT hr = read_sl_str([&](WCHAR *b, int c) { return sl_->GetWorkingDirectory(b, c); }, s);
        if (hr < 0) return hr;
        return p2l_poke_bstr(pbs, tt_alloc_bstr(s));
    }
    HRESULT WINAPI put_WorkingDirectory(BSTR bs) override
    {
        std::u16string s;
        if (bs && !tt_read_guest_wstr(bs, s)) return E_INVALIDARG;
        return sl_ ? sl_->SetWorkingDirectory((const WCHAR *)s.c_str()) : E_FAIL;
    }
    HRESULT WINAPI get_Arguments(BSTR *pbs) override
    {
        if (!tt_probe_out_ptr((void **)pbs)) return E_POINTER;
        if (!sl_) return E_FAIL;
        std::u16string s;
        HRESULT hr = read_sl_str([&](WCHAR *b, int c) { return sl_->GetArguments(b, c); }, s);
        if (hr < 0) return hr;
        return p2l_poke_bstr(pbs, tt_alloc_bstr(s));
    }
    HRESULT WINAPI put_Arguments(BSTR bs) override
    {
        std::u16string s;
        if (bs && !tt_read_guest_wstr(bs, s)) return E_INVALIDARG;
        return sl_ ? sl_->SetArguments((const WCHAR *)s.c_str()) : E_FAIL;
    }
    HRESULT WINAPI get_Hotkey(int *piHK) override
    {
        if (!tt_probe_write_obj(piHK)) return E_POINTER;
        WORD hk = 0;
        HRESULT hr = sl_ ? sl_->GetHotkey(&hk) : E_FAIL;
        if (hr < 0) return hr;
        *piHK = (int)hk;
        return S_OK;
    }
    HRESULT WINAPI put_Hotkey(int iHK) override { return sl_ ? sl_->SetHotkey((WORD)iHK) : E_FAIL; }
    HRESULT WINAPI get_ShowCommand(int *piShow) override
    {
        if (!tt_probe_write_obj(piShow)) return E_POINTER;
        return sl_ ? sl_->GetShowCmd(piShow) : E_FAIL;
    }
    HRESULT WINAPI put_ShowCommand(int iShow) override { return sl_ ? sl_->SetShowCmd(iShow) : E_FAIL; }
    HRESULT WINAPI Resolve(int fFlags) override { return sl_ ? sl_->Resolve(nullptr, (DWORD)fFlags) : E_FAIL; }
    HRESULT WINAPI GetIconLocation(BSTR *pbs, int *piIcon) override
    {
        if (!tt_probe_out_ptr((void **)pbs) || !tt_probe_write_obj(piIcon)) return E_POINTER;
        if (!sl_) return E_FAIL;
        std::u16string s;
        int idx = 0;
        HRESULT hr = read_sl_str([&](WCHAR *b, int c) { return sl_->GetIconLocation(b, c, &idx); }, s);
        if (hr < 0) return hr;
        if (!p2_poke(piIcon, idx)) return E_POINTER;
        return p2l_poke_bstr(pbs, tt_alloc_bstr(s));
    }
    HRESULT WINAPI SetIconLocation(BSTR bs, int iIcon) override
    {
        std::u16string s;
        if (bs && !tt_read_guest_wstr(bs, s)) return E_INVALIDARG;
        return sl_ ? sl_->SetIconLocation((const WCHAR *)s.c_str(), iIcon) : E_FAIL;
    }
    HRESULT WINAPI Save(VARIANT where) override
    {
        VARIANT v{};
        bool have = unwrap_var_snap(&where, &v);
        std::u16string to;   /* empty: the file the link came from */
        if (have && v.vt == VT_BSTR && v.bstrVal && !tt_read_guest_wstr(v.bstrVal, to)) return E_INVALIDARG;
        IPersistFile_p2 *pf = nullptr;
        if (!sl_ || sl_->QueryInterface(IID_IPersistFile_p2, (void **)&pf) != S_OK || !pf) return E_FAIL;
        HRESULT hr = pf->Save(to.empty() ? nullptr : (const WCHAR *)to.c_str(), TRUE);
        pf->Release();
        return hr;
    }
    HRESULT WINAPI get_Target(FolderItem_p2 **ppfi) override;
};

/* ShellExecuteW, and why it failed */
static HRESULT shell_run(const std::u16string &file, const std::u16string &args, const std::u16string &verb)
{
    auto exec = lookup_api<HINSTANCE (WINAPI *)(HWND, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, int), "shell32", "ShellExecuteW">();
    auto gle = lookup_api<DWORD (WINAPI *)(), "kernel32", "GetLastError">();
    if (!exec || !gle) return E_FAIL;
    auto opt = [](const std::u16string &t) { return t.empty() ? nullptr : (const WCHAR *)t.c_str(); };
    if ((uintptr_t)exec(nullptr, opt(verb), (const WCHAR *)file.c_str(), opt(args), nullptr, 1 /* SW_SHOWNORMAL */) > 32) return S_OK;
    const DWORD e = gle();
    return e ? (HRESULT)(0x80070000u | (e & 0xFFFF)) : E_FAIL;
}
/* A verb of a file or folder. The context menu knows those that Explorer itself carries out (a deleted file goes to the recycle
 * bin), ShellExecute the registered ones, open and runas. */
static HRESULT shell_item_verb(const std::u16string &path, const std::u16string &verb, const std::u16string &args)
{
    const char *cmd = nullptr;
    for (const char *m : { "delete", "cut", "copy", "paste", "properties" }) if (tt_u16_ascii_ieq(verb, m)) cmd = m;
    if (!cmd) return shell_run(path, args, verb);
    auto parse = lookup_api<HRESULT (WINAPI *)(const WCHAR *, void *, void **, ULONG, ULONG *), "shell32", "SHParseDisplayName">();
    auto bind = lookup_api<HRESULT (WINAPI *)(const void *, const GUID *, void **, const void **), "shell32", "SHBindToParent">();
    if (!parse || !bind) return E_FAIL;
    void *pidl = nullptr;
    const void *child = nullptr;
    IShellFolder_p2 *sf = nullptr;
    IContextMenu_p2 *cm = nullptr;
    HRESULT hr = parse((const WCHAR *)path.c_str(), nullptr, &pidl, 0, nullptr);
    if (hr >= 0) hr = bind(pidl, &IID_IShellFolder_p2, (void **)&sf, &child);
    if (hr >= 0) hr = sf->GetUIObjectOf(nullptr, 1, &child, IID_IContextMenu_p2, nullptr, (void **)&cm);
    if (hr >= 0) {
        struct { DWORD size, mask; HWND hwnd; const char *verb, *args, *dir; int show; DWORD hotkey; HANDLE icon; } ci = {};
        ci.size = sizeof ci;
        ci.verb = cmd;
        ci.show = 1 /* SW_SHOWNORMAL */;
        hr = cm->InvokeCommand(&ci);
    }
    if (cm) cm->Release();
    if (sf) sf->Release();
    if (pidl) tt_CoTaskMemFree(pidl);
    return hr;
}

/* text: as a menu shows it; verb: what it does with path */
struct ShellVerb { std::u16string text, verb, path; };

class ShellVerbImpl final : public FolderItemVerb_p2 {
    LONG refs_ = 1;
    ShellVerb v_;
    IDispatch *parent_ = nullptr;
    ~ShellVerbImpl() { if (parent_) parent_->Release(); }
public:
    explicit ShellVerbImpl(ShellVerb v, IDispatch *parent = nullptr) : v_(std::move(v)), parent_(parent)
    {
        if (parent_) parent_->AddRef();
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IDispatch_ || id == IID_FolderItemVerb_p2) {
            return p2_addref_poke(ppv, static_cast<FolderItemVerb_p2 *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    TT_DISPATCH_NO_TYPEINFO
    TT_DISPATCH_BY_NAME(FolderItemVerb_p2, kFolderItemVerbT)
    HRESULT WINAPI get_Application(IDispatch **p) override
    {
        if (!tt_probe_out_ptr((void **)p)) return E_POINTER;
        return p2_publish_com(p, create_shell_dispatch_p2());
    }
    HRESULT WINAPI get_Parent(IDispatch **p) override
    {
        if (!tt_probe_out_ptr((void **)p)) return E_POINTER;
        if (!parent_) return S_FALSE;
        return p2_addref_poke(p, parent_, parent_);
    }
    HRESULT WINAPI get_Name(BSTR *pbs) override
    {
        if (!tt_probe_out_ptr((void **)pbs)) return E_POINTER;
        return p2l_poke_bstr(pbs, tt_alloc_bstr(v_.text));
    }
    /* the empty verb that ends the list does nothing */
    HRESULT WINAPI DoIt() override { return v_.verb.empty() ? S_OK : shell_item_verb(v_.path, v_.verb, {}); }
};

class ShellVerbsImpl final : public FolderItemVerbs_p2 {
    LONG refs_ = 1;
    IDispatch *parent_ = nullptr;
    std::vector<ShellVerb> verbs_;
    ~ShellVerbsImpl() { if (parent_) parent_->Release(); }
public:
    ShellVerbsImpl(const std::u16string &path, bool is_dir, IDispatch *parent = nullptr) : parent_(parent)
    {
        if (parent_) parent_->AddRef();
        verbs_.push_back({ u"&Open", u"open", path });
        if (path.empty() || path[0] == u':') return;   /* a virtual folder */
        const size_t dot = path.rfind(u'.');
        if (!is_dir && dot != path.npos)
            for (const char *e : { ".exe", ".bat", ".cmd", ".msi" })
                if (tt_u16_ascii_ieq(path.substr(dot), e)) verbs_.push_back({ u"Run as &administrator", u"runas", path });
        verbs_.push_back({ u"Cu&t", u"cut", path });
        verbs_.push_back({ u"&Copy", u"copy", path });
        verbs_.push_back({ u"&Delete", u"delete", path });
        verbs_.push_back({ u"P&roperties", u"properties", path });
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IDispatch_ || id == IID_FolderItemVerbs_p2) {
            return p2_addref_poke(ppv, static_cast<FolderItemVerbs_p2 *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    TT_DISPATCH_NO_TYPEINFO
    TT_DISPATCH_BY_NAME(FolderItemVerbs_p2, kFolderItemVerbsT)
    HRESULT WINAPI get_Count(LONG *plCount) override
    {
        if (!tt_probe_write_obj(plCount)) return E_POINTER;
        *plCount = (LONG)verbs_.size();
        return S_OK;
    }
    HRESULT WINAPI get_Application(IDispatch **p) override
    {
        if (!tt_probe_out_ptr((void **)p)) return E_POINTER;
        return p2_publish_com(p, create_shell_dispatch_p2());
    }
    HRESULT WINAPI get_Parent(IDispatch **p) override
    {
        if (!tt_probe_out_ptr((void **)p)) return E_POINTER;
        if (!parent_) return S_FALSE;
        return p2_addref_poke(p, parent_, parent_);
    }
    HRESULT WINAPI Item(VARIANT index, FolderItemVerb_p2 **ppid) override
    {
        if (!tt_probe_out_ptr((void **)ppid)) return E_POINTER;
        LONG idx = -1;
        if (!var_to_long(&index, &idx) || idx < 0 || idx > (LONG)verbs_.size()) return S_OK; /* *ppid = nullptr */
        ShellVerbImpl *vb = (idx == (LONG)verbs_.size())
            ? new (std::nothrow) ShellVerbImpl(ShellVerb(), static_cast<IDispatch *>(this))
            : new (std::nothrow) ShellVerbImpl(verbs_[(size_t)idx], static_cast<IDispatch *>(this));
        return p2_publish_com(ppid, vb);
    }
    struct VerbEnumImpl final : tt::IUnknown {
        LONG refs_ = 1;
        pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
        std::vector<ShellVerb> verbs_;
        size_t pos_ = 0;
        explicit VerbEnumImpl(std::vector<ShellVerb> v, size_t p = 0) : verbs_(std::move(v)), pos_(p) {}
        ~VerbEnumImpl() { pthread_mutex_destroy(&mu_); }
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
        {
            if (!tt_probe_out_ptr(ppv)) return E_POINTER;
            GUID id;
            if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
            static constexpr GUID kIID_IEnumVARIANT = { 0x00020404, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
            if (id == IID_IUnknown || id == kIID_IEnumVARIANT) { return p2_addref_poke(ppv, this, this); }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
        virtual HRESULT WINAPI Next(ULONG celt, VARIANT *rgvar, ULONG *fetched)
        {
            if (celt > 1 && !fetched) return E_INVALIDARG;
            if (fetched && !p2_poke(fetched, (ULONG)0)) return E_POINTER;
            if (celt) {
                size_t bytes = 0;
                if (!rgvar || !tt::checked_mul((size_t)celt, sizeof(VARIANT), &bytes) || !tt_mem_writable(rgvar, bytes))
                    return E_POINTER;
            }
            size_t start = 0, take = 0, end = 0;
            {
                tt::SysvScopedLock lk(mu_);
                start = pos_;
                size_t avail = pos_ < verbs_.size() ? verbs_.size() - pos_ : 0;
                take = (size_t)celt < avail ? (size_t)celt : avail;
                pos_ += take;
                end = pos_;
            }
            auto rollback_pos = [&]() {
                if (!take) return;
                tt::SysvScopedLock lk(mu_);
                if (pos_ == end) pos_ = start;
            };
            std::vector<VARIANT> out;
            if (take && !tt::try_vec_grow(out, take)) {
                rollback_pos();
                return E_OUTOFMEMORY;
            }
            for (size_t i = 0; i < take; i++) {
                auto *vb = new (std::nothrow) ShellVerbImpl(verbs_[start + i]);
                if (!vb) {
                    for (auto &v : out) if (v.pdispVal) v.pdispVal->Release();
                    rollback_pos();
                    return E_OUTOFMEMORY;
                }
                VARIANT v;
                memset(&v, 0, sizeof(v));
                v.vt = 9 /* VT_DISPATCH */;
                v.pdispVal = vb;
                out.push_back(v);
            }
            ULONG n = (ULONG)out.size();
            const size_t copy_bytes = out.size() * sizeof(VARIANT);
            bool ok = !fetched || p2_poke(fetched, n);
            bool wrote_out = false;
            if (ok && copy_bytes) {
                wrote_out = true;
                ok = tt_poke_copy(rgvar, out.data(), copy_bytes);
            }
            if (!ok) {
                rollback_pos();
                if (wrote_out) tt_poke_zero_rollback(rgvar, copy_bytes);
                if (fetched) (void)p2_poke(fetched, (ULONG)0);
                for (auto &v : out) if (v.pdispVal) v.pdispVal->Release();
                return E_POINTER;
            }
            return n == celt ? S_OK : S_FALSE;
        }
        virtual HRESULT WINAPI Skip(ULONG celt)
        {
            pthread_mutex_lock(&mu_);
            bool ok = celt <= verbs_.size() - pos_;
            pos_ = ok ? pos_ + celt : verbs_.size();
            pthread_mutex_unlock(&mu_);
            return ok ? S_OK : S_FALSE;
        }
        virtual HRESULT WINAPI Reset() { pthread_mutex_lock(&mu_); pos_ = 0; pthread_mutex_unlock(&mu_); return S_OK; }
        virtual HRESULT WINAPI Clone(void **pp)
        {
            if (!tt_probe_out_ptr(pp)) return E_POINTER;
            size_t p = 0;
            { tt::SysvScopedLock lk(mu_); p = pos_; }
            return p2_publish_com(pp, new (std::nothrow) VerbEnumImpl(verbs_, p));
        }
    };
    HRESULT WINAPI _NewEnum(tt::IUnknown **ppunk) override
    {
        if (!tt_probe_out_ptr((void **)ppunk)) return E_POINTER;
        return p2_publish_com(ppunk, new (std::nothrow) VerbEnumImpl(verbs_));
    }
};

class ShellFolderDispImpl;

class ShellFolderItemImpl final : public FolderItem2_p2 {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    Folder_p2 *parent_;
    std::u16string path_;
    std::u16string name_;
    bool is_dir_;
    ~ShellFolderItemImpl() { if (parent_) parent_->Release(); pthread_mutex_destroy(&mu_); }
public:
    ShellFolderItemImpl(Folder_p2 *parent, std::u16string path, std::u16string name, bool is_dir)
        : parent_(parent), path_(std::move(path)), name_(std::move(name)), is_dir_(is_dir)
    {
        if (parent_) parent_->AddRef();
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IDispatch_ || id == IID_FolderItem_p2 || id == IID_FolderItem2_p2) {
            return p2_addref_poke(ppv, static_cast<FolderItem2_p2 *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    TT_DISPATCH_NO_TYPEINFO
    TT_DISPATCH_BY_NAME(FolderItem2_p2, kFolderItem2T)
    HRESULT WINAPI get_Application(IDispatch **ppid) override
    {
        if (!tt_probe_out_ptr((void **)ppid)) return E_POINTER;
        return parent_ ? parent_->get_Application(ppid) : E_FAIL;
    }
    HRESULT WINAPI get_Parent(IDispatch **ppid) override
    {
        if (!tt_probe_out_ptr((void **)ppid)) return E_POINTER;
        if (!parent_) return E_FAIL;
        return p2_addref_poke(ppid, parent_, parent_);
    }
    HRESULT WINAPI get_Name(BSTR *pbs) override
    {
        if (!tt_probe_out_ptr((void **)pbs)) return E_POINTER;
        std::u16string nm;
        pthread_mutex_lock(&mu_);
        nm = name_;
        pthread_mutex_unlock(&mu_);
        return p2l_poke_bstr(pbs, tt_alloc_bstr(nm));
    }
    HRESULT WINAPI put_Name(BSTR bs) override
    {
        if (!bs) return S_OK;
        std::u16string s;
        if (!tt_read_guest_wstr(bs, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        name_ = std::move(s);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_Path(BSTR *pbs) override
    {
        if (!tt_probe_out_ptr((void **)pbs)) return E_POINTER;
        return p2l_poke_bstr(pbs, tt_alloc_bstr(path_));
    }
    HRESULT WINAPI get_GetLink(IDispatch **ppid) override
    {
        if (!tt_probe_out_ptr((void **)ppid)) return E_POINTER;
        if (is_dir_ || !ends_with_lnk(path_)) return E_NOTIMPL;
        auto cci = lookup_api<HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **), "ole32", "CoCreateInstance">();
        if (!cci) return E_FAIL;
        IShellLinkW_p2 *sl = nullptr;
        HRESULT hr = cci(&CLSID_ShellLink_p2, nullptr, 1, &IID_IShellLinkW_p2, (void **)&sl);
        if (hr < 0 || !sl) return E_FAIL;
        IPersistFile_p2 *pf = nullptr;
        if (sl->QueryInterface(IID_IPersistFile_p2, (void **)&pf) == S_OK && pf) {
            hr = pf->Load((const WCHAR *)path_.c_str(), 0 /* STGM_READ */);
            pf->Release();
        } else hr = E_FAIL;
        if (hr < 0) { sl->Release(); return hr; }
        auto *obj = new (std::nothrow) ShellLinkDualImpl(sl);
        sl->Release();
        return p2_publish_com(ppid, obj);
    }
    HRESULT WINAPI get_GetFolder(IDispatch **ppid) override;
    HRESULT WINAPI get_IsLink(VARIANT_BOOL *pb) override
    {
        if (!tt_probe_write_obj(pb)) return E_POINTER;
        *pb = (!is_dir_ && ends_with_lnk(path_)) ? (VARIANT_BOOL)-1 : (VARIANT_BOOL)0;
        return S_OK;
    }
    HRESULT WINAPI get_IsFolder(VARIANT_BOOL *pb) override
    {
        if (!tt_probe_write_obj(pb)) return E_POINTER;
        *pb = is_dir_ ? (VARIANT_BOOL)-1 : (VARIANT_BOOL)0;
        return S_OK;
    }
    HRESULT WINAPI get_IsFileSystem(VARIANT_BOOL *pb) override
    {
        if (!tt_probe_write_obj(pb)) return E_POINTER;
        *pb = (!path_.empty() && path_[0] != u':') ? (VARIANT_BOOL)-1 : (VARIANT_BOOL)0;
        return S_OK;
    }
    HRESULT WINAPI get_IsBrowsable(VARIANT_BOOL *pb) override { if (!tt_probe_write_obj(pb)) return E_POINTER; *pb = 0; return S_OK; }
    HRESULT WINAPI get_ModifyDate(DATE *pdt) override { if (!tt_probe_write_obj(pdt)) return E_POINTER; *pdt = 0.0; return S_OK; }
    HRESULT WINAPI put_ModifyDate(DATE) override { return S_OK; }
    HRESULT WINAPI get_Size(LONG *pul) override { if (!tt_probe_write_obj(pul)) return E_POINTER; *pul = 0; return S_OK; }
    HRESULT WINAPI get_Type(BSTR *pbs) override
    {
        if (!tt_probe_out_ptr((void **)pbs)) return E_POINTER;
        return p2l_poke_bstr(pbs, tt_SysAllocString((const WCHAR *)(is_dir_ ? u"File folder" : u"File")));
    }
    HRESULT WINAPI Verbs(FolderItemVerbs_p2 **ppfic) override
    {
        if (!tt_probe_out_ptr((void **)ppfic)) return E_POINTER;
        return p2_publish_com(ppfic, new (std::nothrow) ShellVerbsImpl(path_, is_dir_, static_cast<IDispatch *>(this)));
    }
    HRESULT WINAPI InvokeVerb(VARIANT verb) override { return InvokeVerbEx(verb, VARIANT{}); }
    HRESULT WINAPI InvokeVerbEx(VARIANT verb, VARIANT args) override
    {
        std::u16string sverb, sargs;   /* no verb: the default one */
        VARIANT v{}, a{};
        if (unwrap_var_snap(&verb, &v) && v.vt == VT_BSTR && v.bstrVal && !tt_read_guest_wstr(v.bstrVal, sverb)) return E_INVALIDARG;
        if (unwrap_var_snap(&args, &a) && a.vt == VT_BSTR && a.bstrVal && !tt_read_guest_wstr(a.bstrVal, sargs)) return E_INVALIDARG;
        return shell_item_verb(path_, sverb, sargs);
    }
    HRESULT WINAPI ExtendedProperty(BSTR, VARIANT *ret) override
    {
        if (!tt_probe_write_obj(ret)) return E_POINTER;
        memset(ret, 0, sizeof(*ret));
        return S_FALSE;
    }
};

class ShellFolderItemsImpl final : public FolderItems3_p2 {
    struct Entry { std::u16string path; std::u16string name; bool is_dir; };
    struct EnumImpl final : public IEnumVARIANT_p2 {
        LONG refs_ = 1;
        pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
        ShellFolderItemsImpl *owner_;
        size_t pos_ = 0;
        explicit EnumImpl(ShellFolderItemsImpl *o) : owner_(o) { owner_->AddRef(); }
        ~EnumImpl() { owner_->Release(); pthread_mutex_destroy(&mu_); }
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
        {
            if (!tt_probe_out_ptr(ppv)) return E_POINTER;
            GUID id;
            if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
            if (id == IID_IUnknown || id == IID_IEnumVARIANT_p2) {
                return p2_addref_poke(ppv, static_cast<IEnumVARIANT_p2 *>(this), this);
            }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
        HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pFetched) override
        {
            if (pFetched && !p2_poke(pFetched, (ULONG)0)) return E_POINTER;
            if (celt > 1 && !pFetched) return E_INVALIDARG;
            if (celt > 0) {
                size_t bytes = 0;
                if (!rgVar || !tt::checked_mul((size_t)celt, sizeof(VARIANT), &bytes) || !tt_mem_writable(rgVar, bytes))
                    return E_POINTER;
            }
            size_t start = 0, take = 0, end = 0;
            std::vector<Entry> batch;
            {
                tt::SysvScopedLock elk(mu_);
                tt::SysvScopedLock olk(owner_->mu_);
                start = pos_;
                size_t sz = owner_->entries_.size();
                size_t avail = pos_ < sz ? sz - pos_ : 0;
                take = (size_t)celt < avail ? (size_t)celt : avail;
                if (take > 0) {
                    if (!tt::try_vec_grow(batch, take)) return E_OUTOFMEMORY;
                    batch.assign(owner_->entries_.begin() + (ptrdiff_t)start,
                                 owner_->entries_.begin() + (ptrdiff_t)(start + take));
                }
                pos_ += take;
                end = pos_;
            }
            auto rollback_pos = [&]() {
                if (!take) return;
                tt::SysvScopedLock elk(mu_);
                if (pos_ == end) pos_ = start;
            };
            std::vector<VARIANT> out;
            if (take > 0 && !tt::try_vec_grow(out, take)) {
                rollback_pos();
                return E_OUTOFMEMORY;
            }
            for (size_t i = 0; i < batch.size(); i++) {
                const Entry &e = batch[i];
                auto *item = new (std::nothrow) ShellFolderItemImpl(owner_->parent_, e.path, e.name, e.is_dir);
                if (!item) {
                    for (auto &v : out) if (v.pdispVal) v.pdispVal->Release();
                    rollback_pos();
                    return E_OUTOFMEMORY;
                }
                VARIANT v;
                memset(&v, 0, sizeof(v));
                v.vt = 9 /* VT_DISPATCH */;
                v.pdispVal = item;
                out.push_back(v);
            }
            ULONG got = (ULONG)out.size();
            const size_t copy_bytes = out.size() * sizeof(VARIANT);
            bool ok = !pFetched || p2_poke(pFetched, got);
            bool wrote_out = false;
            if (ok && copy_bytes) {
                wrote_out = true;
                ok = tt_poke_copy(rgVar, out.data(), copy_bytes);
            }
            if (!ok) {
                rollback_pos();
                if (wrote_out) tt_poke_zero_rollback(rgVar, copy_bytes);
                if (pFetched) (void)p2_poke(pFetched, (ULONG)0);
                for (auto &v : out) if (v.pdispVal) v.pdispVal->Release();
                return E_POINTER;
            }
            return got == celt ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Skip(ULONG celt) override
        {
            tt::ScopedLock elk(mu_);
            tt::ScopedLock olk(owner_->mu_);
            size_t sz = owner_->entries_.size();
            size_t avail = pos_ < sz ? sz - pos_ : 0;
            bool ok = (size_t)celt <= avail;
            pos_ = ok ? pos_ + (size_t)celt : sz;
            return ok ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Reset() override { pthread_mutex_lock(&mu_); pos_ = 0; pthread_mutex_unlock(&mu_); return S_OK; }
        HRESULT WINAPI Clone(IEnumVARIANT_p2 **pp) override
        {
            if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
            pthread_mutex_lock(&mu_);
            size_t p = pos_;
            pthread_mutex_unlock(&mu_);
            EnumImpl *e = new (std::nothrow) EnumImpl(owner_);
            if (!e) return E_OUTOFMEMORY;
            e->pos_ = p;
            return p2_publish_com(pp, e);
        }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    Folder_p2 *parent_;
    std::u16string dir_path_;
    std::vector<Entry> all_entries_;
    std::vector<Entry> entries_;
    ~ShellFolderItemsImpl() { if (parent_) parent_->Release(); pthread_mutex_destroy(&mu_); }
public:
    ShellFolderItemsImpl(Folder_p2 *parent, std::u16string dir_path) : parent_(parent), dir_path_(std::move(dir_path))
    {
        if (parent_) parent_->AddRef();
        if (dir_path_.empty() || dir_path_[0] == u':') return;
        std::u16string pat = dir_path_;
        if (pat.back() != u'\\' && pat.back() != u'/') pat.push_back(u'\\');
        pat.push_back(u'*');
        struct WFD_ {
            DWORD attrs; DWORD ftc[2], fta[2], ftw[2]; DWORD szh, szl, r0, r1;
            WCHAR name[260]; WCHAR alt[14];
        } fd = {};
        auto fff = lookup_api<HANDLE (WINAPI *)(const WCHAR *, void *), "kernel32", "FindFirstFileW">();
        auto fnf = lookup_api<BOOL (WINAPI *)(HANDLE, void *), "kernel32", "FindNextFileW">();
        auto fc = lookup_api<BOOL (WINAPI *)(HANDLE), "kernel32", "FindClose">();
        if (!fff || !fnf || !fc) return;
        HANDLE h = fff((const WCHAR *)pat.c_str(), &fd);
        if (h == (HANDLE)(uintptr_t)-1) return;
        do {
            const char16_t *n = (const char16_t *)fd.name;
            if ((n[0] == u'.' && n[1] == 0) || (n[0] == u'.' && n[1] == u'.' && n[2] == 0)) continue;
            std::u16string full = dir_path_;
            if (full.back() != u'\\' && full.back() != u'/') full.push_back(u'\\');
            full += n;
            entries_.push_back({ std::move(full), n, (fd.attrs & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */) != 0 });
        } while (fnf(h, &fd));
        fc(h);
        auto lc_u16 = [](char16_t c) { return (c >= u'A' && c <= u'Z') ? (char16_t)(c + 32) : c; };
        std::sort(entries_.begin(), entries_.end(), [&](const Entry &a, const Entry &b) {
            if (a.is_dir != b.is_dir) return a.is_dir;
            size_t n = std::min(a.name.size(), b.name.size());
            for (size_t i = 0; i < n; ++i) {
                char16_t ca = lc_u16(a.name[i]), cb = lc_u16(b.name[i]);
                if (ca != cb) return ca < cb;
            }
            return a.name.size() < b.name.size();
        });
        all_entries_ = entries_;
    }
    bool dir_still_exists() const
    {
        if (dir_path_.empty() || dir_path_[0] == u':') return true;
        auto gfa = lookup_api<DWORD (WINAPI *)(const WCHAR *), "kernel32", "GetFileAttributesW">();
        DWORD a = gfa ? gfa((const WCHAR *)dir_path_.c_str()) : 0xFFFFFFFFu;
        return a != 0xFFFFFFFFu && (a & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */) != 0;
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        /* XP..Win11 26100: FolderItems exposes FolderItems and FolderItems3, not FolderItems2 (shelldispatch.c:509) */
        if (id == IID_IUnknown || id == IID_IDispatch_ || id == IID_FolderItems_p2 ||
            id == IID_FolderItems3_p2) {
            return p2_addref_poke(ppv, static_cast<FolderItems3_p2 *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    TT_DISPATCH_NO_TYPEINFO
    TT_DISPATCH_BY_NAME(FolderItems3_p2, kFolderItems3T)
    HRESULT WINAPI get_Count(LONG *plCount) override
    {
        if (!tt_probe_write_obj(plCount)) return E_POINTER;
        LONG cnt = 0;
        if (dir_still_exists()) {
            tt::ScopedLock lk(mu_);
            cnt = (LONG)entries_.size();
        }
        return p2_poke(plCount, cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_Application(IDispatch **ppid) override
    {
        if (!tt_probe_out_ptr((void **)ppid)) return E_POINTER;
        return parent_ ? parent_->get_Application(ppid) : E_FAIL;
    }
    HRESULT WINAPI get_Parent(IDispatch **ppid) override
    {
        if (!tt_probe_out_ptr((void **)ppid)) return E_POINTER;
        if (!parent_) return S_FALSE;
        return p2_addref_poke(ppid, static_cast<IDispatch *>(parent_), parent_);
    }
    HRESULT WINAPI Item(VARIANT index, FolderItem_p2 **ppid) override
    {
        if (!tt_probe_out_ptr((void **)ppid)) return E_POINTER;
        VARIANT v{};
        if (!unwrap_var_snap(&index, &v) || v.vt == 0 /* VT_EMPTY */) return E_NOTIMPL;
        if (!dir_still_exists()) return S_FALSE;
        if (v.vt == 10 /* VT_ERROR */) {
            Folder2_p2 *f2 = nullptr;
            if (parent_ && parent_->QueryInterface(IID_Folder2_p2, (void **)&f2) == S_OK && f2) {
                HRESULT hr = f2->get_Self(ppid);
                f2->Release();
                return hr;
            }
            return S_FALSE;
        }
        LONG idx = -1;
        if (var_to_long(&v, &idx)) {
            Entry e;
            {
                tt::SysvScopedLock lk(mu_);
                if (idx < 0 || (size_t)idx >= entries_.size()) return S_FALSE;
                e = entries_[(size_t)idx];
            }
            return p2_publish_com(ppid, new (std::nothrow) ShellFolderItemImpl(parent_, e.path, e.name, e.is_dir));
        }
        BSTR bstr = nullptr;
        if (v.vt == 8 /* VT_BSTR */) bstr = v.bstrVal;
        else if (v.vt == (0x4000 | 8) && v.pbstrVal) (void)tt_peek_copy(&bstr, v.pbstrVal, sizeof(bstr));
        if (bstr) {
            std::u16string rel;
            if (!tt_read_guest_wstr(bstr, rel)) return E_INVALIDARG;
            if (rel.empty() || rel.find(u"..") != std::u16string::npos || dir_path_.empty() || dir_path_[0] == u':')
                return S_FALSE;
            std::u16string full = dir_path_;
            if (full.back() != u'\\' && full.back() != u'/') full.push_back(u'\\');
            full += rel;
            auto gfa = lookup_api<DWORD (WINAPI *)(const WCHAR *), "kernel32", "GetFileAttributesW">();
            DWORD a = gfa ? gfa((const WCHAR *)full.c_str()) : 0xFFFFFFFFu;
            if (a == 0xFFFFFFFFu) return S_FALSE;
            size_t sep = rel.find_last_of(u"\\/");
            std::u16string nm = (sep == std::u16string::npos) ? rel : rel.substr(sep + 1);
            return p2_publish_com(ppid, new (std::nothrow) ShellFolderItemImpl(parent_, full, nm, (a & 0x10u) != 0));
        }
        return S_FALSE;
    }
    HRESULT WINAPI _NewEnum(tt::IUnknown **ppunk) override
    {
        if (!tt_probe_out_ptr((void **)ppunk)) return E_POINTER;
        return p2_publish_com(ppunk, new (std::nothrow) EnumImpl(this));
    }
    HRESULT WINAPI InvokeVerbEx(VARIANT verb, VARIANT args) override
    {
        std::u16string sverb, sargs;
        VARIANT v{}, a{};
        if (unwrap_var_snap(&verb, &v) && v.vt == VT_BSTR && v.bstrVal && !tt_read_guest_wstr(v.bstrVal, sverb)) return E_INVALIDARG;
        if (unwrap_var_snap(&args, &a) && a.vt == VT_BSTR && a.bstrVal && !tt_read_guest_wstr(a.bstrVal, sargs)) return E_INVALIDARG;
        if (!dir_still_exists()) return S_OK;
        std::vector<Entry> snap;
        {
            tt::SysvScopedLock lk(mu_);
            if (!tt::try_vec_grow(snap, entries_.size())) return E_OUTOFMEMORY;
            snap = entries_;
        }
        for (const Entry &e : snap) {
            HRESULT hr = shell_item_verb(e.path, sverb, sargs);
            if (hr < 0) return hr;
        }
        return S_OK;
    }
    HRESULT WINAPI Filter(LONG grfFlags, BSTR bstrFileSpec) override
    {
        std::u16string spec;
        if (bstrFileSpec && !tt_read_guest_wstr(bstrFileSpec, spec)) return E_INVALIDARG;
        bool want_dirs = (grfFlags == 0) || ((grfFlags & 0x20 /* SHCONTF_FOLDERS */) != 0);
        bool want_files = (grfFlags == 0) || ((grfFlags & 0x40 /* SHCONTF_NONFOLDERS */) != 0);
        std::vector<Entry> kept;
        if (!tt::try_vec_grow(kept, all_entries_.size())) return E_OUTOFMEMORY;
        for (const Entry &e : all_entries_) {
            if (e.is_dir && !want_dirs) continue;
            if (!e.is_dir && !want_files) continue;
            if (!spec.empty() && !tt_dos_wild_match((const WCHAR *)spec.c_str(), spec.size(),
                                                    (const WCHAR *)e.name.c_str(), e.name.size(), true))
                continue;
            kept.push_back(e);
        }
        tt::SysvScopedLock lk(mu_);
        entries_.swap(kept);
        return S_OK;
    }
    HRESULT WINAPI get_Verbs(FolderItemVerbs_p2 **ppfic) override
    {
        if (!tt_probe_out_ptr((void **)ppfic)) return E_POINTER;
        return S_FALSE;
    }
};

class ShellFolderDispImpl final : public Folder3_p2 {
    LONG refs_ = 1;
    IDispatch *app_ = nullptr;
    std::u16string path_;
    std::u16string title_;
    ~ShellFolderDispImpl()
    {
        IDispatch *a = __atomic_load_n(&app_, __ATOMIC_ACQUIRE);
        if (a) a->Release();
    }
public:
    ShellFolderDispImpl(std::u16string path, std::u16string title)
        : path_(std::move(path)), title_(std::move(title)) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IDispatch_ || id == IID_Folder_p2 ||
            id == IID_Folder2_p2 || id == IID_Folder3_p2) {
            return p2_addref_poke(ppv, static_cast<Folder3_p2 *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    TT_DISPATCH_NO_TYPEINFO
    TT_DISPATCH_BY_NAME(Folder3_p2, kFolder3T)
    HRESULT WINAPI get_Title(BSTR *pbs) override
    {
        if (!tt_probe_out_ptr((void **)pbs)) return E_POINTER;
        return p2l_poke_bstr(pbs, tt_alloc_bstr(title_));
    }
    HRESULT WINAPI get_Application(IDispatch **ppid) override
    {
        if (!tt_probe_out_ptr((void **)ppid)) return E_POINTER;
        IDispatch *a = __atomic_load_n(&app_, __ATOMIC_ACQUIRE);
        if (!a) {
            IDispatch *created = create_shell_dispatch_p2();
            if (!created) return E_OUTOFMEMORY;
            IDispatch *expected = nullptr;
            if (__atomic_compare_exchange_n(&app_, &expected, created, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                a = created;
            } else {
                created->Release();
                a = expected;
            }
        }
        return p2_addref_poke(ppid, a, a);
    }
    HRESULT WINAPI get_Parent(IDispatch **ppid) override
    {
        if (!tt_probe_out_ptr((void **)ppid)) return E_POINTER;
        Folder_p2 *pf = nullptr;
        HRESULT hr = get_ParentFolder(&pf);
        if (hr == S_OK && pf)
            return p2_publish_com(ppid, pf);
        return hr;
    }
    HRESULT WINAPI get_ParentFolder(Folder_p2 **ppsf) override
    {
        if (!tt_probe_out_ptr((void **)ppsf)) return E_POINTER;
        if (path_.empty() || path_[0] == u':') return S_FALSE;
        std::u16string p = path_;
        while (p.size() > 3 && (p.back() == u'\\' || p.back() == u'/')) p.pop_back();
        size_t sep = p.find_last_of(u"\\/");
        if (sep == std::u16string::npos || sep == 0) return S_FALSE;
        std::u16string par = (sep == 2 && p[1] == u':') ? p.substr(0, 3) : p.substr(0, sep);
        if (par == p) return S_FALSE;
        size_t tsep = par.find_last_of(u"\\/");
        std::u16string ttl = (tsep == std::u16string::npos || tsep + 1 >= par.size()) ? par : par.substr(tsep + 1);
        return p2_publish_com(ppsf, new (std::nothrow) ShellFolderDispImpl(std::move(par), std::move(ttl)));
    }
    HRESULT WINAPI Items(FolderItems_p2 **ppid) override
    {
        if (!tt_probe_out_ptr((void **)ppid)) return E_POINTER;
        return p2_publish_com(ppid, new (std::nothrow) ShellFolderItemsImpl(this, path_));
    }
    HRESULT WINAPI ParseName(BSTR bName, FolderItem_p2 **ppid) override
    {
        if (!tt_probe_out_ptr((void **)ppid)) return E_POINTER;
        if (!bName) return S_FALSE;
        std::u16string rel;
        if (!tt_read_guest_wstr(bName, rel)) return E_INVALIDARG;
        if (rel.empty() || path_.empty() || path_[0] == u':' || rel.find(u"..") != std::u16string::npos) return S_FALSE;
        std::u16string full = path_;
        if (full.back() != u'\\' && full.back() != u'/') full.push_back(u'\\');
        full += rel;
        auto gfa = lookup_api<DWORD (WINAPI *)(const WCHAR *), "kernel32", "GetFileAttributesW">();
        DWORD a = gfa ? gfa((const WCHAR *)full.c_str()) : 0xFFFFFFFFu;
        if (a == 0xFFFFFFFFu) return S_FALSE;
        size_t sep = rel.find_last_of(u"\\/");
        std::u16string nm = (sep == std::u16string::npos) ? rel : rel.substr(sep + 1);
        return p2_publish_com(ppid, new (std::nothrow) ShellFolderItemImpl(this, full, nm, (a & 0x10u) != 0));
    }
    HRESULT WINAPI NewFolder(BSTR bName, VARIANT) override
    {
        if (!bName) return E_INVALIDARG;
        std::u16string nm;
        if (!tt_read_guest_wstr(bName, nm) || nm.empty() || path_.empty() || path_[0] == u':' ||
            nm == u"." || nm.find(u"..") != std::u16string::npos ||
            nm.find(u'\\') != std::u16string::npos || nm.find(u'/') != std::u16string::npos)
            return E_INVALIDARG;
        std::u16string full = path_;
        if (full.back() != u'\\' && full.back() != u'/') full.push_back(u'\\');
        full += nm;
        auto cd = lookup_api<BOOL (WINAPI *)(const WCHAR *, void *), "kernel32", "CreateDirectoryW">();
        if (!cd) return E_FAIL;
        if (cd((const WCHAR *)full.c_str(), nullptr)) return S_OK;
        auto gle = lookup_api<DWORD (WINAPI *)(), "kernel32", "GetLastError">();
        DWORD err = gle ? gle() : 5u;
        return (err == 183 /* ERROR_ALREADY_EXISTS */) ? S_OK : (HRESULT)(0x80070000u | (err & 0xFFFFu));
    }
    HRESULT copy_or_move_here(VARIANT vItem, bool is_move)
    {
        if (path_.empty() || path_[0] == u':') return E_FAIL;
        VARIANT v{};
        if (!unwrap_var_snap(&vItem, &v)) return E_INVALIDARG;
        std::u16string src;
        if (v.vt == 8 /* VT_BSTR */ && v.bstrVal) {
            if (!tt_read_guest_wstr(v.bstrVal, src)) return E_INVALIDARG;
        } else if (v.vt == 9 /* VT_DISPATCH */ && v.pdispVal && guest_com_ok(v.pdispVal, 3)) {
            FolderItem_p2 *fi = nullptr;
            HRESULT qhr = guest_qi(v.pdispVal, IID_FolderItem_p2, (void **)&fi);
            if (qhr >= 0 && fi) {
                BSTR bs = nullptr;
                BstrGuard bs_g;
                HRESULT phr = E_FAIL;
                {
                    GuestRef fi_g(fi);
                    if (guest_com_ok(fi, 12)) { tt::AppCall app; phr = fi->get_Path(&bs); }
                    if (phr >= 0 && bs) bs_g.reset(bs);
                }
                if (phr >= 0 && bs) tt_read_guest_wstr(bs, src);
            }
        }
        if (src.empty()) return E_INVALIDARG;
        size_t sep = src.find_last_of(u"\\/");
        std::u16string fname = (sep == std::u16string::npos) ? src : src.substr(sep + 1);
        if (fname.empty() || fname == u"." || fname == u"..") return E_INVALIDARG;
        std::u16string dst = path_;
        if (dst.back() != u'\\' && dst.back() != u'/') dst.push_back(u'\\');
        dst += fname;
        if (is_move) {
            auto mf = lookup_api<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD), "kernel32", "MoveFileExW">();
            if (!mf) return E_FAIL;
            if (mf((const WCHAR *)src.c_str(), (const WCHAR *)dst.c_str(), 1u | 2u /* REPLACE_EXISTING | COPY_ALLOWED */))
                return S_OK;
        } else {
            auto cf = tt_copy_file_over;
            if (!cf) return E_FAIL;
            if (cf((const WCHAR *)src.c_str(), (const WCHAR *)dst.c_str(), FALSE))
                return S_OK;
        }
        auto gle = lookup_api<DWORD (WINAPI *)(), "kernel32", "GetLastError">();
        DWORD err = gle ? gle() : 2u;
        return (HRESULT)(0x80070000u | (err & 0xFFFFu));
    }
    HRESULT WINAPI MoveHere(VARIANT vItem, VARIANT) override { return copy_or_move_here(vItem, true); }
    HRESULT WINAPI CopyHere(VARIANT vItem, VARIANT) override { return copy_or_move_here(vItem, false); }
    HRESULT WINAPI GetDetailsOf(VARIANT, int, BSTR *pbs) override
    {
        if (!tt_probe_out_ptr((void **)pbs)) return E_POINTER;
        return p2l_poke_bstr(pbs, tt_SysAllocString((const WCHAR *)u""));
    }
    HRESULT WINAPI get_Self(FolderItem_p2 **ppfi) override
    {
        if (!tt_probe_out_ptr((void **)ppfi)) return E_POINTER;
        return p2_publish_com(ppfi, new (std::nothrow) ShellFolderItemImpl(this, path_, title_, true));
    }
    HRESULT WINAPI get_OfflineStatus(LONG *pul) override { if (!tt_probe_write_obj(pul)) return E_POINTER; *pul = -1; return S_OK; }
    HRESULT WINAPI Synchronize() override { return S_OK; }
    HRESULT WINAPI get_HaveToShowWebViewBarricade(VARIANT_BOOL *pb) override { if (!tt_probe_write_obj(pb)) return E_POINTER; *pb = 0; return S_OK; }
    HRESULT WINAPI DismissedWebViewBarricade() override { return S_OK; }
    HRESULT WINAPI get_ShowWebViewBarricade(VARIANT_BOOL *pb) override { if (!tt_probe_write_obj(pb)) return E_POINTER; *pb = 0; return S_OK; }
    HRESULT WINAPI put_ShowWebViewBarricade(VARIANT_BOOL) override { return S_OK; }
};

inline HRESULT WINAPI ShellLinkDualImpl::get_Target(FolderItem_p2 **ppfi)
{
    if (!tt_probe_out_ptr((void **)ppfi)) return E_POINTER;
    if (!sl_) return S_FALSE;
    std::u16string full;
    HRESULT hr = read_sl_str([&](WCHAR *b, int c) { return sl_->GetPath(b, c, nullptr, 0); }, full);
    if (hr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
    if (hr < 0 || full.empty()) return S_FALSE;
    size_t sep = full.find_last_of(u"\\/");
    size_t nm_off = (sep == std::u16string::npos) ? 0u : sep + 1u;
    size_t nm_len = full.size() - nm_off;
    std::u16string nm;
    if (!tt::try_str_reset_resize(nm, nm_len)) return E_OUTOFMEMORY;
    if (nm_len) memcpy(&nm[0], full.data() + nm_off, nm_len * sizeof(char16_t));
    auto gfa = lookup_api<DWORD (WINAPI *)(const WCHAR *), "kernel32", "GetFileAttributesW">();
    DWORD attr = gfa ? gfa(reinterpret_cast<const WCHAR *>(full.c_str())) : 0;
    bool is_dir = (attr != 0xFFFFFFFFu) && ((attr & 0x10u) != 0);
    return p2_publish_com(ppfi, new (std::nothrow) ShellFolderItemImpl(nullptr, std::move(full), std::move(nm), is_dir));
}

inline HRESULT WINAPI ShellFolderItemImpl::get_GetFolder(IDispatch **ppid)
{
    if (!tt_probe_out_ptr((void **)ppid)) return E_POINTER;
    if (!is_dir_) return E_NOTIMPL;
    return p2_publish_com(ppid, new (std::nothrow) ShellFolderDispImpl(path_, name_));
}

struct IShellDispatch_ : IDispatch {
    virtual HRESULT WINAPI get_Application(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI get_Parent(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI NameSpace(VARIANT vDir, IDispatch **ppsdf) = 0;
    virtual HRESULT WINAPI BrowseForFolder(LONG Hwnd, BSTR Title, LONG Options, VARIANT RootFolder, IDispatch **ppsdf) = 0;
    virtual HRESULT WINAPI Windows(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI Open(VARIANT vDir) = 0;
    virtual HRESULT WINAPI Explore(VARIANT vDir) = 0;
    virtual HRESULT WINAPI MinimizeAll() = 0;
    virtual HRESULT WINAPI UndoMinimizeALL() = 0;
    virtual HRESULT WINAPI FileRun() = 0;
    virtual HRESULT WINAPI CascadeWindows() = 0;
    virtual HRESULT WINAPI TileVertically() = 0;
    virtual HRESULT WINAPI TileHorizontally() = 0;
    virtual HRESULT WINAPI ShutdownWindows() = 0;
    virtual HRESULT WINAPI Suspend() = 0;
    virtual HRESULT WINAPI EjectPC() = 0;
    virtual HRESULT WINAPI SetTime() = 0;
    virtual HRESULT WINAPI TrayProperties() = 0;
    virtual HRESULT WINAPI Help() = 0;
    virtual HRESULT WINAPI FindFiles() = 0;
    virtual HRESULT WINAPI FindComputer() = 0;
    virtual HRESULT WINAPI RefreshMenu() = 0;
    virtual HRESULT WINAPI ControlPanelItem(BSTR bstrDir) = 0;
};

struct IShellDispatch2_ : IShellDispatch_ {
    virtual HRESULT WINAPI IsRestricted(BSTR group, BSTR restriction, LONG *value) = 0;
    virtual HRESULT WINAPI ShellExecute(BSTR file, VARIANT args, VARIANT dir, VARIANT op, VARIANT show) = 0;
    virtual HRESULT WINAPI FindPrinter(BSTR name, BSTR location, BSTR model) = 0;
    virtual HRESULT WINAPI GetSystemInformation(BSTR name, VARIANT *ret) = 0;
    virtual HRESULT WINAPI ServiceStart(BSTR service, VARIANT persistent, VARIANT *ret) = 0;
    virtual HRESULT WINAPI ServiceStop(BSTR service, VARIANT persistent, VARIANT *ret) = 0;
    virtual HRESULT WINAPI IsServiceRunning(BSTR service, VARIANT *running) = 0;
    virtual HRESULT WINAPI CanStartStopService(BSTR service, VARIANT *ret) = 0;
    virtual HRESULT WINAPI ShowBrowserBar(BSTR clsid, VARIANT show, VARIANT *ret) = 0;
};

static constexpr tt::DispMember kIShellDispatch[] = {
    TT_DISP_GET(IShellDispatch_, Application, 0x60020000), TT_DISP_GET(IShellDispatch_, Parent, 0x60020001),
    TT_DISP_METHOD(IShellDispatch_, NameSpace, " vDir", 0x60020002),
    TT_DISP_METHOD(IShellDispatch_, BrowseForFolder, " Hwnd Title Options RootFolder?", 0x60020003),
    TT_DISP_METHOD(IShellDispatch_, Windows, "", 0x60020004), TT_DISP_METHOD(IShellDispatch_, Open, " vDir", 0x60020005),
    TT_DISP_METHOD(IShellDispatch_, Explore, " vDir", 0x60020006), TT_DISP_METHOD(IShellDispatch_, MinimizeAll, "", 0x60020007),
    TT_DISP_METHOD(IShellDispatch_, UndoMinimizeALL, "", 0x60020008), TT_DISP_METHOD(IShellDispatch_, FileRun, "", 0x60020009),
    TT_DISP_METHOD(IShellDispatch_, CascadeWindows, "", 0x6002000a),
    TT_DISP_METHOD(IShellDispatch_, TileVertically, "", 0x6002000b),
    TT_DISP_METHOD(IShellDispatch_, TileHorizontally, "", 0x6002000c),
    TT_DISP_METHOD(IShellDispatch_, ShutdownWindows, "", 0x6002000d), TT_DISP_METHOD(IShellDispatch_, Suspend, "", 0x6002000e),
    TT_DISP_METHOD(IShellDispatch_, EjectPC, "", 0x6002000f), TT_DISP_METHOD(IShellDispatch_, SetTime, "", 0x60020010),
    TT_DISP_METHOD(IShellDispatch_, TrayProperties, "", 0x60020011), TT_DISP_METHOD(IShellDispatch_, Help, "", 0x60020012),
    TT_DISP_METHOD(IShellDispatch_, FindFiles, "", 0x60020013), TT_DISP_METHOD(IShellDispatch_, FindComputer, "", 0x60020014),
    TT_DISP_METHOD(IShellDispatch_, RefreshMenu, "", 0x60020015),
    TT_DISP_METHOD(IShellDispatch_, ControlPanelItem, " bstrDir", 0x60020016),
};
static constexpr tt::DispTable kIShellDispatchT = { kIShellDispatch, std::size(kIShellDispatch) };
static constexpr tt::DispMember kIShellDispatch2[] = {
    TT_DISP_METHOD(IShellDispatch2_, IsRestricted, " group restriction", 0x60030000),
    TT_DISP_METHOD(IShellDispatch2_, ShellExecute, " File vArgs? vDir? vOperation? vShow?", 0x60030001),
    TT_DISP_METHOD(IShellDispatch2_, FindPrinter, " name= location= model=", 0x60030002),
    TT_DISP_METHOD(IShellDispatch2_, GetSystemInformation, " name", 0x60030003),
    TT_DISP_METHOD(IShellDispatch2_, ServiceStart, " service persistent", 0x60030004),
    TT_DISP_METHOD(IShellDispatch2_, ServiceStop, " service persistent", 0x60030005),
    TT_DISP_METHOD(IShellDispatch2_, IsServiceRunning, " service", 0x60030006),
    TT_DISP_METHOD(IShellDispatch2_, CanStartStopService, " service", 0x60030007),
    TT_DISP_METHOD(IShellDispatch2_, ShowBrowserBar, " clsid show", 0x60030008),
};
static constexpr tt::DispTable kIShellDispatch2T = { kIShellDispatch2, std::size(kIShellDispatch2), &kIShellDispatchT };

class ShellDispatchImpl final : public IShellDispatch2_ {
    LONG refs_ = 1;
    ~ShellDispatchImpl() = default;

    static std::u16string title_from_path(const std::u16string &p)
    {
        if (p.empty()) return {};
        std::u16string s = p;
        while (s.size() > 3 && (s.back() == u'\\' || s.back() == u'/')) s.pop_back();
        size_t sep = s.find_last_of(u"\\/");
        return (sep == std::u16string::npos || sep + 1 >= s.size()) ? s : s.substr(sep + 1);
    }

public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IDispatch_ || id == IID_IShellDispatch_ || id == IID_IShellDispatch2_) {
            return p2_addref_poke(ppv, static_cast<IShellDispatch2_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *pct) override
    {
        if (!tt_probe_write_obj(pct)) return E_POINTER;
        *pct = 1;
        return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **pp) override
    {
        if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
        if (i != 0) return (HRESULT)0x8002000B /* DISP_E_BADINDEX */;
        auto *ti = new (std::nothrow) MinimalTypeInfoImpl(IID_IShellDispatch2_, u"IShellDispatch", &kIShellDispatch2T);
        if (!ti) return E_OUTOFMEMORY;
        ITypeInfo *out = reinterpret_cast<ITypeInfo *>(ti);
        if (!tt_probe_poke_copy(pp, &out, sizeof(out))) { ti->Release(); return E_POINTER; }
        return S_OK;
    }
    TT_DISPATCH_BY_NAME(IShellDispatch2_, kIShellDispatch2T)
    HRESULT WINAPI get_Application(IDispatch **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return p2_addref_poke(p, this, this); }
    HRESULT WINAPI get_Parent(IDispatch **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return p2_addref_poke(p, this, this); }
    HRESULT WINAPI NameSpace(VARIANT vDir, IDispatch **p) override
    {
        if (!tt_probe_out_ptr((void **)p)) return E_POINTER;
        VARIANT v{};
        if (!unwrap_var_snap(&vDir, &v)) return S_FALSE;
        auto publish_folder = [&](const std::u16string &fp, const std::u16string &title) -> HRESULT {
            IDispatch *obj = new (std::nothrow) ShellFolderDispImpl(fp, title);
            if (!obj) return E_OUTOFMEMORY;
            if (!tt_probe_poke_copy(p, &obj, sizeof(obj))) { obj->Release(); return E_POINTER; }
            return S_OK;
        };
        LONG csidl = -1;
        if (var_to_long(&v, &csidl)) {
            if (csidl == 0x04 /* ssfPRINTERS */) return publish_folder(u"::{2227A280-3AEA-1069-A2DE-08002B30309D}", u"Printers");
            if (csidl == 0x0A /* ssfBITBUCKET */) return publish_folder(u"::{645FF040-5081-101B-9F08-00AA002F954E}", u"Recycle Bin");
            if (csidl == 0x11 /* ssfDRIVES */) return publish_folder(u"::{20D04FE0-3AEA-1069-A2D8-08002B30309D}", u"This PC");
            if (csidl == 0x12 /* ssfNETWORK */) return publish_folder(u"::{208D2C60-3AEA-1069-A2D7-08002B30309D}", u"Network");
            if (csidl == 0x03 /* ssfCONTROLS */) return publish_folder(u"::{26EE0668-A00A-44D7-9371-BEB064C98683}", u"Control Panel");
            std::u16string path;
            int qid = (int)csidl;
            auto lookup_kf = [&](int cid) -> bool {
                int norm = (cid == 0x10 /* CSIDL_DESKTOPDIRECTORY */) ? 0x00 : cid;
                if (norm < 0) return false;
                auto sgkp = lookup_api<HRESULT (WINAPI *)(const GUID *, DWORD, HANDLE, WCHAR **), "shell32", "SHGetKnownFolderPath">();
                if (!sgkp) return false;
                for (const auto &kf : kKnownFolders) {
                    if (kf.csidl == norm) {
                        WCHAR *kp = nullptr;
                        if (sgkp(&kf.id, 0, nullptr, &kp) == S_OK && kp) {
                            bool ok = tt_peek_guest_wstr(kp, path) && !path.empty();
                            tt_CoTaskMemFree(kp);
                            if (ok) return true;
                            path.clear();
                        }
                        break;
                    }
                }
                return false;
            };
            bool resolved = lookup_kf(qid);
            if (!resolved) {
                int alt = qid;
                if (qid == 0x1D /* CSIDL_ALTSTARTUP */) alt = 0x07 /* CSIDL_STARTUP */;
                else if (qid == 0x1E /* CSIDL_COMMON_ALTSTARTUP */) alt = 0x18 /* CSIDL_COMMON_STARTUP */;
                else if (qid == 0x1F /* CSIDL_COMMON_FAVORITES */) alt = 0x06 /* CSIDL_FAVORITES */;
                if (alt != qid) resolved = lookup_kf(alt);
                if (!resolved) {
                    auto sgfp = lookup_api<HRESULT (WINAPI *)(HWND, int, HANDLE, DWORD, WCHAR *), "shell32", "SHGetFolderPathW">();
                    WCHAR buf[1024] = {};
                    if (sgfp && sgfp(nullptr, qid, nullptr, 0, buf) != S_OK && alt != qid) {
                        buf[0] = 0;
                        sgfp(nullptr, alt, nullptr, 0, buf);
                    }
                    if (buf[0]) path.assign((const char16_t *)buf);
                }
            }
            if (!path.empty()) return publish_folder(path, title_from_path(path));
            return S_FALSE;
        }
        if (v.vt == 8 /* VT_BSTR */ && v.bstrVal) {
            std::u16string s;
            if (!tt_read_guest_wstr(v.bstrVal, s)) return E_INVALIDARG;
            if (s.empty()) return S_FALSE;
            bool is_abs = (s.size() >= 3 && s[1] == u':' && (s[2] == u'\\' || s[2] == u'/')) ||
                          (s.size() >= 2 && s[0] == u'\\' && s[1] == u'\\') ||
                          (s.size() >= 2 && s[0] == u':' && s[1] == u':');
            if (!is_abs) return S_FALSE;
            if (s[0] != u':') {
                auto gfa = lookup_api<DWORD (WINAPI *)(const WCHAR *), "kernel32", "GetFileAttributesW">();
                DWORD a = gfa ? gfa((const WCHAR *)s.c_str()) : 0xFFFFFFFFu;
                if (a == 0xFFFFFFFFu || !(a & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */)) return S_FALSE;
                while (s.size() > 3 && (s.back() == u'\\' || s.back() == u'/')) s.pop_back();
            }
            return publish_folder(s, title_from_path(s));
        }
        return S_FALSE;
    }
    HRESULT WINAPI BrowseForFolder(LONG, BSTR, LONG, VARIANT, IDispatch **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return S_FALSE; }
    HRESULT WINAPI Windows(IDispatch **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return S_FALSE; }
    /* a path, or the number of a special folder */
    HRESULT WINAPI Open(VARIANT where) override
    {
        VARIANT v{};
        bool have = unwrap_var_snap(&where, &v);
        std::u16string path;
        if (have && v.vt == VT_BSTR) {
            if (!v.bstrVal || !tt_read_guest_wstr(v.bstrVal, path)) return E_INVALIDARG;
            return path.empty() ? E_INVALIDARG : shell_run(path, {}, {});
        }
        IDispatch *folder = nullptr;
        HRESULT hr = NameSpace(where, &folder);
        if (hr != S_OK || !folder) return hr < 0 ? hr : E_INVALIDARG;
        FolderItem_p2 *self = nullptr;
        BSTR p = nullptr;
        hr = static_cast<Folder3_p2 *>(folder)->get_Self(&self);
        if (hr >= 0 && self) hr = self->get_Path(&p);
        if (hr >= 0 && p) hr = shell_run((const char16_t *)p, {}, {});
        tt_SysFreeString(p);
        if (self) self->Release();
        folder->Release();
        return hr;
    }
    HRESULT WINAPI Explore(VARIANT where) override { return Open(where); }
    HRESULT WINAPI MinimizeAll() override { return S_OK; }
    HRESULT WINAPI UndoMinimizeALL() override { return S_OK; }
    HRESULT WINAPI FileRun() override { return S_OK; }
    HRESULT WINAPI CascadeWindows() override { return S_OK; }
    HRESULT WINAPI TileVertically() override { return S_OK; }
    HRESULT WINAPI TileHorizontally() override { return S_OK; }
    HRESULT WINAPI ShutdownWindows() override { return E_NOTIMPL; }
    HRESULT WINAPI Suspend() override { return E_NOTIMPL; }
    HRESULT WINAPI EjectPC() override { return E_NOTIMPL; }
    HRESULT WINAPI SetTime() override { return E_NOTIMPL; }
    HRESULT WINAPI TrayProperties() override { return S_OK; }
    HRESULT WINAPI Help() override { return S_OK; }
    HRESULT WINAPI FindFiles() override { return S_OK; }
    HRESULT WINAPI FindComputer() override { return S_OK; }
    HRESULT WINAPI RefreshMenu() override { return S_OK; }
    HRESULT WINAPI ControlPanelItem(BSTR) override { return S_OK; }
    HRESULT WINAPI IsRestricted(BSTR, BSTR, LONG *value) override { if (!tt_probe_write_obj(value)) return E_POINTER; *value = 0; return S_OK; }
    HRESULT WINAPI ShellExecute(BSTR file, VARIANT args, VARIANT dir, VARIANT op, VARIANT show) override
    {
        if (!file) return S_OK;
        std::u16string sfile, sargs, sdir, sop;
        if (!tt_read_guest_wstr(file, sfile)) return E_INVALIDARG;
        if (sfile.empty()) return S_OK;
        auto se = lookup_api<HINSTANCE (WINAPI *)(HWND, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, int), "shell32", "ShellExecuteW">();
        if (!se) return S_OK;
        VARIANT va{}, vd{}, vo{};
        bool has_a = false, has_d = false, has_o = false;
        if (unwrap_var_snap(&args, &va) && va.vt == 8 && va.bstrVal) { if (!tt_read_guest_wstr(va.bstrVal, sargs)) return E_INVALIDARG; has_a = true; }
        if (unwrap_var_snap(&dir, &vd) && vd.vt == 8 && vd.bstrVal) { if (!tt_read_guest_wstr(vd.bstrVal, sdir)) return E_INVALIDARG; has_d = true; }
        if (unwrap_var_snap(&op, &vo) && vo.vt == 8 && vo.bstrVal) { if (!tt_read_guest_wstr(vo.bstrVal, sop)) return E_INVALIDARG; has_o = true; }
        LONG sh = 1;
        var_to_long(&show, &sh);
        se(nullptr, has_o ? (const WCHAR *)sop.c_str() : nullptr, (const WCHAR *)sfile.c_str(),
           has_a ? (const WCHAR *)sargs.c_str() : nullptr, has_d ? (const WCHAR *)sdir.c_str() : nullptr, (int)sh);
        return S_OK;
    }
    HRESULT WINAPI FindPrinter(BSTR, BSTR, BSTR) override { return S_OK; }
    HRESULT WINAPI GetSystemInformation(BSTR, VARIANT *ret) override { if (!tt_probe_write_obj(ret)) return E_POINTER; memset(ret, 0, sizeof(*ret)); return S_FALSE; }
    HRESULT WINAPI ServiceStart(BSTR, VARIANT, VARIANT *ret) override { if (ret && tt_probe_write_obj(ret)) { memset(ret, 0, sizeof(*ret)); ret->vt = 11; ret->boolVal = 0; } return S_OK; }
    HRESULT WINAPI ServiceStop(BSTR, VARIANT, VARIANT *ret) override { if (ret && tt_probe_write_obj(ret)) { memset(ret, 0, sizeof(*ret)); ret->vt = 11; ret->boolVal = 0; } return S_OK; }
    HRESULT WINAPI IsServiceRunning(BSTR service, VARIANT *running) override
    {
        if (!tt_probe_write_obj(running)) return E_POINTER;
        memset(running, 0, sizeof(*running));
        running->vt = 11 /* VT_BOOL */;
        running->boolVal = 0 /* VARIANT_FALSE */;
        if (!service) return S_OK;
        std::u16string sname;
        if (!tt_read_guest_wstr(service, sname)) return E_INVALIDARG;
        if (sname.empty()) return S_OK;
        auto oscm = lookup_api<HANDLE (WINAPI *)(const WCHAR *, const WCHAR *, DWORD), "advapi32", "OpenSCManagerW">();
        auto os = lookup_api<HANDLE (WINAPI *)(HANDLE, const WCHAR *, DWORD), "advapi32", "OpenServiceW">();
        auto qs = lookup_api<BOOL (WINAPI *)(HANDLE, int, BYTE *, DWORD, DWORD *), "advapi32", "QueryServiceStatusEx">();
        auto csh = lookup_api<BOOL (WINAPI *)(HANDLE), "advapi32", "CloseServiceHandle">();
        if (oscm && os && qs && csh) {
            HANDLE scm = oscm(nullptr, nullptr, 1 /* SC_MANAGER_CONNECT */);
            if (scm) {
                HANDLE svc = os(scm, (const WCHAR *)sname.c_str(), 4 /* SERVICE_QUERY_STATUS */);
                if (svc) {
                    struct { DWORD type, state, acc, w32, svc, chk, wait, pid, flags; } st = {};
                    DWORD need = 0;
                    if (qs(svc, 0 /* SC_STATUS_PROCESS_INFO */, (BYTE *)&st, sizeof(st), &need) && st.state == 4 /* SERVICE_RUNNING */)
                        running->boolVal = (VARIANT_BOOL)-1 /* VARIANT_TRUE */;
                    csh(svc);
                }
                csh(scm);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI CanStartStopService(BSTR, VARIANT *ret) override { if (ret && tt_probe_write_obj(ret)) { memset(ret, 0, sizeof(*ret)); ret->vt = 11; ret->boolVal = 0; } return S_OK; }
    HRESULT WINAPI ShowBrowserBar(BSTR, VARIANT, VARIANT *ret) override { if (ret && tt_probe_write_obj(ret)) { memset(ret, 0, sizeof(*ret)); ret->vt = 11; ret->boolVal = 0; } return S_OK; }
};

static IDispatch *create_shell_dispatch_p2()
{
    return new (std::nothrow) ShellDispatchImpl();
}

struct IShellFolderViewDual_ : IDispatch {
    virtual HRESULT WINAPI get_Application(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI get_Parent(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI get_Folder(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI SelectedItems(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI get_FocusedItem(IDispatch **ppid) = 0;
    virtual HRESULT WINAPI SelectItem(VARIANT *pvfi, int32_t dwFlags) = 0;
    virtual HRESULT WINAPI PopupItemMenu(IDispatch *pfi, VARIANT vx, VARIANT vy, BSTR *pbs) = 0;
    virtual HRESULT WINAPI get_Script(IDispatch **ppDisp) = 0;
    virtual HRESULT WINAPI get_ViewOptions(LONG *plViewOptions) = 0;
    /* IShellFolderViewDual2 */
    virtual HRESULT WINAPI get_CurrentViewMode(UINT *pViewMode) = 0;
    virtual HRESULT WINAPI put_CurrentViewMode(UINT viewMode) = 0;
    virtual HRESULT WINAPI SelectItemRelative(int iRelative) = 0;
    /* IShellFolderViewDual3 */
    virtual HRESULT WINAPI get_GroupBy(BSTR *pbstrGroupBy) = 0;
    virtual HRESULT WINAPI put_GroupBy(BSTR bstrGroupBy) = 0;
    virtual HRESULT WINAPI get_FolderFlags(DWORD *pdwFlags) = 0;
    virtual HRESULT WINAPI put_FolderFlags(DWORD dwFlags) = 0;
    virtual HRESULT WINAPI get_SortColumns(BSTR *pbstrSortColumns) = 0;
    virtual HRESULT WINAPI put_SortColumns(BSTR bstrSortColumns) = 0;
    virtual HRESULT WINAPI put_IconSize(int iIconSize) = 0;
    virtual HRESULT WINAPI get_IconSize(int *piIconSize) = 0;
    virtual HRESULT WINAPI FilterView(BSTR bstrFilterText) = 0;
};

class ShellFolderViewDualImpl final : public IShellFolderViewDual_ {
    LONG refs_ = 1;
    bool is_oc_ = false;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    UINT view_mode_ = 1;
    DWORD folder_flags_ = 0;
    int icon_size_ = 32;
    int sel_idx_ = 0;
    std::u16string group_by_;
    std::u16string sort_cols_;
    std::u16string filter_;
    P2PersistTearOff<ShellFolderViewDualImpl> persist_{ this, &CLSID_ShellFolderViewOC_ };
    P2OleObjectTearOff<ShellFolderViewDualImpl> ole_obj_{ this, &CLSID_ShellFolderViewOC_ };
    static void destroy(void *p)
    {
        auto *self = static_cast<ShellFolderViewDualImpl *>(p);
        if (!self) return;
        if (!tt_unwind_ending && self->ole_obj_.has_refs()) {
            tt::UnwindUndo retry(self, destroy, false, true);
            self->ole_obj_.drain_refs();
            retry.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(ShellFolderViewDualImpl *p) { destroy(p); }
    ~ShellFolderViewDualImpl() { pthread_mutex_destroy(&mu_); }
public:
    explicit ShellFolderViewDualImpl(bool is_oc = false) : is_oc_(is_oc) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IDispatch_ || id == IID_IShellFolderViewDual_ ||
            id == IID_IShellFolderViewDual2_ || id == IID_IShellFolderViewDual3_) {
            return p2_addref_poke(ppv, static_cast<IShellFolderViewDual_ *>(this), this);
        }
        if (is_oc_ && id == IID_IPersist_) {
            return p2_addref_poke(ppv, static_cast<IPersist_ *>(&persist_), this);
        }
        if (is_oc_ && id == IID_IOleObject_) {
            return p2_addref_poke(ppv, static_cast<IOleObject_ *>(&ole_obj_), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) destroy_cold(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *pct) override
    {
        if (!tt_probe_write_obj(pct)) return E_POINTER;
        *pct = 1;
        return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **pp) override
    {
        if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
        if (i != 0) return (HRESULT)0x8002000B /* DISP_E_BADINDEX */;
        auto *ti = new (std::nothrow) MinimalTypeInfoImpl(IID_IShellFolderViewDual3_, u"IShellFolderViewDual3");
        if (!ti) return E_OUTOFMEMORY;
        ITypeInfo *out = reinterpret_cast<ITypeInfo *>(ti);
        if (!tt_probe_poke_copy(pp, &out, sizeof(out))) { ti->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT cNames, LCID, DISPID *rg) override
    {
        if (cNames) {
            size_t bytes = 0;
            if (!rg || !tt::checked_mul((size_t)cNames, sizeof(DISPID), &bytes) || !tt_mem_writable(rg, bytes))
                return E_POINTER;
            for (UINT i = 0; i < cNames; i++) rg[i] = -1;
        }
        return (HRESULT)0x80020006 /* DISP_E_UNKNOWNNAME */;
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return (HRESULT)0x80020003 /* DISP_E_MEMBERNOTFOUND */; }
    HRESULT WINAPI get_Application(IDispatch **p) override
    {
        if (!tt_probe_out_ptr((void **)p)) return E_POINTER;
        return p2_publish_com(p, new (std::nothrow) ShellDispatchImpl());
    }
    HRESULT WINAPI get_Parent(IDispatch **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return p2_addref_poke(p, this, this); }
    HRESULT WINAPI get_Folder(IDispatch **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return S_FALSE; }
    HRESULT WINAPI SelectedItems(IDispatch **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return S_FALSE; }
    HRESULT WINAPI get_FocusedItem(IDispatch **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return S_FALSE; }
    HRESULT WINAPI SelectItem(VARIANT *, int32_t) override { return S_OK; }
    HRESULT WINAPI PopupItemMenu(IDispatch *, VARIANT, VARIANT, BSTR *pbs) override { if (!tt_probe_out_ptr((void **)pbs)) return E_POINTER; return S_FALSE; }
    HRESULT WINAPI get_Script(IDispatch **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return S_FALSE; }
    HRESULT WINAPI get_ViewOptions(LONG *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI get_CurrentViewMode(UINT *p) override
    {
        if (!tt_probe_write_obj(p)) return E_POINTER;
        pthread_mutex_lock(&mu_); UINT m = view_mode_; pthread_mutex_unlock(&mu_);
        *p = m; return S_OK;
    }
    HRESULT WINAPI put_CurrentViewMode(UINT m) override
    {
        pthread_mutex_lock(&mu_); view_mode_ = m; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SelectItemRelative(int rel) override
    {
        pthread_mutex_lock(&mu_); sel_idx_ += rel; if (sel_idx_ < 0) sel_idx_ = 0; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_GroupBy(BSTR *p) override
    {
        if (!tt_probe_out_ptr((void **)p)) return E_POINTER;
        pthread_mutex_lock(&mu_); std::u16string s = group_by_; pthread_mutex_unlock(&mu_);
        if (s.empty()) return S_FALSE;
        return p2l_poke_bstr(p, tt_alloc_bstr(s));
    }
    HRESULT WINAPI put_GroupBy(BSTR bs) override
    {
        std::u16string s;
        if (bs && !tt_read_guest_wstr(bs, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); group_by_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_FolderFlags(DWORD *p) override
    {
        if (!tt_probe_write_obj(p)) return E_POINTER;
        pthread_mutex_lock(&mu_); DWORD f = folder_flags_; pthread_mutex_unlock(&mu_);
        *p = f; return S_OK;
    }
    HRESULT WINAPI put_FolderFlags(DWORD f) override
    {
        pthread_mutex_lock(&mu_); folder_flags_ = f; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_SortColumns(BSTR *p) override
    {
        if (!tt_probe_out_ptr((void **)p)) return E_POINTER;
        pthread_mutex_lock(&mu_); std::u16string s = sort_cols_; pthread_mutex_unlock(&mu_);
        if (s.empty()) return S_FALSE;
        return p2l_poke_bstr(p, tt_alloc_bstr(s));
    }
    HRESULT WINAPI put_SortColumns(BSTR bs) override
    {
        std::u16string s;
        if (bs && !tt_read_guest_wstr(bs, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); sort_cols_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_IconSize(int sz) override
    {
        pthread_mutex_lock(&mu_); if (sz > 0) icon_size_ = sz; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_IconSize(int *p) override
    {
        if (!tt_probe_write_obj(p)) return E_POINTER;
        pthread_mutex_lock(&mu_); int sz = icon_size_; pthread_mutex_unlock(&mu_);
        *p = sz; return S_OK;
    }
    HRESULT WINAPI FilterView(BSTR bs) override
    {
        std::u16string s;
        if (bs && !tt_read_guest_wstr(bs, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); filter_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
};

class ShellItemComImpl final : public IShellItem_ {
    struct PersistTearOff final : public IPersistIDList_ {
        ShellItemComImpl *owner_;
        explicit PersistTearOff(ShellItemComImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetClassID(GUID *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = CLSID_ShellItem_; return S_OK; }
        HRESULT WINAPI SetIDList(const void *pidl) override
        {
            if (!pidl) return E_INVALIDARG;
            auto fn_clone = lookup_api<void *(WINAPI *)(const void *), "shell32", "ILClone">();
            void *cloned = fn_clone ? fn_clone(pidl) : nullptr;
            if (!cloned) return E_OUTOFMEMORY;
            void *old = nullptr;
            pthread_mutex_lock(&owner_->mu_);
            old = owner_->pidl_;
            owner_->pidl_ = cloned;
            pthread_mutex_unlock(&owner_->mu_);
            if (old) {
                auto fn_free = lookup_api<void (WINAPI *)(void *), "shell32", "ILFree">();
                if (fn_free) fn_free(old);
            }
            return S_OK;
        }
        HRESULT WINAPI GetIDList(void **ppidl) override
        {
            if (!tt_probe_out_ptr(ppidl)) return E_POINTER;
            pthread_mutex_lock(&owner_->mu_);
            void *p = owner_->pidl_;
            auto fn_clone = lookup_api<void *(WINAPI *)(const void *), "shell32", "ILClone">();
            void *cloned = (p && fn_clone) ? fn_clone(p) : nullptr;
            pthread_mutex_unlock(&owner_->mu_);
            if (!cloned) return E_FAIL;
            if (!p2_poke(ppidl, cloned)) { tt_CoTaskMemFree(cloned); return E_POINTER; }
            return S_OK;
        }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    PersistTearOff persist_;
    P2PersistStreamTearOff<ShellItemComImpl> pstm_;
    void *pidl_ = nullptr;

    ~ShellItemComImpl()
    {
        if (pidl_) {
            auto fn_free = lookup_api<void (WINAPI *)(void *), "shell32", "ILFree">();
            if (fn_free) fn_free(pidl_);
        }
        pthread_mutex_destroy(&mu_);
    }

public:
    ShellItemComImpl() : persist_(this), pstm_(this, &CLSID_ShellItem_) {}

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IShellItem_) {
            return p2_addref_poke(ppv, static_cast<IShellItem_ *>(this), this);
        }
        if (id == IID_IPersist_ || id == IID_IPersistIDList_) {
            return p2_addref_poke(ppv, static_cast<IPersistIDList_ *>(&persist_), this);
        }
        if (id == IID_IPersistStream_) {
            return p2_addref_poke(ppv, static_cast<IPersistStream_ *>(&pstm_), this);
        }
        return tt_com_qi_ftm(this, id, ppv);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI BindToHandler(void *, const GUID &bhid, const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID bg, id;
        if (!tt_probe_guid_ref(bhid, &bg) || !tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        static constexpr GUID kBHID_PropertyStore = { 0x0384e1a4, 0x1523, 0x439c, { 0xa4, 0xc8, 0xab, 0x91, 0x10, 0x52, 0xf5, 0x86 } };
        static constexpr GUID kBHID_Stream = { 0x1cebb3ab, 0x7c10, 0x499a, { 0xa4, 0x17, 0x92, 0xca, 0x16, 0xc4, 0xcb, 0x83 } };
        if (bg == kBHID_PropertyStore) {
            auto fn = lookup_api<HRESULT (WINAPI *)(const GUID *, void **), "propsys", "PSCreateMemoryPropertyStore">();
            return fn ? fn(&id, ppv) : E_FAIL;
        }
        if (bg == kBHID_Stream) {
            WCHAR *path = nullptr;
            HRESULT hr = GetDisplayName(0x80058000u /* SIGDN_FILESYSPATH */, &path);
            if (hr < 0 || !path) return hr < 0 ? hr : E_FAIL;
            auto ssf = lookup_api<HRESULT (WINAPI *)(const WCHAR *, DWORD, DWORD, BOOL, void *, void **), "shlwapi", "SHCreateStreamOnFileEx">();
            hr = ssf ? ssf(path, 0 /* STGM_READ */, 0, FALSE, nullptr, ppv) : E_FAIL;
            tt_CoTaskMemFree(path);
            return hr;
        }
        return (HRESULT)0x800401E3 /* MK_E_NOOBJECT / handler unsupported */;
    }
    HRESULT WINAPI GetParent(IShellItem_ **ppsi) override { if (!tt_probe_out_ptr((void **)ppsi)) return E_POINTER; return E_FAIL; }
    HRESULT WINAPI GetDisplayName(DWORD, WCHAR **ppszName) override
    {
        if (!tt_probe_out_ptr((void **)ppszName)) return E_POINTER;
        std::u16string path;
        pthread_mutex_lock(&mu_);
        bool ok = pidl_to_path_u16(pidl_, path);
        pthread_mutex_unlock(&mu_);
        if (!ok) return E_FAIL;
        WCHAR *out = co_alloc_wstr(path);
        if (!out) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(ppszName, &out, sizeof out)) {
            tt_CoTaskMemFree(out);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetAttributes(DWORD, DWORD *pAttribs) override
    {
        if (!tt_probe_write_obj(pAttribs)) return E_POINTER;
        *pAttribs = 0;
        return S_OK;
    }
    HRESULT WINAPI Compare(IShellItem_ *psi, DWORD, int32_t *piOrder) override
    {
        if (!psi || !tt_probe_write_obj(piOrder)) return E_POINTER;
        int32_t ord = (psi == this) ? 0 : 1;
        *piOrder = ord;
        return (ord == 0) ? S_OK : S_FALSE;
    }
};

struct IShellFolder_ : tt::IUnknown {
    virtual HRESULT WINAPI ParseDisplayName(HWND hwnd, void *pbc, WCHAR *pszDisplayName, ULONG *pchEaten, void **ppidl, ULONG *pdwAttributes) = 0;
    virtual HRESULT WINAPI EnumObjects(HWND hwnd, DWORD grfFlags, void **ppenumIDList) = 0;
    virtual HRESULT WINAPI BindToObject(const void *pidl, void *pbc, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI BindToStorage(const void *pidl, void *pbc, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI CompareIDs(LPARAM lParam, const void *pidl1, const void *pidl2) = 0;
    virtual HRESULT WINAPI CreateViewObject(HWND hwndOwner, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetAttributesOf(UINT cidl, const void **apidl, ULONG *rgfInOut) = 0;
    virtual HRESULT WINAPI GetUIObjectOf(HWND hwndOwner, UINT cidl, const void **apidl, const GUID &riid, UINT *rgfReserved, void **ppv) = 0;
    virtual HRESULT WINAPI GetDisplayNameOf(const void *pidl, DWORD uFlags, void *pName) = 0;
    virtual HRESULT WINAPI SetNameOf(HWND hwnd, const void *pidl, const WCHAR *pszName, DWORD uFlags, void **ppidlOut) = 0;
};
struct IShellFolder2_vsf : IShellFolder_ {
    virtual HRESULT WINAPI GetDefaultSearchGUID(GUID *pguid) = 0;
    virtual HRESULT WINAPI EnumSearches(void **ppenum) = 0;
    virtual HRESULT WINAPI GetDefaultColumn(DWORD dwRes, ULONG *pSort, ULONG *pDisplay) = 0;
    virtual HRESULT WINAPI GetDefaultColumnState(UINT iColumn, DWORD *pcsFlags) = 0;
    virtual HRESULT WINAPI GetDetailsEx(const void *pidl, const void *pscid, void *pv) = 0;
    virtual HRESULT WINAPI GetDetailsOf(const void *pidl, UINT iColumn, void *psd) = 0;
    virtual HRESULT WINAPI MapColumnToSCID(UINT iColumn, void *pscid) = 0;
};
struct IPersistFolder3_vsf : IPersistFolder2_ {
    virtual HRESULT WINAPI InitializeEx(void *pbc, const void *pidlRoot, const void *ppfti) = 0;
    virtual HRESULT WINAPI GetFolderTargetInfo(void *ppfti) = 0;
};
struct IPropertyBag_vsf : tt::IUnknown {
    virtual HRESULT WINAPI Read(const WCHAR *pszPropName, VARIANT *pVar, void *pErrorLog) = 0;
    virtual HRESULT WINAPI Write(const WCHAR *pszPropName, VARIANT *pVar) = 0;
};
struct IPersistPropertyBag_vsf : IPersist_ {
    virtual HRESULT WINAPI InitNew() = 0;
    virtual HRESULT WINAPI Load(IPropertyBag_vsf *pPropBag, void *pErrorLog) = 0;
    virtual HRESULT WINAPI Save(IPropertyBag_vsf *pPropBag, BOOL fClearDirty, BOOL fSaveAllProperties) = 0;
};

class VirtualShellFolderImpl final : public IShellFolder2_vsf {
    struct PersistTearOff final : public IPersistFolder3_vsf {
        VirtualShellFolderImpl *owner_;
        explicit PersistTearOff(VirtualShellFolderImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetClassID(GUID *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = owner_->clsid_; return S_OK; }
        HRESULT WINAPI Initialize(const void *pidl) override
        {
            void *cloned = nullptr;
            if (pidl) {
                auto fn_clone = lookup_api<void *(WINAPI *)(const void *), "shell32", "ILClone">();
                cloned = fn_clone ? fn_clone(pidl) : nullptr;
                if (!cloned) return E_INVALIDARG;
            }
            void *old = nullptr;
            pthread_mutex_lock(&owner_->mu_);
            old = owner_->pidl_;
            owner_->pidl_ = cloned;
            pthread_mutex_unlock(&owner_->mu_);
            if (old) {
                auto fn_free = lookup_api<void (WINAPI *)(void *), "shell32", "ILFree">();
                if (fn_free) fn_free(old);
            }
            return S_OK;
        }
        HRESULT WINAPI GetCurFolder(void **ppidl) override
        {
            if (!tt_probe_out_ptr(ppidl)) return E_POINTER;
            pthread_mutex_lock(&owner_->mu_);
            void *p = owner_->pidl_;
            auto fn_clone = lookup_api<void *(WINAPI *)(const void *), "shell32", "ILClone">();
            void *cloned = (p && fn_clone) ? fn_clone(p) : nullptr;
            pthread_mutex_unlock(&owner_->mu_);
            if (!cloned) return S_FALSE;
            if (!p2_poke(ppidl, cloned)) { tt_CoTaskMemFree(cloned); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI InitializeEx(void *, const void *pidlRoot, const void *) override { return Initialize(pidlRoot); }
        HRESULT WINAPI GetFolderTargetInfo(void *ppfti) override
        {
            struct Pfti { void *pidl; WCHAR parse[260]; WCHAR net[260]; DWORD attrs; int csidl; };
            if (!ppfti || !tt_mem_writable(ppfti, sizeof(Pfti))) return E_INVALIDARG;
            Pfti out{};
            out.csidl = -1;
            pthread_mutex_lock(&owner_->mu_);
            std::u16string tp = owner_->target_path_;
            void *p = owner_->pidl_;
            auto fn_clone = lookup_api<void *(WINAPI *)(const void *), "shell32", "ILClone">();
            if (p && fn_clone) out.pidl = fn_clone(p);
            pthread_mutex_unlock(&owner_->mu_);
            if (!tp.empty()) {
                size_t n = std::min<size_t>(tp.size(), 259);
                memcpy(out.parse, tp.data(), n * sizeof(WCHAR));
                out.parse[n] = 0;
            }
            memcpy(ppfti, &out, sizeof out);
            return S_OK;
        }
    };
    struct PropBagTearOff final : public IPersistPropertyBag_vsf {
        VirtualShellFolderImpl *owner_;
        explicit PropBagTearOff(VirtualShellFolderImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetClassID(GUID *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = owner_->clsid_; return S_OK; }
        HRESULT WINAPI InitNew() override { return S_OK; }
        HRESULT WINAPI Load(IPropertyBag_vsf *pPropBag, void *pErrorLog) override
        {
            if (!pPropBag) return E_INVALIDARG;
            if (!guest_com_ok(pPropBag, 4)) return E_POINTER;
            tt::SelfPin<tt::IUnknown> self_pin(owner_);
            struct LoadStage {
                VARIANT v;
                WCHAR target[7];
                GUID iid_sf;
            };
            auto *st = static_cast<LoadStage *>(tt_heap_alloc(sizeof(LoadStage), true));
            if (!st) return E_OUTOFMEMORY;
            st->v.vt = 8 /* VT_BSTR */;
            static const WCHAR kTarget[] = { 'T','a','r','g','e','t',0 };
            memcpy(st->target, kTarget, sizeof(kTarget));
            st->iid_sf = IID_IShellFolder_;
            auto st_drop = [](void *p) {
                auto *s = static_cast<LoadStage *>(p);
                VARIANT local = s->v;
                tt_heap_free(s);
                tt::AppCall app;
                tt_VariantClear(&local);
            };
            tt::UnwindUndo st_undo(st, st_drop);
            HRESULT hr;
            { tt::AppCall app; hr = pPropBag->Read(st->target, &st->v, pErrorLog); }
            HRESULT ret = S_OK;
            if (hr >= 0 && st->v.vt == 8 && st->v.bstrVal) {
                WCHAR *gpath = nullptr;
                size_t plen = 0;
                bool read_ok = false;
                {
                    std::u16string tmp_path;
                    if (tt_read_guest_wstr(st->v.bstrVal, tmp_path)) {
                        read_ok = true;
                        plen = tmp_path.size();
                        size_t bytes = 0;
                        if (tt::checked_mul(plen + 1u, sizeof(WCHAR), &bytes)) {
                            gpath = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
                            if (gpath) {
                                if (plen) memcpy(gpath, tmp_path.data(), plen * sizeof(WCHAR));
                                gpath[plen] = 0;
                            }
                        }
                    }
                }
                if (read_ok && !gpath) {
                    ret = E_OUTOFMEMORY;
                } else if (gpath) {
                    tt::UnwindUndo gpath_undo(gpath, tt_heap_free);
                    IShellFolder_ *tsf = nullptr;
                    GuestRef tsf_g;
                    auto sgdf = lookup_api<HRESULT (WINAPI *)(void **), "shell32", "SHGetDesktopFolder">();
                    IShellFolder_ *desk = nullptr;
                    if (sgdf && sgdf((void **)&desk) == S_OK && desk) {
                        GuestRef desk_g(desk);
                        void *pidl = nullptr;
                        HRESULT phr = E_FAIL;
                        if (tt_probe_com_slots(desk, { 3, 5 })) {
                            { tt::AppCall app; phr = desk->ParseDisplayName(nullptr, nullptr, gpath, nullptr, &pidl, nullptr); }
                            if (phr == S_OK && pidl) {
                                PidlGuard pidl_g(pidl);
                                HRESULT bhr;
                                { tt::AppCall app; bhr = desk->BindToObject(pidl, nullptr, st->iid_sf, (void **)&tsf); }
                                if (bhr >= 0 && tsf) tsf_g.reset(tsf);
                                else tsf = nullptr;
                            }
                        }
                    }
                    if (tsf && !guest_com_ok(tsf, 3)) { tsf_g.reset(nullptr); tsf = nullptr; }
                    ComBox *nb = tsf ? new (std::nothrow) ComBox(tsf) : nullptr;
                    if (nb) tsf_g.release();
                    std::u16string path_copy(reinterpret_cast<const char16_t *>(gpath), plen);
                    gpath_undo.end();
                    tt_heap_free(gpath);
                    pthread_mutex_lock(&owner_->mu_);
                    owner_->target_path_ = std::move(path_copy);
                    ComBox *old = owner_->target_sf_box_;
                    owner_->target_sf_box_ = nb;
                    pthread_mutex_unlock(&owner_->mu_);
                    if (old) old->unpin();
                }
            }
            st_undo.end();
            st_drop(st);
            return ret;
        }
        HRESULT WINAPI Save(IPropertyBag_vsf *, BOOL, BOOL) override { return S_OK; }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    PersistTearOff persist_;
    PropBagTearOff propbag_;
    GUID clsid_;
    P2PersistStreamTearOff<VirtualShellFolderImpl> pstm_;
    P2PersistFileTearOff<VirtualShellFolderImpl> pfile_;
    void *pidl_ = nullptr;
    std::u16string target_path_;
    ComBox *target_sf_box_ = nullptr;

    IShellFolder_ *get_target_sf()
    {
        pthread_mutex_lock(&mu_);
        ComBox *b = target_sf_box_;
        if (b) b->pin();
        pthread_mutex_unlock(&mu_);
        if (!b) return nullptr;
        ComBoxPin pin(b);
        IShellFolder_ *sf = static_cast<IShellFolder_ *>(b->ptr);
        if (!sf || !guest_com_ok(sf, 3)) return nullptr;
        guest_addref(sf);
        return sf;
    }

    ~VirtualShellFolderImpl()
    {
        if (pidl_) {
            auto fn_free = lookup_api<void (WINAPI *)(void *), "shell32", "ILFree">();
            if (fn_free) fn_free(pidl_);
        }
        pthread_mutex_destroy(&mu_);
    }
    static void destroy(void *p)
    {
        auto *self = static_cast<VirtualShellFolderImpl *>(p);
        ComBox *tb = self->target_sf_box_;
        self->target_sf_box_ = nullptr;
        delete self;
        if (tb && !tt_unwind_ending) tb->unpin();
    }

public:
    explicit VirtualShellFolderImpl(const GUID &c) : persist_(this), propbag_(this), clsid_(c), pstm_(this, &clsid_), pfile_(this, &clsid_) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        static const GUID kIID_SF2 = { 0x93f2f68c, 0x1d1b, 0x11d3, { 0xa3, 0x0e, 0x00, 0xc0, 0x4f, 0x79, 0xab, 0xd1 } };
        static const GUID kIID_PF3 = { 0xcef04fdf, 0xfe72, 0x11d2, { 0x87, 0xa5, 0x00, 0xc0, 0x4f, 0x68, 0x37, 0xcf } };
        static const GUID kIID_PPB = { 0x37d84f60, 0x42cb, 0x11ce, { 0x81, 0x35, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51 } };
        if (id == IID_IUnknown || id == IID_IShellFolder_ || id == kIID_SF2) {
            return p2_addref_poke(ppv, static_cast<IShellFolder2_vsf *>(this), this);
        }
        if (id == IID_IPersistFolder_ || id == IID_IPersistFolder2_ || id == kIID_PF3 ||
            (id == IID_IPersist_ && !(clsid_ == CLSID_Printers_))) {
            return p2_addref_poke(ppv, static_cast<IPersistFolder3_vsf *>(&persist_), this);
        }
        if (clsid_ == CLSID_FolderShortcut_) {
            if (id == kIID_PPB)            { return p2_addref_poke(ppv, static_cast<IPersistPropertyBag_vsf *>(&propbag_), this); }
            if (id == IID_IPersistStream_) { return p2_addref_poke(ppv, static_cast<IPersistStream_ *>(&pstm_), this); }
            if (id == IID_IPersistFile_)   { return p2_addref_poke(ppv, static_cast<IPersistFile_ *>(&pfile_), this); }
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DESTROY_THIS(); return (ULONG)r; }
    const char16_t *virtual_display_name() const
    {
        if (clsid_ == CLSID_Printers_) return u"Printers";
        if (clsid_ == CLSID_MyDocuments_) return u"Documents";
        if (clsid_ == CLSID_FolderShortcut_) return u"Folder Shortcut";
        return u"Shell Folder";
    }
    struct EnumExtraSearchImpl final : tt::IUnknown {
        LONG refs_ = 1;
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
        {
            if (!tt_probe_out_ptr(ppv)) return E_POINTER;
            GUID id; if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
            static constexpr GUID kIID = { 0x0e700be1, 0x9db6, 0x11d1, { 0xa1, 0xce, 0x00, 0xc0, 0x4f, 0xd7, 0x5d, 0x13 } };
            if (id == IID_IUnknown || id == kIID) { return p2_addref_poke(ppv, this, this); }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
        virtual HRESULT WINAPI Next(ULONG celt, void *, ULONG *fetched)
        {
            if (celt > 1 && !fetched) return E_INVALIDARG;
            if (fetched && !p2_poke(fetched, (ULONG)0)) return E_POINTER;
            return celt == 0 ? S_OK : S_FALSE;
        }
        virtual HRESULT WINAPI Skip(ULONG celt) { return celt == 0 ? S_OK : S_FALSE; }
        virtual HRESULT WINAPI Reset() { return S_OK; }
        virtual HRESULT WINAPI Clone(void **pp)
        {
            if (!tt_probe_out_ptr(pp)) return E_POINTER;
            return p2_publish_com(pp, new (std::nothrow) EnumExtraSearchImpl());
        }
    };
    HRESULT WINAPI ParseDisplayName(HWND hwnd, void *pbc, WCHAR *name, ULONG *eaten, void **ppidl, ULONG *attrs) override
    {
        if (IShellFolder_ *tsf = get_target_sf()) {
            GuestRef tsf_g(tsf);
            if (!tt_probe_com_slots(tsf, { 3 })) return E_POINTER;
            tt::AppCall app;
            return tsf->ParseDisplayName(hwnd, pbc, name, eaten, ppidl, attrs);
        }
        if (!tt_probe_out_ptr(ppidl)) return E_POINTER;
        if (eaten && tt_probe_write_obj(eaten)) *eaten = 0;
        if (!name) return E_INVALIDARG;
        return (HRESULT)0x80070002u; /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
    }
    HRESULT WINAPI EnumObjects(HWND hwnd, DWORD flags, void **ppenum) override
    {
        if (IShellFolder_ *tsf = get_target_sf()) {
            GuestRef tsf_g(tsf);
            if (!tt_probe_com_slots(tsf, { 4 })) return E_POINTER;
            tt::AppCall app;
            return tsf->EnumObjects(hwnd, flags, ppenum);
        }
        if (tt_probe_out_ptr(ppenum)) return S_FALSE;
        return E_POINTER;
    }
    HRESULT WINAPI BindToObject(const void *pidl, void *pbc, const GUID &riid, void **ppv) override
    {
        if (IShellFolder_ *tsf = get_target_sf()) {
            GuestRef tsf_g(tsf);
            if (!tt_probe_com_slots(tsf, { 5 })) return E_POINTER;
            tt::AppCall app;
            return tsf->BindToObject(pidl, pbc, riid, ppv);
        }
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        if (!pidl) return E_INVALIDARG;
        return (HRESULT)0x80070002u;
    }
    HRESULT WINAPI BindToStorage(const void *pidl, void *pbc, const GUID &riid, void **ppv) override
    {
        if (IShellFolder_ *tsf = get_target_sf()) {
            GuestRef tsf_g(tsf);
            if (!tt_probe_com_slots(tsf, { 6 })) return E_POINTER;
            tt::AppCall app;
            return tsf->BindToStorage(pidl, pbc, riid, ppv);
        }
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        if (!pidl) return E_INVALIDARG;
        return E_NOINTERFACE;
    }
    HRESULT WINAPI CompareIDs(LPARAM l, const void *a, const void *b) override
    {
        if (IShellFolder_ *tsf = get_target_sf()) {
            GuestRef tsf_g(tsf);
            if (!tt_probe_com_slots(tsf, { 7 })) return E_POINTER;
            tt::AppCall app;
            return tsf->CompareIDs(l, a, b);
        }
        return (a == b) ? S_OK : (a < b ? (HRESULT)0x0000FFFFu : (HRESULT)1);
    }
    HRESULT WINAPI CreateViewObject(HWND hwnd, const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        static const GUID kIID_CM = { 0x000214e4, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        if (clsid_ == CLSID_MyDocuments_ && id == kIID_CM) {
            auto sgdf = lookup_api<HRESULT (WINAPI *)(void **), "shell32", "SHGetDesktopFolder">();
            IShellFolder_ *desk = nullptr;
            if (sgdf && sgdf((void **)&desk) == S_OK && desk) {
                GuestRef desk_g(desk);
                if (!tt_probe_com_slots(desk, { 8 })) return E_POINTER;
                tt::AppCall app;
                return desk->CreateViewObject(hwnd, id, ppv);
            }
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetAttributesOf(UINT n, const void **apidl, ULONG *rgf) override
    {
        if (IShellFolder_ *tsf = get_target_sf()) {
            GuestRef tsf_g(tsf);
            if (!tt_probe_com_slots(tsf, { 9 })) return E_POINTER;
            tt::AppCall app;
            return tsf->GetAttributesOf(n, apidl, rgf);
        }
        if (!tt_probe_write_obj(rgf)) return E_POINTER;
        if (!p2_poke(rgf, (ULONG)0)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetUIObjectOf(HWND hwnd, UINT n, const void **apidl, const GUID &riid, UINT *res, void **ppv) override
    {
        if (IShellFolder_ *tsf = get_target_sf()) {
            GuestRef tsf_g(tsf);
            if (!tt_probe_com_slots(tsf, { 10 })) return E_POINTER;
            tt::AppCall app;
            return tsf->GetUIObjectOf(hwnd, n, apidl, riid, res, ppv);
        }
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        return (n == 0 || !apidl) ? E_INVALIDARG : E_NOINTERFACE;
    }
    HRESULT WINAPI GetDisplayNameOf(const void *pidl, DWORD flags, void *pName) override
    {
        struct StrRetOut { UINT uType; WCHAR *pOleStr; };
        if (!pidl && clsid_ == CLSID_FolderShortcut_ && pName && tt_mem_writable(pName, sizeof(StrRetOut))) {
            pthread_mutex_lock(&mu_);
            std::u16string tp = target_path_;
            pthread_mutex_unlock(&mu_);
            if (!tp.empty()) {
                WCHAR *buf = (WCHAR *)tt_CoTaskMemAlloc((tp.size() + 1) * sizeof(WCHAR));
                if (!buf) return E_OUTOFMEMORY;
                memcpy(buf, tp.c_str(), (tp.size() + 1) * sizeof(WCHAR));
                auto *sr = (StrRetOut *)pName;
                sr->uType = 0 /* STRRET_WSTR */;
                sr->pOleStr = buf;
                return S_OK;
            }
        }
        if (IShellFolder_ *tsf = get_target_sf()) {
            GuestRef tsf_g(tsf);
            if (!tt_probe_com_slots(tsf, { 11 })) return E_POINTER;
            tt::AppCall app;
            return tsf->GetDisplayNameOf(pidl, flags, pName);
        }
        if (!pName || !tt_mem_writable(pName, sizeof(StrRetOut))) return E_POINTER;
        const char16_t *nm = virtual_display_name();
        size_t len = std::char_traits<char16_t>::length(nm);
        WCHAR *buf = (WCHAR *)tt_CoTaskMemAlloc((len + 1) * sizeof(WCHAR));
        if (!buf) return E_OUTOFMEMORY;
        memcpy(buf, nm, (len + 1) * sizeof(WCHAR));
        auto *sr = (StrRetOut *)pName;
        sr->uType = 0 /* STRRET_WSTR */;
        sr->pOleStr = buf;
        return S_OK;
    }
    HRESULT WINAPI SetNameOf(HWND hwnd, const void *pidl, const WCHAR *name, DWORD flags, void **ppidlOut) override
    {
        if (IShellFolder_ *tsf = get_target_sf()) {
            GuestRef tsf_g(tsf);
            if (!tt_probe_com_slots(tsf, { 12 })) return E_POINTER;
            tt::AppCall app;
            return tsf->SetNameOf(hwnd, pidl, name, flags, ppidlOut);
        }
        if (ppidlOut && !tt_probe_out_ptr(ppidlOut)) return E_POINTER;
        if (!pidl || !name) return E_INVALIDARG;
        return (HRESULT)0x80070005u; /* E_ACCESSDENIED */
    }
    /* Win11 26100 standard shell folders return E_NOTIMPL without modifying output parameters (shell32:shlfolder). */
    HRESULT WINAPI GetDefaultSearchGUID(GUID *) override { return E_NOTIMPL; }
    HRESULT WINAPI EnumSearches(void **pp) override
    {
        if (!tt_probe_out_ptr(pp)) return E_POINTER;
        return p2_publish_com(pp, new (std::nothrow) EnumExtraSearchImpl());
    }
    HRESULT WINAPI GetDefaultColumn(DWORD, ULONG *, ULONG *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetDefaultColumnState(UINT iColumn, DWORD *pcsFlags) override
    {
        if (!tt_probe_write_obj(pcsFlags)) return E_POINTER;
        if (clsid_ == CLSID_Printers_) {
            if (iColumn >= 6) return E_INVALIDARG;
            *pcsFlags = (iColumn == 1) ? 0x12u /* SHCOLSTATE_TYPE_INT|SHCOLSTATE_ONBYDEFAULT */
                                       : 0x11u /* SHCOLSTATE_TYPE_STR|SHCOLSTATE_ONBYDEFAULT */;
            return S_OK;
        }
        if (iColumn == 0) { *pcsFlags = 0x11u; return S_OK; }
        return E_INVALIDARG;
    }
    HRESULT WINAPI GetDetailsEx(const void *, const void *pscid, void *pv) override
    {
        if (!pscid || !tt_mem_readable(pscid, sizeof(PROPERTYKEY)) || !pv || !tt_mem_writable(pv, sizeof(VARIANT)))
            return E_POINTER;
        PROPERTYKEY pk{};
        memcpy(&pk, pscid, sizeof pk);
        static constexpr GUID kFMTID_Storage = { 0xb725f130, 0x47ef, 0x101a, { 0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac } };
        if (pk.fmtid == kFMTID_Storage && pk.pid == 10u /* PID_STG_NAME */) {
            VARIANT *out = reinterpret_cast<VARIANT *>(pv);
            memset(out, 0, sizeof(*out));
            const char16_t *nm = virtual_display_name();
            BSTR b = tt_SysAllocString((const WCHAR *)nm);
            if (!b) return E_OUTOFMEMORY;
            out->vt = 8 /* VT_BSTR */;
            out->bstrVal = b;
            return S_OK;
        }
        return E_INVALIDARG;
    }
    HRESULT WINAPI GetDetailsOf(const void *, UINT iColumn, void *psd) override
    {
        struct ShellDetailsOut { int fmt; int cxChar; UINT uType; union { WCHAR *pOleStr; UINT uOffset; char cStr[260]; }; };
        if (clsid_ == CLSID_Printers_) {
            if (iColumn >= 6) return E_NOTIMPL;
            static const char16_t *const kCols[6] = { u"Name", u"Documents", u"Status", u"Comments", u"Location", u"Model" };
            if (!psd || !tt_mem_writable(psd, sizeof(ShellDetailsOut))) return E_INVALIDARG;
            size_t len = std::char_traits<char16_t>::length(kCols[iColumn]);
            WCHAR *buf = (WCHAR *)tt_CoTaskMemAlloc((len + 1) * sizeof(WCHAR));
            if (!buf) return E_OUTOFMEMORY;
            memcpy(buf, kCols[iColumn], (len + 1) * sizeof(WCHAR));
            auto *d = (ShellDetailsOut *)psd;
            d->fmt = 0; /* LVCFMT_LEFT */
            d->cxChar = 20;
            d->uType = 0; /* STRRET_WSTR */
            d->pOleStr = buf;
            return S_OK;
        }
        if (iColumn >= 1) return E_INVALIDARG;
        if (!psd || !tt_mem_writable(psd, sizeof(ShellDetailsOut))) return E_INVALIDARG;
        static const char16_t kName[] = u"Name";
        WCHAR *buf = (WCHAR *)tt_CoTaskMemAlloc(sizeof(kName));
        if (!buf) return E_OUTOFMEMORY;
        memcpy(buf, kName, sizeof(kName));
        auto *d = (ShellDetailsOut *)psd;
        d->fmt = 0; d->cxChar = 20; d->uType = 0; d->pOleStr = buf;
        return S_OK;
    }
    HRESULT WINAPI MapColumnToSCID(UINT iColumn, void *pscid) override
    {
        if (!pscid || !tt_mem_writable(pscid, sizeof(PROPERTYKEY))) return E_POINTER;
        static constexpr GUID kFMTID_Storage = { 0xb725f130, 0x47ef, 0x101a, { 0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac } };
        static constexpr GUID kFMTID_Summary = { 0xf29f85e0, 0x4ff9, 0x1068, { 0xab, 0x91, 0x08, 0x00, 0x2b, 0x27, 0xb3, 0xd9 } };
        PROPERTYKEY pk{};
        if (iColumn == 0) { pk.fmtid = kFMTID_Storage; pk.pid = 10u; }
        else if (clsid_ == CLSID_Printers_ && iColumn < 6) { pk.fmtid = kFMTID_Summary; pk.pid = iColumn + 1u; }
        else return E_INVALIDARG;
        memcpy(pscid, &pk, sizeof pk);
        return S_OK;
    }
};

class GenericPersistObjectImpl final : public IPersist_ {
    LONG refs_ = 1;
    GUID clsid_;
    ~GenericPersistObjectImpl() = default;
public:
    explicit GenericPersistObjectImpl(const GUID &c) : clsid_(c) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IPersist_) {
            return p2_addref_poke(ppv, static_cast<IPersist_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetClassID(GUID *p) override { if (!tt_probe_write_obj(p)) return E_POINTER; *p = clsid_; return S_OK; }
};

/* ============================================================================
 * 9. twinapi.appcore WinRT Runtime Classes (6 classes)
 *    - Windows.System.UserProfile.AdvertisingManager
 *    - Windows.System.Profile.AnalyticsInfo
 *    - Windows.UI.ViewManagement.ApplicationView
 *    - Windows.ApplicationModel.Core.CoreApplication
 *    - Windows.ApplicationModel.DataTransfer.DataTransferManager
 *    - Windows.Security.ExchangeActiveSyncProvisioning.EasClientDeviceInformation
 * ============================================================================ */

struct WinRT_Size_ { float Width, Height; };
static_assert(sizeof(WinRT_Size_) == 8);

TT_GUID(IID_IAdvertisingManagerStatics_,   0xadd3468c, 0xa273, 0x48cb, 0xb3, 0x46, 0x35, 0x44, 0x52, 0x2d, 0x55, 0x81);
TT_GUID(IID_IAnalyticsInfoStatics_,        0x1d5ee066, 0x188d, 0x5ba9, 0x43, 0x87, 0xac, 0xae, 0xb0, 0xe7, 0xe3, 0x05);
TT_GUID(IID_IAnalyticsVersionInfo_,        0x926130b8, 0x9955, 0x4c74, 0xbd, 0xc1, 0x7c, 0xd0, 0xde, 0xcf, 0x9b, 0x03);
TT_GUID(IID_IApplicationViewStatics_,      0x010a6306, 0xc433, 0x44e5, 0xa9, 0xf2, 0xbd, 0x84, 0xd4, 0x03, 0x0a, 0x95);
TT_GUID(IID_IApplicationViewStatics2_,     0xaf338ae5, 0xcf64, 0x423c, 0x85, 0xe5, 0xf3, 0xe7, 0x24, 0x48, 0xfb, 0x23);
TT_GUID(IID_IApplicationViewStatics3_,     0xa28d7594, 0x8c41, 0x4e13, 0x97, 0x19, 0x51, 0x64, 0x79, 0x6f, 0xe4, 0xc7);
TT_GUID(IID_ICoreApplication_,             0x0aacf7a4, 0x5e1d, 0x49df, 0x80, 0x34, 0xfb, 0x6a, 0x68, 0xbc, 0x5e, 0xd1);
TT_GUID(IID_ICoreApplicationExit_,         0xcf86461d, 0x261e, 0x4b72, 0x9a, 0xcd, 0x44, 0xed, 0x2a, 0xce, 0x6a, 0x29);
TT_GUID(IID_ICoreApplicationUseCount_,     0x518dc408, 0xc077, 0x475b, 0x80, 0x9e, 0x0b, 0xc0, 0xc5, 0x7e, 0x4b, 0x74);
TT_GUID(IID_ICoreApplicationView_,         0x638bb2db, 0x451d, 0x4661, 0xb0, 0x99, 0x41, 0x4f, 0x34, 0xff, 0xb9, 0xf1);
TT_GUID(IID_IDataTransferManager_,         0xa5caee9b, 0x8708, 0x49d1, 0x8d, 0x36, 0x67, 0xd2, 0x5a, 0x8d, 0xa0, 0x0c);
TT_GUID(IID_IDataTransferManagerStatics_,  0xa9da01aa, 0xe00e, 0x4cfe, 0xaa, 0x44, 0x2d, 0xd9, 0x32, 0xdc, 0xa3, 0xd8);
TT_GUID(IID_IDataTransferManagerStatics2_, 0xc54ec2ec, 0x9f97, 0x4d63, 0x98, 0x68, 0x39, 0x5e, 0x27, 0x1a, 0xd8, 0xf5);
TT_GUID(IID_IDataTransferManagerInterop_,  0x3a3dcd6c, 0x3eab, 0x43dc, 0xbc, 0xde, 0x45, 0x67, 0x1c, 0xe8, 0x00, 0xc8);
TT_GUID(IID_IEasClientDeviceInformation_,  0x54dfd981, 0x1968, 0x4ca3, 0xb9, 0x58, 0xe5, 0x95, 0xd1, 0x65, 0x05, 0xeb);

static inline ULONG winrt_singleton_release(LONG *refs)
{
    LONG cur = __atomic_load_n(refs, __ATOMIC_ACQUIRE);
    while (cur > 1) {
        if (__atomic_compare_exchange_n(refs, &cur, cur - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return (ULONG)(cur - 1);
    }
    return 1;
}

inline HRESULT winrt_make_hstring_out(const char16_t *s, HSTRING *out)
{
    if (!tt_probe_write_obj(out)) return E_POINTER;
    *out = nullptr;
    if (!s || !s[0]) return S_OK;
    return tt_hstring_create(s, out);
}

inline HRESULT winrt_trust_level_out(int *level)
{
    if (!tt_probe_write_obj(level)) return E_POINTER;
    *level = 0; /* BaseTrust */
    return S_OK;
}

inline HRESULT winrt_iids_out(ULONG *count, GUID **iids, std::initializer_list<const GUID *> list)
{
    if (!tt_probe_write_obj(count) || !tt_probe_out_ptr((void **)iids)) return E_POINTER;
    return tt_winrt_iids(count, iids, list);
}

template <class Iface, class Owner>
struct WinrtTearOffBase : public Iface {
    Owner *owner_;
    explicit WinrtTearOffBase(Owner *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
    ULONG WINAPI AddRef() override { return owner_->AddRef(); }
    ULONG WINAPI Release() override { return owner_->Release(); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return owner_->GetIids(c, g); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return owner_->GetRuntimeClassName(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return owner_->GetTrustLevel(l); }
};

/* ---- 9.1 Windows.System.UserProfile.AdvertisingManager ---- */

struct IAdvertisingManagerStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI get_AdvertisingId(HSTRING *value) = 0;
};

class AdvertisingManagerFactory final : public tt::IActivationFactory {
    struct StaticsTearOff final : public WinrtTearOffBase<IAdvertisingManagerStatics_, AdvertisingManagerFactory> {
        using WinrtTearOffBase::WinrtTearOffBase;
        HRESULT WINAPI get_AdvertisingId(HSTRING *value) override { return winrt_make_hstring_out(u"", value); }
    };

    LONG refs_ = 1;
    StaticsTearOff statics_;
public:
    ~AdvertisingManagerFactory() = default;
    AdvertisingManagerFactory() : statics_(this) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            return p2_addref_poke(ppv, static_cast<tt::IActivationFactory *>(this), this);
        }
        if (id == IID_IAdvertisingManagerStatics_) {
            return p2_addref_poke(ppv, static_cast<IAdvertisingManagerStatics_ *>(&statics_), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return winrt_singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IAdvertisingManagerStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* ---- 9.2 Windows.System.Profile.AnalyticsInfo ---- */

struct IAnalyticsVersionInfo_ : tt::IInspectable {
    virtual HRESULT WINAPI get_DeviceFamily(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_DeviceFamilyVersion(HSTRING *value) = 0;
};

struct IAnalyticsInfoStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI get_VersionInfo(IAnalyticsVersionInfo_ **value) = 0;
    virtual HRESULT WINAPI get_DeviceForm(HSTRING *value) = 0;
};

class AnalyticsVersionInfoImpl final : public IAnalyticsVersionInfo_ {
    LONG refs_ = 1;
    ~AnalyticsVersionInfoImpl() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IAnalyticsVersionInfo_) {
            return p2_addref_poke(ppv, static_cast<IAnalyticsVersionInfo_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IAnalyticsVersionInfo_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return winrt_make_hstring_out(u"Windows.System.Profile.AnalyticsVersionInfo", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_DeviceFamily(HSTRING *value) override { return winrt_make_hstring_out(u"Windows.Desktop", value); }
    HRESULT WINAPI get_DeviceFamilyVersion(HSTRING *value) override
    {
        uint32_t maj = 10, min = 0, revision = 0;
        uint16_t build = TT_WIN_BUILD;
        if (uint8_t *peb = tt_current_peb()) {
            uint32_t p_maj = 0, p_min = 0;
            uint16_t p_build = 0;
            if (tt_probe_peek_copy(&p_maj, peb + PEB_OSMajorVersion, sizeof(p_maj))) maj = p_maj;
            if (tt_probe_peek_copy(&p_min, peb + PEB_OSMinorVersion, sizeof(p_min))) min = p_min;
            if (tt_probe_peek_copy(&p_build, peb + PEB_OSBuildNumber, sizeof(p_build))) build = p_build;
        }
        auto reg_gv = lookup_api<LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *), "advapi32", "RegGetValueW">();
        if (reg_gv) {
            DWORD sz = sizeof(revision);
            if (reg_gv((HANDLE)(uintptr_t)0x80000002u, (const WCHAR *)u"Software\\Microsoft\\Windows NT\\CurrentVersion",
                       (const WCHAR *)u"UBR", 0x00000010u /* RRF_RT_REG_DWORD */, nullptr, &revision, &sz) != 0)
                revision = 0;
        }
        uint64_t ver = (uint64_t)(maj & 0xFFFFu);
        ver = (ver << 16) | (uint64_t)(min & 0xFFFFu);
        ver = (ver << 16) | (uint64_t)(build & 0xFFFFu);
        ver = (ver << 16) | (uint64_t)(revision & 0xFFFFu);
        char buf[32];
        snprintf(buf, sizeof(buf), "%llu", (unsigned long long)ver);
        char16_t wbuf[32];
        size_t i = 0;
        for (; buf[i] && i + 1 < 32; ++i) wbuf[i] = (char16_t)(unsigned char)buf[i];
        wbuf[i] = 0;
        return winrt_make_hstring_out(wbuf, value);
    }
};

class AnalyticsInfoFactory final : public tt::IActivationFactory {
    struct StaticsTearOff final : public WinrtTearOffBase<IAnalyticsInfoStatics_, AnalyticsInfoFactory> {
        using WinrtTearOffBase::WinrtTearOffBase;
        HRESULT WINAPI get_VersionInfo(IAnalyticsVersionInfo_ **value) override
        {
            if (!tt_probe_out_ptr((void **)value)) return E_POINTER;
            return p2_publish_com(value, new (std::nothrow) AnalyticsVersionInfoImpl());
        }
        HRESULT WINAPI get_DeviceForm(HSTRING *value) override { return winrt_make_hstring_out(u"Desktop", value); }
    };

    LONG refs_ = 1;
    StaticsTearOff statics_;
public:
    ~AnalyticsInfoFactory() = default;
    AnalyticsInfoFactory() : statics_(this) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            return p2_addref_poke(ppv, static_cast<tt::IActivationFactory *>(this), this);
        }
        if (id == IID_IAnalyticsInfoStatics_) {
            return p2_addref_poke(ppv, static_cast<IAnalyticsInfoStatics_ *>(&statics_), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return winrt_singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IAnalyticsInfoStatics_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* ---- 9.3 Windows.UI.ViewManagement.ApplicationView ---- */

struct IApplicationView_;

struct IApplicationViewStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Value(int32_t *value) = 0;
    virtual HRESULT WINAPI TryUnsnap(uint8_t *success) = 0;
};

struct IApplicationViewStatics2_ : tt::IInspectable {
    virtual HRESULT WINAPI GetForCurrentView(IApplicationView_ **current) = 0;
    virtual HRESULT WINAPI get_TerminateAppOnFinalViewClose(uint8_t *value) = 0;
    virtual HRESULT WINAPI put_TerminateAppOnFinalViewClose(uint8_t value) = 0;
};

struct IApplicationViewStatics3_ : tt::IInspectable {
    virtual HRESULT WINAPI get_PreferredLaunchWindowingMode(int32_t *value) = 0;
    virtual HRESULT WINAPI put_PreferredLaunchWindowingMode(int32_t value) = 0;
    virtual HRESULT WINAPI get_PreferredLaunchViewSize(WinRT_Size_ *value) = 0;
    virtual HRESULT WINAPI put_PreferredLaunchViewSize(WinRT_Size_ value) = 0;
};

class ApplicationViewFactory final : public tt::IActivationFactory {
    struct Stat1 final : public WinrtTearOffBase<IApplicationViewStatics_, ApplicationViewFactory> {
        using WinrtTearOffBase::WinrtTearOffBase;
        HRESULT WINAPI get_Value(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0 /* FullScreenLandscape */; return S_OK; }
        HRESULT WINAPI TryUnsnap(uint8_t *ok) override { if (!tt_probe_write_obj(ok)) return E_POINTER; *ok = 1; return S_OK; }
    };
    struct Stat2 final : public WinrtTearOffBase<IApplicationViewStatics2_, ApplicationViewFactory> {
        using WinrtTearOffBase::WinrtTearOffBase;
        HRESULT WINAPI GetForCurrentView(IApplicationView_ **cur) override
        {
            if (!tt_probe_out_ptr((void **)cur)) return E_POINTER;
            return (HRESULT)0x80070490; /* HRESULT_FROM_WIN32(ERROR_NOT_FOUND): no UWP view on desktop thread */
        }
        HRESULT WINAPI get_TerminateAppOnFinalViewClose(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; pthread_mutex_lock(&owner_->mu_); uint8_t val = owner_->term_on_close_; pthread_mutex_unlock(&owner_->mu_); *v = val; return S_OK; }
        HRESULT WINAPI put_TerminateAppOnFinalViewClose(uint8_t v) override { pthread_mutex_lock(&owner_->mu_); owner_->term_on_close_ = v ? 1 : 0; pthread_mutex_unlock(&owner_->mu_); return S_OK; }
    };
    struct Stat3 final : public WinrtTearOffBase<IApplicationViewStatics3_, ApplicationViewFactory> {
        using WinrtTearOffBase::WinrtTearOffBase;
        HRESULT WINAPI get_PreferredLaunchWindowingMode(int32_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; pthread_mutex_lock(&owner_->mu_); int32_t val = owner_->launch_mode_; pthread_mutex_unlock(&owner_->mu_); *v = val; return S_OK; }
        HRESULT WINAPI put_PreferredLaunchWindowingMode(int32_t v) override { pthread_mutex_lock(&owner_->mu_); owner_->launch_mode_ = v; pthread_mutex_unlock(&owner_->mu_); return S_OK; }
        HRESULT WINAPI get_PreferredLaunchViewSize(WinRT_Size_ *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; pthread_mutex_lock(&owner_->mu_); WinRT_Size_ val = owner_->launch_size_; pthread_mutex_unlock(&owner_->mu_); *v = val; return S_OK; }
        HRESULT WINAPI put_PreferredLaunchViewSize(WinRT_Size_ v) override { pthread_mutex_lock(&owner_->mu_); owner_->launch_size_ = v; pthread_mutex_unlock(&owner_->mu_); return S_OK; }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    Stat1 s1_;
    Stat2 s2_;
    Stat3 s3_;
    uint8_t term_on_close_ = 1;
    int32_t launch_mode_ = 0;
    WinRT_Size_ launch_size_ = { 1280.f, 720.f };
public:
    ~ApplicationViewFactory() { pthread_mutex_destroy(&mu_); }
    ApplicationViewFactory() : s1_(this), s2_(this), s3_(this) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            return p2_addref_poke(ppv, static_cast<tt::IActivationFactory *>(this), this);
        }
        if (id == IID_IApplicationViewStatics_)  { return p2_addref_poke(ppv, static_cast<IApplicationViewStatics_ *>(&s1_), this); }
        if (id == IID_IApplicationViewStatics2_) { return p2_addref_poke(ppv, static_cast<IApplicationViewStatics2_ *>(&s2_), this); }
        if (id == IID_IApplicationViewStatics3_) { return p2_addref_poke(ppv, static_cast<IApplicationViewStatics3_ *>(&s3_), this); }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return winrt_singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override
    {
        return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IApplicationViewStatics_, &IID_IApplicationViewStatics2_, &IID_IApplicationViewStatics3_ });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* ---- 9.4 Windows.ApplicationModel.Core.CoreApplication ---- */

struct ICoreApplicationView_ : tt::IInspectable {
    virtual HRESULT WINAPI get_CoreWindow(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI add_Activated(tt::IUnknown *handler, EventRegistrationToken *token) = 0;
    virtual HRESULT WINAPI remove_Activated(EventRegistrationToken token) = 0;
    virtual HRESULT WINAPI get_IsMain(uint8_t *value) = 0;
    virtual HRESULT WINAPI get_IsHosted(uint8_t *value) = 0;
};

struct ICoreApplication_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Id(HSTRING *value) = 0;
    virtual HRESULT WINAPI add_Suspending(tt::IUnknown *handler, EventRegistrationToken *token) = 0;
    virtual HRESULT WINAPI remove_Suspending(EventRegistrationToken token) = 0;
    virtual HRESULT WINAPI add_Resuming(tt::IUnknown *handler, EventRegistrationToken *token) = 0;
    virtual HRESULT WINAPI remove_Resuming(EventRegistrationToken token) = 0;
    virtual HRESULT WINAPI get_Properties(tt::IInspectable **value) = 0;
    virtual HRESULT WINAPI GetCurrentView(ICoreApplicationView_ **value) = 0;
    virtual HRESULT WINAPI Run(tt::IUnknown *view_source) = 0;
    virtual HRESULT WINAPI RunWithActivationFactories(tt::IUnknown *factory) = 0;
};

struct ICoreApplicationExit_ : tt::IInspectable {
    virtual HRESULT WINAPI Exit() = 0;
    virtual HRESULT WINAPI add_Exiting(tt::IUnknown *handler, EventRegistrationToken *token) = 0;
    virtual HRESULT WINAPI remove_Exiting(EventRegistrationToken token) = 0;
};

struct ICoreApplicationUseCount_ : tt::IInspectable {
    virtual HRESULT WINAPI IncrementApplicationUseCount() = 0;
    virtual HRESULT WINAPI DecrementApplicationUseCount() = 0;
};

class CoreApplicationViewImpl final : public ICoreApplicationView_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    int64_t next_tok_ = 1;
    std::map<int64_t, tt::IUnknown *> handlers_;
    ~CoreApplicationViewImpl()
    {
        pthread_mutex_destroy(&mu_);
    }
public:
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<CoreApplicationViewImpl *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        while (!self->handlers_.empty()) {
            auto it = self->handlers_.begin();
            tt::IUnknown *h = it->second;
            self->handlers_.erase(it);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (h) guest_release(h);
        }
        retry.end();
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_ICoreApplicationView_) {
            return p2_addref_poke(ppv, static_cast<ICoreApplicationView_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DESTROY_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_ICoreApplicationView_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return winrt_make_hstring_out(u"Windows.ApplicationModel.Core.CoreApplicationView", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_CoreWindow(tt::IInspectable **v) override { if (!tt_probe_out_ptr((void **)v)) return E_POINTER; return S_OK; }
    HRESULT WINAPI add_Activated(tt::IUnknown *h, EventRegistrationToken *tok) override
    {
        if (!tt_probe_write_obj(tok)) return E_POINTER;
        tok->value = 0;
        if (!h) return E_INVALIDARG;
        if (!guest_com_ok(h, 3)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        guest_addref(h);
        pthread_mutex_lock(&mu_);
        if (!tt::try_alloc_probe(sizeof(decltype(handlers_)::value_type) + sizeof(void *) * 4u + 64u)) {
            pthread_mutex_unlock(&mu_);
            guest_release(h);
            return E_OUTOFMEMORY;
        }
        int64_t t = next_tok_++;
        handlers_[t] = h;
        pthread_mutex_unlock(&mu_);
        if (!tt_probe_poke_copy(&tok->value, &t, sizeof(t))) { remove_Activated({ t }); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI remove_Activated(EventRegistrationToken tok) override
    {
        tt::IUnknown *old = nullptr;
        pthread_mutex_lock(&mu_);
        auto it = handlers_.find(tok.value);
        if (it != handlers_.end()) { old = it->second; handlers_.erase(it); }
        pthread_mutex_unlock(&mu_);
        if (old) guest_release(old);
        return S_OK;
    }
    HRESULT WINAPI get_IsMain(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 1; return S_OK; }
    HRESULT WINAPI get_IsHosted(uint8_t *v) override { if (!tt_probe_write_obj(v)) return E_POINTER; *v = 0; return S_OK; }
};

class CoreApplicationFactory final : public tt::IActivationFactory {
    struct CoreTearOff final : public WinrtTearOffBase<ICoreApplication_, CoreApplicationFactory> {
        using WinrtTearOffBase::WinrtTearOffBase;
        HRESULT WINAPI get_Id(HSTRING *v) override { return winrt_make_hstring_out(u"App", v); }
        HRESULT WINAPI add_Suspending(tt::IUnknown *h, EventRegistrationToken *tok) override { return owner_->add_token(h, tok); }
        HRESULT WINAPI remove_Suspending(EventRegistrationToken tok) override { return owner_->remove_token(tok); }
        HRESULT WINAPI add_Resuming(tt::IUnknown *h, EventRegistrationToken *tok) override { return owner_->add_token(h, tok); }
        HRESULT WINAPI remove_Resuming(EventRegistrationToken tok) override { return owner_->remove_token(tok); }
        HRESULT WINAPI get_Properties(tt::IInspectable **v) override
        {
            if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
            auto ro_act = lookup_api<HRESULT (WINAPI *)(HSTRING, tt::IInspectable **), "combase", "RoActivateInstance">();
            auto wcs = lookup_api<HRESULT (WINAPI *)(const WCHAR *, uint32_t, HSTRING *), "combase", "WindowsCreateString">();
            auto wds = lookup_api<HRESULT (WINAPI *)(HSTRING), "combase", "WindowsDeleteString">();
            if (!ro_act || !wcs || !wds) return E_FAIL;
            static const char16_t kCls[] = u"Windows.Foundation.Collections.PropertySet";
            HSTRING hs = nullptr;
            HRESULT hr = wcs((const WCHAR *)kCls, (uint32_t)(sizeof(kCls) / sizeof(kCls[0]) - 1), &hs);
            if (hr < 0) return hr;
            hr = ro_act(hs, v);
            wds(hs);
            return hr;
        }
        HRESULT WINAPI GetCurrentView(ICoreApplicationView_ **v) override
        {
            if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
            return p2_publish_com(v, new (std::nothrow) CoreApplicationViewImpl());
        }
        struct IFrameworkView_p2 : tt::IInspectable {
            virtual HRESULT WINAPI Initialize(ICoreApplicationView_ *appView) = 0;
            virtual HRESULT WINAPI SetWindow(tt::IInspectable *window) = 0;
            virtual HRESULT WINAPI Load(HSTRING entryPoint) = 0;
            virtual HRESULT WINAPI Run() = 0;
            virtual HRESULT WINAPI Uninitialize() = 0;
        };
        struct IFrameworkViewSource_p2 : tt::IInspectable {
            virtual HRESULT WINAPI CreateView(IFrameworkView_p2 **viewProvider) = 0;
        };
        HRESULT WINAPI Run(tt::IUnknown *viewSource) override
        {
            if (!viewSource) return E_INVALIDARG;
            if (!guest_com_ok(viewSource, 3)) return E_INVALIDARG;
            static constexpr GUID kIID_FVS = { 0xcd770614, 0x65c4, 0x426c, { 0x94, 0x94, 0x34, 0xfc, 0x43, 0x55, 0x48, 0x62 } };
            GUID iid_fvs = kIID_FVS;
            IFrameworkViewSource_p2 *fvs = nullptr;
            HRESULT hr;
            { tt::AppCall app; hr = viewSource->QueryInterface(iid_fvs, (void **)&fvs); }
            if (hr < 0 || !fvs) return hr < 0 ? hr : E_NOINTERFACE;
            IFrameworkView_p2 *view = nullptr;
            GuestRef view_g;
            {
                GuestRef fvs_g(fvs);
                if (!guest_com_ok(fvs, 7)) return E_INVALIDARG;
                { tt::AppCall app; hr = fvs->CreateView(&view); }
                if (hr >= 0 && view) view_g.reset(view);
                else view = nullptr;
            }
            if (hr < 0 || !view) return hr < 0 ? hr : E_FAIL;
            if (!guest_com_ok(view, 11)) return E_INVALIDARG;
            ICoreApplicationView_ *app_view = nullptr;
            hr = GetCurrentView(&app_view);
            if (hr >= 0 && app_view) {
                SelfRef app_view_g(app_view);
                { tt::AppCall app; hr = view->Initialize(app_view); }
                if (hr >= 0) { tt::AppCall app; hr = view->SetWindow(nullptr); }
                if (hr >= 0) { tt::AppCall app; hr = view->Load(nullptr); }
                if (hr >= 0) { tt::AppCall app; hr = view->Run(); }
                { tt::AppCall app; view->Uninitialize(); }
            }
            return hr;
        }
        HRESULT WINAPI RunWithActivationFactories(tt::IUnknown *callback) override
        {
            if (!callback || !guest_com_ok(callback, 3)) return E_INVALIDARG;
            return S_OK;
        }
    };

    struct ExitTearOff final : public WinrtTearOffBase<ICoreApplicationExit_, CoreApplicationFactory> {
        using WinrtTearOffBase::WinrtTearOffBase;
        HRESULT WINAPI Exit() override { return S_OK; }
        HRESULT WINAPI add_Exiting(tt::IUnknown *h, EventRegistrationToken *tok) override { return owner_->add_token(h, tok); }
        HRESULT WINAPI remove_Exiting(EventRegistrationToken tok) override { return owner_->remove_token(tok); }
    };

    struct UseCountTearOff final : public WinrtTearOffBase<ICoreApplicationUseCount_, CoreApplicationFactory> {
        using WinrtTearOffBase::WinrtTearOffBase;
        HRESULT WINAPI IncrementApplicationUseCount() override { __atomic_add_fetch(&owner_->use_count_, 1, __ATOMIC_ACQ_REL); return S_OK; }
        HRESULT WINAPI DecrementApplicationUseCount() override { __atomic_sub_fetch(&owner_->use_count_, 1, __ATOMIC_ACQ_REL); return S_OK; }
    };

    LONG refs_ = 1;
    LONG use_count_ = 0;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    CoreTearOff core_;
    ExitTearOff exit_;
    UseCountTearOff use_;
    int64_t next_tok_ = 1;
    std::map<int64_t, tt::IUnknown *> handlers_;

    HRESULT add_token(tt::IUnknown *h, EventRegistrationToken *tok)
    {
        if (!tt_probe_write_obj(tok)) return E_POINTER;
        tok->value = 0;
        if (!h) return E_INVALIDARG;
        if (!guest_com_ok(h, 3)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        guest_addref(h);
        pthread_mutex_lock(&mu_);
        if (!tt::try_alloc_probe(sizeof(decltype(handlers_)::value_type) + sizeof(void *) * 4u + 64u)) {
            pthread_mutex_unlock(&mu_);
            guest_release(h);
            return E_OUTOFMEMORY;
        }
        int64_t t = next_tok_++;
        handlers_[t] = h;
        pthread_mutex_unlock(&mu_);
        if (!tt_probe_poke_copy(&tok->value, &t, sizeof(t))) { remove_token({ t }); return E_POINTER; }
        return S_OK;
    }
    HRESULT remove_token(EventRegistrationToken tok)
    {
        tt::IUnknown *old = nullptr;
        pthread_mutex_lock(&mu_);
        auto it = handlers_.find(tok.value);
        if (it != handlers_.end()) { old = it->second; handlers_.erase(it); }
        pthread_mutex_unlock(&mu_);
        if (old) guest_release(old);
        return S_OK;
    }
public:
    ~CoreApplicationFactory()
    {
        for (auto &kv : handlers_) if (kv.second) guest_release(kv.second);
        pthread_mutex_destroy(&mu_);
    }
    CoreApplicationFactory() : core_(this), exit_(this), use_(this) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            return p2_addref_poke(ppv, static_cast<tt::IActivationFactory *>(this), this);
        }
        if (id == IID_ICoreApplication_)         { return p2_addref_poke(ppv, static_cast<ICoreApplication_ *>(&core_), this); }
        if (id == IID_ICoreApplicationExit_)     { return p2_addref_poke(ppv, static_cast<ICoreApplicationExit_ *>(&exit_), this); }
        if (id == IID_ICoreApplicationUseCount_) { return p2_addref_poke(ppv, static_cast<ICoreApplicationUseCount_ *>(&use_), this); }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return winrt_singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override
    {
        return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_ICoreApplication_, &IID_ICoreApplicationExit_, &IID_ICoreApplicationUseCount_ });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* ---- 9.5 Windows.ApplicationModel.DataTransfer.DataTransferManager ---- */

struct IDataTransferManager_ : tt::IInspectable {
    virtual HRESULT WINAPI add_DataRequested(tt::IUnknown *handler, EventRegistrationToken *token) = 0;
    virtual HRESULT WINAPI remove_DataRequested(EventRegistrationToken token) = 0;
    virtual HRESULT WINAPI add_TargetApplicationChosen(tt::IUnknown *handler, EventRegistrationToken *token) = 0;
    virtual HRESULT WINAPI remove_TargetApplicationChosen(EventRegistrationToken token) = 0;
};

struct IDataTransferManagerStatics_ : tt::IInspectable {
    virtual HRESULT WINAPI ShowShareUI() = 0;
    virtual HRESULT WINAPI GetForCurrentView(IDataTransferManager_ **result) = 0;
};

struct IDataTransferManagerStatics2_ : tt::IInspectable {
    virtual HRESULT WINAPI IsSupported(uint8_t *result) = 0;
};

class DataTransferManagerImpl final : public IDataTransferManager_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    int64_t next_tok_ = 1;
    std::map<int64_t, tt::IUnknown *> handlers_;
    HRESULT add_token(tt::IUnknown *h, EventRegistrationToken *tok)
    {
        if (!tt_probe_write_obj(tok)) return E_POINTER;
        tok->value = 0;
        if (!h) return E_INVALIDARG;
        if (!guest_com_ok(h, 3)) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this);
        guest_addref(h);
        pthread_mutex_lock(&mu_);
        if (!tt::try_alloc_probe(sizeof(decltype(handlers_)::value_type) + sizeof(void *) * 4u + 64u)) {
            pthread_mutex_unlock(&mu_);
            guest_release(h);
            return E_OUTOFMEMORY;
        }
        int64_t t = next_tok_++;
        handlers_[t] = h;
        pthread_mutex_unlock(&mu_);
        if (!tt_probe_poke_copy(&tok->value, &t, sizeof(t))) { remove_token({ t }); return E_POINTER; }
        return S_OK;
    }
    HRESULT remove_token(EventRegistrationToken tok)
    {
        tt::IUnknown *old = nullptr;
        pthread_mutex_lock(&mu_);
        auto it = handlers_.find(tok.value);
        if (it != handlers_.end()) { old = it->second; handlers_.erase(it); }
        pthread_mutex_unlock(&mu_);
        if (old) guest_release(old);
        return S_OK;
    }
    ~DataTransferManagerImpl()
    {
        pthread_mutex_destroy(&mu_);
    }
public:
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DataTransferManagerImpl *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        while (!self->handlers_.empty()) {
            auto it = self->handlers_.begin();
            tt::IUnknown *h = it->second;
            self->handlers_.erase(it);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (h) guest_release(h);
        }
        retry.end();
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IAgileObject || id == IID_IDataTransferManager_) {
            return p2_addref_poke(ppv, static_cast<IDataTransferManager_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DESTROY_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IDataTransferManager_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return winrt_make_hstring_out(u"Windows.ApplicationModel.DataTransfer.DataTransferManager", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI add_DataRequested(tt::IUnknown *h, EventRegistrationToken *tok) override { return add_token(h, tok); }
    HRESULT WINAPI remove_DataRequested(EventRegistrationToken tok) override { return remove_token(tok); }
    HRESULT WINAPI add_TargetApplicationChosen(tt::IUnknown *h, EventRegistrationToken *tok) override { return add_token(h, tok); }
    HRESULT WINAPI remove_TargetApplicationChosen(EventRegistrationToken tok) override { return remove_token(tok); }
};

struct IDataTransferManagerInterop_ : tt::IUnknown {
    virtual HRESULT WINAPI GetForWindow(HWND hwnd, const GUID &riid, void **manager) = 0;
    virtual HRESULT WINAPI ShowShareUIForWindow(HWND hwnd) = 0;
};

class DataTransferManagerFactory final : public tt::IActivationFactory {
    struct Interop final : public IDataTransferManagerInterop_ {
        DataTransferManagerFactory *owner_;
        explicit Interop(DataTransferManagerFactory *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetForWindow(HWND, const GUID &riid, void **manager) override
        {
            if (!tt_probe_out_ptr(manager)) return E_POINTER;
            GUID id;
            if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
            auto *obj = new (std::nothrow) DataTransferManagerImpl();
            if (!obj) return E_OUTOFMEMORY;
            HRESULT hr = obj->QueryInterface(id, manager);
            obj->Release();
            return hr;
        }
        HRESULT WINAPI ShowShareUIForWindow(HWND) override { return S_OK; }
    };
    struct Stat1 final : public WinrtTearOffBase<IDataTransferManagerStatics_, DataTransferManagerFactory> {
        using WinrtTearOffBase::WinrtTearOffBase;
        HRESULT WINAPI ShowShareUI() override { return S_OK; }
        HRESULT WINAPI GetForCurrentView(IDataTransferManager_ **res) override
        {
            if (!tt_probe_out_ptr((void **)res)) return E_POINTER;
            return p2_publish_com(res, new (std::nothrow) DataTransferManagerImpl());
        }
    };
    struct Stat2 final : public WinrtTearOffBase<IDataTransferManagerStatics2_, DataTransferManagerFactory> {
        using WinrtTearOffBase::WinrtTearOffBase;
        HRESULT WINAPI IsSupported(uint8_t *res) override { if (!tt_probe_write_obj(res)) return E_POINTER; *res = 1; return S_OK; }
    };

    LONG refs_ = 1;
    Interop interop_;
    Stat1 s1_;
    Stat2 s2_;
public:
    ~DataTransferManagerFactory() = default;
    DataTransferManagerFactory() : interop_(this), s1_(this), s2_(this) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory) {
            return p2_addref_poke(ppv, static_cast<tt::IActivationFactory *>(this), this);
        }
        if (id == IID_IDataTransferManagerInterop_)  { return p2_addref_poke(ppv, static_cast<IDataTransferManagerInterop_ *>(&interop_), this); }
        if (id == IID_IDataTransferManagerStatics_)  { return p2_addref_poke(ppv, static_cast<IDataTransferManagerStatics_ *>(&s1_), this); }
        if (id == IID_IDataTransferManagerStatics2_) { return p2_addref_poke(ppv, static_cast<IDataTransferManagerStatics2_ *>(&s2_), this); }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return winrt_singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override
    {
        return winrt_iids_out(c, g, { &IID_IActivationFactory, &IID_IDataTransferManagerStatics_, &IID_IDataTransferManagerStatics2_ });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override { if (tt_probe_out_ptr((void **)out)) return E_NOTIMPL; return E_POINTER; }
};

/* ---- 9.6 Windows.Security.ExchangeActiveSyncProvisioning.EasClientDeviceInformation ---- */

struct IEasClientDeviceInformation_ : tt::IInspectable {
    virtual HRESULT WINAPI get_Id(GUID *value) = 0;
    virtual HRESULT WINAPI get_OperatingSystem(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_FriendlyName(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_SystemManufacturer(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_SystemProductName(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_SystemSku(HSTRING *value) = 0;
};

class EasClientDeviceInformationImpl final : public IEasClientDeviceInformation_ {
    LONG refs_ = 1;
    ~EasClientDeviceInformationImpl() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IEasClientDeviceInformation_) {
            return p2_addref_poke(ppv, static_cast<IEasClientDeviceInformation_ *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IEasClientDeviceInformation_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return winrt_make_hstring_out(u"Windows.Security.ExchangeActiveSyncProvisioning.EasClientDeviceInformation", n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI get_Id(GUID *value) override
    {
        if (!tt_probe_write_obj(value)) return E_POINTER;
        uint64_t h1 = tt_fp::machine_hash("eas-device-id-hi");
        uint64_t h2 = tt_fp::machine_hash("eas-device-id-lo");
        DWORD d1 = (DWORD)(h1 >> 32);
        if (d1 == 0) d1 = 1;
        GUID g = {
            d1,
            (WORD)((h1 >> 16) & 0xFFFFu),
            (WORD)(((h1 & 0xFFFFu) & 0x0FFFu) | 0x4000u),
            {
                (BYTE)((((h2 >>  0) & 0xFFu) & 0x3Fu) | 0x80u),
                (BYTE)((h2 >>  8) & 0xFFu),
                (BYTE)((h2 >> 16) & 0xFFu),
                (BYTE)((h2 >> 24) & 0xFFu),
                (BYTE)((h2 >> 32) & 0xFFu),
                (BYTE)((h2 >> 40) & 0xFFu),
                (BYTE)((h2 >> 48) & 0xFFu),
                (BYTE)((h2 >> 56) & 0xFFu),
            }
        };
        *value = g;
        return S_OK;
    }
    HRESULT WINAPI get_OperatingSystem(HSTRING *v) override { return winrt_make_hstring_out(u"WINDOWS", v); }
    HRESULT WINAPI get_FriendlyName(HSTRING *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        WCHAR buf[128] = {};
        DWORD sz = 128;
        auto fn = lookup_api<BOOL (WINAPI *)(WCHAR *, DWORD *), "kernel32", "GetComputerNameW">();
        if (fn && fn(buf, &sz) && buf[0]) return winrt_make_hstring_out((const char16_t *)buf, v);
        std::string cn = tt_fp::computer_name();
        if (!cn.empty()) {
            tt::U16 w(cn.c_str());
            if (!w.c_str()) { HSTRING z = nullptr; (void)tt_poke_copy(v, &z, sizeof(z)); return E_OUTOFMEMORY; }
            return winrt_make_hstring_out((const char16_t *)w.c_str(), v);
        }
        return winrt_make_hstring_out(u"DESKTOP-PC", v);
    }
    HRESULT WINAPI get_SystemManufacturer(HSTRING *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        std::string m = tt_fp::dmi("sys_vendor");
        if (!m.empty()) {
            tt::U16 w(m.c_str());
            if (!w.c_str()) { HSTRING z = nullptr; (void)tt_poke_copy(v, &z, sizeof(z)); return E_OUTOFMEMORY; }
            return winrt_make_hstring_out((const char16_t *)w.c_str(), v);
        }
        return winrt_make_hstring_out(u"System manufacturer", v);
    }
    HRESULT WINAPI get_SystemProductName(HSTRING *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        std::string p = tt_fp::dmi("product_name");
        if (!p.empty()) {
            tt::U16 w(p.c_str());
            if (!w.c_str()) { HSTRING z = nullptr; (void)tt_poke_copy(v, &z, sizeof(z)); return E_OUTOFMEMORY; }
            return winrt_make_hstring_out((const char16_t *)w.c_str(), v);
        }
        return winrt_make_hstring_out(u"System Product Name", v);
    }
    HRESULT WINAPI get_SystemSku(HSTRING *v) override { return winrt_make_hstring_out(u"", v); }
};

class EasClientDeviceInformationFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
public:
    ~EasClientDeviceInformationFactory() = default;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory) {
            return p2_addref_poke(ppv, static_cast<tt::IActivationFactory *>(this), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { return winrt_singleton_release(&refs_); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return winrt_iids_out(c, g, { &IID_IActivationFactory }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *l) override { return winrt_trust_level_out(l); }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        return p2_publish_com(out, new (std::nothrow) EasClientDeviceInformationImpl());
    }
};

/* ============================================================================
 * Factory templates
 * ============================================================================ */

template <class T, auto... Args>
HRESULT create_com_obj(const GUID &riid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    GUID id;
    if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
    auto *obj = new (std::nothrow) T(Args...);
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(id, ppv);
    obj->Release();
    return hr;
}

template <class T>
HRESULT get_singleton_com_obj(const GUID &riid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    GUID id;
    if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
    static T *cached = nullptr;
    T *obj = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
    if (!obj) {
        T *fresh = new (std::nothrow) T();
        if (!fresh) return E_OUTOFMEMORY;
        T *expected = nullptr;
        if (__atomic_compare_exchange_n(&cached, &expected, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            obj = fresh;
        } else {
            delete fresh;
            obj = expected;
        }
    }
    return obj->QueryInterface(id, ppv);
}

template <class T, const GUID *Clsid>
HRESULT create_com_obj_clsid(const GUID &riid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    GUID id;
    if (!tt_probe_guid_ref(riid, &id)) return E_INVALIDARG;
    auto *obj = new (std::nothrow) T(*Clsid);
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(id, ppv);
    obj->Release();
    return hr;
}

} // namespace tt_p2_ui

using namespace tt_p2_ui;

/* ============================================================================
 * 10. All 52 COM Class Registrations (TT_COM_CLASS) & 6 WinRT Registrations (TT_WINRT_CLASS)
 * ============================================================================ */

/* uianimation (4) */
TT_COM_CLASS(UIAnimationManager,                 CLSID_UIAnimationManager_,                 create_com_obj<UIAnimationManagerImpl>)
TT_COM_CLASS(UIAnimationTimer,                   CLSID_UIAnimationTimer_,                   create_com_obj<UIAnimationTimerImpl>)
TT_COM_CLASS(UIAnimationTransitionFactory,       CLSID_UIAnimationTransitionFactory_,       create_com_obj<UIAnimationTransitionFactoryImpl>)
TT_COM_CLASS(UIAnimationTransitionLibrary,       CLSID_UIAnimationTransitionLibrary_,       create_com_obj<UIAnimationTransitionLibraryImpl>)

/* directmanipulation (3) */
TT_COM_CLASS(DirectManipulationManager,          CLSID_DirectManipulationManager_,          create_com_obj<DirectManipulationManagerImpl>)
TT_COM_CLASS(DirectManipulationSharedManager,    CLSID_DirectManipulationSharedManager_,    create_com_obj<DirectManipulationManagerImpl>)
TT_COM_CLASS(DCompManipulationCompositor,        CLSID_DCompManipulationCompositor_,        create_com_obj<DirectManipulationCompositorImpl>)

/* msimtf (3) */
TT_COM_CLASS(CActiveIMM,                         CLSID_CActiveIMM_,                         create_com_obj<ActiveIMMAppImpl>)
TT_COM_CLASS(CActiveIMMAppEx,                    CLSID_CActiveIMMAppEx_,                    create_com_obj<ActiveIMMAppImpl>)
TT_COM_CLASS(CActiveIMMAppEx_Trident,            CLSID_CActiveIMMAppEx_Trident_,            create_com_obj<ActiveIMMAppImpl>)

/* oleacc (1) & uiautomationcore (1) */
TT_COM_CLASS(CAccPropServices,                   CLSID_CAccPropServices_,                   create_com_obj<AccPropServicesImpl>)
TT_COM_CLASS(CUIAutomationRegistrar,             CLSID_CUIAutomationRegistrar_,             create_com_obj<UIAutomationRegistrarImpl>)

/* browseui (4) & explorerframe (1) */
TT_COM_CLASS(ACLMulti,                           CLSID_ACLMulti_,                           create_com_obj<ACLMultiImpl>)
TT_COM_CLASS(ACListISF,                          CLSID_ACListISF_,                          create_com_obj<ACListISFImpl>)
TT_COM_CLASS(CompCatCacheDaemon,                 CLSID_CompCatCacheDaemon_,                 create_com_obj<CompCatCacheDaemonImpl>)
TT_COM_CLASS(ProgressDialog,                     CLSID_ProgressDialog_,                     create_com_obj<ProgressDialogImpl>)
TT_COM_CLASS(NamespaceTreeControl,               CLSID_NamespaceTreeControl_,               create_com_obj<NameSpaceTreeControlImpl>)
TT_COM_CLASS(TaskbarList,                        CLSID_TaskbarList_,                        create_com_obj<TaskbarListImpl>)

/* thumbcache (2) */
TT_COM_CLASS(LocalThumbnailCache,                CLSID_LocalThumbnailCache_,                create_com_obj<LocalThumbnailCacheImpl>)
TT_COM_CLASS(SharedBitmap,                       CLSID_SharedBitmap_,                       create_com_obj<SharedBitmapImpl>)

/* shdocvw (7) */
TT_COM_CLASS(CScriptErrorList,                   CLSID_CScriptErrorList_,                   create_com_obj<ScriptErrorListImpl>)
TT_COM_CLASS(SearchAssistantOC,                  CLSID_SearchAssistantOC_,                  create_com_obj<SearchAssistantOCImpl>)
TT_COM_CLASS(ShellBrowserWindow,                 CLSID_ShellBrowserWindow_,                 create_com_obj<ShellBrowserWindowImpl>)
TT_COM_CLASS(ShellNameSpace,                     CLSID_ShellNameSpace_,                     create_com_obj<ShellNameSpaceImpl>)
TT_COM_CLASS(ShellSearchAssistantOC,             CLSID_ShellSearchAssistantOC_,             create_com_obj<SearchAssistantOCImpl>)
TT_COM_CLASS(ShellShellNameSpace,                CLSID_ShellShellNameSpace_,                create_com_obj<ShellNameSpaceImpl>)
TT_COM_CLASS(ShellUIHelper,                      CLSID_ShellUIHelper_,                      create_com_obj<ShellUIHelperImpl>)

/* shell32 (26) */
TT_COM_CLASS(ActiveDesktop,                      CLSID_ActiveDesktop_,                      create_com_obj<ActiveDesktopImpl>)
TT_COM_CLASS(ApplicationAssociationRegistration, CLSID_ApplicationAssociationRegistration_, create_com_obj<AppAssocRegImpl>)
TT_COM_CLASS(ApplicationActivationManager,       CLSID_ApplicationActivationManager_,       create_com_obj<ApplicationActivationManagerImpl>)
TT_COM_CLASS(ApplicationActivationManagerServer, orpc::CLSID_TitaniaServerAam,              (create_com_obj<ApplicationActivationManagerImpl, true>))
TT_COM_CLASS(QueryCancelAutoPlay,                CLSID_QueryCancelAutoPlay_,                create_com_obj<QueryCancelAutoPlayImpl>)
TT_COM_CLASS(TxtPreviewHandler,                  CLSID_TxtPreviewHandler_,                  create_com_obj<TxtPreviewHandlerImpl>)
TT_COM_CLASS(ApplicationDestinations,            CLSID_ApplicationDestinations_,            create_com_obj<AppDestinationsImpl>)
TT_COM_CLASS(ApplicationDocumentLists,           CLSID_ApplicationDocumentLists_,           create_com_obj<AppDocumentListsImpl>)
TT_COM_CLASS(AutoComplete,                       CLSID_AutoComplete_,                       create_com_obj<AutoCompleteImpl>)
TT_COM_CLASS(ControlPanel,                       CLSID_ControlPanel_,                       (create_com_obj_clsid<VirtualShellFolderImpl, &CLSID_ControlPanel_>))
TT_COM_CLASS(DestinationList,                    CLSID_DestinationList_,                    create_com_obj<DestinationListImpl>)
TT_COM_CLASS(EnumerableObjectCollection,         CLSID_EnumerableObjectCollection_,         create_com_obj<ObjectCollectionImpl>)
TT_COM_CLASS(ExplorerBrowser,                    CLSID_ExplorerBrowser_,                    create_com_obj<ExplorerBrowserImpl>)
TT_COM_CLASS(FileOperation,                      CLSID_FileOperation_,                      create_com_obj<FileOperationImpl>)
TT_COM_CLASS(FolderShortcut,                     CLSID_FolderShortcut_,                     (create_com_obj_clsid<VirtualShellFolderImpl, &CLSID_FolderShortcut_>))
TT_COM_CLASS(KnownFolderManager,                 CLSID_KnownFolderManager_,                 create_com_obj<KnownFolderManagerImpl>)
TT_COM_CLASS(MruLongList,                        CLSID_MruLongList_,                        (create_com_obj_clsid<GenericPersistObjectImpl, &CLSID_MruLongList_>))
TT_COM_CLASS(MyDocuments,                        CLSID_MyDocuments_,                        (create_com_obj_clsid<VirtualShellFolderImpl, &CLSID_MyDocuments_>))
TT_COM_CLASS(NetworkPlaces,                      CLSID_NetworkPlaces_,                      (create_com_obj_clsid<VirtualShellFolderImpl, &CLSID_NetworkPlaces_>))
TT_COM_CLASS(NewMenu,                            CLSID_NewMenu_,                            create_com_obj<NewMenuImpl>)
TT_COM_CLASS(Printers,                           CLSID_Printers_,                           (create_com_obj_clsid<VirtualShellFolderImpl, &CLSID_Printers_>))
TT_COM_CLASS(RecycleBin,                         CLSID_RecycleBin_,                         (create_com_obj_clsid<VirtualShellFolderImpl, &CLSID_RecycleBin_>))
TT_COM_CLASS(Shell,                              CLSID_Shell_,                              create_com_obj<ShellDispatchImpl>)
TT_COM_CLASS(ShellDispatchInproc,                CLSID_ShellDispatchInproc_,                create_com_obj<ShellDispatchImpl>)

extern void tt_com_register_progid(const char *progid, const GUID *clsid);
/* Shell.Application and its versioned name (the one ProgIDFromCLSID returns), as Windows registers them */
__attribute__((constructor)) static void p2ui_shell_progids(void)
{
    tt_com_register_progid("Shell.Application", &CLSID_Shell_);
    tt_com_register_progid("Shell.Application.1", &CLSID_Shell_);
}
static HRESULT create_shell_folder_view_oc(const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    auto *obj = new (std::nothrow) ShellFolderViewDualImpl(true);
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

TT_COM_CLASS(ShellFolderView,                    CLSID_ShellFolderView_,                    create_com_obj<ShellFolderViewDualImpl>)
TT_COM_CLASS(ShellFolderViewOC,                  CLSID_ShellFolderViewOC_,                  create_shell_folder_view_oc)
TT_COM_CLASS(ShellImageDataFactory,              CLSID_ShellImageDataFactory_,              (create_com_obj_clsid<GenericPersistObjectImpl, &CLSID_ShellImageDataFactory_>))
TT_COM_CLASS(ShellItem,                          CLSID_ShellItem_,                          create_com_obj<ShellItemComImpl>)
TT_COM_CLASS(UnixDosFolder,                      CLSID_UnixDosFolder_,                      (create_com_obj_clsid<VirtualShellFolderImpl, &CLSID_UnixDosFolder_>))
TT_COM_CLASS(UnixFolder,                         CLSID_UnixFolder_,                         (create_com_obj_clsid<VirtualShellFolderImpl, &CLSID_UnixFolder_>))

/* twinapi.appcore WinRT classes (6) */
TT_WINRT_CLASS(AdvertisingManager,         u"Windows.System.UserProfile.AdvertisingManager",                          get_singleton_com_obj<AdvertisingManagerFactory>)
TT_WINRT_CLASS(AnalyticsInfo,              u"Windows.System.Profile.AnalyticsInfo",                                   get_singleton_com_obj<AnalyticsInfoFactory>)
TT_WINRT_CLASS(ApplicationView,            u"Windows.UI.ViewManagement.ApplicationView",                              get_singleton_com_obj<ApplicationViewFactory>)
TT_WINRT_CLASS(CoreApplication,            u"Windows.ApplicationModel.Core.CoreApplication",                          get_singleton_com_obj<CoreApplicationFactory>)
TT_WINRT_CLASS(DataTransferManager,        u"Windows.ApplicationModel.DataTransfer.DataTransferManager",              get_singleton_com_obj<DataTransferManagerFactory>)
TT_WINRT_CLASS(EasClientDeviceInformation, u"Windows.Security.ExchangeActiveSyncProvisioning.EasClientDeviceInformation", get_singleton_com_obj<EasClientDeviceInformationFactory>)

/* ============================================================================
 * 11. Per-DLL Exports for the 6 New Isolated Builtin DLLs
 *     (uianimation, directmanipulation, msimtf, browseui, explorerframe, thumbcache)
 * ============================================================================ */

static HRESULT dll_get_class_object_filtered(const GUID *rclsid, const GUID *riid, void **ppv,
                                             const GUID *const *allowed, size_t n_allowed)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    GUID clsid, iid;
    if (!tt_probe_read_guid(rclsid, &clsid) || !tt_probe_read_guid(riid, &iid)) return E_INVALIDARG;
    for (size_t i = 0; i < n_allowed; i++) {
        if (clsid == *allowed[i]) {
            HRESULT hr = tt_com_builtin_class_object(clsid, iid, ppv);
            return hr == REGDB_E_CLASSNOTREG ? CLASS_E_CLASSNOTAVAILABLE_ : hr;
        }
    }
    return CLASS_E_CLASSNOTAVAILABLE_;
}

static WINAPI HRESULT tt_p2ui_DllCanUnloadNow() { return S_FALSE; }
static WINAPI HRESULT tt_p2ui_DllRegisterServer() { return S_OK; }
static WINAPI HRESULT tt_p2ui_DllUnregisterServer() { return S_OK; }

static WINAPI HRESULT tt_p2ui_DllGetVersion(DLLVERSIONINFO_ *dvi)
{
    if (!tt_probe_write_obj(dvi) || dvi->cbSize < sizeof(DLLVERSIONINFO_)) return E_INVALIDARG;
    dvi->dwMajorVersion = 10;
    dvi->dwMinorVersion = 0;
    dvi->dwBuildNumber = TT_WIN_BUILD;
    dvi->dwPlatformID = 2; /* DLLVER_PLATFORM_NT */
    return S_OK;
}

static WINAPI HRESULT tt_browseui_DllInstall(BOOL, const WCHAR *cmdline)
{
    if (cmdline) {
        std::u16string s;
        if (!tt_read_guest_wstr(cmdline, s)) return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_uianimation_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    static const GUID *const kAllowed[] = {
        &CLSID_UIAnimationManager_,
        &CLSID_UIAnimationTimer_,
        &CLSID_UIAnimationTransitionFactory_,
        &CLSID_UIAnimationTransitionLibrary_,
    };
    return dll_get_class_object_filtered(rclsid, riid, ppv, kAllowed, sizeof(kAllowed) / sizeof(kAllowed[0]));
}

static WINAPI HRESULT tt_directmanipulation_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    static const GUID *const kAllowed[] = {
        &CLSID_DirectManipulationManager_,
        &CLSID_DirectManipulationSharedManager_,
        &CLSID_DCompManipulationCompositor_,
    };
    return dll_get_class_object_filtered(rclsid, riid, ppv, kAllowed, sizeof(kAllowed) / sizeof(kAllowed[0]));
}

static WINAPI HRESULT tt_directmanipulation_DllGetActivationFactory(HSTRING, void **factory)
{
    if (!tt_probe_out_ptr(factory)) return E_POINTER;
    return CLASS_E_CLASSNOTAVAILABLE_;
}

static WINAPI HRESULT tt_InitializeDManipHook()
{
    return S_OK;
}

static WINAPI HRESULT tt_msimtf_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    static const GUID *const kAllowed[] = {
        &CLSID_CActiveIMM_,
        &CLSID_CActiveIMMAppEx_,
        &CLSID_CActiveIMMAppEx_Trident_,
    };
    return dll_get_class_object_filtered(rclsid, riid, ppv, kAllowed, sizeof(kAllowed) / sizeof(kAllowed[0]));
}

static WINAPI BOOL tt_MsimtfIsGuidMapEnable(HIMC_, BOOL *pfEnable)
{
    if (!tt_probe_write_obj(pfEnable)) return FALSE;
    *pfEnable = FALSE;
    return TRUE;
}

static WINAPI BOOL tt_MsimtfIsWindowFiltered(HWND hwnd)
{
    if (!hwnd) return FALSE;
    auto is_win = tt_p2_ui::lookup_api<BOOL (WINAPI *)(HWND), "user32", "IsWindow">();
    if (is_win && !is_win(hwnd)) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    return FALSE;
}

static WINAPI HRESULT tt_browseui_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    static const GUID *const kAllowed[] = {
        &CLSID_ACLMulti_,
        &CLSID_ACListISF_,
        &CLSID_CompCatCacheDaemon_,
        &CLSID_ProgressDialog_,
    };
    return dll_get_class_object_filtered(rclsid, riid, ppv, kAllowed, sizeof(kAllowed) / sizeof(kAllowed[0]));
}

static WINAPI HRESULT tt_explorerframe_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    static const GUID *const kAllowed[] = {
        &CLSID_NamespaceTreeControl_,
        &CLSID_TaskbarList_,
    };
    return dll_get_class_object_filtered(rclsid, riid, ppv, kAllowed, sizeof(kAllowed) / sizeof(kAllowed[0]));
}

static WINAPI HRESULT tt_EXPLORERFRAME_110(HWND hwnd, void *pUnk, DWORD flags)
{
    (void)flags;
    if (pUnk && !tt_mem_readable(pUnk, sizeof(void *))) return E_POINTER;
    if (!hwnd) return E_INVALIDARG;
    return S_FALSE;
}

static WINAPI HRESULT tt_EXPLORERFRAME_111(void *pSite, const GUID *riid, void *pArg3)
{
    /* Undocumented ordinal: probe read-only when non-NULL; never mutate unverified parameter slots. */
    if (pArg3 && !tt_mem_readable(pArg3, sizeof(void *))) return E_POINTER;
    if (!pSite || !riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    return E_NOINTERFACE;
}

static WINAPI HRESULT tt_EXPLORERFRAME_134(HWND hwnd, DWORD dwFlags, void *pArg3)
{
    (void)dwFlags;
    /* Undocumented ordinal: probe read-only when non-NULL; never mutate unverified parameter slots. */
    if (pArg3 && !tt_mem_readable(pArg3, sizeof(DWORD))) return E_POINTER;
    if (!hwnd) return E_INVALIDARG;
    return S_FALSE;
}

/* ---- msctfp.dll (Text Services Framework Proxy/Stub DLL) ---- */
static const void *g_msctfp_proxy_list[] = { nullptr };
static const GUID g_msctfp_clsid_null = {};

static WINAPI void tt_msctfp_GetProxyDllInfo(const void ***ppProxyFileInfo, const GUID **ppClsid)
{
    if (ppProxyFileInfo) (void)p2_poke(ppProxyFileInfo, (const void **)g_msctfp_proxy_list);
    if (ppClsid) (void)p2_poke(ppClsid, &g_msctfp_clsid_null);
}

static WINAPI HRESULT tt_msctfp_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    return (HRESULT)0x80040111u; /* CLASS_E_CLASSNOTAVAILABLE */
}

/* ---- tiptsf.dll (Tablet PC Input Panel / Touch Keyboard TSF) ---- */
static pthread_mutex_t g_tiptsf_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<HWND> g_tiptsf_hooks;
static uint32_t g_tiptsf_caret_tracking = 0;
static HWND g_tiptsf_last_caret_hwnd = nullptr;
static std::atomic<bool> g_tiptsf_has_hwnd_state{false};

extern "C" void tt_p2_launcher_ui_window_destroyed(HWND h)
{
    if (!h) return;
    if (g_live_aimms_count.load(std::memory_order_acquire) != 0) {
        pthread_mutex_lock(&g_aimm_lock);
        for (ActiveIMMAppImpl *a : g_live_aimms) a->erase_hwnd(h);
        pthread_mutex_unlock(&g_aimm_lock);
    }

    if (g_tiptsf_has_hwnd_state.load(std::memory_order_acquire)) {
        pthread_mutex_lock(&g_tiptsf_lock);
        g_tiptsf_hooks.erase(h);
        if (g_tiptsf_last_caret_hwnd == h) g_tiptsf_last_caret_hwnd = nullptr;
        g_tiptsf_has_hwnd_state.store(!g_tiptsf_hooks.empty() || g_tiptsf_last_caret_hwnd != nullptr, std::memory_order_release);
        pthread_mutex_unlock(&g_tiptsf_lock);
    }
}

static WINAPI HRESULT tt_tiptsf_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    return (HRESULT)0x80040111u; /* CLASS_E_CLASSNOTAVAILABLE */
}

static WINAPI HRESULT tt_AdviseHook(HWND hwnd, DWORD dwFlags)
{
    (void)dwFlags;
    if (!hwnd) return E_INVALIDARG;
    auto is_win = tt_p2_ui::lookup_api<BOOL (WINAPI *)(HWND), "user32", "IsWindow">();
    if (is_win && !is_win(hwnd)) return E_INVALIDARG;
    pthread_mutex_lock(&g_tiptsf_lock);
    if (g_tiptsf_hooks.find(hwnd) == g_tiptsf_hooks.end()) {
        if (!tt::try_hash_insert_probe(g_tiptsf_hooks)) {
            pthread_mutex_unlock(&g_tiptsf_lock);
            return E_OUTOFMEMORY;
        }
        g_tiptsf_hooks.insert(hwnd);
    }
    g_tiptsf_has_hwnd_state.store(!g_tiptsf_hooks.empty() || g_tiptsf_last_caret_hwnd != nullptr, std::memory_order_release);
    pthread_mutex_unlock(&g_tiptsf_lock);
    return S_OK;
}

static WINAPI HRESULT tt_UnadviseHook(HWND hwnd)
{
    if (!hwnd) return E_INVALIDARG;
    pthread_mutex_lock(&g_tiptsf_lock);
    g_tiptsf_hooks.erase(hwnd);
    g_tiptsf_has_hwnd_state.store(!g_tiptsf_hooks.empty() || g_tiptsf_last_caret_hwnd != nullptr, std::memory_order_release);
    pthread_mutex_unlock(&g_tiptsf_lock);
    return S_OK;
}

static WINAPI HRESULT tt_StartCaretTracking(void)
{
    pthread_mutex_lock(&g_tiptsf_lock);
    g_tiptsf_caret_tracking++;
    pthread_mutex_unlock(&g_tiptsf_lock);
    return S_OK;
}

static WINAPI HRESULT tt_EndCaretTracking(void)
{
    pthread_mutex_lock(&g_tiptsf_lock);
    if (g_tiptsf_caret_tracking > 0) g_tiptsf_caret_tracking--;
    pthread_mutex_unlock(&g_tiptsf_lock);
    return S_OK;
}

static WINAPI void tt_ProcessCaretEvents(HANDLE hWinEventHook, DWORD event, HWND hwnd,
                                         LONG idObject, LONG idChild, DWORD idEventThread, DWORD dwmsEventTime)
{
    (void)hWinEventHook; (void)idObject; (void)idChild; (void)idEventThread; (void)dwmsEventTime;
    if (!hwnd || event == 0) return;
    pthread_mutex_lock(&g_tiptsf_lock);
    if (g_tiptsf_caret_tracking > 0) {
        g_tiptsf_last_caret_hwnd = hwnd;
        g_tiptsf_has_hwnd_state.store(true, std::memory_order_release);
    }
    pthread_mutex_unlock(&g_tiptsf_lock);
}

static WINAPI HRESULT tt_ProcessCiceroCaretEvent(HWND hwnd, DWORD dwEvent, LONG idObject, LONG idChild)
{
    (void)idObject; (void)idChild;
    if (!hwnd || dwEvent == 0) return E_INVALIDARG;
    pthread_mutex_lock(&g_tiptsf_lock);
    if (g_tiptsf_caret_tracking > 0) {
        g_tiptsf_last_caret_hwnd = hwnd;
        g_tiptsf_has_hwnd_state.store(true, std::memory_order_release);
    }
    pthread_mutex_unlock(&g_tiptsf_lock);
    return S_OK;
}

static WINAPI LRESULT tt_RestrictedModeMsgWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    auto def_proc = tt_p2_ui::lookup_api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "DefWindowProcW">();
    return def_proc ? def_proc(hwnd, msg, wp, lp) : 0;
}

static WINAPI HRESULT tt_thumbcache_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    static const GUID *const kAllowed[] = {
        &CLSID_LocalThumbnailCache_,
        &CLSID_SharedBitmap_,
    };
    return dll_get_class_object_filtered(rclsid, riid, ppv, kAllowed, sizeof(kAllowed) / sizeof(kAllowed[0]));
}

TT_EXPORTS("uianimation", uianimation,
    { "DllCanUnloadNow",     (void *)tt_p2ui_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_uianimation_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p2ui_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p2ui_DllUnregisterServer })

TT_EXPORTS("directmanipulation", directmanipulation,
    { "DllCanUnloadNow",         (void *)tt_p2ui_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_directmanipulation_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_directmanipulation_DllGetClassObject },
    { "DllRegisterServer",       (void *)tt_p2ui_DllRegisterServer },
    { "DllUnregisterServer",     (void *)tt_p2ui_DllUnregisterServer },
    { "InitializeDManipHook",    (void *)tt_InitializeDManipHook })

TT_EXPORTS("msimtf", msimtf,
    { "DllCanUnloadNow",        (void *)tt_p2ui_DllCanUnloadNow },
    { "DllGetClassObject",      (void *)tt_msimtf_DllGetClassObject },
    { "DllRegisterServer",      (void *)tt_p2ui_DllRegisterServer },
    { "DllUnregisterServer",    (void *)tt_p2ui_DllUnregisterServer },
    { "MsimtfIsGuidMapEnable",  (void *)tt_MsimtfIsGuidMapEnable },
    { "MsimtfIsWindowFiltered", (void *)tt_MsimtfIsWindowFiltered })

TT_EXPORTS("browseui", browseui,
    { "DllCanUnloadNow",     (void *)tt_p2ui_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_browseui_DllGetClassObject },
    { "DllGetVersion",       (void *)tt_p2ui_DllGetVersion },
    { "DllInstall",          (void *)tt_browseui_DllInstall },
    { "DllRegisterServer",   (void *)tt_p2ui_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p2ui_DllUnregisterServer })

TT_EXPORTS("explorerframe", explorerframe,
    { "DllCanUnloadNow",     (void *)tt_p2ui_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_explorerframe_DllGetClassObject },
    { "DllGetVersion",       (void *)tt_p2ui_DllGetVersion },
    { "DllRegisterServer",   (void *)tt_p2ui_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p2ui_DllUnregisterServer },
    TT_X(EXPLORERFRAME_110),
    TT_X(EXPLORERFRAME_111),
    TT_X(EXPLORERFRAME_134))

TT_EXPORTS("msctfp", msctfp,
    { "DllCanUnloadNow",     (void *)tt_p2ui_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_msctfp_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p2ui_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p2ui_DllUnregisterServer },
    { "GetProxyDllInfo",     (void *)tt_msctfp_GetProxyDllInfo })

TT_EXPORTS("tiptsf", tiptsf,
    { "DllCanUnloadNow",          (void *)tt_p2ui_DllCanUnloadNow },
    { "DllGetClassObject",        (void *)tt_tiptsf_DllGetClassObject },
    { "DllRegisterServer",        (void *)tt_p2ui_DllRegisterServer },
    { "DllUnregisterServer",      (void *)tt_p2ui_DllUnregisterServer },
    TT_X(AdviseHook),
    TT_X(EndCaretTracking),
    TT_X(ProcessCaretEvents),
    TT_X(ProcessCiceroCaretEvent),
    TT_X(RestrictedModeMsgWndProc),
    TT_X(StartCaretTracking),
    TT_X(UnadviseHook))

TT_EXPORTS("thumbcache", thumbcache,
    { "DllCanUnloadNow",     (void *)tt_p2ui_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_thumbcache_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p2ui_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p2ui_DllUnregisterServer })
