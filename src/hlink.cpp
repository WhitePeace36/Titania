/*
 * hlink: Hyperlink COM interfaces & Win32 APIs (all 16 REAL-Wine exports + DllGetClassObject / DllCanUnloadNow).
 *
 * Implements CLSID_StdHlink (IHlink, IPersistStream), CLSID_StdHlinkBrowseContext
 * (IHlinkBrowseContext, IEnumHLITEM), ExtensionServices (IExtensionServices, IAuthenticate,
 * IHttpNegotiate), and all 16 hlink.dll APIs integrated with urlmon monikers and ole32.
 */
#include "titania.h"
#include "util/box_vec.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_slots.h"
#include "util/call_refs.h"
#include "util/nosuspend.h"
#include "util/unwind_undo.h"
#include "util/retire_drain.h"
#include "util/unwind_lock.h"
#include "util/plain_lock.h"
#include "util/k32_alloc.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/sysv_lock.h"
#include "util/istream_read.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "com.h"
#include "util/com_publish.h"

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

template <typename T>
static inline __attribute__((always_inline)) bool zero_out(T **out) { return tt::com_clear(out); }
#include "com_server.h"
#include "com_moniker.h"
#include "util/sized_read.h"
#include "util/file_save.h"
#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>

/* ================================================================== COM interfaces & ABI structs
 * (Outside anonymous namespace per CLAUDE.md: COM interfaces called on/by guest objects.) */

struct FORMATETC_hl {
    WORD cfFormat;
    void *ptd;
    DWORD dwAspect;
    LONG lindex;
    DWORD tymed;
};
static_assert(sizeof(FORMATETC_hl) == (TT_64 ? 32 : 20));

struct STGMEDIUM_hl {
    DWORD tymed;
    void *h;
    tt::IUnknown *pUnkForRelease;
};
static_assert(sizeof(STGMEDIUM_hl) == (TT_64 ? 24 : 12));

struct IDataObject_hl : tt::IUnknown {
    virtual HRESULT WINAPI GetData(FORMATETC_hl *pformatetcIn, STGMEDIUM_hl *pmedium) = 0;
    virtual HRESULT WINAPI GetDataHere(FORMATETC_hl *pformatetc, STGMEDIUM_hl *pmedium) = 0;
    virtual HRESULT WINAPI QueryGetData(FORMATETC_hl *pformatetc) = 0;
    virtual HRESULT WINAPI GetCanonicalFormatEtc(FORMATETC_hl *pformatectIn, FORMATETC_hl *pformatetcOut) = 0;
    virtual HRESULT WINAPI SetData(FORMATETC_hl *pformatetc, STGMEDIUM_hl *pmedium, BOOL fRelease) = 0;
    virtual HRESULT WINAPI EnumFormatEtc(DWORD dwDirection, tt::IUnknown **ppenumFormatEtc) = 0;
    virtual HRESULT WINAPI DAdvise(FORMATETC_hl *pformatetc, DWORD advf, tt::IUnknown *pAdvSink, DWORD *pdwConnection) = 0;
    virtual HRESULT WINAPI DUnadvise(DWORD dwConnection) = 0;
    virtual HRESULT WINAPI EnumDAdvise(tt::IUnknown **ppenumAdvise) = 0;
};

struct IStream_hl : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
    virtual HRESULT WINAPI Seek(int64_t dlibMove, DWORD dwOrigin, uint64_t *plibNewPosition) = 0;
    virtual HRESULT WINAPI SetSize(uint64_t libNewSize) = 0;
    virtual HRESULT WINAPI CopyTo(IStream_hl *pstm, uint64_t cb, uint64_t *pcbRead, uint64_t *pcbWritten) = 0;
    virtual HRESULT WINAPI Commit(DWORD grfCommitFlags) = 0;
    virtual HRESULT WINAPI Revert() = 0;
    virtual HRESULT WINAPI LockRegion(uint64_t libOffset, uint64_t cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI UnlockRegion(uint64_t libOffset, uint64_t cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI Stat(void *pstatstg, DWORD grfStatFlag) = 0;
    virtual HRESULT WINAPI Clone(IStream_hl **ppstm) = 0;
};

struct IPersistStream_hl : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(IStream_hl *pStm) = 0;
    virtual HRESULT WINAPI Save(IStream_hl *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) = 0;
};

struct IBindStatusCallback_hl : tt::IUnknown {
    virtual HRESULT WINAPI OnStartBinding(DWORD dwReserved, tt::IUnknown *pib) = 0;
    virtual HRESULT WINAPI GetPriority(LONG *pnPriority) = 0;
    virtual HRESULT WINAPI OnLowResource(DWORD reserved) = 0;
    virtual HRESULT WINAPI OnProgress(ULONG ulProgress, ULONG ulProgressMax, ULONG ulStatusCode, const WCHAR *szStatusText) = 0;
    virtual HRESULT WINAPI OnStopBinding(HRESULT hresult, const WCHAR *szError) = 0;
    virtual HRESULT WINAPI GetBindInfo(DWORD *grfBINDF, void *pbindinfo) = 0;
    virtual HRESULT WINAPI OnDataAvailable(DWORD grfBSCF, DWORD dwSize, FORMATETC_hl *pformatetc, STGMEDIUM_hl *pstgmed) = 0;
    virtual HRESULT WINAPI OnObjectAvailable(const GUID &riid, tt::IUnknown *punk) = 0;
};

struct RECT_hl {
    LONG left;
    LONG top;
    LONG right;
    LONG bottom;
};
static_assert(sizeof(RECT_hl) == 16);

struct HLTBINFO_ {
    ULONG uDockType;
    RECT_hl rcTbPos;
};
static_assert(sizeof(HLTBINFO_) == 20);

struct HLBWINFO_ {
    ULONG cbSize;
    DWORD grfHLBWIF;
    RECT_hl rcFramePos;
    RECT_hl rcDocPos;
    HLTBINFO_ hltbinfo;
};
static_assert(sizeof(HLBWINFO_) == 60);

struct HLITEM_ {
    ULONG uHLID;
    WCHAR *pwzFriendlyName;
};
static_assert(sizeof(HLITEM_) == (TT_64 ? 16 : 8));

struct IHlinkSite_hl;
struct IHlinkBrowseContext_hl;
struct IHlinkFrame_hl;
struct IHlink_hl;

struct IEnumHLITEM_hl : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, HLITEM_ *rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumHLITEM_hl **ppienumhlitem) = 0;
};

struct IHlinkSite_hl : tt::IUnknown {
    virtual HRESULT WINAPI QueryService(DWORD dwSiteData, const GUID &guidService, const GUID &riid, tt::IUnknown **ppiunk) = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD dwSiteData, DWORD dwAssign, DWORD dwWhich, ttcom::IMoniker **ppimk) = 0;
    virtual HRESULT WINAPI ReadyToNavigate(DWORD dwSiteData, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI OnNavigationComplete(DWORD dwSiteData, DWORD dwReserved, HRESULT hrError, const WCHAR *pwzError) = 0;
};

struct IHlinkTarget_hl : tt::IUnknown {
    virtual HRESULT WINAPI SetBrowseContext(IHlinkBrowseContext_hl *pihlbc) = 0;
    virtual HRESULT WINAPI GetBrowseContext(IHlinkBrowseContext_hl **ppihlbc) = 0;
    virtual HRESULT WINAPI Navigate(DWORD grfHLNF, const WCHAR *pwzJumpLocation) = 0;
    virtual HRESULT WINAPI GetMoniker(const WCHAR *pwzLocation, DWORD dwAssign, ttcom::IMoniker **ppimkLocation) = 0;
    virtual HRESULT WINAPI GetFriendlyName(const WCHAR *pwzLocation, WCHAR **ppwzFriendlyName) = 0;
};

struct IHlinkFrame_hl : tt::IUnknown {
    virtual HRESULT WINAPI SetBrowseContext(IHlinkBrowseContext_hl *pihlbc) = 0;
    virtual HRESULT WINAPI GetBrowseContext(IHlinkBrowseContext_hl **ppihlbc) = 0;
    virtual HRESULT WINAPI Navigate(DWORD grfHLNF, ttcom::IBindCtx *pbc, IBindStatusCallback_hl *pibsc, IHlink_hl *pihlNavigate) = 0;
    virtual HRESULT WINAPI OnNavigate(DWORD grfHLNF, ttcom::IMoniker *pimkTarget, const WCHAR *pwzLocation, const WCHAR *pwzFriendlyName, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI UpdateHlink(ULONG uHLID, ttcom::IMoniker *pimkTarget, const WCHAR *pwzLocation, const WCHAR *pwzFriendlyName) = 0;
};

struct IHlinkBrowseContext_hl : tt::IUnknown {
    virtual HRESULT WINAPI Register(DWORD reserved, tt::IUnknown *piunk, ttcom::IMoniker *pimk, DWORD *pdwRegister) = 0;
    virtual HRESULT WINAPI GetObject(ttcom::IMoniker *pimk, BOOL fBindIfRootRegistered, tt::IUnknown **ppiunk) = 0;
    virtual HRESULT WINAPI Revoke(DWORD dwRegister) = 0;
    virtual HRESULT WINAPI SetBrowseWindowInfo(HLBWINFO_ *phlbwi) = 0;
    virtual HRESULT WINAPI GetBrowseWindowInfo(HLBWINFO_ *phlbwi) = 0;
    virtual HRESULT WINAPI SetInitialHlink(ttcom::IMoniker *pimkTarget, const WCHAR *pwzLocation, const WCHAR *pwzFriendlyName) = 0;
    virtual HRESULT WINAPI OnNavigateHlink(DWORD grfHLNF, ttcom::IMoniker *pimkTarget, const WCHAR *pwzLocation, const WCHAR *pwzFriendlyName, ULONG *puHLID) = 0;
    virtual HRESULT WINAPI UpdateHlink(ULONG uHLID, ttcom::IMoniker *pimkTarget, const WCHAR *pwzLocation, const WCHAR *pwzFriendlyName) = 0;
    virtual HRESULT WINAPI EnumNavigationStack(DWORD dwReserved, DWORD grfHLFNAMEF, IEnumHLITEM_hl **ppienumhlitem) = 0;
    virtual HRESULT WINAPI QueryHlink(DWORD grfHLQF, ULONG uHLID) = 0;
    virtual HRESULT WINAPI GetHlink(ULONG uHLID, IHlink_hl **ppihl) = 0;
    virtual HRESULT WINAPI SetCurrentHlink(ULONG uHLID) = 0;
    virtual HRESULT WINAPI Clone(tt::IUnknown *piunkOuter, const GUID &riid, tt::IUnknown **ppiunkObj) = 0;
    virtual HRESULT WINAPI Close(DWORD reserved) = 0;
};

struct IHlink_hl : tt::IUnknown {
    virtual HRESULT WINAPI SetHlinkSite(IHlinkSite_hl *pihlSite, DWORD dwSiteData) = 0;
    virtual HRESULT WINAPI GetHlinkSite(IHlinkSite_hl **ppihlSite, DWORD *pdwSiteData) = 0;
    virtual HRESULT WINAPI SetMonikerReference(DWORD grfHLSETF, ttcom::IMoniker *pimkTarget, const WCHAR *pwzLocation) = 0;
    virtual HRESULT WINAPI GetMonikerReference(DWORD dwWhichRef, ttcom::IMoniker **ppimkTarget, WCHAR **ppwzLocation) = 0;
    virtual HRESULT WINAPI SetStringReference(DWORD grfHLSETF, const WCHAR *pwzTarget, const WCHAR *pwzLocation) = 0;
    virtual HRESULT WINAPI GetStringReference(DWORD dwWhichRef, WCHAR **ppwzTarget, WCHAR **ppwzLocation) = 0;
    virtual HRESULT WINAPI SetFriendlyName(const WCHAR *pwzFriendlyName) = 0;
    virtual HRESULT WINAPI GetFriendlyName(DWORD grfHLFNAMEF, WCHAR **ppwzFriendlyName) = 0;
    virtual HRESULT WINAPI SetTargetFrameName(const WCHAR *pwzTargetFrameName) = 0;
    virtual HRESULT WINAPI GetTargetFrameName(WCHAR **ppwzTargetFrameName) = 0;
    virtual HRESULT WINAPI GetMiscStatus(DWORD *pdwStatus) = 0;
    virtual HRESULT WINAPI Navigate(DWORD grfHLNF, ttcom::IBindCtx *pibc, IBindStatusCallback_hl *pibsc, IHlinkBrowseContext_hl *pihlbc) = 0;
    virtual HRESULT WINAPI SetAdditionalParams(const WCHAR *pwzAdditionalParams) = 0;
    virtual HRESULT WINAPI GetAdditionalParams(WCHAR **ppwzAdditionalParams) = 0;
};

struct IExtensionServices_hl : tt::IUnknown {
    virtual HRESULT WINAPI SetAdditionalHeaders(const WCHAR *pwzAdditionalHeaders) = 0;
    virtual HRESULT WINAPI SetAuthenticateData(HWND phwnd, const WCHAR *pwzUsername, const WCHAR *pwzPassword) = 0;
};

struct IAuthenticate_hl : tt::IUnknown {
    virtual HRESULT WINAPI Authenticate(HWND *phwnd, WCHAR **pszUsername, WCHAR **pszPassword) = 0;
};

struct IHttpNegotiate_hl : tt::IUnknown {
    virtual HRESULT WINAPI BeginningTransaction(const WCHAR *szURL, const WCHAR *szHeaders, DWORD dwReserved, WCHAR **pszAdditionalHeaders) = 0;
    virtual HRESULT WINAPI OnResponse(DWORD dwResponseCode, const WCHAR *szResponseHeaders, const WCHAR *szRequestHeaders, WCHAR **pszAdditionalRequestHeaders) = 0;
};

struct IClassFactory_hl : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *pUnkOuter, const GUID &riid, void **ppvObject) = 0;
    virtual HRESULT WINAPI LockServer(BOOL fLock) = 0;
};

namespace {

/* ================================================================== GUIDs & Constants */

TT_GUID(IID_IMoniker_hl,            0x0000000F, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersist_hl,            0x0000010C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistStream_hl,      0x00000109, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IClassFactory_hl,       0x00000001, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IHlinkSite_hl,          0x79EAC9C2, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IHlink_hl,              0x79EAC9C3, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IHlinkTarget_hl,        0x79EAC9C4, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IHlinkFrame_hl,         0x79EAC9C5, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IEnumHLITEM_hl,         0x79EAC9C6, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IHlinkBrowseContext_hl, 0x79EAC9C7, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IExtensionServices_hl,  0x79EAC9CB, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IAuthenticate_hl,       0x79EAC9D0, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IHttpNegotiate_hl,      0x79EAC9D2, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(CLSID_StdHlink_,            0x79EAC9D0, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(CLSID_StdHlinkBrowseCtx_,   0x79EAC9D1, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);

constexpr HRESULT E_INVALIDARG_          = (HRESULT)0x80070057;
constexpr HRESULT E_OUTOFMEMORY_         = (HRESULT)0x8007000E;
constexpr HRESULT E_FAIL_                = (HRESULT)0x80004005;
constexpr HRESULT CO_E_ALREADYINIT_      = (HRESULT)0x800401F1;
constexpr HRESULT CLASS_E_NOAGG_         = (HRESULT)0x80040110;
constexpr HRESULT CLASS_E_CLASSNOTAVAIL_ = (HRESULT)0x80040111;
inline bool SUCCEEDED(HRESULT hr) { return hr >= 0; }
inline bool FAILED(HRESULT hr) { return hr < 0; }

constexpr DWORD HLINKSETF_TARGET_   = 0x1;
constexpr DWORD HLINKSETF_LOCATION_ = 0x2;

constexpr DWORD HLINKGETREF_DEFAULT_  = 0;
constexpr DWORD HLINKGETREF_ABSOLUTE_ = 1;
constexpr DWORD HLINKGETREF_RELATIVE_ = 2;

constexpr DWORD HLINKWHICHMK_BASE_ = 2;
constexpr DWORD HLINKMISC_RELATIVE_ = 0x1;

constexpr DWORD HLTRANSLATEF_DONTAPPLYDEFAULTPREFIX_ = 0x1;

constexpr ULONG HLID_INVALID_     = 0;
constexpr ULONG HLID_PREVIOUS_    = 0xFFFFFFFFu;
constexpr ULONG HLID_NEXT_        = 0xFFFFFFFEu;
constexpr ULONG HLID_CURRENT_     = 0xFFFFFFFDu;
constexpr ULONG HLID_STACKBOTTOM_ = 0xFFFFFFFCu;
constexpr ULONG HLID_STACKTOP_    = 0xFFFFFFFBu;

constexpr DWORD HLQF_ISVALID_   = 0x1;
constexpr DWORD HLQF_ISCURRENT_ = 0x2;

constexpr ULONG HLSR_HOME_          = 0;
constexpr ULONG HLSR_SEARCHPAGE_    = 1;
constexpr ULONG HLSR_HISTORYFOLDER_ = 2;

#define HL_API(dll, name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "" dll, "" name); })

template <class T>
tt::ComBox<T> make_com_ref_hl(T *p, bool addref = true)
{
    if (!p) return {};
    return addref ? tt::ComBox<T>::retain(p) : tt::ComBox<T>::adopt(p);
}

bool read_guest_wstr_hl(const WCHAR *p, std::u16string &out) { return tt_peek_guest_wstr(p, out); }

WCHAR *co_dup_u16(const std::u16string &s)
{
    size_t bytes = 0;
    if (!tt::checked_mul(s.size() + 1, sizeof(WCHAR), &bytes)) return nullptr;
    WCHAR *p = (WCHAR *)tt_CoTaskMemAlloc(bytes);
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
    p[s.size()] = 0;
    return p;
}

void co_free_hl(void *p) { if (p) tt_CoTaskMemFree(p); }

HRESULT publish_co_u16(WCHAR **out, const std::u16string &s)
{
    WCHAR *dup = co_dup_u16(s);
    if (!dup) return E_OUTOFMEMORY_;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), dup)) {
        co_free_hl(dup);
        return E_POINTER;
    }
    return S_OK;
}

bool is_ascii_alpha_hl(char16_t c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }

bool has_url_scheme_hl(const std::u16string &s)
{
    if (s.size() < 3 || !is_ascii_alpha_hl(s[0])) return false;
    for (size_t i = 1; i < s.size(); i++) {
        char16_t c = s[i];
        if (c == ':') return i >= 2;
        if (!is_ascii_alpha_hl(c) && !(c >= '0' && c <= '9') && c != '+' && c != '-' && c != '.')
            return false;
    }
    return false;
}

bool is_dos_path_hl(const std::u16string &s)
{
    if (s.size() >= 2 && is_ascii_alpha_hl(s[0]) && s[1] == ':') return true;
    if (s.size() >= 2 && s[0] == '\\' && s[1] == '\\') return true;
    return false;
}

HRESULT create_moniker_from_string_hl(const std::u16string &target, ttcom::IMoniker **ppmk)
{
    *ppmk = nullptr;
    if (target.empty()) return S_OK;
    if (has_url_scheme_hl(target)) {
        auto cum = HL_API("urlmon", "CreateURLMonikerEx", HRESULT (WINAPI *)(ttcom::IMoniker *, const WCHAR *, ttcom::IMoniker **, DWORD));
        if (cum && SUCCEEDED(cum(nullptr, (const WCHAR *)target.c_str(), ppmk, 0)) && *ppmk)
            return S_OK;
    }
    auto cfm = HL_API("ole32", "CreateFileMoniker", HRESULT (WINAPI *)(const WCHAR *, ttcom::IMoniker **));
    if (cfm) return cfm((const WCHAR *)target.c_str(), ppmk);
    auto cum = HL_API("urlmon", "CreateURLMonikerEx", HRESULT (WINAPI *)(ttcom::IMoniker *, const WCHAR *, ttcom::IMoniker **, DWORD));
    if (cum) return cum(nullptr, (const WCHAR *)target.c_str(), ppmk, 0);
    return E_FAIL_;
}

template <class T>
void hold_com_hl(tt::CallRefs &refs, T *p)
{
    if (p) refs.hold(p, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); });
}

template <class T>
void hold_node_hl(tt::CallRefs &refs, tt::ComBoxNode<T> *n)
{
    if (n) refs.hold(n, [](void *q) { static_cast<tt::ComBoxNode<T> *>(q)->release(); });
}

std::u16string *hold_u16_hl(tt::CallRefs &refs)
{
    auto *s = new (std::nothrow) std::u16string();
    if (s) refs.hold(s, [](void *p) { delete static_cast<std::u16string *>(p); });
    return s;
}

static bool probe_moniker_absolute(ttcom::IMoniker *mk, bool reduce_and_enum)
{
    if (!mk) return false;
    tt::CallRefs refs;
    auto cbc = HL_API("ole32", "CreateBindCtx", HRESULT (WINAPI *)(DWORD, ttcom::IBindCtx **));
    ttcom::IBindCtx *bc = nullptr;
    if (cbc && SUCCEEDED(cbc(0, &bc)) && bc) hold_com_hl(refs, bc);
    if (reduce_and_enum) {
        if (bc && tt_probe_com_slots(mk, {10})) {
            ttcom::IMoniker *reduced = nullptr;
            HRESULT rhr;
            { tt::AppCall app; rhr = mk->Reduce(bc, 0x3FFFF /* MKRREDUCE_ALL */, nullptr, &reduced); }
            if (SUCCEEDED(rhr) && reduced) tt::com_release_safe(reduced);
        }
        if (tt_probe_com_slots(mk, {12})) {
            ttcom::IEnumMoniker *em = nullptr;
            HRESULT ehr;
            { tt::AppCall app; ehr = mk->Enum(TRUE, &em); }
            if (SUCCEEDED(ehr) && em) tt::com_release_safe(em);
        }
    }
    if (!tt_probe_com_slots(mk, {22})) return false;
    DWORD mksys = 0;
    HRESULT shr;
    { tt::AppCall app; shr = mk->IsSystemMoniker(&mksys); }
    bool abs = false;
    if (shr == S_OK && (mksys == 6 /* MKSYS_URLMONIKER */ || mksys == 2 /* MKSYS_FILEMONIKER */) &&
        tt_probe_com_slots(mk, {20})) {
        WCHAR *dn = nullptr;
        HRESULT dhr;
        { tt::AppCall app; dhr = mk->GetDisplayName(bc, nullptr, &dn); }
        if (SUCCEEDED(dhr) && dn) refs.hold(dn, co_free_hl);
        if (bc) refs.undo(bc);
        if (SUCCEEDED(dhr) && dn) {
            std::u16string out;
            read_guest_wstr_hl(dn, out);
            refs.undo(dn);
            abs = has_url_scheme_hl(out) || is_dos_path_hl(out);
        }
    }
    return abs;
}

TT_GUID(IID_IHlinkHistory_hl, 0x79EAC9C8, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);

using tt::StackGuid;
template <class Fn>
static inline HRESULT with_sg(const GUID &src, Fn &&fn)
{
    StackGuid sg(src);
    if (!sg) return E_OUTOFMEMORY;
    return fn(static_cast<const GUID &>(sg));
}

static HRESULT navigate_hlink_target(tt::IUnknown *obj, IHlinkBrowseContext_hl *bc, DWORD grf,
                                     const WCHAR *loc, bool init_bc)
{
    if (!tt_probe_com_slots(obj, {})) return S_OK;
    tt::CallRefs refs;
    IHlinkTarget_hl *tgt = nullptr;
    HRESULT qhr = with_sg(IID_IHlinkTarget_hl, [&](const GUID &g) { tt::AppCall app; return obj->QueryInterface(g, (void **)&tgt); });
    if (FAILED(qhr) || !tgt) return S_OK;
    hold_com_hl(refs, tgt);
    if (init_bc && bc) {
        IHlinkBrowseContext_hl *cur = nullptr;
        HRESULT ghr = E_NOTIMPL;
        if (tt_probe_com_slots(tgt, {4})) { tt::AppCall app; ghr = tgt->GetBrowseContext(&cur); }
        if (SUCCEEDED(ghr) && cur) tt::com_release_safe(cur);
        else if (tt_probe_com_slots(tgt, {3})) { tt::AppCall app; tgt->SetBrowseContext(bc); }
        if (tt_probe_com_slots(bc, {})) {
            tt::IUnknown *hist = nullptr;
            HRESULT hhr = with_sg(IID_IHlinkHistory_hl, [&](const GUID &g) { tt::AppCall app; return bc->QueryInterface(g, (void **)&hist); });
            if (SUCCEEDED(hhr) && hist) tt::com_release_safe(hist);
        }
    }
    if (!tt_probe_com_slots(tgt, {5})) return E_INVALIDARG_;
    HRESULT hr;
    { tt::AppCall app; hr = tgt->Navigate(grf, loc); }
    if (SUCCEEDED(hr) && tt_probe_com_slots(tgt, {7})) {
        WCHAR *fn_out = nullptr;
        HRESULT fhr;
        { tt::AppCall app; fhr = tgt->GetFriendlyName(loc, &fn_out); }
        if (SUCCEEDED(fhr) && fn_out) co_free_hl(fn_out);
    }
    return hr;
}

std::u16string moniker_display_name(ttcom::IMoniker *mk)
{
    if (!mk || !tt_probe_com_slots(mk, {20})) return {};
    tt::CallRefs refs;
    auto cbc = HL_API("ole32", "CreateBindCtx", HRESULT (WINAPI *)(DWORD, ttcom::IBindCtx **));
    ttcom::IBindCtx *bc = nullptr;
    if (cbc && SUCCEEDED(cbc(0, &bc)) && bc) hold_com_hl(refs, bc);
    WCHAR *dn = nullptr;
    HRESULT dhr;
    { tt::AppCall app; dhr = mk->GetDisplayName(bc, nullptr, &dn); }
    if (SUCCEEDED(dhr) && dn) refs.hold(dn, co_free_hl);
    if (bc) refs.undo(bc);
    std::u16string out;
    if (SUCCEEDED(dhr) && dn) {
        read_guest_wstr_hl(dn, out);
        refs.undo(dn);
    }
    return out;
}

static LONG g_hlink_locks = 0;

/* ================================================================== StdHlink */

class StdHlink;

class StdHlinkPersist final : public tt::Com<StdHlinkPersist, IPersistStream_hl> {
    StdHlink *owner_;
public:
    explicit StdHlinkPersist(StdHlink *owner);
    ~StdHlinkPersist();
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI GetClassID(GUID *pClassID) override;
    HRESULT WINAPI IsDirty() override;
    HRESULT WINAPI Load(IStream_hl *pStm) override;
    HRESULT WINAPI Save(IStream_hl *pStm, BOOL fClearDirty) override;
    HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) override;
};

class StdHlink;

TT_GUID(IID_IBindStatusCallback_hl, 0x79EAC9C1, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);

class HlinkAsyncBSC final : public tt::Com<HlinkAsyncBSC, IBindStatusCallback_hl> {
    LONG own_refs_ = 1;
    pthread_mutex_t cb_lock_ = PTHREAD_MUTEX_INITIALIZER;
    StdHlink *hlink_ = nullptr;
    tt::ComBoxNode<IHlinkBrowseContext_hl> *bc_ctx_ = nullptr;
    tt::ComBoxNode<IBindStatusCallback_hl> *inner_ = nullptr;
    tt::ComBoxNode<IHlinkSite_hl> *site_ = nullptr;
    DWORD site_data_ = 0;
    DWORD grf_ = 0;
    std::u16string loc_;
    bool has_loc_ = false;
    bool active_ = false;
    uint32_t nav_seq_ = 0;       /* the StdHlink navigation this callback belongs to */
    bool start_handled_ = false;
    bool obj_handled_ = false;   /* OnObjectAvailable navigated: StdHlink::Navigate must not again (H1) */
    bool stop_handled_ = false;  /* OnStopBinding reported OnNavigationComplete */

    tt::ComBoxNode<IBindStatusCallback_hl> *snap_inner(tt::CallRefs &refs)
    {
        pthread_mutex_lock(&cb_lock_);
        tt::ComBoxNode<IBindStatusCallback_hl> *p = inner_;
        if (p) p->pin();
        pthread_mutex_unlock(&cb_lock_);
        hold_node_hl(refs, p);
        return p;
    }

public:
    HlinkAsyncBSC(StdHlink *hl, tt::ComBoxNode<IHlinkBrowseContext_hl> *bc,
                  tt::ComBoxNode<IBindStatusCallback_hl> *inner,
                  tt::ComBoxNode<IHlinkSite_hl> *site, DWORD site_data,
                  DWORD grf, std::u16string loc, bool has_loc, uint32_t nav_seq);
    ~HlinkAsyncBSC();
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    void detach(bool *start_handled = nullptr, bool *obj_handled = nullptr, bool *stop_handled = nullptr);

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG_;
        if (g == IID_IUnknown || g == IID_IBindStatusCallback_hl)
            return tt::com_publish(out, static_cast<IBindStatusCallback_hl *>(this), this);
        return E_NOINTERFACE;
    }
    HRESULT WINAPI OnStartBinding(DWORD dwReserved, tt::IUnknown *pib) override
    {
        tt::CallRefs refs;
        pthread_mutex_lock(&cb_lock_);
        start_handled_ = true;
        tt::ComBoxNode<IBindStatusCallback_hl> *in = inner_;
        if (in) in->pin();
        pthread_mutex_unlock(&cb_lock_);
        hold_node_hl(refs, in);
        if (!in || !tt_probe_com_slots(in->ptr, {3})) return S_OK;
        tt::AppCall app;
        return in->ptr->OnStartBinding(dwReserved, pib);
    }
    HRESULT WINAPI GetPriority(LONG *pnPriority) override
    {
        tt::CallRefs refs;
        auto *in = snap_inner(refs);
        if (!in || !tt_probe_com_slots(in->ptr, {4})) return E_NOTIMPL;
        tt::AppCall app;
        return in->ptr->GetPriority(pnPriority);
    }
    HRESULT WINAPI OnLowResource(DWORD reserved) override
    {
        tt::CallRefs refs;
        auto *in = snap_inner(refs);
        if (!in || !tt_probe_com_slots(in->ptr, {5})) return S_OK;
        tt::AppCall app;
        return in->ptr->OnLowResource(reserved);
    }
    HRESULT WINAPI OnProgress(ULONG p, ULONG pm, ULONG st, const WCHAR *txt) override
    {
        tt::CallRefs refs;
        auto *in = snap_inner(refs);
        if (!in || !tt_probe_com_slots(in->ptr, {6})) return S_OK;
        tt::AppCall app;
        return in->ptr->OnProgress(p, pm, st, txt);
    }
    HRESULT WINAPI OnStopBinding(HRESULT hresult, const WCHAR *szError) override;
    HRESULT WINAPI GetBindInfo(DWORD *grfBINDF, void *pbindinfo) override
    {
        tt::CallRefs refs;
        auto *in = snap_inner(refs);
        if (!in || !tt_probe_com_slots(in->ptr, {8})) return S_OK;
        tt::AppCall app;
        return in->ptr->GetBindInfo(grfBINDF, pbindinfo);
    }
    HRESULT WINAPI OnDataAvailable(DWORD grfBSCF, DWORD dwSize, FORMATETC_hl *pfe, STGMEDIUM_hl *pmed) override
    {
        tt::CallRefs refs;
        auto *in = snap_inner(refs);
        if (!in || !tt_probe_com_slots(in->ptr, {9})) return S_OK;
        tt::AppCall app;
        return in->ptr->OnDataAvailable(grfBSCF, dwSize, pfe, pmed);
    }
    HRESULT WINAPI OnObjectAvailable(const GUID &riid, tt::IUnknown *punk) override
    {
        tt::CallRefs refs;
        std::u16string *loc = hold_u16_hl(refs);
        if (!loc) return E_OUTOFMEMORY_;
        tt::ComBoxNode<IBindStatusCallback_hl> *in = nullptr;
        tt::ComBoxNode<IHlinkBrowseContext_hl> *bc = nullptr;
        DWORD grf = 0;
        bool hl = false, nav = false;
        {
            pthread_mutex_lock(&cb_lock_);
            in = inner_; if (in) in->pin();
            bc = bc_ctx_; if (bc) bc->pin();
            grf = grf_;
            nav = punk && active_;
            hl = has_loc_;
            if (nav && hl && tt::try_str_reset_resize(*loc, loc_.size())) {
                if (!loc_.empty()) memcpy(&(*loc)[0], loc_.data(), loc_.size() * sizeof(char16_t));
            } else if (nav && hl) {
                hl = false;
            }
            if (nav) obj_handled_ = true;
            pthread_mutex_unlock(&cb_lock_);
        }
        hold_node_hl(refs, in);
        hold_node_hl(refs, bc);
        if (in && tt_probe_com_slots(in->ptr, {10})) {
            tt::AppCall app;
            in->ptr->OnObjectAvailable(riid, punk);
        }
        if (nav) {
            navigate_hlink_target(punk, bc ? bc->ptr : nullptr, grf, hl ? (const WCHAR *)loc->c_str() : nullptr, true);
        }
        return S_OK;
    }
};

struct NavSeqState { StdHlink *hl; uint32_t seq; NavSeqState *next_retired = nullptr; };
static NavSeqState *retired_nav_states = nullptr;
static void drain_retired_nav_states(void);
TT_RETIRE_DRAIN_HOOK(g_hlink_nav_drain_hook, drain_retired_nav_states)
static void repush_retired_nav_states(void *p)
{
    auto *list = static_cast<NavSeqState *>(p);
    if (!list) return;
    NavSeqState *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    NavSeqState *h = __atomic_load_n(&retired_nav_states, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&retired_nav_states, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_hlink_nav_drain_hook);
}
static void drain_retired_nav_states(void)
{
    if (__builtin_expect(!__atomic_load_n(&retired_nav_states, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_hlink_nav_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_nav_states, /*at_end=*/true);
    NavSeqState *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&retired_nav_states, (NavSeqState *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        NavSeqState *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            cur->next_retired = nullptr;
            repush.held(list);
        }
        delete cur;
    }
    repush.end();
}

class StdHlink final : public tt::Com<StdHlink, IHlink_hl> {
    friend class StdHlinkPersist;
    friend class HlinkAsyncBSC;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    tt::ComBoxNode<IHlinkSite_hl> *site_ = nullptr;
    DWORD site_data_ = 0;
    tt::ComBoxNode<ttcom::IMoniker> *moniker_ = nullptr;
    std::u16string location_;
    bool has_location_ = false;
    std::u16string friendly_;
    bool has_friendly_ = false;
    std::u16string frame_;
    bool has_frame_ = false;
    bool absolute_ = false;
    bool async_nav_ = false;
    uint32_t nav_seq_ = 0;   /* which navigation holds async_nav_: each clears only its own claim (M2) */

    void clear_async_nav(uint32_t seq)
    {
        pthread_mutex_lock(&lock_);
        if (nav_seq_ == seq) async_nav_ = false;
        pthread_mutex_unlock(&lock_);
    }
    void clear_async_nav_plain(uint32_t seq)
    {
        tt::PlainLock l(lock_);
        if (nav_seq_ == seq) async_nav_ = false;
    }

    HRESULT resolve_absolute_moniker(tt::CallRefs &caller_refs, ttcom::IMoniker **out)
    {
        *out = nullptr;
        tt::CallRefs refs;
        tt::ComBoxNode<ttcom::IMoniker> *mk = nullptr;
        tt::ComBoxNode<IHlinkSite_hl> *site = nullptr;
        DWORD sd = 0;
        bool is_abs = false;
        {
            tt::SysvScopedLock lk(lock_);
            mk = moniker_;
            if (mk) mk->pin();
            site = site_;
            if (site) site->pin();
            sd = site_data_;
            is_abs = absolute_;
        }
        hold_node_hl(refs, mk);
        hold_node_hl(refs, site);

        auto deliver = [&](ttcom::IMoniker *res) {
            if (res) {
                hold_com_hl(caller_refs, res);
                *out = res;
            }
            return S_OK;
        };

        if (!mk) {
            if (!site || !tt_probe_com_slots(site->ptr, {4})) return S_OK;
            ttcom::IMoniker *base = nullptr;
            HRESULT hr;
            { tt::AppCall app; hr = site->ptr->GetMoniker(sd, 1 /* OLEGETMONIKER_ONLYIFTHERE */, HLINKWHICHMK_BASE_, &base); }
            return deliver((SUCCEEDED(hr) && base) ? base : nullptr);
        }
        if (is_abs || !site) {
            return deliver(tt::com_addref_safe(mk->ptr) ? mk->ptr : nullptr);
        }
        if (tt_probe_com_slots(site->ptr, {4})) {
            ttcom::IMoniker *base = nullptr;
            HRESULT hr;
            { tt::AppCall app; hr = site->ptr->GetMoniker(sd, 1 /* OLEGETMONIKER_ONLYIFTHERE */, HLINKWHICHMK_BASE_, &base); }
            if (SUCCEEDED(hr) && base) {
                hold_com_hl(refs, base);
                if (tt_probe_com_slots(base, {11})) {
                    ttcom::IMoniker *comp = nullptr;
                    HRESULT chr;
                    { tt::AppCall app; chr = base->ComposeWith(mk->ptr, FALSE, &comp); }
                    if (FAILED(chr)) return chr;
                    if (comp) return deliver(comp);
                }
            }
        }
        return deliver(tt::com_addref_safe(mk->ptr) ? mk->ptr : nullptr);
    }

public:
    StdHlink() { __atomic_add_fetch(&g_hlink_locks, 1, __ATOMIC_RELAXED); }
    ~StdHlink()
    {
        if (site_) { site_->release(); site_ = nullptr; }
        if (moniker_) { moniker_->release(); moniker_ = nullptr; }
        pthread_mutex_destroy(&lock_);
        __atomic_sub_fetch(&g_hlink_locks, 1, __ATOMIC_RELAXED);
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IHlink_hl)
            return tt::com_publish(out, static_cast<IHlink_hl *>(this), this);
        if (g == IID_IPersist_hl || g == IID_IPersistStream_hl) {
            StdHlinkPersist *p = new (std::nothrow) StdHlinkPersist(this);
            return tt::com_publish_owned(out, static_cast<IPersistStream_hl *>(p), p);
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI SetHlinkSite(IHlinkSite_hl *pihlSite, DWORD dwSiteData) override
    {
        tt::CallRefs refs;
        AddRef();
        refs.hold(this, [](void *p) { static_cast<StdHlink *>(p)->Release(); });
        tt::ComBoxNode<IHlinkSite_hl> *next = pihlSite ? tt::ComBoxNode<IHlinkSite_hl>::retain(pihlSite) : nullptr;
        pthread_mutex_lock(&lock_);
        tt::ComBoxNode<IHlinkSite_hl> *old = site_;
        site_ = next;
        site_data_ = dwSiteData;
        pthread_mutex_unlock(&lock_);
        if (old) old->release();
        return S_OK;
    }

    HRESULT WINAPI GetHlinkSite(IHlinkSite_hl **ppihlSite, DWORD *pdwSiteData) override
    {
        if (!ppihlSite || !tt_mem_writable(ppihlSite, sizeof(IHlinkSite_hl *)) ||
            !pdwSiteData || !tt_mem_writable(pdwSiteData, sizeof(DWORD)))
            return E_INVALIDARG_;
        if (!zero_out(ppihlSite)) return E_POINTER;
        tt::CallRefs refs;
        pthread_mutex_lock(&lock_);
        tt::ComBoxNode<IHlinkSite_hl> *s = site_;
        if (s) s->pin();
        DWORD d = site_data_;
        pthread_mutex_unlock(&lock_);
        hold_node_hl(refs, s);
        if (s) {
            if (tt::com_addref_safe(s->ptr)) {
                IHlinkSite_hl *sp = s->ptr;
                if (!tt::com_poke_u32_ms(pdwSiteData, d) ||
                    !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppihlSite), sp)) {
                    tt::com_release_safe(sp);
                    return E_POINTER;
                }
            }
        }
        return S_OK;
    }

    HRESULT WINAPI SetMonikerReference(DWORD grfHLSETF, ttcom::IMoniker *pimkTarget, const WCHAR *pwzLocation) override
    {
        if (!(grfHLSETF & (HLINKSETF_TARGET_ | HLINKSETF_LOCATION_))) return E_INVALIDARG_;
        tt::CallRefs refs;
        std::u16string *loc = nullptr;
        bool has_loc = false;
        if (grfHLSETF & HLINKSETF_LOCATION_) {
            if (pwzLocation) {
                loc = hold_u16_hl(refs);
                if (!loc) return E_OUTOFMEMORY_;
                if (!read_guest_wstr_hl(pwzLocation, *loc)) return E_INVALIDARG_;
                has_loc = !loc->empty();
            }
        }
        AddRef();
        refs.hold(this, [](void *p) { static_cast<StdHlink *>(p)->Release(); });
        tt::ComBoxNode<ttcom::IMoniker> *next_mk = nullptr;
        bool abs = false;
        if ((grfHLSETF & HLINKSETF_TARGET_) && pimkTarget) {
            next_mk = tt::ComBoxNode<ttcom::IMoniker>::retain(pimkTarget);
            hold_node_hl(refs, next_mk);
            if (next_mk) abs = probe_moniker_absolute(next_mk->ptr, true);
        }
        tt::ComBoxNode<ttcom::IMoniker> *old = nullptr;
        pthread_mutex_lock(&lock_);
        if (grfHLSETF & HLINKSETF_TARGET_) {
            old = moniker_;
            moniker_ = next_mk;
            if (next_mk) refs.give(next_mk);
            absolute_ = abs;
        }
        if (grfHLSETF & HLINKSETF_LOCATION_) {
            if (loc) location_ = std::move(*loc);
            else location_.clear();
            has_location_ = has_loc;
        }
        pthread_mutex_unlock(&lock_);
        if (old) old->release();
        return S_OK;
    }

    HRESULT WINAPI GetMonikerReference(DWORD dwWhichRef, ttcom::IMoniker **ppimkTarget, WCHAR **ppwzLocation) override
    {
        if (dwWhichRef > HLINKGETREF_RELATIVE_) return E_INVALIDARG_;
        if ((ppimkTarget && !tt_mem_writable(ppimkTarget, sizeof(*ppimkTarget))) ||
            (ppwzLocation && !tt_mem_writable(ppwzLocation, sizeof(*ppwzLocation))))
            return E_POINTER;
        if (ppimkTarget && !zero_out(ppimkTarget)) return E_POINTER;
        if (ppwzLocation && !zero_out(ppwzLocation)) return E_POINTER;

        tt::CallRefs refs;
        AddRef();
        refs.hold(this, [](void *p) { static_cast<StdHlink *>(p)->Release(); });
        ttcom::IMoniker *mk_out = nullptr;
        if (ppimkTarget) {
            if (dwWhichRef == HLINKGETREF_ABSOLUTE_) {
                HRESULT rhr = resolve_absolute_moniker(refs, &mk_out);
                if (FAILED(rhr)) return rhr;
            } else {
                tt::ComBoxNode<ttcom::IMoniker> *mk = nullptr;
                {
                    tt::SysvScopedLock lk(lock_);
                    mk = moniker_;
                    if (mk) mk->pin();
                }
                hold_node_hl(refs, mk);
                if (mk && tt::com_addref_safe(mk->ptr)) {
                    mk_out = mk->ptr;
                    hold_com_hl(refs, mk_out);
                }
            }
        }
        WCHAR *loc_out = nullptr;
        if (ppwzLocation) {
            bool hl = false;
            std::u16string loc;
            {
                tt::SysvScopedLock lk(lock_);
                hl = has_location_;
                if (hl) {
                    if (!tt::try_str_reserve(loc, location_.size())) return E_OUTOFMEMORY_;
                    loc = location_;
                }
            }
            if (hl) {
                loc_out = co_dup_u16(loc);
                if (!loc_out) return E_OUTOFMEMORY_;
                refs.hold(loc_out, co_free_hl);
            }
        }
        if (ppimkTarget && mk_out && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppimkTarget), mk_out)) return E_POINTER;
        if (ppwzLocation && loc_out && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppwzLocation), loc_out)) {
            if (ppimkTarget && mk_out) (void)tt::com_clear(ppimkTarget);
            return E_POINTER;
        }
        if (mk_out) refs.give(mk_out);
        if (loc_out) refs.give(loc_out);
        return S_OK;
    }

    HRESULT WINAPI SetStringReference(DWORD grfHLSETF, const WCHAR *pwzTarget, const WCHAR *pwzLocation) override
    {
        if (!(grfHLSETF & (HLINKSETF_TARGET_ | HLINKSETF_LOCATION_))) return E_INVALIDARG_;
        tt::ComBoxNode<ttcom::IMoniker> *next_mk = nullptr;
        bool abs = false;
        if (grfHLSETF & HLINKSETF_TARGET_) {
            if (pwzTarget) {
                std::u16string tgt;
                if (!read_guest_wstr_hl(pwzTarget, tgt)) return E_INVALIDARG_;
                if (!tgt.empty()) {
                    ttcom::IMoniker *raw = nullptr;
                    HRESULT hr = create_moniker_from_string_hl(tgt, &raw);
                    if (FAILED(hr)) return hr;
                    next_mk = tt::ComBoxNode<ttcom::IMoniker>::adopt(raw);
                    abs = has_url_scheme_hl(tgt) || is_dos_path_hl(tgt);
                }
            }
        }
        std::u16string loc;
        bool has_loc = false;
        if (grfHLSETF & HLINKSETF_LOCATION_) {
            if (pwzLocation) {
                if (!read_guest_wstr_hl(pwzLocation, loc)) {
                    if (next_mk) next_mk->release();
                    return E_INVALIDARG_;
                }
                has_loc = !loc.empty();
            }
        }
        tt::ComBoxNode<ttcom::IMoniker> *old = nullptr;
        pthread_mutex_lock(&lock_);
        if (grfHLSETF & HLINKSETF_TARGET_) {
            old = moniker_;
            moniker_ = next_mk;
            absolute_ = abs;
        }
        if (grfHLSETF & HLINKSETF_LOCATION_) {
            location_ = std::move(loc);
            has_location_ = has_loc;
        }
        pthread_mutex_unlock(&lock_);
        if (old) old->release();
        return S_OK;
    }

    HRESULT WINAPI GetStringReference(DWORD dwWhichRef, WCHAR **ppwzTarget, WCHAR **ppwzLocation) override
    {
        if ((ppwzTarget && !tt_mem_writable(ppwzTarget, sizeof(*ppwzTarget))) ||
            (ppwzLocation && !tt_mem_writable(ppwzLocation, sizeof(*ppwzLocation))))
            return E_POINTER;
        if (ppwzTarget && !zero_out(ppwzTarget)) return E_POINTER;
        if (ppwzLocation && !zero_out(ppwzLocation)) return E_POINTER;
        if (dwWhichRef > HLINKGETREF_RELATIVE_ && dwWhichRef != (DWORD)-1) return E_INVALIDARG_;
        if (dwWhichRef == (DWORD)-1) {
            pthread_mutex_lock(&lock_);
            bool is_abs = absolute_;
            bool has_mk = (moniker_ != nullptr);
            pthread_mutex_unlock(&lock_);
            if (ppwzTarget && (!has_mk || !is_abs)) return E_FAIL_;
            dwWhichRef = HLINKGETREF_DEFAULT_;
        }

        tt::CallRefs refs;
        ttcom::IMoniker *mk = nullptr;
        WCHAR *loc = nullptr;
        HRESULT hr = GetMonikerReference(dwWhichRef, ppwzTarget ? &mk : nullptr, ppwzLocation ? &loc : nullptr);
        if (FAILED(hr)) return hr;
        hold_com_hl(refs, mk);
        if (loc) refs.hold(loc, co_free_hl);

        WCHAR *tgt = nullptr;
        if (ppwzTarget && mk) {
            if (tt_probe_com_slots(mk, {12})) {
                ttcom::IEnumMoniker *em = nullptr;
                HRESULT ehr;
                { tt::AppCall app; ehr = mk->Enum(TRUE, &em); }
                if (SUCCEEDED(ehr) && em) tt::com_release_safe(em);
            }
            std::u16string dn = moniker_display_name(mk);
            if (!dn.empty()) {
                tgt = co_dup_u16(dn);
                if (!tgt) return E_OUTOFMEMORY_;
                refs.hold(tgt, co_free_hl);
            }
        }
        if (ppwzTarget && tgt && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppwzTarget), tgt)) return E_POINTER;
        if (ppwzLocation && loc && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppwzLocation), loc)) {
            if (ppwzTarget && tgt) (void)tt::com_clear(ppwzTarget);
            return E_POINTER;
        }
        if (tgt) refs.give(tgt);
        if (loc) refs.give(loc);
        return S_OK;
    }

    HRESULT WINAPI SetFriendlyName(const WCHAR *pwzFriendlyName) override
    {
        std::u16string fn;
        bool hf = false;
        if (pwzFriendlyName) {
            if (!read_guest_wstr_hl(pwzFriendlyName, fn)) return E_INVALIDARG_;
            hf = true;
        }
        pthread_mutex_lock(&lock_);
        friendly_ = std::move(fn);
        has_friendly_ = hf;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI GetFriendlyName(DWORD grfHLFNAMEF, WCHAR **ppwzFriendlyName) override
    {
        (void)grfHLFNAMEF;
        if (!ppwzFriendlyName || !zero_out(ppwzFriendlyName)) return E_INVALIDARG_;
        tt::CallRefs refs;
        std::u16string *loc = hold_u16_hl(refs);
        if (!loc) return E_OUTOFMEMORY_;
        bool hl = false;
        {
            pthread_mutex_lock(&lock_);
            bool hf = has_friendly_;
            std::u16string fn;
            if (hf) fn = friendly_;
            else {
                hl = has_location_;
                if (hl && tt::try_str_reset_resize(*loc, location_.size())) {
                    if (!location_.empty()) memcpy(&(*loc)[0], location_.data(), location_.size() * sizeof(char16_t));
                } else if (hl) {
                    pthread_mutex_unlock(&lock_);
                    return E_OUTOFMEMORY_;
                }
            }
            pthread_mutex_unlock(&lock_);
            if (hf) return publish_co_u16(ppwzFriendlyName, fn);
        }
        ttcom::IMoniker *mk = nullptr;
        GetMonikerReference(HLINKGETREF_DEFAULT_, &mk, nullptr);
        hold_com_hl(refs, mk);
        std::u16string *target = hold_u16_hl(refs);
        if (!target) return E_OUTOFMEMORY_;
        if (mk) *target = moniker_display_name(mk);
        if (mk) refs.undo(mk);
        std::u16string combined = std::move(*target);
        if (hl && !loc->empty()) {
            combined.push_back('#');
            combined.append(*loc);
        }
        if (!combined.empty()) return publish_co_u16(ppwzFriendlyName, combined);
        return S_OK;
    }

    HRESULT WINAPI SetTargetFrameName(const WCHAR *pwzTargetFrameName) override
    {
        std::u16string fr;
        bool hf = false;
        if (pwzTargetFrameName) {
            if (!read_guest_wstr_hl(pwzTargetFrameName, fr)) return E_INVALIDARG_;
            hf = true;
        }
        pthread_mutex_lock(&lock_);
        frame_ = std::move(fr);
        has_frame_ = hf;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI GetTargetFrameName(WCHAR **ppwzTargetFrameName) override
    {
        if (!ppwzTargetFrameName || !tt::com_clear(ppwzTargetFrameName)) return E_INVALIDARG_;
        pthread_mutex_lock(&lock_);
        bool hf = has_frame_;
        std::u16string fr = frame_;
        pthread_mutex_unlock(&lock_);
        if (!hf) return S_FALSE;
        return publish_co_u16(ppwzTargetFrameName, fr);
    }

    HRESULT WINAPI GetMiscStatus(DWORD *pdwStatus) override
    {
        if (!pdwStatus || !tt_mem_writable(pdwStatus, sizeof(DWORD))) return E_INVALIDARG_;
        pthread_mutex_lock(&lock_);
        DWORD st = (!absolute_ && moniker_) ? HLINKMISC_RELATIVE_ : 0;
        pthread_mutex_unlock(&lock_);
        return tt::com_poke_u32_ms(pdwStatus, st) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI Navigate(DWORD grfHLNF, ttcom::IBindCtx *pibc, IBindStatusCallback_hl *pibsc,
                            IHlinkBrowseContext_hl *pihlbc) override
    {
        tt_undo_left();
        tt::CallRefs refs;
        AddRef();
        refs.hold(this, [](void *p) { static_cast<StdHlink *>(p)->Release(); });
        std::u16string *loc = hold_u16_hl(refs);
        if (!loc) return E_OUTOFMEMORY_;
        pthread_mutex_lock(&lock_);
        if (async_nav_) {
            pthread_mutex_unlock(&lock_);
            return (HRESULT)0x8000FFFF; /* E_UNEXPECTED */
        }
        tt::ComBoxNode<IHlinkSite_hl> *site = site_;
        if (site) site->pin();
        DWORD sd = site_data_;
        bool hl = has_location_;
        if (hl && !tt::try_str_reset_resize(*loc, location_.size())) {
            pthread_mutex_unlock(&lock_);
            hold_node_hl(refs, site);
            return E_OUTOFMEMORY_;
        }
        if (hl && !location_.empty()) memcpy(&(*loc)[0], location_.data(), location_.size() * sizeof(char16_t));
        pthread_mutex_unlock(&lock_);
        hold_node_hl(refs, site);

        auto notify_site = [&](HRESULT nhr) {
            if (site && tt_probe_com_slots(site->ptr, {6})) {
                tt::AppCall app;
                site->ptr->OnNavigationComplete(sd, 0, nhr, nullptr);
            }
        };

        ttcom::IMoniker *mk = nullptr;
        HRESULT hr = resolve_absolute_moniker(refs, &mk);
        if (FAILED(hr)) {
            notify_site(hr);
            return hr;
        }

        if (mk) probe_moniker_absolute(mk, false);
        if (pibsc && tt_probe_com_slots(pibsc, {8})) {
            uint8_t *bi = (uint8_t *)calloc(1, 128);
            if (!bi) return E_OUTOFMEMORY_;
            ULONG bi_sz = TT_64 ? 128u : 84u;
            memcpy(bi, &bi_sz, sizeof bi_sz);
            refs.hold(bi, [](void *p) {
                if (!p) return;
                uint8_t local_bi[128];
                memcpy(local_bi, p, sizeof local_bi);
                free(p);
                if (tt_unwind_ending) return;
                auto rbi = HL_API("urlmon", "ReleaseBindInfo", void (WINAPI *)(void *));
                if (rbi) rbi(local_bi);
            });
            DWORD bf = 0;
            { tt::AppCall app; pibsc->GetBindInfo(&bf, bi); }
            refs.undo(bi);
        }

        if (mk && pihlbc && tt_probe_com_slots(pihlbc, {4})) {
            tt::IUnknown *reg_obj = nullptr;
            HRESULT ghr;
            { tt::AppCall app; ghr = pihlbc->GetObject(mk, TRUE, &reg_obj); }
            if (SUCCEEDED(ghr) && reg_obj) {
                hold_com_hl(refs, reg_obj);
                hr = navigate_hlink_target(reg_obj, pihlbc, grfHLNF, hl ? (const WCHAR *)loc->c_str() : nullptr, false);
                notify_site(hr);
                return hr;
            }
        }

        bool stop_done = false;
        if (mk) {
            /* Windows creates its own bind context with an internal IBindStatusCallback wrapper for BindToObject */
            ttcom::IBindCtx *bc = nullptr;
            bool own_bc = false;
            auto cbc = HL_API("ole32", "CreateBindCtx", HRESULT (WINAPI *)(DWORD, ttcom::IBindCtx **));
            if (cbc && SUCCEEDED(cbc(0, &bc)) && bc) {
                own_bc = true;
                hold_com_hl(refs, bc);
            } else {
                bc = pibc;
            }
            if (bc) {
                /* Retain guest COM refs before claiming async_nav_ or constructing HlinkAsyncBSC so
                 * guest SEH in AddRef() cannot leak an earlier node or the wrapper allocation. */
                tt::ComBoxNode<IHlinkBrowseContext_hl> *bc_node = pihlbc ? tt::ComBoxNode<IHlinkBrowseContext_hl>::retain(pihlbc) : nullptr;
                hold_node_hl(refs, bc_node);
                tt::ComBoxNode<IBindStatusCallback_hl> *in_node = pibsc ? tt::ComBoxNode<IBindStatusCallback_hl>::retain(pibsc) : nullptr;
                hold_node_hl(refs, in_node);

                drain_retired_nav_states();
                auto *nav_st = new (std::nothrow) NavSeqState{ this, 0 };
                if (!nav_st) return E_OUTOFMEMORY_;
                /* Register nav_undo before claiming async_nav_ under lock_ (no TerminateThread wedge window). */
                tt::UnwindUndo nav_undo((void *)nullptr, [](void *p) {
                    if (!p) return;
                    auto *s = static_cast<NavSeqState *>(p);
                    s->hl->clear_async_nav_plain(s->seq);
                    NavSeqState *h = __atomic_load_n(&retired_nav_states, __ATOMIC_RELAXED);
                    do { s->next_retired = h; }
                    while (!__atomic_compare_exchange_n(&retired_nav_states, &h, s, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
                    tt_retire_drain_mark(&g_hlink_nav_drain_hook);
                }, true);
                /* claimed here, under lock_, where it is checked (M2: a concurrent or reentrant Navigate passed the
                 * first check while this one was in guest code) */
                pthread_mutex_lock(&lock_);
                bool busy = async_nav_;
                uint32_t seq = busy ? 0 : ++nav_seq_;
                if (!busy) {
                    async_nav_ = true;
                    nav_st->seq = seq;
                    nav_undo.held(nav_st);
                }
                pthread_mutex_unlock(&lock_);
                if (busy) {
                    delete nav_st;
                    return (HRESULT)0x8000FFFF; /* E_UNEXPECTED */
                }
                HlinkAsyncBSC *wrapper = new (std::nothrow) HlinkAsyncBSC(this, bc_node, in_node, site, sd, grfHLNF, *loc, hl, seq);
                if (wrapper) {
                    if (bc_node) refs.give(bc_node);
                    if (in_node) refs.give(in_node);
                }
                struct WrapperHold {
                    HlinkAsyncBSC *w;
                    ttcom::IBindCtx *bc;
                    bool revoke;
                    static void cleanup(void *p)
                    {
                        auto *h = static_cast<WrapperHold *>(p);
                        if (!h) return;
                        HlinkAsyncBSC *w = h->w;
                        ttcom::IBindCtx *bc = h->bc;
                        bool do_revoke = h->revoke;
                        delete h;
                        if (!w || tt_unwind_ending) return;
                        tt::UnwindUndo rel_u(w, [](void *q) {
                            if (q && !tt_unwind_ending) static_cast<HlinkAsyncBSC *>(q)->Release();
                        });
                        w->detach();
                        if (do_revoke) {
                            auto revoke = HL_API("urlmon", "RevokeBindStatusCallback", HRESULT (WINAPI *)(ttcom::IBindCtx *, IBindStatusCallback_hl *));
                            if (revoke) revoke(bc, w);
                        }
                        rel_u.end();
                        w->Release();
                    }
                };
                auto *wh = wrapper ? new (std::nothrow) WrapperHold{ wrapper, bc, !own_bc } : nullptr;
                if (!wrapper || !wh) {
                    delete wh;
                    if (wrapper) wrapper->Release();
                    pthread_mutex_lock(&lock_);
                    if (nav_seq_ == seq) async_nav_ = false;
                    nav_undo.end();
                    pthread_mutex_unlock(&lock_);
                    delete nav_st;
                    return E_OUTOFMEMORY_;
                }
                refs.hold(wh, WrapperHold::cleanup);
                auto rbsc = HL_API("urlmon", "RegisterBindStatusCallback", HRESULT (WINAPI *)(ttcom::IBindCtx *, IBindStatusCallback_hl *, IBindStatusCallback_hl **, DWORD));
                if (rbsc) rbsc(bc, wrapper, nullptr, 0);

                if (tt_probe_com_slots(mk, {10})) {
                    ttcom::IMoniker *reduced = nullptr;
                    HRESULT rhr;
                    { tt::AppCall app; rhr = mk->Reduce(bc, 0x3FFFF /* MKRREDUCE_ALL */, nullptr, &reduced); }
                    if (SUCCEEDED(rhr) && reduced) tt::com_release_safe(reduced);
                }

                /* the wrapper stays registered and attached through the BindToStorage fallback: it forwards pibsc's
                 * callbacks there too (H1) */
                tt::IUnknown *bound = nullptr;
                if (tt_probe_com_slots(mk, {8})) {
                    hr = with_sg(IID_IUnknown, [&](const GUID &g) { tt::AppCall app; return mk->BindToObject(bc, nullptr, g, (void **)&bound); });
                } else {
                    hr = E_INVALIDARG_;
                }
                if (bound) hold_com_hl(refs, bound);
                if (FAILED(hr)) {
                    /* Fallback: BindToStorage for URL monikers that yield an IStream */
                    tt::IUnknown *stm = nullptr;
                    HRESULT shr = E_INVALIDARG_;
                    if (tt_probe_com_slots(mk, {9})) {
                        shr = with_sg(IID_IUnknown, [&](const GUID &g) { tt::AppCall app; return mk->BindToStorage(bc, nullptr, g, (void **)&stm); });
                    }
                    if (stm) tt::com_release_safe(stm);
                    if (SUCCEEDED(shr)) hr = shr == (HRESULT)0x000401E8 ? shr : S_OK;
                    else if (!pibsc && !pihlbc && tt_probe_com_slots(mk, {22})) {
                        DWORD mksys = 0;
                        HRESULT syshr;
                        { tt::AppCall app; syshr = mk->IsSystemMoniker(&mksys); }
                        if (SUCCEEDED(syshr) && mksys == 2 /* MKSYS_FILEMONIKER */) {
                            ttcom::IMoniker *umk = nullptr;
                            {
                                std::u16string dn = moniker_display_name(mk);
                                auto cum = HL_API("urlmon", "CreateURLMonikerEx", HRESULT (WINAPI *)(ttcom::IMoniker *, const WCHAR *, ttcom::IMoniker **, DWORD));
                                if (!dn.empty() && cum && FAILED(cum(nullptr, (const WCHAR *)dn.c_str(), &umk, 1 /* URL_MK_UNIFORM */)))
                                    umk = nullptr;
                            }
                            if (umk) {
                                hold_com_hl(refs, umk);
                                tt::IUnknown *ustm = nullptr;
                                HRESULT uhr = E_INVALIDARG_;
                                if (tt_probe_com_slots(umk, {9})) {
                                    uhr = with_sg(IID_IUnknown, [&](const GUID &g) { tt::AppCall app; return umk->BindToStorage(bc, nullptr, g, (void **)&ustm); });
                                }
                                if (ustm) tt::com_release_safe(ustm);
                                if (SUCCEEDED(uhr)) hr = uhr == (HRESULT)0x000401E8 ? uhr : S_OK;
                            }
                        }
                    }
                }
                if (hr == (HRESULT)0x000401E8 /* MK_S_ASYNCHRONOUS */) {
                    pthread_mutex_lock(&lock_);
                    nav_undo.end();
                    pthread_mutex_unlock(&lock_);
                    delete nav_st;
                    refs.give(wh);
                    delete wh;
                    wrapper->Release();
                    return (HRESULT)0x000401E8;
                }

                /* what the wrapper already did, synchronously inside the bind, is not done again (H1) */
                bool start_done = false, obj_done = false;
                wrapper->detach(&start_done, &obj_done, &stop_done);
                if (!own_bc) {
                    auto revoke = HL_API("urlmon", "RevokeBindStatusCallback", HRESULT (WINAPI *)(ttcom::IBindCtx *, IBindStatusCallback_hl *));
                    if (revoke) revoke(bc, wrapper);
                }
                refs.give(wh);
                delete wh;
                wrapper->Release();
                pthread_mutex_lock(&lock_);
                if (nav_seq_ == seq) async_nav_ = false;
                nav_undo.end();
                pthread_mutex_unlock(&lock_);
                delete nav_st;

                if (SUCCEEDED(hr) && bound && !obj_done) {
                    if (pibsc && !start_done && tt_probe_com_slots(pibsc, {3})) { tt::AppCall app; pibsc->OnStartBinding(0, nullptr); }
                    if (pibsc && tt_probe_com_slots(pibsc, {10})) { (void)with_sg(IID_IUnknown, [&](const GUID &g) { tt::AppCall app; return pibsc->OnObjectAvailable(g, bound); }); }
                    hr = navigate_hlink_target(bound, pihlbc, grfHLNF, hl ? (const WCHAR *)loc->c_str() : nullptr, true);
                    if (pibsc && !stop_done && tt_probe_com_slots(pibsc, {7})) { tt::AppCall app; pibsc->OnStopBinding(hr, nullptr); }
                }
            }
        }

        if (!stop_done) notify_site(hr);
        return hr;
    }

    HRESULT WINAPI SetAdditionalParams(const WCHAR *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetAdditionalParams(WCHAR **) override { return E_NOTIMPL; }
};

StdHlinkPersist::StdHlinkPersist(StdHlink *owner) : owner_(owner) { owner_->AddRef(); }
StdHlinkPersist::~StdHlinkPersist() { owner_->Release(); }

HlinkAsyncBSC::HlinkAsyncBSC(StdHlink *hl, tt::ComBoxNode<IHlinkBrowseContext_hl> *bc,
                             tt::ComBoxNode<IBindStatusCallback_hl> *inner,
                             tt::ComBoxNode<IHlinkSite_hl> *site, DWORD site_data,
                             DWORD grf, std::u16string loc, bool has_loc, uint32_t nav_seq)
    : hlink_(hl), bc_ctx_(bc), inner_(inner),
      site_(site), site_data_(site_data), grf_(grf),
      loc_(std::move(loc)), has_loc_(has_loc), active_(true), nav_seq_(nav_seq)
{
    if (site_) site_->pin();
    if (hlink_) hlink_->AddRef();
}

void HlinkAsyncBSC::detach(bool *start_handled, bool *obj_handled, bool *stop_handled)
{
    tt::CallRefs refs;
    StdHlink *hl = nullptr;
    tt::ComBoxNode<IHlinkBrowseContext_hl> *bc = nullptr;
    tt::ComBoxNode<IBindStatusCallback_hl> *in = nullptr;
    tt::ComBoxNode<IHlinkSite_hl> *site = nullptr;
    bool was_active = false;
    {
        pthread_mutex_lock(&cb_lock_);
        hl = hlink_; hlink_ = nullptr;
        bc = bc_ctx_; bc_ctx_ = nullptr;
        in = inner_; inner_ = nullptr;
        site = site_; site_ = nullptr;
        was_active = active_;
        active_ = false;
        if (start_handled) *start_handled = start_handled_;
        if (obj_handled) *obj_handled = obj_handled_;
        if (stop_handled) *stop_handled = stop_handled_;
        pthread_mutex_unlock(&cb_lock_);
    }
    if (hl) refs.hold(hl, [](void *p) { static_cast<StdHlink *>(p)->Release(); });
    hold_node_hl(refs, bc);
    hold_node_hl(refs, in);
    hold_node_hl(refs, site);
    if (was_active && hl) hl->clear_async_nav(nav_seq_);
}

HlinkAsyncBSC::~HlinkAsyncBSC()
{
    pthread_mutex_destroy(&cb_lock_);
}

[[gnu::noinline, gnu::cold]] void HlinkAsyncBSC::destroy(void *p)
{
    auto *self = static_cast<HlinkAsyncBSC *>(p);
    if (!self || tt_unwind_ending) return;
    tt::UnwindUndo retry(self, destroy, false, true);
    if (auto *bc = self->bc_ctx_) {
        self->bc_ctx_ = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        bc->release();
    }
    if (auto *in = self->inner_) {
        self->inner_ = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        in->release();
    }
    if (auto *site = self->site_) {
        self->site_ = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        site->release();
    }
    if (StdHlink *hl = self->hlink_) {
        bool was_active = self->active_;
        self->active_ = false;
        self->hlink_ = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (was_active) {
            tt::UnwindUndo hl_u(hl, [](void *q) { if (q && !tt_unwind_ending) static_cast<StdHlink *>(q)->Release(); }, false, true);
            hl->clear_async_nav(self->nav_seq_);
            hl_u.end();
        }
        hl->Release();
    }
    retry.end();
    delete self;
}

HRESULT WINAPI HlinkAsyncBSC::OnStopBinding(HRESULT hresult, const WCHAR *szError)
{
    tt::CallRefs refs;
    StdHlink *hl = nullptr;
    tt::ComBoxNode<IHlinkBrowseContext_hl> *bc = nullptr;
    tt::ComBoxNode<IBindStatusCallback_hl> *in = nullptr;
    tt::ComBoxNode<IHlinkSite_hl> *site = nullptr;
    DWORD sd = 0;
    bool was_active = false;
    {
        pthread_mutex_lock(&cb_lock_);
        hl = hlink_; hlink_ = nullptr;
        bc = bc_ctx_; bc_ctx_ = nullptr;
        in = inner_; inner_ = nullptr;
        site = site_; site_ = nullptr;
        sd = site_data_;
        was_active = active_;
        active_ = false;
        if (was_active) stop_handled_ = true;
        pthread_mutex_unlock(&cb_lock_);
    }
    if (hl) refs.hold(hl, [](void *p) { static_cast<StdHlink *>(p)->Release(); });
    hold_node_hl(refs, bc);
    hold_node_hl(refs, in);
    hold_node_hl(refs, site);
    if (was_active && hl) hl->clear_async_nav(nav_seq_);
    if (in && tt_probe_com_slots(in->ptr, {7})) { tt::AppCall app; in->ptr->OnStopBinding(hresult, szError); }
    if (site && tt_probe_com_slots(site->ptr, {6})) { tt::AppCall app; site->ptr->OnNavigationComplete(sd, 0, hresult, nullptr); }
    return S_OK;
}

HRESULT WINAPI TT_NOSP StdHlinkPersist::QueryInterface(const GUID &iid, void **out)
{
    return owner_->QueryInterface(iid, out);
}

HRESULT WINAPI StdHlinkPersist::GetClassID(GUID *pClassID)
{
    return (pClassID && tt_poke_copy(pClassID, &CLSID_StdHlink_, sizeof(GUID))) ? S_OK : E_POINTER;
}

HRESULT WINAPI StdHlinkPersist::IsDirty() { return S_OK; }

static HRESULT write_len_str(IStream_hl *stm, const std::u16string &s)
{
    size_t units = 0, byte_sz = 0;
    if (!tt::checked_add(s.size(), (size_t)1, &units) ||
        !tt::checked_mul(units, sizeof(WCHAR), &byte_sz) || byte_sz > (size_t)UINT32_MAX)
        return E_FAIL_;
    DWORD len = (DWORD)units;
    HRESULT hr = tt_istream_write_exact(stm, &len, sizeof len, nullptr, E_FAIL_);
    if (FAILED(hr)) return hr;
    return tt_istream_write_exact(stm, s.c_str(), byte_sz, nullptr, E_FAIL_);
}

static HRESULT read_len_str(IStream_hl *stm, std::u16string &out)
{
    DWORD len = 0;
    HRESULT hr = tt_istream_read_exact(stm, &len, sizeof len, nullptr, E_FAIL_);
    if (FAILED(hr)) return hr;
    size_t bytes = 0;
    if (len == 0 || !tt::checked_mul((size_t)len, sizeof(WCHAR), &bytes) || bytes > (size_t)UINT32_MAX)
        return E_FAIL_;
    tt::TryBuf raw;
    hr = tt_istream_read_all(stm, raw, bytes);
    if (FAILED(hr)) return hr;
    if (raw.size() != bytes) return E_FAIL_;
    if (!tt::try_str_reset_resize(out, len)) return E_OUTOFMEMORY_;
    memcpy(&out[0], raw.data(), bytes);
    while (!out.empty() && out.back() == 0) out.pop_back();
    return S_OK;
}

HRESULT WINAPI StdHlinkPersist::Save(IStream_hl *pStm, BOOL fClearDirty)
{
    (void)fClearDirty;
    if (!tt_probe_com_slots(pStm, {4})) return E_INVALIDARG_;
    tt::CallRefs refs;
    struct SaveStrs { std::u16string fn, loc, fr; };
    auto *strs = new (std::nothrow) SaveStrs();
    if (!strs) return E_OUTOFMEMORY_;
    refs.hold(strs, [](void *p) { delete static_cast<SaveStrs *>(p); });
    tt::ComBoxNode<ttcom::IMoniker> *mk = nullptr;
    bool hf = false, hl = false, hfr = false, abs = false;
    {
        tt::SysvScopedLock lk(owner_->lock_);
        if (!tt::try_str_reserve(strs->fn, owner_->friendly_.size()) ||
            !tt::try_str_reserve(strs->loc, owner_->location_.size()) ||
            !tt::try_str_reserve(strs->fr, owner_->frame_.size()))
            return E_OUTOFMEMORY_;
        mk = owner_->moniker_;
        if (mk) mk->pin();
        hf = owner_->has_friendly_; hl = owner_->has_location_; hfr = owner_->has_frame_;
        strs->fn = owner_->friendly_;
        strs->loc = owner_->location_;
        strs->fr = owner_->frame_;
        abs = owner_->absolute_;
    }
    hold_node_hl(refs, mk);

    auto save = HL_API("ole32", "OleSaveToStream", HRESULT (WINAPI *)(tt::IUnknown *, IStream_hl *));
    if (mk && !save) return E_FAIL_;

    DWORD ver = 2;
    DWORD flags = 0;
    if (mk) flags |= 0x01;
    if (abs) flags |= 0x02;
    if (hl) flags |= 0x08;
    if (hf) flags |= 0x14;
    if (hfr) flags |= 0x80;

    HRESULT hr = tt_istream_write_exact(pStm, &ver, sizeof ver, nullptr, E_FAIL_);
    if (SUCCEEDED(hr)) hr = tt_istream_write_exact(pStm, &flags, sizeof flags, nullptr, E_FAIL_);
    if (SUCCEEDED(hr) && hf) hr = write_len_str(pStm, strs->fn);
    if (SUCCEEDED(hr) && hfr) hr = write_len_str(pStm, strs->fr);
    if (SUCCEEDED(hr) && mk) hr = save(mk->ptr, pStm);
    if (SUCCEEDED(hr) && hl) hr = write_len_str(pStm, strs->loc);
    return hr;
}

HRESULT WINAPI StdHlinkPersist::Load(IStream_hl *pStm)
{
    if (!tt_probe_com_slots(pStm, {3})) return E_INVALIDARG_;
    tt::CallRefs refs;
    AddRef();
    refs.hold(this, [](void *p) { static_cast<StdHlinkPersist *>(p)->Release(); });
    DWORD ver = 0, flags = 0;
    HRESULT hr = tt_istream_read_exact(pStm, &ver, sizeof ver, nullptr, E_FAIL_);
    if (FAILED(hr)) return E_FAIL_;
    if (FAILED(tt_istream_read_exact(pStm, &flags, sizeof flags, nullptr, E_FAIL_))) return E_FAIL_;

    struct LoadStrs { std::u16string fn, fr, loc; };
    auto *strs = new (std::nothrow) LoadStrs();
    if (!strs) return E_OUTOFMEMORY_;
    refs.hold(strs, [](void *p) { delete static_cast<LoadStrs *>(p); });
    bool hf = false, hfr = false, hl = false;
    tt::ComBoxNode<ttcom::IMoniker> *mk = nullptr;

    if (flags & 0x10) { hr = read_len_str(pStm, strs->fn); if (FAILED(hr)) return hr; hf = true; }
    if (flags & 0x80) { hr = read_len_str(pStm, strs->fr); if (FAILED(hr)) return hr; hfr = true; }
    if (flags & 0x01) {
        auto load = HL_API("ole32", "OleLoadFromStream", HRESULT (WINAPI *)(IStream_hl *, const GUID *, void **));
        ttcom::IMoniker *raw = nullptr;
        if (!load) return E_FAIL_;
        hr = load(pStm, &IID_IMoniker_hl, (void **)&raw);
        if (FAILED(hr)) return hr;
        mk = tt::ComBoxNode<ttcom::IMoniker>::adopt(raw);
        hold_node_hl(refs, mk);
    }
    if (flags & 0x08) {
        hr = read_len_str(pStm, strs->loc);
        if (FAILED(hr)) return hr;
        hl = true;
    }

    tt::ComBoxNode<ttcom::IMoniker> *old = nullptr;
    pthread_mutex_lock(&owner_->lock_);
    old = owner_->moniker_;
    owner_->moniker_ = mk;
    if (mk) refs.give(mk);
    owner_->absolute_ = (flags & 0x02) != 0;
    owner_->friendly_ = std::move(strs->fn); owner_->has_friendly_ = hf;
    owner_->frame_ = std::move(strs->fr); owner_->has_frame_ = hfr;
    owner_->location_ = std::move(strs->loc); owner_->has_location_ = hl;
    pthread_mutex_unlock(&owner_->lock_);
    if (old) old->release();
    return S_OK;
}

HRESULT WINAPI StdHlinkPersist::GetSizeMax(uint64_t *pcbSize)
{
    static constexpr uint64_t kSz = 4096;
    return (pcbSize && tt_poke_copy(pcbSize, &kSz, sizeof(kSz))) ? S_OK : E_POINTER;
}

/* ================================================================== IEnumHLITEM & IHlinkBrowseContext */

class EnumHlItemObj final : public tt::Com<EnumHlItemObj, IEnumHLITEM_hl> {
    struct Entry {
        ULONG hlid;
        std::u16string friendly;
    };
    std::vector<Entry> items_;
    size_t pos_ = 0;
public:
    explicit EnumHlItemObj(std::vector<std::pair<ULONG, std::u16string>> src, size_t pos = 0) : pos_(pos)
    {
        items_.reserve(src.size());
        for (auto &p : src) items_.push_back({ p.first, std::move(p.second) });
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IEnumHLITEM_hl });
    }

    HRESULT WINAPI Next(ULONG celt, HLITEM_ *rgelt, ULONG *pceltFetched) override
    {
        if (pceltFetched && !tt_mem_writable(pceltFetched, sizeof(ULONG))) return E_POINTER;
        if (celt == 0) {
            if (pceltFetched && !tt::com_poke_u32_ms(pceltFetched, 0u)) return E_POINTER;
            return S_OK;
        }
        if (!rgelt || (celt > 1 && !pceltFetched)) return E_INVALIDARG_;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)celt, sizeof(HLITEM_), &bytes) || !tt_mem_writable(rgelt, bytes))
            return E_POINTER;
        if (pceltFetched && !tt::com_poke_u32_ms(pceltFetched, 0u)) return E_POINTER;

        size_t start_pos = pos_;
        std::vector<WCHAR *> allocs;
        ULONG n = 0;
        auto rollback = [&]() {
            pos_ = start_pos;
            for (size_t j = 0; j < allocs.size(); j++) {
                HLITEM_ z = {};
                (void)tt_poke_copy(rgelt + j, &z, sizeof z);
                co_free_hl(allocs[j]);
            }
        };
        while (n < celt && pos_ < items_.size()) {
            HLITEM_ it = {};
            it.uHLID = items_[pos_].hlid;
            it.pwzFriendlyName = co_dup_u16(items_[pos_].friendly);
            if (!it.pwzFriendlyName) {
                rollback();
                return E_OUTOFMEMORY_;
            }
            if (!tt::try_vec_grow(allocs, allocs.size() + 1)) {
                co_free_hl(it.pwzFriendlyName);
                rollback();
                return E_OUTOFMEMORY_;
            }
            if (!tt_poke_copy(rgelt + n, &it, sizeof it)) {
                co_free_hl(it.pwzFriendlyName);
                rollback();
                return E_POINTER;
            }
            allocs.push_back(it.pwzFriendlyName);
            pos_++;
            n++;
        }
        if (pceltFetched && !tt::com_poke_u32_ms(pceltFetched, n)) {
            rollback();
            return E_POINTER;
        }
        return (n == celt) ? S_OK : S_FALSE;
    }

    HRESULT WINAPI Skip(ULONG celt) override
    {
        size_t rem = items_.size() - pos_;
        if (celt > rem) { pos_ = items_.size(); return S_FALSE; }
        pos_ += celt;
        return S_OK;
    }

    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }

    HRESULT WINAPI Clone(IEnumHLITEM_hl **ppienumhlitem) override
    {
        if (!tt::com_clear(ppienumhlitem)) return E_POINTER;
        std::vector<std::pair<ULONG, std::u16string>> copy;
        copy.reserve(items_.size());
        for (const auto &e : items_) copy.emplace_back(e.hlid, e.friendly);
        auto *e = new (std::nothrow) EnumHlItemObj(std::move(copy), pos_);
        return tt::com_publish_owned(ppienumhlitem, static_cast<IEnumHLITEM_hl *>(e), e);
    }
};

class StdHlinkBrowseContext final : public IHlinkBrowseContext_hl {
    LONG refs_ = 1;
    struct RegEntry {
        DWORD cookie;
        tt::ComBox<tt::IUnknown> unk;
        tt::ComBox<ttcom::IMoniker> mk;
    };
    struct StackEntry {
        ULONG hlid;
        tt::ComBox<IHlink_hl> link;
    };

    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    bool has_bwinfo_ = false;
    HLBWINFO_ bwinfo_ = {};
    std::vector<RegEntry> regs_;
    DWORD next_cookie_ = 1;
    std::vector<StackEntry> stack_;
    int current_idx_ = -1;
    ULONG next_hlid_ = 1;
    bool dirty_ = false;

    static constexpr DWORD kBrowseMagic = 0x43424C48u; /* 'HLBC' */
    static constexpr DWORD kBrowseVersion = 1u;

    int resolve_idx_locked(ULONG uHLID) const
    {
        if (stack_.empty()) return -1;
        switch (uHLID) {
        case HLID_CURRENT_:     return current_idx_;
        case HLID_PREVIOUS_:    return (current_idx_ > 0) ? (current_idx_ - 1) : -1;
        case HLID_NEXT_:        return (current_idx_ >= 0 && current_idx_ + 1 < (int)stack_.size()) ? (current_idx_ + 1) : -1;
        case HLID_STACKBOTTOM_: return 0;
        case HLID_STACKTOP_:    return (int)stack_.size() - 1;
        default:
            for (size_t i = 0; i < stack_.size(); i++)
                if (stack_[i].hlid == uHLID) return (int)i;
            return -1;
        }
    }

    static HRESULT make_hlink(ttcom::IMoniker *mk, const WCHAR *loc, const WCHAR *fn, tt::ComBox<IHlink_hl> &out)
    {
        StdHlink *hl = new (std::nothrow) StdHlink();
        if (!hl) return E_OUTOFMEMORY_;
        tt::CallRefs refs;
        hold_com_hl(refs, hl);
        HRESULT hr = hl->SetMonikerReference(HLINKSETF_TARGET_ | HLINKSETF_LOCATION_, mk, loc);
        if (SUCCEEDED(hr) && fn) hr = hl->SetFriendlyName(fn);
        if (FAILED(hr)) return hr;
        refs.give(hl);
        out = make_com_ref_hl(static_cast<IHlink_hl *>(hl), false);
        return out ? S_OK : E_OUTOFMEMORY_;
    }

    static void drain_hlink_vec(void *p)
    {
        auto *v = static_cast<std::vector<tt::ComBox<IHlink_hl>> *>(p);
        if (!v || tt_unwind_ending) return;
        if (!v->empty()) {
            tt::UnwindUndo rearm(v, drain_hlink_vec);
            while (!v->empty()) {
                auto x = std::move(v->back());
                v->pop_back();
                x.reset();
            }
            rearm.end();
        }
        delete v;
    }

    static void drain_stack_entries(void *p)
    {
        auto *v = static_cast<std::vector<StackEntry> *>(p);
        if (!v || tt_unwind_ending) return;
        if (!v->empty()) {
            tt::UnwindUndo rearm(v, drain_stack_entries);
            while (!v->empty()) {
                auto s = std::move(v->back());
                v->pop_back();
                s.link.reset();
            }
            rearm.end();
        }
        delete v;
    }

    struct PersistTearOff final : IPersistStream_hl {
        StdHlinkBrowseContext *owner_;
        explicit PersistTearOff(StdHlinkBrowseContext *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetClassID(GUID *c) override { return (c && tt_poke_copy(c, &CLSID_StdHlinkBrowseCtx_, sizeof(GUID))) ? S_OK : E_POINTER; }
        HRESULT WINAPI IsDirty() override
        {
            pthread_mutex_lock(&owner_->lock_);
            bool d = owner_->dirty_;
            pthread_mutex_unlock(&owner_->lock_);
            return d ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Load(IStream_hl *pStm) override
        {
            if (!pStm || !tt_probe_com_slots(pStm, { 3 })) return E_INVALIDARG_;
            tt::CallRefs refs;
            owner_->AddRef();
            refs.hold(owner_, [](void *p) { static_cast<StdHlinkBrowseContext *>(p)->Release(); });
            DWORD magic = 0, ver = 0, has_bw = 0, next_id = 1, count = 0;
            int32_t cur_idx = -1;
            HRESULT hr;
            auto read_exact = [&](void *dst, ULONG sz) -> HRESULT {
                return tt_istream_read_exact(pStm, dst, sz, nullptr, E_FAIL_);
            };
            if (FAILED(hr = read_exact(&magic, sizeof magic))) return hr;
            if (FAILED(hr = read_exact(&ver, sizeof ver))) return hr;
            if (magic != kBrowseMagic || ver != kBrowseVersion) return E_FAIL_;
            if (FAILED(hr = read_exact(&has_bw, sizeof has_bw))) return hr;
            HLBWINFO_ bw = {};
            if (has_bw) {
                if (FAILED(hr = read_exact(&bw, sizeof bw))) return hr;
                bw.cbSize = sizeof(HLBWINFO_);
            }
            if (FAILED(hr = read_exact(&cur_idx, sizeof cur_idx))) return hr;
            if (FAILED(hr = read_exact(&next_id, sizeof next_id))) return hr;
            if (FAILED(hr = read_exact(&count, sizeof count))) return hr;
            auto *loaded = new (std::nothrow) std::vector<StackEntry>();
            if (!loaded) return E_OUTOFMEMORY_;
            refs.hold(loaded, drain_stack_entries);
            for (DWORD i = 0; i < count; i++) {
                ULONG hlid = 0;
                if (FAILED(hr = read_exact(&hlid, sizeof hlid))) return hr;
                StdHlink *hl = new (std::nothrow) StdHlink();
                if (!hl) return E_OUTOFMEMORY_;
                tt::UnwindUndo hl_u(hl, [](void *p) { static_cast<StdHlink *>(p)->Release(); }, false);
                IPersistStream_hl *ps = nullptr;
                hr = hl->QueryInterface(IID_IPersistStream_hl, (void **)&ps);
                if (FAILED(hr) || !ps) { hl_u.end(); hl->Release(); return FAILED(hr) ? hr : E_FAIL_; }
                tt::UnwindUndo ps_u(ps, [](void *p) { static_cast<IPersistStream_hl *>(p)->Release(); }, false);
                hr = ps->Load(pStm);
                ps_u.end();
                ps->Release();
                if (FAILED(hr)) { hl_u.end(); hl->Release(); return hr; }
                if (!tt::try_vec_grow(*loaded, loaded->size() + 1)) { hl_u.end(); hl->Release(); return E_OUTOFMEMORY_; }
                hl_u.end();
                tt::ComBox<IHlink_hl> box = make_com_ref_hl(static_cast<IHlink_hl *>(hl), false);
                if (!box) return E_OUTOFMEMORY_;
                loaded->push_back({ hlid, std::move(box) });
            }
            if (cur_idx < -1 || cur_idx >= (int32_t)loaded->size())
                cur_idx = loaded->empty() ? -1 : (int32_t)loaded->size() - 1;
            pthread_mutex_lock(&owner_->lock_);
            owner_->stack_.swap(*loaded);
            owner_->has_bwinfo_ = (has_bw != 0);
            owner_->bwinfo_ = bw;
            owner_->current_idx_ = (int)cur_idx;
            owner_->next_hlid_ = next_id ? next_id : 1u;
            owner_->dirty_ = false;
            pthread_mutex_unlock(&owner_->lock_);
            refs.undo(loaded);
            return S_OK;
        }
        HRESULT WINAPI Save(IStream_hl *pStm, BOOL fClearDirty) override
        {
            if (!pStm || !tt_probe_com_slots(pStm, { 4 })) return E_INVALIDARG_;
            tt::CallRefs refs;
            owner_->AddRef();
            refs.hold(owner_, [](void *p) { static_cast<StdHlinkBrowseContext *>(p)->Release(); });
            auto *snap = new (std::nothrow) std::vector<StackEntry>();
            if (!snap) return E_OUTOFMEMORY_;
            refs.hold(snap, drain_stack_entries);
            bool has_bw = false;
            HLBWINFO_ bw = {};
            int32_t cur_idx = -1;
            DWORD next_id = 1;
            {
                tt::SysvScopedLock l(owner_->lock_);
                has_bw = owner_->has_bwinfo_;
                bw = owner_->bwinfo_;
                cur_idx = (int32_t)owner_->current_idx_;
                next_id = (DWORD)owner_->next_hlid_;
                if (!tt::try_vec_grow(*snap, owner_->stack_.size())) return E_OUTOFMEMORY_;
                *snap = owner_->stack_;
            }
            auto write_exact = [&](const void *src, ULONG sz) -> HRESULT {
                return tt_istream_write_exact(pStm, src, sz, nullptr, E_FAIL_);
            };
            DWORD magic = kBrowseMagic, ver = kBrowseVersion, bw_flag = has_bw ? 1u : 0u;
            DWORD count = (DWORD)snap->size();
            HRESULT hr;
            if (FAILED(hr = write_exact(&magic, sizeof magic))) return hr;
            if (FAILED(hr = write_exact(&ver, sizeof ver))) return hr;
            if (FAILED(hr = write_exact(&bw_flag, sizeof bw_flag))) return hr;
            if (has_bw && FAILED(hr = write_exact(&bw, sizeof bw))) return hr;
            if (FAILED(hr = write_exact(&cur_idx, sizeof cur_idx))) return hr;
            if (FAILED(hr = write_exact(&next_id, sizeof next_id))) return hr;
            if (FAILED(hr = write_exact(&count, sizeof count))) return hr;
            for (const auto &entry : *snap) {
                ULONG hlid = entry.hlid;
                if (FAILED(hr = write_exact(&hlid, sizeof hlid))) return hr;
                IPersistStream_hl *ps = nullptr;
                hr = with_sg(IID_IPersistStream_hl, [&](const GUID &g) { tt::AppCall app; return entry.link->QueryInterface(g, (void **)&ps); });
                if (FAILED(hr) || !ps) return FAILED(hr) ? hr : E_FAIL_;
                tt::UnwindUndo ps_u(ps, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }, false);
                if (!tt_probe_com_slots(ps, { 6 })) { ps_u.end(); tt::com_release_safe(ps); return E_FAIL_; }
                { tt::AppCall app; hr = ps->Save(pStm, FALSE); }
                ps_u.end();
                tt::com_release_safe(ps);
                if (FAILED(hr)) return hr;
            }
            if (fClearDirty) {
                pthread_mutex_lock(&owner_->lock_);
                owner_->dirty_ = false;
                pthread_mutex_unlock(&owner_->lock_);
            }
            return S_OK;
        }
        HRESULT WINAPI TT_NOSP GetSizeMax(uint64_t *cb) override
        {
            if (!cb || !tt_mem_writable(cb, sizeof(*cb))) return E_POINTER;
            pthread_mutex_lock(&owner_->lock_);
            uint64_t sz = 24u + (owner_->has_bwinfo_ ? (uint64_t)sizeof(HLBWINFO_) : 0u) +
                          (uint64_t)owner_->stack_.size() * (4u + 4096u);
            pthread_mutex_unlock(&owner_->lock_);
            return tt_poke_copy(cb, &sz, sizeof sz) ? S_OK : E_POINTER;
        }
    };
    PersistTearOff persist_{ this };

public:
    StdHlinkBrowseContext() { __atomic_add_fetch(&g_hlink_locks, 1, __ATOMIC_RELAXED); }
    ~StdHlinkBrowseContext()
    {
        pthread_mutex_destroy(&lock_);
        __atomic_sub_fetch(&g_hlink_locks, 1, __ATOMIC_RELAXED);
    }
    static void destroy(void *p)
    {
        auto *self = static_cast<StdHlinkBrowseContext *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::UnwindUndo rearm(self, destroy);
            while (!self->regs_.empty()) {
                auto &back = self->regs_.back();
                if (auto *un = back.unk.detach()) {
                    un->release();
                    continue;
                }
                if (auto *mn = back.mk.detach()) {
                    mn->release();
                    continue;
                }
                self->regs_.pop_back();
            }
            while (!self->stack_.empty()) {
                auto *ln = self->stack_.back().link.detach();
                self->stack_.pop_back();
                if (ln) ln->release();
            }
            rearm.end();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        const GUID *piid = tt_refiid_ptr(iid);
        HRESULT hr = tt_com_qi_check1(piid, out, &IID_IHlinkBrowseContext_hl, true);
        if (hr == S_OK) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IHlinkBrowseContext_hl *>(this), static_cast<IHlinkBrowseContext_hl *>(this));
        }
        if (hr != E_NOINTERFACE) return hr;
        if (*piid == IID_IPersist_hl) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IPersistStream_hl *>(&persist_), static_cast<IHlinkBrowseContext_hl *>(this));
        }
        return tt_com_qi_ftm(this, *piid, out);
    }

    HRESULT WINAPI Register(DWORD reserved, tt::IUnknown *piunk, ttcom::IMoniker *pimk, DWORD *pdwRegister) override
    {
        (void)reserved;
        if (!piunk || !pimk || !pdwRegister) return E_INVALIDARG_;
        if (!tt_mem_writable(pdwRegister, sizeof(DWORD))) return E_POINTER;
        if (!tt_probe_com_slots(piunk, { 1, 2 }, false) || !tt_probe_com_slots(pimk, { 1, 2 }, false))
            return E_INVALIDARG_;
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        auto *un = tt::ComBoxNode<tt::IUnknown>::retain(piunk);
        if (!un) return E_OUTOFMEMORY_;
        self.hold(un, [](void *p) { static_cast<tt::ComBoxNode<tt::IUnknown> *>(p)->release(); });
        auto *mn = tt::ComBoxNode<ttcom::IMoniker>::retain(pimk);
        if (!mn) return E_OUTOFMEMORY_;
        self.hold(mn, [](void *p) { static_cast<tt::ComBoxNode<ttcom::IMoniker> *>(p)->release(); });
        DWORD c = 0;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(regs_, regs_.size() + 1)) return E_OUTOFMEMORY_;
            c = next_cookie_++;
            regs_.push_back({ c, tt::ComBox<tt::IUnknown>(un), tt::ComBox<ttcom::IMoniker>(mn) });
        }
        self.give(mn);
        self.give(un);
        if (!tt::com_poke_u32_ms(pdwRegister, c)) {
            Revoke(c);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI GetObject(ttcom::IMoniker *pimk, BOOL fBindIfRootRegistered, tt::IUnknown **ppiunk) override
    {
        (void)fBindIfRootRegistered;
        if (!tt::com_clear(ppiunk)) return E_POINTER;
        if (!pimk) return E_INVALIDARG_;
        tt::CallRefs self;
        AddRef();
        self.hold(this);

        tt::BoxVec<RegEntry> snap;
        if (!snap.v) return E_OUTOFMEMORY_;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(*snap.v, regs_.size())) return E_OUTOFMEMORY_;
            *snap.v = regs_;
        }

        for (auto &r : *snap.v) {
            if (!r.mk || !tt_probe_com_slots(r.mk.get(), { 13 }, false)) continue;
            HRESULT eq;
            { tt::AppCall app; eq = r.mk->IsEqual(pimk); }
            if (eq == S_OK) {
                tt::IUnknown *found = r.unk.get();
                if (!tt::com_addref_safe(found)) return E_FAIL_;
                return tt::com_publish_guest_owned(ppiunk, found);
            }
        }
        return (HRESULT)0x800401E3; /* MK_E_UNAVAILABLE */
    }

    HRESULT WINAPI Revoke(DWORD dwRegister) override
    {
        tt::ComBoxPin<tt::IUnknown> u;
        tt::ComBoxPin<ttcom::IMoniker> m;
        bool found = false;
        pthread_mutex_lock(&lock_);
        for (size_t i = 0; i < regs_.size(); i++) {
            if (regs_[i].cookie == dwRegister) {
                u.set(std::move(regs_[i].unk));
                m.set(std::move(regs_[i].mk));
                regs_.erase(regs_.begin() + (ptrdiff_t)i);
                found = true;
                break;
            }
        }
        pthread_mutex_unlock(&lock_);
        if (!found) return E_INVALIDARG_;
        u.reset();
        m.reset();
        return S_OK;
    }

    HRESULT WINAPI SetBrowseWindowInfo(HLBWINFO_ *phlbwi) override
    {
        if (!phlbwi || !tt_mem_readable(phlbwi, sizeof(ULONG))) return E_INVALIDARG_;
        ULONG sz = 0;
        memcpy(&sz, &phlbwi->cbSize, sizeof sz);
        if (sz < sizeof(HLBWINFO_) || !tt_mem_readable(phlbwi, sizeof(HLBWINFO_))) return E_INVALIDARG_;
        HLBWINFO_ tmp = {};
        memcpy(&tmp, phlbwi, sizeof tmp);
        tmp.cbSize = sizeof(HLBWINFO_);
        pthread_mutex_lock(&lock_);
        bwinfo_ = tmp;
        has_bwinfo_ = true;
        dirty_ = true;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI GetBrowseWindowInfo(HLBWINFO_ *phlbwi) override
    {
        if (!phlbwi || !tt_mem_writable(phlbwi, sizeof(ULONG))) return E_INVALIDARG_;
        pthread_mutex_lock(&lock_);
        bool has = has_bwinfo_;
        HLBWINFO_ tmp = bwinfo_;
        pthread_mutex_unlock(&lock_);
        if (!has) return tt::com_poke_u32_ms(&phlbwi->cbSize, 0u) ? S_OK : E_POINTER;
        return tt_poke_copy(phlbwi, &tmp, sizeof tmp) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI SetInitialHlink(ttcom::IMoniker *pimkTarget, const WCHAR *pwzLocation, const WCHAR *pwzFriendlyName) override
    {
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        pthread_mutex_lock(&lock_);
        if (!stack_.empty()) {
            pthread_mutex_unlock(&lock_);
            return CO_E_ALREADYINIT_;
        }
        pthread_mutex_unlock(&lock_);

        tt::ComBox<IHlink_hl> hl;
        HRESULT hr = make_hlink(pimkTarget, pwzLocation, pwzFriendlyName, hl);
        if (FAILED(hr)) return hr;
        HRESULT ret = S_OK;
        {
            tt::SysvScopedLock l(lock_);
            if (!stack_.empty()) {
                ret = CO_E_ALREADYINIT_;
            } else if (!tt::try_vec_grow(stack_, stack_.size() + 1)) {
                ret = E_OUTOFMEMORY_;
            } else {
                stack_.push_back({ next_hlid_++, std::move(hl) });
                current_idx_ = 0;
                dirty_ = true;
            }
        }
        return ret;
    }

    HRESULT WINAPI OnNavigateHlink(DWORD grfHLNF, ttcom::IMoniker *pimkTarget, const WCHAR *pwzLocation,
                                   const WCHAR *pwzFriendlyName, ULONG *puHLID) override
    {
        if (puHLID && !tt_mem_writable(puHLID, sizeof(ULONG))) return E_POINTER;
        if (grfHLNF & 0x20 /* HLNF_CREATENOHISTORY */) {
            if (puHLID && !tt::com_poke_u32_ms(puHLID, HLID_INVALID_)) return E_POINTER;
            return S_OK;
        }
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        tt::ComBox<IHlink_hl> hl;
        HRESULT hr = make_hlink(pimkTarget, pwzLocation, pwzFriendlyName, hl);
        if (FAILED(hr)) return hr;
        auto *dropped = new (std::nothrow) std::vector<tt::ComBox<IHlink_hl>>();
        if (!dropped) return E_OUTOFMEMORY_;
        self.hold(dropped, drain_hlink_vec);
        ULONG id = 0;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(stack_, stack_.size() + 1)) return E_OUTOFMEMORY_;
            if (current_idx_ >= 0 && current_idx_ + 1 < (int)stack_.size()) {
                size_t tail = stack_.size() - (size_t)(current_idx_ + 1);
                if (!tt::try_vec_grow(*dropped, tail)) return E_OUTOFMEMORY_;
                for (size_t i = (size_t)(current_idx_ + 1); i < stack_.size(); i++)
                    dropped->push_back(std::move(stack_[i].link));
                stack_.resize((size_t)(current_idx_ + 1));
            }
            id = next_hlid_++;
            stack_.push_back({ id, std::move(hl) });
            current_idx_ = (int)stack_.size() - 1;
            dirty_ = true;
        }
        self.undo(dropped);
        if (puHLID && !tt::com_poke_u32_ms(puHLID, id)) return E_POINTER;
        return S_OK;
    }

    HRESULT WINAPI UpdateHlink(ULONG uHLID, ttcom::IMoniker *pimkTarget, const WCHAR *pwzLocation,
                               const WCHAR *pwzFriendlyName) override
    {
        tt::ComBoxNode<IHlink_hl> *hn = nullptr;
        pthread_mutex_lock(&lock_);
        int idx = resolve_idx_locked(uHLID);
        if (idx >= 0) {
            hn = stack_[(size_t)idx].link.node();
            if (hn) hn->pin();
        }
        pthread_mutex_unlock(&lock_);
        if (!hn) return E_INVALIDARG_;
        tt::ComBoxPin<IHlink_hl> hl(hn);
        HRESULT hr = hl->SetMonikerReference(HLINKSETF_TARGET_ | HLINKSETF_LOCATION_, pimkTarget, pwzLocation);
        if (SUCCEEDED(hr) && pwzFriendlyName) hr = hl->SetFriendlyName(pwzFriendlyName);
        return hr;
    }

    HRESULT WINAPI EnumNavigationStack(DWORD dwReserved, DWORD grfHLFNAMEF, IEnumHLITEM_hl **ppienumhlitem) override
    {
        (void)dwReserved;
        if (!tt::com_clear(ppienumhlitem)) return E_POINTER;
        tt::CallRefs self;
        AddRef();
        self.hold(this);

        auto *snap = new (std::nothrow) std::vector<StackEntry>();
        if (!snap) return E_OUTOFMEMORY_;
        self.hold(snap, drain_stack_entries);
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(*snap, stack_.size())) return E_OUTOFMEMORY_;
            *snap = stack_;
        }

        auto *out = new (std::nothrow) std::vector<std::pair<ULONG, std::u16string>>();
        if (!out) return E_OUTOFMEMORY_;
        tt::UnwindUndo out_undo(out, [](void *p) { if (p && !tt_unwind_ending) delete static_cast<std::vector<std::pair<ULONG, std::u16string>> *>(p); });
        if (!tt::try_vec_grow(*out, snap->size())) { out_undo.end(); delete out; return E_OUTOFMEMORY_; }
        for (auto &p : *snap) {
            WCHAR *fn = nullptr;
            if (SUCCEEDED(p.link->GetFriendlyName(grfHLFNAMEF, &fn)) && fn) {
                std::u16string s;
                read_guest_wstr_hl(fn, s);
                co_free_hl(fn);
                out->emplace_back(p.hlid, std::move(s));
            } else {
                out->emplace_back(p.hlid, std::u16string());
            }
        }
        self.undo(snap);
        auto *e = new (std::nothrow) EnumHlItemObj(std::move(*out));
        out_undo.end();
        delete out;
        return tt::com_publish_owned(ppienumhlitem, static_cast<IEnumHLITEM_hl *>(e), e);
    }

    HRESULT WINAPI QueryHlink(DWORD grfHLQF, ULONG uHLID) override
    {
        pthread_mutex_lock(&lock_);
        int idx = resolve_idx_locked(uHLID);
        bool valid = (idx >= 0);
        bool is_cur = (valid && idx == current_idx_);
        pthread_mutex_unlock(&lock_);
        if (!valid) return S_FALSE;
        if ((grfHLQF & HLQF_ISCURRENT_) && !is_cur) return S_FALSE;
        return S_OK;
    }

    HRESULT WINAPI GetHlink(ULONG uHLID, IHlink_hl **ppihl) override
    {
        if (!ppihl) return E_POINTER;
        if (!zero_out(ppihl)) return E_POINTER;
        pthread_mutex_lock(&lock_);
        int idx = resolve_idx_locked(uHLID);
        tt::ComBox<IHlink_hl> hl = (idx >= 0) ? stack_[(size_t)idx].link : nullptr;
        pthread_mutex_unlock(&lock_);
        if (!hl) return E_FAIL_;
        if (!tt::com_addref_safe(hl.get())) return E_FAIL_;
        return tt::com_publish_guest_owned(ppihl, hl.get());
    }

    HRESULT WINAPI SetCurrentHlink(ULONG uHLID) override
    {
        pthread_mutex_lock(&lock_);
        int idx = resolve_idx_locked(uHLID);
        if (idx < 0) {
            pthread_mutex_unlock(&lock_);
            return E_FAIL_;
        }
        current_idx_ = idx;
        dirty_ = true;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI Clone(tt::IUnknown *piunkOuter, const GUID &riid, tt::IUnknown **ppiunkObj) override
    {
        if (!ppiunkObj) return E_POINTER;
        if (!tt::com_clear(ppiunkObj)) return E_POINTER;
        if (piunkOuter) return CLASS_E_NOAGG_;
        StdHlinkBrowseContext *c = new (std::nothrow) StdHlinkBrowseContext();
        if (!c) return E_OUTOFMEMORY;
        bool ok = false;
        {
            tt::SysvScopedLock l(lock_);
            if (tt::try_vec_grow(c->stack_, stack_.size())) {
                c->has_bwinfo_ = has_bwinfo_;
                c->bwinfo_ = bwinfo_;
                c->stack_ = stack_;
                c->current_idx_ = current_idx_;
                c->next_hlid_ = next_hlid_;
                ok = true;
            }
        }
        if (!ok) { c->Release(); return E_OUTOFMEMORY; }
        HRESULT hr = c->QueryInterface(riid, (void **)ppiunkObj);
        c->Release();
        return hr;
    }

    HRESULT WINAPI Close(DWORD reserved) override
    {
        (void)reserved;
        struct CloseHold {
            std::vector<RegEntry> old_regs;
            std::vector<StackEntry> old_stack;
            void drain()
            {
                while (!old_regs.empty()) {
                    tt::ComBoxNode<tt::IUnknown> *un = old_regs.back().unk.detach();
                    tt::ComBoxNode<ttcom::IMoniker> *mn = old_regs.back().mk.detach();
                    old_regs.pop_back();
                    tt::CallRefs item;
                    hold_node_hl(item, mn);
                    hold_node_hl(item, un);
                }
                while (!old_stack.empty()) {
                    auto s = std::move(old_stack.back());
                    old_stack.pop_back();
                    s.link.reset();
                }
            }
            static void destroy(void *p)
            {
                auto *ch = static_cast<CloseHold *>(p);
                if (!ch || tt_unwind_ending) return;
                if (!ch->old_regs.empty() || !ch->old_stack.empty()) {
                    tt::UnwindUndo rearm(ch, destroy);
                    ch->drain();
                    rearm.end();
                }
                delete ch;
            }
        };
        tt::CallRefs refs;
        auto *box = new (std::nothrow) CloseHold();
        if (box) refs.hold(box, CloseHold::destroy);
        CloseHold fb;
        CloseHold &h = box ? *box : fb;
        {
            tt::SysvScopedLock l(lock_);
            h.old_regs.swap(regs_);
            h.old_stack.swap(stack_);
            current_idx_ = -1;
        }
        h.drain();
        return S_OK;
    }
};

/* ================================================================== ExtensionServices */

class ExtensionServicesObj;

class ExtServAuthTearoff final : public tt::Com<ExtServAuthTearoff, IAuthenticate_hl> {
    ExtensionServicesObj *owner_;
public:
    explicit ExtServAuthTearoff(ExtensionServicesObj *owner);
    ~ExtServAuthTearoff();
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI Authenticate(HWND *phwnd, WCHAR **pszUsername, WCHAR **pszPassword) override;
};

class ExtServHttpTearoff final : public tt::Com<ExtServHttpTearoff, IHttpNegotiate_hl> {
    ExtensionServicesObj *owner_;
public:
    explicit ExtServHttpTearoff(ExtensionServicesObj *owner);
    ~ExtServHttpTearoff();
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI BeginningTransaction(const WCHAR *szURL, const WCHAR *szHeaders, DWORD dwReserved, WCHAR **pszAdditionalHeaders) override;
    HRESULT WINAPI OnResponse(DWORD dwResponseCode, const WCHAR *szResponseHeaders, const WCHAR *szRequestHeaders, WCHAR **pszAdditionalRequestHeaders) override;
};

class ExtensionServicesObj final : public tt::AggCom<ExtensionServicesObj, IExtensionServices_hl> {
    friend class ExtServAuthTearoff;
    friend class ExtServHttpTearoff;

    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    HWND hwnd_ = nullptr;
    std::u16string headers_;
    bool has_headers_ = false;
    std::u16string username_;
    bool has_username_ = false;
    std::u16string password_;
    bool has_password_ = false;
    std::u16string resp_headers_;
    bool has_resp_headers_ = false;

    ExtServAuthTearoff auth_;
    ExtServHttpTearoff http_;

public:
    ExtensionServicesObj() : auth_(this), http_(this)
    {
        __atomic_add_fetch(&g_hlink_locks, 1, __ATOMIC_RELAXED);
    }
    ~ExtensionServicesObj()
    {
        pthread_mutex_destroy(&lock_);
        __atomic_sub_fetch(&g_hlink_locks, 1, __ATOMIC_RELAXED);
    }

    HRESULT WINAPI SetAdditionalHeaders(const WCHAR *pwzAdditionalHeaders) override { return set_headers(pwzAdditionalHeaders); }
    HRESULT WINAPI SetAuthenticateData(HWND phwnd, const WCHAR *pwzUsername, const WCHAR *pwzPassword) override { return set_auth(phwnd, pwzUsername, pwzPassword); }

    HRESULT set_headers(const WCHAR *h)
    {
        std::u16string s;
        bool has = false;
        if (h) {
            if (!read_guest_wstr_hl(h, s)) return E_INVALIDARG_;
            has = true;
            if (s.size() < 2 || s[s.size() - 2] != '\r' || s[s.size() - 1] != '\n') s.append(u"\r\n");
        }
        pthread_mutex_lock(&lock_);
        headers_ = std::move(s);
        has_headers_ = has;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT set_auth(HWND hw, const WCHAR *user, const WCHAR *pass)
    {
        std::u16string u, p;
        bool hu = false, hp = false;
        if (user) { if (!read_guest_wstr_hl(user, u)) return E_INVALIDARG_; hu = true; }
        if (pass) { if (!read_guest_wstr_hl(pass, p)) return E_INVALIDARG_; hp = true; }
        pthread_mutex_lock(&lock_);
        hwnd_ = hw;
        username_ = std::move(u); has_username_ = hu;
        password_ = std::move(p); has_password_ = hp;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT inner_qi(const GUID &iid, void **out)
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_POINTER;
        if (g == IID_IAuthenticate_hl) {
            if (outer() && !tt::com_outer_slot_ok(outer(), 1)) return E_FAIL;
            return tt::com_publish(out, static_cast<IAuthenticate_hl *>(&auth_), this);
        }
        if (g == IID_IHttpNegotiate_hl) {
            if (outer() && !tt::com_outer_slot_ok(outer(), 1)) return E_FAIL;
            return tt::com_publish(out, static_cast<IHttpNegotiate_hl *>(&http_), this);
        }
        return qi(g, out, { &IID_IExtensionServices_hl });
    }
};

ExtServAuthTearoff::ExtServAuthTearoff(ExtensionServicesObj *o) : owner_(o) {}
ExtServAuthTearoff::~ExtServAuthTearoff() = default;
HRESULT WINAPI ExtServAuthTearoff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI ExtServAuthTearoff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI ExtServAuthTearoff::Release() { return owner_->Release(); }
HRESULT WINAPI ExtServAuthTearoff::Authenticate(HWND *phwnd, WCHAR **pszUsername, WCHAR **pszPassword)
{
    if (!phwnd || !pszUsername || !pszPassword) return E_INVALIDARG_;
    if (!tt_mem_writable(phwnd, sizeof(HWND)) || !tt_mem_writable(pszUsername, sizeof(WCHAR *)) ||
        !tt_mem_writable(pszPassword, sizeof(WCHAR *)))
        return E_POINTER;
    pthread_mutex_lock(&owner_->lock_);
    HWND hw = owner_->hwnd_;
    bool hu = owner_->has_username_, hp = owner_->has_password_;
    std::u16string u = owner_->username_, p = owner_->password_;
    pthread_mutex_unlock(&owner_->lock_);
    WCHAR *u_dup = hu ? co_dup_u16(u) : nullptr;
    if (hu && !u_dup) return E_OUTOFMEMORY_;
    WCHAR *p_dup = hp ? co_dup_u16(p) : nullptr;
    if (hp && !p_dup) { co_free_hl(u_dup); return E_OUTOFMEMORY_; }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(phwnd), hw)) {
        co_free_hl(u_dup);
        co_free_hl(p_dup);
        return E_POINTER;
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pszUsername), u_dup)) {
        co_free_hl(u_dup);
        co_free_hl(p_dup);
        return E_POINTER;
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pszPassword), p_dup)) {
        (void)tt::com_clear(pszUsername);
        co_free_hl(u_dup);
        co_free_hl(p_dup);
        return E_POINTER;
    }
    return S_OK;
}

ExtServHttpTearoff::ExtServHttpTearoff(ExtensionServicesObj *o) : owner_(o) {}
ExtServHttpTearoff::~ExtServHttpTearoff() = default;
HRESULT WINAPI ExtServHttpTearoff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI ExtServHttpTearoff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI ExtServHttpTearoff::Release() { return owner_->Release(); }
HRESULT WINAPI ExtServHttpTearoff::BeginningTransaction(const WCHAR *szURL, const WCHAR *szHeaders, DWORD dwReserved, WCHAR **pszAdditionalHeaders)
{
    (void)szURL; (void)szHeaders; (void)dwReserved;
    if (!pszAdditionalHeaders || !tt::com_clear(pszAdditionalHeaders)) return E_INVALIDARG_;
    pthread_mutex_lock(&owner_->lock_);
    bool hh = owner_->has_headers_;
    std::u16string h = owner_->headers_;
    pthread_mutex_unlock(&owner_->lock_);
    if (hh) return publish_co_u16(pszAdditionalHeaders, h);
    return S_OK;
}
HRESULT WINAPI ExtServHttpTearoff::OnResponse(DWORD dwResponseCode, const WCHAR *szResponseHeaders, const WCHAR *szRequestHeaders, WCHAR **pszAdditionalRequestHeaders)
{
    (void)dwResponseCode; (void)szResponseHeaders; (void)szRequestHeaders;
    if (!pszAdditionalRequestHeaders || !tt::com_clear(pszAdditionalRequestHeaders))
        return S_OK;
    pthread_mutex_lock(&owner_->lock_);
    bool hh = owner_->has_resp_headers_;
    std::u16string h = owner_->resp_headers_;
    pthread_mutex_unlock(&owner_->lock_);
    if (hh) return publish_co_u16(pszAdditionalRequestHeaders, h);
    return S_OK;
}

/* ================================================================== Class factories */

HRESULT make_std_hlink(const GUID &iid, void **out)
{
    StdHlink *hl = new (std::nothrow) StdHlink();
    if (!hl) return E_OUTOFMEMORY_;
    HRESULT hr = hl->QueryInterface(iid, out);
    hl->Release();
    return hr;
}

HRESULT make_std_browse_ctx(const GUID &iid, void **out)
{
    StdHlinkBrowseContext *bc = new (std::nothrow) StdHlinkBrowseContext();
    if (!bc) return E_OUTOFMEMORY_;
    HRESULT hr = bc->QueryInterface(iid, out);
    bc->Release();
    return hr;
}

class HlinkClassFactory final : public tt::Com<HlinkClassFactory, IClassFactory_hl> {
    HRESULT (*ctor_)(const GUID &, void **);
public:
    explicit HlinkClassFactory(HRESULT (*ctor)(const GUID &, void **)) : ctor_(ctor) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IClassFactory_hl }); }
    HRESULT WINAPI CreateInstance(tt::IUnknown *pUnkOuter, const GUID &riid, void **ppvObject) override
    {
        if (!ppvObject) return E_POINTER;
        if (!zero_out(ppvObject)) return E_POINTER;
        if (pUnkOuter) return CLASS_E_NOAGG_;
        return ctor_(riid, ppvObject);
    }
    HRESULT WINAPI LockServer(BOOL fLock) override
    {
        if (fLock) __atomic_add_fetch(&g_hlink_locks, 1, __ATOMIC_RELAXED);
        else __atomic_sub_fetch(&g_hlink_locks, 1, __ATOMIC_RELAXED);
        return S_OK;
    }
};

} /* anonymous namespace */

/* ================================================================== Public Exports */

static bool hl_com_inited()
{
    auto get_apt = HL_API("ole32", "CoGetApartmentType", HRESULT (WINAPI *)(int *, int *));
    if (!get_apt) return true;
    int t = 0, q = 0;
    return get_apt(&t, &q) == S_OK;
}

static bool hl_valid_com(const void *p)
{
    return tt_probe_com_iface(p, 3, true);
}

static void hold_co_hl(tt::CallRefs &refs, void *p)
{
    if (p) refs.hold(p, co_free_hl);
}

static WINAPI HRESULT tt_HlinkCreateFromMoniker(ttcom::IMoniker *pimkTrgt, const WCHAR *pwzLocation,
                                                const WCHAR *pwzFriendlyName, IHlinkSite_hl *pihlsite,
                                                DWORD dwSiteData, tt::IUnknown *piunkOuter,
                                                const GUID *riid, void **ppvObj)
{
    if (!ppvObj || !tt::com_clear(ppvObj)) return E_INVALIDARG_;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
    if (pimkTrgt && !hl_valid_com(pimkTrgt)) return E_INVALIDARG_;
    if (pihlsite && !hl_valid_com(pihlsite)) return E_INVALIDARG_;
    if (!hl_com_inited()) return (HRESULT)0x800401F0u /* CO_E_NOTINITIALIZED */;
    if (piunkOuter) return CLASS_E_NOAGG_;
    GUID iid;
    memcpy(&iid, riid, sizeof iid);

    tt::CallRefs refs;
    StdHlink *hl = new (std::nothrow) StdHlink();
    if (!hl) return E_OUTOFMEMORY;
    hold_com_hl(refs, hl);
    HRESULT hr = hl->SetMonikerReference(HLINKSETF_TARGET_ | HLINKSETF_LOCATION_, pimkTrgt, pwzLocation);
    if (SUCCEEDED(hr) && pwzFriendlyName) hr = hl->SetFriendlyName(pwzFriendlyName);
    if (SUCCEEDED(hr) && pihlsite) hr = hl->SetHlinkSite(pihlsite, dwSiteData);
    if (SUCCEEDED(hr)) hr = hl->QueryInterface(iid, ppvObj);
    return hr;
}

static WINAPI HRESULT tt_HlinkCreateFromString(const WCHAR *pwzTarget, const WCHAR *pwzLocation,
                                               const WCHAR *pwzFriendlyName, IHlinkSite_hl *pihlsite,
                                               DWORD dwSiteData, tt::IUnknown *piunkOuter,
                                               const GUID *riid, void **ppvObj)
{
    if (!ppvObj || !tt::com_clear(ppvObj)) return E_INVALIDARG_;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
    if (pihlsite && !hl_valid_com(pihlsite)) return E_INVALIDARG_;
    if (!hl_com_inited()) return (HRESULT)0x800401F0u /* CO_E_NOTINITIALIZED */;
    if (piunkOuter) return CLASS_E_NOAGG_;
    GUID iid;
    memcpy(&iid, riid, sizeof iid);

    tt::CallRefs refs;
    StdHlink *hl = new (std::nothrow) StdHlink();
    if (!hl) return E_OUTOFMEMORY;
    hold_com_hl(refs, hl);
    HRESULT hr = S_OK;
    {
        std::u16string tgt_s, loc_s;
        bool has_tgt = false, has_loc = false;
        if (pwzTarget) {
            if (!read_guest_wstr_hl(pwzTarget, tgt_s)) return E_INVALIDARG_;
            size_t hash = tgt_s.find('#');
            if (hash != std::u16string::npos) {
                if (!pwzLocation) {
                    loc_s = tgt_s.substr(hash + 1);
                    has_loc = true;
                }
                if (hash > 0) {
                    tgt_s.resize(hash);
                    has_tgt = true;
                } else {
                    tgt_s.clear();
                }
            } else {
                has_tgt = true;
            }
        }
        if (pwzLocation) {
            if (!read_guest_wstr_hl(pwzLocation, loc_s)) return E_INVALIDARG_;
            has_loc = true;
        }
        hr = hl->SetStringReference(HLINKSETF_TARGET_ | HLINKSETF_LOCATION_,
                                    has_tgt ? (const WCHAR *)tgt_s.c_str() : nullptr,
                                    has_loc ? (const WCHAR *)loc_s.c_str() : nullptr);
    }
    if (SUCCEEDED(hr) && pwzFriendlyName) hr = hl->SetFriendlyName(pwzFriendlyName);
    if (SUCCEEDED(hr) && pihlsite) hr = hl->SetHlinkSite(pihlsite, dwSiteData);
    if (SUCCEEDED(hr)) hr = hl->QueryInterface(iid, ppvObj);
    return hr;
}

static bool extract_url_from_data_object(IDataObject_hl *pDataObj, std::u16string &url_out)
{
    if (!pDataObj || !tt_probe_com_slots(pDataObj, {3})) return false;
    auto regcf = HL_API("user32", "RegisterClipboardFormatA", UINT (WINAPI *)(const char *));
    auto relstg = HL_API("ole32", "ReleaseStgMedium", void (WINAPI *)(STGMEDIUM_hl *));

    WORD cf_urlw = regcf ? (WORD)regcf("UniformResourceLocatorW") : 0;
    WORD cf_urla = regcf ? (WORD)regcf("UniformResourceLocator") : 0;
    WORD fmts[4] = { cf_urlw, 13 /* CF_UNICODETEXT */, cf_urla, 1 /* CF_TEXT */ };

    for (WORD cf : fmts) {
        if (!cf) continue;
        FORMATETC_hl fe = { cf, nullptr, 1 /* DVASPECT_CONTENT */, -1, 1 /* TYMED_HGLOBAL */ };
        STGMEDIUM_hl stg = {};
        HRESULT ghr;
        { tt::AppCall app; ghr = pDataObj->GetData(&fe, &stg); }
        if (SUCCEEDED(ghr)) {
            bool ok = false;
            if (stg.tymed == 1 && stg.h) {
                SIZE_T sz = tt_GlobalSize(stg.h);
                void *ptr = tt_GlobalLock(stg.h);
                if (ptr && sz > 0 && tt_mem_readable(ptr, sz)) {
                    tt::TryBuf snap;
                    if (snap.resize((size_t)sz) && tt_peek_copy(snap.bytes(), ptr, (size_t)sz)) {
                        if (cf == cf_urlw || cf == 13) {
                            size_t nchars = snap.size() / sizeof(WCHAR);
                            const WCHAR *ws = reinterpret_cast<const WCHAR *>(snap.bytes());
                            size_t len = 0;
                            while (len < nchars && ws[len] != 0) len++;
                            if (len > 0 && tt::try_str_reset_resize(url_out, len)) {
                                memcpy(&url_out[0], ws, len * sizeof(WCHAR));
                                ok = true;
                            }
                        } else {
                            size_t limit = snap.size();
                            const char *as = snap.data();
                            size_t len = 0;
                            while (len < limit && as[len] != 0) len++;
                            if (len > 0 && tt_acp_to_u16(as, len, url_out) && !url_out.empty()) ok = true;
                        }
                    }
                }
                if (ptr) tt_GlobalUnlock(stg.h);
            }
            if (relstg) relstg(&stg);
            if (ok) return true;
        }
    }
    return false;
}

static WINAPI HRESULT tt_HlinkQueryCreateFromData(IDataObject_hl *piDataObj)
{
    if (!piDataObj || !tt_probe_com_slots(piDataObj, {5})) return E_INVALIDARG_;
    auto regcf = HL_API("user32", "RegisterClipboardFormatA", UINT (WINAPI *)(const char *));
    WORD cf_urlw = regcf ? (WORD)regcf("UniformResourceLocatorW") : 0;
    WORD cf_urla = regcf ? (WORD)regcf("UniformResourceLocator") : 0;
    WORD fmts[4] = { cf_urlw, 13 /* CF_UNICODETEXT */, cf_urla, 1 /* CF_TEXT */ };
    for (WORD cf : fmts) {
        if (!cf) continue;
        FORMATETC_hl fe = { cf, nullptr, 1, -1, 1 };
        HRESULT qhr;
        { tt::AppCall app; qhr = piDataObj->QueryGetData(&fe); }
        if (qhr == S_OK) return S_OK;
    }
    return S_FALSE;
}

static WINAPI HRESULT tt_HlinkCreateFromData(IDataObject_hl *piDataObj, IHlinkSite_hl *pihlsite,
                                             DWORD dwSiteData, tt::IUnknown *piunkOuter,
                                             const GUID *riid, void **ppvObj)
{
    if (!ppvObj || !tt::com_clear(ppvObj)) return E_INVALIDARG_;
    if (!piDataObj || !tt_probe_com_slots(piDataObj, {3}) || !riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
    if (pihlsite && !hl_valid_com(pihlsite)) return E_INVALIDARG_;
    tt::CallRefs refs;
    std::u16string *url = hold_u16_hl(refs);
    if (!url) return E_OUTOFMEMORY_;
    if (!extract_url_from_data_object(piDataObj, *url)) return (HRESULT)0x80040064; /* DV_E_FORMATETC */
    return tt_HlinkCreateFromString((const WCHAR *)url->c_str(), nullptr, nullptr, pihlsite, dwSiteData, piunkOuter, riid, ppvObj);
}

static WINAPI HRESULT tt_HlinkCreateBrowseContext(tt::IUnknown *piunkOuter, const GUID *riid, void **ppvObj)
{
    if (!ppvObj || !tt::com_clear(ppvObj)) return E_INVALIDARG_;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
    if (!hl_com_inited()) return (HRESULT)0x800401F0u /* CO_E_NOTINITIALIZED */;
    if (piunkOuter) return CLASS_E_NOAGG_;
    GUID iid;
    memcpy(&iid, riid, sizeof iid);
    return make_std_browse_ctx(iid, ppvObj);
}

static WINAPI HRESULT tt_HlinkClone(IHlink_hl *pihl, const GUID *riid, IHlinkSite_hl *pihlsiteForClone,
                                    DWORD dwSiteData, void **ppvObj)
{
    if (!ppvObj || !tt::com_clear(ppvObj)) return E_INVALIDARG_;
    if (!pihl || !tt_probe_com_slots(pihl, {6, 10, 12, 16}) || !riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
    if (pihlsiteForClone && !hl_valid_com(pihlsiteForClone)) return E_INVALIDARG_;
    GUID iid;
    memcpy(&iid, riid, sizeof iid);

    tt::CallRefs refs;
    ttcom::IMoniker *mk = nullptr, *clone_mk = nullptr;
    WCHAR *loc = nullptr, *fn = nullptr, *frame = nullptr, *params = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = pihl->GetMonikerReference(HLINKGETREF_DEFAULT_, &mk, &loc); }
    if (FAILED(hr)) return hr;
    if (mk) hold_com_hl(refs, mk);
    if (loc) hold_co_hl(refs, loc);

    if (mk) {
        auto csh = HL_API("ole32", "CreateStreamOnHGlobal", HRESULT (WINAPI *)(HANDLE, BOOL, IStream_hl **));
        auto save = HL_API("ole32", "OleSaveToStream", HRESULT (WINAPI *)(tt::IUnknown *, IStream_hl *));
        auto load = HL_API("ole32", "OleLoadFromStream", HRESULT (WINAPI *)(IStream_hl *, const GUID *, void **));
        HRESULT chr = E_FAIL_;
        if (csh && save && load && hl_valid_com(mk)) {
            IStream_hl *stm = nullptr;
            chr = csh(nullptr, TRUE, &stm);
            if (SUCCEEDED(chr) && stm) {
                hold_com_hl(refs, stm);
                chr = save(mk, stm);
                if (SUCCEEDED(chr)) chr = tt_istream_seek(stm, 0, 0);
                if (SUCCEEDED(chr)) chr = load(stm, &IID_IMoniker_hl, (void **)&clone_mk);
                if (SUCCEEDED(chr) && clone_mk) hold_com_hl(refs, clone_mk);
                refs.undo(stm);
            }
        }
        refs.undo(mk);
        if (FAILED(chr)) return chr;
    }

    { tt::AppCall app; pihl->GetFriendlyName(0, &fn); }
    if (fn) hold_co_hl(refs, fn);
    { tt::AppCall app; pihl->GetTargetFrameName(&frame); }
    if (frame) hold_co_hl(refs, frame);
    { tt::AppCall app; pihl->GetAdditionalParams(&params); }
    if (params) hold_co_hl(refs, params);

    IHlink_hl *nhl = nullptr;
    hr = tt_HlinkCreateFromMoniker(clone_mk, loc, fn, pihlsiteForClone, dwSiteData, nullptr, &IID_IHlink_hl, (void **)&nhl);
    if (SUCCEEDED(hr) && nhl) {
        hold_com_hl(refs, nhl);
        if (frame) nhl->SetTargetFrameName(frame);
        if (params) nhl->SetAdditionalParams(params);
        void *res = nullptr;
        hr = nhl->QueryInterface(iid, &res);
        if (SUCCEEDED(hr)) return tt::com_publish_guest_owned(ppvObj, static_cast<tt::IUnknown *>(res));
    }
    return hr;
}

static WINAPI HRESULT tt_HlinkNavigate(IHlink_hl *pihl, IHlinkFrame_hl *pihlframe, DWORD grfHLNF,
                                       ttcom::IBindCtx *pbc, IBindStatusCallback_hl *pibsc,
                                       IHlinkBrowseContext_hl *pihlbc)
{
    if (pihlframe) {
        if (!tt_probe_com_slots(pihlframe, {5})) return E_INVALIDARG_;
        tt::AppCall app;
        return pihlframe->Navigate(grfHLNF, pbc, pibsc, pihl);
    }
    if (pihl) {
        if (!tt_probe_com_slots(pihl, {14})) return E_INVALIDARG_;
        tt::AppCall app;
        return pihl->Navigate(grfHLNF, pbc, pibsc, pihlbc);
    }
    return S_OK;
}

static WINAPI HRESULT tt_HlinkNavigateToStringReference(const WCHAR *pwzTarget, const WCHAR *pwzLocation,
                                                        IHlinkSite_hl *pihlsite, DWORD dwSiteData,
                                                        IHlinkFrame_hl *pihlframe, DWORD grfHLNF,
                                                        ttcom::IBindCtx *pibc, IBindStatusCallback_hl *pibsc,
                                                        IHlinkBrowseContext_hl *pihlbc)
{
    if (!hl_com_inited()) return (HRESULT)0x800401F0u /* CO_E_NOTINITIALIZED */;
    if ((pihlsite && !hl_valid_com(pihlsite)) || (pihlframe && !tt_probe_com_slots(pihlframe, {5})) ||
        (pibc && !hl_valid_com(pibc)) || (pibsc && !hl_valid_com(pibsc)) ||
        (pihlbc && !hl_valid_com(pihlbc)))
        return E_INVALIDARG_;
    tt::CallRefs refs;
    IHlink_hl *hl = nullptr;
    HRESULT hr = tt_HlinkCreateFromString(pwzTarget, pwzLocation, nullptr, pihlsite, dwSiteData, nullptr,
                                          &IID_IHlink_hl, (void **)&hl);
    if (SUCCEEDED(hr) && hl) {
        hold_com_hl(refs, hl);
        hr = tt_HlinkNavigate(hl, pihlframe, grfHLNF, pibc, pibsc, pihlbc);
    }
    return hr;
}

static WINAPI HRESULT tt_HlinkOnNavigate(IHlinkFrame_hl *pihlframe, IHlinkBrowseContext_hl *pihlbc,
                                         DWORD grfHLNF, ttcom::IMoniker *pimkTarget, const WCHAR *pwzLocation,
                                         const WCHAR *pwzFriendlyName, ULONG *puHLID)
{
    if (!pihlbc || !tt_probe_com_slots(pihlbc, {9})) return E_INVALIDARG_;
    if (pihlframe && !tt_probe_com_slots(pihlframe, {6})) return E_INVALIDARG_;
    HRESULT hr;
    { tt::AppCall app; hr = pihlbc->OnNavigateHlink(grfHLNF, pimkTarget, pwzLocation, pwzFriendlyName, puHLID); }
    if (SUCCEEDED(hr) && pihlframe) { tt::AppCall app; hr = pihlframe->OnNavigate(grfHLNF, pimkTarget, pwzLocation, pwzFriendlyName, 0); }
    return hr;
}

static WINAPI HRESULT tt_HlinkUpdateStackItem(IHlinkFrame_hl *pihlframe, IHlinkBrowseContext_hl *pihlbc,
                                              ULONG uHLID, ttcom::IMoniker *pimkTrgt,
                                              const WCHAR *pwzLocation, const WCHAR *pwzFriendlyName)
{
    if (!pihlframe && !pihlbc) return E_INVALIDARG_;
    if (pihlframe) {
        if (!tt_probe_com_slots(pihlframe, {7})) return E_INVALIDARG_;
        tt::AppCall app;
        return pihlframe->UpdateHlink(uHLID, pimkTrgt, pwzLocation, pwzFriendlyName);
    }
    if (!tt_probe_com_slots(pihlbc, {10})) return E_INVALIDARG_;
    tt::AppCall app;
    return pihlbc->UpdateHlink(uHLID, pimkTrgt, pwzLocation, pwzFriendlyName);
}

static WINAPI HRESULT tt_HlinkResolveMonikerForData(ttcom::IMoniker *pimkReference, DWORD reserved,
                                                    ttcom::IBindCtx *pibc, ULONG cFmtetc, FORMATETC_hl *rgFmtetc,
                                                    IBindStatusCallback_hl *pibsc, ttcom::IMoniker *pimkBase)
{
    (void)reserved; (void)cFmtetc; (void)rgFmtetc;
    if (!hl_valid_com(pimkReference) || !hl_valid_com(pibc)) return E_INVALIDARG_;
    if ((pibsc && !hl_valid_com(pibsc)) || (pimkBase && !hl_valid_com(pimkBase))) return E_INVALIDARG_;

    if (pibsc) {
        auto rbsc = HL_API("urlmon", "RegisterBindStatusCallback", HRESULT (WINAPI *)(ttcom::IBindCtx *, IBindStatusCallback_hl *, IBindStatusCallback_hl **, DWORD));
        if (rbsc) {
            HRESULT hr = rbsc(pibc, pibsc, nullptr, 0);
            if (FAILED(hr)) return hr;
        }
    }

    tt::CallRefs refs;
    ttcom::IMoniker *target = pimkReference;
    ttcom::IMoniker *composed = nullptr;
    if (pimkBase && tt_probe_com_slots(pimkBase, {11})) {
        HRESULT chr;
        { tt::AppCall app; chr = pimkBase->ComposeWith(pimkReference, FALSE, &composed); }
        if (SUCCEEDED(chr) && composed) {
            hold_com_hl(refs, composed);
            target = composed;
        }
    }

    probe_moniker_absolute(target, false);
    if (!tt_probe_com_slots(target, {9})) return E_INVALIDARG_;
    tt::IUnknown *obj = nullptr;
    HRESULT hr = with_sg(IID_IUnknown, [&](const GUID &g) { tt::AppCall app; return target->BindToStorage(pibc, nullptr, g, (void **)&obj); });
    if (obj) tt::com_release_safe(obj);
    return hr;
}

static WINAPI HRESULT tt_HlinkParseDisplayName(ttcom::IBindCtx *pibc, const WCHAR *pwzDisplayName,
                                               BOOL fNoForceAbs, ULONG *pcchEaten, ttcom::IMoniker **ppimk)
{
    (void)fNoForceAbs;
    if (!ppimk || !tt_mem_writable(ppimk, sizeof(ttcom::IMoniker *)) ||
        !pcchEaten || !tt_mem_writable(pcchEaten, sizeof(ULONG)))
        return E_INVALIDARG_;
    if (!tt::com_clear(ppimk) || !tt::com_poke_u32_ms(pcchEaten, 0u)) return E_POINTER;
    if (!pwzDisplayName) return E_INVALIDARG_;
    if (pibc && !hl_valid_com(pibc)) return E_INVALIDARG_;

    tt::CallRefs refs;
    std::u16string *name_p = hold_u16_hl(refs);
    if (!name_p) return E_OUTOFMEMORY_;
    std::u16string &name = *name_p;
    if (!read_guest_wstr_hl(pwzDisplayName, name) || name.empty()) return E_INVALIDARG_;

    auto publish_parsed = [&](ttcom::IMoniker *mk, ULONG eaten) -> HRESULT {
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppimk), mk)) {
            if (mk) tt::com_release_safe(mk);
            return E_POINTER;
        }
        if (!tt::com_poke_u32_ms(pcchEaten, eaten)) {
            (void)tt::com_clear(ppimk);
            if (mk) tt::com_release_safe(mk);
            return E_POINTER;
        }
        return S_OK;
    };

    /* file: prefix -> CreateFileMoniker on stripped path */
    if (name.size() >= 5) {
        bool is_file = ((name[0] == 'f' || name[0] == 'F') &&
                        (name[1] == 'i' || name[1] == 'I') &&
                        (name[2] == 'l' || name[2] == 'L') &&
                        (name[3] == 'e' || name[3] == 'E') && name[4] == ':');
        if (is_file) {
            size_t p = 5;
            while (p < name.size() && name[p] == '/') p++;
            std::u16string rest = name.substr(p);
            auto cfm = HL_API("ole32", "CreateFileMoniker", HRESULT (WINAPI *)(const WCHAR *, ttcom::IMoniker **));
            if (cfm) {
                ttcom::IMoniker *mk = nullptr;
                HRESULT hr = cfm((const WCHAR *)rest.c_str(), &mk);
                if (SUCCEEDED(hr)) return publish_parsed(mk, (ULONG)name.size());
                return hr;
            }
        }
    }

    if (pibc) {
        auto mkex = HL_API("urlmon", "MkParseDisplayNameEx", HRESULT (WINAPI *)(ttcom::IBindCtx *, const WCHAR *, ULONG *, ttcom::IMoniker **));
        if (mkex) {
            ULONG eaten = 0;
            ttcom::IMoniker *mk = nullptr;
            HRESULT hr = mkex(pibc, (const WCHAR *)name.c_str(), &eaten, &mk);
            if (SUCCEEDED(hr)) return publish_parsed(mk, eaten);
        }
        auto mkp = HL_API("ole32", "MkParseDisplayName", HRESULT (WINAPI *)(ttcom::IBindCtx *, const WCHAR *, ULONG *, ttcom::IMoniker **));
        if (mkp) {
            ULONG eaten = 0;
            ttcom::IMoniker *mk = nullptr;
            HRESULT hr = mkp(pibc, (const WCHAR *)name.c_str(), &eaten, &mk);
            if (SUCCEEDED(hr)) return publish_parsed(mk, eaten);
        }
    }

    auto cfm = HL_API("ole32", "CreateFileMoniker", HRESULT (WINAPI *)(const WCHAR *, ttcom::IMoniker **));
    if (!cfm) return E_FAIL_;
    ttcom::IMoniker *mk = nullptr;
    HRESULT hr = cfm((const WCHAR *)name.c_str(), &mk);
    if (SUCCEEDED(hr)) return publish_parsed(mk, (ULONG)name.size());
    return hr;
}

static WINAPI HRESULT tt_HlinkGetSpecialReference(ULONG uReference, WCHAR **ppwzReference)
{
    if (!ppwzReference || !tt::com_clear(ppwzReference)) return E_INVALIDARG_;

    const char16_t *val_name = nullptr;
    switch (uReference) {
    case HLSR_HOME_:          val_name = u"Start Page"; break;
    case HLSR_SEARCHPAGE_:    val_name = u"Search Page"; break;
    case HLSR_HISTORYFOLDER_: return E_NOTIMPL;
    default:                  return E_INVALIDARG_;
    }

    auto regget = HL_API("advapi32", "RegGetValueW", LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *));
    if (!regget) return E_FAIL_;

    const HANDLE hkcu = (HANDLE)(ULONG_PTR)0x80000001u;
    static const char16_t kMain[] = u"Software\\Microsoft\\Internet Explorer\\Main";
    DWORD bytes = 0;
    LONG r = regget(hkcu, (const WCHAR *)kMain, (const WCHAR *)val_name, 0x00000002 /* RRF_RT_REG_SZ */, nullptr, nullptr, &bytes);
    if (r != 0 || bytes == 0) return publish_co_u16(ppwzReference, u"about:blank");

    WCHAR *buf = nullptr;
    r = tt_sized_read(bytes, ERROR_MORE_DATA, [&](DWORD &size) {
        if (buf) co_free_hl(buf);
        size_t alloc_sz = 0;
        buf = tt::checked_add((size_t)size, sizeof(WCHAR), &alloc_sz) ? (WCHAR *)tt_CoTaskMemAlloc(alloc_sz) : nullptr;
        if (!buf) return (LONG)ERROR_NOT_ENOUGH_MEMORY;
        memset(buf, 0, alloc_sz);
        return regget(hkcu, (const WCHAR *)kMain, (const WCHAR *)val_name, 0x00000002 /* RRF_RT_REG_SZ */, nullptr, buf, &size);
    });
    if (!buf) return E_OUTOFMEMORY_;
    if (r != 0) {
        co_free_hl(buf);
        return (HRESULT)(0x80070000u | (DWORD)r);
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppwzReference), buf)) {
        co_free_hl(buf);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_HlinkIsShortcut(const WCHAR *pwzFileName)
{
    if (!pwzFileName) return E_INVALIDARG_;
    std::u16string fn;
    if (!read_guest_wstr_hl(pwzFileName, fn)) return E_INVALIDARG_;
    if (fn.size() < 4) return S_FALSE;
    size_t n = fn.size();
    bool eq = (fn[n - 4] == '.' &&
               (fn[n - 3] == 'u' || fn[n - 3] == 'U') &&
               (fn[n - 2] == 'r' || fn[n - 2] == 'R') &&
               (fn[n - 1] == 'l' || fn[n - 1] == 'L'));
    return eq ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_HlinkTranslateURL(const WCHAR *pwzURL, DWORD grfFlags, WCHAR **ppwzTranslatedURL)
{
    if (!ppwzTranslatedURL || !tt::com_clear(ppwzTranslatedURL)) return E_INVALIDARG_;
    if (!pwzURL) return E_INVALIDARG_;

    std::u16string url;
    if (!read_guest_wstr_hl(pwzURL, url)) return E_INVALIDARG_;

    if (has_url_scheme_hl(url)) return S_FALSE;

    std::u16string translated;
    if (is_dos_path_hl(url)) {
        translated = u"file:///";
        for (char16_t c : url) translated.push_back(c == '\\' ? '/' : c);
    } else if (url.size() >= 4 &&
               (url[0] == 'w' || url[0] == 'W') && (url[1] == 'w' || url[1] == 'W') &&
               (url[2] == 'w' || url[2] == 'W') && url[3] == '.') {
        translated = u"http://" + url;
    } else if (url.size() >= 4 &&
               (url[0] == 'f' || url[0] == 'F') && (url[1] == 't' || url[1] == 'T') &&
               (url[2] == 'p' || url[2] == 'P') && url[3] == '.') {
        translated = u"ftp://" + url;
    } else if (url.size() >= 7 &&
               (url[0] == 'g' || url[0] == 'G') && (url[1] == 'o' || url[1] == 'O') &&
               (url[2] == 'p' || url[2] == 'P') && (url[3] == 'h' || url[3] == 'H') &&
               (url[4] == 'e' || url[4] == 'E') && (url[5] == 'r' || url[5] == 'R') && url[6] == '.') {
        translated = u"gopher://" + url;
    } else if (grfFlags & HLTRANSLATEF_DONTAPPLYDEFAULTPREFIX_) {
        return S_FALSE;
    } else {
        translated = u"http://" + url;
    }

    return publish_co_u16(ppwzTranslatedURL, translated);
}

static WINAPI HRESULT tt_HlinkCreateExtensionServices(const WCHAR *pwzAdditionalHeaders, HWND phwnd,
                                                      const WCHAR *pszUsername, const WCHAR *pszPassword,
                                                      tt::IUnknown *piunkOuter, const GUID *riid, void **ppvObj)
{
    if (!ppvObj || !tt::com_clear(ppvObj)) return E_INVALIDARG_;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
    GUID iid;
    memcpy(&iid, riid, sizeof iid);
    if (piunkOuter && !(iid == IID_IUnknown)) return E_INVALIDARG_;

    ExtensionServicesObj *obj = new (std::nothrow) ExtensionServicesObj();
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->set_headers(pwzAdditionalHeaders);
    if (SUCCEEDED(hr)) hr = obj->set_auth(phwnd, pszUsername, pszPassword);
    if (FAILED(hr)) {
        obj->inner_release();
        return hr;
    }

    return tt::finish_agg(obj, piunkOuter, iid, ppvObj);
}

static WINAPI HRESULT tt_HlinkSetSpecialReference(ULONG uReference, const WCHAR *pwzReference)
{
    const char16_t *val_name = nullptr;
    switch (uReference) {
    case HLSR_HOME_:          val_name = u"Start Page"; break;
    case HLSR_SEARCHPAGE_:    val_name = u"Search Page"; break;
    case HLSR_HISTORYFOLDER_: return E_NOTIMPL;
    default:                  return E_INVALIDARG_;
    }

    std::u16string ref;
    if (pwzReference && !read_guest_wstr_hl(pwzReference, ref)) return E_INVALIDARG_;

    auto regcreate = HL_API("advapi32", "RegCreateKeyExW", LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *));
    auto regset = HL_API("advapi32", "RegSetValueExW", LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD));
    auto regdel = HL_API("advapi32", "RegDeleteValueW", LONG (WINAPI *)(HANDLE, const WCHAR *));
    auto regclose = HL_API("advapi32", "RegCloseKey", LONG (WINAPI *)(HANDLE));
    if (!regcreate || !regset || !regclose) return E_FAIL_;

    const HANDLE hkcu = (HANDLE)(ULONG_PTR)0x80000001u;
    static const char16_t kMain[] = u"Software\\Microsoft\\Internet Explorer\\Main";
    HANDLE hkey = nullptr;
    LONG r = regcreate(hkcu, (const WCHAR *)kMain, 0, nullptr, 0, 0x20006 /* KEY_WRITE */, nullptr, &hkey, nullptr);
    if (r != 0 || !hkey) return (HRESULT)(0x80070000u | (r ? (DWORD)r : 5u));

    if (!pwzReference) {
        r = regdel ? regdel(hkey, (const WCHAR *)val_name) : 0;
        if (r == 2 /* ERROR_FILE_NOT_FOUND */) r = 0;
    } else {
        DWORD bytes = (DWORD)((ref.size() + 1) * sizeof(WCHAR));
        r = regset(hkey, (const WCHAR *)val_name, 0, 1 /* REG_SZ */, (const BYTE *)ref.c_str(), bytes);
    }
    regclose(hkey);
    return r == 0 ? S_OK : (HRESULT)(0x80070000u | (DWORD)r);
}

static WINAPI HRESULT tt_HlinkOnRenameDocument(DWORD dwReserved, IHlinkBrowseContext_hl *pihlbc,
                                               ttcom::IMoniker *pimkOld, ttcom::IMoniker *pimkNew)
{
    (void)dwReserved;
    if (!pihlbc || !pimkOld || !pimkNew) return E_INVALIDARG_;
    if (!tt_mem_readable(pihlbc, sizeof(void *)) ||
        !tt_mem_readable(pimkOld, sizeof(void *)) ||
        !tt_mem_readable(pimkNew, sizeof(void *)))
        return E_INVALIDARG_;
    return S_OK;
}

static WINAPI HRESULT tt_HlinkResolveStringForData(const WCHAR *pwzReference, DWORD reserved,
                                                   ttcom::IBindCtx *pibc, ULONG cFmtetc,
                                                   FORMATETC_hl *rgFmtetc, IBindStatusCallback_hl *pibsc,
                                                   ttcom::IMoniker *pimkBase)
{
    if (!pwzReference) return E_INVALIDARG_;
    tt::CallRefs refs;
    std::u16string *ref = hold_u16_hl(refs);
    if (!ref) return E_OUTOFMEMORY_;
    if (!read_guest_wstr_hl(pwzReference, *ref) || ref->empty()) return E_INVALIDARG_;

    ttcom::IBindCtx *local_bc = nullptr;
    ttcom::IBindCtx *bc = pibc;
    if (!bc) {
        auto cbc = HL_API("ole32", "CreateBindCtx", HRESULT (WINAPI *)(DWORD, ttcom::IBindCtx **));
        if (cbc && SUCCEEDED(cbc(0, &local_bc)) && local_bc) hold_com_hl(refs, local_bc);
        bc = local_bc;
    }

    ttcom::IMoniker *mk = nullptr;
    ULONG eaten = 0;
    HRESULT hr = tt_HlinkParseDisplayName(bc, (const WCHAR *)ref->c_str(), FALSE, &eaten, &mk);
    refs.undo(ref);
    if (SUCCEEDED(hr) && mk) {
        hold_com_hl(refs, mk);
        hr = tt_HlinkResolveMonikerForData(mk, reserved, bc, cFmtetc, rgFmtetc, pibsc, pimkBase);
    }
    return hr;
}

static WINAPI HRESULT tt_OleSaveToStreamEx(tt::IUnknown *piunk, IStream_hl *pistm, BOOL fClearDirty)
{
    if (!tt_probe_com_slots(piunk, {}) || !tt_probe_com_slots(pistm, {4}))
        return E_INVALIDARG_;
    tt::CallRefs refs;
    IPersistStream_hl *ps = nullptr;
    HRESULT hr = with_sg(IID_IPersistStream_hl, [&](const GUID &g) { tt::AppCall app; return piunk->QueryInterface(g, (void **)&ps); });
    if (FAILED(hr) || !ps) return FAILED(hr) ? hr : E_NOINTERFACE;
    hold_com_hl(refs, ps);
    if (!tt_probe_com_slots(ps, {3, 6})) return E_FAIL_;

    GUID clsid{};
    { tt::AppCall app; hr = ps->GetClassID(&clsid); }
    if (SUCCEEDED(hr)) {
        hr = tt_istream_write_exact(pistm, &clsid, sizeof(GUID), nullptr, E_FAIL_);
        if (SUCCEEDED(hr)) { tt::AppCall app; hr = ps->Save(pistm, fClearDirty); }
    }
    return hr;
}

static WINAPI HRESULT tt_HlinkPreprocessMoniker(ttcom::IBindCtx *pibc, ttcom::IMoniker *pimkIn,
                                                ttcom::IMoniker **ppimkOut)
{
    (void)pibc;
    if (!ppimkOut || !tt::com_clear(ppimkOut)) return E_INVALIDARG_;
    if (!tt_probe_com_iface(pimkIn, 3, true)) return E_INVALIDARG_;
    { tt::AppCall app; pimkIn->AddRef(); }
    return tt::com_publish_guest_owned(ppimkOut, pimkIn);
}

static bool w_ieq_hl(char16_t a, char16_t b)
{
    if (a >= 'A' && a <= 'Z') a = (char16_t)(a - 'A' + 'a');
    if (b >= 'A' && b <= 'Z') b = (char16_t)(b - 'A' + 'a');
    return a == b;
}

static WINAPI HRESULT tt_HlinkGetValueFromParams(const WCHAR *pwzParams, const WCHAR *pwzName,
                                                 WCHAR **ppwzValue)
{
    if (!ppwzValue || !tt::com_clear(ppwzValue)) return E_INVALIDARG_;
    if (!pwzParams || !pwzName) return E_INVALIDARG_;

    std::u16string params, name;
    if (!read_guest_wstr_hl(pwzParams, params) || !read_guest_wstr_hl(pwzName, name) || name.empty())
        return E_INVALIDARG_;

    size_t i = 0;
    while (i < params.size()) {
        while (i < params.size() && (params[i] == ' ' || params[i] == '\t' || params[i] == '\r' || params[i] == '\n' || params[i] == '&' || params[i] == ';')) i++;
        if (i >= params.size()) break;
        size_t key_start = i;
        while (i < params.size() && params[i] != '=' && params[i] != ' ' && params[i] != '\t' && params[i] != '\r' && params[i] != '\n') i++;
        size_t key_end = i;
        while (i < params.size() && (params[i] == ' ' || params[i] == '\t')) i++;
        if (key_end == key_start || i >= params.size() || params[i] != '=') return E_INVALIDARG_;
        i++;
        while (i < params.size() && (params[i] == ' ' || params[i] == '\t')) i++;
        /* Win11 hlink!HlinkGetValueFromParams expects ActiveX hyperlink attribute syntax: name="value". */
        if (i >= params.size() || params[i] != '"') return E_INVALIDARG_;
        i++;
        size_t val_start = i;
        while (i < params.size() && params[i] != '"') i++;
        if (i >= params.size()) return E_INVALIDARG_;
        std::u16string val = params.substr(val_start, i - val_start);
        i++;
        if (key_end - key_start == name.size()) {
            bool eq = true;
            for (size_t k = 0; k < name.size(); k++) {
                if (!w_ieq_hl(params[key_start + k], name[k])) { eq = false; break; }
            }
            if (eq) return publish_co_u16(ppwzValue, val);
        }
    }
    return S_FALSE;
}

static std::string u16_to_utf8_hl(const std::u16string &s)
{
    if (s.empty()) return {};
    tt::U8 u((const WCHAR *)s.c_str(), (int)s.size());
    return u.c_str() ? std::string(u.c_str()) : std::string();
}

static std::u16string utf8_to_u16_hl(const std::string &s)
{
    if (s.empty()) return {};
    int need = tt_utf8_to_utf16(s.data(), (int)s.size(), nullptr, 0);
    if (need <= 0) return {};
    std::u16string out((size_t)need, 0);
    int n = tt_utf8_to_utf16(s.data(), (int)s.size(), (WCHAR *)out.data(), need);
    if (n > 0 && n < need) out.resize((size_t)n);
    return out;
}

static WINAPI HRESULT tt_HlinkCreateShortcutFromString(DWORD grfHLSHORTCUTF, const WCHAR *pwzTarget,
                                                       const WCHAR *pwzLocation, const WCHAR *pwzDir,
                                                       const WCHAR *pwzFileName, WCHAR **ppwzShortcutFile,
                                                       DWORD dwReserved)
{
    (void)grfHLSHORTCUTF; (void)dwReserved;
    if (!ppwzShortcutFile || !tt::com_clear(ppwzShortcutFile)) return E_INVALIDARG_;
    if (!pwzTarget || !pwzDir || !pwzFileName) return E_INVALIDARG_;

    std::u16string target, loc, dir, fname;
    if (!read_guest_wstr_hl(pwzTarget, target) || target.empty()) return E_INVALIDARG_;
    if (pwzLocation && !read_guest_wstr_hl(pwzLocation, loc)) return E_INVALIDARG_;
    if (!read_guest_wstr_hl(pwzDir, dir) || dir.empty()) return E_INVALIDARG_;
    if (!read_guest_wstr_hl(pwzFileName, fname) || fname.empty()) return E_INVALIDARG_;

    std::u16string full = dir;
    if (!full.empty() && full.back() != '\\' && full.back() != '/') full.push_back('\\');
    full += fname;
    bool has_url_ext = (full.size() >= 4 &&
                        full[full.size() - 4] == '.' &&
                        w_ieq_hl(full[full.size() - 3], 'u') &&
                        w_ieq_hl(full[full.size() - 2], 'r') &&
                        w_ieq_hl(full[full.size() - 1], 'l'));
    if (!has_url_ext && (grfHLSHORTCUTF & 0x2u /* HLSHORTCUTF_USEFILENAMEFROMFRIENDLYNAME */)) full += u".url";

    std::u16string url = target;
    if (!loc.empty()) { url.push_back('#'); url += loc; }
    std::string content = "[InternetShortcut]\r\nURL=" + u16_to_utf8_hl(url) + "\r\n";
    if (DWORD err = tt_save_file((const WCHAR *)full.c_str(), content.data(), content.size(), 0)) return (HRESULT)(0x80070000u | err);

    return publish_co_u16(ppwzShortcutFile, full);
}

static WINAPI HRESULT tt_HlinkCreateShortcutFromMoniker(DWORD grfHLSHORTCUTF, ttcom::IMoniker *pimkTarget,
                                                        const WCHAR *pwzLocation, const WCHAR *pwzDir,
                                                        const WCHAR *pwzFileName, WCHAR **ppwzShortcutFile,
                                                        DWORD dwReserved)
{
    if (!ppwzShortcutFile || !tt::com_clear(ppwzShortcutFile)) return E_INVALIDARG_;
    if (!pimkTarget || !hl_valid_com(pimkTarget)) return E_INVALIDARG_;
    std::u16string target = moniker_display_name(pimkTarget);
    if (target.empty()) return E_FAIL_;
    return tt_HlinkCreateShortcutFromString(grfHLSHORTCUTF, (const WCHAR *)target.c_str(),
                                            pwzLocation, pwzDir, pwzFileName, ppwzShortcutFile, dwReserved);
}

static WINAPI HRESULT tt_HlinkCreateShortcut(DWORD grfHLSHORTCUTF, IHlink_hl *pihl, const WCHAR *pwzDir,
                                             const WCHAR *pwzFileName, WCHAR **ppwzShortcutFile,
                                             DWORD dwReserved)
{
    if (!ppwzShortcutFile || !tt::com_clear(ppwzShortcutFile)) return E_INVALIDARG_;
    if (!pihl || !tt_probe_com_slots(pihl, {8})) return E_INVALIDARG_;
    tt::CallRefs refs;
    WCHAR *tgt = nullptr;
    WCHAR *loc = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = pihl->GetStringReference(HLINKGETREF_DEFAULT_, &tgt, &loc); }
    if (tgt) hold_co_hl(refs, tgt);
    if (loc) hold_co_hl(refs, loc);
    if (FAILED(hr) || !tgt) return FAILED(hr) ? hr : E_FAIL_;
    return tt_HlinkCreateShortcutFromString(grfHLSHORTCUTF, tgt, loc, pwzDir, pwzFileName, ppwzShortcutFile, dwReserved);
}

static WINAPI HRESULT tt_HlinkResolveShortcutToString(const WCHAR *pwzShortcutFileName,
                                                      WCHAR **ppwzTarget, WCHAR **ppwzLocation)
{
    if ((ppwzTarget && !tt_mem_writable(ppwzTarget, sizeof(*ppwzTarget))) ||
        (ppwzLocation && !tt_mem_writable(ppwzLocation, sizeof(*ppwzLocation))))
        return E_INVALIDARG_;
    if (ppwzTarget && !tt::com_clear(ppwzTarget)) return E_POINTER;
    if (ppwzLocation && !tt::com_clear(ppwzLocation)) return E_POINTER;
    if (!pwzShortcutFileName || (!ppwzTarget && !ppwzLocation)) return E_INVALIDARG_;

    std::u16string fname;
    if (!read_guest_wstr_hl(pwzShortcutFileName, fname) || fname.empty()) return E_INVALIDARG_;
    if (tt_HlinkIsShortcut((const WCHAR *)fname.c_str()) != S_OK) return E_FAIL_;

    auto create_file = HL_API("kernel32", "CreateFileW", HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
    auto read_file = HL_API("kernel32", "ReadFile", BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *));
    auto close_handle = HL_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE));
    if (!create_file || !read_file || !close_handle) return E_FAIL_;

    HANDLE hf = create_file((const WCHAR *)fname.c_str(), 0x80000000u /* GENERIC_READ */, 1 /* FILE_SHARE_READ */,
                            nullptr, 3 /* OPEN_EXISTING */, 0x80, nullptr);
    if (!hf || hf == (HANDLE)(LONG_PTR)-1) {
        DWORD e = tt_get_last_error();
        return (HRESULT)(0x80070000u | (e ? e : 2u));
    }

    tt::TryBuf raw;
    char chunk[2048];
    DWORD got = 0;
    while (read_file(hf, chunk, sizeof(chunk), &got, nullptr) && got > 0) {
        if (got > sizeof(chunk) || !raw.append(chunk, got)) {
            close_handle(hf);
            return E_OUTOFMEMORY_;
        }
    }
    close_handle(hf);
    if (raw.size() && !tt::try_alloc_probe(raw.size())) return E_OUTOFMEMORY_;
    std::string data(raw.data() ? raw.data() : "", raw.size());

    std::string url_line;
    bool in_section = false;
    size_t pos = 0;
    if (data.size() >= 3 && (unsigned char)data[0] == 0xEF &&
        (unsigned char)data[1] == 0xBB && (unsigned char)data[2] == 0xBF)
        pos = 3;
    while (pos < data.size()) {
        size_t eol = data.find('\n', pos);
        if (eol == std::string::npos) eol = data.size();
        std::string line = data.substr(pos, eol - pos);
        pos = (eol < data.size()) ? eol + 1 : data.size();
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
        size_t s0 = 0;
        while (s0 < line.size() && (line[s0] == ' ' || line[s0] == '\t')) s0++;
        line = line.substr(s0);
        if (line.empty() || line[0] == ';') continue;
        if (line.front() == '[' && line.back() == ']') {
            std::string sec = line.substr(1, line.size() - 2);
            for (char &ch : sec) if (ch >= 'A' && ch <= 'Z') ch = (char)(ch - 'A' + 'a');
            in_section = (sec == "internetshortcut");
            continue;
        }
        if (in_section && line.size() >= 4) {
            std::string pfx = line.substr(0, 4);
            for (char &ch : pfx) if (ch >= 'A' && ch <= 'Z') ch = (char)(ch - 'A' + 'a');
            if (pfx == "url=") {
                url_line = line.substr(4);
                break;
            }
        }
    }
    if (url_line.empty()) return E_FAIL_;

    std::u16string full_url = utf8_to_u16_hl(url_line);
    size_t hash = full_url.find('#');
    std::u16string tgt = (hash == std::u16string::npos) ? full_url : full_url.substr(0, hash);
    std::u16string loc = (hash == std::u16string::npos) ? std::u16string() : full_url.substr(hash + 1);

    WCHAR *tgt_dup = nullptr;
    WCHAR *loc_dup = nullptr;
    if (ppwzTarget) {
        tgt_dup = co_dup_u16(tgt);
        if (!tgt_dup) return E_OUTOFMEMORY_;
    }
    if (ppwzLocation && !loc.empty()) {
        loc_dup = co_dup_u16(loc);
        if (!loc_dup) {
            co_free_hl(tgt_dup);
            return E_OUTOFMEMORY_;
        }
    }
    if (ppwzTarget && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppwzTarget), tgt_dup)) {
        co_free_hl(tgt_dup);
        co_free_hl(loc_dup);
        return E_POINTER;
    }
    if (ppwzLocation && loc_dup && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppwzLocation), loc_dup)) {
        if (ppwzTarget) (void)tt::com_clear(ppwzTarget);
        co_free_hl(tgt_dup);
        co_free_hl(loc_dup);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_HlinkResolveShortcutToMoniker(const WCHAR *pwzShortcutFileName,
                                                       ttcom::IMoniker **ppimkTarget,
                                                       WCHAR **ppwzLocation)
{
    if (!ppimkTarget || !tt_mem_writable(ppimkTarget, sizeof(*ppimkTarget)) ||
        (ppwzLocation && !tt_mem_writable(ppwzLocation, sizeof(*ppwzLocation))))
        return E_INVALIDARG_;
    if (!tt::com_clear(ppimkTarget)) return E_POINTER;
    if (ppwzLocation && !tt::com_clear(ppwzLocation)) return E_POINTER;
    WCHAR *tgt = nullptr;
    WCHAR *loc = nullptr;
    HRESULT hr = tt_HlinkResolveShortcutToString(pwzShortcutFileName, &tgt, ppwzLocation ? &loc : nullptr);
    if (FAILED(hr)) return hr;
    std::u16string tgt_u16;
    if (tgt) { read_guest_wstr_hl(tgt, tgt_u16); co_free_hl(tgt); }
    ttcom::IMoniker *mk = nullptr;
    hr = create_moniker_from_string_hl(tgt_u16, &mk);
    if (FAILED(hr)) {
        if (loc) co_free_hl(loc);
        return hr;
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppimkTarget), mk)) {
        if (mk) tt::com_release_safe(mk);
        if (loc) co_free_hl(loc);
        return E_POINTER;
    }
    if (ppwzLocation && loc && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppwzLocation), loc)) {
        (void)tt::com_clear(ppimkTarget);
        if (mk) tt::com_release_safe(mk);
        co_free_hl(loc);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_HlinkResolveShortcut(const WCHAR *pwzShortcutFileName, IHlinkSite_hl *pihlsite,
                                              DWORD dwSiteData, tt::IUnknown *piunkOuter,
                                              const GUID *riid, void **ppvObj)
{
    if (!ppvObj || !tt::com_clear(ppvObj)) return E_INVALIDARG_;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
    tt::CallRefs refs;
    WCHAR *tgt = nullptr;
    WCHAR *loc = nullptr;
    HRESULT hr = tt_HlinkResolveShortcutToString(pwzShortcutFileName, &tgt, &loc);
    if (FAILED(hr)) return hr;
    if (tgt) hold_co_hl(refs, tgt);
    if (loc) hold_co_hl(refs, loc);
    return tt_HlinkCreateFromString(tgt, loc, nullptr, pihlsite, dwSiteData, piunkOuter, riid, ppvObj);
}

static WINAPI HRESULT tt_hlink_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt::com_clear(ppv)) return E_INVALIDARG_;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG_;
    GUID clsid, iid;
    memcpy(&clsid, rclsid, sizeof clsid);
    memcpy(&iid, riid, sizeof iid);

    HlinkClassFactory *cf = nullptr;
    if (clsid == CLSID_StdHlink_) cf = new (std::nothrow) HlinkClassFactory(make_std_hlink);
    else if (clsid == CLSID_StdHlinkBrowseCtx_) cf = new (std::nothrow) HlinkClassFactory(make_std_browse_ctx);
    else return CLASS_E_CLASSNOTAVAIL_;
    if (!cf) return E_OUTOFMEMORY;

    HRESULT hr = cf->QueryInterface(iid, ppv);
    cf->Release();
    return hr;
}

static WINAPI HRESULT tt_hlink_DllCanUnloadNow()
{
    return __atomic_load_n(&g_hlink_locks, __ATOMIC_ACQUIRE) == 0 ? S_OK : S_FALSE;
}

TT_COM_CLASS(hlink_std_hlink, CLSID_StdHlink_, make_std_hlink)
TT_COM_CLASS(hlink_std_browse_ctx, CLSID_StdHlinkBrowseCtx_, make_std_browse_ctx)

TT_EXPORTS("hlink", hlink,
    TT_X(HlinkCreateFromMoniker),
    TT_X(HlinkCreateFromString),
    TT_X(HlinkCreateFromData),
    TT_X(HlinkQueryCreateFromData),
    TT_X(HlinkCreateBrowseContext),
    TT_X(HlinkClone),
    TT_X(HlinkNavigateToStringReference),
    TT_X(HlinkNavigate),
    TT_X(HlinkOnNavigate),
    TT_X(HlinkUpdateStackItem),
    TT_X(HlinkResolveMonikerForData),
    TT_X(HlinkParseDisplayName),
    TT_X(HlinkGetSpecialReference),
    TT_X(HlinkSetSpecialReference),
    TT_X(HlinkIsShortcut),
    TT_X(HlinkTranslateURL),
    TT_X(HlinkCreateExtensionServices),
    TT_X(HlinkOnRenameDocument),
    TT_X(HlinkResolveStringForData),
    TT_X(OleSaveToStreamEx),
    TT_X(HlinkCreateShortcut),
    TT_X(HlinkResolveShortcut),
    TT_X(HlinkResolveShortcutToString),
    TT_X(HlinkCreateShortcutFromString),
    TT_X(HlinkGetValueFromParams),
    TT_X(HlinkCreateShortcutFromMoniker),
    TT_X(HlinkResolveShortcutToMoniker),
    TT_X(HlinkPreprocessMoniker),
    { "DllGetClassObject", (void *)tt_hlink_DllGetClassObject },
    { "DllCanUnloadNow", (void *)tt_hlink_DllCanUnloadNow })
