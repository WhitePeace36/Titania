/*
 * Trident ActiveScript Host (mshtml_script.cpp)
 *
 * Implements IActiveScriptSite / IActiveScriptSiteWindow / IActiveScriptSiteInterruptPoll /
 * IActiveScriptSiteDebug / IActiveScriptSiteUIControl / IServiceProvider hosting Titania's
 * JScript, VBScript, and registered custom ActiveScript engines for inline <script>,
 * window.execScript(), setTimeout/setInterval strings, inline on* handlers, and javascript: URLs.
 */

#include "mshtml_internal.h"
#include "util/unwind_undo.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/ascii.h"
#include "util/com_box.h"
#include "util/guest_probe.h"
#include "util/stack_room.h"
#include "util/try_shared.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#include "util/sysv_lock.h"

#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

namespace tt_mshtml {

/* ================================================================== GUIDs & COM Interfaces */

#define SCR_GUID(name, l, w1, w2, b1,b2,b3,b4,b5,b6,b7,b8) \
    static constexpr GUID name = { l, w1, w2, { b1,b2,b3,b4,b5,b6,b7,b8 } }

SCR_GUID(CLSID_JScript_s,          0xF414C260, 0x6AC0, 0x11CF, 0xB6,0xD1, 0x00,0xAA,0x00,0xBB,0xBB,0x58);
SCR_GUID(CLSID_VBScript_s,         0xB54F3741, 0x5B07, 0x11CF, 0xA4,0xB0, 0x00,0xAA,0x00,0x4A,0x55,0xE8);

SCR_GUID(IID_IActiveScript_s,              0xBB1A2AE1, 0xA4F9, 0x11CF, 0x8F,0x20, 0x00,0x80,0x5F,0x2C,0xD0,0x64);
SCR_GUID(IID_IActiveScriptSite_s,          0xDB01A1E3, 0xA42B, 0x11CF, 0x8F,0x20, 0x00,0x80,0x5F,0x2C,0xD0,0x64);
SCR_GUID(IID_IActiveScriptSiteWindow_s,    0xD10F6761, 0x83E9, 0x11CF, 0x8F,0x20, 0x00,0x80,0x5F,0x2C,0xD0,0x64);
SCR_GUID(IID_IActiveScriptSiteInterruptPoll_s, 0x539698A0, 0xCDCA, 0x11CF, 0xA5,0xEB, 0x00,0xAA,0x00,0x47,0xA0,0x63);
SCR_GUID(IID_IActiveScriptSiteUIControl_s, 0xAEDAE97E, 0xD7EE, 0x4796, 0xB9,0x60, 0x7F,0x09,0x2A,0xE8,0x44,0xAB);
SCR_GUID(IID_IActiveScriptProperty_s,      0x4954E0D0, 0xFBC7, 0x11D1, 0x84,0x10, 0x00,0x60,0x08,0xC3,0xFB,0xFC);
SCR_GUID(IID_IActiveScriptGC_s,            0x6AA2C4A0, 0x2B53, 0x11D4, 0xA2,0xA0, 0x00,0x10,0x4B,0xD3,0x50,0x90);
SCR_GUID(IID_IObjectSafety_s,              0xCB5BDC81, 0x93C1, 0x11CF, 0x8F,0x20, 0x00,0x80,0x5F,0x2C,0xD0,0x64);
SCR_GUID(IID_IServiceProvider_s,           0x6D5140C1, 0x7436, 0x11CE, 0x80,0x34, 0x00,0xAA,0x00,0x60,0x09,0xFA);
SCR_GUID(IID_IDispatch_s,                  0x00020400, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
SCR_GUID(IID_IDispatchEx_s,                0xA6EF9860, 0xC720, 0x11D0, 0x93,0x37, 0x00,0xA0,0xC9,0x0D,0xCA,0xA9);
SCR_GUID(IID_IHTMLWindow2_s,               0x332C4427, 0x26CB, 0x11D0, 0xB4,0x83, 0x00,0xC0,0x4F,0xD9,0x01,0x19);
SCR_GUID(IID_IInternetHostSecurityManager_s, 0x3AF280B6, 0xCB3F, 0x11D0, 0x89,0x1E, 0x00,0xC0,0x4F,0xB6,0xBF,0xC4);
SCR_GUID(IID_IOleCommandTarget_s,            0xB722BCCB, 0x4E68, 0x101B, 0xA2,0xBC, 0x00,0xAA,0x00,0x40,0x47,0x70);

#if defined(__x86_64__)
SCR_GUID(IID_IActiveScriptParse_s,          0xC7EF7658, 0xE1EE, 0x480E, 0x97,0xEA, 0xD5,0x2C,0xB4,0xD7,0x6D,0x17);
SCR_GUID(IID_IActiveScriptParseProcedure2_s,0xFE7C4271, 0x210C, 0x448D, 0x9F,0x54, 0x76,0xDA,0xB7,0x04,0x7B,0x28);
SCR_GUID(IID_IActiveScriptSiteDebug_s,      0xD6B96B0A, 0x7463, 0x402C, 0x92,0xAC, 0x89,0x98,0x42,0x26,0x94,0x2F);
#else
SCR_GUID(IID_IActiveScriptParse_s,          0xBB1A2AE2, 0xA4F9, 0x11CF, 0x8F,0x20, 0x00,0x80,0x5F,0x2C,0xD0,0x64);
SCR_GUID(IID_IActiveScriptParseProcedure2_s,0x71EE5B20, 0xFB04, 0x11D1, 0xB3,0xA8, 0x00,0xA0,0xC9,0x11,0xE8,0xB2);
SCR_GUID(IID_IActiveScriptSiteDebug_s,      0x51973C11, 0xCB0C, 0x11D0, 0xB5,0xC9, 0x00,0xA0,0x24,0x4A,0x0E,0x7A);
#endif

static constexpr DWORD kScriptStateInitialized  = 5;
static constexpr DWORD kScriptStateStarted      = 1;
static constexpr DWORD kScriptStateConnected    = 2;
static constexpr DWORD kScriptStateDisconnected = 3;

static constexpr DWORD kScriptItemIsVisible     = 0x00000002u;
static constexpr DWORD kScriptItemIsSource      = 0x00000004u;
static constexpr DWORD kScriptItemGlobalMembers = 0x00000008u;

static constexpr DWORD kScriptTextIsVisible          = 0x00000002u;
static constexpr DWORD kScriptTextHostManagesSource  = 0x00000080u;
static constexpr DWORD kScriptPropInvokeVersioning   = 0x00004000u;
static constexpr DWORD kScriptPropHackTridentEvSink  = 0x70000001u;
static constexpr DWORD kScriptPropAbbrevGlobalRes    = 0x70000002u;

static constexpr DWORD kSafeForUntrustedCaller       = 0x00000001u;
static constexpr DWORD kSafeForUntrustedData         = 0x00000002u;
static constexpr DWORD kIfaceUsesDispEx              = 0x00000004u;
static constexpr DWORD kIfaceUsesSecurityManager     = 0x00000008u;

static constexpr HRESULT kCoEClassString  = (HRESULT)0x800401F3u;
static constexpr HRESULT kDispEUnknown_s  = (HRESULT)0x80020006u;
static constexpr HRESULT kDispEMember_s   = (HRESULT)0x80020003u;
static constexpr HRESULT kTypeEElementNotFound = (HRESULT)0x8002802Bu;

/* Named namespace (never anonymous) so GCC IPA never devirtualizes guest COM calls. */
struct IActiveScriptSite_s : tt::IUnknown {
    virtual HRESULT WINAPI GetLCID(LCID *plcid) = 0;
    virtual HRESULT WINAPI GetItemInfo(const WCHAR *pstrName, DWORD dwReturnMask, tt::IUnknown **ppiunkItem, ::ITypeInfo **ppti) = 0;
    virtual HRESULT WINAPI GetDocVersionString(BSTR *pbstrVersion) = 0;
    virtual HRESULT WINAPI OnScriptTerminate(const VARIANT *pvarResult, const EXCEPINFO *pexcepinfo) = 0;
    virtual HRESULT WINAPI OnStateChange(DWORD ssScriptState) = 0;
    virtual HRESULT WINAPI OnScriptError(tt::IUnknown *pscripterror) = 0;
    virtual HRESULT WINAPI OnEnterScript() = 0;
    virtual HRESULT WINAPI OnLeaveScript() = 0;
};

struct IActiveScriptSiteWindow_s : tt::IUnknown {
    virtual HRESULT WINAPI GetWindow(HWND *phwnd) = 0;
    virtual HRESULT WINAPI EnableModeless(BOOL fEnable) = 0;
};

struct IActiveScriptSiteInterruptPoll_s : tt::IUnknown {
    virtual HRESULT WINAPI QueryContinue() = 0;
};

struct IActiveScriptSiteUIControl_s : tt::IUnknown {
    virtual HRESULT WINAPI GetUIBehavior(DWORD UicItem, DWORD *pUicHandling) = 0;
};

struct IActiveScriptSiteDebug_s : tt::IUnknown {
    virtual HRESULT WINAPI GetDocumentContextFromPosition(DWORD_PTR dwSourceContext, ULONG uCharacterOffset, ULONG uNumChars, void **ppsc) = 0;
    virtual HRESULT WINAPI GetApplication(void **ppda) = 0;
    virtual HRESULT WINAPI GetRootApplicationNode(void **ppdanRoot) = 0;
    virtual HRESULT WINAPI OnScriptErrorDebug(tt::IUnknown *pErrorDebug, BOOL *pfEnterDebugger, BOOL *pfCallOnScriptErrorWhenContinuing) = 0;
};

struct IServiceProvider_s : tt::IUnknown {
    virtual HRESULT WINAPI QueryService(const GUID &guidService, const GUID &riid, void **ppvObject) = 0;
};

struct IOleCommandTarget_s : tt::IUnknown {
    virtual HRESULT WINAPI QueryStatus(const GUID *pguidCmdGroup, ULONG cCmds, void *prgCmds, void *pCmdText) = 0;
    virtual HRESULT WINAPI Exec(const GUID *pguidCmdGroup, DWORD nCmdID, DWORD nCmdexecopt, VARIANT *pvaIn, VARIANT *pvaOut) = 0;
};

struct IActiveScript_s : tt::IUnknown {
    virtual HRESULT WINAPI SetScriptSite(IActiveScriptSite_s *pass) = 0;
    virtual HRESULT WINAPI GetScriptSite(const GUID &riid, void **ppvObject) = 0;
    virtual HRESULT WINAPI SetScriptState(DWORD ss) = 0;
    virtual HRESULT WINAPI GetScriptState(DWORD *pssState) = 0;
    virtual HRESULT WINAPI Close() = 0;
    virtual HRESULT WINAPI AddNamedItem(const WCHAR *pstrName, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI AddTypeLib(const GUID &rguidTypeLib, DWORD dwMajor, DWORD dwMinor, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetScriptDispatch(const WCHAR *pstrItemName, IDispatch **ppdisp) = 0;
    virtual HRESULT WINAPI GetCurrentScriptThreadID(DWORD *pstidThread) = 0;
    virtual HRESULT WINAPI GetScriptThreadID(DWORD dwWin32ThreadId, DWORD *pstidThread) = 0;
    virtual HRESULT WINAPI GetScriptThreadState(DWORD stidThread, DWORD *pstsState) = 0;
    virtual HRESULT WINAPI InterruptScriptThread(DWORD stidThread, const EXCEPINFO *pexcepinfo, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI Clone(IActiveScript_s **ppscript) = 0;
};

struct IActiveScriptParse_s : tt::IUnknown {
    virtual HRESULT WINAPI InitNew() = 0;
    virtual HRESULT WINAPI AddScriptlet(const WCHAR *pstrDefaultName, const WCHAR *pstrCode, const WCHAR *pstrItemName,
                                        const WCHAR *pstrSubItemName, const WCHAR *pstrEventName, const WCHAR *pstrDelimiter,
                                        DWORD_PTR dwSourceContextCookie, ULONG ulStartingLineNumber, DWORD dwFlags,
                                        BSTR *pbstrName, EXCEPINFO *pexcepinfo) = 0;
    virtual HRESULT WINAPI ParseScriptText(const WCHAR *pstrCode, const WCHAR *pstrItemName, tt::IUnknown *punkContext,
                                           const WCHAR *pstrDelimiter, DWORD_PTR dwSourceContextCookie,
                                           ULONG ulStartingLineNumber, DWORD dwFlags, VARIANT *pvarResult,
                                           EXCEPINFO *pexcepinfo) = 0;
};

struct IActiveScriptParseProcedure2_s : tt::IUnknown {
    virtual HRESULT WINAPI ParseProcedureText(const WCHAR *pstrCode, const WCHAR *pstrFormalParams,
                                              const WCHAR *pstrProcedureName, const WCHAR *pstrItemName,
                                              tt::IUnknown *punkContext, const WCHAR *pstrDelimiter,
                                              DWORD_PTR dwSourceContextCookie, ULONG ulStartingLineNumber,
                                              DWORD dwFlags, IDispatch **ppdisp) = 0;
};

struct IActiveScriptProperty_s : tt::IUnknown {
    virtual HRESULT WINAPI GetProperty(DWORD dwProperty, VARIANT *pvarIndex, VARIANT *pvarValue) = 0;
    virtual HRESULT WINAPI SetProperty(DWORD dwProperty, VARIANT *pvarIndex, VARIANT *pvarValue) = 0;
};

struct IActiveScriptGC_s : tt::IUnknown {
    virtual HRESULT WINAPI CollectGarbage(LONG gctype) = 0;
};

struct IObjectSafety_s : tt::IUnknown {
    virtual HRESULT WINAPI GetInterfaceSafetyOptions(const GUID &riid, DWORD *pdwSupportedOptions, DWORD *pdwEnabledOptions) = 0;
    virtual HRESULT WINAPI SetInterfaceSafetyOptions(const GUID &riid, DWORD dwOptionSetMask, DWORD dwEnabledOptions) = 0;
};

struct IDispatchEx_s : IDispatch {
    virtual HRESULT WINAPI GetDispID(BSTR bstrName, DWORD grfdex, DISPID *pid) = 0;
    virtual HRESULT WINAPI InvokeEx(DISPID id, LCID lcid, WORD wFlags, DISPPARAMS *pdp,
                                    VARIANT *pvarRes, EXCEPINFO *pei, void *pspCaller) = 0;
    virtual HRESULT WINAPI DeleteMemberByName(BSTR bstrName, DWORD grfdex) = 0;
    virtual HRESULT WINAPI DeleteMemberByDispID(DISPID id) = 0;
    virtual HRESULT WINAPI GetMemberProperties(DISPID id, DWORD grfdexFetch, DWORD *pgrfdex) = 0;
    virtual HRESULT WINAPI GetMemberName(DISPID id, BSTR *pbstrName) = 0;
    virtual HRESULT WINAPI GetNextDispID(DWORD grfdex, DISPID id, DISPID *pid) = 0;
    virtual HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **ppunk) = 0;
};

/* Safe off-lock guest COM release helper */
template <class T>
static inline void safe_release_com(T *&p)
{
    if (!p) return;
    T *tmp = p;
    p = nullptr;
    if (tt_probe_com_iface(tmp, 3, true)) {
        tt::AppCall app;
        tmp->Release();
    }
}

/* ================================================================== Language -> CLSID Resolution */

static std::u16string trim_lower_lang(const std::u16string &raw)
{
    size_t a = 0, b = raw.size();
    while (a < b && (raw[a] == u' ' || raw[a] == u'\t' || raw[a] == u'\r' || raw[a] == u'\n')) a++;
    while (b > a && (raw[b - 1] == u' ' || raw[b - 1] == u'\t' || raw[b - 1] == u'\r' || raw[b - 1] == u'\n')) b--;
    std::u16string out;
    for (size_t i = a; i < b; i++) {
        char16_t c = raw[i];
        if (c == u';') break; /* strip ";charset=..." */
        if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
        out.push_back(c);
    }
    while (!out.empty() && (out.back() == u' ' || out.back() == u'\t')) out.pop_back();
    return out;
}

static HRESULT resolve_script_clsid(const std::u16string &raw_lang, GUID *out_clsid)
{
    std::u16string lang = trim_lower_lang(raw_lang);
    if (lang.empty() ||
        lang == u"javascript" || lang == u"jscript" || lang == u"ecmascript" ||
        lang == u"text/javascript" || lang == u"application/javascript" ||
        lang == u"text/jscript" || lang == u"application/x-javascript" ||
        lang == u"text/ecmascript" || lang == u"application/ecmascript" ||
        lang == u"jscript.compact" || lang == u"jscript.encode" ||
        lang == u"livescript" ||
        (lang.size() > 10 && lang.compare(0, 10, u"javascript") == 0) ||
        (lang.size() > 7 && lang.compare(0, 7, u"jscript") == 0)) {
        *out_clsid = CLSID_JScript_s;
        return S_OK;
    }
    if (lang == u"vbscript" || lang == u"vbs" || lang == u"text/vbscript" ||
        lang == u"vbscript.encode" || lang == u"vbscript.compact") {
        *out_clsid = CLSID_VBScript_s;
        return S_OK;
    }
    /* Custom script engine ProgID (e.g. TestScript1 / TestScript2 in mshtml:script) */
    using clsid_progid_fn = HRESULT (WINAPI *)(const WCHAR *, GUID *);
    static void *progid_slot_ = nullptr;
    auto fn = reinterpret_cast<clsid_progid_fn>(tt_cached_builtin(&progid_slot_, "ole32", "CLSIDFromProgID"));
    if (fn) {
        std::u16string trimmed = raw_lang;
        size_t a = 0, b = trimmed.size();
        while (a < b && (trimmed[a] == u' ' || trimmed[a] == u'\t')) a++;
        while (b > a && (trimmed[b - 1] == u' ' || trimmed[b - 1] == u'\t')) b--;
        trimmed = trimmed.substr(a, b - a);
        GUID g{};
        HRESULT hr = fn(reinterpret_cast<const WCHAR *>(trimmed.c_str()), &g);
        if (hr >= 0) {
            *out_clsid = g;
            return S_OK;
        }
    }
    return kCoEClassString;
}

/* ================================================================== ActiveScriptSite Implementation */

class MshtmlActiveScriptSite final : public IActiveScriptSite_s {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    IMshtmlDocumentHost *host_ = nullptr; /* non-owning weak ptr, detached before Close() */

    IMshtmlDocumentHost *lock_host()
    {
        tt::SysvScopedLock l(mu_);
        if (!host_ || !host_->host_try_addref()) return nullptr;
        return host_;
    }

    struct SiteWinSub final : IActiveScriptSiteWindow_s {
        MshtmlActiveScriptSite *s_;
        explicit SiteWinSub(MshtmlActiveScriptSite *s) : s_(s) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return s_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return s_->AddRef(); }
        ULONG WINAPI Release() override { return s_->Release(); }
        HRESULT WINAPI GetWindow(HWND *phwnd) override
        {
            if (__builtin_expect(!phwnd, 0)) return E_POINTER;
            if (!tt::com_clear(phwnd)) return E_POINTER;
            HWND hwnd = nullptr;
            if (auto *h = s_->lock_host()) {
                hwnd = h->host_get_doc_hwnd();
                h->host_release_inner();
            }
            return tt::com_poke_ptr_ms(reinterpret_cast<void **>(phwnd), hwnd) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI EnableModeless(BOOL) override { return S_OK; }
    };

    struct SitePollSub final : IActiveScriptSiteInterruptPoll_s {
        MshtmlActiveScriptSite *s_;
        explicit SitePollSub(MshtmlActiveScriptSite *s) : s_(s) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return s_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return s_->AddRef(); }
        ULONG WINAPI Release() override { return s_->Release(); }
        HRESULT WINAPI QueryContinue() override { return S_OK; }
    };

    struct SiteUiCtrlSub final : IActiveScriptSiteUIControl_s {
        MshtmlActiveScriptSite *s_;
        explicit SiteUiCtrlSub(MshtmlActiveScriptSite *s) : s_(s) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return s_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return s_->AddRef(); }
        ULONG WINAPI Release() override { return s_->Release(); }
        HRESULT WINAPI GetUIBehavior(DWORD, DWORD *p) override
        {
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(p), 0u /* SCRIPTUICHANDLING_ALLOW */) ? S_OK : E_POINTER;
        }
    };

    struct SiteDebugSub final : IActiveScriptSiteDebug_s {
        MshtmlActiveScriptSite *s_;
        explicit SiteDebugSub(MshtmlActiveScriptSite *s) : s_(s) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return s_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return s_->AddRef(); }
        ULONG WINAPI Release() override { return s_->Release(); }
        HRESULT WINAPI GetDocumentContextFromPosition(DWORD_PTR, ULONG, ULONG, void **p) override
        {
            if (p) (void)tt::com_clear(p);
            return E_NOTIMPL;
        }
        HRESULT WINAPI GetApplication(void **p) override
        {
            if (p) (void)tt::com_clear(p);
            return E_NOTIMPL;
        }
        HRESULT WINAPI GetRootApplicationNode(void **p) override
        {
            if (p) (void)tt::com_clear(p);
            return E_NOTIMPL;
        }
        HRESULT WINAPI OnScriptErrorDebug(tt::IUnknown *, BOOL *pfEnter, BOOL *pfCall) override
        {
            if (pfEnter && !tt_mem_writable(pfEnter, sizeof(BOOL))) return E_POINTER;
            if (pfCall && !tt_mem_writable(pfCall, sizeof(BOOL))) return E_POINTER;
            if (pfEnter && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfEnter), FALSE)) return E_POINTER;
            if (pfCall && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfCall), TRUE)) return E_POINTER;
            return S_OK;
        }
    };

    struct SiteSpSub final : IServiceProvider_s {
        MshtmlActiveScriptSite *s_;
        explicit SiteSpSub(MshtmlActiveScriptSite *s) : s_(s) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return s_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return s_->AddRef(); }
        ULONG WINAPI Release() override { return s_->Release(); }
        HRESULT WINAPI QueryService(const GUID &svc, const GUID &riid, void **ppv) override
        {
            GUID giid{}, gsvc{};
            if (!tt_com_qi_begin(tt_refiid_ptr(riid), ppv, &giid)) return E_POINTER;
            if (!tt_probe_read_guid(tt_refiid_ptr(svc), &gsvc)) return E_POINTER;
            if (gsvc == IID_IActiveScriptSite_s && (giid == IID_IUnknown || giid == IID_IActiveScriptSite_s || giid == IID_IOleCommandTarget_s)) {
                return s_->QueryInterface(giid, ppv);
            }
            auto *h = s_->lock_host();
            if (!h) return E_NOINTERFACE;
            tt::UnwindUndo h_u(h, [](void *p) { static_cast<IMshtmlDocumentHost *>(p)->host_release_inner(); });
            void *tmp = nullptr;
            tt::UnwindUndo tmp_u(nullptr, [](void *p) { if (p && !tt_unwind_ending) tt_com_release_safe_ms(p); });
            HRESULT hr = E_NOINTERFACE;
            if (gsvc == IID_IInternetHostSecurityManager_s) {
                hr = h->host_get_security_manager(&tmp);
                if (hr >= 0 && tmp) tmp_u.held(tmp);
            } else if (gsvc == IID_IHTMLWindow2_s) {
                void *win = nullptr;
                hr = h->host_get_parent_window(&win);
                if (hr >= 0 && win) {
                    tt::UnwindUndo w_u(win, [](void *p) { if (p && !tt_unwind_ending) tt_com_release_safe_ms(p); });
                    hr = static_cast<tt::IUnknown *>(win)->QueryInterface(giid, &tmp);
                    if (hr >= 0 && tmp) tmp_u.held(tmp);
                    w_u.end();
                    static_cast<tt::IUnknown *>(win)->Release();
                }
            } else {
                hr = h->host_query_service(gsvc, giid, &tmp);
                if (hr >= 0 && tmp) tmp_u.held(tmp);
            }
            h_u.end();
            h->host_release_inner();
            tmp_u.end();
            if (hr < 0) return hr;
            return tt::com_publish_guest_owned(ppv, tmp);
        }
    };

    struct SiteCmdSub final : IOleCommandTarget_s {
        MshtmlActiveScriptSite *s_;
        explicit SiteCmdSub(MshtmlActiveScriptSite *s) : s_(s) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return s_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return s_->AddRef(); }
        ULONG WINAPI Release() override { return s_->Release(); }
        HRESULT WINAPI QueryStatus(const GUID *, ULONG, void *, void *) override { return (HRESULT)0x80040100u /* OLECMDERR_E_NOTSUPPORTED */; }
        HRESULT WINAPI Exec(const GUID *pguidCmdGroup, DWORD nCmdID, DWORD, VARIANT *, VARIANT *pvaOut) override
        {
            static constexpr GUID kCgidScriptSite = { 0x3050F3F1, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
            GUID g{};
            if (pguidCmdGroup && tt_probe_read_guid(pguidCmdGroup, &g)) {
                if (g == kCgidScriptSite && nCmdID == 5 /* CMDID_SCRIPTSITE_SECURITY_WINDOW */) {
                    VARIANT empty{};
                    tt_VariantInit(&empty);
                    if (!pvaOut || !tt_probe_poke_copy(pvaOut, &empty, sizeof(empty))) return E_POINTER;
                    auto *h = s_->lock_host();
                    if (!h) return E_FAIL;
                    void *win = nullptr;
                    HRESULT hr = h->host_get_parent_window(&win);
                    h->host_release_inner();
                    if (hr >= 0 && win) {
                        VARIANT out{};
                        tt_VariantInit(&out);
                        out.vt = VT_DISPATCH;
                        out.pdispVal = static_cast<IDispatch *>(win);
                        if (!tt_probe_poke_copy(pvaOut, &out, sizeof(out))) {
                            static_cast<tt::IUnknown *>(win)->Release();
                            return E_POINTER;
                        }
                        return S_OK;
                    }
                    return (hr < 0) ? hr : E_FAIL;
                }
            }
            return (HRESULT)0x80040100u /* OLECMDERR_E_NOTSUPPORTED */;
        }
    };

    SiteWinSub    win_{ this };
    SitePollSub   poll_{ this };
    SiteUiCtrlSub uictrl_{ this };
    SiteDebugSub  debug_{ this };
    SiteSpSub     sp_{ this };
    SiteCmdSub    cmd_{ this };

    ~MshtmlActiveScriptSite() { pthread_mutex_destroy(&mu_); }

public:
    explicit MshtmlActiveScriptSite(IMshtmlDocumentHost *host) : host_(host) {}

    void detach()
    {
        tt::SysvScopedLock l(mu_);
        host_ = nullptr;
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        GUID giid{};
        if (!tt_com_qi_begin(tt_refiid_ptr(riid), ppv, &giid)) return E_POINTER;
        void *iface = nullptr;
        if (giid == IID_IUnknown || giid == IID_IActiveScriptSite_s)
            iface = static_cast<IActiveScriptSite_s *>(this);
        else if (giid == IID_IActiveScriptSiteWindow_s)
            iface = static_cast<IActiveScriptSiteWindow_s *>(&win_);
        else if (giid == IID_IActiveScriptSiteInterruptPoll_s)
            iface = static_cast<IActiveScriptSiteInterruptPoll_s *>(&poll_);
        else if (giid == IID_IActiveScriptSiteUIControl_s)
            iface = static_cast<IActiveScriptSiteUIControl_s *>(&uictrl_);
        else if (giid == IID_IActiveScriptSiteDebug_s)
            iface = static_cast<IActiveScriptSiteDebug_s *>(&debug_);
        else if (giid == IID_IServiceProvider_s)
            iface = static_cast<IServiceProvider_s *>(&sp_);
        else if (giid == IID_IOleCommandTarget_s)
            iface = static_cast<IOleCommandTarget_s *>(&cmd_);
        else
            return E_NOINTERFACE;
        AddRef();
        return tt_com_qi_publish_ref(ppv, iface, static_cast<IActiveScriptSite_s *>(this));
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }

    HRESULT WINAPI GetLCID(LCID *plcid) override
    {
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(plcid), 0x0409u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetItemInfo(const WCHAR *pstrName, DWORD dwReturnMask,
                               tt::IUnknown **ppiunkItem, ::ITypeInfo **ppti) override
    {
        if (ppiunkItem && !tt_mem_writable(ppiunkItem, sizeof(void *))) return E_POINTER;
        if (ppti && !tt_mem_writable(ppti, sizeof(void *))) return E_POINTER;
        if (ppiunkItem && !tt_poke_zero(ppiunkItem, sizeof(void *))) return E_POINTER;
        if (ppti && !tt_poke_zero(ppti, sizeof(void *))) return E_POINTER;
        if (!pstrName) return E_INVALIDARG;
        std::u16string nm;
        bool oom = false;
        if (!tt_peek_guest_wstr(pstrName, nm, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        auto *h = lock_host();
        if (!h) return kTypeEElementNotFound;

        if (tt_u16_ascii_ieq(nm, "window")) {
            HRESULT hr = S_OK;
            tt::IUnknown *out_unk = nullptr;
            ::ITypeInfo *out_ti = nullptr;
            if (dwReturnMask & 1 /* SCRIPTINFO_IUNKNOWN */) {
                void *win = nullptr;
                hr = h->host_get_parent_window(&win);
                if (hr >= 0 && win && ppiunkItem) {
                    out_unk = static_cast<tt::IUnknown *>(win);
                } else if (win) {
                    static_cast<tt::IUnknown *>(win)->Release();
                }
            }
            if (hr >= 0 && (dwReturnMask & 2 /* SCRIPTINFO_ITYPEINFO */) && ppti) {
                void *win = nullptr;
                if (h->host_get_parent_window(&win) >= 0 && win) {
                    IDispatch *d = static_cast<IDispatch *>(win);
                    if (d->GetTypeInfo(0, 0x0409, &out_ti) < 0) out_ti = nullptr;
                    d->Release();
                }
            }
            h->host_release_inner();
            if (hr < 0) {
                if (out_ti) tt_com_release_safe_ms(out_ti);
                if (out_unk) out_unk->Release();
                return hr;
            }
            if (out_unk) {
                if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppiunkItem), out_unk)) {
                    if (out_ti) tt_com_release_safe_ms(out_ti);
                    out_unk->Release();
                    return E_POINTER;
                }
            }
            if (out_ti) {
                if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppti), out_ti)) {
                    if (out_unk) {
                        (void)tt::com_clear(ppiunkItem);
                        out_unk->Release();
                    }
                    tt_com_release_safe_ms(out_ti);
                    return E_POINTER;
                }
            }
            return hr;
        }

        /* Fallback: named DOM element (for <script for="id" event="..."> or named item) */
        IDispatch *elem = nullptr;
        HRESULT ehr = h->host_get_named_element(nm, &elem);
        h->host_release_inner();
        if (ehr >= 0 && elem) {
            if ((dwReturnMask & 1) && ppiunkItem) {
                return tt::com_publish_guest_owned(ppiunkItem, static_cast<tt::IUnknown *>(elem));
            } else {
                elem->Release();
            }
            return S_OK;
        }
        return kTypeEElementNotFound;
    }
    HRESULT WINAPI GetDocVersionString(BSTR *pbstrVersion) override { return mshtml_alloc_bstr(u"", pbstrVersion); }
    HRESULT WINAPI OnScriptTerminate(const VARIANT *, const EXCEPINFO *) override { return S_OK; }
    HRESULT WINAPI OnStateChange(DWORD) override { return S_OK; }
    HRESULT WINAPI OnScriptError(tt::IUnknown *) override { return S_OK; }
    HRESULT WINAPI OnEnterScript() override { return S_OK; }
    HRESULT WINAPI OnLeaveScript() override { return S_OK; }
};

/* ================================================================== ScriptHost Implementation */

/*
 * Mapped DISPIDs returned to HtmlWindowObj for script-engine global members:
 * [0x20000000 .. 0x2FFFFFFF]: encodes (engine_idx, slot_idx) -> actual engine DISPID.
 */
static constexpr DISPID kScriptDispidBase = 0x20000000;
static constexpr DISPID kScriptDispidMax  = 0x2FFFFFFF;

class ScriptHostImpl final : public IScriptHost {
    struct ScriptDispBox {
        IDispatch *disp = nullptr;
        IDispatchEx_s *dispex = nullptr;
        ~ScriptDispBox()
        {
            IDispatch *d = disp; disp = nullptr;
            IDispatchEx_s *dx = dispex; dispex = nullptr;
            if (tt_unwind_ending) return;
            tt::UnwindUndo d_u(d, [](void *x) {
                if (!tt_unwind_ending) {
                    auto *p = static_cast<IDispatch *>(x);
                    safe_release_com(p);
                }
            });
            safe_release_com(dx);
            d_u.end();
            safe_release_com(d);
        }
    };

    struct EngineEntry {
        GUID clsid{};
        /* Immutable once published into engines_; released only via EngineEntry::destroy() off-lock
         * after all concurrent callers drop their shared_ptr<EngineEntry>. */
        MshtmlActiveScriptSite *site = nullptr;
        IActiveScript_s *as = nullptr;
        IActiveScriptParse_s *parse = nullptr;
        IActiveScriptParseProcedure2_s *parse_proc = nullptr;
        IActiveScriptProperty_s *prop = nullptr;
        IActiveScriptGC_s *gc = nullptr;
        std::shared_ptr<ScriptDispBox> disp_box; /* guarded by ScriptHostImpl::mu_ */
        bool connected = false;                  /* accessed via __atomic */
        bool abbrev_true = false;                /* accessed via __atomic */
        bool closed_called = false;              /* accessed via __atomic */

        static void destroy(void *p)
        {
            auto *self = static_cast<EngineEntry *>(p);
            if (!self || tt_unwind_ending) return;
            {
                tt::UnwindUndo rearm(self, destroy);
                if (self->site) self->site->detach();
                if (self->disp_box) {
                    std::shared_ptr<ScriptDispBox> db = std::move(self->disp_box);
                    db.reset();
                }
                if (auto *x = self->gc) { self->gc = nullptr; safe_release_com(x); }
                if (auto *x = self->prop) { self->prop = nullptr; safe_release_com(x); }
                if (auto *x = self->parse_proc) { self->parse_proc = nullptr; safe_release_com(x); }
                if (auto *x = self->parse) { self->parse = nullptr; safe_release_com(x); }
                if (auto *x = self->as) { self->as = nullptr; safe_release_com(x); }
                if (auto *x = self->site) { self->site = nullptr; x->Release(); }
                rearm.end();
            }
            delete self;
        }
    };
    struct EngineEntryDeleter {
        void operator()(EngineEntry *p) const { EngineEntry::destroy(p); }
    };

    struct MappedDisp {
        size_t engine_idx = 0;
        DISPID inner_id = -1;
        std::u16string orig_name;
    };

    IMshtmlDocumentHost *host_ = nullptr; /* owning HtmlDocumentObj outlives ScriptHostImpl */
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::shared_ptr<EngineEntry>> engines_;
    std::vector<MappedDisp> disp_map_;
    bool closed_ = false;
    bool all_connected_ = false;

    static void drop_engine_vec(void *p)
    {
        auto *v = static_cast<std::vector<std::shared_ptr<EngineEntry>> *>(p);
        if (!v || tt_unwind_ending) return;
        if (!v->empty()) {
            tt::UnwindUndo retry(v, drop_engine_vec, false, true);
            while (!v->empty()) {
                auto cur = std::move(v->back());
                v->pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                cur.reset();
            }
            retry.end();
        }
        delete v;
    }

    static void close_engine(const std::shared_ptr<EngineEntry> &e)
    {
        if (!e) return;
        if (__atomic_exchange_n(&e->closed_called, true, __ATOMIC_ACQ_REL)) return;
        if (e->site) e->site->detach();
        if (e->as && tt_probe_com_iface(e->as, 8, true)) {
            if (__atomic_load_n(&e->connected, __ATOMIC_ACQUIRE)) {
                tt::AppCall app;
                e->as->SetScriptState(kScriptStateDisconnected);
            }
            {
                tt::AppCall app;
                e->as->Close();
            }
        }
    }

    HRESULT create_engine_for_clsid(const GUID &clsid, std::shared_ptr<EngineEntry> &out)
    {
        using cci_fn = HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
        static void *cci_slot_ = nullptr;
        auto cci = reinterpret_cast<cci_fn>(tt_cached_builtin(&cci_slot_, "ole32", "CoCreateInstance"));
        if (!cci) return E_FAIL;

        IActiveScript_s *as = nullptr;
        HRESULT hr = E_FAIL;
        {
            tt::AppCall app;
            hr = cci(&clsid, nullptr, 1 /* CLSCTX_INPROC_SERVER */ | 2 /* CLSCTX_INPROC_HANDLER */,
                     &IID_IActiveScript_s, reinterpret_cast<void **>(&as));
        }
        if (hr < 0 || !as || !tt_probe_com_iface(as, 11, true)) {
            safe_release_com(as);
            return (hr < 0) ? hr : E_FAIL;
        }

        auto *eh = new (std::nothrow) std::shared_ptr<EngineEntry>(
            tt::try_wrap_shared<EngineEntry>(new (std::nothrow) EngineEntry(), EngineEntryDeleter{}));
        if (!eh || !*eh) {
            delete eh;
            safe_release_com(as);
            return E_OUTOFMEMORY;
        }
        tt::CallRefs refs;
        auto del_eh = [](void *p) {
            if (!p || tt_unwind_ending) return;
            auto *sp = static_cast<std::shared_ptr<EngineEntry> *>(p);
            std::shared_ptr<EngineEntry> local(std::move(*sp));
            delete sp;
        };
        refs.hold(eh, del_eh);
        EngineEntry *ep = eh->get();
        ep->clsid = clsid;
        ep->as = as;
        ep->site = new (std::nothrow) MshtmlActiveScriptSite(host_);
        if (!ep->site) {
            close_engine(*eh);
            return E_OUTOFMEMORY;
        }
        tt::UnwindUndo eh_u(eh, [](void *p) {
            if (p && !tt_unwind_ending) close_engine(*static_cast<std::shared_ptr<EngineEntry> *>(p));
        });
        auto safe_rel = [](void *p) {
            auto *u = static_cast<tt::IUnknown *>(p);
            safe_release_com(u);
        };

        /* 1. IObjectSafety (exact Trident sequence) */
        IObjectSafety_s *safety = nullptr;
        {
            GUID iid_os = IID_IObjectSafety_s;
            tt::AppCall app;
            if (as->QueryInterface(iid_os, reinterpret_cast<void **>(&safety)) < 0)
                safety = nullptr;
        }
        if (safety) {
            refs.hold(safety, safe_rel);
            if (tt_probe_com_iface(safety, 5, true)) {
                DWORD sup = 0, ena = 0;
                GUID iid_disp = IID_IDispatch_s;
                { tt::AppCall app; safety->GetInterfaceSafetyOptions(iid_disp, &sup, &ena); }
                DWORD want = kSafeForUntrustedData | kSafeForUntrustedCaller | kIfaceUsesDispEx | kIfaceUsesSecurityManager;
                { tt::AppCall app; safety->SetInterfaceSafetyOptions(iid_disp, want, want); }
            }
            refs.undo(safety);
        }

        /* 2. IActiveScriptProperty */
        {
            GUID iid_prop = IID_IActiveScriptProperty_s;
            IActiveScriptProperty_s *prop = nullptr;
            tt::AppCall app;
            if (as->QueryInterface(iid_prop, reinterpret_cast<void **>(&prop)) >= 0)
                ep->prop = prop;
        }
        if (ep->prop && tt_probe_com_iface(ep->prop, 5, true)) {
            float mode = host_->host_get_document_mode();
            VARIANT ver{};
            tt_VariantInit(&ver);
            ver.vt = VT_I4;
            ver.lVal = (mode >= 9.0f) ? 2 : 1; /* SCRIPTLANGUAGEVERSION_5_8 / 5_7 */
            { tt::AppCall app; ep->prop->SetProperty(kScriptPropInvokeVersioning, nullptr, &ver); }

            VARIANT trid{};
            tt_VariantInit(&trid);
            trid.vt = VT_BOOL;
            trid.boolVal = VARIANT_TRUE;
            { tt::AppCall app; ep->prop->SetProperty(kScriptPropHackTridentEvSink, nullptr, &trid); }
        } else {
            safe_release_com(ep->prop);
        }

        /* 3. IActiveScriptParse & IActiveScriptParseProcedure2 & IActiveScriptGC */
        {
            GUID iid_parse = IID_IActiveScriptParse_s;
            IActiveScriptParse_s *parse = nullptr;
            tt::AppCall app;
            hr = as->QueryInterface(iid_parse, reinterpret_cast<void **>(&parse));
            if (hr >= 0) ep->parse = parse;
        }
        if (hr < 0 || !ep->parse || !tt_probe_com_iface(ep->parse, 6, true)) {
            eh_u.end();
            close_engine(*eh);
            return (hr < 0) ? hr : E_NOINTERFACE;
        }
        {
            GUID iid_pp2 = IID_IActiveScriptParseProcedure2_s;
            IActiveScriptParseProcedure2_s *parse_proc = nullptr;
            tt::AppCall app;
            if (as->QueryInterface(iid_pp2, reinterpret_cast<void **>(&parse_proc)) >= 0)
                ep->parse_proc = parse_proc;
        }
        if (ep->parse_proc && !tt_probe_com_iface(ep->parse_proc, 4, true))
            safe_release_com(ep->parse_proc);

        {
            GUID iid_gc = IID_IActiveScriptGC_s;
            IActiveScriptGC_s *gc = nullptr;
            tt::AppCall app;
            if (as->QueryInterface(iid_gc, reinterpret_cast<void **>(&gc)) >= 0)
                ep->gc = gc;
        }
        if (ep->gc && !tt_probe_com_iface(ep->gc, 4, true))
            safe_release_com(ep->gc);

        /* 4. InitNew -> SetScriptSite -> GetScriptState -> SetScriptState(STARTED) -> AddNamedItem("window") */
        {
            tt::AppCall app;
            hr = ep->parse->InitNew();
        }
        if (hr < 0) {
            eh_u.end();
            close_engine(*eh);
            return hr;
        }

        {
            tt::AppCall app;
            hr = as->SetScriptSite(ep->site);
        }
        if (hr < 0) {
            eh_u.end();
            close_engine(*eh);
            return hr;
        }

        bool is_first_engine = false;
        auto *existing = new (std::nothrow) std::vector<std::shared_ptr<EngineEntry>>();
        if (!existing) {
            eh_u.end();
            close_engine(*eh);
            return E_OUTOFMEMORY;
        }
        refs.hold(existing, drop_engine_vec);
        {
            tt::SysvScopedLock l(mu_);
            if (closed_) {
                l.unlock();
                refs.undo(existing);
                eh_u.end();
                close_engine(*eh);
                return E_FAIL;
            }
            is_first_engine = engines_.empty();
            *existing = engines_;
        }

        DWORD st = 0;
        { tt::AppCall app; as->GetScriptState(&st); }
        if (st != kScriptStateStarted && st != kScriptStateConnected) {
            tt::AppCall app;
            as->SetScriptState(kScriptStateStarted);
        }

        WCHAR kWindow[] = { 'w','i','n','d','o','w',0 };
        {
            tt::AppCall app;
            hr = as->AddNamedItem(kWindow, kScriptItemIsVisible | kScriptItemIsSource | kScriptItemGlobalMembers);
        }
        if (hr < 0) {
            refs.undo(existing);
            eh_u.end();
            close_engine(*eh);
            return hr;
        }

        /* ABBREVIATE_GLOBALNAME_RESOLUTION: TRUE when single engine, FALSE across all engines when >1 */
        if (is_first_engine) {
            if (ep->prop) {
                VARIANT v{};
                tt_VariantInit(&v);
                v.vt = VT_BOOL;
                v.boolVal = VARIANT_TRUE;
                { tt::AppCall app; ep->prop->SetProperty(kScriptPropAbbrevGlobalRes, nullptr, &v); }
                __atomic_store_n(&ep->abbrev_true, true, __ATOMIC_RELEASE);
            }
        } else {
            VARIANT vf{};
            tt_VariantInit(&vf);
            vf.vt = VT_BOOL;
            vf.boolVal = VARIANT_FALSE;
            for (const auto &ex : *existing) {
                if (ex && ex->prop && __atomic_exchange_n(&ex->abbrev_true, false, __ATOMIC_ACQ_REL)) {
                    { tt::AppCall app; ex->prop->SetProperty(kScriptPropAbbrevGlobalRes, nullptr, &vf); }
                }
            }
            if (ep->prop) {
                { tt::AppCall app; ep->prop->SetProperty(kScriptPropAbbrevGlobalRes, nullptr, &vf); }
                __atomic_store_n(&ep->abbrev_true, false, __ATOMIC_RELEASE);
            }
        }
        refs.undo(existing);

        /* Cache script global dispatch (if engine provides one) */
        IDispatch *sd = nullptr;
        {
            tt::AppCall app;
            if (as->GetScriptDispatch(kWindow, &sd) < 0) sd = nullptr;
        }
        if (!sd) {
            tt::AppCall app;
            if (as->GetScriptDispatch(nullptr, &sd) < 0) sd = nullptr;
        }
        if (sd) {
            refs.hold(sd, safe_rel);
            if (tt_probe_com_iface(sd, 7, true)) {
                auto box = tt::try_make_shared<ScriptDispBox>();
                if (box) {
                    box->disp = sd;
                    refs.give(sd);
                    ep->disp_box = std::move(box);
                    IDispatchEx_s *sdx = nullptr;
                    {
                        GUID iid_dx = IID_IDispatchEx_s;
                        tt::AppCall app;
                        if (sd->QueryInterface(iid_dx, reinterpret_cast<void **>(&sdx)) >= 0 &&
                            sdx && tt_probe_com_iface(sdx, 15, true)) {
                            ep->disp_box->dispex = sdx;
                        } else {
                            safe_release_com(sdx);
                        }
                    }
                } else {
                    refs.undo(sd);
                }
            } else {
                refs.undo(sd);
            }
        }

        std::shared_ptr<EngineEntry> winner;
        bool is_loser = false;
        {
            tt::SysvScopedLock l(mu_);
            if (closed_) {
                l.unlock();
                eh_u.end();
                close_engine(*eh);
                return E_FAIL;
            }
            for (const auto &ex : engines_) {
                if (ex && ex->clsid == clsid) {
                    winner = ex;
                    is_loser = true;
                    break;
                }
            }
            if (!winner) {
                if (!tt::try_vec_grow(engines_, engines_.size() + 1)) {
                    l.unlock();
                    eh_u.end();
                    close_engine(*eh);
                    return E_OUTOFMEMORY;
                }
                engines_.push_back(*eh);
                winner = *eh;
            }
        }
        eh_u.end();
        if (is_loser) {
            auto *wh = new (std::nothrow) std::shared_ptr<EngineEntry>(std::move(winner));
            if (wh) refs.hold(wh, del_eh);
            close_engine(*eh);
            if (!wh) return E_OUTOFMEMORY;
            out = std::move(*wh);
        } else {
            out = std::move(winner);
        }
        return S_OK;
    }

    HRESULT get_or_create_engine(const std::u16string &lang, std::shared_ptr<EngineEntry> &out)
    {
        GUID clsid{};
        HRESULT hr = resolve_script_clsid(lang, &clsid);
        if (hr < 0) return hr;
        {
            tt::SysvScopedLock l(mu_);
            if (closed_) return E_FAIL;
            for (const auto &e : engines_) {
                if (e && e->clsid == clsid) {
                    out = e;
                    return S_OK;
                }
            }
        }
        return create_engine_for_clsid(clsid, out);
    }

    void refresh_script_dispatch(const std::shared_ptr<EngineEntry> &e)
    {
        if (!e || !e->as || !tt_probe_com_iface(e->as, 11, true)) return;
        {
            tt::SysvScopedLock l(mu_);
            if (closed_ || e->disp_box) return;
        }
        WCHAR kWindow[] = { 'w','i','n','d','o','w',0 };
        tt::CallRefs refs;
        auto safe_rel = [](void *p) {
            auto *u = static_cast<tt::IUnknown *>(p);
            safe_release_com(u);
        };
        IDispatch *sd = nullptr;
        {
            tt::AppCall app;
            if (e->as->GetScriptDispatch(kWindow, &sd) < 0) sd = nullptr;
        }
        if (!sd) {
            tt::AppCall app;
            if (e->as->GetScriptDispatch(nullptr, &sd) < 0) sd = nullptr;
        }
        if (sd) {
            refs.hold(sd, safe_rel);
            if (tt_probe_com_iface(sd, 7, true)) {
                IDispatchEx_s *sdx = nullptr;
                {
                    GUID iid_dx = IID_IDispatchEx_s;
                    tt::AppCall app;
                    if (sd->QueryInterface(iid_dx, reinterpret_cast<void **>(&sdx)) >= 0 &&
                        sdx && tt_probe_com_iface(sdx, 15, true)) {
                        refs.hold(sdx, safe_rel);
                    } else {
                        safe_release_com(sdx);
                        sdx = nullptr;
                    }
                }
                auto box = tt::try_make_shared<ScriptDispBox>();
                if (box) {
                    box->disp = sd;
                    refs.give(sd);
                    if (sdx) { box->dispex = sdx; refs.give(sdx); }
                    std::shared_ptr<ScriptDispBox> discard;
                    {
                        tt::SysvScopedLock l(mu_);
                        if (!closed_ && !e->disp_box) {
                            e->disp_box = std::move(box);
                        } else {
                            discard = std::move(box);
                        }
                    }
                    /* discard destroyed off-lock */
                }
            }
        }
    }

    template <class T>
    struct SpBox {
        std::shared_ptr<T> *p = nullptr;
        tt::UnwindUndo undo_;
        static void drop(void *x)
        {
            if (!x || tt_unwind_ending) return;
            auto *sp = static_cast<std::shared_ptr<T> *>(x);
            std::shared_ptr<T> local(std::move(*sp));
            delete sp;
        }
        __attribute__((always_inline)) SpBox() : p(new (std::nothrow) std::shared_ptr<T>()), undo_(p, drop) {}
        __attribute__((always_inline)) ~SpBox() { auto *q = p; p = nullptr; undo_.end(); drop(q); }
        SpBox(const SpBox &) = delete;
        SpBox &operator=(const SpBox &) = delete;
    };

public:
    explicit ScriptHostImpl(IMshtmlDocumentHost *host) : host_(host) {}

    ~ScriptHostImpl() override
    {
        close_all();
        pthread_mutex_destroy(&mu_);
    }

    HRESULT exec_script(const std::u16string &code, const std::u16string &lang, VARIANT *ret, bool is_script_tag) override
    {
        if (tt_stack_ends(65536)) return E_FAIL;

        SpBox<EngineEntry> eng_box;
        if (!eng_box.p) return E_OUTOFMEMORY;
        std::shared_ptr<EngineEntry> &eng = *eng_box.p;
        HRESULT hr = get_or_create_engine(lang, eng);
        if (hr < 0 || !eng || !eng->parse) return hr;
        if (__atomic_load_n(&eng->closed_called, __ATOMIC_ACQUIRE)) return E_FAIL;

        WCHAR kWindow[]    = { 'w','i','n','d','o','w',0 };
        WCHAR kEndScript[] = { '<','/','S','C','R','I','P','T','>',0 };
        WCHAR kQuote[]     = { '"',0 };

        VARIANT local_res{};
        tt_VariantInit(&local_res);
        EXCEPINFO ei{};

        const WCHAR *item_name = is_script_tag ? kWindow : nullptr;
        const WCHAR *delim     = is_script_tag ? kEndScript : kQuote;
        DWORD flags            = is_script_tag ? (kScriptTextIsVisible | kScriptTextHostManagesSource)
                                               : kScriptTextIsVisible;

        size_t code_bytes = 0;
        if (!tt::checked_mul(code.size() + 1, sizeof(WCHAR), &code_bytes)) return E_OUTOFMEMORY;
        WCHAR *g_code = static_cast<WCHAR *>(tt_heap_alloc(code_bytes, false));
        if (!g_code) return E_OUTOFMEMORY;
        tt::UnwindUndo code_u(g_code, tt_heap_free);
        memcpy(g_code, code.c_str(), code_bytes);

        {
            tt::AppCall app;
            hr = eng->parse->ParseScriptText(
                g_code, item_name, nullptr, delim, 0, 0, flags, &local_res, &ei);
        }
        code_u.end();
        tt_heap_free(g_code);

        if (hr >= 0 && ret && tt_mem_writable(ret, sizeof(VARIANT))) {
            VARIANT copied{};
            tt_VariantInit(&copied);
            if (tt_VariantCopy(&copied, &local_res) >= 0) {
                if (!tt_probe_poke_copy(ret, &copied, sizeof(copied)))
                    tt_VariantClear(&copied);
            }
        }
        tt_VariantClear(&local_res);
        if (ei.bstrSource)      tt_SysFreeString(ei.bstrSource);
        if (ei.bstrDescription) tt_SysFreeString(ei.bstrDescription);
        if (ei.bstrHelpFile)    tt_SysFreeString(ei.bstrHelpFile);

        if (hr >= 0) refresh_script_dispatch(eng);
        return hr;
    }

    HRESULT compile_procedure(const std::u16string &code, const std::u16string &formal_params,
                              const std::u16string &lang, IDispatch **out_disp) override
    {
        if (!tt::com_clear(out_disp)) return E_POINTER;
        SpBox<EngineEntry> eng_box;
        if (!eng_box.p) return E_OUTOFMEMORY;
        std::shared_ptr<EngineEntry> &eng = *eng_box.p;
        HRESULT hr = get_or_create_engine(lang, eng);
        if (hr < 0 || !eng) return hr;
        if (!eng->parse_proc || !tt_probe_com_iface(eng->parse_proc, 4, true)) return E_NOTIMPL;

        WCHAR kWindow[] = { 'w','i','n','d','o','w',0 };
        WCHAR kQuote[]  = { '"',0 };

        size_t code_bytes = 0;
        if (!tt::checked_mul(code.size() + 1, sizeof(WCHAR), &code_bytes)) return E_OUTOFMEMORY;
        WCHAR *g_code = static_cast<WCHAR *>(tt_heap_alloc(code_bytes, false));
        if (!g_code) return E_OUTOFMEMORY;
        tt::UnwindUndo code_u(g_code, tt_heap_free);
        memcpy(g_code, code.c_str(), code_bytes);

        WCHAR *g_fp = nullptr;
        tt::UnwindUndo fp_u(nullptr, tt_heap_free);
        if (!formal_params.empty()) {
            size_t fp_bytes = 0;
            if (!tt::checked_mul(formal_params.size() + 1, sizeof(WCHAR), &fp_bytes)) {
                code_u.end();
                tt_heap_free(g_code);
                return E_OUTOFMEMORY;
            }
            g_fp = static_cast<WCHAR *>(tt_heap_alloc(fp_bytes, false));
            if (!g_fp) {
                code_u.end();
                tt_heap_free(g_code);
                return E_OUTOFMEMORY;
            }
            fp_u.held(g_fp);
            memcpy(g_fp, formal_params.c_str(), fp_bytes);
        }

        IDispatch *disp = nullptr;
        {
            tt::AppCall app;
            hr = eng->parse_proc->ParseProcedureText(
                g_code, g_fp, nullptr, kWindow, nullptr, kQuote, 0, 0,
                kScriptTextIsVisible | 0x00000100u /* SCRIPTPROC_IMPLICIT_THIS */ | 0x00000200u /* SCRIPTPROC_IMPLICIT_PARENTS */,
                &disp);
        }
        fp_u.end();
        if (g_fp) tt_heap_free(g_fp);
        code_u.end();
        tt_heap_free(g_code);
        if (hr < 0 || !disp) {
            safe_release_com(disp);
            return (hr < 0) ? hr : E_FAIL;
        }
        return tt::com_publish_guest_owned(out_disp, disp);
    }

    void connect_scripts() override
    {
        tt::BoxVec<std::shared_ptr<EngineEntry>> snap_box;
        if (!snap_box.v) return;
        std::vector<std::shared_ptr<EngineEntry>> &snap = *snap_box.v;
        {
            tt::SysvScopedLock l(mu_);
            if (closed_) return;
            all_connected_ = true;
            if (!tt::try_vec_grow(snap, engines_.size())) return;
            snap = engines_;
        }
        for (const auto &e : snap) {
            if (!e || !e->as || !tt_probe_com_iface(e->as, 6, true)) continue;
            if (__atomic_load_n(&e->closed_called, __ATOMIC_ACQUIRE)) continue;
            if (__atomic_exchange_n(&e->connected, true, __ATOMIC_ACQ_REL)) continue;
            {
                tt::AppCall app;
                e->as->SetScriptState(kScriptStateConnected);
            }
            refresh_script_dispatch(e);
        }
    }

    void close_all() override
    {
        struct CloseAllHold {
            std::vector<std::shared_ptr<EngineEntry>> old;
            std::vector<std::shared_ptr<ScriptDispBox>> old_boxes;
            static void drop(void *p)
            {
                auto *h = static_cast<CloseAllHold *>(p);
                if (!h || tt_unwind_ending) return;
                if (!h->old_boxes.empty() || !h->old.empty()) {
                    tt::UnwindUndo retry(h, drop, false, true);
                    while (!h->old_boxes.empty()) {
                        auto b = std::move(h->old_boxes.back());
                        h->old_boxes.pop_back();
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        b.reset();
                    }
                    while (!h->old.empty()) {
                        close_engine(h->old.back());
                        auto e = std::move(h->old.back());
                        h->old.pop_back();
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        e.reset();
                    }
                    retry.end();
                }
                delete h;
            }
        };
        auto *hold = new (std::nothrow) CloseAllHold();
        CloseAllHold hold_fb;
        CloseAllHold &h = hold ? *hold : hold_fb;
        tt::UnwindUndo hold_u(hold, CloseAllHold::drop);
        {
            tt::SysvScopedLock l(mu_);
            closed_ = true;
            h.old.swap(engines_);
            disp_map_.clear();
            if (tt::try_vec_grow(h.old_boxes, h.old.size())) {
                for (const auto &e : h.old) {
                    if (e && e->disp_box) h.old_boxes.push_back(std::move(e->disp_box));
                }
            }
        }
        if (hold) {
            hold_u.end();
            CloseAllHold::drop(hold);
            return;
        }
        hold_u.end();
        while (!h.old_boxes.empty()) {
            auto b = std::move(h.old_boxes.back());
            h.old_boxes.pop_back();
            b.reset();
        }
        while (!h.old.empty()) {
            auto e = std::move(h.old.back());
            h.old.pop_back();
            close_engine(e);
            e.reset();
        }
    }

    HRESULT get_script_dispid(const std::u16string &name, DWORD grfdex, DISPID *out_id) override
    {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out_id), (uint32_t)-1)) return E_POINTER;
        if (name.empty()) return kDispEUnknown_s;

        tt::BoxVec<std::shared_ptr<EngineEntry>> snap_box;
        if (!snap_box.v) return E_OUTOFMEMORY;
        std::vector<std::shared_ptr<EngineEntry>> &snap = *snap_box.v;
        {
            tt::SysvScopedLock l(mu_);
            if (closed_) return kDispEUnknown_s;
            if (!tt::try_vec_grow(snap, engines_.size())) return E_OUTOFMEMORY;
            snap = engines_;
        }
        if (snap.empty()) return kDispEUnknown_s;

        BSTR bnm = tt_alloc_bstr(name);
        if (!bnm) return E_OUTOFMEMORY;
        tt::CallRefs refs;
        auto safe_rel = [](void *p) {
            tt::IUnknown *u = static_cast<tt::IUnknown *>(p);
            safe_release_com(u);
        };
        refs.hold(bnm, [](void *p) { tt_SysFreeString(static_cast<BSTR>(p)); });

        /* Never pass fdexNameEnsure to the script engine when probing globals (window expandos handle Ensure). */
        DWORD probe_flags = grfdex & ~0x2u /* fdexNameEnsure */;

        /* Always query live GetScriptDispatch so engines that populate script_disp dynamically work. */
        WCHAR kWindow[] = { 'w','i','n','d','o','w',0 };
        for (size_t i = 0; i < snap.size(); i++) {
            const auto &e = snap[i];
            if (!e || !e->as || !tt_probe_com_iface(e->as, 11, true)) continue;
            IDispatch *sd = nullptr;
            {
                tt::AppCall app;
                if (e->as->GetScriptDispatch(kWindow, &sd) < 0) sd = nullptr;
            }
            if (sd) {
                refs.hold(sd, safe_rel);
            } else {
                SpBox<ScriptDispBox> box_h;
                if (box_h.p) {
                    { tt::SysvScopedLock l(mu_); *box_h.p = e->disp_box; }
                    std::shared_ptr<ScriptDispBox> &box = *box_h.p;
                    if (box && box->disp && tt_probe_com_iface(box->disp, 7, true)) {
                        { tt::AppCall app; box->disp->AddRef(); }
                        sd = box->disp;
                        refs.hold(sd, safe_rel);
                    }
                }
            }
            if (!sd) continue;
            if (!tt_probe_com_iface(sd, 7, true)) { refs.undo(sd); continue; }
            IDispatchEx_s *sdx = nullptr;
            {
                GUID iid_dx = IID_IDispatchEx_s;
                tt::AppCall app;
                if (sd->QueryInterface(iid_dx, reinterpret_cast<void **>(&sdx)) < 0) sdx = nullptr;
            }
            if (sdx) {
                refs.hold(sdx, safe_rel);
                if (!tt_probe_com_iface(sdx, 15, true)) { refs.undo(sdx); sdx = nullptr; }
            }

            DISPID inner = -1;
            HRESULT hr = kDispEUnknown_s;
            if (sdx) {
                tt::AppCall app;
                hr = sdx->GetDispID(bnm, probe_flags, &inner);
            } else {
                WCHAR *w = bnm;
                GUID kNull{};
                tt::AppCall app;
                hr = sd->GetIDsOfNames(kNull, &w, 1, 0x0409, &inner);
            }
            if (hr >= 0 && inner != -1) {
                BSTR mb = nullptr;
                if (sdx) {
                    HRESULT mhr = E_FAIL;
                    { tt::AppCall app; mhr = sdx->GetMemberName(inner, &mb); }
                    if (mhr < 0) mb = nullptr;
                    if (mb) refs.hold(mb, [](void *p) { tt_SysFreeString(static_cast<BSTR>(p)); });
                }
                if (sdx) refs.undo(sdx);
                refs.undo(sd);
                refs.undo(bnm);
                DISPID mapped = -1;
                {
                    std::u16string canonical;
                    if (!mb || !tt_peek_guest_wstr(mb, canonical) || canonical.empty()) {
                        if (!tt::try_str_reset_resize(canonical, name.size())) return E_OUTOFMEMORY;
                        if (!name.empty()) memcpy(&canonical[0], name.data(), name.size() * sizeof(char16_t));
                    }
                    if (mb) refs.undo(mb);
                    tt::SysvScopedLock l(mu_);
                    if (closed_) return kDispEUnknown_s;
                    for (size_t k = 0; k < disp_map_.size(); k++) {
                        if (disp_map_[k].engine_idx == i && disp_map_[k].inner_id == inner) {
                            mapped = kScriptDispidBase + (DISPID)k;
                            break;
                        }
                    }
                    if (mapped == -1) {
                        mapped = kScriptDispidBase + (DISPID)disp_map_.size();
                        if (mapped > kScriptDispidMax) return E_OUTOFMEMORY;
                        if (!tt::try_vec_grow(disp_map_, disp_map_.size() + 1)) return E_OUTOFMEMORY;
                        disp_map_.push_back(MappedDisp{ i, inner, std::move(canonical) });
                    }
                }
                if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out_id), (uint32_t)mapped)) return E_POINTER;
                return S_OK;
            }
            if (sdx) refs.undo(sdx);
            refs.undo(sd);
        }
        refs.undo(bnm);
        return kDispEUnknown_s;
    }

    HRESULT invoke_script_dispid(DISPID id, LCID lcid, WORD flags, DISPPARAMS *dp,
                                 VARIANT *res, EXCEPINFO *ei, void *sp_caller) override
    {
        if (id < kScriptDispidBase || id > kScriptDispidMax) return kDispEMember_s;
        size_t idx = (size_t)(id - kScriptDispidBase);
        SpBox<EngineEntry> e_box;
        if (!e_box.p) return E_OUTOFMEMORY;
        std::shared_ptr<EngineEntry> &e = *e_box.p;
        DISPID inner = -1;
        {
            tt::SysvScopedLock l(mu_);
            if (closed_ || idx >= disp_map_.size()) return kDispEMember_s;
            size_t eidx = disp_map_[idx].engine_idx;
            if (eidx >= engines_.size()) return kDispEMember_s;
            e = engines_[eidx];
            inner = disp_map_[idx].inner_id;
        }
        if (!e || !e->as || !tt_probe_com_iface(e->as, 11, true)) return kDispEMember_s;
        tt::CallRefs refs;
        auto safe_rel = [](void *p) {
            tt::IUnknown *u = static_cast<tt::IUnknown *>(p);
            safe_release_com(u);
        };
        WCHAR kWindow[] = { 'w','i','n','d','o','w',0 };
        IDispatch *sd = nullptr;
        {
            tt::AppCall app;
            if (e->as->GetScriptDispatch(kWindow, &sd) < 0) sd = nullptr;
        }
        if (sd) {
            refs.hold(sd, safe_rel);
        } else {
            SpBox<ScriptDispBox> box_h;
            if (box_h.p) {
                { tt::SysvScopedLock l(mu_); *box_h.p = e->disp_box; }
                std::shared_ptr<ScriptDispBox> &box = *box_h.p;
                if (box && box->disp && tt_probe_com_iface(box->disp, 7, true)) {
                    { tt::AppCall app; box->disp->AddRef(); }
                    sd = box->disp;
                    refs.hold(sd, safe_rel);
                }
            }
        }
        if (!sd) return kDispEMember_s;
        if (!tt_probe_com_iface(sd, 7, true)) return kDispEMember_s;
        IDispatchEx_s *sdx = nullptr;
        {
            GUID iid_dx = IID_IDispatchEx_s;
            tt::AppCall app;
            if (sd->QueryInterface(iid_dx, reinterpret_cast<void **>(&sdx)) < 0) sdx = nullptr;
        }
        if (sdx) refs.hold(sdx, safe_rel);
        HRESULT hr = kDispEMember_s;
        if (sdx && tt_probe_com_iface(sdx, 15, true)) {
            tt::AppCall app;
            hr = sdx->InvokeEx(inner, lcid, flags, dp, res, ei, sp_caller);
        } else {
            GUID kNull{};
            tt::AppCall app;
            hr = sd->Invoke(inner, kNull, lcid, flags, dp, res, ei, nullptr);
        }
        if (sdx) refs.undo(sdx);
        refs.undo(sd);
        return hr;
    }

    HRESULT get_script_member_name(DISPID id, BSTR *out_name) override
    {
        if (!tt::com_clear(out_name)) return E_POINTER;
        if (id < kScriptDispidBase || id > kScriptDispidMax) return kDispEMember_s;
        size_t idx = (size_t)(id - kScriptDispidBase);
        std::u16string nm;
        {
            tt::SysvScopedLock l(mu_);
            if (closed_ || idx >= disp_map_.size()) return kDispEMember_s;
            nm = disp_map_[idx].orig_name;
        }
        return mshtml_alloc_bstr(nm, out_name);
    }

    HRESULT collect_garbage() override
    {
        tt::BoxVec<std::shared_ptr<EngineEntry>> snap_box;
        if (!snap_box.v) return E_OUTOFMEMORY;
        std::vector<std::shared_ptr<EngineEntry>> &snap = *snap_box.v;
        {
            tt::SysvScopedLock l(mu_);
            if (closed_) return S_OK;
            if (!tt::try_vec_grow(snap, engines_.size())) return E_OUTOFMEMORY;
            snap = engines_;
        }
        for (const auto &e : snap) {
            if (e && e->gc && tt_probe_com_iface(e->gc, 4, true)) {
                tt::AppCall app;
                e->gc->CollectGarbage(1 /* SCRIPTGCTYPE_EXHAUSTIVE */);
            }
        }
        return S_OK;
    }
};

std::shared_ptr<IScriptHost> tt_mshtml_create_script_host(IMshtmlDocumentHost *host)
{
    if (!host) return nullptr;
    return tt::try_make_shared<ScriptHostImpl>(host);
}

} // namespace tt_mshtml
