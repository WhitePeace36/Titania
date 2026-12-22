/*
 * p2_web_mshtml_classes: All 45 remaining unique P2-2 web COM classes across
 * mshtml (35), urlmon (8), iertutil (1), and ieframe (1 — Internet only; the 7
 * shared shdocvw/ieframe classes are registered separately by Topic 484).
 *
 * Rules followed strictly:
 *   - All COM interfaces and concrete classes live inside named namespace `tt_p2_mshtml`
 *     (never anonymous namespace — guardrail Check 10).
 *   - Single inheritance on every COM interface / sub-object, NO virtual destructors,
 *     NO RTTI, NO exceptions.
 *   - Every COM method is WINAPI; zero raw `long`/`unsigned long` in ABI signatures
 *     or guest structs.
 *   - Canonical IUnknown identity, symmetry, and transitivity across all embedded
 *     sub-object interfaces; every QueryInterface probes both `riid` and `ppv`,
 *     returns E_POINTER on NULL/unwritable `ppv`, and clears `*ppv = nullptr` before
 *     returning E_NOINTERFACE.
 *   - Atomic AddRef/Release; mutexes are NEVER held across guest COM calls or
 *     OLEAUT32/heap callbacks.
 *   - Every guest pointer/string/size is probed via tt_mem_readable / tt_mem_writable /
 *     tt_safe_cwcsnlen / tt_safe_cstrnlen and tt::checked_mul / tt::checked_add.
 */

#include "titania.h"
#include "com.h"
#include "oleauto.h"
#include "p2_web_ifaces.h"
#include "mshtml_internal.h"
#include "com_moniker.h"
#include "util/str_conv.h"
#include "util/guest_probe.h"
#include "util/url_pct.h"
#include "util/com_alloc.h"

#include <cstring>
#include <memory>
#include <netdb.h>
#include <new>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

extern void tt_com_register_progid(const char *progid, const GUID *clsid); /* misc.cpp */
HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out); /* misc.cpp */
extern void tt_urlmon_obj_addref(void);
extern void tt_urlmon_obj_release(void);
extern bool tt_msxml_xslt_transform(const std::string &xml_bytes, const std::string &xsl_bytes, std::string *out_utf8); /* msxml.cpp */

namespace tt_p2_mshtml {

/* ================================================================== HRESULTs & constants */

constexpr HRESULT CLASS_E_CLASSNOTAVAIL_m    = (HRESULT)0x80040111;
constexpr HRESULT E_ACCESSDENIED_m           = (HRESULT)0x80070005;
constexpr HRESULT E_UNEXPECTED_m             = (HRESULT)0x8000FFFF;
constexpr HRESULT E_INSUFFICIENT_BUF_m       = (HRESULT)0x8007007A;
constexpr HRESULT INET_E_DEFAULT_ACTION_m    = (HRESULT)0x800C0011;
constexpr HRESULT INET_E_INVALID_URL_m       = (HRESULT)0x800C0002;
constexpr HRESULT INET_E_CANNOT_CONNECT_m    = (HRESULT)0x800C0004;
constexpr HRESULT INET_E_RESOURCE_NOT_FOUND_m = (HRESULT)0x800C0005;
constexpr HRESULT INET_E_DOWNLOAD_FAILURE_m  = (HRESULT)0x800C0008;
constexpr HRESULT INET_E_REDIRECT_FAILED_m   = (HRESULT)0x800C0014;
constexpr HRESULT INET_E_RESULT_DISPATCHED_m = (HRESULT)0x800C0200;
constexpr HRESULT INET_E_USE_DEFAULT_PROTOCOLHANDLER_m = (HRESULT)0x800C0011;
constexpr HRESULT OLECMDERR_E_NOTSUPPORTED_m = (HRESULT)0x80040100;
constexpr HRESULT OLE_E_NOTRUNNING_m         = (HRESULT)0x80040005;
constexpr HRESULT STG_E_INVALIDFUNCTION_m    = (HRESULT)0x80030001;

constexpr DWORD URLZONE_LOCAL_MACHINE_m = 0;
constexpr DWORD URLZONE_INTRANET_m      = 1;
constexpr DWORD URLZONE_TRUSTED_m       = 2;
constexpr DWORD URLZONE_INTERNET_m      = 3;
constexpr DWORD URLZONE_UNTRUSTED_m     = 4;
constexpr DWORD URLZONE_INVALID_m       = 0xFFFFFFFFu;

constexpr DWORD Uri_CREATE_ALLOW_RELATIVE_m = 0x00000001u;
constexpr DWORD Uri_CREATE_CANONICALIZE_m   = 0x00000100u;

constexpr ULONG BINDSTATUS_FINDINGRESOURCE_m        = 1;
constexpr ULONG BINDSTATUS_CONNECTING_m             = 2;
constexpr ULONG BINDSTATUS_REDIRECTING_m            = 3;
constexpr ULONG BINDSTATUS_SENDINGREQUEST_m         = 11;
constexpr ULONG BINDSTATUS_MIMETYPEAVAILABLE_m      = 13;
constexpr ULONG BINDSTATUS_CACHEFILENAMEAVAILABLE_m = 14;
constexpr ULONG BINDSTATUS_DIRECTBIND_m             = 30;
constexpr ULONG BINDSTATUS_RAWMIMETYPE_m            = 31;
constexpr ULONG BINDSTATUS_ACCEPTRANGES_m           = 33;
constexpr ULONG BINDSTRING_ACCEPT_MIMES_m           = 2;
constexpr ULONG BINDSTRING_USER_AGENT_m             = 10;
constexpr ULONG BINDSTRING_POST_COOKIE_m            = 12;
constexpr DWORD BINDF_NEEDFILE_m                    = 0x00000040u;
constexpr DWORD BINDF_FROMURLMON_m                  = 0x00100000u;
constexpr DWORD BINDINFO_OPTIONS_DISABLEAUTOREDIRECTS_m = 0x40000000u;
constexpr DWORD BSCF_FIRSTDATANOTIFICATION_m        = 0x01;
constexpr DWORD BSCF_INTERMEDIATEDATANOTIFICATION_m = 0x02;
constexpr DWORD BSCF_LASTDATANOTIFICATION_m         = 0x04;
constexpr DWORD BSCF_DATAFULLYAVAILABLE_m           = 0x08;

constexpr ULONG IMGCHG_SIZE_m       = 0x0001u;
constexpr ULONG IMGCHG_VIEW_m       = 0x0002u;
constexpr ULONG IMGCHG_COMPLETE_m   = 0x0004u;
constexpr ULONG IMGCHG_ANIMATE_m    = 0x0008u;
constexpr ULONG IMGCHG_MASK_m       = 0x000Fu;
constexpr ULONG IMGLOAD_NOTLOADED_m = 0x00100000u;
constexpr ULONG IMGLOAD_COMPLETE_m  = 0x01000000u;
constexpr ULONG IMGBITS_TOTAL_m     = 0x08000000u;

constexpr size_t MAX_WEB_CHARS = 0x10000;   /* 64 Ki WCHARs */
constexpr size_t MAX_OPT_BYTES = 0x100000;  /* 1 MiB */
constexpr size_t MAX_DOC_BYTES = 0x400000;  /* 4 MiB */

inline bool ok_hr(HRESULT hr) { return hr >= 0; }
inline bool err_hr(HRESULT hr) { return hr < 0; }
inline HRESULT hr_from_win32(DWORD e) { return e ? (HRESULT)((e & 0xFFFFu) | 0x80070000u) : S_OK; }

/* ================================================================== ABI structs (LLP64-safe) */

struct RECT_m  { LONG left, top, right, bottom; };
struct POINT_m { LONG x, y; };
struct SIZE_m  { LONG cx, cy; };
static_assert(sizeof(RECT_m) == 16 && sizeof(POINT_m) == 8 && sizeof(SIZE_m) == 8);

struct MSG_m {
    HWND hwnd;
    UINT message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD time;
    POINT_m pt;
};
static_assert(sizeof(MSG_m) == (TT_64 ? 48 : 28));

struct PROPPAGEINFO_m {
    ULONG cb;
    WCHAR *pszTitle;
    SIZE_m size;
    WCHAR *pszDocString;
    WCHAR *pszHelpFile;
    DWORD dwHelpContext;
};
static_assert(sizeof(PROPPAGEINFO_m) == (TT_64 ? 48 : 28));

struct OLECMD_m {
    ULONG cmdID;
    DWORD cmdf;
};
static_assert(sizeof(OLECMD_m) == 8);

struct OLECMDTEXT_m {
    DWORD cmdtextf;
    ULONG cwActual;
    ULONG cwBuf;
    WCHAR rgwz[1];
};
static_assert(sizeof(OLECMDTEXT_m) == 16);

struct PROTOCOLDATA_m {
    DWORD grfFlags;
    DWORD dwState;
    void *pData;
    ULONG cbData;
};
static_assert(sizeof(PROTOCOLDATA_m) == (TT_64 ? 24 : 16));

struct STGMEDIUM_m {
    DWORD tymed;
    union {
        void *hGlobal;
        WCHAR *lpszFileName;
        void *pstm;
    };
    tt::IUnknown *pUnkForRelease;
};
static_assert(sizeof(STGMEDIUM_m) == (TT_64 ? 24 : 12));

struct SECURITY_ATTRIBUTES_m {
    DWORD nLength;
    void *lpSecurityDescriptor;
    BOOL bInheritHandle;
};
static_assert(sizeof(SECURITY_ATTRIBUTES_m) == (TT_64 ? 24 : 12));

struct BINDINFO_m {
    ULONG cbSize;
    WCHAR *szExtraInfo;
    STGMEDIUM_m stgmedData;
    DWORD grfBindInfoF;
    DWORD dwBindVerb;
    WCHAR *szCustomVerb;
    DWORD cbstgmedData;
    DWORD dwOptions;
    DWORD dwOptionsFlags;
    DWORD dwCodePage;
    SECURITY_ATTRIBUTES_m securityAttributes;
    GUID iid;
    tt::IUnknown *pUnk;
    DWORD dwReserved;
};
static_assert(sizeof(BINDINFO_m) == (TT_64 ? 128 : 84));
static_assert(offsetof(BINDINFO_m, stgmedData) == (TT_64 ? 16 : 8));
static_assert(offsetof(BINDINFO_m, dwBindVerb) == (TT_64 ? 44 : 24));
static_assert(offsetof(BINDINFO_m, cbstgmedData) == (TT_64 ? 56 : 32));
static_assert(offsetof(BINDINFO_m, dwOptions) == (TT_64 ? 60 : 36));

typedef void *HPALETTE_m;
typedef void *HGLOBAL_m;
typedef void (WINAPI *PFNIMGCTXCALLBACK_m)(void *, void *);

/* ================================================================== Interface IIDs */

TT_GUID(IID_IDispatch_m,            0x00020400, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_ISequentialStream_m,    0x0C733A30, 0x2A1C, 0x11CE, 0xAD,0xE5, 0x00,0xAA,0x00,0x44,0x77,0x3D);
TT_GUID(IID_IStream_m,              0x0000000C, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IPersist_m,             0x0000010C, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IPersistStream_m,       0x00000109, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IPersistFile_m,         0x0000010B, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IPersistStreamInit_m,   0x7FD52380, 0x4E07, 0x101B, 0xAE,0x2D, 0x08,0x00,0x2B,0x2E,0xC7,0x13);
TT_GUID(IID_IPersistMoniker_m,      0x79EAC9C9, 0xBAF9, 0x11CE, 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B);
TT_GUID(IID_IPersistHistory_m,      0x91A565C1, 0xE38F, 0x11D0, 0x94,0xBF, 0x00,0xA0,0xC9,0x05,0x5C,0xBF);
TT_GUID(IID_IConnectionPointContainer_m, 0xB196B284, 0xBAB4, 0x101A, 0xB6,0x9C, 0x00,0xAA,0x00,0x34,0x1D,0x07);
TT_GUID(IID_IConnectionPoint_m,     0xB196B286, 0xBAB4, 0x101A, 0xB6,0x9C, 0x00,0xAA,0x00,0x34,0x1D,0x07);
TT_GUID(DIID_HTMLDocumentEvents2_m, 0x3050F613, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_XMLView_m,            0x48123BC4, 0x99D9, 0x11D1, 0xA6,0xB3, 0x00,0xC0,0x4F,0xD9,0x15,0x55);
TT_GUID(IID_IObjectWithSite_m,      0xFC4801A3, 0x2BA9, 0x11CF, 0xA2,0x29, 0x00,0xAA,0x00,0x3D,0x73,0x52);
TT_GUID(IID_IOleObject_m,           0x00000112, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IOleCommandTarget_m,    0xB722BCCB, 0x4E68, 0x101B, 0xA2,0xBC, 0x00,0xAA,0x00,0x40,0x47,0x70);
TT_GUID(IID_IPropertyPage_m,        0xB196B28D, 0xBAB4, 0x101A, 0xB6,0x9C, 0x00,0xAA,0x00,0x34,0x1D,0x07);
TT_GUID(IID_IOptionArray_m,         0x22B6D492, 0x0F88, 0x11D1, 0xBA,0x19, 0x00,0xC0,0x4F,0xD9,0x12,0xD0);
TT_GUID(IID_IHtmlLoadOptions_m,     0xA71A0808, 0x0F88, 0x11D1, 0xBA,0x19, 0x00,0xC0,0x4F,0xD9,0x12,0xD0);
TT_GUID(IID_IZoneIdentifier_m,      0xCD45F185, 0x1B21, 0x48E2, 0x96,0x7B, 0xEA,0xD7,0x43,0xA8,0x91,0x4E);
TT_GUID(IID_IServiceProvider_m,     0x6D5140C1, 0x7436, 0x11CE, 0x80,0x34, 0x00,0xAA,0x00,0x60,0x09,0xFA);
TT_GUID(IID_IHttpNegotiate_m,       0x79EAC9D2, 0xBAF9, 0x11CE, 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B);
TT_GUID(IID_IHttpNegotiate2_m,      0x4F9F9FCB, 0xE0F4, 0x48EB, 0xB7,0xAB, 0xFA,0x2E,0xA9,0x36,0x5C,0xB4);
TT_GUID(IID_IWinInetInfo_m,         0x79EAC9D6, 0xBAFA, 0x11CE, 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B);
TT_GUID(IID_IWinInetHttpInfo_m,     0x79EAC9D8, 0xBAFA, 0x11CE, 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B);
TT_GUID(IID_IInternetBindInfo_m,    0x79EAC9E1, 0xBAF9, 0x11CE, 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B);
TT_GUID(IID_IInternetProtocolRoot_m,0x79EAC9E3, 0xBAF9, 0x11CE, 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B);
TT_GUID(IID_IInternetProtocol_m,    0x79EAC9E4, 0xBAF9, 0x11CE, 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B);
TT_GUID(IID_IInternetProtocolSink_m,0x79EAC9E5, 0xBAF9, 0x11CE, 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B);
TT_GUID(IID_IInternetPriority_m,    0x79EAC9EB, 0xBAF9, 0x11CE, 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B);
TT_GUID(IID_IInternetProtocolInfo_m,0x79EAC9EC, 0xBAF9, 0x11CE, 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B);
TT_GUID(IID_IInternetProtocolEx_m,  0xC7A98E66, 0x1010, 0x492C, 0xA1,0xC8, 0xC8,0x09,0xE1,0xF7,0x59,0x05);
TT_GUID(IID_IUri_m,                 0xA39EE748, 0x6A27, 0x4817, 0xA6,0xF2, 0x13,0x91,0x4B,0xEF,0x58,0x90);
TT_GUID(IID_IUriBuilder_m,          0x4221B2E1, 0x8955, 0x46C0, 0xBD,0x5B, 0xDE,0x98,0x97,0x56,0x5D,0xE7);
TT_GUID(IID_IMarshal_m,             0x00000003, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IImgCtx_m,              0x3050F3D7, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(IID_IHTMLDocument_m,        0x626FC520, 0xA41E, 0x11CF, 0xA7,0x31, 0x00,0xA0,0xC9,0x08,0x26,0x37);
TT_GUID(IID_IHTMLDocument2_m,       0x332C4425, 0x26CB, 0x11D0, 0xB4,0x83, 0x00,0xC0,0x4F,0xD9,0x01,0x19);
TT_GUID(IID_IHTMLDocument3_m,       0x3050F485, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(IID_IHTMLDocument6_m,       0x30510417, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(IID_IHTMLLocation_m,        0x163BB1E0, 0x6E00, 0x11CF, 0x83,0x7A, 0x48,0xDC,0x04,0xC1,0x00,0x00);
TT_GUID(IID_IHTMLWindow2_m,         0x332C4427, 0x26CB, 0x11D0, 0xB4,0x83, 0x00,0xC0,0x4F,0xD9,0x01,0x19);
TT_GUID(IID_IPropertyNotifySink_m,  0x9BFBBC02, 0xEFF1, 0x101A, 0x84,0xED, 0x00,0xAA,0x00,0x34,0x1D,0x07);
TT_GUID(IID_IMarkupServices_m,      0x3050F4A0, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(IID_IHTMLElement_m,         0x3050F1FF, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(IID_IHTMLPopup_m,           0x3050F666, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);

/* ================================================================== All 45 Unique CLSIDs */

/* ieframe (1 — ONLY Internet; the 7 shared shdocvw/ieframe CLSIDs belong to Topic 484) */
TT_GUID(CLSID_IEFrame_Internet,         0x871C5380, 0x42A0, 0x1069, 0xA2,0xEA, 0x08,0x00,0x2B,0x30,0x30,0x9D);

/* iertutil (1) */
TT_GUID(CLSID_CUri,                     0xDF2FCE13, 0x25EC, 0x45BB, 0x9D,0x4C, 0xCE,0xCD,0x47,0xC2,0x43,0x0C);

/* urlmon (8) */
TT_GUID(CLSID_CdlProtocol,              0x3DD53D40, 0x7B8B, 0x11D0, 0xB0,0x13, 0x00,0xAA,0x00,0x59,0xCE,0x02);
TT_GUID(CLSID_DeCompMimeFilter,         0x8F6B0360, 0xB80D, 0x11D0, 0xA9,0xB3, 0x00,0x60,0x97,0x94,0x23,0x11);
TT_GUID(CLSID_FileProtocol,             0x79EAC9E7, 0xBAF9, 0x11CE, 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B);
TT_GUID(CLSID_FtpProtocol,              0x79EAC9E3, 0xBAF9, 0x11CE, 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B);
TT_GUID(CLSID_GopherProtocol,           0x79EAC9E4, 0xBAF9, 0x11CE, 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B);
TT_GUID(CLSID_HttpProtocol,             0x79EAC9E2, 0xBAF9, 0x11CE, 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B);
TT_GUID(CLSID_HttpsProtocol,            0x79EAC9E5, 0xBAF9, 0x11CE, 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B);
TT_GUID(CLSID_MkProtocol,               0x79EAC9E6, 0xBAF9, 0x11CE, 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B);
TT_GUID(CLSID_PersistentZoneIdentifier, 0x0968E258, 0x16C7, 0x4DBA, 0xAA,0x86, 0x46,0x2D,0xD6,0x1E,0x31,0xA3);

/* mshtml (35) */
TT_GUID(CLSID_AboutProtocol,             0x3050F406, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_CAnchorBrowsePropertyPage, 0x3050F3BB, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_CBackgroundPropertyPage,   0x3050F232, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_CCDAnchorPropertyPage,     0x3050F1FC, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_CCDGenericPropertyPage,    0x3050F17F, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_CDocBrowsePropertyPage,    0x3050F3B4, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_CDwnBindInfo,              0x3050F3C2, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_CHiFiUses,                 0x5AAF51B3, 0xB1F0, 0x11D1, 0xB6,0xAB, 0x00,0xA0,0xC9,0x08,0x33,0xE9);
TT_GUID(CLSID_CHtmlComponentConstructor, 0x3050F4F8, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_CImageBrowsePropertyPage,  0x3050F3B3, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_CInlineStylePropertyPage,  0x3050F296, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_CPeerHandler,              0x5AAF51B2, 0xB1F0, 0x11D1, 0xB6,0xAB, 0x00,0xA0,0xC9,0x08,0x33,0xE9);
TT_GUID(CLSID_CRecalcEngine,             0x3050F499, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_CSvrOMUses,                0x3050F4F0, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_CoBMPFilter,               0x607FD4E8, 0x0A03, 0x11D1, 0xAB,0x1D, 0x00,0xC0,0x4F,0xC9,0xB3,0x04);
TT_GUID(CLSID_CrSource,                  0x65014010, 0x9F62, 0x11D1, 0xA6,0x51, 0x00,0x60,0x08,0x11,0xD5,0xCE);
TT_GUID(CLSID_ExternalFrameworkSite,     0x3050F163, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_HTADocument,               0x3050F5C8, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_HTMLDocument,              0x25336920, 0x03F9, 0x11CF, 0x8F,0xD0, 0x00,0xAA,0x00,0x68,0x6F,0x13);
TT_GUID(CLSID_HTMLLoadOptions,           0x18845040, 0x0FA5, 0x11D1, 0xBA,0x19, 0x00,0xC0,0x4F,0xD9,0x12,0xD0);
TT_GUID(CLSID_HTMLPluginDocument,        0x25336921, 0x03F9, 0x11CF, 0x8F,0xD0, 0x00,0xAA,0x00,0x68,0x6F,0x13);
TT_GUID(CLSID_HTMLPopup,                 0x3050F667, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_HTMLPopupDoc,              0x3050F67D, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_HTMLServerDoc,             0x3050F4E7, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_IImgCtx,                   0x3050F3D6, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_IntDitherer,               0x05F6FE1A, 0xECEF, 0x11D0, 0xAA,0xE7, 0x00,0xC0,0x4F,0xC9,0xB3,0x04);
TT_GUID(CLSID_JSProtocol,                0x3050F3B2, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_MHTMLDocument,             0x3050F3D9, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_MailtoProtocol,            0x3050F3DA, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_ResProtocol,               0x3050F3BC, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_SVGDocumentClass,          0x30590066, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
TT_GUID(CLSID_Scriptlet,                 0xAE24FDAE, 0x03C6, 0x11D1, 0x8B,0x76, 0x00,0x80,0xC7,0x44,0xF3,0x89);
TT_GUID(CLSID_SysimageProtocol,          0x76E67A63, 0x06E9, 0x11D2, 0xA8,0x40, 0x00,0x60,0x08,0x05,0x93,0x82);
TT_GUID(CLSID_TridentAPI,                0x429AF92C, 0xA51F, 0x11D2, 0x86,0x1E, 0x00,0xC0,0x4F,0xA3,0x5C,0x89);
TT_GUID(CLSID_XHTMLDocumentClass,        0x30590067, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);

/* ================================================================== Utility helpers */

template <class Fn>
inline Fn lookup_api(const char *dll, const char *name)
{
    return (Fn)tt_builtin_lookup(dll, name);
}

template <class T>
inline std::shared_ptr<T> make_com_ref(T *p, bool addref = true)
{
    if (!p) return {};
    if (addref) { tt::AppCall app; p->AddRef(); }
    return std::shared_ptr<T>(p, [](T *q) { if (q) { tt::AppCall app; q->Release(); } });
}

inline bool probe_com_obj(const void *p, size_t min_slots = 3)
{
    return tt_probe_com_iface(p, min_slots, true);
}

inline bool extract_variant_bstr(const VARIANT &v, BSTR *out)
{
    if (v.vt == VT_BSTR) { *out = v.bstrVal; return true; }
    if (v.vt == (VT_BYREF | VT_BSTR)) {
        if (!v.pbstrVal || !tt_mem_readable(v.pbstrVal, sizeof(BSTR))) return false;
        memcpy(out, v.pbstrVal, sizeof(BSTR));
        return true;
    }
    if (v.vt == (VT_BYREF | VT_VARIANT)) {
        if (!v.pvarVal || !tt_mem_readable(v.pvarVal, sizeof(VARIANT))) return false;
        VARIANT inner;
        memcpy(&inner, v.pvarVal, sizeof(VARIANT));
        if (inner.vt == VT_BSTR) { *out = inner.bstrVal; return true; }
        if (inner.vt == (VT_BYREF | VT_BSTR)) {
            if (!inner.pbstrVal || !tt_mem_readable(inner.pbstrVal, sizeof(BSTR))) return false;
            memcpy(out, inner.pbstrVal, sizeof(BSTR));
            return true;
        }
    }
    return false;
}

inline bool extract_variant_i4(const VARIANT &v, LONG *out)
{
    if (v.vt == VT_I4) { *out = v.lVal; return true; }
    if (v.vt == (VT_BYREF | VT_I4)) {
        if (!v.plVal || !tt_mem_readable(v.plVal, sizeof(LONG))) return false;
        memcpy(out, v.plVal, sizeof(LONG));
        return true;
    }
    if (v.vt == (VT_BYREF | VT_VARIANT)) {
        if (!v.pvarVal || !tt_mem_readable(v.pvarVal, sizeof(VARIANT))) return false;
        VARIANT inner;
        memcpy(&inner, v.pvarVal, sizeof(VARIANT));
        if (inner.vt == VT_I4) { *out = inner.lVal; return true; }
        if (inner.vt == (VT_BYREF | VT_I4)) {
            if (!inner.plVal || !tt_mem_readable(inner.plVal, sizeof(LONG))) return false;
            memcpy(out, inner.plVal, sizeof(LONG));
            return true;
        }
    }
    return false;
}

inline bool probe_qi(const GUID *piid, void **ppv, GUID *gid, HRESULT *err)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) {
        *err = E_POINTER;
        return false;
    }
    *ppv = nullptr;
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) {
        *err = E_INVALIDARG;
        return false;
    }
    memcpy(gid, piid, sizeof(GUID));
    return true;
}

inline bool read_wstr(const WCHAR *p, std::u16string &out, size_t max_chars = MAX_WEB_CHARS)
{
    if (!p) return false;
    size_t len = 0;
    if (!tt_safe_cwcsnlen(p, max_chars + 1, &len)) return false;
    out.assign((const char16_t *)p, len);
    return true;
}

inline bool read_bstr_or_empty(BSTR b, std::u16string &out)
{
    if (!b) {
        out.clear();
        return true;
    }
    return read_wstr((const WCHAR *)b, out);
}

inline HRESULT alloc_bstr_out(const std::u16string &s, BSTR *out)
{
    if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_POINTER;
    *out = nullptr;
    BSTR b = tt_SysAllocStringLen((const WCHAR *)s.data(), (UINT)s.size());
    if (!b) return E_OUTOFMEMORY;
    *out = b;
    return S_OK;
}

inline char16_t ascii_lower16(char16_t c)
{
    return (c >= u'A' && c <= u'Z') ? (char16_t)(c + (u'a' - u'A')) : c;
}

inline bool eq_ascii_ci(const std::u16string &a, const char16_t *b)
{
    size_t i = 0;
    for (; b[i]; i++) {
        if (i >= a.size()) return false;
        if (ascii_lower16(a[i]) != ascii_lower16(b[i])) return false;
    }
    return i == a.size();
}

inline bool starts_with_ci(const std::u16string &s, const char16_t *prefix)
{
    for (size_t i = 0; prefix[i]; i++) {
        if (i >= s.size()) return false;
        if (ascii_lower16(s[i]) != ascii_lower16(prefix[i])) return false;
    }
    return true;
}

inline std::u16string to_lower_ascii(const std::u16string &s)
{
    std::u16string r = s;
    for (char16_t &c : r) c = ascii_lower16(c);
    return r;
}

inline std::string u16_to_utf8(const std::u16string &s)
{
    return tt_u16_to_utf8(s);
}

inline std::u16string utf8_to_u16(const uint8_t *data, size_t len)
{
    std::u16string out;
    if (!data || !len) return out;
    /* Handle UTF-16LE BOM */
    if (len >= 2 && data[0] == 0xFF && data[1] == 0xFE) {
        size_t chars = (len - 2) / 2;
        out.resize(chars);
        if (chars) memcpy(out.data(), data + 2, chars * 2);
        return out;
    }
    /* Skip UTF-8 BOM if present */
    size_t i = 0;
    if (len >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF) i = 3;
    return tt_utf8_to_u16(data + i, len - i);
}

inline HRESULT write_wstr_result(const std::u16string &val, WCHAR *pwzResult, DWORD cchResult, DWORD *pcchResult)
{
    if (pcchResult && !tt_mem_writable(pcchResult, sizeof(DWORD))) return E_POINTER;
    DWORD needed = (DWORD)(val.size() + 1);
    if (!pwzResult || cchResult < needed) {
        if (pcchResult) *pcchResult = needed;
        return E_POINTER; /* urlmon ParseUrl/CombineUrl returns E_POINTER with NUL-inclusive count when buffer too small */
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)needed, sizeof(WCHAR), &bytes)) return E_INVALIDARG;
    if (!tt_mem_writable(pwzResult, bytes)) return E_POINTER;
    if (!val.empty()) memcpy(pwzResult, val.data(), val.size() * sizeof(WCHAR));
    pwzResult[val.size()] = 0;
    if (pcchResult) *pcchResult = (DWORD)val.size(); /* NUL-exclusive on S_OK, matching urlmon.cpp */
    return S_OK;
}

/* ================================================================== COM Interfaces (verified vtables) */

struct IStream_m : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
    virtual HRESULT WINAPI Seek(LONGLONG dlibMove, DWORD dwOrigin, ULONGLONG *plibNewPosition) = 0;
    virtual HRESULT WINAPI SetSize(ULONGLONG libNewSize) = 0;
    virtual HRESULT WINAPI CopyTo(IStream_m *pstm, ULONGLONG cb, ULONGLONG *pcbRead, ULONGLONG *pcbWritten) = 0;
    virtual HRESULT WINAPI Commit(DWORD grfCommitFlags) = 0;
    virtual HRESULT WINAPI Revert() = 0;
    virtual HRESULT WINAPI LockRegion(ULONGLONG libOffset, ULONGLONG cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI UnlockRegion(ULONGLONG libOffset, ULONGLONG cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI Stat(void *pstatstg, DWORD grfStatFlag) = 0;
    virtual HRESULT WINAPI Clone(IStream_m **ppstm) = 0;
};

struct IPersist_m : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
};

struct IPersistStream_m : IPersist_m {
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(IStream_m *pStm) = 0;
    virtual HRESULT WINAPI Save(IStream_m *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(ULONGLONG *pcbSize) = 0;
};

struct IPersistStreamInit_m : IPersist_m {
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(IStream_m *pStm) = 0;
    virtual HRESULT WINAPI Save(IStream_m *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(ULONGLONG *pCbSize) = 0;
    virtual HRESULT WINAPI InitNew() = 0;
};

struct IPersistFile_m : IPersist_m {
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(const WCHAR *pszFileName, DWORD dwMode) = 0;
    virtual HRESULT WINAPI Save(const WCHAR *pszFileName, BOOL fRemember) = 0;
    virtual HRESULT WINAPI SaveCompleted(const WCHAR *pszFileName) = 0;
    virtual HRESULT WINAPI GetCurFile(WCHAR **ppszFileName) = 0;
};

struct IPersistMoniker_m : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(BOOL fFullyAvailable, ttcom::IMoniker *pimkName, ttcom::IBindCtx *pibc, DWORD grfMode) = 0;
    virtual HRESULT WINAPI Save(ttcom::IMoniker *pimkName, ttcom::IBindCtx *pbc, BOOL fRemember) = 0;
    virtual HRESULT WINAPI SaveCompleted(ttcom::IMoniker *pimkName, ttcom::IBindCtx *pibc) = 0;
    virtual HRESULT WINAPI GetCurMoniker(ttcom::IMoniker **ppimkName) = 0;
};

struct IPersistHistory_m : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI LoadHistory(IStream_m *pStream, ttcom::IBindCtx *pbc) = 0;
    virtual HRESULT WINAPI SaveHistory(IStream_m *pStream) = 0;
    virtual HRESULT WINAPI SetPositionCookie(DWORD dwPositioncookie) = 0;
    virtual HRESULT WINAPI GetPositionCookie(DWORD *pdwPositioncookie) = 0;
};

struct IConnectionPoint_m : tt::IUnknown {
    virtual HRESULT WINAPI GetConnectionInterface(GUID *pIID) = 0;
    virtual HRESULT WINAPI GetConnectionPointContainer(void **ppCPC) = 0;
    virtual HRESULT WINAPI Advise(tt::IUnknown *pUnkSink, DWORD *pdwCookie) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD dwCookie) = 0;
    virtual HRESULT WINAPI EnumConnections(void **ppEnum) = 0;
};

struct IConnectionPointContainer_m : tt::IUnknown {
    virtual HRESULT WINAPI EnumConnectionPoints(void **ppEnum) = 0;
    virtual HRESULT WINAPI FindConnectionPoint(const GUID &riid, IConnectionPoint_m **ppCP) = 0;
};

struct IObjectWithSite_m : tt::IUnknown {
    virtual HRESULT WINAPI SetSite(tt::IUnknown *pUnkSite) = 0;
    virtual HRESULT WINAPI GetSite(const GUID &riid, void **ppvSite) = 0;
};

struct IOleObject_m : tt::IUnknown {
    virtual HRESULT WINAPI SetClientSite(tt::IUnknown *pClientSite) = 0;
    virtual HRESULT WINAPI GetClientSite(tt::IUnknown **ppClientSite) = 0;
    virtual HRESULT WINAPI SetHostNames(const WCHAR *szContainerApp, const WCHAR *szContainerObj) = 0;
    virtual HRESULT WINAPI Close(DWORD dwSaveOption) = 0;
    virtual HRESULT WINAPI SetMoniker(DWORD dwWhichMoniker, ttcom::IMoniker *pmk) = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD dwAssign, DWORD dwWhichMoniker, ttcom::IMoniker **ppmk) = 0;
    virtual HRESULT WINAPI InitFromData(tt::IUnknown *pDataObject, BOOL fCreation, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI GetClipboardData(DWORD dwReserved, tt::IUnknown **ppDataObject) = 0;
    virtual HRESULT WINAPI DoVerb(LONG iVerb, MSG_m *lpmsg, tt::IUnknown *pActiveSite, LONG lindex,
                                  HWND hwndParent, const RECT_m *lprcPosRect) = 0;
    virtual HRESULT WINAPI EnumVerbs(void **ppEnumOleVerb) = 0;
    virtual HRESULT WINAPI Update() = 0;
    virtual HRESULT WINAPI IsUpToDate() = 0;
    virtual HRESULT WINAPI GetUserClassID(GUID *pClsid) = 0;
    virtual HRESULT WINAPI GetUserType(DWORD dwFormOfType, WCHAR **pszUserType) = 0;
    virtual HRESULT WINAPI SetExtent(DWORD dwDrawAspect, SIZE_m *psizel) = 0;
    virtual HRESULT WINAPI GetExtent(DWORD dwDrawAspect, SIZE_m *psizel) = 0;
    virtual HRESULT WINAPI Advise(tt::IUnknown *pAdvSink, DWORD *pdwConnection) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD dwConnection) = 0;
    virtual HRESULT WINAPI EnumAdvise(void **ppenumAdvise) = 0;
    virtual HRESULT WINAPI GetMiscStatus(DWORD dwAspect, DWORD *pdwStatus) = 0;
    virtual HRESULT WINAPI SetColorScheme(void *pLogpal) = 0;
};

struct IOleCommandTarget_m : tt::IUnknown {
    virtual HRESULT WINAPI QueryStatus(const GUID *pguidCmdGroup, ULONG cCmds, OLECMD_m *prgCmds, OLECMDTEXT_m *pCmdText) = 0;
    virtual HRESULT WINAPI Exec(const GUID *pguidCmdGroup, DWORD nCmdID, DWORD nCmdexecopt, VARIANT *pvaIn, VARIANT *pvaOut) = 0;
};

struct IPropertyPage_m : tt::IUnknown {
    virtual HRESULT WINAPI SetPageSite(tt::IUnknown *pPageSite) = 0;
    virtual HRESULT WINAPI Activate(HWND hWndParent, const RECT_m *pRect, BOOL bModal) = 0;
    virtual HRESULT WINAPI Deactivate() = 0;
    virtual HRESULT WINAPI GetPageInfo(PROPPAGEINFO_m *pPageInfo) = 0;
    virtual HRESULT WINAPI SetObjects(ULONG cObjects, tt::IUnknown **ppUnk) = 0;
    virtual HRESULT WINAPI Show(UINT nCmdShow) = 0;
    virtual HRESULT WINAPI Move(const RECT_m *pRect) = 0;
    virtual HRESULT WINAPI IsPageDirty() = 0;
    virtual HRESULT WINAPI Apply() = 0;
    virtual HRESULT WINAPI Help(const WCHAR *pszHelpDir) = 0;
    virtual HRESULT WINAPI TranslateAccelerator(MSG_m *pMsg) = 0;
};

struct IOptionArray_m : tt::IUnknown {
    virtual HRESULT WINAPI QueryOption(DWORD dwOption, void *pBuffer, ULONG *pcbBuf) = 0;
    virtual HRESULT WINAPI SetOption(DWORD dwOption, void *pBuffer, ULONG cbBuf) = 0;
};

struct IHtmlLoadOptions_m : IOptionArray_m {};

struct IZoneIdentifier_m : tt::IUnknown {
    virtual HRESULT WINAPI GetId(DWORD *pdwZone) = 0;
    virtual HRESULT WINAPI SetId(DWORD dwZone) = 0;
    virtual HRESULT WINAPI Remove() = 0;
};

struct IMarshal_m : tt::IUnknown {
    virtual HRESULT WINAPI GetUnmarshalClass(const GUID &riid, void *pv, DWORD dwDestContext, void *pvDestContext, DWORD mshlflags, GUID *pCid) = 0;
    virtual HRESULT WINAPI GetMarshalSizeMax(const GUID &riid, void *pv, DWORD dwDestContext, void *pvDestContext, DWORD mshlflags, DWORD *pSize) = 0;
    virtual HRESULT WINAPI MarshalInterface(IStream_m *pStm, const GUID &riid, void *pv, DWORD dwDestContext, void *pvDestContext, DWORD mshlflags) = 0;
    virtual HRESULT WINAPI UnmarshalInterface(IStream_m *pStm, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI ReleaseMarshalData(IStream_m *pStm) = 0;
    virtual HRESULT WINAPI DisconnectObject(DWORD dwReserved) = 0;
};

struct IServiceProvider_m : tt::IUnknown {
    virtual HRESULT WINAPI QueryService(const GUID &guidService, const GUID &riid, void **ppvObject) = 0;
};

struct IHttpNegotiate_m : tt::IUnknown {
    virtual HRESULT WINAPI BeginningTransaction(const WCHAR *szURL, const WCHAR *szHeaders,
                                                DWORD dwReserved, WCHAR **pszAdditionalHeaders) = 0;
    virtual HRESULT WINAPI OnResponse(DWORD dwResponseCode, const WCHAR *szResponseHeaders,
                                      const WCHAR *szRequestHeaders, WCHAR **pszAdditionalRequestHeaders) = 0;
};

struct IHttpNegotiate2_m : IHttpNegotiate_m {
    virtual HRESULT WINAPI GetRootSecurityId(BYTE *pbSecurityId, DWORD *pcbSecurityId, ULONG_PTR dwReserved) = 0;
};

struct IWinInetInfo_m : tt::IUnknown {
    virtual HRESULT WINAPI QueryOption(DWORD dwOption, void *pBuffer, DWORD *pcbBuf) = 0;
};

struct IWinInetHttpInfo_m : IWinInetInfo_m {
    virtual HRESULT WINAPI QueryInfo(DWORD dwOption, void *pBuffer, DWORD *pcbBuf,
                                     DWORD *pdwFlags, DWORD *pdwReserved) = 0;
};

struct IInternetProtocolSink_m : tt::IUnknown {
    virtual HRESULT WINAPI Switch(PROTOCOLDATA_m *pProtocolData) = 0;
    virtual HRESULT WINAPI ReportProgress(ULONG ulStatusCode, const WCHAR *szStatusText) = 0;
    virtual HRESULT WINAPI ReportData(DWORD grfBSCF, ULONG ulProgress, ULONG ulProgressMax) = 0;
    virtual HRESULT WINAPI ReportResult(HRESULT hrResult, DWORD dwError, const WCHAR *szResult) = 0;
};

struct IInternetBindInfo_m : tt::IUnknown {
    virtual HRESULT WINAPI GetBindInfo(DWORD *grfBINDF, void *pbindinfo) = 0;
    virtual HRESULT WINAPI GetBindString(ULONG ulStringType, WCHAR **ppwzStr, ULONG cEl, ULONG *pcElFetched) = 0;
};

struct IInternetProtocolRoot_m : tt::IUnknown {
    virtual HRESULT WINAPI Start(const WCHAR *szUrl, IInternetProtocolSink_m *pOIProtSink,
                                 IInternetBindInfo_m *pOIBindInfo, DWORD grfPI, ULONG_PTR dwReserved) = 0;
    virtual HRESULT WINAPI Continue(PROTOCOLDATA_m *pProtocolData) = 0;
    virtual HRESULT WINAPI Abort(HRESULT hrReason, DWORD dwOptions) = 0;
    virtual HRESULT WINAPI Terminate(DWORD dwOptions) = 0;
    virtual HRESULT WINAPI Suspend() = 0;
    virtual HRESULT WINAPI Resume() = 0;
};

struct IInternetProtocol_m : IInternetProtocolRoot_m {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Seek(LONGLONG dlibMove, DWORD dwOrigin, ULONGLONG *plibNewPosition) = 0;
    virtual HRESULT WINAPI LockRequest(DWORD dwOptions) = 0;
    virtual HRESULT WINAPI UnlockRequest() = 0;
};

struct IUri_m : tt::IUnknown {
    virtual HRESULT WINAPI GetPropertyBSTR(DWORD uriProp, BSTR *pbstrProperty, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetPropertyLength(DWORD uriProp, DWORD *pcchProperty, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetPropertyDWORD(DWORD uriProp, DWORD *pdwProperty, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI HasProperty(DWORD uriProp, BOOL *pfHasProperty) = 0;
    virtual HRESULT WINAPI GetAbsoluteUri(BSTR *pbstrAbsoluteUri) = 0;
    virtual HRESULT WINAPI GetAuthority(BSTR *pbstrAuthority) = 0;
    virtual HRESULT WINAPI GetDisplayUri(BSTR *pbstrDisplayString) = 0;
    virtual HRESULT WINAPI GetDomain(BSTR *pbstrDomain) = 0;
    virtual HRESULT WINAPI GetExtension(BSTR *pbstrExtension) = 0;
    virtual HRESULT WINAPI GetFragment(BSTR *pbstrFragment) = 0;
    virtual HRESULT WINAPI GetHost(BSTR *pbstrHost) = 0;
    virtual HRESULT WINAPI GetPassword(BSTR *pbstrPassword) = 0;
    virtual HRESULT WINAPI GetPath(BSTR *pbstrPath) = 0;
    virtual HRESULT WINAPI GetPathAndQuery(BSTR *pbstrPathAndQuery) = 0;
    virtual HRESULT WINAPI GetQuery(BSTR *pbstrQuery) = 0;
    virtual HRESULT WINAPI GetRawUri(BSTR *pbstrRawUri) = 0;
    virtual HRESULT WINAPI GetSchemeName(BSTR *pbstrSchemeName) = 0;
    virtual HRESULT WINAPI GetUserInfo(BSTR *pbstrUserInfo) = 0;
    virtual HRESULT WINAPI GetUserName(BSTR *pbstrUserName) = 0;
    virtual HRESULT WINAPI GetHostType(DWORD *pdwHostType) = 0;
    virtual HRESULT WINAPI GetPort(DWORD *pdwPort) = 0;
    virtual HRESULT WINAPI GetScheme(DWORD *pdwScheme) = 0;
    virtual HRESULT WINAPI GetZone(DWORD *pdwZone) = 0;
    virtual HRESULT WINAPI GetProperties(DWORD *pdwFlags) = 0;
    virtual HRESULT WINAPI IsEqual(IUri_m *pUri, BOOL *pfEqual) = 0;
};

struct IUriBuilder_m : tt::IUnknown {
    virtual HRESULT WINAPI CreateUriSimple(DWORD dwAllowEncodingPropertyMask, ULONG_PTR dwReserved, IUri_m **ppIUri) = 0;
    virtual HRESULT WINAPI CreateUri(DWORD dwCreateFlags, DWORD dwAllowEncodingPropertyMask, ULONG_PTR dwReserved, IUri_m **ppIUri) = 0;
    virtual HRESULT WINAPI CreateUriWithFlags(DWORD dwCreateFlags, DWORD dwUriBuilderFlags, DWORD dwAllowEncodingPropertyMask,
                                              ULONG_PTR dwReserved, IUri_m **ppIUri) = 0;
    virtual HRESULT WINAPI GetIUri(IUri_m **ppIUri) = 0;
    virtual HRESULT WINAPI SetIUri(IUri_m *pIUri) = 0;
    virtual HRESULT WINAPI GetFragment(DWORD *pcchFragment, const WCHAR **ppwzFragment) = 0;
    virtual HRESULT WINAPI GetHost(DWORD *pcchHost, const WCHAR **ppwzHost) = 0;
    virtual HRESULT WINAPI GetPassword(DWORD *pcchPassword, const WCHAR **ppwzPassword) = 0;
    virtual HRESULT WINAPI GetPath(DWORD *pcchPath, const WCHAR **ppwzPath) = 0;
    virtual HRESULT WINAPI GetPort(BOOL *pfHasPort, DWORD *pdwPort) = 0;
    virtual HRESULT WINAPI GetQuery(DWORD *pcchQuery, const WCHAR **ppwzQuery) = 0;
    virtual HRESULT WINAPI GetSchemeName(DWORD *pcchSchemeName, const WCHAR **ppwzSchemeName) = 0;
    virtual HRESULT WINAPI GetUserName(DWORD *pcchUserName, const WCHAR **ppwzUserName) = 0;
    virtual HRESULT WINAPI SetFragment(const WCHAR *pwzNewValue) = 0;
    virtual HRESULT WINAPI SetHost(const WCHAR *pwzNewValue) = 0;
    virtual HRESULT WINAPI SetPassword(const WCHAR *pwzNewValue) = 0;
    virtual HRESULT WINAPI SetPath(const WCHAR *pwzNewValue) = 0;
    virtual HRESULT WINAPI SetPort(BOOL fHasPort, DWORD dwNewValue) = 0;
    virtual HRESULT WINAPI SetQuery(const WCHAR *pwzNewValue) = 0;
    virtual HRESULT WINAPI SetSchemeName(const WCHAR *pwzNewValue) = 0;
    virtual HRESULT WINAPI SetUserName(const WCHAR *pwzNewValue) = 0;
    virtual HRESULT WINAPI RemoveProperties(DWORD dwPropertyMask) = 0;
    virtual HRESULT WINAPI HasBeenModified(BOOL *pfModified) = 0;
};

struct IInternetProtocolEx_m : IInternetProtocol_m {
    virtual HRESULT WINAPI StartEx(IUri_m *pUri, IInternetProtocolSink_m *pOIProtSink,
                                   IInternetBindInfo_m *pOIBindInfo, DWORD grfPI, ULONG_PTR dwReserved) = 0;
};

struct IInternetProtocolInfo_m : tt::IUnknown {
    virtual HRESULT WINAPI ParseUrl(const WCHAR *pwzUrl, DWORD ParseAction, DWORD dwParseFlags,
                                    WCHAR *pwzResult, DWORD cchResult, DWORD *pcchResult, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI CombineUrl(const WCHAR *pwzBaseUrl, const WCHAR *pwzRelativeUrl, DWORD dwCombineFlags,
                                      WCHAR *pwzResult, DWORD cchResult, DWORD *pcchResult, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI CompareUrl(const WCHAR *pwzUrl1, const WCHAR *pwzUrl2, DWORD dwCompareFlags) = 0;
    virtual HRESULT WINAPI QueryInfo(const WCHAR *pwzUrl, DWORD QueryOption, DWORD dwQueryFlags,
                                     void *pBuffer, DWORD cbBuffer, DWORD *pcbBuf, DWORD dwReserved) = 0;
};

struct IInternetPriority_m : tt::IUnknown {
    virtual HRESULT WINAPI SetPriority(LONG nPriority) = 0;
    virtual HRESULT WINAPI GetPriority(LONG *pnPriority) = 0;
};

struct IImgCtx_m : tt::IUnknown {
    virtual HRESULT WINAPI Load(const WCHAR *pszUrl, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI SelectChanges(ULONG ulChgOn, ULONG ulChgOff, BOOL fSignal) = 0;
    virtual HRESULT WINAPI SetCallback(PFNIMGCTXCALLBACK_m pfn, void *pvPrivateData) = 0;
    virtual HRESULT WINAPI Disconnect() = 0;
    virtual HRESULT WINAPI GetUpdateRects(RECT_m *prc, RECT_m *prcImg, LONG *pcrc) = 0;
    virtual HRESULT WINAPI GetStateInfo(ULONG *pulState, SIZE_m *psize, BOOL fClearChanges) = 0;
    virtual HRESULT WINAPI GetPalette(HPALETTE_m *phpal) = 0;
    virtual HRESULT WINAPI Draw(HDC hdc, RECT_m *prcBounds) = 0;
    virtual HRESULT WINAPI Tile(HDC hdc, POINT_m *pptBackOrg, RECT_m *prcClip, SIZE_m *psize) = 0;
    virtual HRESULT WINAPI StretchBlt(HDC hdc, INT dstX, INT dstY, INT dstXE, INT dstYE,
                                      INT srcX, INT srcY, INT srcXE, INT srcYE, DWORD dwROP) = 0;
};

struct IHTMLElement_m : IDispatch {
    /* [7..93] exact match to mshtml.h IHTMLElementVtbl (94 total slots) */
    virtual HRESULT WINAPI setAttribute(BSTR strAttributeName, VARIANT AttributeValue, LONG lFlags) = 0;
    virtual HRESULT WINAPI getAttribute(BSTR strAttributeName, LONG lFlags, VARIANT *AttributeValue) = 0;
    virtual HRESULT WINAPI removeAttribute(BSTR strAttributeName, LONG lFlags, VARIANT_BOOL *pfSuccess) = 0;
    virtual HRESULT WINAPI put_className(BSTR v) = 0;
    virtual HRESULT WINAPI get_className(BSTR *p) = 0;
    virtual HRESULT WINAPI put_id(BSTR v) = 0;
    virtual HRESULT WINAPI get_id(BSTR *p) = 0;
    virtual HRESULT WINAPI get_tagName(BSTR *p) = 0;
    virtual HRESULT WINAPI get_parentElement(IHTMLElement_m **p) = 0;
    virtual HRESULT WINAPI get_style(void **p) = 0;
    virtual HRESULT WINAPI put_onhelp(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onhelp(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onclick(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onclick(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondblclick(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondblclick(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onkeydown(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onkeydown(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onkeyup(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onkeyup(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onkeypress(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onkeypress(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmouseout(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmouseout(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmouseover(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmouseover(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmousemove(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmousemove(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmousedown(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmousedown(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmouseup(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmouseup(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_document(IDispatch **p) = 0;
    virtual HRESULT WINAPI put_title(BSTR v) = 0;
    virtual HRESULT WINAPI get_title(BSTR *p) = 0;
    virtual HRESULT WINAPI put_language(BSTR v) = 0;
    virtual HRESULT WINAPI get_language(BSTR *p) = 0;
    virtual HRESULT WINAPI put_onselectstart(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onselectstart(VARIANT *p) = 0;
    virtual HRESULT WINAPI scrollIntoView(VARIANT varargStart) = 0;
    virtual HRESULT WINAPI contains(IHTMLElement_m *pChild, VARIANT_BOOL *pfResult) = 0;
    virtual HRESULT WINAPI get_sourceIndex(LONG *p) = 0;
    virtual HRESULT WINAPI get_recordNumber(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_lang(BSTR v) = 0;
    virtual HRESULT WINAPI get_lang(BSTR *p) = 0;
    virtual HRESULT WINAPI get_offsetLeft(LONG *p) = 0;
    virtual HRESULT WINAPI get_offsetTop(LONG *p) = 0;
    virtual HRESULT WINAPI get_offsetWidth(LONG *p) = 0;
    virtual HRESULT WINAPI get_offsetHeight(LONG *p) = 0;
    virtual HRESULT WINAPI get_offsetParent(IHTMLElement_m **p) = 0;
    virtual HRESULT WINAPI put_innerHTML(BSTR v) = 0;
    virtual HRESULT WINAPI get_innerHTML(BSTR *p) = 0;
    virtual HRESULT WINAPI put_innerText(BSTR v) = 0;
    virtual HRESULT WINAPI get_innerText(BSTR *p) = 0;
    virtual HRESULT WINAPI put_outerHTML(BSTR v) = 0;
    virtual HRESULT WINAPI get_outerHTML(BSTR *p) = 0;
    virtual HRESULT WINAPI put_outerText(BSTR v) = 0;
    virtual HRESULT WINAPI get_outerText(BSTR *p) = 0;
    virtual HRESULT WINAPI insertAdjacentHTML(BSTR where, BSTR html) = 0;
    virtual HRESULT WINAPI insertAdjacentText(BSTR where, BSTR text) = 0;
    virtual HRESULT WINAPI get_parentTextEdit(IHTMLElement_m **p) = 0;
    virtual HRESULT WINAPI get_isTextEdit(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI click() = 0;
    virtual HRESULT WINAPI get_filters(void **p) = 0;
    virtual HRESULT WINAPI put_ondragstart(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondragstart(VARIANT *p) = 0;
    virtual HRESULT WINAPI toString(BSTR *String) = 0;
    virtual HRESULT WINAPI put_onbeforeupdate(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onbeforeupdate(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onafterupdate(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onafterupdate(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onerrorupdate(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onerrorupdate(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onrowexit(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onrowexit(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onrowenter(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onrowenter(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondatasetchanged(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondatasetchanged(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondataavailable(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondataavailable(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondatasetcomplete(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondatasetcomplete(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onfilterchange(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onfilterchange(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_children(IDispatch **p) = 0;
    virtual HRESULT WINAPI get_all(IDispatch **p) = 0;
};

struct IHTMLDocument_m : IDispatch {
    /* [7] */
    virtual HRESULT WINAPI get_Script(IDispatch **p) = 0;
};

struct IHTMLDocument2_m : IHTMLDocument_m {
    /* [8..115] exact match to mshtml.h IHTMLDocument2Vtbl (116 total slots) */
    virtual HRESULT WINAPI get_all(void **p) = 0;
    virtual HRESULT WINAPI get_body(IHTMLElement_m **p) = 0;
    virtual HRESULT WINAPI get_activeElement(IHTMLElement_m **p) = 0;
    virtual HRESULT WINAPI get_images(void **p) = 0;
    virtual HRESULT WINAPI get_applets(void **p) = 0;
    virtual HRESULT WINAPI get_links(void **p) = 0;
    virtual HRESULT WINAPI get_forms(void **p) = 0;
    virtual HRESULT WINAPI get_anchors(void **p) = 0;
    virtual HRESULT WINAPI put_title(BSTR v) = 0;
    virtual HRESULT WINAPI get_title(BSTR *p) = 0;
    virtual HRESULT WINAPI get_scripts(void **p) = 0;
    virtual HRESULT WINAPI put_designMode(BSTR v) = 0;
    virtual HRESULT WINAPI get_designMode(BSTR *p) = 0;
    virtual HRESULT WINAPI get_selection(void **p) = 0;
    virtual HRESULT WINAPI get_readyState(BSTR *p) = 0;
    virtual HRESULT WINAPI get_frames(void **p) = 0;
    virtual HRESULT WINAPI get_embeds(void **p) = 0;
    virtual HRESULT WINAPI get_plugins(void **p) = 0;
    virtual HRESULT WINAPI put_alinkColor(VARIANT v) = 0;
    virtual HRESULT WINAPI get_alinkColor(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_bgColor(VARIANT v) = 0;
    virtual HRESULT WINAPI get_bgColor(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_fgColor(VARIANT v) = 0;
    virtual HRESULT WINAPI get_fgColor(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_linkColor(VARIANT v) = 0;
    virtual HRESULT WINAPI get_linkColor(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_vlinkColor(VARIANT v) = 0;
    virtual HRESULT WINAPI get_vlinkColor(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_referrer(BSTR *p) = 0;
    virtual HRESULT WINAPI get_location(void **p) = 0;
    virtual HRESULT WINAPI get_lastModified(BSTR *p) = 0;
    virtual HRESULT WINAPI put_URL(BSTR v) = 0;
    virtual HRESULT WINAPI get_URL(BSTR *p) = 0;
    virtual HRESULT WINAPI put_domain(BSTR v) = 0;
    virtual HRESULT WINAPI get_domain(BSTR *p) = 0;
    virtual HRESULT WINAPI put_cookie(BSTR v) = 0;
    virtual HRESULT WINAPI get_cookie(BSTR *p) = 0;
    virtual HRESULT WINAPI put_expando(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_expando(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_charset(BSTR v) = 0;
    virtual HRESULT WINAPI get_charset(BSTR *p) = 0;
    virtual HRESULT WINAPI put_defaultCharset(BSTR v) = 0;
    virtual HRESULT WINAPI get_defaultCharset(BSTR *p) = 0;
    virtual HRESULT WINAPI get_mimeType(BSTR *p) = 0;
    virtual HRESULT WINAPI get_fileSize(BSTR *p) = 0;
    virtual HRESULT WINAPI get_fileCreatedDate(BSTR *p) = 0;
    virtual HRESULT WINAPI get_fileModifiedDate(BSTR *p) = 0;
    virtual HRESULT WINAPI get_fileUpdatedDate(BSTR *p) = 0;
    virtual HRESULT WINAPI get_security(BSTR *p) = 0;
    virtual HRESULT WINAPI get_protocol(BSTR *p) = 0;
    virtual HRESULT WINAPI get_nameProp(BSTR *p) = 0;
    virtual HRESULT WINAPI write(SAFEARRAY *psarray) = 0;
    virtual HRESULT WINAPI writeln(SAFEARRAY *psarray) = 0;
    virtual HRESULT WINAPI open(BSTR url, VARIANT name, VARIANT features, VARIANT replace, IDispatch **pomWindowResult) = 0;
    virtual HRESULT WINAPI close() = 0;
    virtual HRESULT WINAPI clear() = 0;
    virtual HRESULT WINAPI queryCommandSupported(BSTR cmdID, VARIANT_BOOL *pfRet) = 0;
    virtual HRESULT WINAPI queryCommandEnabled(BSTR cmdID, VARIANT_BOOL *pfRet) = 0;
    virtual HRESULT WINAPI queryCommandState(BSTR cmdID, VARIANT_BOOL *pfRet) = 0;
    virtual HRESULT WINAPI queryCommandIndeterm(BSTR cmdID, VARIANT_BOOL *pfRet) = 0;
    virtual HRESULT WINAPI queryCommandText(BSTR cmdID, BSTR *pcmdText) = 0;
    virtual HRESULT WINAPI queryCommandValue(BSTR cmdID, VARIANT *pcmdValue) = 0;
    virtual HRESULT WINAPI execCommand(BSTR cmdID, VARIANT_BOOL showUI, VARIANT value, VARIANT_BOOL *pfRet) = 0;
    virtual HRESULT WINAPI execCommandShowHelp(BSTR cmdID, VARIANT_BOOL *pfRet) = 0;
    virtual HRESULT WINAPI createElement(BSTR eTag, IHTMLElement_m **newElem) = 0;
    virtual HRESULT WINAPI put_onhelp(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onhelp(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onclick(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onclick(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondblclick(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondblclick(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onkeyup(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onkeyup(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onkeydown(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onkeydown(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onkeypress(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onkeypress(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmouseup(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmouseup(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmousedown(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmousedown(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmousemove(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmousemove(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmouseout(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmouseout(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmouseover(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmouseover(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onreadystatechange(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onreadystatechange(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onafterupdate(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onafterupdate(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onrowexit(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onrowexit(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onrowenter(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onrowenter(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondragstart(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondragstart(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onselectstart(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onselectstart(VARIANT *p) = 0;
    virtual HRESULT WINAPI elementFromPoint(LONG x, LONG y, IHTMLElement_m **elementHit) = 0;
    virtual HRESULT WINAPI get_parentWindow(void **p) = 0;
    virtual HRESULT WINAPI get_styleSheets(void **p) = 0;
    virtual HRESULT WINAPI put_onbeforeupdate(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onbeforeupdate(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onerrorupdate(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onerrorupdate(VARIANT *p) = 0;
    virtual HRESULT WINAPI toString(BSTR *String) = 0;
    virtual HRESULT WINAPI createStyleSheet(BSTR bstrHref, LONG lIndex, void **ppnewStyleSheet) = 0;
};

struct IHTMLDocument3_m : IDispatch {
    /* [7..47] exact match to mshtml.h IHTMLDocument3Vtbl (48 total slots) */
    virtual HRESULT WINAPI releaseCapture() = 0;
    virtual HRESULT WINAPI recalc(VARIANT_BOOL fForce) = 0;
    virtual HRESULT WINAPI createTextNode(BSTR text, void **newTextNode) = 0;
    virtual HRESULT WINAPI get_documentElement(IHTMLElement_m **p) = 0;
    virtual HRESULT WINAPI get_uniqueID(BSTR *p) = 0;
    virtual HRESULT WINAPI attachEvent(BSTR event, IDispatch *pDisp, VARIANT_BOOL *pfResult) = 0;
    virtual HRESULT WINAPI detachEvent(BSTR event, IDispatch *pDisp) = 0;
    virtual HRESULT WINAPI put_onrowsdelete(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onrowsdelete(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onrowsinserted(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onrowsinserted(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_oncellchange(VARIANT v) = 0;
    virtual HRESULT WINAPI get_oncellchange(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondatasetchanged(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondatasetchanged(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondataavailable(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondataavailable(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondatasetcomplete(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondatasetcomplete(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onpropertychange(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onpropertychange(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_dir(BSTR v) = 0;
    virtual HRESULT WINAPI get_dir(BSTR *p) = 0;
    virtual HRESULT WINAPI put_oncontextmenu(VARIANT v) = 0;
    virtual HRESULT WINAPI get_oncontextmenu(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onstop(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onstop(VARIANT *p) = 0;
    virtual HRESULT WINAPI createDocumentFragment(IHTMLDocument2_m **pNewDoc) = 0;
    virtual HRESULT WINAPI get_parentDocument(IHTMLDocument2_m **p) = 0;
    virtual HRESULT WINAPI put_enableDownload(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_enableDownload(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_baseUrl(BSTR v) = 0;
    virtual HRESULT WINAPI get_baseUrl(BSTR *p) = 0;
    virtual HRESULT WINAPI get_childNodes(IDispatch **p) = 0;
    virtual HRESULT WINAPI put_inheritStyleSheets(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_inheritStyleSheets(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_onbeforeeditfocus(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onbeforeeditfocus(VARIANT *p) = 0;
    virtual HRESULT WINAPI getElementsByName(BSTR v, void **pelColl) = 0;
    virtual HRESULT WINAPI getElementById(BSTR v, IHTMLElement_m **pel) = 0;
    virtual HRESULT WINAPI getElementsByTagName(BSTR v, void **pelColl) = 0;
};

struct IPropertyNotifySink_m : tt::IUnknown {
    virtual HRESULT WINAPI OnChanged(DISPID dispID) = 0;
    virtual HRESULT WINAPI OnRequestEdit(DISPID dispID) = 0;
};

struct IHTMLDocument6_m : IDispatch {
    virtual HRESULT WINAPI get_compatible(void **p) = 0;
    virtual HRESULT WINAPI get_documentMode(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onstorage(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onstorage(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onstoragecommit(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onstoragecommit(VARIANT *p) = 0;
    virtual HRESULT WINAPI getElementById(BSTR bstrId, void **p) = 0;
    virtual HRESULT WINAPI updateSettings() = 0;
};

struct IMarkupServices_m : tt::IUnknown {
    /* [3..22] exact match to mshtml.h IMarkupServicesVtbl (23 total slots) */
    virtual HRESULT WINAPI CreateMarkupPointer(void **ppPointer) = 0;
    virtual HRESULT WINAPI CreateMarkupContainer(void **ppMarkupContainer) = 0;
    virtual HRESULT WINAPI CreateElement(DWORD tagID, WCHAR *pchAttributes, IHTMLElement_m **ppElement) = 0;
    virtual HRESULT WINAPI CloneElement(IHTMLElement_m *pElemCloneThis, IHTMLElement_m **ppElementTheClone) = 0;
    virtual HRESULT WINAPI InsertElement(IHTMLElement_m *pElementInsert, void *pPointerStart, void *pPointerFinish) = 0;
    virtual HRESULT WINAPI RemoveElement(IHTMLElement_m *pElementRemove) = 0;
    virtual HRESULT WINAPI Remove(void *pPointerStart, void *pPointerFinish) = 0;
    virtual HRESULT WINAPI Copy(void *pPointerSourceStart, void *pPointerSourceFinish, void *pPointerTarget) = 0;
    virtual HRESULT WINAPI Move(void *pPointerSourceStart, void *pPointerSourceFinish, void *pPointerTarget) = 0;
    virtual HRESULT WINAPI InsertText(WCHAR *pchText, LONG cch, void *pPointerTarget) = 0;
    virtual HRESULT WINAPI ParseString(WCHAR *pchHTML, DWORD dwFlags, void **ppContainerResult,
                                       void *ppPointerStart, void *ppPointerFinish) = 0;
    virtual HRESULT WINAPI ParseGlobal(HGLOBAL_m hglobalHTML, DWORD dwFlags, void **ppContainerResult,
                                       void *pPointerStart, void *pPointerFinish) = 0;
    virtual HRESULT WINAPI IsScopedElement(IHTMLElement_m *pElement, BOOL *pfScoped) = 0;
    virtual HRESULT WINAPI GetElementTagId(IHTMLElement_m *pElement, DWORD *ptagId) = 0;
    virtual HRESULT WINAPI GetTagIDForName(BSTR bstrName, DWORD *ptagId) = 0;
    virtual HRESULT WINAPI GetNameForTagID(DWORD tagId, BSTR *pbstrName) = 0;
    virtual HRESULT WINAPI MovePointersToRange(void *pIRange, void *pPointerStart, void *pPointerFinish) = 0;
    virtual HRESULT WINAPI MoveRangeToPointers(void *pPointerStart, void *pPointerFinish, void *pIRange) = 0;
    virtual HRESULT WINAPI BeginUndoUnit(WCHAR *pchTitle) = 0;
    virtual HRESULT WINAPI EndUndoUnit() = 0;
};

struct IHTMLPopup_m : IDispatch {
    /* [7..10] exact match to mshtml.h IHTMLPopupVtbl (11 total slots) */
    virtual HRESULT WINAPI show(LONG x, LONG y, LONG w, LONG h, VARIANT *pElement) = 0;
    virtual HRESULT WINAPI hide() = 0;
    virtual HRESULT WINAPI get_document(IHTMLDocument_m **p) = 0;
    virtual HRESULT WINAPI get_isOpen(VARIANT_BOOL *p) = 0;
};

/* ================================================================== HTML parsing helpers */

static bool extract_tag_inner(const std::u16string &html, const char16_t *tag, std::u16string &out)
{
    std::u16string low = to_lower_ascii(html);
    std::u16string open_pat = u"<";
    open_pat += tag;
    size_t pos = low.find(open_pat);
    if (pos == std::u16string::npos) return false;
    size_t gt = low.find(u'>', pos + open_pat.size());
    if (gt == std::u16string::npos) return false;
    std::u16string close_pat = u"</";
    close_pat += tag;
    close_pat += u">";
    size_t end = low.find(close_pat, gt + 1);
    if (end == std::u16string::npos) {
        out = html.substr(gt + 1);
    } else {
        out = html.substr(gt + 1, end - (gt + 1));
    }
    return true;
}

static std::u16string strip_html_tags(const std::u16string &html)
{
    std::u16string text;
    text.reserve(html.size());
    bool in_tag = false;
    for (char16_t c : html) {
        if (c == u'<') { in_tag = true; continue; }
        if (c == u'>') { in_tag = false; continue; }
        if (!in_tag) text.push_back(c);
    }
    return text;
}

static HRESULT append_safearray_text(SAFEARRAY *sa, std::u16string &accum)
{
    if (!sa) return S_OK;
    if (!tt_mem_readable(sa, sizeof(SAFEARRAY))) return E_POINTER;
    SAFEARRAY snap = *sa;
    if (snap.cDims == 0 || snap.cbElements == 0) return S_OK;
    ULONG count = snap.rgsabound[0].cElements;
    if (count == 0) return S_OK;
    if (!snap.pvData) return E_INVALIDARG;
    if (count > 4096) count = 4096;
    size_t total_bytes = 0;
    if (!tt::checked_mul((size_t)count, (size_t)snap.cbElements, &total_bytes)) return E_INVALIDARG;
    if (!tt_mem_readable(snap.pvData, total_bytes)) return E_POINTER;

    const bool is_variant = (snap.cbElements >= sizeof(VARIANT)) &&
                            (((snap.fFeatures & FADF_VARIANT) != 0) || (snap.cbElements == sizeof(VARIANT)));
    const bool is_bstr = !is_variant && (snap.cbElements >= sizeof(BSTR)) &&
                         (((snap.fFeatures & FADF_BSTR) != 0) || (snap.cbElements == sizeof(BSTR)));
    if (!is_variant && !is_bstr) return E_INVALIDARG;

    for (ULONG i = 0; i < count && accum.size() < MAX_WEB_CHARS; i++) {
        if (is_variant) {
            VARIANT v;
            memcpy(&v, (const uint8_t *)snap.pvData + (size_t)i * snap.cbElements, sizeof(VARIANT));
            BSTR b = nullptr;
            LONG iv = 0;
            if (extract_variant_bstr(v, &b)) {
                if (b) {
                    std::u16string part;
                    if (read_wstr((const WCHAR *)b, part)) accum += part;
                }
            } else if (extract_variant_i4(v, &iv)) {
                char buf[32];
                int n = snprintf(buf, sizeof buf, "%d", (int)iv);
                for (int j = 0; j < n; j++) accum.push_back((char16_t)(unsigned char)buf[j]);
            }
        } else if (is_bstr) {
            BSTR b = nullptr;
            memcpy(&b, (const uint8_t *)snap.pvData + (size_t)i * snap.cbElements, sizeof(BSTR));
            if (b) {
                std::u16string part;
                if (read_wstr((const WCHAR *)b, part)) accum += part;
            }
        }
    }
    return S_OK;
}

/* ================================================================== 1. HtmlElementObj & HtmlDocumentObj */

static bool parse_res_int_id(const std::u16string &s, uint16_t *out_id)
{
    size_t i = (!s.empty() && s[0] == u'#') ? 1 : 0;
    if (i >= s.size()) return false;
    uint32_t v = 0;
    for (; i < s.size(); i++) {
        if (s[i] < u'0' || s[i] > u'9') return false;
        v = v * 10u + (uint32_t)(s[i] - u'0');
        if (v > 0xFFFFu) return false;
    }
    if (v == 0) return false;
    *out_id = (uint16_t)v;
    return true;
}

static std::u16string strip_res_query_and_fragment(const std::u16string &p)
{
    size_t cut = p.size();
    size_t q = p.find(u'?');
    if (q != std::u16string::npos && q < cut) cut = q;
    /* A '#' at index 0 or immediately after '/' starts a numeric resource ID (#23/#123);
     * any other '#' (e.g. "res.html#hash" or "#123#456") begins a URL fragment. */
    for (size_t i = 0; i < cut; i++) {
        if (p[i] == u'#') {
            bool at_seg_start = (i == 0 || p[i - 1] == u'/');
            if (!at_seg_start) { cut = i; break; }
            /* Verify digits follow '#' until next '/', '#', '?', or end; if not, it's a fragment. */
            size_t j = i + 1;
            while (j < cut && p[j] >= u'0' && p[j] <= u'9') j++;
            if (j == i + 1) { cut = i; break; }
            i = j - 1;
        }
    }
    return p.substr(0, cut);
}

static bool load_res_url_bytes(const std::u16string &url, std::vector<uint8_t> &out, HRESULT *err_out = nullptr)
{
    auto fail = [&](HRESULT hr) -> bool { if (err_out) *err_out = hr; return false; };
    /* Format: res://<module_path>/[<type>/]<name> */
    if (!starts_with_ci(url, u"res://")) return fail(E_INVALIDARG);
    std::u16string raw_rest = url.substr(6);
    std::u16string rest = tt_pct_decode_units(raw_rest);
    for (char16_t &c : rest) if (c == u'\\') c = u'/';
    if (rest.size() >= 2 && ((rest[0] >= u'A' && rest[0] <= u'Z') || (rest[0] >= u'a' && rest[0] <= u'z')) && rest[1] == u'/')
        rest.insert(rest.begin() + 1, u':');
    size_t first_slash = rest.find(u'/');
    if (first_slash == std::u16string::npos || first_slash == 0 || first_slash + 1 >= rest.size())
        return fail((HRESULT)0x80070715u /* HRESULT_FROM_WIN32(ERROR_RESOURCE_TYPE_NOT_FOUND) */);

    auto llx = lookup_api<HMODULE (WINAPI *)(const WCHAR *, HANDLE, DWORD)>("kernel32", "LoadLibraryExW");
    auto gmh = lookup_api<HMODULE (WINAPI *)(const WCHAR *)>("kernel32", "GetModuleHandleW");
    auto gmf = lookup_api<DWORD (WINAPI *)(HMODULE, WCHAR *, DWORD)>("kernel32", "GetModuleFileNameW");
    auto fl  = lookup_api<BOOL (WINAPI *)(HMODULE)>("kernel32", "FreeLibrary");
    auto fr  = lookup_api<HANDLE (WINAPI *)(HMODULE, const WCHAR *, const WCHAR *)>("kernel32", "FindResourceW");
    auto lr  = lookup_api<HANDLE (WINAPI *)(HMODULE, HANDLE)>("kernel32", "LoadResource");
    auto lkr = lookup_api<void *(WINAPI *)(HANDLE)>("kernel32", "LockResource");
    auto sr  = lookup_api<DWORD (WINAPI *)(HMODULE, HANDLE)>("kernel32", "SizeofResource");
    auto gle = lookup_api<DWORD (WINAPI *)(void)>("kernel32", "GetLastError");
    if (!llx || !fl || !fr || !lr || !lkr || !sr) return fail(E_FAIL);

    std::u16string exe_norm;
    if (gmf) {
        WCHAR exe_buf[1024];
        DWORD elen = gmf(nullptr, exe_buf, 1024);
        if (elen > 0 && elen < 1024) {
            exe_norm.assign((const char16_t *)exe_buf, elen);
            for (char16_t &c : exe_norm) if (c == u'\\') c = u'/';
        }
    }
    auto open_mod = [&](const std::u16string &m, bool &need_free) -> HMODULE {
        need_free = false;
        if (gmh && !exe_norm.empty() && eq_ascii_ci(m, exe_norm.c_str())) {
            HMODULE self = gmh(nullptr);
            if (self) return self;
        }
        std::u16string m_bs = m;
        for (char16_t &c : m_bs) if (c == u'/') c = u'\\';
        HMODULE h = llx((const WCHAR *)m_bs.c_str(), nullptr, 0x02 /* LOAD_LIBRARY_AS_DATAFILE */);
        if (h) need_free = true;
        return h;
    };

    /* Find the longest prefix before a '/' that resolves to a loadable module
     * (handles both directory slashes in the module path and '/' inside resource names). */
    HMODULE hm = nullptr;
    bool need_free = false;
    size_t mod_slash = std::u16string::npos;
    std::u16string mod_str;
    if (!exe_norm.empty() && rest.size() > exe_norm.size() && rest[exe_norm.size()] == u'/' &&
        eq_ascii_ci(rest.substr(0, exe_norm.size()), exe_norm.c_str())) {
        hm = open_mod(exe_norm, need_free);
        if (hm) { mod_slash = exe_norm.size(); mod_str = exe_norm; }
    }
    if (!hm) {
        size_t pos = rest.size();
        while (pos > 0) {
            size_t sl = rest.rfind(u'/', pos - 1);
            if (sl == std::u16string::npos || sl == 0) break;
            std::u16string cand = rest.substr(0, sl);
            hm = open_mod(cand, need_free);
            if (hm) { mod_slash = sl; mod_str = std::move(cand); break; }
            pos = sl;
        }
    }
    if (!hm || mod_slash == std::u16string::npos || mod_slash + 1 >= rest.size()) {
        bool had_mod = (hm != nullptr);
        if (hm && need_free) fl(hm);
        if (had_mod)
            return fail((HRESULT)0x80070715u /* HRESULT_FROM_WIN32(ERROR_RESOURCE_TYPE_NOT_FOUND) */);
        DWORD werr = gle ? gle() : 0;
        if (!werr) werr = ERROR_FILE_NOT_FOUND;
        return fail((HRESULT)(0x80070000u | (werr & 0xFFFFu)));
    }

    std::u16string res_path = strip_res_query_and_fragment(rest.substr(mod_slash + 1));
    if (res_path.empty()) {
        if (need_free) fl(hm);
        return fail((HRESULT)0x80070715u /* ERROR_RESOURCE_TYPE_NOT_FOUND */);
    }

    bool explicit_type = false;
    std::u16string type_str, name_str;
    size_t tslash = res_path.find(u'/');
    if (tslash != std::u16string::npos) {
        explicit_type = true;
        type_str = res_path.substr(0, tslash);
        name_str = res_path.substr(tslash + 1);
    } else {
        name_str = res_path;
    }

    auto to_res_ptr = [](const std::u16string &s) -> const WCHAR * {
        uint16_t id = 0;
        if (parse_res_int_id(s, &id)) return (const WCHAR *)(uintptr_t)id;
        return (const WCHAR *)s.c_str();
    };

    const WCHAR *rn = to_res_ptr(name_str);
    HANDLE hrsrc = nullptr;
    if (explicit_type) {
        const WCHAR *rt = to_res_ptr(type_str);
        hrsrc = fr(hm, rn, rt);
    } else {
        hrsrc = fr(hm, rn, (const WCHAR *)(uintptr_t)23 /* RT_HTML */);
        if (!hrsrc) hrsrc = fr(hm, rn, (const WCHAR *)(uintptr_t)2110 /* RT_FILE */);
    }

    bool ok = false;
    if (hrsrc) {
        DWORD sz = sr(hm, hrsrc);
        HANDLE hmem = lr(hm, hrsrc);
        void *ptr = hmem ? lkr(hmem) : nullptr;
        if (ptr && sz > 0 && sz <= MAX_DOC_BYTES) {
            out.assign((const uint8_t *)ptr, (const uint8_t *)ptr + sz);
            ok = true;
        }
    } else if (!explicit_type || eq_ascii_ci(type_str, u"23") || eq_ascii_ci(type_str, u"#23")) {
        /* Real Win11 mshtml.dll embeds BLANK.HTM (RT_HTML); Titania's synthetic on-disk
         * mshtml.dll stub has no PE resources, so serve built-in blank.htm for mshtml.dll only. */
        size_t base_sl = mod_str.rfind(u'/');
        std::u16string mod_base = (base_sl == std::u16string::npos) ? mod_str : mod_str.substr(base_sl + 1);
        if (eq_ascii_ci(mod_base, u"mshtml.dll") && eq_ascii_ci(name_str, u"blank.htm")) {
            static const char kBlankHtm[] = "<HTML></HTML>";
            out.assign((const uint8_t *)kBlankHtm, (const uint8_t *)kBlankHtm + sizeof(kBlankHtm) - 1);
            ok = true;
        }
    }
    DWORD werr = (!ok && gle) ? gle() : 0;
    if (need_free) fl(hm);
    if (!ok) {
        if (!werr) werr = 1814u /* ERROR_RESOURCE_NAME_NOT_FOUND */;
        return fail((HRESULT)(0x80070000u | (werr & 0xFFFFu)));
    }
    if (err_out) *err_out = S_OK;
    return true;
}

static bool extract_xml_stylesheet_href(const std::string &xml, std::string &href_out)
{
    size_t pos = xml.find("<?xml-stylesheet");
    if (pos == std::string::npos) return false;
    size_t end = xml.find("?>", pos);
    if (end == std::string::npos) return false;
    size_t hp = xml.find("href", pos);
    if (hp == std::string::npos || hp >= end) return false;
    size_t eq = xml.find('=', hp + 4);
    if (eq == std::string::npos || eq >= end) return false;
    size_t q = eq + 1;
    while (q < end && (xml[q] == ' ' || xml[q] == '\t')) q++;
    if (q >= end || (xml[q] != '"' && xml[q] != '\'')) return false;
    size_t q2 = xml.find(xml[q], q + 1);
    if (q2 == std::string::npos || q2 >= end) return false;
    href_out = xml.substr(q + 1, q2 - (q + 1));
    return !href_out.empty();
}

static std::string normalize_html_tbody(const std::string &html)
{
    std::string lower = html;
    for (char &c : lower) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    size_t tb = lower.find("<table");
    if (tb == std::string::npos) return html;
    size_t tb_gt = lower.find('>', tb);
    size_t tb_end = lower.find("</table>", tb);
    if (tb_gt == std::string::npos || tb_end == std::string::npos || tb_gt >= tb_end) return html;
    size_t tbody = lower.find("<tbody", tb_gt);
    if (tbody != std::string::npos && tbody < tb_end) return html;
    return html.substr(0, tb_gt + 1) + "\r\n<TBODY>" +
           html.substr(tb_gt + 1, tb_end - (tb_gt + 1)) + "</TBODY>" +
           html.substr(tb_end);
}

class HtmlDocumentObj;

class HtmlElementObj final : public IHTMLElement_m {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    HtmlDocumentObj *doc_ = nullptr;   /* AddRef'd when non-null (for live body binding) */
    bool is_body_ = false;
    std::u16string tag_;
    std::u16string id_;
    std::u16string class_name_;
    std::u16string title_;
    std::u16string lang_;
    std::u16string inner_html_;
    std::unordered_map<std::u16string, std::u16string> attrs_;

    void sync_from_doc(std::u16string &out);
    void sync_to_doc(const std::u16string &val);

public:
    HtmlElementObj(const std::u16string &tag, HtmlDocumentObj *doc, bool is_body);
    ~HtmlElementObj();

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_m || giid == IID_IHTMLElement_m) {
            AddRef();
            *ppv = static_cast<IHTMLElement_m *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) delete this;
        return (ULONG)r;
    }

    /* IDispatch */
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 0;
        return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override
    {
        if (ti && tt_mem_writable(ti, sizeof(ITypeInfo *))) *ti = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &riid, WCHAR **names, UINT cNames, LCID, DISPID *ids) override
    {
        (void)riid;
        if (!ids || !names || cNames == 0 || cNames > 64) return E_INVALIDARG;
        if (!tt_mem_readable(names, (size_t)cNames * sizeof(WCHAR *)) ||
            !tt_mem_writable(ids, (size_t)cNames * sizeof(DISPID))) return E_POINTER;
        for (UINT i = 0; i < cNames; i++) ids[i] = -1;
        std::u16string nm;
        if (!read_wstr(names[0], nm)) return DISP_E_UNKNOWNNAME;
        if (eq_ascii_ci(nm, u"innerHTML")) { ids[0] = 1; return (cNames == 1) ? S_OK : DISP_E_UNKNOWNNAME; }
        if (eq_ascii_ci(nm, u"innerText")) { ids[0] = 2; return (cNames == 1) ? S_OK : DISP_E_UNKNOWNNAME; }
        if (eq_ascii_ci(nm, u"tagName"))   { ids[0] = 3; return (cNames == 1) ? S_OK : DISP_E_UNKNOWNNAME; }
        if (eq_ascii_ci(nm, u"id"))        { ids[0] = 4; return (cNames == 1) ? S_OK : DISP_E_UNKNOWNNAME; }
        if (eq_ascii_ci(nm, u"className")) { ids[0] = 5; return (cNames == 1) ? S_OK : DISP_E_UNKNOWNNAME; }
        return DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res,
                          EXCEPINFO *, UINT *) override
    {
        if (res) {
            if (!tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
            tt_VariantInit(res);
        }
        const bool is_get = (flags & 0x2) != 0; /* DISPATCH_PROPERTYGET */
        const bool is_put = (flags & 0x4) != 0; /* DISPATCH_PROPERTYPUT */
        if (is_get && res) {
            BSTR b = nullptr;
            HRESULT hr = DISP_E_MEMBERNOTFOUND;
            if (id == 1) hr = get_innerHTML(&b);
            else if (id == 2) hr = get_innerText(&b);
            else if (id == 3) hr = get_tagName(&b);
            else if (id == 4) hr = get_id(&b);
            else if (id == 5) hr = get_className(&b);
            if (ok_hr(hr)) { res->vt = VT_BSTR; res->bstrVal = b; }
            return hr;
        }
        if (is_put && p && tt_mem_readable(p, sizeof(DISPPARAMS)) && p->cArgs >= 1 &&
            p->rgvarg && tt_mem_readable(p->rgvarg, sizeof(VARIANT))) {
            BSTR b = nullptr;
            if (extract_variant_bstr(p->rgvarg[0], &b)) {
                if (id == 1) return put_innerHTML(b);
                if (id == 2) return put_innerText(b);
                if (id == 4) return put_id(b);
                if (id == 5) return put_className(b);
            }
            return DISP_E_TYPEMISMATCH;
        }
        return DISP_E_MEMBERNOTFOUND;
    }

    /* IHTMLElement */
    HRESULT WINAPI setAttribute(BSTR name, VARIANT val, LONG) override
    {
        std::u16string k;
        if (!name || !read_wstr((const WCHAR *)name, k)) return E_INVALIDARG;
        std::u16string v;
        BSTR vb = nullptr;
        if (extract_variant_bstr(val, &vb)) {
            if (!read_bstr_or_empty(vb, v)) return E_INVALIDARG;
        } else if (val.vt != VT_EMPTY && val.vt != VT_NULL) {
            LONG iv = 0;
            if (extract_variant_i4(val, &iv)) {
                char buf[32];
                int n = snprintf(buf, sizeof buf, "%d", (int)iv);
                for (int j = 0; j < n; j++) v.push_back((char16_t)(unsigned char)buf[j]);
            }
        }
        pthread_mutex_lock(&mu_);
        attrs_[to_lower_ascii(k)] = std::move(v);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI getAttribute(BSTR name, LONG, VARIANT *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(out);
        std::u16string k;
        if (!name || !read_wstr((const WCHAR *)name, k)) return E_INVALIDARG;
        std::u16string v;
        bool found = false;
        pthread_mutex_lock(&mu_);
        auto it = attrs_.find(to_lower_ascii(k));
        if (it != attrs_.end()) { v = it->second; found = true; }
        pthread_mutex_unlock(&mu_);
        if (!found) { out->vt = VT_NULL; return S_OK; }
        BSTR b = tt_SysAllocStringLen((const WCHAR *)v.data(), (UINT)v.size());
        if (!b) return E_OUTOFMEMORY;
        out->vt = VT_BSTR;
        out->bstrVal = b;
        return S_OK;
    }
    HRESULT WINAPI removeAttribute(BSTR name, LONG, VARIANT_BOOL *pfSuccess) override
    {
        if (pfSuccess && !tt_mem_writable(pfSuccess, sizeof(VARIANT_BOOL))) return E_POINTER;
        std::u16string k;
        if (!name || !read_wstr((const WCHAR *)name, k)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        size_t erased = attrs_.erase(to_lower_ascii(k));
        pthread_mutex_unlock(&mu_);
        if (pfSuccess) *pfSuccess = erased ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI put_className(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); class_name_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_className(BSTR *p) override
    {
        pthread_mutex_lock(&mu_); std::u16string s = class_name_; pthread_mutex_unlock(&mu_);
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI put_id(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); id_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_id(BSTR *p) override
    {
        pthread_mutex_lock(&mu_); std::u16string s = id_; pthread_mutex_unlock(&mu_);
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI get_tagName(BSTR *p) override
    {
        pthread_mutex_lock(&mu_); std::u16string s = tag_; pthread_mutex_unlock(&mu_);
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI get_parentElement(IHTMLElement_m **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(IHTMLElement_m *))) return E_POINTER;
        *p = nullptr;
        if (!is_body_ && doc_) {
            *p = new (std::nothrow) HtmlElementObj(u"BODY", doc_, true);
            return *p ? S_OK : E_OUTOFMEMORY;
        }
        return S_OK;
    }
    HRESULT WINAPI get_style(void **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI put_onhelp(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onhelp(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onclick(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onclick(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_ondblclick(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_ondblclick(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onkeydown(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onkeydown(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onkeyup(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onkeyup(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onkeypress(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onkeypress(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onmouseout(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onmouseout(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onmouseover(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onmouseover(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onmousemove(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onmousemove(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onmousedown(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onmousedown(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onmouseup(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onmouseup(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI get_document(IDispatch **p) override;
    HRESULT WINAPI put_title(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); title_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_title(BSTR *p) override
    {
        pthread_mutex_lock(&mu_); std::u16string s = title_; pthread_mutex_unlock(&mu_);
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI put_language(BSTR) override { return S_OK; }
    HRESULT WINAPI get_language(BSTR *p) override { return alloc_bstr_out(u"", p); }
    HRESULT WINAPI put_onselectstart(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onselectstart(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI scrollIntoView(VARIANT) override { return S_OK; }
    HRESULT WINAPI contains(IHTMLElement_m *pChild, VARIANT_BOOL *pfResult) override
    {
        if (!pfResult || !tt_mem_writable(pfResult, sizeof(VARIANT_BOOL))) return E_POINTER;
        *pfResult = (pChild == static_cast<IHTMLElement_m *>(this)) ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI get_sourceIndex(LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        *p = 0;
        return S_OK;
    }
    HRESULT WINAPI get_recordNumber(VARIANT *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(p);
        p->vt = VT_NULL;
        return S_OK;
    }
    HRESULT WINAPI put_lang(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); lang_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_lang(BSTR *p) override
    {
        pthread_mutex_lock(&mu_); std::u16string s = lang_; pthread_mutex_unlock(&mu_);
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI get_offsetLeft(LONG *p) override   { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI get_offsetTop(LONG *p) override    { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI get_offsetWidth(LONG *p) override  { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI get_offsetHeight(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI get_offsetParent(IHTMLElement_m **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(IHTMLElement_m *))) return E_POINTER;
        *p = nullptr;
        if (!is_body_ && doc_) {
            *p = new (std::nothrow) HtmlElementObj(u"BODY", doc_, true);
            return *p ? S_OK : E_OUTOFMEMORY;
        }
        return S_OK;
    }
    HRESULT WINAPI put_innerHTML(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
        if (is_body_) sync_to_doc(s);
        pthread_mutex_lock(&mu_); inner_html_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_innerHTML(BSTR *p) override
    {
        std::u16string s;
        if (is_body_) sync_from_doc(s);
        else { pthread_mutex_lock(&mu_); s = inner_html_; pthread_mutex_unlock(&mu_); }
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI put_innerText(BSTR v) override { return put_innerHTML(v); }
    HRESULT WINAPI get_innerText(BSTR *p) override
    {
        std::u16string s;
        if (is_body_) sync_from_doc(s);
        else { pthread_mutex_lock(&mu_); s = inner_html_; pthread_mutex_unlock(&mu_); }
        return alloc_bstr_out(strip_html_tags(s), p);
    }
    HRESULT WINAPI put_outerHTML(BSTR v) override { return put_innerHTML(v); }
    HRESULT WINAPI get_outerHTML(BSTR *p) override
    {
        std::u16string t, inner;
        pthread_mutex_lock(&mu_); t = tag_; pthread_mutex_unlock(&mu_);
        if (is_body_) sync_from_doc(inner);
        else { pthread_mutex_lock(&mu_); inner = inner_html_; pthread_mutex_unlock(&mu_); }
        std::u16string full = u"<" + t + u">" + inner + u"</" + t + u">";
        return alloc_bstr_out(full, p);
    }
    HRESULT WINAPI put_outerText(BSTR v) override { return put_innerText(v); }
    HRESULT WINAPI get_outerText(BSTR *p) override { return get_innerText(p); }
    HRESULT WINAPI insertAdjacentHTML(BSTR, BSTR html) override
    {
        std::u16string s;
        if (!read_bstr_or_empty(html, s)) return E_INVALIDARG;
        std::u16string cur;
        if (is_body_) {
            sync_from_doc(cur);
            cur += s;
            sync_to_doc(cur);
        } else {
            pthread_mutex_lock(&mu_); inner_html_ += s; pthread_mutex_unlock(&mu_);
        }
        return S_OK;
    }
    HRESULT WINAPI insertAdjacentText(BSTR where, BSTR text) override { return insertAdjacentHTML(where, text); }
    HRESULT WINAPI get_parentTextEdit(IHTMLElement_m **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(IHTMLElement_m *))) return E_POINTER;
        *p = nullptr;
        if (!is_body_ && doc_) {
            *p = new (std::nothrow) HtmlElementObj(u"BODY", doc_, true);
            return *p ? S_OK : E_OUTOFMEMORY;
        }
        return S_OK;
    }
    HRESULT WINAPI get_isTextEdit(VARIANT_BOOL *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
        *p = is_body_ ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI click() override { return S_OK; }
    HRESULT WINAPI get_filters(void **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI put_ondragstart(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_ondragstart(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI toString(BSTR *s) override { return alloc_bstr_out(u"[object]", s); }
    HRESULT WINAPI put_onbeforeupdate(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onbeforeupdate(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onafterupdate(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onafterupdate(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onerrorupdate(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onerrorupdate(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onrowexit(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onrowexit(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onrowenter(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onrowenter(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_ondatasetchanged(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_ondatasetchanged(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_ondataavailable(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_ondataavailable(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_ondatasetcomplete(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_ondatasetcomplete(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onfilterchange(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onfilterchange(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI get_children(IDispatch **p) override { if (!p || !tt_mem_writable(p, sizeof(IDispatch *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get_all(IDispatch **p) override      { if (!p || !tt_mem_writable(p, sizeof(IDispatch *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
};

class HtmlDocumentObj final : public IHTMLDocument2_m {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    GUID clsid_;

    std::u16string url_             = u"about:blank";
    std::u16string title_;
    std::u16string body_html_;
    std::u16string ready_state_     = u"complete";
    std::u16string design_mode_     = u"Inherit";
    std::u16string domain_;
    std::u16string cookie_;
    std::u16string charset_         = u"utf-8";
    std::u16string default_charset_ = u"utf-8";
    std::u16string referrer_;
    std::u16string dir_;
    std::u16string base_url_;
    std::u16string host_app_;
    std::u16string host_obj_;
    bool dirty_               = false;
    bool url_loaded_          = false;
    bool expando_             = true;
    bool enable_download_     = true;
    bool inherit_stylesheets_ = true;
    SIZE_m extent_            = { 5000, 5000 };
    DWORD next_advise_cookie_ = 1;

    std::shared_ptr<tt::IUnknown>    site_;
    std::shared_ptr<tt::IUnknown>    client_site_;
    std::shared_ptr<ttcom::IMoniker> cur_moniker_;

    /* Embedded single-inheritance sub-objects for canonical IUnknown identity */
    struct Doc3Sub final : public IHTMLDocument3_m {
        HtmlDocumentObj *o_;
        explicit Doc3Sub(HtmlDocumentObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *a) override { return o_->Invoke(id, r, l, f, p, res, e, a); }
        HRESULT WINAPI releaseCapture() override { return S_OK; }
        HRESULT WINAPI recalc(VARIANT_BOOL) override { return S_OK; }
        HRESULT WINAPI createTextNode(BSTR, void **out) override { if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER; *out = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI get_documentElement(IHTMLElement_m **p) override { return o_->get_body(p); }
        HRESULT WINAPI get_uniqueID(BSTR *p) override { return alloc_bstr_out(u"ms__id1", p); }
        HRESULT WINAPI attachEvent(BSTR, IDispatch *, VARIANT_BOOL *pfResult) override
        {
            if (pfResult) {
                if (!tt_mem_writable(pfResult, sizeof(VARIANT_BOOL))) return E_POINTER;
                *pfResult = VARIANT_TRUE;
            }
            return S_OK;
        }
        HRESULT WINAPI detachEvent(BSTR, IDispatch *) override { return S_OK; }
        HRESULT WINAPI put_onrowsdelete(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onrowsdelete(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
        HRESULT WINAPI put_onrowsinserted(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onrowsinserted(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
        HRESULT WINAPI put_oncellchange(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_oncellchange(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
        HRESULT WINAPI put_ondatasetchanged(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_ondatasetchanged(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
        HRESULT WINAPI put_ondataavailable(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_ondataavailable(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
        HRESULT WINAPI put_ondatasetcomplete(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_ondatasetcomplete(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
        HRESULT WINAPI put_onpropertychange(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onpropertychange(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
        HRESULT WINAPI put_dir(BSTR v) override
        {
            std::u16string s;
            if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
            pthread_mutex_lock(&o_->mu_); o_->dir_ = std::move(s); pthread_mutex_unlock(&o_->mu_);
            return S_OK;
        }
        HRESULT WINAPI get_dir(BSTR *p) override
        {
            pthread_mutex_lock(&o_->mu_); std::u16string s = o_->dir_; pthread_mutex_unlock(&o_->mu_);
            return alloc_bstr_out(s, p);
        }
        HRESULT WINAPI put_oncontextmenu(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_oncontextmenu(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
        HRESULT WINAPI put_onstop(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onstop(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
        HRESULT WINAPI createDocumentFragment(IHTMLDocument2_m **pNewDoc) override
        {
            if (!pNewDoc || !tt_mem_writable(pNewDoc, sizeof(IHTMLDocument2_m *))) return E_POINTER;
            *pNewDoc = new (std::nothrow) HtmlDocumentObj(o_->clsid_);
            return *pNewDoc ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI get_parentDocument(IHTMLDocument2_m **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(IHTMLDocument2_m *))) return E_POINTER;
            *p = nullptr;
            return E_NOTIMPL;
        }
        HRESULT WINAPI put_enableDownload(VARIANT_BOOL v) override
        {
            pthread_mutex_lock(&o_->mu_); o_->enable_download_ = (v != VARIANT_FALSE); pthread_mutex_unlock(&o_->mu_);
            return S_OK;
        }
        HRESULT WINAPI get_enableDownload(VARIANT_BOOL *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
            pthread_mutex_lock(&o_->mu_); bool b = o_->enable_download_; pthread_mutex_unlock(&o_->mu_);
            *p = b ? VARIANT_TRUE : VARIANT_FALSE;
            return S_OK;
        }
        HRESULT WINAPI put_baseUrl(BSTR v) override
        {
            std::u16string s;
            if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
            pthread_mutex_lock(&o_->mu_); o_->base_url_ = std::move(s); pthread_mutex_unlock(&o_->mu_);
            return S_OK;
        }
        HRESULT WINAPI get_baseUrl(BSTR *p) override
        {
            pthread_mutex_lock(&o_->mu_); std::u16string s = o_->base_url_; pthread_mutex_unlock(&o_->mu_);
            return alloc_bstr_out(s, p);
        }
        HRESULT WINAPI get_childNodes(IDispatch **p) override { if (!p || !tt_mem_writable(p, sizeof(IDispatch *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI put_inheritStyleSheets(VARIANT_BOOL v) override
        {
            pthread_mutex_lock(&o_->mu_); o_->inherit_stylesheets_ = (v != VARIANT_FALSE); pthread_mutex_unlock(&o_->mu_);
            return S_OK;
        }
        HRESULT WINAPI get_inheritStyleSheets(VARIANT_BOOL *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
            pthread_mutex_lock(&o_->mu_); bool b = o_->inherit_stylesheets_; pthread_mutex_unlock(&o_->mu_);
            *p = b ? VARIANT_TRUE : VARIANT_FALSE;
            return S_OK;
        }
        HRESULT WINAPI put_onbeforeeditfocus(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onbeforeeditfocus(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
        HRESULT WINAPI getElementsByName(BSTR, void **pelColl) override { if (!pelColl || !tt_mem_writable(pelColl, sizeof(void *))) return E_POINTER; *pelColl = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI getElementById(BSTR v, IHTMLElement_m **pel) override
        {
            if (!pel || !tt_mem_writable(pel, sizeof(IHTMLElement_m *))) return E_POINTER;
            *pel = nullptr;
            std::u16string target;
            if (!read_bstr_or_empty(v, target) || target.empty()) return S_OK;
            std::u16string html;
            pthread_mutex_lock(&o_->mu_);
            html = o_->body_html_;
            pthread_mutex_unlock(&o_->mu_);
            std::u16string needle1 = u"id=\"" + target + u"\"";
            std::u16string needle2 = u"id='" + target + u"'";
            if (html.find(needle1) != std::u16string::npos || html.find(needle2) != std::u16string::npos) {
                auto *el = new (std::nothrow) HtmlElementObj(u"DIV", o_, false);
                if (!el) return E_OUTOFMEMORY;
                BSTR bid = tt_SysAllocStringLen(reinterpret_cast<const WCHAR *>(target.data()), (UINT)target.size());
                if (bid) { el->put_id(bid); tt_SysFreeString(bid); }
                *pel = el;
            }
            return S_OK;
        }
        HRESULT WINAPI getElementsByTagName(BSTR, void **pelColl) override { if (!pelColl || !tt_mem_writable(pelColl, sizeof(void *))) return E_POINTER; *pelColl = nullptr; return E_NOTIMPL; }
    };

    struct PersistStreamInitSub final : public IPersistStreamInit_m {
        HtmlDocumentObj *o_;
        explicit PersistStreamInitSub(HtmlDocumentObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetClassID(GUID *pClassID) override
        {
            if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_POINTER;
            *pClassID = o_->clsid_;
            return S_OK;
        }
        HRESULT WINAPI IsDirty() override
        {
            pthread_mutex_lock(&o_->mu_); bool d = o_->dirty_; pthread_mutex_unlock(&o_->mu_);
            return d ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Load(IStream_m *pStm) override
        {
            if (!probe_com_obj(pStm, 4)) return E_INVALIDARG;
            std::vector<uint8_t> raw;
            uint8_t chunk[4096];
            while (raw.size() < MAX_DOC_BYTES) {
                ULONG got = 0;
                HRESULT hr;
                { tt::AppCall app; hr = pStm->Read(chunk, sizeof chunk, &got); }
                if (err_hr(hr)) return hr;
                if (got == 0) break;
                if (got > sizeof chunk) return E_FAIL;
                size_t remain = MAX_DOC_BYTES - raw.size();
                size_t take = (got < remain) ? (size_t)got : remain;
                raw.insert(raw.end(), chunk, chunk + take);
                if (hr == S_FALSE) break;
            }
            std::u16string html = utf8_to_u16(raw.data(), raw.size());
            o_->ingest_html(html, false);
            return S_OK;
        }
        HRESULT WINAPI Save(IStream_m *pStm, BOOL fClearDirty) override
        {
            if (!probe_com_obj(pStm, 5)) return E_INVALIDARG;
            std::u16string full = o_->serialize_html();
            std::string utf8 = u16_to_utf8(full);
            ULONG written = 0;
            HRESULT hr;
            { tt::AppCall app; hr = pStm->Write(utf8.data(), (ULONG)utf8.size(), &written); }
            if (ok_hr(hr) && fClearDirty) {
                pthread_mutex_lock(&o_->mu_); o_->dirty_ = false; pthread_mutex_unlock(&o_->mu_);
            }
            return hr;
        }
        HRESULT WINAPI GetSizeMax(ULONGLONG *pCbSize) override
        {
            if (!pCbSize || !tt_mem_writable(pCbSize, sizeof(ULONGLONG))) return E_POINTER;
            std::string utf8 = u16_to_utf8(o_->serialize_html());
            *pCbSize = (ULONGLONG)utf8.size();
            return S_OK;
        }
        HRESULT WINAPI InitNew() override
        {
            pthread_mutex_lock(&o_->mu_);
            o_->url_ = u"about:blank";
            o_->title_.clear();
            o_->body_html_.clear();
            o_->ready_state_ = u"complete";
            o_->dirty_ = false;
            pthread_mutex_unlock(&o_->mu_);
            return S_OK;
        }
    };

    struct PersistMonikerSub final : public IPersistMoniker_m {
        HtmlDocumentObj *o_;
        explicit PersistMonikerSub(HtmlDocumentObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetClassID(GUID *pClassID) override
        {
            if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_POINTER;
            *pClassID = o_->clsid_;
            return S_OK;
        }
        HRESULT WINAPI IsDirty() override
        {
            pthread_mutex_lock(&o_->mu_); bool d = o_->dirty_; pthread_mutex_unlock(&o_->mu_);
            return d ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Load(BOOL, ttcom::IMoniker *pimkName, ttcom::IBindCtx *pibc, DWORD) override
        {
            if (!probe_com_obj(pimkName, 21)) return E_INVALIDARG;
            if (pibc && !probe_com_obj(pibc)) return E_INVALIDARG;
            WCHAR *disp = nullptr;
            std::u16string new_url;
            HRESULT ghr;
            { tt::AppCall app; ghr = pimkName->GetDisplayName(pibc, nullptr, &disp); }
            if (ok_hr(ghr) && disp) {
                read_wstr(disp, new_url);
                tt_CoTaskMemFree(disp);
            }
            auto next = make_com_ref(pimkName, true);
            std::shared_ptr<ttcom::IMoniker> old;
            std::string rendered_utf8;
            bool loaded_xmlview = false;
            if (o_->is_xmlview_ && !new_url.empty()) {
                std::vector<uint8_t> xml_bytes;
                if (load_res_url_bytes(new_url, xml_bytes)) {
                    std::string xml_str(reinterpret_cast<const char *>(xml_bytes.data()), xml_bytes.size());
                    std::string href;
                    if (extract_xml_stylesheet_href(xml_str, href)) {
                        std::u16string xsl_url = new_url;
                        for (char16_t &c : xsl_url) if (c == u'\\') c = u'/';
                        size_t sl = xsl_url.rfind(u'/');
                        if (sl != std::u16string::npos) {
                            xsl_url = xsl_url.substr(0, sl + 1) + utf8_to_u16(reinterpret_cast<const uint8_t *>(href.data()), href.size());
                            std::vector<uint8_t> xsl_bytes;
                            if (load_res_url_bytes(xsl_url, xsl_bytes)) {
                                std::string xsl_str(reinterpret_cast<const char *>(xsl_bytes.data()), xsl_bytes.size());
                                if (tt_msxml_xslt_transform(xml_str, xsl_str, &rendered_utf8)) {
                                    rendered_utf8 = normalize_html_tbody(rendered_utf8);
                                    loaded_xmlview = true;
                                }
                            }
                        }
                    }
                    if (!loaded_xmlview) { rendered_utf8 = xml_str; loaded_xmlview = true; }
                }
            }
            pthread_mutex_lock(&o_->mu_);
            old = std::move(o_->cur_moniker_);
            o_->cur_moniker_ = std::move(next);
            if (!new_url.empty()) {
                o_->url_ = new_url;
                o_->url_loaded_ = true;
                auto parsed = tt_mshtml::tt_mshtml_parse_url(new_url);
                o_->domain_ = parsed.hostname;
            }
            o_->ready_state_ = u"complete";
            o_->dirty_ = false;
            pthread_mutex_unlock(&o_->mu_);
            if (loaded_xmlview) o_->ingest_html(utf8_to_u16(reinterpret_cast<const uint8_t *>(rendered_utf8.data()), rendered_utf8.size()), false);
            o_->fire_readystatechange();
            tt_mshtml::tt_mshtml_post_doc_ready(&o_->host_bridge_);
            return S_OK;
        }
        HRESULT WINAPI Save(ttcom::IMoniker *, ttcom::IBindCtx *, BOOL) override { return S_OK; }
        HRESULT WINAPI SaveCompleted(ttcom::IMoniker *, ttcom::IBindCtx *) override { return S_OK; }
        HRESULT WINAPI GetCurMoniker(ttcom::IMoniker **ppimkName) override
        {
            if (!ppimkName || !tt_mem_writable(ppimkName, sizeof(ttcom::IMoniker *))) return E_POINTER;
            *ppimkName = nullptr;
            pthread_mutex_lock(&o_->mu_);
            auto keep = o_->cur_moniker_;
            pthread_mutex_unlock(&o_->mu_);
            if (!keep) return E_UNEXPECTED_m;
            keep->AddRef();
            *ppimkName = keep.get();
            return S_OK;
        }
    };

    struct OleObjectSub final : public IOleObject_m {
        HtmlDocumentObj *o_;
        explicit OleObjectSub(HtmlDocumentObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI SetClientSite(tt::IUnknown *pClientSite) override
        {
            if (pClientSite && !probe_com_obj(pClientSite)) return E_INVALIDARG;
            auto next = make_com_ref(pClientSite, true);
            std::shared_ptr<tt::IUnknown> old;
            pthread_mutex_lock(&o_->mu_);
            old = std::move(o_->client_site_);
            o_->client_site_ = std::move(next);
            pthread_mutex_unlock(&o_->mu_);
            return S_OK;
        }
        HRESULT WINAPI GetClientSite(tt::IUnknown **ppClientSite) override
        {
            if (!ppClientSite || !tt_mem_writable(ppClientSite, sizeof(tt::IUnknown *))) return E_POINTER;
            *ppClientSite = nullptr;
            pthread_mutex_lock(&o_->mu_);
            auto keep = o_->client_site_;
            pthread_mutex_unlock(&o_->mu_);
            if (keep) { keep->AddRef(); *ppClientSite = keep.get(); }
            return S_OK;
        }
        HRESULT WINAPI SetHostNames(const WCHAR *app, const WCHAR *obj) override
        {
            std::u16string a, b;
            if (app && !read_wstr(app, a)) return E_INVALIDARG;
            if (obj && !read_wstr(obj, b)) return E_INVALIDARG;
            pthread_mutex_lock(&o_->mu_);
            o_->host_app_ = std::move(a);
            o_->host_obj_ = std::move(b);
            pthread_mutex_unlock(&o_->mu_);
            return S_OK;
        }
        HRESULT WINAPI Close(DWORD) override
        {
            std::shared_ptr<tt::IUnknown> old;
            pthread_mutex_lock(&o_->mu_);
            old = std::move(o_->client_site_);
            pthread_mutex_unlock(&o_->mu_);
            return S_OK;
        }
        HRESULT WINAPI SetMoniker(DWORD, ttcom::IMoniker *) override { return S_OK; }
        HRESULT WINAPI GetMoniker(DWORD, DWORD, ttcom::IMoniker **ppmk) override
        {
            if (!ppmk || !tt_mem_writable(ppmk, sizeof(ttcom::IMoniker *))) return E_POINTER;
            *ppmk = nullptr;
            return E_NOTIMPL;
        }
        HRESULT WINAPI InitFromData(tt::IUnknown *, BOOL, DWORD) override { return E_NOTIMPL; }
        HRESULT WINAPI GetClipboardData(DWORD, tt::IUnknown **pp) override
        {
            if (pp && tt_mem_writable(pp, sizeof(tt::IUnknown *))) *pp = nullptr;
            return E_NOTIMPL;
        }
        HRESULT WINAPI DoVerb(LONG, MSG_m *, tt::IUnknown *, LONG, HWND, const RECT_m *) override { return S_OK; }
        HRESULT WINAPI EnumVerbs(void **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI Update() override { return S_OK; }
        HRESULT WINAPI IsUpToDate() override { return S_OK; }
        HRESULT WINAPI GetUserClassID(GUID *pClsid) override
        {
            if (!pClsid || !tt_mem_writable(pClsid, sizeof(GUID))) return E_POINTER;
            *pClsid = o_->clsid_;
            return S_OK;
        }
        HRESULT WINAPI GetUserType(DWORD, WCHAR **pszUserType) override
        {
            if (!pszUserType || !tt_mem_writable(pszUserType, sizeof(WCHAR *))) return E_POINTER;
            static const WCHAR kType[] = { 'H','T','M','L',' ','D','o','c','u','m','e','n','t', 0 };
            *pszUserType = tt_co_wcsdup(kType);
            return *pszUserType ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI SetExtent(DWORD, SIZE_m *psizel) override
        {
            if (!psizel || !tt_mem_readable(psizel, sizeof(SIZE_m))) return E_POINTER;
            SIZE_m sz = *psizel;
            pthread_mutex_lock(&o_->mu_); o_->extent_ = sz; pthread_mutex_unlock(&o_->mu_);
            return S_OK;
        }
        HRESULT WINAPI GetExtent(DWORD, SIZE_m *psizel) override
        {
            if (!psizel || !tt_mem_writable(psizel, sizeof(SIZE_m))) return E_POINTER;
            pthread_mutex_lock(&o_->mu_); SIZE_m sz = o_->extent_; pthread_mutex_unlock(&o_->mu_);
            *psizel = sz;
            return S_OK;
        }
        HRESULT WINAPI Advise(tt::IUnknown *, DWORD *pdwConnection) override
        {
            if (!pdwConnection || !tt_mem_writable(pdwConnection, sizeof(DWORD))) return E_POINTER;
            pthread_mutex_lock(&o_->mu_); DWORD cookie = o_->next_advise_cookie_++; pthread_mutex_unlock(&o_->mu_);
            *pdwConnection = cookie;
            return S_OK;
        }
        HRESULT WINAPI Unadvise(DWORD) override { return S_OK; }
        HRESULT WINAPI EnumAdvise(void **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI GetMiscStatus(DWORD, DWORD *pdwStatus) override
        {
            if (!pdwStatus || !tt_mem_writable(pdwStatus, sizeof(DWORD))) return E_POINTER;
            *pdwStatus = 0x20181u; /* RECOMPOSEONRESIZE | INSIDEOUT | ACTIVATEWHENVISIBLE | SETCLIENTSITEFIRST */
            return S_OK;
        }
        HRESULT WINAPI SetColorScheme(void *) override { return S_OK; }
    };

    struct OleCmdTargetSub final : public IOleCommandTarget_m {
        HtmlDocumentObj *o_;
        explicit OleCmdTargetSub(HtmlDocumentObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI QueryStatus(const GUID *, ULONG cCmds, OLECMD_m *prgCmds, OLECMDTEXT_m *) override
        {
            if (!prgCmds || cCmds == 0) return E_INVALIDARG;
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)cCmds, sizeof(OLECMD_m), &bytes)) return E_INVALIDARG;
            if (!tt_mem_writable(prgCmds, bytes)) return E_POINTER;
            for (ULONG i = 0; i < cCmds; i++) prgCmds[i].cmdf = 0x3u; /* SUPPORTED | ENABLED */
            return S_OK;
        }
        HRESULT WINAPI Exec(const GUID *, DWORD, DWORD, VARIANT *, VARIANT *pvaOut) override
        {
            if (pvaOut) {
                if (!tt_mem_writable(pvaOut, sizeof(VARIANT))) return E_POINTER;
                tt_VariantInit(pvaOut);
            }
            return S_OK;
        }
    };

    struct MarkupServicesSub final : public IMarkupServices_m {
        HtmlDocumentObj *o_;
        explicit MarkupServicesSub(HtmlDocumentObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI CreateMarkupPointer(void **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI CreateMarkupContainer(void **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI CreateElement(DWORD tagID, WCHAR *, IHTMLElement_m **ppElement) override
        {
            if (!ppElement || !tt_mem_writable(ppElement, sizeof(IHTMLElement_m *))) return E_POINTER;
            *ppElement = nullptr;
            BSTR tag = nullptr;
            std::u16string name = u"DIV";
            if (ok_hr(GetNameForTagID(tagID, &tag)) && tag) {
                read_wstr((const WCHAR *)tag, name);
                tt_SysFreeString(tag);
            }
            *ppElement = new (std::nothrow) HtmlElementObj(name, o_, false);
            return *ppElement ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI CloneElement(IHTMLElement_m *, IHTMLElement_m **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI InsertElement(IHTMLElement_m *, void *, void *) override { return S_OK; }
        HRESULT WINAPI RemoveElement(IHTMLElement_m *) override { return S_OK; }
        HRESULT WINAPI Remove(void *, void *) override { return S_OK; }
        HRESULT WINAPI Copy(void *, void *, void *) override { return S_OK; }
        HRESULT WINAPI Move(void *, void *, void *) override { return S_OK; }
        HRESULT WINAPI InsertText(WCHAR *, LONG, void *) override { return S_OK; }
        HRESULT WINAPI ParseString(WCHAR *pchHTML, DWORD, void **ppContainerResult, void *, void *) override
        {
            if (ppContainerResult) {
                if (!tt_mem_writable(ppContainerResult, sizeof(void *))) return E_POINTER;
                *ppContainerResult = nullptr;
            }
            if (!pchHTML) return E_INVALIDARG;
            std::u16string html;
            if (!read_wstr(pchHTML, html)) return E_INVALIDARG;
            o_->ingest_html(html, false);
            return S_OK;
        }
        HRESULT WINAPI ParseGlobal(HGLOBAL_m, DWORD, void **pp, void *, void *) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI IsScopedElement(IHTMLElement_m *, BOOL *pf) override { if (!pf || !tt_mem_writable(pf, sizeof(BOOL))) return E_POINTER; *pf = TRUE; return S_OK; }
        HRESULT WINAPI GetElementTagId(IHTMLElement_m *pElem, DWORD *ptagId) override
        {
            if (!probe_com_obj(pElem) || !ptagId || !tt_mem_writable(ptagId, sizeof(DWORD))) return E_INVALIDARG;
            BSTR tag = nullptr;
            HRESULT hr = pElem->get_tagName(&tag);
            if (err_hr(hr)) return hr;
            hr = GetTagIDForName(tag, ptagId);
            if (tag) tt_SysFreeString(tag);
            return hr;
        }
        struct TagEntry { const char16_t *name; DWORD id; };
        static const TagEntry *tag_table(size_t *count)
        {
            /* Exact Windows SDK / mshtml.h enum _ELEMENT_TAG_ID values */
            static const TagEntry kTags[] = {
                { u"a", 2 }, { u"body", 15 }, { u"br", 16 }, { u"button", 17 },
                { u"div", 30 }, { u"form", 37 }, { u"head", 47 }, { u"hr", 48 },
                { u"html", 49 }, { u"iframe", 51 }, { u"img", 52 }, { u"input", 53 },
                { u"p", 73 }, { u"script", 83 }, { u"span", 86 }, { u"style", 89 },
                { u"table", 92 }, { u"td", 95 }, { u"title", 100 }, { u"tr", 101 },
            };
            *count = sizeof(kTags) / sizeof(kTags[0]);
            return kTags;
        }
        HRESULT WINAPI GetTagIDForName(BSTR bstrName, DWORD *ptagId) override
        {
            if (!ptagId || !tt_mem_writable(ptagId, sizeof(DWORD))) return E_POINTER;
            *ptagId = 0; /* TAGID_NULL */
            std::u16string nm;
            if (!bstrName || !read_wstr((const WCHAR *)bstrName, nm)) return E_INVALIDARG;
            size_t n = 0;
            const TagEntry *tags = tag_table(&n);
            for (size_t i = 0; i < n; i++) {
                if (eq_ascii_ci(nm, tags[i].name)) { *ptagId = tags[i].id; return S_OK; }
            }
            *ptagId = 1; /* TAGID_UNKNOWN */
            return S_OK;
        }
        HRESULT WINAPI GetNameForTagID(DWORD tagId, BSTR *pbstrName) override
        {
            size_t n = 0;
            const TagEntry *tags = tag_table(&n);
            for (size_t i = 0; i < n; i++) {
                if (tags[i].id == tagId) return alloc_bstr_out(tags[i].name, pbstrName);
            }
            return alloc_bstr_out(u"", pbstrName);
        }
        HRESULT WINAPI MovePointersToRange(void *, void *, void *) override { return E_NOTIMPL; }
        HRESULT WINAPI MoveRangeToPointers(void *, void *, void *) override { return E_NOTIMPL; }
        HRESULT WINAPI BeginUndoUnit(WCHAR *) override { return S_OK; }
        HRESULT WINAPI EndUndoUnit() override { return S_OK; }
    };

    /* Lock-free site acquisition helper: avoids calling guest AddRef under mu_ */
    struct SafeSiteSub final : public IObjectWithSite_m {
        HtmlDocumentObj *o_;
        explicit SafeSiteSub(HtmlDocumentObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI SetSite(tt::IUnknown *pUnkSite) override
        {
            if (pUnkSite && !probe_com_obj(pUnkSite)) return E_INVALIDARG;
            auto next = make_com_ref(pUnkSite, true);
            std::shared_ptr<tt::IUnknown> old;
            pthread_mutex_lock(&o_->mu_);
            old = std::move(o_->site_);
            o_->site_ = std::move(next);
            pthread_mutex_unlock(&o_->mu_);
            return S_OK;
        }
        HRESULT WINAPI GetSite(const GUID &riid, void **ppvSite) override
        {
            HRESULT err = E_NOINTERFACE;
            GUID giid{};
            if (!probe_qi(tt_refiid_ptr(riid), ppvSite, &giid, &err)) return err;
            pthread_mutex_lock(&o_->mu_);
            auto keep = o_->site_;
            pthread_mutex_unlock(&o_->mu_);
            if (!keep) return E_FAIL;
            return keep->QueryInterface(giid, ppvSite);
        }
    };

    Doc3Sub              doc3_;
    PersistStreamInitSub persist_stream_;
    PersistMonikerSub    persist_moniker_;
    OleObjectSub         ole_obj_;
    OleCmdTargetSub      ole_cmd_;
    SafeSiteSub          site_sub_;
    struct PersistHistorySub final : public IPersistHistory_m {
        HtmlDocumentObj *o_;
        DWORD pos_cookie_ = 0;
        explicit PersistHistorySub(HtmlDocumentObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetClassID(GUID *pClassID) override
        {
            if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_POINTER;
            *pClassID = o_->clsid_;
            return S_OK;
        }
        HRESULT WINAPI LoadHistory(IStream_m *, ttcom::IBindCtx *) override { return S_OK; }
        HRESULT WINAPI SaveHistory(IStream_m *) override { return S_OK; }
        HRESULT WINAPI SetPositionCookie(DWORD c) override
        {
            pthread_mutex_lock(&o_->mu_);
            pos_cookie_ = c;
            pthread_mutex_unlock(&o_->mu_);
            return S_OK;
        }
        HRESULT WINAPI GetPositionCookie(DWORD *c) override
        {
            if (!c || !tt_mem_writable(c, sizeof(DWORD))) return E_POINTER;
            pthread_mutex_lock(&o_->mu_);
            DWORD val = pos_cookie_;
            pthread_mutex_unlock(&o_->mu_);
            *c = val;
            return S_OK;
        }
    };

    struct ConnPointSub final : public IConnectionPoint_m {
        HtmlDocumentObj *o_;
        explicit ConnPointSub(HtmlDocumentObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
        {
            HRESULT err = E_NOINTERFACE;
            GUID giid{};
            if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
            if (giid == IID_IUnknown || giid == IID_IConnectionPoint_m) {
                AddRef(); *ppv = static_cast<IConnectionPoint_m *>(this); return S_OK;
            }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetConnectionInterface(GUID *pIID) override
        {
            if (!pIID || !tt_mem_writable(pIID, sizeof(GUID))) return E_POINTER;
            *pIID = IID_IDispatch_m;
            return S_OK;
        }
        HRESULT WINAPI GetConnectionPointContainer(void **ppCPC) override
        {
            return o_->QueryInterface(IID_IConnectionPointContainer_m, ppCPC);
        }
        HRESULT WINAPI Advise(tt::IUnknown *pUnkSink, DWORD *pdwCookie) override
        {
            if (pdwCookie && !tt_mem_writable(pdwCookie, sizeof(DWORD))) return E_POINTER;
            if (!probe_com_obj(pUnkSink)) return E_POINTER;
            void *disp = nullptr;
            HRESULT qhr;
            { tt::AppCall app; qhr = pUnkSink->QueryInterface(IID_IDispatch_m, &disp); }
            if (!ok_hr(qhr) || !disp) return (HRESULT)0x80040202 /* CONNECT_E_CANNOTCONNECT */;
            if (!probe_com_obj(disp, 7)) {
                if (probe_com_obj(disp, 3)) { tt::AppCall app; static_cast<tt::IUnknown *>(disp)->Release(); }
                return (HRESULT)0x80040202 /* CONNECT_E_CANNOTCONNECT */;
            }
            auto sink = make_com_ref(static_cast<IDispatch *>(disp), false);
            pthread_mutex_lock(&o_->mu_);
            DWORD cookie = ++o_->next_sink_cookie_;
            o_->event_sinks_.push_back({ cookie, std::move(sink) });
            pthread_mutex_unlock(&o_->mu_);
            if (pdwCookie) *pdwCookie = cookie;
            return S_OK;
        }
        HRESULT WINAPI Unadvise(DWORD dwCookie) override
        {
            std::shared_ptr<IDispatch> dropped;
            pthread_mutex_lock(&o_->mu_);
            for (size_t i = 0; i < o_->event_sinks_.size(); i++) {
                if (o_->event_sinks_[i].first == dwCookie) {
                    dropped = std::move(o_->event_sinks_[i].second);
                    o_->event_sinks_.erase(o_->event_sinks_.begin() + (long)i);
                    break;
                }
            }
            pthread_mutex_unlock(&o_->mu_);
            return dropped ? S_OK : (HRESULT)0x80040200 /* CONNECT_E_NOCONNECTION */;
        }
        HRESULT WINAPI EnumConnections(void **ppEnum) override
        {
            if (ppEnum && tt_mem_writable(ppEnum, sizeof(void *))) *ppEnum = nullptr;
            return E_NOTIMPL;
        }
    };

    struct ConnPointContainerSub final : public IConnectionPointContainer_m {
        HtmlDocumentObj *o_;
        explicit ConnPointContainerSub(HtmlDocumentObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI EnumConnectionPoints(void **ppEnum) override
        {
            if (ppEnum && tt_mem_writable(ppEnum, sizeof(void *))) *ppEnum = nullptr;
            return E_NOTIMPL;
        }
        HRESULT WINAPI FindConnectionPoint(const GUID &riid, IConnectionPoint_m **ppCP) override
        {
            if (!ppCP || !tt_mem_writable(ppCP, sizeof(void *))) return E_POINTER;
            *ppCP = nullptr;
            if (!tt_mem_readable(&riid, sizeof(GUID))) return E_POINTER;
            if (riid == IID_IDispatch_m || riid == DIID_HTMLDocumentEvents2_m) {
                o_->AddRef();
                *ppCP = static_cast<IConnectionPoint_m *>(&o_->conn_point_);
                return S_OK;
            }
            if (riid == IID_IPropertyNotifySink_m) {
                o_->AddRef();
                *ppCP = static_cast<IConnectionPoint_m *>(&o_->prop_notify_cp_);
                return S_OK;
            }
            return (HRESULT)0x80040200 /* CONNECT_E_NOCONNECTION */;
        }
    };

    struct PropNotifyConnPointSub final : public IConnectionPoint_m {
        HtmlDocumentObj *o_;
        explicit PropNotifyConnPointSub(HtmlDocumentObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetConnectionInterface(GUID *pIID) override
        {
            if (!pIID || !tt_mem_writable(pIID, sizeof(GUID))) return E_POINTER;
            *pIID = IID_IPropertyNotifySink_m;
            return S_OK;
        }
        HRESULT WINAPI GetConnectionPointContainer(void **ppCPC) override
        {
            if (!ppCPC || !tt_mem_writable(ppCPC, sizeof(void *))) return E_POINTER;
            o_->AddRef();
            *ppCPC = static_cast<IConnectionPointContainer_m *>(&o_->cpc_);
            return S_OK;
        }
        HRESULT WINAPI Advise(tt::IUnknown *pUnkSink, DWORD *pdwCookie) override
        {
            if (pdwCookie && !tt_mem_writable(pdwCookie, sizeof(DWORD))) return E_POINTER;
            if (pdwCookie) *pdwCookie = 0;
            if (!probe_com_obj(pUnkSink)) return E_POINTER;
            void *pns = nullptr;
            HRESULT qhr;
            { tt::AppCall app; qhr = pUnkSink->QueryInterface(IID_IPropertyNotifySink_m, &pns); }
            if (!ok_hr(qhr) || !pns) return (HRESULT)0x80040202 /* CONNECT_E_CANNOTCONNECT */;
            if (!probe_com_obj(pns, 5)) {
                if (probe_com_obj(pns, 3)) { tt::AppCall app; static_cast<tt::IUnknown *>(pns)->Release(); }
                return (HRESULT)0x80040202 /* CONNECT_E_CANNOTCONNECT */;
            }
            auto sink = make_com_ref(static_cast<IPropertyNotifySink_m *>(pns), false);
            pthread_mutex_lock(&o_->mu_);
            DWORD cookie = ++o_->next_sink_cookie_;
            o_->prop_sinks_.push_back({ cookie, std::move(sink) });
            pthread_mutex_unlock(&o_->mu_);
            if (pdwCookie) *pdwCookie = cookie;
            return S_OK;
        }
        HRESULT WINAPI Unadvise(DWORD dwCookie) override
        {
            std::shared_ptr<IPropertyNotifySink_m> dropped;
            pthread_mutex_lock(&o_->mu_);
            for (size_t i = 0; i < o_->prop_sinks_.size(); i++) {
                if (o_->prop_sinks_[i].first == dwCookie) {
                    dropped = std::move(o_->prop_sinks_[i].second);
                    o_->prop_sinks_.erase(o_->prop_sinks_.begin() + (long)i);
                    break;
                }
            }
            pthread_mutex_unlock(&o_->mu_);
            return dropped ? S_OK : (HRESULT)0x80040200 /* CONNECT_E_NOCONNECTION */;
        }
        HRESULT WINAPI EnumConnections(void **ppEnum) override
        {
            if (ppEnum && tt_mem_writable(ppEnum, sizeof(void *))) *ppEnum = nullptr;
            return E_NOTIMPL;
        }
    };

    struct Doc6Sub final : public IHTMLDocument6_m {
        HtmlDocumentObj *o_;
        explicit Doc6Sub(HtmlDocumentObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *d) override { return o_->GetIDsOfNames(r, n, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI get_compatible(void **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI get_documentMode(VARIANT *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER;
            tt_VariantInit(p);
            p->vt = VT_R4;
            p->fltVal = 11.0f;
            return S_OK;
        }
        HRESULT WINAPI put_onstorage(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onstorage(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); p->vt = VT_NULL; return S_OK; }
        HRESULT WINAPI put_onstoragecommit(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onstoragecommit(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); p->vt = VT_NULL; return S_OK; }
        HRESULT WINAPI getElementById(BSTR, void **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI updateSettings() override { return S_OK; }
    };

    struct DocHostBridge final : public tt_mshtml::IMshtmlDocumentHost {
        HtmlDocumentObj *o_;
        explicit DocHostBridge(HtmlDocumentObj *o) : o_(o) {}
        void host_addref() override { o_->AddRef(); }
        void host_release() override { o_->Release(); }
        std::u16string host_get_url() override
        {
            pthread_mutex_lock(&o_->mu_);
            std::u16string u = o_->url_loaded_ ? o_->url_ : std::u16string();
            pthread_mutex_unlock(&o_->mu_);
            return u;
        }
        void host_set_url(const std::u16string &url) override
        {
            auto parsed = tt_mshtml::tt_mshtml_parse_url(url);
            pthread_mutex_lock(&o_->mu_);
            o_->url_ = url;
            o_->url_loaded_ = true;
            o_->domain_ = parsed.hostname;
            o_->dirty_ = true;
            pthread_mutex_unlock(&o_->mu_);
            o_->fire_property_changed(-525 /* DISPID_READYSTATE */);
        }
        HRESULT host_qi_doc(const GUID &iid, void **ppv) override { return o_->QueryInterface(iid, ppv); }
        void host_fire_readystate_notify() override { o_->fire_property_changed(-525 /* DISPID_READYSTATE */); }
    };

    struct PersistFileSub final : public IPersistFile_m {
        HtmlDocumentObj *o_;
        explicit PersistFileSub(HtmlDocumentObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetClassID(GUID *pClassID) override
        {
            if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_POINTER;
            *pClassID = o_->clsid_;
            return S_OK;
        }
        HRESULT WINAPI IsDirty() override { return o_->persist_stream_.IsDirty(); }
        HRESULT WINAPI Load(const WCHAR *pszFileName, DWORD) override { return pszFileName ? S_OK : E_POINTER; }
        HRESULT WINAPI Save(const WCHAR *, BOOL) override { return S_OK; }
        HRESULT WINAPI SaveCompleted(const WCHAR *) override { return S_OK; }
        HRESULT WINAPI GetCurFile(WCHAR **ppszFileName) override
        {
            if (!ppszFileName || !tt_mem_writable(ppszFileName, sizeof(WCHAR *))) return E_POINTER;
            *ppszFileName = nullptr;
            return S_FALSE;
        }
    };

    MarkupServicesSub       markup_;
    PersistHistorySub       persist_history_;
    PersistFileSub          persist_file_;
    ConnPointSub            conn_point_;
    PropNotifyConnPointSub  prop_notify_cp_;
    ConnPointContainerSub   cpc_;
    Doc6Sub                 doc6_;
    DocHostBridge           host_bridge_;
    bool                    is_xmlview_ = false;
    DWORD                   next_sink_cookie_ = 0;
    std::vector<std::pair<DWORD, std::shared_ptr<IDispatch>>> event_sinks_;
    std::vector<std::pair<DWORD, std::shared_ptr<IPropertyNotifySink_m>>> prop_sinks_;

public:
    explicit HtmlDocumentObj(const GUID &clsid, bool xmlview = false)
        : clsid_(clsid), doc3_(this), persist_stream_(this), persist_moniker_(this),
          ole_obj_(this), ole_cmd_(this), site_sub_(this), markup_(this),
          persist_history_(this), persist_file_(this), conn_point_(this), prop_notify_cp_(this),
          cpc_(this), doc6_(this), host_bridge_(this), is_xmlview_(xmlview) {}

    ~HtmlDocumentObj()
    {
        event_sinks_.clear();
        prop_sinks_.clear();
        site_.reset();
        client_site_.reset();
        cur_moniker_.reset();
        pthread_mutex_destroy(&mu_);
    }

    void fire_property_changed(DISPID dispid)
    {
        std::vector<std::shared_ptr<IPropertyNotifySink_m>> snap;
        pthread_mutex_lock(&mu_);
        for (const auto &kv : prop_sinks_) snap.push_back(kv.second);
        pthread_mutex_unlock(&mu_);
        for (const auto &s : snap) {
            if (s) {
                tt::AppCall app;
                s->OnChanged(dispid);
            }
        }
    }

    void fire_readystatechange()
    {
        std::vector<std::shared_ptr<IDispatch>> snap;
        pthread_mutex_lock(&mu_);
        for (const auto &kv : event_sinks_) snap.push_back(kv.second);
        pthread_mutex_unlock(&mu_);
        static const GUID kGuidNull = {};
        DISPPARAMS dp = {};
        for (const auto &s : snap) {
            if (s) {
                tt::AppCall app;
                s->Invoke(-609 /* DISPID_HTMLDOCUMENTEVENTS2_ONREADYSTATECHANGE */, kGuidNull, 0,
                          1 /* DISPATCH_METHOD */, &dp, nullptr, nullptr, nullptr);
            }
        }
    }

    void get_body_html(std::u16string &out)
    {
        pthread_mutex_lock(&mu_);
        out = body_html_;
        pthread_mutex_unlock(&mu_);
    }
    void set_body_html(const std::u16string &val)
    {
        pthread_mutex_lock(&mu_);
        body_html_ = val;
        dirty_ = true;
        pthread_mutex_unlock(&mu_);
    }

    void ingest_html(const std::u16string &html, bool append)
    {
        std::u16string parsed_title;
        bool has_title = extract_tag_inner(html, u"title", parsed_title);
        std::u16string parsed_body;
        bool has_body = extract_tag_inner(html, u"body", parsed_body);

        pthread_mutex_lock(&mu_);
        if (has_title) title_ = std::move(parsed_title);
        if (append) {
            body_html_ += has_body ? parsed_body : html;
            dirty_ = true;
        } else {
            body_html_ = has_body ? parsed_body : html;
            dirty_ = false;
        }
        ready_state_ = u"complete";
        pthread_mutex_unlock(&mu_);
    }

    std::u16string serialize_html()
    {
        pthread_mutex_lock(&mu_);
        std::u16string t = title_;
        std::u16string b = body_html_;
        pthread_mutex_unlock(&mu_);
        return u"<html><head><title>" + t + u"</title></head><body>" + b + u"</body></html>";
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_m ||
            giid == IID_IHTMLDocument_m || giid == IID_IHTMLDocument2_m) {
            AddRef(); *ppv = static_cast<IHTMLDocument2_m *>(this); return S_OK;
        }
        if (giid == IID_IHTMLDocument3_m) {
            AddRef(); *ppv = static_cast<IHTMLDocument3_m *>(&doc3_); return S_OK;
        }
        if (giid == IID_IHTMLDocument6_m) {
            AddRef(); *ppv = static_cast<IHTMLDocument6_m *>(&doc6_); return S_OK;
        }
        if (giid == IID_IPersistStreamInit_m || (giid == IID_IPersist_m && !(clsid_ == CLSID_Scriptlet))) {
            AddRef(); *ppv = static_cast<IPersistStreamInit_m *>(&persist_stream_); return S_OK;
        }
        if (giid == IID_IPersistFile_m && !(clsid_ == CLSID_Scriptlet) && !is_xmlview_) {
            AddRef(); *ppv = static_cast<IPersistFile_m *>(&persist_file_); return S_OK;
        }
        if (giid == IID_IPersistMoniker_m) {
            AddRef(); *ppv = static_cast<IPersistMoniker_m *>(&persist_moniker_); return S_OK;
        }
        if (giid == IID_IPersistHistory_m) {
            AddRef(); *ppv = static_cast<IPersistHistory_m *>(&persist_history_); return S_OK;
        }
        if (giid == IID_IConnectionPointContainer_m) {
            AddRef(); *ppv = static_cast<IConnectionPointContainer_m *>(&cpc_); return S_OK;
        }
        if (giid == IID_IOleObject_m) {
            AddRef(); *ppv = static_cast<IOleObject_m *>(&ole_obj_); return S_OK;
        }
        if (giid == IID_IOleCommandTarget_m) {
            AddRef(); *ppv = static_cast<IOleCommandTarget_m *>(&ole_cmd_); return S_OK;
        }
        if (giid == IID_IObjectWithSite_m) {
            AddRef(); *ppv = static_cast<IObjectWithSite_m *>(&site_sub_); return S_OK;
        }
        if (giid == IID_IMarkupServices_m) {
            AddRef(); *ppv = static_cast<IMarkupServices_m *>(&markup_); return S_OK;
        }
        {
            pthread_mutex_lock(&mu_);
            std::u16string u = url_;
            pthread_mutex_unlock(&mu_);
            HRESULT hr = tt_p2_web_secmgr_qi(this, u.empty() ? nullptr : reinterpret_cast<const WCHAR *>(u.c_str()), giid, ppv);
            if (hr == S_OK) return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) delete this;
        return (ULONG)r;
    }

    /* IDispatch */
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 0;
        return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override
    {
        if (ti && tt_mem_writable(ti, sizeof(ITypeInfo *))) *ti = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT cNames, LCID, DISPID *ids) override
    {
        if (!ids || !names || cNames == 0 || cNames > 64) return E_INVALIDARG;
        if (!tt_mem_readable(names, (size_t)cNames * sizeof(WCHAR *)) ||
            !tt_mem_writable(ids, (size_t)cNames * sizeof(DISPID))) return E_POINTER;
        for (UINT i = 0; i < cNames; i++) ids[i] = -1;
        std::u16string nm;
        if (!read_wstr(names[0], nm)) return DISP_E_UNKNOWNNAME;
        struct DispEntry { const char16_t *name; DISPID id; };
        static const DispEntry kProps[] = {
            { u"title", 1 }, { u"URL", 2 }, { u"readyState", 3 }, { u"body", 4 },
            { u"domain", 5 }, { u"cookie", 6 }, { u"charset", 7 }, { u"designMode", 8 },
            { u"write", 9 }, { u"writeln", 10 }, { u"open", 11 }, { u"close", 12 }, { u"clear", 13 },
        };
        for (const DispEntry &e : kProps) {
            if (eq_ascii_ci(nm, e.name)) { ids[0] = e.id; return (cNames == 1) ? S_OK : DISP_E_UNKNOWNNAME; }
        }
        return DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res,
                          EXCEPINFO *, UINT *) override
    {
        if (res) {
            if (!tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
            tt_VariantInit(res);
        }
        const bool is_method = (flags & 0x1) != 0;
        const bool is_get    = (flags & 0x2) != 0;
        const bool is_put    = (flags & 0x4) != 0;
        if (is_get && res) {
            if (id == 4) {
                IHTMLElement_m *el = nullptr;
                HRESULT hr = get_body(&el);
                if (ok_hr(hr)) { res->vt = VT_DISPATCH; res->pdispVal = el; }
                return hr;
            }
            BSTR b = nullptr;
            HRESULT hr = DISP_E_MEMBERNOTFOUND;
            if (id == 1) hr = get_title(&b);
            else if (id == 2) hr = get_URL(&b);
            else if (id == 3) hr = get_readyState(&b);
            else if (id == 5) hr = get_domain(&b);
            else if (id == 6) hr = get_cookie(&b);
            else if (id == 7) hr = get_charset(&b);
            else if (id == 8) hr = get_designMode(&b);
            if (ok_hr(hr)) { res->vt = VT_BSTR; res->bstrVal = b; }
            return hr;
        }
        if (is_put && p && tt_mem_readable(p, sizeof(DISPPARAMS)) && p->cArgs >= 1 &&
            p->rgvarg && tt_mem_readable(p->rgvarg, sizeof(VARIANT))) {
            BSTR b = nullptr;
            if (!extract_variant_bstr(p->rgvarg[0], &b)) return DISP_E_TYPEMISMATCH;
            if (id == 1) return put_title(b);
            if (id == 2) return put_URL(b);
            if (id == 5) return put_domain(b);
            if (id == 6) return put_cookie(b);
            if (id == 7) return put_charset(b);
            if (id == 8) return put_designMode(b);
            return DISP_E_MEMBERNOTFOUND;
        }
        if (is_method) {
            if (id == 9 || id == 10) {
                if (p && tt_mem_readable(p, sizeof(DISPPARAMS)) && p->cArgs > 0 && p->rgvarg) {
                    UINT cnt = (p->cArgs > 4096) ? 4096 : p->cArgs;
                    size_t bytes = 0;
                    if (tt::checked_mul((size_t)cnt, sizeof(VARIANT), &bytes) && tt_mem_readable(p->rgvarg, bytes)) {
                        std::u16string txt;
                        for (UINT i = cnt; i > 0 && txt.size() < MAX_WEB_CHARS; i--) {
                            BSTR b = nullptr;
                            if (extract_variant_bstr(p->rgvarg[i - 1], &b) && b) {
                                std::u16string s;
                                if (read_wstr((const WCHAR *)b, s)) txt += s;
                            }
                        }
                        if (id == 10) txt += u"\r\n";
                        ingest_html(txt, true);
                    }
                }
                return S_OK;
            }
            if (id == 11) {
                pthread_mutex_lock(&mu_); ready_state_ = u"loading"; body_html_.clear(); pthread_mutex_unlock(&mu_);
                return S_OK;
            }
            if (id == 12) return close();
            if (id == 13) return clear();
        }
        return DISP_E_MEMBERNOTFOUND;
    }

    /* IHTMLDocument */
    HRESULT WINAPI get_Script(IDispatch **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(IDispatch *))) return E_POINTER;
        *p = nullptr;
        return E_NOTIMPL;
    }

    /* IHTMLDocument2 */
    HRESULT WINAPI get_all(void **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get_body(IHTMLElement_m **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(IHTMLElement_m *))) return E_POINTER;
        *p = new (std::nothrow) HtmlElementObj(u"BODY", this, true);
        return *p ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_activeElement(IHTMLElement_m **p) override { return get_body(p); }
    HRESULT WINAPI get_images(void **p) override  { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get_applets(void **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get_links(void **p) override   { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get_forms(void **p) override   { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get_anchors(void **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI put_title(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); title_ = std::move(s); dirty_ = true; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_title(BSTR *p) override
    {
        pthread_mutex_lock(&mu_); std::u16string s = title_; pthread_mutex_unlock(&mu_);
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI get_scripts(void **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI put_designMode(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
        if (eq_ascii_ci(s, u"on")) s = u"On";
        else if (eq_ascii_ci(s, u"off")) s = u"Off";
        else s = u"Inherit";
        pthread_mutex_lock(&mu_); design_mode_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_designMode(BSTR *p) override
    {
        pthread_mutex_lock(&mu_); std::u16string s = design_mode_; pthread_mutex_unlock(&mu_);
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI get_selection(void **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get_readyState(BSTR *p) override
    {
        pthread_mutex_lock(&mu_); std::u16string s = ready_state_; pthread_mutex_unlock(&mu_);
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI get_frames(void **p) override  { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get_embeds(void **p) override  { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get_plugins(void **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI put_alinkColor(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_alinkColor(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_bgColor(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_bgColor(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_fgColor(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_fgColor(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_linkColor(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_linkColor(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_vlinkColor(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_vlinkColor(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI get_referrer(BSTR *p) override
    {
        pthread_mutex_lock(&mu_); std::u16string s = referrer_; pthread_mutex_unlock(&mu_);
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI get_location(void **p) override
    {
        return tt_mshtml::tt_mshtml_create_location(&host_bridge_, IID_IHTMLLocation_m, p);
    }
    HRESULT WINAPI get_lastModified(BSTR *p) override { return alloc_bstr_out(u"", p); }
    HRESULT WINAPI put_URL(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
        auto parsed = tt_mshtml::tt_mshtml_parse_url(s);
        pthread_mutex_lock(&mu_);
        url_ = std::move(s);
        url_loaded_ = true;
        domain_ = parsed.hostname;
        dirty_ = true;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_URL(BSTR *p) override
    {
        pthread_mutex_lock(&mu_); std::u16string s = url_; pthread_mutex_unlock(&mu_);
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI put_domain(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); domain_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_domain(BSTR *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        *p = nullptr;
        std::u16string s;
        bool loaded = false;
        pthread_mutex_lock(&mu_);
        s = domain_;
        loaded = url_loaded_;
        pthread_mutex_unlock(&mu_);
        if (!loaded && s.empty()) return E_FAIL;
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI put_cookie(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); cookie_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_cookie(BSTR *p) override
    {
        pthread_mutex_lock(&mu_); std::u16string s = cookie_; pthread_mutex_unlock(&mu_);
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI put_expando(VARIANT_BOOL v) override
    {
        pthread_mutex_lock(&mu_); expando_ = (v != VARIANT_FALSE); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_expando(VARIANT_BOOL *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
        pthread_mutex_lock(&mu_); bool e = expando_; pthread_mutex_unlock(&mu_);
        *p = e ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI put_charset(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); charset_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_charset(BSTR *p) override
    {
        pthread_mutex_lock(&mu_); std::u16string s = charset_; pthread_mutex_unlock(&mu_);
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI put_defaultCharset(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); default_charset_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_defaultCharset(BSTR *p) override
    {
        pthread_mutex_lock(&mu_); std::u16string s = default_charset_; pthread_mutex_unlock(&mu_);
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI get_mimeType(BSTR *p) override        { return alloc_bstr_out(u"HTML Document", p); }
    HRESULT WINAPI get_fileSize(BSTR *p) override
    {
        pthread_mutex_lock(&mu_); size_t sz = body_html_.size(); pthread_mutex_unlock(&mu_);
        char buf[32];
        int n = snprintf(buf, sizeof buf, "%zu", sz);
        std::u16string s;
        for (int i = 0; i < n; i++) s.push_back((char16_t)(unsigned char)buf[i]);
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI get_fileCreatedDate(BSTR *p) override  { return alloc_bstr_out(u"", p); }
    HRESULT WINAPI get_fileModifiedDate(BSTR *p) override { return alloc_bstr_out(u"", p); }
    HRESULT WINAPI get_fileUpdatedDate(BSTR *p) override  { return alloc_bstr_out(u"", p); }
    HRESULT WINAPI get_security(BSTR *p) override         { return alloc_bstr_out(u"", p); }
    HRESULT WINAPI get_protocol(BSTR *p) override
    {
        pthread_mutex_lock(&mu_); std::u16string u = url_; pthread_mutex_unlock(&mu_);
        if (starts_with_ci(u, u"https:")) return alloc_bstr_out(u"HyperText Transfer Protocol with Privacy", p);
        if (starts_with_ci(u, u"http:"))  return alloc_bstr_out(u"HyperText Transfer Protocol", p);
        if (starts_with_ci(u, u"file:"))  return alloc_bstr_out(u"File Protocol", p);
        return alloc_bstr_out(u"Unknown Protocol", p);
    }
    HRESULT WINAPI get_nameProp(BSTR *p) override { return get_title(p); }
    HRESULT WINAPI write(SAFEARRAY *psarray) override
    {
        if (!psarray) return S_OK;
        std::u16string txt;
        HRESULT hr = append_safearray_text(psarray, txt);
        if (err_hr(hr)) return hr;
        if (!txt.empty()) ingest_html(txt, true);
        return S_OK;
    }
    HRESULT WINAPI writeln(SAFEARRAY *psarray) override
    {
        std::u16string txt;
        if (psarray) {
            HRESULT hr = append_safearray_text(psarray, txt);
            if (err_hr(hr)) return hr;
        }
        txt += u"\r\n";
        ingest_html(txt, true);
        return S_OK;
    }
    HRESULT WINAPI open(BSTR url, VARIANT, VARIANT, VARIANT, IDispatch **pomWindowResult) override
    {
        if (pomWindowResult) {
            if (!tt_mem_writable(pomWindowResult, sizeof(IDispatch *))) return E_POINTER;
            *pomWindowResult = nullptr;
        }
        std::u16string u;
        if (url && read_wstr((const WCHAR *)url, u) && !u.empty()) {
            pthread_mutex_lock(&mu_); url_ = std::move(u); pthread_mutex_unlock(&mu_);
        }
        pthread_mutex_lock(&mu_);
        body_html_.clear();
        ready_state_ = u"loading";
        dirty_ = true;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI close() override
    {
        pthread_mutex_lock(&mu_);
        ready_state_ = u"complete";
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI clear() override
    {
        pthread_mutex_lock(&mu_);
        body_html_.clear();
        title_.clear();
        dirty_ = true;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI queryCommandSupported(BSTR, VARIANT_BOOL *pfRet) override
    {
        if (!pfRet || !tt_mem_writable(pfRet, sizeof(VARIANT_BOOL))) return E_POINTER;
        *pfRet = VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI queryCommandEnabled(BSTR, VARIANT_BOOL *pfRet) override
    {
        if (!pfRet || !tt_mem_writable(pfRet, sizeof(VARIANT_BOOL))) return E_POINTER;
        *pfRet = VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI queryCommandState(BSTR, VARIANT_BOOL *pfRet) override
    {
        if (!pfRet || !tt_mem_writable(pfRet, sizeof(VARIANT_BOOL))) return E_POINTER;
        *pfRet = VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI queryCommandIndeterm(BSTR, VARIANT_BOOL *pfRet) override
    {
        if (!pfRet || !tt_mem_writable(pfRet, sizeof(VARIANT_BOOL))) return E_POINTER;
        *pfRet = VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI queryCommandText(BSTR, BSTR *pcmdText) override { return alloc_bstr_out(u"", pcmdText); }
    HRESULT WINAPI queryCommandValue(BSTR, VARIANT *pcmdValue) override
    {
        if (!pcmdValue || !tt_mem_writable(pcmdValue, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(pcmdValue);
        return S_OK;
    }
    HRESULT WINAPI execCommand(BSTR, VARIANT_BOOL, VARIANT, VARIANT_BOOL *pfRet) override
    {
        if (pfRet) {
            if (!tt_mem_writable(pfRet, sizeof(VARIANT_BOOL))) return E_POINTER;
            *pfRet = VARIANT_FALSE;
        }
        return S_OK;
    }
    HRESULT WINAPI execCommandShowHelp(BSTR, VARIANT_BOOL *pfRet) override
    {
        if (pfRet) {
            if (!tt_mem_writable(pfRet, sizeof(VARIANT_BOOL))) return E_POINTER;
            *pfRet = VARIANT_FALSE;
        }
        return S_OK;
    }
    HRESULT WINAPI createElement(BSTR eTag, IHTMLElement_m **newElem) override
    {
        if (!newElem || !tt_mem_writable(newElem, sizeof(IHTMLElement_m *))) return E_POINTER;
        *newElem = nullptr;
        std::u16string t;
        if (!eTag || !read_wstr((const WCHAR *)eTag, t) || t.empty()) return E_INVALIDARG;
        for (char16_t &c : t) if (c >= u'a' && c <= u'z') c = (char16_t)(c - (u'a' - u'A'));
        *newElem = new (std::nothrow) HtmlElementObj(t, this, false);
        return *newElem ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI put_onhelp(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onhelp(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onclick(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onclick(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_ondblclick(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_ondblclick(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onkeyup(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onkeyup(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onkeydown(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onkeydown(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onkeypress(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onkeypress(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onmouseup(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onmouseup(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onmousedown(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onmousedown(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onmousemove(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onmousemove(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onmouseout(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onmouseout(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onmouseover(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onmouseover(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onreadystatechange(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onreadystatechange(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onafterupdate(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onafterupdate(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onrowexit(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onrowexit(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onrowenter(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onrowenter(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_ondragstart(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_ondragstart(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onselectstart(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onselectstart(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI elementFromPoint(LONG x, LONG y, IHTMLElement_m **elementHit) override
    {
        if (!elementHit || !tt_mem_writable(elementHit, sizeof(IHTMLElement_m *))) return E_POINTER;
        *elementHit = nullptr;
        pthread_mutex_lock(&mu_);
        LONG cx = extent_.cx, cy = extent_.cy;
        pthread_mutex_unlock(&mu_);
        if (x >= 0 && y >= 0 && x < cx && y < cy) {
            *elementHit = new (std::nothrow) HtmlElementObj(u"BODY", this, true);
            return *elementHit ? S_OK : E_OUTOFMEMORY;
        }
        return S_OK;
    }
    HRESULT WINAPI get_parentWindow(void **p) override
    {
        return tt_mshtml::tt_mshtml_create_window(&host_bridge_, IID_IHTMLWindow2_m, p);
    }
    HRESULT WINAPI get_styleSheets(void **p) override  { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI put_onbeforeupdate(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onbeforeupdate(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI put_onerrorupdate(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onerrorupdate(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
    HRESULT WINAPI toString(BSTR *s) override { return alloc_bstr_out(u"[object]", s); }
    HRESULT WINAPI createStyleSheet(BSTR, LONG, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
};

inline HtmlElementObj::HtmlElementObj(const std::u16string &tag, HtmlDocumentObj *doc, bool is_body)
    : doc_(doc), is_body_(is_body), tag_(tag)
{
    if (doc_) doc_->AddRef();
}
inline HtmlElementObj::~HtmlElementObj()
{
    if (doc_) doc_->Release();
    pthread_mutex_destroy(&mu_);
}
inline void HtmlElementObj::sync_from_doc(std::u16string &out)
{
    if (doc_) doc_->get_body_html(out);
}
inline void HtmlElementObj::sync_to_doc(const std::u16string &val)
{
    if (doc_) doc_->set_body_html(val);
}
inline HRESULT WINAPI HtmlElementObj::get_document(IDispatch **p)
{
    if (!p || !tt_mem_writable(p, sizeof(IDispatch *))) return E_POINTER;
    *p = nullptr;
    if (!doc_) return S_OK;
    doc_->AddRef();
    *p = static_cast<IDispatch *>(doc_);
    return S_OK;
}

/* ================================================================== 2. HtmlPopupObj */

class HtmlPopupObj final : public IHTMLPopup_m {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    bool is_open_ = false;
    std::shared_ptr<HtmlDocumentObj> doc_;
    std::shared_ptr<tt::IUnknown> site_;

    struct SiteSub final : public IObjectWithSite_m {
        HtmlPopupObj *o_;
        explicit SiteSub(HtmlPopupObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI SetSite(tt::IUnknown *s) override
        {
            if (s && !probe_com_obj(s)) return E_INVALIDARG;
            auto next = make_com_ref(s, true);
            std::shared_ptr<tt::IUnknown> old;
            pthread_mutex_lock(&o_->mu_);
            old = std::move(o_->site_);
            o_->site_ = std::move(next);
            pthread_mutex_unlock(&o_->mu_);
            return S_OK;
        }
        HRESULT WINAPI GetSite(const GUID &riid, void **ppv) override
        {
            HRESULT err = E_NOINTERFACE;
            GUID giid{};
            if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
            pthread_mutex_lock(&o_->mu_);
            auto keep = o_->site_;
            pthread_mutex_unlock(&o_->mu_);
            return keep ? keep->QueryInterface(giid, ppv) : E_FAIL;
        }
    };
    SiteSub site_sub_;

public:
    HtmlPopupObj() : site_sub_(this) {}
    ~HtmlPopupObj()
    {
        doc_.reset();
        site_.reset();
        pthread_mutex_destroy(&mu_);
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_m || giid == IID_IHTMLPopup_m) {
            AddRef(); *ppv = static_cast<IHTMLPopup_m *>(this); return S_OK;
        }
        if (giid == IID_IObjectWithSite_m) {
            AddRef(); *ppv = static_cast<IObjectWithSite_m *>(&site_sub_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 0; return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **t) override
    {
        if (t && tt_mem_writable(t, sizeof(ITypeInfo *))) *t = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWNNAME; }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }
    HRESULT WINAPI show(LONG, LONG, LONG, LONG, VARIANT *) override
    {
        pthread_mutex_lock(&mu_); is_open_ = true; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI hide() override
    {
        pthread_mutex_lock(&mu_); is_open_ = false; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_document(IHTMLDocument_m **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(IHTMLDocument_m *))) return E_POINTER;
        *p = nullptr;
        pthread_mutex_lock(&mu_);
        auto keep = doc_;
        pthread_mutex_unlock(&mu_);
        if (!keep) {
            auto created = make_com_ref(new (std::nothrow) HtmlDocumentObj(CLSID_HTMLPopupDoc), false);
            if (!created) return E_OUTOFMEMORY;
            pthread_mutex_lock(&mu_);
            if (!doc_) doc_ = created;
            keep = doc_;
            pthread_mutex_unlock(&mu_);
        }
        keep->AddRef();
        *p = static_cast<IHTMLDocument_m *>(keep.get());
        return S_OK;
    }
    HRESULT WINAPI get_isOpen(VARIANT_BOOL *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
        pthread_mutex_lock(&mu_); bool open = is_open_; pthread_mutex_unlock(&mu_);
        *p = open ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
};

/* ================================================================== 3. PersistentZoneIdentifierObj */

static pthread_mutex_t g_zone_store_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<std::u16string, DWORD> g_zone_store;

static std::u16string normalize_zone_path(const std::u16string &p)
{
    std::u16string src = p;
    auto gfp = lookup_api<DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **)>("kernel32", "GetFullPathNameW");
    if (gfp && !p.empty()) {
        WCHAR buf[1024];
        DWORD n = gfp((const WCHAR *)p.c_str(), (DWORD)(sizeof(buf) / sizeof(buf[0])), buf, nullptr);
        if (n > 0 && n < sizeof(buf) / sizeof(buf[0])) {
            src.assign((const char16_t *)buf, n);
        } else if (n >= sizeof(buf) / sizeof(buf[0]) && n <= MAX_WEB_CHARS) {
            std::u16string dyn(n, 0);
            DWORD n2 = gfp((const WCHAR *)p.c_str(), n, (WCHAR *)dyn.data(), nullptr);
            if (n2 > 0 && n2 < n) src.assign(dyn.data(), n2);
        }
    }
    std::u16string out;
    out.reserve(src.size());
    for (char16_t c : src) {
        if (c == u'/') c = u'\\';
        else c = ascii_lower16(c);
        out.push_back(c);
    }
    return out;
}

class PersistentZoneIdentifierObj final : public IZoneIdentifier_m {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    DWORD zone_ = URLZONE_INVALID_m;
    bool removed_ = true;
    bool dirty_ = false;
    std::u16string load_file_;
    std::u16string save_file_;

    static bool is_known_zone(DWORD z)
    {
        return z <= URLZONE_UNTRUSTED_m;
    }

    struct PersistFileSub final : public IPersistFile_m {
        PersistentZoneIdentifierObj *o_;
        explicit PersistFileSub(PersistentZoneIdentifierObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetClassID(GUID *pClassID) override
        {
            if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_POINTER;
            *pClassID = CLSID_PersistentZoneIdentifier;
            return S_OK;
        }
        HRESULT WINAPI IsDirty() override
        {
            /* Win11 26100: PersistentZoneIdentifier::IsDirty always returns S_OK */
            return S_OK;
        }
        HRESULT WINAPI Load(const WCHAR *pszFileName, DWORD) override
        {
            std::u16string path;
            if (pszFileName) {
                if (!read_wstr(pszFileName, path) || path.empty()) return E_INVALIDARG;
            } else {
                pthread_mutex_lock(&o_->mu_); path = o_->load_file_; pthread_mutex_unlock(&o_->mu_);
                if (path.empty()) return E_INVALIDARG;
            }
            /* Verify file exists via CreateFileW (matching Windows/Wine) */
            auto cf = lookup_api<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>("kernel32", "CreateFileW");
            auto ch = lookup_api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
            auto gle = lookup_api<DWORD (WINAPI *)(void)>("kernel32", "GetLastError");
            if (cf && ch) {
                HANDLE h = cf((const WCHAR *)path.c_str(), 0x80000000u /* GENERIC_READ */, 7 /* SHARE_RWD */,
                              nullptr, 3 /* OPEN_EXISTING */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
                if (h == INVALID_HANDLE_VALUE) {
                    DWORD e = gle ? gle() : ERROR_FILE_NOT_FOUND;
                    return hr_from_win32(e ? e : ERROR_FILE_NOT_FOUND);
                }
                ch(h);
            }
            std::u16string key = normalize_zone_path(path);
            bool found = false;
            DWORD saved_zone = URLZONE_INVALID_m;
            pthread_mutex_lock(&g_zone_store_mu);
            auto it = g_zone_store.find(key);
            if (it != g_zone_store.end()) {
                found = true;
                saved_zone = it->second;
            }
            pthread_mutex_unlock(&g_zone_store_mu);

            pthread_mutex_lock(&o_->mu_);
            o_->load_file_ = path;
            if (found) {
                o_->zone_ = saved_zone;
                o_->removed_ = false;
            } else {
                o_->zone_ = URLZONE_INVALID_m;
                o_->removed_ = true;
            }
            o_->dirty_ = false;
            pthread_mutex_unlock(&o_->mu_);
            return S_OK;
        }
        HRESULT WINAPI Save(const WCHAR *pszFileName, BOOL fRemember) override
        {
            std::u16string path;
            if (pszFileName) {
                if (!read_wstr(pszFileName, path) || path.empty()) return E_INVALIDARG;
            } else {
                pthread_mutex_lock(&o_->mu_);
                path = !o_->save_file_.empty() ? o_->save_file_ : o_->load_file_;
                pthread_mutex_unlock(&o_->mu_);
                if (path.empty()) return E_INVALIDARG;
                fRemember = FALSE;
            }
            /* Reject saving an invalid (non-removed, unknown) zone before touching disk or store */
            pthread_mutex_lock(&o_->mu_);
            bool removed = o_->removed_;
            DWORD z = o_->zone_;
            pthread_mutex_unlock(&o_->mu_);
            if (!removed && !is_known_zone(z)) return E_INVALIDARG;

            auto cf = lookup_api<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>("kernel32", "CreateFileW");
            auto ch = lookup_api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
            auto gle = lookup_api<DWORD (WINAPI *)(void)>("kernel32", "GetLastError");
            if (cf && ch) {
                HANDLE h = cf((const WCHAR *)path.c_str(), 0xC0000000u /* READ|WRITE */, 7 /* SHARE_RWD */,
                              nullptr, 4 /* OPEN_ALWAYS */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
                if (h == INVALID_HANDLE_VALUE) {
                    DWORD e = gle ? gle() : ERROR_ACCESS_DENIED;
                    return hr_from_win32(e ? e : 5);
                }
                ch(h);
            }
            pthread_mutex_lock(&o_->mu_);
            removed = o_->removed_;
            z = o_->zone_;
            if (!removed && !is_known_zone(z)) {
                pthread_mutex_unlock(&o_->mu_);
                return E_INVALIDARG;
            }
            if (fRemember) o_->save_file_ = path;
            o_->dirty_ = false;
            pthread_mutex_unlock(&o_->mu_);

            std::u16string key = normalize_zone_path(path);
            pthread_mutex_lock(&g_zone_store_mu);
            if (removed) g_zone_store.erase(key);
            else g_zone_store[key] = z;
            pthread_mutex_unlock(&g_zone_store_mu);
            return S_OK;
        }
        HRESULT WINAPI SaveCompleted(const WCHAR *pszFileName) override
        {
            if (pszFileName) {
                std::u16string p;
                if (!read_wstr(pszFileName, p)) return E_INVALIDARG;
                pthread_mutex_lock(&o_->mu_); o_->save_file_ = std::move(p); pthread_mutex_unlock(&o_->mu_);
            }
            return S_OK;
        }
        HRESULT WINAPI GetCurFile(WCHAR **ppszFileName) override
        {
            if (!ppszFileName || !tt_mem_writable(ppszFileName, sizeof(WCHAR *))) return E_POINTER;
            *ppszFileName = nullptr;
            return E_NOTIMPL; /* Matches Windows/Wine: GetCurFile returns E_NOTIMPL */
        }
    };
    PersistFileSub persist_file_;

public:
    PersistentZoneIdentifierObj() : persist_file_(this) {}
    ~PersistentZoneIdentifierObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IZoneIdentifier_m) {
            AddRef(); *ppv = static_cast<IZoneIdentifier_m *>(this); return S_OK;
        }
        if (giid == IID_IPersist_m || giid == IID_IPersistFile_m) {
            AddRef(); *ppv = static_cast<IPersistFile_m *>(&persist_file_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) delete this;
        return (ULONG)r;
    }

    HRESULT WINAPI GetId(DWORD *pdwZone) override
    {
        if (!pdwZone || !tt_mem_writable(pdwZone, sizeof(DWORD))) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        bool rem = removed_;
        DWORD z = zone_;
        pthread_mutex_unlock(&mu_);
        if (rem) {
            *pdwZone = URLZONE_UNTRUSTED_m;
            return E_NOTFOUND; /* HRESULT_FROM_WIN32(ERROR_NOT_FOUND) */
        }
        if (!is_known_zone(z)) {
            *pdwZone = URLZONE_UNTRUSTED_m;
            return E_ACCESSDENIED_m;
        }
        *pdwZone = z;
        return S_OK;
    }
    HRESULT WINAPI SetId(DWORD dwZone) override
    {
        pthread_mutex_lock(&mu_);
        zone_ = dwZone;
        removed_ = false;
        dirty_ = true;
        pthread_mutex_unlock(&mu_);
        return is_known_zone(dwZone) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI Remove() override
    {
        pthread_mutex_lock(&mu_);
        zone_ = URLZONE_LOCAL_MACHINE_m;
        removed_ = true;
        dirty_ = true;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
};

/* ================================================================== 4. CUriObj (iertutil) */

class CUriObj final : public IUri_m {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::shared_ptr<IUri_m> inner_;
    std::shared_ptr<IUriBuilder_m> builder_;
    bool loaded_ = false;
    DWORD create_flags_ = Uri_CREATE_CANONICALIZE_m | Uri_CREATE_ALLOW_RELATIVE_m;

    static constexpr uint32_t CURI_MAGIC = 0x49525543u; /* 'CURI' */

    std::shared_ptr<IUri_m> acquire_inner()
    {
        pthread_mutex_lock(&mu_);
        auto u = inner_;
        pthread_mutex_unlock(&mu_);
        return u;
    }

    std::shared_ptr<IUriBuilder_m> acquire_builder()
    {
        pthread_mutex_lock(&mu_);
        auto b = builder_;
        auto u = inner_;
        pthread_mutex_unlock(&mu_);
        if (b) return b;

        auto create_b = lookup_api<HRESULT (WINAPI *)(IUri_m *, DWORD, ULONG_PTR, IUriBuilder_m **)>("urlmon", "CreateIUriBuilder");
        IUriBuilder_m *nb = nullptr;
        if (create_b) create_b(u.get(), 0, 0, &nb);
        if (!nb) return {};
        auto created = make_com_ref(nb, false);

        pthread_mutex_lock(&mu_);
        if (!builder_) builder_ = created;
        b = builder_;
        pthread_mutex_unlock(&mu_);
        return b;
    }

    struct PersistStreamSub final : public IPersistStream_m {
        CUriObj *o_;
        explicit PersistStreamSub(CUriObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetClassID(GUID *pClassID) override
        {
            if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_POINTER;
            *pClassID = CLSID_CUri;
            return S_OK;
        }
        HRESULT WINAPI IsDirty() override { return S_FALSE; }
        HRESULT WINAPI Load(IStream_m *pStm) override
        {
            if (!probe_com_obj(pStm, 4)) return E_INVALIDARG;
            auto read_exact = [&](void *dst, ULONG n, HRESULT &hr_out) -> bool {
                ULONG got = 0;
                { tt::AppCall app; hr_out = pStm->Read(dst, n, &got); }
                return !err_hr(hr_out) && got == n;
            };
            uint32_t first = 0;
            HRESULT hr = S_OK;
            if (!read_exact(&first, sizeof first, hr)) return err_hr(hr) ? hr : E_FAIL;

            std::u16string s;
            DWORD flags = Uri_CREATE_CANONICALIZE_m | Uri_CREATE_ALLOW_RELATIVE_m;
            if (first == CURI_MAGIC) {
                uint32_t chars = 0;
                if (!read_exact(&chars, sizeof chars, hr) || chars > MAX_WEB_CHARS) return E_FAIL;
                s.resize(chars);
                if (chars > 0) {
                    size_t bytes = 0;
                    if (!tt::checked_mul((size_t)chars, sizeof(WCHAR), &bytes)) return E_FAIL;
                    if (!read_exact(s.data(), (ULONG)bytes, hr)) return E_FAIL;
                }
            } else {
                DWORD rest[6] = {};
                if (!read_exact(rest, sizeof rest, hr)) return err_hr(hr) ? hr : E_FAIL;
                flags = rest[2];
                DWORD prop_count = 0;
                if (!read_exact(&prop_count, sizeof prop_count, hr) || prop_count > 32) return E_FAIL;
                bool have_raw = false;
                for (DWORD i = 0; i < prop_count; i++) {
                    DWORD ph[2] = {};
                    if (!read_exact(ph, sizeof ph, hr)) return E_FAIL;
                    DWORD prop_id = ph[0], prop_bytes = ph[1];
                    if (prop_bytes > 4u * 1024u * 1024u) return E_FAIL;
                    if (prop_id == 11 /* Uri_PROPERTY_RAW_URI */ && prop_bytes >= sizeof(WCHAR) && (prop_bytes % sizeof(WCHAR)) == 0) {
                        s.resize(prop_bytes / sizeof(WCHAR));
                        if (!read_exact(s.data(), prop_bytes, hr)) return E_FAIL;
                        while (!s.empty() && s.back() == 0) s.pop_back();
                        have_raw = true;
                    } else {
                        BYTE skip[256];
                        DWORD rem = prop_bytes;
                        while (rem > 0) {
                            DWORD chunk = rem < sizeof skip ? rem : (DWORD)sizeof skip;
                            if (!read_exact(skip, chunk, hr)) return E_FAIL;
                            rem -= chunk;
                        }
                    }
                }
                if (prop_count == 0) {
                    std::shared_ptr<IUri_m> old;
                    std::shared_ptr<IUriBuilder_m> old_builder;
                    pthread_mutex_lock(&o_->mu_);
                    old = std::move(o_->inner_);
                    old_builder = std::move(o_->builder_);
                    o_->create_flags_ = flags;
                    o_->loaded_ = true;
                    pthread_mutex_unlock(&o_->mu_);
                    return S_OK;
                }
                if (!have_raw) return E_FAIL;
            }

            auto create_u = lookup_api<HRESULT (WINAPI *)(const WCHAR *, DWORD, ULONG_PTR, IUri_m **)>("urlmon", "CreateUri");
            if (!create_u) return E_FAIL;
            IUri_m *nu = nullptr;
            hr = create_u((const WCHAR *)s.c_str(), flags, 0, &nu);
            if (err_hr(hr) || !nu) return err_hr(hr) ? hr : E_FAIL;
            auto next = make_com_ref(nu, false);
            std::shared_ptr<IUri_m> old;
            std::shared_ptr<IUriBuilder_m> old_builder;
            pthread_mutex_lock(&o_->mu_);
            old = std::move(o_->inner_);
            old_builder = std::move(o_->builder_);
            o_->inner_ = std::move(next);
            o_->create_flags_ = flags;
            o_->loaded_ = true;
            pthread_mutex_unlock(&o_->mu_);
            return S_OK;
        }
        HRESULT WINAPI Save(IStream_m *pStm, BOOL fClearDirty) override
        {
            if (!probe_com_obj(pStm, 5)) return E_INVALIDARG;
            auto u = o_->acquire_inner();
            if (u) {
                IPersistStream_m *ps = nullptr;
                if (ok_hr(u->QueryInterface(IID_IPersistStream_m, (void **)&ps)) && ps) {
                    HRESULT hr = ps->Save(pStm, fClearDirty);
                    ps->Release();
                    return hr;
                }
            }
            /* Uninitialized CUri: 7-DWORD header + 0 property count (size 34 = 8*4 + 2). */
            DWORD hdr[8] = { 34, 0, 0, 0, 0, 0, 0, 0 };
            ULONG written = 0;
            tt::AppCall app;
            return pStm->Write(hdr, sizeof hdr, &written);
        }
        HRESULT WINAPI GetSizeMax(ULONGLONG *pcbSize) override
        {
            if (!pcbSize || !tt_mem_writable(pcbSize, sizeof(ULONGLONG))) return E_POINTER;
            auto u = o_->acquire_inner();
            if (u) {
                IPersistStream_m *ps = nullptr;
                if (ok_hr(u->QueryInterface(IID_IPersistStream_m, (void **)&ps)) && ps) {
                    HRESULT hr = ps->GetSizeMax(pcbSize);
                    ps->Release();
                    return hr;
                }
            }
            *pcbSize = 34ULL;
            return S_OK;
        }
    };

    struct MarshalSub final : public IMarshal_m {
        CUriObj *o_;
        static bool valid_ctx(DWORD dwDestContext, DWORD mshlflags)
        {
            return (dwDestContext == 0 /* MSHCTX_LOCAL */ || dwDestContext == 3 /* MSHCTX_INPROC */) &&
                   mshlflags == 0 /* MSHLFLAGS_NORMAL */;
        }
        explicit MarshalSub(CUriObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetUnmarshalClass(const GUID &, void *, DWORD dwDestContext, void *, DWORD mshlflags, GUID *pCid) override
        {
            if (!pCid || !tt_mem_writable(pCid, sizeof(GUID))) return E_POINTER;
            if (!valid_ctx(dwDestContext, mshlflags)) return E_INVALIDARG;
            *pCid = CLSID_CUri;
            return S_OK;
        }
        HRESULT WINAPI GetMarshalSizeMax(const GUID &riid, void *pv, DWORD dwDestContext, void *pvDestContext, DWORD mshlflags, DWORD *pSize) override
        {
            if (!pSize || !tt_mem_writable(pSize, sizeof(DWORD))) return E_POINTER;
            if (!valid_ctx(dwDestContext, mshlflags)) return E_INVALIDARG;
            auto u = o_->acquire_inner();
            if (u) {
                IMarshal_m *m = nullptr;
                if (ok_hr(u->QueryInterface(IID_IMarshal_m, (void **)&m)) && m) {
                    HRESULT hr = m->GetMarshalSizeMax(riid, pv, dwDestContext, pvDestContext, mshlflags, pSize);
                    m->Release();
                    return hr;
                }
            }
            ULONGLONG psize = 0;
            HRESULT hr = o_->persist_.GetSizeMax(&psize);
            if (err_hr(hr)) return hr;
            if (psize > 0x7fffffffu - 2 * sizeof(DWORD)) return E_OUTOFMEMORY;
            *pSize = (DWORD)(psize + 2 * sizeof(DWORD));
            return S_OK;
        }
        HRESULT WINAPI MarshalInterface(IStream_m *pStm, const GUID &riid, void *pv, DWORD dwDestContext, void *pvDestContext, DWORD mshlflags) override
        {
            if (!probe_com_obj(pStm, 5)) return E_INVALIDARG;
            if (!valid_ctx(dwDestContext, mshlflags)) return E_INVALIDARG;
            auto u = o_->acquire_inner();
            if (u) {
                IMarshal_m *m = nullptr;
                if (ok_hr(u->QueryInterface(IID_IMarshal_m, (void **)&m)) && m) {
                    HRESULT hr = m->MarshalInterface(pStm, riid, pv, dwDestContext, pvDestContext, mshlflags);
                    m->Release();
                    return hr;
                }
            }
            ULONGLONG psize = 0;
            HRESULT hr = o_->persist_.GetSizeMax(&psize);
            if (err_hr(hr)) return hr;
            if (psize > 0x7fffffffu - 2 * sizeof(DWORD)) return E_OUTOFMEMORY;
            DWORD mhdr[2] = { (DWORD)(psize + 2 * sizeof(DWORD)), dwDestContext };
            ULONG written = 0;
            { tt::AppCall app; hr = pStm->Write(mhdr, sizeof mhdr, &written); }
            if (err_hr(hr)) return hr;
            return o_->persist_.Save(pStm, FALSE);
        }
        HRESULT WINAPI UnmarshalInterface(IStream_m *pStm, const GUID &riid, void **ppv) override
        {
            if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
            *ppv = nullptr;
            if (!probe_com_obj(pStm, 4)) return E_INVALIDARG;
            DWORD mhdr[2] = {};
            ULONG got = 0;
            HRESULT hr;
            { tt::AppCall app; hr = pStm->Read(mhdr, sizeof mhdr, &got); }
            if (err_hr(hr) || got != sizeof mhdr) return err_hr(hr) ? hr : E_FAIL;
            hr = o_->persist_.Load(pStm);
            if (err_hr(hr)) return hr;
            return o_->QueryInterface(riid, ppv);
        }
        HRESULT WINAPI ReleaseMarshalData(IStream_m *pStm) override
        {
            if (!pStm) return E_POINTER;
            return S_OK;
        }
        HRESULT WINAPI DisconnectObject(DWORD) override { return S_OK; }
    };

    struct UriBuilderSub final : public IUriBuilder_m {
        CUriObj *o_;
        explicit UriBuilderSub(CUriObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI CreateUriSimple(DWORD a, ULONG_PTR r, IUri_m **out) override { auto b = o_->acquire_builder(); return b ? b->CreateUriSimple(a, r, out) : E_FAIL; }
        HRESULT WINAPI CreateUri(DWORD f, DWORD a, ULONG_PTR r, IUri_m **out) override { auto b = o_->acquire_builder(); return b ? b->CreateUri(f, a, r, out) : E_FAIL; }
        HRESULT WINAPI CreateUriWithFlags(DWORD f, DWORD bf, DWORD a, ULONG_PTR r, IUri_m **out) override { auto b = o_->acquire_builder(); return b ? b->CreateUriWithFlags(f, bf, a, r, out) : E_FAIL; }
        HRESULT WINAPI GetIUri(IUri_m **out) override { auto b = o_->acquire_builder(); return b ? b->GetIUri(out) : E_FAIL; }
        HRESULT WINAPI SetIUri(IUri_m *p) override
        {
            if (p && !probe_com_obj(p)) return E_INVALIDARG;
            auto b = o_->acquire_builder();
            if (!b) return E_FAIL;
            if (p == static_cast<IUri_m *>(o_)) {
                auto in = o_->acquire_inner();
                return b->SetIUri(in.get());
            }
            return b->SetIUri(p);
        }
        HRESULT WINAPI GetFragment(DWORD *n, const WCHAR **p) override { auto b = o_->acquire_builder(); return b ? b->GetFragment(n, p) : E_FAIL; }
        HRESULT WINAPI GetHost(DWORD *n, const WCHAR **p) override { auto b = o_->acquire_builder(); return b ? b->GetHost(n, p) : E_FAIL; }
        HRESULT WINAPI GetPassword(DWORD *n, const WCHAR **p) override { auto b = o_->acquire_builder(); return b ? b->GetPassword(n, p) : E_FAIL; }
        HRESULT WINAPI GetPath(DWORD *n, const WCHAR **p) override { auto b = o_->acquire_builder(); return b ? b->GetPath(n, p) : E_FAIL; }
        HRESULT WINAPI GetPort(BOOL *h, DWORD *p) override { auto b = o_->acquire_builder(); return b ? b->GetPort(h, p) : E_FAIL; }
        HRESULT WINAPI GetQuery(DWORD *n, const WCHAR **p) override { auto b = o_->acquire_builder(); return b ? b->GetQuery(n, p) : E_FAIL; }
        HRESULT WINAPI GetSchemeName(DWORD *n, const WCHAR **p) override { auto b = o_->acquire_builder(); return b ? b->GetSchemeName(n, p) : E_FAIL; }
        HRESULT WINAPI GetUserName(DWORD *n, const WCHAR **p) override { auto b = o_->acquire_builder(); return b ? b->GetUserName(n, p) : E_FAIL; }
        HRESULT WINAPI SetFragment(const WCHAR *v) override { auto b = o_->acquire_builder(); return b ? b->SetFragment(v) : E_FAIL; }
        HRESULT WINAPI SetHost(const WCHAR *v) override { auto b = o_->acquire_builder(); return b ? b->SetHost(v) : E_FAIL; }
        HRESULT WINAPI SetPassword(const WCHAR *v) override { auto b = o_->acquire_builder(); return b ? b->SetPassword(v) : E_FAIL; }
        HRESULT WINAPI SetPath(const WCHAR *v) override { auto b = o_->acquire_builder(); return b ? b->SetPath(v) : E_FAIL; }
        HRESULT WINAPI SetPort(BOOL h, DWORD v) override { auto b = o_->acquire_builder(); return b ? b->SetPort(h, v) : E_FAIL; }
        HRESULT WINAPI SetQuery(const WCHAR *v) override { auto b = o_->acquire_builder(); return b ? b->SetQuery(v) : E_FAIL; }
        HRESULT WINAPI SetSchemeName(const WCHAR *v) override { auto b = o_->acquire_builder(); return b ? b->SetSchemeName(v) : E_FAIL; }
        HRESULT WINAPI SetUserName(const WCHAR *v) override { auto b = o_->acquire_builder(); return b ? b->SetUserName(v) : E_FAIL; }
        HRESULT WINAPI RemoveProperties(DWORD m) override { auto b = o_->acquire_builder(); return b ? b->RemoveProperties(m) : E_FAIL; }
        HRESULT WINAPI HasBeenModified(BOOL *m) override { auto b = o_->acquire_builder(); return b ? b->HasBeenModified(m) : E_FAIL; }
    };

    PersistStreamSub persist_;
    UriBuilderSub    builder_sub_;
    MarshalSub       marshal_sub_;

public:
    CUriObj() : persist_(this), builder_sub_(this), marshal_sub_(this) {}
    ~CUriObj()
    {
        builder_.reset();
        inner_.reset();
        pthread_mutex_destroy(&mu_);
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IUri_m) {
            AddRef(); *ppv = static_cast<IUri_m *>(this); return S_OK;
        }
        if (giid == IID_IPersist_m || giid == IID_IPersistStream_m) {
            AddRef(); *ppv = static_cast<IPersistStream_m *>(&persist_); return S_OK;
        }
        if (giid == IID_IUriBuilder_m) {
            AddRef(); *ppv = static_cast<IUriBuilder_m *>(&builder_sub_); return S_OK;
        }
        if (giid == IID_IMarshal_m) {
            AddRef(); *ppv = static_cast<IMarshal_m *>(&marshal_sub_); return S_OK;
        }
        return tt_p2_web_uri_qi(this, nullptr, giid, ppv);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) delete this;
        return (ULONG)r;
    }

#define CURI_FWD(ret_stmt) do { auto u = acquire_inner(); if (!u) return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */; return (ret_stmt); } while (0)
    HRESULT WINAPI GetPropertyBSTR(DWORD p, BSTR *out, DWORD f) override     { CURI_FWD(u->GetPropertyBSTR(p, out, f)); }
    HRESULT WINAPI GetPropertyLength(DWORD p, DWORD *out, DWORD f) override  { CURI_FWD(u->GetPropertyLength(p, out, f)); }
    HRESULT WINAPI GetPropertyDWORD(DWORD p, DWORD *out, DWORD f) override   { CURI_FWD(u->GetPropertyDWORD(p, out, f)); }
    HRESULT WINAPI HasProperty(DWORD p, BOOL *out) override                  { CURI_FWD(u->HasProperty(p, out)); }
    HRESULT WINAPI GetAbsoluteUri(BSTR *out) override                        { CURI_FWD(u->GetAbsoluteUri(out)); }
    HRESULT WINAPI GetAuthority(BSTR *out) override                          { CURI_FWD(u->GetAuthority(out)); }
    HRESULT WINAPI GetDisplayUri(BSTR *out) override                         { CURI_FWD(u->GetDisplayUri(out)); }
    HRESULT WINAPI GetDomain(BSTR *out) override                             { CURI_FWD(u->GetDomain(out)); }
    HRESULT WINAPI GetExtension(BSTR *out) override                          { CURI_FWD(u->GetExtension(out)); }
    HRESULT WINAPI GetFragment(BSTR *out) override                           { CURI_FWD(u->GetFragment(out)); }
    HRESULT WINAPI GetHost(BSTR *out) override                               { CURI_FWD(u->GetHost(out)); }
    HRESULT WINAPI GetPassword(BSTR *out) override                           { CURI_FWD(u->GetPassword(out)); }
    HRESULT WINAPI GetPath(BSTR *out) override                               { CURI_FWD(u->GetPath(out)); }
    HRESULT WINAPI GetPathAndQuery(BSTR *out) override                       { CURI_FWD(u->GetPathAndQuery(out)); }
    HRESULT WINAPI GetQuery(BSTR *out) override                              { CURI_FWD(u->GetQuery(out)); }
    HRESULT WINAPI GetRawUri(BSTR *out) override                             { CURI_FWD(u->GetRawUri(out)); }
    HRESULT WINAPI GetSchemeName(BSTR *out) override                         { CURI_FWD(u->GetSchemeName(out)); }
    HRESULT WINAPI GetUserInfo(BSTR *out) override                           { CURI_FWD(u->GetUserInfo(out)); }
    HRESULT WINAPI GetUserName(BSTR *out) override                           { CURI_FWD(u->GetUserName(out)); }
    HRESULT WINAPI GetHostType(DWORD *out) override                          { CURI_FWD(u->GetHostType(out)); }
    HRESULT WINAPI GetPort(DWORD *out) override                              { CURI_FWD(u->GetPort(out)); }
    HRESULT WINAPI GetScheme(DWORD *out) override                            { CURI_FWD(u->GetScheme(out)); }
    HRESULT WINAPI GetZone(DWORD *out) override                              { CURI_FWD(u->GetZone(out)); }
    HRESULT WINAPI GetProperties(DWORD *out) override                        { CURI_FWD(u->GetProperties(out)); }
    HRESULT WINAPI IsEqual(IUri_m *other, BOOL *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(BOOL))) return E_POINTER;
        if (other && !probe_com_obj(other)) return E_INVALIDARG;
        auto u = acquire_inner();
        if (!u) return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
        return u->IsEqual(other, out);
    }
#undef CURI_FWD
};

/* ================================================================== 5. ProtocolObj (urlmon + mshtml protocols) */

enum class ProtoKind : uint32_t {
    Http, Https, Ftp, Gopher, Mk, File, Cdl, DeCompFilter,
    About, Js, Mailto, Res, Sysimage
};

static const char16_t *proto_scheme_name(ProtoKind k)
{
    switch (k) {
    case ProtoKind::Http:         return u"http";
    case ProtoKind::Https:        return u"https";
    case ProtoKind::Ftp:          return u"ftp";
    case ProtoKind::Gopher:       return u"gopher";
    case ProtoKind::Mk:           return u"mk";
    case ProtoKind::File:         return u"file";
    case ProtoKind::Cdl:          return u"cdl";
    case ProtoKind::DeCompFilter: return u"";
    case ProtoKind::About:        return u"about";
    case ProtoKind::Js:           return u"javascript";
    case ProtoKind::Mailto:       return u"mailto";
    case ProtoKind::Res:          return u"res";
    case ProtoKind::Sysimage:     return u"sysimage";
    }
    return u"";
}

static pthread_mutex_t g_http_proto_mu = PTHREAD_MUTEX_INITIALIZER;
static bool g_http_ua_fetched = false;
static std::u16string g_http_ua;
static std::unordered_set<std::string> g_http_seen_hosts;

static HRESULT mshtml_proto_parse_url(ProtoKind kind, const WCHAR *pwzUrl, DWORD ParseAction,
                                      WCHAR *pwzResult, DWORD cchResult, DWORD *pcchResult, DWORD dwReserved)
{
    if (dwReserved != 0) return E_INVALIDARG;
    if (ParseAction != 3 /* PARSE_SECURITY_URL */ && ParseAction != 15 /* PARSE_DOMAIN */)
        return INET_E_DEFAULT_ACTION_m;
    if (!pwzUrl) return E_INVALIDARG;
    std::u16string url;
    if (!read_wstr(pwzUrl, url)) return E_INVALIDARG;
    if (pcchResult && !tt_mem_writable(pcchResult, sizeof(DWORD))) return E_POINTER;

    if (ParseAction == 15 /* PARSE_DOMAIN */) {
        if (pcchResult) *pcchResult = (DWORD)(url.size() + 1);
        return E_FAIL;
    }

    /* PARSE_SECURITY_URL (3) */
    std::u16string out;
    if (kind == ProtoKind::Res) {
        if (!starts_with_ci(url, u"res://")) return (HRESULT)0x800401E4u /* MK_E_SYNTAX */;
        std::u16string rest = url.substr(6);
        size_t sl = rest.find(u'/');
        std::u16string mod = (sl == std::u16string::npos) ? rest : rest.substr(0, sl);
        if (mod.empty()) return (HRESULT)0x800401E4u /* MK_E_SYNTAX */;
        auto spw = lookup_api<DWORD (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, WCHAR *, WCHAR **)>("kernel32", "SearchPathW");
        if (!spw) return (HRESULT)0x800401E4u /* MK_E_SYNTAX */;
        WCHAR full_buf[MAX_PATH] = {};
        DWORD flen = spw(nullptr, (const WCHAR *)mod.c_str(), nullptr, MAX_PATH, full_buf, nullptr);
        if (flen == 0 || flen >= MAX_PATH) return (HRESULT)0x800401E4u /* MK_E_SYNTAX */;
        out = u"file://";
        out.append((const char16_t *)full_buf, flen);
    } else {
        out = url;
    }
    DWORD need = (DWORD)(out.size() + 1);
    if (pcchResult) *pcchResult = need;
    if (cchResult < need) return S_FALSE;
    if (!pwzResult || !tt_mem_writable(pwzResult, (size_t)need * sizeof(WCHAR))) return E_POINTER;
    memcpy(pwzResult, out.c_str(), (size_t)need * sizeof(WCHAR));
    return S_OK;
}

static HRESULT mshtml_proto_combine_url()
{
    return INET_E_DEFAULT_ACTION_m; /* INET_E_USE_DEFAULT_PROTOCOLHANDLER */
}

static HRESULT mshtml_proto_compare_url()
{
    return E_NOTIMPL;
}

static HRESULT mshtml_proto_query_info(ProtoKind kind, DWORD QueryOption,
                                       void *pBuffer, DWORD cbBuffer, DWORD *pcbBuf, DWORD dwReserved)
{
    if (dwReserved != 0) return E_INVALIDARG;
    if (pcbBuf && !tt_mem_writable(pcbBuf, sizeof(DWORD))) return E_POINTER;
    auto write_dw = [&](DWORD v) -> HRESULT {
        if (!pBuffer || cbBuffer < sizeof(DWORD)) return E_FAIL;
        if (!tt_mem_writable(pBuffer, sizeof(DWORD))) return E_POINTER;
        memcpy(pBuffer, &v, sizeof(DWORD));
        if (pcbBuf) *pcbBuf = sizeof(DWORD);
        return S_OK;
    };

    if (kind == ProtoKind::About) {
        switch (QueryOption) {
        case 7:  /* QUERY_CAN_NAVIGATE */          return INET_E_DEFAULT_ACTION_m;
        case 8:  /* QUERY_USES_NETWORK */          return write_dw(0u);
        case 9:  /* QUERY_IS_CACHED */             return write_dw(0u);
        case 10: /* QUERY_IS_INSTALLEDENTRY */     return write_dw(0u);
        case 11: /* QUERY_IS_CACHED_OR_MAPPED */   return write_dw(0u);
        case 13: /* QUERY_IS_SECURE */             return write_dw(0u);
        case 14: /* QUERY_IS_SAFE */               return write_dw(1u);
        case 15: /* QUERY_USES_HISTORYFOLDER */    return write_dw(0u);
        case 16: /* QUERY_IS_CACHED_AND_USABLE_OFFLINE */ return write_dw(0u);
        default: return E_FAIL;
        }
    }
    if (kind == ProtoKind::Res) {
        switch (QueryOption) {
        case 8:  /* QUERY_USES_NETWORK */ return write_dw(0u);
        case 13: /* QUERY_IS_SECURE */    return write_dw(0u);
        case 14: /* QUERY_IS_SAFE */      return write_dw(1u);
        default: return INET_E_DEFAULT_ACTION_m;
        }
    }
    /* ProtoKind::Js */
    switch (QueryOption) {
    case 8:  /* QUERY_USES_NETWORK */ return write_dw(0u);
    case 13: /* QUERY_IS_SECURE */    return write_dw(0u);
    default: return INET_E_DEFAULT_ACTION_m;
    }
}

class ProtocolObj final : public tt::AggCom<ProtocolObj, IInternetProtocolEx_m> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv_ = PTHREAD_COND_INITIALIZER;
    ProtoKind kind_;
    LONG priority_ = 0;
    std::vector<uint8_t> data_;
    size_t pos_ = 0;
    bool locked_ = false;
    bool terminated_ = false;
    bool aborted_ = false;
    bool file_started_ = false;
    std::u16string last_url_;
    std::shared_ptr<IInternetProtocolSink_m> filter_sink_;

    /* Async HTTP/HTTPS protocol state */
    struct HttpHandles {
        LONG refs_ = 1;
        pthread_mutex_t hmu_ = PTHREAD_MUTEX_INITIALIZER;
        HANDLE hInet = nullptr;
        HANDLE hConn = nullptr;
        HANDLE hReq = nullptr;
        HttpHandles(HANDLE i, HANDLE c, HANDLE r) : hInet(i), hConn(c), hReq(r) {}
        ~HttpHandles() { close_now(); pthread_mutex_destroy(&hmu_); }
        void grab() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
        void drop()
        {
            if (__atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL) == 0) delete this;
        }
        HANDLE req()
        {
            pthread_mutex_lock(&hmu_);
            HANDLE r = hReq;
            pthread_mutex_unlock(&hmu_);
            return r;
        }
        void close_now()
        {
            HANDLE i = nullptr, c = nullptr, r = nullptr;
            pthread_mutex_lock(&hmu_);
            r = hReq; hReq = nullptr;
            c = hConn; hConn = nullptr;
            i = hInet; hInet = nullptr;
            pthread_mutex_unlock(&hmu_);
            if (auto iclose = lookup_api<BOOL (WINAPI *)(HANDLE)>("wininet", "InternetCloseHandle")) {
                if (r) iclose(r);
                if (c) iclose(c);
                if (i) iclose(i);
            }
        }
    };
    enum : DWORD {
        HSTATE_SEND_STREAM = 1,
        HSTATE_HEADERS     = 2,
        HSTATE_MORE_DATA   = 3,
        HSTATE_ERROR       = 4,
    };
    HttpHandles *http_handles_ = nullptr;
    HANDLE worker_thread_ = nullptr;
    DWORD worker_tid_ = 0;
    std::shared_ptr<IInternetProtocolSink_m> http_sink_;
    std::shared_ptr<IHttpNegotiate_m> http_neg_;
    std::shared_ptr<IStream_m> post_stream_;
    std::vector<uint8_t> post_body_;
    std::u16string http_addl_headers_;
    std::u16string http_redirect_url_;
    std::u16string http_cache_path_;
    std::u16string http_raw_headers_;
    std::u16string http_mime_;
    std::u16string http_ua_;
    DWORD http_bindf_ = 0;
    DWORD http_bindinfo_opts_ = 0;
    DWORD http_bind_verb_ = 0;
    DWORD http_status_ = 200;
    ULONG http_content_len_ = 0;
    bool http_has_accept_ranges_ = false;
    bool http_active_ = false;
    bool http_eof_ = false;
    bool http_result_reported_ = false;
    bool http_headers_delivered_ = false;
    bool http_post_stream_done_ = false;
    bool http_need_more_ = false;
    bool http_more_pending_ = false;
    bool http_error_ = false;
    bool http_is_empty_ = false;
    HRESULT http_err_hr_ = S_OK;
    DWORD http_err_win32_ = 0;

    struct InfoSub final : public IInternetProtocolInfo_m {
        ProtocolObj *o_;
        explicit InfoSub(ProtocolObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }

        HRESULT WINAPI ParseUrl(const WCHAR *pwzUrl, DWORD ParseAction, DWORD dwParseFlags,
                                WCHAR *pwzResult, DWORD cchResult, DWORD *pcchResult, DWORD dwReserved) override
        {
            if (o_->kind_ == ProtoKind::About || o_->kind_ == ProtoKind::Res || o_->kind_ == ProtoKind::Js)
                return mshtml_proto_parse_url(o_->kind_, pwzUrl, ParseAction, pwzResult, cchResult, pcchResult, dwReserved);

            if (dwReserved != 0) return E_INVALIDARG;
            if (!pwzUrl) return E_INVALIDARG;
            std::u16string url;
            if (!read_wstr(pwzUrl, url)) return E_INVALIDARG;

            const char16_t *scheme = proto_scheme_name(o_->kind_);
            if (o_->kind_ == ProtoKind::Mailto || o_->kind_ == ProtoKind::Sysimage) {
                std::u16string out;
                size_t colon = url.find(u':');
                std::u16string rest = (colon != std::u16string::npos) ? url.substr(colon + 1) : url;
                switch (ParseAction) {
                case 1: case 2: case 5:
                    out = std::u16string(scheme) + u":" + rest;
                    if (ParseAction == 5) {
                        size_t hash = out.find(u'#');
                        if (hash != std::u16string::npos) out.resize(hash);
                    }
                    return write_wstr_result(out, pwzResult, cchResult, pcchResult);
                case 3: case 17:
                    out = std::u16string(scheme) + u":" + rest;
                    return write_wstr_result(out, pwzResult, cchResult, pcchResult);
                case 13: return write_wstr_result(scheme, pwzResult, cchResult, pcchResult);
                case 12: case 14: case 15: return write_wstr_result(u"", pwzResult, cchResult, pcchResult);
                default: return INET_E_DEFAULT_ACTION_m;
                }
            }

            /* Standard urlmon schemes: delegate to urlmon!CoInternetParseUrl */
            auto parse_fn = lookup_api<HRESULT (WINAPI *)(const WCHAR *, DWORD, DWORD, WCHAR *, DWORD, DWORD *, DWORD)>("urlmon", "CoInternetParseUrl");
            if (parse_fn) {
                return parse_fn(pwzUrl, ParseAction, dwParseFlags, pwzResult, cchResult, pcchResult, 0);
            }
            return INET_E_DEFAULT_ACTION_m;
        }

        HRESULT WINAPI CombineUrl(const WCHAR *pwzBaseUrl, const WCHAR *pwzRelativeUrl, DWORD dwCombineFlags,
                                  WCHAR *pwzResult, DWORD cchResult, DWORD *pcchResult, DWORD dwReserved) override
        {
            if (o_->kind_ == ProtoKind::About || o_->kind_ == ProtoKind::Res || o_->kind_ == ProtoKind::Js)
                return mshtml_proto_combine_url();
            if (dwReserved != 0 || !pwzBaseUrl || !pwzRelativeUrl) return E_INVALIDARG;
            std::u16string base, rel;
            if (!read_wstr(pwzBaseUrl, base) || !read_wstr(pwzRelativeUrl, rel)) return E_INVALIDARG;

            if (o_->kind_ == ProtoKind::Mailto) {
                if (rel.find(u':') != std::u16string::npos)
                    return write_wstr_result(rel, pwzResult, cchResult, pcchResult);
                return write_wstr_result(rel.empty() ? base : rel, pwzResult, cchResult, pcchResult);
            }

            auto comb_fn = lookup_api<HRESULT (WINAPI *)(const WCHAR *, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD *, DWORD)>("urlmon", "CoInternetCombineUrl");
            if (comb_fn) {
                return comb_fn(pwzBaseUrl, pwzRelativeUrl, dwCombineFlags, pwzResult, cchResult, pcchResult, 0);
            }
            return INET_E_DEFAULT_ACTION_m;
        }

        HRESULT WINAPI CompareUrl(const WCHAR *pwzUrl1, const WCHAR *pwzUrl2, DWORD dwCompareFlags) override
        {
            if (o_->kind_ == ProtoKind::About || o_->kind_ == ProtoKind::Res || o_->kind_ == ProtoKind::Js)
                return mshtml_proto_compare_url();
            if (!pwzUrl1 || !pwzUrl2) return E_INVALIDARG;
            std::u16string u1, u2;
            if (!read_wstr(pwzUrl1, u1) || !read_wstr(pwzUrl2, u2)) return E_INVALIDARG;
            auto cmp_fn = lookup_api<HRESULT (WINAPI *)(const WCHAR *, const WCHAR *, DWORD)>("urlmon", "CoInternetCompareUrl");
            if (cmp_fn) return cmp_fn(pwzUrl1, pwzUrl2, dwCompareFlags);
            return (to_lower_ascii(u1) == to_lower_ascii(u2)) ? S_OK : S_FALSE;
        }

        HRESULT WINAPI QueryInfo(const WCHAR *pwzUrl, DWORD QueryOption, DWORD dwQueryFlags,
                                 void *pBuffer, DWORD cbBuffer, DWORD *pcbBuf, DWORD dwReserved) override
        {
            if (o_->kind_ == ProtoKind::About || o_->kind_ == ProtoKind::Res || o_->kind_ == ProtoKind::Js)
                return mshtml_proto_query_info(o_->kind_, QueryOption, pBuffer, cbBuffer, pcbBuf, dwReserved);
            if (dwReserved != 0) return E_INVALIDARG;
            if (pwzUrl) {
                std::u16string u;
                if (!read_wstr(pwzUrl, u)) return E_INVALIDARG;
            }
            if (pcbBuf && !tt_mem_writable(pcbBuf, sizeof(DWORD))) return E_POINTER;

            auto write_dw = [&](DWORD v) -> HRESULT {
                if (pcbBuf) *pcbBuf = sizeof(DWORD);
                if (!pBuffer || cbBuffer < sizeof(DWORD)) return E_INSUFFICIENT_BUF_m;
                if (!tt_mem_writable(pBuffer, sizeof(DWORD))) return E_POINTER;
                memcpy(pBuffer, &v, sizeof(DWORD));
                return S_OK;
            };

            const bool is_net = (o_->kind_ == ProtoKind::Http || o_->kind_ == ProtoKind::Https ||
                                 o_->kind_ == ProtoKind::Ftp  || o_->kind_ == ProtoKind::Gopher);
            const bool is_sec = (o_->kind_ == ProtoKind::Https);
            const bool is_safe = (o_->kind_ != ProtoKind::Js);
            const bool can_nav = (o_->kind_ != ProtoKind::Js && o_->kind_ != ProtoKind::Mailto);
            const bool uses_cache = (o_->kind_ == ProtoKind::Http || o_->kind_ == ProtoKind::Https || o_->kind_ == ProtoKind::Ftp);

            switch (QueryOption) {
            case 4: /* QUERY_CONTENT_TYPE */
                if (o_->kind_ == ProtoKind::About || o_->kind_ == ProtoKind::Res) {
                    static const char16_t kHtml[] = u"text/html";
                    DWORD need = (DWORD)((9 + 1) * sizeof(WCHAR));
                    if (pcbBuf) *pcbBuf = need;
                    if (!pBuffer || cbBuffer < need) return E_INSUFFICIENT_BUF_m;
                    if (!tt_mem_writable(pBuffer, need)) return E_POINTER;
                    memcpy(pBuffer, kHtml, need);
                    return S_OK;
                }
                break;
            case 7:  /* QUERY_CAN_NAVIGATE */          return write_dw(can_nav ? 1u : 0u);
            case 8:  /* QUERY_USES_NETWORK */          return write_dw(is_net ? 1u : 0u);
            case 9:  /* QUERY_IS_CACHED */             return write_dw(0u);
            case 10: /* QUERY_IS_INSTALLEDENTRY */     return write_dw(0u);
            case 11: /* QUERY_IS_CACHED_OR_MAPPED */   return write_dw(0u);
            case 12: /* QUERY_USES_CACHE */            return write_dw(uses_cache ? 1u : 0u);
            case 13: /* QUERY_IS_SECURE */             return write_dw(is_sec ? 1u : 0u);
            case 14: /* QUERY_IS_SAFE */               return write_dw(is_safe ? 1u : 0u);
            case 15: /* QUERY_USES_HISTORYFOLDER */    return write_dw((o_->kind_ == ProtoKind::Http || o_->kind_ == ProtoKind::Https) ? 1u : 0u);
            case 16: /* QUERY_IS_CACHED_AND_USABLE_OFFLINE */ return write_dw(0u);
            default: break;
            }
            auto q_fn = lookup_api<HRESULT (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD *, DWORD)>("urlmon", "CoInternetQueryInfo");
            if (q_fn && pwzUrl) return q_fn(pwzUrl, QueryOption, dwQueryFlags, pBuffer, cbBuffer, pcbBuf, 0);
            return INET_E_DEFAULT_ACTION_m;
        }
    };

    struct PrioritySub final : public IInternetPriority_m {
        ProtocolObj *o_;
        explicit PrioritySub(ProtocolObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI SetPriority(LONG nPriority) override
        {
            pthread_mutex_lock(&o_->mu_); o_->priority_ = nPriority; pthread_mutex_unlock(&o_->mu_);
            return S_OK;
        }
        HRESULT WINAPI GetPriority(LONG *pnPriority) override
        {
            if (!pnPriority || !tt_mem_writable(pnPriority, sizeof(LONG))) return E_POINTER;
            pthread_mutex_lock(&o_->mu_); LONG val = o_->priority_; pthread_mutex_unlock(&o_->mu_);
            *pnPriority = val;
            return S_OK;
        }
    };

    struct SinkSub final : public IInternetProtocolSink_m {
        ProtocolObj *o_;
        explicit SinkSub(ProtocolObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI Switch(PROTOCOLDATA_m *d) override
        {
            pthread_mutex_lock(&o_->mu_); auto s = o_->filter_sink_; pthread_mutex_unlock(&o_->mu_);
            return s ? s->Switch(d) : S_OK;
        }
        HRESULT WINAPI ReportProgress(ULONG code, const WCHAR *text) override
        {
            pthread_mutex_lock(&o_->mu_); auto s = o_->filter_sink_; pthread_mutex_unlock(&o_->mu_);
            return s ? s->ReportProgress(code, text) : S_OK;
        }
        HRESULT WINAPI ReportData(DWORD bscf, ULONG prog, ULONG maxp) override
        {
            pthread_mutex_lock(&o_->mu_); auto s = o_->filter_sink_; pthread_mutex_unlock(&o_->mu_);
            return s ? s->ReportData(bscf, prog, maxp) : S_OK;
        }
        HRESULT WINAPI ReportResult(HRESULT hr, DWORD err, const WCHAR *res) override
        {
            pthread_mutex_lock(&o_->mu_); auto s = o_->filter_sink_; pthread_mutex_unlock(&o_->mu_);
            return s ? s->ReportResult(hr, err, res) : S_OK;
        }
    };

    struct HttpInfoSub final : public IWinInetHttpInfo_m {
        ProtocolObj *o_;
        explicit HttpInfoSub(ProtocolObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }

        HRESULT WINAPI QueryOption(DWORD dwOption, void *pBuffer, DWORD *pcbBuf) override
        {
            if (!pcbBuf || !tt_mem_writable(pcbBuf, sizeof(DWORD))) return E_POINTER;
            HttpHandles *hh = nullptr;
            pthread_mutex_lock(&o_->mu_);
            if (o_->http_handles_) { hh = o_->http_handles_; hh->grab(); }
            pthread_mutex_unlock(&o_->mu_);
            if (!hh) return S_FALSE;
            HANDLE hrq = hh->req();
            auto fn = lookup_api<BOOL (WINAPI *)(HANDLE, DWORD, void *, DWORD *)>("wininet", "InternetQueryOptionA");
            BOOL ok = (hrq && fn) ? fn(hrq, dwOption, pBuffer, pcbBuf) : FALSE;
            hh->drop();
            return ok ? S_OK : S_FALSE;
        }
        HRESULT WINAPI QueryInfo(DWORD dwOption, void *pBuffer, DWORD *pcbBuf,
                                 DWORD *pdwFlags, DWORD *pdwReserved) override
        {
            (void)pdwReserved;
            if (!pcbBuf || !tt_mem_writable(pcbBuf, sizeof(DWORD))) return E_POINTER;
            HttpHandles *hh = nullptr;
            pthread_mutex_lock(&o_->mu_);
            if (o_->http_handles_) { hh = o_->http_handles_; hh->grab(); }
            pthread_mutex_unlock(&o_->mu_);
            if (!hh) return S_FALSE;
            HANDLE hrq = hh->req();
            auto fn = lookup_api<BOOL (WINAPI *)(HANDLE, DWORD, void *, DWORD *, DWORD *)>("wininet", "HttpQueryInfoA");
            DWORD idx = 0;
            DWORD *pidx = pdwFlags;
            if (pidx && !tt_mem_writable(pidx, sizeof(DWORD))) { hh->drop(); return E_POINTER; }
            if (!pidx) pidx = &idx;
            BOOL ok = (hrq && fn) ? fn(hrq, dwOption, pBuffer, pcbBuf, pidx) : FALSE;
            hh->drop();
            return ok ? S_OK : S_FALSE;
        }
    };

    InfoSub     info_;
    PrioritySub prio_;
    SinkSub     sink_;
    HttpInfoSub http_info_;

    static bool parse_http_url(const std::u16string &raw, bool *is_https,
                               std::u16string *host, WORD *port, std::u16string *path)
    {
        size_t pos = 0;
        if (starts_with_ci(raw, u"https://")) { *is_https = true; pos = 8; *port = 443; }
        else if (starts_with_ci(raw, u"http://")) { *is_https = false; pos = 7; *port = 80; }
        else return false;
        size_t hash = raw.find(u'#', pos);
        std::u16string u = (hash == std::u16string::npos) ? raw : raw.substr(0, hash);
        size_t slash = u.find(u'/', pos);
        size_t qmark = u.find(u'?', pos);
        size_t end_auth = std::min(slash, qmark);
        std::u16string auth = (end_auth == std::u16string::npos) ? u.substr(pos) : u.substr(pos, end_auth - pos);
        size_t at = auth.rfind(u'@');
        if (at != std::u16string::npos) auth = auth.substr(at + 1);
        if (!auth.empty() && auth[0] == u'[') {
            size_t rb = auth.find(u']');
            if (rb == std::u16string::npos) return false;
            *host = auth.substr(1, rb - 1);
            if (rb + 1 < auth.size()) {
                if (auth[rb + 1] != u':') return false;
                std::string ps = u16_to_utf8(auth.substr(rb + 2));
                unsigned long pv = strtoul(ps.c_str(), nullptr, 10);
                if (pv > 0 && pv <= 65535) *port = (WORD)pv;
            }
        } else {
            size_t colon = auth.rfind(u':');
            if (colon != std::u16string::npos) {
                *host = auth.substr(0, colon);
                std::string ps = u16_to_utf8(auth.substr(colon + 1));
                unsigned long pv = strtoul(ps.c_str(), nullptr, 10);
                if (pv > 0 && pv <= 65535) *port = (WORD)pv;
            } else {
                *host = auth;
            }
        }
        if (host->empty()) return false;
        if (end_auth == std::u16string::npos) *path = u"/";
        else if (u[end_auth] == u'?') *path = u"/" + u.substr(end_auth);
        else *path = u.substr(end_auth);
        return true;
    }

    static DWORD WINAPI http_worker_entry(void *param)
    {
        auto *self = static_cast<ProtocolObj *>(param);
        self->http_worker_main();
        self->Release();
        return 0;
    }

    void http_cleanup_cache_file()
    {
        std::u16string cp;
        pthread_mutex_lock(&mu_);
        cp = std::move(http_cache_path_);
        pthread_mutex_unlock(&mu_);
        if (!cp.empty()) {
            if (auto df = lookup_api<BOOL (WINAPI *)(const WCHAR *)>("kernel32", "DeleteFileW"))
                df((const WCHAR *)cp.c_str());
        }
    }

    void http_stop_worker()
    {
        HANDLE hTh = nullptr;
        DWORD wtid = 0;
        HttpHandles *old_h = nullptr;
        std::shared_ptr<IInternetProtocolSink_m> old_sink;
        std::shared_ptr<IHttpNegotiate_m> old_neg;
        std::shared_ptr<IStream_m> old_stm;
        pthread_mutex_lock(&mu_);
        aborted_ = true;
        http_active_ = false;
        http_result_reported_ = false;
        data_.clear();
        pos_ = 0;
        hTh = worker_thread_; worker_thread_ = nullptr;
        wtid = worker_tid_; worker_tid_ = 0;
        old_h = http_handles_; http_handles_ = nullptr;
        old_sink = std::move(http_sink_);
        old_neg = std::move(http_neg_);
        old_stm = std::move(post_stream_);
        pthread_cond_broadcast(&cv_);
        pthread_mutex_unlock(&mu_);
        if (old_h) { old_h->close_now(); old_h->drop(); }
        if (hTh) {
            auto gctid = lookup_api<DWORD (WINAPI *)(void)>("kernel32", "GetCurrentThreadId");
            auto wfso  = lookup_api<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject");
            auto ch    = lookup_api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
            if (wfso && (!gctid || gctid() != wtid)) wfso(hTh, 0xFFFFFFFFu /* INFINITE */);
            if (ch) ch(hTh);
        }
        old_sink.reset();
        old_neg.reset();
        old_stm.reset();
        http_cleanup_cache_file();
    }

    void http_worker_main()
    {
        auto iopen   = lookup_api<HANDLE (WINAPI *)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD)>("wininet", "InternetOpenW");
        auto iconn   = lookup_api<HANDLE (WINAPI *)(HANDLE, const WCHAR *, WORD, const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD_PTR)>("wininet", "InternetConnectW");
        auto hopen   = lookup_api<HANDLE (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD, DWORD_PTR)>("wininet", "HttpOpenRequestW");
        auto haddh   = lookup_api<BOOL (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD)>("wininet", "HttpAddRequestHeadersW");
        auto hsend   = lookup_api<BOOL (WINAPI *)(HANDLE, const WCHAR *, DWORD, void *, DWORD)>("wininet", "HttpSendRequestW");
        auto hqinfo  = lookup_api<BOOL (WINAPI *)(HANDLE, DWORD, void *, DWORD *, DWORD *)>("wininet", "HttpQueryInfoW");
        auto iread   = lookup_api<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *)>("wininet", "InternetReadFile");
        auto iclose  = lookup_api<BOOL (WINAPI *)(HANDLE)>("wininet", "InternetCloseHandle");
        auto gle     = lookup_api<DWORD (WINAPI *)(void)>("kernel32", "GetLastError");

        std::u16string url, ua, addl_hdrs;
        DWORD bindf = 0, bopts = 0, verb_id = 0;
        std::shared_ptr<IInternetProtocolSink_m> sink;
        bool has_post_stream = false;
        pthread_mutex_lock(&mu_);
        url = last_url_;
        ua = http_ua_;
        addl_hdrs = http_addl_headers_;
        bindf = http_bindf_;
        bopts = http_bindinfo_opts_;
        verb_id = http_bind_verb_;
        sink = http_sink_;
        has_post_stream = (post_stream_ != nullptr);
        pthread_mutex_unlock(&mu_);

        auto is_aborted = [&]() -> bool {
            pthread_mutex_lock(&mu_);
            bool a = aborted_;
            pthread_mutex_unlock(&mu_);
            return a;
        };

        auto emit_error = [&](HRESULT hr, DWORD w32, const std::u16string &redir) {
            pthread_mutex_lock(&mu_);
            http_error_ = true;
            http_err_hr_ = hr;
            http_err_win32_ = w32;
            http_redirect_url_ = redir;
            http_eof_ = true;
            bool ab = aborted_;
            bool rep = http_result_reported_;
            if (!ab && !rep && !(bindf & BINDF_FROMURLMON_m)) http_result_reported_ = true;
            pthread_cond_broadcast(&cv_);
            pthread_mutex_unlock(&mu_);
            if (ab || !sink) return;
            if (bindf & BINDF_FROMURLMON_m) {
                PROTOCOLDATA_m pd{};
                pd.dwState = HSTATE_ERROR;
                { tt::AppCall ac; sink->Switch(&pd); }
            } else if (!rep) {
                { tt::AppCall ac; sink->ReportResult(hr, w32, redir.empty() ? nullptr : (const WCHAR *)redir.c_str()); }
            }
        };

        if (!iopen || !iconn || !hopen || !hsend || !hqinfo || !iread || !iclose) {
            emit_error(INET_E_CANNOT_CONNECT_m, 12029, u"");
            return;
        }

        bool is_https = false;
        std::u16string host, path;
        WORD port = 80;
        if (!parse_http_url(url, &is_https, &host, &port, &path)) {
            emit_error(INET_E_INVALID_URL_m, 12005, u"");
            return;
        }

        /* First-time host progress notifications */
        bool first_host = false;
        {
            std::string hl = u16_to_utf8(host);
            for (char &ch : hl) if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 32);
            pthread_mutex_lock(&g_http_proto_mu);
            if (g_http_seen_hosts.find(hl) == g_http_seen_hosts.end()) {
                if (g_http_seen_hosts.size() < 4096) g_http_seen_hosts.insert(hl);
                first_host = true;
            }
            pthread_mutex_unlock(&g_http_proto_mu);
        }
        static const WCHAR kEmptyW[] = { 0 };
        if (sink && !is_aborted()) {
            if (first_host) {
                { tt::AppCall ac; sink->ReportProgress(BINDSTATUS_FINDINGRESOURCE_m, (const WCHAR *)host.c_str()); }
                { tt::AppCall ac; sink->ReportProgress(BINDSTATUS_CONNECTING_m, (const WCHAR *)host.c_str()); }
            }
            { tt::AppCall ac; sink->ReportProgress(BINDSTATUS_SENDINGREQUEST_m, kEmptyW); }
        }

        /* If POST with TYMED_ISTREAM, drive Stream::Read via Switch/Continue and wait for async completion */
        if (has_post_stream && !is_aborted()) {
            if (sink && (bindf & BINDF_FROMURLMON_m)) {
                PROTOCOLDATA_m pd{};
                pd.dwState = HSTATE_SEND_STREAM;
                { tt::AppCall ac; sink->Switch(&pd); }
                pthread_mutex_lock(&mu_);
                while (!http_post_stream_done_ && !aborted_) pthread_cond_wait(&cv_, &mu_);
                pthread_mutex_unlock(&mu_);
            } else {
                PROTOCOLDATA_m pd{};
                pd.dwState = HSTATE_SEND_STREAM;
                http_continue(&pd);
            }
        }
        if (is_aborted()) return;

        std::vector<uint8_t> body_to_send;
        pthread_mutex_lock(&mu_);
        body_to_send = post_body_;
        pthread_mutex_unlock(&mu_);

        std::u16string cur_url = url;
        std::u16string cur_verb = (verb_id == 1) ? u"POST" : (verb_id == 2 ? u"PUT" : u"GET");
        HttpHandles *active_hh = nullptr;

        for (int hops = 0; hops <= 10; hops++) {
            if (is_aborted()) { if (active_hh) active_hh->drop(); return; }
            if (!parse_http_url(cur_url, &is_https, &host, &port, &path)) {
                if (active_hh) active_hh->drop();
                emit_error(INET_E_INVALID_URL_m, 12005, u"");
                return;
            }
            if (ua.empty()) ua = u"Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0)";
            HANDLE hInet = iopen((const WCHAR *)ua.c_str(), 0, nullptr, nullptr, 0);
            if (!hInet) {
                if (active_hh) active_hh->drop();
                emit_error(INET_E_CANNOT_CONNECT_m, gle ? gle() : 12029, u"");
                return;
            }
            HANDLE hConn = iconn(hInet, (const WCHAR *)host.c_str(), port, nullptr, nullptr, 3 /* HTTP */, 0, 0);
            if (!hConn) {
                DWORD e = gle ? gle() : 12029;
                iclose(hInet);
                if (active_hh) active_hh->drop();
                emit_error(INET_E_CANNOT_CONNECT_m, e, u"");
                return;
            }
            DWORD rflags = 0x80000000u /* RELOAD */ | 0x00200000u /* NO_AUTO_REDIRECT */ | 0x04000000u /* NO_CACHE_WRITE */;
            if (is_https) rflags |= 0x00800000u /* SECURE */;
            HANDLE hReq = hopen(hConn, (const WCHAR *)cur_verb.c_str(), (const WCHAR *)path.c_str(),
                                nullptr, nullptr, nullptr, rflags, 0);
            if (!hReq) {
                DWORD e = gle ? gle() : 12029;
                iclose(hConn); iclose(hInet);
                if (active_hh) active_hh->drop();
                emit_error(INET_E_CANNOT_CONNECT_m, e, u"");
                return;
            }
            if (hops == 0 && !addl_hdrs.empty() && haddh)
                haddh(hReq, (const WCHAR *)addl_hdrs.c_str(), (DWORD)addl_hdrs.size(), 0x20000000u | 0x80000000u);

            HttpHandles *hh = new (std::nothrow) HttpHandles(hInet, hConn, hReq);
            if (!hh) {
                iclose(hReq); iclose(hConn); iclose(hInet);
                if (active_hh) active_hh->drop();
                emit_error(E_OUTOFMEMORY, 0, u"");
                return;
            }
            HttpHandles *prev = nullptr;
            bool ab = false;
            pthread_mutex_lock(&mu_);
            if (aborted_) {
                ab = true;
            } else {
                prev = http_handles_;
                hh->grab(); /* object ref */
                http_handles_ = hh;
            }
            pthread_mutex_unlock(&mu_);
            if (prev) { prev->close_now(); prev->drop(); }
            if (active_hh) { active_hh->drop(); active_hh = nullptr; }
            if (ab) { hh->close_now(); hh->drop(); return; }
            active_hh = hh;

            BOOL sent = hsend(hReq, nullptr, 0,
                              (hops == 0 && !body_to_send.empty()) ? body_to_send.data() : nullptr,
                              (hops == 0) ? (DWORD)body_to_send.size() : 0);
            if (!sent) {
                DWORD e = gle ? gle() : 12029;
                if (active_hh) { active_hh->drop(); active_hh = nullptr; }
                emit_error(INET_E_CANNOT_CONNECT_m, e, u"");
                return;
            }
            if (is_aborted()) { active_hh->drop(); return; }

            DWORD status = 200, ssz = sizeof(status), idx = 0;
            hqinfo(hReq, 19 /* STATUS_CODE */ | 0x20000000u /* NUMBER */, &status, &ssz, &idx);

            if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
                WCHAR loc_buf[2048] = {};
                DWORD lsz = sizeof(loc_buf);
                idx = 0;
                if (hqinfo(hReq, 33 /* LOCATION */, loc_buf, &lsz, &idx) && loc_buf[0]) {
                    std::u16string loc((const char16_t *)loc_buf);
                    if (!starts_with_ci(loc, u"http://") && !starts_with_ci(loc, u"https://")) {
                        std::u16string bhost = (host.find(u':') != std::u16string::npos) ? (u"[" + host + u"]") : host;
                        std::u16string base = (is_https ? u"https://" : u"http://") + bhost;
                        if ((is_https && port != 443) || (!is_https && port != 80)) {
                            std::string ps = std::to_string(port);
                            base += u":" + utf8_to_u16(reinterpret_cast<const uint8_t *>(ps.data()), ps.size());
                        }
                        if (!loc.empty() && loc[0] == u'/') loc = base + loc;
                        else loc = base + u"/" + loc;
                    }
                    if (bopts & BINDINFO_OPTIONS_DISABLEAUTOREDIRECTS_m) {
                        active_hh->drop();
                        emit_error(INET_E_REDIRECT_FAILED_m, 0, loc);
                        return;
                    }
                    if (sink && !is_aborted())
                        { tt::AppCall ac; sink->ReportProgress(BINDSTATUS_REDIRECTING_m, (const WCHAR *)loc.c_str()); }
                    cur_url = loc;
                    if (status == 301 || status == 302 || status == 303) {
                        cur_verb = u"GET";
                        body_to_send.clear();
                    }
                    continue;
                }
            }

            /* Final response headers */
            std::u16string raw_hdrs, mime;
            DWORD rh_sz = 0; idx = 0;
            hqinfo(hReq, 22 /* RAW_HEADERS_CRLF */, nullptr, &rh_sz, &idx);
            if (rh_sz > 0 && rh_sz <= (1u << 20)) {
                std::vector<WCHAR> rb(rh_sz / sizeof(WCHAR) + 2, 0);
                idx = 0;
                if (hqinfo(hReq, 22, rb.data(), &rh_sz, &idx))
                    raw_hdrs.assign((const char16_t *)rb.data());
            }
            WCHAR ct_buf[256] = {}; DWORD ct_sz = sizeof(ct_buf); idx = 0;
            if (hqinfo(hReq, 1 /* CONTENT_TYPE */, ct_buf, &ct_sz, &idx) && ct_buf[0]) {
                mime.assign((const char16_t *)ct_buf);
                size_t sc = mime.find(u';');
                if (sc != std::u16string::npos) mime.resize(sc);
                while (!mime.empty() && (mime.back() == u' ' || mime.back() == u'\t')) mime.pop_back();
            }
            if (mime.empty()) mime = u"text/html";

            DWORD clen = 0, cl_sz = sizeof(clen); idx = 0;
            if (!hqinfo(hReq, 5 /* CONTENT_LENGTH */ | 0x20000000u, &clen, &cl_sz, &idx)) clen = 0;

            WCHAR ar_buf[64] = {}; DWORD ar_sz = sizeof(ar_buf); idx = 0;
            bool has_ar = hqinfo(hReq, 42 /* ACCEPT_RANGES */, ar_buf, &ar_sz, &idx) != FALSE;

            /* Read first chunk (up to 2048 bytes so large bodies stream across Read calls) */
            std::vector<uint8_t> first_chunk;
            bool eof_now = false;
            while (first_chunk.size() < 2048 && !is_aborted()) {
                uint8_t tmp[2048];
                DWORD want = (DWORD)(2048 - first_chunk.size());
                DWORD got = 0;
                if (!iread(hReq, tmp, want, &got)) { eof_now = true; break; }
                if (got == 0) { eof_now = true; break; }
                first_chunk.insert(first_chunk.end(), tmp, tmp + got);
                if (clen > 0 && first_chunk.size() >= clen) { eof_now = true; break; }
            }
            if (is_aborted()) { active_hh->drop(); return; }

            /* Create temp cache file when BINDF_NEEDFILE is requested; keep open to append streamed chunks */
            std::u16string cache_path;
            auto wf = lookup_api<BOOL (WINAPI *)(HANDLE, const void *, DWORD, DWORD *, void *)>("kernel32", "WriteFile");
            auto ch = lookup_api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
            struct CacheFileGuard {
                HANDLE hf = INVALID_HANDLE_VALUE;
                BOOL (WINAPI *close_fn)(HANDLE) = nullptr;
                void close()
                {
                    if (hf != INVALID_HANDLE_VALUE) {
                        if (close_fn) close_fn(hf);
                        hf = INVALID_HANDLE_VALUE;
                    }
                }
                ~CacheFileGuard() { close(); }
            } cache_file{ INVALID_HANDLE_VALUE, ch };

            if (bindf & BINDF_NEEDFILE_m) {
                auto gtp = lookup_api<DWORD (WINAPI *)(DWORD, WCHAR *)>("kernel32", "GetTempPathW");
                auto gtf = lookup_api<UINT (WINAPI *)(const WCHAR *, const WCHAR *, UINT, WCHAR *)>("kernel32", "GetTempFileNameW");
                auto cf  = lookup_api<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>("kernel32", "CreateFileW");
                auto df  = lookup_api<BOOL (WINAPI *)(const WCHAR *)>("kernel32", "DeleteFileW");
                if (gtp && gtf && cf && wf && ch) {
                    WCHAR tdir[260] = {}, tfile[260] = {};
                    static const WCHAR kPfx[] = { 'u','r','l',0 };
                    if (gtp(260, tdir) && gtf(tdir, kPfx, 0, tfile)) {
                        HANDLE hf = cf(tfile, 0x40000000u /* GENERIC_WRITE */, 3 /* FILE_SHARE_READ|WRITE */,
                                       nullptr, 2 /* CREATE_ALWAYS */, 0x80, nullptr);
                        if (hf != INVALID_HANDLE_VALUE) {
                            DWORD wr = 0;
                            if (!first_chunk.empty()) wf(hf, first_chunk.data(), (DWORD)first_chunk.size(), &wr, nullptr);
                            cache_path.assign((const char16_t *)tfile);
                            cache_file.hf = hf;
                            if (eof_now) cache_file.close();
                        } else if (df) {
                            df(tfile);
                        }
                    }
                }
            }

            bool empty_now = first_chunk.empty() && eof_now;
            pthread_mutex_lock(&mu_);
            http_status_ = status;
            http_raw_headers_ = std::move(raw_hdrs);
            http_mime_ = std::move(mime);
            http_content_len_ = clen ? (ULONG)clen : (ULONG)first_chunk.size();
            http_has_accept_ranges_ = has_ar;
            http_cache_path_ = cache_path;
            data_ = std::move(first_chunk);
            pos_ = 0;
            http_eof_ = eof_now;
            http_is_empty_ = empty_now;
            pthread_cond_broadcast(&cv_);
            pthread_mutex_unlock(&mu_);

            /* Deliver header + first data notification */
            if (sink && !is_aborted()) {
                PROTOCOLDATA_m pd{};
                pd.dwState = HSTATE_HEADERS;
                if (bindf & BINDF_FROMURLMON_m) { tt::AppCall ac; sink->Switch(&pd); }
                else http_continue(&pd);
            } else {
                pthread_mutex_lock(&mu_);
                http_headers_delivered_ = true;
                pthread_mutex_unlock(&mu_);
            }

            /* Stream remaining chunks on demand when Read() hits E_PENDING */
            while (!eof_now && !is_aborted()) {
                pthread_mutex_lock(&mu_);
                while (!http_need_more_ && !aborted_) pthread_cond_wait(&cv_, &mu_);
                bool ab_now = aborted_;
                http_need_more_ = false;
                pthread_mutex_unlock(&mu_);
                if (ab_now) break;

                std::vector<uint8_t> more;
                while (more.size() < 16384 && !is_aborted()) {
                    uint8_t tmp[4096];
                    DWORD want = (DWORD)std::min<size_t>(sizeof(tmp), 16384 - more.size());
                    DWORD got = 0;
                    if (!iread(hReq, tmp, want, &got)) { eof_now = true; break; }
                    if (got == 0) { eof_now = true; break; }
                    more.insert(more.end(), tmp, tmp + got);
                }
                if (is_aborted()) break;
                if (cache_file.hf != INVALID_HANDLE_VALUE && !more.empty() && wf) {
                    DWORD wr = 0;
                    wf(cache_file.hf, more.data(), (DWORD)more.size(), &wr, nullptr);
                }
                pthread_mutex_lock(&mu_);
                if (data_.size() + more.size() <= 64u * 1024u * 1024u)
                    data_.insert(data_.end(), more.begin(), more.end());
                else
                    eof_now = true;
                if (clen > 0 && data_.size() >= clen) eof_now = true;
                if (eof_now) http_eof_ = true;
                http_more_pending_ = false;
                pthread_cond_broadcast(&cv_);
                pthread_mutex_unlock(&mu_);
                if (eof_now) cache_file.close();

                if (sink && !is_aborted()) {
                    PROTOCOLDATA_m pd{};
                    pd.dwState = HSTATE_MORE_DATA;
                    if (bindf & BINDF_FROMURLMON_m) { tt::AppCall ac; sink->Switch(&pd); }
                    else http_continue(&pd);
                }
            }

            cache_file.close();
            active_hh->drop();
            return;
        }
        if (active_hh) active_hh->drop();
        emit_error(INET_E_REDIRECT_FAILED_m, 0, u"");
    }

    HRESULT http_continue(PROTOCOLDATA_m *pd)
    {
        if (!pd || !tt_mem_readable(pd, sizeof(PROTOCOLDATA_m))) return E_POINTER;
        PROTOCOLDATA_m local_pd{};
        memcpy(&local_pd, pd, sizeof(local_pd));
        DWORD state = local_pd.dwState;

        std::shared_ptr<IInternetProtocolSink_m> sink;
        std::shared_ptr<IHttpNegotiate_m> neg;
        std::shared_ptr<IStream_m> pstm;
        std::u16string raw_hdrs, mime, cache_path, redir;
        DWORD bindf = 0, status = 200, err_w32 = 0;
        ULONG prog = 0, maxp = 0;
        bool has_ar = false, is_empty = false, ab = false;
        HRESULT saved_err_hr = S_OK;

        pthread_mutex_lock(&mu_);
        ab = aborted_;
        sink = http_sink_;
        neg = http_neg_;
        pstm = post_stream_;
        bindf = http_bindf_;
        status = http_status_;
        raw_hdrs = http_raw_headers_;
        mime = http_mime_;
        cache_path = http_cache_path_;
        has_ar = http_has_accept_ranges_;
        is_empty = http_is_empty_;
        prog = (ULONG)data_.size();
        maxp = http_content_len_ ? http_content_len_ : prog;
        saved_err_hr = http_err_hr_;
        err_w32 = http_err_win32_;
        redir = http_redirect_url_;
        pthread_mutex_unlock(&mu_);

        if (ab || !sink) return S_OK;

        if (state == HSTATE_SEND_STREAM) {
            if (pstm) {
                std::vector<uint8_t> buf(0x20000);
                std::vector<uint8_t> body;
                for (;;) {
                    ULONG got = 0;
                    HRESULT rhr = E_FAIL;
                    { tt::AppCall ac; rhr = pstm->Read(buf.data(), 0x20000, &got); }
                    if (err_hr(rhr) || got == 0) break;
                    if (got > 0x20000 || body.size() + got > 64u * 1024u * 1024u) break;
                    body.insert(body.end(), buf.data(), buf.data() + got);
                    if (rhr == S_FALSE) break;
                }
                pthread_mutex_lock(&mu_);
                post_body_ = std::move(body);
                http_post_stream_done_ = true;
                pthread_cond_broadcast(&cv_);
                pthread_mutex_unlock(&mu_);
            } else {
                pthread_mutex_lock(&mu_);
                http_post_stream_done_ = true;
                pthread_cond_broadcast(&cv_);
                pthread_mutex_unlock(&mu_);
            }
            static const WCHAR kEmptyW[] = { 0 };
            { tt::AppCall ac; sink->ReportProgress(BINDSTATUS_SENDINGREQUEST_m, kEmptyW); }
            return S_OK;
        }

        if (state == HSTATE_HEADERS) {
            if (neg) {
                { tt::AppCall ac; neg->OnResponse(status, (const WCHAR *)raw_hdrs.c_str(), nullptr, nullptr); }
            }
            if (bindf & BINDF_FROMURLMON_m) {
                if (has_ar) { tt::AppCall ac; sink->ReportProgress(BINDSTATUS_ACCEPTRANGES_m, nullptr); }
                { tt::AppCall ac; sink->ReportProgress(BINDSTATUS_MIMETYPEAVAILABLE_m, (const WCHAR *)mime.c_str()); }
                if ((bindf & BINDF_NEEDFILE_m) && !cache_path.empty())
                    { tt::AppCall ac; sink->ReportProgress(BINDSTATUS_CACHEFILENAMEAVAILABLE_m, (const WCHAR *)cache_path.c_str()); }
            } else {
                { tt::AppCall ac; sink->ReportProgress(BINDSTATUS_RAWMIMETYPE_m, (const WCHAR *)mime.c_str()); }
            }
            pthread_mutex_lock(&mu_);
            http_headers_delivered_ = true;
            pthread_mutex_unlock(&mu_);
            if (is_empty) {
                { tt::AppCall ac; sink->ReportData(BSCF_FIRSTDATANOTIFICATION_m | BSCF_LASTDATANOTIFICATION_m, 0, 0); }
            } else {
                { tt::AppCall ac; sink->ReportData(BSCF_FIRSTDATANOTIFICATION_m, prog, maxp); }
            }
            return S_OK;
        }

        if (state == HSTATE_MORE_DATA) {
            { tt::AppCall ac; sink->ReportData(BSCF_INTERMEDIATEDATANOTIFICATION_m, prog, maxp); }
            return S_OK;
        }

        if (state == HSTATE_ERROR) {
            bool emit = false;
            pthread_mutex_lock(&mu_);
            if (!http_result_reported_) { http_result_reported_ = true; emit = true; }
            pthread_mutex_unlock(&mu_);
            if (emit) { tt::AppCall ac; sink->ReportResult(saved_err_hr, err_w32, redir.empty() ? nullptr : (const WCHAR *)redir.c_str()); }
            return S_OK;
        }
        return S_OK;
    }

    HRESULT http_start(const std::u16string &url, IInternetProtocolSink_m *pOIProtSink,
                       IInternetBindInfo_m *pOIBindInfo)
    {
        if (pOIProtSink && !probe_com_obj(pOIProtSink, 7)) return E_INVALIDARG;
        std::u16string expected = std::u16string(proto_scheme_name(kind_)) + u":";
        if (!starts_with_ci(url, expected.c_str())) return INET_E_INVALID_URL_m;

        bool is_https = false;
        std::u16string host, path;
        WORD port = 80;
        if (!parse_http_url(url, &is_https, &host, &port, &path)) return INET_E_INVALID_URL_m;

        http_stop_worker();

        /* Query bind info (extract verb, options, POST payload) */
        DWORD bindf = 0, bopts = 0, verb_id = 0;
        std::vector<uint8_t> post_body;
        std::shared_ptr<IStream_m> post_stm;
        bool valid_bi = (pOIBindInfo && probe_com_obj(pOIBindInfo, 5));
        if (valid_bi) {
            BINDINFO_m bi{};
            bi.cbSize = sizeof(BINDINFO_m);
            HRESULT bihr = E_FAIL;
            { tt::AppCall ac; bihr = pOIBindInfo->GetBindInfo(&bindf, &bi); }
            if (bihr >= 0) {
                bopts = bi.dwOptions;
                verb_id = bi.dwBindVerb;
                if (verb_id == 1 /* BINDVERB_POST */) {
                    if (bi.stgmedData.tymed == 1 /* TYMED_HGLOBAL */ && bi.stgmedData.hGlobal) {
                        size_t gsz = 0;
                        if (tt_global_size(bi.stgmedData.hGlobal, &gsz)) {
                            size_t want = bi.cbstgmedData;
                            if (want > gsz) want = gsz;
                            if (want > 64u * 1024u * 1024u) want = 64u * 1024u * 1024u;
                            void *ptr = tt_global_lock(bi.stgmedData.hGlobal);
                            if (ptr && want > 0 && tt_mem_readable(ptr, want))
                                post_body.assign((const uint8_t *)ptr, (const uint8_t *)ptr + want);
                            if (ptr) tt_global_unlock(bi.stgmedData.hGlobal);
                        }
                    } else if (bi.stgmedData.tymed == 4 /* TYMED_ISTREAM */ && bi.stgmedData.pstm) {
                        auto *s = static_cast<IStream_m *>(bi.stgmedData.pstm);
                        if (probe_com_obj(s, 6)) post_stm = make_com_ref(s, true);
                    }
                }
                if (auto rel = lookup_api<void (WINAPI *)(void *)>("urlmon", "ReleaseBindInfo"))
                    rel(&bi);
            }
        }

        /* Fast offline DNS reachability check so offline bwrap --unshare-net never hangs waiting on unresolvable hosts */
        {
            std::string h8 = u16_to_utf8(host);
            struct addrinfo hints{}, *res = nullptr;
            hints.ai_family = AF_UNSPEC;
            hints.ai_socktype = SOCK_STREAM;
            int rc = getaddrinfo(h8.c_str(), nullptr, &hints, &res);
            if (res) freeaddrinfo(res);
            if (rc != 0) return INET_E_CANNOT_CONNECT_m;
        }

        if (pOIProtSink && !(bindf & BINDF_FROMURLMON_m))
            { tt::AppCall ac; pOIProtSink->ReportProgress(BINDSTATUS_DIRECTBIND_m, nullptr); }

        /* Fetch User-Agent once per process (matches Windows urlmon caching) */
        std::u16string ua;
        {
            bool need_ua = false;
            pthread_mutex_lock(&g_http_proto_mu);
            need_ua = !g_http_ua_fetched;
            ua = g_http_ua;
            pthread_mutex_unlock(&g_http_proto_mu);
            if (need_ua && valid_bi) {
                WCHAR *ua_ptr = nullptr;
                ULONG fetched = 0;
                HRESULT uhr = E_FAIL;
                { tt::AppCall ac; uhr = pOIBindInfo->GetBindString(BINDSTRING_USER_AGENT_m, &ua_ptr, 1, &fetched); }
                if (uhr >= 0 && ua_ptr) {
                    read_wstr(ua_ptr, ua);
                    tt_CoTaskMemFree(ua_ptr);
                }
                pthread_mutex_lock(&g_http_proto_mu);
                g_http_ua_fetched = true;
                g_http_ua = ua;
                pthread_mutex_unlock(&g_http_proto_mu);
            }
        }

        /* Query Accept-MIMEs */
        if (valid_bi) {
            WCHAR *mimes[256] = {};
            ULONG fetched = 256;
            HRESULT mhr = E_FAIL;
            { tt::AppCall ac; mhr = pOIBindInfo->GetBindString(BINDSTRING_ACCEPT_MIMES_m, mimes, 256, &fetched); }
            if (mhr >= 0) {
                ULONG n = fetched < 256 ? fetched : 256;
                for (ULONG i = 0; i < n; i++) if (mimes[i]) tt_CoTaskMemFree(mimes[i]);
            }
        }

        /* Query IHttpNegotiate / IHttpNegotiate2 via sink's IServiceProvider */
        std::shared_ptr<IHttpNegotiate_m> neg;
        std::u16string addl_hdrs;
        if (pOIProtSink) {
            IServiceProvider_m *sp = nullptr;
            HRESULT qhr = E_NOINTERFACE;
            { tt::AppCall ac; qhr = pOIProtSink->QueryInterface(IID_IServiceProvider_m, (void **)&sp); }
            if (qhr == S_OK && sp) {
                if (probe_com_obj(sp, 4)) {
                    IHttpNegotiate_m *hn = nullptr;
                    HRESULT n1 = E_NOINTERFACE;
                    { tt::AppCall ac; n1 = sp->QueryService(IID_IHttpNegotiate_m, IID_IHttpNegotiate_m, (void **)&hn); }
                    if (n1 == S_OK && hn) {
                        if (probe_com_obj(hn, 5)) {
                            neg = make_com_ref(hn, false);
                            WCHAR *extra = nullptr;
                            static const WCHAR kEmptyW[] = { 0 };
                            HRESULT bhr = E_FAIL;
                            { tt::AppCall ac; bhr = hn->BeginningTransaction((const WCHAR *)url.c_str(), kEmptyW, 0, &extra); }
                            if (bhr >= 0 && extra) {
                                read_wstr(extra, addl_hdrs);
                                tt_CoTaskMemFree(extra);
                            }
                        } else if (probe_com_obj(hn, 3)) {
                            tt::AppCall ac; hn->Release();
                        }
                    }
                    IHttpNegotiate2_m *hn2 = nullptr;
                    HRESULT n2 = E_NOINTERFACE;
                    { tt::AppCall ac; n2 = sp->QueryService(IID_IHttpNegotiate2_m, IID_IHttpNegotiate2_m, (void **)&hn2); }
                    if (n2 == S_OK && hn2) {
                        if (probe_com_obj(hn2, 6)) {
                            BYTE sid[512] = {};
                            DWORD cbsid = sizeof(sid);
                            { tt::AppCall ac; hn2->GetRootSecurityId(sid, &cbsid, 0); }
                            { tt::AppCall ac; hn2->Release(); }
                        } else if (probe_com_obj(hn2, 3)) {
                            tt::AppCall ac; hn2->Release();
                        }
                    }
                    { tt::AppCall ac; sp->Release(); }
                } else if (probe_com_obj(sp, 3)) {
                    tt::AppCall ac; sp->Release();
                }
            }
        }

        if (verb_id == 1 /* BINDVERB_POST */) {
            if (valid_bi) {
                WCHAR *pc = nullptr;
                ULONG fetched = 0;
                HRESULT phr = E_FAIL;
                { tt::AppCall ac; phr = pOIBindInfo->GetBindString(BINDSTRING_POST_COOKIE_m, &pc, 1, &fetched); }
                if (phr >= 0 && pc) tt_CoTaskMemFree(pc);
            }
            if (post_stm) { tt::AppCall ac; post_stm->Seek(0, 0 /* STREAM_SEEK_SET */, nullptr); }
        }

        auto cth = lookup_api<HANDLE (WINAPI *)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *)>("kernel32", "CreateThread");
        auto rth = lookup_api<DWORD (WINAPI *)(HANDLE)>("kernel32", "ResumeThread");
        if (!cth || !rth) return E_UNEXPECTED_m;

        auto sink_ref = make_com_ref(pOIProtSink, true);
        std::shared_ptr<IInternetProtocolSink_m> old_sink;
        std::shared_ptr<IHttpNegotiate_m> old_neg;
        std::shared_ptr<IStream_m> old_stm;
        pthread_mutex_lock(&mu_);
        data_.clear();
        pos_ = 0;
        aborted_ = false;
        terminated_ = false;
        http_active_ = true;
        http_eof_ = false;
        http_result_reported_ = false;
        http_headers_delivered_ = false;
        http_post_stream_done_ = false;
        http_need_more_ = false;
        http_more_pending_ = false;
        http_error_ = false;
        http_is_empty_ = false;
        http_err_hr_ = S_OK;
        http_err_win32_ = 0;
        http_status_ = 200;
        http_content_len_ = 0;
        http_has_accept_ranges_ = false;
        http_bindf_ = bindf;
        http_bindinfo_opts_ = bopts;
        http_bind_verb_ = verb_id;
        http_ua_ = std::move(ua);
        http_addl_headers_ = std::move(addl_hdrs);
        http_redirect_url_.clear();
        http_raw_headers_.clear();
        http_mime_.clear();
        old_sink = std::move(http_sink_);
        old_neg = std::move(http_neg_);
        old_stm = std::move(post_stream_);
        http_sink_ = std::move(sink_ref);
        http_neg_ = std::move(neg);
        post_stream_ = std::move(post_stm);
        post_body_ = std::move(post_body);
        pthread_mutex_unlock(&mu_);
        old_sink.reset();
        old_neg.reset();
        old_stm.reset();

        /* Hold a COM reference for the worker thread and start suspended so worker_thread_ is published before run */
        AddRef();
        DWORD tid = 0;
        HANDLE hTh = cth(nullptr, 0, http_worker_entry, this, 4 /* CREATE_SUSPENDED */, &tid);
        if (!hTh) {
            Release();
            http_stop_worker();
            return E_OUTOFMEMORY;
        }
        pthread_mutex_lock(&mu_);
        worker_thread_ = hTh;
        worker_tid_ = tid;
        pthread_mutex_unlock(&mu_);
        rth(hTh);
        return S_OK;
    }

    bool load_res_url(const std::u16string &url, std::vector<uint8_t> &out)
    {
        return load_res_url_bytes(url, out);
    }

public:
    explicit ProtocolObj(ProtoKind k) : kind_(k), info_(this), prio_(this), sink_(this), http_info_(this)
    {
        if (kind_ != ProtoKind::About) ::tt_urlmon_obj_addref();
    }
    ~ProtocolObj()
    {
        http_stop_worker();
        filter_sink_.reset();
        pthread_cond_destroy(&cv_);
        pthread_mutex_destroy(&mu_);
        if (kind_ != ProtoKind::About) ::tt_urlmon_obj_release();
    }

    HRESULT inner_qi(const GUID &riid, void **ppv)
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if ((!outer() && giid == IID_IUnknown) || giid == IID_IInternetProtocolRoot_m ||
            giid == IID_IInternetProtocol_m || giid == IID_IInternetProtocolEx_m) {
            AddRef(); *ppv = static_cast<IInternetProtocolEx_m *>(this); return S_OK;
        }
        if (giid == IID_IInternetProtocolInfo_m) {
            AddRef(); *ppv = static_cast<IInternetProtocolInfo_m *>(&info_); return S_OK;
        }
        if (giid == IID_IInternetPriority_m &&
            kind_ != ProtoKind::About && kind_ != ProtoKind::Res && kind_ != ProtoKind::Js) {
            AddRef(); *ppv = static_cast<IInternetPriority_m *>(&prio_); return S_OK;
        }
        if (kind_ == ProtoKind::DeCompFilter && giid == IID_IInternetProtocolSink_m) {
            AddRef(); *ppv = static_cast<IInternetProtocolSink_m *>(&sink_); return S_OK;
        }
        if ((kind_ == ProtoKind::Http || kind_ == ProtoKind::Https) &&
            (giid == IID_IWinInetInfo_m || giid == IID_IWinInetHttpInfo_m)) {
            AddRef(); *ppv = static_cast<IWinInetHttpInfo_m *>(&http_info_); return S_OK;
        }
        {
            pthread_mutex_lock(&mu_);
            std::u16string u = last_url_;
            pthread_mutex_unlock(&mu_);
            HRESULT hr = tt_p2_web_moniker_proto_qi(this, u.empty() ? nullptr : reinterpret_cast<const WCHAR *>(u.c_str()),
                                                    200, nullptr, nullptr, giid, ppv);
            if (hr == S_OK) return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI Start(const WCHAR *szUrl, IInternetProtocolSink_m *pOIProtSink,
                         IInternetBindInfo_m *pOIBindInfo, DWORD, ULONG_PTR) override
    {
        if (!szUrl) return E_INVALIDARG;
        if (pOIProtSink && !probe_com_obj(pOIProtSink, 7)) return E_INVALIDARG;
        std::u16string url;
        if (!read_wstr(szUrl, url)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        last_url_ = url;
        terminated_ = false;
        pthread_mutex_unlock(&mu_);

        if (kind_ == ProtoKind::DeCompFilter) {
            auto next = make_com_ref(pOIProtSink, true);
            std::shared_ptr<IInternetProtocolSink_m> old;
            pthread_mutex_lock(&mu_);
            old = std::move(filter_sink_);
            filter_sink_ = std::move(next);
            pthread_mutex_unlock(&mu_);
            return S_OK;
        }

        if (kind_ == ProtoKind::File) {
            if (url.empty() || !starts_with_ci(url, u"file:")) return E_INVALIDARG;
            DWORD bindf = 0;
            if (pOIBindInfo && probe_com_obj(pOIBindInfo)) {
                uint8_t bi[128] = {};
                ULONG cb = TT_64 ? 128 : 84;
                memcpy(bi, &cb, sizeof cb);
                pOIBindInfo->GetBindInfo(&bindf, bi);
            }
            if (pOIProtSink && !(bindf & 0x00100000u /* BINDF_FROMURLMON */))
                pOIProtSink->ReportProgress(30 /* BINDSTATUS_DIRECTBIND */, nullptr);
            pthread_mutex_lock(&mu_);
            bool already = file_started_;
            ULONG prev_sz = (ULONG)data_.size();
            pthread_mutex_unlock(&mu_);
            if (already) {
                if (pOIProtSink)
                    pOIProtSink->ReportData(BSCF_FIRSTDATANOTIFICATION_m | BSCF_LASTDATANOTIFICATION_m, prev_sz, prev_sz);
                return S_OK;
            }
            if (pOIProtSink) {
                static const WCHAR kEmpty[] = { 0 };
                pOIProtSink->ReportProgress(11 /* BINDSTATUS_SENDINGREQUEST */, kEmpty);
            }
            auto rf = lookup_api<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *)>("kernel32", "ReadFile");
            auto ch = lookup_api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
            auto gle = lookup_api<DWORD (WINAPI *)(void)>("kernel32", "GetLastError");
            std::u16string p;
            HANDLE hf = tt_open_local_url_file(url, true, &p);
            if (hf == INVALID_HANDLE_VALUE || !rf || !ch) {
                DWORD err = gle ? gle() : ERROR_FILE_NOT_FOUND;
                if (!err) err = ERROR_FILE_NOT_FOUND;
                if (hf != INVALID_HANDLE_VALUE && ch) ch(hf);
                if (pOIProtSink) pOIProtSink->ReportResult(INET_E_RESOURCE_NOT_FOUND_m, err, nullptr);
                return INET_E_RESOURCE_NOT_FOUND_m;
            }
            std::vector<uint8_t> body;
            uint8_t chunk[16384];
            bool ok = true;
            for (;;) {
                DWORD got = 0;
                if (!rf(hf, chunk, sizeof chunk, &got, nullptr)) { ok = false; break; }
                if (got == 0) break;
                if (body.size() + got > 64u * 1024u * 1024u) { ok = false; break; }
                body.insert(body.end(), chunk, chunk + got);
            }
            ch(hf);
            if (!ok) {
                if (pOIProtSink) pOIProtSink->ReportResult(INET_E_DOWNLOAD_FAILURE_m, 30u /* ERROR_READ_FAULT */, nullptr);
                return INET_E_DOWNLOAD_FAILURE_m;
            }
            ULONG sz = (ULONG)body.size();
            WCHAR *mime_alloc = nullptr;
            auto fmd = lookup_api<HRESULT (WINAPI *)(void *, const WCHAR *, const void *, DWORD, const WCHAR *, DWORD, WCHAR **, DWORD)>("urlmon", "FindMimeFromData");
            if (fmd) {
                if (err_hr(fmd(nullptr, (const WCHAR *)p.c_str(), nullptr, 0, nullptr, 0, &mime_alloc, 0)) || !mime_alloc)
                    fmd(nullptr, (const WCHAR *)p.c_str(), body.empty() ? nullptr : body.data(), sz < 256u ? sz : 256u, nullptr, 0, &mime_alloc, 0);
            }
            static const WCHAR kHtmlMime[] = { 't','e','x','t','/','h','t','m','l', 0 };
            const WCHAR *mime = (mime_alloc && *mime_alloc) ? mime_alloc : kHtmlMime;
            pthread_mutex_lock(&mu_);
            data_ = std::move(body);
            pos_ = 0;
            aborted_ = false;
            file_started_ = true;
            pthread_mutex_unlock(&mu_);
            if (pOIProtSink) {
                pOIProtSink->ReportProgress(14 /* BINDSTATUS_CACHEFILENAMEAVAILABLE */, (const WCHAR *)p.c_str());
                pOIProtSink->ReportProgress((bindf & 0x00100000u) ? 22u /* BINDSTATUS_VERIFIEDMIMETYPEAVAILABLE */ : BINDSTATUS_MIMETYPEAVAILABLE_m, mime);
                pOIProtSink->ReportData(BSCF_FIRSTDATANOTIFICATION_m | BSCF_LASTDATANOTIFICATION_m, sz, sz);
                pOIProtSink->ReportResult(S_OK, 0, nullptr);
            }
            if (mime_alloc) tt_CoTaskMemFree(mime_alloc);
            return S_OK;
        }

        auto query_bind_info = [](IInternetBindInfo_m *bi_iface) {
            if (!bi_iface || !probe_com_obj(bi_iface, 4)) return;
            DWORD bindf = 0;
            alignas(8) uint8_t bi[128] = {};
            ULONG cb = sizeof(BINDINFO_m);
            memcpy(bi, &cb, sizeof cb);
            HRESULT bhr = E_FAIL;
            { tt::AppCall ac; bhr = bi_iface->GetBindInfo(&bindf, bi); }
            if (bhr >= 0) {
                if (auto rel = lookup_api<void (WINAPI *)(void *)>("urlmon", "ReleaseBindInfo"))
                    rel(bi);
            }
        };

        if (kind_ == ProtoKind::About) {
            query_bind_info(pOIBindInfo);
            size_t col = url.find(u':');
            std::u16string body = (col != std::u16string::npos) ? url.substr(col + 1) : url;
            std::u16string html;
            html.push_back(0xFEFF);
            if (body.empty() || eq_ascii_ci(body, u"blank")) {
                html += u"<HTML></HTML>";
            } else {
                html += u"<HTML>";
                html += body;
                html += u"</HTML>";
            }
            html.push_back(0); /* Win11 AboutProtocol includes trailing UTF-16 NUL in stream bytes */
            const uint8_t *raw = reinterpret_cast<const uint8_t *>(html.data());
            ULONG sz = (ULONG)(html.size() * sizeof(char16_t));
            pthread_mutex_lock(&mu_);
            data_.assign(raw, raw + sz);
            pos_ = 0;
            aborted_ = false;
            file_started_ = true;
            pthread_mutex_unlock(&mu_);
            if (pOIProtSink) {
                static const WCHAR kMime[] = { 't','e','x','t','/','h','t','m','l', 0 };
                DWORD fl = BSCF_FIRSTDATANOTIFICATION_m | BSCF_LASTDATANOTIFICATION_m | BSCF_DATAFULLYAVAILABLE_m;
                { tt::AppCall ac; pOIProtSink->ReportProgress(BINDSTATUS_MIMETYPEAVAILABLE_m, kMime); }
                { tt::AppCall ac; pOIProtSink->ReportData(fl, sz, sz); }
                { tt::AppCall ac; pOIProtSink->ReportResult(S_OK, 0, nullptr); }
            }
            return S_OK;
        }

        if (kind_ == ProtoKind::Res) {
            query_bind_info(pOIBindInfo);
            std::vector<uint8_t> buf;
            HRESULT rhr = E_FAIL;
            if (!load_res_url_bytes(url, buf, &rhr)) {
                if (pOIProtSink) { tt::AppCall ac; pOIProtSink->ReportResult(rhr, 0, nullptr); }
                return rhr;
            }
            ULONG sz = (ULONG)buf.size();
            pthread_mutex_lock(&mu_);
            data_ = std::move(buf);
            pos_ = 0;
            aborted_ = false;
            file_started_ = true;
            pthread_mutex_unlock(&mu_);
            if (pOIProtSink) {
                static const WCHAR kMime[] = { 't','e','x','t','/','h','t','m','l', 0 };
                DWORD fl = BSCF_FIRSTDATANOTIFICATION_m | BSCF_LASTDATANOTIFICATION_m | BSCF_DATAFULLYAVAILABLE_m;
                { tt::AppCall ac; pOIProtSink->ReportProgress(BINDSTATUS_MIMETYPEAVAILABLE_m, kMime); }
                { tt::AppCall ac; pOIProtSink->ReportData(fl, sz, sz); }
                { tt::AppCall ac; pOIProtSink->ReportResult(S_OK, 0, nullptr); }
            }
            return S_OK;
        }

        if (kind_ == ProtoKind::Mk) {
            query_bind_info(pOIBindInfo);
            if (!starts_with_ci(url, u"mk:")) return INET_E_INVALID_URL_m;
            if (pOIProtSink) {
                pOIProtSink->ReportProgress(30 /* BINDSTATUS_DIRECTBIND */, nullptr);
                pOIProtSink->ReportProgress(11 /* BINDSTATUS_SENDINGREQUEST */, nullptr);
            }
            std::u16string rest = url.substr(3);
            std::u16string cache_name = rest;
            std::u16string parse_name = rest;
            if (!rest.empty() && rest[0] == u'@') {
                size_t col = rest.find(u':', 1);
                if (col != std::u16string::npos) {
                    cache_name = rest.substr(col + 1);
                    parse_name = rest.substr(1);
                }
            }
            auto fmd = lookup_api<HRESULT (WINAPI *)(void *, const WCHAR *, const void *, DWORD, const WCHAR *, DWORD, WCHAR **, DWORD)>("urlmon", "FindMimeFromData");
            if (fmd && pOIProtSink) {
                WCHAR *mime_alloc = nullptr;
                HRESULT mhr = fmd(nullptr, (const WCHAR *)cache_name.c_str(), nullptr, 0, nullptr, 0, &mime_alloc, 0);
                if (!err_hr(mhr) && mime_alloc && *mime_alloc) {
                    pOIProtSink->ReportProgress(BINDSTATUS_MIMETYPEAVAILABLE_m, mime_alloc);
                }
                if (mime_alloc) tt_CoTaskMemFree(mime_alloc);
            }
            auto cbc = lookup_api<HRESULT (WINAPI *)(DWORD, ttcom::IBindCtx **)>("ole32", "CreateBindCtx");
            auto mkp = lookup_api<HRESULT (WINAPI *)(ttcom::IBindCtx *, const WCHAR *, ULONG *, ttcom::IMoniker **)>("ole32", "MkParseDisplayName");
            std::vector<uint8_t> body;
            bool ok = false;
            if (cbc && mkp && !parse_name.empty()) {
                ttcom::IBindCtx *bctx = nullptr;
                if (!err_hr(cbc(0, &bctx)) && bctx && tt_probe_com_iface(bctx, 3, true)) {
                    ULONG eaten = 0;
                    ttcom::IMoniker *mon = nullptr;
                    if (!err_hr(mkp(bctx, (const WCHAR *)parse_name.c_str(), &eaten, &mon)) && mon) {
                        if (tt_probe_com_iface(mon, 10, true)) {
                            IStream_m *stm = nullptr;
                            HRESULT bhr = E_FAIL;
                            { tt::AppCall ac; bhr = mon->BindToStorage(bctx, nullptr, IID_IStream_m, (void **)&stm); }
                            if (!err_hr(bhr) && stm) {
                                if (tt_probe_com_iface(stm, 4, true)) {
                                    uint8_t chunk[16384];
                                    ok = true;
                                    for (;;) {
                                        ULONG got = 0;
                                        HRESULT rhr = E_FAIL;
                                        { tt::AppCall ac; rhr = stm->Read(chunk, sizeof chunk, &got); }
                                        if (err_hr(rhr)) { ok = false; break; }
                                        if (got == 0) break;
                                        if (got > sizeof chunk || body.size() + got > 64u * 1024u * 1024u) { ok = false; break; }
                                        body.insert(body.end(), chunk, chunk + got);
                                        if (rhr == S_FALSE) break;
                                    }
                                    { tt::AppCall ac; stm->Release(); }
                                } else if (tt_probe_com_iface(stm, 3, true)) {
                                    tt::AppCall ac; stm->Release();
                                }
                            }
                            { tt::AppCall ac; mon->Release(); }
                        } else if (tt_probe_com_iface(mon, 3, true)) {
                            tt::AppCall ac; mon->Release();
                        }
                    }
                    { tt::AppCall ac; bctx->Release(); }
                }
            }
            if (!ok) {
                if (pOIProtSink) pOIProtSink->ReportResult(INET_E_RESOURCE_NOT_FOUND_m, 2 /* ERROR_FILE_NOT_FOUND */, nullptr);
                return INET_E_RESOURCE_NOT_FOUND_m;
            }
            ULONG sz = (ULONG)body.size();
            pthread_mutex_lock(&mu_);
            data_ = std::move(body);
            pos_ = 0;
            aborted_ = false;
            file_started_ = true;
            pthread_mutex_unlock(&mu_);
            if (pOIProtSink) {
                pOIProtSink->ReportProgress(14 /* BINDSTATUS_CACHEFILENAMEAVAILABLE */, (const WCHAR *)cache_name.c_str());
                pOIProtSink->ReportData(BSCF_FIRSTDATANOTIFICATION_m | BSCF_LASTDATANOTIFICATION_m, sz, sz);
                pOIProtSink->ReportResult(S_OK, 0, nullptr);
            }
            return S_OK;
        }

        if (kind_ == ProtoKind::Js || kind_ == ProtoKind::Mailto || kind_ == ProtoKind::Sysimage ||
            kind_ == ProtoKind::Cdl) {
            pthread_mutex_lock(&mu_);
            data_.clear();
            pos_ = 0;
            aborted_ = false;
            pthread_mutex_unlock(&mu_);
            if (pOIProtSink) {
                DWORD fl = BSCF_FIRSTDATANOTIFICATION_m | BSCF_LASTDATANOTIFICATION_m | BSCF_DATAFULLYAVAILABLE_m;
                { tt::AppCall ac; pOIProtSink->ReportData(fl, 0, 0); }
                { tt::AppCall ac; pOIProtSink->ReportResult(S_OK, 0, nullptr); }
            }
            return S_OK;
        }

        if (kind_ == ProtoKind::Http || kind_ == ProtoKind::Https) {
            return http_start(url, pOIProtSink, pOIBindInfo);
        }

        /* Remaining network protocols (ftp/gopher): query bind info, then connect via wininet so unreachable hosts fail instead of faking S_OK */
        std::u16string expected = std::u16string(proto_scheme_name(kind_)) + u":";
        if (!starts_with_ci(url, expected.c_str())) return INET_E_INVALID_URL_m;
        query_bind_info(pOIBindInfo);
        auto iopen = lookup_api<HANDLE (WINAPI *)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD)>("wininet", "InternetOpenW");
        auto isetopt = lookup_api<BOOL (WINAPI *)(HANDLE, DWORD, void *, DWORD)>("wininet", "InternetSetOptionW");
        auto iopenurl = lookup_api<HANDLE (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD_PTR)>("wininet", "InternetOpenUrlW");
        auto iread = lookup_api<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *)>("wininet", "InternetReadFile");
        auto iclose = lookup_api<BOOL (WINAPI *)(HANDLE)>("wininet", "InternetCloseHandle");
        if (!iopen || !iopenurl || !iread || !iclose) return INET_E_CANNOT_CONNECT_m;
        static const char16_t kUa[] = u"Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0)";
        HANDLE hInet = iopen((const WCHAR *)kUa, 0, nullptr, nullptr, 0);
        if (!hInet) return INET_E_CANNOT_CONNECT_m;
        if (isetopt) {
            DWORD to_ms = 2000;
            isetopt(hInet, 2 /* INTERNET_OPTION_CONNECT_TIMEOUT */, &to_ms, sizeof to_ms);
            isetopt(hInet, 6 /* INTERNET_OPTION_RECEIVE_TIMEOUT */, &to_ms, sizeof to_ms);
        }
        HANDLE hUrl = iopenurl(hInet, (const WCHAR *)url.c_str(), nullptr, 0, 0x80000000u /* INTERNET_FLAG_RELOAD */, 0);
        if (!hUrl) {
            iclose(hInet);
            return INET_E_CANNOT_CONNECT_m;
        }
        std::vector<uint8_t> body;
        uint8_t chunk[16384];
        bool ok = true;
        for (;;) {
            DWORD got = 0;
            if (!iread(hUrl, chunk, sizeof chunk, &got)) { ok = false; break; }
            if (got == 0) break;
            if (body.size() + got > 64u * 1024u * 1024u) { ok = false; break; }
            body.insert(body.end(), chunk, chunk + got);
        }
        iclose(hUrl);
        iclose(hInet);
        if (!ok) return INET_E_DOWNLOAD_FAILURE_m;
        ULONG sz = (ULONG)body.size();
        pthread_mutex_lock(&mu_);
        data_ = std::move(body);
        pos_ = 0;
        aborted_ = false;
        pthread_mutex_unlock(&mu_);
        if (pOIProtSink) {
            DWORD fl = BSCF_FIRSTDATANOTIFICATION_m | BSCF_LASTDATANOTIFICATION_m | BSCF_DATAFULLYAVAILABLE_m;
            pOIProtSink->ReportData(fl, sz, sz);
            pOIProtSink->ReportResult(S_OK, 0, nullptr);
        }
        return S_OK;
    }

    HRESULT WINAPI Continue(PROTOCOLDATA_m *pd) override
    {
        if (kind_ == ProtoKind::Http || kind_ == ProtoKind::Https)
            return http_continue(pd);
        return S_OK;
    }
    HRESULT WINAPI Abort(HRESULT hrReason, DWORD) override
    {
        if (kind_ == ProtoKind::Http || kind_ == ProtoKind::Https) {
            std::shared_ptr<IInternetProtocolSink_m> sink;
            HttpHandles *hh = nullptr;
            bool emit = false;
            pthread_mutex_lock(&mu_);
            if (!http_active_) {
                aborted_ = true;
                pthread_mutex_unlock(&mu_);
                return S_OK;
            }
            if (http_result_reported_) {
                pthread_mutex_unlock(&mu_);
                return INET_E_RESULT_DISPATCHED_m;
            }
            aborted_ = true;
            http_eof_ = true;
            http_result_reported_ = true;
            emit = true;
            sink = http_sink_;
            if (http_handles_) { hh = http_handles_; hh->grab(); }
            pthread_cond_broadcast(&cv_);
            pthread_mutex_unlock(&mu_);
            if (hh) { hh->close_now(); hh->drop(); }
            if (emit && sink) { tt::AppCall ac; sink->ReportResult(hrReason, 0, nullptr); }
            return S_OK;
        }
        pthread_mutex_lock(&mu_); aborted_ = true; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Terminate(DWORD) override
    {
        if (kind_ == ProtoKind::Http || kind_ == ProtoKind::Https) {
            http_stop_worker();
            pthread_mutex_lock(&mu_);
            terminated_ = true;
            pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        std::shared_ptr<IInternetProtocolSink_m> old;
        pthread_mutex_lock(&mu_);
        terminated_ = true;
        old = std::move(filter_sink_);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Suspend() override { return E_NOTIMPL; }
    HRESULT WINAPI Resume() override  { return E_NOTIMPL; }

    HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override
    {
        if (kind_ == ProtoKind::Mk || kind_ == ProtoKind::Res) {
            pthread_mutex_lock(&mu_);
            bool started = file_started_;
            pthread_mutex_unlock(&mu_);
            if (!started) return E_FAIL;
        }
        if (pcbRead) {
            if (!tt_mem_writable(pcbRead, sizeof(ULONG))) return E_POINTER;
            *pcbRead = 0;
        }
        if (cb > 0 && (!pv || !tt_mem_writable(pv, cb))) return E_POINTER;

        if (kind_ == ProtoKind::Http || kind_ == ProtoKind::Https) {
            std::vector<uint8_t> snap;
            std::shared_ptr<IInternetProtocolSink_m> sink;
            ULONG total = 0;
            bool need_wait = false, emit_eof = false, is_empty = false, has_err = false;
            HRESULT err_hr = S_OK;
            DWORD err_w32 = 0;
            std::u16string redir;

            pthread_mutex_lock(&mu_);
            if (aborted_ || !http_active_) {
                pthread_mutex_unlock(&mu_);
                return S_FALSE;
            }
            size_t avail = (pos_ < data_.size()) ? (data_.size() - pos_) : 0;
            if (cb == 0 && avail > 0) {
                pthread_mutex_unlock(&mu_);
                return S_OK;
            }
            size_t n = (cb < avail) ? (size_t)cb : avail;
            if (n > 0) {
                snap.assign(data_.data() + pos_, data_.data() + pos_ + n);
                pos_ += n;
            } else if (!http_eof_) {
                need_wait = true;
                if (http_headers_delivered_ && !http_more_pending_) {
                    http_more_pending_ = true;
                    http_need_more_ = true;
                    pthread_cond_broadcast(&cv_);
                }
            } else if (!http_result_reported_) {
                http_result_reported_ = true;
                emit_eof = true;
                sink = http_sink_;
                total = (ULONG)data_.size();
                is_empty = http_is_empty_;
                has_err = http_error_;
                err_hr = http_err_hr_;
                err_w32 = http_err_win32_;
                redir = http_redirect_url_;
            }
            pthread_mutex_unlock(&mu_);

            if (n > 0) {
                memcpy(pv, snap.data(), n);
                if (pcbRead) *pcbRead = (ULONG)n;
                return S_OK;
            }
            if (need_wait) return (HRESULT)0x8000000A; /* E_PENDING */
            if (emit_eof && sink) {
                if (!has_err) {
                    if (!is_empty)
                        { tt::AppCall ac; sink->ReportData(BSCF_LASTDATANOTIFICATION_m | BSCF_INTERMEDIATEDATANOTIFICATION_m, total, total); }
                    { tt::AppCall ac; sink->ReportResult(S_OK, 0, nullptr); }
                } else {
                    { tt::AppCall ac; sink->ReportResult(err_hr, err_w32, redir.empty() ? nullptr : (const WCHAR *)redir.c_str()); }
                }
            }
            return S_FALSE;
        }

        std::vector<uint8_t> snap;
        pthread_mutex_lock(&mu_);
        size_t avail = (pos_ < data_.size()) ? (data_.size() - pos_) : 0;
        size_t n = (cb < avail) ? (size_t)cb : avail;
        if (n > 0) {
            snap.assign(data_.data() + pos_, data_.data() + pos_ + n);
            pos_ += n;
        }
        bool eof = (pos_ >= data_.size());
        pthread_mutex_unlock(&mu_);
        if (n > 0) memcpy(pv, snap.data(), n);
        if (pcbRead) *pcbRead = (ULONG)n;
        if (kind_ == ProtoKind::File) return (n > 0 && !(n < cb && eof)) ? S_OK : S_FALSE;
        return (n > 0) ? S_OK : S_FALSE;
    }

    HRESULT WINAPI Seek(LONGLONG dlibMove, DWORD dwOrigin, ULONGLONG *plibNewPosition) override
    {
        if (plibNewPosition && !tt_mem_writable(plibNewPosition, sizeof(ULONGLONG))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        int64_t base = 0;
        if (dwOrigin == 0) base = 0;
        else if (dwOrigin == 1) base = (int64_t)pos_;
        else if (dwOrigin == 2) base = (int64_t)data_.size();
        else { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        int64_t next = 0;
        if (!tt::checked_add(base, (int64_t)dlibMove, &next) || next < 0) {
            pthread_mutex_unlock(&mu_);
            return STG_E_INVALIDFUNCTION_m;
        }
        if ((uint64_t)next > data_.size()) next = (int64_t)data_.size();
        pos_ = (size_t)next;
        ULONGLONG out = (ULONGLONG)pos_;
        pthread_mutex_unlock(&mu_);
        if (plibNewPosition) *plibNewPosition = out;
        return S_OK;
    }

    HRESULT WINAPI LockRequest(DWORD) override
    {
        pthread_mutex_lock(&mu_); locked_ = true; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI UnlockRequest() override
    {
        pthread_mutex_lock(&mu_);
        if (kind_ == ProtoKind::File && terminated_ && locked_) pos_ = 0;
        locked_ = false;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }

    HRESULT WINAPI StartEx(IUri_m *pUri, IInternetProtocolSink_m *pOIProtSink,
                           IInternetBindInfo_m *pOIBindInfo, DWORD grfPI, ULONG_PTR dwReserved) override
    {
        if (!probe_com_obj(pUri)) return E_INVALIDARG;
        BSTR raw = nullptr;
        HRESULT hr = pUri->GetRawUri(&raw);
        if (err_hr(hr) || !raw) {
            if (raw) { tt_SysFreeString(raw); raw = nullptr; }
            hr = pUri->GetAbsoluteUri(&raw);
        }
        if (err_hr(hr) || !raw) {
            if (raw) tt_SysFreeString(raw);
            return INET_E_INVALID_URL_m;
        }
        hr = Start((const WCHAR *)raw, pOIProtSink, pOIBindInfo, grfPI, dwReserved);
        tt_SysFreeString(raw);
        return hr;
    }
};

/* ================================================================== 6. HtmlLoadOptionsObj */

class HtmlLoadOptionsObj final : public IHtmlLoadOptions_m {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<DWORD, std::vector<uint8_t>> opts_;

public:
    HtmlLoadOptionsObj() = default;
    ~HtmlLoadOptionsObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IOptionArray_m || giid == IID_IHtmlLoadOptions_m) {
            AddRef(); *ppv = static_cast<IHtmlLoadOptions_m *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) delete this;
        return (ULONG)r;
    }

    HRESULT WINAPI QueryOption(DWORD dwOption, void *pBuffer, ULONG *pcbBuf) override
    {
        if (!pcbBuf || !tt_mem_writable(pcbBuf, sizeof(ULONG))) return E_INVALIDARG;
        ULONG cap = *pcbBuf;
        pthread_mutex_lock(&mu_);
        auto it = opts_.find(dwOption);
        if (it == opts_.end()) {
            pthread_mutex_unlock(&mu_);
            *pcbBuf = 0;
            return S_OK;
        }
        std::vector<uint8_t> copy = it->second;
        pthread_mutex_unlock(&mu_);

        ULONG sz = (ULONG)copy.size();
        if (sz == 0) {
            *pcbBuf = 0;
            return S_OK;
        }
        if (cap < sz) {
            *pcbBuf = sz;
            return E_FAIL; /* Matches Wine/Windows IOptionArray::QueryOption */
        }
        if (!pBuffer || !tt_mem_writable(pBuffer, sz)) return E_POINTER;
        memcpy(pBuffer, copy.data(), sz);
        *pcbBuf = sz;
        return S_OK;
    }

    HRESULT WINAPI SetOption(DWORD dwOption, void *pBuffer, ULONG cbBuf) override
    {
        if (cbBuf > MAX_OPT_BYTES) return E_OUTOFMEMORY;
        std::vector<uint8_t> data;
        if (cbBuf > 0) {
            if (!pBuffer || !tt_mem_readable(pBuffer, cbBuf)) return E_INVALIDARG;
            data.assign((const uint8_t *)pBuffer, (const uint8_t *)pBuffer + cbBuf);
        }
        pthread_mutex_lock(&mu_);
        opts_[dwOption] = std::move(data);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
};

/* ================================================================== 7. ImgCtxObj */

class ImgCtxObj final : public IImgCtx_m {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string url_;
    ULONG state_ = IMGLOAD_NOTLOADED_m;
    ULONG chg_mask_ = 0;
    SIZE_m size_ = { 0, 0 };
    PFNIMGCTXCALLBACK_m cb_ = nullptr;
    void *cb_priv_ = nullptr;

public:
    ImgCtxObj() = default;
    ~ImgCtxObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IImgCtx_m) {
            AddRef(); *ppv = static_cast<IImgCtx_m *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) delete this;
        return (ULONG)r;
    }

    HRESULT WINAPI Load(const WCHAR *pszUrl, DWORD) override
    {
        if (!pszUrl) return E_INVALIDARG;
        std::u16string u;
        if (!read_wstr(pszUrl, u)) return E_INVALIDARG;
        PFNIMGCTXCALLBACK_m cb = nullptr;
        void *priv = nullptr;
        bool fire = false;
        pthread_mutex_lock(&mu_);
        url_ = std::move(u);
        state_ = IMGLOAD_COMPLETE_m | IMGBITS_TOTAL_m | IMGCHG_COMPLETE_m;
        size_ = { 0, 0 };
        if (cb_ && (chg_mask_ & IMGCHG_COMPLETE_m)) {
            cb = cb_;
            priv = cb_priv_;
            fire = true;
        }
        pthread_mutex_unlock(&mu_);
        if (fire && cb) { tt::AppCall app; cb(static_cast<IImgCtx_m *>(this), priv); }
        return S_OK;
    }
    HRESULT WINAPI SelectChanges(ULONG ulChgOn, ULONG ulChgOff, BOOL fSignal) override
    {
        PFNIMGCTXCALLBACK_m cb = nullptr;
        void *priv = nullptr;
        bool fire = false;
        pthread_mutex_lock(&mu_);
        chg_mask_ = (chg_mask_ | (ulChgOn & IMGCHG_MASK_m)) & ~(ulChgOff & IMGCHG_MASK_m);
        if (fSignal && cb_ && (state_ & chg_mask_ & IMGCHG_MASK_m)) {
            cb = cb_;
            priv = cb_priv_;
            fire = true;
        }
        pthread_mutex_unlock(&mu_);
        if (fire && cb) { tt::AppCall app; cb(static_cast<IImgCtx_m *>(this), priv); }
        return S_OK;
    }
    HRESULT WINAPI SetCallback(PFNIMGCTXCALLBACK_m pfn, void *pvPrivateData) override
    {
        pthread_mutex_lock(&mu_);
        cb_ = pfn;
        cb_priv_ = pvPrivateData;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Disconnect() override
    {
        pthread_mutex_lock(&mu_);
        cb_ = nullptr;
        cb_priv_ = nullptr;
        chg_mask_ = 0;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetUpdateRects(RECT_m *prc, RECT_m *, LONG *pcrc) override
    {
        if (!pcrc || !tt_mem_writable(pcrc, sizeof(LONG))) return E_POINTER;
        if (prc && !tt_mem_writable(prc, sizeof(RECT_m))) return E_POINTER;
        *pcrc = 0;
        return S_OK;
    }
    HRESULT WINAPI GetStateInfo(ULONG *pulState, SIZE_m *psize, BOOL fClearChanges) override
    {
        if (pulState && !tt_mem_writable(pulState, sizeof(ULONG))) return E_POINTER;
        if (psize && !tt_mem_writable(psize, sizeof(SIZE_m))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        ULONG st = state_;
        SIZE_m sz = size_;
        if (fClearChanges) state_ &= ~IMGCHG_MASK_m;
        pthread_mutex_unlock(&mu_);
        if (pulState) *pulState = st;
        if (psize) *psize = sz;
        return S_OK;
    }
    HRESULT WINAPI GetPalette(HPALETTE_m *phpal) override
    {
        if (!phpal || !tt_mem_writable(phpal, sizeof(HPALETTE_m))) return E_POINTER;
        *phpal = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI Draw(HDC, RECT_m *prcBounds) override
    {
        if (!prcBounds || !tt_mem_readable(prcBounds, sizeof(RECT_m))) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI Tile(HDC, POINT_m *, RECT_m *prcClip, SIZE_m *) override
    {
        if (!prcClip || !tt_mem_readable(prcClip, sizeof(RECT_m))) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI StretchBlt(HDC, INT, INT, INT, INT, INT, INT, INT, INT, DWORD) override { return S_OK; }
};

/* ================================================================== 8. PropertyPageObj (7 C*PropertyPage) */

class PropertyPageObj final : public IPropertyPage_m {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    GUID clsid_;
    const WCHAR *title_;
    std::shared_ptr<tt::IUnknown> page_site_;
    std::vector<std::shared_ptr<tt::IUnknown>> objects_;
    bool active_ = false;
    bool dirty_ = false;

    struct DispSub final : public IDispatch {
        PropertyPageObj *o_;
        explicit DispSub(PropertyPageObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 0; return S_OK; }
        HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { if (!ti || !tt_mem_writable(ti, sizeof(void *))) return E_POINTER; *ti = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT c, LCID, DISPID *rg) override
        {
            if (c) {
                size_t bytes = 0;
                if (!rg || !tt::checked_mul((size_t)c, sizeof(DISPID), &bytes) || !tt_mem_writable(rg, bytes)) return E_POINTER;
                for (UINT i = 0; i < c; i++) rg[i] = -1;
            }
            return (HRESULT)0x80020006;
        }
        HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return (HRESULT)0x80020003; }
    };
    DispSub disp_;

public:
    PropertyPageObj(const GUID &clsid, const WCHAR *title) : clsid_(clsid), title_(title), disp_(this) {}
    ~PropertyPageObj()
    {
        page_site_.reset();
        objects_.clear();
        pthread_mutex_destroy(&mu_);
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IPropertyPage_m) {
            AddRef(); *ppv = static_cast<IPropertyPage_m *>(this); return S_OK;
        }
        if (giid == IID_IDispatch_m) {
            AddRef(); *ppv = static_cast<IDispatch *>(&disp_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) delete this;
        return (ULONG)r;
    }

    HRESULT WINAPI SetPageSite(tt::IUnknown *pPageSite) override
    {
        if (pPageSite && !probe_com_obj(pPageSite)) return E_INVALIDARG;
        auto next = make_com_ref(pPageSite, true);
        std::shared_ptr<tt::IUnknown> old;
        pthread_mutex_lock(&mu_);
        old = std::move(page_site_);
        page_site_ = std::move(next);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Activate(HWND, const RECT_m *pRect, BOOL) override
    {
        if (!pRect || !tt_mem_readable(pRect, sizeof(RECT_m))) return E_POINTER;
        pthread_mutex_lock(&mu_); active_ = true; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Deactivate() override
    {
        pthread_mutex_lock(&mu_); active_ = false; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetPageInfo(PROPPAGEINFO_m *pPageInfo) override
    {
        if (!pPageInfo || !tt_mem_writable(pPageInfo, sizeof(PROPPAGEINFO_m))) return E_POINTER;
        if (pPageInfo->cb != 0 && pPageInfo->cb < sizeof(PROPPAGEINFO_m)) return E_INVALIDARG;
        pPageInfo->cb = sizeof(PROPPAGEINFO_m);
        pPageInfo->pszTitle = tt_co_wcsdup(title_);
        pPageInfo->size = { 320, 240 };
        pPageInfo->pszDocString = nullptr;
        pPageInfo->pszHelpFile = nullptr;
        pPageInfo->dwHelpContext = 0;
        return pPageInfo->pszTitle ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI SetObjects(ULONG cObjects, tt::IUnknown **ppUnk) override
    {
        if (cObjects > 1024) return E_INVALIDARG;
        std::vector<std::shared_ptr<tt::IUnknown>> next;
        if (cObjects > 0) {
            size_t bytes = 0;
            if (!ppUnk || !tt::checked_mul((size_t)cObjects, sizeof(tt::IUnknown *), &bytes) ||
                !tt_mem_readable(ppUnk, bytes)) return E_POINTER;
            next.reserve(cObjects);
            for (ULONG i = 0; i < cObjects; i++) {
                tt::IUnknown *u = ppUnk[i];
                if (u && !probe_com_obj(u)) return E_INVALIDARG;
                next.push_back(make_com_ref(u, true));
            }
        }
        std::vector<std::shared_ptr<tt::IUnknown>> old;
        pthread_mutex_lock(&mu_);
        old.swap(objects_);
        objects_.swap(next);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Show(UINT) override { return S_OK; }
    HRESULT WINAPI Move(const RECT_m *pRect) override
    {
        if (!pRect || !tt_mem_readable(pRect, sizeof(RECT_m))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI IsPageDirty() override
    {
        pthread_mutex_lock(&mu_); bool d = dirty_; pthread_mutex_unlock(&mu_);
        return d ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Apply() override
    {
        pthread_mutex_lock(&mu_); dirty_ = false; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Help(const WCHAR *) override { return E_NOTIMPL; }
    HRESULT WINAPI TranslateAccelerator(MSG_m *) override { return S_FALSE; }
};

/* ================================================================== 9. DwnBindInfoObj & GenericWebObj */

class DwnBindInfoObj final : public IInternetBindInfo_m {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::shared_ptr<tt::IUnknown> site_;

    struct PersistSub final : public IPersist_m {
        DwnBindInfoObj *o_;
        explicit PersistSub(DwnBindInfoObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetClassID(GUID *pClassID) override
        {
            if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_POINTER;
            *pClassID = CLSID_CDwnBindInfo;
            return S_OK;
        }
    };
    struct SiteSub final : public IObjectWithSite_m {
        DwnBindInfoObj *o_;
        explicit SiteSub(DwnBindInfoObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI SetSite(tt::IUnknown *s) override
        {
            if (s && !probe_com_obj(s)) return E_INVALIDARG;
            auto next = make_com_ref(s, true);
            std::shared_ptr<tt::IUnknown> old;
            pthread_mutex_lock(&o_->mu_); old = std::move(o_->site_); o_->site_ = std::move(next); pthread_mutex_unlock(&o_->mu_);
            return S_OK;
        }
        HRESULT WINAPI GetSite(const GUID &riid, void **ppv) override
        {
            HRESULT err = E_NOINTERFACE;
            GUID giid{};
            if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
            pthread_mutex_lock(&o_->mu_); auto keep = o_->site_; pthread_mutex_unlock(&o_->mu_);
            return keep ? keep->QueryInterface(giid, ppv) : E_FAIL;
        }
    };
    PersistSub persist_;
    SiteSub    site_sub_;

public:
    DwnBindInfoObj() : persist_(this), site_sub_(this) {}
    ~DwnBindInfoObj() { site_.reset(); pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IInternetBindInfo_m) {
            AddRef(); *ppv = static_cast<IInternetBindInfo_m *>(this); return S_OK;
        }
        if (giid == IID_IPersist_m) {
            AddRef(); *ppv = static_cast<IPersist_m *>(&persist_); return S_OK;
        }
        if (giid == IID_IObjectWithSite_m) {
            AddRef(); *ppv = static_cast<IObjectWithSite_m *>(&site_sub_); return S_OK;
        }
        return tt_p2_web_bsc_qi(this, 0, nullptr, giid, ppv);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI GetBindInfo(DWORD *grfBINDF, void *pbindinfo) override
    {
        if (!grfBINDF || !tt_mem_writable(grfBINDF, sizeof(DWORD))) return E_POINTER;
        *grfBINDF = 0;
        if (pbindinfo && tt_mem_readable(pbindinfo, sizeof(ULONG))) {
            ULONG cb = 0;
            memcpy(&cb, pbindinfo, sizeof cb);
            if (cb >= sizeof(ULONG) && cb <= 1024 && tt_mem_writable(pbindinfo, cb)) {
                memset(pbindinfo, 0, cb);
                memcpy(pbindinfo, &cb, sizeof cb);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI GetBindString(ULONG, WCHAR **ppwzStr, ULONG cEl, ULONG *pcElFetched) override
    {
        if (pcElFetched && !tt_mem_writable(pcElFetched, sizeof(ULONG))) return E_POINTER;
        if (cEl > 0 && ppwzStr) {
            if (!tt_mem_writable(ppwzStr, sizeof(WCHAR *))) return E_POINTER;
            *ppwzStr = nullptr;
        }
        if (pcElFetched) *pcElFetched = 0;
        return E_NOTIMPL;
    }
};

class GenericWebObj final : public IDispatch {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    GUID clsid_;
    std::shared_ptr<tt::IUnknown> site_;

    struct PersistSub final : public IPersist_m {
        GenericWebObj *o_;
        explicit PersistSub(GenericWebObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetClassID(GUID *pClassID) override
        {
            if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_POINTER;
            *pClassID = o_->clsid_;
            return S_OK;
        }
    };
    struct SiteSub final : public IObjectWithSite_m {
        GenericWebObj *o_;
        explicit SiteSub(GenericWebObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI SetSite(tt::IUnknown *s) override
        {
            if (s && !probe_com_obj(s)) return E_INVALIDARG;
            auto next = make_com_ref(s, true);
            std::shared_ptr<tt::IUnknown> old;
            pthread_mutex_lock(&o_->mu_); old = std::move(o_->site_); o_->site_ = std::move(next); pthread_mutex_unlock(&o_->mu_);
            return S_OK;
        }
        HRESULT WINAPI GetSite(const GUID &riid, void **ppv) override
        {
            HRESULT err = E_NOINTERFACE;
            GUID giid{};
            if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
            pthread_mutex_lock(&o_->mu_); auto keep = o_->site_; pthread_mutex_unlock(&o_->mu_);
            return keep ? keep->QueryInterface(giid, ppv) : E_FAIL;
        }
    };
    struct CmdSub final : public IOleCommandTarget_m {
        GenericWebObj *o_;
        explicit CmdSub(GenericWebObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI QueryStatus(const GUID *, ULONG cCmds, OLECMD_m *prgCmds, OLECMDTEXT_m *) override
        {
            if (!prgCmds || cCmds == 0) return E_INVALIDARG;
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)cCmds, sizeof(OLECMD_m), &bytes) || !tt_mem_writable(prgCmds, bytes)) return E_POINTER;
            for (ULONG i = 0; i < cCmds; i++) prgCmds[i].cmdf = 0;
            return S_OK;
        }
        HRESULT WINAPI Exec(const GUID *, DWORD, DWORD, VARIANT *, VARIANT *out) override
        {
            if (out && tt_mem_writable(out, sizeof(VARIANT))) tt_VariantInit(out);
            return OLECMDERR_E_NOTSUPPORTED_m;
        }
    };
    struct IClassFactory_m : tt::IUnknown {
        virtual HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **ppv) = 0;
        virtual HRESULT WINAPI LockServer(BOOL fLock) = 0;
    };
    struct ClassFactorySub final : public IClassFactory_m {
        GenericWebObj *o_;
        explicit ClassFactorySub(GenericWebObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI CreateInstance(tt::IUnknown *, const GUID &, void **ppv) override
        {
            if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
            *ppv = nullptr;
            return E_NOTIMPL;
        }
        HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
    };
    PersistSub      persist_;
    SiteSub         site_sub_;
    CmdSub          cmd_sub_;
    ClassFactorySub cf_sub_;

public:
    explicit GenericWebObj(const GUID &clsid) : clsid_(clsid), persist_(this), site_sub_(this), cmd_sub_(this), cf_sub_(this) {}
    ~GenericWebObj() { site_.reset(); pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        const bool no_disp = (clsid_ == CLSID_IEFrame_Internet || clsid_ == CLSID_IntDitherer ||
                              clsid_ == CLSID_CRecalcEngine || clsid_ == CLSID_TridentAPI ||
                              clsid_ == CLSID_CoBMPFilter || clsid_ == CLSID_CHtmlComponentConstructor);
        const bool no_persist = (clsid_ == CLSID_IntDitherer || clsid_ == CLSID_CRecalcEngine ||
                                 clsid_ == CLSID_TridentAPI || clsid_ == CLSID_CoBMPFilter ||
                                 clsid_ == CLSID_CHtmlComponentConstructor);
        if (giid == IID_IUnknown || (!no_disp && giid == IID_IDispatch_m)) {
            AddRef(); *ppv = static_cast<IDispatch *>(this); return S_OK;
        }
        if (giid == IID_IClassFactory && clsid_ == CLSID_CHtmlComponentConstructor) {
            AddRef(); *ppv = static_cast<IClassFactory_m *>(&cf_sub_); return S_OK;
        }
        if (!no_persist && giid == IID_IPersist_m) {
            AddRef(); *ppv = static_cast<IPersist_m *>(&persist_); return S_OK;
        }
        if (giid == IID_IObjectWithSite_m) {
            AddRef(); *ppv = static_cast<IObjectWithSite_m *>(&site_sub_); return S_OK;
        }
        if (giid == IID_IOleCommandTarget_m) {
            AddRef(); *ppv = static_cast<IOleCommandTarget_m *>(&cmd_sub_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 0; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **t) override { if (t && tt_mem_writable(t, sizeof(ITypeInfo *))) *t = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWNNAME; }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }
};

/* ================================================================== Factory helpers */

template <const GUID *Clsid>
static HRESULT create_html_doc(const GUID &iid, void **out)
{
    auto *obj = new (std::nothrow) HtmlDocumentObj(*Clsid);
    if (!obj) { if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr; return E_OUTOFMEMORY; }
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

struct IClassFactory_m : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};

class ProtoClassFactory final : public tt::Com<ProtoClassFactory, IClassFactory_m> {
    ProtoKind kind_;
    struct CfInfoSub final : public IInternetProtocolInfo_m {
        ProtoClassFactory *o_;
        explicit CfInfoSub(ProtoClassFactory *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI ParseUrl(const WCHAR *pwzUrl, DWORD ParseAction, DWORD,
                                WCHAR *pwzResult, DWORD cchResult, DWORD *pcchResult, DWORD dwReserved) override
        {
            return mshtml_proto_parse_url(o_->kind_, pwzUrl, ParseAction, pwzResult, cchResult, pcchResult, dwReserved);
        }
        HRESULT WINAPI CombineUrl(const WCHAR *, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD *, DWORD) override
        {
            return mshtml_proto_combine_url();
        }
        HRESULT WINAPI CompareUrl(const WCHAR *, const WCHAR *, DWORD) override
        {
            return mshtml_proto_compare_url();
        }
        HRESULT WINAPI QueryInfo(const WCHAR *, DWORD QueryOption, DWORD,
                                 void *pBuffer, DWORD cbBuffer, DWORD *pcbBuf, DWORD dwReserved) override
        {
            return mshtml_proto_query_info(o_->kind_, QueryOption, pBuffer, cbBuffer, pcbBuf, dwReserved);
        }
    };
    CfInfoSub info_;
public:
    explicit ProtoClassFactory(ProtoKind k) : kind_(k), info_(this) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IClassFactory) {
            AddRef(); *ppv = static_cast<IClassFactory_m *>(this); return S_OK;
        }
        if (giid == IID_IInternetProtocolInfo_m &&
            (kind_ == ProtoKind::About || kind_ == ProtoKind::Res || kind_ == ProtoKind::Js)) {
            AddRef(); *ppv = static_cast<IInternetProtocolInfo_m *>(&info_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        GUID giid = *piid;
        if (outer && !(giid == IID_IUnknown)) {
            if (kind_ == ProtoKind::About || kind_ == ProtoKind::Res || kind_ == ProtoKind::Js)
                return E_INVALIDARG;
            return (HRESULT)0x80040110u /* CLASS_E_NOAGGREGATION */;
        }
        auto *obj = new (std::nothrow) ProtocolObj(kind_);
        if (!obj) return E_OUTOFMEMORY;
        if (outer) {
            obj->set_outer(outer);
            *out = obj->inner_unknown();
            return S_OK;
        }
        HRESULT hr = obj->QueryInterface(giid, out);
        obj->Release();
        return hr;
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};

template <ProtoKind K>
static HRESULT create_proto_cf(const GUID &iid, void **out)
{
    auto *cf = new (std::nothrow) ProtoClassFactory(K);
    if (!cf) { if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr; return E_OUTOFMEMORY; }
    HRESULT hr = cf->QueryInterface(iid, out);
    cf->Release();
    return hr;
}

template <ProtoKind K>
static HRESULT create_proto(const GUID &iid, void **out)
{
    auto *obj = new (std::nothrow) ProtocolObj(K);
    if (!obj) { if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr; return E_OUTOFMEMORY; }
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

template <class Obj>
static HRESULT create_simple(const GUID &iid, void **out)
{
    auto *obj = new (std::nothrow) Obj();
    if (!obj) { if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr; return E_OUTOFMEMORY; }
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

template <const GUID *Clsid>
static HRESULT create_generic(const GUID &iid, void **out)
{
    auto *obj = new (std::nothrow) GenericWebObj(*Clsid);
    if (!obj) { if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr; return E_OUTOFMEMORY; }
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

static const WCHAR kPropAnchor[]   = { 'A','n','c','h','o','r',' ','P','r','o','p','e','r','t','i','e','s', 0 };
static const WCHAR kPropBg[]       = { 'B','a','c','k','g','r','o','u','n','d',' ','P','r','o','p','e','r','t','i','e','s', 0 };
static const WCHAR kPropCDAnchor[] = { 'C','D',' ','A','n','c','h','o','r',' ','P','r','o','p','e','r','t','i','e','s', 0 };
static const WCHAR kPropCDGen[]    = { 'G','e','n','e','r','i','c',' ','P','r','o','p','e','r','t','i','e','s', 0 };
static const WCHAR kPropDoc[]      = { 'D','o','c','u','m','e','n','t',' ','P','r','o','p','e','r','t','i','e','s', 0 };
static const WCHAR kPropImg[]      = { 'I','m','a','g','e',' ','P','r','o','p','e','r','t','i','e','s', 0 };
static const WCHAR kPropStyle[]    = { 'I','n','l','i','n','e',' ','S','t','y','l','e',' ','P','r','o','p','e','r','t','i','e','s', 0 };

template <const GUID *Clsid, const WCHAR *Title>
static HRESULT create_prop_page(const GUID &iid, void **out)
{
    auto *obj = new (std::nothrow) PropertyPageObj(*Clsid, Title);
    if (!obj) { if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr; return E_OUTOFMEMORY; }
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

} // namespace tt_p2_mshtml

HRESULT tt_p2_mshtml_create_xmlview(const GUID &iid, void **out)
{
    auto *obj = new (std::nothrow) tt_p2_mshtml::HtmlDocumentObj(tt_p2_mshtml::CLSID_XMLView_m, true);
    if (!obj) { if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr; return E_OUTOFMEMORY; }
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

namespace tt_p2_mshtml {

/* ================================================================== DllGetClassObject dispatch tables */

static const GUID *const kMshtmlClsids[] = {
    &CLSID_AboutProtocol, &CLSID_CAnchorBrowsePropertyPage, &CLSID_CBackgroundPropertyPage,
    &CLSID_CCDAnchorPropertyPage, &CLSID_CCDGenericPropertyPage, &CLSID_CDocBrowsePropertyPage,
    &CLSID_CDwnBindInfo, &CLSID_CHiFiUses, &CLSID_CHtmlComponentConstructor,
    &CLSID_CImageBrowsePropertyPage, &CLSID_CInlineStylePropertyPage, &CLSID_CPeerHandler,
    &CLSID_CRecalcEngine, &CLSID_CSvrOMUses, &CLSID_CoBMPFilter, &CLSID_CrSource,
    &CLSID_ExternalFrameworkSite, &CLSID_HTADocument, &CLSID_HTMLDocument,
    &CLSID_HTMLLoadOptions, &CLSID_HTMLPluginDocument, &CLSID_HTMLPopup, &CLSID_HTMLPopupDoc,
    &CLSID_HTMLServerDoc, &CLSID_IImgCtx, &CLSID_IntDitherer, &CLSID_JSProtocol,
    &CLSID_MHTMLDocument, &CLSID_MailtoProtocol, &CLSID_ResProtocol, &CLSID_SVGDocumentClass,
    &CLSID_Scriptlet, &CLSID_SysimageProtocol, &CLSID_TridentAPI, &CLSID_XHTMLDocumentClass,
};

static HRESULT dll_gco_for_list(const GUID *rclsid, const GUID *riid, void **ppv,
                                const GUID *const *list, size_t count)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_INVALIDARG;
    *ppv = nullptr;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    bool found = false;
    for (size_t i = 0; i < count; i++) {
        if (*rclsid == *list[i]) { found = true; break; }
    }
    if (!found) return CLASS_E_CLASSNOTAVAIL_m;
    HRESULT hr = tt_com_builtin_class_object(*rclsid, *riid, ppv);
    return (hr == REGDB_E_CLASSNOTREG) ? CLASS_E_CLASSNOTAVAIL_m : hr;
}

} // namespace tt_p2_mshtml

/* ================================================================== Cross-TU DllGetClassObject hooks (used by p2_web_ext.cpp) */

HRESULT tt_p2_mshtml_dll_get_class_object(const GUID *rclsid, const GUID *riid, void **ppv)
{
    return tt_p2_mshtml::dll_gco_for_list(rclsid, riid, ppv, tt_p2_mshtml::kMshtmlClsids,
                                          sizeof(tt_p2_mshtml::kMshtmlClsids) / sizeof(tt_p2_mshtml::kMshtmlClsids[0]));
}

HRESULT tt_p2_iertutil_dll_get_class_object(const GUID *rclsid, const GUID *riid, void **ppv)
{
    static const GUID *const kList[] = { &tt_p2_mshtml::CLSID_CUri };
    return tt_p2_mshtml::dll_gco_for_list(rclsid, riid, ppv, kList, 1);
}

HRESULT tt_p2_ieframe_dll_get_class_object(const GUID *rclsid, const GUID *riid, void **ppv)
{
    /* Allowlist of ieframe CLSIDs (Internet + shared shdocvw/ieframe + WebBrowser/IE/UrlHistory/TaskbarList) */
    static const GUID kCScriptErrorList       = { 0xEFD01300, 0x160F, 0x11D2, { 0xBB,0x2E, 0x00,0x80,0x5F,0xF7,0xEF,0xCA } };
    static const GUID kSearchAssistantOC      = { 0xB45FF030, 0x4447, 0x11D2, { 0x85,0xDE, 0x00,0xC0,0x4F,0xA3,0x5C,0x89 } };
    static const GUID kShellBrowserWindow     = { 0xC08AFD90, 0xF2A1, 0x11D1, { 0x84,0x55, 0x00,0xA0,0xC9,0x1F,0x38,0x80 } };
    static const GUID kShellNameSpace         = { 0x55136805, 0xB2DE, 0x11D1, { 0xB9,0xF2, 0x00,0xA0,0xC9,0x8B,0xC5,0x47 } };
    static const GUID kShellSearchAssistantOC = { 0x2E71FD0F, 0xAAB1, 0x42C0, { 0x91,0x46, 0x6D,0x2C,0x4E,0xDC,0xF0,0x7D } };
    static const GUID kShellShellNameSpace    = { 0x2F2F1F96, 0x2BC1, 0x4B1C, { 0xBE,0x28, 0xEA,0x37,0x74,0xF4,0x67,0x6A } };
    static const GUID kShellUIHelper          = { 0x64AB4BB7, 0x111E, 0x11D1, { 0x8F,0x79, 0x00,0xC0,0x4F,0xC2,0xFB,0xE1 } };
    static const GUID kWebBrowser             = { 0x8856F961, 0x340A, 0x11D0, { 0xA9,0x6B, 0x00,0xC0,0x4F,0xD7,0x05,0xA2 } };
    static const GUID kWebBrowserV1           = { 0xEAB22AC3, 0x30C1, 0x11CF, { 0xA7,0xEB, 0x00,0x00,0xC0,0x5B,0xAE,0x0B } };
    static const GUID kInternetExplorer       = { 0x0002DF01, 0x0000, 0x0000, { 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46 } };
    static const GUID kCUrlHistory            = { 0x3C374A40, 0xBAE4, 0x11CF, { 0xBF,0x7D, 0x00,0xAA,0x00,0x69,0x46,0xEE } };
    static const GUID kTaskbarList            = { 0x56FDF344, 0xFD6D, 0x11D0, { 0x95,0x8A, 0x00,0x60,0x97,0xC9,0xA0,0x90 } };
    static const GUID *const kList[] = {
        &tt_p2_mshtml::CLSID_IEFrame_Internet,
        &kCScriptErrorList, &kSearchAssistantOC, &kShellBrowserWindow, &kShellNameSpace,
        &kShellSearchAssistantOC, &kShellShellNameSpace, &kShellUIHelper,
        &kWebBrowser, &kWebBrowserV1, &kInternetExplorer, &kCUrlHistory, &kTaskbarList,
    };
    return tt_p2_mshtml::dll_gco_for_list(rclsid, riid, ppv, kList, sizeof(kList) / sizeof(kList[0]));
}

/* ================================================================== Register ALL 45 Unique COM Classes */

/* 1. ieframe (1 — ONLY Internet; 7 shared shdocvw/ieframe CLSIDs are registered by Topic 484) */
TT_COM_CLASS(ieframe_Internet,                tt_p2_mshtml::CLSID_IEFrame_Internet,         tt_p2_mshtml::create_generic<&tt_p2_mshtml::CLSID_IEFrame_Internet>)

/* 2. iertutil (1) */
TT_COM_CLASS(iertutil_CUri,                   tt_p2_mshtml::CLSID_CUri,                     tt_p2_mshtml::create_simple<tt_p2_mshtml::CUriObj>)

/* 3-10. urlmon (8) */
TT_COM_CLASS(urlmon_CdlProtocol,              tt_p2_mshtml::CLSID_CdlProtocol,              tt_p2_mshtml::create_proto<tt_p2_mshtml::ProtoKind::Cdl>)
TT_COM_CLASS(urlmon_DeCompMimeFilter,         tt_p2_mshtml::CLSID_DeCompMimeFilter,         tt_p2_mshtml::create_proto<tt_p2_mshtml::ProtoKind::DeCompFilter>)
TT_COM_CLASS(urlmon_FileProtocol,             tt_p2_mshtml::CLSID_FileProtocol,             tt_p2_mshtml::create_proto<tt_p2_mshtml::ProtoKind::File>)
TT_COM_CLASS(urlmon_FtpProtocol,              tt_p2_mshtml::CLSID_FtpProtocol,              tt_p2_mshtml::create_proto<tt_p2_mshtml::ProtoKind::Ftp>)
TT_COM_CLASS(urlmon_GopherProtocol,           tt_p2_mshtml::CLSID_GopherProtocol,           tt_p2_mshtml::create_proto<tt_p2_mshtml::ProtoKind::Gopher>)
TT_COM_CLASS(urlmon_HttpProtocol,             tt_p2_mshtml::CLSID_HttpProtocol,             tt_p2_mshtml::create_proto<tt_p2_mshtml::ProtoKind::Http>)
TT_COM_CLASS(urlmon_HttpsProtocol,            tt_p2_mshtml::CLSID_HttpsProtocol,            tt_p2_mshtml::create_proto<tt_p2_mshtml::ProtoKind::Https>)
TT_COM_CLASS(urlmon_MkProtocol,               tt_p2_mshtml::CLSID_MkProtocol,               tt_p2_mshtml::create_proto<tt_p2_mshtml::ProtoKind::Mk>)
extern void tt_com_register_class_object(const GUID *clsid, tt_com_factory get_obj);
__attribute__((constructor)) static void reg_urlmon_proto_factories(void)
{
    tt_com_register_class_object(&tt_p2_mshtml::CLSID_FileProtocol,  tt_p2_mshtml::create_proto_cf<tt_p2_mshtml::ProtoKind::File>);
    tt_com_register_class_object(&tt_p2_mshtml::CLSID_FtpProtocol,   tt_p2_mshtml::create_proto_cf<tt_p2_mshtml::ProtoKind::Ftp>);
    tt_com_register_class_object(&tt_p2_mshtml::CLSID_HttpProtocol,  tt_p2_mshtml::create_proto_cf<tt_p2_mshtml::ProtoKind::Http>);
    tt_com_register_class_object(&tt_p2_mshtml::CLSID_HttpsProtocol, tt_p2_mshtml::create_proto_cf<tt_p2_mshtml::ProtoKind::Https>);
    tt_com_register_class_object(&tt_p2_mshtml::CLSID_MkProtocol,    tt_p2_mshtml::create_proto_cf<tt_p2_mshtml::ProtoKind::Mk>);
    tt_com_register_class_object(&tt_p2_mshtml::CLSID_AboutProtocol, tt_p2_mshtml::create_proto_cf<tt_p2_mshtml::ProtoKind::About>);
    tt_com_register_class_object(&tt_p2_mshtml::CLSID_ResProtocol,   tt_p2_mshtml::create_proto_cf<tt_p2_mshtml::ProtoKind::Res>);
    tt_com_register_class_object(&tt_p2_mshtml::CLSID_JSProtocol,    tt_p2_mshtml::create_proto_cf<tt_p2_mshtml::ProtoKind::Js>);
}
TT_COM_CLASS(urlmon_PersistentZoneIdentifier, tt_p2_mshtml::CLSID_PersistentZoneIdentifier, tt_p2_mshtml::create_simple<tt_p2_mshtml::PersistentZoneIdentifierObj>)

/* 11-45. mshtml (35) */
TT_COM_CLASS(mshtml_AboutProtocol,             tt_p2_mshtml::CLSID_AboutProtocol,             tt_p2_mshtml::create_proto<tt_p2_mshtml::ProtoKind::About>)
TT_COM_CLASS(mshtml_CAnchorBrowsePropertyPage, tt_p2_mshtml::CLSID_CAnchorBrowsePropertyPage, (tt_p2_mshtml::create_prop_page<&tt_p2_mshtml::CLSID_CAnchorBrowsePropertyPage, tt_p2_mshtml::kPropAnchor>))
TT_COM_CLASS(mshtml_CBackgroundPropertyPage,   tt_p2_mshtml::CLSID_CBackgroundPropertyPage,   (tt_p2_mshtml::create_prop_page<&tt_p2_mshtml::CLSID_CBackgroundPropertyPage, tt_p2_mshtml::kPropBg>))
TT_COM_CLASS(mshtml_CCDAnchorPropertyPage,     tt_p2_mshtml::CLSID_CCDAnchorPropertyPage,     (tt_p2_mshtml::create_prop_page<&tt_p2_mshtml::CLSID_CCDAnchorPropertyPage, tt_p2_mshtml::kPropCDAnchor>))
TT_COM_CLASS(mshtml_CCDGenericPropertyPage,    tt_p2_mshtml::CLSID_CCDGenericPropertyPage,    (tt_p2_mshtml::create_prop_page<&tt_p2_mshtml::CLSID_CCDGenericPropertyPage, tt_p2_mshtml::kPropCDGen>))
TT_COM_CLASS(mshtml_CDocBrowsePropertyPage,    tt_p2_mshtml::CLSID_CDocBrowsePropertyPage,    (tt_p2_mshtml::create_prop_page<&tt_p2_mshtml::CLSID_CDocBrowsePropertyPage, tt_p2_mshtml::kPropDoc>))
TT_COM_CLASS(mshtml_CDwnBindInfo,              tt_p2_mshtml::CLSID_CDwnBindInfo,              tt_p2_mshtml::create_simple<tt_p2_mshtml::DwnBindInfoObj>)
TT_COM_CLASS(mshtml_CHiFiUses,                 tt_p2_mshtml::CLSID_CHiFiUses,                 tt_p2_mshtml::create_generic<&tt_p2_mshtml::CLSID_CHiFiUses>)
TT_COM_CLASS(mshtml_CHtmlComponentConstructor, tt_p2_mshtml::CLSID_CHtmlComponentConstructor, tt_p2_mshtml::create_generic<&tt_p2_mshtml::CLSID_CHtmlComponentConstructor>)
TT_COM_CLASS(mshtml_CImageBrowsePropertyPage,  tt_p2_mshtml::CLSID_CImageBrowsePropertyPage,  (tt_p2_mshtml::create_prop_page<&tt_p2_mshtml::CLSID_CImageBrowsePropertyPage, tt_p2_mshtml::kPropImg>))
TT_COM_CLASS(mshtml_CInlineStylePropertyPage,  tt_p2_mshtml::CLSID_CInlineStylePropertyPage,  (tt_p2_mshtml::create_prop_page<&tt_p2_mshtml::CLSID_CInlineStylePropertyPage, tt_p2_mshtml::kPropStyle>))
TT_COM_CLASS(mshtml_CPeerHandler,              tt_p2_mshtml::CLSID_CPeerHandler,              tt_p2_mshtml::create_generic<&tt_p2_mshtml::CLSID_CPeerHandler>)
TT_COM_CLASS(mshtml_CRecalcEngine,             tt_p2_mshtml::CLSID_CRecalcEngine,             tt_p2_mshtml::create_generic<&tt_p2_mshtml::CLSID_CRecalcEngine>)
TT_COM_CLASS(mshtml_CSvrOMUses,                tt_p2_mshtml::CLSID_CSvrOMUses,                tt_p2_mshtml::create_generic<&tt_p2_mshtml::CLSID_CSvrOMUses>)
TT_COM_CLASS(mshtml_CoBMPFilter,               tt_p2_mshtml::CLSID_CoBMPFilter,               tt_p2_mshtml::create_generic<&tt_p2_mshtml::CLSID_CoBMPFilter>)
TT_COM_CLASS(mshtml_CrSource,                  tt_p2_mshtml::CLSID_CrSource,                  tt_p2_mshtml::create_generic<&tt_p2_mshtml::CLSID_CrSource>)
TT_COM_CLASS(mshtml_ExternalFrameworkSite,     tt_p2_mshtml::CLSID_ExternalFrameworkSite,     tt_p2_mshtml::create_generic<&tt_p2_mshtml::CLSID_ExternalFrameworkSite>)
TT_COM_CLASS(mshtml_HTADocument,               tt_p2_mshtml::CLSID_HTADocument,               tt_p2_mshtml::create_html_doc<&tt_p2_mshtml::CLSID_HTADocument>)
TT_COM_CLASS(mshtml_HTMLDocument,              tt_p2_mshtml::CLSID_HTMLDocument,              tt_p2_mshtml::create_html_doc<&tt_p2_mshtml::CLSID_HTMLDocument>)
TT_COM_CLASS(mshtml_HTMLLoadOptions,           tt_p2_mshtml::CLSID_HTMLLoadOptions,           tt_p2_mshtml::create_simple<tt_p2_mshtml::HtmlLoadOptionsObj>)
TT_COM_CLASS(mshtml_HTMLPluginDocument,        tt_p2_mshtml::CLSID_HTMLPluginDocument,        tt_p2_mshtml::create_html_doc<&tt_p2_mshtml::CLSID_HTMLPluginDocument>)
TT_COM_CLASS(mshtml_HTMLPopup,                 tt_p2_mshtml::CLSID_HTMLPopup,                 tt_p2_mshtml::create_simple<tt_p2_mshtml::HtmlPopupObj>)
TT_COM_CLASS(mshtml_HTMLPopupDoc,              tt_p2_mshtml::CLSID_HTMLPopupDoc,              tt_p2_mshtml::create_html_doc<&tt_p2_mshtml::CLSID_HTMLPopupDoc>)
TT_COM_CLASS(mshtml_HTMLServerDoc,             tt_p2_mshtml::CLSID_HTMLServerDoc,             tt_p2_mshtml::create_html_doc<&tt_p2_mshtml::CLSID_HTMLServerDoc>)
TT_COM_CLASS(mshtml_IImgCtx,                   tt_p2_mshtml::CLSID_IImgCtx,                   tt_p2_mshtml::create_simple<tt_p2_mshtml::ImgCtxObj>)
TT_COM_CLASS(mshtml_IntDitherer,               tt_p2_mshtml::CLSID_IntDitherer,               tt_p2_mshtml::create_generic<&tt_p2_mshtml::CLSID_IntDitherer>)
TT_COM_CLASS(mshtml_JSProtocol,                tt_p2_mshtml::CLSID_JSProtocol,                tt_p2_mshtml::create_proto<tt_p2_mshtml::ProtoKind::Js>)
TT_COM_CLASS(mshtml_MHTMLDocument,             tt_p2_mshtml::CLSID_MHTMLDocument,             tt_p2_mshtml::create_html_doc<&tt_p2_mshtml::CLSID_MHTMLDocument>)
TT_COM_CLASS(mshtml_MailtoProtocol,            tt_p2_mshtml::CLSID_MailtoProtocol,            tt_p2_mshtml::create_proto<tt_p2_mshtml::ProtoKind::Mailto>)
TT_COM_CLASS(mshtml_ResProtocol,               tt_p2_mshtml::CLSID_ResProtocol,               tt_p2_mshtml::create_proto<tt_p2_mshtml::ProtoKind::Res>)
TT_COM_CLASS(mshtml_SVGDocumentClass,          tt_p2_mshtml::CLSID_SVGDocumentClass,          tt_p2_mshtml::create_html_doc<&tt_p2_mshtml::CLSID_SVGDocumentClass>)
TT_COM_CLASS(mshtml_Scriptlet,                 tt_p2_mshtml::CLSID_Scriptlet,                 tt_p2_mshtml::create_html_doc<&tt_p2_mshtml::CLSID_Scriptlet>)
TT_COM_CLASS(mshtml_SysimageProtocol,          tt_p2_mshtml::CLSID_SysimageProtocol,          tt_p2_mshtml::create_proto<tt_p2_mshtml::ProtoKind::Sysimage>)
TT_COM_CLASS(mshtml_TridentAPI,                tt_p2_mshtml::CLSID_TridentAPI,                tt_p2_mshtml::create_generic<&tt_p2_mshtml::CLSID_TridentAPI>)
TT_COM_CLASS(mshtml_XHTMLDocumentClass,        tt_p2_mshtml::CLSID_XHTMLDocumentClass,        tt_p2_mshtml::create_html_doc<&tt_p2_mshtml::CLSID_XHTMLDocumentClass>)

__attribute__((constructor)) static void tt_p2_mshtml_reg_progids(void)
{
    tt_com_register_progid("htmlfile",                 &tt_p2_mshtml::CLSID_HTMLDocument);
    tt_com_register_progid("HTMLDocument",             &tt_p2_mshtml::CLSID_HTMLDocument);
    tt_com_register_progid("MSHTML.HTMLDocument",      &tt_p2_mshtml::CLSID_HTMLDocument);
    tt_com_register_progid("htafile",                  &tt_p2_mshtml::CLSID_HTADocument);
    tt_com_register_progid("mhtmlfile",                &tt_p2_mshtml::CLSID_MHTMLDocument);
    tt_com_register_progid("svgfile",                  &tt_p2_mshtml::CLSID_SVGDocumentClass);
    tt_com_register_progid("xhtmlfile",                &tt_p2_mshtml::CLSID_XHTMLDocumentClass);
    tt_com_register_progid("IImgCtx",                  &tt_p2_mshtml::CLSID_IImgCtx);
    tt_com_register_progid("PersistentZoneIdentifier", &tt_p2_mshtml::CLSID_PersistentZoneIdentifier);
}
