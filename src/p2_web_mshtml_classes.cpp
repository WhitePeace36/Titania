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
#include "com_server.h"
extern void tt_com_mta_retire_drop(bool drain_now);
extern void tt_com_mta_drain_retired(void);
#include "oleauto.h"
#include "p2_web_ifaces.h"
#include "mshtml_internal.h"
#include "mshtml_text.h"
#include "com_moniker.h"
#include "util/com_cold.h"
#include "util/str_conv.h"
#include "util/io_threads.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/com_cold.h"
#include "util/istream_read.h"
#include "util/host_io.h"
#include "util/peek_len.h"
/* Non-COMDAT wrappers so tt_peek_table relocs stay out of COMDAT class methods (H32-AV-05). */
template <typename T>
static inline bool p2m_poke(T *dst, T val) { return tt_probe_poke_copy(dst, &val, sizeof(val)); }
static inline bool p2m_peek_ptr(const void *src, void **out) { return tt_probe_peek_copy(out, src, sizeof(void *)); }
[[gnu::noinline, gnu::noipa, gnu::used, gnu::section(".text")]]
static bool p2m_poke_zero(void *dst, size_t n) { return tt_poke_zero(dst, n); }
#include "util/url_pct.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/code_ptr.h"
#include "util/plain_lock.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/retire_drain.h"
#include "util/retire_obj.h"
#include "util/fiber_tls.h"
#include "util/win_id.h"
#include "util/dib.h"
#include "util/file_url.h"
#include "util/k32_alloc.h"
#include "wic.h"

extern HANDLE tt_thread_create_native(void *start, void *arg, DWORD *err);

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
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

extern void tt_com_register_progid(const char *progid, const GUID *clsid); /* misc.cpp */
WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out); /* misc.cpp */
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
constexpr DWORD BINDF_ASYNCHRONOUS_m                = 0x00000001u;
constexpr DWORD BINDF_NEEDFILE_m                    = 0x00000040u;
constexpr DWORD BINDF_FROMURLMON_m                  = 0x00100000u;
constexpr DWORD PI_FORCE_ASYNC_m                    = 0x00000004u;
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

#define MSH_CACHED_API(dll, name) \
    ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })

template <class T>
struct MshPreallocAlloc {
    using value_type = T;
    void *mem;
    explicit MshPreallocAlloc(void *m) noexcept : mem(m) {}
    template <class U> MshPreallocAlloc(const MshPreallocAlloc<U> &o) noexcept : mem(o.mem) {}
    T *allocate(size_t) noexcept
    {
        static_assert(sizeof(T) <= 64 && alignof(T) <= alignof(max_align_t), "control block exceeds 64B");
        void *p = mem;
        mem = nullptr;
        return static_cast<T *>(p);
    }
    void deallocate(T *p, size_t) noexcept { free(p); }
    template <class U> bool operator==(const MshPreallocAlloc<U> &) const noexcept { return true; }
    template <class U> bool operator!=(const MshPreallocAlloc<U> &) const noexcept { return false; }
};

template <class T>
inline std::shared_ptr<T> make_com_ref(T *p, bool addref = true)
{
    if (!p) return {};
    void *cb = malloc(64);
    if (!cb) {
        if (!addref && !tt_unwind_ending) tt::com_release_safe(p);
        return {};
    }
    if (addref) {
        tt::UnwindUndo cb_u(cb, [](void *x) { free(x); });
        { tt::AppCall app; p->AddRef(); }
        cb_u.end();
    }
    return std::shared_ptr<T>(p, [](T *q) { if (q && !tt_unwind_ending) tt::com_release_safe(q); }, MshPreallocAlloc<char>(cb));
}

template <class Ptr>
static inline void drain_sp(Ptr &slot)
{
    if (slot) {
        Ptr tmp;
        tmp.swap(slot);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tmp.reset();
    }
}

template <class Derived, class I> class AggComDestroy : public I {
    struct InnerUnk final : tt::IUnknown {
        AggComDestroy *self_;
        explicit InnerUnk(AggComDestroy *s) : self_(s) {}
        HRESULT WINAPI __attribute__((no_stack_protector)) QueryInterface(const GUID &iid, void **out) override
        {
            GUID g{};
            if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
            if (g == IID_IUnknown) {
                self_->inner_addref();
                return tt_com_qi_publish_ref(out, static_cast<tt::IUnknown *>(this), static_cast<tt::IUnknown *>(this));
            }
            return static_cast<Derived *>(self_)->inner_qi(g, out);
        }
        ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return self_->inner_addref(); }
        ULONG WINAPI __attribute__((no_stack_protector)) Release() override { return self_->inner_release(); }
    };
    LONG refs_ = 1;
    tt::IUnknown *outer_ = nullptr;
    InnerUnk inner_{ this };
    static uintptr_t TT_COLD_FN __attribute__((no_stack_protector, visibility("hidden"))) release_cold(uintptr_t self, uintptr_t o_raw)
    {
        if (auto *o = reinterpret_cast<tt::IUnknown *>(o_raw))
            return tt::com_agg_cold<>::release(o);
        Derived::destroy(static_cast<Derived *>(reinterpret_cast<AggComDestroy *>(self)));
        return 0;
    }
public:
    void set_outer(tt::IUnknown *outer) { outer_ = outer; }
    tt::IUnknown *outer() const { return outer_; }
    tt::IUnknown *controlling_unknown() { return outer_ ? outer_ : static_cast<I *>(this); }
    tt::IUnknown *inner_unknown() { return &inner_; }
    ULONG __attribute__((always_inline)) inner_addref() { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG __attribute__((always_inline)) inner_release()
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) return (ULONG)TT_COLD_CALL(release_cold, this, 0);
        return (ULONG)r;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) QueryInterface(const GUID &iid, void **out) override
    {
        if (tt::IUnknown *o = outer_) return tt_com_outer_qi(o, tt_refiid_ptr(iid), out);
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        return static_cast<Derived *>(this)->inner_qi(g, out);
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override
    {
        if (tt::IUnknown *o = outer_; __builtin_expect(o != nullptr, 0))
            return (ULONG)TT_COLD_CALL(tt::com_agg_cold<>::addref, o, 0);
        return inner_addref();
    }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        tt::IUnknown *o = outer_;
        if (__builtin_expect(o == nullptr, 1)) {
            LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
            if (__builtin_expect(r != 0, 1)) return (ULONG)r;
        }
        return (ULONG)TT_COLD_CALL(release_cold, this, o);
    }
};

inline bool probe_com_obj(const void *p, size_t min_slots = 3)
{
    return tt_probe_com_iface(p, min_slots, true);
}

static inline void com_rel_m(void *p)
{
    tt::com_release_safe(static_cast<tt::IUnknown *>(p));
}

template <class T>
static inline void drop_pinned_sp(void *x)
{
    if (tt_unwind_ending) return;
    auto *h = static_cast<std::shared_ptr<T> *>(x);
    std::shared_ptr<T> local(std::move(*h));
    delete h;
}

template <class T>
static inline T *pin_sp(tt::CallRefs &refs, std::shared_ptr<T> &sp)
{
    if (!sp) return nullptr;
    T *p = sp.get();
    auto *h = new (std::nothrow) std::shared_ptr<T>(std::move(sp));
    if (!h) return nullptr;
    refs.hold(h, drop_pinned_sp<T>);
    return p;
}


static void free_guest_heap_m(void *p)
{
    if (p) tt_heap_free(p);
}

static WCHAR *stage_guest_wstr_m(tt::CallRefs &refs, const std::u16string &s)
{
    size_t bytes = (s.size() + 1) * sizeof(WCHAR);
    WCHAR *p = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
    p[s.size()] = 0;
    refs.hold(p, free_guest_heap_m);
    return p;
}

static WCHAR *stage_guest_wstr_m(tt::CallRefs &refs, const WCHAR *s)
{
    size_t len = 0;
    if (s) while (s[len]) len++;
    size_t bytes = (len + 1) * sizeof(WCHAR);
    WCHAR *p = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
    if (!p) return nullptr;
    if (len) memcpy(p, s, len * sizeof(WCHAR));
    p[len] = 0;
    refs.hold(p, free_guest_heap_m);
    return p;
}

static inline void free_excepinfo_m(EXCEPINFO &ei)
{
    if (ei.bstrSource) { tt_SysFreeString(ei.bstrSource); ei.bstrSource = nullptr; }
    if (ei.bstrDescription) { tt_SysFreeString(ei.bstrDescription); ei.bstrDescription = nullptr; }
    if (ei.bstrHelpFile) { tt_SysFreeString(ei.bstrHelpFile); ei.bstrHelpFile = nullptr; }
}

struct UnwindHostPinM {
    tt_mshtml::IMshtmlDocumentHost *h_;
    tt::UnwindUndo undo_;
    static void drop(void *p) { if (p && !tt_unwind_ending) static_cast<tt_mshtml::IMshtmlDocumentHost *>(p)->host_release_inner(); }
    __attribute__((always_inline)) explicit UnwindHostPinM(tt_mshtml::IMshtmlDocumentHost *h)
        : h_(h), undo_(nullptr, drop, /*at_end=*/false)
    {
        if (h_) {
            h_->host_addref_inner();
            undo_.held(h_);
        }
    }
    __attribute__((always_inline)) ~UnwindHostPinM()
    {
        undo_.back();
        undo_.end();
        if (h_) h_->host_release_inner();
    }
    UnwindHostPinM(const UnwindHostPinM &) = delete;
    UnwindHostPinM &operator=(const UnwindHostPinM &) = delete;
};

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

/* Stage IID + out-pointer on guest heap for guest COM QueryInterface/QueryService calls (i386 non-LAA & host-stack safe). */
inline HRESULT guest_qi_m(tt::IUnknown *obj, const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    struct QiStage { GUID iid; void *out; };
    auto *st = static_cast<QiStage *>(tt_heap_alloc(sizeof(QiStage), true));
    if (!st) return E_OUTOFMEMORY;
    st->iid = iid;
    st->out = nullptr;
    tt::UnwindUndo undo(st, tt_heap_free);
    HRESULT hr;
    { tt::AppCall app; hr = obj->QueryInterface(st->iid, &st->out); }
    void *res = st->out;
    undo.end();
    tt_heap_free(st);
    *out = res;
    return hr;
}

template <typename SP>
inline HRESULT guest_qs_m(SP *sp, const GUID &svc, const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    struct QsStage { GUID svc; GUID iid; void *out; };
    auto *st = static_cast<QsStage *>(tt_heap_alloc(sizeof(QsStage), true));
    if (!st) return E_OUTOFMEMORY;
    st->svc = svc;
    st->iid = iid;
    st->out = nullptr;
    tt::UnwindUndo undo(st, tt_heap_free);
    HRESULT hr;
    { tt::AppCall app; hr = sp->QueryService(st->svc, st->iid, &st->out); }
    void *res = st->out;
    undo.end();
    tt_heap_free(st);
    *out = res;
    return hr;
}

inline bool read_wstr(const WCHAR *p, std::u16string &out, size_t max_chars = SIZE_MAX)
{
    if (!p) return false;
    std::u16string tmp;
    bool ok = (max_chars == SIZE_MAX)
        ? tt_peek_guest_wstr(p, tmp)
        : tt_read_guest_wstr(p, tmp, max_chars + 1);
    if (!ok) return false;
    out = std::move(tmp);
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
    BSTR b = tt_alloc_bstr(s);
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
        if (!tt::try_str_reset_resize(out, chars)) return out;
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

struct IDocHostUIHandler_m : tt::IUnknown {
    virtual HRESULT WINAPI ShowContextMenu(DWORD, void *, tt::IUnknown *, IDispatch *) = 0;
    virtual HRESULT WINAPI GetHostInfo(void *) = 0;
    virtual HRESULT WINAPI ShowUI(DWORD, void *, void *, void *, void *) = 0;
    virtual HRESULT WINAPI HideUI() = 0;
    virtual HRESULT WINAPI UpdateUI() = 0;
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

struct IInternetProtocol_m;
struct IInternetSession_m : tt::IUnknown {
    virtual HRESULT WINAPI RegisterNameSpace(tt::IUnknown *pCF, const GUID &rclsid, const WCHAR *pwzProtocol, ULONG cPatterns, const WCHAR **ppwzPatterns, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI UnregisterNameSpace(tt::IUnknown *pCF, const WCHAR *pszProtocol) = 0;
    virtual HRESULT WINAPI RegisterMimeFilter(tt::IUnknown *pCF, const GUID &rclsid, const WCHAR *pwzType) = 0;
    virtual HRESULT WINAPI UnregisterMimeFilter(tt::IUnknown *pCF, const WCHAR *pwzType) = 0;
    virtual HRESULT WINAPI CreateBinding(ttcom::IBindCtx *pBC, const WCHAR *szUrl, tt::IUnknown *pUnkOuter, tt::IUnknown **ppUnk, IInternetProtocol_m **ppOInetProt, DWORD dwOption) = 0;
    virtual HRESULT WINAPI SetSessionOption(DWORD dwOption, void *pBuffer, DWORD dwBufferLength, DWORD dwReserved) = 0;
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

struct IOleContainer_l : tt::IUnknown {
    virtual HRESULT WINAPI ParseDisplayName(void *, WCHAR *, ULONG *, void **) = 0;
    virtual HRESULT WINAPI EnumObjects(DWORD, void **) = 0;
    virtual HRESULT WINAPI LockContainer(BOOL fLock) = 0;
};

struct IOleClientSite_l : tt::IUnknown {
    virtual HRESULT WINAPI SaveObject() = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD, DWORD, void **) = 0;
    virtual HRESULT WINAPI GetContainer(IOleContainer_l **ppContainer) = 0;
};

struct MonProtSink final : IInternetProtocolSink_m {
    LONG refs_ = 1;
    IInternetProtocolEx_m *proto_ = nullptr;
    tt::TryBuf body_;
    std::u16string extra_headers_;
    DWORD http_status_ = 0;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv_ = PTHREAD_COND_INITIALIZER;
    bool has_switch_ = false;
    PROTOCOLDATA_m switch_pd_{};
    bool done_ = false;
    bool detaching_ = false;
    tt_io_threads readers_;   /* inside the program's Read */

    struct BiSub final : IInternetBindInfo_m {
        MonProtSink *o_;
        explicit BiSub(MonProtSink *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetBindInfo(DWORD *grfBINDF, void *) override { if (grfBINDF && tt_mem_writable(grfBINDF, sizeof(DWORD))) *grfBINDF = 0x1; return S_OK; }
        HRESULT WINAPI GetBindString(ULONG, WCHAR **, ULONG, ULONG *pc) override { if (pc && tt_mem_writable(pc, sizeof(ULONG))) *pc = 0; return (HRESULT)0x800C0010u; }
    } bi_{ this };
    struct SpSub final : IServiceProvider_m {
        MonProtSink *o_;
        explicit SpSub(MonProtSink *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI TT_NOSP QueryService(const GUID &svc, const GUID &riid, void **ppv) override
        {
            HRESULT err = E_NOINTERFACE; GUID gsvc{}, giid{};
            if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
            if (!tt_probe_guid_ref(svc, &gsvc)) return E_INVALIDARG;
            if (gsvc == IID_IHttpNegotiate_m || giid == IID_IHttpNegotiate_m) {
                o_->AddRef(); *ppv = static_cast<IHttpNegotiate_m *>(&o_->neg_); return S_OK;
            }
            return E_NOINTERFACE;
        }
    } sp_{ this };
    struct NegSub final : IHttpNegotiate_m {
        MonProtSink *o_;
        explicit NegSub(MonProtSink *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI BeginningTransaction(const WCHAR *, const WCHAR *, DWORD, WCHAR **pp) override
        {
            if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
            WCHAR *null_w = nullptr;
            if (!tt_poke_copy(pp, &null_w, sizeof(null_w))) return E_POINTER;
            tt::TryBuf hdrs;
            {
                tt::ScopedLock lk2(o_->mu_);
                if (!o_->extra_headers_.empty() &&
                    !hdrs.append(o_->extra_headers_.c_str(), (o_->extra_headers_.size() + 1) * sizeof(char16_t)))
                    return E_OUTOFMEMORY;
            }
            if (!hdrs.empty()) {
                auto *buf = static_cast<WCHAR *>(tt_CoTaskMemAlloc(hdrs.size()));
                if (!buf) return E_OUTOFMEMORY;
                memcpy(buf, hdrs.data(), hdrs.size());
                if (!tt_poke_copy(pp, &buf, sizeof(buf))) {
                    tt_CoTaskMemFree(buf);
                    return E_POINTER;
                }
            }
            return S_OK;
        }
        HRESULT WINAPI OnResponse(DWORD dwResponseCode, const WCHAR *, const WCHAR *, WCHAR **pp) override
        {
            tt::TryBuf hdrs;
            {
                tt::ScopedLock lk2(o_->mu_);
                o_->http_status_ = dwResponseCode;
                if (pp && !o_->extra_headers_.empty() &&
                    !hdrs.append(o_->extra_headers_.c_str(), (o_->extra_headers_.size() + 1) * sizeof(char16_t)))
                    return E_OUTOFMEMORY;
            }
            if (pp) {
                if (!tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
                WCHAR *null_w = nullptr;
                if (!tt_poke_copy(pp, &null_w, sizeof(null_w))) return E_POINTER;
                if (!hdrs.empty()) {
                    auto *buf = static_cast<WCHAR *>(tt_CoTaskMemAlloc(hdrs.size()));
                    if (!buf) return E_OUTOFMEMORY;
                    memcpy(buf, hdrs.data(), hdrs.size());
                    if (!tt_poke_copy(pp, &buf, sizeof(buf))) {
                        tt_CoTaskMemFree(buf);
                        return E_POINTER;
                    }
                }
            }
            return S_OK;
        }
    } neg_{ this };

    MonProtSink *next_retired_ = nullptr;
    static inline MonProtSink *retired_sinks_ = nullptr;
    static void retire_sink(MonProtSink *s)
    {
        MonProtSink *h = __atomic_load_n(&retired_sinks_, __ATOMIC_RELAXED);
        do { s->next_retired_ = h; }
        while (!__atomic_compare_exchange_n(&retired_sinks_, &h, s, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    }
    static void repush_retired_sinks(void *p)
    {
        auto *rem = static_cast<MonProtSink *>(p);
        if (!rem) return;
        MonProtSink *tail = rem;
        while (tail->next_retired_) tail = tail->next_retired_;
        MonProtSink *h = __atomic_load_n(&retired_sinks_, __ATOMIC_RELAXED);
        do { tail->next_retired_ = h; }
        while (!__atomic_compare_exchange_n(&retired_sinks_, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    }
    static void destroy(void *p)
    {
        auto *s = static_cast<MonProtSink *>(p);
        if (!s) return;
        IInternetProtocolEx_m *old = s->detach_proto_host();
        delete s;
        if (old && !tt_unwind_ending && probe_com_obj(old, 3)) { tt::AppCall app; old->Release(); }
    }
    static WINAPI __attribute__((noinline, cold)) void drain_retired_sinks_slow()
    {
        if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) return;
        tt::UnwindUndo repush(nullptr, repush_retired_sinks, /*at_end=*/true);
        MonProtSink *list = nullptr;
        {
            tt::NoStop ns;
            list = __atomic_exchange_n(&retired_sinks_, (MonProtSink *)nullptr, __ATOMIC_ACQ_REL);
            repush.held(list);
        }
        while (list) {
            MonProtSink *n = nullptr;
            {
                tt::NoStop ns;
                n = list->next_retired_;
                repush.held(n);
                list->next_retired_ = nullptr;
            }
            destroy(list);
            list = n;
        }
        repush.end();
    }
    static inline void drain_retired_sinks()
    {
        if (__builtin_expect(__atomic_load_n(&retired_sinks_, __ATOMIC_ACQUIRE) != nullptr, 0))
            drain_retired_sinks_slow();
    }
    void release_deferred()
    {
        if (__atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL) == 0)
            retire_sink(this);
    }
    struct ReadGuard {
        MonProtSink *sink;
        pid_t tid;
        ReadGuard *next_retired = nullptr;
        static inline ReadGuard *retired_head = nullptr;
        static void repush_retired(void *p)
        {
            auto *rem = static_cast<ReadGuard *>(p);
            if (!rem) return;
            ReadGuard *tail = rem;
            while (tail->next_retired) tail = tail->next_retired;
            ReadGuard *h = __atomic_load_n(&retired_head, __ATOMIC_RELAXED);
            do { tail->next_retired = h; }
            while (!__atomic_compare_exchange_n(&retired_head, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
            tt_retire_drain_mark(&rd_drain_hook_);
        }
        static WINAPI __attribute__((noinline, cold)) void drain_retired_slow()
        {
            if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
                tt_retire_drain_mark(&rd_drain_hook_);
                return;
            }
            tt::UnwindUndo repush(nullptr, repush_retired, /*at_end=*/true);
            ReadGuard *list = nullptr;
            {
                tt::NoStop ns;
                list = __atomic_exchange_n(&retired_head, (ReadGuard *)nullptr, __ATOMIC_ACQ_REL);
                repush.held(list);
            }
            while (list) {
                ReadGuard *n = nullptr;
                {
                    tt::NoStop ns;
                    n = list->next_retired;
                    repush.held(n);
                    list->next_retired = nullptr;
                }
                delete list;
                list = n;
            }
            repush.end();
        }
        static inline void drain_retired()
        {
            if (__builtin_expect(__atomic_load_n(&retired_head, __ATOMIC_ACQUIRE) != nullptr, 0))
                drain_retired_slow();
        }
        static void retire(ReadGuard *g)
        {
            ReadGuard *h = __atomic_load_n(&retired_head, __ATOMIC_RELAXED);
            do { g->next_retired = h; }
            while (!__atomic_compare_exchange_n(&retired_head, &h, g, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        }
    };
    static inline tt_retire_drain_hook rd_drain_hook_ = {
        [] { ReadGuard::drain_retired(); }, nullptr, 0u, 0u
    };
    MonProtSink() = default;
    ~MonProtSink()
    {
        pthread_cond_destroy(&cv_);
        pthread_mutex_destroy(&mu_);
    }
    void attach_proto(IInternetProtocolEx_m *p)
    {
        if (!p || !probe_com_obj(p, 14)) return;
        { tt::AppCall app; p->AddRef(); }
        IInternetProtocolEx_m *drop = nullptr;
        tt::ScopedLock lk2(mu_);
        if (!detaching_ && !proto_) proto_ = p;
        else drop = p;
        lk2.unlock();
        if (drop && probe_com_obj(drop, 3)) { tt::AppCall app; drop->Release(); }
    }
    IInternetProtocolEx_m *detach_proto_host()
    {
        IInternetProtocolEx_m *old = nullptr;
        tt::ScopedLock lk2(mu_);
        detaching_ = true;
        readers_.wait_out(&cv_, &mu_);
        old = proto_;
        proto_ = nullptr;
        lk2.unlock();
        return old;
    }
    void detach_proto()
    {
        IInternetProtocolEx_m *old = detach_proto_host();
        if (old && probe_com_obj(old, 3)) { tt::AppCall app; old->Release(); }
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IInternetProtocolSink_m) { AddRef(); *ppv = static_cast<IInternetProtocolSink_m *>(this); return S_OK; }
        if (giid == IID_IInternetBindInfo_m) { AddRef(); *ppv = static_cast<IInternetBindInfo_m *>(&bi_); return S_OK; }
        if (giid == IID_IServiceProvider_m)  { AddRef(); *ppv = static_cast<IServiceProvider_m *>(&sp_); return S_OK; }
        if (giid == IID_IHttpNegotiate_m)    { AddRef(); *ppv = static_cast<IHttpNegotiate_m *>(&neg_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(r == 0, 0)) {
            if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
                retire_sink(this);
            else
                destroy(this);
        }
        return (ULONG)r;
    }
    HRESULT WINAPI Switch(PROTOCOLDATA_m *pd) override
    {
        PROTOCOLDATA_m snap = {};
        bool ok = pd && tt_peek_copy(&snap, pd, sizeof(snap));
        tt::ScopedLock lk2(mu_);
        switch_pd_ = ok ? snap : PROTOCOLDATA_m{};
        has_switch_ = true;
        pthread_cond_broadcast(&cv_);
        lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI ReportProgress(ULONG, const WCHAR *) override { return S_OK; }
    HRESULT WINAPI ReportData(DWORD, ULONG, ULONG) override
    {
        ReadGuard::drain_retired();
        drain_retired_sinks();
        tt::UnwindUndo rel_u(nullptr, [](void *x) {
            if (x) static_cast<MonProtSink *>(x)->Release();
        }, /*at_end=*/false);
        tt::UnwindUndo rd_u(nullptr, [](void *x) {
            if (!x) return;
            auto *g = static_cast<ReadGuard *>(x);
            MonProtSink *s = g->sink;
            pid_t tid = g->tid;
            {
                tt::PlainLock lk(s->mu_);
                s->readers_.leave(tid);
                if (s->readers_.idle() && s->detaching_) pthread_cond_broadcast(&s->cv_);
            }
            if (tt_unwind_ending) s->release_deferred();
            ReadGuard::retire(g);
            tt_retire_drain_mark(&rd_drain_hook_);
        }, /*at_end=*/true);
        IInternetProtocolEx_m *p = nullptr;
        ReadGuard *rg = nullptr;
        bool oom = false;
        {
            tt::ScopedLock lk2(mu_);
            if (proto_ && !detaching_) {
                rg = new (std::nothrow) ReadGuard{ this, tt_current()->tid };
                if (!rg) {
                    oom = true;
                } else {
                    p = proto_;
                    AddRef();
                    readers_.enter();
                    rel_u.held(this);
                    rd_u.held(rg);
                }
            }
        }
        if (oom) return E_OUTOFMEMORY;
        if (!p) return S_OK;
        if (probe_com_obj(p, 14)) {
            struct MonReadScratch { ULONG got; char buf[65536]; };
            auto *sc = static_cast<MonReadScratch *>(tt_heap_alloc(sizeof(MonReadScratch), false));
            if (!sc) {
                oom = true;
            } else {
                tt::UnwindUndo sc_u(sc, tt_heap_free, false);
                for (;;) {
                    sc->got = 0;
                    HRESULT rhr;
                    { tt::AppCall app; rhr = p->Read(sc->buf, sizeof(sc->buf), &sc->got); }
                    ULONG got = sc->got;
                    if (got > sizeof(sc->buf)) got = sizeof(sc->buf);
                    if (got > 0) {
                        tt::ScopedLock lk3(mu_);
                        if (!body_.append(sc->buf, got)) oom = true;
                        lk3.unlock();
                        if (oom) break;
                    }
                    if (rhr != S_OK || got == 0) break;
                }
                sc_u.end();
                tt_heap_free(sc);
            }
        }
        {
            tt::NoStop ns;
            {
                tt::ScopedLock lk3(mu_);
                readers_.leave(rg->tid);
                if (readers_.idle() && detaching_) pthread_cond_broadcast(&cv_);
                rd_u.end();
                rel_u.end();
                ReadGuard::retire(rg);
                tt_retire_drain_mark(&rd_drain_hook_);
            }
            release_deferred();
        }
        ReadGuard::drain_retired();
        drain_retired_sinks();
        return oom ? E_OUTOFMEMORY : S_OK;
    }
    HRESULT WINAPI ReportResult(HRESULT, DWORD, const WCHAR *) override
    {
        tt::ScopedLock lk2(mu_);
        done_ = true;
        pthread_cond_broadcast(&cv_);
        lk2.unlock();
        return S_OK;
    }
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

/* a string of document.write (unbounded; fault-safe) */
static bool read_written(BSTR b, std::u16string &out)
{
    return tt_peek_guest_wstr((const WCHAR *)b, out);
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
    size_t total_bytes = 0;
    if (!tt::checked_mul((size_t)count, (size_t)snap.cbElements, &total_bytes)) return E_INVALIDARG;
    if (!tt_mem_readable(snap.pvData, total_bytes)) return E_POINTER;

    const bool is_variant = (snap.cbElements >= sizeof(VARIANT)) &&
                            (((snap.fFeatures & FADF_VARIANT) != 0) || (snap.cbElements == sizeof(VARIANT)));
    const bool is_bstr = !is_variant && (snap.cbElements >= sizeof(BSTR)) &&
                         (((snap.fFeatures & FADF_BSTR) != 0) || (snap.cbElements == sizeof(BSTR)));
    if (!is_variant && !is_bstr) return E_INVALIDARG;

    for (ULONG i = 0; i < count; i++) {
        if (is_variant) {
            VARIANT v;
            memcpy(&v, (const uint8_t *)snap.pvData + (size_t)i * snap.cbElements, sizeof(VARIANT));
            BSTR b = nullptr;
            LONG iv = 0;
            if (extract_variant_bstr(v, &b)) {
                if (b) {
                    std::u16string part;
                    if (read_written(b, part)) accum += part;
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
                if (read_written(b, part)) accum += part;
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

    auto llx = reinterpret_cast<HMODULE (WINAPI *)(const WCHAR *, HANDLE, DWORD)>(MSH_CACHED_API("kernel32", "LoadLibraryExW"));
    auto gmh = reinterpret_cast<HMODULE (WINAPI *)(const WCHAR *)>(MSH_CACHED_API("kernel32", "GetModuleHandleW"));
    auto gmf = reinterpret_cast<DWORD (WINAPI *)(HMODULE, WCHAR *, DWORD)>(MSH_CACHED_API("kernel32", "GetModuleFileNameW"));
    auto fl  = reinterpret_cast<BOOL (WINAPI *)(HMODULE)>(MSH_CACHED_API("kernel32", "FreeLibrary"));
    auto fr  = reinterpret_cast<HANDLE (WINAPI *)(HMODULE, const WCHAR *, const WCHAR *)>(MSH_CACHED_API("kernel32", "FindResourceW"));
    auto lr  = reinterpret_cast<HANDLE (WINAPI *)(HMODULE, HANDLE)>(MSH_CACHED_API("kernel32", "LoadResource"));
    auto lkr = reinterpret_cast<void *(WINAPI *)(HANDLE)>(MSH_CACHED_API("kernel32", "LockResource"));
    auto sr  = reinterpret_cast<DWORD (WINAPI *)(HMODULE, HANDLE)>(MSH_CACHED_API("kernel32", "SizeofResource"));
    auto gle = reinterpret_cast<DWORD (WINAPI *)(void)>(MSH_CACHED_API("kernel32", "GetLastError"));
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
        if (!hrsrc) {
            static const WCHAR kHtmlType[] = { 'H','T','M','L', 0 };
            hrsrc = fr(hm, rn, kHtmlType);
        }
    }

    bool ok = false;
    if (hrsrc) {
        DWORD sz = sr(hm, hrsrc);
        HANDLE hmem = lr(hm, hrsrc);
        void *ptr = hmem ? lkr(hmem) : nullptr;
        if (ptr && sz > 0) {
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

struct IDocObjectService_m : tt::IUnknown {
    virtual HRESULT WINAPI FireBeforeNavigate2(IDispatch *pDispatch, const WCHAR *lpszUrl, DWORD dwFlags, const WCHAR *lpszFrameName,
                                               BYTE *pPostData, DWORD cbPostData, const WCHAR *lpszHeaders, BOOL fPlayNavSound, BOOL *pfCancel) = 0;
    virtual HRESULT WINAPI FireNavigateComplete2(void *pHTMLWindow2, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI FireDownloadBegin() = 0;
    virtual HRESULT WINAPI FireDownloadComplete() = 0;
    virtual HRESULT WINAPI FireDocumentComplete(void *pHTMLWindow, DWORD dwFlags) = 0;
};
static constexpr GUID IID_IDocObjectService_m = { 0x3050F801, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

struct IWebBrowserPriv_m : tt::IUnknown {
    virtual HRESULT WINAPI NavigateWithBindCtx(VARIANT *uri, VARIANT *flags, VARIANT *target_frame, VARIANT *post_data,
                                               VARIANT *headers, ttcom::IBindCtx *bind_ctx, WCHAR *url_fragment) = 0;
    virtual HRESULT WINAPI OnClose() = 0;
};
static constexpr GUID IID_IWebBrowserPriv_m = { 0x3050F804, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static constexpr GUID IID_IWebBrowserApp_m  = { 0x0002DF05, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

struct DocCloseFn final : public IDispatch {
    LONG refs_ = 1;
    bool ie9_ = true;
    struct DxSub final : public IDispatch {
        DocCloseFn *f_;
        explicit DxSub(DocCloseFn *f) : f_(f) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &r, void **pp) override { return f_->QueryInterface(r, pp); }
        ULONG WINAPI AddRef() override { return f_->AddRef(); }
        ULONG WINAPI Release() override { return f_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return f_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ::ITypeInfo **t) override { return f_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return f_->GetIDsOfNames(r, nm, c, l, d); }
        HRESULT WINAPI Invoke(DISPID d, const GUID &r, LCID l, WORD fl, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return f_->Invoke(d, r, l, fl, dp, vr, ei, ae); }
        virtual HRESULT WINAPI GetDispID(BSTR, DWORD, DISPID *pid) { if (pid && tt_mem_writable(pid, sizeof(DISPID))) *pid = -1; return DISP_E_UNKNOWNNAME; }
        virtual HRESULT WINAPI InvokeEx(DISPID d, LCID l, WORD fl, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, void *) { return f_->Invoke(d, GUID{}, l, fl, dp, vr, ei, nullptr); }
        virtual HRESULT WINAPI DeleteMemberByName(BSTR, DWORD) { return E_NOTIMPL; }
        virtual HRESULT WINAPI DeleteMemberByDispID(DISPID) { return E_NOTIMPL; }
        virtual HRESULT WINAPI GetMemberProperties(DISPID, DWORD, DWORD *p) { if (p && tt_mem_writable(p, sizeof(DWORD))) *p = 0; return S_OK; }
        virtual HRESULT WINAPI GetMemberName(DISPID, BSTR *p) { if (p && tt_mem_writable(p, sizeof(BSTR))) *p = nullptr; return DISP_E_MEMBERNOTFOUND; }
        virtual HRESULT WINAPI GetNextDispID(DWORD, DISPID, DISPID *p) { if (p && tt_mem_writable(p, sizeof(DISPID))) *p = -1; return S_FALSE; }
        virtual HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **p) { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    } dx_{ this };
    explicit DocCloseFn(bool ie9) : ie9_(ie9) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        static constexpr GUID IID_IDispatchEx_l = { 0xA6EF9860, 0xC720, 0x11D0, { 0x93,0x37,0x00,0xA0,0xC9,0x0D,0xCA,0xA9 } };
        if (giid == IID_IUnknown || giid == IID_IDispatch_m) { AddRef(); *ppv = static_cast<IDispatch *>(this); return S_OK; }
        if (giid == IID_IDispatchEx_l) { AddRef(); *ppv = &dx_; return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 0; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ::ITypeInfo **t) override { if (t && tt_mem_writable(t, sizeof(void *))) *t = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWNNAME; }
    HRESULT WINAPI Invoke(DISPID d, const GUID &, LCID, WORD fl, DISPPARAMS *, VARIANT *vr, EXCEPINFO *, UINT *) override
    {
        if (vr) { if (!tt_mem_writable(vr, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(vr); }
        if (d == 0 && (fl & (1 | 2))) {
            if (!ie9_) return (HRESULT)0x80070005u /* E_ACCESSDENIED */;
            if (vr) {
                BSTR b = tt_SysAllocString(reinterpret_cast<const WCHAR *>(u"function close() { [native code] }"));
                if (!b) return E_OUTOFMEMORY;
                vr->vt = VT_BSTR; vr->bstrVal = b;
            }
            return S_OK;
        }
        return DISP_E_MEMBERNOTFOUND;
    }
};

class HtmlDocumentObj final : public IHTMLDocument2_m {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    GUID clsid_;

    std::u16string url_             = u"about:blank";
    std::u16string title_;
    std::u16string body_html_;
    std::u16string ready_state_     = u"uninitialized";
    std::u16string design_mode_     = u"Inherit";
    std::u16string edit_fontname_   = u"Times New Roman";
    DWORD          edit_justify_    = 0;
    bool           nav_is_js_       = false;
    bool           nav_hist_update_ = false;
    bool           nav_external_    = false;
    bool           nav_refresh_     = false;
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
    bool open_called_         = false;
    bool expando_             = true;
    bool enable_download_     = true;
    bool inherit_stylesheets_ = true;
    SIZE_m extent_            = { 5000, 5000 };
    DWORD next_advise_cookie_ = 1;

    std::shared_ptr<tt::IUnknown>    site_;
    std::shared_ptr<tt::IUnknown>    client_site_;
    std::shared_ptr<ttcom::IMoniker> cur_moniker_;

    bool is_uninitialized()
    {
        tt::ScopedLock lk2(mu_);
        bool uninit = (!url_loaded_ && ready_state_ == u"uninitialized" && !is_fragment_ && !is_detached_);
        lk2.unlock();
        return uninit;
    }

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
        HRESULT WINAPI createTextNode(BSTR text, void **out) override
        {
            std::u16string s;
            if (!read_bstr_or_empty(text, s)) return E_INVALIDARG;
            return tt_mshtml::tt_mshtml_dom_create_text(o_->dom_tree_, s, out);
        }
        HRESULT WINAPI get_documentElement(IHTMLElement_m **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
            *p = nullptr;
            if (o_->is_uninitialized()) return S_OK;
            return tt_mshtml::tt_mshtml_dom_get_document_element(o_->dom_tree_, reinterpret_cast<void **>(p));
        }
        HRESULT WINAPI get_uniqueID(BSTR *p) override
        {
            return alloc_bstr_out(tt_mshtml::tt_mshtml_dom_next_unique_id(o_->dom_tree_), p);
        }
        HRESULT WINAPI attachEvent(BSTR ev, IDispatch *disp, VARIANT_BOOL *pfResult) override
        {
            return tt_mshtml::tt_mshtml_ev_attach(o_->doc_ev_store_, ev, disp, pfResult);
        }
        HRESULT WINAPI detachEvent(BSTR ev, IDispatch *disp) override
        {
            return tt_mshtml::tt_mshtml_ev_detach(o_->doc_ev_store_, ev, disp);
        }
        HRESULT WINAPI put_onrowsdelete(VARIANT v) override { return o_->put_doc_on(u"rowsdelete", v); }
        HRESULT WINAPI get_onrowsdelete(VARIANT *p) override { return o_->get_doc_on(u"rowsdelete", p); }
        HRESULT WINAPI put_onrowsinserted(VARIANT v) override { return o_->put_doc_on(u"rowsinserted", v); }
        HRESULT WINAPI get_onrowsinserted(VARIANT *p) override { return o_->get_doc_on(u"rowsinserted", p); }
        HRESULT WINAPI put_oncellchange(VARIANT v) override { return o_->put_doc_on(u"cellchange", v); }
        HRESULT WINAPI get_oncellchange(VARIANT *p) override { return o_->get_doc_on(u"cellchange", p); }
        HRESULT WINAPI put_ondatasetchanged(VARIANT v) override { return o_->put_doc_on(u"datasetchanged", v); }
        HRESULT WINAPI get_ondatasetchanged(VARIANT *p) override { return o_->get_doc_on(u"datasetchanged", p); }
        HRESULT WINAPI put_ondataavailable(VARIANT v) override { return o_->put_doc_on(u"dataavailable", v); }
        HRESULT WINAPI get_ondataavailable(VARIANT *p) override { return o_->get_doc_on(u"dataavailable", p); }
        HRESULT WINAPI put_ondatasetcomplete(VARIANT v) override { return o_->put_doc_on(u"datasetcomplete", v); }
        HRESULT WINAPI get_ondatasetcomplete(VARIANT *p) override { return o_->get_doc_on(u"datasetcomplete", p); }
        HRESULT WINAPI put_onpropertychange(VARIANT v) override { return o_->put_doc_on(u"propertychange", v); }
        HRESULT WINAPI get_onpropertychange(VARIANT *p) override { return o_->get_doc_on(u"propertychange", p); }
        HRESULT WINAPI put_dir(BSTR v) override
        {
            std::u16string s;
            if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
            tt::ScopedLock lk2(o_->mu_); o_->dir_ = std::move(s); lk2.unlock();
            return S_OK;
        }
        HRESULT WINAPI get_dir(BSTR *p) override
        {
            tt::ScopedLock lk2(o_->mu_); std::u16string s = o_->dir_; lk2.unlock();
            return tt_mshtml::mshtml_alloc_bstr_opt(s, !s.empty(), p);
        }
        HRESULT WINAPI put_oncontextmenu(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_oncontextmenu(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
        HRESULT WINAPI put_onstop(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onstop(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
        HRESULT WINAPI createDocumentFragment(IHTMLDocument2_m **pNewDoc) override
        {
            if (!tt_probe_out_ptr((void **)pNewDoc)) return E_POINTER;
            float dm = tt_mshtml::tt_mshtml_dom_get_document_mode(o_->dom_tree_);
            bool sm = tt_mshtml::tt_mshtml_dom_is_standards_mode(o_->dom_tree_);
            IHTMLDocument2_m *doc = new (std::nothrow) HtmlDocumentObj(o_->clsid_, false, true, dm, sm);
            if (!doc) return E_OUTOFMEMORY;
            if (!tt_probe_poke_copy(pNewDoc, &doc, sizeof(doc))) { doc->Release(); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI get_parentDocument(IHTMLDocument2_m **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(IHTMLDocument2_m *))) return E_POINTER;
            *p = nullptr;
            return E_NOTIMPL;
        }
        HRESULT WINAPI put_enableDownload(VARIANT_BOOL v) override
        {
            tt::ScopedLock lk2(o_->mu_); o_->enable_download_ = (v != VARIANT_FALSE); lk2.unlock();
            return S_OK;
        }
        HRESULT WINAPI get_enableDownload(VARIANT_BOOL *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
            tt::ScopedLock lk2(o_->mu_); bool b = o_->enable_download_; lk2.unlock();
            *p = b ? VARIANT_TRUE : VARIANT_FALSE;
            return S_OK;
        }
        HRESULT WINAPI put_baseUrl(BSTR v) override
        {
            std::u16string s;
            if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
            tt::ScopedLock lk2(o_->mu_); o_->base_url_ = std::move(s); lk2.unlock();
            return S_OK;
        }
        HRESULT WINAPI get_baseUrl(BSTR *p) override
        {
            tt::ScopedLock lk2(o_->mu_); std::u16string s = o_->base_url_; lk2.unlock();
            return alloc_bstr_out(s, p);
        }
        HRESULT WINAPI get_childNodes(IDispatch **p) override
        {
            return tt_mshtml::tt_mshtml_dom_get_doc_child_nodes(o_->dom_tree_, reinterpret_cast<void **>(p));
        }
        HRESULT WINAPI put_inheritStyleSheets(VARIANT_BOOL v) override
        {
            tt::ScopedLock lk2(o_->mu_); o_->inherit_stylesheets_ = (v != VARIANT_FALSE); lk2.unlock();
            return S_OK;
        }
        HRESULT WINAPI get_inheritStyleSheets(VARIANT_BOOL *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
            tt::ScopedLock lk2(o_->mu_); bool b = o_->inherit_stylesheets_; lk2.unlock();
            *p = b ? VARIANT_TRUE : VARIANT_FALSE;
            return S_OK;
        }
        HRESULT WINAPI put_onbeforeeditfocus(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onbeforeeditfocus(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); return S_OK; }
        HRESULT WINAPI getElementsByName(BSTR v, void **pelColl) override
        {
            std::u16string s;
            if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
            return tt_mshtml::tt_mshtml_dom_get_elements_by_name(o_->dom_tree_, s, pelColl);
        }
        HRESULT WINAPI getElementById(BSTR v, IHTMLElement_m **pel) override
        {
            std::u16string target;
            if (!read_bstr_or_empty(v, target)) return E_INVALIDARG;
            return tt_mshtml::tt_mshtml_dom_get_element_by_id(o_->dom_tree_, target, IID_IHTMLElement_m, reinterpret_cast<void **>(pel));
        }
        HRESULT WINAPI getElementsByTagName(BSTR v, void **pelColl) override
        {
            std::u16string s;
            if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
            return tt_mshtml::tt_mshtml_dom_get_elements_by_tag(o_->dom_tree_, s, pelColl);
        }
    };

    struct PersistStreamInitSub final : public IPersistStreamInit_m {
        HtmlDocumentObj *o_;
        explicit PersistStreamInitSub(HtmlDocumentObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetClassID(GUID *pClassID) override
        {
            if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_INVALIDARG;
            *pClassID = o_->clsid_;
            return S_OK;
        }
        HRESULT WINAPI IsDirty() override
        {
            tt::ScopedLock lk2(o_->mu_); bool d = o_->dirty_; lk2.unlock();
            return d ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Load(IStream_m *pStm) override
        {
            void *fn_ptr = nullptr;
            if (!tt_peek_com_slot(pStm, 3, &fn_ptr)) return E_INVALIDARG;
            UnwindHostPinM pin(&o_->host_bridge_);
            tt::Box<tt::TryBuf> raw;
            if (!raw) return E_OUTOFMEMORY;
            constexpr size_t kChunk = 16384u;
            struct ReadStage {
                ULONG got;
                uint8_t buf[kChunk];
            };
            auto *st = static_cast<ReadStage *>(tt_heap_alloc(sizeof(ReadStage), false));
            if (!st) return E_OUTOFMEMORY;
            tt::UnwindUndo st_undo(st, tt_heap_free);
            using read_fn_t = HRESULT (WINAPI *)(void *, void *, ULONG, ULONG *);
            auto read_fn = reinterpret_cast<read_fn_t>(fn_ptr);
            HRESULT hr = S_OK;
            for (;;) {
                st->got = 0;
                HRESULT rhr = E_FAIL;
                { tt::AppCall app; rhr = read_fn(pStm, st->buf, (ULONG)kChunk, &st->got); }
                if (err_hr(rhr)) { hr = rhr; break; }
                ULONG got = st->got;
                if (got > kChunk) { hr = E_FAIL; break; }
                if (got == 0) break;
                if (!raw->append(st->buf, got)) { hr = E_OUTOFMEMORY; break; }
                if (rhr == S_FALSE) break;
            }
            st_undo.end();
            tt_heap_free(st);
            if (err_hr(hr)) return hr;
            {
                std::u16string html = tt_mshtml::tt_mshtml_decode_html(
                    raw->size() ? std::string((const char *)raw->data(), raw->size()) : std::string());
                raw->reset();
                o_->ensure_about_blank_moniker();
                o_->ingest_html(html, false);
            }
            tt::ScopedLock lk2(o_->mu_);
            o_->url_loaded_ = true;
            o_->ready_state_ = u"loading";
            lk2.unlock();
            o_->fire_readystatechange();
            if (o_->doc_ext_) o_->doc_ext_->post_set_title();
            tt_mshtml::tt_mshtml_post_doc_ready(o_->doc_token_);
            return S_OK;
        }
        HRESULT WINAPI Save(IStream_m *pStm, BOOL fClearDirty) override
        {
            if (!tt_probe_com_slots(pStm, {4})) return E_INVALIDARG;
            UnwindHostPinM pin(&o_->host_bridge_);
            tt::Box<std::string> utf8;
            if (!utf8) return E_OUTOFMEMORY;
            *utf8 = tt_mshtml::tt_mshtml_encode_html(o_->serialize_html());
            HRESULT hr = tt_istream_write_exact(pStm, utf8->data(), utf8->size(), nullptr, E_FAIL);
            if (ok_hr(hr) && fClearDirty) {
                tt::ScopedLock lk2(o_->mu_); o_->dirty_ = false; lk2.unlock();
            }
            return hr;
        }
        HRESULT WINAPI GetSizeMax(ULONGLONG *pCbSize) override
        {
            if (!pCbSize || !tt_mem_writable(pCbSize, sizeof(ULONGLONG))) return E_POINTER;
            *pCbSize = (ULONGLONG)tt_mshtml::tt_mshtml_encode_html(o_->serialize_html()).size();
            return S_OK;
        }
        HRESULT WINAPI InitNew() override
        {
            tt::ScopedLock lk2(o_->mu_);
            o_->url_ = u"about:blank";
            o_->url_loaded_ = true;
            o_->title_.clear();
            o_->body_html_.clear();
            o_->ready_state_ = u"loading";
            o_->dirty_ = false;
            lk2.unlock();
            tt_mshtml::tt_mshtml_dom_reset(o_->dom_tree_, true);
            o_->ensure_about_blank_moniker();
            if (o_->doc_ext_) o_->doc_ext_->post_set_title();
            tt_mshtml::tt_mshtml_post_doc_ready(o_->doc_token_);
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
            if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_INVALIDARG;
            *pClassID = o_->clsid_;
            return S_OK;
        }
        HRESULT WINAPI IsDirty() override
        {
            tt::ScopedLock lk2(o_->mu_); bool d = o_->dirty_; lk2.unlock();
            return d ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Load(BOOL, ttcom::IMoniker *pimkName, ttcom::IBindCtx *pibc, DWORD) override
        {
            if (!probe_com_obj(pimkName, 21)) return E_INVALIDARG;
            if (pibc && !probe_com_obj(pibc, 11)) return E_INVALIDARG;
            UnwindHostPinM pin(&o_->host_bridge_);
            if (pibc) {
                tt::ScopedLock lk2(o_->mu_);
                bool need_cs = !o_->client_site_;
                lk2.unlock();
                if (need_cs) {
                    static WCHAR kCsParam[] = { '{','d','4','d','b','6','8','5','0','-','5','3','8','5','-','1','1','d','0','-','8','9','e','9','-','0','0','a','0','c','9','0','a','9','0','a','c','}',0 };
                    tt::CallRefs g_refs;
                    WCHAR *gparam = stage_guest_wstr_m(g_refs, kCsParam);
                    if (gparam) {
                        tt::IUnknown *cs_unk = nullptr;
                        HRESULT gop_hr;
                        { tt::AppCall app; gop_hr = pibc->GetObjectParam(gparam, &cs_unk); }
                        if (ok_hr(gop_hr) && cs_unk && probe_com_obj(cs_unk)) {
                            auto cs_ref = make_com_ref(cs_unk, false);
                            tt::ScopedLock lk3(o_->mu_);
                            if (!o_->client_site_) o_->client_site_ = std::move(cs_ref);
                            lk3.unlock();
                        }
                    }
                }
            }
            struct LoadState {
                std::shared_ptr<ttcom::IMoniker> next;
                std::u16string new_url;
                std::string rendered_utf8;
                static void drop(LoadState *s)
                {
                    if (!s || !s->next) return;
                    auto rel = std::move(s->next);
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    rel.reset();
                }
            };
            tt::Box<LoadState, LoadState::drop> st;
            if (!st) return E_OUTOFMEMORY;
            WCHAR *disp = nullptr;
            HRESULT ghr;
            { tt::AppCall app; ghr = pimkName->GetDisplayName(pibc, nullptr, &disp); }
            if (ok_hr(ghr) && disp) {
                read_wstr(disp, st->new_url);
                tt_CoTaskMemFree(disp);
            }
            st->next = make_com_ref(pimkName, true);
            bool loaded_xmlview = false;
            if (o_->is_xmlview_ && !st->new_url.empty()) {
                std::vector<uint8_t> xml_bytes;
                if (load_res_url_bytes(st->new_url, xml_bytes)) {
                    std::string xml_str(reinterpret_cast<const char *>(xml_bytes.data()), xml_bytes.size());
                    std::string href;
                    if (extract_xml_stylesheet_href(xml_str, href)) {
                        std::u16string xsl_url = st->new_url;
                        for (char16_t &c : xsl_url) if (c == u'\\') c = u'/';
                        size_t sl = xsl_url.rfind(u'/');
                        if (sl != std::u16string::npos) {
                            xsl_url = xsl_url.substr(0, sl + 1) + utf8_to_u16(reinterpret_cast<const uint8_t *>(href.data()), href.size());
                            std::vector<uint8_t> xsl_bytes;
                            if (load_res_url_bytes(xsl_url, xsl_bytes)) {
                                std::string xsl_str(reinterpret_cast<const char *>(xsl_bytes.data()), xsl_bytes.size());
                                if (tt_msxml_xslt_transform(xml_str, xsl_str, &st->rendered_utf8)) {
                                    st->rendered_utf8 = normalize_html_tbody(st->rendered_utf8);
                                    loaded_xmlview = true;
                                }
                            }
                        }
                    }
                    if (!loaded_xmlview) { st->rendered_utf8 = xml_str; loaded_xmlview = true; }
                }
            } else if (!o_->is_xmlview_ && st->new_url.size() >= 6 &&
                       tt_u16_ascii_ieq(st->new_url.substr(0, 6), "res://")) {
                std::vector<uint8_t> res_bytes;
                if (load_res_url_bytes(st->new_url, res_bytes) && !res_bytes.empty()) {
                    if (!tt::try_str_reset_resize(st->rendered_utf8, res_bytes.size())) return E_OUTOFMEMORY;
                    memcpy(&st->rendered_utf8[0], res_bytes.data(), res_bytes.size());
                    loaded_xmlview = true;
                }
            } else if (!o_->is_xmlview_ && st->new_url.size() >= 7 &&
                       (tt_u16_ascii_ieq(st->new_url.substr(0, 7), "http://") ||
                        tt_u16_ascii_ieq(st->new_url.substr(0, 8), "https://"))) {
                typedef HRESULT (WINAPI *get_sess_fn)(DWORD, IInternetSession_m **, DWORD);
                typedef HRESULT (WINAPI *create_uri_fn)(const WCHAR *, DWORD, DWORD_PTR, IUri_m **);
                static void *gs_slot_, *cu_slot_;
                auto const get_sess = (get_sess_fn)tt_cached_builtin(&gs_slot_, "urlmon", "CoInternetGetSession");
                auto const create_uri = (create_uri_fn)tt_cached_builtin(&cu_slot_, "urlmon", "CreateUri");
                IInternetSession_m *sess = nullptr;
                IUri_m *uri = nullptr;
                if (get_sess && create_uri &&
                    ok_hr(get_sess(0, &sess, 0)) && sess) {
                    tt::UnwindUndo sess_u(sess, [](void *x) { tt::com_release_safe(static_cast<IInternetSession_m *>(x)); });
                    if (ok_hr(create_uri(reinterpret_cast<const WCHAR *>(st->new_url.c_str()), 0, 0, &uri)) && uri) {
                        tt::UnwindUndo uri_u(uri, [](void *x) { tt::com_release_safe(static_cast<IUri_m *>(x)); });
                        tt::CallRefs url_refs;
                        WCHAR *g_new_url = stage_guest_wstr_m(url_refs, st->new_url);
                        IInternetProtocol_m *proto = nullptr;
                        HRESULT bhr = E_FAIL;
                        if (g_new_url) { tt::AppCall app; bhr = sess->CreateBinding(pibc, g_new_url, nullptr, nullptr, &proto, 0); }
                        if (ok_hr(bhr) && proto && probe_com_obj(proto, 13)) {
                            tt::UnwindUndo proto_u(proto, [](void *x) { tt::com_release_safe(static_cast<IInternetProtocol_m *>(x)); });
                            IInternetProtocolEx_m *pex = nullptr;
                            HRESULT qhr = E_NOINTERFACE;
                            qhr = guest_qi_m(proto, IID_IInternetProtocolEx_m, reinterpret_cast<void **>(&pex));
                            if (ok_hr(qhr) && pex && probe_com_obj(pex, 14)) {
                                tt::UnwindUndo pex_u(pex, [](void *x) { tt::com_release_safe(static_cast<IInternetProtocolEx_m *>(x)); });
                                MonProtSink::drain_retired_sinks();
                                auto *sink = new (std::nothrow) MonProtSink();
                                if (sink) {
                                    tt::UnwindUndo sink_u(sink, [](void *x) {
                                        auto *ms = static_cast<MonProtSink *>(x);
                                        tt::UnwindUndo rel(ms, [](void *q) { static_cast<MonProtSink *>(q)->Release(); });
                                        ms->detach_proto();
                                        rel.end();
                                        ms->Release();
                                    });
                                    sink->attach_proto(pex);
                                    HRESULT shr = E_FAIL;
                                    { tt::AppCall app; shr = pex->StartEx(uri, sink, &sink->bi_, 0, 0); }
                                    if (shr == (HRESULT)0x8000000Au /* E_PENDING */) {
                                        struct timespec now_ts{};
                                        clock_gettime(CLOCK_MONOTONIC, &now_ts);
                                        int64_t dl_ns = (int64_t)now_ts.tv_sec * 1000000000LL + now_ts.tv_nsec + 2000000000LL;
                                        for (int spins = 0; spins < 8; spins++) {
                                            bool do_sw = false, is_done = false;
                                            PROTOCOLDATA_m pd{};
                                            {
                                                tt::ScopedLock lk(sink->mu_);
                                                while (!sink->has_switch_ && !sink->done_ && !tt_process_only_exiter()) {
                                                    if (!tt_cond_wait_look(&sink->cv_, &sink->mu_, dl_ns)) break;
                                                }
                                                if (sink->has_switch_) { do_sw = true; pd = sink->switch_pd_; sink->has_switch_ = false; }
                                                is_done = sink->done_;
                                            }
                                            if (do_sw) {
                                                tt::AppCall app;
                                                pex->Continue(&pd);
                                            }
                                            if (is_done || !do_sw) break;
                                        }
                                    }
                                    { tt::AppCall app; pex->Terminate(0); }
                                    sink->detach_proto();
                                    tt::TryBuf body_snap;
                                    {
                                        tt::ScopedLock lk2(sink->mu_);
                                        body_snap.swap(sink->body_);
                                    }
                                    bool body_oom = false;
                                    if (body_snap.size()) {
                                        if (tt::try_str_reset_resize(st->rendered_utf8, body_snap.size())) {
                                            memcpy(&st->rendered_utf8[0], body_snap.data(), body_snap.size());
                                            loaded_xmlview = true;
                                        } else {
                                            body_oom = true;
                                        }
                                    }
                                    sink_u.end();
                                    sink->Release();
                                    if (body_oom) {
                                        pex_u.end(); tt::com_release_safe(pex);
                                        proto_u.end(); tt::com_release_safe(proto);
                                        uri_u.end(); tt::com_release_safe(uri);
                                        sess_u.end(); tt::com_release_safe(sess);
                                        return E_OUTOFMEMORY;
                                    }
                                }
                                pex_u.end();
                                tt::com_release_safe(pex);
                            } else if (pex) {
                                tt::com_release_safe(pex);
                            }
                            proto_u.end();
                            tt::com_release_safe(proto);
                        } else if (proto) {
                            tt::com_release_safe(proto);
                        }
                        uri_u.end();
                        tt::com_release_safe(uri);
                    }
                    sess_u.end();
                    tt::com_release_safe(sess);
                }
            }
            std::shared_ptr<ttcom::IMoniker> old;
            tt::ScopedLock lk2(o_->mu_);
            old = std::move(o_->cur_moniker_);
            o_->cur_moniker_ = std::move(st->next);
            if (!st->new_url.empty()) {
                o_->url_ = std::move(st->new_url);
                o_->url_loaded_ = true;
                auto parsed = tt_mshtml::tt_mshtml_parse_url(o_->url_);
                o_->domain_ = parsed.hostname;
            }
            o_->ready_state_ = u"loading";
            o_->dirty_ = false;
            lk2.unlock();
            old.reset();
            if (loaded_xmlview) {
                o_->ingest_html(utf8_to_u16(reinterpret_cast<const uint8_t *>(st->rendered_utf8.data()), st->rendered_utf8.size()), false);
                std::string().swap(st->rendered_utf8);
                tt::ScopedLock lk3(o_->mu_);
                o_->ready_state_ = u"loading";
                lk3.unlock();
            }
            o_->fire_readystatechange();
            tt_mshtml::tt_mshtml_post_doc_ready(o_->doc_token_);
            return S_OK;
        }
        HRESULT WINAPI Save(ttcom::IMoniker *, ttcom::IBindCtx *, BOOL) override { return S_OK; }
        HRESULT WINAPI SaveCompleted(ttcom::IMoniker *, ttcom::IBindCtx *) override { return S_OK; }
        HRESULT WINAPI GetCurMoniker(ttcom::IMoniker **ppimkName) override
        {
            if (!ppimkName || !tt_mem_writable(ppimkName, sizeof(ttcom::IMoniker *))) return E_POINTER;
            *ppimkName = nullptr;
            tt::CallRefs refs;
            tt::ScopedLock lk2(o_->mu_);
            auto keep = o_->cur_moniker_;
            lk2.unlock();
            if (!keep) return E_UNEXPECTED_m;
            auto *kp = pin_sp(refs, keep);
            if (!kp) return E_OUTOFMEMORY;
            { tt::AppCall app; kp->AddRef(); }
            if (!p2m_poke(ppimkName, kp)) {
                tt::com_release_safe(kp);
                return E_POINTER;
            }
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
            UnwindHostPinM pin(&o_->host_bridge_);
            auto next = make_com_ref(pClientSite, true);
            std::shared_ptr<tt::IUnknown> old;
            tt::ScopedLock lk2(o_->mu_);
            old = std::move(o_->client_site_);
            o_->client_site_ = std::move(next);
            lk2.unlock();
            if (!pClientSite && old) {
                o_->teardown_cycles();
            }
            return S_OK;
        }
        HRESULT WINAPI GetClientSite(tt::IUnknown **ppClientSite) override
        {
            if (!ppClientSite || !tt_mem_writable(ppClientSite, sizeof(tt::IUnknown *))) return E_POINTER;
            *ppClientSite = nullptr;
            tt::CallRefs refs;
            tt::ScopedLock lk2(o_->mu_);
            auto keep = o_->client_site_;
            lk2.unlock();
            if (keep) {
                auto *kp = pin_sp(refs, keep);
                if (!kp) return E_OUTOFMEMORY;
                { tt::AppCall app; kp->AddRef(); }
                if (!p2m_poke(ppClientSite, kp)) {
                    tt::com_release_safe(kp);
                    return E_POINTER;
                }
            }
            return S_OK;
        }
        HRESULT WINAPI SetHostNames(const WCHAR *app, const WCHAR *obj) override
        {
            std::u16string a, b;
            if (app && !read_wstr(app, a)) return E_INVALIDARG;
            if (obj && !read_wstr(obj, b)) return E_INVALIDARG;
            tt::ScopedLock lk2(o_->mu_);
            o_->host_app_ = std::move(a);
            o_->host_obj_ = std::move(b);
            lk2.unlock();
            return S_OK;
        }
        HRESULT WINAPI Close(DWORD) override
        {
            UnwindHostPinM pin(&o_->host_bridge_);
            tt::CallRefs refs;
            tt::IUnknown *csp = nullptr;
            {
                std::shared_ptr<tt::IUnknown> cs;
                tt::ScopedLock lk2(o_->mu_);
                cs = o_->client_site_;
                lk2.unlock();
                csp = pin_sp(refs, cs);
                cs.reset();
            }
            if (csp && probe_com_obj(csp, 3)) {
                static constexpr GUID IID_IOleClientSite_l = { 0x00000118, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
                IOleClientSite_l *ocs = nullptr;
                HRESULT qhr = E_NOINTERFACE;
                qhr = guest_qi_m(csp, IID_IOleClientSite_l, reinterpret_cast<void **>(&ocs));
                if (ocs) refs.hold(ocs, com_rel_m);
                if (ok_hr(qhr) && ocs && probe_com_obj(ocs, 6)) {
                    IOleContainer_l *cont = nullptr;
                    HRESULT ghr = E_FAIL;
                    { tt::AppCall app; ghr = ocs->GetContainer(&cont); }
                    if (cont) refs.hold(cont, com_rel_m);
                    if (ok_hr(ghr) && cont && probe_com_obj(cont, 6)) {
                        { tt::AppCall app; cont->LockContainer(FALSE); }
                    }
                    if (cont) refs.undo(cont);
                }
                if (ocs) refs.undo(ocs);
            }
            o_->teardown_cycles();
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
        HRESULT WINAPI DoVerb(LONG iVerb, MSG_m *, tt::IUnknown *, LONG, HWND, const RECT_m *) override
        {
            if (iVerb == 0 /* OLEIVERB_PRIMARY */ || iVerb == -1 /* OLEIVERB_SHOW */ ||
                iVerb == -4 /* OLEIVERB_UIACTIVATE */ || iVerb == -5 /* OLEIVERB_INPLACEACTIVATE */) {
                if (o_->doc_ext_) o_->doc_ext_->activate_me();
            }
            return S_OK;
        }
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
            if (!tt_probe_out_ptr((void **)pszUserType)) return E_POINTER;
            static const WCHAR kType[] = { 'H','T','M','L',' ','D','o','c','u','m','e','n','t', 0 };
            WCHAR *ut = tt_co_wcsdup(kType);
            if (!ut) return E_OUTOFMEMORY;
            if (!tt_probe_poke_copy(pszUserType, &ut, sizeof(ut))) { tt_CoTaskMemFree(ut); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI SetExtent(DWORD, SIZE_m *psizel) override
        {
            if (!psizel || !tt_mem_readable(psizel, sizeof(SIZE_m))) return E_POINTER;
            SIZE_m sz = *psizel;
            tt::ScopedLock lk2(o_->mu_); o_->extent_ = sz; lk2.unlock();
            return S_OK;
        }
        HRESULT WINAPI GetExtent(DWORD, SIZE_m *psizel) override
        {
            if (!psizel || !tt_mem_writable(psizel, sizeof(SIZE_m))) return E_POINTER;
            tt::ScopedLock lk2(o_->mu_); SIZE_m sz = o_->extent_; lk2.unlock();
            *psizel = sz;
            return S_OK;
        }
        HRESULT WINAPI Advise(tt::IUnknown *, DWORD *pdwConnection) override
        {
            if (!pdwConnection || !tt_mem_writable(pdwConnection, sizeof(DWORD))) return E_POINTER;
            tt::ScopedLock lk2(o_->mu_); DWORD cookie = o_->next_advise_cookie_++; lk2.unlock();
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
        HRESULT WINAPI TT_NOSP QueryStatus(const GUID *pguidCmdGroup, ULONG cCmds, OLECMD_m *prgCmds, OLECMDTEXT_m *) override
        {
            if (!prgCmds || cCmds == 0) return E_INVALIDARG;
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)cCmds, sizeof(OLECMD_m), &bytes)) return E_INVALIDARG;
            if (!tt_mem_writable(prgCmds, bytes)) return E_POINTER;
            GUID cg{};
            bool has_cg = false;
            if (pguidCmdGroup) {
                if (!tt_mem_readable(pguidCmdGroup, sizeof(GUID))) return E_POINTER;
                memcpy(&cg, pguidCmdGroup, sizeof(GUID));
                has_cg = true;
            }
            static constexpr GUID CGID_MSHTML_l = { 0xDE4BA900, 0x59CA, 0x11CF, { 0x95,0x92,0x44,0x45,0x53,0x54,0x00,0x00 } };
            static constexpr HRESULT OLECMDERR_E_NOTSUPPORTED_l = (HRESULT)0x80040100u;
            static constexpr HRESULT OLECMDERR_E_UNKNOWNGROUP_l = (HRESULT)0x80040104u;
            if (has_cg && !(cg == CGID_MSHTML_l)) return OLECMDERR_E_UNKNOWNGROUP_l;
            bool design = false;
            DWORD justify = 0;
            {
                tt::ScopedLock lk2(o_->mu_);
                design = tt_u16_ascii_ieq(o_->design_mode_, "On");
                justify = o_->edit_justify_;
                lk2.unlock();
            }
            static const DWORD kStdCmds[] = {
                0, 1, 1, 1, 3, 1, 3, 3, 3, 1, 3, 1, 1, 1, 1, 1, 1, 3, 1, 1, 1, 0, 3, 3,
                0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 1, 1, 0, 0, 1, 0, 0, 0, 1, 1
            };
            bool any_supported = false;
            for (ULONG i = 0; i < cCmds; i++) {
                DWORD id = prgCmds[i].cmdID;
                DWORD f = 0;
                if (!has_cg) {
                    if (id < sizeof(kStdCmds) / sizeof(kStdCmds[0])) f = kStdCmds[id];
                } else {
                    if (id == 31 /* IDM_SELECTALL */) f = 3u;
                    else if (design && (id == 57 || id == 59 || id == 60) && id == justify) f = 7u;
                    else f = design ? 3u : 1u;
                }
                prgCmds[i].cmdf = f;
                if (f) any_supported = true;
            }
            return (cCmds == 1 && !any_supported) ? OLECMDERR_E_NOTSUPPORTED_l : S_OK;
        }
        HRESULT WINAPI Exec(const GUID *pguidCmdGroup, DWORD nCmdID, DWORD, VARIANT *pvaIn, VARIANT *pvaOut) override
        {
            if (pvaOut) {
                if (!tt_mem_writable(pvaOut, sizeof(VARIANT))) return E_POINTER;
                tt_VariantInit(pvaOut);
            }
            if (!pguidCmdGroup) {
                if (nCmdID == 22 /* OLECMDID_REFRESH */) {
                    tt::ScopedLock lk2(o_->mu_); o_->nav_refresh_ = true; lk2.unlock();
                    tt_mshtml::tt_mshtml_post_doc_ready(o_->doc_token_);
                    return S_OK;
                }
                if (nCmdID == 37 /* OLECMDID_ONUNLOAD */) {
                    if (pvaOut) { pvaOut->vt = VT_BOOL; pvaOut->boolVal = VARIANT_TRUE; }
                    return S_OK;
                }
                if (nCmdID == 21 /* OLECMDID_UPDATECOMMANDS */ || nCmdID > 51)
                    return (HRESULT)0x80040100u; /* OLECMDERR_E_NOTSUPPORTED */
            } else {
                GUID cg{};
                if (!tt_mem_readable(pguidCmdGroup, sizeof(GUID))) return E_POINTER;
                memcpy(&cg, pguidCmdGroup, sizeof(GUID));
                static constexpr GUID CGID_MSHTML_l = { 0xDE4BA900, 0x59CA, 0x11CF, { 0x95,0x92,0x44,0x45,0x53,0x54,0x00,0x00 } };
                if (cg == CGID_MSHTML_l) {
                    if (nCmdID == 2127 /* IDM_EDITMODE */) {
                        tt::ScopedLock lk2(o_->mu_);
                        bool was_on = tt_u16_ascii_ieq(o_->design_mode_, "On");
                        o_->design_mode_ = u"On";
                        lk2.unlock();
                        if (!was_on) {
                            if (o_->doc_ext_) o_->doc_ext_->post_set_title();
                            tt_mshtml::tt_mshtml_post_doc_ready(o_->doc_token_);
                        }
                        return S_OK;
                    }
                    if (nCmdID == 18 /* IDM_FONTNAME */) {
                        bool changed = false;
                        if (pvaIn && tt_mem_readable(pvaIn, sizeof(VARIANT)) && pvaIn->vt == VT_BSTR && pvaIn->bstrVal) {
                            std::u16string fn;
                            if (read_wstr(pvaIn->bstrVal, fn)) {
                                tt::ScopedLock lk2(o_->mu_); o_->edit_fontname_ = std::move(fn); lk2.unlock();
                                changed = true;
                            }
                        }
                        if (pvaOut) {
                            tt::ScopedLock lk2(o_->mu_); std::u16string fn = o_->edit_fontname_; lk2.unlock();
                            pvaOut->vt = VT_BSTR;
                            pvaOut->bstrVal = tt_alloc_bstr(fn);
                        }
                        if (changed && o_->doc_ext_) o_->doc_ext_->post_update_ui();
                        return S_OK;
                    }
                    if (nCmdID == 57 /* IDM_JUSTIFYCENTER */ || nCmdID == 59 /* IDM_JUSTIFYLEFT */ || nCmdID == 60 /* IDM_JUSTIFYRIGHT */) {
                        tt::ScopedLock lk2(o_->mu_); o_->edit_justify_ = nCmdID; lk2.unlock();
                        if (o_->doc_ext_) o_->doc_ext_->post_update_ui();
                        return S_OK;
                    }
                    if (nCmdID == 2150 /* IDM_HORIZONTALLINE */) {
                        if (o_->doc_ext_) o_->doc_ext_->post_update_ui();
                        return S_OK;
                    }
                }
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
        HRESULT WINAPI CreateMarkupPointer(void **pp) override { return tt_mshtml::tt_mshtml_create_markup_pointer(&o_->host_bridge_, pp); }
        HRESULT WINAPI CreateMarkupContainer(void **pp) override
        {
            if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_INVALIDARG;
            *pp = nullptr;
            tt::IUnknown *sub = nullptr;
            HRESULT hr = o_->host_bridge_.host_create_subdoc(reinterpret_cast<void **>(&sub));
            if (err_hr(hr) || !sub) return err_hr(hr) ? hr : E_OUTOFMEMORY;
            static constexpr GUID kIID_MC = { 0x3050F5F9, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
            hr = sub->QueryInterface(kIID_MC, pp);
            sub->Release();
            return hr;
        }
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
            return tt_mshtml::tt_mshtml_dom_create_element(o_->dom_tree_, name, reinterpret_cast<void **>(ppElement));
        }
        HRESULT WINAPI CloneElement(IHTMLElement_m *pElem, IHTMLElement_m **pp) override
        {
            if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
            *pp = nullptr;
            if (!pElem || !tt_probe_com_slots(pElem, {0})) return E_INVALIDARG;
            UnwindHostPinM pin(&o_->host_bridge_);
            static constexpr GUID kIID_DOMNode = { 0x3050F5DA, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
            static constexpr GUID kIID_Elem = { 0x3050F1FF, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
            tt::IUnknown *dn = nullptr;
            HRESULT hr;
            {
                tt::StackGuid sg_dn(kIID_DOMNode);
                if (!sg_dn) return E_OUTOFMEMORY;
                tt::AppCall app;
                hr = pElem->QueryInterface(sg_dn, reinterpret_cast<void **>(&dn));
            }
            if (err_hr(hr) || !dn) return err_hr(hr) ? hr : E_INVALIDARG;
            tt::CallRefs refs;
            refs.hold(dn, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            void *clone_fn = nullptr;
            if (!tt_peek_com_slot(dn, 15, &clone_fn)) return E_INVALIDARG;
            using fn_clone = HRESULT (WINAPI *)(tt::IUnknown *, VARIANT_BOOL, tt::IUnknown **);
            tt::IUnknown *cloned = nullptr;
            { tt::AppCall app; hr = reinterpret_cast<fn_clone>(clone_fn)(dn, VARIANT_FALSE, &cloned); }
            if (err_hr(hr) || !cloned) return err_hr(hr) ? hr : E_FAIL;
            refs.hold(cloned, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            if (!tt_probe_com_slots(cloned, {0})) return E_INVALIDARG;
            IHTMLElement_m *el = nullptr;
            {
                tt::StackGuid sg_el(kIID_Elem);
                if (!sg_el) return E_OUTOFMEMORY;
                tt::AppCall app;
                hr = cloned->QueryInterface(sg_el, reinterpret_cast<void **>(&el));
            }
            if (err_hr(hr) || !el) return err_hr(hr) ? hr : E_NOINTERFACE;
            if (!p2m_poke(pp, el)) { tt::com_release_safe(el); return E_POINTER; }
            return S_OK;
        }
        static bool is_positioned_markup_ptr(void *p)
        {
            if (!p || !tt_probe_com_slots(p, {0})) return false;
            static constexpr GUID kIID_MP = { 0x3050F49F, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
            tt::IUnknown *mp = nullptr;
            HRESULT hr;
            {
                tt::StackGuid sg_mp(kIID_MP);
                if (!sg_mp) return false;
                tt::AppCall app;
                hr = static_cast<tt::IUnknown *>(p)->QueryInterface(sg_mp, reinterpret_cast<void **>(&mp));
            }
            if (err_hr(hr) || !mp) return false;
            tt::CallRefs refs;
            refs.hold(mp, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
            void *pos_fn = nullptr;
            if (!tt_peek_com_slot(mp, 9, &pos_fn)) return false;
            using fn_is_pos = HRESULT (WINAPI *)(void *, BOOL *);
            BOOL pos = FALSE;
            { tt::AppCall app; hr = reinterpret_cast<fn_is_pos>(pos_fn)(mp, &pos); }
            return ok_hr(hr) && pos != FALSE;
        }
        HRESULT WINAPI InsertElement(IHTMLElement_m *pElem, void *pStart, void *pFinish) override
        {
            if (!pElem || !tt_probe_com_slots(pElem, {0})) return E_INVALIDARG;
            UnwindHostPinM pin(&o_->host_bridge_);
            if (!pStart || !is_positioned_markup_ptr(pStart)) return E_INVALIDARG;
            if (pFinish && !is_positioned_markup_ptr(pFinish)) return E_INVALIDARG;
            static constexpr GUID kIID_DOMNode = { 0x3050F5DA, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
            tt::IUnknown *child_dn = nullptr;
            HRESULT hr;
            {
                tt::StackGuid sg_dn(kIID_DOMNode);
                if (!sg_dn) return E_OUTOFMEMORY;
                tt::AppCall app;
                hr = pElem->QueryInterface(sg_dn, reinterpret_cast<void **>(&child_dn));
            }
            if (err_hr(hr) || !child_dn) return err_hr(hr) ? hr : E_INVALIDARG;
            tt::CallRefs refs;
            refs.hold(child_dn, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            tt::IUnknown *body = nullptr;
            hr = tt_mshtml::tt_mshtml_dom_get_body(o_->dom_tree_, reinterpret_cast<void **>(&body));
            if (err_hr(hr) || !body)
                hr = tt_mshtml::tt_mshtml_dom_get_document_element(o_->dom_tree_, reinterpret_cast<void **>(&body));
            if (err_hr(hr) || !body) return S_OK;
            refs.hold(body, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            tt::IUnknown *body_dn = nullptr;
            {
                tt::StackGuid sg_dn(kIID_DOMNode);
                if (!sg_dn) return E_OUTOFMEMORY;
                tt::AppCall app;
                hr = body->QueryInterface(sg_dn, reinterpret_cast<void **>(&body_dn));
            }
            if (err_hr(hr) || !body_dn) return S_OK;
            refs.hold(body_dn, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            void *append_fn = nullptr;
            if (!tt_peek_com_slot(body_dn, 19, &append_fn)) return S_OK;
            using fn_append = HRESULT (WINAPI *)(tt::IUnknown *, tt::IUnknown *, tt::IUnknown **);
            tt::IUnknown *out_n = nullptr;
            { tt::AppCall app; hr = reinterpret_cast<fn_append>(append_fn)(body_dn, child_dn, &out_n); }
            if (out_n) tt::com_release_safe(out_n);
            return hr;
        }
        HRESULT WINAPI RemoveElement(IHTMLElement_m *pElem) override
        {
            if (!pElem || !tt_probe_com_slots(pElem, {0})) return E_INVALIDARG;
            UnwindHostPinM pin(&o_->host_bridge_);
            static constexpr GUID kIID_DOMNode = { 0x3050F5DA, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
            tt::IUnknown *dn = nullptr;
            HRESULT hr;
            {
                tt::StackGuid sg_dn(kIID_DOMNode);
                if (!sg_dn) return E_OUTOFMEMORY;
                tt::AppCall app;
                hr = pElem->QueryInterface(sg_dn, reinterpret_cast<void **>(&dn));
            }
            if (err_hr(hr) || !dn) return err_hr(hr) ? hr : E_INVALIDARG;
            tt::CallRefs refs;
            refs.hold(dn, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            void *par_fn = nullptr;
            if (!tt_peek_com_slot(dn, 8, &par_fn)) return S_OK;
            using fn_get_par = HRESULT (WINAPI *)(tt::IUnknown *, tt::IUnknown **);
            tt::IUnknown *par = nullptr;
            { tt::AppCall app; hr = reinterpret_cast<fn_get_par>(par_fn)(dn, &par); }
            if (err_hr(hr) || !par) return S_OK;
            refs.hold(par, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            void *rm_fn = nullptr;
            if (!tt_peek_com_slot(par, 13, &rm_fn)) return S_OK;
            using fn_rm = HRESULT (WINAPI *)(tt::IUnknown *, tt::IUnknown *, tt::IUnknown **);
            tt::IUnknown *removed = nullptr;
            { tt::AppCall app; hr = reinterpret_cast<fn_rm>(rm_fn)(par, dn, &removed); }
            if (removed) tt::com_release_safe(removed);
            return hr;
        }
        HRESULT WINAPI Remove(void *pStart, void *pFinish) override
        {
            UnwindHostPinM pin(&o_->host_bridge_);
            if (!pStart || !pFinish || !is_positioned_markup_ptr(pStart) || !is_positioned_markup_ptr(pFinish))
                return E_INVALIDARG;
            return S_OK;
        }
        HRESULT WINAPI Copy(void *pStart, void *pFinish, void *pTarget) override
        {
            UnwindHostPinM pin(&o_->host_bridge_);
            if (!pStart || !pFinish || !pTarget ||
                !is_positioned_markup_ptr(pStart) || !is_positioned_markup_ptr(pFinish) || !is_positioned_markup_ptr(pTarget))
                return E_INVALIDARG;
            return S_OK;
        }
        HRESULT WINAPI Move(void *pStart, void *pFinish, void *pTarget) override
        {
            UnwindHostPinM pin(&o_->host_bridge_);
            if (!pStart || !pFinish || !pTarget ||
                !is_positioned_markup_ptr(pStart) || !is_positioned_markup_ptr(pFinish) || !is_positioned_markup_ptr(pTarget))
                return E_INVALIDARG;
            return S_OK;
        }
        HRESULT WINAPI InsertText(WCHAR *pchText, LONG cch, void *pTarget) override
        {
            UnwindHostPinM pin(&o_->host_bridge_);
            if (!pTarget || !is_positioned_markup_ptr(pTarget)) return E_INVALIDARG;
            if (cch == 0) return S_OK;
            if (!pchText) return E_INVALIDARG;
            std::u16string text;
            if (cch < 0) {
                if (!read_wstr(pchText, text)) return E_INVALIDARG;
            } else {
                size_t bytes = 0;
                if (!tt::checked_mul((size_t)cch, sizeof(WCHAR), &bytes) || !tt_mem_readable(pchText, bytes))
                    return E_INVALIDARG;
                if (!tt::try_str_reserve(text, (size_t)cch)) return E_OUTOFMEMORY;
                text.resize((size_t)cch);
                if (!tt_probe_peek_copy(text.data(), pchText, bytes)) return E_INVALIDARG;
            }
            if (text.empty()) return S_OK;
            tt::IUnknown *tn = nullptr;
            HRESULT hr = tt_mshtml::tt_mshtml_dom_create_text(o_->dom_tree_, text, reinterpret_cast<void **>(&tn));
            std::u16string().swap(text);
            if (err_hr(hr) || !tn) return err_hr(hr) ? hr : E_OUTOFMEMORY;
            tt::CallRefs refs;
            refs.hold(tn, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            tt::IUnknown *body = nullptr;
            hr = tt_mshtml::tt_mshtml_dom_get_body(o_->dom_tree_, reinterpret_cast<void **>(&body));
            if (err_hr(hr) || !body)
                hr = tt_mshtml::tt_mshtml_dom_get_document_element(o_->dom_tree_, reinterpret_cast<void **>(&body));
            if (err_hr(hr) || !body) return S_OK;
            refs.hold(body, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            static constexpr GUID kIID_DOMNode = { 0x3050F5DA, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
            tt::IUnknown *body_dn = nullptr;
            {
                tt::StackGuid sg_dn(kIID_DOMNode);
                if (!sg_dn) return E_OUTOFMEMORY;
                tt::AppCall app;
                hr = body->QueryInterface(sg_dn, reinterpret_cast<void **>(&body_dn));
            }
            if (err_hr(hr) || !body_dn) return S_OK;
            refs.hold(body_dn, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            void *append_fn = nullptr;
            if (!tt_peek_com_slot(body_dn, 19, &append_fn)) return S_OK;
            using fn_append = HRESULT (WINAPI *)(tt::IUnknown *, tt::IUnknown *, tt::IUnknown **);
            tt::IUnknown *out_n = nullptr;
            { tt::AppCall app; hr = reinterpret_cast<fn_append>(append_fn)(body_dn, tn, &out_n); }
            if (out_n) tt::com_release_safe(out_n);
            return hr;
        }
        HRESULT WINAPI ParseString(WCHAR *pchHTML, DWORD, void **ppContainerResult, void *, void *) override
        {
            if (ppContainerResult) {
                if (!tt_mem_writable(ppContainerResult, sizeof(void *))) return E_POINTER;
                *ppContainerResult = nullptr;
            }
            if (!pchHTML) return E_INVALIDARG;
            if (o_->is_uninitialized()) return E_UNEXPECTED_m;
            std::u16string html;
            if (!read_wstr(pchHTML, html)) return E_INVALIDARG;
            o_->ingest_html(html, false);
            if (ppContainerResult) {
                static constexpr GUID IID_IMarkupContainer_l = { 0x3050F5F9, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
                tt::StackGuid sg_mc(IID_IMarkupContainer_l);
                if (!sg_mc) return E_OUTOFMEMORY;
                o_->QueryInterface(sg_mc, ppContainerResult);
            }
            return S_OK;
        }
        HRESULT WINAPI ParseGlobal(HGLOBAL_m hg, DWORD fl, void **pp, void *ps, void *pf) override
        {
            if (pp) {
                if (!tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
                *pp = nullptr;
            }
            if (!hg) return E_INVALIDARG;
            if (o_->is_uninitialized()) return E_UNEXPECTED_m;
            SIZE_T sz = tt_GlobalSize((HANDLE)hg);
            void *ptr = tt_GlobalLock((HANDLE)hg);
            if (!ptr || sz == 0) {
                if (ptr) tt_GlobalUnlock((HANDLE)hg);
                return E_INVALIDARG;
            }
            const auto *b = static_cast<const uint8_t *>(ptr);
            std::u16string html;
            bool oom = false;
            if (sz >= 2 && b[0] == 0xFF && b[1] == 0xFE) {
                size_t n16 = (sz - 2) / 2;
                const uint8_t *p16 = b + 2;
                size_t len = 0;
                while (len < n16 && (p16[len * 2] != 0 || p16[len * 2 + 1] != 0)) len++;
                if (!tt::try_str_reserve(html, len)) {
                    oom = true;
                } else {
                    html.resize(len);
                    for (size_t i = 0; i < len; i++)
                        html[i] = (char16_t)((uint16_t)p16[i * 2] | ((uint16_t)p16[i * 2 + 1] << 8));
                }
            } else {
                size_t off = (sz >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF) ? 3 : 0;
                const char *s = reinterpret_cast<const char *>(b + off);
                size_t rem = sz - off;
                size_t len = 0;
                while (len < rem && s[len] != '\0') len++;
                std::string raw;
                if (!tt::try_str_reserve(raw, len) || !tt::try_str_reserve(html, len)) {
                    oom = true;
                } else {
                    raw.assign(s, len);
                    html = tt_utf8_to_u16(raw.data(), raw.size());
                }
            }
            tt_GlobalUnlock((HANDLE)hg);
            if (oom) return E_OUTOFMEMORY;
            return ParseString(reinterpret_cast<WCHAR *>(html.data()), fl, pp, ps, pf);
        }
        HRESULT WINAPI IsScopedElement(IHTMLElement_m *, BOOL *pf) override { if (!pf || !tt_mem_writable(pf, sizeof(BOOL))) return E_POINTER; *pf = TRUE; return S_OK; }
        HRESULT WINAPI GetElementTagId(IHTMLElement_m *pElem, DWORD *ptagId) override
        {
            if (!tt_probe_com_iface(pElem, 15, true) || !ptagId || !tt_mem_writable(ptagId, sizeof(DWORD))) return E_INVALIDARG;
            UnwindHostPinM pin(&o_->host_bridge_);
            BSTR tag = nullptr;
            HRESULT hr;
            { tt::AppCall app; hr = pElem->get_tagName(&tag); }
            if (err_hr(hr)) return hr;
            DWORD tag_id = 0;
            hr = GetTagIDForName(tag, &tag_id);
            if (tag) tt_SysFreeString(tag);
            if (!p2m_poke(ptagId, tag_id)) return E_POINTER;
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
            if (!ptagId || !p2m_poke(ptagId, (DWORD)0 /* TAGID_NULL */)) return E_POINTER;
            std::u16string nm;
            if (!bstrName || !read_wstr((const WCHAR *)bstrName, nm)) return E_INVALIDARG;
            size_t n = 0;
            const TagEntry *tags = tag_table(&n);
            for (size_t i = 0; i < n; i++) {
                if (eq_ascii_ci(nm, tags[i].name)) return p2m_poke(ptagId, tags[i].id) ? S_OK : E_POINTER;
            }
            return p2m_poke(ptagId, (DWORD)1 /* TAGID_UNKNOWN */) ? S_OK : E_POINTER;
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
            UnwindHostPinM pin(&o_->host_bridge_);
            auto next = make_com_ref(pUnkSite, true);
            std::shared_ptr<tt::IUnknown> old;
            tt::ScopedLock lk2(o_->mu_);
            old = std::move(o_->site_);
            o_->site_ = std::move(next);
            lk2.unlock();
            return S_OK;
        }
        HRESULT WINAPI GetSite(const GUID &riid, void **ppvSite) override
        {
            HRESULT err = E_NOINTERFACE;
            GUID giid{};
            if (!probe_qi(tt_refiid_ptr(riid), ppvSite, &giid, &err)) return err;
            tt::CallRefs refs;
            tt::ScopedLock lk2(o_->mu_);
            auto keep = o_->site_;
            lk2.unlock();
            if (!keep) return E_FAIL;
            auto *kp = pin_sp(refs, keep);
            if (!kp) return E_OUTOFMEMORY;
            void *res = nullptr;
            HRESULT hr = guest_qi_m(kp, giid, &res);
            if (!p2m_poke(ppvSite, res)) {
                if (ok_hr(hr) && res) com_rel_m(res);
                return E_POINTER;
            }
            return hr;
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
            if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_INVALIDARG;
            *pClassID = o_->clsid_;
            return S_OK;
        }
        HRESULT WINAPI LoadHistory(IStream_m *pStream, ttcom::IBindCtx *) override
        {
            UnwindHostPinM pin(&o_->host_bridge_);
            if (pStream) {
                if (!tt_probe_com_slots(pStream, {3})) return E_INVALIDARG;
                uint32_t len = 0;
                HRESULT hr = tt_istream_read_exact(pStream, &len, sizeof(len), nullptr, E_FAIL);
                size_t want_bytes = 0;
                if (ok_hr(hr) && len > 0 && tt::checked_mul((size_t)len, sizeof(WCHAR), &want_bytes)) {
                    tt::Box<tt::TryBuf> raw;
                    if (!raw) return E_OUTOFMEMORY;
                    hr = tt_istream_read_all(pStream, *raw, want_bytes);
                    if (ok_hr(hr) && raw->size() == want_bytes) {
                        std::u16string u;
                        if (!tt::try_str_reserve(u, len)) return E_OUTOFMEMORY;
                        u.assign((const char16_t *)raw->data(), len);
                        tt::ScopedLock lk2(o_->mu_); o_->url_ = std::move(u); lk2.unlock();
                    }
                }
            }
            if (o_->doc_ext_) {
                o_->doc_ext_->post_set_title();
                o_->doc_ext_->post_update_ui();
            }
            tt_mshtml::tt_mshtml_post_doc_ready(o_->doc_token_);
            return S_OK;
        }
        HRESULT WINAPI SaveHistory(IStream_m *pStream) override
        {
            UnwindHostPinM pin(&o_->host_bridge_);
            if (pStream) {
                if (!tt_probe_com_slots(pStream, {4})) return E_INVALIDARG;
                tt::Box<std::u16string> u_box;
                if (!u_box) return E_OUTOFMEMORY;
                {
                    tt::ScopedLock lk2(o_->mu_);
                    if (!tt::try_str_reserve(*u_box, o_->url_.size())) return E_OUTOFMEMORY;
                    *u_box = o_->url_;
                }
                uint32_t len = (uint32_t)std::min<size_t>(u_box->size(), UINT32_MAX / sizeof(WCHAR));
                HRESULT hr = tt_istream_write_exact(pStream, &len, sizeof(len), nullptr, E_FAIL);
                if (ok_hr(hr) && len > 0)
                    (void)tt_istream_write_all(pStream, u_box->data(), (size_t)len * sizeof(WCHAR));
            }
            return S_OK;
        }
        HRESULT WINAPI SetPositionCookie(DWORD c) override
        {
            tt::ScopedLock lk2(o_->mu_);
            pos_cookie_ = c;
            lk2.unlock();
            return S_OK;
        }
        HRESULT WINAPI GetPositionCookie(DWORD *c) override
        {
            if (!c || !tt_mem_writable(c, sizeof(DWORD))) return E_POINTER;
            tt::ScopedLock lk2(o_->mu_);
            DWORD val = pos_cookie_;
            lk2.unlock();
            *c = val;
            return S_OK;
        }
    };

    struct CONNECTDATA_m { tt::IUnknown *pUnk; DWORD dwCookie; };
    struct IEnumConnections_m : tt::IUnknown {
        virtual HRESULT WINAPI Next(ULONG cConnections, CONNECTDATA_m *rgcd, ULONG *pcFetched) = 0;
        virtual HRESULT WINAPI Skip(ULONG cConnections) = 0;
        virtual HRESULT WINAPI Reset() = 0;
        virtual HRESULT WINAPI Clone(IEnumConnections_m **ppEnum) = 0;
    };
    class EnumConnectionsObj final : public IEnumConnections_m {
        LONG refs_ = 1;
        std::vector<std::pair<DWORD, std::shared_ptr<tt::IUnknown>>> items_;
        size_t pos_ = 0;
    public:
        explicit EnumConnectionsObj(std::vector<std::pair<DWORD, std::shared_ptr<tt::IUnknown>>> items, size_t pos = 0)
            : items_(std::move(items)), pos_(pos) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
        {
            static constexpr GUID IID_IEnumConnections_l = { 0xB196B287, 0xBAB4, 0x101A, { 0xB6,0x9C,0x00,0xAA,0x00,0x34,0x1D,0x07 } };
            HRESULT err = E_NOINTERFACE; GUID giid{};
            if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
            if (giid == IID_IUnknown || giid == IID_IEnumConnections_l) {
                AddRef(); *ppv = static_cast<IEnumConnections_m *>(this); return S_OK;
            }
            return E_NOINTERFACE;
        }
        [[gnu::noinline, gnu::cold]] static void destroy(void *p)
        {
            auto *self = static_cast<EnumConnectionsObj *>(p);
            if (!self || tt_unwind_ending) return;
            tt::UnwindUndo retry(self, destroy, false, true);
            while (!self->items_.empty()) {
                std::shared_ptr<tt::IUnknown> u = std::move(self->items_.back().second);
                self->items_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                u.reset();
            }
            retry.end();
            delete self;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI Release() override
        {
            LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
            if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
            return (ULONG)r;
        }
        HRESULT WINAPI Next(ULONG celt, CONNECTDATA_m *rgcd, ULONG *pcFetched) override
        {
            if (pcFetched) { if (!tt_mem_writable(pcFetched, sizeof(ULONG))) return E_POINTER; *pcFetched = 0; }
            if (celt == 0) return S_OK;
            if (!rgcd || !tt_probe_write_array(rgcd, celt, sizeof(CONNECTDATA_m))) return E_POINTER;
            tt::SelfPin<EnumConnectionsObj> pin(this);
            tt::CallRefs refs;
            tt::BoxVec<CONNECTDATA_m> out_box;
            if (!out_box.v) return E_OUTOFMEMORY;
            auto &out = *out_box.v;
            size_t rem = (pos_ < items_.size()) ? (items_.size() - pos_) : 0;
            size_t want = std::min<size_t>(celt, rem);
            if (want && !tt::try_vec_grow(out, want)) return E_OUTOFMEMORY;
            while (out.size() < celt && pos_ < items_.size()) {
                DWORD cookie = items_[pos_].first;
                tt::IUnknown *u = items_[pos_].second.get();
                pos_++;
                if (u) {
                    if (!tt_probe_com_iface(u, 3, true)) return E_POINTER;
                    { tt::AppCall app; u->AddRef(); }
                    refs.hold(u, com_rel_m);
                }
                if (!tt::try_vec_grow(out, out.size() + 1)) return E_OUTOFMEMORY;
                out.push_back(CONNECTDATA_m{ u, cookie });
            }
            ULONG n = (ULONG)out.size();
            size_t bytes = 0;
            if (n > 0 && (!tt::checked_mul((size_t)n, sizeof(CONNECTDATA_m), &bytes) ||
                          !tt_probe_poke_copy(rgcd, out.data(), bytes)))
                return E_POINTER;
            if (pcFetched && !p2m_poke(pcFetched, n)) {
                if (n > 0) p2m_poke_zero(rgcd, bytes);
                return E_POINTER;
            }
            for (const auto &cd : out) if (cd.pUnk) refs.give(cd.pUnk);
            return (n == celt) ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Skip(ULONG celt) override
        {
            size_t rem = (pos_ < items_.size()) ? (items_.size() - pos_) : 0;
            if (celt <= rem) { pos_ += celt; return S_OK; }
            pos_ = items_.size();
            return S_FALSE;
        }
        HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
        HRESULT WINAPI Clone(IEnumConnections_m **ppEnum) override
        {
            if (!tt_probe_out_ptr((void **)ppEnum)) return E_POINTER;
            IEnumConnections_m *en = new (std::nothrow) EnumConnectionsObj(items_, pos_);
            if (!en) return E_OUTOFMEMORY;
            if (!tt_probe_poke_copy(ppEnum, &en, sizeof(en))) { en->Release(); return E_POINTER; }
            return S_OK;
        }
    };

    struct ConnPointSub final : public IConnectionPoint_m {
        HtmlDocumentObj *o_;
        GUID conn_iid_;
        ConnPointSub(HtmlDocumentObj *o, const GUID &iid) : o_(o), conn_iid_(iid) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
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
            *pIID = conn_iid_;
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
            UnwindHostPinM pin(&o_->host_bridge_);
            void *disp = nullptr;
            HRESULT qhr;
            qhr = guest_qi_m(pUnkSink, IID_IDispatch_m, &disp);
            if (!ok_hr(qhr) || !disp) return (HRESULT)0x80040202 /* CONNECT_E_CANNOTCONNECT */;
            if (!probe_com_obj(disp, 7)) {
                if (probe_com_obj(disp, 3)) { tt::AppCall app; static_cast<tt::IUnknown *>(disp)->Release(); }
                return (HRESULT)0x80040202 /* CONNECT_E_CANNOTCONNECT */;
            }
            auto sink = make_com_ref(static_cast<IDispatch *>(disp), false);
            bool takes_ev = (conn_iid_ == DIID_HTMLDocumentEvents2_m);
            tt::ScopedLock lk2(o_->mu_);
            DWORD cookie = ++o_->next_sink_cookie_;
            lk2.unlock();
            if (pdwCookie && !p2m_poke(pdwCookie, cookie)) return E_POINTER;
            tt::ScopedLock lk3(o_->mu_);
            if (!tt::try_vec_grow(o_->event_sinks_, o_->event_sinks_.size() + 1)) {
                lk3.unlock();
                if (pdwCookie) (void)p2m_poke(pdwCookie, (DWORD)0);
                return E_OUTOFMEMORY;
            }
            o_->event_sinks_.push_back(DocEventSink{ cookie, conn_iid_, takes_ev, std::move(sink) });
            lk3.unlock();
            return S_OK;
        }
        HRESULT WINAPI Unadvise(DWORD dwCookie) override
        {
            std::shared_ptr<IDispatch> dropped;
            tt::ScopedLock lk2(o_->mu_);
            for (size_t i = 0; i < o_->event_sinks_.size(); i++) {
                if (o_->event_sinks_[i].cookie == dwCookie) {
                    dropped = std::move(o_->event_sinks_[i].sink);
                    o_->event_sinks_.erase(o_->event_sinks_.begin() + (long)i);
                    break;
                }
            }
            lk2.unlock();
            return dropped ? S_OK : (HRESULT)0x80040200 /* CONNECT_E_NOCONNECTION */;
        }
        HRESULT WINAPI EnumConnections(void **ppEnum) override
        {
            if (!tt_probe_out_ptr(ppEnum)) return E_POINTER;
            std::vector<std::pair<DWORD, std::shared_ptr<tt::IUnknown>>> snap;
            tt::ScopedLock lk2(o_->mu_);
            if (!tt::try_vec_grow(snap, o_->event_sinks_.size())) {
                lk2.unlock();
                return E_OUTOFMEMORY;
            }
            for (const auto &kv : o_->event_sinks_) {
                if (kv.diid == conn_iid_) snap.push_back({ kv.cookie, kv.sink });
            }
            lk2.unlock();
            IEnumConnections_m *en = new (std::nothrow) EnumConnectionsObj(std::move(snap));
            if (!en) return E_OUTOFMEMORY;
            void *out_p = en;
            if (!tt_probe_poke_copy(ppEnum, &out_p, sizeof(out_p))) { en->Release(); return E_POINTER; }
            return S_OK;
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
            static constexpr GUID DIID_HTMLDocumentEvents_l = { 0x3050F260, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
            if (riid == IID_IDispatch_m) {
                o_->AddRef(); *ppCP = static_cast<IConnectionPoint_m *>(&o_->conn_point_); return S_OK;
            }
            if (riid == DIID_HTMLDocumentEvents_l) {
                o_->AddRef(); *ppCP = static_cast<IConnectionPoint_m *>(&o_->conn_point_ev1_); return S_OK;
            }
            if (riid == DIID_HTMLDocumentEvents2_m) {
                o_->AddRef(); *ppCP = static_cast<IConnectionPoint_m *>(&o_->conn_point_ev2_); return S_OK;
            }
            if (riid == IID_IPropertyNotifySink_m) {
                o_->AddRef(); *ppCP = static_cast<IConnectionPoint_m *>(&o_->prop_notify_cp_); return S_OK;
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
            UnwindHostPinM pin(&o_->host_bridge_);
            void *pns = nullptr;
            HRESULT qhr;
            qhr = guest_qi_m(pUnkSink, IID_IPropertyNotifySink_m, &pns);
            if (!ok_hr(qhr) || !pns) return (HRESULT)0x80040202 /* CONNECT_E_CANNOTCONNECT */;
            if (!probe_com_obj(pns, 5)) {
                if (probe_com_obj(pns, 3)) { tt::AppCall app; static_cast<tt::IUnknown *>(pns)->Release(); }
                return (HRESULT)0x80040202 /* CONNECT_E_CANNOTCONNECT */;
            }
            auto sink = make_com_ref(static_cast<IPropertyNotifySink_m *>(pns), false);
            tt::ScopedLock lk2(o_->mu_);
            DWORD cookie = ++o_->next_sink_cookie_;
            lk2.unlock();
            if (pdwCookie && !p2m_poke(pdwCookie, cookie)) return E_POINTER;
            tt::ScopedLock lk3(o_->mu_);
            if (!tt::try_vec_grow(o_->prop_sinks_, o_->prop_sinks_.size() + 1)) {
                lk3.unlock();
                if (pdwCookie) (void)p2m_poke(pdwCookie, (DWORD)0);
                return E_OUTOFMEMORY;
            }
            o_->prop_sinks_.push_back({ cookie, std::move(sink) });
            lk3.unlock();
            return S_OK;
        }
        HRESULT WINAPI Unadvise(DWORD dwCookie) override
        {
            std::shared_ptr<IPropertyNotifySink_m> dropped;
            tt::ScopedLock lk2(o_->mu_);
            for (size_t i = 0; i < o_->prop_sinks_.size(); i++) {
                if (o_->prop_sinks_[i].first == dwCookie) {
                    dropped = std::move(o_->prop_sinks_[i].second);
                    o_->prop_sinks_.erase(o_->prop_sinks_.begin() + (long)i);
                    break;
                }
            }
            lk2.unlock();
            return dropped ? S_OK : (HRESULT)0x80040200 /* CONNECT_E_NOCONNECTION */;
        }
        HRESULT WINAPI EnumConnections(void **ppEnum) override
        {
            if (!tt_probe_out_ptr(ppEnum)) return E_POINTER;
            std::vector<std::pair<DWORD, std::shared_ptr<tt::IUnknown>>> snap;
            tt::ScopedLock lk2(o_->mu_);
            if (!tt::try_vec_grow(snap, o_->prop_sinks_.size())) {
                lk2.unlock();
                return E_OUTOFMEMORY;
            }
            for (const auto &kv : o_->prop_sinks_) snap.push_back({ kv.first, kv.second });
            lk2.unlock();
            IEnumConnections_m *en = new (std::nothrow) EnumConnectionsObj(std::move(snap));
            if (!en) return E_OUTOFMEMORY;
            void *out_p = en;
            if (!tt_probe_poke_copy(ppEnum, &out_p, sizeof(out_p))) { en->Release(); return E_POINTER; }
            return S_OK;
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
            p->fltVal = tt_mshtml::tt_mshtml_dom_get_document_mode(o_->dom_tree_);
            return S_OK;
        }
        HRESULT WINAPI put_onstorage(VARIANT v) override { return o_->put_doc_on(u"storage", v); }
        HRESULT WINAPI get_onstorage(VARIANT *p) override { return o_->get_doc_on(u"storage", p); }
        HRESULT WINAPI put_onstoragecommit(VARIANT v) override { return o_->put_doc_on(u"storagecommit", v); }
        HRESULT WINAPI get_onstoragecommit(VARIANT *p) override { return o_->get_doc_on(u"storagecommit", p); }
        HRESULT WINAPI getElementById(BSTR id, void **p) override
        {
            std::u16string s;
            if (!read_bstr_or_empty(id, s)) return E_INVALIDARG;
            static constexpr GUID IID_IHTMLElement2_l = { 0x3050F434, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
            return tt_mshtml::tt_mshtml_dom_get_element_by_id(o_->dom_tree_, s, IID_IHTMLElement2_l, p);
        }
        HRESULT WINAPI updateSettings() override { return S_OK; }
    };

    struct DocHostBridge final : public tt_mshtml::IMshtmlDocumentHost {
        HtmlDocumentObj *o_;
        explicit DocHostBridge(HtmlDocumentObj *o) : o_(o) {}
        static void safe_guest_release(tt::IUnknown *u)
        {
            if (u && tt_probe_com_iface(u, 3, true)) { tt::AppCall app; u->Release(); }
        }
        ULONG WINAPI host_addref() override { return o_->AddRef(); }
        ULONG WINAPI host_release() override { return o_->Release(); }
        bool host_try_addref() override { return o_->try_addref(); }
        void host_addref_inner() override { o_->inner_addref(); }
        void host_release_inner() override { o_->inner_release(); }
        std::u16string host_get_url() override
        {
            tt::ScopedLock lk2(o_->mu_);
            std::u16string u = o_->url_loaded_ ? o_->url_ : std::u16string();
            lk2.unlock();
            return u;
        }
        void host_set_url(const std::u16string &url) override
        {
            auto parsed = tt_mshtml::tt_mshtml_parse_url(url);
            tt::ScopedLock lk2(o_->mu_);
            o_->url_ = url;
            o_->url_loaded_ = true;
            o_->domain_ = parsed.hostname;
            o_->dirty_ = true;
            lk2.unlock();
            o_->fire_property_changed(-525 /* DISPID_READYSTATE */);
        }
        HRESULT WINAPI host_qi_doc(const GUID &iid, void **ppv) override { return o_->QueryInterface(iid, ppv); }
        ::IDispatch *host_raw_dispatch() override { return static_cast<::IDispatch *>(o_); }
        HRESULT host_query_service(const GUID &svc, const GUID &iid, void **ppv) override
        {
            return o_->doc_ext_ ? o_->doc_ext_->query_service(svc, iid, ppv) : E_NOINTERFACE;
        }
        void host_fire_readystate_notify() override
        {
            UnwindHostPinM pin(this);
            tt::CallRefs refs;
            tt::ScopedLock lk2(o_->mu_);
            bool is_js = o_->nav_is_js_;
            bool hist_upd = o_->nav_hist_update_;
            bool is_ext = o_->nav_external_;
            bool is_ref = o_->nav_refresh_;
            auto *cur_url_box = is_ext ? new (std::nothrow) std::u16string(o_->url_) : nullptr;
            o_->nav_is_js_ = false;
            o_->nav_hist_update_ = false;
            o_->nav_external_ = false;
            o_->nav_refresh_ = false;
            bool edit = tt_u16_ascii_ieq(o_->design_mode_, "On");
            lk2.unlock();
            if (cur_url_box) refs.hold(cur_url_box, [](void *x) { delete static_cast<std::u16string *>(x); });
            if (is_ext && cur_url_box) {
                IServiceProvider_m *sp = nullptr;
                if (ok_hr(host_get_client_site(IID_IServiceProvider_m, reinterpret_cast<void **>(&sp))) && sp) {
                    refs.hold(sp, com_rel_m);
                    static constexpr GUID IID_IWebBrowser2_l = { 0xD30C1661, 0xCDAF, 0x11D0, { 0x8A,0x3E,0x00,0xC0,0x4F,0xC9,0xE2,0x6E } };
                    tt::IUnknown *wb2 = nullptr;
                    HRESULT qhr = E_FAIL;
                    if (tt_probe_com_iface(sp, 4, true)) {
                        qhr = guest_qs_m(sp, IID_IWebBrowserApp_m, IID_IWebBrowser2_l, reinterpret_cast<void **>(&wb2));
                    }
                    refs.undo(sp);
                    if (wb2) refs.hold(wb2, com_rel_m);
                    IWebBrowserPriv_m *wbp = nullptr;
                    if (ok_hr(qhr) && wb2 && tt_probe_com_iface(wb2, 3, true)) {
                        qhr = guest_qi_m(wb2, IID_IWebBrowserPriv_m, reinterpret_cast<void **>(&wbp));
                    }
                    if (wb2) refs.undo(wb2);
                    if (wbp) refs.hold(wbp, com_rel_m);
                    if (ok_hr(qhr) && wbp && tt_probe_com_iface(wbp, 5, true)) {
                        VARIANT vuri{}, vflags{};
                        tt_VariantInit(&vuri);
                        vuri.vt = VT_BSTR;
                        vuri.bstrVal = tt_alloc_bstr(*cur_url_box);
                        refs.undo(cur_url_box);
                        cur_url_box = nullptr;
                        if (vuri.bstrVal) refs.hold(vuri.bstrVal, [](void *x) { tt_SysFreeString(static_cast<BSTR>(x)); });
                        tt_VariantInit(&vflags);
                        vflags.vt = VT_I4;
                        vflags.lVal = 0x40 /* navHyperlink */;
                        using cbc_t = HRESULT (WINAPI *)(DWORD, ttcom::IBindCtx **);
                        auto cbc = reinterpret_cast<cbc_t>(MSH_CACHED_API("ole32", "CreateBindCtx"));
                        ttcom::IBindCtx *bc = nullptr;
                        if (cbc) cbc(0, &bc);
                        if (bc) refs.hold(bc, com_rel_m);
                        { tt::AppCall app; wbp->NavigateWithBindCtx(&vuri, &vflags, nullptr, nullptr, nullptr, bc, nullptr); }
                        if (bc) refs.undo(bc);
                        if (vuri.bstrVal) refs.undo(vuri.bstrVal);
                        refs.undo(wbp);
                        return;
                    }
                    if (wbp) refs.undo(wbp);
                }
            }
            IOleCommandTarget_m *ct = nullptr;
            bool have_ct = (ok_hr(host_get_client_site(IID_IOleCommandTarget_m, reinterpret_cast<void **>(&ct))) && ct &&
                            tt_probe_com_iface(ct, 5, true));
            if (ct) refs.hold(ct, com_rel_m);
            VARIANT v1{}, v0{}, vneg1{};
            tt_VariantInit(&v1); v1.vt = VT_I4; v1.lVal = 1;
            tt_VariantInit(&v0); v0.vt = VT_I4; v0.lVal = 0;
            tt_VariantInit(&vneg1); vneg1.vt = VT_I4; vneg1.lVal = -1;
            if (have_ct) {
                { tt::AppCall app; ct->Exec(nullptr, 29 /* OLECMDID_SETDOWNLOADSTATE */, 2 /* DONTPROMPTUSER */, &v1, nullptr); }
            }
            if (o_->doc_ext_) o_->doc_ext_->fire_view_change();
            if (!is_js) {
                tt::ScopedLock lk3(o_->mu_);
                o_->ready_state_ = u"interactive";
                lk3.unlock();
                o_->fire_readystatechange();
                o_->fire_property_changed(1005);
            }
            if (have_ct) {
                { tt::AppCall app; ct->Exec(nullptr, 26 /* OLECMDID_SETPROGRESSPOS */, 2 /* DONTPROMPTUSER */, &vneg1, nullptr); }
                { tt::AppCall app; ct->Exec(nullptr, 29 /* OLECMDID_SETDOWNLOADSTATE */, 2 /* DONTPROMPTUSER */, &v0, nullptr); }
                if (!is_js) {
                    static constexpr GUID CGID_MSHTML_l = { 0xDE4BA900, 0x59CA, 0x11CF, { 0x95,0x92,0x44,0x45,0x53,0x54,0x00,0x00 } };
                    {
                        tt::StackGuid sg_cg(CGID_MSHTML_l);
                        if (sg_cg) {
                            tt::AppCall app;
                            ct->Exec(sg_cg.ptr(), 2315 /* IDM_PARSECOMPLETE */, 0, nullptr, nullptr);
                        }
                    }
                    size_t iframe_cnt = tt_mshtml::tt_mshtml_dom_count_tag(o_->dom_tree_, u"IFRAME");
                    for (size_t ic = 0; ic <= iframe_cnt; ic++) {
                        tt::AppCall app; ct->Exec(nullptr, 35 /* OLECMDID_HTTPEQUIV_DONE */, 0, nullptr, nullptr);
                    }
                    tt::ScopedLock lk3(o_->mu_);
                    o_->ready_state_ = u"complete";
                    lk3.unlock();
                    if (auto sh = o_->snapshot_script_host(false)) {
                        if (auto *shp = pin_sp(refs, sh)) shp->connect_scripts();
                    }
                    o_->fire_property_changed(-525 /* DISPID_READYSTATE */);
                    o_->fire_readystatechange();
                    bool fire_ol = false;
                    tt::ScopedLock lk4(o_->mu_);
                    if (!o_->body_onload_fired_) { o_->body_onload_fired_ = true; fire_ol = true; }
                    lk4.unlock();
                    if (fire_ol) tt_mshtml::tt_mshtml_dom_fire_body_onload(o_->dom_tree_);
                    if (hist_upd) {
                        static constexpr GUID CGID_Explorer_l = { 0x000214D0, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
                        VARIANT vh{}; tt_VariantInit(&vh); vh.vt = VT_I4; vh.lVal = 0;
                        tt::StackGuid sg_exp(CGID_Explorer_l);
                        if (sg_exp) {
                            tt::AppCall app;
                            ct->Exec(sg_exp.ptr(), 38, 0, &vh, nullptr);
                        }
                    }
                    if (!edit && !is_ref) {
                        IServiceProvider_m *sp = nullptr;
                        if (ok_hr(host_get_client_site(IID_IServiceProvider_m, reinterpret_cast<void **>(&sp))) && sp) {
                            refs.hold(sp, com_rel_m);
                            static constexpr GUID IID_IShellBrowser_l   = { 0x000214E2, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
                            static constexpr GUID IID_IBrowserService_l = { 0x02BA3B52, 0x0547, 0x11D1, { 0xB8,0x33,0x00,0xC0,0x4F,0xC9,0xB3,0x1F } };
                            tt::IUnknown *bs = nullptr;
                            HRESULT qhr = E_FAIL;
                            if (tt_probe_com_iface(sp, 4, true)) {
                                qhr = guest_qs_m(sp, IID_IShellBrowser_l, IID_IBrowserService_l, reinterpret_cast<void **>(&bs));
                            }
                            refs.undo(sp);
                            if (bs) refs.hold(bs, com_rel_m);
                            IDocObjectService_m *dos = nullptr;
                            if (ok_hr(qhr) && bs && tt_probe_com_iface(bs, 3, true)) {
                                qhr = guest_qi_m(bs, IID_IDocObjectService_m, reinterpret_cast<void **>(&dos));
                            }
                            if (bs) refs.undo(bs);
                            if (dos) refs.hold(dos, com_rel_m);
                            if (ok_hr(qhr) && dos && tt_probe_com_iface(dos, 8, true)) {
                                void *win = nullptr;
                                if (ok_hr(o_->get_parentWindow(&win)) && win) {
                                    refs.hold(win, com_rel_m);
                                    for (size_t ic = 0; ic <= iframe_cnt; ic++) {
                                        { tt::AppCall app; dos->FireNavigateComplete2(win, 0); }
                                        { tt::AppCall app; dos->FireDocumentComplete(win, 0); }
                                    }
                                    refs.undo(win);
                                }
                            }
                            if (dos) refs.undo(dos);
                        }
                    }
                } else {
                    tt::ScopedLock lk3(o_->mu_);
                    o_->ready_state_ = u"complete";
                    lk3.unlock();
                    o_->fire_property_changed(-525 /* DISPID_READYSTATE */);
                }
            } else {
                tt::ScopedLock lk3(o_->mu_);
                o_->ready_state_ = u"complete";
                lk3.unlock();
                if (!is_js) {
                    if (auto sh = o_->snapshot_script_host(false)) {
                        if (auto *shp = pin_sp(refs, sh)) shp->connect_scripts();
                    }
                }
                o_->fire_property_changed(-525 /* DISPID_READYSTATE */);
                if (!is_js) {
                    o_->fire_readystatechange();
                    bool fire_ol = false;
                    tt::ScopedLock lk4(o_->mu_);
                    if (!o_->body_onload_fired_) { o_->body_onload_fired_ = true; fire_ol = true; }
                    lk4.unlock();
                    if (fire_ol) tt_mshtml::tt_mshtml_dom_fire_body_onload(o_->dom_tree_);
                }
            }
            if (ct) refs.undo(ct);
            if (edit && o_->doc_ext_) o_->doc_ext_->post_update_ui();
        }
        const GUID &host_clsid() override { return o_->clsid_; }
        std::u16string host_get_charset() override
        {
            tt::ScopedLock lk2(o_->mu_); std::u16string s = o_->charset_; lk2.unlock();
            return s;
        }
        void host_set_charset(const std::u16string &cs) override
        {
            tt::ScopedLock lk2(o_->mu_); o_->charset_ = cs; lk2.unlock();
        }
        std::u16string host_get_ready_state() override
        {
            tt::ScopedLock lk2(o_->mu_); std::u16string s = o_->ready_state_; lk2.unlock();
            return s;
        }
        void host_set_ready_state(const std::u16string &rs) override
        {
            tt::ScopedLock lk2(o_->mu_); o_->ready_state_ = rs; lk2.unlock();
        }
        void host_post_doc_ready() override { tt_mshtml::tt_mshtml_post_doc_ready(o_->doc_token_); }
        void host_post_nav_ready(bool is_js, bool is_external = false) override
        {
            tt::ScopedLock lk2(o_->mu_);
            o_->nav_is_js_ = is_js;
            o_->nav_hist_update_ = !is_js && !is_external;
            o_->nav_external_ = is_external;
            lk2.unlock();
            tt_mshtml::tt_mshtml_post_doc_ready(o_->doc_token_);
        }
        void host_mark_dirty() override
        {
            tt::ScopedLock lk2(o_->mu_); o_->dirty_ = true; lk2.unlock();
        }
        HRESULT host_get_parent_window(void **ppv) override { return o_->get_parentWindow(ppv); }
        HRESULT host_get_client_site(const GUID &iid, void **ppv) override
        {
            if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
            *ppv = nullptr;
            tt::CallRefs refs;
            tt::ScopedLock lk2(o_->mu_); auto k = o_->client_site_; lk2.unlock();
            if (!k) return E_FAIL;
            auto *kp = pin_sp(refs, k);
            if (!kp) return E_OUTOFMEMORY;
            void *res = nullptr;
            HRESULT hr = guest_qi_m(kp, iid, &res);
            if (!p2m_poke(ppv, res)) {
                if (ok_hr(hr) && res) com_rel_m(res);
                return E_POINTER;
            }
            return hr;
        }
        HRESULT host_get_site(const GUID &iid, void **ppv) override
        {
            if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
            *ppv = nullptr;
            tt::CallRefs refs;
            tt::ScopedLock lk2(o_->mu_); auto k = o_->site_; lk2.unlock();
            if (!k) return E_FAIL;
            auto *kp = pin_sp(refs, k);
            if (!kp) return E_OUTOFMEMORY;
            void *res = nullptr;
            HRESULT hr = guest_qi_m(kp, iid, &res);
            if (!p2m_poke(ppv, res)) {
                if (ok_hr(hr) && res) com_rel_m(res);
                return E_POINTER;
            }
            return hr;
        }
        void host_get_extent(LONG *cx, LONG *cy) override
        {
            tt::ScopedLock lk2(o_->mu_);
            if (cx) *cx = o_->extent_.cx;
            if (cy) *cy = o_->extent_.cy;
            lk2.unlock();
        }
        void host_set_extent(LONG cx, LONG cy) override
        {
            tt::ScopedLock lk2(o_->mu_); o_->extent_.cx = cx; o_->extent_.cy = cy; lk2.unlock();
        }
        HRESULT host_create_subdoc(void **ppv) override
        {
            if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
            auto *sub = new (std::nothrow) HtmlDocumentObj(o_->clsid_);
            if (!sub) return E_OUTOFMEMORY;
            float pmode = tt_mshtml::tt_mshtml_dom_get_document_mode(o_->dom_tree_);
            tt_mshtml::tt_mshtml_dom_set_document_mode(sub->dom_tree_, pmode, false);
            *ppv = static_cast<IHTMLDocument2_m *>(sub);
            return S_OK;
        }
        HRESULT host_create_html_doc(const std::u16string &title, void **ppv) override
        {
            if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
            *ppv = nullptr;
            auto *sub = new (std::nothrow) HtmlDocumentObj(o_->clsid_);
            if (!sub) return E_OUTOFMEMORY;
            sub->is_detached_ = true;
            sub->url_ = u"about:blank";
            sub->ready_state_ = u"uninitialized";
            float pmode = tt_mshtml::tt_mshtml_dom_get_document_mode(o_->dom_tree_);
            tt_mshtml::tt_mshtml_dom_set_document_mode(sub->dom_tree_, pmode, false);
            tt_mshtml::tt_mshtml_dom_reset(sub->dom_tree_, true);
            if (!title.empty()) {
                tt_mshtml::tt_mshtml_dom_set_title(sub->dom_tree_, title);
                sub->title_ = title;
            }
            static constexpr GUID IID_IHTMLDocument7_l = { 0x305104B8, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
            HRESULT hr = sub->QueryInterface(IID_IHTMLDocument7_l, ppv);
            sub->Release();
            return hr;
        }
        bool host_is_detached() override { return o_->is_detached_; }
        HRESULT host_create_element(const std::u16string &tag, void **ppv) override
        {
            return tt_mshtml::tt_mshtml_dom_create_element(o_->dom_tree_, tag, ppv);
        }
        float host_get_document_mode() override
        {
            return tt_mshtml::tt_mshtml_dom_get_document_mode(o_->dom_tree_);
        }
        bool host_is_design_mode() override
        {
            tt::ScopedLock lk2(o_->mu_);
            bool d = tt_u16_ascii_ieq(o_->design_mode_, "On");
            lk2.unlock();
            return d;
        }
        uintptr_t host_get_doc_token() override { return o_->doc_token_; }
        void host_fire_update_ui(WPARAM kind) override
        {
            UnwindHostPinM pin(this);
            tt::CallRefs refs;
            static constexpr GUID IID_IDocHostUIHandler_l = { 0xBD3F23C0, 0xD43E, 0x11CF, { 0x89,0x3B,0x00,0xAA,0x00,0xBD,0xCE,0x1A } };
            if (kind == 0) {
                IDocHostUIHandler_m *uih = nullptr;
                if (!o_->doc_ext_ || !ok_hr(o_->doc_ext_->get_ui_handler(reinterpret_cast<void **>(&uih))) || !uih) {
                    host_get_client_site(IID_IDocHostUIHandler_l, reinterpret_cast<void **>(&uih));
                }
                if (uih) refs.hold(uih, com_rel_m);
                if (uih && tt_probe_com_iface(uih, 8, true)) {
                    { tt::AppCall app; uih->UpdateUI(); }
                }
                if (uih) refs.undo(uih);
            }
            IOleCommandTarget_m *ct = nullptr;
            if (ok_hr(host_get_client_site(IID_IOleCommandTarget_m, reinterpret_cast<void **>(&ct))) && ct) {
                refs.hold(ct, com_rel_m);
                if (tt_probe_com_iface(ct, 5, true)) {
                    if (kind == 0) {
                        tt::AppCall app;
                        ct->Exec(nullptr, 21 /* OLECMDID_UPDATECOMMANDS */, 2 /* OLECMDEXECOPT_DONTPROMPTUSER */, nullptr, nullptr);
                    } else {
                        std::u16string t = tt_mshtml::tt_mshtml_dom_get_title(o_->dom_tree_);
                        VARIANT tv{}; tt_VariantInit(&tv);
                        BSTR tb = tt_alloc_bstr(t);
                        std::u16string().swap(t);
                        if (tb) refs.hold(tb, [](void *x) { tt_SysFreeString(static_cast<BSTR>(x)); });
                        tv.vt = VT_BSTR; tv.bstrVal = tb;
                        { tt::AppCall app; ct->Exec(nullptr, 28 /* OLECMDID_SETTITLE */, 2 /* OLECMDEXECOPT_DONTPROMPTUSER */, &tv, nullptr); }
                        if (tb) refs.undo(tb);
                    }
                }
                refs.undo(ct);
            }
        }
        bool host_push_event(const std::shared_ptr<tt_mshtml::EventData> &ev) override
        {
            bool ok = false;
            tt::ScopedLock lk2(o_->mu_);
            if (tt::try_vec_grow(o_->event_stack_, o_->event_stack_.size() + 1)) {
                o_->event_stack_.push_back(ev);
                ok = true;
            }
            lk2.unlock();
            return ok;
        }
        void host_pop_event() override
        {
            std::shared_ptr<tt_mshtml::EventData> dropped;
            tt::ScopedLock lk2(o_->mu_);
            if (!o_->event_stack_.empty()) {
                dropped = std::move(o_->event_stack_.back());
                o_->event_stack_.pop_back();
            }
            lk2.unlock();
        }
        std::shared_ptr<tt_mshtml::EventData> host_current_event() override
        {
            std::shared_ptr<tt_mshtml::EventData> cur;
            tt::ScopedLock lk2(o_->mu_);
            if (!o_->event_stack_.empty()) cur = o_->event_stack_.back();
            lk2.unlock();
            return cur;
        }
        std::shared_ptr<tt_mshtml::EventTargetStore> host_doc_event_store() override { return o_->doc_ev_store_; }
        std::shared_ptr<tt_mshtml::EventTargetStore> host_win_event_store() override
        {
            tt::ScopedLock lk2(o_->mu_);
            void *w = o_->owned_window_;
            lk2.unlock();
            return w ? tt_mshtml::tt_mshtml_window_event_store(w) : nullptr;
        }
        bool host_fire_doc_cp_event(DISPID dispid, IDispatch *ev_obj) override
        {
            return o_->fire_doc_cp_event(dispid, ev_obj);
        }
        void host_focus_window() override
        {
            HWND h = o_->doc_ext_ ? o_->doc_ext_->get_doc_hwnd() : nullptr;
            if (!h) return;
            typedef HWND (WINAPI *set_focus_fn)(HWND);
            static void *sf_slot_;
            set_focus_fn const sf = (set_focus_fn)tt_cached_builtin(&sf_slot_, "user32", "SetFocus");
            if (sf) sf(h);
        }
        void host_fire_doc_readystatechange() override
        {
            o_->fire_readystatechange();
        }
        void host_set_frame_nav_hook(const std::shared_ptr<tt_mshtml::FrameNavHook> &hook) override
        {
            tt::ScopedLock lk2(o_->mu_);
            o_->frame_nav_hook_ = hook;
            lk2.unlock();
        }
        HRESULT host_get_frame_elem(void **ppv) override
        {
            if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
            *ppv = nullptr;
            tt::ScopedLock lk2(o_->mu_);
            auto hook = o_->frame_nav_hook_;
            lk2.unlock();
            if (!hook) return S_OK;
            void *ref = nullptr;
            void (*unlock_fn)(void *) = nullptr;
            HRESULT (*qi_fn)(void *, void **) = nullptr;
            tt::ScopedLock lk3(hook->mu);
            if (hook->node && hook->lock_node && hook->qi_frame_elem && hook->unlock_node) {
                ref = hook->lock_node(hook->node);
                qi_fn = hook->qi_frame_elem;
                unlock_fn = hook->unlock_node;
            }
            lk3.unlock();
            if (!ref) return S_OK;
            HRESULT hr = qi_fn(ref, ppv);
            unlock_fn(ref);
            return hr;
        }
        HRESULT host_get_parent_frame_win(void **ppv) override
        {
            if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
            *ppv = nullptr;
            tt::ScopedLock lk2(o_->mu_);
            auto hook = o_->frame_nav_hook_;
            lk2.unlock();
            if (!hook) return S_FALSE;
            void *ref = nullptr;
            void (*unlock_fn)(void *) = nullptr;
            HRESULT (*pw_fn)(void *, void **) = nullptr;
            tt::ScopedLock lk3(hook->mu);
            if (hook->node && hook->lock_node && hook->get_parent_win && hook->unlock_node) {
                ref = hook->lock_node(hook->node);
                pw_fn = hook->get_parent_win;
                unlock_fn = hook->unlock_node;
            }
            lk3.unlock();
            if (!ref) return S_FALSE;
            HRESULT hr = pw_fn(ref, ppv);
            unlock_fn(ref);
            return hr;
        }
        LONG host_frame_count() override { return tt_mshtml::tt_mshtml_dom_frame_count(o_->dom_tree_); }
        HRESULT host_frame_item(VARIANT *idx, VARIANT *out) override { return tt_mshtml::tt_mshtml_dom_frame_item(o_->dom_tree_, idx, out); }
        HRESULT host_exec_script(const std::u16string &code, const std::u16string &lang, VARIANT *ret, bool is_script_tag = false) override
        {
            if (o_->is_fragment_ || o_->is_detached_) return E_FAIL;
            tt::CallRefs refs;
            tt_mshtml::IScriptHost *shp = nullptr;
            {
                auto sh = o_->snapshot_script_host(true);
                if (!sh) return E_OUTOFMEMORY;
                shp = pin_sp(refs, sh);
            }
            if (!shp) return E_OUTOFMEMORY;
            return shp->exec_script(code, lang, ret, is_script_tag);
        }
        HRESULT host_compile_event_handler(const std::u16string &code, const std::u16string &formal_params,
                                           const std::u16string &lang, IDispatch **out_disp) override
        {
            if (o_->is_fragment_ || o_->is_detached_) return E_FAIL;
            tt::CallRefs refs;
            tt_mshtml::IScriptHost *shp = nullptr;
            {
                auto sh = o_->snapshot_script_host(true);
                if (!sh) return E_OUTOFMEMORY;
                shp = pin_sp(refs, sh);
            }
            if (!shp) return E_OUTOFMEMORY;
            return shp->compile_procedure(code, formal_params, lang, out_disp);
        }
        HRESULT host_script_get_dispid(const std::u16string &name, DWORD grfdex, DISPID *out_id) override
        {
            tt::CallRefs refs;
            tt_mshtml::IScriptHost *shp = nullptr;
            {
                auto sh = o_->snapshot_script_host(false);
                if (!sh) return (HRESULT)0x80020006u;
                shp = pin_sp(refs, sh);
            }
            return shp ? shp->get_script_dispid(name, grfdex, out_id) : E_OUTOFMEMORY;
        }
        HRESULT host_script_invoke(DISPID id, LCID lcid, WORD flags, DISPPARAMS *dp,
                                   VARIANT *res, EXCEPINFO *ei, void *sp_caller) override
        {
            tt::CallRefs refs;
            tt_mshtml::IScriptHost *shp = nullptr;
            {
                auto sh = o_->snapshot_script_host(false);
                if (!sh) return (HRESULT)0x80020003u;
                shp = pin_sp(refs, sh);
            }
            return shp ? shp->invoke_script_dispid(id, lcid, flags, dp, res, ei, sp_caller) : E_OUTOFMEMORY;
        }
        HRESULT host_script_get_member_name(DISPID id, BSTR *out_name) override
        {
            tt::CallRefs refs;
            tt_mshtml::IScriptHost *shp = nullptr;
            {
                auto sh = o_->snapshot_script_host(false);
                if (!sh) return (HRESULT)0x80020003u;
                shp = pin_sp(refs, sh);
            }
            return shp ? shp->get_script_member_name(id, out_name) : E_OUTOFMEMORY;
        }
        HRESULT host_script_collect_garbage() override
        {
            tt::CallRefs refs;
            tt_mshtml::IScriptHost *shp = nullptr;
            {
                auto sh = o_->snapshot_script_host(false);
                if (!sh) return S_OK;
                shp = pin_sp(refs, sh);
            }
            return shp ? shp->collect_garbage() : E_OUTOFMEMORY;
        }
        HRESULT host_get_named_element(const std::u16string &name, IDispatch **out_disp) override
        {
            return tt_mshtml::tt_mshtml_dom_get_named_element(o_->dom_tree_, name, out_disp);
        }
        HWND host_get_doc_hwnd() override
        {
            return o_->doc_ext_ ? o_->doc_ext_->get_doc_hwnd() : nullptr;
        }
        HRESULT host_get_cur_moniker(void **ppv) override
        {
            if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
            *ppv = nullptr;
            ttcom::IMoniker *mk = nullptr;
            HRESULT hr = o_->persist_moniker_.GetCurMoniker(&mk);
            if (hr >= 0 && mk) *ppv = mk;
            return hr;
        }
        HRESULT host_get_ole_container(void **ppv) override
        {
            static constexpr GUID IID_IOleContainer_l = { 0x0000011B, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
            return o_->QueryInterface(IID_IOleContainer_l, ppv);
        }
        HRESULT host_get_security_manager(void **ppv) override
        {
            static constexpr GUID IID_IInternetHostSecurityMgr_l = { 0x3AF280B6, 0xCB3F, 0x11D0, { 0x89,0x1E,0x00,0xC0,0x4F,0xB6,0xBF,0xC4 } };
            return o_->QueryInterface(IID_IInternetHostSecurityMgr_l, ppv);
        }
        bool host_fetch_resource_text(const std::u16string &src_url, std::u16string &out_text) override
        {
            out_text.clear();
            if (src_url.empty()) return false;
            std::u16string full_url = src_url;
            bool has_scheme = (src_url.find(u"://") != std::u16string::npos ||
                               (src_url.size() >= 6 && tt_u16_ascii_ieq(src_url.substr(0, 6), "res://")));
            if (!has_scheme) {
                std::u16string base = host_get_url();
                if (!base.empty()) {
                    size_t q = base.find(u'?');
                    if (q != std::u16string::npos) base = base.substr(0, q);
                    size_t sl = base.rfind(u'/');
                    if (sl != std::u16string::npos) {
                        if (!src_url.empty() && src_url[0] == u'/') {
                            size_t sc = base.find(u"://");
                            size_t host_end = (sc != std::u16string::npos) ? base.find(u'/', sc + 3) : std::u16string::npos;
                            full_url = (host_end != std::u16string::npos) ? (base.substr(0, host_end) + src_url) : (base + src_url);
                        } else {
                            full_url = base.substr(0, sl + 1) + src_url;
                        }
                    }
                }
            }
            if (full_url.size() >= 6 && tt_u16_ascii_ieq(full_url.substr(0, 6), "res://")) {
                std::vector<uint8_t> bytes;
                if (load_res_url_bytes(full_url, bytes) && !bytes.empty()) {
                    out_text = utf8_to_u16(bytes.data(), bytes.size());
                    return true;
                }
                return false;
            }
            if (full_url.size() >= 7 &&
                (tt_u16_ascii_ieq(full_url.substr(0, 7), "http://") ||
                 tt_u16_ascii_ieq(full_url.substr(0, 8), "https://"))) {
                typedef HRESULT (WINAPI *get_sess_fn)(DWORD, IInternetSession_m **, DWORD);
                typedef HRESULT (WINAPI *create_uri_fn)(const WCHAR *, DWORD, DWORD_PTR, IUri_m **);
                static void *gs_slot_, *cu_slot_;
                auto const get_sess = (get_sess_fn)tt_cached_builtin(&gs_slot_, "urlmon", "CoInternetGetSession");
                auto const create_uri = (create_uri_fn)tt_cached_builtin(&cu_slot_, "urlmon", "CreateUri");
                IInternetSession_m *sess = nullptr;
                IUri_m *uri = nullptr;
                bool ok = false;
                if (get_sess && create_uri &&
                    ok_hr(get_sess(0, &sess, 0)) && sess) {
                    tt::UnwindUndo sess_u(sess, com_rel_m);
                    if (ok_hr(create_uri(reinterpret_cast<const WCHAR *>(full_url.c_str()), 0, 0, &uri)) && uri) {
                        tt::UnwindUndo uri_u(uri, com_rel_m);
                        tt::CallRefs url_refs;
                        WCHAR *g_full_url = stage_guest_wstr_m(url_refs, full_url);
                        std::u16string().swap(full_url);
                        IInternetProtocol_m *proto = nullptr;
                        HRESULT bhr = E_FAIL;
                        if (g_full_url) { tt::AppCall app; bhr = sess->CreateBinding(nullptr, g_full_url, nullptr, nullptr, &proto, 0); }
                        if (ok_hr(bhr) && proto && probe_com_obj(proto, 13)) {
                            tt::UnwindUndo proto_u(proto, com_rel_m);
                            IInternetProtocolEx_m *pex = nullptr;
                            HRESULT qhr = E_NOINTERFACE;
                            qhr = guest_qi_m(proto, IID_IInternetProtocolEx_m, reinterpret_cast<void **>(&pex));
                            if (ok_hr(qhr) && pex && probe_com_obj(pex, 14)) {
                                tt::UnwindUndo pex_u(pex, com_rel_m);
                                MonProtSink::drain_retired_sinks();
                                auto *sink = new (std::nothrow) MonProtSink();
                                if (sink) {
                                    tt::UnwindUndo sink_u(sink, [](void *x) {
                                        auto *ms = static_cast<MonProtSink *>(x);
                                        tt::UnwindUndo rel(ms, [](void *q) { static_cast<MonProtSink *>(q)->Release(); });
                                        ms->detach_proto();
                                        rel.end();
                                        ms->Release();
                                    });
                                    sink->attach_proto(pex);
                                    HRESULT shr = E_FAIL;
                                    { tt::AppCall app; shr = pex->StartEx(uri, sink, &sink->bi_, 0, 0); }
                                    if (shr == (HRESULT)0x8000000Au) {
                                        struct timespec now_ts{};
                                        clock_gettime(CLOCK_MONOTONIC, &now_ts);
                                        int64_t dl_ns = (int64_t)now_ts.tv_sec * 1000000000LL + now_ts.tv_nsec + 2000000000LL;
                                        for (int spins = 0; spins < 8; spins++) {
                                            bool do_sw = false, is_done = false;
                                            PROTOCOLDATA_m pd{};
                                            {
                                                tt::ScopedLock lk(sink->mu_);
                                                while (!sink->has_switch_ && !sink->done_ && !tt_process_only_exiter()) {
                                                    if (!tt_cond_wait_look(&sink->cv_, &sink->mu_, dl_ns)) break;
                                                }
                                                if (sink->has_switch_) { do_sw = true; pd = sink->switch_pd_; sink->has_switch_ = false; }
                                                is_done = sink->done_;
                                            }
                                            if (do_sw) { tt::AppCall app; pex->Continue(&pd); }
                                            if (is_done || !do_sw) break;
                                        }
                                    }
                                    { tt::AppCall app; pex->Terminate(0); }
                                    sink->detach_proto();
                                    tt::TryBuf body_copy;
                                    {
                                        tt::ScopedLock lk2(sink->mu_);
                                        body_copy.swap(sink->body_);
                                    }
                                    if (body_copy.size()) {
                                        out_text = utf8_to_u16(reinterpret_cast<const uint8_t *>(body_copy.data()), body_copy.size());
                                        ok = true;
                                    }
                                    sink_u.end();
                                    sink->Release();
                                }
                                pex_u.end();
                                tt::com_release_safe(pex);
                            } else if (pex) {
                                tt::com_release_safe(pex);
                            }
                            proto_u.end();
                            tt::com_release_safe(proto);
                        } else if (proto) {
                            tt::com_release_safe(proto);
                        }
                        uri_u.end();
                        tt::com_release_safe(uri);
                    }
                    sess_u.end();
                    tt::com_release_safe(sess);
                }
                return ok;
            }
            return false;
        }
        HRESULT host_bind_activex_event(const std::u16string &target_id, const std::u16string &event_expr,
                                        const std::u16string &code, const std::u16string &lang) override
        {
            std::u16string ev_name = event_expr;
            std::u16string formal_params;
            size_t lp = event_expr.find(u'(');
            if (lp != std::u16string::npos) {
                ev_name = event_expr.substr(0, lp);
                size_t rp = event_expr.rfind(u')');
                if (rp != std::u16string::npos && rp > lp + 1) {
                    formal_params = event_expr.substr(lp + 1, rp - lp - 1);
                }
            }
            while (!ev_name.empty() && (ev_name.back() == u' ' || ev_name.back() == u'\t')) ev_name.pop_back();
            IDispatch *fn = nullptr;
            HRESULT hr = host_compile_event_handler(code, formal_params, lang, &fn);
            if (hr < 0 || !fn) return hr;
            tt::CallRefs refs;
            refs.hold(fn, com_rel_m);
            hr = tt_mshtml::tt_mshtml_dom_bind_activex_event(o_->dom_tree_, target_id, ev_name, fn);
            return hr;
        }
        void host_set_active_elem(tt::IUnknown *elem) override
        {
            std::shared_ptr<tt::IUnknown> nb;
            if (elem && probe_com_obj(elem)) {
                nb = make_com_ref(elem, true);
            }
            std::shared_ptr<tt::IUnknown> ob;
            tt::ScopedLock lk2(o_->mu_);
            ob = std::move(o_->active_elem_);
            o_->active_elem_ = std::move(nb);
            lk2.unlock();
        }
        HRESULT host_get_active_elem(void **ppv) override
        {
            if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
            *ppv = nullptr;
            tt::CallRefs refs;
            std::shared_ptr<tt::IUnknown> cur;
            tt::ScopedLock lk2(o_->mu_);
            cur = o_->active_elem_;
            lk2.unlock();
            if (cur) {
                auto *cp = pin_sp(refs, cur);
                if (!cp) return E_OUTOFMEMORY;
                void *res = nullptr;
                HRESULT hr = guest_qi_m(cp, IID_IHTMLElement_m, &res);
                if (ok_hr(hr) && res) {
                    if (!p2m_poke(ppv, res)) { com_rel_m(res); return E_POINTER; }
                    return S_OK;
                }
                *ppv = nullptr;
            }
            return o_->get_body(reinterpret_cast<IHTMLElement_m **>(ppv));
        }
        void host_dispatch_window_message(const std::u16string &data, const std::u16string &origin, IDispatch *source_win) override
        {
            void *w = nullptr;
            tt::ScopedLock lk2(o_->mu_);
            w = o_->owned_window_;
            if (w) static_cast<tt::IUnknown *>(w)->AddRef();
            lk2.unlock();
            if (w) {
                tt::UnwindUndo w_u(w, [](void *x) { static_cast<tt::IUnknown *>(x)->Release(); });
                tt_mshtml::tt_mshtml_window_deliver_message(w, data, origin, source_win);
                w_u.end();
                static_cast<tt::IUnknown *>(w)->Release();
            }
        }
        void host_dispatch_storage_event(bool is_local, bool has_key, const std::u16string &key,
                                         bool has_old, const std::u16string &old_val,
                                         bool has_new, const std::u16string &new_val,
                                         const std::u16string &url, IDispatch *storage_area) override
        {
            UnwindHostPinM pin(this);
            bool ie9 = tt_mshtml::tt_mshtml_dom_get_document_mode(o_->dom_tree_) >= 9.0f;
            std::u16string ev_name = is_local ? u"storagecommit" : u"storage";
            /* 1. Document handler: doc.onstoragecommit gets IDOMStorageEvent, doc.onstorage gets MSEventObj */
            auto ev_doc = tt_mshtml::tt_mshtml_make_event_data(ev_name, tt_mshtml::EventKind::StorageEvent, false, false, true);
            if (ev_doc) {
                tt_mshtml::tt_mshtml_event_set_storage(ev_doc,
                    is_local ? false : has_key, key,
                    is_local ? false : has_old, old_val,
                    is_local ? false : has_new, new_val,
                    url, storage_area);
                tt_mshtml::tt_mshtml_event_set_src_and_target(ev_doc, nullptr, static_cast<IDispatch *>(o_));
                std::vector<tt_mshtml::EventChainNode> dchain;
                dchain.push_back(tt_mshtml::EventChainNode{ o_->doc_ev_store_, static_cast<IDispatch *>(o_), true });
                tt_mshtml::tt_mshtml_dispatch_event(ev_doc, dchain, this, !is_local, ie9);
            }
            /* 2. Window handler in IE9+ receives IDOMStorageEvent */
            if (!is_local && ie9) {
                void *w = nullptr;
                tt::ScopedLock lk2(o_->mu_);
                w = o_->owned_window_;
                if (w) static_cast<tt::IUnknown *>(w)->AddRef();
                lk2.unlock();
                if (w) {
                    tt::UnwindUndo w_u(w, [](void *x) { static_cast<tt::IUnknown *>(x)->Release(); });
                    auto ev_win = tt_mshtml::tt_mshtml_make_event_data(ev_name, tt_mshtml::EventKind::StorageEvent, false, false, true);
                    if (ev_win) {
                        tt_mshtml::tt_mshtml_event_set_storage(ev_win, has_key, key, has_old, old_val, has_new, new_val, url, storage_area);
                        tt_mshtml::tt_mshtml_event_set_src_and_target(ev_win, nullptr, tt_mshtml::tt_mshtml_window_raw_dispatch(w));
                        std::vector<tt_mshtml::EventChainNode> wchain;
                        wchain.push_back(tt_mshtml::EventChainNode{
                            tt_mshtml::tt_mshtml_window_event_store(w),
                            tt_mshtml::tt_mshtml_window_raw_dispatch(w),
                            false
                        });
                        tt_mshtml::tt_mshtml_dispatch_event(ev_win, wchain, this, false, ie9);
                    }
                    w_u.end();
                    static_cast<tt::IUnknown *>(w)->Release();
                }
            }
        }
    };

    struct PersistFileSub final : public IPersistFile_m {
        HtmlDocumentObj *o_;
        explicit PersistFileSub(HtmlDocumentObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetClassID(GUID *pClassID) override
        {
            if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_INVALIDARG;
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

    struct InnerUnknownSub final : public tt::IUnknown {
        HtmlDocumentObj *o_;
        explicit InnerUnknownSub(HtmlDocumentObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->inner_qi(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->inner_addref(); }
        ULONG WINAPI Release() override { return o_->inner_release(); }
    };

    InnerUnknownSub         inner_unk_;
    tt::IUnknown           *outer_ = nullptr;
    MarkupServicesSub       markup_;
    PersistHistorySub       persist_history_;
    PersistFileSub          persist_file_;
    ConnPointSub            conn_point_;
    ConnPointSub            conn_point_ev1_;
    ConnPointSub            conn_point_ev2_;
    PropNotifyConnPointSub  prop_notify_cp_;
    ConnPointContainerSub   cpc_;
    Doc6Sub                 doc6_;
    DocHostBridge           host_bridge_;
    std::shared_ptr<tt_mshtml::DomTree> dom_tree_;
    std::unique_ptr<tt_mshtml::IDocExtensions> doc_ext_;
    std::shared_ptr<tt_mshtml::IScriptHost> script_host_; /* guarded by mu_ */

    std::shared_ptr<tt_mshtml::IScriptHost> snapshot_script_host(bool create)
    {
        tt::ScopedLock lk2(mu_);
        auto sh = script_host_;
        lk2.unlock();
        if (sh || !create) return sh;
        auto fresh = tt_mshtml::tt_mshtml_create_script_host(&host_bridge_);
        if (!fresh) return nullptr;
        tt::ScopedLock lk3(mu_);
        if (!script_host_) {
            script_host_ = fresh;
            sh = fresh;
        } else {
            sh = script_host_;
        }
        lk3.unlock();
        if (sh.get() != fresh.get()) fresh->close_all();
        return sh;
    }

    void reset_script_host()
    {
        std::shared_ptr<tt_mshtml::IScriptHost> old;
        tt::ScopedLock lk2(mu_);
        old = std::move(script_host_);
        lk2.unlock();
        if (old) old->close_all();
    }

    void teardown_cycles()
    {
        tt_mshtml::tt_mshtml_window_clear_timers_for_token(doc_token_);
        tt_mshtml::tt_mshtml_dom_close_activex(dom_tree_);
        reset_script_host();
        if (doc_ext_) doc_ext_->clear_expandos();
        void *win = nullptr;
        tt::ScopedLock lk2(mu_);
        win = owned_window_;
        lk2.unlock();
        if (win) tt_mshtml::tt_mshtml_window_clear_expandos(win);
    }
    void                   *owned_window_ = nullptr;
    uintptr_t               doc_token_ = 0;
    bool                    is_xmlview_ = false;
    bool                    is_fragment_ = false;
    bool                    is_detached_ = false;
    bool                    dom_closed_ = false;
    bool                    body_onload_fired_ = false;
    DWORD                   next_sink_cookie_ = 0;
    struct DocEventSink {
        DWORD cookie = 0;
        GUID diid{};
        bool takes_ev = false;
        std::shared_ptr<IDispatch> sink;
    };
    std::vector<DocEventSink> event_sinks_;
    std::vector<std::pair<DWORD, std::shared_ptr<IPropertyNotifySink_m>>> prop_sinks_;
    std::shared_ptr<tt_mshtml::EventTargetStore> doc_ev_store_ = tt_mshtml::tt_mshtml_create_event_store();
    std::vector<std::shared_ptr<tt_mshtml::EventData>> event_stack_;
    std::shared_ptr<tt::IUnknown> active_elem_;
    std::shared_ptr<tt_mshtml::FrameNavHook> frame_nav_hook_;

    HRESULT put_doc_on(const char16_t *ev_name, const VARIANT &v)
    {
        bool ie9 = tt_mshtml::tt_mshtml_dom_get_document_mode(dom_tree_) >= 9.0f;
        return tt_mshtml::tt_mshtml_ev_put_on(doc_ev_store_, ev_name, v, ie9);
    }
    HRESULT get_doc_on(const char16_t *ev_name, VARIANT *p)
    {
        return tt_mshtml::tt_mshtml_ev_get_on(doc_ev_store_, ev_name, p);
    }

public:
    explicit HtmlDocumentObj(const GUID &clsid, bool xmlview = false, bool is_fragment = false,
                             float frag_mode = 11.0f, bool frag_std = true)
        : clsid_(clsid), doc3_(this), persist_stream_(this), persist_moniker_(this),
          ole_obj_(this), ole_cmd_(this), site_sub_(this), inner_unk_(this), markup_(this),
          persist_history_(this), persist_file_(this),
          conn_point_(this, IID_IDispatch_m),
          conn_point_ev1_(this, GUID{ 0x3050F260, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } }),
          conn_point_ev2_(this, DIID_HTMLDocumentEvents2_m),
          prop_notify_cp_(this),
          cpc_(this), doc6_(this), host_bridge_(this), is_xmlview_(xmlview), is_fragment_(is_fragment)
    {
        doc_token_ = tt_mshtml::tt_mshtml_register_doc_host(&host_bridge_);
        dom_tree_  = is_fragment
            ? tt_mshtml::tt_mshtml_create_dom_fragment_tree(&host_bridge_, frag_mode, frag_std)
            : tt_mshtml::tt_mshtml_create_dom_tree(&host_bridge_, xmlview);
        doc_ext_   = tt_mshtml::tt_mshtml_create_doc_extensions(&host_bridge_, dom_tree_);
    }

    ~HtmlDocumentObj()
    {
        pthread_mutex_destroy(&mu_);
    }

    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_RELAXED);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, false,
                                            __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                return true;
        }
        return false;
    }

    void ensure_about_blank_moniker()
    {
        tt::ScopedLock lk2(mu_);
        bool has_mk = (bool)cur_moniker_;
        lk2.unlock();
        if (has_mk) return;
        using cum_t = HRESULT (WINAPI *)(ttcom::IMoniker *, const WCHAR *, ttcom::IMoniker **);
        auto cum = reinterpret_cast<cum_t>(MSH_CACHED_API("urlmon", "CreateURLMoniker"));
        if (!cum) return;
        static const WCHAR kBlank[] = { 'a','b','o','u','t',':','b','l','a','n','k', 0 };
        ttcom::IMoniker *mk = nullptr;
        if (cum(nullptr, kBlank, &mk) >= 0 && mk) {
            auto sp = make_com_ref(mk, false);
            tt::ScopedLock lk3(mu_);
            if (!cur_moniker_) cur_moniker_ = std::move(sp);
            lk3.unlock();
        }
    }

    void fire_property_changed(DISPID dispid)
    {
        tt::BoxVec<std::shared_ptr<IPropertyNotifySink_m>> snap_box;
        if (!snap_box.v) return;
        auto *snap = snap_box.v;
        {
            tt::ScopedLock lk2(mu_);
            if (!tt::try_vec_grow(*snap, prop_sinks_.size())) return;
            for (const auto &kv : prop_sinks_) snap->push_back(kv.second);
        }
        for (const auto &s : *snap) {
            if (s && tt_probe_com_slots(s.get(), {3})) {
                tt::AppCall app;
                s->OnChanged(dispid);
            }
        }
    }

    bool fire_doc_cp_event(DISPID dispid, IDispatch *ev_obj)
    {
        tt::BoxVec<DocEventSink> snap_box;
        if (!snap_box.v) return false;
        auto *snap = snap_box.v;
        {
            tt::ScopedLock lk2(mu_);
            if (!tt::try_vec_grow(*snap, event_sinks_.size())) return false;
            *snap = event_sinks_;
        }
        static const GUID kGuidNull = {};
        bool cancelled = false;
        for (const auto &s : *snap) {
            if (!s.sink || !tt_probe_com_slots(s.sink.get(), {6})) continue;
            VARIANT arg{};
            DISPPARAMS dp = {};
            if (s.takes_ev && ev_obj) {
                arg.vt = VT_DISPATCH;
                arg.pdispVal = ev_obj;
                dp.rgvarg = &arg;
                dp.cArgs = 1;
            }
            VARIANT res;
            tt_VariantInit(&res);
            EXCEPINFO ei = {};
            UINT arg_err = 0;
            {
                tt::StackGuid sg_null(kGuidNull);
                if (sg_null) {
                    tt::AppCall app;
                    s.sink->Invoke(dispid, sg_null, 0, 1 /* DISPATCH_METHOD */, &dp, &res, &ei, &arg_err);
                }
            }
            free_excepinfo_m(ei);
            if (res.vt == VT_BOOL && res.boolVal == VARIANT_FALSE) cancelled = true;
            tt_VariantClear(&res);
        }
        return cancelled;
    }

    void fire_readystatechange()
    {
        bool ie9 = tt_mshtml::tt_mshtml_dom_get_document_mode(dom_tree_) >= 9.0f;
        auto ev = tt_mshtml::tt_mshtml_make_event_data(u"readystatechange", tt_mshtml::EventKind::Event, false, false, true);
        if (ev) {
            struct RsState {
                std::shared_ptr<tt_mshtml::EventData> ev;
                std::vector<tt_mshtml::EventChainNode> chain;
            };
            auto *st = new (std::nothrow) RsState{ std::move(ev), {} };
            if (st) {
                tt::UnwindUndo st_u(st, [](void *p) { delete static_cast<RsState *>(p); });
                tt_mshtml::tt_mshtml_event_set_src_and_target(st->ev, nullptr, static_cast<IDispatch *>(this));
                st->chain.push_back(tt_mshtml::EventChainNode{ doc_ev_store_, static_cast<IDispatch *>(this), true });
                tt_mshtml::tt_mshtml_dispatch_event(st->ev, st->chain, &host_bridge_, false, ie9);
                st_u.end();
                delete st;
            }
        } else {
            fire_doc_cp_event(-609 /* DISPID_HTMLDOCUMENTEVENTS2_ONREADYSTATECHANGE */, nullptr);
        }
    }

    void get_body_html(std::u16string &out)
    {
        tt::ScopedLock lk2(mu_);
        out = body_html_;
        lk2.unlock();
    }
    void set_body_html(const std::u16string &val)
    {
        tt::ScopedLock lk2(mu_);
        body_html_ = val;
        dirty_ = true;
        lk2.unlock();
    }

    void ingest_html(const std::u16string &html, bool append)
    {
        bool reparse_open = false;
        std::u16string full_open;
        tt::ScopedLock lk2(mu_);
        if (append && open_called_) {
            body_html_ += html;
            dirty_ = true;
            full_open = body_html_;
            reparse_open = true;
        }
        lk2.unlock();
        if (reparse_open) {
            tt_mshtml::tt_mshtml_dom_close_activex(dom_tree_);
            tt_mshtml::tt_mshtml_dom_ingest_html(dom_tree_, full_open, false);
        } else {
            if (!append) {
                tt_mshtml::tt_mshtml_dom_close_activex(dom_tree_);
                reset_script_host();
            }
            tt_mshtml::tt_mshtml_dom_ingest_html(dom_tree_, html, append);
        }
        std::u16string parsed_title = tt_mshtml::tt_mshtml_dom_get_title(dom_tree_);
        tt::ScopedLock lk3(mu_);
        if (!parsed_title.empty() || !append || reparse_open) title_ = std::move(parsed_title);
        if (!reparse_open) {
            if (append) {
                body_html_ += html;
                dirty_ = true;
            } else {
                body_html_ = html;
                dirty_ = false;
                body_onload_fired_ = false;
            }
        }
        ready_state_ = u"complete";
        lk3.unlock();
        if (!is_xmlview_ && !is_fragment_ && !is_detached_) {
            tt_mshtml::tt_mshtml_dom_run_pending_scripts(dom_tree_);
        }
    }

    std::u16string serialize_html()
    {
        return tt_mshtml::tt_mshtml_dom_serialize_html(dom_tree_);
    }

    void set_outer(tt::IUnknown *outer) { outer_ = outer; }
    tt::IUnknown *inner_unknown() { return static_cast<tt::IUnknown *>(&inner_unk_); }

    HRESULT inner_qi(const GUID &riid, void **ppv)
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown) {
            if (outer_) { inner_addref(); *ppv = static_cast<tt::IUnknown *>(&inner_unk_); return S_OK; }
            AddRef(); *ppv = static_cast<IHTMLDocument2_m *>(this); return S_OK;
        }
        static constexpr GUID IID_TitaniaDocHost_priv = { 0x7A4B92E9, 0x51C3, 0x4E1F, { 0xA8,0x3D, 0x19,0x77,0xE4,0x0B,0x55,0x2C } };
        if (giid == IID_TitaniaDocHost_priv) {
            inner_addref();
            *ppv = static_cast<tt_mshtml::IMshtmlDocumentHost *>(&host_bridge_);
            return S_OK;
        }
        if (outer_ && !tt::com_outer_slot_ok(outer_, 1)) return E_FAIL;
        if (giid == IID_IDispatch_m ||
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
        if (doc_ext_ && doc_ext_->qi(giid, ppv) == S_OK) return S_OK;
        {
            tt::ScopedLock lk2(mu_);
            std::u16string u = url_;
            lk2.unlock();
            HRESULT hr = tt_p2_web_secmgr_qi(this, u.empty() ? nullptr : reinterpret_cast<const WCHAR *>(u.c_str()), giid, ppv);
            if (hr == S_OK) return S_OK;
        }
        return E_NOINTERFACE;
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<HtmlDocumentObj *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        if (self->doc_ext_) {
            self->doc_ext_->pre_destroy();
            drain_sp(self->doc_ext_);
        }
        if (uintptr_t tok = self->doc_token_) {
            self->doc_token_ = 0;
            tt_mshtml::tt_mshtml_window_clear_timers_for_token(tok);
            tt_mshtml::tt_mshtml_unregister_doc_host(tok);
        }
        if (!self->dom_closed_) {
            self->dom_closed_ = true;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_mshtml::tt_mshtml_dom_close_activex(self->dom_tree_);
        }
        self->reset_script_host();
        tt_mshtml::tt_mshtml_dom_detach_host(self->dom_tree_);
        if (void *w = self->owned_window_) {
            self->owned_window_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_mshtml::tt_mshtml_detach_owned_window(w);
        }
        while (!self->event_stack_.empty()) {
            std::shared_ptr<tt_mshtml::EventData> ev;
            ev.swap(self->event_stack_.back());
            self->event_stack_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            ev.reset();
        }
        drain_sp(self->active_elem_);
        drain_sp(self->doc_ev_store_);
        drain_sp(self->dom_tree_);
        drain_sp(self->frame_nav_hook_);
        while (!self->event_sinks_.empty()) {
            std::shared_ptr<IDispatch> s;
            s.swap(self->event_sinks_.back().sink);
            self->event_sinks_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            s.reset();
        }
        while (!self->prop_sinks_.empty()) {
            std::shared_ptr<IPropertyNotifySink_m> s;
            s.swap(self->prop_sinks_.back().second);
            self->prop_sinks_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            s.reset();
        }
        drain_sp(self->site_);
        drain_sp(self->client_site_);
        drain_sp(self->cur_moniker_);
        retry.end();
        delete self;
    }
    ULONG inner_addref() { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG inner_release()
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (outer_) {
            if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
            *ppv = nullptr;
            const GUID *piid = tt_refiid_ptr(riid);
            if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
            if (!tt::com_outer_slot_ok(outer_, 0)) return E_FAIL;
            GUID giid{}; memcpy(&giid, piid, sizeof(GUID));
            void *res = nullptr;
            HRESULT hr = guest_qi_m(outer_, giid, &res);
            if (hr >= 0 && !p2m_poke(ppv, res)) {
                if (res) com_rel_m(res);
                return E_POINTER;
            }
            return hr;
        }
        return inner_qi(riid, ppv);
    }
    ULONG WINAPI AddRef() override
    {
        if (outer_) {
            if (!tt::com_outer_slot_ok(outer_, 1)) return 0;
            ULONG r; { tt::AppCall app; r = outer_->AddRef(); } return r;
        }
        return inner_addref();
    }
    ULONG WINAPI Release() override
    {
        if (outer_) {
            if (!tt::com_outer_slot_ok(outer_, 2)) return 0;
            ULONG r; { tt::AppCall app; r = outer_->Release(); } return r;
        }
        return inner_release();
    }

    /* IDispatch */
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 1;
        return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        if (!ti || !tt_mem_writable(ti, sizeof(ITypeInfo *))) return E_POINTER;
        *ti = nullptr;
        if (i != 0) return (HRESULT)0x8002000Bu;
        static constexpr GUID DIID_DispHTMLDocument_l = { 0x3050F55F, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
        return tt_mshtml::tt_mshtml_create_disp_typeinfo(DIID_DispHTMLDocument_l, ti);
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT cNames, LCID, DISPID *ids) override
    {
        if (!ids || !names || cNames == 0) return E_INVALIDARG;
        size_t names_bytes = 0, ids_bytes = 0;
        if (!tt::checked_mul((size_t)cNames, sizeof(WCHAR *), &names_bytes) ||
            !tt::checked_mul((size_t)cNames, sizeof(DISPID), &ids_bytes) ||
            !tt_mem_readable(names, names_bytes) ||
            !tt_mem_writable(ids, ids_bytes)) return E_POINTER;
        void *raw_name0 = nullptr;
        std::u16string nm;
        if (!p2m_peek_ptr(&names[0], &raw_name0) || !read_wstr(static_cast<const WCHAR *>(raw_name0), nm)) {
            for (UINT i = 0; i < cNames; i++) ids[i] = -1;
            return DISP_E_UNKNOWNNAME;
        }
        /* Native MSHTML IDispatchEx::GetIDsOfNames resolves createStyleSheet from names[0] only,
         * leaving ids[1..] untouched (verified by Wine mshtml:dom and test_p2_mshtml_w3_1440). */
        if (eq_ascii_ci(nm, u"createStyleSheet")) {
            ids[0] = 1071;
            return S_OK;
        }
        for (UINT i = 0; i < cNames; i++) ids[i] = -1;
        struct DispEntry { const char16_t *name; DISPID id; };
        static const DispEntry kProps[] = {
            { u"title", 1 }, { u"URL", 2 }, { u"readyState", 3 }, { u"body", 4 },
            { u"domain", 5 }, { u"cookie", 6 }, { u"charset", 7 }, { u"designMode", 8 },
            { u"write", 9 }, { u"writeln", 10 }, { u"open", 11 }, { u"close", 12 }, { u"clear", 13 },
            { u"getElementById", 14 }, { u"createElement", 15 }, { u"createTextNode", 16 },
            { u"getElementsByTagName", 17 }, { u"getElementsByName", 18 }, { u"getElementsByClassName", 19 },
            { u"documentElement", 20 }, { u"head", 21 }, { u"parentWindow", 22 }, { u"all", 23 },
            { u"scripts", 24 }, { u"forms", 25 }, { u"links", 26 }, { u"images", 27 }, { u"anchors", 28 },
            { u"location", 29 }, { u"documentMode", 30 }, { u"compatMode", 31 },
            { u"querySelector", 32 }, { u"querySelectorAll", 33 },
            { u"addEventListener", 34 }, { u"removeEventListener", 35 },
            { u"attachEvent", 36 }, { u"detachEvent", 37 }, { u"createDocumentFragment", 38 },
            { u"onstoragecommit", 1072 }, { u"onstorage", 1073 },
        };
        for (const DispEntry &e : kProps) {
            if (eq_ascii_ci(nm, e.name)) {
                ids[0] = e.id;
                return cNames > 1 ? DISP_E_UNKNOWNNAME : S_OK;
            }
        }
        if (eq_ascii_ci(nm, u"importNode") && tt_mshtml::tt_mshtml_dom_get_document_mode(dom_tree_) >= 9.0f) {
            ids[0] = 1074;
            return cNames > 1 ? DISP_E_UNKNOWNNAME : S_OK;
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
            if (id == -525 /* DISPID_READYSTATE */) {
                tt::ScopedLock lk2(mu_); std::u16string rs = ready_state_; lk2.unlock();
                LONG v = 4;
                if (rs == u"uninitialized") v = 0;
                else if (rs == u"loading") v = 1;
                else if (rs == u"loaded") v = 2;
                else if (rs == u"interactive") v = 3;
                res->vt = VT_I4; res->lVal = v;
                return S_OK;
            }
            if (id == 0 /* DISPID_VALUE */) {
                BSTR b = nullptr;
                HRESULT hr = toString(&b);
                if (ok_hr(hr)) { res->vt = VT_BSTR; res->bstrVal = b; }
                return hr;
            }
            if (id == 4) {
                IHTMLElement_m *el = nullptr;
                HRESULT hr = get_body(&el);
                if (ok_hr(hr)) { if (el) { res->vt = VT_DISPATCH; res->pdispVal = el; } else res->vt = VT_NULL; }
                return hr;
            }
            if (id == 20) {
                IHTMLElement_m *el = nullptr;
                HRESULT hr = doc3_.get_documentElement(&el);
                if (ok_hr(hr)) { if (el) { res->vt = VT_DISPATCH; res->pdispVal = el; } else res->vt = VT_NULL; }
                return hr;
            }
            if (id == 21) {
                void *el = nullptr;
                HRESULT hr = tt_mshtml::tt_mshtml_dom_get_head(dom_tree_, &el);
                if (ok_hr(hr)) { if (el) { res->vt = VT_DISPATCH; res->pdispVal = static_cast<IDispatch *>(el); } else res->vt = VT_NULL; }
                return hr;
            }
            if (id == 22) {
                void *w = nullptr;
                HRESULT hr = get_parentWindow(&w);
                if (ok_hr(hr)) { if (w) { res->vt = VT_DISPATCH; res->pdispVal = static_cast<IDispatch *>(w); } else res->vt = VT_NULL; }
                return hr;
            }
            if (id >= 23 && id <= 29) {
                void *obj = nullptr;
                HRESULT hr = DISP_E_MEMBERNOTFOUND;
                if (id == 23) hr = get_all(&obj);
                else if (id == 24) hr = get_scripts(&obj);
                else if (id == 25) hr = get_forms(&obj);
                else if (id == 26) hr = get_links(&obj);
                else if (id == 27) hr = get_images(&obj);
                else if (id == 28) hr = get_anchors(&obj);
                else if (id == 29) hr = get_location(&obj);
                if (ok_hr(hr)) { if (obj) { res->vt = VT_DISPATCH; res->pdispVal = static_cast<IDispatch *>(obj); } else res->vt = VT_NULL; }
                return hr;
            }
            if (id == 30) {
                res->vt = VT_R4;
                res->fltVal = tt_mshtml::tt_mshtml_dom_get_document_mode(dom_tree_);
                return S_OK;
            }
            if (id == 31) {
                BSTR b = nullptr;
                HRESULT hr = alloc_bstr_out(tt_mshtml::tt_mshtml_dom_is_standards_mode(dom_tree_) ? u"CSS1Compat" : u"BackCompat", &b);
                if (ok_hr(hr)) { res->vt = VT_BSTR; res->bstrVal = b; }
                return hr;
            }
            if (id == 12) {
                bool ie9 = !is_fragment_ && !is_detached_ && tt_mshtml::tt_mshtml_dom_get_document_mode(dom_tree_) >= 9.0f;
                UINT argc = (p && tt_mem_readable(p, sizeof(DISPPARAMS))) ? p->cArgs : 0;
                if (!is_method || (ie9 && argc == 0)) {
                    auto *fn = new (std::nothrow) DocCloseFn(ie9);
                    if (!fn) return E_OUTOFMEMORY;
                    res->vt = VT_DISPATCH;
                    res->pdispVal = fn;
                    return S_OK;
                }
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
            if (hr != DISP_E_MEMBERNOTFOUND) {
                if (ok_hr(hr)) { res->vt = VT_BSTR; res->bstrVal = b; }
                return hr;
            }
            if (!is_method) return DISP_E_MEMBERNOTFOUND;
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
                    UINT cnt = p->cArgs;
                    size_t bytes = 0;
                    if (tt::checked_mul((size_t)cnt, sizeof(VARIANT), &bytes) && tt_mem_readable(p->rgvarg, bytes)) {
                        std::u16string txt;
                        for (UINT i = cnt; i > 0; i--) {
                            BSTR b = nullptr;
                            if (extract_variant_bstr(p->rgvarg[i - 1], &b) && b) {
                                std::u16string s;
                                if (read_written(b, s)) txt += s;
                            }
                        }
                        if (id == 10) txt += u"\r\n";
                        ingest_html(txt, true);
                    }
                }
                return S_OK;
            }
            if (id == 11) {
                tt::ScopedLock lk2(mu_); ready_state_ = u"loading"; body_html_.clear(); lk2.unlock();
                return S_OK;
            }
            if (id == 12) return close();
            if (id == 13) return clear();
            if (id == 14) { /* getElementById */
                DISPPARAMS sdp{}; VARIANT args[64];
                if (!tt_mshtml::mshtml_snapshot_dispparams(p, 1, &sdp, args)) return E_INVALIDARG;
                BSTR b = nullptr;
                if (!extract_variant_bstr(args[sdp.cArgs - 1], &b)) return DISP_E_TYPEMISMATCH;
                IHTMLElement_m *el = nullptr;
                HRESULT hr = doc3_.getElementById(b, &el);
                if (ok_hr(hr) && res) { if (el) { res->vt = VT_DISPATCH; res->pdispVal = el; } else res->vt = VT_NULL; }
                else if (el) el->Release();
                return hr;
            }
            if (id == 15) { /* createElement */
                DISPPARAMS sdp{}; VARIANT args[64];
                if (!tt_mshtml::mshtml_snapshot_dispparams(p, 1, &sdp, args)) return E_INVALIDARG;
                BSTR b = nullptr;
                if (!extract_variant_bstr(args[sdp.cArgs - 1], &b)) return DISP_E_TYPEMISMATCH;
                IHTMLElement_m *el = nullptr;
                HRESULT hr = createElement(b, &el);
                if (ok_hr(hr) && res) { if (el) { res->vt = VT_DISPATCH; res->pdispVal = el; } else res->vt = VT_NULL; }
                else if (el) el->Release();
                return hr;
            }
            if (id == 16) { /* createTextNode */
                DISPPARAMS sdp{}; VARIANT args[64];
                if (!tt_mshtml::mshtml_snapshot_dispparams(p, 1, &sdp, args)) return E_INVALIDARG;
                BSTR b = nullptr;
                if (!extract_variant_bstr(args[sdp.cArgs - 1], &b)) return DISP_E_TYPEMISMATCH;
                void *tn = nullptr;
                std::u16string s;
                if (b) read_wstr((const WCHAR *)b, s);
                HRESULT hr = tt_mshtml::tt_mshtml_dom_create_text(dom_tree_, s, &tn);
                if (ok_hr(hr) && res) { if (tn) { res->vt = VT_DISPATCH; res->pdispVal = static_cast<IDispatch *>(tn); } else res->vt = VT_NULL; }
                else if (tn) static_cast<tt::IUnknown *>(tn)->Release();
                return hr;
            }
            if (id == 17 || id == 18 || id == 19) {
                DISPPARAMS sdp{}; VARIANT args[64];
                if (!tt_mshtml::mshtml_snapshot_dispparams(p, 1, &sdp, args)) return E_INVALIDARG;
                BSTR b = nullptr;
                if (!extract_variant_bstr(args[sdp.cArgs - 1], &b)) return DISP_E_TYPEMISMATCH;
                std::u16string s;
                if (b) read_wstr((const WCHAR *)b, s);
                void *col = nullptr;
                HRESULT hr = (id == 17) ? tt_mshtml::tt_mshtml_dom_get_elements_by_tag(dom_tree_, s, &col)
                           : ((id == 18) ? tt_mshtml::tt_mshtml_dom_get_elements_by_name(dom_tree_, s, &col)
                                         : tt_mshtml::tt_mshtml_dom_get_elements_by_class(dom_tree_, s, &col));
                if (ok_hr(hr) && res) { if (col) { res->vt = VT_DISPATCH; res->pdispVal = static_cast<IDispatch *>(col); } else res->vt = VT_NULL; }
                else if (col) static_cast<tt::IUnknown *>(col)->Release();
                return hr;
            }
            if (id == 32 || id == 33) {
                DISPPARAMS sdp{}; VARIANT args[64];
                if (!tt_mshtml::mshtml_snapshot_dispparams(p, 1, &sdp, args)) return E_INVALIDARG;
                BSTR b = nullptr;
                if (!extract_variant_bstr(args[sdp.cArgs - 1], &b)) return DISP_E_TYPEMISMATCH;
                std::u16string s;
                if (b) read_wstr((const WCHAR *)b, s);
                void *r = nullptr;
                HRESULT hr = tt_mshtml::tt_mshtml_dom_query_selector(dom_tree_, s, id == 33, &r);
                if (ok_hr(hr) && res) { if (r) { res->vt = VT_DISPATCH; res->pdispVal = static_cast<IDispatch *>(r); } else res->vt = VT_NULL; }
                else if (r) static_cast<tt::IUnknown *>(r)->Release();
                return hr;
            }
            if (id == 34 || id == 35) {
                DISPPARAMS sdp{}; VARIANT args[64];
                if (!tt_mshtml::mshtml_snapshot_dispparams(p, 2, &sdp, args)) return E_INVALIDARG;
                BSTR b = nullptr;
                if (!extract_variant_bstr(args[sdp.cArgs - 1], &b)) return DISP_E_TYPEMISMATCH;
                IDispatch *cb = (args[sdp.cArgs - 2].vt == VT_DISPATCH) ? args[sdp.cArgs - 2].pdispVal : nullptr;
                VARIANT_BOOL cap = (sdp.cArgs >= 3 && args[sdp.cArgs - 3].vt == VT_BOOL) ? args[sdp.cArgs - 3].boolVal : VARIANT_FALSE;
                return (id == 34) ? tt_mshtml::tt_mshtml_ev_add_listener(doc_ev_store_, b, cb, cap)
                                  : tt_mshtml::tt_mshtml_ev_remove_listener(doc_ev_store_, b, cb, cap);
            }
            if (id == 38) { /* createDocumentFragment */
                void *fr = nullptr;
                HRESULT hr = tt_mshtml::tt_mshtml_dom_create_fragment(dom_tree_, &fr);
                if (ok_hr(hr) && res) { if (fr) { res->vt = VT_DISPATCH; res->pdispVal = static_cast<IDispatch *>(fr); } else res->vt = VT_NULL; }
                else if (fr) static_cast<tt::IUnknown *>(fr)->Release();
                return hr;
            }
            if (id == 36 || id == 37) {
                DISPPARAMS sdp{}; VARIANT args[64];
                if (!tt_mshtml::mshtml_snapshot_dispparams(p, 2, &sdp, args)) return E_INVALIDARG;
                BSTR b = nullptr;
                if (!extract_variant_bstr(args[sdp.cArgs - 1], &b)) return DISP_E_TYPEMISMATCH;
                IDispatch *cb = (args[sdp.cArgs - 2].vt == VT_DISPATCH) ? args[sdp.cArgs - 2].pdispVal : nullptr;
                VARIANT_BOOL vb = VARIANT_FALSE;
                HRESULT hr = (id == 36) ? doc3_.attachEvent(b, cb, &vb) : doc3_.detachEvent(b, cb);
                if (id == 36 && ok_hr(hr) && res) { res->vt = VT_BOOL; res->boolVal = vb; }
                return hr;
            }
        }
        return DISP_E_MEMBERNOTFOUND;
    }

    /* IHTMLDocument */
    HRESULT WINAPI get_Script(IDispatch **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        if (is_detached_) return (HRESULT)0x8000000Au /* E_PENDING */;
        return get_parentWindow(reinterpret_cast<void **>(p));
    }

    /* IHTMLDocument2 */
    HRESULT WINAPI get_all(void **p) override { return tt_mshtml::tt_mshtml_dom_get_collection(dom_tree_, tt_mshtml::DOM_COL_ALL, p); }
    HRESULT WINAPI get_body(IHTMLElement_m **p) override
    {
        return tt_mshtml::tt_mshtml_dom_get_body(dom_tree_, reinterpret_cast<void **>(p));
    }
    HRESULT WINAPI get_activeElement(IHTMLElement_m **p) override
    {
        return host_bridge_.host_get_active_elem(reinterpret_cast<void **>(p));
    }
    HRESULT WINAPI get_images(void **p) override  { return tt_mshtml::tt_mshtml_dom_get_collection(dom_tree_, tt_mshtml::DOM_COL_IMAGES, p); }
    HRESULT WINAPI get_applets(void **p) override { return tt_mshtml::tt_mshtml_dom_get_collection(dom_tree_, tt_mshtml::DOM_COL_APPLETS, p); }
    HRESULT WINAPI get_links(void **p) override   { return tt_mshtml::tt_mshtml_dom_get_collection(dom_tree_, tt_mshtml::DOM_COL_LINKS, p); }
    HRESULT WINAPI get_forms(void **p) override   { return tt_mshtml::tt_mshtml_dom_get_collection(dom_tree_, tt_mshtml::DOM_COL_FORMS, p); }
    HRESULT WINAPI get_anchors(void **p) override { return tt_mshtml::tt_mshtml_dom_get_collection(dom_tree_, tt_mshtml::DOM_COL_ANCHORS, p); }
    HRESULT WINAPI put_title(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
        tt_mshtml::tt_mshtml_dom_set_title(dom_tree_, s);
        tt::ScopedLock lk2(mu_); title_ = std::move(s); dirty_ = true; lk2.unlock();
        fire_property_changed(1012 /* DISPID_IHTMLDOCUMENT2_TITLE */);
        return S_OK;
    }
    HRESULT WINAPI get_title(BSTR *p) override
    {
        std::u16string s = tt_mshtml::tt_mshtml_dom_get_title(dom_tree_);
        if (s.empty()) { tt::ScopedLock lk2(mu_); s = title_; lk2.unlock(); }
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI get_scripts(void **p) override { return tt_mshtml::tt_mshtml_dom_get_collection(dom_tree_, tt_mshtml::DOM_COL_SCRIPTS, p); }
    HRESULT WINAPI put_designMode(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
        bool turned_on = false;
        if (eq_ascii_ci(s, u"on")) { s = u"On"; turned_on = true; }
        else if (eq_ascii_ci(s, u"off")) s = u"Off";
        else s = u"Inherit";
        tt::ScopedLock lk2(mu_); design_mode_ = std::move(s); lk2.unlock();
        if (turned_on) {
            if (doc_ext_) doc_ext_->post_set_title();
            tt_mshtml::tt_mshtml_post_doc_ready(doc_token_);
        }
        return S_OK;
    }
    HRESULT WINAPI get_designMode(BSTR *p) override
    {
        tt::ScopedLock lk2(mu_); std::u16string s = design_mode_; lk2.unlock();
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI get_selection(void **p) override { return tt_mshtml::tt_mshtml_dom_create_selection(dom_tree_, p); }
    HRESULT WINAPI get_readyState(BSTR *p) override
    {
        tt::ScopedLock lk2(mu_); std::u16string s = ready_state_; lk2.unlock();
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI get_frames(void **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        if (is_detached_) return E_NOTIMPL;
        return get_parentWindow(p);
    }
    HRESULT WINAPI get_embeds(void **p) override  { return tt_mshtml::tt_mshtml_dom_get_collection(dom_tree_, tt_mshtml::DOM_COL_EMBEDS, p); }
    HRESULT WINAPI get_plugins(void **p) override { return tt_mshtml::tt_mshtml_dom_get_collection(dom_tree_, tt_mshtml::DOM_COL_PLUGINS, p); }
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
        tt::ScopedLock lk2(mu_); std::u16string s = referrer_; lk2.unlock();
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI get_location(void **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        if (is_fragment_ || is_detached_) return E_UNEXPECTED_m;
        return tt_mshtml::tt_mshtml_create_location(&host_bridge_, IID_IHTMLLocation_m, p);
    }
    HRESULT WINAPI get_lastModified(BSTR *p) override { return alloc_bstr_out(u"", p); }
    HRESULT WINAPI put_URL(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
        auto parsed = tt_mshtml::tt_mshtml_parse_url(s);
        tt::ScopedLock lk2(mu_);
        url_ = std::move(s);
        url_loaded_ = true;
        domain_ = parsed.hostname;
        dirty_ = true;
        auto hook = frame_nav_hook_;
        lk2.unlock();
        if (hook) {
            void (*cb)(void *) = nullptr;
            void (*unlock_fn)(void *) = nullptr;
            void *ref = nullptr;
            tt::ScopedLock lk3(hook->mu);
            if (hook->node && hook->on_nav && hook->lock_node && hook->unlock_node) {
                ref = hook->lock_node(hook->node);
                cb = hook->on_nav;
                unlock_fn = hook->unlock_node;
            }
            lk3.unlock();
            if (ref) {
                cb(ref);
                unlock_fn(ref);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI get_URL(BSTR *p) override
    {
        tt::ScopedLock lk2(mu_); std::u16string s = url_; lk2.unlock();
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI put_domain(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
        tt::ScopedLock lk2(mu_); domain_ = std::move(s); lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI get_domain(BSTR *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        *p = nullptr;
        std::u16string s;
        bool loaded = false;
        tt::ScopedLock lk2(mu_);
        s = domain_;
        loaded = url_loaded_;
        lk2.unlock();
        if (!loaded && s.empty()) return E_FAIL;
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI put_cookie(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
        tt::ScopedLock lk2(mu_); cookie_ = std::move(s); lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI get_cookie(BSTR *p) override
    {
        tt::ScopedLock lk2(mu_); std::u16string s = cookie_; lk2.unlock();
        return tt_mshtml::mshtml_alloc_bstr_opt(s, !s.empty(), p);
    }
    HRESULT WINAPI put_expando(VARIANT_BOOL v) override
    {
        tt::ScopedLock lk2(mu_); expando_ = (v != VARIANT_FALSE); lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI get_expando(VARIANT_BOOL *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
        tt::ScopedLock lk2(mu_); bool e = expando_; lk2.unlock();
        *p = e ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI put_charset(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
        tt::ScopedLock lk2(mu_); charset_ = std::move(s); lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI get_charset(BSTR *p) override
    {
        tt::ScopedLock lk2(mu_); std::u16string s = charset_; lk2.unlock();
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI put_defaultCharset(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_or_empty(v, s)) return E_INVALIDARG;
        tt::ScopedLock lk2(mu_); default_charset_ = std::move(s); lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI get_defaultCharset(BSTR *p) override
    {
        tt::ScopedLock lk2(mu_); std::u16string s = default_charset_; lk2.unlock();
        return alloc_bstr_out(s, p);
    }
    HRESULT WINAPI get_mimeType(BSTR *p) override        { return alloc_bstr_out(u"HTML Document", p); }
    HRESULT WINAPI get_fileSize(BSTR *p) override
    {
        tt::ScopedLock lk2(mu_); size_t sz = body_html_.size(); lk2.unlock();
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
        tt::ScopedLock lk2(mu_); std::u16string u = url_; lk2.unlock();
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
        bool replace = false;
        tt::ScopedLock lk2(mu_);
        if (open_called_ && ready_state_ == u"complete") { replace = true; open_called_ = false; }
        lk2.unlock();
        if (!txt.empty()) ingest_html(txt, !replace);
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
        bool replace = false;
        tt::ScopedLock lk2(mu_);
        if (open_called_ && ready_state_ == u"complete") { replace = true; open_called_ = false; }
        lk2.unlock();
        ingest_html(txt, !replace);
        return S_OK;
    }
    HRESULT WINAPI open(BSTR url, VARIANT, VARIANT, VARIANT, IDispatch **pomWindowResult) override
    {
        if (pomWindowResult) {
            if (!tt_mem_writable(pomWindowResult, sizeof(IDispatch *))) return E_POINTER;
            *pomWindowResult = nullptr;
        }
        if (is_detached_) return E_FAIL;
        std::u16string u;
        if (url && read_wstr((const WCHAR *)url, u) && !u.empty()) {
            tt::ScopedLock lk2(mu_); url_ = std::move(u); lk2.unlock();
        }
        tt::ScopedLock lk2(mu_);
        body_html_.clear();
        ready_state_ = u"loading";
        open_called_ = true;
        dirty_ = true;
        lk2.unlock();
        tt_mshtml::tt_mshtml_dom_reset(dom_tree_, false);
        if (pomWindowResult) return get_parentWindow(reinterpret_cast<void **>(pomWindowResult));
        return S_OK;
    }
    HRESULT WINAPI close() override
    {
        tt::ScopedLock lk2(mu_);
        ready_state_ = u"complete";
        open_called_ = false;
        lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI clear() override
    {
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
    HRESULT WINAPI execCommand(BSTR cmdID, VARIANT_BOOL, VARIANT, VARIANT_BOOL *pfRet) override
    {
        if (pfRet) {
            if (!tt_mem_writable(pfRet, sizeof(VARIANT_BOOL))) return E_POINTER;
            *pfRet = VARIANT_FALSE;
        }
        std::u16string cmd;
        if (!cmdID || !read_wstr((const WCHAR *)cmdID, cmd) || cmd.empty()) return E_INVALIDARG;
        if (eq_ascii_ci(cmd, u"respectvisibilityindesign") || eq_ascii_ci(cmd, u"selectall") ||
            eq_ascii_ci(cmd, u"copy") || eq_ascii_ci(cmd, u"cut") || eq_ascii_ci(cmd, u"paste") ||
            eq_ascii_ci(cmd, u"bold") || eq_ascii_ci(cmd, u"italic") || eq_ascii_ci(cmd, u"underline") ||
            eq_ascii_ci(cmd, u"delete") || eq_ascii_ci(cmd, u"undo") || eq_ascii_ci(cmd, u"redo") ||
            eq_ascii_ci(cmd, u"fontname") || eq_ascii_ci(cmd, u"fontsize") || eq_ascii_ci(cmd, u"forecolor") ||
            eq_ascii_ci(cmd, u"backcolor") || eq_ascii_ci(cmd, u"justifyleft") || eq_ascii_ci(cmd, u"justifycenter") ||
            eq_ascii_ci(cmd, u"justifyright") || eq_ascii_ci(cmd, u"refresh") || eq_ascii_ci(cmd, u"saveas")) {
            if (pfRet) *pfRet = VARIANT_TRUE;
            return S_OK;
        }
        return (HRESULT)0x80040100u /* OLECMDERR_E_NOTSUPPORTED */;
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
        return tt_mshtml::tt_mshtml_dom_create_element(dom_tree_, t, reinterpret_cast<void **>(newElem));
    }
    HRESULT WINAPI put_onhelp(VARIANT v) override { return put_doc_on(u"help", v); }
    HRESULT WINAPI get_onhelp(VARIANT *p) override { return get_doc_on(u"help", p); }
    HRESULT WINAPI put_onclick(VARIANT v) override { return put_doc_on(u"click", v); }
    HRESULT WINAPI get_onclick(VARIANT *p) override { return get_doc_on(u"click", p); }
    HRESULT WINAPI put_ondblclick(VARIANT v) override { return put_doc_on(u"dblclick", v); }
    HRESULT WINAPI get_ondblclick(VARIANT *p) override { return get_doc_on(u"dblclick", p); }
    HRESULT WINAPI put_onkeyup(VARIANT v) override { return put_doc_on(u"keyup", v); }
    HRESULT WINAPI get_onkeyup(VARIANT *p) override { return get_doc_on(u"keyup", p); }
    HRESULT WINAPI put_onkeydown(VARIANT v) override { return put_doc_on(u"keydown", v); }
    HRESULT WINAPI get_onkeydown(VARIANT *p) override { return get_doc_on(u"keydown", p); }
    HRESULT WINAPI put_onkeypress(VARIANT v) override { return put_doc_on(u"keypress", v); }
    HRESULT WINAPI get_onkeypress(VARIANT *p) override { return get_doc_on(u"keypress", p); }
    HRESULT WINAPI put_onmouseup(VARIANT v) override { return put_doc_on(u"mouseup", v); }
    HRESULT WINAPI get_onmouseup(VARIANT *p) override { return get_doc_on(u"mouseup", p); }
    HRESULT WINAPI put_onmousedown(VARIANT v) override { return put_doc_on(u"mousedown", v); }
    HRESULT WINAPI get_onmousedown(VARIANT *p) override { return get_doc_on(u"mousedown", p); }
    HRESULT WINAPI put_onmousemove(VARIANT v) override { return put_doc_on(u"mousemove", v); }
    HRESULT WINAPI get_onmousemove(VARIANT *p) override { return get_doc_on(u"mousemove", p); }
    HRESULT WINAPI put_onmouseout(VARIANT v) override { return put_doc_on(u"mouseout", v); }
    HRESULT WINAPI get_onmouseout(VARIANT *p) override { return get_doc_on(u"mouseout", p); }
    HRESULT WINAPI put_onmouseover(VARIANT v) override { return put_doc_on(u"mouseover", v); }
    HRESULT WINAPI get_onmouseover(VARIANT *p) override { return get_doc_on(u"mouseover", p); }
    HRESULT WINAPI put_onreadystatechange(VARIANT v) override { return put_doc_on(u"readystatechange", v); }
    HRESULT WINAPI get_onreadystatechange(VARIANT *p) override { return get_doc_on(u"readystatechange", p); }
    HRESULT WINAPI put_onafterupdate(VARIANT v) override { return put_doc_on(u"afterupdate", v); }
    HRESULT WINAPI get_onafterupdate(VARIANT *p) override { return get_doc_on(u"afterupdate", p); }
    HRESULT WINAPI put_onrowexit(VARIANT v) override { return put_doc_on(u"rowexit", v); }
    HRESULT WINAPI get_onrowexit(VARIANT *p) override { return get_doc_on(u"rowexit", p); }
    HRESULT WINAPI put_onrowenter(VARIANT v) override { return put_doc_on(u"rowenter", v); }
    HRESULT WINAPI get_onrowenter(VARIANT *p) override { return get_doc_on(u"rowenter", p); }
    HRESULT WINAPI put_ondragstart(VARIANT v) override { return put_doc_on(u"dragstart", v); }
    HRESULT WINAPI get_ondragstart(VARIANT *p) override { return get_doc_on(u"dragstart", p); }
    HRESULT WINAPI put_onselectstart(VARIANT v) override { return put_doc_on(u"selectstart", v); }
    HRESULT WINAPI get_onselectstart(VARIANT *p) override { return get_doc_on(u"selectstart", p); }
    HRESULT WINAPI elementFromPoint(LONG x, LONG y, IHTMLElement_m **elementHit) override
    {
        if (!elementHit || !tt_mem_writable(elementHit, sizeof(IHTMLElement_m *))) return E_POINTER;
        *elementHit = nullptr;
        if (x >= 0 && y >= 0)
            return tt_mshtml::tt_mshtml_dom_element_from_point(dom_tree_, x, y, reinterpret_cast<void **>(elementHit));
        return S_OK;
    }
    HRESULT WINAPI get_parentWindow(void **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        if (is_detached_) return E_FAIL;
        tt::ScopedLock lk2(mu_);
        if (!owned_window_) {
            void *w = nullptr;
            if (tt_mshtml::tt_mshtml_create_owned_window(&host_bridge_, &w) >= 0) owned_window_ = w;
        }
        void *w = owned_window_;
        if (w) static_cast<tt::IUnknown *>(w)->AddRef();
        lk2.unlock();
        if (!w) return E_OUTOFMEMORY;
        *p = w;
        return S_OK;
    }
    HRESULT WINAPI get_styleSheets(void **p) override  { return tt_mshtml::tt_mshtml_dom_get_stylesheets(dom_tree_, p); }
    HRESULT WINAPI put_onbeforeupdate(VARIANT v) override { return put_doc_on(u"beforeupdate", v); }
    HRESULT WINAPI get_onbeforeupdate(VARIANT *p) override { return get_doc_on(u"beforeupdate", p); }
    HRESULT WINAPI put_onerrorupdate(VARIANT v) override { return put_doc_on(u"errorupdate", v); }
    HRESULT WINAPI get_onerrorupdate(VARIANT *p) override { return get_doc_on(u"errorupdate", p); }
    HRESULT WINAPI toString(BSTR *s) override
    {
        bool ie9 = !is_fragment_ && !is_detached_ && tt_mshtml::tt_mshtml_dom_get_document_mode(dom_tree_) >= 9.0f;
        return alloc_bstr_out(ie9 ? u"[object Document]" : u"[object]", s);
    }
    HRESULT WINAPI createStyleSheet(BSTR bstrHref, LONG lIndex, void **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        *pp = nullptr;
        std::u16string href;
        if (bstrHref && !read_wstr(bstrHref, href)) return E_INVALIDARG;
        return tt_mshtml::tt_mshtml_dom_create_stylesheet(dom_tree_, href, lIndex, pp);
    }
};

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
            tt::SelfPin<HtmlPopupObj> pin(o_);
            auto next = make_com_ref(s, true);
            std::shared_ptr<tt::IUnknown> old;
            tt::ScopedLock lk2(o_->mu_);
            old = std::move(o_->site_);
            o_->site_ = std::move(next);
            lk2.unlock();
            return S_OK;
        }
        HRESULT WINAPI GetSite(const GUID &riid, void **ppv) override
        {
            HRESULT err = E_NOINTERFACE;
            GUID giid{};
            if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
            tt::CallRefs refs;
            tt::ScopedLock lk2(o_->mu_);
            auto keep = o_->site_;
            lk2.unlock();
            if (!keep) return E_FAIL;
            auto *kp = pin_sp(refs, keep);
            if (!kp) return E_OUTOFMEMORY;
            void *res = nullptr;
            HRESULT hr = guest_qi_m(kp, giid, &res);
            if (!p2m_poke(ppv, res)) {
                if (ok_hr(hr) && res) com_rel_m(res);
                return E_POINTER;
            }
            return hr;
        }
    };
    SiteSub site_sub_;

public:
    HtmlPopupObj() : site_sub_(this) {}
    ~HtmlPopupObj()
    {
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<HtmlPopupObj *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        drain_sp(self->doc_);
        drain_sp(self->site_);
        retry.end();
        delete self;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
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
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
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
        tt::ScopedLock lk2(mu_); is_open_ = true; lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI hide() override
    {
        tt::ScopedLock lk2(mu_); is_open_ = false; lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI get_document(IHTMLDocument_m **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(IHTMLDocument_m *))) return E_POINTER;
        *p = nullptr;
        tt::ScopedLock lk2(mu_);
        auto keep = doc_;
        lk2.unlock();
        if (!keep) {
            auto created = make_com_ref(new (std::nothrow) HtmlDocumentObj(CLSID_HTMLPopupDoc), false);
            if (!created) return E_OUTOFMEMORY;
            tt::ScopedLock lk3(mu_);
            if (!doc_) doc_ = created;
            keep = doc_;
            lk3.unlock();
        }
        keep->AddRef();
        *p = static_cast<IHTMLDocument_m *>(keep.get());
        return S_OK;
    }
    HRESULT WINAPI get_isOpen(VARIANT_BOOL *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
        tt::ScopedLock lk2(mu_); bool open = is_open_; lk2.unlock();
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
    auto gfp = reinterpret_cast<DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **)>(MSH_CACHED_API("kernel32", "GetFullPathNameW"));
    if (gfp && !p.empty()) {
        WCHAR buf[1024];
        DWORD n = gfp((const WCHAR *)p.c_str(), (DWORD)(sizeof(buf) / sizeof(buf[0])), buf, nullptr);
        if (n > 0 && n < sizeof(buf) / sizeof(buf[0])) {
            src.assign((const char16_t *)buf, n);
        } else if (n >= sizeof(buf) / sizeof(buf[0])) {
            auto dyn = tt::try_make_unique<WCHAR[]>(n);
            DWORD n2 = dyn ? gfp((const WCHAR *)p.c_str(), n, dyn.get(), nullptr) : 0;
            if (n2 > 0 && n2 < n) src.assign(reinterpret_cast<const char16_t *>(dyn.get()), n2);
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
                tt::ScopedLock lk2(o_->mu_); path = o_->load_file_; lk2.unlock();
                if (path.empty()) return E_INVALIDARG;
            }
            /* Verify file exists via CreateFileW (matching Windows/Wine) */
            auto cf = reinterpret_cast<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>(MSH_CACHED_API("kernel32", "CreateFileW"));
            auto ch = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(MSH_CACHED_API("kernel32", "CloseHandle"));
            auto gle = reinterpret_cast<DWORD (WINAPI *)(void)>(MSH_CACHED_API("kernel32", "GetLastError"));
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
            tt::ScopedLock lk2(g_zone_store_mu);
            auto it = g_zone_store.find(key);
            if (it != g_zone_store.end()) {
                found = true;
                saved_zone = it->second;
            }
            lk2.unlock();

            tt::ScopedLock lk3(o_->mu_);
            o_->load_file_ = path;
            if (found) {
                o_->zone_ = saved_zone;
                o_->removed_ = false;
            } else {
                o_->zone_ = URLZONE_INVALID_m;
                o_->removed_ = true;
            }
            o_->dirty_ = false;
            lk3.unlock();
            return S_OK;
        }
        HRESULT WINAPI Save(const WCHAR *pszFileName, BOOL fRemember) override
        {
            std::u16string path;
            if (pszFileName) {
                if (!read_wstr(pszFileName, path) || path.empty()) return E_INVALIDARG;
            } else {
                tt::ScopedLock lk2(o_->mu_);
                path = !o_->save_file_.empty() ? o_->save_file_ : o_->load_file_;
                lk2.unlock();
                if (path.empty()) return E_INVALIDARG;
                fRemember = FALSE;
            }
            /* Reject saving an invalid (non-removed, unknown) zone before touching disk or store */
            tt::ScopedLock lk2(o_->mu_);
            bool removed = o_->removed_;
            DWORD z = o_->zone_;
            lk2.unlock();
            if (!removed && !is_known_zone(z)) return E_INVALIDARG;

            auto cf = reinterpret_cast<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>(MSH_CACHED_API("kernel32", "CreateFileW"));
            auto ch = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(MSH_CACHED_API("kernel32", "CloseHandle"));
            auto gle = reinterpret_cast<DWORD (WINAPI *)(void)>(MSH_CACHED_API("kernel32", "GetLastError"));
            if (cf && ch) {
                HANDLE h = cf((const WCHAR *)path.c_str(), 0xC0000000u /* READ|WRITE */, 7 /* SHARE_RWD */,
                              nullptr, 4 /* OPEN_ALWAYS */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
                if (h == INVALID_HANDLE_VALUE) {
                    DWORD e = gle ? gle() : ERROR_ACCESS_DENIED;
                    return hr_from_win32(e ? e : 5);
                }
                ch(h);
            }
            tt::ScopedLock lk3(o_->mu_);
            removed = o_->removed_;
            z = o_->zone_;
            if (!removed && !is_known_zone(z)) {
                lk3.unlock();
                return E_INVALIDARG;
            }
            if (fRemember) {
                if (!tt::try_str_reserve(o_->save_file_, path.size())) {
                    lk3.unlock();
                    return E_OUTOFMEMORY;
                }
                o_->save_file_ = path;
            }
            o_->dirty_ = false;
            lk3.unlock();

            std::u16string key = normalize_zone_path(path);
            tt::ScopedLock lk4(g_zone_store_mu);
            if (removed) {
                g_zone_store.erase(key);
            } else {
                auto zit = g_zone_store.find(key);
                if (zit != g_zone_store.end()) {
                    zit->second = z;
                } else {
                    if (!tt::try_hash_insert_probe(g_zone_store)) {
                        lk4.unlock();
                        return E_OUTOFMEMORY;
                    }
                    g_zone_store.emplace(std::move(key), z);
                }
            }
            lk4.unlock();
            return S_OK;
        }
        HRESULT WINAPI SaveCompleted(const WCHAR *pszFileName) override
        {
            if (pszFileName) {
                std::u16string p;
                if (!read_wstr(pszFileName, p)) return E_INVALIDARG;
                tt::ScopedLock lk2(o_->mu_); o_->save_file_ = std::move(p); lk2.unlock();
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

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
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
        tt::ScopedLock lk2(mu_);
        bool rem = removed_;
        DWORD z = zone_;
        lk2.unlock();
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
        tt::ScopedLock lk2(mu_);
        zone_ = dwZone;
        removed_ = false;
        dirty_ = true;
        lk2.unlock();
        return is_known_zone(dwZone) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI Remove() override
    {
        tt::ScopedLock lk2(mu_);
        zone_ = URLZONE_LOCAL_MACHINE_m;
        removed_ = true;
        dirty_ = true;
        lk2.unlock();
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
        tt::ScopedLock lk2(mu_);
        auto u = inner_;
        lk2.unlock();
        return u;
    }

    std::shared_ptr<IUriBuilder_m> acquire_builder()
    {
        tt::ScopedLock lk2(mu_);
        auto b = builder_;
        auto u = inner_;
        lk2.unlock();
        if (b) return b;

        auto create_b = reinterpret_cast<HRESULT (WINAPI *)(IUri_m *, DWORD, ULONG_PTR, IUriBuilder_m **)>(MSH_CACHED_API("urlmon", "CreateIUriBuilder"));
        IUriBuilder_m *nb = nullptr;
        if (create_b) create_b(u.get(), 0, 0, &nb);
        if (!nb) return {};
        auto created = make_com_ref(nb, false);

        tt::ScopedLock lk3(mu_);
        if (!builder_) builder_ = created;
        b = builder_;
        lk3.unlock();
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
            tt::SelfPin<CUriObj> pin(o_);
            auto read_exact = [&](void *dst, ULONG n, HRESULT &hr_out) -> bool {
                hr_out = tt_istream_read_exact(pStm, dst, n, nullptr, E_FAIL);
                return ok_hr(hr_out);
            };
            uint32_t first = 0;
            HRESULT hr = S_OK;
            if (!read_exact(&first, sizeof first, hr)) return err_hr(hr) ? hr : E_FAIL;

            auto read_to_buf = [&](size_t bytes, tt::TryBuf &out, HRESULT &hr_out) -> bool {
                if (!bytes) return true;
                size_t base = out.size();
                hr_out = tt_istream_read_all(pStm, out, bytes, true);
                return ok_hr(hr_out) && (out.size() - base) == bytes;
            };
            std::u16string s;
            DWORD flags = Uri_CREATE_CANONICALIZE_m | Uri_CREATE_ALLOW_RELATIVE_m;
            std::unique_ptr<tt::TryBuf> raw_uri(new (std::nothrow) tt::TryBuf());
            if (!raw_uri) return E_OUTOFMEMORY;
            tt::UnwindUndo raw_u(raw_uri.get(), [](void *p) { delete static_cast<tt::TryBuf *>(p); });
            size_t raw_chars = 0;
            bool trim_trailing_nul = false;
            if (first == CURI_MAGIC) {
                uint32_t chars = 0;
                if (!read_exact(&chars, sizeof chars, hr)) return E_FAIL;
                if (chars > 0) {
                    size_t bytes = 0;
                    if (!tt::checked_mul((size_t)chars, sizeof(WCHAR), &bytes)) return E_FAIL;
                    if (!read_to_buf(bytes, *raw_uri, hr)) return hr == E_OUTOFMEMORY ? E_OUTOFMEMORY : E_FAIL;
                    raw_chars = chars;
                }
            } else {
                DWORD rest[6] = {};
                if (!read_exact(rest, sizeof rest, hr)) return err_hr(hr) ? hr : E_FAIL;
                flags = rest[2];
                DWORD prop_count = 0;
                if (!read_exact(&prop_count, sizeof prop_count, hr)) return E_FAIL;
                bool have_raw = false;
                for (DWORD i = 0; i < prop_count; i++) {
                    DWORD ph[2] = {};
                    if (!read_exact(ph, sizeof ph, hr)) return E_FAIL;
                    DWORD prop_id = ph[0], prop_bytes = ph[1];
                    if (prop_id == 11 /* Uri_PROPERTY_RAW_URI */ && prop_bytes >= sizeof(WCHAR) && (prop_bytes % sizeof(WCHAR)) == 0) {
                        *raw_uri = tt::TryBuf{};
                        if (!read_to_buf(prop_bytes, *raw_uri, hr)) return hr == E_OUTOFMEMORY ? E_OUTOFMEMORY : E_FAIL;
                        raw_chars = prop_bytes / sizeof(WCHAR);
                        trim_trailing_nul = true;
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
                    tt::ScopedLock lk2(o_->mu_);
                    old = std::move(o_->inner_);
                    old_builder = std::move(o_->builder_);
                    o_->create_flags_ = flags;
                    o_->loaded_ = true;
                    lk2.unlock();
                    return S_OK;
                }
                if (!have_raw) return E_FAIL;
            }
            if (raw_chars > 0) {
                if (raw_chars > s.max_size()) return E_OUTOFMEMORY;
                size_t alloc_bytes = 0;
                if (!tt::checked_mul(raw_chars, sizeof(char16_t), &alloc_bytes) ||
                    !tt::checked_add(alloc_bytes, sizeof(char16_t) + 32u, &alloc_bytes) ||
                    !tt::try_alloc_probe(alloc_bytes))
                    return E_OUTOFMEMORY;
                s.assign(reinterpret_cast<const char16_t *>(raw_uri->data()), raw_chars);
                if (trim_trailing_nul) {
                    while (!s.empty() && s.back() == 0) s.pop_back();
                }
            }
            raw_u.end();
            raw_uri.reset();

            auto create_u = reinterpret_cast<HRESULT (WINAPI *)(const WCHAR *, DWORD, ULONG_PTR, IUri_m **)>(MSH_CACHED_API("urlmon", "CreateUri"));
            if (!create_u) return E_FAIL;
            IUri_m *nu = nullptr;
            hr = create_u((const WCHAR *)s.c_str(), flags, 0, &nu);
            if (err_hr(hr) || !nu) return err_hr(hr) ? hr : E_FAIL;
            auto next = make_com_ref(nu, false);
            std::shared_ptr<IUri_m> old;
            std::shared_ptr<IUriBuilder_m> old_builder;
            tt::ScopedLock lk2(o_->mu_);
            old = std::move(o_->inner_);
            old_builder = std::move(o_->builder_);
            o_->inner_ = std::move(next);
            o_->create_flags_ = flags;
            o_->loaded_ = true;
            lk2.unlock();
            return S_OK;
        }
        HRESULT WINAPI Save(IStream_m *pStm, BOOL fClearDirty) override
        {
            if (!tt_probe_com_slots(pStm, {4})) return E_INVALIDARG;
            tt::SelfPin<CUriObj> pin(o_);
            tt::CallRefs refs;
            auto u = o_->acquire_inner();
            if (auto *up = pin_sp(refs, u)) {
                IPersistStream_m *ps = nullptr;
                HRESULT qhr = E_NOINTERFACE;
                qhr = guest_qi_m(up, IID_IPersistStream_m, (void **)&ps);
                if (ok_hr(qhr) && ps) {
                    refs.hold(ps, com_rel_m);
                    HRESULT hr;
                    { tt::AppCall app; hr = ps->Save(pStm, fClearDirty); }
                    return hr;
                }
            }
            /* Uninitialized CUri: 7-DWORD header + 0 property count (size 34 = 8*4 + 2). */
            DWORD hdr[8] = { 34, 0, 0, 0, 0, 0, 0, 0 };
            return tt_istream_write_exact(pStm, hdr, sizeof hdr, nullptr, E_FAIL);
        }
        HRESULT WINAPI GetSizeMax(ULONGLONG *pcbSize) override
        {
            if (!pcbSize || !tt_mem_writable(pcbSize, sizeof(ULONGLONG))) return E_POINTER;
            tt::SelfPin<CUriObj> pin(o_);
            tt::CallRefs refs;
            auto u = o_->acquire_inner();
            if (auto *up = pin_sp(refs, u)) {
                IPersistStream_m *ps = nullptr;
                HRESULT qhr = E_NOINTERFACE;
                qhr = guest_qi_m(up, IID_IPersistStream_m, (void **)&ps);
                if (ok_hr(qhr) && ps) {
                    refs.hold(ps, com_rel_m);
                    HRESULT hr;
                    { tt::AppCall app; hr = ps->GetSizeMax(pcbSize); }
                    return hr;
                }
            }
            ULONGLONG sz = 34ULL;
            if (!tt_probe_poke_copy(pcbSize, &sz, sizeof(sz))) return E_POINTER;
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
            tt::SelfPin<CUriObj> pin(o_);
            tt::CallRefs refs;
            auto u = o_->acquire_inner();
            if (auto *up = pin_sp(refs, u)) {
                IMarshal_m *m = nullptr;
                HRESULT qhr = E_NOINTERFACE;
                qhr = guest_qi_m(up, IID_IMarshal_m, (void **)&m);
                if (ok_hr(qhr) && m) {
                    refs.hold(m, com_rel_m);
                    HRESULT hr;
                    { tt::AppCall app; hr = m->GetMarshalSizeMax(riid, pv, dwDestContext, pvDestContext, mshlflags, pSize); }
                    return hr;
                }
            }
            ULONGLONG psize = 0;
            HRESULT hr = o_->persist_.GetSizeMax(&psize);
            if (err_hr(hr)) return hr;
            if (psize > 0x7fffffffu - 2 * sizeof(DWORD)) return E_OUTOFMEMORY;
            DWORD total = (DWORD)(psize + 2 * sizeof(DWORD));
            if (!p2m_poke(pSize, total)) return E_POINTER;
            return S_OK;
        }
        HRESULT WINAPI MarshalInterface(IStream_m *pStm, const GUID &riid, void *pv, DWORD dwDestContext, void *pvDestContext, DWORD mshlflags) override
        {
            if (!tt_probe_com_slots(pStm, {4})) return E_INVALIDARG;
            if (!valid_ctx(dwDestContext, mshlflags)) return E_INVALIDARG;
            tt::SelfPin<CUriObj> pin(o_);
            tt::CallRefs refs;
            auto u = o_->acquire_inner();
            if (auto *up = pin_sp(refs, u)) {
                IMarshal_m *m = nullptr;
                HRESULT qhr = E_NOINTERFACE;
                qhr = guest_qi_m(up, IID_IMarshal_m, (void **)&m);
                if (ok_hr(qhr) && m) {
                    refs.hold(m, com_rel_m);
                    HRESULT hr;
                    { tt::AppCall app; hr = m->MarshalInterface(pStm, riid, pv, dwDestContext, pvDestContext, mshlflags); }
                    return hr;
                }
            }
            ULONGLONG psize = 0;
            HRESULT hr = o_->persist_.GetSizeMax(&psize);
            if (err_hr(hr)) return hr;
            if (psize > 0x7fffffffu - 2 * sizeof(DWORD)) return E_OUTOFMEMORY;
            DWORD mhdr[2] = { (DWORD)(psize + 2 * sizeof(DWORD)), dwDestContext };
            hr = tt_istream_write_exact(pStm, mhdr, sizeof mhdr, nullptr, E_FAIL);
            if (err_hr(hr)) return hr;
            return o_->persist_.Save(pStm, FALSE);
        }
        HRESULT WINAPI UnmarshalInterface(IStream_m *pStm, const GUID &riid, void **ppv) override
        {
            if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
            *ppv = nullptr;
            if (!probe_com_obj(pStm, 4)) return E_INVALIDARG;
            tt::SelfPin<CUriObj> pin(o_);
            DWORD mhdr[2] = {};
            HRESULT hr = tt_istream_read_exact(pStm, mhdr, sizeof mhdr, nullptr, E_FAIL);
            if (err_hr(hr)) return hr;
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
        auto spw = reinterpret_cast<DWORD (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, WCHAR *, WCHAR **)>(MSH_CACHED_API("kernel32", "SearchPathW"));
        if (!spw) return (HRESULT)0x800401E4u /* MK_E_SYNTAX */;
        std::vector<WCHAR> full_buf;
        DWORD cap = MAX_PATH;
        DWORD flen = 0;
        for (;;) {
            if (!tt::try_vec_grow(full_buf, cap)) return E_OUTOFMEMORY;
            full_buf.resize(cap);
            flen = spw(nullptr, (const WCHAR *)mod.c_str(), nullptr, cap, full_buf.data(), nullptr);
            if (flen == 0) return (HRESULT)0x800401E4u /* MK_E_SYNTAX */;
            if (flen < cap) break;
            if (flen > UINT32_MAX - 1u) return E_OUTOFMEMORY;
            cap = flen + 1u;
        }
        out = u"file://";
        out.append((const char16_t *)full_buf.data(), flen);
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

class ProtocolObj final : public AggComDestroy<ProtocolObj, IInternetProtocolEx_m> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv_ = PTHREAD_COND_INITIALIZER;
    ProtoKind kind_;
    LONG priority_ = 0;
    tt::TryBuf data_;
    size_t pos_ = 0;
    bool locked_ = false;
    bool terminated_ = false;
    bool aborted_ = false;
    bool file_started_ = false;
    std::u16string last_url_;
    std::shared_ptr<IInternetProtocolSink_m> filter_sink_;

    struct PostToken {
        ProtocolObj *self = nullptr;
        bool drop_ref = false;
        PostToken *next_retired = nullptr;
        static inline PostToken *retired_plain_head = nullptr;
        static inline PostToken *retired_ref_head = nullptr;
        static void repush_plain(void *p)
        {
            auto *rem = static_cast<PostToken *>(p);
            if (!rem) return;
            PostToken *tail = rem;
            while (tail->next_retired) tail = tail->next_retired;
            PostToken *h = __atomic_load_n(&retired_plain_head, __ATOMIC_RELAXED);
            do { tail->next_retired = h; }
            while (!__atomic_compare_exchange_n(&retired_plain_head, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
            tt_retire_drain_mark(&proto_drain_hook_);
        }
        static void repush_refs(void *p)
        {
            auto *rem = static_cast<PostToken *>(p);
            if (!rem) return;
            PostToken *tail = rem;
            while (tail->next_retired) tail = tail->next_retired;
            PostToken *h = __atomic_load_n(&retired_ref_head, __ATOMIC_RELAXED);
            do { tail->next_retired = h; }
            while (!__atomic_compare_exchange_n(&retired_ref_head, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        }
        static WINAPI __attribute__((noinline, cold)) void drain_plain_slow()
        {
            if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending, 0)) {
                tt_retire_drain_mark(&proto_drain_hook_);
                return;
            }
            tt::UnwindUndo repush(nullptr, repush_plain, /*at_end=*/true);
            PostToken *list = nullptr;
            {
                tt::NoStop ns;
                list = __atomic_exchange_n(&retired_plain_head, (PostToken *)nullptr, __ATOMIC_ACQ_REL);
                repush.held(list);
            }
            while (list) {
                PostToken *n = nullptr;
                {
                    tt::NoStop ns;
                    n = list->next_retired;
                    repush.held(n);
                    list->next_retired = nullptr;
                }
                delete list;
                list = n;
            }
            repush.end();
        }
        static inline void drain_plain()
        {
            if (__builtin_expect(__atomic_load_n(&retired_plain_head, __ATOMIC_ACQUIRE) != nullptr, 0))
                drain_plain_slow();
        }
        static WINAPI __attribute__((noinline, cold)) void drain_refs_slow()
        {
            if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) return;
            tt::UnwindUndo repush(nullptr, repush_refs, /*at_end=*/true);
            PostToken *list = nullptr;
            {
                tt::NoStop ns;
                list = __atomic_exchange_n(&retired_ref_head, (PostToken *)nullptr, __ATOMIC_ACQ_REL);
                repush.held(list);
            }
            while (list) {
                PostToken *n = nullptr;
                {
                    tt::NoStop ns;
                    n = list->next_retired;
                    repush.held(n);
                    list->next_retired = nullptr;
                }
                ProtocolObj *s = list->self;
                delete list;
                if (s) s->inner_release();
                list = n;
            }
            repush.end();
        }
        static inline void drain_refs()
        {
            if (__builtin_expect(__atomic_load_n(&retired_ref_head, __ATOMIC_ACQUIRE) != nullptr, 0))
                drain_refs_slow();
        }
        static void retire(PostToken *tok, bool with_ref)
        {
            tok->drop_ref = with_ref;
            PostToken **slot = with_ref ? &retired_ref_head : &retired_plain_head;
            PostToken *h = __atomic_load_n(slot, __ATOMIC_RELAXED);
            do { tok->next_retired = h; }
            while (!__atomic_compare_exchange_n(slot, &h, tok, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        }
    };
    struct StartToken {
        ProtocolObj *self = nullptr;
        bool ref_held = false;
        bool use_outer = false;
        uint64_t gen = 0;
        HANDLE th = nullptr;
        tt_object *th_obj = nullptr;
        StartToken *next_retired = nullptr;
        static inline StartToken *retired_plain_head = nullptr;
        static inline StartToken *retired_ref_head = nullptr;
        static void repush_plain(void *p)
        {
            auto *rem = static_cast<StartToken *>(p);
            if (!rem) return;
            StartToken *tail = rem;
            while (tail->next_retired) tail = tail->next_retired;
            StartToken *h = __atomic_load_n(&retired_plain_head, __ATOMIC_RELAXED);
            do { tail->next_retired = h; }
            while (!__atomic_compare_exchange_n(&retired_plain_head, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
            tt_retire_drain_mark(&proto_drain_hook_);
        }
        static void repush_refs(void *p)
        {
            auto *rem = static_cast<StartToken *>(p);
            if (!rem) return;
            StartToken *tail = rem;
            while (tail->next_retired) tail = tail->next_retired;
            StartToken *h = __atomic_load_n(&retired_ref_head, __ATOMIC_RELAXED);
            do { tail->next_retired = h; }
            while (!__atomic_compare_exchange_n(&retired_ref_head, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        }
        static WINAPI __attribute__((noinline, cold)) void drain_plain_slow()
        {
            if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending, 0)) {
                tt_retire_drain_mark(&proto_drain_hook_);
                return;
            }
            tt::UnwindUndo repush(nullptr, repush_plain, /*at_end=*/true);
            StartToken *list = nullptr;
            {
                tt::NoStop ns;
                list = __atomic_exchange_n(&retired_plain_head, (StartToken *)nullptr, __ATOMIC_ACQ_REL);
                repush.held(list);
            }
            while (list) {
                StartToken *n = nullptr;
                {
                    tt::NoStop ns;
                    n = list->next_retired;
                    repush.held(n);
                    list->next_retired = nullptr;
                }
                if (list->th) tt_handle_close_if(list->th, list->th_obj);
                if (list->th_obj) tt_object_release(list->th_obj);
                delete list;
                list = n;
            }
            repush.end();
        }
        static inline void drain_plain()
        {
            if (__builtin_expect(__atomic_load_n(&retired_plain_head, __ATOMIC_ACQUIRE) != nullptr, 0))
                drain_plain_slow();
        }
        static WINAPI __attribute__((noinline, cold)) void drain_refs_slow()
        {
            if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) return;
            tt::UnwindUndo repush(nullptr, repush_refs, /*at_end=*/true);
            StartToken *list = nullptr;
            {
                tt::NoStop ns;
                list = __atomic_exchange_n(&retired_ref_head, (StartToken *)nullptr, __ATOMIC_ACQ_REL);
                repush.held(list);
            }
            while (list) {
                StartToken *n = nullptr;
                {
                    tt::NoStop ns;
                    n = list->next_retired;
                    repush.held(n);
                    list->next_retired = nullptr;
                }
                ProtocolObj *s = list->self;
                bool use_outer = list->use_outer;
                if (list->th) tt_handle_close_if(list->th, list->th_obj);
                if (list->th_obj) tt_object_release(list->th_obj);
                delete list;
                if (s) {
                    if (use_outer) s->Release();
                    else s->inner_release();
                }
                list = n;
            }
            repush.end();
        }
        static inline void drain_refs()
        {
            if (__builtin_expect(__atomic_load_n(&retired_ref_head, __ATOMIC_ACQUIRE) != nullptr, 0))
                drain_refs_slow();
        }
        static void retire(StartToken *tok, bool with_ref)
        {
            tok->ref_held = with_ref;
            StartToken **slot = with_ref ? &retired_ref_head : &retired_plain_head;
            StartToken *h = __atomic_load_n(slot, __ATOMIC_RELAXED);
            do { tok->next_retired = h; }
            while (!__atomic_compare_exchange_n(slot, &h, tok, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        }
    };
    static inline tt_retire_drain_hook proto_drain_hook_ = {
        [] { PostToken::drain_plain(); StartToken::drain_plain(); }, nullptr, 0u, 0u
    };

    /* Async HTTP/HTTPS protocol state */
    struct HttpHandles {
        LONG refs_ = 1;
        pthread_mutex_t hmu_ = PTHREAD_MUTEX_INITIALIZER;
        HANDLE hInet = nullptr;
        HANDLE hConn = nullptr;
        HANDLE hReq = nullptr;
        HttpHandles(HANDLE i, HANDLE c, HANDLE r) : hInet(i), hConn(c), hReq(r) {}
        ~HttpHandles() { pthread_mutex_destroy(&hmu_); }
        void grab() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
        static void close_one_handle(void *p)
        {
            if (!p) return;
            if (auto iclose = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(MSH_CACHED_API("wininet", "InternetCloseHandle")))
                iclose((HANDLE)p);
        }
        static void close_handles(HANDLE r, HANDLE c, HANDLE i)
        {
            tt::UnwindUndo u_i(i, close_one_handle);
            tt::UnwindUndo u_c(c, close_one_handle);
            if (auto iclose = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(MSH_CACHED_API("wininet", "InternetCloseHandle"))) {
                if (r) iclose(r);
                if (c) { u_c.end(); iclose(c); }
                if (i) { u_i.end(); iclose(i); }
            } else {
                u_c.end();
                u_i.end();
            }
        }
        void drop()
        {
            if (__atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL) == 0) {
                HANDLE r = nullptr, c = nullptr, i = nullptr;
                {
                    tt::ScopedLock lk2(hmu_);
                    r = std::exchange(hReq, nullptr);
                    c = std::exchange(hConn, nullptr);
                    i = std::exchange(hInet, nullptr);
                }
                delete this;
                close_handles(r, c, i);
            }
        }
        HANDLE req()
        {
            tt::ScopedLock lk2(hmu_);
            HANDLE r = hReq;
            lk2.unlock();
            return r;
        }
        void close_now()
        {
            HANDLE i = nullptr, c = nullptr, r = nullptr;
            tt::ScopedLock lk2(hmu_);
            r = hReq; hReq = nullptr;
            c = hConn; hConn = nullptr;
            i = hInet; hInet = nullptr;
            lk2.unlock();
            close_handles(r, c, i);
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
    tt_object *worker_th_obj_ = nullptr;
    uint64_t worker_fid_ = 0;
    uint64_t worker_gen_ = 0;
    pid_t worker_tid_ = 0;
    bool worker_ready_ = false;
    bool worker_done_ = true;
    bool worker_owns_ref_ = false;
    std::shared_ptr<IInternetProtocolSink_m> http_sink_;
    std::shared_ptr<IHttpNegotiate_m> http_neg_;
    std::shared_ptr<IStream_m> post_stream_;
    tt::TryBuf post_body_;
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
    bool http_sync_ = false;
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
            auto parse_fn = reinterpret_cast<HRESULT (WINAPI *)(const WCHAR *, DWORD, DWORD, WCHAR *, DWORD, DWORD *, DWORD)>(MSH_CACHED_API("urlmon", "CoInternetParseUrl"));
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

            auto comb_fn = reinterpret_cast<HRESULT (WINAPI *)(const WCHAR *, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD *, DWORD)>(MSH_CACHED_API("urlmon", "CoInternetCombineUrl"));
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
            auto cmp_fn = reinterpret_cast<HRESULT (WINAPI *)(const WCHAR *, const WCHAR *, DWORD)>(MSH_CACHED_API("urlmon", "CoInternetCompareUrl"));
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
            auto q_fn = reinterpret_cast<HRESULT (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD *, DWORD)>(MSH_CACHED_API("urlmon", "CoInternetQueryInfo"));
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
            tt::ScopedLock lk2(o_->mu_); o_->priority_ = nPriority; lk2.unlock();
            return S_OK;
        }
        HRESULT WINAPI GetPriority(LONG *pnPriority) override
        {
            if (!pnPriority || !tt_mem_writable(pnPriority, sizeof(LONG))) return E_POINTER;
            tt::ScopedLock lk2(o_->mu_); LONG val = o_->priority_; lk2.unlock();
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
            tt::CallRefs refs;
            tt::ScopedLock lk2(o_->mu_); auto s = o_->filter_sink_; lk2.unlock();
            auto *sp = pin_sp(refs, s);
            if (!sp) return s ? E_OUTOFMEMORY : S_OK;
            if (!probe_com_obj(sp, 7)) return E_FAIL;
            tt::AppCall ac;
            return sp->Switch(d);
        }
        HRESULT WINAPI ReportProgress(ULONG code, const WCHAR *text) override
        {
            tt::CallRefs refs;
            tt::ScopedLock lk2(o_->mu_); auto s = o_->filter_sink_; lk2.unlock();
            auto *sp = pin_sp(refs, s);
            if (!sp) return s ? E_OUTOFMEMORY : S_OK;
            if (!probe_com_obj(sp, 7)) return E_FAIL;
            tt::AppCall ac;
            return sp->ReportProgress(code, text);
        }
        HRESULT WINAPI ReportData(DWORD bscf, ULONG prog, ULONG maxp) override
        {
            tt::CallRefs refs;
            tt::ScopedLock lk2(o_->mu_); auto s = o_->filter_sink_; lk2.unlock();
            auto *sp = pin_sp(refs, s);
            if (!sp) return s ? E_OUTOFMEMORY : S_OK;
            if (!probe_com_obj(sp, 7)) return E_FAIL;
            tt::AppCall ac;
            return sp->ReportData(bscf, prog, maxp);
        }
        HRESULT WINAPI ReportResult(HRESULT hr, DWORD err, const WCHAR *res) override
        {
            tt::CallRefs refs;
            tt::ScopedLock lk2(o_->mu_); auto s = o_->filter_sink_; lk2.unlock();
            auto *sp = pin_sp(refs, s);
            if (!sp) return s ? E_OUTOFMEMORY : S_OK;
            if (!probe_com_obj(sp, 7)) return E_FAIL;
            tt::AppCall ac;
            return sp->ReportResult(hr, err, res);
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
            tt::ScopedLock lk2(o_->mu_);
            if (o_->http_handles_) { hh = o_->http_handles_; hh->grab(); }
            lk2.unlock();
            if (!hh) return S_FALSE;
            HANDLE hrq = hh->req();
            auto fn = reinterpret_cast<BOOL (WINAPI *)(HANDLE, DWORD, void *, DWORD *)>(MSH_CACHED_API("wininet", "InternetQueryOptionA"));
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
            tt::ScopedLock lk2(o_->mu_);
            if (o_->http_handles_) { hh = o_->http_handles_; hh->grab(); }
            lk2.unlock();
            if (!hh) return S_FALSE;
            HANDLE hrq = hh->req();
            auto fn = reinterpret_cast<BOOL (WINAPI *)(HANDLE, DWORD, void *, DWORD *, DWORD *)>(MSH_CACHED_API("wininet", "HttpQueryInfoA"));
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

    static void proto_mta_defer_drop(void *p)
    {
        if (p) tt_com_mta_retire_drop(false);
    }

    [[gnu::noinline]] static DWORD WINAPI http_worker_entry(void *param)
    {
        auto *self = static_cast<ProtocolObj *>(param);
        tt_undo_left();
        tt_retire_drain_register(&proto_drain_hook_);
        tt::UnwindUndo mta_u(nullptr, proto_mta_defer_drop, /*at_end=*/true);
        {
            tt::NoStop ns;
            tt_com_mta_usage(1);
            mta_u.held((void *)1);
        }
        tt::UnwindUndo worker_ref_u(nullptr, [](void *x) {
            if (x) static_cast<ProtocolObj *>(x)->Release();
        }, /*at_end=*/false);
        tt::UnwindUndo worker_done_u(nullptr, [](void *x) {
            auto *t = static_cast<StartToken *>(x);
            if (!t) return;
            ProtocolObj *s = t->self;
            bool claimed_in_undo = false;
            {
                tt::PlainLock lk(s->mu_);
                if (s->worker_gen_ == t->gen) {
                    if (s->worker_owns_ref_) {
                        s->worker_owns_ref_ = false;
                        t->ref_held = true;
                        t->use_outer = (s->outer() != nullptr);
                        claimed_in_undo = true;
                    }
                    s->worker_done_ = true;
                    s->worker_fid_ = 0;
                    s->worker_tid_ = 0;
                }
                pthread_cond_broadcast(&s->cv_);
            }
            bool with_ref = t->ref_held && (tt_unwind_ending != 0 || claimed_in_undo);
            StartToken::retire(t, with_ref);
            if (!with_ref) tt_retire_drain_mark(&proto_drain_hook_);
        }, /*at_end=*/true);
        StartToken *wtok = new (std::nothrow) StartToken{};
        if (wtok) wtok->self = self;
        uint64_t my_fid = tt_fiber_id();
        bool aborted = false, drop_ref = false;
        uint64_t my_gen = 0;
        {
            tt::ScopedLock lk(self->mu_);
            my_gen = self->worker_gen_;
            if (wtok) {
                wtok->gen = my_gen;
                worker_done_u.held(wtok);
                self->worker_fid_ = my_fid;
                self->worker_tid_ = 0;
            } else {
                self->worker_tid_ = tt_current() ? tt_current()->tid : 0;
            }
            pthread_cond_broadcast(&self->cv_);
            while (!self->worker_ready_ && !self->aborted_ && !tt_process_only_exiter())
                tt_cond_wait_look(&self->cv_, &self->mu_);
            aborted = !wtok || self->aborted_ || tt_process_only_exiter();
            drop_ref = self->worker_owns_ref_;
            self->worker_owns_ref_ = false;
            if (drop_ref) {
                if (wtok) {
                    wtok->ref_held = true;
                    wtok->use_outer = (self->outer() != nullptr);
                }
                worker_ref_u.held(self);
            }
        }
        if (!aborted) self->http_worker_main(false);
        {
            tt::ScopedLock lk(self->mu_);
            if (self->worker_gen_ == my_gen) {
                self->worker_done_ = true;
                self->worker_fid_ = 0;
                self->worker_tid_ = 0;
            }
            pthread_cond_broadcast(&self->cv_);
            if (wtok) {
                wtok->ref_held = false;
                worker_done_u.end();
            }
        }
        delete wtok;
        if (drop_ref) {
            worker_ref_u.end();
            self->Release();
        }
        {
            tt::NoStop ns;
            mta_u.end();
            tt_com_mta_retire_drop(false);
        }
        tt_com_mta_drain_retired();
        return 0;
    }

    void http_cleanup_cache_file()
    {
        std::u16string cp;
        tt::ScopedLock lk2(mu_);
        cp = std::move(http_cache_path_);
        lk2.unlock();
        if (!cp.empty()) {
            if (auto df = reinterpret_cast<BOOL (WINAPI *)(const WCHAR *)>(MSH_CACHED_API("kernel32", "DeleteFileW")))
                df((const WCHAR *)cp.c_str());
        }
    }

    void http_stop_worker()
    {
        tt::RetireObjPin th_pin;
        HANDLE raw_h = nullptr;
        HttpHandles *old_h = nullptr;
        std::shared_ptr<IInternetProtocolSink_m> old_sink;
        std::shared_ptr<IHttpNegotiate_m> old_neg;
        std::shared_ptr<IStream_m> old_stm;
        uint64_t self_fid = tt_fiber_id();
        {
            tt::ScopedLock lk2(mu_);
            aborted_ = true;
            if (worker_thread_) {
                HANDLE h = worker_thread_; worker_thread_ = nullptr;
                tt_object *o = worker_th_obj_; worker_th_obj_ = nullptr;
                if (o) th_pin.take_locked(o, h);
                else raw_h = h;
            }
            old_h = http_handles_; http_handles_ = nullptr;
            pthread_cond_broadcast(&cv_);
        }
        if (old_h) { old_h->close_now(); old_h->drop(); }
        {
            tt::ScopedLock lk2(mu_);
            while (!worker_done_ && !tt_process_only_exiter()) {
                if (worker_fid_ && worker_fid_ == self_fid) break;
                if (!worker_fid_ && worker_tid_ && tt_thread_tid_stopped(worker_tid_, false)) break;
                tt_cond_wait_look(&cv_, &mu_);
            }
            http_active_ = false;
            http_result_reported_ = false;
            data_ = tt::TryBuf{};
            post_body_ = tt::TryBuf{};
            pos_ = 0;
            old_sink = std::move(http_sink_);
            old_neg = std::move(http_neg_);
            old_stm = std::move(post_stream_);
        }
        th_pin.reset();
        if (raw_h) {
            if (auto ch = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(MSH_CACHED_API("kernel32", "CloseHandle"))) ch(raw_h);
        }
        old_sink.reset();
        old_neg.reset();
        old_stm.reset();
        http_cleanup_cache_file();
    }

    [[gnu::noinline]] static void query_http_resp_meta(
        HANDLE hReq,
        BOOL (WINAPI *hqinfo)(HANDLE, DWORD, void *, DWORD *, DWORD *),
        std::u16string &raw_hdrs, std::u16string &mime, DWORD &clen, bool &has_ar)
    {
        DWORD rh_sz = 0, idx = 0;
        hqinfo(hReq, 22 /* RAW_HEADERS_CRLF */, nullptr, &rh_sz, &idx);
        if (rh_sz > 0) {
            auto rb = tt::try_make_unique<WCHAR[]>(rh_sz / sizeof(WCHAR) + 2);
            idx = 0;
            if (rb && hqinfo(hReq, 22, rb.get(), &rh_sz, &idx))
                raw_hdrs.assign((const char16_t *)rb.get());
        }
        WCHAR ct_buf[256] = {}; DWORD ct_sz = sizeof(ct_buf); idx = 0;
        if (hqinfo(hReq, 1 /* CONTENT_TYPE */, ct_buf, &ct_sz, &idx) && ct_buf[0]) {
            mime.assign((const char16_t *)ct_buf);
            size_t sc = mime.find(u';');
            if (sc != std::u16string::npos) mime.resize(sc);
            while (!mime.empty() && (mime.back() == u' ' || mime.back() == u'\t')) mime.pop_back();
        }
        if (mime.empty()) mime = u"text/html";
        clen = 0; DWORD cl_sz = sizeof(clen); idx = 0;
        if (!hqinfo(hReq, 5 /* CONTENT_LENGTH */ | 0x20000000u, &clen, &cl_sz, &idx)) clen = 0;
        WCHAR ar_buf[64] = {}; DWORD ar_sz = sizeof(ar_buf); idx = 0;
        has_ar = hqinfo(hReq, 42 /* ACCEPT_RANGES */, ar_buf, &ar_sz, &idx) != FALSE;
    }

    [[gnu::noinline]] static void open_http_cache_file(
        const tt::TryBuf &first_chunk, bool eof_now, tt::CallRefs &refs,
        BOOL (WINAPI *ch)(HANDLE),
        std::u16string &cache_path, HANDLE &cache_hf)
    {
        auto gtp = reinterpret_cast<DWORD (WINAPI *)(DWORD, WCHAR *)>(MSH_CACHED_API("kernel32", "GetTempPathW"));
        auto gtf = reinterpret_cast<UINT (WINAPI *)(const WCHAR *, const WCHAR *, UINT, WCHAR *)>(MSH_CACHED_API("kernel32", "GetTempFileNameW"));
        auto cf  = reinterpret_cast<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>(MSH_CACHED_API("kernel32", "CreateFileW"));
        auto df  = reinterpret_cast<BOOL (WINAPI *)(const WCHAR *)>(MSH_CACHED_API("kernel32", "DeleteFileW"));
        if (!gtp || !gtf || !cf || !ch) return;
        static const WCHAR kPfx[] = { 'u','r','l',0 };
        std::vector<WCHAR> tdir;
        DWORD dcap = 260;
        DWORD dlen = 0;
        for (;;) {
            if (!tt::try_vec_grow(tdir, dcap)) return;
            tdir.resize(dcap);
            dlen = gtp(dcap, tdir.data());
            if (dlen == 0) return;
            if (dlen < dcap) break;
            if (dlen > UINT32_MAX - 1u) return;
            dcap = dlen + 1u;
        }
        size_t fcap = (size_t)dlen + 32u;
        if (fcap < MAX_PATH) fcap = MAX_PATH;
        std::vector<WCHAR> tfile;
        if (!tt::try_vec_grow(tfile, fcap)) return;
        tfile.assign(fcap, 0);
        if (!gtf(tdir.data(), kPfx, 0, tfile.data())) return;
        HANDLE hf = cf(tfile.data(), 0x40000000u /* GENERIC_WRITE */, 3 /* FILE_SHARE_READ|WRITE */,
                       nullptr, 2 /* CREATE_ALWAYS */, 0x80, nullptr);
        if (hf != INVALID_HANDLE_VALUE) {
            for (size_t off = 0; off < first_chunk.size(); ) {
                DWORD part = (DWORD)((first_chunk.size() - off) > 0x7FFFFFFFu ? 0x7FFFFFFFu : (first_chunk.size() - off));
                DWORD wr = 0;
                if (!tt_file_write_host(hf, first_chunk.data() + off, part, &wr, nullptr) || wr == 0) break;
                off += wr;
            }
            cache_path.assign((const char16_t *)tfile.data());
            cache_hf = hf;
            refs.hold(cache_hf, [](void *x) {
                if (auto cfn = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(MSH_CACHED_API("kernel32", "CloseHandle")))
                    cfn(static_cast<HANDLE>(x));
            });
            if (eof_now) {
                refs.undo(cache_hf);
                cache_hf = INVALID_HANDLE_VALUE;
            }
        } else if (df) {
            df(tfile.data());
        }
    }

    void http_worker_main(bool sync_mode)
    {
        auto iopen   = reinterpret_cast<HANDLE (WINAPI *)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD)>(MSH_CACHED_API("wininet", "InternetOpenW"));
        auto iconn   = reinterpret_cast<HANDLE (WINAPI *)(HANDLE, const WCHAR *, WORD, const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD_PTR)>(MSH_CACHED_API("wininet", "InternetConnectW"));
        auto hopen   = reinterpret_cast<HANDLE (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD, DWORD_PTR)>(MSH_CACHED_API("wininet", "HttpOpenRequestW"));
        auto haddh   = reinterpret_cast<BOOL (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD)>(MSH_CACHED_API("wininet", "HttpAddRequestHeadersW"));
        auto hsend   = reinterpret_cast<BOOL (WINAPI *)(HANDLE, const WCHAR *, DWORD, void *, DWORD)>(MSH_CACHED_API("wininet", "HttpSendRequestW"));
        auto hqinfo  = reinterpret_cast<BOOL (WINAPI *)(HANDLE, DWORD, void *, DWORD *, DWORD *)>(MSH_CACHED_API("wininet", "HttpQueryInfoW"));
        auto iread   = reinterpret_cast<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *)>(MSH_CACHED_API("wininet", "InternetReadFile"));
        auto iclose  = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(MSH_CACHED_API("wininet", "InternetCloseHandle"));
        auto gle     = reinterpret_cast<DWORD (WINAPI *)(void)>(MSH_CACHED_API("kernel32", "GetLastError"));

        struct HttpWorkerState {
            std::u16string url, ua, addl_hdrs, host, path, cur_url, cur_verb;
            std::u16string loc, raw_hdrs, mime, cache_path;
            tt::TryBuf first_chunk;
        };
        tt::CallRefs refs;
        auto *ws = new (std::nothrow) HttpWorkerState();
        if (!ws) return;
        refs.hold(ws, [](void *x) { delete static_cast<HttpWorkerState *>(x); });
        std::u16string &url = ws->url;
        std::u16string &ua = ws->ua;
        std::u16string &addl_hdrs = ws->addl_hdrs;
        std::u16string &host = ws->host;
        std::u16string &path = ws->path;
        std::u16string &cur_url = ws->cur_url;
        std::u16string &cur_verb = ws->cur_verb;
        std::u16string &raw_hdrs = ws->raw_hdrs;
        std::u16string &mime = ws->mime;
        std::u16string &cache_path = ws->cache_path;
        tt::TryBuf &first_chunk = ws->first_chunk;
        DWORD bindf = 0, bopts = 0, verb_id = 0;
        bool has_post_stream = false;
        IInternetProtocolSink_m *sink = nullptr;
        {
            std::shared_ptr<IInternetProtocolSink_m> sink_sp;
            tt::ScopedLock lk2(mu_);
            url = last_url_;
            ua = http_ua_;
            addl_hdrs = http_addl_headers_;
            bindf = http_bindf_;
            bopts = http_bindinfo_opts_;
            verb_id = http_bind_verb_;
            sink_sp = http_sink_;
            has_post_stream = (post_stream_ != nullptr);
            lk2.unlock();
            sink = pin_sp(refs, sink_sp);
        }

        auto is_aborted = [&]() -> bool {
            tt::ScopedLock lk(mu_);
            return aborted_ || tt_process_only_exiter();
        };

        auto emit_error = [&](HRESULT hr, DWORD w32, const std::u16string &redir) {
            tt::ScopedLock lk3(mu_);
            http_error_ = true;
            http_err_hr_ = hr;
            http_err_win32_ = w32;
            http_redirect_url_ = redir;
            http_eof_ = true;
            bool use_switch = !sync_mode && (bindf & BINDF_FROMURLMON_m);
            bool ab = aborted_;
            bool rep = http_result_reported_;
            if (!ab && !rep && !use_switch) http_result_reported_ = true;
            pthread_cond_broadcast(&cv_);
            lk3.unlock();
            if (ab || !sink) return;
            if (use_switch) {
                PROTOCOLDATA_m pd{};
                pd.dwState = HSTATE_ERROR;
                { tt::AppCall ac; sink->Switch(&pd); }
            } else if (!rep) {
                tt::CallRefs er;
                WCHAR *gredir = redir.empty() ? nullptr : stage_guest_wstr_m(er, redir);
                { tt::AppCall ac; sink->ReportResult(hr, w32, gredir); }
            }
        };

        if (!iopen || !iconn || !hopen || !hsend || !hqinfo || !iread || !iclose) {
            emit_error(INET_E_CANNOT_CONNECT_m, 12029, u"");
            return;
        }

        bool is_https = false;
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
            tt::ScopedLock lk3(g_http_proto_mu);
            if (g_http_seen_hosts.find(hl) == g_http_seen_hosts.end()) {
                if (tt::try_hash_insert_probe(g_http_seen_hosts))
                    g_http_seen_hosts.insert(std::move(hl));
                first_host = true;
            }
            lk3.unlock();
        }
        if (sink && !is_aborted()) {
            tt::CallRefs pr;
            if (first_host) {
                WCHAR *ghost = stage_guest_wstr_m(pr, host);
                if (ghost) {
                    { tt::AppCall ac; sink->ReportProgress(BINDSTATUS_FINDINGRESOURCE_m, ghost); }
                    { tt::AppCall ac; sink->ReportProgress(BINDSTATUS_CONNECTING_m, ghost); }
                }
            }
            WCHAR *gempty = stage_guest_wstr_m(pr, std::u16string{});
            { tt::AppCall ac; sink->ReportProgress(BINDSTATUS_SENDINGREQUEST_m, gempty); }
        }

        /* If POST with TYMED_ISTREAM, drive Stream::Read via Switch/Continue and wait for async completion */
        if (has_post_stream && !is_aborted()) {
            if (!sync_mode && sink && (bindf & BINDF_FROMURLMON_m)) {
                PROTOCOLDATA_m pd{};
                pd.dwState = HSTATE_SEND_STREAM;
                { tt::AppCall ac; sink->Switch(&pd); }
                {
                    tt::ScopedLock lk(mu_);
                    while (!http_post_stream_done_ && !aborted_ && !tt_process_only_exiter())
                        tt_cond_wait_look(&cv_, &mu_);
                }
            } else {
                PROTOCOLDATA_m pd{};
                pd.dwState = HSTATE_SEND_STREAM;
                http_continue(&pd);
            }
        }
        if (is_aborted()) return;

        auto *body_to_send = new (std::nothrow) tt::TryBuf();
        if (!body_to_send) { emit_error(E_OUTOFMEMORY, 0, u""); return; }
        refs.hold(body_to_send, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
        bool body_oom = false;
        tt::ScopedLock lk3(mu_);
        if (post_body_.size() > 0 && !body_to_send->append(post_body_.data(), post_body_.size()))
            body_oom = true;
        lk3.unlock();
        if (body_oom) { refs.undo(body_to_send); body_to_send = nullptr; emit_error(E_OUTOFMEMORY, 0, u""); return; }

        cur_url = url;
        cur_verb = (verb_id == 1) ? u"POST" : (verb_id == 2 ? u"PUT" : u"GET");
        HttpHandles *active_hh = nullptr;
        auto drop_active_hh = [&]() {
            if (active_hh) { refs.undo(active_hh); active_hh = nullptr; }
        };

        for (int hops = 0; hops <= 10; hops++) {
            if (is_aborted()) { drop_active_hh(); return; }
            if (!parse_http_url(cur_url, &is_https, &host, &port, &path)) {
                drop_active_hh();
                emit_error(INET_E_INVALID_URL_m, 12005, u"");
                return;
            }
            if (ua.empty()) ua = u"Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0)";
            HANDLE hInet = iopen((const WCHAR *)ua.c_str(), 0, nullptr, nullptr, 0);
            if (!hInet) {
                drop_active_hh();
                emit_error(INET_E_CANNOT_CONNECT_m, gle ? gle() : 12029, u"");
                return;
            }
            HANDLE hConn = iconn(hInet, (const WCHAR *)host.c_str(), port, nullptr, nullptr, 3 /* HTTP */, 0, 0);
            if (!hConn) {
                DWORD e = gle ? gle() : 12029;
                iclose(hInet);
                drop_active_hh();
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
                drop_active_hh();
                emit_error(INET_E_CANNOT_CONNECT_m, e, u"");
                return;
            }
            if (hops == 0 && !addl_hdrs.empty() && haddh)
                haddh(hReq, (const WCHAR *)addl_hdrs.c_str(), (DWORD)addl_hdrs.size(), 0x20000000u | 0x80000000u);

            HttpHandles *hh = new (std::nothrow) HttpHandles(hInet, hConn, hReq);
            if (!hh) {
                iclose(hReq); iclose(hConn); iclose(hInet);
                drop_active_hh();
                emit_error(E_OUTOFMEMORY, 0, u"");
                return;
            }
            HttpHandles *prev = nullptr;
            bool ab = false;
            tt::ScopedLock lk4(mu_);
            if (aborted_) {
                ab = true;
            } else {
                prev = http_handles_;
                hh->grab(); /* object ref */
                http_handles_ = hh;
            }
            lk4.unlock();
            if (prev) { prev->close_now(); prev->drop(); }
            drop_active_hh();
            if (ab) { hh->close_now(); hh->drop(); return; }
            active_hh = hh;
            refs.hold(active_hh, [](void *x) { static_cast<HttpHandles *>(x)->drop(); });

            BOOL sent = hsend(hReq, nullptr, 0,
                              (hops == 0 && body_to_send && body_to_send->size() > 0) ? const_cast<char *>(body_to_send->data()) : nullptr,
                              (hops == 0 && body_to_send) ? (DWORD)body_to_send->size() : 0);
            if (hops == 0 && body_to_send) { refs.undo(body_to_send); body_to_send = nullptr; }
            if (!sent) {
                DWORD e = gle ? gle() : 12029;
                drop_active_hh();
                emit_error(INET_E_CANNOT_CONNECT_m, e, u"");
                return;
            }
            if (is_aborted()) { drop_active_hh(); return; }

            DWORD status = 200, ssz = sizeof(status), idx = 0;
            hqinfo(hReq, 19 /* STATUS_CODE */ | 0x20000000u /* NUMBER */, &status, &ssz, &idx);

            if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
                DWORD lsz = 0;
                idx = 0;
                hqinfo(hReq, 33 /* LOCATION */, nullptr, &lsz, &idx);
                auto loc_buf = lsz ? tt::try_make_unique<WCHAR[]>(lsz / sizeof(WCHAR) + 2) : nullptr;
                idx = 0;
                if (loc_buf && hqinfo(hReq, 33 /* LOCATION */, loc_buf.get(), &lsz, &idx) && loc_buf[0]) {
                    std::u16string &loc = ws->loc;
                    loc.assign((const char16_t *)loc_buf.get());
                    loc_buf.reset();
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
                        drop_active_hh();
                        emit_error(INET_E_REDIRECT_FAILED_m, 0, loc);
                        return;
                    }
                    if (sink && !is_aborted()) {
                        tt::CallRefs lr;
                        WCHAR *gloc = stage_guest_wstr_m(lr, loc);
                        { tt::AppCall ac; sink->ReportProgress(BINDSTATUS_REDIRECTING_m, gloc); }
                    }
                    cur_url = loc;
                    if (status == 301 || status == 302 || status == 303) {
                        cur_verb = u"GET";
                    }
                    continue;
                }
            }

            /* Final response headers */
            raw_hdrs.clear();
            mime.clear();
            DWORD clen = 0;
            bool has_ar = false;
            query_http_resp_meta(hReq, hqinfo, raw_hdrs, mime, clen, has_ar);

            /* Read first chunk (up to 2048 bytes async so large bodies stream; full body when sync) */
            first_chunk = tt::TryBuf{};
            bool eof_now = false;
            uint8_t io_tmp[1024];
            size_t chunk_cap = sync_mode ? SIZE_MAX : 2048u;
            while (first_chunk.size() < chunk_cap && !is_aborted()) {
                size_t rem = chunk_cap - first_chunk.size();
                DWORD want = (DWORD)(rem < sizeof(io_tmp) ? rem : sizeof(io_tmp));
                DWORD got = 0;
                if (!iread(hReq, io_tmp, want, &got)) { eof_now = true; break; }
                if (got == 0) { eof_now = true; break; }
                if (!first_chunk.append(io_tmp, got)) {
                    drop_active_hh();
                    emit_error(E_OUTOFMEMORY, 0, u"");
                    return;
                }
                if (clen > 0 && first_chunk.size() >= clen) { eof_now = true; break; }
            }
            if (sync_mode) eof_now = true;
            if (is_aborted()) { drop_active_hh(); return; }

            /* Create temp cache file when BINDF_NEEDFILE is requested; keep open to append streamed chunks */
            cache_path.clear();
            auto ch = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(MSH_CACHED_API("kernel32", "CloseHandle"));
            HANDLE cache_hf = INVALID_HANDLE_VALUE;
            auto close_cache_file = [&]() {
                if (cache_hf != INVALID_HANDLE_VALUE) {
                    refs.undo(cache_hf);
                    cache_hf = INVALID_HANDLE_VALUE;
                }
            };

            if (bindf & BINDF_NEEDFILE_m)
                open_http_cache_file(first_chunk, eof_now, refs, ch, cache_path, cache_hf);

            bool empty_now = (first_chunk.size() == 0) && eof_now;
            tt::ScopedLock lk5(mu_);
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
            lk5.unlock();

            /* Deliver header + first data notification */
            if (sink && !is_aborted()) {
                PROTOCOLDATA_m pd{};
                pd.dwState = HSTATE_HEADERS;
                if (!sync_mode && (bindf & BINDF_FROMURLMON_m)) { tt::AppCall ac; sink->Switch(&pd); }
                else http_continue(&pd);
            } else {
                tt::ScopedLock lk6(mu_);
                http_headers_delivered_ = true;
                lk6.unlock();
            }

            if (sync_mode) {
                if (sink && !is_aborted()) {
                    bool emit_res = false;
                    tt::ScopedLock lk6(mu_);
                    if (!http_result_reported_) { http_result_reported_ = true; emit_res = true; }
                    lk6.unlock();
                    if (emit_res) { tt::AppCall ac; sink->ReportResult(S_OK, 0, nullptr); }
                }
                close_cache_file();
                drop_active_hh();
                return;
            }

            /* Stream remaining chunks on demand when Read() hits E_PENDING */
            while (!eof_now && !is_aborted()) {
                bool ab_now = false;
                {
                    tt::ScopedLock lk(mu_);
                    while (!http_need_more_ && !aborted_ && !tt_process_only_exiter())
                        tt_cond_wait_look(&cv_, &mu_);
                    ab_now = aborted_ || tt_process_only_exiter();
                    http_need_more_ = false;
                }
                if (ab_now) break;

                tt::TryBuf more;
                while (more.size() < 16384 && !is_aborted()) {
                    DWORD want = (DWORD)std::min<size_t>(sizeof(io_tmp), 16384 - more.size());
                    DWORD got = 0;
                    if (!iread(hReq, io_tmp, want, &got)) { eof_now = true; break; }
                    if (got == 0) { eof_now = true; break; }
                    if (!more.append(io_tmp, got)) { eof_now = true; break; }
                }
                if (is_aborted()) break;
                if (cache_hf != INVALID_HANDLE_VALUE && more.size() > 0) {
                    DWORD wr = 0;
                    tt_file_write_host(cache_hf, more.data(), (DWORD)more.size(), &wr, nullptr);
                }
                tt::ScopedLock lk6(mu_);
                if (data_.append(more.data(), more.size())) {
                    /* appended */
                } else {
                    eof_now = true;
                }
                if (clen > 0 && data_.size() >= clen) eof_now = true;
                if (eof_now) http_eof_ = true;
                http_more_pending_ = false;
                pthread_cond_broadcast(&cv_);
                lk6.unlock();
                more = tt::TryBuf{};
                if (eof_now) close_cache_file();

                if (sink && !is_aborted()) {
                    PROTOCOLDATA_m pd{};
                    pd.dwState = HSTATE_MORE_DATA;
                    if (bindf & BINDF_FROMURLMON_m) { tt::AppCall ac; sink->Switch(&pd); }
                    else http_continue(&pd);
                }
            }

            close_cache_file();
            drop_active_hh();
            return;
        }
        drop_active_hh();
        emit_error(INET_E_REDIRECT_FAILED_m, 0, u"");
    }

    HRESULT http_continue(PROTOCOLDATA_m *pd)
    {
        if (!pd || !tt_mem_readable(pd, sizeof(PROTOCOLDATA_m))) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(this->inner_unknown());
        tt::CallRefs refs;
        PROTOCOLDATA_m local_pd{};
        memcpy(&local_pd, pd, sizeof(local_pd));
        DWORD state = local_pd.dwState;

        struct ContinueStrings {
            std::u16string raw_hdrs, mime, cache_path, redir;
        };
        auto *cs = new (std::nothrow) ContinueStrings();
        if (!cs) return E_OUTOFMEMORY;
        refs.hold(cs, [](void *x) { delete static_cast<ContinueStrings *>(x); });
        std::u16string &raw_hdrs = cs->raw_hdrs;
        std::u16string &mime = cs->mime;
        std::u16string &cache_path = cs->cache_path;
        std::u16string &redir = cs->redir;
        DWORD bindf = 0, status = 200, err_w32 = 0;
        ULONG prog = 0, maxp = 0;
        bool has_ar = false, is_empty = false, is_sync = false, ab = false;
        HRESULT saved_err_hr = S_OK;
        IInternetProtocolSink_m *sink = nullptr;
        IHttpNegotiate_m *neg = nullptr;
        IStream_m *pstm = nullptr;
        {
            std::shared_ptr<IInternetProtocolSink_m> sink_sp;
            std::shared_ptr<IHttpNegotiate_m> neg_sp;
            std::shared_ptr<IStream_m> pstm_sp;
            tt::ScopedLock lk2(mu_);
            ab = aborted_;
            sink_sp = http_sink_;
            neg_sp = http_neg_;
            pstm_sp = post_stream_;
            bindf = http_bindf_;
            status = http_status_;
            raw_hdrs = http_raw_headers_;
            mime = http_mime_;
            cache_path = http_cache_path_;
            has_ar = http_has_accept_ranges_;
            is_empty = http_is_empty_;
            is_sync = http_sync_;
            prog = (ULONG)data_.size();
            maxp = http_content_len_ ? http_content_len_ : prog;
            saved_err_hr = http_err_hr_;
            err_w32 = http_err_win32_;
            redir = http_redirect_url_;
            lk2.unlock();
            sink = pin_sp(refs, sink_sp);
            neg = pin_sp(refs, neg_sp);
            pstm = pin_sp(refs, pstm_sp);
        }
        if (ab) return S_OK;

        if (state == HSTATE_SEND_STREAM) {
            PostToken::drain_plain();
            PostToken::drain_refs();
            if (pstm) {
                tt::UnwindUndo rel_u(nullptr, [](void *x) {
                    if (x) static_cast<ProtocolObj *>(x)->inner_release();
                }, /*at_end=*/false);
                tt::UnwindUndo post_u(nullptr, [](void *x) {
                    auto *tok = static_cast<PostToken *>(x);
                    if (!tok) return;
                    ProtocolObj *self = tok->self;
                    {
                        tt::PlainLock lk(self->mu_);
                        self->http_post_stream_done_ = true;
                        pthread_cond_broadcast(&self->cv_);
                    }
                    bool with_ref = tt_unwind_ending != 0;
                    PostToken::retire(tok, with_ref);
                    if (!with_ref) tt_retire_drain_mark(&proto_drain_hook_);
                }, /*at_end=*/true);
                PostToken *ptok = nullptr;
                {
                    tt::ScopedLock lk3(mu_);
                    ptok = new (std::nothrow) PostToken{ this, false, nullptr };
                    if (!ptok) {
                        http_post_stream_done_ = true;
                        pthread_cond_broadcast(&cv_);
                        return E_OUTOFMEMORY;
                    }
                    inner_addref();
                    rel_u.held(this);
                    post_u.held(ptok);
                }

                auto *body = new (std::nothrow) tt::TryBuf();
                if (body) {
                    refs.hold(body, [](void *x) { delete static_cast<tt::TryBuf *>(x); });
                    char chunk[4096];
                    for (;;) {
                        size_t got = 0;
                        HRESULT rhr = tt_istream_read_exact(pstm, chunk, sizeof(chunk), &got, S_FALSE);
                        if (got && !body->append(chunk, got)) break;
                        if (err_hr(rhr) || rhr == S_FALSE || !got) break;
                    }
                }
                {
                    tt::NoStop ns;
                    {
                        tt::ScopedLock lk4(mu_);
                        if (body) post_body_ = std::move(*body);
                        http_post_stream_done_ = true;
                        pthread_cond_broadcast(&cv_);
                        post_u.end();
                        rel_u.end();
                    }
                    PostToken::retire(ptok, true);
                }
                PostToken::drain_refs();
                if (body) refs.undo(body);
            } else {
                tt::ScopedLock lk3(mu_);
                http_post_stream_done_ = true;
                pthread_cond_broadcast(&cv_);
                lk3.unlock();
            }
            if (sink) {
                WCHAR *gempty = stage_guest_wstr_m(refs, std::u16string{});
                { tt::AppCall ac; sink->ReportProgress(BINDSTATUS_SENDINGREQUEST_m, gempty); }
            }
            return S_OK;
        }
        if (!sink) return S_OK;

        if (state == HSTATE_HEADERS) {
            if (neg) {
                WCHAR *grh = stage_guest_wstr_m(refs, raw_hdrs);
                if (grh) { tt::AppCall ac; neg->OnResponse(status, grh, nullptr, nullptr); }
            }
            WCHAR *gmime = stage_guest_wstr_m(refs, mime);
            if (bindf & BINDF_FROMURLMON_m) {
                if (has_ar) { tt::AppCall ac; sink->ReportProgress(BINDSTATUS_ACCEPTRANGES_m, nullptr); }
                if (gmime) { tt::AppCall ac; sink->ReportProgress(BINDSTATUS_MIMETYPEAVAILABLE_m, gmime); }
                if ((bindf & BINDF_NEEDFILE_m) && !cache_path.empty()) {
                    WCHAR *gcache = stage_guest_wstr_m(refs, cache_path);
                    if (gcache) { tt::AppCall ac; sink->ReportProgress(BINDSTATUS_CACHEFILENAMEAVAILABLE_m, gcache); }
                }
            } else if (gmime) {
                { tt::AppCall ac; sink->ReportProgress(BINDSTATUS_RAWMIMETYPE_m, gmime); }
            }
            tt::ScopedLock lk3(mu_);
            http_headers_delivered_ = true;
            lk3.unlock();
            if (is_empty) {
                { tt::AppCall ac; sink->ReportData(BSCF_FIRSTDATANOTIFICATION_m | BSCF_LASTDATANOTIFICATION_m, 0, 0); }
            } else if (is_sync) {
                DWORD fl = BSCF_FIRSTDATANOTIFICATION_m | BSCF_LASTDATANOTIFICATION_m | BSCF_DATAFULLYAVAILABLE_m;
                { tt::AppCall ac; sink->ReportData(fl, prog, maxp); }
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
            tt::ScopedLock lk3(mu_);
            if (!http_result_reported_) { http_result_reported_ = true; emit = true; }
            lk3.unlock();
            if (emit) {
                WCHAR *gredir = redir.empty() ? nullptr : stage_guest_wstr_m(refs, redir);
                { tt::AppCall ac; sink->ReportResult(saved_err_hr, err_w32, gredir); }
            }
            return S_OK;
        }
        return S_OK;
    }

    HRESULT http_start(const std::u16string &url, IInternetProtocolSink_m *pOIProtSink,
                       IInternetBindInfo_m *pOIBindInfo, DWORD grfPI)
    {
        if (pOIProtSink && !probe_com_obj(pOIProtSink, 7)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(this->inner_unknown());
        tt::CallRefs refs;
        {
            std::u16string expected = std::u16string(proto_scheme_name(kind_)) + u":";
            if (!starts_with_ci(url, expected.c_str())) return INET_E_INVALID_URL_m;
        }

        struct HttpStartState {
            std::u16string host, path, ua, addl_hdrs;
        };
        auto *hs = new (std::nothrow) HttpStartState();
        if (!hs) return E_OUTOFMEMORY;
        refs.hold(hs, [](void *x) { delete static_cast<HttpStartState *>(x); });
        std::u16string &host = hs->host;
        std::u16string &path = hs->path;
        std::u16string &ua = hs->ua;
        std::u16string &addl_hdrs = hs->addl_hdrs;

        bool is_https = false;
        WORD port = 80;
        if (!parse_http_url(url, &is_https, &host, &port, &path)) return INET_E_INVALID_URL_m;

        http_stop_worker();

        /* Query bind info (extract verb, options, POST payload) */
        DWORD bindf = 0, bopts = 0, verb_id = 0;
        auto *post_body = new (std::nothrow) tt::TryBuf();
        if (!post_body) return E_OUTOFMEMORY;
        refs.hold(post_body, [](void *x) { delete static_cast<tt::TryBuf *>(x); });
        std::shared_ptr<IStream_m> *post_stm_h = nullptr;
        IStream_m *post_stm_p = nullptr;
        bool valid_bi = (pOIBindInfo && probe_com_obj(pOIBindInfo, 5));
        if (valid_bi) {
            alignas(8) BINDINFO_m bi{};
            bi.cbSize = sizeof(BINDINFO_m);
            HRESULT bihr = E_FAIL;
            { tt::AppCall ac; bihr = pOIBindInfo->GetBindInfo(&bindf, &bi); }
            if (bihr >= 0) {
                auto *bi_copy = new (std::nothrow) BINDINFO_m(bi);
                if (bi_copy) {
                    refs.hold(bi_copy, [](void *x) {
                        auto *b = static_cast<BINDINFO_m *>(x);
                        BINDINFO_m local = *b;
                        delete b;
                        if (auto rel = reinterpret_cast<void (WINAPI *)(void *)>(MSH_CACHED_API("urlmon", "ReleaseBindInfo")))
                            rel(&local);
                    });
                }
                bopts = bi.dwOptions;
                verb_id = bi.dwBindVerb;
                bool body_oom = false;
                if (verb_id == 1 /* BINDVERB_POST */) {
                    if (bi.stgmedData.tymed == 1 /* TYMED_HGLOBAL */ && bi.stgmedData.hGlobal) {
                        size_t gsz = 0;
                        if (tt_global_size(bi.stgmedData.hGlobal, &gsz)) {
                            size_t want = bi.cbstgmedData;
                            if (want > gsz) want = gsz;
                            void *ptr = tt_global_lock(bi.stgmedData.hGlobal);
                            if (ptr && want > 0 && tt_mem_readable(ptr, want)) {
                                if (!post_body->append(ptr, want)) body_oom = true;
                            }
                            if (ptr) tt_global_unlock(bi.stgmedData.hGlobal);
                        }
                    } else if (bi.stgmedData.tymed == 4 /* TYMED_ISTREAM */ && bi.stgmedData.pstm) {
                        auto *s = static_cast<IStream_m *>(bi.stgmedData.pstm);
                        if (probe_com_obj(s, 6)) {
                            auto sp_stm = make_com_ref(s, true);
                            if (sp_stm) {
                                post_stm_h = new (std::nothrow) std::shared_ptr<IStream_m>(std::move(sp_stm));
                                if (post_stm_h) {
                                    post_stm_p = post_stm_h->get();
                                    refs.hold(post_stm_h, drop_pinned_sp<IStream_m>);
                                }
                            }
                        }
                    }
                }
                if (bi_copy) refs.undo(bi_copy);
                else if (auto rel = reinterpret_cast<void (WINAPI *)(void *)>(MSH_CACHED_API("urlmon", "ReleaseBindInfo")))
                    rel(&bi);
                if (body_oom) return E_OUTOFMEMORY;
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
        {
            bool need_ua = false;
            tt::ScopedLock lk2(g_http_proto_mu);
            need_ua = !g_http_ua_fetched;
            ua = g_http_ua;
            lk2.unlock();
            if (need_ua && valid_bi) {
                WCHAR *ua_ptr = nullptr;
                ULONG fetched = 0;
                HRESULT uhr = E_FAIL;
                { tt::AppCall ac; uhr = pOIBindInfo->GetBindString(BINDSTRING_USER_AGENT_m, &ua_ptr, 1, &fetched); }
                if (uhr >= 0 && ua_ptr) {
                    read_wstr(ua_ptr, ua);
                    tt_CoTaskMemFree(ua_ptr);
                }
                tt::ScopedLock lk3(g_http_proto_mu);
                g_http_ua_fetched = true;
                g_http_ua = ua;
                lk3.unlock();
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
        std::shared_ptr<IHttpNegotiate_m> *neg_h = nullptr;
        if (pOIProtSink) {
            IServiceProvider_m *sp = nullptr;
            HRESULT qhr = E_NOINTERFACE;
            qhr = guest_qi_m(pOIProtSink, IID_IServiceProvider_m, (void **)&sp);
            if (sp) refs.hold(sp, com_rel_m);
            if (qhr == S_OK && sp && probe_com_obj(sp, 4)) {
                IHttpNegotiate_m *hn = nullptr;
                HRESULT n1 = E_NOINTERFACE;
                n1 = guest_qs_m(sp, IID_IHttpNegotiate_m, IID_IHttpNegotiate_m, (void **)&hn);
                if (n1 == S_OK && hn) {
                    if (probe_com_obj(hn, 5)) {
                        auto neg_sp = make_com_ref(hn, false);
                        if (neg_sp) {
                            neg_h = new (std::nothrow) std::shared_ptr<IHttpNegotiate_m>(std::move(neg_sp));
                            if (neg_h) {
                                refs.hold(neg_h, drop_pinned_sp<IHttpNegotiate_m>);
                                WCHAR *extra = nullptr;
                                WCHAR *gurl = stage_guest_wstr_m(refs, url);
                                WCHAR *gempty = stage_guest_wstr_m(refs, std::u16string{});
                                HRESULT bhr = E_FAIL;
                                if (gurl && gempty) { tt::AppCall ac; bhr = (*neg_h)->BeginningTransaction(gurl, gempty, 0, &extra); }
                                if (bhr >= 0 && extra) {
                                    read_wstr(extra, addl_hdrs);
                                    tt_CoTaskMemFree(extra);
                                }
                            }
                        }
                    } else {
                        tt::com_release_safe(hn);
                    }
                }
                IHttpNegotiate2_m *hn2 = nullptr;
                HRESULT n2 = E_NOINTERFACE;
                n2 = guest_qs_m(sp, IID_IHttpNegotiate2_m, IID_IHttpNegotiate2_m, (void **)&hn2);
                if (hn2) refs.hold(hn2, com_rel_m);
                if (n2 == S_OK && hn2 && probe_com_obj(hn2, 6)) {
                    BYTE sid[512] = {};
                    DWORD cbsid = sizeof(sid);
                    { tt::AppCall ac; hn2->GetRootSecurityId(sid, &cbsid, 0); }
                }
                if (hn2) refs.undo(hn2);
            }
            if (sp) refs.undo(sp);
        }

        if (verb_id == 1 /* BINDVERB_POST */) {
            if (valid_bi) {
                WCHAR *pc = nullptr;
                ULONG fetched = 0;
                HRESULT phr = E_FAIL;
                { tt::AppCall ac; phr = pOIBindInfo->GetBindString(BINDSTRING_POST_COOKIE_m, &pc, 1, &fetched); }
                if (phr >= 0 && pc) tt_CoTaskMemFree(pc);
            }
            if (post_stm_p) (void)tt_istream_seek(post_stm_p, 0, 0 /* STREAM_SEEK_SET */, nullptr);
        }

        bool sync_mode = !(bindf & BINDF_ASYNCHRONOUS_m) && !(grfPI & PI_FORCE_ASYNC_m);

        auto sink_ref = make_com_ref(pOIProtSink, true);
        std::shared_ptr<IInternetProtocolSink_m> old_sink;
        std::shared_ptr<IHttpNegotiate_m> old_neg;
        std::shared_ptr<IStream_m> old_stm;
        tt::ScopedLock lk2(mu_);
        data_ = tt::TryBuf{};
        pos_ = 0;
        aborted_ = false;
        worker_ready_ = false;
        worker_owns_ref_ = false;
        worker_fid_ = 0;
        worker_tid_ = 0;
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
        http_sync_ = sync_mode;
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
        http_neg_ = neg_h ? *neg_h : std::shared_ptr<IHttpNegotiate_m>{};
        post_stream_ = post_stm_h ? *post_stm_h : std::shared_ptr<IStream_m>{};
        post_body_ = std::move(*post_body);
        lk2.unlock();
        {
            tt::CallRefs drop_refs;
            pin_sp(drop_refs, old_sink);
            pin_sp(drop_refs, old_neg);
            pin_sp(drop_refs, old_stm);
        }

        if (sync_mode) {
            http_worker_main(true);
            HRESULT ret = S_OK;
            tt::ScopedLock lk3(mu_);
            if (http_error_) ret = http_err_hr_;
            lk3.unlock();
            return ret;
        }

        StartToken::drain_plain();
        StartToken::drain_refs();
        /* Hold a COM reference for the worker thread; worker waits on worker_ready_ until worker_thread_ is published.
         * Guard with at_end UnwindUndo so TerminateThread/SEH unwind cannot strand http_worker_entry or leak refs/handles. */
        tt::UnwindUndo start_ref_u(nullptr, [](void *x) {
            if (x) static_cast<ProtocolObj *>(x)->Release();
        }, /*at_end=*/false);
        tt::UnwindUndo start_undo(nullptr, [](void *x) {
            auto *tok = static_cast<StartToken *>(x);
            if (!tok) return;
            ProtocolObj *self = tok->self;
            {
                tt::PlainLock lk(self->mu_);
                self->aborted_ = true;
                self->worker_ready_ = true;
                pthread_cond_broadcast(&self->cv_);
            }
            bool with_ref = (tt_unwind_ending != 0) && tok->ref_held;
            StartToken::retire(tok, with_ref);
            if (!with_ref) tt_retire_drain_mark(&proto_drain_hook_);
        }, /*at_end=*/true);
        StartToken *tok = new (std::nothrow) StartToken{};
        if (!tok) {
            http_stop_worker();
            return E_OUTOFMEMORY;
        }
        tok->self = this;
        {
            tt::ScopedLock lk(mu_);
            worker_done_ = false;
            worker_gen_++;
            start_undo.held(tok);
        }
        if (outer()) {
            AddRef();
            tt::NoStop ns;
            tok->ref_held = true;
            tok->use_outer = true;
            start_ref_u.held(this);
        } else {
            tt::NoStop ns;
            inner_addref();
            tok->ref_held = true;
            start_ref_u.held(this);
        }
        DWORD err = 0;
        HANDLE hTh = tt_thread_create_native((void *)http_worker_entry, this, &err);
        if (hTh) {
            {
                tt::NoStop ns;
                tok->th = hTh;
                tok->th_obj = tt_handle_get(hTh, 0);
            }
            tt::ScopedLock lk(mu_);
            if (!worker_done_) {
                tt::NoStop ns;
                worker_owns_ref_ = true;
                tok->ref_held = false;
                start_ref_u.end();
            }
        } else {
            {
                tt::ScopedLock lk(mu_);
                aborted_ = true;
                worker_ready_ = true;
                worker_done_ = true;
                pthread_cond_broadcast(&cv_);
            }
            tt::NoStop ns;
            start_undo.end();
            start_ref_u.end();
            StartToken::retire(tok, true);
        }
        if (!hTh) {
            http_stop_worker();
            StartToken::drain_refs();
            return E_OUTOFMEMORY;
        }
        auto gtid = reinterpret_cast<DWORD (WINAPI *)(HANDLE)>(MSH_CACHED_API("kernel32", "GetThreadId"));
        pid_t wtid = gtid ? tt_linux_id(gtid(hTh)) : 0;
        bool stale = false;
        uint64_t self_fid = tt_fiber_id();
        {
            tt::ScopedLock lk3(mu_);
            worker_ready_ = true;
            if (!worker_fid_ && !worker_done_ && !worker_tid_ && wtid) worker_tid_ = wtid;
            pthread_cond_broadcast(&cv_);
            if (aborted_ || tok->ref_held) {
                stale = true;
                while (!worker_done_ && !tt_process_only_exiter()) {
                    if (worker_fid_ && worker_fid_ == self_fid) break;
                    if (!worker_fid_ && worker_tid_ && tt_thread_tid_stopped(worker_tid_, false)) break;
                    tt_cond_wait_look(&cv_, &mu_);
                }
            } else {
                worker_thread_ = hTh;
                worker_th_obj_ = tok->th_obj;
                tok->th = nullptr;
                tok->th_obj = nullptr;
                start_undo.end();
                StartToken::retire(tok, false);
                tt_retire_drain_mark(&proto_drain_hook_);
            }
        }
        if (stale) {
            bool drain_ref = false;
            {
                tt::NoStop ns;
                drain_ref = tok->ref_held;
                start_ref_u.end();
                start_undo.end();
                StartToken::retire(tok, drain_ref);
                if (!drain_ref) tt_retire_drain_mark(&proto_drain_hook_);
            }
            if (drain_ref) StartToken::drain_refs();
        }
        StartToken::drain_plain();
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
        pthread_cond_destroy(&cv_);
        pthread_mutex_destroy(&mu_);
        if (kind_ != ProtoKind::About) ::tt_urlmon_obj_release();
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ProtocolObj *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        HANDLE hTh = nullptr;
        DWORD wtid = 0;
        HttpHandles *old_h = nullptr;
        {
            tt::ScopedLock lk2(self->mu_);
            self->aborted_ = true;
            self->http_active_ = false;
            self->http_result_reported_ = false;
            self->data_ = tt::TryBuf{};
            self->post_body_ = tt::TryBuf{};
            self->pos_ = 0;
            hTh = self->worker_thread_; self->worker_thread_ = nullptr;
            wtid = self->worker_tid_; self->worker_tid_ = 0;
            old_h = self->http_handles_; self->http_handles_ = nullptr;
            pthread_cond_broadcast(&self->cv_);
        }
        if (old_h) { old_h->close_now(); old_h->drop(); }
        if (hTh) {
            auto gctid = reinterpret_cast<DWORD (WINAPI *)(void)>(MSH_CACHED_API("kernel32", "GetCurrentThreadId"));
            auto wfso  = reinterpret_cast<DWORD (WINAPI *)(HANDLE, DWORD)>(MSH_CACHED_API("kernel32", "WaitForSingleObject"));
            auto ch    = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(MSH_CACHED_API("kernel32", "CloseHandle"));
            if (!tt_process_only_exiter() && wfso && (!gctid || gctid() != wtid)) wfso(hTh, 0xFFFFFFFFu /* INFINITE */);
            if (ch) ch(hTh);
        }
        drain_sp(self->http_sink_);
        drain_sp(self->http_neg_);
        drain_sp(self->post_stream_);
        drain_sp(self->filter_sink_);
        self->http_cleanup_cache_file();
        retry.end();
        delete self;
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
            tt::ScopedLock lk2(mu_);
            std::u16string u = last_url_;
            lk2.unlock();
            HRESULT hr = tt_p2_web_moniker_proto_qi(this, u.empty() ? nullptr : reinterpret_cast<const WCHAR *>(u.c_str()),
                                                    200, nullptr, nullptr, giid, ppv);
            if (hr == S_OK) return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI Start(const WCHAR *szUrl, IInternetProtocolSink_m *pOIProtSink,
                         IInternetBindInfo_m *pOIBindInfo, DWORD grfPI, ULONG_PTR) override
    {
        if (!szUrl) return E_INVALIDARG;
        if (pOIProtSink && !tt_probe_com_slots(pOIProtSink, {4, 5, 6})) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(this->inner_unknown());
        struct StartStrings {
            std::u16string url, p, rest, cache_name, parse_name, expected;
        };
        tt::CallRefs start_refs;
        auto *ss = new (std::nothrow) StartStrings();
        if (!ss) return E_OUTOFMEMORY;
        start_refs.hold(ss, [](void *x) { delete static_cast<StartStrings *>(x); });
        std::u16string &url = ss->url;
        if (!read_wstr(szUrl, url)) return E_INVALIDARG;
        tt::ScopedLock lk2(mu_);
        last_url_ = url;
        terminated_ = false;
        lk2.unlock();

        if (kind_ == ProtoKind::DeCompFilter) {
            auto next = make_com_ref(pOIProtSink, true);
            std::shared_ptr<IInternetProtocolSink_m> old;
            tt::ScopedLock lk3(mu_);
            old = std::move(filter_sink_);
            filter_sink_ = std::move(next);
            lk3.unlock();
            return S_OK;
        }

        auto query_bind_info = [](IInternetBindInfo_m *bi_iface) -> DWORD {
            DWORD bindf = 0;
            if (!bi_iface || !tt_probe_com_slots(bi_iface, {3})) return 0;
            alignas(8) uint8_t bi[128] = {};
            ULONG cb = sizeof(BINDINFO_m);
            memcpy(bi, &cb, sizeof cb);
            HRESULT bhr = E_FAIL;
            { tt::AppCall ac; bhr = bi_iface->GetBindInfo(&bindf, bi); }
            if (bhr >= 0) {
                if (auto rel = reinterpret_cast<void (WINAPI *)(void *)>(MSH_CACHED_API("urlmon", "ReleaseBindInfo")))
                    rel(bi);
            }
            return bindf;
        };

        if (kind_ == ProtoKind::File) {
            if (url.empty() || !starts_with_ci(url, u"file:")) return E_INVALIDARG;
            DWORD bindf = query_bind_info(pOIBindInfo);
            if (pOIProtSink && !(bindf & 0x00100000u /* BINDF_FROMURLMON */)) {
                tt::AppCall ac;
                pOIProtSink->ReportProgress(30 /* BINDSTATUS_DIRECTBIND */, nullptr);
            }
            tt::ScopedLock lk3(mu_);
            bool already = file_started_;
            ULONG prev_sz = (ULONG)data_.size();
            lk3.unlock();
            if (already) {
                if (pOIProtSink) {
                    tt::AppCall ac;
                    pOIProtSink->ReportData(BSCF_FIRSTDATANOTIFICATION_m | BSCF_LASTDATANOTIFICATION_m, prev_sz, prev_sz);
                }
                return S_OK;
            }
            if (pOIProtSink) {
                tt::CallRefs sr;
                WCHAR *gempty = stage_guest_wstr_m(sr, std::u16string{});
                tt::AppCall ac;
                pOIProtSink->ReportProgress(11 /* BINDSTATUS_SENDINGREQUEST */, gempty);
            }
            auto ch = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(MSH_CACHED_API("kernel32", "CloseHandle"));
            auto gle = reinterpret_cast<DWORD (WINAPI *)(void)>(MSH_CACHED_API("kernel32", "GetLastError"));
            std::u16string &p = ss->p;
            HANDLE hf = tt_open_local_url_file(url, true, &p);
            if (hf == INVALID_HANDLE_VALUE || !ch) {
                DWORD err = gle ? gle() : ERROR_FILE_NOT_FOUND;
                if (!err) err = ERROR_FILE_NOT_FOUND;
                if (hf != INVALID_HANDLE_VALUE && ch) ch(hf);
                if (pOIProtSink) { tt::AppCall ac; pOIProtSink->ReportResult(INET_E_RESOURCE_NOT_FOUND_m, err, nullptr); }
                return INET_E_RESOURCE_NOT_FOUND_m;
            }
            tt::TryBuf body;
            constexpr size_t kFileChunk = 65536;
            auto chunk = tt::try_make_unique<uint8_t[]>(kFileChunk);
            bool ok = (chunk != nullptr), oom = !chunk;
            while (ok) {
                DWORD got = 0;
                if (!tt_file_read_host(hf, chunk.get(), (DWORD)kFileChunk, &got, nullptr)) { ok = false; break; }
                if (got == 0) break;
                if (!body.append(chunk.get(), got)) { ok = false; oom = true; break; }
            }
            ch(hf);
            chunk.reset();
            if (!ok) {
                body = tt::TryBuf{};
                HRESULT ehr = oom ? E_OUTOFMEMORY : INET_E_DOWNLOAD_FAILURE_m;
                if (pOIProtSink) { tt::AppCall ac; pOIProtSink->ReportResult(ehr, oom ? 0u : 30u /* ERROR_READ_FAULT */, nullptr); }
                return ehr;
            }
            ULONG sz = (ULONG)body.size();
            WCHAR *mime_alloc = nullptr;
            auto fmd = reinterpret_cast<HRESULT (WINAPI *)(void *, const WCHAR *, const void *, DWORD, const WCHAR *, DWORD, WCHAR **, DWORD)>(MSH_CACHED_API("urlmon", "FindMimeFromData"));
            if (fmd) {
                if (err_hr(fmd(nullptr, (const WCHAR *)p.c_str(), nullptr, 0, nullptr, 0, &mime_alloc, 0)) || !mime_alloc)
                    fmd(nullptr, (const WCHAR *)p.c_str(), body.size() == 0 ? nullptr : body.data(), sz < 256u ? sz : 256u, nullptr, 0, &mime_alloc, 0);
            }
            tt::UnwindUndo mime_u(mime_alloc, [](void *x) { if (x) tt_CoTaskMemFree(x); });
            static const WCHAR kHtmlMime[] = { 't','e','x','t','/','h','t','m','l', 0 };
            tt::ScopedLock lk4(mu_);
            data_ = std::move(body);
            pos_ = 0;
            aborted_ = false;
            file_started_ = true;
            lk4.unlock();
            if (pOIProtSink) {
                tt::CallRefs pr;
                WCHAR *gp = stage_guest_wstr_m(pr, p);
                std::u16string().swap(p);
                const WCHAR *gmime = (mime_alloc && *mime_alloc) ? mime_alloc : stage_guest_wstr_m(pr, kHtmlMime);
                if (gp) { tt::AppCall ac; pOIProtSink->ReportProgress(14 /* BINDSTATUS_CACHEFILENAMEAVAILABLE */, gp); }
                if (gmime) { tt::AppCall ac; pOIProtSink->ReportProgress((bindf & 0x00100000u) ? 22u /* BINDSTATUS_VERIFIEDMIMETYPEAVAILABLE */ : BINDSTATUS_MIMETYPEAVAILABLE_m, gmime); }
                { tt::AppCall ac; pOIProtSink->ReportData(BSCF_FIRSTDATANOTIFICATION_m | BSCF_LASTDATANOTIFICATION_m, sz, sz); }
                { tt::AppCall ac; pOIProtSink->ReportResult(S_OK, 0, nullptr); }
            }
            mime_u.end();
            if (mime_alloc) tt_CoTaskMemFree(mime_alloc);
            return S_OK;
        }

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
            tt::TryBuf tb;
            if (!tb.append(raw, sz)) return E_OUTOFMEMORY;
            std::u16string().swap(html);
            std::u16string().swap(body);
            tt::ScopedLock lk3(mu_);
            data_ = std::move(tb);
            pos_ = 0;
            aborted_ = false;
            file_started_ = true;
            lk3.unlock();
            if (pOIProtSink) {
                static const WCHAR kMime[] = { 't','e','x','t','/','h','t','m','l', 0 };
                tt::CallRefs pr;
                WCHAR *gmime = stage_guest_wstr_m(pr, kMime);
                DWORD fl = BSCF_FIRSTDATANOTIFICATION_m | BSCF_LASTDATANOTIFICATION_m | BSCF_DATAFULLYAVAILABLE_m;
                if (gmime) { tt::AppCall ac; pOIProtSink->ReportProgress(BINDSTATUS_MIMETYPEAVAILABLE_m, gmime); }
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
                std::vector<uint8_t>().swap(buf);
                if (pOIProtSink) { tt::AppCall ac; pOIProtSink->ReportResult(rhr, 0, nullptr); }
                return rhr;
            }
            ULONG sz = (ULONG)buf.size();
            tt::TryBuf tb;
            if (sz > 0 && !tb.append(buf.data(), sz)) return E_OUTOFMEMORY;
            std::vector<uint8_t>().swap(buf);
            tt::ScopedLock lk3(mu_);
            data_ = std::move(tb);
            pos_ = 0;
            aborted_ = false;
            file_started_ = true;
            lk3.unlock();
            if (pOIProtSink) {
                static const WCHAR kMime[] = { 't','e','x','t','/','h','t','m','l', 0 };
                tt::CallRefs pr;
                WCHAR *gmime = stage_guest_wstr_m(pr, kMime);
                DWORD fl = BSCF_FIRSTDATANOTIFICATION_m | BSCF_LASTDATANOTIFICATION_m | BSCF_DATAFULLYAVAILABLE_m;
                if (gmime) { tt::AppCall ac; pOIProtSink->ReportProgress(BINDSTATUS_MIMETYPEAVAILABLE_m, gmime); }
                { tt::AppCall ac; pOIProtSink->ReportData(fl, sz, sz); }
                { tt::AppCall ac; pOIProtSink->ReportResult(S_OK, 0, nullptr); }
            }
            return S_OK;
        }

        if (kind_ == ProtoKind::Mk) {
            query_bind_info(pOIBindInfo);
            if (!starts_with_ci(url, u"mk:")) return INET_E_INVALID_URL_m;
            if (pOIProtSink) {
                { tt::AppCall ac; pOIProtSink->ReportProgress(30 /* BINDSTATUS_DIRECTBIND */, nullptr); }
                { tt::AppCall ac; pOIProtSink->ReportProgress(11 /* BINDSTATUS_SENDINGREQUEST */, nullptr); }
            }
            std::u16string &rest = ss->rest;
            std::u16string &cache_name = ss->cache_name;
            std::u16string &parse_name = ss->parse_name;
            rest = url.substr(3);
            cache_name = rest;
            parse_name = rest;
            if (!rest.empty() && rest[0] == u'@') {
                size_t col = rest.find(u':', 1);
                if (col != std::u16string::npos) {
                    cache_name = rest.substr(col + 1);
                    parse_name = rest.substr(1);
                }
            }
            auto fmd = reinterpret_cast<HRESULT (WINAPI *)(void *, const WCHAR *, const void *, DWORD, const WCHAR *, DWORD, WCHAR **, DWORD)>(MSH_CACHED_API("urlmon", "FindMimeFromData"));
            if (fmd && pOIProtSink) {
                WCHAR *mime_alloc = nullptr;
                HRESULT mhr = fmd(nullptr, (const WCHAR *)cache_name.c_str(), nullptr, 0, nullptr, 0, &mime_alloc, 0);
                tt::UnwindUndo mime_u(mime_alloc, [](void *x) { if (x) tt_CoTaskMemFree(x); });
                if (!err_hr(mhr) && mime_alloc && *mime_alloc) {
                    tt::AppCall ac;
                    pOIProtSink->ReportProgress(BINDSTATUS_MIMETYPEAVAILABLE_m, mime_alloc);
                }
                mime_u.end();
                if (mime_alloc) tt_CoTaskMemFree(mime_alloc);
            }
            auto cbc = reinterpret_cast<HRESULT (WINAPI *)(DWORD, ttcom::IBindCtx **)>(MSH_CACHED_API("ole32", "CreateBindCtx"));
            auto mkp = reinterpret_cast<HRESULT (WINAPI *)(ttcom::IBindCtx *, const WCHAR *, ULONG *, ttcom::IMoniker **)>(MSH_CACHED_API("ole32", "MkParseDisplayName"));
            tt::CallRefs mk_refs;
            auto *body = new (std::nothrow) tt::TryBuf();
            if (!body) return E_OUTOFMEMORY;
            mk_refs.hold(body, [](void *x) { delete static_cast<tt::TryBuf *>(x); });
            bool ok = false, oom = false;
            if (cbc && mkp && !parse_name.empty()) {
                ttcom::IBindCtx *bctx = nullptr;
                if (!err_hr(cbc(0, &bctx)) && bctx && tt_probe_com_slots(bctx, {})) {
                    tt::UnwindUndo bctx_u(bctx, [](void *x) { tt::com_release_safe(static_cast<ttcom::IBindCtx *>(x)); });
                    ULONG eaten = 0;
                    ttcom::IMoniker *mon = nullptr;
                    if (!err_hr(mkp(bctx, (const WCHAR *)parse_name.c_str(), &eaten, &mon)) && mon) {
                        tt::UnwindUndo mon_u(mon, [](void *x) { tt::com_release_safe(static_cast<ttcom::IMoniker *>(x)); });
                        if (tt_probe_com_slots(mon, {9})) {
                            IStream_m *stm = nullptr;
                            HRESULT bhr = E_FAIL;
                            {
                                tt::StackGuid sg_stm(IID_IStream_m);
                                if (!sg_stm) { oom = true; }
                                else { tt::AppCall ac; bhr = mon->BindToStorage(bctx, nullptr, sg_stm, (void **)&stm); }
                            }
                            if (!err_hr(bhr) && stm) {
                                tt::UnwindUndo stm_u(stm, [](void *x) { tt::com_release_safe(static_cast<IStream_m *>(x)); });
                                if (tt_probe_com_slots(stm, {3})) {
                                    HRESULT rhr = tt_istream_read_all(stm, *body);
                                    if (rhr == E_OUTOFMEMORY) oom = true;
                                    else if (!err_hr(rhr)) ok = true;
                                }
                                stm_u.end();
                                tt::com_release_safe(stm);
                            }
                        }
                        mon_u.end();
                        tt::com_release_safe(mon);
                    }
                    bctx_u.end();
                    tt::com_release_safe(bctx);
                }
            }
            if (!ok) {
                HRESULT ehr = oom ? E_OUTOFMEMORY : INET_E_RESOURCE_NOT_FOUND_m;
                if (pOIProtSink) { tt::AppCall ac; pOIProtSink->ReportResult(ehr, oom ? 0u : 2u /* ERROR_FILE_NOT_FOUND */, nullptr); }
                return ehr;
            }
            ULONG sz = (ULONG)body->size();
            tt::ScopedLock lk3(mu_);
            data_ = std::move(*body);
            pos_ = 0;
            aborted_ = false;
            file_started_ = true;
            lk3.unlock();
            mk_refs.undo(body);
            if (pOIProtSink) {
                WCHAR *gcache = stage_guest_wstr_m(mk_refs, cache_name);
                if (gcache) { tt::AppCall ac; pOIProtSink->ReportProgress(14 /* BINDSTATUS_CACHEFILENAMEAVAILABLE */, gcache); }
                { tt::AppCall ac; pOIProtSink->ReportData(BSCF_FIRSTDATANOTIFICATION_m | BSCF_LASTDATANOTIFICATION_m, sz, sz); }
                { tt::AppCall ac; pOIProtSink->ReportResult(S_OK, 0, nullptr); }
            }
            return S_OK;
        }

        if (kind_ == ProtoKind::Js || kind_ == ProtoKind::Mailto || kind_ == ProtoKind::Sysimage ||
            kind_ == ProtoKind::Cdl) {
            tt::ScopedLock lk3(mu_);
            data_ = tt::TryBuf{};
            pos_ = 0;
            aborted_ = false;
            lk3.unlock();
            if (pOIProtSink) {
                DWORD fl = BSCF_FIRSTDATANOTIFICATION_m | BSCF_LASTDATANOTIFICATION_m | BSCF_DATAFULLYAVAILABLE_m;
                { tt::AppCall ac; pOIProtSink->ReportData(fl, 0, 0); }
                { tt::AppCall ac; pOIProtSink->ReportResult(S_OK, 0, nullptr); }
            }
            return S_OK;
        }

        if (kind_ == ProtoKind::Http || kind_ == ProtoKind::Https) {
            return http_start(url, pOIProtSink, pOIBindInfo, grfPI);
        }

        /* Remaining network protocols (ftp/gopher): query bind info, then connect via wininet so unreachable hosts fail instead of faking S_OK */
        std::u16string &expected = ss->expected;
        expected = std::u16string(proto_scheme_name(kind_)) + u":";
        if (!starts_with_ci(url, expected.c_str())) return INET_E_INVALID_URL_m;
        query_bind_info(pOIBindInfo);
        auto iopen = reinterpret_cast<HANDLE (WINAPI *)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD)>(MSH_CACHED_API("wininet", "InternetOpenW"));
        auto isetopt = reinterpret_cast<BOOL (WINAPI *)(HANDLE, DWORD, void *, DWORD)>(MSH_CACHED_API("wininet", "InternetSetOptionW"));
        auto iopenurl = reinterpret_cast<HANDLE (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD_PTR)>(MSH_CACHED_API("wininet", "InternetOpenUrlW"));
        auto iread = reinterpret_cast<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *)>(MSH_CACHED_API("wininet", "InternetReadFile"));
        auto iclose = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(MSH_CACHED_API("wininet", "InternetCloseHandle"));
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
        tt::TryBuf body;
        constexpr size_t kNetChunk = 65536;
        auto chunk = tt::try_make_unique<uint8_t[]>(kNetChunk);
        bool ok = (chunk != nullptr), oom = !chunk;
        while (ok) {
            DWORD got = 0;
            if (!iread(hUrl, chunk.get(), (DWORD)kNetChunk, &got)) { ok = false; break; }
            if (got == 0) break;
            if (!body.append(chunk.get(), got)) { ok = false; oom = true; break; }
        }
        iclose(hUrl);
        iclose(hInet);
        chunk.reset();
        if (!ok) return oom ? E_OUTOFMEMORY : INET_E_DOWNLOAD_FAILURE_m;
        ULONG sz = (ULONG)body.size();
        tt::ScopedLock lk3(mu_);
        data_ = std::move(body);
        pos_ = 0;
        aborted_ = false;
        lk3.unlock();
        if (pOIProtSink) {
            DWORD fl = BSCF_FIRSTDATANOTIFICATION_m | BSCF_LASTDATANOTIFICATION_m | BSCF_DATAFULLYAVAILABLE_m;
            { tt::AppCall ac; pOIProtSink->ReportData(fl, sz, sz); }
            { tt::AppCall ac; pOIProtSink->ReportResult(S_OK, 0, nullptr); }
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
        StartToken::drain_refs();
        if (kind_ == ProtoKind::Http || kind_ == ProtoKind::Https) {
            tt::CallRefs refs;
            IInternetProtocolSink_m *sp = nullptr;
            HttpHandles *hh = nullptr;
            bool emit = false;
            {
                std::shared_ptr<IInternetProtocolSink_m> sink;
                tt::ScopedLock lk2(mu_);
                if (!http_active_) {
                    aborted_ = true;
                    return S_OK;
                }
                if (http_result_reported_) {
                    return INET_E_RESULT_DISPATCHED_m;
                }
                aborted_ = true;
                http_eof_ = true;
                http_result_reported_ = true;
                emit = true;
                sink = http_sink_;
                if (http_handles_) { hh = http_handles_; hh->grab(); }
                pthread_cond_broadcast(&cv_);
                lk2.unlock();
                if (hh) { hh->close_now(); hh->drop(); }
                if (emit && sink) {
                    sp = pin_sp(refs, sink);
                    sink.reset();
                }
            }
            if (sp && tt_probe_com_slots(sp, {6})) { tt::AppCall ac; sp->ReportResult(hrReason, 0, nullptr); }
            return S_OK;
        }
        tt::ScopedLock lk2(mu_); aborted_ = true; lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI Terminate(DWORD) override
    {
        StartToken::drain_refs();
        if (kind_ == ProtoKind::Http || kind_ == ProtoKind::Https) {
            http_stop_worker();
            tt::ScopedLock lk2(mu_);
            terminated_ = true;
            lk2.unlock();
            return S_OK;
        }
        std::shared_ptr<IInternetProtocolSink_m> old;
        tt::ScopedLock lk2(mu_);
        terminated_ = true;
        old = std::move(filter_sink_);
        lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI Suspend() override { return E_NOTIMPL; }
    HRESULT WINAPI Resume() override  { return E_NOTIMPL; }

    HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override
    {
        if (kind_ == ProtoKind::Mk || kind_ == ProtoKind::Res) {
            tt::ScopedLock lk2(mu_);
            bool started = file_started_;
            lk2.unlock();
            if (!started) return E_FAIL;
        }
        if (pcbRead) {
            if (!tt_mem_writable(pcbRead, sizeof(ULONG))) return E_POINTER;
            *pcbRead = 0;
        }
        if (cb > 0 && (!pv || !tt_mem_writable(pv, cb))) return E_POINTER;

        if (kind_ == ProtoKind::Http || kind_ == ProtoKind::Https) {
            tt::CallRefs refs;
            IInternetProtocolSink_m *sp = nullptr;
            WCHAR *gredir = nullptr;
            ULONG total = 0;
            bool is_empty = false, has_err = false;
            HRESULT err_hr = S_OK;
            DWORD err_w32 = 0;
            {
                tt::TryBuf snap;
                std::shared_ptr<IInternetProtocolSink_m> sink;
                bool need_wait = false, emit_eof = false;
                std::u16string redir;

                tt::ScopedLock lk2(mu_);
                if (aborted_ || !http_active_) {
                    lk2.unlock();
                    return S_FALSE;
                }
                size_t avail = (pos_ < data_.size()) ? (data_.size() - pos_) : 0;
                if (cb == 0 && avail > 0) {
                    lk2.unlock();
                    return S_OK;
                }
                size_t n = (cb < avail) ? (size_t)cb : avail;
                if (n > 0) {
                    if (!snap.append(data_.data() + pos_, n)) {
                        lk2.unlock();
                        return E_OUTOFMEMORY;
                    }
                    pos_ += n;
                } else if (!http_eof_) {
                    need_wait = true;
                    if (http_headers_delivered_ && !http_more_pending_) {
                        http_more_pending_ = true;
                        http_need_more_ = true;
                        pthread_cond_broadcast(&cv_);
                    }
                } else if (!http_result_reported_ && !http_sync_) {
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
                lk2.unlock();

                if (n > 0) {
                    memcpy(pv, snap.data(), n);
                    if (pcbRead) *pcbRead = (ULONG)n;
                    return S_OK;
                }
                if (need_wait) return (HRESULT)0x8000000A; /* E_PENDING */
                if (emit_eof && sink) {
                    sp = pin_sp(refs, sink);
                    if (sp && has_err && !redir.empty())
                        gredir = stage_guest_wstr_m(refs, redir);
                }
            }
            if (sp) {
                if (!has_err) {
                    if (!is_empty && tt_probe_com_slots(sp, {5}))
                        { tt::AppCall ac; sp->ReportData(BSCF_LASTDATANOTIFICATION_m | BSCF_INTERMEDIATEDATANOTIFICATION_m, total, total); }
                    if (tt_probe_com_slots(sp, {6}))
                        { tt::AppCall ac; sp->ReportResult(S_OK, 0, nullptr); }
                } else {
                    if (tt_probe_com_slots(sp, {6}))
                        { tt::AppCall ac; sp->ReportResult(err_hr, err_w32, gredir); }
                }
            }
            return S_FALSE;
        }

        tt::TryBuf snap;
        tt::ScopedLock lk2(mu_);
        size_t avail = (pos_ < data_.size()) ? (data_.size() - pos_) : 0;
        size_t n = (cb < avail) ? (size_t)cb : avail;
        if (n > 0) {
            if (!snap.append(data_.data() + pos_, n)) {
                lk2.unlock();
                return E_OUTOFMEMORY;
            }
            pos_ += n;
        }
        bool eof = (pos_ >= data_.size());
        lk2.unlock();
        if (n > 0) memcpy(pv, snap.data(), n);
        if (pcbRead) *pcbRead = (ULONG)n;
        if (kind_ == ProtoKind::File) return (n > 0 && !(n < cb && eof)) ? S_OK : S_FALSE;
        return (n > 0) ? S_OK : S_FALSE;
    }

    HRESULT WINAPI Seek(LONGLONG dlibMove, DWORD dwOrigin, ULONGLONG *plibNewPosition) override
    {
        if (plibNewPosition && !tt_mem_writable(plibNewPosition, sizeof(ULONGLONG))) return E_POINTER;
        tt::ScopedLock lk2(mu_);
        int64_t base = 0;
        if (dwOrigin == 0) base = 0;
        else if (dwOrigin == 1) base = (int64_t)pos_;
        else if (dwOrigin == 2) base = (int64_t)data_.size();
        else { lk2.unlock(); return E_INVALIDARG; }
        int64_t next = 0;
        if (!tt::checked_add(base, (int64_t)dlibMove, &next) || next < 0) {
            lk2.unlock();
            return STG_E_INVALIDFUNCTION_m;
        }
        if ((uint64_t)next > data_.size()) next = (int64_t)data_.size();
        pos_ = (size_t)next;
        ULONGLONG out = (ULONGLONG)pos_;
        lk2.unlock();
        if (plibNewPosition) *plibNewPosition = out;
        return S_OK;
    }

    HRESULT WINAPI LockRequest(DWORD) override
    {
        tt::ScopedLock lk2(mu_); locked_ = true; lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI UnlockRequest() override
    {
        tt::ScopedLock lk2(mu_);
        if (kind_ == ProtoKind::File && terminated_ && locked_) pos_ = 0;
        locked_ = false;
        lk2.unlock();
        return S_OK;
    }

    HRESULT WINAPI StartEx(IUri_m *pUri, IInternetProtocolSink_m *pOIProtSink,
                           IInternetBindInfo_m *pOIBindInfo, DWORD grfPI, ULONG_PTR dwReserved) override
    {
        if (!pUri || !tt_probe_com_slots(pUri, {7, 18})) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(this->inner_unknown());
        BSTR raw = nullptr;
        HRESULT hr;
        { tt::AppCall ac; hr = pUri->GetRawUri(&raw); }
        if (err_hr(hr) || !raw) {
            if (raw) { tt_SysFreeString(raw); raw = nullptr; }
            { tt::AppCall ac; hr = pUri->GetAbsoluteUri(&raw); }
        }
        if (err_hr(hr) || !raw) {
            if (raw) tt_SysFreeString(raw);
            return INET_E_INVALID_URL_m;
        }
        tt::UnwindUndo raw_u(raw, [](void *x) { tt_SysFreeString(static_cast<BSTR>(x)); });
        hr = Start((const WCHAR *)raw, pOIProtSink, pOIBindInfo, grfPI, dwReserved);
        raw_u.end();
        tt_SysFreeString(raw);
        return hr;
    }
};

/* ================================================================== 6. HtmlLoadOptionsObj */

class HtmlLoadOptionsObj final : public IHtmlLoadOptions_m {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<DWORD, std::shared_ptr<tt::TryBuf>> opts_;

public:
    HtmlLoadOptionsObj() = default;
    ~HtmlLoadOptionsObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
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
        ULONG cap = 0;
        if (!pcbBuf || !tt_mem_writable(pcbBuf, sizeof(ULONG)) || !tt_peek_copy(&cap, pcbBuf, sizeof(cap)))
            return E_INVALIDARG;
        std::shared_ptr<tt::TryBuf> val;
        {
            tt::ScopedLock lk2(mu_);
            auto it = opts_.find(dwOption);
            if (it != opts_.end()) val = it->second;
        }
        ULONG sz = val ? (ULONG)val->size() : 0;
        if (sz == 0) {
            if (!tt_poke_copy(pcbBuf, &sz, sizeof(sz))) return E_INVALIDARG;
            return S_OK;
        }
        if (cap < sz) {
            if (!tt_poke_copy(pcbBuf, &sz, sizeof(sz))) return E_INVALIDARG;
            return E_FAIL; /* Matches Wine/Windows IOptionArray::QueryOption */
        }
        if (!pBuffer || !tt_mem_writable(pBuffer, sz)) return E_POINTER;
        if (!tt_poke_copy(pBuffer, val->data(), sz)) return E_POINTER;
        if (!tt_poke_copy(pcbBuf, &sz, sizeof(sz))) return E_INVALIDARG;
        return S_OK;
    }

    HRESULT WINAPI SetOption(DWORD dwOption, void *pBuffer, ULONG cbBuf) override
    {
        auto *tb = new (std::nothrow) tt::TryBuf();
        if (!tb) return E_OUTOFMEMORY;
        std::shared_ptr<tt::TryBuf> sp(tb);
        if (cbBuf > 0) {
            if (!pBuffer || !tt_mem_readable(pBuffer, cbBuf)) return E_INVALIDARG;
            if (!sp->resize(cbBuf)) return E_OUTOFMEMORY;
            if (!tt_peek_copy(sp->data(), pBuffer, cbBuf)) return E_INVALIDARG;
        }
        std::shared_ptr<tt::TryBuf> old;
        tt::ScopedLock lk2(mu_);
        auto oit = opts_.find(dwOption);
        if (oit != opts_.end()) {
            old = std::move(oit->second);
            oit->second = std::move(sp);
        } else {
            if (!tt::try_hash_insert_probe(opts_)) {
                lk2.unlock();
                return E_OUTOFMEMORY;
            }
            opts_.emplace(dwOption, std::move(sp));
        }
        lk2.unlock();
        return S_OK;
    }
};

/* ================================================================== 7. ImgCtxObj */

class ImgCtxObj final : public IImgCtx_m {
    struct ImgPixels {
        LONG refs = 1;
        SIZE_m sz = { 0, 0 };
        std::vector<uint8_t> px; /* 32-bpp top-down BGRA */
        void add_ref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
        void release() { if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) delete this; }
    };
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string url_;
    ULONG state_ = IMGLOAD_NOTLOADED_m;
    ULONG chg_mask_ = 0;
    ImgPixels *frame_ = nullptr;
    PFNIMGCTXCALLBACK_m cb_ = nullptr;
    void *cb_priv_ = nullptr;

    static bool decode_local_image(const std::u16string &url, SIZE_m *out_sz, std::vector<uint8_t> &out_px)
    {
        std::u16string path;
        if (!tt_file_url_to_win_path(url, &path) || path.empty()) path = url;
        IWICImagingFactory2_ *f = nullptr;
        IWICBitmapDecoder_ *dec = nullptr;
        IWICBitmapFrameDecode_ *frame = nullptr;
        IWICFormatConverter_ *conv = nullptr;
        bool ok = false;
        if (SUCCEEDED(wic_create_factory(&f)) && f) {
            if (SUCCEEDED(f->CreateDecoderFromFilename(reinterpret_cast<const WCHAR *>(path.c_str()), nullptr,
                                                       0x80000000u /* GENERIC_READ */, WICDecodeMetadataCacheOnLoad, &dec)) && dec &&
                SUCCEEDED(dec->GetFrame(0, &frame)) && frame) {
                UINT w = 0, h = 0;
                if (SUCCEEDED(frame->GetSize(&w, &h)) && w > 0 && h > 0 && w <= 0x7FFFFFFFu && h <= 0x7FFFFFFFu) {
                    size_t stride = 0, total = 0;
                    if (tt::checked_mul((size_t)w, 4u, &stride) && stride <= UINT32_MAX &&
                        tt::checked_mul(stride, (size_t)h, &total) && total <= UINT32_MAX &&
                        tt::try_vec_grow(out_px, total) &&
                        SUCCEEDED(f->CreateFormatConverter(&conv)) && conv &&
                        SUCCEEDED(conv->Initialize(frame, &GUID_WICPixelFormat32bppBGRA, 0, nullptr, 0.0, WICBitmapPaletteTypeCustom))) {
                        out_px.resize(total);
                        if (SUCCEEDED(conv->CopyPixels(nullptr, (UINT)stride, (UINT)total, out_px.data()))) {
                            out_sz->cx = (LONG)w;
                            out_sz->cy = (LONG)h;
                            ok = true;
                        } else {
                            out_px.clear();
                        }
                    }
                }
            }
        }
        if (conv) conv->Release();
        if (frame) frame->Release();
        if (dec) dec->Release();
        if (f) f->Release();
        return ok;
    }

public:
    ImgCtxObj() = default;
    ~ImgCtxObj()
    {
        if (frame_) frame_->release();
        pthread_mutex_destroy(&mu_);
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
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
        SIZE_m decoded_sz = { 0, 0 };
        std::vector<uint8_t> decoded_px;
        bool has_img = decode_local_image(u, &decoded_sz, decoded_px);
        ImgPixels *nf = nullptr;
        if (has_img) {
            nf = new (std::nothrow) ImgPixels();
            if (nf) {
                nf->sz = decoded_sz;
                nf->px.swap(decoded_px);
            } else {
                has_img = false;
            }
        }
        ImgPixels *old_f = nullptr;
        PFNIMGCTXCALLBACK_m cb = nullptr;
        void *priv = nullptr;
        bool fire = false;
        tt::ScopedLock lk2(mu_);
        url_ = std::move(u);
        state_ = IMGLOAD_COMPLETE_m | IMGBITS_TOTAL_m | IMGCHG_COMPLETE_m | (has_img ? (IMGCHG_SIZE_m | IMGCHG_VIEW_m) : 0u);
        old_f = frame_;
        frame_ = nf;
        if (cb_ && (chg_mask_ & IMGCHG_COMPLETE_m)) {
            cb = cb_;
            priv = cb_priv_;
            fire = true;
        }
        lk2.unlock();
        if (old_f) old_f->release();
        if (fire && cb && tt_code_callable((const void *)cb)) {
            tt::CallRefs refs;
            AddRef();
            refs.hold(static_cast<IImgCtx_m *>(this));
            tt::AppCall app;
            cb(static_cast<IImgCtx_m *>(this), priv);
        }
        return S_OK;
    }
    HRESULT WINAPI SelectChanges(ULONG ulChgOn, ULONG ulChgOff, BOOL fSignal) override
    {
        PFNIMGCTXCALLBACK_m cb = nullptr;
        void *priv = nullptr;
        bool fire = false;
        tt::ScopedLock lk2(mu_);
        chg_mask_ = (chg_mask_ | (ulChgOn & IMGCHG_MASK_m)) & ~(ulChgOff & IMGCHG_MASK_m);
        if (fSignal && cb_ && (state_ & chg_mask_ & IMGCHG_MASK_m)) {
            cb = cb_;
            priv = cb_priv_;
            fire = true;
        }
        lk2.unlock();
        if (fire && cb && tt_code_callable((const void *)cb)) {
            tt::CallRefs refs;
            AddRef();
            refs.hold(static_cast<IImgCtx_m *>(this));
            tt::AppCall app;
            cb(static_cast<IImgCtx_m *>(this), priv);
        }
        return S_OK;
    }
    HRESULT WINAPI SetCallback(PFNIMGCTXCALLBACK_m pfn, void *pvPrivateData) override
    {
        if (pfn && !tt_code_callable((const void *)pfn)) return E_INVALIDARG;
        tt::ScopedLock lk2(mu_);
        cb_ = pfn;
        cb_priv_ = pvPrivateData;
        lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI Disconnect() override
    {
        tt::ScopedLock lk2(mu_);
        cb_ = nullptr;
        cb_priv_ = nullptr;
        chg_mask_ = 0;
        lk2.unlock();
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
        tt::ScopedLock lk2(mu_);
        ULONG st = state_;
        SIZE_m sz = frame_ ? frame_->sz : SIZE_m{ 0, 0 };
        if (fClearChanges) state_ &= ~IMGCHG_MASK_m;
        lk2.unlock();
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
    HRESULT blit_frame(HDC hdc, ImgPixels *f, INT dstX, INT dstY, INT dstXE, INT dstYE,
                       INT srcX, INT srcY, INT srcXE, INT srcYE, DWORD dwROP)
    {
        if (!f || f->px.empty() || f->sz.cx <= 0 || f->sz.cy <= 0 || dstXE == 0 || dstYE == 0) return S_OK;
        if (srcXE <= 0) srcXE = f->sz.cx;
        if (srcYE <= 0) srcYE = f->sz.cy;
        struct BmiHdr32 {
            DWORD biSize;
            LONG  biWidth;
            LONG  biHeight;
            WORD  biPlanes;
            WORD  biBitCount;
            DWORD biCompression;
            DWORD biSizeImage;
            LONG  biXPelsPerMeter;
            LONG  biYPelsPerMeter;
            DWORD biClrUsed;
            DWORD biClrImportant;
        };
        BmiHdr32 bmi{};
        bmi.biSize = sizeof(bmi);
        bmi.biWidth = f->sz.cx;
        bmi.biHeight = -f->sz.cy; /* top-down 32bpp BGRA */
        bmi.biPlanes = 1;
        bmi.biBitCount = 32;
        bmi.biCompression = 0; /* BI_RGB */
        bmi.biSizeImage = (DWORD)f->px.size();
        using fn_sdib = int (WINAPI *)(HDC, int, int, int, int, int, int, int, int, const void *, const void *, UINT, DWORD);
        if (auto pStretch = (fn_sdib)MSH_CACHED_API("gdi32", "StretchDIBits")) {
            pStretch(hdc, dstX, dstY, dstXE, dstYE, srcX, srcY, srcXE, srcYE,
                     f->px.data(), &bmi, 0 /* DIB_RGB_COLORS */, dwROP ? dwROP : 0x00CC0020u /* SRCCOPY */);
        }
        return S_OK;
    }
    HRESULT WINAPI Draw(HDC hdc, RECT_m *prcBounds) override
    {
        if (!hdc || !prcBounds || !tt_mem_readable(prcBounds, sizeof(RECT_m))) return E_INVALIDARG;
        RECT_m rc{};
        memcpy(&rc, prcBounds, sizeof(rc));
        int64_t dw = (int64_t)rc.right - (int64_t)rc.left;
        int64_t dh = (int64_t)rc.bottom - (int64_t)rc.top;
        if (dw < INT32_MIN || dw > INT32_MAX || dh < INT32_MIN || dh > INT32_MAX) return E_INVALIDARG;
        ImgPixels *f = nullptr;
        tt::ScopedLock lk2(mu_);
        f = frame_;
        if (f) f->add_ref();
        lk2.unlock();
        if (!f) return S_OK;
        HRESULT hr = blit_frame(hdc, f, rc.left, rc.top, (INT)dw, (INT)dh, 0, 0, f->sz.cx, f->sz.cy, 0x00CC0020u /* SRCCOPY */);
        f->release();
        return hr;
    }
    HRESULT WINAPI Tile(HDC, POINT_m *, RECT_m *prcClip, SIZE_m *) override
    {
        if (!prcClip || !tt_mem_readable(prcClip, sizeof(RECT_m))) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI StretchBlt(HDC hdc, INT dstX, INT dstY, INT dstXE, INT dstYE,
                              INT srcX, INT srcY, INT srcXE, INT srcYE, DWORD dwROP) override
    {
        if (!hdc) return E_INVALIDARG;
        ImgPixels *f = nullptr;
        tt::ScopedLock lk2(mu_);
        f = frame_;
        if (f) f->add_ref();
        lk2.unlock();
        if (!f) return S_OK;
        HRESULT hr = blit_frame(hdc, f, dstX, dstY, dstXE, dstYE, srcX, srcY, srcXE, srcYE, dwROP);
        f->release();
        return hr;
    }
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
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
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
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<PropertyPageObj *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        drain_sp(self->page_site_);
        while (!self->objects_.empty()) {
            std::shared_ptr<tt::IUnknown> o;
            o.swap(self->objects_.back());
            self->objects_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            o.reset();
        }
        retry.end();
        delete self;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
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
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    HRESULT WINAPI SetPageSite(tt::IUnknown *pPageSite) override
    {
        if (pPageSite && !probe_com_obj(pPageSite)) return E_INVALIDARG;
        tt::SelfPin<PropertyPageObj> pin(this);
        auto next = make_com_ref(pPageSite, true);
        std::shared_ptr<tt::IUnknown> old;
        tt::ScopedLock lk2(mu_);
        old = std::move(page_site_);
        page_site_ = std::move(next);
        lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI Activate(HWND, const RECT_m *pRect, BOOL) override
    {
        if (!pRect || !tt_mem_readable(pRect, sizeof(RECT_m))) return E_POINTER;
        tt::ScopedLock lk2(mu_); active_ = true; lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI Deactivate() override
    {
        tt::ScopedLock lk2(mu_); active_ = false; lk2.unlock();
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
        size_t bytes = 0;
        if (cObjects > 0 &&
            (!ppUnk || !tt::checked_mul((size_t)cObjects, sizeof(tt::IUnknown *), &bytes) ||
             !tt_mem_readable(ppUnk, bytes)))
            return E_POINTER;
        tt::SelfPin<PropertyPageObj> pin(this);
        tt::BoxVec<std::shared_ptr<tt::IUnknown>> next_box;
        if (!next_box.v) return E_OUTOFMEMORY;
        auto *next = next_box.v;
        if (cObjects > 0) {
            if (!tt::try_vec_grow(*next, cObjects)) return E_OUTOFMEMORY;
            for (ULONG i = 0; i < cObjects; i++) {
                void *raw_u = nullptr;
                if (!p2m_peek_ptr(&ppUnk[i], &raw_u)) return E_POINTER;
                auto *u = static_cast<tt::IUnknown *>(raw_u);
                if (u && !probe_com_obj(u)) return E_INVALIDARG;
                auto ref = make_com_ref(u, true);
                if (u && !ref) return E_OUTOFMEMORY;
                next->push_back(std::move(ref));
            }
        }
        tt::ScopedLock lk2(mu_);
        objects_.swap(*next);
        lk2.unlock();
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
        tt::ScopedLock lk2(mu_); bool d = dirty_; lk2.unlock();
        return d ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Apply() override
    {
        tt::ScopedLock lk2(mu_); dirty_ = false; lk2.unlock();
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
            tt::SelfPin<DwnBindInfoObj> pin(o_);
            auto next = make_com_ref(s, true);
            std::shared_ptr<tt::IUnknown> old;
            tt::ScopedLock lk2(o_->mu_); old = std::move(o_->site_); o_->site_ = std::move(next); lk2.unlock();
            return S_OK;
        }
        HRESULT WINAPI GetSite(const GUID &riid, void **ppv) override
        {
            HRESULT err = E_NOINTERFACE;
            GUID giid{};
            if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
            tt::CallRefs refs;
            tt::ScopedLock lk2(o_->mu_); auto keep = o_->site_; lk2.unlock();
            if (!keep) return E_FAIL;
            auto *kp = pin_sp(refs, keep);
            if (!kp) return E_OUTOFMEMORY;
            void *res = nullptr;
            HRESULT hr = guest_qi_m(kp, giid, &res);
            if (!p2m_poke(ppv, res)) {
                if (ok_hr(hr) && res) com_rel_m(res);
                return E_POINTER;
            }
            return hr;
        }
    };
    PersistSub persist_;
    SiteSub    site_sub_;

public:
    DwnBindInfoObj() : persist_(this), site_sub_(this) {}
    ~DwnBindInfoObj() { pthread_mutex_destroy(&mu_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DwnBindInfoObj *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        drain_sp(self->site_);
        retry.end();
        delete self;
    }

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
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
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
            if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_INVALIDARG;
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
            tt::SelfPin<GenericWebObj> pin(o_);
            auto next = make_com_ref(s, true);
            std::shared_ptr<tt::IUnknown> old;
            tt::ScopedLock lk2(o_->mu_); old = std::move(o_->site_); o_->site_ = std::move(next); lk2.unlock();
            return S_OK;
        }
        HRESULT WINAPI GetSite(const GUID &riid, void **ppv) override
        {
            HRESULT err = E_NOINTERFACE;
            GUID giid{};
            if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
            tt::CallRefs refs;
            tt::ScopedLock lk2(o_->mu_); auto keep = o_->site_; lk2.unlock();
            if (!keep) return E_FAIL;
            auto *kp = pin_sp(refs, keep);
            if (!kp) return E_OUTOFMEMORY;
            void *res = nullptr;
            HRESULT hr = guest_qi_m(kp, giid, &res);
            if (!p2m_poke(ppv, res)) {
                if (ok_hr(hr) && res) com_rel_m(res);
                return E_POINTER;
            }
            return hr;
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
    ~GenericWebObj() { pthread_mutex_destroy(&mu_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<GenericWebObj *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        drain_sp(self->site_);
        retry.end();
        delete self;
    }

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
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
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

class HtmlDocClassFactory final : public tt::Com<HtmlDocClassFactory, IClassFactory_m> {
    GUID clsid_;
public:
    explicit HtmlDocClassFactory(const GUID &clsid) : clsid_(clsid) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IClassFactory) {
            AddRef(); *ppv = static_cast<IClassFactory_m *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        GUID giid{}; memcpy(&giid, piid, sizeof(GUID));
        if (outer) {
            if (!tt_probe_com_slots(outer, {})) return E_INVALIDARG;
            if (!(giid == IID_IUnknown)) return E_INVALIDARG;
        }
        auto *obj = new (std::nothrow) HtmlDocumentObj(clsid_);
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

template <const GUID *Clsid>
static HRESULT create_html_doc_cf(const GUID &iid, void **out)
{
    auto *cf = new (std::nothrow) HtmlDocClassFactory(*Clsid);
    if (!cf) { if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr; return E_OUTOFMEMORY; }
    HRESULT hr = cf->QueryInterface(iid, out);
    cf->Release();
    return hr;
}

class ProtoClassFactory final : public tt::Com<ProtoClassFactory, IClassFactory_m> {
    ProtoKind kind_;
    struct CfInfoSub final : public IInternetProtocolInfo_m {
        ProtoClassFactory *o_;
        explicit CfInfoSub(ProtoClassFactory *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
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
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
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
namespace tt_mshtml {
void tt_mshtml_doc_set_readystate(tt::IUnknown *doc, const std::u16string &rs, bool fire_event)
{
    if (!doc) return;
    static constexpr GUID IID_TitaniaDocHost_priv = { 0x7A4B92E9, 0x51C3, 0x4E1F, { 0xA8,0x3D, 0x19,0x77,0xE4,0x0B,0x55,0x2C } };
    void *raw = nullptr;
    if (tt_p2_mshtml::guest_qi_m(doc, IID_TitaniaDocHost_priv, &raw) >= 0 && raw) {
        auto *h = static_cast<IMshtmlDocumentHost *>(raw);
        h->host_set_ready_state(rs);
        if (fire_event) h->host_fire_doc_readystatechange();
        h->host_release_inner();
    }
}

void tt_mshtml_doc_set_frame_hook(tt::IUnknown *doc, const std::shared_ptr<FrameNavHook> &hook)
{
    if (!doc) return;
    static constexpr GUID IID_TitaniaDocHost_priv = { 0x7A4B92E9, 0x51C3, 0x4E1F, { 0xA8,0x3D, 0x19,0x77,0xE4,0x0B,0x55,0x2C } };
    void *raw = nullptr;
    if (tt_p2_mshtml::guest_qi_m(doc, IID_TitaniaDocHost_priv, &raw) >= 0 && raw) {
        auto *h = static_cast<IMshtmlDocumentHost *>(raw);
        h->host_set_frame_nav_hook(hook);
        h->host_release_inner();
    }
}
} /* namespace tt_mshtml */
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
    tt_com_register_class_object(&tt_p2_mshtml::CLSID_HTMLDocument,  tt_p2_mshtml::create_html_doc_cf<&tt_p2_mshtml::CLSID_HTMLDocument>);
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

/* document.write's SAFEARRAY as text, for the WebBrowser control's document (src/ieframe_webbrowser.cpp) */
HRESULT tt_mshtml_write_text(void *sa, std::u16string &out)
{
    return tt_p2_mshtml::append_safearray_text(static_cast<SAFEARRAY *>(sa), out);
}
