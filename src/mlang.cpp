/*
 * mlang.dll: Windows Multi-Language Support (IMultiLanguage/2/3, IMLangFontLink/2,
 * IMLangCodePages, IMLangConvertCharset, IMLangLineBreakConsole, IMLangString,
 * RFC1766<->LCID, and ConvertINet* including Shift-JIS/ISO-2022-JP/EUC-JP/auto-detect).
 */
#include "titania.h"
#include "com.h"
#include "istream.h"
#include "util/ascii.h"
#include "util/charset.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/oleaut_decl.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <new>
#include <pthread.h>
#include <string>
#include <vector>

extern HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);

/* Named namespace for all COM interfaces that may be called on guest objects (GCC IPA). */
namespace tt_mlang {

using BSTR_ = WCHAR *;
using HFONT = HANDLE;
using HGDIOBJ = HANDLE;
template <class T> static inline bool probe_out(T **p) { return tt_probe_out_ptr((void **)p); }

TT_GUID(CLSID_CMultiLanguage,       0x275C23E2, 0x3747, 0x11D0, 0x9F, 0xEA, 0x00, 0xAA, 0x00, 0x3F, 0x86, 0x46);
TT_GUID(CLSID_CMLangConvertCharset, 0xD66D6F99, 0xCDAA, 0x11D0, 0xB8, 0x22, 0x00, 0xC0, 0x4F, 0xC9, 0xB3, 0x1F);
TT_GUID(CLSID_CMLangString,         0xC04D65CF, 0xB70D, 0x11D0, 0xB1, 0x88, 0x00, 0xAA, 0x00, 0x38, 0xC9, 0x69);

TT_GUID(IID_IMultiLanguage,         0x275C23E1, 0x3747, 0x11D0, 0x9F, 0xEA, 0x00, 0xAA, 0x00, 0x3F, 0x86, 0x46);
TT_GUID(IID_IMultiLanguage2,        0xDCCFC164, 0x2B38, 0x11D2, 0xB7, 0xEC, 0x00, 0xC0, 0x4F, 0x8F, 0x5D, 0x9A);
TT_GUID(IID_IMultiLanguage3,        0x4E5868AB, 0xB157, 0x4623, 0x9A, 0xCC, 0x6A, 0x1D, 0x9C, 0xAE, 0xBE, 0x04);
TT_GUID(IID_IMLangCodePages,        0x359F3443, 0xBD4A, 0x11D0, 0xB1, 0x88, 0x00, 0xAA, 0x00, 0x38, 0xC9, 0x69);
TT_GUID(IID_IMLangFontLink,         0x359F3441, 0xBD4A, 0x11D0, 0xB1, 0x88, 0x00, 0xAA, 0x00, 0x38, 0xC9, 0x69);
TT_GUID(IID_IMLangFontLink2,        0xDCCFC162, 0x2B38, 0x11D2, 0xB7, 0xEC, 0x00, 0xC0, 0x4F, 0x8F, 0x5D, 0x9A);
TT_GUID(IID_IMLangConvertCharset,   0xD66D6F98, 0xCDAA, 0x11D0, 0xB8, 0x22, 0x00, 0xC0, 0x4F, 0xC9, 0xB3, 0x1F);
TT_GUID(IID_IMLangLineBreakConsole, 0xF5BE2EE1, 0xBFD7, 0x11D0, 0xB1, 0x88, 0x00, 0xAA, 0x00, 0x38, 0xC9, 0x69);
TT_GUID(IID_IMLangString,           0xC04D65CE, 0xB70D, 0x11D0, 0xB1, 0x88, 0x00, 0xAA, 0x00, 0x38, 0xC9, 0x69);
TT_GUID(IID_IMLangStringWStr,       0xC04D65D0, 0xB70D, 0x11D0, 0xB1, 0x88, 0x00, 0xAA, 0x00, 0x38, 0xC9, 0x69);
TT_GUID(IID_IEnumCodePage,          0x275C23E3, 0x3747, 0x11D0, 0x9F, 0xEA, 0x00, 0xAA, 0x00, 0x3F, 0x86, 0x46);
TT_GUID(IID_IEnumRfc1766,           0x3DC39D1D, 0xC030, 0x11D0, 0xB8, 0x1B, 0x00, 0xC0, 0x4F, 0xC9, 0xB3, 0x1F);
TT_GUID(IID_IEnumScript,            0xAE5F1430, 0x388B, 0x11D2, 0x83, 0x80, 0x00, 0xC0, 0x4F, 0x8F, 0x5D, 0xA1);

static constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_ = (HRESULT)0x80040111;
static constexpr UINT CP_UNICODE_ = 1200;

enum : DWORD {
    MIMECONTF_MAILNEWS_         = 0x00000001u,
    MIMECONTF_BROWSER_          = 0x00000002u,
    MIMECONTF_MINIMAL_          = 0x00000004u,
    MIMECONTF_IMPORT_           = 0x00000008u,
    MIMECONTF_SAVABLE_MAILNEWS_ = 0x00000100u,
    MIMECONTF_SAVABLE_BROWSER_  = 0x00000200u,
    MIMECONTF_EXPORT_           = 0x00000400u,
    MIMECONTF_PRIVCONVERTER_    = 0x00010000u,
    MIMECONTF_VALID_            = 0x00020000u,
    MIMECONTF_VALID_NLS_        = 0x00040000u,
    MIMECONTF_MIME_IE4_         = 0x10000000u,
    MIMECONTF_MIME_LATEST_      = 0x20000000u,
    MIMECONTF_MIME_REGISTRY_    = 0x40000000u,
};

enum : DWORD {
    SCRIPTCONTF_FIXED_FONT_        = 0x00000001u,
    SCRIPTCONTF_PROPORTIONAL_FONT_ = 0x00000002u,
    SCRIPTCONTF_SCRIPT_USER_       = 0x00010000u,
    SCRIPTCONTF_SCRIPT_HIDE_       = 0x00020000u,
    SCRIPTCONTF_SCRIPT_SYSTEM_     = 0x00040000u,
};

enum : BYTE {
    sidDefault_    = 0,
    sidMerge_      = 1,
    sidAsciiSym_   = 2,
    sidAsciiLatin_ = 3,
    sidLatin_      = 4,
    sidGreek_      = 5,
    sidCyrillic_   = 6,
    sidArmenian_   = 7,
    sidHebrew_     = 8,
    sidArabic_     = 9,
    sidDevanagari_ = 10,
    sidThai_       = 19,
    sidHangul_     = 23,
    sidKana_       = 24,
    sidBopomofo_   = 25,
    sidHan_        = 26,
    sidUserDefined_= 40,
};

struct MIMECPINFO_ {
    DWORD dwFlags;
    UINT uiCodePage;
    UINT uiFamilyCodePage;
    WCHAR wszDescription[64];
    WCHAR wszWebCharset[50];
    WCHAR wszHeaderCharset[50];
    WCHAR wszBodyCharset[50];
    WCHAR wszFixedWidthFont[32];
    WCHAR wszProportionalFont[32];
    BYTE bGDICharset;
};
static_assert(sizeof(MIMECPINFO_) == 572);

struct MIMECSETINFO_ {
    UINT uiCodePage;
    UINT uiInternetEncoding;
    WCHAR wszCharset[50];
};
static_assert(sizeof(MIMECSETINFO_) == 108);

struct RFC1766INFO_ {
    DWORD lcid;
    WCHAR wszRfc1766[6];
    WCHAR wszLocaleName[32];
};
static_assert(sizeof(RFC1766INFO_) == 80);

struct SCRIPTINFO_ {
    BYTE ScriptId;
    UINT uiCodePage;
    WCHAR wszDescription[48];
    WCHAR wszFixedWidthFont[32];
    WCHAR wszProportionalFont[32];
};
static_assert(sizeof(SCRIPTINFO_) == 232);

struct SCRIPTFONTINFO_ {
    alignas(8) int64_t scripts;
    WCHAR wszFont[32];
};
static_assert(sizeof(SCRIPTFONTINFO_) == 72);

struct UNICODERANGE_ {
    WCHAR wcFrom;
    WCHAR wcTo;
};
static_assert(sizeof(UNICODERANGE_) == 4);

struct DetectEncodingInfo_ {
    UINT nLangID;
    UINT nCodePage;
    int nDocPercent;
    int nConfidence;
};
static_assert(sizeof(DetectEncodingInfo_) == 16);

struct LOGFONTW_ {
    LONG lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight;
    BYTE lfItalic, lfUnderline, lfStrikeOut, lfCharSet, lfOutPrecision, lfClipPrecision, lfQuality, lfPitchAndFamily;
    WCHAR lfFaceName[32];
};
struct FONTSIGNATURE_ {
    DWORD fsUsb[4];
    DWORD fsCsb[2];
};
struct GLYPHSET_WCRANGE_ {
    WCHAR wcLow;
    USHORT cGlyphs;
};
struct GLYPHSET_ {
    DWORD cbThis, flAccel, cGlyphsSupported, cRanges;
    GLYPHSET_WCRANGE_ ranges[1];
};

/* ================================================================== COM interfaces */

struct IEnumCodePage : tt::IUnknown {
    virtual HRESULT WINAPI Clone(IEnumCodePage **ppEnum) = 0;
    virtual HRESULT WINAPI Next(ULONG celt, MIMECPINFO_ *rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
};

struct IEnumRfc1766 : tt::IUnknown {
    virtual HRESULT WINAPI Clone(IEnumRfc1766 **ppEnum) = 0;
    virtual HRESULT WINAPI Next(ULONG celt, RFC1766INFO_ *rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
};

struct IEnumScript : tt::IUnknown {
    virtual HRESULT WINAPI Clone(IEnumScript **ppEnum) = 0;
    virtual HRESULT WINAPI Next(ULONG celt, SCRIPTINFO_ *rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
};

struct IMLangCodePages : tt::IUnknown {
    virtual HRESULT WINAPI GetCharCodePages(WCHAR chSrc, DWORD *pdwCodePages) = 0;
    virtual HRESULT WINAPI GetStrCodePages(const WCHAR *pszSrc, LONG cchSrc, DWORD dwPriorityCodePages,
                                           DWORD *pdwCodePages, LONG *pcchCodePages) = 0;
    virtual HRESULT WINAPI CodePageToCodePages(UINT uCodePage, DWORD *pdwCodePages) = 0;
    virtual HRESULT WINAPI CodePagesToCodePage(DWORD dwCodePages, UINT uDefaultCodePage, UINT *puCodePage) = 0;
};

struct IMLangFontLink : IMLangCodePages {
    virtual HRESULT WINAPI GetFontCodePages(HDC hDC, HFONT hFont, DWORD *pdwCodePages) = 0;
    virtual HRESULT WINAPI MapFont(HDC hDC, DWORD dwCodePages, HFONT hSrcFont, HFONT *phDestFont) = 0;
    virtual HRESULT WINAPI ReleaseFont(HFONT hFont) = 0;
    virtual HRESULT WINAPI ResetFontMapping() = 0;
};

struct IMLangFontLink2 : IMLangCodePages {
    virtual HRESULT WINAPI GetFontCodePages(HDC hDC, HFONT hFont, DWORD *pdwCodePages) = 0;
    virtual HRESULT WINAPI ReleaseFont(HFONT hFont) = 0;
    virtual HRESULT WINAPI ResetFontMapping() = 0;
    virtual HRESULT WINAPI MapFont(HDC hDC, DWORD dwCodePages, WCHAR chSrc, HFONT *pFont) = 0;
    virtual HRESULT WINAPI GetFontUnicodeRanges(HDC hDC, UINT *puiRanges, UNICODERANGE_ *pUranges) = 0;
    virtual HRESULT WINAPI GetScriptFontInfo(BYTE sid, DWORD dwFlags, UINT *puiFonts, SCRIPTFONTINFO_ *pScriptFont) = 0;
    virtual HRESULT WINAPI CodePageToScriptID(UINT uiCodePage, BYTE *pSid) = 0;
};

struct IMLangConvertCharset : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(UINT uiSrcCodePage, UINT uiDstCodePage, DWORD dwProperty) = 0;
    virtual HRESULT WINAPI GetSourceCodePage(UINT *puiSrcCodePage) = 0;
    virtual HRESULT WINAPI GetDestinationCodePage(UINT *puiDstCodePage) = 0;
    virtual HRESULT WINAPI GetProperty(DWORD *pdwProperty) = 0;
    virtual HRESULT WINAPI DoConversion(BYTE *pSrcStr, UINT *pcSrcSize, BYTE *pDstStr, UINT *pcDstSize) = 0;
    virtual HRESULT WINAPI DoConversionToUnicode(char *pSrcStr, UINT *pcSrcSize, WCHAR *pDstStr, UINT *pcDstSize) = 0;
    virtual HRESULT WINAPI DoConversionFromUnicode(WCHAR *pSrcStr, UINT *pcSrcSize, char *pDstStr, UINT *pcDstSize) = 0;
};

struct IMLangString : tt::IUnknown {
    virtual HRESULT WINAPI Sync(BOOL fNoAccess) = 0;
    virtual HRESULT WINAPI GetLength(LONG *plLen) = 0;
    virtual HRESULT WINAPI SetMLStr(LONG lDestPos, LONG lDestLen, tt::IUnknown *pSrcMLStr, LONG lSrcPos, LONG lSrcLen) = 0;
    virtual HRESULT WINAPI GetMLStr(LONG lSrcPos, LONG lSrcLen, tt::IUnknown *pUnkOuter, DWORD dwClsContext,
                                    const GUID *piid, tt::IUnknown **ppDestMLStr, LONG *plDestPos, LONG *plDestLen) = 0;
};

struct IMLangStringWStr : IMLangString {
    virtual HRESULT WINAPI SetWStr(LONG lDestPos, LONG lDestLen, const WCHAR *pszSrc, LONG cchSrc,
                                   LONG *pcchActual, LONG *plActualLen) = 0;
    virtual HRESULT WINAPI SetStrBufW(LONG lDestPos, LONG lDestLen, tt::IUnknown *pSrcBuf,
                                      LONG *pcchActual, LONG *plActualLen) = 0;
    virtual HRESULT WINAPI GetWStr(LONG lSrcPos, LONG lSrcLen, WCHAR *pszDest, LONG cchDest,
                                   LONG *pcchActual, LONG *plActualLen) = 0;
    virtual HRESULT WINAPI GetStrBufW(LONG lSrcPos, LONG lSrcMaxLen, tt::IUnknown **ppDestBuf, LONG *plDestLen) = 0;
    virtual HRESULT WINAPI LockWStr(LONG lSrcPos, LONG lSrcLen, LONG lFlags, LONG cchRequest,
                                    WCHAR **ppszDest, LONG *pcchDest, LONG *plDestLen) = 0;
    virtual HRESULT WINAPI UnlockWStr(const WCHAR *pszSrc, LONG cchSrc, LONG *pcchActual, LONG *plActualLen) = 0;
    virtual HRESULT WINAPI SetLocale(LONG lDestPos, LONG lDestLen, DWORD locale) = 0;
    virtual HRESULT WINAPI GetLocale(LONG lSrcPos, LONG lSrcMaxLen, DWORD *plocale,
                                     LONG *plLocalePos, LONG *plLocaleLen) = 0;
};

struct IMLangLineBreakConsole : tt::IUnknown {
    virtual HRESULT WINAPI BreakLineML(IMLangString *pSrcMLStr, LONG lSrcPos, LONG lSrcLen, LONG cMinColumns,
                                       LONG cMaxColumns, LONG *plLineLen, LONG *plSkipLen) = 0;
    virtual HRESULT WINAPI BreakLineW(DWORD locale, const WCHAR *pszSrc, LONG cchSrc, LONG cMaxColumns,
                                      LONG *pcchLine, LONG *pcchSkip) = 0;
    virtual HRESULT WINAPI BreakLineA(DWORD locale, UINT uCodePage, const char *pszSrc, LONG cchSrc, LONG cMaxColumns,
                                      LONG *pcchLine, LONG *pcchSkip) = 0;
};

struct IMultiLanguage : tt::IUnknown {
    virtual HRESULT WINAPI GetNumberOfCodePageInfo(UINT *pcCodePage) = 0;
    virtual HRESULT WINAPI GetCodePageInfo(UINT uiCodePage, MIMECPINFO_ *pCodePageInfo) = 0;
    virtual HRESULT WINAPI GetFamilyCodePage(UINT uiCodePage, UINT *puiFamilyCodePage) = 0;
    virtual HRESULT WINAPI EnumCodePages(DWORD grfFlags, IEnumCodePage **ppEnumCodePage) = 0;
    virtual HRESULT WINAPI GetCharsetInfo(BSTR_ Charset, MIMECSETINFO_ *pCharsetInfo) = 0;
    virtual HRESULT WINAPI IsConvertible(DWORD dwSrcEncoding, DWORD dwDstEncoding) = 0;
    virtual HRESULT WINAPI ConvertString(DWORD *pdwMode, DWORD dwSrcEncoding, DWORD dwDstEncoding,
                                         BYTE *pSrcStr, UINT *pcSrcSize, BYTE *pDstStr, UINT *pcDstSize) = 0;
    virtual HRESULT WINAPI ConvertStringToUnicode(DWORD *pdwMode, DWORD dwEncoding, char *pSrcStr, UINT *pcSrcSize,
                                                  WCHAR *pDstStr, UINT *pcDstSize) = 0;
    virtual HRESULT WINAPI ConvertStringFromUnicode(DWORD *pdwMode, DWORD dwEncoding, WCHAR *pSrcStr, UINT *pcSrcSize,
                                                    char *pDstStr, UINT *pcDstSize) = 0;
    virtual HRESULT WINAPI ConvertStringReset() = 0;
    virtual HRESULT WINAPI GetRfc1766FromLcid(DWORD Locale, BSTR_ *pbstrRfc1766) = 0;
    virtual HRESULT WINAPI GetLcidFromRfc1766(DWORD *pLocale, BSTR_ bstrRfc1766) = 0;
    virtual HRESULT WINAPI EnumRfc1766(IEnumRfc1766 **ppEnumRfc1766) = 0;
    virtual HRESULT WINAPI GetRfc1766Info(DWORD Locale, RFC1766INFO_ *pRfc1766Info) = 0;
    virtual HRESULT WINAPI CreateConvertCharset(UINT uiSrcCodePage, UINT uiDstCodePage, DWORD dwProperty,
                                                IMLangConvertCharset **ppMLangConvertCharset) = 0;
};

struct IMultiLanguage2 : tt::IUnknown {
    virtual HRESULT WINAPI GetNumberOfCodePageInfo(UINT *pcCodePage) = 0;
    virtual HRESULT WINAPI GetCodePageInfo(UINT uiCodePage, WORD LangId, MIMECPINFO_ *pCodePageInfo) = 0;
    virtual HRESULT WINAPI GetFamilyCodePage(UINT uiCodePage, UINT *puiFamilyCodePage) = 0;
    virtual HRESULT WINAPI EnumCodePages(DWORD grfFlags, WORD LangId, IEnumCodePage **ppEnumCodePage) = 0;
    virtual HRESULT WINAPI GetCharsetInfo(BSTR_ Charset, MIMECSETINFO_ *pCharsetInfo) = 0;
    virtual HRESULT WINAPI IsConvertible(DWORD dwSrcEncoding, DWORD dwDstEncoding) = 0;
    virtual HRESULT WINAPI ConvertString(DWORD *pdwMode, DWORD dwSrcEncoding, DWORD dwDstEncoding,
                                         BYTE *pSrcStr, UINT *pcSrcSize, BYTE *pDstStr, UINT *pcDstSize) = 0;
    virtual HRESULT WINAPI ConvertStringToUnicode(DWORD *pdwMode, DWORD dwEncoding, char *pSrcStr, UINT *pcSrcSize,
                                                  WCHAR *pDstStr, UINT *pcDstSize) = 0;
    virtual HRESULT WINAPI ConvertStringFromUnicode(DWORD *pdwMode, DWORD dwEncoding, WCHAR *pSrcStr, UINT *pcSrcSize,
                                                    char *pDstStr, UINT *pcDstSize) = 0;
    virtual HRESULT WINAPI ConvertStringReset() = 0;
    virtual HRESULT WINAPI GetRfc1766FromLcid(DWORD Locale, BSTR_ *pbstrRfc1766) = 0;
    virtual HRESULT WINAPI GetLcidFromRfc1766(DWORD *pLocale, BSTR_ bstrRfc1766) = 0;
    virtual HRESULT WINAPI EnumRfc1766(WORD LangId, IEnumRfc1766 **ppEnumRfc1766) = 0;
    virtual HRESULT WINAPI GetRfc1766Info(DWORD Locale, WORD LangId, RFC1766INFO_ *pRfc1766Info) = 0;
    virtual HRESULT WINAPI CreateConvertCharset(UINT uiSrcCodePage, UINT uiDstCodePage, DWORD dwProperty,
                                                IMLangConvertCharset **ppMLangConvertCharset) = 0;
    virtual HRESULT WINAPI ConvertStringInIStream(DWORD *pdwMode, DWORD dwFlag, WCHAR *lpFallBack,
                                                  DWORD dwSrcEncoding, DWORD dwDstEncoding,
                                                  IStream_ *pstmIn, IStream_ *pstmOut) = 0;
    virtual HRESULT WINAPI ConvertStringToUnicodeEx(DWORD *pdwMode, DWORD dwEncoding, char *pSrcStr, UINT *pcSrcSize,
                                                    WCHAR *pDstStr, UINT *pcDstSize, DWORD dwFlag, WCHAR *lpFallBack) = 0;
    virtual HRESULT WINAPI ConvertStringFromUnicodeEx(DWORD *pdwMode, DWORD dwEncoding, WCHAR *pSrcStr, UINT *pcSrcSize,
                                                      char *pDstStr, UINT *pcDstSize, DWORD dwFlag, WCHAR *lpFallBack) = 0;
    virtual HRESULT WINAPI DetectCodepageInIStream(DWORD dwFlag, DWORD dwPrefWinCodePage, IStream_ *pstmIn,
                                                   DetectEncodingInfo_ *lpEncoding, int *pnScores) = 0;
    virtual HRESULT WINAPI DetectInputCodepage(DWORD dwFlag, DWORD dwPrefWinCodePage, char *pSrcStr, int *pcSrcSize,
                                               DetectEncodingInfo_ *lpEncoding, int *pnScores) = 0;
    virtual HRESULT WINAPI ValidateCodePage(UINT uiCodePage, HWND hwnd) = 0;
    virtual HRESULT WINAPI GetCodePageDescription(UINT uiCodePage, DWORD lcid, WCHAR *lpWideCharStr, int cchWideChar) = 0;
    virtual HRESULT WINAPI IsCodePageInstallable(UINT uiCodePage) = 0;
    virtual HRESULT WINAPI SetMimeDBSource(DWORD dwSource) = 0;
    virtual HRESULT WINAPI GetNumberOfScripts(UINT *pnScripts) = 0;
    virtual HRESULT WINAPI EnumScripts(DWORD dwFlags, WORD LangId, IEnumScript **ppEnumScript) = 0;
    virtual HRESULT WINAPI ValidateCodePageEx(UINT uiCodePage, HWND hwnd, DWORD dwfIODControl) = 0;
};

struct IMultiLanguage3 : IMultiLanguage2 {
    virtual HRESULT WINAPI DetectOutboundCodePage(DWORD dwFlags, const WCHAR *lpWideCharStr, UINT cchWideChar,
                                                  UINT *puiPreferredCodePages, UINT nPreferredCodePages,
                                                  UINT *puiDetectedCodePages, UINT *pnDetectedCodePages,
                                                  WCHAR *lpSpecialChar) = 0;
    virtual HRESULT WINAPI DetectOutboundCodePageInIStream(DWORD dwFlags, IStream_ *pStrIn,
                                                           UINT *puiPreferredCodePages, UINT nPreferredCodePages,
                                                           UINT *puiDetectedCodePages, UINT *pnDetectedCodePages,
                                                           WCHAR *lpSpecialChar) = 0;
};

/* ================================================================== Win32 lookup helpers */

template <class F> static F k32(const char *n) { return (F)tt_builtin_lookup("kernel32", n); }
template <class F> static F gdi(const char *n) { return (F)tt_builtin_lookup("gdi32", n); }

static void copy_ascii_to_wbuf(WCHAR *dst, size_t cap, const char *src)
{
    size_t i = 0;
    for (; i + 1 < cap && src[i]; i++) dst[i] = (WCHAR)(unsigned char)src[i];
    if (cap) dst[i] = 0;
}

static void copy_u16_to_wbuf(WCHAR *dst, size_t cap, const char16_t *src)
{
    size_t i = 0;
    for (; i + 1 < cap && src[i]; i++) dst[i] = (WCHAR)src[i];
    if (cap) dst[i] = 0;
}

/* ================================================================== Codepage & Script tables */

struct MimeCpEntry {
    DWORD flags;
    UINT cp;
    UINT family;
    const char *desc;
    const char *web;
    const char *hdr;
    const char *body;
    const char *fixed;
    const char *prop;
    BYTE charset;
};

static constexpr DWORD F_STD = MIMECONTF_MAILNEWS_ | MIMECONTF_BROWSER_ | MIMECONTF_IMPORT_ |
    MIMECONTF_SAVABLE_MAILNEWS_ | MIMECONTF_SAVABLE_BROWSER_ | MIMECONTF_EXPORT_ |
    MIMECONTF_VALID_ | MIMECONTF_VALID_NLS_ | MIMECONTF_MIME_LATEST_;
static constexpr DWORD F_MIN = F_STD | MIMECONTF_MINIMAL_;
static constexpr DWORD F_IE4 = F_STD | MIMECONTF_MIME_IE4_;
static constexpr DWORD F_MIN_IE4 = F_MIN | MIMECONTF_MIME_IE4_;
static constexpr DWORD F_AUTO = MIMECONTF_IMPORT_ | MIMECONTF_VALID_ | MIMECONTF_VALID_NLS_ | MIMECONTF_MIME_LATEST_;
static constexpr DWORD F_IO = MIMECONTF_IMPORT_ | MIMECONTF_EXPORT_ | MIMECONTF_VALID_ | MIMECONTF_VALID_NLS_ | MIMECONTF_MIME_LATEST_;

static const MimeCpEntry kMimeCPs[] = {
    { F_AUTO,    50936,  936, "Chinese Simplified (Auto-Select)",  "_autodetect_chs", "_autodetect_chs", "_autodetect_chs", "Simsun",  "Simsun", 134 },
    { F_MIN_IE4,   936,  936, "Chinese Simplified (GB2312)",       "gb2312",          "gb2312",          "gb2312",          "Simsun",  "Simsun", 134 },
    { F_IO,      20936,  936, "Chinese Simplified (GB2312-80)",    "x-cp20936",       "x-cp20936",       "x-cp20936",       "Simsun",  "Simsun", 134 },
    { F_IE4,     52936,  936, "Chinese Simplified (HZ)",           "hz-gb-2312",      "hz-gb-2312",      "hz-gb-2312",      "Simsun",  "Simsun", 134 },
    { F_MIN,     54936,  936, "Chinese Simplified (GB18030)",      "GB18030",         "GB18030",         "GB18030",         "Simsun",  "Simsun", 134 },
    { F_AUTO,    50950,  950, "Chinese Traditional (Auto-Select)", "_autodetect_cht", "_autodetect_cht", "_autodetect_cht", "MingLiu", "New MingLiu", 136 },
    { F_MIN_IE4,   950,  950, "Chinese Traditional (Big5)",        "big5",            "big5",            "big5",            "MingLiu", "New MingLiu", 136 },
    { F_IO,      20000,  950, "Chinese Traditional (CNS)",         "x-Chinese-CNS",   "x-Chinese-CNS",   "x-Chinese-CNS",   "MingLiu", "New MingLiu", 136 },
    { F_STD,      1256, 1256, "Arabic (Windows)",                  "windows-1256",    "windows-1256",    "windows-1256",    "Simplified Arabic Fixed", "Simplified Arabic", 178 },
    { F_MIN,      1257, 1257, "Baltic (Windows)",                  "windows-1257",    "windows-1257",    "windows-1257",    "Courier New", "Arial", 186 },
    { F_STD,      1250, 1250, "Central European (Windows)",        "windows-1250",    "windows-1250",    "iso-8859-2",      "Courier New", "Arial", 238 },
    { F_STD,      1251, 1251, "Cyrillic (Windows)",                "windows-1251",    "windows-1251",    "koi8-r",          "Courier New", "Arial", 204 },
    { F_STD,      1253, 1253, "Greek (Windows)",                   "windows-1253",    "windows-1253",    "iso-8859-7",      "Courier New", "Arial", 161 },
    { F_STD,      1255, 1255, "Hebrew (Windows)",                  "windows-1255",    "windows-1255",    "windows-1255",    "Miriam Fixed", "David", 177 },
    { F_MIN_IE4,   932,  932, "Japanese (Shift-JIS)",              "shift_jis",       "iso-2022-jp",     "iso-2022-jp",     "MS Gothic", "MS PGothic", 128 },
    { F_MIN,       949,  949, "Korean",                            "ks_c_5601-1987",  "ks_c_5601-1987",  "ks_c_5601-1987",  "GulimChe", "Gulim", 129 },
    { F_MIN,       874,  874, "Thai (Windows)",                    "windows-874",     "windows-874",     "windows-874",     "Tahoma", "Tahoma", 222 },
    { F_MIN,      1254, 1254, "Turkish (Windows)",                 "windows-1254",    "windows-1254",    "iso-8859-9",      "Courier New", "Arial", 162 },
    { F_IE4,      1258, 1258, "Vietnamese (Windows)",              "windows-1258",    "windows-1258",    "windows-1258",    "Courier New", "Arial", 163 },
    { F_MIN,      1252, 1252, "Western European (Windows)",        "Windows-1252",    "Windows-1252",    "iso-8859-1",      "Courier New", "Arial", 0 },
    { MIMECONTF_MINIMAL_ | MIMECONTF_IMPORT_ | MIMECONTF_SAVABLE_BROWSER_ | MIMECONTF_EXPORT_ | MIMECONTF_VALID_ | MIMECONTF_VALID_NLS_ | MIMECONTF_MIME_IE4_ | MIMECONTF_MIME_LATEST_,
                  1200, 1200, "Unicode",                           "unicode",         "unicode",         "unicode",         "Courier New", "Arial", 1 },
    { F_IO,       1201, 1200, "Unicode (Big-Endian)",              "unicodeFFFE",     "unicodeFFFE",     "unicodeFFFE",     "Courier New", "Arial", 1 },
    { F_MIN_IE4, 65001, 1200, "Unicode (UTF-8)",                   "utf-8",           "utf-8",           "utf-8",           "Courier New", "Arial", 1 },
    { F_STD,     65000, 1200, "Unicode (UTF-7)",                   "utf-7",           "utf-7",           "utf-7",           "Courier New", "Arial", 1 },
    { F_STD,     20127, 1252, "US-ASCII",                          "us-ascii",        "us-ascii",        "us-ascii",        "Courier New", "Arial", 0 },
    { F_MIN_IE4, 28591, 1252, "Western European (ISO)",            "iso-8859-1",      "iso-8859-1",      "iso-8859-1",      "Courier New", "Arial", 0 },
    { F_MIN_IE4, 28592, 1250, "Central European (ISO)",            "iso-8859-2",      "iso-8859-2",      "iso-8859-2",      "Courier New", "Arial", 238 },
    { F_STD,     28593, 1254, "Latin 3 (ISO)",                     "iso-8859-3",      "iso-8859-3",      "iso-8859-3",      "Courier New", "Arial", 162 },
    { F_STD,     28594, 1257, "Baltic (ISO)",                      "iso-8859-4",      "iso-8859-4",      "iso-8859-4",      "Courier New", "Arial", 186 },
    { F_STD,     28595, 1251, "Cyrillic (ISO)",                    "iso-8859-5",      "iso-8859-5",      "iso-8859-5",      "Courier New", "Arial", 204 },
    { F_STD,     28596, 1256, "Arabic (ISO)",                      "iso-8859-6",      "iso-8859-6",      "iso-8859-6",      "Simplified Arabic Fixed", "Simplified Arabic", 178 },
    { F_STD,     28597, 1253, "Greek (ISO)",                       "iso-8859-7",      "iso-8859-7",      "iso-8859-7",      "Courier New", "Arial", 161 },
    { F_STD,     28598, 1255, "Hebrew (ISO-Visual)",               "iso-8859-8",      "iso-8859-8",      "iso-8859-8",      "Miriam Fixed", "David", 177 },
    { F_STD,     28599, 1254, "Turkish (ISO)",                     "iso-8859-9",      "iso-8859-9",      "iso-8859-9",      "Courier New", "Arial", 162 },
    { F_STD,     28605, 1252, "Latin 9 (ISO)",                     "iso-8859-15",     "iso-8859-15",     "iso-8859-15",     "Courier New", "Arial", 0 },
    { F_MIN_IE4, 20866, 1251, "Cyrillic (KOI8-R)",                 "koi8-r",          "koi8-r",          "koi8-r",          "Courier New", "Arial", 204 },
    { F_STD,     21866, 1251, "Cyrillic (KOI8-U)",                 "koi8-u",          "koi8-u",          "koi8-u",          "Courier New", "Arial", 204 },
    { F_MIN_IE4, 50220,  932, "Japanese (JIS)",                    "iso-2022-jp",     "iso-2022-jp",     "iso-2022-jp",     "MS Gothic", "MS PGothic", 128 },
    { F_STD,     50221,  932, "Japanese (JIS-Allow 1 byte Kana)",  "csISO2022JP",     "iso-2022-jp",     "iso-2022-jp",     "MS Gothic", "MS PGothic", 128 },
    { F_MIN_IE4, 51932,  932, "Japanese (EUC)",                    "euc-jp",          "euc-jp",          "euc-jp",          "MS Gothic", "MS PGothic", 128 },
    { F_AUTO,    50932,  932, "Japanese (Auto-Select)",            "_autodetect",     "_autodetect",     "_autodetect",     "MS Gothic", "MS PGothic", 128 },
    { F_STD,     51949,  949, "Korean (EUC)",                      "euc-kr",          "euc-kr",          "euc-kr",          "GulimChe", "Gulim", 129 },
    { F_AUTO,    50949,  949, "Korean (Auto-Select)",              "_autodetect_kr",  "_autodetect_kr",  "_autodetect_kr",  "GulimChe", "Gulim", 129 },
    { F_IO,        437, 1252, "OEM United States",                 "IBM437",          "IBM437",          "IBM437",          "Courier New", "Arial", 0 },
    { F_IO,        850, 1252, "Western European (DOS)",            "ibm850",          "ibm850",          "ibm850",          "Courier New", "Arial", 0 },
    { F_IO,        852, 1250, "Central European (DOS)",            "ibm852",          "ibm852",          "ibm852",          "Courier New", "Arial", 238 },
    { F_IO,        866, 1251, "Cyrillic (DOS)",                    "cp866",           "cp866",           "cp866",           "Courier New", "Arial", 204 },
};
static constexpr size_t kNumMimeCPs = sizeof(kMimeCPs) / sizeof(kMimeCPs[0]);

struct CharsetAlias {
    const char *name;
    UINT cp;
    UINT inet;
};
static const CharsetAlias kCharsetAliases[] = {
    { "ascii",        1252, 20127 },
    { "ansi_x3.4-1968", 1252, 20127 },
    { "iso8859-1",    1252, 28591 },
    { "iso_8859-1",   1252, 28591 },
    { "latin1",       1252, 28591 },
    { "iso8859-2",    1250, 28592 },
    { "latin2",       1250, 28592 },
    { "iso8859-5",    1251, 28595 },
    { "iso8859-7",    1253, 28597 },
    { "iso8859-8",    1255, 28598 },
    { "iso8859-9",    1254, 28599 },
    { "iso8859-15",   1252, 28605 },
    { "utf8",         1200, 65001 },
    { "unicode-1-1-utf-8", 1200, 65001 },
    { "sjis",          932,   932 },
    { "shift-jis",     932,   932 },
    { "x-sjis",        932,   932 },
    { "x-euc-jp",      932, 51932 },
    { "gbk",           936,   936 },
    { "cp1252",       1252,  1252 },
    { "cp1251",       1251,  1251 },
    { "cp1250",       1250,  1250 },
    { "x-cp1250",     1250,  1250 },
    { "x-cp1251",     1251,  1251 },
    { "ks_c_5601",     949,   949 },
    { "tis-620",       874,   874 },
};

/* a web charset label ("gb2312", any case) as its family and its own code page */
static bool find_charset(const std::string &low, UINT *family, UINT *cp)
{
    if (low.compare(0, 5, "_auto") == 0) return false;
    for (const MimeCpEntry &e : kMimeCPs) {
        if (tt_ascii_ieq(low.c_str(), e.web) || tt_ascii_ieq(low.c_str(), e.hdr) || tt_ascii_ieq(low.c_str(), e.body)) {
            *family = e.family; *cp = e.cp;
            return true;
        }
    }
    for (const auto &a : kCharsetAliases) {
        if (low == a.name) {
            *family = a.cp; *cp = a.inet;
            return true;
        }
    }
    return false;
}

static void fill_mimecpinfo(const MimeCpEntry &e, MIMECPINFO_ *out)
{
    memset(out, 0, sizeof *out);
    out->dwFlags = e.flags;
    out->uiCodePage = e.cp;
    out->uiFamilyCodePage = e.family;
    copy_ascii_to_wbuf(out->wszDescription, 64, e.desc);
    copy_ascii_to_wbuf(out->wszWebCharset, 50, e.web);
    copy_ascii_to_wbuf(out->wszHeaderCharset, 50, e.hdr);
    copy_ascii_to_wbuf(out->wszBodyCharset, 50, e.body);
    copy_ascii_to_wbuf(out->wszFixedWidthFont, 32, e.fixed);
    copy_ascii_to_wbuf(out->wszProportionalFont, 32, e.prop);
    out->bGDICharset = e.charset;
}

static const MimeCpEntry *find_mimecp(UINT cp)
{
    for (size_t i = 0; i < kNumMimeCPs; i++)
        if (kMimeCPs[i].cp == cp) return &kMimeCPs[i];
    return nullptr;
}

struct ScriptEntry {
    BYTE sid;
    UINT cp;
    DWORD flags;
    const char *desc;
    const char *fixed;
    const char *prop;
};

static const ScriptEntry kScripts[] = {
    { sidDefault_,     1252, SCRIPTCONTF_SCRIPT_SYSTEM_, "Default",             "Courier New", "Arial" },
    { sidMerge_,       1252, SCRIPTCONTF_SCRIPT_SYSTEM_, "Merge",               "Courier New", "Arial" },
    { sidAsciiSym_,    1252, SCRIPTCONTF_SCRIPT_SYSTEM_, "ASCII Symbols",       "Courier New", "Arial" },
    { sidAsciiLatin_,  1252, SCRIPTCONTF_SCRIPT_USER_,   "Latin",               "Courier New", "Arial" },
    { sidLatin_,       1252, SCRIPTCONTF_SCRIPT_USER_,   "Latin",               "Courier New", "Arial" },
    { sidGreek_,       1253, SCRIPTCONTF_SCRIPT_USER_,   "Greek",               "Courier New", "Arial" },
    { sidCyrillic_,    1251, SCRIPTCONTF_SCRIPT_USER_,   "Cyrillic",            "Courier New", "Arial" },
    { sidArmenian_,    1252, SCRIPTCONTF_SCRIPT_HIDE_,   "Armenian",            "Courier New", "Arial" },
    { sidHebrew_,      1255, SCRIPTCONTF_SCRIPT_USER_,   "Hebrew",              "Miriam Fixed", "David" },
    { sidArabic_,      1256, SCRIPTCONTF_SCRIPT_USER_,   "Arabic",              "Simplified Arabic Fixed", "Simplified Arabic" },
    { sidDevanagari_,  1200, SCRIPTCONTF_SCRIPT_USER_,   "Devanagari",          "Mangal", "Mangal" },
    { sidThai_,         874, SCRIPTCONTF_SCRIPT_USER_,   "Thai",                "Tahoma", "Tahoma" },
    { sidHangul_,       949, SCRIPTCONTF_SCRIPT_USER_,   "Korean",              "GulimChe", "Gulim" },
    { sidKana_,         932, SCRIPTCONTF_SCRIPT_USER_,   "Japanese",            "MS Gothic", "MS PGothic" },
    { sidBopomofo_,     950, SCRIPTCONTF_SCRIPT_USER_,   "Traditional Chinese", "MingLiu", "New MingLiu" },
    { sidHan_,          936, SCRIPTCONTF_SCRIPT_USER_,   "Simplified Chinese",  "Simsun", "Simsun" },
    { sidUserDefined_,50000, SCRIPTCONTF_SCRIPT_USER_,   "User Defined",        "Courier New", "Arial" },
};
static constexpr size_t kNumScripts = sizeof(kScripts) / sizeof(kScripts[0]);

/* 14 Windows codepages mapped to FS_* codepage signature bits (FONTSIGNATURE::fsCsb[0]). */
struct FsCpBit {
    UINT cp;
    DWORD bit;
    BYTE charset;
    const char *face;
};
static const FsCpBit kFsCpBits[] = {
    { 1252, 0x00000001u,   0 /* ANSI */,       "Arial" },
    { 1250, 0x00000002u, 238 /* EASTEUROPE */, "Arial" },
    { 1251, 0x00000004u, 204 /* RUSSIAN */,    "Arial" },
    { 1253, 0x00000008u, 161 /* GREEK */,      "Arial" },
    { 1254, 0x00000010u, 162 /* TURKISH */,    "Arial" },
    { 1255, 0x00000020u, 177 /* HEBREW */,     "David" },
    { 1256, 0x00000040u, 178 /* ARABIC */,     "Simplified Arabic" },
    { 1257, 0x00000080u, 186 /* BALTIC */,     "Arial" },
    { 1258, 0x00000100u, 163 /* VIETNAMESE */, "Arial" },
    {  874, 0x00010000u, 222 /* THAI */,       "Tahoma" },
    {  932, 0x00020000u, 128 /* SHIFTJIS */,   "MS PGothic" },
    {  936, 0x00040000u, 134 /* GB2312 */,     "Simsun" },
    {  949, 0x00080000u, 129 /* HANGEUL */,    "Gulim" },
    {  950, 0x00100000u, 136 /* CHINESEBIG5 */,"New MingLiu" },
};

/* ================================================================== RFC1766 <-> LCID table */

struct Rfc1766Entry {
    DWORD lcid;
    const char *rfc;
    const char16_t *name_en;
    const char16_t *name_de;
    const char16_t *name_fr;
};

static const Rfc1766Entry kRfc1766[] = {
    { 0x0001, "ar",    u"Arabic",                      nullptr, nullptr },
    { 0x0401, "ar-sa", u"Arabic (Saudi Arabia)",       nullptr, nullptr },
    { 0x0801, "ar-iq", u"Arabic (Iraq)",               nullptr, nullptr },
    { 0x0C01, "ar-eg", u"Arabic (Egypt)",              nullptr, nullptr },
    { 0x0402, "bg",    u"Bulgarian",                   nullptr, nullptr },
    { 0x0403, "ca",    u"Catalan",                     nullptr, nullptr },
    { 0x0004, "zh",    u"Chinese",                     nullptr, nullptr },
    { 0x0404, "zh-tw", u"Chinese (Taiwan)",            nullptr, nullptr },
    { 0x0804, "zh-cn", u"Chinese (PRC)",               nullptr, nullptr },
    { 0x0C04, "zh-hk", u"Chinese (Hong Kong S.A.R.)",  nullptr, nullptr },
    { 0x1004, "zh-sg", u"Chinese (Singapore)",         nullptr, nullptr },
    { 0x0405, "cs",    u"Czech",                       nullptr, nullptr },
    { 0x0406, "da",    u"Danish",                      nullptr, nullptr },
    { 0x0407, "de",    u"German (Germany)",            u"Deutsch (Deutschland)",  u"Allemand (Allemagne)" },
    { 0x0807, "de-ch", u"German (Switzerland)",        u"Deutsch (Schweiz)",      u"Allemand (Suisse)" },
    { 0x0C07, "de-at", u"German (Austria)",            u"Deutsch (\u00D6sterreich)", u"Allemand (Autriche)" },
    { 0x1007, "de-lu", u"German (Luxembourg)",         nullptr, nullptr },
    { 0x1407, "de-li", u"German (Liechtenstein)",      nullptr, nullptr },
    { 0x0408, "el",    u"Greek",                       nullptr, nullptr },
    { 0x0009, "en",    u"English",                     u"Englisch",               u"Anglais" },
    { 0x0409, "en-us", u"English (United States)",     u"Englisch (USA)",         u"Anglais (\u00C9tats-Unis)" },
    { 0x0809, "en-gb", u"English (United Kingdom)",    u"Englisch (Gro\u00DFbritannien)", u"Anglais (Royaume-Uni)" },
    { 0x0C09, "en-au", u"English (Australia)",         nullptr, nullptr },
    { 0x1009, "en-ca", u"English (Canada)",            u"Englisch (Kanada)",      u"Anglais (Canada)" },
    { 0x1409, "en-nz", u"English (New Zealand)",       nullptr, nullptr },
    { 0x1809, "en-ie", u"English (Ireland)",           nullptr, nullptr },
    { 0x040A, "es",    u"Spanish (Traditional Sort)",  nullptr, nullptr },
    { 0x080A, "es-mx", u"Spanish (Mexico)",            nullptr, nullptr },
    { 0x0C0A, "es-es", u"Spanish (Spain)",             nullptr, nullptr },
    { 0x040B, "fi",    u"Finnish",                     nullptr, nullptr },
    { 0x040C, "fr",    u"French (France)",             nullptr, nullptr },
    { 0x080C, "fr-be", u"French (Belgium)",            nullptr, nullptr },
    { 0x0C0C, "fr-ca", u"French (Canada)",             nullptr, nullptr },
    { 0x100C, "fr-ch", u"French (Switzerland)",        nullptr, nullptr },
    { 0x140C, "fr-lu", u"French (Luxembourg)",         nullptr, nullptr },
    { 0x180C, "fr-mc", u"French (Monaco)",             nullptr, nullptr },
    { 0x040D, "he",    u"Hebrew",                      nullptr, nullptr },
    { 0x040E, "hu",    u"Hungarian",                   nullptr, nullptr },
    { 0x040F, "is",    u"Icelandic",                   nullptr, nullptr },
    { 0x0410, "it",    u"Italian (Italy)",             nullptr, nullptr },
    { 0x0810, "it-ch", u"Italian (Switzerland)",       nullptr, nullptr },
    { 0x0411, "ja",    u"Japanese",                    nullptr, nullptr },
    { 0x0412, "ko",    u"Korean",                      nullptr, nullptr },
    { 0x0413, "nl",    u"Dutch (Netherlands)",         nullptr, nullptr },
    { 0x0813, "nl-be", u"Dutch (Belgium)",             nullptr, nullptr },
    { 0x0414, "no",    u"Norwegian (Bokmal)",          nullptr, nullptr },
    { 0x0415, "pl",    u"Polish",                      nullptr, nullptr },
    { 0x0416, "pt-br", u"Portuguese (Brazil)",         nullptr, nullptr },
    { 0x0816, "pt",    u"Portuguese (Portugal)",       nullptr, nullptr },
    { 0x0418, "ro",    u"Romanian",                    nullptr, nullptr },
    { 0x0419, "ru",    u"Russian",                     nullptr, nullptr },
    { 0x041A, "hr",    u"Croatian",                    nullptr, nullptr },
    { 0x041B, "sk",    u"Slovak",                      nullptr, nullptr },
    { 0x041C, "sq",    u"Albanian",                    nullptr, nullptr },
    { 0x041D, "sv",    u"Swedish",                     nullptr, nullptr },
    { 0x041E, "th",    u"Thai",                        nullptr, nullptr },
    { 0x041F, "tr",    u"Turkish",                     nullptr, nullptr },
    { 0x0421, "id",    u"Indonesian",                  nullptr, nullptr },
    { 0x0422, "uk",    u"Ukrainian",                   nullptr, nullptr },
    { 0x0423, "be",    u"Belarusian",                  nullptr, nullptr },
    { 0x0424, "sl",    u"Slovenian",                   nullptr, nullptr },
    { 0x0425, "et",    u"Estonian",                    nullptr, nullptr },
    { 0x0426, "lv",    u"Latvian",                     nullptr, nullptr },
    { 0x0427, "lt",    u"Lithuanian",                  nullptr, nullptr },
    { 0x0429, "fa",    u"Farsi",                       nullptr, nullptr },
    { 0x042A, "vi",    u"Vietnamese",                  nullptr, nullptr },
    { 0x0439, "hi",    u"Hindi",                       nullptr, nullptr },
    { 0x0457, "kok",   u"Konkani",                     nullptr, nullptr },
};
static constexpr size_t kNumRfc1766 = sizeof(kRfc1766) / sizeof(kRfc1766[0]);

static const Rfc1766Entry *find_rfc_by_lcid(DWORD lcid)
{
    for (size_t i = 0; i < kNumRfc1766; i++)
        if (kRfc1766[i].lcid == lcid) return &kRfc1766[i];
    return nullptr;
}

static HRESULT lookup_lcid_from_rfc(const std::string &tag, DWORD *out_lcid)
{
    if (tag.size() < 2) return E_FAIL;
    std::string low = tt_ascii_lower_str(tag);
    /* Exact match first */
    for (size_t i = 0; i < kNumRfc1766; i++) {
        if (low == kRfc1766[i].rfc) {
            *out_lcid = kRfc1766[i].lcid;
            return S_OK;
        }
    }
    /* Prefix fallback: language subtag (must be >=2 ASCII alpha chars) */
    size_t alpha = 0;
    while (alpha < low.size() && ((low[alpha] >= 'a' && low[alpha] <= 'z'))) alpha++;
    if (alpha < 2) return E_FAIL;
    for (size_t i = 0; i < kNumRfc1766; i++) {
        size_t rlen = strlen(kRfc1766[i].rfc);
        if (rlen >= 2 && rlen <= alpha && low.compare(0, rlen, kRfc1766[i].rfc) == 0 &&
            (rlen == 2 || rlen == alpha)) {
            *out_lcid = kRfc1766[i].lcid;
            return S_FALSE;
        }
    }
    return E_FAIL;
}

static void fill_rfc1766_info(const Rfc1766Entry &e, WORD lang_id, RFC1766INFO_ *out)
{
    memset(out, 0, sizeof *out);
    out->lcid = e.lcid;
    copy_ascii_to_wbuf(out->wszRfc1766, 6, e.rfc);
    WORD prim = lang_id & 0x3FFu;
    const char16_t *nm = e.name_en;
    if (prim == 0x07 /* LANG_GERMAN */ && e.name_de) nm = e.name_de;
    else if (prim == 0x0C /* LANG_FRENCH */ && e.name_fr) nm = e.name_fr;
    copy_u16_to_wbuf(out->wszLocaleName, 32, nm);
}

/* ================================================================== Japanese JIS / EUC-JP codecs */

/* Halfwidth Katakana (U+FF61..U+FF9F) -> Fullwidth Katakana (JIS X 0208) for CP 50220 */
static WCHAR half_to_full_katakana(WCHAR ch)
{
    static const WCHAR map[63] = {
        0x3002,0x300C,0x300D,0x3001,0x30FB,0x30F2,0x30A1,0x30A3,
        0x30A5,0x30A7,0x30A9,0x30E3,0x30E5,0x30E7,0x30C3,0x30FC,
        0x30A2,0x30A4,0x30A6,0x30A8,0x30AA,0x30AB,0x30AD,0x30AF,
        0x30B1,0x30B3,0x30B5,0x30B7,0x30B9,0x30BB,0x30BD,0x30BF,
        0x30C1,0x30C4,0x30C6,0x30C8,0x30CA,0x30CB,0x30CC,0x30CD,
        0x30CE,0x30CF,0x30D2,0x30D5,0x30D8,0x30DB,0x30DE,0x30DF,
        0x30E0,0x30E1,0x30E2,0x30E4,0x30E6,0x30E8,0x30E9,0x30EA,
        0x30EB,0x30EC,0x30ED,0x30EF,0x30F3,0x309B,0x309C,
    };
    if (ch >= 0xFF61 && ch <= 0xFF9F) return map[ch - 0xFF61];
    return ch;
}

static void sjis_to_jis(uint8_t s1, uint8_t s2, uint8_t &j1, uint8_t &j2)
{
    uint8_t c1 = (s1 <= 0x9F) ? (uint8_t)(s1 - 0x71) : (uint8_t)(s1 - 0xB1);
    c1 = (uint8_t)((c1 << 1) + 1);
    uint8_t c2 = s2;
    if (c2 > 0x7F) c2--;
    if (c2 >= 0x9E) { c2 -= 0x7D; c1++; }
    else c2 -= 0x1F;
    j1 = c1;
    j2 = c2;
}

static void jis_to_sjis(uint8_t j1, uint8_t j2, uint8_t &s1, uint8_t &s2)
{
    uint8_t c1 = (uint8_t)(((j1 - 1) >> 1) + ((j1 <= 0x5E) ? 0x71 : 0xB1));
    uint8_t c2 = (j1 & 1) ? (uint8_t)(j2 + ((j2 < 0x60) ? 0x1F : 0x20)) : (uint8_t)(j2 + 0x7E);
    s1 = c1;
    s2 = c2;
}

static constexpr size_t MAX_CONV_BYTES = (size_t)INT_MAX;

template <class T> struct mlang_buf {
    T *p_ = nullptr;
    size_t n_ = 0, cap_ = 0;
    mlang_buf() = default;
    ~mlang_buf() { free(p_); }
    mlang_buf(const mlang_buf &) = delete;
    mlang_buf &operator=(const mlang_buf &) = delete;
    void clear() { n_ = 0; }
    T *data() { return p_; }
    const T *data() const { return p_; }
    size_t size() const { return n_; }
    bool empty() const { return n_ == 0; }
    T &operator[](size_t i) { return p_[i]; }
    bool reserve(size_t need)
    {
        if (need <= cap_) return true;
        size_t bytes = 0;
        if (!tt::checked_mul(need, sizeof(T), &bytes)) return false;
        T *q = (T *)realloc(p_, bytes);
        if (!q) return false;
        p_ = q; cap_ = need;
        return true;
    }
    bool resize(size_t need)
    {
        if (!reserve(need)) return false;
        n_ = need;
        return true;
    }
    bool push_back(T v)
    {
        if (n_ == cap_) {
            size_t next = cap_ ? cap_ + cap_ / 2 : 64u;
            if (next <= cap_) next = n_ + 1;
            if (next <= n_ || !reserve(next)) return false;
        }
        p_[n_++] = v;
        return true;
    }
};

static bool encode_iso2022jp(const WCHAR *src, size_t n, mlang_buf<uint8_t> &out)
{
    auto wctomb = k32<int (WINAPI *)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *)>("WideCharToMultiByte");
    out.clear();
    bool in_kanji = false;
    for (size_t i = 0; i < n; i++) {
        WCHAR w = half_to_full_katakana(src[i]);
        if (w < 0x80) {
            if (in_kanji) {
                if (!out.push_back(0x1B) || !out.push_back('(') || !out.push_back('B')) return false;
                in_kanji = false;
            }
            if (!out.push_back((uint8_t)w)) return false;
        } else {
            char sj[4] = {};
            int r = wctomb(932, 0, &w, 1, sj, 4, nullptr, nullptr);
            if (r == 2) {
                uint8_t j1 = 0, j2 = 0;
                sjis_to_jis((uint8_t)sj[0], (uint8_t)sj[1], j1, j2);
                if (!in_kanji) {
                    if (!out.push_back(0x1B) || !out.push_back('$') || !out.push_back('B')) return false;
                    in_kanji = true;
                }
                if (!out.push_back(j1) || !out.push_back(j2)) return false;
            } else {
                if (in_kanji) {
                    if (!out.push_back(0x1B) || !out.push_back('(') || !out.push_back('B')) return false;
                    in_kanji = false;
                }
                if (!out.push_back(r == 1 ? (uint8_t)sj[0] : (uint8_t)'?')) return false;
            }
        }
    }
    if (in_kanji && (!out.push_back(0x1B) || !out.push_back('(') || !out.push_back('B'))) return false;
    return true;
}

static bool decode_iso2022jp(const uint8_t *src, size_t n, mlang_buf<WCHAR> &out)
{
    auto mbtowc = k32<int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int)>("MultiByteToWideChar");
    out.clear();
    mlang_buf<uint8_t> sjis;
    if (!sjis.reserve(n)) return false;
    bool in_kanji = false;
    for (size_t i = 0; i < n; ) {
        if (src[i] == 0x1B && i + 2 < n) {
            if (src[i + 1] == '$' && (src[i + 2] == 'B' || src[i + 2] == '@')) { in_kanji = true; i += 3; continue; }
            if (src[i + 1] == '(' && (src[i + 2] == 'B' || src[i + 2] == 'J' || src[i + 2] == 'H')) { in_kanji = false; i += 3; continue; }
        }
        if (in_kanji && i + 1 < n) {
            uint8_t s1 = 0, s2 = 0;
            jis_to_sjis(src[i], src[i + 1], s1, s2);
            if (!sjis.push_back(s1) || !sjis.push_back(s2)) return false;
            i += 2;
        } else {
            if (!sjis.push_back(src[i++])) return false;
        }
    }
    if (sjis.empty()) return true;
    int need = mbtowc(932, 0, (const char *)sjis.data(), (int)sjis.size(), nullptr, 0);
    if (need > 0) {
        if (!out.resize((size_t)need)) return false;
        mbtowc(932, 0, (const char *)sjis.data(), (int)sjis.size(), out.data(), need);
    }
    return true;
}

static bool encode_eucjp(const WCHAR *src, size_t n, mlang_buf<uint8_t> &out)
{
    auto wctomb = k32<int (WINAPI *)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *)>("WideCharToMultiByte");
    out.clear();
    for (size_t i = 0; i < n; i++) {
        WCHAR w = src[i];
        if (w < 0x80) {
            if (!out.push_back((uint8_t)w)) return false;
        } else {
            char sj[4] = {};
            int r = wctomb(932, 0, &w, 1, sj, 4, nullptr, nullptr);
            if (r == 1 && (uint8_t)sj[0] >= 0xA1 && (uint8_t)sj[0] <= 0xDF) {
                if (!out.push_back(0x8E) || !out.push_back((uint8_t)sj[0])) return false;
            } else if (r == 2) {
                uint8_t j1 = 0, j2 = 0;
                sjis_to_jis((uint8_t)sj[0], (uint8_t)sj[1], j1, j2);
                if (!out.push_back((uint8_t)(j1 | 0x80)) || !out.push_back((uint8_t)(j2 | 0x80))) return false;
            } else {
                if (!out.push_back(r == 1 ? (uint8_t)sj[0] : (uint8_t)'?')) return false;
            }
        }
    }
    return true;
}

static bool decode_eucjp(const uint8_t *src, size_t n, mlang_buf<WCHAR> &out)
{
    auto mbtowc = k32<int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int)>("MultiByteToWideChar");
    out.clear();
    mlang_buf<uint8_t> sjis;
    if (!sjis.reserve(n)) return false;
    for (size_t i = 0; i < n; ) {
        uint8_t b = src[i];
        if (b < 0x80) {
            if (!sjis.push_back(b)) return false;
            i++;
        } else if (b == 0x8E && i + 1 < n) {
            if (!sjis.push_back(src[i + 1])) return false;
            i += 2;
        } else if (b >= 0xA1 && b <= 0xFE && i + 1 < n && src[i + 1] >= 0xA1 && src[i + 1] <= 0xFE) {
            uint8_t s1 = 0, s2 = 0;
            jis_to_sjis((uint8_t)(b & 0x7F), (uint8_t)(src[i + 1] & 0x7F), s1, s2);
            if (!sjis.push_back(s1) || !sjis.push_back(s2)) return false;
            i += 2;
        } else {
            if (!sjis.push_back('?')) return false;
            i++;
        }
    }
    if (sjis.empty()) return true;
    int need = mbtowc(932, 0, (const char *)sjis.data(), (int)sjis.size(), nullptr, 0);
    if (need > 0) {
        if (!out.resize((size_t)need)) return false;
        mbtowc(932, 0, (const char *)sjis.data(), (int)sjis.size(), out.data(), need);
    }
    return true;
}

static UINT detect_japanese_cp(const uint8_t *src, size_t n)
{
    for (size_t i = 0; i + 2 < n; i++) {
        if (src[i] == 0x1B && ((src[i + 1] == '$' && (src[i + 2] == 'B' || src[i + 2] == '@')) ||
                               (src[i + 1] == '(' && (src[i + 2] == 'B' || src[i + 2] == 'J'))))
            return 50220;
    }
    /* Distinguish Shift-JIS vs EUC-JP: SJIS lead bytes 0x81..0x9F (except 0x8E) or trail 0x40..0x7E. */
    for (size_t i = 0; i < n; i++) {
        uint8_t b = src[i];
        if (b >= 0x81 && b <= 0x9F && b != 0x8E) return 932;
        if (b >= 0xA1 && b <= 0xFE && i + 1 < n && src[i + 1] >= 0x40 && src[i + 1] <= 0x9E) return 932;
    }
    for (size_t i = 0; i + 1 < n; i++) {
        if ((src[i] == 0x8E && src[i + 1] >= 0xA1 && src[i + 1] <= 0xDF) ||
            (src[i] >= 0xA1 && src[i] <= 0xFE && src[i + 1] >= 0xA1 && src[i + 1] <= 0xFE))
            return 51932;
    }
    return 932;
}

/* ================================================================== Core conversion engine */

static bool cp_is_supported(UINT cp)
{
    if (cp == 0) cp = k32<UINT (WINAPI *)(void)>("GetACP")();
    if (cp == CP_UNICODE_ || cp == 1201 || cp == 65001 || cp == 65000 ||
        cp == 50220 || cp == 50221 || cp == 50222 || cp == 51932 || cp == 50932)
        return true;
    return k32<BOOL (WINAPI *)(UINT)>("IsValidCodePage")(cp) != FALSE;
}

static HRESULT mb_to_u16_vec(UINT cp, const char *src, size_t len, mlang_buf<WCHAR> &out)
{
    if (cp == 0) cp = k32<UINT (WINAPI *)(void)>("GetACP")();
    out.clear();
    if (!len) return S_OK;
    if (len > MAX_CONV_BYTES) return E_OUTOFMEMORY;
    if (cp == CP_UNICODE_) {
        size_t nw = len / 2;
        if (!out.resize(nw)) return E_OUTOFMEMORY;
        if (nw) memcpy(out.data(), src, nw * 2);
        return S_OK;
    }
    if (cp == 1201) {
        size_t nw = len / 2;
        if (!out.resize(nw)) return E_OUTOFMEMORY;
        for (size_t i = 0; i < nw; i++)
            out[i] = (WCHAR)(((uint8_t)src[2 * i] << 8) | (uint8_t)src[2 * i + 1]);
        return S_OK;
    }
    if (cp == 50932) cp = detect_japanese_cp((const uint8_t *)src, len);
    if (cp == 50220 || cp == 50221 || cp == 50222)
        return decode_iso2022jp((const uint8_t *)src, len, out) ? S_OK : E_OUTOFMEMORY;
    if (cp == 51932)
        return decode_eucjp((const uint8_t *)src, len, out) ? S_OK : E_OUTOFMEMORY;
    auto mbtowc = k32<int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int)>("MultiByteToWideChar");
    int need = mbtowc(cp, 0, src, (int)len, nullptr, 0);
    if (need <= 0) return E_FAIL;
    if (!out.resize((size_t)need)) return E_OUTOFMEMORY;
    return mbtowc(cp, 0, src, (int)len, out.data(), need) > 0 ? S_OK : E_FAIL;
}

static HRESULT u16_to_mb_vec(UINT cp, const WCHAR *src, size_t len, mlang_buf<uint8_t> &out)
{
    if (cp == 0) cp = k32<UINT (WINAPI *)(void)>("GetACP")();
    out.clear();
    if (!len) return S_OK;
    size_t in_bytes = 0;
    if (!tt::checked_mul(len, sizeof(WCHAR), &in_bytes)) return E_OUTOFMEMORY;
    if (cp == CP_UNICODE_) {
        if (!out.resize(in_bytes)) return E_OUTOFMEMORY;
        memcpy(out.data(), src, in_bytes);
        return S_OK;
    }
    if (cp == 1201) {
        if (!out.resize(in_bytes)) return E_OUTOFMEMORY;
        for (size_t i = 0; i < len; i++) {
            out[2 * i]     = (uint8_t)(src[i] >> 8);
            out[2 * i + 1] = (uint8_t)(src[i] & 0xFF);
        }
        return S_OK;
    }
    if (cp == 50220 || cp == 50221 || cp == 50222)
        return encode_iso2022jp(src, len, out) ? S_OK : E_OUTOFMEMORY;
    if (cp == 51932)
        return encode_eucjp(src, len, out) ? S_OK : E_OUTOFMEMORY;
    auto wctomb = k32<int (WINAPI *)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *)>("WideCharToMultiByte");
    int need = wctomb(cp, 0, src, (int)len, nullptr, 0, nullptr, nullptr);
    if (need <= 0) return E_FAIL;
    if (!out.resize((size_t)need)) return E_OUTOFMEMORY;
    return wctomb(cp, 0, src, (int)len, (char *)out.data(), need, nullptr, nullptr) > 0 ? S_OK : E_FAIL;
}

static bool probe_utf16_bytes_len(const char *src, size_t *out_bytes)
{
    size_t wlen = 0;
    if (!tt_safe_cwcsnlen((const WCHAR *)src, (size_t)(INT_MAX / 2), &wlen)) return false;
    *out_bytes = wlen * 2;
    return true;
}

static HRESULT convert_mb_to_unicode(DWORD *pdwMode, DWORD enc, const char *src, int *psrc_len,
                                     WCHAR *dst, int *pdst_len)
{
    (void)pdwMode;
    if (psrc_len && !tt_mem_writable(psrc_len, sizeof *psrc_len)) return E_POINTER;
    if (pdst_len && !tt_mem_writable(pdst_len, sizeof *pdst_len)) return E_POINTER;
    if (!src) {
        if (psrc_len) *psrc_len = 0;
        if (pdst_len) *pdst_len = 0;
        return E_FAIL;
    }
    if (!pdst_len) return S_OK;

    int slen = psrc_len ? *psrc_len : -1;
    if (slen < 0) {
        size_t n = 0;
        if (enc == CP_UNICODE_ || enc == 1201) {
            if (!probe_utf16_bytes_len(src, &n)) return E_POINTER;
        } else {
            if (!tt_safe_cstrnlen(src, (size_t)INT_MAX, &n)) return E_POINTER;
        }
        slen = (int)n;
    } else if (slen > 0) {
        if (!tt_mem_readable(src, (size_t)slen)) return E_POINTER;
    }
    if (slen == 0) {
        if (psrc_len) *psrc_len = 0;
        *pdst_len = 0;
        return S_OK;
    }
    if (!cp_is_supported(enc)) return S_FALSE;

    mlang_buf<WCHAR> tmp;
    HRESULT chr = mb_to_u16_vec(enc, src, (size_t)slen, tmp);
    if (chr < 0) return chr;
    if (tmp.size() > (size_t)INT_MAX) return E_OUTOFMEMORY;

    int dcap = *pdst_len;
    if (!dst || dcap == 0) {
        if (psrc_len) *psrc_len = slen;
        *pdst_len = (int)tmp.size();
        return S_OK;
    }
    if (dcap < 0) return E_INVALIDARG;
    size_t write_n = tmp.size() > (size_t)dcap ? (size_t)dcap : tmp.size();
    size_t write_bytes = 0;
    if (!tt::checked_mul(write_n, sizeof(WCHAR), &write_bytes) || !tt_mem_writable(dst, write_bytes))
        return E_POINTER;
    if (tmp.size() > (size_t)dcap) {
        /* Win11: fill partial output up to dcap, zero out counts, return E_FAIL. */
        if (write_bytes) memcpy(dst, tmp.data(), write_bytes);
        if (psrc_len) *psrc_len = 0;
        *pdst_len = 0;
        return E_FAIL;
    }
    if (write_bytes) memcpy(dst, tmp.data(), write_bytes);
    if (psrc_len) *psrc_len = slen;
    *pdst_len = (int)tmp.size();
    return S_OK;
}

static HRESULT convert_unicode_to_mb(DWORD *pdwMode, DWORD enc, const WCHAR *src, int *psrc_len,
                                     char *dst, int *pdst_len)
{
    (void)pdwMode;
    if (psrc_len && !tt_mem_writable(psrc_len, sizeof *psrc_len)) return E_POINTER;
    if (pdst_len && !tt_mem_writable(pdst_len, sizeof *pdst_len)) return E_POINTER;
    if (!src) {
        if (psrc_len) *psrc_len = 0;
        if (pdst_len) *pdst_len = 0;
        return E_FAIL;
    }
    if (!pdst_len) return S_OK;

    int slen = psrc_len ? *psrc_len : -1;
    if (slen < 0) {
        size_t n = 0;
        if (!tt_safe_cwcsnlen(src, (size_t)INT_MAX, &n)) return E_POINTER;
        slen = (int)n;
    } else if (slen > 0) {
        size_t sbytes = 0;
        if (!tt::checked_mul((size_t)slen, sizeof(WCHAR), &sbytes) || !tt_mem_readable(src, sbytes))
            return E_POINTER;
    }
    if (slen == 0) {
        if (psrc_len) *psrc_len = 0;
        *pdst_len = 0;
        return S_OK;
    }
    if (!cp_is_supported(enc)) return S_FALSE;

    mlang_buf<uint8_t> tmp;
    HRESULT chr = u16_to_mb_vec(enc, src, (size_t)slen, tmp);
    if (chr < 0) return chr;
    if (tmp.size() > (size_t)INT_MAX) return E_OUTOFMEMORY;

    int dcap = *pdst_len;
    if (!dst || dcap == 0) {
        if (psrc_len) *psrc_len = slen;
        *pdst_len = (int)tmp.size();
        return S_OK;
    }
    if (dcap < 0) return E_INVALIDARG;
    size_t write_n = tmp.size() > (size_t)dcap ? (size_t)dcap : tmp.size();
    if (write_n && !tt_mem_writable(dst, write_n)) return E_POINTER;
    if (tmp.size() > (size_t)dcap) {
        if (write_n) memcpy(dst, tmp.data(), write_n);
        if (psrc_len) *psrc_len = 0;
        *pdst_len = 0;
        return E_FAIL;
    }
    if (write_n) memcpy(dst, tmp.data(), write_n);
    if (psrc_len) *psrc_len = slen;
    *pdst_len = (int)tmp.size();
    return S_OK;
}

static HRESULT convert_inet_string(DWORD *pdwMode, DWORD src_enc, DWORD dst_enc,
                                   const char *src, int *psrc_len, char *dst, int *pdst_len)
{
    (void)pdwMode;
    if (psrc_len && !tt_mem_writable(psrc_len, sizeof *psrc_len)) return E_POINTER;
    if (pdst_len && !tt_mem_writable(pdst_len, sizeof *pdst_len)) return E_POINTER;
    if (!src) {
        if (psrc_len) *psrc_len = 0;
        if (pdst_len) *pdst_len = 0;
        return E_FAIL;
    }
    if (!pdst_len) return S_OK;
    int slen = psrc_len ? *psrc_len : -1;
    if (slen < 0) {
        size_t n = 0;
        if (src_enc == CP_UNICODE_ || src_enc == 1201) {
            if (!probe_utf16_bytes_len(src, &n)) return E_POINTER;
        } else {
            if (!tt_safe_cstrnlen(src, (size_t)INT_MAX, &n)) return E_POINTER;
        }
        slen = (int)n;
    } else if (slen > 0) {
        if (!tt_mem_readable(src, (size_t)slen)) return E_POINTER;
    }
    if (slen == 0) { if (psrc_len) *psrc_len = 0; *pdst_len = 0; return S_OK; }
    if (!cp_is_supported(src_enc) || !cp_is_supported(dst_enc)) return S_FALSE;

    mlang_buf<WCHAR> wide;
    HRESULT chr = mb_to_u16_vec(src_enc, src, (size_t)slen, wide);
    if (chr < 0) return chr;
    mlang_buf<uint8_t> out;
    chr = u16_to_mb_vec(dst_enc, wide.data(), wide.size(), out);
    if (chr < 0) return chr;
    if (out.size() > (size_t)INT_MAX) return E_OUTOFMEMORY;

    int dcap = *pdst_len;
    if (!dst || dcap == 0) {
        if (psrc_len) *psrc_len = slen;
        *pdst_len = (int)out.size();
        return S_OK;
    }
    if (dcap < 0) return E_INVALIDARG;
    size_t write_n = out.size() > (size_t)dcap ? (size_t)dcap : out.size();
    if (write_n && !tt_mem_writable(dst, write_n)) return E_POINTER;
    if (out.size() > (size_t)dcap) {
        if (write_n) memcpy(dst, out.data(), write_n);
        if (psrc_len) *psrc_len = 0;
        *pdst_len = 0;
        return E_FAIL;
    }
    if (write_n) memcpy(dst, out.data(), write_n);
    if (psrc_len) *psrc_len = slen;
    *pdst_len = (int)out.size();
    return S_OK;
}

/* ================================================================== FontLink core & global cache */

static DWORD char_codepages_mask(WCHAR ch)
{
    auto wctomb = k32<int (WINAPI *)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *)>("WideCharToMultiByte");
    DWORD mask = 0;
    for (const auto &e : kFsCpBits) {
        char buf[4];
        BOOL used_def = FALSE;
        /* WC_NO_BEST_FIT_CHARS (0x400) ensures exact round-trip membership in each Windows codepage. */
        int r = wctomb(e.cp, 0x00000400u, &ch, 1, buf, sizeof buf, nullptr, &used_def);
        if (r > 0 && !used_def) mask |= e.bit;
    }
    return mask;
}

static HRESULT impl_codepage_to_codepages(UINT cp, DWORD *out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_INVALIDARG;
    *out = 0;
    for (const auto &e : kFsCpBits) {
        if (e.cp == cp) { *out = e.bit; return S_OK; }
    }
    return E_FAIL;
}

static HRESULT impl_codepages_to_codepage(DWORD dwCodePages, UINT uDefaultCodePage, UINT *puCodePage)
{
    if (!puCodePage || !tt_mem_writable(puCodePage, sizeof *puCodePage)) return E_INVALIDARG;
    *puCodePage = 0;
    if (!dwCodePages) return E_FAIL;
    DWORD def_bit = 0;
    if (impl_codepage_to_codepages(uDefaultCodePage, &def_bit) == S_OK && (dwCodePages & def_bit)) {
        *puCodePage = uDefaultCodePage;
        return S_OK;
    }
    for (const auto &e : kFsCpBits) {
        if (dwCodePages & e.bit) { *puCodePage = e.cp; return S_OK; }
    }
    return E_FAIL;
}

static HRESULT impl_get_str_codepages(const WCHAR *pszSrc, LONG cchSrc, DWORD dwPriorityCodePages,
                                      DWORD *pdwCodePages, LONG *pcchCodePages)
{
    if (pdwCodePages && !tt_mem_writable(pdwCodePages, sizeof *pdwCodePages)) return E_POINTER;
    if (pcchCodePages && !tt_mem_writable(pcchCodePages, sizeof *pcchCodePages)) return E_POINTER;
    if (pdwCodePages) *pdwCodePages = 0;
    if (pcchCodePages) *pcchCodePages = 0;
    if (!pszSrc || cchSrc <= 0) return E_INVALIDARG;
    size_t sbytes = 0;
    if (!tt::checked_mul((size_t)cchSrc, sizeof(WCHAR), &sbytes) || !tt_mem_readable(pszSrc, sbytes))
        return E_INVALIDARG;

    DWORD mask = char_codepages_mask(pszSrc[0]);
    bool prio_hit = (mask & dwPriorityCodePages) != 0;
    LONG count = 1;
    for (; count < cchSrc; count++) {
        DWORD c = char_codepages_mask(pszSrc[count]);
        if (prio_hit) {
            if ((mask & c & dwPriorityCodePages) == 0) break;
            mask &= c;
        } else {
            if ((c & dwPriorityCodePages) != 0) break;
            if ((mask & c) == 0) break;
            mask &= c;
        }
    }
    if (pdwCodePages) *pdwCodePages = mask;
    if (pcchCodePages) *pcchCodePages = count;
    return S_OK;
}

struct MappedFontEntry {
    LOGFONTW_ src_lf;
    DWORD codepage_bit;
    HFONT hfont;
    LONG refs;
};

static pthread_mutex_t g_font_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<MappedFontEntry> g_font_cache;
static constexpr size_t MAX_ZERO_REF_FONTS = 64;

static bool is_valid_hdc(HDC hdc)
{
    if (!hdc) return false;
    return gdi<DWORD (WINAPI *)(HGDIOBJ)>("GetObjectType")(hdc) != 0;
}

static HRESULT impl_get_font_codepages(HDC hdc, HFONT hfont, DWORD *out)
{
    if (out && !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    if (out) *out = 0;
    if (!hdc || !hfont || !is_valid_hdc(hdc)) return E_FAIL;
    if (gdi<DWORD (WINAPI *)(HGDIOBJ)>("GetObjectType")(hfont) != 6 /* OBJ_FONT */) return E_FAIL;
    if (!out) return S_OK;

    auto sel = gdi<HGDIOBJ (WINAPI *)(HDC, HGDIOBJ)>("SelectObject");
    auto gtci = gdi<int (WINAPI *)(HDC, FONTSIGNATURE_ *, DWORD)>("GetTextCharsetInfo");
    HGDIOBJ old = sel(hdc, hfont);
    if (!old) return E_FAIL;
    FONTSIGNATURE_ fs = {};
    gtci(hdc, &fs, 0);
    sel(hdc, old);
    *out = fs.fsCsb[0];
    return S_OK;
}

static HRESULT impl_map_font_common(HDC hdc, DWORD dwCodePages, HFONT hSrcFont, HFONT *phDestFont)
{
    if (!hdc || !hSrcFont || !is_valid_hdc(hdc)) return E_FAIL;
    LOGFONTW_ lf = {};
    if (gdi<int (WINAPI *)(HGDIOBJ, int, void *)>("GetObjectW")(hSrcFont, (int)sizeof lf, &lf) == 0)
        return E_FAIL;

    /* Pick first matching target bit from dwCodePages. */
    const FsCpBit *chosen = nullptr;
    for (const auto &e : kFsCpBits) {
        if (dwCodePages & e.bit) { chosen = &e; break; }
    }
    if (!chosen) return E_FAIL;
    if (!phDestFont) return S_OK;
    if (!tt_mem_writable(phDestFont, sizeof *phDestFont)) return E_POINTER;

    HFONT hit = nullptr;
    {
        tt::ScopedLock l(g_font_lock);
        for (auto &entry : g_font_cache) {
            if (entry.codepage_bit == chosen->bit &&
                entry.src_lf.lfHeight == lf.lfHeight &&
                entry.src_lf.lfWeight == lf.lfWeight &&
                entry.src_lf.lfItalic == lf.lfItalic &&
                entry.src_lf.lfUnderline == lf.lfUnderline &&
                entry.src_lf.lfStrikeOut == lf.lfStrikeOut &&
                entry.src_lf.lfEscapement == lf.lfEscapement &&
                entry.src_lf.lfOrientation == lf.lfOrientation) {
                entry.refs++;
                hit = entry.hfont;
                break;
            }
        }
    }
    if (hit) {
        *phDestFont = hit;
        return S_OK;
    }

    LOGFONTW_ mapped = lf;
    mapped.lfCharSet = chosen->charset;
    mapped.lfFaceName[0] = 0; /* let GDI pick an installed font whose OS/2 signature covers chosen->charset */
    HFONT nf = gdi<HFONT (WINAPI *)(const LOGFONTW_ *)>("CreateFontIndirectW")(&mapped);
    if (!nf) return E_FAIL;

    std::vector<HFONT> evict;
    {
        tt::ScopedLock l(g_font_lock);
        /* Re-check in case another thread raced and cached the same mapping. */
        for (auto &entry : g_font_cache) {
            if (entry.codepage_bit == chosen->bit &&
                entry.src_lf.lfHeight == lf.lfHeight &&
                entry.src_lf.lfWeight == lf.lfWeight &&
                entry.src_lf.lfItalic == lf.lfItalic &&
                entry.src_lf.lfUnderline == lf.lfUnderline &&
                entry.src_lf.lfStrikeOut == lf.lfStrikeOut &&
                entry.src_lf.lfEscapement == lf.lfEscapement &&
                entry.src_lf.lfOrientation == lf.lfOrientation) {
                entry.refs++;
                hit = entry.hfont;
                evict.push_back(nf);
                break;
            }
        }
        if (!hit) {
            size_t zero_refs = 0;
            for (const auto &entry : g_font_cache) if (entry.refs == 0) zero_refs++;
            while (zero_refs >= MAX_ZERO_REF_FONTS) {
                bool removed = false;
                for (size_t i = 0; i < g_font_cache.size(); i++) {
                    if (g_font_cache[i].refs == 0) {
                        evict.push_back(g_font_cache[i].hfont);
                        g_font_cache.erase(g_font_cache.begin() + (ptrdiff_t)i);
                        zero_refs--;
                        removed = true;
                        break;
                    }
                }
                if (!removed) break;
            }
            g_font_cache.push_back({ lf, chosen->bit, nf, 1 });
            hit = nf;
        }
    }
    if (!evict.empty()) {
        auto del = gdi<BOOL (WINAPI *)(HGDIOBJ)>("DeleteObject");
        for (HFONT f : evict) del(f);
    }
    *phDestFont = hit;
    return S_OK;
}

static HRESULT impl_release_font(HFONT hfont)
{
    if (!hfont) return E_FAIL;
    tt::ScopedLock l(g_font_lock);
    for (auto &entry : g_font_cache) {
        if (entry.hfont == hfont) {
            if (entry.refs > 0) entry.refs--;
            return S_OK;
        }
    }
    return E_FAIL;
}

static HRESULT impl_reset_font_mapping()
{
    std::vector<HFONT> to_delete;
    {
        tt::ScopedLock l(g_font_lock);
        for (auto &entry : g_font_cache) to_delete.push_back(entry.hfont);
        g_font_cache.clear();
    }
    auto del = gdi<BOOL (WINAPI *)(HGDIOBJ)>("DeleteObject");
    for (HFONT f : to_delete) del(f);
    return S_OK;
}

/* ================================================================== Enumerators */

class EnumCodePageObj final : public tt::Com<EnumCodePageObj, IEnumCodePage> {
    std::vector<MIMECPINFO_> items_;
    size_t pos_ = 0;

public:
    explicit EnumCodePageObj(std::vector<MIMECPINFO_> items, size_t pos = 0)
        : items_(std::move(items)), pos_(pos) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumCodePage }); }

    HRESULT WINAPI Clone(IEnumCodePage **ppEnum) override
    {
        if (!probe_out(ppEnum)) return E_POINTER;
        auto *c = new (std::nothrow) EnumCodePageObj(items_, pos_);
        if (!c) return E_OUTOFMEMORY;
        *ppEnum = c;
        return S_OK;
    }

    HRESULT WINAPI Next(ULONG celt, MIMECPINFO_ *rgelt, ULONG *pceltFetched) override
    {
        if (!rgelt) return E_FAIL;
        if (pceltFetched && !tt_mem_writable(pceltFetched, sizeof *pceltFetched)) return E_POINTER;
        if (celt == 0) { if (pceltFetched) *pceltFetched = 0; return S_FALSE; }
        size_t avail = items_.size() - pos_;
        size_t take = (size_t)celt < avail ? (size_t)celt : avail;
        size_t bytes = 0;
        if (take && (!tt::checked_mul(take, sizeof *rgelt, &bytes) || !tt_mem_writable(rgelt, bytes)))
            return E_POINTER;
        for (size_t i = 0; i < take; i++) rgelt[i] = items_[pos_++];
        if (pceltFetched) *pceltFetched = (ULONG)take;
        return take > 0 ? S_OK : S_FALSE;
    }

    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        if (celt > items_.size() - pos_) { pos_ = items_.size(); return S_FALSE; }
        pos_ += celt;
        return S_OK;
    }
};

class EnumRfc1766Obj final : public tt::Com<EnumRfc1766Obj, IEnumRfc1766> {
    std::vector<RFC1766INFO_> items_;
    size_t pos_ = 0;

public:
    explicit EnumRfc1766Obj(std::vector<RFC1766INFO_> items, size_t pos = 0)
        : items_(std::move(items)), pos_(pos) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumRfc1766 }); }

    HRESULT WINAPI Clone(IEnumRfc1766 **ppEnum) override
    {
        if (!probe_out(ppEnum)) return E_POINTER;
        auto *c = new (std::nothrow) EnumRfc1766Obj(items_, pos_);
        if (!c) return E_OUTOFMEMORY;
        *ppEnum = c;
        return S_OK;
    }

    HRESULT WINAPI Next(ULONG celt, RFC1766INFO_ *rgelt, ULONG *pceltFetched) override
    {
        if (!rgelt) return E_FAIL;
        if (pceltFetched && !tt_mem_writable(pceltFetched, sizeof *pceltFetched)) return E_POINTER;
        if (celt == 0) { if (pceltFetched) *pceltFetched = 0; return S_FALSE; }
        size_t avail = items_.size() - pos_;
        size_t take = (size_t)celt < avail ? (size_t)celt : avail;
        size_t bytes = 0;
        if (take && (!tt::checked_mul(take, sizeof *rgelt, &bytes) || !tt_mem_writable(rgelt, bytes)))
            return E_POINTER;
        for (size_t i = 0; i < take; i++) rgelt[i] = items_[pos_++];
        if (pceltFetched) *pceltFetched = (ULONG)take;
        return take > 0 ? S_OK : S_FALSE;
    }

    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        if (celt > items_.size() - pos_) { pos_ = items_.size(); return S_FALSE; }
        pos_ += celt;
        return S_OK;
    }
};

class EnumScriptObj final : public tt::Com<EnumScriptObj, IEnumScript> {
    std::vector<SCRIPTINFO_> items_;
    size_t pos_ = 0;

public:
    explicit EnumScriptObj(std::vector<SCRIPTINFO_> items, size_t pos = 0)
        : items_(std::move(items)), pos_(pos) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumScript }); }

    HRESULT WINAPI Clone(IEnumScript **ppEnum) override
    {
        if (!probe_out(ppEnum)) return E_POINTER;
        auto *c = new (std::nothrow) EnumScriptObj(items_, pos_);
        if (!c) return E_OUTOFMEMORY;
        *ppEnum = c;
        return S_OK;
    }

    HRESULT WINAPI Next(ULONG celt, SCRIPTINFO_ *rgelt, ULONG *pceltFetched) override
    {
        if (!rgelt) return E_FAIL;
        if (pceltFetched && !tt_mem_writable(pceltFetched, sizeof *pceltFetched)) return E_POINTER;
        if (celt == 0) { if (pceltFetched) *pceltFetched = 0; return S_FALSE; }
        size_t avail = items_.size() - pos_;
        size_t take = (size_t)celt < avail ? (size_t)celt : avail;
        size_t bytes = 0;
        if (take && (!tt::checked_mul(take, sizeof *rgelt, &bytes) || !tt_mem_writable(rgelt, bytes)))
            return E_POINTER;
        for (size_t i = 0; i < take; i++) rgelt[i] = items_[pos_++];
        if (pceltFetched) *pceltFetched = (ULONG)take;
        return take > 0 ? S_OK : S_FALSE;
    }

    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        if (celt > items_.size() - pos_) { pos_ = items_.size(); return S_FALSE; }
        pos_ += celt;
        return S_OK;
    }
};

/* ================================================================== IMLangConvertCharset & IMLangString */

class MLangConvertCharsetObj final : public tt::Com<MLangConvertCharsetObj, IMLangConvertCharset> {
    UINT src_cp_ = 0;
    UINT dst_cp_ = 0;
    DWORD prop_ = 0;
    DWORD mode_ = 0;

public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMLangConvertCharset }); }

    HRESULT WINAPI Initialize(UINT uiSrcCodePage, UINT uiDstCodePage, DWORD dwProperty) override
    {
        src_cp_ = uiSrcCodePage;
        dst_cp_ = uiDstCodePage;
        prop_ = dwProperty;
        mode_ = 0;
        /* Win11 returns S_FALSE when CP_ACP (0) or an unsupported codepage is requested, while storing the fields. */
        if (uiSrcCodePage == 0 || uiDstCodePage == 0 ||
            !cp_is_supported(uiSrcCodePage) || !cp_is_supported(uiDstCodePage))
            return S_FALSE;
        return S_OK;
    }

    HRESULT WINAPI GetSourceCodePage(UINT *puiSrcCodePage) override
    {
        if (!puiSrcCodePage || !tt_mem_writable(puiSrcCodePage, sizeof *puiSrcCodePage)) return E_INVALIDARG;
        *puiSrcCodePage = src_cp_;
        return S_OK;
    }

    HRESULT WINAPI GetDestinationCodePage(UINT *puiDstCodePage) override
    {
        if (!puiDstCodePage || !tt_mem_writable(puiDstCodePage, sizeof *puiDstCodePage)) return E_INVALIDARG;
        *puiDstCodePage = dst_cp_;
        return S_OK;
    }

    HRESULT WINAPI GetProperty(DWORD *pdwProperty) override
    {
        if (!pdwProperty || !tt_mem_writable(pdwProperty, sizeof *pdwProperty)) return E_INVALIDARG;
        *pdwProperty = prop_;
        return S_OK;
    }

    HRESULT WINAPI DoConversion(BYTE *pSrcStr, UINT *pcSrcSize, BYTE *pDstStr, UINT *pcDstSize) override
    {
        return convert_inet_string(&mode_, src_cp_, dst_cp_, (const char *)pSrcStr,
                                   (int *)pcSrcSize, (char *)pDstStr, (int *)pcDstSize);
    }

    HRESULT WINAPI DoConversionToUnicode(char *pSrcStr, UINT *pcSrcSize, WCHAR *pDstStr, UINT *pcDstSize) override
    {
        return convert_mb_to_unicode(&mode_, src_cp_, pSrcStr, (int *)pcSrcSize, pDstStr, (int *)pcDstSize);
    }

    HRESULT WINAPI DoConversionFromUnicode(WCHAR *pSrcStr, UINT *pcSrcSize, char *pDstStr, UINT *pcDstSize) override
    {
        return convert_unicode_to_mb(&mode_, dst_cp_, pSrcStr, (int *)pcSrcSize, pDstStr, (int *)pcDstSize);
    }
};

class MLangStringObj final : public tt::Com<MLangStringObj, IMLangStringWStr> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string str_;
    DWORD locale_ = 0x0409;
    std::u16string lock_buf_;
    LONG lock_pos_ = 0;
    LONG lock_len_ = 0;
    bool locked_ = false;
    bool lock_write_ = false;

public:
    ~MLangStringObj() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IMLangString, &IID_IMLangStringWStr });
    }
    HRESULT WINAPI Sync(BOOL) override { return S_OK; }
    HRESULT WINAPI GetLength(LONG *plLen) override
    {
        if (!plLen || !tt_mem_writable(plLen, sizeof *plLen)) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        *plLen = (LONG)str_.size();
        return S_OK;
    }
    HRESULT WINAPI SetWStr(LONG lDestPos, LONG lDestLen, const WCHAR *pszSrc, LONG cchSrc,
                           LONG *pcchActual, LONG *plActualLen) override
    {
        if (pcchActual && !tt_mem_writable(pcchActual, sizeof *pcchActual)) return E_POINTER;
        if (plActualLen && !tt_mem_writable(plActualLen, sizeof *plActualLen)) return E_POINTER;
        if (lDestPos < 0) return E_INVALIDARG;
        std::u16string src;
        if (cchSrc != 0) {
            if (!pszSrc) return E_INVALIDARG;
            if (cchSrc < 0) {
                if (!tt_read_guest_wstr(pszSrc, src)) return E_INVALIDARG;
            } else {
                size_t bytes = 0;
                if (!tt::checked_mul((size_t)cchSrc, sizeof(WCHAR), &bytes) || !tt_mem_readable(pszSrc, bytes))
                    return E_INVALIDARG;
                if (!tt::try_str_reset_resize(src, (size_t)cchSrc)) return E_OUTOFMEMORY;
                memcpy(&src[0], pszSrc, bytes);
            }
        }
        {
            tt::ScopedLock l(lock_);
            if ((size_t)lDestPos > str_.size()) return E_INVALIDARG;
            size_t del_len = (lDestLen < 0 || (size_t)lDestLen > str_.size() - (size_t)lDestPos)
                                 ? (str_.size() - (size_t)lDestPos)
                                 : (size_t)lDestLen;
            size_t new_len = str_.size() - del_len + src.size();
            if (new_len > (size_t)INT32_MAX) return E_OUTOFMEMORY;
            if (!tt::try_str_reserve(str_, new_len)) return E_OUTOFMEMORY;
            str_.replace((size_t)lDestPos, del_len, src);
        }
        LONG actual = (LONG)src.size();
        if (pcchActual) *pcchActual = actual;
        if (plActualLen) *plActualLen = actual;
        return S_OK;
    }
    HRESULT WINAPI SetStrBufW(LONG, LONG, tt::IUnknown *, LONG *pcchActual, LONG *plActualLen) override
    {
        if (pcchActual && tt_mem_writable(pcchActual, sizeof *pcchActual)) *pcchActual = 0;
        if (plActualLen && tt_mem_writable(plActualLen, sizeof *plActualLen)) *plActualLen = 0;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetWStr(LONG lSrcPos, LONG lSrcLen, WCHAR *pszDest, LONG cchDest,
                           LONG *pcchActual, LONG *plActualLen) override
    {
        if (pcchActual && !tt_mem_writable(pcchActual, sizeof *pcchActual)) return E_POINTER;
        if (plActualLen && !tt_mem_writable(plActualLen, sizeof *plActualLen)) return E_POINTER;
        if (lSrcPos < 0 || (pszDest && cchDest < 0)) return E_INVALIDARG;
        std::u16string slice;
        LONG avail = 0;
        {
            tt::ScopedLock l(lock_);
            if ((size_t)lSrcPos > str_.size()) return E_INVALIDARG;
            size_t rem = str_.size() - (size_t)lSrcPos;
            size_t take = (lSrcLen < 0 || (size_t)lSrcLen > rem) ? rem : (size_t)lSrcLen;
            avail = (LONG)take;
            if (pszDest) {
                size_t copy = take < (size_t)cchDest ? take : (size_t)cchDest;
                if (copy) {
                    if (!tt::try_str_reset_resize(slice, copy)) return E_OUTOFMEMORY;
                    memcpy(&slice[0], str_.data() + (size_t)lSrcPos, copy * sizeof(WCHAR));
                }
            }
        }
        if (!pszDest) {
            if (pcchActual) *pcchActual = avail;
            if (plActualLen) *plActualLen = avail;
            return S_OK;
        }
        if (!slice.empty()) {
            size_t bytes = slice.size() * sizeof(WCHAR);
            if (!tt_mem_writable(pszDest, bytes)) return E_POINTER;
            memcpy(pszDest, slice.data(), bytes);
        }
        LONG copied = (LONG)slice.size();
        if (pcchActual) *pcchActual = copied;
        if (plActualLen) *plActualLen = copied;
        return S_OK;
    }
    HRESULT WINAPI GetStrBufW(LONG, LONG, tt::IUnknown **ppDestBuf, LONG *plDestLen) override
    {
        if (ppDestBuf && tt_mem_writable(ppDestBuf, sizeof *ppDestBuf)) *ppDestBuf = nullptr;
        if (plDestLen && tt_mem_writable(plDestLen, sizeof *plDestLen)) *plDestLen = 0;
        return E_NOTIMPL;
    }
    HRESULT WINAPI LockWStr(LONG lSrcPos, LONG lSrcLen, LONG lFlags, LONG cchRequest,
                            WCHAR **ppszDest, LONG *pcchDest, LONG *plDestLen) override
    {
        if (ppszDest && !tt_mem_writable(ppszDest, sizeof *ppszDest)) return E_POINTER;
        if (pcchDest && !tt_mem_writable(pcchDest, sizeof *pcchDest)) return E_POINTER;
        if (plDestLen && !tt_mem_writable(plDestLen, sizeof *plDestLen)) return E_POINTER;
        if (lSrcPos < 0 || cchRequest < 0) return E_INVALIDARG;
        WCHAR *ptr = nullptr;
        LONG out_cap = 0;
        LONG len = 0;
        {
            tt::ScopedLock l(lock_);
            if (locked_ || (size_t)lSrcPos > str_.size()) return E_INVALIDARG;
            size_t rem = str_.size() - (size_t)lSrcPos;
            size_t take = (lSrcLen < 0 || (size_t)lSrcLen > rem) ? rem : (size_t)lSrcLen;
            size_t cap = (lFlags & 2 /* MLSTR_WRITE */) && (size_t)cchRequest > take ? (size_t)cchRequest : take;
            if (!tt::try_str_reset_resize(lock_buf_, cap + 1)) return E_OUTOFMEMORY;
            if (take) memcpy(&lock_buf_[0], str_.data() + (size_t)lSrcPos, take * sizeof(WCHAR));
            lock_buf_[take] = 0;
            lock_pos_ = lSrcPos;
            lock_len_ = (LONG)take;
            locked_ = true;
            lock_write_ = (lFlags & 2) != 0;
            ptr = (WCHAR *)lock_buf_.data();
            out_cap = (LONG)cap;
            len = (LONG)take;
        }
        if (ppszDest) *ppszDest = ptr;
        if (pcchDest) *pcchDest = out_cap;
        if (plDestLen) *plDestLen = len;
        return S_OK;
    }
    HRESULT WINAPI UnlockWStr(const WCHAR *pszSrc, LONG cchSrc, LONG *pcchActual, LONG *plActualLen) override
    {
        if (pcchActual && !tt_mem_writable(pcchActual, sizeof *pcchActual)) return E_POINTER;
        if (plActualLen && !tt_mem_writable(plActualLen, sizeof *plActualLen)) return E_POINTER;
        LONG actual = 0;
        {
            tt::ScopedLock l(lock_);
            if (!locked_) return E_INVALIDARG;
            if (lock_write_ && pszSrc == (const WCHAR *)lock_buf_.data() && cchSrc >= 0) {
                size_t use = (size_t)cchSrc < lock_buf_.size() ? (size_t)cchSrc : (lock_buf_.size() ? lock_buf_.size() - 1 : 0);
                size_t pos = (size_t)lock_pos_ <= str_.size() ? (size_t)lock_pos_ : str_.size();
                size_t del = (size_t)lock_len_ <= str_.size() - pos ? (size_t)lock_len_ : (str_.size() - pos);
                if (!tt::try_str_reserve(str_, str_.size() - del + use)) {
                    locked_ = false;
                    lock_buf_.clear();
                    return E_OUTOFMEMORY;
                }
                str_.replace(pos, del, lock_buf_.data(), use);
                actual = (LONG)use;
            } else {
                actual = lock_len_;
            }
            locked_ = false;
            lock_write_ = false;
            lock_buf_.clear();
        }
        if (pcchActual) *pcchActual = actual;
        if (plActualLen) *plActualLen = actual;
        return S_OK;
    }
    HRESULT WINAPI SetLocale(LONG lDestPos, LONG lDestLen, DWORD locale) override
    {
        if (lDestPos < 0) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        if ((size_t)lDestPos > str_.size()) return E_INVALIDARG;
        (void)lDestLen;
        locale_ = locale;
        return S_OK;
    }
    HRESULT WINAPI GetLocale(LONG lSrcPos, LONG lSrcMaxLen, DWORD *plocale,
                             LONG *plLocalePos, LONG *plLocaleLen) override
    {
        if (plocale && !tt_mem_writable(plocale, sizeof *plocale)) return E_POINTER;
        if (plLocalePos && !tt_mem_writable(plLocalePos, sizeof *plLocalePos)) return E_POINTER;
        if (plLocaleLen && !tt_mem_writable(plLocaleLen, sizeof *plLocaleLen)) return E_POINTER;
        if (lSrcPos < 0) return E_INVALIDARG;
        DWORD loc = 0;
        LONG avail = 0;
        {
            tt::ScopedLock l(lock_);
            if ((size_t)lSrcPos > str_.size()) return E_INVALIDARG;
            size_t rem = str_.size() - (size_t)lSrcPos;
            avail = (LONG)((lSrcMaxLen < 0 || (size_t)lSrcMaxLen > rem) ? rem : (size_t)lSrcMaxLen);
            loc = locale_;
        }
        if (plocale) *plocale = loc;
        if (plLocalePos) *plLocalePos = lSrcPos;
        if (plLocaleLen) *plLocaleLen = avail;
        return S_OK;
    }
    HRESULT WINAPI SetMLStr(LONG lDestPos, LONG lDestLen, tt::IUnknown *pSrcMLStr, LONG lSrcPos, LONG lSrcLen) override
    {
        if (!pSrcMLStr || lDestPos < 0 || lSrcPos < 0) return E_INVALIDARG;
        if (!tt_probe_com_slots(pSrcMLStr, { 0, 1, 2 })) return E_INVALIDARG;
        AddRef();
        tt::UnwindUndo self_u(this, [](void *p) { static_cast<MLangStringObj *>(p)->Release(); }, false);
        IMLangStringWStr *src_w = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = pSrcMLStr->QueryInterface(IID_IMLangStringWStr, (void **)&src_w); }
        if (hr < 0 || !src_w) { self_u.end(); Release(); return hr < 0 ? hr : E_NOINTERFACE; }
        tt::UnwindUndo sw_u(src_w, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }, false);
        if (!tt_probe_com_slots(src_w, { 9 })) { sw_u.end(); tt::com_release_safe(src_w); self_u.end(); Release(); return E_INVALIDARG; }
        LONG need = 0;
        { tt::AppCall app; hr = src_w->GetWStr(lSrcPos, lSrcLen, nullptr, 0, &need, nullptr); }
        if (hr < 0 || need < 0) { sw_u.end(); tt::com_release_safe(src_w); self_u.end(); Release(); return hr < 0 ? hr : E_FAIL; }
        auto *tmp = new (std::nothrow) mlang_buf<WCHAR>();
        if (!tmp) { sw_u.end(); tt::com_release_safe(src_w); self_u.end(); Release(); return E_OUTOFMEMORY; }
        tt::UnwindUndo tmp_u(tmp, [](void *p) { delete static_cast<mlang_buf<WCHAR> *>(p); }, false);
        if (need > 0) {
            if (!tmp->resize((size_t)need)) {
                tmp_u.end(); delete tmp; sw_u.end(); tt::com_release_safe(src_w); self_u.end(); Release();
                return E_OUTOFMEMORY;
            }
            LONG got = 0;
            { tt::AppCall app; hr = src_w->GetWStr(lSrcPos, lSrcLen, tmp->data(), need, &got, nullptr); }
            if (hr < 0) {
                tmp_u.end(); delete tmp; sw_u.end(); tt::com_release_safe(src_w); self_u.end(); Release();
                return hr;
            }
            if (got < 0) got = 0;
            if (got < need) need = got;
        }
        sw_u.end();
        tt::com_release_safe(src_w);
        static const WCHAR kEmpty = 0;
        hr = SetWStr(lDestPos, lDestLen, need ? tmp->data() : &kEmpty, need, nullptr, nullptr);
        tmp_u.end();
        delete tmp;
        self_u.end();
        Release();
        return hr;
    }
    HRESULT WINAPI GetMLStr(LONG lSrcPos, LONG lSrcLen, tt::IUnknown *pUnkOuter, DWORD dwClsContext,
                            const GUID *piid, tt::IUnknown **ppDestMLStr, LONG *plDestPos, LONG *plDestLen) override
    {
        (void)dwClsContext;
        if (ppDestMLStr && !tt_mem_writable(ppDestMLStr, sizeof *ppDestMLStr)) return E_POINTER;
        if (ppDestMLStr) *ppDestMLStr = nullptr;
        if (plDestPos && !tt_mem_writable(plDestPos, sizeof *plDestPos)) return E_POINTER;
        if (plDestLen && !tt_mem_writable(plDestLen, sizeof *plDestLen)) return E_POINTER;
        if (!ppDestMLStr || lSrcPos < 0) return E_INVALIDARG;
        if (pUnkOuter) return (HRESULT)0x80040110; /* CLASS_E_NOAGGREGATION */
        GUID want_iid = IID_IMLangString;
        if (piid) {
            if (!tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
            memcpy(&want_iid, piid, sizeof want_iid);
        }
        std::u16string slice;
        DWORD loc = 0;
        {
            tt::ScopedLock l(lock_);
            if ((size_t)lSrcPos > str_.size()) return E_INVALIDARG;
            size_t rem = str_.size() - (size_t)lSrcPos;
            size_t take = (lSrcLen < 0 || (size_t)lSrcLen > rem) ? rem : (size_t)lSrcLen;
            if (take) {
                if (!tt::try_str_reset_resize(slice, take)) return E_OUTOFMEMORY;
                memcpy(&slice[0], str_.data() + (size_t)lSrcPos, take * sizeof(WCHAR));
            }
            loc = locale_;
        }
        auto *dst = new (std::nothrow) MLangStringObj();
        if (!dst) return E_OUTOFMEMORY;
        dst->str_ = std::move(slice);
        dst->locale_ = loc;
        LONG dlen = (LONG)dst->str_.size();
        tt::IUnknown *out_u = nullptr;
        HRESULT hr = dst->QueryInterface(want_iid, (void **)&out_u);
        dst->Release();
        if (hr < 0) return hr;
        if (!tt_poke_copy(ppDestMLStr, &out_u, sizeof out_u)) {
            tt::com_release_safe(out_u);
            return E_POINTER;
        }
        if (plDestPos) *plDestPos = 0;
        if (plDestLen) *plDestLen = dlen;
        return S_OK;
    }
};

/* ================================================================== GlobalFontLinkObj (GetGlobalFontLinkObject) */

/* Win11: GetGlobalFontLinkObject returns a global singleton exposing ONLY IUnknown, IMLangCodePages,
 * and IMLangFontLink (NOT IMLangFontLink2 or IMultiLanguage*), with internal refcount 1 (never freed). */
class GlobalFontLinkObj final : public IMLangFontLink {
    LONG refs_ = 1;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(iid, &id)) return E_POINTER;
        if (id == IID_IUnknown || id == IID_IMLangCodePages || id == IID_IMLangFontLink) {
            AddRef();
            *out = static_cast<IMLangFontLink *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (r > 1 && !__atomic_compare_exchange_n(&refs_, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
        return (ULONG)(r > 1 ? r - 1 : 1);
    }
    HRESULT WINAPI GetCharCodePages(WCHAR ch, DWORD *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_INVALIDARG;
        *out = char_codepages_mask(ch);
        return S_OK;
    }
    HRESULT WINAPI GetStrCodePages(const WCHAR *s, LONG n, DWORD prio, DWORD *out, LONG *proc) override
    {
        return impl_get_str_codepages(s, n, prio, out, proc);
    }
    HRESULT WINAPI CodePageToCodePages(UINT cp, DWORD *out) override { return impl_codepage_to_codepages(cp, out); }
    HRESULT WINAPI CodePagesToCodePage(DWORD cps, UINT def, UINT *out) override { return impl_codepages_to_codepage(cps, def, out); }
    HRESULT WINAPI GetFontCodePages(HDC hdc, HFONT hf, DWORD *out) override { return impl_get_font_codepages(hdc, hf, out); }
    HRESULT WINAPI MapFont(HDC hdc, DWORD cps, HFONT src, HFONT *dst) override { return impl_map_font_common(hdc, cps, src, dst); }
    HRESULT WINAPI ReleaseFont(HFONT hf) override { return impl_release_font(hf); }
    HRESULT WINAPI ResetFontMapping() override { return impl_reset_font_mapping(); }
};

/* ================================================================== CMultiLanguage */

class MultiLanguageObj final : public tt::Com<MultiLanguageObj, IMultiLanguage3> {
    struct ML1TearOff final : IMultiLanguage {
        MultiLanguageObj *o = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI GetNumberOfCodePageInfo(UINT *n) override { return o->GetNumberOfCodePageInfo(n); }
        HRESULT WINAPI GetCodePageInfo(UINT cp, MIMECPINFO_ *i) override { return o->GetCodePageInfo(cp, 0, i); }
        HRESULT WINAPI GetFamilyCodePage(UINT cp, UINT *f) override { return o->GetFamilyCodePage(cp, f); }
        HRESULT WINAPI EnumCodePages(DWORD f, IEnumCodePage **e) override { return o->EnumCodePages(f, 0, e); }
        HRESULT WINAPI GetCharsetInfo(BSTR_ cs, MIMECSETINFO_ *i) override { return o->GetCharsetInfo(cs, i); }
        HRESULT WINAPI IsConvertible(DWORD s, DWORD d) override { return o->IsConvertible(s, d); }
        HRESULT WINAPI ConvertString(DWORD *m, DWORD s, DWORD d, BYTE *sb, UINT *sn, BYTE *db, UINT *dn) override
        { return o->ConvertString(m, s, d, sb, sn, db, dn); }
        HRESULT WINAPI ConvertStringToUnicode(DWORD *m, DWORD e, char *sb, UINT *sn, WCHAR *db, UINT *dn) override
        { return o->ConvertStringToUnicode(m, e, sb, sn, db, dn); }
        HRESULT WINAPI ConvertStringFromUnicode(DWORD *m, DWORD e, WCHAR *sb, UINT *sn, char *db, UINT *dn) override
        { return o->ConvertStringFromUnicode(m, e, sb, sn, db, dn); }
        HRESULT WINAPI ConvertStringReset() override { return o->ConvertStringReset(); }
        HRESULT WINAPI GetRfc1766FromLcid(DWORD l, BSTR_ *s) override { return o->GetRfc1766FromLcid(l, s); }
        HRESULT WINAPI GetLcidFromRfc1766(DWORD *l, BSTR_ s) override { return o->GetLcidFromRfc1766(l, s); }
        HRESULT WINAPI EnumRfc1766(IEnumRfc1766 **e) override { return o->EnumRfc1766(0, e); }
        HRESULT WINAPI GetRfc1766Info(DWORD l, RFC1766INFO_ *i) override { return o->GetRfc1766Info(l, 0, i); }
        HRESULT WINAPI CreateConvertCharset(UINT s, UINT d, DWORD p, IMLangConvertCharset **c) override
        { return o->CreateConvertCharset(s, d, p, c); }
    };

    struct FontLink1TearOff final : IMLangFontLink {
        MultiLanguageObj *o = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI GetCharCodePages(WCHAR ch, DWORD *out) override
        {
            if (!out || !tt_mem_writable(out, sizeof *out)) return E_INVALIDARG;
            *out = char_codepages_mask(ch);
            return S_OK;
        }
        HRESULT WINAPI GetStrCodePages(const WCHAR *s, LONG n, DWORD prio, DWORD *out, LONG *proc) override
        { return impl_get_str_codepages(s, n, prio, out, proc); }
        HRESULT WINAPI CodePageToCodePages(UINT cp, DWORD *out) override { return impl_codepage_to_codepages(cp, out); }
        HRESULT WINAPI CodePagesToCodePage(DWORD cps, UINT def, UINT *out) override { return impl_codepages_to_codepage(cps, def, out); }
        HRESULT WINAPI GetFontCodePages(HDC hdc, HFONT hf, DWORD *out) override { return impl_get_font_codepages(hdc, hf, out); }
        HRESULT WINAPI MapFont(HDC hdc, DWORD cps, HFONT src, HFONT *dst) override { return impl_map_font_common(hdc, cps, src, dst); }
        HRESULT WINAPI ReleaseFont(HFONT hf) override { return impl_release_font(hf); }
        HRESULT WINAPI ResetFontMapping() override { return impl_reset_font_mapping(); }
    };

    struct FontLink2TearOff final : IMLangFontLink2 {
        MultiLanguageObj *o = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI GetCharCodePages(WCHAR ch, DWORD *out) override
        {
            if (!out || !tt_mem_writable(out, sizeof *out)) return E_INVALIDARG;
            *out = char_codepages_mask(ch);
            return S_OK;
        }
        HRESULT WINAPI GetStrCodePages(const WCHAR *s, LONG n, DWORD prio, DWORD *out, LONG *proc) override
        { return impl_get_str_codepages(s, n, prio, out, proc); }
        HRESULT WINAPI CodePageToCodePages(UINT cp, DWORD *out) override { return impl_codepage_to_codepages(cp, out); }
        HRESULT WINAPI CodePagesToCodePage(DWORD cps, UINT def, UINT *out) override { return impl_codepages_to_codepage(cps, def, out); }
        HRESULT WINAPI GetFontCodePages(HDC hdc, HFONT hf, DWORD *out) override { return impl_get_font_codepages(hdc, hf, out); }
        HRESULT WINAPI ReleaseFont(HFONT hf) override { return impl_release_font(hf); }
        HRESULT WINAPI ResetFontMapping() override { return impl_reset_font_mapping(); }

        HRESULT WINAPI MapFont(HDC hdc, DWORD dwCodePages, WCHAR chSrc, HFONT *pFont) override
        {
            if (!hdc || !is_valid_hdc(hdc)) return E_FAIL;
            if (!dwCodePages && !pFont) return E_INVALIDARG;
            HFONT cur = (HFONT)gdi<HGDIOBJ (WINAPI *)(HDC, UINT)>("GetCurrentObject")(hdc, 6 /* OBJ_FONT */);
            if (!cur) return E_FAIL;
            DWORD target = dwCodePages;
            if (!target && chSrc) {
                target = char_codepages_mask(chSrc);
                if (!target) target = 0x00000001u; /* fallback to FS_LATIN1 for unassigned/PUA/presentation forms */
            }
            if (!target) return E_INVALIDARG;
            return impl_map_font_common(hdc, target, cur, pFont);
        }

        HRESULT WINAPI GetFontUnicodeRanges(HDC hdc, UINT *puiRanges, UNICODERANGE_ *pUranges) override
        {
            if (!hdc || !is_valid_hdc(hdc)) return E_FAIL;
            if (!puiRanges || !tt_mem_writable(puiRanges, sizeof *puiRanges)) return E_INVALIDARG;
            auto gfur = gdi<DWORD (WINAPI *)(HDC, GLYPHSET_ *)>("GetFontUnicodeRanges");
            DWORD bytes = gfur(hdc, nullptr);
            if (!bytes) return E_FAIL;
            std::vector<uint8_t> buf(bytes);
            auto *gs = (GLYPHSET_ *)buf.data();
            if (!gfur(hdc, gs)) return E_FAIL;
            UINT total = gs->cRanges;
            if (!pUranges) {
                *puiRanges = total;
                return S_OK;
            }
            UINT cap = *puiRanges;
            UINT n = total < cap ? total : cap;
            size_t ubytes = 0;
            if (n && (!tt::checked_mul((size_t)n, sizeof *pUranges, &ubytes) || !tt_mem_writable(pUranges, ubytes)))
                return E_POINTER;
            for (UINT i = 0; i < n; i++) {
                pUranges[i].wcFrom = gs->ranges[i].wcLow;
                pUranges[i].wcTo   = (WCHAR)(gs->ranges[i].wcLow + gs->ranges[i].cGlyphs - 1);
            }
            *puiRanges = n;
            return S_OK;
        }

        HRESULT WINAPI GetScriptFontInfo(BYTE sid, DWORD dwFlags, UINT *puiFonts, SCRIPTFONTINFO_ *pScriptFont) override
        {
            if (!puiFonts || !tt_mem_writable(puiFonts, sizeof *puiFonts)) return E_INVALIDARG;
            const ScriptEntry *se = nullptr;
            for (size_t i = 0; i < kNumScripts; i++) {
                if (kScripts[i].sid == sid) { se = &kScripts[i]; break; }
            }
            if (!se) return E_FAIL;
            std::vector<SCRIPTFONTINFO_> list;
            auto add = [&](const char *face) {
                SCRIPTFONTINFO_ sfi = {};
                sfi.scripts = (int64_t)(1ULL << (sid < 64 ? sid : 0));
                copy_ascii_to_wbuf(sfi.wszFont, 32, face);
                list.push_back(sfi);
            };
            bool want_fixed = (dwFlags & SCRIPTCONTF_FIXED_FONT_) != 0;
            bool want_prop  = (dwFlags & SCRIPTCONTF_PROPORTIONAL_FONT_) != 0;
            if (!want_fixed && !want_prop) { want_fixed = true; want_prop = true; }
            if (want_fixed) add(se->fixed);
            if (want_prop)  add(se->prop);

            if (!pScriptFont) {
                *puiFonts = (UINT)list.size();
                return S_OK;
            }
            UINT n = (UINT)list.size();
            if (*puiFonts < n) n = *puiFonts;
            size_t sbytes = 0;
            if (n && (!tt::checked_mul((size_t)n, sizeof *pScriptFont, &sbytes) || !tt_mem_writable(pScriptFont, sbytes)))
                return E_POINTER;
            for (UINT i = 0; i < n; i++) pScriptFont[i] = list[i];
            *puiFonts = n;
            return S_OK;
        }

        HRESULT WINAPI CodePageToScriptID(UINT uiCodePage, BYTE *pSid) override
        {
            if (!pSid || !tt_mem_writable(pSid, sizeof *pSid)) return E_INVALIDARG;
            switch (uiCodePage) {
            case  874: *pSid = sidThai_;       return S_OK;
            case  932: *pSid = sidKana_;       return S_OK;
            case  936: *pSid = sidHan_;        return S_OK;
            case  949: *pSid = sidHangul_;     return S_OK;
            case  950: *pSid = sidBopomofo_;   return S_OK;
            case 1250:
            case 1252:
            case 1254:
            case 1257:
            case 1258: *pSid = sidAsciiLatin_; return S_OK;
            case 1251: *pSid = sidCyrillic_;   return S_OK;
            case 1253: *pSid = sidGreek_;      return S_OK;
            case 1255: *pSid = sidHebrew_;     return S_OK;
            case 1256: *pSid = sidArabic_;     return S_OK;
            default:   return E_FAIL;
            }
        }
    };

    struct LineBreakTearOff final : IMLangLineBreakConsole {
        MultiLanguageObj *o = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI BreakLineML(IMLangString *pSrcMLStr, LONG lSrcPos, LONG lSrcLen, LONG cMinColumns,
                                   LONG cMaxColumns, LONG *plLineLen, LONG *plSkipLen) override
        {
            if (plLineLen && !tt_mem_writable(plLineLen, sizeof *plLineLen)) return E_POINTER;
            if (plSkipLen && !tt_mem_writable(plSkipLen, sizeof *plSkipLen)) return E_POINTER;
            if (!pSrcMLStr || lSrcPos < 0 || cMinColumns < 0 || cMaxColumns <= 0) return E_INVALIDARG;
            if (!tt_probe_com_slots(pSrcMLStr, { 0, 1, 2 })) return E_INVALIDARG;
            o->AddRef();
            tt::UnwindUndo self_u(o, [](void *p) { static_cast<MultiLanguageObj *>(p)->Release(); }, false);
            IMLangStringWStr *sw = nullptr;
            HRESULT hr;
            { tt::AppCall app; hr = pSrcMLStr->QueryInterface(IID_IMLangStringWStr, (void **)&sw); }
            if (hr < 0 || !sw) { self_u.end(); o->Release(); return hr < 0 ? hr : E_NOINTERFACE; }
            tt::UnwindUndo sw_u(sw, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }, false);
            if (!tt_probe_com_slots(sw, { 9 })) { sw_u.end(); tt::com_release_safe(sw); self_u.end(); o->Release(); return E_INVALIDARG; }
            LONG need = 0;
            { tt::AppCall app; hr = sw->GetWStr(lSrcPos, lSrcLen, nullptr, 0, &need, nullptr); }
            if (hr < 0 || need < 0) { sw_u.end(); tt::com_release_safe(sw); self_u.end(); o->Release(); return hr < 0 ? hr : E_FAIL; }
            auto *buf = new (std::nothrow) mlang_buf<WCHAR>();
            if (!buf) { sw_u.end(); tt::com_release_safe(sw); self_u.end(); o->Release(); return E_OUTOFMEMORY; }
            tt::UnwindUndo buf_u(buf, [](void *p) { delete static_cast<mlang_buf<WCHAR> *>(p); }, false);
            if (need > 0) {
                if (!buf->resize((size_t)need)) {
                    buf_u.end(); delete buf; sw_u.end(); tt::com_release_safe(sw); self_u.end(); o->Release();
                    return E_OUTOFMEMORY;
                }
                LONG got = 0;
                { tt::AppCall app; hr = sw->GetWStr(lSrcPos, lSrcLen, buf->data(), need, &got, nullptr); }
                if (hr < 0) {
                    buf_u.end(); delete buf; sw_u.end(); tt::com_release_safe(sw); self_u.end(); o->Release();
                    return hr;
                }
                if (got < 0) got = 0;
                if (got < need) need = got;
            }
            DWORD loc = 0;
            if (tt_probe_com_slots(sw, { 14 })) {
                tt::AppCall app;
                sw->GetLocale(lSrcPos, need, &loc, nullptr, nullptr);
            }
            sw_u.end();
            tt::com_release_safe(sw);
            static const WCHAR kEmpty = 0;
            LONG line_len = 0, skip_len = 0;
            hr = BreakLineW(loc, need ? buf->data() : &kEmpty, need, cMaxColumns, &line_len, &skip_len);
            buf_u.end();
            delete buf;
            self_u.end();
            o->Release();
            if (hr < 0) return hr;
            if (cMinColumns > 0 && line_len < cMinColumns && need >= cMinColumns) {
                line_len = need < cMaxColumns ? need : cMaxColumns;
                skip_len = 0;
            }
            if (plLineLen) *plLineLen = line_len;
            if (plSkipLen) *plSkipLen = skip_len;
            return S_OK;
        }
        HRESULT WINAPI BreakLineW(DWORD, const WCHAR *src, LONG len, LONG max_cols, LONG *line_len, LONG *skip_len) override
        {
            if (line_len && !tt_mem_writable(line_len, sizeof *line_len)) return E_POINTER;
            if (skip_len && !tt_mem_writable(skip_len, sizeof *skip_len)) return E_POINTER;
            if (!src || len < 0 || max_cols <= 0) return E_INVALIDARG;
            size_t bytes = 0;
            if (len && (!tt::checked_mul((size_t)len, sizeof(WCHAR), &bytes) || !tt_mem_readable(src, bytes)))
                return E_INVALIDARG;
            LONG take = len < max_cols ? len : max_cols;
            LONG skip = 0;
            if (take < len) {
                LONG sp = take;
                while (sp > 0 && src[sp - 1] != (WCHAR)u' ' && src[sp - 1] != (WCHAR)u'\t') sp--;
                if (sp > 0) {
                    LONG end = sp;
                    while (end > 0 && (src[end - 1] == (WCHAR)u' ' || src[end - 1] == (WCHAR)u'\t')) end--;
                    take = end;
                    skip = sp - end;
                }
            }
            if (line_len) *line_len = take;
            if (skip_len) *skip_len = skip;
            return S_OK;
        }
        HRESULT WINAPI BreakLineA(DWORD loc, UINT cp, const char *src, LONG len, LONG max_cols, LONG *line_len, LONG *skip_len) override
        {
            if (line_len && !tt_mem_writable(line_len, sizeof *line_len)) return E_POINTER;
            if (skip_len && !tt_mem_writable(skip_len, sizeof *skip_len)) return E_POINTER;
            if (!src || len < 0 || max_cols <= 0) return E_INVALIDARG;
            if (len && !tt_mem_readable(src, (size_t)len)) return E_INVALIDARG;
            mlang_buf<WCHAR> w;
            HRESULT chr = mb_to_u16_vec(cp, src, (size_t)len, w);
            if (chr < 0) return chr;
            static const WCHAR kEmpty = 0;
            return BreakLineW(loc, w.empty() ? &kEmpty : w.data(), (LONG)w.size(), max_cols, line_len, skip_len);
        }
    };

    ML1TearOff ml1_;
    FontLink1TearOff fl1_;
    FontLink2TearOff fl2_;
    LineBreakTearOff lb_;

    static bool text_fits_codepage(UINT cp, const WCHAR *text, size_t len)
    {
        if (cp == 65001 || cp == 65000 || cp == 1200 || cp == 1201) return true;
        if (!len) return true;
        if (!k32<BOOL (WINAPI *)(UINT)>("IsValidCodePage")(cp)) return false;
        auto wctomb = k32<int (WINAPI *)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *)>("WideCharToMultiByte");
        BOOL used_def = FALSE;
        int r = wctomb(cp, 0x00000400u /* WC_NO_BEST_FIT_CHARS */, text, (int)len, nullptr, 0, nullptr, &used_def);
        return r > 0 && !used_def;
    }

public:
    MultiLanguageObj()
    {
        ml1_.o = this;
        fl1_.o = this;
        fl2_.o = this;
        lb_.o  = this;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(iid, &id)) return E_POINTER;
        if (id == IID_IUnknown || id == IID_IMultiLanguage2 || id == IID_IMultiLanguage3) {
            AddRef(); *out = static_cast<IMultiLanguage3 *>(this); return S_OK;
        }
        if (id == IID_IMultiLanguage) { AddRef(); *out = static_cast<IMultiLanguage *>(&ml1_); return S_OK; }
        if (id == IID_IMLangCodePages || id == IID_IMLangFontLink) { AddRef(); *out = static_cast<IMLangFontLink *>(&fl1_); return S_OK; }
        if (id == IID_IMLangFontLink2) { AddRef(); *out = static_cast<IMLangFontLink2 *>(&fl2_); return S_OK; }
        if (id == IID_IMLangLineBreakConsole) { AddRef(); *out = static_cast<IMLangLineBreakConsole *>(&lb_); return S_OK; }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI GetNumberOfCodePageInfo(UINT *pcCodePage) override
    {
        if (!pcCodePage || !tt_mem_writable(pcCodePage, sizeof *pcCodePage)) return E_INVALIDARG;
        *pcCodePage = (UINT)kNumMimeCPs;
        return S_OK;
    }

    HRESULT WINAPI GetCodePageInfo(UINT uiCodePage, WORD, MIMECPINFO_ *pCodePageInfo) override
    {
        if (!pCodePageInfo || !tt_mem_writable(pCodePageInfo, sizeof *pCodePageInfo)) return E_INVALIDARG;
        const MimeCpEntry *e = find_mimecp(uiCodePage);
        if (!e) return E_FAIL;
        fill_mimecpinfo(*e, pCodePageInfo);
        return S_OK;
    }

    HRESULT WINAPI GetFamilyCodePage(UINT uiCodePage, UINT *puiFamilyCodePage) override
    {
        if (!puiFamilyCodePage || !tt_mem_writable(puiFamilyCodePage, sizeof *puiFamilyCodePage)) return E_INVALIDARG;
        const MimeCpEntry *e = find_mimecp(uiCodePage);
        if (!e) { *puiFamilyCodePage = 0; return E_FAIL; }
        *puiFamilyCodePage = e->family;
        return S_OK;
    }

    HRESULT WINAPI EnumCodePages(DWORD grfFlags, WORD, IEnumCodePage **ppEnumCodePage) override
    {
        if (!probe_out(ppEnumCodePage)) return E_POINTER;
        DWORD mask = grfFlags ? grfFlags : MIMECONTF_MIME_LATEST_;
        std::vector<MIMECPINFO_> items;
        for (size_t i = 0; i < kNumMimeCPs; i++) {
            if (kMimeCPs[i].flags & mask) {
                MIMECPINFO_ ci;
                fill_mimecpinfo(kMimeCPs[i], &ci);
                items.push_back(ci);
            }
        }
        auto *e = new (std::nothrow) EnumCodePageObj(std::move(items));
        if (!e) return E_OUTOFMEMORY;
        *ppEnumCodePage = e;
        return S_OK;
    }

    HRESULT WINAPI GetCharsetInfo(BSTR_ Charset, MIMECSETINFO_ *pCharsetInfo) override
    {
        if (!Charset || !pCharsetInfo || !tt_mem_writable(pCharsetInfo, sizeof *pCharsetInfo)) return E_INVALIDARG;
        std::u16string ucs;
        if (!tt_read_guest_wstr(Charset, ucs) || ucs.empty()) return E_FAIL;
        std::string low = tt_ascii_lower_str(tt_u16_to_utf8(ucs));
        UINT family = 0, cp = 0;
        if (!find_charset(low, &family, &cp)) return E_FAIL;
        memset(pCharsetInfo, 0, sizeof *pCharsetInfo);
        pCharsetInfo->uiCodePage = family;
        pCharsetInfo->uiInternetEncoding = cp;
        copy_ascii_to_wbuf(pCharsetInfo->wszCharset, 50, low.c_str());
        return S_OK;
    }

    HRESULT WINAPI IsConvertible(DWORD dwSrcEncoding, DWORD dwDstEncoding) override
    {
        return (cp_is_supported(dwSrcEncoding) && cp_is_supported(dwDstEncoding)) ? S_OK : S_FALSE;
    }

    HRESULT WINAPI ConvertString(DWORD *pdwMode, DWORD dwSrcEncoding, DWORD dwDstEncoding,
                                 BYTE *pSrcStr, UINT *pcSrcSize, BYTE *pDstStr, UINT *pcDstSize) override
    {
        return convert_inet_string(pdwMode, dwSrcEncoding, dwDstEncoding,
                                   (const char *)pSrcStr, (int *)pcSrcSize, (char *)pDstStr, (int *)pcDstSize);
    }

    HRESULT WINAPI ConvertStringToUnicode(DWORD *pdwMode, DWORD dwEncoding, char *pSrcStr, UINT *pcSrcSize,
                                          WCHAR *pDstStr, UINT *pcDstSize) override
    {
        return convert_mb_to_unicode(pdwMode, dwEncoding, pSrcStr, (int *)pcSrcSize, pDstStr, (int *)pcDstSize);
    }

    HRESULT WINAPI ConvertStringFromUnicode(DWORD *pdwMode, DWORD dwEncoding, WCHAR *pSrcStr, UINT *pcSrcSize,
                                            char *pDstStr, UINT *pcDstSize) override
    {
        return convert_unicode_to_mb(pdwMode, dwEncoding, pSrcStr, (int *)pcSrcSize, pDstStr, (int *)pcDstSize);
    }

    HRESULT WINAPI ConvertStringReset() override { return S_OK; }

    HRESULT WINAPI GetRfc1766FromLcid(DWORD Locale, BSTR_ *pbstrRfc1766) override
    {
        if (!pbstrRfc1766 || !tt_mem_writable(pbstrRfc1766, sizeof *pbstrRfc1766)) return E_INVALIDARG;
        *pbstrRfc1766 = nullptr;
        const Rfc1766Entry *e = find_rfc_by_lcid(Locale);
        if (!e) return E_FAIL;
        std::u16string u = tt_ascii_to_u16(e->rfc);
        BSTR_ b = tt_SysAllocStringLen((const WCHAR *)u.c_str(), (UINT)u.size());
        if (!b) return E_OUTOFMEMORY;
        *pbstrRfc1766 = b;
        return S_OK;
    }

    HRESULT WINAPI GetLcidFromRfc1766(DWORD *pLocale, BSTR_ bstrRfc1766) override
    {
        if (!pLocale || !bstrRfc1766 || !tt_mem_writable(pLocale, sizeof *pLocale)) return E_INVALIDARG;
        std::u16string u;
        if (!tt_read_guest_wstr(bstrRfc1766, u)) return E_INVALIDARG;
        return lookup_lcid_from_rfc(tt_u16_to_utf8(u), pLocale);
    }

    HRESULT WINAPI EnumRfc1766(WORD LangId, IEnumRfc1766 **ppEnumRfc1766) override
    {
        if (!probe_out(ppEnumRfc1766)) return E_POINTER;
        std::vector<RFC1766INFO_> items;
        items.reserve(kNumRfc1766);
        for (size_t i = 0; i < kNumRfc1766; i++) {
            RFC1766INFO_ info;
            fill_rfc1766_info(kRfc1766[i], LangId, &info);
            items.push_back(info);
        }
        auto *e = new (std::nothrow) EnumRfc1766Obj(std::move(items));
        if (!e) return E_OUTOFMEMORY;
        *ppEnumRfc1766 = e;
        return S_OK;
    }

    HRESULT WINAPI GetRfc1766Info(DWORD Locale, WORD LangId, RFC1766INFO_ *pRfc1766Info) override
    {
        if (!pRfc1766Info || !tt_mem_writable(pRfc1766Info, sizeof *pRfc1766Info)) return E_INVALIDARG;
        const Rfc1766Entry *e = find_rfc_by_lcid(Locale);
        if (!e) return E_FAIL;
        fill_rfc1766_info(*e, LangId, pRfc1766Info);
        return S_OK;
    }

    HRESULT WINAPI CreateConvertCharset(UINT uiSrcCodePage, UINT uiDstCodePage, DWORD dwProperty,
                                        IMLangConvertCharset **ppMLangConvertCharset) override
    {
        if (!probe_out(ppMLangConvertCharset)) return E_POINTER;
        auto *c = new (std::nothrow) MLangConvertCharsetObj();
        if (!c) return E_OUTOFMEMORY;
        HRESULT hr = c->Initialize(uiSrcCodePage, uiDstCodePage, dwProperty);
        *ppMLangConvertCharset = c;
        return hr;
    }

    HRESULT WINAPI ConvertStringInIStream(DWORD *pdwMode, DWORD, WCHAR *, DWORD dwSrcEncoding,
                                          DWORD dwDstEncoding, IStream_ *pstmIn, IStream_ *pstmOut) override
    {
        if (!pstmIn || !pstmOut) return E_INVALIDARG;
        if (!tt_probe_com_iface(pstmIn, 4, true) || !tt_probe_com_iface(pstmOut, 5, true)) return E_INVALIDARG;
        auto *in = new (std::nothrow) tt::TryBuf();
        if (!in) return E_OUTOFMEMORY;
        tt::UnwindUndo in_undo(in, [](void *p) { delete static_cast<tt::TryBuf *>(p); }, true);
        auto free_in = [&]() { in_undo.end(); delete in; in = nullptr; };
        uint8_t buf[2048];
        for (;;) {
            ULONG got = 0;
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = pstmIn->Read(buf, sizeof buf, &got); }
            if (hr < 0) { free_in(); return hr; }
            if (got > sizeof buf) { free_in(); return E_FAIL; }
            if (!got) break;
            if ((size_t)got > (size_t)INT_MAX - in->size() || !in->append(buf, got)) { free_in(); return E_OUTOFMEMORY; }
        }
        if (!in->size()) { free_in(); return S_OK; }
        int slen = (int)in->size(), dlen = 0;
        HRESULT hr = convert_inet_string(pdwMode, dwSrcEncoding, dwDstEncoding, in->data(), &slen, nullptr, &dlen);
        if (hr != S_OK) { free_in(); return hr; }
        if (dlen < 0) { free_in(); return E_OUTOFMEMORY; }
        char *out = dlen ? (char *)malloc((size_t)dlen) : nullptr;
        if (dlen && !out) { free_in(); return E_OUTOFMEMORY; }
        hr = convert_inet_string(pdwMode, dwSrcEncoding, dwDstEncoding, in->data(), &slen, out, &dlen);
        free_in();
        if (hr != S_OK) { free(out); return hr; }
        tt::UnwindUndo out_undo(out, free, true);
        ULONG wr = 0;
        { tt::AppCall app; hr = pstmOut->Write(out, (ULONG)dlen, &wr); }
        out_undo.end();
        free(out);
        return hr;
    }

    HRESULT WINAPI ConvertStringToUnicodeEx(DWORD *pdwMode, DWORD dwEncoding, char *pSrcStr, UINT *pcSrcSize,
                                            WCHAR *pDstStr, UINT *pcDstSize, DWORD, WCHAR *) override
    {
        return convert_mb_to_unicode(pdwMode, dwEncoding, pSrcStr, (int *)pcSrcSize, pDstStr, (int *)pcDstSize);
    }

    HRESULT WINAPI ConvertStringFromUnicodeEx(DWORD *pdwMode, DWORD dwEncoding, WCHAR *pSrcStr, UINT *pcSrcSize,
                                              char *pDstStr, UINT *pcDstSize, DWORD, WCHAR *) override
    {
        return convert_unicode_to_mb(pdwMode, dwEncoding, pSrcStr, (int *)pcSrcSize, pDstStr, (int *)pcDstSize);
    }

    HRESULT WINAPI DetectCodepageInIStream(DWORD dwFlag, DWORD dwPrefWinCodePage, IStream_ *pstmIn,
                                           DetectEncodingInfo_ *lpEncoding, int *pnScores) override
    {
        if (!pstmIn || !lpEncoding || !pnScores) return E_INVALIDARG;
        if (!tt_probe_com_iface(pstmIn, 4, true)) return E_INVALIDARG;
        if (!tt_mem_writable(pnScores, sizeof *pnScores) || !tt_mem_writable(lpEncoding, sizeof *lpEncoding))
            return E_POINTER;
        if (*pnScores <= 0) return E_INVALIDARG;
        auto *buf = new (std::nothrow) tt::TryBuf();
        if (!buf) return E_OUTOFMEMORY;
        tt::UnwindUndo self_undo(this, [](void *p) { static_cast<MultiLanguageObj *>(p)->Release(); });
        AddRef();
        tt::UnwindUndo buf_undo(buf, [](void *p) { delete static_cast<tt::TryBuf *>(p); }, true);
        char chunk[2048];
        HRESULT hr = S_OK;
        while (buf->size() < 65536) {
            ULONG got = 0;
            HRESULT rhr = E_FAIL;
            { tt::AppCall app; rhr = pstmIn->Read(chunk, sizeof chunk, &got); }
            if (rhr < 0) { hr = rhr; break; }
            if (got > sizeof chunk) { hr = E_FAIL; break; }
            if (!got) break;
            size_t take = got < (65536 - buf->size()) ? (size_t)got : (65536 - buf->size());
            if (!buf->append(chunk, take)) { hr = E_OUTOFMEMORY; break; }
        }
        if (hr == S_OK) {
            int sz = (int)buf->size();
            hr = DetectInputCodepage(dwFlag, dwPrefWinCodePage, const_cast<char *>(buf->data()), &sz, lpEncoding, pnScores);
        }
        buf_undo.end();
        delete buf;
        self_undo.end();
        Release();
        return hr;
    }

    HRESULT WINAPI DetectInputCodepage(DWORD, DWORD dwPrefWinCodePage, char *pSrcStr, int *pcSrcSize,
                                       DetectEncodingInfo_ *lpEncoding, int *pnScores) override
    {
        if (!lpEncoding || !pnScores) return E_INVALIDARG;
        if (!tt_mem_writable(pnScores, sizeof *pnScores) || !tt_mem_writable(lpEncoding, sizeof *lpEncoding))
            return E_POINTER;
        if (*pnScores <= 0) return E_INVALIDARG;
        if (pcSrcSize && !tt_mem_readable(pcSrcSize, sizeof *pcSrcSize)) return E_POINTER;
        UINT cp = dwPrefWinCodePage ? dwPrefWinCodePage : 65001;
        if (pSrcStr && pcSrcSize && *pcSrcSize >= 3 && tt_mem_readable(pSrcStr, 3) &&
            (uint8_t)pSrcStr[0] == 0xEF && (uint8_t)pSrcStr[1] == 0xBB && (uint8_t)pSrcStr[2] == 0xBF) {
            cp = 65001;
        }
        lpEncoding[0].nLangID = 0x0409;
        lpEncoding[0].nCodePage = cp;
        lpEncoding[0].nDocPercent = 100;
        lpEncoding[0].nConfidence = 100;
        *pnScores = 1;
        return S_OK;
    }

    HRESULT WINAPI ValidateCodePage(UINT uiCodePage, HWND hwnd) override
    {
        return ValidateCodePageEx(uiCodePage, hwnd, 0);
    }

    HRESULT WINAPI GetCodePageDescription(UINT uiCodePage, DWORD, WCHAR *lpWideCharStr, int cchWideChar) override
    {
        if (!lpWideCharStr || cchWideChar <= 0) return E_INVALIDARG;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)cchWideChar, sizeof(WCHAR), &bytes) || !tt_mem_writable(lpWideCharStr, bytes))
            return E_POINTER;
        const MimeCpEntry *e = find_mimecp(uiCodePage);
        if (!e) return E_FAIL;
        copy_ascii_to_wbuf(lpWideCharStr, (size_t)cchWideChar, e->desc);
        return S_OK;
    }

    HRESULT WINAPI IsCodePageInstallable(UINT uiCodePage) override
    {
        return cp_is_supported(uiCodePage) ? S_OK : S_FALSE;
    }

    HRESULT WINAPI SetMimeDBSource(DWORD) override { return S_OK; }

    HRESULT WINAPI GetNumberOfScripts(UINT *pnScripts) override
    {
        if (!pnScripts || !tt_mem_writable(pnScripts, sizeof *pnScripts)) return E_INVALIDARG;
        *pnScripts = (UINT)kNumScripts;
        return S_OK;
    }

    HRESULT WINAPI EnumScripts(DWORD dwFlags, WORD, IEnumScript **ppEnumScript) override
    {
        if (!probe_out(ppEnumScript)) return E_POINTER;
        std::vector<SCRIPTINFO_> items;
        for (size_t i = 0; i < kNumScripts; i++) {
            if (!dwFlags || (kScripts[i].flags & dwFlags)) {
                SCRIPTINFO_ si = {};
                si.ScriptId = kScripts[i].sid;
                si.uiCodePage = kScripts[i].cp;
                copy_ascii_to_wbuf(si.wszDescription, 48, kScripts[i].desc);
                copy_ascii_to_wbuf(si.wszFixedWidthFont, 32, kScripts[i].fixed);
                copy_ascii_to_wbuf(si.wszProportionalFont, 32, kScripts[i].prop);
                items.push_back(si);
            }
        }
        auto *e = new (std::nothrow) EnumScriptObj(std::move(items));
        if (!e) return E_OUTOFMEMORY;
        *ppEnumScript = e;
        return S_OK;
    }

    HRESULT WINAPI ValidateCodePageEx(UINT uiCodePage, HWND, DWORD) override
    {
        return cp_is_supported(uiCodePage) ? S_OK : S_FALSE;
    }

    /* IMultiLanguage3 */
    HRESULT WINAPI DetectOutboundCodePage(DWORD, const WCHAR *lpWideCharStr, UINT cchWideChar,
                                          UINT *puiPreferredCodePages, UINT nPreferredCodePages,
                                          UINT *puiDetectedCodePages, UINT *pnDetectedCodePages,
                                          WCHAR *) override
    {
        if (!puiDetectedCodePages || !pnDetectedCodePages) return E_INVALIDARG;
        if (!tt_mem_writable(pnDetectedCodePages, sizeof *pnDetectedCodePages)) return E_POINTER;
        UINT cap = *pnDetectedCodePages;
        if (cap == 0) return E_INVALIDARG;
        size_t dbytes = 0;
        if (!tt::checked_mul((size_t)cap, sizeof(UINT), &dbytes) || !tt_mem_writable(puiDetectedCodePages, dbytes))
            return E_POINTER;

        size_t wlen = 0;
        if (cchWideChar == (UINT)-1) {
            if (!lpWideCharStr) return E_INVALIDARG;
            if (!tt_safe_cwcsnlen(lpWideCharStr, (size_t)INT_MAX, &wlen)) return E_POINTER;
        } else if (cchWideChar > 0) {
            size_t wbytes = 0;
            if (!lpWideCharStr || !tt::checked_mul((size_t)cchWideChar, sizeof(WCHAR), &wbytes) ||
                !tt_mem_readable(lpWideCharStr, wbytes))
                return E_INVALIDARG;
            wlen = cchWideChar;
        }

        if (nPreferredCodePages > 0) {
            size_t pbytes = 0;
            if (!puiPreferredCodePages || !tt::checked_mul((size_t)nPreferredCodePages, sizeof(UINT), &pbytes) ||
                !tt_mem_readable(puiPreferredCodePages, pbytes))
                return E_INVALIDARG;
        }

        std::vector<UINT> results;
        auto push_unique = [&](UINT cp) {
            if (results.size() >= cap) return;
            for (UINT x : results) if (x == cp) return;
            results.push_back(cp);
        };

        if (puiPreferredCodePages && nPreferredCodePages > 0) {
            for (UINT i = 0; i < nPreferredCodePages && results.size() < cap; i++) {
                UINT cp = puiPreferredCodePages[i];
                if (text_fits_codepage(cp, lpWideCharStr, wlen))
                    push_unique(cp);
            }
        }
        /* Always append universal Unicode encodings as fallbacks (Win11 order: UTF-8, UTF-7, UTF-16LE). */
        push_unique(65001);
        push_unique(65000);
        push_unique(1200);

        for (size_t i = 0; i < results.size(); i++) puiDetectedCodePages[i] = results[i];
        *pnDetectedCodePages = (UINT)results.size();
        return S_OK;
    }

    HRESULT WINAPI DetectOutboundCodePageInIStream(DWORD dwFlags, IStream_ *pStrIn,
                                                   UINT *puiPreferredCodePages, UINT nPreferredCodePages,
                                                   UINT *puiDetectedCodePages, UINT *pnDetectedCodePages,
                                                   WCHAR *lpSpecialChar) override
    {
        if (!pStrIn || !puiDetectedCodePages || !pnDetectedCodePages) return E_INVALIDARG;
        if (!tt_probe_com_iface(pStrIn, 6, true)) return E_INVALIDARG;
        if (!tt_mem_writable(pnDetectedCodePages, sizeof *pnDetectedCodePages)) return E_POINTER;
        if (*pnDetectedCodePages == 0) return E_INVALIDARG;
        auto *raw = new (std::nothrow) tt::TryBuf();
        if (!raw) return E_OUTOFMEMORY;
        tt::UnwindUndo self_undo(this, [](void *p) { static_cast<MultiLanguageObj *>(p)->Release(); });
        AddRef();
        tt::UnwindUndo raw_undo(raw, [](void *p) { delete static_cast<tt::TryBuf *>(p); }, true);
        /* Only call Read/Seek on pStrIn (Win11/guest streams may not implement Stat/AddRef/Release). */
        uint64_t orig_pos = 0;
        HRESULT seek_hr = E_FAIL;
        { tt::AppCall app; seek_hr = pStrIn->Seek(0, 1 /* STREAM_SEEK_CUR */, &orig_pos); }

        uint8_t chunk[2048];
        HRESULT hr = S_OK;
        while (raw->size() < 65536) {
            ULONG got = 0;
            HRESULT rhr = E_FAIL;
            { tt::AppCall app; rhr = pStrIn->Read(chunk, sizeof chunk, &got); }
            if (rhr < 0) { hr = rhr; break; }
            if (got > sizeof chunk) { hr = E_FAIL; break; }
            if (!got) break;
            size_t take = got < (65536 - raw->size()) ? (size_t)got : (65536 - raw->size());
            if (!raw->append(chunk, take)) { hr = E_OUTOFMEMORY; break; }
        }
        if (seek_hr >= 0) {
            tt::AppCall app;
            pStrIn->Seek((int64_t)orig_pos, 0 /* STREAM_SEEK_SET */, nullptr);
        }
        if (hr == S_OK) {
            size_t nw = raw->size() / 2;
            std::vector<WCHAR> wide(nw);
            if (nw) memcpy(wide.data(), raw->data(), nw * 2);
            hr = DetectOutboundCodePage(dwFlags, wide.data(), (UINT)nw,
                                        puiPreferredCodePages, nPreferredCodePages,
                                        puiDetectedCodePages, pnDetectedCodePages, lpSpecialChar);
        }
        raw_undo.end();
        delete raw;
        self_undo.end();
        Release();
        return hr;
    }
};

static HRESULT create_multilanguage(const GUID &iid, void **out)
{
    auto *o = new (std::nothrow) MultiLanguageObj();
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

static HRESULT create_convert_charset(const GUID &iid, void **out)
{
    auto *o = new (std::nothrow) MLangConvertCharsetObj();
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

static HRESULT create_mlang_string(const GUID &iid, void **out)
{
    auto *o = new (std::nothrow) MLangStringObj();
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

} // namespace tt_mlang

/* util/charset.h */
UINT tt_mlang_charset_cp(const std::string &label)
{
    UINT family = 0, cp = 0;
    return tt_mlang::find_charset(tt_ascii_lower_str(label), &family, &cp) ? cp : 0;
}
bool tt_mlang_decode(UINT cp, const char *src, size_t n, std::u16string &out)
{
    tt_mlang::mlang_buf<WCHAR> w;
    if (tt_mlang::mb_to_u16_vec(cp, src, n, w) < 0) return false;
    out.assign((const char16_t *)w.data(), w.size());
    return true;
}

TT_COM_CLASS(CMultiLanguage,       tt_mlang::CLSID_CMultiLanguage,       tt_mlang::create_multilanguage)
TT_COM_CLASS(CMLangConvertCharset, tt_mlang::CLSID_CMLangConvertCharset, tt_mlang::create_convert_charset)
TT_COM_CLASS(CMLangString,         tt_mlang::CLSID_CMLangString,         tt_mlang::create_mlang_string)

/* ================================================================== DLL Exports */

static WINAPI HRESULT tt_IsConvertINetStringAvailable(DWORD dwSrcEncoding, DWORD dwDstEncoding)
{
    return (tt_mlang::cp_is_supported(dwSrcEncoding) && tt_mlang::cp_is_supported(dwDstEncoding)) ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_ConvertINetString(DWORD *lpdwMode, DWORD dwSrcEncoding, DWORD dwDstEncoding,
                                           const char *lpSrcStr, int *lpnSrcSize, char *lpDstStr, int *lpnDstSize)
{
    return tt_mlang::convert_inet_string(lpdwMode, dwSrcEncoding, dwDstEncoding,
                                         lpSrcStr, lpnSrcSize, lpDstStr, lpnDstSize);
}

static WINAPI HRESULT tt_ConvertINetMultiByteToUnicode(DWORD *lpdwMode, DWORD dwEncoding,
                                                       const char *lpSrcStr, int *lpnMultiCharCount,
                                                       WCHAR *lpDstStr, int *lpnWideCharCount)
{
    return tt_mlang::convert_mb_to_unicode(lpdwMode, dwEncoding, lpSrcStr, lpnMultiCharCount, lpDstStr, lpnWideCharCount);
}

static WINAPI HRESULT tt_ConvertINetUnicodeToMultiByte(DWORD *lpdwMode, DWORD dwEncoding,
                                                       const WCHAR *lpSrcStr, int *lpnWideCharCount,
                                                       char *lpDstStr, int *lpnMultiCharCount)
{
    return tt_mlang::convert_unicode_to_mb(lpdwMode, dwEncoding, lpSrcStr, lpnWideCharCount, lpDstStr, lpnMultiCharCount);
}

static WINAPI HRESULT tt_ConvertINetReset(void) { return S_OK; }

static WINAPI HRESULT tt_LcidToRfc1766W(DWORD Locale, WCHAR *pszRfc1766, int nChar)
{
    if (!pszRfc1766 || nChar <= 0 || !tt_mem_writable(pszRfc1766, (size_t)nChar * sizeof(WCHAR)))
        return E_INVALIDARG;
    const tt_mlang::Rfc1766Entry *e = tt_mlang::find_rfc_by_lcid(Locale);
    if (!e) return E_FAIL;
    tt_mlang::copy_ascii_to_wbuf(pszRfc1766, (size_t)nChar, e->rfc);
    return S_OK;
}

static WINAPI HRESULT tt_LcidToRfc1766A(DWORD Locale, char *pszRfc1766, int nChar)
{
    if (!pszRfc1766 || nChar <= 0 || !tt_mem_writable(pszRfc1766, (size_t)nChar))
        return E_INVALIDARG;
    const tt_mlang::Rfc1766Entry *e = tt_mlang::find_rfc_by_lcid(Locale);
    if (!e) return E_FAIL;
    size_t len = strlen(e->rfc);
    if (len >= (size_t)nChar) len = (size_t)nChar - 1;
    memcpy(pszRfc1766, e->rfc, len);
    pszRfc1766[len] = '\0';
    return S_OK;
}

static WINAPI HRESULT tt_Rfc1766ToLcidW(DWORD *pLocale, const WCHAR *pszRfc1766)
{
    if (!pLocale || !pszRfc1766 || !tt_mem_writable(pLocale, sizeof *pLocale)) return E_INVALIDARG;
    std::u16string u;
    if (!tt_read_guest_wstr(pszRfc1766, u)) return E_INVALIDARG;
    return tt_mlang::lookup_lcid_from_rfc(tt_u16_to_utf8(u), pLocale);
}

static WINAPI HRESULT tt_Rfc1766ToLcidA(DWORD *pLocale, const char *pszRfc1766)
{
    if (!pLocale || !pszRfc1766 || !tt_mem_writable(pLocale, sizeof *pLocale)) return E_INVALIDARG;
    std::string s;
    if (!tt_read_guest_astr(pszRfc1766, s)) return E_INVALIDARG;
    return tt_mlang::lookup_lcid_from_rfc(s, pLocale);
}

static WINAPI HRESULT tt_GetGlobalFontLinkObject(tt_mlang::IMLangFontLink **ppMLFontLink)
{
    if (!ppMLFontLink || !tt_mem_writable(ppMLFontLink, sizeof *ppMLFontLink)) return E_INVALIDARG;
    *ppMLFontLink = nullptr;
    static tt_mlang::GlobalFontLinkObj *cached = nullptr;
    tt_mlang::GlobalFontLinkObj *obj = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
    if (!obj) {
        auto *fresh = new (std::nothrow) tt_mlang::GlobalFontLinkObj();
        if (!fresh) return E_OUTOFMEMORY;
        tt_mlang::GlobalFontLinkObj *expected = nullptr;
        if (__atomic_compare_exchange_n(&cached, &expected, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            obj = fresh;
        } else {
            delete fresh;
            obj = expected;
        }
    }
    obj->AddRef();
    *ppMLFontLink = obj;
    return S_OK;
}

static WINAPI HRESULT tt_mlang_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_mlang_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_mlang_DllUnregisterServer(void) { return S_OK; }

static WINAPI HRESULT tt_mlang_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    if (*rclsid == tt_mlang::CLSID_CMultiLanguage ||
        *rclsid == tt_mlang::CLSID_CMLangConvertCharset ||
        *rclsid == tt_mlang::CLSID_CMLangString)
        return tt_com_builtin_class_object(*rclsid, *riid, ppv);
    return tt_mlang::CLASS_E_CLASSNOTAVAILABLE_;
}

TT_EXPORTS("mlang", mlang,
    TT_X(IsConvertINetStringAvailable),
    TT_X(ConvertINetString),
    TT_X(ConvertINetUnicodeToMultiByte),
    TT_X(ConvertINetMultiByteToUnicode),
    TT_X(ConvertINetReset),
    TT_X(LcidToRfc1766A),
    TT_X(LcidToRfc1766W),
    TT_X(Rfc1766ToLcidA),
    TT_X(Rfc1766ToLcidW),
    TT_X(GetGlobalFontLinkObject),
    { "#110", (void *)tt_IsConvertINetStringAvailable },
    { "#111", (void *)tt_ConvertINetString },
    { "#112", (void *)tt_ConvertINetUnicodeToMultiByte },
    { "#113", (void *)tt_ConvertINetMultiByteToUnicode },
    { "#114", (void *)tt_ConvertINetReset },
    { "#120", (void *)tt_LcidToRfc1766A },
    { "#121", (void *)tt_LcidToRfc1766W },
    { "#122", (void *)tt_Rfc1766ToLcidA },
    { "#123", (void *)tt_Rfc1766ToLcidW },
    { "DllCanUnloadNow",     (void *)tt_mlang_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_mlang_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_mlang_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mlang_DllUnregisterServer })
