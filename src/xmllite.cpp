/*
 * xmllite: IXmlReader, IXmlWriter, IXmlReaderInput, IXmlWriterOutput (all 6 exports).
 *
 * Full pull-parser XML 1.0 + Namespaces reader and streaming XML writer over IStream /
 * ISequentialStream, supporting UTF-8, UTF-16LE, UTF-16BE, and Windows codepages,
 * entity/character-reference decoding, attribute/namespace resolution, indentation,
 * line/column tracking, and XmlNode/XmlAttributes copying.
 */
#include "titania.h"
#include "com.h"
#include <cstring>
#include <pthread.h>
#include <stdint.h>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include "util/str_conv.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/istream_read.h"
#include "util/mb_tail.h"
#include "util/try_alloc.h"
#include "util/xml_esc.h"
#include "util/try_shared.h"
#include "util/com_slots.h"
#include "util/unwind_undo.h"
#include "util/fiber_tls.h"
#include "util/sysv_lock.h"
#include "util/box_vec.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/call_refs.h"

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

/* ================================================================== COM interfaces
 * (Outside anonymous namespace per CLAUDE.md: COM interfaces called on/by guest objects.) */

struct ISequentialStream_xl : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
};

struct IStream_xl : ISequentialStream_xl {
    virtual HRESULT WINAPI Seek(int64_t dlibMove, DWORD dwOrigin, uint64_t *plibNewPosition) = 0;
    virtual HRESULT WINAPI SetSize(uint64_t libNewSize) = 0;
    virtual HRESULT WINAPI CopyTo(IStream_xl *pstm, uint64_t cb, uint64_t *pcbRead, uint64_t *pcbWritten) = 0;
    virtual HRESULT WINAPI Commit(DWORD grfCommitFlags) = 0;
    virtual HRESULT WINAPI Revert() = 0;
    virtual HRESULT WINAPI LockRegion(uint64_t libOffset, uint64_t cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI UnlockRegion(uint64_t libOffset, uint64_t cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI Stat(void *pstatstg, DWORD grfStatFlag) = 0;
    virtual HRESULT WINAPI Clone(IStream_xl **ppstm) = 0;
};

struct IMalloc_xl : tt::IUnknown {
    virtual void *WINAPI Alloc(SIZE_T cb) = 0;
    virtual void *WINAPI Realloc(void *pv, SIZE_T cb) = 0;
    virtual void WINAPI Free(void *pv) = 0;
    virtual SIZE_T WINAPI GetSize(void *pv) = 0;
    virtual int WINAPI DidAlloc(void *pv) = 0;
    virtual void WINAPI HeapMinimize() = 0;
};

struct IXmlResolver_ : tt::IUnknown {
    virtual HRESULT WINAPI ResolveUri(const WCHAR *pwszBaseUri, const WCHAR *pwszPublicIdentifier,
                                      const WCHAR *pwszSystemIdentifier, tt::IUnknown **ppResolvedInput) = 0;
};

struct IXmlReader_ : tt::IUnknown {
    virtual HRESULT WINAPI SetInput(tt::IUnknown *input) = 0;
    virtual HRESULT WINAPI GetProperty(UINT property, LONG_PTR *value) = 0;
    virtual HRESULT WINAPI SetProperty(UINT property, LONG_PTR value) = 0;
    virtual HRESULT WINAPI Read(UINT *node_type) = 0;
    virtual HRESULT WINAPI GetNodeType(UINT *node_type) = 0;
    virtual HRESULT WINAPI MoveToFirstAttribute() = 0;
    virtual HRESULT WINAPI MoveToNextAttribute() = 0;
    virtual HRESULT WINAPI MoveToAttributeByName(const WCHAR *local_name, const WCHAR *namespaceUri) = 0;
    virtual HRESULT WINAPI MoveToElement() = 0;
    virtual HRESULT WINAPI GetQualifiedName(const WCHAR **qualifiedName, UINT *qualifiedName_length) = 0;
    virtual HRESULT WINAPI GetNamespaceUri(const WCHAR **namespaceUri, UINT *namespaceUri_length) = 0;
    virtual HRESULT WINAPI GetLocalName(const WCHAR **local_name, UINT *local_name_length) = 0;
    virtual HRESULT WINAPI GetPrefix(const WCHAR **prefix, UINT *prefix_length) = 0;
    virtual HRESULT WINAPI GetValue(const WCHAR **value, UINT *value_length) = 0;
    virtual HRESULT WINAPI ReadValueChunk(WCHAR *buffer, UINT chunk_size, UINT *read) = 0;
    virtual HRESULT WINAPI GetBaseUri(const WCHAR **baseUri, UINT *baseUri_length) = 0;
    virtual BOOL WINAPI IsDefault() = 0;
    virtual BOOL WINAPI IsEmptyElement() = 0;
    virtual HRESULT WINAPI GetLineNumber(UINT *lineNumber) = 0;
    virtual HRESULT WINAPI GetLinePosition(UINT *linePosition) = 0;
    virtual HRESULT WINAPI GetAttributeCount(UINT *attributeCount) = 0;
    virtual HRESULT WINAPI GetDepth(UINT *depth) = 0;
    virtual BOOL WINAPI IsEOF() = 0;
};

struct IXmlWriter_ : tt::IUnknown {
    virtual HRESULT WINAPI SetOutput(tt::IUnknown *pOutput) = 0;
    virtual HRESULT WINAPI GetProperty(UINT nProperty, LONG_PTR *ppValue) = 0;
    virtual HRESULT WINAPI SetProperty(UINT nProperty, LONG_PTR pValue) = 0;
    virtual HRESULT WINAPI WriteAttributes(IXmlReader_ *pReader, BOOL fWriteDefaultAttributes) = 0;
    virtual HRESULT WINAPI WriteAttributeString(const WCHAR *pwszPrefix, const WCHAR *pwszLocalName,
                                                const WCHAR *pwszNamespaceUri, const WCHAR *pwszValue) = 0;
    virtual HRESULT WINAPI WriteCData(const WCHAR *pwszText) = 0;
    virtual HRESULT WINAPI WriteCharEntity(WCHAR wch) = 0;
    virtual HRESULT WINAPI WriteChars(const WCHAR *pwch, UINT cwch) = 0;
    virtual HRESULT WINAPI WriteComment(const WCHAR *pwszComment) = 0;
    virtual HRESULT WINAPI WriteDocType(const WCHAR *pwszName, const WCHAR *pwszPublicId,
                                        const WCHAR *pwszSystemId, const WCHAR *pwszSubset) = 0;
    virtual HRESULT WINAPI WriteElementString(const WCHAR *pwszPrefix, const WCHAR *pwszLocalName,
                                              const WCHAR *pwszNamespaceUri, const WCHAR *pwszValue) = 0;
    virtual HRESULT WINAPI WriteEndDocument() = 0;
    virtual HRESULT WINAPI WriteEndElement() = 0;
    virtual HRESULT WINAPI WriteEntityRef(const WCHAR *pwszName) = 0;
    virtual HRESULT WINAPI WriteFullEndElement() = 0;
    virtual HRESULT WINAPI WriteName(const WCHAR *pwszName) = 0;
    virtual HRESULT WINAPI WriteNmToken(const WCHAR *pwszNmToken) = 0;
    virtual HRESULT WINAPI WriteNode(IXmlReader_ *pReader, BOOL fWriteDefaultAttributes) = 0;
    virtual HRESULT WINAPI WriteNodeShallow(IXmlReader_ *pReader, BOOL fWriteDefaultAttributes) = 0;
    virtual HRESULT WINAPI WriteProcessingInstruction(const WCHAR *pwszName, const WCHAR *pwszText) = 0;
    virtual HRESULT WINAPI WriteQualifiedName(const WCHAR *pwszLocalName, const WCHAR *pwszNamespaceUri) = 0;
    virtual HRESULT WINAPI WriteRaw(const WCHAR *pwszData) = 0;
    virtual HRESULT WINAPI WriteRawChars(const WCHAR *pwch, UINT cwch) = 0;
    virtual HRESULT WINAPI WriteStartDocument(UINT standalone) = 0;
    virtual HRESULT WINAPI WriteStartElement(const WCHAR *pwszPrefix, const WCHAR *pwszLocalName,
                                             const WCHAR *pwszNamespaceUri) = 0;
    virtual HRESULT WINAPI WriteString(const WCHAR *pwszText) = 0;
    virtual HRESULT WINAPI WriteSurrogateCharEntity(WCHAR wchLow, WCHAR wchHigh) = 0;
    virtual HRESULT WINAPI WriteWhitespace(const WCHAR *pwszWhitespace) = 0;
    virtual HRESULT WINAPI Flush() = 0;
};

struct IXmlWriterLite_ : tt::IUnknown {
    virtual HRESULT WINAPI SetOutput(tt::IUnknown *pOutput) = 0;
    virtual HRESULT WINAPI GetProperty(UINT nProperty, LONG_PTR *ppValue) = 0;
    virtual HRESULT WINAPI SetProperty(UINT nProperty, LONG_PTR pValue) = 0;
    virtual HRESULT WINAPI WriteAttributes(IXmlReader_ *pReader, BOOL fWriteDefaultAttributes) = 0;
    virtual HRESULT WINAPI WriteAttributeString(const WCHAR *pwszQName, UINT cwszQName,
                                                const WCHAR *pwszValue, UINT cwszValue) = 0;
    virtual HRESULT WINAPI WriteCData(const WCHAR *pwszText) = 0;
    virtual HRESULT WINAPI WriteCharEntity(WCHAR wch) = 0;
    virtual HRESULT WINAPI WriteChars(const WCHAR *pwch, UINT cwch) = 0;
    virtual HRESULT WINAPI WriteComment(const WCHAR *pwszComment) = 0;
    virtual HRESULT WINAPI WriteDocType(const WCHAR *pwszName, const WCHAR *pwszPublicId,
                                        const WCHAR *pwszSystemId, const WCHAR *pwszSubset) = 0;
    virtual HRESULT WINAPI WriteElementString(const WCHAR *pwszQName, UINT cwszQName,
                                              const WCHAR *pwszValue) = 0;
    virtual HRESULT WINAPI WriteEndDocument() = 0;
    virtual HRESULT WINAPI WriteEndElement(const WCHAR *pwszQName, UINT cwszQName) = 0;
    virtual HRESULT WINAPI WriteEntityRef(const WCHAR *pwszName) = 0;
    virtual HRESULT WINAPI WriteFullEndElement(const WCHAR *pwszQName, UINT cwszQName) = 0;
    virtual HRESULT WINAPI WriteName(const WCHAR *pwszName) = 0;
    virtual HRESULT WINAPI WriteNmToken(const WCHAR *pwszNmToken) = 0;
    virtual HRESULT WINAPI WriteNode(IXmlReader_ *pReader, BOOL fWriteDefaultAttributes) = 0;
    virtual HRESULT WINAPI WriteNodeShallow(IXmlReader_ *pReader, BOOL fWriteDefaultAttributes) = 0;
    virtual HRESULT WINAPI WriteProcessingInstruction(const WCHAR *pwszName, const WCHAR *pwszText) = 0;
    virtual HRESULT WINAPI WriteRaw(const WCHAR *pwszData) = 0;
    virtual HRESULT WINAPI WriteRawChars(const WCHAR *pwch, UINT cwch) = 0;
    virtual HRESULT WINAPI WriteStartDocument(UINT standalone) = 0;
    virtual HRESULT WINAPI WriteStartElement(const WCHAR *pwszQName, UINT cwszQName) = 0;
    virtual HRESULT WINAPI WriteString(const WCHAR *pwszText) = 0;
    virtual HRESULT WINAPI WriteSurrogateCharEntity(WCHAR wchLow, WCHAR wchHigh) = 0;
    virtual HRESULT WINAPI WriteWhitespace(const WCHAR *pwszWhitespace) = 0;
    virtual HRESULT WINAPI Flush() = 0;
};

namespace {

/* ================================================================== GUIDs & Constants */

TT_GUID(IID_ISequentialStream_xl, 0x0C733A30, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
TT_GUID(IID_IStream_xl,           0x0000000C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IXmlReader_,          0x7279FC81, 0x709D, 0x4095, 0xB6, 0x3D, 0x69, 0xFE, 0x4B, 0x0D, 0x90, 0x30);
TT_GUID(IID_IXmlResolver_,        0x7279FC82, 0x709D, 0x4095, 0xB6, 0x3D, 0x69, 0xFE, 0x4B, 0x0D, 0x90, 0x30);
TT_GUID(IID_IXmlWriter_,          0x7279FC88, 0x709D, 0x4095, 0xB6, 0x3D, 0x69, 0xFE, 0x4B, 0x0D, 0x90, 0x30);
TT_GUID(IID_IXmlWriterLite_,      0x862494C6, 0x1310, 0x4AAD, 0xB3, 0xCD, 0x2D, 0xBE, 0xEB, 0xF6, 0x70, 0xD3);
TT_GUID(IID_IXmlReaderInput_,     0x0B3CCC9B, 0x9214, 0x428B, 0xA2, 0xAE, 0xEF, 0x3A, 0xA8, 0x71, 0xAF, 0xDA);
TT_GUID(IID_IXmlWriterOutput_,    0xC1131708, 0x0F59, 0x477F, 0x93, 0x59, 0x7D, 0x33, 0x24, 0x51, 0xBC, 0x1A);

constexpr HRESULT E_INVALIDARG_  = (HRESULT)0x80070057;
constexpr HRESULT E_OUTOFMEMORY_ = (HRESULT)0x8007000E;
constexpr HRESULT E_FAIL_        = (HRESULT)0x80004005;
constexpr HRESULT E_PENDING_     = (HRESULT)0x8000000A;
constexpr HRESULT E_UNEXPECTED_  = (HRESULT)0x8000FFFF;
constexpr GUID IID_IUnknown_xl   = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
inline bool SUCCEEDED(HRESULT hr) { return hr >= 0; }
inline bool FAILED(HRESULT hr) { return hr < 0; }
inline bool guid_eq_xl(const GUID &a, const GUID &b) { return memcmp(&a, &b, sizeof(GUID)) == 0; }

/* XmlNodeType */
enum : UINT {
    XMLNODE_None                  = 0,
    XMLNODE_Element               = 1,
    XMLNODE_Attribute             = 2,
    XMLNODE_Text                  = 3,
    XMLNODE_CDATA                 = 4,
    XMLNODE_ProcessingInstruction = 7,
    XMLNODE_Comment               = 8,
    XMLNODE_DocumentType          = 10,
    XMLNODE_Whitespace            = 13,
    XMLNODE_EndElement            = 15,
    XMLNODE_XmlDeclaration        = 17,
};

/* XmlReadState */
enum : LONG_PTR {
    XMLREADSTATE_Initial     = 0,
    XMLREADSTATE_Interactive = 1,
    XMLREADSTATE_Error       = 2,
    XMLREADSTATE_EndOfFile   = 3,
    XMLREADSTATE_Closed      = 4,
};

/* XmlConformanceLevel */
enum : LONG_PTR {
    XMLCONF_Auto     = 0,
    XMLCONF_Fragment = 1,
    XMLCONF_Document = 2,
};

/* DtdProcessing */
enum : LONG_PTR {
    XMLDTD_Prohibit = 0,
    XMLDTD_Parse    = 1,
};

/* XmlReaderProperty */
enum : UINT {
    XMLRPROP_MultiLanguage      = 0,
    XMLRPROP_ConformanceLevel   = 1,
    XMLRPROP_RandomAccess       = 2,
    XMLRPROP_XmlResolver        = 3,
    XMLRPROP_DtdProcessing      = 4,
    XMLRPROP_ReadState          = 5,
    XMLRPROP_MaxElementDepth    = 6,
    XMLRPROP_MaxEntityExpansion = 7,
};

/* XmlWriterProperty */
enum : UINT {
    XMLWPROP_MultiLanguage      = 0,
    XMLWPROP_Indent             = 1,
    XMLWPROP_ByteOrderMark      = 2,
    XMLWPROP_OmitXmlDeclaration = 3,
    XMLWPROP_ConformanceLevel   = 4,
};

/* XmlStandalone */
enum : UINT {
    XMLSTANDALONE_Omit = 0,
    XMLSTANDALONE_Yes  = 1,
    XMLSTANDALONE_No   = 2,
};

/* XmlError HRESULTs */
constexpr HRESULT MX_E_INPUTEND_            = (HRESULT)0xC00CEE01;
constexpr HRESULT MX_E_ENCODING_            = (HRESULT)0xC00CEE02;
constexpr HRESULT WC_E_WHITESPACE_          = (HRESULT)0xC00CEE21;
constexpr HRESULT WC_E_SEMICOLON_           = (HRESULT)0xC00CEE22;
constexpr HRESULT WC_E_GREATERTHAN_         = (HRESULT)0xC00CEE23;
constexpr HRESULT WC_E_QUOTE_               = (HRESULT)0xC00CEE24;
constexpr HRESULT WC_E_EQUAL_               = (HRESULT)0xC00CEE25;
constexpr HRESULT WC_E_LESSTHAN_            = (HRESULT)0xC00CEE26;
constexpr HRESULT WC_E_HEXDIGIT_            = (HRESULT)0xC00CEE27;
constexpr HRESULT WC_E_DIGIT_               = (HRESULT)0xC00CEE28;
constexpr HRESULT WC_E_XMLCHARACTER_        = (HRESULT)0xC00CEE2B;
constexpr HRESULT WC_E_NAMECHARACTER_       = (HRESULT)0xC00CEE2C;
constexpr HRESULT WC_E_SYNTAX_              = (HRESULT)0xC00CEE2D;
constexpr HRESULT WC_E_CDSECT_              = (HRESULT)0xC00CEE2E;
constexpr HRESULT WC_E_COMMENT_             = (HRESULT)0xC00CEE2F;
constexpr HRESULT WC_E_PI_                  = (HRESULT)0xC00CEE4A;
constexpr HRESULT WC_E_UNDECLAREDENTITY_    = (HRESULT)0xC00CEE47;
constexpr HRESULT WC_E_ROOTELEMENT_         = (HRESULT)0xC00CEE3A;
constexpr HRESULT WC_E_ELEMENTMATCH_        = (HRESULT)0xC00CEE3B;
constexpr HRESULT WC_E_UNIQUEATTRIBUTE_     = (HRESULT)0xC00CEE3C;
constexpr HRESULT WC_E_XMLDECL_             = (HRESULT)0xC00CEE40;
constexpr HRESULT WC_E_PUBLICID_            = (HRESULT)0xC00CEE42;
constexpr HRESULT WC_E_CDSECTEND_           = (HRESULT)0xC00CEE4D;
constexpr HRESULT WC_E_DTDPROHIBITED_       = (HRESULT)0xC00CEE4F;
constexpr HRESULT NC_E_QNAMECHARACTER_      = (HRESULT)0xC00CEE61;
constexpr HRESULT NC_E_QNAMECOLON_          = (HRESULT)0xC00CEE62;
constexpr HRESULT NC_E_NAMECOLON_           = (HRESULT)0xC00CEE63;
constexpr HRESULT NC_E_UNDECLAREDPREFIX_    = (HRESULT)0xC00CEE65;
constexpr HRESULT SC_E_MAXELEMENTDEPTH_     = (HRESULT)0xC00CEE81;
constexpr HRESULT SC_E_MAXENTITYEXPANSION_  = (HRESULT)0xC00CEE82;
constexpr HRESULT WR_E_NONWHITESPACE_          = (HRESULT)0xC00CEF01;
constexpr HRESULT WR_E_NSPREFIXDECLARED_       = (HRESULT)0xC00CEF02;
constexpr HRESULT WR_E_NSPREFIXWITHEMPTYNSURI_ = (HRESULT)0xC00CEF03;
constexpr HRESULT WR_E_DUPLICATEATTRIBUTE_     = (HRESULT)0xC00CEF04;
constexpr HRESULT WR_E_XMLNSPREFIXDECLARATION_ = (HRESULT)0xC00CEF05;
constexpr HRESULT WR_E_XMLPREFIXDECLARATION_   = (HRESULT)0xC00CEF06;
constexpr HRESULT WR_E_XMLURIDECLARATION_      = (HRESULT)0xC00CEF07;
constexpr HRESULT WR_E_XMLNSURIDECLARATION_    = (HRESULT)0xC00CEF08;
constexpr HRESULT WR_E_NAMESPACEUNDECLARED_    = (HRESULT)0xC00CEF09;
constexpr HRESULT WR_E_INVALIDXMLSPACE_        = (HRESULT)0xC00CEF0A;
constexpr HRESULT WR_E_INVALIDACTION_          = (HRESULT)0xC00CEF0B;
constexpr HRESULT WR_E_INVALIDSURROGATE_       = (HRESULT)0xC00CEF0C;

#define api_xl_raw(dll, name) ({ static void *tt_xl_slot_; tt_cached_builtin(&tt_xl_slot_, "" dll, "" name); })

bool read_guest_wstr_xl(const WCHAR *p, std::u16string &out)
{
    return tt_peek_guest_wstr(p, out);
}

std::string u16_to_ascii_lower(const std::u16string &s)
{
    std::string r;
    r.reserve(s.size());
    for (char16_t c : s) {
        if (c >= 'A' && c <= 'Z') r.push_back((char)(c + 32));
        else if (c < 128) r.push_back((char)c);
        else r.push_back('?');
    }
    return r;
}

/* ================================================================== Encoding helpers */

UINT encoding_name_to_codepage(const std::u16string &name)
{
    std::string l = u16_to_ascii_lower(name);
    if (l.empty() || l == "utf-8" || l == "utf8") return 65001;
    if (l == "utf-16" || l == "utf-16le" || l == "unicode" || l == "ucs-2") return 1200;
    if (l == "utf-16be" || l == "unicodefffe") return 1201;
    if (l == "us-ascii" || l == "ascii") return 20127;
    if (l == "iso-8859-1" || l == "latin1") return 28591;
    if (l == "iso-8859-2") return 28592;
    if (l == "iso-8859-15") return 28605;
    if (l == "windows-1250") return 1250;
    if (l == "windows-1251") return 1251;
    if (l == "windows-1252") return 1252;
    if (l == "windows-1253") return 1253;
    if (l == "windows-1254") return 1254;
    if (l == "windows-1255") return 1255;
    if (l == "windows-1256") return 1256;
    if (l == "windows-1257") return 1257;
    if (l == "windows-1258") return 1258;
    if (l == "shift_jis" || l == "shift-jis" || l == "sjis") return 932;
    if (l == "gb2312" || l == "gbk") return 936;
    if (l == "euc-kr" || l == "ks_c_5601-1987") return 949;
    if (l == "big5") return 950;
    return 0;
}

std::u16string codepage_to_encoding_name(UINT cp)
{
    switch (cp) {
    case 0:
    case 65001: return u"UTF-8";
    case 1200:  return u"UTF-16";
    case 1201:  return u"UTF-16BE";
    case 20127: return u"us-ascii";
    case 28591: return u"ISO-8859-1";
    case 1250:  return u"windows-1250";
    case 1251:  return u"windows-1251";
    case 1252:  return u"windows-1252";
    case 932:   return u"shift_jis";
    case 936:   return u"gb2312";
    case 949:   return u"euc-kr";
    case 950:   return u"big5";
    default:    return u"UTF-8";
    }
}

HRESULT decode_bytes_to_u16(const uint8_t *data, size_t len, UINT cp, tt::TryBuf &out, bool strip_bom = true)
{
    out = tt::TryBuf{};
    if (len == 0) return S_OK;

    if (cp == 1200 || cp == 1201) { /* UTF-16LE / UTF-16BE */
        if (strip_bom && len >= 2) {
            if (cp == 1200 && data[0] == 0xFF && data[1] == 0xFE) { data += 2; len -= 2; }
            else if (cp == 1201 && data[0] == 0xFE && data[1] == 0xFF) { data += 2; len -= 2; }
        }
        if ((len & 1) != 0) return MX_E_ENCODING_;
        size_t n = len / 2;
        char16_t tmp[1024];
        size_t off = 0;
        while (off < n) {
            size_t chunk = (n - off > 1024u) ? 1024u : (n - off);
            if (cp == 1200) {
                for (size_t i = 0; i < chunk; i++) {
                    size_t k = off + i;
                    tmp[i] = (char16_t)(data[2 * k] | ((uint16_t)data[2 * k + 1] << 8));
                }
            } else {
                for (size_t i = 0; i < chunk; i++) {
                    size_t k = off + i;
                    tmp[i] = (char16_t)(((uint16_t)data[2 * k] << 8) | data[2 * k + 1]);
                }
            }
            if (!out.append(tmp, chunk * sizeof(char16_t))) return E_OUTOFMEMORY_;
            off += chunk;
        }
        return S_OK;
    }
    if (cp == 65001) {
        if (strip_bom && len >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF) { data += 3; len -= 3; }
        size_t off = 0;
        std::u16string tmp;
        while (off < len) {
            size_t rem = len - off;
            size_t chunk = rem > 65536u ? 65536u : rem;
            if (chunk < rem) chunk -= tt_mb_tail(65001, (const char *)(data + off), chunk);
            if (!chunk) return MX_E_ENCODING_;
            tmp.clear();
            if (!tt_utf8_to_u16_strict(data + off, chunk, tmp)) return MX_E_ENCODING_;
            if (!tmp.empty() && !out.append(tmp.data(), tmp.size() * sizeof(char16_t))) return E_OUTOFMEMORY_;
            off += chunk;
        }
        return S_OK;
    }

    auto mb2wc = (int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int))api_xl_raw("kernel32", "MultiByteToWideChar");
    if (!mb2wc) return MX_E_ENCODING_;
    size_t off = 0;
    while (off < len) {
        size_t rem = len - off;
        size_t chunk = rem > 65536u ? 65536u : rem;
        if (chunk < rem) chunk -= tt_mb_tail(cp, (const char *)(data + off), chunk);
        if (!chunk) return MX_E_ENCODING_;
        int need = mb2wc(cp, 0, (const char *)(data + off), (int)chunk, nullptr, 0);
        if (need <= 0) return MX_E_ENCODING_;
        auto wbuf = tt::try_make_unique<WCHAR[]>((size_t)need);
        if (!wbuf) return E_OUTOFMEMORY_;
        if (mb2wc(cp, 0, (const char *)(data + off), (int)chunk, wbuf.get(), need) <= 0)
            return MX_E_ENCODING_;
        if (!out.append(wbuf.get(), (size_t)need * sizeof(WCHAR))) return E_OUTOFMEMORY_;
        off += chunk;
    }
    return S_OK;
}

HRESULT encode_u16_to_bytes(const std::u16string &in, UINT cp, tt::TryBuf &out)
{
    if (in.empty()) return S_OK;
    if (cp == 1200 || cp == 1201) { /* UTF-16LE / UTF-16BE */
        uint8_t tmp[2048];
        size_t off = 0;
        while (off < in.size()) {
            size_t chunk = (in.size() - off > 1024u) ? 1024u : (in.size() - off);
            if (cp == 1200) {
                for (size_t i = 0; i < chunk; i++) {
                    char16_t c = in[off + i];
                    tmp[2 * i] = (uint8_t)(c & 0xFF);
                    tmp[2 * i + 1] = (uint8_t)((c >> 8) & 0xFF);
                }
            } else {
                for (size_t i = 0; i < chunk; i++) {
                    char16_t c = in[off + i];
                    tmp[2 * i] = (uint8_t)((c >> 8) & 0xFF);
                    tmp[2 * i + 1] = (uint8_t)(c & 0xFF);
                }
            }
            if (!out.append(tmp, chunk * 2u)) return E_OUTOFMEMORY_;
            off += chunk;
        }
        return S_OK;
    }
    if (cp == 65001 || cp == 0) {
        size_t off = 0;
        std::string u8;
        while (off < in.size()) {
            size_t rem = in.size() - off;
            size_t chunk = rem > 32768u ? 32768u : rem;
            if (chunk < rem && in[off + chunk - 1] >= 0xD800 && in[off + chunk - 1] <= 0xDBFF) chunk--;
            if (!chunk) return E_FAIL_;
            u8.clear();
            if (!tt_u16_to_utf8_strict(in.substr(off, chunk), u8)) return E_FAIL_;
            if (!u8.empty() && !out.append(u8.data(), u8.size())) return E_OUTOFMEMORY_;
            off += chunk;
        }
        return S_OK;
    }

    auto wc2mb = (int (WINAPI *)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *))api_xl_raw("kernel32", "WideCharToMultiByte");
    if (!wc2mb) return E_FAIL_;
    size_t off = 0;
    while (off < in.size()) {
        size_t rem = in.size() - off;
        size_t chunk = rem > 65536u ? 65536u : rem;
        if (chunk < rem && in[off + chunk - 1] >= 0xD800 && in[off + chunk - 1] <= 0xDBFF) chunk--;
        if (!chunk) return E_FAIL_;
        int need = wc2mb(cp, 0, (const WCHAR *)(in.data() + off), (int)chunk, nullptr, 0, nullptr, nullptr);
        if (need <= 0) return E_FAIL_;
        auto cbuf = tt::try_make_unique<char[]>((size_t)need);
        if (!cbuf) return E_OUTOFMEMORY_;
        if (wc2mb(cp, 0, (const WCHAR *)(in.data() + off), (int)chunk, cbuf.get(), need, nullptr, nullptr) <= 0)
            return E_FAIL_;
        if (!out.append(cbuf.get(), (size_t)need)) return E_OUTOFMEMORY_;
        off += chunk;
    }
    return S_OK;
}

/* ================================================================== IXmlReaderInput / IXmlWriterOutput */

static inline void addref_xl(tt::IUnknown *p)
{
    if (tt_probe_com_iface(p, 3, true)) { tt::AppCall app; p->AddRef(); }
}

/* Tracks net AddRef/Release on live XmlReaderInputObj/XmlWriterOutputObj during foreign QI probes so
 * compliant delegating wrappers release their acquired ref while hostile non-AddRefing probes do not UAF. */
struct XmlQiScope {
    XmlQiScope *prev = nullptr;
    struct Entry { const void *obj; int net; };
    Entry ents[8] = {};
    int count = 0;
    void note(const void *obj, int delta)
    {
        for (int i = 0; i < count; i++) {
            if (ents[i].obj == obj) { ents[i].net += delta; return; }
        }
        if (delta > 0) {
            if (count < 8) { ents[count++] = { obj, delta }; return; }
            for (int i = 0; i < count; i++) {
                if (ents[i].net <= 0) { ents[i] = { obj, delta }; return; }
            }
        }
    }
    bool has_net_addref(const void *obj) const
    {
        for (int i = 0; i < count; i++)
            if (ents[i].obj == obj) return ents[i].net > 0;
        return false;
    }
};
static tt::FiberVal<XmlQiScope *> t_xml_qi_top;

static WINAPI [[gnu::noinline, gnu::cold]] void xml_qi_note_slow(const void *obj, int delta)
{
    for (XmlQiScope *s = t_xml_qi_top.get(); s; s = s->prev) s->note(obj, delta);
}
static inline void xml_qi_note(const void *obj, int delta)
{
    if (__builtin_expect(t_xml_qi_top.get() != nullptr, 0)) xml_qi_note_slow(obj, delta);
}

struct XmlQiGuard {
    XmlQiScope scope;
    tt::UnwindUndo undo;
    bool linked = false;
    __attribute__((always_inline)) XmlQiGuard()
        : undo([&] { return (void *)(scope.prev = t_xml_qi_top.get()); },
               [](void *prev) { t_xml_qi_top.set(static_cast<XmlQiScope *>(prev)); })
    {
        linked = t_xml_qi_top.set(&scope);
        if (!linked) undo.end();
    }
    __attribute__((always_inline)) ~XmlQiGuard()
    {
        if (linked) {
            undo.back();
            t_xml_qi_top.set(scope.prev);
            undo.end();
        }
    }
    XmlQiGuard(const XmlQiGuard &) = delete;
    XmlQiGuard &operator=(const XmlQiGuard &) = delete;
};

static inline void release_xl(tt::IUnknown *p)
{
    if (tt_probe_com_iface(p, 3, true)) { tt::AppCall app; p->Release(); }
}

class XmlReaderInputObj final : public tt::Com<XmlReaderInputObj, tt::IUnknown> {
    static pthread_mutex_t &live_lock()
    {
        static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
        return m;
    }
    static inline std::unordered_set<const void *> *s_live_set_ = nullptr;
    static WINAPI __attribute__((noinline, cold)) std::unordered_set<const void *> *live_set_init_slow()
    {
        alignas(std::unordered_set<const void *>) static unsigned char buf[sizeof(std::unordered_set<const void *>)];
        static auto *s = new (buf) std::unordered_set<const void *>();
        __atomic_store_n(&s_live_set_, s, __ATOMIC_RELEASE);
        return s;
    }
    static std::unordered_set<const void *> &live_set()
    {
        auto *p = __atomic_load_n(&s_live_set_, __ATOMIC_ACQUIRE);
        return __builtin_expect(p != nullptr, 1) ? *p : *live_set_init_slow();
    }

    LONG live_refs_ = 1;
    tt::IUnknown *input_ = nullptr;
    IMalloc_xl *malloc_ = nullptr;
    UINT codepage_ = 0;
    BOOL hint_ = FALSE;
    std::u16string enc_name_;
    std::u16string base_uri_;
public:
    XmlReaderInputObj(UINT cp, std::u16string enc, BOOL hint, std::u16string base)
        : codepage_(cp), hint_(hint), enc_name_(std::move(enc)), base_uri_(std::move(base)) {}
    void init(tt::IUnknown *input, IMalloc_xl *m)
    {
        addref_xl(input);
        input_ = input;
        addref_xl(m);
        malloc_ = m;
    }
    ~XmlReaderInputObj()
    {
        unpublish();
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<XmlReaderInputObj *>(p);
        if (!self || tt_unwind_ending) return;
        self->unpublish();
        tt::UnwindUndo retry(self, destroy, false, true);
        if (tt::IUnknown *in = self->input_) {
            self->input_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            release_xl(in);
        }
        if (IMalloc_xl *mal = self->malloc_) {
            self->malloc_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            release_xl(mal);
        }
        retry.end();
        delete self;
    }

    bool publish()
    {
        tt::SysvScopedLock l(live_lock());
        auto &s = live_set();
        if (!tt::try_hash_insert_probe(s)) return false;
        s.insert(static_cast<const void *>(static_cast<const tt::IUnknown *>(this)));
        return true;
    }
    void unpublish()
    {
        tt::SysvScopedLock l(live_lock());
        live_set().erase(static_cast<const void *>(static_cast<const tt::IUnknown *>(this)));
    }
    ULONG WINAPI AddRef() override
    {
        if (__builtin_expect(t_xml_qi_top.get() != nullptr, 0))
            xml_qi_note(static_cast<const void *>(static_cast<const tt::IUnknown *>(this)), 1);
        return (ULONG)__atomic_add_fetch(&live_refs_, 1, __ATOMIC_ACQ_REL);
    }
    ULONG WINAPI Release() override
    {
        if (__builtin_expect(t_xml_qi_top.get() != nullptr, 0))
            xml_qi_note(static_cast<const void *>(static_cast<const tt::IUnknown *>(this)), -1);
        LONG r = __atomic_sub_fetch(&live_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&live_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&live_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    static XmlReaderInputObj *try_acquire(tt::IUnknown *p)
    {
        if (!p) return nullptr;
        tt::SysvScopedLock l(live_lock());
        if (!live_set().count(static_cast<const void *>(p))) return nullptr;
        auto *obj = static_cast<XmlReaderInputObj *>(p);
        return obj->try_addref() ? obj : nullptr;
    }
    static bool is_live(const void *p)
    {
        if (!p) return false;
        tt::SysvScopedLock l(live_lock());
        return live_set().count(p) != 0;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IXmlReaderInput_ });
    }

    tt::IUnknown *raw_input() const { return input_; }
    UINT codepage() const { return codepage_; }
    BOOL is_hint() const { return hint_; }
    const std::u16string &enc_name() const { return enc_name_; }
    const std::u16string &base_uri() const { return base_uri_; }
};

class XmlWriterOutputObj final : public tt::Com<XmlWriterOutputObj, tt::IUnknown> {
    struct OutputIface final : tt::IUnknown {
        XmlWriterOutputObj *parent;
        explicit OutputIface(XmlWriterOutputObj *p) : parent(p) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return parent->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return parent->AddRef(); }
        ULONG WINAPI Release() override { return parent->Release(); }
    };

    static pthread_mutex_t &live_lock()
    {
        static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
        return m;
    }
    static inline std::unordered_map<const void *, XmlWriterOutputObj *> *s_live_map_ = nullptr;
    static WINAPI __attribute__((noinline, cold)) std::unordered_map<const void *, XmlWriterOutputObj *> *live_map_init_slow()
    {
        alignas(std::unordered_map<const void *, XmlWriterOutputObj *>) static unsigned char buf[sizeof(std::unordered_map<const void *, XmlWriterOutputObj *>)];
        static auto *m = new (buf) std::unordered_map<const void *, XmlWriterOutputObj *>();
        __atomic_store_n(&s_live_map_, m, __ATOMIC_RELEASE);
        return m;
    }
    static std::unordered_map<const void *, XmlWriterOutputObj *> &live_map()
    {
        auto *p = __atomic_load_n(&s_live_map_, __ATOMIC_ACQUIRE);
        return __builtin_expect(p != nullptr, 1) ? *p : *live_map_init_slow();
    }

    LONG live_refs_ = 1;
    tt::IUnknown *output_ = nullptr;
    IMalloc_xl *malloc_ = nullptr;
    UINT codepage_ = 65001;
    std::u16string enc_name_;
    OutputIface output_iface_{ this };
public:
    XmlWriterOutputObj(UINT cp, std::u16string enc)
        : codepage_(cp), enc_name_(std::move(enc)) {}
    void init(tt::IUnknown *output, IMalloc_xl *m)
    {
        addref_xl(output);
        output_ = output;
        addref_xl(m);
        malloc_ = m;
    }
    ~XmlWriterOutputObj()
    {
        unpublish();
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<XmlWriterOutputObj *>(p);
        if (!self || tt_unwind_ending) return;
        self->unpublish();
        tt::UnwindUndo retry(self, destroy, false, true);
        if (tt::IUnknown *out = self->output_) {
            self->output_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            release_xl(out);
        }
        if (IMalloc_xl *mal = self->malloc_) {
            self->malloc_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            release_xl(mal);
        }
        retry.end();
        delete self;
    }

    bool publish()
    {
        tt::SysvScopedLock l(live_lock());
        auto &m = live_map();
        const void *k0 = static_cast<const void *>(static_cast<const tt::IUnknown *>(this));
        const void *k1 = static_cast<const void *>(static_cast<const tt::IUnknown *>(&output_iface_));
        if (!tt::try_hash_insert_probe(m)) return false;
        m.emplace(k0, this);
        if (!tt::try_hash_insert_probe(m)) { m.erase(k0); return false; }
        m.emplace(k1, this);
        return true;
    }
    void unpublish()
    {
        tt::SysvScopedLock l(live_lock());
        auto &m = live_map();
        m.erase(static_cast<const void *>(static_cast<const tt::IUnknown *>(this)));
        m.erase(static_cast<const void *>(static_cast<const tt::IUnknown *>(&output_iface_)));
    }
    ULONG WINAPI AddRef() override
    {
        if (__builtin_expect(t_xml_qi_top.get() != nullptr, 0))
            xml_qi_note(static_cast<const void *>(this), 1);
        return (ULONG)__atomic_add_fetch(&live_refs_, 1, __ATOMIC_ACQ_REL);
    }
    ULONG WINAPI Release() override
    {
        if (__builtin_expect(t_xml_qi_top.get() != nullptr, 0))
            xml_qi_note(static_cast<const void *>(this), -1);
        LONG r = __atomic_sub_fetch(&live_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&live_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&live_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    static XmlWriterOutputObj *try_acquire(tt::IUnknown *p)
    {
        if (!p) return nullptr;
        tt::SysvScopedLock l(live_lock());
        auto &m = live_map();
        auto it = m.find(static_cast<const void *>(p));
        if (it == m.end()) return nullptr;
        return it->second->try_addref() ? it->second : nullptr;
    }
    static const void *live_owner(const void *p)
    {
        if (!p) return nullptr;
        tt::SysvScopedLock l(live_lock());
        auto &m = live_map();
        auto it = m.find(p);
        return it != m.end() ? static_cast<const void *>(it->second) : nullptr;
    }
    static bool is_live(const void *p)
    {
        return live_owner(p) != nullptr;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        GUID g{}; memcpy(&g, piid, sizeof g);
        if (guid_eq_xl(g, IID_IXmlWriterOutput_)) {
            AddRef();
            *out = static_cast<tt::IUnknown *>(&output_iface_);
            return S_OK;
        }
        return qi(g, out, {});
    }

    tt::IUnknown *raw_output() const { return output_; }
    UINT codepage() const { return codepage_; }
    const std::u16string &enc_name() const { return enc_name_; }
};

/* ================================================================== XML character predicates */

bool is_xml_ws(char16_t c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

bool is_xml_name_start(char16_t c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' || c == ':' ||
           (c >= 0xC0 && c <= 0xD6) || (c >= 0xD8 && c <= 0xF6) || (c >= 0xF8 && c <= 0x2FF) ||
           (c >= 0x370 && c <= 0x37D) || (c >= 0x37F && c <= 0x1FFF) ||
           (c >= 0x200C && c <= 0x200D) || (c >= 0x2070 && c <= 0x218F) ||
           (c >= 0x2C00 && c <= 0x2FEF) || (c >= 0x3001 && c <= 0xD7FF) ||
           (c >= 0xF900 && c <= 0xFDCF) || (c >= 0xFDF0 && c <= 0xFFFD);
}

bool is_xml_name_char(char16_t c)
{
    return is_xml_name_start(c) || (c >= '0' && c <= '9') || c == '-' || c == '.' ||
           c == 0xB7 || (c >= 0x0300 && c <= 0x036F) || (c >= 0x203F && c <= 0x2040);
}

void split_qname(const std::u16string &qname, std::u16string &prefix, std::u16string &local)
{
    size_t colon = qname.find(':');
    if (colon == std::u16string::npos) {
        prefix.clear();
        local = qname;
    } else {
        prefix = qname.substr(0, colon);
        local = qname.substr(colon + 1);
    }
}

/* ================================================================== IXmlReader Implementation */

class XmlReaderObj final : public tt::Com<XmlReaderObj, IXmlReader_> {
    struct Attr {
        std::u16string qname;
        std::u16string prefix;
        std::u16string local;
        std::u16string ns_uri;
        std::u16string value;
        UINT line = 1;
        UINT col = 1;
    };
    struct NsBinding {
        std::u16string prefix; /* empty = default namespace */
        std::u16string uri;
    };
    struct ElemFrame {
        std::u16string qname;
        std::u16string prefix;
        std::u16string local;
        std::u16string ns_uri;
        size_t ns_base = 0;
    };

    LONG live_refs_ = 1;
    IMalloc_xl *malloc_ = nullptr;
    IXmlResolver_ *resolver_ = nullptr;
    tt::IUnknown *multi_lang_ = nullptr;
    XmlReaderInputObj *input_obj_ = nullptr;
    ISequentialStream_xl *stream_ = nullptr;

    LONG_PTR conformance_ = XMLCONF_Document;
    LONG_PTR dtd_proc_ = XMLDTD_Prohibit;
    LONG_PTR read_state_ = XMLREADSTATE_Closed;
    LONG_PTR max_depth_ = 256;
    LONG_PTR max_entity_exp_ = 100000;
    BOOL random_access_ = FALSE;

    /* Streaming raw bytes + decoded UTF-16 window (normalized CRLF -> LF, fallible TryBuf) */
    tt::TryBuf raw_bytes_;
    tt::TryBuf u16_buf_;
    UINT cp_ = 65001;
    bool cp_detected_ = false;
    bool pending_cr_ = false;
    HRESULT stream_err_ = S_OK;
    size_t pos_ = 0;
    UINT line_ = 1;
    UINT col_ = 1;
    bool loaded_ = false;
    bool stream_eof_ = false;
    bool comment_pending_ = false;
    bool saw_root_ = false;
    bool root_closed_ = false;
    HRESULT last_error_ = S_OK;
    HRESULT deferred_error_ = S_OK;

    /* Current node state */
    UINT node_type_ = XMLNODE_None;
    std::u16string cur_qname_;
    std::u16string cur_prefix_;
    std::u16string cur_local_;
    std::u16string cur_ns_uri_;
    std::u16string cur_value_;
    UINT node_line_ = 0;
    UINT node_col_ = 0;
    bool is_empty_elem_ = false;
    size_t value_chunk_pos_ = 0;
    bool value_locked_ = false;

    std::vector<Attr> attrs_;
    int attr_idx_ = -1; /* -1 = on element/xmldecl itself, >= 0 = on attribute */
    bool pop_empty_next_ = false;
    size_t empty_ns_base_ = 0;

    std::vector<ElemFrame> elem_stack_;
    std::vector<std::pair<std::u16string, std::u16string>> entities_;   /* the internal subset's general entities */
    size_t entity_exp_count_ = 0;
    std::vector<NsBinding> ns_stack_;
    std::u16string base_uri_;
    std::u16string empty_str_;
    WCHAR *guest_empty_ = nullptr;
    WCHAR *guest_base_uri_ = nullptr;
    std::unordered_map<const std::u16string *, WCHAR *> node_guest_strs_;

    void clear_node_guest_strs()
    {
        for (auto &kv : node_guest_strs_) tt_heap_free(kv.second);
        node_guest_strs_.clear();
    }

    [[gnu::noinline, gnu::cold]] const WCHAR *WINAPI guest_str_for_slow(const std::u16string &s, bool is_base_uri)
    {
        if (s.empty()) {
            if (!guest_empty_) guest_empty_ = (WCHAR *)tt_heap_alloc(sizeof(WCHAR), true);
            return guest_empty_;
        }
        if (is_base_uri) {
            if (guest_base_uri_) return guest_base_uri_;
            size_t bytes = 0;
            if (!tt::checked_mul(s.size() + 1, sizeof(WCHAR), &bytes)) return nullptr;
            WCHAR *p = (WCHAR *)tt_heap_alloc(bytes, false);
            if (!p) return nullptr;
            memcpy(p, s.data(), s.size() * sizeof(WCHAR));
            p[s.size()] = 0;
            guest_base_uri_ = p;
            return p;
        }
        auto it = node_guest_strs_.find(&s);
        if (it != node_guest_strs_.end()) return it->second;
        size_t bytes = 0;
        if (!tt::checked_mul(s.size() + 1, sizeof(WCHAR), &bytes)) return nullptr;
        WCHAR *p = (WCHAR *)tt_heap_alloc(bytes, false);
        if (!p) return nullptr;
        memcpy(p, s.data(), s.size() * sizeof(WCHAR));
        p[s.size()] = 0;
        node_guest_strs_.emplace(&s, p);
        return p;
    }

    const WCHAR *WINAPI TT_NOSP guest_str_for(const std::u16string &s, bool is_base_uri)
    {
        if (s.empty()) {
            if (__builtin_expect(guest_empty_ != nullptr, 1)) return guest_empty_;
            return guest_str_for_slow(s, false);
        }
        if (is_base_uri && guest_base_uri_) return guest_base_uri_;
        return guest_str_for_slow(s, is_base_uri);
    }

    void clear_node()
    {
        clear_node_guest_strs();
        node_type_ = XMLNODE_None;
        cur_qname_.clear();
        cur_prefix_.clear();
        cur_local_.clear();
        cur_ns_uri_.clear();
        cur_value_.clear();
        attrs_.clear();
        attr_idx_ = -1;
        is_empty_elem_ = false;
        value_chunk_pos_ = 0;
        value_locked_ = false;
        comment_pending_ = false;
        deferred_error_ = S_OK;
    }

    void reset_stream_state()
    {
        if (stream_) {
            ISequentialStream_xl *s = stream_;
            stream_ = nullptr;
            if (tt_probe_com_iface(s, 3, true)) { tt::AppCall app; s->Release(); }
        }
        if (input_obj_) { input_obj_->Release(); input_obj_ = nullptr; }
        raw_bytes_ = tt::TryBuf();
        u16_buf_ = tt::TryBuf();
        cp_ = 65001;
        cp_detected_ = false;
        pending_cr_ = false;
        stream_err_ = S_OK;
        pos_ = 0;
        line_ = 1;
        col_ = 1;
        node_line_ = 0;
        node_col_ = 0;
        loaded_ = false;
        stream_eof_ = false;
        saw_root_ = false;
        root_closed_ = false;
        last_error_ = S_OK;
        pop_empty_next_ = false;
        empty_ns_base_ = 0;
        elem_stack_.clear();
        ns_stack_.clear();
        entities_.clear();
        entity_exp_count_ = 0;
        base_uri_.clear();
        tt_heap_free(guest_base_uri_);
        guest_base_uri_ = nullptr;
        clear_node();
    }

    /* <!ENTITY name "value"> declarations of the internal subset (DtdProcessing_Parse); the first one binds.
     * shortcut: the value is taken literally (no nested references or markup), extend if a program needs them */
    void read_entities(const std::u16string &sub)
    {
        for (size_t at = sub.find(u"<!ENTITY"); at != std::u16string::npos; at = sub.find(u"<!ENTITY", at + 1)) {
            size_t i = at + 8;
            while (i < sub.size() && is_xml_ws(sub[i])) i++;
            if (i < sub.size() && sub[i] == '%') continue;   /* a parameter entity */
            size_t n0 = i;
            while (i < sub.size() && !is_xml_ws(sub[i]) && sub[i] != '"' && sub[i] != '\'') i++;
            std::u16string name = sub.substr(n0, i - n0);
            while (i < sub.size() && is_xml_ws(sub[i])) i++;
            if (name.empty() || i >= sub.size() || (sub[i] != '"' && sub[i] != '\'')) continue;   /* external: not read */
            size_t end = sub.find(sub[i], i + 1);
            if (end != std::u16string::npos) entities_.push_back({ std::move(name), sub.substr(i + 1, end - i - 1) });
        }
    }

    std::u16string lookup_ns(const std::u16string &prefix, bool is_attr) const
    {
        if (prefix == u"xml") return u"http://www.w3.org/XML/1998/namespace";
        if (prefix == u"xmlns") return u"http://www.w3.org/2000/xmlns/";
        if (is_attr && prefix.empty()) return std::u16string(); /* unprefixed attrs are never in default ns */
        for (size_t i = ns_stack_.size(); i > 0; i--) {
            if (ns_stack_[i - 1].prefix == prefix) return ns_stack_[i - 1].uri;
        }
        return std::u16string();
    }

    bool has_ns_prefix(const std::u16string &prefix) const
    {
        if (prefix.empty() || prefix == u"xml" || prefix == u"xmlns") return true;
        for (size_t i = ns_stack_.size(); i > 0; i--) {
            if (ns_stack_[i - 1].prefix == prefix) return true;
        }
        return false;
    }

    const char16_t *bdata() const { return reinterpret_cast<const char16_t *>(u16_buf_.data()); }
    size_t blen() const { return u16_buf_.size() / sizeof(char16_t); }

    void compact_buf()
    {
        if (pos_ > 0) {
            u16_buf_.drop_front(pos_ * sizeof(char16_t));
            pos_ = 0;
        }
    }

    bool has_more()
    {
        if (pos_ < blen()) return true;
        if (stream_eof_ || FAILED(stream_err_)) return false;
        ensure_chars(1);
        return pos_ < blen();
    }

    char16_t peek(size_t off = 0)
    {
        if (pos_ + off >= blen() && !stream_eof_ && SUCCEEDED(stream_err_))
            ensure_chars(off + 1);
        return (pos_ + off < blen()) ? bdata()[pos_ + off] : 0;
    }

    char16_t next_ch()
    {
        if (!has_more()) return 0;
        char16_t c = bdata()[pos_++];
        if (c == '\n') { line_++; col_ = 1; }
        else { col_++; }
        return c;
    }

    bool match_lit(const char16_t *lit)
    {
        size_t len = 0;
        while (lit[len]) len++;
        size_t avail = blen() - pos_;
        size_t check = avail < len ? avail : len;
        const char16_t *p = bdata() + pos_;
        for (size_t i = 0; i < check; i++) {
            if (p[i] != lit[i]) return false;
        }
        if (check == len) return true;
        if (!stream_eof_ && SUCCEEDED(stream_err_))
            ensure_chars(len);
        if (blen() - pos_ < len) return false;
        p = bdata() + pos_;
        for (size_t i = check; i < len; i++) {
            if (p[i] != lit[i]) return false;
        }
        return true;
    }

    size_t find_lit(const char16_t *lit)
    {
        size_t l = 0;
        while (lit[l]) l++;
        if (!l) return pos_;
        size_t scan = pos_;
        for (;;) {
            size_t cur_len = blen();
            const char16_t *d = bdata();
            if (cur_len >= l) {
                for (size_t i = scan; i + l <= cur_len; i++) {
                    bool eq = true;
                    for (size_t j = 0; j < l; j++) {
                        if (d[i + j] != lit[j]) { eq = false; break; }
                    }
                    if (eq) return i;
                }
                scan = cur_len - (l - 1);
                if (scan < pos_) scan = pos_;
            }
            if (stream_eof_ || FAILED(stream_err_)) return std::u16string::npos;
            size_t before = blen();
            if (FAILED(refill_once()) || blen() == before) {
                if (stream_eof_ || FAILED(stream_err_)) return std::u16string::npos;
            }
        }
    }

    void advance_n(size_t n)
    {
        for (size_t i = 0; i < n && has_more(); i++) next_ch();
    }

    void skip_ws()
    {
        while (has_more() && is_xml_ws(bdata()[pos_])) next_ch();
    }

    HRESULT read_name(std::u16string &out)
    {
        out.clear();
        if (!has_more() || !is_xml_name_start(bdata()[pos_])) return FAILED(stream_err_) ? stream_err_ : WC_E_NAMECHARACTER_;
        out.push_back(next_ch());
        while (has_more() && is_xml_name_char(bdata()[pos_])) out.push_back(next_ch());
        return FAILED(stream_err_) ? stream_err_ : S_OK;
    }

    /* XML Namespaces QName: NCName (':' NCName)? — no leading/trailing/multiple ':', LocalPart starts with NCNameStartChar */
    HRESULT read_qname(std::u16string &out)
    {
        out.clear();
        if (!has_more() || !is_xml_name_start(bdata()[pos_]) || bdata()[pos_] == u':')
            return FAILED(stream_err_) ? stream_err_ : NC_E_QNAMECHARACTER_;
        out.push_back(next_ch());
        bool seen_colon = false, expect_local_start = false;
        while (has_more() && is_xml_name_char(bdata()[pos_])) {
            char16_t c = next_ch();
            if (c == u':') {
                if (seen_colon) return NC_E_QNAMECOLON_;
                seen_colon = true;
                expect_local_start = true;
            } else if (expect_local_start) {
                if (!is_xml_name_start(c)) return NC_E_QNAMECHARACTER_;
                expect_local_start = false;
            }
            out.push_back(c);
        }
        if (FAILED(stream_err_)) return stream_err_;
        if (expect_local_start) return NC_E_QNAMECHARACTER_;
        return S_OK;
    }

    HRESULT decode_entity(std::u16string &out)
    {
        /* Assumes '&' already consumed; box entity name across streaming Read AppCalls. */
        tt::Box<std::u16string> ent_box;
        if (!ent_box) return E_OUTOFMEMORY_;
        std::u16string &ent = *ent_box;
        bool found_semi = false;
        while (has_more()) {
            char16_t c = peek();
            if (c == u';') { next_ch(); found_semi = true; break; }
            if (c == u'<' || c == u'&' || is_xml_ws(c)) break;
            ent.push_back(next_ch());
        }
        if (FAILED(stream_err_)) return stream_err_;
        if (!found_semi) return WC_E_SEMICOLON_;
        if (ent == u"amp") { out.push_back('&'); return S_OK; }
        if (ent == u"lt")  { out.push_back('<'); return S_OK; }
        if (ent == u"gt")  { out.push_back('>'); return S_OK; }
        if (ent == u"quot") { out.push_back('"'); return S_OK; }
        if (ent == u"apos") { out.push_back('\''); return S_OK; }
        if (!ent.empty() && ent[0] == '#') {
            uint32_t code = 0;
            if (ent.size() >= 2 && ent[1] == 'x') {
                if (ent.size() == 2) return WC_E_HEXDIGIT_;
                for (size_t i = 2; i < ent.size(); i++) {
                    char16_t h = ent[i];
                    uint32_t dch = 0;
                    if (h >= '0' && h <= '9') dch = h - '0';
                    else if (h >= 'a' && h <= 'f') dch = h - 'a' + 10;
                    else if (h >= 'A' && h <= 'F') dch = h - 'A' + 10;
                    else return (i == 2) ? WC_E_HEXDIGIT_ : WC_E_SEMICOLON_;
                    if (code > 0x10FFFF) return WC_E_XMLCHARACTER_;
                    code = (code << 4) | dch;
                }
            } else {
                if (ent.size() == 1) return WC_E_DIGIT_;
                for (size_t i = 1; i < ent.size(); i++) {
                    char16_t dch = ent[i];
                    if (dch < '0' || dch > '9') return (i == 1) ? WC_E_DIGIT_ : WC_E_SEMICOLON_;
                    if (code > 0x10FFFF) return WC_E_XMLCHARACTER_;
                    code = code * 10 + (uint32_t)(dch - '0');
                }
            }
            /* XML 1.0 Char ::= #x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF] */
            bool valid_xml_char = code == 0x9 || code == 0xA || code == 0xD ||
                                  (code >= 0x20 && code <= 0xD7FF) ||
                                  (code >= 0xE000 && code <= 0xFFFD) ||
                                  (code >= 0x10000 && code <= 0x10FFFF);
            if (!valid_xml_char) return WC_E_XMLCHARACTER_;
            if (code <= 0xFFFF) {
                out.push_back((char16_t)code);
            } else {
                code -= 0x10000;
                out.push_back((char16_t)(0xD800 + (code >> 10)));
                out.push_back((char16_t)(0xDC00 + (code & 0x3FF)));
            }
            return S_OK;
        }
        for (const auto &e : entities_) {
            if (e.first == ent) {
                if (max_entity_exp_ > 0) {
                    if (entity_exp_count_ >= (size_t)max_entity_exp_)
                        return SC_E_MAXENTITYEXPANSION_;
                    entity_exp_count_++;
                }
                out += e.second;
                return S_OK;
            }
        }
        return WC_E_UNDECLAREDENTITY_;
    }

    HRESULT read_quoted_literal(std::u16string &val)
    {
        val.clear();
        char16_t quote = peek();
        if (FAILED(stream_err_)) return stream_err_;
        if (quote != '"' && quote != '\'') return WC_E_QUOTE_;
        next_ch();
        while (has_more()) {
            char16_t c = next_ch();
            if (c == quote) return S_OK;
            val.push_back(c);
        }
        return FAILED(stream_err_) ? stream_err_ : MX_E_INPUTEND_;
    }

    HRESULT read_attr_value(std::u16string &val)
    {
        val.clear();
        char16_t quote = peek();
        if (FAILED(stream_err_)) return stream_err_;
        if (quote != '"' && quote != '\'') return WC_E_QUOTE_;
        next_ch();
        while (has_more()) {
            char16_t c = next_ch();
            if (c == quote) return S_OK;
            if (c == '<') return WC_E_LESSTHAN_;
            if (c == '&') {
                HRESULT hr = decode_entity(val);
                if (FAILED(hr)) return hr;
            } else if (c == '\t' || c == '\n' || c == '\r') {
                val.push_back(' ');
            } else {
                val.push_back(c);
            }
        }
        return FAILED(stream_err_) ? stream_err_ : MX_E_INPUTEND_;
    }

    HRESULT detect_encoding_if_ready(bool &ready)
    {
        ready = false;
        if (cp_detected_) { ready = true; return S_OK; }
        const uint8_t *rb = (const uint8_t *)raw_bytes_.data();
        size_t rlen = raw_bytes_.size();
        if (!stream_eof_ && rlen < 4) return S_OK;
        /* If it may start with an <?xml declaration, gather up to 256 bytes or "?>" before deciding encoding */
        if (!stream_eof_ && rlen < 256) {
            size_t boff = (rlen >= 3 && rb[0] == 0xEF && rb[1] == 0xBB && rb[2] == 0xBF) ? 3 : 0;
            size_t avail = rlen > boff ? rlen - boff : 0;
            size_t pfx = avail < 5 ? avail : 5;
            if (pfx > 0 && memcmp(rb + boff, "<?xml", pfx) == 0) {
                if (avail < 5) return S_OK;
                bool has_end = false;
                for (size_t i = boff + 5; i + 1 < rlen; i++) {
                    if (rb[i] == '?' && rb[i + 1] == '>') { has_end = true; break; }
                }
                if (!has_end) return S_OK;
            }
        }

        UINT cp = 65001;
        bool explicit_cp = false;
        bool hint = false;
        if (input_obj_) {
            if (input_obj_->codepage() != 0) {
                cp = input_obj_->codepage();
                explicit_cp = true;
                hint = input_obj_->is_hint() != FALSE;
            } else if (!input_obj_->enc_name().empty()) {
                UINT mapped = encoding_name_to_codepage(input_obj_->enc_name());
                if (mapped == 0) return MX_E_ENCODING_;
                cp = mapped;
                explicit_cp = true;
                hint = input_obj_->is_hint() != FALSE;
            }
        }

        if (!explicit_cp || hint) {
            if (rlen >= 2 && rb[0] == 0xFF && rb[1] == 0xFE) cp = 1200;
            else if (rlen >= 2 && rb[0] == 0xFE && rb[1] == 0xFF) cp = 1201;
            else if (rlen >= 3 && rb[0] == 0xEF && rb[1] == 0xBB && rb[2] == 0xBF) cp = 65001;
            else if (rlen >= 4 && rb[0] != 0 && rb[1] == 0 && rb[2] != 0 && rb[3] == 0) cp = 1200;
            else if (rlen >= 4 && rb[0] == 0 && rb[1] != 0 && rb[2] == 0 && rb[3] != 0) cp = 1201;
            else {
                size_t scan = rlen < 256 ? rlen : 256;
                std::string head((const char *)rb, scan);
                if (head.rfind("<?xml", 0) == 0) {
                    size_t endq = head.find("?>");
                    size_t limit = (endq == std::string::npos) ? head.size() : endq;
                    size_t ep = head.find("encoding");
                    if (ep != std::string::npos && ep < limit) {
                        size_t q1 = head.find_first_of("\"'", ep);
                        if (q1 != std::string::npos && q1 < limit) {
                            char qc = head[q1];
                            size_t q2 = head.find(qc, q1 + 1);
                            if (q2 != std::string::npos && q2 < limit) {
                                std::u16string ename;
                                for (size_t k = q1 + 1; k < q2; k++) ename.push_back((char16_t)(unsigned char)head[k]);
                                UINT mapped = encoding_name_to_codepage(ename);
                                if (mapped == 0) return MX_E_ENCODING_;
                                cp = mapped;
                            }
                        }
                    }
                }
            }
        }

        /* Strip BOM once at stream start */
        if (cp == 1200 && rlen >= 2 && rb[0] == 0xFF && rb[1] == 0xFE) raw_bytes_.drop_front(2);
        else if (cp == 1201 && rlen >= 2 && rb[0] == 0xFE && rb[1] == 0xFF) raw_bytes_.drop_front(2);
        else if (cp == 65001 && rlen >= 3 && rb[0] == 0xEF && rb[1] == 0xBB && rb[2] == 0xBF) raw_bytes_.drop_front(3);

        cp_ = cp;
        cp_detected_ = true;
        ready = true;
        return S_OK;
    }

    HRESULT decode_available()
    {
        bool ready = false;
        HRESULT hr = detect_encoding_if_ready(ready);
        if (FAILED(hr)) return hr;
        if (!ready || raw_bytes_.size() == 0) return S_OK;

        size_t rlen = raw_bytes_.size();
        size_t take = rlen;
        if (!stream_eof_) {
            if (cp_ == 1200 || cp_ == 1201) take = rlen & ~(size_t)1;
            else take = rlen - tt_mb_tail(cp_, raw_bytes_.data(), rlen);
        }
        if (!take) return S_OK;

        tt::TryBuf decoded;
        HRESULT dhr = decode_bytes_to_u16((const uint8_t *)raw_bytes_.data(), take, cp_, decoded, false);
        if (FAILED(dhr)) return dhr;
        raw_bytes_.drop_front(take);

        const char16_t *dp = reinterpret_cast<const char16_t *>(decoded.data());
        size_t dn = decoded.size() / sizeof(char16_t);
        /* Normalize CRLF and CR to LF per XML 1.0 section 2.11 (tracking cross-chunk CR) */
        bool has_cr = pending_cr_;
        if (!has_cr) {
            for (size_t i = 0; i < dn; i++) { if (dp[i] == '\r') { has_cr = true; break; } }
        }
        if (!has_cr) {
            if (dn && !u16_buf_.append(dp, dn * sizeof(char16_t)))
                return E_OUTOFMEMORY_;
            return S_OK;
        }
        char16_t ntmp[1024];
        size_t ncnt = 0;
        for (size_t i = 0; i < dn; i++) {
            char16_t c = dp[i];
            if (pending_cr_) {
                pending_cr_ = false;
                if (c == '\n') continue;
            }
            if (c == '\r') {
                ntmp[ncnt++] = '\n';
                if (i + 1 < dn) {
                    if (dp[i + 1] == '\n') i++;
                } else {
                    pending_cr_ = true;
                }
            } else {
                ntmp[ncnt++] = c;
            }
            if (ncnt == 1024u) {
                if (!u16_buf_.append(ntmp, ncnt * sizeof(char16_t))) return E_OUTOFMEMORY_;
                ncnt = 0;
            }
        }
        if (ncnt && !u16_buf_.append(ntmp, ncnt * sizeof(char16_t)))
            return E_OUTOFMEMORY_;
        return S_OK;
    }

    HRESULT read_one_chunk()
    {
        if (stream_eof_) return S_OK;
        ISequentialStream_xl *stm = stream_;
        if (!stm) return E_FAIL_;
        tt::CallRefs refs;
        if (tt_probe_com_iface(stm, 3, true)) {
            { tt::AppCall app; stm->AddRef(); }
            refs.hold(stm, [](void *p) { release_xl((tt::IUnknown *)p); });
        }
        if (stream_ != stm) return E_FAIL_;
        constexpr size_t kChunkSz = 4096u;
        uint8_t chunk[kChunkSz];
        size_t got = 0;
        HRESULT hr = tt_istream_read_exact(stm, chunk, kChunkSz, &got, S_OK, false, false, false);
        if (FAILED(hr)) return hr;
        if (stream_ != stm) return E_FAIL_;
        if (got == 0) {
            stream_eof_ = true;
            return S_OK;
        }
        if (!raw_bytes_.append(chunk, got))
            return E_OUTOFMEMORY_;
        return S_OK;
    }

    HRESULT refill_once()
    {
        if (FAILED(stream_err_)) return stream_err_;
        if (!stream_eof_) {
            HRESULT hr = read_one_chunk();
            if (FAILED(hr)) { stream_err_ = hr; return hr; }
        }
        HRESULT hr = decode_available();
        if (FAILED(hr)) { stream_err_ = hr; return hr; }
        return S_OK;
    }

    HRESULT ensure_chars(size_t need)
    {
        if (FAILED(stream_err_)) return stream_err_;
        while (blen() - pos_ < need && !stream_eof_) {
            HRESULT hr = refill_once();
            if (FAILED(hr)) return hr;
        }
        if (stream_eof_ && raw_bytes_.size() > 0) {
            HRESULT hr = decode_available();
            if (FAILED(hr)) { stream_err_ = hr; return hr; }
        }
        return S_OK;
    }

    static bool raw_starts_incomplete_comment(const tt::TryBuf &raw)
    {
        const uint8_t *d = (const uint8_t *)raw.data();
        size_t sz = raw.size();
        size_t off = (sz >= 3 && d[0] == 0xEF && d[1] == 0xBB && d[2] == 0xBF) ? 3 : 0;
        if (sz < off + 4) return false;
        if (memcmp(d + off, "<!--", 4) != 0) return false;
        for (size_t i = off + 4; i + 2 < sz; i++)
            if (d[i] == '-' && d[i + 1] == '-' && d[i + 2] == '>') return false;
        return true;
    }

    HRESULT finish_pending_comment()
    {
        stream_err_ = S_OK;
        while (!cp_detected_) {
            HRESULT hr = refill_once();
            if (FAILED(hr)) {
                stream_err_ = S_OK;
                return hr == E_PENDING_ ? hr : fail_with(hr); /* keep interactive on E_PENDING */
            }
            if (stream_eof_) break;
        }
        if (pos_ == 0 && blen() >= 4 && match_lit(u"<!--")) {
            line_ = 1; col_ = 1;
            advance_n(4); /* skip "<!--" */
        }
        size_t end = find_lit(u"-->");
        if (FAILED(stream_err_)) {
            HRESULT hr = stream_err_;
            stream_err_ = S_OK;
            return hr == E_PENDING_ ? hr : fail_with(hr);
        }
        if (end == std::u16string::npos) return fail_with(WC_E_COMMENT_);
        std::u16string text(bdata() + pos_, end - pos_);
        if (text.find(u"--") != std::u16string::npos || (!text.empty() && text.back() == '-'))
            return fail_with(WC_E_COMMENT_);
        advance_n(end - pos_ + 3);
        auto g_it = node_guest_strs_.find(&cur_value_);
        if (g_it != node_guest_strs_.end()) { tt_heap_free(g_it->second); node_guest_strs_.erase(g_it); }
        cur_value_ = std::move(text);
        comment_pending_ = false;
        return S_OK;
    }

    HRESULT fail_with(HRESULT hr)
    {
        read_state_ = XMLREADSTATE_Error;
        last_error_ = hr;
        clear_node();
        node_line_ = line_;   /* Win11: GetLineNumber/Position report where the scanner failed */
        node_col_ = col_;
        return hr;
    }

    const Attr *cur_attr() const
    {
        size_t i = (size_t)attr_idx_;
        return (attr_idx_ >= 0 && i < attrs_.size()) ? &attrs_.data()[i] : nullptr;
    }

    HRESULT WINAPI TT_NOSP return_str(const std::u16string &s, const WCHAR **ppwsz, UINT *pcch, bool is_base_uri = false)
    {
        const std::u16string &src = s.empty() ? empty_str_ : s;
        if (ppwsz && !tt_mem_writable(ppwsz, sizeof(const WCHAR *))) return E_POINTER;
        if (pcch && !tt_mem_writable(pcch, sizeof(UINT))) return E_POINTER;
        if (ppwsz) {
            const WCHAR *ptr = guest_str_for(src, is_base_uri);
            if (!ptr) return E_OUTOFMEMORY_;
            if (!tt_poke_copy(ppwsz, &ptr, sizeof ptr)) return E_POINTER;
        }
        if (pcch) {
            UINT n = (UINT)src.size();
            if (!tt_poke_copy(pcch, &n, sizeof n)) return E_POINTER;
        }
        return S_OK;
    }

    [[gnu::noinline, gnu::cold]] HRESULT WINAPI get_value_cold(const WCHAR **value, UINT *value_length)
    {
        tt::SelfPin<XmlReaderObj> pin(this);
        if (comment_pending_) {
            HRESULT hr = finish_pending_comment();
            if (FAILED(hr)) {
                const WCHAR *nullp = nullptr;
                UINT z = 0;
                if (value) tt_poke_copy(value, &nullp, sizeof nullp);
                if (value_length) tt_poke_copy(value_length, &z, sizeof z);
                return hr;
            }
        }
        if (FAILED(deferred_error_)) {
            HRESULT hr = deferred_error_;
            const WCHAR *nullp = nullptr;
            UINT z = 0;
            if (value) tt_poke_copy(value, &nullp, sizeof nullp);
            if (value_length) tt_poke_copy(value_length, &z, sizeof z);
            return fail_with(hr);
        }
        return get_value_fast(value, value_length);
    }

    HRESULT WINAPI TT_NOSP get_value_fast(const WCHAR **value, UINT *value_length)
    {
        value_locked_ = true;
        const Attr *a = cur_attr();
        const std::u16string &src = a ? a->value : cur_value_;
        size_t off = (value_chunk_pos_ <= src.size()) ? value_chunk_pos_ : src.size();
        size_t rem = src.size() - off;
        if (value && !tt_mem_writable(value, sizeof(const WCHAR *))) return E_POINTER;
        if (value_length && !tt_mem_writable(value_length, sizeof(UINT))) return E_POINTER;
        if (value) {
            const WCHAR *ptr = nullptr;
            if (rem == 0) {
                ptr = guest_str_for(empty_str_, false);
            } else {
                const WCHAR *base = guest_str_for(src, false);
                if (base) ptr = base + off;
            }
            if (!ptr) return E_OUTOFMEMORY_;
            if (!tt_poke_copy(value, &ptr, sizeof ptr)) return E_POINTER;
        }
        if (value_length) {
            UINT n = (UINT)rem;
            if (!tt_poke_copy(value_length, &n, sizeof n)) return E_POINTER;
        }
        return S_OK;
    }

public:
    XmlReaderObj() = default;
    void init(IMalloc_xl *m)
    {
        addref_xl(m);
        malloc_ = m;
    }
    ~XmlReaderObj()
    {
        clear_node_guest_strs();
        tt_heap_free(guest_base_uri_);
        guest_base_uri_ = nullptr;
        tt_heap_free(guest_empty_);
        guest_empty_ = nullptr;
        reset_stream_state();
        release_xl(resolver_);
        release_xl(multi_lang_);
        release_xl(malloc_);
    }

    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&live_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&live_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) {
            ISequentialStream_xl *stm = stream_; stream_ = nullptr;
            XmlReaderInputObj *in_obj = input_obj_; input_obj_ = nullptr;
            IXmlResolver_ *res = resolver_; resolver_ = nullptr;
            tt::IUnknown *ml = multi_lang_; multi_lang_ = nullptr;
            IMalloc_xl *mal = malloc_; malloc_ = nullptr;
            delete this;
            tt::CallRefs refs;
            if (mal) refs.hold(mal, [](void *p) { release_xl((tt::IUnknown *)p); });
            if (ml) refs.hold(ml, [](void *p) { release_xl((tt::IUnknown *)p); });
            if (res) refs.hold(res, [](void *p) { release_xl((tt::IUnknown *)p); });
            if (in_obj) refs.hold(in_obj, [](void *p) { static_cast<XmlReaderInputObj *>(p)->Release(); });
            if (stm) refs.hold(stm, [](void *p) { release_xl((tt::IUnknown *)p); });
        }
        return (ULONG)r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IXmlReader_ });
    }

    HRESULT WINAPI SetInput(tt::IUnknown *input) override
    {
        tt::SelfPin<XmlReaderObj> pin(this);
        reset_stream_state();
        if (!input) {
            read_state_ = XMLREADSTATE_Initial;
            return S_OK;
        }
        if (!tt_probe_com_iface(input, 3, true)) {
            read_state_ = XMLREADSTATE_Closed;
            return E_INVALIDARG_;
        }

        if (XmlReaderInputObj *obj = XmlReaderInputObj::try_acquire(input)) {
            input_obj_ = obj; /* transfer CAS-acquired owning ref */
            base_uri_ = obj->base_uri();
            tt_heap_free(guest_base_uri_);
            guest_base_uri_ = nullptr;
            tt::IUnknown *inner = obj->raw_input();
            if (!inner || !tt_probe_com_iface(inner, 3, true)) {
                read_state_ = XMLREADSTATE_Closed;
                return inner ? E_INVALIDARG_ : E_NOINTERFACE;
            }
            /* Pin wrapper obj so re-entrant SetInput(nullptr) inside QI cannot free inner before fallback QI */
            tt::CallRefs refs;
            obj->AddRef();
            refs.hold(obj, [](void *p) { static_cast<XmlReaderInputObj *>(p)->Release(); });
            IStream_xl *stm = nullptr;
            GUID iid_stm = IID_IStream_xl;
            HRESULT shr;
            { tt::AppCall app; shr = inner->QueryInterface(iid_stm, (void **)&stm); }
            ISequentialStream_xl *new_stm = nullptr;
            if (SUCCEEDED(shr) && stm) {
                if (!tt_probe_com_iface(stm, 4, true)) {
                    if (tt_probe_com_iface(stm, 3, true)) { tt::AppCall app; stm->Release(); }
                    read_state_ = XMLREADSTATE_Closed;
                    return E_INVALIDARG_;
                }
                new_stm = stm;
            } else {
                GUID iid_seq = IID_ISequentialStream_xl;
                { tt::AppCall app; shr = inner->QueryInterface(iid_seq, (void **)&new_stm); }
                if (SUCCEEDED(shr) && new_stm) {
                    if (!tt_probe_com_iface(new_stm, 4, true)) {
                        if (tt_probe_com_iface(new_stm, 3, true)) { tt::AppCall app; new_stm->Release(); }
                        read_state_ = XMLREADSTATE_Closed;
                        return E_INVALIDARG_;
                    }
                } else {
                    /* Win7+/Win11 retains input_obj_ ref even when inner stream QI fails */
                    ISequentialStream_xl *prev = stream_;
                    stream_ = nullptr;
                    if (prev) release_xl(prev);
                    read_state_ = XMLREADSTATE_Closed;
                    return E_NOINTERFACE;
                }
            }
            ISequentialStream_xl *prev = stream_;
            stream_ = new_stm;
            if (prev) release_xl(prev);
            read_state_ = XMLREADSTATE_Initial;
            return S_OK;
        }

        /* Probe IID_IXmlReaderInput on foreign inputs for Win11 QI-order parity without downcasting. */
        tt::IUnknown *ri = nullptr;
        GUID iid_ri = IID_IXmlReaderInput_;
        HRESULT qhr;
        bool ri_release = false;
        {
            XmlQiGuard qg;
            { tt::AppCall app; qhr = input->QueryInterface(iid_ri, (void **)&ri); }
            if (SUCCEEDED(qhr) && ri)
                ri_release = !XmlReaderInputObj::is_live(ri) || qg.scope.has_net_addref(ri);
        }
        if (ri_release)
            release_xl(ri);

        IStream_xl *stm = nullptr;
        GUID iid_stm = IID_IStream_xl;
        HRESULT shr;
        { tt::AppCall app; shr = input->QueryInterface(iid_stm, (void **)&stm); }
        ISequentialStream_xl *new_stm = nullptr;
        if (SUCCEEDED(shr) && stm) {
            if (!tt_probe_com_iface(stm, 4, true)) {
                if (tt_probe_com_iface(stm, 3, true)) { tt::AppCall app; stm->Release(); }
                read_state_ = XMLREADSTATE_Closed;
                return E_INVALIDARG_;
            }
            new_stm = stm;
        } else {
            GUID iid_seq = IID_ISequentialStream_xl;
            { tt::AppCall app; shr = input->QueryInterface(iid_seq, (void **)&new_stm); }
            if (SUCCEEDED(shr) && new_stm) {
                if (!tt_probe_com_iface(new_stm, 4, true)) {
                    if (tt_probe_com_iface(new_stm, 3, true)) { tt::AppCall app; new_stm->Release(); }
                    read_state_ = XMLREADSTATE_Closed;
                    return E_INVALIDARG_;
                }
            } else {
                ISequentialStream_xl *prev = stream_;
                stream_ = nullptr;
                if (prev) release_xl(prev);
                read_state_ = XMLREADSTATE_Closed;
                return E_NOINTERFACE;
            }
        }
        ISequentialStream_xl *prev = stream_;
        stream_ = new_stm;
        if (prev) release_xl(prev);
        read_state_ = XMLREADSTATE_Initial;
        return S_OK;
    }

    HRESULT WINAPI GetProperty(UINT property, LONG_PTR *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(LONG_PTR))) return E_INVALIDARG_;
        tt::SelfPin<XmlReaderObj> pin(this);
        tt::CallRefs refs;
        tt::IUnknown *out_unk = nullptr;
        LONG_PTR v = 0;
        switch (property) {
        case XMLRPROP_MultiLanguage:
            out_unk = multi_lang_;
            if (out_unk && tt_probe_com_iface(out_unk, 3, true)) {
                { tt::AppCall app; out_unk->AddRef(); }
                refs.hold(out_unk, [](void *p) { release_xl((tt::IUnknown *)p); });
            }
            v = (LONG_PTR)out_unk;
            break;
        case XMLRPROP_ConformanceLevel:   v = conformance_; break;
        case XMLRPROP_RandomAccess:       v = random_access_; break;
        case XMLRPROP_XmlResolver:
            out_unk = resolver_;
            if (out_unk && tt_probe_com_iface(out_unk, 3, true)) {
                { tt::AppCall app; out_unk->AddRef(); }
                refs.hold(out_unk, [](void *p) { release_xl((tt::IUnknown *)p); });
            }
            v = (LONG_PTR)out_unk;
            break;
        case XMLRPROP_DtdProcessing:      v = dtd_proc_; break;
        case XMLRPROP_ReadState:          v = read_state_; break;
        case XMLRPROP_MaxElementDepth:    v = max_depth_; break;
        case XMLRPROP_MaxEntityExpansion: v = max_entity_exp_; break;
        default: return E_NOTIMPL;
        }
        if (!tt_poke_copy(value, &v, sizeof v)) return E_INVALIDARG_;
        if (out_unk) refs.give(out_unk);
        return S_OK;
    }

    HRESULT WINAPI SetProperty(UINT property, LONG_PTR value) override
    {
        tt::SelfPin<XmlReaderObj> pin(this);
        switch (property) {
        case XMLRPROP_MultiLanguage: {
            tt::IUnknown *next = (tt::IUnknown *)value;
            if (next && !tt_probe_com_iface(next, 3, true)) return E_INVALIDARG_;
            addref_xl(next);
            tt::IUnknown *old = multi_lang_;
            multi_lang_ = next;
            release_xl(old);
            return S_OK;
        }
        case XMLRPROP_ConformanceLevel:
            if (value < XMLCONF_Auto || value > XMLCONF_Document) return E_INVALIDARG_;
            conformance_ = value;
            return S_OK;
        case XMLRPROP_RandomAccess:
            random_access_ = value ? TRUE : FALSE;
            return S_OK;
        case XMLRPROP_XmlResolver: {
            IXmlResolver_ *next = (IXmlResolver_ *)value;
            if (next && !tt_probe_com_iface(next, 3, true)) return E_INVALIDARG_;
            addref_xl(next);
            IXmlResolver_ *old = resolver_;
            resolver_ = next;
            release_xl(old);
            return S_OK;
        }
        case XMLRPROP_DtdProcessing:
            if (value < XMLDTD_Prohibit || value > XMLDTD_Parse) return E_INVALIDARG_;
            dtd_proc_ = value;
            return S_OK;
        case XMLRPROP_MaxElementDepth:
            max_depth_ = value;
            return S_OK;
        case XMLRPROP_MaxEntityExpansion:
            max_entity_exp_ = value;
            return S_OK;
        case XMLRPROP_ReadState:
            return E_NOTIMPL;
        default:
            return E_NOTIMPL;
        }
    }

    HRESULT WINAPI Read(UINT *pNodeType) override
    {
        if (pNodeType && !tt_mem_writable(pNodeType, sizeof(UINT))) return E_POINTER;
        UINT out_nt = XMLNODE_None;
        HRESULT hr = read_impl(&out_nt);
        if (pNodeType && !tt_poke_copy(pNodeType, &out_nt, sizeof out_nt)) return E_POINTER;
        return hr;
    }

    HRESULT read_impl(UINT *pNodeType)
    {
        tt::SelfPin<XmlReaderObj> pin(this);
        auto set_nt = [&](UINT nt) {
            *pNodeType = nt;
        };

        if (read_state_ == XMLREADSTATE_Closed || read_state_ == XMLREADSTATE_EndOfFile) {
            set_nt(XMLNODE_None);
            return S_FALSE;
        }
        if (read_state_ == XMLREADSTATE_Error) {
            set_nt(XMLNODE_None);
            return last_error_;
        }

        if (!loaded_) {
            HRESULT hr = read_one_chunk();
            if (FAILED(hr)) { set_nt(XMLNODE_None); return hr == E_PENDING_ ? hr : fail_with(hr); }
            /* Defer reading remainder when first chunk starts an incomplete comment (streaming E_PENDING) */
            if (!stream_eof_ && raw_starts_incomplete_comment(raw_bytes_)) {
                loaded_ = true;
                read_state_ = XMLREADSTATE_Interactive;
                clear_node();
                node_line_ = 1;
                node_col_ = 5;
                node_type_ = XMLNODE_Comment;
                comment_pending_ = true;
                set_nt(node_type_);
                return S_OK;
            }
            pos_ = 0;
            line_ = 1;
            col_ = 1;
            loaded_ = true;
            hr = decode_available();
            if (FAILED(hr)) { set_nt(XMLNODE_None); return hr == E_PENDING_ ? hr : fail_with(hr); }
            hr = ensure_chars(1);
            if (FAILED(hr)) {
                stream_err_ = S_OK;
                set_nt(XMLNODE_None);
                return hr == E_PENDING_ ? hr : fail_with(hr);
            }
        } else if (comment_pending_) {
            HRESULT hr = finish_pending_comment();
            if (FAILED(hr)) { set_nt(XMLNODE_None); return hr; }
        } else if (FAILED(deferred_error_)) {
            HRESULT hr = deferred_error_;
            set_nt(XMLNODE_None);
            return fail_with(hr);
        }

        read_state_ = XMLREADSTATE_Interactive;

        if (pop_empty_next_) {
            ns_stack_.resize(empty_ns_base_);
            pop_empty_next_ = false;
        }
        clear_node();
        compact_buf();

        const size_t start_pos = pos_;
        const UINT start_line = line_, start_col = col_;
        const size_t start_ns = ns_stack_.size();
        const size_t start_exp = entity_exp_count_;
        auto fail_or_pending = [&](HRESULT e) -> HRESULT {
            stream_err_ = S_OK;
            set_nt(XMLNODE_None);
            if (e == E_PENDING_) {
                pos_ = start_pos;
                line_ = start_line;
                col_ = start_col;
                ns_stack_.resize(start_ns);
                entity_exp_count_ = start_exp;
                clear_node();
                return E_PENDING_;
            }
            ns_stack_.resize(start_ns);
            return fail_with(e);
        };

        if (!has_more()) {
            if (FAILED(stream_err_)) return fail_or_pending(stream_err_);
            if (!elem_stack_.empty()) { set_nt(XMLNODE_None); return fail_with(MX_E_INPUTEND_); }
            if (conformance_ == XMLCONF_Document && !saw_root_) { set_nt(XMLNODE_None); return fail_with(WC_E_ROOTELEMENT_); }
            read_state_ = XMLREADSTATE_EndOfFile;
            node_line_ = node_col_ = 0;   /* Win11 26100: no position once the input is done */
            set_nt(XMLNODE_None);
            return S_FALSE;
        }

        node_line_ = line_;
        node_col_ = col_;

        /* Box parse scratch strings/Attr across streaming ISequentialStream::Read AppCalls. */
        struct ReadScratch { std::u16string s1; Attr attr; };
        tt::Box<ReadScratch> sc;
        if (!sc) return fail_with(E_OUTOFMEMORY_);

        if (peek() == '<') {
            if (match_lit(u"<!--")) {
                advance_n(4);
                node_line_ = line_;
                node_col_ = col_;
                size_t end = find_lit(u"-->");
                if (FAILED(stream_err_)) return fail_or_pending(stream_err_);
                if (end == std::u16string::npos) {
                    node_type_ = XMLNODE_Comment;
                    deferred_error_ = WC_E_COMMENT_;
                    pos_ = blen();
                    set_nt(node_type_);
                    return S_OK;
                }
                sc->s1.assign(bdata() + pos_, end - pos_);
                if (sc->s1.find(u"--") != std::u16string::npos || (!sc->s1.empty() && sc->s1.back() == '-')) {
                    set_nt(XMLNODE_None);
                    return fail_with(WC_E_COMMENT_);
                }
                advance_n(end - pos_ + 3);
                node_type_ = XMLNODE_Comment;
                cur_value_ = std::move(sc->s1);
                set_nt(node_type_);
                return S_OK;
            }
            if (match_lit(u"<![CDATA[")) {
                advance_n(9);
                node_line_ = line_;
                node_col_ = col_;
                size_t end = find_lit(u"]]>");
                if (FAILED(stream_err_)) return fail_or_pending(stream_err_);
                if (end == std::u16string::npos) {
                    node_type_ = XMLNODE_CDATA;
                    deferred_error_ = WC_E_CDSECT_;
                    pos_ = blen();
                    set_nt(node_type_);
                    return S_OK;
                }
                cur_value_.assign(bdata() + pos_, end - pos_);
                advance_n(end - pos_ + 3);
                node_type_ = XMLNODE_CDATA;
                set_nt(node_type_);
                return S_OK;
            }
            if (match_lit(u"<!DOCTYPE")) {
                if (dtd_proc_ == XMLDTD_Prohibit) {
                    advance_n(2);   /* Win11 26100 reports the position of "DOCTYPE" */
                    set_nt(XMLNODE_None);
                    return fail_with(WC_E_DTDPROHIBITED_);
                }
                advance_n(9);
                skip_ws();
                node_line_ = line_;
                node_col_ = col_;
                std::u16string &name = sc->s1;
                HRESULT hr = read_name(name);
                if (FAILED(hr)) return fail_or_pending(hr);
                skip_ws();
                /* Parse optional PUBLIC "pub" "sys" or SYSTEM "sys" as DTD attributes */
                if (match_lit(u"PUBLIC") && is_xml_ws(peek(6))) {
                    sc->attr = Attr();
                    sc->attr.line = line_; sc->attr.col = col_;
                    sc->attr.qname = u"PUBLIC"; sc->attr.local = u"PUBLIC";
                    advance_n(6);
                    skip_ws();
                    hr = read_quoted_literal(sc->attr.value);
                    if (FAILED(hr)) return fail_or_pending(hr);
                    attrs_.push_back(std::move(sc->attr));
                    skip_ws();
                    sc->attr = Attr();
                    sc->attr.line = line_; sc->attr.col = col_;
                    sc->attr.qname = u"SYSTEM"; sc->attr.local = u"SYSTEM";
                    hr = read_quoted_literal(sc->attr.value);
                    if (FAILED(hr)) return fail_or_pending(hr);
                    attrs_.push_back(std::move(sc->attr));
                    skip_ws();
                } else if (match_lit(u"SYSTEM") && is_xml_ws(peek(6))) {
                    sc->attr = Attr();
                    sc->attr.line = line_; sc->attr.col = col_;
                    sc->attr.qname = u"SYSTEM"; sc->attr.local = u"SYSTEM";
                    advance_n(6);
                    skip_ws();
                    hr = read_quoted_literal(sc->attr.value);
                    if (FAILED(hr)) return fail_or_pending(hr);
                    attrs_.push_back(std::move(sc->attr));
                    skip_ws();
                }
                /* Scan optional internal subset [...] until closing '>' */
                int brackets = 0;
                char16_t in_q = 0;
                size_t subset_start = std::u16string::npos, subset_end = std::u16string::npos;
                while (has_more()) {
                    char16_t c = next_ch();
                    if (in_q) { if (c == in_q) in_q = 0; }
                    else if (c == '"' || c == '\'') in_q = c;
                    else if (c == '[') { if (brackets == 0) subset_start = pos_; brackets++; }
                    else if (c == ']' && brackets > 0) { brackets--; if (brackets == 0) subset_end = pos_ - 1; }
                    else if (c == '>' && brackets == 0) {
                        cur_local_ = name;
                        cur_qname_ = name;
                        if (subset_start != std::u16string::npos && subset_end != std::u16string::npos && subset_end >= subset_start) {
                            cur_value_.assign(bdata() + subset_start, subset_end - subset_start);
                            read_entities(cur_value_);
                        }
                        node_type_ = XMLNODE_DocumentType;
                        set_nt(node_type_);
                        return S_OK;
                    }
                }
                return fail_or_pending(FAILED(stream_err_) ? stream_err_ : MX_E_INPUTEND_);
            }
            if (match_lit(u"<?")) {
                advance_n(2);
                node_line_ = line_;
                node_col_ = col_;
                if (has_more() && bdata()[pos_] == u':') { set_nt(XMLNODE_None); return fail_with(WC_E_PI_); }
                if (FAILED(stream_err_)) return fail_or_pending(stream_err_);
                std::u16string &target = sc->s1;
                HRESULT hr = read_name(target);
                if (FAILED(hr)) return fail_or_pending(FAILED(stream_err_) ? stream_err_ : WC_E_PI_);
                if (target.find(u':') != std::u16string::npos) { set_nt(XMLNODE_None); return fail_with(NC_E_NAMECOLON_); }
                bool is_xml = (u16_to_ascii_lower(target) == "xml");
                if (is_xml) {
                    if (target != u"xml") { set_nt(XMLNODE_None); return fail_with(WC_E_PI_); }
                    /* Parse pseudo-attributes of XML declaration */
                    bool closed_decl = false;
                    while (has_more()) {
                        bool had_ws = false;
                        while (has_more() && is_xml_ws(bdata()[pos_])) { next_ch(); had_ws = true; }
                        if (match_lit(u"?>")) { advance_n(2); closed_decl = true; break; }
                        if (FAILED(stream_err_)) return fail_or_pending(stream_err_);
                        if (!had_ws) { set_nt(XMLNODE_None); return fail_with(WC_E_XMLDECL_); }
                        sc->attr = Attr();
                        sc->attr.line = line_; sc->attr.col = col_;
                        hr = read_name(sc->attr.qname);
                        if (FAILED(hr)) return fail_or_pending(hr);
                        sc->attr.local = sc->attr.qname;
                        skip_ws();
                        if (peek() != '=') return fail_or_pending(FAILED(stream_err_) ? stream_err_ : WC_E_EQUAL_);
                        next_ch();
                        skip_ws();
                        hr = read_attr_value(sc->attr.value);
                        if (FAILED(hr)) return fail_or_pending(hr);
                        attrs_.push_back(std::move(sc->attr));
                    }
                    if (!closed_decl) return fail_or_pending(FAILED(stream_err_) ? stream_err_ : MX_E_INPUTEND_);
                    if (attrs_.empty() || attrs_[0].qname != u"version" || attrs_[0].value != u"1.0") {
                        set_nt(XMLNODE_None);
                        return fail_with(WC_E_XMLDECL_);
                    }
                    node_type_ = XMLNODE_XmlDeclaration;
                    cur_local_ = u"xml";
                    cur_qname_ = u"xml";
                    set_nt(node_type_);
                    return S_OK;
                }
                /* Regular processing instruction */
                if (has_more() && !match_lit(u"?>")) {
                    if (FAILED(stream_err_)) return fail_or_pending(stream_err_);
                    if (!is_xml_ws(peek())) return fail_or_pending(FAILED(stream_err_) ? stream_err_ : WC_E_WHITESPACE_);
                    skip_ws();
                }
                size_t end = find_lit(u"?>");
                if (FAILED(stream_err_)) return fail_or_pending(stream_err_);
                if (end == std::u16string::npos) { set_nt(XMLNODE_None); return fail_with(WC_E_PI_); }
                cur_value_.assign(bdata() + pos_, end - pos_);
                advance_n(end - pos_ + 2);
                node_type_ = XMLNODE_ProcessingInstruction;
                cur_local_ = target;
                cur_qname_ = target;
                set_nt(node_type_);
                return S_OK;
            }
            if (match_lit(u"</")) {
                if (elem_stack_.empty() && !saw_root_) { set_nt(XMLNODE_None); return fail_with(NC_E_QNAMECHARACTER_); }
                advance_n(2);
                node_line_ = line_;
                node_col_ = col_;
                std::u16string &qname = sc->s1;
                HRESULT hr = read_qname(qname);
                if (FAILED(hr)) return fail_or_pending(hr);
                skip_ws();
                if (peek() != '>') return fail_or_pending(FAILED(stream_err_) ? stream_err_ : WC_E_GREATERTHAN_);
                next_ch();
                if (elem_stack_.empty()) {
                    set_nt(XMLNODE_None);
                    return fail_with(WC_E_SYNTAX_);
                }
                if (elem_stack_.back().qname != qname) {
                    UINT nl = node_line_, nc = node_col_;
                    set_nt(XMLNODE_None);
                    fail_with(WC_E_ELEMENTMATCH_);
                    node_line_ = nl; node_col_ = nc;   /* at the end tag's name (Win11 26100) */
                    return WC_E_ELEMENTMATCH_;
                }
                ElemFrame frame = std::move(elem_stack_.back());
                elem_stack_.pop_back();
                ns_stack_.resize(frame.ns_base);
                if (elem_stack_.empty()) root_closed_ = true;
                node_type_ = XMLNODE_EndElement;
                cur_qname_ = std::move(frame.qname);
                cur_prefix_ = std::move(frame.prefix);
                cur_local_ = std::move(frame.local);
                cur_ns_uri_ = std::move(frame.ns_uri);
                set_nt(node_type_);
                return S_OK;
            }
            if (FAILED(stream_err_)) return fail_or_pending(stream_err_);

            /* Start element */
            next_ch(); /* '<' */
            node_line_ = line_;
            node_col_ = col_;
            if (conformance_ == XMLCONF_Document && root_closed_) {
                set_nt(XMLNODE_None);
                return fail_with(WC_E_ROOTELEMENT_);
            }
            if (max_depth_ > 0 && (LONG_PTR)elem_stack_.size() >= max_depth_) {
                set_nt(XMLNODE_None);
                return fail_with(SC_E_MAXELEMENTDEPTH_);
            }

            std::u16string &qname = sc->s1;
            HRESULT hr = read_qname(qname);
            if (FAILED(hr)) return fail_or_pending(hr);

            size_t ns_base = ns_stack_.size();
            bool empty_elem = false;
            for (;;) {
                bool had_ws = false;
                while (has_more() && is_xml_ws(bdata()[pos_])) { next_ch(); had_ws = true; }
                if (match_lit(u"/>")) { advance_n(2); empty_elem = true; break; }
                if (peek() == '>') { next_ch(); break; }
                if (FAILED(stream_err_)) return fail_or_pending(stream_err_);
                if (!has_more()) return fail_or_pending(FAILED(stream_err_) ? stream_err_ : MX_E_INPUTEND_);
                if (!had_ws) { set_nt(XMLNODE_None); return fail_with(WC_E_WHITESPACE_); }

                sc->attr = Attr();
                sc->attr.line = line_; sc->attr.col = col_;
                hr = read_qname(sc->attr.qname);
                if (FAILED(hr)) return fail_or_pending(hr);
                split_qname(sc->attr.qname, sc->attr.prefix, sc->attr.local);
                skip_ws();
                if (peek() != '=') return fail_or_pending(FAILED(stream_err_) ? stream_err_ : WC_E_EQUAL_);
                next_ch();
                skip_ws();
                hr = read_attr_value(sc->attr.value);
                if (FAILED(hr)) return fail_or_pending(hr);

                if (sc->attr.qname == u"xmlns") {
                    ns_stack_.push_back({ std::u16string(), sc->attr.value });
                } else if (sc->attr.prefix == u"xmlns") {
                    ns_stack_.push_back({ sc->attr.local, sc->attr.value });
                }
                attrs_.push_back(std::move(sc->attr));
            }

            /* Resolve namespaces on element and attributes, check duplicate attributes */
            std::u16string epref, elocal;
            split_qname(qname, epref, elocal);
            if (!has_ns_prefix(epref)) {
                ns_stack_.resize(ns_base);
                set_nt(XMLNODE_None);
                return fail_with(NC_E_UNDECLAREDPREFIX_);
            }
            std::u16string ens = lookup_ns(epref, false);

            for (size_t i = 0; i < attrs_.size(); i++) {
                Attr &a = attrs_[i];
                if (a.qname == u"xmlns") {
                    a.ns_uri = u"http://www.w3.org/2000/xmlns/";
                } else if (a.prefix == u"xmlns") {
                    a.ns_uri = u"http://www.w3.org/2000/xmlns/";
                } else {
                    if (!has_ns_prefix(a.prefix)) {
                        ns_stack_.resize(ns_base);
                        set_nt(XMLNODE_None);
                        return fail_with(NC_E_UNDECLAREDPREFIX_);
                    }
                    a.ns_uri = lookup_ns(a.prefix, true);
                }
                for (size_t j = 0; j < i; j++) {
                    if (attrs_[j].local == a.local && attrs_[j].ns_uri == a.ns_uri) {
                        ns_stack_.resize(ns_base);
                        set_nt(XMLNODE_None);
                        return fail_with(WC_E_UNIQUEATTRIBUTE_);
                    }
                }
            }

            saw_root_ = true;
            node_type_ = XMLNODE_Element;
            cur_qname_ = qname;
            cur_prefix_ = epref;
            cur_local_ = elocal;
            cur_ns_uri_ = ens;
            is_empty_elem_ = empty_elem;

            if (empty_elem) {
                pop_empty_next_ = true;
                empty_ns_base_ = ns_base;
                if (elem_stack_.empty()) root_closed_ = true;
            } else {
                elem_stack_.push_back({ qname, epref, elocal, ens, ns_base });
            }
            set_nt(node_type_);
            return S_OK;
        }

        /* Text or Whitespace node up to next '<' */
        std::u16string &text = sc->s1;
        bool all_ws = true;
        while (has_more()) {
            const char16_t *d = bdata();
            size_t len = blen();
            char16_t c = d[pos_];
            if (c == '<') break;
            if (c == ']') {
                if (conformance_ == XMLCONF_Document && elem_stack_.empty()) {
                    set_nt(XMLNODE_None);
                    return fail_with(WC_E_SYNTAX_);
                }
                if (match_lit(u"]]>")) {
                    set_nt(XMLNODE_None);
                    return fail_with(WC_E_CDSECTEND_);
                }
                if (FAILED(stream_err_)) return fail_or_pending(stream_err_);
                all_ws = false;
                text.push_back(next_ch());
                continue;
            }
            if (c == '&') {
                if (conformance_ == XMLCONF_Document && elem_stack_.empty()) {
                    set_nt(XMLNODE_None);
                    return fail_with(WC_E_SYNTAX_);
                }
                all_ws = false;
                next_ch();
                HRESULT hr = decode_entity(text);
                if (FAILED(hr)) return fail_or_pending(hr);
                continue;
            }
            size_t run_start = pos_;
            while (pos_ < len) {
                char16_t ch = d[pos_];
                if (ch == '<' || ch == '&' || ch == ']') break;
                if (!is_xml_ws(ch)) {
                    if (conformance_ == XMLCONF_Document && elem_stack_.empty()) {
                        set_nt(XMLNODE_None);
                        return fail_with(WC_E_SYNTAX_);
                    }
                    all_ws = false;
                }
                if (ch == '\n') { line_++; col_ = 1; } else { col_++; }
                pos_++;
            }
            text.append(d + run_start, pos_ - run_start);
        }
        if (FAILED(stream_err_)) return fail_or_pending(stream_err_);
        if (!all_ws && conformance_ == XMLCONF_Document && elem_stack_.empty()) {
            set_nt(XMLNODE_None);
            return fail_with(WC_E_SYNTAX_);
        }
        cur_value_ = std::move(text);
        node_type_ = all_ws ? XMLNODE_Whitespace : XMLNODE_Text;
        set_nt(node_type_);
        return S_OK;
    }

    HRESULT WINAPI TT_NOSP GetNodeType(UINT *node_type) override
    {
        if (!node_type) return E_INVALIDARG_;
        if (read_state_ == XMLREADSTATE_Closed || read_state_ == XMLREADSTATE_EndOfFile || read_state_ == XMLREADSTATE_Error) {
            UINT nt = XMLNODE_None;
            return tt_poke_copy(node_type, &nt, sizeof nt) ? S_FALSE : E_INVALIDARG_;
        }
        UINT nt = (attr_idx_ >= 0) ? XMLNODE_Attribute : node_type_;
        return tt_poke_copy(node_type, &nt, sizeof nt) ? S_OK : E_INVALIDARG_;
    }

    HRESULT WINAPI MoveToFirstAttribute() override
    {
        if (attrs_.empty()) return S_FALSE;
        attr_idx_ = 0;
        value_chunk_pos_ = 0;
        value_locked_ = false;
        return S_OK;
    }

    HRESULT WINAPI MoveToNextAttribute() override
    {
        if (attrs_.empty()) return S_FALSE;
        if (attr_idx_ + 1 >= (int)attrs_.size()) return S_FALSE;
        attr_idx_++;
        value_chunk_pos_ = 0;
        value_locked_ = false;
        return S_OK;
    }

    HRESULT WINAPI MoveToAttributeByName(const WCHAR *local_name, const WCHAR *namespaceUri) override
    {
        if (!local_name) return E_INVALIDARG_;
        std::u16string loc, ns;
        if (!read_guest_wstr_xl(local_name, loc)) return E_INVALIDARG_;
        if (namespaceUri && !read_guest_wstr_xl(namespaceUri, ns)) return E_INVALIDARG_;
        for (size_t i = 0; i < attrs_.size(); i++) {
            if (attrs_[i].local == loc && attrs_[i].ns_uri == ns) {
                attr_idx_ = (int)i;
                value_chunk_pos_ = 0;
                value_locked_ = false;
                return S_OK;
            }
        }
        return S_FALSE;
    }

    HRESULT WINAPI MoveToElement() override
    {
        if (attr_idx_ < 0) return S_FALSE;
        attr_idx_ = -1;
        value_chunk_pos_ = 0;
        value_locked_ = false;
        return S_OK;
    }

    HRESULT WINAPI TT_NOSP GetQualifiedName(const WCHAR **qualifiedName, UINT *qualifiedName_length) override
    {
        if (const Attr *a = cur_attr())
            return return_str(a->prefix.empty() ? a->local : a->qname, qualifiedName, qualifiedName_length);
        return return_str(cur_prefix_.empty() ? cur_local_ : cur_qname_, qualifiedName, qualifiedName_length);
    }

    HRESULT WINAPI TT_NOSP GetNamespaceUri(const WCHAR **namespaceUri, UINT *namespaceUri_length) override
    {
        if (const Attr *a = cur_attr()) return return_str(a->ns_uri, namespaceUri, namespaceUri_length);
        return return_str(cur_ns_uri_, namespaceUri, namespaceUri_length);
    }

    HRESULT WINAPI TT_NOSP GetLocalName(const WCHAR **local_name, UINT *local_name_length) override
    {
        if (const Attr *a = cur_attr()) return return_str(a->local, local_name, local_name_length);
        return return_str(cur_local_, local_name, local_name_length);
    }

    HRESULT WINAPI TT_NOSP GetPrefix(const WCHAR **prefix, UINT *prefix_length) override
    {
        if (const Attr *a = cur_attr()) return return_str(a->prefix, prefix, prefix_length);
        return return_str(cur_prefix_, prefix, prefix_length);
    }

    HRESULT WINAPI TT_NOSP GetValue(const WCHAR **value, UINT *value_length) override
    {
        if (__builtin_expect(comment_pending_ || FAILED(deferred_error_), 0))
            return get_value_cold(value, value_length);
        return get_value_fast(value, value_length);
    }

    HRESULT WINAPI ReadValueChunk(WCHAR *buffer, UINT chunk_size, UINT *read) override
    {
        tt::SelfPin<XmlReaderObj> pin(this);
        UINT z = 0;
        if (read && !tt_poke_copy(read, &z, sizeof z)) return E_POINTER;
        if (chunk_size == 0) return S_OK;
        size_t bytes = 0;
        if (!buffer || !tt::checked_mul((size_t)chunk_size, sizeof(WCHAR), &bytes) || !tt_mem_writable(buffer, bytes))
            return E_INVALIDARG_;
        if (value_locked_) return S_FALSE;
        if (comment_pending_) {
            HRESULT hr = finish_pending_comment();
            if (FAILED(hr)) return hr;
        }
        if (FAILED(deferred_error_)) return fail_with(deferred_error_);
        const std::u16string &src = (attr_idx_ >= 0) ? attrs_[(size_t)attr_idx_].value : cur_value_;
        if (value_chunk_pos_ >= src.size()) return S_FALSE;
        size_t avail = src.size() - value_chunk_pos_;
        UINT n = (chunk_size < avail) ? chunk_size : (UINT)avail;
        if (n > 0 && !tt_poke_copy(buffer, src.data() + value_chunk_pos_, (size_t)n * sizeof(WCHAR)))
            return E_POINTER;
        value_chunk_pos_ += n;
        if (read && !tt_poke_copy(read, &n, sizeof n)) return E_POINTER;
        return S_OK;
    }

    HRESULT WINAPI TT_NOSP GetBaseUri(const WCHAR **baseUri, UINT *baseUri_length) override
    {
        return return_str(base_uri_, baseUri, baseUri_length, true);
    }

    BOOL WINAPI IsDefault() override { return FALSE; }

    BOOL WINAPI IsEmptyElement() override
    {
        return (attr_idx_ < 0 && node_type_ == XMLNODE_Element && is_empty_elem_) ? TRUE : FALSE;
    }

    HRESULT WINAPI TT_NOSP GetLineNumber(UINT *lineNumber) override
    {
        if (!lineNumber) return E_INVALIDARG_;
        if (read_state_ == XMLREADSTATE_Closed) {
            UINT z = 0;
            return tt_poke_copy(lineNumber, &z, sizeof z) ? S_FALSE : E_INVALIDARG_;
        }
        if (read_state_ == XMLREADSTATE_Initial) {
            UINT z = 0;
            return tt_poke_copy(lineNumber, &z, sizeof z) ? S_OK : E_INVALIDARG_;
        }
        UINT ln = (attr_idx_ >= 0) ? attrs_[(size_t)attr_idx_].line : node_line_;
        return tt_poke_copy(lineNumber, &ln, sizeof ln) ? S_OK : E_INVALIDARG_;
    }

    HRESULT WINAPI TT_NOSP GetLinePosition(UINT *linePosition) override
    {
        if (!linePosition) return E_INVALIDARG_;
        if (read_state_ == XMLREADSTATE_Closed) {
            UINT z = 0;
            return tt_poke_copy(linePosition, &z, sizeof z) ? S_FALSE : E_INVALIDARG_;
        }
        if (read_state_ == XMLREADSTATE_Initial) {
            UINT z = 0;
            return tt_poke_copy(linePosition, &z, sizeof z) ? S_OK : E_INVALIDARG_;
        }
        UINT lp = (attr_idx_ >= 0) ? attrs_[(size_t)attr_idx_].col : node_col_;
        return tt_poke_copy(linePosition, &lp, sizeof lp) ? S_OK : E_INVALIDARG_;
    }

    HRESULT WINAPI TT_NOSP GetAttributeCount(UINT *attributeCount) override
    {
        if (!attributeCount) return E_INVALIDARG_;
        UINT cnt = (UINT)attrs_.size();
        return tt_poke_copy(attributeCount, &cnt, sizeof cnt) ? S_OK : E_INVALIDARG_;
    }

    HRESULT WINAPI TT_NOSP GetDepth(UINT *depth) override
    {
        if (!depth) return E_INVALIDARG_;
        UINT d = 0;
        if (read_state_ == XMLREADSTATE_Interactive && node_type_ != XMLNODE_None) {
            d = (UINT)elem_stack_.size();
            if (node_type_ == XMLNODE_Element && !is_empty_elem_ && d > 0) d--;
            else if (node_type_ == XMLNODE_EndElement) d++;
            if (attr_idx_ >= 0) d++;
        }
        return tt_poke_copy(depth, &d, sizeof d) ? S_OK : E_INVALIDARG_;
    }

    BOOL WINAPI IsEOF() override { return read_state_ == XMLREADSTATE_EndOfFile ? TRUE : FALSE; }
};

/* ================================================================== IXmlWriter Implementation */

class XmlWriterObj final : public tt::Com<XmlWriterObj, IXmlWriter_> {
    struct Elem {
        std::u16string qname;
        bool has_children = false;
        bool has_text = false;
        size_t ns_base = 0;
    };
    struct NsDecl {
        std::u16string prefix;
        std::u16string uri;
    };

    IMalloc_xl *malloc_ = nullptr;
    tt::IUnknown *multi_lang_ = nullptr;
    XmlWriterOutputObj *output_obj_ = nullptr;
    ISequentialStream_xl *stream_ = nullptr;
    UINT codepage_ = 65001;
    bool encoding_invalid_ = false;
    std::u16string enc_name_ = u"UTF-8";

    static bool is_supported_writer_codepage(UINT cp)
    {
        if (cp == 65001 || cp == 1200 || cp == 1201) return true;
        if (cp == 0) return false;
        auto wc2mb = (int (WINAPI *)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *))api_xl_raw(
            "kernel32", "WideCharToMultiByte");
        if (!wc2mb) return false;
        WCHAR sample = 'a';
        return wc2mb(cp, 0, &sample, 1, nullptr, 0, nullptr, nullptr) > 0;
    }

    HRESULT check_output() const
    {
        if (!stream_) return E_UNEXPECTED_;
        if (encoding_invalid_) return MX_E_ENCODING_;
        return S_OK;
    }

    HRESULT check_writable() const
    {
        if (HRESULT hr = check_output(); FAILED(hr)) return hr;
        if (writer_error_ || doc_closed_) return WR_E_INVALIDACTION_;
        return S_OK;
    }

    HRESULT fail_action()
    {
        writer_error_ = true;
        return WR_E_INVALIDACTION_;
    }

    static bool is_valid_ncname(const std::u16string &s)
    {
        if (s.empty() || !is_xml_name_start(s[0]) || s[0] == ':') return false;
        for (size_t i = 1; i < s.size(); i++)
            if (!is_xml_name_char(s[i]) || s[i] == ':') return false;
        return true;
    }

    static bool is_valid_xml_name(const std::u16string &s)
    {
        if (s.empty() || !is_xml_name_start(s[0])) return false;
        for (size_t i = 1; i < s.size(); i++)
            if (!is_xml_name_char(s[i])) return false;
        return true;
    }

    static bool is_valid_pubid_char(char16_t c)
    {
        if (c == 0x20 || c == 0x0D || c == 0x0A) return true;
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) return true;
        switch (c) {
        case '-': case '\'': case '(': case ')': case '+': case ',': case '.': case '/':
        case ':': case '=': case '?': case ';': case '!': case '*': case '#': case '@':
        case '$': case '_': case '%': return true;
        default: return false;
        }
    }

    BOOL indent_ = FALSE;
    BOOL bom_ = TRUE;
    BOOL omit_decl_ = FALSE;
    LONG_PTR conformance_ = XMLCONF_Document;

    static bool is_valid_qname(const std::u16string &s)
    {
        size_t colon = s.find(':');
        if (colon == std::u16string::npos) return is_valid_ncname(s);
        return is_valid_ncname(s.substr(0, colon)) && is_valid_ncname(s.substr(colon + 1));
    }

    bool bom_written_ = false;
    bool wrote_any_ = false;
    bool start_tag_open_ = false;
    bool doc_started_ = false;
    bool xml_pi_written_ = false;
    bool doc_closed_ = false;
    bool writer_error_ = false;
    bool root_written_ = false;
    bool doctype_written_ = false;
    bool top_text_ = false;   /* text was written outside any element */
    UINT auto_prefix_idx_ = 0;
    std::vector<Elem> stack_;
    std::vector<NsDecl> ns_stack_;
    std::vector<NsDecl> pending_ns_;
    std::vector<std::u16string> cur_attr_names_;
    std::u16string out_buf_;

    void reset_output()
    {
        if (stream_) {
            ISequentialStream_xl *s = stream_;
            stream_ = nullptr;
            if (tt_probe_com_iface(s, 3, true)) { tt::AppCall app; s->Release(); }
        }
        if (output_obj_) { output_obj_->Release(); output_obj_ = nullptr; }
        codepage_ = 65001;
        encoding_invalid_ = false;
        enc_name_ = u"UTF-8";
        bom_written_ = false;
        wrote_any_ = false;
        start_tag_open_ = false;
        doc_started_ = false;
        xml_pi_written_ = false;
        doc_closed_ = false;
        writer_error_ = false;
        root_written_ = false;
        doctype_written_ = false;
        top_text_ = false;
        auto_prefix_idx_ = 0;
        stack_.clear();
        ns_stack_.clear();
        pending_ns_.clear();
        cur_attr_names_.clear();
        out_buf_.clear();
    }

    bool emit_pending_ns(size_t tail_reserve = 0)
    {
        size_t saved = out_buf_.size();
        size_t saved_attrs = cur_attr_names_.size();
        for (const auto &d : pending_ns_) {
            std::u16string qn;
            size_t qn_len = d.prefix.empty() ? 5u : 6u + d.prefix.size();
            if (qn_len < d.prefix.size() || !tt::try_str_reserve(qn, qn_len)) {
                out_buf_.resize(saved); cur_attr_names_.resize(saved_attrs); return false;
            }
            if (d.prefix.empty()) qn.assign(u"xmlns", 5);
            else { qn.assign(u"xmlns:", 6); qn.append(d.prefix); }
            bool dup = false;
            for (const auto &ex : cur_attr_names_) if (ex == qn) { dup = true; break; }
            if (dup) continue;
            size_t need = 0;
            if (!tt::try_vec_grow(cur_attr_names_, cur_attr_names_.size() + 1u) ||
                __builtin_add_overflow(out_buf_.size(), qn.size(), &need) ||
                __builtin_add_overflow(need, (size_t)4u, &need) ||
                !tt::try_str_reserve(out_buf_, need)) {
                out_buf_.resize(saved); cur_attr_names_.resize(saved_attrs); return false;
            }
            cur_attr_names_.push_back(std::move(qn));
            out_buf_.push_back(' ');
            out_buf_.append(cur_attr_names_.back());
            out_buf_.append(u"=\"");
            if (!append_escaped_text(d.uri.data(), d.uri.size(), true) ||
                !tt::try_str_reserve(out_buf_, out_buf_.size() + 1u)) {
                out_buf_.resize(saved); cur_attr_names_.resize(saved_attrs); return false;
            }
            out_buf_.push_back('"');
        }
        size_t end_need = 0;
        if (tail_reserve &&
            (__builtin_add_overflow(out_buf_.size(), tail_reserve, &end_need) ||
             !tt::try_str_reserve(out_buf_, end_need))) {
            out_buf_.resize(saved);
            cur_attr_names_.resize(saved_attrs);
            return false;
        }
        pending_ns_.clear();
        return true;
    }

    HRESULT close_start_tag_if_open()
    {
        if (start_tag_open_) {
            if (!emit_pending_ns(1u)) return E_OUTOFMEMORY_;
            out_buf_.push_back('>');
            start_tag_open_ = false;
            cur_attr_names_.clear();
        }
        return S_OK;
    }

    /* mixed content: once text is written at a level, Indent adds no line breaks there or below (Win11 26100) */
    void note_text() { if (!stack_.empty()) stack_.back().has_text = true; else top_text_ = true; }
    bool mixed() const { return stack_.empty() ? top_text_ : stack_.back().has_text; }

    void write_indent(size_t level)
    {
        if (!indent_) return;
        if (wrote_any_ || !out_buf_.empty()) out_buf_.append(u"\r\n");
        for (size_t i = 0; i < level; i++) out_buf_.append(u"  ");
    }

    static bool is_valid_xml_char_u16(char16_t c)
    {
        return c == 0x09 || c == 0x0A || c == 0x0D ||
               (c >= 0x20 && c <= 0xD7FF) ||
               (c >= 0xE000 && c <= 0xFFFD);
    }

    static HRESULT validate_xml_u16(const char16_t *s, size_t n, bool escape_text, size_t *out_need)
    {
        size_t need = 0;
        for (size_t i = 0; i < n; i++) {
            char16_t c = s[i];
            size_t add = 1u;
            if (c >= 0xD800 && c <= 0xDBFF) {
                if (i + 1 >= n || s[i + 1] < 0xDC00 || s[i + 1] > 0xDFFF)
                    return WR_E_INVALIDSURROGATE_;
                i++;
                add = 2u;
            } else if (c >= 0xDC00 && c <= 0xDFFF) {
                return WR_E_INVALIDSURROGATE_;
            } else if (!is_valid_xml_char_u16(c)) {
                return WC_E_XMLCHARACTER_;
            } else if (escape_text) {
                if (c == '&' || c == '\r') add = 5u;
                else if (c == '<' || c == '>') add = 4u;
            }
            if (!tt::checked_add(need, add, &need)) return E_OUTOFMEMORY_;
        }
        if (out_need) *out_need = need;
        return S_OK;
    }

    HRESULT prepare_append_u16(size_t add_len)
    {
        size_t headroom = 128u + enc_name_.size();
        size_t total = 0;
        if (!tt::checked_add(out_buf_.size(), add_len, &total) ||
            !tt::checked_add(total, headroom, &total) ||
            !tt::try_str_reserve(out_buf_, total))
            return E_OUTOFMEMORY_;
        return S_OK;
    }

    bool append_prevalidated_u16(const char16_t *s, size_t n)
    {
        return tt_xml_escape_append_impl(out_buf_, s, n, TT_XML_ESC_TEXT | TT_XML_ESC_CTRL_WS);
    }

    void maybe_emit_auto_xml_decl()
    {
        if (!doc_started_ && !root_written_ && !doctype_written_ && !xml_pi_written_ && stack_.empty()) {
            doc_started_ = true;
            if (!omit_decl_) {
                out_buf_.append(u"<?xml version=\"1.0\" encoding=\"");
                out_buf_.append(enc_name_);
                out_buf_.append(u"\"?>");
            }
        }
    }

    bool append_escaped_text(const char16_t *s, size_t n, bool attr)
    {
        return tt_xml_escape_append_impl(out_buf_, s, n,
                                         attr ? (TT_XML_ESC_QUOT | TT_XML_ESC_CTRL_WS)
                                              : (TT_XML_ESC_TEXT | TT_XML_ESC_CTRL_WS));
    }

    bool ns_in_scope(const std::u16string &prefix, const std::u16string &uri) const
    {
        for (size_t i = ns_stack_.size(); i > 0; i--) {
            if (ns_stack_[i - 1].prefix == prefix) return ns_stack_[i - 1].uri == uri;
        }
        return uri.empty() && prefix.empty();
    }

    bool find_prefix_for_uri(const std::u16string &uri, std::u16string &prefix_out) const
    {
        for (size_t i = ns_stack_.size(); i > 0; i--) {
            if (ns_stack_[i - 1].uri == uri) {
                prefix_out = ns_stack_[i - 1].prefix;
                return true;
            }
        }
        return false;
    }

    static HRESULT write_bytes_to_stream(ISequentialStream_xl *stm, const tt::TryBuf &bytes,
                                         ISequentialStream_xl *const *live_slot)
    {
        if (bytes.size() == 0) {
            HRESULT hr = tt_istream_write_exact(stm, nullptr, 0, nullptr, E_FAIL_);
            return FAILED(hr) ? hr : S_OK;
        }
        constexpr size_t kChunkMax = 16384u;
        size_t off = 0;
        while (off < bytes.size()) {
            if (live_slot && *live_slot != stm) return E_FAIL_;
            size_t chunk = bytes.size() - off;
            if (chunk > kChunkMax) chunk = kChunkMax;
            HRESULT hr = tt_istream_write_exact(stm, bytes.data() + off, chunk, nullptr, E_FAIL_);
            if (FAILED(hr)) return hr;
            off += chunk;
        }
        return S_OK;
    }

    HRESULT flush_buf()
    {
        ISequentialStream_xl *stm = stream_;
        if (!stm || encoding_invalid_) return S_OK;
        if (!out_buf_.empty()) wrote_any_ = true;
        auto *bytes = new (std::nothrow) tt::TryBuf();
        if (!bytes) return E_OUTOFMEMORY_;
        tt::CallRefs refs;
        refs.hold(bytes, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
        bool wrote_bom = false;
        if (!bom_written_) {
            wrote_bom = true;
            if (bom_) {
                if (codepage_ == 1200) {
                    const uint8_t b[2] = { 0xFF, 0xFE };
                    if (!bytes->append(b, 2)) return E_OUTOFMEMORY_;
                } else if (codepage_ == 1201) {
                    const uint8_t b[2] = { 0xFE, 0xFF };
                    if (!bytes->append(b, 2)) return E_OUTOFMEMORY_;
                }
            }
        }
        HRESULT ehr = encode_u16_to_bytes(out_buf_, codepage_, *bytes);
        if (FAILED(ehr)) return ehr;
        if (wrote_bom) bom_written_ = true;
        out_buf_.clear();
        if (tt_probe_com_iface(stm, 3, true)) {
            { tt::AppCall app; stm->AddRef(); }
            refs.hold(stm, [](void *p) { release_xl((tt::IUnknown *)p); });
        }
        if (stream_ != stm) return E_FAIL_;
        return write_bytes_to_stream(stm, *bytes, &stream_);
    }

    LONG live_refs_ = 1;

public:
    XmlWriterObj()
    {
        lite_.outer = this;
    }
    void init(IMalloc_xl *m)
    {
        addref_xl(m);
        malloc_ = m;
    }
    ~XmlWriterObj()
    {
        reset_output();
        release_xl(multi_lang_);
        release_xl(malloc_);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&live_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&live_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) {
            tt::TryBuf *flush_bytes = nullptr;
            bool do_flush = false;
            if (stream_) {
                while (!stack_.empty()) {
                    if (FAILED(WriteEndElement())) break;
                }
                if (!encoding_invalid_) {
                    flush_bytes = new (std::nothrow) tt::TryBuf();
                    if (flush_bytes) {
                        if (!out_buf_.empty()) wrote_any_ = true;
                        bool bom_ok = true;
                        if (!bom_written_) {
                            bom_written_ = true;
                            if (bom_) {
                                if (codepage_ == 1200) {
                                    const uint8_t b[2] = { 0xFF, 0xFE };
                                    bom_ok = flush_bytes->append(b, 2);
                                } else if (codepage_ == 1201) {
                                    const uint8_t b[2] = { 0xFE, 0xFF };
                                    bom_ok = flush_bytes->append(b, 2);
                                }
                            }
                        }
                        do_flush = bom_ok && SUCCEEDED(encode_u16_to_bytes(out_buf_, codepage_, *flush_bytes));
                        out_buf_.clear();
                    }
                }
            }
            ISequentialStream_xl *stm = stream_; stream_ = nullptr;
            XmlWriterOutputObj *out_obj = output_obj_; output_obj_ = nullptr;
            tt::IUnknown *ml = multi_lang_; multi_lang_ = nullptr;
            IMalloc_xl *mal = malloc_; malloc_ = nullptr;
            delete this;
            tt::CallRefs refs;
            if (flush_bytes) refs.hold(flush_bytes, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
            if (mal) refs.hold(mal, [](void *p) { release_xl((tt::IUnknown *)p); });
            if (ml) refs.hold(ml, [](void *p) { release_xl((tt::IUnknown *)p); });
            if (out_obj) refs.hold(out_obj, [](void *p) { static_cast<XmlWriterOutputObj *>(p)->Release(); });
            if (stm) refs.hold(stm, [](void *p) { release_xl((tt::IUnknown *)p); });
            if (stm && do_flush && flush_bytes) write_bytes_to_stream(stm, *flush_bytes, nullptr);
        }
        return (ULONG)r;
    }

    struct LiteTearOff final : IXmlWriterLite_ {
        XmlWriterObj *outer = nullptr;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return outer->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI SetOutput(tt::IUnknown *pOutput) override { return outer->SetOutput(pOutput); }
        HRESULT WINAPI GetProperty(UINT nProperty, LONG_PTR *ppValue) override { return outer->GetProperty(nProperty, ppValue); }
        HRESULT WINAPI SetProperty(UINT nProperty, LONG_PTR pValue) override { return outer->SetProperty(nProperty, pValue); }
        HRESULT WINAPI WriteAttributes(IXmlReader_ *pReader, BOOL fWriteDefaultAttributes) override { return outer->WriteAttributes(pReader, fWriteDefaultAttributes); }
        HRESULT WINAPI WriteAttributeString(const WCHAR *pwszQName, UINT cwszQName, const WCHAR *pwszValue, UINT cwszValue) override
        {
            return outer->write_lite_attr(pwszQName, cwszQName, pwszValue, cwszValue);
        }
        HRESULT WINAPI WriteCData(const WCHAR *pwszText) override { return outer->WriteCData(pwszText); }
        HRESULT WINAPI WriteCharEntity(WCHAR wch) override { return outer->WriteCharEntity(wch); }
        HRESULT WINAPI WriteChars(const WCHAR *pwch, UINT cwch) override { return outer->WriteChars(pwch, cwch); }
        HRESULT WINAPI WriteComment(const WCHAR *pwszComment) override { return outer->WriteComment(pwszComment); }
        HRESULT WINAPI WriteDocType(const WCHAR *pwszName, const WCHAR *pwszPublicId, const WCHAR *pwszSystemId, const WCHAR *pwszSubset) override
        {
            return outer->WriteDocType(pwszName, pwszPublicId, pwszSystemId, pwszSubset);
        }
        HRESULT WINAPI WriteElementString(const WCHAR *pwszQName, UINT cwszQName, const WCHAR *pwszValue) override
        {
            HRESULT hr = outer->write_lite_start_elem(pwszQName, cwszQName);
            if (FAILED(hr)) return hr;
            if (pwszValue) {
                hr = outer->WriteString(pwszValue);
                if (FAILED(hr)) return hr;
                return outer->write_lite_full_end_elem(pwszQName, cwszQName);
            }
            return outer->write_lite_end_elem(pwszQName, cwszQName);
        }
        HRESULT WINAPI WriteEndDocument() override { return outer->WriteEndDocument(); }
        HRESULT WINAPI WriteEndElement(const WCHAR *pwszQName, UINT cwszQName) override { return outer->write_lite_end_elem(pwszQName, cwszQName); }
        HRESULT WINAPI WriteEntityRef(const WCHAR *pwszName) override { return outer->WriteEntityRef(pwszName); }
        HRESULT WINAPI WriteFullEndElement(const WCHAR *pwszQName, UINT cwszQName) override { return outer->write_lite_full_end_elem(pwszQName, cwszQName); }
        HRESULT WINAPI WriteName(const WCHAR *pwszName) override { return outer->WriteName(pwszName); }
        HRESULT WINAPI WriteNmToken(const WCHAR *pwszNmToken) override { return outer->WriteNmToken(pwszNmToken); }
        HRESULT WINAPI WriteNode(IXmlReader_ *pReader, BOOL fWriteDefaultAttributes) override { return outer->WriteNode(pReader, fWriteDefaultAttributes); }
        HRESULT WINAPI WriteNodeShallow(IXmlReader_ *pReader, BOOL fWriteDefaultAttributes) override { return outer->WriteNodeShallow(pReader, fWriteDefaultAttributes); }
        HRESULT WINAPI WriteProcessingInstruction(const WCHAR *pwszName, const WCHAR *pwszText) override { return outer->WriteProcessingInstruction(pwszName, pwszText); }
        HRESULT WINAPI WriteRaw(const WCHAR *pwszData) override { return outer->WriteRaw(pwszData); }
        HRESULT WINAPI WriteRawChars(const WCHAR *pwch, UINT cwch) override { return outer->WriteRawChars(pwch, cwch); }
        HRESULT WINAPI WriteStartDocument(UINT standalone) override { return outer->WriteStartDocument(standalone); }
        HRESULT WINAPI WriteStartElement(const WCHAR *pwszQName, UINT cwszQName) override { return outer->write_lite_start_elem(pwszQName, cwszQName); }
        HRESULT WINAPI WriteString(const WCHAR *pwszText) override { return outer->WriteString(pwszText); }
        HRESULT WINAPI WriteSurrogateCharEntity(WCHAR wchLow, WCHAR wchHigh) override { return outer->WriteSurrogateCharEntity(wchLow, wchHigh); }
        HRESULT WINAPI WriteWhitespace(const WCHAR *pwszWhitespace) override { return outer->WriteWhitespace(pwszWhitespace); }
        HRESULT WINAPI Flush() override { return outer->Flush(); }
    } lite_;

    static HRESULT read_counted_wstr_hr(const WCHAR *p, UINT n, std::u16string &out)
    {
        out.clear();
        if (n == 0) return S_OK;
        size_t bytes = 0;
        if (!p || !tt::checked_mul((size_t)n, sizeof(WCHAR), &bytes) || !tt_mem_readable(p, bytes))
            return E_INVALIDARG_;
        if (!tt::try_str_reset_resize(out, n)) return E_OUTOFMEMORY_;
        if (!tt_peek_copy(out.data(), p, bytes)) { out.clear(); return E_INVALIDARG_; }
        return S_OK;
    }

    static bool read_counted_wstr(const WCHAR *p, UINT n, std::u16string &out)
    {
        return SUCCEEDED(read_counted_wstr_hr(p, n, out));
    }

    HRESULT write_lite_start_elem(const WCHAR *pwszQName, UINT cwszQName)
    {
        if (HRESULT hr_out = check_output(); FAILED(hr_out)) return hr_out;
        if (!pwszQName || !cwszQName) return E_INVALIDARG_;
        std::u16string qname;
        if (HRESULT hr_r = read_counted_wstr_hr(pwszQName, cwszQName, qname); FAILED(hr_r)) return hr_r;
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        if (!stack_.empty()) {
            if (HRESULT hr_c = close_start_tag_if_open(); FAILED(hr_c)) return hr_c;
            stack_.back().has_children = true;
            if (!stack_.back().has_text) write_indent(stack_.size());
        } else {
            if (!top_text_) write_indent(0);
            root_written_ = true;
        }
        out_buf_.push_back('<');
        out_buf_.append(qname);
        start_tag_open_ = true;
        cur_attr_names_.clear();
        pending_ns_.clear();
        stack_.push_back({ std::move(qname), false, mixed(), ns_stack_.size() });
        return S_OK;
    }

    HRESULT write_lite_attr(const WCHAR *pwszQName, UINT cwszQName, const WCHAR *pwszValue, UINT cwszValue)
    {
        if (HRESULT hr_out = check_output(); FAILED(hr_out)) return hr_out;
        if (!pwszQName || !cwszQName) return E_INVALIDARG_;
        std::u16string qname, val;
        if (HRESULT hr_r = read_counted_wstr_hr(pwszQName, cwszQName, qname); FAILED(hr_r)) return hr_r;
        if (cwszValue) {
            if (HRESULT hr_r = read_counted_wstr_hr(pwszValue, cwszValue, val); FAILED(hr_r)) return hr_r;
        }
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        if (!start_tag_open_) return fail_action();
        size_t saved = out_buf_.size(), need = 0;
        if (__builtin_add_overflow(saved, qname.size(), &need) ||
            __builtin_add_overflow(need, (size_t)3u, &need) ||
            !tt::try_str_reserve(out_buf_, need))
            return E_OUTOFMEMORY_;
        out_buf_.push_back(' ');
        out_buf_.append(qname);
        out_buf_.append(u"=\"");
        if (!append_escaped_text(val.data(), val.size(), true) ||
            !tt::try_str_reserve(out_buf_, out_buf_.size() + 1u)) {
            out_buf_.resize(saved);
            return E_OUTOFMEMORY_;
        }
        out_buf_.push_back('"');
        return S_OK;
    }

    HRESULT write_lite_end_elem(const WCHAR *pwszQName, UINT cwszQName)
    {
        if (HRESULT hr_out = check_output(); FAILED(hr_out)) return hr_out;
        if (!pwszQName || !cwszQName) return E_INVALIDARG_;
        std::u16string qname;
        if (HRESULT hr_r = read_counted_wstr_hr(pwszQName, cwszQName, qname); FAILED(hr_r)) return hr_r;
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        if (!stack_.empty()) {
            Elem e = std::move(stack_.back());
            stack_.pop_back();
            ns_stack_.resize(e.ns_base);
            if (start_tag_open_) {
                out_buf_.append(u" />");
                start_tag_open_ = false;
                cur_attr_names_.clear();
            } else {
                if (e.has_children && !e.has_text) write_indent(stack_.size());
                out_buf_.append(u"</");
                out_buf_.append(qname);
                out_buf_.push_back('>');
            }
            return S_OK;
        }
        if (start_tag_open_) {
            out_buf_.append(u" />");
            start_tag_open_ = false;
            return S_OK;
        }
        out_buf_.append(u"</");
        out_buf_.append(qname);
        out_buf_.push_back('>');
        return S_OK;
    }

    HRESULT write_lite_full_end_elem(const WCHAR *pwszQName, UINT cwszQName)
    {
        if (HRESULT hr_out = check_output(); FAILED(hr_out)) return hr_out;
        if (!pwszQName || !cwszQName) return E_INVALIDARG_;
        std::u16string qname;
        if (HRESULT hr_r = read_counted_wstr_hr(pwszQName, cwszQName, qname); FAILED(hr_r)) return hr_r;
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        if (HRESULT hr_c = close_start_tag_if_open(); FAILED(hr_c)) return hr_c;
        if (!stack_.empty()) {
            Elem e = std::move(stack_.back());
            stack_.pop_back();
            ns_stack_.resize(e.ns_base);
            if (e.has_children && !e.has_text) write_indent(stack_.size());
        }
        out_buf_.append(u"</");
        out_buf_.append(qname);
        out_buf_.push_back('>');
        return S_OK;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (guid_eq_xl(*piid, IID_IXmlWriterLite_)) {
            AddRef();
            *out = static_cast<IXmlWriterLite_ *>(&lite_);
            return S_OK;
        }
        return qi(iid, out, { &IID_IXmlWriter_ });
    }

    HRESULT WINAPI SetOutput(tt::IUnknown *pOutput) override
    {
        tt::SelfPin<XmlWriterObj> pin(this);
        if (stream_) {
            while (!stack_.empty()) {
                if (FAILED(WriteEndElement())) break;
            }
            flush_buf();
        }
        reset_output();
        if (!pOutput) return S_OK;
        if (!tt_probe_com_iface(pOutput, 3, true)) return E_INVALIDARG_;

        if (XmlWriterOutputObj *obj = XmlWriterOutputObj::try_acquire(pOutput)) {
            output_obj_ = obj; /* transfer CAS-acquired owning ref */
            codepage_ = obj->codepage();
            encoding_invalid_ = !is_supported_writer_codepage(codepage_);
            enc_name_ = obj->enc_name().empty() ? codepage_to_encoding_name(codepage_) : obj->enc_name();
            tt::IUnknown *inner = obj->raw_output();
            if (!inner || !tt_probe_com_iface(inner, 3, true)) {
                reset_output();
                return inner ? E_INVALIDARG_ : E_NOINTERFACE;
            }
            /* Pin wrapper obj so re-entrant SetOutput(nullptr) inside QI cannot free inner before fallback QI */
            tt::CallRefs refs;
            obj->AddRef();
            refs.hold(obj, [](void *p) { static_cast<XmlWriterOutputObj *>(p)->Release(); });
            IStream_xl *stm = nullptr;
            GUID iid_stm = IID_IStream_xl;
            HRESULT shr;
            { tt::AppCall app; shr = inner->QueryInterface(iid_stm, (void **)&stm); }
            ISequentialStream_xl *new_stm = nullptr;
            if (SUCCEEDED(shr) && stm) {
                if (!tt_probe_com_slots(stm, {4})) {
                    if (tt_probe_com_iface(stm, 3, true)) { tt::AppCall app; stm->Release(); }
                    reset_output();
                    return E_INVALIDARG_;
                }
                new_stm = stm;
            } else {
                GUID iid_seq = IID_ISequentialStream_xl;
                { tt::AppCall app; shr = inner->QueryInterface(iid_seq, (void **)&new_stm); }
                if (SUCCEEDED(shr) && new_stm) {
                    if (!tt_probe_com_slots(new_stm, {4})) {
                        if (tt_probe_com_iface(new_stm, 3, true)) { tt::AppCall app; new_stm->Release(); }
                        reset_output();
                        return E_INVALIDARG_;
                    }
                } else {
                    reset_output();
                    return E_NOINTERFACE;
                }
            }
            ISequentialStream_xl *prev = stream_;
            stream_ = new_stm;
            if (prev) release_xl(prev);
            return S_OK;
        }

        /* Probe IID_IXmlWriterOutput on foreign outputs without downcasting or releasing spoofed live refs. */
        tt::IUnknown *wo = nullptr;
        GUID iid_wo = IID_IXmlWriterOutput_;
        HRESULT qhr;
        bool wo_release = false;
        {
            XmlQiGuard qg;
            { tt::AppCall app; qhr = pOutput->QueryInterface(iid_wo, (void **)&wo); }
            if (SUCCEEDED(qhr) && wo) {
                const void *owner = XmlWriterOutputObj::live_owner(wo);
                wo_release = !owner || qg.scope.has_net_addref(owner);
            }
        }
        if (wo_release)
            release_xl(wo);

        IStream_xl *stm = nullptr;
        GUID iid_stm = IID_IStream_xl;
        HRESULT shr;
        { tt::AppCall app; shr = pOutput->QueryInterface(iid_stm, (void **)&stm); }
        ISequentialStream_xl *new_stm = nullptr;
        if (SUCCEEDED(shr) && stm) {
            if (!tt_probe_com_slots(stm, {4})) {
                if (tt_probe_com_iface(stm, 3, true)) { tt::AppCall app; stm->Release(); }
                return E_INVALIDARG_;
            }
            new_stm = stm;
        } else {
            GUID iid_seq = IID_ISequentialStream_xl;
            { tt::AppCall app; shr = pOutput->QueryInterface(iid_seq, (void **)&new_stm); }
            if (SUCCEEDED(shr) && new_stm) {
                if (!tt_probe_com_slots(new_stm, {4})) {
                    if (tt_probe_com_iface(new_stm, 3, true)) { tt::AppCall app; new_stm->Release(); }
                    return E_INVALIDARG_;
                }
            } else {
                ISequentialStream_xl *prev = stream_;
                stream_ = nullptr;
                if (prev) release_xl(prev);
                return E_NOINTERFACE;
            }
        }
        ISequentialStream_xl *prev = stream_;
        stream_ = new_stm;
        if (prev) release_xl(prev);
        return S_OK;
    }

    HRESULT WINAPI GetProperty(UINT nProperty, LONG_PTR *ppValue) override
    {
        if (!ppValue || !tt_mem_writable(ppValue, sizeof(LONG_PTR))) return E_INVALIDARG_;
        tt::SelfPin<XmlWriterObj> pin(this);
        tt::CallRefs refs;
        tt::IUnknown *out_unk = nullptr;
        LONG_PTR v = 0;
        switch (nProperty) {
        case XMLWPROP_MultiLanguage:
            out_unk = multi_lang_;
            if (out_unk && tt_probe_com_iface(out_unk, 3, true)) {
                { tt::AppCall app; out_unk->AddRef(); }
                refs.hold(out_unk, [](void *p) { release_xl((tt::IUnknown *)p); });
            }
            v = (LONG_PTR)out_unk;
            break;
        case XMLWPROP_Indent:             v = indent_; break;
        case XMLWPROP_ByteOrderMark:      v = bom_; break;
        case XMLWPROP_OmitXmlDeclaration: v = omit_decl_; break;
        case XMLWPROP_ConformanceLevel:   v = conformance_; break;
        default: return E_NOTIMPL;
        }
        if (!tt_poke_copy(ppValue, &v, sizeof v)) return E_INVALIDARG_;
        if (out_unk) refs.give(out_unk);
        return S_OK;
    }

    HRESULT WINAPI SetProperty(UINT nProperty, LONG_PTR pValue) override
    {
        tt::SelfPin<XmlWriterObj> pin(this);
        switch (nProperty) {
        case XMLWPROP_MultiLanguage: {
            tt::IUnknown *next = (tt::IUnknown *)pValue;
            if (next && !tt_probe_com_iface(next, 3, true)) return E_INVALIDARG_;
            addref_xl(next);
            tt::IUnknown *old = multi_lang_;
            multi_lang_ = next;
            release_xl(old);
            return S_OK;
        }
        case XMLWPROP_Indent:             indent_ = pValue ? TRUE : FALSE; return S_OK;
        case XMLWPROP_ByteOrderMark:      bom_ = pValue ? TRUE : FALSE; return S_OK;
        case XMLWPROP_OmitXmlDeclaration: omit_decl_ = pValue ? TRUE : FALSE; return S_OK;
        case XMLWPROP_ConformanceLevel:
            if (pValue < XMLCONF_Auto || pValue > XMLCONF_Document) return E_INVALIDARG_;
            conformance_ = pValue;
            return S_OK;
        default: return E_NOTIMPL;
        }
    }

    HRESULT WINAPI WriteStartDocument(UINT standalone) override
    {
        if (HRESULT hr_out = check_output(); FAILED(hr_out)) return hr_out;
        if (standalone > XMLSTANDALONE_No) return E_INVALIDARG_;   /* before the writer's state (Win11 26100) */
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        if (doc_started_ || root_written_ || doctype_written_ || !stack_.empty()) return fail_action();
        doc_started_ = true;
        if (omit_decl_ || xml_pi_written_) return S_OK;
        out_buf_.append(u"<?xml version=\"1.0\" encoding=\"");
        out_buf_.append(enc_name_);
        out_buf_.append(u"\"");
        if (standalone == XMLSTANDALONE_Yes) out_buf_.append(u" standalone=\"yes\"");
        else if (standalone == XMLSTANDALONE_No) out_buf_.append(u" standalone=\"no\"");
        out_buf_.append(u"?>");
        return S_OK;
    }

    HRESULT WINAPI WriteEndDocument() override
    {
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        if (!root_written_) return fail_action();
        while (!stack_.empty()) {
            HRESULT hr = WriteEndElement();
            if (FAILED(hr)) return hr;
        }
        doc_closed_ = true;
        return S_OK;
    }

    HRESULT WINAPI WriteStartElement(const WCHAR *pwszPrefix, const WCHAR *pwszLocalName,
                                     const WCHAR *pwszNamespaceUri) override
    {
        if (!pwszLocalName) return E_INVALIDARG_;
        std::u16string pref, loc, ns;
        if (!read_guest_wstr_xl(pwszLocalName, loc) || loc.empty()) return E_INVALIDARG_;
        if (HRESULT hr_out = check_output(); FAILED(hr_out)) return hr_out;
        if (pwszPrefix && !read_guest_wstr_xl(pwszPrefix, pref)) return E_INVALIDARG_;
        if (pwszNamespaceUri && !read_guest_wstr_xl(pwszNamespaceUri, ns)) return E_INVALIDARG_;
        if (!is_valid_ncname(loc)) return WC_E_NAMECHARACTER_;
        if (!pref.empty() && !is_valid_ncname(pref)) return WC_E_NAMECHARACTER_;
        /* the names are checked before the writer's state: a bad name is WC_E_NAMECHARACTER even after an invalid
         * action, and leaves the writer usable (Win11 26100) */
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        if (ns == u"http://www.w3.org/2000/xmlns/") {
            if (!pwszPrefix) return WR_E_XMLNSPREFIXDECLARATION_;
            if (!pref.empty()) return WR_E_XMLNSURIDECLARATION_;
        }
        if (!pref.empty() && ns.empty()) {
            bool bound = (pref == u"xml");
            for (size_t i = ns_stack_.size(); i > 0 && !bound; i--)
                if (ns_stack_[i - 1].prefix == pref) bound = true;
            if (!bound) return WR_E_NSPREFIXWITHEMPTYNSURI_;
        }
        if (!pwszPrefix && !ns.empty()) {
            std::u16string found;
            if (find_prefix_for_uri(ns, found)) pref = std::move(found);
        }

        if (!stack_.empty()) {
            if (HRESULT hr_c = close_start_tag_if_open(); FAILED(hr_c)) return hr_c;
            stack_.back().has_children = true;
            if (!stack_.back().has_text) write_indent(stack_.size());
        } else {
            if (conformance_ == XMLCONF_Document && root_written_) return fail_action();
            if (!top_text_) write_indent(0);
            root_written_ = true;
        }

        size_t ns_base = ns_stack_.size();
        std::u16string qname = pref.empty() ? loc : (pref + u":" + loc);
        out_buf_.push_back('<');
        out_buf_.append(qname);
        start_tag_open_ = true;
        cur_attr_names_.clear();
        pending_ns_.clear();

        if (!ns.empty() && !ns_in_scope(pref, ns)) {
            pending_ns_.push_back({ pref, ns });
            ns_stack_.push_back({ pref, ns });
        }

        stack_.push_back({ std::move(qname), false, mixed(), ns_base });
        return S_OK;
    }

    HRESULT WINAPI WriteEndElement() override
    {
        if (HRESULT hr_out = check_output(); FAILED(hr_out)) return hr_out;
        if (stack_.empty()) return E_INVALIDARG_;   /* before the writer's state (Win11 26100) */
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        if (start_tag_open_) {
            if (!emit_pending_ns(3u)) return E_OUTOFMEMORY_;
            Elem e = std::move(stack_.back());
            stack_.pop_back();
            ns_stack_.resize(e.ns_base);
            out_buf_.append(u" />");
            start_tag_open_ = false;
            cur_attr_names_.clear();
        } else {
            Elem e = std::move(stack_.back());
            stack_.pop_back();
            ns_stack_.resize(e.ns_base);
            if (e.has_children && !e.has_text) write_indent(stack_.size());
            out_buf_.append(u"</");
            out_buf_.append(e.qname);
            out_buf_.push_back('>');
        }
        return S_OK;
    }

    HRESULT WINAPI WriteFullEndElement() override
    {
        if (HRESULT hr_out = check_output(); FAILED(hr_out)) return hr_out;
        if (stack_.empty()) return E_INVALIDARG_;   /* before the writer's state (Win11 26100) */
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        if (HRESULT hr_c = close_start_tag_if_open(); FAILED(hr_c)) return hr_c;
        Elem e = std::move(stack_.back());
        stack_.pop_back();
        ns_stack_.resize(e.ns_base);
        if (e.has_children && !e.has_text) write_indent(stack_.size());
        out_buf_.append(u"</");
        out_buf_.append(e.qname);
        out_buf_.push_back('>');
        return S_OK;
    }

    HRESULT WINAPI WriteAttributeString(const WCHAR *pwszPrefix, const WCHAR *pwszLocalName,
                                        const WCHAR *pwszNamespaceUri, const WCHAR *pwszValue) override
    {
        if (HRESULT hr_out = check_output(); FAILED(hr_out)) return hr_out;
        std::u16string pref, loc, ns, val;
        if (pwszPrefix && !read_guest_wstr_xl(pwszPrefix, pref)) return E_INVALIDARG_;
        if (pwszLocalName && !read_guest_wstr_xl(pwszLocalName, loc)) return E_INVALIDARG_;
        if (pwszNamespaceUri && !read_guest_wstr_xl(pwszNamespaceUri, ns)) return E_INVALIDARG_;
        if (pwszValue && !read_guest_wstr_xl(pwszValue, val)) return E_INVALIDARG_;
        /* names before the writer's state (Win11 26100: "1bad" outside a start tag is WC_E_NAMECHARACTER) */
        /* a NULL local name is E_INVALIDARG below, before the prefix's characters ("pre:fix", NULL: Windows) */
        if ((!loc.empty() && !is_valid_ncname(loc)) || (pwszLocalName && !pref.empty() && !is_valid_ncname(pref))) return WC_E_NAMECHARACTER_;
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        if (!start_tag_open_) return fail_action();

        static constexpr char16_t kXmlnsUri[] = u"http://www.w3.org/2000/xmlns/";
        static constexpr char16_t kXmlUri[]   = u"http://www.w3.org/XML/1998/namespace";

        if (pref == u"xmlns") {
            if (!ns.empty() && ns != kXmlnsUri) return WR_E_XMLNSPREFIXDECLARATION_;
            if (loc.empty()) return WR_E_NSPREFIXDECLARED_;
            if (!is_valid_ncname(loc)) return WC_E_NAMECHARACTER_;
        } else if (ns == kXmlnsUri) {
            if (!pwszLocalName || loc.empty()) return E_INVALIDARG_;
            if (pwszPrefix && pref.empty()) return WR_E_XMLNSPREFIXDECLARATION_;
            if (!pref.empty()) return WR_E_XMLNSURIDECLARATION_;
            if (!is_valid_ncname(loc)) return WC_E_NAMECHARACTER_;
            pref = u"xmlns";
            ns.clear();
        } else {
            if (!pwszLocalName || loc.empty()) return E_INVALIDARG_;
            if (!pref.empty() && !is_valid_ncname(pref)) return WC_E_NAMECHARACTER_;
            if (!is_valid_ncname(loc)) return WC_E_NAMECHARACTER_;
            if (loc == u"xmlns") {
                if (pref.empty()) {
                    if (!ns.empty()) return WR_E_XMLNSPREFIXDECLARATION_;
                } else if (ns.empty()) {
                    pref.clear();
                }
            } else if (pref == u"xml") {
                if (!ns.empty() && ns != kXmlUri) return WR_E_XMLPREFIXDECLARATION_;
                if (loc == u"space" && val != u"preserve" && val != u"default")
                    return WR_E_INVALIDXMLSPACE_;
            } else if (ns == kXmlUri) {
                return WR_E_XMLURIDECLARATION_;
            }
        }

        if (pref.empty() && !ns.empty() && loc != u"xmlns") {
            std::u16string found_p;
            if (find_prefix_for_uri(ns, found_p) && !found_p.empty()) {
                pref = found_p;
            } else {
                char pbuf[16];
                snprintf(pbuf, sizeof(pbuf), "p%u", ++auto_prefix_idx_);
                for (const char *p = pbuf; *p; ++p) pref.push_back((char16_t)*p);
            }
        }

        std::u16string qname;
        if (pref.empty()) qname = loc;
        else if (loc.empty()) qname = pref;
        else qname = pref + u":" + loc;

        for (const auto &existing : cur_attr_names_) {
            if (existing == qname) {
                if ((qname == u"xmlns" || pref == u"xmlns") && ns_in_scope(qname == u"xmlns" ? std::u16string() : loc, val))
                    return S_OK;
                return WR_E_DUPLICATEATTRIBUTE_;
            }
        }
        bool is_def_ns = (qname == u"xmlns");
        bool is_pref_ns = (!is_def_ns && pref == u"xmlns");
        bool need_auto_ns = (!is_def_ns && !is_pref_ns && !ns.empty() && !pref.empty() && pref != u"xml" && !ns_in_scope(pref, ns));
        std::u16string pref_copy, ns_copy;
        if (need_auto_ns) {
            if (!tt::try_str_reserve(pref_copy, pref.size()) || !tt::try_str_reserve(ns_copy, ns.size()))
                return E_OUTOFMEMORY_;
            pref_copy.assign(pref);
            ns_copy.assign(ns);
        }
        if (!tt::try_vec_grow(cur_attr_names_, cur_attr_names_.size() + 1u) ||
            ((is_def_ns || is_pref_ns || need_auto_ns) && !tt::try_vec_grow(ns_stack_, ns_stack_.size() + 1u)) ||
            (need_auto_ns && !tt::try_vec_grow(pending_ns_, pending_ns_.size() + 1u)))
            return E_OUTOFMEMORY_;

        size_t saved = out_buf_.size(), need = 0;
        if (__builtin_add_overflow(saved, qname.size(), &need) ||
            __builtin_add_overflow(need, (size_t)3u, &need) ||
            !tt::try_str_reserve(out_buf_, need))
            return E_OUTOFMEMORY_;
        out_buf_.push_back(' ');
        out_buf_.append(qname);
        out_buf_.append(u"=\"");
        if (!append_escaped_text(val.data(), val.size(), true) ||
            !tt::try_str_reserve(out_buf_, out_buf_.size() + 1u)) {
            out_buf_.resize(saved);
            return E_OUTOFMEMORY_;
        }
        out_buf_.push_back('"');

        cur_attr_names_.push_back(std::move(qname));
        if (is_def_ns) {
            ns_stack_.push_back({ std::u16string(), std::move(val) });
        } else if (is_pref_ns) {
            ns_stack_.push_back({ std::move(loc), std::move(val) });
        } else if (need_auto_ns) {
            pending_ns_.push_back({ std::move(pref_copy), std::move(ns_copy) });
            ns_stack_.push_back({ std::move(pref), std::move(ns) });
        }
        return S_OK;
    }

    HRESULT WINAPI WriteElementString(const WCHAR *pwszPrefix, const WCHAR *pwszLocalName,
                                      const WCHAR *pwszNamespaceUri, const WCHAR *pwszValue) override
    {
        HRESULT hr = WriteStartElement(pwszPrefix, pwszLocalName, pwszNamespaceUri);
        if (FAILED(hr)) return hr;
        if (pwszValue) {
            hr = WriteString(pwszValue);
            if (FAILED(hr)) return hr;
            return WriteFullEndElement();
        }
        return WriteEndElement();
    }

    HRESULT WINAPI WriteString(const WCHAR *pwszText) override
    {
        if (!pwszText) return S_OK;
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        std::u16string s;
        if (!read_guest_wstr_xl(pwszText, s)) return E_INVALIDARG_;
        if (conformance_ == XMLCONF_Document && stack_.empty()) {
            for (char16_t c : s) if (!is_xml_ws(c)) return fail_action();
        }
        size_t need = 0;
        if (!s.empty()) {
            if (HRESULT hr_v = validate_xml_u16(s.data(), s.size(), true, &need); FAILED(hr_v)) return hr_v;
            if (HRESULT hr_r = prepare_append_u16(need); FAILED(hr_r)) return hr_r;
        }
        if (HRESULT hr_c = close_start_tag_if_open(); FAILED(hr_c)) return hr_c;
        if (s.empty()) return S_OK;
        if (!append_prevalidated_u16(s.data(), s.size())) return E_OUTOFMEMORY_;
        note_text();
        return S_OK;
    }

    HRESULT WINAPI WriteChars(const WCHAR *pwch, UINT cwch) override
    {
        if (cwch == 0) return S_OK;
        std::u16string s;
        if (HRESULT hr_r = read_counted_wstr_hr(pwch, cwch, s); FAILED(hr_r)) return hr_r;
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        if (conformance_ == XMLCONF_Document && stack_.empty()) {
            for (char16_t c : s) if (!is_xml_ws(c)) return fail_action();
        }
        size_t need = 0;
        if (HRESULT hr_v = validate_xml_u16(s.data(), s.size(), true, &need); FAILED(hr_v)) return hr_v;
        if (HRESULT hr_res = prepare_append_u16(need); FAILED(hr_res)) return hr_res;
        if (HRESULT hr_c = close_start_tag_if_open(); FAILED(hr_c)) return hr_c;
        if (!append_prevalidated_u16(s.data(), s.size())) return E_OUTOFMEMORY_;
        note_text();
        return S_OK;
    }

    HRESULT WINAPI WriteCData(const WCHAR *pwszText) override
    {
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        if (conformance_ == XMLCONF_Document && stack_.empty()) return fail_action();
        std::u16string s;
        if (pwszText && !read_guest_wstr_xl(pwszText, s)) return E_INVALIDARG_;
        if (HRESULT hr_c = close_start_tag_if_open(); FAILED(hr_c)) return hr_c;
        note_text();
        out_buf_.append(u"<![CDATA[");
        size_t pos = 0;
        while (pos < s.size()) {
            size_t f = s.find(u"]]>", pos);
            if (f == std::u16string::npos) {
                out_buf_.append(s, pos, s.size() - pos);
                break;
            }
            out_buf_.append(s, pos, f - pos);
            out_buf_.append(u"]]]]><![CDATA[>");
            pos = f + 3;
        }
        out_buf_.append(u"]]>");
        return S_OK;
    }

    HRESULT WINAPI WriteComment(const WCHAR *pwszComment) override
    {
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        std::u16string s;
        if (pwszComment && !read_guest_wstr_xl(pwszComment, s)) return E_INVALIDARG_;
        if (HRESULT hr_c = close_start_tag_if_open(); FAILED(hr_c)) return hr_c;
        if (!stack_.empty()) {
            stack_.back().has_children = true;
            if (!stack_.back().has_text) write_indent(stack_.size());
        } else if (!top_text_) {
            write_indent(0);
        }
        out_buf_.append(u"<!--");
        for (size_t i = 0; i < s.size(); i++) {
            out_buf_.push_back(s[i]);
            if (s[i] == '-' && i + 1 < s.size() && s[i + 1] == '-') out_buf_.push_back(' ');
        }
        if (!s.empty() && s.back() == '-') out_buf_.push_back(' ');
        out_buf_.append(u"-->");
        return S_OK;
    }

    HRESULT WINAPI WriteDocType(const WCHAR *pwszName, const WCHAR *pwszPublicId,
                                const WCHAR *pwszSystemId, const WCHAR *pwszSubset) override
    {
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        if (doctype_written_ || root_written_ || !stack_.empty()) return fail_action();
        if (!pwszName) return E_INVALIDARG_;
        std::u16string name, pub, sys, sub;
        if (!read_guest_wstr_xl(pwszName, name) || name.empty()) return E_INVALIDARG_;
        if (!is_valid_xml_name(name)) return WC_E_NAMECHARACTER_;
        if (pwszPublicId) {
            if (!read_guest_wstr_xl(pwszPublicId, pub)) return E_INVALIDARG_;
            for (char16_t c : pub) if (!is_valid_pubid_char(c)) return WC_E_PUBLICID_;
        }
        if (pwszSystemId && !read_guest_wstr_xl(pwszSystemId, sys)) return E_INVALIDARG_;
        if (pwszSubset && !read_guest_wstr_xl(pwszSubset, sub)) return E_INVALIDARG_;
        doctype_written_ = true;
        write_indent(0);
        out_buf_.append(u"<!DOCTYPE ");
        out_buf_.append(name);
        if (pwszPublicId) {
            out_buf_.append(u" PUBLIC \"");
            out_buf_.append(pub);
            out_buf_.append(u"\" \"");
            out_buf_.append(sys);
            out_buf_.push_back('"');
        } else if (pwszSystemId) {
            out_buf_.append(u" SYSTEM \"");
            out_buf_.append(sys);
            out_buf_.push_back('"');
        }
        if (pwszSubset) {
            out_buf_.append(u" [");
            out_buf_.append(sub);
            out_buf_.push_back(']');
        }
        out_buf_.push_back('>');
        return S_OK;
    }

    HRESULT WINAPI WriteProcessingInstruction(const WCHAR *pwszName, const WCHAR *pwszText) override
    {
        if (HRESULT hr_out = check_output(); FAILED(hr_out)) return hr_out;
        std::u16string name, text;
        bool readable = pwszName && read_guest_wstr_xl(pwszName, name);
        bool is_xml_pi = readable && u16_to_ascii_lower(name) == "xml";
        if (is_xml_pi && name != u"xml") return WC_E_PI_;   /* "XmL" is reserved; before the writer's state (Win11 26100) */
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        if (!readable || name.empty()) return E_INVALIDARG_;
        if (pwszText && !read_guest_wstr_xl(pwszText, text)) return E_INVALIDARG_;
        if (is_xml_pi) {
            if (doc_started_ || root_written_ || doctype_written_ || !stack_.empty() || xml_pi_written_)
                return fail_action();
            xml_pi_written_ = true;
        }
        if (HRESULT hr_c = close_start_tag_if_open(); FAILED(hr_c)) return hr_c;
        if (!stack_.empty()) {
            stack_.back().has_children = true;
            if (!stack_.back().has_text) write_indent(stack_.size());
        } else if (!top_text_) {
            write_indent(0);
        }
        out_buf_.append(u"<?");
        out_buf_.append(name);
        if (!text.empty()) {
            out_buf_.push_back(' ');
            out_buf_.append(text);
        }
        out_buf_.append(u"?>");
        return S_OK;
    }

    HRESULT WINAPI WriteCharEntity(WCHAR wch) override
    {
        if (HRESULT hr_out = check_output(); FAILED(hr_out)) return hr_out;
        if (!is_valid_xml_char_u16(wch)) return WC_E_XMLCHARACTER_;   /* before the writer's state (Win11 26100) */
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        if (conformance_ == XMLCONF_Document && stack_.empty()) return fail_action();
        if (HRESULT hr_c = close_start_tag_if_open(); FAILED(hr_c)) return hr_c;
        note_text();
        char hex[16];
        snprintf(hex, sizeof hex, "&#x%X;", (unsigned)wch);
        for (const char *p = hex; *p; p++) out_buf_.push_back((char16_t)*p);
        return S_OK;
    }

    HRESULT WINAPI WriteSurrogateCharEntity(WCHAR wchLow, WCHAR wchHigh) override
    {
        if (wchHigh < 0xD800 || wchHigh > 0xDBFF || wchLow < 0xDC00 || wchLow > 0xDFFF)
            return WC_E_XMLCHARACTER_;
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        if (conformance_ == XMLCONF_Document && stack_.empty()) return fail_action();
        uint32_t cp = 0x10000 + (((uint32_t)(wchHigh - 0xD800) << 10) | (uint32_t)(wchLow - 0xDC00));
        if (HRESULT hr_c = close_start_tag_if_open(); FAILED(hr_c)) return hr_c;
        note_text();
        char hex[20];
        snprintf(hex, sizeof hex, "&#x%X;", (unsigned)cp);
        for (const char *p = hex; *p; p++) out_buf_.push_back((char16_t)*p);
        return S_OK;
    }

    HRESULT WINAPI WriteEntityRef(const WCHAR *pwszName) override
    {
        if (!pwszName) return E_INVALIDARG_;
        std::u16string name;
        if (!read_guest_wstr_xl(pwszName, name) || name.empty()) return E_INVALIDARG_;
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        if (conformance_ == XMLCONF_Document && stack_.empty()) return fail_action();
        if (!is_valid_ncname(name)) return WC_E_NAMECHARACTER_;
        if (HRESULT hr_c = close_start_tag_if_open(); FAILED(hr_c)) return hr_c;
        note_text();
        out_buf_.push_back('&');
        out_buf_.append(name);
        out_buf_.push_back(';');
        return S_OK;
    }

    HRESULT WINAPI WriteName(const WCHAR *pwszName) override
    {
        if (!pwszName) return E_INVALIDARG_;
        std::u16string name;
        if (!read_guest_wstr_xl(pwszName, name) || name.empty()) return E_INVALIDARG_;
        if (HRESULT hr_out = check_output(); FAILED(hr_out)) return hr_out;
        if (!is_valid_qname(name)) return WC_E_NAMECHARACTER_;   /* before the writer's state (Win11 26100) */
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        if (conformance_ == XMLCONF_Document && stack_.empty()) return fail_action();
        if (HRESULT hr_c = close_start_tag_if_open(); FAILED(hr_c)) return hr_c;
        note_text();
        out_buf_.append(name);
        return S_OK;
    }

    HRESULT WINAPI WriteNmToken(const WCHAR *pwszNmToken) override
    {
        if (!pwszNmToken) return E_INVALIDARG_;
        std::u16string tok;
        if (!read_guest_wstr_xl(pwszNmToken, tok) || tok.empty()) return E_INVALIDARG_;
        if (HRESULT hr_out = check_output(); FAILED(hr_out)) return hr_out;
        for (char16_t c : tok) if (!is_xml_name_char(c)) return WC_E_NAMECHARACTER_;
        if (writer_error_ || doc_closed_) return WR_E_INVALIDACTION_;
        if (conformance_ == XMLCONF_Document && stack_.empty()) return fail_action();
        if (HRESULT hr_c = close_start_tag_if_open(); FAILED(hr_c)) return hr_c;
        note_text();
        out_buf_.append(tok);
        return S_OK;
    }

    HRESULT WINAPI WriteQualifiedName(const WCHAR *pwszLocalName, const WCHAR *pwszNamespaceUri) override
    {
        if (!pwszLocalName) return E_INVALIDARG_;
        std::u16string loc, ns;
        if (!read_guest_wstr_xl(pwszLocalName, loc) || loc.empty()) return E_INVALIDARG_;
        if (pwszNamespaceUri && !read_guest_wstr_xl(pwszNamespaceUri, ns)) return E_INVALIDARG_;
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        if (conformance_ == XMLCONF_Document && stack_.empty()) return fail_action();
        if (!is_valid_ncname(loc)) return WC_E_NAMECHARACTER_;
        if (HRESULT hr_c = close_start_tag_if_open(); FAILED(hr_c)) return hr_c;
        std::u16string pref;
        if (!ns.empty() && !find_prefix_for_uri(ns, pref)) return WR_E_NAMESPACEUNDECLARED_;
        note_text();
        if (!pref.empty()) { out_buf_.append(pref); out_buf_.push_back(':'); }
        out_buf_.append(loc);
        return S_OK;
    }

    HRESULT WINAPI WriteRaw(const WCHAR *pwszData) override
    {
        if (!pwszData) return S_OK;
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        std::u16string s;
        if (!read_guest_wstr_xl(pwszData, s)) return E_INVALIDARG_;
        if (s.empty()) return S_OK;
        size_t need = 0;
        if (HRESULT hr_v = validate_xml_u16(s.data(), s.size(), false, &need); FAILED(hr_v)) return hr_v;
        if (HRESULT hr_res = prepare_append_u16(need); FAILED(hr_res)) return hr_res;
        maybe_emit_auto_xml_decl();
        if (HRESULT hr_c = close_start_tag_if_open(); FAILED(hr_c)) return hr_c;
        note_text();
        out_buf_.append(s);
        return S_OK;
    }

    HRESULT WINAPI WriteRawChars(const WCHAR *pwch, UINT cwch) override
    {
        if (cwch == 0) return S_OK;
        std::u16string s;
        if (HRESULT hr_r = read_counted_wstr_hr(pwch, cwch, s); FAILED(hr_r)) return hr_r;
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        size_t need = 0;
        if (HRESULT hr_v = validate_xml_u16(s.data(), s.size(), false, &need); FAILED(hr_v)) return hr_v;
        if (HRESULT hr_res = prepare_append_u16(need); FAILED(hr_res)) return hr_res;
        maybe_emit_auto_xml_decl();
        if (HRESULT hr_c = close_start_tag_if_open(); FAILED(hr_c)) return hr_c;
        note_text();
        out_buf_.append(s);
        return S_OK;
    }

    HRESULT WINAPI WriteWhitespace(const WCHAR *pwszWhitespace) override
    {
        if (HRESULT hr_out = check_output(); FAILED(hr_out)) return hr_out;
        std::u16string s;
        if (pwszWhitespace && !read_guest_wstr_xl(pwszWhitespace, s)) return E_INVALIDARG_;
        for (char16_t c : s) if (!is_xml_ws(c)) return WR_E_NONWHITESPACE_;   /* before the writer's state (Win11 26100) */
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        if (!pwszWhitespace) return S_OK;
        if (HRESULT hr_c = close_start_tag_if_open(); FAILED(hr_c)) return hr_c;
        out_buf_.append(s);
        return S_OK;
    }

    HRESULT WINAPI WriteAttributes(IXmlReader_ *pReader, BOOL fWriteDefaultAttributes) override
    {
        tt::SelfPin<XmlWriterObj> pin(this);
        if (!tt_probe_com_slots(pReader, {7, 8, 9, 11, 13, 14, 15, 16}) ||
            (!fWriteDefaultAttributes && !tt_probe_com_slots(pReader, {19})))
            return E_INVALIDARG_;
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        UINT nt = XMLNODE_None;
        HRESULT hr;
        { tt::AppCall app; hr = pReader->GetNodeType(&nt); }
        if (FAILED(hr)) return hr;
        if (nt == XMLNODE_Attribute) {
            for (;;) {
                BOOL is_def = FALSE;
                if (!fWriteDefaultAttributes) { tt::AppCall app; is_def = pReader->IsDefault(); }
                if (fWriteDefaultAttributes || !is_def) {
                    const WCHAR *pref = nullptr, *loc = nullptr, *ns = nullptr, *val = nullptr;
                    {
                        tt::AppCall app;
                        pReader->GetPrefix(&pref, nullptr);
                        pReader->GetLocalName(&loc, nullptr);
                        pReader->GetNamespaceUri(&ns, nullptr);
                        pReader->GetValue(&val, nullptr);
                    }
                    hr = WriteAttributeString(pref, loc, ns, val);
                    if (FAILED(hr)) return hr;
                }
                HRESULT mhr;
                { tt::AppCall app; mhr = pReader->MoveToNextAttribute(); }
                if (mhr != S_OK) break;
            }
            return S_OK;
        }
        if (nt == XMLNODE_Element || nt == XMLNODE_XmlDeclaration) {
            HRESULT fhr;
            { tt::AppCall app; fhr = pReader->MoveToFirstAttribute(); }
            if (fhr == S_OK) {
                for (;;) {
                    BOOL is_def = FALSE;
                    if (!fWriteDefaultAttributes) { tt::AppCall app; is_def = pReader->IsDefault(); }
                    if (fWriteDefaultAttributes || !is_def) {
                        const WCHAR *pref = nullptr, *loc = nullptr, *ns = nullptr, *val = nullptr;
                        {
                            tt::AppCall app;
                            pReader->GetPrefix(&pref, nullptr);
                            pReader->GetLocalName(&loc, nullptr);
                            pReader->GetNamespaceUri(&ns, nullptr);
                            pReader->GetValue(&val, nullptr);
                        }
                        hr = WriteAttributeString(pref, loc, ns, val);
                        if (FAILED(hr)) { { tt::AppCall app; pReader->MoveToElement(); } return hr; }
                    }
                    HRESULT mhr;
                    { tt::AppCall app; mhr = pReader->MoveToNextAttribute(); }
                    if (mhr != S_OK) break;
                }
                { tt::AppCall app; pReader->MoveToElement(); }
            }
            return S_OK;
        }
        return E_UNEXPECTED_;
    }

    HRESULT WINAPI WriteNodeShallow(IXmlReader_ *pReader, BOOL fWriteDefaultAttributes) override
    {
        tt::SelfPin<XmlWriterObj> pin(this);
        if (!tt_probe_com_slots(pReader, {7})) return E_INVALIDARG_;
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        UINT nt = XMLNODE_None;
        HRESULT hr;
        { tt::AppCall app; hr = pReader->GetNodeType(&nt); }
        if (FAILED(hr)) return hr;
        const WCHAR *pref = nullptr, *loc = nullptr, *ns = nullptr, *val = nullptr;
        switch (nt) {
        case XMLNODE_Element: {
            if (!tt_probe_com_slots(pReader, {13, 14, 15, 20})) return E_INVALIDARG_;
            {
                tt::AppCall app;
                pReader->GetPrefix(&pref, nullptr);
                pReader->GetLocalName(&loc, nullptr);
                pReader->GetNamespaceUri(&ns, nullptr);
            }
            hr = WriteStartElement(pref, loc, ns);
            if (FAILED(hr)) return hr;
            hr = WriteAttributes(pReader, fWriteDefaultAttributes);
            if (FAILED(hr)) return hr;
            BOOL empty = FALSE;
            { tt::AppCall app; empty = pReader->IsEmptyElement(); }
            if (empty) return WriteEndElement();
            return S_OK;
        }
        case XMLNODE_EndElement:
            return WriteFullEndElement();
        case XMLNODE_Text:
            if (!tt_probe_com_slots(pReader, {16})) return E_INVALIDARG_;
            { tt::AppCall app; pReader->GetValue(&val, nullptr); }
            return WriteString(val);
        case XMLNODE_Whitespace:
            if (!tt_probe_com_slots(pReader, {16})) return E_INVALIDARG_;
            { tt::AppCall app; pReader->GetValue(&val, nullptr); }
            return WriteWhitespace(val);
        case XMLNODE_CDATA:
            if (!tt_probe_com_slots(pReader, {16})) return E_INVALIDARG_;
            { tt::AppCall app; pReader->GetValue(&val, nullptr); }
            return WriteCData(val);
        case XMLNODE_Comment:
            if (!tt_probe_com_slots(pReader, {16})) return E_INVALIDARG_;
            { tt::AppCall app; pReader->GetValue(&val, nullptr); }
            return WriteComment(val);
        case XMLNODE_ProcessingInstruction:
            if (!tt_probe_com_slots(pReader, {14, 16})) return E_INVALIDARG_;
            {
                tt::AppCall app;
                pReader->GetLocalName(&loc, nullptr);
                pReader->GetValue(&val, nullptr);
            }
            return WriteProcessingInstruction(loc, val);
        case XMLNODE_XmlDeclaration: {
            if (!tt_probe_com_slots(pReader, {8, 9, 14, 16})) return E_INVALIDARG_;
            UINT standalone = XMLSTANDALONE_Omit;
            HRESULT fhr;
            { tt::AppCall app; fhr = pReader->MoveToFirstAttribute(); }
            if (fhr == S_OK) {
                for (;;) {
                    const WCHAR *aname = nullptr, *aval = nullptr;
                    {
                        tt::AppCall app;
                        pReader->GetLocalName(&aname, nullptr);
                        pReader->GetValue(&aval, nullptr);
                    }
                    {
                        std::u16string nm, vl;
                        if (aname && read_guest_wstr_xl(aname, nm) && nm == u"standalone" && aval && read_guest_wstr_xl(aval, vl)) {
                            if (vl == u"yes") standalone = XMLSTANDALONE_Yes;
                            else if (vl == u"no") standalone = XMLSTANDALONE_No;
                        }
                    }
                    HRESULT mhr;
                    { tt::AppCall app; mhr = pReader->MoveToNextAttribute(); }
                    if (mhr != S_OK) break;
                }
                /* Win11 xmllite intentionally leaves pReader positioned on XmlNodeType_Attribute (writer.c:3001,3018) */
            }
            return WriteStartDocument(standalone);
        }
        default:
            return S_OK;
        }
    }

    HRESULT WINAPI WriteNode(IXmlReader_ *pReader, BOOL fWriteDefaultAttributes) override
    {
        tt::SelfPin<XmlWriterObj> pin(this);
        if (!tt_probe_com_slots(pReader, {6, 7})) return E_INVALIDARG_;
        if (HRESULT hr_out = check_writable(); FAILED(hr_out)) return hr_out;
        UINT nt = XMLNODE_None;
        HRESULT hr;
        { tt::AppCall app; hr = pReader->GetNodeType(&nt); }
        if (FAILED(hr)) return hr;
        if (nt == XMLNODE_None) {
            HRESULT rhr;
            for (;;) {
                { tt::AppCall app; rhr = pReader->Read(&nt); }
                if (rhr != S_OK) break;
                hr = WriteNodeShallow(pReader, fWriteDefaultAttributes);
                if (FAILED(hr)) return hr;
            }
            return FAILED(rhr) ? rhr : S_FALSE;
        }
        if (nt == XMLNODE_EndElement) {
            return WriteFullEndElement();
        }
        if (!tt_probe_com_slots(pReader, {24}) || (nt == XMLNODE_Element && !tt_probe_com_slots(pReader, {20})))
            return E_INVALIDARG_;
        UINT start_depth = 0;
        BOOL is_empty = FALSE;
        {
            tt::AppCall app;
            pReader->GetDepth(&start_depth);
            if (nt == XMLNODE_Element) is_empty = pReader->IsEmptyElement();
        }
        if (nt != XMLNODE_Element || is_empty) {
            hr = WriteNodeShallow(pReader, fWriteDefaultAttributes);
            if (FAILED(hr)) return hr;
            HRESULT rhr;
            { tt::AppCall app; rhr = pReader->Read(nullptr); }
            return FAILED(rhr) ? rhr : S_OK;
        }
        HRESULT rhr = S_OK;
        do {
            hr = WriteNodeShallow(pReader, fWriteDefaultAttributes);
            if (FAILED(hr)) return hr;
            UINT cur_depth = 0;
            {
                tt::AppCall app;
                pReader->GetDepth(&cur_depth);
                pReader->GetNodeType(&nt);
            }
            if (nt == XMLNODE_EndElement && cur_depth <= start_depth + 1) {
                { tt::AppCall app; rhr = pReader->Read(nullptr); }
                return FAILED(rhr) ? rhr : S_OK;
            }
            { tt::AppCall app; rhr = pReader->Read(&nt); }
            if (FAILED(rhr)) return rhr;
        } while (rhr == S_OK);
        return S_OK;
    }

    HRESULT WINAPI Flush() override
    {
        tt::SelfPin<XmlWriterObj> pin(this);
        return flush_buf();
    }
};

} /* anonymous namespace */

/* ================================================================== Public Exports */

static WINAPI HRESULT tt_CreateXmlReader(const GUID *riid, void **ppvObject, IMalloc_xl *pMalloc)
{
    if (!tt_probe_out_ptr(ppvObject)) return E_INVALIDARG_;
    GUID iid;
    if (!tt_probe_read_guid(riid, &iid)) return E_INVALIDARG_;
    if (!guid_eq_xl(iid, IID_IXmlReader_) && !guid_eq_xl(iid, IID_IUnknown_xl))
        return E_NOINTERFACE;
    if (pMalloc && !tt_probe_com_iface(pMalloc, 3, true)) return E_INVALIDARG_;   /* after the interface */
    XmlReaderObj *r = new (std::nothrow) XmlReaderObj();
    if (!r) return E_OUTOFMEMORY_;
    tt::CallRefs refs;
    refs.hold(r);
    r->init(pMalloc);
    return r->QueryInterface(iid, ppvObject);
}

static WINAPI HRESULT tt_CreateXmlReaderInputWithEncodingCodePage(tt::IUnknown *pInputStream, IMalloc_xl *pMalloc,
                                                                  UINT nEncodingCodePage, BOOL fEncodingHint,
                                                                  const WCHAR *pwszBaseUri, tt::IUnknown **ppInput)
{
    if (!tt_probe_out_ptr(reinterpret_cast<void **>(ppInput))) return E_INVALIDARG_;
    if (!tt_probe_com_iface(pInputStream, 3, true)) return E_INVALIDARG_;
    if (pMalloc && !tt_probe_com_iface(pMalloc, 3, true)) return E_INVALIDARG_;
    XmlReaderInputObj *obj = nullptr;
    {
        std::u16string base;
        if (pwszBaseUri && !read_guest_wstr_xl(pwszBaseUri, base)) return E_INVALIDARG_;
        obj = new (std::nothrow) XmlReaderInputObj(nEncodingCodePage, std::u16string(), fEncodingHint, std::move(base));
    }
    if (!obj) return E_OUTOFMEMORY_;
    tt::CallRefs refs;
    refs.hold(obj);
    obj->init(pInputStream, pMalloc);
    if (!obj->publish()) return E_OUTOFMEMORY_;
    tt::IUnknown *out_val = obj;
    if (!tt_poke_copy(ppInput, &out_val, sizeof out_val)) return E_INVALIDARG_;
    refs.give(obj);
    return S_OK;
}

static WINAPI HRESULT tt_CreateXmlReaderInputWithEncodingName(tt::IUnknown *pInputStream, IMalloc_xl *pMalloc,
                                                              const WCHAR *pwszEncodingName, BOOL fEncodingHint,
                                                              const WCHAR *pwszBaseUri, tt::IUnknown **ppInput)
{
    if (!tt_probe_out_ptr(reinterpret_cast<void **>(ppInput))) return E_INVALIDARG_;
    if (!tt_probe_com_iface(pInputStream, 3, true)) return E_INVALIDARG_;
    if (pMalloc && !tt_probe_com_iface(pMalloc, 3, true)) return E_INVALIDARG_;
    XmlReaderInputObj *obj = nullptr;
    {
        std::u16string enc, base;
        if (pwszEncodingName && !read_guest_wstr_xl(pwszEncodingName, enc)) return E_INVALIDARG_;
        if (pwszBaseUri && !read_guest_wstr_xl(pwszBaseUri, base)) return E_INVALIDARG_;
        UINT cp = enc.empty() ? 0 : encoding_name_to_codepage(enc);
        obj = new (std::nothrow) XmlReaderInputObj(cp, std::move(enc), fEncodingHint, std::move(base));
    }
    if (!obj) return E_OUTOFMEMORY_;
    tt::CallRefs refs;
    refs.hold(obj);
    obj->init(pInputStream, pMalloc);
    if (!obj->publish()) return E_OUTOFMEMORY_;
    tt::IUnknown *out_val = obj;
    if (!tt_poke_copy(ppInput, &out_val, sizeof out_val)) return E_INVALIDARG_;
    refs.give(obj);
    return S_OK;
}

static WINAPI HRESULT tt_CreateXmlWriter(const GUID *riid, void **ppvObject, IMalloc_xl *pMalloc)
{
    if (!tt_probe_out_ptr(ppvObject)) return E_INVALIDARG_;
    GUID iid;
    if (!tt_probe_read_guid(riid, &iid)) return E_INVALIDARG_;
    if (!guid_eq_xl(iid, IID_IXmlWriter_) && !guid_eq_xl(iid, IID_IXmlWriterLite_) && !guid_eq_xl(iid, IID_IUnknown_xl))
        return E_NOINTERFACE;
    if (pMalloc && !tt_probe_com_iface(pMalloc, 3, true)) return E_INVALIDARG_;   /* after the interface */
    XmlWriterObj *w = new (std::nothrow) XmlWriterObj();
    if (!w) return E_OUTOFMEMORY_;
    tt::CallRefs refs;
    refs.hold(w);
    w->init(pMalloc);
    return w->QueryInterface(iid, ppvObject);
}

static WINAPI HRESULT tt_CreateXmlWriterOutputWithEncodingCodePage(tt::IUnknown *pOutputStream, IMalloc_xl *pMalloc,
                                                                   UINT nEncodingCodePage, tt::IUnknown **ppOutput)
{
    if (!tt_probe_out_ptr(reinterpret_cast<void **>(ppOutput))) return E_INVALIDARG_;
    if (!tt_probe_com_iface(pOutputStream, 3, true)) return E_INVALIDARG_;
    if (pMalloc && !tt_probe_com_iface(pMalloc, 3, true)) return E_INVALIDARG_;
    UINT cp = nEncodingCodePage ? nEncodingCodePage : 65001;
    XmlWriterOutputObj *obj = new (std::nothrow) XmlWriterOutputObj(cp, codepage_to_encoding_name(cp));
    if (!obj) return E_OUTOFMEMORY_;
    tt::CallRefs refs;
    refs.hold(obj);
    obj->init(pOutputStream, pMalloc);
    if (!obj->publish()) return E_OUTOFMEMORY_;
    tt::IUnknown *out_val = obj;
    if (!tt_poke_copy(ppOutput, &out_val, sizeof out_val)) return E_INVALIDARG_;
    refs.give(obj);
    return S_OK;
}

static WINAPI HRESULT tt_CreateXmlWriterOutputWithEncodingName(tt::IUnknown *pOutputStream, IMalloc_xl *pMalloc,
                                                               const WCHAR *pwszEncodingName, tt::IUnknown **ppOutput)
{
    if (!tt_probe_out_ptr(reinterpret_cast<void **>(ppOutput))) return E_INVALIDARG_;
    if (!tt_probe_com_iface(pOutputStream, 3, true)) return E_INVALIDARG_;
    if (pMalloc && !tt_probe_com_iface(pMalloc, 3, true)) return E_INVALIDARG_;
    XmlWriterOutputObj *obj = nullptr;
    {
        std::u16string enc;
        if (pwszEncodingName && !read_guest_wstr_xl(pwszEncodingName, enc)) return E_INVALIDARG_;
        UINT cp = enc.empty() ? 65001 : encoding_name_to_codepage(enc);
        obj = new (std::nothrow) XmlWriterOutputObj(cp, enc.empty() ? std::u16string(u"UTF-8") : std::move(enc));
    }
    if (!obj) return E_OUTOFMEMORY_;
    tt::CallRefs refs;
    refs.hold(obj);
    obj->init(pOutputStream, pMalloc);
    if (!obj->publish()) return E_OUTOFMEMORY_;
    tt::IUnknown *out_val = obj;
    if (!tt_poke_copy(ppOutput, &out_val, sizeof out_val)) return E_INVALIDARG_;
    refs.give(obj);
    return S_OK;
}

TT_EXPORTS("xmllite", xmllite,
    TT_X(CreateXmlReader),
    TT_X(CreateXmlReaderInputWithEncodingCodePage),
    TT_X(CreateXmlReaderInputWithEncodingName),
    TT_X(CreateXmlWriter),
    TT_X(CreateXmlWriterOutputWithEncodingCodePage),
    TT_X(CreateXmlWriterOutputWithEncodingName))
