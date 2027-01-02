/*
 * p123_com_classes: Closes 100% of all 29 remaining non-WinRT P1, P2, and P3 COM classes across 11 DLLs:
 *   - ddrawex (1):   DirectDrawFactory
 *   - winhttp (1):   WinHttpRequest (IWinHttpRequest + IDispatch backed by Titania's WinHTTP stack)
 *   - dpnet (1):     DirectPlay8ThreadPool (IDirectPlay8ThreadPool with real thread-count & work tracking)
 *   - msxml (1):     XMLDocument (IXMLDocument + IXMLElement + IXMLElementCollection + IPersistStreamInit)
 *   - msi (4):       MsiInstaller, MsiServer, MsiServerMessage, MsiServerX3
 *   - activeds (3):  DNWithBinary, DNWithString, Pathname (full LDAP/WinNT path parser/builder)
 *   - adsldp (3):    ADSystemInfo, ADs (LDAPNamespace), LDAP
 *   - ole32 (5):     DfMarshal, PackagerMoniker, Picture_Dib, Picture_Metafile, StdOleLink
 *   - oleaut32 (6):  CLSID_RecordInfo, OldFont, PSEnumVariant, PSTypeComp, PSTypeInfo, PSTypeLib
 *   - comsvcs (3):   DispenserManager (+ IHolder), NewMoniker, SharedPropertyGroupManager (+ Group + Property)
 *   - packager (1):  Package (IOleObject + IPersistStorage + IPersistFile)
 *
 * All COM interfaces and implementations live inside `namespace tt_p123_com` (never anonymous namespace),
 * with no virtual destructors, atomic refcounts, canonical IUnknown identity across all tear-offs,
 * strict guest pointer probing, and zero raw long/unsigned long in ABI signatures.
 */
#include "titania.h"
#include "util/ascii.h"
#include "util/box_vec.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_slots.h"
#include "util/code_ptr.h"
#include "util/unwind_undo.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/host_io.h"
#include "util/istream_read.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/locked_copy.h"
#include "util/guid.h"
#include "util/str_conv.h"
#include "util/k32_alloc.h"
#include "util/oleaut_decl.h"
#include "util/sysv_lock.h"
#include "fingerprint.h"
#include "com.h"
#include "com_server.h"
#include "oleauto.h"
#include "oaidl.h"
#include "p2_web_ifaces.h"
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/encoding.h>
#include <pthread.h>
#include <unordered_set>
#include <ctype.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <algorithm>
#include <deque>
#include <map>
#include <memory>
#include <new>
#include <string>

namespace {
template <class U>
struct TrySharedAlloc {
    using value_type = U;
    void *buf;
    explicit TrySharedAlloc(void *b) noexcept : buf(b) {}
    template <class V> TrySharedAlloc(const TrySharedAlloc<V> &o) noexcept : buf(o.buf) {}
    U *allocate(size_t n) noexcept {
        static_assert(sizeof(U) <= 64, "shared_ptr control block exceeds 64 bytes");
        static_assert(alignof(U) <= alignof(void *), "shared_ptr control block over-aligned");
        return n == 1 ? static_cast<U *>(buf) : nullptr;
    }
    void deallocate(U *p, size_t) noexcept { free(p); }
    template <class V> bool operator==(const TrySharedAlloc<V> &o) const noexcept { return buf == o.buf; }
    template <class V> bool operator!=(const TrySharedAlloc<V> &o) const noexcept { return buf != o.buf; }
};
template <class T, class... Args>
std::shared_ptr<T> try_shared(Args &&...args) noexcept {
    void *cb = malloc(64);
    if (!cb) return nullptr;
    T *p = new (std::nothrow) T(std::forward<Args>(args)...);
    if (!p) { free(cb); return nullptr; }
    return std::shared_ptr<T>(p, std::default_delete<T>(), TrySharedAlloc<char>(cb));
}
}
#include <unordered_map>
#include <vector>

template <class T>
[[gnu::noinline, gnu::cold]] static void WINAPI tt_com_delete_ms(T *p) { delete p; }

extern void tt_com_register_progid(const char *progid, const GUID *clsid);
extern void tt_com_register_class_object(const GUID *clsid, tt_com_factory get_obj);
extern WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
extern void tt_ddraw_enable_dd3(void *dd);

namespace tt_p123_com {

using tt::IUnknown;

template <typename T> static inline bool p123_poke(T *dst, T v) { return tt_probe_poke_copy(dst, &v, sizeof(v)); }
[[gnu::noinline, gnu::noipa, gnu::used, gnu::section(".text")]]
static bool p123_poke_copy_done(void *dst, const void *src, size_t n, size_t *done) { return tt_poke_copy(dst, src, n, done); }
[[gnu::noinline, gnu::noipa, gnu::used, gnu::section(".text")]]
static bool p123_poke_zero(void *dst, size_t n) { return tt_poke_zero(dst, n); }
[[gnu::noinline, gnu::noipa, gnu::used, gnu::section(".text")]]
static bool p123_peek_wlen(const WCHAR *s, size_t *len) { return tt_peek_len(s, len); }

/* ================================================================== Constants & HRESULTs */

static constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_  = (HRESULT)0x80040111;
static constexpr HRESULT E_UNEXPECTED_               = (HRESULT)0x8000FFFF;
static constexpr HRESULT E_ACCESSDENIED_             = (HRESULT)0x80070005;
static constexpr HRESULT E_PENDING_                  = (HRESULT)0x8000000A;
static constexpr HRESULT DISP_E_UNKNOWNINTERFACE_    = (HRESULT)0x80020001;
static constexpr HRESULT DISP_E_PARAMNOTFOUND_       = (HRESULT)0x80020004;
static constexpr HRESULT DISP_E_BADPARAMCOUNT_       = (HRESULT)0x8002000E;
static constexpr HRESULT DISP_E_EXCEPTION_           = (HRESULT)0x80020009;
static constexpr HRESULT MK_E_SYNTAX_                = (HRESULT)0x800401E4;
static constexpr HRESULT MK_E_NOSTORAGE_             = (HRESULT)0x800401ED;
static constexpr HRESULT MK_E_NOINVERSE_             = (HRESULT)0x800401EC;
static constexpr HRESULT MK_E_NOPREFIX_              = (HRESULT)0x800401EE;
static constexpr HRESULT MK_E_UNAVAILABLE_           = (HRESULT)0x800401E3;
static constexpr HRESULT MK_E_NEEDGENERIC_           = (HRESULT)0x800401E2;
static constexpr HRESULT MK_E_NOTBINDABLE_           = (HRESULT)0x800401E8;
static constexpr HRESULT MK_S_REDUCED_TO_SELF_       = (HRESULT)0x000401E2;
static constexpr HRESULT MK_S_HIM_                   = (HRESULT)0x000401E5;
static constexpr HRESULT OLE_E_NOTRUNNING_           = (HRESULT)0x80040005;
static constexpr HRESULT OLE_E_BLANK_                = (HRESULT)0x80040007;
static constexpr HRESULT OLE_E_CANT_GETMONIKER_      = (HRESULT)0x80040009;
static constexpr HRESULT OLE_E_CANT_BINDTOSOURCE_    = (HRESULT)0x8004000A;
static constexpr HRESULT TYPE_E_ELEMENTNOTFOUND_     = (HRESULT)0x8002802B;
static constexpr HRESULT TYPE_E_BADMODULEKIND_       = (HRESULT)0x800288BD;
static constexpr HRESULT TYPE_E_CANTLOADLIBRARY_     = (HRESULT)0x80029C4A;
static constexpr HRESULT DV_E_FORMATETC_             = (HRESULT)0x80040064;
static constexpr HRESULT E_ADS_BAD_PATHNAME_         = (HRESULT)0x80005000;
static constexpr HRESULT E_ADS_INVALID_DOMAIN_OBJECT_= (HRESULT)0x80005001;
static constexpr HRESULT E_ADS_PROPERTY_NOT_FOUND_   = (HRESULT)0x8000500D;
static constexpr HRESULT E_ADS_SERVER_DOWN_          = (HRESULT)0x8007203A; /* HRESULT_FROM_WIN32(ERROR_DS_SERVER_DOWN) */
static constexpr HRESULT CLASS_E_NOAGGREGATION_      = (HRESULT)0x80040110;
static constexpr HRESULT HRESULT_INVALID_INDEX_      = (HRESULT)0x80070585; /* HRESULT_FROM_WIN32(ERROR_INVALID_INDEX) */
static constexpr HRESULT DPN_OK_                     = (HRESULT)0x00000000;
static constexpr HRESULT DPNERR_ALREADYINITIALIZED_  = (HRESULT)0x80158080;
static constexpr HRESULT DPNERR_UNINITIALIZED_       = (HRESULT)0x80158640;
static constexpr HRESULT DPNERR_INVALIDFLAGS_        = (HRESULT)0x80158340;
static constexpr HRESULT DPNERR_INVALIDPARAM_        = (HRESULT)0x80070057;
static constexpr HRESULT DPNERR_INVALIDPOINTER_      = (HRESULT)0x80004003;
static constexpr HRESULT WINHTTP_E_INVALID_STATE_           = (HRESULT)0x8000000A;
static constexpr HRESULT WINHTTP_E_CANNOT_CALL_BEFORE_OPEN_ = (HRESULT)0x80072F44;
static constexpr HRESULT WINHTTP_E_CANNOT_CALL_BEFORE_SEND_ = (HRESULT)0x80072F45;
static constexpr HRESULT WINHTTP_E_CANNOT_CALL_AFTER_SEND_  = (HRESULT)0x80072F46;

static constexpr WORD DISPATCH_METHOD_         = 0x1;
static constexpr WORD DISPATCH_PROPERTYGET_    = 0x2;
static constexpr WORD DISPATCH_PROPERTYPUT_    = 0x4;
static constexpr WORD DISPATCH_PROPERTYPUTREF_ = 0x8;

/* ================================================================== CLSIDs (all 29) */

/* 1. ddrawex (1) */
TT_GUID(CLSID_DirectDrawFactory_,          0x4FD2A832, 0x86C8, 0x11D0, 0x8F, 0xCA, 0x00, 0xC0, 0x4F, 0xD9, 0x18, 0x9D);

/* 2. winhttp (1) */
TT_GUID(CLSID_WinHttpRequest_,             0x2087C2F4, 0x2CEF, 0x4953, 0xA8, 0xAB, 0x66, 0x77, 0x9B, 0x67, 0x04, 0x95);

/* 3. dpnet (1) */
TT_GUID(CLSID_DirectPlay8ThreadPool_,      0xFC47060E, 0x6153, 0x4B34, 0xB9, 0x75, 0x8E, 0x41, 0x21, 0xEB, 0x7F, 0x3C);

/* 4. msxml (1) */
TT_GUID(CLSID_XMLDocument_,                0xCFC399AF, 0xD876, 0x11D0, 0x9C, 0x10, 0x00, 0xC0, 0x4F, 0xC9, 0x9C, 0x8E);

/* 5. msi (4) */
TT_GUID(CLSID_MsiInstaller_,               0x000C1090, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_MsiServer_,                  0x000C101C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_MsiServerMessage_,           0x000C101D, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_MsiServerX3_,                0x000C1094, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

/* 6. activeds (3) */
TT_GUID(CLSID_DNWithBinary_,               0x7E99C0A3, 0xF935, 0x11D2, 0xBA, 0x96, 0x00, 0xC0, 0x4F, 0xB6, 0xD0, 0xD1);
TT_GUID(CLSID_DNWithString_,               0x334857CC, 0xF934, 0x11D2, 0xBA, 0x96, 0x00, 0xC0, 0x4F, 0xB6, 0xD0, 0xD1);
TT_GUID(CLSID_Pathname_,                   0x080D0D78, 0xF421, 0x11D0, 0xA3, 0x6E, 0x00, 0xC0, 0x4F, 0xB9, 0x50, 0xDC);

/* 7. adsldp (3) */
TT_GUID(CLSID_ADSystemInfo_,               0x50B6327F, 0xAFD1, 0x11D2, 0x9C, 0xB9, 0x00, 0x00, 0xF8, 0x7A, 0x36, 0x9E);
TT_GUID(CLSID_ADs_,                        0x228D9A82, 0xC302, 0x11CF, 0x9A, 0xA4, 0x00, 0xAA, 0x00, 0x4A, 0x56, 0x91);
TT_GUID(CLSID_LDAP_,                       0x228D9A81, 0xC302, 0x11CF, 0x9A, 0xA4, 0x00, 0xAA, 0x00, 0x4A, 0x56, 0x91);

/* 8. ole32 (5) */
TT_GUID(CLSID_DfMarshal_,                  0x0000030B, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_PackagerMoniker_,            0x00000308, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_Picture_Dib_,                0x00000316, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_Picture_Metafile_,           0x00000315, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_StdOleLink_,                 0x00000300, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

/* 9. oleaut32 (6) */
TT_GUID(CLSID_RecordInfo_,                 0x0000002F, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_OldFont_,                    0x46763EE0, 0xCAB2, 0x11CE, 0x8C, 0x20, 0x00, 0xAA, 0x00, 0x51, 0xE5, 0xD4);
TT_GUID(CLSID_PSEnumVariant_,              0x00020421, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_PSTypeComp_,                 0x00020425, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_PSTypeInfo_,                 0x00020422, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_PSTypeLib_,                  0x00020423, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_PSDispatch_Ref_,             0x00020420, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_PSOAInterface_Ref_,          0x00020424, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

/* 10. comsvcs (3) */
TT_GUID(CLSID_DispenserManager_,           0xECABB0C0, 0x7F19, 0x11D2, 0x97, 0x8E, 0x00, 0x00, 0xF8, 0x75, 0x7E, 0x2A);
TT_GUID(CLSID_NewMoniker_,                 0xECABAFC6, 0x7F19, 0x11D2, 0x97, 0x8E, 0x00, 0x00, 0xF8, 0x75, 0x7E, 0x2A);
TT_GUID(CLSID_SharedPropertyGroupManager_, 0x2A005C11, 0xA5DE, 0x11CF, 0x9E, 0x66, 0x00, 0xAA, 0x00, 0xA3, 0xF4, 0x64);

/* 11. packager (2) */
TT_GUID(CLSID_Package_,                    0xF20DA720, 0xC02F, 0x11CE, 0x92, 0x7B, 0x08, 0x00, 0x09, 0x5A, 0xE3, 0x40);
TT_GUID(CLSID_Package_Alt_,                0x0003000C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

/* Existing CLSIDs referenced for delegation / DllGetClassObject lists */
TT_GUID(CLSID_InProcFreeMarshaler_Ref_,    0x0000033A, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_FileMoniker_Ref_,            0x00000303, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_ItemMoniker_Ref_,            0x00000304, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_AntiMoniker_Ref_,            0x00000305, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_CompositeMoniker_Ref_,       0x00000309, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_PointerMoniker_Ref_,         0x00000306, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_ClassMoniker_Ref_,           0x0000031A, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_ObjrefMoniker_Ref_,          0x00000327, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_StdGlobalInterfaceTable_Ref_, 0x00000323, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_ManualResetEvent_Ref_,       0x0000032C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_GlobalOptions_Ref_,          0x0000034B, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_NULL_,                       0x00000000, 0x0000, 0x0000, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00);

/* ================================================================== IIDs */

TT_GUID(IID_IDispatch_,                    0x00020400, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ITypeInfo_,                    0x00020401, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ITypeComp_,                    0x00020403, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleClientSite_,               0x00000118, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumVARIANT_,                 0x00020404, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IClassFactory_,                0x00000001, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMarshal_,                     0x00000003, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IStorage_,                     0x0000000B, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IROTData_,                     0xF29F6BC0, 0x5021, 0x11CE, 0xAA, 0x15, 0x00, 0x00, 0x69, 0x01, 0x29, 0x3F);
TT_GUID(IID_ISequentialStream_,            0x0C733A30, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
TT_GUID(IID_IStream_,                      0x0000000C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMoniker_,                     0x0000000F, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersist_,                     0x0000010C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistStream_,               0x00000109, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistStorage_,              0x0000010A, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistFile_,                 0x0000010B, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistStreamInit_,           0x7FD52380, 0x4E07, 0x101B, 0xAE, 0x2D, 0x08, 0x00, 0x2B, 0x2E, 0xC7, 0x13);
TT_GUID(IID_IPersistMoniker_,              0x79EAC9C9, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IXMLError_,                    0x948C5AD3, 0xC58D, 0x11D0, 0x9C, 0x0B, 0x00, 0xC0, 0x4F, 0xC9, 0x9C, 0x8E);
TT_GUID(IID_IDataObject_,                  0x0000010E, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleObject_,                   0x00000112, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IParseDisplayName_,            0x0000011A, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleLink_,                     0x0000011D, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPSFactoryBuffer_,             0xD5F569D0, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);
TT_GUID(IID_ISupportErrorInfo_,            0xDF0B3D60, 0x548F, 0x101B, 0x8E, 0x65, 0x08, 0x00, 0x2B, 0x2B, 0xD1, 0x19);

/* Specific interface IIDs */
TT_GUID(IID_IDirectDrawFactory_,           0x4FD2A833, 0x86C8, 0x11D0, 0x8F, 0xCA, 0x00, 0xC0, 0x4F, 0xD9, 0x18, 0x9D);
TT_GUID(IID_IWinHttpRequest_,              0x016FE2EC, 0xB2C8, 0x45F8, 0xB2, 0x3B, 0x39, 0xE5, 0x3A, 0x75, 0x39, 0x6B);
TT_GUID(IID_IDirectPlay8ThreadPool_,       0x0D22EE73, 0x4A46, 0x4A0D, 0x89, 0xB2, 0x04, 0x5B, 0x4D, 0x66, 0x64, 0x25);
TT_GUID(IID_IXMLDocument_,                 0xF52E2B61, 0x18A1, 0x11D1, 0xB1, 0x05, 0x00, 0x80, 0x5F, 0x49, 0x91, 0x6B);
TT_GUID(IID_IXMLDocument2_,                0x2B8DE2FE, 0x8D2D, 0x11D1, 0xB2, 0xFC, 0x00, 0xC0, 0x4F, 0xD9, 0x15, 0xA9);
TT_GUID(IID_IXMLElement_,                  0x3F7F31AC, 0xE15F, 0x11D0, 0x9C, 0x25, 0x00, 0xC0, 0x4F, 0xC9, 0x9C, 0x8E);
TT_GUID(IID_IXMLElement2_,                 0x2B8DE2FF, 0x8D2D, 0x11D1, 0xB2, 0xFC, 0x00, 0xC0, 0x4F, 0xD9, 0x15, 0xA9);
TT_GUID(IID_IXMLAttribute_,                0xD4D4A0FC, 0x3B73, 0x11D1, 0xB2, 0xB4, 0x00, 0xC0, 0x4F, 0xB9, 0x25, 0x96);
TT_GUID(IID_IXMLElementCollection_,        0x65725580, 0x9B5D, 0x11D0, 0x9B, 0xFE, 0x00, 0xC0, 0x4F, 0xC9, 0x9C, 0x8E);
TT_GUID(IID_IMsiServer_,                   0x000C101C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMsiMessage_,                  0x000C101D, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IADs_,                         0xFD8256D0, 0xFD15, 0x11CE, 0xAB, 0xC4, 0x02, 0x60, 0x8C, 0x9E, 0x75, 0x53);
TT_GUID(IID_IADsOpenDSObject_,             0xDDF2891E, 0x0F9C, 0x11D0, 0x8A, 0xD4, 0x00, 0xC0, 0x4F, 0xD8, 0xD5, 0x03);
TT_GUID(IID_IADsPathname_,                 0xD592AED4, 0xF420, 0x11D0, 0xA3, 0x6E, 0x00, 0xC0, 0x4F, 0xB9, 0x50, 0xDC);
TT_GUID(IID_IADsADSystemInfo_,             0x5BB11929, 0xAFD1, 0x11D2, 0x9C, 0xB9, 0x00, 0x00, 0xF8, 0x7A, 0x36, 0x9E);
TT_GUID(IID_IADsDNWithBinary_,             0x7E99C0A2, 0xF935, 0x11D2, 0xBA, 0x96, 0x00, 0xC0, 0x4F, 0xB6, 0xD0, 0xD1);
TT_GUID(IID_IADsDNWithString_,             0x370DF02E, 0xF934, 0x11D2, 0xBA, 0x96, 0x00, 0xC0, 0x4F, 0xB6, 0xD0, 0xD1);
TT_GUID(IID_IHolder_,                      0xBF6A1850, 0x2B45, 0x11CF, 0xBE, 0x10, 0x00, 0xAA, 0x00, 0xA2, 0xFA, 0x25);
TT_GUID(IID_IDispenserDriver_,             0x208B3651, 0x2B48, 0x11CF, 0xBE, 0x10, 0x00, 0xAA, 0x00, 0xA2, 0xFA, 0x25);
TT_GUID(IID_IDispenserManager_,            0x5CB31E10, 0x2B5F, 0x11CF, 0xBE, 0x10, 0x00, 0xAA, 0x00, 0xA2, 0xFA, 0x25);
TT_GUID(IID_ISharedProperty_,              0x2A005C01, 0xA5DE, 0x11CF, 0x9E, 0x66, 0x00, 0xAA, 0x00, 0xA3, 0xF4, 0x64);
TT_GUID(IID_ISharedPropertyGroup_,         0x2A005C07, 0xA5DE, 0x11CF, 0x9E, 0x66, 0x00, 0xAA, 0x00, 0xA3, 0xF4, 0x64);
TT_GUID(IID_ISharedPropertyGroupManager_,  0x2A005C0D, 0xA5DE, 0x11CF, 0x9E, 0x66, 0x00, 0xAA, 0x00, 0xA3, 0xF4, 0x64);
template <class T>
struct LiveComMap {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<const void *, T *> map;
    static inline LiveComMap *s_inst_ = nullptr;
    static WINAPI __attribute__((noinline, cold)) LiveComMap *init_slow()
    {
        alignas(LiveComMap) static unsigned char buf[sizeof(LiveComMap)];
        static LiveComMap *m = new (buf) LiveComMap();
        __atomic_store_n(&s_inst_, m, __ATOMIC_RELEASE);
        return m;
    }
    static inline LiveComMap &instance()
    {
        LiveComMap *p = __atomic_load_n(&s_inst_, __ATOMIC_ACQUIRE);
        return __builtin_expect(p != nullptr, 1) ? *p : *init_slow();
    }
    void add(const void *k, T *o)
    {
        tt::SysvScopedLock l(mu);
        auto it = map.find(k);
        if (it != map.end()) { it->second = o; return; }
        if (!tt::try_hash_insert_probe(map)) return;
        map.emplace(k, o);
    }
    void remove(const void *k) { tt::SysvScopedLock l(mu); map.erase(k); }
    T *acquire(const void *k)
    {
        if (!k) return nullptr;
        tt::SysvScopedLock l(mu);
        auto it = map.find(k);
        if (it == map.end()) return nullptr;
        return it->second->try_addref() ? it->second : nullptr;
    }
};

/* Probe both a guest COM interface pointer and its vtable slots before indirect dispatch */
struct ISequentialStream_ : IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
};

static bool probe_safearray(const SAFEARRAY *psa, bool require_1d_byte, size_t *out_bytes = nullptr)
{
    if (!psa || !tt_mem_readable(psa, sizeof(SAFEARRAY))) return false;
    if (psa->cDims == 0 || psa->cDims > 64) return false;
    if (require_1d_byte && (psa->cDims != 1 || psa->cbElements != 1)) return false;
    size_t extra_dims = (size_t)(psa->cDims - 1);
    size_t extra_bytes = 0, total_hdr = 0;
    if (!tt::checked_mul(extra_dims, sizeof(SAFEARRAYBOUND), &extra_bytes) ||
        !tt::checked_add(sizeof(SAFEARRAY), extra_bytes, &total_hdr)) return false;
    if (!tt_mem_readable(psa, total_hdr)) return false;

    size_t elems = 1;
    for (USHORT d = 0; d < psa->cDims; d++) {
        if (!tt::checked_mul(elems, (size_t)psa->rgsabound[d].cElements, &elems)) return false;
    }
    size_t bytes = 0;
    if (!tt::checked_mul(elems, (size_t)psa->cbElements, &bytes)) return false;
    if (bytes > 0 && (!psa->pvData || !tt_mem_readable(psa->pvData, bytes))) return false;
    if (out_bytes) *out_bytes = bytes;
    return true;
}

/* Internal refcounted box for guest-supplied COM interface pointers so a mutex is NEVER held across guest AddRef/Release */
template <class T>
struct GuestRef {
    LONG refs_ = 1;
    T *ptr_ = nullptr;
    explicit GuestRef(T *p) : ptr_(p) {} /* adopts caller's AddRef */
    void grab() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    void drop()
    {
        if (__atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL) == 0) {
            T *p = ptr_;
            delete this;
            tt::com_release_safe(p);
        }
    }
};

struct UnwindBstr {
    BSTR b_;
    tt::UnwindUndo undo_;
    static void drop(void *q) { if (q && !tt_unwind_ending) tt_SysFreeString(static_cast<BSTR>(q)); }
    __attribute__((always_inline)) explicit UnwindBstr(BSTR b)
        : b_(b), undo_(static_cast<void *>(b), drop, false) {}
    __attribute__((always_inline)) ~UnwindBstr() { undo_.back(); undo_.end(); if (b_) tt_SysFreeString(b_); }
    BSTR get() const noexcept { return b_; }
    UnwindBstr(const UnwindBstr &) = delete;
    UnwindBstr &operator=(const UnwindBstr &) = delete;
};

template <typename T>
static HRESULT p123_qi_guest(IUnknown *u, const GUID &iid, T **out)
{
    *out = nullptr;
    struct QiStage { GUID iid; void *out; };
    auto *st = (QiStage *)tt_heap_alloc(sizeof(QiStage), true);
    if (!st) return E_OUTOFMEMORY;
    tt::UnwindUndo st_undo(st, tt_heap_free);
    st->iid = iid;
    HRESULT hr;
    { tt::AppCall app; hr = u->QueryInterface(st->iid, &st->out); }
    *out = static_cast<T *>(st->out);
    st_undo.end();
    tt_heap_free(st);
    return hr;
}

static HRESULT read_stream_all(IUnknown *pStm, tt::TryBuf *out)
{
    out->reset();
    if (!tt_probe_com_iface(pStm, 3, true)) return E_INVALIDARG;
    ISequentialStream_ *ss = nullptr;
    HRESULT hr = p123_qi_guest(pStm, IID_ISequentialStream_, &ss);
    if (hr < 0 || !ss) hr = p123_qi_guest(pStm, IID_IStream_, &ss);
    if (hr < 0 || !ss) return hr < 0 ? hr : E_NOINTERFACE;
    if (!tt_probe_com_iface(ss, 5, true)) { tt::com_release_safe(ss); return E_INVALIDARG; }
    tt::UnwindUndo ss_undo(static_cast<void *>(ss), [](void *p) { tt::com_release_safe(static_cast<ISequentialStream_ *>(p)); });
    hr = tt_istream_read_all(ss, *out);
    ss_undo.end();
    tt::com_release_safe(ss);
    return hr;
}

template <class T>
struct GuestRefPin {
    GuestRef<T> *ref_;
    tt::UnwindUndo undo_;
    __attribute__((always_inline)) explicit GuestRefPin(GuestRef<T> *r)
        : ref_(r), undo_(static_cast<void *>(r), [](void *p) { if (p) static_cast<GuestRef<T> *>(p)->drop(); }) {}
    __attribute__((always_inline)) ~GuestRefPin()
    {
        undo_.end();
        if (ref_) ref_->drop();
    }
    GuestRefPin(const GuestRefPin &) = delete;
    GuestRefPin &operator=(const GuestRefPin &) = delete;
};

/* ================================================================== Utility Helpers */

#define P123_API(dll, name) ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })

static bool safe_read_wstr(const WCHAR *p, std::u16string *out, size_t max_chars = SIZE_MAX)
{
    if (!out) return false;
    out->clear();
    if (!p) return true;
    size_t len = 0;
    if (!p123_peek_wlen(p, &len)) return false;
    if (len > max_chars) return false;
    if (!len) return true;
    size_t bytes = 0;
    if (len > out->max_size() || !tt::checked_mul(len, sizeof(WCHAR), &bytes)) return false;
    if (len > out->capacity()) {
        std::u16string().swap(*out);
        size_t sso2 = out->capacity() * 2, cap = len < sso2 ? sso2 : len, ac = 0, ab = 0;
        if (!tt::checked_add(cap, (size_t)1, &ac) || !tt::checked_mul(ac, sizeof(WCHAR), &ab) ||
            !tt::try_alloc_probe(ab)) return false;
    }
    out->resize(len);
    if (!tt_probe_peek_copy(&(*out)[0], p, bytes)) { out->clear(); return false; }
    return true;
}

static bool safe_read_bstr_utf8(BSTR b, std::string *out)
{
    if (!b) { out->clear(); return true; }
    std::u16string u16;
    if (!safe_read_wstr(b, &u16)) return false;
    *out = tt_u16_to_utf8(u16);
    return true;
}

static BSTR alloc_bstr_u16(const std::u16string &s)
{
    return tt_alloc_bstr(s);
}

static BSTR alloc_bstr_utf8(const std::string &s)
{
    return tt_alloc_bstr_utf8_len(s.data(), s.size());
}

static inline HRESULT p123_poke_bstr(BSTR *out, BSTR b)
{
    if (!b) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(out, &b, sizeof(b))) { tt_SysFreeString(b); return E_POINTER; }
    return S_OK;
}
template <class OutT, class ObjT>
static inline HRESULT p123_poke_com(OutT **out, ObjT *obj)
{
    if (!obj) return E_OUTOFMEMORY;
    OutT *p = static_cast<OutT *>(obj);
    if (!tt_probe_poke_copy(out, &p, sizeof(p))) { obj->Release(); return E_POINTER; }
    return S_OK;
}
static inline HRESULT p123_poke_comem(WCHAR **out, WCHAR *p)
{
    if (!p) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(out, &p, sizeof(p))) { tt_CoTaskMemFree(p); return E_POINTER; }
    return S_OK;
}

static WCHAR *alloc_co_wstr(const std::u16string &s)
{
    size_t bytes = 0;
    if (!tt::checked_add(s.size(), (size_t)1, &bytes) || !tt::checked_mul(bytes, sizeof(WCHAR), &bytes))
        return nullptr;
    WCHAR *p = (WCHAR *)tt_CoTaskMemAlloc(bytes);
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
    p[s.size()] = 0;
    return p;
}

static std::string ascii_lower(const std::string &s) { return tt_ascii_lower_str(s); }

/* Iteratively unwrap VT_BYREF|VT_VARIANT with cycle detection and validate any remaining VT_BYREF pointee */
static HRESULT unwrap_variant_value(const VARIANT &in, VARIANT *out_val)
{
    tt_VariantInit(out_val);
    VARIANT cur = in;
    const void *first = nullptr;
    std::unordered_set<const void *> seen;
    while (cur.vt == (VT_BYREF | VT_VARIANT)) {
        const VARIANT *next = cur.pvarVal;
        if (!next) return E_INVALIDARG;
        if (!first) {
            first = next;
        } else if (next == first || seen.find(next) != seen.end()) {
            return E_INVALIDARG;
        } else {
            if (!tt::try_hash_insert_probe(seen)) return E_OUTOFMEMORY;
            seen.insert(next);
        }
        if (!tt_probe_peek_copy(&cur, next, sizeof(VARIANT))) return E_INVALIDARG;
    }
    if (cur.vt & VT_BYREF) {
        VARTYPE base = (VARTYPE)(cur.vt & (VT_TYPEMASK | VT_ARRAY));
        if (!cur.byref) return E_INVALIDARG;
        if (base & VT_ARRAY) {
            if (!tt_mem_readable(cur.byref, sizeof(SAFEARRAY *))) return E_INVALIDARG;
            SAFEARRAY *psa = nullptr;
            memcpy(&psa, cur.byref, sizeof(SAFEARRAY *));
            if (psa && !probe_safearray(psa, false)) return E_INVALIDARG;
            out_val->vt = base;
            out_val->parray = psa;
            return S_OK;
        }
        size_t sz = 0;
        switch (base) {
        case VT_I1: case VT_UI1: sz = 1; break;
        case VT_I2: case VT_UI2: case VT_BOOL: sz = 2; break;
        case VT_I4: case VT_UI4: case VT_R4: case VT_ERROR: case VT_INT: case VT_UINT: sz = 4; break;
        case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: sz = 8; break;
        case VT_BSTR: case VT_UNKNOWN: case VT_DISPATCH: sz = sizeof(void *); break;
        case VT_DECIMAL: sz = sizeof(DECIMAL_); break;
        default: return DISP_E_BADVARTYPE;
        }
        if (!tt_mem_readable(cur.byref, sz)) return E_INVALIDARG;
        out_val->vt = base;
        switch (base) {
        case VT_I1: out_val->cVal = *(const char *)cur.byref; break;
        case VT_UI1: out_val->bVal = *(const BYTE *)cur.byref; break;
        case VT_I2: out_val->iVal = *(const SHORT *)cur.byref; break;
        case VT_UI2: out_val->uiVal = *(const USHORT *)cur.byref; break;
        case VT_BOOL: out_val->boolVal = *(const VARIANT_BOOL *)cur.byref; break;
        case VT_I4: out_val->lVal = *(const LONG *)cur.byref; break;
        case VT_UI4: out_val->ulVal = *(const ULONG *)cur.byref; break;
        case VT_R4: out_val->fltVal = *(const float *)cur.byref; break;
        case VT_ERROR: out_val->scode = *(const SCODE *)cur.byref; break;
        case VT_INT: out_val->intVal = *(const INT *)cur.byref; break;
        case VT_UINT: out_val->uintVal = *(const UINT *)cur.byref; break;
        case VT_I8: out_val->llVal = *(const LONGLONG *)cur.byref; break;
        case VT_UI8: out_val->ullVal = *(const ULONGLONG *)cur.byref; break;
        case VT_R8: out_val->dblVal = *(const DOUBLE *)cur.byref; break;
        case VT_CY: memcpy(&out_val->cyVal, cur.byref, sizeof(CY_)); break;
        case VT_DATE: out_val->date = *(const DATE *)cur.byref; break;
        case VT_BSTR: memcpy(&out_val->bstrVal, cur.byref, sizeof(BSTR)); break;
        case VT_UNKNOWN: memcpy(&out_val->punkVal, cur.byref, sizeof(IUnknown *)); break;
        case VT_DISPATCH: memcpy(&out_val->pdispVal, cur.byref, sizeof(IDispatch *)); break;
        case VT_DECIMAL: memcpy(&out_val->decVal, cur.byref, sizeof(DECIMAL_)); out_val->vt = VT_DECIMAL; break;
        default: break;
        }
        return S_OK;
    }
    *out_val = cur;
    return S_OK;
}

static bool is_optional_missing(const VARIANT &v)
{
    VARIANT u;
    if (unwrap_variant_value(v, &u) < 0) return false;
    return u.vt == VT_EMPTY || (u.vt == VT_ERROR && (uint32_t)u.scode == 0x80020004u /* DISP_E_PARAMNOTFOUND */);
}

static void write_out_bool(const VARIANT &arg, VARIANT_BOOL val)
{
    if (arg.vt == (VT_BYREF | VT_BOOL)) {
        if (arg.pboolVal) tt_probe_poke_copy(arg.pboolVal, &val, sizeof(val));
        return;
    }
    if (arg.vt == (VT_BYREF | VT_VARIANT)) {
        if (!arg.pvarVal || !tt_mem_writable(arg.pvarVal, sizeof(VARIANT))) return;
        VARIANT old{};
        if (!tt_probe_peek_copy(&old, arg.pvarVal, sizeof(old))) return;
        VARIANT nv;
        tt_VariantInit(&nv);
        nv.vt = VT_BOOL;
        nv.boolVal = val;
        if (tt_probe_poke_copy(arg.pvarVal, &nv, sizeof(nv)))
            tt_VariantClear(&old);
    }
}

/* Validated deep-copy of a guest VARIANT producing an owned non-VT_BYREF VARIANT */
static HRESULT safe_variant_copy_ind(VARIANT *dst, const VARIANT &src)
{
    tt_VariantInit(dst);
    VARIANT val;
    HRESULT hr = unwrap_variant_value(src, &val);
    if (hr < 0) return hr;

    if (val.vt == VT_BSTR) {
        if (val.bstrVal) {
            std::u16string s;
            if (!safe_read_wstr(val.bstrVal, &s)) return E_INVALIDARG;
            BSTR b = alloc_bstr_u16(s);
            if (!b) return E_OUTOFMEMORY;
            dst->vt = VT_BSTR;
            dst->bstrVal = b;
        } else {
            dst->vt = VT_BSTR;
            dst->bstrVal = nullptr;
        }
        return S_OK;
    }
    if (val.vt == VT_UNKNOWN || val.vt == VT_DISPATCH) {
        if (val.punkVal && !tt_probe_com_iface(val.punkVal, 3, true)) return E_INVALIDARG;
        if (val.punkVal) { tt::AppCall app; val.punkVal->AddRef(); }
        dst->vt = val.vt;
        dst->punkVal = val.punkVal;
        return S_OK;
    }
    if (val.vt & VT_ARRAY) {
        if (val.parray && !probe_safearray(val.parray, false)) return E_INVALIDARG;
        return tt_VariantCopy(dst, &val);
    }
    if (val.vt == VT_RECORD) {
        if (val.rec.pRecInfo && !tt_probe_com_iface(val.rec.pRecInfo, 3, true)) return E_INVALIDARG;
        return tt_VariantCopy(dst, &val);
    }
    return tt_VariantCopy(dst, &val);
}

static HRESULT variant_to_bstr(const VARIANT &v, std::u16string *out)
{
    VARIANT val;
    HRESULT hr = unwrap_variant_value(v, &val);
    if (hr < 0) return hr;
    if (val.vt == VT_BSTR) {
        if (!safe_read_wstr(val.bstrVal, out)) return E_INVALIDARG;
        return S_OK;
    }
    if ((val.vt == VT_UNKNOWN || val.vt == VT_DISPATCH) && val.punkVal && !tt_probe_com_iface(val.punkVal, 3, true))
        return E_INVALIDARG;
    if ((val.vt & VT_ARRAY) && val.parray && !probe_safearray(val.parray, false))
        return E_INVALIDARG;
    VARIANT tmp;
    tt_VariantInit(&tmp);
    hr = tt_VariantChangeType(&tmp, &val, 0, VT_BSTR);
    if (hr < 0) return hr;
    bool ok = safe_read_wstr(tmp.bstrVal, out);
    tt_VariantClear(&tmp);
    return ok ? S_OK : E_INVALIDARG;
}

static HRESULT variant_to_long(const VARIANT &v, LONG *out)
{
    VARIANT val;
    HRESULT hr = unwrap_variant_value(v, &val);
    if (hr < 0) return hr;
    if (val.vt == VT_I4) { *out = val.lVal; return S_OK; }
    if (val.vt == VT_I2) { *out = val.iVal; return S_OK; }
    if (val.vt == VT_INT) { *out = val.intVal; return S_OK; }
    if (val.vt == VT_UI4) { *out = (LONG)val.ulVal; return S_OK; }
    if (val.vt == VT_BOOL) { *out = val.boolVal ? -1 : 0; return S_OK; }
    if ((val.vt == VT_UNKNOWN || val.vt == VT_DISPATCH) && val.punkVal && !tt_probe_com_iface(val.punkVal, 3, true))
        return E_INVALIDARG;
    VARIANT tmp;
    tt_VariantInit(&tmp);
    hr = tt_VariantChangeType(&tmp, &val, 0, VT_I4);
    if (hr < 0) return hr;
    *out = tmp.lVal;
    return S_OK;
}

static HRESULT variant_to_bool(const VARIANT &v, bool *out)
{
    VARIANT val;
    HRESULT hr = unwrap_variant_value(v, &val);
    if (hr < 0) return hr;
    if (val.vt == VT_BOOL) { *out = val.boolVal != 0; return S_OK; }
    if ((val.vt == VT_UNKNOWN || val.vt == VT_DISPATCH) && val.punkVal && !tt_probe_com_iface(val.punkVal, 3, true))
        return E_INVALIDARG;
    VARIANT tmp;
    tt_VariantInit(&tmp);
    hr = tt_VariantChangeType(&tmp, &val, 0, VT_BOOL);
    if (hr < 0) return hr;
    *out = tmp.boolVal != 0;
    return S_OK;
}

struct DispNameEntry {
    const char *name;
    DISPID dispid;
};

static bool ascii_ieq_u16(const std::u16string &a, const char *b)
{
    size_t n = strlen(b);
    if (a.size() != n) return false;
    for (size_t i = 0; i < n; i++) {
        char16_t c1 = a[i];
        unsigned char c2 = (unsigned char)b[i];
        if (c1 >= 'A' && c1 <= 'Z') c1 = (char16_t)(c1 + 32);
        if (c2 >= 'A' && c2 <= 'Z') c2 = (unsigned char)(c2 + 32);
        if (c1 != (char16_t)c2) return false;
    }
    return true;
}

static HRESULT dispatch_get_ids(const DispNameEntry *table, size_t count, WCHAR **names, UINT n, DISPID *ids)
{
    if (!ids || !names) return E_POINTER;
    if (n == 0) return S_OK;
    size_t ptr_bytes = 0, id_bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(WCHAR *), &ptr_bytes) ||
        !tt::checked_mul((size_t)n, sizeof(DISPID), &id_bytes)) return E_INVALIDARG;
    if (!tt_mem_readable(names, ptr_bytes) || !tt_mem_writable(ids, id_bytes)) return E_POINTER;
    HRESULT hr = S_OK;
    for (UINT i = 0; i < n; i++) {
        ids[i] = -1; /* DISPID_UNKNOWN */
        std::u16string u16;
        if (!names[i] || !safe_read_wstr(names[i], &u16)) { hr = DISP_E_UNKNOWNNAME; continue; }
        bool found = false;
        for (size_t j = 0; j < count; j++) {
            if (ascii_ieq_u16(u16, table[j].name)) { ids[i] = table[j].dispid; found = true; break; }
        }
        if (!found) hr = DISP_E_UNKNOWNNAME;
    }
    return hr;
}

struct SIZEL_p123_ {
    LONG cx;
    LONG cy;
};

struct IOleClientSite_p123_ : IUnknown {
    virtual HRESULT WINAPI SaveObject() = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD dwAssign, DWORD dwWhichMoniker, IUnknown **ppmk) = 0;
    virtual HRESULT WINAPI GetContainer(IUnknown **ppContainer) = 0;
    virtual HRESULT WINAPI ShowObject() = 0;
    virtual HRESULT WINAPI OnShowWindow(BOOL fShow) = 0;
    virtual HRESULT WINAPI RequestNewObjectLayout() = 0;
};

struct IOleAdviseHolder_p123_ : IUnknown {
    virtual HRESULT WINAPI Advise(IUnknown *pAdvise, DWORD *pdwConnection) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD dwConnection) = 0;
    virtual HRESULT WINAPI EnumAdvise(void **ppenumAdvise) = 0;
    virtual HRESULT WINAPI SendOnRename(IUnknown *pmk) = 0;
    virtual HRESULT WINAPI SendOnSave() = 0;
    virtual HRESULT WINAPI SendOnClose() = 0;
};

struct IMonikerBind_p123_ : IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(IUnknown *pStm) = 0;
    virtual HRESULT WINAPI Save(IUnknown *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) = 0;
    virtual HRESULT WINAPI BindToObject(IUnknown *pbc, IUnknown *pmkToLeft, const GUID &riidResult, void **ppvResult) = 0;
    virtual HRESULT WINAPI BindToStorage(IUnknown *pbc, IUnknown *pmkToLeft, const GUID &riid, void **ppvObj) = 0;
};

class SimpleDispTypeInfoObj;
static HRESULT safe_qi_single(IUnknown *self, const GUID *piid, void **out, std::initializer_list<const GUID *> iids);

class SimpleTypeCompObj final : public ITypeComp {
    LONG refs_ = 1;
    SimpleDispTypeInfoObj *ti_;
public:
    explicit SimpleTypeCompObj(SimpleDispTypeInfoObj *ti);
    ~SimpleTypeCompObj();
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_ITypeComp_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) tt_com_delete_ms(this); return (ULONG)r; }
    HRESULT WINAPI Bind(WCHAR *szName, ULONG lHashVal, WORD wFlags, ITypeInfo **ppTInfo, int *pDescKind, BINDPTR *pBindPtr) override;
    HRESULT WINAPI BindType(WCHAR *szName, ULONG lHashVal, ITypeInfo **ppTInfo, ITypeComp **ppTComp) override
    {
        (void)lHashVal;
        if (!ppTInfo || !tt_mem_writable(ppTInfo, sizeof(void *))) return E_POINTER;
        if (!ppTComp || !tt_mem_writable(ppTComp, sizeof(void *))) return E_POINTER;
        *ppTInfo = nullptr;
        *ppTComp = nullptr;
        if (!szName) return E_INVALIDARG;
        std::u16string s;
        if (!safe_read_wstr(szName, &s)) return E_INVALIDARG;
        return S_OK;
    }
};

class SimpleDispTypeInfoObj final : public ITypeInfo {
    LONG refs_ = 1;
    GUID iid_;
    const DispNameEntry *members_;
    size_t count_;
    const char *type_name_;
public:
    SimpleDispTypeInfoObj(const GUID &iid, const DispNameEntry *m, size_t c, const char *type_name = nullptr)
        : iid_(iid), members_(m), count_(c), type_name_(type_name) {}
    const DispNameEntry *members() const { return members_; }
    size_t count() const { return count_; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_ITypeInfo_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) tt_com_delete_ms(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeAttr(TYPEATTR **ppTypeAttr) override
    {
        if (!ppTypeAttr || !tt_mem_writable(ppTypeAttr, sizeof(void *))) return E_POINTER;
        auto *ta = (TYPEATTR *)tt_heap_alloc(sizeof(TYPEATTR), true);
        if (!ta) { *ppTypeAttr = nullptr; return E_OUTOFMEMORY; }
        ta->guid = iid_;
        ta->typekind = 4; /* TKIND_DISPATCH */
        ta->cFuncs = (WORD)count_;
        ta->cbAlignment = (WORD)sizeof(void *);
        *ppTypeAttr = ta;
        return S_OK;
    }
    HRESULT WINAPI GetTypeComp(ITypeComp **ppTComp) override
    {
        if (!ppTComp || !tt_mem_writable(ppTComp, sizeof(void *))) return E_POINTER;
        auto *tc = new (std::nothrow) SimpleTypeCompObj(this);
        *ppTComp = tc;
        return tc ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetFuncDesc(UINT index, FUNCDESC **ppFuncDesc) override
    {
        if (!ppFuncDesc || !tt_mem_writable(ppFuncDesc, sizeof(void *))) return E_POINTER;
        *ppFuncDesc = nullptr;
        if (index >= count_) return TYPE_E_ELEMENTNOTFOUND_;
        auto *fd = (FUNCDESC *)tt_heap_alloc(sizeof(FUNCDESC), true);
        if (!fd) return E_OUTOFMEMORY;
        fd->memid = members_[index].dispid;
        fd->funckind = 4; /* FUNC_DISPATCH */
        fd->invkind = 1;  /* INVOKE_FUNC */
        fd->callconv = 4; /* CC_STDCALL */
        fd->elemdescFunc.tdesc.vt = VT_VARIANT;
        *ppFuncDesc = fd;
        return S_OK;
    }
    HRESULT WINAPI GetVarDesc(UINT, VARDESC **ppVarDesc) override
    {
        if (!ppVarDesc || !tt_mem_writable(ppVarDesc, sizeof(void *))) return E_POINTER;
        *ppVarDesc = nullptr;
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetNames(MEMBERID memid, BSTR *rgBstrNames, UINT cMaxNames, UINT *pcNames) override
    {
        if (!pcNames || !tt_mem_writable(pcNames, sizeof(UINT))) return E_POINTER;
        *pcNames = 0;
        if (cMaxNames > 0) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)cMaxNames, sizeof(BSTR), &bytes) || !rgBstrNames || !tt_mem_writable(rgBstrNames, bytes))
                return E_POINTER;
        }
        for (size_t i = 0; i < count_; i++) {
            if (members_[i].dispid == memid) {
                if (cMaxNames >= 1) {
                    BSTR b = alloc_bstr_utf8(members_[i].name);
                    if (!b) return E_OUTOFMEMORY;
                    rgBstrNames[0] = b;
                    *pcNames = 1;
                }
                return S_OK;
            }
        }
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetRefTypeOfImplType(UINT, HREFTYPE *pRefType) override
    {
        if (!pRefType || !tt_mem_writable(pRefType, sizeof(HREFTYPE))) return E_POINTER;
        *pRefType = 0;
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetImplTypeFlags(UINT, INT *pImplTypeFlags) override
    {
        if (!pImplTypeFlags || !tt_mem_writable(pImplTypeFlags, sizeof(INT))) return E_POINTER;
        *pImplTypeFlags = 0;
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetIDsOfNames(WCHAR **rgszNames, UINT cNames, MEMBERID *pMemId) override
    {
        return dispatch_get_ids(members_, count_, rgszNames, cNames, pMemId);
    }
    HRESULT WINAPI Invoke(void *pvInstance, MEMBERID memid, WORD wFlags, DISPPARAMS *pDispParams,
                          VARIANT *pVarResult, EXCEPINFO *pExcepInfo, UINT *puArgErr) override
    {
        if (!pvInstance) return E_INVALIDARG;
        if (!tt_probe_com_iface(static_cast<IUnknown *>(pvInstance), 7, true)) return E_INVALIDARG;
        auto *disp = static_cast<IDispatch *>(pvInstance);
        auto *giid = (GUID *)tt_heap_alloc(sizeof(GUID), true);
        if (!giid) return E_OUTOFMEMORY;
        *giid = CLSID_NULL_;
        HRESULT hr = E_FAIL;
        {
            tt::UnwindUndo giid_undo(giid, tt_heap_free);
            tt::AppCall app;
            hr = disp->Invoke(memid, *giid, 0, wFlags, pDispParams, pVarResult, pExcepInfo, puArgErr);
        }
        tt_heap_free(giid);
        return hr;
    }
    HRESULT WINAPI GetDocumentation(MEMBERID memid, BSTR *pName, BSTR *pDoc, DWORD *pHelpCtx, BSTR *pHelpFile) override
    {
        if (pName && !tt_mem_writable(pName, sizeof(BSTR))) return E_POINTER;
        if (pDoc && !tt_mem_writable(pDoc, sizeof(BSTR))) return E_POINTER;
        if (pHelpCtx && !tt_mem_writable(pHelpCtx, sizeof(DWORD))) return E_POINTER;
        if (pHelpFile && !tt_mem_writable(pHelpFile, sizeof(BSTR))) return E_POINTER;
        if (pName) *pName = nullptr;
        if (pDoc) *pDoc = nullptr;
        if (pHelpCtx) *pHelpCtx = 0;
        if (pHelpFile) *pHelpFile = nullptr;
        if (memid == -1 /* MEMBERID_NIL */) {
            if (pName) {
                BSTR b = alloc_bstr_utf8(type_name_ ? type_name_ : "");
                if (!b) return E_OUTOFMEMORY;
                *pName = b;
            }
            return S_OK;
        }
        for (size_t i = 0; i < count_; i++) {
            if (members_[i].dispid == memid) {
                if (pName) {
                    BSTR b = alloc_bstr_utf8(members_[i].name);
                    if (!b) return E_OUTOFMEMORY;
                    *pName = b;
                }
                return S_OK;
            }
        }
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetDllEntry(MEMBERID, int, BSTR *pDllName, BSTR *pName, WORD *pwOrd) override
    {
        if (pDllName && !tt_mem_writable(pDllName, sizeof(BSTR))) return E_POINTER;
        if (pName && !tt_mem_writable(pName, sizeof(BSTR))) return E_POINTER;
        if (pwOrd && !tt_mem_writable(pwOrd, sizeof(WORD))) return E_POINTER;
        if (pDllName) *pDllName = nullptr;
        if (pName) *pName = nullptr;
        if (pwOrd) *pwOrd = 0;
        return TYPE_E_BADMODULEKIND_;
    }
    HRESULT WINAPI GetRefTypeInfo(HREFTYPE, ITypeInfo **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI AddressOfMember(MEMBERID, int, void **ppv) override
    {
        if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        return TYPE_E_BADMODULEKIND_;
    }
    HRESULT WINAPI CreateInstance(IUnknown *, const GUID &, void **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        return TYPE_E_BADMODULEKIND_;
    }
    HRESULT WINAPI GetMops(MEMBERID memid, BSTR *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        *p = nullptr;
        if (memid == -1) return S_OK;
        for (size_t i = 0; i < count_; i++) {
            if (members_[i].dispid == memid) return S_OK;
        }
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetContainingTypeLib(ITypeLib **p, UINT *pIdx) override
    {
        if (p && !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        if (pIdx && !tt_mem_writable(pIdx, sizeof(UINT))) return E_POINTER;
        if (p) *p = nullptr;
        if (pIdx) *pIdx = 0;
        return TYPE_E_CANTLOADLIBRARY_;
    }
    void WINAPI ReleaseTypeAttr(TYPEATTR *p) override { if (p) tt_heap_free(p); }
    void WINAPI ReleaseFuncDesc(FUNCDESC *p) override { if (p) tt_heap_free(p); }
    void WINAPI ReleaseVarDesc(VARDESC *p) override { if (p) tt_heap_free(p); }
};

SimpleTypeCompObj::SimpleTypeCompObj(SimpleDispTypeInfoObj *ti) : ti_(ti) { if (ti_) ti_->AddRef(); }
SimpleTypeCompObj::~SimpleTypeCompObj() { if (ti_) ti_->Release(); }

HRESULT WINAPI SimpleTypeCompObj::Bind(WCHAR *szName, ULONG lHashVal, WORD wFlags, ITypeInfo **ppTInfo,
                                       int *pDescKind, BINDPTR *pBindPtr)
{
    (void)lHashVal; (void)wFlags;
    if (!ppTInfo || !tt_mem_writable(ppTInfo, sizeof(void *))) return E_POINTER;
    if (!pDescKind || !tt_mem_writable(pDescKind, sizeof(int))) return E_POINTER;
    if (!pBindPtr || !tt_mem_writable(pBindPtr, sizeof(BINDPTR))) return E_POINTER;
    *ppTInfo = nullptr;
    *pDescKind = 0; /* DESCKIND_NONE */
    pBindPtr->lpfuncdesc = nullptr;
    if (!szName) return E_INVALIDARG;
    std::u16string u16;
    if (!safe_read_wstr(szName, &u16)) return E_INVALIDARG;
    for (size_t i = 0; i < ti_->count(); i++) {
        if (ascii_ieq_u16(u16, ti_->members()[i].name)) {
            FUNCDESC *fd = nullptr;
            HRESULT hr = ti_->GetFuncDesc((UINT)i, &fd);
            if (hr < 0) return hr;
            ti_->AddRef();
            *ppTInfo = ti_;
            *pDescKind = 1; /* DESCKIND_FUNCDESC */
            pBindPtr->lpfuncdesc = fd;
            return S_OK;
        }
    }
    return S_OK;
}

static HRESULT make_p123_typeinfo(UINT iTInfo, ITypeInfo **ppTInfo, const GUID &iid,
                                  const DispNameEntry *members, size_t count, const char *type_name = nullptr)
{
    if (!ppTInfo || !tt_mem_writable(ppTInfo, sizeof(void *))) return E_POINTER;
    *ppTInfo = nullptr;
    if (iTInfo != 0) return DISP_E_BADINDEX;
    return p123_poke_com(ppTInfo, new (std::nothrow) SimpleDispTypeInfoObj(iid, members, count, type_name));
}

static bool probe_dispparams(const DISPPARAMS *dp)
{
    if (!dp) return false;
    if (!tt_mem_readable(dp, sizeof(DISPPARAMS))) return false;
    if (dp->cNamedArgs > dp->cArgs) return false;
    if (dp->cArgs > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)dp->cArgs, sizeof(VARIANT), &bytes) ||
            !dp->rgvarg || !tt_mem_readable(dp->rgvarg, bytes)) return false;
    }
    if (dp->cNamedArgs > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)dp->cNamedArgs, sizeof(DISPID), &bytes) ||
            !dp->rgdispidNamedArgs || !tt_mem_readable(dp->rgdispidNamedArgs, bytes)) return false;
    }
    return true;
}

static bool snapshot_dispparams(const DISPPARAMS *p, DISPPARAMS *dp_out, VARIANT *args_out, UINT max_args)
{
    if (!p || !tt_probe_peek_copy(dp_out, p, sizeof(DISPPARAMS))) return false;
    if (dp_out->cNamedArgs > dp_out->cArgs) return false;
    if (dp_out->cArgs > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)dp_out->cArgs, sizeof(VARIANT), &bytes) ||
            !dp_out->rgvarg || !tt_mem_readable(dp_out->rgvarg, bytes))
            return false;
        if (dp_out->cArgs <= max_args && !tt_probe_peek_copy(args_out, dp_out->rgvarg, bytes))
            return false;
    }
    if (dp_out->cNamedArgs > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)dp_out->cNamedArgs, sizeof(DISPID), &bytes) ||
            !dp_out->rgdispidNamedArgs || !tt_mem_readable(dp_out->rgdispidNamedArgs, bytes))
            return false;
    }
    return true;
}

static bool peek_dp_arg(const DISPPARAMS &dp, const VARIANT *args, UINT max_args, UINT rev_idx, VARIANT *out)
{
    if (rev_idx >= dp.cArgs) { tt_VariantInit(out); return true; }
    if (dp.cArgs <= max_args) { *out = args[rev_idx]; return true; }
    return tt_probe_peek_copy(out, &dp.rgvarg[rev_idx], sizeof(VARIANT));
}

static HRESULT p123_publish_var(VARIANT *res, VARIANT *v)
{
    if (!res) { tt_VariantClear(v); return S_OK; }
    if (!tt_probe_poke_copy(res, v, sizeof(VARIANT))) { tt_VariantClear(v); return E_POINTER; }
    tt_VariantInit(v);
    return S_OK;
}

static HRESULT p123_publish_bstr(VARIANT *res, BSTR b)
{
    if (!res) { tt_SysFreeString(b); return S_OK; }
    VARIANT v; tt_VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = b;
    if (!tt_probe_poke_copy(res, &v, sizeof(v))) { tt_SysFreeString(b); return E_POINTER; }
    return S_OK;
}

static HRESULT p123_publish_disp(VARIANT *res, IDispatch *d)
{
    if (!res) { if (d) d->Release(); return S_OK; }
    VARIANT v; tt_VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = d;
    if (!tt_probe_poke_copy(res, &v, sizeof(v))) { if (d) d->Release(); return E_POINTER; }
    return S_OK;
}

static HRESULT p123_publish_unk(VARIANT *res, IUnknown *u)
{
    if (!res) { if (u) u->Release(); return S_OK; }
    VARIANT v; tt_VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = u;
    if (!tt_probe_poke_copy(res, &v, sizeof(v))) { if (u) u->Release(); return E_POINTER; }
    return S_OK;
}

static HRESULT p123_publish_i4(VARIANT *res, LONG val)
{
    if (!res) return S_OK;
    VARIANT v; tt_VariantInit(&v); v.vt = VT_I4; v.lVal = val;
    return tt_probe_poke_copy(res, &v, sizeof(v)) ? S_OK : E_POINTER;
}

static HRESULT p123_publish_bool(VARIANT *res, VARIANT_BOOL val)
{
    if (!res) return S_OK;
    VARIANT v; tt_VariantInit(&v); v.vt = VT_BOOL; v.boolVal = val;
    return tt_probe_poke_copy(res, &v, sizeof(v)) ? S_OK : E_POINTER;
}

/* Helper to build a 1-D SAFEARRAY of bytes (VT_UI1) */
static HRESULT bytes_to_safearray_variant(const std::vector<uint8_t> &data, VARIANT *out)
{
    auto sa_create = reinterpret_cast<SAFEARRAY *(WINAPI *)(VARTYPE, UINT, SAFEARRAYBOUND *)>(P123_API("oleaut32", "SafeArrayCreate"));
    auto sa_access = reinterpret_cast<HRESULT (WINAPI *)(SAFEARRAY *, void **)>(P123_API("oleaut32", "SafeArrayAccessData"));
    auto sa_unaccess = reinterpret_cast<HRESULT (WINAPI *)(SAFEARRAY *)>(P123_API("oleaut32", "SafeArrayUnaccessData"));
    auto sa_destroy = reinterpret_cast<HRESULT (WINAPI *)(SAFEARRAY *)>(P123_API("oleaut32", "SafeArrayDestroy"));
    if (!sa_create || !sa_access || !sa_unaccess || !sa_destroy) return E_UNEXPECTED_;
    if (data.size() > (size_t)UINT32_MAX) return E_OUTOFMEMORY;
    SAFEARRAYBOUND b = { (ULONG)data.size(), 0 };
    SAFEARRAY *sa = sa_create(VT_UI1, 1, &b);
    if (!sa) return E_OUTOFMEMORY;
    if (!data.empty()) {
        void *pv = nullptr;
        HRESULT hr = sa_access(sa, &pv);
        if (hr < 0) { sa_destroy(sa); return hr; }
        memcpy(pv, data.data(), data.size());
        sa_unaccess(sa);
    }
    VARIANT v; tt_VariantInit(&v);
    v.vt = VT_ARRAY | VT_UI1;
    v.parray = sa;
    if (!tt_probe_poke_copy(out, &v, sizeof(v))) { sa_destroy(sa); return E_POINTER; }
    return S_OK;
}

/* Safe QueryInterface helper checking writability of out */
static HRESULT safe_qi_single(IUnknown *self, const GUID *piid, void **out, std::initializer_list<const GUID *> iids)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    bool match = (*piid == IID_IUnknown);
    for (const GUID *g : iids) {
        if (*piid == *g) { match = true; break; }
    }
    if (!match) return E_NOINTERFACE;
    self->AddRef();
    *out = self;
    return S_OK;
}

template <class T>
static HRESULT create_simple(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    T *obj = new (std::nothrow) T();
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

/* ================================================================== Generic IEnumVARIANT */

struct IEnumVARIANT_ : IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumVARIANT_ **ppEnum) = 0;
};

class VariantEnumObj final : public IEnumVARIANT_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<VARIANT> items_;
    size_t pos_ = 0;
public:
    VariantEnumObj() = default;
    ~VariantEnumObj()
    {
        if (!tt_unwind_ending) drain_var_vec_elems(items_);
        pthread_mutex_destroy(&mu_);
    }
    static void destroy(void *p)
    {
        auto *self = static_cast<VariantEnumObj *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy, false, true);
            drain_var_vec_elems(self->items_);
            retry.end();
        }
        delete self;
    }
    static WINAPI __attribute__((noinline, cold)) void release_destroy_ms(VariantEnumObj *self)
    {
        destroy(self);
    }
    void push_bstr(const std::u16string &s)
    {
        VARIANT v;
        tt_VariantInit(&v);
        BSTR b = alloc_bstr_u16(s);
        if (b) { v.vt = VT_BSTR; v.bstrVal = b; items_.push_back(v); }
    }
    void push_dispatch(IDispatch *d)
    {
        if (!d) return;
        VARIANT v;
        tt_VariantInit(&v);
        v.vt = VT_DISPATCH;
        v.pdispVal = d;
        d->AddRef();
        items_.push_back(v);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IEnumVARIANT_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) release_destroy_ms(this);
        return (ULONG)r;
    }
    static void drain_var_vec_elems(std::vector<VARIANT> &v)
    {
        while (!v.empty()) {
            VARIANT tv = v.back();
            v.pop_back();
            tt_VariantClear(&tv);
        }
    }
    static void drain_var_vec(void *p)
    {
        auto *v = static_cast<std::vector<VARIANT> *>(p);
        if (!v) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo rearm(v, drain_var_vec);
            drain_var_vec_elems(*v);
            rearm.end();
        }
        delete v;
    }
    HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched) override
    {
        if (celt > 1 && !pCeltFetched) return E_INVALIDARG;
        if (pCeltFetched && !tt_mem_writable(pCeltFetched, sizeof(ULONG))) return E_POINTER;
        size_t bytes = 0;
        if (celt > 0 && (!tt::checked_mul((size_t)celt, sizeof(VARIANT), &bytes) || !rgVar || !tt_mem_writable(rgVar, bytes)))
            return E_POINTER;
        if (pCeltFetched && !p123_poke(pCeltFetched, (ULONG)0)) return E_POINTER;
        tt::SelfPin pin(this);
        size_t start = 0, take = 0;
        {
            tt::SysvScopedLock lk(mu_);
            start = pos_;
            size_t avail = pos_ < items_.size() ? items_.size() - pos_ : 0;
            take = (size_t)celt < avail ? (size_t)celt : avail;
            pos_ += take;
        }
        auto rollback_pos = [&]() {
            tt::SysvScopedLock lk(mu_);
            if (pos_ == start + take) pos_ = start;
        };
        auto *tmp = new (std::nothrow) std::vector<VARIANT>();
        if (!tmp) {
            rollback_pos();
            return E_OUTOFMEMORY;
        }
        /* Pop each element BEFORE tt_VariantClear and re-arm so chained SEH never leaks or double-clears. */
        tt::UnwindUndo tmp_undo(tmp, drain_var_vec);
        if (take > 0 && !tt::try_vec_grow(*tmp, take)) {
            tmp_undo.end();
            delete tmp;
            rollback_pos();
            return E_OUTOFMEMORY;
        }
        for (size_t i = 0; i < take; i++) {
            VARIANT v;
            tt_VariantInit(&v);
            HRESULT hr = tt_VariantCopy(&v, &items_[start + i]);
            if (hr < 0) {
                rollback_pos();
                drain_var_vec_elems(*tmp);
                tmp_undo.end();
                delete tmp;
                return hr;
            }
            tmp->push_back(v);
        }
        ULONG fetched = (ULONG)take;
        size_t done = 0;
        bool ok = true;
        if (take > 0 && !tt_mem_writable(rgVar, take * sizeof(VARIANT))) ok = false;
        if (ok && pCeltFetched && !p123_poke(pCeltFetched, fetched)) ok = false;
        if (ok && take > 0 && !p123_poke_copy_done(rgVar, tmp->data(), take * sizeof(VARIANT), &done)) {
            if (done) p123_poke_zero(rgVar, done);
            if (pCeltFetched) p123_poke(pCeltFetched, (ULONG)0);
            ok = false;
        }
        if (!ok) {
            rollback_pos();
            drain_var_vec_elems(*tmp);
            tmp_undo.end();
            delete tmp;
            return E_POINTER;
        }
        tmp_undo.end();
        delete tmp;
        return fetched == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        tt::ScopedLock lk(mu_);
        if (celt > items_.size() - pos_) { pos_ = items_.size(); return S_FALSE; }
        pos_ += celt;
        return S_OK;
    }
    HRESULT WINAPI Reset() override
    {
        tt::ScopedLock lk(mu_);
        pos_ = 0;
        return S_OK;
    }
    HRESULT WINAPI Clone(IEnumVARIANT_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
        *ppEnum = nullptr;
        tt::SelfPin pin(this);
        auto *c = new (std::nothrow) VariantEnumObj();
        if (!c) return E_OUTOFMEMORY;
        size_t pos_snap = 0;
        {
            tt::SysvScopedLock lk(mu_);
            pos_snap = pos_;
        }
        c->pos_ = pos_snap;
        tt::UnwindUndo c_undo(c, [](void *p) { if (p) static_cast<VariantEnumObj *>(p)->Release(); });
        bool ok = items_.empty() || tt::try_vec_grow(c->items_, items_.size());
        for (size_t i = 0; ok && i < items_.size(); i++) {
            VARIANT copy;
            tt_VariantInit(&copy);
            if (tt_VariantCopy(&copy, &items_[i]) < 0) { ok = false; break; }
            c->items_.push_back(copy);
        }
        c_undo.end();
        if (!ok) { c->Release(); return E_OUTOFMEMORY; }
        if (!p123_poke(ppEnum, static_cast<IEnumVARIANT_ *>(c))) { c->Release(); return E_POINTER; }
        return S_OK;
    }
};

/* ==================================================================
 * GROUP 1: ddrawex — DirectDrawFactory (1 class)
 * ================================================================== */

struct IDirectDrawStub_ : IUnknown {
    virtual HRESULT WINAPI Compact() = 0;
    virtual HRESULT WINAPI CreateClipper(DWORD, void **, void *) = 0;
    virtual HRESULT WINAPI CreatePalette(DWORD, void *, void **, void *) = 0;
    virtual HRESULT WINAPI CreateSurface(void *, void **, void *) = 0;
    virtual HRESULT WINAPI DuplicateSurface(void *, void **) = 0;
    virtual HRESULT WINAPI EnumDisplayModes(DWORD, void *, void *, void *) = 0;
    virtual HRESULT WINAPI EnumSurfaces(DWORD, void *, void *, void *) = 0;
    virtual HRESULT WINAPI FlipToGDISurface() = 0;
    virtual HRESULT WINAPI GetCaps(void *, void *) = 0;
    virtual HRESULT WINAPI GetDisplayMode(void *) = 0;
    virtual HRESULT WINAPI GetFourCCCodes(DWORD *, DWORD *) = 0;
    virtual HRESULT WINAPI GetGDISurface(void **) = 0;
    virtual HRESULT WINAPI GetMonitorFrequency(DWORD *) = 0;
    virtual HRESULT WINAPI GetScanLine(DWORD *) = 0;
    virtual HRESULT WINAPI GetVerticalBlankStatus(BOOL *) = 0;
    virtual HRESULT WINAPI Initialize(GUID *) = 0;
    virtual HRESULT WINAPI RestoreDisplayMode() = 0;
    virtual HRESULT WINAPI SetCooperativeLevel(HWND h, DWORD flags) = 0;
};

struct IDirectDrawFactory_ : IUnknown {
    virtual HRESULT WINAPI CreateDirectDraw(GUID *pGUID, HWND hWnd, DWORD dwCoopLevelFlags,
                                            DWORD dwReserved, IUnknown *pUnkOuter, void **ppDirectDraw) = 0;
    virtual HRESULT WINAPI DirectDrawEnumerate(void *lpCallback, void *lpContext) = 0;
};

class DirectDrawFactoryObj final : public IDirectDrawFactory_ {
    LONG refs_ = 1;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IDirectDrawFactory_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) tt_com_delete_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI CreateDirectDraw(GUID *pGUID, HWND hWnd, DWORD dwCoopLevelFlags,
                                    DWORD dwReserved, IUnknown *pUnkOuter, void **ppDirectDraw) override
    {
        if (!ppDirectDraw || !tt_mem_writable(ppDirectDraw, sizeof(void *))) return E_POINTER;
        *ppDirectDraw = nullptr;
        if (pUnkOuter) return CLASS_E_NOAGGREGATION;
        if (dwReserved != 0) return E_INVALIDARG;
        GUID local_guid = {};
        GUID *guid_arg = nullptr;
        if (pGUID) {
            if (!tt_mem_readable(pGUID, sizeof(GUID))) return E_INVALIDARG;
            memcpy(&local_guid, pGUID, sizeof(GUID));
            guid_arg = &local_guid;
        }
        auto ddc = reinterpret_cast<HRESULT (WINAPI *)(GUID *, void **, void *)>(P123_API("ddraw", "DirectDrawCreate"));
        if (!ddc) return E_FAIL;
        void *dd = nullptr;
        HRESULT hr = ddc(guid_arg, &dd, nullptr);
        if (hr < 0 || !dd) return hr < 0 ? hr : E_FAIL;
        tt_ddraw_enable_dd3(dd);
        if (dwCoopLevelFlags != 0) {
            auto *ddi = static_cast<IDirectDrawStub_ *>(dd);
            HRESULT hr2 = ddi->SetCooperativeLevel(hWnd, dwCoopLevelFlags);
            if (hr2 < 0) {
                ddi->Release();
                return hr2;
            }
        }
        *ppDirectDraw = dd;
        return S_OK;
    }
    HRESULT WINAPI DirectDrawEnumerate(void *lpCallback, void *lpContext) override
    {
        if (!lpCallback) return E_INVALIDARG;
        auto dde = reinterpret_cast<HRESULT (WINAPI *)(void *, void *)>(P123_API("ddraw", "DirectDrawEnumerateW"));
        if (!dde) return E_FAIL;
        return dde(lpCallback, lpContext);
    }
};

/* ==================================================================
 * GROUP 2: winhttp — WinHttpRequest (1 class)
 * ================================================================== */

/* Exact vtable order from Wine include/httprequest.idl */
struct IWinHttpRequest_ : IDispatch {
    virtual HRESULT WINAPI SetProxy(LONG proxy_setting, VARIANT proxy_server, VARIANT bypass_list) = 0;
    virtual HRESULT WINAPI SetCredentials(BSTR username, BSTR password, LONG flags) = 0;
    virtual HRESULT WINAPI Open(BSTR method, BSTR url, VARIANT async) = 0;
    virtual HRESULT WINAPI SetRequestHeader(BSTR header, BSTR value) = 0;
    virtual HRESULT WINAPI GetResponseHeader(BSTR header, BSTR *value) = 0;
    virtual HRESULT WINAPI GetAllResponseHeaders(BSTR *headers) = 0;
    virtual HRESULT WINAPI Send(VARIANT body) = 0;
    virtual HRESULT WINAPI get_Status(LONG *status) = 0;
    virtual HRESULT WINAPI get_StatusText(BSTR *status) = 0;
    virtual HRESULT WINAPI get_ResponseText(BSTR *body) = 0;
    virtual HRESULT WINAPI get_ResponseBody(VARIANT *body) = 0;
    virtual HRESULT WINAPI get_ResponseStream(VARIANT *body) = 0;
    virtual HRESULT WINAPI get_Option(LONG option, VARIANT *value) = 0;
    virtual HRESULT WINAPI put_Option(LONG option, VARIANT value) = 0;
    virtual HRESULT WINAPI WaitForResponse(VARIANT timeout, VARIANT_BOOL *succeeded) = 0;
    virtual HRESULT WINAPI Abort() = 0;
    virtual HRESULT WINAPI SetTimeouts(LONG resolve_timeout, LONG connect_timeout, LONG send_timeout, LONG receive_timeout) = 0;
    virtual HRESULT WINAPI SetClientCertificate(BSTR certificate) = 0;
    virtual HRESULT WINAPI SetAutoLogonPolicy(LONG policy) = 0;
};

static void WINAPI on_secure_failure(HANDLE, DWORD_PTR ctx, DWORD status, void *info, DWORD)
{
    if (status == 0x10000 /* WINHTTP_CALLBACK_STATUS_SECURE_FAILURE */ && ctx) *(DWORD *)ctx = *(const DWORD *)info;
}

struct WinHttpUrlComponentsW_ {
    DWORD dwStructSize;
    WCHAR *lpszScheme;
    DWORD dwSchemeLength;
    INT nScheme;
    WCHAR *lpszHostName;
    DWORD dwHostNameLength;
    WORD nPort;
    WCHAR *lpszUserName;
    DWORD dwUserNameLength;
    WCHAR *lpszPassword;
    DWORD dwPasswordLength;
    WCHAR *lpszUrlPath;
    DWORD dwUrlPathLength;
    WCHAR *lpszExtraInfo;
    DWORD dwExtraInfoLength;
};

enum : DWORD {
    WH_ACCESS_DEFAULT_PROXY = 0,
    WH_ACCESS_NO_PROXY      = 1,
    WH_ACCESS_NAMED_PROXY   = 3,
    WH_FLAG_SECURE          = 0x00800000,
    WH_ADDREQ_ADD           = 0x20000000,
    WH_ADDREQ_REPLACE       = 0x80000000,
    WH_QUERY_STATUS_CODE    = 19,
    WH_QUERY_STATUS_TEXT    = 20,
    WH_QUERY_RAW_HEADERS_CRLF = 22,
    WH_QUERY_CUSTOM         = 65535,
    WH_QUERY_FLAG_NUMBER    = 0x20000000,
    WH_OPT_SECURITY_FLAGS   = 31,
    WH_OPT_ENABLE_FEATURE   = 79,
    WH_OPT_SECURE_PROTOCOLS = 84,
    WH_OPT_REDIRECT_POLICY  = 88,
    WH_OPT_MAX_RESP_HDR     = 91,
    WH_OPT_REDIRECT_NEVER   = 0,
    WH_OPT_REDIRECT_NOT_TO_HTTP = 1,
    WH_OPT_REDIRECT_ALWAYS  = 2,
};

enum : DISPID {
    DISPID_WH_OPEN                    = 1,
    DISPID_WH_SETREQUESTHEADER        = 2,
    DISPID_WH_GETRESPONSEHEADER       = 3,
    DISPID_WH_GETALLRESPONSEHEADERS   = 4,
    DISPID_WH_SEND                    = 5,
    DISPID_WH_OPTION                  = 6,
    DISPID_WH_STATUS                  = 7,
    DISPID_WH_STATUSTEXT              = 8,
    DISPID_WH_RESPONSETEXT            = 9,
    DISPID_WH_RESPONSEBODY            = 10,
    DISPID_WH_RESPONSESTREAM          = 11,
    DISPID_WH_ABORT                   = 12,
    DISPID_WH_SETPROXY                = 13,
    DISPID_WH_SETCREDENTIALS          = 14,
    DISPID_WH_WAITFORRESPONSE         = 15,
    DISPID_WH_SETTIMEOUTS             = 16,
    DISPID_WH_SETCLIENTCERTIFICATE    = 17,
    DISPID_WH_SETAUTOLOGONPOLICY      = 18,
};

enum : LONG {
    WH_REQOPT_UserAgentString = 0,
    WH_REQOPT_URL = 1,
    WH_REQOPT_URLCodePage = 2,
    WH_REQOPT_EscapePercentInURL = 3,
    WH_REQOPT_SslErrorIgnoreFlags = 4,
    WH_REQOPT_SelectCertificate = 5,
    WH_REQOPT_EnableRedirects = 6,
    WH_REQOPT_UrlEscapeDisable = 7,
    WH_REQOPT_UrlEscapeDisableQuery = 8,
    WH_REQOPT_SecureProtocols = 9,
    WH_REQOPT_EnableTracing = 10,
    WH_REQOPT_RevertImpersonationOverSsl = 11,
    WH_REQOPT_EnableHttpsToHttpRedirects = 12,
    WH_REQOPT_EnablePassportAuthentication = 13,
    WH_REQOPT_MaxAutomaticRedirects = 14,
    WH_REQOPT_MaxResponseHeaderSize = 15,
    WH_REQOPT_MaxResponseDrainSize = 16,
    WH_REQOPT_EnableHttp1_1 = 17,
    WH_REQOPT_EnableCertificateRevocationCheck = 18,
    WH_REQOPT_RejectUserpwd = 19,
};

class WinHttpRequestObj final : public IWinHttpRequest_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;

    enum State { ST_INIT, ST_OPENED, ST_SENT, ST_DONE };
    State state_ = ST_INIT;
    uint32_t gen_ = 0;

    std::u16string method_;
    std::u16string url_;
    bool async_ = false;

    LONG proxy_setting_ = 0;
    std::u16string proxy_server_;
    std::u16string bypass_list_;

    std::u16string cred_user_;
    std::u16string cred_pass_;
    LONG cred_flags_ = 0;
    bool has_creds_ = false;

    std::vector<std::pair<std::u16string, std::u16string>> req_headers_;

    LONG resolve_to_ = 0;
    LONG connect_to_ = 60000;
    LONG send_to_    = 30000;
    LONG recv_to_    = 30000;

    /* Options */
    std::u16string user_agent_ = u"Mozilla/4.0 (compatible; Win32; WinHttp.WinHttpRequest.5)";
    LONG url_codepage_ = 65001; /* CP_UTF8 */
    bool escape_percent_ = true;
    LONG ssl_ignore_flags_ = 0;
    std::u16string client_cert_;
    bool enable_redirects_ = true;
    bool escape_disable_ = false;
    bool escape_disable_query_ = false;
    LONG secure_protocols_ = 0;
    bool protocols_set_ = false;     /* by the program: only then WinHTTP's own default (TLS 1.2, 1.3) gives way */
    bool enable_tracing_ = false;
    bool revert_impersonation_ = false;
    bool https_to_http_redirects_ = false;
    bool enable_passport_ = false;
    LONG max_redirects_ = 10;
    LONG max_resp_header_sz_ = 65536;
    LONG max_resp_drain_sz_ = 1048576;
    bool enable_http11_ = true;
    bool enable_crl_check_ = false;
    bool reject_userpwd_ = false;
    LONG autologon_policy_ = 1; /* OnlyIfBypassProxy */

    /* Response */
    LONG status_ = 0;
    std::u16string status_text_;
    std::u16string raw_headers_;
    std::vector<std::pair<std::u16string, std::u16string>> resp_headers_;
    std::vector<uint8_t> resp_body_;

    /* Refcounted WinHTTP handle bundle so handles are never closed under mu_ or mid-read by concurrent Abort()/Open() */
    struct HttpHandleSet {
        LONG refs_ = 1;
        HANDLE hs = nullptr;
        HANDLE hc = nullptr;
        HANDLE hrq = nullptr;
        HttpHandleSet(HANDLE s, HANDLE c, HANDLE r) : hs(s), hc(c), hrq(r) {}
        void grab() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
        void drop()
        {
            if (__atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL) == 0) {
                HANDLE s = hs, c = hc, r = hrq;
                delete this;
                close_handles(s, c, r);
            }
        }
    };
    HttpHandleSet *active_handles_ = nullptr;

    static void close_handles(HANDLE s, HANDLE c, HANDLE r)
    {
        auto fn = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(P123_API("winhttp", "WinHttpCloseHandle"));
        if (!fn) return;
        if (r) fn(r);
        if (c) fn(c);
        if (s) fn(s);
    }

    static std::u16string strip_status_line(const std::u16string &raw)
    {
        size_t eol = raw.find(u"\r\n");
        if (eol == std::u16string::npos) return u"";
        return raw.substr(eol + 2);
    }

    static void parse_raw_headers(const std::u16string &raw,
                                  std::vector<std::pair<std::u16string, std::u16string>> *out)
    {
        out->clear();
        size_t i = 0;
        bool first_line = true;
        while (i < raw.size()) {
            size_t eol = raw.find(u"\r\n", i);
            size_t end = (eol == std::u16string::npos) ? raw.size() : eol;
            std::u16string line = raw.substr(i, end - i);
            i = (eol == std::u16string::npos) ? raw.size() : eol + 2;
            if (first_line) { first_line = false; continue; } /* skip HTTP/1.x 200 OK */
            if (line.empty()) continue;
            size_t colon = line.find(u':');
            if (colon == std::u16string::npos) continue;
            std::u16string k = line.substr(0, colon);
            size_t vs = colon + 1;
            while (vs < line.size() && (line[vs] == u' ' || line[vs] == u'\t')) vs++;
            std::u16string v = line.substr(vs);
            out->emplace_back(std::move(k), std::move(v));
        }
    }

public:
    WinHttpRequestObj() = default;
    ~WinHttpRequestObj()
    {
        HttpHandleSet *hs = active_handles_;
        active_handles_ = nullptr;
        if (hs) hs->drop();
        pthread_mutex_destroy(&mu_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IDispatch_, &IID_IWinHttpRequest_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) tt_com_delete_ms(this);
        return (ULONG)r;
    }

    static const DispNameEntry *wh_names(size_t *out_n)
    {
        static const DispNameEntry kNames[] = {
            { "Open",                  DISPID_WH_OPEN },
            { "SetRequestHeader",      DISPID_WH_SETREQUESTHEADER },
            { "GetResponseHeader",     DISPID_WH_GETRESPONSEHEADER },
            { "GetAllResponseHeaders", DISPID_WH_GETALLRESPONSEHEADERS },
            { "Send",                  DISPID_WH_SEND },
            { "Option",                DISPID_WH_OPTION },
            { "Status",                DISPID_WH_STATUS },
            { "StatusText",            DISPID_WH_STATUSTEXT },
            { "ResponseText",          DISPID_WH_RESPONSETEXT },
            { "ResponseBody",          DISPID_WH_RESPONSEBODY },
            { "ResponseStream",        DISPID_WH_RESPONSESTREAM },
            { "Abort",                 DISPID_WH_ABORT },
            { "SetProxy",              DISPID_WH_SETPROXY },
            { "SetCredentials",        DISPID_WH_SETCREDENTIALS },
            { "WaitForResponse",       DISPID_WH_WAITFORRESPONSE },
            { "SetTimeouts",           DISPID_WH_SETTIMEOUTS },
            { "SetClientCertificate",  DISPID_WH_SETCLIENTCERTIFICATE },
            { "SetAutoLogonPolicy",    DISPID_WH_SETAUTOLOGONPOLICY },
        };
        *out_n = sizeof(kNames) / sizeof(kNames[0]);
        return kNames;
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
        size_t cnt = 0;
        const DispNameEntry *t = wh_names(&cnt);
        return make_p123_typeinfo(i, ti, IID_IWinHttpRequest_, t, cnt, "IWinHttpRequest");
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        size_t cnt = 0;
        const DispNameEntry *t = wh_names(&cnt);
        return dispatch_get_ids(t, cnt, names, n, ids);
    }
    static bool is_wh_optional_missing(const VARIANT &v)
    {
        return v.vt == VT_EMPTY || v.vt == VT_ERROR;
    }

    static HRESULT parse_url_codepage(const VARIANT &v, LONG *out)
    {
        VARIANT val;
        HRESULT hr = unwrap_variant_value(v, &val);
        if (hr < 0) return hr;
        if (val.vt == VT_BSTR) {
            std::u16string u;
            if (!safe_read_wstr(val.bstrVal, &u)) return E_INVALIDARG;
            std::string s = ascii_lower(tt_u16_to_utf8(u));
            static const struct { const char *name; LONG cp; } kCharsets[] = {
                { "utf-8", 65001 }, { "utf8", 65001 }, { "utf-7", 65000 },
                { "utf-16", 1200 }, { "unicode", 1200 },
                { "us-ascii", 20127 }, { "ascii", 20127 },
                { "iso-8859-1", 28591 }, { "latin1", 28591 },
                { "windows-1252", 1252 }, { "windows-1251", 1251 }, { "windows-1250", 1250 },
                { "shift_jis", 932 }, { "shift-jis", 932 },
                { "gb2312", 936 }, { "gbk", 936 }, { "big5", 950 },
                { "euc-kr", 51949 }, { "euc-jp", 51932 }, { "koi8-r", 20866 },
            };
            for (const auto &c : kCharsets) {
                if (s == c.name) { *out = c.cp; return S_OK; }
            }
        }
        return variant_to_long(v, out);
    }

    HRESULT WINAPI Invoke(DISPID id, const GUID &riid, LCID, WORD flags, DISPPARAMS *p,
                          VARIANT *res, EXCEPINFO *, UINT *) override
    {
        const GUID *rg = tt_refiid_ptr(riid);
        if (!rg || !tt_mem_readable(rg, sizeof(GUID))) return E_INVALIDARG;
        static constexpr GUID kIidNull{};
        if (memcmp(rg, &kIidNull, sizeof(GUID)) != 0) return DISP_E_UNKNOWNINTERFACE_;
        DISPPARAMS dp{};
        VARIANT args[4]{};
        if (!snapshot_dispparams(p, &dp, args, 4)) return E_INVALIDARG;
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) { VARIANT empty; tt_VariantInit(&empty); if (!tt_probe_poke_copy(res, &empty, sizeof(empty))) return E_POINTER; }
        tt::SelfPin pin(this);

        auto arg_at = [&](UINT idx) -> VARIANT {
            /* DISPPARAMS stores args in reverse order */
            VARIANT v; tt_VariantInit(&v);
            if (idx < dp.cArgs) peek_dp_arg(dp, args, 4, dp.cArgs - 1 - idx, &v);
            return v;
        };

        switch (id) {
        case DISPID_WH_OPEN: {
            if (dp.cArgs < 2 || dp.cArgs > 3) return DISP_E_BADPARAMCOUNT_;
            tt::Box<std::pair<std::u16string, std::u16string>> strs;
            if (!strs) return E_OUTOFMEMORY;
            if (variant_to_bstr(arg_at(0), &strs->first) < 0 || variant_to_bstr(arg_at(1), &strs->second) < 0)
                return DISP_E_TYPEMISMATCH;
            UnwindBstr bm(alloc_bstr_u16(strs->first));
            UnwindBstr bu(alloc_bstr_u16(strs->second));
            return Open(bm.get(), bu.get(), arg_at(2));
        }
        case DISPID_WH_SETREQUESTHEADER: {
            if (dp.cArgs != 2) return DISP_E_BADPARAMCOUNT_;
            tt::Box<std::pair<std::u16string, std::u16string>> kv;
            if (!kv) return E_OUTOFMEMORY;
            if (variant_to_bstr(arg_at(0), &kv->first) < 0 || variant_to_bstr(arg_at(1), &kv->second) < 0)
                return DISP_E_TYPEMISMATCH;
            BSTR bk = alloc_bstr_u16(kv->first), bv = alloc_bstr_u16(kv->second);
            HRESULT hr = SetRequestHeader(bk, bv);
            tt_SysFreeString(bk); tt_SysFreeString(bv);
            return hr;
        }
        case DISPID_WH_GETRESPONSEHEADER: {
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            std::u16string k;
            if (variant_to_bstr(arg_at(0), &k) < 0) return DISP_E_TYPEMISMATCH;
            BSTR bk = alloc_bstr_u16(k), bv = nullptr;
            HRESULT hr = GetResponseHeader(bk, &bv);
            tt_SysFreeString(bk);
            if (hr >= 0) { HRESULT phr = p123_publish_bstr(res, bv); if (phr < 0) return phr; } else tt_SysFreeString(bv);
            return hr;
        }
        case DISPID_WH_GETALLRESPONSEHEADERS: {
            BSTR b = nullptr;
            HRESULT hr = GetAllResponseHeaders(&b);
            if (hr >= 0) { HRESULT phr = p123_publish_bstr(res, b); if (phr < 0) return phr; } else tt_SysFreeString(b);
            return hr;
        }
        case DISPID_WH_SEND: {
            VARIANT body = arg_at(0);
            return Send(body);
        }
        case DISPID_WH_STATUS: {
            LONG st = 0;
            HRESULT hr = get_Status(&st);
            if (hr >= 0) { HRESULT phr = p123_publish_i4(res, st); if (phr < 0) return phr; }
            return hr;
        }
        case DISPID_WH_STATUSTEXT: {
            BSTR b = nullptr;
            HRESULT hr = get_StatusText(&b);
            if (hr >= 0) { HRESULT phr = p123_publish_bstr(res, b); if (phr < 0) return phr; } else tt_SysFreeString(b);
            return hr;
        }
        case DISPID_WH_RESPONSETEXT: {
            BSTR b = nullptr;
            HRESULT hr = get_ResponseText(&b);
            if (hr >= 0) { HRESULT phr = p123_publish_bstr(res, b); if (phr < 0) return phr; } else tt_SysFreeString(b);
            return hr;
        }
        case DISPID_WH_RESPONSEBODY: {
            VARIANT v; tt_VariantInit(&v);
            HRESULT hr = get_ResponseBody(&v);
            if (hr >= 0) { HRESULT phr = p123_publish_var(res, &v); if (phr < 0) return phr; } else tt_VariantClear(&v);
            return hr;
        }
        case DISPID_WH_RESPONSESTREAM: {
            VARIANT v; tt_VariantInit(&v);
            HRESULT hr = get_ResponseStream(&v);
            if (hr >= 0) { HRESULT phr = p123_publish_var(res, &v); if (phr < 0) return phr; } else tt_VariantClear(&v);
            return hr;
        }
        case DISPID_WH_OPTION: {
            if (flags & (DISPATCH_METHOD_ | DISPATCH_PROPERTYGET_)) {
                if (dp.cArgs < 1) return DISP_E_PARAMNOTFOUND_;
                VARIANT a0;
                if (!peek_dp_arg(dp, args, 4, dp.cArgs - 1, &a0)) return E_INVALIDARG;
                LONG opt = 0;
                if (variant_to_long(a0, &opt) < 0) return DISP_E_TYPEMISMATCH;
                VARIANT v; tt_VariantInit(&v);
                HRESULT hr = get_Option(opt, &v);
                if (hr >= 0) { HRESULT phr = p123_publish_var(res, &v); if (phr < 0) return phr; } else tt_VariantClear(&v);
                return hr;
            }
            if (flags & (DISPATCH_PROPERTYPUT_ | DISPATCH_PROPERTYPUTREF_)) {
                if (dp.cArgs < 1) return DISP_E_PARAMNOTFOUND_;
                VARIANT a_opt, a_val;
                if (!peek_dp_arg(dp, args, 4, dp.cArgs - 1, &a_opt)) return E_INVALIDARG;
                if (dp.cArgs >= 2 && !peek_dp_arg(dp, args, 4, 0, &a_val)) return E_INVALIDARG;
                LONG opt = 0;
                if (variant_to_long(a_opt, &opt) < 0) return DISP_E_TYPEMISMATCH;
                if (dp.cArgs < 2) return DISP_E_PARAMNOTFOUND_;
                return put_Option(opt, a_val);
            }
            return S_OK;
        }
        case DISPID_WH_ABORT:
            return Abort();
        case DISPID_WH_SETPROXY: {
            if (dp.cArgs < 1 || dp.cArgs > 3) return DISP_E_BADPARAMCOUNT_;
            LONG ps = 0;
            if (variant_to_long(arg_at(0), &ps) < 0) return DISP_E_TYPEMISMATCH;
            return SetProxy(ps, arg_at(1), arg_at(2));
        }
        case DISPID_WH_SETCREDENTIALS: {
            if (dp.cArgs != 3) return DISP_E_BADPARAMCOUNT_;
            tt::Box<std::pair<std::u16string, std::u16string>> up;
            if (!up) return E_OUTOFMEMORY;
            LONG fl = 0;
            if (variant_to_bstr(arg_at(0), &up->first) < 0 || variant_to_bstr(arg_at(1), &up->second) < 0 ||
                variant_to_long(arg_at(2), &fl) < 0) return DISP_E_TYPEMISMATCH;
            BSTR bu = alloc_bstr_u16(up->first), bp = alloc_bstr_u16(up->second);
            HRESULT hr = SetCredentials(bu, bp, fl);
            tt_SysFreeString(bu); tt_SysFreeString(bp);
            return hr;
        }
        case DISPID_WH_WAITFORRESPONSE: {
            VARIANT_BOOL ok = VARIANT_FALSE;
            HRESULT hr = WaitForResponse(arg_at(0), &ok);
            if (hr >= 0) { HRESULT phr = p123_publish_bool(res, ok); if (phr < 0) return phr; }
            return hr;
        }
        case DISPID_WH_SETTIMEOUTS: {
            if (dp.cArgs != 4) return DISP_E_BADPARAMCOUNT_;
            LONG t0 = 0, t1 = 0, t2 = 0, t3 = 0;
            if (variant_to_long(arg_at(0), &t0) < 0 || variant_to_long(arg_at(1), &t1) < 0 ||
                variant_to_long(arg_at(2), &t2) < 0 || variant_to_long(arg_at(3), &t3) < 0)
                return DISP_E_TYPEMISMATCH;
            return SetTimeouts(t0, t1, t2, t3);
        }
        case DISPID_WH_SETCLIENTCERTIFICATE: {
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            std::u16string c;
            if (variant_to_bstr(arg_at(0), &c) < 0) return DISP_E_TYPEMISMATCH;
            BSTR bc = alloc_bstr_u16(c);
            HRESULT hr = SetClientCertificate(bc);
            tt_SysFreeString(bc);
            return hr;
        }
        case DISPID_WH_SETAUTOLOGONPOLICY: {
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            LONG pol = 0;
            if (variant_to_long(arg_at(0), &pol) < 0) return DISP_E_TYPEMISMATCH;
            return SetAutoLogonPolicy(pol);
        }
        default:
            return DISP_E_MEMBERNOTFOUND;
        }
    }

    /* IWinHttpRequest methods */
    HRESULT WINAPI SetProxy(LONG proxy_setting, VARIANT proxy_server, VARIANT bypass_list) override
    {
        if (proxy_setting < 0 || proxy_setting > 2) return E_INVALIDARG;
        tt::SelfPin pin(this);
        VARIANT ps_u, bl_u;
        if (unwrap_variant_value(proxy_server, &ps_u) < 0) return E_INVALIDARG;
        if (unwrap_variant_value(bypass_list, &bl_u) < 0) return E_INVALIDARG;
        tt::Box<std::u16string> ps;
        if (!ps) return E_OUTOFMEMORY;
        std::u16string bl;
        if (!is_wh_optional_missing(ps_u) && variant_to_bstr(ps_u, &*ps) < 0) return E_INVALIDARG;
        if (!is_wh_optional_missing(bl_u) && variant_to_bstr(bl_u, &bl) < 0) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        proxy_setting_ = proxy_setting;
        proxy_server_ = std::move(*ps);
        bypass_list_ = std::move(bl);
        return S_OK;
    }

    HRESULT WINAPI SetCredentials(BSTR username, BSTR password, LONG flags) override
    {
        {
            tt::SysvScopedLock lk(mu_);
            if (state_ == ST_INIT) return WINHTTP_E_CANNOT_CALL_BEFORE_OPEN_;
        }
        if (!username || (flags != 0 && flags != 1)) return E_INVALIDARG;
        std::u16string u, p;
        if (!safe_read_wstr(username, &u) || !safe_read_wstr(password, &p)) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        cred_user_ = std::move(u);
        cred_pass_ = std::move(p);
        cred_flags_ = flags;
        has_creds_ = true;
        return S_OK;
    }

    HRESULT WINAPI Open(BSTR method, BSTR url, VARIANT async) override
    {
        if (!method || !url) return E_INVALIDARG;
        tt::SelfPin pin(this);
        tt::Box<std::pair<std::u16string, std::u16string>> mu_s;
        if (!mu_s) return E_OUTOFMEMORY;
        if (!safe_read_wstr(method, &mu_s->first) || !safe_read_wstr(url, &mu_s->second)) return E_INVALIDARG;
        if (mu_s->first.empty() || mu_s->second.empty()) return E_INVALIDARG;
        bool is_async = false;
        VARIANT async_u;
        if (unwrap_variant_value(async, &async_u) < 0) return E_INVALIDARG;
        if (!is_wh_optional_missing(async_u)) {
            if (variant_to_bool(async_u, &is_async) < 0) return E_INVALIDARG;
        }
        HttpHandleSet *old_hs = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            old_hs = active_handles_;
            active_handles_ = nullptr;
            gen_++;
            method_ = std::move(mu_s->first);
            url_ = std::move(mu_s->second);
            async_ = is_async;
            req_headers_.clear();
            status_ = 0;
            status_text_.clear();
            raw_headers_.clear();
            resp_headers_.clear();
            resp_body_.clear();
            state_ = ST_OPENED;
        }
        if (old_hs) old_hs->drop();
        return S_OK;
    }

    static bool u16_ascii_ieq(const std::u16string &a, const std::u16string &b) noexcept
    {
        if (a.size() != b.size()) return false;
        for (size_t i = 0; i < a.size(); ++i) {
            char16_t ca = a[i], cb = b[i];
            if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca + 32);
            if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb + 32);
            if (ca != cb) return false;
        }
        return true;
    }

    HRESULT WINAPI SetRequestHeader(BSTR header, BSTR value) override
    {
        if (!header) return E_INVALIDARG;
        std::u16string k, v;
        if (!safe_read_wstr(header, &k) || !safe_read_wstr(value, &v)) return E_INVALIDARG;
        if (k.empty()) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        if (state_ == ST_INIT) return WINHTTP_E_CANNOT_CALL_BEFORE_OPEN_;
        if (state_ != ST_OPENED) return WINHTTP_E_CANNOT_CALL_AFTER_SEND_;
        for (auto &kv : req_headers_) {
            if (u16_ascii_ieq(kv.first, k)) {
                kv.second = std::move(v);
                return S_OK;
            }
        }
        if (!tt::try_vec_grow(req_headers_, req_headers_.size() + 1u)) return E_OUTOFMEMORY;
        req_headers_.emplace_back(std::move(k), std::move(v));
        return S_OK;
    }

    HRESULT WINAPI GetResponseHeader(BSTR header, BSTR *value) override
    {
        {
            tt::SysvScopedLock lk(mu_);
            if (state_ != ST_DONE) return WINHTTP_E_CANNOT_CALL_BEFORE_SEND_;
        }
        if (!header || !value) return E_INVALIDARG;
        if (!tt_mem_writable(value, sizeof(BSTR))) return E_POINTER;
        *value = nullptr;
        std::u16string k;
        if (!safe_read_wstr(header, &k) || k.empty()) return E_INVALIDARG;
        std::u16string joined;
        bool found = false;
        {
            tt::SysvScopedLock lk(mu_);
            if (state_ != ST_DONE) return WINHTTP_E_CANNOT_CALL_BEFORE_SEND_;
            size_t need = 0;
            for (const auto &kv : resp_headers_) {
                if (u16_ascii_ieq(kv.first, k)) {
                    if (found && __builtin_add_overflow(need, (size_t)2u, &need)) return E_OUTOFMEMORY;
                    if (__builtin_add_overflow(need, kv.second.size(), &need)) return E_OUTOFMEMORY;
                    found = true;
                }
            }
            if (found) {
                if (!tt::try_str_reserve(joined, need)) return E_OUTOFMEMORY;
                bool first = true;
                for (const auto &kv : resp_headers_) {
                    if (u16_ascii_ieq(kv.first, k)) {
                        if (!first) joined.append(u", ");
                        joined.append(kv.second);
                        first = false;
                    }
                }
            }
        }
        if (!found) return (HRESULT)0x80072F76; /* HRESULT_FROM_WIN32(ERROR_WINHTTP_HEADER_NOT_FOUND) */
        return p123_poke_bstr(value, alloc_bstr_u16(joined));
    }

    HRESULT WINAPI GetAllResponseHeaders(BSTR *headers) override
    {
        if (!headers) return E_INVALIDARG;
        if (!tt_mem_writable(headers, sizeof(BSTR))) return E_POINTER;
        *headers = nullptr;
        std::u16string out;
        {
            tt::SysvScopedLock lk(mu_);
            if (state_ != ST_DONE) return WINHTTP_E_CANNOT_CALL_BEFORE_SEND_;
            if (!tt::try_str_reserve(out, raw_headers_.size())) return E_OUTOFMEMORY;
            out = raw_headers_;
        }
        return p123_poke_bstr(headers, alloc_bstr_u16(out));
    }

    HRESULT WINAPI Send(VARIANT body) override
    {
        tt::SelfPin pin(this);
        /* Extract and validate optional request body BEFORE transitioning state_ = ST_SENT */
        std::vector<uint8_t> req_body;
        {
            VARIANT bval;
            HRESULT hr = unwrap_variant_value(body, &bval);
            if (hr < 0) return hr;
            if (!is_wh_optional_missing(bval) && bval.vt != VT_NULL) {
                if (bval.vt == VT_BSTR) {
                    std::string s;
                    if (!safe_read_bstr_utf8(bval.bstrVal, &s)) return E_INVALIDARG;
                    if (s.size() && !tt::try_alloc_probe(s.size())) return E_OUTOFMEMORY;
                    req_body.assign(s.begin(), s.end());
                } else if (bval.vt == (VT_ARRAY | VT_UI1)) {
                    if (!bval.parray || !probe_safearray(bval.parray, true)) return E_INVALIDARG;
                    auto sa_lbound = reinterpret_cast<HRESULT (WINAPI *)(SAFEARRAY *, UINT, LONG *)>(P123_API("oleaut32", "SafeArrayGetLBound"));
                    auto sa_ubound = reinterpret_cast<HRESULT (WINAPI *)(SAFEARRAY *, UINT, LONG *)>(P123_API("oleaut32", "SafeArrayGetUBound"));
                    auto sa_access = reinterpret_cast<HRESULT (WINAPI *)(SAFEARRAY *, void **)>(P123_API("oleaut32", "SafeArrayAccessData"));
                    auto sa_unaccess = reinterpret_cast<HRESULT (WINAPI *)(SAFEARRAY *)>(P123_API("oleaut32", "SafeArrayUnaccessData"));
                    if (!sa_lbound || !sa_ubound || !sa_access || !sa_unaccess) return E_UNEXPECTED_;
                    LONG lb = 0, ub = -1;
                    HRESULT h1 = sa_lbound(bval.parray, 1, &lb);
                    HRESULT h2 = sa_ubound(bval.parray, 1, &ub);
                    if (h1 < 0) return h1;
                    if (h2 < 0) return h2;
                    if (ub >= lb) {
                        int64_t diff = (int64_t)ub - (int64_t)lb + 1;
                        if (diff < 0 || (uint64_t)diff > SIZE_MAX) return E_OUTOFMEMORY;
                        size_t cnt = (size_t)diff;
                        void *pv = nullptr;
                        HRESULT ha = sa_access(bval.parray, &pv);
                        if (ha < 0) return ha;
                        if (!pv || !tt_mem_readable(pv, cnt)) {
                            sa_unaccess(bval.parray);
                            return E_INVALIDARG;
                        }
                        if (cnt && !tt::try_alloc_probe(cnt)) {
                            sa_unaccess(bval.parray);
                            return E_OUTOFMEMORY;
                        }
                        req_body.assign((const uint8_t *)pv, (const uint8_t *)pv + cnt);
                        sa_unaccess(bval.parray);
                    }
                } else if (bval.vt == VT_UNKNOWN) {
                    if (!bval.punkVal) return E_INVALIDARG;
                    tt::Box<tt::TryBuf> sb;
                    if (!sb) return E_OUTOFMEMORY;
                    HRESULT hrs = read_stream_all(bval.punkVal, &*sb);
                    if (hrs < 0) return hrs;
                    if (sb->size() && !tt::try_alloc_probe(sb->size())) return E_OUTOFMEMORY;
                    if (sb->size()) req_body.assign(reinterpret_cast<const uint8_t *>(sb->data()), reinterpret_cast<const uint8_t *>(sb->data()) + sb->size());
                } else {
                    std::u16string u16;
                    HRESULT hrb = variant_to_bstr(bval, &u16);
                    if (hrb < 0) return hrb;
                    std::string s = tt_u16_to_utf8(u16);
                    if (s.size() && !tt::try_alloc_probe(s.size())) return E_OUTOFMEMORY;
                    req_body.assign(s.begin(), s.end());
                }
            }
        }

        /* Snapshot request parameters under lock and transition ST_OPENED/ST_DONE -> ST_SENT */
        std::u16string method, url, ua, proxy_srv, bypass, c_user, c_pass;
        std::vector<std::pair<std::u16string, std::u16string>> hdrs;
        LONG p_set = 0, r_to = 0, c_to = 0, s_to = 0, rv_to = 0, c_flags = 0, ssl_ign = 0, protocols = 0, max_resp_hdr = 65536;
        bool has_c = false, redir = true, redir_to_http = false, revocation = false;
        uint32_t my_gen = 0;
        State prev_state = ST_OPENED;
        {
            tt::SysvScopedLock lk(mu_);
            if (state_ == ST_INIT) return WINHTTP_E_CANNOT_CALL_BEFORE_OPEN_;
            if (state_ == ST_SENT) return WINHTTP_E_INVALID_STATE_;
            prev_state = state_;
            state_ = ST_SENT;
            my_gen = gen_;
            method = method_;
            url = url_;
            ua = user_agent_;
            p_set = proxy_setting_;
            proxy_srv = proxy_server_;
            bypass = bypass_list_;
            hdrs = req_headers_;
            r_to = resolve_to_; c_to = connect_to_; s_to = send_to_; rv_to = recv_to_;
            c_user = cred_user_; c_pass = cred_pass_; c_flags = cred_flags_; has_c = has_creds_;
            ssl_ign = ssl_ignore_flags_;
            if (protocols_set_) protocols = secure_protocols_;
            max_resp_hdr = max_resp_header_sz_;
            redir = enable_redirects_;
            redir_to_http = https_to_http_redirects_;
            revocation = enable_crl_check_;
        }

        /* Scope guard: restore prev_state on any error return so state_ never wedges at ST_SENT */
        struct SendGuard {
            WinHttpRequestObj *self;
            uint32_t gen;
            State restore_state;
            HttpHandleSet *local_ref = nullptr;
            bool committed = false;
            ~SendGuard()
            {
                HttpHandleSet *obj_ref = nullptr;
                if (!committed) {
                    tt::SysvScopedLock lk(self->mu_);
                    if (self->gen_ == gen) {
                        if (self->state_ == ST_SENT) self->state_ = restore_state;
                        if (self->active_handles_ == local_ref) {
                            obj_ref = self->active_handles_;
                            self->active_handles_ = nullptr;
                        }
                    }
                }
                if (obj_ref) obj_ref->drop();
                if (local_ref) local_ref->drop();
            }
        } guard{ this, my_gen, prev_state, nullptr, false };

        /* Crack URL using WinHttpCrackUrl */
        auto wh_crack = reinterpret_cast<BOOL (WINAPI *)(const WCHAR *, DWORD, DWORD, WinHttpUrlComponentsW_ *)>(P123_API("winhttp", "WinHttpCrackUrl"));
        auto wh_open  = reinterpret_cast<HANDLE (WINAPI *)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD)>(P123_API("winhttp", "WinHttpOpen"));
        auto wh_conn  = reinterpret_cast<HANDLE (WINAPI *)(HANDLE, const WCHAR *, WORD, DWORD)>(P123_API("winhttp", "WinHttpConnect"));
        auto wh_req   = reinterpret_cast<HANDLE (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD)>(P123_API("winhttp", "WinHttpOpenRequest"));
        auto wh_to    = reinterpret_cast<BOOL (WINAPI *)(HANDLE, INT, INT, INT, INT)>(P123_API("winhttp", "WinHttpSetTimeouts"));
        auto wh_addh  = reinterpret_cast<BOOL (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD)>(P123_API("winhttp", "WinHttpAddRequestHeaders"));
        auto wh_setopt= reinterpret_cast<BOOL (WINAPI *)(HANDLE, DWORD, const void *, DWORD)>(P123_API("winhttp", "WinHttpSetOption"));
        auto wh_setcb = reinterpret_cast<void *(WINAPI *)(HANDLE, void (WINAPI *)(HANDLE, DWORD_PTR, DWORD, void *, DWORD), DWORD, DWORD_PTR)>(P123_API("winhttp", "WinHttpSetStatusCallback"));
        auto wh_send  = reinterpret_cast<BOOL (WINAPI *)(HANDLE, const WCHAR *, DWORD, void *, DWORD, DWORD, DWORD_PTR)>(P123_API("winhttp", "WinHttpSendRequest"));
        auto wh_recv  = reinterpret_cast<BOOL (WINAPI *)(HANDLE, void *)>(P123_API("winhttp", "WinHttpReceiveResponse"));
        auto wh_qhdr  = reinterpret_cast<BOOL (WINAPI *)(HANDLE, DWORD, const WCHAR *, void *, DWORD *, DWORD *)>(P123_API("winhttp", "WinHttpQueryHeaders"));
        auto wh_qdata = reinterpret_cast<BOOL (WINAPI *)(HANDLE, DWORD *)>(P123_API("winhttp", "WinHttpQueryDataAvailable"));
        auto wh_read  = reinterpret_cast<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *)>(P123_API("winhttp", "WinHttpReadData"));
        auto get_le   = reinterpret_cast<DWORD (WINAPI *)(void)>(P123_API("kernel32", "GetLastError"));

        if (!wh_crack || !wh_open || !wh_conn || !wh_req || !wh_send || !wh_recv || !wh_qhdr || !wh_qdata || !wh_read)
            return E_UNEXPECTED_;

        std::vector<WCHAR> host_buf(1024, 0), path_buf(4096, 0), extra_buf(4096, 0);
        WinHttpUrlComponentsW_ uc = {};
        uc.dwStructSize = sizeof(uc);
        uc.lpszHostName = host_buf.data(); uc.dwHostNameLength = (DWORD)host_buf.size();
        uc.lpszUrlPath = path_buf.data();  uc.dwUrlPathLength = (DWORD)path_buf.size();
        uc.lpszExtraInfo = extra_buf.data(); uc.dwExtraInfoLength = (DWORD)extra_buf.size();

        if (!wh_crack((const WCHAR *)url.c_str(), (DWORD)url.size(), 0, &uc)) {
            DWORD e = get_le ? get_le() : 12005;
            return (HRESULT)(0x80070000u | (e & 0xFFFFu));
        }

        std::u16string full_path((const char16_t *)path_buf.data(), uc.dwUrlPathLength);
        if (uc.dwExtraInfoLength > 0)
            full_path.append((const char16_t *)extra_buf.data(), uc.dwExtraInfoLength);
        if (full_path.empty()) full_path = u"/";

        DWORD access = WH_ACCESS_DEFAULT_PROXY;
        const WCHAR *ps_ptr = nullptr, *bl_ptr = nullptr;
        if (p_set == 1) {
            access = WH_ACCESS_NO_PROXY;
        } else if (p_set == 2) {
            access = WH_ACCESS_NAMED_PROXY;
            ps_ptr = proxy_srv.empty() ? nullptr : (const WCHAR *)proxy_srv.c_str();
            bl_ptr = bypass.empty() ? nullptr : (const WCHAR *)bypass.c_str();
        }

        HANDLE hs = wh_open((const WCHAR *)ua.c_str(), access, ps_ptr, bl_ptr, 0);
        if (!hs) {
            DWORD e = get_le ? get_le() : 12004;
            return (HRESULT)(0x80070000u | (e & 0xFFFFu));
        }
        if (wh_to) wh_to(hs, (INT)r_to, (INT)c_to, (INT)s_to, (INT)rv_to);
        DWORD insecure = 0;   /* WINHTTP_CALLBACK_STATUS_FLAG_* */
        if (wh_setcb) wh_setcb(hs, on_secure_failure, 0x10000 /* WINHTTP_CALLBACK_FLAG_SECURE_FAILURE */, 0);
        if (DWORD sp = (DWORD)protocols; sp && wh_setopt && !wh_setopt(hs, WH_OPT_SECURE_PROTOCOLS, &sp, sizeof sp)) {
            DWORD e = get_le ? get_le() : 87;
            close_handles(hs, nullptr, nullptr);
            return (HRESULT)(0x80070000u | (e & 0xFFFFu));
        }

        HANDLE hc = wh_conn(hs, host_buf.data(), uc.nPort, 0);
        if (!hc) {
            DWORD e = get_le ? get_le() : 12029;
            close_handles(hs, nullptr, nullptr);
            return (HRESULT)(0x80070000u | (e & 0xFFFFu));
        }

        DWORD req_flags = (uc.nScheme == 2 /* INTERNET_SCHEME_HTTPS */) ? (DWORD)WH_FLAG_SECURE : (DWORD)0;
        HANDLE hrq = wh_req(hc, (const WCHAR *)method.c_str(), (const WCHAR *)full_path.c_str(),
                            nullptr, nullptr, nullptr, req_flags);
        if (!hrq) {
            DWORD e = get_le ? get_le() : 12004;
            close_handles(hs, hc, nullptr);
            return (HRESULT)(0x80070000u | (e & 0xFFFFu));
        }

        if (wh_setopt) {
            if (ssl_ign != 0) {
                DWORD sf = (DWORD)ssl_ign;
                wh_setopt(hrq, WH_OPT_SECURITY_FLAGS, &sf, sizeof(sf));
            }
            DWORD rp = !redir ? WH_OPT_REDIRECT_NEVER : redir_to_http ? WH_OPT_REDIRECT_ALWAYS : WH_OPT_REDIRECT_NOT_TO_HTTP;
            wh_setopt(hrq, WH_OPT_REDIRECT_POLICY, &rp, sizeof(rp));
            if (DWORD on = 1 /* WINHTTP_ENABLE_SSL_REVOCATION */; revocation) wh_setopt(hrq, WH_OPT_ENABLE_FEATURE, &on, sizeof on);
            if (max_resp_hdr != 65536) {
                DWORD mrh = (DWORD)max_resp_hdr;
                wh_setopt(hrq, WH_OPT_MAX_RESP_HDR, &mrh, sizeof mrh);
            }
        }
        if (has_c && wh_setopt) {   /* no scheme named: nothing is sent before a 401 or 407, and then the best one that it offers */
            const DWORD opt = c_flags == 1 /* FOR_PROXY */ ? 0x1002 /* WINHTTP_OPTION_PROXY_USERNAME */ : 0x1000 /* WINHTTP_OPTION_USERNAME */;
            wh_setopt(hrq, opt, c_user.c_str(), (DWORD)c_user.size());
            wh_setopt(hrq, opt + 1 /* ..._PASSWORD */, c_pass.c_str(), (DWORD)c_pass.size());
        }
        if (wh_addh) {
            for (const auto &kv : hdrs) {
                std::u16string line = kv.first + u": " + kv.second + u"\r\n";
                wh_addh(hrq, (const WCHAR *)line.c_str(), (DWORD)line.size(), WH_ADDREQ_ADD | WH_ADDREQ_REPLACE);
            }
        }

        /* Publish refcounted handle set so Abort()/Open() never close handles mid-read or under mu_ */
        HttpHandleSet *hset = new (std::nothrow) HttpHandleSet(hs, hc, hrq);
        if (!hset) {
            close_handles(hs, hc, hrq);
            return E_OUTOFMEMORY;
        }
        guard.local_ref = hset; /* guard owns local ref */
        bool aborted = false;
        {
            tt::SysvScopedLock lk(mu_);
            if (gen_ != my_gen) {
                aborted = true;
            } else {
                hset->grab(); /* object owns second ref */
                active_handles_ = hset;
            }
        }
        if (aborted) return (HRESULT)0x800704C7; /* guard drops local_ref -> closes handles unlocked */

        BOOL ok = wh_send(hrq, nullptr, 0,
                          req_body.empty() ? nullptr : req_body.data(),
                          (DWORD)req_body.size(), (DWORD)req_body.size(), (DWORD_PTR)&insecure);
        if (ok) ok = wh_recv(hrq, nullptr);
        if (!ok) {
            DWORD e = get_le ? get_le() : 12002;
            if (e == 12175 /* ERROR_WINHTTP_SECURE_FAILURE */ && insecure)   /* 12157 and 12045 are recorded (q1440.whr.*) */
                e = insecure & 0x4 /* CERT_REVOKED */ ? 12170 : insecure & 0x1 /* CERT_REV_FAILED */ ? 12057 : insecure & 0x8 /* INVALID_CA */ ? 12045 : 12157 /* CHANNEL_ERROR */;
            return (HRESULT)(0x80070000u | (e & 0xFFFFu));
        }

        /* Query status code */
        DWORD status_code = 0, sz = sizeof(status_code);
        wh_qhdr(hrq, WH_QUERY_STATUS_CODE | WH_QUERY_FLAG_NUMBER, nullptr, &status_code, &sz, nullptr);

        /* Query status text */
        std::u16string st_text;
        DWORD st_bytes = 0;
        wh_qhdr(hrq, WH_QUERY_STATUS_TEXT, nullptr, nullptr, &st_bytes, nullptr);
        if (st_bytes > 0 && st_bytes <= 4096) {
            size_t wcap = (size_t)(st_bytes / sizeof(WCHAR)) + 2u;
            std::vector<WCHAR> buf;
            if (!tt::try_vec_grow(buf, wcap)) return E_OUTOFMEMORY;
            buf.assign(wcap, 0);
            if (wh_qhdr(hrq, WH_QUERY_STATUS_TEXT, nullptr, buf.data(), &st_bytes, nullptr)) {
                size_t wl = 0;
                while (wl < buf.size() && buf[wl]) wl++;
                if (!tt::try_str_reserve(st_text, wl)) return E_OUTOFMEMORY;
                st_text.assign((const char16_t *)buf.data(), wl);
            }
        }

        /* Query raw headers (strip HTTP status line for GetAllResponseHeaders parity) */
        std::u16string raw_hdrs_full;
        DWORD rh_bytes = 0;
        wh_qhdr(hrq, WH_QUERY_RAW_HEADERS_CRLF, nullptr, nullptr, &rh_bytes, nullptr);
        if (rh_bytes > 0) {
            size_t wcap = (size_t)(rh_bytes / sizeof(WCHAR)) + 2u;
            std::vector<WCHAR> buf;
            if (!tt::try_vec_grow(buf, wcap)) return E_OUTOFMEMORY;
            buf.assign(wcap, 0);
            if (wh_qhdr(hrq, WH_QUERY_RAW_HEADERS_CRLF, nullptr, buf.data(), &rh_bytes, nullptr)) {
                size_t wl = 0;
                while (wl < buf.size() && buf[wl]) wl++;
                if (!tt::try_str_reserve(raw_hdrs_full, wl)) return E_OUTOFMEMORY;
                raw_hdrs_full.assign((const char16_t *)buf.data(), wl);
            }
        }

        /* Read body with strict got <= avail clamp and fallible OOM-bounded growth */
        tt::TryBuf rbody_buf;
        constexpr size_t kRespChunk = 65536;
        auto rchunk = tt::try_make_unique<uint8_t[]>(kRespChunk);
        if (!rchunk) return E_OUTOFMEMORY;
        for (;;) {
            {
                tt::SysvScopedLock lk(mu_);
                if (gen_ != my_gen) return (HRESULT)0x800704C7;
            }
            DWORD avail = 0;
            if (!wh_qdata(hrq, &avail) || avail == 0) break;
            if (avail > kRespChunk) avail = (DWORD)kRespChunk;
            DWORD got = 0;
            if (!wh_read(hrq, rchunk.get(), avail, &got) || got == 0) break;
            if (got > avail) got = avail;
            if (!rbody_buf.append(rchunk.get(), got)) return E_OUTOFMEMORY;
        }
        std::vector<uint8_t> rbody;
        if (rbody_buf.size()) {
            if (!tt::try_alloc_probe(rbody_buf.size())) return E_OUTOFMEMORY;
            rbody.assign(reinterpret_cast<const uint8_t *>(rbody_buf.data()),
                         reinterpret_cast<const uint8_t *>(rbody_buf.data()) + rbody_buf.size());
        }

        std::vector<std::pair<std::u16string, std::u16string>> parsed_hdrs;
        parse_raw_headers(raw_hdrs_full, &parsed_hdrs);
        std::u16string hdrs_no_status = strip_status_line(raw_hdrs_full);

        HttpHandleSet *obj_ref = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            if (gen_ != my_gen) return (HRESULT)0x800704C7;
            obj_ref = active_handles_;
            active_handles_ = nullptr;
            status_ = (LONG)status_code;
            status_text_ = std::move(st_text);
            raw_headers_ = std::move(hdrs_no_status);
            resp_headers_ = std::move(parsed_hdrs);
            resp_body_ = std::move(rbody);
            state_ = ST_DONE;
            guard.committed = true;
        }
        if (obj_ref) obj_ref->drop();
        return S_OK;
    }

    HRESULT WINAPI get_Status(LONG *status) override
    {
        if (!status || !tt_mem_writable(status, sizeof(LONG))) return E_POINTER;
        bool done = false;
        LONG st = 0;
        {
            tt::ScopedLock lk(mu_);
            done = (state_ == ST_DONE);
            st = status_;
        }
        if (!done) { *status = 0; return WINHTTP_E_CANNOT_CALL_BEFORE_SEND_; }
        *status = st;
        return S_OK;
    }

    HRESULT WINAPI get_StatusText(BSTR *status) override
    {
        if (!status) return E_INVALIDARG;
        if (!tt_mem_writable(status, sizeof(BSTR))) return E_POINTER;
        *status = nullptr;
        std::u16string s;
        {
            tt::SysvScopedLock lk(mu_);
            if (state_ != ST_DONE) return WINHTTP_E_CANNOT_CALL_BEFORE_SEND_;
            s = status_text_;
        }
        return p123_poke_bstr(status, alloc_bstr_u16(s));
    }

    HRESULT WINAPI get_ResponseText(BSTR *body) override
    {
        if (!body) return E_INVALIDARG;
        BSTR nul = nullptr;
        if (!tt_probe_poke_copy(body, &nul, sizeof(nul))) return E_POINTER;
        std::vector<uint8_t> bytes;
        {
            tt::SysvScopedLock lk(mu_);
            if (state_ != ST_DONE) return WINHTTP_E_CANNOT_CALL_BEFORE_SEND_;
            if (!tt::try_vec_grow(bytes, resp_body_.size())) return E_OUTOFMEMORY;
            bytes.assign(resp_body_.begin(), resp_body_.end());
        }
        std::u16string u16;
        if (!tt_utf8_to_u16(bytes.data(), bytes.size(), u16)) return E_OUTOFMEMORY;
        return p123_poke_bstr(body, alloc_bstr_u16(u16));
    }

    HRESULT WINAPI get_ResponseBody(VARIANT *body) override
    {
        if (!body) return E_INVALIDARG;
        VARIANT empty; tt_VariantInit(&empty);
        if (!tt_probe_poke_copy(body, &empty, sizeof(empty))) return E_POINTER;
        std::vector<uint8_t> bytes;
        {
            tt::SysvScopedLock lk(mu_);
            if (state_ != ST_DONE) return WINHTTP_E_CANNOT_CALL_BEFORE_SEND_;
            if (!tt::try_vec_grow(bytes, resp_body_.size())) return E_OUTOFMEMORY;
            bytes.assign(resp_body_.begin(), resp_body_.end());
        }
        return bytes_to_safearray_variant(bytes, body);
    }

    HRESULT WINAPI get_ResponseStream(VARIANT *body) override
    {
        if (!body) return E_INVALIDARG;
        VARIANT empty; tt_VariantInit(&empty);
        if (!tt_probe_poke_copy(body, &empty, sizeof(empty))) return E_POINTER;
        std::vector<uint8_t> bytes;
        {
            tt::SysvScopedLock lk(mu_);
            if (state_ != ST_DONE) return WINHTTP_E_CANNOT_CALL_BEFORE_SEND_;
            if (!tt::try_vec_grow(bytes, resp_body_.size())) return E_OUTOFMEMORY;
            bytes.assign(resp_body_.begin(), resp_body_.end());
        }
        auto mk_stm  = reinterpret_cast<HRESULT (WINAPI *)(HANDLE, BOOL, void **)>(P123_API("ole32", "CreateStreamOnHGlobal"));
        if (!mk_stm) return E_UNEXPECTED_;
        void *stm = nullptr;
        if (bytes.empty()) {
            HRESULT hr = mk_stm(nullptr, TRUE, &stm);
            if (hr < 0) return hr;
        } else {
            HANDLE hg = tt_GlobalAlloc(0x0002 /* GMEM_MOVEABLE */, bytes.size());
            if (!hg) return E_OUTOFMEMORY;
            void *p = tt_GlobalLock(hg);
            if (!p) { tt_GlobalFree(hg); return E_OUTOFMEMORY; }
            memcpy(p, bytes.data(), bytes.size());
            tt_GlobalUnlock(hg);
            HRESULT hr = mk_stm(hg, TRUE, &stm);
            if (hr < 0) { tt_GlobalFree(hg); return hr; }
        }
        VARIANT v; tt_VariantInit(&v);
        v.vt = VT_UNKNOWN;
        v.punkVal = static_cast<IUnknown *>(stm);
        if (!tt_probe_poke_copy(body, &v, sizeof(v))) {
            tt::com_release_safe(static_cast<IUnknown *>(stm));
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI get_Option(LONG option, VARIANT *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(value);
        VARIANT out;
        tt_VariantInit(&out);
        std::u16string str_out;
        bool is_bstr = false;
        HRESULT hr = S_OK;
        {
            tt::SysvScopedLock lk(mu_);
            switch (option) {
            case WH_REQOPT_UserAgentString: str_out = user_agent_; is_bstr = true; break;
            case WH_REQOPT_URL: str_out = url_; is_bstr = true; break;
            case WH_REQOPT_URLCodePage: out.vt = VT_I4; out.lVal = url_codepage_; break;
            case WH_REQOPT_EscapePercentInURL: out.vt = VT_BOOL; out.boolVal = escape_percent_ ? VARIANT_TRUE : VARIANT_FALSE; break;
            case WH_REQOPT_SslErrorIgnoreFlags: out.vt = VT_I4; out.lVal = ssl_ignore_flags_; break;
            case WH_REQOPT_SelectCertificate: str_out = client_cert_; is_bstr = true; break;
            case WH_REQOPT_EnableRedirects: out.vt = VT_BOOL; out.boolVal = enable_redirects_ ? VARIANT_TRUE : VARIANT_FALSE; break;
            case WH_REQOPT_UrlEscapeDisable: out.vt = VT_BOOL; out.boolVal = escape_disable_ ? VARIANT_TRUE : VARIANT_FALSE; break;
            case WH_REQOPT_UrlEscapeDisableQuery: out.vt = VT_BOOL; out.boolVal = escape_disable_query_ ? VARIANT_TRUE : VARIANT_FALSE; break;
            case WH_REQOPT_SecureProtocols: hr = E_INVALIDARG; break; /* write-only: also after a put (q1440.whr.protocols.*) */
            case WH_REQOPT_EnableTracing: out.vt = VT_BOOL; out.boolVal = enable_tracing_ ? VARIANT_TRUE : VARIANT_FALSE; break;
            case WH_REQOPT_RevertImpersonationOverSsl: out.vt = VT_BOOL; out.boolVal = revert_impersonation_ ? VARIANT_TRUE : VARIANT_FALSE; break;
            case WH_REQOPT_EnableHttpsToHttpRedirects: out.vt = VT_BOOL; out.boolVal = https_to_http_redirects_ ? VARIANT_TRUE : VARIANT_FALSE; break;
            case WH_REQOPT_EnablePassportAuthentication: out.vt = VT_BOOL; out.boolVal = enable_passport_ ? VARIANT_TRUE : VARIANT_FALSE; break;
            case WH_REQOPT_MaxAutomaticRedirects: out.vt = VT_I4; out.lVal = max_redirects_; break;
            case WH_REQOPT_MaxResponseHeaderSize: out.vt = VT_I4; out.lVal = max_resp_header_sz_; break;
            case WH_REQOPT_MaxResponseDrainSize: out.vt = VT_I4; out.lVal = max_resp_drain_sz_; break;
            case WH_REQOPT_EnableHttp1_1: out.vt = VT_BOOL; out.boolVal = enable_http11_ ? VARIANT_TRUE : VARIANT_FALSE; break;
            case WH_REQOPT_EnableCertificateRevocationCheck: out.vt = VT_BOOL; out.boolVal = enable_crl_check_ ? VARIANT_TRUE : VARIANT_FALSE; break;
            case WH_REQOPT_RejectUserpwd: out.vt = VT_BOOL; out.boolVal = reject_userpwd_ ? VARIANT_TRUE : VARIANT_FALSE; break;
            default: hr = E_INVALIDARG; break;
            }
        }
        if (hr < 0) return hr;
        if (is_bstr) {
            out.vt = VT_BSTR;
            out.bstrVal = alloc_bstr_u16(str_out);
            if (!out.bstrVal) return E_OUTOFMEMORY;
        }
        if (!tt_probe_poke_copy(value, &out, sizeof(VARIANT))) {
            tt_VariantClear(&out);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI put_Option(LONG option, VARIANT value) override
    {
        if (option == WH_REQOPT_URL) return E_INVALIDARG; /* URL is read-only */
        tt::SelfPin pin(this);
        std::u16string s;
        LONG lv = 0;
        bool bv = false;
        switch (option) {
        case WH_REQOPT_UserAgentString:
        case WH_REQOPT_SelectCertificate:
            if (variant_to_bstr(value, &s) < 0) return E_INVALIDARG;
            break;
        case WH_REQOPT_URLCodePage:
            if (parse_url_codepage(value, &lv) < 0) return E_INVALIDARG;
            break;
        case WH_REQOPT_SslErrorIgnoreFlags:
            if (variant_to_long(value, &lv) < 0) return E_INVALIDARG;
            if ((lv & ~0x3300) != 0) return E_INVALIDARG;
            break;
        case WH_REQOPT_SecureProtocols:
            if (variant_to_long(value, &lv) < 0 || (lv & ~0x2AA8) /* SSL 2 to TLS 1.3, the client bits */) return E_INVALIDARG;
            break;
        case WH_REQOPT_MaxAutomaticRedirects:
        case WH_REQOPT_MaxResponseHeaderSize:
        case WH_REQOPT_MaxResponseDrainSize:
            if (variant_to_long(value, &lv) < 0) return E_INVALIDARG;
            break;
        case WH_REQOPT_EscapePercentInURL:
        case WH_REQOPT_EnableRedirects:
        case WH_REQOPT_UrlEscapeDisable:
        case WH_REQOPT_UrlEscapeDisableQuery:
        case WH_REQOPT_EnableTracing:
        case WH_REQOPT_RevertImpersonationOverSsl:
        case WH_REQOPT_EnableHttpsToHttpRedirects:
        case WH_REQOPT_EnablePassportAuthentication:
        case WH_REQOPT_EnableHttp1_1:
        case WH_REQOPT_EnableCertificateRevocationCheck:
        case WH_REQOPT_RejectUserpwd:
            if (variant_to_bool(value, &bv) < 0) return E_INVALIDARG;
            break;
        default:
            return E_INVALIDARG;
        }
        tt::SysvScopedLock lk(mu_);
        switch (option) {
        case WH_REQOPT_UserAgentString: user_agent_ = std::move(s); break;
        case WH_REQOPT_SelectCertificate: client_cert_ = std::move(s); break;
        case WH_REQOPT_URLCodePage: url_codepage_ = lv; break;
        case WH_REQOPT_SslErrorIgnoreFlags: ssl_ignore_flags_ = lv; break;
        case WH_REQOPT_SecureProtocols: secure_protocols_ = lv; protocols_set_ = true; break;
        case WH_REQOPT_MaxAutomaticRedirects: max_redirects_ = lv; break;
        case WH_REQOPT_MaxResponseHeaderSize: max_resp_header_sz_ = lv; break;
        case WH_REQOPT_MaxResponseDrainSize: max_resp_drain_sz_ = lv; break;
        case WH_REQOPT_EscapePercentInURL: escape_percent_ = bv; break;
        case WH_REQOPT_EnableRedirects: enable_redirects_ = bv; break;
        case WH_REQOPT_UrlEscapeDisable: escape_disable_ = bv; break;
        case WH_REQOPT_UrlEscapeDisableQuery: escape_disable_query_ = bv; break;
        case WH_REQOPT_EnableTracing: enable_tracing_ = bv; break;
        case WH_REQOPT_RevertImpersonationOverSsl: revert_impersonation_ = bv; break;
        case WH_REQOPT_EnableHttpsToHttpRedirects: https_to_http_redirects_ = bv; break;
        case WH_REQOPT_EnablePassportAuthentication: enable_passport_ = bv; break;
        case WH_REQOPT_EnableHttp1_1: enable_http11_ = bv; break;
        case WH_REQOPT_EnableCertificateRevocationCheck: enable_crl_check_ = bv; break;
        case WH_REQOPT_RejectUserpwd: reject_userpwd_ = bv; break;
        default: break;
        }
        return S_OK;
    }

    HRESULT WINAPI WaitForResponse(VARIANT, VARIANT_BOOL *succeeded) override
    {
        if (succeeded) {
            if (!tt_mem_writable(succeeded, sizeof(VARIANT_BOOL))) return E_POINTER;
            *succeeded = VARIANT_FALSE;
        }
        bool done = false;
        {
            tt::ScopedLock lk(mu_);
            done = (state_ == ST_DONE);
        }
        if (done) {
            if (succeeded) *succeeded = VARIANT_TRUE;
            return S_OK;
        }
        return WINHTTP_E_INVALID_STATE_;
    }

    HRESULT WINAPI Abort() override
    {
        HttpHandleSet *old_hs = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            gen_++;
            old_hs = active_handles_;
            active_handles_ = nullptr;
            state_ = ST_INIT;
            status_ = 0;
            status_text_.clear();
            raw_headers_.clear();
            resp_headers_.clear();
            resp_body_.clear();
        }
        if (old_hs) old_hs->drop();
        return S_OK;
    }

    HRESULT WINAPI SetTimeouts(LONG resolve_timeout, LONG connect_timeout, LONG send_timeout, LONG receive_timeout) override
    {
        if (resolve_timeout < -1 || connect_timeout < -1 || send_timeout < -1 || receive_timeout < -1)
            return E_INVALIDARG;
        tt::ScopedLock lk(mu_);
        resolve_to_ = resolve_timeout;
        connect_to_ = connect_timeout;
        send_to_    = send_timeout;
        recv_to_    = receive_timeout;
        return S_OK;
    }

    HRESULT WINAPI SetClientCertificate(BSTR certificate) override
    {
        std::u16string s;
        if (!safe_read_wstr(certificate, &s)) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        client_cert_ = std::move(s);
        return S_OK;
    }

    HRESULT WINAPI SetAutoLogonPolicy(LONG policy) override
    {
        if (policy < 0 || policy > 2) return E_INVALIDARG;
        tt::ScopedLock lk(mu_);
        autologon_policy_ = policy;
        return S_OK;
    }
};

/* ==================================================================
 * GROUP 3: dpnet — DirectPlay8ThreadPool (1 class)
 * ================================================================== */

struct IDirectPlay8ThreadPool_ : IUnknown {
    virtual HRESULT WINAPI Initialize(void *pvUserContext, void *pfn, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI Close(DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetThreadCount(DWORD dwProcessorNum, DWORD *pdwNumThreads, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI SetThreadCount(DWORD dwProcessorNum, DWORD dwNumThreads, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI DoWork(DWORD dwAllowedTimeSlice, DWORD dwFlags) = 0;
};

struct DPNMSG_CREATE_THREAD_ {
    DWORD dwSize;
    DWORD dwFlags;
    DWORD dwProcessorNum;
    void *pvUserContext;
};
struct DPNMSG_DESTROY_THREAD_ {
    DWORD dwSize;
    DWORD dwProcessorNum;
    void *pvUserContext;
};

struct DP8ThreadPoolState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    bool initialized = false;
    void *user_ctx = nullptr;
    HRESULT (WINAPI *handler)(void *, DWORD, void *) = nullptr;
    std::map<DWORD, DWORD> proc_threads;
    DWORD default_threads = 0;
    uint64_t work_calls = 0;
};

static DP8ThreadPoolState *g_dp8_tp_state = nullptr;
static WINAPI __attribute__((noinline, cold)) DP8ThreadPoolState *dp8_tp_state_init_slow()
{
    alignas(DP8ThreadPoolState) static unsigned char buf[sizeof(DP8ThreadPoolState)];
    static DP8ThreadPoolState *s = new (buf) DP8ThreadPoolState();
    __atomic_store_n(&g_dp8_tp_state, s, __ATOMIC_RELEASE);
    return s;
}
static inline DP8ThreadPoolState &dp8_tp_state()
{
    DP8ThreadPoolState *p = __atomic_load_n(&g_dp8_tp_state, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *dp8_tp_state_init_slow();
}

class DirectPlay8ThreadPoolObj final : public IDirectPlay8ThreadPool_ {
    LONG refs_ = 1;

    static constexpr DWORD kAllProcs = 0xFFFFFFFFu;
    static constexpr HRESULT DPNERR_NOTREADY_ = (HRESULT)0x80158540;
public:
    DirectPlay8ThreadPoolObj() = default;
    ~DirectPlay8ThreadPoolObj() = default;

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IDirectPlay8ThreadPool_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) tt_com_delete_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI Initialize(void *pvUserContext, void *pfn, DWORD dwFlags) override
    {
        if (dwFlags != 0) return DPNERR_INVALIDFLAGS_;
        if (!pfn) return DPNERR_INVALIDPARAM_;
        auto &st = dp8_tp_state();
        tt::SysvScopedLock lk(st.mu);
        if (st.initialized) return DPNERR_ALREADYINITIALIZED_;
        st.user_ctx = pvUserContext;
        st.handler = (HRESULT (WINAPI *)(void *, DWORD, void *))pfn;
        st.default_threads = 0;
        st.proc_threads.clear();
        st.initialized = true;
        return DPN_OK_;
    }
    HRESULT WINAPI Close(DWORD dwFlags) override
    {
        if (dwFlags != 0) return DPNERR_INVALIDFLAGS_;
        auto &st = dp8_tp_state();
        tt::Box<std::vector<std::pair<DWORD, DWORD>>> to_destroy;
        if (!to_destroy) return E_OUTOFMEMORY;
        void *uctx = nullptr;
        HRESULT (WINAPI *h)(void *, DWORD, void *) = nullptr;
        {
            tt::SysvScopedLock lk(st.mu);
            if (!st.initialized) return DPNERR_UNINITIALIZED_;
            if (!tt::try_vec_grow(*to_destroy, st.proc_threads.size() + 1u)) return E_OUTOFMEMORY;
            auto it0 = st.proc_threads.find(0u);
            DWORD p0 = (it0 != st.proc_threads.end()) ? it0->second : st.default_threads;
            if (p0 > 0) to_destroy->push_back({ 0u, p0 });
            for (const auto &kv : st.proc_threads) {
                if (kv.first != 0u && kv.second > 0) to_destroy->push_back({ kv.first, kv.second });
            }
            uctx = st.user_ctx;
            h = st.handler;
            st.initialized = false;
            st.user_ctx = nullptr;
            st.handler = nullptr;
            st.default_threads = 0;
            st.proc_threads.clear();
        }
        if (h && tt_code_callable((const void *)h)) {
            tt::AppCall app;
            for (const auto &kv : *to_destroy) {
                for (DWORD i = 0; i < kv.second; i++) {
                    DPNMSG_DESTROY_THREAD_ msg = { sizeof(msg), kv.first, uctx };
                    h(uctx, 0xFFFF0018u /* DPN_MSGID_DESTROY_THREAD */, &msg);
                }
            }
        }
        return DPN_OK_;
    }
    HRESULT WINAPI GetThreadCount(DWORD dwProcessorNum, DWORD *pdwNumThreads, DWORD dwFlags) override
    {
        if (!pdwNumThreads || !tt_mem_writable(pdwNumThreads, sizeof(DWORD))) return DPNERR_INVALIDPOINTER_;
        if (dwFlags != 0) return DPNERR_INVALIDFLAGS_;
        auto &st = dp8_tp_state();
        bool init = false;
        DWORD threads = 0;
        {
            tt::ScopedLock lk(st.mu);
            init = st.initialized;
            if (init) {
                if (dwProcessorNum == kAllProcs) {
                    threads = st.default_threads;
                } else {
                    auto it = st.proc_threads.find(dwProcessorNum);
                    threads = (it != st.proc_threads.end()) ? it->second : st.default_threads;
                }
            }
        }
        if (!init) return DPNERR_UNINITIALIZED_;
        *pdwNumThreads = threads;
        return DPN_OK_;
    }
    HRESULT WINAPI SetThreadCount(DWORD dwProcessorNum, DWORD dwNumThreads, DWORD dwFlags) override
    {
        if (dwFlags != 0) return DPNERR_INVALIDFLAGS_;
        auto &st = dp8_tp_state();
        struct Delta { DWORD proc_id; DWORD old_n; DWORD new_n; };
        tt::Box<std::vector<Delta>> deltas;
        if (!deltas) return E_OUTOFMEMORY;
        void *uctx = nullptr;
        HRESULT (WINAPI *h)(void *, DWORD, void *) = nullptr;
        {
            tt::SysvScopedLock lk(st.mu);
            if (!st.initialized) return DPNERR_UNINITIALIZED_;
            if (dwProcessorNum == kAllProcs) {
                if (!tt::try_vec_grow(*deltas, st.proc_threads.size() + 1u)) return E_OUTOFMEMORY;
                auto it0 = st.proc_threads.find(0u);
                DWORD p0 = (it0 != st.proc_threads.end()) ? it0->second : st.default_threads;
                deltas->push_back({ 0u, p0, dwNumThreads });
                for (const auto &kv : st.proc_threads) {
                    if (kv.first != 0u) deltas->push_back({ kv.first, kv.second, dwNumThreads });
                }
                st.default_threads = dwNumThreads;
                st.proc_threads.clear();
            } else {
                if (!tt::try_vec_grow(*deltas, deltas->size() + 1u)) return E_OUTOFMEMORY;
                auto it = st.proc_threads.find(dwProcessorNum);
                DWORD old_n = (it != st.proc_threads.end()) ? it->second : st.default_threads;
                if (it != st.proc_threads.end()) {
                    it->second = dwNumThreads;
                } else {
                    if (!tt::try_alloc_probe(sizeof(decltype(st.proc_threads)::value_type) + sizeof(void *) * 4u + 64u))
                        return E_OUTOFMEMORY;
                    st.proc_threads.emplace(dwProcessorNum, dwNumThreads);
                }
                deltas->push_back({ dwProcessorNum, old_n, dwNumThreads });
            }
            uctx = st.user_ctx;
            h = st.handler;
        }
        if (h && tt_code_callable((const void *)h)) {
            tt::AppCall app;
            for (const auto &d : *deltas) {
                if (d.new_n > d.old_n) {
                    for (DWORD i = d.old_n; i < d.new_n; i++) {
                        DPNMSG_CREATE_THREAD_ msg = { sizeof(msg), 0, d.proc_id, uctx };
                        h(uctx, 0xFFFF0017u /* DPN_MSGID_CREATE_THREAD */, &msg);
                    }
                } else if (d.new_n < d.old_n) {
                    for (DWORD i = d.new_n; i < d.old_n; i++) {
                        DPNMSG_DESTROY_THREAD_ msg = { sizeof(msg), d.proc_id, uctx };
                        h(uctx, 0xFFFF0018u /* DPN_MSGID_DESTROY_THREAD */, &msg);
                    }
                }
            }
        }
        return DPN_OK_;
    }
    HRESULT WINAPI DoWork(DWORD dwAllowedTimeSlice, DWORD dwFlags) override
    {
        (void)dwAllowedTimeSlice;
        if (dwFlags != 0) return DPNERR_INVALIDFLAGS_;
        auto &st = dp8_tp_state();
        tt::SysvScopedLock lk(st.mu);
        if (!st.initialized) return DPNERR_UNINITIALIZED_;
        if (st.default_threads > 0) return DPNERR_NOTREADY_;
        for (const auto &kv : st.proc_threads)
            if (kv.second > 0) return DPNERR_NOTREADY_;
        st.work_calls++;
        return DPN_OK_;
    }
};

/* ==================================================================
 * GROUP 4: msxml — XMLDocument (1 class: legacy IE4 MSXML 1.0)
 * ================================================================== */

struct IXMLElement_;
struct IXMLElementCollection_;

struct IXMLElementCollection_ : IDispatch {
    virtual HRESULT WINAPI put_length(LONG v) = 0;
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
    virtual HRESULT WINAPI get__newEnum(IUnknown **ppUnk) = 0;
    virtual HRESULT WINAPI item(VARIANT var1, VARIANT var2, IDispatch **ppDisp) = 0;
};

struct IXMLElement_ : IDispatch {
    virtual HRESULT WINAPI get_tagName(BSTR *p) = 0;
    virtual HRESULT WINAPI put_tagName(BSTR p) = 0;
    virtual HRESULT WINAPI get_parent(IXMLElement_ **parent) = 0;
    virtual HRESULT WINAPI setAttribute(BSTR strPropertyName, VARIANT PropertyValue) = 0;
    virtual HRESULT WINAPI getAttribute(BSTR strPropertyName, VARIANT *PropertyValue) = 0;
    virtual HRESULT WINAPI removeAttribute(BSTR strPropertyName) = 0;
    virtual HRESULT WINAPI get_children(IXMLElementCollection_ **p) = 0;
    virtual HRESULT WINAPI get_type(LONG *p) = 0;
    virtual HRESULT WINAPI get_text(BSTR *p) = 0;
    virtual HRESULT WINAPI put_text(BSTR p) = 0;
    virtual HRESULT WINAPI addChild(IXMLElement_ *pChildElem, LONG lIndex, LONG lreserved) = 0;
    virtual HRESULT WINAPI removeChild(IXMLElement_ *pChildElem) = 0;
};

struct IXMLDocument_ : IDispatch {
    virtual HRESULT WINAPI get_root(IXMLElement_ **p) = 0;
    virtual HRESULT WINAPI get_fileSize(BSTR *p) = 0;
    virtual HRESULT WINAPI get_fileModifiedDate(BSTR *p) = 0;
    virtual HRESULT WINAPI get_fileUpdatedDate(BSTR *p) = 0;
    virtual HRESULT WINAPI get_URL(BSTR *p) = 0;
    virtual HRESULT WINAPI put_URL(BSTR p) = 0;
    virtual HRESULT WINAPI get_mimeType(BSTR *p) = 0;
    virtual HRESULT WINAPI get_readyState(LONG *p) = 0;
    virtual HRESULT WINAPI get_charset(BSTR *p) = 0;
    virtual HRESULT WINAPI put_charset(BSTR p) = 0;
    virtual HRESULT WINAPI get_version(BSTR *p) = 0;
    virtual HRESULT WINAPI get_doctype(BSTR *p) = 0;
    virtual HRESULT WINAPI get_dtdURL(BSTR *p) = 0;
    virtual HRESULT WINAPI createElement(VARIANT vType, VARIANT var1, IXMLElement_ **ppElem) = 0;
};

struct IXMLAttribute_ : IDispatch {
    virtual HRESULT WINAPI get_name(BSTR *p) = 0;
    virtual HRESULT WINAPI get_value(BSTR *p) = 0;
};

struct IXMLElement2_ : IDispatch {
    virtual HRESULT WINAPI get_tagName(BSTR *p) = 0;
    virtual HRESULT WINAPI put_tagName(BSTR p) = 0;
    virtual HRESULT WINAPI get_parent(IXMLElement2_ **ppParent) = 0;
    virtual HRESULT WINAPI setAttribute(BSTR strPropertyName, VARIANT PropertyValue) = 0;
    virtual HRESULT WINAPI getAttribute(BSTR strPropertyName, VARIANT *PropertyValue) = 0;
    virtual HRESULT WINAPI removeAttribute(BSTR strPropertyName) = 0;
    virtual HRESULT WINAPI get_children(IXMLElementCollection_ **pp) = 0;
    virtual HRESULT WINAPI get_type(LONG *plType) = 0;
    virtual HRESULT WINAPI get_text(BSTR *p) = 0;
    virtual HRESULT WINAPI put_text(BSTR p) = 0;
    virtual HRESULT WINAPI addChild(IXMLElement2_ *pChildElem, LONG lIndex, LONG lReserved) = 0;
    virtual HRESULT WINAPI removeChild(IXMLElement2_ *pChildElem) = 0;
    virtual HRESULT WINAPI get_attributes(IXMLElementCollection_ **pp) = 0;
};

struct IXMLDocument2_ : IDispatch {
    virtual HRESULT WINAPI get_root(IXMLElement2_ **p) = 0;
    virtual HRESULT WINAPI get_fileSize(BSTR *p) = 0;
    virtual HRESULT WINAPI get_fileModifiedDate(BSTR *p) = 0;
    virtual HRESULT WINAPI get_fileUpdatedDate(BSTR *p) = 0;
    virtual HRESULT WINAPI get_URL(BSTR *p) = 0;
    virtual HRESULT WINAPI put_URL(BSTR p) = 0;
    virtual HRESULT WINAPI get_mimeType(BSTR *p) = 0;
    virtual HRESULT WINAPI get_readyState(LONG *pl) = 0;
    virtual HRESULT WINAPI get_charset(BSTR *p) = 0;
    virtual HRESULT WINAPI put_charset(BSTR p) = 0;
    virtual HRESULT WINAPI get_version(BSTR *p) = 0;
    virtual HRESULT WINAPI get_doctype(BSTR *p) = 0;
    virtual HRESULT WINAPI get_dtdURL(BSTR *p) = 0;
    virtual HRESULT WINAPI createElement(VARIANT vType, VARIANT var, IXMLElement2_ **ppElem) = 0;
    virtual HRESULT WINAPI get_async(VARIANT_BOOL *pf) = 0;
    virtual HRESULT WINAPI put_async(VARIANT_BOOL f) = 0;
};

using SimpleXmlTypeInfoObj = SimpleDispTypeInfoObj;

static const DispNameEntry kXmlDocMembers[] = {
    { "root", 0x10065 }, { "fileSize", 0x10066 }, { "fileModifiedDate", 0x10067 },
    { "fileUpdatedDate", 0x10068 }, { "URL", 0x10069 }, { "mimeType", 0x1006A },
    { "readyState", 0x1006B }, { "createElement", 0x1006C }, { "charset", 0x1006D },
    { "version", 0x1006E }, { "doctype", 0x1006F }, { "dtdURL", 0x10070 }, { "async", 0x10071 },
};
static const DispNameEntry kXmlElemMembers[] = {
    { "tagName", 0x100C9 }, { "parent", 0x100CA }, { "setAttribute", 0x100CB },
    { "getAttribute", 0x100CC }, { "removeAttribute", 0x100CD }, { "children", 0x100CE },
    { "type", 0x100CF }, { "text", 0x100D0 },
};

static std::u16string ascii_upper_u16(const std::u16string &s) { return tt_u16_ascii_upper(s); }

class XmlAttrObj final : public IXMLAttribute_ {
    LONG refs_ = 1;
    std::u16string name_, val_;
    static const DispNameEntry *attr_names(size_t *n)
    {
        static const DispNameEntry kNames[] = { { "name", 1 }, { "value", 2 } };
        *n = 2;
        return kNames;
    }
public:
    XmlAttrObj(std::u16string name, std::u16string val) : name_(std::move(name)), val_(std::move(val)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IDispatch_, &IID_IXMLAttribute_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) tt_com_delete_ms(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        size_t cnt = 0; const DispNameEntry *t = attr_names(&cnt);
        return make_p123_typeinfo(i, ti, IID_IXMLAttribute_, t, cnt, "IXMLAttribute");
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        size_t cnt = 0; const DispNameEntry *t = attr_names(&cnt);
        return dispatch_get_ids(t, cnt, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }
    HRESULT WINAPI get_name(BSTR *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        return p123_poke_bstr(p, alloc_bstr_u16(name_));
    }
    HRESULT WINAPI get_value(BSTR *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        return p123_poke_bstr(p, alloc_bstr_u16(val_));
    }
};

struct IPersistStreamInit_ : IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(IUnknown *pStm) = 0;
    virtual HRESULT WINAPI Save(IUnknown *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) = 0;
    virtual HRESULT WINAPI InitNew() = 0;
};

struct IPersistMoniker_ : IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(BOOL fFullyAvailable, IUnknown *pimkName, IUnknown *pibc, DWORD grfMode) = 0;
    virtual HRESULT WINAPI Save(IUnknown *pimkName, IUnknown *pbc, BOOL fRemember) = 0;
    virtual HRESULT WINAPI SaveCompleted(IUnknown *pimkName, IUnknown *pibc) = 0;
    virtual HRESULT WINAPI GetCurMoniker(IUnknown **ppimkName) = 0;
};

struct XML_ERROR_ {
    UINT _nLine;
    BSTR _pchBuf;
    UINT _cchBuf;
    UINT _ich;
    BSTR _pszFound;
    BSTR _pszExpected;
    DWORD _reserved1;
    DWORD _reserved2;
};

struct IXMLError_ : IUnknown {
    virtual HRESULT WINAPI GetErrorInfo(XML_ERROR_ *pErrorReturn) = 0;
};

struct XmlNode : std::enable_shared_from_this<XmlNode> {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    LONG type = 0; /* XMLELEMTYPE_ELEMENT */
    std::u16string tag;
    std::u16string text;
    std::map<std::u16string, std::u16string> attrs;
    std::vector<std::u16string> attr_order;
    std::weak_ptr<XmlNode> parent;
    std::vector<std::shared_ptr<XmlNode>> children;

    XmlNode(LONG t, std::u16string tg) : type(t), tag(std::move(tg)) {}
    ~XmlNode()
    {
        if (!children.empty()) {
            std::vector<std::shared_ptr<XmlNode>> work;
            work.swap(children);
            while (!work.empty()) {
                std::shared_ptr<XmlNode> n = std::move(work.back());
                work.pop_back();
                if (n && n.use_count() == 1 && !n->children.empty()) {
                    std::vector<std::shared_ptr<XmlNode>> kids;
                    kids.swap(n->children);
                    if (tt::try_vec_grow(work, work.size() + kids.size())) {
                        for (auto &k : kids) work.push_back(std::move(k));
                    } else {
                        n->children.swap(kids);
                    }
                }
            }
        }
        pthread_mutex_destroy(&mu);
    }

    std::vector<std::shared_ptr<XmlNode>> snapshot_children()
    {
        tt::SysvScopedLock lk(mu);
        std::vector<std::shared_ptr<XmlNode>> out;
        if (!tt::try_vec_grow(out, children.size())) return {};
        out = children;
        return out;
    }
    static bool u16_ascii_ieq(const std::u16string &a, const std::u16string &b) noexcept
    {
        if (a.size() != b.size()) return false;
        for (size_t i = 0; i < a.size(); ++i) {
            char16_t ca = a[i], cb = b[i];
            if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca + 32);
            if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb + 32);
            if (ca != cb) return false;
        }
        return true;
    }
    std::vector<std::pair<std::u16string, std::u16string>> snapshot_attrs()
    {
        std::vector<std::pair<std::u16string, std::u16string>> out;
        {
            tt::SysvScopedLock lk(mu);
            if (!tt::try_vec_grow(out, attr_order.size())) return {};
            for (const auto &k : attr_order) {
                auto it = attrs.find(k);
                if (it != attrs.end()) {
                    std::u16string ks, vs;
                    if (!tt::try_str_reserve(ks, it->first.size()) ||
                        !tt::try_str_reserve(vs, it->second.size()))
                        return {};
                    ks = it->first;
                    vs = it->second;
                    out.emplace_back(std::move(ks), std::move(vs));
                }
            }
        }
        for (auto &kv : out) kv.first = ascii_upper_u16(kv.first);
        return out;
    }
    std::u16string tag_copy()
    {
        std::u16string out;
        tt::SysvScopedLock lk(mu);
        if (!tt::try_str_reserve(out, tag.size())) return {};
        out = tag;
        return out;
    }
    bool has_ancestor(const XmlNode *candidate)
    {
        std::shared_ptr<XmlNode> cur = shared_from_this();
        std::shared_ptr<XmlNode> slow = cur;
        bool step_slow = false;
        while (cur) {
            if (cur.get() == candidate) return true;
            std::shared_ptr<XmlNode> next;
            { tt::SysvScopedLock lk(cur->mu); next = cur->parent.lock(); }
            cur = std::move(next);
            if (step_slow && slow) {
                std::shared_ptr<XmlNode> snext;
                { tt::SysvScopedLock lk(slow->mu); snext = slow->parent.lock(); }
                slow = std::move(snext);
            }
            step_slow = !step_slow;
            if (cur && slow && cur.get() == slow.get()) return true;
        }
        return false;
    }
    void set_text_direct(const std::u16string &t)
    {
        std::u16string copy;
        if (!tt::try_str_reserve(copy, t.size())) return;
        copy = t;
        tt::SysvScopedLock lk(mu);
        text = std::move(copy);
    }
    void set_attr_direct(const std::u16string &k, const std::u16string &v)
    {
        std::u16string kc1, kc2, vc;
        if (!tt::try_str_reserve(kc1, k.size()) ||
            !tt::try_str_reserve(kc2, k.size()) ||
            !tt::try_str_reserve(vc, v.size()))
            return;
        kc1 = k;
        kc2 = k;
        vc = v;
        tt::SysvScopedLock lk(mu);
        auto it = attrs.find(kc1);
        if (it != attrs.end()) {
            it->second = std::move(vc);
            return;
        }
        if (!tt::try_vec_grow(attr_order, attr_order.size() + 1u)) return;
        if (!tt::try_alloc_probe(sizeof(decltype(attrs)::value_type) + sizeof(void *) * 4u + 64u)) return;
        attr_order.push_back(std::move(kc1));
        attrs.emplace(std::move(kc2), std::move(vc));
    }
    void append_child_node(const std::shared_ptr<XmlNode> &c)
    {
        if (!c) return;
        {
            tt::SysvScopedLock lk(mu);
            if (!tt::try_vec_grow(children, children.size() + 1u)) return;
            children.push_back(c);
        }
        tt::SysvScopedLock clk(c->mu);
        c->parent = shared_from_this();
    }
    void remove_child_node(const std::shared_ptr<XmlNode> &c)
    {
        bool found = false;
        {
            tt::SysvScopedLock lk(mu);
            for (auto it = children.begin(); it != children.end(); ++it) {
                if (*it == c) { children.erase(it); found = true; break; }
            }
        }
        if (found && c) {
            tt::SysvScopedLock clk(c->mu);
            if (c->parent.lock().get() == this) c->parent.reset();
        }
    }
};

static void collect_xml_text(const std::shared_ptr<XmlNode> &root, std::u16string *out)
{
    if (!root) return;
    std::vector<std::shared_ptr<XmlNode>> stk;
    std::unordered_set<const XmlNode *> visited;
    if (!tt::try_vec_grow(stk, 1)) return;
    stk.push_back(root);
    while (!stk.empty()) {
        std::shared_ptr<XmlNode> n = std::move(stk.back());
        stk.pop_back();
        if (!n || visited.count(n.get())) continue;
        if (!tt::try_hash_insert_probe(visited)) return;
        visited.insert(n.get());
        std::u16string own;
        std::vector<std::shared_ptr<XmlNode>> kids;
        {
            tt::SysvScopedLock lk(n->mu);
            if (!tt::try_str_reserve(own, n->text.size()) ||
                !tt::try_vec_grow(kids, n->children.size()))
                return;
            own = n->text;
            kids = n->children;
        }
        if (!own.empty()) *out += own;
        if (!kids.empty()) {
            if (!tt::try_vec_grow(stk, stk.size() + kids.size())) return;
            for (size_t i = kids.size(); i-- > 0; ) stk.push_back(std::move(kids[i]));
        }
    }
}

static void serialize_xml_node(const std::shared_ptr<XmlNode> &root, std::string *out)
{
    if (!root) return;
    struct Frame {
        std::shared_ptr<XmlNode> node;
        std::string close_tag;
    };
    std::vector<Frame> stk;
    std::unordered_set<const XmlNode *> visited;
    if (!tt::try_vec_grow(stk, 1)) return;
    stk.push_back({ root, {} });
    while (!stk.empty()) {
        Frame f = std::move(stk.back());
        stk.pop_back();
        if (!f.node) {
            *out += f.close_tag;
            continue;
        }
        if (visited.count(f.node.get())) continue;
        if (!tt::try_hash_insert_probe(visited)) return;
        visited.insert(f.node.get());
        LONG ty = 0;
        std::u16string tag, txt;
        std::vector<std::pair<std::u16string, std::u16string>> attrs;
        std::vector<std::shared_ptr<XmlNode>> kids;
        {
            tt::SysvScopedLock lk(f.node->mu);
            ty = f.node->type;
            if (!tt::try_str_reserve(tag, f.node->tag.size()) ||
                !tt::try_str_reserve(txt, f.node->text.size()) ||
                !tt::try_vec_grow(attrs, f.node->attr_order.size()) ||
                !tt::try_vec_grow(kids, f.node->children.size()))
                return;
            tag = f.node->tag;
            txt = f.node->text;
            for (const auto &k : f.node->attr_order) {
                auto it = f.node->attrs.find(k);
                if (it != f.node->attrs.end()) {
                    std::u16string ak, av;
                    if (!tt::try_str_reserve(ak, it->first.size()) ||
                        !tt::try_str_reserve(av, it->second.size()))
                        return;
                    ak = it->first;
                    av = it->second;
                    attrs.emplace_back(std::move(ak), std::move(av));
                }
            }
            kids = f.node->children;
        }
        if (ty == 1 /* TEXT */) {
            *out += tt_u16_to_utf8(txt);
        } else if (ty == 2 /* COMMENT */) {
            *out += "<!--"; *out += tt_u16_to_utf8(txt); *out += "-->";
        } else if (ty == 0 /* ELEMENT */) {
            std::string t8 = tag.empty() ? std::string("elem") : tt_u16_to_utf8(tag);
            *out += "<" + t8;
            for (const auto &kv : attrs) *out += " " + tt_u16_to_utf8(kv.first) + "=\"" + tt_u16_to_utf8(kv.second) + "\"";
            if (kids.empty()) {
                *out += "/>";
            } else {
                *out += ">";
                if (!tt::try_vec_grow(stk, stk.size() + kids.size() + 1)) {
                    *out += "</" + t8 + ">";
                    return;
                }
                stk.push_back({ nullptr, "</" + t8 + ">" });
                for (size_t i = kids.size(); i-- > 0; ) stk.push_back({ std::move(kids[i]), {} });
            }
        }
    }
}

class XmlElemObj;
class XmlAttrCollectionObj;

class XmlNodeEnumObj final : public IEnumVARIANT_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::shared_ptr<XmlNode> parent_;
    size_t pos_ = 0;
public:
    XmlNodeEnumObj(std::shared_ptr<XmlNode> parent, size_t pos = 0) : parent_(std::move(parent)), pos_(pos) {}
    ~XmlNodeEnumObj() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IEnumVARIANT_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) tt_com_delete_ms(this); return (ULONG)r; }
    HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pFetched) override;
    HRESULT WINAPI Skip(ULONG celt) override
    {
        size_t sz = parent_ ? parent_->snapshot_children().size() : 0;
        tt::SysvScopedLock lk(mu_);
        if (pos_ >= sz || (size_t)celt > sz - pos_) { pos_ = sz; return S_FALSE; }
        pos_ += celt;
        return S_OK;
    }
    HRESULT WINAPI Reset() override { tt::ScopedLock lk(mu_); pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumVARIANT_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
        *ppEnum = nullptr;
        size_t p = 0;
        { tt::ScopedLock lk(mu_); p = pos_; }
        auto *en = new (std::nothrow) XmlNodeEnumObj(parent_, p);
        if (!en) return E_OUTOFMEMORY;
        *ppEnum = en;
        return S_OK;
    }
};

class XmlElemCollectionObj final : public IXMLElementCollection_ {
    struct EnumTearOff final : IEnumVARIANT_ {
        XmlElemCollectionObj *owner_;
        pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
        size_t pos_ = 0;
        explicit EnumTearOff(XmlElemCollectionObj *o) : owner_(o) {}
        ~EnumTearOff() { pthread_mutex_destroy(&mu_); }
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pFetched) override;
        HRESULT WINAPI Skip(ULONG celt) override;
        HRESULT WINAPI Reset() override { tt::ScopedLock lk(mu_); pos_ = 0; return S_OK; }
        HRESULT WINAPI Clone(IEnumVARIANT_ **ppEnum) override;
    };

    LONG refs_ = 1;
    std::shared_ptr<XmlNode> parent_;
    EnumTearOff enum_{ this };
public:
    explicit XmlElemCollectionObj(std::shared_ptr<XmlNode> parent) : parent_(std::move(parent)) {}
    ~XmlElemCollectionObj() = default;

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IDispatch_ || *piid == IID_IXMLElementCollection_) {
            AddRef(); *out = static_cast<IXMLElementCollection_ *>(this); return S_OK;
        }
        if (*piid == IID_IEnumVARIANT_) {
            AddRef(); *out = static_cast<IEnumVARIANT_ *>(&enum_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) tt_com_delete_ms(this);
        return (ULONG)r;
    }
    static const DispNameEntry *col_names(size_t *n)
    {
        static const DispNameEntry kNames[] = { { "length", 1 }, { "item", 0 } };
        *n = 2;
        return kNames;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 1; return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        size_t cnt = 0; const DispNameEntry *t = col_names(&cnt);
        return make_p123_typeinfo(i, ti, IID_IXMLElementCollection_, t, cnt, "IXMLElementCollection");
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        size_t cnt = 0; const DispNameEntry *t = col_names(&cnt);
        return dispatch_get_ids(t, cnt, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD, DISPPARAMS *p, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        DISPPARAMS dp{};
        VARIANT args[4]{};
        if (!snapshot_dispparams(p, &dp, args, 4)) return E_INVALIDARG;
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) { VARIANT empty; tt_VariantInit(&empty); if (!tt_probe_poke_copy(res, &empty, sizeof(empty))) return E_POINTER; }
        tt::SelfPin pin(this);
        if (id == 1) {
            LONG len = 0;
            HRESULT hr = get_length(&len);
            if (hr >= 0) { HRESULT phr = p123_publish_i4(res, len); if (phr < 0) return phr; }
            return hr;
        }
        if (id == 0 && dp.cArgs >= 1) {
            VARIANT v1, v2;
            tt_VariantInit(&v1);
            tt_VariantInit(&v2);
            if (!peek_dp_arg(dp, args, 4, dp.cArgs - 1, &v1)) return E_INVALIDARG;
            if (dp.cArgs >= 2 && !peek_dp_arg(dp, args, 4, dp.cArgs - 2, &v2)) return E_INVALIDARG;
            IDispatch *d = nullptr;
            HRESULT hr = item(v1, v2, &d);
            if (hr >= 0) { HRESULT phr = p123_publish_disp(res, d); if (phr < 0) return phr; } else if (d) d->Release();
            return hr;
        }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI put_length(LONG) override { return E_FAIL; }
    HRESULT WINAPI get_length(LONG *p) override;
    HRESULT WINAPI get__newEnum(IUnknown **ppUnk) override;
    HRESULT WINAPI item(VARIANT var1, VARIANT var2, IDispatch **ppDisp) override;
};

class XmlElemObj final : public IXMLElement_ {
    struct Elem2TearOff final : IXMLElement2_ {
        XmlElemObj *o_;
        explicit Elem2TearOff(XmlElemObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = nullptr;
            const GUID *piid = tt_refiid_ptr(iid);
            if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
            if (*piid == IID_IDispatch_ || *piid == IID_IXMLElement2_) {
                o_->AddRef(); *out = static_cast<IXMLElement2_ *>(this); return S_OK;
            }
            return o_->QueryInterface(iid, out);
        }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
        {
            if (!ti || !tt_mem_writable(ti, sizeof(void *))) return E_POINTER;
            *ti = nullptr;
            if (i != 0) return DISP_E_BADINDEX;
            return p123_poke_com(ti, new (std::nothrow) SimpleXmlTypeInfoObj(IID_IXMLElement2_, kXmlElemMembers, sizeof(kXmlElemMembers) / sizeof(kXmlElemMembers[0])));
        }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *id) override { return o_->GetIDsOfNames(r, n, c, l, id); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *ae) override { return o_->Invoke(id, r, l, f, p, res, e, ae); }
        HRESULT WINAPI get_tagName(BSTR *p) override { return o_->get_tagName(p); }
        HRESULT WINAPI put_tagName(BSTR p) override { return o_->put_tagName(p); }
        HRESULT WINAPI get_parent(IXMLElement2_ **ppParent) override
        {
            if (!ppParent) return E_INVALIDARG;
            if (!tt_mem_writable(ppParent, sizeof(void *))) return E_POINTER;
            *ppParent = nullptr;
            IXMLElement_ *p1 = nullptr;
            HRESULT hr = o_->get_parent(&p1);
            if (hr != S_OK || !p1) return hr;
            hr = p1->QueryInterface(IID_IXMLElement2_, reinterpret_cast<void **>(ppParent));
            p1->Release();
            return hr;
        }
        HRESULT WINAPI setAttribute(BSTR n, VARIANT v) override { return o_->setAttribute(n, v); }
        HRESULT WINAPI getAttribute(BSTR n, VARIANT *v) override { return o_->getAttribute(n, v); }
        HRESULT WINAPI removeAttribute(BSTR n) override { return o_->removeAttribute(n); }
        HRESULT WINAPI get_children(IXMLElementCollection_ **pp) override { return o_->get_children(pp); }
        HRESULT WINAPI get_type(LONG *p) override { return o_->get_type(p); }
        HRESULT WINAPI get_text(BSTR *p) override { return o_->get_text(p); }
        HRESULT WINAPI put_text(BSTR p) override { return o_->put_text(p); }
        HRESULT WINAPI addChild(IXMLElement2_ *c, LONG idx, LONG res) override
        {
            if (!tt_probe_com_iface(c, 3, true)) return E_INVALIDARG;
            tt::SelfPin pin(o_);
            IXMLElement_ *c1 = nullptr;
            HRESULT qhr = p123_qi_guest(c, IID_IXMLElement_, &c1);
            if (qhr < 0 || !c1 || !tt_probe_com_iface(c1, 3, true)) return E_INVALIDARG;
            HRESULT hr = o_->addChild(c1, idx, res);
            tt::com_release_safe(c1);
            return hr;
        }
        HRESULT WINAPI removeChild(IXMLElement2_ *c) override
        {
            if (!tt_probe_com_iface(c, 3, true)) return E_INVALIDARG;
            tt::SelfPin pin(o_);
            IXMLElement_ *c1 = nullptr;
            HRESULT qhr = p123_qi_guest(c, IID_IXMLElement_, &c1);
            if (qhr < 0 || !c1 || !tt_probe_com_iface(c1, 3, true)) return E_INVALIDARG;
            HRESULT hr = o_->removeChild(c1);
            tt::com_release_safe(c1);
            return hr;
        }
        HRESULT WINAPI get_attributes(IXMLElementCollection_ **pp) override;
    };

    LONG refs_ = 1;
    std::shared_ptr<XmlNode> node_;
    Elem2TearOff elem2_{ this };
public:
    explicit XmlElemObj(std::shared_ptr<XmlNode> n) : node_(std::move(n))
    {
        auto &lm = LiveComMap<XmlElemObj>::instance();
        lm.add(static_cast<IXMLElement_ *>(this), this);
        lm.add(static_cast<IXMLElement2_ *>(&elem2_), this);
    }
    ~XmlElemObj()
    {
        auto &lm = LiveComMap<XmlElemObj>::instance();
        lm.remove(static_cast<IXMLElement_ *>(this));
        lm.remove(static_cast<IXMLElement2_ *>(&elem2_));
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    std::shared_ptr<XmlNode> node() const { return node_; }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IDispatch_ || *piid == IID_IXMLElement_) {
            AddRef(); *out = static_cast<IXMLElement_ *>(this); return S_OK;
        }
        if (*piid == IID_IXMLElement2_) {
            AddRef(); *out = static_cast<IXMLElement2_ *>(&elem2_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) tt_com_delete_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 1; return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        if (!ti || !tt_mem_writable(ti, sizeof(void *))) return E_POINTER;
        *ti = nullptr;
        if (i != 0) return DISP_E_BADINDEX;
        return p123_poke_com(ti, new (std::nothrow) SimpleXmlTypeInfoObj(IID_IXMLElement_, kXmlElemMembers, sizeof(kXmlElemMembers) / sizeof(kXmlElemMembers[0])));
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = {
            { "tagName", 1 }, { "text", 2 }, { "type", 3 }, { "children", 4 },
            { "getAttribute", 5 }, { "setAttribute", 6 }, { "removeAttribute", 7 },
        };
        return dispatch_get_ids(kNames, sizeof(kNames) / sizeof(kNames[0]), names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        DISPPARAMS dp{};
        VARIANT args[4]{};
        if (!snapshot_dispparams(p, &dp, args, 4)) return E_INVALIDARG;
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) { VARIANT empty; tt_VariantInit(&empty); if (!tt_probe_poke_copy(res, &empty, sizeof(empty))) return E_POINTER; }
        tt::SelfPin pin(this);
        switch (id) {
        case 1:
            if (flags & DISPATCH_PROPERTYPUT_) {
                if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
                std::u16string s; if (variant_to_bstr(args[0], &s) < 0) return DISP_E_TYPEMISMATCH;
                BSTR b = alloc_bstr_u16(s); HRESULT hr = put_tagName(b); tt_SysFreeString(b); return hr;
            }
            { BSTR b = nullptr; HRESULT hr = get_tagName(&b); if (hr >= 0) { HRESULT phr = p123_publish_bstr(res, b); if (phr < 0) return phr; } else tt_SysFreeString(b); return hr; }
        case 2:
            if (flags & DISPATCH_PROPERTYPUT_) {
                if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
                std::u16string s; if (variant_to_bstr(args[0], &s) < 0) return DISP_E_TYPEMISMATCH;
                BSTR b = alloc_bstr_u16(s); HRESULT hr = put_text(b); tt_SysFreeString(b); return hr;
            }
            { BSTR b = nullptr; HRESULT hr = get_text(&b); if (hr >= 0) { HRESULT phr = p123_publish_bstr(res, b); if (phr < 0) return phr; } else tt_SysFreeString(b); return hr; }
        case 3:
            { LONG t = 0; HRESULT hr = get_type(&t); if (hr >= 0) { HRESULT phr = p123_publish_i4(res, t); if (phr < 0) return phr; } return hr; }
        case 4:
            { IXMLElementCollection_ *c = nullptr; HRESULT hr = get_children(&c); if (hr >= 0) { HRESULT phr = p123_publish_disp(res, c); if (phr < 0) return phr; } else if (c) c->Release(); return hr; }
        case 5: {
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            std::u16string s; if (variant_to_bstr(args[0], &s) < 0) return DISP_E_TYPEMISMATCH;
            BSTR b = alloc_bstr_u16(s);
            VARIANT outv; tt_VariantInit(&outv);
            HRESULT hr = getAttribute(b, &outv);
            tt_SysFreeString(b);
            if (hr >= 0) { HRESULT phr = p123_publish_var(res, &outv); if (phr < 0) return phr; } else tt_VariantClear(&outv);
            return hr;
        }
        case 6: {
            if (dp.cArgs != 2) return DISP_E_BADPARAMCOUNT_;
            BSTR raw = nullptr;
            {
                std::u16string s;
                if (variant_to_bstr(args[1], &s) < 0) return DISP_E_TYPEMISMATCH;
                raw = alloc_bstr_u16(s);
            }
            UnwindBstr b(raw);
            return setAttribute(b.get(), args[0]);
        }
        case 7: {
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            std::u16string s; if (variant_to_bstr(args[0], &s) < 0) return DISP_E_TYPEMISMATCH;
            BSTR b = alloc_bstr_u16(s);
            HRESULT hr = removeAttribute(b);
            tt_SysFreeString(b);
            return hr;
        }
        default:
            return DISP_E_MEMBERNOTFOUND;
        }
    }
    HRESULT WINAPI get_tagName(BSTR *p) override
    {
        if (!p) return E_INVALIDARG;
        if (!tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        *p = nullptr;
        LONG ty = 0;
        std::u16string t;
        { tt::SysvScopedLock lk(node_->mu); ty = node_->type; t = node_->tag; }
        if (ty == 1 /* XMLELEMTYPE_TEXT */ || ty == 2 /* XMLELEMTYPE_COMMENT */) return E_NOTIMPL;
        if (t.empty()) return S_OK;
        return p123_poke_bstr(p, alloc_bstr_u16(t));
    }
    HRESULT WINAPI put_tagName(BSTR p) override
    {
        std::u16string s;
        if (!safe_read_wstr(p, &s)) return E_INVALIDARG;
        tt::SysvScopedLock lk(node_->mu);
        node_->tag = ascii_upper_u16(s);
        return S_OK;
    }
    HRESULT WINAPI get_parent(IXMLElement_ **parent) override
    {
        if (!parent) return E_INVALIDARG;
        if (!tt_mem_writable(parent, sizeof(void *))) return E_POINTER;
        *parent = nullptr;
        std::shared_ptr<XmlNode> p;
        { tt::SysvScopedLock lk(node_->mu); p = node_->parent.lock(); }
        if (!p) return S_FALSE;
        auto *w = new (std::nothrow) XmlElemObj(std::move(p));
        if (!w) return E_OUTOFMEMORY;
        *parent = w;
        return S_OK;
    }
    HRESULT WINAPI setAttribute(BSTR strPropertyName, VARIANT PropertyValue) override
    {
        if (!strPropertyName) return E_INVALIDARG;
        tt::SelfPin pin(this);
        tt::Box<std::u16string> k;
        if (!k) return E_OUTOFMEMORY;
        if (!safe_read_wstr(strPropertyName, &*k) || k->empty()) return E_INVALIDARG;
        std::u16string v;
        if (variant_to_bstr(PropertyValue, &v) < 0) return E_INVALIDARG;
        std::u16string k_order;
        if (!tt::try_str_reserve(k_order, k->size())) return E_OUTOFMEMORY;
        k_order = *k;
        tt::SysvScopedLock lk(node_->mu);
        for (auto &kv : node_->attrs) {
            if (XmlNode::u16_ascii_ieq(kv.first, *k)) { kv.second = std::move(v); return S_OK; }
        }
        if (!tt::try_vec_grow(node_->attr_order, node_->attr_order.size() + 1u)) return E_OUTOFMEMORY;
        if (!tt::try_alloc_probe(sizeof(decltype(node_->attrs)::value_type) + sizeof(void *) * 4u + 64u))
            return E_OUTOFMEMORY;
        node_->attr_order.push_back(std::move(k_order));
        node_->attrs.emplace(std::move(*k), std::move(v));
        return S_OK;
    }
    HRESULT WINAPI getAttribute(BSTR strPropertyName, VARIANT *PropertyValue) override
    {
        if (!PropertyValue) return E_INVALIDARG;
        if (!tt_mem_writable(PropertyValue, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(PropertyValue);
        if (!strPropertyName) return E_INVALIDARG;
        std::u16string k;
        if (!safe_read_wstr(strPropertyName, &k)) return E_INVALIDARG;
        std::u16string val;
        bool found = false;
        {
            tt::SysvScopedLock lk(node_->mu);
            auto it = node_->attrs.find(k);
            if (it != node_->attrs.end()) {
                if (!tt::try_str_reserve(val, it->second.size())) return E_OUTOFMEMORY;
                val = it->second;
                found = true;
            } else {
                for (const auto &kv : node_->attrs) {
                    if (XmlNode::u16_ascii_ieq(kv.first, k)) {
                        if (!tt::try_str_reserve(val, kv.second.size())) return E_OUTOFMEMORY;
                        val = kv.second;
                        found = true;
                        break;
                    }
                }
            }
        }
        if (!found) return S_FALSE;
        PropertyValue->vt = VT_BSTR;
        PropertyValue->bstrVal = alloc_bstr_u16(val);
        return PropertyValue->bstrVal ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI removeAttribute(BSTR strPropertyName) override
    {
        if (!strPropertyName) return E_INVALIDARG;
        std::u16string k;
        if (!safe_read_wstr(strPropertyName, &k)) return E_INVALIDARG;
        tt::SysvScopedLock lk(node_->mu);
        for (auto it = node_->attrs.begin(); it != node_->attrs.end(); ++it) {
            if (it->first == k || XmlNode::u16_ascii_ieq(it->first, k)) {
                auto nh = node_->attrs.extract(it);
                node_->attr_order.erase(std::remove(node_->attr_order.begin(), node_->attr_order.end(), nh.key()),
                                        node_->attr_order.end());
                return S_OK;
            }
        }
        return S_FALSE;
    }
    HRESULT WINAPI get_children(IXMLElementCollection_ **p) override
    {
        if (!p) return E_INVALIDARG;
        if (!tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        bool empty = false;
        { tt::ScopedLock lk(node_->mu); empty = node_->children.empty(); }
        if (empty) return S_FALSE;
        auto *col = new (std::nothrow) XmlElemCollectionObj(node_);
        if (!col) return E_OUTOFMEMORY;
        *p = col;
        return S_OK;
    }
    HRESULT WINAPI get_type(LONG *p) override
    {
        if (!p) return E_INVALIDARG;
        if (!tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        *p = node_->type;
        return S_OK;
    }
    HRESULT WINAPI get_text(BSTR *p) override
    {
        if (!p) return E_INVALIDARG;
        if (!tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        *p = nullptr;
        std::u16string t;
        collect_xml_text(node_, &t);
        return p123_poke_bstr(p, alloc_bstr_u16(t));
    }
    HRESULT WINAPI put_text(BSTR p) override
    {
        std::u16string s;
        if (!safe_read_wstr(p, &s)) return E_INVALIDARG;
        tt::SysvScopedLock lk(node_->mu);
        if (node_->type == 0 /* XMLELEMTYPE_ELEMENT */) return E_NOTIMPL;
        node_->text = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI addChild(IXMLElement_ *pChildElem, LONG lIndex, LONG) override
    {
        XmlElemObj *c = LiveComMap<XmlElemObj>::instance().acquire(pChildElem);
        if (!c) return E_INVALIDARG;
        std::shared_ptr<XmlNode> cn = c->node();
        c->Release();
        if (!cn || cn == node_ || node_->has_ancestor(cn.get())) return E_INVALIDARG;
        std::shared_ptr<XmlNode> old_p;
        { tt::SysvScopedLock clk(cn->mu); old_p = cn->parent.lock(); }
        if (old_p && old_p != node_) old_p->remove_child_node(cn);
        { tt::SysvScopedLock clk(cn->mu); cn->parent = node_; }
        {
            tt::SysvScopedLock lk(node_->mu);
            if (std::find(node_->children.begin(), node_->children.end(), cn) == node_->children.end()) {
                if (!tt::try_vec_grow(node_->children, node_->children.size() + 1u)) {
                    lk.unlock();
                    tt::SysvScopedLock clk(cn->mu);
                    if (cn->parent.lock() == node_) cn->parent.reset();
                    return E_OUTOFMEMORY;
                }
                if (lIndex < 0 || (size_t)lIndex >= node_->children.size()) node_->children.push_back(cn);
                else node_->children.insert(node_->children.begin() + lIndex, cn);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI removeChild(IXMLElement_ *pChildElem) override
    {
        XmlElemObj *c = LiveComMap<XmlElemObj>::instance().acquire(pChildElem);
        if (!c) return E_INVALIDARG;
        std::shared_ptr<XmlNode> cn = c->node();
        c->Release();
        bool found = false;
        {
            tt::SysvScopedLock lk(node_->mu);
            for (auto it = node_->children.begin(); it != node_->children.end(); ++it) {
                if (*it == cn) { node_->children.erase(it); found = true; break; }
            }
        }
        if (!found) return E_INVALIDARG;
        if (cn) {
            tt::SysvScopedLock clk(cn->mu);
            if (cn->parent.lock() == node_) cn->parent.reset();
        }
        return S_OK;
    }
};

class XmlAttrCollectionObj final : public IXMLElementCollection_ {
    LONG refs_ = 1;
    std::shared_ptr<XmlNode> elem_;
public:
    explicit XmlAttrCollectionObj(std::shared_ptr<XmlNode> e) : elem_(std::move(e)) {}
    ~XmlAttrCollectionObj() = default;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IDispatch_, &IID_IXMLElementCollection_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) tt_com_delete_ms(this); return (ULONG)r; }
    static const DispNameEntry *attr_col_names(size_t *n)
    {
        static const DispNameEntry kNames[] = { { "length", 1 }, { "item", 0 } };
        *n = 2;
        return kNames;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        size_t cnt = 0; const DispNameEntry *t = attr_col_names(&cnt);
        return make_p123_typeinfo(i, ti, IID_IXMLElementCollection_, t, cnt, "IXMLElementCollection");
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        size_t cnt = 0; const DispNameEntry *t = attr_col_names(&cnt);
        return dispatch_get_ids(t, cnt, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }
    HRESULT WINAPI put_length(LONG) override { return E_FAIL; }
    HRESULT WINAPI get_length(LONG *p) override
    {
        if (!p) return E_INVALIDARG;
        if (!tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        *p = (LONG)elem_->snapshot_attrs().size();
        return S_OK;
    }
    HRESULT WINAPI get__newEnum(IUnknown **ppUnk) override
    {
        if (!ppUnk || !tt_mem_writable(ppUnk, sizeof(void *))) return E_POINTER;
        *ppUnk = nullptr;
        auto *en = new (std::nothrow) VariantEnumObj();
        if (!en) return E_OUTOFMEMORY;
        for (const auto &kv : elem_->snapshot_attrs()) {
            auto *a = new (std::nothrow) XmlAttrObj(kv.first, kv.second);
            if (a) { en->push_dispatch(a); a->Release(); }
        }
        *ppUnk = en;
        return S_OK;
    }
    HRESULT WINAPI item(VARIANT var1, VARIANT, IDispatch **ppDisp) override
    {
        if (!ppDisp || !tt_mem_writable(ppDisp, sizeof(void *))) return E_POINTER;
        *ppDisp = nullptr;
        tt::SelfPin pin(this);
        VARIANT v1;
        if (unwrap_variant_value(var1, &v1) < 0) return E_INVALIDARG;
        if (v1.vt == VT_BSTR) {
            std::u16string name;
            if (!safe_read_wstr(v1.bstrVal, &name)) return E_INVALIDARG;
            auto snap = elem_->snapshot_attrs();
            std::u16string nu = ascii_upper_u16(name);
            for (const auto &kv : snap) {
                if (kv.first == nu) {
                    auto *a = new (std::nothrow) XmlAttrObj(kv.first, kv.second);
                    if (!a) return E_OUTOFMEMORY;
                    if (!p123_poke(ppDisp, static_cast<IDispatch *>(a))) { a->Release(); return E_POINTER; }
                    return S_OK;
                }
            }
            return E_FAIL;
        }
        LONG idx = 0;
        if (variant_to_long(v1, &idx) < 0) return E_INVALIDARG;
        if (idx < 0) return E_INVALIDARG;
        auto snap = elem_->snapshot_attrs();
        if ((size_t)idx >= snap.size()) return E_FAIL;
        auto *a = new (std::nothrow) XmlAttrObj(snap[(size_t)idx].first, snap[(size_t)idx].second);
        if (!a) return E_OUTOFMEMORY;
        if (!p123_poke(ppDisp, static_cast<IDispatch *>(a))) { a->Release(); return E_POINTER; }
        return S_OK;
    }
};

HRESULT WINAPI XmlElemObj::Elem2TearOff::get_attributes(IXMLElementCollection_ **pp)
{
    if (!pp) return E_INVALIDARG;
    if (!tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
    *pp = nullptr;
    auto *col = new (std::nothrow) XmlAttrCollectionObj(o_->node());
    if (!col) return E_OUTOFMEMORY;
    *pp = col;
    return S_OK;
}

static HRESULT xml_enum_next_impl(const std::shared_ptr<XmlNode> &parent, pthread_mutex_t *mu, size_t *pos,
                                  ULONG celt, VARIANT *rgVar, ULONG *pFetched)
{
    if (celt > 1 && !pFetched) return E_INVALIDARG;
    /* Zero *pFetched upfront when writable: MSXML parity requires *pFetched = 0 on E_POINTER celt overflow (tests/msxml.c:2357). */
    if (pFetched) {
        if (!tt_mem_writable(pFetched, sizeof(ULONG))) return E_POINTER;
        if (!p123_poke(pFetched, (ULONG)0)) return E_POINTER;
    }
    size_t bytes = 0;
    if (celt > 0 && (!tt::checked_mul((size_t)celt, sizeof(VARIANT), &bytes) || !rgVar || !tt_mem_writable(rgVar, bytes)))
        return E_POINTER;
    std::vector<std::shared_ptr<XmlNode>> snap = parent ? parent->snapshot_children() : std::vector<std::shared_ptr<XmlNode>>();
    size_t start = 0, take = 0;
    {
        tt::SysvScopedLock lk(*mu);
        start = *pos;
        size_t avail = start < snap.size() ? snap.size() - start : 0;
        take = (size_t)celt < avail ? (size_t)celt : avail;
    }
    std::vector<VARIANT> tmp;
    if (take > 0 && !tt::try_vec_grow(tmp, take)) return E_OUTOFMEMORY;
    for (size_t i = 0; i < take; i++) {
        auto *el = new (std::nothrow) XmlElemObj(snap[start + i]);
        if (!el) {
            for (VARIANT &tv : tmp) tt_VariantClear(&tv);
            return E_OUTOFMEMORY;
        }
        VARIANT v; tt_VariantInit(&v);
        v.vt = VT_DISPATCH;
        v.pdispVal = el;
        tmp.push_back(v);
    }
    ULONG got = (ULONG)tmp.size();
    bool ok = true;
    size_t done = 0;
    if (got > 0 && !tt_mem_writable(rgVar, got * sizeof(VARIANT))) ok = false;
    if (ok && pFetched && !p123_poke(pFetched, got)) ok = false;
    if (ok && got > 0 && !p123_poke_copy_done(rgVar, tmp.data(), got * sizeof(VARIANT), &done)) {
        if (done) p123_poke_zero(rgVar, done);
        if (pFetched) p123_poke(pFetched, (ULONG)0);
        ok = false;
    }
    if (!ok) {
        for (VARIANT &tv : tmp) tt_VariantClear(&tv);
        return E_POINTER;
    }
    { tt::SysvScopedLock lk(*mu); *pos = start + got; }
    return (got == celt) ? S_OK : S_FALSE;
}

HRESULT WINAPI XmlNodeEnumObj::Next(ULONG celt, VARIANT *rgVar, ULONG *pFetched)
{
    return xml_enum_next_impl(parent_, &mu_, &pos_, celt, rgVar, pFetched);
}
HRESULT WINAPI XmlElemCollectionObj::EnumTearOff::Next(ULONG celt, VARIANT *rgVar, ULONG *pFetched)
{
    return xml_enum_next_impl(owner_->parent_, &mu_, &pos_, celt, rgVar, pFetched);
}
HRESULT WINAPI XmlElemCollectionObj::EnumTearOff::Skip(ULONG celt)
{
    size_t sz = owner_->parent_ ? owner_->parent_->snapshot_children().size() : 0;
    tt::ScopedLock lk(mu_);
    if (pos_ >= sz || (size_t)celt > sz - pos_) { pos_ = sz; return S_FALSE; }
    pos_ += celt;
    return S_OK;
}
HRESULT WINAPI XmlElemCollectionObj::EnumTearOff::Clone(IEnumVARIANT_ **ppEnum)
{
    if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
    *ppEnum = nullptr;
    size_t p = 0;
    { tt::ScopedLock lk(mu_); p = pos_; }
    auto *en = new (std::nothrow) XmlNodeEnumObj(owner_->parent_, p);
    if (!en) return E_OUTOFMEMORY;
    *ppEnum = en;
    return S_OK;
}

HRESULT WINAPI XmlElemCollectionObj::get_length(LONG *p)
{
    if (!p) return E_INVALIDARG;
    if (!tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
    *p = parent_ ? (LONG)parent_->snapshot_children().size() : 0;
    return S_OK;
}
HRESULT WINAPI XmlElemCollectionObj::get__newEnum(IUnknown **ppUnk)
{
    if (!ppUnk || !tt_mem_writable(ppUnk, sizeof(void *))) return E_POINTER;
    *ppUnk = nullptr;
    auto *en = new (std::nothrow) XmlNodeEnumObj(parent_, 0);
    if (!en) return E_OUTOFMEMORY;
    *ppUnk = en;
    return S_OK;
}
HRESULT WINAPI XmlElemCollectionObj::item(VARIANT var1, VARIANT var2, IDispatch **ppDisp)
{
    if (!ppDisp) return E_INVALIDARG;
    if (!tt_mem_writable(ppDisp, sizeof(void *))) return E_POINTER;
    *ppDisp = nullptr;
    tt::SelfPin pin(this);
    VARIANT v1;
    if (unwrap_variant_value(var1, &v1) < 0) return E_INVALIDARG;
    if (v1.vt == VT_BSTR) {
        tt::Box<std::u16string> name;
        if (!name) return E_OUTOFMEMORY;
        if (!safe_read_wstr(v1.bstrVal, &*name)) return E_INVALIDARG;
        LONG idx = 0;
        if (!is_optional_missing(var2) && variant_to_long(var2, &idx) < 0) return E_INVALIDARG;
        if (idx < 0) return E_INVALIDARG;
        auto snap = parent_ ? parent_->snapshot_children() : std::vector<std::shared_ptr<XmlNode>>();
        std::string nl = ascii_lower(tt_u16_to_utf8(*name));
        std::vector<std::shared_ptr<XmlNode>> matches;
        for (const auto &e : snap) {
            if (ascii_lower(tt_u16_to_utf8(e->tag_copy())) == nl) matches.push_back(e);
        }
        if ((size_t)idx >= matches.size()) return E_FAIL;
        auto *w = new (std::nothrow) XmlElemObj(matches[(size_t)idx]);
        if (!w) return E_OUTOFMEMORY;
        if (!p123_poke(ppDisp, static_cast<IDispatch *>(w))) { w->Release(); return E_POINTER; }
        return S_OK;
    }
    LONG idx = 0;
    if (variant_to_long(v1, &idx) < 0 || idx < 0) return E_INVALIDARG;
    auto snap = parent_ ? parent_->snapshot_children() : std::vector<std::shared_ptr<XmlNode>>();
    if ((size_t)idx >= snap.size()) return E_FAIL;
    auto *w = new (std::nothrow) XmlElemObj(snap[(size_t)idx]);
    if (!w) return E_OUTOFMEMORY;
    if (!p123_poke(ppDisp, static_cast<IDispatch *>(w))) { w->Release(); return E_POINTER; }
    return S_OK;
}

static std::shared_ptr<XmlNode> build_xml_elem(xmlNodePtr root_node)
{
    if (!root_node) return nullptr;
    auto make_leaf = [](xmlNodePtr node) -> std::shared_ptr<XmlNode> {
        if (node->type == XML_ELEMENT_NODE) {
            std::u16string tag = node->name ? ascii_upper_u16(tt_utf8_to_u16((const char *)node->name, strlen((const char *)node->name))) : u"";
            auto el = try_shared<XmlNode>(0 /* XMLELEMTYPE_ELEMENT */, std::move(tag));
            if (!el) return nullptr;
            for (xmlAttrPtr a = node->properties; a; a = a->next) {
                if (!a->name) continue;
                std::u16string ak = ascii_upper_u16(tt_utf8_to_u16((const char *)a->name, strlen((const char *)a->name)));
                xmlChar *av = xmlNodeListGetString(node->doc, a->children, 1);
                std::u16string av16 = av ? tt_utf8_to_u16((const char *)av, strlen((const char *)av)) : u"";
                if (av) xmlFree(av);
                el->set_attr_direct(ak, av16);
            }
            return el;
        }
        if (node->type == XML_TEXT_NODE || node->type == XML_CDATA_SECTION_NODE) {
            if (!node->content) return nullptr;
            std::u16string txt = tt_utf8_to_u16((const char *)node->content, strlen((const char *)node->content));
            if (node->type == XML_TEXT_NODE) {
                bool all_ws = true;
                for (char16_t ch : txt) {
                    if (ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n') { all_ws = false; break; }
                }
                if (all_ws) return nullptr;
            }
            auto el = try_shared<XmlNode>(1 /* XMLELEMTYPE_TEXT */, u"");
            if (!el) return nullptr;
            el->set_text_direct(txt);
            return el;
        }
        if (node->type == XML_COMMENT_NODE) {
            std::u16string txt = node->content ? tt_utf8_to_u16((const char *)node->content, strlen((const char *)node->content)) : u"";
            auto el = try_shared<XmlNode>(2 /* XMLELEMTYPE_COMMENT */, u"");
            if (!el) return nullptr;
            el->set_text_direct(txt);
            return el;
        }
        if (node->type == XML_PI_NODE) {
            std::u16string tag = node->name ? ascii_upper_u16(tt_utf8_to_u16((const char *)node->name, strlen((const char *)node->name))) : u"";
            std::u16string txt = node->content ? tt_utf8_to_u16((const char *)node->content, strlen((const char *)node->content)) : u"";
            auto el = try_shared<XmlNode>(5 /* XMLELEMTYPE_PI */, std::move(tag));
            if (!el) return nullptr;
            el->set_text_direct(txt);
            return el;
        }
        return nullptr;
    };
    auto root_el = make_leaf(root_node);
    if (!root_el || root_node->type != XML_ELEMENT_NODE) return root_el;
    struct Frame { xmlNodePtr next_child; std::shared_ptr<XmlNode> parent; };
    std::vector<Frame> stk;
    stk.push_back({ root_node->children, root_el });
    while (!stk.empty()) {
        xmlNodePtr c = stk.back().next_child;
        if (!c) { stk.pop_back(); continue; }
        stk.back().next_child = c->next;
        auto parent = stk.back().parent;
        if (c->type == XML_PI_NODE) {
            std::u16string ptag = c->name ? ascii_upper_u16(tt_utf8_to_u16((const char *)c->name, strlen((const char *)c->name))) : u"";
            auto pi = try_shared<XmlNode>(5 /* XMLELEMTYPE_PI */, std::move(ptag));
            if (pi) parent->append_child_node(pi);
            if (c->content && c->content[0]) {
                std::u16string ptxt = tt_utf8_to_u16((const char *)c->content, strlen((const char *)c->content));
                auto tx = try_shared<XmlNode>(1 /* XMLELEMTYPE_TEXT */, u"");
                if (tx) { tx->set_text_direct(ptxt); parent->append_child_node(tx); }
            }
            continue;
        }
        auto ce = make_leaf(c);
        if (ce) {
            parent->append_child_node(ce);
            if (c->type == XML_ELEMENT_NODE && c->children)
                stk.push_back({ c->children, std::move(ce) });
        }
    }
    return root_el;
}

class XmlDocumentObj final : public IXMLDocument_ {
    struct PersistTearOff final : IPersistStreamInit_ {
        XmlDocumentObj *owner_;
        explicit PersistTearOff(XmlDocumentObj *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetClassID(GUID *pClassID) override
        {
            if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_POINTER;
            *pClassID = CLSID_XMLDocument_;
            return S_OK;
        }
        HRESULT WINAPI IsDirty() override { return S_FALSE; }
        HRESULT WINAPI Load(IUnknown *pStm) override { return owner_->load_from_stream(pStm); }
        HRESULT WINAPI Save(IUnknown *pStm, BOOL) override { return owner_->save_to_stream(pStm); }
        HRESULT WINAPI GetSizeMax(uint64_t *) override { return E_NOTIMPL; }
        HRESULT WINAPI InitNew() override { owner_->reset_doc(); return S_OK; }
    };

    struct PersistMonikerTearOff final : IPersistMoniker_ {
        XmlDocumentObj *o_;
        explicit PersistMonikerTearOff(XmlDocumentObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetClassID(GUID *pClassID) override
        {
            if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_POINTER;
            *pClassID = CLSID_XMLDocument_;
            return S_OK;
        }
        HRESULT WINAPI IsDirty() override { return S_FALSE; }
        HRESULT WINAPI Load(BOOL, IUnknown *pimkName, IUnknown *pibc, DWORD) override
        {
            if (!pimkName || !tt_probe_com_iface(pimkName, 3, true)) return E_INVALIDARG;
            if (pibc && !tt_probe_com_iface(pibc, 3, true)) return E_INVALIDARG;
            tt::SelfPin pin(o_);
            IMonikerBind_p123_ *mk = nullptr;
            HRESULT hr = p123_qi_guest(pimkName, IID_IMoniker_, &mk);
            if (hr < 0 || !mk) return hr < 0 ? hr : E_NOINTERFACE;
            if (!tt_probe_com_iface(mk, 10, true)) {
                if (tt_probe_com_iface(mk, 3, true)) { tt::AppCall app; mk->Release(); }
                return E_INVALIDARG;
            }
            IUnknown *stm = nullptr;
            tt::UnwindUndo stm_undo(nullptr, [](void *p) {
                if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<IUnknown *>(p));
            });
            {
                tt::UnwindUndo mk_undo(mk, [](void *p) {
                    if (!tt_unwind_ending) tt::com_release_safe(static_cast<IMonikerBind_p123_ *>(p));
                });
                struct BindStage { GUID iid; void *out; };
                auto *bs = (BindStage *)tt_heap_alloc(sizeof(BindStage), true);
                if (!bs) { mk_undo.end(); tt::com_release_safe(mk); return E_OUTOFMEMORY; }
                tt::UnwindUndo bs_undo(bs, tt_heap_free);
                bs->iid = IID_IStream_;
                { tt::AppCall app; hr = mk->BindToStorage(pibc, nullptr, bs->iid, &bs->out); }
                stm = static_cast<IUnknown *>(bs->out);
                if (hr >= 0 && stm) stm_undo.held(stm);
                bs_undo.end();
                tt_heap_free(bs);
                mk_undo.end();
                tt::com_release_safe(mk);
            }
            if (hr < 0 || !stm) {
                stm_undo.end();
                return hr < 0 ? hr : E_FAIL;
            }
            hr = o_->load_from_stream(stm);
            stm_undo.end();
            tt::com_release_safe(stm);
            if (hr >= 0) o_->set_cur_moniker(pimkName);
            return hr;
        }
        HRESULT WINAPI Save(IUnknown *pimkName, IUnknown *pbc, BOOL fRemember) override
        {
            if (pbc && !tt_probe_com_iface(pbc, 3, true)) return E_INVALIDARG;
            tt::SelfPin pin(o_);
            IMonikerBind_p123_ *mk = nullptr;
            HRESULT hr = E_NOINTERFACE;
            if (pimkName) {
                if (!tt_probe_com_iface(pimkName, 3, true)) return E_INVALIDARG;
                hr = p123_qi_guest(pimkName, IID_IMoniker_, &mk);
            } else {
                GuestRef<IUnknown> *held = o_->grab_cur_moniker();
                if (!held) return E_UNEXPECTED_;
                GuestRefPin held_pin(held);
                hr = p123_qi_guest(held->ptr_, IID_IMoniker_, &mk);
            }
            if (hr < 0 || !mk) return hr < 0 ? hr : E_NOINTERFACE;
            if (!tt_probe_com_iface(mk, 10, true)) {
                tt::com_release_safe(mk);
                return E_INVALIDARG;
            }
            IUnknown *stm = nullptr;
            tt::UnwindUndo stm_undo(nullptr, [](void *p) {
                if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<IUnknown *>(p));
            });
            {
                tt::UnwindUndo mk_undo(mk, [](void *p) {
                    if (!tt_unwind_ending) tt::com_release_safe(static_cast<IMonikerBind_p123_ *>(p));
                });
                struct BindStage { GUID iid; void *out; };
                auto *bs = (BindStage *)tt_heap_alloc(sizeof(BindStage), true);
                if (!bs) { mk_undo.end(); tt::com_release_safe(mk); return E_OUTOFMEMORY; }
                tt::UnwindUndo bs_undo(bs, tt_heap_free);
                bs->iid = IID_IStream_;
                { tt::AppCall app; hr = mk->BindToStorage(pbc, nullptr, bs->iid, &bs->out); }
                stm = static_cast<IUnknown *>(bs->out);
                if (hr >= 0 && stm) stm_undo.held(stm);
                bs_undo.end();
                tt_heap_free(bs);
                mk_undo.end();
                tt::com_release_safe(mk);
            }
            if (hr < 0 || !stm) {
                stm_undo.end();
                return hr < 0 ? hr : E_FAIL;
            }
            hr = o_->save_to_stream(stm);
            stm_undo.end();
            tt::com_release_safe(stm);
            if (hr >= 0 && fRemember && pimkName) o_->set_cur_moniker(pimkName);
            return hr;
        }
        HRESULT WINAPI SaveCompleted(IUnknown *pimkName, IUnknown *pibc) override
        {
            if (pibc && !tt_probe_com_iface(pibc, 3, true)) return E_INVALIDARG;
            if (pimkName) {
                if (!tt_probe_com_iface(pimkName, 3, true)) return E_INVALIDARG;
                o_->set_cur_moniker(pimkName);
            }
            return S_OK;
        }
        HRESULT WINAPI GetCurMoniker(IUnknown **ppimkName) override
        {
            if (!ppimkName || !tt_mem_writable(ppimkName, sizeof(void *))) return E_POINTER;
            *ppimkName = nullptr;
            GuestRef<IUnknown> *held = o_->grab_cur_moniker();
            if (!held) return E_UNEXPECTED_;
            GuestRefPin held_pin(held);
            { tt::AppCall app; held->ptr_->AddRef(); }
            if (!p123_poke(ppimkName, held->ptr_)) {
                tt::com_release_safe(held->ptr_);
                return E_POINTER;
            }
            return S_OK;
        }
    };

    struct XmlErrorTearOff final : IXMLError_ {
        XmlDocumentObj *o_;
        explicit XmlErrorTearOff(XmlDocumentObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetErrorInfo(XML_ERROR_ *err) override
        {
            if (!err || !tt_mem_writable(err, sizeof(XML_ERROR_))) return E_POINTER;
            memset(err, 0, sizeof(XML_ERROR_));
            return S_OK;
        }
    };

    struct Doc2TearOff final : IXMLDocument2_ {
        XmlDocumentObj *o_;
        explicit Doc2TearOff(XmlDocumentObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = nullptr;
            const GUID *piid = tt_refiid_ptr(iid);
            if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
            if (*piid == IID_IDispatch_ || *piid == IID_IXMLDocument2_) {
                o_->AddRef(); *out = static_cast<IXMLDocument2_ *>(this); return S_OK;
            }
            return o_->QueryInterface(iid, out);
        }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
        {
            if (!ti || !tt_mem_writable(ti, sizeof(void *))) return E_POINTER;
            *ti = nullptr;
            if (i != 0) return DISP_E_BADINDEX;
            return p123_poke_com(ti, new (std::nothrow) SimpleXmlTypeInfoObj(IID_IXMLDocument2_, kXmlDocMembers, sizeof(kXmlDocMembers) / sizeof(kXmlDocMembers[0])));
        }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *id) override { return o_->GetIDsOfNames(r, n, c, l, id); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *ae) override { return o_->Invoke(id, r, l, f, p, res, e, ae); }
        HRESULT WINAPI get_root(IXMLElement2_ **p) override
        {
            if (!p) return E_INVALIDARG;
            if (!tt_mem_writable(p, sizeof(void *))) return E_POINTER;
            *p = nullptr;
            IXMLElement_ *e1 = nullptr;
            HRESULT hr = o_->get_root(&e1);
            if (hr != S_OK || !e1) return hr;
            hr = e1->QueryInterface(IID_IXMLElement2_, reinterpret_cast<void **>(p));
            e1->Release();
            return hr;
        }
        HRESULT WINAPI get_fileSize(BSTR *p) override { return o_->get_fileSize(p); }
        HRESULT WINAPI get_fileModifiedDate(BSTR *p) override { return o_->get_fileModifiedDate(p); }
        HRESULT WINAPI get_fileUpdatedDate(BSTR *p) override { return o_->get_fileUpdatedDate(p); }
        HRESULT WINAPI get_URL(BSTR *p) override { return o_->get_URL(p); }
        HRESULT WINAPI put_URL(BSTR p) override { return o_->put_URL(p); }
        HRESULT WINAPI get_mimeType(BSTR *p) override { return o_->get_mimeType(p); }
        HRESULT WINAPI get_readyState(LONG *pl) override { return o_->get_readyState(pl); }
        HRESULT WINAPI get_charset(BSTR *p) override { return o_->get_charset(p); }
        HRESULT WINAPI put_charset(BSTR p) override { return o_->put_charset(p); }
        HRESULT WINAPI get_version(BSTR *p) override { return o_->get_version(p); }
        HRESULT WINAPI get_doctype(BSTR *p) override { return o_->get_doctype(p); }
        HRESULT WINAPI get_dtdURL(BSTR *p) override { return o_->get_dtdURL(p); }
        HRESULT WINAPI createElement(VARIANT vType, VARIANT var, IXMLElement2_ **ppElem) override
        {
            if (!ppElem) return E_INVALIDARG;
            if (!tt_mem_writable(ppElem, sizeof(void *))) return E_POINTER;
            *ppElem = nullptr;
            IXMLElement_ *e1 = nullptr;
            HRESULT hr = o_->createElement(vType, var, &e1);
            if (hr != S_OK || !e1) return hr;
            hr = e1->QueryInterface(IID_IXMLElement2_, reinterpret_cast<void **>(ppElem));
            e1->Release();
            return hr;
        }
        HRESULT WINAPI get_async(VARIANT_BOOL *pf) override
        {
            if (!pf || !tt_mem_writable(pf, sizeof(VARIANT_BOOL))) return E_POINTER;
            bool a = false;
            { tt::ScopedLock lk(o_->mu_); a = o_->async_; }
            *pf = a ? VARIANT_TRUE : VARIANT_FALSE;
            return S_OK;
        }
        HRESULT WINAPI put_async(VARIANT_BOOL f) override
        {
            tt::ScopedLock lk(o_->mu_);
            o_->async_ = (f != VARIANT_FALSE);
            return S_OK;
        }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    PersistTearOff persist_;
    PersistMonikerTearOff persist_moniker_;
    XmlErrorTearOff xml_error_;
    Doc2TearOff doc2_;
    std::shared_ptr<XmlNode> root_;
    std::u16string url_;
    std::u16string charset_ = u"UTF-8";
    std::u16string version_ = u"1.0";
    std::u16string doctype_;
    std::u16string dtd_url_;
    size_t file_size_ = 0;
    LONG ready_state_ = 4; /* READYSTATE_COMPLETE */
    bool async_ = true;
    GuestRef<IUnknown> *cur_moniker_ = nullptr;

public:
    XmlDocumentObj() : persist_(this), persist_moniker_(this), xml_error_(this), doc2_(this) {}
    ~XmlDocumentObj()
    {
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<XmlDocumentObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (GuestRef<IUnknown> *m = self->cur_moniker_) {
            self->cur_moniker_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::UnwindUndo retry(self, destroy);
            m->drop();
            retry.end();
        }
        delete self;
    }

    void set_cur_moniker(IUnknown *mk)
    {
        tt::SelfPin pin(this);
        GuestRef<IUnknown> *nb = nullptr;
        if (mk) {
            if (!tt_probe_com_iface(mk, 3, true)) return;
            { tt::AppCall app; mk->AddRef(); }
            nb = new (std::nothrow) GuestRef<IUnknown>(mk);
            if (!nb) { tt::com_release_safe(mk); }
        }
        GuestRef<IUnknown> *old = nullptr;
        { tt::SysvScopedLock lk(mu_); old = cur_moniker_; cur_moniker_ = nb; }
        if (old) old->drop();
    }

    GuestRef<IUnknown> *grab_cur_moniker()
    {
        tt::SysvScopedLock lk(mu_);
        GuestRef<IUnknown> *m = cur_moniker_;
        if (m) m->grab();
        return m;
    }

    void reset_doc()
    {
        tt::SysvScopedLock lk(mu_);
        root_.reset();
        file_size_ = 0;
        doctype_.clear();
        charset_ = u"UTF-8";
        version_ = u"1.0";
    }

    static bool extract_xml_decl_attr(const std::string &decl, const char *attr, std::string *val)
    {
        size_t pos = decl.find(attr);
        while (pos != std::string::npos) {
            size_t end = pos + strlen(attr);
            bool ok_pre = (pos == 0 || isspace((unsigned char)decl[pos - 1]));
            while (end < decl.size() && isspace((unsigned char)decl[end])) end++;
            if (ok_pre && end < decl.size() && decl[end] == '=') {
                end++;
                while (end < decl.size() && isspace((unsigned char)decl[end])) end++;
                if (end < decl.size() && (decl[end] == '"' || decl[end] == '\'')) {
                    char q = decl[end++];
                    size_t close = decl.find(q, end);
                    if (close != std::string::npos) {
                        *val = decl.substr(end, close - end);
                        return true;
                    }
                }
            }
            pos = decl.find(attr, pos + 1);
        }
        return false;
    }

    HRESULT parse_xml_bytes(const std::string &xml)
    {
        std::u16string parsed_charset = u"UTF-8";
        std::u16string parsed_version = u"1.0";
        size_t s = 0;
        if (xml.size() >= 3 && (unsigned char)xml[0] == 0xEF && (unsigned char)xml[1] == 0xBB && (unsigned char)xml[2] == 0xBF) s = 3;
        while (s < xml.size() && isspace((unsigned char)xml[s])) s++;
        if (s + 5 <= xml.size() && xml.compare(s, 5, "<?xml") == 0 && (s + 5 == xml.size() || isspace((unsigned char)xml[s + 5]))) {
            size_t close = xml.find("?>", s + 5);
            if (close != std::string::npos) {
                std::string decl = xml.substr(s + 5, close - (s + 5));
                std::string ver, enc;
                if (extract_xml_decl_attr(decl, "version", &ver)) {
                    if (ver != "1.0") return (HRESULT)0xC00CE57F /* XML_E_INVALID_VERSION */;
                    parsed_version = tt_utf8_to_u16(ver.c_str(), ver.size());
                }
                if (extract_xml_decl_attr(decl, "encoding", &enc)) {
                    xmlCharEncodingHandlerPtr h = xmlFindCharEncodingHandler(enc.c_str());
                    if (!h) return (HRESULT)0xC00CE56E /* XML_E_INVALIDENCODING */;
                    xmlCharEncCloseFunc(h);
                    parsed_charset = tt_utf8_to_u16(enc.c_str(), enc.size());
                }
            }
        }
        if (xml.size() > (size_t)INT_MAX) return E_OUTOFMEMORY;
        xmlDocPtr doc = xmlReadMemory(xml.data(), (int)xml.size(), "document.xml", nullptr,
                                      XML_PARSE_NOERROR | XML_PARSE_NOWARNING | XML_PARSE_NONET | XML_PARSE_NOBLANKS);
        if (!doc) return E_FAIL;
        xmlNodePtr r = xmlDocGetRootElement(doc);
        auto new_root = r ? build_xml_elem(r) : std::shared_ptr<XmlNode>();
        std::u16string dt;
        if (doc->intSubset && doc->intSubset->name) {
            dt = ascii_upper_u16(tt_utf8_to_u16((const char *)doc->intSubset->name, strlen((const char *)doc->intSubset->name)));
        }
        xmlFreeDoc(doc);
        {
            tt::SysvScopedLock lk(mu_);
            root_ = new_root;
            file_size_ = xml.size();
            doctype_ = std::move(dt);
            charset_ = std::move(parsed_charset);
            version_ = std::move(parsed_version);
            ready_state_ = 4;
        }
        return new_root ? S_OK : E_FAIL;
    }

    HRESULT load_from_stream(IUnknown *pStm)
    {
        if (!tt_probe_com_iface(pStm, 3, true)) return E_INVALIDARG;
        tt::SelfPin pin(this);
        tt::Box<tt::TryBuf> xml_buf;
        if (!xml_buf) return E_OUTOFMEMORY;
        HRESULT hr = read_stream_all(pStm, &*xml_buf);
        if (hr < 0) return hr;
        std::string xml;
        if (xml_buf->size()) {
            if (!tt::try_str_reserve(xml, xml_buf->size())) return E_OUTOFMEMORY;
            xml.assign(xml_buf->data(), xml_buf->size());
        }
        return parse_xml_bytes(xml);
    }

    HRESULT save_to_stream(IUnknown *pStm)
    {
        if (!pStm || !tt_probe_com_iface(pStm, 3, true)) return E_INVALIDARG;
        tt::SelfPin pin(this);
        ISequentialStream_ *ss = nullptr;
        HRESULT hr = p123_qi_guest(pStm, IID_ISequentialStream_, &ss);
        if (hr < 0 || !ss) hr = p123_qi_guest(pStm, IID_IStream_, &ss);
        if (hr < 0 || !ss) return hr < 0 ? hr : E_NOINTERFACE;
        if (!tt_probe_com_iface(ss, 5, true)) { tt::com_release_safe(ss); return E_INVALIDARG; }
        tt::UnwindUndo ss_undo(static_cast<void *>(ss), [](void *p) { tt::com_release_safe(static_cast<ISequentialStream_ *>(p)); });
        struct SaveStage { ULONG written; uint8_t data[1]; };
        SaveStage *gbuf = nullptr;
        size_t gsz = 0;
        {
            std::shared_ptr<XmlNode> r;
            { tt::SysvScopedLock lk(mu_); r = root_; }
            std::string out = "<?xml version=\"1.0\"?>\r\n";
            if (r) serialize_xml_node(r, &out);
            gsz = out.size();
            size_t alloc_sz = 0;
            if (!tt::checked_add(offsetof(SaveStage, data), gsz ? gsz : 1, &alloc_sz)) {
                ss_undo.end(); tt::com_release_safe(ss); return E_OUTOFMEMORY;
            }
            gbuf = (SaveStage *)tt_heap_alloc(alloc_sz, false);
            if (!gbuf) { ss_undo.end(); tt::com_release_safe(ss); return E_OUTOFMEMORY; }
            gbuf->written = 0;
            if (gsz) memcpy(gbuf->data, out.data(), gsz);
        }
        tt::UnwindUndo gbuf_undo(gbuf, tt_heap_free);
        { tt::AppCall app; hr = ss->Write(gbuf->data, (ULONG)gsz, &gbuf->written); }
        gbuf_undo.end();
        tt_heap_free(gbuf);
        ss_undo.end();
        tt::com_release_safe(ss);
        return hr;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IDispatch_ || *piid == IID_IXMLDocument_) {
            AddRef();
            *out = static_cast<IXMLDocument_ *>(this);
            return S_OK;
        }
        if (*piid == IID_IXMLDocument2_) {
            AddRef();
            *out = static_cast<IXMLDocument2_ *>(&doc2_);
            return S_OK;
        }
        if (*piid == IID_IPersist_ || *piid == IID_IPersistStream_ || *piid == IID_IPersistStreamInit_) {
            AddRef();
            *out = static_cast<IPersistStreamInit_ *>(&persist_);
            return S_OK;
        }
        if (*piid == IID_IPersistMoniker_) {
            AddRef();
            *out = static_cast<IPersistMoniker_ *>(&persist_moniker_);
            return S_OK;
        }
        if (*piid == IID_IXMLError_) {
            AddRef();
            *out = static_cast<IXMLError_ *>(&xml_error_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 1; return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        if (!ti || !tt_mem_writable(ti, sizeof(void *))) return E_POINTER;
        *ti = nullptr;
        if (i != 0) return DISP_E_BADINDEX;
        return p123_poke_com(ti, new (std::nothrow) SimpleXmlTypeInfoObj(IID_IXMLDocument_, kXmlDocMembers, sizeof(kXmlDocMembers) / sizeof(kXmlDocMembers[0])));
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = {
            { "root", 1 }, { "fileSize", 2 }, { "URL", 3 }, { "mimeType", 4 },
            { "readyState", 5 }, { "charset", 6 }, { "version", 7 }, { "doctype", 8 }, { "createElement", 9 },
        };
        return dispatch_get_ids(kNames, sizeof(kNames) / sizeof(kNames[0]), names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        DISPPARAMS dp{};
        VARIANT args[4]{};
        if (!snapshot_dispparams(p, &dp, args, 4)) return E_INVALIDARG;
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) { VARIANT empty; tt_VariantInit(&empty); if (!tt_probe_poke_copy(res, &empty, sizeof(empty))) return E_POINTER; }
        tt::SelfPin pin(this);
        switch (id) {
        case 1: {
            IXMLElement_ *e = nullptr;
            HRESULT hr = get_root(&e);
            if (hr >= 0) { HRESULT phr = p123_publish_disp(res, e); if (phr < 0) return phr; } else if (e) e->Release();
            return hr;
        }
        case 2:
            { BSTR b = nullptr; HRESULT hr = get_fileSize(&b); if (hr >= 0) { HRESULT phr = p123_publish_bstr(res, b); if (phr < 0) return phr; } else tt_SysFreeString(b); return hr; }
        case 3:
            if (flags & DISPATCH_PROPERTYPUT_) {
                if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
                std::u16string s; if (variant_to_bstr(args[0], &s) < 0) return DISP_E_TYPEMISMATCH;
                BSTR b = alloc_bstr_u16(s); HRESULT hr = put_URL(b); tt_SysFreeString(b); return hr;
            }
            { BSTR b = nullptr; HRESULT hr = get_URL(&b); if (hr >= 0) { HRESULT phr = p123_publish_bstr(res, b); if (phr < 0) return phr; } else tt_SysFreeString(b); return hr; }
        case 4:
            { BSTR b = nullptr; HRESULT hr = get_mimeType(&b); if (hr >= 0) { HRESULT phr = p123_publish_bstr(res, b); if (phr < 0) return phr; } else tt_SysFreeString(b); return hr; }
        case 5:
            { LONG rs = 0; HRESULT hr = get_readyState(&rs); if (hr >= 0) { HRESULT phr = p123_publish_i4(res, rs); if (phr < 0) return phr; } return hr; }
        case 6:
            if (flags & DISPATCH_PROPERTYPUT_) {
                if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
                std::u16string s; if (variant_to_bstr(args[0], &s) < 0) return DISP_E_TYPEMISMATCH;
                BSTR b = alloc_bstr_u16(s); HRESULT hr = put_charset(b); tt_SysFreeString(b); return hr;
            }
            { BSTR b = nullptr; HRESULT hr = get_charset(&b); if (hr >= 0) { HRESULT phr = p123_publish_bstr(res, b); if (phr < 0) return phr; } else tt_SysFreeString(b); return hr; }
        case 7:
            { BSTR b = nullptr; HRESULT hr = get_version(&b); if (hr >= 0) { HRESULT phr = p123_publish_bstr(res, b); if (phr < 0) return phr; } else tt_SysFreeString(b); return hr; }
        case 8:
            { BSTR b = nullptr; HRESULT hr = get_doctype(&b); if (hr >= 0) { HRESULT phr = p123_publish_bstr(res, b); if (phr < 0) return phr; } else tt_SysFreeString(b); return hr; }
        case 9: {
            if (dp.cArgs < 1 || dp.cArgs > 2) return DISP_E_BADPARAMCOUNT_;
            VARIANT vtype = args[dp.cArgs - 1];
            VARIANT v1; tt_VariantInit(&v1);
            if (dp.cArgs == 2) v1 = args[0];
            IXMLElement_ *el = nullptr;
            HRESULT hr = createElement(vtype, v1, &el);
            if (hr >= 0) { HRESULT phr = p123_publish_disp(res, el); if (phr < 0) return phr; } else if (el) el->Release();
            return hr;
        }
        default:
            return DISP_E_MEMBERNOTFOUND;
        }
    }

    HRESULT WINAPI get_root(IXMLElement_ **p) override
    {
        if (!p) return E_INVALIDARG;
        if (!tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        std::shared_ptr<XmlNode> r;
        { tt::SysvScopedLock lk(mu_); r = root_; }
        if (!r) return E_FAIL;
        auto *w = new (std::nothrow) XmlElemObj(std::move(r));
        if (!w) return E_OUTOFMEMORY;
        *p = w;
        return S_OK;
    }
    HRESULT WINAPI get_fileSize(BSTR *p) override
    {
        if (!p) return E_INVALIDARG;
        if (!tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        size_t sz = 0;
        { tt::SysvScopedLock lk(mu_); sz = file_size_; }
        return p123_poke_bstr(p, alloc_bstr_utf8(std::to_string(sz)));
    }
    HRESULT WINAPI get_fileModifiedDate(BSTR *p) override
    {
        if (!p) return E_INVALIDARG;
        if (!tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        return p123_poke_bstr(p, alloc_bstr_u16(u""));
    }
    HRESULT WINAPI get_fileUpdatedDate(BSTR *p) override
    {
        if (!p) return E_INVALIDARG;
        if (!tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        return p123_poke_bstr(p, alloc_bstr_u16(u""));
    }
    HRESULT WINAPI get_URL(BSTR *p) override
    {
        if (!p) return E_INVALIDARG;
        if (!tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        std::u16string u;
        { tt::SysvScopedLock lk(mu_); u = url_; }
        return p123_poke_bstr(p, alloc_bstr_u16(u));
    }
    HRESULT WINAPI put_URL(BSTR p) override
    {
        std::u16string s;
        if (!safe_read_wstr(p, &s)) return E_INVALIDARG;
        {
            tt::SysvScopedLock lk(mu_);
            url_ = s;
        }
        if (s.empty()) {
            reset_doc();
            return S_OK;
        }
        auto close_h = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(P123_API("kernel32", "CloseHandle"));
        if (!close_h) return E_FAIL;
        HANDLE hf = tt_open_local_url_file(s, false);
        if (hf == (HANDLE)(LONG_PTR)-1) return (HRESULT)0x800C0005 /* INET_E_RESOURCE_NOT_FOUND */;
        tt::TryBuf xml_buf;
        constexpr size_t kXmlChunk = 65536;
        auto chunk = tt::try_make_unique<uint8_t[]>(kXmlChunk);
        if (!chunk) { close_h(hf); return E_OUTOFMEMORY; }
        for (;;) {
            DWORD got = 0;
            if (!tt_file_read_host(hf, chunk.get(), (DWORD)kXmlChunk, &got)) { close_h(hf); return E_FAIL; }
            if (got == 0) break;
            if (!xml_buf.append(chunk.get(), got)) { close_h(hf); return E_OUTOFMEMORY; }
        }
        close_h(hf);
        std::string xml;
        if (xml_buf.size()) {
            if (!tt::try_str_reserve(xml, xml_buf.size())) return E_OUTOFMEMORY;
            xml.assign(xml_buf.data(), xml_buf.size());
        }
        return parse_xml_bytes(xml);
    }
    HRESULT WINAPI get_mimeType(BSTR *p) override
    {
        if (!p) return E_INVALIDARG;
        if (!tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        return p123_poke_bstr(p, alloc_bstr_u16(u"text/xml"));
    }
    HRESULT WINAPI get_readyState(LONG *p) override
    {
        if (!p) return E_INVALIDARG;
        if (!tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        LONG rs = 0;
        { tt::ScopedLock lk(mu_); rs = ready_state_; }
        *p = rs;
        return S_OK;
    }
    HRESULT WINAPI get_charset(BSTR *p) override
    {
        if (!p) return E_INVALIDARG;
        if (!tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        std::u16string c;
        { tt::SysvScopedLock lk(mu_); c = charset_; }
        return p123_poke_bstr(p, alloc_bstr_u16(c));
    }
    HRESULT WINAPI put_charset(BSTR p) override
    {
        std::u16string s;
        if (!safe_read_wstr(p, &s)) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        charset_ = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI get_version(BSTR *p) override
    {
        if (!p) return E_INVALIDARG;
        if (!tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        std::u16string v;
        { tt::SysvScopedLock lk(mu_); v = version_; }
        return p123_poke_bstr(p, alloc_bstr_u16(v));
    }
    HRESULT WINAPI get_doctype(BSTR *p) override
    {
        if (!p) return E_INVALIDARG;
        if (!tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        *p = nullptr;
        std::u16string d;
        { tt::SysvScopedLock lk(mu_); d = doctype_; }
        if (d.empty()) return S_FALSE;
        return p123_poke_bstr(p, alloc_bstr_u16(d));
    }
    HRESULT WINAPI get_dtdURL(BSTR *p) override
    {
        if (!p) return E_INVALIDARG;
        if (!tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        std::u16string d;
        { tt::SysvScopedLock lk(mu_); d = dtd_url_; }
        return p123_poke_bstr(p, alloc_bstr_u16(d));
    }
    HRESULT WINAPI createElement(VARIANT vType, VARIANT var1, IXMLElement_ **ppElem) override
    {
        if (!ppElem) return E_INVALIDARG;
        if (!tt_mem_writable(ppElem, sizeof(void *))) return E_POINTER;
        *ppElem = nullptr;
        tt::SelfPin pin(this);
        LONG t = 0;
        if (variant_to_long(vType, &t) < 0) return E_INVALIDARG;
        if (t < 0 || t > 6) return E_NOTIMPL;
        std::u16string tag;
        VARIANT v1;
        if (unwrap_variant_value(var1, &v1) >= 0 && v1.vt == VT_BSTR && v1.bstrVal) {
            if (!safe_read_wstr(v1.bstrVal, &tag)) return E_INVALIDARG;
            tag = ascii_upper_u16(tag);
        }
        auto node = try_shared<XmlNode>(t, std::move(tag));
        if (!node) return E_OUTOFMEMORY;
        auto *el = new (std::nothrow) XmlElemObj(std::move(node));
        if (!el) return E_OUTOFMEMORY;
        if (!p123_poke(ppElem, static_cast<IXMLElement_ *>(el))) { el->Release(); return E_POINTER; }
        return S_OK;
    }
};

/* ==================================================================
 * GROUP 5: msi — MsiInstaller, MsiServer, MsiServerMessage, MsiServerX3 (4 classes)
 * ================================================================== */

struct FILETIME_ { DWORD dwLowDateTime, dwHighDateTime; };
struct SYSTEMTIME_ { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; };

static HRESULT msi_throw(EXCEPINFO *ex, const char16_t *desc)
{
    if (ex && tt_mem_writable(ex, sizeof(EXCEPINFO))) {
        EXCEPINFO local{};
        local.wCode = 1000;
        local.bstrSource = alloc_bstr_u16(u"Msi API Error");
        local.bstrDescription = alloc_bstr_u16(desc);
        if (!tt_probe_poke_copy(ex, &local, sizeof(local))) {
            tt_SysFreeString(local.bstrSource);
            tt_SysFreeString(local.bstrDescription);
        }
    }
    return DISP_E_EXCEPTION_;
}

static bool msi_opt_arg_empty(const VARIANT &v)
{
    VARIANT u;
    if (unwrap_variant_value(v, &u) < 0) return false;
    return u.vt == VT_EMPTY || (u.vt == VT_ERROR && u.lVal == (LONG)0x80020004u);
}

static bool msi_strict_bstr(const VARIANT &v, std::u16string *out, bool *is_null = nullptr)
{
    VARIANT u;
    if (unwrap_variant_value(v, &u) < 0) return false;
    if (u.vt != VT_BSTR) return false;
    if (is_null) *is_null = (u.bstrVal == nullptr);
    return safe_read_wstr(u.bstrVal, out);
}

static bool msi_strict_long(const VARIANT &v, LONG *out)
{
    VARIANT u;
    if (unwrap_variant_value(v, &u) < 0) return false;
    switch (u.vt) {
    case VT_I4: *out = u.lVal; return true;
    case VT_I2: *out = u.iVal; return true;
    case VT_UI1: *out = u.bVal; return true;
    case VT_UI2: *out = (LONG)u.uiVal; return true;
    case VT_UI4: *out = (LONG)u.ulVal; return true;
    case VT_INT: *out = u.intVal; return true;
    case VT_UINT: *out = (LONG)u.uintVal; return true;
    case VT_BOOL: *out = u.boolVal ? -1 : 0; return true;
    default: return false;
    }
}

class MsiStringListEnumObj final : public IEnumVARIANT_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::u16string> items_;
    size_t pos_ = 0;
public:
    explicit MsiStringListEnumObj(std::vector<std::u16string> items) : items_(std::move(items)) {}
    ~MsiStringListEnumObj() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IEnumVARIANT_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) tt_com_delete_ms(this); return (ULONG)r; }
    HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pFetched) override
    {
        if (pFetched && !tt_mem_writable(pFetched, sizeof(ULONG))) return E_POINTER;
        if (!rgVar) {
            if (pFetched && !p123_poke(pFetched, (ULONG)0)) return E_POINTER;
            return S_FALSE;
        }
        size_t bytes = 0;
        if (celt > 0 && (!tt::checked_mul((size_t)celt, sizeof(VARIANT), &bytes) || !tt_mem_writable(rgVar, bytes)))
            return E_POINTER;
        if (pFetched && !p123_poke(pFetched, (ULONG)0)) return E_POINTER;
        size_t start = 0, take = 0;
        {
            tt::SysvScopedLock lk(mu_);
            start = pos_;
            size_t avail = start < items_.size() ? items_.size() - start : 0;
            take = (size_t)celt < avail ? (size_t)celt : avail;
            pos_ += take;
        }
        auto rollback_pos = [&]() {
            tt::SysvScopedLock lk(mu_);
            if (pos_ == start + take) pos_ = start;
        };
        std::vector<VARIANT> tmp;
        if (take > 0 && !tt::try_vec_grow(tmp, take)) { rollback_pos(); return E_OUTOFMEMORY; }
        for (size_t i = 0; i < take; i++) {
            VARIANT v;
            tt_VariantInit(&v);
            v.vt = VT_BSTR;
            v.bstrVal = alloc_bstr_u16(items_[start + i]);
            if (!v.bstrVal) {
                for (VARIANT &tv : tmp) tt_VariantClear(&tv);
                rollback_pos();
                return E_OUTOFMEMORY;
            }
            tmp.push_back(v);
        }
        ULONG fetched = (ULONG)tmp.size();
        bool ok = true;
        size_t done = 0;
        if (fetched > 0 && !tt_mem_writable(rgVar, fetched * sizeof(VARIANT))) ok = false;
        if (ok && pFetched && !p123_poke(pFetched, fetched)) ok = false;
        if (ok && fetched > 0 && !p123_poke_copy_done(rgVar, tmp.data(), fetched * sizeof(VARIANT), &done)) {
            if (done) p123_poke_zero(rgVar, done);
            if (pFetched) p123_poke(pFetched, (ULONG)0);
            ok = false;
        }
        if (!ok) {
            for (VARIANT &tv : tmp) tt_VariantClear(&tv);
            rollback_pos();
            return E_POINTER;
        }
        return (fetched == celt) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        tt::ScopedLock lk(mu_);
        if (pos_ >= items_.size() || (size_t)celt > items_.size() - pos_) { pos_ = items_.size(); return S_FALSE; }
        pos_ += celt;
        return S_OK;
    }
    HRESULT WINAPI Reset() override { tt::ScopedLock lk(mu_); pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumVARIANT_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
        *ppEnum = nullptr;
        /* Win11 msi.dll StringList IEnumVARIANT::Clone resets to index 0 (msi:automation) */
        auto *en = new (std::nothrow) MsiStringListEnumObj(items_);
        if (!en) return E_OUTOFMEMORY;
        *ppEnum = en;
        return S_OK;
    }
};

class MsiStringListObj final : public IDispatch {
    LONG refs_ = 1;
    std::vector<std::u16string> items_;
public:
    explicit MsiStringListObj(std::vector<std::u16string> items) : items_(std::move(items)) {}
    ~MsiStringListObj() = default;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IDispatch_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) tt_com_delete_ms(this); return (ULONG)r; }
    static const DispNameEntry *strlist_names(size_t *n)
    {
        static const DispNameEntry kNames[] = { { "Item", 0 }, { "Count", 1 }, { "_NewEnum", -4 } };
        *n = 3; return kNames;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        size_t cnt = 0; const DispNameEntry *t = strlist_names(&cnt);
        return make_p123_typeinfo(i, ti, IID_IDispatch_, t, cnt, "StringList");
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        size_t cnt = 0; const DispNameEntry *t = strlist_names(&cnt);
        return dispatch_get_ids(t, cnt, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (id != 0 && id != 1 && id != -4) return DISP_E_MEMBERNOTFOUND;
        if (!probe_dispparams(p)) return E_INVALIDARG;
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) tt_VariantInit(res);
        if (id == 1) {
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            if (res) { res->vt = VT_I4; res->lVal = (LONG)items_.size(); }
            return S_OK;
        }
        if (id == 0) {
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            if (p->cArgs < 1) return DISP_E_TYPEMISMATCH;
            LONG idx = 0;
            if (!msi_strict_long(p->rgvarg[0], &idx)) return DISP_E_TYPEMISMATCH;
            if (idx < 0 || (size_t)idx >= items_.size()) return DISP_E_BADINDEX;
            if (res) { res->vt = VT_BSTR; res->bstrVal = alloc_bstr_u16(items_[(size_t)idx]); }
            return S_OK;
        }
        auto *en = new (std::nothrow) MsiStringListEnumObj(items_);
        if (!en) return E_OUTOFMEMORY;
        if (res) { res->vt = VT_UNKNOWN; res->punkVal = en; } else en->Release();
        return S_OK;
    }
};

class MsiRecordObj final : public IDispatch {
    LONG refs_ = 1;
    DWORD h_;
public:
    explicit MsiRecordObj(DWORD h) : h_(h)
    {
        LiveComMap<MsiRecordObj>::instance().add(static_cast<IDispatch *>(this), this);
    }
    ~MsiRecordObj()
    {
        LiveComMap<MsiRecordObj>::instance().remove(static_cast<IDispatch *>(this));
        if (h_) {
            auto ch = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiCloseHandle"));
            if (ch) ch(h_);
        }
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    DWORD handle() const { return h_; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IDispatch_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) tt_com_delete_ms(this); return (ULONG)r; }
    static const DispNameEntry *rec_names(size_t *n)
    {
        static const DispNameEntry kNames[] = {
            { "FieldCount", 0 }, { "StringData", 1 }, { "IntegerData", 2 },
            { "SetStream", 3 }, { "ReadStream", 4 }, { "DataSize", 5 },
            { "IsNull", 6 }, { "ClearData", 7 }, { "FormatText", 8 },
        };
        *n = sizeof(kNames) / sizeof(kNames[0]); return kNames;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        size_t cnt = 0; const DispNameEntry *t = rec_names(&cnt);
        return make_p123_typeinfo(i, ti, IID_IDispatch_, t, cnt, "Record");
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        size_t cnt = 0; const DispNameEntry *t = rec_names(&cnt);
        return dispatch_get_ids(t, cnt, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ex, UINT *) override
    {
        if (id < 0 || id > 8) return DISP_E_MEMBERNOTFOUND;
        DISPPARAMS dp{};
        VARIANT args[4]{};
        if (!snapshot_dispparams(p, &dp, args, 4)) return E_INVALIDARG;
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) { VARIANT empty; tt_VariantInit(&empty); if (!tt_probe_poke_copy(res, &empty, sizeof(empty))) return E_POINTER; }
        tt::SelfPin pin(this);
        switch (id) {
        case 0: { /* FieldCount */
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            auto gfc = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiRecordGetFieldCount"));
            UINT c = gfc ? gfc(h_) : 0;
            return p123_publish_i4(res, (LONG)c);
        }
        case 1: { /* StringData */
            if (flags & DISPATCH_PROPERTYPUT_) {
                if (dp.cArgs != 2) return DISP_E_BADPARAMCOUNT_;
                LONG fld = 0;
                std::u16string s;
                if (!msi_strict_long(args[1], &fld) || variant_to_bstr(args[0], &s) < 0) return DISP_E_TYPEMISMATCH;
                auto gfc = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiRecordGetFieldCount"));
                UINT fc = gfc ? gfc(h_) : 0;
                if (fld < 0 || (UINT)fld > fc) return msi_throw(ex, u"StringData,Field");
                auto ssw = reinterpret_cast<UINT (WINAPI *)(DWORD, UINT, const WCHAR *)>(P123_API("msi", "MsiRecordSetStringW"));
                UINT r = ssw ? ssw(h_, (UINT)fld, reinterpret_cast<const WCHAR *>(s.c_str())) : 1;
                return r == 0 ? S_OK : msi_throw(ex, u"StringData,Field");
            }
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            LONG fld = 0;
            if (!msi_strict_long(args[0], &fld)) return DISP_E_TYPEMISMATCH;
            if (fld < 0) return msi_throw(ex, u"StringData,Field");
            auto gsw = reinterpret_cast<UINT (WINAPI *)(DWORD, UINT, WCHAR *, DWORD *)>(P123_API("msi", "MsiRecordGetStringW"));
            if (!gsw) return E_FAIL;
            DWORD sz = 0;
            UINT r = gsw(h_, (UINT)fld, nullptr, &sz);
            if (r == 234 /* ERROR_MORE_DATA */ || r == 0) {
                DWORD sz2 = 0;
                if (!tt::checked_add(sz, (DWORD)1, &sz2)) return E_OUTOFMEMORY;
                std::vector<WCHAR> buf;
                if (!tt::try_vec_grow(buf, (size_t)sz2)) return E_OUTOFMEMORY;
                buf.assign((size_t)sz2, 0);
                r = gsw(h_, (UINT)fld, buf.data(), &sz2);
                if (r == 0) {
                    if (res) {
                        BSTR b = tt_alloc_bstr(buf.data(), (size_t)sz2);
                        if (!b) return E_OUTOFMEMORY;
                        return p123_publish_bstr(res, b);
                    }
                    return S_OK;
                }
            }
            if (res) {
                BSTR b = alloc_bstr_u16(u"");
                if (!b) return E_OUTOFMEMORY;
                return p123_publish_bstr(res, b);
            }
            return S_OK;
        }
        case 2: { /* IntegerData */
            if (flags & DISPATCH_PROPERTYPUT_) {
                if (dp.cArgs != 2) return DISP_E_BADPARAMCOUNT_;
                LONG fld = 0, val = 0;
                if (!msi_strict_long(args[1], &fld) || !msi_strict_long(args[0], &val)) return DISP_E_TYPEMISMATCH;
                auto gfc = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiRecordGetFieldCount"));
                UINT fc = gfc ? gfc(h_) : 0;
                if (fld < 0 || (UINT)fld > fc) return msi_throw(ex, u"IntegerData,Field");
                auto si = reinterpret_cast<UINT (WINAPI *)(DWORD, UINT, INT)>(P123_API("msi", "MsiRecordSetInteger"));
                UINT r = si ? si(h_, (UINT)fld, (INT)val) : 1;
                return r == 0 ? S_OK : msi_throw(ex, u"IntegerData,Field");
            }
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            LONG fld = 0;
            if (!msi_strict_long(args[0], &fld)) return DISP_E_TYPEMISMATCH;
            if (fld < 0) return msi_throw(ex, u"IntegerData,Field");
            auto gi = reinterpret_cast<INT (WINAPI *)(DWORD, UINT)>(P123_API("msi", "MsiRecordGetInteger"));
            INT val = gi ? gi(h_, (UINT)fld) : (INT)0x80000000;
            return p123_publish_i4(res, (LONG)val);
        }
        case 5: { /* DataSize */
            if (!(flags & DISPATCH_PROPERTYGET_) || dp.cArgs != 1) return DISP_E_MEMBERNOTFOUND;
            LONG fld = 0;
            if (!msi_strict_long(args[0], &fld)) return DISP_E_TYPEMISMATCH;
            auto ds = reinterpret_cast<DWORD (WINAPI *)(DWORD, UINT)>(P123_API("msi", "MsiRecordDataSize"));
            return p123_publish_i4(res, (LONG)(ds ? ds(h_, (UINT)fld) : 0));
        }
        case 6: { /* IsNull */
            if (!(flags & DISPATCH_PROPERTYGET_) || dp.cArgs != 1) return DISP_E_MEMBERNOTFOUND;
            LONG fld = 0;
            if (!msi_strict_long(args[0], &fld)) return DISP_E_TYPEMISMATCH;
            auto isn = reinterpret_cast<BOOL (WINAPI *)(DWORD, UINT)>(P123_API("msi", "MsiRecordIsNull"));
            return p123_publish_bool(res, (isn && isn(h_, (UINT)fld)) ? VARIANT_TRUE : VARIANT_FALSE);
        }
        case 7: { /* ClearData */
            if (!(flags & DISPATCH_METHOD_)) return DISP_E_MEMBERNOTFOUND;
            auto cd = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiRecordClearData"));
            if (cd) cd(h_);
            return S_OK;
        }
        default:
            return DISP_E_MEMBERNOTFOUND;
        }
    }
};

static bool msi_extract_record_handle(const VARIANT &v, DWORD *out_h)
{
    *out_h = 0;
    VARIANT u;
    if (unwrap_variant_value(v, &u) < 0) return false;
    if (u.vt == VT_EMPTY || u.vt == VT_NULL) return true;
    if (u.vt != VT_DISPATCH && u.vt != VT_UNKNOWN) return false;
    IUnknown *unk = (u.vt == VT_DISPATCH) ? static_cast<IUnknown *>(u.pdispVal) : u.punkVal;
    if (!unk) return true;
    MsiRecordObj *rec = LiveComMap<MsiRecordObj>::instance().acquire(unk);
    if (!rec) return false;
    *out_h = rec->handle();
    rec->Release();
    return true;
}

class MsiSummaryInfoObj final : public IDispatch {
    LONG refs_ = 1;
    DWORD h_;
public:
    explicit MsiSummaryInfoObj(DWORD h) : h_(h) {}
    ~MsiSummaryInfoObj()
    {
        if (h_) {
            auto ch = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiCloseHandle"));
            if (ch) ch(h_);
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IDispatch_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) tt_com_delete_ms(this); return (ULONG)r; }
    static const DispNameEntry *suminfo_names(size_t *n)
    {
        static const DispNameEntry kNames[] = { { "Property", 1 }, { "PropertyCount", 2 }, { "Persist", 3 } };
        *n = 3; return kNames;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        size_t cnt = 0; const DispNameEntry *t = suminfo_names(&cnt);
        return make_p123_typeinfo(i, ti, IID_IDispatch_, t, cnt, "SummaryInfo");
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        size_t cnt = 0; const DispNameEntry *t = suminfo_names(&cnt);
        return dispatch_get_ids(t, cnt, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ex, UINT *) override
    {
        if (id < 1 || id > 3) return DISP_E_MEMBERNOTFOUND;
        if (!probe_dispparams(p)) return E_INVALIDARG;
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) tt_VariantInit(res);
        if (id == 2) {
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            auto gpc = reinterpret_cast<UINT (WINAPI *)(DWORD, UINT *)>(P123_API("msi", "MsiSummaryInfoGetPropertyCount"));
            UINT cnt = 0;
            if (gpc) gpc(h_, &cnt);
            if (res) { res->vt = VT_I4; res->lVal = (LONG)cnt; }
            return S_OK;
        }
        if (id == 3) {
            if (!(flags & DISPATCH_METHOD_)) return DISP_E_MEMBERNOTFOUND;
            auto per = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiSummaryInfoPersist"));
            UINT r = per ? per(h_) : 1;
            return r == 0 ? S_OK : msi_throw(ex, u"Persist");
        }
        /* Property */
        if (flags & DISPATCH_PROPERTYPUT_) {
            if (p->cArgs != 2) return DISP_E_BADPARAMCOUNT_;
            LONG pid = 0;
            if (!msi_strict_long(p->rgvarg[1], &pid)) return DISP_E_TYPEMISMATCH;
            if (pid < 0 || pid > 19) return msi_throw(ex, u"Property,Pid");
            VARIANT val;
            if (unwrap_variant_value(p->rgvarg[0], &val) < 0) return DISP_E_TYPEMISMATCH;
            auto sp = reinterpret_cast<UINT (WINAPI *)(DWORD, UINT, UINT, INT, FILETIME_ *, const WCHAR *)>(P123_API("msi", "MsiSummaryInfoSetPropertyW"));
            if (!sp) return E_FAIL;
            UINT r = 87;
            if (val.vt == VT_I2) {
                r = sp(h_, (UINT)pid, VT_I2, val.iVal, nullptr, nullptr);
            } else if (val.vt == VT_I4) {
                r = sp(h_, (UINT)pid, VT_I4, val.lVal, nullptr, nullptr);
            } else if (val.vt == VT_BSTR) {
                std::u16string s;
                if (!safe_read_wstr(val.bstrVal, &s)) return E_INVALIDARG;
                r = sp(h_, (UINT)pid, 30 /* VT_LPSTR */, 0, nullptr, reinterpret_cast<const WCHAR *>(s.c_str()));
            } else if (val.vt == VT_DATE) {
                auto vt2st = reinterpret_cast<INT (WINAPI *)(double, SYSTEMTIME_ *)>(P123_API("oleaut32", "VariantTimeToSystemTime"));
                auto st2ft = reinterpret_cast<BOOL (WINAPI *)(const SYSTEMTIME_ *, FILETIME_ *)>(P123_API("kernel32", "SystemTimeToFileTime"));
                auto lft2ft = reinterpret_cast<BOOL (WINAPI *)(const FILETIME_ *, FILETIME_ *)>(P123_API("kernel32", "LocalFileTimeToFileTime"));
                SYSTEMTIME_ st = {};
                FILETIME_ lft = {}, ft = {};
                if (vt2st && st2ft && lft2ft && vt2st(val.dblVal, &st) && st2ft(&st, &lft) && lft2ft(&lft, &ft))
                    r = sp(h_, (UINT)pid, 64 /* VT_FILETIME */, 0, &ft, nullptr);
            } else if (val.vt == VT_EMPTY) {
                r = sp(h_, (UINT)pid, VT_EMPTY, 0, nullptr, nullptr);
            } else {
                return DISP_E_TYPEMISMATCH;
            }
            return r == 0 ? S_OK : msi_throw(ex, u"Property,Pid");
        }
        if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
        if (p->cArgs != 1) return DISP_E_BADPARAMCOUNT_;
        LONG pid = 0;
        if (!msi_strict_long(p->rgvarg[0], &pid)) return DISP_E_TYPEMISMATCH;
        if (pid < 0 || pid > 19) return msi_throw(ex, u"Property,Pid");
        auto gp = reinterpret_cast<UINT (WINAPI *)(DWORD, UINT, UINT *, INT *, FILETIME_ *, WCHAR *, DWORD *)>(P123_API("msi", "MsiSummaryInfoGetPropertyW"));
        if (!gp) return E_FAIL;
        UINT dt = 0;
        INT ival = 0;
        FILETIME_ ft = {};
        std::vector<WCHAR> buf;
        if (!tt::try_vec_grow(buf, 1024)) return E_OUTOFMEMORY;
        buf.assign(1024, 0);
        DWORD sz = (DWORD)buf.size();
        UINT r = gp(h_, (UINT)pid, &dt, &ival, &ft, buf.data(), &sz);
        if (r == 234 /* ERROR_MORE_DATA */) {
            DWORD sz2 = 0;
            if (!tt::checked_add(sz, (DWORD)1, &sz2) || !tt::try_vec_grow(buf, (size_t)sz2))
                return E_OUTOFMEMORY;
            buf.assign((size_t)sz2, 0);
            r = gp(h_, (UINT)pid, &dt, &ival, &ft, buf.data(), &sz2);
            if (r == 0) sz = sz2;
        }
        if (r != 0) return msi_throw(ex, u"Property,Pid");
        if (!res) return S_OK;
        if (dt == VT_I2 || dt == VT_I4) {
            res->vt = VT_I4; res->lVal = (LONG)ival;
        } else if (dt == 30 /* VT_LPSTR */) {
            BSTR b = tt_alloc_bstr(buf.data(), (size_t)sz);
            if (!b) return E_OUTOFMEMORY;
            res->vt = VT_BSTR;
            res->bstrVal = b;
        } else if (dt == 64 /* VT_FILETIME */) {
            auto ft2lft = reinterpret_cast<BOOL (WINAPI *)(const FILETIME_ *, FILETIME_ *)>(P123_API("kernel32", "FileTimeToLocalFileTime"));
            auto ft2st = reinterpret_cast<BOOL (WINAPI *)(const FILETIME_ *, SYSTEMTIME_ *)>(P123_API("kernel32", "FileTimeToSystemTime"));
            auto st2vt = reinterpret_cast<INT (WINAPI *)(SYSTEMTIME_ *, double *)>(P123_API("oleaut32", "SystemTimeToVariantTime"));
            FILETIME_ lft = {};
            SYSTEMTIME_ st = {};
            double d = 0.0;
            if (ft2lft && ft2st && st2vt && ft2lft(&ft, &lft) && ft2st(&lft, &st) && st2vt(&st, &d)) {
                res->vt = VT_DATE; res->dblVal = d;
            }
        }
        return S_OK;
    }
};

class MsiViewObj final : public IDispatch {
    LONG refs_ = 1;
    DWORD h_;
public:
    explicit MsiViewObj(DWORD h) : h_(h) {}
    ~MsiViewObj()
    {
        if (h_) {
            auto ch = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiCloseHandle"));
            if (ch) ch(h_);
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IDispatch_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) tt_com_delete_ms(this); return (ULONG)r; }
    static const DispNameEntry *view_names(size_t *n)
    {
        static const DispNameEntry kNames[] = {
            { "Execute", 1 }, { "Fetch", 2 }, { "Modify", 3 }, { "Close", 4 }, { "ColumnInfo", 5 },
        };
        *n = 5; return kNames;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        size_t cnt = 0; const DispNameEntry *t = view_names(&cnt);
        return make_p123_typeinfo(i, ti, IID_IDispatch_, t, cnt, "View");
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        size_t cnt = 0; const DispNameEntry *t = view_names(&cnt);
        return dispatch_get_ids(t, cnt, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ex, UINT *) override
    {
        if (id < 1 || id > 5) return DISP_E_MEMBERNOTFOUND;
        if (!probe_dispparams(p)) return E_INVALIDARG;
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) tt_VariantInit(res);
        switch (id) {
        case 1: { /* Execute([record]) */
            if (!(flags & DISPATCH_METHOD_)) return DISP_E_MEMBERNOTFOUND;
            DWORD hrec = 0;
            if (p->cArgs >= 1 && !msi_extract_record_handle(p->rgvarg[p->cArgs - 1], &hrec)) return DISP_E_TYPEMISMATCH;
            auto exfn = reinterpret_cast<UINT (WINAPI *)(DWORD, DWORD)>(P123_API("msi", "MsiViewExecute"));
            UINT r = exfn ? exfn(h_, hrec) : 1;
            return r == 0 ? S_OK : msi_throw(ex, u"Execute,Params");
        }
        case 2: { /* Fetch() */
            if (!(flags & DISPATCH_METHOD_)) return DISP_E_MEMBERNOTFOUND;
            auto ffn = reinterpret_cast<UINT (WINAPI *)(DWORD, DWORD *)>(P123_API("msi", "MsiViewFetch"));
            DWORD hrec = 0;
            UINT r = ffn ? ffn(h_, &hrec) : 1;
            if (r == 259 /* ERROR_NO_MORE_ITEMS */) {
                if (res) { res->vt = VT_DISPATCH; res->pdispVal = nullptr; }
                return S_OK;
            }
            if (r != 0) return msi_throw(ex, u"Fetch");
            auto *rec = new (std::nothrow) MsiRecordObj(hrec);
            if (!rec) {
                auto ch = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiCloseHandle"));
                if (ch) ch(hrec);
                return E_OUTOFMEMORY;
            }
            if (res) { res->vt = VT_DISPATCH; res->pdispVal = rec; } else rec->Release();
            return S_OK;
        }
        case 3: { /* Modify(mode, record) */
            if (!(flags & DISPATCH_METHOD_)) return DISP_E_MEMBERNOTFOUND;
            if (p->cArgs != 2) return DISP_E_BADPARAMCOUNT_;
            LONG mode = 0;
            DWORD hrec = 0;
            if (!msi_strict_long(p->rgvarg[1], &mode) || !msi_extract_record_handle(p->rgvarg[0], &hrec))
                return DISP_E_TYPEMISMATCH;
            if (!hrec) return msi_throw(ex, u"Modify,Mode,Record");
            auto mfn = reinterpret_cast<UINT (WINAPI *)(DWORD, INT, DWORD)>(P123_API("msi", "MsiViewModify"));
            UINT r = mfn ? mfn(h_, (INT)mode, hrec) : 1;
            return r == 0 ? S_OK : msi_throw(ex, u"Modify,Mode,Record");
        }
        case 4: { /* Close() */
            if (!(flags & DISPATCH_METHOD_)) return DISP_E_MEMBERNOTFOUND;
            auto cfn = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiViewClose"));
            UINT r = cfn ? cfn(h_) : 1;
            return r == 0 ? S_OK : msi_throw(ex, u"Close");
        }
        default:
            return DISP_E_MEMBERNOTFOUND;
        }
    }
};

class MsiDatabaseObj final : public IDispatch {
    LONG refs_ = 1;
    DWORD h_;
public:
    explicit MsiDatabaseObj(DWORD h) : h_(h) {}
    ~MsiDatabaseObj()
    {
        if (h_) {
            auto ch = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiCloseHandle"));
            if (ch) ch(h_);
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IDispatch_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) tt_com_delete_ms(this); return (ULONG)r; }
    static const DispNameEntry *db_names(size_t *n)
    {
        static const DispNameEntry kNames[] = {
            { "DatabaseState", 1 }, { "SummaryInformation", 2 }, { "OpenView", 3 }, { "Commit", 4 },
        };
        *n = 4; return kNames;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        size_t cnt = 0; const DispNameEntry *t = db_names(&cnt);
        return make_p123_typeinfo(i, ti, IID_IDispatch_, t, cnt, "Database");
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        size_t cnt = 0; const DispNameEntry *t = db_names(&cnt);
        return dispatch_get_ids(t, cnt, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ex, UINT *) override
    {
        if (id < 1 || id > 4) return DISP_E_MEMBERNOTFOUND;
        if (!probe_dispparams(p)) return E_INVALIDARG;
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) tt_VariantInit(res);
        switch (id) {
        case 1: { /* DatabaseState */
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            auto ds = reinterpret_cast<INT (WINAPI *)(DWORD)>(P123_API("msi", "MsiGetDatabaseState"));
            if (res) { res->vt = VT_I4; res->lVal = (LONG)(ds ? ds(h_) : -1); }
            return S_OK;
        }
        case 2: { /* SummaryInformation([updateCount]) */
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            LONG upd = 0;
            if (p->cArgs >= 1 && !msi_opt_arg_empty(p->rgvarg[0]) && !msi_strict_long(p->rgvarg[0], &upd))
                return DISP_E_TYPEMISMATCH;
            auto gsi = reinterpret_cast<UINT (WINAPI *)(DWORD, const WCHAR *, UINT, DWORD *)>(P123_API("msi", "MsiGetSummaryInformationW"));
            DWORD hsum = 0;
            UINT r = gsi ? gsi(h_, nullptr, (UINT)upd, &hsum) : 1;
            if (r != 0) return msi_throw(ex, u"SummaryInformation,UpdateCount");
            auto *si = new (std::nothrow) MsiSummaryInfoObj(hsum);
            if (!si) {
                auto ch = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiCloseHandle"));
                if (ch) ch(hsum);
                return E_OUTOFMEMORY;
            }
            if (res) { res->vt = VT_DISPATCH; res->pdispVal = si; } else si->Release();
            return S_OK;
        }
        case 3: { /* OpenView(sql) */
            if (!(flags & DISPATCH_METHOD_)) return DISP_E_MEMBERNOTFOUND;
            if (p->cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            std::u16string sql;
            if (!msi_strict_bstr(p->rgvarg[0], &sql)) return DISP_E_TYPEMISMATCH;
            auto ov = reinterpret_cast<UINT (WINAPI *)(DWORD, const WCHAR *, DWORD *)>(P123_API("msi", "MsiDatabaseOpenViewW"));
            DWORD hv = 0;
            UINT r = ov ? ov(h_, reinterpret_cast<const WCHAR *>(sql.c_str()), &hv) : 1;
            if (r != 0) return msi_throw(ex, u"OpenView,Sql");
            auto *vo = new (std::nothrow) MsiViewObj(hv);
            if (!vo) {
                auto ch = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiCloseHandle"));
                if (ch) ch(hv);
                return E_OUTOFMEMORY;
            }
            if (res) { res->vt = VT_DISPATCH; res->pdispVal = vo; } else vo->Release();
            return S_OK;
        }
        case 4: { /* Commit() */
            if (!(flags & DISPATCH_METHOD_)) return DISP_E_MEMBERNOTFOUND;
            auto cm = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiDatabaseCommit"));
            UINT r = cm ? cm(h_) : 1;
            return r == 0 ? S_OK : msi_throw(ex, u"Commit");
        }
        default:
            return DISP_E_MEMBERNOTFOUND;
        }
    }
};

class MsiSessionObj final : public IDispatch {
    LONG refs_ = 1;
    DWORD h_;
    IDispatch *installer_;
public:
    MsiSessionObj(DWORD h, IDispatch *inst) : h_(h), installer_(inst)
    {
        if (installer_) installer_->AddRef();
    }
    ~MsiSessionObj()
    {
        if (installer_) installer_->Release();
        if (h_) {
            auto ch = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiCloseHandle"));
            if (ch) ch(h_);
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IDispatch_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) tt_com_delete_ms(this); return (ULONG)r; }
    static const DispNameEntry *sess_names(size_t *n)
    {
        static const DispNameEntry kNames[] = {
            { "Installer", 1 }, { "Property", 2 }, { "Language", 3 }, { "Mode", 4 },
            { "Database", 5 }, { "DoAction", 6 }, { "EvaluateCondition", 7 },
            { "Message", 8 }, { "SetInstallLevel", 9 }, { "FeatureCurrentState", 10 },
            { "FeatureRequestState", 11 },
        };
        *n = sizeof(kNames) / sizeof(kNames[0]); return kNames;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        size_t cnt = 0; const DispNameEntry *t = sess_names(&cnt);
        return make_p123_typeinfo(i, ti, IID_IDispatch_, t, cnt, "Session");
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        size_t cnt = 0; const DispNameEntry *t = sess_names(&cnt);
        return dispatch_get_ids(t, cnt, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ex, UINT *) override
    {
        if (id < 1 || id > 11) return DISP_E_MEMBERNOTFOUND;
        DISPPARAMS dp{};
        VARIANT args[4]{};
        if (!snapshot_dispparams(p, &dp, args, 4)) return E_INVALIDARG;
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) { VARIANT empty; tt_VariantInit(&empty); if (!tt_probe_poke_copy(res, &empty, sizeof(empty))) return E_POINTER; }
        tt::SelfPin pin(this);
        switch (id) {
        case 1: { /* Installer */
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            if (res && installer_) { installer_->AddRef(); return p123_publish_disp(res, installer_); }
            return S_OK;
        }
        case 2: { /* Property */
            if (flags & DISPATCH_PROPERTYPUT_) {
                if (dp.cArgs != 2) return DISP_E_BADPARAMCOUNT_;
                tt::Box<std::u16string> nm;
                if (!nm) return E_OUTOFMEMORY;
                std::u16string val;
                if (!msi_strict_bstr(args[1], &*nm) || variant_to_bstr(args[0], &val) < 0) return DISP_E_TYPEMISMATCH;
                if (nm->empty()) return msi_throw(ex, u"Property,Name");
                auto sp = reinterpret_cast<UINT (WINAPI *)(DWORD, const WCHAR *, const WCHAR *)>(P123_API("msi", "MsiSetPropertyW"));
                UINT r = sp ? sp(h_, reinterpret_cast<const WCHAR *>(nm->c_str()), reinterpret_cast<const WCHAR *>(val.c_str())) : 1;
                return r == 0 ? S_OK : msi_throw(ex, u"Property,Name");
            }
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            std::u16string nm;
            if (!msi_strict_bstr(args[0], &nm)) return DISP_E_TYPEMISMATCH;
            auto gp = reinterpret_cast<UINT (WINAPI *)(DWORD, const WCHAR *, WCHAR *, DWORD *)>(P123_API("msi", "MsiGetPropertyW"));
            DWORD sz = 0;
            UINT r = gp ? gp(h_, reinterpret_cast<const WCHAR *>(nm.c_str()), nullptr, &sz) : 1;
            if (r == 234 || r == 0) {
                DWORD sz2 = 0;
                if (!tt::checked_add(sz, (DWORD)1, &sz2)) return E_OUTOFMEMORY;
                std::vector<WCHAR> buf;
                if (!tt::try_vec_grow(buf, (size_t)sz2)) return E_OUTOFMEMORY;
                buf.assign((size_t)sz2, 0);
                if (gp && gp(h_, reinterpret_cast<const WCHAR *>(nm.c_str()), buf.data(), &sz2) == 0) {
                    if (res) {
                        BSTR b = tt_alloc_bstr(buf.data(), (size_t)sz2);
                        if (!b) return E_OUTOFMEMORY;
                        return p123_publish_bstr(res, b);
                    }
                    return S_OK;
                }
            }
            if (res) {
                BSTR b = alloc_bstr_u16(u"");
                if (!b) return E_OUTOFMEMORY;
                return p123_publish_bstr(res, b);
            }
            return S_OK;
        }
        case 3: { /* Language */
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            auto gl = reinterpret_cast<WORD (WINAPI *)(DWORD)>(P123_API("msi", "MsiGetLanguage"));
            return p123_publish_i4(res, (LONG)(gl ? gl(h_) : 0));
        }
        case 4: { /* Mode */
            if (flags & DISPATCH_PROPERTYPUT_) {
                if (dp.cArgs != 2) return DISP_E_BADPARAMCOUNT_;
                LONG flg = 0, val = 0;
                if (!msi_strict_long(args[1], &flg) || !msi_strict_long(args[0], &val)) return DISP_E_TYPEMISMATCH;
                auto sm = reinterpret_cast<UINT (WINAPI *)(DWORD, INT, BOOL)>(P123_API("msi", "MsiSetMode"));
                UINT r = sm ? sm(h_, (INT)flg, val ? TRUE : FALSE) : 1;
                return r == 0 ? S_OK : msi_throw(ex, u"Mode,Flag");
            }
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            LONG flg = 0;
            if (!msi_strict_long(args[0], &flg)) return DISP_E_TYPEMISMATCH;
            auto gm = reinterpret_cast<BOOL (WINAPI *)(DWORD, INT)>(P123_API("msi", "MsiGetMode"));
            return p123_publish_bool(res, (gm && gm(h_, (INT)flg)) ? VARIANT_TRUE : VARIANT_FALSE);
        }
        case 5: { /* Database */
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            auto gdb = reinterpret_cast<DWORD (WINAPI *)(DWORD)>(P123_API("msi", "MsiGetActiveDatabase"));
            DWORD hdb = gdb ? gdb(h_) : 0;
            if (!hdb) return msi_throw(ex, u"Database");
            auto *db = new (std::nothrow) MsiDatabaseObj(hdb);
            if (!db) {
                auto ch = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiCloseHandle"));
                if (ch) ch(hdb);
                return E_OUTOFMEMORY;
            }
            return p123_publish_disp(res, db);
        }
        case 6: { /* DoAction */
            if (!(flags & DISPATCH_METHOD_)) return DISP_E_MEMBERNOTFOUND;
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            std::u16string act;
            if (!msi_strict_bstr(args[0], &act)) return DISP_E_TYPEMISMATCH;
            auto da = reinterpret_cast<UINT (WINAPI *)(DWORD, const WCHAR *)>(P123_API("msi", "MsiDoActionW"));
            UINT r = da ? da(h_, reinterpret_cast<const WCHAR *>(act.c_str())) : 1603;
            LONG st = (r == 0) ? 1 : (r == 1626) ? 0 : (r == 1602) ? 2 : (r == 259) ? 4 : 3;
            return p123_publish_i4(res, st);
        }
        case 7: { /* EvaluateCondition */
            if (!(flags & DISPATCH_METHOD_)) return DISP_E_MEMBERNOTFOUND;
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            std::u16string cond;
            bool is_null = false;
            if (!msi_strict_bstr(args[0], &cond, &is_null)) return DISP_E_TYPEMISMATCH;
            auto ec = reinterpret_cast<INT (WINAPI *)(DWORD, const WCHAR *)>(P123_API("msi", "MsiEvaluateConditionW"));
            INT r = ec ? ec(h_, is_null ? nullptr : reinterpret_cast<const WCHAR *>(cond.c_str())) : 2;
            return p123_publish_i4(res, (LONG)r);
        }
        case 8: { /* Message(kind, record) */
            if (!(flags & DISPATCH_METHOD_)) return DISP_E_MEMBERNOTFOUND;
            if (dp.cArgs != 2) return DISP_E_BADPARAMCOUNT_;
            LONG kind = 0;
            DWORD hrec = 0;
            if (!msi_strict_long(args[1], &kind) || !msi_extract_record_handle(args[0], &hrec))
                return DISP_E_TYPEMISMATCH;
            auto pm = reinterpret_cast<INT (WINAPI *)(DWORD, INT, DWORD)>(P123_API("msi", "MsiProcessMessage"));
            INT r = pm ? pm(h_, (INT)kind, hrec) : 0;
            return p123_publish_i4(res, (LONG)r);
        }
        case 9: { /* SetInstallLevel */
            if (!(flags & DISPATCH_METHOD_)) return DISP_E_MEMBERNOTFOUND;
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            LONG lv = 0;
            if (!msi_strict_long(args[0], &lv)) return DISP_E_TYPEMISMATCH;
            auto sil = reinterpret_cast<UINT (WINAPI *)(DWORD, INT)>(P123_API("msi", "MsiSetInstallLevel"));
            UINT r = sil ? sil(h_, (INT)lv) : 1;
            return r == 0 ? S_OK : msi_throw(ex, u"SetInstallLevel,InstallLevel");
        }
        case 10: { /* FeatureCurrentState */
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            std::u16string feat;
            if (!msi_strict_bstr(args[0], &feat)) return DISP_E_TYPEMISMATCH;
            auto gfs = reinterpret_cast<UINT (WINAPI *)(DWORD, const WCHAR *, INT *, INT *)>(P123_API("msi", "MsiGetFeatureStateW"));
            INT cur = -1, req = -1;
            UINT r = gfs ? gfs(h_, reinterpret_cast<const WCHAR *>(feat.c_str()), &cur, &req) : 1;
            if (r != 0) return msi_throw(ex, u"FeatureCurrentState,Feature");
            return p123_publish_i4(res, (LONG)cur);
        }
        case 11: { /* FeatureRequestState */
            if (flags & DISPATCH_PROPERTYPUT_) {
                if (dp.cArgs != 2) return DISP_E_BADPARAMCOUNT_;
                std::u16string feat;
                LONG st = 0;
                if (!msi_strict_bstr(args[1], &feat) || !msi_strict_long(args[0], &st)) return DISP_E_TYPEMISMATCH;
                auto sfs = reinterpret_cast<UINT (WINAPI *)(DWORD, const WCHAR *, INT)>(P123_API("msi", "MsiSetFeatureStateW"));
                UINT r = sfs ? sfs(h_, reinterpret_cast<const WCHAR *>(feat.c_str()), (INT)st) : 1;
                return r == 0 ? S_OK : msi_throw(ex, u"FeatureRequestState,Feature");
            }
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            std::u16string feat;
            if (!msi_strict_bstr(args[0], &feat)) return DISP_E_TYPEMISMATCH;
            auto gfs = reinterpret_cast<UINT (WINAPI *)(DWORD, const WCHAR *, INT *, INT *)>(P123_API("msi", "MsiGetFeatureStateW"));
            INT cur = -1, req = -1;
            UINT r = gfs ? gfs(h_, reinterpret_cast<const WCHAR *>(feat.c_str()), &cur, &req) : 1;
            if (r != 0) return msi_throw(ex, u"FeatureRequestState,Feature");
            return p123_publish_i4(res, (LONG)req);
        }
        default:
            return DISP_E_MEMBERNOTFOUND;
        }
    }
};

class MsiInstallerObj final : public IDispatch {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    LONG ui_level_ = 5; /* msiUILevelFull */

    static HANDLE msi_reg_root(LONG root)
    {
        switch (root) {
        case 0: return (HANDLE)(ULONG_PTR)0x80000000u; /* HKEY_CLASSES_ROOT */
        case 1: return (HANDLE)(ULONG_PTR)0x80000001u; /* HKEY_CURRENT_USER */
        case 2: return (HANDLE)(ULONG_PTR)0x80000002u; /* HKEY_LOCAL_MACHINE */
        case 3: return (HANDLE)(ULONG_PTR)0x80000003u; /* HKEY_USERS */
        case -1: return (HANDLE)(ULONG_PTR)0x80000001u;
        default: return (HANDLE)(ULONG_PTR)(uint32_t)root;
        }
    }

    HRESULT handle_registry_value(const DISPPARAMS &dp, const VARIANT *args, VARIANT *res)
    {
        if (dp.cArgs < 2 || dp.cArgs > 3) return DISP_E_TYPEMISMATCH;
        LONG root = 0;
        std::u16string subkey;
        if (!msi_strict_long(args[dp.cArgs - 1], &root) || !msi_strict_bstr(args[dp.cArgs - 2], &subkey))
            return DISP_E_TYPEMISMATCH;
        VARIANT vval;
        tt_VariantInit(&vval);
        if (dp.cArgs == 3 && unwrap_variant_value(args[0], &vval) < 0) return DISP_E_TYPEMISMATCH;

        auto ropen = reinterpret_cast<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *)>(P123_API("advapi32", "RegOpenKeyExW"));
        auto rclose = reinterpret_cast<LONG (WINAPI *)(HANDLE)>(P123_API("advapi32", "RegCloseKey"));
        if (!ropen || !rclose) return E_FAIL;
        HANDLE hk = nullptr;
        LONG lr = ropen(msi_reg_root(root), reinterpret_cast<const WCHAR *>(subkey.c_str()), 0, 0x20019 /* KEY_READ */, &hk);
        if (vval.vt == VT_EMPTY || (vval.vt == VT_ERROR && vval.lVal == (LONG)0x80020004u)) {
            if (lr == 0 && hk) rclose(hk);
            return p123_publish_bool(res, (lr == 0) ? VARIANT_TRUE : VARIANT_FALSE);
        }
        if (lr != 0 || !hk) return DISP_E_BADINDEX;

        if (vval.vt == VT_BSTR) {
            std::u16string vname;
            bool is_null = (vval.bstrVal == nullptr);
            if (!is_null && !safe_read_wstr(vval.bstrVal, &vname)) { rclose(hk); return E_INVALIDARG; }
            auto rqv = reinterpret_cast<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)>(P123_API("advapi32", "RegQueryValueExW"));
            if (!rqv) { rclose(hk); return E_FAIL; }
            DWORD type = 0, cb = 0;
            lr = rqv(hk, is_null ? nullptr : reinterpret_cast<const WCHAR *>(vname.c_str()), nullptr, &type, nullptr, &cb);
            if (lr != 0) { rclose(hk); return DISP_E_BADINDEX; }
            if (cb > UINT32_MAX - 4u) { rclose(hk); return E_OUTOFMEMORY; }
            size_t alloc_sz = (size_t)cb + 4u;
            auto data = tt::try_make_unique<BYTE[]>(alloc_sz);
            if (!data) { rclose(hk); return E_OUTOFMEMORY; }
            DWORD cb2 = cb + 2u;
            lr = rqv(hk, is_null ? nullptr : reinterpret_cast<const WCHAR *>(vname.c_str()), nullptr, &type, data.get(), &cb2);
            rclose(hk);
            if (lr != 0) return DISP_E_BADINDEX;
            if (!res) return S_OK;
            switch (type) {
            case 1 /* REG_SZ */: {
                size_t wc = cb2 / 2;
                const WCHAR *ws = reinterpret_cast<const WCHAR *>(data.get());
                while (wc > 0 && ws[wc - 1] == 0) wc--;
                BSTR b = tt_alloc_bstr(ws, wc);
                return b ? p123_publish_bstr(res, b) : E_OUTOFMEMORY;
            }
            case 2 /* REG_EXPAND_SZ */: {
                auto ees = reinterpret_cast<DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD)>(P123_API("kernel32", "ExpandEnvironmentStringsW"));
                const WCHAR *ws = reinterpret_cast<const WCHAR *>(data.get());
                DWORD need = ees ? ees(ws, nullptr, 0) : 0;
                size_t exp_bytes = 0;
                if (need > 0 && need < UINT32_MAX && tt::checked_mul((size_t)need + 1u, sizeof(WCHAR), &exp_bytes)) {
                    auto exp = tt::try_make_unique<WCHAR[]>((size_t)need + 1u);
                    if (!exp) return E_OUTOFMEMORY;
                    DWORD got = ees(ws, exp.get(), need + 1u);
                    UINT len = (got > 0) ? (UINT)(got <= need + 1u ? got - 1u : need) : 0u;
                    BSTR b = tt_alloc_bstr(exp.get(), (size_t)len);
                    return b ? p123_publish_bstr(res, b) : E_OUTOFMEMORY;
                }
                BSTR b = alloc_bstr_u16(u"");
                return b ? p123_publish_bstr(res, b) : E_OUTOFMEMORY;
            }
            case 7 /* REG_MULTI_SZ */: {
                size_t wc = cb2 / 2;
                const WCHAR *ws = reinterpret_cast<const WCHAR *>(data.get());
                std::u16string joined;
                size_t i = 0;
                while (i < wc && ws[i] != 0) {
                    if (!joined.empty()) joined.push_back(u'\n');
                    while (i < wc && ws[i] != 0) joined.push_back((char16_t)ws[i++]);
                    if (i < wc) i++;
                }
                BSTR b = alloc_bstr_u16(joined);
                return b ? p123_publish_bstr(res, b) : E_OUTOFMEMORY;
            }
            case 4 /* REG_DWORD */: {
                DWORD dv = 0;
                if (cb2 >= 4) memcpy(&dv, data.get(), 4);
                return p123_publish_i4(res, (LONG)dv);
            }
            case 3 /* REG_BINARY */: {
                BSTR b = alloc_bstr_u16(u"(REG_BINARY)");
                return b ? p123_publish_bstr(res, b) : E_OUTOFMEMORY;
            }
            case 0 /* REG_NONE */: {
                VARIANT empty; tt_VariantInit(&empty);
                return p123_publish_var(res, &empty);
            }
            default: {
                BSTR b = alloc_bstr_u16(u"(REG_\?\?)");
                return b ? p123_publish_bstr(res, b) : E_OUTOFMEMORY;
            }
            }
        }

        LONG idx = 0;
        if (!msi_strict_long(vval, &idx)) { rclose(hk); return DISP_E_TYPEMISMATCH; }
        if (idx == 0) {
            auto rqi = reinterpret_cast<LONG (WINAPI *)(HANDLE, WCHAR *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, FILETIME_ *)>(P123_API("advapi32", "RegQueryInfoKeyW"));
            WCHAR cls[256] = {};
            DWORD csz = 256;
            if (!rqi || rqi(hk, cls, &csz, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) != 0) csz = 0;
            rclose(hk);
            if (!res) return S_OK;
            BSTR b = tt_alloc_bstr(cls, (size_t)csz);
            return b ? p123_publish_bstr(res, b) : E_OUTOFMEMORY;
        }
        if (idx > 0) {
            auto rev = reinterpret_cast<LONG (WINAPI *)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, DWORD *, BYTE *, DWORD *)>(P123_API("advapi32", "RegEnumValueW"));
            WCHAR nm[512] = {};
            DWORD nsz = 512;
            lr = rev ? rev(hk, (DWORD)(idx - 1), nm, &nsz, nullptr, nullptr, nullptr, nullptr) : 259;
            rclose(hk);
            if (lr == 0 && res) {
                BSTR b = tt_alloc_bstr(nm, (size_t)nsz);
                return b ? p123_publish_bstr(res, b) : E_OUTOFMEMORY;
            }
            return S_OK;
        }
        auto rek = reinterpret_cast<LONG (WINAPI *)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, FILETIME_ *)>(P123_API("advapi32", "RegEnumKeyExW"));
        WCHAR nm[512] = {};
        DWORD nsz = 512;
        lr = rek ? rek(hk, (DWORD)(-(uint32_t)idx - 1u), nm, &nsz, nullptr, nullptr, nullptr, nullptr) : 259;
        rclose(hk);
        if (lr == 0 && res) {
            BSTR b = tt_alloc_bstr(nm, (size_t)nsz);
            return b ? p123_publish_bstr(res, b) : E_OUTOFMEMORY;
        }
        return S_OK;
    }

public:
    MsiInstallerObj() = default;
    ~MsiInstallerObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IDispatch_, &CLSID_MsiInstaller_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) tt_com_delete_ms(this);
        return (ULONG)r;
    }
    static const DispNameEntry *installer_names(size_t *n)
    {
        static const DispNameEntry kNames[] = {
            { "CreateRecord", 1 }, { "OpenPackage", 2 }, { "OpenProduct", 3 }, { "OpenDatabase", 4 },
            { "SummaryInformation", 5 }, { "UILevel", 6 }, { "EnableLog", 7 }, { "InstallProduct", 8 },
            { "Version", 9 }, { "LastErrorRecord", 10 }, { "RegistryValue", 11 }, { "Environment", 12 },
            { "FileAttributes", 13 }, { "FileSize", 15 }, { "FileVersion", 16 }, { "ProductState", 17 },
            { "ProductInfo", 18 }, { "ConfigureProduct", 19 }, { "ReinstallProduct", 20 },
            { "CollectUserInfo", 21 }, { "ApplyPatch", 22 }, { "FeatureParent", 23 }, { "FeatureState", 24 },
            { "UseFeature", 25 }, { "FeatureUsageCount", 26 }, { "FeatureUsageDate", 27 },
            { "ConfigureFeature", 28 }, { "ReinstallFeature", 29 }, { "ProvideComponent", 30 },
            { "ComponentPath", 31 }, { "ProvideQualifiedComponent", 32 }, { "QualifierDescription", 33 },
            { "ComponentQualifiers", 34 }, { "Products", 35 }, { "Features", 36 }, { "Components", 37 },
            { "ComponentClients", 38 }, { "Patches", 39 }, { "RelatedProducts", 40 }, { "PatchInfo", 41 },
            { "PatchTransforms", 42 }, { "AddSource", 43 }, { "ClearSourceList", 44 },
            { "ForceSourceListResolution", 45 }, { "ShortcutTarget", 46 }, { "FileHash", 47 },
            { "FileSignatureInfo", 48 }, { "RemovePatches", 49 }, { "ApplyMultiplePatches", 51 },
            { "ProductsEx", 52 }, { "PatchesEx", 55 }, { "ExtractPatchXMLData", 57 },
            { "ProductElevated", 59 }, { "ProvideAssembly", 60 }, { "ProductInfoFromScript", 61 },
            { "AdvertiseProduct", 62 }, { "CreateAdvertiseScript", 63 }, { "PatchFiles", 65 },
        };
        *n = sizeof(kNames) / sizeof(kNames[0]); return kNames;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 1; return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        size_t cnt = 0; const DispNameEntry *t = installer_names(&cnt);
        return make_p123_typeinfo(i, ti, CLSID_MsiInstaller_, t, cnt, "Installer");
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        size_t cnt = 0; const DispNameEntry *t = installer_names(&cnt);
        return dispatch_get_ids(t, cnt, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p,
                          VARIANT *res, EXCEPINFO *ex, UINT *) override
    {
        if (id < 1 || id > 65 || id == 14) return DISP_E_MEMBERNOTFOUND;
        DISPPARAMS dp{};
        VARIANT args[4]{};
        if (!snapshot_dispparams(p, &dp, args, 4)) return E_INVALIDARG;
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) { VARIANT empty; tt_VariantInit(&empty); if (!tt_probe_poke_copy(res, &empty, sizeof(empty))) return E_POINTER; }
        tt::SelfPin pin(this);
        switch (id) {
        case 1: { /* CreateRecord(count) */
            if (!(flags & DISPATCH_METHOD_)) return DISP_E_MEMBERNOTFOUND;
            if (dp.cArgs < 1) return DISP_E_TYPEMISMATCH;
            VARIANT a0;
            if (!peek_dp_arg(dp, args, 4, dp.cArgs - 1, &a0)) return E_INVALIDARG;
            LONG cnt = 0;
            if (!msi_strict_long(a0, &cnt)) return DISP_E_TYPEMISMATCH;
            if (cnt < 0 || cnt > 65535) return msi_throw(ex, u"CreateRecord,Count");
            auto cr = reinterpret_cast<DWORD (WINAPI *)(UINT)>(P123_API("msi", "MsiCreateRecord"));
            DWORD hrec = cr ? cr((UINT)cnt) : 0;
            if (!hrec) return msi_throw(ex, u"CreateRecord,Count");
            auto *rec = new (std::nothrow) MsiRecordObj(hrec);
            if (!rec) {
                auto ch = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiCloseHandle"));
                if (ch) ch(hrec);
                return E_OUTOFMEMORY;
            }
            return p123_publish_disp(res, rec);
        }
        case 2: { /* OpenPackage(path, [options]) */
            if (!(flags & DISPATCH_METHOD_)) return DISP_E_MEMBERNOTFOUND;
            if (dp.cArgs < 1) return DISP_E_TYPEMISMATCH;
            VARIANT a0;
            if (!peek_dp_arg(dp, args, 4, dp.cArgs - 1, &a0)) return E_INVALIDARG;
            std::u16string path;
            if (!msi_strict_bstr(a0, &path)) return DISP_E_TYPEMISMATCH;
            LONG opts = 0;
            if (dp.cArgs >= 2) {
                VARIANT a1;
                if (!peek_dp_arg(dp, args, 4, dp.cArgs - 2, &a1)) return E_INVALIDARG;
                if (!msi_opt_arg_empty(a1) && !msi_strict_long(a1, &opts)) return DISP_E_TYPEMISMATCH;
            }
            for (UINT i = 2; i < dp.cArgs; i++) {
                VARIANT ai;
                if (!peek_dp_arg(dp, args, 4, dp.cArgs - 1 - i, &ai)) return E_INVALIDARG;
                if (!msi_opt_arg_empty(ai)) return DISP_E_TYPEMISMATCH;
            }
            bool is_abs = path.size() >= 2 && ((path[1] == u':') || (path[0] == u'\\' && path[1] == u'\\') || path[0] == u'#');
            if (!is_abs) return msi_throw(ex, u"OpenPackage,PackagePath,Options");
            auto ope = reinterpret_cast<UINT (WINAPI *)(const WCHAR *, DWORD, DWORD *)>(P123_API("msi", "MsiOpenPackageExW"));
            DWORD hprod = 0;
            UINT r = ope ? ope(reinterpret_cast<const WCHAR *>(path.c_str()), (DWORD)opts, &hprod) : 1;
            if (r != 0 || !hprod) return msi_throw(ex, u"OpenPackage,PackagePath,Options");
            auto *sess = new (std::nothrow) MsiSessionObj(hprod, this);
            if (!sess) {
                auto ch = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiCloseHandle"));
                if (ch) ch(hprod);
                return E_OUTOFMEMORY;
            }
            return p123_publish_disp(res, sess);
        }
        case 3: { /* OpenProduct(productCode) */
            if (!(flags & DISPATCH_METHOD_)) return DISP_E_MEMBERNOTFOUND;
            if (dp.cArgs != 1) return DISP_E_TYPEMISMATCH;
            std::u16string pc;
            if (!msi_strict_bstr(args[0], &pc)) return DISP_E_TYPEMISMATCH;
            auto op = reinterpret_cast<UINT (WINAPI *)(const WCHAR *, DWORD *)>(P123_API("msi", "MsiOpenProductW"));
            DWORD hprod = 0;
            UINT r = op ? op(reinterpret_cast<const WCHAR *>(pc.c_str()), &hprod) : 1;
            if (r != 0 || !hprod) return msi_throw(ex, u"OpenProduct,ProductCode");
            auto *sess = new (std::nothrow) MsiSessionObj(hprod, this);
            if (!sess) {
                auto ch = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiCloseHandle"));
                if (ch) ch(hprod);
                return E_OUTOFMEMORY;
            }
            return p123_publish_disp(res, sess);
        }
        case 4: { /* OpenDatabase(path, openMode) */
            if (!(flags & DISPATCH_METHOD_)) return DISP_E_MEMBERNOTFOUND;
            if (dp.cArgs != 2) return DISP_E_TYPEMISMATCH;
            std::u16string path;
            if (!msi_strict_bstr(args[1], &path)) return DISP_E_TYPEMISMATCH;
            auto odb = reinterpret_cast<UINT (WINAPI *)(const WCHAR *, const WCHAR *, DWORD *)>(P123_API("msi", "MsiOpenDatabaseW"));
            DWORD hdb = 0;
            LONG mode = 0;
            std::u16string mstr;
            UINT r = 1;
            if (msi_strict_long(args[0], &mode)) {
                if (mode < 0 || mode >= 0x10000) return msi_throw(ex, u"OpenDatabase,DatabasePath,OpenMode");
                r = odb ? odb(reinterpret_cast<const WCHAR *>(path.c_str()), (const WCHAR *)(uintptr_t)(uint32_t)mode, &hdb) : 1;
            } else if (msi_strict_bstr(args[0], &mstr)) {
                r = odb ? odb(reinterpret_cast<const WCHAR *>(path.c_str()), reinterpret_cast<const WCHAR *>(mstr.c_str()), &hdb) : 1;
            } else {
                return DISP_E_TYPEMISMATCH;
            }
            if (r != 0 || !hdb) return msi_throw(ex, u"OpenDatabase,DatabasePath,OpenMode");
            auto *db = new (std::nothrow) MsiDatabaseObj(hdb);
            if (!db) {
                auto ch = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiCloseHandle"));
                if (ch) ch(hdb);
                return E_OUTOFMEMORY;
            }
            return p123_publish_disp(res, db);
        }
        case 5: { /* SummaryInformation(path, [updateCount]) */
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            if (dp.cArgs < 1 || dp.cArgs > 2) return DISP_E_TYPEMISMATCH;
            std::u16string path;
            bool is_null = false;
            if (!msi_strict_bstr(args[dp.cArgs - 1], &path, &is_null)) return DISP_E_TYPEMISMATCH;
            LONG upd = 0;
            if (dp.cArgs == 2 && !msi_opt_arg_empty(args[0]) && !msi_strict_long(args[0], &upd))
                return DISP_E_TYPEMISMATCH;
            if (is_null || path.empty()) return msi_throw(ex, u"SummaryInformation,PackagePath,UpdateCount");
            auto gsi = reinterpret_cast<UINT (WINAPI *)(DWORD, const WCHAR *, UINT, DWORD *)>(P123_API("msi", "MsiGetSummaryInformationW"));
            DWORD hsum = 0;
            UINT r = gsi ? gsi(0, reinterpret_cast<const WCHAR *>(path.c_str()), (UINT)upd, &hsum) : 1;
            if (r != 0 || !hsum) return msi_throw(ex, u"SummaryInformation,PackagePath,UpdateCount");
            auto *si = new (std::nothrow) MsiSummaryInfoObj(hsum);
            if (!si) {
                auto ch = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiCloseHandle"));
                if (ch) ch(hsum);
                return E_OUTOFMEMORY;
            }
            return p123_publish_disp(res, si);
        }
        case 6: /* UILevel */
            if (flags & DISPATCH_PROPERTYPUT_) {
                if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
                LONG lv = 0;
                if (!msi_strict_long(args[0], &lv)) return DISP_E_TYPEMISMATCH;
                { tt::SysvScopedLock lk(mu_); ui_level_ = lv; }
                auto sui = reinterpret_cast<DWORD (WINAPI *)(DWORD, HWND *)>(P123_API("msi", "MsiSetInternalUI"));
                if (sui) sui((DWORD)lv, nullptr);
                return S_OK;
            }
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            if (res) { LONG lv = tt::locked_copy(mu_, ui_level_); return p123_publish_i4(res, lv); }
            return S_OK;
        case 7: /* EnableLog */
            if (!(flags & DISPATCH_METHOD_)) return DISP_E_MEMBERNOTFOUND;
            return S_OK;
        case 8: { /* InstallProduct(path, [props]) */
            if (!(flags & DISPATCH_METHOD_)) return DISP_E_MEMBERNOTFOUND;
            if (dp.cArgs < 1 || dp.cArgs > 2) return DISP_E_TYPEMISMATCH;
            std::u16string path, props;
            if (!msi_strict_bstr(args[dp.cArgs - 1], &path)) return DISP_E_TYPEMISMATCH;
            bool has_props = false;
            if (dp.cArgs == 2 && !msi_opt_arg_empty(args[0])) {
                bool pnull = false;
                if (!msi_strict_bstr(args[0], &props, &pnull)) return DISP_E_TYPEMISMATCH;
                has_props = !pnull;
            }
            auto ip = reinterpret_cast<UINT (WINAPI *)(const WCHAR *, const WCHAR *)>(P123_API("msi", "MsiInstallProductW"));
            UINT r = ip ? ip(reinterpret_cast<const WCHAR *>(path.c_str()),
                             has_props ? reinterpret_cast<const WCHAR *>(props.c_str()) : nullptr) : 1;
            return r == 0 ? S_OK : msi_throw(ex, u"InstallProduct,PackagePath,PropertyValues");
        }
        case 9: /* Version */
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            if (res) {
                BSTR b = alloc_bstr_u16(u"5.0." TT_WIN_BUILD_U16 u".0");
                return b ? p123_publish_bstr(res, b) : E_OUTOFMEMORY;
            }
            return S_OK;
        case 10: { /* LastErrorRecord */
            if (!(flags & DISPATCH_METHOD_)) return DISP_E_MEMBERNOTFOUND;
            auto gler = reinterpret_cast<DWORD (WINAPI *)(void)>(P123_API("msi", "MsiGetLastErrorRecord"));
            DWORD hrec = gler ? gler() : 0;
            if (!hrec) return p123_publish_disp(res, nullptr);
            auto *rec = new (std::nothrow) MsiRecordObj(hrec);
            if (!rec) {
                auto ch = reinterpret_cast<UINT (WINAPI *)(DWORD)>(P123_API("msi", "MsiCloseHandle"));
                if (ch) ch(hrec);
                return E_OUTOFMEMORY;
            }
            return p123_publish_disp(res, rec);
        }
        case 11: /* RegistryValue */
            if (!(flags & (DISPATCH_METHOD_ | DISPATCH_PROPERTYGET_))) return DISP_E_MEMBERNOTFOUND;
            return handle_registry_value(dp, args, res);
        case 12: { /* Environment(name) */
            if (flags & DISPATCH_PROPERTYPUT_) {
                if (dp.cArgs != 2) return DISP_E_BADPARAMCOUNT_;
                tt::Box<std::u16string> nm;
                if (!nm) return E_OUTOFMEMORY;
                std::u16string val;
                if (!msi_strict_bstr(args[1], &*nm) || variant_to_bstr(args[0], &val) < 0) return DISP_E_TYPEMISMATCH;
                auto se = reinterpret_cast<BOOL (WINAPI *)(const WCHAR *, const WCHAR *)>(P123_API("kernel32", "SetEnvironmentVariableW"));
                if (se) se(reinterpret_cast<const WCHAR *>(nm->c_str()), val.empty() ? nullptr : reinterpret_cast<const WCHAR *>(val.c_str()));
                return S_OK;
            }
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            std::u16string name;
            if (variant_to_bstr(args[0], &name) < 0) return DISP_E_TYPEMISMATCH;
            auto ge = reinterpret_cast<DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD)>(P123_API("kernel32", "GetEnvironmentVariableW"));
            const WCHAR *wname = reinterpret_cast<const WCHAR *>(name.c_str());
            DWORD need = ge ? ge(wname, nullptr, 0) : 0;
            if (need > 0) {
                std::unique_ptr<WCHAR[]> buf(new (std::nothrow) WCHAR[need]);
                if (!buf) return E_OUTOFMEMORY;
                DWORD n = ge(wname, buf.get(), need);
                if (n >= need) {
                    DWORD cap2 = n + 1;
                    buf.reset(new (std::nothrow) WCHAR[cap2]);
                    if (!buf) return E_OUTOFMEMORY;
                    n = ge(wname, buf.get(), cap2);
                    if (n >= cap2) n = 0;
                }
                if (res) {
                    BSTR b = tt_alloc_bstr(buf.get(), (size_t)n);
                    if (!b) return E_OUTOFMEMORY;
                    return p123_publish_bstr(res, b);
                }
            } else if (res) {
                WCHAR empty = 0;
                BSTR b = tt_alloc_bstr(&empty, 0);
                if (!b) return E_OUTOFMEMORY;
                return p123_publish_bstr(res, b);
            }
            return S_OK;
        }
        case 16: { /* FileVersion(path) */
            if (!(flags & DISPATCH_METHOD_)) return DISP_E_MEMBERNOTFOUND;
            if (dp.cArgs < 1) return DISP_E_BADPARAMCOUNT_;
            VARIANT a0;
            if (!peek_dp_arg(dp, args, 4, dp.cArgs - 1, &a0)) return E_INVALIDARG;
            std::u16string path;
            if (variant_to_bstr(a0, &path) < 0) return DISP_E_TYPEMISMATCH;
            auto gfv = reinterpret_cast<UINT (WINAPI *)(const WCHAR *, WCHAR *, DWORD *, WCHAR *, DWORD *)>(P123_API("msi", "MsiGetFileVersionW"));
            if (!gfv) return E_FAIL;
            DWORD vsz = 128;
            std::vector<WCHAR> ver;
            if (!tt::try_vec_grow(ver, vsz)) return E_OUTOFMEMORY;
            ver.assign(vsz, 0);
            UINT r = gfv(reinterpret_cast<const WCHAR *>(path.c_str()), ver.data(), &vsz, nullptr, nullptr);
            if (r == 234 /* ERROR_MORE_DATA */) {
                DWORD need = 0;
                if (!tt::checked_add(vsz, (DWORD)1, &need) || !tt::try_vec_grow(ver, (size_t)need))
                    return E_OUTOFMEMORY;
                ver.assign((size_t)need, 0);
                vsz = need;
                r = gfv(reinterpret_cast<const WCHAR *>(path.c_str()), ver.data(), &vsz, nullptr, nullptr);
            }
            if (r != 0) return msi_throw(ex, u"FileVersion,Path");
            if (res) {
                BSTR b = tt_alloc_bstr(ver.data(), (size_t)vsz);
                if (!b) return E_OUTOFMEMORY;
                return p123_publish_bstr(res, b);
            }
            return S_OK;
        }
        case 17: { /* ProductState(productCode) */
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            std::u16string pc;
            if (!msi_strict_bstr(args[0], &pc)) return DISP_E_TYPEMISMATCH;
            auto qps = reinterpret_cast<INT (WINAPI *)(const WCHAR *)>(P123_API("msi", "MsiQueryProductStateW"));
            INT st = qps ? qps(reinterpret_cast<const WCHAR *>(pc.c_str())) : -1;
            return p123_publish_i4(res, (LONG)st);
        }
        case 18: { /* ProductInfo(productCode, attr) */
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            if (dp.cArgs != 2) return DISP_E_BADPARAMCOUNT_;
            std::u16string pc, attr;
            bool pnull = false, anull = false;
            if (!msi_strict_bstr(args[1], &pc, &pnull) || !msi_strict_bstr(args[0], &attr, &anull))
                return DISP_E_TYPEMISMATCH;
            if (pnull || anull) return msi_throw(ex, u"ProductInfo,Product,Attribute");
            auto gpi = reinterpret_cast<UINT (WINAPI *)(const WCHAR *, const WCHAR *, WCHAR *, DWORD *)>(P123_API("msi", "MsiGetProductInfoW"));
            if (!gpi) return E_FAIL;
            DWORD sz = 1024;
            std::vector<WCHAR> buf;
            if (!tt::try_vec_grow(buf, sz)) return E_OUTOFMEMORY;
            buf.assign(sz, 0);
            UINT r = gpi(reinterpret_cast<const WCHAR *>(pc.c_str()), reinterpret_cast<const WCHAR *>(attr.c_str()), buf.data(), &sz);
            if (r == 234 /* ERROR_MORE_DATA */) {
                DWORD need = 0;
                if (!tt::checked_add(sz, (DWORD)1, &need) || !tt::try_vec_grow(buf, (size_t)need))
                    return E_OUTOFMEMORY;
                buf.assign((size_t)need, 0);
                sz = need;
                r = gpi(reinterpret_cast<const WCHAR *>(pc.c_str()), reinterpret_cast<const WCHAR *>(attr.c_str()), buf.data(), &sz);
            }
            if (r != 0) return msi_throw(ex, u"ProductInfo,Product,Attribute");
            if (res) {
                BSTR b = tt_alloc_bstr(buf.data(), (size_t)sz);
                return b ? p123_publish_bstr(res, b) : E_OUTOFMEMORY;
            }
            return S_OK;
        }
        case 35: { /* Products */
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            auto ep = reinterpret_cast<UINT (WINAPI *)(DWORD, WCHAR *)>(P123_API("msi", "MsiEnumProductsW"));
            std::vector<std::u16string> list;
            if (ep) {
                WCHAR buf[64];
                for (DWORD idx = 0; ep(idx, buf) == 0; idx++) {
                    std::u16string s;
                    if (safe_read_wstr(buf, &s)) list.push_back(std::move(s));
                }
            }
            auto *sl = new (std::nothrow) MsiStringListObj(std::move(list));
            if (!sl) return E_OUTOFMEMORY;
            return p123_publish_disp(res, sl);
        }
        case 40: { /* RelatedProducts(upgradeCode) */
            if (!(flags & DISPATCH_PROPERTYGET_)) return DISP_E_MEMBERNOTFOUND;
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            std::u16string uc;
            if (!msi_strict_bstr(args[0], &uc)) return DISP_E_TYPEMISMATCH;
            auto erp = reinterpret_cast<UINT (WINAPI *)(const WCHAR *, DWORD, DWORD, WCHAR *)>(P123_API("msi", "MsiEnumRelatedProductsW"));
            std::vector<std::u16string> list;
            if (erp) {
                WCHAR buf[64];
                for (DWORD idx = 0; erp(reinterpret_cast<const WCHAR *>(uc.c_str()), 0, idx, buf) == 0; idx++) {
                    std::u16string s;
                    if (safe_read_wstr(buf, &s)) list.push_back(std::move(s));
                }
            }
            auto *sl = new (std::nothrow) MsiStringListObj(std::move(list));
            if (!sl) return E_OUTOFMEMORY;
            return p123_publish_disp(res, sl);
        }
        default:
            return DISP_E_MEMBERNOTFOUND;
        }
    }
};

class MsiServerObj final : public IUnknown {
    LONG refs_ = 1;
    GUID primary_iid_;
public:
    explicit MsiServerObj(const GUID &iid) : primary_iid_(iid) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &primary_iid_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) tt_com_delete_ms(this);
        return (ULONG)r;
    }
};

static HRESULT create_msi_server(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    auto *o = new (std::nothrow) MsiServerObj(IID_IMsiServer_);
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

static HRESULT create_msi_message(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    auto *o = new (std::nothrow) MsiServerObj(IID_IMsiMessage_);
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

/* ==================================================================
 * GROUP 6: activeds — DNWithBinary, DNWithString, Pathname (3 classes)
 * ================================================================== */

struct IADsDNWithBinary_ : IDispatch {
    virtual HRESULT WINAPI get_BinaryValue(VARIANT *value) = 0;
    virtual HRESULT WINAPI put_BinaryValue(VARIANT value) = 0;
    virtual HRESULT WINAPI get_DNString(BSTR *value) = 0;
    virtual HRESULT WINAPI put_DNString(BSTR value) = 0;
};

class DNWithBinaryObj final : public IADsDNWithBinary_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    VARIANT bin_;
    std::u16string dn_;
public:
    DNWithBinaryObj() { tt_VariantInit(&bin_); }
    ~DNWithBinaryObj() { pthread_mutex_destroy(&mu_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DNWithBinaryObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->bin_.vt != VT_EMPTY) {
            VARIANT v = self->bin_;
            tt_VariantInit(&self->bin_);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::UnwindUndo retry(self, destroy);
            tt_VariantClear(&v);
            retry.end();
        }
        delete self;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IDispatch_, &IID_IADsDNWithBinary_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    static const DispNameEntry *dn_bin_names(size_t *n)
    {
        static const DispNameEntry kNames[] = { { "BinaryValue", 2 }, { "DNString", 3 } };
        *n = 2; return kNames;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 1; return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        size_t cnt = 0; const DispNameEntry *t = dn_bin_names(&cnt);
        return make_p123_typeinfo(i, ti, IID_IADsDNWithBinary_, t, cnt, "IADsDNWithBinary");
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        size_t cnt = 0; const DispNameEntry *t = dn_bin_names(&cnt);
        return dispatch_get_ids(t, cnt, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        DISPPARAMS dp{};
        VARIANT args[4]{};
        if (!snapshot_dispparams(p, &dp, args, 4)) return E_INVALIDARG;
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) { VARIANT empty; tt_VariantInit(&empty); if (!tt_probe_poke_copy(res, &empty, sizeof(empty))) return E_POINTER; }
        tt::SelfPin pin(this);
        if (id == 2) {
            if (flags & DISPATCH_PROPERTYPUT_) {
                if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
                return put_BinaryValue(args[0]);
            }
            return res ? get_BinaryValue(res) : S_OK;
        }
        if (id == 3) {
            if (flags & DISPATCH_PROPERTYPUT_) {
                if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
                std::u16string s; if (variant_to_bstr(args[0], &s) < 0) return DISP_E_TYPEMISMATCH;
                BSTR b = alloc_bstr_u16(s); HRESULT hr = put_DNString(b); tt_SysFreeString(b); return hr;
            }
            BSTR b = nullptr; HRESULT hr = get_DNString(&b);
            if (hr >= 0) { HRESULT phr = p123_publish_bstr(res, b); if (phr < 0) return phr; } else tt_SysFreeString(b);
            return hr;
        }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI get_BinaryValue(VARIANT *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(value);
        VARIANT tmp;
        tt_VariantInit(&tmp);
        HRESULT hr;
        {
            tt::SysvScopedLock lk(mu_);
            hr = tt_VariantCopy(&tmp, &bin_);
        }
        if (hr < 0) return hr;
        if (!tt_probe_poke_copy(value, &tmp, sizeof(VARIANT))) {
            tt_VariantClear(&tmp);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI put_BinaryValue(VARIANT value) override
    {
        VARIANT val;
        HRESULT hr = unwrap_variant_value(value, &val);
        if (hr < 0) return hr;
        if (val.vt != VT_EMPTY && val.vt != (VT_ARRAY | VT_UI1)) return E_INVALIDARG;
        if (val.vt == (VT_ARRAY | VT_UI1) && val.parray && !probe_safearray(val.parray, true))
            return E_INVALIDARG;
        VARIANT copy;
        tt_VariantInit(&copy);
        hr = safe_variant_copy_ind(&copy, val);
        if (hr < 0) return hr;
        VARIANT old;
        { tt::SysvScopedLock lk(mu_); old = bin_; bin_ = copy; }
        tt_VariantClear(&old);
        return S_OK;
    }
    HRESULT WINAPI get_DNString(BSTR *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(BSTR))) return E_POINTER;
        std::u16string s;
        { tt::SysvScopedLock lk(mu_); s = dn_; }
        return p123_poke_bstr(value, alloc_bstr_u16(s));
    }
    HRESULT WINAPI put_DNString(BSTR value) override
    {
        std::u16string s;
        if (!safe_read_wstr(value, &s)) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        dn_ = std::move(s);
        return S_OK;
    }
};

struct IADsDNWithString_ : IDispatch {
    virtual HRESULT WINAPI get_StringValue(BSTR *value) = 0;
    virtual HRESULT WINAPI put_StringValue(BSTR value) = 0;
    virtual HRESULT WINAPI get_DNString(BSTR *value) = 0;
    virtual HRESULT WINAPI put_DNString(BSTR value) = 0;
};

class DNWithStringObj final : public IADsDNWithString_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string str_;
    std::u16string dn_;
public:
    DNWithStringObj() = default;
    ~DNWithStringObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IDispatch_, &IID_IADsDNWithString_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) tt_com_delete_ms(this);
        return (ULONG)r;
    }
    static const DispNameEntry *dn_str_names(size_t *n)
    {
        static const DispNameEntry kNames[] = { { "StringValue", 2 }, { "DNString", 3 } };
        *n = 2; return kNames;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 1; return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        size_t cnt = 0; const DispNameEntry *t = dn_str_names(&cnt);
        return make_p123_typeinfo(i, ti, IID_IADsDNWithString_, t, cnt, "IADsDNWithString");
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        size_t cnt = 0; const DispNameEntry *t = dn_str_names(&cnt);
        return dispatch_get_ids(t, cnt, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        DISPPARAMS dp{};
        VARIANT args[4]{};
        if (!snapshot_dispparams(p, &dp, args, 4)) return E_INVALIDARG;
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) { VARIANT empty; tt_VariantInit(&empty); if (!tt_probe_poke_copy(res, &empty, sizeof(empty))) return E_POINTER; }
        tt::SelfPin pin(this);
        if (id == 2 || id == 3) {
            if (flags & DISPATCH_PROPERTYPUT_) {
                if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
                std::u16string s; if (variant_to_bstr(args[0], &s) < 0) return DISP_E_TYPEMISMATCH;
                BSTR b = alloc_bstr_u16(s);
                HRESULT hr = (id == 2) ? put_StringValue(b) : put_DNString(b);
                tt_SysFreeString(b);
                return hr;
            }
            BSTR b = nullptr;
            HRESULT hr = (id == 2) ? get_StringValue(&b) : get_DNString(&b);
            if (hr >= 0) { HRESULT phr = p123_publish_bstr(res, b); if (phr < 0) return phr; } else tt_SysFreeString(b);
            return hr;
        }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI get_StringValue(BSTR *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(BSTR))) return E_POINTER;
        std::u16string s;
        { tt::SysvScopedLock lk(mu_); s = str_; }
        return p123_poke_bstr(value, alloc_bstr_u16(s));
    }
    HRESULT WINAPI put_StringValue(BSTR value) override
    {
        std::u16string s;
        if (!safe_read_wstr(value, &s)) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        str_ = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI get_DNString(BSTR *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(BSTR))) return E_POINTER;
        std::u16string s;
        { tt::SysvScopedLock lk(mu_); s = dn_; }
        return p123_poke_bstr(value, alloc_bstr_u16(s));
    }
    HRESULT WINAPI put_DNString(BSTR value) override
    {
        std::u16string s;
        if (!safe_read_wstr(value, &s)) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        dn_ = std::move(s);
        return S_OK;
    }
};

/* IADsPathname exact vtable from Wine include/iads.idl */
struct IADsPathname_ : IDispatch {
    virtual HRESULT WINAPI Set(BSTR path, LONG type) = 0;
    virtual HRESULT WINAPI SetDisplayType(LONG type) = 0;
    virtual HRESULT WINAPI Retrieve(LONG type, BSTR *path) = 0;
    virtual HRESULT WINAPI GetNumElements(LONG *count) = 0;
    virtual HRESULT WINAPI GetElement(LONG index, BSTR *element) = 0;
    virtual HRESULT WINAPI AddLeafElement(BSTR element) = 0;
    virtual HRESULT WINAPI RemoveLeafElement() = 0;
    virtual HRESULT WINAPI CopyPath(IDispatch **path) = 0;
    virtual HRESULT WINAPI GetEscapedElement(LONG reserved, BSTR element, BSTR *str) = 0;
    virtual HRESULT WINAPI get_EscapedMode(LONG *mode) = 0;
    virtual HRESULT WINAPI put_EscapedMode(LONG mode) = 0;
};

enum : LONG {
    ADS_SETTYPE_FULL_     = 1,
    ADS_SETTYPE_PROVIDER_ = 2,
    ADS_SETTYPE_SERVER_   = 3,
    ADS_SETTYPE_DN_       = 4,

    ADS_FORMAT_WINDOWS_           = 1,
    ADS_FORMAT_WINDOWS_NO_SERVER_ = 2,
    ADS_FORMAT_WINDOWS_DN_        = 3,
    ADS_FORMAT_WINDOWS_PARENT_    = 4,
    ADS_FORMAT_X500_              = 5,
    ADS_FORMAT_X500_NO_SERVER_    = 6,
    ADS_FORMAT_X500_DN_           = 7,
    ADS_FORMAT_X500_PARENT_       = 8,
    ADS_FORMAT_SERVER_            = 9,
    ADS_FORMAT_PROVIDER_          = 10,
    ADS_FORMAT_LEAF_              = 11,

    ADS_DISPLAY_FULL_       = 1,
    ADS_DISPLAY_VALUE_ONLY_ = 2,

    ADS_ESCAPEDMODE_DEFAULT_ = 1,
    ADS_ESCAPEDMODE_ON_      = 2,
    ADS_ESCAPEDMODE_OFF_     = 3,
    ADS_ESCAPEDMODE_OFF_EX_  = 4,
};

class PathnameObj final : public IADsPathname_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string provider_;
    std::u16string server_;
    /* elements stored in X.500 leaf-first order: e.g. ["CN=User", "CN=Users", "DC=contoso", "DC=com"] */
    std::deque<std::u16string> elems_;
    LONG display_type_ = ADS_DISPLAY_FULL_;
    LONG escaped_mode_ = ADS_ESCAPEDMODE_DEFAULT_;

    static bool split_dn(const std::u16string &dn, char16_t sep, bool reverse, std::deque<std::u16string> *out)
    {
        out->clear();
        if (dn.empty()) return true;
        std::u16string cur;
        bool esc = false;
        auto append_char = [&](char16_t c) -> bool {
            if (cur.size() >= cur.capacity() && !tt::try_str_reserve(cur, cur.size() + 1u)) return false;
            cur.push_back(c);
            return true;
        };
        auto flush_cur = [&]() -> bool {
            if (cur.empty()) return true;
            if (!tt::try_deque_push_ok(*out)) return false;
            if (reverse) out->push_front(std::move(cur));
            else out->push_back(std::move(cur));
            cur.clear();
            return true;
        };
        for (size_t i = 0; i < dn.size(); i++) {
            char16_t c = dn[i];
            if (esc) { if (!append_char(c)) return false; esc = false; continue; }
            if (c == u'\\') { if (!append_char(c)) return false; esc = true; continue; }
            if (c == sep) {
                if (!flush_cur()) return false;
            } else {
                if (!append_char(c)) return false;
            }
        }
        return flush_cur();
    }

    static bool split_x500_dn(const std::u16string &dn, std::deque<std::u16string> *out)
    {
        return split_dn(dn, u',', false, out);
    }

    static bool split_windows_dn(const std::u16string &dn, std::deque<std::u16string> *out)
    {
        /* Windows format is root-first separated by '/': "DC=com/DC=contoso/CN=Users/CN=User" -> store leaf-first */
        return split_dn(dn, u'/', true, out);
    }

    std::u16string format_elem(const std::u16string &e) const
    {
        if (display_type_ == ADS_DISPLAY_VALUE_ONLY_) {
            size_t eq = e.find(u'=');
            if (eq != std::u16string::npos) return e.substr(eq + 1);
        }
        return e;
    }

    std::u16string join_x500(size_t start_idx) const
    {
        std::u16string r;
        for (size_t i = start_idx; i < elems_.size(); i++) {
            if (!r.empty()) r.push_back(u',');
            r += format_elem(elems_[i]);
        }
        return r;
    }

    std::u16string join_windows(size_t skip_leaves) const
    {
        std::u16string r;
        if (elems_.size() <= skip_leaves) return r;
        for (size_t i = elems_.size(); i-- > skip_leaves; ) {
            if (!r.empty()) r.push_back(u'/');
            r += format_elem(elems_[i]);
        }
        return r;
    }

public:
    PathnameObj() = default;
    ~PathnameObj() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IDispatch_, &IID_IADsPathname_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) tt_com_delete_ms(this);
        return (ULONG)r;
    }
    static const DispNameEntry *pathname_names(size_t *n)
    {
        static const DispNameEntry kNames[] = {
            { "Set", 1 }, { "SetDisplayType", 2 }, { "Retrieve", 3 }, { "GetNumElements", 4 },
            { "GetElement", 5 }, { "AddLeafElement", 6 }, { "RemoveLeafElement", 7 },
            { "CopyPath", 8 }, { "GetEscapedElement", 9 }, { "EscapedMode", 10 },
        };
        *n = sizeof(kNames) / sizeof(kNames[0]); return kNames;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 1; return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        size_t cnt = 0; const DispNameEntry *t = pathname_names(&cnt);
        return make_p123_typeinfo(i, ti, IID_IADsPathname_, t, cnt, "IADsPathname");
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        size_t cnt = 0; const DispNameEntry *t = pathname_names(&cnt);
        return dispatch_get_ids(t, cnt, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        DISPPARAMS dp{};
        VARIANT args[4]{};
        if (!snapshot_dispparams(p, &dp, args, 4)) return E_INVALIDARG;
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) { VARIANT empty; tt_VariantInit(&empty); if (!tt_probe_poke_copy(res, &empty, sizeof(empty))) return E_POINTER; }
        tt::SelfPin pin(this);
        auto arg_at = [&](UINT idx) -> VARIANT {
            VARIANT v; tt_VariantInit(&v);
            if (idx < dp.cArgs) peek_dp_arg(dp, args, 4, dp.cArgs - 1 - idx, &v);
            return v;
        };
        switch (id) {
        case 1: {
            if (dp.cArgs != 2) return DISP_E_BADPARAMCOUNT_;
            tt::Box<std::u16string> s;
            if (!s) return E_OUTOFMEMORY;
            LONG t = 0;
            if (variant_to_bstr(arg_at(0), &*s) < 0 || variant_to_long(arg_at(1), &t) < 0) return DISP_E_TYPEMISMATCH;
            BSTR b = alloc_bstr_u16(*s); HRESULT hr = Set(b, t); tt_SysFreeString(b); return hr;
        }
        case 2: {
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            LONG t = 0; if (variant_to_long(arg_at(0), &t) < 0) return DISP_E_TYPEMISMATCH;
            return SetDisplayType(t);
        }
        case 3: {
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            LONG t = 0; if (variant_to_long(arg_at(0), &t) < 0) return DISP_E_TYPEMISMATCH;
            BSTR b = nullptr; HRESULT hr = Retrieve(t, &b);
            if (hr >= 0) { HRESULT phr = p123_publish_bstr(res, b); if (phr < 0) return phr; } else tt_SysFreeString(b);
            return hr;
        }
        case 4: {
            LONG c = 0; HRESULT hr = GetNumElements(&c);
            if (hr >= 0) { HRESULT phr = p123_publish_i4(res, c); if (phr < 0) return phr; }
            return hr;
        }
        case 5: {
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            LONG idx = 0; if (variant_to_long(arg_at(0), &idx) < 0) return DISP_E_TYPEMISMATCH;
            BSTR b = nullptr; HRESULT hr = GetElement(idx, &b);
            if (hr >= 0) { HRESULT phr = p123_publish_bstr(res, b); if (phr < 0) return phr; } else tt_SysFreeString(b);
            return hr;
        }
        case 6: {
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            std::u16string s; if (variant_to_bstr(arg_at(0), &s) < 0) return DISP_E_TYPEMISMATCH;
            BSTR b = alloc_bstr_u16(s); HRESULT hr = AddLeafElement(b); tt_SysFreeString(b); return hr;
        }
        case 7:
            return RemoveLeafElement();
        case 8: {
            IDispatch *d = nullptr; HRESULT hr = CopyPath(&d);
            if (hr >= 0) { HRESULT phr = p123_publish_disp(res, d); if (phr < 0) return phr; } else if (d) d->Release();
            return hr;
        }
        case 9: {
            if (dp.cArgs != 2) return DISP_E_BADPARAMCOUNT_;
            LONG rsv = 0; std::u16string s;
            if (variant_to_long(arg_at(0), &rsv) < 0 || variant_to_bstr(arg_at(1), &s) < 0)
                return DISP_E_TYPEMISMATCH;
            BSTR bin = alloc_bstr_u16(s), bout = nullptr;
            HRESULT hr = GetEscapedElement(rsv, bin, &bout);
            tt_SysFreeString(bin);
            if (hr >= 0) { HRESULT phr = p123_publish_bstr(res, bout); if (phr < 0) return phr; } else tt_SysFreeString(bout);
            return hr;
        }
        case 10:
            if (flags & DISPATCH_PROPERTYPUT_) {
                if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
                LONG m = 0; if (variant_to_long(arg_at(0), &m) < 0) return DISP_E_TYPEMISMATCH;
                return put_EscapedMode(m);
            }
            { LONG m = 0; HRESULT hr = get_EscapedMode(&m); if (hr >= 0) { HRESULT phr = p123_publish_i4(res, m); if (phr < 0) return phr; } return hr; }
        default:
            return DISP_E_MEMBERNOTFOUND;
        }
    }

    HRESULT WINAPI Set(BSTR path, LONG type) override
    {
        if (!path) return E_INVALIDARG;
        std::u16string s;
        if (!safe_read_wstr(path, &s)) return E_INVALIDARG;
        switch (type) {
        case ADS_SETTYPE_PROVIDER_: {
            tt::SysvScopedLock lk(mu_);
            provider_ = std::move(s);
            return S_OK;
        }
        case ADS_SETTYPE_SERVER_: {
            tt::SysvScopedLock lk(mu_);
            server_ = std::move(s);
            return S_OK;
        }
        case ADS_SETTYPE_DN_: {
            constexpr size_t dq_probe = 512u + 32u * sizeof(void *);
            if (!tt::try_alloc_probe(dq_probe)) return E_OUTOFMEMORY;
            std::deque<std::u16string> new_elems;
            bool ok = (s.find(u'/') != std::u16string::npos && s.find(u',') == std::u16string::npos)
                ? split_windows_dn(s, &new_elems)
                : split_x500_dn(s, &new_elems);
            if (!ok) return E_OUTOFMEMORY;
            tt::SysvScopedLock lk(mu_);
            elems_.swap(new_elems);
            return S_OK;
        }
        case ADS_SETTYPE_FULL_: {
            size_t sep = s.find(u"://");
            if (sep == std::u16string::npos || sep == 0) return E_ADS_BAD_PATHNAME_;
            std::u16string new_prov, rest;
            if (!tt::try_str_reserve(new_prov, sep) || !tt::try_str_reserve(rest, s.size() - (sep + 3)))
                return E_OUTOFMEMORY;
            new_prov.assign(s, 0, sep);
            rest.assign(s, sep + 3, std::u16string::npos);
            std::u16string new_srv;
            constexpr size_t dq_probe = 512u + 32u * sizeof(void *);
            if (!tt::try_alloc_probe(dq_probe)) return E_OUTOFMEMORY;
            std::deque<std::u16string> new_elems;
            if (!rest.empty()) {
                size_t slash = rest.find(u'/');
                if (slash == std::u16string::npos) {
                    if (rest.find(u'=') != std::u16string::npos) {
                        if (!split_x500_dn(rest, &new_elems)) return E_OUTOFMEMORY;
                    } else {
                        new_srv = std::move(rest);
                    }
                } else {
                    std::u16string first, tail;
                    if (!tt::try_str_reserve(first, slash) || !tt::try_str_reserve(tail, rest.size() - (slash + 1)))
                        return E_OUTOFMEMORY;
                    first.assign(rest, 0, slash);
                    tail.assign(rest, slash + 1, std::u16string::npos);
                    if (first.find(u'=') != std::u16string::npos) {
                        if (!split_windows_dn(rest, &new_elems)) return E_OUTOFMEMORY;
                    } else {
                        new_srv = std::move(first);
                        if (!tail.empty()) {
                            bool ok = (tail.find(u'/') != std::u16string::npos && tail.find(u',') == std::u16string::npos)
                                ? split_windows_dn(tail, &new_elems)
                                : split_x500_dn(tail, &new_elems);
                            if (!ok) return E_OUTOFMEMORY;
                        }
                    }
                }
            }
            tt::SysvScopedLock lk(mu_);
            provider_ = std::move(new_prov);
            server_ = std::move(new_srv);
            elems_.swap(new_elems);
            return S_OK;
        }
        default:
            return E_INVALIDARG;
        }
    }

    HRESULT WINAPI SetDisplayType(LONG type) override
    {
        if (type != ADS_DISPLAY_FULL_ && type != ADS_DISPLAY_VALUE_ONLY_) return E_INVALIDARG;
        tt::ScopedLock lk(mu_);
        display_type_ = type;
        return S_OK;
    }

    HRESULT WINAPI Retrieve(LONG type, BSTR *path) override
    {
        if (!path || !tt_mem_writable(path, sizeof(BSTR))) return E_POINTER;
        *path = nullptr;
        switch (type) {
        case ADS_FORMAT_PROVIDER_:
        case ADS_FORMAT_SERVER_:
        case ADS_FORMAT_LEAF_:
        case ADS_FORMAT_X500_DN_:
        case ADS_FORMAT_X500_PARENT_:
        case ADS_FORMAT_X500_NO_SERVER_:
        case ADS_FORMAT_X500_:
        case ADS_FORMAT_WINDOWS_DN_:
        case ADS_FORMAT_WINDOWS_PARENT_:
        case ADS_FORMAT_WINDOWS_NO_SERVER_:
        case ADS_FORMAT_WINDOWS_:
            break;
        default:
            return E_INVALIDARG;
        }
        std::u16string prov_snap, srv_snap;
        std::vector<std::u16string> elems_snap;
        LONG disp = ADS_DISPLAY_FULL_;
        {
            tt::SysvScopedLock lk(mu_);
            disp = display_type_;
            if (!tt::try_str_reserve(prov_snap, provider_.size()) ||
                !tt::try_str_reserve(srv_snap, server_.size()) ||
                !tt::try_vec_grow(elems_snap, elems_.size()))
                return E_OUTOFMEMORY;
            prov_snap = provider_;
            srv_snap = server_;
            for (const auto &el : elems_) {
                std::u16string c;
                if (!tt::try_str_reserve(c, el.size())) return E_OUTOFMEMORY;
                c = el;
                elems_snap.push_back(std::move(c));
            }
        }
        auto fmt_el = [&](const std::u16string &e) -> std::u16string {
            if (disp == ADS_DISPLAY_VALUE_ONLY_) {
                size_t eq = e.find(u'=');
                if (eq != std::u16string::npos) return e.substr(eq + 1);
            }
            return e;
        };
        auto j_x500 = [&](size_t start_idx) -> std::u16string {
            std::u16string r;
            for (size_t i = start_idx; i < elems_snap.size(); i++) {
                if (!r.empty()) r.push_back(u',');
                r += fmt_el(elems_snap[i]);
            }
            return r;
        };
        auto j_win = [&](size_t skip_leaves) -> std::u16string {
            std::u16string r;
            if (elems_snap.size() <= skip_leaves) return r;
            for (size_t i = elems_snap.size(); i-- > skip_leaves; ) {
                if (!r.empty()) r.push_back(u'/');
                r += fmt_el(elems_snap[i]);
            }
            return r;
        };
        std::u16string prov = prov_snap.empty() ? u"LDAP" : prov_snap;
        std::u16string out;
        switch (type) {
        case ADS_FORMAT_PROVIDER_:
            out = std::move(prov_snap);
            break;
        case ADS_FORMAT_SERVER_:
            out = std::move(srv_snap);
            break;
        case ADS_FORMAT_LEAF_:
            out = elems_snap.empty() ? u"" : fmt_el(elems_snap[0]);
            break;
        case ADS_FORMAT_X500_DN_:
            out = j_x500(0);
            break;
        case ADS_FORMAT_X500_PARENT_:
            out = j_x500(1);
            break;
        case ADS_FORMAT_X500_NO_SERVER_:
            out = prov + u"://" + j_x500(0);
            break;
        case ADS_FORMAT_X500_:
            out = prov + u"://";
            if (!srv_snap.empty()) { out += srv_snap; if (!elems_snap.empty()) out.push_back(u'/'); }
            out += j_x500(0);
            break;
        case ADS_FORMAT_WINDOWS_DN_:
            out = j_win(0);
            break;
        case ADS_FORMAT_WINDOWS_PARENT_:
            out = j_win(1);
            break;
        case ADS_FORMAT_WINDOWS_NO_SERVER_:
            out = prov + u"://" + j_win(0);
            break;
        case ADS_FORMAT_WINDOWS_:
            out = prov + u"://";
            if (!srv_snap.empty()) { out += srv_snap; if (!elems_snap.empty()) out.push_back(u'/'); }
            out += j_win(0);
            break;
        default:
            return E_INVALIDARG;
        }
        return p123_poke_bstr(path, alloc_bstr_u16(out));
    }

    HRESULT WINAPI GetNumElements(LONG *count) override
    {
        if (!count || !tt_mem_writable(count, sizeof(LONG))) return E_POINTER;
        LONG n = 0;
        { tt::ScopedLock lk(mu_); n = (LONG)elems_.size(); }
        *count = n;
        return S_OK;
    }

    HRESULT WINAPI GetElement(LONG index, BSTR *element) override
    {
        if (!element || !tt_mem_writable(element, sizeof(BSTR))) return E_POINTER;
        *element = nullptr;
        std::u16string raw;
        LONG disp = ADS_DISPLAY_FULL_;
        {
            tt::SysvScopedLock lk(mu_);
            if (index < 0 || (size_t)index >= elems_.size()) return HRESULT_INVALID_INDEX_;
            const auto &el = elems_[(size_t)index];
            if (!tt::try_str_reserve(raw, el.size())) return E_OUTOFMEMORY;
            raw = el;
            disp = display_type_;
        }
        std::u16string out = raw;
        if (disp == ADS_DISPLAY_VALUE_ONLY_) {
            size_t eq = raw.find(u'=');
            if (eq != std::u16string::npos) out = raw.substr(eq + 1);
        }
        return p123_poke_bstr(element, alloc_bstr_u16(out));
    }

    HRESULT WINAPI AddLeafElement(BSTR element) override
    {
        if (!element) return E_INVALIDARG;
        std::u16string s;
        if (!safe_read_wstr(element, &s) || s.empty()) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        if (!tt::try_deque_push_ok(elems_)) return E_OUTOFMEMORY;
        elems_.push_front(std::move(s));
        return S_OK;
    }

    HRESULT WINAPI RemoveLeafElement() override
    {
        tt::SysvScopedLock lk(mu_);
        if (elems_.empty()) return E_FAIL;
        elems_.pop_front();
        return S_OK;
    }

    HRESULT WINAPI CopyPath(IDispatch **path) override
    {
        if (!path || !tt_mem_writable(path, sizeof(void *))) return E_POINTER;
        *path = nullptr;
        constexpr size_t pn_probe = sizeof(PathnameObj) + 512u + 32u * sizeof(void *);
        auto *cp = tt::try_alloc_probe(pn_probe) ? new (std::nothrow) PathnameObj() : nullptr;
        if (!cp) return E_OUTOFMEMORY;
        std::vector<std::u16string> elems_snap;
        bool oom = false;
        {
            tt::SysvScopedLock lk(mu_);
            if (!tt::try_str_reserve(cp->provider_, provider_.size()) ||
                !tt::try_str_reserve(cp->server_, server_.size()) ||
                !tt::try_vec_grow(elems_snap, elems_.size())) {
                oom = true;
            } else {
                cp->provider_ = provider_;
                cp->server_ = server_;
                cp->display_type_ = display_type_;
                cp->escaped_mode_ = escaped_mode_;
                for (const auto &el : elems_) {
                    std::u16string c;
                    if (!tt::try_str_reserve(c, el.size())) { oom = true; break; }
                    c = el;
                    elems_snap.push_back(std::move(c));
                }
            }
        }
        if (oom) { cp->Release(); return E_OUTOFMEMORY; }
        for (auto &el : elems_snap) {
            if (!tt::try_deque_push_ok(cp->elems_)) { cp->Release(); return E_OUTOFMEMORY; }
            cp->elems_.push_back(std::move(el));
        }
        *path = cp;
        return S_OK;
    }

    HRESULT WINAPI GetEscapedElement(LONG reserved, BSTR element, BSTR *str) override
    {
        if (!str || !tt_mem_writable(str, sizeof(BSTR))) return E_POINTER;
        *str = nullptr;
        if (reserved != 0 || !element) return E_INVALIDARG;
        std::u16string in;
        if (!safe_read_wstr(element, &in)) return E_INVALIDARG;
        /* Escape RFC 2253 / ADSI special characters in the value part (after first '=') */
        size_t eq = in.find(u'=');
        std::u16string out;
        size_t start = 0;
        if (eq != std::u16string::npos) {
            out = in.substr(0, eq + 1);
            start = eq + 1;
        }
        for (size_t i = start; i < in.size(); i++) {
            char16_t c = in[i];
            bool need = (c == u',' || c == u'=' || c == u'+' || c == u'<' || c == u'>' ||
                         c == u'#' || c == u';' || c == u'\\' || c == u'"' || c == u'/');
            if ((i == start && c == u' ') || (i + 1 == in.size() && c == u' ')) need = true;
            if (need) out.push_back(u'\\');
            out.push_back(c);
        }
        return p123_poke_bstr(str, alloc_bstr_u16(out));
    }

    HRESULT WINAPI get_EscapedMode(LONG *mode) override
    {
        if (!mode || !tt_mem_writable(mode, sizeof(LONG))) return E_POINTER;
        LONG m = 0;
        { tt::ScopedLock lk(mu_); m = escaped_mode_; }
        *mode = m;
        return S_OK;
    }

    HRESULT WINAPI put_EscapedMode(LONG mode) override
    {
        if (mode < ADS_ESCAPEDMODE_DEFAULT_ || mode > ADS_ESCAPEDMODE_OFF_EX_) return E_INVALIDARG;
        tt::ScopedLock lk(mu_);
        escaped_mode_ = mode;
        return S_OK;
    }
};

/* ==================================================================
 * GROUP 7: adsldp — ADSystemInfo, ADs (LDAPNamespace), LDAP (3 classes)
 * ================================================================== */

struct IADsADSystemInfo_ : IDispatch {
    virtual HRESULT WINAPI get_UserName(BSTR *retval) = 0;
    virtual HRESULT WINAPI get_ComputerName(BSTR *retval) = 0;
    virtual HRESULT WINAPI get_SiteName(BSTR *retval) = 0;
    virtual HRESULT WINAPI get_DomainShortName(BSTR *retval) = 0;
    virtual HRESULT WINAPI get_DomainDNSName(BSTR *retval) = 0;
    virtual HRESULT WINAPI get_ForestDNSName(BSTR *retval) = 0;
    virtual HRESULT WINAPI get_PDCRoleOwner(BSTR *retval) = 0;
    virtual HRESULT WINAPI get_SchemaRoleOwner(BSTR *retval) = 0;
    virtual HRESULT WINAPI get_IsNativeMode(VARIANT_BOOL *retval) = 0;
    virtual HRESULT WINAPI GetAnyDCName(BSTR *retval) = 0;
    virtual HRESULT WINAPI GetDCSiteName(BSTR server, BSTR *retval) = 0;
    virtual HRESULT WINAPI RefreshSchemaCache() = 0;
    virtual HRESULT WINAPI GetTrees(VARIANT *retval) = 0;
};

static std::u16string query_host_computer_name()
{
    auto gcn = reinterpret_cast<BOOL (WINAPI *)(WCHAR *, DWORD *)>(P123_API("kernel32", "GetComputerNameW"));
    WCHAR buf[256] = {};
    DWORD sz = 256;
    if (gcn && gcn(buf, &sz) && sz > 0) return std::u16string((const char16_t *)buf, sz);
    return u"DESKTOP-PC";
}

class ADSystemInfoObj final : public IADsADSystemInfo_ {
    LONG refs_ = 1;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IDispatch_, &IID_IADsADSystemInfo_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) tt_com_delete_ms(this);
        return (ULONG)r;
    }
    static const DispNameEntry *adsys_names(size_t *n)
    {
        static const DispNameEntry kNames[] = {
            { "UserName", 2 }, { "ComputerName", 3 }, { "SiteName", 4 }, { "DomainShortName", 5 },
            { "DomainDNSName", 6 }, { "ForestDNSName", 7 }, { "PDCRoleOwner", 8 }, { "SchemaRoleOwner", 9 },
            { "IsNativeMode", 10 }, { "GetAnyDCName", 11 }, { "GetDCSiteName", 12 },
            { "RefreshSchemaCache", 13 }, { "GetTrees", 14 },
        };
        *n = sizeof(kNames) / sizeof(kNames[0]); return kNames;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 1; return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        size_t cnt = 0; const DispNameEntry *t = adsys_names(&cnt);
        return make_p123_typeinfo(i, ti, IID_IADsADSystemInfo_, t, cnt, "IADsADSystemInfo");
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        size_t cnt = 0; const DispNameEntry *t = adsys_names(&cnt);
        return dispatch_get_ids(t, cnt, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD, DISPPARAMS *p, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        DISPPARAMS dp{};
        VARIANT args[4]{};
        if (!snapshot_dispparams(p, &dp, args, 4)) return E_INVALIDARG;
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) { VARIANT empty; tt_VariantInit(&empty); if (!tt_probe_poke_copy(res, &empty, sizeof(empty))) return E_POINTER; }
        tt::SelfPin pin(this);
        BSTR b = nullptr;
        HRESULT hr = S_OK;
        switch (id) {
        case 2: hr = get_UserName(&b); break;
        case 3: hr = get_ComputerName(&b); break;
        case 4: hr = get_SiteName(&b); break;
        case 5: hr = get_DomainShortName(&b); break;
        case 6: hr = get_DomainDNSName(&b); break;
        case 7: hr = get_ForestDNSName(&b); break;
        case 8: hr = get_PDCRoleOwner(&b); break;
        case 9: hr = get_SchemaRoleOwner(&b); break;
        case 10: {
            VARIANT_BOOL nm = VARIANT_FALSE;
            hr = get_IsNativeMode(&nm);
            if (hr >= 0) { HRESULT phr = p123_publish_bool(res, nm); if (phr < 0) return phr; }
            return hr;
        }
        case 11: hr = GetAnyDCName(&b); break;
        case 12: {
            if (dp.cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            std::u16string s; if (variant_to_bstr(args[0], &s) < 0) return DISP_E_TYPEMISMATCH;
            BSTR bs = alloc_bstr_u16(s);
            hr = GetDCSiteName(bs, &b);
            tt_SysFreeString(bs);
            break;
        }
        case 13: return RefreshSchemaCache();
        case 14: return res ? GetTrees(res) : S_OK;
        default: return DISP_E_MEMBERNOTFOUND;
        }
        if (hr >= 0) { HRESULT phr = p123_publish_bstr(res, b); if (phr < 0) return phr; } else tt_SysFreeString(b);
        return hr;
    }

    HRESULT WINAPI get_UserName(BSTR *retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(BSTR))) return E_POINTER;
        *retval = nullptr;
        auto gune = reinterpret_cast<BOOLEAN (WINAPI *)(int, WCHAR *, ULONG *)>(P123_API("secur32", "GetUserNameExW"));
        WCHAR buf[1024] = {};
        ULONG sz = 1024;
        if (!gune || !gune(1 /* NameFullyQualifiedDN */, buf, &sz)) {
            DWORD err = tt_get_last_error();
            return err ? (HRESULT)(0x80070000u | (err & 0xFFFFu)) : (HRESULT)0x80070534u /* ERROR_NONE_MAPPED */;
        }
        return p123_poke_bstr(retval, alloc_bstr_u16(std::u16string((const char16_t *)buf)));
    }
    HRESULT WINAPI get_ComputerName(BSTR *retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(BSTR))) return E_POINTER;
        *retval = nullptr;
        auto gcon = reinterpret_cast<BOOLEAN (WINAPI *)(int, WCHAR *, ULONG *)>(P123_API("secur32", "GetComputerObjectNameW"));
        WCHAR buf[1024] = {};
        ULONG sz = 1024;
        if (!gcon || !gcon(1 /* NameFullyQualifiedDN */, buf, &sz)) {
            DWORD err = tt_get_last_error();
            return err ? (HRESULT)(0x80070000u | (err & 0xFFFFu)) : (HRESULT)0x80070547u /* ERROR_CANT_ACCESS_DOMAIN_INFO */;
        }
        return p123_poke_bstr(retval, alloc_bstr_u16(std::u16string((const char16_t *)buf)));
    }
    HRESULT WINAPI get_SiteName(BSTR *retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(BSTR))) return E_POINTER;
        return p123_poke_bstr(retval, alloc_bstr_u16(u"Default-First-Site-Name"));
    }
    HRESULT WINAPI get_DomainShortName(BSTR *retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(BSTR))) return E_POINTER;
        return p123_poke_bstr(retval, alloc_bstr_u16(query_host_computer_name()));
    }
    HRESULT WINAPI get_DomainDNSName(BSTR *retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(BSTR))) return E_POINTER;
        return p123_poke_bstr(retval, alloc_bstr_u16(query_host_computer_name() + u".local"));
    }
    HRESULT WINAPI get_ForestDNSName(BSTR *retval) override
    {
        return get_DomainDNSName(retval);
    }
    HRESULT WINAPI get_PDCRoleOwner(BSTR *retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(BSTR))) return E_POINTER;
        std::u16string cn = query_host_computer_name();
        return p123_poke_bstr(retval, alloc_bstr_u16(u"CN=NTDS Settings,CN=" + cn + u",CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=" + cn));
    }
    HRESULT WINAPI get_SchemaRoleOwner(BSTR *retval) override
    {
        return get_PDCRoleOwner(retval);
    }
    HRESULT WINAPI get_IsNativeMode(VARIANT_BOOL *retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(VARIANT_BOOL))) return E_POINTER;
        *retval = VARIANT_TRUE;
        return S_OK;
    }
    HRESULT WINAPI GetAnyDCName(BSTR *retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(BSTR))) return E_POINTER;
        return p123_poke_bstr(retval, alloc_bstr_u16(query_host_computer_name()));
    }
    HRESULT WINAPI GetDCSiteName(BSTR server, BSTR *retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(BSTR))) return E_POINTER;
        *retval = nullptr;
        std::u16string s;
        if (!safe_read_wstr(server, &s)) return E_INVALIDARG;
        return p123_poke_bstr(retval, alloc_bstr_u16(u"Default-First-Site-Name"));
    }
    HRESULT WINAPI RefreshSchemaCache() override { return S_OK; }
    HRESULT WINAPI GetTrees(VARIANT *retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(retval);
        auto sa_create = reinterpret_cast<SAFEARRAY *(WINAPI *)(VARTYPE, UINT, SAFEARRAYBOUND *)>(P123_API("oleaut32", "SafeArrayCreate"));
        if (!sa_create) return E_UNEXPECTED_;
        SAFEARRAYBOUND b = { 0, 0 };
        SAFEARRAY *sa = sa_create(VT_VARIANT, 1, &b);
        if (!sa) return E_OUTOFMEMORY;
        retval->vt = VT_ARRAY | VT_VARIANT;
        retval->parray = sa;
        return S_OK;
    }
};

struct IADs_ : IDispatch {
    virtual HRESULT WINAPI get_Name(BSTR *retval) = 0;
    virtual HRESULT WINAPI get_Class(BSTR *retval) = 0;
    virtual HRESULT WINAPI get_GUID(BSTR *retval) = 0;
    virtual HRESULT WINAPI get_ADsPath(BSTR *retval) = 0;
    virtual HRESULT WINAPI get_Parent(BSTR *retval) = 0;
    virtual HRESULT WINAPI get_Schema(BSTR *retval) = 0;
    virtual HRESULT WINAPI GetInfo() = 0;
    virtual HRESULT WINAPI SetInfo() = 0;
    virtual HRESULT WINAPI Get(BSTR name, VARIANT *pvProp) = 0;
    virtual HRESULT WINAPI Put(BSTR name, VARIANT vProp) = 0;
    virtual HRESULT WINAPI GetEx(BSTR name, VARIANT *pvProp) = 0;
    virtual HRESULT WINAPI PutEx(LONG control, BSTR name, VARIANT vProp) = 0;
    virtual HRESULT WINAPI GetInfoEx(VARIANT props, LONG reserved) = 0;
};

struct IADsOpenDSObject_ : IDispatch {
    virtual HRESULT WINAPI OpenDSObject(BSTR path, BSTR user, BSTR password, LONG reserved, IDispatch **obj) = 0;
};

/* Validate LDAP ADsPath syntax: returns S_OK for bare "LDAP:", E_ADS_BAD_PATHNAME_ for invalid syntax,
 * or E_ADS_SERVER_DOWN_ (HRESULT_FROM_WIN32(ERROR_DS_SERVER_DOWN)) for valid remote paths (offline). */
static HRESULT validate_ldap_path(const std::u16string &sp, bool *is_namespace, bool syntax_error_on_no_prefix)
{
    if (is_namespace) *is_namespace = false;
    std::string u8 = ascii_lower(tt_u16_to_utf8(sp));
    if (u8.size() < 5 || u8.compare(0, 5, "ldap:") != 0)
        return syntax_error_on_no_prefix ? MK_E_SYNTAX_ : E_ADS_BAD_PATHNAME_;
    std::string rest = u8.substr(5);
    if (rest.empty()) {
        if (is_namespace) *is_namespace = true;
        return S_OK;
    }
    if (rest.size() >= 2 && rest[0] == '/' && rest[1] == '/') {
        std::string tail = rest.substr(2);
        if (tail.empty() || tail[0] == '/' || tail.back() == '/') return E_ADS_BAD_PATHNAME_;
        size_t sl = tail.find('/');
        if (sl != std::string::npos) {
            std::string dn = tail.substr(sl + 1);
            if (dn.empty()) return E_ADS_BAD_PATHNAME_;
            if (dn.size() >= 8 && dn.compare(0, 8, "rootdse/") == 0) return E_ADS_BAD_PATHNAME_;
        }
        return E_ADS_SERVER_DOWN_;
    }
    if (rest[0] == '/') return E_ADS_BAD_PATHNAME_;
    return E_ADS_SERVER_DOWN_;
}

class ADsNamespaceObj final : public IADsOpenDSObject_ {
    struct ADsTearOff final : IADs_ {
        ADsNamespaceObj *owner_;
        explicit ADsTearOff(ADsNamespaceObj *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return owner_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return owner_->GetTypeInfo(i, l, ti); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return owner_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD w, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *ae) override { return owner_->Invoke(id, r, l, w, p, res, e, ae); }
        static HRESULT out_bstr(const char16_t *s, BSTR *out)
        {
            if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_POINTER;
            return p123_poke_bstr(out, alloc_bstr_u16(s));
        }
        HRESULT WINAPI get_Name(BSTR *r) override { return out_bstr(u"LDAP:", r); }
        HRESULT WINAPI get_Class(BSTR *r) override { return out_bstr(u"Namespace", r); }
        HRESULT WINAPI get_GUID(BSTR *r) override { return out_bstr(u"{228D9A82-C302-11CF-9AA4-00AA004A5691}", r); }
        HRESULT WINAPI get_ADsPath(BSTR *r) override { return out_bstr(u"LDAP:", r); }
        HRESULT WINAPI get_Parent(BSTR *r) override { return out_bstr(u"", r); }
        HRESULT WINAPI get_Schema(BSTR *r) override { return out_bstr(u"", r); }
        HRESULT WINAPI GetInfo() override { return S_OK; }
        HRESULT WINAPI SetInfo() override { return S_OK; }
        HRESULT WINAPI Get(BSTR name, VARIANT *pv) override
        {
            if (!pv || !tt_mem_writable(pv, sizeof(VARIANT))) return E_POINTER;
            tt_VariantInit(pv);
            if (!name) return E_INVALIDARG;
            std::u16string s;
            if (!safe_read_wstr(name, &s) || s.empty()) return E_INVALIDARG;
            std::string key = ascii_lower(tt_u16_to_utf8(s));
            return owner_->prop_get(key, pv, false);
        }
        HRESULT WINAPI Put(BSTR name, VARIANT v) override
        {
            if (!name) return E_INVALIDARG;
            std::u16string s;
            if (!safe_read_wstr(name, &s) || s.empty()) return E_INVALIDARG;
            std::string key = ascii_lower(tt_u16_to_utf8(s));
            return owner_->prop_put(key, v);
        }
        HRESULT WINAPI GetEx(BSTR name, VARIANT *pv) override
        {
            if (!pv || !tt_mem_writable(pv, sizeof(VARIANT))) return E_POINTER;
            tt_VariantInit(pv);
            if (!name) return E_INVALIDARG;
            std::u16string s;
            if (!safe_read_wstr(name, &s) || s.empty()) return E_INVALIDARG;
            std::string key = ascii_lower(tt_u16_to_utf8(s));
            return owner_->prop_get(key, pv, true);
        }
        HRESULT WINAPI PutEx(LONG control, BSTR name, VARIANT v) override
        {
            if (!name) return E_INVALIDARG;
            std::u16string s;
            if (!safe_read_wstr(name, &s) || s.empty()) return E_INVALIDARG;
            std::string key = ascii_lower(tt_u16_to_utf8(s));
            if (control == 1 /* ADS_PROPERTY_CLEAR */ || control == 4 /* ADS_PROPERTY_DELETE */)
                return owner_->prop_clear(key);
            if (control == 2 /* ADS_PROPERTY_UPDATE */ || control == 3 /* ADS_PROPERTY_APPEND */)
                return owner_->prop_put(key, v);
            return E_INVALIDARG;
        }
        HRESULT WINAPI GetInfoEx(VARIANT props, LONG reserved) override
        {
            (void)props;
            if (reserved != 0) return E_INVALIDARG;
            return S_OK;
        }
    };

    struct AdsVarBox {
        LONG refs_ = 1;
        VARIANT v;
        AdsVarBox() { tt_VariantInit(&v); }
        void grab() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
        void drop()
        {
            if (__atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL) == 0) {
                VARIANT tmp = v;
                tt_VariantInit(&v);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                delete this;
                tt_VariantClear(&tmp);
            }
        }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::map<std::string, AdsVarBox *> props_;
    ADsTearOff ads_;

    HRESULT prop_get(const std::string &key, VARIANT *pv, bool as_array)
    {
        AdsVarBox *b = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            auto it = props_.find(key);
            if (it != props_.end()) { b = it->second; b->grab(); }
        }
        if (!b) return E_ADS_PROPERTY_NOT_FOUND_;
        tt::UnwindUndo b_undo(b, [](void *p) { static_cast<AdsVarBox *>(p)->drop(); });
        HRESULT hr = S_OK;
        if (!as_array || (b->v.vt & VT_ARRAY)) {
            hr = tt_VariantCopy(pv, &b->v);
        } else {
            auto sa_create = reinterpret_cast<SAFEARRAY *(WINAPI *)(VARTYPE, UINT, SAFEARRAYBOUND *)>(P123_API("oleaut32", "SafeArrayCreate"));
            auto sa_put = reinterpret_cast<HRESULT (WINAPI *)(SAFEARRAY *, LONG *, void *)>(P123_API("oleaut32", "SafeArrayPutElement"));
            auto sa_destroy = reinterpret_cast<HRESULT (WINAPI *)(SAFEARRAY *)>(P123_API("oleaut32", "SafeArrayDestroy"));
            if (!sa_create || !sa_put) { b_undo.end(); b->drop(); return E_UNEXPECTED_; }
            SAFEARRAYBOUND bnd = { 1, 0 };
            SAFEARRAY *sa = sa_create(VT_VARIANT, 1, &bnd);
            if (!sa) { b_undo.end(); b->drop(); return E_OUTOFMEMORY; }
            tt::UnwindUndo sa_undo(sa, [](void *p) {
                if (auto d = reinterpret_cast<HRESULT (WINAPI *)(SAFEARRAY *)>(P123_API("oleaut32", "SafeArrayDestroy")))
                    d(static_cast<SAFEARRAY *>(p));
            });
            LONG idx = 0;
            hr = sa_put(sa, &idx, &b->v);
            sa_undo.end();
            if (hr < 0) { if (sa_destroy) sa_destroy(sa); }
            else {
                VARIANT out;
                tt_VariantInit(&out);
                out.vt = VT_ARRAY | VT_VARIANT;
                out.parray = sa;
                if (!tt_probe_poke_copy(pv, &out, sizeof(out))) {
                    if (sa_destroy) sa_destroy(sa);
                    hr = E_POINTER;
                }
            }
        }
        b_undo.end();
        b->drop();
        return hr;
    }

    HRESULT prop_put(const std::string &key, VARIANT v)
    {
        tt::SelfPin pin(this);
        auto *nb = new (std::nothrow) AdsVarBox();
        if (!nb) return E_OUTOFMEMORY;
        tt::UnwindUndo nb_undo(nb, [](void *p) { static_cast<AdsVarBox *>(p)->drop(); });
        HRESULT hr = safe_variant_copy_ind(&nb->v, v);
        nb_undo.end();
        if (hr < 0) { nb->drop(); return hr; }
        AdsVarBox *old = nullptr;
        std::string k_copy;
        if (!tt::try_str_reserve(k_copy, key.size())) { nb->drop(); return E_OUTOFMEMORY; }
        k_copy = key;
        bool oom = false;
        {
            tt::SysvScopedLock lk(mu_);
            auto it = props_.find(k_copy);
            if (it != props_.end()) {
                old = it->second;
                it->second = nb;
            } else if (!tt::try_alloc_probe(sizeof(decltype(props_)::value_type) + sizeof(void *) * 4u + 64u)) {
                oom = true;
            } else {
                props_.emplace(std::move(k_copy), nb);
            }
        }
        if (oom) { nb->drop(); return E_OUTOFMEMORY; }
        if (old) old->drop();
        return S_OK;
    }

    HRESULT prop_clear(const std::string &key)
    {
        AdsVarBox *old = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            auto it = props_.find(key);
            if (it != props_.end()) { old = it->second; props_.erase(it); }
        }
        if (old) old->drop();
        return S_OK;
    }

    static const DispNameEntry *ads_ns_names(size_t *n)
    {
        static const DispNameEntry kNames[] = { { "OpenDSObject", 1 } };
        *n = 1; return kNames;
    }
public:
    ADsNamespaceObj() : ads_(this) {}
    ~ADsNamespaceObj()
    {
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ADsNamespaceObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->props_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->props_.empty()) {
                auto it = self->props_.begin();
                auto *b = it->second;
                self->props_.erase(it);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (b) b->drop();
            }
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        const GUID *riid = tt_refiid_ptr(iid);
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IADsOpenDSObject_) {
            AddRef(); *out = static_cast<IADsOpenDSObject_ *>(this); return S_OK;
        }
        if (*riid == IID_IADs_) {
            AddRef(); *out = static_cast<IADs_ *>(&ads_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 1; return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        size_t cnt = 0; const DispNameEntry *t = ads_ns_names(&cnt);
        return make_p123_typeinfo(i, ti, IID_IADsOpenDSObject_, t, cnt, "IADsOpenDSObject");
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        size_t cnt = 0; const DispNameEntry *t = ads_ns_names(&cnt);
        return dispatch_get_ids(t, cnt, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD, DISPPARAMS *p, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        DISPPARAMS dp{};
        VARIANT args[4]{};
        if (!snapshot_dispparams(p, &dp, args, 4)) return E_INVALIDARG;
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) { VARIANT empty; tt_VariantInit(&empty); if (!tt_probe_poke_copy(res, &empty, sizeof(empty))) return E_POINTER; }
        tt::SelfPin pin(this);
        if (id == 1 && dp.cArgs == 4) {
            struct OpenArgs { std::u16string path, user, pass; };
            tt::Box<OpenArgs> oa;
            if (!oa) return E_OUTOFMEMORY;
            LONG flags = 0;
            if (variant_to_bstr(args[3], &oa->path) < 0 || variant_to_bstr(args[2], &oa->user) < 0 ||
                variant_to_bstr(args[1], &oa->pass) < 0 || variant_to_long(args[0], &flags) < 0)
                return DISP_E_TYPEMISMATCH;
            BSTR bp = alloc_bstr_u16(oa->path), bu = alloc_bstr_u16(oa->user), bw = alloc_bstr_u16(oa->pass);
            IDispatch *d = nullptr;
            HRESULT hr = OpenDSObject(bp, bu, bw, flags, &d);
            tt_SysFreeString(bp); tt_SysFreeString(bu); tt_SysFreeString(bw);
            if (hr >= 0) { HRESULT phr = p123_publish_disp(res, d); if (phr < 0) return phr; } else if (d) d->Release();
            return hr;
        }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI OpenDSObject(BSTR path, BSTR user, BSTR password, LONG reserved, IDispatch **obj) override
    {
        (void)reserved;
        if (!obj || !tt_mem_writable(obj, sizeof(void *))) return E_POINTER;
        *obj = nullptr;
        if (!path) return E_INVALIDARG;
        std::u16string sp, su, sw;
        if (!safe_read_wstr(path, &sp) || !safe_read_wstr(user, &su) || !safe_read_wstr(password, &sw))
            return E_INVALIDARG;
        /* Never call back into activeds!ADsOpenObject (that dispatches back to LDAPNamespace -> infinite recursion) */
        bool is_ns = false;
        HRESULT hr = validate_ldap_path(sp, &is_ns, false);
        if (hr == S_OK && is_ns) {
            auto *ns = new (std::nothrow) ADsNamespaceObj();
            if (!ns) return E_OUTOFMEMORY;
            *obj = static_cast<IDispatch *>(ns);
            return S_OK;
        }
        return hr;
    }
};

struct IParseDisplayName_ : IUnknown {
    virtual HRESULT WINAPI ParseDisplayName(IUnknown *pbc, WCHAR *pszDisplayName, ULONG *pchEaten, void **ppmkOut) = 0;
};

class LdapParseObj final : public IParseDisplayName_ {
    LONG refs_ = 1;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IParseDisplayName_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) tt_com_delete_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI ParseDisplayName(IUnknown *, WCHAR *pszDisplayName, ULONG *pchEaten, void **ppmkOut) override
    {
        if (!ppmkOut || !tt_mem_writable(ppmkOut, sizeof(void *))) return E_POINTER;
        *ppmkOut = nullptr;
        if (pchEaten) {
            if (!tt_mem_writable(pchEaten, sizeof(ULONG))) return E_POINTER;
            *pchEaten = 0;
        }
        if (!pszDisplayName) return E_INVALIDARG;
        std::u16string s;
        if (!safe_read_wstr(pszDisplayName, &s)) return E_INVALIDARG;
        bool is_ns = false;
        HRESULT hr = validate_ldap_path(s, &is_ns, true);
        if (hr == S_OK && is_ns) {
            auto cpm = reinterpret_cast<HRESULT (WINAPI *)(IUnknown *, void **)>(P123_API("ole32", "CreatePointerMoniker"));
            if (!cpm) return E_UNEXPECTED_;
            auto *ns = new (std::nothrow) ADsNamespaceObj();
            if (!ns) return E_OUTOFMEMORY;
            hr = cpm(static_cast<IADsOpenDSObject_ *>(ns), ppmkOut);
            ns->Release();
            if (hr >= 0 && pchEaten) *pchEaten = (ULONG)s.size();
            return hr;
        }
        return hr;
    }
};

/* ==================================================================
 * GROUP 8: ole32 — DfMarshal, PackagerMoniker, Picture_Dib, Picture_Metafile, StdOleLink (5 classes)
 * ================================================================== */

/* Standard OLE interfaces with verified Windows/Wine vtables */
struct IMoniker_ : IUnknown {
    /* IPersist */
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    /* IPersistStream */
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(IUnknown *pStm) = 0;
    virtual HRESULT WINAPI Save(IUnknown *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) = 0;
    /* IMoniker */
    virtual HRESULT WINAPI BindToObject(IUnknown *pbc, IMoniker_ *pmkToLeft, const GUID &riidResult, void **ppvResult) = 0;
    virtual HRESULT WINAPI BindToStorage(IUnknown *pbc, IMoniker_ *pmkToLeft, const GUID &riid, void **ppvObj) = 0;
    virtual HRESULT WINAPI Reduce(IUnknown *pbc, DWORD dwReduceHowFar, IMoniker_ **ppmkToLeft, IMoniker_ **ppmkReduced) = 0;
    virtual HRESULT WINAPI ComposeWith(IMoniker_ *pmkRight, BOOL fOnlyIfNotGeneric, IMoniker_ **ppmkComposite) = 0;
    virtual HRESULT WINAPI Enum(BOOL fForward, void **ppenumMoniker) = 0;
    virtual HRESULT WINAPI IsEqual(IMoniker_ *pmkOtherMoniker) = 0;
    virtual HRESULT WINAPI Hash(DWORD *pdwHash) = 0;
    virtual HRESULT WINAPI IsRunning(IUnknown *pbc, IMoniker_ *pmkToLeft, IMoniker_ *pmkNewlyRunning) = 0;
    virtual HRESULT WINAPI GetTimeOfLastChange(IUnknown *pbc, IMoniker_ *pmkToLeft, void *pFileTime) = 0;
    virtual HRESULT WINAPI Inverse(IMoniker_ **ppmk) = 0;
    virtual HRESULT WINAPI CommonPrefixWith(IMoniker_ *pmkOther, IMoniker_ **ppmkPrefix) = 0;
    virtual HRESULT WINAPI RelativePathTo(IMoniker_ *pmkOther, IMoniker_ **ppmkRelPath) = 0;
    virtual HRESULT WINAPI GetDisplayName(IUnknown *pbc, IMoniker_ *pmkToLeft, WCHAR **ppszDisplayName) = 0;
    virtual HRESULT WINAPI ParseDisplayName(IUnknown *pbc, IMoniker_ *pmkToLeft, WCHAR *pszDisplayName, ULONG *pchEaten, IMoniker_ **ppmkOut) = 0;
    virtual HRESULT WINAPI IsSystemMoniker(DWORD *pdwMksys) = 0;
};

struct IPersistStorage_ : IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI InitNew(IUnknown *pStg) = 0;
    virtual HRESULT WINAPI Load(IUnknown *pStg) = 0;
    virtual HRESULT WINAPI Save(IUnknown *pStgSave, BOOL fSameAsLoad) = 0;
    virtual HRESULT WINAPI SaveCompleted(IUnknown *pStgNew) = 0;
    virtual HRESULT WINAPI HandsOffStorage() = 0;
};

struct IPersistFile_ : IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(const WCHAR *pszFileName, DWORD dwMode) = 0;
    virtual HRESULT WINAPI Save(const WCHAR *pszFileName, BOOL fRemember) = 0;
    virtual HRESULT WINAPI SaveCompleted(const WCHAR *pszFileName) = 0;
    virtual HRESULT WINAPI GetCurFile(WCHAR **ppszFileName) = 0;
};

struct IOleObject_ : IUnknown {
    virtual HRESULT WINAPI SetClientSite(IUnknown *pClientSite) = 0;
    virtual HRESULT WINAPI GetClientSite(IUnknown **ppClientSite) = 0;
    virtual HRESULT WINAPI SetHostNames(const WCHAR *szContainerApp, const WCHAR *szContainerObj) = 0;
    virtual HRESULT WINAPI Close(DWORD dwSaveOption) = 0;
    virtual HRESULT WINAPI SetMoniker(DWORD dwWhichMoniker, IUnknown *pmk) = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD dwAssign, DWORD dwWhichMoniker, IUnknown **ppmk) = 0;
    virtual HRESULT WINAPI InitFromData(IUnknown *pDataObject, BOOL fCreation, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI GetClipboardData(DWORD dwReserved, IUnknown **ppDataObject) = 0;
    virtual HRESULT WINAPI DoVerb(LONG iVerb, void *lpmsg, IUnknown *pActiveSite, LONG lindex, HWND hwndParent, const void *lprcPosRect) = 0;
    virtual HRESULT WINAPI EnumVerbs(void **ppEnumOleVerb) = 0;
    virtual HRESULT WINAPI Update() = 0;
    virtual HRESULT WINAPI IsUpToDate() = 0;
    virtual HRESULT WINAPI GetUserClassID(GUID *pClsid) = 0;
    virtual HRESULT WINAPI GetUserType(DWORD dwFormOfType, WCHAR **pszUserType) = 0;
    virtual HRESULT WINAPI SetExtent(DWORD dwDrawAspect, void *psizel) = 0;
    virtual HRESULT WINAPI GetExtent(DWORD dwDrawAspect, void *psizel) = 0;
    virtual HRESULT WINAPI Advise(IUnknown *pAdvSink, DWORD *pdwConnection) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD dwConnection) = 0;
    virtual HRESULT WINAPI EnumAdvise(void **ppenumAdvise) = 0;
    virtual HRESULT WINAPI GetMiscStatus(DWORD dwAspect, DWORD *pdwStatus) = 0;
    virtual HRESULT WINAPI SetColorScheme(void *pLogpal) = 0;
};

struct IOleLink_ : IUnknown {
    virtual HRESULT WINAPI SetUpdateOptions(DWORD dwUpdateOpt) = 0;
    virtual HRESULT WINAPI GetUpdateOptions(DWORD *pdwUpdateOpt) = 0;
    virtual HRESULT WINAPI SetSourceMoniker(IUnknown *pmk, const GUID &rclsid) = 0;
    virtual HRESULT WINAPI GetSourceMoniker(IUnknown **ppmk) = 0;
    virtual HRESULT WINAPI SetSourceDisplayName(const WCHAR *pszStatusText) = 0;
    virtual HRESULT WINAPI GetSourceDisplayName(WCHAR **ppszDisplayName) = 0;
    virtual HRESULT WINAPI BindToSource(DWORD bindflags, IUnknown *pbc) = 0;
    virtual HRESULT WINAPI BindIfRunning() = 0;
    virtual HRESULT WINAPI GetBoundSource(IUnknown **ppunk) = 0;
    virtual HRESULT WINAPI UnbindSource() = 0;
    virtual HRESULT WINAPI Update(IUnknown *pbc) = 0;
};

/* 8.1 DfMarshal: delegates IMarshal to CoGetStandardMarshal and exposes IClassFactory (Win26100 qi=0x085) */
struct IMarshal_p123 : IUnknown {
    virtual HRESULT WINAPI GetUnmarshalClass(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *clsid) = 0;
    virtual HRESULT WINAPI GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size) = 0;
    virtual HRESULT WINAPI MarshalInterface(void *st, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags) = 0;
    virtual HRESULT WINAPI UnmarshalInterface(void *st, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI ReleaseMarshalData(void *st) = 0;
    virtual HRESULT WINAPI DisconnectObject(DWORD reserved) = 0;
};
struct IClassFactory_df : IUnknown {
    virtual HRESULT WINAPI CreateInstance(IUnknown *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};
static HRESULT create_df_marshal(const GUID &iid, void **out);
class DfMarshalObj final : public IMarshal_p123 {
    struct CfTearOff final : IClassFactory_df {
        DfMarshalObj *owner_;
        explicit CfTearOff(DfMarshalObj *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI CreateInstance(IUnknown *outer, const GUID &iid, void **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = nullptr;
            if (outer) return CLASS_E_NOAGGREGATION;
            const GUID *riid = tt_refiid_ptr(iid);
            if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
            return create_df_marshal(*riid, out);
        }
        HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
    };
    LONG refs_ = 1;
    IMarshal_p123 *inner_;
    CfTearOff cf_;
public:
    explicit DfMarshalObj(IMarshal_p123 *inner) : inner_(inner), cf_(this) {}
    ~DfMarshalObj() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DfMarshalObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (IMarshal_p123 *in = self->inner_) {
            self->inner_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::UnwindUndo retry(self, destroy);
            tt::com_release_safe(in);
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
        static const GUID kIID_IMarshal = { 0x00000003, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        if (*riid == IID_IUnknown || *riid == kIID_IMarshal) {
            AddRef(); *out = static_cast<IMarshal_p123 *>(this); return S_OK;
        }
        if (*riid == IID_IClassFactory) {
            AddRef(); *out = static_cast<IClassFactory_df *>(&cf_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_COLD(destroy(this)); return (ULONG)r; }
    HRESULT WINAPI GetUnmarshalClass(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *clsid) override { return inner_->GetUnmarshalClass(iid, pv, ctx, pvctx, flags, clsid); }
    HRESULT WINAPI GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size) override { return inner_->GetMarshalSizeMax(iid, pv, ctx, pvctx, flags, size); }
    HRESULT WINAPI MarshalInterface(void *st, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags) override { return inner_->MarshalInterface(st, iid, pv, ctx, pvctx, flags); }
    HRESULT WINAPI UnmarshalInterface(void *st, const GUID &iid, void **out) override { return inner_->UnmarshalInterface(st, iid, out); }
    HRESULT WINAPI ReleaseMarshalData(void *st) override { return inner_->ReleaseMarshalData(st); }
    HRESULT WINAPI DisconnectObject(DWORD reserved) override { return inner_->DisconnectObject(reserved); }
};
static HRESULT create_df_marshal(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    auto gsm = reinterpret_cast<HRESULT (WINAPI *)(const GUID *, IUnknown *, DWORD, void *, DWORD, IMarshal_p123 **)>(P123_API("ole32", "CoGetStandardMarshal"));
    if (!gsm) return E_UNEXPECTED_;
    IMarshal_p123 *inner = nullptr;
    HRESULT hr = gsm(&IID_IUnknown, nullptr, 0, nullptr, 0, &inner);
    if (hr < 0 || !inner) return hr < 0 ? hr : E_OUTOFMEMORY;
    auto *obj = new (std::nothrow) DfMarshalObj(inner);
    if (!obj) { inner->Release(); return E_OUTOFMEMORY; }
    hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

/* 8.2 PackagerMoniker */
/* Non-composite (atomic) monikers return S_OK with *ppenumMoniker = NULL per MSDN IMoniker::Enum. */
static HRESULT enum_atomic_moniker_p123(void **ppenumMoniker)
{
    if (!ppenumMoniker || !tt_mem_writable(ppenumMoniker, sizeof(void *))) return E_POINTER;
    *ppenumMoniker = nullptr;
    return S_OK;
}

struct IStorage_Pkg_ : IUnknown {
    virtual HRESULT WINAPI CreateStream(const WCHAR *, DWORD, DWORD, DWORD, void **) = 0;
    virtual HRESULT WINAPI OpenStream(const WCHAR *, void *, DWORD, DWORD, void **) = 0;
};

static HRESULT p123_stream_write_all(ISequentialStream_ *ss, const void *data, size_t n)
{
    if (n == 0) return S_OK;
    struct WrStage { ULONG written; uint8_t buf[65536]; };
    auto *st = (WrStage *)tt_heap_alloc(sizeof(WrStage), false);
    if (!st) return E_OUTOFMEMORY;
    tt::UnwindUndo st_undo(st, tt_heap_free);
    const uint8_t *p = static_cast<const uint8_t *>(data);
    size_t rem = n;
    HRESULT hr = S_OK;
    while (rem > 0) {
        ULONG chunk = (rem > sizeof(st->buf)) ? (ULONG)sizeof(st->buf) : (ULONG)rem;
        memcpy(st->buf, p, chunk);
        st->written = 0;
        { tt::AppCall app; hr = ss->Write(st->buf, chunk, &st->written); }
        if (hr < 0) break;
        ULONG wr = st->written;
        if (wr > chunk) wr = chunk;
        if (wr == 0) { hr = (HRESULT)0x8003001Du /* STG_E_WRITEFAULT */; break; }
        p += wr;
        rem -= wr;
    }
    st_undo.end();
    tt_heap_free(st);
    return hr;
}

static HRESULT p123_stream_read_exact(ISequentialStream_ *ss, void *out, size_t n, size_t *got_out)
{
    *got_out = 0;
    if (n == 0) return S_OK;
    struct RdStage { ULONG got; uint8_t buf[65536]; };
    auto *st = (RdStage *)tt_heap_alloc(sizeof(RdStage), false);
    if (!st) return E_OUTOFMEMORY;
    tt::UnwindUndo st_undo(st, tt_heap_free);
    uint8_t *p = static_cast<uint8_t *>(out);
    size_t total = 0;
    HRESULT hr = S_OK;
    while (total < n) {
        size_t rem = n - total;
        ULONG chunk = (rem > sizeof(st->buf)) ? (ULONG)sizeof(st->buf) : (ULONG)rem;
        st->got = 0;
        { tt::AppCall app; hr = ss->Read(st->buf, chunk, &st->got); }
        if (hr < 0) break;
        ULONG g = st->got;
        if (g > chunk) g = chunk;
        if (g == 0) break;
        memcpy(p + total, st->buf, g);
        total += g;
        if (hr == S_FALSE && g < chunk) break;
    }
    st_undo.end();
    tt_heap_free(st);
    *got_out = total;
    return hr < 0 ? hr : S_OK;
}

static HRESULT p123_stream_read_bytes_exact(ISequentialStream_ *ss, size_t bytes, tt::TryBuf *out)
{
    if (bytes == 0) return S_OK;
    struct RdStage { ULONG got; uint8_t buf[65536]; };
    auto *st = (RdStage *)tt_heap_alloc(sizeof(RdStage), false);
    if (!st) return E_OUTOFMEMORY;
    tt::UnwindUndo st_undo(st, tt_heap_free);
    HRESULT hr = S_OK;
    while (out->size() < bytes) {
        size_t rem = bytes - out->size();
        ULONG chunk = (rem > sizeof(st->buf)) ? (ULONG)sizeof(st->buf) : (ULONG)rem;
        st->got = 0;
        { tt::AppCall app; hr = ss->Read(st->buf, chunk, &st->got); }
        if (hr < 0) break;
        ULONG g = st->got;
        if (g > chunk) g = chunk;
        if (g == 0) break;
        if (!out->append(st->buf, g)) { hr = E_OUTOFMEMORY; break; }
        if (hr == S_FALSE && g < chunk) break;
    }
    st_undo.end();
    tt_heap_free(st);
    if (hr < 0) return hr;
    return out->size() == bytes ? S_OK : (HRESULT)0x8003001Eu /* STG_E_READFAULT */;
}

static HRESULT p123_stream_read_u16_exact(ISequentialStream_ *ss, uint32_t wchars, std::u16string *out)
{
    out->clear();
    if (wchars == 0) return S_OK;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)wchars, sizeof(char16_t), &bytes)) return E_OUTOFMEMORY;
    tt::Box<tt::TryBuf> tb;
    if (!tb) return E_OUTOFMEMORY;
    HRESULT hr = p123_stream_read_bytes_exact(ss, bytes, tb.operator->());
    if (hr < 0) return hr;
    if (!tt::try_str_reset_resize(*out, (size_t)wchars)) return E_OUTOFMEMORY;
    memcpy(out->data(), tb->data(), bytes);
    return S_OK;
}

class PackagerMonikerObj final : public IMoniker_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string name_;
    bool dirty_ = false;
public:
    ~PackagerMonikerObj() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IPersistStream_, &IID_IMoniker_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) tt_com_delete_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI GetClassID(GUID *pClassID) override
    {
        if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_POINTER;
        *pClassID = CLSID_PackagerMoniker_;
        return S_OK;
    }
    HRESULT WINAPI IsDirty() override
    {
        tt::ScopedLock lk(mu_);
        return dirty_ ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Load(IUnknown *pStm) override
    {
        if (!pStm || !tt_probe_com_iface(pStm, 3, true)) return E_INVALIDARG;
        tt::SelfPin pin(this);
        ISequentialStream_ *ss = nullptr;
        HRESULT hr = p123_qi_guest(pStm, IID_ISequentialStream_, &ss);
        if (hr < 0 || !ss) hr = p123_qi_guest(pStm, IID_IStream_, &ss);
        if (hr < 0 || !ss) return hr < 0 ? hr : E_NOINTERFACE;
        if (!tt_probe_com_iface(ss, 5, true)) { tt::com_release_safe(ss); return E_INVALIDARG; }
        tt::UnwindUndo ss_undo(static_cast<void *>(ss), [](void *p) { tt::com_release_safe(static_cast<ISequentialStream_ *>(p)); });
        /* Win11 26100 CPackagerMoniker uses CFileMoniker wire format:
         * WORD cAnti + DWORD cbAnsi (<6B -> STG_E_READFAULT), NUL-terminated ANSI path,
         * WORD end_server + WORD version (0xDEAD) + 20B reserved + DWORD ext (+ optional UTF-16 extent);
         * invalid non-package streams (>=6B) fail with E_FAIL. */
        uint8_t hdr6[6] = {};
        size_t got = 0;
        hr = p123_stream_read_exact(ss, hdr6, sizeof(hdr6), &got);
        if (hr >= 0 && got < sizeof(hdr6)) {
            hr = (HRESULT)0x8003001Eu /* STG_E_READFAULT */;
        } else if (hr >= 0) {
            uint32_t cb_ansi = 0;
            memcpy(&cb_ansi, hdr6 + 2, 4);
            if (cb_ansi == 0 || cb_ansi > 0x7FFFFFFFu) {
                hr = E_FAIL;
            } else {
                tt::Box<tt::TryBuf> ansi;
                tt::Box<tt::TryBuf> uni;
                if (!ansi || !uni) {
                    hr = E_OUTOFMEMORY;
                } else {
                    hr = p123_stream_read_bytes_exact(ss, cb_ansi, ansi.operator->());
                    if (hr == (HRESULT)0x8003001Eu) hr = E_FAIL;
                    if (hr >= 0 && ansi->data()[cb_ansi - 1] != 0) hr = E_FAIL;
                    uint8_t tail28[28] = {};
                    if (hr >= 0) {
                        size_t tgot = 0;
                        hr = p123_stream_read_exact(ss, tail28, sizeof(tail28), &tgot);
                        if (hr >= 0 && tgot < sizeof(tail28)) hr = E_FAIL;
                    }
                    uint16_t ver = 0;
                    uint32_t ext = 0;
                    if (hr >= 0) {
                        memcpy(&ver, tail28 + 2, 2);
                        memcpy(&ext, tail28 + 24, 4);
                        if (ver != 0xDEADu) hr = E_FAIL;
                    }
                    bool has_uni = false;
                    if (hr >= 0 && ext != 0) {
                        uint8_t ehdr[6] = {};
                        size_t egot = 0;
                        hr = p123_stream_read_exact(ss, ehdr, sizeof(ehdr), &egot);
                        if (hr >= 0 && egot < sizeof(ehdr)) hr = E_FAIL;
                        if (hr >= 0) {
                            uint32_t cb_uni = 0;
                            uint16_t key = 0;
                            memcpy(&cb_uni, ehdr, 4);
                            memcpy(&key, ehdr + 4, 2);
                            if ((cb_uni & 1u) || ext < 6u || cb_uni != ext - 6u || key != 3u) {
                                hr = E_FAIL;
                            } else {
                                hr = p123_stream_read_bytes_exact(ss, cb_uni, uni.operator->());
                                if (hr == (HRESULT)0x8003001Eu) hr = E_FAIL;
                                has_uni = (hr >= 0);
                            }
                        }
                    }
                    if (hr >= 0) {
                        std::u16string nm;
                        if (has_uni) {
                            size_t wc = uni->size() / 2;
                            if (wc > 0) {
                                if (!tt::try_str_reset_resize(nm, wc)) hr = E_OUTOFMEMORY;
                                else memcpy(nm.data(), uni->data(), wc * 2);
                            }
                        } else if (cb_ansi > 1) {
                            size_t al = cb_ansi - 1;
                            if (!tt::try_str_reset_resize(nm, al)) hr = E_OUTOFMEMORY;
                            else for (size_t i = 0; i < al; i++) nm[i] = (char16_t)(uint8_t)ansi->data()[i];
                        }
                        if (hr >= 0) {
                            tt::SysvScopedLock lk(mu_);
                            name_ = std::move(nm);
                            dirty_ = false;
                        }
                    }
                }
            }
        }
        ss_undo.end();
        tt::com_release_safe(ss);
        return hr;
    }
    HRESULT WINAPI Save(IUnknown *pStm, BOOL fClearDirty) override
    {
        if (!pStm || !tt_probe_com_iface(pStm, 3, true)) return E_INVALIDARG;
        tt::SelfPin pin(this);
        ISequentialStream_ *ss = nullptr;
        HRESULT hr = p123_qi_guest(pStm, IID_ISequentialStream_, &ss);
        if (hr < 0 || !ss) hr = p123_qi_guest(pStm, IID_IStream_, &ss);
        if (hr < 0 || !ss) return hr < 0 ? hr : E_NOINTERFACE;
        if (!tt_probe_com_iface(ss, 5, true)) { tt::com_release_safe(ss); return E_INVALIDARG; }
        tt::UnwindUndo ss_undo(static_cast<void *>(ss), [](void *p) { tt::com_release_safe(static_cast<ISequentialStream_ *>(p)); });
        tt::Box<std::u16string> nm;
        if (!nm) {
            hr = E_OUTOFMEMORY;
        } else {
            bool ok_copy = true;
            {
                tt::SysvScopedLock lk(mu_);
                if (!name_.empty()) {
                    ok_copy = tt::try_str_reset_resize(*nm, name_.size());
                    if (ok_copy) memcpy(nm->data(), name_.data(), name_.size() * sizeof(char16_t));
                }
            }
            if (!ok_copy || nm->size() > 0x3FFFFFF0u) {
                hr = E_OUTOFMEMORY;
            } else {
                uint32_t cb_ansi = (uint32_t)nm->size() + 1u;
                uint8_t hdr6[6] = {};
                memcpy(hdr6 + 2, &cb_ansi, 4);
                uint8_t tail28[28] = {};
                uint16_t end_srv = 0xFFFFu, ver = 0xDEADu;
                uint32_t cb_uni = (uint32_t)(nm->size() * 2u);
                uint32_t ext = cb_uni ? (cb_uni + 6u) : 0u;
                memcpy(tail28 + 0, &end_srv, 2);
                memcpy(tail28 + 2, &ver, 2);
                memcpy(tail28 + 24, &ext, 4);
                hr = p123_stream_write_all(ss, hdr6, sizeof(hdr6));
                size_t aoff = 0;
                while (hr >= 0 && aoff < nm->size()) {
                    char abuf[4096];
                    size_t chunk = std::min(sizeof(abuf), nm->size() - aoff);
                    for (size_t i = 0; i < chunk; i++) {
                        char16_t c = (*nm)[aoff + i];
                        abuf[i] = (c < 0x80) ? (char)c : '?';
                    }
                    hr = p123_stream_write_all(ss, abuf, chunk);
                    aoff += chunk;
                }
                if (hr >= 0) {
                    char nul = '\0';
                    hr = p123_stream_write_all(ss, &nul, 1);
                }
                if (hr >= 0) hr = p123_stream_write_all(ss, tail28, sizeof(tail28));
                if (hr >= 0 && cb_uni > 0) {
                    uint8_t ehdr[6] = {};
                    uint16_t key = 3u;
                    memcpy(ehdr + 0, &cb_uni, 4);
                    memcpy(ehdr + 4, &key, 2);
                    hr = p123_stream_write_all(ss, ehdr, sizeof(ehdr));
                    if (hr >= 0) hr = p123_stream_write_all(ss, nm->data(), cb_uni);
                }
                if (hr >= 0 && fClearDirty) {
                    tt::SysvScopedLock lk(mu_);
                    dirty_ = false;
                }
            }
        }
        ss_undo.end();
        tt::com_release_safe(ss);
        return hr;
    }
    HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) override
    {
        if (!pcbSize || !tt_mem_writable(pcbSize, sizeof(uint64_t))) return E_POINTER;
        uint64_t sz = 0;
        /* Win11 26100 (S150-RP-27): PackagerMoniker base GetSizeMax is 57 bytes,
         * plus 1B ANSI + 2B UTF-16 per WCHAR (Save writes 41 + 3*L <= 57 + 3*L). */
        { tt::ScopedLock lk(mu_); sz = 57ull + (uint64_t)name_.size() * 3ull; }
        *pcbSize = sz;
        return S_OK;
    }
    HRESULT WINAPI BindToObject(IUnknown *, IMoniker_ *, const GUID &riidResult, void **ppvResult) override
    {
        if (!ppvResult || !tt_mem_writable(ppvResult, sizeof(void *))) return E_POINTER;
        *ppvResult = nullptr;
        if (!tt_mem_readable(&riidResult, sizeof(GUID))) return E_INVALIDARG;
        return tt_com_create(CLSID_Package_, riidResult, ppvResult);
    }
    HRESULT WINAPI BindToStorage(IUnknown *, IMoniker_ *, const GUID &, void **ppvObj) override
    {
        if (!ppvObj || !tt_mem_writable(ppvObj, sizeof(void *))) return E_POINTER;
        *ppvObj = nullptr;
        return MK_E_NOSTORAGE_;
    }
    HRESULT WINAPI Reduce(IUnknown *, DWORD, IMoniker_ **, IMoniker_ **ppmkReduced) override
    {
        if (!ppmkReduced || !tt_mem_writable(ppmkReduced, sizeof(void *))) return E_POINTER;
        AddRef();
        *ppmkReduced = this;
        return MK_S_REDUCED_TO_SELF_;
    }
    HRESULT WINAPI ComposeWith(IMoniker_ *pmkRight, BOOL fOnlyIfNotGeneric, IMoniker_ **ppmkComposite) override
    {
        if (!ppmkComposite || !tt_mem_writable(ppmkComposite, sizeof(void *))) return E_POINTER;
        *ppmkComposite = nullptr;
        if (!pmkRight || !tt_probe_com_iface(pmkRight, 4, true)) return E_INVALIDARG;
        if (fOnlyIfNotGeneric) return MK_E_NEEDGENERIC_;
        auto cgc = reinterpret_cast<HRESULT (WINAPI *)(IMoniker_ *, IMoniker_ *, IMoniker_ **)>(P123_API("ole32", "CreateGenericComposite"));
        return cgc ? cgc(this, pmkRight, ppmkComposite) : E_UNEXPECTED_;
    }
    HRESULT WINAPI Enum(BOOL, void **ppenumMoniker) override
    {
        return enum_atomic_moniker_p123(ppenumMoniker);
    }
    HRESULT WINAPI IsEqual(IMoniker_ *pmkOther) override
    {
        if (!tt_probe_com_iface(pmkOther, 4, true)) return E_INVALIDARG;
        GUID g = {};
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = pmkOther->GetClassID(&g); }
        if (hr < 0) return S_FALSE;
        return (g == CLSID_PackagerMoniker_) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Hash(DWORD *pdwHash) override
    {
        if (!pdwHash || !tt_mem_writable(pdwHash, sizeof(DWORD))) return E_POINTER;
        *pdwHash = 0x00000308u;
        return S_OK;
    }
    HRESULT WINAPI IsRunning(IUnknown *, IMoniker_ *, IMoniker_ *) override { return S_FALSE; }
    HRESULT WINAPI GetTimeOfLastChange(IUnknown *, IMoniker_ *, void *) override { return MK_E_UNAVAILABLE_; }
    HRESULT WINAPI Inverse(IMoniker_ **ppmk) override
    {
        if (!ppmk || !tt_mem_writable(ppmk, sizeof(void *))) return E_POINTER;
        *ppmk = nullptr;
        return MK_E_NOINVERSE_;
    }
    HRESULT WINAPI CommonPrefixWith(IMoniker_ *, IMoniker_ **ppmkPrefix) override
    {
        if (!ppmkPrefix || !tt_mem_writable(ppmkPrefix, sizeof(void *))) return E_POINTER;
        *ppmkPrefix = nullptr;
        return MK_E_NOPREFIX_;
    }
    HRESULT WINAPI RelativePathTo(IMoniker_ *pmkOther, IMoniker_ **ppmkRelPath) override
    {
        if (!ppmkRelPath || !tt_mem_writable(ppmkRelPath, sizeof(void *))) return E_POINTER;
        *ppmkRelPath = nullptr;
        if (!pmkOther || !tt_probe_com_iface(pmkOther, 4, true)) return E_INVALIDARG;
        { tt::AppCall app; pmkOther->AddRef(); }
        if (!p123_poke(ppmkRelPath, pmkOther)) { tt::com_release_safe(pmkOther); return E_POINTER; }
        return MK_S_HIM_;
    }
    HRESULT WINAPI GetDisplayName(IUnknown *, IMoniker_ *, WCHAR **ppszDisplayName) override
    {
        if (!ppszDisplayName || !tt_mem_writable(ppszDisplayName, sizeof(WCHAR *))) return E_POINTER;
        std::u16string nm;
        { tt::SysvScopedLock lk(mu_); nm = name_; }
        return p123_poke_comem(ppszDisplayName, alloc_co_wstr(nm.empty() ? u"Package" : nm));
    }
    HRESULT WINAPI ParseDisplayName(IUnknown *, IMoniker_ *, WCHAR *, ULONG *pchEaten, IMoniker_ **ppmkOut) override
    {
        if (pchEaten && tt_mem_writable(pchEaten, sizeof(ULONG))) *pchEaten = 0;
        if (!ppmkOut || !tt_mem_writable(ppmkOut, sizeof(void *))) return E_POINTER;
        *ppmkOut = nullptr;
        return MK_E_SYNTAX_;
    }
    HRESULT WINAPI IsSystemMoniker(DWORD *pdwMksys) override
    {
        if (!pdwMksys || !tt_mem_writable(pdwMksys, sizeof(DWORD))) return E_POINTER;
        *pdwMksys = 0; /* MKSYS_NONE */
        return S_FALSE;
    }
};

/* 8.3 & 8.4 Picture_Dib & Picture_Metafile: OLE static picture handlers (OleCreateDefaultHandler qi=0x0c9;
 * falls back to OleCreatePictureIndirect when IPicture is requested directly) */
template <const GUID *Clsid>
static HRESULT create_static_picture(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    const GUID *riid = tt_refiid_ptr(iid);
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    static const GUID kIID_IPicture = { 0x7BF80980, 0xBF32, 0x101A, { 0x8B, 0xBB, 0x00, 0xAA, 0x00, 0x30, 0x0C, 0xAB } };
    if (*riid == kIID_IPicture) {
        auto fn = reinterpret_cast<HRESULT (WINAPI *)(void *, const GUID *, BOOL, void **)>(P123_API("oleaut32", "OleCreatePictureIndirect"));
        return fn ? fn(nullptr, riid, FALSE, out) : E_UNEXPECTED_;
    }
    auto odh = reinterpret_cast<HRESULT (WINAPI *)(const GUID *, IUnknown *, const GUID *, void **)>(P123_API("ole32", "OleCreateDefaultHandler"));
    return odh ? odh(Clsid, nullptr, riid, out) : E_UNEXPECTED_;
}

/* 8.5 StdOleLink */
class StdOleLinkObj final : public IOleObject_ {
    struct OleLinkTearOff final : IOleLink_ {
        StdOleLinkObj *owner_;
        explicit OleLinkTearOff(StdOleLinkObj *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI SetUpdateOptions(DWORD dwUpdateOpt) override
        {
            if (dwUpdateOpt != 1 && dwUpdateOpt != 3) return E_INVALIDARG;
            tt::ScopedLock lk(owner_->mu_);
            owner_->update_opt_ = dwUpdateOpt;
            owner_->dirty_ = true;
            return S_OK;
        }
        HRESULT WINAPI GetUpdateOptions(DWORD *pdwUpdateOpt) override
        {
            if (!pdwUpdateOpt || !tt_mem_writable(pdwUpdateOpt, sizeof(DWORD))) return E_POINTER;
            DWORD opt = 0;
            { tt::ScopedLock lk(owner_->mu_); opt = owner_->update_opt_; }
            *pdwUpdateOpt = opt;
            return S_OK;
        }
        HRESULT WINAPI SetSourceMoniker(IUnknown *pmk, const GUID &rclsid) override
        {
            if (pmk && !tt_probe_com_iface(pmk, 3, true)) return E_INVALIDARG;
            const GUID *pclsid = tt_refiid_ptr(rclsid);
            if (!pclsid || !tt_mem_readable(pclsid, sizeof(GUID))) return E_INVALIDARG;
            tt::SelfPin pin(owner_);
            GUID clsid = {};
            memcpy(&clsid, pclsid, sizeof(GUID));
            GuestRef<IUnknown> *nb = nullptr;
            if (pmk) {
                { tt::AppCall app; pmk->AddRef(); }
                nb = new (std::nothrow) GuestRef<IUnknown>(pmk);
                if (!nb) { tt::com_release_safe(pmk); return E_OUTOFMEMORY; }
            }
            GuestRef<IUnknown> *old = nullptr;
            GuestRef<IUnknown> *old_bound = nullptr;
            {
                tt::SysvScopedLock lk(owner_->mu_);
                old = owner_->src_moniker_;
                owner_->src_moniker_ = nb;
                old_bound = owner_->bound_src_;
                owner_->bound_src_ = nullptr;
                owner_->src_clsid_ = clsid;
                owner_->dirty_ = true;
            }
            if (old_bound) old_bound->drop();
            if (old) old->drop();
            /* Win11 26100 (CDefLink::SetSourceMoniker): bind immediately if the new source moniker is running. */
            if (pmk) BindIfRunning();
            return S_OK;
        }
        HRESULT WINAPI GetSourceMoniker(IUnknown **ppmk) override
        {
            if (!ppmk || !tt_mem_writable(ppmk, sizeof(void *))) return E_POINTER;
            *ppmk = nullptr;
            GuestRef<IUnknown> *b = nullptr;
            {
                tt::SysvScopedLock lk(owner_->mu_);
                b = owner_->src_moniker_;
                if (b) b->grab();
            }
            if (!b) return MK_E_UNAVAILABLE_;
            GuestRefPin b_pin(b);
            { tt::AppCall app; b->ptr_->AddRef(); }
            if (!p123_poke(ppmk, b->ptr_)) { tt::com_release_safe(b->ptr_); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI SetSourceDisplayName(const WCHAR *pszStatusText) override
        {
            std::u16string s;
            if (!safe_read_wstr(pszStatusText, &s)) return E_INVALIDARG;
            tt::SysvScopedLock lk(owner_->mu_);
            owner_->src_display_ = std::move(s);
            owner_->dirty_ = true;
            return S_OK;
        }
        HRESULT WINAPI GetSourceDisplayName(WCHAR **ppszDisplayName) override
        {
            if (!ppszDisplayName || !tt_mem_writable(ppszDisplayName, sizeof(WCHAR *))) return E_POINTER;
            *ppszDisplayName = nullptr;
            tt::SelfPin pin(owner_);
            GuestRef<IUnknown> *mk_ref = nullptr;
            std::u16string s;
            {
                tt::SysvScopedLock lk(owner_->mu_);
                mk_ref = owner_->src_moniker_;
                if (mk_ref) mk_ref->grab();
                else s = owner_->src_display_;
            }
            /* Win11 26100 (S150-RP-26): derive display name from the source moniker when present. */
            if (mk_ref) {
                GuestRefPin mk_pin(mk_ref);
                IMoniker_ *mk = nullptr;
                HRESULT hr = p123_qi_guest(mk_ref->ptr_, IID_IMoniker_, &mk);
                if (hr < 0 || !mk) return E_FAIL;
                if (!tt_probe_com_slots(mk, {20}, true)) { tt::com_release_safe(mk); return E_FAIL; }
                tt::UnwindUndo mk_undo(mk, [](void *p) { tt::com_release_safe(static_cast<IMoniker_ *>(p)); });
                IUnknown *bc = nullptr;
                auto cbc = reinterpret_cast<HRESULT (WINAPI *)(DWORD, IUnknown **)>(P123_API("ole32", "CreateBindCtx"));
                if (cbc && cbc(0, &bc) < 0) bc = nullptr;
                tt::UnwindUndo bc_undo(bc, [](void *p) { if (p) tt::com_release_safe(static_cast<IUnknown *>(p)); });
                auto *out_slot = (WCHAR **)tt_heap_alloc(sizeof(WCHAR *), true);
                if (!out_slot) {
                    bc_undo.end(); if (bc) tt::com_release_safe(bc);
                    mk_undo.end(); tt::com_release_safe(mk);
                    return E_OUTOFMEMORY;
                }
                tt::UnwindUndo slot_undo(out_slot, tt_heap_free);
                { tt::AppCall app; hr = mk->GetDisplayName(bc, nullptr, out_slot); }
                WCHAR *dn = *out_slot;
                slot_undo.end();
                tt_heap_free(out_slot);
                bc_undo.end();
                if (bc) tt::com_release_safe(bc);
                mk_undo.end();
                tt::com_release_safe(mk);
                if (hr < 0) return hr;
                if (!p123_poke(ppszDisplayName, dn)) {
                    if (dn) tt_CoTaskMemFree(dn);
                    return E_POINTER;
                }
                return S_OK;
            }
            if (s.empty()) return E_FAIL;
            return p123_poke_comem(ppszDisplayName, alloc_co_wstr(s));
        }
        HRESULT WINAPI BindToSource(DWORD bindflags, IUnknown *pbc) override
        {
            (void)bindflags;
            if (pbc && !tt_probe_com_iface(pbc, 3, true)) return E_INVALIDARG;
            tt::SelfPin pin(owner_);
            GuestRef<IUnknown> *mk_ref = nullptr;
            {
                tt::SysvScopedLock lk(owner_->mu_);
                if (owner_->bound_src_) return S_OK;
                mk_ref = owner_->src_moniker_;
                if (mk_ref) mk_ref->grab();
            }
            /* Win11 26100 (S150-RP-26): BindToSource without a source moniker returns E_FAIL. */
            if (!mk_ref) return E_FAIL;
            GuestRefPin mk_pin(mk_ref);

            IMonikerBind_p123_ *mk = nullptr;
            HRESULT hr = p123_qi_guest(mk_ref->ptr_, IID_IMoniker_, &mk);
            if (hr < 0 || !mk) return OLE_E_CANT_BINDTOSOURCE_;
            if (!tt_probe_com_slots(mk, {8}, true)) {
                tt::com_release_safe(mk);
                return OLE_E_CANT_BINDTOSOURCE_;
            }
            tt::UnwindUndo mk_undo(mk, [](void *p) { tt::com_release_safe(static_cast<IMonikerBind_p123_ *>(p)); });

            IUnknown *own_bc = nullptr;
            IUnknown *use_bc = pbc;
            if (!use_bc) {
                auto cbc = reinterpret_cast<HRESULT (WINAPI *)(DWORD, IUnknown **)>(P123_API("ole32", "CreateBindCtx"));
                if (cbc && cbc(0, &own_bc) >= 0 && own_bc) use_bc = own_bc;
            }
            tt::UnwindUndo bc_undo(own_bc, [](void *p) { if (p) tt::com_release_safe(static_cast<IUnknown *>(p)); });

            struct BindStage { GUID iid; void *out; };
            auto *bs = (BindStage *)tt_heap_alloc(sizeof(BindStage), true);
            if (!bs) {
                bc_undo.end(); if (own_bc) tt::com_release_safe(own_bc);
                mk_undo.end(); tt::com_release_safe(mk);
                return E_OUTOFMEMORY;
            }
            tt::UnwindUndo bs_undo(bs, tt_heap_free);
            bs->iid = IID_IUnknown;
            { tt::AppCall app; hr = mk->BindToObject(use_bc, nullptr, bs->iid, &bs->out); }
            IUnknown *bound = static_cast<IUnknown *>(bs->out);
            bool bound_valid = (hr >= 0 && bound && tt_probe_com_iface(bound, 3, true));
            tt::UnwindUndo bound_undo(bound_valid ? bound : nullptr, [](void *p) {
                if (p) tt::com_release_safe(static_cast<IUnknown *>(p));
            });
            bs_undo.end();
            tt_heap_free(bs);
            bc_undo.end();
            if (own_bc) tt::com_release_safe(own_bc);
            mk_undo.end();
            tt::com_release_safe(mk);

            if (!bound_valid) {
                bound_undo.end();
                return hr < 0 ? hr : OLE_E_CANT_BINDTOSOURCE_;
            }
            auto *nb = new (std::nothrow) GuestRef<IUnknown>(bound);
            bound_undo.end();
            if (!nb) { tt::com_release_safe(bound); return E_OUTOFMEMORY; }
            bool stale = false;
            GuestRef<IUnknown> *old_bound = nullptr;
            {
                tt::SysvScopedLock lk(owner_->mu_);
                if (owner_->src_moniker_ != mk_ref) {
                    stale = true;
                } else {
                    old_bound = owner_->bound_src_;
                    owner_->bound_src_ = nb;
                }
            }
            if (stale) {
                nb->drop();
                return OLE_E_CANT_BINDTOSOURCE_;
            }
            if (old_bound) old_bound->drop();
            return S_OK;
        }
        HRESULT WINAPI BindIfRunning() override
        {
            tt::SelfPin pin(owner_);
            GuestRef<IUnknown> *mk_ref = nullptr;
            {
                tt::SysvScopedLock lk(owner_->mu_);
                if (owner_->bound_src_) return S_OK;
                mk_ref = owner_->src_moniker_;
                if (mk_ref) mk_ref->grab();
            }
            if (!mk_ref) return S_OK;
            GuestRefPin mk_pin(mk_ref);
            IMoniker_ *mk = nullptr;
            HRESULT hr = p123_qi_guest(mk_ref->ptr_, IID_IMoniker_, &mk);
            if (hr < 0 || !mk) return S_OK;
            if (!tt_probe_com_slots(mk, {15}, true)) { tt::com_release_safe(mk); return S_OK; }
            tt::UnwindUndo mk_undo(mk, [](void *p) { tt::com_release_safe(static_cast<IMoniker_ *>(p)); });
            IUnknown *bc = nullptr;
            auto cbc = reinterpret_cast<HRESULT (WINAPI *)(DWORD, IUnknown **)>(P123_API("ole32", "CreateBindCtx"));
            if (cbc) cbc(0, &bc);
            tt::UnwindUndo bc_undo(bc, [](void *p) { if (p) tt::com_release_safe(static_cast<IUnknown *>(p)); });
            HRESULT running = S_FALSE;
            { tt::AppCall app; running = mk->IsRunning(bc, nullptr, nullptr); }
            mk_undo.end();
            tt::com_release_safe(mk);
            if (running == S_OK) BindToSource(0, bc);
            bc_undo.end();
            if (bc) tt::com_release_safe(bc);
            return S_OK;
        }
        HRESULT WINAPI GetBoundSource(IUnknown **ppunk) override
        {
            if (!ppunk || !tt_mem_writable(ppunk, sizeof(void *))) return E_POINTER;
            *ppunk = nullptr;
            GuestRef<IUnknown> *b = nullptr;
            {
                tt::SysvScopedLock lk(owner_->mu_);
                b = owner_->bound_src_;
                if (b) b->grab();
            }
            if (!b) return E_FAIL;
            GuestRefPin b_pin(b);
            if (!tt::com_addref_safe(b->ptr_)) return E_FAIL;
            if (!p123_poke(ppunk, b->ptr_)) { tt::com_release_safe(b->ptr_); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI UnbindSource() override
        {
            tt::SelfPin pin(owner_);
            GuestRef<IUnknown> *old = nullptr;
            {
                tt::SysvScopedLock lk(owner_->mu_);
                old = owner_->bound_src_;
                owner_->bound_src_ = nullptr;
            }
            if (old) old->drop();
            return S_OK;
        }
        HRESULT WINAPI Update(IUnknown *pbc) override
        {
            if (pbc && !tt_probe_com_iface(pbc, 3, true)) return E_INVALIDARG;
            tt::SelfPin pin(owner_);
            bool has_mk = false, has_bound = false;
            {
                tt::SysvScopedLock lk(owner_->mu_);
                has_mk = owner_->src_moniker_ != nullptr;
                has_bound = owner_->bound_src_ != nullptr;
            }
            if (!has_bound && has_mk) {
                HRESULT bhr = BindToSource(0, pbc);
                if (bhr < 0) return bhr;
            }
            GuestRef<IUnknown> *bound = nullptr;
            {
                tt::SysvScopedLock lk(owner_->mu_);
                bound = owner_->bound_src_;
                if (bound) bound->grab();
            }
            /* Win11 26100 (S150-RP-26): Update on unbound or non-IOleObject target returns OLE_E_NOTRUNNING. */
            if (!bound) return OLE_E_NOTRUNNING_;
            GuestRefPin b_pin(bound);
            IOleObject_ *ole = nullptr;
            HRESULT qhr = p123_qi_guest(bound->ptr_, IID_IOleObject_, &ole);
            if (qhr < 0 || !ole) return OLE_E_NOTRUNNING_;
            if (!tt_probe_com_slots(ole, {13}, true)) {
                tt::com_release_safe(ole);
                return OLE_E_NOTRUNNING_;
            }
            tt::UnwindUndo ole_u(ole, [](void *p) { tt::com_release_safe(static_cast<IOleObject_ *>(p)); });
            HRESULT uhr;
            { tt::AppCall app; uhr = ole->Update(); }
            ole_u.end();
            tt::com_release_safe(ole);
            return uhr;
        }
    };

    struct PersistStgTearOff final : IPersistStorage_ {
        StdOleLinkObj *owner_;
        explicit PersistStgTearOff(StdOleLinkObj *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetClassID(GUID *pClassID) override
        {
            if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_POINTER;
            *pClassID = CLSID_StdOleLink_;
            return S_OK;
        }
        HRESULT WINAPI IsDirty() override
        {
            tt::ScopedLock lk(owner_->mu_);
            return owner_->dirty_ ? S_OK : S_FALSE;
        }
        HRESULT WINAPI InitNew(IUnknown *pStg) override
        {
            if (pStg && !tt_probe_com_iface(pStg, 3, true)) return E_INVALIDARG;
            tt::SelfPin pin(owner_);
            GuestRef<IUnknown> *old_mk = nullptr, *old_bound = nullptr;
            {
                tt::SysvScopedLock lk(owner_->mu_);
                /* Win11 26100 (S150-RP-26): InitNew after Load/InitNew returns CO_E_ALREADYINITIALIZED without clearing state. */
                if (owner_->initialized_) return (HRESULT)0x800401F1u /* CO_E_ALREADYINITIALIZED */;
                owner_->initialized_ = true;
                old_mk = owner_->src_moniker_; owner_->src_moniker_ = nullptr;
                old_bound = owner_->bound_src_; owner_->bound_src_ = nullptr;
                owner_->src_clsid_ = CLSID_NULL_;
                owner_->src_display_.clear();
                owner_->update_opt_ = 1;
                owner_->dirty_ = true;
            }
            if (old_bound) old_bound->drop();
            if (old_mk) old_mk->drop();
            return S_OK;
        }
        HRESULT WINAPI Load(IUnknown *pStg) override
        {
            if (!pStg || !tt_probe_com_iface(pStg, 3, true)) return E_INVALIDARG;
            tt::SelfPin pin(owner_);
            IStorage_Pkg_ *stg = nullptr;
            HRESULT hr = p123_qi_guest(pStg, IID_IStorage_, &stg);
            if (hr < 0 || !stg) return hr < 0 ? hr : E_NOINTERFACE;
            if (!tt_probe_com_iface(stg, 5, true)) { tt::com_release_safe(stg); return E_INVALIDARG; }
            tt::UnwindUndo stm_undo(nullptr, [](void *p) {
                if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<ISequentialStream_ *>(p));
            });
            tt::UnwindUndo stg_undo(stg, [](void *p) {
                if (!tt_unwind_ending) tt::com_release_safe(static_cast<IStorage_Pkg_ *>(p));
            });

            static const WCHAR kOleStream[] = { 1, 'O', 'l', 'e', 0 };
            struct OpenStage { WCHAR name[8]; void *stm_raw; };
            auto *os = (OpenStage *)tt_heap_alloc(sizeof(OpenStage), true);
            if (!os) { stg_undo.end(); tt::com_release_safe(stg); return E_OUTOFMEMORY; }
            memcpy(os->name, kOleStream, sizeof(kOleStream));
            {
                tt::UnwindUndo os_undo(os, tt_heap_free);
                tt::AppCall app;
                hr = stg->OpenStream(os->name, nullptr, 0x10u /* STGM_READ | STGM_SHARE_EXCLUSIVE */, 0, &os->stm_raw);
                os_undo.end();
            }
            void *stm_raw = os->stm_raw;
            if (hr >= 0 && stm_raw) stm_undo.held(stm_raw);
            tt_heap_free(os);
            stg_undo.end();
            tt::com_release_safe(stg);
            if (hr < 0 || !stm_raw) {
                stm_undo.end();
                tt::SysvScopedLock lk(owner_->mu_);
                owner_->initialized_ = true;
                return S_OK; /* empty storage without \1Ole */
            }
            if (!tt_probe_com_iface(stm_raw, 5, true)) {
                stm_undo.end();
                tt::com_release_safe(reinterpret_cast<IUnknown *>(stm_raw));
                return E_INVALIDARG;
            }
            auto *stm = reinterpret_cast<ISequentialStream_ *>(stm_raw);

            struct OleLinkHdr {
                uint32_t ver, flags, upd, res0, res1;
                GUID     clsid;
                uint32_t disp_chars;
            };
            OleLinkHdr hdr{};
            size_t got = 0;
            hr = p123_stream_read_exact(stm, &hdr, sizeof(hdr), &got);
            if (hr < 0 || got < sizeof(hdr) || hdr.ver != 0x02000001u) {
                stm_undo.end();
                tt::com_release_safe(stm);
                if (hr >= 0) { tt::SysvScopedLock lk(owner_->mu_); owner_->initialized_ = true; }
                return hr < 0 ? hr : S_OK;
            }
            std::u16string disp;
            hr = p123_stream_read_u16_exact(stm, hdr.disp_chars, &disp);
            if (hr < 0) {
                stm_undo.end();
                tt::com_release_safe(stm);
                return hr;
            }
            uint32_t has_mk = 0;
            size_t got_m = 0;
            hr = p123_stream_read_exact(stm, &has_mk, sizeof(has_mk), &got_m);
            IUnknown *loaded_mk = nullptr;
            if (hr >= 0 && got_m == sizeof(has_mk) && has_mk == 1u) {
                auto olfs = reinterpret_cast<HRESULT (WINAPI *)(IUnknown *, const GUID *, void **)>(P123_API("ole32", "OleLoadFromStream"));
                if (olfs) {
                    void *mk_out = nullptr;
                    HRESULT lhr = olfs(stm, &IID_IMoniker_, &mk_out);
                    if (lhr >= 0 && mk_out && tt_probe_com_iface(mk_out, 3, true))
                        loaded_mk = static_cast<IUnknown *>(mk_out);
                }
            }
            tt::UnwindUndo lmk_undo(loaded_mk, [](void *p) {
                if (p) tt::com_release_safe(static_cast<IUnknown *>(p));
            });
            stm_undo.end();
            tt::com_release_safe(stm);

            GuestRef<IUnknown> *nb = nullptr;
            if (loaded_mk) {
                nb = new (std::nothrow) GuestRef<IUnknown>(loaded_mk);
                lmk_undo.end();
                if (!nb) { tt::com_release_safe(loaded_mk); return E_OUTOFMEMORY; }
            } else {
                lmk_undo.end();
            }
            GuestRef<IUnknown> *old_mk = nullptr, *old_bound = nullptr;
            {
                tt::SysvScopedLock lk(owner_->mu_);
                if (hdr.upd == 1 || hdr.upd == 3) owner_->update_opt_ = hdr.upd;
                owner_->src_clsid_ = hdr.clsid;
                owner_->src_display_ = std::move(disp);
                old_mk = owner_->src_moniker_; owner_->src_moniker_ = nb;
                old_bound = owner_->bound_src_; owner_->bound_src_ = nullptr;
                owner_->dirty_ = false;
                owner_->initialized_ = true;
            }
            if (old_bound) old_bound->drop();
            if (old_mk) old_mk->drop();
            return S_OK;
        }
        HRESULT WINAPI Save(IUnknown *pStgSave, BOOL fSameAsLoad) override
        {
            (void)fSameAsLoad;
            if (!pStgSave || !tt_probe_com_iface(pStgSave, 3, true)) return E_INVALIDARG;
            tt::SelfPin pin(owner_);
            IStorage_Pkg_ *stg = nullptr;
            HRESULT hr = p123_qi_guest(pStgSave, IID_IStorage_, &stg);
            if (hr < 0 || !stg) return hr < 0 ? hr : E_NOINTERFACE;
            if (!tt_probe_com_iface(stg, 5, true)) { tt::com_release_safe(stg); return E_INVALIDARG; }
            tt::UnwindUndo stg_undo(stg, [](void *p) { tt::com_release_safe(static_cast<IStorage_Pkg_ *>(p)); });

            DWORD upd = 1;
            GUID clsid = CLSID_NULL_;
            std::u16string disp;
            GuestRef<IUnknown> *mk_ref = nullptr;
            {
                tt::SysvScopedLock lk(owner_->mu_);
                upd = owner_->update_opt_;
                clsid = owner_->src_clsid_;
                disp = owner_->src_display_;
                mk_ref = owner_->src_moniker_;
                if (mk_ref) mk_ref->grab();
            }
            GuestRefPin mk_pin(mk_ref);

            static const WCHAR kOleStream[] = { 1, 'O', 'l', 'e', 0 };
            struct CreateStage { WCHAR name[8]; void *stm_raw; };
            auto *cs = (CreateStage *)tt_heap_alloc(sizeof(CreateStage), true);
            if (!cs) { stg_undo.end(); tt::com_release_safe(stg); return E_OUTOFMEMORY; }
            memcpy(cs->name, kOleStream, sizeof(kOleStream));
            {
                tt::UnwindUndo cs_undo(cs, tt_heap_free);
                tt::AppCall app;
                hr = stg->CreateStream(cs->name, 0x1012u /* STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_CREATE */, 0, 0, &cs->stm_raw);
                cs_undo.end();
            }
            void *stm_raw = cs->stm_raw;
            tt_heap_free(cs);
            stg_undo.end();
            tt::com_release_safe(stg);
            if (hr < 0 || !stm_raw) return hr < 0 ? hr : E_FAIL;
            if (!tt_probe_com_iface(stm_raw, 5, true)) { tt::com_release_safe(reinterpret_cast<IUnknown *>(stm_raw)); return E_INVALIDARG; }
            auto *stm = reinterpret_cast<ISequentialStream_ *>(stm_raw);
            tt::UnwindUndo stm_undo(static_cast<void *>(stm), [](void *p) { tt::com_release_safe(static_cast<ISequentialStream_ *>(p)); });

            IUnknown *mk_ps = nullptr;
            if (mk_ref && mk_ref->ptr_) {
                if (p123_qi_guest(mk_ref->ptr_, IID_IPersistStream_, &mk_ps) < 0) mk_ps = nullptr;
            }
            tt::UnwindUndo ps_undo(mk_ps, [](void *p) { if (p) tt::com_release_safe(static_cast<IUnknown *>(p)); });

            struct OleLinkHdr {
                uint32_t ver, flags, upd, res0, res1;
                GUID     clsid;
                uint32_t disp_chars;
            };
            if (disp.size() > 0xFFFFFFFFu) {
                hr = E_OUTOFMEMORY;
            } else {
                OleLinkHdr hdr = { 0x02000001u, 1u, upd, 0u, 0u, clsid, (uint32_t)disp.size() };
                hr = p123_stream_write_all(stm, &hdr, sizeof(hdr));
                if (hr >= 0 && hdr.disp_chars > 0)
                    hr = p123_stream_write_all(stm, disp.data(), (size_t)hdr.disp_chars * sizeof(char16_t));
                uint32_t has_mk = mk_ps ? 1u : 0u;
                if (hr >= 0) hr = p123_stream_write_all(stm, &has_mk, sizeof(has_mk));
                if (hr >= 0 && mk_ps) {
                    auto osts = reinterpret_cast<HRESULT (WINAPI *)(IUnknown *, IUnknown *)>(P123_API("ole32", "OleSaveToStream"));
                    if (osts) hr = osts(mk_ps, stm);
                }
            }
            ps_undo.end();
            if (mk_ps) tt::com_release_safe(mk_ps);
            stm_undo.end();
            tt::com_release_safe(stm);
            if (hr >= 0) {
                tt::SysvScopedLock lk(owner_->mu_);
                owner_->dirty_ = false;
            }
            return hr;
        }
        HRESULT WINAPI SaveCompleted(IUnknown *pStgNew) override
        {
            if (pStgNew && !tt_probe_com_iface(pStgNew, 3, true)) return E_INVALIDARG;
            return S_OK;
        }
        HRESULT WINAPI HandsOffStorage() override { return S_OK; }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    OleLinkTearOff link_;
    PersistStgTearOff persist_;
    GuestRef<IUnknown> *site_ = nullptr;
    GuestRef<IUnknown> *src_moniker_ = nullptr;
    GuestRef<IUnknown> *bound_src_ = nullptr;
    GUID src_clsid_ = CLSID_NULL_;
    std::u16string src_display_;
    DWORD update_opt_ = 1; /* OLEUPDATE_ALWAYS */
    bool dirty_ = false;
    bool initialized_ = false;
    GuestRef<IOleAdviseHolder_p123_> *adv_holder_ = nullptr;
    SIZEL_p123_ extent_ = { 0, 0 };
    bool has_extent_ = false;

    GuestRef<IOleAdviseHolder_p123_> *get_adv_holder(bool create)
    {
        GuestRef<IOleAdviseHolder_p123_> *b = nullptr;
        { tt::SysvScopedLock lk(mu_); b = adv_holder_; if (b) b->grab(); }
        if (b || !create) return b;
        IOleAdviseHolder_p123_ *raw = nullptr;
        auto fn = reinterpret_cast<HRESULT (WINAPI *)(IOleAdviseHolder_p123_ **)>(P123_API("ole32", "CreateOleAdviseHolder"));
        if (!fn || fn(&raw) < 0 || !raw) return nullptr;
        auto *nb = new (std::nothrow) GuestRef<IOleAdviseHolder_p123_>(raw);
        if (!nb) { raw->Release(); return nullptr; }
        GuestRef<IOleAdviseHolder_p123_> *discard = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            if (adv_holder_) { discard = nb; b = adv_holder_; b->grab(); }
            else { adv_holder_ = nb; b = nb; b->grab(); }
        }
        if (discard) discard->drop();
        return b;
    }
public:
    StdOleLinkObj() : link_(this), persist_(this) {}
    ~StdOleLinkObj()
    {
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<StdOleLinkObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->adv_holder_ || self->site_ || self->bound_src_ || self->src_moniker_) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *a = self->adv_holder_) { self->adv_holder_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); a->drop(); }
            if (auto *s = self->site_) { self->site_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); s->drop(); }
            if (auto *b = self->bound_src_) { self->bound_src_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); b->drop(); }
            if (auto *m = self->src_moniker_) { self->src_moniker_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); m->drop(); }
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IOleObject_) {
            AddRef(); *out = static_cast<IOleObject_ *>(this); return S_OK;
        }
        if (*piid == IID_IOleLink_) {
            AddRef(); *out = static_cast<IOleLink_ *>(&link_); return S_OK;
        }
        if (*piid == IID_IPersist_ || *piid == IID_IPersistStorage_) {
            AddRef(); *out = static_cast<IPersistStorage_ *>(&persist_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI SetClientSite(IUnknown *s) override
    {
        if (s && !tt_probe_com_iface(s, 3, true)) return E_INVALIDARG;
        tt::SelfPin pin(this);
        GuestRef<IUnknown> *nb = nullptr;
        if (s) {
            { tt::AppCall app; s->AddRef(); }
            nb = new (std::nothrow) GuestRef<IUnknown>(s);
            if (!nb) { tt::com_release_safe(s); return E_OUTOFMEMORY; }
        }
        GuestRef<IUnknown> *old = nullptr;
        { tt::SysvScopedLock lk(mu_); old = site_; site_ = nb; }
        if (old) old->drop();
        return S_OK;
    }
    HRESULT WINAPI GetClientSite(IUnknown **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        *pp = nullptr;
        GuestRef<IUnknown> *b = nullptr;
        { tt::SysvScopedLock lk(mu_); b = site_; if (b) b->grab(); }
        if (b) {
            GuestRefPin b_pin(b);
            { tt::AppCall app; b->ptr_->AddRef(); }
            if (!p123_poke(pp, b->ptr_)) { tt::com_release_safe(b->ptr_); return E_POINTER; }
        }
        return S_OK;
    }
    HRESULT WINAPI SetHostNames(const WCHAR *, const WCHAR *) override { return S_OK; }
    HRESULT WINAPI Close(DWORD) override { return SetClientSite(nullptr); }
    HRESULT WINAPI SetMoniker(DWORD, IUnknown *) override { return S_OK; }
    HRESULT WINAPI GetMoniker(DWORD dwAssign, DWORD dwWhichMoniker, IUnknown **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        *pp = nullptr;
        GuestRef<IUnknown> *b = nullptr;
        { tt::SysvScopedLock lk(mu_); b = site_; if (b) b->grab(); }
        if (!b) return OLE_E_CANT_GETMONIKER_;
        IOleClientSite_p123_ *cs = nullptr;
        HRESULT hr = E_NOINTERFACE;
        {
            GuestRefPin b_pin(b);
            hr = p123_qi_guest(b->ptr_, IID_IOleClientSite_, &cs);
        }
        if (hr < 0 || !cs) return OLE_E_CANT_GETMONIKER_;
        if (!tt_probe_com_slots(cs, {4})) {
            tt::com_release_safe(cs);
            return OLE_E_CANT_GETMONIKER_;
        }
        tt::UnwindUndo cs_undo(cs, [](void *p) { tt::com_release_safe(static_cast<IOleClientSite_p123_ *>(p)); });
        { tt::AppCall app; hr = cs->GetMoniker(dwAssign, dwWhichMoniker, pp); }
        cs_undo.end();
        tt::com_release_safe(cs);
        return hr;
    }
    HRESULT WINAPI InitFromData(IUnknown *pDataObject, BOOL, DWORD) override
    {
        if (pDataObject && !tt_probe_com_iface(pDataObject, 3, true)) return E_INVALIDARG;
        return S_FALSE;
    }
    HRESULT WINAPI GetClipboardData(DWORD, IUnknown **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        *pp = nullptr; return OLE_E_NOTRUNNING_;
    }
    HRESULT WINAPI DoVerb(LONG, void *, IUnknown *, LONG, HWND, const void *) override { return S_OK; }
    HRESULT WINAPI EnumVerbs(void **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        *pp = nullptr;
        auto fn = reinterpret_cast<HRESULT (WINAPI *)(const GUID *, void **)>(P123_API("ole32", "OleRegEnumVerbs"));
        return fn ? fn(&CLSID_StdOleLink_, pp) : E_UNEXPECTED_;
    }
    HRESULT WINAPI Update() override { return S_OK; }
    HRESULT WINAPI IsUpToDate() override { return S_OK; }
    HRESULT WINAPI GetUserClassID(GUID *pClsid) override
    {
        if (!pClsid || !tt_mem_writable(pClsid, sizeof(GUID))) return E_POINTER;
        *pClsid = CLSID_StdOleLink_;
        return S_OK;
    }
    HRESULT WINAPI GetUserType(DWORD, WCHAR **pszUserType) override
    {
        if (!pszUserType || !tt_mem_writable(pszUserType, sizeof(WCHAR *))) return E_POINTER;
        return p123_poke_comem(pszUserType, alloc_co_wstr(u"OLE Link"));
    }
    HRESULT WINAPI SetExtent(DWORD, void *psizel) override
    {
        if (!psizel || !tt_mem_readable(psizel, sizeof(SIZEL_p123_))) return E_INVALIDARG;
        SIZEL_p123_ sz{};
        memcpy(&sz, psizel, sizeof(SIZEL_p123_));
        tt::ScopedLock lk(mu_);
        extent_ = sz;
        has_extent_ = true;
        return S_OK;
    }
    HRESULT WINAPI GetExtent(DWORD, void *psizel) override
    {
        if (!psizel || !tt_mem_writable(psizel, sizeof(SIZEL_p123_))) return E_POINTER;
        SIZEL_p123_ sz = { 0, 0 };
        bool has = false;
        { tt::ScopedLock lk(mu_); has = has_extent_; sz = extent_; }
        if (!has) return OLE_E_BLANK_;
        memcpy(psizel, &sz, sizeof(SIZEL_p123_));
        return S_OK;
    }
    HRESULT WINAPI Advise(IUnknown *pAdvSink, DWORD *pdwConnection) override
    {
        if (!pdwConnection || !tt_mem_writable(pdwConnection, sizeof(DWORD))) return E_POINTER;
        *pdwConnection = 0;
        if (!pAdvSink || !tt_probe_com_iface(pAdvSink, 3, true)) return E_INVALIDARG;
        GuestRef<IOleAdviseHolder_p123_> *h = get_adv_holder(true);
        if (!h) return E_OUTOFMEMORY;
        GuestRefPin h_pin(h);
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = h->ptr_->Advise(pAdvSink, pdwConnection); }
        return hr;
    }
    HRESULT WINAPI Unadvise(DWORD dwConnection) override
    {
        GuestRef<IOleAdviseHolder_p123_> *h = get_adv_holder(false);
        if (!h) return (HRESULT)0x80040004 /* OLE_E_NOCONNECTION */;
        GuestRefPin h_pin(h);
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = h->ptr_->Unadvise(dwConnection); }
        return hr;
    }
    HRESULT WINAPI EnumAdvise(void **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        *pp = nullptr;
        GuestRef<IOleAdviseHolder_p123_> *h = get_adv_holder(true);
        if (!h) return E_OUTOFMEMORY;
        GuestRefPin h_pin(h);
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = h->ptr_->EnumAdvise(pp); }
        return hr;
    }
    HRESULT WINAPI GetMiscStatus(DWORD, DWORD *pdwStatus) override
    {
        if (!pdwStatus || !tt_mem_writable(pdwStatus, sizeof(DWORD))) return E_POINTER;
        *pdwStatus = 0x40 /* OLEMISC_ISLINKOBJECT */;
        return S_OK;
    }
    HRESULT WINAPI SetColorScheme(void *pLogpal) override
    {
        if (!pLogpal || !tt_mem_readable(pLogpal, 4)) return E_INVALIDARG;
        return S_OK;
    }
};

/* ==================================================================
 * GROUP 9: oleaut32 — CLSID_RecordInfo, OldFont, PSEnumVariant, PSTypeComp, PSTypeInfo, PSTypeLib (6 classes)
 * ================================================================== */

struct IPSFactoryBuffer_ : IUnknown {
    virtual HRESULT WINAPI CreateProxy(IUnknown *pUnkOuter, const GUID &riid, void **ppProxy, void **ppv) = 0;
    virtual HRESULT WINAPI CreateStub(const GUID &riid, IUnknown *pUnkServer, void **ppStub) = 0;
};

class OleAutPSFactoryObj final : public IPSFactoryBuffer_ {
    LONG refs_ = 1;
    bool ftm_ = false;
public:
    explicit OleAutPSFactoryObj(bool ftm = false) : ftm_(ftm) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IPSFactoryBuffer_ });
        return (hr == E_NOINTERFACE && ftm_) ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) tt_com_delete_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI CreateProxy(IUnknown *pUnkOuter, const GUID &riid, void **ppProxy, void **ppv) override
    {
        if (!ppProxy || !tt_mem_writable(ppProxy, sizeof(void *))) return E_POINTER;
        if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
        *ppProxy = nullptr;
        *ppv = nullptr;
        const GUID *piid = tt_refiid_ptr(riid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        IPSFactoryBuffer_ *fb = nullptr;
        HRESULT hr = tt_com_create(CLSID_PSOAInterface_Ref_, IID_IPSFactoryBuffer_, reinterpret_cast<void **>(&fb));
        if (hr < 0 || !fb) return hr < 0 ? hr : E_NOINTERFACE;
        hr = fb->CreateProxy(pUnkOuter, *piid, ppProxy, ppv);
        fb->Release();
        return hr;
    }
    HRESULT WINAPI CreateStub(const GUID &riid, IUnknown *pUnkServer, void **ppStub) override
    {
        if (!ppStub || !tt_mem_writable(ppStub, sizeof(void *))) return E_POINTER;
        *ppStub = nullptr;
        const GUID *piid = tt_refiid_ptr(riid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        IPSFactoryBuffer_ *fb = nullptr;
        HRESULT hr = tt_com_create(CLSID_PSOAInterface_Ref_, IID_IPSFactoryBuffer_, reinterpret_cast<void **>(&fb));
        if (hr < 0 || !fb) return hr < 0 ? hr : E_NOINTERFACE;
        hr = fb->CreateStub(*piid, pUnkServer, ppStub);
        fb->Release();
        return hr;
    }
};

/* OldFont delegates directly to OleCreateFontIndirect */
static HRESULT create_old_font(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    auto fn = reinterpret_cast<HRESULT (WINAPI *)(void *, const GUID *, void **)>(P123_API("oleaut32", "OleCreateFontIndirect"));
    if (!fn) return E_UNEXPECTED_;
    return fn(nullptr, &iid, out);
}

/* ==================================================================
 * GROUP 10: comsvcs — DispenserManager, NewMoniker, SharedPropertyGroupManager (3 classes)
 * ================================================================== */

/* Exact interfaces from Wine include/comsvcs.idl */
struct IHolder_ : IUnknown {
    virtual HRESULT WINAPI AllocResource(DWORD_PTR typeid_, DWORD_PTR *resid) = 0;
    virtual HRESULT WINAPI FreeResource(DWORD_PTR resid) = 0;
    virtual HRESULT WINAPI TrackResource(DWORD_PTR resid) = 0;
    virtual HRESULT WINAPI TrackResourceS(WCHAR *resid) = 0;
    virtual HRESULT WINAPI UntrackResource(DWORD_PTR resid, BOOL value) = 0;
    virtual HRESULT WINAPI UntrackResourceS(WCHAR *resid, BOOL value) = 0;
    virtual HRESULT WINAPI Close() = 0;
    virtual HRESULT WINAPI RequestDestroyResource(DWORD_PTR resid) = 0;
};

struct IDispenserDriver_ : IUnknown {
    virtual HRESULT WINAPI CreateResource(DWORD_PTR restypid, DWORD_PTR *resid, LONG *destroy) = 0;
    virtual HRESULT WINAPI RateResource(DWORD_PTR restypid, DWORD_PTR resid, BOOL requires_enlist, DWORD *rating) = 0;
    virtual HRESULT WINAPI EnlistResource(DWORD_PTR resid, DWORD_PTR transid) = 0;
    virtual HRESULT WINAPI ResetResource(DWORD_PTR resid) = 0;
    virtual HRESULT WINAPI DestroyResource(DWORD_PTR resid) = 0;
    virtual HRESULT WINAPI DestroyResourceS(WCHAR *resid) = 0;
};

struct IDispenserManager_ : IUnknown {
    virtual HRESULT WINAPI RegisterDispenser(IDispenserDriver_ *driver, const WCHAR *name, IHolder_ **dispenser) = 0;
    virtual HRESULT WINAPI GetContext(DWORD_PTR *id, DWORD_PTR *transid) = 0;
};

class HolderObj final : public IHolder_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    GuestRef<IDispenserDriver_> *driver_ = nullptr;
    bool closed_ = false;
    std::vector<DWORD_PTR> active_;
    std::vector<DWORD_PTR> res_pool_;
    std::vector<DWORD_PTR> tracked_;
    std::vector<std::u16string> tracked_s_;
public:
    explicit HolderObj(GuestRef<IDispenserDriver_> *drv_box) : driver_(drv_box) {}
    ~HolderObj()
    {
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<HolderObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (auto *d = self->driver_) {
            self->driver_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::UnwindUndo retry(self, destroy);
            d->drop();
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IHolder_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI AllocResource(DWORD_PTR typeid_, DWORD_PTR *resid) override
    {
        if (!resid || !tt_mem_writable(resid, sizeof(DWORD_PTR))) return E_POINTER;
        *resid = 0;
        tt::SelfPin pin(this);
        GuestRef<IDispenserDriver_> *drv = nullptr;
        tt::Box<std::vector<DWORD_PTR>> cands;
        if (!cands) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock lk(mu_);
            if (closed_) return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
            drv = driver_;
            if (!drv) return E_FAIL;
            if (!tt::try_vec_grow(*cands, res_pool_.size())) return E_OUTOFMEMORY;
            drv->grab();
            cands->assign(res_pool_.rbegin(), res_pool_.rend());
        }
        GuestRefPin drv_pin(drv);
        /* Rate pooled resources LIFO; stop early on a perfect rating (100) */
        DWORD best_rating = 0;
        DWORD_PTR best_res = 0;
        for (DWORD_PTR cand : *cands) {
            DWORD rating = 0;
            HRESULT rhr = E_FAIL;
            { tt::AppCall app; rhr = drv->ptr_->RateResource(typeid_, cand, FALSE, &rating); }
            if (rhr >= 0 && rating > best_rating) {
                best_rating = rating;
                best_res = cand;
                if (best_rating >= 100) break;
            }
        }
        if (best_rating > 0) {
            bool was_closed = false, hit = false, oom = false;
            {
                tt::SysvScopedLock lk(mu_);
                if (closed_) was_closed = true;
                else {
                    auto it = std::find(res_pool_.begin(), res_pool_.end(), best_res);
                    if (it != res_pool_.end()) {
                        if (!tt::try_vec_grow(active_, active_.size() + 1u)) {
                            oom = true;
                        } else {
                            res_pool_.erase(it);
                            active_.push_back(best_res);
                            hit = true;
                        }
                    }
                }
            }
            if (was_closed) return (HRESULT)0x8000FFFFu;
            if (oom) return E_OUTOFMEMORY;
            if (hit) {
                if (!p123_poke(resid, best_res)) {
                    bool destroy_now = false;
                    {
                        tt::SysvScopedLock lk(mu_);
                        auto it = std::find(active_.begin(), active_.end(), best_res);
                        if (it != active_.end()) {
                            active_.erase(it);
                            if (closed_ || !tt::try_vec_grow(res_pool_, res_pool_.size() + 1u)) destroy_now = true;
                            else res_pool_.push_back(best_res);
                        }
                    }
                    if (destroy_now) { tt::AppCall app; drv->ptr_->DestroyResource(best_res); }
                    return E_POINTER;
                }
                return S_OK;
            }
        }
        LONG destroy_sec = 0;
        DWORD_PTR created = 0;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = drv->ptr_->CreateResource(typeid_, &created, &destroy_sec); }
        if (hr >= 0) {
            bool destroy_now = false, oom = false;
            {
                tt::SysvScopedLock lk(mu_);
                if (closed_) destroy_now = true;
                else if (!tt::try_vec_grow(active_, active_.size() + 1u)) { destroy_now = true; oom = true; }
                else active_.push_back(created);
            }
            if (destroy_now) {
                { tt::AppCall app; drv->ptr_->DestroyResource(created); }
                hr = oom ? E_OUTOFMEMORY : (HRESULT)0x8000FFFFu;
            } else if (!p123_poke(resid, created)) {
                bool removed = false;
                {
                    tt::SysvScopedLock lk(mu_);
                    auto it = std::find(active_.begin(), active_.end(), created);
                    if (it != active_.end()) {
                        active_.erase(it);
                        removed = true;
                    }
                }
                if (removed) { tt::AppCall app; drv->ptr_->DestroyResource(created); }
                hr = E_POINTER;
            }
        }
        return hr;
    }
    HRESULT WINAPI FreeResource(DWORD_PTR resid) override
    {
        tt::SelfPin pin(this);
        GuestRef<IDispenserDriver_> *drv = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            if (closed_) return S_OK;
            auto it = std::find(active_.begin(), active_.end(), resid);
            if (it == active_.end()) return E_INVALIDARG;
            active_.erase(it);
            drv = driver_;
            if (drv) drv->grab();
        }
        if (!drv) return S_OK;
        GuestRefPin drv_pin(drv);
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = drv->ptr_->ResetResource(resid); }
        if (hr >= 0) {
            bool destroy_now = false;
            {
                tt::SysvScopedLock lk(mu_);
                if (closed_ || !tt::try_vec_grow(res_pool_, res_pool_.size() + 1u)) destroy_now = true;
                else res_pool_.push_back(resid);
            }
            if (destroy_now) { tt::AppCall app; drv->ptr_->DestroyResource(resid); }
        } else {
            { tt::AppCall app; drv->ptr_->DestroyResource(resid); }
        }
        return S_OK;
    }
    HRESULT WINAPI TrackResource(DWORD_PTR resid) override
    {
        tt::SysvScopedLock lk(mu_);
        if (!tt::try_vec_grow(tracked_, tracked_.size() + 1u)) return E_OUTOFMEMORY;
        tracked_.push_back(resid);
        return S_OK;
    }
    HRESULT WINAPI TrackResourceS(WCHAR *resid) override
    {
        std::u16string s;
        if (!safe_read_wstr(resid, &s)) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        if (!tt::try_vec_grow(tracked_s_, tracked_s_.size() + 1u)) return E_OUTOFMEMORY;
        tracked_s_.push_back(std::move(s));
        return S_OK;
    }
    HRESULT WINAPI UntrackResource(DWORD_PTR resid, BOOL value) override
    {
        GuestRef<IDispenserDriver_> *drv = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            auto it = std::find(tracked_.begin(), tracked_.end(), resid);
            if (it != tracked_.end()) tracked_.erase(it);
            if (value && driver_) { drv = driver_; drv->grab(); }
        }
        if (drv) { GuestRefPin drv_pin(drv); tt::AppCall app; drv->ptr_->DestroyResource(resid); }
        return S_OK;
    }
    HRESULT WINAPI UntrackResourceS(WCHAR *resid, BOOL value) override
    {
        std::u16string s;
        if (!safe_read_wstr(resid, &s)) return E_INVALIDARG;
        GuestRef<IDispenserDriver_> *drv = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            auto it = std::find(tracked_s_.begin(), tracked_s_.end(), s);
            if (it != tracked_s_.end()) tracked_s_.erase(it);
            if (value && driver_) { drv = driver_; drv->grab(); }
        }
        std::u16string().swap(s);
        if (drv) { GuestRefPin drv_pin(drv); tt::AppCall app; drv->ptr_->DestroyResourceS(resid); }
        return S_OK;
    }
    HRESULT WINAPI Close() override
    {
        tt::Box<std::vector<DWORD_PTR>> pool;
        if (!pool) return E_OUTOFMEMORY;
        GuestRef<IDispenserDriver_> *drv = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            closed_ = true;
            pool->swap(res_pool_);
            active_.clear();
            tracked_.clear();
            tracked_s_.clear();
            drv = driver_;
            driver_ = nullptr;
        }
        if (drv) {
            GuestRefPin drv_pin(drv);
            for (DWORD_PTR r : *pool) { tt::AppCall app; drv->ptr_->DestroyResource(r); }
        }
        return S_OK;
    }
    HRESULT WINAPI RequestDestroyResource(DWORD_PTR resid) override
    {
        GuestRef<IDispenserDriver_> *drv = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            drv = driver_;
            if (drv) drv->grab();
        }
        if (!drv) return S_OK;
        GuestRefPin drv_pin(drv);
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = drv->ptr_->DestroyResource(resid); }
        return hr;
    }
};

class DispenserManagerObj;
static pthread_mutex_t g_dm_singleton_mu = PTHREAD_MUTEX_INITIALIZER;
static DispenserManagerObj *g_dm_singleton = nullptr;

class DispenserManagerObj final : public IDispenserManager_ {
    LONG refs_ = 1;
    void *mta_cookie_ = nullptr;
public:
    ~DispenserManagerObj() = default;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IDispenserManager_ });
    }
    void grab_ref() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static ULONG WINAPI release_last_cold(DispenserManagerObj *p)
    {
        bool dead = false;
        ULONG r = 0;
        void *cookie = nullptr;
        {
            tt::SysvScopedLock lk(g_dm_singleton_mu);
            r = (ULONG)__atomic_sub_fetch(&p->refs_, 1, __ATOMIC_ACQ_REL);
            if (!r) {
                if (g_dm_singleton == p) g_dm_singleton = nullptr;
                cookie = p->mta_cookie_;
                p->mta_cookie_ = nullptr;
                dead = true;
            }
        }
        if (dead) {
            delete p;
            if (cookie) {
                typedef HRESULT (WINAPI *dec_t)(void *);
                if (auto dec = (dec_t)P123_API("ole32", "CoDecrementMTAUsage")) dec(cookie);
            }
        }
        return r;
    }
    ULONG WINAPI Release() override
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 1) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return (ULONG)(cur - 1);
        }
        return release_last_cold(this);
    }
    HRESULT WINAPI RegisterDispenser(IDispenserDriver_ *driver, const WCHAR *name, IHolder_ **dispenser) override
    {
        if (!dispenser || !tt_mem_writable(dispenser, sizeof(void *))) return E_POINTER;
        *dispenser = nullptr;
        if (!tt_probe_com_iface(driver, 9, true)) return E_INVALIDARG;
        if (name) { std::u16string tmp; if (!safe_read_wstr(name, &tmp)) return E_INVALIDARG; }
        {
            tt::SysvScopedLock lk(g_dm_singleton_mu);
            if (!mta_cookie_) {
                typedef HRESULT (WINAPI *inc_t)(void **);
                if (auto inc = (inc_t)P123_API("ole32", "CoIncrementMTAUsage")) inc(&mta_cookie_);
            }
        }
        { tt::AppCall app; driver->AddRef(); }
        auto *drv_box = new (std::nothrow) GuestRef<IDispenserDriver_>(driver);
        if (!drv_box) { { tt::AppCall app; driver->Release(); } return E_OUTOFMEMORY; }
        auto *h = new (std::nothrow) HolderObj(drv_box);
        if (!h) { drv_box->drop(); return E_OUTOFMEMORY; }
        if (!p123_poke(dispenser, static_cast<IHolder_ *>(h))) { h->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetContext(DWORD_PTR *id, DWORD_PTR *transid) override
    {
        if (!id || !tt_mem_writable(id, sizeof(DWORD_PTR))) return E_POINTER;
        if (!transid || !tt_mem_writable(transid, sizeof(DWORD_PTR))) return E_POINTER;
        *id = (DWORD_PTR)(uintptr_t)pthread_self();
        *transid = 0;
        return S_OK;
    }
};

/* 10.2 NewMoniker */
struct IClassFactory_ : IUnknown {
    virtual HRESULT WINAPI CreateInstance(IUnknown *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};

struct IROTData_ : IUnknown {
    virtual HRESULT WINAPI GetComparisonData(BYTE *pbData, ULONG cbMax, ULONG *pcbData) = 0;
};

static bool is_bare_guid_u16(const std::u16string &s)
{
    if (s.size() != 36) return false;
    for (size_t i = 0; i < 36; i++) {
        char16_t c = s[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != u'-') return false;
        } else {
            bool hex = (c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f') || (c >= u'A' && c <= u'F');
            if (!hex) return false;
        }
    }
    return true;
}

class NewMonikerObj final : public IMoniker_ {
    struct ParseTearOff final : IParseDisplayName_ {
        NewMonikerObj *owner_;
        explicit ParseTearOff(NewMonikerObj *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI ParseDisplayName(IUnknown *pbc, WCHAR *pszDisplayName, ULONG *pchEaten, void **ppmkOut) override
        {
            return owner_->ParseDisplayName(pbc, nullptr, pszDisplayName, pchEaten, (IMoniker_ **)ppmkOut);
        }
    };

    struct RotDataTearOff final : IROTData_ {
        NewMonikerObj *owner_;
        explicit RotDataTearOff(NewMonikerObj *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetComparisonData(BYTE *pbData, ULONG cbMax, ULONG *pcbData) override
        {
            if (!pcbData || !tt_mem_writable(pcbData, sizeof(ULONG))) return E_POINTER;
            constexpr ULONG kNeed = sizeof(GUID) * 2;
            *pcbData = kNeed;
            if (!pbData || cbMax < kNeed) return E_OUTOFMEMORY;
            if (!tt_mem_writable(pbData, kNeed)) return E_POINTER;
            GUID c = CLSID_NULL_;
            { tt::ScopedLock lk(owner_->mu_); c = owner_->target_clsid_; }
            memcpy(pbData, &CLSID_NewMoniker_, sizeof(GUID));
            memcpy(pbData + sizeof(GUID), &c, sizeof(GUID));
            return S_OK;
        }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    ParseTearOff parse_;
    RotDataTearOff rot_;
    GUID target_clsid_ = CLSID_NULL_;
    std::u16string progid_;
    bool is_parsed_ = false;
    void register_live()
    {
        auto &lm = LiveComMap<NewMonikerObj>::instance();
        lm.add(static_cast<IMoniker_ *>(this), this);
        lm.add(static_cast<IParseDisplayName_ *>(&parse_), this);
        lm.add(static_cast<IROTData_ *>(&rot_), this);
    }
public:
    NewMonikerObj() : parse_(this), rot_(this) { register_live(); }
    NewMonikerObj(const GUID &c, const std::u16string &p, bool parsed = true)
        : parse_(this), rot_(this), target_clsid_(c), progid_(p), is_parsed_(parsed) { register_live(); }
    ~NewMonikerObj()
    {
        auto &lm = LiveComMap<NewMonikerObj>::instance();
        lm.remove(static_cast<IMoniker_ *>(this));
        lm.remove(static_cast<IParseDisplayName_ *>(&parse_));
        lm.remove(static_cast<IROTData_ *>(&rot_));
        pthread_mutex_destroy(&mu_);
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        const GUID *riid = tt_refiid_ptr(iid);
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
        if (*riid == IID_IUnknown || *riid == IID_IPersist_ || *riid == IID_IPersistStream_ || *riid == IID_IMoniker_) {
            AddRef(); *out = static_cast<IMoniker_ *>(this); return S_OK;
        }
        if (*riid == IID_IROTData_) {
            AddRef(); *out = static_cast<IROTData_ *>(&rot_); return S_OK;
        }
        if (*riid == IID_IParseDisplayName_ && !is_parsed_) {
            AddRef(); *out = static_cast<IParseDisplayName_ *>(&parse_); return S_OK;
        }
        return tt_com_qi_ftm(static_cast<IMoniker_ *>(this), *riid, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) tt_com_delete_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI GetClassID(GUID *pClassID) override
    {
        if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_POINTER;
        *pClassID = CLSID_NewMoniker_;
        return S_OK;
    }
    HRESULT WINAPI IsDirty() override { return S_FALSE; }
    HRESULT WINAPI Load(IUnknown *pStm) override
    {
        if (!tt_probe_com_slots(pStm, {3})) return E_INVALIDARG;
        tt::SelfPin pin(this);
        GUID g = CLSID_NULL_;
        HRESULT hr = tt_istream_read_exact(pStm, &g, sizeof(g), nullptr, E_FAIL);
        if (hr < 0) return E_FAIL;
        DWORD plen = 0;
        hr = tt_istream_read_exact(pStm, &plen, sizeof(plen), nullptr, E_FAIL);
        if (hr < 0) return E_FAIL;
        if (plen & 1u) return E_FAIL;
        tt::Box<tt::TryBuf> pbuf;
        if (!pbuf) return E_OUTOFMEMORY;
        if (plen) {
            hr = tt_istream_read_all(pStm, *pbuf, plen);
            if (hr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
            if (hr < 0 || pbuf->size() != plen) return E_FAIL;
        }
        DWORD term = 0;
        hr = tt_istream_read_exact(pStm, &term, sizeof(term), nullptr, E_FAIL);
        if (hr < 0) return E_FAIL;
        std::u16string p;
        if (plen) {
            if (!tt::try_str_reserve(p, plen / 2)) return E_OUTOFMEMORY;
            p.assign(reinterpret_cast<const char16_t *>(pbuf->data()), plen / 2);
        }
        tt::SysvScopedLock lk(mu_);
        target_clsid_ = g;
        progid_ = std::move(p);
        return S_OK;
    }
    HRESULT WINAPI Save(IUnknown *pStm, BOOL) override
    {
        if (!tt_probe_com_slots(pStm, {4})) return E_INVALIDARG;
        tt::SelfPin pin(this);
        GUID g = CLSID_NULL_;
        tt::Box<std::u16string> pbox;
        if (!pbox) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock lk(mu_);
            g = target_clsid_;
            if (!tt::try_str_reserve(*pbox, progid_.size())) return E_OUTOFMEMORY;
            *pbox = progid_;
        }
        size_t plen_sz = 0;
        if (!tt::checked_mul(pbox->size(), sizeof(WCHAR), &plen_sz) || plen_sz > UINT32_MAX)
            return E_OUTOFMEMORY;
        DWORD plen = (DWORD)plen_sz;
        DWORD term = 0;
        HRESULT hr = tt_istream_write_exact(pStm, &g, sizeof(g));
        if (hr >= 0) hr = tt_istream_write_exact(pStm, &plen, sizeof(plen));
        if (hr >= 0 && plen) hr = tt_istream_write_exact(pStm, pbox->data(), plen);
        if (hr >= 0) hr = tt_istream_write_exact(pStm, &term, sizeof(term));
        return hr;
    }
    HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) override
    {
        if (!pcbSize || !tt_mem_writable(pcbSize, sizeof(uint64_t))) return E_POINTER;
        size_t plen = 0;
        { tt::ScopedLock lk(mu_); plen = progid_.size() * sizeof(WCHAR); }
        *pcbSize = (uint64_t)(sizeof(GUID) + 2 * sizeof(DWORD) + plen);
        return S_OK;
    }
    HRESULT WINAPI BindToObject(IUnknown *, IMoniker_ *, const GUID &riidResult, void **ppvResult) override
    {
        if (!ppvResult || !tt_mem_writable(ppvResult, sizeof(void *))) return E_POINTER;
        *ppvResult = nullptr;
        const GUID *riid = tt_refiid_ptr(riidResult);
        if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
        GUID c = CLSID_NULL_;
        { tt::SysvScopedLock lk(mu_); c = target_clsid_; }
        if (c == CLSID_NULL_) return REGDB_E_CLASSNOTREG;
        auto cci = reinterpret_cast<HRESULT (WINAPI *)(const GUID *, void *, DWORD, const GUID *, void **)>(P123_API("ole32", "CoCreateInstance"));
        if (!cci) return E_UNEXPECTED_;
        return cci(&c, nullptr, 1 | 4 /* CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER */, riid, ppvResult);
    }
    HRESULT WINAPI BindToStorage(IUnknown *, IMoniker_ *, const GUID &, void **ppvObj) override
    {
        if (!ppvObj || !tt_mem_writable(ppvObj, sizeof(void *))) return E_POINTER;
        *ppvObj = nullptr;
        return MK_E_NOSTORAGE_;
    }
    HRESULT WINAPI Reduce(IUnknown *, DWORD, IMoniker_ **, IMoniker_ **ppmkReduced) override
    {
        if (!ppmkReduced || !tt_mem_writable(ppmkReduced, sizeof(void *))) return E_POINTER;
        AddRef();
        *ppmkReduced = this;
        return MK_S_REDUCED_TO_SELF_;
    }
    HRESULT WINAPI ComposeWith(IMoniker_ *pmkRight, BOOL fOnlyIfNotGeneric, IMoniker_ **ppmkComposite) override
    {
        if (!ppmkComposite || !tt_mem_writable(ppmkComposite, sizeof(void *))) return E_POINTER;
        *ppmkComposite = nullptr;
        if (!pmkRight || !tt_probe_com_iface(pmkRight, 4, true)) return E_INVALIDARG;
        if (fOnlyIfNotGeneric) return MK_E_NEEDGENERIC_;
        auto cgc = reinterpret_cast<HRESULT (WINAPI *)(IMoniker_ *, IMoniker_ *, IMoniker_ **)>(P123_API("ole32", "CreateGenericComposite"));
        return cgc ? cgc(this, pmkRight, ppmkComposite) : E_UNEXPECTED_;
    }
    HRESULT WINAPI Enum(BOOL, void **ppenumMoniker) override
    {
        return enum_atomic_moniker_p123(ppenumMoniker);
    }
    HRESULT WINAPI IsEqual(IMoniker_ *pmkOther) override
    {
        if (!pmkOther) return S_FALSE;
        if (!tt_probe_com_iface(pmkOther, 4, true)) return E_INVALIDARG;
        tt::SelfPin pin(this);
        GUID g = {};
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = pmkOther->GetClassID(&g); }
        if (hr < 0 || !(g == CLSID_NewMoniker_)) return S_FALSE;
        if (NewMonikerObj *other = LiveComMap<NewMonikerObj>::instance().acquire(pmkOther)) {
            GUID a = CLSID_NULL_, b = CLSID_NULL_;
            { tt::SysvScopedLock lk(mu_); a = target_clsid_; }
            { tt::SysvScopedLock lk(other->mu_); b = other->target_clsid_; }
            other->Release();
            return (a == b) ? S_OK : S_FALSE;
        }
        return S_FALSE;
    }
    HRESULT WINAPI Hash(DWORD *pdwHash) override
    {
        if (!pdwHash || !tt_mem_writable(pdwHash, sizeof(DWORD))) return E_POINTER;
        DWORD h = 0;
        { tt::ScopedLock lk(mu_); h = target_clsid_.d1; }
        *pdwHash = h;
        return S_OK;
    }
    HRESULT WINAPI IsRunning(IUnknown *, IMoniker_ *, IMoniker_ *) override { return S_FALSE; }
    HRESULT WINAPI GetTimeOfLastChange(IUnknown *, IMoniker_ *, void *) override { return MK_E_UNAVAILABLE_; }
    HRESULT WINAPI Inverse(IMoniker_ **ppmk) override
    {
        if (!ppmk || !tt_mem_writable(ppmk, sizeof(void *))) return E_POINTER;
        *ppmk = nullptr;
        auto cam = reinterpret_cast<HRESULT (WINAPI *)(IMoniker_ **)>(P123_API("ole32", "CreateAntiMoniker"));
        return cam ? cam(ppmk) : MK_E_NOINVERSE_;
    }
    HRESULT WINAPI CommonPrefixWith(IMoniker_ *, IMoniker_ **ppmkPrefix) override
    {
        if (!ppmkPrefix || !tt_mem_writable(ppmkPrefix, sizeof(void *))) return E_POINTER;
        *ppmkPrefix = nullptr;
        return MK_E_NOPREFIX_;
    }
    HRESULT WINAPI RelativePathTo(IMoniker_ *pmkOther, IMoniker_ **ppmkRelPath) override
    {
        if (!ppmkRelPath || !tt_mem_writable(ppmkRelPath, sizeof(void *))) return E_POINTER;
        *ppmkRelPath = nullptr;
        if (!pmkOther || !tt_probe_com_iface(pmkOther, 4, true)) return E_INVALIDARG;
        { tt::AppCall app; pmkOther->AddRef(); }
        if (!p123_poke(ppmkRelPath, pmkOther)) { tt::com_release_safe(pmkOther); return E_POINTER; }
        return MK_S_HIM_;
    }
    HRESULT WINAPI GetDisplayName(IUnknown *, IMoniker_ *, WCHAR **ppszDisplayName) override
    {
        if (!ppszDisplayName || !tt_mem_writable(ppszDisplayName, sizeof(WCHAR *))) return E_POINTER;
        std::u16string p;
        GUID g = CLSID_NULL_;
        { tt::SysvScopedLock lk(mu_); p = progid_; g = target_clsid_; }
        if (p.empty() && !(g == CLSID_NULL_)) {
            p = tt_guid_format_w(g, true, true);
        }
        return p123_poke_comem(ppszDisplayName, alloc_co_wstr(u"new:" + p));
    }
    static HRESULT parse_new_display_name(WCHAR *pszDisplayName, ULONG *pchEaten, IMoniker_ **ppmkOut)
    {
        if (!ppmkOut || !tt_mem_writable(ppmkOut, sizeof(void *))) return E_POINTER;
        *ppmkOut = nullptr;
        if (pchEaten) {
            if (!tt_mem_writable(pchEaten, sizeof(ULONG))) return E_POINTER;
            *pchEaten = 0;
        }
        if (!pszDisplayName) return E_INVALIDARG;
        std::u16string s;
        if (!safe_read_wstr(pszDisplayName, &s) || s.empty()) return MK_E_SYNTAX_;
        std::u16string target = s;
        /* Strip optional "new:" prefix (case-insensitive) */
        if (target.size() >= 4 &&
            (target[0] == u'n' || target[0] == u'N') &&
            (target[1] == u'e' || target[1] == u'E') &&
            (target[2] == u'w' || target[2] == u'W') &&
            target[3] == u':') {
            target = target.substr(4);
        }
        if (target.empty()) return MK_E_SYNTAX_;
        GUID clsid = CLSID_NULL_;
        HRESULT hr = E_FAIL;
        bool from_progid = false;
        auto cfroms = reinterpret_cast<HRESULT (WINAPI *)(const WCHAR *, GUID *)>(P123_API("ole32", "CLSIDFromString"));
        if (target[0] == u'{') {
            if (cfroms) hr = cfroms((const WCHAR *)target.c_str(), &clsid);
        } else if (is_bare_guid_u16(target)) {
            std::u16string braced = u"{" + target + u"}";
            if (cfroms) hr = cfroms((const WCHAR *)braced.c_str(), &clsid);
        } else {
            auto cfromp = reinterpret_cast<HRESULT (WINAPI *)(const WCHAR *, GUID *)>(P123_API("ole32", "CLSIDFromProgID"));
            if (cfromp) hr = cfromp((const WCHAR *)target.c_str(), &clsid);
            from_progid = (hr >= 0);
        }
        if (hr < 0) return MK_E_SYNTAX_;
        auto *mk = new (std::nothrow) NewMonikerObj(clsid, from_progid ? target : std::u16string(), true);
        if (!mk) return E_OUTOFMEMORY;
        if (pchEaten) *pchEaten = (ULONG)s.size();
        *ppmkOut = mk;
        return S_OK;
    }
    HRESULT WINAPI ParseDisplayName(IUnknown *, IMoniker_ *, WCHAR *pszDisplayName, ULONG *pchEaten, IMoniker_ **ppmkOut) override
    {
        return parse_new_display_name(pszDisplayName, pchEaten, ppmkOut);
    }
    HRESULT WINAPI IsSystemMoniker(DWORD *pdwMksys) override
    {
        if (!pdwMksys || !tt_mem_writable(pdwMksys, sizeof(DWORD))) return E_POINTER;
        *pdwMksys = 0;
        return S_FALSE;
    }
};

/* NewMoniker class object: implements both IClassFactory and IParseDisplayName (Windows comsvcs behavior) */
class NewMonikerClassObj final : public IClassFactory_ {
    struct ParseTearOff final : IParseDisplayName_ {
        NewMonikerClassObj *owner_;
        explicit ParseTearOff(NewMonikerClassObj *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI ParseDisplayName(IUnknown *, WCHAR *pszDisplayName, ULONG *pchEaten, void **ppmkOut) override
        {
            return NewMonikerObj::parse_new_display_name(pszDisplayName, pchEaten, (IMoniker_ **)ppmkOut);
        }
    };
    LONG refs_ = 1;
    ParseTearOff parse_;
public:
    NewMonikerClassObj() : parse_(this) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        const GUID *riid = tt_refiid_ptr(iid);
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
        if (*riid == IID_IUnknown || *riid == IID_IClassFactory_) {
            AddRef(); *out = static_cast<IClassFactory_ *>(this); return S_OK;
        }
        if (*riid == IID_IParseDisplayName_) {
            AddRef(); *out = static_cast<IParseDisplayName_ *>(&parse_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) tt_com_delete_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI CreateInstance(IUnknown *outer, const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION_;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
        auto *obj = new (std::nothrow) NewMonikerObj();
        if (!obj) return E_OUTOFMEMORY;
        HRESULT hr = obj->QueryInterface(*riid, out);
        obj->Release();
        return hr;
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};

static HRESULT create_new_moniker_class_obj(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    auto *cf = new (std::nothrow) NewMonikerClassObj();
    if (!cf) return E_OUTOFMEMORY;
    HRESULT hr = cf->QueryInterface(iid, out);
    cf->Release();
    return hr;
}

/* 10.3 SharedPropertyGroupManager + SharedPropertyGroup + SharedProperty */
struct ISharedProperty_ : IDispatch {
    virtual HRESULT WINAPI get_Value(VARIANT *value) = 0;
    virtual HRESULT WINAPI put_Value(VARIANT value) = 0;
};

struct ISharedPropertyGroup_ : IDispatch {
    virtual HRESULT WINAPI CreatePropertyByPosition(INT index, VARIANT_BOOL *exists, ISharedProperty_ **property) = 0;
    virtual HRESULT WINAPI get_PropertyByPosition(INT index, ISharedProperty_ **property) = 0;
    virtual HRESULT WINAPI CreateProperty(BSTR name, VARIANT_BOOL *exists, ISharedProperty_ **property) = 0;
    virtual HRESULT WINAPI get_Property(BSTR name, ISharedProperty_ **property) = 0;
};

struct ISharedPropertyGroupManager_ : IDispatch {
    virtual HRESULT WINAPI CreatePropertyGroup(BSTR name, LONG *isolation, LONG *release,
                                               VARIANT_BOOL *exists, ISharedPropertyGroup_ **group) = 0;
    virtual HRESULT WINAPI get_Group(BSTR name, ISharedPropertyGroup_ **group) = 0;
    virtual HRESULT WINAPI get__NewEnum(IUnknown **retval) = 0;
};

/* Immutable refcounted VARIANT box for SharedPropertyObj so mu_ is NEVER held across tt_VariantCopy/AddRef/Release */
struct SharedVarBox {
    LONG refs_ = 1;
    VARIANT v;
    SharedVarBox() { tt_VariantInit(&v); }
    void grab() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    void drop()
    {
        if (__atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL) == 0) {
            VARIANT tmp = v;
            tt_VariantInit(&v);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            delete this;
            tt_VariantClear(&tmp);
        }
    }
};

class SharedPropertyObj final : public ISharedProperty_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    SharedVarBox *box_ = nullptr;
public:
    SharedPropertyObj() = default;
    ~SharedPropertyObj()
    {
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SharedPropertyObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (SharedVarBox *b = self->box_) {
            self->box_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::UnwindUndo retry(self, destroy);
            b->drop();
            retry.end();
        }
        delete self;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IDispatch_, &IID_ISharedProperty_ });
    }
    void addref_internal() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    static const DispNameEntry *shprop_names(size_t *n)
    {
        static const DispNameEntry kNames[] = { { "Value", 0 } };
        *n = 1; return kNames;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 1; return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        size_t cnt = 0; const DispNameEntry *t = shprop_names(&cnt);
        return make_p123_typeinfo(i, ti, IID_ISharedProperty_, t, cnt, "ISharedProperty");
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        size_t cnt = 0; const DispNameEntry *t = shprop_names(&cnt);
        return dispatch_get_ids(t, cnt, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (!probe_dispparams(p)) return E_INVALIDARG;
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) tt_VariantInit(res);
        if (id == 0) {
            if (flags & (DISPATCH_PROPERTYPUT_ | DISPATCH_PROPERTYPUTREF_)) {
                if (p->cArgs != 1) return DISP_E_BADPARAMCOUNT_;
                return put_Value(p->rgvarg[0]);
            }
            return res ? get_Value(res) : S_OK;
        }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI get_Value(VARIANT *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(value);
        SharedVarBox *b = nullptr;
        { tt::SysvScopedLock lk(mu_); b = box_; if (b) b->grab(); }
        if (!b) return S_OK;
        tt::UnwindUndo b_undo(b, [](void *p) { static_cast<SharedVarBox *>(p)->drop(); });
        HRESULT hr = tt_VariantCopy(value, &b->v);
        b_undo.end();
        b->drop();
        return hr;
    }
    HRESULT WINAPI put_Value(VARIANT value) override
    {
        tt::SelfPin pin(this);
        auto *nb = new (std::nothrow) SharedVarBox();
        if (!nb) return E_OUTOFMEMORY;
        tt::UnwindUndo nb_undo(nb, [](void *p) { static_cast<SharedVarBox *>(p)->drop(); });
        HRESULT hr = safe_variant_copy_ind(&nb->v, value);
        nb_undo.end();
        if (hr < 0) { nb->drop(); return hr; }
        SharedVarBox *old = nullptr;
        { tt::SysvScopedLock lk(mu_); old = box_; box_ = nb; }
        if (old) old->drop();
        return S_OK;
    }
};

class SharedPropertyGroupObj final : public ISharedPropertyGroup_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::map<std::u16string, SharedPropertyObj *> by_name_;
    std::map<INT, SharedPropertyObj *> by_pos_;
public:
    SharedPropertyGroupObj() = default;
    ~SharedPropertyGroupObj()
    {
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SharedPropertyGroupObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->by_name_.empty() || !self->by_pos_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->by_name_.empty()) {
                auto it = self->by_name_.begin();
                SharedPropertyObj *o = it->second;
                self->by_name_.erase(it);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (o) o->Release();
            }
            while (!self->by_pos_.empty()) {
                auto it = self->by_pos_.begin();
                SharedPropertyObj *o = it->second;
                self->by_pos_.erase(it);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (o) o->Release();
            }
            retry.end();
        }
        delete self;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IDispatch_, &IID_ISharedPropertyGroup_ });
    }
    void addref_internal() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    static const DispNameEntry *shgrp_names(size_t *n)
    {
        static const DispNameEntry kNames[] = {
            { "CreatePropertyByPosition", 1 }, { "PropertyByPosition", 2 },
            { "CreateProperty", 3 }, { "Property", 4 },
        };
        *n = 4; return kNames;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 1; return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        size_t cnt = 0; const DispNameEntry *t = shgrp_names(&cnt);
        return make_p123_typeinfo(i, ti, IID_ISharedPropertyGroup_, t, cnt, "ISharedPropertyGroup");
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        size_t cnt = 0; const DispNameEntry *t = shgrp_names(&cnt);
        return dispatch_get_ids(t, cnt, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD, DISPPARAMS *p, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        DISPPARAMS dp{};
        VARIANT args[4]{};
        if (!snapshot_dispparams(p, &dp, args, 4)) return E_INVALIDARG;
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) { VARIANT empty; tt_VariantInit(&empty); if (!tt_probe_poke_copy(res, &empty, sizeof(empty))) return E_POINTER; }
        tt::SelfPin pin(this);
        if (id == 1 && (dp.cArgs == 1 || dp.cArgs == 2)) {
            LONG idx = 0;
            if (variant_to_long(args[dp.cArgs - 1], &idx) < 0) return DISP_E_TYPEMISMATCH;
            VARIANT_BOOL ex = VARIANT_FALSE;
            ISharedProperty_ *prop = nullptr;
            HRESULT hr = CreatePropertyByPosition((INT)idx, &ex, &prop);
            if (hr >= 0 && dp.cArgs == 2) {
                tt::UnwindUndo prop_undo(prop, [](void *u) { if (u) static_cast<ISharedProperty_ *>(u)->Release(); });
                write_out_bool(args[0], ex);
                prop_undo.end();
            }
            if (hr >= 0) { HRESULT phr = p123_publish_disp(res, prop); if (phr < 0) return phr; } else if (prop) prop->Release();
            return hr;
        }
        if (id == 3 && (dp.cArgs == 1 || dp.cArgs == 2)) {
            std::u16string s;
            if (variant_to_bstr(args[dp.cArgs - 1], &s) < 0) return DISP_E_TYPEMISMATCH;
            BSTR b = alloc_bstr_u16(s);
            VARIANT_BOOL ex = VARIANT_FALSE;
            ISharedProperty_ *prop = nullptr;
            HRESULT hr = CreateProperty(b, &ex, &prop);
            tt_SysFreeString(b);
            if (hr >= 0 && dp.cArgs == 2) {
                tt::UnwindUndo prop_undo(prop, [](void *u) { if (u) static_cast<ISharedProperty_ *>(u)->Release(); });
                write_out_bool(args[0], ex);
                prop_undo.end();
            }
            if (hr >= 0) { HRESULT phr = p123_publish_disp(res, prop); if (phr < 0) return phr; } else if (prop) prop->Release();
            return hr;
        }
        if (id == 4 && dp.cArgs == 1) {
            std::u16string s; if (variant_to_bstr(args[0], &s) < 0) return DISP_E_TYPEMISMATCH;
            BSTR b = alloc_bstr_u16(s);
            ISharedProperty_ *prop = nullptr;
            HRESULT hr = get_Property(b, &prop);
            tt_SysFreeString(b);
            if (hr >= 0) { HRESULT phr = p123_publish_disp(res, prop); if (phr < 0) return phr; } else if (prop) prop->Release();
            return hr;
        }
        if (id == 2 && dp.cArgs == 1) {
            LONG idx = 0; if (variant_to_long(args[0], &idx) < 0) return DISP_E_TYPEMISMATCH;
            ISharedProperty_ *prop = nullptr;
            HRESULT hr = get_PropertyByPosition((INT)idx, &prop);
            if (hr >= 0) { HRESULT phr = p123_publish_disp(res, prop); if (phr < 0) return phr; } else if (prop) prop->Release();
            return hr;
        }
        return DISP_E_MEMBERNOTFOUND;
    }

    HRESULT WINAPI CreatePropertyByPosition(INT index, VARIANT_BOOL *exists, ISharedProperty_ **property) override
    {
        if (!property || !tt_mem_writable(property, sizeof(void *))) return E_POINTER;
        if (exists && !tt_mem_writable(exists, sizeof(VARIANT_BOOL))) return E_POINTER;
        *property = nullptr;
        if (exists) *exists = VARIANT_FALSE;
        SharedPropertyObj *out = nullptr;
        bool existed = false;
        {
            tt::SysvScopedLock lk(mu_);
            auto it = by_pos_.find(index);
            if (it != by_pos_.end()) {
                existed = true;
                it->second->addref_internal();
                out = it->second;
            } else {
                auto *sp = new (std::nothrow) SharedPropertyObj();
                if (!sp) return E_OUTOFMEMORY;
                if (!tt::try_alloc_probe(sizeof(decltype(by_pos_)::value_type) + sizeof(void *) * 4u + 64u)) {
                    lk.unlock();
                    sp->Release();
                    return E_OUTOFMEMORY;
                }
                sp->addref_internal();
                by_pos_.emplace(index, sp);
                out = sp;
            }
        }
        if (exists && existed && !p123_poke(exists, (VARIANT_BOOL)VARIANT_TRUE)) { out->Release(); return E_POINTER; }
        if (!p123_poke(property, static_cast<ISharedProperty_ *>(out))) {
            if (exists && existed) p123_poke(exists, (VARIANT_BOOL)VARIANT_FALSE);
            out->Release();
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI get_PropertyByPosition(INT index, ISharedProperty_ **property) override
    {
        if (!property || !tt_mem_writable(property, sizeof(void *))) return E_POINTER;
        *property = nullptr;
        SharedPropertyObj *out = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            auto it = by_pos_.find(index);
            if (it == by_pos_.end()) return E_FAIL;
            it->second->addref_internal();
            out = it->second;
        }
        if (!p123_poke(property, static_cast<ISharedProperty_ *>(out))) { out->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI CreateProperty(BSTR name, VARIANT_BOOL *exists, ISharedProperty_ **property) override
    {
        if (!property || !tt_mem_writable(property, sizeof(void *))) return E_POINTER;
        if (exists && !tt_mem_writable(exists, sizeof(VARIANT_BOOL))) return E_POINTER;
        *property = nullptr;
        if (exists) *exists = VARIANT_FALSE;
        if (!name) return E_INVALIDARG;
        std::u16string s;
        if (!safe_read_wstr(name, &s) || s.empty()) return E_INVALIDARG;
        SharedPropertyObj *out = nullptr;
        bool existed = false;
        {
            tt::SysvScopedLock lk(mu_);
            auto it = by_name_.find(s);
            if (it != by_name_.end()) {
                existed = true;
                it->second->addref_internal();
                out = it->second;
            } else {
                auto *sp = new (std::nothrow) SharedPropertyObj();
                if (!sp) return E_OUTOFMEMORY;
                if (!tt::try_alloc_probe(sizeof(decltype(by_name_)::value_type) + sizeof(void *) * 4u + 64u)) {
                    lk.unlock();
                    sp->Release();
                    return E_OUTOFMEMORY;
                }
                sp->addref_internal();
                by_name_.emplace(std::move(s), sp);
                out = sp;
            }
        }
        if (exists && existed && !p123_poke(exists, (VARIANT_BOOL)VARIANT_TRUE)) { out->Release(); return E_POINTER; }
        if (!p123_poke(property, static_cast<ISharedProperty_ *>(out))) {
            if (exists && existed) p123_poke(exists, (VARIANT_BOOL)VARIANT_FALSE);
            out->Release();
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI get_Property(BSTR name, ISharedProperty_ **property) override
    {
        if (!property || !tt_mem_writable(property, sizeof(void *))) return E_POINTER;
        *property = nullptr;
        if (!name) return E_INVALIDARG;
        std::u16string s;
        if (!safe_read_wstr(name, &s)) return E_INVALIDARG;
        SharedPropertyObj *out = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            auto it = by_name_.find(s);
            if (it == by_name_.end()) return E_FAIL;
            it->second->addref_internal();
            out = it->second;
        }
        if (!p123_poke(property, static_cast<ISharedProperty_ *>(out))) { out->Release(); return E_POINTER; }
        return S_OK;
    }
};

/* Process-wide shared property group registry */
static pthread_mutex_t g_spm_mu = PTHREAD_MUTEX_INITIALIZER;

using SpmMap = std::map<std::u16string, SharedPropertyGroupObj *>;
static SpmMap *g_spm_map = nullptr;
static WINAPI __attribute__((noinline, cold)) SpmMap *spm_map_init_slow()
{
    alignas(SpmMap) static unsigned char buf[sizeof(SpmMap)];
    static SpmMap *m = new (buf) SpmMap();
    __atomic_store_n(&g_spm_map, m, __ATOMIC_RELEASE);
    return m;
}
static inline SpmMap &spm_map()
{
    SpmMap *p = __atomic_load_n(&g_spm_map, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *spm_map_init_slow();
}

class SharedPropertyGroupManagerObj;
static pthread_mutex_t g_spm_singleton_mu = PTHREAD_MUTEX_INITIALIZER;
static SharedPropertyGroupManagerObj *g_spm_singleton = nullptr;

class SharedPropertyGroupManagerObj final : public ISharedPropertyGroupManager_ {
    LONG refs_ = 1;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IDispatch_, &IID_ISharedPropertyGroupManager_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    void grab_ref() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static ULONG WINAPI release_last_cold(SharedPropertyGroupManagerObj *p)
    {
        bool dead = false;
        ULONG r = 0;
        {
            tt::SysvScopedLock lk(g_spm_singleton_mu);
            r = (ULONG)__atomic_sub_fetch(&p->refs_, 1, __ATOMIC_ACQ_REL);
            if (!r) {
                if (g_spm_singleton == p) g_spm_singleton = nullptr;
                dead = true;
            }
        }
        if (dead) delete p;
        return r;
    }
    ULONG WINAPI Release() override
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 1) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return (ULONG)(cur - 1);
        }
        return release_last_cold(this);
    }
    static const DispNameEntry *shmgr_names(size_t *n)
    {
        static const DispNameEntry kNames[] = {
            { "CreatePropertyGroup", 1 }, { "Group", 2 }, { "_NewEnum", -4 },
        };
        *n = 3; return kNames;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 1; return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        size_t cnt = 0; const DispNameEntry *t = shmgr_names(&cnt);
        return make_p123_typeinfo(i, ti, IID_ISharedPropertyGroupManager_, t, cnt, "ISharedPropertyGroupManager");
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        size_t cnt = 0; const DispNameEntry *t = shmgr_names(&cnt);
        return dispatch_get_ids(t, cnt, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD, DISPPARAMS *p, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        DISPPARAMS dp{};
        VARIANT args[4]{};
        if (!snapshot_dispparams(p, &dp, args, 4)) return E_INVALIDARG;
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) { VARIANT empty; tt_VariantInit(&empty); if (!tt_probe_poke_copy(res, &empty, sizeof(empty))) return E_POINTER; }
        tt::SelfPin pin(this);
        if (id == 1 && dp.cArgs >= 1 && dp.cArgs <= 4) {
            std::u16string s;
            if (variant_to_bstr(args[dp.cArgs - 1], &s) < 0) return DISP_E_TYPEMISMATCH;
            BSTR b = alloc_bstr_u16(s);
            LONG iso = 0, rel = 0;
            VARIANT_BOOL ex = VARIANT_FALSE;
            ISharedPropertyGroup_ *g = nullptr;
            HRESULT hr = CreatePropertyGroup(b, &iso, &rel, &ex, &g);
            tt_SysFreeString(b);
            if (hr >= 0 && dp.cArgs == 4) {
                tt::UnwindUndo grp_undo(g, [](void *u) { if (u) static_cast<ISharedPropertyGroup_ *>(u)->Release(); });
                write_out_bool(args[0], ex);
                grp_undo.end();
            }
            if (hr >= 0) { HRESULT phr = p123_publish_disp(res, g); if (phr < 0) return phr; } else if (g) g->Release();
            return hr;
        }
        if (id == 2 && dp.cArgs == 1) {
            std::u16string s; if (variant_to_bstr(args[0], &s) < 0) return DISP_E_TYPEMISMATCH;
            BSTR b = alloc_bstr_u16(s);
            ISharedPropertyGroup_ *g = nullptr;
            HRESULT hr = get_Group(b, &g);
            tt_SysFreeString(b);
            if (hr >= 0) { HRESULT phr = p123_publish_disp(res, g); if (phr < 0) return phr; } else if (g) g->Release();
            return hr;
        }
        if (id == -4) {
            IUnknown *e = nullptr;
            HRESULT hr = get__NewEnum(&e);
            if (hr >= 0) { HRESULT phr = p123_publish_unk(res, e); if (phr < 0) return phr; } else if (e) e->Release();
            return hr;
        }
        return DISP_E_MEMBERNOTFOUND;
    }

    HRESULT WINAPI CreatePropertyGroup(BSTR name, LONG *isolation, LONG *release,
                                       VARIANT_BOOL *exists, ISharedPropertyGroup_ **group) override
    {
        if (!group || !tt_mem_writable(group, sizeof(void *))) return E_POINTER;
        if (isolation && !tt_mem_writable(isolation, sizeof(LONG))) return E_POINTER;
        if (release && !tt_mem_writable(release, sizeof(LONG))) return E_POINTER;
        if (exists && !tt_mem_writable(exists, sizeof(VARIANT_BOOL))) return E_POINTER;
        *group = nullptr;
        if (exists) *exists = VARIANT_FALSE;
        if (!name) return E_INVALIDARG;
        std::u16string s;
        if (!safe_read_wstr(name, &s) || s.empty()) return E_INVALIDARG;

        SharedPropertyGroupObj *out = nullptr;
        bool existed = false;
        {
            tt::SysvScopedLock lk(g_spm_mu);
            auto &m = spm_map();
            auto it = m.find(s);
            if (it != m.end()) {
                existed = true;
                it->second->addref_internal();
                out = it->second;
            } else {
                auto *g = new (std::nothrow) SharedPropertyGroupObj();
                if (!g) return E_OUTOFMEMORY;
                g->addref_internal();
                m[s] = g;
                out = g;
            }
        }
        if (exists && existed && !p123_poke(exists, (VARIANT_BOOL)VARIANT_TRUE)) { out->Release(); return E_POINTER; }
        if (!p123_poke(group, static_cast<ISharedPropertyGroup_ *>(out))) {
            if (exists && existed) p123_poke(exists, (VARIANT_BOOL)VARIANT_FALSE);
            out->Release();
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI get_Group(BSTR name, ISharedPropertyGroup_ **group) override
    {
        if (!group || !tt_mem_writable(group, sizeof(void *))) return E_POINTER;
        *group = nullptr;
        if (!name) return E_INVALIDARG;
        std::u16string s;
        if (!safe_read_wstr(name, &s)) return E_INVALIDARG;
        SharedPropertyGroupObj *out = nullptr;
        {
            tt::SysvScopedLock lk(g_spm_mu);
            auto &m = spm_map();
            auto it = m.find(s);
            if (it == m.end()) return E_FAIL;
            it->second->addref_internal();
            out = it->second;
        }
        if (!p123_poke(group, static_cast<ISharedPropertyGroup_ *>(out))) { out->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI get__NewEnum(IUnknown **retval) override
    {
        if (!retval || !tt_mem_writable(retval, sizeof(void *))) return E_POINTER;
        *retval = nullptr;
        std::vector<std::u16string> names;
        {
            tt::SysvScopedLock lk(g_spm_mu);
            const auto &m = spm_map();
            if (!m.empty() && !tt::try_vec_grow(names, m.size())) return E_OUTOFMEMORY;
            for (const auto &kv : m) names.push_back(kv.first);
        }
        auto *en = new (std::nothrow) VariantEnumObj();
        if (!en) return E_OUTOFMEMORY;
        for (const auto &nm : names) en->push_bstr(nm);
        if (!p123_poke(retval, static_cast<IUnknown *>(en))) { en->Release(); return E_POINTER; }
        return S_OK;
    }
};

/* ==================================================================
 * GROUP 11: packager — Package (2 CLSIDs: Package + Package_Alt)
 * ================================================================== */

class PackageObj final : public IOleObject_ {
    struct PersistStgTearOff final : IPersistStorage_ {
        PackageObj *owner_;
        explicit PersistStgTearOff(PackageObj *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetClassID(GUID *pClassID) override
        {
            if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_POINTER;
            *pClassID = CLSID_Package_;
            return S_OK;
        }
        HRESULT WINAPI IsDirty() override { return S_FALSE; }
        HRESULT WINAPI InitNew(IUnknown *) override { return S_OK; }
        HRESULT WINAPI Load(IUnknown *pStg) override
        {
            if (!pStg) return E_INVALIDARG;
            if (!tt_probe_com_iface(pStg, 5, true)) return E_INVALIDARG;
            tt::SelfPin pin(owner_);
            auto *stg = reinterpret_cast<IStorage_Pkg_ *>(pStg);
            static const WCHAR kStreamName[] = { 1, 'O','l','e','1','0','N','a','t','i','v','e', 0 };
            struct PkgOpenStage {
                WCHAR name[16];
                void *stm_raw;
            };
            auto *os = (PkgOpenStage *)tt_heap_alloc(sizeof(PkgOpenStage), true);
            if (!os) return E_OUTOFMEMORY;
            memcpy(os->name, kStreamName, sizeof(kStreamName));
            HRESULT hr = E_FAIL;
            {
                tt::UnwindUndo os_undo(os, tt_heap_free);
                tt::AppCall app;
                hr = stg->OpenStream(os->name, nullptr, 0x10 /* STGM_READ | STGM_SHARE_EXCLUSIVE */, 0, &os->stm_raw);
            }
            void *stm_raw = os->stm_raw;
            tt_heap_free(os);
            if (hr < 0 || !stm_raw) return S_OK;
            if (!tt_probe_com_iface(stm_raw, 5, true)) { tt::com_release_safe(reinterpret_cast<IUnknown *>(stm_raw)); return E_INVALIDARG; }
            auto *stm = reinterpret_cast<ISequentialStream_ *>(stm_raw);
            tt::UnwindUndo stm_undo(static_cast<void *>(stm), [](void *p) { tt::com_release_safe(static_cast<ISequentialStream_ *>(p)); });
            struct PkgReadStage {
                uint8_t chunk[4096];
                ULONG got;
            };
            auto *rs = (PkgReadStage *)tt_heap_alloc(sizeof(PkgReadStage), true);
            if (!rs) { stm_undo.end(); tt::com_release_safe(stm); return E_OUTOFMEMORY; }
            tt::UnwindUndo rs_undo(rs, tt_heap_free);
            tt::Box<tt::TryBuf> buf_box;
            if (!buf_box) { rs_undo.end(); tt_heap_free(rs); stm_undo.end(); tt::com_release_safe(stm); return E_OUTOFMEMORY; }
            tt::TryBuf &buf = *buf_box;
            for (;;) {
                rs->got = 0;
                { tt::AppCall app; hr = stm->Read(rs->chunk, (ULONG)sizeof(rs->chunk), &rs->got); }
                if (hr < 0) { rs_undo.end(); tt_heap_free(rs); stm_undo.end(); tt::com_release_safe(stm); return hr; }
                ULONG got = rs->got;
                if (got > (ULONG)sizeof(rs->chunk)) got = (ULONG)sizeof(rs->chunk);
                if (got == 0) break;
                if (!buf.append(rs->chunk, got)) { rs_undo.end(); tt_heap_free(rs); stm_undo.end(); tt::com_release_safe(stm); return E_OUTOFMEMORY; }
                if (hr == S_FALSE) break;
            }
            rs_undo.end();
            tt_heap_free(rs);
            stm_undo.end();
            tt::com_release_safe(stm);

            /* Parse OLE 1.0 Native embedded file header with explicit bounds checks */
            const uint8_t *bdata = reinterpret_cast<const uint8_t *>(buf.data());
            size_t bsize = buf.size();
            size_t pos = 0;
            if (bsize < 6) return S_OK;
            pos += 4; /* total_size */
            uint16_t fmt = 0;
            memcpy(&fmt, bdata + pos, 2); pos += 2;
            if (fmt != 2) return S_OK;
            bool skip_oom = false;
            auto skip_cstr = [&](std::string *out_s) -> bool {
                size_t start = pos;
                while (pos < bsize && bdata[pos] != 0) pos++;
                if (pos >= bsize) return false;
                if (out_s) {
                    size_t slen = pos - start;
                    if (!tt::try_str_reserve(*out_s, slen)) {
                        skip_oom = true;
                        return false;
                    }
                    out_s->assign((const char *)bdata + start, slen);
                }
                pos++;
                return true;
            };
            std::string label, orig_name;
            if (!skip_cstr(&label) || !skip_cstr(&orig_name)) return skip_oom ? E_OUTOFMEMORY : S_OK;
            if (pos + 4 > bsize) return S_OK;
            pos += 2; /* flags1 */
            uint16_t type_id = 0;
            memcpy(&type_id, bdata + pos, 2); pos += 2;
            if (type_id != 3) return S_OK;
            if (pos + 4 > bsize) return S_OK;
            uint32_t ascii_len = 0;
            memcpy(&ascii_len, bdata + pos, 4); pos += 4;
            if (ascii_len > bsize - pos) return S_OK;
            std::string ascii_path;
            if (!tt::try_str_reserve(ascii_path, (size_t)ascii_len))
                return E_OUTOFMEMORY;
            ascii_path.assign((const char *)bdata + pos, ascii_len);
            ascii_path.resize(strnlen(ascii_path.data(), ascii_path.size())); /* stop at the first NUL */
            pos += ascii_len;
            if (pos + 4 > bsize) return S_OK;
            uint32_t payload_len = 0;
            memcpy(&payload_len, bdata + pos, 4); pos += 4;
            if (payload_len > bsize - pos) return S_OK;
            const uint8_t *payload = bdata + pos;
            pos += payload_len;

            /* Optional extended Unicode filename */
            std::u16string wpath;
            if (pos + 4 <= bsize) {
                uint32_t wchars = 0;
                memcpy(&wchars, bdata + pos, 4); pos += 4;
                size_t wbytes = 0;
                if (tt::checked_mul((size_t)wchars, (size_t)2, &wbytes) && wbytes <= bsize - pos) {
                    if (!tt::try_str_reserve(wpath, (size_t)wchars))
                        return E_OUTOFMEMORY;
                    wpath.resize(wchars);
                    if (wbytes) memcpy(&wpath[0], bdata + pos, wbytes);
                    size_t z = wpath.find(u'\0'); /* stop at the first NUL: no truncation inside CreateFileW */
                    if (z != std::u16string::npos) wpath.resize(z);
                }
            }
            if (wpath.empty()) {
                const std::string &src = !ascii_path.empty() ? ascii_path : orig_name;
                for (unsigned char ch : src) wpath.push_back((char16_t)ch);
            }
            /* Extract safe basename (no directory traversal) */
            size_t slash = wpath.find_last_of(u"\\/");
            std::u16string base = (slash == std::u16string::npos) ? wpath : wpath.substr(slash + 1);
            if (base.empty() || base == u"." || base == u"..") return S_OK;
            for (char16_t ch : base) {
                if (ch < 0x20 || ch == u':' || ch == u'<' || ch == u'>' || ch == u'"' ||
                    ch == u'|' || ch == u'?' || ch == u'*')
                    return S_OK;
            }

            auto get_tmp = reinterpret_cast<DWORD (WINAPI *)(DWORD, WCHAR *)>(P123_API("kernel32", "GetTempPathW"));
            auto create_f = reinterpret_cast<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>(P123_API("kernel32", "CreateFileW"));
            auto close_h = reinterpret_cast<BOOL (WINAPI *)(HANDLE)>(P123_API("kernel32", "CloseHandle"));
            auto del_f = reinterpret_cast<BOOL (WINAPI *)(const WCHAR *)>(P123_API("kernel32", "DeleteFileW"));
            if (get_tmp && create_f && close_h && del_f) {
                WCHAR sbo[512] = {};
                WCHAR *tp = sbo;
                std::vector<WCHAR> heap_tp;
                DWORD cap = 512;
                DWORD n = get_tmp(cap, tp);
                while (n >= cap) {
                    if (n == UINT32_MAX) { n = 0; break; }
                    size_t want = (size_t)n + 1u;
                    if (!tt::try_vec_grow(heap_tp, want)) { n = 0; break; }
                    heap_tp.resize(want);
                    tp = heap_tp.data();
                    cap = (DWORD)want;
                    n = get_tmp(cap, tp);
                }
                if (n > 0 && n < cap) {
                    std::u16string full;
                    if (!tt::try_str_reserve(full, (size_t)n + 1u + base.size())) return E_OUTOFMEMORY;
                    full.assign((const char16_t *)tp, n);
                    if (full.back() != u'\\') full += u'\\';
                    full += base;
                    HANDLE hf = create_f((const WCHAR *)full.c_str(), 0x40000000u /* GENERIC_WRITE */, 0, nullptr,
                                         2 /* CREATE_ALWAYS */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
                    if (hf && hf != (HANDLE)(intptr_t)-1) {
                        uint32_t done = 0;
                        while (done < payload_len) { /* WriteFile may write partially */
                            DWORD wr = 0;
                            if (!tt_file_write_host(hf, payload + done, payload_len - done, &wr) || wr == 0) break;
                            done += wr;
                        }
                        close_h(hf);
                        if (done != payload_len) { del_f((const WCHAR *)full.c_str()); return S_OK; }
                        std::u16string old;
                        {
                            tt::SysvScopedLock lk(owner_->mu_);
                            old.swap(owner_->temp_file_);
                            owner_->temp_file_ = full;
                        }
                        if (!old.empty() && old != full) del_f((const WCHAR *)old.c_str()); /* repeated Load */
                    }
                }
            }
            return S_OK;
        }
        HRESULT WINAPI Save(IUnknown *, BOOL) override { return S_OK; }
        HRESULT WINAPI SaveCompleted(IUnknown *) override { return S_OK; }
        HRESULT WINAPI HandsOffStorage() override { return S_OK; }
    };

    struct PersistFileTearOff final : IPersistFile_ {
        PackageObj *owner_;
        explicit PersistFileTearOff(PackageObj *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetClassID(GUID *pClassID) override
        {
            if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_POINTER;
            *pClassID = CLSID_Package_;
            return S_OK;
        }
        HRESULT WINAPI IsDirty() override { return S_FALSE; }
        HRESULT WINAPI Load(const WCHAR *pszFileName, DWORD) override
        {
            if (!pszFileName) return E_INVALIDARG;
            std::u16string s;
            if (!safe_read_wstr(pszFileName, &s)) return E_INVALIDARG;
            tt::SysvScopedLock lk(owner_->mu_);
            owner_->filename_ = std::move(s);
            return S_OK;
        }
        HRESULT WINAPI Save(const WCHAR *pszFileName, BOOL fRemember) override
        {
            if (pszFileName) {
                std::u16string s;
                if (!safe_read_wstr(pszFileName, &s)) return E_INVALIDARG;
                if (fRemember) { tt::SysvScopedLock lk(owner_->mu_); owner_->filename_ = std::move(s); }
            }
            return S_OK;
        }
        HRESULT WINAPI SaveCompleted(const WCHAR *) override { return S_OK; }
        HRESULT WINAPI GetCurFile(WCHAR **ppszFileName) override
        {
            if (!ppszFileName || !tt_mem_writable(ppszFileName, sizeof(WCHAR *))) return E_POINTER;
            std::u16string s;
            { tt::SysvScopedLock lk(owner_->mu_); s = owner_->filename_; }
            return p123_poke_comem(ppszFileName, alloc_co_wstr(s));
        }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    PersistStgTearOff pstg_;
    PersistFileTearOff pfile_;
    GuestRef<IUnknown> *site_ = nullptr;
    std::u16string filename_;
    std::u16string temp_file_;
    GuestRef<IOleAdviseHolder_p123_> *adv_holder_ = nullptr;
    SIZEL_p123_ extent_ = { 0, 0 };
    bool has_extent_ = false;

    GuestRef<IOleAdviseHolder_p123_> *get_adv_holder(bool create)
    {
        GuestRef<IOleAdviseHolder_p123_> *b = nullptr;
        { tt::SysvScopedLock lk(mu_); b = adv_holder_; if (b) b->grab(); }
        if (b || !create) return b;
        IOleAdviseHolder_p123_ *raw = nullptr;
        auto fn = reinterpret_cast<HRESULT (WINAPI *)(IOleAdviseHolder_p123_ **)>(P123_API("ole32", "CreateOleAdviseHolder"));
        if (!fn || fn(&raw) < 0 || !raw) return nullptr;
        auto *nb = new (std::nothrow) GuestRef<IOleAdviseHolder_p123_>(raw);
        if (!nb) { raw->Release(); return nullptr; }
        GuestRef<IOleAdviseHolder_p123_> *discard = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            if (adv_holder_) { discard = nb; b = adv_holder_; b->grab(); }
            else { adv_holder_ = nb; b = nb; b->grab(); }
        }
        if (discard) discard->drop();
        return b;
    }
public:
    PackageObj() : pstg_(this), pfile_(this) {}
    ~PackageObj()
    {
        if (!temp_file_.empty()) {
            auto del_f = reinterpret_cast<BOOL (WINAPI *)(const WCHAR *)>(P123_API("kernel32", "DeleteFileW"));
            if (del_f) del_f((const WCHAR *)temp_file_.c_str());
        }
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<PackageObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->adv_holder_ || self->site_) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *a = self->adv_holder_) { self->adv_holder_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); a->drop(); }
            if (auto *s = self->site_) { self->site_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); s->drop(); }
            retry.end();
        }
        delete self;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown || *piid == IID_IOleObject_) {
            AddRef(); *out = static_cast<IOleObject_ *>(this); return S_OK;
        }
        if (*piid == IID_IPersist_ || *piid == IID_IPersistStorage_) {
            AddRef(); *out = static_cast<IPersistStorage_ *>(&pstg_); return S_OK;
        }
        if (*piid == IID_IPersistFile_) {
            AddRef(); *out = static_cast<IPersistFile_ *>(&pfile_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI SetClientSite(IUnknown *s) override
    {
        if (s && !tt_probe_com_iface(s, 3, true)) return E_INVALIDARG;
        tt::SelfPin pin(this);
        GuestRef<IUnknown> *nb = nullptr;
        if (s) {
            { tt::AppCall app; s->AddRef(); }
            nb = new (std::nothrow) GuestRef<IUnknown>(s);
            if (!nb) { tt::com_release_safe(s); return E_OUTOFMEMORY; }
        }
        GuestRef<IUnknown> *old = nullptr;
        { tt::SysvScopedLock lk(mu_); old = site_; site_ = nb; }
        if (old) old->drop();
        return S_OK;
    }
    HRESULT WINAPI GetClientSite(IUnknown **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        *pp = nullptr;
        GuestRef<IUnknown> *b = nullptr;
        { tt::SysvScopedLock lk(mu_); b = site_; if (b) b->grab(); }
        if (b) {
            GuestRefPin b_pin(b);
            { tt::AppCall app; b->ptr_->AddRef(); }
            if (!p123_poke(pp, b->ptr_)) { tt::com_release_safe(b->ptr_); return E_POINTER; }
        }
        return S_OK;
    }
    HRESULT WINAPI SetHostNames(const WCHAR *, const WCHAR *) override { return S_OK; }
    HRESULT WINAPI Close(DWORD) override { return SetClientSite(nullptr); }
    HRESULT WINAPI SetMoniker(DWORD, IUnknown *) override { return S_OK; }
    HRESULT WINAPI GetMoniker(DWORD dwAssign, DWORD dwWhichMoniker, IUnknown **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        *pp = nullptr;
        GuestRef<IUnknown> *b = nullptr;
        { tt::SysvScopedLock lk(mu_); b = site_; if (b) b->grab(); }
        if (!b) return OLE_E_CANT_GETMONIKER_;
        IOleClientSite_p123_ *cs = nullptr;
        HRESULT hr = E_NOINTERFACE;
        {
            GuestRefPin b_pin(b);
            hr = p123_qi_guest(b->ptr_, IID_IOleClientSite_, &cs);
        }
        if (hr < 0 || !cs) return OLE_E_CANT_GETMONIKER_;
        if (!tt_probe_com_slots(cs, {4})) {
            tt::com_release_safe(cs);
            return OLE_E_CANT_GETMONIKER_;
        }
        tt::UnwindUndo cs_undo(cs, [](void *p) { tt::com_release_safe(static_cast<IOleClientSite_p123_ *>(p)); });
        { tt::AppCall app; hr = cs->GetMoniker(dwAssign, dwWhichMoniker, pp); }
        cs_undo.end();
        tt::com_release_safe(cs);
        return hr;
    }
    HRESULT WINAPI InitFromData(IUnknown *pDataObject, BOOL, DWORD) override
    {
        if (pDataObject && !tt_probe_com_iface(pDataObject, 3, true)) return E_INVALIDARG;
        return S_FALSE;
    }
    HRESULT WINAPI GetClipboardData(DWORD, IUnknown **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        *pp = nullptr; return OLE_E_NOTRUNNING_;
    }
    HRESULT WINAPI DoVerb(LONG, void *, IUnknown *, LONG, HWND, const void *) override { return S_OK; }
    HRESULT WINAPI EnumVerbs(void **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        *pp = nullptr;
        auto fn = reinterpret_cast<HRESULT (WINAPI *)(const GUID *, void **)>(P123_API("ole32", "OleRegEnumVerbs"));
        return fn ? fn(&CLSID_Package_, pp) : E_UNEXPECTED_;
    }
    HRESULT WINAPI Update() override { return S_OK; }
    HRESULT WINAPI IsUpToDate() override { return S_OK; }
    HRESULT WINAPI GetUserClassID(GUID *pClsid) override
    {
        if (!pClsid || !tt_mem_writable(pClsid, sizeof(GUID))) return E_POINTER;
        *pClsid = CLSID_Package_;
        return S_OK;
    }
    HRESULT WINAPI GetUserType(DWORD, WCHAR **pszUserType) override
    {
        if (!pszUserType || !tt_mem_writable(pszUserType, sizeof(WCHAR *))) return E_POINTER;
        return p123_poke_comem(pszUserType, alloc_co_wstr(u"Package"));
    }
    HRESULT WINAPI SetExtent(DWORD, void *psizel) override
    {
        if (!psizel || !tt_mem_readable(psizel, sizeof(SIZEL_p123_))) return E_INVALIDARG;
        SIZEL_p123_ sz{};
        memcpy(&sz, psizel, sizeof(SIZEL_p123_));
        tt::ScopedLock lk(mu_);
        extent_ = sz;
        has_extent_ = true;
        return S_OK;
    }
    HRESULT WINAPI GetExtent(DWORD, void *psizel) override
    {
        if (!psizel || !tt_mem_writable(psizel, sizeof(SIZEL_p123_))) return E_POINTER;
        SIZEL_p123_ sz = { 0, 0 };
        bool has = false;
        { tt::ScopedLock lk(mu_); has = has_extent_; sz = extent_; }
        if (!has) return OLE_E_BLANK_;
        memcpy(psizel, &sz, sizeof(SIZEL_p123_));
        return S_OK;
    }
    HRESULT WINAPI Advise(IUnknown *pAdvSink, DWORD *pdwConnection) override
    {
        if (!pdwConnection || !tt_mem_writable(pdwConnection, sizeof(DWORD))) return E_POINTER;
        *pdwConnection = 0;
        if (!pAdvSink || !tt_probe_com_iface(pAdvSink, 3, true)) return E_INVALIDARG;
        GuestRef<IOleAdviseHolder_p123_> *h = get_adv_holder(true);
        if (!h) return E_OUTOFMEMORY;
        GuestRefPin h_pin(h);
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = h->ptr_->Advise(pAdvSink, pdwConnection); }
        return hr;
    }
    HRESULT WINAPI Unadvise(DWORD dwConnection) override
    {
        GuestRef<IOleAdviseHolder_p123_> *h = get_adv_holder(false);
        if (!h) return (HRESULT)0x80040004 /* OLE_E_NOCONNECTION */;
        GuestRefPin h_pin(h);
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = h->ptr_->Unadvise(dwConnection); }
        return hr;
    }
    HRESULT WINAPI EnumAdvise(void **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        *pp = nullptr;
        GuestRef<IOleAdviseHolder_p123_> *h = get_adv_holder(true);
        if (!h) return E_OUTOFMEMORY;
        GuestRefPin h_pin(h);
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = h->ptr_->EnumAdvise(pp); }
        return hr;
    }
    HRESULT WINAPI GetMiscStatus(DWORD, DWORD *pdwStatus) override
    {
        if (!pdwStatus || !tt_mem_writable(pdwStatus, sizeof(DWORD))) return E_INVALIDARG;
        *pdwStatus = 2 /* OLEMISC_ONLYICONIC */;
        return S_OK;
    }
    HRESULT WINAPI SetColorScheme(void *pLogpal) override
    {
        if (!pLogpal || !tt_mem_readable(pLogpal, 4)) return E_INVALIDARG;
        return S_OK;
    }
};

/* ================================================================== Per-DLL DllGetClassObject helper */

static HRESULT dll_get_class_object_checked(const GUID *const *list, size_t n,
                                            const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    for (size_t i = 0; i < n; i++) {
        if (*rclsid == *list[i]) return tt_com_builtin_class_object(*rclsid, *riid, ppv);
    }
    return CLASS_E_CLASSNOTAVAILABLE_;
}

} // namespace tt_p123_com

/* Hook for src/dplay.cpp (dpnet!DirectPlay8Create & dpnet!DllGetClassObject) */
HRESULT tt_p123_create_dp8_threadpool(const GUID &iid, void **out)
{
    return tt_p123_com::create_simple<tt_p123_com::DirectPlay8ThreadPoolObj>(iid, out);
}

/* ================================================================== Register ALL 29 COM classes */

using namespace tt_p123_com;

/* 1. ddrawex (1) */
TT_COM_CLASS(ddrawex_DirectDrawFactory,          CLSID_DirectDrawFactory_,          create_simple<DirectDrawFactoryObj>);

/* 2. winhttp (1) */
TT_COM_CLASS(winhttp_WinHttpRequest,             CLSID_WinHttpRequest_,             create_simple<WinHttpRequestObj>);

/* 3. dpnet (1) */
TT_COM_CLASS(dpnet_DirectPlay8ThreadPool,        CLSID_DirectPlay8ThreadPool_,      create_simple<DirectPlay8ThreadPoolObj>);

/* 4. msxml (1) */
TT_COM_CLASS(msxml_XMLDocument,                  CLSID_XMLDocument_,                create_simple<XmlDocumentObj>);

/* 5. msi (4) */
TT_COM_CLASS(msi_MsiInstaller,                   CLSID_MsiInstaller_,               create_simple<MsiInstallerObj>);
TT_COM_CLASS(msi_MsiServer,                      CLSID_MsiServer_,                  create_msi_server);
TT_COM_CLASS(msi_MsiServerMessage,               CLSID_MsiServerMessage_,           create_msi_message);
TT_COM_CLASS(msi_MsiServerX3,                    CLSID_MsiServerX3_,                create_msi_server);

/* 6. activeds (3) */
TT_COM_CLASS(activeds_DNWithBinary,              CLSID_DNWithBinary_,               create_simple<DNWithBinaryObj>);
TT_COM_CLASS(activeds_DNWithString,              CLSID_DNWithString_,               create_simple<DNWithStringObj>);
static HRESULT create_pathname(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    constexpr size_t pn_probe = sizeof(PathnameObj) + 512u + 32u * sizeof(void *);
    PathnameObj *obj = tt::try_alloc_probe(pn_probe) ? new (std::nothrow) PathnameObj() : nullptr;
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}
TT_COM_CLASS(activeds_Pathname,                  CLSID_Pathname_,                   create_pathname);

/* 7. adsldp (3) */
TT_COM_CLASS(adsldp_ADSystemInfo,                CLSID_ADSystemInfo_,               create_simple<ADSystemInfoObj>);
TT_COM_CLASS(adsldp_ADs,                         CLSID_ADs_,                        create_simple<ADsNamespaceObj>);
TT_COM_CLASS(adsldp_LDAP,                        CLSID_LDAP_,                       create_simple<LdapParseObj>);

/* 8. ole32 (5) */
TT_COM_CLASS(ole32_DfMarshal,                    CLSID_DfMarshal_,                  create_df_marshal);
TT_COM_CLASS(ole32_PackagerMoniker,              CLSID_PackagerMoniker_,            create_simple<PackagerMonikerObj>);
TT_COM_CLASS(ole32_Picture_Dib,                  CLSID_Picture_Dib_,                create_static_picture<&CLSID_Picture_Dib_>);
TT_COM_CLASS(ole32_Picture_Metafile,             CLSID_Picture_Metafile_,           create_static_picture<&CLSID_Picture_Metafile_>);
TT_COM_CLASS(ole32_StdOleLink,                   CLSID_StdOleLink_,                 create_simple<StdOleLinkObj>);

/* 9. oleaut32 (6) */
static HRESULT create_record_info_factory(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    auto *obj = new (std::nothrow) OleAutPSFactoryObj(true);
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}
TT_COM_CLASS(oleaut32_CLSID_RecordInfo,          CLSID_RecordInfo_,                 create_record_info_factory);
TT_COM_CLASS(oleaut32_OldFont,                   CLSID_OldFont_,                    create_old_font);
TT_COM_CLASS(oleaut32_PSEnumVariant,             CLSID_PSEnumVariant_,              create_simple<OleAutPSFactoryObj>);
TT_COM_CLASS(oleaut32_PSTypeComp,                CLSID_PSTypeComp_,                 create_simple<OleAutPSFactoryObj>);
TT_COM_CLASS(oleaut32_PSTypeInfo,                CLSID_PSTypeInfo_,                 create_simple<OleAutPSFactoryObj>);
TT_COM_CLASS(oleaut32_PSTypeLib,                 CLSID_PSTypeLib_,                  create_simple<OleAutPSFactoryObj>);

/* 10. comsvcs (3) */
static HRESULT create_dispenser_manager(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    DispenserManagerObj *obj = nullptr;
    {
        tt::SysvScopedLock lk(g_dm_singleton_mu);
        if (g_dm_singleton) { obj = g_dm_singleton; obj->grab_ref(); }
        else { obj = new (std::nothrow) DispenserManagerObj(); if (!obj) return E_OUTOFMEMORY; g_dm_singleton = obj; }
    }
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}
static HRESULT create_spm_manager(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    SharedPropertyGroupManagerObj *obj = nullptr;
    {
        tt::SysvScopedLock lk(g_spm_singleton_mu);
        if (g_spm_singleton) { obj = g_spm_singleton; obj->grab_ref(); }
        else { obj = new (std::nothrow) SharedPropertyGroupManagerObj(); if (!obj) return E_OUTOFMEMORY; g_spm_singleton = obj; }
    }
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}
TT_COM_CLASS(comsvcs_DispenserManager,           CLSID_DispenserManager_,           create_dispenser_manager);
TT_COM_CLASS(comsvcs_NewMoniker,                 CLSID_NewMoniker_,                 create_simple<NewMonikerObj>);
TT_COM_CLASS(comsvcs_SharedPropertyGroupManager, CLSID_SharedPropertyGroupManager_, create_spm_manager);

/* 11. packager (2) */
TT_COM_CLASS(packager_Package,                   CLSID_Package_,                    create_simple<PackageObj>);
TT_COM_CLASS(packager_PackageAlt,                CLSID_Package_Alt_,                create_simple<PackageObj>);

/* ---- Register ProgIDs ---- */

__attribute__((constructor))
static void register_p123_progids(void)
{
    tt_com_register_progid("WinHttp.WinHttpRequest.5.1",       &CLSID_WinHttpRequest_);
    tt_com_register_progid("WinHttp.WinHttpRequest",           &CLSID_WinHttpRequest_);
    tt_com_register_progid("msxml",                            &CLSID_XMLDocument_);
    tt_com_register_progid("WindowsInstaller.Installer",       &CLSID_MsiInstaller_);
    tt_com_register_progid("IMsiServer",                       &CLSID_MsiServer_);
    tt_com_register_progid("WindowsInstaller.Message",         &CLSID_MsiServerMessage_);
    tt_com_register_progid("DNWithBinary",                     &CLSID_DNWithBinary_);
    tt_com_register_progid("DNWithString",                     &CLSID_DNWithString_);
    tt_com_register_progid("Pathname",                         &CLSID_Pathname_);
    tt_com_register_progid("ADSystemInfo",                     &CLSID_ADSystemInfo_);
    tt_com_register_progid("LDAPNamespace",                    &CLSID_ADs_);
    tt_com_register_progid("LDAP",                             &CLSID_LDAP_);
    tt_com_register_progid("StaticDib",                        &CLSID_Picture_Dib_);
    tt_com_register_progid("StaticMetafile",                   &CLSID_Picture_Metafile_);
    tt_com_register_progid("OldFont",                          &CLSID_OldFont_);
    tt_com_register_progid("new",                              &CLSID_NewMoniker_);
    tt_com_register_class_object(&CLSID_NewMoniker_, create_new_moniker_class_obj);
    tt_com_register_progid("MTxSpm.SharedPropertyGroupManager.1", &CLSID_SharedPropertyGroupManager_);
    tt_com_register_progid("MTxSpm.SharedPropertyGroupManager",   &CLSID_SharedPropertyGroupManager_);
    tt_com_register_progid("Package",                          &CLSID_Package_);
}

/* ================================================================== Per-DLL COM Entry Points */

static WINAPI HRESULT tt_p123_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_p123_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_p123_DllUnregisterServer(void) { return S_OK; }

namespace tt_p123_com {
class DirectDrawClassFactory final : public IClassFactory_ {
    LONG refs_ = 1;   /* static singleton: DLL holds reference 1 */
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_single(this, tt_refiid_ptr(iid), out, { &IID_IClassFactory_ });
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (r > 1 && !__atomic_compare_exchange_n(&refs_, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
        return (ULONG)(r > 1 ? r - 1 : 1);
    }
    HRESULT WINAPI CreateInstance(IUnknown *outer, const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        return create_simple<DirectDrawFactoryObj>(*piid, out);
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};
} // namespace tt_p123_com

static WINAPI HRESULT tt_ddrawex_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    if (!clsid || !iid || !tt_mem_readable(clsid, sizeof(GUID)) || !tt_mem_readable(iid, sizeof(GUID)))
        return E_INVALIDARG;
    if (!(*clsid == CLSID_DirectDrawFactory_)) return CLASS_E_CLASSNOTAVAILABLE_;
    static tt_p123_com::DirectDrawClassFactory g_ddrawex_cf;
    return g_ddrawex_cf.QueryInterface(*iid, out);
}

static WINAPI HRESULT tt_winhttp_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const GUID *const kList[] = { &CLSID_WinHttpRequest_ };
    return dll_get_class_object_checked(kList, 1, clsid, iid, out);
}

static WINAPI HRESULT tt_msxml_old_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const GUID *const kList[] = { &CLSID_XMLDocument_ };
    return dll_get_class_object_checked(kList, 1, clsid, iid, out);
}

static WINAPI HRESULT tt_msi_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const GUID *const kList[] = {
        &CLSID_MsiInstaller_, &CLSID_MsiServer_, &CLSID_MsiServerMessage_, &CLSID_MsiServerX3_,
    };
    return dll_get_class_object_checked(kList, 4, clsid, iid, out);
}

static WINAPI HRESULT tt_activeds_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const GUID *const kList[] = { &CLSID_DNWithBinary_, &CLSID_DNWithString_, &CLSID_Pathname_ };
    return dll_get_class_object_checked(kList, 3, clsid, iid, out);
}

static WINAPI HRESULT tt_adsldp_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const GUID *const kList[] = { &CLSID_ADSystemInfo_, &CLSID_ADs_, &CLSID_LDAP_ };
    return dll_get_class_object_checked(kList, 3, clsid, iid, out);
}

static WINAPI HRESULT tt_ole32_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const GUID *const kList[] = {
        &CLSID_DfMarshal_, &CLSID_PackagerMoniker_, &CLSID_Picture_Dib_, &CLSID_Picture_Metafile_, &CLSID_StdOleLink_,
        &CLSID_InProcFreeMarshaler_Ref_,
        &CLSID_FileMoniker_Ref_, &CLSID_ItemMoniker_Ref_, &CLSID_AntiMoniker_Ref_, &CLSID_CompositeMoniker_Ref_,
        &CLSID_PointerMoniker_Ref_, &CLSID_ClassMoniker_Ref_, &CLSID_ObjrefMoniker_Ref_,
        &CLSID_StdGlobalInterfaceTable_Ref_, &CLSID_ManualResetEvent_Ref_, &CLSID_GlobalOptions_Ref_,
    };
    return dll_get_class_object_checked(kList, sizeof(kList) / sizeof(kList[0]), clsid, iid, out);
}

static WINAPI HRESULT tt_oleaut32_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const GUID *const kList[] = {
        &CLSID_RecordInfo_, &CLSID_OldFont_, &CLSID_PSEnumVariant_,
        &CLSID_PSTypeComp_, &CLSID_PSTypeInfo_, &CLSID_PSTypeLib_,
        &CLSID_PSDispatch_Ref_, &CLSID_PSOAInterface_Ref_,
    };
    return dll_get_class_object_checked(kList, sizeof(kList) / sizeof(kList[0]), clsid, iid, out);
}

static WINAPI HRESULT tt_comsvcs_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const GUID *const kList[] = {
        &CLSID_DispenserManager_, &CLSID_NewMoniker_, &CLSID_SharedPropertyGroupManager_,
    };
    return dll_get_class_object_checked(kList, 3, clsid, iid, out);
}

static WINAPI HRESULT tt_packager_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const GUID *const kList[] = { &CLSID_Package_, &CLSID_Package_Alt_ };
    return dll_get_class_object_checked(kList, 2, clsid, iid, out);
}

/* ================================================================== Per-DLL Export Tables */

TT_EXPORTS("ddrawex", ddrawex_com489,
    { "DllCanUnloadNow",     (void *)tt_p123_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_ddrawex_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p123_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p123_DllUnregisterServer })

TT_EXPORTS("winhttp", winhttp_com489,
    { "DllCanUnloadNow",     (void *)tt_p123_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_winhttp_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p123_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p123_DllUnregisterServer })

TT_EXPORTS("msxml", msxml_com489,
    { "DllCanUnloadNow",     (void *)tt_p123_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_msxml_old_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p123_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p123_DllUnregisterServer })

TT_EXPORTS("msi", msi_com489,
    { "DllCanUnloadNow",     (void *)tt_p123_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_msi_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p123_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p123_DllUnregisterServer })

TT_EXPORTS("activeds", activeds_com489,
    { "DllCanUnloadNow",     (void *)tt_p123_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_activeds_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p123_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p123_DllUnregisterServer })

TT_EXPORTS("adsldp", adsldp_com489,
    { "DllCanUnloadNow",     (void *)tt_p123_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_adsldp_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p123_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p123_DllUnregisterServer })

/* Wine ole32.spec exports DllGetClassObject, DllRegisterServer, DllUnregisterServer (no DllCanUnloadNow) */
TT_EXPORTS("ole32", ole32_com489,
    { "DllGetClassObject",   (void *)tt_ole32_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p123_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p123_DllUnregisterServer })

TT_EXPORTS("oleaut32", oleaut32_com489,
    { "DllCanUnloadNow",     (void *)tt_p123_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_oleaut32_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p123_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p123_DllUnregisterServer })

TT_EXPORTS("comsvcs", comsvcs_com489,
    { "DllCanUnloadNow",     (void *)tt_p123_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_comsvcs_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p123_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p123_DllUnregisterServer })

TT_EXPORTS("packager", packager_com489,
    { "DllCanUnloadNow",     (void *)tt_p123_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_packager_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p123_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p123_DllUnregisterServer })
