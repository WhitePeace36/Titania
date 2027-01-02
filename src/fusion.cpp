/*
 * fusion.dll: .NET Framework Global Assembly Cache (GAC) APIs & COM interfaces.
 *
 * Provides GetCachePath, ClearDownloadCache, InitializeFusion, CopyPDBs,
 * CreateInstallReferenceEnum (IInstallReferenceEnum / IInstallReferenceItem),
 * CreateApplicationContext (IApplicationContext), CreateAssemblyNameObject
 * (IAssemblyName), CreateAssemblyCache (IAssemblyCache / IAssemblyCacheItem),
 * and CreateAssemblyEnum (IAssemblyEnum), plus the .NET 2.0-era exports Windows' .NET 4 keeps as
 * constant answers (CreateHistoryReader, GetHistoryFileDirectory, LookupHistoryAssembly,
 * InstallCustomModule, NukeDownloadedCache).
 */
#include "titania.h"

#define FUSION_BUILTIN(dll, name) ({ \
    static void *tt_cached_slot_ = nullptr; \
    tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); \
})
#include "istream.h"
#include "util/try_alloc.h"
#include "util/call_refs.h"
#include "util/code_ptr.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/dir_rm.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/istream_read.h"
#include "util/keep_errno.h"
#include "util/live_com.h"
#include "util/pe_view.h"
#include "util/reg_list.h"
#include "util/str_conv.h"
#include "util/stream_copy.h"
#include "util/unwind_undo.h"
#include "com.h"
#include "util/sysv_lock.h"
#include <openssl/evp.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <atomic>
#include <new>
#include <string>
#include <unordered_set>
#include <vector>

/* ------------------------------------------------------------------ ABI structs & constants */

enum ASM_CACHE_FLAGS_ : DWORD {
    ASM_CACHE_ZAP_      = 0x01,
    ASM_CACHE_GAC_      = 0x02,
    ASM_CACHE_DOWNLOAD_ = 0x04,
    ASM_CACHE_ROOT_     = 0x08,
    ASM_CACHE_ROOT_EX_  = 0x80,
};

enum PEKIND_ : DWORD {
    peNone_    = 0,
    peMSIL_    = 1,
    peI386_    = 2,
    peIA64_    = 3,
    peAMD64_   = 4,
    peARM_     = 5,
    peInvalid_ = 0xffffffffu,
};

enum CREATE_ASM_NAME_OBJ_FLAGS_ : DWORD {
    CANOF_PARSE_DISPLAY_NAME_         = 0x1,
    CANOF_SET_DEFAULT_VALUES_         = 0x2,
    CANOF_VERIFY_FRIEND_ASSEMBLYNAME_ = 0x4,
};

enum ASM_NAME_ : DWORD {
    ASM_NAME_PUBLIC_KEY_ = 0,
    ASM_NAME_PUBLIC_KEY_TOKEN_,
    ASM_NAME_HASH_VALUE_,
    ASM_NAME_NAME_,
    ASM_NAME_MAJOR_VERSION_,
    ASM_NAME_MINOR_VERSION_,
    ASM_NAME_BUILD_NUMBER_,
    ASM_NAME_REVISION_NUMBER_,
    ASM_NAME_CULTURE_,
    ASM_NAME_PROCESSOR_ID_ARRAY_,
    ASM_NAME_OSINFO_ARRAY_,
    ASM_NAME_HASH_ALGID_,
    ASM_NAME_ALIAS_,
    ASM_NAME_CODEBASE_URL_,
    ASM_NAME_CODEBASE_LASTMOD_,
    ASM_NAME_NULL_PUBLIC_KEY_,
    ASM_NAME_NULL_PUBLIC_KEY_TOKEN_,
    ASM_NAME_CUSTOM_,
    ASM_NAME_NULL_CUSTOM_,
    ASM_NAME_MVID_,
    ASM_NAME_FILE_MAJOR_VERSION_,
    ASM_NAME_FILE_MINOR_VERSION_,
    ASM_NAME_FILE_BUILD_NUMBER_,
    ASM_NAME_FILE_REVISION_NUMBER_,
    ASM_NAME_RETARGET_,
    ASM_NAME_SIGNATURE_BLOB_,
    ASM_NAME_CONFIG_MASK_,
    ASM_NAME_ARCHITECTURE_,
    ASM_NAME_MAX_PARAMS_
};

enum ASM_DISPLAY_FLAGS_ : DWORD {
    ASM_DISPLAYF_VERSION_               = 0x001,
    ASM_DISPLAYF_CULTURE_               = 0x002,
    ASM_DISPLAYF_PUBLIC_KEY_TOKEN_      = 0x004,
    ASM_DISPLAYF_PUBLIC_KEY_            = 0x008,
    ASM_DISPLAYF_CUSTOM_                = 0x010,
    ASM_DISPLAYF_PROCESSORARCHITECTURE_ = 0x020,
    ASM_DISPLAYF_LANGUAGEID_            = 0x040,
    ASM_DISPLAYF_RETARGET_              = 0x080,
    ASM_DISPLAYF_CONFIG_MASK_           = 0x100,
    ASM_DISPLAYF_MVID_                  = 0x200,
    ASM_DISPLAYF_FULL_                  = ASM_DISPLAYF_VERSION_ | ASM_DISPLAYF_CULTURE_ |
                                          ASM_DISPLAYF_PUBLIC_KEY_TOKEN_ | ASM_DISPLAYF_RETARGET_ |
                                          ASM_DISPLAYF_PROCESSORARCHITECTURE_,
};

enum ASM_CMP_FLAGS_ : DWORD {
    ASM_CMPF_NAME_            = 0x0001,
    ASM_CMPF_MAJOR_VERSION_   = 0x0002,
    ASM_CMPF_MINOR_VERSION_   = 0x0004,
    ASM_CMPF_BUILD_NUMBER_    = 0x0008,
    ASM_CMPF_REVISION_NUMBER_ = 0x0010,
    ASM_CMPF_VERSION_         = 0x001E,
    ASM_CMPF_PUBLIC_KEY_TOKEN_= 0x0020,
    ASM_CMPF_CULTURE_         = 0x0040,
    ASM_CMPF_CUSTOM_          = 0x0080,
    ASM_CMPF_DEFAULT_         = 0x0100,
    ASM_CMPF_RETARGET_        = 0x0200,
    ASM_CMPF_ARCHITECTURE_    = 0x0400,
    ASM_CMPF_CONFIG_MASK_     = 0x0800,
    ASM_CMPF_MVID_            = 0x1000,
    ASM_CMPF_SIGNATURE_       = 0x2000,
    ASM_CMPF_IL_ALL_          = 0x007F,
    ASM_CMPF_IL_NO_VERSION_   = 0x0061,
};

enum : DWORD {
    IASSEMBLYCACHE_INSTALL_FLAG_REFRESH_       = 0x1,
    IASSEMBLYCACHE_INSTALL_FLAG_FORCE_REFRESH_ = 0x2,

    IASSEMBLYCACHE_UNINSTALL_DISPOSITION_UNINSTALLED_            = 1,
    IASSEMBLYCACHE_UNINSTALL_DISPOSITION_STILL_IN_USE_           = 2,
    IASSEMBLYCACHE_UNINSTALL_DISPOSITION_ALREADY_UNINSTALLED_    = 3,
    IASSEMBLYCACHE_UNINSTALL_DISPOSITION_DELETE_PENDING_         = 4,
    IASSEMBLYCACHE_UNINSTALL_DISPOSITION_HAS_INSTALL_REFERENCES_ = 5,
    IASSEMBLYCACHE_UNINSTALL_DISPOSITION_REFERENCE_NOT_FOUND_    = 6,

    QUERYASMINFO_FLAG_VALIDATE_ = 0x1,
    QUERYASMINFO_FLAG_GETSIZE_  = 0x2,

    ASSEMBLYINFO_FLAG_INSTALLED_       = 0x1,
    ASSEMBLYINFO_FLAG_PAYLOADRESIDENT_ = 0x2,
};

enum AssemblyComparisonResult_ : DWORD {
    ACR_Unknown_                     = 0,
    ACR_EquivalentFullMatch_         = 1,
    ACR_EquivalentWeakNamed_         = 2,
    ACR_EquivalentFXUnified_         = 3,
    ACR_EquivalentUnified_           = 4,
    ACR_NonEquivalentVersion_        = 5,
    ACR_NonEquivalent_               = 6,
    ACR_EquivalentPartialMatch_      = 7,
    ACR_EquivalentPartialWeakNamed_  = 8,
    ACR_EquivalentPartialUnified_    = 9,
    ACR_EquivalentPartialFXUnified_  = 10,
    ACR_NonEquivalentPartialVersion_ = 11,
};

struct FUSION_INSTALL_REFERENCE_ {
    DWORD cbSize;
    DWORD dwFlags;
    GUID guidScheme;
    const WCHAR *szIdentifier;
    const WCHAR *szNonCannonicalData;
};
static_assert(sizeof(FUSION_INSTALL_REFERENCE_) == (TT_64 ? 40 : 32), "FUSION_INSTALL_REFERENCE size");
static_assert(offsetof(FUSION_INSTALL_REFERENCE_, cbSize) == 0, "FUSION_INSTALL_REFERENCE::cbSize");
static_assert(offsetof(FUSION_INSTALL_REFERENCE_, dwFlags) == 4, "FUSION_INSTALL_REFERENCE::dwFlags");
static_assert(offsetof(FUSION_INSTALL_REFERENCE_, guidScheme) == 8, "FUSION_INSTALL_REFERENCE::guidScheme");
static_assert(offsetof(FUSION_INSTALL_REFERENCE_, szIdentifier) == 24, "FUSION_INSTALL_REFERENCE::szIdentifier");
static_assert(offsetof(FUSION_INSTALL_REFERENCE_, szNonCannonicalData) == (TT_64 ? 32 : 28),
              "FUSION_INSTALL_REFERENCE::szNonCannonicalData");

struct ASSEMBLY_INFO_ {
    ULONG cbAssemblyInfo;
    DWORD dwAssemblyFlags;
    alignas(8) ULONGLONG uliAssemblySizeInKB;
    WCHAR *pszCurrentAssemblyPathBuf;
    ULONG cchBuf;
};
static_assert(sizeof(ASSEMBLY_INFO_) == (TT_64 ? 32 : 24), "ASSEMBLY_INFO size");
static_assert(alignof(ASSEMBLY_INFO_) == 8, "ASSEMBLY_INFO alignment");
static_assert(offsetof(ASSEMBLY_INFO_, cbAssemblyInfo) == 0, "ASSEMBLY_INFO::cbAssemblyInfo");
static_assert(offsetof(ASSEMBLY_INFO_, dwAssemblyFlags) == 4, "ASSEMBLY_INFO::dwAssemblyFlags");
static_assert(offsetof(ASSEMBLY_INFO_, uliAssemblySizeInKB) == 8, "ASSEMBLY_INFO::uliAssemblySizeInKB");
static_assert(offsetof(ASSEMBLY_INFO_, pszCurrentAssemblyPathBuf) == 16, "ASSEMBLY_INFO::pszCurrentAssemblyPathBuf");
static_assert(offsetof(ASSEMBLY_INFO_, cchBuf) == (TT_64 ? 24 : 20), "ASSEMBLY_INFO::cchBuf");

/* ------------------------------------------------------------------ COM interfaces (outside anonymous namespace) */

struct IAssemblyName_ : tt::IUnknown {
    virtual HRESULT WINAPI SetProperty(DWORD PropertyId, void *pvProperty, DWORD cbProperty) = 0;
    virtual HRESULT WINAPI GetProperty(DWORD PropertyId, void *pvProperty, DWORD *pcbProperty) = 0;
    virtual HRESULT WINAPI Finalize() = 0;
    virtual HRESULT WINAPI GetDisplayName(WCHAR *szDisplayName, DWORD *pccDisplayName, DWORD dwDisplayFlags) = 0;
    virtual HRESULT WINAPI Reserved(const GUID *refIID, tt::IUnknown *pUnkReserved1, tt::IUnknown *pUnkReserved2,
                                    const WCHAR *szReserved, LONGLONG llReserved, void *pvReserved,
                                    DWORD cbReserved, void **ppReserved) = 0;
    virtual HRESULT WINAPI GetName(DWORD *lpcwBuffer, WCHAR *pwzName) = 0;
    virtual HRESULT WINAPI GetVersion(DWORD *pdwVersionHi, DWORD *pdwVersionLow) = 0;
    virtual HRESULT WINAPI IsEqual(IAssemblyName_ *pName, DWORD dwCmpFlags) = 0;
    virtual HRESULT WINAPI Clone(IAssemblyName_ **pName) = 0;
};

struct IInstallReferenceItem_ : tt::IUnknown {
    virtual HRESULT WINAPI GetReference(FUSION_INSTALL_REFERENCE_ **ppRefData, DWORD dwFlags, void *pvReserved) = 0;
};

struct IInstallReferenceEnum_ : tt::IUnknown {
    virtual HRESULT WINAPI GetNextInstallReferenceItem(IInstallReferenceItem_ **ppRefItem, DWORD dwFlags,
                                                       void *pvReserved) = 0;
};

struct IApplicationContext_ : tt::IUnknown {
    virtual HRESULT WINAPI SetContextNameObject(IAssemblyName_ *pName) = 0;
    virtual HRESULT WINAPI GetContextNameObject(IAssemblyName_ **ppName) = 0;
    virtual HRESULT WINAPI Set(const WCHAR *szName, void *pvValue, DWORD cbValue, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI Get(const WCHAR *szName, void *pvValue, DWORD *pcbValue, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetDynamicDirectory(WCHAR *wzDynamicDir, DWORD *pdwSize) = 0;
    virtual HRESULT WINAPI GetAppCacheDirectory(WCHAR *wzAppCacheDir, DWORD *pdwSize) = 0;
    virtual HRESULT WINAPI RegisterKnownAssembly(IAssemblyName_ *pName, const WCHAR *pwzAsmURL,
                                                 void **ppAsmOut) = 0;
    virtual HRESULT WINAPI PrefetchAppConfigFile() = 0;
    virtual HRESULT WINAPI SxsActivateContext(ULONG_PTR *lpCookie) = 0;
    virtual HRESULT WINAPI SxsDeactivateContext(ULONG_PTR ulCookie) = 0;
};

struct IAssemblyCacheItem_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateStream(DWORD dwFlags, const WCHAR *pszStreamName, DWORD dwFormat,
                                        DWORD dwFormatFlags, void **ppIStream, ULONGLONG *puliMaxSize) = 0;
    virtual HRESULT WINAPI Commit(DWORD dwFlags, ULONG *pulDisposition) = 0;
    virtual HRESULT WINAPI AbortItem() = 0;
};

struct IAssemblyCache_ : tt::IUnknown {
    virtual HRESULT WINAPI UninstallAssembly(DWORD dwFlags, const WCHAR *pszAssemblyName,
                                             const FUSION_INSTALL_REFERENCE_ *pRefData,
                                             ULONG *pulDisposition) = 0;
    virtual HRESULT WINAPI QueryAssemblyInfo(DWORD dwFlags, const WCHAR *pszAssemblyName,
                                             ASSEMBLY_INFO_ *pAsmInfo) = 0;
    virtual HRESULT WINAPI CreateAssemblyCacheItem(DWORD dwFlags, void *pvReserved,
                                                   IAssemblyCacheItem_ **ppAsmItem,
                                                   const WCHAR *pszAssemblyName) = 0;
    virtual HRESULT WINAPI CreateAssemblyScavenger(tt::IUnknown **ppUnkReserved) = 0;
    virtual HRESULT WINAPI InstallAssembly(DWORD dwFlags, const WCHAR *pszManifestFilePath,
                                           const FUSION_INSTALL_REFERENCE_ *pRefData) = 0;
};

struct IAssemblyEnum_ : tt::IUnknown {
    virtual HRESULT WINAPI GetNextAssembly(void *pvReserved, IAssemblyName_ **ppName, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IAssemblyEnum_ **ppEnum) = 0;
};

struct IAssembly_ : tt::IUnknown {
    virtual HRESULT WINAPI GetAssemblyNameDef(IAssemblyName_ **ppAssemblyName) = 0;
    virtual HRESULT WINAPI GetNextAssemblyNameRef(DWORD nIndex, IAssemblyName_ **ppAssemblyName) = 0;
    virtual HRESULT WINAPI GetNextAssemblyModule(DWORD nIndex, void **ppModImport) = 0;
    virtual HRESULT WINAPI GetModuleByName(const WCHAR *szModuleName, void **ppModImport) = 0;
    virtual HRESULT WINAPI GetManifestModulePath(WCHAR *szModulePath, DWORD *pccModulePath) = 0;
    virtual HRESULT WINAPI GetAssemblyPath(WCHAR *szAssemblyPath, DWORD *pccAssemblyPath) = 0;
};

bool tt_host_protected(const WCHAR *dir);   /* shell_fileop.cpp */

namespace {

constexpr HRESULT HR_INSUFFICIENT_BUFFER = (HRESULT)0x8007007A; /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */
constexpr HRESULT HR_INVALID_NAME        = (HRESULT)0x8007007B; /* HRESULT_FROM_WIN32(ERROR_INVALID_NAME) */
constexpr HRESULT HR_FILE_NOT_FOUND      = (HRESULT)0x80070002; /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
constexpr HRESULT HR_NO_MORE_ITEMS       = (HRESULT)0x80070103; /* HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS) */
constexpr HRESULT HR_UNEXPECTED          = (HRESULT)0x8000FFFF; /* E_UNEXPECTED */
constexpr HRESULT FUSION_E_PRIVATE_ASM_DISALLOWED_ = (HRESULT)0x80131044;
constexpr HRESULT FUSION_E_INVALID_NAME_           = (HRESULT)0x80131047;
constexpr HRESULT COR_E_ASSEMBLYEXPECTED_          = (HRESULT)0x80131018;

TT_GUID(IID_IAssemblyName_,         0xcd193bc0, 0xb4bc, 0x11d2, 0x98, 0x33, 0x00, 0xc0, 0x4f, 0xc3, 0x1d, 0x2e);
TT_GUID(IID_IInstallReferenceItem_, 0x582dac66, 0xe678, 0x449f, 0xab, 0xa6, 0x6f, 0xaa, 0xec, 0x8a, 0x93, 0x94);
TT_GUID(IID_IInstallReferenceEnum_, 0x56b1a988, 0x7c0c, 0x4aa2, 0x86, 0x39, 0xc3, 0xeb, 0x5a, 0x90, 0x22, 0x6f);
TT_GUID(IID_IApplicationContext_,   0x7c23ff90, 0x33af, 0x11d3, 0x95, 0xda, 0x00, 0xa0, 0x24, 0xa8, 0x5b, 0x51);
TT_GUID(IID_IAssemblyCacheItem_,    0x9e3aaeb4, 0xd1cd, 0x11d2, 0xba, 0xb9, 0x00, 0xc0, 0x4f, 0x8e, 0xce, 0xae);
TT_GUID(IID_IAssemblyCache_,        0xe707dcde, 0xd1cd, 0x11d2, 0xba, 0xb9, 0x00, 0xc0, 0x4f, 0x8e, 0xce, 0xae);
TT_GUID(IID_IAssemblyEnum_,         0x21b8916c, 0xf28e, 0x11d2, 0xa4, 0x73, 0x00, 0xc0, 0x4f, 0x8e, 0xf4, 0x48);
TT_GUID(IID_IAssembly_,             0xff08d7d4, 0x04c2, 0x11d3, 0x94, 0xaa, 0x00, 0xc0, 0x4f, 0xc3, 0x08, 0xff);
/* Private internal IID used to safely recognize Titania's own AssemblyNameImpl objects. */
TT_GUID(IID_TitaniaAsmNameInt_,     0x71a9f001, 0x3130, 0x4f55, 0x93, 0x13, 0x74, 0x69, 0x74, 0x61, 0x6e, 0x01);

/* Documented Windows Fusion install reference scheme GUIDs (fusion.idl). */
TT_GUID(FUSION_REFCOUNT_UNINSTALL_SUBKEY_GUID_, 0x8cedc215, 0xac4b, 0x488b, 0x93, 0xc0, 0xa5, 0x0a, 0x49, 0xcb, 0x2f, 0xb8);
TT_GUID(FUSION_REFCOUNT_FILEPATH_GUID_,         0xb02f9d65, 0xfb77, 0x4f7a, 0xaf, 0xa5, 0xb3, 0x91, 0x30, 0x9f, 0x11, 0xc9);
TT_GUID(FUSION_REFCOUNT_OPAQUE_STRING_GUID_,    0x2ec93463, 0xb0c3, 0x45e1, 0x83, 0x64, 0x32, 0x7e, 0x96, 0xae, 0xa8, 0x56);
TT_GUID(FUSION_REFCOUNT_MSI_GUID_,              0x25df0fc1, 0x7f97, 0x4070, 0xad, 0xd7, 0x4b, 0x13, 0xbb, 0xfd, 0x7c, 0xb8);
TT_GUID(FUSION_REFCOUNT_OSINSTALL_GUID_,        0xd16d444c, 0x56d8, 0x11d5, 0x88, 0x2d, 0x00, 0x80, 0xc8, 0x47, 0xb1, 0x95);

static bool is_valid_ref_scheme(const GUID &g)
{
    return g == FUSION_REFCOUNT_UNINSTALL_SUBKEY_GUID_ ||
           g == FUSION_REFCOUNT_FILEPATH_GUID_ ||
           g == FUSION_REFCOUNT_OPAQUE_STRING_GUID_ ||
           g == FUSION_REFCOUNT_MSI_GUID_ ||
           g == FUSION_REFCOUNT_OSINSTALL_GUID_;
}

/* ------------------------------------------------------------------ unaligned & safe-probe helpers */

static inline bool hr_ok(HRESULT hr) { return hr >= 0; }
static inline bool hr_failed(HRESULT hr) { return hr < 0; }

static inline uint16_t rd_u16(const void *p) { uint16_t v; memcpy(&v, p, sizeof v); return v; }
static inline uint32_t rd_u32(const void *p) { uint32_t v; memcpy(&v, p, sizeof v); return v; }
static inline uint64_t rd_u64(const void *p) { uint64_t v; memcpy(&v, p, sizeof v); return v; }
static inline void wr_u16(void *p, uint16_t v) { memcpy(p, &v, sizeof v); }
static inline void wr_u32(void *p, uint32_t v) { memcpy(p, &v, sizeof v); }
static inline void wr_ptr(void *p, const void *v) { memcpy(p, &v, sizeof v); }

static bool com_slot_readable(const void *obj, size_t slot)
{
    void *fn = nullptr;
    return tt_peek_com_slot(obj, slot, &fn, false);
}

static HRESULT safe_qi(const GUID &iid, void **out, void *self, tt::IUnknown *unk,
                       std::initializer_list<const GUID *> iids)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    wr_ptr(out, nullptr);
    if (!tt_mem_readable(&iid, sizeof(GUID))) return E_INVALIDARG;
    GUID g;
    memcpy(&g, &iid, sizeof g);
    bool match = (g == IID_IUnknown);
    for (const GUID *x : iids) match = match || (g == *x);
    if (!match) return E_NOINTERFACE;
    unk->AddRef();
    wr_ptr(out, self);
    return S_OK;
}

static char16_t ascii_tolower16(char16_t c)
{
    return (c >= u'A' && c <= u'Z') ? (char16_t)(c + (u'a' - u'A')) : c;
}

static int u16_icmp(const std::u16string &a, const std::u16string &b)
{
    size_t n = std::min(a.size(), b.size());
    for (size_t i = 0; i < n; i++) {
        char16_t ca = ascii_tolower16(a[i]), cb = ascii_tolower16(b[i]);
        if (ca != cb) return ca < cb ? -1 : 1;
    }
    return a.size() == b.size() ? 0 : (a.size() < b.size() ? -1 : 1);
}

static HRESULT write_u16_buf(WCHAR *dst, DWORD *pcch, const std::u16string &src)
{
    if (!pcch || !tt_mem_writable(pcch, sizeof(DWORD))) return E_INVALIDARG;
    if (src.size() >= (size_t)0x7ffffffeu) return E_OUTOFMEMORY;
    DWORD needed = (DWORD)src.size() + 1;
    DWORD cap = rd_u32(pcch);
    wr_u32(pcch, needed);
    if (!dst || cap < needed) return HR_INSUFFICIENT_BUFFER;
    size_t bytes = (size_t)needed * sizeof(WCHAR);
    if (!tt_mem_writable(dst, bytes)) return E_POINTER;
    if (!src.empty()) memcpy(dst, src.data(), src.size() * sizeof(WCHAR));
    wr_u16((uint8_t *)dst + src.size() * sizeof(WCHAR), 0);
    return S_OK;
}

static inline bool trybuf_equals(const tt::TryBuf &a, const tt::TryBuf &b)
{
    return a.size() == b.size() && (a.empty() || memcmp(a.data(), b.data(), a.size()) == 0);
}

/* Strict single-filename-component validator for untrusted PE metadata strings
 * (meta.name, meta.culture, meta.external_files). Prevents host path traversal,
 * Windows reserved syntax, drive prefixes, and directory escape. */
static bool is_safe_path_component(const std::string &s, bool allow_underscore = true)
{
    if (s.empty() || s.size() > 255) return false;
    if (s == "." || s == "..") return false;
    if (s.back() == '.' || s.back() == ' ') return false;
    for (unsigned char c : s) {
        if (c < 0x20 || c == 0x7F) return false;
        if (c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' ||
            c == '"' || c == '<' || c == '>' || c == '|')
            return false;
        if (!allow_underscore && c == '_') return false;
    }
    return true;
}

/* Case-insensitive single-directory lookup confined to dir_fd. */
static bool find_entry_ci(int dir_fd, const std::string &want, std::string &actual)
{
    int dup_fd = fcntl(dir_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) return false;
    DIR *d = fdopendir(dup_fd);
    if (!d) { close(dup_fd); return false; }
    rewinddir(d);
    bool found = false;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        if (strcasecmp(de->d_name, want.c_str()) == 0) {
            actual = de->d_name;
            found = true;
            break;
        }
    }
    closedir(d);
    return found;
}

/* Open or create a direct child directory inside parent_fd with O_NOFOLLOW (never follows symlinks,
 * reuses case-insensitively matched directory on ext4 to avoid case duplicates). */
static int ensure_child_dir_ci(int parent_fd, const std::string &want, std::string &actual_name, bool &created)
{
    created = false;
    if (!is_safe_path_component(want)) return -1;

    std::string existing;
    if (find_entry_ci(parent_fd, want, existing)) {
        int fd = tt_openat_eintr(parent_fd, existing.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd >= 0) {
            actual_name = existing;
            return fd;
        }
        return -1;
    }

    if (mkdirat(parent_fd, want.c_str(), 0755) == 0) {
        int fd = tt_openat_eintr(parent_fd, want.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd >= 0) {
            actual_name = want;
            created = true;
            return fd;
        }
        unlinkat(parent_fd, want.c_str(), AT_REMOVEDIR);
        return -1;
    }
    if (errno == EEXIST) {
        if (find_entry_ci(parent_fd, want, existing)) {
            int fd = tt_openat_eintr(parent_fd, existing.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (fd >= 0) {
                actual_name = existing;
                return fd;
            }
        }
    }
    return -1;
}

static bool files_equal_fd(int fd1, int fd2)
{
    struct stat st1, st2;
    if (fstat(fd1, &st1) != 0 || fstat(fd2, &st2) != 0) return false;
    if (!S_ISREG(st1.st_mode) || !S_ISREG(st2.st_mode)) return false;
    if (st1.st_dev == st2.st_dev && st1.st_ino == st2.st_ino) return true;
    if (st1.st_size != st2.st_size) return false;
    if (lseek(fd1, 0, SEEK_SET) < 0 || lseek(fd2, 0, SEEK_SET) < 0) return false;
    uint8_t b1[1024], b2[1024];
    off_t rem = st1.st_size;
    while (rem > 0) {
        size_t chunk = (size_t)std::min<off_t>(rem, (off_t)sizeof b1);
        if (!tt_read_all_fd(fd1, b1, chunk) || !tt_read_all_fd(fd2, b2, chunk)) return false;
        if (memcmp(b1, b2, chunk) != 0) return false;
        rem -= (off_t)chunk;
    }
    return true;
}

static bool mkdir_p_unix(const std::string &path)
{
    if (path.empty()) return false;
    int dirfd = -1;
    size_t pos = 0;
    size_t dc = path.find("/drive_c/");
    if (dc != std::string::npos) {
        std::string anchor = path.substr(0, dc + 8);
        dirfd = tt_open_eintr(anchor.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dirfd < 0) return false;
        pos = dc + 9;
    } else if (path[0] == '/') {
        dirfd = tt_open_eintr("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dirfd < 0) return false;
        pos = 1;
    } else {
        dirfd = tt_open_eintr(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dirfd < 0) return false;
    }
    while (pos < path.size()) {
        while (pos < path.size() && path[pos] == '/') pos++;
        if (pos >= path.size()) break;
        size_t slash = path.find('/', pos);
        std::string comp = (slash == std::string::npos) ? path.substr(pos) : path.substr(pos, slash - pos);
        pos = (slash == std::string::npos) ? path.size() : slash + 1;
        if (comp.empty() || comp == ".") continue;
        if (comp == "..") { close(dirfd); return false; }
        int next = tt_openat_eintr(dirfd, comp.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) {
            if (errno != ENOENT) { close(dirfd); return false; }
            if (mkdirat(dirfd, comp.c_str(), 0755) != 0 && errno != EEXIST) { close(dirfd); return false; }
            next = tt_openat_eintr(dirfd, comp.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (next < 0) { close(dirfd); return false; }
        }
        close(dirfd);
        dirfd = next;
    }
    close(dirfd);
    return true;
}

static int openat_dir_ci_nofollow(int parent_fd, const char *name)
{
    if (parent_fd < 0 || !name || !*name) return -1;
    int fd = tt_openat_eintr(parent_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0 || errno != ENOENT) return fd;
    int dup_fd = fcntl(parent_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) return -1;
    DIR *d = fdopendir(dup_fd);
    if (!d) { close(dup_fd); return -1; }
    std::string matched;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (strcasecmp(de->d_name, name) == 0) {
            matched = de->d_name;
            break;
        }
    }
    closedir(d);
    if (matched.empty()) return -1;
    return tt_openat_eintr(parent_fd, matched.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

/* ------------------------------------------------------------------ path helpers */

static std::string get_windir_utf8()
{
    /* Matches kernel32!GetWindowsDirectoryW (src/file_path.cpp). */
    return "C:\\windows";
}

static std::string get_download_cache_win()
{
    char *local = tt_env_get("LOCALAPPDATA");
    std::string base;
    if (local && *local) {
        base = local;
    } else {
        const char *user = tt_user_name();
        base = std::string("C:\\users\\") + ((user && *user) ? user : "Public") + "\\AppData\\Local";
    }
    free(local);
    while (!base.empty() && (base.back() == '\\' || base.back() == '/')) base.pop_back();
    return base + "\\assembly\\dl3";
}

static std::string get_clr_version_utf8()
{
    /* Acquire a refcounted handle via GetModuleHandleExA(0, ...) so mscoree.dll cannot
     * be unloaded on another thread while we query GetCORVersion, and never triggers
     * a new load or redist install when mscoree.dll is not already loaded. */
    typedef BOOL (WINAPI *gmhe_fn)(DWORD, LPCSTR, HMODULE *);
    typedef FARPROC (WINAPI *gpa_fn)(HMODULE, LPCSTR);
    typedef BOOL (WINAPI *fl_fn)(HMODULE);
    auto gmhe = (gmhe_fn)FUSION_BUILTIN("kernel32", "GetModuleHandleExA");
    auto gpa  = (gpa_fn)FUSION_BUILTIN("kernel32", "GetProcAddress");
    auto fl   = (fl_fn)FUSION_BUILTIN("kernel32", "FreeLibrary");
    if (gmhe && gpa && fl) {
        DWORD saved_err = tt_get_last_error();
        HMODULE hm = nullptr;
        if (gmhe(0, "mscoree.dll", &hm) && hm) {
            typedef HRESULT (WINAPI *get_cor_ver_fn)(WCHAR *, DWORD, DWORD *);
            auto fn = (get_cor_ver_fn)gpa(hm, "GetCORVersion");
            std::string res;
            if (fn && tt_code_callable((const void *)fn)) {
                struct CorVerBuf { WCHAR ver[128]; DWORD len; };
                tt::GuestScratch<CorVerBuf> buf;
                if (buf) {
                    tt::UnwindUndo hm_undo(hm, [](void *p) {
                        if (auto f = (fl_fn)FUSION_BUILTIN("kernel32", "FreeLibrary"))
                            f((HMODULE)p);
                    });
                    tt::UnwindUndo buf_undo(buf.heap ? (void *)buf.get() : nullptr, [](void *p) {
                        if (p) tt_heap_free(p);
                    });
                    HRESULT hr;
                    { tt::AppCall app; hr = fn(buf->ver, 128, &buf->len); }
                    WCHAR *ver_ptr = buf->ver;
                    DWORD ver_cap = 128;
                    WCHAR *dyn = nullptr;
                    size_t dyn_chars = 0, dyn_bytes = 0;
                    if (hr == (HRESULT)0x8007007Au /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */ &&
                        buf->len > 128 &&
                        tt::checked_add((size_t)buf->len, (size_t)1u, &dyn_chars) &&
                        tt::checked_mul(dyn_chars, sizeof(WCHAR), &dyn_bytes)) {
                        dyn = (WCHAR *)tt_heap_alloc(dyn_bytes, true);
                        if (dyn) {
                            tt::UnwindUndo dyn_undo(dyn, [](void *p) { tt_heap_free(p); });
                            ver_cap = buf->len;
                            { tt::AppCall app; hr = fn(dyn, ver_cap, &buf->len); }
                            dyn_undo.end();
                            ver_ptr = dyn;
                        }
                    }
                    buf_undo.end();
                    hm_undo.end();
                    if (hr == S_OK && ver_ptr[0]) {
                        if (ver_ptr == buf->ver) buf->ver[127] = 0;
                        else dyn[ver_cap] = 0;
                        std::u16string u;
                        if (tt_peek_guest_wstr(ver_ptr, u) && !u.empty())
                            res = tt_u16_to_utf8(u);
                    }
                    if (dyn) tt_heap_free(dyn);
                }
            }
            fl(hm);
            tt_set_last_error(saved_err);
            if (!res.empty()) return res;
        } else {
            tt_set_last_error(saved_err);
        }
    }
    return "v4.0.30319";
}

static std::atomic<bool> g_fusion_initialized{false};

/* ------------------------------------------------------------------ install reference registry */

struct AsmIdentity {
    std::u16string name;
    WORD version[4] = {};
    std::u16string culture;
    uint8_t pubkey_token[8] = {};
    PEKIND_ pekind = peNone_;
};

struct StoredInstallRef {
    DWORD flags = 0;
    GUID scheme{};
    std::u16string identifier;
    std::u16string non_canonical;
};

static pthread_mutex_t g_fusion_lock = PTHREAD_MUTEX_INITIALIZER;

static std::u16string ascii_lower_u16(const std::u16string &s)
{
    std::u16string out;
    out.reserve(s.size());
    for (char16_t c : s) out.push_back(ascii_tolower16(c));
    return out;
}

static std::u16string sha1_hex_u16(const void *data, size_t len)
{
    uint8_t hash[20] = {};
    unsigned int hlen = 0;
    if (EVP_Digest(data, len, hash, &hlen, EVP_sha1(), nullptr) != 1 || hlen != 20)
        return {};
    static constexpr char16_t hex[] = u"0123456789abcdef";
    std::u16string out;
    out.reserve(40);
    for (int i = 0; i < 20; i++) {
        out.push_back(hex[(hash[i] >> 4) & 0xF]);
        out.push_back(hex[hash[i] & 0xF]);
    }
    return out;
}

static std::u16string format_asm_identity_key(const AsmIdentity &id)
{
    static constexpr char16_t hex[] = u"0123456789abcdef";
    std::u16string out = ascii_lower_u16(id.name);
    out.push_back(u'|');
    char vbuf[48];
    int vn = snprintf(vbuf, sizeof vbuf, "%u.%u.%u.%u",
                      id.version[0], id.version[1], id.version[2], id.version[3]);
    for (int i = 0; i < vn; i++) out.push_back((char16_t)(unsigned char)vbuf[i]);
    out.push_back(u'|');
    out += ascii_lower_u16(id.culture);
    out.push_back(u'|');
    for (int i = 0; i < 8; i++) {
        out.push_back(hex[(id.pubkey_token[i] >> 4) & 0xF]);
        out.push_back(hex[id.pubkey_token[i] & 0xF]);
    }
    out.push_back(u'|');
    char pbuf[16];
    int pn = snprintf(pbuf, sizeof pbuf, "%u", (unsigned)id.pekind);
    for (int i = 0; i < pn; i++) out.push_back((char16_t)(unsigned char)pbuf[i]);
    return out;
}

static bool parse_asm_identity_key(const std::u16string &key, AsmIdentity &out)
{
    size_t p1 = key.find(u'|');
    if (p1 == std::u16string::npos || p1 == 0) return false;
    size_t p2 = key.find(u'|', p1 + 1);
    if (p2 == std::u16string::npos) return false;
    size_t p3 = key.find(u'|', p2 + 1);
    if (p3 == std::u16string::npos) return false;
    size_t p4 = key.find(u'|', p3 + 1);
    if (p4 == std::u16string::npos) return false;

    out.name = key.substr(0, p1);
    std::string vstr = tt_u16_to_utf8(key.substr(p1 + 1, p2 - p1 - 1));
    unsigned v0 = 0, v1 = 0, v2 = 0, v3 = 0;
    if (sscanf(vstr.c_str(), "%u.%u.%u.%u", &v0, &v1, &v2, &v3) != 4 ||
        v0 > 0xFFFF || v1 > 0xFFFF || v2 > 0xFFFF || v3 > 0xFFFF)
        return false;
    out.version[0] = (WORD)v0;
    out.version[1] = (WORD)v1;
    out.version[2] = (WORD)v2;
    out.version[3] = (WORD)v3;

    out.culture = key.substr(p2 + 1, p3 - p2 - 1);

    std::u16string tstr = key.substr(p3 + 1, p4 - p3 - 1);
    if (tstr.size() != 16) return false;
    for (int i = 0; i < 8; i++) {
        auto hval = [](char16_t c, uint8_t &v) -> bool {
            if (c >= u'0' && c <= u'9') { v = (uint8_t)(c - u'0'); return true; }
            if (c >= u'a' && c <= u'f') { v = (uint8_t)(c - u'a' + 10); return true; }
            if (c >= u'A' && c <= u'F') { v = (uint8_t)(c - u'A' + 10); return true; }
            return false;
        };
        uint8_t hi = 0, lo = 0;
        if (!hval(tstr[(size_t)i * 2], hi) || !hval(tstr[(size_t)i * 2 + 1], lo)) return false;
        out.pubkey_token[i] = (uint8_t)((hi << 4) | lo);
    }

    std::string pstr = tt_u16_to_utf8(key.substr(p4 + 1));
    unsigned pk = 0;
    if (sscanf(pstr.c_str(), "%u", &pk) != 1 || pk > (unsigned)peARM_) return false;
    out.pekind = (PEKIND_)pk;
    return true;
}

static std::u16string make_asm_ref_subkey(const AsmIdentity &id)
{
    std::string utf8 = tt_u16_to_utf8(format_asm_identity_key(id));
    return sha1_hex_u16(utf8.data(), utf8.size());
}

static std::u16string make_ref_subkey_name(const StoredInstallRef &ref)
{
    std::string buf(sizeof(GUID), '\0');
    memcpy(buf.data(), &ref.scheme, sizeof(GUID));
    buf += tt_u16_to_utf8(ascii_lower_u16(ref.identifier));
    std::u16string h = sha1_hex_u16(buf.data(), buf.size());
    if (h.empty()) return {};
    return std::u16string(u"r_") + h;
}

/* Registry persistence under HKLM\SOFTWARE\Microsoft\Fusion\References (64-bit view shared
 * across x64 and i386 processes via Titania's cross-process synced registry). */
struct FusionRegApi {
    typedef LONG (WINAPI *create_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
    typedef LONG (WINAPI *open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *set_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *del_key_ex_t)(HANDLE, const WCHAR *, DWORD, DWORD);
    typedef LONG (WINAPI *close_t)(HANDLE);

    create_t     create;
    open_t       open;
    set_t        set;
    query_t      query;
    del_key_ex_t del_key_ex;
    close_t      close;

    FusionRegApi()
        : create((create_t)FUSION_BUILTIN("advapi32", "RegCreateKeyExW")),
          open((open_t)FUSION_BUILTIN("advapi32", "RegOpenKeyExW")),
          set((set_t)FUSION_BUILTIN("advapi32", "RegSetValueExW")),
          query((query_t)FUSION_BUILTIN("advapi32", "RegQueryValueExW")),
          del_key_ex((del_key_ex_t)FUSION_BUILTIN("advapi32", "RegDeleteKeyExW")),
          close((close_t)FUSION_BUILTIN("advapi32", "RegCloseKey")) {}

    bool ok() const { return create && open && set && query && del_key_ex && close; }
};

static inline HANDLE fusion_hklm() { return (HANDLE)(uintptr_t)0x80000002u; }
#define FUSION_HKLM fusion_hklm()
static constexpr DWORD  FUSION_KEY_WOW64 = 0x0100u; /* KEY_WOW64_64KEY */
static constexpr DWORD  FUSION_KEY_READ  = 0x20019u | FUSION_KEY_WOW64;
static constexpr DWORD  FUSION_KEY_ALL   = 0xF003Fu | FUSION_KEY_WOW64;
static constexpr char16_t FUSION_REFS_ROOT[] = u"SOFTWARE\\Microsoft\\Fusion\\References";
static constexpr uint32_t FUSION_REF_BLOB_MAGIC = 0x52465331u; /* "1SFR" */

struct RefBlobHeader {
    uint32_t magic;
    uint32_t flags;
    GUID     scheme;
    uint32_t id_chars;
    uint32_t data_chars;
};
static_assert(sizeof(RefBlobHeader) == 32, "RefBlobHeader size");

static bool serialize_install_ref(const StoredInstallRef &ref, tt::TryBuf &out)
{
    if (ref.identifier.size() > UINT32_MAX || ref.non_canonical.size() > UINT32_MAX) return false;
    size_t chars = 0, str_bytes = 0, total = 0;
    if (!tt::checked_add(ref.identifier.size(), ref.non_canonical.size(), &chars) ||
        !tt::checked_mul(chars, sizeof(char16_t), &str_bytes) ||
        !tt::checked_add(sizeof(RefBlobHeader), str_bytes, &total) ||
        total > UINT32_MAX)
        return false;
    out.clear();
    if (!out.resize(total)) return false;
    RefBlobHeader hdr{};
    hdr.magic = FUSION_REF_BLOB_MAGIC;
    hdr.flags = ref.flags;
    hdr.scheme = ref.scheme;
    hdr.id_chars = (uint32_t)ref.identifier.size();
    hdr.data_chars = (uint32_t)ref.non_canonical.size();
    memcpy(out.bytes(), &hdr, sizeof hdr);
    size_t off = sizeof hdr;
    if (!ref.identifier.empty()) {
        memcpy(out.bytes() + off, ref.identifier.data(), ref.identifier.size() * sizeof(char16_t));
        off += ref.identifier.size() * sizeof(char16_t);
    }
    if (!ref.non_canonical.empty()) {
        memcpy(out.bytes() + off, ref.non_canonical.data(), ref.non_canonical.size() * sizeof(char16_t));
    }
    return true;
}

static bool deserialize_install_ref(const uint8_t *data, size_t len, StoredInstallRef &out)
{
    if (len < sizeof(RefBlobHeader)) return false;
    RefBlobHeader hdr{};
    memcpy(&hdr, data, sizeof hdr);
    if (hdr.magic != FUSION_REF_BLOB_MAGIC) return false;
    size_t chars = 0, id_bytes = 0, data_bytes = 0, str_bytes = 0, expected = 0;
    if (!tt::checked_add((size_t)hdr.id_chars, (size_t)hdr.data_chars, &chars) ||
        !tt::checked_mul((size_t)hdr.id_chars, sizeof(char16_t), &id_bytes) ||
        !tt::checked_mul((size_t)hdr.data_chars, sizeof(char16_t), &data_bytes) ||
        !tt::checked_mul(chars, sizeof(char16_t), &str_bytes) ||
        !tt::checked_add(sizeof(RefBlobHeader), str_bytes, &expected) ||
        len != expected)
        return false;
    out.flags = hdr.flags;
    out.scheme = hdr.scheme;
    if (!tt::try_str_reset_resize(out.identifier, (size_t)hdr.id_chars) ||
        !tt::try_str_reset_resize(out.non_canonical, (size_t)hdr.data_chars)) {
        out.identifier.clear();
        out.non_canonical.clear();
        return false;
    }
    size_t off = sizeof hdr;
    if (id_bytes > 0) {
        memcpy(out.identifier.data(), data + off, id_bytes);
        off += id_bytes;
    }
    if (data_bytes > 0) {
        memcpy(out.non_canonical.data(), data + off, data_bytes);
    }
    return !out.identifier.empty();
}

static bool reg_add_install_ref_locked(const AsmIdentity &id, const StoredInstallRef &ref)
{
    tt_reg_system reg_sys_;
    FusionRegApi reg;
    if (!reg.ok()) return false;

    std::u16string leaf = make_asm_ref_subkey(id);
    if (leaf.empty()) return false;
    std::u16string rkey = make_ref_subkey_name(ref);
    if (rkey.empty()) return false;

    tt::TryBuf blob;
    if (!serialize_install_ref(ref, blob)) return false;

    /* Store each install ref as a child subkey <root>\<leaf>\r_<sha1>. Creating the child
     * subkey first pins <leaf> so a concurrent process's non-recursive RegDeleteKeyExW(hroot, leaf)
     * fails atomically with ERROR_ACCESS_DENIED instead of wiping this reference. */
    std::u16string leaf_path = std::u16string(FUSION_REFS_ROOT) + u"\\" + leaf;
    std::u16string ref_path = leaf_path + u"\\" + rkey;
    HANDLE href = nullptr;
    if (reg.create(FUSION_HKLM, (const WCHAR *)ref_path.c_str(), 0, nullptr, 0,
                   FUSION_KEY_ALL, nullptr, &href, nullptr) != 0)
        return false;

    bool ok = (reg.set(href, (const WCHAR *)u"data", 0, 3 /* REG_BINARY */,
                       blob.bytes(), (DWORD)blob.size()) == 0);
    reg.close(href);

    if (ok) {
        HANDLE hleaf = nullptr;
        if (reg.open(FUSION_HKLM, (const WCHAR *)leaf_path.c_str(), 0, FUSION_KEY_ALL, &hleaf) == 0) {
            std::u16string id_str = format_asm_identity_key(id);
            DWORD id_bytes = (DWORD)((id_str.size() + 1) * sizeof(char16_t));
            ok = (reg.set(hleaf, (const WCHAR *)u"_id", 0, 1 /* REG_SZ */,
                          (const BYTE *)id_str.c_str(), id_bytes) == 0);
            reg.close(hleaf);
        } else {
            ok = false;
        }
    }

    if (!ok) {
        HANDLE hleaf = nullptr;
        if (reg.open(FUSION_HKLM, (const WCHAR *)leaf_path.c_str(), 0, FUSION_KEY_ALL, &hleaf) == 0) {
            reg.del_key_ex(hleaf, (const WCHAR *)rkey.c_str(), FUSION_KEY_WOW64, 0);
            reg.close(hleaf);
        }
        HANDLE hroot = nullptr;
        if (reg.open(FUSION_HKLM, (const WCHAR *)FUSION_REFS_ROOT, 0, FUSION_KEY_ALL, &hroot) == 0) {
            reg.del_key_ex(hroot, (const WCHAR *)leaf.c_str(), FUSION_KEY_WOW64, 0);
            reg.close(hroot);
        }
    }
    return ok;
}

static void reg_load_refs_from_hkey(const FusionRegApi &reg, HANDLE hkey, std::vector<StoredInstallRef> &out)
{
    std::vector<std::u16string> names;
    if (tt_reg_list_keys(hkey, names) != 0) return;
    for (std::u16string &kname : names) {
        tt_reg_counted_name(&kname);
        if (kname.size() < 2 || kname[0] != u'r' || kname[1] != u'_')
            continue;

        HANDLE href = nullptr;
        if (reg.open(hkey, (const WCHAR *)kname.c_str(), 0, FUSION_KEY_READ, &href) != 0) continue;

        DWORD vtype = 0, dlen = 0;
        if (reg.query(href, (const WCHAR *)u"data", nullptr, &vtype, nullptr, &dlen) == 0 &&
            vtype == 3 /* REG_BINARY */ && dlen >= sizeof(RefBlobHeader)) {
            tt::TryBuf buf;
            DWORD got_len = dlen;
            if (buf.resize(dlen) &&
                reg.query(href, (const WCHAR *)u"data", nullptr, &vtype, buf.bytes(), &got_len) == 0 &&
                vtype == 3) {
                StoredInstallRef ref;
                size_t want_n = 0;
                if (deserialize_install_ref(buf.bytes(), got_len, ref) &&
                    tt::checked_add(out.size(), (size_t)1u, &want_n) &&
                    tt::try_vec_grow(out, want_n))
                    out.push_back(std::move(ref));
            }
        }
        reg.close(href);
    }
}

static bool reg_hkey_has_any_refs(HANDLE hkey)
{
    std::vector<std::u16string> names;
    if (tt_reg_list_keys(hkey, names) != 0) return false;
    for (const std::u16string &kname : names) {
        if (kname.size() >= 2 && kname[0] == u'r' && kname[1] == u'_')
            return true;
    }
    return false;
}

static bool reg_has_any_install_refs_locked(const AsmIdentity &id)
{
    tt_reg_system reg_sys_;
    FusionRegApi reg;
    if (!reg.ok()) return false;

    std::u16string leaf = make_asm_ref_subkey(id);
    if (leaf.empty()) return false;
    std::u16string subkey = std::u16string(FUSION_REFS_ROOT) + u"\\" + leaf;
    HANDLE hkey = nullptr;
    if (reg.open(FUSION_HKLM, (const WCHAR *)subkey.c_str(), 0, FUSION_KEY_READ, &hkey) != 0)
        return false;
    bool any = reg_hkey_has_any_refs(hkey);
    reg.close(hkey);
    return any;
}

static void reg_remove_install_ref_locked(const AsmIdentity &id, const StoredInstallRef &ref,
                                          bool &erased, bool &any_left)
{
    erased = false;
    any_left = false;

    tt_reg_system reg_sys_;
    FusionRegApi reg;
    if (!reg.ok()) return;

    std::u16string leaf = make_asm_ref_subkey(id);
    if (leaf.empty()) return;
    std::u16string rkey = make_ref_subkey_name(ref);
    if (rkey.empty()) return;
    std::u16string subkey = std::u16string(FUSION_REFS_ROOT) + u"\\" + leaf;
    HANDLE hkey = nullptr;
    if (reg.open(FUSION_HKLM, (const WCHAR *)subkey.c_str(), 0, FUSION_KEY_ALL, &hkey) != 0)
        return;

    if (reg.del_key_ex(hkey, (const WCHAR *)rkey.c_str(), FUSION_KEY_WOW64, 0) == 0)
        erased = true;

    any_left = reg_hkey_has_any_refs(hkey);
    reg.close(hkey);

    if (!any_left) {
        /* Non-recursive RegDeleteKeyExW fails atomically with ERROR_ACCESS_DENIED if a
         * concurrent process created a new r_* child subkey in the meantime. */
        HANDLE hroot = nullptr;
        if (reg.open(FUSION_HKLM, (const WCHAR *)FUSION_REFS_ROOT, 0, FUSION_KEY_ALL, &hroot) == 0) {
            reg.del_key_ex(hroot, (const WCHAR *)leaf.c_str(), FUSION_KEY_WOW64, 0);
            reg.close(hroot);
        }
    }
}

static void reg_delete_empty_subkey_locked(const AsmIdentity &id)
{
    tt_reg_system reg_sys_;
    FusionRegApi reg;
    if (!reg.ok()) return;

    std::u16string leaf = make_asm_ref_subkey(id);
    if (leaf.empty()) return;
    HANDLE hroot = nullptr;
    if (reg.open(FUSION_HKLM, (const WCHAR *)FUSION_REFS_ROOT, 0, FUSION_KEY_ALL, &hroot) == 0) {
        /* Safe cross-process: fails with ERROR_ACCESS_DENIED if any r_* child subkey exists. */
        reg.del_key_ex(hroot, (const WCHAR *)leaf.c_str(), FUSION_KEY_WOW64, 0);
        reg.close(hroot);
    }
}

class InstallReferenceItemImpl final : public tt::Com<InstallReferenceItemImpl, IInstallReferenceItem_> {
    FUSION_INSTALL_REFERENCE_ *ref_ = nullptr;
public:
    explicit InstallReferenceItemImpl(const StoredInstallRef &s)
    {
        size_t id_bytes = 0, data_bytes = 0, total = 0;
        if (!s.identifier.empty() &&
            (!tt::checked_add(s.identifier.size(), (size_t)1u, &id_bytes) ||
             !tt::checked_mul(id_bytes, sizeof(WCHAR), &id_bytes)))
            return;
        if (!s.non_canonical.empty() &&
            (!tt::checked_add(s.non_canonical.size(), (size_t)1u, &data_bytes) ||
             !tt::checked_mul(data_bytes, sizeof(WCHAR), &data_bytes)))
            return;
        if (!tt::checked_add(sizeof(FUSION_INSTALL_REFERENCE_), id_bytes, &total) ||
            !tt::checked_add(total, data_bytes, &total))
            return;
        ref_ = (FUSION_INSTALL_REFERENCE_ *)tt_heap_alloc(total, true);
        if (!ref_) return;
        ref_->cbSize = sizeof(FUSION_INSTALL_REFERENCE_);
        ref_->dwFlags = s.flags;
        ref_->guidScheme = s.scheme;
        uint8_t *tail = (uint8_t *)ref_ + sizeof(FUSION_INSTALL_REFERENCE_);
        if (id_bytes) {
            memcpy(tail, s.identifier.data(), s.identifier.size() * sizeof(WCHAR));
            ref_->szIdentifier = (const WCHAR *)tail;
            tail += id_bytes;
        }
        if (data_bytes) {
            memcpy(tail, s.non_canonical.data(), s.non_canonical.size() * sizeof(WCHAR));
            ref_->szNonCannonicalData = (const WCHAR *)tail;
        }
    }
    ~InstallReferenceItemImpl() { if (ref_) tt_heap_free(ref_); }
    bool ok() const { return ref_ != nullptr; }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi(iid, out, static_cast<IInstallReferenceItem_ *>(this), this, { &IID_IInstallReferenceItem_ });
    }

    HRESULT WINAPI GetReference(FUSION_INSTALL_REFERENCE_ **ppRefData, DWORD dwFlags, void *pvReserved) override
    {
        if (!ppRefData || !tt_mem_writable(ppRefData, sizeof(void *))) return E_INVALIDARG;
        wr_ptr(ppRefData, nullptr);
        if (dwFlags != 0 || pvReserved != nullptr) return E_INVALIDARG;
        wr_ptr(ppRefData, ref_);
        return S_OK;
    }
};

class InstallReferenceEnumImpl final : public tt::Com<InstallReferenceEnumImpl, IInstallReferenceEnum_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<StoredInstallRef> items_;
    size_t idx_ = 0;
public:
    explicit InstallReferenceEnumImpl(std::vector<StoredInstallRef> items)
        : items_(std::move(items)) {}
    ~InstallReferenceEnumImpl() { pthread_mutex_destroy(&lock_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi(iid, out, static_cast<IInstallReferenceEnum_ *>(this), this, { &IID_IInstallReferenceEnum_ });
    }

    HRESULT WINAPI GetNextInstallReferenceItem(IInstallReferenceItem_ **ppRefItem, DWORD dwFlags,
                                               void *pvReserved) override
    {
        if (!ppRefItem || !tt_mem_writable(ppRefItem, sizeof(void *))) return E_INVALIDARG;
        wr_ptr(ppRefItem, nullptr);
        if (dwFlags != 0 || pvReserved != nullptr) return E_INVALIDARG;

        pthread_mutex_lock(&lock_);
        if (idx_ >= items_.size()) {
            pthread_mutex_unlock(&lock_);
            return HR_NO_MORE_ITEMS;
        }
        StoredInstallRef item = items_[idx_++];
        pthread_mutex_unlock(&lock_);

        auto *obj = new (std::nothrow) InstallReferenceItemImpl(item);
        if (!obj || !obj->ok()) {
            if (obj) obj->Release();
            return E_OUTOFMEMORY;
        }
        wr_ptr(ppRefItem, static_cast<IInstallReferenceItem_ *>(obj));
        return S_OK;
    }
};

/* ------------------------------------------------------------------ IApplicationContext */

class ApplicationContextImpl final : public tt::Com<ApplicationContextImpl, IApplicationContext_> {
    struct NameBox {
        LONG refs = 1;
        IAssemblyName_ *p;
        explicit NameBox(IAssemblyName_ *u) : p(u) {}
        void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
        void unpin()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                IAssemblyName_ *old = p;
                delete this;
                if (old) tt::com_release_safe(old);
            }
        }
    };
    class NameRef {
        NameBox *b_ = nullptr;
    public:
        NameRef() = default;
        explicit NameRef(NameBox *b) : b_(b) {}
        NameRef(const NameRef &o) : b_(o.b_) { if (b_) b_->pin(); }
        NameRef(NameRef &&o) noexcept : b_(o.b_) { o.b_ = nullptr; }
        NameRef &operator=(const NameRef &o) { if (this != &o) { if (o.b_) o.b_->pin(); reset(); b_ = o.b_; } return *this; }
        NameRef &operator=(NameRef &&o) noexcept { if (this != &o) { reset(); b_ = o.b_; o.b_ = nullptr; } return *this; }
        ~NameRef() { reset(); }
        void reset() { NameBox *old = b_; b_ = nullptr; if (old) old->unpin(); }
        NameBox *detach() { NameBox *r = b_; b_ = nullptr; return r; }
        explicit operator bool() const { return b_ != nullptr; }
        NameBox *operator->() const { return b_; }
    };
    struct Entry {
        std::u16string key;
        tt::TryBuf data;
        DWORD flags = 0;
    };
    struct KnownAsm {
        NameRef name;
        std::u16string url;
    };
    class KnownAssemblyImpl final : public tt::Com<KnownAssemblyImpl, IAssembly_> {
        NameRef name_;
        std::u16string url_;
    public:
        KnownAssemblyImpl(NameRef n, std::u16string u) : name_(std::move(n)), url_(std::move(u)) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            return safe_qi(iid, out, static_cast<IAssembly_ *>(this), this, { &IID_IAssembly_ });
        }
        HRESULT WINAPI GetAssemblyNameDef(IAssemblyName_ **ppAssemblyName) override
        {
            if (!ppAssemblyName || !tt_mem_writable(ppAssemblyName, sizeof(void *))) return E_INVALIDARG;
            IAssemblyName_ *p = name_ ? name_->p : nullptr;
            void *ar = nullptr;
            if (!p || !tt_peek_com_slot(p, 1, &ar, false)) { wr_ptr(ppAssemblyName, nullptr); return E_FAIL; }
            { tt::AppCall app; reinterpret_cast<ULONG (WINAPI *)(void *)>(ar)(p); }
            if (!tt_poke_copy(ppAssemblyName, &p, sizeof p)) {
                tt::com_release_safe(p);
                return E_POINTER;
            }
            return S_OK;
        }
        HRESULT WINAPI GetNextAssemblyNameRef(DWORD, IAssemblyName_ **pp) override
        {
            if (pp && tt_mem_writable(pp, sizeof(void *))) wr_ptr(pp, nullptr);
            return HR_NO_MORE_ITEMS;
        }
        HRESULT WINAPI GetNextAssemblyModule(DWORD, void **pp) override
        {
            if (pp && tt_mem_writable(pp, sizeof(void *))) wr_ptr(pp, nullptr);
            return HR_NO_MORE_ITEMS;
        }
        HRESULT WINAPI GetModuleByName(const WCHAR *, void **pp) override
        {
            if (pp && tt_mem_writable(pp, sizeof(void *))) wr_ptr(pp, nullptr);
            return HR_FILE_NOT_FOUND;
        }
        HRESULT WINAPI GetManifestModulePath(WCHAR *buf, DWORD *pcch) override
        {
            if (!pcch || !tt_mem_writable(pcch, sizeof(DWORD))) return E_INVALIDARG;
            return write_u16_buf(buf, pcch, url_);
        }
        HRESULT WINAPI GetAssemblyPath(WCHAR *buf, DWORD *pcch) override
        {
            if (!pcch || !tt_mem_writable(pcch, sizeof(DWORD))) return E_INVALIDARG;
            return write_u16_buf(buf, pcch, url_);
        }
    };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    NameRef name_;
    std::vector<Entry> props_;
    std::vector<KnownAsm> known_asms_;
public:
    ApplicationContextImpl() = default;
    ~ApplicationContextImpl()
    {
        NameRef drop = std::move(name_);
        std::vector<KnownAsm> drop_known = std::move(known_asms_);
        pthread_mutex_destroy(&lock_);
        drop_known.clear();
        drop.reset();
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi(iid, out, static_cast<IApplicationContext_ *>(this), this, { &IID_IApplicationContext_ });
    }

    HRESULT WINAPI SetContextNameObject(IAssemblyName_ *pName) override
    {
        void *ar = nullptr;
        if (pName && (!tt_peek_com_slot(pName, 1, &ar, false) || !com_slot_readable(pName, 2))) return E_POINTER;
        tt::SelfPin<ApplicationContextImpl> self_pin(this);
        NameRef next;
        if (pName) {
            { tt::AppCall app; reinterpret_cast<ULONG (WINAPI *)(void *)>(ar)(pName); }
            NameBox *raw = new (std::nothrow) NameBox(pName);
            if (!raw) { tt::com_release_safe(pName); return E_OUTOFMEMORY; }
            next = NameRef(raw);
        }
        NameRef old;
        pthread_mutex_lock(&lock_);
        old = std::move(name_);
        name_ = std::move(next);
        pthread_mutex_unlock(&lock_);
        old.reset();
        return S_OK;
    }

    HRESULT WINAPI GetContextNameObject(IAssemblyName_ **ppName) override
    {
        if (!ppName || !tt_mem_writable(ppName, sizeof(void *))) return E_INVALIDARG;
        NameBox *b = nullptr;
        {
            pthread_mutex_lock(&lock_);
            NameRef snap = name_;
            pthread_mutex_unlock(&lock_);
            b = snap.detach();
        }
        IAssemblyName_ *n = b ? b->p : nullptr;
        HRESULT hr = S_OK;
        if (b) {
            NameRef cur(b);
            tt::UnwindUndo cur_undo(b, [](void *p) { ((NameBox *)p)->unpin(); });
            if (n) {
                void *ar = nullptr;
                if (!tt_peek_com_slot(n, 1, &ar, false)) {
                    hr = E_FAIL;
                } else {
                    { tt::AppCall app; reinterpret_cast<ULONG (WINAPI *)(void *)>(ar)(n); }
                    if (!tt_poke_copy(ppName, &n, sizeof(n))) {
                        tt::com_release_safe(n);
                        hr = E_POINTER;
                    }
                }
            } else if (!tt_poke_copy(ppName, &n, sizeof(n))) {
                hr = E_POINTER;
            }
            cur_undo.end();
        } else {
            wr_ptr(ppName, nullptr);
        }
        return hr;
    }

    HRESULT WINAPI Set(const WCHAR *szName, void *pvValue, DWORD cbValue, DWORD dwFlags) override
    {
        std::u16string key;
        if (!szName || !tt_read_guest_wstr(szName, key) || key.empty()) return E_INVALIDARG;
        if (cbValue > 0 && (!pvValue || !tt_mem_readable(pvValue, cbValue))) return E_INVALIDARG;

        tt::TryBuf bytes;
        if (cbValue > 0) {
            if (!bytes.resize(cbValue)) return E_OUTOFMEMORY;
            if (!tt_peek_copy(bytes.bytes(), pvValue, cbValue)) return E_INVALIDARG;
        }

        pthread_mutex_lock(&lock_);
        bool found = false;
        for (auto &e : props_) {
            if (u16_icmp(e.key, key) == 0) {
                e.data = std::move(bytes);
                e.flags = dwFlags;
                found = true;
                break;
            }
        }
        if (!found) {
            if (!tt::try_vec_grow(props_, props_.size() + 1)) {
                pthread_mutex_unlock(&lock_);
                return E_OUTOFMEMORY;
            }
            Entry ne;
            ne.key = std::move(key);
            ne.data = std::move(bytes);
            ne.flags = dwFlags;
            props_.push_back(std::move(ne));
        }
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI Get(const WCHAR *szName, void *pvValue, DWORD *pcbValue, DWORD dwFlags) override
    {
        (void)dwFlags;
        std::u16string key;
        if (!szName || !tt_read_guest_wstr(szName, key) || key.empty()) return E_INVALIDARG;
        if (!pcbValue || !tt_mem_writable(pcbValue, sizeof(DWORD))) return E_INVALIDARG;

        DWORD cap = rd_u32(pcbValue);
        bool found = false;
        DWORD req = 0;
        tt::TryBuf snap;
        bool oom = false;
        pthread_mutex_lock(&lock_);
        for (const auto &e : props_) {
            if (u16_icmp(e.key, key) == 0) {
                found = true;
                req = (DWORD)e.data.size();
                if (req > 0 && pvValue && cap >= req) {
                    if (!snap.assign(e.data.data(), e.data.size())) oom = true;
                }
                break;
            }
        }
        pthread_mutex_unlock(&lock_);
        if (!found) {
            wr_u32(pcbValue, 0);
            return E_NOTFOUND;
        }
        if (oom) return E_OUTOFMEMORY;
        wr_u32(pcbValue, req);
        if (req == 0) return S_OK;
        if (!pvValue || cap < req) return HR_INSUFFICIENT_BUFFER;
        if (!tt_mem_writable(pvValue, req)) return E_POINTER;
        memcpy(pvValue, snap.data(), req);
        return S_OK;
    }

    HRESULT WINAPI GetDynamicDirectory(WCHAR *wzDynamicDir, DWORD *pdwSize) override
    {
        if (!pdwSize || !tt_mem_writable(pdwSize, sizeof(DWORD))) return E_INVALIDARG;
        pthread_mutex_lock(&lock_);
        for (const auto &e : props_) {
            if (u16_icmp(e.key, u"DYNAMIC_BASE") == 0 && e.data.size() >= sizeof(WCHAR)) {
                size_t chars = e.data.size() / sizeof(WCHAR);
                std::u16string s(chars, u'\0');
                memcpy(s.data(), e.data.data(), chars * sizeof(WCHAR));
                while (!s.empty() && s.back() == u'\0') s.pop_back();
                pthread_mutex_unlock(&lock_);
                return write_u16_buf(wzDynamicDir, pdwSize, s);
            }
        }
        pthread_mutex_unlock(&lock_);
        return HR_FILE_NOT_FOUND;
    }

    HRESULT WINAPI GetAppCacheDirectory(WCHAR *wzAppCacheDir, DWORD *pdwSize) override
    {
        if (!pdwSize || !tt_mem_writable(pdwSize, sizeof(DWORD))) return E_INVALIDARG;
        std::u16string dl = tt_utf8_to_u16(get_download_cache_win());
        return write_u16_buf(wzAppCacheDir, pdwSize, dl);
    }

    HRESULT WINAPI RegisterKnownAssembly(IAssemblyName_ *pName, const WCHAR *pwzAsmURL,
                                         void **ppAsmOut) override
    {
        if (ppAsmOut) {
            if (!tt_mem_writable(ppAsmOut, sizeof(void *))) return E_POINTER;
            wr_ptr(ppAsmOut, nullptr);
        }
        void *ar = nullptr;
        if (!pName || !tt_peek_com_slot(pName, 1, &ar, false) || !com_slot_readable(pName, 2)) return E_INVALIDARG;
        std::u16string url;
        if (!pwzAsmURL || !tt_read_guest_wstr(pwzAsmURL, url) || url.empty()) return E_INVALIDARG;

        tt::SelfPin<ApplicationContextImpl> self_pin(this);

        { tt::AppCall app; reinterpret_cast<ULONG (WINAPI *)(void *)>(ar)(pName); }
        NameBox *raw = new (std::nothrow) NameBox(pName);
        if (!raw) { tt::com_release_safe(pName); return E_OUTOFMEMORY; }
        NameRef ref(raw);

        KnownAssemblyImpl *out_asm = nullptr;
        if (ppAsmOut) {
            out_asm = new (std::nothrow) KnownAssemblyImpl(ref, url);
            if (!out_asm) return E_OUTOFMEMORY;
        }

        NameRef old_ref;
        bool oom = false;
        pthread_mutex_lock(&lock_);
        bool replaced = false;
        for (auto &ka : known_asms_) {
            if (u16_icmp(ka.url, url) == 0) {
                old_ref = std::move(ka.name);
                ka.name = ref;
                ka.url = url;
                replaced = true;
                break;
            }
        }
        if (!replaced) {
            if (!tt::try_vec_grow(known_asms_, known_asms_.size() + 1)) {
                oom = true;
            } else {
                known_asms_.push_back({ ref, std::move(url) });
            }
        }
        pthread_mutex_unlock(&lock_);
        old_ref.reset();
        if (oom) {
            if (out_asm) out_asm->Release();
            return E_OUTOFMEMORY;
        }
        if (out_asm) {
            IAssembly_ *iface = static_cast<IAssembly_ *>(out_asm);
            if (!tt_poke_copy(ppAsmOut, &iface, sizeof iface)) {
                out_asm->Release();
                return E_POINTER;
            }
        }
        return S_OK;
    }

    HRESULT WINAPI PrefetchAppConfigFile() override { return S_OK; }

    HRESULT WINAPI SxsActivateContext(ULONG_PTR *lpCookie) override
    {
        if (!lpCookie || !tt_mem_writable(lpCookie, sizeof(ULONG_PTR))) return E_INVALIDARG;
        ULONG_PTR zero = 0;
        memcpy(lpCookie, &zero, sizeof zero);
        return S_FALSE;
    }

    HRESULT WINAPI SxsDeactivateContext(ULONG_PTR ulCookie) override
    {
        (void)ulCookie;
        return S_OK;
    }
};

/* ------------------------------------------------------------------ IAssemblyName */

static bool is_hex16(char16_t c)
{
    return (c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f') || (c >= u'A' && c <= u'F');
}

static uint8_t hexval16(char16_t c)
{
    if (c >= u'0' && c <= u'9') return (uint8_t)(c - u'0');
    if (c >= u'a' && c <= u'f') return (uint8_t)(c - u'a' + 10);
    if (c >= u'A' && c <= u'F') return (uint8_t)(c - u'A' + 10);
    return 0;
}

static bool append_bytes_hex16(std::u16string &out, const uint8_t *data, size_t len)
{
    static constexpr char16_t hex[] = u"0123456789abcdef";
    size_t nhex = 0, need = 0;
    if (!tt::checked_mul(len, (size_t)2u, &nhex) ||
        __builtin_add_overflow(out.size(), nhex, &need) ||
        !tt::try_str_reserve(out, need))
        return false;
    for (size_t i = 0; i < len; i++) {
        out.push_back(hex[(data[i] >> 4) & 0xF]);
        out.push_back(hex[data[i] & 0xF]);
    }
    return true;
}

static bool bytes_to_hex16(const uint8_t *data, size_t len, std::u16string &out)
{
    out.clear();
    return append_bytes_hex16(out, data, len);
}

static bool compute_pubkey_token(const uint8_t *pubkey, size_t len, uint8_t tok[8])
{
    if (!pubkey || len == 0) return false;
    uint8_t hash[20] = {};
    unsigned int hlen = 0;
    if (EVP_Digest(pubkey, len, hash, &hlen, EVP_sha1(), nullptr) != 1 || hlen != 20)
        return false;
    for (int i = 0; i < 8; i++) tok[i] = hash[19 - i];
    return true;
}

static const char16_t *pekind_canonical_name(PEKIND_ pk)
{
    switch (pk) {
    case peMSIL_:  return u"msil";
    case peI386_:  return u"x86";
    case peIA64_:  return u"ia64";
    case peAMD64_: return u"amd64";
    case peARM_:   return u"arm";
    default:       return nullptr;
    }
}

static bool parse_pekind_name(const std::u16string &s, PEKIND_ &out)
{
    if (u16_icmp(s, u"msil") == 0)       { out = peMSIL_;  return true; }
    if (u16_icmp(s, u"x86") == 0)        { out = peI386_;  return true; }
    if (u16_icmp(s, u"ia64") == 0)       { out = peIA64_;  return true; }
    if (u16_icmp(s, u"amd64") == 0)      { out = peAMD64_; return true; }
    if (u16_icmp(s, u"arm") == 0)        { out = peARM_;   return true; }
    if (u16_icmp(s, u"none") == 0)       { out = peNone_;  return true; }
    return false;
}

static std::u16string trim_ws16(const std::u16string &s)
{
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == u' ' || s[a] == u'\t')) a++;
    while (b > a && (s[b - 1] == u' ' || s[b - 1] == u'\t')) b--;
    return s.substr(a, b - a);
}

static std::u16string u16_from_uint(unsigned v)
{
    char buf[16];
    int n = snprintf(buf, sizeof buf, "%u", v);
    std::u16string out;
    out.reserve((size_t)n);
    for (int i = 0; i < n; i++) out.push_back((char16_t)(unsigned char)buf[i]);
    return out;
}

class AssemblyNameImpl;
static pthread_mutex_t g_live_asm_names_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<AssemblyNameImpl *> g_live_asm_names;

class AssemblyNameImpl final : public tt::Com<AssemblyNameImpl, IAssemblyName_> {
public:
    static constexpr uint64_t kMagic = 0x545441534D4E414DULL; /* "TTASMNAM" */
    LONG live_refs_ = 1;
    uint64_t magic_ = kMagic;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    bool finalized_ = false;

    std::u16string gac_path_;

    bool has_name_ = false;
    std::u16string name_;

    WORD version_[4] = { 0, 0, 0, 0 };
    uint8_t ver_mask_ = 0; /* bits 0..3: major, minor, build, revision */

    bool has_culture_ = false;
    std::u16string culture_; /* empty string == neutral */

    bool has_pubkey_token_ = false;
    bool null_pubkey_token_ = false;
    uint8_t pubkey_token_[8] = {};

    bool has_pubkey_ = false;
    bool null_pubkey_ = false;
    tt::TryBuf pubkey_;

    PEKIND_ pekind_ = peNone_;
    std::u16string procarch_; /* preserves original spelling for GetDisplayName */

    bool has_custom_ = false;
    tt::TryBuf custom_;

    bool has_retarget_ = false;
    BOOL retarget_ = 0;

    /* Generic storage for remaining ASM_NAME_* properties */
    tt::TryBuf extra_[ASM_NAME_MAX_PARAMS_];
    bool has_extra_[ASM_NAME_MAX_PARAMS_] = {};

    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&live_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&live_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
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

    bool published_ = false;
    AssemblyNameImpl() = default;
    bool publish()
    {
        pthread_mutex_lock(&g_live_asm_names_lock);
        if (!tt::try_hash_insert_probe(g_live_asm_names)) {
            pthread_mutex_unlock(&g_live_asm_names_lock);
            return false;
        }
        g_live_asm_names.insert(this);
        published_ = true;
        pthread_mutex_unlock(&g_live_asm_names_lock);
        return true;
    }
    ~AssemblyNameImpl()
    {
        if (published_) {
            pthread_mutex_lock(&g_live_asm_names_lock);
            g_live_asm_names.erase(this);
            pthread_mutex_unlock(&g_live_asm_names_lock);
        }
        magic_ = 0;
        pthread_mutex_destroy(&lock_);
    }

    /* Returns an owning ref if iface is a live Titania AssemblyNameImpl (no untrusted guest QI). */
    static AssemblyNameImpl *try_cast(IAssemblyName_ *iface)
    {
        if (!iface) return nullptr;
        AssemblyNameImpl *impl = nullptr;
        pthread_mutex_lock(&g_live_asm_names_lock);
        auto it = g_live_asm_names.find(static_cast<AssemblyNameImpl *>(iface));
        if (it != g_live_asm_names.end() && (*it)->magic_ == kMagic && (*it)->try_addref())
            impl = *it;
        pthread_mutex_unlock(&g_live_asm_names_lock);
        return impl;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        wr_ptr(out, nullptr);
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        GUID g;
        memcpy(&g, piid, sizeof g);
        if (g == IID_TitaniaAsmNameInt_) {
            AddRef();
            wr_ptr(out, this);
            return S_OK;
        }
        if (g == IID_IUnknown || g == IID_IAssemblyName_) {
            AddRef();
            wr_ptr(out, static_cast<IAssemblyName_ *>(this));
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT parse_version_str(const std::u16string &val)
    {
        if (val.empty()) return FUSION_E_INVALID_NAME_;
        size_t pos = 0;
        int idx = 0;
        WORD tmp[4] = {};
        uint8_t mask = 0;
        while (idx < 4) {
            size_t dot = val.find(u'.', pos);
            std::u16string part = (dot == std::u16string::npos) ? val.substr(pos) : val.substr(pos, dot - pos);
            if (part.empty()) return FUSION_E_INVALID_NAME_;
            unsigned long num = 0;
            for (char16_t c : part) {
                if (c < u'0' || c > u'9') return FUSION_E_INVALID_NAME_;
                num = num * 10 + (unsigned)(c - u'0');
                if (num > 0xFFFF) return FUSION_E_INVALID_NAME_;
            }
            tmp[idx] = (WORD)num;
            mask |= (uint8_t)(1u << idx);
            idx++;
            if (dot == std::u16string::npos) break;
            pos = dot + 1;
            if (idx == 4) return FUSION_E_INVALID_NAME_; /* too many dots */
        }
        memcpy(version_, tmp, sizeof version_);
        ver_mask_ = mask;
        return S_OK;
    }

    HRESULT parse_pubkey_token_str(const std::u16string &val)
    {
        if (u16_icmp(val, u"null") == 0) {
            has_pubkey_token_ = false;
            null_pubkey_token_ = true;
            return S_OK;
        }
        if (val.size() != 16) return FUSION_E_INVALID_NAME_;
        uint8_t tok[8];
        for (size_t i = 0; i < 16; i++) {
            if (!is_hex16(val[i])) return FUSION_E_INVALID_NAME_;
        }
        for (size_t i = 0; i < 8; i++)
            tok[i] = (uint8_t)((hexval16(val[i * 2]) << 4) | hexval16(val[i * 2 + 1]));
        memcpy(pubkey_token_, tok, 8);
        has_pubkey_token_ = true;
        null_pubkey_token_ = false;
        return S_OK;
    }

    HRESULT parse_pubkey_str(const std::u16string &val)
    {
        if (u16_icmp(val, u"null") == 0) {
            pubkey_.reset();
            has_pubkey_ = false;
            null_pubkey_ = true;
            return S_OK;
        }
        if (val.empty() || (val.size() & 1) != 0) return FUSION_E_INVALID_NAME_;
        for (size_t i = 0; i < val.size(); i++)
            if (!is_hex16(val[i])) return FUSION_E_INVALID_NAME_;
        tt::TryBuf bytes;
        if (!bytes.resize(val.size() / 2)) return E_OUTOFMEMORY;
        for (size_t i = 0; i < bytes.size(); i++)
            bytes.bytes()[i] = (uint8_t)((hexval16(val[i * 2]) << 4) | hexval16(val[i * 2 + 1]));
        pubkey_ = std::move(bytes);
        has_pubkey_ = true;
        null_pubkey_ = false;
        if (compute_pubkey_token(pubkey_.bytes(), pubkey_.size(), pubkey_token_)) {
            has_pubkey_token_ = true;
            null_pubkey_token_ = false;
        }
        return S_OK;
    }

    HRESULT parse_custom_str(const std::u16string &val)
    {
        if (u16_icmp(val, u"null") == 0) {
            custom_.reset();
            has_custom_ = false;
            return S_OK;
        }
        if ((val.size() & 1) != 0) return FUSION_E_INVALID_NAME_;
        for (size_t i = 0; i < val.size(); i++)
            if (!is_hex16(val[i])) return FUSION_E_INVALID_NAME_;
        tt::TryBuf bytes;
        if (!bytes.resize(val.size() / 2)) return E_OUTOFMEMORY;
        for (size_t i = 0; i < bytes.size(); i++)
            bytes.bytes()[i] = (uint8_t)((hexval16(val[i * 2]) << 4) | hexval16(val[i * 2 + 1]));
        custom_ = std::move(bytes);
        has_custom_ = true;
        return S_OK;
    }

    HRESULT parse_display_name(const std::u16string &input)
    {
        /* Find first comma outside quotes */
        size_t comma = std::u16string::npos;
        char16_t quote = 0;
        for (size_t i = 0; i < input.size(); i++) {
            char16_t c = input[i];
            if (quote) {
                if (c == quote) quote = 0;
            } else if (c == u'"' || c == u'\'') {
                quote = c;
            } else if (c == u',') {
                comma = i;
                break;
            }
        }
        if (quote) return FUSION_E_INVALID_NAME_;

        std::u16string simple = trim_ws16((comma == std::u16string::npos) ? input : input.substr(0, comma));
        if (simple.empty()) return FUSION_E_INVALID_NAME_;
        if (simple.front() == u'"' || simple.front() == u'\'') {
            char16_t qc = simple.front();
            if (simple.size() < 2 || simple.back() != qc) return FUSION_E_INVALID_NAME_;
            simple = simple.substr(1, simple.size() - 2);
            if (simple.find(qc) != std::u16string::npos) return FUSION_E_INVALID_NAME_;
        } else {
            if (simple.find(u'"') != std::u16string::npos || simple.find(u'\'') != std::u16string::npos)
                return FUSION_E_INVALID_NAME_;
            if (comma == std::u16string::npos && simple.find(u' ') != std::u16string::npos)
                return FUSION_E_INVALID_NAME_;
        }
        if (simple.empty()) return FUSION_E_INVALID_NAME_;
        for (char16_t c : simple) {
            if (c == u'/' || c == u'\\' || c == u':' || c == u'=' || c < 0x20)
                return FUSION_E_INVALID_NAME_;
        }
        has_name_ = true;
        name_ = simple;

        if (comma == std::u16string::npos) return S_OK;

        size_t pos = comma + 1;
        while (pos <= input.size()) {
            /* Scan next segment up to unquoted comma */
            size_t seg_end = pos;
            char16_t q = 0;
            while (seg_end < input.size()) {
                char16_t c = input[seg_end];
                if (q) {
                    if (c == q) q = 0;
                } else if (c == u'"' || c == u'\'') {
                    q = c;
                } else if (c == u',') {
                    break;
                }
                seg_end++;
            }
            if (q) return FUSION_E_INVALID_NAME_;

            std::u16string seg = trim_ws16(input.substr(pos, seg_end - pos));
            if (seg.empty()) return FUSION_E_INVALID_NAME_;

            size_t eq = seg.find(u'=');
            if (eq == std::u16string::npos) return FUSION_E_INVALID_NAME_;
            std::u16string key = trim_ws16(seg.substr(0, eq));
            std::u16string raw_val = trim_ws16(seg.substr(eq + 1));
            if (key.empty() || raw_val.empty()) return FUSION_E_INVALID_NAME_;

            /* Unquote value if quoted; reject stray quotes */
            std::u16string val;
            if (raw_val.front() == u'"' || raw_val.front() == u'\'') {
                char16_t qc = raw_val.front();
                if (raw_val.size() < 2 || raw_val.back() != qc) return FUSION_E_INVALID_NAME_;
                val = raw_val.substr(1, raw_val.size() - 2);
                if (val.find(qc) != std::u16string::npos) return FUSION_E_INVALID_NAME_;
            } else {
                if (raw_val.find(u'"') != std::u16string::npos || raw_val.find(u'\'') != std::u16string::npos)
                    return FUSION_E_INVALID_NAME_;
                val = raw_val;
            }

            HRESULT hr = S_OK;
            if (u16_icmp(key, u"Version") == 0) {
                hr = parse_version_str(val);
            } else if (u16_icmp(key, u"Culture") == 0 || u16_icmp(key, u"Language") == 0) {
                has_culture_ = true;
                culture_ = (u16_icmp(val, u"neutral") == 0) ? std::u16string() : val;
            } else if (u16_icmp(key, u"PublicKeyToken") == 0) {
                hr = parse_pubkey_token_str(val);
            } else if (u16_icmp(key, u"PublicKey") == 0) {
                hr = parse_pubkey_str(val);
            } else if (u16_icmp(key, u"processorArchitecture") == 0) {
                PEKIND_ pk = peNone_;
                if (!parse_pekind_name(val, pk)) return FUSION_E_INVALID_NAME_;
                pekind_ = pk;
                procarch_ = val;
            } else if (u16_icmp(key, u"Custom") == 0) {
                hr = parse_custom_str(val);
            } else if (u16_icmp(key, u"Retargetable") == 0) {
                if (u16_icmp(val, u"Yes") == 0) { has_retarget_ = true; retarget_ = 1; }
                else if (u16_icmp(val, u"No") == 0) { has_retarget_ = true; retarget_ = 0; }
                else hr = FUSION_E_INVALID_NAME_;
            }
            /* Unknown properties (e.g. BadProp=42) are ignored on Windows. */
            if (hr_failed(hr)) return hr;

            if (seg_end >= input.size()) break;
            pos = seg_end + 1;
        }
        return S_OK;
    }

    HRESULT WINAPI SetProperty(DWORD PropertyId, void *pvProperty, DWORD cbProperty) override
    {
        if (PropertyId >= ASM_NAME_MAX_PARAMS_) return E_INVALIDARG;
        if (cbProperty > 0 && (!pvProperty || !tt_mem_readable(pvProperty, cbProperty)))
            return E_INVALIDARG;

        tt::TryBuf in_bytes;
        if (cbProperty > 0 && pvProperty) {
            if (!in_bytes.resize(cbProperty)) {
                pthread_mutex_lock(&lock_);
                bool fin = finalized_;
                pthread_mutex_unlock(&lock_);
                return fin ? HR_UNEXPECTED : E_OUTOFMEMORY;
            }
            if (!tt_peek_copy(in_bytes.bytes(), pvProperty, cbProperty)) return E_INVALIDARG;
        }

        pthread_mutex_lock(&lock_);
        if (finalized_) { pthread_mutex_unlock(&lock_); return HR_UNEXPECTED; }

        HRESULT hr = S_OK;
        /* Clearing a property when cbProperty == 0 (or pvProperty == NULL) */
        if (cbProperty == 0 || !pvProperty) {
            switch (PropertyId) {
            case ASM_NAME_NAME_:            has_name_ = false; name_.clear(); break;
            case ASM_NAME_MAJOR_VERSION_:   ver_mask_ &= ~(uint8_t)1; version_[0] = 0; break;
            case ASM_NAME_MINOR_VERSION_:   ver_mask_ &= ~(uint8_t)2; version_[1] = 0; break;
            case ASM_NAME_BUILD_NUMBER_:    ver_mask_ &= ~(uint8_t)4; version_[2] = 0; break;
            case ASM_NAME_REVISION_NUMBER_: ver_mask_ &= ~(uint8_t)8; version_[3] = 0; break;
            case ASM_NAME_CULTURE_:         has_culture_ = false; culture_.clear(); break;
            case ASM_NAME_PUBLIC_KEY_TOKEN_: has_pubkey_token_ = false; null_pubkey_token_ = false; break;
            case ASM_NAME_PUBLIC_KEY_:      has_pubkey_ = false; null_pubkey_ = false; pubkey_.reset(); break;
            case ASM_NAME_NULL_PUBLIC_KEY_TOKEN_: has_pubkey_token_ = false; null_pubkey_token_ = true; break;
            case ASM_NAME_NULL_PUBLIC_KEY_: has_pubkey_ = false; null_pubkey_ = true; pubkey_.reset(); break;
            case ASM_NAME_CUSTOM_:          has_custom_ = false; custom_.reset(); break;
            case ASM_NAME_NULL_CUSTOM_:     has_custom_ = false; custom_.reset(); break;
            case ASM_NAME_ARCHITECTURE_:    pekind_ = peNone_; procarch_.clear(); break;
            case ASM_NAME_RETARGET_:        has_retarget_ = false; retarget_ = 0; break;
            default:
                has_extra_[PropertyId] = false;
                extra_[PropertyId].reset();
                break;
            }
            pthread_mutex_unlock(&lock_);
            return S_OK;
        }

        const uint8_t *src = in_bytes.bytes();
        auto read_u16_prop = [&](std::u16string &dst) -> HRESULT {
            if (cbProperty < sizeof(WCHAR) || (cbProperty & 1) != 0) return E_INVALIDARG;
            size_t chars = cbProperty / sizeof(WCHAR);
            size_t bytes = 0;
            if (!tt::checked_mul(chars, sizeof(char16_t), &bytes) || !tt::try_alloc_probe(bytes))
                return E_OUTOFMEMORY;
            std::u16string tmp(chars, u'\0');
            memcpy(tmp.data(), src, cbProperty);
            size_t nul = tmp.find(u'\0');
            if (nul != std::u16string::npos) tmp.resize(nul);
            dst = std::move(tmp);
            return S_OK;
        };

        switch (PropertyId) {
        case ASM_NAME_NAME_:
            hr = read_u16_prop(name_);
            if (hr_ok(hr)) has_name_ = true;
            break;
        case ASM_NAME_MAJOR_VERSION_:
            if (cbProperty != sizeof(WORD)) { hr = E_INVALIDARG; break; }
            version_[0] = rd_u16(src); ver_mask_ |= 1;
            break;
        case ASM_NAME_MINOR_VERSION_:
            if (cbProperty != sizeof(WORD)) { hr = E_INVALIDARG; break; }
            version_[1] = rd_u16(src); ver_mask_ |= 2;
            break;
        case ASM_NAME_BUILD_NUMBER_:
            if (cbProperty != sizeof(WORD)) { hr = E_INVALIDARG; break; }
            version_[2] = rd_u16(src); ver_mask_ |= 4;
            break;
        case ASM_NAME_REVISION_NUMBER_:
            if (cbProperty != sizeof(WORD)) { hr = E_INVALIDARG; break; }
            version_[3] = rd_u16(src); ver_mask_ |= 8;
            break;
        case ASM_NAME_CULTURE_: {
            std::u16string c;
            hr = read_u16_prop(c);
            if (hr_ok(hr)) {
                has_culture_ = true;
                culture_ = (u16_icmp(c, u"neutral") == 0) ? std::u16string() : std::move(c);
            }
            break;
        }
        case ASM_NAME_PUBLIC_KEY_TOKEN_:
            if (cbProperty != 8) { hr = E_INVALIDARG; break; }
            memcpy(pubkey_token_, src, 8);
            has_pubkey_token_ = true;
            null_pubkey_token_ = false;
            break;
        case ASM_NAME_PUBLIC_KEY_: {
            pubkey_ = std::move(in_bytes);
            has_pubkey_ = true;
            null_pubkey_ = false;
            if (compute_pubkey_token(pubkey_.bytes(), pubkey_.size(), pubkey_token_)) {
                has_pubkey_token_ = true;
                null_pubkey_token_ = false;
            }
            break;
        }
        case ASM_NAME_CUSTOM_: {
            custom_ = std::move(in_bytes);
            has_custom_ = true;
            break;
        }
        case ASM_NAME_ARCHITECTURE_: {
            if (cbProperty != sizeof(DWORD)) { hr = E_INVALIDARG; break; }
            DWORD v = rd_u32(src);
            if (v > peARM_) { hr = E_INVALIDARG; break; }
            pekind_ = (PEKIND_)v;
            const char16_t *cn = pekind_canonical_name(pekind_);
            procarch_ = cn ? std::u16string(cn) : std::u16string();
            break;
        }
        case ASM_NAME_RETARGET_:
            if (cbProperty != sizeof(BOOL)) { hr = E_INVALIDARG; break; }
            retarget_ = rd_u32(src) ? 1 : 0;
            has_retarget_ = true;
            break;
        case ASM_NAME_NULL_PUBLIC_KEY_:
            has_pubkey_ = false; null_pubkey_ = true; pubkey_.reset();
            break;
        case ASM_NAME_NULL_PUBLIC_KEY_TOKEN_:
            has_pubkey_token_ = false; null_pubkey_token_ = true;
            break;
        case ASM_NAME_NULL_CUSTOM_:
            has_custom_ = false; custom_.reset();
            break;
        default: {
            extra_[PropertyId] = std::move(in_bytes);
            has_extra_[PropertyId] = true;
            break;
        }
        }
        pthread_mutex_unlock(&lock_);
        return hr;
    }

    HRESULT WINAPI GetProperty(DWORD PropertyId, void *pvProperty, DWORD *pcbProperty) override
    {
        if (!pcbProperty || !tt_mem_writable(pcbProperty, sizeof(DWORD))) return E_INVALIDARG;
        if (PropertyId >= ASM_NAME_MAX_PARAMS_) return E_INVALIDARG;

        DWORD cap = rd_u32(pcbProperty);
        bool is_u16 = false;
        bool present = false;
        bool oom = false;
        std::u16string u16_snap;
        tt::TryBuf bytes_snap;
        uint8_t small_buf[8] = {};
        DWORD req = 0;

        pthread_mutex_lock(&lock_);

        if (PropertyId == ASM_NAME_NULL_PUBLIC_KEY_) {
            HRESULT hr = null_pubkey_ ? S_OK : S_FALSE;
            pthread_mutex_unlock(&lock_);
            return hr;
        }
        if (PropertyId == ASM_NAME_NULL_PUBLIC_KEY_TOKEN_) {
            HRESULT hr = null_pubkey_token_ ? S_OK : S_FALSE;
            pthread_mutex_unlock(&lock_);
            return hr;
        }
        if (PropertyId == ASM_NAME_NULL_CUSTOM_) {
            HRESULT hr = has_custom_ ? S_FALSE : S_OK;
            pthread_mutex_unlock(&lock_);
            return hr;
        }

        auto snap_bytes = [&](const void *src, DWORD n) {
            present = true;
            req = n;
            if (n == 0 || !pvProperty || cap < n) return;
            if (n <= sizeof(small_buf)) memcpy(small_buf, src, n);
            else if (!bytes_snap.assign(src, n)) oom = true;
        };

        auto snap_u16 = [&](bool has, const std::u16string &s) {
            is_u16 = true;
            present = has;
            if (!has) return;
            if (s.size() >= (size_t)0x3ffffffeu) { oom = true; return; }
            req = (DWORD)((s.size() + 1) * sizeof(WCHAR));
            if (pvProperty && cap >= req) {
                if (!tt::try_alloc_probe(req)) { oom = true; return; }
                u16_snap = s;
            }
        };

        switch (PropertyId) {
        case ASM_NAME_NAME_:
            snap_u16(has_name_, name_);
            break;
        case ASM_NAME_MAJOR_VERSION_:
            if (ver_mask_ & 1) snap_bytes(&version_[0], sizeof(WORD));
            break;
        case ASM_NAME_MINOR_VERSION_:
            if (ver_mask_ & 2) snap_bytes(&version_[1], sizeof(WORD));
            break;
        case ASM_NAME_BUILD_NUMBER_:
            if (ver_mask_ & 4) snap_bytes(&version_[2], sizeof(WORD));
            break;
        case ASM_NAME_REVISION_NUMBER_:
            if (ver_mask_ & 8) snap_bytes(&version_[3], sizeof(WORD));
            break;
        case ASM_NAME_CULTURE_:
            snap_u16(has_culture_, culture_);
            break;
        case ASM_NAME_PUBLIC_KEY_TOKEN_:
            if (has_pubkey_token_) snap_bytes(pubkey_token_, 8);
            break;
        case ASM_NAME_PUBLIC_KEY_:
            if (has_pubkey_) snap_bytes(pubkey_.data(), (DWORD)pubkey_.size());
            break;
        case ASM_NAME_CUSTOM_:
            if (has_custom_) snap_bytes(custom_.data(), (DWORD)custom_.size());
            break;
        case ASM_NAME_ARCHITECTURE_:
            if (pekind_ != peNone_) snap_bytes(&pekind_, sizeof(DWORD));
            break;
        case ASM_NAME_RETARGET_:
            if (has_retarget_) snap_bytes(&retarget_, sizeof(BOOL));
            break;
        default:
            if (has_extra_[PropertyId])
                snap_bytes(extra_[PropertyId].data(), (DWORD)extra_[PropertyId].size());
            break;
        }
        pthread_mutex_unlock(&lock_);

        if (oom) return E_OUTOFMEMORY;
        if (!present) {
            wr_u32(pcbProperty, 0);
            return S_OK;
        }
        wr_u32(pcbProperty, req);
        if (!is_u16 && req == 0) return S_OK;
        if (!pvProperty || cap < req) return HR_INSUFFICIENT_BUFFER;
        if (!tt_mem_writable(pvProperty, req)) return E_POINTER;
        if (is_u16) {
            if (!u16_snap.empty()) memcpy(pvProperty, u16_snap.data(), u16_snap.size() * sizeof(WCHAR));
            wr_u16((uint8_t *)pvProperty + u16_snap.size() * sizeof(WCHAR), 0);
        } else if (req <= sizeof(small_buf)) {
            memcpy(pvProperty, small_buf, req);
        } else {
            memcpy(pvProperty, bytes_snap.data(), req);
        }
        return S_OK;
    }

    HRESULT WINAPI Finalize() override
    {
        pthread_mutex_lock(&lock_);
        finalized_ = true;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    bool format_display_locked(DWORD flags, std::u16string &out) const
    {
        out.clear();
        auto append_n = [&](const char16_t *s, size_t n) -> bool {
            size_t need = 0;
            if (__builtin_add_overflow(out.size(), n, &need) || !tt::try_str_reserve(out, need))
                return false;
            out.append(s, n);
            return true;
        };
        auto append_s = [&](const std::u16string &s) -> bool { return append_n(s.data(), s.size()); };
        auto append_lit = [&](const char16_t *s) -> bool { return append_n(s, std::char_traits<char16_t>::length(s)); };
        if (!append_s(name_)) return false;
        if ((flags & ASM_DISPLAYF_VERSION_) && (ver_mask_ & 1)) {
            if (!append_lit(u", Version=") || !append_s(u16_from_uint(version_[0]))) return false;
            for (int i = 1; i < 4 && (ver_mask_ & (1u << i)); i++) {
                if (!append_lit(u".") || !append_s(u16_from_uint(version_[i]))) return false;
            }
        }
        if ((flags & ASM_DISPLAYF_CULTURE_) && has_culture_) {
            if (!append_lit(u", Culture=")) return false;
            if (culture_.empty() ? !append_lit(u"neutral") : !append_s(culture_)) return false;
        }
        if (flags & ASM_DISPLAYF_PUBLIC_KEY_TOKEN_) {
            if (has_pubkey_token_) {
                if (!append_lit(u", PublicKeyToken=") || !append_bytes_hex16(out, pubkey_token_, 8)) return false;
            } else if (null_pubkey_token_) {
                if (!append_lit(u", PublicKeyToken=null")) return false;
            }
        }
        if ((flags & ASM_DISPLAYF_PUBLIC_KEY_) && has_pubkey_) {
            if (!append_lit(u", PublicKey=") || !append_bytes_hex16(out, pubkey_.bytes(), pubkey_.size())) return false;
        }
        if ((flags & ASM_DISPLAYF_CUSTOM_) && has_custom_) {
            if (!append_lit(u", Custom=") || !append_bytes_hex16(out, custom_.bytes(), custom_.size())) return false;
        }
        if ((flags & ASM_DISPLAYF_RETARGET_) && has_retarget_ && retarget_) {
            if (!append_lit(u", Retargetable=Yes")) return false;
        }
        if ((flags & ASM_DISPLAYF_PROCESSORARCHITECTURE_) && pekind_ != peNone_) {
            const char16_t *cn = pekind_canonical_name(pekind_);
            if (!procarch_.empty() || cn) {
                if (!append_lit(u", processorArchitecture=")) return false;
                if (!procarch_.empty() ? !append_s(procarch_) : !append_lit(cn)) return false;
            }
        }
        return true;
    }

    HRESULT WINAPI GetDisplayName(WCHAR *szDisplayName, DWORD *pccDisplayName, DWORD dwDisplayFlags) override
    {
        if (!pccDisplayName || !tt_mem_writable(pccDisplayName, sizeof(DWORD))) return E_INVALIDARG;

        pthread_mutex_lock(&lock_);
        if (!has_name_ || name_.empty()) {
            pthread_mutex_unlock(&lock_);
            return FUSION_E_INVALID_NAME_;
        }
        DWORD effective_flags = (dwDisplayFlags == 0) ? ASM_DISPLAYF_FULL_ : dwDisplayFlags;
        std::u16string result;
        bool ok = format_display_locked(effective_flags, result);
        pthread_mutex_unlock(&lock_);
        if (!ok) return E_OUTOFMEMORY;

        return write_u16_buf(szDisplayName, pccDisplayName, result);
    }

    HRESULT WINAPI Reserved(const GUID *refIID, tt::IUnknown *pUnkReserved1, tt::IUnknown *pUnkReserved2,
                            const WCHAR *szReserved, LONGLONG llReserved, void *pvReserved,
                            DWORD cbReserved, void **ppReserved) override
    {
        (void)refIID; (void)pUnkReserved1; (void)pUnkReserved2; (void)szReserved;
        (void)llReserved; (void)pvReserved; (void)cbReserved; (void)ppReserved;
        return E_NOTIMPL;
    }

    HRESULT WINAPI GetName(DWORD *lpcwBuffer, WCHAR *pwzName) override
    {
        if (!lpcwBuffer || !tt_mem_writable(lpcwBuffer, sizeof(DWORD))) return E_INVALIDARG;

        pthread_mutex_lock(&lock_);
        if (!has_name_) {
            pthread_mutex_unlock(&lock_);
            wr_u32(lpcwBuffer, 0);
            return S_OK;
        }
        std::u16string n = name_;
        pthread_mutex_unlock(&lock_);

        return write_u16_buf(pwzName, lpcwBuffer, n);
    }

    HRESULT WINAPI GetVersion(DWORD *pdwVersionHi, DWORD *pdwVersionLow) override
    {
        if (!pdwVersionHi || !pdwVersionLow) return E_INVALIDARG;
        if (!tt_mem_writable(pdwVersionHi, sizeof(DWORD)) || !tt_mem_writable(pdwVersionLow, sizeof(DWORD)))
            return E_POINTER;

        wr_u32(pdwVersionHi, 0);
        wr_u32(pdwVersionLow, 0);

        pthread_mutex_lock(&lock_);
        if ((ver_mask_ & 0x0F) != 0x0F) {
            pthread_mutex_unlock(&lock_);
            return FUSION_E_INVALID_NAME_;
        }
        DWORD hi = ((DWORD)version_[0] << 16) | version_[1];
        DWORD lo = ((DWORD)version_[2] << 16) | version_[3];
        pthread_mutex_unlock(&lock_);

        wr_u32(pdwVersionHi, hi);
        wr_u32(pdwVersionLow, lo);
        return S_OK;
    }

    struct Snapshot {
        bool has_name = false;
        std::u16string name;
        WORD version[4] = {};
        uint8_t ver_mask = 0;
        bool has_culture = false;
        std::u16string culture;
        bool has_pubkey_token = false;
        bool null_pubkey_token = false;
        uint8_t pubkey_token[8] = {};
        PEKIND_ pekind = peNone_;
        bool has_custom = false;
        tt::TryBuf custom;
        bool has_retarget = false;
        BOOL retarget = 0;
    };

    bool try_identity(AsmIdentity &id)
    {
        pthread_mutex_lock(&lock_);
        if (!tt::try_str_reserve(id.name, name_.size()) ||
            !tt::try_str_reserve(id.culture, culture_.size())) {
            pthread_mutex_unlock(&lock_);
            return false;
        }
        id.name = name_;
        memcpy(id.version, version_, sizeof id.version);
        id.culture = culture_;
        memcpy(id.pubkey_token, pubkey_token_, 8);
        id.pekind = pekind_;
        pthread_mutex_unlock(&lock_);
        return true;
    }

    AsmIdentity identity()
    {
        AsmIdentity id;
        pthread_mutex_lock(&lock_);
        id.name = name_;
        memcpy(id.version, version_, sizeof id.version);
        id.culture = culture_;
        memcpy(id.pubkey_token, pubkey_token_, 8);
        id.pekind = pekind_;
        pthread_mutex_unlock(&lock_);
        return id;
    }

    Snapshot snapshot()
    {
        Snapshot s;
        pthread_mutex_lock(&lock_);
        s.has_name = has_name_;
        s.name = name_;
        memcpy(s.version, version_, sizeof s.version);
        s.ver_mask = ver_mask_;
        s.has_culture = has_culture_;
        s.culture = culture_;
        s.has_pubkey_token = has_pubkey_token_;
        s.null_pubkey_token = null_pubkey_token_;
        memcpy(s.pubkey_token, pubkey_token_, 8);
        s.pekind = pekind_;
        s.has_custom = has_custom_;
        if (has_custom_) (void)s.custom.assign(custom_.data(), custom_.size());
        s.has_retarget = has_retarget_;
        s.retarget = retarget_;
        pthread_mutex_unlock(&lock_);
        return s;
    }

    static bool snapshot_from_com(IAssemblyName_ *iface, Snapshot &s)
    {
        if (auto *impl = try_cast(iface)) {
            s = impl->snapshot();
            impl->Release();
            return true;
        }
        void *gp = nullptr;
        if (!tt_peek_com_slot(iface, 4, &gp, false)) return false;
        auto get_prop = [&](DWORD id, void *pv, DWORD *pcb) -> HRESULT {
            tt::AppCall app;
            return reinterpret_cast<HRESULT (WINAPI *)(IAssemblyName_ *, DWORD, void *, DWORD *)>(gp)(iface, id, pv, pcb);
        };
        WCHAR buf[512] = {};
        auto copy_wbuf_clamped = [](const WCHAR *src, DWORD cb_bytes, std::u16string &out) -> bool {
            out.clear();
            size_t max_chars = std::min<size_t>(512, cb_bytes / sizeof(WCHAR));
            if (max_chars == 0) return false;
            size_t len = 0;
            while (len < max_chars && src[len] != 0) len++;
            out.assign((const char16_t *)src, len);
            return true;
        };
        DWORD cb = sizeof buf;
        if (get_prop(ASM_NAME_NAME_, buf, &cb) == S_OK && cb >= sizeof(WCHAR)) {
            s.has_name = copy_wbuf_clamped(buf, cb, s.name);
        }
        for (int i = 0; i < 4; i++) {
            WORD v = 0;
            cb = sizeof v;
            if (get_prop((DWORD)(ASM_NAME_MAJOR_VERSION_ + i), &v, &cb) == S_OK && cb == sizeof(WORD)) {
                s.version[i] = v;
                s.ver_mask |= (uint8_t)(1u << i);
            }
        }
        memset(buf, 0, sizeof buf);
        cb = sizeof buf;
        if (get_prop(ASM_NAME_CULTURE_, buf, &cb) == S_OK && cb >= sizeof(WCHAR)) {
            s.has_culture = copy_wbuf_clamped(buf, cb, s.culture);
        }
        cb = sizeof s.pubkey_token;
        if (get_prop(ASM_NAME_PUBLIC_KEY_TOKEN_, s.pubkey_token, &cb) == S_OK && cb == 8) {
            s.has_pubkey_token = true;
        } else {
            DWORD zcb = 0;
            if (get_prop(ASM_NAME_NULL_PUBLIC_KEY_TOKEN_, nullptr, &zcb) == S_OK)
                s.null_pubkey_token = true;
        }
        DWORD pk = 0;
        cb = sizeof pk;
        if (get_prop(ASM_NAME_ARCHITECTURE_, &pk, &cb) == S_OK && cb == sizeof(DWORD)) {
            s.pekind = (PEKIND_)pk;
        }
        BOOL rt = 0;
        cb = sizeof rt;
        if (get_prop(ASM_NAME_RETARGET_, &rt, &cb) == S_OK && cb == sizeof(BOOL)) {
            s.has_retarget = true;
            s.retarget = rt ? 1 : 0;
        }
        return true;
    }

    HRESULT WINAPI IsEqual(IAssemblyName_ *pName, DWORD dwCmpFlags) override
    {
        if (!pName) return S_FALSE;
        if (pName == static_cast<IAssemblyName_ *>(this)) return S_OK;

        Snapshot a = snapshot();
        Snapshot b;
        if (!snapshot_from_com(pName, b)) return S_FALSE;

        DWORD flags = dwCmpFlags;
        if (flags & ASM_CMPF_DEFAULT_)
            flags |= ASM_CMPF_IL_ALL_ | ASM_CMPF_ARCHITECTURE_ | ASM_CMPF_CUSTOM_ | ASM_CMPF_RETARGET_;

        /* Windows Fusion IsEqual is asymmetric: properties omitted on `this` (a) act as
         * wildcards, while any property specified on `this` must also be present and equal on pName (b). */
        if (flags & ASM_CMPF_NAME_) {
            if (a.has_name && (!b.has_name || u16_icmp(a.name, b.name) != 0)) return S_FALSE;
        }
        if ((flags & ASM_CMPF_MAJOR_VERSION_) && (a.ver_mask & 1) &&
            (!(b.ver_mask & 1) || a.version[0] != b.version[0]))
            return S_FALSE;
        if ((flags & ASM_CMPF_MINOR_VERSION_) && (a.ver_mask & 2) &&
            (!(b.ver_mask & 2) || a.version[1] != b.version[1]))
            return S_FALSE;
        if ((flags & ASM_CMPF_BUILD_NUMBER_) && (a.ver_mask & 4) &&
            (!(b.ver_mask & 4) || a.version[2] != b.version[2]))
            return S_FALSE;
        if ((flags & ASM_CMPF_REVISION_NUMBER_) && (a.ver_mask & 8) &&
            (!(b.ver_mask & 8) || a.version[3] != b.version[3]))
            return S_FALSE;

        if (flags & ASM_CMPF_PUBLIC_KEY_TOKEN_) {
            if (a.has_pubkey_token) {
                if (!b.has_pubkey_token || memcmp(a.pubkey_token, b.pubkey_token, 8) != 0)
                    return S_FALSE;
            } else if (a.null_pubkey_token) {
                if (b.has_pubkey_token || !b.null_pubkey_token)
                    return S_FALSE;
            }
        }
        if ((flags & ASM_CMPF_CULTURE_) && a.has_culture) {
            if (!b.has_culture || u16_icmp(a.culture, b.culture) != 0) return S_FALSE;
        }
        if ((flags & ASM_CMPF_ARCHITECTURE_) && a.pekind != peNone_) {
            if (b.pekind == peNone_ || a.pekind != b.pekind) return S_FALSE;
        }
        if ((flags & ASM_CMPF_CUSTOM_) && a.has_custom) {
            if (!b.has_custom || !trybuf_equals(a.custom, b.custom)) return S_FALSE;
        }
        if ((flags & ASM_CMPF_RETARGET_) && a.has_retarget) {
            if (!b.has_retarget || a.retarget != b.retarget) return S_FALSE;
        }
        return S_OK;
    }

    AssemblyNameImpl *clone_internal(bool finalized)
    {
        auto *copy = new (std::nothrow) AssemblyNameImpl();
        if (!copy || !copy->publish()) {
            if (copy) copy->Release();
            return nullptr;
        }

        pthread_mutex_lock(&lock_);
        copy->gac_path_ = gac_path_;
        copy->has_name_ = has_name_;
        copy->name_ = name_;
        memcpy(copy->version_, version_, sizeof version_);
        copy->ver_mask_ = ver_mask_;
        copy->has_culture_ = has_culture_;
        copy->culture_ = culture_;
        copy->has_pubkey_token_ = has_pubkey_token_;
        copy->null_pubkey_token_ = null_pubkey_token_;
        memcpy(copy->pubkey_token_, pubkey_token_, 8);
        copy->has_pubkey_ = has_pubkey_;
        copy->null_pubkey_ = null_pubkey_;
        bool ok = (!has_pubkey_ || copy->pubkey_.assign(pubkey_.data(), pubkey_.size()));
        copy->pekind_ = pekind_;
        copy->procarch_ = procarch_;
        copy->has_custom_ = has_custom_;
        if (ok && has_custom_) ok = copy->custom_.assign(custom_.data(), custom_.size());
        copy->has_retarget_ = has_retarget_;
        copy->retarget_ = retarget_;
        for (DWORD i = 0; ok && i < ASM_NAME_MAX_PARAMS_; i++) {
            copy->has_extra_[i] = has_extra_[i];
            if (has_extra_[i]) ok = copy->extra_[i].assign(extra_[i].data(), extra_[i].size());
        }
        copy->finalized_ = finalized;
        pthread_mutex_unlock(&lock_);

        if (!ok) {
            copy->Release();
            return nullptr;
        }
        return copy;
    }

    HRESULT WINAPI Clone(IAssemblyName_ **ppName) override
    {
        if (!ppName || !tt_mem_writable(ppName, sizeof(void *))) return E_INVALIDARG;
        /* Cloned IAssemblyName starts unfinalized per Windows behavior. */
        AssemblyNameImpl *copy = clone_internal(false);
        if (!copy) return E_OUTOFMEMORY;
        wr_ptr(ppName, static_cast<IAssemblyName_ *>(copy));
        return S_OK;
    }
};

static bool identity_matches_snapshot(const AsmIdentity &id, const AssemblyNameImpl::Snapshot &flt)
{
    if (flt.null_pubkey_token) return false;
    if (flt.has_name && u16_icmp(id.name, flt.name) != 0) return false;
    for (int i = 0; i < 4; i++) {
        if ((flt.ver_mask & (1u << i)) && id.version[i] != flt.version[i])
            return false;
    }
    if (flt.has_culture && u16_icmp(id.culture, flt.culture) != 0) return false;
    if (flt.has_pubkey_token && memcmp(id.pubkey_token, flt.pubkey_token, 8) != 0) return false;
    if (flt.pekind != peNone_ && id.pekind != flt.pekind) return false;
    return true;
}

static void reg_query_refs_matching_locked(const AssemblyNameImpl::Snapshot &flt,
                                           std::vector<StoredInstallRef> &out)
{
    if (!flt.has_name || flt.name.empty() || flt.null_pubkey_token) return;

    tt_reg_system reg_sys_;
    FusionRegApi reg;
    if (!reg.ok()) return;

    /* Fast exact lookup when all 5 identity components are specified. */
    if ((flt.ver_mask & 0x0F) == 0x0F && flt.has_culture && flt.has_pubkey_token && flt.pekind != peNone_) {
        AsmIdentity id;
        id.name = flt.name;
        memcpy(id.version, flt.version, sizeof id.version);
        id.culture = flt.culture;
        memcpy(id.pubkey_token, flt.pubkey_token, 8);
        id.pekind = flt.pekind;
        std::u16string leaf = make_asm_ref_subkey(id);
        if (leaf.empty()) return;
        std::u16string subkey = std::u16string(FUSION_REFS_ROOT) + u"\\" + leaf;
        HANDLE hkey = nullptr;
        if (reg.open(FUSION_HKLM, (const WCHAR *)subkey.c_str(), 0, FUSION_KEY_READ, &hkey) == 0) {
            reg_load_refs_from_hkey(reg, hkey, out);
            reg.close(hkey);
        }
        return;
    }

    HANDLE hroot = nullptr;
    if (reg.open(FUSION_HKLM, (const WCHAR *)FUSION_REFS_ROOT, 0, FUSION_KEY_READ, &hroot) != 0)
        return;

    std::vector<std::u16string> names;
    if (tt_reg_list_keys(hroot, names) == 0) {
        for (std::u16string &kname : names) {
            tt_reg_counted_name(&kname);
            HANDLE hsub = nullptr;
            if (reg.open(hroot, (const WCHAR *)kname.c_str(), 0, FUSION_KEY_READ, &hsub) != 0) continue;

            DWORD vtype = 0, vlen = 0;
            if (reg.query(hsub, (const WCHAR *)u"_id", nullptr, &vtype, nullptr, &vlen) == 0 &&
                vtype == 1 /* REG_SZ */ && vlen >= sizeof(WCHAR)) {
                tt::TryBuf idbuf;
                if (idbuf.resize(vlen) &&
                    reg.query(hsub, (const WCHAR *)u"_id", nullptr, &vtype, idbuf.bytes(), &vlen) == 0 &&
                    vtype == 1) {
                    size_t chars = vlen / sizeof(WCHAR);
                    std::u16string id_str;
                    if (tt::try_str_reset_resize(id_str, chars)) {
                        if (chars) memcpy(id_str.data(), idbuf.bytes(), chars * sizeof(WCHAR));
                        while (!id_str.empty() && id_str.back() == u'\0') id_str.pop_back();
                        AsmIdentity parsed;
                        if (parse_asm_identity_key(id_str, parsed) && identity_matches_snapshot(parsed, flt))
                            reg_load_refs_from_hkey(reg, hsub, out);
                    }
                }
            }
            reg.close(hsub);
        }
    }
    reg.close(hroot);
}

static WINAPI HRESULT tt_CreateAssemblyNameObject(IAssemblyName_ **ppAssemblyNameObj,
                                                  const WCHAR *szAssemblyName,
                                                  DWORD dwFlags, void *pvReserved)
{
    (void)pvReserved;
    TT_TRACE("fusion: CreateAssemblyNameObject(%p, %p, 0x%x, %p)\n",
             ppAssemblyNameObj, szAssemblyName, dwFlags, pvReserved);
    if (!ppAssemblyNameObj || !tt_mem_writable(ppAssemblyNameObj, sizeof(void *)))
        return E_INVALIDARG;

    std::u16string input;
    bool has_input = false;
    if (szAssemblyName) {
        if (!tt_read_guest_wstr(szAssemblyName, input)) return E_INVALIDARG;
        if (input.empty()) return E_INVALIDARG;
        has_input = true;
    }

    if ((dwFlags & CANOF_PARSE_DISPLAY_NAME_) && !has_input)
        return E_INVALIDARG;

    auto *obj = new (std::nothrow) AssemblyNameImpl();
    if (!obj || !obj->publish()) {
        if (obj) obj->Release();
        return E_OUTOFMEMORY;
    }

    if (dwFlags & CANOF_PARSE_DISPLAY_NAME_) {
        HRESULT hr = obj->parse_display_name(input);
        if (hr_failed(hr)) {
            obj->Release();
            return hr;
        }
    } else if (has_input) {
        obj->has_name_ = true;
        obj->name_ = input;
    }

    wr_ptr(ppAssemblyNameObj, static_cast<IAssemblyName_ *>(obj));
    return S_OK;
}

/* ------------------------------------------------------------------ PE / CLR assembly metadata parser */

struct ParsedAssemblyMeta {
    std::string name;
    std::string culture;
    std::string clr_version;
    WORD version[4] = {};
    uint8_t pubkey_token[8] = {};
    bool has_pubkey = false;
    PEKIND_ arch = peNone_;
    std::vector<std::string> external_files;
};

static bool decode_compressed_uint(const uint8_t *buf, size_t sz, size_t off, uint32_t &val, size_t &next)
{
    if (off >= sz) return false;
    uint8_t b0 = buf[off];
    if ((b0 & 0x80) == 0) { val = b0; next = off + 1; return true; }
    if ((b0 & 0xC0) == 0x80) {
        if (off + 2 > sz) return false;
        val = ((uint32_t)(b0 & 0x3F) << 8) | buf[off + 1];
        next = off + 2;
        return true;
    }
    if ((b0 & 0xE0) == 0xC0) {
        if (off + 4 > sz) return false;
        val = ((uint32_t)(b0 & 0x1F) << 24) | ((uint32_t)buf[off + 1] << 16) |
              ((uint32_t)buf[off + 2] << 8) | buf[off + 3];
        next = off + 4;
        return true;
    }
    return false;
}

static uint32_t clr_table_row_size(int tid, const uint32_t rows[64], uint32_t str_sz, uint32_t guid_sz, uint32_t blob_sz)
{
    auto idx = [&](int t) -> uint32_t { return rows[t] > 0xFFFF ? 4u : 2u; };
    auto coded = [&](int bits, std::initializer_list<int> ts) -> uint32_t {
        uint32_t m = 0;
        for (int t : ts) if (rows[t] > m) m = rows[t];
        return m >= (1u << (16 - bits)) ? 4u : 2u;
    };
    switch (tid) {
    case 0x00: return 2 + str_sz + guid_sz * 3;                                          /* Module */
    case 0x01: return coded(2, {0x00, 0x1A, 0x23, 0x01}) + str_sz * 2;                   /* TypeRef */
    case 0x02: return 4 + str_sz * 2 + coded(2, {0x02, 0x01, 0x1B}) + idx(0x04) + idx(0x06); /* TypeDef */
    case 0x03: return idx(0x04);                                                         /* FieldPtr (#-) */
    case 0x04: return 2 + str_sz + blob_sz;                                              /* Field */
    case 0x05: return idx(0x06);                                                         /* MethodPtr (#-) */
    case 0x06: return 4 + 2 + 2 + str_sz + blob_sz + idx(0x08);                          /* MethodDef */
    case 0x07: return idx(0x08);                                                         /* ParamPtr (#-) */
    case 0x08: return 2 + 2 + str_sz;                                                    /* Param */
    case 0x09: return idx(0x02) + coded(2, {0x02, 0x01, 0x1B});                          /* InterfaceImpl */
    case 0x0A: return coded(3, {0x02, 0x01, 0x1A, 0x06, 0x1B}) + str_sz + blob_sz;       /* MemberRef */
    case 0x0B: return 2 + coded(2, {0x04, 0x08, 0x17}) + blob_sz;                        /* Constant */
    case 0x0C: return coded(5, {0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E,
                                0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27,
                                0x28, 0x2A, 0x2C, 0x2B}) +
                      coded(3, {0x06, 0x0A}) + blob_sz;                                  /* CustomAttribute */
    case 0x0D: return coded(1, {0x04, 0x08}) + blob_sz;                                  /* FieldMarshal */
    case 0x0E: return 2 + coded(2, {0x02, 0x06, 0x20}) + blob_sz;                        /* DeclSecurity */
    case 0x0F: return 2 + 4 + idx(0x02);                                                 /* ClassLayout */
    case 0x10: return 4 + idx(0x04);                                                     /* FieldLayout */
    case 0x11: return blob_sz;                                                           /* StandAloneSig */
    case 0x12: return idx(0x02) + idx(0x14);                                             /* EventMap */
    case 0x13: return idx(0x14);                                                         /* EventPtr (#-) */
    case 0x14: return 2 + str_sz + coded(2, {0x02, 0x01, 0x1B});                         /* Event */
    case 0x15: return idx(0x02) + idx(0x17);                                             /* PropertyMap */
    case 0x16: return idx(0x17);                                                         /* PropertyPtr (#-) */
    case 0x17: return 2 + str_sz + blob_sz;                                              /* Property */
    case 0x18: return 2 + idx(0x06) + coded(1, {0x14, 0x17});                            /* MethodSemantics */
    case 0x19: return idx(0x02) + coded(1, {0x06, 0x0A}) * 2;                            /* MethodImpl */
    case 0x1A: return str_sz;                                                            /* ModuleRef */
    case 0x1B: return blob_sz;                                                           /* TypeSpec */
    case 0x1C: return 2 + coded(1, {0x04, 0x06}) + str_sz + idx(0x1A);                   /* ImplMap */
    case 0x1D: return 4 + idx(0x04);                                                     /* FieldRVA */
    case 0x1E: return 8;                                                                 /* ENCLog (#-) */
    case 0x1F: return 4;                                                                 /* ENCMap (#-) */
    case 0x20: return 4 + 2 + 2 + 2 + 2 + 4 + blob_sz + str_sz + str_sz;                 /* Assembly */
    case 0x21: return 4;                                                                 /* AssemblyProcessor */
    case 0x22: return 12;                                                                /* AssemblyOS */
    case 0x23: return 2 + 2 + 2 + 2 + 4 + blob_sz + str_sz + str_sz + blob_sz;           /* AssemblyRef */
    case 0x24: return 4 + idx(0x23);                                                     /* AssemblyRefProcessor */
    case 0x25: return 12 + idx(0x23);                                                    /* AssemblyRefOS */
    case 0x26: return 4 + str_sz + blob_sz;                                              /* File */
    case 0x27: return 4 + 4 + str_sz * 2 + coded(2, {0x26, 0x23, 0x27});                 /* ExportedType */
    case 0x28: return 4 + 4 + str_sz + coded(2, {0x26, 0x23, 0x27});                     /* ManifestResource */
    case 0x29: return idx(0x02) * 2;                                                     /* NestedClass */
    case 0x2A: return 2 + 2 + coded(1, {0x02, 0x06}) + str_sz;                           /* GenericParam */
    case 0x2B: return coded(1, {0x06, 0x0A}) + blob_sz;                                  /* MethodSpec */
    case 0x2C: return idx(0x2A) + coded(2, {0x02, 0x01, 0x1B});                          /* GenericParamConstraint */
    default:   return 0;
    }
}

static bool read_heap_str(const uint8_t *buf, size_t sz, uint32_t heap_off, uint32_t heap_sz,
                          uint32_t idx, std::string &out)
{
    if ((uint64_t)heap_off + idx >= sz || idx >= heap_sz) return false;
    size_t max_len = std::min<size_t>(sz - (heap_off + idx), heap_sz - idx);
    const char *p = (const char *)(buf + heap_off + idx);
    size_t len = strnlen(p, max_len);
    if (len == max_len) return false;
    if (!tt::try_str_reset_resize(out, len)) return false;
    if (len) memcpy(&out[0], p, len);
    return true;
}

static bool rva_to_file_off64(const uint8_t *secs, uint16_t nsec, uint32_t size_of_headers,
                              uint64_t fsz, uint32_t rva, uint32_t need, uint64_t &out_off)
{
    if (rva < size_of_headers && need <= size_of_headers - rva && (uint64_t)rva <= fsz && need <= fsz - rva) {
        out_off = rva;
        return true;
    }
    for (uint16_t i = 0; i < nsec; i++) {
        const uint8_t *s = secs + (size_t)i * 40u;
        uint32_t vsz = rd_u32(s + 8);
        uint32_t va = rd_u32(s + 12);
        uint32_t raw_sz = rd_u32(s + 16);
        uint32_t raw_off = rd_u32(s + 20);
        uint32_t span = vsz > raw_sz ? vsz : raw_sz;
        if (rva < va || rva - va >= span) continue;
        uint32_t delta = rva - va;
        if (delta >= raw_sz || need > raw_sz - delta) return false;
        uint64_t off = (uint64_t)raw_off + delta;
        if (off > fsz || need > fsz - off) return false;
        out_off = off;
        return true;
    }
    return false;
}

static HRESULT parse_clr_assembly_fd(int fd, ParsedAssemblyMeta &meta)
{
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) return HR_FILE_NOT_FOUND;
    if (st.st_size < 64) return COR_E_ASSEMBLYEXPECTED_;
    const uint64_t fsz = (uint64_t)st.st_size;

    uint8_t dos[64];
    if (!tt_pread_all(fd, dos, sizeof dos, 0)) return COR_E_ASSEMBLYEXPECTED_;
    if (dos[0] != 'M' || dos[1] != 'Z') return COR_E_ASSEMBLYEXPECTED_;
    uint32_t pe_off = rd_u32(dos + 60);
    if ((uint64_t)pe_off + 24ull > fsz) return COR_E_ASSEMBLYEXPECTED_;

    uint8_t nt[24];
    if (!tt_pread_all(fd, nt, sizeof nt, (off_t)pe_off)) return COR_E_ASSEMBLYEXPECTED_;
    if (nt[0] != 'P' || nt[1] != 'E' || nt[2] != 0 || nt[3] != 0) return COR_E_ASSEMBLYEXPECTED_;
    uint16_t machine = rd_u16(nt + 4);
    uint16_t num_sections = rd_u16(nt + 6);
    uint16_t opt_sz = rd_u16(nt + 20);
    if (num_sections == 0 || opt_sz < 96) return COR_E_ASSEMBLYEXPECTED_;

    uint64_t hdr_off = (uint64_t)pe_off + 24ull;
    uint64_t hdr_span = (uint64_t)opt_sz + (uint64_t)num_sections * 40ull;
    if (hdr_off > fsz || hdr_span > fsz - hdr_off || hdr_span > SIZE_MAX)
        return COR_E_ASSEMBLYEXPECTED_;

    tt::TryBuf hdr_buf;
    if (!hdr_buf.resize((size_t)hdr_span)) return E_OUTOFMEMORY;
    if (!tt_pread_all(fd, hdr_buf.bytes(), hdr_buf.size(), (off_t)hdr_off))
        return COR_E_ASSEMBLYEXPECTED_;

    const uint8_t *opt = hdr_buf.bytes();
    uint16_t opt_magic = rd_u16(opt);
    bool is_pe64 = (opt_magic == 0x020Bu);
    if (!is_pe64 && opt_magic != 0x010Bu) return COR_E_ASSEMBLYEXPECTED_;
    uint32_t dd_off = is_pe64 ? 112u : 96u;
    uint32_t nrva_off = is_pe64 ? 108u : 92u;
    if (opt_sz < dd_off + 15u * 8u) return COR_E_ASSEMBLYEXPECTED_;
    uint32_t num_rva = rd_u32(opt + nrva_off);
    if (num_rva <= 14u) return COR_E_ASSEMBLYEXPECTED_;

    uint32_t clr_rva = rd_u32(opt + dd_off + 14u * 8u);
    uint32_t clr_sz = rd_u32(opt + dd_off + 14u * 8u + 4u);
    if (!clr_rva || clr_sz < 72u) return COR_E_ASSEMBLYEXPECTED_;

    const uint32_t size_of_headers = rd_u32(opt + 60);
    const uint8_t *secs = opt + opt_sz;
    uint64_t clr_off = 0;
    if (!rva_to_file_off64(secs, num_sections, size_of_headers, fsz, clr_rva, 72u, clr_off))
        return COR_E_ASSEMBLYEXPECTED_;

    uint8_t cor20[72];
    if (!tt_pread_all(fd, cor20, sizeof cor20, (off_t)clr_off)) return COR_E_ASSEMBLYEXPECTED_;
    uint16_t rt_maj = rd_u16(cor20 + 4);
    uint16_t rt_min = rd_u16(cor20 + 6);
    uint32_t md_rva = rd_u32(cor20 + 8);
    uint32_t clr_flags = rd_u32(cor20 + 16);

    uint64_t md_off = 0;
    if (!md_rva || !rva_to_file_off64(secs, num_sections, size_of_headers, fsz, md_rva, 16u, md_off))
        return COR_E_ASSEMBLYEXPECTED_;

    uint8_t bsjb[16];
    if (!tt_pread_all(fd, bsjb, sizeof bsjb, (off_t)md_off)) return COR_E_ASSEMBLYEXPECTED_;
    if (rd_u32(bsjb) != 0x424A5342u) return COR_E_ASSEMBLYEXPECTED_; /* BSJB */
    uint32_t ver_len = rd_u32(bsjb + 12);
    if (fsz - md_off < 20ull || (uint64_t)ver_len > fsz - md_off - 20ull) return COR_E_ASSEMBLYEXPECTED_;

    uint8_t stack_tail[260];
    std::vector<uint8_t> dyn_tail;
    uint8_t *ver_tail = stack_tail;
    size_t tail_need = 0;
    if (__builtin_add_overflow((size_t)ver_len, (size_t)4u, &tail_need)) return E_OUTOFMEMORY;
    if (tail_need > sizeof(stack_tail)) {
        if (!tt::try_vec_grow(dyn_tail, tail_need)) return E_OUTOFMEMORY;
        dyn_tail.resize(tail_need);
        ver_tail = dyn_tail.data();
    }
    if (!tt_pread_all(fd, ver_tail, tail_need, (off_t)(md_off + 16ull)))
        return COR_E_ASSEMBLYEXPECTED_;
    size_t vlen = strnlen((const char *)ver_tail, ver_len);
    if (!tt::try_str_reserve(meta.clr_version, vlen)) return E_OUTOFMEMORY;
    meta.clr_version.assign((const char *)ver_tail, vlen);

    /* Route .NET 4.x assemblies into GAC_{64,32,MSIL} (never legacy GAC root). */
    bool is_v4 = (strncmp(meta.clr_version.c_str(), "v4.", 3) == 0);
    if (!is_v4 && rt_maj == 2 && rt_min == 0) meta.arch = peNone_;
    else if (is_pe64) meta.arch = (machine == 0x0200) ? peIA64_ : peAMD64_;
    else if ((clr_flags & 1u) && !(clr_flags & 2u)) meta.arch = peMSIL_;
    else meta.arch = peI386_;

    /* BSJB stores Flags(2) + Streams(2) right after the padded Version string */
    uint16_t nstreams = rd_u16(ver_tail + ver_len + 2u);
    uint64_t st_pos = md_off + 16ull + ver_len + 4ull;

    uint64_t tbl_off = 0, str_off = 0, blob_off = 0;
    uint32_t tbl_sz = 0, str_sz = 0, blob_sz = 0;

    for (uint16_t i = 0; i < nstreams; i++) {
        if (st_pos >= fsz || fsz - st_pos <= 8ull) return COR_E_ASSEMBLYEXPECTED_;
        uint8_t shdr[8];
        if (!tt_pread_all(fd, shdr, 8u, (off_t)st_pos)) return COR_E_ASSEMBLYEXPECTED_;
        uint32_t rel = rd_u32(shdr);
        uint32_t ssz = rd_u32(shdr + 4);
        st_pos += 8ull;
        std::string sname;
        bool found_nul = false;
        while (st_pos < fsz) {
            uint8_t chunk[64];
            size_t want = (size_t)std::min<uint64_t>(sizeof chunk, fsz - st_pos);
            if (!tt_pread_all(fd, chunk, want, (off_t)st_pos)) return COR_E_ASSEMBLYEXPECTED_;
            size_t n = strnlen((const char *)chunk, want);
            if (n > 0) {
                size_t need = 0;
                if (!tt::checked_add(sname.size(), n, &need) || !tt::try_str_reserve(sname, need))
                    return E_OUTOFMEMORY;
                sname.append((const char *)chunk, n);
            }
            if (n < want) {
                st_pos += n + 1u;
                found_nul = true;
                break;
            }
            st_pos += want;
        }
        if (!found_nul) return COR_E_ASSEMBLYEXPECTED_;
        /* Align stream-name end to 4-byte boundary relative to BSJB metadata root (ECMA-335 II.24.2.2). */
        uint64_t rel_st = st_pos - md_off;
        st_pos = md_off + ((rel_st + 3ull) & ~3ull);

        /* Stream Offset is relative to metadata root (64-bit arithmetic prevents uint32 wraparound). */
        uint64_t abs64 = md_off + (uint64_t)rel;
        if (abs64 >= fsz) return COR_E_ASSEMBLYEXPECTED_;
        if ((uint64_t)ssz > fsz - abs64) ssz = (uint32_t)(fsz - abs64);
        if (sname == "#~" || sname == "#-") { tbl_off = abs64; tbl_sz = ssz; }
        else if (sname == "#Strings" || sname == "Strings") { str_off = abs64; str_sz = ssz; }
        else if (sname == "#Blob" || sname == "Blob") { blob_off = abs64; blob_sz = ssz; }
    }
    if (!tbl_off || !str_off || !blob_off || tbl_sz < 24 || (uint64_t)tbl_sz > fsz - tbl_off)
        return COR_E_ASSEMBLYEXPECTED_;

    tt::TryBuf tbl_buf, str_buf, blob_buf;
    if (!tbl_buf.resize(tbl_sz) || !str_buf.resize(str_sz) || (blob_sz && !blob_buf.resize(blob_sz)))
        return E_OUTOFMEMORY;
    if (!tt_pread_all(fd, tbl_buf.bytes(), tbl_sz, (off_t)tbl_off) ||
        !tt_pread_all(fd, str_buf.bytes(), str_sz, (off_t)str_off) ||
        (blob_sz && !tt_pread_all(fd, blob_buf.bytes(), blob_sz, (off_t)blob_off)))
        return COR_E_ASSEMBLYEXPECTED_;

    const uint8_t *tb = tbl_buf.bytes();
    size_t tbl_end = tbl_sz;

    uint8_t heap_sizes = tb[6];
    uint64_t mask_valid = rd_u64(tb + 8);
    uint32_t str_idx_sz  = (heap_sizes & 1) ? 4u : 2u;
    uint32_t guid_idx_sz = (heap_sizes & 2) ? 4u : 2u;
    uint32_t blob_idx_sz = (heap_sizes & 4) ? 4u : 2u;

    size_t cur = 24;
    uint32_t rows[64] = {};
    for (int t = 0; t < 64; t++) {
        if (mask_valid & (1ULL << t)) {
            if (cur + 4 > tbl_end) return COR_E_ASSEMBLYEXPECTED_;
            rows[t] = rd_u32(tb + cur);
            cur += 4;
        }
    }
    /* Uncompressed #- headers with heap_sizes bit 0x40 include a 4-byte ExtraData field after rows[]. */
    if (heap_sizes & 0x40) {
        if (cur + 4 > tbl_end) return COR_E_ASSEMBLYEXPECTED_;
        cur += 4;
    }

    size_t tbl_offsets[64] = {};
    bool has_tbl[64] = {};
    for (int t = 0; t < 64; t++) {
        if (mask_valid & (1ULL << t)) {
            uint32_t rsz = clr_table_row_size(t, rows, str_idx_sz, guid_idx_sz, blob_idx_sz);
            if (rsz == 0 && rows[t] > 0) return COR_E_ASSEMBLYEXPECTED_;
            uint64_t total = (uint64_t)rsz * rows[t];
            if (cur + total > tbl_end) return COR_E_ASSEMBLYEXPECTED_;
            tbl_offsets[t] = cur;
            has_tbl[t] = true;
            cur += (size_t)total;
        }
    }

    if (!has_tbl[0x20] || rows[0x20] == 0) return COR_E_ASSEMBLYEXPECTED_;
    size_t aoff = tbl_offsets[0x20];
    meta.version[0] = rd_u16(tb + aoff + 4);
    meta.version[1] = rd_u16(tb + aoff + 6);
    meta.version[2] = rd_u16(tb + aoff + 8);
    meta.version[3] = rd_u16(tb + aoff + 10);

    size_t fld = aoff + 16; /* past HashAlgId(4) + Ver(8) + Flags(4) */
    uint32_t pk_idx = (blob_idx_sz == 4) ? rd_u32(tb + fld) : rd_u16(tb + fld);
    fld += blob_idx_sz;
    uint32_t name_idx = (str_idx_sz == 4) ? rd_u32(tb + fld) : rd_u16(tb + fld);
    fld += str_idx_sz;
    uint32_t cult_idx = (str_idx_sz == 4) ? rd_u32(tb + fld) : rd_u16(tb + fld);

    if (!read_heap_str(str_buf.bytes(), str_sz, 0, str_sz, name_idx, meta.name) || meta.name.empty())
        return COR_E_ASSEMBLYEXPECTED_;
    if (!is_safe_path_component(meta.name))
        return FUSION_E_INVALID_NAME_;
    if (cult_idx != 0) {
        if (!read_heap_str(str_buf.bytes(), str_sz, 0, str_sz, cult_idx, meta.culture))
            return COR_E_ASSEMBLYEXPECTED_;
        if (!meta.culture.empty() && !is_safe_path_component(meta.culture, false))
            return FUSION_E_INVALID_NAME_;
    }

    if (pk_idx != 0 && pk_idx < blob_sz) {
        uint32_t blen = 0;
        size_t bdata = 0;
        if (decode_compressed_uint(blob_buf.bytes(), blob_sz, pk_idx, blen, bdata) &&
            blen > 0 && bdata + blen <= blob_sz) {
            if (compute_pubkey_token(blob_buf.bytes() + bdata, blen, meta.pubkey_token))
                meta.has_pubkey = true;
        }
    }

    if (has_tbl[0x26] && rows[0x26] > 0) {
        size_t foff = tbl_offsets[0x26];
        uint32_t frow_sz = clr_table_row_size(0x26, rows, str_idx_sz, guid_idx_sz, blob_idx_sz);
        for (uint32_t i = 0; i < rows[0x26]; i++) {
            size_t rpos = foff + (size_t)i * frow_sz + 4;
            uint32_t fidx = (str_idx_sz == 4) ? rd_u32(tb + rpos) : rd_u16(tb + rpos);
            std::string fn;
            if (!read_heap_str(str_buf.bytes(), str_sz, 0, str_sz, fidx, fn) || fn.empty())
                return COR_E_ASSEMBLYEXPECTED_;
            if (!is_safe_path_component(fn))
                return FUSION_E_INVALID_NAME_;
            meta.external_files.push_back(std::move(fn));
        }
    }
    return S_OK;
}

static HRESULT parse_clr_assembly_file(const std::string &unix_path, ParsedAssemblyMeta &meta)
{
    tt::KeepErrno ke;
    int fd = tt_open_regular_ro(unix_path.c_str());
    if (fd < 0) return HR_FILE_NOT_FOUND;
    HRESULT hr = parse_clr_assembly_fd(fd, meta);
    close(fd);
    return hr;
}

/* Copy from an already-opened regular source fd into a newly created temp file inside dst_dir_fd. */
static bool copy_fd_to_temp_in_dir(int in_fd, int dst_dir_fd, const std::string &tmp_name)
{
    if (lseek(in_fd, 0, SEEK_SET) < 0) return false;
    int out_fd = tt_openat_eintr(dst_dir_fd, tmp_name.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (out_fd < 0) return false;

    uint8_t buf[2048];
    bool ok = true;
    for (;;) {
        ssize_t n = read(in_fd, buf, sizeof buf);
        if (n == 0) break;
        if (n < 0) { if (errno == EINTR) continue; ok = false; break; }
        if (!tt_write_all_fd(out_fd, buf, (size_t)n)) { ok = false; break; }
    }
    if (ok && tt_fd_sync(out_fd, false) != 0) ok = false;
    if (close(out_fd) != 0) ok = false;
    if (!ok) unlinkat(dst_dir_fd, tmp_name.c_str(), 0);
    return ok;
}

/* ------------------------------------------------------------------ GAC filesystem enumeration & IAssemblyEnum */

struct GacRootSpec {
    std::string win_path;
    const char *ver_prefix;
    PEKIND_ pekind;
};

static bool find_assembly_file_in_dir(const std::string &unix_dir, const std::string &asm_name,
                                      std::string &actual_filename)
{
    std::string want_dll = asm_name + ".dll";
    std::string want_exe = asm_name + ".exe";
    DIR *d = opendir(unix_dir.c_str());
    if (!d) return false;
    std::string found_exe;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        if (strcasecmp(de->d_name, want_dll.c_str()) == 0) {
            std::string full = unix_dir + "/" + de->d_name;
            struct stat st;
            if (stat(full.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
                actual_filename = de->d_name;
                closedir(d);
                return true;
            }
        } else if (found_exe.empty() && strcasecmp(de->d_name, want_exe.c_str()) == 0) {
            std::string full = unix_dir + "/" + de->d_name;
            struct stat st;
            if (stat(full.c_str(), &st) == 0 && S_ISREG(st.st_mode))
                found_exe = de->d_name;
        }
    }
    closedir(d);
    if (!found_exe.empty()) { actual_filename = std::move(found_exe); return true; }
    return false;
}

static bool parse_gac_subdir_name(const char *sub, const char *ver_prefix,
                                  std::u16string &ver_out, std::u16string &culture_out,
                                  std::u16string &token_out)
{
    const char *p = sub;
    if (ver_prefix && *ver_prefix) {
        size_t plen = strlen(ver_prefix);
        if (strncasecmp(p, ver_prefix, plen) != 0) return false;
        p += plen;
    }
    const char *u1 = strchr(p, '_');
    if (!u1 || u1 == p) return false;
    const char *u2 = strchr(u1 + 1, '_');
    if (!u2) return false;
    const char *tok = u2 + 1;
    if (strlen(tok) != 16) return false;

    ver_out = tt_utf8_to_u16(std::string(p, (size_t)(u1 - p)));
    culture_out = (u2 == u1 + 1) ? std::u16string() : tt_utf8_to_u16(std::string(u1 + 1, (size_t)(u2 - (u1 + 1))));
    token_out = tt_utf8_to_u16(std::string(tok));
    return true;
}

static bool matches_filter(const AssemblyNameImpl *cand, const AssemblyNameImpl::Snapshot *flt)
{
    if (!flt) return true;
    if (flt->has_name && u16_icmp(cand->name_, flt->name) != 0) return false;
    for (int i = 0; i < 4; i++) {
        if ((flt->ver_mask & (1u << i)) && cand->version_[i] != flt->version[i])
            return false;
    }
    if (flt->has_culture && u16_icmp(cand->culture_, flt->culture) != 0) return false;
    if (flt->has_pubkey_token) {
        if (!cand->has_pubkey_token_ || memcmp(cand->pubkey_token_, flt->pubkey_token, 8) != 0) return false;
    } else if (flt->null_pubkey_token && cand->has_pubkey_token_) {
        return false;
    }
    if (flt->pekind != peNone_ && cand->pekind_ != flt->pekind) return false;
    return true;
}

static bool gac_item_less(const AssemblyNameImpl *a, const AssemblyNameImpl *b)
{
    int c = u16_icmp(a->name_, b->name_);
    if (c != 0) return c < 0;
    for (int i = 0; i < 4; i++) {
        if (a->version_[i] != b->version_[i]) return a->version_[i] < b->version_[i];
    }
    c = u16_icmp(a->culture_, b->culture_);
    if (c != 0) return c < 0;
    int t = memcmp(a->pubkey_token_, b->pubkey_token_, 8);
    if (t != 0) return t < 0;
    return a->pekind_ < b->pekind_;
}

static void scan_gac_root(const GacRootSpec &spec, const AssemblyNameImpl::Snapshot *flt,
                          std::vector<AssemblyNameImpl *> &out)
{
    char *root_unix = tt_win_to_unix(spec.win_path.c_str());
    if (!root_unix) return;
    DIR *root_d = opendir(root_unix);
    if (!root_d) { free(root_unix); return; }

    struct dirent *asm_de;
    while ((asm_de = readdir(root_d)) != nullptr) {
        if (!strcmp(asm_de->d_name, ".") || !strcmp(asm_de->d_name, "..")) continue;
        std::string asm_unix = std::string(root_unix) + "/" + asm_de->d_name;
        struct stat st;
        if (stat(asm_unix.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) continue;

        std::u16string asm_name_u16 = tt_utf8_to_u16(asm_de->d_name);
        if (flt && flt->has_name && u16_icmp(asm_name_u16, flt->name) != 0) continue;

        DIR *ver_d = opendir(asm_unix.c_str());
        if (!ver_d) continue;
        struct dirent *ver_de;
        while ((ver_de = readdir(ver_d)) != nullptr) {
            if (!strcmp(ver_de->d_name, ".") || !strcmp(ver_de->d_name, "..")) continue;
            std::string ver_unix = asm_unix + "/" + ver_de->d_name;
            struct stat vst;
            if (stat(ver_unix.c_str(), &vst) != 0 || !S_ISDIR(vst.st_mode)) continue;

            std::u16string ver_u16, cult_u16, tok_u16;
            if (!parse_gac_subdir_name(ver_de->d_name, spec.ver_prefix, ver_u16, cult_u16, tok_u16))
                continue;

            std::string actual_file;
            if (!find_assembly_file_in_dir(ver_unix, asm_de->d_name, actual_file))
                continue;

            auto *cand = new (std::nothrow) AssemblyNameImpl();
            if (!cand || !cand->publish()) {
                if (cand) cand->Release();
                continue;
            }
            cand->has_name_ = true;
            cand->name_ = asm_name_u16;
            if (hr_failed(cand->parse_version_str(ver_u16)) || (cand->ver_mask_ & 0x0F) != 0x0F ||
                hr_failed(cand->parse_pubkey_token_str(tok_u16))) {
                cand->Release();
                continue;
            }
            cand->has_culture_ = true;
            cand->culture_ = cult_u16;
            cand->pekind_ = spec.pekind;
            if (const char16_t *cn = pekind_canonical_name(spec.pekind)) cand->procarch_ = cn;

            std::string full_win = spec.win_path + "\\" + asm_de->d_name + "\\" + ver_de->d_name + "\\" + actual_file;
            cand->gac_path_ = tt_utf8_to_u16(full_win);
            cand->finalized_ = true;

            if (!matches_filter(cand, flt)) {
                cand->Release();
                continue;
            }
            out.push_back(cand);
        }
        closedir(ver_d);
    }
    closedir(root_d);
    free(root_unix);
}

static void collect_gac_assemblies(const AssemblyNameImpl::Snapshot *flt, std::vector<AssemblyNameImpl *> &out)
{
    std::string win = get_windir_utf8();
    const GacRootSpec roots[] = {
        { win + "\\Microsoft.NET\\assembly\\GAC_64",   "v4.0_", peAMD64_ },
        { win + "\\Microsoft.NET\\assembly\\GAC_32",   "v4.0_", peI386_  },
        { win + "\\Microsoft.NET\\assembly\\GAC_MSIL", "v4.0_", peMSIL_  },
        { win + "\\assembly\\GAC_64",                  "",      peAMD64_ },
        { win + "\\assembly\\GAC_32",                  "",      peI386_  },
        { win + "\\assembly\\GAC_MSIL",                "",      peMSIL_  },
        { win + "\\assembly\\GAC",                     "",      peNone_  },
    };
    for (const auto &r : roots) scan_gac_root(r, flt, out);
    std::sort(out.begin(), out.end(), gac_item_less);
}

static bool is_arch_process_compatible(PEKIND_ pk)
{
    if (pk == peMSIL_ || pk == peNone_) return true;
    return TT_64 ? (pk == peAMD64_) : (pk == peI386_);
}

static int query_arch_priority(PEKIND_ pk)
{
    if (TT_64) {
        switch (pk) {
        case peAMD64_: return 4;
        case peMSIL_:  return 3;
        case peI386_:  return 2;
        case peNone_:  return 1;
        default:       return 0;
        }
    } else {
        switch (pk) {
        case peI386_:  return 4;
        case peMSIL_:  return 3;
        case peNone_:  return 2;
        case peAMD64_: return 1;
        default:       return 0;
        }
    }
}

/* Prefer process-compatible architecture tier, then highest 4-part version, then
 * process-preferred architecture (GAC_64 > GAC_MSIL > GAC_32 on x64; GAC_32 > GAC_MSIL on i386),
 * then .NET 4.x root, then neutral culture. */
static bool query_match_better(const AssemblyNameImpl *a, const AssemblyNameImpl *b)
{
    bool ca = is_arch_process_compatible(a->pekind_);
    bool cb = is_arch_process_compatible(b->pekind_);
    if (ca != cb) return ca;

    for (int i = 0; i < 4; i++) {
        if (a->version_[i] != b->version_[i]) return a->version_[i] > b->version_[i];
    }

    int pa = query_arch_priority(a->pekind_);
    int pb = query_arch_priority(b->pekind_);
    if (pa != pb) return pa > pb;

    bool v4a = a->gac_path_.find(u"\\Microsoft.NET\\assembly\\") != std::u16string::npos;
    bool v4b = b->gac_path_.find(u"\\Microsoft.NET\\assembly\\") != std::u16string::npos;
    if (v4a != v4b) return v4a;

    if (a->culture_.empty() != b->culture_.empty()) return a->culture_.empty();
    return false;
}

class AssemblyEnumImpl final : public tt::Com<AssemblyEnumImpl, IAssemblyEnum_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<AssemblyNameImpl *> items_;
    size_t idx_ = 0;
public:
    explicit AssemblyEnumImpl(std::vector<AssemblyNameImpl *> items, size_t start_idx = 0)
        : items_(std::move(items)), idx_(start_idx) {}
    ~AssemblyEnumImpl()
    {
        for (auto *n : items_) if (n) n->Release();
        pthread_mutex_destroy(&lock_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi(iid, out, static_cast<IAssemblyEnum_ *>(this), this, { &IID_IAssemblyEnum_ });
    }

    HRESULT WINAPI GetNextAssembly(void *pvReserved, IAssemblyName_ **ppName, DWORD dwFlags) override
    {
        if (!ppName || !tt_mem_writable(ppName, sizeof(void *))) return E_INVALIDARG;
        wr_ptr(ppName, nullptr);
        if (pvReserved != nullptr || dwFlags != 0) return E_INVALIDARG;

        size_t pos;
        pthread_mutex_lock(&lock_);
        if (idx_ >= items_.size()) {
            pthread_mutex_unlock(&lock_);
            return S_FALSE;
        }
        pos = idx_++;
        pthread_mutex_unlock(&lock_);

        /* items_ is immutable for this enumerator's lifetime; yield an independent finalized clone. */
        AssemblyNameImpl *yielded = items_[pos]->clone_internal(true);
        if (!yielded) return E_OUTOFMEMORY;

        wr_ptr(ppName, static_cast<IAssemblyName_ *>(yielded));
        return S_OK;
    }

    HRESULT WINAPI Reset() override
    {
        pthread_mutex_lock(&lock_);
        idx_ = 0;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI Clone(IAssemblyEnum_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_INVALIDARG;
        wr_ptr(ppEnum, nullptr);

        pthread_mutex_lock(&lock_);
        size_t pos = idx_;
        pthread_mutex_unlock(&lock_);

        /* items_ is immutable for this enumerator's lifetime; AddRef outside lock_. */
        std::vector<AssemblyNameImpl *> copy;
        copy.reserve(items_.size());
        for (auto *n : items_) { n->AddRef(); copy.push_back(n); }

        auto *cl = new (std::nothrow) AssemblyEnumImpl(std::move(copy), pos);
        if (!cl) {
            for (auto *n : copy) n->Release();
            return E_OUTOFMEMORY;
        }
        wr_ptr(ppEnum, static_cast<IAssemblyEnum_ *>(cl));
        return S_OK;
    }
};

static WINAPI HRESULT tt_CreateAssemblyEnum(IAssemblyEnum_ **pEnum, tt::IUnknown *pUnkReserved,
                                            IAssemblyName_ *pName, DWORD dwFlags, void *pvReserved)
{
    (void)pUnkReserved; (void)pvReserved;
    TT_TRACE("fusion: CreateAssemblyEnum(%p, %p, %p, 0x%x, %p)\n",
             pEnum, pUnkReserved, pName, dwFlags, pvReserved);
    if (!pEnum || !tt_mem_writable(pEnum, sizeof(void *))) return E_INVALIDARG;

    /* Windows requires a single cache flag (not combined bitmasks). */
    if (dwFlags != ASM_CACHE_ZAP_ && dwFlags != ASM_CACHE_GAC_ && dwFlags != ASM_CACHE_DOWNLOAD_)
        return E_INVALIDARG;

    AssemblyNameImpl::Snapshot flt;
    const AssemblyNameImpl::Snapshot *flt_ptr = nullptr;
    if (pName) {
        if (!AssemblyNameImpl::snapshot_from_com(pName, flt)) return E_INVALIDARG;
        flt_ptr = &flt;
    }

    std::vector<AssemblyNameImpl *> items;
    if (dwFlags == ASM_CACHE_GAC_) {
        pthread_mutex_lock(&g_fusion_lock);
        collect_gac_assemblies(flt_ptr, items);
        pthread_mutex_unlock(&g_fusion_lock);
    }

    auto *en = new (std::nothrow) AssemblyEnumImpl(std::move(items));
    if (!en) {
        for (auto *n : items) n->Release();
        return E_OUTOFMEMORY;
    }
    IAssemblyEnum_ *out_en = static_cast<IAssemblyEnum_ *>(en);
    if (!tt_poke_copy(pEnum, &out_en, sizeof(out_en))) {
        en->Release();
        return E_POINTER;
    }
    return S_OK;
}

/* ------------------------------------------------------------------ IAssemblyCacheItem & IAssemblyCache */

class FusionStagingStream final : public tt::LiveCom<FusionStagingStream, IStream_> {
    struct FdBox {
        std::atomic<LONG> refs{1};
        int fd = -1;
        explicit FdBox(int f) : fd(f) {}
        void add() { refs.fetch_add(1, std::memory_order_relaxed); }
        void drop()
        {
            if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                if (fd >= 0) close(fd);
                delete this;
            }
        }
    };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    FdBox *box_;
    uint64_t pos_ = 0;
    FusionStagingStream(FdBox *b, uint64_t p) : box_(b), pos_(p) {}
public:
    explicit FusionStagingStream(int fd) : box_(new (std::nothrow) FdBox(fd))
    {
        if (!box_ && fd >= 0) close(fd);
    }
    ~FusionStagingStream()
    {
        if (box_) box_->drop();
        pthread_mutex_destroy(&lock_);
    }
    bool ok() const { return box_ && box_->fd >= 0; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        static const GUID kIID_ISeq = { 0x0c733a30, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };
        return safe_qi(iid, out, static_cast<IStream_ *>(this), this, { &IID_IStream_, &kIID_ISeq });
    }
    HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override
    {
        tt::KeepErrno ke;
        ULONG zero = 0;
        if (pcbRead && !tt_probe_poke_copy(pcbRead, &zero, sizeof zero)) return E_POINTER;
        if (cb && (!pv || !tt_mem_writable(pv, cb))) return E_POINTER;
        if (!cb) return S_OK;
        size_t cap = cb < 65536u ? (size_t)cb : 65536u;
        uint8_t *chunk = (uint8_t *)malloc(cap);
        if (!chunk) return E_OUTOFMEMORY;
        ULONG total = 0;
        HRESULT hr = S_OK;
        while (total < cb) {
            size_t want = (size_t)(cb - total) < cap ? (size_t)(cb - total) : cap;
            ssize_t r = 0;
            {
                tt::SysvScopedLock l(lock_);
                if (!box_ || box_->fd < 0) { hr = E_FAIL; break; }
                if (pos_ > (uint64_t)INT64_MAX) { hr = E_FAIL; break; }
                do { r = pread(box_->fd, chunk, want, (off_t)pos_); } while (r < 0 && errno == EINTR);
                if (r < 0) { hr = E_FAIL; break; }
                pos_ += (uint64_t)r;
            }
            if (r == 0) break;
            if (!tt_probe_poke_copy((uint8_t *)pv + total, chunk, (size_t)r)) { hr = E_POINTER; break; }
            total += (ULONG)r;
            if ((size_t)r < want) break;
        }
        free(chunk);
        if (hr_failed(hr)) return hr;
        if (pcbRead && !tt_probe_poke_copy(pcbRead, &total, sizeof total)) return E_POINTER;
        return total < cb ? S_FALSE : S_OK;
    }
    HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) override
    {
        tt::KeepErrno ke;
        ULONG zero = 0;
        if (pcbWritten && !tt_probe_poke_copy(pcbWritten, &zero, sizeof zero)) return E_POINTER;
        if (cb && (!pv || !tt_mem_readable(pv, cb))) return E_POINTER;
        if (!cb) return S_OK;
        size_t cap = cb < 65536u ? (size_t)cb : 65536u;
        uint8_t *chunk = (uint8_t *)malloc(cap);
        if (!chunk) return E_OUTOFMEMORY;
        ULONG total = 0;
        HRESULT hr = S_OK;
        while (total < cb) {
            size_t want = (size_t)(cb - total) < cap ? (size_t)(cb - total) : cap;
            if (!tt_probe_peek_copy(chunk, (const uint8_t *)pv + total, want)) { hr = E_POINTER; break; }
            {
                tt::SysvScopedLock l(lock_);
                if (!box_ || box_->fd < 0) { hr = E_FAIL; break; }
                size_t written = 0;
                while (written < want) {
                    if (pos_ > (uint64_t)INT64_MAX) { hr = E_FAIL; break; }
                    ssize_t w;
                    do { w = pwrite(box_->fd, chunk + written, want - written, (off_t)pos_); } while (w < 0 && errno == EINTR);
                    if (w <= 0) { hr = E_FAIL; break; }
                    pos_ += (uint64_t)w;
                    written += (size_t)w;
                }
                if (hr_failed(hr)) break;
            }
            total += (ULONG)want;
        }
        free(chunk);
        if (hr_failed(hr)) return hr;
        if (pcbWritten && !tt_probe_poke_copy(pcbWritten, &total, sizeof total)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI Seek(int64_t move, DWORD origin, uint64_t *newpos) override
    {
        tt::KeepErrno ke;
        if (newpos && !tt_mem_writable(newpos, sizeof *newpos)) return E_POINTER;
        if (origin > 2) return (HRESULT)0x80030001; /* STG_E_INVALIDFUNCTION */
        uint64_t np = 0;
        {
            tt::SysvScopedLock l(lock_);
            if (!box_ || box_->fd < 0) return E_FAIL;
            int64_t base = 0;
            if (origin == 1) base = (int64_t)pos_;
            else if (origin == 2) {
                struct stat st{};
                if (fstat(box_->fd, &st) != 0) return E_FAIL;
                base = (int64_t)st.st_size;
            }
            int64_t res = 0;
            if (__builtin_add_overflow(base, move, &res) || res < 0) return (HRESULT)0x80030001;
            pos_ = (uint64_t)res;
            np = pos_;
        }
        if (newpos && !tt_probe_poke_copy(newpos, &np, sizeof np)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetSize(uint64_t sz) override
    {
        tt::KeepErrno ke;
        if (sz > (uint64_t)INT64_MAX) return E_INVALIDARG;
        tt::SysvScopedLock l(lock_);
        if (!box_ || box_->fd < 0) return E_FAIL;
        return tt_ftruncate_eintr(box_->fd, (off_t)sz) == 0 ? S_OK : E_FAIL;
    }
    HRESULT WINAPI CopyTo(IStream_ *dst, uint64_t cb, uint64_t *pcbRead, uint64_t *pcbWritten) override
    {
        if (pcbRead && !tt_mem_writable(pcbRead, sizeof *pcbRead)) return E_POINTER;
        if (pcbWritten && !tt_mem_writable(pcbWritten, sizeof *pcbWritten)) return E_POINTER;
        if (!dst || !tt_probe_com_iface(dst, 5, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        uint64_t tr = 0, tw = 0;
        HRESULT hr = S_OK;
        if (cb > 0) {
            tt::ComPtr<FusionStagingStream> peer;
            bool same = (dst == static_cast<IStream_ *>(this));
            if (!same) {
                peer = FusionStagingStream::acquire(dst);
                if (peer) {
                    tt::SysvScopedLock l(lock_);
                    same = (peer->box_ && peer->box_ == box_);
                }
            }
            if (same) {
                size_t cap = cb < 65536u ? (size_t)cb : 65536u;
                if (!tt::try_alloc_probe(cap)) return E_OUTOFMEMORY;
                hr = tt_copy_in_stream<IStream_>(this, dst, cb, &tr, &tw);
            } else {
                size_t cap = cb < 65536u ? (size_t)cb : 65536u;
                uint8_t *buf = (uint8_t *)tt_heap_alloc(cap, false);
                if (!buf) return E_OUTOFMEMORY;
                tt::UnwindUndo buf_u(buf, tt_heap_free, false);
                while (tr < cb) {
                    ULONG want = (ULONG)((cb - tr) < cap ? (cb - tr) : cap);
                    ULONG got = 0;
                    hr = Read(buf, want, &got);
                    if (hr_failed(hr) || !got) break;
                    tr += got;
                    size_t wr = 0;
                    hr = tt_istream_write_exact(dst, buf, got, &wr, E_FAIL, false, true);
                    tw += wr;
                    if (hr_failed(hr)) break;
                }
                buf_u.end();
                tt_heap_free(buf);
            }
        }
        if (pcbRead && !tt_probe_poke_copy(pcbRead, &tr, sizeof tr)) return E_POINTER;
        if (pcbWritten && !tt_probe_poke_copy(pcbWritten, &tw, sizeof tw)) return E_POINTER;
        return hr_failed(hr) ? hr : S_OK;
    }
    HRESULT WINAPI Commit(DWORD) override { return S_OK; }
    HRESULT WINAPI Revert() override { return S_OK; }
    HRESULT WINAPI LockRegion(uint64_t, uint64_t, DWORD) override { return (HRESULT)0x80030001; }
    HRESULT WINAPI UnlockRegion(uint64_t, uint64_t, DWORD) override { return (HRESULT)0x80030001; }
    HRESULT WINAPI Stat(STATSTG_ *st, DWORD) override
    {
        tt::KeepErrno ke;
        if (!st || !tt_mem_writable(st, sizeof *st)) return E_POINTER;
        STATSTG_ tmp = {};
        tmp.type = 2; /* STGTY_STREAM */
        {
            tt::SysvScopedLock l(lock_);
            if (!box_ || box_->fd < 0) return E_FAIL;
            struct stat sb{};
            if (fstat(box_->fd, &sb) != 0) return E_FAIL;
            tmp.cbSize = (uint64_t)sb.st_size;
        }
        return tt_probe_poke_copy(st, &tmp, sizeof tmp) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Clone(IStream_ **out) override
    {
        IStream_ *z = nullptr;
        if (!out || !tt_probe_poke_copy(out, &z, sizeof z)) return E_POINTER;
        FdBox *b = nullptr;
        uint64_t p = 0;
        {
            tt::SysvScopedLock l(lock_);
            b = box_;
            p = pos_;
            if (b) b->add();
        }
        if (!b) return E_FAIL;
        auto *c = new (std::nothrow) FusionStagingStream(b, p);
        if (!c) { b->drop(); return E_OUTOFMEMORY; }
        c->publish();
        IStream_ *res = static_cast<IStream_ *>(c);
        if (!tt_probe_poke_copy(out, &res, sizeof res)) { c->Release(); return E_POINTER; }
        return S_OK;
    }
};

class AssemblyCacheImpl;

class AssemblyCacheItemImpl final : public tt::Com<AssemblyCacheItemImpl, IAssemblyCacheItem_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    IAssemblyCache_ *cache_ = nullptr;
    bool has_ref_ = false;
    StoredInstallRef ref_;
    std::string stage_dir_unix_;
    std::string stage_dir_win_;
    std::vector<std::string> staged_files_unix_;
    std::u16string manifest_win_path_;
    bool aborted_ = false;
    bool committed_ = false;

    void cleanup_stage_locked()
    {
        for (const auto &f : staged_files_unix_) unlink(f.c_str());
        staged_files_unix_.clear();
        if (!stage_dir_unix_.empty()) {
            rmdir(stage_dir_unix_.c_str());
            stage_dir_unix_.clear();
        }
        stage_dir_win_.clear();
        manifest_win_path_.clear();
    }

public:
    AssemblyCacheItemImpl(IAssemblyCache_ *cache, const StoredInstallRef *ref) : cache_(cache)
    {
        if (cache_) cache_->AddRef();
        if (ref) { has_ref_ = true; ref_ = *ref; }
    }
    ~AssemblyCacheItemImpl()
    {
        {
            tt::SysvScopedLock l(lock_);
            cleanup_stage_locked();
        }
        IAssemblyCache_ *c = cache_;
        cache_ = nullptr;
        pthread_mutex_destroy(&lock_);
        if (c) c->Release();
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi(iid, out, static_cast<IAssemblyCacheItem_ *>(this), this, { &IID_IAssemblyCacheItem_ });
    }

    HRESULT WINAPI CreateStream(DWORD dwFlags, const WCHAR *pszStreamName, DWORD dwFormat,
                                DWORD dwFormatFlags, void **ppIStream, ULONGLONG *puliMaxSize) override
    {
        (void)dwFlags; (void)dwFormatFlags; (void)puliMaxSize;
        if (!ppIStream || !tt_mem_writable(ppIStream, sizeof(void *))) return E_INVALIDARG;
        wr_ptr(ppIStream, nullptr);
        if (dwFormat > 4u) return E_INVALIDARG;
        std::u16string name_u16;
        if (!pszStreamName || !tt_read_guest_wstr(pszStreamName, name_u16) || name_u16.empty())
            return E_INVALIDARG;
        std::string name_u8 = tt_u16_to_utf8(name_u16);
        if (!is_safe_path_component(name_u8)) return HR_INVALID_NAME;

        std::string dl_cache = get_download_cache_win();
        int fd = -1;
        {
            tt::SysvScopedLock l(lock_);
            if (aborted_ || committed_) return HR_UNEXPECTED;
            if (stage_dir_unix_.empty()) {
                static std::atomic<uint64_t> s_stage_seq{0};
                uint64_t seq = ++s_stage_seq;
                char sname[64];
                snprintf(sname, sizeof sname, "stage_%d_%llu", (int)getpid(), (unsigned long long)seq);
                std::string win_dir;
                size_t sname_len = strlen(sname);
                if (!tt::try_str_reserve(win_dir, dl_cache.size() + 1u + sname_len)) return E_OUTOFMEMORY;
                win_dir = dl_cache;
                win_dir.push_back('\\');
                win_dir.append(sname, sname_len);
                char *unix_dir = tt_win_to_unix(win_dir.c_str());
                if (!unix_dir) return E_FAIL;
                bool ok = mkdir_p_unix(unix_dir);
                if (!ok) { free(unix_dir); return E_FAIL; }
                size_t ulen = strlen(unix_dir);
                if (!tt::try_str_reserve(stage_dir_unix_, ulen)) { free(unix_dir); return E_OUTOFMEMORY; }
                stage_dir_unix_.assign(unix_dir, ulen);
                stage_dir_win_ = std::move(win_dir);
                free(unix_dir);
            }
            std::string file_unix;
            if (!tt::try_str_reserve(file_unix, stage_dir_unix_.size() + 1u + name_u8.size())) return E_OUTOFMEMORY;
            file_unix = stage_dir_unix_;
            file_unix.push_back('/');
            file_unix.append(name_u8);
            fd = tt_open_eintr(file_unix.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
            if (fd < 0) return E_FAIL;
            if (!tt::try_vec_grow(staged_files_unix_, staged_files_unix_.size() + 1)) {
                close(fd);
                unlink(file_unix.c_str());
                return E_OUTOFMEMORY;
            }
            staged_files_unix_.push_back(std::move(file_unix));
            bool is_pe_ext = name_u8.size() >= 4 &&
                             (strcasecmp(name_u8.c_str() + name_u8.size() - 4, ".dll") == 0 ||
                              strcasecmp(name_u8.c_str() + name_u8.size() - 4, ".exe") == 0);
            if (dwFormat == 1u /* STREAM_FORMAT_COMPLIB_MANIFEST */ || (manifest_win_path_.empty() && is_pe_ext)) {
                std::string mw_u8;
                if (tt::try_str_reserve(mw_u8, stage_dir_win_.size() + 1u + name_u8.size())) {
                    mw_u8 = stage_dir_win_;
                    mw_u8.push_back('\\');
                    mw_u8.append(name_u8);
                    if (WCHAR *mw = tt_u2w(mw_u8.c_str(), -1)) {
                        size_t mn = 0;
                        while (mw[mn]) mn++;
                        if (tt::try_str_reserve(manifest_win_path_, mn))
                            manifest_win_path_.assign((const char16_t *)mw, mn);
                        free(mw);
                    }
                }
            }
        }

        auto *stm = new (std::nothrow) FusionStagingStream(fd);
        if (!stm || !stm->ok()) {
            if (stm) stm->Release();
            else close(fd);
            return E_OUTOFMEMORY;
        }
        stm->publish();
        IStream_ *out_s = static_cast<IStream_ *>(stm);
        if (!tt_probe_poke_copy(ppIStream, &out_s, sizeof out_s)) {
            stm->Release();
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI Commit(DWORD dwFlags, ULONG *pulDisposition) override
    {
        if (pulDisposition && !tt_mem_writable(pulDisposition, sizeof(ULONG))) return E_INVALIDARG;
        if (pulDisposition) wr_u32(pulDisposition, 0);
        constexpr DWORD kValidCommitFlags = IASSEMBLYCACHE_INSTALL_FLAG_REFRESH_ |
                                            IASSEMBLYCACHE_INSTALL_FLAG_FORCE_REFRESH_;
        if (dwFlags & ~kValidCommitFlags) return E_INVALIDARG;

        std::u16string manifest;
        bool has_ref = false;
        StoredInstallRef ref_copy;
        {
            tt::SysvScopedLock l(lock_);
            if (aborted_) return E_NOTIMPL;
            if (committed_ || manifest_win_path_.empty() || !cache_) return E_FAIL;
            manifest = manifest_win_path_;
            has_ref = has_ref_;
            if (has_ref) ref_copy = ref_;
        }

        FUSION_INSTALL_REFERENCE_ ref_struct{};
        const FUSION_INSTALL_REFERENCE_ *ref_ptr = nullptr;
        if (has_ref) {
            ref_struct.cbSize = sizeof(ref_struct);
            ref_struct.dwFlags = ref_copy.flags;
            ref_struct.guidScheme = ref_copy.scheme;
            ref_struct.szIdentifier = (const WCHAR *)ref_copy.identifier.c_str();
            ref_struct.szNonCannonicalData = ref_copy.non_canonical.empty()
                                                 ? nullptr
                                                 : (const WCHAR *)ref_copy.non_canonical.c_str();
            ref_ptr = &ref_struct;
        }

        HRESULT hr = cache_->InstallAssembly(dwFlags, (const WCHAR *)manifest.c_str(), ref_ptr);
        if (hr_ok(hr)) {
            {
                tt::SysvScopedLock l(lock_);
                committed_ = true;
                cleanup_stage_locked();
            }
            if (pulDisposition) wr_u32(pulDisposition, (dwFlags != 0) ? 2u /* REFRESHED */ : 1u /* INSTALLED */);
        }
        return hr;
    }

    HRESULT WINAPI AbortItem() override
    {
        tt::SysvScopedLock l(lock_);
        aborted_ = true;
        cleanup_stage_locked();
        return S_OK;
    }
};

static uint64_t calc_dir_size_kb(const std::string &unix_file_path)
{
    size_t slash = unix_file_path.find_last_of('/');
    if (slash == std::string::npos) return 0;
    std::string dir = unix_file_path.substr(0, slash);
    DIR *d = opendir(dir.c_str());
    if (!d) return 0;
    uint64_t total_bytes = 0;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        std::string child = dir + "/" + de->d_name;
        struct stat st;
        if (stat(child.c_str(), &st) == 0 && S_ISREG(st.st_mode))
            total_bytes += (uint64_t)st.st_size;
    }
    closedir(d);
    return total_bytes ? ((total_bytes + 1023ULL) / 1024ULL) : 0ULL;
}

static bool read_install_ref_safe(const FUSION_INSTALL_REFERENCE_ *pRefData, StoredInstallRef &out)
{
    if (!tt_mem_readable(pRefData, sizeof(FUSION_INSTALL_REFERENCE_))) return false;
    FUSION_INSTALL_REFERENCE_ r;
    memcpy(&r, pRefData, sizeof r);
    if (r.cbSize != sizeof(FUSION_INSTALL_REFERENCE_)) return false;
    if (r.dwFlags != 0) return false;
    if (!is_valid_ref_scheme(r.guidScheme)) return false;
    if (!r.szIdentifier || !tt_read_guest_wstr(r.szIdentifier, out.identifier) || out.identifier.empty())
        return false;
    out.flags = r.dwFlags;
    out.scheme = r.guidScheme;
    out.non_canonical.clear();
    if (r.szNonCannonicalData && !tt_read_guest_wstr(r.szNonCannonicalData, out.non_canonical))
        return false;
    return true;
}

static bool delete_gac_entry_files(const std::u16string &gac_path_u16)
{
    std::string win_p = tt_u16_to_utf8(gac_path_u16);
    char *unix_p = tt_win_to_unix(win_p.c_str());
    bool deleted = false;
    if (unix_p) {
        std::string p(unix_p);
        free(unix_p);
        size_t s1 = p.find_last_of('/');
        if (s1 != std::string::npos && s1 > 0) {
            std::string ver_dir = p.substr(0, s1);
            std::string leaf = p.substr(s1 + 1);
            size_t s2 = ver_dir.find_last_of('/');
            size_t s3 = (s2 != std::string::npos && s2 > 0) ? ver_dir.find_last_of('/', s2 - 1) : std::string::npos;
            if (!leaf.empty() && leaf != "." && leaf != ".." && s2 != std::string::npos && s3 != std::string::npos) {
                std::string gac_dir = ver_dir.substr(0, s3);
                std::string asm_name = ver_dir.substr(s3 + 1, s2 - s3 - 1);
                std::string ver_name = ver_dir.substr(s2 + 1);
                int gac_fd = tt_open_eintr(gac_dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                if (gac_fd >= 0) {
                    int asm_fd = tt_openat_eintr(gac_fd, asm_name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                    if (asm_fd >= 0) {
                        int ver_fd = tt_openat_eintr(asm_fd, ver_name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                        if (ver_fd >= 0) {
                            if (unlinkat(ver_fd, leaf.c_str(), 0) == 0) {
                                deleted = true;
                                tt_dir_remove_contents_fd(ver_fd);   /* takes ownership and closes ver_fd */
                                unlinkat(asm_fd, ver_name.c_str(), AT_REMOVEDIR);
                                unlinkat(gac_fd, asm_name.c_str(), AT_REMOVEDIR);
                            } else {
                                close(ver_fd);
                            }
                        }
                        close(asm_fd);
                    }
                    close(gac_fd);
                }
            }
        }
    }
    return deleted;
}

static std::atomic<uint64_t> g_tmp_seq{0};

class AssemblyCacheImpl final : public tt::Com<AssemblyCacheImpl, IAssemblyCache_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi(iid, out, static_cast<IAssemblyCache_ *>(this), this, { &IID_IAssemblyCache_ });
    }

    HRESULT WINAPI UninstallAssembly(DWORD dwFlags, const WCHAR *pszAssemblyName,
                                     const FUSION_INSTALL_REFERENCE_ *pRefData,
                                     ULONG *pulDisposition) override
    {
        TT_TRACE("fusion: UninstallAssembly(0x%x, %p, %p, %p)\n", dwFlags, pszAssemblyName, pRefData, pulDisposition);
        if (dwFlags != 0) return E_INVALIDARG;
        if (pulDisposition && !tt_mem_writable(pulDisposition, sizeof(ULONG))) return E_POINTER;

        StoredInstallRef ref;
        bool has_ref = false;
        if (pRefData) {
            if (!read_install_ref_safe(pRefData, ref)) return E_INVALIDARG;
            has_ref = true;
        }

        IAssemblyName_ *query = nullptr;
        HRESULT hr = tt_CreateAssemblyNameObject(&query, pszAssemblyName, CANOF_PARSE_DISPLAY_NAME_, nullptr);
        if (hr_failed(hr)) return hr;
        auto *qimpl = AssemblyNameImpl::try_cast(query);
        if (!qimpl) {
            query->Release();
            return HR_UNEXPECTED;
        }
        if (qimpl->null_pubkey_token_) {
            qimpl->Release();
            query->Release();
            return FUSION_E_PRIVATE_ASM_DISALLOWED_;
        }
        AssemblyNameImpl::Snapshot flt = qimpl->snapshot();
        qimpl->Release();
        query->Release();

        struct TargetEntry {
            AsmIdentity id;
            std::u16string gac_path;
        };
        std::vector<TargetEntry> targets;

        pthread_mutex_lock(&g_fusion_lock);
        std::vector<AssemblyNameImpl *> matches;
        collect_gac_assemblies(&flt, matches);
        if (!tt::try_vec_grow(targets, matches.size())) {
            pthread_mutex_unlock(&g_fusion_lock);
            for (auto *m : matches) m->Release();
            return E_OUTOFMEMORY;
        }
        for (auto *m : matches) {
            TargetEntry te;
            if (!m->try_identity(te.id) || !tt::try_str_reserve(te.gac_path, m->gac_path_.size())) {
                pthread_mutex_unlock(&g_fusion_lock);
                for (auto *x : matches) x->Release();
                return E_OUTOFMEMORY;
            }
            te.gac_path = m->gac_path_;
            targets.push_back(std::move(te));
        }

        if (targets.empty()) {
            pthread_mutex_unlock(&g_fusion_lock);
            for (auto *m : matches) m->Release();
            if (pulDisposition) wr_u32(pulDisposition, IASSEMBLYCACHE_UNINSTALL_DISPOSITION_ALREADY_UNINSTALLED_);
            return S_FALSE;
        }

        bool any_uninstalled = false;
        bool any_has_refs = false;
        bool any_ref_not_found = false;

        for (const auto &t : targets) {
            if (has_ref) {
                bool erased = false, any_left = false;
                reg_remove_install_ref_locked(t.id, ref, erased, any_left);
                if (!erased) {
                    /* Mismatched ref: never delete even if assembly currently has 0 refs. */
                    any_ref_not_found = true;
                    continue;
                }
                if (any_left) {
                    any_has_refs = true;
                    continue;
                }
            } else {
                if (reg_has_any_install_refs_locked(t.id)) {
                    any_has_refs = true;
                    continue;
                }
            }
            if (delete_gac_entry_files(t.gac_path)) {
                reg_delete_empty_subkey_locked(t.id);
                any_uninstalled = true;
            }
        }
        pthread_mutex_unlock(&g_fusion_lock);
        for (auto *m : matches) m->Release();

        ULONG disp = IASSEMBLYCACHE_UNINSTALL_DISPOSITION_ALREADY_UNINSTALLED_;
        HRESULT ret = S_FALSE;
        if (any_uninstalled && !any_has_refs && !any_ref_not_found) {
            disp = IASSEMBLYCACHE_UNINSTALL_DISPOSITION_UNINSTALLED_;
            ret = S_OK;
        } else if (any_has_refs) {
            disp = IASSEMBLYCACHE_UNINSTALL_DISPOSITION_HAS_INSTALL_REFERENCES_;
            ret = S_FALSE;
        } else if (any_ref_not_found) {
            disp = IASSEMBLYCACHE_UNINSTALL_DISPOSITION_REFERENCE_NOT_FOUND_;
            ret = S_FALSE;
        }
        if (pulDisposition) wr_u32(pulDisposition, disp);
        return ret;
    }

    HRESULT WINAPI QueryAssemblyInfo(DWORD dwFlags, const WCHAR *pszAssemblyName,
                                     ASSEMBLY_INFO_ *pAsmInfo) override
    {
        TT_TRACE("fusion: QueryAssemblyInfo(0x%x, %p, %p)\n", dwFlags, pszAssemblyName, pAsmInfo);
        constexpr DWORD valid_query_flags = QUERYASMINFO_FLAG_VALIDATE_ | QUERYASMINFO_FLAG_GETSIZE_;
        if (dwFlags & ~valid_query_flags) return E_INVALIDARG;

        ASSEMBLY_INFO_ info{};
        if (pAsmInfo) {
            if (!tt_mem_readable(pAsmInfo, sizeof(ASSEMBLY_INFO_)) ||
                !tt_mem_writable(pAsmInfo, sizeof(ASSEMBLY_INFO_)))
                return E_POINTER;
            memcpy(&info, pAsmInfo, sizeof info);
            if (info.cbAssemblyInfo == 0)
                info.cbAssemblyInfo = sizeof(ASSEMBLY_INFO_);
            else if (info.cbAssemblyInfo != sizeof(ASSEMBLY_INFO_))
                return E_INVALIDARG;
        }

        IAssemblyName_ *query = nullptr;
        HRESULT hr = tt_CreateAssemblyNameObject(&query, pszAssemblyName, CANOF_PARSE_DISPLAY_NAME_, nullptr);
        if (hr_failed(hr)) return hr;
        auto *qimpl = AssemblyNameImpl::try_cast(query);
        if (!qimpl) {
            query->Release();
            return HR_UNEXPECTED;
        }
        if (qimpl->null_pubkey_token_) {
            qimpl->Release();
            query->Release();
            return FUSION_E_PRIVATE_ASM_DISALLOWED_;
        }
        AssemblyNameImpl::Snapshot flt = qimpl->snapshot();
        qimpl->Release();
        query->Release();

        std::vector<AssemblyNameImpl *> matches;
        std::u16string gac_path;
        uint64_t size_kb = 0;
        bool oom = false;

        pthread_mutex_lock(&g_fusion_lock);
        collect_gac_assemblies(&flt, matches);
        if (!matches.empty()) {
            AssemblyNameImpl *best = matches[0];
            for (size_t i = 1; i < matches.size(); i++) {
                if (query_match_better(matches[i], best)) best = matches[i];
            }
            if (!tt::try_str_reserve(gac_path, best->gac_path_.size()))
                oom = true;
            else
                gac_path = best->gac_path_;
        }
        pthread_mutex_unlock(&g_fusion_lock);
        for (auto *m : matches) m->Release();

        if (oom) return E_OUTOFMEMORY;
        if (gac_path.empty()) return HR_FILE_NOT_FOUND;
        if (pAsmInfo && (dwFlags & QUERYASMINFO_FLAG_GETSIZE_)) {
            std::string wp = tt_u16_to_utf8(gac_path);
            if (char *up = tt_win_to_unix(wp.c_str())) {
                size_kb = calc_dir_size_kb(up);
                free(up);
            }
        }
        if (!pAsmInfo) return S_OK;

        info.dwAssemblyFlags = ASSEMBLYINFO_FLAG_INSTALLED_;
        if (dwFlags & QUERYASMINFO_FLAG_GETSIZE_)
            info.uliAssemblySizeInKB = size_kb;

        ULONG needed = (ULONG)gac_path.size() + 1;
        ULONG orig_cch = info.cchBuf;
        info.cchBuf = needed;

        if (!info.pszCurrentAssemblyPathBuf || orig_cch < needed) {
            memcpy(pAsmInfo, &info, sizeof info);
            return HR_INSUFFICIENT_BUFFER;
        }
        size_t bytes = (size_t)needed * sizeof(WCHAR);
        if (!tt_mem_writable(info.pszCurrentAssemblyPathBuf, bytes))
            return E_POINTER;
        memcpy(info.pszCurrentAssemblyPathBuf, gac_path.data(), gac_path.size() * sizeof(WCHAR));
        wr_u16((uint8_t *)info.pszCurrentAssemblyPathBuf + gac_path.size() * sizeof(WCHAR), 0);
        memcpy(pAsmInfo, &info, sizeof info);
        return S_OK;
    }

    HRESULT WINAPI CreateAssemblyCacheItem(DWORD dwFlags, void *pvReserved,
                                           IAssemblyCacheItem_ **ppAsmItem,
                                           const WCHAR *pszAssemblyName) override
    {
        (void)dwFlags; (void)pszAssemblyName;
        TT_TRACE("fusion: CreateAssemblyCacheItem(0x%x, %p, %p, %p)\n",
                 dwFlags, pvReserved, ppAsmItem, pszAssemblyName);
        if (!ppAsmItem || !tt_mem_writable(ppAsmItem, sizeof(void *))) return E_INVALIDARG;
        wr_ptr(ppAsmItem, nullptr);

        StoredInstallRef ref;
        const StoredInstallRef *ref_ptr = nullptr;
        if (pvReserved) {
            if (!read_install_ref_safe(static_cast<const FUSION_INSTALL_REFERENCE_ *>(pvReserved), ref))
                return E_INVALIDARG;
            ref_ptr = &ref;
        }

        auto *item = new (std::nothrow) AssemblyCacheItemImpl(static_cast<IAssemblyCache_ *>(this), ref_ptr);
        if (!item) return E_OUTOFMEMORY;
        wr_ptr(ppAsmItem, static_cast<IAssemblyCacheItem_ *>(item));
        return S_OK;
    }

    HRESULT WINAPI CreateAssemblyScavenger(tt::IUnknown **ppUnkReserved) override
    {
        if (!ppUnkReserved || !tt_mem_writable(ppUnkReserved, sizeof(void *))) return E_INVALIDARG;
        wr_ptr(ppUnkReserved, nullptr);
        return E_NOTIMPL;
    }

    HRESULT WINAPI InstallAssembly(DWORD dwFlags, const WCHAR *pszManifestFilePath,
                                   const FUSION_INSTALL_REFERENCE_ *pRefData) override
    {
        TT_TRACE("fusion: InstallAssembly(0x%x, %p, %p)\n", dwFlags, pszManifestFilePath, pRefData);
        constexpr DWORD valid_inst_flags = IASSEMBLYCACHE_INSTALL_FLAG_REFRESH_ |
                                           IASSEMBLYCACHE_INSTALL_FLAG_FORCE_REFRESH_;
        if (dwFlags & ~valid_inst_flags) return E_INVALIDARG;

        std::u16string path_u16;
        if (!pszManifestFilePath || !tt_read_guest_wstr(pszManifestFilePath, path_u16) || path_u16.empty())
            return E_INVALIDARG;

        StoredInstallRef ref;
        bool has_ref = false;
        if (pRefData) {
            if (!read_install_ref_safe(pRefData, ref)) return E_INVALIDARG;
            has_ref = true;
        }

        std::string win_src = tt_u16_to_utf8(path_u16);
        size_t dot = win_src.find_last_of('.');
        if (dot == std::string::npos) return HR_INVALID_NAME;
        std::string ext = win_src.substr(dot);
        std::string ext_lower;
        if (strcasecmp(ext.c_str(), ".dll") == 0) ext_lower = ".dll";
        else if (strcasecmp(ext.c_str(), ".exe") == 0) ext_lower = ".exe";
        else return HR_INVALID_NAME;

        char *unix_src = tt_win_to_unix(win_src.c_str());
        if (!unix_src) return HR_FILE_NOT_FOUND;

        int main_src_fd;
        struct stat main_src_st{};
        {
            tt::KeepErrno ke;
            main_src_fd = tt_open_regular_ro(unix_src, &main_src_st);
        }
        if (main_src_fd < 0) {
            free(unix_src);
            return HR_FILE_NOT_FOUND;
        }

        ParsedAssemblyMeta meta;
        HRESULT hr = parse_clr_assembly_fd(main_src_fd, meta);
        if (hr_failed(hr)) { close(main_src_fd); free(unix_src); return hr; }
        if (!meta.has_pubkey) { close(main_src_fd); free(unix_src); return FUSION_E_PRIVATE_ASM_DISALLOWED_; }

        std::string main_target = meta.name + ext_lower;
        if (!is_safe_path_component(main_target)) {
            close(main_src_fd);
            free(unix_src);
            return FUSION_E_INVALID_NAME_;
        }

        bool is_v4 = (strncmp(meta.clr_version.c_str(), "v4.", 3) == 0);
        std::string gac_root = get_windir_utf8() + (is_v4 ? "\\Microsoft.NET\\assembly\\GAC" : "\\assembly\\GAC");
        switch (meta.arch) {
        case peMSIL_:  gac_root += "_MSIL"; break;
        case peI386_:  gac_root += "_32";   break;
        case peAMD64_: gac_root += "_64";   break;
        case peNone_:
            if (is_v4) { close(main_src_fd); free(unix_src); return COR_E_ASSEMBLYEXPECTED_; }
            break;
        default:
            close(main_src_fd);
            free(unix_src);
            return COR_E_ASSEMBLYEXPECTED_;
        }

        char ver_buf[64];
        snprintf(ver_buf, sizeof ver_buf, "%u.%u.%u.%u",
                 meta.version[0], meta.version[1], meta.version[2], meta.version[3]);
        std::u16string tok_u16;
        if (!bytes_to_hex16(meta.pubkey_token, 8, tok_u16)) {
            close(main_src_fd);
            free(unix_src);
            return E_OUTOFMEMORY;
        }
        std::string tok_str = tt_u16_to_utf8(tok_u16);
        std::string subdir = (is_v4 ? "v4.0_" : "") + std::string(ver_buf) + "_" + meta.culture + "_" + tok_str;
        if (!is_safe_path_component(subdir)) {
            close(main_src_fd);
            free(unix_src);
            return FUSION_E_INVALID_NAME_;
        }

        std::string src_unix_str(unix_src);
        free(unix_src);
        size_t sslash = src_unix_str.find_last_of('/');
        std::string src_dir = (sslash != std::string::npos) ? src_unix_str.substr(0, sslash) : ".";
        if (src_dir.empty()) src_dir = "/";

        AsmIdentity asm_id;
        asm_id.name = tt_utf8_to_u16(meta.name);
        memcpy(asm_id.version, meta.version, sizeof asm_id.version);
        asm_id.culture = tt_utf8_to_u16(meta.culture);
        memcpy(asm_id.pubkey_token, meta.pubkey_token, 8);
        asm_id.pekind = meta.arch;

        pthread_mutex_lock(&g_fusion_lock);

        char *gac_root_unix = tt_win_to_unix(gac_root.c_str());
        if (!gac_root_unix || !mkdir_p_unix(gac_root_unix)) {
            free(gac_root_unix);
            close(main_src_fd);
            pthread_mutex_unlock(&g_fusion_lock);
            return E_FAIL;
        }
        int gac_root_fd = tt_open_eintr(gac_root_unix, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        free(gac_root_unix);
        if (gac_root_fd < 0) {
            close(main_src_fd);
            pthread_mutex_unlock(&g_fusion_lock);
            return E_FAIL;
        }

        std::string actual_asm_dir, actual_ver_dir;
        bool created_asm_dir = false, created_ver_dir = false;
        int asm_dir_fd = ensure_child_dir_ci(gac_root_fd, meta.name, actual_asm_dir, created_asm_dir);
        int ver_dir_fd = (asm_dir_fd >= 0)
            ? ensure_child_dir_ci(asm_dir_fd, subdir, actual_ver_dir, created_ver_dir) : -1;

        auto cleanup_dirs = [&]() {
            if (ver_dir_fd >= 0) { close(ver_dir_fd); ver_dir_fd = -1; }
            if (created_ver_dir && asm_dir_fd >= 0)
                unlinkat(asm_dir_fd, actual_ver_dir.c_str(), AT_REMOVEDIR);
            if (asm_dir_fd >= 0) { close(asm_dir_fd); asm_dir_fd = -1; }
            if (created_asm_dir && gac_root_fd >= 0)
                unlinkat(gac_root_fd, actual_asm_dir.c_str(), AT_REMOVEDIR);
            if (gac_root_fd >= 0) { close(gac_root_fd); gac_root_fd = -1; }
        };

        if (ver_dir_fd < 0) {
            cleanup_dirs();
            close(main_src_fd);
            pthread_mutex_unlock(&g_fusion_lock);
            return E_FAIL;
        }

        /* Check if target already exists; honor dwFlags == 0 (no overwrite, still record ref). */
        std::string existing_main;
        bool main_exists = find_entry_ci(ver_dir_fd, main_target, existing_main);
        struct stat existing_main_st{};
        if (main_exists) {
            if (fstatat(ver_dir_fd, existing_main.c_str(), &existing_main_st, AT_SYMLINK_NOFOLLOW) != 0 ||
                !S_ISREG(existing_main_st.st_mode)) {
                cleanup_dirs();
                close(main_src_fd);
                pthread_mutex_unlock(&g_fusion_lock);
                return E_FAIL;
            }
            if (dwFlags == 0) {
                HRESULT ref_hr = S_OK;
                if (has_ref && !reg_add_install_ref_locked(asm_id, ref))
                    ref_hr = E_FAIL;
                close(ver_dir_fd);
                close(asm_dir_fd);
                close(gac_root_fd);
                close(main_src_fd);
                pthread_mutex_unlock(&g_fusion_lock);
                return ref_hr;
            }
        }

        struct StagedFile {
            std::string tmp_name;
            std::string final_name;
            std::string existing_ci;
        };
        std::vector<StagedFile> staged;
        uint64_t seq = ++g_tmp_seq;
        pid_t pid = getpid();
        HRESULT fail_hr = S_OK;

        auto stage_one = [&](int in_fd, const struct stat &in_st, const std::string &target_name,
                             size_t idx) -> HRESULT {
            std::string exist_ci;
            bool exists = find_entry_ci(ver_dir_fd, target_name, exist_ci);
            if (exists) {
                struct stat dst_st{};
                if (fstatat(ver_dir_fd, exist_ci.c_str(), &dst_st, AT_SYMLINK_NOFOLLOW) != 0 ||
                    !S_ISREG(dst_st.st_mode))
                    return E_FAIL;
                /* Same inode: never truncate or overwrite self. */
                if (in_st.st_dev == dst_st.st_dev && in_st.st_ino == dst_st.st_ino)
                    return S_OK;
                /* REFRESH (without FORCE_REFRESH): skip if target is byte-identical. */
                if (dwFlags == IASSEMBLYCACHE_INSTALL_FLAG_REFRESH_) {
                    int dst_fd = tt_openat_eintr(ver_dir_fd, exist_ci.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
                    if (dst_fd >= 0) {
                        struct stat dst_fd_st{};
                        bool same = fstat(dst_fd, &dst_fd_st) == 0 && S_ISREG(dst_fd_st.st_mode) && files_equal_fd(in_fd, dst_fd);
                        close(dst_fd);
                        if (same) return S_OK;
                    }
                }
            }
            char tbuf[96];
            snprintf(tbuf, sizeof tbuf, ".fusion_%d_%llu_%zu.tmp",
                     (int)pid, (unsigned long long)seq, idx);
            std::string tmp_name, target_copy, exist_copy;
            size_t tlen = strlen(tbuf);
            if (!tt::try_str_reserve(tmp_name, tlen) ||
                !tt::try_str_reserve(target_copy, target_name.size()) ||
                (exists && !tt::try_str_reserve(exist_copy, exist_ci.size())) ||
                !tt::try_vec_grow(staged, staged.size() + 1))
                return E_OUTOFMEMORY;
            tmp_name.assign(tbuf, tlen);
            target_copy = target_name;
            if (exists) exist_copy = exist_ci;
            if (!copy_fd_to_temp_in_dir(in_fd, ver_dir_fd, tmp_name))
                return E_FAIL;
            staged.push_back({ std::move(tmp_name), std::move(target_copy), std::move(exist_copy) });
            return S_OK;
        };

        fail_hr = stage_one(main_src_fd, main_src_st, main_target, 0);
        close(main_src_fd);
        main_src_fd = -1;

        if (hr_ok(fail_hr) && !meta.external_files.empty()) {
            int src_dir_fd = tt_open_eintr(src_dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (src_dir_fd < 0) {
                fail_hr = HR_FILE_NOT_FOUND;
            } else {
                auto try_lower_ascii = [](const std::string &s, std::string &r) -> bool {
                    r.clear();
                    if (!tt::try_str_reserve(r, s.size())) return false;
                    r = s;
                    for (char &c : r) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
                    return true;
                };
                std::unordered_set<std::string> seen_targets;
                std::string main_lo;
                if (!try_lower_ascii(main_target, main_lo) || !tt::try_hash_insert_probe(seen_targets)) {
                    fail_hr = E_OUTOFMEMORY;
                } else {
                    seen_targets.insert(std::move(main_lo));
                }
                for (size_t i = 0; hr_ok(fail_hr) && i < meta.external_files.size(); i++) {
                    std::string ext_lo;
                    if (!try_lower_ascii(meta.external_files[i], ext_lo)) {
                        fail_hr = E_OUTOFMEMORY;
                        break;
                    }
                    if (seen_targets.find(ext_lo) != seen_targets.end())
                        continue;
                    if (!tt::try_hash_insert_probe(seen_targets)) {
                        fail_hr = E_OUTOFMEMORY;
                        break;
                    }
                    seen_targets.insert(std::move(ext_lo));
                    std::string actual_ext;
                    if (!find_entry_ci(src_dir_fd, meta.external_files[i], actual_ext)) {
                        fail_hr = HR_FILE_NOT_FOUND;
                        break;
                    }
                    /* Open strictly inside src_dir_fd with O_NOFOLLOW to prevent symlink escape. */
                    int ext_fd = tt_openat_eintr(src_dir_fd, actual_ext.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
                    if (ext_fd < 0) {
                        fail_hr = (errno == ELOOP) ? FUSION_E_INVALID_NAME_ : HR_FILE_NOT_FOUND;
                        break;
                    }
                    struct stat ext_st{};
                    if (fstat(ext_fd, &ext_st) != 0 || !S_ISREG(ext_st.st_mode)) {
                        close(ext_fd);
                        fail_hr = FUSION_E_INVALID_NAME_;
                        break;
                    }
                    fail_hr = stage_one(ext_fd, ext_st, meta.external_files[i], i + 1);
                    close(ext_fd);
                }
                close(src_dir_fd);
            }
        }

        if (hr_failed(fail_hr)) {
            for (const auto &sf : staged)
                unlinkat(ver_dir_fd, sf.tmp_name.c_str(), 0);
            cleanup_dirs();
            pthread_mutex_unlock(&g_fusion_lock);
            return fail_hr;
        }

        /* Commit all staged temp files atomically into ver_dir_fd. */
        size_t committed = 0;
        for (; committed < staged.size(); committed++) {
            const auto &sf = staged[committed];
            if (renameat(ver_dir_fd, sf.tmp_name.c_str(), ver_dir_fd, sf.final_name.c_str()) != 0) {
                fail_hr = E_FAIL;
                break;
            }
            if (!sf.existing_ci.empty() && sf.existing_ci != sf.final_name)
                unlinkat(ver_dir_fd, sf.existing_ci.c_str(), 0);
        }

        if (hr_failed(fail_hr)) {
            for (size_t i = committed; i < staged.size(); i++)
                unlinkat(ver_dir_fd, staged[i].tmp_name.c_str(), 0);
            if (created_ver_dir) {
                for (size_t i = 0; i < committed; i++)
                    unlinkat(ver_dir_fd, staged[i].final_name.c_str(), 0);
            }
            cleanup_dirs();
            pthread_mutex_unlock(&g_fusion_lock);
            return fail_hr;
        }

        int dir_sync_err = tt_fd_sync(ver_dir_fd, false);
        if (dir_sync_err && dir_sync_err != EROFS) {
            if (created_ver_dir) {
                for (size_t i = 0; i < staged.size(); i++)
                    unlinkat(ver_dir_fd, staged[i].final_name.c_str(), 0);
            }
            cleanup_dirs();
            pthread_mutex_unlock(&g_fusion_lock);
            return E_FAIL;
        }

        if (has_ref && !reg_add_install_ref_locked(asm_id, ref)) {
            if (created_ver_dir) {
                for (size_t i = 0; i < staged.size(); i++)
                    unlinkat(ver_dir_fd, staged[i].final_name.c_str(), 0);
            }
            cleanup_dirs();
            pthread_mutex_unlock(&g_fusion_lock);
            return E_FAIL;
        }

        close(ver_dir_fd);
        close(asm_dir_fd);
        close(gac_root_fd);
        pthread_mutex_unlock(&g_fusion_lock);
        return S_OK;
    }
};

static WINAPI HRESULT tt_CreateAssemblyCache(IAssemblyCache_ **ppAsmCache, DWORD dwReserved)
{
    (void)dwReserved;
    TT_TRACE("fusion: CreateAssemblyCache(%p, 0x%x)\n", ppAsmCache, dwReserved);
    if (!ppAsmCache || !tt_mem_writable(ppAsmCache, sizeof(void *))) return E_INVALIDARG;
    wr_ptr(ppAsmCache, nullptr);

    auto *cache = new (std::nothrow) AssemblyCacheImpl();
    if (!cache) return E_OUTOFMEMORY;

    std::string asm_root = get_windir_utf8() + "\\assembly";
    if (char *u = tt_win_to_unix(asm_root.c_str())) {
        mkdir_p_unix(u);
        free(u);
    }

    wr_ptr(ppAsmCache, static_cast<IAssemblyCache_ *>(cache));
    return S_OK;
}

/* ------------------------------------------------------------------ core exports */

static WINAPI HRESULT tt_InitializeFusion(void)
{
    TT_TRACE("fusion: InitializeFusion()\n");
    if (!g_fusion_initialized.exchange(true, std::memory_order_acq_rel)) {
        std::string asm_root = get_windir_utf8() + "\\assembly";
        if (char *u = tt_win_to_unix(asm_root.c_str())) {
            mkdir_p_unix(u);
            free(u);
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_GetCachePath(DWORD dwCacheFlags, WCHAR *pwzCachePath, DWORD *pcchPath)
{
    TT_TRACE("fusion: GetCachePath(0x%x, %p, %p)\n", dwCacheFlags, pwzCachePath, pcchPath);
    if (!pcchPath || !tt_mem_writable(pcchPath, sizeof(DWORD)))
        return E_INVALIDARG;

    std::string win_path;
    switch (dwCacheFlags) {
    case ASM_CACHE_ZAP_: {
        std::string ver = get_clr_version_utf8();
        win_path = get_windir_utf8() + "\\assembly\\NativeImages_" + ver + (TT_64 ? "_64" : "_32");
        break;
    }
    case ASM_CACHE_GAC_:
        win_path = get_windir_utf8() + "\\assembly\\GAC";
        break;
    case ASM_CACHE_DOWNLOAD_:
        win_path = get_download_cache_win();
        break;
    case ASM_CACHE_ROOT_:
        win_path = get_windir_utf8() + "\\assembly";
        break;
    case ASM_CACHE_ROOT_EX_:
        win_path = get_windir_utf8() + "\\Microsoft.NET\\assembly";
        break;
    default:
        return E_INVALIDARG;
    }

    std::u16string u16 = tt_utf8_to_u16(win_path);
    return write_u16_buf(pwzCachePath, pcchPath, u16);
}

static WINAPI HRESULT tt_ClearDownloadCache(void)
{
    TT_TRACE("fusion: ClearDownloadCache()\n");
    std::string dl = get_download_cache_win();
    /* Refuse protected host directories and step via O_NOFOLLOW openat FDs to avoid path TOCTOU. */
    std::u16string dl_w = tt_utf8_to_u16(dl);
    if (tt_host_protected((const WCHAR *)dl_w.c_str()))
        return S_OK;
    static constexpr const char kSuffix[] = "\\assembly\\dl3";
    if (dl.size() <= sizeof(kSuffix) - 1 ||
        dl.compare(dl.size() - (sizeof(kSuffix) - 1), sizeof(kSuffix) - 1, kSuffix) != 0)
        return S_OK;
    std::string base = dl.substr(0, dl.size() - (sizeof(kSuffix) - 1));
    std::u16string base_w = tt_utf8_to_u16(base);
    if (tt_host_protected((const WCHAR *)base_w.c_str()))
        return S_OK;
    char *u_base = tt_win_to_unix(base.c_str());
    if (!u_base) return S_OK;
    int base_fd = tt_open_eintr(u_base, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    free(u_base);
    if (base_fd < 0) return S_OK;
    int asm_fd = openat_dir_ci_nofollow(base_fd, "assembly");
    close(base_fd);
    if (asm_fd < 0) return S_OK;
    int dl_fd = openat_dir_ci_nofollow(asm_fd, "dl3");
    close(asm_fd);
    if (dl_fd >= 0) tt_dir_remove_contents_fd(dl_fd);
    return S_OK;
}

static WINAPI HRESULT tt_CopyPDBs(void *pAsm)
{
    TT_TRACE("fusion: CopyPDBs(%p)\n", pAsm);
    if (!pAsm) return E_INVALIDARG;
    return E_NOTIMPL;
}

/* .NET 4 dropped fusion's binding history: Windows' clr.dll (4.8.1, Windows 11 26100) answers E_NOTIMPL to all three
 * without reading an argument, and InstallCustomModule is a no-op there that returns S_OK. */
static WINAPI HRESULT tt_CreateHistoryReader(const WCHAR *, void **) { return E_NOTIMPL; }
static WINAPI HRESULT tt_GetHistoryFileDirectory(WCHAR *, DWORD *) { return E_NOTIMPL; }
static WINAPI HRESULT tt_LookupHistoryAssembly(const WCHAR *, void *, const WCHAR *, const WCHAR *, const WCHAR *,
                                               const WCHAR *, void **) { return E_NOTIMPL; }
static WINAPI HRESULT tt_InstallCustomModule(IAssemblyName_ *, const WCHAR *) { return S_OK; }

static WINAPI HRESULT tt_CreateInstallReferenceEnum(IInstallReferenceEnum_ **ppRefEnum,
                                                    IAssemblyName_ *pName, DWORD dwFlags,
                                                    void *pvReserved)
{
    TT_TRACE("fusion: CreateInstallReferenceEnum(%p, %p, 0x%x, %p)\n", ppRefEnum, pName, dwFlags, pvReserved);
    if (!ppRefEnum || !tt_mem_writable(ppRefEnum, sizeof(void *))) return E_INVALIDARG;
    wr_ptr(ppRefEnum, nullptr);
    if (!pName || !tt_mem_readable(pName, sizeof(void *))) return E_INVALIDARG;
    if (dwFlags != 0 || pvReserved != nullptr) return E_INVALIDARG;

    AssemblyNameImpl::Snapshot flt;
    if (!AssemblyNameImpl::snapshot_from_com(pName, flt)) return E_INVALIDARG;

    std::vector<StoredInstallRef> matched;
    pthread_mutex_lock(&g_fusion_lock);
    reg_query_refs_matching_locked(flt, matched);
    pthread_mutex_unlock(&g_fusion_lock);

    auto *en = new (std::nothrow) InstallReferenceEnumImpl(std::move(matched));
    if (!en) return E_OUTOFMEMORY;
    IInstallReferenceEnum_ *out_en = static_cast<IInstallReferenceEnum_ *>(en);
    if (!tt_poke_copy(ppRefEnum, &out_en, sizeof(out_en))) {
        en->Release();
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_CreateApplicationContext(IAssemblyName_ *pName, IApplicationContext_ **ppCtx)
{
    TT_TRACE("fusion: CreateApplicationContext(%p, %p)\n", pName, ppCtx);
    if (!ppCtx || !tt_mem_writable(ppCtx, sizeof(void *))) return E_INVALIDARG;
    wr_ptr(ppCtx, nullptr);
    if (pName && !tt_mem_readable(pName, sizeof(void *))) return E_POINTER;

    auto *ctx = new (std::nothrow) ApplicationContextImpl();
    if (!ctx) return E_OUTOFMEMORY;
    if (pName) {
        tt::UnwindUndo ctx_u(ctx, [](void *x) { static_cast<ApplicationContextImpl *>(x)->Release(); });
        HRESULT hr = ctx->SetContextNameObject(pName);
        ctx_u.end();
        if (hr < 0) { ctx->Release(); return hr; }
    }
    IApplicationContext_ *out_ctx = static_cast<IApplicationContext_ *>(ctx);
    if (!tt_poke_copy(ppCtx, &out_ctx, sizeof(out_ctx))) {
        ctx->Release();
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_CompareAssemblyIdentity(const WCHAR *pwzAssemblyIdentity1, BOOL fUnified1,
                                                 const WCHAR *pwzAssemblyIdentity2, BOOL fUnified2,
                                                 BOOL *pfEquivalent, DWORD *pResult)
{
    TT_TRACE("fusion: CompareAssemblyIdentity(%p, %d, %p, %d, %p, %p)\n",
             pwzAssemblyIdentity1, fUnified1, pwzAssemblyIdentity2, fUnified2, pfEquivalent, pResult);
    if (!pfEquivalent || !tt_mem_writable(pfEquivalent, sizeof(BOOL))) return E_INVALIDARG;
    if (pResult && !tt_mem_writable(pResult, sizeof(DWORD))) return E_INVALIDARG;
    auto set_result = [&](DWORD r) {
        if (pResult) wr_u32(pResult, r);
    };
    wr_u32(pfEquivalent, 0);
    set_result(ACR_Unknown_);

    std::u16string s1, s2;
    if (!pwzAssemblyIdentity1 || !tt_read_guest_wstr(pwzAssemblyIdentity1, s1) || s1.empty()) return E_INVALIDARG;
    if (!pwzAssemblyIdentity2 || !tt_read_guest_wstr(pwzAssemblyIdentity2, s2) || s2.empty()) return E_INVALIDARG;

    AssemblyNameImpl a1, a2;
    HRESULT hr = a1.parse_display_name(s1);
    if (hr_failed(hr)) return hr;
    hr = a2.parse_display_name(s2);
    if (hr_failed(hr)) return hr;

    bool full1 = (a1.ver_mask_ == 0x0F) && a1.has_culture_ && (a1.has_pubkey_token_ || a1.null_pubkey_token_);
    bool full2 = (a2.ver_mask_ == 0x0F) && a2.has_culture_ && (a2.has_pubkey_token_ || a2.null_pubkey_token_);
    bool partial = !(full1 && full2);

    if (u16_icmp(a1.name_, a2.name_) != 0) {
        set_result(ACR_NonEquivalent_);
        return S_OK;
    }
    if (a1.has_culture_ && a2.has_culture_ && u16_icmp(a1.culture_, a2.culture_) != 0) {
        set_result(ACR_NonEquivalent_);
        return S_OK;
    }
    if (a1.pekind_ != peNone_ && a2.pekind_ != peNone_ && a1.pekind_ != a2.pekind_) {
        set_result(ACR_NonEquivalent_);
        return S_OK;
    }

    bool strong1 = a1.has_pubkey_token_;
    bool strong2 = a2.has_pubkey_token_;
    if (strong1 && strong2) {
        if (memcmp(a1.pubkey_token_, a2.pubkey_token_, 8) != 0) {
            set_result(ACR_NonEquivalent_);
            return S_OK;
        }
    } else if ((strong1 && a2.null_pubkey_token_) || (strong2 && a1.null_pubkey_token_) ||
               (!partial && strong1 != strong2)) {
        set_result(ACR_NonEquivalent_);
        return S_OK;
    }

    bool weak = !strong1 && !strong2;
    if (weak) {
        wr_u32(pfEquivalent, 1);
        set_result(partial ? ACR_EquivalentPartialWeakNamed_ : ACR_EquivalentWeakNamed_);
        return S_OK;
    }

    int ver_cmp = 0;
    for (int i = 0; i < 4; i++) {
        uint8_t bit = (uint8_t)(1u << i);
        if ((a1.ver_mask_ & bit) && (a2.ver_mask_ & bit) && a1.version_[i] != a2.version_[i]) {
            ver_cmp = (a1.version_[i] < a2.version_[i]) ? -1 : 1;
            break;
        }
    }
    if (ver_cmp == 0) {
        wr_u32(pfEquivalent, 1);
        set_result(partial ? ACR_EquivalentPartialMatch_ : ACR_EquivalentFullMatch_);
    } else if ((ver_cmp > 0 && fUnified1) || (ver_cmp < 0 && fUnified2)) {
        /* fUnified1 unifies versions <= ver1; fUnified2 unifies versions <= ver2. */
        wr_u32(pfEquivalent, 1);
        set_result(partial ? ACR_EquivalentPartialUnified_ : ACR_EquivalentUnified_);
    } else {
        wr_u32(pfEquivalent, 0);
        set_result(partial ? ACR_NonEquivalentPartialVersion_ : ACR_NonEquivalentVersion_);
    }
    return S_OK;
}

static AssemblyNameImpl *make_assembly_name_from_meta(const ParsedAssemblyMeta &meta)
{
    auto *obj = new (std::nothrow) AssemblyNameImpl();
    if (!obj || !obj->publish()) {
        if (obj) obj->Release();
        return nullptr;
    }
    obj->has_name_ = true;
    obj->name_ = tt_utf8_to_u16(meta.name);
    memcpy(obj->version_, meta.version, sizeof obj->version_);
    obj->ver_mask_ = 0x0F;
    obj->has_culture_ = true;
    obj->culture_ = tt_utf8_to_u16(meta.culture);
    if (meta.has_pubkey) {
        memcpy(obj->pubkey_token_, meta.pubkey_token, 8);
        obj->has_pubkey_token_ = true;
    } else {
        obj->null_pubkey_token_ = true;
    }
    obj->pekind_ = meta.arch;
    if (const char16_t *cn = pekind_canonical_name(meta.arch)) obj->procarch_ = cn;
    obj->finalized_ = true;
    return obj;
}

static WINAPI HRESULT tt_GetAssemblyIdentityFromFile(const WCHAR *pwzFilePath, const GUID *riid,
                                                     tt::IUnknown **ppIdentity)
{
    TT_TRACE("fusion: GetAssemblyIdentityFromFile(%p, %p, %p)\n", pwzFilePath, riid, ppIdentity);
    if (!ppIdentity || !tt_mem_writable(ppIdentity, sizeof(void *))) return E_INVALIDARG;
    wr_ptr(ppIdentity, nullptr);
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;

    std::u16string path_u16;
    if (!pwzFilePath || !tt_read_guest_wstr(pwzFilePath, path_u16) || path_u16.empty())
        return E_INVALIDARG;

    GUID want;
    memcpy(&want, riid, sizeof want);
    if (!(want == IID_IUnknown || want == IID_IAssemblyName_))
        return E_NOINTERFACE;

    std::string win_p = tt_u16_to_utf8(path_u16);
    char *unix_p = tt_win_to_unix(win_p.c_str());
    if (!unix_p) return HR_FILE_NOT_FOUND;

    ParsedAssemblyMeta meta;
    HRESULT hr = parse_clr_assembly_file(unix_p, meta);
    free(unix_p);
    if (hr_failed(hr)) return hr;

    auto *obj = make_assembly_name_from_meta(meta);
    if (!obj) return E_OUTOFMEMORY;

    wr_ptr(ppIdentity, static_cast<tt::IUnknown *>(obj));
    return S_OK;
}

static WINAPI HRESULT tt_PreBindAssemblyEx(IApplicationContext_ *pAppCtx, IAssemblyName_ *pName,
                                           void *pAsmParent, const WCHAR *pwzRuntimeVersion,
                                           IAssemblyName_ **ppNamePostPolicy, void *pvReserved)
{
    (void)pAsmParent;
    TT_TRACE("fusion: PreBindAssemblyEx(%p, %p, %p, %p, %p, %p)\n",
             pAppCtx, pName, pAsmParent, pwzRuntimeVersion, ppNamePostPolicy, pvReserved);
    if (!ppNamePostPolicy || !tt_mem_writable(ppNamePostPolicy, sizeof(void *))) return E_INVALIDARG;
    wr_ptr(ppNamePostPolicy, nullptr);
    void *ctx_get_fn = nullptr;
    if (!tt_peek_com_slot(pAppCtx, 6, &ctx_get_fn, false)) return E_INVALIDARG;
    if (!com_slot_readable(pName, 0) || !com_slot_readable(pName, 4)) return E_INVALIDARG;
    if (pvReserved != nullptr) return E_INVALIDARG;

    std::u16string rt_ver;
    if (pwzRuntimeVersion && !tt_read_guest_wstr(pwzRuntimeVersion, rt_ver)) return E_INVALIDARG;

    AssemblyNameImpl::Snapshot flt;
    if (!AssemblyNameImpl::snapshot_from_com(pName, flt) || !flt.has_name || flt.name.empty())
        return E_INVALIDARG;

    if (!flt.null_pubkey_token) {
        std::vector<AssemblyNameImpl *> matches;
        pthread_mutex_lock(&g_fusion_lock);
        collect_gac_assemblies(&flt, matches);
        pthread_mutex_unlock(&g_fusion_lock);
        AssemblyNameImpl *best = nullptr;
        if (!matches.empty()) {
            bool prefer_legacy = rt_ver.size() >= 2 && (rt_ver[0] == u'v' || rt_ver[0] == u'V') &&
                                 (rt_ver[1] == u'1' || rt_ver[1] == u'2' || rt_ver[1] == u'3') &&
                                 (rt_ver.size() == 2 || rt_ver[2] == u'.');
            best = matches[0];
            for (size_t i = 1; i < matches.size(); i++) {
                if (prefer_legacy) {
                    bool la = matches[i]->gac_path_.find(u"\\Microsoft.NET\\assembly\\") == std::u16string::npos;
                    bool lb = best->gac_path_.find(u"\\Microsoft.NET\\assembly\\") == std::u16string::npos;
                    if (la != lb) { if (la) best = matches[i]; continue; }
                }
                if (query_match_better(matches[i], best)) best = matches[i];
            }
        }
        for (auto *m : matches) {
            if (m != best) m->Release();
        }
        if (best) {
            IAssemblyName_ *out_best = static_cast<IAssemblyName_ *>(best);
            if (!tt_poke_copy(ppNamePostPolicy, &out_best, sizeof(out_best))) {
                best->Release();
                return E_POINTER;
            }
            return S_OK;
        }
    }

    /* Fall back to private assembly probing under APPBASE when the simple name is a safe file stem. */
    if (is_safe_path_component(tt_u16_to_utf8(flt.name))) {
        struct AppBaseQuery {
            WCHAR key[8];
            DWORD cb;
        };
        auto *q = (AppBaseQuery *)tt_heap_alloc(sizeof(AppBaseQuery), true);
        if (q) {
            tt::UnwindUndo q_u(q, [](void *p) { tt_heap_free(p); });
            static const char16_t kAppBase[8] = u"APPBASE";
            memcpy(q->key, kAppBase, sizeof(kAppBase));
            q->cb = 0;
            typedef HRESULT (WINAPI *ctx_get_t)(IApplicationContext_ *, const WCHAR *, void *, DWORD *, DWORD);
            HRESULT hr_base;
            { tt::AppCall app; hr_base = reinterpret_cast<ctx_get_t>(ctx_get_fn)(pAppCtx, q->key, nullptr, &q->cb, 0); }
            DWORD cb_base = q->cb;
            std::u16string base;
            if ((hr_base == S_OK || hr_base == HR_INSUFFICIENT_BUFFER) &&
                cb_base >= sizeof(WCHAR) && cb_base <= 65536) {
                size_t nchars = (cb_base + sizeof(WCHAR) - 1) / sizeof(WCHAR) + 1;
                auto *wbuf = (WCHAR *)tt_heap_alloc(nchars * sizeof(WCHAR), true);
                if (wbuf) {
                    tt::UnwindUndo w_u(wbuf, [](void *p) { tt_heap_free(p); });
                    q->cb = (DWORD)(nchars * sizeof(WCHAR));
                    HRESULT hr_rd = E_FAIL;
                    void *ctx_get_fn2 = nullptr;
                    if (tt_peek_com_slot(pAppCtx, 6, &ctx_get_fn2, false)) {
                        tt::AppCall app;
                        hr_rd = reinterpret_cast<ctx_get_t>(ctx_get_fn2)(pAppCtx, q->key, wbuf, &q->cb, 0);
                    }
                    DWORD cb_read = q->cb;
                    if (hr_rd == S_OK && cb_read >= sizeof(WCHAR)) {
                        size_t wchars = std::min<size_t>(nchars - 1, cb_read / sizeof(WCHAR));
                        size_t len = 0;
                        while (len < wchars && wbuf[len] != 0) len++;
                        base.assign((const char16_t *)wbuf, len);
                    }
                    w_u.end();
                    tt_heap_free(wbuf);
                }
            }
            q_u.end();
            tt_heap_free(q);
            while (!base.empty() && (base.back() == u'\\' || base.back() == u'/')) base.pop_back();
            if (!base.empty()) {
                const std::u16string cands[4] = {
                    base + u"\\" + flt.name + u".dll",
                    base + u"\\" + flt.name + u".exe",
                    base + u"\\" + flt.name + u"\\" + flt.name + u".dll",
                    base + u"\\" + flt.name + u"\\" + flt.name + u".exe",
                };
                for (const auto &c : cands) {
                    std::string wp = tt_u16_to_utf8(c);
                    char *up = tt_win_to_unix(wp.c_str());
                    if (!up) continue;
                    ParsedAssemblyMeta meta;
                    HRESULT phr = parse_clr_assembly_file(up, meta);
                    free(up);
                    if (hr_ok(phr)) {
                        auto *cand = make_assembly_name_from_meta(meta);
                        if (!cand) return E_OUTOFMEMORY;
                        if (matches_filter(cand, &flt)) {
                            IAssemblyName_ *out_cand = static_cast<IAssemblyName_ *>(cand);
                            if (!tt_poke_copy(ppNamePostPolicy, &out_cand, sizeof(out_cand))) {
                                cand->Release();
                                return E_POINTER;
                            }
                            return S_OK;
                        }
                        cand->Release();
                    }
                }
            }
        }
    }

    return HR_FILE_NOT_FOUND;
}

static WINAPI HRESULT tt_PreBindAssembly(IApplicationContext_ *pAppCtx, IAssemblyName_ *pName,
                                         void *pAsmParent, IAssemblyName_ **ppNamePostPolicy,
                                         void *pvReserved)
{
    return tt_PreBindAssemblyEx(pAppCtx, pName, pAsmParent, nullptr, ppNamePostPolicy, pvReserved);
}

} // namespace

TT_EXPORTS("fusion", fusion,
    TT_X(CopyPDBs),
    TT_X(ClearDownloadCache),
    TT_X(CompareAssemblyIdentity),
    TT_X(CreateApplicationContext),
    TT_X(CreateAssemblyCache),
    TT_X(CreateAssemblyEnum),
    TT_X(CreateAssemblyNameObject),
    TT_X(CreateHistoryReader),
    TT_X(CreateInstallReferenceEnum),
    TT_X(GetAssemblyIdentityFromFile),
    TT_X(GetCachePath),
    TT_X(GetHistoryFileDirectory),
    TT_X(InitializeFusion),
    TT_X(InstallCustomModule),
    TT_X(LookupHistoryAssembly),
    /* the same function as ClearDownloadCache in Windows' clr.dll */
    { "NukeDownloadedCache", (void *)tt_ClearDownloadCache },
    TT_X(PreBindAssembly),
    TT_X(PreBindAssemblyEx),
)
