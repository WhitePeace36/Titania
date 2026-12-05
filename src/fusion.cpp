/*
 * fusion.dll: .NET Framework Global Assembly Cache (GAC) APIs & COM interfaces.
 *
 * Provides GetCachePath, ClearDownloadCache, InitializeFusion, CopyPDBs,
 * CreateInstallReferenceEnum (IInstallReferenceEnum / IInstallReferenceItem),
 * CreateApplicationContext (IApplicationContext), CreateAssemblyNameObject
 * (IAssemblyName), CreateAssemblyCache (IAssemblyCache / IAssemblyCacheItem),
 * and CreateAssemblyEnum (IAssemblyEnum).
 */
#include "titania.h"
#include "com.h"
#include <openssl/evp.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <atomic>
#include <string>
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
                                                 IAssemblyName_ **ppAsmOut) = 0;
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
/* Private internal IID used to safely recognize Titania's own AssemblyNameImpl objects. */
TT_GUID(IID_TitaniaAsmNameInt_,     0x71a9f001, 0x3130, 0x4f55, 0x93, 0x13, 0x74, 0x69, 0x74, 0x61, 0x6e, 0x01);

/* ------------------------------------------------------------------ unaligned & safe-probe helpers */

static inline bool hr_ok(HRESULT hr) { return hr >= 0; }
static inline bool hr_failed(HRESULT hr) { return hr < 0; }

static inline uint16_t rd_u16(const void *p) { uint16_t v; memcpy(&v, p, sizeof v); return v; }
static inline uint32_t rd_u32(const void *p) { uint32_t v; memcpy(&v, p, sizeof v); return v; }
static inline uint64_t rd_u64(const void *p) { uint64_t v; memcpy(&v, p, sizeof v); return v; }
static inline void wr_u16(void *p, uint16_t v) { memcpy(p, &v, sizeof v); }
static inline void wr_u32(void *p, uint32_t v) { memcpy(p, &v, sizeof v); }
static inline void wr_ptr(void *p, const void *v) { memcpy(p, &v, sizeof v); }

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

static bool read_wstr_safe(const WCHAR *src, std::u16string &out, size_t max_chars = 32768)
{
    out.clear();
    if (!src) return false;
    const uint8_t *p = (const uint8_t *)src;
    while (out.size() < max_chars) {
        size_t to_page = 4096 - ((uintptr_t)p & 4095);
        size_t chunk = to_page >= 2 ? (to_page & ~(size_t)1) : 2;
        size_t rem = (max_chars - out.size()) * 2;
        if (chunk > rem) chunk = rem;
        if (!tt_mem_readable(p, chunk)) {
            if (chunk > 2 && tt_mem_readable(p, 2)) chunk = 2;
            else return false;
        }
        for (size_t off = 0; off < chunk; off += 2) {
            uint16_t ch = rd_u16(p + off);
            if (ch == 0) return true;
            out.push_back((char16_t)ch);
        }
        p += chunk;
    }
    return false;
}

static std::u16string utf8_to_u16(const std::string &s)
{
    if (s.empty()) return {};
    int n = tt_utf8_to_utf16(s.c_str(), (int)s.size(), nullptr, 0);
    if (n <= 0) return {};
    std::u16string out((size_t)n, u'\0');
    tt_utf8_to_utf16(s.c_str(), (int)s.size(), (WCHAR *)out.data(), n);
    return out;
}

static std::string u16_to_utf8(const std::u16string &s)
{
    if (s.empty()) return {};
    int n = tt_utf16_to_utf8((const WCHAR *)s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return {};
    std::string out((size_t)n, '\0');
    tt_utf16_to_utf8((const WCHAR *)s.data(), (int)s.size(), out.data(), n);
    return out;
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

static bool mkdir_p_unix(const std::string &path)
{
    if (path.empty()) return false;
    struct stat st;
    if (stat(path.c_str(), &st) == 0) return S_ISDIR(st.st_mode);
    size_t pos = path.find_last_of('/');
    if (pos != std::string::npos && pos > 0) {
        if (!mkdir_p_unix(path.substr(0, pos))) return false;
    }
    return mkdir(path.c_str(), 0755) == 0 || errno == EEXIST;
}

static void remove_dir_contents(const std::string &dir, int depth = 0)
{
    if (depth > 32) return;
    DIR *d = opendir(dir.c_str());
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        std::string child = dir + "/" + de->d_name;
        struct stat st;
        if (lstat(child.c_str(), &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            remove_dir_contents(child, depth + 1);
            rmdir(child.c_str());
        } else {
            unlink(child.c_str());
        }
    }
    closedir(d);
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
    if (local && *local) base = local;
    else base = "C:\\users\\Public\\AppData\\Local";
    free(local);
    while (!base.empty() && (base.back() == '\\' || base.back() == '/')) base.pop_back();
    return base + "\\assembly\\dl3";
}

static std::string get_clr_version_utf8()
{
    /* Query mscoree!GetCORVersion only if mscoree.dll is already loaded in this process
     * so calling GetCachePath(ASM_CACHE_ZAP) never triggers a redist install or load failure. */
    tt_module *m = tt_find_module_by_name("mscoree.dll");
    if (m) {
        typedef HRESULT (WINAPI *get_cor_ver_fn)(WCHAR *, DWORD, DWORD *);
        auto fn = (get_cor_ver_fn)tt_get_proc_address(m, "GetCORVersion", 0);
        if (fn) {
            WCHAR ver[128] = {};
            DWORD len = 0;
            if (fn(ver, 128, &len) == S_OK && ver[0]) {
                std::u16string u;
                if (read_wstr_safe(ver, u, 128) && !u.empty())
                    return u16_to_utf8(u);
            }
        }
    }
    return "v4.0.30319";
}

static std::atomic<bool> g_fusion_initialized{false};

/* ------------------------------------------------------------------ install reference registry */

struct StoredInstallRef {
    std::u16string asm_key; /* lowercase simple name or full identity key */
    DWORD flags = 0;
    GUID scheme{};
    std::u16string identifier;
    std::u16string non_canonical;
};

static pthread_mutex_t g_fusion_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<StoredInstallRef> &install_refs()
{
    static auto *v = new std::vector<StoredInstallRef>();
    return *v;
}

class InstallReferenceItemImpl final : public tt::Com<InstallReferenceItemImpl, IInstallReferenceItem_> {
    FUSION_INSTALL_REFERENCE_ ref_{};
    std::u16string id_;
    std::u16string data_;
public:
    explicit InstallReferenceItemImpl(const StoredInstallRef &s)
        : id_(s.identifier), data_(s.non_canonical)
    {
        ref_.cbSize = sizeof(FUSION_INSTALL_REFERENCE_);
        ref_.dwFlags = s.flags;
        ref_.guidScheme = s.scheme;
        ref_.szIdentifier = id_.empty() ? nullptr : (const WCHAR *)id_.c_str();
        ref_.szNonCannonicalData = data_.empty() ? nullptr : (const WCHAR *)data_.c_str();
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi(iid, out, static_cast<IInstallReferenceItem_ *>(this), this, { &IID_IInstallReferenceItem_ });
    }

    HRESULT WINAPI GetReference(FUSION_INSTALL_REFERENCE_ **ppRefData, DWORD dwFlags, void *pvReserved) override
    {
        if (!ppRefData || !tt_mem_writable(ppRefData, sizeof(void *))) return E_INVALIDARG;
        if (dwFlags != 0 || pvReserved != nullptr) return E_INVALIDARG;
        wr_ptr(ppRefData, &ref_);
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
        if (dwFlags != 0 || pvReserved != nullptr) return E_INVALIDARG;
        wr_ptr(ppRefItem, nullptr);

        pthread_mutex_lock(&lock_);
        if (idx_ >= items_.size()) {
            pthread_mutex_unlock(&lock_);
            return HR_NO_MORE_ITEMS;
        }
        StoredInstallRef item = items_[idx_++];
        pthread_mutex_unlock(&lock_);

        auto *obj = new (std::nothrow) InstallReferenceItemImpl(item);
        if (!obj) return E_OUTOFMEMORY;
        wr_ptr(ppRefItem, static_cast<IInstallReferenceItem_ *>(obj));
        return S_OK;
    }
};

/* ------------------------------------------------------------------ IApplicationContext */

class ApplicationContextImpl final : public tt::Com<ApplicationContextImpl, IApplicationContext_> {
    struct Entry {
        std::u16string key;
        std::vector<BYTE> data;
        DWORD flags = 0;
    };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    IAssemblyName_ *name_ = nullptr;
    std::vector<Entry> props_;
public:
    explicit ApplicationContextImpl(IAssemblyName_ *name) : name_(name)
    {
        if (name_) name_->AddRef();
    }
    ~ApplicationContextImpl()
    {
        if (name_) name_->Release();
        pthread_mutex_destroy(&lock_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi(iid, out, static_cast<IApplicationContext_ *>(this), this, { &IID_IApplicationContext_ });
    }

    HRESULT WINAPI SetContextNameObject(IAssemblyName_ *pName) override
    {
        if (pName && !tt_mem_readable(pName, sizeof(void *))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        if (pName) pName->AddRef();
        if (name_) name_->Release();
        name_ = pName;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI GetContextNameObject(IAssemblyName_ **ppName) override
    {
        if (!ppName || !tt_mem_writable(ppName, sizeof(void *))) return E_INVALIDARG;
        pthread_mutex_lock(&lock_);
        IAssemblyName_ *n = name_;
        if (n) n->AddRef();
        pthread_mutex_unlock(&lock_);
        wr_ptr(ppName, n);
        return S_OK;
    }

    HRESULT WINAPI Set(const WCHAR *szName, void *pvValue, DWORD cbValue, DWORD dwFlags) override
    {
        std::u16string key;
        if (!szName || !read_wstr_safe(szName, key) || key.empty()) return E_INVALIDARG;
        if (cbValue > 0 && (!pvValue || !tt_mem_readable(pvValue, cbValue))) return E_INVALIDARG;

        std::vector<BYTE> bytes;
        if (cbValue > 0) {
            bytes.resize(cbValue);
            memcpy(bytes.data(), pvValue, cbValue);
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
        if (!found) props_.push_back({ std::move(key), std::move(bytes), dwFlags });
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI Get(const WCHAR *szName, void *pvValue, DWORD *pcbValue, DWORD dwFlags) override
    {
        (void)dwFlags;
        std::u16string key;
        if (!szName || !read_wstr_safe(szName, key) || key.empty()) return E_INVALIDARG;
        if (!pcbValue || !tt_mem_writable(pcbValue, sizeof(DWORD))) return E_INVALIDARG;

        DWORD cap = rd_u32(pcbValue);
        pthread_mutex_lock(&lock_);
        for (const auto &e : props_) {
            if (u16_icmp(e.key, key) == 0) {
                DWORD req = (DWORD)e.data.size();
                wr_u32(pcbValue, req);
                if (req == 0) { pthread_mutex_unlock(&lock_); return S_OK; }
                if (!pvValue || cap < req) { pthread_mutex_unlock(&lock_); return HR_INSUFFICIENT_BUFFER; }
                if (!tt_mem_writable(pvValue, req)) { pthread_mutex_unlock(&lock_); return E_POINTER; }
                memcpy(pvValue, e.data.data(), req);
                pthread_mutex_unlock(&lock_);
                return S_OK;
            }
        }
        pthread_mutex_unlock(&lock_);
        wr_u32(pcbValue, 0);
        return HRESULT(0x80070002); /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) / S_FALSE */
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
        std::u16string dl = utf8_to_u16(get_download_cache_win());
        return write_u16_buf(wzAppCacheDir, pdwSize, dl);
    }

    HRESULT WINAPI RegisterKnownAssembly(IAssemblyName_ *pName, const WCHAR *pwzAsmURL,
                                         IAssemblyName_ **ppAsmOut) override
    {
        (void)pName; (void)pwzAsmURL;
        if (ppAsmOut && tt_mem_writable(ppAsmOut, sizeof(void *))) wr_ptr(ppAsmOut, nullptr);
        return E_NOTIMPL;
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

static std::u16string bytes_to_hex16(const uint8_t *data, size_t len)
{
    static constexpr char16_t hex[] = u"0123456789abcdef";
    std::u16string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; i++) {
        out.push_back(hex[(data[i] >> 4) & 0xF]);
        out.push_back(hex[data[i] & 0xF]);
    }
    return out;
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

class AssemblyNameImpl final : public tt::Com<AssemblyNameImpl, IAssemblyName_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    bool finalized_ = false;

    std::u16string display_name_;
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
    std::vector<uint8_t> pubkey_;

    PEKIND_ pekind_ = peNone_;
    std::u16string procarch_; /* preserves original spelling for GetDisplayName */

    bool has_custom_ = false;
    std::vector<uint8_t> custom_;

    bool has_retarget_ = false;
    BOOL retarget_ = 0;

    /* Generic storage for remaining ASM_NAME_* properties */
    std::vector<uint8_t> extra_[ASM_NAME_MAX_PARAMS_];
    bool has_extra_[ASM_NAME_MAX_PARAMS_] = {};

    AssemblyNameImpl() = default;
    ~AssemblyNameImpl() { pthread_mutex_destroy(&lock_); }

    static AssemblyNameImpl *try_cast(IAssemblyName_ *iface)
    {
        if (!iface || !tt_mem_readable(iface, sizeof(void *))) return nullptr;
        void *raw = nullptr;
        if (iface->QueryInterface(IID_TitaniaAsmNameInt_, &raw) == S_OK && raw) {
            auto *impl = static_cast<AssemblyNameImpl *>(raw);
            impl->Release(); /* drop QI ref; caller holds iface */
            return impl;
        }
        return nullptr;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        wr_ptr(out, nullptr);
        if (!tt_mem_readable(&iid, sizeof(GUID))) return E_INVALIDARG;
        GUID g;
        memcpy(&g, &iid, sizeof g);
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
            pubkey_.clear();
            has_pubkey_ = false;
            null_pubkey_ = true;
            return S_OK;
        }
        if (val.empty() || (val.size() & 1) != 0) return FUSION_E_INVALID_NAME_;
        std::vector<uint8_t> bytes(val.size() / 2);
        for (size_t i = 0; i < val.size(); i++)
            if (!is_hex16(val[i])) return FUSION_E_INVALID_NAME_;
        for (size_t i = 0; i < bytes.size(); i++)
            bytes[i] = (uint8_t)((hexval16(val[i * 2]) << 4) | hexval16(val[i * 2 + 1]));
        pubkey_ = std::move(bytes);
        has_pubkey_ = true;
        null_pubkey_ = false;
        if (compute_pubkey_token(pubkey_.data(), pubkey_.size(), pubkey_token_)) {
            has_pubkey_token_ = true;
            null_pubkey_token_ = false;
        }
        return S_OK;
    }

    HRESULT parse_custom_str(const std::u16string &val)
    {
        if (u16_icmp(val, u"null") == 0) {
            custom_.clear();
            has_custom_ = false;
            return S_OK;
        }
        if ((val.size() & 1) != 0) return FUSION_E_INVALID_NAME_;
        std::vector<uint8_t> bytes(val.size() / 2);
        for (size_t i = 0; i < val.size(); i++)
            if (!is_hex16(val[i])) return FUSION_E_INVALID_NAME_;
        for (size_t i = 0; i < bytes.size(); i++)
            bytes[i] = (uint8_t)((hexval16(val[i * 2]) << 4) | hexval16(val[i * 2 + 1]));
        custom_ = std::move(bytes);
        has_custom_ = true;
        return S_OK;
    }

    HRESULT parse_display_name(const std::u16string &input)
    {
        display_name_ = input;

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

        std::u16string simple = (comma == std::u16string::npos) ? input : input.substr(0, comma);
        if (comma == std::u16string::npos) {
            /* Bare name without comma: spaces are invalid unless quoted (e.g. "wine PublicKeyToken=...") */
            if (!simple.empty() && simple.front() != u'"' && simple.find(u' ') != std::u16string::npos)
                return FUSION_E_INVALID_NAME_;
        }
        simple = trim_ws16(simple);
        if (simple.size() >= 2 && (simple.front() == u'"' || simple.front() == u'\'') &&
            simple.back() == simple.front()) {
            simple = simple.substr(1, simple.size() - 2);
        }
        if (simple.empty()) return FUSION_E_INVALID_NAME_;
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
            case ASM_NAME_PUBLIC_KEY_:      has_pubkey_ = false; null_pubkey_ = false; pubkey_.clear(); break;
            case ASM_NAME_NULL_PUBLIC_KEY_TOKEN_: has_pubkey_token_ = false; null_pubkey_token_ = true; break;
            case ASM_NAME_NULL_PUBLIC_KEY_: has_pubkey_ = false; null_pubkey_ = true; pubkey_.clear(); break;
            case ASM_NAME_CUSTOM_:          has_custom_ = false; custom_.clear(); break;
            case ASM_NAME_NULL_CUSTOM_:     has_custom_ = false; custom_.clear(); break;
            case ASM_NAME_ARCHITECTURE_:    pekind_ = peNone_; procarch_.clear(); break;
            case ASM_NAME_RETARGET_:        has_retarget_ = false; retarget_ = 0; break;
            default:
                has_extra_[PropertyId] = false;
                extra_[PropertyId].clear();
                break;
            }
            display_name_.clear();
            pthread_mutex_unlock(&lock_);
            return S_OK;
        }

        auto read_u16_prop = [&](std::u16string &dst) -> HRESULT {
            if (cbProperty < sizeof(WCHAR) || (cbProperty & 1) != 0) return E_INVALIDARG;
            size_t chars = cbProperty / sizeof(WCHAR);
            std::u16string tmp(chars, u'\0');
            memcpy(tmp.data(), pvProperty, cbProperty);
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
            version_[0] = rd_u16(pvProperty); ver_mask_ |= 1;
            break;
        case ASM_NAME_MINOR_VERSION_:
            if (cbProperty != sizeof(WORD)) { hr = E_INVALIDARG; break; }
            version_[1] = rd_u16(pvProperty); ver_mask_ |= 2;
            break;
        case ASM_NAME_BUILD_NUMBER_:
            if (cbProperty != sizeof(WORD)) { hr = E_INVALIDARG; break; }
            version_[2] = rd_u16(pvProperty); ver_mask_ |= 4;
            break;
        case ASM_NAME_REVISION_NUMBER_:
            if (cbProperty != sizeof(WORD)) { hr = E_INVALIDARG; break; }
            version_[3] = rd_u16(pvProperty); ver_mask_ |= 8;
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
            memcpy(pubkey_token_, pvProperty, 8);
            has_pubkey_token_ = true;
            null_pubkey_token_ = false;
            break;
        case ASM_NAME_PUBLIC_KEY_:
            pubkey_.resize(cbProperty);
            memcpy(pubkey_.data(), pvProperty, cbProperty);
            has_pubkey_ = true;
            null_pubkey_ = false;
            if (compute_pubkey_token(pubkey_.data(), pubkey_.size(), pubkey_token_)) {
                has_pubkey_token_ = true;
                null_pubkey_token_ = false;
            }
            break;
        case ASM_NAME_CUSTOM_:
            custom_.resize(cbProperty);
            memcpy(custom_.data(), pvProperty, cbProperty);
            has_custom_ = true;
            break;
        case ASM_NAME_ARCHITECTURE_: {
            if (cbProperty != sizeof(DWORD)) { hr = E_INVALIDARG; break; }
            DWORD v = rd_u32(pvProperty);
            if (v > peARM_) { hr = E_INVALIDARG; break; }
            pekind_ = (PEKIND_)v;
            const char16_t *cn = pekind_canonical_name(pekind_);
            procarch_ = cn ? std::u16string(cn) : std::u16string();
            break;
        }
        case ASM_NAME_RETARGET_:
            if (cbProperty != sizeof(BOOL)) { hr = E_INVALIDARG; break; }
            retarget_ = rd_u32(pvProperty) ? 1 : 0;
            has_retarget_ = true;
            break;
        case ASM_NAME_NULL_PUBLIC_KEY_:
            has_pubkey_ = false; null_pubkey_ = true; pubkey_.clear();
            break;
        case ASM_NAME_NULL_PUBLIC_KEY_TOKEN_:
            has_pubkey_token_ = false; null_pubkey_token_ = true;
            break;
        case ASM_NAME_NULL_CUSTOM_:
            has_custom_ = false; custom_.clear();
            break;
        default:
            extra_[PropertyId].resize(cbProperty);
            memcpy(extra_[PropertyId].data(), pvProperty, cbProperty);
            has_extra_[PropertyId] = true;
            break;
        }
        if (hr_ok(hr)) display_name_.clear();
        pthread_mutex_unlock(&lock_);
        return hr;
    }

    HRESULT WINAPI GetProperty(DWORD PropertyId, void *pvProperty, DWORD *pcbProperty) override
    {
        if (!pcbProperty || !tt_mem_writable(pcbProperty, sizeof(DWORD))) return E_INVALIDARG;
        if (PropertyId >= ASM_NAME_MAX_PARAMS_) return E_INVALIDARG;

        DWORD cap = rd_u32(pcbProperty);
        pthread_mutex_lock(&lock_);

        if (PropertyId == ASM_NAME_NULL_PUBLIC_KEY_) {
            HRESULT hr = (has_pubkey_ || has_pubkey_token_) ? S_OK : S_FALSE;
            pthread_mutex_unlock(&lock_);
            return hr;
        }
        if (PropertyId == ASM_NAME_NULL_PUBLIC_KEY_TOKEN_) {
            HRESULT hr = has_pubkey_token_ ? S_OK : S_FALSE;
            pthread_mutex_unlock(&lock_);
            return hr;
        }
        if (PropertyId == ASM_NAME_NULL_CUSTOM_) {
            HRESULT hr = has_custom_ ? S_FALSE : S_OK;
            pthread_mutex_unlock(&lock_);
            return hr;
        }

        auto return_bytes = [&](const void *src, DWORD req) -> HRESULT {
            wr_u32(pcbProperty, req);
            if (req == 0) { pthread_mutex_unlock(&lock_); return S_OK; }
            if (!pvProperty || cap < req) { pthread_mutex_unlock(&lock_); return HR_INSUFFICIENT_BUFFER; }
            if (!tt_mem_writable(pvProperty, req)) { pthread_mutex_unlock(&lock_); return E_POINTER; }
            memcpy(pvProperty, src, req);
            pthread_mutex_unlock(&lock_);
            return S_OK;
        };

        auto return_u16 = [&](bool present, const std::u16string &s) -> HRESULT {
            if (!present) { wr_u32(pcbProperty, 0); pthread_mutex_unlock(&lock_); return S_OK; }
            DWORD req = (DWORD)((s.size() + 1) * sizeof(WCHAR));
            wr_u32(pcbProperty, req);
            if (!pvProperty || cap < req) { pthread_mutex_unlock(&lock_); return HR_INSUFFICIENT_BUFFER; }
            if (!tt_mem_writable(pvProperty, req)) { pthread_mutex_unlock(&lock_); return E_POINTER; }
            if (!s.empty()) memcpy(pvProperty, s.data(), s.size() * sizeof(WCHAR));
            wr_u16((uint8_t *)pvProperty + s.size() * sizeof(WCHAR), 0);
            pthread_mutex_unlock(&lock_);
            return S_OK;
        };

        switch (PropertyId) {
        case ASM_NAME_NAME_:
            return return_u16(has_name_, name_);
        case ASM_NAME_MAJOR_VERSION_:
            if (!(ver_mask_ & 1)) { wr_u32(pcbProperty, 0); pthread_mutex_unlock(&lock_); return S_OK; }
            return return_bytes(&version_[0], sizeof(WORD));
        case ASM_NAME_MINOR_VERSION_:
            if (!(ver_mask_ & 2)) { wr_u32(pcbProperty, 0); pthread_mutex_unlock(&lock_); return S_OK; }
            return return_bytes(&version_[1], sizeof(WORD));
        case ASM_NAME_BUILD_NUMBER_:
            if (!(ver_mask_ & 4)) { wr_u32(pcbProperty, 0); pthread_mutex_unlock(&lock_); return S_OK; }
            return return_bytes(&version_[2], sizeof(WORD));
        case ASM_NAME_REVISION_NUMBER_:
            if (!(ver_mask_ & 8)) { wr_u32(pcbProperty, 0); pthread_mutex_unlock(&lock_); return S_OK; }
            return return_bytes(&version_[3], sizeof(WORD));
        case ASM_NAME_CULTURE_:
            return return_u16(has_culture_, culture_);
        case ASM_NAME_PUBLIC_KEY_TOKEN_:
            if (!has_pubkey_token_) { wr_u32(pcbProperty, 0); pthread_mutex_unlock(&lock_); return S_OK; }
            return return_bytes(pubkey_token_, 8);
        case ASM_NAME_PUBLIC_KEY_:
            if (!has_pubkey_) { wr_u32(pcbProperty, 0); pthread_mutex_unlock(&lock_); return S_OK; }
            return return_bytes(pubkey_.data(), (DWORD)pubkey_.size());
        case ASM_NAME_CUSTOM_:
            if (!has_custom_) { wr_u32(pcbProperty, 0); pthread_mutex_unlock(&lock_); return S_OK; }
            return return_bytes(custom_.data(), (DWORD)custom_.size());
        case ASM_NAME_ARCHITECTURE_:
            if (pekind_ == peNone_) { wr_u32(pcbProperty, 0); pthread_mutex_unlock(&lock_); return S_OK; }
            return return_bytes(&pekind_, sizeof(DWORD));
        case ASM_NAME_RETARGET_:
            if (!has_retarget_) { wr_u32(pcbProperty, 0); pthread_mutex_unlock(&lock_); return S_OK; }
            return return_bytes(&retarget_, sizeof(BOOL));
        default:
            if (!has_extra_[PropertyId]) { wr_u32(pcbProperty, 0); pthread_mutex_unlock(&lock_); return S_OK; }
            return return_bytes(extra_[PropertyId].data(), (DWORD)extra_[PropertyId].size());
        }
    }

    HRESULT WINAPI Finalize() override
    {
        pthread_mutex_lock(&lock_);
        finalized_ = true;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    std::u16string format_display_locked(DWORD flags) const
    {
        std::u16string out = name_;
        if ((flags & ASM_DISPLAYF_VERSION_) && (ver_mask_ & 1)) {
            out += u", Version=";
            out += u16_from_uint(version_[0]);
            for (int i = 1; i < 4 && (ver_mask_ & (1u << i)); i++) {
                out.push_back(u'.');
                out += u16_from_uint(version_[i]);
            }
        }
        if ((flags & ASM_DISPLAYF_CULTURE_) && has_culture_) {
            out += u", Culture=";
            out += culture_.empty() ? std::u16string(u"neutral") : culture_;
        }
        if (flags & ASM_DISPLAYF_PUBLIC_KEY_TOKEN_) {
            if (has_pubkey_token_) {
                out += u", PublicKeyToken=";
                out += bytes_to_hex16(pubkey_token_, 8);
            } else if (null_pubkey_token_) {
                out += u", PublicKeyToken=null";
            }
        }
        if ((flags & ASM_DISPLAYF_PUBLIC_KEY_) && has_pubkey_) {
            out += u", PublicKey=";
            out += bytes_to_hex16(pubkey_.data(), pubkey_.size());
        }
        if ((flags & ASM_DISPLAYF_CUSTOM_) && has_custom_) {
            out += u", Custom=";
            out += bytes_to_hex16(custom_.data(), custom_.size());
        }
        if ((flags & ASM_DISPLAYF_RETARGET_) && has_retarget_ && retarget_) {
            out += u", Retargetable=Yes";
        }
        if ((flags & ASM_DISPLAYF_PROCESSORARCHITECTURE_) && pekind_ != peNone_) {
            const char16_t *cn = pekind_canonical_name(pekind_);
            if (!procarch_.empty() || cn) {
                out += u", processorArchitecture=";
                out += !procarch_.empty() ? procarch_ : std::u16string(cn);
            }
        }
        return out;
    }

    HRESULT WINAPI GetDisplayName(WCHAR *szDisplayName, DWORD *pccDisplayName, DWORD dwDisplayFlags) override
    {
        if (!pccDisplayName || !tt_mem_writable(pccDisplayName, sizeof(DWORD))) return E_INVALIDARG;

        pthread_mutex_lock(&lock_);
        std::u16string result;
        if (dwDisplayFlags == 0) {
            if (!display_name_.empty()) result = display_name_;
            else if (has_name_ && !name_.empty()) result = format_display_locked(ASM_DISPLAYF_FULL_);
            else { pthread_mutex_unlock(&lock_); return FUSION_E_INVALID_NAME_; }
        } else {
            if (!has_name_ || name_.empty()) { pthread_mutex_unlock(&lock_); return FUSION_E_INVALID_NAME_; }
            result = format_display_locked(dwDisplayFlags);
        }
        pthread_mutex_unlock(&lock_);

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
        std::vector<uint8_t> custom;
        bool has_retarget = false;
        BOOL retarget = 0;
    };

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
        s.custom = custom_;
        s.has_retarget = has_retarget_;
        s.retarget = retarget_;
        pthread_mutex_unlock(&lock_);
        return s;
    }

    static bool snapshot_from_com(IAssemblyName_ *iface, Snapshot &s)
    {
        if (auto *impl = try_cast(iface)) {
            s = impl->snapshot();
            return true;
        }
        if (!iface || !tt_mem_readable(iface, sizeof(void *))) return false;
        WCHAR buf[512];
        DWORD cb = sizeof buf;
        if (iface->GetProperty(ASM_NAME_NAME_, buf, &cb) == S_OK && cb >= sizeof(WCHAR)) {
            s.has_name = read_wstr_safe(buf, s.name, 512);
        }
        for (int i = 0; i < 4; i++) {
            WORD v = 0;
            cb = sizeof v;
            if (iface->GetProperty((DWORD)(ASM_NAME_MAJOR_VERSION_ + i), &v, &cb) == S_OK && cb == sizeof(WORD)) {
                s.version[i] = v;
                s.ver_mask |= (uint8_t)(1u << i);
            }
        }
        cb = sizeof buf;
        if (iface->GetProperty(ASM_NAME_CULTURE_, buf, &cb) == S_OK && cb >= sizeof(WCHAR)) {
            s.has_culture = read_wstr_safe(buf, s.culture, 512);
        }
        cb = sizeof s.pubkey_token;
        if (iface->GetProperty(ASM_NAME_PUBLIC_KEY_TOKEN_, s.pubkey_token, &cb) == S_OK && cb == 8) {
            s.has_pubkey_token = true;
        }
        DWORD pk = 0;
        cb = sizeof pk;
        if (iface->GetProperty(ASM_NAME_ARCHITECTURE_, &pk, &cb) == S_OK && cb == sizeof(DWORD)) {
            s.pekind = (PEKIND_)pk;
        }
        BOOL rt = 0;
        cb = sizeof rt;
        if (iface->GetProperty(ASM_NAME_RETARGET_, &rt, &cb) == S_OK && cb == sizeof(BOOL)) {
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

        if (flags & ASM_CMPF_NAME_) {
            if (a.has_name != b.has_name) return S_FALSE;
            if (a.has_name && u16_icmp(a.name, b.name) != 0) return S_FALSE;
        }
        if ((flags & ASM_CMPF_MAJOR_VERSION_) && (a.ver_mask & 1) && (b.ver_mask & 1) && a.version[0] != b.version[0])
            return S_FALSE;
        if ((flags & ASM_CMPF_MINOR_VERSION_) && (a.ver_mask & 2) && (b.ver_mask & 2) && a.version[1] != b.version[1])
            return S_FALSE;
        if ((flags & ASM_CMPF_BUILD_NUMBER_) && (a.ver_mask & 4) && (b.ver_mask & 4) && a.version[2] != b.version[2])
            return S_FALSE;
        if ((flags & ASM_CMPF_REVISION_NUMBER_) && (a.ver_mask & 8) && (b.ver_mask & 8) && a.version[3] != b.version[3])
            return S_FALSE;

        if (flags & ASM_CMPF_PUBLIC_KEY_TOKEN_) {
            if (a.has_pubkey_token && b.has_pubkey_token) {
                if (memcmp(a.pubkey_token, b.pubkey_token, 8) != 0) return S_FALSE;
            } else if ((a.null_pubkey_token && b.has_pubkey_token) || (b.null_pubkey_token && a.has_pubkey_token)) {
                return S_FALSE;
            }
        }
        if ((flags & ASM_CMPF_CULTURE_) && a.has_culture && b.has_culture) {
            if (u16_icmp(a.culture, b.culture) != 0) return S_FALSE;
        }
        if ((flags & ASM_CMPF_ARCHITECTURE_) && a.pekind != peNone_ && b.pekind != peNone_) {
            if (a.pekind != b.pekind) return S_FALSE;
        }
        if ((flags & ASM_CMPF_CUSTOM_) && a.has_custom && b.has_custom) {
            if (a.custom != b.custom) return S_FALSE;
        }
        if ((flags & ASM_CMPF_RETARGET_) && a.has_retarget && b.has_retarget) {
            if (a.retarget != b.retarget) return S_FALSE;
        }
        return S_OK;
    }

    HRESULT WINAPI Clone(IAssemblyName_ **ppName) override
    {
        if (!ppName || !tt_mem_writable(ppName, sizeof(void *))) return E_INVALIDARG;
        auto *copy = new (std::nothrow) AssemblyNameImpl();
        if (!copy) return E_OUTOFMEMORY;

        pthread_mutex_lock(&lock_);
        copy->display_name_ = display_name_;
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
        copy->pubkey_ = pubkey_;
        copy->pekind_ = pekind_;
        copy->procarch_ = procarch_;
        copy->has_custom_ = has_custom_;
        copy->custom_ = custom_;
        copy->has_retarget_ = has_retarget_;
        copy->retarget_ = retarget_;
        for (DWORD i = 0; i < ASM_NAME_MAX_PARAMS_; i++) {
            copy->has_extra_[i] = has_extra_[i];
            copy->extra_[i] = extra_[i];
        }
        /* Cloned IAssemblyName starts unfinalized per Windows behavior. */
        copy->finalized_ = false;
        pthread_mutex_unlock(&lock_);

        wr_ptr(ppName, static_cast<IAssemblyName_ *>(copy));
        return S_OK;
    }
};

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
        if (!read_wstr_safe(szAssemblyName, input)) return E_INVALIDARG;
        has_input = true;
    }

    if ((dwFlags & CANOF_PARSE_DISPLAY_NAME_) && (!has_input || input.empty()))
        return E_INVALIDARG;

    auto *obj = new (std::nothrow) AssemblyNameImpl();
    if (!obj) return E_OUTOFMEMORY;

    if (dwFlags & CANOF_PARSE_DISPLAY_NAME_) {
        HRESULT hr = obj->parse_display_name(input);
        if (hr_failed(hr)) {
            obj->Release();
            return hr;
        }
    } else if (has_input) {
        obj->has_name_ = true;
        obj->name_ = input;
        obj->display_name_ = input;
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

static bool pe_rva_to_off(const uint8_t *buf, size_t sz, size_t sec_off, uint16_t nsec, uint32_t rva, uint32_t &out_off)
{
    if (nsec == 0) return false;
    if (sec_off + (size_t)nsec * 40 > sz) return false;
    uint32_t first_raw = rd_u32(buf + sec_off + 20);
    if (rva < first_raw && rva < sz) { out_off = rva; return true; }
    for (uint16_t i = 0; i < nsec; i++) {
        const uint8_t *sh = buf + sec_off + (size_t)i * 40;
        uint32_t vsize = rd_u32(sh + 8);
        uint32_t va    = rd_u32(sh + 12);
        uint32_t rsize = rd_u32(sh + 16);
        uint32_t rptr  = rd_u32(sh + 20);
        uint32_t limit = rsize ? rsize : vsize;
        if (rva >= va && (uint64_t)rva < (uint64_t)va + limit) {
            uint64_t foff = rptr ? ((uint64_t)(rva - va) + rptr) : rva;
            if (foff >= sz) return false;
            out_off = (uint32_t)foff;
            return true;
        }
    }
    return false;
}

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
    case 0x04: return 2 + str_sz + blob_sz;                                              /* Field */
    case 0x06: return 4 + 2 + 2 + str_sz + blob_sz + idx(0x08);                          /* MethodDef */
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
    case 0x14: return 2 + str_sz + coded(2, {0x02, 0x01, 0x1B});                         /* Event */
    case 0x15: return idx(0x02) + idx(0x17);                                             /* PropertyMap */
    case 0x17: return 2 + str_sz + blob_sz;                                              /* Property */
    case 0x18: return 2 + idx(0x06) + coded(1, {0x14, 0x17});                            /* MethodSemantics */
    case 0x19: return idx(0x02) + coded(1, {0x06, 0x0A}) * 2;                            /* MethodImpl */
    case 0x1A: return str_sz;                                                            /* ModuleRef */
    case 0x1B: return blob_sz;                                                           /* TypeSpec */
    case 0x1C: return 2 + coded(1, {0x04, 0x06}) + str_sz + idx(0x1A);                   /* ImplMap */
    case 0x1D: return 4 + idx(0x04);                                                     /* FieldRVA */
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
    out.assign(p, len);
    return true;
}

static HRESULT parse_clr_assembly_file(const std::string &unix_path, ParsedAssemblyMeta &meta)
{
    int fd = open(unix_path.c_str(), O_RDONLY);
    if (fd < 0) return HR_FILE_NOT_FOUND;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return HR_FILE_NOT_FOUND; }
    if (st.st_size < 64 || st.st_size > 256 * 1024 * 1024LL) { close(fd); return COR_E_ASSEMBLYEXPECTED_; }

    std::vector<uint8_t> data((size_t)st.st_size);
    size_t got = 0;
    while (got < data.size()) {
        ssize_t r = read(fd, data.data() + got, data.size() - got);
        if (r <= 0) { close(fd); return COR_E_ASSEMBLYEXPECTED_; }
        got += (size_t)r;
    }
    close(fd);

    const uint8_t *b = data.data();
    size_t sz = data.size();

    if (rd_u16(b) != 0x5A4D) return COR_E_ASSEMBLYEXPECTED_; /* MZ */
    uint32_t pe_off = rd_u32(b + 60);
    if ((uint64_t)pe_off + 24 > sz || rd_u32(b + pe_off) != 0x00004550) return COR_E_ASSEMBLYEXPECTED_; /* PE\0\0 */

    uint16_t nsec = rd_u16(b + pe_off + 6);
    uint16_t opt_sz = rd_u16(b + pe_off + 20);
    size_t opt_off = (size_t)pe_off + 24;
    size_t sec_off = opt_off + opt_sz;
    if (opt_sz < 2 || sec_off > sz) return COR_E_ASSEMBLYEXPECTED_;

    uint16_t magic = rd_u16(b + opt_off);
    bool is_pe64 = (magic == 0x20B);
    if (!is_pe64 && magic != 0x10B) return COR_E_ASSEMBLYEXPECTED_;

    size_t dd_off = opt_off + (is_pe64 ? 112 : 96);
    size_t num_rva_off = opt_off + (is_pe64 ? 108 : 92);
    if (num_rva_off + 4 > sec_off) return COR_E_ASSEMBLYEXPECTED_;
    uint32_t num_dd = rd_u32(b + num_rva_off);
    if (num_dd <= 14 || dd_off + 15 * 8 > sec_off) return COR_E_ASSEMBLYEXPECTED_;

    uint32_t clr_rva = rd_u32(b + dd_off + 14 * 8);
    uint32_t clr_sz  = rd_u32(b + dd_off + 14 * 8 + 4);
    if (!clr_rva || clr_sz < 72) return COR_E_ASSEMBLYEXPECTED_;

    uint32_t clr_off = 0;
    if (!pe_rva_to_off(b, sz, sec_off, nsec, clr_rva, clr_off) || (uint64_t)clr_off + 72 > sz)
        return COR_E_ASSEMBLYEXPECTED_;

    uint16_t rt_maj = rd_u16(b + clr_off + 4);
    uint16_t rt_min = rd_u16(b + clr_off + 6);
    uint32_t md_rva = rd_u32(b + clr_off + 8);
    uint32_t clr_flags = rd_u32(b + clr_off + 16);

    if (rt_maj == 2 && rt_min == 0) meta.arch = peNone_;
    else if (is_pe64) meta.arch = peAMD64_;
    else if ((clr_flags & 1u) && !(clr_flags & 2u)) meta.arch = peMSIL_;
    else meta.arch = peI386_;

    uint32_t md_off = 0;
    if (!md_rva || !pe_rva_to_off(b, sz, sec_off, nsec, md_rva, md_off) || (uint64_t)md_off + 16 > sz)
        return COR_E_ASSEMBLYEXPECTED_;

    if (rd_u32(b + md_off) != 0x424A5342u) return COR_E_ASSEMBLYEXPECTED_; /* BSJB */
    uint32_t ver_len = rd_u32(b + md_off + 12);
    if (ver_len > 256 || (uint64_t)md_off + 16 + ver_len + 4 > sz) return COR_E_ASSEMBLYEXPECTED_;
    {
        const char *vp = (const char *)(b + md_off + 16);
        meta.clr_version.assign(vp, strnlen(vp, ver_len));
    }

    size_t st_pos = (size_t)md_off + 16 + ver_len;
    /* BSJB stores Flags(2) + Streams(2) right after the padded Version string */
    if (st_pos + 4 > sz) return COR_E_ASSEMBLYEXPECTED_;
    uint16_t nstreams = rd_u16(b + st_pos + 2);
    st_pos += 4;

    uint32_t tbl_off = 0, tbl_sz = 0;
    uint32_t str_off = 0, str_sz = 0;
    uint32_t blob_off = 0, blob_sz = 0;

    for (uint16_t i = 0; i < nstreams; i++) {
        if (st_pos + 8 >= sz) return COR_E_ASSEMBLYEXPECTED_;
        uint32_t rel = rd_u32(b + st_pos);
        uint32_t ssz = rd_u32(b + st_pos + 4);
        st_pos += 8;
        size_t name_start = st_pos;
        while (st_pos < sz && b[st_pos] != 0) st_pos++;
        if (st_pos >= sz) return COR_E_ASSEMBLYEXPECTED_;
        std::string sname((const char *)(b + name_start), st_pos - name_start);
        st_pos++;
        st_pos = (st_pos + 3u) & ~(size_t)3u;

        uint32_t abs_off = 0;
        if (!pe_rva_to_off(b, sz, sec_off, nsec, md_rva + rel, abs_off)) {
            if ((uint64_t)md_off + rel >= sz) return COR_E_ASSEMBLYEXPECTED_;
            abs_off = md_off + rel;
        }
        if ((uint64_t)abs_off + ssz > sz) ssz = (uint32_t)(sz - abs_off);
        if (sname == "#~" || sname == "#-") { tbl_off = abs_off; tbl_sz = ssz; }
        else if (sname == "#Strings" || sname == "Strings") { str_off = abs_off; str_sz = ssz; }
        else if (sname == "#Blob" || sname == "Blob") { blob_off = abs_off; blob_sz = ssz; }
    }
    if (!tbl_off || !str_off || !blob_off || tbl_sz < 24 || (uint64_t)tbl_off + tbl_sz > sz)
        return COR_E_ASSEMBLYEXPECTED_;
    size_t tbl_end = (size_t)tbl_off + tbl_sz;

    uint8_t heap_sizes = b[tbl_off + 6];
    uint64_t mask_valid = rd_u64(b + tbl_off + 8);
    uint32_t str_idx_sz  = (heap_sizes & 1) ? 4u : 2u;
    uint32_t guid_idx_sz = (heap_sizes & 2) ? 4u : 2u;
    uint32_t blob_idx_sz = (heap_sizes & 4) ? 4u : 2u;

    size_t cur = (size_t)tbl_off + 24;
    uint32_t rows[64] = {};
    for (int t = 0; t < 64; t++) {
        if (mask_valid & (1ULL << t)) {
            if (cur + 4 > tbl_end) return COR_E_ASSEMBLYEXPECTED_;
            rows[t] = rd_u32(b + cur);
            cur += 4;
        }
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
    meta.version[0] = rd_u16(b + aoff + 4);
    meta.version[1] = rd_u16(b + aoff + 6);
    meta.version[2] = rd_u16(b + aoff + 8);
    meta.version[3] = rd_u16(b + aoff + 10);

    size_t fld = aoff + 16; /* past HashAlgId(4) + Ver(8) + Flags(4) */
    uint32_t pk_idx = (blob_idx_sz == 4) ? rd_u32(b + fld) : rd_u16(b + fld);
    fld += blob_idx_sz;
    uint32_t name_idx = (str_idx_sz == 4) ? rd_u32(b + fld) : rd_u16(b + fld);
    fld += str_idx_sz;
    uint32_t cult_idx = (str_idx_sz == 4) ? rd_u32(b + fld) : rd_u16(b + fld);

    if (!read_heap_str(b, sz, str_off, str_sz, name_idx, meta.name) || meta.name.empty())
        return COR_E_ASSEMBLYEXPECTED_;
    if (cult_idx != 0)
        read_heap_str(b, sz, str_off, str_sz, cult_idx, meta.culture);

    if (pk_idx != 0 && pk_idx < blob_sz) {
        uint32_t blen = 0;
        size_t bdata = 0;
        if (decode_compressed_uint(b, sz, (size_t)blob_off + pk_idx, blen, bdata) &&
            blen > 0 && bdata + blen <= sz) {
            if (compute_pubkey_token(b + bdata, blen, meta.pubkey_token))
                meta.has_pubkey = true;
        }
    }

    if (has_tbl[0x26] && rows[0x26] > 0) {
        size_t foff = tbl_offsets[0x26];
        uint32_t frow_sz = clr_table_row_size(0x26, rows, str_idx_sz, guid_idx_sz, blob_idx_sz);
        for (uint32_t i = 0; i < rows[0x26]; i++) {
            size_t rpos = foff + (size_t)i * frow_sz + 4;
            uint32_t fidx = (str_idx_sz == 4) ? rd_u32(b + rpos) : rd_u16(b + rpos);
            std::string fn;
            if (read_heap_str(b, sz, str_off, str_sz, fidx, fn) && !fn.empty())
                meta.external_files.push_back(std::move(fn));
        }
    }
    return S_OK;
}

static bool copy_unix_file(const std::string &src, const std::string &dst)
{
    int in_fd = open(src.c_str(), O_RDONLY);
    if (in_fd < 0) return false;
    int out_fd = open(dst.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (out_fd < 0) { close(in_fd); return false; }

    char buf[16384];
    bool ok = true;
    for (;;) {
        ssize_t n = read(in_fd, buf, sizeof buf);
        if (n == 0) break;
        if (n < 0) { if (errno == EINTR) continue; ok = false; break; }
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(out_fd, buf + off, (size_t)(n - off));
            if (w < 0) { if (errno == EINTR) continue; ok = false; break; }
            off += w;
        }
        if (!ok) break;
    }
    close(in_fd);
    if (close(out_fd) != 0) ok = false;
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

    ver_out = utf8_to_u16(std::string(p, (size_t)(u1 - p)));
    culture_out = (u2 == u1 + 1) ? std::u16string() : utf8_to_u16(std::string(u1 + 1, (size_t)(u2 - (u1 + 1))));
    token_out = utf8_to_u16(std::string(tok));
    return true;
}

static bool matches_filter(const AssemblyNameImpl *cand, const AssemblyNameImpl::Snapshot *flt)
{
    if (!flt) return true;
    if (flt->null_pubkey_token) return false;
    if (flt->has_name && u16_icmp(cand->name_, flt->name) != 0) return false;
    for (int i = 0; i < 4; i++) {
        if ((flt->ver_mask & (1u << i)) && cand->version_[i] != flt->version[i])
            return false;
    }
    if (flt->has_culture && u16_icmp(cand->culture_, flt->culture) != 0) return false;
    if (flt->has_pubkey_token && memcmp(cand->pubkey_token_, flt->pubkey_token, 8) != 0) return false;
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

        std::u16string asm_name_u16 = utf8_to_u16(asm_de->d_name);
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
            if (!cand) continue;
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
            cand->display_name_ = cand->format_display_locked(ASM_DISPLAYF_FULL_);

            std::string full_win = spec.win_path + "\\" + asm_de->d_name + "\\" + ver_de->d_name + "\\" + actual_file;
            cand->gac_path_ = utf8_to_u16(full_win);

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
        if (pvReserved != nullptr || dwFlags != 0) return E_INVALIDARG;

        pthread_mutex_lock(&lock_);
        if (idx_ >= items_.size()) {
            pthread_mutex_unlock(&lock_);
            wr_ptr(ppName, nullptr);
            return S_FALSE;
        }
        AssemblyNameImpl *cur = items_[idx_++];
        cur->AddRef();
        pthread_mutex_unlock(&lock_);

        wr_ptr(ppName, static_cast<IAssemblyName_ *>(cur));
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

        pthread_mutex_lock(&lock_);
        std::vector<AssemblyNameImpl *> copy;
        copy.reserve(items_.size());
        for (auto *n : items_) { n->AddRef(); copy.push_back(n); }
        size_t pos = idx_;
        pthread_mutex_unlock(&lock_);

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

    constexpr DWORD valid_enum_flags = ASM_CACHE_ZAP_ | ASM_CACHE_GAC_ | ASM_CACHE_DOWNLOAD_;
    if (dwFlags == 0 || (dwFlags & ~valid_enum_flags) != 0)
        return E_INVALIDARG;

    AssemblyNameImpl::Snapshot flt;
    const AssemblyNameImpl::Snapshot *flt_ptr = nullptr;
    if (pName) {
        if (!AssemblyNameImpl::snapshot_from_com(pName, flt)) return E_INVALIDARG;
        flt_ptr = &flt;
    }

    std::vector<AssemblyNameImpl *> items;
    if (dwFlags & ASM_CACHE_GAC_)
        collect_gac_assemblies(flt_ptr, items);

    auto *en = new (std::nothrow) AssemblyEnumImpl(std::move(items));
    if (!en) {
        for (auto *n : items) n->Release();
        return E_OUTOFMEMORY;
    }
    wr_ptr(pEnum, static_cast<IAssemblyEnum_ *>(en));
    return S_OK;
}

/* ------------------------------------------------------------------ IAssemblyCacheItem & IAssemblyCache */

class AssemblyCacheItemImpl final : public tt::Com<AssemblyCacheItemImpl, IAssemblyCacheItem_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi(iid, out, static_cast<IAssemblyCacheItem_ *>(this), this, { &IID_IAssemblyCacheItem_ });
    }

    HRESULT WINAPI CreateStream(DWORD dwFlags, const WCHAR *pszStreamName, DWORD dwFormat,
                                DWORD dwFormatFlags, void **ppIStream, ULONGLONG *puliMaxSize) override
    {
        (void)dwFlags; (void)pszStreamName; (void)dwFormat; (void)dwFormatFlags; (void)puliMaxSize;
        if (!ppIStream || !tt_mem_writable(ppIStream, sizeof(void *))) return E_INVALIDARG;
        wr_ptr(ppIStream, nullptr);
        return E_NOTIMPL;
    }

    HRESULT WINAPI Commit(DWORD dwFlags, ULONG *pulDisposition) override
    {
        (void)dwFlags;
        if (pulDisposition && tt_mem_writable(pulDisposition, sizeof(ULONG))) wr_u32(pulDisposition, 0);
        return E_NOTIMPL;
    }

    HRESULT WINAPI AbortItem() override { return S_OK; }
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
    out.flags = r.dwFlags;
    out.scheme = r.guidScheme;
    if (r.szIdentifier && !read_wstr_safe(r.szIdentifier, out.identifier)) return false;
    if (r.szNonCannonicalData && !read_wstr_safe(r.szNonCannonicalData, out.non_canonical)) return false;
    return true;
}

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
        (void)dwFlags;
        TT_TRACE("fusion: UninstallAssembly(0x%x, %p, %p, %p)\n", dwFlags, pszAssemblyName, pRefData, pulDisposition);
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
        if (qimpl && qimpl->null_pubkey_token_) {
            query->Release();
            return FUSION_E_PRIVATE_ASM_DISALLOWED_;
        }

        pthread_mutex_lock(&g_fusion_lock);
        AssemblyNameImpl::Snapshot flt = qimpl->snapshot();
        std::vector<AssemblyNameImpl *> matches;
        collect_gac_assemblies(&flt, matches);
        query->Release();

        if (matches.empty()) {
            pthread_mutex_unlock(&g_fusion_lock);
            if (pulDisposition) wr_u32(pulDisposition, IASSEMBLYCACHE_UNINSTALL_DISPOSITION_ALREADY_UNINSTALLED_);
            return S_FALSE;
        }

        AssemblyNameImpl *target = matches[0];
        std::u16string target_name = target->name_;
        std::u16string target_path = target->gac_path_;
        for (auto *m : matches) m->Release();

        auto &refs = install_refs();
        if (has_ref) {
            bool erased = false;
            for (auto it = refs.begin(); it != refs.end(); ++it) {
                if (u16_icmp(it->asm_key, target_name) == 0 && it->scheme == ref.scheme &&
                    u16_icmp(it->identifier, ref.identifier) == 0) {
                    refs.erase(it);
                    erased = true;
                    break;
                }
            }
            bool any_left = false;
            for (const auto &r : refs)
                if (u16_icmp(r.asm_key, target_name) == 0) { any_left = true; break; }
            if (!erased && any_left) {
                pthread_mutex_unlock(&g_fusion_lock);
                if (pulDisposition) wr_u32(pulDisposition, IASSEMBLYCACHE_UNINSTALL_DISPOSITION_REFERENCE_NOT_FOUND_);
                return S_FALSE;
            }
            if (any_left) {
                pthread_mutex_unlock(&g_fusion_lock);
                if (pulDisposition) wr_u32(pulDisposition, IASSEMBLYCACHE_UNINSTALL_DISPOSITION_HAS_INSTALL_REFERENCES_);
                return S_FALSE;
            }
        }

        std::string win_p = u16_to_utf8(target_path);
        char *unix_p = tt_win_to_unix(win_p.c_str());
        bool deleted = false;
        if (unix_p) {
            if (unlink(unix_p) == 0) {
                deleted = true;
                std::string p(unix_p);
                size_t s1 = p.find_last_of('/');
                if (s1 != std::string::npos) {
                    std::string ver_dir = p.substr(0, s1);
                    remove_dir_contents(ver_dir);
                    rmdir(ver_dir.c_str());
                    size_t s2 = ver_dir.find_last_of('/');
                    if (s2 != std::string::npos) rmdir(ver_dir.substr(0, s2).c_str());
                }
            }
            free(unix_p);
        }
        pthread_mutex_unlock(&g_fusion_lock);

        if (pulDisposition) {
            wr_u32(pulDisposition, deleted ? IASSEMBLYCACHE_UNINSTALL_DISPOSITION_UNINSTALLED_
                                           : IASSEMBLYCACHE_UNINSTALL_DISPOSITION_ALREADY_UNINSTALLED_);
        }
        return deleted ? S_OK : S_FALSE;
    }

    HRESULT WINAPI QueryAssemblyInfo(DWORD dwFlags, const WCHAR *pszAssemblyName,
                                     ASSEMBLY_INFO_ *pAsmInfo) override
    {
        TT_TRACE("fusion: QueryAssemblyInfo(0x%x, %p, %p)\n", dwFlags, pszAssemblyName, pAsmInfo);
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
        if (qimpl && qimpl->null_pubkey_token_) {
            query->Release();
            return FUSION_E_PRIVATE_ASM_DISALLOWED_;
        }

        pthread_mutex_lock(&g_fusion_lock);
        AssemblyNameImpl::Snapshot flt = qimpl->snapshot();
        std::vector<AssemblyNameImpl *> matches;
        collect_gac_assemblies(&flt, matches);
        query->Release();

        if (matches.empty()) {
            pthread_mutex_unlock(&g_fusion_lock);
            return HR_FILE_NOT_FOUND;
        }

        std::u16string gac_path = matches[0]->gac_path_;
        for (auto *m : matches) m->Release();

        uint64_t size_kb = 0;
        if (pAsmInfo && (dwFlags & QUERYASMINFO_FLAG_GETSIZE_)) {
            std::string wp = u16_to_utf8(gac_path);
            if (char *up = tt_win_to_unix(wp.c_str())) {
                size_kb = calc_dir_size_kb(up);
                free(up);
            }
        }
        pthread_mutex_unlock(&g_fusion_lock);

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
        (void)dwFlags; (void)pvReserved; (void)pszAssemblyName;
        TT_TRACE("fusion: CreateAssemblyCacheItem(0x%x, %p, %p, %p)\n",
                 dwFlags, pvReserved, ppAsmItem, pszAssemblyName);
        if (!ppAsmItem || !tt_mem_writable(ppAsmItem, sizeof(void *))) return E_INVALIDARG;
        wr_ptr(ppAsmItem, nullptr);

        auto *item = new (std::nothrow) AssemblyCacheItemImpl();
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
        (void)dwFlags;
        TT_TRACE("fusion: InstallAssembly(0x%x, %p, %p)\n", dwFlags, pszManifestFilePath, pRefData);
        std::u16string path_u16;
        if (!pszManifestFilePath || !read_wstr_safe(pszManifestFilePath, path_u16) || path_u16.empty())
            return E_INVALIDARG;

        StoredInstallRef ref;
        bool has_ref = false;
        if (pRefData) {
            if (!read_install_ref_safe(pRefData, ref)) return E_INVALIDARG;
            has_ref = true;
        }

        std::string win_src = u16_to_utf8(path_u16);
        size_t dot = win_src.find_last_of('.');
        if (dot == std::string::npos) return HR_INVALID_NAME;
        std::string ext = win_src.substr(dot);
        if (strcasecmp(ext.c_str(), ".dll") != 0 && strcasecmp(ext.c_str(), ".exe") != 0)
            return HR_INVALID_NAME;

        char *unix_src = tt_win_to_unix(win_src.c_str());
        if (!unix_src) return HR_FILE_NOT_FOUND;
        struct stat st;
        if (stat(unix_src, &st) != 0 || !S_ISREG(st.st_mode)) {
            free(unix_src);
            return HR_FILE_NOT_FOUND;
        }

        ParsedAssemblyMeta meta;
        HRESULT hr = parse_clr_assembly_file(unix_src, meta);
        if (hr_failed(hr)) { free(unix_src); return hr; }
        if (!meta.has_pubkey) { free(unix_src); return FUSION_E_PRIVATE_ASM_DISALLOWED_; }

        bool is_v4 = (strncmp(meta.clr_version.c_str(), "v4.", 3) == 0);
        std::string gac_root = get_windir_utf8() + (is_v4 ? "\\Microsoft.NET\\assembly\\GAC" : "\\assembly\\GAC");
        switch (meta.arch) {
        case peMSIL_:  gac_root += "_MSIL"; break;
        case peI386_:  gac_root += "_32";   break;
        case peAMD64_: gac_root += "_64";   break;
        case peNone_:  break;
        default:       free(unix_src); return COR_E_ASSEMBLYEXPECTED_;
        }

        char ver_buf[64];
        snprintf(ver_buf, sizeof ver_buf, "%u.%u.%u.%u",
                 meta.version[0], meta.version[1], meta.version[2], meta.version[3]);
        std::string tok_str = u16_to_utf8(bytes_to_hex16(meta.pubkey_token, 8));
        std::string subdir = (is_v4 ? "v4.0_" : "") + std::string(ver_buf) + "_" + meta.culture + "_" + tok_str;
        std::string dst_dir_win = gac_root + "\\" + meta.name + "\\" + subdir;

        pthread_mutex_lock(&g_fusion_lock);
        char *dst_dir_unix = tt_win_to_unix(dst_dir_win.c_str());
        if (!dst_dir_unix || !mkdir_p_unix(dst_dir_unix)) {
            free(dst_dir_unix);
            free(unix_src);
            pthread_mutex_unlock(&g_fusion_lock);
            return E_FAIL;
        }

        std::string src_unix_str(unix_src);
        size_t sslash = src_unix_str.find_last_of('/');
        std::string src_dir = (sslash != std::string::npos) ? src_unix_str.substr(0, sslash + 1) : "";
        std::string src_file = (sslash != std::string::npos) ? src_unix_str.substr(sslash + 1) : src_unix_str;
        std::string dst_file = std::string(dst_dir_unix) + "/" + src_file;

        bool ok = copy_unix_file(src_unix_str, dst_file);
        for (size_t i = 0; ok && i < meta.external_files.size(); i++) {
            ok = copy_unix_file(src_dir + meta.external_files[i],
                                std::string(dst_dir_unix) + "/" + meta.external_files[i]);
        }

        if (ok && has_ref) {
            ref.asm_key = utf8_to_u16(meta.name);
            bool dup = false;
            for (const auto &r : install_refs()) {
                if (u16_icmp(r.asm_key, ref.asm_key) == 0 && r.scheme == ref.scheme &&
                    u16_icmp(r.identifier, ref.identifier) == 0) { dup = true; break; }
            }
            if (!dup) install_refs().push_back(std::move(ref));
        }

        free(dst_dir_unix);
        free(unix_src);
        pthread_mutex_unlock(&g_fusion_lock);
        return ok ? S_OK : E_FAIL;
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

    std::u16string u16 = utf8_to_u16(win_path);
    return write_u16_buf(pwzCachePath, pcchPath, u16);
}

static WINAPI HRESULT tt_ClearDownloadCache(void)
{
    TT_TRACE("fusion: ClearDownloadCache()\n");
    std::string dl = get_download_cache_win();
    char *u = tt_win_to_unix(dl.c_str());
    if (!u) return S_OK;
    struct stat st;
    if (stat(u, &st) == 0 && S_ISDIR(st.st_mode))
        remove_dir_contents(u);
    free(u);
    return S_OK;
}

static WINAPI HRESULT tt_CopyPDBs(void *pAsm)
{
    TT_TRACE("fusion: CopyPDBs(%p)\n", pAsm);
    if (!pAsm) return E_INVALIDARG;
    return E_NOTIMPL;
}

static WINAPI HRESULT tt_CreateInstallReferenceEnum(IInstallReferenceEnum_ **ppRefEnum,
                                                    IAssemblyName_ *pName, DWORD dwFlags,
                                                    void *pvReserved)
{
    TT_TRACE("fusion: CreateInstallReferenceEnum(%p, %p, 0x%x, %p)\n", ppRefEnum, pName, dwFlags, pvReserved);
    if (!ppRefEnum || !tt_mem_writable(ppRefEnum, sizeof(void *))) return E_INVALIDARG;
    if (!pName || !tt_mem_readable(pName, sizeof(void *))) return E_INVALIDARG;
    if (dwFlags != 0 || pvReserved != nullptr) return E_INVALIDARG;

    /* Extract simple assembly name (if available) to match stored install references. */
    std::u16string key;
    WCHAR namebuf[260] = {};
    DWORD cch = 260;
    if (pName->GetName(&cch, namebuf) == S_OK && cch > 1) {
        read_wstr_safe(namebuf, key, 260);
    }

    std::vector<StoredInstallRef> matched;
    pthread_mutex_lock(&g_fusion_lock);
    for (const auto &r : install_refs()) {
        if (!key.empty() && u16_icmp(r.asm_key, key) == 0)
            matched.push_back(r);
    }
    pthread_mutex_unlock(&g_fusion_lock);

    auto *en = new (std::nothrow) InstallReferenceEnumImpl(std::move(matched));
    if (!en) return E_OUTOFMEMORY;
    wr_ptr(ppRefEnum, static_cast<IInstallReferenceEnum_ *>(en));
    return S_OK;
}

static WINAPI HRESULT tt_CreateApplicationContext(IAssemblyName_ *pName, IApplicationContext_ **ppCtx)
{
    TT_TRACE("fusion: CreateApplicationContext(%p, %p)\n", pName, ppCtx);
    if (!ppCtx || !tt_mem_writable(ppCtx, sizeof(void *))) return E_INVALIDARG;
    if (pName && !tt_mem_readable(pName, sizeof(void *))) return E_POINTER;

    auto *ctx = new (std::nothrow) ApplicationContextImpl(pName);
    if (!ctx) return E_OUTOFMEMORY;
    wr_ptr(ppCtx, static_cast<IApplicationContext_ *>(ctx));
    return S_OK;
}

} // namespace

TT_EXPORTS("fusion", fusion,
    TT_X(CopyPDBs),
    TT_X(ClearDownloadCache),
    TT_X(CreateApplicationContext),
    TT_X(CreateAssemblyCache),
    TT_X(CreateAssemblyEnum),
    TT_X(CreateAssemblyNameObject),
    TT_X(CreateInstallReferenceEnum),
    TT_X(GetCachePath),
    TT_X(InitializeFusion),
)
