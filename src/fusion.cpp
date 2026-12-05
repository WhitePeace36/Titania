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
/* Private internal IID used to safely recognize Titania's own AssemblyNameImpl objects. */
TT_GUID(IID_TitaniaAsmNameInt_,     0x71a9f001, 0x3130, 0x4f55, 0x93, 0x13, 0x74, 0x69, 0x74, 0x61, 0x6e, 0x01);

/* ------------------------------------------------------------------ unaligned & safe-probe helpers */

static inline bool hr_ok(HRESULT hr) { return hr >= 0; }
static inline bool hr_failed(HRESULT hr) { return hr < 0; }

static inline uint16_t rd_u16(const void *p) { uint16_t v; memcpy(&v, p, sizeof v); return v; }
static inline uint32_t rd_u32(const void *p) { uint32_t v; memcpy(&v, p, sizeof v); return v; }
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
    TT_X(CreateAssemblyNameObject),
    TT_X(CreateInstallReferenceEnum),
    TT_X(GetCachePath),
    TT_X(InitializeFusion),
)
