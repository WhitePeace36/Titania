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

/* ------------------------------------------------------------------ unaligned & safe-probe helpers */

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
    TT_X(CreateInstallReferenceEnum),
    TT_X(GetCachePath),
    TT_X(InitializeFusion),
)
