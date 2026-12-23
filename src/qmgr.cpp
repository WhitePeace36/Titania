/*
 * qmgr.dll: Background Intelligent Transfer Service (BITS) svchost service entry point
 * and COM BackgroundCopyManager (CLSID_BackgroundCopyManager / 1.5 / 2.0 / 2.5 / 3.0).
 *
 * Exports ServiceMain only (Win11 26100 qmgr.dll is a 64-bit svchost service DLL).
 * BackgroundCopyManager is registered via TT_COM_CLASS (also activated via CLSCTX_LOCAL_SERVER).
 */
#include "titania.h"
#include "com.h"
#include "orpc.h"
#include "util/com_alloc.h"
#include "util/fd_io.h"
#include "util/file_url.h"
#include "util/filetime.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/random.h"
#include "util/str_conv.h"
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <memory>
#include <new>
#include <string>
#include <vector>

namespace tt_qmgr {

using tt::IUnknown;

static constexpr HRESULT BG_E_NOT_FOUND_                     = (HRESULT)0x80200001;
static constexpr HRESULT BG_E_INVALID_STATE_                 = (HRESULT)0x80200002;
static constexpr HRESULT BG_E_EMPTY_                         = (HRESULT)0x80200003;
static constexpr HRESULT BG_E_ERROR_INFORMATION_UNAVAILABLE_ = (HRESULT)0x8020000F;
static constexpr uint64_t BG_SIZE_UNKNOWN_                   = ~(uint64_t)0;

static constexpr DWORD BG_JOB_STATE_QUEUED_       = 0;
static constexpr DWORD BG_JOB_STATE_SUSPENDED_    = 3;
static constexpr DWORD BG_JOB_STATE_TRANSFERRED_  = 6;
static constexpr DWORD BG_JOB_STATE_ACKNOWLEDGED_ = 7;
static constexpr DWORD BG_JOB_STATE_CANCELLED_    = 8;

static constexpr DWORD BG_JOB_PRIORITY_NORMAL_    = 2;
static constexpr DWORD BG_NOTIFY_JOB_TRANSFERRED_ = 0x0001;
static constexpr DWORD BG_NOTIFY_JOB_ERROR_       = 0x0002;

TT_GUID(CLSID_BackgroundCopyManager_,    0x4991D34B, 0x80A1, 0x4291, 0x83, 0xB6, 0x33, 0x28, 0x36, 0x6B, 0x90, 0x97);
TT_GUID(CLSID_BackgroundCopyManager1_5_, 0xF087771F, 0xD74F, 0x4C1A, 0xBB, 0x8A, 0xE1, 0x6A, 0xCA, 0x91, 0x24, 0xEA);
TT_GUID(CLSID_BackgroundCopyManager2_0_, 0x6D18AD12, 0xBDE3, 0x4393, 0xB3, 0x11, 0x09, 0x9C, 0x34, 0x6E, 0x6D, 0xF9);
TT_GUID(CLSID_BackgroundCopyManager2_5_, 0x03CA98D6, 0xFF5D, 0x49B8, 0xAB, 0xC6, 0x03, 0xDD, 0x84, 0x12, 0x70, 0x20);
TT_GUID(CLSID_BackgroundCopyManager3_0_, 0x659CDEA7, 0x489E, 0x11D9, 0xA9, 0xCD, 0x00, 0x0D, 0x56, 0x96, 0x52, 0x51);

TT_GUID(IID_IBackgroundCopyManager_,     0x5CE34C0D, 0x0DC9, 0x4C1F, 0x89, 0x7C, 0xDA, 0xA1, 0xB7, 0x8C, 0xEE, 0x7C);
TT_GUID(IID_IEnumBackgroundCopyJobs_,    0x1AF4F612, 0x3B71, 0x466F, 0x8F, 0x58, 0x7B, 0x6F, 0x73, 0xAC, 0x57, 0xAD);
TT_GUID(IID_IBackgroundCopyJob_,         0x37668D37, 0x507E, 0x4160, 0x93, 0x16, 0x26, 0x30, 0x6D, 0x15, 0x0B, 0x12);
TT_GUID(IID_IBackgroundCopyJob2_,        0x54B50739, 0x686F, 0x45EB, 0x9D, 0xFF, 0xD6, 0xA9, 0xA0, 0xFA, 0xA9, 0xAF);
TT_GUID(IID_IBackgroundCopyJob3_,        0x443C8934, 0x90FF, 0x48ED, 0xBC, 0xDE, 0x26, 0xF5, 0xC7, 0x45, 0x00, 0x42);
TT_GUID(IID_IBackgroundCopyJob4_,        0x659CDEAE, 0x489E, 0x11D9, 0xA9, 0xCD, 0x00, 0x0D, 0x56, 0x96, 0x52, 0x51);
TT_GUID(IID_IBackgroundCopyJob5_,        0xE847030C, 0xBBBA, 0x4657, 0xAF, 0x6D, 0x48, 0x4A, 0xA4, 0x2B, 0xF1, 0xFE);
TT_GUID(IID_IBackgroundCopyFile_,        0x01B7BD23, 0xFB88, 0x4A77, 0x84, 0x90, 0x58, 0x91, 0xD3, 0xE4, 0x65, 0x3A);
TT_GUID(IID_IEnumBackgroundCopyFiles_,   0xCA51E165, 0xC365, 0x424C, 0x8D, 0x41, 0x24, 0xAA, 0xA4, 0xFF, 0x3C, 0x40);

struct alignas(8) BG_FILE_PROGRESS_ {
    uint64_t BytesTotal;
    uint64_t BytesTransferred;
    BOOL Completed;
};
static_assert(sizeof(BG_FILE_PROGRESS_) == 24 && offsetof(BG_FILE_PROGRESS_, BytesTransferred) == 8 && offsetof(BG_FILE_PROGRESS_, Completed) == 16, "BG_FILE_PROGRESS ABI");

struct BG_FILE_INFO_ {
    LPWSTR RemoteName;
    LPWSTR LocalName;
};

struct alignas(8) BG_JOB_PROGRESS_ {
    uint64_t BytesTotal;
    uint64_t BytesTransferred;
    ULONG FilesTotal;
    ULONG FilesTransferred;
};
static_assert(sizeof(BG_JOB_PROGRESS_) == 24 && offsetof(BG_JOB_PROGRESS_, FilesTotal) == 16 && offsetof(BG_JOB_PROGRESS_, FilesTransferred) == 20, "BG_JOB_PROGRESS ABI");

struct BG_FILETIME_ { DWORD dwLowDateTime, dwHighDateTime; };
struct BG_JOB_TIMES_ {
    BG_FILETIME_ CreationTime;
    BG_FILETIME_ ModificationTime;
    BG_FILETIME_ TransferCompletionTime;
};
static_assert(sizeof(BG_JOB_TIMES_) == 24, "BG_JOB_TIMES ABI");

struct alignas(8) BG_JOB_REPLY_PROGRESS_ {
    uint64_t BytesTotal;
    uint64_t BytesTransferred;
};

struct alignas(8) BG_FILE_RANGE_ {
    uint64_t InitialOffset;
    uint64_t Length;
};

union alignas(8) BITS_JOB_PROPERTY_VALUE_ {
    DWORD Dword;
    GUID ClsID;
    BOOL Enable;
    uint64_t Uint64;
    DWORD Target;
};
static_assert(sizeof(BITS_JOB_PROPERTY_VALUE_) == 16, "BITS_JOB_PROPERTY_VALUE ABI");

static inline BG_FILETIME_ bits_now_ft()
{
    uint64_t t = tt_kuser_system_time();
    return { (DWORD)(t & 0xFFFFFFFFu), (DWORD)(t >> 32) };
}

struct IBackgroundCopyFile_ : IUnknown {
    virtual HRESULT WINAPI GetRemoteName(LPWSTR *pVal) = 0;
    virtual HRESULT WINAPI GetLocalName(LPWSTR *pVal) = 0;
    virtual HRESULT WINAPI GetProgress(BG_FILE_PROGRESS_ *pVal) = 0;
};

struct IEnumBackgroundCopyFiles_ : IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, IBackgroundCopyFile_ **rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumBackgroundCopyFiles_ **ppenum) = 0;
    virtual HRESULT WINAPI GetCount(ULONG *puCount) = 0;
};

struct IBackgroundCopyJob_ : IUnknown {
    virtual HRESULT WINAPI AddFileSet(ULONG cFileCount, BG_FILE_INFO_ *pFileSet) = 0;
    virtual HRESULT WINAPI AddFile(LPCWSTR RemoteUrl, LPCWSTR LocalName) = 0;
    virtual HRESULT WINAPI EnumFiles(IEnumBackgroundCopyFiles_ **pEnum) = 0;
    virtual HRESULT WINAPI Suspend() = 0;
    virtual HRESULT WINAPI Resume() = 0;
    virtual HRESULT WINAPI Cancel() = 0;
    virtual HRESULT WINAPI Complete() = 0;
    virtual HRESULT WINAPI GetId(GUID *pVal) = 0;
    virtual HRESULT WINAPI GetType(DWORD *pVal) = 0;
    virtual HRESULT WINAPI GetProgress(BG_JOB_PROGRESS_ *pVal) = 0;
    virtual HRESULT WINAPI GetTimes(BG_JOB_TIMES_ *pVal) = 0;
    virtual HRESULT WINAPI GetState(DWORD *pVal) = 0;
    virtual HRESULT WINAPI GetError(IUnknown **ppError) = 0;
    virtual HRESULT WINAPI GetOwner(LPWSTR *pVal) = 0;
    virtual HRESULT WINAPI SetDisplayName(LPCWSTR Val) = 0;
    virtual HRESULT WINAPI GetDisplayName(LPWSTR *pVal) = 0;
    virtual HRESULT WINAPI SetDescription(LPCWSTR Val) = 0;
    virtual HRESULT WINAPI GetDescription(LPWSTR *pVal) = 0;
    virtual HRESULT WINAPI SetPriority(DWORD Val) = 0;
    virtual HRESULT WINAPI GetPriority(DWORD *pVal) = 0;
    virtual HRESULT WINAPI SetNotifyFlags(ULONG Val) = 0;
    virtual HRESULT WINAPI GetNotifyFlags(ULONG *pVal) = 0;
    virtual HRESULT WINAPI SetNotifyInterface(IUnknown *Val) = 0;
    virtual HRESULT WINAPI GetNotifyInterface(IUnknown **pVal) = 0;
    virtual HRESULT WINAPI SetMinimumRetryDelay(ULONG Seconds) = 0;
    virtual HRESULT WINAPI GetMinimumRetryDelay(ULONG *Seconds) = 0;
    virtual HRESULT WINAPI SetNoProgressTimeout(ULONG Seconds) = 0;
    virtual HRESULT WINAPI GetNoProgressTimeout(ULONG *Seconds) = 0;
    virtual HRESULT WINAPI GetErrorCount(ULONG *Errors) = 0;
    virtual HRESULT WINAPI SetProxySettings(DWORD ProxyUsage, const WCHAR *ProxyList, const WCHAR *ProxyBypassList) = 0;
    virtual HRESULT WINAPI GetProxySettings(DWORD *pProxyUsage, LPWSTR *pProxyList, LPWSTR *pProxyBypassList) = 0;
    virtual HRESULT WINAPI TakeOwnership() = 0;
};

struct IBackgroundCopyJob2_ : IBackgroundCopyJob_ {
    virtual HRESULT WINAPI SetNotifyCmdLine(LPCWSTR prog, LPCWSTR params) = 0;
    virtual HRESULT WINAPI GetNotifyCmdLine(LPWSTR *prog, LPWSTR *params) = 0;
    virtual HRESULT WINAPI GetReplyProgress(BG_JOB_REPLY_PROGRESS_ *progress) = 0;
    virtual HRESULT WINAPI GetReplyData(BYTE **pBuffer, uint64_t *pLength) = 0;
    virtual HRESULT WINAPI SetReplyFileName(LPCWSTR filename) = 0;
    virtual HRESULT WINAPI GetReplyFileName(LPWSTR *pFilename) = 0;
    virtual HRESULT WINAPI SetCredentials(void *cred) = 0;
    virtual HRESULT WINAPI RemoveCredentials(DWORD target, DWORD scheme) = 0;
};

struct IBackgroundCopyJob3_ : IBackgroundCopyJob2_ {
    virtual HRESULT WINAPI ReplaceRemotePrefix(LPCWSTR OldPrefix, LPCWSTR NewPrefix) = 0;
    virtual HRESULT WINAPI AddFileWithRanges(LPCWSTR RemoteUrl, LPCWSTR LocalName, DWORD RangeCount, BG_FILE_RANGE_ *Ranges) = 0;
    virtual HRESULT WINAPI SetFileACLFlags(DWORD Flags) = 0;
    virtual HRESULT WINAPI GetFileACLFlags(DWORD *Flags) = 0;
};

struct IBackgroundCopyJob4_ : IBackgroundCopyJob3_ {
    virtual HRESULT WINAPI SetPeerCachingFlags(DWORD flags) = 0;
    virtual HRESULT WINAPI GetPeerCachingFlags(DWORD *flags) = 0;
    virtual HRESULT WINAPI GetOwnerIntegrityLevel(ULONG *level) = 0;
    virtual HRESULT WINAPI GetOwnerElevationState(BOOL *elevated) = 0;
    virtual HRESULT WINAPI SetMaximumDownloadTime(ULONG timeout) = 0;
    virtual HRESULT WINAPI GetMaximumDownloadTime(ULONG *timeout) = 0;
};

struct IBackgroundCopyJob5_ : IBackgroundCopyJob4_ {
    virtual HRESULT WINAPI SetProperty(DWORD id, BITS_JOB_PROPERTY_VALUE_ value) = 0;
    virtual HRESULT WINAPI GetProperty(DWORD id, BITS_JOB_PROPERTY_VALUE_ *value) = 0;
};

struct IEnumBackgroundCopyJobs_ : IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, IBackgroundCopyJob_ **rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumBackgroundCopyJobs_ **ppenum) = 0;
    virtual HRESULT WINAPI GetCount(ULONG *puCount) = 0;
};

struct IBackgroundCopyManager_ : IUnknown {
    virtual HRESULT WINAPI CreateJob(LPCWSTR DisplayName, DWORD Type, GUID *pJobId, IBackgroundCopyJob_ **ppJob) = 0;
    virtual HRESULT WINAPI GetJob(const GUID &jobID, IBackgroundCopyJob_ **ppJob) = 0;
    virtual HRESULT WINAPI EnumJobs(DWORD dwFlags, IEnumBackgroundCopyJobs_ **ppEnum) = 0;
    virtual HRESULT WINAPI GetErrorDescription(HRESULT hResult, DWORD LanguageId, LPWSTR *pErrorDescription) = 0;
};

static void *g_svc_status = nullptr;
static HANDLE g_stop_event = nullptr;
static DWORD g_svc_state = 1; /* SERVICE_STOPPED */

template <class F>
static inline F api(const char *dll, const char *name)
{
    return (F)tt_builtin_lookup(dll, name);
}

static bool probe_u16(LPCWSTR s, std::u16string &out, size_t max_chars = 32768)
{
    if (!s) return false;
    size_t n = 0;
    if (!tt_safe_cwcsnlen(s, max_chars, &n) || n >= max_chars) return false;
    out.assign((const char16_t *)s, n);
    return true;
}

static HRESULT dup_cotask_u16(const std::u16string &s, LPWSTR *out)
{
    size_t bytes = (s.size() + 1) * sizeof(WCHAR);
    WCHAR *buf = (WCHAR *)tt_CoTaskMemAlloc(bytes);
    if (!buf) return E_OUTOFMEMORY;
    if (!s.empty()) memcpy(buf, s.data(), s.size() * sizeof(WCHAR));
    buf[s.size()] = 0;
    *out = buf;
    return S_OK;
}

static bool is_terminal(DWORD st)
{
    return st == BG_JOB_STATE_CANCELLED_ || st == BG_JOB_STATE_ACKNOWLEDGED_;
}

static std::string bits_store_dir()
{
    if (!tt_prefix || !*tt_prefix) return {};
    std::string dir = std::string(tt_prefix) + "/.titania_bits";
    mkdir(dir.c_str(), 0700);
    return dir;
}

static void bits_persist_job(const GUID &id, DWORD type, const std::u16string &name)
{
    std::string dir = bits_store_dir();
    if (dir.empty()) return;
    static uint64_t tmp_seq = 0;
    uint64_t seq = __atomic_fetch_add(&tmp_seq, 1, __ATOMIC_RELAXED);
    std::string final_p = dir + "/" + tt_guid_format_a(id, false, false) + ".job";
    std::string tmp_p = final_p + ".tmp." + std::to_string((long)getpid()) + "." + std::to_string(seq);
    std::string u8 = tt_u16_to_utf8(name);
    std::string payload = std::to_string(type) + "\n" + u8;
    int fd = open(tmp_p.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return;
    bool ok = tt_write_all_fd(fd, payload.data(), payload.size());
    close(fd);
    if (!ok || rename(tmp_p.c_str(), final_p.c_str()) != 0) unlink(tmp_p.c_str());
}

static void bits_unpersist_job(const GUID &id)
{
    std::string dir = bits_store_dir();
    if (dir.empty()) return;
    std::string final_p = dir + "/" + tt_guid_format_a(id, false, false) + ".job";
    unlink(final_p.c_str());
}

struct NotifyRef {
    IUnknown *p = nullptr;
    explicit NotifyRef(IUnknown *x) : p(x) {}
    ~NotifyRef()
    {
        if (p) {
            tt::AppCall app;
            p->Release();
        }
    }
};

struct FileData {
    std::u16string remote_url;
    std::u16string local_name;
    uint64_t bytes_total = BG_SIZE_UNKNOWN_;
    uint64_t bytes_transferred = 0;
    BOOL completed = FALSE;
};

struct JobData {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    GUID id = {};
    DWORD type = 0;
    DWORD state = BG_JOB_STATE_SUSPENDED_;
    DWORD priority = BG_JOB_PRIORITY_NORMAL_;
    ULONG notify_flags = BG_NOTIFY_JOB_ERROR_ | BG_NOTIFY_JOB_TRANSFERRED_;
    std::shared_ptr<NotifyRef> notify_iface;
    ULONG min_retry_delay = 600;
    ULONG no_progress_timeout = 1209600;
    DWORD proxy_usage = 0;
    DWORD acl_flags = 0;
    DWORD peer_caching_flags = 0;
    ULONG max_download_time = 7776000; /* 90 days (BITS default) */
    DWORD cost_flags = 0x80000013u;    /* BITS_COST_STATE_DEFAULT */
    GUID notification_clsid = {};
    BOOL dynamic_content = FALSE;
    BOOL high_performance = FALSE;
    uint64_t max_download_size = 0;
    DWORD use_stored_credentials = 0;
    DWORD min_notification_interval_ms = 500;
    BOOL on_demand_mode = FALSE;
    std::u16string display_name;
    std::u16string description;
    std::u16string proxy_list;
    std::u16string proxy_bypass;
    std::u16string notify_prog;
    std::u16string notify_params;
    std::u16string reply_file;
    BG_JOB_TIMES_ times = {};
    std::vector<std::shared_ptr<FileData>> files;

    ~JobData()
    {
        notify_iface.reset();
        pthread_mutex_destroy(&mu);
    }
};

static pthread_mutex_t g_jobs_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<std::shared_ptr<JobData>> g_jobs;

static void remove_job_from_manager(const GUID &id)
{
    std::vector<std::shared_ptr<JobData>> dropped;
    {
        tt::ScopedLock l(g_jobs_lock);
        size_t w = 0;
        for (size_t i = 0; i < g_jobs.size(); i++) {
            if (g_jobs[i]->id == id) {
                dropped.push_back(std::move(g_jobs[i]));
            } else {
                if (w != i) g_jobs[w] = std::move(g_jobs[i]);
                w++;
            }
        }
        g_jobs.resize(w);
    }
    dropped.clear();
    bits_unpersist_job(id);
}

class BackgroundCopyFileImpl final : public tt::Com<BackgroundCopyFileImpl, IBackgroundCopyFile_> {
    std::shared_ptr<JobData> job_;
    std::shared_ptr<FileData> file_;
public:
    BackgroundCopyFileImpl(std::shared_ptr<JobData> j, std::shared_ptr<FileData> f)
        : job_(std::move(j)), file_(std::move(f)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        return qi(*p, out, { &IID_IBackgroundCopyFile_ });
    }
    HRESULT WINAPI GetRemoteName(LPWSTR *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        *pVal = nullptr;
        std::u16string s;
        { tt::ScopedLock l(job_->mu); s = file_->remote_url; }
        return dup_cotask_u16(s, pVal);
    }
    HRESULT WINAPI GetLocalName(LPWSTR *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        *pVal = nullptr;
        std::u16string s;
        { tt::ScopedLock l(job_->mu); s = file_->local_name; }
        return dup_cotask_u16(s, pVal);
    }
    HRESULT WINAPI GetProgress(BG_FILE_PROGRESS_ *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        BG_FILE_PROGRESS_ pr = {};
        {
            tt::ScopedLock l(job_->mu);
            pr.BytesTotal = file_->bytes_total;
            pr.BytesTransferred = file_->bytes_transferred;
            pr.Completed = file_->completed;
        }
        *pVal = pr;
        return S_OK;
    }
};

class EnumBackgroundCopyFilesImpl final : public tt::Com<EnumBackgroundCopyFilesImpl, IEnumBackgroundCopyFiles_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::shared_ptr<JobData> job_;
    std::vector<std::shared_ptr<FileData>> items_;
    size_t pos_ = 0;
public:
    EnumBackgroundCopyFilesImpl(std::shared_ptr<JobData> j, std::vector<std::shared_ptr<FileData>> items, size_t pos = 0)
        : job_(std::move(j)), items_(std::move(items)), pos_(pos) {}
    ~EnumBackgroundCopyFilesImpl() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        return qi(*p, out, { &IID_IEnumBackgroundCopyFiles_ });
    }
    HRESULT WINAPI Next(ULONG celt, IBackgroundCopyFile_ **rgelt, ULONG *pceltFetched) override
    {
        if (celt != 1 && !pceltFetched) return E_INVALIDARG;
        if (pceltFetched && !tt_mem_writable(pceltFetched, sizeof(*pceltFetched))) return E_POINTER;
        if (celt > 0) {
            size_t rbytes = 0;
            if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(*rgelt), &rbytes) || !tt_mem_writable(rgelt, rbytes))
                return E_POINTER;
        }
        std::vector<std::shared_ptr<FileData>> batch;
        {
            tt::ScopedLock l(mu_);
            size_t avail = pos_ < items_.size() ? items_.size() - pos_ : 0;
            size_t take = std::min<size_t>(celt, avail);
            batch.reserve(take);
            for (size_t i = 0; i < take; i++) batch.push_back(items_[pos_++]);
        }
        ULONG fetched = 0;
        for (size_t i = 0; i < batch.size(); i++) {
            auto *f = new (std::nothrow) BackgroundCopyFileImpl(job_, batch[i]);
            if (!f) {
                for (ULONG k = 0; k < fetched; k++) { rgelt[k]->Release(); rgelt[k] = nullptr; }
                if (pceltFetched) *pceltFetched = 0;
                return E_OUTOFMEMORY;
            }
            rgelt[fetched++] = f;
        }
        if (pceltFetched) *pceltFetched = fetched;
        return fetched == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        tt::ScopedLock l(mu_);
        if ((uint64_t)pos_ + (uint64_t)celt > (uint64_t)items_.size()) {
            pos_ = items_.size();
            return S_FALSE;
        }
        pos_ += (size_t)celt;
        return S_OK;
    }
    HRESULT WINAPI Reset() override
    {
        tt::ScopedLock l(mu_);
        pos_ = 0;
        return S_OK;
    }
    HRESULT WINAPI Clone(IEnumBackgroundCopyFiles_ **ppenum) override
    {
        if (!ppenum || !tt_mem_writable(ppenum, sizeof(*ppenum))) return E_POINTER;
        size_t p = 0;
        { tt::ScopedLock l(mu_); p = pos_; }
        *ppenum = new (std::nothrow) EnumBackgroundCopyFilesImpl(job_, items_, p);
        return *ppenum ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetCount(ULONG *puCount) override
    {
        if (!puCount || !tt_mem_writable(puCount, sizeof(*puCount))) return E_POINTER;
        *puCount = (ULONG)items_.size();
        return S_OK;
    }
};

class BackgroundCopyJobImpl final : public tt::Com<BackgroundCopyJobImpl, IBackgroundCopyJob5_> {
    std::shared_ptr<JobData> data_;
public:
    explicit BackgroundCopyJobImpl(std::shared_ptr<JobData> d) : data_(std::move(d)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        return qi(*p, out, { &IID_IBackgroundCopyJob_, &IID_IBackgroundCopyJob2_, &IID_IBackgroundCopyJob3_,
                             &IID_IBackgroundCopyJob4_, &IID_IBackgroundCopyJob5_ });
    }
    HRESULT WINAPI AddFileSet(ULONG cFileCount, BG_FILE_INFO_ *pFileSet) override
    {
        if (cFileCount == 0) return S_OK;
        size_t bytes = 0;
        if (!pFileSet || !tt::checked_mul((size_t)cFileCount, sizeof(*pFileSet), &bytes) || !tt_mem_readable(pFileSet, bytes))
            return E_INVALIDARG;
        std::vector<std::pair<std::u16string, std::u16string>> entries;
        entries.reserve(cFileCount);
        for (ULONG i = 0; i < cFileCount; i++) {
            std::u16string r, loc;
            if (!probe_u16(pFileSet[i].RemoteName, r) || r.empty() || !probe_u16(pFileSet[i].LocalName, loc) || loc.empty())
                return E_INVALIDARG;
            entries.emplace_back(std::move(r), std::move(loc));
        }
        tt::ScopedLock l(data_->mu);
        if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
        for (auto &e : entries) {
            auto f = std::make_shared<FileData>();
            f->remote_url = std::move(e.first);
            f->local_name = std::move(e.second);
            data_->files.push_back(std::move(f));
        }
        return S_OK;
    }
    HRESULT WINAPI AddFile(LPCWSTR RemoteUrl, LPCWSTR LocalName) override
    {
        std::u16string r, loc;
        if (!probe_u16(RemoteUrl, r) || r.empty() || !probe_u16(LocalName, loc) || loc.empty())
            return E_INVALIDARG;
        tt::ScopedLock l(data_->mu);
        if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
        auto f = std::make_shared<FileData>();
        f->remote_url = std::move(r);
        f->local_name = std::move(loc);
        data_->files.push_back(std::move(f));
        return S_OK;
    }
    HRESULT WINAPI EnumFiles(IEnumBackgroundCopyFiles_ **pEnum) override
    {
        if (!pEnum || !tt_mem_writable(pEnum, sizeof(*pEnum))) return E_POINTER;
        *pEnum = nullptr;
        std::vector<std::shared_ptr<FileData>> snap;
        {
            tt::ScopedLock l(data_->mu);
            if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
            snap = data_->files;
        }
        *pEnum = new (std::nothrow) EnumBackgroundCopyFilesImpl(data_, std::move(snap));
        return *pEnum ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI Suspend() override
    {
        tt::ScopedLock l(data_->mu);
        if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
        data_->state = BG_JOB_STATE_SUSPENDED_;
        return S_OK;
    }
    HRESULT WINAPI Resume() override
    {
        std::vector<std::shared_ptr<FileData>> files;
        {
            tt::ScopedLock l(data_->mu);
            if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
            if (data_->files.empty()) return BG_E_EMPTY_;
            data_->state = BG_JOB_STATE_QUEUED_;
            files = data_->files;
        }
        auto copy_w = api<BOOL (WINAPI *)(LPCWSTR, LPCWSTR, BOOL)>("kernel32", "CopyFileW");
        bool all_ok = true;
        for (const auto &f : files) {
            std::u16string remote_url, dst_w;
            {
                tt::ScopedLock l(data_->mu);
                remote_url = f->remote_url;
                dst_w = f->local_name;
            }
            std::u16string src_w;
            if (!tt_file_url_to_win_path(remote_url, &src_w) || src_w.empty()) { all_ok = false; break; }
            if (!copy_w || !copy_w((LPCWSTR)src_w.c_str(), (LPCWSTR)dst_w.c_str(), FALSE)) {
                all_ok = false;
                break;
            }
            uint64_t fsz = 0;
            std::string u8 = tt_u16_to_utf8(dst_w);
            char *up = tt_win_to_unix(u8.c_str());
            if (up) {
                struct stat st;
                if (stat(up, &st) == 0 && st.st_size >= 0) fsz = (uint64_t)st.st_size;
                free(up);
            }
            tt::ScopedLock l(data_->mu);
            f->bytes_total = fsz;
            f->bytes_transferred = fsz;
            f->completed = TRUE;
        }
        {
            tt::ScopedLock l(data_->mu);
            if (!is_terminal(data_->state)) {
                data_->state = all_ok ? BG_JOB_STATE_TRANSFERRED_ : 4 /* BG_JOB_STATE_ERROR */;
                BG_FILETIME_ now = bits_now_ft();
                data_->times.ModificationTime = now;
                if (all_ok) data_->times.TransferCompletionTime = now;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI Cancel() override
    {
        GUID id{};
        std::shared_ptr<NotifyRef> old_notify;
        {
            tt::ScopedLock l(data_->mu);
            if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
            data_->state = BG_JOB_STATE_CANCELLED_;
            id = data_->id;
            old_notify = std::move(data_->notify_iface);
        }
        remove_job_from_manager(id);
        old_notify.reset();
        return S_OK;
    }
    HRESULT WINAPI Complete() override
    {
        GUID id{};
        std::shared_ptr<NotifyRef> old_notify;
        {
            tt::ScopedLock l(data_->mu);
            if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
            data_->state = BG_JOB_STATE_ACKNOWLEDGED_;
            id = data_->id;
            old_notify = std::move(data_->notify_iface);
        }
        remove_job_from_manager(id);
        old_notify.reset();
        return S_OK;
    }
    HRESULT WINAPI GetId(GUID *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        GUID v{};
        { tt::ScopedLock l(data_->mu); v = data_->id; }
        *pVal = v;
        return S_OK;
    }
    HRESULT WINAPI GetType(DWORD *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        DWORD v = 0;
        { tt::ScopedLock l(data_->mu); v = data_->type; }
        *pVal = v;
        return S_OK;
    }
    HRESULT WINAPI GetProgress(BG_JOB_PROGRESS_ *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        BG_JOB_PROGRESS_ pr = {};
        {
            tt::ScopedLock l(data_->mu);
            pr.FilesTotal = (ULONG)data_->files.size();
            for (const auto &f : data_->files) {
                if (f->completed) pr.FilesTransferred++;
                pr.BytesTransferred += f->bytes_transferred;
                if (f->bytes_total == BG_SIZE_UNKNOWN_) pr.BytesTotal = BG_SIZE_UNKNOWN_;
                else if (pr.BytesTotal != BG_SIZE_UNKNOWN_) pr.BytesTotal += f->bytes_total;
            }
        }
        *pVal = pr;
        return S_OK;
    }
    HRESULT WINAPI GetTimes(BG_JOB_TIMES_ *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        BG_JOB_TIMES_ v{};
        { tt::ScopedLock l(data_->mu); v = data_->times; }
        *pVal = v;
        return S_OK;
    }
    HRESULT WINAPI GetState(DWORD *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        DWORD v = 0;
        { tt::ScopedLock l(data_->mu); v = data_->state; }
        *pVal = v;
        return S_OK;
    }
    HRESULT WINAPI GetError(IUnknown **ppError) override
    {
        if (!ppError || !tt_mem_writable(ppError, sizeof(*ppError))) return E_POINTER;
        *ppError = nullptr;
        return BG_E_ERROR_INFORMATION_UNAVAILABLE_;
    }
    HRESULT WINAPI GetOwner(LPWSTR *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        *pVal = nullptr;
        return dup_cotask_u16(u"S-1-5-21-0-0-0-1000", pVal);
    }
    HRESULT WINAPI SetDisplayName(LPCWSTR Val) override
    {
        std::u16string s;
        if (!probe_u16(Val, s)) return E_INVALIDARG;
        GUID id{};
        DWORD ty = 0;
        {
            tt::ScopedLock l(data_->mu);
            if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
            data_->display_name = s;
            id = data_->id; ty = data_->type;
        }
        bits_persist_job(id, ty, s);
        bool term = false;
        {
            tt::ScopedLock l(data_->mu);
            term = is_terminal(data_->state);
        }
        if (term) bits_unpersist_job(id);
        return S_OK;
    }
    HRESULT WINAPI GetDisplayName(LPWSTR *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        *pVal = nullptr;
        std::u16string s;
        { tt::ScopedLock l(data_->mu); s = data_->display_name; }
        return dup_cotask_u16(s, pVal);
    }
    HRESULT WINAPI SetDescription(LPCWSTR Val) override
    {
        std::u16string s;
        if (!probe_u16(Val, s)) return E_INVALIDARG;
        tt::ScopedLock l(data_->mu);
        if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
        data_->description = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI GetDescription(LPWSTR *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        *pVal = nullptr;
        std::u16string s;
        { tt::ScopedLock l(data_->mu); s = data_->description; }
        return dup_cotask_u16(s, pVal);
    }
    HRESULT WINAPI SetPriority(DWORD Val) override
    {
        if (Val > 3u) return E_INVALIDARG;
        tt::ScopedLock l(data_->mu);
        if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
        data_->priority = Val;
        return S_OK;
    }
    HRESULT WINAPI GetPriority(DWORD *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        DWORD v = 0;
        { tt::ScopedLock l(data_->mu); v = data_->priority; }
        *pVal = v;
        return S_OK;
    }
    HRESULT WINAPI SetNotifyFlags(ULONG Val) override
    {
        tt::ScopedLock l(data_->mu);
        if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
        data_->notify_flags = Val;
        return S_OK;
    }
    HRESULT WINAPI GetNotifyFlags(ULONG *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        ULONG v = 0;
        { tt::ScopedLock l(data_->mu); v = data_->notify_flags; }
        *pVal = v;
        return S_OK;
    }
    HRESULT WINAPI SetNotifyInterface(IUnknown *Val) override
    {
        std::shared_ptr<NotifyRef> fresh;
        if (Val) {
            if (!tt_probe_com_iface(Val, 3, true)) return E_INVALIDARG;
            {
                tt::AppCall app;
                Val->AddRef();
            }
            fresh = std::make_shared<NotifyRef>(Val);
        }
        std::shared_ptr<NotifyRef> old;
        bool bad = false;
        {
            tt::ScopedLock l(data_->mu);
            if (is_terminal(data_->state)) {
                bad = true;
            } else {
                old = std::move(data_->notify_iface);
                data_->notify_iface = std::move(fresh);
            }
        }
        if (bad) return BG_E_INVALID_STATE_;
        return S_OK;
    }
    HRESULT WINAPI GetNotifyInterface(IUnknown **pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        std::shared_ptr<NotifyRef> sp;
        {
            tt::ScopedLock l(data_->mu);
            sp = data_->notify_iface;
        }
        IUnknown *ni = sp ? sp->p : nullptr;
        if (ni) {
            tt::AppCall app;
            ni->AddRef();
        }
        *pVal = ni;
        return S_OK;
    }
    HRESULT WINAPI SetMinimumRetryDelay(ULONG Seconds) override
    {
        tt::ScopedLock l(data_->mu);
        if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
        data_->min_retry_delay = Seconds;
        return S_OK;
    }
    HRESULT WINAPI GetMinimumRetryDelay(ULONG *Seconds) override
    {
        if (!Seconds || !tt_mem_writable(Seconds, sizeof(*Seconds))) return E_POINTER;
        ULONG v = 0;
        { tt::ScopedLock l(data_->mu); v = data_->min_retry_delay; }
        *Seconds = v;
        return S_OK;
    }
    HRESULT WINAPI SetNoProgressTimeout(ULONG Seconds) override
    {
        tt::ScopedLock l(data_->mu);
        if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
        data_->no_progress_timeout = Seconds;
        return S_OK;
    }
    HRESULT WINAPI GetNoProgressTimeout(ULONG *Seconds) override
    {
        if (!Seconds || !tt_mem_writable(Seconds, sizeof(*Seconds))) return E_POINTER;
        ULONG v = 0;
        { tt::ScopedLock l(data_->mu); v = data_->no_progress_timeout; }
        *Seconds = v;
        return S_OK;
    }
    HRESULT WINAPI GetErrorCount(ULONG *Errors) override
    {
        if (!Errors || !tt_mem_writable(Errors, sizeof(*Errors))) return E_POINTER;
        *Errors = 0;
        return S_OK;
    }
    HRESULT WINAPI SetProxySettings(DWORD ProxyUsage, const WCHAR *ProxyList, const WCHAR *ProxyBypassList) override
    {
        std::u16string pl, pb;
        if (ProxyList && !probe_u16(ProxyList, pl)) return E_INVALIDARG;
        if (ProxyBypassList && !probe_u16(ProxyBypassList, pb)) return E_INVALIDARG;
        tt::ScopedLock l(data_->mu);
        if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
        data_->proxy_usage = ProxyUsage;
        data_->proxy_list = std::move(pl);
        data_->proxy_bypass = std::move(pb);
        return S_OK;
    }
    HRESULT WINAPI GetProxySettings(DWORD *pProxyUsage, LPWSTR *pProxyList, LPWSTR *pProxyBypassList) override
    {
        if (!pProxyUsage || !tt_mem_writable(pProxyUsage, sizeof(*pProxyUsage))) return E_POINTER;
        if (pProxyList && !tt_mem_writable(pProxyList, sizeof(*pProxyList))) return E_POINTER;
        if (pProxyBypassList && !tt_mem_writable(pProxyBypassList, sizeof(*pProxyBypassList))) return E_POINTER;
        DWORD u = 0; std::u16string pl, pb;
        { tt::ScopedLock l(data_->mu); u = data_->proxy_usage; pl = data_->proxy_list; pb = data_->proxy_bypass; }
        *pProxyUsage = u;
        if (pProxyList) { *pProxyList = nullptr; if (!pl.empty()) { HRESULT hr = dup_cotask_u16(pl, pProxyList); if (hr < 0) return hr; } }
        if (pProxyBypassList) { *pProxyBypassList = nullptr; if (!pb.empty()) { HRESULT hr = dup_cotask_u16(pb, pProxyBypassList); if (hr < 0) return hr; } }
        return S_OK;
    }
    HRESULT WINAPI TakeOwnership() override { return S_OK; }

    /* IBackgroundCopyJob2 */
    HRESULT WINAPI SetNotifyCmdLine(LPCWSTR prog, LPCWSTR params) override
    {
        std::u16string p, a;
        if (prog && !probe_u16(prog, p)) return E_INVALIDARG;
        if (params && !probe_u16(params, a)) return E_INVALIDARG;
        tt::ScopedLock l(data_->mu);
        if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
        data_->notify_prog = std::move(p);
        data_->notify_params = std::move(a);
        return S_OK;
    }
    HRESULT WINAPI GetNotifyCmdLine(LPWSTR *prog, LPWSTR *params) override
    {
        if (prog && !tt_mem_writable(prog, sizeof(*prog))) return E_POINTER;
        if (params && !tt_mem_writable(params, sizeof(*params))) return E_POINTER;
        std::u16string p, a;
        { tt::ScopedLock l(data_->mu); p = data_->notify_prog; a = data_->notify_params; }
        if (prog) { *prog = nullptr; if (!p.empty()) { HRESULT hr = dup_cotask_u16(p, prog); if (hr < 0) return hr; } }
        if (params) { *params = nullptr; if (!a.empty()) { HRESULT hr = dup_cotask_u16(a, params); if (hr < 0) return hr; } }
        return S_OK;
    }
    HRESULT WINAPI GetReplyProgress(BG_JOB_REPLY_PROGRESS_ *progress) override
    {
        if (!progress || !tt_mem_writable(progress, sizeof(*progress))) return E_POINTER;
        progress->BytesTotal = 0; progress->BytesTransferred = 0;
        return S_OK;
    }
    HRESULT WINAPI GetReplyData(BYTE **pBuffer, uint64_t *pLength) override
    {
        if (!pBuffer || !pLength || !tt_mem_writable(pBuffer, sizeof(*pBuffer)) || !tt_mem_writable(pLength, sizeof(*pLength))) return E_POINTER;
        *pBuffer = nullptr; *pLength = 0;
        return BG_E_INVALID_STATE_;
    }
    HRESULT WINAPI SetReplyFileName(LPCWSTR filename) override
    {
        std::u16string f;
        if (filename && !probe_u16(filename, f)) return E_INVALIDARG;
        tt::ScopedLock l(data_->mu);
        data_->reply_file = std::move(f);
        return S_OK;
    }
    HRESULT WINAPI GetReplyFileName(LPWSTR *pFilename) override
    {
        if (!pFilename || !tt_mem_writable(pFilename, sizeof(*pFilename))) return E_POINTER;
        *pFilename = nullptr;
        std::u16string f;
        { tt::ScopedLock l(data_->mu); f = data_->reply_file; }
        return f.empty() ? S_OK : dup_cotask_u16(f, pFilename);
    }
    HRESULT WINAPI SetCredentials(void *) override { return S_OK; }
    HRESULT WINAPI RemoveCredentials(DWORD, DWORD) override { return S_OK; }

    /* IBackgroundCopyJob3 */
    HRESULT WINAPI ReplaceRemotePrefix(LPCWSTR OldPrefix, LPCWSTR NewPrefix) override
    {
        std::u16string o, n;
        if (!probe_u16(OldPrefix, o) || !probe_u16(NewPrefix, n)) return E_INVALIDARG;
        tt::ScopedLock l(data_->mu);
        if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
        for (auto &f : data_->files) {
            if (f->remote_url.size() >= o.size() && f->remote_url.compare(0, o.size(), o) == 0)
                f->remote_url = n + f->remote_url.substr(o.size());
        }
        return S_OK;
    }
    HRESULT WINAPI AddFileWithRanges(LPCWSTR RemoteUrl, LPCWSTR LocalName, DWORD, BG_FILE_RANGE_ *) override
    {
        return AddFile(RemoteUrl, LocalName);
    }
    HRESULT WINAPI SetFileACLFlags(DWORD Flags) override
    {
        tt::ScopedLock l(data_->mu);
        if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
        data_->acl_flags = Flags;
        return S_OK;
    }
    HRESULT WINAPI GetFileACLFlags(DWORD *Flags) override
    {
        if (!Flags || !tt_mem_writable(Flags, sizeof(*Flags))) return E_POINTER;
        DWORD v = 0;
        { tt::ScopedLock l(data_->mu); v = data_->acl_flags; }
        *Flags = v;
        return S_OK;
    }

    /* IBackgroundCopyJob4 */
    HRESULT WINAPI SetPeerCachingFlags(DWORD flags) override
    {
        if (flags & ~0x7u) return E_INVALIDARG;
        tt::ScopedLock l(data_->mu);
        if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
        data_->peer_caching_flags = flags;
        data_->times.ModificationTime = bits_now_ft();
        return S_OK;
    }
    HRESULT WINAPI GetPeerCachingFlags(DWORD *flags) override
    {
        if (!flags || !tt_mem_writable(flags, sizeof(*flags))) return E_POINTER;
        DWORD v = 0;
        { tt::ScopedLock l(data_->mu); v = data_->peer_caching_flags; }
        *flags = v;
        return S_OK;
    }
    HRESULT WINAPI GetOwnerIntegrityLevel(ULONG *level) override
    {
        if (!level || !tt_mem_writable(level, sizeof(*level))) return E_POINTER;
        *level = 0x2000u; /* SECURITY_MANDATORY_MEDIUM_RID */
        return S_OK;
    }
    HRESULT WINAPI GetOwnerElevationState(BOOL *elevated) override
    {
        if (!elevated || !tt_mem_writable(elevated, sizeof(*elevated))) return E_POINTER;
        *elevated = FALSE;
        return S_OK;
    }
    HRESULT WINAPI SetMaximumDownloadTime(ULONG timeout) override
    {
        tt::ScopedLock l(data_->mu);
        if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
        data_->max_download_time = timeout;
        data_->times.ModificationTime = bits_now_ft();
        return S_OK;
    }
    HRESULT WINAPI GetMaximumDownloadTime(ULONG *timeout) override
    {
        if (!timeout || !tt_mem_writable(timeout, sizeof(*timeout))) return E_POINTER;
        ULONG v = 0;
        { tt::ScopedLock l(data_->mu); v = data_->max_download_time; }
        *timeout = v;
        return S_OK;
    }

    /* IBackgroundCopyJob5 */
    HRESULT WINAPI SetProperty(DWORD id, BITS_JOB_PROPERTY_VALUE_ value) override
    {
        tt::ScopedLock l(data_->mu);
        if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
        switch (id) {
        case 1:  data_->cost_flags = value.Dword; break;
        case 2:  data_->notification_clsid = value.ClsID; break;
        case 3:  data_->dynamic_content = value.Enable ? TRUE : FALSE; break;
        case 4:  data_->high_performance = value.Enable ? TRUE : FALSE; break;
        case 5:  data_->max_download_size = value.Uint64; break;
        case 7:  data_->use_stored_credentials = value.Target; break;
        case 9:  data_->min_notification_interval_ms = value.Dword; break;
        case 10: data_->on_demand_mode = value.Enable ? TRUE : FALSE; break;
        default: return E_INVALIDARG;
        }
        data_->times.ModificationTime = bits_now_ft();
        return S_OK;
    }
    HRESULT WINAPI GetProperty(DWORD id, BITS_JOB_PROPERTY_VALUE_ *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        BITS_JOB_PROPERTY_VALUE_ out = {};
        {
            tt::ScopedLock l(data_->mu);
            switch (id) {
            case 1:  out.Dword = data_->cost_flags; break;
            case 2:  out.ClsID = data_->notification_clsid; break;
            case 3:  out.Enable = data_->dynamic_content; break;
            case 4:  out.Enable = data_->high_performance; break;
            case 5:  out.Uint64 = data_->max_download_size; break;
            case 7:  out.Target = data_->use_stored_credentials; break;
            case 9:  out.Dword = data_->min_notification_interval_ms; break;
            case 10: out.Enable = data_->on_demand_mode; break;
            default: *value = out; return E_INVALIDARG;
            }
        }
        *value = out;
        return S_OK;
    }
};

class EnumBackgroundCopyJobsImpl final : public tt::Com<EnumBackgroundCopyJobsImpl, IEnumBackgroundCopyJobs_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::shared_ptr<JobData>> items_;
    size_t pos_ = 0;
public:
    explicit EnumBackgroundCopyJobsImpl(std::vector<std::shared_ptr<JobData>> items = {}, size_t pos = 0)
        : items_(std::move(items)), pos_(pos) {}
    ~EnumBackgroundCopyJobsImpl() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        return qi(*p, out, { &IID_IEnumBackgroundCopyJobs_ });
    }
    HRESULT WINAPI Next(ULONG celt, IBackgroundCopyJob_ **rgelt, ULONG *pceltFetched) override
    {
        if (celt != 1 && !pceltFetched) return E_INVALIDARG;
        if (pceltFetched && !tt_mem_writable(pceltFetched, sizeof(*pceltFetched))) return E_POINTER;
        if (celt > 0) {
            size_t rbytes = 0;
            if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(*rgelt), &rbytes) || !tt_mem_writable(rgelt, rbytes))
                return E_POINTER;
        }
        std::vector<std::shared_ptr<JobData>> batch;
        {
            tt::ScopedLock l(mu_);
            size_t avail = pos_ < items_.size() ? items_.size() - pos_ : 0;
            size_t take = std::min<size_t>(celt, avail);
            batch.reserve(take);
            for (size_t i = 0; i < take; i++) batch.push_back(items_[pos_++]);
        }
        ULONG fetched = 0;
        for (size_t i = 0; i < batch.size(); i++) {
            auto *j = new (std::nothrow) BackgroundCopyJobImpl(batch[i]);
            if (!j) {
                for (ULONG k = 0; k < fetched; k++) { rgelt[k]->Release(); rgelt[k] = nullptr; }
                if (pceltFetched) *pceltFetched = 0;
                return E_OUTOFMEMORY;
            }
            rgelt[fetched++] = j;
        }
        if (pceltFetched) *pceltFetched = fetched;
        return fetched == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        tt::ScopedLock l(mu_);
        if ((uint64_t)pos_ + (uint64_t)celt > (uint64_t)items_.size()) {
            pos_ = items_.size();
            return S_FALSE;
        }
        pos_ += (size_t)celt;
        return S_OK;
    }
    HRESULT WINAPI Reset() override
    {
        tt::ScopedLock l(mu_);
        pos_ = 0;
        return S_OK;
    }
    HRESULT WINAPI Clone(IEnumBackgroundCopyJobs_ **ppenum) override
    {
        if (!ppenum || !tt_mem_writable(ppenum, sizeof(*ppenum))) return E_POINTER;
        size_t p = 0;
        { tt::ScopedLock l(mu_); p = pos_; }
        *ppenum = new (std::nothrow) EnumBackgroundCopyJobsImpl(items_, p);
        return *ppenum ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetCount(ULONG *puCount) override
    {
        if (!puCount || !tt_mem_writable(puCount, sizeof(*puCount))) return E_POINTER;
        *puCount = (ULONG)items_.size();
        return S_OK;
    }
};

static std::vector<std::shared_ptr<JobData>> snapshot_all_jobs()
{
    std::vector<std::shared_ptr<JobData>> snap;
    {
        tt::ScopedLock l(g_jobs_lock);
        snap = g_jobs;
    }
    /* Include jobs created in other processes within the same prefix (qmgr:test_globalness). */
    std::string dir = bits_store_dir();
    if (!dir.empty()) {
        DIR *d = opendir(dir.c_str());
        if (d) {
            while (struct dirent *de = readdir(d)) {
                std::string fn = de->d_name;
                if (fn.size() != 40 || fn.compare(36, 4, ".job") != 0) continue;
                GUID id{};
                if (!tt_guid_parse_a(fn.c_str(), 36, &id, TT_GUID_BARE_ONLY)) continue;
                bool known = false;
                for (const auto &j : snap) if (j->id == id) { known = true; break; }
                if (known) continue;
                std::string full = dir + "/" + fn;
                int fd = open(full.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
                if (fd < 0) continue;
                struct stat st{};
                if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
                    close(fd);
                    continue;
                }
                char buf[4096];
                ssize_t nr = tt_read_some_fd(fd, buf, sizeof(buf) - 1);
                close(fd);
                if (nr <= 0) continue;
                buf[nr] = 0;
                std::string content(buf, (size_t)nr);
                size_t nl = content.find('\n');
                DWORD ty = 0;
                std::string nm;
                if (nl != std::string::npos) {
                    std::string ty_s = content.substr(0, nl);
                    char *ep = nullptr;
                    unsigned long v = strtoul(ty_s.c_str(), &ep, 10);
                    if (ty_s.empty() || !ep || *ep != '\0' || v > 2ul) continue;
                    ty = (DWORD)v;
                    nm = content.substr(nl + 1);
                } else {
                    nm = content;
                }
                auto jd = std::make_shared<JobData>();
                jd->id = id;
                jd->type = ty;
                jd->display_name = tt_utf8_to_u16(nm);
                snap.push_back(std::move(jd));
            }
            closedir(d);
        }
    }
    return snap;
}

class BackgroundCopyManagerImpl final : public tt::Com<BackgroundCopyManagerImpl, IBackgroundCopyManager_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        if (*p == orpc::IID_TitaniaInprocProxy) { *out = nullptr; return E_INVALIDARG; }   /* a service's proxy refuses CoAllowSetForegroundWindow (sweep183 q1440.front.*) */
        return qi(*p, out, { &IID_IBackgroundCopyManager_ });
    }
    HRESULT WINAPI CreateJob(LPCWSTR DisplayName, DWORD Type, GUID *pJobId, IBackgroundCopyJob_ **ppJob) override
    {
        if (!DisplayName || !pJobId || !ppJob) return E_INVALIDARG;
        if (!tt_mem_writable(pJobId, sizeof(*pJobId)) || !tt_mem_writable(ppJob, sizeof(*ppJob))) return E_POINTER;
        *ppJob = nullptr;
        if (Type > 2u) return E_INVALIDARG;
        std::u16string name;
        if (!probe_u16(DisplayName, name)) return E_INVALIDARG;

        auto jd = std::make_shared<JobData>();
        if (!tt_getrandom_full(&jd->id, sizeof(jd->id), 0)) {
            static uint32_t seq = 1;
            jd->id.d1 = __atomic_fetch_add(&seq, 1, __ATOMIC_RELAXED);
            jd->id.d2 = (WORD)getpid();
        }
        jd->id.d3 = (WORD)((jd->id.d3 & 0x0FFFu) | 0x4000u);
        jd->id.d4[0] = (BYTE)((jd->id.d4[0] & 0x3Fu) | 0x80u);
        jd->type = Type;
        jd->display_name = name;
        jd->times.CreationTime = bits_now_ft();
        jd->times.ModificationTime = jd->times.CreationTime;

        auto *job = new (std::nothrow) BackgroundCopyJobImpl(jd);
        if (!job) return E_OUTOFMEMORY;
        {
            tt::ScopedLock l(g_jobs_lock);
            g_jobs.push_back(jd);
        }
        bits_persist_job(jd->id, Type, name);
        *pJobId = jd->id;
        *ppJob = job;
        return S_OK;
    }
    HRESULT WINAPI GetJob(const GUID &jobID, IBackgroundCopyJob_ **ppJob) override
    {
        if (!ppJob || !tt_mem_writable(ppJob, sizeof(*ppJob))) return E_POINTER;
        *ppJob = nullptr;
        const GUID *p = tt_refiid_ptr(jobID);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        GUID want = *p;
        for (const auto &jd : snapshot_all_jobs()) {
            if (jd->id == want) {
                *ppJob = new (std::nothrow) BackgroundCopyJobImpl(jd);
                return *ppJob ? S_OK : E_OUTOFMEMORY;
            }
        }
        return BG_E_NOT_FOUND_;
    }
    HRESULT WINAPI EnumJobs(DWORD dwFlags, IEnumBackgroundCopyJobs_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(*ppEnum))) return E_POINTER;
        *ppEnum = nullptr;
        if (dwFlags & ~1u /* BG_JOB_ENUM_ALL_USERS */) return E_INVALIDARG;
        *ppEnum = new (std::nothrow) EnumBackgroundCopyJobsImpl(snapshot_all_jobs());
        return *ppEnum ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetErrorDescription(HRESULT hResult, DWORD LanguageId, LPWSTR *pErrorDescription) override
    {
        (void)LanguageId;
        if (!pErrorDescription || !tt_mem_writable(pErrorDescription, sizeof(*pErrorDescription))) return E_POINTER;
        *pErrorDescription = nullptr;
        const char16_t *msg = u"Background Intelligent Transfer Service error.";
        if (hResult == BG_E_NOT_FOUND_) msg = u"The requested job was not found.";
        else if (hResult == BG_E_EMPTY_) msg = u"There are currently no files in the job.";
        else if (hResult == BG_E_INVALID_STATE_) msg = u"The requested action is not allowed in the current job state.";
        return dup_cotask_u16(msg, pErrorDescription);
    }
};

static HRESULT create_bits_manager(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    auto *m = new (std::nothrow) BackgroundCopyManagerImpl();
    if (!m) return E_OUTOFMEMORY;
    HRESULT hr = m->QueryInterface(iid, out);
    m->Release();
    return hr;
}

static void report_status(DWORD state, DWORD exit_code, DWORD wait_hint)
{
    auto set_stat = api<BOOL (WINAPI *)(void *, const DWORD *)>("advapi32", "SetServiceStatus");
    void *h = __atomic_load_n(&g_svc_status, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_svc_state, state, __ATOMIC_RELEASE);
    DWORD accepted = (state == 4 /* SERVICE_RUNNING */)
                   ? (1u /* STOP */ | 4u /* SHUTDOWN */)
                   : 0u;
    DWORD st[7] = { 0x20u, state, accepted, exit_code, 0u, 0u, wait_hint };
    if (set_stat && h) set_stat(h, st);
}

static WINAPI DWORD svc_ctrl(DWORD ctrl, DWORD, void *, void *)
{
    if (ctrl == 1 /* SERVICE_CONTROL_STOP */ || ctrl == 5 /* SERVICE_CONTROL_SHUTDOWN */) {
        report_status(3 /* SERVICE_STOP_PENDING */, 0, 0);
        HANDLE ev = __atomic_load_n(&g_stop_event, __ATOMIC_ACQUIRE);
        auto set_ev = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent");
        if (set_ev && ev) set_ev(ev);
        return 0; /* NO_ERROR */
    }
    if (ctrl == 4 /* SERVICE_CONTROL_INTERROGATE */) {
        report_status(__atomic_load_n(&g_svc_state, __ATOMIC_ACQUIRE), 0, 0);
        return 0;
    }
    return 120; /* ERROR_CALL_NOT_IMPLEMENTED */
}

} // namespace tt_qmgr

static WINAPI void tt_qmgr_ServiceMain(DWORD argc, LPWSTR *argv)
{
    const WCHAR *name = (const WCHAR *)u"BITS";
    if (argc) {
        size_t n = 0;
        if (!argv || !tt_mem_readable(argv, sizeof(*argv)) || !argv[0] || !tt_safe_cwcsnlen(argv[0], 256, &n) || !n)
            return;
        name = argv[0];
    }
    auto reg_ctrl = tt_qmgr::api<void *(WINAPI *)(const WCHAR *, DWORD (WINAPI *)(DWORD, DWORD, void *, void *), void *)>(
        "advapi32", "RegisterServiceCtrlHandlerExW");
    void *h = reg_ctrl ? reg_ctrl(name, tt_qmgr::svc_ctrl, nullptr) : nullptr;
    if (!h) return; /* Not started by the SCM */
    __atomic_store_n(&tt_qmgr::g_svc_status, h, __ATOMIC_RELEASE);
    tt_qmgr::report_status(2 /* SERVICE_START_PENDING */, 0, 3000);

    auto create_ev = tt_qmgr::api<HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *)>("kernel32", "CreateEventW");
    auto wait_one = tt_qmgr::api<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject");
    auto close_h = tt_qmgr::api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    HANDLE ev = create_ev ? create_ev(nullptr, TRUE, FALSE, nullptr) : nullptr;
    if (!ev) {
        tt_qmgr::report_status(1 /* SERVICE_STOPPED */, tt_get_last_error(), 0);
        return;
    }
    __atomic_store_n(&tt_qmgr::g_stop_event, ev, __ATOMIC_RELEASE);
    tt_qmgr::report_status(4 /* SERVICE_RUNNING */, 0, 0);

    if (wait_one) wait_one(ev, 0xFFFFFFFFu /* INFINITE */);

    __atomic_store_n(&tt_qmgr::g_stop_event, nullptr, __ATOMIC_RELEASE);
    if (close_h) close_h(ev);
    tt_qmgr::report_status(1 /* SERVICE_STOPPED */, 0, 0);
}

TT_COM_CLASS(BackgroundCopyManager,    tt_qmgr::CLSID_BackgroundCopyManager_,    tt_qmgr::create_bits_manager)
TT_COM_CLASS(BackgroundCopyManager1_5, tt_qmgr::CLSID_BackgroundCopyManager1_5_, tt_qmgr::create_bits_manager)
TT_COM_CLASS(BackgroundCopyManager2_0, tt_qmgr::CLSID_BackgroundCopyManager2_0_, tt_qmgr::create_bits_manager)
TT_COM_CLASS(BackgroundCopyManager2_5, tt_qmgr::CLSID_BackgroundCopyManager2_5_, tt_qmgr::create_bits_manager)
TT_COM_CLASS(BackgroundCopyManager3_0, tt_qmgr::CLSID_BackgroundCopyManager3_0_, tt_qmgr::create_bits_manager)

/* Win11 26100 qmgr.dll exports ServiceMain only (BITS svchost service). */
TT_EXPORTS("qmgr", qmgr,
    { "ServiceMain",         (void *)tt_qmgr_ServiceMain })
