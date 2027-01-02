/*
 * qmgr.dll: Background Intelligent Transfer Service (BITS) svchost service entry point
 * and COM BackgroundCopyManager (CLSID_BackgroundCopyManager / 1.5 / 2.0 / 2.5 / 3.0).
 *
 * Exports ServiceMain only (Win11 26100 qmgr.dll is a 64-bit svchost service DLL).
 * BackgroundCopyManager is registered via TT_COM_CLASS (also activated via CLSCTX_LOCAL_SERVER).
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "com.h"
#include "fingerprint.h"
#include "http.h"
#include "orpc.h"
#include "util/ascii.h"
#include "util/boot_id.h"
#include "util/call_refs.h"
#include "util/close_error.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/crc32.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/file_url.h"
#include "util/filetime.h"
#include "util/flock_ns.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/host_io.h"
#include "util/keep_errno.h"
#include "util/try_alloc.h"
#include "util/guid.h"
#include "util/io_threads.h"
#include "util/random.h"
#include "util/str_conv.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include "util/wipe.h"
#include "util/copy_over.h"
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <memory>
#include <new>
#include <string>
#include <string_view>
#include <vector>
extern __thread bool tt_spawn_no_job;   /* spawn.cpp */
extern void tt_com_mta_usage(int d);             /* misc.cpp */
extern void tt_com_mta_retire_drop(bool drain_now);
extern void tt_com_mta_drain_retired(void);

namespace tt_qmgr {

using tt::IUnknown;

static constexpr HRESULT BG_E_NOT_FOUND_                     = (HRESULT)0x80200001;
static constexpr HRESULT BG_E_INVALID_STATE_                 = (HRESULT)0x80200002;
static constexpr HRESULT BG_E_EMPTY_                         = (HRESULT)0x80200003;
static constexpr HRESULT BG_E_ERROR_INFORMATION_UNAVAILABLE_ = (HRESULT)0x8020000F;
static constexpr HRESULT BG_E_FILE_NOT_AVAILABLE_             = (HRESULT)0x80200004;
static constexpr HRESULT BG_E_PROTOCOL_NOT_AVAILABLE_         = (HRESULT)0x80200005;
static constexpr HRESULT BG_E_MISSING_FILE_SIZE_              = (HRESULT)0x80200011;
static constexpr HRESULT BG_E_INSUFFICIENT_HTTP_SUPPORT_      = (HRESULT)0x80200012;
static constexpr HRESULT BG_E_INSUFFICIENT_RANGE_SUPPORT_     = (HRESULT)0x80200013;
static constexpr HRESULT BG_S_PARTIAL_COMPLETE_               = 0x00200017;
static constexpr HRESULT BG_E_PROXY_LIST_TOO_LARGE_           = (HRESULT)0x80200018;
static constexpr HRESULT BG_E_PROXY_BYPASS_LIST_TOO_LARGE_    = (HRESULT)0x80200019;
static constexpr HRESULT BG_E_INVALID_SERVER_RESPONSE_        = (HRESULT)0x8020001B;
static constexpr HRESULT BG_E_TOO_LARGE_                      = (HRESULT)0x80200020;
static constexpr HRESULT BG_E_STRING_TOO_LONG_                = (HRESULT)0x80200021;
static constexpr HRESULT BG_E_USERNAME_TOO_LARGE_             = (HRESULT)0x80200025;
static constexpr HRESULT BG_E_PASSWORD_TOO_LARGE_             = (HRESULT)0x80200026;
static constexpr HRESULT BG_E_INVALID_AUTH_TARGET_            = (HRESULT)0x80200027;
static constexpr HRESULT BG_E_INVALID_AUTH_SCHEME_            = (HRESULT)0x80200028;
static constexpr HRESULT BG_E_INVALID_RANGE_                  = (HRESULT)0x8020002B;
static constexpr HRESULT BG_E_OVERLAPPING_RANGES_             = (HRESULT)0x8020002C;
static constexpr HRESULT BG_E_INVALID_PROXY_INFO_             = (HRESULT)0x8020003F;
static constexpr HRESULT BG_E_TOO_MANY_RANGES_IN_FILE_        = (HRESULT)0x80200052;
static constexpr HRESULT BG_E_MAXDOWNLOAD_TIMEOUT_             = (HRESULT)0x80200054;
static constexpr HRESULT BG_E_MAX_DOWNLOAD_SIZE_LIMIT_REACHED_ = (HRESULT)0x80200064;
static constexpr HRESULT BG_E_HTTP_ERROR_0_                    = (HRESULT)0x80190000;   /* + the status */
static constexpr uint64_t BG_SIZE_UNKNOWN_                   = ~(uint64_t)0;
static constexpr uint64_t BG_LENGTH_TO_EOF_                  = ~(uint64_t)0;
static constexpr DWORD BG_ERROR_CONTEXT_LOCAL_FILE_  = 4;
static constexpr DWORD BG_ERROR_CONTEXT_REMOTE_FILE_ = 5;

static constexpr DWORD BG_JOB_STATE_QUEUED_       = 0;
static constexpr DWORD BG_JOB_STATE_CONNECTING_   = 1;
static constexpr DWORD BG_JOB_STATE_TRANSFERRING_ = 2;
static constexpr DWORD BG_JOB_STATE_SUSPENDED_    = 3;
static constexpr DWORD BG_JOB_STATE_ERROR_        = 4;
static constexpr DWORD BG_JOB_STATE_TRANSIENT_ERROR_ = 5;
static constexpr DWORD BG_JOB_STATE_TRANSFERRED_  = 6;
static constexpr DWORD BG_JOB_STATE_ACKNOWLEDGED_ = 7;
static constexpr DWORD BG_JOB_STATE_CANCELLED_    = 8;

static constexpr DWORD BG_JOB_PRIORITY_NORMAL_    = 2;
static constexpr DWORD BG_NOTIFY_JOB_TRANSFERRED_ = 0x0001;
static constexpr DWORD BG_NOTIFY_JOB_ERROR_       = 0x0002;
static constexpr DWORD BG_NOTIFY_DISABLE_         = 0x0004;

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
TT_GUID(IID_IBackgroundCopyError_,       0x19C613A0, 0xFCB8, 0x4F28, 0x81, 0xAE, 0x89, 0x7C, 0x3D, 0x07, 0x8F, 0x81);
TT_GUID(IID_IBackgroundCopyCallback_,    0x97EA99C7, 0x0186, 0x4AD4, 0x8D, 0xF9, 0xC5, 0xB4, 0xE0, 0xED, 0x6B, 0x22);
TT_GUID(IID_IContextCallback_,           0x000001DA, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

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

struct BG_AUTH_CREDENTIALS_ {
    DWORD Target;   /* 1: server, 2: proxy */
    DWORD Scheme;   /* 1: Basic, 2: Digest, 3: NTLM, 4: Negotiate, 5: Passport */
    LPCWSTR UserName, Password;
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

struct IBackgroundCopyError_ : IUnknown {
    virtual HRESULT WINAPI GetError(DWORD *pContext, HRESULT *pCode) = 0;
    virtual HRESULT WINAPI GetFile(IBackgroundCopyFile_ **pVal) = 0;
    virtual HRESULT WINAPI GetErrorDescription(DWORD LanguageId, LPWSTR *pErrorDescription) = 0;
    virtual HRESULT WINAPI GetErrorContextDescription(DWORD LanguageId, LPWSTR *pContextDescription) = 0;
    virtual HRESULT WINAPI GetProtocol(LPWSTR *pProtocol) = 0;
};

struct IBackgroundCopyCallback_ : IUnknown {   /* the program's */
    virtual HRESULT WINAPI JobTransferred(IBackgroundCopyJob_ *pJob) = 0;
    virtual HRESULT WINAPI JobError(IBackgroundCopyJob_ *pJob, IBackgroundCopyError_ *pError) = 0;
    virtual HRESULT WINAPI JobModification(IBackgroundCopyJob_ *pJob, DWORD dwReserved) = 0;
};

struct IContextCallback_ : IUnknown {
    virtual HRESULT WINAPI ContextCallback(HRESULT (WINAPI *cb)(void *), void *param, const GUID *iid, int method, IUnknown *unk) = 0;
};

struct IBackgroundCopyJob2_ : IBackgroundCopyJob_ {
    virtual HRESULT WINAPI SetNotifyCmdLine(LPCWSTR prog, LPCWSTR params) = 0;
    virtual HRESULT WINAPI GetNotifyCmdLine(LPWSTR *prog, LPWSTR *params) = 0;
    virtual HRESULT WINAPI GetReplyProgress(BG_JOB_REPLY_PROGRESS_ *progress) = 0;
    virtual HRESULT WINAPI GetReplyData(BYTE **pBuffer, uint64_t *pLength) = 0;
    virtual HRESULT WINAPI SetReplyFileName(LPCWSTR filename) = 0;
    virtual HRESULT WINAPI GetReplyFileName(LPWSTR *pFilename) = 0;
    virtual HRESULT WINAPI SetCredentials(BG_AUTH_CREDENTIALS_ *cred) = 0;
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

#define QMGR_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })

static bool probe_u16(LPCWSTR s, std::u16string &out)
{
    return tt_peek_guest_wstr(s, out);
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

struct JobData;
static bool bits_persist_job_data(JobData &job, bool claim_owner = false);
static bool bits_read_job_file(const std::string &full, const GUID &id, JobData &out, bool *owner_dead,
                               bool *missing_out = nullptr);
static void bits_copy_loaded_locked(JobData &dst, const JobData &src);

static bool bits_lock_store(const std::string &dir, tt::ScopedFlockFd &fl)
{
    std::string lp = dir + "/.lock";
    int fd;
    do fd = open(lp.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    fl.reset(fd);
    return fl.lock_for(LOCK_EX, 5000) == 0;
}

static bool bits_pid_alive(uint32_t opid)
{
    if (opid == 0 || opid > 0x7FFFFFFFu) return false;
    if (opid == (uint32_t)getpid()) return true;
    if (kill((pid_t)opid, 0) != 0 && errno != EPERM) return false;
    char path[64], buf[512];
    snprintf(path, sizeof(path), "/proc/%u/stat", opid);
    int fd;
    do fd = open(path, O_RDONLY | O_CLOEXEC);
    while (fd < 0 && errno == EINTR);
    if (fd < 0) return errno == EACCES || errno == EPERM;
    ssize_t n;
    do n = read(fd, buf, sizeof(buf) - 1); while (n < 0 && errno == EINTR);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    const char *rp = strrchr(buf, ')');
    if (!rp || rp[1] != ' ' || !rp[2]) return false;
    return rp[2] != 'Z' && rp[2] != 'X';
}

static void bits_sync_dir(const std::string &dir)
{
    int dfd;
    do dfd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    while (dfd < 0 && errno == EINTR);
    if (dfd >= 0) {
        (void)tt_fd_sync(dfd, false);
        close(dfd);
    }
}

static bool bits_unpersist_job(const GUID &id)
{
    std::string dir = bits_store_dir();
    if (dir.empty()) return true;
    tt::ScopedFlockFd fl;
    if (!bits_lock_store(dir, fl)) return false;
    std::string final_p = dir + "/" + tt_guid_format_a(id, false, false) + ".job";
    if (unlink(final_p.c_str()) == 0) { bits_sync_dir(dir); return true; }
    return errno == ENOENT;
}

static void cb_call_drain_retired();

struct NotifyRef {
    IUnknown *p = nullptr;
    IContextCallback_ *home = nullptr;   /* the apartment SetNotifyInterface was called in; null: none */
    explicit NotifyRef(IUnknown *x) : p(x)
    {
        QMGR_API("ole32", "CoGetObjectContext", LONG (WINAPI *)(const GUID *, void **))(&IID_IContextCallback_, (void **)&home);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *arg)
    {
        auto *self = static_cast<NotifyRef *>(arg);
        if (!self || tt_unwind_ending) return;
        if (self->home || self->p) {
            tt::UnwindUndo retry(self, destroy, false, true);
            if (IContextCallback_ *h = self->home) {
                self->home = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                h->Release();
            }
            if (IUnknown *u = self->p) {
                self->p = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(u);
            }
            retry.end();
        }
        delete self;
    }
    struct Deleter {
        void operator()(NotifyRef *nr) const noexcept { destroy(nr); }
    };
    ~NotifyRef() = default;
};

struct FileData {
    std::u16string remote_url;
    std::u16string local_name;
    uint64_t bytes_total = BG_SIZE_UNKNOWN_;
    uint64_t bytes_transferred = 0;
    BOOL completed = FALSE;
    std::vector<BG_FILE_RANGE_> ranges;   /* AddFileWithRanges, in the program's order; empty: the whole file */
    std::u16string tmp;                   /* what arrived so far, next to local_name until Complete; "": nothing */
    std::u16string etag, date;            /* the server's version of what is in tmp */
    std::u16string upload_session_id;     /* BITS_POST session id for upload jobs */
};

struct TransferError {
    HRESULT code = S_OK;   /* S_FALSE: the job was stopped */
    DWORD context = 0;     /* BG_ERROR_CONTEXT */
    bool transient = false;
};

struct Credentials {
    DWORD target, scheme;
    std::u16string user, pass;
    ~Credentials() { tt_wipe(user); tt_wipe(pass); }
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
    DWORD cost_flags = 0x80000013u;    /* BITS_COST_STATE_DEFAULT (stored hint; no Linux metered-network policy) */
    GUID notification_clsid = {};
    BOOL dynamic_content = FALSE;
    BOOL high_performance = FALSE;     /* stored scheduling hint */
    uint64_t max_download_size = 0;    /* 0 = unlimited; enforced across download job bytes */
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
    std::u16string reply_tmp;
    uint64_t reply_bytes_total = 0;
    uint64_t reply_bytes_transferred = 0;
    bool reply_ready = false;
    bool reply_auto = false;
    uint32_t owner_pid = (uint32_t)getpid();
    uint64_t rev = 0;           /* monotonic persistence revision across processes */
    bool ever_persisted = false;
    uint64_t disk_ino = 0;      /* last persisted/loaded stat fingerprint */
    int64_t disk_mtime_sec = 0;
    int64_t disk_mtime_nsec = 0;
    uint64_t disk_size = 0;
    BG_JOB_TIMES_ times = {};
    std::vector<std::shared_ptr<FileData>> files;
    std::vector<std::shared_ptr<const Credentials>> credentials;

    uint32_t run = 0;           /* changes when the program stops or starts the job; the waiting worker watches it */
    bool worker = false;        /* there is a thread for this job */
    tt_io_threads busy;         /* in a transfer: tmp and the temporary files are that thread's */
    pthread_cond_t idle = PTHREAD_COND_INITIALIZER;
    void *request = nullptr;    /* the WinHTTP request under way; who takes it out closes it */
    TransferError error;        /* of the states ERROR and TRANSIENT_ERROR */
    std::shared_ptr<FileData> error_file;
    ULONG error_count = 0;
    uint64_t used_100ns = 0;    /* time in the states CONNECTING and TRANSFERRING since Resume */
    uint64_t stuck_since = 0;   /* tt_monotonic_100ns of the first transient error without progress after it; 0: none */

    ~JobData()
    {
        notify_iface.reset();
        pthread_cond_destroy(&idle);
        pthread_mutex_destroy(&mu);
    }
};

static pthread_mutex_t g_jobs_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<std::shared_ptr<JobData>> g_jobs;

static bool bits_append_u32(tt::TryBuf &b, uint32_t v)
{
    uint8_t t[4]; tt_wr32_le(t, v); return b.append(t, 4);
}
static bool bits_append_u64(tt::TryBuf &b, uint64_t v)
{
    uint8_t t[8]; tt_wr64_le(t, v); return b.append(t, 8);
}
static bool bits_append_u16s(tt::TryBuf &b, const std::u16string &s)
{
    std::string u8 = tt_u16_to_utf8(s);
    if (u8.size() > 0xFFFFFFFFu) return false;
    return bits_append_u32(b, (uint32_t)u8.size()) && b.append(u8.data(), u8.size());
}
static bool bits_take_u32(const uint8_t *&p, const uint8_t *end, uint32_t *out)
{
    if ((size_t)(end - p) < 4) return false;
    *out = tt_rd32_le(p); p += 4; return true;
}
static bool bits_take_u64(const uint8_t *&p, const uint8_t *end, uint64_t *out)
{
    if ((size_t)(end - p) < 8) return false;
    *out = tt_rd64_le(p); p += 8; return true;
}
static bool bits_take_u16s(const uint8_t *&p, const uint8_t *end, std::u16string *out)
{
    uint32_t len = 0;
    if (!bits_take_u32(p, end, &len) || (size_t)(end - p) < len) return false;
    *out = tt_utf8_to_u16((const char *)p, len);
    p += len;
    return true;
}
static const std::string &bits_boot_id()
{
    static const std::string id = [] {
        char buf[37] = {};
        return tt_boot_id(buf) ? std::string(buf, 36) : std::string();
    }();
    return id;
}

static bool bits_serialize_job_locked(const JobData &job, tt::TryBuf &buf)
{
    buf = tt::TryBuf();
    const std::string &bid = bits_boot_id();
    uint32_t err_idx = 0xFFFFFFFFu;
    for (size_t i = 0; i < job.files.size(); i++)
        if (job.files[i] == job.error_file) { err_idx = (uint32_t)i; break; }
    bool ok = buf.append("TTBJ", 4) &&
              bits_append_u32(buf, 2u) && /* version */
              bits_append_u32(buf, 0u) && /* crc32 placeholder at offset 8 */
              bits_append_u32(buf, job.owner_pid) &&
              bits_append_u32(buf, (uint32_t)bid.size()) &&
              buf.append(bid.data(), bid.size()) &&
              bits_append_u32(buf, job.type) &&
              bits_append_u32(buf, job.state) &&
              bits_append_u32(buf, job.priority) &&
              bits_append_u32(buf, job.notify_flags) &&
              bits_append_u32(buf, job.min_retry_delay) &&
              bits_append_u32(buf, job.no_progress_timeout) &&
              bits_append_u32(buf, job.proxy_usage) &&
              bits_append_u32(buf, job.acl_flags) &&
              bits_append_u32(buf, job.peer_caching_flags) &&
              bits_append_u32(buf, job.max_download_time) &&
              bits_append_u32(buf, job.cost_flags) &&
              buf.append(&job.notification_clsid, sizeof(GUID)) &&
              bits_append_u32(buf, (uint32_t)job.dynamic_content) &&
              bits_append_u32(buf, (uint32_t)job.high_performance) &&
              bits_append_u64(buf, job.max_download_size) &&
              bits_append_u32(buf, job.use_stored_credentials) &&
              bits_append_u32(buf, job.min_notification_interval_ms) &&
              bits_append_u32(buf, (uint32_t)job.on_demand_mode) &&
              bits_append_u32(buf, job.times.CreationTime.dwLowDateTime) &&
              bits_append_u32(buf, job.times.CreationTime.dwHighDateTime) &&
              bits_append_u32(buf, job.times.ModificationTime.dwLowDateTime) &&
              bits_append_u32(buf, job.times.ModificationTime.dwHighDateTime) &&
              bits_append_u32(buf, job.times.TransferCompletionTime.dwLowDateTime) &&
              bits_append_u32(buf, job.times.TransferCompletionTime.dwHighDateTime) &&
              bits_append_u32(buf, (uint32_t)job.error.code) &&
              bits_append_u32(buf, job.error.context) &&
              bits_append_u32(buf, job.error.transient ? 1u : 0u) &&
              bits_append_u32(buf, job.error_count) &&
              bits_append_u32(buf, err_idx) &&
              bits_append_u64(buf, job.reply_bytes_total) &&
              bits_append_u64(buf, job.reply_bytes_transferred) &&
              bits_append_u32(buf, (job.reply_ready ? 1u : 0u) | (job.reply_auto ? 2u : 0u)) &&
              bits_append_u16s(buf, job.display_name) &&
              bits_append_u16s(buf, job.description) &&
              bits_append_u16s(buf, job.proxy_list) &&
              bits_append_u16s(buf, job.proxy_bypass) &&
              bits_append_u16s(buf, job.notify_prog) &&
              bits_append_u16s(buf, job.notify_params) &&
              bits_append_u16s(buf, job.reply_file) &&
              bits_append_u16s(buf, job.reply_tmp) &&
              (job.files.size() <= 0xFFFFFFFFu) &&
              bits_append_u32(buf, (uint32_t)job.files.size());
    for (size_t i = 0; ok && i < job.files.size(); i++) {
        const auto &f = job.files[i];
        ok = bits_append_u16s(buf, f->remote_url) &&
             bits_append_u16s(buf, f->local_name) &&
             bits_append_u16s(buf, f->tmp) &&
             bits_append_u16s(buf, f->etag) &&
             bits_append_u16s(buf, f->date) &&
             bits_append_u16s(buf, f->upload_session_id) &&
             bits_append_u64(buf, f->bytes_total) &&
             bits_append_u64(buf, f->bytes_transferred) &&
             bits_append_u32(buf, f->completed ? 1u : 0u) &&
             bits_append_u32(buf, (uint32_t)f->ranges.size());
        for (size_t r = 0; ok && r < f->ranges.size(); r++)
            ok = bits_append_u64(buf, f->ranges[r].InitialOffset) && bits_append_u64(buf, f->ranges[r].Length);
    }
    /* Optional trailing revision preserves existing v2 header offsets. */
    if (!ok || !bits_append_u64(buf, job.rev) || buf.size() < 12) return false;
    uint32_t crc = tt_crc32(reinterpret_cast<const uint8_t *>(buf.data()) + 12, buf.size() - 12);
    tt_wr32_le(const_cast<uint8_t *>(reinterpret_cast<const uint8_t *>(buf.data())) + 8, crc);
    return true;
}

static void bits_set_stat_locked(JobData &job, const struct stat &st)
{
    job.disk_ino = (uint64_t)st.st_ino;
    job.disk_mtime_sec = (int64_t)st.st_mtim.tv_sec;
    job.disk_mtime_nsec = (int64_t)st.st_mtim.tv_nsec;
    job.disk_size = (uint64_t)st.st_size;
}

static void bits_merge_meta_locked(JobData &dst, const JobData &src)
{
    dst.priority = src.priority;
    dst.notify_flags = src.notify_flags;
    dst.min_retry_delay = src.min_retry_delay;
    dst.no_progress_timeout = src.no_progress_timeout;
    dst.proxy_usage = src.proxy_usage;
    dst.acl_flags = src.acl_flags;
    dst.peer_caching_flags = src.peer_caching_flags;
    dst.max_download_time = src.max_download_time;
    dst.cost_flags = src.cost_flags;
    dst.notification_clsid = src.notification_clsid;
    dst.dynamic_content = src.dynamic_content;
    dst.high_performance = src.high_performance;
    dst.max_download_size = src.max_download_size;
    dst.use_stored_credentials = src.use_stored_credentials;
    dst.min_notification_interval_ms = src.min_notification_interval_ms;
    dst.on_demand_mode = src.on_demand_mode;
    dst.display_name = src.display_name;
    dst.description = src.description;
    dst.proxy_list = src.proxy_list;
    dst.proxy_bypass = src.proxy_bypass;
    dst.notify_prog = src.notify_prog;
    dst.notify_params = src.notify_params;
    dst.reply_file = src.reply_file;
    dst.times.ModificationTime = src.times.ModificationTime;
}

static void bits_copy_files_deep(JobData &dst, const JobData &src)
{
    dst.files.clear();
    dst.files.reserve(src.files.size());
    dst.error_file.reset();
    for (const auto &sf : src.files) {
        auto cf = tt::try_make_shared<FileData>(*sf);
        if (!cf) break;
        if (sf == src.error_file) dst.error_file = cf;
        dst.files.push_back(std::move(cf));
    }
}

/* Merge cross-process metadata + newly added files / remote_url rewrites without clobbering active transfer state. */
static void bits_merge_from_disk_locked(JobData &dst, const JobData &src, bool keep_dst_transfer)
{
    bits_merge_meta_locked(dst, src);
    if (!keep_dst_transfer) {
        bits_copy_files_deep(dst, src);
        return;
    }
    size_t common = std::min(dst.files.size(), src.files.size());
    for (size_t i = 0; i < common; i++)
        dst.files[i]->remote_url = src.files[i]->remote_url;
    for (size_t i = dst.files.size(); i < src.files.size(); i++) {
        auto cf = tt::try_make_shared<FileData>(*src.files[i]);
        if (!cf) break;
        dst.files.push_back(std::move(cf));
    }
}

static bool bits_write_job_file_locked(const std::string &dir, const GUID &id, const tt::TryBuf &buf,
                                       struct stat *out_st = nullptr)
{
    tt::KeepErrno ke;
    std::string final_p = dir + "/" + tt_guid_format_a(id, false, false) + ".job";
    if (!tt_write_file_atomic(final_p.c_str(), buf.data(), buf.size(), 0600, true))
        return false;
    if (out_st) {
        if (lstat(final_p.c_str(), out_st) != 0) memset(out_st, 0, sizeof(*out_st));
    }
    return true;
}

static bool bits_persist_job_data(JobData &job, bool claim_owner)
{
    std::string dir = bits_store_dir();
    if (dir.empty()) return true;
    tt::ScopedFlockFd fl;
    if (!bits_lock_store(dir, fl)) return false;
    GUID id{};
    bool terminal = false;
    {
        tt::SysvScopedLock l(job.mu);
        id = job.id;
        terminal = is_terminal(job.state);
    }
    std::string final_p = dir + "/" + tt_guid_format_a(id, false, false) + ".job";
    if (terminal) {
        if (unlink(final_p.c_str()) == 0) { bits_sync_dir(dir); return true; }
        return errno == ENOENT;
    }
    JobData disk;
    bool disk_owner_dead = false, disk_missing = false;
    bool has_disk = bits_read_job_file(final_p, id, disk, &disk_owner_dead, &disk_missing);
    tt::TryBuf buf;
    JobData staged;
    uint64_t next_rev = 0;
    bool merged_disk = false;
    {
        tt::SysvScopedLock l(job.mu);
        if (is_terminal(job.state)) {
            terminal = true;
        } else if (!has_disk && disk_missing && job.ever_persisted) {
            job.state = BG_JOB_STATE_CANCELLED_;
            return false;
        } else {
            bits_copy_loaded_locked(staged, job);
            staged.id = job.id;
            if (has_disk && disk.rev > staged.rev) {
                bits_merge_from_disk_locked(staged, disk, job.worker);
                merged_disk = true;
            }
            const uint32_t my_pid = (uint32_t)getpid();
            if (claim_owner || (staged.owner_pid != my_pid && !bits_pid_alive(staged.owner_pid)))
                staged.owner_pid = my_pid;
            next_rev = std::max<uint64_t>(staged.rev, has_disk ? disk.rev : 0) + 1u;
            staged.rev = next_rev;
            if (!bits_serialize_job_locked(staged, buf)) return false;
        }
    }
    if (terminal) {
        if (unlink(final_p.c_str()) == 0) { bits_sync_dir(dir); return true; }
        return errno == ENOENT;
    }
    struct stat st{};
    if (!bits_write_job_file_locked(dir, id, buf, &st)) return false;
    {
        tt::SysvScopedLock l(job.mu);
        if (!is_terminal(job.state)) {
            if (merged_disk) bits_merge_from_disk_locked(job, staged, job.worker);
            job.owner_pid = staged.owner_pid;
            job.rev = next_rev;
            job.ever_persisted = true;
            bits_set_stat_locked(job, st);
        }
    }
    return true;
}

template <typename Fn>
static HRESULT bits_mutate_job(JobData &job, Fn &&fn, bool claim_owner = false)
{
    std::string dir = bits_store_dir();
    GUID id{};
    {
        tt::SysvScopedLock l(job.mu);
        if (is_terminal(job.state)) return BG_E_INVALID_STATE_;
        id = job.id;
    }
    tt::ScopedFlockFd fl;
    JobData disk;
    bool has_disk = false;
    bool disk_owner_dead = false, disk_missing = false;
    if (!dir.empty()) {
        if (!bits_lock_store(dir, fl)) return E_FAIL;
        std::string final_p = dir + "/" + tt_guid_format_a(id, false, false) + ".job";
        has_disk = bits_read_job_file(final_p, id, disk, &disk_owner_dead, &disk_missing);
    }
    tt::TryBuf buf;
    JobData staged;
    uint64_t next_rev = 0;
    HRESULT hr = S_OK;
    {
        tt::SysvScopedLock l(job.mu);
        if (is_terminal(job.state)) return BG_E_INVALID_STATE_;
        if (!dir.empty() && !has_disk && disk_missing && job.ever_persisted) {
            job.state = BG_JOB_STATE_CANCELLED_;
            return BG_E_INVALID_STATE_;
        }
        if (has_disk && disk.rev > job.rev && !job.worker) {
            bits_copy_loaded_locked(staged, disk);
            staged.id = job.id;
            if (is_terminal(staged.state)) {
                bits_copy_loaded_locked(job, staged);
                return BG_E_INVALID_STATE_;
            }
        } else {
            bits_copy_loaded_locked(staged, job);
            staged.id = job.id;
            if (has_disk && disk.rev > staged.rev)
                bits_merge_from_disk_locked(staged, disk, true);
        }
        hr = fn(staged);
        if (hr < 0) return hr;
        const uint32_t my_pid = (uint32_t)getpid();
        if (claim_owner || (staged.owner_pid != my_pid && !bits_pid_alive(staged.owner_pid)))
            staged.owner_pid = my_pid;
        next_rev = std::max<uint64_t>(staged.rev, has_disk ? disk.rev : 0) + 1u;
        staged.rev = next_rev;
        if (dir.empty()) {
            if (!job.worker) bits_copy_loaded_locked(job, staged);
            else {
                bits_merge_from_disk_locked(job, staged, true);
                job.owner_pid = staged.owner_pid;
                job.rev = next_rev;
            }
            return hr;
        }
        if (!bits_serialize_job_locked(staged, buf)) return E_OUTOFMEMORY;
    }
    struct stat st{};
    if (!bits_write_job_file_locked(dir, id, buf, &st)) return E_FAIL;
    {
        tt::SysvScopedLock l(job.mu);
        if (!is_terminal(job.state)) {
            if (!job.worker) {
                bits_copy_loaded_locked(job, staged);
            } else {
                bits_merge_from_disk_locked(job, staged, true);
                job.owner_pid = staged.owner_pid;
                job.rev = next_rev;
            }
            job.ever_persisted = true;
            bits_set_stat_locked(job, st);
        }
    }
    return hr;
}

static void bits_sync_job_from_disk(JobData &job)
{
    GUID id{};
    uint64_t ino = 0, sz = 0;
    int64_t msec = 0, mnsec = 0;
    bool persisted = false;
    {
        tt::SysvScopedLock l(job.mu);
        if (job.worker || is_terminal(job.state)) return;
        id = job.id;
        ino = job.disk_ino;
        msec = job.disk_mtime_sec;
        mnsec = job.disk_mtime_nsec;
        sz = job.disk_size;
        persisted = job.ever_persisted;
    }
    std::string dir = bits_store_dir();
    if (dir.empty()) return;
    std::string final_p = dir + "/" + tt_guid_format_a(id, false, false) + ".job";
    struct stat st{};
    if (stat(final_p.c_str(), &st) != 0) {
        if (errno == ENOENT && persisted) {
            tt::SysvScopedLock l(job.mu);
            if (!job.worker && !is_terminal(job.state) && job.ever_persisted)
                job.state = BG_JOB_STATE_CANCELLED_;
        }
        return;
    }
    if ((uint64_t)st.st_ino == ino && (int64_t)st.st_mtim.tv_sec == msec &&
        (int64_t)st.st_mtim.tv_nsec == mnsec && (uint64_t)st.st_size == sz)
        return;
    JobData loaded;
    bool owner_dead = false, missing = false;
    if (!bits_read_job_file(final_p, id, loaded, &owner_dead, &missing)) {
        if (missing && persisted) {
            tt::SysvScopedLock l(job.mu);
            if (!job.worker && !is_terminal(job.state) && job.ever_persisted)
                job.state = BG_JOB_STATE_CANCELLED_;
        }
        return;
    }
    tt::SysvScopedLock l(job.mu);
    if (job.worker || is_terminal(job.state)) return;
    if (loaded.rev > job.rev) {
        bits_copy_loaded_locked(job, loaded);
    } else if (loaded.rev == job.rev) {
        job.disk_ino = loaded.disk_ino;
        job.disk_mtime_sec = loaded.disk_mtime_sec;
        job.disk_mtime_nsec = loaded.disk_mtime_nsec;
        job.disk_size = loaded.disk_size;
        job.ever_persisted = true;
    }
}

static bool bits_read_job_file(const std::string &full, const GUID &id, JobData &out, bool *owner_dead,
                               bool *missing_out)
{
    *owner_dead = false;
    if (missing_out) *missing_out = false;
    struct stat st{};
    int fd = tt_open_regular_ro(full.c_str(), &st, false);
    if (fd < 0) {
        if (missing_out && errno == ENOENT) *missing_out = true;
        return false;
    }
    if (st.st_size <= 0) { close(fd); return false; }
    tt::TryBuf content;
    uint8_t chunk[2048];
    for (;;) {
        ssize_t r = tt_read_some_fd(fd, chunk, sizeof(chunk));
        if (r < 0) { close(fd); return false; }
        if (r == 0) break;
        if (!content.append(chunk, (size_t)r)) { close(fd); return false; }
    }
    close(fd);
    if (!content.size()) return false;
    /* Stamp the exact fstat of the fd we read (no stat-after-read TOCTOU), for both v2 and v1. */
    bits_set_stat_locked(out, st);
    out.ever_persisted = true;
    if (content.size() >= 12 && memcmp(content.data(), "TTBJ", 4) == 0) {
        const uint8_t *p = reinterpret_cast<const uint8_t *>(content.data()) + 4;
        const uint8_t *end = reinterpret_cast<const uint8_t *>(content.data()) + content.size();
        uint32_t ver = 0, crc = 0;
        if (!bits_take_u32(p, end, &ver) || ver != 2u || !bits_take_u32(p, end, &crc)) return false;
        if (tt_crc32(p, (size_t)(end - p)) != crc) return false;
        uint32_t opid = 0, bid_len = 0;
        if (!bits_take_u32(p, end, &opid) || !bits_take_u32(p, end, &bid_len) || bid_len > 64 || (size_t)(end - p) < bid_len)
            return false;
        std::string bid((const char *)p, bid_len);
        p += bid_len;
        const std::string &cur_bid = bits_boot_id();
        bool alive = (bid == cur_bid) && bits_pid_alive(opid);
        *owner_dead = !alive;
        out.id = id;
        out.owner_pid = opid;
        uint32_t u = 0, err_idx = 0xFFFFFFFFu, rflags = 0, nf = 0;
        if (!bits_take_u32(p, end, &out.type) || out.type > 2u) return false;
        if (!bits_take_u32(p, end, &out.state) || out.state > BG_JOB_STATE_CANCELLED_) return false;
        if (!bits_take_u32(p, end, &out.priority) || out.priority > 3u || !bits_take_u32(p, end, &out.notify_flags) ||
            !bits_take_u32(p, end, &out.min_retry_delay) || !bits_take_u32(p, end, &out.no_progress_timeout) ||
            !bits_take_u32(p, end, &out.proxy_usage) || out.proxy_usage > 3u || !bits_take_u32(p, end, &out.acl_flags) ||
            !bits_take_u32(p, end, &out.peer_caching_flags) || !bits_take_u32(p, end, &out.max_download_time) ||
            !bits_take_u32(p, end, &out.cost_flags)) return false;
        if ((size_t)(end - p) < sizeof(GUID)) return false;
        memcpy(&out.notification_clsid, p, sizeof(GUID)); p += sizeof(GUID);
        if (!bits_take_u32(p, end, &u)) return false; out.dynamic_content = u ? TRUE : FALSE;
        if (!bits_take_u32(p, end, &u)) return false; out.high_performance = u ? TRUE : FALSE;
        if (!bits_take_u64(p, end, &out.max_download_size) || !bits_take_u32(p, end, &out.use_stored_credentials) ||
            !bits_take_u32(p, end, &out.min_notification_interval_ms)) return false;
        if (!bits_take_u32(p, end, &u)) return false; out.on_demand_mode = u ? TRUE : FALSE;
        if (!bits_take_u32(p, end, &out.times.CreationTime.dwLowDateTime) ||
            !bits_take_u32(p, end, &out.times.CreationTime.dwHighDateTime) ||
            !bits_take_u32(p, end, &out.times.ModificationTime.dwLowDateTime) ||
            !bits_take_u32(p, end, &out.times.ModificationTime.dwHighDateTime) ||
            !bits_take_u32(p, end, &out.times.TransferCompletionTime.dwLowDateTime) ||
            !bits_take_u32(p, end, &out.times.TransferCompletionTime.dwHighDateTime)) return false;
        if (!bits_take_u32(p, end, &u)) return false; out.error.code = (HRESULT)u;
        if (!bits_take_u32(p, end, &out.error.context)) return false;
        if (!bits_take_u32(p, end, &u)) return false; out.error.transient = u != 0;
        if (!bits_take_u32(p, end, &out.error_count) || !bits_take_u32(p, end, &err_idx) ||
            !bits_take_u64(p, end, &out.reply_bytes_total) || !bits_take_u64(p, end, &out.reply_bytes_transferred) ||
            !bits_take_u32(p, end, &rflags)) return false;
        out.reply_ready = (rflags & 1u) != 0;
        out.reply_auto = (rflags & 2u) != 0;
        if (!bits_take_u16s(p, end, &out.display_name) || !bits_take_u16s(p, end, &out.description) ||
            !bits_take_u16s(p, end, &out.proxy_list) || !bits_take_u16s(p, end, &out.proxy_bypass) ||
            !bits_take_u16s(p, end, &out.notify_prog) || !bits_take_u16s(p, end, &out.notify_params) ||
            !bits_take_u16s(p, end, &out.reply_file) || !bits_take_u16s(p, end, &out.reply_tmp)) return false;
        /* Minimum wire bytes per serialized FileData entry: 6*4B string lengths + 2*8B sizes + 2*4B flags/nr = 48B */
        if (!bits_take_u32(p, end, &nf) || (uint64_t)nf > (uint64_t)(end - p) / 48ull) return false;
        out.files.clear();
        for (uint32_t i = 0; i < nf; i++) {
            auto f = tt::try_make_shared<FileData>();
            if (!f) return false;
            uint32_t comp = 0, nr = 0;
            if (!bits_take_u16s(p, end, &f->remote_url) || !bits_take_u16s(p, end, &f->local_name) ||
                !bits_take_u16s(p, end, &f->tmp) || !bits_take_u16s(p, end, &f->etag) ||
                !bits_take_u16s(p, end, &f->date) || !bits_take_u16s(p, end, &f->upload_session_id) ||
                !bits_take_u64(p, end, &f->bytes_total) || !bits_take_u64(p, end, &f->bytes_transferred) ||
                !bits_take_u32(p, end, &comp) || !bits_take_u32(p, end, &nr) || nr > 500) return false;
            f->completed = comp ? TRUE : FALSE;
            f->ranges.resize(nr);
            for (uint32_t r = 0; r < nr; r++)
                if (!bits_take_u64(p, end, &f->ranges[r].InitialOffset) || !bits_take_u64(p, end, &f->ranges[r].Length)) return false;
            out.files.push_back(std::move(f));
        }
        out.error_file = err_idx < out.files.size() ? out.files[err_idx] : nullptr;
        out.rev = 0;
        if ((size_t)(end - p) == 8u) {
            if (!bits_take_u64(p, end, &out.rev)) return false;
        }
        return p == end;
    }
    /* Legacy v1 fallback: "<type>\n<display_name>" */
    std::string_view legacy(content.data(), content.size());
    size_t nl = legacy.find('\n');
    DWORD ty = 0;
    std::string_view nm;
    if (nl != std::string_view::npos) {
        std::string ty_s(legacy.substr(0, nl));
        char *ep = nullptr;
        unsigned long v = strtoul(ty_s.c_str(), &ep, 10);
        if (ty_s.empty() || !ep || *ep != '\0' || v > 2ul) return false;
        ty = (DWORD)v;
        nm = legacy.substr(nl + 1);
    } else {
        nm = legacy;
    }
    out.id = id;
    out.type = ty;
    out.display_name = tt_utf8_to_u16(nm.data(), nm.size());
    return true;
}

static void remove_job_from_manager(const GUID &id)
{
    std::vector<std::shared_ptr<JobData>> dropped;
    {
        tt::SysvScopedLock l(g_jobs_lock);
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

/* A job's transfer is stopped in two steps, as closing a request may take locks of its own: under mu, then without it */
static void *stop_transfer(JobData &j)
{
    __atomic_add_fetch(&j.run, 1, __ATOMIC_SEQ_CST);
    return std::exchange(j.request, nullptr);
}
static void transfer_stopped(JobData &j, void *request)
{
    QMGR_API("kernel32", "WakeByAddressAll", void (WINAPI *)(void *))(&j.run);
    if (request) QMGR_API("winhttp", "WinHttpCloseHandle", BOOL (WINAPI *)(void *))(request);
}
static void delete_file(const std::u16string &name)
{
    if (!name.empty()) QMGR_API("kernel32", "DeleteFileW", BOOL (WINAPI *)(LPCWSTR))((LPCWSTR)name.c_str());
}
static HRESULT last_error_hr() { return (HRESULT)(0x80070000u | (tt_get_last_error() & 0xFFFFu)); }
static bool is_http(const std::u16string &url)
{
    size_t colon = url.find(u':');
    std::u16string_view scheme = std::u16string_view(url).substr(0, colon == url.npos ? 0 : colon);
    return tt_u16_ascii_ieq(scheme, "http") || tt_u16_ascii_ieq(scheme, "https");
}
static bool full_path(const std::u16string &p)
{
    auto slash = [&](size_t i) { return p.size() > i && (p[i] == u'\\' || p[i] == u'/'); };
    return (slash(0) && slash(1)) || (p.size() > 3 && p[1] == u':' && slash(2));
}
static HRESULT start_job(const std::shared_ptr<JobData> &job);
static const char16_t *error_text(HRESULT hr)
{
    if (hr == BG_E_NOT_FOUND_) return u"The requested job was not found.";
    if (hr == BG_E_EMPTY_) return u"There are currently no files in the job.";
    if (hr == BG_E_INVALID_STATE_) return u"The requested action is not allowed in the current job state.";
    if (hr == BG_E_MAX_DOWNLOAD_SIZE_LIMIT_REACHED_) return u"BITS has stopped downloading because the job hit the maximum download size limit.";
    return u"Background Intelligent Transfer Service error.";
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
        { tt::SysvScopedLock l(job_->mu); s = file_->remote_url; }
        return dup_cotask_u16(s, pVal);
    }
    HRESULT WINAPI GetLocalName(LPWSTR *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        *pVal = nullptr;
        std::u16string s;
        { tt::SysvScopedLock l(job_->mu); s = file_->local_name; }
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

class BackgroundCopyErrorImpl final : public tt::Com<BackgroundCopyErrorImpl, IBackgroundCopyError_> {
    std::shared_ptr<JobData> job_;
    std::shared_ptr<FileData> file_;
    const TransferError err_;
public:
    BackgroundCopyErrorImpl(std::shared_ptr<JobData> j, std::shared_ptr<FileData> f, const TransferError &e)
        : job_(std::move(j)), file_(std::move(f)), err_(e) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        return qi(*p, out, { &IID_IBackgroundCopyError_ });
    }
    HRESULT WINAPI GetError(DWORD *pContext, HRESULT *pCode) override
    {
        if (!pContext || !tt_mem_writable(pContext, sizeof(*pContext)) || !pCode || !tt_mem_writable(pCode, sizeof(*pCode))) return E_POINTER;
        *pContext = err_.context;
        *pCode = err_.code;
        return S_OK;
    }
    HRESULT WINAPI GetFile(IBackgroundCopyFile_ **pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        *pVal = nullptr;
        if (!file_) return BG_E_FILE_NOT_AVAILABLE_;
        IBackgroundCopyFile_ *obj = new (std::nothrow) BackgroundCopyFileImpl(job_, file_);
        if (!obj) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(pVal, &obj, sizeof(obj))) { obj->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetErrorDescription(DWORD, LPWSTR *pErrorDescription) override { return text(error_text(err_.code), pErrorDescription); }
    HRESULT WINAPI GetErrorContextDescription(DWORD, LPWSTR *pContextDescription) override
    {
        return text(err_.context == BG_ERROR_CONTEXT_LOCAL_FILE_ ? u"The error occurred while the local file was being processed."
                                                                 : u"The error occurred while the remote file was being processed.", pContextDescription);
    }
    HRESULT WINAPI GetProtocol(LPWSTR *pProtocol) override
    {
        std::u16string url;
        if (file_) { tt::SysvScopedLock l(job_->mu); url = file_->remote_url; }
        size_t colon = url.find(u':');
        return colon == url.npos ? (HRESULT)BG_E_PROTOCOL_NOT_AVAILABLE_ : text(url.substr(0, colon), pProtocol);
    }
private:
    static HRESULT text(const std::u16string &s, LPWSTR *out)
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        return dup_cotask_u16(s, out);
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
        ULONG zero = 0;
        if (pceltFetched && !tt_probe_poke_copy(pceltFetched, &zero, sizeof(zero))) return E_POINTER;
        size_t rbytes = 0;
        if (celt > 0) {
            if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(*rgelt), &rbytes) || !tt_mem_writable(rgelt, rbytes))
                return E_POINTER;
        }
        std::vector<std::shared_ptr<FileData>> batch;
        size_t start = 0;
        {
            tt::SysvScopedLock l(mu_);
            start = pos_;
            size_t avail = pos_ < items_.size() ? items_.size() - pos_ : 0;
            size_t take = std::min<size_t>(celt, avail);
            if (take && !tt::try_vec_grow(batch, take)) return E_OUTOFMEMORY;
            for (size_t i = 0; i < take; i++) batch.push_back(items_[pos_++]);
        }
        std::vector<IBackgroundCopyFile_ *> staged;
        if (!batch.empty() && !tt::try_vec_grow(staged, batch.size())) {
            tt::SysvScopedLock l(mu_);
            if (pos_ == start + batch.size()) pos_ = start;
            return E_OUTOFMEMORY;
        }
        for (size_t i = 0; i < batch.size(); i++) {
            auto *f = new (std::nothrow) BackgroundCopyFileImpl(job_, batch[i]);
            if (!f) {
                for (auto *p : staged) p->Release();
                tt::SysvScopedLock l(mu_);
                if (pos_ == start + batch.size()) pos_ = start;
                return E_OUTOFMEMORY;
            }
            staged.push_back(f);
        }
        ULONG fetched = (ULONG)staged.size();
        size_t copy_bytes = staged.size() * sizeof(*rgelt);
        bool ok = !pceltFetched || tt_poke_copy(pceltFetched, &fetched, sizeof(fetched));
        bool poked_out = false;
        if (ok && copy_bytes) {
            poked_out = true;
            ok = tt_poke_copy(rgelt, staged.data(), copy_bytes);
        }
        if (!ok) {
            if (poked_out) {
                size_t wiped = 0;
                tt_poke_zero(rgelt, copy_bytes, &wiped);
            }
            if (pceltFetched) tt_poke_copy(pceltFetched, &zero, sizeof(zero));
            for (auto *p : staged) p->Release();
            tt::SysvScopedLock l(mu_);
            if (pos_ == start + batch.size()) pos_ = start;
            return E_POINTER;
        }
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
        { tt::SysvScopedLock l(mu_); p = pos_; }
        IEnumBackgroundCopyFiles_ *obj = new (std::nothrow) EnumBackgroundCopyFilesImpl(job_, items_, p);
        if (!obj) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(ppenum, &obj, sizeof(obj))) { obj->Release(); return E_POINTER; }
        return S_OK;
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
        struct Entry { std::u16string remote, local; };
        std::unique_ptr<Entry[]> entries(new (std::nothrow) Entry[cFileCount]);
        if (!entries) return E_OUTOFMEMORY;
        for (ULONG i = 0; i < cFileCount; i++) {
            BG_FILE_INFO_ info{};
            if (!tt_probe_peek_copy(&info, &pFileSet[i], sizeof(info))) return E_INVALIDARG;
            if (!probe_u16(info.RemoteName, entries[i].remote) || entries[i].remote.empty() ||
                !probe_u16(info.LocalName, entries[i].local) || !full_path(entries[i].local))
                return E_INVALIDARG;
        }
        return bits_mutate_job(*data_, [&](JobData &j) -> HRESULT {
            size_t total_files = 0;
            if (!tt::checked_add(j.files.size(), (size_t)cFileCount, &total_files) || total_files > 0xFFFFFFFFu)
                return E_OUTOFMEMORY;
            std::unique_ptr<std::shared_ptr<FileData>[]> added(new (std::nothrow) std::shared_ptr<FileData>[cFileCount]);
            if (!added) return E_OUTOFMEMORY;
            for (ULONG i = 0; i < cFileCount; i++) {
                auto f = tt::try_make_shared<FileData>();
                if (!f) return E_OUTOFMEMORY;
                f->remote_url = entries[i].remote;
                f->local_name = entries[i].local;
                added[i] = std::move(f);
            }
            for (ULONG i = 0; i < cFileCount; i++) j.files.push_back(std::move(added[i]));
            return S_OK;
        });
    }
    HRESULT WINAPI AddFile(LPCWSTR RemoteUrl, LPCWSTR LocalName) override { return add_file(RemoteUrl, LocalName, {}); }
    HRESULT add_file(LPCWSTR RemoteUrl, LPCWSTR LocalName, std::vector<BG_FILE_RANGE_> ranges)
    {
        std::u16string r, loc;
        if (!probe_u16(RemoteUrl, r) || r.empty() || !probe_u16(LocalName, loc) || !full_path(loc))
            return E_INVALIDARG;
        if (!ranges.empty() && !is_http(r)) return E_INVALIDARG;   /* since BITS 3.0 only the web servers' protocols have ranges */
        return bits_mutate_job(*data_, [&](JobData &j) -> HRESULT {
            auto f = tt::try_make_shared<FileData>();
            if (!f) return E_OUTOFMEMORY;
            f->ranges = std::move(ranges);
            f->remote_url = std::move(r);
            f->local_name = std::move(loc);
            j.files.push_back(std::move(f));
            return S_OK;
        });
    }
    HRESULT WINAPI EnumFiles(IEnumBackgroundCopyFiles_ **pEnum) override
    {
        if (!pEnum || !tt_mem_writable(pEnum, sizeof(*pEnum))) return E_POINTER;
        *pEnum = nullptr;
        bits_sync_job_from_disk(*data_);
        std::vector<std::shared_ptr<FileData>> snap;
        {
            tt::SysvScopedLock l(data_->mu);
            if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
            snap = data_->files;
        }
        IEnumBackgroundCopyFiles_ *obj = new (std::nothrow) EnumBackgroundCopyFilesImpl(data_, std::move(snap));
        if (!obj) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(pEnum, &obj, sizeof(obj))) { obj->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI Suspend() override
    {
        bits_sync_job_from_disk(*data_);
        void *request;
        DWORD before = BG_JOB_STATE_SUSPENDED_;
        {
            tt::SysvScopedLock l(data_->mu);
            if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
            before = data_->state;
            data_->state = BG_JOB_STATE_SUSPENDED_;
            request = stop_transfer(*data_);
        }
        transfer_stopped(*data_, request);
        if (!bits_persist_job_data(*data_)) {
            tt::SysvScopedLock l(data_->mu);
            if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
            if (!data_->worker) data_->state = before;
            return E_FAIL;
        }
        return S_OK;
    }
    HRESULT WINAPI Resume() override { return start_job(data_); }
    HRESULT WINAPI Cancel() override { return end_job(BG_JOB_STATE_CANCELLED_); }
    HRESULT WINAPI Complete() override { return end_job(BG_JOB_STATE_ACKNOWLEDGED_); }
    HRESULT end_job(DWORD state)
    {
        cb_call_drain_retired();
        bits_sync_job_from_disk(*data_);
        GUID id{};
        std::shared_ptr<NotifyRef> old_notify;
        std::vector<std::shared_ptr<FileData>> files;
        std::u16string reply_tmp, reply_file;
        bool reply_ready = false, reply_auto = false;
        void *request;
        DWORD before, type;
        {
            tt::SysvScopedLock l(data_->mu);
            if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
            before = data_->state;
            type = data_->type;
            data_->state = state;
            id = data_->id;
            files = data_->files;
            reply_tmp = data_->reply_tmp;
            reply_file = data_->reply_file;
            reply_ready = data_->reply_ready;
            reply_auto = data_->reply_auto;
            request = stop_transfer(*data_);
        }
        transfer_stopped(*data_, request);
        {
            tt::SysvScopedLock l(data_->mu);
            data_->busy.wait_out(&data_->idle, &data_->mu);
        }
        /* in a final state and without a transfer the files are this call's alone */
        HRESULT hr = S_OK, failed = S_OK;
        for (const auto &f : files) {
            if (state == BG_JOB_STATE_ACKNOWLEDGED_ && f->completed) {
                if (f->tmp.empty()) continue;
                QMGR_API("kernel32", "SetFileAttributesW", BOOL (WINAPI *)(LPCWSTR, DWORD))((LPCWSTR)f->tmp.c_str(), 0x80 /* FILE_ATTRIBUTE_NORMAL */);
                if (!QMGR_API("kernel32", "MoveFileExW", BOOL (WINAPI *)(LPCWSTR, LPCWSTR, DWORD))(
                        (LPCWSTR)f->tmp.c_str(), (LPCWSTR)f->local_name.c_str(), 1 /* MOVEFILE_REPLACE_EXISTING */)) {
                    failed = last_error_hr();
                    continue;
                }
            } else {
                delete_file(f->tmp);
                if (state == BG_JOB_STATE_ACKNOWLEDGED_) hr = BG_S_PARTIAL_COMPLETE_;
            }
            f->tmp.clear();
        }
        if (type == 2 /* BG_JOB_TYPE_UPLOAD_REPLY */) {
            if (state == BG_JOB_STATE_ACKNOWLEDGED_ && reply_ready) {
                if (!reply_tmp.empty()) {
                    QMGR_API("kernel32", "SetFileAttributesW", BOOL (WINAPI *)(LPCWSTR, DWORD))((LPCWSTR)reply_tmp.c_str(), 0x80);
                    if (!reply_file.empty() && reply_tmp != reply_file) {
                        if (!QMGR_API("kernel32", "MoveFileExW", BOOL (WINAPI *)(LPCWSTR, LPCWSTR, DWORD))(
                                (LPCWSTR)reply_tmp.c_str(), (LPCWSTR)reply_file.c_str(), 1 | 2 /* MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED */)) {
                            failed = last_error_hr();
                        } else {
                            reply_tmp.clear();
                        }
                    } else {
                        reply_tmp.clear();
                    }
                }
            } else {
                delete_file(reply_tmp);
                if (reply_auto && reply_file != reply_tmp) delete_file(reply_file);
                reply_tmp.clear();
            }
        }
        {
            tt::SysvScopedLock l(data_->mu);
            data_->reply_tmp = std::move(reply_tmp);
            if (failed != S_OK) {   /* the program may repair the cause and call Complete again */
                data_->state = before == BG_JOB_STATE_TRANSFERRED_ || before == BG_JOB_STATE_ERROR_ ? before : (DWORD)BG_JOB_STATE_SUSPENDED_;
                return failed;
            }
            old_notify = std::move(data_->notify_iface);
        }
        remove_job_from_manager(id);
        old_notify.reset();
        return hr;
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
        bits_sync_job_from_disk(*data_);
        BG_JOB_PROGRESS_ pr = {};
        {
            tt::SysvScopedLock l(data_->mu);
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
        bits_sync_job_from_disk(*data_);
        BG_JOB_TIMES_ v{};
        { tt::SysvScopedLock l(data_->mu); v = data_->times; }
        *pVal = v;
        return S_OK;
    }
    HRESULT WINAPI GetState(DWORD *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        bits_sync_job_from_disk(*data_);
        DWORD v = 0;
        { tt::SysvScopedLock l(data_->mu); v = data_->state; }
        *pVal = v;
        return S_OK;
    }
    HRESULT WINAPI GetError(IUnknown **ppError) override
    {
        if (!ppError || !tt_mem_writable(ppError, sizeof(*ppError))) return E_POINTER;
        *ppError = nullptr;
        bits_sync_job_from_disk(*data_);
        TransferError e;
        std::shared_ptr<FileData> f;
        {
            tt::SysvScopedLock l(data_->mu);
            if (data_->state != BG_JOB_STATE_ERROR_ && data_->state != BG_JOB_STATE_TRANSIENT_ERROR_) return BG_E_ERROR_INFORMATION_UNAVAILABLE_;
            e = data_->error;
            f = data_->error_file;
        }
        IBackgroundCopyError_ *obj = new (std::nothrow) BackgroundCopyErrorImpl(data_, std::move(f), e);
        if (!obj) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(ppError, &obj, sizeof(obj))) { obj->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetOwner(LPWSTR *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        *pVal = nullptr;
        std::string sid = tt_fp::user_sid_string();
        std::u16string sid16(sid.begin(), sid.end());
        return dup_cotask_u16(sid16, pVal);
    }
    HRESULT WINAPI SetDisplayName(LPCWSTR Val) override
    {
        std::u16string s;
        if (!probe_u16(Val, s)) return E_INVALIDARG;
        return bits_mutate_job(*data_, [&](JobData &j) -> HRESULT {
            j.display_name = std::move(s);
            return S_OK;
        });
    }
    HRESULT WINAPI GetDisplayName(LPWSTR *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        *pVal = nullptr;
        bits_sync_job_from_disk(*data_);
        std::u16string s;
        { tt::SysvScopedLock l(data_->mu); s = data_->display_name; }
        return dup_cotask_u16(s, pVal);
    }
    HRESULT WINAPI SetDescription(LPCWSTR Val) override
    {
        std::u16string s;
        if (!probe_u16(Val, s)) return E_INVALIDARG;
        return bits_mutate_job(*data_, [&](JobData &j) -> HRESULT {
            j.description = std::move(s);
            return S_OK;
        });
    }
    HRESULT WINAPI GetDescription(LPWSTR *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        *pVal = nullptr;
        bits_sync_job_from_disk(*data_);
        std::u16string s;
        { tt::SysvScopedLock l(data_->mu); s = data_->description; }
        return dup_cotask_u16(s, pVal);
    }
    HRESULT WINAPI SetPriority(DWORD Val) override
    {
        if (Val > 3u) return E_INVALIDARG;
        return bits_mutate_job(*data_, [&](JobData &j) -> HRESULT {
            j.priority = Val;
            return S_OK;
        });
    }
    HRESULT WINAPI GetPriority(DWORD *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        bits_sync_job_from_disk(*data_);
        DWORD v = 0;
        { tt::SysvScopedLock l(data_->mu); v = data_->priority; }
        *pVal = v;
        return S_OK;
    }
    HRESULT WINAPI SetNotifyFlags(ULONG Val) override
    {
        return bits_mutate_job(*data_, [&](JobData &j) -> HRESULT {
            j.notify_flags = Val;
            return S_OK;
        });
    }
    HRESULT WINAPI GetNotifyFlags(ULONG *pVal) override
    {
        if (!pVal || !tt_mem_writable(pVal, sizeof(*pVal))) return E_POINTER;
        bits_sync_job_from_disk(*data_);
        ULONG v = 0;
        { tt::SysvScopedLock l(data_->mu); v = data_->notify_flags; }
        *pVal = v;
        return S_OK;
    }
    HRESULT WINAPI SetNotifyInterface(IUnknown *Val) override
    {
        tt::SelfPin<BackgroundCopyJobImpl> self_pin(this);
        std::shared_ptr<NotifyRef> fresh;
        if (Val) {
            if (!tt_probe_com_iface(Val, 3, true)) return E_INVALIDARG;
            {
                tt::AppCall app;
                Val->AddRef();
            }
            auto *raw_nr = new (std::nothrow) NotifyRef(Val);
            if (!raw_nr) {
                tt::com_release_safe(Val);
                return E_OUTOFMEMORY;
            }
            fresh = tt::try_wrap_shared<NotifyRef>(raw_nr, NotifyRef::Deleter{});
            if (!fresh) return E_OUTOFMEMORY; /* try_wrap_shared runs NotifyRef::destroy(raw_nr) -> releases home & Val */
        }
        std::shared_ptr<NotifyRef> old;
        bool bad = false;
        {
            tt::SysvScopedLock l(data_->mu);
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
        *pVal = nullptr;
        std::shared_ptr<NotifyRef> sp;
        {
            tt::SysvScopedLock l(data_->mu);
            sp = data_->notify_iface;
        }
        if (!sp || !sp->p) return S_OK;
        auto *sph = new (std::nothrow) std::shared_ptr<NotifyRef>();
        if (!sph) return E_OUTOFMEMORY;
        *sph = std::move(sp);
        IUnknown *ni = (*sph)->p;
        HRESULT hr = S_OK;
        auto drop_sp = [](void *x) {
            if (!x || tt_unwind_ending) return;
            auto *box = static_cast<std::shared_ptr<NotifyRef> *>(x);
            std::shared_ptr<NotifyRef> hold = std::move(*box);
            delete box;
        };
        {
            tt::UnwindUndo sp_u(sph, drop_sp);
            if (!tt::com_addref_safe(ni)) {
                hr = E_FAIL;
            } else if (!tt_probe_poke_copy(pVal, &ni, sizeof(ni))) {
                tt::com_release_safe(ni);
                hr = E_POINTER;
            }
            sp_u.end();
            drop_sp(sph);
        }
        return hr;
    }
    HRESULT WINAPI SetMinimumRetryDelay(ULONG Seconds) override
    {
        return bits_mutate_job(*data_, [&](JobData &j) -> HRESULT {
            j.min_retry_delay = std::max<ULONG>(Seconds, 5);   /* the least BITS takes */
            return S_OK;
        });
    }
    HRESULT WINAPI GetMinimumRetryDelay(ULONG *Seconds) override
    {
        if (!Seconds || !tt_mem_writable(Seconds, sizeof(*Seconds))) return E_POINTER;
        bits_sync_job_from_disk(*data_);
        ULONG v = 0;
        { tt::SysvScopedLock l(data_->mu); v = data_->min_retry_delay; }
        *Seconds = v;
        return S_OK;
    }
    HRESULT WINAPI SetNoProgressTimeout(ULONG Seconds) override
    {
        return bits_mutate_job(*data_, [&](JobData &j) -> HRESULT {
            j.no_progress_timeout = Seconds;
            return S_OK;
        });
    }
    HRESULT WINAPI GetNoProgressTimeout(ULONG *Seconds) override
    {
        if (!Seconds || !tt_mem_writable(Seconds, sizeof(*Seconds))) return E_POINTER;
        bits_sync_job_from_disk(*data_);
        ULONG v = 0;
        { tt::SysvScopedLock l(data_->mu); v = data_->no_progress_timeout; }
        *Seconds = v;
        return S_OK;
    }
    HRESULT WINAPI GetErrorCount(ULONG *Errors) override
    {
        if (!Errors || !tt_mem_writable(Errors, sizeof(*Errors))) return E_POINTER;
        bits_sync_job_from_disk(*data_);
        ULONG v = 0;
        { tt::SysvScopedLock l(data_->mu); v = data_->error_count; }
        *Errors = v;
        return S_OK;
    }
    HRESULT WINAPI SetProxySettings(DWORD ProxyUsage, const WCHAR *ProxyList, const WCHAR *ProxyBypassList) override
    {
        std::u16string pl, pb;
        if (ProxyList && !probe_u16(ProxyList, pl)) return E_INVALIDARG;
        if (ProxyBypassList && !probe_u16(ProxyBypassList, pb)) return E_INVALIDARG;
        if (ProxyUsage > 3 /* BG_JOB_PROXY_USAGE_AUTODETECT */) return E_NOTIMPL;
        if (ProxyUsage == 2 /* BG_JOB_PROXY_USAGE_OVERRIDE */ ? !ProxyList : ProxyList || ProxyBypassList) return E_INVALIDARG;
        if (pl.size() > 4000) return BG_E_PROXY_LIST_TOO_LARGE_;
        if (pb.size() > 4000) return BG_E_PROXY_BYPASS_LIST_TOO_LARGE_;
        return bits_mutate_job(*data_, [&](JobData &j) -> HRESULT {
            j.proxy_usage = ProxyUsage;
            j.proxy_list = std::move(pl);
            j.proxy_bypass = std::move(pb);
            return S_OK;
        });
    }
    HRESULT WINAPI GetProxySettings(DWORD *pProxyUsage, LPWSTR *pProxyList, LPWSTR *pProxyBypassList) override
    {
        if (!pProxyUsage || !tt_mem_writable(pProxyUsage, sizeof(*pProxyUsage))) return E_POINTER;
        if (pProxyList && !tt_mem_writable(pProxyList, sizeof(*pProxyList))) return E_POINTER;
        if (pProxyBypassList && !tt_mem_writable(pProxyBypassList, sizeof(*pProxyBypassList))) return E_POINTER;
        bits_sync_job_from_disk(*data_);
        DWORD u = 0; std::u16string pl, pb;
        { tt::SysvScopedLock l(data_->mu); u = data_->proxy_usage; pl = data_->proxy_list; pb = data_->proxy_bypass; }
        *pProxyUsage = u;
        if (pProxyList) { *pProxyList = nullptr; if (!pl.empty()) { HRESULT hr = dup_cotask_u16(pl, pProxyList); if (hr < 0) return hr; } }
        if (pProxyBypassList) { *pProxyBypassList = nullptr; if (!pb.empty()) { HRESULT hr = dup_cotask_u16(pb, pProxyBypassList); if (hr < 0) return hr; } }
        return S_OK;
    }
    HRESULT WINAPI TakeOwnership() override
    {
        return bits_mutate_job(*data_, [](JobData &) -> HRESULT { return S_OK; }, true);
    }

    /* IBackgroundCopyJob2 */
    HRESULT WINAPI SetNotifyCmdLine(LPCWSTR prog, LPCWSTR params) override
    {
        std::u16string p, a;
        if (prog && !probe_u16(prog, p)) return E_INVALIDARG;
        if (params && !probe_u16(params, a)) return E_INVALIDARG;
        if (!prog && params) return E_INVALIDARG;
        if (p.size() > 260 /* MAX_PATH */ || a.size() > 4000) return BG_E_STRING_TOO_LONG_;
        return bits_mutate_job(*data_, [&](JobData &j) -> HRESULT {
            j.notify_prog = std::move(p);
            j.notify_params = std::move(a);
            return S_OK;
        });
    }
    HRESULT WINAPI GetNotifyCmdLine(LPWSTR *prog, LPWSTR *params) override
    {
        if (prog && !tt_mem_writable(prog, sizeof(*prog))) return E_POINTER;
        if (params && !tt_mem_writable(params, sizeof(*params))) return E_POINTER;
        bits_sync_job_from_disk(*data_);
        std::u16string p, a;
        { tt::SysvScopedLock l(data_->mu); p = data_->notify_prog; a = data_->notify_params; }
        if (prog) { *prog = nullptr; if (!p.empty()) { HRESULT hr = dup_cotask_u16(p, prog); if (hr < 0) return hr; } }
        if (params) { *params = nullptr; if (!a.empty()) { HRESULT hr = dup_cotask_u16(a, params); if (hr < 0) return hr; } }
        return S_OK;
    }
    HRESULT WINAPI GetReplyProgress(BG_JOB_REPLY_PROGRESS_ *progress) override
    {
        if (!progress || !tt_mem_writable(progress, sizeof(*progress))) return E_POINTER;
        bits_sync_job_from_disk(*data_);
        BG_JOB_REPLY_PROGRESS_ pr = {};
        {
            tt::SysvScopedLock l(data_->mu);
            pr.BytesTotal = data_->reply_bytes_total;
            pr.BytesTransferred = data_->reply_bytes_transferred;
        }
        *progress = pr;
        return S_OK;
    }
    HRESULT WINAPI GetReplyData(BYTE **pBuffer, uint64_t *pLength) override
    {
        if (!pBuffer || !pLength || !tt_mem_writable(pBuffer, sizeof(*pBuffer)) || !tt_mem_writable(pLength, sizeof(*pLength))) return E_POINTER;
        *pBuffer = nullptr; *pLength = 0;
        bits_sync_job_from_disk(*data_);
        std::u16string path;
        uint64_t rlen = 0;
        {
            tt::SysvScopedLock l(data_->mu);
            if (data_->type != 2 /* BG_JOB_TYPE_UPLOAD_REPLY */) return E_NOTIMPL;
            if (!data_->reply_ready && data_->state != BG_JOB_STATE_TRANSFERRED_ && data_->state != BG_JOB_STATE_ACKNOWLEDGED_)
                return BG_E_INVALID_STATE_;
            const std::u16string &src_path = !data_->reply_tmp.empty() ? data_->reply_tmp : data_->reply_file;
            if (!tt::try_str_reserve(path, src_path.size())) return E_OUTOFMEMORY;
            path = src_path;
            rlen = data_->reply_bytes_transferred;
        }
        if (rlen == 0 || path.empty()) return S_OK;
        if (rlen > 1024u * 1024u) return BG_E_TOO_LARGE_;
        HANDLE h = QMGR_API("kernel32", "CreateFileW", HANDLE (WINAPI *)(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))(
            (LPCWSTR)path.c_str(), 0x80000000u /* GENERIC_READ */, 3 /* FILE_SHARE_READ | WRITE */, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) return last_error_hr();
        LONGLONG sz = 0;
        if (!QMGR_API("kernel32", "GetFileSizeEx", BOOL (WINAPI *)(HANDLE, LONGLONG *))(h, &sz) || sz < 0) {
            HRESULT hr = last_error_hr();
            QMGR_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(h);
            return hr;
        }
        if ((uint64_t)sz > 1024u * 1024u) {
            QMGR_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(h);
            return BG_E_TOO_LARGE_;
        }
        if (sz == 0) {
            QMGR_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(h);
            return S_OK;
        }
        BYTE *buf = (BYTE *)tt_CoTaskMemAlloc((size_t)sz);
        if (!buf) {
            QMGR_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(h);
            return E_OUTOFMEMORY;
        }
        uint64_t got_tot = 0;
        while (got_tot < (uint64_t)sz) {
            DWORD chunk = 0;
            if (!tt_file_read_host(h, buf + got_tot, (DWORD)((uint64_t)sz - got_tot), &chunk, nullptr)) {
                HRESULT hr = last_error_hr();
                QMGR_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(h);
                tt_CoTaskMemFree(buf);
                return hr;
            }
            if (!chunk) {
                QMGR_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(h);
                tt_CoTaskMemFree(buf);
                return (HRESULT)0x80070026u; /* HRESULT_FROM_WIN32(ERROR_HANDLE_EOF) */
            }
            got_tot += chunk;
        }
        QMGR_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(h);
        if (!tt_poke_copy(pLength, &got_tot, sizeof(got_tot)) ||
            !tt_poke_copy(pBuffer, &buf, sizeof(buf))) {
            tt_CoTaskMemFree(buf);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI SetReplyFileName(LPCWSTR filename) override
    {
        std::u16string f;
        if (filename) {
            if (!probe_u16(filename, f)) return E_INVALIDARG;
            if (!f.empty() && !full_path(f)) return E_INVALIDARG;
        }
        return bits_mutate_job(*data_, [&](JobData &j) -> HRESULT {
            if (j.type != 2 /* BG_JOB_TYPE_UPLOAD_REPLY */) return E_NOTIMPL;
            j.reply_file = std::move(f);
            j.reply_auto = false;
            return S_OK;
        });
    }
    HRESULT WINAPI GetReplyFileName(LPWSTR *pFilename) override
    {
        if (!pFilename || !tt_mem_writable(pFilename, sizeof(*pFilename))) return E_POINTER;
        *pFilename = nullptr;
        bits_sync_job_from_disk(*data_);
        std::u16string f;
        { tt::SysvScopedLock l(data_->mu); f = data_->reply_file; }
        return f.empty() ? S_OK : dup_cotask_u16(f, pFilename);
    }
    HRESULT WINAPI SetCredentials(BG_AUTH_CREDENTIALS_ *cred) override
    {
        if (!cred || !tt_mem_readable(cred, sizeof(*cred))) return E_INVALIDARG;
        BG_AUTH_CREDENTIALS_ v = *cred;
        if (v.Target < 1 || v.Target > 2) return BG_E_INVALID_AUTH_TARGET_;
        if (v.Scheme < 1 || v.Scheme > 5) return BG_E_INVALID_AUTH_SCHEME_;
        if (v.Scheme <= 2 /* Basic, Digest */ && (!v.UserName || !v.Password)) return E_INVALIDARG;
        auto c = tt::try_make_shared<Credentials>();
        if (!c) return E_OUTOFMEMORY;
        c->target = v.Target;
        c->scheme = v.Scheme;
        if (v.UserName && !probe_u16(v.UserName, c->user)) return E_INVALIDARG;
        if (v.Password && !probe_u16(v.Password, c->pass)) return E_INVALIDARG;
        if (c->user.size() > 300) return BG_E_USERNAME_TOO_LARGE_;
        if (c->pass.size() > 65536) return BG_E_PASSWORD_TOO_LARGE_;
        tt::SysvScopedLock l(data_->mu);
        if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
        bool replacing = std::any_of(data_->credentials.begin(), data_->credentials.end(),
                                     [&](const auto &e) { return e->target == v.Target && e->scheme == v.Scheme; });
        if (!replacing && !tt::try_vec_grow(data_->credentials, data_->credentials.size() + 1))
            return E_OUTOFMEMORY;
        drop_credentials(v.Target, v.Scheme);
        data_->credentials.push_back(std::move(c));
        return S_OK;
    }
    HRESULT WINAPI RemoveCredentials(DWORD target, DWORD scheme) override
    {
        tt::SysvScopedLock l(data_->mu);
        if (is_terminal(data_->state)) return BG_E_INVALID_STATE_;
        return drop_credentials(target, scheme) ? S_OK : S_FALSE;
    }
    bool drop_credentials(DWORD target, DWORD scheme)   /* under mu */
    {
        return std::erase_if(data_->credentials, [&](const auto &c) { return c->target == target && c->scheme == scheme; }) != 0;
    }

    /* IBackgroundCopyJob3 */
    HRESULT WINAPI ReplaceRemotePrefix(LPCWSTR OldPrefix, LPCWSTR NewPrefix) override
    {
        std::u16string o, n;
        if (!probe_u16(OldPrefix, o) || !probe_u16(NewPrefix, n)) return E_INVALIDARG;
        return bits_mutate_job(*data_, [&](JobData &j) -> HRESULT {
            for (auto &f : j.files) {
                if (f->remote_url.size() >= o.size() && f->remote_url.compare(0, o.size(), o) == 0)
                    f->remote_url = n + f->remote_url.substr(o.size());
            }
            return S_OK;
        });
    }
    HRESULT WINAPI AddFileWithRanges(LPCWSTR RemoteUrl, LPCWSTR LocalName, DWORD RangeCount, BG_FILE_RANGE_ *Ranges) override
    {
        if (data_->type != 0 /* BG_JOB_TYPE_DOWNLOAD */) return E_NOTIMPL;
        if (!RangeCount) return Ranges ? E_INVALIDARG : add_file(RemoteUrl, LocalName, {});
        size_t bytes = 0;
        if (!Ranges || !tt::checked_mul((size_t)RangeCount, sizeof(*Ranges), &bytes) || !tt_mem_readable(Ranges, bytes))
            return E_INVALIDARG;
        if (RangeCount > 500) return BG_E_TOO_MANY_RANGES_IN_FILE_;
        std::vector<BG_FILE_RANGE_> ranges;
        if (!tt::try_vec_grow(ranges, RangeCount)) return E_OUTOFMEMORY;
        ranges.resize(RangeCount);
        if (!tt_peek_copy(ranges.data(), Ranges, bytes)) return E_INVALIDARG;
        for (const auto &r : ranges)
            if (!r.Length || r.InitialOffset == BG_LENGTH_TO_EOF_ || (r.Length != BG_LENGTH_TO_EOF_ && r.Length > ~r.InitialOffset))
                return BG_E_INVALID_RANGE_;
        std::vector<BG_FILE_RANGE_> sorted;
        if (!tt::try_vec_grow(sorted, ranges.size())) return E_OUTOFMEMORY;
        sorted.assign(ranges.begin(), ranges.end());
        std::sort(sorted.begin(), sorted.end(), [](const auto &a, const auto &b) { return a.InitialOffset < b.InitialOffset; });
        for (size_t i = 1; i < sorted.size(); i++)
            if (sorted[i - 1].Length > sorted[i].InitialOffset - sorted[i - 1].InitialOffset) return BG_E_OVERLAPPING_RANGES_;
        return add_file(RemoteUrl, LocalName, std::move(ranges));
    }
    HRESULT WINAPI SetFileACLFlags(DWORD Flags) override
    {
        return bits_mutate_job(*data_, [&](JobData &j) -> HRESULT {
            j.acl_flags = Flags;
            return S_OK;
        });
    }
    HRESULT WINAPI GetFileACLFlags(DWORD *Flags) override
    {
        if (!Flags || !tt_mem_writable(Flags, sizeof(*Flags))) return E_POINTER;
        bits_sync_job_from_disk(*data_);
        DWORD v = 0;
        { tt::SysvScopedLock l(data_->mu); v = data_->acl_flags; }
        *Flags = v;
        return S_OK;
    }

    /* IBackgroundCopyJob4 */
    HRESULT WINAPI SetPeerCachingFlags(DWORD flags) override
    {
        if (flags & ~0x7u) return E_INVALIDARG;
        return bits_mutate_job(*data_, [&](JobData &j) -> HRESULT {
            j.peer_caching_flags = flags;
            j.times.ModificationTime = bits_now_ft();
            return S_OK;
        });
    }
    HRESULT WINAPI GetPeerCachingFlags(DWORD *flags) override
    {
        if (!flags || !tt_mem_writable(flags, sizeof(*flags))) return E_POINTER;
        bits_sync_job_from_disk(*data_);
        DWORD v = 0;
        { tt::SysvScopedLock l(data_->mu); v = data_->peer_caching_flags; }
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
        return bits_mutate_job(*data_, [&](JobData &j) -> HRESULT {
            j.max_download_time = timeout;
            j.times.ModificationTime = bits_now_ft();
            return S_OK;
        });
    }
    HRESULT WINAPI GetMaximumDownloadTime(ULONG *timeout) override
    {
        if (!timeout || !tt_mem_writable(timeout, sizeof(*timeout))) return E_POINTER;
        bits_sync_job_from_disk(*data_);
        ULONG v = 0;
        { tt::SysvScopedLock l(data_->mu); v = data_->max_download_time; }
        *timeout = v;
        return S_OK;
    }

    /* IBackgroundCopyJob5 */
    HRESULT WINAPI SetProperty(DWORD id, BITS_JOB_PROPERTY_VALUE_ value) override
    {
        return bits_mutate_job(*data_, [&](JobData &j) -> HRESULT {
            switch (id) {
            case 1:  j.cost_flags = value.Dword; break;
            case 2:  j.notification_clsid = value.ClsID; break;
            case 3:  j.dynamic_content = value.Enable ? TRUE : FALSE; break;
            case 4:  j.high_performance = value.Enable ? TRUE : FALSE; break;
            case 5:  j.max_download_size = value.Uint64; break;
            case 7:  j.use_stored_credentials = value.Target; break;
            case 9:  j.min_notification_interval_ms = value.Dword; break;
            case 10: j.on_demand_mode = value.Enable ? TRUE : FALSE; break;
            default: return E_INVALIDARG;
            }
            j.times.ModificationTime = bits_now_ft();
            return S_OK;
        });
    }
    HRESULT WINAPI GetProperty(DWORD id, BITS_JOB_PROPERTY_VALUE_ *value) override
    {
        if (!value || !tt_mem_writable(value, sizeof(*value))) return E_POINTER;
        bits_sync_job_from_disk(*data_);
        BITS_JOB_PROPERTY_VALUE_ out = {};
        HRESULT hr = S_OK;
        {
            tt::SysvScopedLock l(data_->mu);
            switch (id) {
            case 1:  out.Dword = data_->cost_flags; break;
            case 2:  out.ClsID = data_->notification_clsid; break;
            case 3:  out.Enable = data_->dynamic_content; break;
            case 4:  out.Enable = data_->high_performance; break;
            case 5:  out.Uint64 = data_->max_download_size; break;
            case 7:  out.Target = data_->use_stored_credentials; break;
            case 9:  out.Dword = data_->min_notification_interval_ms; break;
            case 10: out.Enable = data_->on_demand_mode; break;
            default: hr = E_INVALIDARG; break;
            }
        }
        if (!tt_probe_poke_copy(value, &out, sizeof(out))) return E_POINTER;
        return hr;
    }
};

/* ---- the transfer. Web files come through WinHTTP, as BITS gets them on Windows, on a thread of the job ---- */
#define QMGR_WINHTTP_FUNCS(X) \
    X(void *, Open, LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD) \
    X(BOOL, SetTimeouts, void *, int, int, int, int) \
    X(BOOL, CrackUrl, LPCWSTR, DWORD, DWORD, tt_url_components<WCHAR> *) \
    X(void *, Connect, void *, LPCWSTR, WORD, DWORD) \
    X(void *, OpenRequest, void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD) \
    X(BOOL, SetCredentials, void *, DWORD, DWORD, LPCWSTR, LPCWSTR, void *) \
    X(BOOL, SendRequest, void *, LPCWSTR, DWORD, void *, DWORD, DWORD, DWORD_PTR) \
    X(BOOL, ReceiveResponse, void *, void *) \
    X(BOOL, QueryHeaders, void *, DWORD, LPCWSTR, void *, DWORD *, DWORD *) \
    X(BOOL, QueryOption, void *, DWORD, void *, DWORD *) \
    X(BOOL, QueryAuthSchemes, void *, DWORD *, DWORD *, DWORD *) \
    X(BOOL, ReadData, void *, void *, DWORD, DWORD *) \
    X(BOOL, CloseHandle, void *)
struct WinHttp {
#define WH(ret, name, ...) ret (WINAPI *name)(__VA_ARGS__);
    QMGR_WINHTTP_FUNCS(WH)
#undef WH
};
static WinHttp g_winhttp;
static int g_winhttp_ready = 0;
static pthread_once_t g_winhttp_once = PTHREAD_ONCE_INIT;
static void winhttp_init_once()
{
#define WH(ret, name, ...) do { static void *slot_##name = nullptr; g_winhttp.name = (ret (WINAPI *)(__VA_ARGS__))tt_cached_builtin(&slot_##name, "winhttp", "" "WinHttp" #name); } while (0);
    QMGR_WINHTTP_FUNCS(WH)
#undef WH
    __atomic_store_n(&g_winhttp_ready, 1, __ATOMIC_RELEASE);
}
static __attribute__((noinline, cold)) void winhttp_init_slow() { pthread_once(&g_winhttp_once, winhttp_init_once); }
static const WinHttp &winhttp()
{
    if (__builtin_expect(!__atomic_load_n(&g_winhttp_ready, __ATOMIC_ACQUIRE), 0)) winhttp_init_slow();
    return g_winhttp;
}
static bool crack_url(const WCHAR *url, tt_url_components<WCHAR> *u)
{
    *u = {};
    u->dwStructSize = sizeof *u;
    u->dwSchemeLength = u->dwHostNameLength = u->dwUserNameLength = u->dwPasswordLength = u->dwUrlPathLength = u->dwExtraInfoLength = (DWORD)-1;
    return winhttp().CrackUrl(url, 0, 0, u);
}

/* one turn of a job, from CONNECTING to a pause or the end */
struct Transfer {
    JobData &job;
    const uint32_t run;
    uint64_t end = 0;   /* tt_monotonic_100ns when SetMaximumDownloadTime's time is over */
    void *session = nullptr, *connection = nullptr;

    Transfer(JobData &j, uint32_t r) : job(j), run(r) {}
    void close()
    {
        if (void *c = std::exchange(connection, nullptr)) winhttp().CloseHandle(c);
        if (void *s = std::exchange(session, nullptr)) winhttp().CloseHandle(s);
    }
    ~Transfer() = default;
    Transfer(const Transfer &) = delete;
    Transfer &operator=(const Transfer &) = delete;
};
struct Request {   /* closed here, or by who stops the job meanwhile */
    JobData &job;
    void *h = nullptr;
    explicit Request(JobData &j) : job(j) {}
    void close()
    {
        void *mine = nullptr;
        if (void *cur = std::exchange(h, nullptr)) {
            tt::SysvScopedLock l(job.mu);
            if (job.request == cur) mine = std::exchange(job.request, nullptr);
        }
        if (mine) winhttp().CloseHandle(mine);
    }
    ~Request() = default;
    Request(const Request &) = delete;
    Request &operator=(const Request &) = delete;
};

static TransferError local_error() { return { last_error_hr(), BG_ERROR_CONTEXT_LOCAL_FILE_, false }; }
static TransferError remote_error(HRESULT hr, bool transient = false) { return { hr, BG_ERROR_CONTEXT_REMOTE_FILE_, transient }; }
/* the last error of a WinHTTP call. Another try can help after: timeout, name not resolved, cannot connect, connection lost */
static TransferError http_error(const Transfer &t)
{
    DWORD e = tt_get_last_error();
    if (t.end && tt_monotonic_100ns() >= t.end) return remote_error(BG_E_MAXDOWNLOAD_TIMEOUT_);
    return remote_error((HRESULT)(0x80070000u | e), e == 12002 || e == 12007 || e == 12029 || e == 12030);
}

static std::u16string http_header(void *request, DWORD query)
{
    WCHAR buf[512];
    DWORD n = sizeof buf;
    return winhttp().QueryHeaders(request, query, nullptr, buf, &n, nullptr) ? std::u16string((const char16_t *)buf, n / sizeof(WCHAR)) : std::u16string();
}
static std::u16string http_custom_header(void *request, const char16_t *name)
{
    WCHAR buf[512];
    DWORD n = sizeof buf;
    return winhttp().QueryHeaders(request, 65535u /* WINHTTP_QUERY_CUSTOM */, (LPCWSTR)name, buf, &n, nullptr)
               ? std::u16string((const char16_t *)buf, n / sizeof(WCHAR)) : std::u16string();
}
static bool take_number(std::u16string_view &s, uint64_t *out)
{
    size_t n = 0;
    uint64_t v = 0;
    for (; n < s.size() && s[n] >= u'0' && s[n] <= u'9'; n++)
        if (__builtin_mul_overflow(v, 10u, &v) || __builtin_add_overflow(v, (uint64_t)(s[n] - u'0'), &v)) return false;
    s.remove_prefix(n);
    *out = v;
    return n != 0;
}
static bool take(std::u16string_view &s, std::u16string_view what)
{
    if (s.substr(0, what.size()) != what) return false;
    s.remove_prefix(what.size());
    return true;
}
/* "bytes 5-9/100"; total BG_SIZE_UNKNOWN_ for "*" */
static bool content_range(void *request, uint64_t *first, uint64_t *last, uint64_t *total)
{
    std::u16string h = http_header(request, 53 /* WINHTTP_QUERY_CONTENT_RANGE */);
    std::u16string_view s = h;
    *total = BG_SIZE_UNKNOWN_;
    return take(s, u"bytes ") && take_number(s, first) && take(s, u"-") && take_number(s, last) && take(s, u"/") &&
           (take(s, u"*") || take_number(s, total)) && s.empty() && *first <= *last && *last < *total;
}

/* scheme, port and host of the server the request is at; empty when unknown */
static std::u16string origin_of(void *request)
{
    DWORD n = 0;
    winhttp().QueryOption(request, 34 /* WINHTTP_OPTION_URL */, nullptr, &n);
    std::vector<WCHAR> url(n / sizeof(WCHAR) + 1);
    tt_url_components<WCHAR> u;
    if (!n || !winhttp().QueryOption(request, 34, url.data(), &n) || !crack_url(url.data(), &u)) return {};
    std::u16string o = { (char16_t)u.nScheme, (char16_t)u.nPort };
    return o + tt_u16_ascii_lower({ (const char16_t *)u.lpszHostName, u.dwHostNameLength });
}

/* the job's credentials for what the server or proxy asks for, once each */
static bool answer_challenge(JobData &job, void *request, const std::u16string &origin, DWORD *answered)
{
    DWORD offered = 0, first = 0, target = 0;
    if (!winhttp().QueryAuthSchemes(request, &offered, &first, &target) || (*answered & (1u << target))) return false;
    /* the request starts again at the first server: that one did not ask when it led to another */
    if (target == 0 && (origin.empty() || origin_of(request) != origin)) return false;
    *answered |= 1u << target;
    /* the strongest first; NTLM stands in for Negotiate, whose ticket would be the Linux user's and not these credentials */
    static constexpr struct { DWORD bits, winhttp; } order[] = { { 4, 2 }, { 3, 2 }, { 2, 8 }, { 1, 1 } };
    for (const auto &o : order) {
        if (!(offered & o.winhttp)) continue;
        std::shared_ptr<const Credentials> c;
        {
            tt::SysvScopedLock l(job.mu);
            for (const auto &have : job.credentials)
                if (have->target == target + 1 && have->scheme == o.bits && !have->user.empty()) c = have;
        }
        if (c) return winhttp().SetCredentials(request, target, o.winhttp, (LPCWSTR)c->user.c_str(), (LPCWSTR)c->pass.c_str(), nullptr);
    }
    return false;
}

/* sends an HTTP request with optional body and extra headers, waits for response headers */
static TransferError http_request(Transfer &t, const char16_t *verb, const std::u16string &url, const std::u16string &extra,
                                  const void *body, DWORD body_len, Request &r, DWORD *status)
{
    const WinHttp &w = winhttp();
    tt_url_components<WCHAR> u;
    if (!crack_url((LPCWSTR)url.c_str(), &u)) return http_error(t);
    std::u16string host((const char16_t *)u.lpszHostName, u.dwHostNameLength);
    std::u16string path((const char16_t *)u.lpszUrlPath, u.dwUrlPathLength);
    path.append((const char16_t *)u.lpszExtraInfo, u.dwExtraInfoLength);
    path = path.substr(0, path.find(u'#'));
    if (t.connection) w.CloseHandle(t.connection);
    t.connection = w.Connect(t.session, (LPCWSTR)host.c_str(), u.nPort, 0);
    void *h = t.connection ? w.OpenRequest(t.connection, (LPCWSTR)verb, (LPCWSTR)path.c_str(), nullptr, nullptr, nullptr,
                                           u.nScheme == 2 /* https */ ? 0x00800000u /* WINHTTP_FLAG_SECURE */ : 0) : nullptr;
    if (!h) return http_error(t);
    {
        tt::SysvScopedLock l(t.job.mu);
        if (t.job.run == t.run) r.h = t.job.request = h;
    }
    if (!r.h) { w.CloseHandle(h); return { S_FALSE }; }
    std::u16string headers = u"Accept: */*\r\nAccept-Encoding: identity\r\n" + extra;
    const std::u16string origin = origin_of(h);
    DWORD answered = 0;
    do {
        DWORD n = sizeof *status;
        if (!w.SendRequest(h, (LPCWSTR)headers.c_str(), (DWORD)headers.size(), (void *)body, body_len, body_len, 0) || !w.ReceiveResponse(h, nullptr) ||
            !w.QueryHeaders(h, 19u | 0x20000000u /* WINHTTP_QUERY_STATUS_CODE, FLAG_NUMBER */, nullptr, status, &n, nullptr)) return http_error(t);
    } while ((*status == 401 || *status == 407) && answer_challenge(t.job, h, origin, &answered));
    return {};
}
static TransferError http_get(Transfer &t, const std::u16string &url, const std::u16string &extra, Request &r, DWORD *status)
{
    return http_request(t, u"GET", url, extra, nullptr, 0, r, status);
}

static HANDLE create_hidden_temp_beside(const std::u16string &target, std::u16string *out_path)
{
    auto create = QMGR_API("kernel32", "CreateFileW", HANDLE (WINAPI *)(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
    size_t slash = target.find_last_of(u"\\/");
    std::u16string dir = slash == std::u16string::npos ? std::u16string() : target.substr(0, slash + 1);
    for (int i = 0;; i++) {
        uint16_t rnd = 0;
        tt_getrandom_full(&rnd, sizeof rnd, 0);
        char name[16];
        snprintf(name, sizeof name, "BIT%04X.tmp", rnd);
        std::u16string tmp = dir + tt_utf8_to_u16(name);
        HANDLE h = create((LPCWSTR)tmp.c_str(), 0x40000000u /* GENERIC_WRITE */, 1 /* FILE_SHARE_READ */, nullptr,
                          1 /* CREATE_NEW */, 2 /* FILE_ATTRIBUTE_HIDDEN */, nullptr);
        bool taken = h == INVALID_HANDLE_VALUE && tt_get_last_error() == 80 /* ERROR_FILE_EXISTS */;
        if (taken && i < 1000) continue;
        *out_path = h == INVALID_HANDLE_VALUE ? std::u16string() : std::move(tmp);
        return h;
    }
}

/* the temporary file, next to where Complete will put it: the one there is when resume, else a new one */
static HANDLE open_temp(JobData &job, FileData &f, const std::u16string &local, bool *resume, uint64_t expected,
                        std::u16string *tmp_out = nullptr)
{
    auto create = QMGR_API("kernel32", "CreateFileW", HANDLE (WINAPI *)(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
    std::u16string old_tmp;
    {
        tt::SysvScopedLock l(job.mu);
        old_tmp = f.tmp;
    }
    if (*resume && !old_tmp.empty()) {
        HANDLE h = create((LPCWSTR)old_tmp.c_str(), 0x40000000u /* GENERIC_WRITE */, 1 /* FILE_SHARE_READ */, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            LONGLONG sz = 0;
            if (QMGR_API("kernel32", "GetFileSizeEx", BOOL (WINAPI *)(HANDLE, LONGLONG *))(h, &sz) && sz >= 0 && (uint64_t)sz >= expected) {
                if (tmp_out) *tmp_out = std::move(old_tmp);
                return h;
            }
            QMGR_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(h);
        }
        *resume = false;
    }
    delete_file(old_tmp);
    std::u16string tmp;
    HANDLE h = create_hidden_temp_beside(local, &tmp);
    {
        tt::SysvScopedLock l(job.mu);
        f.tmp = tmp;
    }
    if (h != INVALID_HANDLE_VALUE) bits_persist_job_data(job);
    if (tmp_out) *tmp_out = std::move(tmp);
    return h;
}

static TransferError copy_body(Transfer &t, FileData &f, HANDLE file, void *request, uint64_t length, uint64_t *done, uint64_t max_file_bytes)
{
    std::vector<BYTE> buf(65536);
    while (length) {
        if (max_file_bytes != UINT64_MAX && *done > max_file_bytes)
            return remote_error(BG_E_MAX_DOWNLOAD_SIZE_LIMIT_REACHED_);
        DWORD n = 0, put = 0;
        if (!winhttp().ReadData(request, buf.data(), (DWORD)std::min<uint64_t>(length, buf.size()), &n)) return http_error(t);
        if (!n) return length == BG_SIZE_UNKNOWN_ ? TransferError{} : remote_error((HRESULT)0x80072EFE /* ERROR_WINHTTP_CONNECTION_ERROR */, true);
        if (max_file_bytes != UINT64_MAX && (uint64_t)n > max_file_bytes - *done)
            return remote_error(BG_E_MAX_DOWNLOAD_SIZE_LIMIT_REACHED_);
        if (!tt_file_write_host(file, buf.data(), n, &put, nullptr)) return local_error();
        if (put != n) return { (HRESULT)0x80070070 /* ERROR_DISK_FULL */, BG_ERROR_CONTEXT_LOCAL_FILE_, false };
        if (length != BG_SIZE_UNKNOWN_) length -= n;
        *done += n;
        tt::SysvScopedLock l(t.job.mu);
        f.bytes_transferred = *done;
        t.job.stuck_since = 0;
        if (t.job.run != t.run) return { S_FALSE };
        if (t.end && tt_monotonic_100ns() >= t.end) return remote_error(BG_E_MAXDOWNLOAD_TIMEOUT_);
    }
    return {};
}

static uint64_t job_max_file_bytes_locked(const JobData &job, const FileData &cur)
{
    if (!job.max_download_size) return UINT64_MAX;
    uint64_t prior = 0;
    for (const auto &x : job.files) {
        if (x.get() == &cur) continue;
        if (__builtin_add_overflow(prior, x->bytes_transferred, &prior)) return 0;
    }
    return prior >= job.max_download_size ? 0 : job.max_download_size - prior;
}

static TransferError transfer_http(Transfer &t, FileData &f, const std::u16string &url, const std::u16string &local, bool dynamic)
{
    auto seek = QMGR_API("kernel32", "SetFilePointerEx", BOOL (WINAPI *)(HANDLE, LONGLONG, LONGLONG *, DWORD));
    std::vector<BG_FILE_RANGE_> ranges;
    std::u16string cur_etag, cur_date;
    uint64_t done = 0, cur_total = BG_SIZE_UNKNOWN_, max_file_bytes = UINT64_MAX;
    bool has_tmp = false;
    {
        tt::SysvScopedLock l(t.job.mu);
        ranges = f.ranges;
        cur_etag = f.etag;
        cur_date = f.date;
        done = f.bytes_transferred;
        cur_total = f.bytes_total;
        has_tmp = !f.tmp.empty();
    }
    const bool ranged = !ranges.empty();
    /* resume both whole-file and ranged downloads from the saved offset when the server still has the same resource */
    const bool strong = !cur_etag.empty() && cur_etag[0] == u'"';
    bool resume = has_tmp && done && (cur_total == BG_SIZE_UNKNOWN_ || done < cur_total) && (strong || !cur_date.empty());
    size_t i = 0;
    uint64_t range_off = 0;
    if (ranged && resume) {
        uint64_t acc = 0;
        bool found = false;
        for (size_t k = 0; k < ranges.size(); k++) {
            if (ranges[k].Length == BG_LENGTH_TO_EOF_ || done - acc < ranges[k].Length) {
                i = k;
                range_off = done - acc;
                found = true;
                break;
            }
            acc += ranges[k].Length;
        }
        if (!found) { resume = false; i = 0; range_off = 0; }
    }
    HANDLE file = open_temp(t.job, f, local, &resume, done);
    if (file == INVALID_HANDLE_VALUE) return local_error();
    if (!resume) { i = 0; range_off = 0; }
    struct Closer { HANDLE h; ~Closer() { QMGR_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(h); } } closer{ file };
    auto set_done = [&](uint64_t n) {
        done = n;
        { tt::SysvScopedLock l(t.job.mu); f.bytes_transferred = n; }
        return seek(file, (LONGLONG)n, nullptr, 0 /* FILE_BEGIN */);
    };
    if (!set_done(resume ? done : 0)) return local_error();

    for (; i < (ranged ? ranges.size() : 1);) {
        BG_FILE_RANGE_ want = ranged ? ranges[i] : BG_FILE_RANGE_{ resume ? done : 0, BG_LENGTH_TO_EOF_ };
        if (ranged && resume && range_off) {
            want.InitialOffset += range_off;
            if (want.Length != BG_LENGTH_TO_EOF_) want.Length -= range_off;
        }
        std::u16string extra;
        if (ranged || resume)
            extra = u"Range: bytes=" + tt_utf8_to_u16(std::to_string(want.InitialOffset)) + u"-" +
                    (want.Length == BG_LENGTH_TO_EOF_ ? u"" : tt_utf8_to_u16(std::to_string(want.InitialOffset + want.Length - 1))) + u"\r\n";
        if (resume) extra += u"If-Range: " + (strong ? cur_etag : cur_date) + u"\r\n";
        Request r(t.job);
        bool restart_iter = false;
        TransferError step_err = [&]() -> TransferError {
            DWORD status = 0;
            TransferError e = http_get(t, url, extra, r, &status);
            if (e.code != S_OK) return e;
            std::u16string etag = http_header(r.h, 54 /* WINHTTP_QUERY_ETAG */), date = http_header(r.h, 11 /* WINHTTP_QUERY_LAST_MODIFIED */);
            uint64_t length = 0, first = 0, last = 0, total = BG_SIZE_UNKNOWN_;
            if (status == 206 && (ranged || resume)) {
                if (!content_range(r.h, &first, &last, &total)) return remote_error(BG_E_INSUFFICIENT_RANGE_SUPPORT_);
                const bool other = etag != cur_etag || date != cur_date || (!ranged && total != cur_total);
                if (resume && !ranged && (other || first != done || last != total - 1)) {
                    resume = false;
                    if (!set_done(0)) return local_error();
                    restart_iter = true;
                    return {};
                }
                if (resume && ranged && (other || first != want.InitialOffset)) {
                    resume = false; i = 0; range_off = 0;
                    if (!set_done(0)) return local_error();
                    restart_iter = true;
                    return {};
                }
                if (first != want.InitialOffset) return remote_error(BG_E_INVALID_SERVER_RESPONSE_);
                uint64_t end = want.Length == BG_LENGTH_TO_EOF_ ? total == BG_SIZE_UNKNOWN_ ? last : total - 1 : first + want.Length - 1;
                if (last != end) {
                    if (resume && ranged) {
                        resume = false; i = 0; range_off = 0;
                        if (!set_done(0)) return local_error();
                        restart_iter = true;
                        return {};
                    }
                    return remote_error(last < end ? BG_E_INVALID_RANGE_ : BG_E_INVALID_SERVER_RESPONSE_);
                }
                length = last - first + 1;
                if (ranged && i && !resume && (etag != cur_etag || date != cur_date)) return remote_error(BG_E_INVALID_SERVER_RESPONSE_, true);   /* a new version meanwhile: all again */
            } else if (status == 416 && resume) {
                resume = false; i = 0; range_off = 0;
                if (!set_done(0)) return local_error();
                restart_iter = true;
                return {};
            } else if (status == 416 && ranged) {
                return remote_error(BG_E_INVALID_RANGE_);
            } else if (status == 200 && ranged && resume) {
                /* If-Range did not match (resource changed): restart ranged download from scratch */
                resume = false; i = 0; range_off = 0;
                if (!set_done(0)) return local_error();
                restart_iter = true;
                return {};
            } else if (status == 200 && ranged) {
                return remote_error(BG_E_INSUFFICIENT_RANGE_SUPPORT_);
            } else if (status == 200) {
                std::u16string h = http_header(r.h, 5 /* WINHTTP_QUERY_CONTENT_LENGTH */);
                std::u16string_view s = h;
                if (!take_number(s, &total) || !s.empty()) {
                    if (!dynamic) return remote_error(BG_E_MISSING_FILE_SIZE_);
                    total = BG_SIZE_UNKNOWN_;
                }
                length = total;
                if (resume && !set_done(0)) return local_error();   /* another version: this answer is all of it */
                resume = false;
            } else {
                return remote_error(BG_E_HTTP_ERROR_0_ + (HRESULT)(status & 0xFFFFu), status >= 500);
            }
            cur_etag = etag;
            cur_date = date;
            {
                tt::SysvScopedLock l(t.job.mu);
                if (t.job.run != t.run) return { S_FALSE };
                t.job.state = BG_JOB_STATE_TRANSFERRING_;
                f.etag = cur_etag;
                f.date = cur_date;
                if (!ranged) {
                    f.bytes_total = total;
                    cur_total = total;
                } else if (total != BG_SIZE_UNKNOWN_) {
                    uint64_t sum = 0;
                    for (const auto &x : ranges) {
                        if (x.InitialOffset >= total || (x.Length != BG_LENGTH_TO_EOF_ && x.Length > total - x.InitialOffset)) return remote_error(BG_E_INVALID_RANGE_);
                        sum += x.Length == BG_LENGTH_TO_EOF_ ? total - x.InitialOffset : x.Length;   /* (none overlaps: at most total) */
                    }
                    f.bytes_total = sum;
                    cur_total = sum;
                }
                max_file_bytes = job_max_file_bytes_locked(t.job, f);
                if (max_file_bytes != UINT64_MAX) {
                    if ((cur_total != BG_SIZE_UNKNOWN_ && cur_total > max_file_bytes) ||
                        done > max_file_bytes ||
                        (length != BG_SIZE_UNKNOWN_ && length > max_file_bytes - done))
                        return remote_error(BG_E_MAX_DOWNLOAD_SIZE_LIMIT_REACHED_);
                }
            }
            bits_persist_job_data(t.job);
            e = copy_body(t, f, file, r.h, length, &done, max_file_bytes);
            if (e.code != S_OK) return e;
            resume = false;
            range_off = 0;
            i++;
            return {};
        }();
        r.close();
        if (step_err.code != S_OK) return step_err;
        if (restart_iter) continue;
    }
    if (!QMGR_API("kernel32", "SetEndOfFile", BOOL (WINAPI *)(HANDLE))(file)) return local_error();   /* (a longer part of an older version) */
    if (DWORD e = tt_handle_close_error(file)) { tt_set_last_error(e); return local_error(); }
    return {};
}

static TransferError bits_upload_error(void *req, DWORD status)
{
    std::u16string ec = http_custom_header(req, u"BITS-Error-Code");
    if (!ec.empty()) {
        std::string u8 = tt_u16_to_utf8(ec);
        char *ep = nullptr;
        unsigned long v = strtoul(u8.c_str(), &ep, 16);
        if (ep && ep != u8.c_str()) return remote_error((HRESULT)v, status >= 500);
    }
    if (status == 405 || status == 501) return remote_error(BG_E_INSUFFICIENT_HTTP_SUPPORT_);
    return remote_error(BG_E_HTTP_ERROR_0_ + (HRESULT)(status & 0xFFFFu), status >= 500 || status == 408);
}

static std::u16string resolve_reply_url(const std::u16string &base, const std::u16string &rel)
{
    if (is_http(rel)) return rel;
    tt_url_components<WCHAR> u;
    if (!crack_url((LPCWSTR)base.c_str(), &u)) return rel;
    std::u16string out = u.nScheme == 2 ? u"https://" : u"http://";
    out.append((const char16_t *)u.lpszHostName, u.dwHostNameLength);
    if ((u.nScheme == 1 && u.nPort != 80) || (u.nScheme == 2 && u.nPort != 443))
        out += u":" + tt_utf8_to_u16(std::to_string(u.nPort));
    if (!rel.empty() && rel[0] == u'/') {
        out += rel;
    } else {
        std::u16string p((const char16_t *)u.lpszUrlPath, u.dwUrlPathLength);
        size_t sl = p.find_last_of(u'/');
        out += (sl == std::u16string::npos ? u"/" : p.substr(0, sl + 1)) + rel;
    }
    return out;
}

static TransferError receive_upload_reply(Transfer &t, const std::u16string &base_url, const std::u16string &local, void *close_req)
{
    std::u16string reply_url = http_custom_header(close_req, u"BITS-Reply-URL");
    std::u16string target_dir;
    {
        tt::SysvScopedLock l(t.job.mu);
        target_dir = !t.job.reply_file.empty() ? t.job.reply_file : local;
    }
    std::u16string reply_tmp;
    HANDLE rf = create_hidden_temp_beside(target_dir, &reply_tmp);
    if (rf == INVALID_HANDLE_VALUE) return local_error();
    struct Closer {
        HANDLE h;
        void close_now() {
            if (h != INVALID_HANDLE_VALUE) {
                QMGR_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(h);
                h = INVALID_HANDLE_VALUE;
            }
        }
        ~Closer() { close_now(); }
    } closer{ rf };

    auto copy_reply_from = [&](void *req, uint64_t expected) -> TransferError {
        {
            tt::SysvScopedLock l(t.job.mu);
            t.job.reply_bytes_total = expected;
            t.job.reply_bytes_transferred = 0;
        }
        std::vector<BYTE> buf(65536);
        uint64_t got_tot = 0;
        while (expected == BG_SIZE_UNKNOWN_ || got_tot < expected) {
            DWORD want = expected == BG_SIZE_UNKNOWN_ ? (DWORD)buf.size() : (DWORD)std::min<uint64_t>(expected - got_tot, buf.size());
            DWORD n = 0, put = 0;
            if (!winhttp().ReadData(req, buf.data(), want, &n)) return http_error(t);
            if (!n) {
                if (expected != BG_SIZE_UNKNOWN_)
                    return remote_error((HRESULT)0x80072EFE, true);
                break;
            }
            if (!tt_file_write_host(rf, buf.data(), n, &put, nullptr)) return local_error();
            if (put != n) return { (HRESULT)0x80070070, BG_ERROR_CONTEXT_LOCAL_FILE_, false };
            got_tot += n;
            tt::SysvScopedLock l(t.job.mu);
            t.job.reply_bytes_transferred = got_tot;
            t.job.stuck_since = 0;
            if (t.job.run != t.run) return { S_FALSE };
        }
        return {};
    };

    TransferError e;
    if (!reply_url.empty()) {
        Request rr(t.job);
        DWORD st = 0;
        e = http_get(t, resolve_reply_url(base_url, reply_url), {}, rr, &st);
        if (e.code == S_OK && st != 200) e = remote_error(BG_E_HTTP_ERROR_0_ + (HRESULT)(st & 0xFFFFu), st >= 500);
        if (e.code == S_OK) {
            uint64_t cl = BG_SIZE_UNKNOWN_;
            std::u16string cl_s = http_header(rr.h, 5 /* WINHTTP_QUERY_CONTENT_LENGTH */);
            std::u16string_view sv = cl_s;
            if (!take_number(sv, &cl) || !sv.empty()) cl = BG_SIZE_UNKNOWN_;
            e = copy_reply_from(rr.h, cl);
        }
        rr.close();
    } else {
        uint64_t cl = 0;
        std::u16string cl_s = http_header(close_req, 5 /* WINHTTP_QUERY_CONTENT_LENGTH */);
        std::u16string_view sv = cl_s;
        if (!cl_s.empty() && take_number(sv, &cl) && sv.empty() && cl > 0)
            e = copy_reply_from(close_req, cl);
        else if (cl_s.empty())
            e = copy_reply_from(close_req, BG_SIZE_UNKNOWN_);
    }
    if (e.code != S_OK) { closer.close_now(); delete_file(reply_tmp); return e; }
    if (DWORD ce = tt_handle_close_error(rf)) { closer.close_now(); delete_file(reply_tmp); tt_set_last_error(ce); return local_error(); }
    closer.close_now();
    std::u16string old_reply_tmp;
    {
        tt::SysvScopedLock l(t.job.mu);
        if (!t.job.reply_tmp.empty() && t.job.reply_tmp != reply_tmp) old_reply_tmp = std::move(t.job.reply_tmp);
        t.job.reply_tmp = reply_tmp;
        if (t.job.reply_file.empty()) {
            t.job.reply_file = reply_tmp;
            t.job.reply_auto = true;
        }
        t.job.reply_bytes_total = t.job.reply_bytes_transferred;
        t.job.reply_ready = true;
    }
    if (!old_reply_tmp.empty()) delete_file(old_reply_tmp);
    return {};
}

static bool bits_sid_valid(const std::u16string &s)
{
    if (s.empty()) return false;
    for (char16_t c : s)
        if (c < 0x20 || c == 0x7F) return false;
    return true;
}

static TransferError transfer_upload(Transfer &t, FileData &f, const std::u16string &url, const std::u16string &local)
{
    auto create = QMGR_API("kernel32", "CreateFileW", HANDLE (WINAPI *)(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
    auto seek = QMGR_API("kernel32", "SetFilePointerEx", BOOL (WINAPI *)(HANDLE, LONGLONG, LONGLONG *, DWORD));
    HANDLE src = create((LPCWSTR)local.c_str(), 0x80000000u /* GENERIC_READ */, 5 /* FILE_SHARE_READ | DELETE */,
                        nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    if (src == INVALID_HANDLE_VALUE) return local_error();
    struct Closer { HANDLE h; ~Closer() { QMGR_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(h); } } closer{ src };
    LONGLONG fsz = 0;
    if (!QMGR_API("kernel32", "GetFileSizeEx", BOOL (WINAPI *)(HANDLE, LONGLONG *))(src, &fsz) || fsz < 0) return local_error();
    const uint64_t total = (uint64_t)fsz;

    std::u16string sid;
    uint64_t sent = 0;
    {
        tt::SysvScopedLock l(t.job.mu);
        f.bytes_total = total;
        sid = bits_sid_valid(f.upload_session_id) ? f.upload_session_id : std::u16string();
        sent = sid.empty() ? 0 : std::min(f.bytes_transferred, total);
    }

    /* Step 1: Create-Session */
    if (sid.empty()) {
        Request r(t.job);
        TransferError step_err = [&]() -> TransferError {
            DWORD st = 0;
            std::u16string hdrs = u"BITS-Packet-Type: Create-Session\r\n"
                                  u"BITS-Supported-Protocols: {7df0354d-249b-430f-820d-3d2a9bef4931}\r\n";
            TransferError e = http_request(t, u"BITS_POST", url, hdrs, nullptr, 0, r, &st);
            if (e.code != S_OK) return e;
            if (st != 200 && st != 201) return bits_upload_error(r.h, st);
            std::u16string ptype = http_custom_header(r.h, u"BITS-Packet-Type");
            sid = http_custom_header(r.h, u"BITS-Session-Id");
            if (!tt_u16_ascii_ieq(ptype, "Ack") || sid.empty())
                return remote_error(BG_E_INSUFFICIENT_HTTP_SUPPORT_);
            if (!bits_sid_valid(sid))
                return remote_error(BG_E_INVALID_SERVER_RESPONSE_);
            {
                tt::SysvScopedLock l(t.job.mu);
                if (t.job.run != t.run) return { S_FALSE };
                t.job.state = BG_JOB_STATE_TRANSFERRING_;
                f.upload_session_id = sid;
                f.bytes_transferred = 0;
            }
            bits_persist_job_data(t.job);
            return {};
        }();
        r.close();
        if (step_err.code != S_OK) return step_err;
    }

    /* Step 2: Fragment loop */
    std::vector<BYTE> buf(65536);
    int stalled = 0;
    while (sent < total) {
        if (!seek(src, (LONGLONG)sent, nullptr, 0 /* FILE_BEGIN */)) return local_error();
        DWORD want = (DWORD)std::min<uint64_t>(total - sent, buf.size());
        DWORD got = 0;
        if (!tt_file_read_host(src, buf.data(), want, &got, nullptr) || !got) return local_error();
        std::u16string hdrs = u"BITS-Packet-Type: Fragment\r\n"
                              u"BITS-Session-Id: " + sid + u"\r\n"
                              u"Content-Range: bytes " + tt_utf8_to_u16(std::to_string(sent)) + u"-" +
                              tt_utf8_to_u16(std::to_string(sent + got - 1)) + u"/" +
                              tt_utf8_to_u16(std::to_string(total)) + u"\r\n";
        Request r(t.job);
        TransferError step_err = [&]() -> TransferError {
            DWORD st = 0;
            TransferError e = http_request(t, u"BITS_POST", url, hdrs, buf.data(), got, r, &st);
            if (e.code != S_OK) return e;
            if (st != 200 && st != 201) return bits_upload_error(r.h, st);
            std::u16string ptype = http_custom_header(r.h, u"BITS-Packet-Type");
            if (!tt_u16_ascii_ieq(ptype, "Ack")) return remote_error(BG_E_INVALID_SERVER_RESPONSE_);
            uint64_t next_off = sent + got;
            std::u16string rcr = http_custom_header(r.h, u"BITS-Received-Content-Range");
            if (!rcr.empty()) {
                std::u16string_view sv = rcr;
                uint64_t parsed = 0;
                if (take_number(sv, &parsed) && sv.empty() && parsed <= total) next_off = parsed;
            }
            if (next_off <= sent) {
                if (++stalled >= 3) return remote_error(BG_E_INVALID_SERVER_RESPONSE_);
            } else {
                stalled = 0;
            }
            sent = next_off;
            {
                tt::SysvScopedLock l(t.job.mu);
                t.job.state = BG_JOB_STATE_TRANSFERRING_;
                f.bytes_transferred = sent;
                t.job.stuck_since = 0;
                if (t.job.run != t.run) return { S_FALSE };
                if (t.end && tt_monotonic_100ns() >= t.end) return remote_error(BG_E_MAXDOWNLOAD_TIMEOUT_);
            }
            return {};
        }();
        r.close();
        if (step_err.code != S_OK) return step_err;
    }

    /* Step 3: Close-Session */
    {
        Request r(t.job);
        TransferError step_err = [&]() -> TransferError {
            DWORD st = 0;
            std::u16string hdrs = u"BITS-Packet-Type: Close-Session\r\nBITS-Session-Id: " + sid + u"\r\n";
            TransferError e = http_request(t, u"BITS_POST", url, hdrs, nullptr, 0, r, &st);
            if (e.code != S_OK) return e;
            if (st != 200 && st != 201) return bits_upload_error(r.h, st);
            std::u16string ptype = http_custom_header(r.h, u"BITS-Packet-Type");
            if (!tt_u16_ascii_ieq(ptype, "Ack")) return remote_error(BG_E_INVALID_SERVER_RESPONSE_);
            if (t.job.type == 2 /* BG_JOB_TYPE_UPLOAD_REPLY */) {
                e = receive_upload_reply(t, url, local, r.h);
                if (e.code != S_OK) return e;
            }
            return {};
        }();
        r.close();
        if (step_err.code != S_OK) return step_err;
    }
    {
        tt::SysvScopedLock l(t.job.mu);
        f.upload_session_id.clear();
        f.bytes_total = total;
        f.bytes_transferred = total;
        f.completed = TRUE;
    }
    return {};
}

static TransferError transfer_file(Transfer &t, FileData &f)
{
    std::u16string url, local, proxy, bypass;
    DWORD usage;
    bool dynamic;
    int limit_ms = 300000;   /* no answer or no data for so long is an error */
    {
        tt::SysvScopedLock l(t.job.mu);
        url = f.remote_url;
        local = f.local_name;
        dynamic = t.job.dynamic_content;
        usage = t.job.proxy_usage;
        proxy = t.job.proxy_list;
        bypass = t.job.proxy_bypass;
    }
    uint64_t size = 0;
    if (is_http(url)) {
        if (!t.session) {
            t.session = winhttp().Open((LPCWSTR)u"Microsoft BITS/7.8", usage == 1 ? 1 /* WINHTTP_ACCESS_TYPE_NO_PROXY */ :
                                       usage == 2 ? 3 /* NAMED_PROXY */ : 4 /* AUTOMATIC_PROXY */,
                                       usage == 2 ? (LPCWSTR)proxy.c_str() : nullptr, usage == 2 && !bypass.empty() ? (LPCWSTR)bypass.c_str() : nullptr, 0);
            if (!t.session) return usage == 2 ? remote_error(BG_E_INVALID_PROXY_INFO_) : http_error(t);
        }
        if (t.end) {
            const uint64_t now = tt_monotonic_100ns();
            limit_ms = (int)std::min<uint64_t>((uint64_t)limit_ms, now < t.end ? (t.end - now) / 10000 + 1 : 1);
        }
        winhttp().SetTimeouts(t.session, limit_ms, std::min(limit_ms, 60000), limit_ms, limit_ms);
        if (t.job.type != 0 /* BG_JOB_TYPE_DOWNLOAD */)
            return transfer_upload(t, f, url, local);
        TransferError e = transfer_http(t, f, url, local, dynamic);
        if (e.code != S_OK) return e;
        tt::SysvScopedLock l(t.job.mu);
        f.bytes_total = f.bytes_transferred;
        f.completed = TRUE;
        return {};
    }
    if (t.job.type != 0 /* BG_JOB_TYPE_DOWNLOAD */) return remote_error(BG_E_PROTOCOL_NOT_AVAILABLE_);
    std::u16string src;
    if (!tt_file_url_to_win_path(url, &src) || src.empty()) return remote_error(BG_E_PROTOCOL_NOT_AVAILABLE_);
    uint64_t max_file_bytes = UINT64_MAX;
    {
        tt::SysvScopedLock l(t.job.mu);
        max_file_bytes = job_max_file_bytes_locked(t.job, f);
    }
    if (max_file_bytes != UINT64_MAX) {
        if (char *sp = tt_win_to_unix(tt_u16_to_utf8(src).c_str())) {
            struct stat st;
            bool over = (stat(sp, &st) == 0 && st.st_size >= 0 && (uint64_t)st.st_size > max_file_bytes);
            free(sp);
            if (over) return remote_error(BG_E_MAX_DOWNLOAD_SIZE_LIMIT_REACHED_);
        }
    }
    bool resume = false;
    std::u16string tmp;
    HANDLE file = open_temp(t.job, f, local, &resume, 0, &tmp);
    if (file == INVALID_HANDLE_VALUE) return local_error();
    QMGR_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(file);
    if (!tt_copy_file_over((LPCWSTR)src.c_str(), (LPCWSTR)tmp.c_str(), FALSE))
        return remote_error(last_error_hr());
    if (char *up = tt_win_to_unix(tt_u16_to_utf8(tmp).c_str())) {
        struct stat st;
        if (stat(up, &st) == 0 && st.st_size >= 0) size = (uint64_t)st.st_size;
        free(up);
    }
    tt::SysvScopedLock l(t.job.mu);
    f.bytes_total = f.bytes_transferred = size;
    f.completed = TRUE;
    return {};
}

/* ---- the end of a job is told to the program: its interface, or if that fails the command line ---- */
struct CallbackCall {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::shared_ptr<NotifyRef> iface;
    std::shared_ptr<JobData> job;
    std::shared_ptr<FileData> file;
    TransferError error;
    std::u16string prog, params;
    IContextCallback_ *home_pin = nullptr;
    int active_call = 0;
    CallbackCall *next_retired = nullptr;
    ~CallbackCall()
    {
        if (home_pin) home_pin->Release();
        pthread_mutex_destroy(&mu);
    }
    std::shared_ptr<NotifyRef> take_iface()
    {
        tt::SysvScopedLock l(mu);
        return std::move(iface);
    }
};
struct IfacePin {
    std::shared_ptr<NotifyRef> iface;
    IBackgroundCopyCallback_ *cb = nullptr;
    BackgroundCopyJobImpl *job = nullptr;
    BackgroundCopyErrorImpl *err = nullptr;
    IfacePin *next_retired = nullptr;
};
static CallbackCall *g_retired_cb_calls = nullptr;
static IfacePin *g_retired_iface_pins = nullptr;
static void cb_call_retire(CallbackCall *cc)
{
    if (!cc) return;
    CallbackCall *h = __atomic_load_n(&g_retired_cb_calls, __ATOMIC_RELAXED);
    do { cc->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_cb_calls, &h, cc, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
static void iface_pin_retire(IfacePin *pin)
{
    if (!pin) return;
    IfacePin *h = __atomic_load_n(&g_retired_iface_pins, __ATOMIC_RELAXED);
    do { pin->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_iface_pins, &h, pin, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
static void drop_iface_pin_now(IfacePin *box)
{
    if (!box) return;
    IBackgroundCopyCallback_ *cb = box->cb; box->cb = nullptr;
    BackgroundCopyJobImpl *job = box->job; box->job = nullptr;
    BackgroundCopyErrorImpl *err = box->err; box->err = nullptr;
    std::shared_ptr<NotifyRef> hold = std::move(box->iface);
    delete box;
    if (err) err->Release();
    if (job) job->Release();
    if (cb) tt::com_release_safe(cb);
    hold.reset();
}
static void drop_cb_call_now(CallbackCall *cc)
{
    if (!cc) return;
    std::shared_ptr<NotifyRef> hold = cc->take_iface();
    IContextCallback_ *hp = cc->home_pin;
    cc->home_pin = nullptr;
    delete cc;
    if (hp) hp->Release();
    hold.reset();
}
/* Drained ONLY from normal COM/worker entrypoints (never from TT_RETIRE_DRAIN_HOOK) because ~NotifyRef calls guest COM Release(). */
static void cb_call_drain_retired()
{
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) return;
    if (__atomic_load_n(&g_retired_iface_pins, __ATOMIC_ACQUIRE)) {
        tt::UnwindUndo repush_p(nullptr, [](void *p) {
            auto *rem = static_cast<IfacePin *>(p);
            if (!rem) return;
            IfacePin *tail = rem;
            while (tail->next_retired) tail = tail->next_retired;
            IfacePin *h = __atomic_load_n(&g_retired_iface_pins, __ATOMIC_RELAXED);
            do { tail->next_retired = h; }
            while (!__atomic_compare_exchange_n(&g_retired_iface_pins, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        }, /*at_end=*/true);
        IfacePin *plist = nullptr;
        {
            tt::NoStop ns;
            plist = __atomic_exchange_n(&g_retired_iface_pins, (IfacePin *)nullptr, __ATOMIC_ACQ_REL);
            repush_p.held(plist);
        }
        while (plist) {
            IfacePin *n = plist->next_retired;
            {
                tt::NoStop ns;
                repush_p.held(n);
                plist->next_retired = nullptr;
            }
            drop_iface_pin_now(plist);
            plist = n;
        }
        repush_p.end();
    }
    if (__atomic_load_n(&g_retired_cb_calls, __ATOMIC_ACQUIRE)) {
        tt::UnwindUndo repush_c(nullptr, [](void *p) {
            auto *rem = static_cast<CallbackCall *>(p);
            if (!rem) return;
            CallbackCall *tail = rem;
            while (tail->next_retired) tail = tail->next_retired;
            CallbackCall *h = __atomic_load_n(&g_retired_cb_calls, __ATOMIC_RELAXED);
            do { tail->next_retired = h; }
            while (!__atomic_compare_exchange_n(&g_retired_cb_calls, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        }, /*at_end=*/true);
        CallbackCall *clist = nullptr;
        {
            tt::NoStop ns;
            clist = __atomic_exchange_n(&g_retired_cb_calls, (CallbackCall *)nullptr, __ATOMIC_ACQ_REL);
            repush_c.held(clist);
        }
        while (clist) {
            CallbackCall *n = clist->next_retired;
            {
                tt::NoStop ns;
                repush_c.held(n);
                clist->next_retired = nullptr;
            }
            if (__atomic_load_n(&clist->active_call, __ATOMIC_ACQUIRE) != 0)
                cb_call_retire(clist);
            else
                drop_cb_call_now(clist);
            clist = n;
        }
        repush_c.end();
    }
}
static HRESULT WINAPI call_interface(void *p)
{
    CallbackCall &c = *(CallbackCall *)p;
    tt::UnwindUndo active_undo(nullptr, [](void *x) {
        if (x) __atomic_sub_fetch(&static_cast<CallbackCall *>(x)->active_call, 1, __ATOMIC_ACQ_REL);
    }, /*at_end=*/true);
    {
        tt::NoStop ns;
        __atomic_add_fetch(&c.active_call, 1, __ATOMIC_ACQ_REL);
        active_undo.held(&c);
    }
    IfacePin *pin = new (std::nothrow) IfacePin{ c.take_iface() };
    if (!pin) {
        tt::NoStop ns;
        active_undo.end();
        __atomic_sub_fetch(&c.active_call, 1, __ATOMIC_ACQ_REL);
        return E_OUTOFMEMORY;
    }
    auto drop_pin = [](void *x) {
        if (!x) return;
        auto *box = static_cast<IfacePin *>(x);
        if (tt_unwind_ending || tt_nosuspend != 0) {
            iface_pin_retire(box);
            return;
        }
        drop_iface_pin_now(box);
    };
    tt::UnwindUndo pin_undo(pin, drop_pin, /*at_end=*/true);
    IBackgroundCopyCallback_ *cb = nullptr;
    HRESULT hr = E_NOINTERFACE;
    if (pin->iface && tt_probe_com_slots(pin->iface->p, { 0 }, false)) {
        GUID giid = IID_IBackgroundCopyCallback_;
        tt::AppCall app;
        hr = pin->iface->p->QueryInterface(giid, (void **)&cb);
    }
    if (hr >= 0 && !tt_probe_com_iface(cb, 6, true)) hr = E_NOINTERFACE;
    if (hr >= 0) {
        { tt::NoStop ns; pin->cb = cb; }
        auto *job = new (std::nothrow) BackgroundCopyJobImpl(c.job);
        if (job) { tt::NoStop ns; pin->job = job; }
        auto *err = new (std::nothrow) BackgroundCopyErrorImpl(c.job, c.file, c.error);
        if (err) { tt::NoStop ns; pin->err = err; }
        hr = E_OUTOFMEMORY;
        if (job && err) {
            tt::AppCall app;
            hr = c.error.code == S_OK ? cb->JobTransferred(job) : cb->JobError(job, err);
        }
    }
    {
        tt::NoStop ns;
        pin_undo.end();
        iface_pin_retire(pin);
        active_undo.end();
        __atomic_sub_fetch(&c.active_call, 1, __ATOMIC_ACQ_REL);
    }
    cb_call_drain_retired();   /* its last Release belongs on this thread too */
    return hr;
}
static uint32_t second_ms();
static void notify_end(const std::shared_ptr<JobData> &job, uint32_t run)
{
    cb_call_drain_retired();
    CallbackCall *c = new (std::nothrow) CallbackCall();
    if (!c) return;
    auto unwind_cb_call = [](void *x) {
        if (!x) return;
        auto *cc = static_cast<CallbackCall *>(x);
        if (tt_unwind_ending || tt_nosuspend != 0) {
            cb_call_retire(cc);
            return;
        }
        drop_cb_call_now(cc);
    };
    tt::UnwindUndo c_undo(c, unwind_cb_call, /*at_end=*/true);
    auto finish_cb_call = [&]() {
        {
            tt::NoStop ns;
            c_undo.end();
            cb_call_retire(c);
        }
        cb_call_drain_retired();
    };
    DWORD expected_state = BG_JOB_STATE_TRANSFERRED_;
    bool skip = false;
    {
        tt::SysvScopedLock l(job->mu);
        if (job->run != run) {
            skip = true;
        } else {
            const bool ok = job->state == BG_JOB_STATE_TRANSFERRED_;
            expected_state = job->state;
            if ((job->notify_flags & BG_NOTIFY_DISABLE_) || !(job->notify_flags & (ok ? BG_NOTIFY_JOB_TRANSFERRED_ : BG_NOTIFY_JOB_ERROR_))) {
                skip = true;
            } else {
                c->iface = job->notify_iface;
                c->job = job;
                if (!ok) { c->error = job->error; c->file = job->error_file; }
                c->prog = job->notify_prog;
                c->params = job->notify_params;
            }
        }
    }
    if (skip) { finish_cb_call(); return; }
    if (c->iface) {
        /* in the apartment the program gave it in, as COM would; hold MTA via tt_com_mta_usage so DeleteFiber/TerminateThread never leaks com_init */
        tt::UnwindUndo mta_undo((void *)nullptr, [](void *p) {
            if (p) tt_com_mta_retire_drop(false);
        }, /*at_end=*/true);
        {
            tt::NoStop ns;
            tt_com_mta_usage(1);
            mta_undo.held((void *)1);
        }
        /* SEH/longjmp only (at_end=false): drop iface while MTA is still held; TerminateThread/DeleteFiber retires c via c_undo (at_end=true). */
        tt::UnwindUndo iface_undo(c, [](void *x) {
            if (!x || tt_unwind_ending) return;
            static_cast<CallbackCall *>(x)->take_iface();
        });
        IContextCallback_ *home = c->iface->home;
        if (home) {
            home->AddRef();
            tt::NoStop ns;
            c->home_pin = home;
        }
        HRESULT hr = home ? home->ContextCallback(call_interface, c, &IID_IBackgroundCopyCallback_, 5, nullptr) : call_interface(c);
        c->take_iface();
        iface_undo.end();
        if (home) {
            {
                tt::NoStop ns;
                c->home_pin = nullptr;
            }
            home->Release();
        }
        {
            tt::NoStop ns;
            mta_undo.end();
            tt_com_mta_retire_drop(false);
        }
        tt_com_mta_drain_retired();
        if (hr >= 0) { finish_cb_call(); return; }
    }
    std::u16string prog = std::move(c->prog);
    std::u16string params = std::move(c->params);
    finish_cb_call();
    if (prog.empty()) return;

    auto create_proc = QMGR_API("kernel32", "CreateProcessW", BOOL (WINAPI *)(LPCWSTR, LPWSTR, void *, void *, BOOL, DWORD, void *, LPCWSTR, void *, void *));
    auto wait_single = QMGR_API("kernel32", "WaitForSingleObject", DWORD (WINAPI *)(HANDLE, DWORD));
    auto get_exit    = QMGR_API("kernel32", "GetExitCodeProcess", BOOL (WINAPI *)(HANDLE, DWORD *));
    auto wait_addr   = QMGR_API("kernel32", "WaitOnAddress", BOOL (WINAPI *)(volatile void *, void *, SIZE_T, DWORD));
    auto close       = QMGR_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE));

    const DWORD need_flag = (expected_state == BG_JOB_STATE_TRANSFERRED_) ? BG_NOTIFY_JOB_TRANSFERRED_ : BG_NOTIFY_JOB_ERROR_;
    for (;;) {
        uint64_t wait_ms = 60000;
        {
            tt::SysvScopedLock l(job->mu);
            if (job->run != run || job->state != expected_state ||
                (job->notify_flags & BG_NOTIFY_DISABLE_) || !(job->notify_flags & need_flag))
                return;
            prog = job->notify_prog;
            params = job->notify_params;
            if (prog.empty()) return;
            wait_ms = std::min<uint64_t>((uint64_t)job->min_retry_delay * second_ms(), 0xFFFFFFFEu);
        }
        struct { DWORD cb; void *p[3]; DWORD d[8]; WORD w[2]; void *q[4]; } si = {};   /* STARTUPINFOW */
        static_assert(sizeof si == (sizeof(void *) == 8 ? 104 : 68), "STARTUPINFOW");
        struct { HANDLE process, thread; DWORD pid, tid; } pi = {};
        si.cb = sizeof si;
        std::u16string cmdline = params;
        tt_spawn_no_job = true;   /* BITS' service starts it on Windows */
        const BOOL ok = create_proc(
                (LPCWSTR)prog.c_str(), cmdline.empty() ? nullptr : (LPWSTR)cmdline.data(), nullptr, nullptr, FALSE,
                0x10 /* CREATE_NEW_CONSOLE: a service has none */, nullptr, nullptr, &si, &pi);
        tt_spawn_no_job = false;
        if (!ok) {
            TT_FIXME("BITS: the notification program of a job does not start (error %u)\n", (unsigned)tt_get_last_error());
        } else {
            close(pi.thread);
            bool succeeded = false;
            for (;;) {
                DWORD wr = wait_single(pi.process, 50);
                if (wr != 258u /* WAIT_TIMEOUT */) {
                    if (wr == 0 /* WAIT_OBJECT_0 */) {
                        DWORD ec = 0;
                        succeeded = (get_exit(pi.process, &ec) && ec == 0);
                    }
                    break;
                }
                tt::SysvScopedLock l(job->mu);
                if (job->run != run || job->state != expected_state ||
                    (job->notify_flags & BG_NOTIFY_DISABLE_) || !(job->notify_flags & need_flag)) {
                    close(pi.process);
                    return;
                }
            }
            close(pi.process);
            if (succeeded) return;
        }
        wait_addr(&job->run, &run, sizeof run, (DWORD)wait_ms);
    }
}

/* a second of the retry and time limits; shorter for the tests */
static uint32_t second_ms()
{
    static const uint32_t ms = [] {
        const char *k = getenv("TITANIA_TEST_HOOKS"), *v = getenv("TITANIA_TEST_BITS_SECOND_MS");
        int n = k && !strcmp(k, "1") && v ? atoi(v) : 0;
        return n > 0 ? (uint32_t)n : 1000u;
    }();
    return ms;
}

static void run_job(const std::shared_ptr<JobData> &job)
{
    const pid_t me = tt_current()->tid;
    for (;;) {
        uint32_t run;
        uint64_t began = tt_monotonic_100ns(), wait_ms = 0;
        const uint64_t second = second_ms() * 10000ull;
        {
            tt::SysvScopedLock l(job->mu);
            if (job->state != BG_JOB_STATE_QUEUED_) { job->worker = false; return; }
            job->state = BG_JOB_STATE_CONNECTING_;
            run = job->run;
            job->busy.enter();
        }
        TransferError e;
        {
            Transfer t(*job, run);
            for (std::shared_ptr<FileData> f;;) {
                {
                    tt::SysvScopedLock l(job->mu);
                    if (job->run != run) { e.code = S_FALSE; break; }
                    if (job->max_download_time) {
                        uint64_t limit = (uint64_t)job->max_download_time * second;
                        uint64_t rem = limit > job->used_100ns ? limit - job->used_100ns : 0;
                        t.end = __builtin_add_overflow(began, rem, &t.end) ? UINT64_MAX : t.end;
                    } else {
                        t.end = 0;
                    }
                    auto next = std::find_if(job->files.begin(), job->files.end(), [](const auto &x) { return !x->completed; });
                    if (next == job->files.end()) {
                        job->state = BG_JOB_STATE_TRANSFERRED_;
                        job->times.ModificationTime = job->times.TransferCompletionTime = bits_now_ft();
                        break;
                    }
                    f = *next;
                }
                e = transfer_file(t, *f);
                if (e.code != S_OK) {
                    tt::SysvScopedLock l(job->mu);
                    if (job->run != run) { e.code = S_FALSE; break; }
                    job->error_file = f;
                    break;
                }
                bits_persist_job_data(*job);
            }
            t.close();
        }
        {
            tt::SysvScopedLock l(job->mu);
            job->busy.leave(me);
            pthread_cond_broadcast(&job->idle);
            const uint64_t now = tt_monotonic_100ns();
            if (job->run != run) continue;   /* stopped, and perhaps started again */
            job->used_100ns += now - began;
            if (e.code != S_OK) {
                if (!job->stuck_since) job->stuck_since = now;
                const uint64_t stuck = (now - job->stuck_since) / second;
                if (job->min_retry_delay > job->no_progress_timeout || stuck >= job->no_progress_timeout) e.transient = false;
                job->error = e;
                job->error_count++;
                job->state = e.transient ? BG_JOB_STATE_TRANSIENT_ERROR_ : BG_JOB_STATE_ERROR_;
                job->times.ModificationTime = bits_now_ft();
                wait_ms = std::min<uint64_t>((uint64_t)job->min_retry_delay * second_ms(), 0xFFFFFFFEu);
            }
            if (!e.transient) job->worker = false;   /* before the callback, which may end this thread */
        }
        bits_persist_job_data(*job);
        if (!e.transient) { notify_end(job, run); return; }
        QMGR_API("kernel32", "WaitOnAddress", BOOL (WINAPI *)(volatile void *, void *, SIZE_T, DWORD))(&job->run, &run, sizeof run, (DWORD)wait_ms);
        tt::SysvScopedLock l(job->mu);
        if (job->run == run && job->state == BG_JOB_STATE_TRANSIENT_ERROR_) job->state = BG_JOB_STATE_QUEUED_;
    }
}
static DWORD WINAPI job_thread(void *p)
{
    std::unique_ptr<std::shared_ptr<JobData>> job((std::shared_ptr<JobData> *)p);
    run_job(*job);
    return 0;
}

static HRESULT start_job(const std::shared_ptr<JobData> &job)
{
    cb_call_drain_retired();
    bits_sync_job_from_disk(*job);
    bool now, fresh;
    void *request;
    DWORD before = BG_JOB_STATE_SUSPENDED_;
    {
        tt::SysvScopedLock l(job->mu);
        if (is_terminal(job->state)) return BG_E_INVALID_STATE_;
        if (job->files.empty()) return BG_E_EMPTY_;
        if (job->state <= BG_JOB_STATE_TRANSFERRING_) return S_OK;   /* it runs */
        const bool all = std::all_of(job->files.begin(), job->files.end(), [](const auto &f) { return f->completed; });
        if (job->state == BG_JOB_STATE_TRANSFERRED_ && all) return S_OK;
        /* local files are copied at once, but a callback or notify command never runs synchronously inside Resume */
        now = !job->notify_iface && job->notify_prog.empty() && std::none_of(job->files.begin(), job->files.end(), [](const auto &f) { return !f->completed && is_http(f->remote_url); });
        before = job->state;
        job->state = BG_JOB_STATE_QUEUED_;
        job->used_100ns = 0;
        job->stuck_since = 0;
        request = stop_transfer(*job);
        fresh = !std::exchange(job->worker, true);
    }
    transfer_stopped(*job, request);
    if (!bits_persist_job_data(*job, true)) {
        tt::SysvScopedLock l(job->mu);
        if (fresh) job->worker = false;
        if (is_terminal(job->state)) return BG_E_INVALID_STATE_;
        if (fresh) job->state = before;
        return E_FAIL;
    }
    if (!fresh) return S_OK;   /* the job's thread goes on with it */
    if (now) { run_job(job); return S_OK; }
    auto *arg = new (std::nothrow) std::shared_ptr<JobData>(job);
    HANDLE h = arg ? QMGR_API("kernel32", "CreateThread", HANDLE (WINAPI *)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *))(
                         nullptr, 0, job_thread, arg, 0, nullptr) : nullptr;
    if (!h) {
        delete arg;
        tt::SysvScopedLock l(job->mu);
        job->worker = false;
        if (!is_terminal(job->state)) job->state = BG_JOB_STATE_SUSPENDED_;
        return E_OUTOFMEMORY;
    }
    QMGR_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(h);
    return S_OK;
}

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
        ULONG zero = 0;
        if (pceltFetched && !tt_probe_poke_copy(pceltFetched, &zero, sizeof(zero))) return E_POINTER;
        size_t rbytes = 0;
        if (celt > 0) {
            if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(*rgelt), &rbytes) || !tt_mem_writable(rgelt, rbytes))
                return E_POINTER;
        }
        std::vector<std::shared_ptr<JobData>> batch;
        size_t start = 0;
        {
            tt::SysvScopedLock l(mu_);
            start = pos_;
            size_t avail = pos_ < items_.size() ? items_.size() - pos_ : 0;
            size_t take = std::min<size_t>(celt, avail);
            if (take && !tt::try_vec_grow(batch, take)) return E_OUTOFMEMORY;
            for (size_t i = 0; i < take; i++) batch.push_back(items_[pos_++]);
        }
        std::vector<IBackgroundCopyJob_ *> staged;
        if (!batch.empty() && !tt::try_vec_grow(staged, batch.size())) {
            tt::SysvScopedLock l(mu_);
            if (pos_ == start + batch.size()) pos_ = start;
            return E_OUTOFMEMORY;
        }
        for (size_t i = 0; i < batch.size(); i++) {
            auto *j = new (std::nothrow) BackgroundCopyJobImpl(batch[i]);
            if (!j) {
                for (auto *p : staged) p->Release();
                tt::SysvScopedLock l(mu_);
                if (pos_ == start + batch.size()) pos_ = start;
                return E_OUTOFMEMORY;
            }
            staged.push_back(j);
        }
        ULONG fetched = (ULONG)staged.size();
        size_t copy_bytes = staged.size() * sizeof(*rgelt);
        bool ok = !pceltFetched || tt_poke_copy(pceltFetched, &fetched, sizeof(fetched));
        bool poked_out = false;
        if (ok && copy_bytes) {
            poked_out = true;
            ok = tt_poke_copy(rgelt, staged.data(), copy_bytes);
        }
        if (!ok) {
            if (poked_out) {
                size_t wiped = 0;
                tt_poke_zero(rgelt, copy_bytes, &wiped);
            }
            if (pceltFetched) tt_poke_copy(pceltFetched, &zero, sizeof(zero));
            for (auto *p : staged) p->Release();
            tt::SysvScopedLock l(mu_);
            if (pos_ == start + batch.size()) pos_ = start;
            return E_POINTER;
        }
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
        { tt::SysvScopedLock l(mu_); p = pos_; }
        IEnumBackgroundCopyJobs_ *obj = new (std::nothrow) EnumBackgroundCopyJobsImpl(items_, p);
        if (!obj) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(ppenum, &obj, sizeof(obj))) { obj->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetCount(ULONG *puCount) override
    {
        if (!puCount || !tt_mem_writable(puCount, sizeof(*puCount))) return E_POINTER;
        *puCount = (ULONG)items_.size();
        return S_OK;
    }
};

static void bits_copy_loaded_locked(JobData &dst, const JobData &src)
{
    dst.owner_pid = src.owner_pid;
    dst.rev = src.rev;
    dst.ever_persisted = dst.ever_persisted || src.ever_persisted;
    dst.disk_ino = src.disk_ino;
    dst.disk_mtime_sec = src.disk_mtime_sec;
    dst.disk_mtime_nsec = src.disk_mtime_nsec;
    dst.disk_size = src.disk_size;
    dst.type = src.type;
    dst.state = src.state;
    dst.priority = src.priority;
    dst.notify_flags = src.notify_flags;
    dst.min_retry_delay = src.min_retry_delay;
    dst.no_progress_timeout = src.no_progress_timeout;
    dst.proxy_usage = src.proxy_usage;
    dst.acl_flags = src.acl_flags;
    dst.peer_caching_flags = src.peer_caching_flags;
    dst.max_download_time = src.max_download_time;
    dst.cost_flags = src.cost_flags;
    dst.notification_clsid = src.notification_clsid;
    dst.dynamic_content = src.dynamic_content;
    dst.high_performance = src.high_performance;
    dst.max_download_size = src.max_download_size;
    dst.use_stored_credentials = src.use_stored_credentials;
    dst.min_notification_interval_ms = src.min_notification_interval_ms;
    dst.on_demand_mode = src.on_demand_mode;
    dst.display_name = src.display_name;
    dst.description = src.description;
    dst.proxy_list = src.proxy_list;
    dst.proxy_bypass = src.proxy_bypass;
    dst.notify_prog = src.notify_prog;
    dst.notify_params = src.notify_params;
    dst.reply_file = src.reply_file;
    dst.reply_tmp = src.reply_tmp;
    dst.reply_bytes_total = src.reply_bytes_total;
    dst.reply_bytes_transferred = src.reply_bytes_transferred;
    dst.reply_ready = src.reply_ready;
    dst.reply_auto = src.reply_auto;
    dst.times = src.times;
    bits_copy_files_deep(dst, src);
    dst.error = src.error;
    dst.error_count = src.error_count;
}

static std::vector<std::shared_ptr<JobData>> snapshot_all_jobs()
{
    std::vector<std::shared_ptr<JobData>> snap;
    std::vector<std::pair<GUID, std::shared_ptr<JobData>>> adopt_candidates;
    const uint32_t my_pid = (uint32_t)getpid();
    /* Include jobs created in other processes within the same prefix (qmgr:test_globalness, BITS-1). */
    std::string dir = bits_store_dir();
    std::vector<GUID> disk_ids;
    bool dir_opened = false;
    if (!dir.empty()) {
        DIR *d = opendir(dir.c_str());
        if (d) {
            dir_opened = true;
            while (struct dirent *de = readdir(d)) {
                std::string fn = de->d_name;
                if (fn.size() != 40 || fn.compare(36, 4, ".job") != 0) continue;
                GUID id{};
                if (!tt_guid_parse_a(fn.c_str(), 36, &id, TT_GUID_BARE_ONLY)) continue;
                disk_ids.push_back(id);
                std::shared_ptr<JobData> existing;
                {
                    tt::SysvScopedLock l(g_jobs_lock);
                    for (const auto &j : g_jobs) if (j->id == id) { existing = j; break; }
                }
                if (existing) {
                    bool can_refresh = false, foreign = false;
                    {
                        tt::SysvScopedLock l(existing->mu);
                        can_refresh = !existing->worker && !is_terminal(existing->state);
                        foreign = existing->owner_pid != my_pid;
                    }
                    if (!can_refresh) continue;
                    JobData loaded;
                    bool owner_dead = false;
                    if (!bits_read_job_file(dir + "/" + fn, id, loaded, &owner_dead)) continue;
                    bool want_adopt = false;
                    {
                        tt::SysvScopedLock l(existing->mu);
                        if (!existing->worker && !is_terminal(existing->state)) {
                            if (loaded.rev > existing->rev || (foreign && loaded.rev == existing->rev))
                                bits_copy_loaded_locked(*existing, loaded);
                            if (owner_dead && existing->owner_pid != my_pid &&
                                (existing->state <= BG_JOB_STATE_TRANSFERRING_ || existing->state == BG_JOB_STATE_TRANSIENT_ERROR_))
                                want_adopt = true;
                        }
                    }
                    if (want_adopt) adopt_candidates.push_back({ id, existing });
                    continue;
                }
                auto jd = tt::try_make_shared<JobData>();
                if (!jd) continue;
                bool owner_dead = false;
                if (!bits_read_job_file(dir + "/" + fn, id, *jd, &owner_dead)) continue;
                bool want_adopt = owner_dead && (jd->state <= BG_JOB_STATE_TRANSFERRING_ || jd->state == BG_JOB_STATE_TRANSIENT_ERROR_);
                std::shared_ptr<JobData> target = jd;
                {
                    tt::SysvScopedLock l(g_jobs_lock);
                    bool dup = false;
                    for (const auto &j : g_jobs) if (j->id == id) { target = j; dup = true; break; }
                    if (!dup) {
                        if (tt::try_vec_grow(g_jobs, g_jobs.size() + 1)) g_jobs.push_back(jd);
                        else want_adopt = false;
                    }
                }
                if (want_adopt) adopt_candidates.push_back({ id, target });
            }
            closedir(d);
        }
    }
    /* Cross-process serialized adoption: claim owner_pid on disk under flock before starting worker */
    for (const auto &cand : adopt_candidates) {
        const GUID &id = cand.first;
        const std::shared_ptr<JobData> &jd = cand.second;
        std::string full = dir + "/" + tt_guid_format_a(id, false, false) + ".job";
        bool adopted = false;
        {
            tt::ScopedFlockFd fl;
            if (!bits_lock_store(dir, fl)) continue;
            JobData fresh;
            bool owner_dead = false;
            if (!bits_read_job_file(full, id, fresh, &owner_dead)) continue;
            if (!owner_dead || !(fresh.state <= BG_JOB_STATE_TRANSFERRING_ || fresh.state == BG_JOB_STATE_TRANSIENT_ERROR_)) {
                tt::SysvScopedLock l(jd->mu);
                if (!jd->worker && jd->owner_pid != my_pid && !is_terminal(jd->state))
                    bits_copy_loaded_locked(*jd, fresh);
                continue;
            }
            fresh.owner_pid = my_pid;
            fresh.state = BG_JOB_STATE_QUEUED_;
            fresh.rev++;
            tt::TryBuf buf;
            if (!bits_serialize_job_locked(fresh, buf)) continue;
            struct stat st{};
            if (!bits_write_job_file_locked(dir, id, buf, &st)) continue;
            bits_set_stat_locked(fresh, st);
            fresh.ever_persisted = true;
            tt::SysvScopedLock l(jd->mu);
            if (!jd->worker && !is_terminal(jd->state)) {
                bits_copy_loaded_locked(*jd, fresh);
                jd->state = BG_JOB_STATE_SUSPENDED_;
                adopted = true;
            }
        }
        if (adopted) start_job(jd);
    }
    {
        tt::SysvScopedLock l(g_jobs_lock);
        /* Drop cached jobs whose .job file was removed by another process */
        if (dir_opened) {
            std::erase_if(g_jobs, [&](const std::shared_ptr<JobData> &j) {
                tt::SysvScopedLock jl(j->mu);
                if (j->worker || (j->owner_pid == my_pid && !j->ever_persisted)) return false;
                for (const auto &did : disk_ids) if (did == j->id) return false;
                return true;
            });
        }
        snap = g_jobs;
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
        cb_call_drain_retired();
        if (!DisplayName || !pJobId || !ppJob)
            return (HRESULT)0x800706F4u; /* HRESULT_FROM_WIN32(RPC_X_NULL_REF_POINTER) */
        if (!tt_mem_writable(pJobId, sizeof(*pJobId))) return E_POINTER;
        IBackgroundCopyJob_ *null_job = nullptr;
        if (!tt_probe_poke_copy(ppJob, &null_job, sizeof null_job)) return E_POINTER;
        if (Type > 2u) return E_INVALIDARG;
        std::u16string name;
        if (!probe_u16(DisplayName, name)) return E_INVALIDARG;

        auto jd = tt::try_make_shared<JobData>();
        if (!jd) return E_OUTOFMEMORY;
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
            tt::SysvScopedLock l(g_jobs_lock);
            if (!tt::try_vec_grow(g_jobs, g_jobs.size() + 1)) {
                l.unlock();
                job->Release();
                return E_OUTOFMEMORY;
            }
            g_jobs.push_back(jd);
        }
        if (!bits_persist_job_data(*jd, true)) {
            remove_job_from_manager(jd->id);
            job->Release();
            return E_FAIL;
        }
        GUID out_id = jd->id;
        IBackgroundCopyJob_ *out_job = job;
        if (!tt_probe_poke_copy(pJobId, &out_id, sizeof out_id) ||
            !tt_probe_poke_copy(ppJob, &out_job, sizeof out_job)) {
            remove_job_from_manager(jd->id);
            job->Release();
            (void)tt_probe_poke_copy(ppJob, &null_job, sizeof null_job);
            return E_POINTER;
        }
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
                IBackgroundCopyJob_ *obj = new (std::nothrow) BackgroundCopyJobImpl(jd);
                if (!obj) return E_OUTOFMEMORY;
                if (!tt_probe_poke_copy(ppJob, &obj, sizeof(obj))) { obj->Release(); return E_POINTER; }
                return S_OK;
            }
        }
        return BG_E_NOT_FOUND_;
    }
    HRESULT WINAPI EnumJobs(DWORD dwFlags, IEnumBackgroundCopyJobs_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(*ppEnum))) return E_POINTER;
        *ppEnum = nullptr;
        if (dwFlags & ~1u /* BG_JOB_ENUM_ALL_USERS */) return E_INVALIDARG;
        IEnumBackgroundCopyJobs_ *obj = new (std::nothrow) EnumBackgroundCopyJobsImpl(snapshot_all_jobs());
        if (!obj) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(ppEnum, &obj, sizeof(obj))) { obj->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetErrorDescription(HRESULT hResult, DWORD LanguageId, LPWSTR *pErrorDescription) override
    {
        (void)LanguageId;
        if (!pErrorDescription || !tt_mem_writable(pErrorDescription, sizeof(*pErrorDescription))) return E_POINTER;
        *pErrorDescription = nullptr;
        return dup_cotask_u16(error_text(hResult), pErrorDescription);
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
    auto set_stat = QMGR_API("advapi32", "SetServiceStatus", BOOL (WINAPI *)(void *, const DWORD *));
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
        auto set_ev = QMGR_API("kernel32", "SetEvent", BOOL (WINAPI *)(HANDLE));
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
        if (!argv || !tt_mem_readable(argv, sizeof(*argv)) || !argv[0] || !tt_peek_len(argv[0], &n) || !n)
            return;
        name = argv[0];
    }
    auto reg_ctrl = QMGR_API("advapi32", "RegisterServiceCtrlHandlerExW", void *(WINAPI *)(const WCHAR *, DWORD (WINAPI *)(DWORD, DWORD, void *, void *), void *));
    void *h = reg_ctrl ? reg_ctrl(name, tt_qmgr::svc_ctrl, nullptr) : nullptr;
    if (!h) return; /* Not started by the SCM */
    __atomic_store_n(&tt_qmgr::g_svc_status, h, __ATOMIC_RELEASE);
    tt_qmgr::report_status(2 /* SERVICE_START_PENDING */, 0, 3000);

    auto create_ev = QMGR_API("kernel32", "CreateEventW", HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *));
    auto wait_one = QMGR_API("kernel32", "WaitForSingleObject", DWORD (WINAPI *)(HANDLE, DWORD));
    auto close_h = QMGR_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE));
    HANDLE ev = create_ev ? create_ev(nullptr, TRUE, FALSE, nullptr) : nullptr;
    if (!ev) {
        tt_qmgr::report_status(1 /* SERVICE_STOPPED */, tt_get_last_error(), 0);
        return;
    }
    __atomic_store_n(&tt_qmgr::g_stop_event, ev, __ATOMIC_RELEASE);
    tt_qmgr::report_status(4 /* SERVICE_RUNNING */, 0, 0);
    (void)tt_qmgr::snapshot_all_jobs();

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
