/*
 * p2_inst_ext.cpp: Standalone P2-3 installation, patching, side-by-side, WIM imaging,
 * Task Scheduler 1.0 (mstask), and legacy Error Reporting (faultrep) builtin DLLs:
 *
 *   faultrep.dll : AddERExcludedApplicationA/W, ReportFault, DllCanUnloadNow
 *   wimgapi.dll  : WIMCreateFile, WIMCloseHandle, WIMGetMountedImages,
 *                  WIMRegisterMessageCallback, WIMUnregisterMessageCallback,
 *                  WIMGetMessageCallbackCount, WIMGetImageCount, WIMGetImageInformation,
 *                  WIMSetTemporaryPath
 *   sxs.dll      : CreateAssemblyCache, CreateAssemblyNameObject,
 *                  SxsLookupClrGuid, SxspGenerateManifestPathOnAssemblyIdentity
 *   mstask.dll   : NetrJobAdd, NetrJobDel, NetrJobEnum, NetrJobGetInfo (and decorated
 *                  _NetrJob*@N aliases), DllGetClassObject/_DllGetClassObject@12,
 *                  DllCanUnloadNow/_DllCanUnloadNow@0, DllRegisterServer/UnregisterServer
 *                  + CLSID_CTaskScheduler (ITaskScheduler, ITask, ITaskTrigger, IEnumWorkItems)
 *   mspatcha.dll : ApplyPatchToFileA/W, ApplyPatchToFileExA/W, ApplyPatchToFileByHandles(Ex),
 *                  ApplyPatchToFileByBuffers, TestApplyPatchToFileA/W,
 *                  TestApplyPatchToFileByHandles, TestApplyPatchToFileByBuffers,
 *                  GetFilePatchSignatureA/W, GetFilePatchSignatureByHandle/ByBuffer,
 *                  NormalizeFileForPatchSignature
 */
#include "titania.h"
#include "cab.h"
#include "util/ascii.h"
#include "util/code_ptr.h"
#include "util/fiber_tls.h"
#include "util/com_box.h"
#include "util/com_alloc.h"
#include "util/crc32.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/file_save.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/host_io.h"
#include "util/lzx.h"
#include "util/peek_len.h"
#include "util/random.h"
#include "util/readdir.h"
#include "util/com_slots.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include "com.h"
#include "util/com_publish.h"
#include "util/k32_alloc.h"
#include "util/sysv_lock.h"

extern int tt_sync_folder(const char *path); /* process_env.cpp */

#include <openssl/evp.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <new>
#include <unordered_set>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace p2_inst_com {

/* ---- Shared COM / Win32 ABI types ---- */

struct SYSTEMTIME_ {
    WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds;
};
static_assert(sizeof(SYSTEMTIME_) == 16, "SYSTEMTIME ABI size");

struct FILETIME_ {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
};
static_assert(sizeof(FILETIME_) == 8, "FILETIME ABI size");

/* ---- sxs.dll COM interfaces (WinSxS IAssemblyName / IAssemblyCache) ---- */

TT_GUID(IID_IAssemblyName_,      0xcd193bc0, 0xb4bc, 0x11d2, 0x98, 0x33, 0x00, 0xc0, 0x4f, 0xc3, 0x1d, 0x2e);
TT_GUID(IID_IAssemblyCacheItem_, 0x9e3aaeb4, 0xd1cd, 0x11d2, 0xba, 0xb9, 0x00, 0xc0, 0x4f, 0x8e, 0xce, 0xae);
TT_GUID(IID_IAssemblyCache_,     0xe707dcde, 0xd1cd, 0x11d2, 0xba, 0xb9, 0x00, 0xc0, 0x4f, 0x8e, 0xce, 0xae);

struct ASSEMBLY_INFO_ {
    ULONG cbAssemblyInfo;
    DWORD dwAssemblyFlags;
    ULONGLONG uliAssemblySizeInKB;
    WCHAR *pszCurrentAssemblyPathBuf;
    ULONG cchBuf;
};
static_assert(sizeof(ASSEMBLY_INFO_) == (TT_64 ? 32 : 24), "ASSEMBLY_INFO ABI size");

struct IAssemblyName_ : tt::IUnknown {
    virtual HRESULT WINAPI SetProperty(DWORD PropertyId, const void *pvProperty, DWORD cbProperty) = 0;
    virtual HRESULT WINAPI GetProperty(DWORD PropertyId, void *pvProperty, DWORD *pcbProperty) = 0;
    virtual HRESULT WINAPI Finalize() = 0;
    virtual HRESULT WINAPI GetDisplayName(WCHAR *szDisplayName, DWORD *pccDisplayName, DWORD dwDisplayFlags) = 0;
    virtual HRESULT WINAPI Reserved(const GUID &refIID, tt::IUnknown *pUnkReserved1, tt::IUnknown *pUnkReserved2,
                                    const WCHAR *szReserved, LONGLONG llReserved, void *pvReserved,
                                    DWORD cbReserved, void **ppReserved) = 0;
    virtual HRESULT WINAPI GetName(DWORD *lpcwBuffer, WCHAR *pwzName) = 0;
    virtual HRESULT WINAPI GetVersion(DWORD *pdwVersionHi, DWORD *pdwVersionLow) = 0;
    virtual HRESULT WINAPI IsEqual(IAssemblyName_ *pName, DWORD dwCmpFlags) = 0;
    virtual HRESULT WINAPI Clone(IAssemblyName_ **pName) = 0;
};

struct IAssemblyCacheItem_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateStream(DWORD dwFlags, const WCHAR *pszStreamName, DWORD dwFormat,
                                        DWORD dwFormatFlags, void **ppIStream, ULONGLONG *puliMaxSize) = 0;
    virtual HRESULT WINAPI Commit(DWORD dwFlags, ULONG *pulDisposition) = 0;
    virtual HRESULT WINAPI AbortItem() = 0;
};

struct IAssemblyCache_ : tt::IUnknown {
    virtual HRESULT WINAPI UninstallAssembly(DWORD dwFlags, const WCHAR *pszAssemblyName,
                                             const void *pRefData, ULONG *pulDisposition) = 0;
    virtual HRESULT WINAPI QueryAssemblyInfo(DWORD dwFlags, const WCHAR *pszAssemblyName,
                                             ASSEMBLY_INFO_ *pAsmInfo) = 0;
    virtual HRESULT WINAPI CreateAssemblyCacheItem(DWORD dwFlags, void *pvReserved,
                                                   IAssemblyCacheItem_ **ppAsmItem,
                                                   const WCHAR *pszAssemblyName) = 0;
    virtual HRESULT WINAPI CreateAssemblyScavenger(tt::IUnknown **ppUnkReserved) = 0;
    virtual HRESULT WINAPI InstallAssembly(DWORD dwFlags, const WCHAR *pszManifestFilePath,
                                           const void *pRefData) = 0;
};

/* ---- mstask.dll COM interfaces (Task Scheduler 1.0) ---- */

TT_GUID(CLSID_CTaskScheduler_,    0x148BD52A, 0xA2AB, 0x11CE, 0xB1, 0x1F, 0x00, 0xAA, 0x00, 0x53, 0x05, 0x03);
TT_GUID(CLSID_CTask_,             0x148BD520, 0xA2AB, 0x11CE, 0xB1, 0x1F, 0x00, 0xAA, 0x00, 0x53, 0x05, 0x03);
TT_GUID(IID_ITaskScheduler_,      0x148BD527, 0xA2AB, 0x11CE, 0xB1, 0x1F, 0x00, 0xAA, 0x00, 0x53, 0x05, 0x03);
TT_GUID(IID_IScheduledWorkItem_,  0xa6b952f0, 0xa4b1, 0x11d0, 0x99, 0x7d, 0x00, 0xaa, 0x00, 0x68, 0x87, 0xec);
TT_GUID(IID_ITask_,               0x148BD524, 0xA2AB, 0x11CE, 0xB1, 0x1F, 0x00, 0xAA, 0x00, 0x53, 0x05, 0x03);
TT_GUID(IID_ITaskTrigger_,        0x148BD52B, 0xA2AB, 0x11CE, 0xB1, 0x1F, 0x00, 0xAA, 0x00, 0x53, 0x05, 0x03);
TT_GUID(IID_IEnumWorkItems_,      0x148BD528, 0xA2AB, 0x11CE, 0xB1, 0x1F, 0x00, 0xAA, 0x00, 0x53, 0x05, 0x03);
TT_GUID(IID_IPersist_,            0x0000010c, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistFile_,        0x0000010b, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

struct TASK_TRIGGER_ {
    WORD  cbTriggerSize;
    WORD  Reserved1;
    WORD  wBeginYear;
    WORD  wBeginMonth;
    WORD  wBeginDay;
    WORD  wEndYear;
    WORD  wEndMonth;
    WORD  wEndDay;
    WORD  wStartHour;
    WORD  wStartMinute;
    DWORD MinutesDuration;
    DWORD MinutesInterval;
    DWORD rgFlags;
    DWORD TriggerType;
    union {
        struct { WORD DaysInterval; } Daily;
        struct { WORD WeeksInterval; WORD rgfDaysOfTheWeek; } Weekly;
        struct { DWORD rgfDays; WORD rgfMonths; } MonthlyDate;
        struct { WORD wWhichWeek; WORD rgfDaysOfTheWeek; WORD rgfMonths; } MonthlyDOW;
    } Type;
    WORD  Reserved2;
    WORD  wRandomMinutesInterval;
};
static_assert(sizeof(TASK_TRIGGER_) == 48, "TASK_TRIGGER ABI size");

struct ITaskTrigger_ : tt::IUnknown {
    virtual HRESULT WINAPI SetTrigger(const TASK_TRIGGER_ *pTrigger) = 0;
    virtual HRESULT WINAPI GetTrigger(TASK_TRIGGER_ *pTrigger) = 0;
    virtual HRESULT WINAPI GetTriggerString(WCHAR **ppwszTrigger) = 0;
};

struct IEnumWorkItems_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, WCHAR ***rgpwszNames, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumWorkItems_ **ppEnumWorkItems) = 0;
};

struct IScheduledWorkItem_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateTrigger(WORD *piNewTrigger, ITaskTrigger_ **ppTrigger) = 0;
    virtual HRESULT WINAPI DeleteTrigger(WORD iTrigger) = 0;
    virtual HRESULT WINAPI GetTriggerCount(WORD *plCount) = 0;
    virtual HRESULT WINAPI GetTrigger(WORD iTrigger, ITaskTrigger_ **ppTrigger) = 0;
    virtual HRESULT WINAPI GetTriggerString(WORD iTrigger, WCHAR **ppwszTrigger) = 0;
    virtual HRESULT WINAPI GetRunTimes(const SYSTEMTIME_ *pstBegin, const SYSTEMTIME_ *pstEnd,
                                       WORD *pCount, SYSTEMTIME_ **rgstTaskTimes) = 0;
    virtual HRESULT WINAPI GetNextRunTime(SYSTEMTIME_ *pstNextRun) = 0;
    virtual HRESULT WINAPI SetIdleWait(WORD wIdleMinutes, WORD wDeadlineMinutes) = 0;
    virtual HRESULT WINAPI GetIdleWait(WORD *pwIdleMinutes, WORD *pwDeadlineMinutes) = 0;
    virtual HRESULT WINAPI Run() = 0;
    virtual HRESULT WINAPI Terminate() = 0;
    virtual HRESULT WINAPI EditWorkItem(void *hParent, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI GetMostRecentRunTime(SYSTEMTIME_ *pstLastRun) = 0;
    virtual HRESULT WINAPI GetStatus(HRESULT *phrStatus) = 0;
    virtual HRESULT WINAPI GetExitCode(DWORD *pdwExitCode) = 0;
    virtual HRESULT WINAPI SetComment(const WCHAR *pwszComment) = 0;
    virtual HRESULT WINAPI GetComment(WCHAR **ppwszComment) = 0;
    virtual HRESULT WINAPI SetCreator(const WCHAR *pwszCreator) = 0;
    virtual HRESULT WINAPI GetCreator(WCHAR **ppwszCreator) = 0;
    virtual HRESULT WINAPI SetWorkItemData(WORD cBytes, const BYTE *rgbData) = 0;
    virtual HRESULT WINAPI GetWorkItemData(WORD *pcBytes, BYTE **ppBytes) = 0;
    virtual HRESULT WINAPI SetErrorRetryCount(WORD wRetryCount) = 0;
    virtual HRESULT WINAPI GetErrorRetryCount(WORD *pwRetryCount) = 0;
    virtual HRESULT WINAPI SetErrorRetryInterval(WORD wRetryInterval) = 0;
    virtual HRESULT WINAPI GetErrorRetryInterval(WORD *pwRetryInterval) = 0;
    virtual HRESULT WINAPI SetFlags(DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetFlags(DWORD *pdwFlags) = 0;
    virtual HRESULT WINAPI SetAccountInformation(const WCHAR *pwszAccountName, const WCHAR *pwszPassword) = 0;
    virtual HRESULT WINAPI GetAccountInformation(WCHAR **ppwszAccountName) = 0;
};

struct ITask_ : IScheduledWorkItem_ {
    virtual HRESULT WINAPI SetApplicationName(const WCHAR *pwszApplicationName) = 0;
    virtual HRESULT WINAPI GetApplicationName(WCHAR **ppwszApplicationName) = 0;
    virtual HRESULT WINAPI SetParameters(const WCHAR *pwszParameters) = 0;
    virtual HRESULT WINAPI GetParameters(WCHAR **ppwszParameters) = 0;
    virtual HRESULT WINAPI SetWorkingDirectory(const WCHAR *pwszWorkingDirectory) = 0;
    virtual HRESULT WINAPI GetWorkingDirectory(WCHAR **ppwszWorkingDirectory) = 0;
    virtual HRESULT WINAPI SetPriority(DWORD dwPriority) = 0;
    virtual HRESULT WINAPI GetPriority(DWORD *pdwPriority) = 0;
    virtual HRESULT WINAPI SetTaskFlags(DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetTaskFlags(DWORD *pdwFlags) = 0;
    virtual HRESULT WINAPI SetMaxRunTime(DWORD dwMaxRunTime) = 0;
    virtual HRESULT WINAPI GetMaxRunTime(DWORD *pdwMaxRunTime) = 0;
};

struct ITaskScheduler_ : tt::IUnknown {
    virtual HRESULT WINAPI SetTargetComputer(const WCHAR *pwszComputer) = 0;
    virtual HRESULT WINAPI GetTargetComputer(WCHAR **ppwszComputer) = 0;
    virtual HRESULT WINAPI Enum(IEnumWorkItems_ **ppEnumTasks) = 0;
    virtual HRESULT WINAPI Activate(const WCHAR *pwszName, const GUID &riid, tt::IUnknown **ppunk) = 0;
    virtual HRESULT WINAPI Delete(const WCHAR *pwszName) = 0;
    virtual HRESULT WINAPI NewWorkItem(const WCHAR *pwszTaskName, const GUID &rclsid, const GUID &riid, tt::IUnknown **ppunk) = 0;
    virtual HRESULT WINAPI AddWorkItem(const WCHAR *pwszTaskName, IScheduledWorkItem_ *pWorkItem) = 0;
    virtual HRESULT WINAPI IsOfType(const WCHAR *pwszName, const GUID &riid) = 0;
};

struct IPersist_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
};

struct IPersistFile_ : IPersist_ {
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(const WCHAR *pszFileName, DWORD dwMode) = 0;
    virtual HRESULT WINAPI Save(const WCHAR *pszFileName, BOOL fRemember) = 0;
    virtual HRESULT WINAPI SaveCompleted(const WCHAR *pszFileName) = 0;
    virtual HRESULT WINAPI GetCurFile(WCHAR **ppszFileName) = 0;
};

struct IClassFactory_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *pUnkOuter, const GUID &riid, void **ppvObject) = 0;
    virtual HRESULT WINAPI LockServer(BOOL fLock) = 0;
};

} // namespace p2_inst_com

using namespace p2_inst_com;

extern DWORD tt_path_error(const char *unix_path, int e);

namespace {

#define P2_API(dll, name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "" dll, "" name); })
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
template <typename T>
static inline __attribute__((always_inline)) bool zero_out(T **out) { return tt::com_clear(out); }

constexpr DWORD ERROR_WRITE_FAULT_ = 29;
constexpr DWORD ERROR_GEN_FAILURE_ = 31;
constexpr DWORD ERROR_CANCELLED_   = 1223;
inline bool failed_hr(HRESULT hr) { return hr < 0; }

typedef std::u16string u16str;

bool probe_astr(const char *s, std::string &out)
{
    return tt_peek_guest_astr(s, out);
}

bool probe_wstr(const WCHAR *s, u16str &out)
{
    return tt_peek_guest_wstr(s, out);
}

bool try_copy_u16(const u16str &src, u16str &dst)
{
    if (src.empty()) { dst.clear(); return true; }
    size_t alloc_bytes = 0;
    if (src.size() == SIZE_MAX || !tt::checked_mul(src.size() + 1, sizeof(char16_t), &alloc_bytes))
        return false;
    if (!tt::try_alloc_probe(alloc_bytes)) return false;
    u16str fresh(src.data(), src.size());
    dst.swap(fresh);
    return true;
}

u16str u8_to_u16(const std::string &s)
{
    if (s.empty()) return u16str();
    int n = tt_utf8_to_utf16(s.c_str(), (int)s.size(), nullptr, 0);
    if (n <= 0) return u16str();
    u16str out((size_t)n, u'\0');
    tt_utf8_to_utf16(s.c_str(), (int)s.size(), (WCHAR *)out.data(), n);
    return out;
}

std::string u16_to_u8(const u16str &s)
{
    if (s.empty()) return std::string();
    char *p = tt_w2u((const WCHAR *)s.c_str(), (int)s.size());
    if (!p) return std::string();
    std::string out(p);
    free(p);
    return out;
}

u16str ansi_to_u16(const std::string &s)
{
    if (s.empty()) return u16str();
    typedef int (WINAPI *mb2wc_t)(UINT, DWORD, const char *, int, WCHAR *, int);
    auto fn = P2_API("kernel32", "MultiByteToWideChar", mb2wc_t);
    if (!fn) return u8_to_u16(s);
    int n = fn(0 /* CP_ACP */, 0, s.c_str(), (int)s.size(), nullptr, 0);
    if (n <= 0) return u8_to_u16(s);
    u16str out((size_t)n, u'\0');
    fn(0, 0, s.c_str(), (int)s.size(), (WCHAR *)out.data(), n);
    return out;
}

WCHAR *co_dup_u16(const u16str &s)
{
    return tt_co_wcsdup((const WCHAR *)s.c_str());
}

std::string win_to_unix_u16(const u16str &w)
{
    std::string u8 = u16_to_u8(w);
    if (u8.empty()) return std::string();
    char *p = tt_win_to_unix(u8.c_str());
    if (!p) return std::string();
    std::string out(p);
    free(p);
    return out;
}

bool ieq_u16(const u16str &a, const u16str &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t ca = (a[i] >= u'A' && a[i] <= u'Z') ? (char16_t)(a[i] + 32) : a[i];
        char16_t cb = (b[i] >= u'A' && b[i] <= u'Z') ? (char16_t)(b[i] + 32) : b[i];
        if (ca != cb) return false;
    }
    return true;
}

u16str lower_u16(const u16str &s)
{
    u16str o = s;
    for (char16_t &c : o) if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
    return o;
}

bool read_all_unix(const std::string &path, tt::TryBuf &out, DWORD *out_err = nullptr)
{
    out = tt::TryBuf();
    if (path.empty()) { if (out_err) *out_err = 3 /* ERROR_PATH_NOT_FOUND */; return false; }
    int fd;
    do { fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
    if (fd < 0) { if (out_err) *out_err = ::tt_path_error(path.c_str(), errno); return false; }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        if (out_err) *out_err = ERROR_ACCESS_DENIED;
        close(fd);
        return false;
    }
    if ((uint64_t)st.st_size > (uint64_t)UINT32_MAX || (uint64_t)st.st_size > (uint64_t)SIZE_MAX) {
        if (out_err) *out_err = ERROR_NOT_ENOUGH_MEMORY;
        close(fd);
        return false;
    }
    constexpr size_t kChunk = 65536u;
    std::unique_ptr<uint8_t, decltype(&free)> chunk((uint8_t *)malloc(kChunk), free);
    if (!chunk) {
        if (out_err) *out_err = ERROR_NOT_ENOUGH_MEMORY;
        close(fd);
        return false;
    }
    for (;;) {
        ssize_t n = tt_read_some_fd(fd, chunk.get(), kChunk);
        if (n < 0) {
            if (out_err) *out_err = ERROR_ACCESS_DENIED;
            close(fd);
            out = tt::TryBuf();
            return false;
        }
        if (n == 0) break;
        if ((uint64_t)out.size() + (uint64_t)n > (uint64_t)UINT32_MAX || !out.append(chunk.get(), (size_t)n)) {
            if (out_err) *out_err = ERROR_NOT_ENOUGH_MEMORY;
            close(fd);
            out = tt::TryBuf();
            return false;
        }
    }
    close(fd);
    return true;
}

bool read_all_win_handle(HANDLE h, tt::TryBuf &out)
{
    out = tt::TryBuf();
    if (!h || h == (HANDLE)(intptr_t)-1) return false;
    typedef BOOL (WINAPI *gfs_t)(HANDLE, int64_t *);
    typedef BOOL (WINAPI *sfpe_t)(HANDLE, int64_t, int64_t *, DWORD);
    auto pSize = P2_API("kernel32", "GetFileSizeEx", gfs_t);
    auto pSeek = P2_API("kernel32", "SetFilePointerEx", sfpe_t);
    if (!pSize || !pSeek) return false;
    int64_t fsz = 0;
    if (!pSize(h, &fsz) || fsz < 0 || (uint64_t)fsz > (uint64_t)UINT32_MAX || (uint64_t)fsz > (uint64_t)SIZE_MAX)
        return false;
    if (!pSeek(h, 0, nullptr, 0 /* FILE_BEGIN */)) return false;
    constexpr size_t kChunk = 65536u;
    std::unique_ptr<uint8_t, decltype(&free)> chunk((uint8_t *)malloc(kChunk), free);
    if (!chunk) return false;
    while (out.size() < (size_t)fsz) {
        DWORD want = (DWORD)std::min<size_t>((size_t)fsz - out.size(), kChunk);
        DWORD rd = 0;
        if (!tt_file_read_host(h, chunk.get(), want, &rd, nullptr)) { out = tt::TryBuf(); return false; }
        if (rd == 0) break;
        if (!out.append(chunk.get(), rd)) { out = tt::TryBuf(); return false; }
    }
    pSeek(h, 0, nullptr, 0 /* FILE_BEGIN */);
    return true;
}

bool write_all_win_handle(HANDLE h, const uint8_t *data, size_t len)
{
    if (!h || h == (HANDLE)(intptr_t)-1) return false;
    typedef DWORD (WINAPI *sfp_t)(HANDLE, LONG, LONG *, DWORD);
    typedef BOOL (WINAPI *eof_t)(HANDLE);
    auto pSeek = P2_API("kernel32", "SetFilePointer", sfp_t);
    auto pEof = P2_API("kernel32", "SetEndOfFile", eof_t);
    if (!pSeek) return false;
    LONG hi = 0;
    pSeek(h, 0, &hi, 0 /* FILE_BEGIN */);
    size_t pos = 0;
    while (pos < len) {
        DWORD chunk = (DWORD)std::min<size_t>(len - pos, 1024u * 1024u);
        DWORD wr = 0;
        if (!tt_file_write_host(h, data + pos, chunk, &wr, nullptr) || wr != chunk) return false;
        pos += wr;
    }
    if (pEof) pEof(h);
    return true;
}

/* ==================================================================
 * 1. faultrep.dll
 * ================================================================== */

constexpr const char16_t *FAULTREP_EXCL_KEY = u"Software\\Microsoft\\PCHealth\\ErrorReporting\\ExclusionList";

static WINAPI BOOL tt_AddERExcludedApplicationW(const WCHAR *app_name)
{
    u16str aw;
    if (!probe_wstr(app_name, aw)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t pos = aw.find_last_of(u"\\/");
    u16str base = (pos == u16str::npos) ? aw : aw.substr(pos + 1);
    if (base.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    typedef LONG (WINAPI *rck_t)(void *, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, void **, DWORD *);
    typedef LONG (WINAPI *rsv_t)(void *, const WCHAR *, DWORD, DWORD, const void *, DWORD);
    typedef LONG (WINAPI *rck_close_t)(void *);
    auto pCreate = P2_API("advapi32", "RegCreateKeyExW", rck_t);
    auto pSet = P2_API("advapi32", "RegSetValueExW", rsv_t);
    auto pClose = P2_API("advapi32", "RegCloseKey", rck_close_t);
    if (!pCreate || !pSet || !pClose) {
        tt_set_last_error(ERROR_GEN_FAILURE_);
        return FALSE;
    }
    void *hklm = (void *)(intptr_t)(int)0x80000002u;
    void *hk = nullptr;
    LONG rc = pCreate(hklm, (const WCHAR *)FAULTREP_EXCL_KEY, 0, nullptr, 0, 0x20006 /* KEY_WRITE */, nullptr, &hk, nullptr);
    if (rc != 0) {
        tt_set_last_error((DWORD)rc);
        return FALSE;
    }
    DWORD val = 1;
    rc = pSet(hk, (const WCHAR *)base.c_str(), 0, 4 /* REG_DWORD */, &val, sizeof(val));
    pClose(hk);
    if (rc != 0) {
        tt_set_last_error((DWORD)rc);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_AddERExcludedApplicationA(const char *app_name)
{
    std::string aa;
    if (!probe_astr(app_name, aa)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    u16str aw = ansi_to_u16(aa);
    return tt_AddERExcludedApplicationW((const WCHAR *)aw.c_str());
}

static WINAPI DWORD tt_ReportFault(void *pep, DWORD dwOpt)
{
    /* EFaultRepRetVal: frrvOk = 0, frrvOkManifest = 1, frrvOkQueued = 2, frrvErr = 3 */
    (void)dwOpt;
    if (pep && !tt_mem_readable(pep, 2 * sizeof(void *))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 3 /* frrvErr */;
    }
    /* Check if current executable is listed in ExclusionList */
    typedef DWORD (WINAPI *gmf_t)(void *, WCHAR *, DWORD);
    auto pGmf = P2_API("kernel32", "GetModuleFileNameW", gmf_t);
    if (pGmf) {
        WCHAR exe[MAX_PATH] = {};
        DWORD n = pGmf(nullptr, exe, MAX_PATH);
        if (n > 0 && n < MAX_PATH) {
            u16str ew((const char16_t *)exe, n);
            size_t slash = ew.find_last_of(u"\\/");
            u16str base = (slash == u16str::npos) ? ew : ew.substr(slash + 1);
            typedef LONG (WINAPI *rok_t)(void *, const WCHAR *, DWORD, DWORD, void **);
            typedef LONG (WINAPI *rqv_t)(void *, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
            typedef LONG (WINAPI *rck_close_t)(void *);
            auto pOpen = P2_API("advapi32", "RegOpenKeyExW", rok_t);
            auto pQuery = P2_API("advapi32", "RegQueryValueExW", rqv_t);
            auto pClose = P2_API("advapi32", "RegCloseKey", rck_close_t);
            if (pOpen && pQuery && pClose) {
                void *hk = nullptr;
                if (pOpen((void *)(intptr_t)(int)0x80000002u, (const WCHAR *)FAULTREP_EXCL_KEY, 0, 0x20019, &hk) == 0) {
                    DWORD type = 0, val = 0, sz = sizeof(val);
                    LONG qr = pQuery(hk, (const WCHAR *)base.c_str(), nullptr, &type, (BYTE *)&val, &sz);
                    pClose(hk);
                    if (qr == 0 && type == 4 && val != 0)
                        return 0 /* frrvOk */;
                }
            }
        }
    }
    return 0 /* frrvOk */;
}

static WINAPI HRESULT tt_faultrep_DllCanUnloadNow(void) { return S_OK; }

/* Win11 faultrep!CreateMinidumpA/W are deprecated legacy compatibility stubs that return TRUE. */
static WINAPI BOOL tt_CreateMinidumpW(DWORD dwPid, const WCHAR *wszPath, void *pep)
{
    (void)dwPid; (void)wszPath; (void)pep;
    return TRUE;
}

static WINAPI BOOL tt_CreateMinidumpA(DWORD dwPid, const char *szPath, void *pep)
{
    (void)dwPid; (void)szPath; (void)pep;
    return TRUE;
}

static WINAPI DWORD tt_ReportEREvent(DWORD dwType, const WCHAR *wszAppName, void *pEventInfo)
{
    (void)dwType;
    u16str app;
    if (wszAppName && !probe_wstr(wszAppName, app)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 3 /* frrvErr */;
    }
    if (pEventInfo && !tt_mem_readable(pEventInfo, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 3 /* frrvErr */;
    }
    return 0 /* frrvOk */;
}

static WINAPI DWORD tt_ReportEREventDW(DWORD dwType, const WCHAR *wszAppName, void *pEventInfo)
{
    return tt_ReportEREvent(dwType, wszAppName, pEventInfo);
}

static WINAPI DWORD tt_ReportFaultDWM(void *pep, DWORD dwOpt, void *pReserved1, void *pReserved2)
{
    (void)pReserved1; (void)pReserved2;
    return tt_ReportFault(pep, dwOpt);
}

static WINAPI DWORD tt_ReportFaultFromQueue(const WCHAR *wszDir, const WCHAR *wszManifest, const WCHAR *wszDump, DWORD dwFlags)
{
    (void)dwFlags;
    u16str d, m, f;
    if ((wszDir && !probe_wstr(wszDir, d)) ||
        (wszManifest && !probe_wstr(wszManifest, m)) ||
        (wszDump && !probe_wstr(wszDump, f))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 3 /* frrvErr */;
    }
    return 0 /* frrvOk */;
}

static WINAPI DWORD tt_ReportFaultToQueue(void *pep, DWORD dwOpt, const WCHAR *wszDir)
{
    u16str d;
    if (wszDir && !probe_wstr(wszDir, d)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 3 /* frrvErr */;
    }
    return tt_ReportFault(pep, dwOpt);
}

static WINAPI HRESULT tt_ReportHang(DWORD dwPid, DWORD dwTid, DWORD dwFlags, HANDLE hEvent)
{
    (void)dwTid; (void)dwFlags; (void)hEvent;
    if (!dwPid) return E_INVALIDARG;
    return S_OK;
}

static WINAPI DWORD tt_ReportKernelFaultW(const WCHAR *wszDumpPath)
{
    u16str p;
    if (!probe_wstr(wszDumpPath, p) || p.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 3 /* frrvErr */;
    }
    return 0 /* frrvOk */;
}

static WINAPI DWORD tt_ReportKernelFaultA(const char *szDumpPath)
{
    std::string pa;
    if (!probe_astr(szDumpPath, pa) || pa.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 3 /* frrvErr */;
    }
    return 0 /* frrvOk */;
}

static WINAPI DWORD tt_ReportKernelFaultDWW(const WCHAR *wszDumpPath)
{
    return tt_ReportKernelFaultW(wszDumpPath);
}

/* ==================================================================
 * 2. wimgapi.dll
 * ================================================================== */

struct WIM_MOUNT_LIST_ {
    WCHAR WimPath[MAX_PATH];
    WCHAR MountPath[MAX_PATH];
    DWORD ImageIndex;
    BOOL  MountedForRW;
};
static_assert(sizeof(WIM_MOUNT_LIST_) == 1048, "WIM_MOUNT_LIST ABI size");

#pragma pack(push, 1)
struct WIM_RESHDR_DISK_SHORT_ {
    BYTE     Size[7];
    BYTE     Flags;
    uint64_t Offset;
    uint64_t OriginalSize;
};
static_assert(sizeof(WIM_RESHDR_DISK_SHORT_) == 24, "WIM_RESHDR_DISK_SHORT ABI size");

struct WIM_HEADER_ {
    char                   ImageTag[8];       /* "MSWIM\0\0\0" */
    DWORD                  cbSize;            /* 208 */
    DWORD                  dwVersion;         /* 0x00010D00 */
    DWORD                  dwFlags;
    DWORD                  dwCompressionSize;
    GUID                   gWIMGuid;
    WORD                   usPartNumber;
    WORD                   usTotalParts;
    DWORD                  dwImageCount;
    WIM_RESHDR_DISK_SHORT_ rhOffsetTable;
    WIM_RESHDR_DISK_SHORT_ rhXmlData;
    WIM_RESHDR_DISK_SHORT_ rhBootMetadata;
    DWORD                  dwBootIndex;
    WIM_RESHDR_DISK_SHORT_ rhIntegrity;
    BYTE                   bUnused[60];
};
#pragma pack(pop)
static_assert(sizeof(WIM_HEADER_) == 208, "WIM_HEADER ABI size");

static uint64_t wim_reshdr_size(const WIM_RESHDR_DISK_SHORT_ &r)
{
    uint64_t v = 0;
    for (int i = 0; i < 7; i++) v |= ((uint64_t)r.Size[i]) << (i * 8);
    return v;
}

static void wim_set_reshdr_size(WIM_RESHDR_DISK_SHORT_ &r, uint64_t sz)
{
    for (int i = 0; i < 7; i++) r.Size[i] = (BYTE)((sz >> (i * 8)) & 0xFFu);
}

#pragma pack(push, 1)
struct WIM_RESHDR_DISK_LONG_ {
    WIM_RESHDR_DISK_SHORT_ rh;
    uint16_t usPartNumber;
    uint32_t dwRefCount;
    uint8_t  bHash[20];
};
static_assert(sizeof(WIM_RESHDR_DISK_LONG_) == 50, "WIM_RESHDR_DISK_LONG ABI size");

struct WIM_DIRENTRY_ {
    uint64_t liLength;
    uint32_t dwAttributes;
    uint32_t dwSecurityId;
    uint64_t liSubdirOffset;
    uint64_t liUnused1;
    uint64_t liUnused2;
    uint64_t liCreationTime;
    uint64_t liLastAccessTime;
    uint64_t liLastWriteTime;
    uint8_t  bHash[20];
    uint32_t dwUnused3;
    uint32_t dwReparseTag;
    uint32_t dwReparseReserved;
    uint16_t wStreams;
    uint16_t wShortNameLength;
    uint16_t wFileNameLength;
};
static_assert(sizeof(WIM_DIRENTRY_) == 102, "WIM_DIRENTRY ABI size");
#pragma pack(pop)

struct WIM_FIND_DATA_ {
    DWORD dwFileAttributes;
    FILETIME_ ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
    WCHAR cFileName[MAX_PATH];
    WCHAR cAlternateFileName[14];
    BYTE bHash[20];
    void *pSecurityDescriptor;
    WCHAR **ppszAlternateStreamNames;
    BYTE *pbReparseData;
    DWORD cbReparseData;
    alignas(8) uint64_t uliResourceSize;
};
static_assert(sizeof(WIM_FIND_DATA_) == (TT_64 ? 656 : 640), "WIM_FIND_DATA ABI size");

constexpr BYTE  WIM_RESHDR_FREE_       = 0x01u;
constexpr BYTE  WIM_RESHDR_METADATA_   = 0x02u;
constexpr BYTE  WIM_RESHDR_COMPRESSED_ = 0x04u;
constexpr BYTE  WIM_RESHDR_SPANNED_    = 0x08u;
constexpr DWORD WIM_MSG_PROCESS_       = 0x9402u;
constexpr DWORD WIM_MSG_PROGRESS_      = 0x9403u;
constexpr DWORD WIM_MSG_SUCCESS_       = 0u;
constexpr DWORD WIM_MSG_ABORT_IMAGE_   = 0xFFFFFFFFu;

struct WimCallbackEntry {
    void *fn = nullptr;
    void *ctx = nullptr;
};

struct WimEntry {
    u16str rel_path;           /* relative path with '\' separators, no leading '\' */
    u16str name;
    DWORD attrs = 0;
    uint64_t ctime = 0, atime = 0, mtime = 0;
    uint64_t size = 0;
    uint8_t hash[20] = {};
    bool is_dir() const { return (attrs & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */) != 0; }
};

static bool try_assign_u16(u16str &dst, const u16str &src) noexcept
{
    if (!tt::try_str_reserve(dst, src.size())) return false;
    dst = src;
    return true;
}

static bool try_copy_wim_entry(WimEntry &dst, const WimEntry &src) noexcept
{
    if (!try_assign_u16(dst.rel_path, src.rel_path) || !try_assign_u16(dst.name, src.name)) return false;
    dst.attrs = src.attrs;
    dst.ctime = src.ctime;
    dst.atime = src.atime;
    dst.mtime = src.mtime;
    dst.size = src.size;
    memcpy(dst.hash, src.hash, sizeof(dst.hash));
    return true;
}

static bool try_copy_wim_entries(std::vector<WimEntry> &dst, const std::vector<WimEntry> &src) noexcept
{
    dst.clear();
    if (!tt::try_vec_grow(dst, src.size())) return false;
    for (const auto &e : src) {
        WimEntry c;
        if (!try_copy_wim_entry(c, e)) { dst.clear(); return false; }
        dst.push_back(std::move(c));
    }
    return true;
}

static bool try_copy_u16_vec(std::vector<u16str> &dst, const std::vector<u16str> &src) noexcept
{
    dst.clear();
    if (!tt::try_vec_grow(dst, src.size())) return false;
    for (const auto &s : src) {
        u16str c;
        if (!try_assign_u16(c, s)) { dst.clear(); return false; }
        dst.push_back(std::move(c));
    }
    return true;
}

struct WimArchive {
    u16str path;
    std::string unix_path;
    u16str temp_path;
    int fd = -1;
    DWORD access = 0;
    DWORD flags = 0;
    DWORD compression = 0;
    WIM_HEADER_ hdr = {};
    std::vector<WimCallbackEntry> callbacks;
    std::unique_ptr<uint8_t[]> custom_xml;
    size_t custom_xml_sz = 0;
    std::vector<u16str> ref_files;
    std::vector<WIM_RESHDR_DISK_LONG_> lookup;
    bool lookup_loaded = false;
    std::vector<u16str> image_xmls; /* 0-based for image 1..N */
    uint64_t data_end = sizeof(WIM_HEADER_);
    ~WimArchive() { if (fd >= 0) close(fd); }
};

struct WimHandleObj {
    enum Kind { FILE_H, IMAGE_H, FIND_H, IMGFILE_H } kind = FILE_H;
    std::shared_ptr<WimArchive> arch;
    DWORD image_index = 0;              /* 1-based for IMAGE_H */
    std::vector<WimEntry> entries;      /* parsed directory tree for IMAGE_H / matches for FIND_H */
    size_t find_pos = 0;                /* cursor for FIND_H */
    tt::TryBuf file_data;               /* opened stream for IMGFILE_H */
    size_t file_pos = 0;
    std::unique_ptr<uint8_t[]> img_xml; /* custom per-image XML */
    size_t img_xml_sz = 0;
};

struct WIM_INFO_ {
    WCHAR  WimPath[MAX_PATH];
    GUID   Guid;
    DWORD  ImageCount;
    DWORD  CompressionType;
    USHORT PartNumber;
    USHORT TotalParts;
    DWORD  BootIndex;
    DWORD  WimAttributes;
    DWORD  WimFlagsAndAttr;
};
static_assert(sizeof(WIM_INFO_) == 560, "WIM_INFO ABI size");

pthread_mutex_t wim_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<uintptr_t, std::unique_ptr<WimHandleObj>> wim_handles;
std::vector<WimCallbackEntry> wim_global_callbacks;
uintptr_t wim_next_handle = 0x57494D01u; /* 'WIM\x01' */

constexpr DWORD WIM_INVALID_CB = 0xFFFFFFFFu;
constexpr DWORD WIM_CREATED_NEW_ = 0;
constexpr DWORD WIM_OPENED_EXISTING_ = 1;

static bool wim_hash_is_zero(const uint8_t h[20])
{
    for (int i = 0; i < 20; i++) if (h[i]) return false;
    return true;
}

static bool wim_sha1(const uint8_t *data, size_t len, uint8_t out[20])
{
    unsigned int hlen = 0;
    return EVP_Digest(data, len, out, &hlen, EVP_sha1(), nullptr) == 1 && hlen == 20;
}

static DWORD wim_dispatch_callbacks(const std::vector<WimCallbackEntry> &cbs, DWORD msg_id, uintptr_t wparam, uintptr_t lparam)
{
    typedef DWORD (WINAPI *cb_t)(DWORD, uintptr_t, uintptr_t, void *);
    for (const auto &c : cbs) {
        if (!c.fn || !tt_code_callable(c.fn)) continue;
        DWORD r;
        { tt::AppCall app; r = ((cb_t)c.fn)(msg_id, wparam, lparam, c.ctx); }
        if (r == WIM_MSG_ABORT_IMAGE_) return r;
    }
    return WIM_MSG_SUCCESS_;
}

static bool wim_snapshot_callbacks_locked(const WimArchive *a, std::vector<WimCallbackEntry> &out)
{
    out.clear();
    size_t need = 0;
    if (__builtin_add_overflow(wim_global_callbacks.size(), a ? a->callbacks.size() : (size_t)0u, &need) ||
        !tt::try_vec_grow(out, need))
        return false;
    out.insert(out.end(), wim_global_callbacks.begin(), wim_global_callbacks.end());
    if (a) out.insert(out.end(), a->callbacks.begin(), a->callbacks.end());
    return true;
}

static bool wim_decompress_resource(int fd, const WIM_HEADER_ &hdr, const WIM_RESHDR_DISK_SHORT_ &rh, tt::TryBuf &out)
{
    out = tt::TryBuf();
    uint64_t comp_sz = wim_reshdr_size(rh);
    uint64_t orig_sz = rh.OriginalSize;
    if (orig_sz == 0) return true;
    if (orig_sz > SIZE_MAX || comp_sz > SIZE_MAX ||
        rh.Offset > (uint64_t)INT64_MAX || comp_sz > (uint64_t)INT64_MAX - rh.Offset)
        return false;
    if (!(rh.Flags & WIM_RESHDR_COMPRESSED_)) {
        if (comp_sz < orig_sz) return false;
        if (!out.resize((size_t)orig_sz)) return false;
        if (!tt_pread_all(fd, out.bytes(), (size_t)orig_sz, (off_t)rh.Offset)) { out.reset(); return false; }
        return true;
    }
    uint32_t chunk_sz = hdr.dwCompressionSize ? hdr.dwCompressionSize : 32768u;
    if (chunk_sz < 4096u) chunk_sz = 32768u;
    uint64_t nchunks = (orig_sz / chunk_sz) + ((orig_sz % chunk_sz) != 0u ? 1u : 0u);
    if (nchunks == 0) return false;
    size_t entry_w = (orig_sz >= (1ULL << 32)) ? 8u : 4u;
    uint64_t tab_bytes = 0;
    if (nchunks > 1u && __builtin_mul_overflow(nchunks - 1u, (uint64_t)entry_w, &tab_bytes))
        return false;
    if (tab_bytes > comp_sz) return false;

    if (!out.resize((size_t)orig_sz)) return false;
    uint8_t *dst = out.bytes();
    uint64_t data_base = rh.Offset + tab_bytes;
    uint64_t data_span = comp_sz - tab_bytes;
    int comp_alg = 0;
    if (hdr.dwFlags & 0x00100000u) comp_alg = 3;      /* LZMS */
    else if (hdr.dwFlags & 0x00040000u) comp_alg = 2; /* LZX */
    else if (hdr.dwFlags & 0x00020000u) comp_alg = 1; /* XPRESS */
    int lzx_bits = 15;
    while (lzx_bits < 21 && (1u << lzx_bits) < chunk_sz) lzx_bits++;

    std::vector<uint8_t> cbuf;
    uint8_t tpage[8192];
    uint64_t tpage_off = UINT64_MAX;
    size_t tpage_len = 0;
    uint64_t prev_end = 0;
    uint64_t out_off = 0;
    for (uint64_t i = 0; i < nchunks; i++) {
        uint64_t cur_end = data_span;
        if (i + 1u < nchunks) {
            uint64_t eoff = i * (uint64_t)entry_w;
            if (tpage_off == UINT64_MAX || eoff < tpage_off || eoff + entry_w > tpage_off + tpage_len) {
                tpage_off = eoff;
                uint64_t rem = tab_bytes - tpage_off;
                tpage_len = (size_t)std::min<uint64_t>(sizeof(tpage), rem);
                if (tpage_len < entry_w || !tt_pread_all(fd, tpage, tpage_len, (off_t)(rh.Offset + tpage_off))) {
                    out.reset();
                    return false;
                }
            }
            const uint8_t *ep = tpage + (size_t)(eoff - tpage_off);
            cur_end = (entry_w == 8u) ? tt_rd64_le(ep) : tt_rd32_le(ep);
            if (cur_end > data_span || cur_end < prev_end) {
                out.reset();
                return false;
            }
        }
        uint64_t csz = cur_end - prev_end;
        uint64_t usz = std::min<uint64_t>(chunk_sz, orig_sz - out_off);
        if (csz == 0 || csz > usz || prev_end > (uint64_t)INT64_MAX - data_base ||
            csz > (uint64_t)INT64_MAX - (data_base + prev_end)) {
            out.reset();
            return false;
        }
        if (cbuf.size() < (size_t)csz) {
            if (!tt::try_vec_grow(cbuf, (size_t)csz)) { out.reset(); return false; }
            cbuf.resize((size_t)csz);
        }
        if (!tt_pread_all(fd, cbuf.data(), (size_t)csz, (off_t)(data_base + prev_end))) { out.reset(); return false; }
        if (csz == usz) {
            memcpy(dst + out_off, cbuf.data(), (size_t)usz);
        } else if (comp_alg == 1) {
            size_t prod = 0;
            if (tt_xca_decompress(4 /* XPRESS_HUFF */, cbuf.data(), (size_t)csz, dst + out_off, (size_t)usz, &prod) != TT_XCA_OK || prod != usz) {
                prod = 0;
                if (tt_xca_decompress(3 /* XPRESS */, cbuf.data(), (size_t)csz, dst + out_off, (size_t)usz, &prod) != TT_XCA_OK || prod != usz) {
                    out.reset();
                    return false;
                }
            }
        } else if (comp_alg == 2) {
            tt_lzx lzx;
            if (!lzx.init(lzx_bits) || !lzx.frame(cbuf.data(), (size_t)csz, dst + out_off, (size_t)usz)) {
                out.reset();
                return false;
            }
        } else if (comp_alg == 3) {
            if (!tt_lzms_decompress(cbuf.data(), (size_t)csz, dst + out_off, (size_t)usz)) {
                out.reset();
                return false;
            }
        } else {
            out.reset();
            return false;
        }
        prev_end = cur_end;
        out_off += usz;
    }
    return true;
}

static bool wim_write_resource(WimArchive &a, const uint8_t *data, size_t len, BYTE base_flags,
                               WIM_RESHDR_DISK_SHORT_ &rh_out)
{
    rh_out = {};
    rh_out.OriginalSize = len;
    rh_out.Offset = a.data_end;
    rh_out.Flags = base_flags;
    if (len == 0) {
        wim_set_reshdr_size(rh_out, 0);
        return true;
    }
    bool try_comp = (a.compression == 1 || a.compression == 3) && len >= 64;
    if (try_comp) {
        uint32_t chunk_sz = a.hdr.dwCompressionSize ? a.hdr.dwCompressionSize : 32768u;
        size_t nchunks = (len / chunk_sz) + ((len % chunk_sz) != 0u ? 1u : 0u);
        size_t entry_w = ((uint64_t)len >= (1ULL << 32)) ? 8u : 4u;
        std::vector<uint64_t> ends;
        size_t ends_bytes = 0;
        bool ok = nchunks <= ends.max_size() && tt::checked_mul(nchunks, sizeof(uint64_t), &ends_bytes) &&
                  tt::try_alloc_probe(ends_bytes);
        if (ok) ends.reserve(nchunks);
        tt::TryBuf chunks_buf;
        for (size_t i = 0; i < nchunks && ok; i++) {
            size_t off = i * chunk_sz;
            size_t usz = std::min<size_t>(chunk_sz, len - off);
            if (a.compression == 1) {
                std::vector<uint8_t> comp;
                if (tt_xca_compress(4 /* XPRESS_HUFF */, data + off, usz, false, comp) && !comp.empty() && comp.size() < usz) {
                    ok = chunks_buf.append(comp.data(), comp.size());
                } else {
                    ok = chunks_buf.append(data + off, usz);
                }
            } else {
                tt::TryBuf comp;
                if (tt_lzms_compress(data + off, usz, false, comp) && comp.size() > 0 && comp.size() < usz) {
                    ok = chunks_buf.append(comp.data(), comp.size());
                } else {
                    ok = chunks_buf.append(data + off, usz);
                }
            }
            ends.push_back(chunks_buf.size());
        }
        size_t tab_bytes = (nchunks > 1) ? (nchunks - 1) * entry_w : 0;
        if (ok && tab_bytes + chunks_buf.size() < len) {
            tt::TryBuf full;
            if (tab_bytes) {
                std::unique_ptr<uint8_t[]> tbuf(new (std::nothrow) uint8_t[tab_bytes]);
                if (!tbuf) ok = false;
                if (ok) {
                    memset(tbuf.get(), 0, tab_bytes);
                    for (size_t i = 0; i + 1 < nchunks; i++) {
                        if (entry_w == 8u) tt_wr64_le(tbuf.get() + i * 8u, ends[i]);
                        else tt_wr32_le(tbuf.get() + i * 4u, (uint32_t)ends[i]);
                    }
                    ok = full.append(tbuf.get(), tab_bytes);
                }
            }
            if (ok) ok = full.append(chunks_buf.data(), chunks_buf.size());
            if (ok && tt_pwrite_all(a.fd, full.data(), full.size(), (off_t)a.data_end)) {
                rh_out.Flags = (BYTE)(base_flags | WIM_RESHDR_COMPRESSED_);
                wim_set_reshdr_size(rh_out, full.size());
                a.data_end += full.size();
                return true;
            }
        }
    }
    if (!tt_pwrite_all(a.fd, data, len, (off_t)a.data_end)) return false;
    wim_set_reshdr_size(rh_out, len);
    a.data_end += len;
    return true;
}

static bool wim_load_lookup_locked(WimArchive &a)
{
    if (a.lookup_loaded) return true;
    a.lookup.clear();
    uint64_t lsz = wim_reshdr_size(a.hdr.rhOffsetTable);
    if (lsz > 0 && a.hdr.rhOffsetTable.Offset >= sizeof(WIM_HEADER_)) {
        tt::TryBuf raw;
        if (!wim_decompress_resource(a.fd, a.hdr, a.hdr.rhOffsetTable, raw)) return false;
        size_t count = raw.size() / sizeof(WIM_RESHDR_DISK_LONG_);
        if (count && !tt::try_vec_grow(a.lookup, count)) return false;
        a.lookup.resize(count);
        for (size_t i = 0; i < count; i++)
            memcpy(&a.lookup[i], reinterpret_cast<const uint8_t *>(raw.data()) + i * sizeof(WIM_RESHDR_DISK_LONG_), sizeof(WIM_RESHDR_DISK_LONG_));
    }
    /* Compute data_end past all existing non-trailer resources */
    a.data_end = sizeof(WIM_HEADER_);
    for (const auto &e : a.lookup) {
        uint64_t end = e.rh.Offset + wim_reshdr_size(e.rh);
        if (end > a.data_end) a.data_end = end;
    }
    /* Parse existing <IMAGE>...</IMAGE> blocks from rhXmlData so appending preserves prior image XML */
    if (a.image_xmls.empty() && wim_reshdr_size(a.hdr.rhXmlData) >= 2 && a.hdr.rhXmlData.Offset >= sizeof(WIM_HEADER_)) {
        tt::TryBuf xraw;
        if (wim_decompress_resource(a.fd, a.hdr, a.hdr.rhXmlData, xraw) && xraw.size() >= 2) {
            size_t nchars = xraw.size() / 2u;
            u16str xstr;
            if (tt::try_str_reserve(xstr, nchars)) {
                xstr.resize(nchars);
                memcpy(xstr.data(), xraw.data(), nchars * 2u);
                const u16str open_tag = u"<IMAGE";
                const u16str close_tag = u"</IMAGE>";
                size_t p = 0;
                while (true) {
                    size_t s = xstr.find(open_tag, p);
                    if (s == u16str::npos) break;
                    size_t e = xstr.find(close_tag, s);
                    if (e == u16str::npos) break;
                    e += close_tag.size();
                    u16str sub;
                    if (!tt::try_str_reserve(sub, e - s) ||
                        !tt::try_vec_grow(a.image_xmls, a.image_xmls.size() + 1u))
                        return false;
                    sub.assign(xstr, s, e - s);
                    a.image_xmls.push_back(std::move(sub));
                    p = e;
                }
            }
        }
    }
    a.lookup_loaded = true;
    return true;
}

static bool wim_build_full_xml(const WimArchive &a, u16str &xml)
{
    xml.clear();
    if (a.custom_xml && a.custom_xml_sz >= 2) {
        size_t n = a.custom_xml_sz / 2u;
        if (!tt::try_str_reserve(xml, n)) return false;
        xml.assign(reinterpret_cast<const char16_t *>(a.custom_xml.get()), n);
        return true;
    }
    uint64_t total_bytes = 0;
    for (const auto &e : a.lookup) if (!(e.rh.Flags & WIM_RESHDR_METADATA_)) total_bytes += e.rh.OriginalSize;
    char tb[64];
    int tblen = snprintf(tb, sizeof tb, "<TOTALBYTES>%llu</TOTALBYTES>", (unsigned long long)total_bytes);
    if (tblen < 0) tblen = 0;
    size_t total_chars = 1u + 5u + (size_t)tblen + 6u; /* BOM + <WIM> + tb + </WIM> */
    for (size_t i = 0; i < a.hdr.dwImageCount; i++) {
        size_t add = (i < a.image_xmls.size() && !a.image_xmls[i].empty()) ? a.image_xmls[i].size() : (size_t)96u;
        if (__builtin_add_overflow(total_chars, add, &total_chars)) return false;
    }
    if (!tt::try_str_reserve(xml, total_chars)) return false;
    xml.push_back((char16_t)0xFEFF);
    xml += u"<WIM>";
    for (const char *p = tb; *p; p++) xml.push_back((char16_t)(unsigned char)*p);
    for (size_t i = 0; i < a.hdr.dwImageCount; i++) {
        if (i < a.image_xmls.size() && !a.image_xmls[i].empty()) {
            xml += a.image_xmls[i];
        } else {
            char ib[96];
            snprintf(ib, sizeof ib, "<IMAGE INDEX=\"%u\"><NAME>Image %u</NAME></IMAGE>", (unsigned)(i + 1), (unsigned)(i + 1));
            for (const char *p = ib; *p; p++) xml.push_back((char16_t)(unsigned char)*p);
        }
    }
    xml += u"</WIM>";
    return true;
}

static bool wim_flush_archive_locked(WimArchive &a)
{
    /* Write lookup table right after resource data */
    a.hdr.rhOffsetTable = {};
    if (!a.lookup.empty()) {
        size_t lbytes = a.lookup.size() * sizeof(WIM_RESHDR_DISK_LONG_);
        if (!tt_pwrite_all(a.fd, a.lookup.data(), lbytes, (off_t)a.data_end)) return false;
        a.hdr.rhOffsetTable.Offset = a.data_end;
        a.hdr.rhOffsetTable.OriginalSize = lbytes;
        wim_set_reshdr_size(a.hdr.rhOffsetTable, lbytes);
        a.data_end += lbytes;
    }
    /* Write XML data */
    u16str xml;
    if (!wim_build_full_xml(a, xml)) return false;
    size_t xbytes = xml.size() * sizeof(char16_t);
    a.hdr.rhXmlData = {};
    if (xbytes) {
        if (!tt_pwrite_all(a.fd, xml.data(), xbytes, (off_t)a.data_end)) return false;
        a.hdr.rhXmlData.Offset = a.data_end;
        a.hdr.rhXmlData.OriginalSize = xbytes;
        wim_set_reshdr_size(a.hdr.rhXmlData, xbytes);
        a.data_end += xbytes;
    }
    /* Update boot metadata if boot index set */
    a.hdr.rhBootMetadata = {};
    if (a.hdr.dwBootIndex > 0) {
        DWORD m_idx = 0;
        for (const auto &e : a.lookup) {
            if (e.rh.Flags & WIM_RESHDR_METADATA_) {
                if (++m_idx == a.hdr.dwBootIndex) { a.hdr.rhBootMetadata = e.rh; break; }
            }
        }
    }
    int trc;
    do { trc = ftruncate(a.fd, (off_t)a.data_end); } while (trc < 0 && errno == EINTR);
    (void)trc;
    /* Write updated 208-byte WIM_HEADER_ at offset 0 */
    if (!tt_pwrite_all(a.fd, &a.hdr, sizeof(a.hdr), 0)) return false;
    /* Rewind data_end to before lookup table so future captures overwrite the old trailer cleanly */
    if (a.hdr.rhOffsetTable.Offset >= sizeof(WIM_HEADER_))
        a.data_end = a.hdr.rhOffsetTable.Offset;
    else if (a.hdr.rhXmlData.Offset >= sizeof(WIM_HEADER_))
        a.data_end = a.hdr.rhXmlData.Offset;
    return true;
}

static bool wim_valid_component(const u16str &s)
{
    if (s.empty() || s == u"." || s == u"..") return false;
    for (char16_t ch : s) {
        if (ch == 0 || ch == u'/' || ch == u'\\' || ch == u':') return false;
    }
    return true;
}

static bool wim_valid_rel_path(const u16str &rel)
{
    if (rel.empty()) return false;
    size_t start = 0;
    while (start <= rel.size()) {
        size_t sep = rel.find(u'\\', start);
        size_t end = (sep == u16str::npos) ? rel.size() : sep;
        if (!wim_valid_component(rel.substr(start, end - start))) return false;
        if (sep == u16str::npos) break;
        start = sep + 1;
    }
    return true;
}

static bool wim_parse_metadata(const uint8_t *meta, size_t mlen, std::vector<WimEntry> &out)
{
    out.clear();
    if (mlen < 8) return false;
    uint32_t sec_len = tt_rd32_le(meta);
    if ((uint64_t)sec_len > mlen) return false;
    size_t root_off = sec_len ? (((size_t)sec_len + 7u) & ~7u) : 8u;
    if (root_off < (size_t)sec_len || root_off > mlen || sizeof(WIM_DIRENTRY_) > mlen - root_off) return false;

    /* Read root entry to find first child dir offset */
    WIM_DIRENTRY_ root{};
    memcpy(&root, meta + root_off, sizeof root);
    if (root.liLength == 0 || root.liSubdirOffset == 0) return true; /* empty image */
    if (root.liSubdirOffset >= mlen) return false;

    struct WalkItem { uint64_t dir_off; u16str prefix; };
    std::vector<WalkItem> stack;
    std::unordered_set<uint64_t> visited;
    stack.push_back({ root.liSubdirOffset, u"" });
    visited.insert(root.liSubdirOffset);

    while (!stack.empty()) {
        WalkItem cur = std::move(stack.back());
        stack.pop_back();
        uint64_t off = cur.dir_off;
        while (off < mlen && mlen - off >= 8u) {
            uint64_t elen = tt_rd64_le(meta + off);
            if (elen == 0) break;
            if (elen < sizeof(WIM_DIRENTRY_) || elen > mlen - off) return false;
            WIM_DIRENTRY_ de{};
            memcpy(&de, meta + off, sizeof de);
            u16str fname;
            if (de.wFileNameLength > 0) {
                if ((de.wFileNameLength & 1u) != 0 || sizeof(WIM_DIRENTRY_) + de.wFileNameLength > elen)
                    return false;
                fname.resize(de.wFileNameLength / 2u);
                memcpy(fname.data(), meta + off + sizeof(WIM_DIRENTRY_), de.wFileNameLength);
                if (!wim_valid_component(fname)) return false;
            }
            if (!fname.empty()) {
                WimEntry e{};
                e.name = fname;
                e.rel_path = cur.prefix.empty() ? fname : (cur.prefix + u"\\" + fname);
                e.attrs = de.dwAttributes;
                e.ctime = de.liCreationTime;
                e.atime = de.liLastAccessTime;
                e.mtime = de.liLastWriteTime;
                memcpy(e.hash, de.bHash, 20);
                out.push_back(e);
                if (e.is_dir() && de.liSubdirOffset != 0 && de.liSubdirOffset < mlen &&
                    visited.insert(de.liSubdirOffset).second) {
                    stack.push_back({ de.liSubdirOffset, e.rel_path });
                }
            }
            off += elen;
        }
    }
    return true;
}

static bool wim_build_metadata(const std::vector<WimEntry> &entries, std::vector<uint8_t> &meta_out)
{
    meta_out.clear();
    /* Build directory tree by parent path */
    struct Node {
        const WimEntry *entry = nullptr;
        std::vector<size_t> children;
        size_t dirent_off = 0;
    };
    std::vector<Node> nodes(1); /* node 0 = root */
    std::map<u16str, size_t> dir_map;
    dir_map[u""] = 0;
    for (const auto &e : entries) {
        size_t sep = e.rel_path.rfind(u'\\');
        u16str par = (sep == u16str::npos) ? u"" : e.rel_path.substr(0, sep);
        auto pit = dir_map.find(par);
        size_t p_idx = (pit != dir_map.end()) ? pit->second : 0;
        size_t idx = nodes.size();
        nodes.push_back({ &e, {}, 0 });
        nodes[p_idx].children.push_back(idx);
        if (e.is_dir()) dir_map[e.rel_path] = idx;
    }

    auto append_bytes = [&](const void *p, size_t n) -> bool {
        if (!n) return true;
        const auto *b = static_cast<const uint8_t *>(p);
        meta_out.insert(meta_out.end(), b, b + n);
        return true;
    };
    auto append_zeros = [&](size_t n) -> bool {
        meta_out.insert(meta_out.end(), n, 0);
        return true;
    };
    auto append_dirent = [&](const WimEntry *e, size_t &off_out) -> bool {
        off_out = meta_out.size();
        size_t fn_bytes = (e && !e->name.empty()) ? (e->name.size() * 2u) : 0u;
        size_t raw_sz = sizeof(WIM_DIRENTRY_) + (fn_bytes ? (fn_bytes + 2u) : 0u);
        size_t aligned_sz = (raw_sz + 7u) & ~7u;
        WIM_DIRENTRY_ de{};
        de.liLength = aligned_sz;
        de.dwAttributes = e ? e->attrs : 0x10u /* FILE_ATTRIBUTE_DIRECTORY */;
        de.dwSecurityId = 0xFFFFFFFFu;
        if (e) {
            de.liCreationTime = e->ctime;
            de.liLastAccessTime = e->atime;
            de.liLastWriteTime = e->mtime;
            memcpy(de.bHash, e->hash, 20);
        }
        de.wFileNameLength = (uint16_t)fn_bytes;
        append_bytes(&de, sizeof de);
        if (fn_bytes) {
            append_bytes(e->name.data(), fn_bytes);
            uint16_t nul = 0;
            append_bytes(&nul, 2);
        }
        return append_zeros(aligned_sz - raw_sz);
    };

    /* 8-byte empty SECURITYBLOCK_DISK */
    append_zeros(8);
    /* Root DIRENTRY + end-of-list 8-byte zero */
    append_dirent(nullptr, nodes[0].dirent_off);
    append_zeros(8);

    /* BFS write every directory's child list and patch parent liSubdirOffset */
    std::vector<size_t> queue = { 0 };
    for (size_t qi = 0; qi < queue.size(); qi++) {
        size_t ni = queue[qi];
        if (nodes[ni].children.empty()) continue;
        uint64_t sub_off = meta_out.size();
        tt_wr64_le(meta_out.data() + nodes[ni].dirent_off + offsetof(WIM_DIRENTRY_, liSubdirOffset), sub_off);
        for (size_t ci : nodes[ni].children) {
            append_dirent(nodes[ci].entry, nodes[ci].dirent_off);
            if (nodes[ci].entry->is_dir()) queue.push_back(ci);
        }
        append_zeros(8);
    }
    return true;
}

static bool wim_find_resource(WimArchive &a, const uint8_t hash[20], int &fd_out, WIM_HEADER_ &hdr_out, WIM_RESHDR_DISK_SHORT_ &rh_out)
{
    for (const auto &e : a.lookup) {
        if (!(e.rh.Flags & WIM_RESHDR_METADATA_) && memcmp(e.bHash, hash, 20) == 0) {
            fd_out = a.fd; hdr_out = a.hdr; rh_out = e.rh;
            return true;
        }
    }
    /* Search reference WIM/SWM files */
    for (const auto &rp : a.ref_files) {
        std::string up = win_to_unix_u16(rp);
        if (up.empty()) continue;
        int rfd = tt_open_regular_ro(up.c_str(), nullptr, true);
        if (rfd < 0) continue;
        WIM_HEADER_ rhdr{};
        bool found = false;
        if (tt_pread_all(rfd, &rhdr, sizeof rhdr, 0) && memcmp(rhdr.ImageTag, "MSWIM\0\0\0", 8) == 0) {
            tt::TryBuf lraw;
            if (wim_decompress_resource(rfd, rhdr, rhdr.rhOffsetTable, lraw)) {
                size_t cnt = lraw.size() / sizeof(WIM_RESHDR_DISK_LONG_);
                for (size_t i = 0; i < cnt; i++) {
                    WIM_RESHDR_DISK_LONG_ le{};
                    memcpy(&le, reinterpret_cast<const uint8_t *>(lraw.data()) + i * sizeof le, sizeof le);
                    if (!(le.rh.Flags & WIM_RESHDR_METADATA_) && memcmp(le.bHash, hash, 20) == 0) {
                        fd_out = rfd; hdr_out = rhdr; rh_out = le.rh;
                        found = true;
                        break;
                    }
                }
            }
        }
        if (found) return true;
        close(rfd);
    }
    return false;
}

static bool wim_mkdirs_unix(const std::string &path)
{
    if (path.empty()) return false;
    struct stat st{};
    if (stat(path.c_str(), &st) == 0) return S_ISDIR(st.st_mode);
    size_t pos = path.find('/', 1);
    while (pos != std::string::npos) {
        std::string sub = path.substr(0, pos);
        if (!sub.empty()) (void)mkdir(sub.c_str(), 0755);
        pos = path.find('/', pos + 1);
    }
    if (mkdir(path.c_str(), 0755) != 0 && errno != EEXIST) return false;
    return stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

static u16str wim_norm_rel_path(const u16str &in)
{
    u16str s = in;
    for (char16_t &c : s) if (c == u'/') c = u'\\';
    size_t start = 0;
    while (start < s.size() && s[start] == u'\\') start++;
    size_t end = s.size();
    while (end > start && s[end - 1] == u'\\') end--;
    return s.substr(start, end - start);
}

static bool wim_ieq_u16(const u16str &a, const u16str &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return false;
    }
    return true;
}

static void wim_fill_find_data(const WimEntry &e, WIM_FIND_DATA_ &fd)
{
    memset(&fd, 0, sizeof fd);
    fd.dwFileAttributes = e.attrs ? e.attrs : 0x80u;
    fd.ftCreationTime = { (DWORD)e.ctime, (DWORD)(e.ctime >> 32) };
    fd.ftLastAccessTime = { (DWORD)e.atime, (DWORD)(e.atime >> 32) };
    fd.ftLastWriteTime = { (DWORD)e.mtime, (DWORD)(e.mtime >> 32) };
    fd.nFileSizeLow = (DWORD)e.size;
    fd.nFileSizeHigh = (DWORD)(e.size >> 32);
    size_t n = std::min<size_t>(e.name.size(), MAX_PATH - 1);
    if (n) memcpy(fd.cFileName, e.name.data(), n * sizeof(WCHAR));
    fd.cFileName[n] = 0;
    memcpy(fd.bHash, e.hash, 20);
    fd.uliResourceSize = e.size;
}

static WINAPI HANDLE tt_WIMCreateFile(const WCHAR *path, DWORD desired_access, DWORD creation_disp,
                                      DWORD flags_and_attrs, DWORD compression_type, DWORD *creation_result)
{
    (void)flags_and_attrs;
    u16str pw;
    if (!probe_wstr(path, pw) || pw.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (creation_result && !tt_mem_writable(creation_result, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (creation_disp < 1 || creation_disp > 5 || compression_type > 3) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    std::string upath = win_to_unix_u16(pw);
    if (upath.empty()) {
        tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return nullptr;
    }

    bool want_write = (desired_access & 0x40000000u /* GENERIC_WRITE */) != 0;
    if (creation_disp == 5 /* TRUNCATE_EXISTING */ && !want_write) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return nullptr;
    }

    auto map_open_err = [](int e) -> DWORD {
        if (e == EEXIST) return ERROR_FILE_EXISTS;
        if (e == EACCES || e == EPERM || e == EROFS || e == EISDIR) return ERROR_ACCESS_DENIED;
        return ERROR_FILE_NOT_FOUND;
    };
    auto open_retry = [&](int flags) -> int {
        int r;
        do { r = open(upath.c_str(), flags, 0644); } while (r < 0 && errno == EINTR);
        return r;
    };

    if (want_write || creation_disp == 2 /* CREATE_ALWAYS */) {   /* not over a file another program keeps to itself */
        if (DWORD e = tt_save_share_check(upath.c_str())) { tt_set_last_error(e); return nullptr; }
    }
    int fd = -1;
    bool created = false;
    bool newly_created = false;
    const int base_flags = O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
    if (creation_disp == 1 /* CREATE_NEW */) {
        fd = open_retry(O_RDWR | O_CREAT | O_EXCL | base_flags);
        created = true;
        newly_created = (fd >= 0);
    } else if (creation_disp == 2 /* CREATE_ALWAYS */) {
        fd = open_retry(O_RDWR | O_CREAT | O_TRUNC | base_flags);
        created = true;
    } else if (creation_disp == 3 /* OPEN_EXISTING */) {
        fd = open_retry((want_write ? O_RDWR : O_RDONLY) | base_flags);
    } else if (creation_disp == 4 /* OPEN_ALWAYS */) {
        if (!want_write) {
            fd = open_retry(O_RDONLY | base_flags);
            if (fd < 0 && errno == ENOENT) {
                fd = open_retry(O_RDWR | O_CREAT | O_EXCL | base_flags);
                if (fd >= 0) {
                    created = true;
                    newly_created = true;
                } else if (errno == EEXIST) {
                    fd = open_retry(O_RDONLY | base_flags);
                }
            }
        } else {
            fd = open_retry(O_RDWR | O_CREAT | O_EXCL | base_flags);
            if (fd >= 0) {
                created = true;
                newly_created = true;
            } else if (errno == EEXIST) {
                fd = open_retry(O_RDWR | base_flags);
            }
        }
    } else if (creation_disp == 5 /* TRUNCATE_EXISTING */) {
        fd = open_retry(O_RDWR | O_TRUNC | base_flags);
        created = true;
    }
    if (fd < 0) {
        tt_set_last_error(map_open_err(errno));
        return nullptr;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    int fl = fcntl(fd, F_GETFL);
    if (fl >= 0 && (fl & O_NONBLOCK)) fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);

    auto arch = tt::try_make_shared<WimArchive>();
    std::unique_ptr<WimHandleObj> obj(new (std::nothrow) WimHandleObj());
    if (!arch || !obj || !tt::try_str_reserve(arch->unix_path, upath.size())) {
        close(fd);
        if (newly_created) unlink(upath.c_str());
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    arch->path = std::move(pw);
    arch->unix_path = upath;
    arch->fd = fd;
    arch->access = desired_access;
    arch->flags = flags_and_attrs;
    arch->compression = compression_type;

    if (created) {
        memcpy(arch->hdr.ImageTag, "MSWIM\0\0\0", 8);
        arch->hdr.cbSize = sizeof(WIM_HEADER_);
        arch->hdr.dwVersion = 0x00010D00u;
        arch->hdr.dwCompressionSize = 32768u;
        arch->hdr.usPartNumber = 1;
        arch->hdr.usTotalParts = 1;
        arch->hdr.dwImageCount = 0;
        if (compression_type == 1) arch->hdr.dwFlags = 0x00020002u; /* XPRESS */
        else if (compression_type == 2) arch->hdr.dwFlags = 0x00040002u; /* LZX */
        else if (compression_type == 3) arch->hdr.dwFlags = 0x00100002u; /* LZMS */
        arch->lookup_loaded = true;
        ssize_t wn;
        do { wn = pwrite(fd, &arch->hdr, sizeof(arch->hdr), 0); } while (wn < 0 && errno == EINTR);
        if (wn != (ssize_t)sizeof(arch->hdr)) {
            arch.reset();
            if (newly_created) unlink(upath.c_str());
            tt_set_last_error(ERROR_WRITE_FAULT_);
            return nullptr;
        }
    } else {
        ssize_t rn;
        do { rn = pread(fd, &arch->hdr, sizeof(arch->hdr), 0); } while (rn < 0 && errno == EINTR);
        if (rn < 8 || memcmp(arch->hdr.ImageTag, "MSWIM\0\0\0", 8) != 0) {
            tt_set_last_error(11 /* ERROR_BAD_FORMAT */);
            return nullptr;
        }
        uint64_t fsz = (st.st_size >= 0) ? (uint64_t)st.st_size : 0ull;
        auto res_valid = [&](const WIM_RESHDR_DISK_SHORT_ &r, bool required) -> bool {
            uint64_t rsz = wim_reshdr_size(r);
            if (r.Offset == 0 && rsz == 0 && r.OriginalSize == 0) return !required;
            return r.Offset >= sizeof(WIM_HEADER_) && rsz > 0 &&
                   r.Offset <= fsz && rsz <= fsz - r.Offset;
        };
        bool hdr_ok = (rn == (ssize_t)sizeof(arch->hdr)) &&
                      (arch->hdr.cbSize == sizeof(WIM_HEADER_)) &&
                      (arch->hdr.dwVersion == 0x00010D00u || arch->hdr.dwVersion == 0x00000E00u) &&
                      (arch->hdr.usPartNumber >= 1 && arch->hdr.usTotalParts >= arch->hdr.usPartNumber) &&
                      res_valid(arch->hdr.rhOffsetTable, arch->hdr.dwImageCount > 0) &&
                      res_valid(arch->hdr.rhXmlData, arch->hdr.dwImageCount > 0) &&
                      res_valid(arch->hdr.rhBootMetadata, false) &&
                      res_valid(arch->hdr.rhIntegrity, false);
        if (!hdr_ok) {
            tt_set_last_error(ERROR_INVALID_DATA);
            return nullptr;
        }
        if (arch->hdr.dwFlags & 0x00100000u) arch->compression = 3;
        else if (arch->hdr.dwFlags & 0x00040000u) arch->compression = 2;
        else if (arch->hdr.dwFlags & 0x00020000u) arch->compression = 1;
        else arch->compression = 0;
    }
    obj->kind = WimHandleObj::FILE_H;
    obj->arch = std::move(arch);

    DWORD res_val = created ? WIM_CREATED_NEW_ : WIM_OPENED_EXISTING_;
    uintptr_t hval = 0;
    {
        tt::SysvScopedLock l(wim_lock);
        if (!tt::try_alloc_probe(sizeof(decltype(wim_handles)::value_type) + sizeof(void *) * 4u + 64u)) {
            l.unlock();
            obj.reset();
            if (newly_created) unlink(upath.c_str());
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        hval = wim_next_handle++;
        while (!hval || wim_handles.count(hval)) hval = wim_next_handle++;
        wim_handles.emplace(hval, std::move(obj));
    }
    if (creation_result && !tt_probe_poke_copy(creation_result, &res_val, sizeof(res_val))) {
        std::unique_ptr<WimHandleObj> dead;
        {
            tt::SysvScopedLock l(wim_lock);
            auto it = wim_handles.find(hval);
            if (it != wim_handles.end()) {
                dead = std::move(it->second);
                wim_handles.erase(it);
            }
        }
        dead.reset();
        if (newly_created) unlink(upath.c_str());
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    tt_set_last_error(0);
    return (HANDLE)hval;
}

static WINAPI BOOL tt_WIMCloseHandle(HANDLE h)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt::SysvScopedLock l(wim_lock);
    auto it = wim_handles.find((uintptr_t)h);
    if (it == wim_handles.end()) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    wim_handles.erase(it);
    return TRUE;
}

static WINAPI DWORD tt_WIMRegisterMessageCallback(HANDLE wim, void *callback, void *user_data)
{
    if (!callback) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return WIM_INVALID_CB;
    }
    tt::SysvScopedLock l(wim_lock);
    std::vector<WimCallbackEntry> *vec = &wim_global_callbacks;
    if (wim) {
        auto it = wim_handles.find((uintptr_t)wim);
        if (it == wim_handles.end() || !it->second->arch) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return WIM_INVALID_CB;
        }
        vec = &it->second->arch->callbacks;
    }
    for (size_t i = 0; i < vec->size(); i++) {
        if ((*vec)[i].fn == callback) {
            (*vec)[i].ctx = user_data;
            return (DWORD)i;
        }
    }
    if (!tt::try_vec_grow(*vec, vec->size() + 1u)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return WIM_INVALID_CB;
    }
    vec->push_back({ callback, user_data });
    tt_set_last_error(0);
    return (DWORD)(vec->size() - 1);
}

static WINAPI BOOL tt_WIMUnregisterMessageCallback(HANDLE wim, void *callback)
{
    tt::SysvScopedLock l(wim_lock);
    std::vector<WimCallbackEntry> *vec = &wim_global_callbacks;
    if (wim) {
        auto it = wim_handles.find((uintptr_t)wim);
        if (it == wim_handles.end() || !it->second->arch) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        vec = &it->second->arch->callbacks;
    }
    if (!callback) {
        vec->clear();
        return TRUE;
    }
    for (auto it = vec->begin(); it != vec->end(); ++it) {
        if (it->fn == callback) {
            vec->erase(it);
            return TRUE;
        }
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

static WINAPI DWORD tt_WIMGetMessageCallbackCount(HANDLE wim)
{
    tt::ScopedLock l(wim_lock);
    if (!wim) return (DWORD)wim_global_callbacks.size();
    auto it = wim_handles.find((uintptr_t)wim);
    if (it == wim_handles.end() || !it->second->arch) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    return (DWORD)it->second->arch->callbacks.size();
}

static WINAPI BOOL TT_NOSP tt_WIMGetMountedImages(WIM_MOUNT_LIST_ *list, DWORD *length)
{
    DWORD len_in = 0;
    if (!length || !tt_mem_writable(length, sizeof(DWORD)) || !tt_probe_peek_copy(&len_in, length, sizeof(len_in))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (list && len_in > 0 && !tt_mem_writable(list, len_in)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* No mounted WIM images in this container */
    if (!tt::com_poke_u32_ms(length, 0u)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI DWORD tt_WIMGetImageCount(HANDLE wim)
{
    tt::ScopedLock l(wim_lock);
    auto it = wim_handles.find((uintptr_t)wim);
    if (it == wim_handles.end() || !it->second->arch) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    tt_set_last_error(0);
    return it->second->arch->hdr.dwImageCount;
}

static WINAPI BOOL tt_WIMGetImageInformation(HANDLE wim, void **pp_info, DWORD *p_size)
{
    if (!pp_info || !p_size || !tt_mem_writable(pp_info, sizeof(void *)) || !tt_mem_writable(p_size, sizeof(DWORD)) ||
        !tt::com_clear(pp_info) || !tt::com_poke_u32_ms(p_size, 0u)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::unique_ptr<uint8_t[]> xml;
    size_t xml_sz = 0;
    bool oom = false;
    {
        tt::SysvScopedLock l(wim_lock);
        auto it = wim_handles.find((uintptr_t)wim);
        if (it == wim_handles.end() || !it->second->arch) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        WimHandleObj &obj = *it->second;
        WimArchive &arch = *obj.arch;
        if (obj.kind == WimHandleObj::IMAGE_H && obj.img_xml && obj.img_xml_sz > 0) {
            size_t sz = obj.img_xml_sz;
            if (sz > (size_t)UINT32_MAX - 2u || sz > SIZE_MAX - 2u) oom = true;
            else {
                xml.reset(new (std::nothrow) uint8_t[sz + 2u]);
                if (!xml) oom = true;
                else { memcpy(xml.get(), obj.img_xml.get(), sz); xml_sz = sz; }
            }
        } else if (arch.custom_xml && arch.custom_xml_sz > 0) {
            size_t sz = arch.custom_xml_sz;
            if (sz > (size_t)UINT32_MAX - 2u || sz > SIZE_MAX - 2u) {
                oom = true;
            } else {
                xml.reset(new (std::nothrow) uint8_t[sz + 2u]);
                if (!xml) oom = true;
                else { memcpy(xml.get(), arch.custom_xml.get(), sz); xml_sz = sz; }
            }
        } else {
            const WIM_HEADER_ &h = arch.hdr;
            uint64_t xsz = wim_reshdr_size(h.rhXmlData);
            if (xsz > 0 && h.rhXmlData.Offset >= sizeof(WIM_HEADER_) && h.rhXmlData.Offset <= (uint64_t)INT64_MAX - xsz) {
                if (xsz > (uint64_t)UINT32_MAX - 2u || xsz > (uint64_t)SIZE_MAX - 2u) {
                    oom = true;
                } else {
                    xml.reset(new (std::nothrow) uint8_t[(size_t)xsz + 2u]);
                    if (!xml) {
                        oom = true;
                    } else if (tt_pread_all(arch.fd, xml.get(), (size_t)xsz, h.rhXmlData.Offset)) {
                        xml_sz = (size_t)xsz;
                    } else {
                        xml.reset();
                    }
                }
            }
        }
    }
    if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    static const uint16_t kEmpty[] = { 0xFEFF, '<', 'W', 'I', 'M', '>', '<', '/', 'W', 'I', 'M', '>', 0 };
    const void *src_ptr = kEmpty;
    size_t out_sz = sizeof(kEmpty);
    if (xml && xml_sz > 0) {
        if (xml_sz < 2 || xml[xml_sz - 2] != 0 || xml[xml_sz - 1] != 0) {
            xml[xml_sz++] = 0;
            xml[xml_sz++] = 0;
        }
        src_ptr = xml.get();
        out_sz = xml_sz;
    }
    void *buf = tt_LocalAlloc(0 /* LMEM_FIXED */, out_sz);
    if (!buf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    memcpy(buf, src_ptr, out_sz);
    if (!tt::com_poke_ptr_ms(pp_info, buf)) {
        tt_LocalFree(buf);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt::com_poke_u32_ms(p_size, (DWORD)out_sz)) {
        (void)tt::com_clear(pp_info);
        tt_LocalFree(buf);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_WIMSetTemporaryPath(HANDLE wim, const WCHAR *path)
{
    u16str pw;
    if (!probe_wstr(path, pw) || pw.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::SysvScopedLock l(wim_lock);
    auto it = wim_handles.find((uintptr_t)wim);
    if (it == wim_handles.end() || !it->second->arch) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    it->second->arch->temp_path = std::move(pw);
    return TRUE;
}

static WINAPI BOOL tt_WIMSetTemporaryFile(HANDLE wim, const WCHAR *path)
{
    return tt_WIMSetTemporaryPath(wim, path);
}

static WINAPI BOOL tt_WIMGetAttributes(HANDLE wim, WIM_INFO_ *info, DWORD cb_info)
{
    if (!info || cb_info < sizeof(WIM_INFO_) || !tt_mem_writable(info, sizeof(WIM_INFO_))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    WIM_INFO_ out{};
    {
        tt::SysvScopedLock l(wim_lock);
        auto it = wim_handles.find((uintptr_t)wim);
        if (it == wim_handles.end() || !it->second->arch) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        const WimArchive &a = *it->second->arch;
        size_t n = std::min<size_t>(a.path.size(), MAX_PATH - 1);
        if (n) memcpy(out.WimPath, a.path.data(), n * sizeof(WCHAR));
        out.WimPath[n] = 0;
        out.Guid = a.hdr.gWIMGuid;
        out.ImageCount = a.hdr.dwImageCount;
        out.CompressionType = a.compression;
        out.PartNumber = a.hdr.usPartNumber;
        out.TotalParts = a.hdr.usTotalParts;
        out.BootIndex = a.hdr.dwBootIndex;
        out.WimAttributes = a.hdr.dwFlags;
        out.WimFlagsAndAttr = a.flags;
    }
    if (!tt_probe_poke_copy(info, &out, sizeof(out))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_WIMSetImageInformation(HANDLE wim, void *info, DWORD cb_info)
{
    if (!info || cb_info < 2 || (cb_info & 1u) != 0 || !tt_mem_readable(info, cb_info)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if ((uint64_t)cb_info > (uint64_t)UINT32_MAX - 2u || (uint64_t)cb_info > (uint64_t)SIZE_MAX - 2u) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    std::unique_ptr<uint8_t[]> xml(new (std::nothrow) uint8_t[cb_info]);
    if (!xml) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!tt_peek_copy(xml.get(), info, cb_info)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::SysvScopedLock l(wim_lock);
    auto it = wim_handles.find((uintptr_t)wim);
    if (it == wim_handles.end() || !it->second->arch) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (it->second->kind == WimHandleObj::IMAGE_H) {
        it->second->img_xml = std::move(xml);
        it->second->img_xml_sz = cb_info;
        WimArchive &a = *it->second->arch;
        if (it->second->image_index >= 1) {
            size_t chars = cb_info / 2u;
            const char16_t *p = reinterpret_cast<const char16_t *>(it->second->img_xml.get());
            while (chars > 0 && p[chars - 1] == 0) chars--;
            if (chars > 0 && p[0] == 0xFEFF) { p++; chars--; }
            if (a.image_xmls.size() < it->second->image_index) {
                if (!tt::try_vec_grow(a.image_xmls, it->second->image_index)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                a.image_xmls.resize(it->second->image_index);
            }
            if (!tt::try_str_reserve(a.image_xmls[it->second->image_index - 1], chars)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            a.image_xmls[it->second->image_index - 1].assign(p, chars);
            if (a.access & 0x40000000u) {
                wim_load_lookup_locked(a);
                wim_flush_archive_locked(a);
            }
        }
    } else {
        it->second->arch->custom_xml = std::move(xml);
        it->second->arch->custom_xml_sz = cb_info;
        if (it->second->arch->access & 0x40000000u) {
            wim_load_lookup_locked(*it->second->arch);
            wim_flush_archive_locked(*it->second->arch);
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_WIMSetReferenceFile(HANDLE wim, const WCHAR *path, DWORD flags)
{
    (void)flags;
    u16str pw;
    if (!probe_wstr(path, pw) || pw.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::SysvScopedLock l(wim_lock);
    auto it = wim_handles.find((uintptr_t)wim);
    if (it == wim_handles.end() || !it->second->arch) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    auto &rf = it->second->arch->ref_files;
    if (!tt::try_vec_grow(rf, rf.size() + 1u)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    rf.push_back(std::move(pw));
    return TRUE;
}

static WINAPI BOOL tt_WIMSetBootImage(HANDLE wim, DWORD index)
{
    tt::SysvScopedLock l(wim_lock);
    auto it = wim_handles.find((uintptr_t)wim);
    if (it == wim_handles.end() || !it->second->arch) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    WimArchive &a = *it->second->arch;
    if (index > a.hdr.dwImageCount) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    a.hdr.dwBootIndex = index;
    if (a.access & 0x40000000u) {
        wim_load_lookup_locked(a);
        wim_flush_archive_locked(a);
    }
    return TRUE;
}

static WINAPI HANDLE tt_WIMLoadImage(HANDLE wim, DWORD index)
{
    std::shared_ptr<WimArchive> arch;
    WIM_RESHDR_DISK_SHORT_ meta_rh{};
    std::vector<WimEntry> entries;
    u16str snapped_xml;
    {
        tt::SysvScopedLock l(wim_lock);
        auto it = wim_handles.find((uintptr_t)wim);
        if (it == wim_handles.end() || !it->second->arch || it->second->kind != WimHandleObj::FILE_H) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return nullptr;
        }
        arch = it->second->arch;
        if (index == 0 || index > arch->hdr.dwImageCount) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return nullptr;
        }
        if (!wim_load_lookup_locked(*arch)) {
            tt_set_last_error(11 /* ERROR_BAD_FORMAT */);
            return nullptr;
        }
        DWORD m_idx = 0;
        bool found = false;
        for (const auto &e : arch->lookup) {
            if (e.rh.Flags & WIM_RESHDR_METADATA_) {
                if (++m_idx == index) { meta_rh = e.rh; found = true; break; }
            }
        }
        if (!found) {
            tt_set_last_error(11 /* ERROR_BAD_FORMAT */);
            return nullptr;
        }
        tt::TryBuf meta;
        if (!wim_decompress_resource(arch->fd, arch->hdr, meta_rh, meta) ||
            !wim_parse_metadata(reinterpret_cast<const uint8_t *>(meta.data()), meta.size(), entries)) {
            tt_set_last_error(11 /* ERROR_BAD_FORMAT */);
            return nullptr;
        }
        /* Populate file sizes from lookup table */
        for (auto &ent : entries) {
            if (ent.is_dir() || wim_hash_is_zero(ent.hash)) continue;
            for (const auto &le : arch->lookup) {
                if (!(le.rh.Flags & WIM_RESHDR_METADATA_) && memcmp(le.bHash, ent.hash, 20) == 0) {
                    ent.size = le.rh.OriginalSize;
                    break;
                }
            }
        }
        if (index <= arch->image_xmls.size()) {
            if (!try_assign_u16(snapped_xml, arch->image_xmls[index - 1])) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return nullptr;
            }
        }
    }
    std::unique_ptr<WimHandleObj> img(new (std::nothrow) WimHandleObj());
    if (!img) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    img->kind = WimHandleObj::IMAGE_H;
    img->arch = std::move(arch);
    img->image_index = index;
    img->entries = std::move(entries);
    if (!snapped_xml.empty()) {
        size_t sz = (snapped_xml.size() + 1u) * 2u;
        img->img_xml.reset(new (std::nothrow) uint8_t[sz]);
        if (img->img_xml) {
            tt_wr16_le(img->img_xml.get(), 0xFEFFu);
            memcpy(img->img_xml.get() + 2, snapped_xml.data(), snapped_xml.size() * 2u);
            img->img_xml_sz = sz;
        }
    }
    tt::SysvScopedLock l(wim_lock);
    if (!tt::try_alloc_probe(sizeof(decltype(wim_handles)::value_type) + 64u)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    uintptr_t hval = wim_next_handle++;
    while (!hval || wim_handles.count(hval)) hval = wim_next_handle++;
    wim_handles[hval] = std::move(img);
    tt_set_last_error(0);
    return (HANDLE)hval;
}

static int wim_open_unique_tmp(const std::string &target, std::string &tmp_out, mode_t mode)
{
    tmp_out.clear();
    struct stat st{};
    if (lstat(target.c_str(), &st) == 0) {
        if (!S_ISREG(st.st_mode)) {
            errno = S_ISDIR(st.st_mode) ? EISDIR : EPERM;
            return -1;
        }
    } else if (errno != ENOENT) {
        return -1;
    }
    size_t sl = target.rfind('/');
    size_t dir_len = sl != std::string::npos ? sl + 1 : 0;
    size_t base_len = target.size() - dir_len;
    for (int tries = 0; tries < 16; tries++) {
        uint64_t r = 0;
        if (!tt_getrandom_full(&r, sizeof r)) {
            struct timespec ts{};
            clock_gettime(CLOCK_MONOTONIC, &ts);
            static std::atomic<uint32_t> seq{0};
            r = (uint64_t)ts.tv_nsec ^ ((uint64_t)ts.tv_sec << 32) ^ ((uint64_t)getpid() << 16) ^
                seq.fetch_add(1, std::memory_order_relaxed);
        }
        char sfx[32];
        snprintf(sfx, sizeof sfx, ".tt-tmp.%016llx", (unsigned long long)r);
        std::string cand = (base_len <= 220) ? (target + sfx) : (target.substr(0, dir_len) + sfx);
        int fd;
        do { fd = open(cand.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode & 07777); } while (fd < 0 && errno == EINTR);
        if (fd >= 0) {
            tmp_out = std::move(cand);
            return fd;
        }
        if (errno != EEXIST) return -1;
    }
    errno = EEXIST;
    return -1;
}

struct WimApplyState {
    u16str pw;
    std::string dst_root;
    std::shared_ptr<WimArchive> arch;
    std::vector<WimEntry> entries;
    std::vector<WimCallbackEntry> cbs;
    u16str win_dst;
    std::unordered_set<std::string> dirty_dirs;
};

static WINAPI BOOL tt_WIMApplyImage(HANDLE image, const WCHAR *path, DWORD flags)
{
    (void)flags;
    WimApplyState *st = new (std::nothrow) WimApplyState();
    if (!st) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo apply_undo(st, [](void *p) { delete static_cast<WimApplyState *>(p); });
    DWORD err = 0;
    bool ok = true;
    if (!probe_wstr(path, st->pw) || st->pw.empty()) {
        err = ERROR_INVALID_PARAMETER;
        ok = false;
    }
    if (ok) {
        st->dst_root = win_to_unix_u16(st->pw);
        if (st->dst_root.empty()) { err = ERROR_PATH_NOT_FOUND; ok = false; }
    }
    if (ok) {
        tt::SysvScopedLock l(wim_lock);
        auto it = wim_handles.find((uintptr_t)image);
        if (it == wim_handles.end() || !it->second->arch || it->second->kind != WimHandleObj::IMAGE_H) {
            err = ERROR_INVALID_HANDLE;
            ok = false;
        } else {
            st->arch = it->second->arch;
            if (!try_copy_wim_entries(st->entries, it->second->entries) ||
                !wim_snapshot_callbacks_locked(st->arch.get(), st->cbs)) {
                err = ERROR_NOT_ENOUGH_MEMORY;
                ok = false;
            }
        }
    }
    if (ok && !wim_mkdirs_unix(st->dst_root)) {
        err = ERROR_ACCESS_DENIED;
        ok = false;
    }
    size_t total = ok ? st->entries.size() : 0;
    for (size_t i = 0; ok && i < total; i++) {
        const WimEntry &e = st->entries[i];
        st->win_dst = st->pw;
        if (!st->win_dst.empty() && st->win_dst.back() != u'\\' && st->win_dst.back() != u'/') st->win_dst.push_back(u'\\');
        st->win_dst += e.rel_path;
        BOOL apply_flag = TRUE;
        if (!st->cbs.empty()) {
            if (wim_dispatch_callbacks(st->cbs, WIM_MSG_PROCESS_, (uintptr_t)st->win_dst.c_str(), (uintptr_t)&apply_flag) == WIM_MSG_ABORT_IMAGE_) {
                err = 1223 /* ERROR_CANCELLED */;
                ok = false;
                break;
            }
            if (!apply_flag) continue;
        }
        {
            if (!wim_valid_rel_path(e.rel_path)) {
                err = 11 /* ERROR_BAD_FORMAT */;
                ok = false;
                break;
            }
            size_t u8cap = 0;
            if (!tt::checked_mul(e.rel_path.size(), (size_t)3u, &u8cap) || !tt::checked_add(u8cap, (size_t)4u, &u8cap)) {
                err = ERROR_NOT_ENOUGH_MEMORY;
                ok = false;
                break;
            }
            std::unique_ptr<char[]> u8buf(new (std::nothrow) char[u8cap]);
            if (!u8buf) { err = ERROR_NOT_ENOUGH_MEMORY; ok = false; break; }
            int u8n = tt_utf16_to_utf8(reinterpret_cast<const WCHAR *>(e.rel_path.data()), (int)e.rel_path.size(), u8buf.get(), (int)u8cap);
            if (u8n <= 0) { err = 11 /* ERROR_BAD_FORMAT */; ok = false; break; }
            std::string urel(u8buf.get(), (size_t)u8n);
            for (char &c : urel) if (c == '\\') c = '/';
            std::string upath = st->dst_root;
            if (!upath.empty() && upath.back() != '/') upath.push_back('/');
            upath += urel;
            if (e.is_dir()) {
                if (!wim_mkdirs_unix(upath)) { err = ERROR_ACCESS_DENIED; ok = false; break; }
            } else {
                size_t slash = upath.rfind('/');
                if (slash != std::string::npos && slash > 0) wim_mkdirs_unix(upath.substr(0, slash));
                tt::TryBuf fdata;
                if (!wim_hash_is_zero(e.hash)) {
                    int rfd = -1; WIM_HEADER_ rhdr{}; WIM_RESHDR_DISK_SHORT_ rsh{};
                    bool found = false;
                    {
                        tt::SysvScopedLock l(wim_lock);
                        found = wim_find_resource(*st->arch, e.hash, rfd, rhdr, rsh);
                    }
                    if (!found) { err = 11 /* ERROR_BAD_FORMAT */; ok = false; break; }
                    bool dec_ok = wim_decompress_resource(rfd, rhdr, rsh, fdata);
                    if (rfd != st->arch->fd) close(rfd);
                    if (!dec_ok) { err = 11 /* ERROR_BAD_FORMAT */; ok = false; break; }
                }
                std::string tmp_path;
                int out_fd = wim_open_unique_tmp(upath, tmp_path, 0644);
                if (out_fd < 0) { err = ERROR_ACCESS_DENIED; ok = false; break; }
                bool wok = !fdata.size() || tt_write_all_fd(out_fd, fdata.data(), fdata.size());
                if (wok && e.mtime) {
                    struct timespec ts[2] = { tt_ft100_to_unix_timespec(e.atime ? e.atime : e.mtime), tt_ft100_to_unix_timespec(e.mtime) };
                    (void)futimens(out_fd, ts);
                }
                if (wok && tt_fd_sync(out_fd, false) != 0) wok = false;
                if (close(out_fd) != 0) wok = false;
                if (!wok || rename(tmp_path.c_str(), upath.c_str()) != 0) {
                    unlink(tmp_path.c_str());
                    err = ERROR_WRITE_FAULT_;
                    ok = false;
                    break;
                }
                size_t dsl = upath.rfind('/');
                std::string dkey = (dsl != std::string::npos) ? upath.substr(0, dsl + 1) : std::string("./");
                if (st->dirty_dirs.find(dkey) == st->dirty_dirs.end()) {
                    if (tt::try_hash_insert_probe(st->dirty_dirs, dkey.size())) st->dirty_dirs.insert(std::move(dkey));
                    else if (tt_sync_folder(upath.c_str()) != 0) { err = ERROR_WRITE_FAULT_; ok = false; break; }
                }
            }
        }
        if (!st->cbs.empty() && total > 0) {
            DWORD pct = (DWORD)(((i + 1) * 100u) / total);
            wim_dispatch_callbacks(st->cbs, WIM_MSG_PROGRESS_, pct, 0);
        }
    }
    for (const auto &d : st->dirty_dirs) {
        if (tt_sync_folder(d.c_str()) != 0 && ok) { err = ERROR_WRITE_FAULT_; ok = false; }
    }
    apply_undo.end();
    delete st;
    tt_set_last_error(ok ? 0 : err);
    return ok ? TRUE : FALSE;
}

struct WimWalkFrame {
    std::string dir_path;
    std::string sub_unix;
    u16str rel_u16;
    std::vector<std::string> names;
    size_t idx = 0;
};

struct WimCaptureScanState {
    u16str pw;
    std::string src_unix;
    std::shared_ptr<WimArchive> arch;
    std::vector<WimCallbackEntry> cbs;
    std::vector<std::pair<WimEntry, std::string>> scanned;
    std::vector<WimWalkFrame> frames;
    std::string cur_child_unix;
    std::string cur_child_sub;
    u16str cur_nm_u16;
    u16str cur_child_rel;
    u16str full_win;
};

static bool wim_scan_push_dir(WimCaptureScanState &st, const std::string &sub_unix, const u16str &rel_u16, DWORD &err_out)
{
    WimWalkFrame fr{};
    fr.dir_path = sub_unix.empty() ? st.src_unix : (st.src_unix + "/" + sub_unix);
    fr.sub_unix = sub_unix;
    fr.rel_u16 = rel_u16;
    DIR *dp = opendir(fr.dir_path.c_str());
    if (!dp) { err_out = ERROR_PATH_NOT_FOUND; return false; }
    tt::UnwindUndo dp_undo(dp, [](void *p) { closedir(static_cast<DIR *>(p)); });
    struct dirent *de = nullptr;
    while ((de = tt_readdir(dp)) != nullptr) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        fr.names.emplace_back(de->d_name);
    }
    dp_undo.end();
    closedir(dp);
    std::sort(fr.names.begin(), fr.names.end());
    st.frames.push_back(std::move(fr));
    return true;
}

static bool wim_scan_walk(WimCaptureScanState &st, DWORD &err_out)
{
    if (!wim_scan_push_dir(st, "", u"", err_out)) return false;
    while (!st.frames.empty()) {
        struct stat cur_st{};
        bool ready = false;
        {
            WimWalkFrame &fr = st.frames.back();
            if (fr.idx >= fr.names.size()) {
                st.frames.pop_back();
                continue;
            }
            const std::string &nm = fr.names[fr.idx++];
            st.cur_child_unix = fr.dir_path + "/" + nm;
            st.cur_child_sub = fr.sub_unix.empty() ? nm : (fr.sub_unix + "/" + nm);
            if (lstat(st.cur_child_unix.c_str(), &cur_st) != 0) continue;
            if (!S_ISREG(cur_st.st_mode) && !S_ISDIR(cur_st.st_mode)) continue;
            st.cur_nm_u16.clear();
            if (!nm.empty()) {
                std::vector<WCHAR> wtmp(nm.size() * 2 + 2, 0);
                int wn = tt_utf8_to_utf16(nm.c_str(), (int)nm.size(), wtmp.data(), (int)wtmp.size() - 1);
                if (wn > 0) st.cur_nm_u16.assign(reinterpret_cast<const char16_t *>(wtmp.data()), (size_t)wn);
            }
            if (st.cur_nm_u16.empty()) continue;
            st.cur_child_rel = fr.rel_u16.empty() ? st.cur_nm_u16 : (fr.rel_u16 + u"\\" + st.cur_nm_u16);
            st.full_win = st.pw;
            if (!st.full_win.empty() && st.full_win.back() != u'\\' && st.full_win.back() != u'/') st.full_win.push_back(u'\\');
            st.full_win += st.cur_child_rel;
            ready = true;
        }
        if (!ready) continue;
        BOOL cap_flag = TRUE;
        if (!st.cbs.empty()) {
            if (wim_dispatch_callbacks(st.cbs, WIM_MSG_PROCESS_, (uintptr_t)st.full_win.c_str(), (uintptr_t)&cap_flag) == WIM_MSG_ABORT_IMAGE_) {
                err_out = 1223 /* ERROR_CANCELLED */;
                return false;
            }
            if (!cap_flag) continue;
        }
        {
            WimEntry ent{};
            ent.name = st.cur_nm_u16;
            ent.rel_path = st.cur_child_rel;
            ent.ctime = tt_unix_timespec_to_ft100(cur_st.st_ctim);
            ent.atime = tt_unix_timespec_to_ft100(cur_st.st_atim);
            ent.mtime = tt_unix_timespec_to_ft100(cur_st.st_mtim);
            if (S_ISDIR(cur_st.st_mode)) {
                ent.attrs = 0x10u /* FILE_ATTRIBUTE_DIRECTORY */;
                st.scanned.push_back({ std::move(ent), "" });
                std::string next_sub = st.cur_child_sub;
                u16str next_rel = st.cur_child_rel;
                if (!wim_scan_push_dir(st, next_sub, next_rel, err_out))
                    return false;
            } else {
                ent.attrs = 0x20u /* FILE_ATTRIBUTE_ARCHIVE */;
                ent.size = (uint64_t)cur_st.st_size;
                st.scanned.push_back({ std::move(ent), st.cur_child_unix });
            }
        }
    }
    return true;
}

static WINAPI HANDLE tt_WIMCaptureImage(HANDLE wim, const WCHAR *path, DWORD flags)
{
    (void)flags;
    WimCaptureScanState *scan_st = new (std::nothrow) WimCaptureScanState();
    if (!scan_st) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    tt::UnwindUndo scan_undo(scan_st, [](void *p) { delete static_cast<WimCaptureScanState *>(p); });
    DWORD scan_err = 0;
    bool scan_ok = true;
    if (!probe_wstr(path, scan_st->pw) || scan_st->pw.empty()) {
        scan_err = ERROR_INVALID_PARAMETER;
        scan_ok = false;
    }
    if (scan_ok) {
        scan_st->src_unix = win_to_unix_u16(scan_st->pw);
        struct stat st{};
        if (scan_st->src_unix.empty() || stat(scan_st->src_unix.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
            scan_err = ERROR_PATH_NOT_FOUND;
            scan_ok = false;
        }
    }
    if (scan_ok) {
        tt::SysvScopedLock l(wim_lock);
        auto it = wim_handles.find((uintptr_t)wim);
        if (it == wim_handles.end() || !it->second->arch || it->second->kind != WimHandleObj::FILE_H) {
            scan_err = ERROR_INVALID_HANDLE;
            scan_ok = false;
        } else {
            scan_st->arch = it->second->arch;
            if (!(scan_st->arch->access & 0x40000000u)) {
                scan_err = ERROR_ACCESS_DENIED;
                scan_ok = false;
            } else if (!wim_load_lookup_locked(*scan_st->arch)) {
                scan_err = 11 /* ERROR_BAD_FORMAT */;
                scan_ok = false;
            } else if (!wim_snapshot_callbacks_locked(scan_st->arch.get(), scan_st->cbs)) {
                scan_err = ERROR_NOT_ENOUGH_MEMORY;
                scan_ok = false;
            }
        }
    }
    /* Walk source tree and invoke guest WIM_MSG_PROCESS callbacks strictly off-lock */
    if (scan_ok && !wim_scan_walk(*scan_st, scan_err)) {
        if (!scan_err) scan_err = ERROR_PATH_NOT_FOUND;
        scan_ok = false;
    }
    scan_undo.end();
    if (!scan_ok) {
        delete scan_st;
        tt_set_last_error(scan_err);
        return nullptr;
    }
    std::shared_ptr<WimArchive> arch = std::move(scan_st->arch);
    std::vector<std::pair<WimEntry, std::string>> scanned = std::move(scan_st->scanned);
    delete scan_st;
    std::vector<WimEntry> entries;
    entries.reserve(scanned.size());
    uint64_t total_bytes = 0;
    DWORD file_cnt = 0, dir_cnt = 0;
    {
        tt::SysvScopedLock l(wim_lock);
        std::vector<WIM_RESHDR_DISK_LONG_> saved_lookup;
        std::vector<u16str> saved_xmls;
        if (!tt::try_vec_grow(saved_lookup, arch->lookup.size()) ||
            !try_copy_u16_vec(saved_xmls, arch->image_xmls)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        saved_lookup.assign(arch->lookup.begin(), arch->lookup.end());
        uint64_t saved_data_end = arch->data_end;
        WIM_HEADER_ saved_hdr = arch->hdr;
        bool committed = false;
        struct CapRollback {
            WimArchive *a;
            std::vector<WIM_RESHDR_DISK_LONG_> &lk;
            uint64_t de;
            WIM_HEADER_ &hd;
            std::vector<u16str> &xm;
            bool &ok;
            ~CapRollback() {
                if (!ok) {
                    a->lookup = std::move(lk);
                    a->data_end = de;
                    a->hdr = hd;
                    a->image_xmls = std::move(xm);
                }
            }
        } rb{ arch.get(), saved_lookup, saved_data_end, saved_hdr, saved_xmls, committed };
        for (auto &item : scanned) {
            WimEntry &ent = item.first;
            if (ent.is_dir()) {
                if (!tt::try_vec_grow(entries, entries.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
                entries.push_back(std::move(ent));
                dir_cnt++;
                continue;
            }
            int rfd = tt_open_regular_ro(item.second.c_str(), nullptr, true);
            if (rfd < 0) continue;
            struct stat fst{};
            if (fstat(rfd, &fst) != 0) { close(rfd); continue; }
            uint64_t fsz = (uint64_t)fst.st_size;
            ent.size = fsz;
            if (fsz > 0) {
                if (fsz > SIZE_MAX || !tt::try_alloc_probe((size_t)fsz)) {
                    close(rfd); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
                }
                std::vector<uint8_t> fbytes((size_t)fsz);
                bool rok = tt_read_all_fd(rfd, fbytes.data(), (size_t)fsz);
                close(rfd);
                if (!rok) { tt_set_last_error(ERROR_ACCESS_DENIED); return nullptr; }
                if (!wim_sha1(fbytes.data(), fbytes.size(), ent.hash)) { tt_set_last_error(1359 /* ERROR_INTERNAL_ERROR */); return nullptr; }
                total_bytes += fbytes.size();
                bool dup = false;
                for (auto &le : arch->lookup) {
                    if (!(le.rh.Flags & WIM_RESHDR_METADATA_) && memcmp(le.bHash, ent.hash, 20) == 0) {
                        le.dwRefCount++;
                        dup = true;
                        break;
                    }
                }
                if (!dup) {
                    WIM_RESHDR_DISK_LONG_ le{};
                    if (!wim_write_resource(*arch, fbytes.data(), fbytes.size(), 0, le.rh)) {
                        tt_set_last_error(ERROR_WRITE_FAULT_);
                        return nullptr;
                    }
                    le.usPartNumber = arch->hdr.usPartNumber;
                    le.dwRefCount = 1;
                    memcpy(le.bHash, ent.hash, 20);
                    if (!tt::try_vec_grow(arch->lookup, arch->lookup.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
                    arch->lookup.push_back(le);
                }
            } else {
                close(rfd);
            }
            if (!tt::try_vec_grow(entries, entries.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
            entries.push_back(std::move(ent));
            file_cnt++;
        }
        std::vector<uint8_t> meta;
        if (!wim_build_metadata(entries, meta)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        WIM_RESHDR_DISK_LONG_ mle{};
        if (!wim_write_resource(*arch, meta.data(), meta.size(), WIM_RESHDR_METADATA_, mle.rh)) {
            tt_set_last_error(ERROR_WRITE_FAULT_);
            return nullptr;
        }
        mle.usPartNumber = arch->hdr.usPartNumber;
        mle.dwRefCount = 1;
        wim_sha1(meta.data(), meta.size(), mle.bHash);
        if (!tt::try_vec_grow(arch->lookup, arch->lookup.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
        arch->lookup.push_back(mle);
        arch->hdr.dwImageCount++;
        DWORD idx = arch->hdr.dwImageCount;
        char xbuf[256];
        snprintf(xbuf, sizeof xbuf,
                 "<IMAGE INDEX=\"%u\"><DIRCOUNT>%u</DIRCOUNT><FILECOUNT>%u</FILECOUNT><TOTALBYTES>%llu</TOTALBYTES><NAME>Image %u</NAME></IMAGE>",
                 (unsigned)idx, (unsigned)dir_cnt, (unsigned)file_cnt, (unsigned long long)total_bytes, (unsigned)idx);
        u16str ixml;
        if (!tt::try_str_reserve(ixml, strlen(xbuf))) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
        for (const char *p = xbuf; *p; p++) ixml.push_back((char16_t)(unsigned char)*p);
        if (arch->image_xmls.size() < idx) {
            if (!tt::try_vec_grow(arch->image_xmls, idx)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
            arch->image_xmls.resize(idx);
        }
        if (!tt::try_str_reserve(arch->image_xmls[idx - 1], ixml.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
        arch->image_xmls[idx - 1] = ixml;
        arch->custom_xml.reset();
        arch->custom_xml_sz = 0;
        if (!wim_flush_archive_locked(*arch)) {
            tt_set_last_error(ERROR_WRITE_FAULT_);
            return nullptr;
        }
        std::unique_ptr<WimHandleObj> img(new (std::nothrow) WimHandleObj());
        if (!img) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
        img->kind = WimHandleObj::IMAGE_H;
        img->arch = arch;
        img->image_index = idx;
        img->entries = std::move(entries);
        size_t sz = (ixml.size() + 1u) * 2u;
        img->img_xml.reset(new (std::nothrow) uint8_t[sz]);
        if (img->img_xml) {
            tt_wr16_le(img->img_xml.get(), 0xFEFFu);
            memcpy(img->img_xml.get() + 2, ixml.data(), ixml.size() * 2u);
            img->img_xml_sz = sz;
        }
        if (!tt::try_alloc_probe(sizeof(decltype(wim_handles)::value_type) + 64u)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        uintptr_t hval = wim_next_handle++;
        while (!hval || wim_handles.count(hval)) hval = wim_next_handle++;
        wim_handles[hval] = std::move(img);
        committed = true;
        tt_set_last_error(0);
        return (HANDLE)hval;
    }
}

static WINAPI BOOL tt_WIMCommitImageHandle(HANDLE image, DWORD flags, HANDLE *new_image)
{
    (void)flags;
    if (new_image && !tt::com_clear(new_image)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::SysvScopedLock l(wim_lock);
    auto it = wim_handles.find((uintptr_t)image);
    if (it == wim_handles.end() || !it->second->arch || it->second->kind != WimHandleObj::IMAGE_H) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    WimArchive &a = *it->second->arch;
    if (!(a.access & 0x40000000u)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (!wim_flush_archive_locked(a)) { tt_set_last_error(ERROR_WRITE_FAULT_); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}

struct WimCopyState {
    int sfd = -1;
    int dfd = -1;
    std::string ud;
    std::string tmp_path;
    uint8_t buf[65536];
    ~WimCopyState()
    {
        if (sfd >= 0) close(sfd);
        if (dfd >= 0) close(dfd);
        if (!tmp_path.empty()) unlink(tmp_path.c_str());
    }
};

static WINAPI BOOL tt_WIMCopyFile(const WCHAR *existing, const WCHAR *dest, void *cb, void *data, BOOL *cancel, DWORD flags)
{
    (void)flags;
    if (cancel && !tt_mem_readable(cancel, sizeof(BOOL))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    WimCopyState *raw = nullptr;
    uint64_t total = 0;
    {
        u16str s, d;
        if (!probe_wstr(existing, s) || s.empty() || !probe_wstr(dest, d) || d.empty()) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        std::string us = win_to_unix_u16(s), ud = win_to_unix_u16(d);
        if (us.empty() || ud.empty()) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
        int sfd = tt_open_regular_ro(us.c_str(), nullptr, true);
        if (sfd < 0) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
        struct stat st{};
        if (fstat(sfd, &st) != 0) { close(sfd); tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
        std::string tmp_path;
        int dfd = wim_open_unique_tmp(ud, tmp_path, 0644);
        if (dfd < 0) { close(sfd); tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
        raw = new (std::nothrow) WimCopyState();
        if (!raw) { close(sfd); close(dfd); unlink(tmp_path.c_str()); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        raw->sfd = sfd;
        raw->dfd = dfd;
        raw->ud = std::move(ud);
        raw->tmp_path = std::move(tmp_path);
        total = (uint64_t)st.st_size;
    }
    tt::UnwindUndo copy_undo(raw, [](void *p) { delete static_cast<WimCopyState *>(p); });
    uint64_t copied = 0;
    bool ok = true;
    while (true) {
        BOOL cancelled = FALSE;
        if (cancel && (!tt_peek_copy(&cancelled, cancel, sizeof(cancelled)) || cancelled)) {
            ok = false;
            tt_set_last_error(cancelled ? 1223 /* ERROR_CANCELLED */ : ERROR_INVALID_PARAMETER);
            break;
        }
        ssize_t n;
        do { n = read(raw->sfd, raw->buf, sizeof(raw->buf)); } while (n < 0 && errno == EINTR);
        if (n < 0) { ok = false; tt_set_last_error(ERROR_ACCESS_DENIED); break; }
        if (n == 0) break;
        if (!tt_write_all_fd(raw->dfd, raw->buf, (size_t)n)) { ok = false; tt_set_last_error(ERROR_WRITE_FAULT_); break; }
        copied += (uint64_t)n;
        if (cb && tt_code_callable(cb)) {
            typedef DWORD (WINAPI *pcb_t)(int64_t, int64_t, int64_t, int64_t, DWORD, DWORD, HANDLE, HANDLE, void *);
            DWORD r;
            { tt::AppCall app; r = ((pcb_t)cb)((int64_t)total, (int64_t)copied, (int64_t)total, (int64_t)copied, 1, 0, nullptr, nullptr, data); }
            if (r == 1 /* PROGRESS_CANCEL */) { ok = false; tt_set_last_error(1223); break; }
        }
    }
    copy_undo.end();
    if (ok) {
        int dfd = raw->dfd;
        raw->dfd = -1;
        bool wok = (tt_fd_sync(dfd, false) == 0);
        if (close(dfd) != 0) wok = false;
        if (!wok || rename(raw->tmp_path.c_str(), raw->ud.c_str()) != 0) {
            ok = false;
            tt_set_last_error(ERROR_WRITE_FAULT_);
        } else {
            raw->tmp_path.clear();
            if (tt_sync_folder(raw->ud.c_str()) != 0) {
                ok = false;
                tt_set_last_error(ERROR_WRITE_FAULT_);
            } else {
                tt_set_last_error(0);
            }
        }
    }
    delete raw;
    return ok ? TRUE : FALSE;
}

static WINAPI HANDLE tt_WIMCreateImageFile(HANDLE wim, const WCHAR *file_path, DWORD desired_access, DWORD creation_disp, DWORD flags)
{
    (void)desired_access; (void)creation_disp; (void)flags;
    u16str pw;
    if (!probe_wstr(file_path, pw) || pw.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    u16str norm = wim_norm_rel_path(pw);
    std::shared_ptr<WimArchive> arch;
    WimEntry found_ent{};
    bool found = false;
    {
        tt::SysvScopedLock l(wim_lock);
        auto it = wim_handles.find((uintptr_t)wim);
        if (it == wim_handles.end() || !it->second->arch || it->second->kind != WimHandleObj::IMAGE_H) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return nullptr;
        }
        arch = it->second->arch;
        for (const auto &e : it->second->entries) {
            if (!e.is_dir() && wim_ieq_u16(e.rel_path, norm)) {
                if (!try_copy_wim_entry(found_ent, e)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
                found = true;
                break;
            }
        }
    }
    if (!found) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return nullptr; }
    tt::TryBuf fdata;
    if (!wim_hash_is_zero(found_ent.hash)) {
        int rfd = -1; WIM_HEADER_ rhdr{}; WIM_RESHDR_DISK_SHORT_ rsh{};
        bool rfound = false;
        {
            tt::SysvScopedLock l(wim_lock);
            rfound = wim_find_resource(*arch, found_ent.hash, rfd, rhdr, rsh);
        }
        if (!rfound) { tt_set_last_error(11 /* ERROR_BAD_FORMAT */); return nullptr; }
        bool dec_ok = wim_decompress_resource(rfd, rhdr, rsh, fdata);
        if (rfd != arch->fd) close(rfd);
        if (!dec_ok) { tt_set_last_error(11 /* ERROR_BAD_FORMAT */); return nullptr; }
    }
    std::unique_ptr<WimHandleObj> fh(new (std::nothrow) WimHandleObj());
    if (!fh) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    fh->kind = WimHandleObj::IMGFILE_H;
    fh->arch = std::move(arch);
    fh->file_data = std::move(fdata);
    fh->file_pos = 0;
    tt::SysvScopedLock l(wim_lock);
    if (!tt::try_alloc_probe(sizeof(decltype(wim_handles)::value_type) + 64u)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    uintptr_t hval = wim_next_handle++;
    while (!hval || wim_handles.count(hval)) hval = wim_next_handle++;
    wim_handles[hval] = std::move(fh);
    tt_set_last_error(0);
    return (HANDLE)hval;
}

static WINAPI BOOL tt_WIMDeleteImage(HANDLE wim, DWORD index)
{
    if (!index) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::SysvScopedLock l(wim_lock);
    auto it = wim_handles.find((uintptr_t)wim);
    if (it == wim_handles.end() || !it->second->arch || it->second->kind != WimHandleObj::FILE_H) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    WimArchive &a = *it->second->arch;
    if (!(a.access & 0x40000000u)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (index > a.hdr.dwImageCount) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!wim_load_lookup_locked(a)) { tt_set_last_error(11); return FALSE; }
    DWORD m_idx = 0;
    for (auto lit = a.lookup.begin(); lit != a.lookup.end(); ++lit) {
        if (lit->rh.Flags & WIM_RESHDR_METADATA_) {
            if (++m_idx == index) { a.lookup.erase(lit); break; }
        }
    }
    if (index <= a.image_xmls.size()) a.image_xmls.erase(a.image_xmls.begin() + (index - 1));
    a.hdr.dwImageCount--;
    if (a.hdr.dwBootIndex == index) a.hdr.dwBootIndex = 0;
    else if (a.hdr.dwBootIndex > index) a.hdr.dwBootIndex--;
    a.custom_xml.reset();
    a.custom_xml_sz = 0;
    if (!wim_flush_archive_locked(a)) { tt_set_last_error(ERROR_WRITE_FAULT_); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}

/* WIM_DELETE_MOUNTS_ALL (1) also removes active mounts; 0 only stale ones. WIMMountImage* never mounts here, so
 * there is no mount of either kind to remove (as WIMGetMountedImages reports). */
static WINAPI BOOL tt_WIMDeleteImageMounts(DWORD flags)
{
    if (flags & ~1u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}

struct WimEnumFileCtx {
    const u16str *rel_path;
};
struct WimEnumState {
    std::vector<WimEntry> entries;
    u16str filter;
    WimEnumFileCtx ctx{ nullptr };
};
static tt::FiberObj<std::vector<const WimEnumFileCtx *>> tls_wim_enum_ctxs;
static void wim_enum_ctx_undo(void *p)
{
    auto *v = tls_wim_enum_ctxs.peek();
    if (!v) return;
    auto it = std::find(v->rbegin(), v->rend(), static_cast<const WimEnumFileCtx *>(p));
    if (it != v->rend()) v->erase(std::next(it).base());
}
static void wim_enum_state_undo(void *p)
{
    auto *st = static_cast<WimEnumState *>(p);
    wim_enum_ctx_undo(&st->ctx);
    delete st;
}

static WINAPI BOOL tt_WIMEnumImageFiles(HANDLE image, void *enum_file, void *cb, void *data)
{
    if (!cb || !tt_code_callable(cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto *st = new (std::nothrow) WimEnumState();
    if (!st) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    {
        tt::SysvScopedLock l(wim_lock);
        auto it = wim_handles.find((uintptr_t)image);
        if (it == wim_handles.end() || !it->second->arch || it->second->kind != WimHandleObj::IMAGE_H) {
            l.unlock();
            delete st;
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        if (!try_copy_wim_entries(st->entries, it->second->entries)) {
            l.unlock();
            delete st;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
    }
    /* Drain any jumped-out callback frames below this CFA before validating PWIM_ENUM_FILE. */
    tt_undo_left();
    if (enum_file) {
        /* Win11 PWIM_ENUM_FILE is an opaque handle passed into WIMEnumImageFilesCallback. */
        const WimEnumFileCtx *found = nullptr;
        if (auto *v = tls_wim_enum_ctxs.peek()) {
            for (const WimEnumFileCtx *p : *v) {
                if (p == enum_file) { found = p; break; }
            }
        }
        if (!found) { delete st; tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        st->filter = *found->rel_path;
    }
    auto *ctxs = tls_wim_enum_ctxs.get();
    if (!ctxs) { delete st; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo state_undo(st, wim_enum_state_undo);
    /* Win11 WIMEnumImageFilesCallback: HRESULT CALLBACK cb(PWIM_FIND_DATA, PWIM_ENUM_FILE, PVOID). */
    typedef LONG (WINAPI *enum_cb_t)(WIM_FIND_DATA_ *, void *, void *);
    for (const auto &e : st->entries) {
        if (!st->filter.empty()) {
            if (e.rel_path.size() <= st->filter.size() ||
                !wim_ieq_u16(e.rel_path.substr(0, st->filter.size()), st->filter) ||
                e.rel_path[st->filter.size()] != u'\\')
                continue;
        }
        WIM_FIND_DATA_ fd{};
        wim_fill_find_data(e, fd);
        st->ctx.rel_path = &e.rel_path;
        if (!tt::try_vec_grow(*ctxs, ctxs->size() + 1u)) {
            state_undo.end();
            delete st;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        ctxs->push_back(&st->ctx);
        LONG hr;
        { tt::AppCall app; hr = ((enum_cb_t)cb)(&fd, &st->ctx, data); }
        state_undo.back();
        wim_enum_ctx_undo(&st->ctx);
        if (hr == 1 /* S_FALSE */) break;
        if (hr < 0 /* FAILED(hr) */) {
            state_undo.end();
            delete st;
            tt_set_last_error((DWORD)hr);
            return FALSE;
        }
    }
    state_undo.end();
    delete st;
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_WIMExportImage(HANDLE image, HANDLE dst_wim, DWORD flags)
{
    (void)flags;
    std::shared_ptr<WimArchive> src_arch, dst_arch;
    DWORD img_idx = 0;
    std::vector<WimEntry> entries;
    u16str img_xml;
    {
        tt::SysvScopedLock l(wim_lock);
        auto it_s = wim_handles.find((uintptr_t)image);
        auto it_d = wim_handles.find((uintptr_t)dst_wim);
        if (it_s == wim_handles.end() || !it_s->second->arch || it_s->second->kind != WimHandleObj::IMAGE_H ||
            it_d == wim_handles.end() || !it_d->second->arch || it_d->second->kind != WimHandleObj::FILE_H) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        src_arch = it_s->second->arch;
        dst_arch = it_d->second->arch;
        if (!(dst_arch->access & 0x40000000u)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
        img_idx = it_s->second->image_index;
        if (!try_copy_wim_entries(entries, it_s->second->entries) ||
            (img_idx >= 1 && img_idx <= src_arch->image_xmls.size() && !try_assign_u16(img_xml, src_arch->image_xmls[img_idx - 1]))) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (!wim_load_lookup_locked(*src_arch) || !wim_load_lookup_locked(*dst_arch)) {
            tt_set_last_error(11);
            return FALSE;
        }
    }
    tt::SysvScopedLock l(wim_lock);
    for (const auto &e : entries) {
        if (e.is_dir() || wim_hash_is_zero(e.hash)) continue;
        bool dup = false;
        for (auto &le : dst_arch->lookup) {
            if (!(le.rh.Flags & WIM_RESHDR_METADATA_) && memcmp(le.bHash, e.hash, 20) == 0) {
                le.dwRefCount++;
                dup = true;
                break;
            }
        }
        if (dup) continue;
        int rfd = -1; WIM_HEADER_ rhdr{}; WIM_RESHDR_DISK_SHORT_ rsh{};
        if (!wim_find_resource(*src_arch, e.hash, rfd, rhdr, rsh)) { tt_set_last_error(11); return FALSE; }
        tt::TryBuf fdata;
        bool ok = wim_decompress_resource(rfd, rhdr, rsh, fdata);
        if (rfd != src_arch->fd) close(rfd);
        if (!ok) { tt_set_last_error(11); return FALSE; }
        WIM_RESHDR_DISK_LONG_ le{};
        if (!wim_write_resource(*dst_arch, reinterpret_cast<const uint8_t *>(fdata.data()), fdata.size(), 0, le.rh)) {
            tt_set_last_error(ERROR_WRITE_FAULT_);
            return FALSE;
        }
        le.usPartNumber = dst_arch->hdr.usPartNumber;
        le.dwRefCount = 1;
        memcpy(le.bHash, e.hash, 20);
        if (!tt::try_vec_grow(dst_arch->lookup, dst_arch->lookup.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        dst_arch->lookup.push_back(le);
    }
    std::vector<uint8_t> meta;
    if (!wim_build_metadata(entries, meta)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    WIM_RESHDR_DISK_LONG_ mle{};
    if (!wim_write_resource(*dst_arch, meta.data(), meta.size(), WIM_RESHDR_METADATA_, mle.rh)) {
        tt_set_last_error(ERROR_WRITE_FAULT_);
        return FALSE;
    }
    mle.usPartNumber = dst_arch->hdr.usPartNumber;
    mle.dwRefCount = 1;
    wim_sha1(meta.data(), meta.size(), mle.bHash);
    if (!tt::try_vec_grow(dst_arch->lookup, dst_arch->lookup.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    dst_arch->lookup.push_back(mle);
    DWORD new_idx = dst_arch->hdr.dwImageCount + 1u;
    if (dst_arch->image_xmls.size() < new_idx) {
        if (!tt::try_vec_grow(dst_arch->image_xmls, new_idx)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        dst_arch->image_xmls.resize(new_idx);
    }
    if (!img_xml.empty()) {
        if (!tt::try_str_reserve(dst_arch->image_xmls[new_idx - 1], img_xml.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        dst_arch->image_xmls[new_idx - 1] = img_xml;
    } else {
        char ib[96];
        snprintf(ib, sizeof ib, "<IMAGE INDEX=\"%u\"><NAME>Image %u</NAME></IMAGE>", (unsigned)new_idx, (unsigned)new_idx);
        u16str ix;
        if (!tt::try_str_reserve(ix, strlen(ib))) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        for (const char *p = ib; *p; p++) ix.push_back((char16_t)(unsigned char)*p);
        dst_arch->image_xmls[new_idx - 1] = std::move(ix);
    }
    dst_arch->hdr.dwImageCount = new_idx;
    dst_arch->custom_xml.reset();
    dst_arch->custom_xml_sz = 0;
    if (!wim_flush_archive_locked(*dst_arch)) { tt_set_last_error(ERROR_WRITE_FAULT_); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_WIMExtractImagePath(HANDLE image, const WCHAR *image_path, const WCHAR *dest_path, DWORD flags)
{
    (void)flags;
    u16str ip, dp;
    if (!probe_wstr(image_path, ip) || ip.empty() || !probe_wstr(dest_path, dp) || dp.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    u16str norm = wim_norm_rel_path(ip);
    std::string udst = win_to_unix_u16(dp);
    if (udst.empty()) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    std::shared_ptr<WimArchive> arch;
    WimEntry target{};
    bool found = false;
    {
        tt::SysvScopedLock l(wim_lock);
        auto it = wim_handles.find((uintptr_t)image);
        if (it == wim_handles.end() || !it->second->arch || it->second->kind != WimHandleObj::IMAGE_H) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        arch = it->second->arch;
        for (const auto &e : it->second->entries) {
            if (!e.is_dir() && wim_ieq_u16(e.rel_path, norm)) {
                if (!try_copy_wim_entry(target, e)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                found = true;
                break;
            }
        }
    }
    if (!found) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    tt::TryBuf fdata;
    if (!wim_hash_is_zero(target.hash)) {
        int rfd = -1; WIM_HEADER_ rhdr{}; WIM_RESHDR_DISK_SHORT_ rsh{};
        bool rfound = false;
        {
            tt::SysvScopedLock l(wim_lock);
            rfound = wim_find_resource(*arch, target.hash, rfd, rhdr, rsh);
        }
        if (!rfound) { tt_set_last_error(11 /* ERROR_BAD_FORMAT */); return FALSE; }
        bool ok = wim_decompress_resource(rfd, rhdr, rsh, fdata);
        if (rfd != arch->fd) close(rfd);
        if (!ok) { tt_set_last_error(11); return FALSE; }
    }
    size_t slash = udst.rfind('/');
    if (slash != std::string::npos && slash > 0) wim_mkdirs_unix(udst.substr(0, slash));
    std::string tmp_path;
    int out_fd = wim_open_unique_tmp(udst, tmp_path, 0644);
    if (out_fd < 0) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    bool wok = !fdata.size() || tt_write_all_fd(out_fd, fdata.data(), fdata.size());
    if (wok && tt_fd_sync(out_fd, false) != 0) wok = false;
    if (close(out_fd) != 0) wok = false;
    if (!wok || rename(tmp_path.c_str(), udst.c_str()) != 0) {
        unlink(tmp_path.c_str());
        tt_set_last_error(ERROR_WRITE_FAULT_);
        return FALSE;
    }
    if (tt_sync_folder(udst.c_str()) != 0) {
        tt_set_last_error(ERROR_WRITE_FAULT_);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI HANDLE tt_WIMFindFirstImageFile(HANDLE image, const WCHAR *file_path, void *find_data)
{
    u16str fp;
    if (!probe_wstr(file_path, fp) || !find_data || !tt_mem_writable(find_data, sizeof(WIM_FIND_DATA_))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    u16str norm = wim_norm_rel_path(fp);
    bool wild_all = (norm.empty() || norm == u"*");
    std::vector<WimEntry> matches;
    std::shared_ptr<WimArchive> arch;
    {
        tt::SysvScopedLock l(wim_lock);
        auto it = wim_handles.find((uintptr_t)image);
        if (it == wim_handles.end() || !it->second->arch || it->second->kind != WimHandleObj::IMAGE_H) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return nullptr;
        }
        arch = it->second->arch;
        for (const auto &e : it->second->entries) {
            if (wild_all || wim_ieq_u16(e.rel_path, norm) || wim_ieq_u16(e.name, norm)) {
                WimEntry copy;
                if (!try_copy_wim_entry(copy, e) || !tt::try_vec_grow(matches, matches.size() + 1u)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return nullptr;
                }
                matches.push_back(std::move(copy));
            }
        }
    }
    if (matches.empty()) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return nullptr; }
    WIM_FIND_DATA_ fd{};
    wim_fill_find_data(matches[0], fd);
    if (!tt_probe_poke_copy(find_data, &fd, sizeof fd)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    std::unique_ptr<WimHandleObj> fh(new (std::nothrow) WimHandleObj());
    if (!fh) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    fh->kind = WimHandleObj::FIND_H;
    fh->arch = std::move(arch);
    fh->entries = std::move(matches);
    fh->find_pos = 1;
    tt::SysvScopedLock l(wim_lock);
    if (!tt::try_alloc_probe(sizeof(decltype(wim_handles)::value_type) + 64u)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    uintptr_t hval = wim_next_handle++;
    while (!hval || wim_handles.count(hval)) hval = wim_next_handle++;
    wim_handles[hval] = std::move(fh);
    tt_set_last_error(0);
    return (HANDLE)hval;
}

static WINAPI BOOL tt_WIMFindNextImageFile(HANDLE find_handle, void *find_data)
{
    if (!find_handle || !find_data || !tt_mem_writable(find_data, sizeof(WIM_FIND_DATA_))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    WIM_FIND_DATA_ fd{};
    {
        tt::SysvScopedLock l(wim_lock);
        auto it = wim_handles.find((uintptr_t)find_handle);
        if (it == wim_handles.end() || it->second->kind != WimHandleObj::FIND_H) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        if (it->second->find_pos >= it->second->entries.size()) {
            tt_set_last_error(18 /* ERROR_NO_MORE_FILES */);
            return FALSE;
        }
        wim_fill_find_data(it->second->entries[it->second->find_pos++], fd);
    }
    if (!tt_probe_poke_copy(find_data, &fd, sizeof fd)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_WIMGetMountedImageHandle(const WCHAR *mount_path, DWORD flags, HANDLE *ph_wim, HANDLE *ph_image)
{
    (void)flags;
    u16str mp;
    if (!probe_wstr(mount_path, mp) || mp.empty() ||
        !ph_wim || !tt_mem_writable(ph_wim, sizeof(HANDLE)) ||
        !ph_image || !tt_mem_writable(ph_image, sizeof(HANDLE)) ||
        !tt::com_clear(ph_wim) || !tt::com_clear(ph_image)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(1168 /* ERROR_NOT_FOUND */);
    return FALSE;
}

static WINAPI BOOL tt_WIMGetMountedImageInfo(int level, DWORD *count, void *buf, DWORD cb_buf, DWORD *ret_len)
{
    (void)level;
    if (!count || !tt_mem_writable(count, sizeof(DWORD)) ||
        !ret_len || !tt_mem_writable(ret_len, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (buf && cb_buf && !tt_mem_writable(buf, cb_buf)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt::com_poke_u32_ms(count, 0u) || !tt::com_poke_u32_ms(ret_len, 0u)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_WIMGetMountedImageInfoFromFile(const WCHAR *mount_path, int level, void *buf, DWORD cb_buf, DWORD *ret_len)
{
    (void)level;
    u16str mp;
    if (!probe_wstr(mount_path, mp) || mp.empty() || !ret_len || !tt_mem_writable(ret_len, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (buf && cb_buf && !tt_mem_writable(buf, cb_buf)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt::com_poke_u32_ms(ret_len, 0u)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(1168 /* ERROR_NOT_FOUND */);
    return FALSE;
}

static WINAPI BOOL tt_WIMInitFileIOCallbacks(void *callbacks)
{
    if (callbacks && !tt_mem_readable(callbacks, sizeof(void *))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_WIMSetFileIOCallbackTemporaryPath(const WCHAR *path)
{
    u16str pw;
    if (!probe_wstr(path, pw) || pw.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

template <bool Sysv = false>
static bool wim_handle_exists(HANDLE h)
{
    if (!h) return false;
    std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(wim_lock);
    return wim_handles.find((uintptr_t)h) != wim_handles.end();
}

static WINAPI BOOL tt_WIMMountImage(const WCHAR *mount_path, const WCHAR *wim_file, DWORD index, const WCHAR *temp_path)
{
    u16str mp, wf, tp;
    if (!probe_wstr(mount_path, mp) || mp.empty() || !probe_wstr(wim_file, wf) || wf.empty() || !index) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (temp_path && !probe_wstr(temp_path, tp)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI BOOL tt_WIMMountImageHandle(HANDLE image, const WCHAR *mount_path, DWORD flags)
{
    (void)flags;
    u16str mp;
    if (!probe_wstr(mount_path, mp) || mp.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!wim_handle_exists<true>(image)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI BOOL tt_WIMUnmountImage(const WCHAR *mount_path, const WCHAR *wim_file, DWORD index, BOOL commit)
{
    (void)commit; (void)index;
    u16str mp, wf;
    if (!probe_wstr(mount_path, mp) || mp.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (wim_file && !probe_wstr(wim_file, wf)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(1168 /* ERROR_NOT_FOUND */);
    return FALSE;
}

static WINAPI BOOL tt_WIMUnmountImageHandle(HANDLE image, DWORD flags)
{
    (void)flags;
    if (!wim_handle_exists(image)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_set_last_error(1168 /* ERROR_NOT_FOUND */);
    return FALSE;
}

static WINAPI BOOL tt_WIMRemountImage(const WCHAR *mount_path, DWORD flags)
{
    (void)flags;
    u16str mp;
    if (!probe_wstr(mount_path, mp) || mp.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(1168 /* ERROR_NOT_FOUND */);
    return FALSE;
}

static WINAPI BOOL tt_WIMReadImageFile(HANDLE file, void *buf, DWORD to_read, DWORD *read_out, void *ov)
{
    (void)ov;
    if (!read_out || !tt_mem_writable(read_out, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (to_read && (!buf || !tt_mem_writable(buf, to_read))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD zero = 0;
    if (!tt_poke_copy(read_out, &zero, sizeof zero)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    tt::TryBuf chunk;
    size_t take = 0;
    {
        tt::SysvScopedLock l(wim_lock);
        auto it = wim_handles.find((uintptr_t)file);
        if (it == wim_handles.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (it->second->kind != WimHandleObj::IMGFILE_H) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        size_t avail = it->second->file_data.size() - it->second->file_pos;
        take = std::min<size_t>(avail, to_read);
        if (take) {
            if (!chunk.append(reinterpret_cast<const uint8_t *>(it->second->file_data.data()) + it->second->file_pos, take)) {
                tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */);
                return FALSE;
            }
            it->second->file_pos += take;
        }
    }
    if (take && !tt_poke_copy(buf, chunk.data(), take)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    DWORD got = (DWORD)take;
    if (!tt_poke_copy(read_out, &got, sizeof got)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_WIMRegisterLogFile(const WCHAR *log_file, DWORD flags)
{
    (void)flags;
    u16str lf;
    if (!probe_wstr(log_file, lf) || lf.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_WIMUnregisterLogFile(const WCHAR *log_file)
{
    u16str lf;
    if (log_file && !probe_wstr(log_file, lf)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_WIMSplitFile(HANDLE wim, const WCHAR *part_path, int64_t *part_size, DWORD flags)
{
    (void)flags;
    u16str pp;
    int64_t limit = 0;
    if (!probe_wstr(part_path, pp) || pp.empty() || !part_size ||
        !tt_mem_writable(part_size, sizeof(int64_t)) || !tt_peek_copy(&limit, part_size, sizeof limit)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::shared_ptr<WimArchive> arch;
    WIM_HEADER_ shdr{};
    std::vector<WIM_RESHDR_DISK_LONG_> slook;
    u16str xml;
    {
        tt::SysvScopedLock l(wim_lock);
        auto it = wim_handles.find((uintptr_t)wim);
        if (it == wim_handles.end() || !it->second->arch || it->second->kind != WimHandleObj::FILE_H) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        arch = it->second->arch;
        if (!wim_load_lookup_locked(*arch)) { tt_set_last_error(11); return FALSE; }
        shdr = arch->hdr;
        if (!tt::try_vec_grow(slook, arch->lookup.size()) || !wim_build_full_xml(*arch, xml)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        slook.assign(arch->lookup.begin(), arch->lookup.end());
    }
    struct stat st{};
    if (fstat(arch->fd, &st) != 0) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (limit <= 0) {
        int64_t total_sz = (int64_t)st.st_size;
        if (!tt_poke_copy(part_size, &total_sz, sizeof total_sz)) {
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return FALSE;
        }
        tt_set_last_error(0);
        return TRUE;
    }
    std::string base_unix = win_to_unix_u16(pp);
    if (base_unix.empty()) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    std::string stem = base_unix, ext;
    size_t dot = base_unix.rfind('.');
    size_t slash = base_unix.rfind('/');
    if (dot != std::string::npos && (slash == std::string::npos || dot > slash)) {
        stem = base_unix.substr(0, dot);
        ext = base_unix.substr(dot);
    }
    /* Partition lookup entries across parts respecting part_size (metadata entries go into part 1) */
    std::vector<std::vector<size_t>> parts(1);
    int64_t cur_sz = (int64_t)sizeof(WIM_HEADER_) + 4096;
    for (size_t i = 0; i < slook.size(); i++) {
        if (slook[i].rh.Flags & WIM_RESHDR_METADATA_) {
            parts[0].push_back(i);
            cur_sz += (int64_t)wim_reshdr_size(slook[i].rh);
        }
    }
    for (size_t i = 0; i < slook.size(); i++) {
        if (slook[i].rh.Flags & WIM_RESHDR_METADATA_) continue;
        int64_t rsz = (int64_t)wim_reshdr_size(slook[i].rh);
        if (parts.back().size() > 0 && cur_sz + rsz > limit) {
            parts.emplace_back();
            cur_sz = (int64_t)sizeof(WIM_HEADER_) + 4096;
        }
        parts.back().push_back(i);
        cur_sz += rsz;
    }
    if (parts.size() > 65535u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    USHORT total_parts = (USHORT)parts.size();
    size_t xbytes = xml.size() * sizeof(char16_t);
    std::unique_ptr<uint8_t[]> sbuf(new (std::nothrow) uint8_t[65536]);
    if (!sbuf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    std::vector<std::pair<std::string, std::string>> staged;
    if (!tt::try_vec_grow(staged, total_parts)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto cleanup_staged = [&]() {
        for (const auto &sp : staged) unlink(sp.first.c_str());
    };
    for (USHORT p = 0; p < total_parts; p++) {
        std::string ppath = (p == 0) ? base_unix : (stem + std::to_string(p + 1) + ext);
        std::string tmp_path;
        int pfd = wim_open_unique_tmp(ppath, tmp_path, 0644);
        if (pfd < 0) {
            cleanup_staged();
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return FALSE;
        }
        WIM_HEADER_ phdr = shdr;
        phdr.usPartNumber = (USHORT)(p + 1);
        phdr.usTotalParts = total_parts;
        phdr.dwFlags |= 0x08u /* WIM_FLAG_SPANNED */;
        phdr.rhOffsetTable = {};
        phdr.rhXmlData = {};
        if (p > 0) phdr.rhBootMetadata = {};
        uint64_t off = sizeof(WIM_HEADER_);
        std::vector<WIM_RESHDR_DISK_LONG_> plook;
        bool wok = tt::try_vec_grow(plook, parts[p].size());
        for (size_t idx : parts[p]) {
            if (!wok) break;
            WIM_RESHDR_DISK_LONG_ le = slook[idx];
            uint64_t rsz = wim_reshdr_size(le.rh);
            if (rsz > 0) {
                if (le.rh.Offset > (uint64_t)INT64_MAX || rsz > (uint64_t)INT64_MAX - le.rh.Offset ||
                    off > (uint64_t)INT64_MAX || rsz > (uint64_t)INT64_MAX - off) {
                    wok = false;
                    break;
                }
                uint64_t rem = rsz, soff = le.rh.Offset, doff = off;
                while (rem > 0) {
                    size_t chunk = (size_t)std::min<uint64_t>(rem, 65536u);
                    if (!tt_pread_all(arch->fd, sbuf.get(), chunk, (off_t)soff) ||
                        !tt_pwrite_all(pfd, sbuf.get(), chunk, (off_t)doff)) {
                        wok = false;
                        break;
                    }
                    soff += chunk;
                    doff += chunk;
                    rem -= chunk;
                }
                if (!wok) break;
            }
            le.rh.Offset = off;
            le.usPartNumber = (USHORT)(p + 1);
            off += rsz;
            plook.push_back(le);
        }
        if (wok && !plook.empty()) {
            size_t lbytes = plook.size() * sizeof(WIM_RESHDR_DISK_LONG_);
            if (!tt_pwrite_all(pfd, plook.data(), lbytes, (off_t)off)) wok = false;
            else {
                phdr.rhOffsetTable.Offset = off;
                phdr.rhOffsetTable.OriginalSize = lbytes;
                wim_set_reshdr_size(phdr.rhOffsetTable, lbytes);
                off += lbytes;
            }
        }
        if (wok && xbytes) {
            if (!tt_pwrite_all(pfd, xml.data(), xbytes, (off_t)off)) wok = false;
            else {
                phdr.rhXmlData.Offset = off;
                phdr.rhXmlData.OriginalSize = xbytes;
                wim_set_reshdr_size(phdr.rhXmlData, xbytes);
                off += xbytes;
            }
        }
        if (wok) wok = tt_pwrite_all(pfd, &phdr, sizeof phdr, 0);
        if (wok && tt_fd_sync(pfd, false) != 0) wok = false;
        if (close(pfd) != 0) wok = false;
        if (!wok) {
            unlink(tmp_path.c_str());
            cleanup_staged();
            tt_set_last_error(ERROR_WRITE_FAULT_);
            return FALSE;
        }
        staged.emplace_back(std::move(tmp_path), std::move(ppath));
    }
    for (size_t i = 0; i < staged.size(); i++) {
        if (rename(staged[i].first.c_str(), staged[i].second.c_str()) != 0) {
            for (size_t j = i; j < staged.size(); j++) unlink(staged[j].first.c_str());
            tt_set_last_error(ERROR_WRITE_FAULT_);
            return FALSE;
        }
    }
    if (!staged.empty() && tt_sync_folder(staged[0].second.c_str()) != 0) {
        tt_set_last_error(ERROR_WRITE_FAULT_);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

/* ==================================================================
 * 3. sxs.dll
 * ================================================================== */

constexpr HRESULT E_SXS_INVALID_ATTR_NAME = (HRESULT)0x80073700u; /* HRESULT_FROM_WIN32(ERROR_SXS_INVALID_ASSEMBLY_IDENTITY_ATTRIBUTE_NAME = 14080) */

enum : DWORD {
    ASM_NAME_PUBLIC_KEY = 0,
    ASM_NAME_PUBLIC_KEY_TOKEN = 1,
    ASM_NAME_HASH_VALUE = 2,
    ASM_NAME_NAME = 3,
    ASM_NAME_MAJOR_VERSION = 4,
    ASM_NAME_MINOR_VERSION = 5,
    ASM_NAME_BUILD_NUMBER = 6,
    ASM_NAME_REVISION_NUMBER = 7,
    ASM_NAME_CULTURE = 8,
    ASM_NAME_PROCESSOR_ID_ARRAY = 9,
    ASM_NAME_OSINFO_ARRAY = 10,
    ASM_NAME_HASH_ALGID = 11,
    ASM_NAME_ALIAS = 12,
    ASM_NAME_CODEBASE_URL = 13,
    ASM_NAME_CODEBASE_LASTMOD = 14,
    ASM_NAME_NULL_PUBLIC_KEY = 15,
    ASM_NAME_NULL_PUBLIC_KEY_TOKEN = 16,
    ASM_NAME_CUSTOM = 17,
    ASM_NAME_NULL_CUSTOM = 18,
    ASM_NAME_MVID = 19,
};

struct SxsNameImpl final : tt::Com<SxsNameImpl, IAssemblyName_> {
    u16str name_;
    u16str arch_;
    u16str token_;
    u16str type_;
    u16str version_;
    u16str language_;
    bool has_arch_ = false;
    bool has_token_ = false;
    bool has_type_ = false;
    bool has_version_ = false;
    bool has_language_ = false;

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IAssemblyName_ });
    }

    static bool parse_ver_parts(const u16str &v, WORD parts[4])
    {
        parts[0] = parts[1] = parts[2] = parts[3] = 0;
        if (v.empty()) return false;
        std::string s = u16_to_u8(v);
        unsigned a = 0, b = 0, c = 0, d = 0;
        int got = sscanf(s.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d);
        if (got < 1) return false;
        parts[0] = (WORD)a; parts[1] = (WORD)b; parts[2] = (WORD)c; parts[3] = (WORD)d;
        return true;
    }

    static bool decode_hex_token(const u16str &t, uint8_t out[8])
    {
        if (t.size() != 16) return false;
        auto hex = [](char16_t c) -> int {
            if (c >= u'0' && c <= u'9') return c - u'0';
            if (c >= u'a' && c <= u'f') return c - u'a' + 10;
            if (c >= u'A' && c <= u'F') return c - u'A' + 10;
            return -1;
        };
        for (int i = 0; i < 8; i++) {
            int hi = hex(t[i * 2]), lo = hex(t[i * 2 + 1]);
            if (hi < 0 || lo < 0) return false;
            out[i] = (uint8_t)((hi << 4) | lo);
        }
        return true;
    }

    HRESULT WINAPI SetProperty(DWORD id, const void *pv, DWORD cb) override
    {
        if (pv && cb > 0 && !tt_mem_readable(pv, cb)) return E_INVALIDARG;
        auto assign_prop = [&](u16str &dst) -> HRESULT {
            size_t cnt = cb / 2;
            size_t bytes = cnt * 2;
            size_t alloc_bytes = 0;
            if (cnt == SIZE_MAX || !tt::checked_mul(cnt + 1, sizeof(char16_t), &alloc_bytes))
                return E_OUTOFMEMORY;
            std::unique_ptr<char16_t[]> tmp(new (std::nothrow) char16_t[cnt]);
            if (!tmp) return E_OUTOFMEMORY;
            if (!tt_peek_copy(tmp.get(), pv, bytes)) return E_INVALIDARG;
            while (cnt > 0 && tmp[cnt - 1] == 0) cnt--;
            /* Pre-probe exact allocation (cnt + 1) and construct fresh u16str to avoid 2*C doubling */
            if (!tt::checked_mul(cnt + 1, sizeof(char16_t), &alloc_bytes)) return E_OUTOFMEMORY;
            if (!tt::try_alloc_probe(alloc_bytes)) return E_OUTOFMEMORY;
            u16str fresh(tmp.get(), cnt);
            dst.swap(fresh);
            return S_OK;
        };
        if (id == ASM_NAME_NAME && pv && cb >= 2) {
            return assign_prop(name_);
        }
        if (id == ASM_NAME_CULTURE && pv && cb >= 2) {
            HRESULT hr = assign_prop(language_);
            if (hr == S_OK) has_language_ = true;
            return hr;
        }
        return S_OK;
    }

    HRESULT WINAPI GetProperty(DWORD id, void *pv, DWORD *pcb) override
    {
        DWORD cap = 0;
        if (!pcb || !tt_mem_writable(pcb, sizeof(DWORD)) || !tt_probe_peek_copy(&cap, pcb, sizeof(cap)))
            return E_INVALIDARG;
        if (pv && cap > 0 && !tt_mem_writable(pv, cap)) return E_INVALIDARG;
        auto copy_wstr = [&](const u16str &s) -> HRESULT {
            if (s.empty()) return tt::com_poke_u32_ms(pcb, 0u) ? S_OK : E_INVALIDARG;
            size_t need_sz = 0;
            if (s.size() == SIZE_MAX || !tt::checked_mul(s.size() + 1, sizeof(WCHAR), &need_sz) || need_sz > UINT32_MAX)
                return E_OUTOFMEMORY;
            DWORD need = (DWORD)need_sz;
            if (!pv || cap < need)
                return tt::com_poke_u32_ms(pcb, need) ? (HRESULT)0x8007007Au /* ERROR_INSUFFICIENT_BUFFER */ : E_INVALIDARG;
            if (!tt_probe_poke_copy(pv, s.c_str(), need) || !tt::com_poke_u32_ms(pcb, need)) return E_INVALIDARG;
            return S_OK;
        };
        switch (id) {
        case ASM_NAME_NAME:
            return copy_wstr(name_);
        case ASM_NAME_CULTURE:
            return copy_wstr(language_);
        case ASM_NAME_PUBLIC_KEY_TOKEN: {
            uint8_t tok[8];
            if (!decode_hex_token(token_, tok)) return tt::com_poke_u32_ms(pcb, 0u) ? S_OK : E_INVALIDARG;
            if (!pv || cap < 8) return tt::com_poke_u32_ms(pcb, 8u) ? (HRESULT)0x8007007Au : E_INVALIDARG;
            if (!tt_probe_poke_copy(pv, tok, 8) || !tt::com_poke_u32_ms(pcb, 8u)) return E_INVALIDARG;
            return S_OK;
        }
        case ASM_NAME_MAJOR_VERSION:
        case ASM_NAME_MINOR_VERSION:
        case ASM_NAME_BUILD_NUMBER:
        case ASM_NAME_REVISION_NUMBER: {
            WORD parts[4];
            if (!parse_ver_parts(version_, parts)) return tt::com_poke_u32_ms(pcb, 0u) ? S_OK : E_INVALIDARG;
            if (!pv || cap < 2) return tt::com_poke_u32_ms(pcb, 2u) ? (HRESULT)0x8007007Au : E_INVALIDARG;
            WORD val = parts[id - ASM_NAME_MAJOR_VERSION];
            if (!tt_probe_poke_copy(pv, &val, 2) || !tt::com_poke_u32_ms(pcb, 2u)) return E_INVALIDARG;
            return S_OK;
        }
        default:
            return tt::com_poke_u32_ms(pcb, 0u) ? S_OK : E_INVALIDARG;
        }
    }

    HRESULT WINAPI Finalize() override { return S_OK; }

    static bool append_u16_lit(tt::TryBuf &out, const char16_t *lit, size_t n)
    {
        return out.append(lit, n * sizeof(char16_t));
    }

    static bool encode_xml_value(const u16str &s, tt::TryBuf &out)
    {
        for (char16_t c : s) {
            if ((c >= u'A' && c <= u'Z') || (c >= u'a' && c <= u'z') ||
                (c >= u'0' && c <= u'9') || c == u'-' || c == u'.' || c == u'_') {
                if (!out.append(&c, sizeof(c))) return false;
            } else if (c == u'<') {
                if (!append_u16_lit(out, u"&lt;", 4)) return false;
            } else if (c == u'>') {
                if (!append_u16_lit(out, u"&gt;", 4)) return false;
            } else if (c == u'&') {
                if (!append_u16_lit(out, u"&amp;", 5)) return false;
            } else if (c == u'"') {
                if (!append_u16_lit(out, u"&quot;", 6)) return false;
            } else if (c == u'\'') {
                if (!append_u16_lit(out, u"&apos;", 6)) return false;
            } else {
                char buf[16];
                int n = snprintf(buf, sizeof buf, "&#x%x;", (unsigned)c);
                char16_t ubuf[16];
                if (n < 0 || n >= (int)sizeof(buf)) continue;
                for (int i = 0; i < n; i++) ubuf[i] = (char16_t)(unsigned char)buf[i];
                if (!out.append(ubuf, (size_t)n * sizeof(char16_t))) return false;
            }
        }
        return true;
    }

    bool build_display_name(tt::TryBuf &out) const
    {
        auto add_attr = [&](const char16_t *k, size_t kn, const u16str &v) -> bool {
            return append_u16_lit(out, k, kn) && encode_xml_value(v, out) && append_u16_lit(out, u"\"", 1);
        };
        if (!encode_xml_value(name_, out)) return false;
        if (has_language_ && !add_attr(u",language=\"", 11, language_)) return false;
        if (has_arch_     && !add_attr(u",processorArchitecture=\"", 24, arch_)) return false;
        if (has_token_    && !add_attr(u",publicKeyToken=\"", 17, token_)) return false;
        if (has_type_     && !add_attr(u",type=\"", 7, type_)) return false;
        if (has_version_  && !add_attr(u",version=\"", 10, version_)) return false;
        return true;
    }

    HRESULT WINAPI GetDisplayName(WCHAR *buf, DWORD *pcc, DWORD flags) override
    {
        (void)flags;
        DWORD cap = 0;
        if (!pcc || !tt_mem_writable(pcc, sizeof(DWORD)) || !tt_probe_peek_copy(&cap, pcc, sizeof(cap)))
            return E_INVALIDARG;
        tt::TryBuf d;
        if (!build_display_name(d)) return E_OUTOFMEMORY;
        size_t chars = d.size() / sizeof(WCHAR);
        if (chars >= UINT32_MAX) return E_OUTOFMEMORY;
        char16_t nul = 0;
        if (!d.append(&nul, sizeof(nul))) return E_OUTOFMEMORY;
        DWORD need = (DWORD)(chars + 1);
        size_t need_bytes = 0;
        if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &need_bytes)) return E_OUTOFMEMORY;
        if (!buf || cap < need)
            return tt::com_poke_u32_ms(pcc, need) ? (HRESULT)0x8007007Au : E_INVALIDARG;
        if (!tt_mem_writable(buf, need_bytes) || !tt_probe_poke_copy(buf, d.data(), need_bytes) ||
            !tt::com_poke_u32_ms(pcc, need))
            return E_INVALIDARG;
        return S_OK;
    }

    HRESULT WINAPI Reserved(const GUID &, tt::IUnknown *, tt::IUnknown *, const WCHAR *,
                            LONGLONG, void *, DWORD, void **) override
    {
        return E_NOTIMPL;
    }

    HRESULT WINAPI TT_NOSP GetName(DWORD *pcc, WCHAR *buf) override
    {
        DWORD cap = 0;
        if (!pcc || !tt_mem_writable(pcc, sizeof(DWORD)) || !tt_probe_peek_copy(&cap, pcc, sizeof(cap)))
            return E_INVALIDARG;
        if (name_.size() >= UINT32_MAX) return E_OUTOFMEMORY;
        DWORD need = (DWORD)(name_.size() + 1);
        size_t need_bytes = 0;
        if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &need_bytes)) return E_OUTOFMEMORY;
        if (!buf || cap < need)
            return tt::com_poke_u32_ms(pcc, need) ? (HRESULT)0x8007007Au : E_INVALIDARG;
        if (!tt_mem_writable(buf, need_bytes) || !tt_probe_poke_copy(buf, name_.c_str(), need_bytes) ||
            !tt::com_poke_u32_ms(pcc, need))
            return E_INVALIDARG;
        return S_OK;
    }

    HRESULT WINAPI GetVersion(DWORD *hi, DWORD *lo) override
    {
        if (!hi || !lo || !tt_mem_writable(hi, sizeof(DWORD)) || !tt_mem_writable(lo, sizeof(DWORD)))
            return E_INVALIDARG;
        WORD p[4];
        if (!parse_ver_parts(version_, p)) {
            if (!tt::com_poke_u32_ms(hi, 0u) || !tt::com_poke_u32_ms(lo, 0u)) return E_INVALIDARG;
            return (HRESULT)0x80131047u /* FUSION_E_INVALID_NAME */;
        }
        if (!tt::com_poke_u32_ms(hi, ((DWORD)p[0] << 16) | p[1]) ||
            !tt::com_poke_u32_ms(lo, ((DWORD)p[2] << 16) | p[3]))
            return E_INVALIDARG;
        return S_OK;
    }

    HRESULT WINAPI IsEqual(IAssemblyName_ *other, DWORD flags) override
    {
        (void)flags;
        if (!other || !tt_probe_com_slots(other, {6}, false)) return E_INVALIDARG;
        struct IsoScratch { DWORD c2; WCHAR b2[1024]; };
        auto *sc = (IsoScratch *)tt_heap_alloc(sizeof(IsoScratch), true);
        if (!sc) return E_OUTOFMEMORY;
        tt::SelfPin<IAssemblyName_> self_pin(this);
        tt::UnwindUndo sc_undo(sc, [](void *p) { if (p) tt_heap_free(p); });
        sc->c2 = 1024;
        WCHAR *got_buf = sc->b2;
        size_t got_cap = 1024;
        WCHAR *dyn_buf = nullptr;
        tt::UnwindUndo dyn_undo((void *)nullptr, [](void *p) { if (p) tt_heap_free(p); });
        HRESULT hr2;
        { tt::AppCall app; hr2 = other->GetDisplayName(sc->b2, &sc->c2, 0); }
        HRESULT ret = S_FALSE;
        if (hr2 == (HRESULT)0x8007007Au && sc->c2 > 1024) {
            size_t dyn_bytes = 0;
            if (!tt::checked_mul((size_t)sc->c2, sizeof(WCHAR), &dyn_bytes)) {
                ret = E_OUTOFMEMORY;
            } else {
                dyn_buf = (WCHAR *)tt_heap_alloc(dyn_bytes, true);
                if (!dyn_buf) {
                    ret = E_OUTOFMEMORY;
                } else {
                    dyn_undo.held(dyn_buf);
                    got_buf = dyn_buf;
                    got_cap = sc->c2;
                    { tt::AppCall app; hr2 = other->GetDisplayName(dyn_buf, &sc->c2, 0); }
                }
            }
        }
        if (ret != E_OUTOFMEMORY && !failed_hr(hr2)) {
            got_buf[got_cap - 1] = 0;
            tt::TryBuf d1;
            if (!build_display_name(d1)) {
                ret = E_OUTOFMEMORY;
            } else {
                const char16_t *p1 = (const char16_t *)d1.data();
                size_t n1 = d1.size() / sizeof(char16_t);
                size_t n2 = 0;
                while (n2 < got_cap && got_buf[n2]) n2++;
                if (n1 == n2) {
                    bool eq = true;
                    for (size_t i = 0; i < n1; i++) {
                        char16_t ca = (p1[i] >= u'A' && p1[i] <= u'Z') ? (char16_t)(p1[i] + 32) : p1[i];
                        char16_t cb = (got_buf[i] >= u'A' && got_buf[i] <= u'Z') ? (char16_t)(got_buf[i] + 32) : (char16_t)got_buf[i];
                        if (ca != cb) { eq = false; break; }
                    }
                    if (eq) ret = S_OK;
                }
            }
        }
        dyn_undo.end();
        if (dyn_buf) tt_heap_free(dyn_buf);
        sc_undo.end();
        tt_heap_free(sc);
        return ret;
    }

    HRESULT WINAPI Clone(IAssemblyName_ **pp_out) override
    {
        if (!pp_out || !tt::com_clear(pp_out)) return E_POINTER;
        auto *c = new (std::nothrow) SxsNameImpl();
        if (!c) return E_OUTOFMEMORY;
        if (!try_copy_u16(name_, c->name_) || !try_copy_u16(arch_, c->arch_) ||
            !try_copy_u16(token_, c->token_) || !try_copy_u16(type_, c->type_) ||
            !try_copy_u16(version_, c->version_) || !try_copy_u16(language_, c->language_)) {
            c->Release();
            return E_OUTOFMEMORY;
        }
        c->has_arch_ = has_arch_;
        c->has_token_ = has_token_;
        c->has_type_ = has_type_;
        c->has_version_ = has_version_;
        c->has_language_ = has_language_;
        return tt::com_publish_owned(pp_out, c);
    }
};

static HRESULT sxs_decode_xml_value(const u16str &in, u16str &out)
{
    out.clear();
    out.reserve(in.size());
    size_t i = 0;
    while (i < in.size()) {
        if (in[i] != u'&') {
            out.push_back(in[i++]);
            continue;
        }
        size_t semi = in.find(u';', i + 1);
        if (semi == u16str::npos) break;
        u16str ent = in.substr(i + 1, semi - (i + 1));
        i = semi + 1;
        if (ent == u"amp") out.push_back(u'&');
        else if (ent == u"lt") out.push_back(u'<');
        else if (ent == u"gt") out.push_back(u'>');
        else if (ent == u"quot") out.push_back(u'"');
        else if (ent == u"apos") out.push_back(u'\'');
        else if (!ent.empty() && ent[0] == u'#') {
            uint32_t v = 0;
            size_t j = 1;
            bool hex = false;
            if (j < ent.size() && (ent[j] == u'x' || ent[j] == u'X')) { hex = true; j++; }
            if (j >= ent.size()) return E_INVALIDARG;
            for (; j < ent.size(); j++) {
                char16_t c = ent[j];
                if (hex) {
                    uint32_t d;
                    if (c >= u'0' && c <= u'9') d = (uint32_t)(c - u'0');
                    else if (c >= u'a' && c <= u'f') d = (uint32_t)(c - u'a' + 10);
                    else if (c >= u'A' && c <= u'F') d = (uint32_t)(c - u'A' + 10);
                    else return E_INVALIDARG;
                    v = (v << 4) | d;
                } else {
                    if (c < u'0' || c > u'9') return E_INVALIDARG;
                    v = v * 10u + (uint32_t)(c - u'0');
                }
            }
            char16_t ch = (char16_t)(v & 0xFFFFu);
            if (ch == 0) return S_OK;
            out.push_back(ch);
        } else if (ent.size() <= 1) {
            /* Windows sxs skips 0/1-char unknown entities like &;, &*;, &B;. */
        } else {
            return E_INVALIDARG;
        }
    }
    return S_OK;
}

static HRESULT sxs_parse_display_name(SxsNameImpl &n, const u16str &disp)
{
    if (disp.empty()) return E_INVALIDARG;
    size_t pos = 0;
    size_t comma = disp.find(u',');
    u16str raw_name = (comma == u16str::npos ? disp : disp.substr(0, comma));
    HRESULT hr = sxs_decode_xml_value(raw_name, n.name_);
    if (failed_hr(hr) || n.name_.empty()) return failed_hr(hr) ? hr : E_INVALIDARG;
    if (comma == u16str::npos) return S_OK;

    pos = comma + 1;
    while (pos < disp.size()) {
        size_t eq = disp.find(u'=', pos);
        if (eq == u16str::npos) return E_INVALIDARG;
        u16str key = disp.substr(pos, eq - pos);
        if (key.empty()) return E_SXS_INVALID_ATTR_NAME;
        for (char16_t kc : key) {
            if (kc == u' ' || kc == u'\t' || kc == u',' || kc == u'"')
                return E_SXS_INVALID_ATTR_NAME;
        }
        pos = eq + 1;
        if (pos >= disp.size() || disp[pos] != u'"') return E_INVALIDARG;
        pos++;
        size_t qend = disp.find(u'"', pos);
        if (qend == u16str::npos) return E_INVALIDARG;
        u16str val;
        hr = sxs_decode_xml_value(disp.substr(pos, qend - pos), val);
        if (failed_hr(hr)) return hr;
        pos = qend + 1;
        if (pos < disp.size()) {
            if (disp[pos] != u',') return E_INVALIDARG;
            pos++;
        }
        if (key == u"processorArchitecture") { n.arch_ = val; n.has_arch_ = true; }
        else if (key == u"publicKeyToken")   { n.token_ = val; n.has_token_ = true; }
        else if (key == u"type")             { n.type_ = val; n.has_type_ = true; }
        else if (key == u"version")          { n.version_ = val; n.has_version_ = true; }
        else if (key == u"language" || key == u"culture") { n.language_ = val; n.has_language_ = true; }
        else return E_SXS_INVALID_ATTR_NAME;
    }
    return S_OK;
}

static u16str sxs_sanitize_component(const u16str &s, size_t maxlen)
{
    u16str clean;
    for (char16_t c : s) {
        if ((c >= u'0' && c <= u'9') || (c >= u'A' && c <= u'Z') || (c >= u'a' && c <= u'z') || c == u'-' || c == u'.')
            clean.push_back((c >= u'A' && c <= u'Z') ? (char16_t)(c + 32) : c);
    }
    if (clean.size() > maxlen && maxlen >= 6) {
        size_t half = maxlen / 2;
        clean = clean.substr(0, half - 1) + u".." + clean.substr(clean.size() - (maxlen - half - 1));
    }
    return clean;
}

/* Windows WinSxS 64-bit assembly identity hash (wcp/sxs 4-lane 0x1003F + 0x1FFFFFFF7). */
static uint64_t sxs_hash_str(const u16str &s)
{
    static constexpr uint64_t M = 0x1FFFFFFF7ull;
    static constexpr uint64_t M2 = M * M;
    static constexpr uint64_t M3 = M2 * M;
    uint32_t h[4] = { 0, 0, 0, 0 };
    for (size_t i = 0; i < s.size(); i++) {
        char16_t c = s[i];
        if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
        h[i & 3] = h[i & 3] * 0x1003Fu + (uint32_t)c;
    }
    return (uint64_t)h[0] * M3 + (uint64_t)h[1] * M2 + (uint64_t)h[2] * M + (uint64_t)h[3];
}

static u16str sxs_build_manifest_key(const SxsNameImpl &n)
{
    u16str arch_part = !n.has_arch_ ? u16str(u"none") : sxs_sanitize_component(n.arch_, 16);
    u16str tok_part  = !n.has_token_ ? u16str(u"none") : n.token_;
    u16str lang_part = !n.has_language_ ? u16str(u"none") : sxs_sanitize_component(n.language_, 8);

    static constexpr uint64_t M = 0x1FFFFFFF7ull;
    uint64_t h = 0;
    auto mix_attr = [&](const char16_t *key, const u16str &val) {
        uint64_t pair = sxs_hash_str(u16str(key)) * M + sxs_hash_str(val);
        h = h * M + pair;
    };
    mix_attr(u"name", n.name_);
    if (n.has_language_) mix_attr(u"culture", n.language_);
    if (n.has_type_)     mix_attr(u"type", n.type_);
    if (n.has_version_)  mix_attr(u"version", n.version_);
    if (n.has_token_)    mix_attr(u"publicKeyToken", n.token_);
    if (n.has_arch_)     mix_attr(u"processorArchitecture", n.arch_);
    char hbuf[20];
    snprintf(hbuf, sizeof hbuf, "%016llx", (unsigned long long)h);

    u16str res;
    if (!n.has_arch_ || !n.arch_.empty()) res += arch_part + u"_";
    res += sxs_sanitize_component(n.name_, 40) + u"_";
    res += tok_part + u"_";
    res += n.version_ + u"_";
    if (!n.has_language_ || !n.language_.empty()) res += lang_part + u"_";
    res += u8_to_u16(hbuf);
    return res;
}

static u16str get_windows_dir_u16()
{
    auto pGwd = P2_API("kernel32", "GetWindowsDirectoryW", UINT (WINAPI *)(WCHAR *, UINT));
    if (!pGwd) return u16str();
    WCHAR stack_buf[MAX_PATH];
    UINT n = pGwd(stack_buf, MAX_PATH);
    if (!n) return u16str();
    if (n < MAX_PATH) return u16str((const char16_t *)stack_buf, n);
    std::vector<WCHAR> dyn;
    for (UINT cap = n; ; ) {
        if (!tt::try_vec_grow(dyn, cap)) return u16str();
        dyn.resize(cap);
        n = pGwd(dyn.data(), cap);
        if (!n) return u16str();
        if (n < cap) return u16str((const char16_t *)dyn.data(), n);
        if (n <= cap) return u16str();
        cap = n;
    }
}

static u16str sxs_find_installed_manifest_dir(const SxsNameImpl &n)
{
    u16str wbase = get_windows_dir_u16();
    if (wbase.empty()) return u16str();
    if (!wbase.empty() && wbase.back() != u'\\') wbase.push_back(u'\\');
    u16str sxs_win = wbase + u"WinSxS\\";
    std::string sxs_unix = win_to_unix_u16(sxs_win);
    if (sxs_unix.empty()) return u16str();

    u16str arch = n.arch_.empty() ? u16str() : sxs_sanitize_component(n.arch_, 16);
    u16str nm   = sxs_sanitize_component(n.name_, 40);
    u16str tok  = lower_u16(n.token_);
    u16str ver  = lower_u16(n.version_);

    std::string prefix = u16_to_u8((arch.empty() ? u16str() : (arch + u"_")) + nm + u"_");
    std::string tok8 = u16_to_u8(tok);
    std::string ver8 = u16_to_u8(ver);

    DIR *d = opendir(sxs_unix.c_str());
    if (!d) return u16str();
    u16str found;
    while (struct dirent *de = readdir(d)) {
        if (de->d_name[0] == '.') continue;
        std::string entry = de->d_name;
        std::string low = entry;
        for (char &c : low) c = (char)tolower((unsigned char)c);
        if (!arch.empty()) {
            if (low.compare(0, prefix.size(), prefix) != 0) continue;
        } else {
            if (low.find("_" + u16_to_u8(nm) + "_") == std::string::npos) continue;
        }
        if (!tok8.empty() && low.find("_" + tok8 + "_") == std::string::npos) continue;
        if (!ver8.empty() && low.find("_" + ver8 + "_") == std::string::npos) continue;
        std::string full = sxs_unix + "/" + entry;
        struct stat st;
        if (stat(full.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
            found = sxs_win + u8_to_u16(entry) + u"\\";
            break;
        }
    }
    closedir(d);
    return found;
}

static WINAPI HRESULT tt_CreateAssemblyNameObject(IAssemblyName_ **pp_obj, const WCHAR *asm_name, DWORD flags, void *reserved)
{
    (void)reserved;
    if (!tt::com_clear(pp_obj)) return E_INVALIDARG;
    /* sxs.dll only accepts CANOF_PARSE_DISPLAY_NAME (1); CANOF_SET_DEFAULT_VALUES is fusion-only. */
    if (flags != 1 /* CANOF_PARSE_DISPLAY_NAME */)
        return E_INVALIDARG;
    u16str aw;
    if (!probe_wstr(asm_name, aw) || aw.empty()) return E_INVALIDARG;
    auto *obj = new (std::nothrow) SxsNameImpl();
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = sxs_parse_display_name(*obj, aw);
    if (failed_hr(hr)) {
        obj->Release();
        return hr;
    }
    return tt::com_publish_owned(pp_obj, obj);
}

struct SxsCacheImpl final : tt::Com<SxsCacheImpl, IAssemblyCache_> {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IAssemblyCache_ });
    }
    HRESULT WINAPI UninstallAssembly(DWORD flags, const WCHAR *asm_name, const void *ref_data, ULONG *disp) override
    {
        (void)flags; (void)ref_data;
        u16str aw;
        if (!probe_wstr(asm_name, aw) || aw.empty()) return E_INVALIDARG;
        if (disp && !tt::com_poke_u32_ms(disp, 2u /* IASSEMBLYCACHE_UNINSTALL_DISPOSITION_STILL_IN_USE */))
            return E_INVALIDARG;
        return S_FALSE;
    }
    HRESULT WINAPI QueryAssemblyInfo(DWORD flags, const WCHAR *asm_name, ASSEMBLY_INFO_ *info) override
    {
        (void)flags;
        u16str aw;
        if (!probe_wstr(asm_name, aw) || aw.empty()) return E_INVALIDARG;
        ASSEMBLY_INFO_ snap{};
        if (info) {
            if (!tt_mem_writable(info, sizeof(snap)) || !tt_probe_peek_copy(&snap, info, sizeof(snap)))
                return E_INVALIDARG;
            if (snap.cbAssemblyInfo && snap.cbAssemblyInfo != sizeof(snap))
                return E_INVALIDARG;
        }

        SxsNameImpl parsed;
        HRESULT hr = sxs_parse_display_name(parsed, aw);
        if (failed_hr(hr)) return hr;
        if (parsed.version_.empty() || parsed.type_.empty() || parsed.arch_.empty())
            return (HRESULT)0x800736FFu /* HRESULT_FROM_WIN32(ERROR_SXS_MISSING_ASSEMBLY_IDENTITY_ATTRIBUTE = 14079) */;

        u16str dir = sxs_find_installed_manifest_dir(parsed);
        if (dir.empty()) return (HRESULT)0x80070490u /* HRESULT_FROM_WIN32(ERROR_NOT_FOUND) */;

        if (info) {
            snap.dwAssemblyFlags = 1 /* ASSEMBLYINFO_FLAG_INSTALLED */;
            snap.uliAssemblySizeInKB = 0;
            if (snap.pszCurrentAssemblyPathBuf || snap.cchBuf) {
                if (dir.size() >= (size_t)UINT32_MAX) return E_OUTOFMEMORY;
                DWORD need = (DWORD)(dir.size() + 1);
                if (!snap.pszCurrentAssemblyPathBuf || snap.cchBuf < need) {
                    snap.cchBuf = need;
                    if (!tt_mem_writable(info, sizeof(snap)) || !tt_probe_poke_copy(info, &snap, sizeof(snap)))
                        return E_INVALIDARG;
                    return (HRESULT)0x8007007Au /* ERROR_INSUFFICIENT_BUFFER */;
                }
                size_t bytes = 0;
                if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &bytes) ||
                    !tt_mem_writable(snap.pszCurrentAssemblyPathBuf, bytes) ||
                    !tt_probe_poke_copy(snap.pszCurrentAssemblyPathBuf, dir.c_str(), bytes))
                    return E_INVALIDARG;
                snap.cchBuf = need;
            }
            if (!tt_mem_writable(info, sizeof(snap)) || !tt_probe_poke_copy(info, &snap, sizeof(snap)))
                return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI CreateAssemblyCacheItem(DWORD, void *, IAssemblyCacheItem_ **pp, const WCHAR *) override
    {
        if (pp) (void)tt::com_clear(pp);
        return E_NOTIMPL;
    }
    HRESULT WINAPI CreateAssemblyScavenger(tt::IUnknown **pp) override
    {
        if (pp) (void)tt::com_clear(pp);
        return E_NOTIMPL;
    }
    HRESULT WINAPI InstallAssembly(DWORD flags, const WCHAR *manifest_path, const void *ref_data) override
    {
        (void)flags; (void)ref_data;
        u16str mw;
        if (!probe_wstr(manifest_path, mw) || mw.empty()) return E_INVALIDARG;
        std::string u = win_to_unix_u16(mw);
        struct stat st;
        if (u.empty() || stat(u.c_str(), &st) != 0 || !S_ISREG(st.st_mode))
            return (HRESULT)0x80070002u;
        return S_OK;
    }
};

static WINAPI HRESULT tt_CreateAssemblyCache(IAssemblyCache_ **pp_cache, DWORD reserved)
{
    (void)reserved;
    if (!pp_cache || !tt::com_clear(pp_cache)) return E_INVALIDARG;
    return tt::com_publish_owned(pp_cache, new (std::nothrow) SxsCacheImpl());
}

static WINAPI BOOL tt_SxspGenerateManifestPathOnAssemblyIdentity(const WCHAR *identity, WCHAR *buf, DWORD *size, void *unknown)
{
    (void)unknown;
    u16str iw;
    DWORD cap = 0;
    if (!probe_wstr(identity, iw) || !size || !tt_mem_writable(size, sizeof(DWORD)) ||
        !tt_probe_peek_copy(&cap, size, sizeof(cap))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    SxsNameImpl parsed;
    if (failed_hr(sxs_parse_display_name(parsed, iw)) || parsed.name_.empty() || parsed.version_.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (parsed.version_.size() > 103 || parsed.token_.size() > 100) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    u16str key = sxs_build_manifest_key(parsed);
    if (key.size() >= UINT32_MAX) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    DWORD need = (DWORD)(key.size() + 1);
    size_t need_bytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &need_bytes)) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!buf || cap < need) {
        if (!tt::com_poke_u32_ms(size, need)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(buf, need_bytes) || !tt_probe_poke_copy(buf, key.c_str(), need_bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

struct SXS_GUID_INFORMATION_CLR_ {
    DWORD cbSize;
    DWORD dwFlags;
    const WCHAR *pcwszRuntimeVersion;
    const WCHAR *pcwszTypeName;
    const WCHAR *pcwszAssemblyIdentity;
};
static_assert(sizeof(SXS_GUID_INFORMATION_CLR_) == (TT_64 ? 32 : 20), "SXS_GUID_INFORMATION_CLR ABI size");

struct ACTCTX_SECTION_KEYED_DATA_ {
    ULONG cbSize;
    ULONG ulDataFormatVersion;
    void *lpData;
    ULONG ulLength;
    void *lpSectionGlobalData;
    ULONG ulSectionGlobalDataLength;
    void *lpSectionBase;
    ULONG ulSectionTotalLength;
    HANDLE hActCtx;
    ULONG ulAssemblyRosterIndex;
    ULONG ulFlags;
    struct {
        void *lpInformation;
        void *lpSectionBase;
        ULONG ulSectionLength;
        void *lpSectionGlobalDataBase;
        ULONG ulSectionGlobalDataLength;
    } AssemblyMetadata;
};

[[gnu::noinline]] static WINAPI BOOL sxs_lookup_clr_guid_body(DWORD flags, const GUID *clsid, HANDLE actctx, void *buffer,
                                                              SIZE_T buffer_len, SIZE_T *buffer_len_required)
{
    GUID clsid_snap{};
    if (!tt_probe_read_guid(clsid, &clsid_snap)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (buffer && buffer_len > 0 && !tt_mem_writable(buffer, buffer_len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    typedef BOOL (WINAPI *act_t)(HANDLE, ULONG_PTR *);
    typedef BOOL (WINAPI *deact_t)(DWORD, ULONG_PTR);
    typedef BOOL (WINAPI *find_t)(DWORD, const GUID *, ULONG, const GUID *, void *);
    typedef BOOL (WINAPI *query_t)(DWORD, HANDLE, void *, ULONG, void *, SIZE_T, SIZE_T *);
    typedef void (WINAPI *rel_t)(HANDLE);
    auto pAct = P2_API("kernel32", "ActivateActCtx", act_t);
    auto pDeact = P2_API("kernel32", "DeactivateActCtx", deact_t);
    auto pFind = P2_API("kernel32", "FindActCtxSectionGuid", find_t);
    auto pQuery = P2_API("kernel32", "QueryActCtxW", query_t);
    auto pRel = P2_API("kernel32", "ReleaseActCtx", rel_t);

    ULONG_PTR cookie = 0;
    bool activated = false;
    if (flags & 0x00000001u /* SXS_LOOKUP_CLR_GUID_USE_ACTCTX */) {
        if (!pAct || !pAct(actctx, &cookie))
            return FALSE;
        activated = true;
    }
    auto cleanup = [&]() {
        if (activated && pDeact) pDeact(0, cookie);
    };

    ACTCTX_SECTION_KEYED_DATA_ kd = {};
    kd.cbSize = sizeof(kd);
    bool found = false;
    bool is_class = false;
    constexpr DWORD kFindFlags = 1u /* RETURN_HACTCTX */ | 4u /* RETURN_ASSEMBLY_METADATA */;
    if (pFind) {
        if (flags & 0x00010000u /* FIND_SURROGATE */) {
            if (pFind(kFindFlags, nullptr, 9 /* CLR_SURROGATES */, &clsid_snap, &kd))
                found = true;
        }
        if (!found && (flags & 0x00020000u /* FIND_CLR_CLASS */)) {
            kd = {};
            kd.cbSize = sizeof(kd);
            if (pFind(kFindFlags, nullptr, 4 /* COM_SERVER_REDIRECTION */, &clsid_snap, &kd)) {
                found = true;
                is_class = true;
            }
        }
    }
    if (!found || !kd.lpData || (kd.ulLength > 0 && !tt_mem_readable(kd.lpData, kd.ulLength))) {
        if (kd.hActCtx && pRel) pRel(kd.hActCtx);
        cleanup();
        tt_set_last_error(1168 /* ERROR_NOT_FOUND */);
        return FALSE;
    }

    /* Extract type name / runtime version from section payload with explicit bounds checks */
    u16str type_name, runtime_ver, asm_ident;
    bool copy_oom = false;
    auto copy_u16_bytes = [&](u16str &dst, const uint8_t *src, uint32_t cb) {
        size_t cnt = cb / 2;
        if (!cnt) { dst.clear(); return true; }
        size_t bytes = cnt * 2, alloc_bytes = 0;
        if (cnt == SIZE_MAX || !tt::checked_mul(cnt + 1, sizeof(char16_t), &alloc_bytes)) {
            copy_oom = true;
            return false;
        }
        std::unique_ptr<char16_t[]> tmp(new (std::nothrow) char16_t[cnt]);
        if (!tmp) { copy_oom = true; return false; }
        if (!tt_peek_copy(tmp.get(), src, bytes)) return false;
        if (!tt::try_alloc_probe(alloc_bytes)) { copy_oom = true; return false; }
        u16str fresh(tmp.get(), cnt);
        dst.swap(fresh);
        return true;
    };
    const uint8_t *base = (const uint8_t *)kd.lpData;
    bool valid_clr = false;
    if (is_class && kd.ulLength >= 100) {
        uint32_t clr_pair[2] = {};
        if (tt_probe_peek_copy(clr_pair, base + 92, sizeof(clr_pair))) {
            uint32_t clr_len = clr_pair[0], clr_off = clr_pair[1];
            if (clr_len >= 36 && clr_off < kd.ulLength && clr_len <= kd.ulLength - clr_off) {
                const uint8_t *cd = base + clr_off;
                uint32_t nv[4] = {};
                if (tt_probe_peek_copy(nv, cd + 20, sizeof(nv))) {
                    valid_clr = true;
                    uint32_t nlen = nv[0], noff = nv[1], vlen = nv[2], voff = nv[3];
                    if (noff <= clr_len && nlen <= clr_len - noff && nlen >= 2)
                        copy_u16_bytes(type_name, cd + noff, nlen);
                    if (!copy_oom && voff <= clr_len && vlen <= clr_len - voff && vlen >= 2)
                        copy_u16_bytes(runtime_ver, cd + voff, vlen);
                }
            }
        }
    } else if (!is_class && kd.ulLength >= 40) {
        uint32_t vn[4] = {};
        if (tt_probe_peek_copy(vn, base + 24, sizeof(vn))) {
            valid_clr = true;
            uint32_t voff = vn[0], vlen = vn[1], noff = vn[2], nlen = vn[3];
            if (noff <= kd.ulLength && nlen <= kd.ulLength - noff && nlen >= 2)
                copy_u16_bytes(type_name, base + noff, nlen);
            if (!copy_oom && voff <= kd.ulLength && vlen <= kd.ulLength - voff && vlen >= 2)
                copy_u16_bytes(runtime_ver, base + voff, vlen);
        }
    }
    if (copy_oom) {
        if (kd.hActCtx && pRel) pRel(kd.hActCtx);
        cleanup();
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!valid_clr) {
        if (kd.hActCtx && pRel) pRel(kd.hActCtx);
        cleanup();
        tt_set_last_error(1168 /* ERROR_NOT_FOUND */);
        return FALSE;
    }

    /* Extract encoded assembly identity from QueryActCtxW(AssemblyDetailedInformation) or AssemblyMetadata */
    if (pQuery && kd.ulAssemblyRosterIndex > 0) {
        DWORD roster = kd.ulAssemblyRosterIndex;
        SIZE_T qneed = 0;
        DWORD qflags = kd.hActCtx ? 0u : 0x4u /* QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX */;
        pQuery(qflags, kd.hActCtx, &roster, 3 /* AssemblyDetailedInformationInActivationContext */, nullptr, 0, &qneed);
        if (qneed >= 64 + sizeof(const WCHAR *)) {
            std::unique_ptr<uint8_t[]> qbuf(new (std::nothrow) uint8_t[qneed]());
            SIZE_T qgot = 0;
            if (qbuf && pQuery(qflags, kd.hActCtx, &roster, 3, qbuf.get(), qneed, &qgot) &&
                qgot >= 64 + sizeof(const WCHAR *)) {
                uint32_t id_len = 0;
                const WCHAR *id_ptr = nullptr;
                memcpy(&id_len, qbuf.get() + 4, 4);
                memcpy(&id_ptr, qbuf.get() + 64, sizeof(id_ptr));
                if (id_ptr && id_len >= 2 && tt_mem_readable(id_ptr, id_len))
                    copy_u16_bytes(asm_ident, (const uint8_t *)id_ptr, id_len);
            }
        }
    }
    if (!copy_oom && asm_ident.empty() && kd.AssemblyMetadata.lpInformation && kd.AssemblyMetadata.lpSectionBase &&
        kd.AssemblyMetadata.ulSectionLength >= 16) {
        const uint8_t *ai = (const uint8_t *)kd.AssemblyMetadata.lpInformation;
        const uint8_t *sb = (const uint8_t *)kd.AssemblyMetadata.lpSectionBase;
        uint32_t id_pair[2] = {};
        if (tt_probe_peek_copy(id_pair, ai + 8, sizeof(id_pair))) {
            uint32_t id_len = id_pair[0], id_off = id_pair[1];
            if (id_len >= 2 && id_off <= kd.AssemblyMetadata.ulSectionLength &&
                id_len <= kd.AssemblyMetadata.ulSectionLength - id_off)
                copy_u16_bytes(asm_ident, sb + id_off, id_len);
        }
    }
    if (copy_oom) {
        if (kd.hActCtx && pRel) pRel(kd.hActCtx);
        cleanup();
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }

    while (!type_name.empty() && type_name.back() == 0) type_name.pop_back();
    while (!runtime_ver.empty() && runtime_ver.back() == 0) runtime_ver.pop_back();
    while (!asm_ident.empty() && asm_ident.back() == 0) asm_ident.pop_back();

    if (kd.hActCtx && pRel) pRel(kd.hActCtx);
    cleanup();

    size_t len_id = 0, len_tn = 0, len_rv = 0;
    size_t need = sizeof(SXS_GUID_INFORMATION_CLR_);
    if (asm_ident.size() == SIZE_MAX || !tt::checked_mul(asm_ident.size() + 1, sizeof(WCHAR), &len_id) ||
        type_name.size() == SIZE_MAX || !tt::checked_mul(type_name.size() + 1, sizeof(WCHAR), &len_tn) ||
        (!runtime_ver.empty() && (runtime_ver.size() == SIZE_MAX || !tt::checked_mul(runtime_ver.size() + 1, sizeof(WCHAR), &len_rv))) ||
        !tt::checked_add(need, len_id, &need) || !tt::checked_add(need, len_tn, &need) || !tt::checked_add(need, len_rv, &need)) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_probe_poke_copy(buffer_len_required, &need, sizeof(need))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!buffer || buffer_len < need) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    SXS_GUID_INFORMATION_CLR_ hdr{};
    hdr.cbSize = sizeof(hdr);
    hdr.dwFlags = is_class ? 2u /* IS_CLASS */ : 1u /* IS_SURROGATE */;
    uint8_t *dst = (uint8_t *)buffer + sizeof(hdr);
    if (!tt_probe_poke_copy(dst, asm_ident.c_str(), len_id)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    hdr.pcwszAssemblyIdentity = (const WCHAR *)dst;
    dst += len_id;
    if (!tt_probe_poke_copy(dst, type_name.c_str(), len_tn)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    hdr.pcwszTypeName = (const WCHAR *)dst;
    dst += len_tn;
    if (len_rv) {
        if (!tt_probe_poke_copy(dst, runtime_ver.c_str(), len_rv)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        hdr.pcwszRuntimeVersion = (const WCHAR *)dst;
    }
    if (!tt_probe_poke_copy(buffer, &hdr, sizeof(hdr))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_SxsLookupClrGuid(DWORD flags, const GUID *clsid, HANDLE actctx, void *buffer,
                                       SIZE_T buffer_len, SIZE_T *buffer_len_required)
{
    if (!clsid || !tt_mem_readable(clsid, sizeof(GUID)) ||
        !buffer_len_required || !tt_mem_writable(buffer_len_required, sizeof(SIZE_T))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return sxs_lookup_clr_guid_body(flags, clsid, actctx, buffer, buffer_len, buffer_len_required);
}

/* ==================================================================
 * 4. mstask.dll (AT jobs + Task Scheduler 1.0 COM objects)
 * ================================================================== */

constexpr DWORD APE_AT_ID_NOT_FOUND_ = 0x00000EDEu; /* 3806 */
constexpr DWORD NERR_Success_        = 0;

struct AT_INFO_ {
    DWORD_PTR JobTime;
    DWORD     DaysOfMonth;
    BYTE      DaysOfWeek;
    BYTE      Flags;
    WCHAR    *Command;
};
static_assert(sizeof(AT_INFO_) == (TT_64 ? 24 : 16), "AT_INFO ABI size");

struct AT_ENUM_ {
    DWORD     JobId;
    DWORD_PTR JobTime;
    DWORD     DaysOfMonth;
    BYTE      DaysOfWeek;
    BYTE      Flags;
    WCHAR    *Command;
};
static_assert(sizeof(AT_ENUM_) == (TT_64 ? 32 : 20), "AT_ENUM ABI size");

struct AT_ENUM_CONTAINER_ {
    DWORD    EntriesRead;
    AT_ENUM_ *Buffer;
};
static_assert(sizeof(AT_ENUM_CONTAINER_) == (TT_64 ? 16 : 8), "AT_ENUM_CONTAINER ABI size");

struct AtJobRecord {
    DWORD id = 0;
    DWORD_PTR job_time = 0;
    DWORD days_of_month = 0;
    BYTE days_of_week = 0;
    BYTE flags = 0;
    u16str command;
};

struct MsTaskRecord {
    std::atomic<uint32_t> refs{1};
    u16str name;
    u16str cur_file;
    bool dirty = false;
    bool saved = false;
    u16str app_name;
    u16str params;
    u16str work_dir;
    u16str comment;
    u16str creator;
    u16str account;
    bool has_account = false;
    DWORD priority = 0x20 /* NORMAL_PRIORITY_CLASS */;
    DWORD flags = 0;
    DWORD task_flags = 0;
    DWORD max_run_time = 259200000u; /* 72 hours */
    WORD idle_mins = 10, idle_deadline = 60;
    WORD retry_count = 0, retry_interval = 0;
    DWORD exit_code = 0;
    std::vector<BYTE> work_item_data;
    std::vector<TASK_TRIGGER_> triggers;
};

struct MsTaskRecPtr {
    MsTaskRecord *p = nullptr;
    MsTaskRecPtr() = default;
    MsTaskRecPtr(std::nullptr_t) {}
    explicit MsTaskRecPtr(MsTaskRecord *raw) : p(raw) {}
    MsTaskRecPtr(const MsTaskRecPtr &o) : p(o.p) { if (p) p->refs.fetch_add(1, std::memory_order_relaxed); }
    MsTaskRecPtr(MsTaskRecPtr &&o) noexcept : p(o.p) { o.p = nullptr; }
    ~MsTaskRecPtr() { reset(); }
    MsTaskRecPtr &operator=(const MsTaskRecPtr &o)
    {
        if (p != o.p) { if (o.p) o.p->refs.fetch_add(1, std::memory_order_relaxed); reset(o.p); }
        return *this;
    }
    MsTaskRecPtr &operator=(MsTaskRecPtr &&o) noexcept
    {
        if (this != &o) { MsTaskRecord *n = o.p; o.p = nullptr; reset(n); }
        return *this;
    }
    void reset(MsTaskRecord *raw = nullptr)
    {
        MsTaskRecord *old = p;
        p = raw;
        if (old && old->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete old;
    }
    MsTaskRecord *operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
};

pthread_mutex_t mstask_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<DWORD, AtJobRecord> at_jobs;
DWORD next_at_job_id = 1;
std::map<u16str, MsTaskRecPtr> mstask_store;
std::atomic<LONG> mstask_dll_refs{0};

static u16str mstask_strip_job_ext(const u16str &in)
{
    if (in.size() > 4 && ieq_u16(in.substr(in.size() - 4), u".job"))
        return in.substr(0, in.size() - 4);
    return in;
}

static bool mstask_valid_name(const u16str &in)
{
    if (in.empty()) return false;
    for (char16_t c : in) {
        if (c == '\\' || c == '/' || c == ':' || c == '*' || c == '?' ||
            c == '"' || c == '<' || c == '>' || c == '|')
            return false;
    }
    size_t dot = in.find_last_of(u'.');
    if (dot != u16str::npos) {
        if (dot == 0) return false;
        if (!ieq_u16(in.substr(dot), u".job")) return false;
    }
    return true;
}

static u16str mstask_canonical_name(const u16str &in)
{
    return lower_u16(mstask_strip_job_ext(in));
}

static bool try_mstask_canonical_name(const u16str &in, u16str &out) noexcept
{
    size_t len = in.size();
    if (len >= 4u) {
        char16_t a = in[len - 4], b = in[len - 3], c = in[len - 2], d = in[len - 1];
        auto lo = [](char16_t ch) -> char16_t { return (ch >= u'A' && ch <= u'Z') ? (char16_t)(ch + 32) : ch; };
        if (a == u'.' && lo(b) == u'j' && lo(c) == u'o' && lo(d) == u'b') len -= 4u;
    }
    out.clear();
    if (!tt::try_str_reserve(out, len)) return false;
    for (size_t i = 0; i < len; i++) {
        char16_t ch = in[i];
        out.push_back((ch >= u'A' && ch <= u'Z') ? (char16_t)(ch + 32) : ch);
    }
    return true;
}

static u16str mstask_tasks_dir()
{
    u16str dir = get_windows_dir_u16();
    if (dir.empty()) dir = u"C:\\Windows";
    if (!dir.empty() && dir.back() != u'\\') dir.push_back(u'\\');
    dir.append(u"Tasks");
    return dir;
}

static u16str mstask_job_path(const u16str &name)
{
    return mstask_tasks_dir() + u"\\" + mstask_strip_job_ext(name) + u".job";
}

static bool mstask_file_exists(const u16str &path)
{
    auto pGfa = P2_API("kernel32", "GetFileAttributesW", DWORD (WINAPI *)(const WCHAR *));
    if (!pGfa || path.empty()) return false;
    return pGfa((const WCHAR *)path.c_str()) != 0xFFFFFFFFu /* INVALID_FILE_ATTRIBUTES */;
}

static bool mstask_write_job_file(const u16str &path)
{
    auto pMkdir = P2_API("kernel32", "CreateDirectoryW", BOOL (WINAPI *)(const WCHAR *, void *));
    auto pCf = P2_API("kernel32", "CreateFileW", HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
    auto pCh = P2_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE));
    if (!pCf || !pCh || path.empty()) return false;
    if (pMkdir) {
        u16str dir = mstask_tasks_dir();
        pMkdir((const WCHAR *)dir.c_str(), nullptr);
    }
    HANDLE h = pCf((const WCHAR *)path.c_str(), 0x40000000u /* GENERIC_WRITE */,
                   0x3u /* FILE_SHARE_READ|WRITE */, nullptr, 2u /* CREATE_ALWAYS */,
                   0x80u /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    if (h == (HANDLE)(intptr_t)-1) return false;
    static const BYTE kJobHdr[4] = { 0x01, 0x05, 0x01, 0x00 };
    DWORD wr = 0;
    tt_file_write_host(h, kJobHdr, sizeof(kJobHdr), &wr, nullptr);
    pCh(h);
    return true;
}

static bool mstask_delete_job_file(const u16str &path)
{
    auto pDf = P2_API("kernel32", "DeleteFileW", BOOL (WINAPI *)(const WCHAR *));
    if (!pDf || path.empty()) return false;
    return pDf((const WCHAR *)path.c_str()) != 0;
}

static bool is_local_server_name_u16(const u16str &in)
{
    u16str sw = in;
    if (sw.empty() || sw == u"." || sw == u"\\\\.") return true;
    if (sw.size() >= 2 && sw[0] == u'\\' && sw[1] == u'\\') sw = sw.substr(2);
    if (ieq_u16(sw, u"localhost") || sw == u"127.0.0.1") return true;
    WCHAR comp[256] = {};
    DWORD clen = 256;
    auto pGcn = P2_API("kernel32", "GetComputerNameW", BOOL (WINAPI *)(WCHAR *, DWORD *));
    if (pGcn && pGcn(comp, &clen) && ieq_u16(sw, u16str((const char16_t *)comp, clen)))
        return true;
    return false;
}

static bool is_local_server_name(const WCHAR *srv)
{
    if (!srv) return true;
    u16str sw;
    if (!probe_wstr(srv, sw)) return false;
    return is_local_server_name_u16(sw);
}

static WINAPI DWORD tt_NetrJobAdd(const WCHAR *server, const AT_INFO_ *info, DWORD *job_id)
{
    if (!is_local_server_name(server)) return ERROR_INVALID_PARAMETER;
    if (!info || !job_id || !tt_mem_writable(job_id, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    AT_INFO_ ai{};
    if (!tt_probe_peek_copy(&ai, info, sizeof(ai)))
        return ERROR_INVALID_PARAMETER;
    u16str cmd;
    if (!probe_wstr(ai.Command, cmd) || cmd.empty())
        return ERROR_INVALID_PARAMETER;
    if (ai.JobTime >= 86400000u)
        return ERROR_INVALID_PARAMETER;
    DWORD id = 0;
    {
        tt::SysvScopedLock l(mstask_lock);
        if (!tt::try_alloc_probe(sizeof(decltype(at_jobs)::value_type) + 64u))
            return ERROR_NOT_ENOUGH_MEMORY;
        id = next_at_job_id++;
        if (!id) id = next_at_job_id++;
        AtJobRecord rec;
        rec.id = id;
        rec.job_time = ai.JobTime;
        rec.days_of_month = ai.DaysOfMonth;
        rec.days_of_week = ai.DaysOfWeek;
        rec.flags = ai.Flags;
        rec.command = std::move(cmd);
        at_jobs[id] = std::move(rec);
    }
    if (!tt_probe_poke_copy(job_id, &id, sizeof id)) {
        tt::SysvScopedLock l(mstask_lock);
        at_jobs.erase(id);
        return ERROR_INVALID_PARAMETER;
    }
    return NERR_Success_;
}

static WINAPI DWORD tt_NetrJobDel(const WCHAR *server, DWORD min_id, DWORD max_id)
{
    if (!is_local_server_name(server)) return ERROR_INVALID_PARAMETER;
    if (min_id > max_id) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock l(mstask_lock);
    bool removed = false;
    for (auto it = at_jobs.lower_bound(min_id); it != at_jobs.end() && it->first <= max_id; ) {
        it = at_jobs.erase(it);
        removed = true;
    }
    return removed ? NERR_Success_ : APE_AT_ID_NOT_FOUND_;
}

static WINAPI DWORD tt_NetrJobEnum(const WCHAR *server, AT_ENUM_CONTAINER_ *container,
                                   DWORD pref_max_len, DWORD *total, DWORD *resume)
{
    if (!is_local_server_name(server)) return ERROR_INVALID_PARAMETER;
    if (!container || !total || !tt_mem_writable(container, sizeof(*container)) ||
        !tt_mem_writable(total, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    DWORD start_id = 0;
    if (resume && (!tt_mem_writable(resume, sizeof(DWORD)) || !tt_probe_peek_copy(&start_id, resume, sizeof(start_id))))
        return ERROR_INVALID_PARAMETER;

    std::vector<AtJobRecord> snap;
    {
        tt::SysvScopedLock l(mstask_lock);
        for (const auto &kv : at_jobs) {
            if (kv.first > start_id) {
                AtJobRecord rec;
                rec.id = kv.second.id;
                rec.job_time = kv.second.job_time;
                rec.days_of_month = kv.second.days_of_month;
                rec.days_of_week = kv.second.days_of_week;
                rec.flags = kv.second.flags;
                if (!try_assign_u16(rec.command, kv.second.command) ||
                    !tt::try_vec_grow(snap, snap.size() + 1u))
                    return ERROR_NOT_ENOUGH_MEMORY;
                snap.push_back(std::move(rec));
            }
        }
    }
    AT_ENUM_CONTAINER_ zc{};
    if (!tt::com_poke_u32_ms(total, (DWORD)snap.size()) || !tt_probe_poke_copy(container, &zc, sizeof(zc)))
        return ERROR_INVALID_PARAMETER;
    if (snap.empty()) {
        if (resume && !tt::com_poke_u32_ms(resume, 0u)) return ERROR_INVALID_PARAMETER;
        return NERR_Success_;
    }

    size_t count = snap.size();
    size_t str_bytes = 0;
    if (pref_max_len != 0xFFFFFFFFu && pref_max_len > 0) {
        size_t running = 0;
        size_t fit = 0;
        for (size_t i = 0; i < snap.size(); i++) {
            size_t item_sz = sizeof(AT_ENUM_) + (snap[i].command.size() + 1) * sizeof(WCHAR);
            if (fit > 0 && (item_sz > pref_max_len || running > pref_max_len - item_sz)) break;
            running += item_sz;
            fit++;
        }
        count = fit;
    }
    for (size_t i = 0; i < count; i++) {
        size_t cb = (snap[i].command.size() + 1) * sizeof(WCHAR);
        if (!tt::checked_add(str_bytes, cb, &str_bytes)) return ERROR_NOT_ENOUGH_MEMORY;
    }
    size_t arr_bytes = 0, total_bytes = 0;
    if (!tt::checked_mul(count, sizeof(AT_ENUM_), &arr_bytes) ||
        !tt::checked_add(arr_bytes, str_bytes, &total_bytes))
        return ERROR_NOT_ENOUGH_MEMORY;

    uint8_t *blk = (uint8_t *)tt_heap_alloc(total_bytes, true);
    if (!blk) return ERROR_NOT_ENOUGH_MEMORY;
    auto *arr = (AT_ENUM_ *)blk;
    uint8_t *sptr = blk + arr_bytes;
    for (size_t i = 0; i < count; i++) {
        arr[i].JobId = snap[i].id;
        arr[i].JobTime = snap[i].job_time;
        arr[i].DaysOfMonth = snap[i].days_of_month;
        arr[i].DaysOfWeek = snap[i].days_of_week;
        arr[i].Flags = snap[i].flags;
        size_t cb = (snap[i].command.size() + 1) * sizeof(WCHAR);
        memcpy(sptr, snap[i].command.c_str(), cb);
        arr[i].Command = (WCHAR *)sptr;
        sptr += cb;
    }
    DWORD next_resume = (count < snap.size()) ? snap[count - 1].id : 0u;
    AT_ENUM_CONTAINER_ out_c{};
    out_c.EntriesRead = (DWORD)count;
    out_c.Buffer = arr;
    if (!tt_probe_poke_copy(container, &out_c, sizeof(out_c))) {
        tt_heap_free(blk);
        return ERROR_INVALID_PARAMETER;
    }
    if (resume && !tt::com_poke_u32_ms(resume, next_resume)) {
        (void)tt_probe_poke_copy(container, &zc, sizeof(zc));
        tt_heap_free(blk);
        return ERROR_INVALID_PARAMETER;
    }
    return (count < snap.size()) ? ERROR_MORE_DATA : NERR_Success_;
}

static WINAPI DWORD tt_NetrJobGetInfo(const WCHAR *server, DWORD job_id, AT_INFO_ **pp_info)
{
    if (!is_local_server_name(server)) return ERROR_INVALID_PARAMETER;
    if (!tt::com_clear(pp_info)) return ERROR_INVALID_PARAMETER;
    AtJobRecord rec;
    {
        tt::SysvScopedLock l(mstask_lock);
        auto it = at_jobs.find(job_id);
        if (it == at_jobs.end()) return APE_AT_ID_NOT_FOUND_;
        rec.id = it->second.id;
        rec.job_time = it->second.job_time;
        rec.days_of_month = it->second.days_of_month;
        rec.days_of_week = it->second.days_of_week;
        rec.flags = it->second.flags;
        if (!try_assign_u16(rec.command, it->second.command)) return ERROR_NOT_ENOUGH_MEMORY;
    }
    size_t cb = (rec.command.size() + 1) * sizeof(WCHAR);
    size_t total = 0;
    if (!tt::checked_add(sizeof(AT_INFO_), cb, &total)) return ERROR_NOT_ENOUGH_MEMORY;
    uint8_t *blk = (uint8_t *)tt_heap_alloc(total, true);
    if (!blk) return ERROR_NOT_ENOUGH_MEMORY;
    auto *out = (AT_INFO_ *)blk;
    out->JobTime = rec.job_time;
    out->DaysOfMonth = rec.days_of_month;
    out->DaysOfWeek = rec.days_of_week;
    out->Flags = rec.flags;
    WCHAR *dst = (WCHAR *)(blk + sizeof(AT_INFO_));
    memcpy(dst, rec.command.c_str(), cb);
    out->Command = dst;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pp_info), out)) {
        tt_heap_free(blk);
        return ERROR_INVALID_PARAMETER;
    }
    return NERR_Success_;
}

/* Task Scheduler 1.0 COM implementations */

static bool mstask_valid_date(WORD y, WORD m, WORD d)
{
    if (y < 1601 || y > 30827 || m < 1 || m > 12 || d < 1) return false;
    static const WORD mdays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    WORD maxd = mdays[m - 1];
    if (m == 2 && ((y % 4 == 0 && y % 100 != 0) || (y % 400 == 0))) maxd = 29;
    return d <= maxd;
}

struct FILETIME_ { DWORD dwLowDateTime, dwHighDateTime; };

static bool mstask_st_to_ft(const SYSTEMTIME_ &st, uint64_t *out)
{
    auto pSt2Ft = P2_API("kernel32", "SystemTimeToFileTime", BOOL (WINAPI *)(const SYSTEMTIME_ *, FILETIME_ *));
    FILETIME_ ft = {};
    if (!pSt2Ft || !pSt2Ft(&st, &ft)) return false;
    *out = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    return true;
}

static bool mstask_ft_to_st(uint64_t val, SYSTEMTIME_ *out)
{
    auto pFt2St = P2_API("kernel32", "FileTimeToSystemTime", BOOL (WINAPI *)(const FILETIME_ *, SYSTEMTIME_ *));
    FILETIME_ ft = { (DWORD)(val & 0xFFFFFFFFu), (DWORD)(val >> 32) };
    return pFt2St && pFt2St(&ft, out);
}

static bool mstask_trigger_next_run(const TASK_TRIGGER_ &tr, uint64_t now_ft, uint64_t *out_ft)
{
    constexpr uint64_t DAY_TICKS = 86400ull * 10000000ull;
    SYSTEMTIME_ bst = {};
    bst.wYear = tr.wBeginYear; bst.wMonth = tr.wBeginMonth; bst.wDay = tr.wBeginDay;
    bst.wHour = tr.wStartHour; bst.wMinute = tr.wStartMinute;
    uint64_t begin_ft = 0;
    if (!mstask_st_to_ft(bst, &begin_ft)) return false;
    uint64_t end_ft = UINT64_MAX;
    if (tr.rgFlags & 1u /* TASK_TRIGGER_FLAG_HAS_END_DATE */) {
        SYSTEMTIME_ est = {};
        est.wYear = tr.wEndYear; est.wMonth = tr.wEndMonth; est.wDay = tr.wEndDay;
        est.wHour = 23; est.wMinute = 59; est.wSecond = 59; est.wMilliseconds = 999;
        if (!mstask_st_to_ft(est, &end_ft)) return false;
    }
    constexpr uint64_t MAX_FT = 0x7FFFFFFFFFFFFFFFull;
    if (now_ft > MAX_FT || begin_ft > MAX_FT) return false;
    uint64_t cand = 0;
    if (tr.TriggerType == 0 /* TASK_TIME_TRIGGER_ONCE */) {
        if (begin_ft < now_ft) return false;
        cand = begin_ft;
    } else if (tr.TriggerType == 1 /* TASK_TIME_TRIGGER_DAILY */) {
        uint64_t step = (uint64_t)(tr.Type.Daily.DaysInterval ? tr.Type.Daily.DaysInterval : 1u) * DAY_TICKS;
        cand = begin_ft;
        if (cand < now_ft) {
            uint64_t diff = now_ft - cand;
            uint64_t k = (diff + step - 1) / step;
            if (k > (MAX_FT - cand) / step) return false;
            cand += k * step;
        }
    } else if (tr.TriggerType == 2 /* TASK_TIME_TRIGGER_WEEKLY */) {
        WORD mask = tr.Type.Weekly.rgfDaysOfTheWeek & 0x7Fu;
        if (!mask) return false;
        int64_t winterval = (int64_t)(tr.Type.Weekly.WeeksInterval ? tr.Type.Weekly.WeeksInterval : 1u);
        SYSTEMTIME_ bfull = {};
        if (!mstask_ft_to_st(begin_ft, &bfull)) return false;
        int64_t week0_sun = (int64_t)begin_ft - (int64_t)bfull.wDayOfWeek * (int64_t)DAY_TICKS;
        int64_t week_step = winterval * 7ll * (int64_t)DAY_TICKS;
        int64_t floor_ft = (int64_t)((now_ft > begin_ft) ? now_ft : begin_ft);
        int64_t w = (floor_ft > week0_sun) ? (int64_t)(((uint64_t)floor_ft - (uint64_t)week0_sun) / (uint64_t)week_step) : 0;
        int64_t max_off = (week0_sun > 0) ? ((int64_t)MAX_FT - week0_sun) : (int64_t)MAX_FT;
        bool found = false;
        for (int tries = 0; tries < 2 && !found; tries++, w++) {
            if (w > max_off / week_step) break;
            int64_t base = week0_sun + w * week_step;
            for (WORD dow = 0; dow < 7; dow++) {
                if (!(mask & (1u << dow))) continue;
                int64_t add = (int64_t)dow * (int64_t)DAY_TICKS;
                if (base > (int64_t)MAX_FT - add) break;
                int64_t t = base + add;
                if (t >= floor_ft && t >= 0) { cand = (uint64_t)t; found = true; break; }
            }
        }
        if (!found) return false;
    } else {
        return false;
    }
    if (cand > MAX_FT || cand > end_ft) return false;
    *out_ft = cand;
    return true;
}

struct MsTaskTriggerImpl final : tt::Com<MsTaskTriggerImpl, ITaskTrigger_> {
    ITask_ *owner_ = nullptr;
    MsTaskRecPtr rec_;
    WORD idx_ = 0;
    MsTaskTriggerImpl(ITask_ *owner, MsTaskRecPtr r, WORD i)
        : owner_(owner), rec_(std::move(r)), idx_(i)
    {
        if (owner_) owner_->AddRef();
        mstask_dll_refs++;
    }
    ~MsTaskTriggerImpl()
    {
        if (owner_) owner_->Release();
        mstask_dll_refs--;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { return qi(iid, out, { &IID_ITaskTrigger_ }); }

    HRESULT WINAPI SetTrigger(const TASK_TRIGGER_ *t) override
    {
        TASK_TRIGGER_ clean{};
        if (!t || !tt_probe_peek_copy(&clean, t, sizeof(clean))) return E_INVALIDARG;
        if (clean.cbTriggerSize != sizeof(clean)) return E_INVALIDARG;
        if (!mstask_valid_date(clean.wBeginYear, clean.wBeginMonth, clean.wBeginDay)) return E_INVALIDARG;
        if ((clean.rgFlags & 1u /* TASK_TRIGGER_FLAG_HAS_END_DATE */) &&
            !mstask_valid_date(clean.wEndYear, clean.wEndMonth, clean.wEndDay))
            return E_INVALIDARG;
        if (clean.wStartHour > 23 || clean.wStartMinute > 59) return E_INVALIDARG;
        if (clean.MinutesInterval > 0 && clean.MinutesInterval >= clean.MinutesDuration) return E_INVALIDARG;
        clean.Reserved1 = 0;
        clean.Reserved2 = 0;
        clean.wRandomMinutesInterval = 0;
        tt::SysvScopedLock l(mstask_lock);
        if (idx_ >= rec_->triggers.size()) return E_FAIL;
        rec_->triggers[idx_] = clean;
        rec_->dirty = true;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetTrigger(TASK_TRIGGER_ *t) override
    {
        if (!t) return E_INVALIDARG;
        TASK_TRIGGER_ out;
        if (!tt_mem_writable(t, sizeof(*t)) || !tt_probe_peek_copy(&out, t, sizeof(out))) return E_INVALIDARG;
        TASK_TRIGGER_ src{};
        {
            tt::ScopedLock l(mstask_lock);
            if (idx_ >= rec_->triggers.size()) return E_FAIL;
            src = rec_->triggers[idx_];
        }
        out.cbTriggerSize = sizeof(*t);
        out.Reserved1 = 0;
        out.wBeginYear = src.wBeginYear;
        out.wBeginMonth = src.wBeginMonth;
        out.wBeginDay = src.wBeginDay;
        out.wEndYear = src.wEndYear;
        out.wEndMonth = src.wEndMonth;
        out.wEndDay = src.wEndDay;
        out.wStartHour = src.wStartHour;
        out.wStartMinute = src.wStartMinute;
        out.MinutesDuration = src.MinutesDuration;
        out.MinutesInterval = src.MinutesInterval;
        out.rgFlags = src.rgFlags;
        out.TriggerType = src.TriggerType;
        switch (src.TriggerType) {
        case 1: out.Type.Daily = src.Type.Daily; break;
        case 2: out.Type.Weekly = src.Type.Weekly; break;
        case 3: out.Type.MonthlyDate = src.Type.MonthlyDate; break;
        case 4: out.Type.MonthlyDOW = src.Type.MonthlyDOW; break;
        default: break; /* ONCE and event triggers leave Type union untouched on Windows */
        }
        out.Reserved2 = 0;
        out.wRandomMinutesInterval = 0;
        return tt_probe_poke_copy(t, &out, sizeof(out)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetTriggerString(WCHAR **pp) override
    {
        if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
        TASK_TRIGGER_ t = {};
        {
            tt::SysvScopedLock l(mstask_lock);
            if (idx_ >= rec_->triggers.size()) return E_INVALIDARG;
            t = rec_->triggers[idx_];
        }
        char buf[128];
        snprintf(buf, sizeof buf, "At %02u:%02u starting %04u-%02u-%02u",
                 (unsigned)t.wStartHour, (unsigned)t.wStartMinute,
                 (unsigned)t.wBeginYear, (unsigned)t.wBeginMonth, (unsigned)t.wBeginDay);
        WCHAR *res = co_dup_u16(u8_to_u16(buf));
        if (!res) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(pp, &res, sizeof(res))) { tt_CoTaskMemFree(res); return E_POINTER; }
        return S_OK;
    }
};

struct MsEnumWorkItemsImpl final : tt::Com<MsEnumWorkItemsImpl, IEnumWorkItems_> {
    std::vector<u16str> names_;
    size_t pos_ = 0;
    explicit MsEnumWorkItemsImpl(std::vector<u16str> n) : names_(std::move(n)) { mstask_dll_refs++; }
    ~MsEnumWorkItemsImpl() { mstask_dll_refs--; }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { return qi(iid, out, { &IID_IEnumWorkItems_ }); }

    HRESULT WINAPI Next(ULONG celt, WCHAR ***rg, ULONG *fetched) override
    {
        if (celt == 0) return E_INVALIDARG;
        if (!rg || !tt_mem_writable(rg, sizeof(void *))) return E_INVALIDARG;
        if (celt > 1 && !fetched) return E_INVALIDARG;
        if (fetched && !tt_mem_writable(fetched, sizeof(ULONG))) return E_INVALIDARG;
        if (!tt::com_clear(rg)) return E_INVALIDARG;
        if (fetched && !tt::com_poke_u32_ms(fetched, 0u)) return E_INVALIDARG;
        size_t avail = (pos_ < names_.size()) ? (names_.size() - pos_) : 0;
        size_t take = std::min<size_t>(avail, celt);
        if (take == 0) return S_FALSE;
        size_t arr_bytes = 0;
        if (!tt::checked_mul(take, sizeof(WCHAR *), &arr_bytes)) return E_OUTOFMEMORY;
        WCHAR **arr = (WCHAR **)tt_CoTaskMemAlloc(arr_bytes);
        if (!arr) return E_OUTOFMEMORY;
        memset(arr, 0, arr_bytes);
        auto free_arr = [&](size_t n) {
            for (size_t j = 0; j < n; j++) tt_CoTaskMemFree(arr[j]);
            tt_CoTaskMemFree(arr);
        };
        for (size_t i = 0; i < take; i++) {
            arr[i] = co_dup_u16(names_[pos_ + i] + u".job");
            if (!arr[i]) {
                free_arr(i);
                return E_OUTOFMEMORY;
            }
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(rg), arr)) {
            free_arr(take);
            return E_POINTER;
        }
        if (fetched && !tt::com_poke_u32_ms(fetched, (ULONG)take)) {
            (void)tt::com_clear(rg);
            free_arr(take);
            return E_POINTER;
        }
        pos_ += take;
        return (take == celt) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        size_t avail = (pos_ < names_.size()) ? (names_.size() - pos_) : 0;
        if (celt > avail) { pos_ = names_.size(); return S_FALSE; }
        pos_ += celt;
        return S_OK;
    }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumWorkItems_ **pp) override
    {
        if (!tt::com_clear(pp)) return E_POINTER;
        std::vector<u16str> copy;
        if (!try_copy_u16_vec(copy, names_)) return E_OUTOFMEMORY;
        auto *c = new (std::nothrow) MsEnumWorkItemsImpl(std::move(copy));
        if (!c) return E_OUTOFMEMORY;
        c->pos_ = pos_;
        return tt::com_publish_owned(pp, c);
    }
};

TT_GUID(IID_TT_MsTaskInternal_, 0x7a441a01, 0x9931, 0x4410, 0x81, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88);

struct MsTaskImpl final : tt::Com<MsTaskImpl, ITask_> {
    struct PersistFileTearOff final : IPersistFile_ {
        MsTaskImpl *owner_;
        explicit PersistFileTearOff(MsTaskImpl *o) : owner_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetClassID(GUID *pclsid) override
        {
            if (!pclsid || !tt_probe_poke_copy(pclsid, &CLSID_CTask_, sizeof(GUID))) return E_POINTER;
            return S_OK;
        }
        HRESULT WINAPI IsDirty() override
        {
            tt::ScopedLock l(mstask_lock);
            return owner_->rec_->dirty ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Load(const WCHAR *pszFileName, DWORD) override
        {
            u16str w;
            if (!probe_wstr(pszFileName, w) || w.empty()) return E_INVALIDARG;
            if (!mstask_file_exists(w)) return (HRESULT)0x80070002u /* ERROR_FILE_NOT_FOUND */;
            tt::SysvScopedLock l(mstask_lock);
            owner_->rec_->cur_file = std::move(w);
            owner_->rec_->dirty = false;
            owner_->rec_->saved = true;
            return S_OK;
        }
        HRESULT WINAPI Save(const WCHAR *pszFileName, BOOL fRemember) override
        {
            u16str target, key;
            if (pszFileName) {
                if (!probe_wstr(pszFileName, target) || target.empty()) return E_INVALIDARG;
                if (mstask_file_exists(target)) return (HRESULT)0x80070050u /* ERROR_FILE_EXISTS */;
                if (!mstask_write_job_file(target)) return E_FAIL;
                if (fRemember) {
                    tt::SysvScopedLock l(mstask_lock);
                    if (!try_mstask_canonical_name(owner_->rec_->name, key)) return E_OUTOFMEMORY;
                    if (!key.empty()) {
                        auto sit = mstask_store.find(key);
                        if (sit == mstask_store.end()) {
                            if (!tt::try_alloc_probe(sizeof(decltype(mstask_store)::value_type) + 64u))
                                return E_OUTOFMEMORY;
                            mstask_store.emplace(std::move(key), owner_->rec_);
                        } else {
                            sit->second = owner_->rec_;
                        }
                    }
                    owner_->rec_->cur_file = std::move(target);
                    owner_->rec_->dirty = false;
                    owner_->rec_->saved = true;
                }
                return S_OK;
            }
            {
                tt::SysvScopedLock l(mstask_lock);
                if (!try_assign_u16(target, owner_->rec_->cur_file) ||
                    !try_mstask_canonical_name(owner_->rec_->name, key))
                    return E_OUTOFMEMORY;
            }
            if (target.empty()) return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
            if (!mstask_write_job_file(target)) return E_FAIL;
            tt::SysvScopedLock l(mstask_lock);
            if (!key.empty()) {
                auto sit = mstask_store.find(key);
                if (sit == mstask_store.end()) {
                    if (!tt::try_alloc_probe(sizeof(decltype(mstask_store)::value_type) + 64u))
                        return E_OUTOFMEMORY;
                    mstask_store.emplace(std::move(key), owner_->rec_);
                } else {
                    sit->second = owner_->rec_;
                }
            }
            owner_->rec_->dirty = false;
            owner_->rec_->saved = true;
            return S_OK;
        }
        HRESULT WINAPI SaveCompleted(const WCHAR *) override { return S_OK; }
        HRESULT WINAPI GetCurFile(WCHAR **ppszFileName) override
        {
            if (!tt_probe_out_ptr((void **)ppszFileName)) return E_POINTER;
            u16str f;
            {
                tt::SysvScopedLock l(mstask_lock);
                if (!try_assign_u16(f, owner_->rec_->cur_file)) return E_OUTOFMEMORY;
            }
            WCHAR *res = co_dup_u16(f);
            if (!res) return E_OUTOFMEMORY;
            if (!tt_probe_poke_copy(ppszFileName, &res, sizeof(res))) { tt_CoTaskMemFree(res); return E_POINTER; }
            return S_OK;
        }
    };

    static pthread_mutex_t &live_lock()
    {
        static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
        return m;
    }
    static inline std::unordered_set<void *> *s_live_set_ = nullptr;
    static WINAPI __attribute__((noinline, cold)) std::unordered_set<void *> *live_set_init_slow()
    {
        using Set = std::unordered_set<void *>;
        alignas(Set) static unsigned char buf[sizeof(Set)];
        static Set *s = new (buf) Set();
        __atomic_store_n(&s_live_set_, s, __ATOMIC_RELEASE);
        return s;
    }
    static inline std::unordered_set<void *> &live_set()
    {
        auto *p = __atomic_load_n(&s_live_set_, __ATOMIC_ACQUIRE);
        return __builtin_expect(p != nullptr, 1) ? *p : *live_set_init_slow();
    }

    LONG live_refs_ = 1;
    MsTaskRecPtr rec_;
    PersistFileTearOff pf_{ this };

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
    static MsTaskImpl *try_acquire(IScheduledWorkItem_ *item)
    {
        if (!item) return nullptr;
        tt::SysvScopedLock l(live_lock());
        auto &s = live_set();
        if (s.find(static_cast<void *>(item)) == s.end()) return nullptr;
        auto *ti = static_cast<MsTaskImpl *>(item);
        return ti->try_addref() ? ti : nullptr;
    }

    explicit MsTaskImpl(MsTaskRecPtr r) : rec_(std::move(r))
    {
        mstask_dll_refs++;
        tt::SysvScopedLock l(live_lock());
        auto &ls = live_set();
        if (tt::try_hash_insert_probe(ls))
            ls.insert(static_cast<void *>(static_cast<IScheduledWorkItem_ *>(this)));
    }
    ~MsTaskImpl()
    {
        {
            tt::SysvScopedLock l(live_lock());
            live_set().erase(static_cast<void *>(static_cast<IScheduledWorkItem_ *>(this)));
        }
        mstask_dll_refs--;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (g == IID_IPersist_ || g == IID_IPersistFile_) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IPersistFile_ *>(&pf_), static_cast<ITask_ *>(this));
        }
        if (g == IID_IUnknown || g == IID_ITask_ || g == IID_IScheduledWorkItem_ || g == IID_TT_MsTaskInternal_) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<ITask_ *>(this), static_cast<ITask_ *>(this));
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI CreateTrigger(WORD *pidx, ITaskTrigger_ **pp) override
    {
        if (!pidx || !pp || !tt_mem_writable(pidx, sizeof(WORD)) || !tt_mem_writable(pp, sizeof(void *)) ||
            !tt_probe_poke_u16(pidx, 0u) || !zero_out(pp))
            return E_INVALIDARG;
        SYSTEMTIME_ now = {};
        if (auto pGlt = P2_API("kernel32", "GetLocalTime", void (WINAPI *)(SYSTEMTIME_ *)))
            pGlt(&now);
        TASK_TRIGGER_ def = {};
        def.cbTriggerSize = sizeof(def);
        def.wBeginYear = now.wYear;
        def.wBeginMonth = now.wMonth;
        def.wBeginDay = now.wDay;
        def.wStartHour = now.wHour;
        def.wStartMinute = now.wMinute;
        def.rgFlags = 4u /* TASK_TRIGGER_FLAG_DISABLED */;
        def.TriggerType = 1u /* TASK_TIME_TRIGGER_DAILY */;
        def.Type.Daily.DaysInterval = 1;
        WORD idx = 0;
        MsTaskTriggerImpl *tr = nullptr;
        {
            tt::SysvScopedLock l(mstask_lock);
            if (rec_->triggers.size() >= 65535) return E_OUTOFMEMORY;
            idx = (WORD)rec_->triggers.size();
            if (!tt::try_vec_grow(rec_->triggers, rec_->triggers.size() + 1u)) return E_OUTOFMEMORY;
            tr = new (std::nothrow) MsTaskTriggerImpl(this, rec_, idx);
            if (!tr) return E_OUTOFMEMORY;
            rec_->triggers.push_back(def);
            rec_->dirty = true;
        }
        if (!tt_probe_poke_u16(pidx, idx) || !tt::com_poke_ptr_ms(reinterpret_cast<void **>(pp), static_cast<ITaskTrigger_ *>(tr))) {
            (void)tt_probe_poke_u16(pidx, 0u);
            {
                tt::SysvScopedLock l(mstask_lock);
                if (rec_->triggers.size() == (size_t)idx + 1u) rec_->triggers.pop_back();
            }
            tr->Release();
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI DeleteTrigger(WORD idx) override
    {
        tt::SysvScopedLock l(mstask_lock);
        if (idx >= rec_->triggers.size()) return (HRESULT)0x80041309u /* SCHED_E_TRIGGER_NOT_FOUND */;
        rec_->triggers.erase(rec_->triggers.begin() + idx);
        rec_->dirty = true;
        return S_OK;
    }
    HRESULT WINAPI GetTriggerCount(WORD *cnt) override
    {
        if (!cnt || !tt_mem_writable(cnt, sizeof(WORD))) return E_INVALIDARG;
        WORD n = 0;
        { tt::ScopedLock l(mstask_lock); n = (WORD)rec_->triggers.size(); }
        return tt_probe_poke_u16(cnt, n) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetTrigger(WORD idx, ITaskTrigger_ **pp) override
    {
        if (!pp || !zero_out(pp)) return E_INVALIDARG;
        {
            tt::SysvScopedLock l(mstask_lock);
            if (idx >= rec_->triggers.size()) return (HRESULT)0x80041309u /* SCHED_E_TRIGGER_NOT_FOUND */;
        }
        return tt::com_publish_owned(pp, new (std::nothrow) MsTaskTriggerImpl(this, rec_, idx));
    }
    HRESULT WINAPI GetTriggerString(WORD idx, WCHAR **pp) override
    {
        ITaskTrigger_ *tr = nullptr;
        HRESULT hr = GetTrigger(idx, &tr);
        if (failed_hr(hr)) return hr;
        hr = tr->GetTriggerString(pp);
        tr->Release();
        return hr;
    }
    HRESULT WINAPI GetRunTimes(const SYSTEMTIME_ *, const SYSTEMTIME_ *, WORD *cnt, SYSTEMTIME_ **times) override
    {
        if (!cnt || !times || !tt_mem_writable(cnt, sizeof(WORD)) || !tt_mem_writable(times, sizeof(void *)) ||
            !tt_probe_poke_u16(cnt, 0u) || !tt::com_clear(times))
            return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI GetNextRunTime(SYSTEMTIME_ *st) override
    {
        static const SYSTEMTIME_ kZeroSt{};
        if (!st || !tt_probe_poke_copy(st, &kZeroSt, sizeof(kZeroSt))) return E_INVALIDARG;
        DWORD flags = 0;
        std::vector<TASK_TRIGGER_> trigs;
        {
            tt::SysvScopedLock l(mstask_lock);
            flags = rec_->flags;
            if (!tt::try_vec_grow(trigs, rec_->triggers.size())) return E_OUTOFMEMORY;
            trigs.assign(rec_->triggers.begin(), rec_->triggers.end());
        }
        if (flags & 0x0004u /* TASK_FLAG_DISABLED */)
            return (HRESULT)0x00041302u /* SCHED_S_TASK_DISABLED */;
        SYSTEMTIME_ now_st = {};
        if (auto pGlt = P2_API("kernel32", "GetLocalTime", void (WINAPI *)(SYSTEMTIME_ *)))
            pGlt(&now_st);
        uint64_t now_ft = 0;
        if (!mstask_st_to_ft(now_st, &now_ft))
            return (HRESULT)0x00041307u /* SCHED_S_TASK_NO_VALID_TRIGGERS */;
        bool has_event = false;
        bool has_best = false;
        uint64_t best_ft = UINT64_MAX;
        for (const auto &tr : trigs) {
            if (tr.rgFlags & 4u /* TASK_TRIGGER_FLAG_DISABLED */) continue;
            if (tr.TriggerType >= 5u && tr.TriggerType <= 7u) {
                has_event = true;
                continue;
            }
            uint64_t cand = 0;
            if (mstask_trigger_next_run(tr, now_ft, &cand)) {
                if (!has_best || cand < best_ft) { has_best = true; best_ft = cand; }
            }
        }
        if (has_best) {
            SYSTEMTIME_ out{};
            if (best_ft <= 0x7FFFFFFFFFFFFFFFull && mstask_ft_to_st(best_ft, &out))
                return tt_probe_poke_copy(st, &out, sizeof(out)) ? S_OK : E_INVALIDARG;
        }
        if (has_event) return (HRESULT)0x00041308u /* SCHED_S_EVENT_TRIGGER */;
        return (HRESULT)0x00041307u /* SCHED_S_TASK_NO_VALID_TRIGGERS */;
    }
    HRESULT WINAPI SetIdleWait(WORD idle, WORD dl) override
    { tt::ScopedLock l(mstask_lock); rec_->idle_mins = idle; rec_->idle_deadline = dl; rec_->dirty = true; return S_OK; }
    HRESULT WINAPI GetIdleWait(WORD *idle, WORD *dl) override
    {
        if (!idle || !dl || !tt_mem_writable(idle, sizeof(WORD)) || !tt_mem_writable(dl, sizeof(WORD))) return E_INVALIDARG;
        WORD mins = 0, deadline = 0;
        { tt::ScopedLock l(mstask_lock); mins = rec_->idle_mins; deadline = rec_->idle_deadline; }
        return (tt_probe_poke_u16(idle, mins) && tt_probe_poke_u16(dl, deadline)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI Run() override
    {
        tt::ScopedLock l(mstask_lock);
        if (!rec_->saved || rec_->triggers.empty() || rec_->app_name.empty())
            return (HRESULT)0x8004130Au /* SCHED_E_TASK_NOT_READY */;
        return S_OK;
    }
    HRESULT WINAPI Terminate() override { return (HRESULT)0x8004130Bu /* SCHED_E_TASK_NOT_RUNNING */; }
    HRESULT WINAPI EditWorkItem(void *, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI GetMostRecentRunTime(SYSTEMTIME_ *st) override
    {
        static const SYSTEMTIME_ kZeroSt{};
        if (!st || !tt_probe_poke_copy(st, &kZeroSt, sizeof(kZeroSt))) return E_INVALIDARG;
        return (HRESULT)0x00041303u;
    }
    HRESULT WINAPI GetStatus(HRESULT *phr) override
    {
        if (!phr || !tt_mem_writable(phr, sizeof(HRESULT))) return E_INVALIDARG;
        HRESULT st = 0;
        {
            tt::ScopedLock l(mstask_lock);
            st = (rec_->saved && !rec_->triggers.empty() && !rec_->app_name.empty())
                     ? (HRESULT)0x00041303u /* SCHED_S_TASK_HAS_NOT_RUN */
                     : (HRESULT)0x00041305u /* SCHED_S_TASK_NOT_SCHEDULED */;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(phr), static_cast<uint32_t>(st)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetExitCode(DWORD *code) override
    {
        if (!code || !tt_mem_writable(code, sizeof(DWORD))) return E_INVALIDARG;
        DWORD ec = 0;
        { tt::ScopedLock l(mstask_lock); ec = rec_->exit_code; }
        return tt::com_poke_u32_ms(code, ec) ? (HRESULT)0x00041303u /* SCHED_S_TASK_HAS_NOT_RUN */ : E_INVALIDARG;
    }
    HRESULT WINAPI SetComment(const WCHAR *s) override
    { u16str w; if (s && !probe_wstr(s, w)) return E_INVALIDARG; tt::SysvScopedLock l(mstask_lock); rec_->comment = std::move(w); rec_->dirty = true; return S_OK; }
    HRESULT WINAPI GetComment(WCHAR **pp) override
    {
        if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
        u16str s;
        { tt::SysvScopedLock l(mstask_lock); if (!try_assign_u16(s, rec_->comment)) return E_OUTOFMEMORY; }
        WCHAR *res = co_dup_u16(s);
        if (!res) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(pp, &res, sizeof(res))) { tt_CoTaskMemFree(res); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI SetCreator(const WCHAR *s) override
    { u16str w; if (s && !probe_wstr(s, w)) return E_INVALIDARG; tt::SysvScopedLock l(mstask_lock); rec_->creator = std::move(w); rec_->dirty = true; return S_OK; }
    HRESULT WINAPI GetCreator(WCHAR **pp) override
    {
        if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
        u16str s;
        { tt::SysvScopedLock l(mstask_lock); if (!try_assign_u16(s, rec_->creator)) return E_OUTOFMEMORY; }
        WCHAR *res = co_dup_u16(s);
        if (!res) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(pp, &res, sizeof(res))) { tt_CoTaskMemFree(res); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI SetWorkItemData(WORD cb, const BYTE *data) override
    {
        if (cb == 0 && data != nullptr) return E_INVALIDARG;
        std::vector<BYTE> tmp;
        if (cb) {
            if (!data) return E_INVALIDARG;
            if (!tt::try_vec_grow(tmp, cb)) return E_OUTOFMEMORY;
            tmp.resize(cb);
            if (!tt_probe_peek_copy(tmp.data(), data, cb)) return E_INVALIDARG;
        }
        tt::SysvScopedLock l(mstask_lock);
        rec_->work_item_data = std::move(tmp);
        rec_->dirty = true;
        return S_OK;
    }
    HRESULT WINAPI GetWorkItemData(WORD *pcb, BYTE **pp) override
    {
        WORD z_cb = 0;
        BYTE *z_p = nullptr;
        if (!pcb || !pp || !tt_mem_writable(pcb, sizeof(WORD)) || !tt_probe_out_ptr((void **)pp)) return E_INVALIDARG;
        if (!tt_probe_poke_copy(pcb, &z_cb, sizeof(z_cb))) return E_INVALIDARG;
        std::vector<BYTE> data;
        {
            tt::SysvScopedLock l(mstask_lock);
            if (!tt::try_vec_grow(data, rec_->work_item_data.size())) return E_OUTOFMEMORY;
            data.assign(rec_->work_item_data.begin(), rec_->work_item_data.end());
        }
        WORD sz = (WORD)data.size();
        if (data.empty()) {
            return (tt_probe_poke_copy(pcb, &sz, sizeof(sz)) && tt_probe_poke_copy(pp, &z_p, sizeof(z_p))) ? S_OK : E_INVALIDARG;
        }
        BYTE *b = (BYTE *)tt_CoTaskMemAlloc(data.size());
        if (!b) return E_OUTOFMEMORY;
        memcpy(b, data.data(), data.size());
        if (!tt_probe_poke_u16(pcb, sz)) {
            tt_CoTaskMemFree(b);
            return E_INVALIDARG;
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pp), b)) {
            (void)tt_probe_poke_u16(pcb, 0u);
            tt_CoTaskMemFree(b);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI SetErrorRetryCount(WORD n) override { (void)n; return E_NOTIMPL; }
    HRESULT WINAPI GetErrorRetryCount(WORD *n) override { if (!n || !tt_mem_writable(n, sizeof(WORD))) return E_INVALIDARG; return E_NOTIMPL; }
    HRESULT WINAPI SetErrorRetryInterval(WORD n) override { (void)n; return E_NOTIMPL; }
    HRESULT WINAPI GetErrorRetryInterval(WORD *n) override { if (!n || !tt_mem_writable(n, sizeof(WORD))) return E_INVALIDARG; return E_NOTIMPL; }
    HRESULT WINAPI SetFlags(DWORD f) override { tt::ScopedLock l(mstask_lock); rec_->flags = f & 0x7FFFu; rec_->dirty = true; return S_OK; }
    HRESULT WINAPI GetFlags(DWORD *f) override { if (!f) return E_INVALIDARG; DWORD v = 0; { tt::SysvScopedLock l(mstask_lock); v = rec_->flags; } return tt_probe_poke_copy(f, &v, sizeof(v)) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetAccountInformation(const WCHAR *acct, const WCHAR *pwd) override
    { (void)pwd; u16str w; if (acct && !probe_wstr(acct, w)) return E_INVALIDARG; tt::SysvScopedLock l(mstask_lock); rec_->account = std::move(w); rec_->has_account = true; rec_->dirty = true; return S_OK; }
    HRESULT WINAPI GetAccountInformation(WCHAR **pp) override
    {
        if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
        u16str acct;
        {
            tt::SysvScopedLock l(mstask_lock);
            if (!rec_->has_account) return (HRESULT)0x80070002u /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */;
            if (!try_assign_u16(acct, rec_->account)) return E_OUTOFMEMORY;
        }
        WCHAR *res = co_dup_u16(acct);
        if (!res) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(pp, &res, sizeof(res))) { tt_CoTaskMemFree(res); return E_POINTER; }
        return S_OK;
    }

    HRESULT WINAPI SetApplicationName(const WCHAR *s) override
    {
        u16str w;
        if (s && !probe_wstr(s, w)) return E_INVALIDARG;
        if (!w.empty()) {
            auto pSp = P2_API("kernel32", "SearchPathW", DWORD (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, WCHAR *, WCHAR **));
            if (pSp) {
                WCHAR sbo[1024];
                DWORD n = pSp(nullptr, (const WCHAR *)w.c_str(), (const WCHAR *)u".exe", 1024, sbo, nullptr);
                if (n > 0 && n < 1024) {
                    if (!tt::try_str_reset_resize(w, n)) return E_OUTOFMEMORY;
                    memcpy(&w[0], sbo, (size_t)n * sizeof(WCHAR));
                } else if (n >= 1024) {
                    DWORD cap = n;
                    for (int tries = 0; tries < 4; tries++) {
                        size_t bytes = 0;
                        if (!tt::checked_mul((size_t)cap, sizeof(WCHAR), &bytes) || !tt::can_alloc_hw(bytes))
                            return E_OUTOFMEMORY;
                        std::unique_ptr<WCHAR[]> dyn(new (std::nothrow) WCHAR[cap]);
                        if (!dyn) return E_OUTOFMEMORY;
                        DWORD got = pSp(nullptr, (const WCHAR *)w.c_str(), (const WCHAR *)u".exe", cap, dyn.get(), nullptr);
                        if (got == 0) break;
                        if (got < cap) {
                            if (!tt::try_str_reset_resize(w, got)) return E_OUTOFMEMORY;
                            memcpy(&w[0], dyn.get(), (size_t)got * sizeof(WCHAR));
                            break;
                        }
                        cap = got;
                    }
                }
            }
        }
        tt::SysvScopedLock l(mstask_lock);
        rec_->app_name = std::move(w);
        rec_->dirty = true;
        return S_OK;
    }
    HRESULT WINAPI GetApplicationName(WCHAR **pp) override
    {
        if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
        u16str s;
        { tt::SysvScopedLock l(mstask_lock); if (!try_assign_u16(s, rec_->app_name)) return E_OUTOFMEMORY; }
        WCHAR *res = co_dup_u16(s);
        if (!res) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(pp, &res, sizeof(res))) { tt_CoTaskMemFree(res); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI SetParameters(const WCHAR *s) override
    { u16str w; if (s && !probe_wstr(s, w)) return E_INVALIDARG; tt::SysvScopedLock l(mstask_lock); rec_->params = std::move(w); rec_->dirty = true; return S_OK; }
    HRESULT WINAPI GetParameters(WCHAR **pp) override
    {
        if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
        u16str s;
        { tt::SysvScopedLock l(mstask_lock); if (!try_assign_u16(s, rec_->params)) return E_OUTOFMEMORY; }
        WCHAR *res = co_dup_u16(s);
        if (!res) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(pp, &res, sizeof(res))) { tt_CoTaskMemFree(res); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI SetWorkingDirectory(const WCHAR *s) override
    { u16str w; if (s && !probe_wstr(s, w)) return E_INVALIDARG; tt::SysvScopedLock l(mstask_lock); rec_->work_dir = std::move(w); rec_->dirty = true; return S_OK; }
    HRESULT WINAPI GetWorkingDirectory(WCHAR **pp) override
    {
        if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
        u16str s;
        { tt::SysvScopedLock l(mstask_lock); if (!try_assign_u16(s, rec_->work_dir)) return E_OUTOFMEMORY; }
        WCHAR *res = co_dup_u16(s);
        if (!res) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(pp, &res, sizeof(res))) { tt_CoTaskMemFree(res); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI SetPriority(DWORD p) override { tt::ScopedLock l(mstask_lock); rec_->priority = p; rec_->dirty = true; return S_OK; }
    HRESULT WINAPI GetPriority(DWORD *p) override { if (!p || !tt_mem_writable(p, sizeof(DWORD))) return E_INVALIDARG; DWORD v = 0; { tt::ScopedLock l(mstask_lock); v = rec_->priority; } return tt::com_poke_u32_ms(p, v) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetTaskFlags(DWORD f) override { tt::ScopedLock l(mstask_lock); rec_->task_flags = f; rec_->dirty = true; return S_OK; }
    HRESULT WINAPI GetTaskFlags(DWORD *f) override { if (!f || !tt_mem_writable(f, sizeof(DWORD))) return E_INVALIDARG; DWORD v = 0; { tt::ScopedLock l(mstask_lock); v = rec_->task_flags; } return tt::com_poke_u32_ms(f, v) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetMaxRunTime(DWORD ms) override { tt::ScopedLock l(mstask_lock); rec_->max_run_time = ms; rec_->dirty = true; return S_OK; }
    HRESULT WINAPI GetMaxRunTime(DWORD *ms) override { if (!ms || !tt_mem_writable(ms, sizeof(DWORD))) return E_INVALIDARG; DWORD v = 0; { tt::ScopedLock l(mstask_lock); v = rec_->max_run_time; } return tt::com_poke_u32_ms(ms, v) ? S_OK : E_INVALIDARG; }
};

struct MsTaskSchedulerImpl final : tt::Com<MsTaskSchedulerImpl, ITaskScheduler_> {
    u16str computer_;
    MsTaskSchedulerImpl() { mstask_dll_refs++; }
    ~MsTaskSchedulerImpl() { mstask_dll_refs--; }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { return qi(iid, out, { &IID_ITaskScheduler_ }); }

    HRESULT WINAPI SetTargetComputer(const WCHAR *comp) override
    {
        if (!comp) {
            tt::SysvScopedLock l(mstask_lock);
            computer_.clear();
            return S_OK;
        }
        u16str w;
        if (!probe_wstr(comp, w)) return E_INVALIDARG;
        if (!is_local_server_name_u16(w)) return (HRESULT)0x80070035u /* ERROR_BAD_NETPATH */;
        tt::SysvScopedLock l(mstask_lock);
        computer_ = std::move(w);
        return S_OK;
    }
    HRESULT WINAPI GetTargetComputer(WCHAR **pp) override
    {
        if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
        u16str name;
        {
            tt::SysvScopedLock l(mstask_lock);
            if (!try_assign_u16(name, computer_)) return E_OUTOFMEMORY;
        }
        if (name.empty()) {
            WCHAR comp[256] = {};
            DWORD clen = 256;
            auto pGcn = P2_API("kernel32", "GetComputerNameW", BOOL (WINAPI *)(WCHAR *, DWORD *));
            if (pGcn && pGcn(comp, &clen)) name = u"\\\\" + u16str((const char16_t *)comp, clen);
            else name = u"\\\\LOCALHOST";
        }
        WCHAR *res = co_dup_u16(name);
        if (!res) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(pp, &res, sizeof(res))) { tt_CoTaskMemFree(res); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI Enum(IEnumWorkItems_ **pp) override
    {
        if (!tt::com_clear(pp)) return E_INVALIDARG;
        struct SnapEntry { u16str key, name, cur_file; };
        std::vector<SnapEntry> snap;
        {
            tt::SysvScopedLock l(mstask_lock);
            if (!tt::try_vec_grow(snap, mstask_store.size())) return E_OUTOFMEMORY;
            for (const auto &kv : mstask_store) {
                SnapEntry se;
                if (!try_assign_u16(se.key, kv.first) ||
                    !try_assign_u16(se.name, kv.second->name) ||
                    !try_assign_u16(se.cur_file, kv.second->cur_file))
                    return E_OUTOFMEMORY;
                snap.push_back(std::move(se));
            }
        }
        std::vector<u16str> names, stale;
        for (const auto &e : snap) {
            if (!e.cur_file.empty() && !mstask_file_exists(e.cur_file)) stale.push_back(e.key);
            else names.push_back(e.name);
        }
        if (!stale.empty()) {
            tt::SysvScopedLock l(mstask_lock);
            for (const auto &k : stale) mstask_store.erase(k);
        }
        return tt::com_publish_owned(pp, new (std::nothrow) MsEnumWorkItemsImpl(std::move(names)));
    }
    HRESULT WINAPI Activate(const WCHAR *name, const GUID &riid, tt::IUnknown **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_INVALIDARG;
        u16str w;
        if (!probe_wstr(name, w) || !mstask_valid_name(w)) return E_INVALIDARG;
        u16str key = mstask_canonical_name(w);
        u16str path = mstask_job_path(w);
        if (!mstask_file_exists(path)) {
            tt::SysvScopedLock l(mstask_lock);
            mstask_store.erase(key);
            return (HRESULT)0x80070002u /* ERROR_FILE_NOT_FOUND */;
        }
        u16str stripped = mstask_strip_job_ext(w);
        MsTaskRecPtr rec;
        {
            tt::SysvScopedLock l(mstask_lock);
            auto it = mstask_store.find(key);
            if (it != mstask_store.end()) {
                rec = it->second;
            } else {
                rec.reset(new (std::nothrow) MsTaskRecord());
                if (rec) {
                    rec->name = std::move(stripped);
                    rec->cur_file = std::move(path);
                    rec->saved = true;
                    if (tt::try_alloc_probe(sizeof(decltype(mstask_store)::value_type) + 64u))
                        mstask_store.emplace(std::move(key), rec);
                    else
                        rec.reset();
                }
            }
        }
        if (!rec) { (void)tt::com_clear(pp); return E_OUTOFMEMORY; }
        auto *t = new (std::nothrow) MsTaskImpl(std::move(rec));
        if (!t) { (void)tt::com_clear(pp); return E_OUTOFMEMORY; }
        HRESULT hr = t->QueryInterface(riid, (void **)pp);
        t->Release();
        return hr;
    }
    HRESULT WINAPI Delete(const WCHAR *name) override
    {
        u16str w;
        if (!probe_wstr(name, w) || !mstask_valid_name(w)) return E_INVALIDARG;
        u16str key = mstask_canonical_name(w);
        u16str path = mstask_job_path(w);
        bool had_mem = false;
        {
            tt::SysvScopedLock l(mstask_lock);
            auto it = mstask_store.find(key);
            if (it != mstask_store.end()) {
                mstask_store.erase(it);
                had_mem = true;
            }
        }
        bool had_disk = mstask_delete_job_file(path);
        if (!had_mem && !had_disk) return (HRESULT)0x80070002u /* ERROR_FILE_NOT_FOUND */;
        return S_OK;
    }
    HRESULT WINAPI NewWorkItem(const WCHAR *name, const GUID &rclsid, const GUID &riid, tt::IUnknown **pp) override
    {
        if (!tt::com_clear(pp)) return E_INVALIDARG;
        u16str w;
        if (!probe_wstr(name, w) || !mstask_valid_name(w)) return E_INVALIDARG;
        GUID clsid{};
        if (!tt_probe_read_guid(tt_refiid_ptr(rclsid), &clsid)) return E_INVALIDARG;
        if (!(clsid == CLSID_CTask_)) return (HRESULT)0x80040111u /* CLASS_E_CLASSNOTAVAILABLE */;
        u16str key = mstask_canonical_name(w);
        u16str path = mstask_job_path(w);
        if (mstask_file_exists(path)) return (HRESULT)0x80070050u /* ERROR_FILE_EXISTS */;
        {
            tt::SysvScopedLock l(mstask_lock);
            mstask_store.erase(key);
        }
        MsTaskRecPtr rec(new (std::nothrow) MsTaskRecord());
        if (!rec) return E_OUTOFMEMORY;
        rec->name = mstask_strip_job_ext(w);
        rec->cur_file = std::move(path);
        rec->dirty = false;
        rec->saved = false;
        auto *t = new (std::nothrow) MsTaskImpl(std::move(rec));
        if (!t) return E_OUTOFMEMORY;
        HRESULT hr = t->QueryInterface(riid, (void **)pp);
        t->Release();
        return hr;
    }
    HRESULT WINAPI AddWorkItem(const WCHAR *name, IScheduledWorkItem_ *item) override
    {
        u16str w;
        if (!probe_wstr(name, w) || !mstask_valid_name(w) || !tt_probe_com_iface(item, 3, true)) return E_INVALIDARG;
        MsTaskImpl *ti = MsTaskImpl::try_acquire(item);
        if (!ti) return E_INVALIDARG;
        MsTaskRecPtr rec = ti->rec_;
        ti->Release();
        u16str key = mstask_canonical_name(w);
        u16str path = mstask_job_path(w);
        if (mstask_file_exists(path)) return (HRESULT)0x80070050u /* ERROR_FILE_EXISTS */;
        u16str stripped = mstask_strip_job_ext(w);
        if (!mstask_write_job_file(path)) return E_FAIL;
        tt::SysvScopedLock l(mstask_lock);
        auto sit = mstask_store.find(key);
        if (sit == mstask_store.end() && !tt::try_alloc_probe(sizeof(decltype(mstask_store)::value_type) + 64u))
            return E_OUTOFMEMORY;
        rec->name = std::move(stripped);
        rec->cur_file = std::move(path);
        rec->dirty = false;
        rec->saved = true;
        if (sit != mstask_store.end()) sit->second = std::move(rec);
        else mstask_store.emplace(std::move(key), std::move(rec));
        return S_OK;
    }
    HRESULT WINAPI IsOfType(const WCHAR *name, const GUID &riid) override
    {
        u16str w;
        if (!probe_wstr(name, w) || !mstask_valid_name(w)) return E_INVALIDARG;
        GUID ri{};
        if (!tt_probe_read_guid(tt_refiid_ptr(riid), &ri)) return E_INVALIDARG;
        u16str path = mstask_job_path(w);
        if (!mstask_file_exists(path)) return (HRESULT)0x80070002u;
        return (ri == IID_ITask_ || ri == IID_IScheduledWorkItem_ || ri == IID_IUnknown) ? S_OK : S_FALSE;
    }
};

static HRESULT create_mstask_scheduler(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    auto *s = new (std::nothrow) MsTaskSchedulerImpl();
    if (!s) return E_OUTOFMEMORY;
    HRESULT hr = s->QueryInterface(iid, out);
    s->Release();
    return hr;
}
TT_COM_CLASS(CTaskScheduler, CLSID_CTaskScheduler_, create_mstask_scheduler)

struct MsTaskFactoryImpl final : tt::Com<MsTaskFactoryImpl, IClassFactory_> {
    MsTaskFactoryImpl() { mstask_dll_refs++; }
    ~MsTaskFactoryImpl() { mstask_dll_refs--; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { return qi(iid, out, { &IID_IClassFactory }); }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &riid, void **ppv) override
    {
        if (!ppv || !zero_out(ppv)) return E_POINTER;
        if (outer) return CLASS_E_NOAGGREGATION;
        return create_mstask_scheduler(riid, ppv);
    }
    HRESULT WINAPI LockServer(BOOL lock) override
    {
        if (lock) {
            mstask_dll_refs++;
        } else {
            int cur = mstask_dll_refs.load();
            while (cur > 0 && !mstask_dll_refs.compare_exchange_weak(cur, cur - 1)) {}
        }
        return S_OK;
    }
};

static WINAPI HRESULT tt_mstask_DllGetClassObject(const GUID *clsid, const GUID *iid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID c{}, i{};
    if (!tt_probe_read_guid(clsid, &c) || !tt_probe_read_guid(iid, &i))
        return E_INVALIDARG;
    if (!(c == CLSID_CTaskScheduler_)) return (HRESULT)0x80040111u /* CLASS_E_CLASSNOTAVAILABLE */;
    auto *f = new (std::nothrow) MsTaskFactoryImpl();
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->QueryInterface(i, ppv);
    f->Release();
    return hr;
}

static WINAPI HRESULT tt_mstask_DllCanUnloadNow(void)
{
    return mstask_dll_refs.load() == 0 ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_mstask_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_mstask_DllUnregisterServer(void) { return S_OK; }

u16str mstask_ns_account;
std::map<u16str, u16str> mstask_job_accounts;

static u16str canonical_job_key(const u16str &in)
{
    u16str s = in;
    for (char16_t &c : s) {
        if (c >= u'A' && c <= u'Z') c = (char16_t)(c - u'A' + u'a');
    }
    if (s.size() > 4 && s.compare(s.size() - 4, 4, u".job") == 0)
        s.resize(s.size() - 4);
    return s;
}

static HRESULT copy_u16_to_guest_buf(const u16str &src, DWORD cc_buf, WCHAR *out_buf)
{
    if (!out_buf || !cc_buf) return E_INVALIDARG;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)cc_buf, sizeof(WCHAR), &bytes) || !tt_mem_writable(out_buf, bytes))
        return E_INVALIDARG;
    if (src.size() >= (size_t)cc_buf) return (HRESULT)0x8007007Au; /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */
    if (!src.empty() && !tt_probe_poke_copy(out_buf, src.data(), src.size() * sizeof(WCHAR))) return E_INVALIDARG;
    if (!tt_probe_poke_u16(out_buf + src.size(), 0u)) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_ConvertAtJobsToTasks(void)
{
    return S_OK;
}

static WINAPI HRESULT tt_SetNetScheduleAccountInformation(const WCHAR *server, const WCHAR *account, const WCHAR *password)
{
    u16str srv, acc, pwd;
    if (server && !probe_wstr(server, srv)) return E_INVALIDARG;
    if (account && !probe_wstr(account, acc)) return E_INVALIDARG;
    if (password && !probe_wstr(password, pwd)) return E_INVALIDARG;
    tt::SysvScopedLock l(mstask_lock);
    mstask_ns_account = std::move(acc);
    return S_OK;
}

static WINAPI HRESULT tt_GetNetScheduleAccountInformation(const WCHAR *server, DWORD cc_account, WCHAR *wsz_account)
{
    u16str srv;
    if (server && !probe_wstr(server, srv)) return E_INVALIDARG;
    u16str acc;
    {
        tt::SysvScopedLock l(mstask_lock);
        if (!try_assign_u16(acc, mstask_ns_account)) return E_OUTOFMEMORY;
    }
    return copy_u16_to_guest_buf(acc, cc_account, wsz_account);
}

static WINAPI HRESULT tt_SASetNSAccountInformation(const WCHAR *server, const WCHAR *account, const WCHAR *password)
{
    return tt_SetNetScheduleAccountInformation(server, account, password);
}

static WINAPI HRESULT tt_SAGetNSAccountInformation(const WCHAR *server, DWORD cc_account, WCHAR *wsz_account)
{
    return tt_GetNetScheduleAccountInformation(server, cc_account, wsz_account);
}

static WINAPI HRESULT tt_SASetAccountInformation(const WCHAR *server, const WCHAR *job_name,
                                                 const WCHAR *account, const WCHAR *password, DWORD flags)
{
    (void)flags;
    u16str srv, job, acc, pwd;
    if (server && !probe_wstr(server, srv)) return E_INVALIDARG;
    if (!probe_wstr(job_name, job) || job.empty()) return E_INVALIDARG;
    if (account && !probe_wstr(account, acc)) return E_INVALIDARG;
    if (password && !probe_wstr(password, pwd)) return E_INVALIDARG;
    u16str jkey = canonical_job_key(job);
    tt::SysvScopedLock l(mstask_lock);
    auto it = mstask_job_accounts.find(jkey);
    if (it != mstask_job_accounts.end()) it->second = std::move(acc);
    else {
        if (!tt::try_alloc_probe(sizeof(decltype(mstask_job_accounts)::value_type) + 64u)) return E_OUTOFMEMORY;
        mstask_job_accounts.emplace(std::move(jkey), std::move(acc));
    }
    return S_OK;
}

static WINAPI HRESULT tt_SAGetAccountInformation(const WCHAR *server, const WCHAR *job_name,
                                                 DWORD cc_account, WCHAR *wsz_account)
{
    u16str srv, job;
    if (server && !probe_wstr(server, srv)) return E_INVALIDARG;
    if (!probe_wstr(job_name, job) || job.empty()) return E_INVALIDARG;
    u16str jkey = canonical_job_key(job);
    u16str acc;
    {
        tt::SysvScopedLock l(mstask_lock);
        auto it = mstask_job_accounts.find(jkey);
        if (it == mstask_job_accounts.end()) return (HRESULT)0x80070002u; /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
        if (!try_assign_u16(acc, it->second)) return E_OUTOFMEMORY;
    }
    return copy_u16_to_guest_buf(acc, cc_account, wsz_account);
}

/* ==================================================================
 * 5. mspatcha.dll (PA19 delta + LZXD + PE normalization + signatures)
 * ================================================================== */

constexpr DWORD PA19_MAGIC_                  = 0x39314150u; /* "PA19" */
constexpr DWORD PA30_MAGIC_                  = 0x30334150u; /* "PA30" */
constexpr DWORD PATCH_OPT_USE_LZX_A_         = 0x00000001u;
constexpr DWORD PATCH_OPT_USE_LZX_B_         = 0x00000002u;
constexpr DWORD PATCH_OPT_USE_LZX_LARGE_     = 0x00000004u;
constexpr DWORD PATCH_OPT_NO_BINDFIX_        = 0x00010000u;
constexpr DWORD PATCH_OPT_NO_LOCKFIX_        = 0x00020000u;
constexpr DWORD PATCH_OPT_NO_REBASE_         = 0x00040000u;
constexpr DWORD PATCH_OPT_NO_CHECKSUM_       = 0x00200000u;
constexpr DWORD PATCH_OPT_NO_RESTIMEFIX_     = 0x00400000u;
constexpr DWORD PATCH_OPT_NO_TIMESTAMP_      = 0x00800000u;
constexpr DWORD PATCH_OPT_INTERLEAVE_        = 0x40000000u;
constexpr DWORD PATCH_OPT_EXTRA_FLAGS_       = 0x80000000u;

constexpr DWORD APPLY_OPT_FAIL_IF_EXACT_     = 0x00000001u;
constexpr DWORD APPLY_OPT_FAIL_IF_CLOSE_     = 0x00000002u;
constexpr DWORD APPLY_OPT_TEST_ONLY_         = 0x00000004u;
constexpr DWORD APPLY_OPT_VALID_FLAGS_       = 0x00000007u;

constexpr DWORD ERR_PATCH_DECODE_FAILURE_    = 0xC00E4101u;
constexpr DWORD ERR_PATCH_CORRUPT_           = 0xC00E4102u;
constexpr DWORD ERR_PATCH_NEWER_FORMAT_      = 0xC00E4103u;
constexpr DWORD ERR_PATCH_WRONG_FILE_        = 0xC00E4104u;
constexpr DWORD ERR_PATCH_NOT_NECESSARY_     = 0xC00E4105u;
constexpr DWORD ERR_PATCH_NOT_AVAILABLE_     = 0xC00E4106u;

struct PATCH_IGNORE_RANGE_ {
    ULONG OffsetInOldFile;
    ULONG LengthInBytes;
};
static_assert(sizeof(PATCH_IGNORE_RANGE_) == 8, "PATCH_IGNORE_RANGE ABI size");

struct PATCH_RETAIN_RANGE_ {
    ULONG OffsetInOldFile;
    ULONG LengthInBytes;
    ULONG OffsetInNewFile;
};
static_assert(sizeof(PATCH_RETAIN_RANGE_) == 12, "PATCH_RETAIN_RANGE ABI size");

struct PATCH_OPTION_DATA_ {
    ULONG SizeOfThisStruct;
    ULONG SymbolOptionFlags;
    const char *NewFileSymbolPath;
    const char **OldFileSymbolPathArray;
    ULONG ExtendedOptionFlags;
    void *SymLoadCallback;
    void *SymLoadContext;
    void *InterleaveMapArray;
    ULONG MaxLzxWindowSize;
};

typedef BOOL (WINAPI *patch_progress_cb_t)(void *ctx, ULONG current_pos, ULONG max_pos);

static uint32_t crc32_zeros(uint32_t crc, size_t len)
{
    static const uint8_t z[1024] = {};
    while (len) {
        size_t chunk = std::min(len, sizeof(z));
        crc = tt_crc32_update(crc, z, chunk);
        len -= chunk;
    }
    return crc;
}

static uint32_t crc32_with_ignores(const uint8_t *buf, size_t len, const std::vector<PATCH_IGNORE_RANGE_> &ignores)
{
    if (ignores.empty()) return tt_crc32(buf, len);
    std::vector<PATCH_IGNORE_RANGE_> sorted = ignores;
    std::sort(sorted.begin(), sorted.end(), [](const auto &a, const auto &b) { return a.OffsetInOldFile < b.OffsetInOldFile; });
    uint32_t crc = 0;
    size_t pos = 0;
    for (const auto &ig : sorted) {
        size_t off = std::min<size_t>(ig.OffsetInOldFile, len);
        size_t end = std::min<size_t>(off + std::min<size_t>(ig.LengthInBytes, len - off), len);
        if (off > pos) { crc = tt_crc32_update(crc, buf + pos, off - pos); pos = off; }
        if (end > pos) { crc = crc32_zeros(crc, end - pos); pos = end; }
    }
    if (pos < len) crc = tt_crc32_update(crc, buf + pos, len - pos);
    return crc;
}

/* ---- PA19 LZXD decoder backed by shared src/util/lzx.h ---- */

struct Pa19ProgressCtx {
    patch_progress_cb_t cb;
    void *ctx;
};

static bool pa19_progress_trampoline(void *p, size_t done, size_t total, bool *cancelled)
{
    auto *pc = static_cast<Pa19ProgressCtx *>(p);
    if (!tt_code_callable((const void *)pc->cb)) return false;
    BOOL cont;
    { tt::AppCall app; cont = pc->cb(pc->ctx, (ULONG)done, (ULONG)total); }
    if (!cont) {
        if (cancelled) *cancelled = true;
        return false;
    }
    return true;
}

struct Pa19Reader {
    const uint8_t *p = nullptr, *end = nullptr;
    DWORD err = 0;
    uint32_t u32()
    {
        if (!p || (size_t)(end - p) < 4) { err = ERR_PATCH_CORRUPT_; return 0; }
        uint32_t v = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
        p += 4;
        return v;
    }
    uint8_t u8()
    {
        if (!p || p >= end) { err = ERR_PATCH_CORRUPT_; return 0; }
        return *p++;
    }
    uint64_t uvli()
    {
        uint64_t n = 0;
        int shift = 0;
        for (int i = 0; i < 9; i++) {
            if (!p || p >= end) { err = ERR_PATCH_CORRUPT_; return 0; }
            uint8_t b = *p++;
            n |= ((uint64_t)(b & 0x7Fu)) << shift;
            if (b & 0x80u) return n;
            shift += 7;
        }
        err = ERR_PATCH_CORRUPT_;
        return 0;
    }
    int64_t svli()
    {
        if (!p || p >= end) { err = ERR_PATCH_CORRUPT_; return 0; }
        uint8_t b0 = *p++;
        bool neg = (b0 & 0x40u) != 0;
        uint64_t n = b0 & 0x3Fu;
        if (!(b0 & 0x80u)) {
            int shift = 6;
            for (int i = 1; i < 9; i++) {
                if (p >= end) { err = ERR_PATCH_CORRUPT_; return 0; }
                uint8_t b = *p++;
                n |= ((uint64_t)(b & 0x7Fu)) << shift;
                if (b & 0x80u) break;
                shift += 7;
                if (i == 8) { err = ERR_PATCH_CORRUPT_; return 0; }
            }
        }
        return neg ? -(int64_t)n : (int64_t)n;
    }
};

static DWORD apply_pa19_buffers(const uint8_t *patch_buf, ULONG patch_size,
                                const uint8_t *old_buf, ULONG old_size,
                                uint8_t **new_buf_ptr, ULONG new_buf_size, ULONG *new_size_out,
                                FILETIME_ *new_time_out, ULONG apply_flags,
                                patch_progress_cb_t cb, void *cb_ctx, bool test_only)
{
    if (apply_flags & APPLY_OPT_TEST_ONLY_) test_only = true;
    if (!test_only && !new_buf_ptr)
        return ERROR_INVALID_PARAMETER;
    if (patch_size > 0 && (!patch_buf || !tt_mem_readable(patch_buf, patch_size)))
        return 0xC0000005u /* STATUS_ACCESS_VIOLATION */;
    if (old_size > 0 && (!old_buf || !tt_mem_readable(old_buf, old_size)))
        return 0xC0000005u /* STATUS_ACCESS_VIOLATION */;
    if (apply_flags & ~APPLY_OPT_VALID_FLAGS_) return ERROR_INVALID_PARAMETER;
    if (!patch_buf || patch_size < 16)
        return ERR_PATCH_CORRUPT_;
    if (new_size_out && !tt_mem_writable(new_size_out, sizeof(ULONG)))
        return ERROR_INVALID_PARAMETER;
    if (new_time_out && !tt_mem_writable(new_time_out, sizeof(FILETIME_)))
        return ERROR_INVALID_PARAMETER;
    if (!test_only && !tt_mem_writable(new_buf_ptr, sizeof(void *)))
        return ERROR_INVALID_PARAMETER;
    if (cb && !tt_code_callable((const void *)cb))
        return ERROR_INVALID_PARAMETER;

    uint32_t magic = 0;
    memcpy(&magic, patch_buf, 4);
    if (magic == PA30_MAGIC_) return ERR_PATCH_NEWER_FORMAT_;
    if (magic != PA19_MAGIC_) return ERR_PATCH_CORRUPT_;

    /* Full-file PA19 integrity check: CRC32 over entire patch including trailing 4-byte fixup == 0xFFFFFFFF */
    if (tt_crc32(patch_buf, patch_size) != 0xFFFFFFFFu)
        return ERR_PATCH_CORRUPT_;

    Pa19Reader rd{ patch_buf + 4, patch_buf + patch_size - 4, 0 };
    DWORD options = rd.u32();
    DWORD options2 = (options & PATCH_OPT_EXTRA_FLAGS_) ? rd.u32() : 0;
    (void)options2;
    DWORD timestamp = (options & PATCH_OPT_NO_TIMESTAMP_) ? rd.u32() : 0;
    if (!(options & PATCH_OPT_NO_REBASE_)) (void)rd.uvli();
    uint64_t patched_size = rd.uvli();
    uint32_t patched_crc = rd.u32();
    uint8_t input_count = rd.u8();
    if (rd.err || patched_size > (uint64_t)UINT32_MAX || patched_size > (uint64_t)SIZE_MAX)
        return rd.err ? rd.err : ERR_PATCH_CORRUPT_;

    struct InputSpec {
        size_t old_sz = 0;
        uint32_t old_crc = 0;
        std::vector<PATCH_IGNORE_RANGE_> ignores;
        std::vector<PATCH_RETAIN_RANGE_> retains;
        size_t stream_sz = 0;
        const uint8_t *stream_ptr = nullptr;
    };
    struct Pa19DecodeWork {
        std::vector<PATCH_IGNORE_RANGE_> ignores;
        std::vector<PATCH_RETAIN_RANGE_> retains;
        const uint8_t *stream_ptr = nullptr;
        size_t stream_sz = 0;
        std::unique_ptr<uint8_t[]> old_norm;
        std::unique_ptr<uint8_t[]> out;
        tt::LzxDecoder dec;
    };

    auto write_out_buf = [&](const uint8_t *src_data, size_t src_sz) -> DWORD {
        uint8_t *dst_buf = nullptr;
        if (!tt_peek_copy(&dst_buf, new_buf_ptr, sizeof(dst_buf))) return ERROR_INVALID_PARAMETER;
        bool alloced = false;
        if (!dst_buf) {
            typedef void *(WINAPI *valloc_t)(void *, SIZE_T, DWORD, DWORD);
            auto pVAlloc = P2_API("kernel32", "VirtualAlloc", valloc_t);
            dst_buf = pVAlloc ? (uint8_t *)pVAlloc(nullptr, src_sz ? src_sz : 1, 0x3000, 0x04) : nullptr;
            if (!dst_buf) return ERROR_NOT_ENOUGH_MEMORY;
            alloced = true;
        } else {
            if (new_buf_size < src_sz) return ERROR_INSUFFICIENT_BUFFER;
            if (src_sz > 0 && !tt_mem_writable(dst_buf, src_sz)) return ERROR_INVALID_PARAMETER;
        }
        auto fail_out = [&](DWORD err) -> DWORD {
            if (alloced) {
                if (auto pVf = P2_API("kernel32", "VirtualFree", BOOL (WINAPI *)(void *, SIZE_T, DWORD)))
                    pVf(dst_buf, 0, 0x8000);
            }
            return err;
        };
        if (src_sz > 0 && !tt_poke_copy(dst_buf, src_data, src_sz)) return fail_out(ERROR_INVALID_PARAMETER);
        if (new_size_out && !tt_poke(new_size_out, (ULONG)src_sz)) return fail_out(ERROR_INVALID_PARAMETER);
        if (new_time_out && (options & PATCH_OPT_NO_TIMESTAMP_)) {
            FILETIME_ ft{};
            tt_ft100_store(tt_unix_sec_to_ft100(timestamp), &ft);
            if (!tt_poke_copy(new_time_out, &ft, sizeof(ft))) return fail_out(ERROR_INVALID_PARAMETER);
        }
        if (alloced && !tt_poke(new_buf_ptr, dst_buf)) return fail_out(ERROR_INVALID_PARAMETER);
        return ERROR_SUCCESS;
    };

    Pa19DecodeWork *work = nullptr;
    {
        std::vector<InputSpec> inputs(input_count);
        for (uint8_t i = 0; i < input_count; i++) {
            int64_t delta = rd.svli();
            int64_t osz = 0;
            if (rd.err || __builtin_add_overflow((int64_t)patched_size, delta, &osz) ||
                osz < 0 || (uint64_t)osz > (uint64_t)UINT32_MAX || (uint64_t)osz > (uint64_t)SIZE_MAX)
                return ERR_PATCH_CORRUPT_;
            inputs[i].old_sz = (size_t)osz;
            inputs[i].old_crc = rd.u32();
            uint8_t n_ig = rd.u8();
            int64_t ig_off = 0;
            for (uint8_t k = 0; k < n_ig; k++) {
                int64_t d_ig = rd.svli();
                uint64_t ig_len = rd.uvli();
                if (rd.err || __builtin_add_overflow(ig_off, d_ig, &ig_off) ||
                    ig_off < 0 || (uint64_t)ig_off > (uint64_t)osz ||
                    ig_len > (uint64_t)osz - (uint64_t)ig_off)
                    return ERR_PATCH_CORRUPT_;
                inputs[i].ignores.push_back({ (ULONG)ig_off, (ULONG)ig_len });
                if (ig_len > (uint64_t)INT64_MAX || __builtin_add_overflow(ig_off, (int64_t)ig_len, &ig_off))
                    return ERR_PATCH_CORRUPT_;
            }
            uint8_t n_ret = rd.u8();
            int64_t r_old = 0;
            for (uint8_t k = 0; k < n_ret; k++) {
                int64_t d_old = rd.svli();
                int64_t r_new_delta = rd.svli();
                uint64_t r_len = rd.uvli();
                int64_t r_new = 0;
                if (rd.err || __builtin_add_overflow(r_old, d_old, &r_old) ||
                    __builtin_add_overflow(r_old, r_new_delta, &r_new) ||
                    r_old < 0 || (uint64_t)r_old > (uint64_t)osz ||
                    r_len > (uint64_t)osz - (uint64_t)r_old ||
                    r_new < 0 || (uint64_t)r_new > patched_size ||
                    r_len > patched_size - (uint64_t)r_new)
                    return ERR_PATCH_CORRUPT_;
                inputs[i].retains.push_back({ (ULONG)r_old, (ULONG)r_len, (ULONG)r_new });
                if (r_len > (uint64_t)INT64_MAX || __builtin_add_overflow(r_old, (int64_t)r_len, &r_old))
                    return ERR_PATCH_CORRUPT_;
            }
            (void)rd.uvli(); /* unknown_count */
            if (options & PATCH_OPT_INTERLEAVE_) {
                uint64_t ic = rd.uvli();
                uint64_t nvals = 0;
                if (rd.err || !tt::checked_mul(ic, 3ull, &nvals)) return ERR_PATCH_CORRUPT_;
                uint64_t need = nvals ? (nvals - 1ull) : 0ull;
                if (need > (uint64_t)(rd.end - rd.p)) return ERR_PATCH_CORRUPT_;
                for (uint64_t k = 0; k < need && !rd.err; k++) (void)rd.uvli();
                if (rd.err) return ERR_PATCH_CORRUPT_;
            }
            uint64_t ssz = rd.uvli();
            if (rd.err || (!test_only && ssz > (uint64_t)(rd.end - rd.p))) return ERR_PATCH_CORRUPT_;
            inputs[i].stream_sz = (size_t)ssz;
        }
        if (!test_only) {
            for (uint8_t i = 0; i < input_count; i++) {
                if (inputs[i].stream_sz > (size_t)(rd.end - rd.p)) return ERR_PATCH_CORRUPT_;
                inputs[i].stream_ptr = rd.p;
                rd.p += inputs[i].stream_sz;
            }
        }

        /* Check if old file is already identical to patched target */
        if (old_size == patched_size && tt_crc32(old_buf, old_size) == patched_crc) {
            if (new_size_out && !tt_poke(new_size_out, (ULONG)patched_size)) return ERROR_INVALID_PARAMETER;
            if (new_time_out && (options & PATCH_OPT_NO_TIMESTAMP_)) {
                FILETIME_ ft{};
                tt_ft100_store(tt_unix_sec_to_ft100(timestamp), &ft);
                if (!tt_poke_copy(new_time_out, &ft, sizeof(ft))) return ERROR_INVALID_PARAMETER;
            }
            if (apply_flags & APPLY_OPT_FAIL_IF_EXACT_) return ERR_PATCH_NOT_NECESSARY_;
            if (test_only) return ERROR_SUCCESS;
            return write_out_buf(old_buf, old_size);
        }

        int matched = -1;
        for (uint8_t i = 0; i < input_count; i++) {
            if (inputs[i].old_sz != old_size) continue;
            std::vector<PATCH_IGNORE_RANGE_> zero_ranges = inputs[i].ignores;
            for (const auto &rr : inputs[i].retains)
                zero_ranges.push_back({ rr.OffsetInOldFile, rr.LengthInBytes });
            uint32_t c = crc32_with_ignores(old_buf, old_size, zero_ranges);
            if (c == inputs[i].old_crc) { matched = (int)i; break; }
        }
        if (matched < 0) return ERR_PATCH_WRONG_FILE_;

        if (new_size_out && !tt_poke(new_size_out, (ULONG)patched_size)) return ERROR_INVALID_PARAMETER;
        if (new_time_out && (options & PATCH_OPT_NO_TIMESTAMP_)) {
            FILETIME_ ft{};
            tt_ft100_store(tt_unix_sec_to_ft100(timestamp), &ft);
            if (!tt_poke_copy(new_time_out, &ft, sizeof(ft))) return ERROR_INVALID_PARAMETER;
        }
        if (test_only) return ERROR_SUCCESS;

        work = new (std::nothrow) Pa19DecodeWork();
        if (!work) return ERROR_NOT_ENOUGH_MEMORY;
        work->ignores = std::move(inputs[matched].ignores);
        work->retains = std::move(inputs[matched].retains);
        work->stream_ptr = inputs[matched].stream_ptr;
        work->stream_sz = inputs[matched].stream_sz;
    }

    tt::UnwindUndo work_undo(work, [](void *p) { delete static_cast<Pa19DecodeWork *>(p); });
    auto finish = [&](DWORD code) -> DWORD {
        work_undo.end();
        delete work;
        return code;
    };

    /* Prepare normalized old buffer (ignores + retains zeroed) for LZXD reference window */
    if (old_buf && old_size > 0) {
        work->old_norm.reset(new (std::nothrow) uint8_t[old_size]);
        if (!work->old_norm) return finish(ERROR_NOT_ENOUGH_MEMORY);
        memcpy(work->old_norm.get(), old_buf, old_size);
        for (const auto &ig : work->ignores) {
            if (ig.OffsetInOldFile < old_size)
                memset(work->old_norm.get() + ig.OffsetInOldFile, 0, std::min<size_t>(ig.LengthInBytes, old_size - ig.OffsetInOldFile));
        }
        for (const auto &rr : work->retains) {
            if (rr.OffsetInOldFile < old_size)
                memset(work->old_norm.get() + rr.OffsetInOldFile, 0, std::min<size_t>(rr.LengthInBytes, old_size - rr.OffsetInOldFile));
        }
    }

    /* Determine LZX window size (PA19 minimum is 128 KiB = 1<<17, 34 position slots) */
    size_t combined = 0;
    if (!tt::checked_add((size_t)old_size, (size_t)patched_size, &combined))
        return finish(ERR_PATCH_DECODE_FAILURE_);
    uint32_t win_bits = 17;
    while ((1ull << win_bits) < combined && win_bits < ((options & PATCH_OPT_USE_LZX_LARGE_) ? 25u : 23u))
        win_bits++;

    if (patched_size > 0) {
        work->out.reset(new (std::nothrow) uint8_t[(size_t)patched_size]);
        if (!work->out) return finish(ERROR_NOT_ENOUGH_MEMORY);
    }
    bool cancelled = false, oom = false;
    Pa19ProgressCtx pctx{ cb, cb_ctx };
    tt::LzxDecoder::Options lzx_opt{};
    lzx_opt.chunked = true;
    lzx_opt.e8_header = true;
    if (cb) {
        lzx_opt.progress = pa19_progress_trampoline;
        lzx_opt.progress_ctx = &pctx;
    }
    if (!work->dec.decode(work->stream_ptr, work->stream_sz,
                          work->old_norm.get(), work->old_norm ? old_size : 0,
                          work->out.get(), (size_t)patched_size, win_bits,
                          lzx_opt, &cancelled, &oom)) {
        return finish(oom ? ERROR_NOT_ENOUGH_MEMORY : (cancelled ? ERROR_CANCELLED_ : ERR_PATCH_DECODE_FAILURE_));
    }

    if (tt_crc32(work->out.get(), (size_t)patched_size) != patched_crc)
        return finish(ERR_PATCH_DECODE_FAILURE_);

    /* Copy retain ranges from original old file into decoded output */
    for (const auto &rr : work->retains) {
        if (rr.LengthInBytes > 0 && old_buf && work->out &&
            rr.OffsetInOldFile <= old_size && rr.LengthInBytes <= old_size - rr.OffsetInOldFile &&
            rr.OffsetInNewFile <= (size_t)patched_size && rr.LengthInBytes <= (size_t)patched_size - rr.OffsetInNewFile) {
            memcpy(work->out.get() + rr.OffsetInNewFile, old_buf + rr.OffsetInOldFile, rr.LengthInBytes);
        }
    }

    return finish(write_out_buf(work->out.get(), (size_t)patched_size));
}

/* the file to write as ApplyPatchToFile opens it, before it looks at the patch: 0 or the error (win26100 sweep176
 * q1440.patch.ApplyPatchToFileW.*). It is only opened: Windows cuts it here, and it stays empty if the call fails later */
static DWORD patch_target_error(const u16str &new_w, const u16str *old_w)
{
    auto open = P2_API("kernel32", "CreateFileW", HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
    auto close = P2_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE));
    if (!open || !close) return ERROR_NOT_ENOUGH_MEMORY;
    HANDLE h = open((const WCHAR *)new_w.c_str(), 0x40000000u /* GENERIC_WRITE */, 7, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return tt_get_last_error() == ERROR_FILE_NOT_FOUND ? 0 : tt_get_last_error();
    close(h);
    struct stat a, b;
    bool same = old_w && !old_w->empty() && !stat(win_to_unix_u16(new_w).c_str(), &a) && !stat(win_to_unix_u16(*old_w).c_str(), &b) &&
                a.st_dev == b.st_dev && a.st_ino == b.st_ino;
    return same ? 32 /* ERROR_SHARING_VIOLATION */ : 0;
}

struct Pa19FileWork {
    u16str patch_w, old_w, new_w;
    bool has_old = false, has_new = false;
    tt::TryBuf patch_data, old_data;
};

static BOOL apply_pa19_files_work(Pa19FileWork *fw, ULONG apply_flags,
                                  patch_progress_cb_t cb, void *cb_ctx, bool test_only)
{
    tt::UnwindUndo undo(fw, [](void *p) { delete static_cast<Pa19FileWork *>(p); });
    auto finish = [&](BOOL ok, DWORD err) -> BOOL {
        undo.end();
        delete fw;
        tt_set_last_error(err);
        return ok;
    };
    const u16str &patch_w = fw->patch_w;
    const u16str *old_w = fw->has_old ? &fw->old_w : nullptr;
    const u16str *new_w = fw->has_new ? &fw->new_w : nullptr;
    DWORD open_err = 3 /* ERROR_PATH_NOT_FOUND */;
    if (patch_w.empty() || !read_all_unix(win_to_unix_u16(patch_w), fw->patch_data, &open_err))
        return finish(FALSE, open_err);
    if (old_w && !old_w->empty()) {
        open_err = 3 /* ERROR_PATH_NOT_FOUND */;
        if (!read_all_unix(win_to_unix_u16(*old_w), fw->old_data, &open_err))
            return finish(FALSE, open_err);
    }
    const bool writes = !test_only && new_w && !new_w->empty();
    struct stat ps;   /* the patch: win26100 sweep191 q1440.patch.ApplyPatchToFileW.held_share_0.* */
    if (!test_only && !stat(win_to_unix_u16(patch_w).c_str(), &ps) && tt_share_check(ps.st_dev, ps.st_ino, 1 /* FILE_READ_DATA */, 7))
        return finish(FALSE, 32 /* ERROR_SHARING_VIOLATION */);
    if (DWORD e = writes ? patch_target_error(*new_w, old_w) : 0)
        return finish(FALSE, e);
    uint8_t *out_ptr = nullptr;
    ULONG out_sz = 0;
    DWORD err = writes && fw->patch_data.size() == 0 ? 487 /* ERROR_INVALID_ADDRESS (as recorded) */ :
                apply_pa19_buffers((const uint8_t *)fw->patch_data.data(), (ULONG)fw->patch_data.size(),
                                   fw->old_data.size() == 0 ? nullptr : (const uint8_t *)fw->old_data.data(), (ULONG)fw->old_data.size(),
                                   test_only ? nullptr : &out_ptr, 0, &out_sz, nullptr,
                                   apply_flags, cb, cb_ctx, test_only);
    if (err != ERROR_SUCCESS) {
        /* the file to write is gone then (the same rows, and sweep191 for a damaged patch) */
        if (writes && (err == ERR_PATCH_WRONG_FILE_ || err == ERR_PATCH_CORRUPT_ || err == 487)) {
            auto del = P2_API("kernel32", "DeleteFileW", BOOL (WINAPI *)(const WCHAR *));
            if (del && !del((const WCHAR *)new_w->c_str()) && tt_get_last_error() != ERROR_FILE_NOT_FOUND) err = tt_get_last_error();
        }
        return finish(FALSE, err);
    }
    if (!test_only) {
        if (!writes) {
            if (out_ptr) {
                if (auto pVf = P2_API("kernel32", "VirtualFree", BOOL (WINAPI *)(void *, SIZE_T, DWORD)))
                    pVf(out_ptr, 0, 0x8000);
            }
            return finish(FALSE, ERROR_INVALID_PARAMETER);
        }
        DWORD werr = tt_save_replace(win_to_unix_u16(*new_w).c_str(), out_ptr, out_sz);
        if (out_ptr) {
            if (auto pVf = P2_API("kernel32", "VirtualFree", BOOL (WINAPI *)(void *, SIZE_T, DWORD)))
                pVf(out_ptr, 0, 0x8000);
        }
        if (werr)
            return finish(FALSE, werr == 32 /* ERROR_SHARING_VIOLATION */ ? werr : ERROR_WRITE_FAULT_);
    }
    return finish(TRUE, 0);
}

static BOOL apply_pa19_handles(HANDLE h_patch, HANDLE h_old, HANDLE h_new,
                               ULONG apply_flags, patch_progress_cb_t cb, void *cb_ctx, bool test_only)
{
    struct HandleBufs { tt::TryBuf patch_data, old_data; };
    HandleBufs *hb = new (std::nothrow) HandleBufs();
    if (!hb) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo undo(hb, [](void *p) { delete static_cast<HandleBufs *>(p); });
    auto finish = [&](BOOL ok, DWORD err) -> BOOL {
        undo.end();
        delete hb;
        tt_set_last_error(err);
        return ok;
    };
    if (!read_all_win_handle(h_patch, hb->patch_data))
        return finish(FALSE, ERROR_INVALID_HANDLE);
    if (h_old && h_old != (HANDLE)(intptr_t)-1) {
        if (!read_all_win_handle(h_old, hb->old_data))
            return finish(FALSE, ERROR_INVALID_HANDLE);
    }
    uint8_t *out_ptr = nullptr;
    ULONG out_sz = 0;
    DWORD err = apply_pa19_buffers((const uint8_t *)hb->patch_data.data(), (ULONG)hb->patch_data.size(),
                                   hb->old_data.size() == 0 ? nullptr : (const uint8_t *)hb->old_data.data(), (ULONG)hb->old_data.size(),
                                   test_only ? nullptr : &out_ptr, 0, &out_sz, nullptr,
                                   apply_flags, cb, cb_ctx, test_only);
    if (err != ERROR_SUCCESS)
        return finish(FALSE, err);
    if (!test_only) {
        bool ok = write_all_win_handle(h_new, out_ptr, out_sz);
        if (out_ptr) {
            if (auto pVf = P2_API("kernel32", "VirtualFree", BOOL (WINAPI *)(void *, SIZE_T, DWORD)))
                pVf(out_ptr, 0, 0x8000);
        }
        if (!ok) return finish(FALSE, ERROR_WRITE_FAULT_);
    }
    return finish(TRUE, 0);
}

/* PE + ignore-range normalization for NormalizeFileForPatchSignature & GetFilePatchSignature* */
static int normalize_buffer_impl(uint8_t *buf, ULONG fsize, ULONG flags, const PATCH_OPTION_DATA_ *opts,
                                 ULONG new_coff_base, ULONG new_coff_time,
                                 ULONG ignore_cnt, const PATCH_IGNORE_RANGE_ *ignores,
                                 ULONG retain_cnt, const PATCH_RETAIN_RANGE_ *retains,
                                 DWORD &out_err)
{
    (void)opts; (void)new_coff_base;
    out_err = 0;
    if (fsize > 0 && (!buf || !tt_mem_writable(buf, fsize))) { out_err = 0xC0000005u; return 0; }
    if (ignore_cnt > 0) {
        size_t ib = 0;
        if (!ignores || !tt::checked_mul((size_t)ignore_cnt, sizeof(PATCH_IGNORE_RANGE_), &ib) || !tt_mem_readable(ignores, ib)) {
            out_err = 0xC0000005u;
            return 0;
        }
    }
    if (retain_cnt > 0) {
        size_t rb = 0;
        if (!retains || !tt::checked_mul((size_t)retain_cnt, sizeof(PATCH_RETAIN_RANGE_), &rb) || !tt_mem_readable(retains, rb)) {
            out_err = 0xC0000005u;
            return 0;
        }
    }

    bool modified = false;
    auto write_if_diff = [&](size_t off, const void *src, size_t n) -> bool {
        if (off > fsize || n > fsize - off) return true;
        uint8_t cur[16] = {};
        if (n > sizeof(cur) || !tt_peek_copy(cur, buf + off, n)) { out_err = 0xC0000005u; return false; }
        if (memcmp(cur, src, n) != 0) {
            if (!tt_poke_copy(buf + off, src, n)) { out_err = 0xC0000005u; return false; }
            modified = true;
        }
        return true;
    };

    /* Zero explicit ignore ranges fault-safely in 64 KiB chunks (O(1) RAM, zero raw guest derefs) */
    if (ignore_cnt > 0) {
        constexpr size_t kChunk = 65536u;
        std::unique_ptr<uint8_t, decltype(&free)> chunk((uint8_t *)malloc(kChunk), free);
        std::unique_ptr<uint8_t, decltype(&free)> zeros((uint8_t *)calloc(1, kChunk), free);
        if (!chunk || !zeros) { out_err = ERROR_NOT_ENOUGH_MEMORY; return 0; }
        for (ULONG i = 0; i < ignore_cnt; i++) {
            PATCH_IGNORE_RANGE_ r{};
            if (!tt_peek_copy(&r, ignores + i, sizeof(r))) { out_err = 0xC0000005u; return 0; }
            if (r.OffsetInOldFile >= fsize) continue;
            size_t lim = std::min<size_t>(r.LengthInBytes, fsize - r.OffsetInOldFile);
            size_t done = 0;
            while (done < lim) {
                size_t n = std::min<size_t>(lim - done, kChunk);
                size_t off = (size_t)r.OffsetInOldFile + done;
                if (!tt_peek_copy(chunk.get(), buf + off, n)) { out_err = 0xC0000005u; return 0; }
                bool any_nz = false;
                for (size_t k = 0; k < n; k++) {
                    if (chunk.get()[k] != 0) { any_nz = true; break; }
                }
                if (any_nz) {
                    if (!tt_poke_copy(buf + off, zeros.get(), n)) { out_err = 0xC0000005u; return 0; }
                    modified = true;
                }
                done += n;
            }
        }
    }

    /* PE header normalization (if file is a valid PE image) */
    if (fsize >= 0x40) {
        uint8_t dos[0x40] = {};
        if (!tt_peek_copy(dos, buf, sizeof(dos))) { out_err = 0xC0000005u; return 0; }
        if (dos[0] == 'M' && dos[1] == 'Z') {
            uint32_t lfanew = 0;
            memcpy(&lfanew, dos + 0x3C, 4);
            if (lfanew >= 0x40 && lfanew <= fsize - 24) {
                uint8_t coff[24] = {};
                if (!tt_peek_copy(coff, buf + lfanew, sizeof(coff))) { out_err = 0xC0000005u; return 0; }
                if (memcmp(coff, "PE\0\0", 4) == 0) {
                    uint16_t opt_sz = 0;
                    memcpy(&opt_sz, coff + 20, 2);
                    size_t opt_off = (size_t)lfanew + 24;
                    if (opt_sz >= 68 && opt_off <= fsize && opt_sz <= fsize - opt_off) {
                        uint8_t opt[208] = {};
                        size_t opt_read = std::min<size_t>(opt_sz, sizeof(opt));
                        if (!tt_peek_copy(opt, buf + opt_off, opt_read)) { out_err = 0xC0000005u; return 0; }
                        uint16_t magic = 0;
                        memcpy(&magic, opt, 2);
                        if (magic == 0x10B || magic == 0x20B) {
                            if (!(flags & PATCH_OPT_NO_TIMESTAMP_)) {
                                uint32_t ts = new_coff_time;
                                if (!write_if_diff((size_t)lfanew + 8, &ts, 4)) return 0;
                            }
                            if (!(flags & PATCH_OPT_NO_CHECKSUM_)) {
                                uint32_t zero = 0;
                                if (!write_if_diff(opt_off + 64, &zero, 4)) return 0;
                            }
                            /* Zero Bound Import directory entry unless PATCH_OPTION_NO_BINDFIX */
                            if (!(flags & PATCH_OPT_NO_BINDFIX_)) {
                                size_t nrva_rel = (magic == 0x20B ? 108u : 92u);
                                size_t min_opt = (magic == 0x20B ? 208u : 192u);
                                if (opt_sz >= min_opt) {
                                    uint32_t num_rva = 0;
                                    memcpy(&num_rva, opt + nrva_rel, 4);
                                    if (num_rva > 11) {
                                        size_t dd_off = opt_off + (magic == 0x20B ? 112u : 96u);
                                        uint8_t z8[8] = {};
                                        if (!write_if_diff(dd_off + 11 * 8, z8, 8)) return 0;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    return modified ? 2 : 1;
}

template <class ReadAtFn>
static bool compute_patch_sig_stream(uint64_t fsize, ReadAtFn &&read_at, ULONG flags, const PATCH_OPTION_DATA_ *opts,
                                     ULONG ignore_cnt, const PATCH_IGNORE_RANGE_ *ignores,
                                     ULONG retain_cnt, const PATCH_RETAIN_RANGE_ *retains,
                                     std::string &hex_out, DWORD &out_err)
{
    (void)opts;
    hex_out.clear();
    out_err = 0;
    if (ignore_cnt > 0) {
        size_t ib = 0;
        if (!ignores || !tt::checked_mul((size_t)ignore_cnt, sizeof(PATCH_IGNORE_RANGE_), &ib) || !tt_mem_readable(ignores, ib)) {
            out_err = 0xC0000005u;
            return false;
        }
    }
    if (retain_cnt > 0) {
        size_t rb = 0;
        if (!retains || !tt::checked_mul((size_t)retain_cnt, sizeof(PATCH_RETAIN_RANGE_), &rb) || !tt_mem_readable(retains, rb)) {
            out_err = 0xC0000005u;
            return false;
        }
    }

    struct ZeroRange { uint64_t off, end; };
    std::vector<ZeroRange> zeros;
    size_t zero_cap = 0;
    if (!tt::checked_add((size_t)ignore_cnt, (size_t)3u, &zero_cap) || !tt::try_vec_grow(zeros, zero_cap)) {
        out_err = ERROR_NOT_ENOUGH_MEMORY;
        return false;
    }
    for (ULONG i = 0; i < ignore_cnt; i++) {
        PATCH_IGNORE_RANGE_ r{};
        if (!tt_peek_copy(&r, ignores + i, sizeof(r))) { out_err = 0xC0000005u; return false; }
        if ((uint64_t)r.OffsetInOldFile >= fsize || r.LengthInBytes == 0) continue;
        uint64_t lim = std::min<uint64_t>(r.LengthInBytes, fsize - (uint64_t)r.OffsetInOldFile);
        zeros.push_back({ (uint64_t)r.OffsetInOldFile, (uint64_t)r.OffsetInOldFile + lim });
    }

    /* Targeted PE header probe for streaming normalization (timestamp, checksum, bound import dir). */
    if (fsize >= 0x40u) {
        uint8_t dos[0x40] = {};
        if (!read_at(0u, dos, sizeof(dos))) { out_err = ERROR_GEN_FAILURE_; return false; }
        if (dos[0] == 'M' && dos[1] == 'Z') {
            uint32_t lfanew = 0;
            memcpy(&lfanew, dos + 0x3C, 4);
            if (lfanew >= 0x40u && (uint64_t)lfanew <= fsize - 24u) {
                uint8_t coff[24] = {};
                if (!read_at((uint64_t)lfanew, coff, sizeof(coff))) { out_err = ERROR_GEN_FAILURE_; return false; }
                if (memcmp(coff, "PE\0\0", 4) == 0) {
                    uint16_t opt_sz = 0;
                    memcpy(&opt_sz, coff + 20, 2);
                    uint64_t opt_off = (uint64_t)lfanew + 24u;
                    if (opt_sz >= 68u && opt_off <= fsize && (uint64_t)opt_sz <= fsize - opt_off) {
                        uint8_t opt[208] = {};
                        size_t opt_read = std::min<size_t>(opt_sz, sizeof(opt));
                        if (!read_at(opt_off, opt, opt_read)) { out_err = ERROR_GEN_FAILURE_; return false; }
                        uint16_t magic = 0;
                        memcpy(&magic, opt, 2);
                        if (magic == 0x10B || magic == 0x20B) {
                            if (!(flags & PATCH_OPT_NO_TIMESTAMP_))
                                zeros.push_back({ (uint64_t)lfanew + 8u, (uint64_t)lfanew + 12u });
                            if (!(flags & PATCH_OPT_NO_CHECKSUM_))
                                zeros.push_back({ opt_off + 64u, opt_off + 68u });
                            if (!(flags & PATCH_OPT_NO_BINDFIX_)) {
                                size_t nrva_rel = (magic == 0x20B ? 108u : 92u);
                                size_t min_opt  = (magic == 0x20B ? 208u : 192u);
                                if (opt_sz >= min_opt) {
                                    uint32_t num_rva = 0;
                                    memcpy(&num_rva, opt + nrva_rel, 4);
                                    if (num_rva > 11u) {
                                        uint64_t dd_off = opt_off + (magic == 0x20B ? 112u : 96u) + 11u * 8u;
                                        zeros.push_back({ dd_off, dd_off + 8u });
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    constexpr size_t kChunk = 65536u;
    std::unique_ptr<uint8_t, decltype(&free)> chunk((uint8_t *)malloc(kChunk), free);
    if (!chunk) { out_err = ERROR_NOT_ENOUGH_MEMORY; return false; }

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) { out_err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    bool ok = (EVP_DigestInit_ex(ctx, EVP_md5(), nullptr) == 1);
    uint64_t pos = 0;
    while (ok && pos < fsize) {
        size_t want = (fsize - pos) < kChunk ? (size_t)(fsize - pos) : kChunk;
        if (!read_at(pos, chunk.get(), want)) {
            EVP_MD_CTX_free(ctx);
            out_err = ERROR_GEN_FAILURE_;
            return false;
        }
        uint64_t cend = pos + (uint64_t)want;
        for (const auto &zr : zeros) {
            if (zr.end <= pos || zr.off >= cend) continue;
            uint64_t s = zr.off > pos ? zr.off : pos;
            uint64_t e = zr.end < cend ? zr.end : cend;
            memset(chunk.get() + (size_t)(s - pos), 0, (size_t)(e - s));
        }
        ok = (EVP_DigestUpdate(ctx, chunk.get(), want) == 1);
        pos = cend;
    }
    unsigned char md[16] = {};
    unsigned int mdlen = 0;
    if (ok) ok = (EVP_DigestFinal_ex(ctx, md, &mdlen) == 1);
    EVP_MD_CTX_free(ctx);
    if (!ok || mdlen != 16) { out_err = ERROR_GEN_FAILURE_; return false; }

    char buf[33];
    for (int i = 0; i < 16; i++) snprintf(buf + i * 2, 3, "%02x", md[i]);
    hex_out.assign(buf, 32);
    return true;
}

static bool compute_patch_sig_hex(const uint8_t *raw_buf, ULONG fsize, ULONG flags, const PATCH_OPTION_DATA_ *opts,
                                  ULONG ignore_cnt, const PATCH_IGNORE_RANGE_ *ignores,
                                  ULONG retain_cnt, const PATCH_RETAIN_RANGE_ *retains,
                                  std::string &hex_out, DWORD &out_err)
{
    return compute_patch_sig_stream(
        (uint64_t)fsize,
        [raw_buf, fsize](uint64_t off, void *dst, size_t n) -> bool {
            if (n == 0) return true;
            if (!raw_buf || off > (uint64_t)fsize || n > (uint64_t)fsize - off) return false;
            return tt_peek_copy(dst, raw_buf + (size_t)off, n);
        },
        flags, opts, ignore_cnt, ignores, retain_cnt, retains, hex_out, out_err);
}

static Pa19FileWork *make_pa19_file_work_a(const char *patch, const char *old_f, const char *new_f, bool need_new)
{
    std::string pa, oa, na;
    if (!patch || !probe_astr(patch, pa)) { tt_set_last_error(3 /* ERROR_PATH_NOT_FOUND */); return nullptr; }
    if (old_f && !probe_astr(old_f, oa)) { tt_set_last_error(3 /* ERROR_PATH_NOT_FOUND */); return nullptr; }
    if (need_new && (!new_f || !probe_astr(new_f, na))) { tt_set_last_error(3 /* ERROR_PATH_NOT_FOUND */); return nullptr; }
    auto *fw = new (std::nothrow) Pa19FileWork();
    if (!fw) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    fw->patch_w = ansi_to_u16(pa);
    if (old_f) { fw->old_w = ansi_to_u16(oa); fw->has_old = true; }
    if (need_new) { fw->new_w = ansi_to_u16(na); fw->has_new = true; }
    return fw;
}

static Pa19FileWork *make_pa19_file_work_w(const WCHAR *patch, const WCHAR *old_f, const WCHAR *new_f, bool need_new)
{
    auto *fw = new (std::nothrow) Pa19FileWork();
    if (!fw) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    if (!patch || !probe_wstr(patch, fw->patch_w) ||
        (old_f && !probe_wstr(old_f, fw->old_w)) ||
        (need_new && (!new_f || !probe_wstr(new_f, fw->new_w)))) {
        delete fw;
        tt_set_last_error(3 /* ERROR_PATH_NOT_FOUND */);
        return nullptr;
    }
    fw->has_old = old_f != nullptr;
    fw->has_new = need_new;
    return fw;
}

static WINAPI BOOL tt_TestApplyPatchToFileA(const char *patch, const char *old_f, ULONG flags)
{
    Pa19FileWork *fw = make_pa19_file_work_a(patch, old_f, nullptr, false);
    return fw ? apply_pa19_files_work(fw, flags, nullptr, nullptr, true) : FALSE;
}

static WINAPI BOOL tt_TestApplyPatchToFileW(const WCHAR *patch, const WCHAR *old_f, ULONG flags)
{
    Pa19FileWork *fw = make_pa19_file_work_w(patch, old_f, nullptr, false);
    return fw ? apply_pa19_files_work(fw, flags, nullptr, nullptr, true) : FALSE;
}

static WINAPI BOOL tt_TestApplyPatchToFileByHandles(HANDLE h_patch, HANDLE h_old, ULONG flags)
{
    return apply_pa19_handles(h_patch, h_old, nullptr, flags, nullptr, nullptr, true);
}

static DWORD stage_guest_patch_buf(const uint8_t *src, ULONG sz, tt::TryBuf &out)
{
    if (!sz) return ERROR_SUCCESS;
    if (!src || !tt_mem_readable(src, sz)) return 0xC0000005u /* STATUS_ACCESS_VIOLATION */;
    if (!out.resize(sz)) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_peek_copy(out.bytes(), src, sz)) { out.reset(); return 0xC0000005u; }
    return ERROR_SUCCESS;
}

static WINAPI BOOL tt_TestApplyPatchToFileByBuffers(BYTE *patch_buf, ULONG patch_sz, BYTE *old_buf, ULONG old_sz,
                                                    ULONG *new_sz, ULONG flags)
{
    tt::TryBuf ps, os;
    DWORD err = stage_guest_patch_buf(patch_buf, patch_sz, ps);
    if (err == ERROR_SUCCESS) err = stage_guest_patch_buf(old_buf, old_sz, os);
    if (err == ERROR_SUCCESS)
        err = apply_pa19_buffers(ps.size() ? ps.bytes() : patch_buf, patch_sz,
                                 os.size() ? os.bytes() : old_buf, old_sz,
                                 nullptr, 0, new_sz, nullptr, flags, nullptr, nullptr, true);
    tt_set_last_error(err);
    return err == ERROR_SUCCESS;
}

static WINAPI BOOL tt_ApplyPatchToFileExA(const char *patch, const char *old_f, const char *new_f, ULONG flags,
                                          patch_progress_cb_t cb, void *ctx)
{
    Pa19FileWork *fw = make_pa19_file_work_a(patch, old_f, new_f, true);
    return fw ? apply_pa19_files_work(fw, flags, cb, ctx, false) : FALSE;
}

static WINAPI BOOL tt_ApplyPatchToFileA(const char *patch, const char *old_f, const char *new_f, ULONG flags)
{
    return tt_ApplyPatchToFileExA(patch, old_f, new_f, flags, nullptr, nullptr);
}

static WINAPI BOOL tt_ApplyPatchToFileExW(const WCHAR *patch, const WCHAR *old_f, const WCHAR *new_f, ULONG flags,
                                          patch_progress_cb_t cb, void *ctx)
{
    Pa19FileWork *fw = make_pa19_file_work_w(patch, old_f, new_f, true);
    return fw ? apply_pa19_files_work(fw, flags, cb, ctx, false) : FALSE;
}

static WINAPI BOOL tt_ApplyPatchToFileW(const WCHAR *patch, const WCHAR *old_f, const WCHAR *new_f, ULONG flags)
{
    return tt_ApplyPatchToFileExW(patch, old_f, new_f, flags, nullptr, nullptr);
}

static WINAPI BOOL tt_ApplyPatchToFileByHandlesEx(HANDLE h_patch, HANDLE h_old, HANDLE h_new, ULONG flags,
                                                  patch_progress_cb_t cb, void *ctx)
{
    return apply_pa19_handles(h_patch, h_old, h_new, flags, cb, ctx, false);
}

static WINAPI BOOL tt_ApplyPatchToFileByHandles(HANDLE h_patch, HANDLE h_old, HANDLE h_new, ULONG flags)
{
    return apply_pa19_handles(h_patch, h_old, h_new, flags, nullptr, nullptr, false);
}

static WINAPI BOOL tt_ApplyPatchToFileByBuffers(BYTE *patch_buf, ULONG patch_sz, BYTE *old_buf, ULONG old_sz,
                                                BYTE **new_buf, ULONG new_buf_sz, ULONG *new_sz, FILETIME_ *new_time,
                                                ULONG flags, patch_progress_cb_t cb, void *ctx)
{
    if (!(flags & APPLY_OPT_TEST_ONLY_) && !new_buf) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    struct BufSnap { tt::TryBuf ps, os; };
    auto *snap = new (std::nothrow) BufSnap();
    if (!snap) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo snap_undo(snap, [](void *p) { delete static_cast<BufSnap *>(p); });
    DWORD err = stage_guest_patch_buf(patch_buf, patch_sz, snap->ps);
    if (err == ERROR_SUCCESS) err = stage_guest_patch_buf(old_buf, old_sz, snap->os);
    if (err == ERROR_SUCCESS)
        err = apply_pa19_buffers(snap->ps.size() ? snap->ps.bytes() : patch_buf, patch_sz,
                                 snap->os.size() ? snap->os.bytes() : old_buf, old_sz,
                                 new_buf, new_buf_sz, new_sz, new_time,
                                 flags, cb, ctx, false);
    snap_undo.end();
    delete snap;
    tt_set_last_error(err);
    return err == ERROR_SUCCESS;
}

static WINAPI BOOL tt_GetFilePatchSignatureByBuffer(BYTE *buf, ULONG fsize, ULONG flags, void *opts,
                                                    ULONG ig_cnt, PATCH_IGNORE_RANGE_ *igs,
                                                    ULONG ret_cnt, PATCH_RETAIN_RANGE_ *rets,
                                                    ULONG bufsize, char *out_buf)
{
    if (fsize > 0 && (!buf || !tt_mem_readable(buf, fsize))) {
        tt_set_last_error(0xC0000005u /* STATUS_ACCESS_VIOLATION */);
        return FALSE;
    }
    if (bufsize < 33) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!out_buf || !tt_mem_writable(out_buf, 33)) {
        tt_set_last_error(0xC0000005u /* STATUS_ACCESS_VIOLATION */);
        return FALSE;
    }
    std::string hex;
    DWORD err = 0;
    if (!compute_patch_sig_hex(buf, fsize, flags, (const PATCH_OPTION_DATA_ *)opts, ig_cnt, igs, ret_cnt, rets, hex, err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (!tt_probe_poke_copy(out_buf, hex.c_str(), 33)) {
        tt_set_last_error(0xC0000005u /* STATUS_ACCESS_VIOLATION */);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_GetFilePatchSignatureByHandle(HANDLE h, ULONG flags, void *opts,
                                                    ULONG ig_cnt, PATCH_IGNORE_RANGE_ *igs,
                                                    ULONG ret_cnt, PATCH_RETAIN_RANGE_ *rets,
                                                    ULONG bufsize, char *out_buf)
{
    if (!h || h == (HANDLE)(intptr_t)-1) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    typedef BOOL (WINAPI *gfs_t)(HANDLE, int64_t *);
    typedef BOOL (WINAPI *sfpe_t)(HANDLE, int64_t, int64_t *, DWORD);
    auto pSize = P2_API("kernel32", "GetFileSizeEx", gfs_t);
    auto pSeek = P2_API("kernel32", "SetFilePointerEx", sfpe_t);
    int64_t fsz = 0, orig_pos = 0;
    if (!pSize || !pSeek || !pSize(h, &fsz) || fsz < 0 || !pSeek(h, 0, &orig_pos, 1 /* FILE_CURRENT */)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (bufsize < 33) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!out_buf || !tt_mem_writable(out_buf, 33)) {
        tt_set_last_error(0xC0000005u /* STATUS_ACCESS_VIOLATION */);
        return FALSE;
    }
    int64_t cur_pos = orig_pos;
    std::string hex;
    DWORD err = 0;
    bool ok = compute_patch_sig_stream(
        (uint64_t)fsz,
        [&](uint64_t off, void *dst, size_t n) -> bool {
            if (n == 0) return true;
            if ((int64_t)off != cur_pos) {
                if (!pSeek(h, (int64_t)off, nullptr, 0 /* FILE_BEGIN */)) return false;
                cur_pos = (int64_t)off;
            }
            uint8_t *p = (uint8_t *)dst;
            size_t done = 0;
            while (done < n) {
                DWORD want = (DWORD)std::min<size_t>(n - done, 65536u);
                DWORD rd = 0;
                if (!tt_file_read_host(h, p + done, want, &rd, nullptr) || rd == 0) return false;
                done += rd;
                cur_pos += (int64_t)rd;
            }
            return true;
        },
        flags, (const PATCH_OPTION_DATA_ *)opts, ig_cnt, igs, ret_cnt, rets, hex, err);
    pSeek(h, 0, nullptr, 0 /* FILE_BEGIN */);
    if (!ok) {
        tt_set_last_error(err ? err : ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!tt_probe_poke_copy(out_buf, hex.c_str(), 33)) {
        tt_set_last_error(0xC0000005u /* STATUS_ACCESS_VIOLATION */);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static bool compute_patch_sig_unix_file(const std::string &path, ULONG flags, void *opts,
                                        ULONG ig_cnt, PATCH_IGNORE_RANGE_ *igs,
                                        ULONG ret_cnt, PATCH_RETAIN_RANGE_ *rets,
                                        std::string &hex, DWORD &err)
{
    err = 3 /* ERROR_PATH_NOT_FOUND */;
    if (path.empty()) return false;
    struct stat st{};
    int fd = tt_open_regular_ro(path.c_str(), &st, /*nofollow=*/true);
    if (fd < 0 || st.st_size < 0) {
        if (fd >= 0) close(fd);
        err = 3 /* ERROR_PATH_NOT_FOUND */;
        return false;
    }
    bool ok = compute_patch_sig_stream(
        (uint64_t)st.st_size,
        [fd](uint64_t off, void *dst, size_t n) -> bool { return tt_pread_all(fd, dst, n, off); },
        flags, (const PATCH_OPTION_DATA_ *)opts, ig_cnt, igs, ret_cnt, rets, hex, err);
    close(fd);
    return ok;
}

static WINAPI BOOL tt_GetFilePatchSignatureA(const char *file, ULONG flags, void *opts,
                                             ULONG ig_cnt, PATCH_IGNORE_RANGE_ *igs,
                                             ULONG ret_cnt, PATCH_RETAIN_RANGE_ *rets,
                                             ULONG bufsize, char *out_buf)
{
    std::string fa;
    if (!file || !probe_astr(file, fa) || fa.empty()) { tt_set_last_error(3 /* ERROR_PATH_NOT_FOUND */); return FALSE; }
    if (bufsize < 33) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!out_buf || !tt_mem_writable(out_buf, 33)) { tt_set_last_error(0xC0000005u); return FALSE; }
    std::string hex;
    DWORD err = 0;
    if (!compute_patch_sig_unix_file(win_to_unix_u16(ansi_to_u16(fa)), flags, opts, ig_cnt, igs, ret_cnt, rets, hex, err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (!tt_probe_poke_copy(out_buf, hex.c_str(), 33)) { tt_set_last_error(0xC0000005u); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_GetFilePatchSignatureW(const WCHAR *file, ULONG flags, void *opts,
                                             ULONG ig_cnt, PATCH_IGNORE_RANGE_ *igs,
                                             ULONG ret_cnt, PATCH_RETAIN_RANGE_ *rets,
                                             ULONG bufsize, WCHAR *out_buf)
{
    u16str fw;
    if (!file || !probe_wstr(file, fw) || fw.empty()) { tt_set_last_error(3 /* ERROR_PATH_NOT_FOUND */); return FALSE; }
    if (bufsize < 33 * sizeof(WCHAR)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!out_buf || !tt_mem_writable(out_buf, 33 * sizeof(WCHAR))) { tt_set_last_error(0xC0000005u); return FALSE; }
    std::string hex;
    DWORD err = 0;
    if (!compute_patch_sig_unix_file(win_to_unix_u16(fw), flags, opts, ig_cnt, igs, ret_cnt, rets, hex, err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    WCHAR wsig[33];
    for (int i = 0; i <= 32; i++) wsig[i] = (WCHAR)(unsigned char)hex[(size_t)i];
    if (!tt_probe_poke_copy(out_buf, wsig, sizeof(wsig))) { tt_set_last_error(0xC0000005u); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI int tt_NormalizeFileForPatchSignature(void *buf, ULONG fsize, ULONG flags, PATCH_OPTION_DATA_ *opts,
                                                    ULONG new_coff_base, ULONG new_coff_time,
                                                    ULONG ig_cnt, PATCH_IGNORE_RANGE_ *igs,
                                                    ULONG ret_cnt, PATCH_RETAIN_RANGE_ *rets)
{
    DWORD err = 0;
    int r = normalize_buffer_impl((uint8_t *)buf, fsize, flags, opts, new_coff_base, new_coff_time,
                                  ig_cnt, igs, ret_cnt, rets, err);
    if (r == 0) tt_set_last_error(err);
    return r;
}

} // namespace

/* ================================================================== Export Tables */

TT_EXPORTS("faultrep", faultrep,
    TT_X(AddERExcludedApplicationA),
    TT_X(AddERExcludedApplicationW),
    TT_X(CreateMinidumpA),
    TT_X(CreateMinidumpW),
    TT_X(ReportEREvent),
    TT_X(ReportEREventDW),
    TT_X(ReportFault),
    TT_X(ReportFaultDWM),
    TT_X(ReportFaultFromQueue),
    TT_X(ReportFaultToQueue),
    TT_X(ReportHang),
    TT_X(ReportKernelFaultA),
    TT_X(ReportKernelFaultDWW),
    TT_X(ReportKernelFaultW),
    { "DllCanUnloadNow", (void *)tt_faultrep_DllCanUnloadNow })

TT_EXPORTS("wimgapi", wimgapi,
    TT_X(WIMApplyImage),
    TT_X(WIMCaptureImage),
    TT_X(WIMCloseHandle),
    TT_X(WIMCommitImageHandle),
    TT_X(WIMCopyFile),
    TT_X(WIMCreateFile),
    TT_X(WIMCreateImageFile),
    TT_X(WIMDeleteImage),
    TT_X(WIMDeleteImageMounts),
    TT_X(WIMEnumImageFiles),
    TT_X(WIMExportImage),
    TT_X(WIMExtractImagePath),
    TT_X(WIMFindFirstImageFile),
    TT_X(WIMFindNextImageFile),
    TT_X(WIMGetAttributes),
    TT_X(WIMGetImageCount),
    TT_X(WIMGetImageInformation),
    TT_X(WIMGetMessageCallbackCount),
    TT_X(WIMGetMountedImageHandle),
    TT_X(WIMGetMountedImageInfo),
    TT_X(WIMGetMountedImageInfoFromFile),
    TT_X(WIMGetMountedImages),
    TT_X(WIMInitFileIOCallbacks),
    TT_X(WIMLoadImage),
    TT_X(WIMMountImage),
    TT_X(WIMMountImageHandle),
    TT_X(WIMReadImageFile),
    TT_X(WIMRegisterLogFile),
    TT_X(WIMRegisterMessageCallback),
    TT_X(WIMRemountImage),
    TT_X(WIMSetBootImage),
    TT_X(WIMSetFileIOCallbackTemporaryPath),
    TT_X(WIMSetImageInformation),
    TT_X(WIMSetReferenceFile),
    TT_X(WIMSetTemporaryFile),
    TT_X(WIMSetTemporaryPath),
    TT_X(WIMSplitFile),
    TT_X(WIMUnmountImage),
    TT_X(WIMUnmountImageHandle),
    { "WIMUmountImage", (void *)tt_WIMUnmountImage },
    { "WIMUmountImageHandle", (void *)tt_WIMUnmountImageHandle },
    TT_X(WIMUnregisterLogFile),
    TT_X(WIMUnregisterMessageCallback))

TT_EXPORTS("sxs", sxs,
    TT_X(CreateAssemblyCache),
    TT_X(CreateAssemblyNameObject),
    TT_X(SxsLookupClrGuid),
    TT_X(SxspGenerateManifestPathOnAssemblyIdentity))

TT_EXPORTS("mstask", mstask,
    TT_X(ConvertAtJobsToTasks),
    TT_X(GetNetScheduleAccountInformation),
    TT_X(SetNetScheduleAccountInformation),
    TT_X(SAGetAccountInformation),
    TT_X(SASetAccountInformation),
    TT_X(SAGetNSAccountInformation),
    TT_X(SASetNSAccountInformation),
    TT_X(NetrJobAdd),
    TT_X(NetrJobDel),
    TT_X(NetrJobEnum),
    TT_X(NetrJobGetInfo),
    { "_ConvertAtJobsToTasks@0",             (void *)tt_ConvertAtJobsToTasks },
    { "_GetNetScheduleAccountInformation@12",(void *)tt_GetNetScheduleAccountInformation },
    { "_SetNetScheduleAccountInformation@12",(void *)tt_SetNetScheduleAccountInformation },
    { "_SAGetAccountInformation@16",         (void *)tt_SAGetAccountInformation },
    { "_SASetAccountInformation@20",         (void *)tt_SASetAccountInformation },
    { "_SAGetNSAccountInformation@12",       (void *)tt_SAGetNSAccountInformation },
    { "_SASetNSAccountInformation@12",       (void *)tt_SASetNSAccountInformation },
    { "_NetrJobAdd@12",          (void *)tt_NetrJobAdd },
    { "_NetrJobDel@12",          (void *)tt_NetrJobDel },
    { "_NetrJobEnum@20",         (void *)tt_NetrJobEnum },
    { "_NetrJobGetInfo@12",      (void *)tt_NetrJobGetInfo },
    { "DllGetClassObject",       (void *)tt_mstask_DllGetClassObject },
    { "_DllGetClassObject@12",   (void *)tt_mstask_DllGetClassObject },
    { "DllCanUnloadNow",         (void *)tt_mstask_DllCanUnloadNow },
    { "_DllCanUnloadNow@0",      (void *)tt_mstask_DllCanUnloadNow },
    { "DllRegisterServer",       (void *)tt_mstask_DllRegisterServer },
    { "DllUnregisterServer",     (void *)tt_mstask_DllUnregisterServer })

TT_EXPORTS("mspatcha", mspatcha,
    TT_X(ApplyPatchToFileA),
    TT_X(ApplyPatchToFileW),
    TT_X(ApplyPatchToFileExA),
    TT_X(ApplyPatchToFileExW),
    TT_X(ApplyPatchToFileByHandles),
    TT_X(ApplyPatchToFileByHandlesEx),
    TT_X(ApplyPatchToFileByBuffers),
    TT_X(TestApplyPatchToFileA),
    TT_X(TestApplyPatchToFileW),
    TT_X(TestApplyPatchToFileByHandles),
    TT_X(TestApplyPatchToFileByBuffers),
    TT_X(GetFilePatchSignatureA),
    TT_X(GetFilePatchSignatureW),
    TT_X(GetFilePatchSignatureByHandle),
    TT_X(GetFilePatchSignatureByBuffer),
    TT_X(NormalizeFileForPatchSignature))
