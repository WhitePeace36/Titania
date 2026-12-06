/*
 * P3-1 Kernel Satellite DLLs:
 *  - winsta.dll   (8 REAL-Wine exports + WinStationFreeMemory)
 *  - vssapi.dll   (7 REAL-Wine exports + DllCanUnloadNow, x86_64 & i386 C++ mangled ABI)
 *  - tbs.dll      (3 REAL-Wine exports + Tbsip_Context_Close)
 *  - virtdisk.dll (3 REAL-Wine exports + CloseHandle-compatible virtdisk tracking)
 *  - cldapi.dll   (2 REAL-Wine exports)
 *  - vdmdbg.dll   (2 REAL-Wine exports)
 *  - srclient.dll (2 REAL-Wine exports, also on sfc/sfc_os per Windows forwarders)
 *  - wofutil.dll  (2 REAL-Wine exports)
 */
#include "titania.h"
#include "com.h"
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <map>
#include <set>
#include <string>
#include <vector>

/* ================================================================== 1. winsta.dll */

namespace {

struct SESSIONIDW_ {
    DWORD SessionId;
    WCHAR WinStationName[34];
    DWORD State; /* 0 = State_Active */
};

struct WINSTATIONINFORMATIONW_ {
    DWORD ConnectState;
    WCHAR WinStationName[34];
    DWORD LogonId;
    ULONGLONG ConnectTime;
    ULONGLONG DisconnectTime;
    ULONGLONG LastInputTime;
    ULONGLONG LogonTime;
    BYTE Status[140]; /* PROTOCOLSTATUS placeholder */
    WCHAR Domain[18];
    WCHAR UserName[21];
    ULONGLONG CurrentTime;
};

struct WINSTATIONINFORMATIONA_ {
    DWORD ConnectState;
    char  WinStationName[34];
    DWORD LogonId;
    ULONGLONG ConnectTime;
    ULONGLONG DisconnectTime;
    ULONGLONG LastInputTime;
    ULONGLONG LogonTime;
    BYTE Status[140];
    char Domain[18];
    char UserName[21];
    ULONGLONG CurrentTime;
};

struct UNICODE_STR_ {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
};

struct TS_SYS_PROCESS_INFORMATION_ {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    ULONGLONG SpareLi1;
    ULONGLONG SpareLi2;
    ULONGLONG SpareLi3;
    ULONGLONG CreateTime;
    ULONGLONG UserTime;
    ULONGLONG KernelTime;
    UNICODE_STR_ ImageName;
    LONG  BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
};

struct TS_ALL_PROCESSES_INFO_ {
    TS_SYS_PROCESS_INFORMATION_ *pTsProcessInfo;
    DWORD SizeOfSid;
    void *pSid;
};

pthread_mutex_t g_winsta_lock = PTHREAD_MUTEX_INITIALIZER;
std::set<HWND> g_console_notify_hwnds;

void get_user_name_w(WCHAR *buf, DWORD cap)
{
    typedef BOOL (WINAPI *gun_t)(WCHAR *, DWORD *);
    static void *s;
    auto gun = (gun_t)tt_cached_builtin(&s, "advapi32", "GetUserNameW");
    DWORD sz = cap;
    if (gun && gun(buf, &sz)) return;
    static const char16_t def[] = u"user";
    size_t n = std::min<size_t>(sizeof(def) / 2, cap);
    memcpy(buf, def, n * 2);
    if (cap) buf[cap - 1] = 0;
}

void get_computer_name_w(WCHAR *buf, DWORD cap)
{
    typedef BOOL (WINAPI *gcn_t)(WCHAR *, DWORD *);
    static void *s;
    auto gcn = (gcn_t)tt_cached_builtin(&s, "kernel32", "GetComputerNameW");
    DWORD sz = cap;
    if (gcn && gcn(buf, &sz)) return;
    static const char16_t def[] = u"WORKGROUP";
    size_t n = std::min<size_t>(sizeof(def) / 2, cap);
    memcpy(buf, def, n * 2);
    if (cap) buf[cap - 1] = 0;
}

/* Build a standard S-1-5-21-... user SID (28 bytes) */
void build_default_user_sid(BYTE sid[28])
{
    memset(sid, 0, 28);
    sid[0] = 1; /* Revision */
    sid[1] = 5; /* SubAuthorityCount */
    sid[7] = 5; /* SECURITY_NT_AUTHORITY */
    DWORD sub[5] = { 21, 0x12345678u, 0x23456789u, 0x3456789Au, 1000 };
    memcpy(sid + 8, sub, sizeof(sub));
}

} /* anonymous namespace */

static WINAPI BOOLEAN tt_WinStationEnumerateW(HANDLE hServer, SESSIONIDW_ **ppSessionIds, DWORD *pCount)
{
    (void)hServer;
    if (!ppSessionIds || !pCount || !tt_mem_writable(ppSessionIds, sizeof(*ppSessionIds)) || !tt_mem_writable(pCount, sizeof(*pCount))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto *arr = (SESSIONIDW_ *)tt_local_alloc(sizeof(SESSIONIDW_), true);
    if (!arr) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    arr[0].SessionId = 1;
    static const char16_t con[] = u"Console";
    memcpy(arr[0].WinStationName, con, sizeof(con));
    arr[0].State = 0; /* State_Active */
    *ppSessionIds = arr;
    *pCount = 1;
    return TRUE;
}

static WINAPI BOOLEAN tt_WinStationFreeMemory(void *pBuffer)
{
    if (pBuffer) {
        typedef HANDLE (WINAPI *lf_t)(HANDLE);
        static void *s;
        auto lf = (lf_t)tt_cached_builtin(&s, "kernel32", "LocalFree");
        if (lf) lf(pBuffer);
    }
    return TRUE;
}

static WINAPI BOOLEAN tt_WinStationGetAllProcesses(HANDLE hServer, ULONG Level, ULONG *pNumberOfProcesses, void **ppProcessList)
{
    (void)hServer;
    if (Level != 0 || !pNumberOfProcesses || !ppProcessList ||
        !tt_mem_writable(pNumberOfProcesses, sizeof(*pNumberOfProcesses)) ||
        !tt_mem_writable(ppProcessList, sizeof(*ppProcessList))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    typedef DWORD (WINAPI *gpid_t)(void);
    static void *s;
    auto gpid = (gpid_t)tt_cached_builtin(&s, "kernel32", "GetCurrentProcessId");
    DWORD pid = gpid ? gpid() : (DWORD)getpid();

    static const char16_t img[] = u"process.exe";
    size_t total = sizeof(TS_ALL_PROCESSES_INFO_) + sizeof(TS_SYS_PROCESS_INFORMATION_) + 28 + sizeof(img);
    BYTE *mem = (BYTE *)tt_local_alloc(total, true);
    if (!mem) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto *info = (TS_ALL_PROCESSES_INFO_ *)mem;
    auto *proc = (TS_SYS_PROCESS_INFORMATION_ *)(mem + sizeof(TS_ALL_PROCESSES_INFO_));
    BYTE *sid  = mem + sizeof(TS_ALL_PROCESSES_INFO_) + sizeof(TS_SYS_PROCESS_INFORMATION_);
    WCHAR *nm  = (WCHAR *)(sid + 28);
    build_default_user_sid(sid);
    memcpy(nm, img, sizeof(img));
    proc->NumberOfThreads = 1;
    proc->UniqueProcessId = pid;
    proc->SessionId = 1;
    proc->ImageName.Length = (USHORT)(sizeof(img) - 2);
    proc->ImageName.MaximumLength = (USHORT)sizeof(img);
    proc->ImageName.Buffer = nm;
    info->pTsProcessInfo = proc;
    info->SizeOfSid = 28;
    info->pSid = sid;
    *pNumberOfProcesses = 1;
    *ppProcessList = info;
    return TRUE;
}

static WINAPI BOOLEAN tt_WinStationGetProcessSid(HANDLE hServer, DWORD ProcessId, ULONGLONG ProcessStartTime, void *pProcessUserSid, DWORD *dwSidSize)
{
    (void)hServer; (void)ProcessId; (void)ProcessStartTime;
    if (!dwSidSize || !tt_mem_writable(dwSidSize, sizeof(*dwSidSize))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    constexpr DWORD SID_LEN = 28;
    if (!pProcessUserSid || *dwSidSize < SID_LEN) {
        *dwSidSize = SID_LEN;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(pProcessUserSid, SID_LEN)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    build_default_user_sid((BYTE *)pProcessUserSid);
    *dwSidSize = SID_LEN;
    return TRUE;
}

static WINAPI BOOLEAN tt_WinStationQueryInformationW(HANDLE hServer, ULONG SessionId, int InfoClass,
                                                     void *pBuffer, ULONG BufferLength, ULONG *pReturnLength)
{
    (void)hServer;
    if (!pReturnLength || !tt_mem_writable(pReturnLength, sizeof(*pReturnLength))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (InfoClass == 8 /* WinStationInformation */) {
        *pReturnLength = sizeof(WINSTATIONINFORMATIONW_);
        if (!pBuffer || BufferLength < sizeof(WINSTATIONINFORMATIONW_)) {
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        if (!tt_mem_writable(pBuffer, sizeof(WINSTATIONINFORMATIONW_))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        WINSTATIONINFORMATIONW_ info = {};
        info.ConnectState = 0; /* State_Active */
        static const char16_t con[] = u"Console";
        memcpy(info.WinStationName, con, sizeof(con));
        info.LogonId = (SessionId == (ULONG)-1) ? 1u : SessionId;
        get_computer_name_w(info.Domain, 18);
        get_user_name_w(info.UserName, 21);
        memcpy(pBuffer, &info, sizeof(info));
        return TRUE;
    }
    if (!pBuffer || !BufferLength) {
        *pReturnLength = 0;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(pBuffer, BufferLength)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    memset(pBuffer, 0, BufferLength);
    *pReturnLength = BufferLength;
    return TRUE;
}

static WINAPI BOOLEAN tt_WinStationQueryInformationA(HANDLE hServer, ULONG SessionId, int InfoClass,
                                                     void *pBuffer, ULONG BufferLength, ULONG *pReturnLength)
{
    (void)hServer;
    if (!pReturnLength || !tt_mem_writable(pReturnLength, sizeof(*pReturnLength))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (InfoClass == 8 /* WinStationInformation */) {
        *pReturnLength = sizeof(WINSTATIONINFORMATIONA_);
        if (!pBuffer || BufferLength < sizeof(WINSTATIONINFORMATIONA_)) {
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        if (!tt_mem_writable(pBuffer, sizeof(WINSTATIONINFORMATIONA_))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        WINSTATIONINFORMATIONW_ winfo = {};
        ULONG wret = 0;
        if (!tt_WinStationQueryInformationW(hServer, SessionId, InfoClass, &winfo, sizeof(winfo), &wret))
            return FALSE;
        WINSTATIONINFORMATIONA_ ainfo = {};
        ainfo.ConnectState = winfo.ConnectState;
        tt_utf16_to_acp(winfo.WinStationName, -1, ainfo.WinStationName, sizeof(ainfo.WinStationName));
        ainfo.LogonId = winfo.LogonId;
        tt_utf16_to_acp(winfo.Domain, -1, ainfo.Domain, sizeof(ainfo.Domain));
        tt_utf16_to_acp(winfo.UserName, -1, ainfo.UserName, sizeof(ainfo.UserName));
        memcpy(pBuffer, &ainfo, sizeof(ainfo));
        return TRUE;
    }
    if (!pBuffer || !BufferLength) {
        *pReturnLength = 0;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(pBuffer, BufferLength)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    memset(pBuffer, 0, BufferLength);
    *pReturnLength = BufferLength;
    return TRUE;
}

static WINAPI BOOLEAN tt_WinStationRegisterConsoleNotification(HANDLE hServer, HWND hWnd, DWORD dwFlags)
{
    (void)hServer; (void)dwFlags;
    if (!hWnd) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    tt::ScopedLock lk(g_winsta_lock);
    g_console_notify_hwnds.insert(hWnd);
    return TRUE;
}

static WINAPI BOOLEAN tt_WinStationUnRegisterConsoleNotification(HANDLE hServer, HWND hWnd)
{
    (void)hServer;
    if (!hWnd) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    tt::ScopedLock lk(g_winsta_lock);
    g_console_notify_hwnds.erase(hWnd);
    return TRUE;
}

static WINAPI HANDLE tt_WinStationVirtualOpen(HANDLE hServer, DWORD SessionId, const char *pVirtualName)
{
    typedef HANDLE (WINAPI *open_t)(HANDLE, DWORD, const char *);
    static void *slot_;
    auto fn = (open_t)tt_cached_builtin(&slot_, "wtsapi32", "WTSVirtualChannelOpen");
    return fn ? fn(hServer, SessionId, pVirtualName) : nullptr;
}

TT_EXPORTS("winsta", winsta,
    TT_X(WinStationEnumerateW), TT_X(WinStationFreeMemory),
    TT_X(WinStationGetAllProcesses), TT_X(WinStationGetProcessSid),
    TT_X(WinStationQueryInformationW), TT_X(WinStationQueryInformationA),
    TT_X(WinStationRegisterConsoleNotification), TT_X(WinStationUnRegisterConsoleNotification),
    TT_X(WinStationVirtualOpen))

/* ================================================================== 2. vssapi.dll */

namespace {

#if TT_64
#define VSS_THISCALL WINAPI
#else
#define VSS_THISCALL __attribute__((thiscall))
#endif

TT_GUID(IID_IVssBackupComponents_, 0x665C1D5F, 0xC218, 0x414D, 0xA0, 0x5D, 0x7F, 0xEF, 0x5F, 0x9D, 0x5C, 0x86);

struct IVssBackupComponents_ : tt::IUnknown {
    virtual HRESULT WINAPI GetWriterComponentsCount(UINT *pcComponents) = 0;
    virtual HRESULT WINAPI GetWriterComponents(UINT iWriter, void **ppWriter) = 0;
    virtual HRESULT WINAPI InitializeForBackup(WCHAR *bstrXML) = 0;
    virtual HRESULT WINAPI SetBackupState(BOOLEAN bSelectComponents, BOOLEAN bBackupBootableSystemState, int backupType, BOOLEAN bPartialFileSupport) = 0;
    virtual HRESULT WINAPI InitializeForRestore(WCHAR *bstrXML) = 0;
    virtual HRESULT WINAPI SetRestoreState(int restoreType) = 0;
    virtual HRESULT WINAPI GatherWriterMetadata(void **pAsync) = 0;
    virtual HRESULT WINAPI GetWriterMetadataCount(UINT *pcWriters) = 0;
    virtual HRESULT WINAPI GetWriterMetadata(UINT iWriter, GUID *pidInstance, void **ppMetadata) = 0;
    virtual HRESULT WINAPI FreeWriterMetadata() = 0;
};

class VssBackupComponentsImpl final : public tt::Com<VssBackupComponentsImpl, IVssBackupComponents_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { return qi(iid, out, { &IID_IVssBackupComponents_ }); }
    HRESULT WINAPI GetWriterComponentsCount(UINT *pc) override { if (!pc) return E_POINTER; *pc = 0; return S_OK; }
    HRESULT WINAPI GetWriterComponents(UINT, void **) override { return E_INVALIDARG; }
    HRESULT WINAPI InitializeForBackup(WCHAR *) override { return S_OK; }
    HRESULT WINAPI SetBackupState(BOOLEAN, BOOLEAN, int, BOOLEAN) override { return S_OK; }
    HRESULT WINAPI InitializeForRestore(WCHAR *) override { return S_OK; }
    HRESULT WINAPI SetRestoreState(int) override { return S_OK; }
    HRESULT WINAPI GatherWriterMetadata(void **) override { return E_NOTIMPL; }
    HRESULT WINAPI GetWriterMetadataCount(UINT *pc) override { if (!pc) return E_POINTER; *pc = 0; return S_OK; }
    HRESULT WINAPI GetWriterMetadata(UINT, GUID *, void **) override { return E_INVALIDARG; }
    HRESULT WINAPI FreeWriterMetadata() override { return S_OK; }
};

struct VssWriterState {
    GUID id = {};
    std::u16string name;
    DWORD usage = 0;
    DWORD source = 0;
    DWORD level = 0;
    bool initialized = false;
    bool subscribed = false;
};

pthread_mutex_t g_vss_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<void *, VssWriterState> g_vss_writers;

static VSS_THISCALL void *vss_writer_ctor(void *self)
{
    if (self) {
        tt::ScopedLock lk(g_vss_lock);
        g_vss_writers[self] = VssWriterState{};
    }
    return self;
}

static VSS_THISCALL void vss_writer_dtor(void *self)
{
    if (self) {
        tt::ScopedLock lk(g_vss_lock);
        g_vss_writers.erase(self);
    }
}

static VSS_THISCALL HRESULT vss_writer_initialize(void *self, GUID idWriter, const WCHAR *wszWriterName,
                                                  DWORD ut, DWORD st, DWORD nLevel, DWORD dwTimeoutFreeze,
                                                  DWORD aws, DWORD bIOThrottlingOnly, const WCHAR *wszWriterInstanceName)
{
    (void)dwTimeoutFreeze; (void)aws; (void)bIOThrottlingOnly; (void)wszWriterInstanceName;
    if (!self || !wszWriterName) return E_INVALIDARG;
    tt::ScopedLock lk(g_vss_lock);
    auto &w = g_vss_writers[self];
    w.id = idWriter;
    w.name = (const char16_t *)wszWriterName;
    w.usage = ut;
    w.source = st;
    w.level = nLevel;
    w.initialized = true;
    return S_OK;
}

static VSS_THISCALL HRESULT vss_writer_subscribe(void *self, DWORD dwEventFlags)
{
    (void)dwEventFlags;
    if (!self) return E_INVALIDARG;
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(self);
    if (it == g_vss_writers.end() || !it->second.initialized) return E_FAIL;
    it->second.subscribed = true;
    return S_OK;
}

static VSS_THISCALL HRESULT vss_writer_unsubscribe(void *self)
{
    if (!self) return E_INVALIDARG;
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(self);
    if (it != g_vss_writers.end()) it->second.subscribed = false;
    return S_OK;
}

} /* anonymous namespace */

static WINAPI HRESULT tt_CreateVssBackupComponentsInternal(void **ppBackup)
{
    if (!ppBackup || !tt_mem_writable(ppBackup, sizeof(*ppBackup))) return E_POINTER;
    auto *obj = new VssBackupComponentsImpl();
    *ppBackup = static_cast<IVssBackupComponents_ *>(obj);
    return S_OK;
}

static WINAPI HRESULT tt_vssapi_DllCanUnloadNow(void) { return S_FALSE; }

TT_EXPORTS("vssapi", vssapi,
    TT_X(CreateVssBackupComponentsInternal),
    { "DllCanUnloadNow", (void *)tt_vssapi_DllCanUnloadNow },
#if TT_64
    { "??0CVssWriter@@QEAA@XZ", (void *)vss_writer_ctor },
    { "??1CVssWriter@@UEAA@XZ", (void *)vss_writer_dtor },
    { "?CreateVssBackupComponents@@YAJPEAPEAVIVssBackupComponents@@@Z", (void *)tt_CreateVssBackupComponentsInternal },
    { "?Initialize@CVssWriter@@QEAAJU_GUID@@PEBGW4VSS_USAGE_TYPE@@W4VSS_SOURCE_TYPE@@W4_VSS_APPLICATION_LEVEL@@KW4VSS_ALTERNATE_WRITER_STATE@@_N1@Z", (void *)vss_writer_initialize },
    { "?Subscribe@CVssWriter@@QEAAJK@Z", (void *)vss_writer_subscribe },
    { "?Unsubscribe@CVssWriter@@QEAAJXZ", (void *)vss_writer_unsubscribe }
#else
    { "??0CVssWriter@@QAE@XZ", (void *)vss_writer_ctor },
    { "??1CVssWriter@@UAE@XZ", (void *)vss_writer_dtor },
    { "?CreateVssBackupComponents@@YGJPAPAVIVssBackupComponents@@@Z", (void *)tt_CreateVssBackupComponentsInternal },
    { "?Initialize@CVssWriter@@QAGJU_GUID@@PBGW4VSS_USAGE_TYPE@@W4VSS_SOURCE_TYPE@@W4_VSS_APPLICATION_LEVEL@@KW4VSS_ALTERNATE_WRITER_STATE@@_N1@Z", (void *)vss_writer_initialize },
    { "?Subscribe@CVssWriter@@QAGJK@Z", (void *)vss_writer_subscribe },
    { "?Unsubscribe@CVssWriter@@QAGJXZ", (void *)vss_writer_unsubscribe }
#endif
)

/* ================================================================== 3. tbs.dll */

namespace {
constexpr UINT32 TBS_SUCCESS_               = 0x00000000u;
constexpr UINT32 TBS_E_BAD_PARAMETER_       = 0x80284002u;
constexpr UINT32 TBS_E_INVALID_CONTEXT_     = 0x80284004u;
constexpr UINT32 TBS_E_BUFFER_TOO_SMALL_    = 0x80284005u;
constexpr UINT32 TBS_E_INVALID_CTX_PARAM_   = 0x80284007u;
constexpr UINT32 TBS_E_TPM_NOT_FOUND_       = 0x8028400Fu;

struct TBS_CONTEXT_PARAMS_ {
    UINT32 version;
};
struct TPM_DEVICE_INFO_ {
    UINT32 structVersion;
    UINT32 tpmVersion;
    UINT32 tpmInterfaceType;
    UINT32 tpmImpRevision;
};
}

static WINAPI UINT32 tt_Tbsi_Context_Create(const TBS_CONTEXT_PARAMS_ *pContextParams, void **phContext)
{
    if (!pContextParams || !tt_mem_readable(pContextParams, sizeof(*pContextParams)))
        return TBS_E_INVALID_CTX_PARAM_;
    if (!phContext || !tt_mem_writable(phContext, sizeof(*phContext)))
        return TBS_E_BAD_PARAMETER_;
    if (pContextParams->version != 1 && pContextParams->version != 2)
        return TBS_E_INVALID_CTX_PARAM_;
    *phContext = nullptr;
    /* No hardware TPM exposed to guest prefix */
    return TBS_E_TPM_NOT_FOUND_;
}

static WINAPI UINT32 tt_Tbsip_Context_Close(void *hContext)
{
    if (!hContext) return TBS_E_INVALID_CONTEXT_;
    return TBS_SUCCESS_;
}

static WINAPI UINT32 tt_Tbsi_GetDeviceInfo(UINT32 Size, void *Info)
{
    if (!Info || !tt_mem_writable(Info, Size)) return TBS_E_BAD_PARAMETER_;
    if (Size < sizeof(TPM_DEVICE_INFO_)) return TBS_E_BUFFER_TOO_SMALL_;
    return TBS_E_TPM_NOT_FOUND_;
}

static WINAPI HRESULT tt_GetDeviceIDString(WCHAR *pszWindowsAIK, ULONG cchWindowsAIK, ULONG *pcchResult, BOOL *pfProtectedByTPM)
{
    if (!pcchResult || !tt_mem_writable(pcchResult, sizeof(*pcchResult)))
        return E_INVALIDARG;
    if (pfProtectedByTPM) {
        if (!tt_mem_writable(pfProtectedByTPM, sizeof(*pfProtectedByTPM))) return E_INVALIDARG;
        *pfProtectedByTPM = FALSE;
    }
    if (pszWindowsAIK && cchWindowsAIK > 0 && tt_mem_writable(pszWindowsAIK, sizeof(WCHAR)))
        pszWindowsAIK[0] = 0;
    *pcchResult = 0;
    return (HRESULT)TBS_E_TPM_NOT_FOUND_;
}

TT_EXPORTS("tbs", tbs,
    TT_X(Tbsi_Context_Create), TT_X(Tbsip_Context_Close),
    TT_X(Tbsi_GetDeviceInfo), TT_X(GetDeviceIDString))

/* ================================================================== 4. virtdisk.dll */

namespace {

struct VIRTUAL_STORAGE_TYPE_ {
    ULONG DeviceId;
    GUID  VendorId;
};

struct STORAGE_DEPENDENCY_INFO_ {
    DWORD Version;
    ULONG NumberEntries;
    /* followed by STORAGE_DEPENDENCY_INFO_TYPE_1/2 entries */
};

struct VirtDiskObj {
    DWORD magic = 0x5644534Bu;
    VIRTUAL_STORAGE_TYPE_ type = {};
    std::u16string win_path;
    bool attached = false;
};

pthread_mutex_t g_vd_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<HANDLE, VirtDiskObj> g_vd_handles;
uintptr_t g_vd_next_handle = 0x56440004u;

} /* anonymous namespace */

static WINAPI DWORD tt_OpenVirtualDisk(VIRTUAL_STORAGE_TYPE_ *vtype, const WCHAR *path, DWORD access_mask,
                                       DWORD flags, void *params, HANDLE *handle)
{
    (void)access_mask; (void)flags; (void)params;
    if (!vtype || !tt_mem_readable(vtype, sizeof(*vtype)) || !path || !path[0] || !handle || !tt_mem_writable(handle, sizeof(*handle)))
        return ERROR_INVALID_PARAMETER;
    *handle = INVALID_HANDLE_VALUE;
    tt::U8 u(path);
    char *up = tt_win_to_unix(u.c_str());
    if (!up) return ERROR_FILE_NOT_FOUND;
    struct stat st;
    int rc = stat(up, &st);
    if (rc != 0 || !S_ISREG(st.st_mode)) {
        free(up);
        return ERROR_FILE_NOT_FOUND;
    }
    /* Inspect VHD ("conectix" at EOF-512) or VHDX ("vhdxfile" at offset 0) */
    FILE *f = fopen(up, "rb");
    free(up);
    if (!f) return ERROR_ACCESS_DENIED;
    BYTE hdr[8] = {}, ftr[8] = {};
    bool valid = false;
    if (fread(hdr, 1, 8, f) == 8 && memcmp(hdr, "vhdxfile", 8) == 0) valid = true;
    if (!valid && st.st_size >= 512) {
        fseek(f, -512, SEEK_END);
        if (fread(ftr, 1, 8, f) == 8 && memcmp(ftr, "conectix", 8) == 0) valid = true;
    }
    if (!valid && vtype->DeviceId == 1 /* ISO */ && st.st_size >= 2048) valid = true;
    fclose(f);
    if (!valid) return 1392 /* ERROR_FILE_CORRUPT */;

    tt::ScopedLock lk(g_vd_lock);
    HANDLE h = (HANDLE)g_vd_next_handle;
    g_vd_next_handle += 4;
    VirtDiskObj obj;
    obj.type = *vtype;
    obj.win_path = (const char16_t *)path;
    obj.attached = false;
    g_vd_handles[h] = std::move(obj);
    *handle = h;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_DetachVirtualDisk(HANDLE h, DWORD flags, ULONG provider_flags)
{
    (void)flags; (void)provider_flags;
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::ScopedLock lk(g_vd_lock);
    auto it = g_vd_handles.find(h);
    if (it == g_vd_handles.end()) return ERROR_INVALID_HANDLE;
    if (!it->second.attached) return 21 /* ERROR_NOT_READY */;
    it->second.attached = false;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_GetStorageDependencyInformation(HANDLE obj, DWORD flags, ULONG size,
                                                       STORAGE_DEPENDENCY_INFO_ *info, ULONG *used)
{
    (void)flags;
    if (!obj || obj == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    if (!info || !tt_mem_writable(info, std::min<ULONG>(size, sizeof(*info)))) return ERROR_INVALID_PARAMETER;
    if (size < sizeof(STORAGE_DEPENDENCY_INFO_)) {
        if (used && tt_mem_writable(used, sizeof(*used))) *used = sizeof(STORAGE_DEPENDENCY_INFO_);
        return ERROR_INSUFFICIENT_BUFFER;
    }
    if (info->Version != 1 && info->Version != 2) return ERROR_INVALID_PARAMETER;
    info->NumberEntries = 0;
    if (used && tt_mem_writable(used, sizeof(*used))) *used = sizeof(STORAGE_DEPENDENCY_INFO_);
    {
        tt::ScopedLock lk(g_vd_lock);
        if (g_vd_handles.count(obj)) return ERROR_SUCCESS;
    }
    if (!tt::handle(obj)) return ERROR_INVALID_HANDLE;
    return 0xC03A0015u /* ERROR_VIRTDISK_NOT_VIRTUAL_DISK */;
}

TT_EXPORTS("virtdisk", virtdisk,
    TT_X(OpenVirtualDisk), TT_X(DetachVirtualDisk), TT_X(GetStorageDependencyInformation))

/* ================================================================== 5. cldapi.dll */

namespace {
struct CF_PLATFORM_INFO_ {
    DWORD BuildNumber;
    DWORD RevisionNumber;
    DWORD IntegrationNumber;
};
}

static WINAPI HRESULT tt_CfGetPlatformInfo(CF_PLATFORM_INFO_ *info)
{
    if (!info || !tt_mem_writable(info, sizeof(*info))) return E_INVALIDARG;
    info->BuildNumber = 19045;
    info->RevisionNumber = 0;
    info->IntegrationNumber = 1;
    return S_OK;
}

static WINAPI HRESULT tt_CfGetPlaceholderInfo(HANDLE file_handle, DWORD info_class, void *buf, DWORD len, DWORD *ret_len)
{
    if (ret_len && tt_mem_writable(ret_len, sizeof(*ret_len))) *ret_len = 0;
    if (!file_handle || file_handle == INVALID_HANDLE_VALUE || !tt::handle(file_handle))
        return (HRESULT)0x80070006u; /* HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE) */
    if (info_class > 1 || !buf || len == 0 || !tt_mem_writable(buf, len))
        return E_INVALIDARG;
    /* Local files in prefix are not cloud-filter placeholders */
    return (HRESULT)0x80070178u; /* HRESULT_FROM_WIN32(ERROR_NOT_A_CLOUD_FILE) */
}

TT_EXPORTS("cldapi", cldapi,
    TT_X(CfGetPlatformInfo), TT_X(CfGetPlaceholderInfo))

/* ================================================================== 6. vdmdbg.dll */

static WINAPI INT tt_VDMEnumProcessWOW(void *fp, LPARAM lparam)
{
    (void)fp; (void)lparam;
    /* No 16-bit NTVDM/WOW processes exist */
    return 0;
}

static WINAPI INT tt_VDMEnumTaskWOW(DWORD pid, void *fp, LPARAM lparam)
{
    (void)pid; (void)fp; (void)lparam;
    return 0;
}

TT_EXPORTS("vdmdbg", vdmdbg,
    TT_X(VDMEnumProcessWOW), TT_X(VDMEnumTaskWOW))

/* ================================================================== 7. srclient.dll (+ sfc / sfc_os) */

namespace {
#pragma pack(push, 1)
struct RESTOREPOINTINFOA_ {
    DWORD    dwEventType;
    DWORD    dwRestorePtType;
    int64_t  llSequenceNumber;
    char     szDescription[64];
};
struct RESTOREPOINTINFOW_ {
    DWORD    dwEventType;
    DWORD    dwRestorePtType;
    int64_t  llSequenceNumber;
    WCHAR    szDescription[256];
};
struct STATEMGRSTATUS_ {
    DWORD    nStatus;
    int64_t  llSequenceNumber;
};
#pragma pack(pop)
static_assert(sizeof(RESTOREPOINTINFOA_) == 80);
static_assert(sizeof(RESTOREPOINTINFOW_) == 528);
static_assert(sizeof(STATEMGRSTATUS_) == 12);

pthread_mutex_t g_sr_lock = PTHREAD_MUTEX_INITIALIZER;
LONGLONG g_sr_next_seq = 1;

BOOL sr_set_restore_point(DWORD event_type, LONGLONG seq_in, STATEMGRSTATUS_ *status)
{
    if (!status || !tt_mem_writable(status, sizeof(*status))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (event_type < 100 || event_type > 103) {
        status->nStatus = ERROR_INVALID_DATA;
        status->llSequenceNumber = 0;
        tt_set_last_error(ERROR_INVALID_DATA);
        return FALSE;
    }
    tt::ScopedLock lk(g_sr_lock);
    if (event_type == 100 /* BEGIN_SYSTEM_CHANGE */ || event_type == 102 /* BEGIN_NESTED_SYSTEM_CHANGE */) {
        LONGLONG seq = g_sr_next_seq++;
        status->nStatus = ERROR_SUCCESS;
        status->llSequenceNumber = seq;
    } else {
        status->nStatus = ERROR_SUCCESS;
        status->llSequenceNumber = seq_in;
    }
    return TRUE;
}
} /* anonymous namespace */

static WINAPI BOOL tt_SRSetRestorePointW(RESTOREPOINTINFOW_ *spec, STATEMGRSTATUS_ *status)
{
    if (!spec || !tt_mem_readable(spec, sizeof(*spec))) {
        if (status && tt_mem_writable(status, sizeof(*status))) status->nStatus = ERROR_INVALID_DATA;
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return sr_set_restore_point(spec->dwEventType, spec->llSequenceNumber, status);
}

static WINAPI BOOL tt_SRSetRestorePointA(RESTOREPOINTINFOA_ *spec, STATEMGRSTATUS_ *status)
{
    if (!spec || !tt_mem_readable(spec, sizeof(*spec))) {
        if (status && tt_mem_writable(status, sizeof(*status))) status->nStatus = ERROR_INVALID_DATA;
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return sr_set_restore_point(spec->dwEventType, spec->llSequenceNumber, status);
}

TT_EXPORTS("srclient", srclient,
    TT_X(SRSetRestorePointW), TT_X(SRSetRestorePointA))

/* srclient!SRSetRestorePointA/W forward to sfc_os (and sfc) on Windows/Wine */
TT_EXPORTS("sfc", sfc_sr,
    TT_X(SRSetRestorePointW), TT_X(SRSetRestorePointA),
    { "SRSetRestorePoint", (void *)tt_SRSetRestorePointW })

/* ================================================================== 8. wofutil.dll */

static WINAPI HRESULT tt_WofIsExternalFile(const WCHAR *filepath, BOOL *is_external, ULONG *provider,
                                           void *ext_info, ULONG *buf_len)
{
    (void)ext_info;
    if (!filepath || !filepath[0]) return E_INVALIDARG;
    if (is_external && !tt_mem_writable(is_external, sizeof(*is_external))) return E_POINTER;
    if (provider && !tt_mem_writable(provider, sizeof(*provider))) return E_POINTER;
    if (buf_len && !tt_mem_writable(buf_len, sizeof(*buf_len))) return E_POINTER;
    tt::U8 u(filepath);
    char *up = tt_win_to_unix(u.c_str());
    if (!up) return (HRESULT)0x80070002u;
    struct stat st;
    bool exists = (stat(up, &st) == 0);
    free(up);
    if (!exists) return (HRESULT)0x80070002u; /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
    if (is_external) *is_external = FALSE;
    if (provider) *provider = 0;
    if (buf_len) *buf_len = 0;
    return S_OK;
}

static WINAPI BOOL tt_WofShouldCompressBinaries(const WCHAR *volume, ULONG *algorithm)
{
    if (!volume || !volume[0] || !algorithm || !tt_mem_writable(algorithm, sizeof(*algorithm))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *algorithm = 0;
    return FALSE;
}

TT_EXPORTS("wofutil", wofutil,
    TT_X(WofIsExternalFile), TT_X(WofShouldCompressBinaries))
