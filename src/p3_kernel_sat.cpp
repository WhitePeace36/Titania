/*
 * P3-1 Kernel Satellite DLLs (100% Wine .spec EAT parity):
 *  - winsta.dll   (95/95 exports)
 *  - vssapi.dll   (82/82 exports, x86_64 & i386 C++ mangled ABI)
 *  - tbs.dll      (22/21 exports)
 *  - virtdisk.dll (21/21 exports + CloseHandle-compatible virtdisk tracking)
 *  - cldapi.dll   (51/51 exports)
 *  - vdmdbg.dll   (19/19 exports)
 *  - srclient.dll (13/13 exports)
 *  - wofutil.dll  (11/11 exports)
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "util/ascii.h"
#include "fingerprint.h"
#include "util/tpm.h"
#include "com.h"
#include "util/com_alloc.h"
#include "util/com_publish.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
template <typename Out>
static inline __attribute__((always_inline)) bool zero_out(Out **out)
{
    return out && tt_probe_out_ptr_ms(reinterpret_cast<void **>(out));
}
#include "util/oleaut_decl.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/read_once.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/endian.h"
#include "util/poll_eintr.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/guid.h"
#include "util/filetime.h"
#include "util/random.h"
#include "util/k32_alloc.h"
#include "util/walk_module.h"
#include "util/win_id.h"
#include "proclist.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <algorithm>
#include <ctype.h>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>
#include <new>

struct tt_window;
WINAPI tt_window *tt_window_get(HWND h);

/* ================================================================== 1. winsta.dll */

namespace {

struct SESSIONIDW_ {
    DWORD SessionId;
    WCHAR WinStationName[34];
    DWORD State; /* 0 = State_Active */
};

struct SESSIONIDA_ {
    DWORD SessionId;
    char  WinStationName[34];
    DWORD State; /* 0 = State_Active */
};

struct WINSTATIONINFORMATIONW_ {
    DWORD ConnectState;
    WCHAR WinStationName[33]; /* 66 bytes -> offset 70, +2 pad -> LogonId at offset 72 matching winternl.h */
    DWORD LogonId;
    BYTE  Reserved3[1140];
};
static_assert(sizeof(WINSTATIONINFORMATIONW_) == 1216);
static_assert(offsetof(WINSTATIONINFORMATIONW_, LogonId) == 72);

struct WINSTATIONINFORMATIONA_ {
    DWORD ConnectState;
    char  WinStationName[33];
    BYTE  Pad1[35];
    DWORD LogonId;
    BYTE  Reserved3[1140];
};
static_assert(sizeof(WINSTATIONINFORMATIONA_) == 1216);
static_assert(offsetof(WINSTATIONINFORMATIONA_, LogonId) == 72);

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

struct alignas(8) TS_COUNTER_ {
    DWORD dwCounterID;
    BOOLEAN bResult;
    BYTE _pad1[3];
    DWORD dwValue;
    DWORD _pad2;
    alignas(8) LONGLONG StartTime;
};
static_assert(offsetof(TS_COUNTER_, dwValue) == 8);
static_assert(offsetof(TS_COUNTER_, StartTime) == 16);
static_assert(sizeof(TS_COUNTER_) == 24);

constexpr DWORD ERROR_CTX_WINSTATION_NOT_FOUND_ = 7022u;
constexpr NTSTATUS STATUS_INVALID_HANDLE_WS_    = (NTSTATUS)0xC0000008u;
constexpr NTSTATUS STATUS_INVALID_PARAM_WS_     = (NTSTATUS)0xC000000Du;
constexpr NTSTATUS STATUS_NOT_SUPPORTED_WS_     = (NTSTATUS)0xC00000BBu;

pthread_mutex_t g_winsta_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<HWND, tt_window *> g_console_notify_hwnds;
std::set<HANDLE> g_winsta_servers;
std::set<HANDLE> g_winsta_lic_handles;
uintptr_t g_winsta_next_srv = 0x57530001u;
uintptr_t g_winsta_next_lic = 0x534C0001u;

WINAPI [[gnu::noinline]] __attribute__((no_stack_protector)) bool winsta_valid_server_slow(HANDLE hServer)
{
    tt::ScopedLock lk(g_winsta_lock);
    return g_winsta_servers.count(hServer) != 0;
}

static inline __attribute__((always_inline)) bool winsta_valid_server(HANDLE hServer)
{
    return !hServer || winsta_valid_server_slow(hServer);
}

WINAPI [[gnu::noinline]] __attribute__((no_stack_protector)) bool winsta_valid_lic_slow(HANDLE hLic)
{
    tt::ScopedLock lk(g_winsta_lock);
    return g_winsta_lic_handles.count(hLic) != 0;
}

static inline __attribute__((always_inline)) bool winsta_valid_lic(HANDLE hLic)
{
    return hLic && winsta_valid_lic_slow(hLic);
}

bool winsta_resolve_session(ULONG id, ULONG *resolved)
{
    if (id == (ULONG)-1 || id == 1u) { if (resolved) *resolved = 1u; return true; }
    if (id == 0u) { if (resolved) *resolved = 0u; return true; }
    return false;
}

bool wstr_ieq_ascii(const WCHAR *ws, const char *asc)
{
    if (!ws || !asc) return false;
    for (size_t i = 0; i < 64; i++) {
        uint16_t wc = 0;
        if (!tt_peek_u16(ws + i, &wc)) return false;
        unsigned char ac = (unsigned char)asc[i];
        if (wc == 0 && ac == 0) return true;
        if (wc > 127 || tt_ascii_tolower((uint32_t)wc) != tt_ascii_tolower((uint32_t)ac)) return false;
    }
    return false;
}

bool astr_ieq_ascii(const char *s, const char *asc)
{
    if (!s || !asc) return false;
    for (size_t i = 0; i < 64; i++) {
        uint8_t sc = 0;
        if (!tt_peek_u8(s + i, &sc)) return false;
        unsigned char ac = (unsigned char)asc[i];
        if (sc == 0 && ac == 0) return true;
        if (tt_ascii_tolower((uint32_t)sc) != tt_ascii_tolower((uint32_t)ac)) return false;
    }
    return false;
}

const BYTE system_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };   /* LocalSystem, S-1-5-18 */

/* Build the canonical S-1-5-21-...-1000 user SID (28 bytes) */
void build_default_user_sid(BYTE sid[28])
{
    tt_fp::user_sid_bytes(sid);
}

/* The processes a program can see (proclist.h) as a chain of TS_SYS_PROCESS_INFORMATION, each with its image's name
 * behind it, in one LocalAlloc block that starts with `head` bytes per process. NULL: out of memory.
 * kernel: per entry, Idle or System (from the same list, so the flags never disagree with the entries) */
BYTE *ts_process_list(size_t head, TS_SYS_PROCESS_INFORMATION_ **first, ULONG *count, std::vector<bool> *kernel = nullptr)
{
    struct item { tt_procinfo p; DWORD handles; ULONG threads; WCHAR *name; size_t name_len, size; };
    std::vector<item> items;
    size_t total = 0;
    for (tt_procinfo &p : tt_visible_processes()) {
        item it{};
        it.threads = (ULONG)tt_process_threads(p, &it.handles).size();
        size_t sl = p.image.find_last_of("\\/");
        it.name = tt_u2w(p.image.c_str() + (sl == std::string::npos ? 0 : sl + 1), -1);
        it.name_len = it.name ? tt_wcslen(it.name) : 0;
        it.size = (sizeof(TS_SYS_PROCESS_INFORMATION_) + (it.name_len + 1) * 2 + 7) & ~(size_t)7;
        if (kernel) kernel->push_back(p.kernel);
        it.p = std::move(p);
        total += it.size;
        items.push_back(std::move(it));
    }
    head = (head * items.size() + 7) & ~(size_t)7;
    BYTE *mem = (BYTE *)tt_local_alloc(head + total, true), *at = mem + head;
    *first = mem ? (TS_SYS_PROCESS_INFORMATION_ *)at : nullptr;
    *count = (ULONG)items.size();
    for (item &it : items) {
        if (mem) {
            auto *proc = (TS_SYS_PROCESS_INFORMATION_ *)at;
            WCHAR *nm = (WCHAR *)(proc + 1);
            proc->NextEntryOffset = &it == &items.back() ? 0 : (ULONG)it.size;
            proc->NumberOfThreads = it.threads;
            proc->UniqueProcessId = tt_win_id(it.p.pid);
            proc->InheritedFromUniqueProcessId = tt_win_id(it.p.ppid);
            proc->HandleCount = it.handles;
            proc->SessionId = it.p.session;
            proc->ImageName.Length = (USHORT)(it.name_len * 2);
            proc->ImageName.MaximumLength = it.name_len ? (USHORT)(it.name_len * 2 + 2) : 0;
            proc->ImageName.Buffer = it.name_len ? nm : nullptr;   /* Idle's: {0, 0, NULL}, as SystemProcessInformation */
            if (it.name) memcpy(nm, it.name, it.name_len * 2);
            at += it.size;
        }
        free(it.name);
    }
    return mem;
}

} /* anonymous namespace */

static inline __attribute__((always_inline)) DWORD winsta_live_session_id(void)
{
    uint32_t sid = 1;
    if (uint8_t *peb = tt_current_peb()) (void)tt_peek_u32(peb + PEB_SessionId, &sid);
    return sid;
}

static WINAPI BOOLEAN tt_WinStationEnumerateW(HANDLE hServer, SESSIONIDW_ **ppSessionIds, DWORD *pCount)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!ppSessionIds || !pCount || !tt_mem_writable(ppSessionIds, sizeof(*ppSessionIds)) || !tt_mem_writable(pCount, sizeof(*pCount))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto *arr = (SESSIONIDW_ *)tt_local_alloc(sizeof(SESSIONIDW_), true);
    if (!arr) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    arr[0].SessionId = winsta_live_session_id();
    static const char16_t con[] = u"Console";
    memcpy(arr[0].WinStationName, con, sizeof(con));
    arr[0].State = 0; /* State_Active */
    if (!tt_poke(ppSessionIds, arr)) {
        tt_LocalFree(arr);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_poke(pCount, (DWORD)1)) {
        (void)tt_poke(ppSessionIds, (SESSIONIDW_ *)nullptr);
        tt_LocalFree(arr);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOLEAN tt_WinStationFreeMemory(void *pBuffer)
{
    if (pBuffer) tt_LocalFree(pBuffer);
    return TRUE;
}

static WINAPI BOOLEAN tt_WinStationGetAllProcesses(HANDLE hServer, ULONG Level, ULONG *pNumberOfProcesses, void **ppProcessList)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (Level != 0 || !pNumberOfProcesses || !ppProcessList ||
        !tt_mem_writable(pNumberOfProcesses, sizeof(*pNumberOfProcesses)) ||
        !tt_mem_writable(ppProcessList, sizeof(*ppProcessList))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    TS_SYS_PROCESS_INFORMATION_ *proc;
    ULONG n;
    std::vector<bool> kernel;
    BYTE *mem = ts_process_list(sizeof(TS_ALL_PROCESSES_INFO_) + 28, &proc, &n, &kernel);   /* the entries, then their SIDs */
    if (!mem) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto *info = (TS_ALL_PROCESSES_INFO_ *)mem;
    for (ULONG i = 0; i < n; i++, proc = (TS_SYS_PROCESS_INFORMATION_ *)((BYTE *)proc + proc->NextEntryOffset)) {
        BYTE *sid = (BYTE *)(info + n) + 28 * i;
        /* Idle and System (proclist.cpp): LocalSystem's S-1-5-18, as WTSEnumerateProcesses gives them */
        if (kernel[i]) memcpy(sid, system_sid, sizeof system_sid);
        else build_default_user_sid(sid);
        info[i].pTsProcessInfo = proc;
        info[i].SizeOfSid = kernel[i] ? sizeof system_sid : 28;
        info[i].pSid = sid;
    }
    void *out_info = info;
    if (!tt_poke_copy(ppProcessList, &out_info, sizeof(out_info))) {
        tt_LocalFree(mem);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_poke_copy(pNumberOfProcesses, &n, sizeof(n))) {
        (void)tt_poke_zero(ppProcessList, sizeof(*ppProcessList));
        tt_LocalFree(mem);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOLEAN tt_WinStationGetProcessSid(HANDLE hServer, DWORD ProcessId, ULONGLONG ProcessStartTime, void *pProcessUserSid, DWORD *dwSidSize)
{
    (void)ProcessStartTime;
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    uint32_t cap = 0;
    if (!dwSidSize || !tt_mem_writable(dwSidSize, sizeof(*dwSidSize)) || !tt_peek_u32(dwSidSize, &cap)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    bool kernel = !ProcessId || tt_system_process(tt_linux_id(ProcessId));   /* Idle and System: LocalSystem, as WinStationGetAllProcesses */
    const DWORD SID_LEN = kernel ? (DWORD)sizeof system_sid : 28;
    if (!pProcessUserSid || cap < SID_LEN) {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dwSidSize), SID_LEN)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    BYTE sid_buf[28];
    if (kernel) memcpy(sid_buf, system_sid, sizeof system_sid);
    else build_default_user_sid(sid_buf);
    if (!tt_probe_poke_copy(pProcessUserSid, sid_buf, SID_LEN) ||
        !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dwSidSize), SID_LEN)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOLEAN tt_WinStationQueryInformationW(HANDLE hServer, ULONG SessionId, int InfoClass,
                                                     void *pBuffer, ULONG BufferLength, ULONG *pReturnLength)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!pReturnLength || !tt_mem_writable(pReturnLength, sizeof(*pReturnLength))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ULONG resolved_sid = 1u;
    if (!winsta_resolve_session(SessionId, &resolved_sid)) {
        tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_);
        return FALSE;
    }
    if (InfoClass == 8 /* WinStationInformation */) {
        if (!pBuffer || BufferLength < sizeof(WINSTATIONINFORMATIONW_)) {
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pReturnLength), (uint32_t)sizeof(WINSTATIONINFORMATIONW_))) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        if (!tt_mem_writable(pBuffer, sizeof(WINSTATIONINFORMATIONW_))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        WINSTATIONINFORMATIONW_ info = {};
        if (resolved_sid == 0u) {
            info.ConnectState = 4; /* State_Disconnected (Services session 0) */
            static const char16_t svc[] = u"Services";
            memcpy(info.WinStationName, svc, sizeof(svc));
        } else {
            info.ConnectState = 0; /* State_Active (Console session 1) */
            static const char16_t con[] = u"Console";
            memcpy(info.WinStationName, con, sizeof(con));
        }
        info.LogonId = resolved_sid;
        if (!tt_probe_poke_copy(pBuffer, &info, sizeof(info)) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pReturnLength), (uint32_t)sizeof(WINSTATIONINFORMATIONW_))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        return TRUE;
    }
    if (!pBuffer || !BufferLength) {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pReturnLength), 0u)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_poke_zero(pBuffer, BufferLength) ||
        !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pReturnLength), BufferLength)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOLEAN tt_WinStationQueryInformationA(HANDLE hServer, ULONG SessionId, int InfoClass,
                                                     void *pBuffer, ULONG BufferLength, ULONG *pReturnLength)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!pReturnLength || !tt_mem_writable(pReturnLength, sizeof(*pReturnLength))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ULONG resolved_sid = 1u;
    if (!winsta_resolve_session(SessionId, &resolved_sid)) {
        tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_);
        return FALSE;
    }
    if (InfoClass == 8 /* WinStationInformation */) {
        if (!pBuffer || BufferLength < sizeof(WINSTATIONINFORMATIONA_)) {
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pReturnLength), (uint32_t)sizeof(WINSTATIONINFORMATIONA_))) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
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
        if (!tt_probe_poke_copy(pBuffer, &ainfo, sizeof(ainfo)) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pReturnLength), (uint32_t)sizeof(WINSTATIONINFORMATIONA_))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        return TRUE;
    }
    if (!pBuffer || !BufferLength) {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pReturnLength), 0u)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_poke_zero(pBuffer, BufferLength) ||
        !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pReturnLength), BufferLength)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static void winsta_prune_notify_locked(void)
{
    for (auto it = g_console_notify_hwnds.begin(); it != g_console_notify_hwnds.end();) {
        if (tt_window_get(it->first) != it->second) it = g_console_notify_hwnds.erase(it);
        else ++it;
    }
}

static WINAPI BOOLEAN tt_WinStationRegisterConsoleNotification(HANDLE hServer, HWND hWnd, DWORD dwFlags)
{
    (void)dwFlags;
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!hWnd) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    tt_window *win = tt_window_get(hWnd);
    tt::SysvScopedLock lk(g_winsta_lock);
    winsta_prune_notify_locked();
    if (win) {
        auto it = g_console_notify_hwnds.find(hWnd);
        if (it != g_console_notify_hwnds.end()) {
            it->second = win;
        } else {
            if (!tt::try_alloc_probe(sizeof(decltype(g_console_notify_hwnds)::value_type) + sizeof(void *) * 4u + 64u)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_console_notify_hwnds.emplace(hWnd, win);
        }
    }
    return TRUE;
}

static WINAPI BOOLEAN tt_WinStationUnRegisterConsoleNotification(HANDLE hServer, HWND hWnd)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!hWnd) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    tt::SysvScopedLock lk(g_winsta_lock);
    g_console_notify_hwnds.erase(hWnd);
    winsta_prune_notify_locked();
    return TRUE;
}

static WINAPI HANDLE tt_WinStationVirtualOpen(HANDLE hServer, DWORD SessionId, const char *pVirtualName)
{
    typedef HANDLE (WINAPI *open_t)(HANDLE, DWORD, const char *);
    static void *slot_;
    auto fn = (open_t)tt_cached_builtin(&slot_, "wtsapi32", "WTSVirtualChannelOpen");
    return fn ? fn(hServer, SessionId, pVirtualName) : nullptr;
}

static bool winsta_is_local_server_nameW(const WCHAR *pServerName)
{
    if (!pServerName) return true;
    uint16_t ch0 = 0;
    if (!tt_peek_u16(pServerName, &ch0)) return false;
    if (ch0 == 0 || wstr_ieq_ascii(pServerName, ".") || wstr_ieq_ascii(pServerName, "localhost"))
        return true;
    typedef BOOL (WINAPI *gcn_t)(WCHAR *, DWORD *);
    static void *s_;
    auto gcn = (gcn_t)tt_cached_builtin(&s_, "kernel32", "GetComputerNameW");
    WCHAR comp[64] = {};
    DWORD clen = 64;
    if (!gcn || !gcn(comp, &clen) || clen == 0) return false;
    for (DWORD i = 0; i <= clen; i++) {
        uint16_t a = 0;
        if (!tt_peek_u16(pServerName + i, &a)) return false;
        WCHAR b = comp[i];
        if (a < 128 && b < 128) {
            if (tt_ascii_tolower((uint32_t)a) != tt_ascii_tolower((uint32_t)b)) return false;
        } else if (a != b) return false;
        if (a == 0) return true;
    }
    return false;
}

static WINAPI HANDLE tt_WinStationOpenServerW(const WCHAR *pServerName)
{
    if (pServerName) {
        if (!tt_mem_readable(pServerName, sizeof(WCHAR))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return nullptr;
        }
        if (!winsta_is_local_server_nameW(pServerName)) {
            tt_set_last_error(1722 /* RPC_S_SERVER_UNAVAILABLE */);
            return nullptr;
        }
    }
    tt::SysvScopedLock lk(g_winsta_lock);
    if (!tt::try_alloc_probe(sizeof(decltype(g_winsta_servers)::value_type) + sizeof(void *) * 4u + 64u)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    HANDLE h = (HANDLE)(g_winsta_next_srv++);
    g_winsta_servers.insert(h);
    return h;
}

static bool winsta_acp_to_w(const std::string &a, std::vector<WCHAR> &wbuf)
{
    if (a.size() >= (size_t)INT_MAX) return false;
    int need = tt_acp_to_utf16(a.c_str(), -1, nullptr, 0);
    if (need < 0) return false;
    size_t sz = need > 0 ? (size_t)need : 1u;
    if (!tt::try_vec_grow(wbuf, sz)) return false;
    wbuf.assign(sz, 0);
    if (need > 0) tt_acp_to_utf16(a.c_str(), -1, wbuf.data(), need);
    return true;
}

static WINAPI HANDLE tt_WinStationOpenServerA(const char *pServerName)
{
    if (!pServerName) return tt_WinStationOpenServerW(nullptr);
    std::string a;
    if (!tt_peek_guest_astr(pServerName, a)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    std::vector<WCHAR> wbuf;
    if (!winsta_acp_to_w(a, wbuf)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    return tt_WinStationOpenServerW(wbuf.data());
}

static WINAPI BOOLEAN tt_WinStationCloseServer(HANDLE hServer)
{
    if (!hServer) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_winsta_lock);
    if (!g_winsta_servers.erase(hServer)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOLEAN tt_WinStationServerPing(HANDLE hServer)
{
    if (!winsta_valid_server(hServer)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOLEAN tt_WinStationEnumerateA(HANDLE hServer, SESSIONIDA_ **ppSessionIds, DWORD *pCount)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!ppSessionIds || !pCount || !tt_mem_writable(ppSessionIds, sizeof(*ppSessionIds)) || !tt_mem_writable(pCount, sizeof(*pCount))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto *arr = (SESSIONIDA_ *)tt_local_alloc(sizeof(SESSIONIDA_), true);
    if (!arr) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    arr[0].SessionId = winsta_live_session_id();
    memcpy(arr[0].WinStationName, "Console", 8);
    arr[0].State = 0;
    if (!tt_poke(ppSessionIds, arr)) {
        tt_LocalFree(arr);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_poke(pCount, (DWORD)1)) {
        (void)tt_poke(ppSessionIds, (SESSIONIDA_ *)nullptr);
        tt_LocalFree(arr);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOLEAN tt_WinStationEnumerate_IndexedW(HANDLE hServer, DWORD *pEntries, SESSIONIDW_ *pSessionId, DWORD *pByteCount, DWORD *pIndex)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    uint32_t idx = 0, bc = 0;
    if (!pEntries || !pByteCount || !pIndex ||
        !tt_mem_writable(pEntries, sizeof(DWORD)) || !tt_mem_writable(pByteCount, sizeof(DWORD)) || !tt_mem_writable(pIndex, sizeof(DWORD)) ||
        !tt_peek_u32(pIndex, &idx) || !tt_peek_u32(pByteCount, &bc)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (idx > 0) {
        if (!tt_poke(pEntries, (DWORD)0) || !tt_poke(pByteCount, (DWORD)0)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        tt_set_last_error(259 /* ERROR_NO_MORE_ITEMS */);
        return FALSE;
    }
    if (!pSessionId || bc < sizeof(SESSIONIDW_)) {
        if (!tt_poke(pEntries, (DWORD)0) || !tt_poke(pByteCount, (DWORD)sizeof(SESSIONIDW_))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    static const char16_t con[] = u"Console";
    if (!tt_mem_writable(pSessionId, sizeof(SESSIONIDW_)) ||
        !tt_poke_zero(pSessionId, sizeof(SESSIONIDW_)) ||
        !tt_poke(&pSessionId->SessionId, winsta_live_session_id()) ||
        !tt_poke_copy(pSessionId->WinStationName, con, sizeof(con)) ||
        !tt_poke(pEntries, (DWORD)1) ||
        !tt_poke(pByteCount, (DWORD)sizeof(SESSIONIDW_)) ||
        !tt_poke(pIndex, (DWORD)1)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOLEAN tt_WinStationEnumerate_IndexedA(HANDLE hServer, DWORD *pEntries, SESSIONIDA_ *pSessionId, DWORD *pByteCount, DWORD *pIndex)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    uint32_t idx = 0, bc = 0;
    if (!pEntries || !pByteCount || !pIndex ||
        !tt_mem_writable(pEntries, sizeof(DWORD)) || !tt_mem_writable(pByteCount, sizeof(DWORD)) || !tt_mem_writable(pIndex, sizeof(DWORD)) ||
        !tt_peek_u32(pIndex, &idx) || !tt_peek_u32(pByteCount, &bc)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (idx > 0) {
        if (!tt_poke(pEntries, (DWORD)0) || !tt_poke(pByteCount, (DWORD)0)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        tt_set_last_error(259 /* ERROR_NO_MORE_ITEMS */);
        return FALSE;
    }
    if (!pSessionId || bc < sizeof(SESSIONIDA_)) {
        if (!tt_poke(pEntries, (DWORD)0) || !tt_poke(pByteCount, (DWORD)sizeof(SESSIONIDA_))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    static const char con[] = "Console";
    if (!tt_mem_writable(pSessionId, sizeof(SESSIONIDA_)) ||
        !tt_poke_zero(pSessionId, sizeof(SESSIONIDA_)) ||
        !tt_poke(&pSessionId->SessionId, winsta_live_session_id()) ||
        !tt_poke_copy(pSessionId->WinStationName, con, sizeof(con)) ||
        !tt_poke(pEntries, (DWORD)1) ||
        !tt_poke(pByteCount, (DWORD)sizeof(SESSIONIDA_)) ||
        !tt_poke(pIndex, (DWORD)1)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOLEAN tt_LogonIdFromWinStationNameW(HANDLE hServer, const WCHAR *pWinStationName, DWORD *pLogonId)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!pWinStationName || !pLogonId || !tt_mem_writable(pLogonId, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (wstr_ieq_ascii(pWinStationName, "Console")) {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pLogonId), 1u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return TRUE;
    }
    if (wstr_ieq_ascii(pWinStationName, "Services")) {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pLogonId), 0u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return TRUE;
    }
    tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_);
    return FALSE;
}

static WINAPI BOOLEAN tt_LogonIdFromWinStationNameA(HANDLE hServer, const char *pWinStationName, DWORD *pLogonId)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!pWinStationName || !pLogonId || !tt_mem_writable(pLogonId, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (astr_ieq_ascii(pWinStationName, "Console")) {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pLogonId), 1u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return TRUE;
    }
    if (astr_ieq_ascii(pWinStationName, "Services")) {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pLogonId), 0u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return TRUE;
    }
    tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_);
    return FALSE;
}

static WINAPI BOOLEAN tt_WinStationNameFromLogonIdW(HANDLE hServer, DWORD LogonId, WCHAR *pWinStationName)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!pWinStationName || !tt_mem_writable(pWinStationName, 33 * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (LogonId == 1 || LogonId == (DWORD)-1) {
        static const char16_t con[] = u"Console";
        if (!tt_probe_poke_copy(pWinStationName, con, sizeof(con))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return TRUE;
    }
    if (LogonId == 0) {
        static const char16_t svc[] = u"Services";
        if (!tt_probe_poke_copy(pWinStationName, svc, sizeof(svc))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return TRUE;
    }
    tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_);
    return FALSE;
}

static WINAPI BOOLEAN tt_WinStationNameFromLogonIdA(HANDLE hServer, DWORD LogonId, char *pWinStationName)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!pWinStationName || !tt_mem_writable(pWinStationName, 33)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (LogonId == 1 || LogonId == (DWORD)-1) {
        if (!tt_probe_poke_copy(pWinStationName, "Console", 8)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return TRUE;
    }
    if (LogonId == 0) {
        if (!tt_probe_poke_copy(pWinStationName, "Services", 9)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return TRUE;
    }
    tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_);
    return FALSE;
}

static WINAPI BOOLEAN tt_WinStationEnumerateProcesses(HANDLE hServer, void **ppProcessBuffer)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!ppProcessBuffer || !tt_mem_writable(ppProcessBuffer, sizeof(*ppProcessBuffer))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    TS_SYS_PROCESS_INFORMATION_ *proc;
    ULONG n;
    if (!ts_process_list(0, &proc, &n)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!tt::com_poke_ptr_ms(ppProcessBuffer, proc)) {
        tt_LocalFree(proc);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOLEAN tt_WinStationFreeGAPMemory(ULONG Level, void *pProcessArray, ULONG ulCount)
{
    (void)Level; (void)ulCount;
    return tt_WinStationFreeMemory(pProcessArray);
}

static WINAPI BOOLEAN tt_WinStationIsHelpAssistantSession(HANDLE hServer, ULONG LogonId)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    ULONG sid = 0;
    if (!winsta_resolve_session(LogonId, &sid)) {
        tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_);
        return FALSE;
    }
    /* Local Services (0) and Console (1) sessions are never Remote Assistance sessions */
    tt_set_last_error(ERROR_SUCCESS);
    return FALSE;
}

static WINAPI BOOLEAN tt_WinStationCheckLoopBack(HANDLE hServer, ULONG LogonId, ULONG TargetLogonId, const WCHAR *pTargetServerName)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (pTargetServerName) {
        size_t slen = 0;
        if (!tt_peek_len(pTargetServerName, &slen)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    ULONG src_sid = 0, dst_sid = 0;
    if (!winsta_resolve_session(LogonId, &src_sid) || !winsta_resolve_session(TargetLogonId, &dst_sid)) {
        tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_);
        return FALSE;
    }
    /* Local Console/Services sessions have no active RDP client tunnel to loop back */
    tt_set_last_error(ERROR_SUCCESS);
    return FALSE;
}

static WINAPI BOOLEAN tt_WinStationQueryUpdateRequired(HANDLE hServer, ULONG *pFlags)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pFlags), 0u)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOLEAN tt_WinStationGetTermSrvCountersValue(HANDLE hServer, ULONG dwEntries, TS_COUNTER_ *pCounter)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (dwEntries > 0) {
        size_t bytes = 0;
        if (!pCounter || __builtin_mul_overflow((size_t)dwEntries, sizeof(TS_COUNTER_), &bytes) || !tt_mem_writable(pCounter, bytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        for (ULONG i = 0; i < dwEntries; i++) {
            if (!tt_poke_zero((BYTE *)&pCounter[i] + offsetof(TS_COUNTER_, bResult),
                              sizeof(TS_COUNTER_) - offsetof(TS_COUNTER_, bResult))) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
        }
    }
    return TRUE;
}

static WINAPI BOOLEAN tt_WinStationGetMachinePolicy(HANDLE hServer, void *pPolicy)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!pPolicy || !tt_mem_writable(pPolicy, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_FILE_NOT_FOUND);
    return FALSE;
}

static WINAPI BOOLEAN tt_WinStationGetLanAdapterNameW(HANDLE hServer, ULONG Lana, ULONG Length,
                                                     WCHAR *pLanAdapterName, ULONG *pBufLen, ULONG Reserved)
{
    (void)Lana; (void)Reserved;
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if ((pBufLen && !tt_mem_writable(pBufLen, sizeof(ULONG))) ||
        (Length && (!pLanAdapterName || !tt_mem_writable(pLanAdapterName, Length)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pBufLen && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pBufLen), 0u)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI BOOLEAN tt_WinStationGetLanAdapterNameA(HANDLE hServer, ULONG Lana, ULONG Length,
                                                     char *pLanAdapterName, ULONG *pBufLen, ULONG Reserved)
{
    (void)Lana; (void)Reserved;
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if ((pBufLen && !tt_mem_writable(pBufLen, sizeof(ULONG))) ||
        (Length && (!pLanAdapterName || !tt_mem_writable(pLanAdapterName, Length)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pBufLen && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pBufLen), 0u)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI BOOLEAN tt_WinStationSetInformationW(HANDLE hServer, ULONG LogonId, int InfoClass, void *pBuffer, ULONG BufferLength)
{
    (void)LogonId; (void)InfoClass;
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (BufferLength && (!pBuffer || !tt_mem_readable(pBuffer, BufferLength))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}

static WINAPI BOOLEAN tt_WinStationSetInformationA(HANDLE hServer, ULONG LogonId, int InfoClass, void *pBuffer, ULONG BufferLength)
{
    return tt_WinStationSetInformationW(hServer, LogonId, InfoClass, pBuffer, BufferLength);
}

/* wtsapi32's WTSSendMessage/WTSTerminateProcess are these functions' front-ends on Windows: one implementation
 * (session.cpp), reached with the current server once winsta's own (local-only) server handle checks out
 * (bug: SendMessage said TRUE/IDTIMEOUT and showed nothing; TerminateProcess always said ERROR_ACCESS_DENIED) */
template <class C> static BOOLEAN winsta_send_message(void **slot, const char *name, HANDLE hServer, ULONG LogonId,
                                                      const C *pTitle, ULONG TitleLength, const C *pMessage,
                                                      ULONG MessageLength, ULONG Style, ULONG Timeout,
                                                      ULONG *pResponse, BOOLEAN bWait)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    typedef BOOL (WINAPI *send_t)(HANDLE, DWORD, const C *, DWORD, const C *, DWORD, DWORD, DWORD, DWORD *, BOOL);
    auto fn = (send_t)tt_cached_builtin(slot, "wtsapi32", name);
    if (!fn) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    return fn(nullptr, LogonId, pTitle, TitleLength, pMessage, MessageLength, Style, Timeout, pResponse, bWait) ? TRUE : FALSE;
}

static WINAPI BOOLEAN tt_WinStationSendMessageW(HANDLE hServer, ULONG LogonId, const WCHAR *pTitle, ULONG TitleLength,
                                                const WCHAR *pMessage, ULONG MessageLength, ULONG Style, ULONG Timeout,
                                                ULONG *pResponse, BOOLEAN bWait)
{
    static void *s_;
    return winsta_send_message(&s_, "WTSSendMessageW", hServer, LogonId, pTitle, TitleLength, pMessage, MessageLength,
                               Style, Timeout, pResponse, bWait);
}

static WINAPI BOOLEAN tt_WinStationSendMessageA(HANDLE hServer, ULONG LogonId, const char *pTitle, ULONG TitleLength,
                                                const char *pMessage, ULONG MessageLength, ULONG Style, ULONG Timeout,
                                                ULONG *pResponse, BOOLEAN bWait)
{
    static void *s_;
    return winsta_send_message(&s_, "WTSSendMessageA", hServer, LogonId, pTitle, TitleLength, pMessage, MessageLength,
                               Style, Timeout, pResponse, bWait);
}

static WINAPI BOOLEAN tt_WinStationSendWindowMessage(HANDLE hServer, ULONG LogonId, ULONG uMsg, WPARAM wParam,
                                                     LPARAM lParam, ULONG Timeout, ULONG *pResponse)
{
    (void)uMsg; (void)wParam; (void)lParam; (void)Timeout;
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (pResponse && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pResponse), 0u)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ULONG sid = 0;
    if (!winsta_resolve_session(LogonId, &sid)) { tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI LONG tt_WinStationBroadcastSystemMessage(HANDLE hServer, BOOLEAN sendToAll, ULONG sessionID, ULONG timeOut,
                                                       DWORD dwFlags, DWORD *lpdwRecipients, ULONG uiMessage,
                                                       WPARAM wParam, LPARAM lParam, LONG *pResponse)
{
    (void)timeOut; (void)dwFlags; (void)uiMessage; (void)wParam; (void)lParam;
    if (!winsta_valid_server(hServer)) return ERROR_INVALID_HANDLE;
    if ((lpdwRecipients && !tt_mem_writable(lpdwRecipients, sizeof(DWORD))) ||
        (pResponse && !tt_mem_writable(pResponse, sizeof(LONG))))
        return ERROR_INVALID_PARAMETER;
    if (pResponse && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pResponse), 0u))
        return ERROR_INVALID_PARAMETER;
    if (!sendToAll) {
        ULONG sid = 0;
        if (!winsta_resolve_session(sessionID, &sid)) return ERROR_CTX_WINSTATION_NOT_FOUND_;
    }
    return ERROR_ACCESS_DENIED;
}

static WINAPI BOOLEAN tt_WinStationConnectW(HANDLE hServer, ULONG LogonId, ULONG TargetLogonId, const WCHAR *pPassword, BOOLEAN bWait)
{
    (void)bWait;
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (pPassword) {
        size_t len = 0;
        if (!tt_peek_len(pPassword, &len)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    ULONG s1 = 0, s2 = 0;
    if (!winsta_resolve_session(LogonId, &s1) || !winsta_resolve_session(TargetLogonId, &s2)) {
        tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_);
        return FALSE;
    }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}
static WINAPI BOOLEAN tt_WinStationConnectA(HANDLE hServer, ULONG LogonId, ULONG TargetLogonId, const char *pPassword, BOOLEAN bWait)
{
    if (pPassword) {
        size_t len = 0;
        if (!tt_peek_len(pPassword, &len)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    return tt_WinStationConnectW(hServer, LogonId, TargetLogonId, nullptr, bWait);
}
static WINAPI BOOLEAN tt_WinStationConnectCallback(HANDLE hServer, ULONG LogonId, ULONG TargetLogonId, const WCHAR *pPassword, BOOLEAN bWait)
{
    return tt_WinStationConnectW(hServer, LogonId, TargetLogonId, pPassword, bWait);
}
static WINAPI BOOLEAN tt_WinStationAutoReconnect(HANDLE hServer, ULONG LogonId)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    ULONG sid = 0;
    if (!winsta_resolve_session(LogonId, &sid)) { tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOLEAN tt_WinStationDisconnect(HANDLE hServer, ULONG LogonId, BOOLEAN bWait)
{
    (void)bWait;
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    ULONG sid = 0;
    if (!winsta_resolve_session(LogonId, &sid)) { tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}
static WINAPI BOOLEAN tt_WinStationReset(HANDLE hServer, ULONG LogonId, BOOLEAN bWait)
{
    (void)bWait;
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    ULONG sid = 0;
    if (!winsta_resolve_session(LogonId, &sid)) { tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}
static WINAPI BOOLEAN tt_WinStationRenameW(HANDLE hServer, const WCHAR *pOldName, const WCHAR *pNewName)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    std::u16string wold, wnew;
    if (!pOldName || !pNewName || !tt_peek_guest_wstr(pOldName, wold) || !tt_peek_guest_wstr(pNewName, wnew) ||
        wold.empty() || wnew.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!wstr_ieq_ascii((const WCHAR *)wold.c_str(), "Console") && !wstr_ieq_ascii((const WCHAR *)wold.c_str(), "Services")) {
        tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_);
        return FALSE;
    }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}
static WINAPI BOOLEAN tt_WinStationRenameA(HANDLE hServer, const char *pOldName, const char *pNewName)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    std::string aold, anew;
    if (!pOldName || !pNewName || !tt_peek_guest_astr(pOldName, aold) || !tt_peek_guest_astr(pNewName, anew) ||
        aold.empty() || anew.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<WCHAR> wold, wnew;
    if (!winsta_acp_to_w(aold, wold) || !winsta_acp_to_w(anew, wnew)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    return tt_WinStationRenameW(hServer, wold.data(), wnew.data());
}
static WINAPI BOOLEAN tt_WinStationShadow(HANDLE hServer, const WCHAR *pTargetServerName, ULONG TargetLogonId, BYTE HotkeyVk, USHORT HotkeyModifier)
{
    (void)HotkeyVk; (void)HotkeyModifier;
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (pTargetServerName) {
        size_t len = 0;
        if (!tt_peek_len(pTargetServerName, &len)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    ULONG sid = 0;
    if (!winsta_resolve_session(TargetLogonId, &sid)) { tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOLEAN tt_WinStationShadowStop(HANDLE hServer, ULONG LogonId, BOOLEAN bWait)
{
    (void)bWait;
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    ULONG sid = 0;
    if (!winsta_resolve_session(LogonId, &sid)) { tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOLEAN tt_WinStationShutdownSystem(HANDLE hServer, ULONG ShutdownFlags)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (ShutdownFlags == 0 || (ShutdownFlags & ~0x1Fu) != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}
static WINAPI BOOLEAN tt_WinStationTerminateProcess(HANDLE hServer, ULONG ProcessId, ULONG ExitCode)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    typedef BOOL (WINAPI *term_t)(HANDLE, DWORD, DWORD);
    static void *s_;
    auto fn = (term_t)tt_cached_builtin(&s_, "wtsapi32", "WTSTerminateProcess");
    if (!fn) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    return fn(nullptr, ProcessId, ExitCode) ? TRUE : FALSE;
}
static WINAPI BOOLEAN tt_WinStationWaitSystemEvent(HANDLE hServer, ULONG EventMask, ULONG *pEventFlags)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pEventFlags), 0u)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (EventMask == 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOLEAN tt_WinStationSetPoolCount(HANDLE hServer, ULONG Count)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (Count == 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}
static WINAPI BOOLEAN tt_WinStationNtsdDebug(HANDLE hServer, ULONG LogonId, ULONG ProcessId, ULONG DbgProcessId, void *AttachInfo)
{
    (void)DbgProcessId;
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (ProcessId == 0 || (AttachInfo && !tt_mem_readable(AttachInfo, sizeof(DWORD)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ULONG sid = 0;
    if (!winsta_resolve_session(LogonId, &sid)) { tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}
static WINAPI BOOLEAN tt_WinStationQueryLogonCredentialsW(void *pLogonCred)
{
    if (!pLogonCred || !tt_mem_writable(pLogonCred, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}

/* Terminal Services licensing & internet connector exports */
static BOOLEAN winsta_license_op(HANDLE hServer, void *pLicense, ULONG Length, bool write_out)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!pLicense || Length == 0 ||
        (write_out ? !tt_mem_writable(pLicense, Length) : !tt_mem_readable(pLicense, Length))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOLEAN tt_WinStationActivateLicense(HANDLE hServer, void *pLicense, ULONG Length)
{ return winsta_license_op(hServer, pLicense, Length, false); }
static WINAPI BOOLEAN tt_WinStationEnumerateLicenses(HANDLE hServer, ULONG Index, void *pBuffer, ULONG *pCount)
{
    (void)Index; (void)pBuffer;
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pCount), 0u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOLEAN tt_WinStationGenerateLicense(HANDLE hServer, void *pLicense, ULONG Length)
{ return winsta_license_op(hServer, pLicense, Length, true); }
static WINAPI BOOLEAN tt_WinStationInstallLicense(HANDLE hServer, void *pLicense, ULONG Length)
{ return winsta_license_op(hServer, pLicense, Length, false); }
static WINAPI BOOLEAN tt_WinStationQueryLicense(HANDLE hServer, void *pLicense, ULONG Length)
{ return winsta_license_op(hServer, pLicense, Length, true); }
static WINAPI BOOLEAN tt_WinStationRemoveLicense(HANDLE hServer, void *pLicense, ULONG Length)
{ return winsta_license_op(hServer, pLicense, Length, false); }

static WINAPI BOOLEAN tt_RemoteAssistancePrepareSystemRestore(HANDLE hServer)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOLEAN tt_ServerGetInternetConnectorStatus(HANDLE hServer, BOOLEAN *pfEnabled, ULONG *pStatus)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if ((pfEnabled && !tt_mem_writable(pfEnabled, sizeof(BOOLEAN))) ||
        (pStatus && !tt_mem_writable(pStatus, sizeof(ULONG)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if ((pfEnabled && !tt_poke_zero(pfEnabled, sizeof(BOOLEAN))) ||
        (pStatus && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pStatus), 0u))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOLEAN tt_ServerSetInternetConnectorStatus(HANDLE hServer, BOOLEAN fEnabled)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (fEnabled > 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}
static WINAPI BOOLEAN tt_ServerQueryInetConnectorInformationW(HANDLE hServer, void *pBuffer, ULONG Length, ULONG *pRetLen)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if ((pRetLen && !tt_mem_writable(pRetLen, sizeof(ULONG))) ||
        (Length && (!pBuffer || !tt_mem_writable(pBuffer, Length)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pRetLen && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pRetLen), 0u)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOLEAN tt_ServerQueryInetConnectorInformationA(HANDLE hServer, void *pBuffer, ULONG Length, ULONG *pRetLen)
{ return tt_ServerQueryInetConnectorInformationW(hServer, pBuffer, Length, pRetLen); }

static WINAPI HANDLE tt_ServerLicensingOpenW(const WCHAR *pServerName)
{
    if (pServerName) {
        if (!tt_mem_readable(pServerName, sizeof(WCHAR))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return nullptr;
        }
        if (!winsta_is_local_server_nameW(pServerName)) {
            tt_set_last_error(1722 /* RPC_S_SERVER_UNAVAILABLE */);
            return nullptr;
        }
    }
    tt::SysvScopedLock lk(g_winsta_lock);
    if (!tt::try_alloc_probe(sizeof(HANDLE) + sizeof(void *) * 4u + 64u)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    HANDLE h = (HANDLE)(g_winsta_next_lic++);
    g_winsta_lic_handles.insert(h);
    return h;
}
static WINAPI HANDLE tt_ServerLicensingOpenA(const char *pServerName)
{
    if (!pServerName) return tt_ServerLicensingOpenW(nullptr);
    std::string a;
    if (!tt_peek_guest_astr(pServerName, a)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    std::vector<WCHAR> wbuf;
    if (!winsta_acp_to_w(a, wbuf)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    return tt_ServerLicensingOpenW(wbuf.data());
}
static WINAPI void tt_ServerLicensingClose(HANDLE hServer)
{
    if (!hServer) return;
    tt::SysvScopedLock lk(g_winsta_lock);
    g_winsta_lic_handles.erase(hServer);
}
static WINAPI NTSTATUS tt_ServerLicensingLoadPolicy(HANDLE hServer, ULONG PolicyId)
{
    if (!winsta_valid_lic(hServer)) return STATUS_INVALID_HANDLE_WS_;
    if (PolicyId == 0) return STATUS_INVALID_PARAM_WS_;
    return STATUS_NOT_SUPPORTED_WS_;
}
static WINAPI NTSTATUS tt_ServerLicensingUnloadPolicy(HANDLE hServer, ULONG PolicyId)
{
    if (!winsta_valid_lic(hServer)) return STATUS_INVALID_HANDLE_WS_;
    if (PolicyId == 0) return STATUS_INVALID_PARAM_WS_;
    return STATUS_NOT_SUPPORTED_WS_;
}
static WINAPI NTSTATUS tt_ServerLicensingSetPolicy(HANDLE hServer, ULONG PolicyId, ULONG *pNewPolicyId)
{
    if (!winsta_valid_lic(hServer)) return STATUS_INVALID_HANDLE_WS_;
    if (pNewPolicyId && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pNewPolicyId), 0u))
        return STATUS_INVALID_PARAM_WS_;
    if (PolicyId == 0) return STATUS_INVALID_PARAM_WS_;
    return STATUS_NOT_SUPPORTED_WS_;
}
static WINAPI NTSTATUS tt_ServerLicensingGetPolicy(HANDLE hServer, ULONG *pPolicyId)
{
    if (!winsta_valid_lic(hServer)) return STATUS_INVALID_HANDLE_WS_;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pPolicyId), 0u)) return STATUS_INVALID_PARAM_WS_;
    return STATUS_NOT_SUPPORTED_WS_;
}
static WINAPI NTSTATUS tt_ServerLicensingDeactivateCurrentPolicy(HANDLE hServer)
{
    if (!winsta_valid_lic(hServer)) return STATUS_INVALID_HANDLE_WS_;
    return STATUS_NOT_SUPPORTED_WS_;
}
static WINAPI NTSTATUS tt_ServerLicensingGetAvailablePolicyIds(HANDLE hServer, ULONG **ppPolicyIds, ULONG *pCount)
{
    if (!winsta_valid_lic(hServer)) return STATUS_INVALID_HANDLE_WS_;
    if (!ppPolicyIds || !pCount || !tt_mem_writable(ppPolicyIds, sizeof(*ppPolicyIds)) || !tt_mem_writable(pCount, sizeof(ULONG)) ||
        !tt::com_clear(ppPolicyIds) || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pCount), 0u))
        return STATUS_INVALID_PARAM_WS_;
    return STATUS_NOT_SUPPORTED_WS_;
}
static WINAPI NTSTATUS tt_ServerLicensingGetPolicyInformationW(HANDLE hServer, ULONG PolicyId, ULONG *pVersion, void *pPolicyInfo)
{
    if (!winsta_valid_lic(hServer)) return STATUS_INVALID_HANDLE_WS_;
    if (PolicyId == 0 || !pVersion || !pPolicyInfo ||
        !tt_mem_writable(pVersion, sizeof(ULONG)) || !tt_mem_writable(pPolicyInfo, sizeof(DWORD)))
        return STATUS_INVALID_PARAM_WS_;
    return STATUS_NOT_SUPPORTED_WS_;
}
static WINAPI NTSTATUS tt_ServerLicensingGetPolicyInformationA(HANDLE hServer, ULONG PolicyId, ULONG *pVersion, void *pPolicyInfo)
{
    return tt_ServerLicensingGetPolicyInformationW(hServer, PolicyId, pVersion, pPolicyInfo);
}
static WINAPI void tt_ServerLicensingFreePolicyInformation(void *pPolicyInfo)
{
    if (!pPolicyInfo) return;
    tt_WinStationFreeMemory(pPolicyInfo);
}

/* Internal _NWLogon* & _WinStation* exports */
static WINAPI BOOLEAN tt__NWLogonQueryAdmin(void *a1, void *a2, void *a3)
{
    if (!a1 || !a2 || !a3 || !tt_mem_readable(a1, sizeof(DWORD)) || !tt_mem_writable(a2, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOLEAN tt__NWLogonSetAdmin(void *a1, void *a2, void *a3)
{
    if (!a1 || !a2 || !a3 || !tt_mem_readable(a1, sizeof(DWORD)) || !tt_mem_readable(a2, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}
static WINAPI BOOLEAN tt__WinStationAnnoyancePopup(HANDLE hServer, ULONG LogonId)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    ULONG sid = 0;
    if (!winsta_resolve_session(LogonId, &sid)) { tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI HANDLE tt__WinStationBeepOpen(ULONG LogonId)
{
    ULONG sid = 0;
    if (!winsta_resolve_session(LogonId, &sid)) { tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_); return nullptr; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return nullptr;
}
static WINAPI BOOLEAN tt__WinStationBreakPoint(HANDLE hServer, ULONG LogonId, ULONG Flags)
{
    (void)Flags;
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    ULONG sid = 0;
    if (!winsta_resolve_session(LogonId, &sid)) { tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}
static WINAPI BOOLEAN tt__WinStationCallback(HANDLE hServer, ULONG LogonId, const WCHAR *pPhone)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    size_t len = 0;
    if (!pPhone || !tt_peek_len(pPhone, &len) || len == 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    ULONG sid = 0;
    if (!winsta_resolve_session(LogonId, &sid)) { tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOLEAN tt__WinStationCheckForApplicationName(HANDLE hServer, ULONG LogonId, const WCHAR *pAppName, BOOLEAN *pfResult)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    size_t len = 0;
    if (!pAppName || !tt_peek_len(pAppName, &len) || !pfResult || !tt_poke_zero(pfResult, sizeof(BOOLEAN))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ULONG sid = 0;
    if (!winsta_resolve_session(LogonId, &sid)) { tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_SUCCESS);
    return FALSE;
}
static WINAPI BOOLEAN tt__WinStationFUSCanRemoteUserDisconnect(ULONG SessionId, const WCHAR *pUser, const WCHAR *pDomain)
{
    size_t ulen = 0, dlen = 0;
    if ((pUser && !tt_peek_len(pUser, &ulen)) || (pDomain && !tt_peek_len(pDomain, &dlen))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ULONG sid = 0;
    if (!winsta_resolve_session(SessionId, &sid)) { tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_SUCCESS);
    return FALSE;
}
static WINAPI BOOLEAN tt__WinStationGetApplicationInfo(HANDLE hServer, ULONG LogonId, void *pAppInfo)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!pAppInfo || !tt_mem_writable(pAppInfo, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    ULONG sid = 0;
    if (!winsta_resolve_session(LogonId, &sid)) { tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOLEAN tt__WinStationNotifyDisconnectPipe(void)
{ tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
static WINAPI BOOLEAN tt__WinStationNotifyLogoff(void)
{ tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
static WINAPI BOOLEAN tt__WinStationNotifyLogon(BOOLEAN fAdmin, HANDLE hToken, const WCHAR *pDomain, const WCHAR *pUser, const WCHAR *pPassword, ULONG Flags, void *pUserConfig)
{
    (void)fAdmin; (void)Flags; (void)pUserConfig;
    size_t len = 0;
    if ((pDomain && !tt_peek_len(pDomain, &len)) || (pUser && !tt_peek_len(pUser, &len)) ||
        (pPassword && !tt_peek_len(pPassword, &len))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    bool is_pseudo_tok = (hToken == (HANDLE)(intptr_t)-4 || hToken == (HANDLE)(intptr_t)-5 || hToken == (HANDLE)(intptr_t)-6);
    if (!hToken || hToken == INVALID_HANDLE_VALUE || (!is_pseudo_tok && !tt::handle(hToken))) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}
static WINAPI BOOLEAN tt__WinStationNotifyNewSession(HANDLE hServer, ULONG LogonId)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    ULONG sid = 0;
    if (!winsta_resolve_session(LogonId, &sid)) { tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}
static WINAPI BOOLEAN tt__WinStationReInitializeSecurity(HANDLE hServer)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}
static WINAPI BOOLEAN tt__WinStationReadRegistry(void *pConfig)
{
    if (!pConfig || !tt_mem_writable(pConfig, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_FILE_NOT_FOUND);
    return FALSE;
}
static WINAPI BOOLEAN tt__WinStationShadowTarget(HANDLE hServer, ULONG LogonId, void *pConfig, ULONG Length, void *pData)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if ((Length && (!pConfig || !tt_mem_readable(pConfig, Length))) || (pData && !tt_mem_readable(pData, sizeof(DWORD)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ULONG sid = 0;
    if (!winsta_resolve_session(LogonId, &sid)) { tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOLEAN tt__WinStationShadowTargetSetup(HANDLE hServer, ULONG LogonId)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    ULONG sid = 0;
    if (!winsta_resolve_session(LogonId, &sid)) { tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOLEAN tt__WinStationUpdateClientCachedCredentials(HANDLE hServer, ULONG LogonId, void *pCreds)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!pCreds || !tt_mem_readable(pCreds, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    ULONG sid = 0;
    if (!winsta_resolve_session(LogonId, &sid)) { tt_set_last_error(ERROR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}
static WINAPI BOOLEAN tt__WinStationUpdateSettings(HANDLE hServer, ULONG Class, ULONG Flags)
{
    (void)Flags;
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (Class > 64) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}
static WINAPI BOOLEAN tt__WinStationUpdateUserConfig(HANDLE hServer)
{
    if (!winsta_valid_server(hServer)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}
static WINAPI BOOLEAN tt__WinStationWaitForConnect(void)
{ tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }

TT_EXPORTS("winsta", winsta,
    TT_X(LogonIdFromWinStationNameA), TT_X(LogonIdFromWinStationNameW),
    TT_X(RemoteAssistancePrepareSystemRestore),
    TT_X(ServerGetInternetConnectorStatus), TT_X(ServerSetInternetConnectorStatus),
    TT_X(ServerQueryInetConnectorInformationA), TT_X(ServerQueryInetConnectorInformationW),
    TT_X(ServerLicensingClose), TT_X(ServerLicensingDeactivateCurrentPolicy),
    TT_X(ServerLicensingFreePolicyInformation), TT_X(ServerLicensingGetAvailablePolicyIds),
    TT_X(ServerLicensingGetPolicy), TT_X(ServerLicensingGetPolicyInformationA),
    TT_X(ServerLicensingGetPolicyInformationW), TT_X(ServerLicensingLoadPolicy),
    TT_X(ServerLicensingOpenA), TT_X(ServerLicensingOpenW),
    TT_X(ServerLicensingSetPolicy), TT_X(ServerLicensingUnloadPolicy),
    TT_X(WinStationActivateLicense), TT_X(WinStationAutoReconnect),
    TT_X(WinStationBroadcastSystemMessage), TT_X(WinStationCheckLoopBack),
    TT_X(WinStationCloseServer), TT_X(WinStationConnectA),
    TT_X(WinStationConnectCallback), TT_X(WinStationConnectW),
    TT_X(WinStationDisconnect), TT_X(WinStationEnumerateA),
    TT_X(WinStationEnumerateLicenses), TT_X(WinStationEnumerateProcesses),
    TT_X(WinStationEnumerateW), TT_X(WinStationEnumerate_IndexedA),
    TT_X(WinStationEnumerate_IndexedW), TT_X(WinStationFreeGAPMemory),
    TT_X(WinStationFreeMemory), TT_X(WinStationGenerateLicense),
    TT_X(WinStationGetAllProcesses), TT_X(WinStationGetLanAdapterNameA),
    TT_X(WinStationGetLanAdapterNameW), TT_X(WinStationGetMachinePolicy),
    TT_X(WinStationGetProcessSid), TT_X(WinStationGetTermSrvCountersValue),
    TT_X(WinStationInstallLicense), TT_X(WinStationIsHelpAssistantSession),
    TT_X(WinStationNameFromLogonIdA), TT_X(WinStationNameFromLogonIdW),
    TT_X(WinStationNtsdDebug), TT_X(WinStationOpenServerA),
    TT_X(WinStationOpenServerW), TT_X(WinStationQueryInformationA),
    TT_X(WinStationQueryInformationW), TT_X(WinStationQueryLicense),
    TT_X(WinStationQueryLogonCredentialsW), TT_X(WinStationQueryUpdateRequired),
    TT_X(WinStationRegisterConsoleNotification), TT_X(WinStationRemoveLicense),
    TT_X(WinStationRenameA), TT_X(WinStationRenameW),
    TT_X(WinStationReset), TT_X(WinStationSendMessageA),
    TT_X(WinStationSendMessageW), TT_X(WinStationSendWindowMessage),
    TT_X(WinStationServerPing), TT_X(WinStationSetInformationA),
    TT_X(WinStationSetInformationW), TT_X(WinStationSetPoolCount),
    TT_X(WinStationShadow), TT_X(WinStationShadowStop),
    TT_X(WinStationShutdownSystem), TT_X(WinStationTerminateProcess),
    TT_X(WinStationUnRegisterConsoleNotification), TT_X(WinStationVirtualOpen),
    TT_X(WinStationWaitSystemEvent),
    TT_X(_NWLogonQueryAdmin), TT_X(_NWLogonSetAdmin),
    TT_X(_WinStationAnnoyancePopup), TT_X(_WinStationBeepOpen),
    TT_X(_WinStationBreakPoint), TT_X(_WinStationCallback),
    TT_X(_WinStationCheckForApplicationName), TT_X(_WinStationFUSCanRemoteUserDisconnect),
    TT_X(_WinStationGetApplicationInfo), TT_X(_WinStationNotifyDisconnectPipe),
    TT_X(_WinStationNotifyLogoff), TT_X(_WinStationNotifyLogon),
    TT_X(_WinStationNotifyNewSession), TT_X(_WinStationReInitializeSecurity),
    TT_X(_WinStationReadRegistry), TT_X(_WinStationShadowTarget),
    TT_X(_WinStationShadowTargetSetup), TT_X(_WinStationUpdateClientCachedCredentials),
    TT_X(_WinStationUpdateSettings), TT_X(_WinStationUpdateUserConfig),
    TT_X(_WinStationWaitForConnect))

/* ================================================================== 2. vssapi.dll */

namespace {

#if TT_64
#define VSS_THISCALL WINAPI
#else
#define VSS_THISCALL __attribute__((thiscall))
#endif

TT_GUID(IID_IVssBackupComponents_, 0x665C1D5F, 0xC218, 0x414D, 0xA0, 0x5D, 0x7F, 0xEF, 0x5F, 0x9D, 0x5C, 0x86);
TT_GUID(IID_IVssAsync_,            0x507C37B4, 0xCF5B, 0x4E95, 0xB0, 0xAF, 0x14, 0xEB, 0x97, 0x67, 0x46, 0x7E);
TT_GUID(IID_IVssEnumObject_,       0xAE1C7110, 0x2F60, 0x11D3, 0x8A, 0x39, 0x00, 0xC0, 0x4F, 0x72, 0xD8, 0xE3);
TT_GUID(IID_IVssExamineWriterMetadata_, 0x902FCF7F, 0xB7FD, 0x42F8, 0x81, 0xF1, 0xB2, 0xE4, 0x00, 0xB1, 0xE5, 0xBD);
TT_GUID(IID_IVssExpressWriter_,    0xE33AFFDC, 0x59C7, 0x47B1, 0x97, 0xD5, 0x42, 0x66, 0x59, 0x8F, 0x62, 0x35);
TT_GUID(IID_IVssSnapshotSetDescription_, 0xA9C13A66, 0x4369, 0x4485, 0x9E, 0x86, 0xAA, 0x62, 0xCE, 0xB0, 0xFA, 0xB4);

constexpr HRESULT VSS_S_ASYNC_FINISHED_  = (HRESULT)0x0004230Au;
constexpr HRESULT VSS_S_ASYNC_CANCELLED_ = (HRESULT)0x0004230Bu;
constexpr HRESULT VSS_E_BAD_STATE_       = (HRESULT)0x80042301u;
constexpr HRESULT VSS_E_OBJECT_NOT_FOUND_ = (HRESULT)0x80042308u;

} // namespace

namespace tt_p3_kernel_sat_com {

struct alignas(8) VSS_SNAPSHOT_PROP_ {
    GUID m_SnapshotId;
    GUID m_SnapshotSetId;
    LONG m_lSnapshotsCount;
    WCHAR *m_pwszSnapshotDeviceObject;
    WCHAR *m_pwszOriginalVolumeName;
    WCHAR *m_pwszOriginatingMachine;
    WCHAR *m_pwszServiceMachine;
    WCHAR *m_pwszExposedName;
    WCHAR *m_pwszExposedPath;
    GUID m_ProviderId;
    LONG m_lSnapshotAttributes;
    alignas(8) LONGLONG m_tsCreationTimestamp;
    LONG m_eStatus;
};
static_assert(sizeof(VSS_SNAPSHOT_PROP_) == (TT_64 ? 128 : 96));

struct alignas(8) VSS_OBJECT_PROP_ {
    LONG Type;
    alignas(8) VSS_SNAPSHOT_PROP_ Snap;
};
static_assert(sizeof(VSS_OBJECT_PROP_) == (TT_64 ? 136 : 104));

struct IVssAsync_ : tt::IUnknown {
    virtual HRESULT WINAPI Cancel() = 0;
    virtual HRESULT WINAPI Wait(DWORD dwMilliseconds) = 0;
    virtual HRESULT WINAPI QueryStatus(HRESULT *pHrResult, INT *pReserved) = 0;
};

struct IVssEnumObject_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, VSS_OBJECT_PROP_ *rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IVssEnumObject_ **ppenum) = 0;
};

struct IVssExamineWriterMetadata_ : tt::IUnknown {
    virtual HRESULT WINAPI GetIdentity(GUID *pidInstance, GUID *pidWriter, WCHAR **pbstrWriterName, int *pUsage, int *pSource) = 0;
    virtual HRESULT WINAPI GetFileCounts(UINT *pcIncludeFiles, UINT *pcExcludeFiles, UINT *pcComponents) = 0;
    virtual HRESULT WINAPI GetIncludeFile(UINT iFile, void **ppFiledesc) = 0;
    virtual HRESULT WINAPI GetExcludeFile(UINT iFile, void **ppFile) = 0;
    virtual HRESULT WINAPI GetComponent(UINT iComponent, void **ppComponent) = 0;
    virtual HRESULT WINAPI GetRestoreMethod(int *pMethod, WCHAR **pbstrService, WCHAR **pbstrUserProcedure, int *pwriterRestore, BOOLEAN *pbRebootRequired, UINT *pcMappings) = 0;
    virtual HRESULT WINAPI GetAlternateLocationMapping(UINT iMapping, void **ppFiledesc) = 0;
    virtual HRESULT WINAPI GetBackupSchema(DWORD *pdwSchemaMask) = 0;
    virtual HRESULT WINAPI GetDocument(void **pDoc) = 0;
    virtual HRESULT WINAPI SaveAsXML(WCHAR **pbstrXML) = 0;
    virtual HRESULT WINAPI LoadFromXML(WCHAR *bstrXML) = 0;
};

struct IVssExpressWriter_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateMetadata(GUID writerId, const WCHAR *writerName, int usageType, DWORD versionMajor, DWORD versionMinor, DWORD reserved, void **ppMetadata) = 0;
    virtual HRESULT WINAPI LoadMetadata(const WCHAR *metadata, DWORD reserved) = 0;
    virtual HRESULT WINAPI Register() = 0;
    virtual HRESULT WINAPI Unregister(GUID writerId) = 0;
};

struct IVssSnapshotSetDescription_ : tt::IUnknown {
    virtual HRESULT WINAPI GetSnapshotSetId(GUID *pidSnapshotSet) = 0;
    virtual HRESULT WINAPI GetDescription(const WCHAR **pwszDescription) = 0;
    virtual HRESULT WINAPI GetContext(LONG *plContext) = 0;
    virtual HRESULT WINAPI GetSnapshotCount(UINT *pcSnapshots) = 0;
    virtual HRESULT WINAPI GetSnapshotDescription(UINT iSnapshot, void **ppSnapshot) = 0;
    virtual HRESULT WINAPI AddSnapshotDescription(GUID idSnapshot, GUID idProvider) = 0;
    virtual HRESULT WINAPI DeleteSnapshotDescription(GUID idSnapshot) = 0;
    virtual HRESULT WINAPI SaveAsXML(WCHAR **pbstrXML) = 0;
    virtual HRESULT WINAPI GetOriginalSnapshotCount(LONG *pcSnapshots) = 0;
    virtual HRESULT WINAPI SetOriginalSnapshotCount(LONG cSnapshots) = 0;
    virtual HRESULT WINAPI GetAttributes(LONG *plAttributes) = 0;
    virtual HRESULT WINAPI SetAttributes(LONG lAttributes) = 0;
};

/* Full Windows IVssBackupComponents vtable (slots 0..44 matching vsbackup.h) */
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
    virtual HRESULT WINAPI AddComponent(GUID instanceId, GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName) = 0;
    virtual HRESULT WINAPI PrepareForBackup(void **ppAsync) = 0;
    virtual HRESULT WINAPI AbortBackup() = 0;
    virtual HRESULT WINAPI GatherWriterStatus(void **ppAsync) = 0;
    virtual HRESULT WINAPI GetWriterStatusCount(UINT *pcWriters) = 0;
    virtual HRESULT WINAPI FreeWriterStatus() = 0;
    virtual HRESULT WINAPI GetWriterStatus(UINT iWriter, GUID *pidInstance, GUID *pidWriter, WCHAR **pbstrWriter, int *pnStatus, HRESULT *phResultFailure) = 0;
    virtual HRESULT WINAPI SetBackupSucceeded(GUID instanceId, GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName, BOOLEAN bSucceded) = 0;
    virtual HRESULT WINAPI SetBackupOptions(GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName, const WCHAR *wszBackupOptions) = 0;
    virtual HRESULT WINAPI SetSelectedForRestore(GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName, BOOLEAN bSelectedForRestore) = 0;
    virtual HRESULT WINAPI SetRestoreOptions(GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName, const WCHAR *wszRestoreOptions) = 0;
    virtual HRESULT WINAPI SetAdditionalRestores(GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName, BOOLEAN bAdditionalRestores) = 0;
    virtual HRESULT WINAPI SetPreviousBackupStamp(GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName, const WCHAR *wszPreviousBackupStamp) = 0;
    virtual HRESULT WINAPI SaveAsXML(WCHAR **pbstrXML) = 0;
    virtual HRESULT WINAPI BackupComplete(void **ppAsync) = 0;
    virtual HRESULT WINAPI AddAlternativeLocationMapping(GUID writerId, int componentType, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName, const WCHAR *wszPath, const WCHAR *wszFilespec, BOOLEAN bRecursive, const WCHAR *wszDestination) = 0;
    virtual HRESULT WINAPI AddRestoreSubcomponent(GUID writerId, int componentType, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName, const WCHAR *wszSubComponentLogicalPath, const WCHAR *wszSubComponentName, BOOLEAN bRepair) = 0;
    virtual HRESULT WINAPI SetFileRestoreStatus(GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName, int status) = 0;
    virtual HRESULT WINAPI AddNewTarget(GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName, const WCHAR *wszPath, const WCHAR *wszFileName, BOOLEAN bRecursive, const WCHAR *wszAlternatePath) = 0;
    virtual HRESULT WINAPI SetRangesFilePath(GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName, UINT iPartialFile, const WCHAR *wszRangesFile) = 0;
    virtual HRESULT WINAPI PreRestore(void **ppAsync) = 0;
    virtual HRESULT WINAPI PostRestore(void **ppAsync) = 0;
    virtual HRESULT WINAPI SetContext(LONG lContext) = 0;
    virtual HRESULT WINAPI StartSnapshotSet(GUID *pSnapshotSetId) = 0;
    virtual HRESULT WINAPI AddToSnapshotSet(WCHAR *pwszVolumeName, GUID ProviderId, GUID *pidSnapshot) = 0;
    virtual HRESULT WINAPI DoSnapshotSet(void **ppAsync) = 0;
    virtual HRESULT WINAPI DeleteSnapshots(GUID SourceObjectId, int eSourceObjectType, BOOL bForceDelete, LONG *plDeletedSnapshots, GUID *pNondeletedSnapshotID) = 0;
    virtual HRESULT WINAPI ImportSnapshots(void **ppAsync) = 0;
    virtual HRESULT WINAPI BreakSnapshotSet(GUID SnapshotSetId) = 0;
    virtual HRESULT WINAPI GetSnapshotProperties(GUID SnapshotId, void *pProp) = 0;
    virtual HRESULT WINAPI Query(GUID QueriedObjectId, int eQueriedObjectType, int eReturnedObjectsType, void **ppEnum) = 0;
    virtual HRESULT WINAPI IsVolumeSupported(GUID ProviderId, WCHAR *pwszVolumeName, BOOL *pbSupportedByThisProvider) = 0;
    virtual HRESULT WINAPI DisableWriterClasses(const GUID *rgWriterClassId, UINT cClassId) = 0;
    virtual HRESULT WINAPI EnableWriterClasses(const GUID *rgWriterClassId, UINT cClassId) = 0;
    virtual HRESULT WINAPI DisableWriterInstances(const GUID *rgWriterInstanceId, UINT cInstanceId) = 0;
    virtual HRESULT WINAPI ExposeSnapshot(GUID SnapshotId, WCHAR *wszPathFromRoot, LONG lAttributes, WCHAR *wszExpose, WCHAR **pwszExposed) = 0;
    virtual HRESULT WINAPI RevertToSnapshot(GUID SnapshotId, BOOL bForceDismount) = 0;
    virtual HRESULT WINAPI QueryRevertStatus(WCHAR *pwszVolume, void **ppAsync) = 0;
};

} // namespace tt_p3_kernel_sat_com

namespace {
using tt_p3_kernel_sat_com::IVssBackupComponents_;
using tt_p3_kernel_sat_com::IVssAsync_;
using tt_p3_kernel_sat_com::IVssEnumObject_;
using tt_p3_kernel_sat_com::IVssExamineWriterMetadata_;
using tt_p3_kernel_sat_com::IVssExpressWriter_;
using tt_p3_kernel_sat_com::IVssSnapshotSetDescription_;
using tt_p3_kernel_sat_com::VSS_SNAPSHOT_PROP_;
using tt_p3_kernel_sat_com::VSS_OBJECT_PROP_;

static GUID vss_new_guid()
{
    GUID g{};
    if (!tt_getrandom_full(&g, sizeof(g))) {
        static std::atomic<uint64_t> seq{1};
        uint64_t v = seq.fetch_add(1);
        g.d1 = (DWORD)(v ^ 0x56535301u);
        g.d2 = (WORD)(v >> 32);
        g.d3 = 0x4000u;
    }
    g.d3 = (WORD)((g.d3 & 0x0FFFu) | 0x4000u);
    g.d4[0] = (BYTE)((g.d4[0] & 0x3Fu) | 0x80u);
    return g;
}

static bool vss_guid_is_null(const GUID &g)
{
    static const GUID z{};
    return tt_guid_eq(g, z);
}

static WCHAR *vss_alloc_bstr(const std::u16string &s)
{
    return tt_SysAllocString(reinterpret_cast<const WCHAR *>(s.c_str()));
}

class VssAsyncImpl final : public tt::Com<VssAsyncImpl, IVssAsync_> {
public:
    explicit VssAsyncImpl(HRESULT hr = VSS_S_ASYNC_FINISHED_) : status_(hr) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { return qi(iid, out, { &IID_IVssAsync_ }); }
    HRESULT WINAPI Cancel() override
    {
        status_.store(VSS_S_ASYNC_CANCELLED_);
        return S_OK;
    }
    HRESULT WINAPI Wait(DWORD) override { return S_OK; }
    HRESULT WINAPI QueryStatus(HRESULT *pHrResult, INT *pReserved) override
    {
        if (!pHrResult || !tt_mem_writable(pHrResult, sizeof(HRESULT))) return E_INVALIDARG;
        if (pReserved && !tt_mem_writable(pReserved, sizeof(INT))) return E_INVALIDARG;
        HRESULT st = status_.load();
        if (pReserved && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pReserved), 0u)) return E_INVALIDARG;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pHrResult), static_cast<uint32_t>(st))) return E_INVALIDARG;
        return S_OK;
    }
private:
    std::atomic<HRESULT> status_;
};

static HRESULT vss_make_async(void **ppAsync, HRESULT status = VSS_S_ASYNC_FINISHED_)
{
    if (!tt::com_clear(ppAsync)) return E_INVALIDARG;
    auto *a = new (std::nothrow) VssAsyncImpl(status);
    if (!a) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(ppAsync, static_cast<IVssAsync_ *>(a))) {
        a->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}

struct VssSnapEntry {
    GUID id{};
    GUID set_id{};
    GUID provider_id{};
    std::u16string volume;
    std::u16string device_obj;
    std::u16string exposed_name;
    std::u16string exposed_path;
    LONG attrs = 0;
    LONGLONG created = 0;
    LONG status = 12; /* VSS_SS_CREATED */
};

static bool try_copy_vss_snap(const VssSnapEntry &src, VssSnapEntry &dst) noexcept
{
    if (!tt::try_str_reserve(dst.volume, src.volume.size()) ||
        !tt::try_str_reserve(dst.device_obj, src.device_obj.size()) ||
        !tt::try_str_reserve(dst.exposed_name, src.exposed_name.size()) ||
        !tt::try_str_reserve(dst.exposed_path, src.exposed_path.size()))
        return false;
    dst.id = src.id;
    dst.set_id = src.set_id;
    dst.provider_id = src.provider_id;
    dst.volume = src.volume;
    dst.device_obj = src.device_obj;
    dst.exposed_name = src.exposed_name;
    dst.exposed_path = src.exposed_path;
    dst.attrs = src.attrs;
    dst.created = src.created;
    dst.status = src.status;
    return true;
}

[[gnu::noinline]] static WINAPI void vss_free_snap_prop_fields(VSS_SNAPSHOT_PROP_ *p)
{
    if (!p) return;
    if (p->m_pwszSnapshotDeviceObject) { tt_CoTaskMemFree(p->m_pwszSnapshotDeviceObject); p->m_pwszSnapshotDeviceObject = nullptr; }
    if (p->m_pwszOriginalVolumeName) { tt_CoTaskMemFree(p->m_pwszOriginalVolumeName); p->m_pwszOriginalVolumeName = nullptr; }
    if (p->m_pwszOriginatingMachine) { tt_CoTaskMemFree(p->m_pwszOriginatingMachine); p->m_pwszOriginatingMachine = nullptr; }
    if (p->m_pwszServiceMachine) { tt_CoTaskMemFree(p->m_pwszServiceMachine); p->m_pwszServiceMachine = nullptr; }
    if (p->m_pwszExposedName) { tt_CoTaskMemFree(p->m_pwszExposedName); p->m_pwszExposedName = nullptr; }
    if (p->m_pwszExposedPath) { tt_CoTaskMemFree(p->m_pwszExposedPath); p->m_pwszExposedPath = nullptr; }
}

static HRESULT vss_fill_snap_prop(const VssSnapEntry &e, LONG set_count, VSS_SNAPSHOT_PROP_ *out)
{
    memset(out, 0, sizeof(*out));
    out->m_SnapshotId = e.id;
    out->m_SnapshotSetId = e.set_id;
    out->m_lSnapshotsCount = set_count;
    out->m_ProviderId = e.provider_id;
    out->m_lSnapshotAttributes = e.attrs;
    out->m_tsCreationTimestamp = e.created;
    out->m_eStatus = e.status;
    auto dup = [](const std::u16string &s, WCHAR **dst) -> bool {
        if (s.empty()) { *dst = nullptr; return true; }
        WCHAR *p = tt_co_wcsdup_alloc(reinterpret_cast<const WCHAR *>(s.c_str()));
        if (!p) return false;
        *dst = p;
        return true;
    };
    if (!dup(e.device_obj, &out->m_pwszSnapshotDeviceObject) ||
        !dup(e.volume, &out->m_pwszOriginalVolumeName) ||
        !(out->m_pwszOriginatingMachine = tt_co_wcsdup_alloc(reinterpret_cast<const WCHAR *>(u"LOCALHOST"))) ||
        !(out->m_pwszServiceMachine = tt_co_wcsdup_alloc(reinterpret_cast<const WCHAR *>(u"LOCALHOST"))) ||
        !dup(e.exposed_name, &out->m_pwszExposedName) ||
        !dup(e.exposed_path, &out->m_pwszExposedPath)) {
        vss_free_snap_prop_fields(out);
        return E_OUTOFMEMORY;
    }
    return S_OK;
}

class VssEnumObjectImpl final : public tt::Com<VssEnumObjectImpl, IVssEnumObject_> {
public:
    explicit VssEnumObjectImpl(std::vector<VssSnapEntry> items) : items_(std::move(items)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { return qi(iid, out, { &IID_IVssEnumObject_ }); }
    HRESULT WINAPI Next(ULONG celt, VSS_OBJECT_PROP_ *rgelt, ULONG *pceltFetched) override
    {
        if (celt > 1 && !pceltFetched) return E_INVALIDARG;
        if (pceltFetched && !tt_mem_writable(pceltFetched, sizeof(ULONG))) return E_INVALIDARG;
        if (celt > 0 && (!rgelt || !tt_probe_write_array(rgelt, celt, sizeof(VSS_OBJECT_PROP_))))
            return E_INVALIDARG;
        std::vector<VssSnapEntry> batch;
        size_t start_idx = 0;
        {
            tt::SysvScopedLock lk(mu_);
            start_idx = idx_;
            size_t avail = idx_ < items_.size() ? (items_.size() - idx_) : 0;
            size_t take = std::min<size_t>(celt, avail);
            if (take > 0 && !tt::try_vec_grow(batch, take)) return E_OUTOFMEMORY;
            for (size_t i = 0; i < take; i++) {
                VssSnapEntry copy{};
                if (!try_copy_vss_snap(items_[idx_ + i], copy)) return E_OUTOFMEMORY;
                batch.push_back(std::move(copy));
            }
            idx_ += take;
        }
        std::vector<VSS_OBJECT_PROP_> props;
        if (!batch.empty() && !tt::try_vec_grow(props, batch.size())) {
            tt::SysvScopedLock lk(mu_);
            if (idx_ == start_idx + batch.size()) idx_ = start_idx;
            return E_OUTOFMEMORY;
        }
        for (size_t i = 0; i < batch.size(); i++) {
            VSS_OBJECT_PROP_ prop{};
            prop.Type = 3; /* VSS_OBJECT_SNAPSHOT */
            if (vss_fill_snap_prop(batch[i], 1, &prop.Snap) < 0) {
                for (auto &pr : props) vss_free_snap_prop_fields(&pr.Snap);
                tt::SysvScopedLock lk(mu_);
                if (idx_ == start_idx + batch.size()) idx_ = start_idx;
                return E_OUTOFMEMORY;
            }
            props.push_back(prop);
        }
        bool ok = true;
        if (pceltFetched && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pceltFetched), (uint32_t)props.size()))
            ok = false;
        size_t written = 0;
        for (; ok && written < props.size(); written++) {
            if (!tt_probe_poke_copy(&rgelt[written], &props[written], sizeof(props[written])))
                ok = false;
        }
        if (!ok) {
            for (size_t i = 0; i < written; i++) (void)tt_poke_zero(&rgelt[i], sizeof(rgelt[i]));
            if (pceltFetched) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pceltFetched), 0u);
            for (auto &pr : props) vss_free_snap_prop_fields(&pr.Snap);
            tt::SysvScopedLock lk(mu_);
            if (idx_ == start_idx + batch.size()) idx_ = start_idx;
            return E_INVALIDARG;
        }
        return props.size() == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        tt::ScopedLock lk(mu_);
        size_t rem = idx_ < items_.size() ? items_.size() - idx_ : 0;
        if (celt <= rem) { idx_ += celt; return S_OK; }
        idx_ = items_.size();
        return S_FALSE;
    }
    HRESULT WINAPI Reset() override
    {
        tt::ScopedLock lk(mu_);
        idx_ = 0;
        return S_OK;
    }
    HRESULT WINAPI Clone(IVssEnumObject_ **ppenum) override
    {
        if (!ppenum || !tt::com_clear(ppenum)) return E_INVALIDARG;
        std::vector<VssSnapEntry> copy;
        size_t cur;
        {
            tt::SysvScopedLock lk(mu_);
            copy = items_;
            cur = idx_;
        }
        auto *c = new (std::nothrow) VssEnumObjectImpl(std::move(copy));
        if (!c) return E_OUTOFMEMORY;
        c->idx_ = cur;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppenum), static_cast<IVssEnumObject_ *>(c))) {
            c->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
private:
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<VssSnapEntry> items_;
    size_t idx_ = 0;
};

class VssBackupComponentsImpl final : public tt::Com<VssBackupComponentsImpl, IVssBackupComponents_> {
    struct CompEntry {
        GUID instance_id{};
        GUID writer_id{};
        int ct = 0;
        std::u16string logical_path;
        std::u16string name;
        std::u16string backup_opts;
        std::u16string restore_opts;
        std::u16string prev_stamp;
        bool backup_ok = false;
        bool selected_restore = false;
        bool addl_restores = false;
        int restore_status = 0;
        std::vector<std::u16string> alt_mappings;
        std::vector<std::u16string> subcomponents;
        std::vector<std::u16string> new_targets;
        std::vector<std::u16string> ranges;
    };

    CompEntry *find_or_add_comp_locked(GUID writerId, int ct, const std::u16string &lp, const std::u16string &name, bool *added = nullptr)
    {
        if (added) *added = false;
        for (auto &c : components_) {
            if (tt_guid_eq(c.writer_id, writerId) && c.ct == ct && c.logical_path == lp && c.name == name)
                return &c;
        }
        CompEntry nc{};
        nc.writer_id = writerId;
        nc.ct = ct;
        if (!tt::try_str_reserve(nc.logical_path, lp.size()) ||
            !tt::try_str_reserve(nc.name, name.size()) ||
            !tt::try_vec_grow(components_, components_.size() + 1u))
            return nullptr;
        nc.logical_path.assign(lp);
        nc.name.assign(name);
        components_.push_back(std::move(nc));
        if (added) *added = true;
        return &components_.back();
    }

    static bool copy_opt_wstr(const WCHAR *p, std::u16string &out)
    {
        return tt_peek_guest_wstr(p, out, true);
    }

    static bool copy_req_wstr(const WCHAR *p, std::u16string &out)
    {
        return tt_peek_guest_wstr(p, out, false) && !out.empty();
    }

public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { return qi(iid, out, { &IID_IVssBackupComponents_ }); }
    HRESULT WINAPI GetWriterComponentsCount(UINT *pc) override
    {
        if (!tt::com_poke_u32_ms(pc, 0u)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetWriterComponents(UINT, void **pp) override
    {
        if (pp) (void)tt::com_clear(pp);
        return E_INVALIDARG;
    }
    HRESULT WINAPI InitializeForBackup(WCHAR *bstrXML) override
    {
        std::u16string xml;
        if (bstrXML && !tt_peek_guest_wstr(bstrXML, xml)) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        backup_init_ = true;
        loaded_xml_ = std::move(xml);
        return S_OK;
    }
    HRESULT WINAPI SetBackupState(BOOLEAN sel, BOOLEAN boot, int bt, BOOLEAN part) override
    {
        tt::ScopedLock lk(mu_);
        select_components_ = sel != 0;
        bootable_ = boot != 0;
        backup_type_ = bt;
        partial_ = part != 0;
        return S_OK;
    }
    HRESULT WINAPI InitializeForRestore(WCHAR *bstrXML) override
    {
        std::u16string xml;
        if (bstrXML && !tt_peek_guest_wstr(bstrXML, xml)) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        restore_init_ = true;
        loaded_xml_ = std::move(xml);
        return S_OK;
    }
    HRESULT WINAPI SetRestoreState(int rt) override
    {
        tt::ScopedLock lk(mu_);
        restore_type_ = rt;
        return S_OK;
    }
    HRESULT WINAPI GatherWriterMetadata(void **ppAsync) override
    {
        if (!ppAsync || !tt::com_clear(ppAsync)) return E_INVALIDARG;
        {
            tt::SysvScopedLock lk(mu_);
            if (!backup_init_) return VSS_E_BAD_STATE_;
        }
        return vss_make_async(ppAsync);
    }
    HRESULT WINAPI GetWriterMetadataCount(UINT *pc) override
    {
        if (!tt::com_poke_u32_ms(pc, 0u)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetWriterMetadata(UINT, GUID *, void **pp) override
    {
        if (pp) (void)tt::com_clear(pp);
        return E_INVALIDARG;
    }
    HRESULT WINAPI FreeWriterMetadata() override { return S_OK; }
    HRESULT WINAPI AddComponent(GUID instanceId, GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName) override
    {
        std::u16string lp, name;
        if (!copy_opt_wstr(wszLogicalPath, lp) || !copy_req_wstr(wszComponentName, name)) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        if (!backup_init_) return VSS_E_BAD_STATE_;
        CompEntry *c = find_or_add_comp_locked(writerId, ct, lp, name);
        if (!c) return E_OUTOFMEMORY;
        c->instance_id = instanceId;
        return S_OK;
    }
    HRESULT WINAPI PrepareForBackup(void **ppAsync) override
    {
        if (!ppAsync || !tt::com_clear(ppAsync)) return E_INVALIDARG;
        {
            tt::SysvScopedLock lk(mu_);
            if (!backup_init_) return VSS_E_BAD_STATE_;
        }
        return vss_make_async(ppAsync);
    }
    HRESULT WINAPI AbortBackup() override
    {
        tt::ScopedLock lk(mu_);
        has_snap_set_ = false;
        return S_OK;
    }
    HRESULT WINAPI GatherWriterStatus(void **ppAsync) override { return ppAsync ? vss_make_async(ppAsync) : E_INVALIDARG; }
    HRESULT WINAPI GetWriterStatusCount(UINT *pc) override
    {
        if (!tt::com_poke_u32_ms(pc, 0u)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI FreeWriterStatus() override { return S_OK; }
    HRESULT WINAPI GetWriterStatus(UINT, GUID *, GUID *, WCHAR **, int *, HRESULT *) override { return E_INVALIDARG; }
    HRESULT WINAPI SetBackupSucceeded(GUID instanceId, GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName, BOOLEAN bSucceded) override
    {
        std::u16string lp, name;
        if (!copy_opt_wstr(wszLogicalPath, lp) || !copy_req_wstr(wszComponentName, name)) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        CompEntry *c = find_or_add_comp_locked(writerId, ct, lp, name);
        if (!c) return E_OUTOFMEMORY;
        c->instance_id = instanceId;
        c->backup_ok = bSucceded != 0;
        return S_OK;
    }
    HRESULT WINAPI SetBackupOptions(GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName, const WCHAR *wszBackupOptions) override
    {
        std::u16string lp, name, opts;
        if (!copy_opt_wstr(wszLogicalPath, lp) || !copy_req_wstr(wszComponentName, name) || !copy_req_wstr(wszBackupOptions, opts))
            return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        CompEntry *c = find_or_add_comp_locked(writerId, ct, lp, name);
        if (!c) return E_OUTOFMEMORY;
        c->backup_opts = std::move(opts);
        return S_OK;
    }
    HRESULT WINAPI SetSelectedForRestore(GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName, BOOLEAN bSelectedForRestore) override
    {
        std::u16string lp, name;
        if (!copy_opt_wstr(wszLogicalPath, lp) || !copy_req_wstr(wszComponentName, name)) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        CompEntry *c = find_or_add_comp_locked(writerId, ct, lp, name);
        if (!c) return E_OUTOFMEMORY;
        c->selected_restore = bSelectedForRestore != 0;
        return S_OK;
    }
    HRESULT WINAPI SetRestoreOptions(GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName, const WCHAR *wszRestoreOptions) override
    {
        std::u16string lp, name, opts;
        if (!copy_opt_wstr(wszLogicalPath, lp) || !copy_req_wstr(wszComponentName, name) || !copy_req_wstr(wszRestoreOptions, opts))
            return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        CompEntry *c = find_or_add_comp_locked(writerId, ct, lp, name);
        if (!c) return E_OUTOFMEMORY;
        c->restore_opts = std::move(opts);
        return S_OK;
    }
    HRESULT WINAPI SetAdditionalRestores(GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName, BOOLEAN bAdditionalRestores) override
    {
        std::u16string lp, name;
        if (!copy_opt_wstr(wszLogicalPath, lp) || !copy_req_wstr(wszComponentName, name)) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        CompEntry *c = find_or_add_comp_locked(writerId, ct, lp, name);
        if (!c) return E_OUTOFMEMORY;
        c->addl_restores = bAdditionalRestores != 0;
        return S_OK;
    }
    HRESULT WINAPI SetPreviousBackupStamp(GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName, const WCHAR *wszPreviousBackupStamp) override
    {
        std::u16string lp, name, stamp;
        if (!copy_opt_wstr(wszLogicalPath, lp) || !copy_req_wstr(wszComponentName, name) || !copy_req_wstr(wszPreviousBackupStamp, stamp))
            return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        CompEntry *c = find_or_add_comp_locked(writerId, ct, lp, name);
        if (!c) return E_OUTOFMEMORY;
        c->prev_stamp = std::move(stamp);
        return S_OK;
    }
    HRESULT WINAPI SaveAsXML(WCHAR **pbstrXML) override
    {
        if (!tt::com_clear(pbstrXML)) return E_INVALIDARG;
        std::u16string xml;
        {
            tt::SysvScopedLock lk(mu_);
            if (!backup_init_ && !restore_init_) return VSS_E_BAD_STATE_;
            static constexpr char16_t kOpen[] = u"<BACKUP_COMPONENTS xmlns=\"x-schema:#VssComponentMetadata\" version=\"1.1\"";
            static constexpr char16_t kSetPre[] = u" snapshotSetId=\"";
            static constexpr char16_t kWrPre[] = u"<WRITER_COMPONENTS writerId=\"";
            static constexpr char16_t kCompMid[] = u"\"><COMPONENT componentName=\"";
            static constexpr char16_t kWrEnd[] = u"\"/></WRITER_COMPONENTS>";
            static constexpr char16_t kClose[] = u"</BACKUP_COMPONENTS>";
            char16_t set_guid_buf[40];
            size_t set_guid_len = 0;
            bool has_set = !vss_guid_is_null(cur_snap_set_id_);
            if (has_set) set_guid_len = tt_guid_format_w(cur_snap_set_id_, set_guid_buf, 40u, false, true);
            size_t need = (sizeof(kOpen) / sizeof(char16_t) - 1u) + 1u + (sizeof(kClose) / sizeof(char16_t) - 1u);
            if (has_set) need += (sizeof(kSetPre) / sizeof(char16_t) - 1u) + set_guid_len + 1u;
            const size_t per_comp_fixed = (sizeof(kWrPre) / sizeof(char16_t) - 1u) + 38u +
                                          (sizeof(kCompMid) / sizeof(char16_t) - 1u) +
                                          (sizeof(kWrEnd) / sizeof(char16_t) - 1u);
            for (const auto &c : components_) {
                if (__builtin_add_overflow(need, per_comp_fixed, &need) ||
                    __builtin_add_overflow(need, c.name.size(), &need))
                    return E_OUTOFMEMORY;
            }
            if (!tt::try_str_reserve(xml, need)) return E_OUTOFMEMORY;
            xml.append(kOpen);
            if (has_set) {
                xml.append(kSetPre);
                xml.append(set_guid_buf, set_guid_len);
                xml.push_back(u'"');
            }
            xml.push_back(u'>');
            for (const auto &c : components_) {
                char16_t wg[40];
                size_t wlen = tt_guid_format_w(c.writer_id, wg, 40u, false, true);
                xml.append(kWrPre);
                xml.append(wg, wlen);
                xml.append(kCompMid);
                xml.append(c.name);
                xml.append(kWrEnd);
            }
            xml.append(kClose);
        }
        WCHAR *bstr = vss_alloc_bstr(xml);
        if (!bstr) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pbstrXML), bstr)) {
            tt_SysFreeString(bstr);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI BackupComplete(void **ppAsync) override
    {
        if (!ppAsync || !tt::com_clear(ppAsync)) return E_INVALIDARG;
        {
            tt::SysvScopedLock lk(mu_);
            if (!backup_init_) return VSS_E_BAD_STATE_;
        }
        return vss_make_async(ppAsync);
    }
    HRESULT WINAPI AddAlternativeLocationMapping(GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName,
                                                 const WCHAR *wszPath, const WCHAR *wszFilespec, BOOLEAN, const WCHAR *wszDestination) override
    {
        std::u16string lp, name, path, spec, dst;
        if (!copy_opt_wstr(wszLogicalPath, lp) || !copy_req_wstr(wszComponentName, name) ||
            !copy_req_wstr(wszPath, path) || !copy_req_wstr(wszFilespec, spec) || !copy_req_wstr(wszDestination, dst))
            return E_INVALIDARG;
        size_t n1 = 0, n2 = 0, need = 0;
        std::u16string entry;
        if (!tt::checked_add(path.size(), spec.size(), &n1) ||
            !tt::checked_add(n1, dst.size(), &n2) ||
            !tt::checked_add(n2, (size_t)3u, &need) ||
            !tt::try_str_reserve(entry, need))
            return E_OUTOFMEMORY;
        entry.append(path); entry.push_back(u'|'); entry.append(spec); entry.append(u"->"); entry.append(dst);
        tt::SysvScopedLock lk(mu_);
        bool added = false;
        CompEntry *c = find_or_add_comp_locked(writerId, ct, lp, name, &added);
        if (!c) return E_OUTOFMEMORY;
        if (!tt::try_vec_grow(c->alt_mappings, c->alt_mappings.size() + 1u)) {
            if (added) components_.pop_back();
            return E_OUTOFMEMORY;
        }
        c->alt_mappings.push_back(std::move(entry));
        return S_OK;
    }
    HRESULT WINAPI AddRestoreSubcomponent(GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName,
                                          const WCHAR *wszSubLP, const WCHAR *wszSubName, BOOLEAN) override
    {
        std::u16string lp, name, slp, sname;
        if (!copy_opt_wstr(wszLogicalPath, lp) || !copy_req_wstr(wszComponentName, name) ||
            !copy_opt_wstr(wszSubLP, slp) || !copy_req_wstr(wszSubName, sname))
            return E_INVALIDARG;
        size_t n1 = 0, need = 0;
        std::u16string entry;
        if (!tt::checked_add(slp.size(), sname.size(), &n1) ||
            !tt::checked_add(n1, (size_t)1u, &need) ||
            !tt::try_str_reserve(entry, need))
            return E_OUTOFMEMORY;
        entry.append(slp); entry.push_back(u'\\'); entry.append(sname);
        tt::SysvScopedLock lk(mu_);
        bool added = false;
        CompEntry *c = find_or_add_comp_locked(writerId, ct, lp, name, &added);
        if (!c) return E_OUTOFMEMORY;
        if (!tt::try_vec_grow(c->subcomponents, c->subcomponents.size() + 1u)) {
            if (added) components_.pop_back();
            return E_OUTOFMEMORY;
        }
        c->subcomponents.push_back(std::move(entry));
        return S_OK;
    }
    HRESULT WINAPI SetFileRestoreStatus(GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName, int status) override
    {
        std::u16string lp, name;
        if (!copy_opt_wstr(wszLogicalPath, lp) || !copy_req_wstr(wszComponentName, name)) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        CompEntry *c = find_or_add_comp_locked(writerId, ct, lp, name);
        if (!c) return E_OUTOFMEMORY;
        c->restore_status = status;
        return S_OK;
    }
    HRESULT WINAPI AddNewTarget(GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName,
                                const WCHAR *wszPath, const WCHAR *wszFileName, BOOLEAN, const WCHAR *wszAlternatePath) override
    {
        std::u16string lp, name, path, fname, alt;
        if (!copy_opt_wstr(wszLogicalPath, lp) || !copy_req_wstr(wszComponentName, name) ||
            !copy_req_wstr(wszPath, path) || !copy_req_wstr(wszFileName, fname) || !copy_req_wstr(wszAlternatePath, alt))
            return E_INVALIDARG;
        size_t n1 = 0, n2 = 0, need = 0;
        std::u16string entry;
        if (!tt::checked_add(path.size(), fname.size(), &n1) ||
            !tt::checked_add(n1, alt.size(), &n2) ||
            !tt::checked_add(n2, (size_t)3u, &need) ||
            !tt::try_str_reserve(entry, need))
            return E_OUTOFMEMORY;
        entry.append(path); entry.push_back(u'\\'); entry.append(fname); entry.append(u"->"); entry.append(alt);
        tt::SysvScopedLock lk(mu_);
        bool added = false;
        CompEntry *c = find_or_add_comp_locked(writerId, ct, lp, name, &added);
        if (!c) return E_OUTOFMEMORY;
        if (!tt::try_vec_grow(c->new_targets, c->new_targets.size() + 1u)) {
            if (added) components_.pop_back();
            return E_OUTOFMEMORY;
        }
        c->new_targets.push_back(std::move(entry));
        return S_OK;
    }
    HRESULT WINAPI SetRangesFilePath(GUID writerId, int ct, const WCHAR *wszLogicalPath, const WCHAR *wszComponentName,
                                     UINT, const WCHAR *wszRangesFile) override
    {
        std::u16string lp, name, rf;
        if (!copy_opt_wstr(wszLogicalPath, lp) || !copy_req_wstr(wszComponentName, name) || !copy_req_wstr(wszRangesFile, rf))
            return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        bool added = false;
        CompEntry *c = find_or_add_comp_locked(writerId, ct, lp, name, &added);
        if (!c) return E_OUTOFMEMORY;
        if (!tt::try_vec_grow(c->ranges, c->ranges.size() + 1u)) {
            if (added) components_.pop_back();
            return E_OUTOFMEMORY;
        }
        c->ranges.push_back(std::move(rf));
        return S_OK;
    }
    HRESULT WINAPI PreRestore(void **ppAsync) override
    {
        if (!ppAsync || !tt::com_clear(ppAsync)) return E_INVALIDARG;
        {
            tt::SysvScopedLock lk(mu_);
            if (!restore_init_) return VSS_E_BAD_STATE_;
        }
        return vss_make_async(ppAsync);
    }
    HRESULT WINAPI PostRestore(void **ppAsync) override
    {
        if (!ppAsync || !tt::com_clear(ppAsync)) return E_INVALIDARG;
        {
            tt::SysvScopedLock lk(mu_);
            if (!restore_init_) return VSS_E_BAD_STATE_;
        }
        return vss_make_async(ppAsync);
    }
    HRESULT WINAPI SetContext(LONG lContext) override
    {
        tt::ScopedLock lk(mu_);
        context_ = lContext;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP StartSnapshotSet(GUID *pSnapshotSetId) override
    {
        if (!pSnapshotSetId || !tt_mem_writable(pSnapshotSetId, sizeof(GUID))) return E_INVALIDARG;
        GUID id = vss_new_guid();
        if (!tt_probe_poke_copy(pSnapshotSetId, &id, sizeof(id))) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        cur_snap_set_id_ = id;
        has_snap_set_ = true;
        return S_OK;
    }
    HRESULT WINAPI AddToSnapshotSet(WCHAR *pwszVolumeName, GUID ProviderId, GUID *pidSnapshot) override
    {
        std::u16string vol;
        if (!copy_req_wstr(pwszVolumeName, vol)) return E_INVALIDARG;
        if (!pidSnapshot || !tt_mem_writable(pidSnapshot, sizeof(GUID))) return E_INVALIDARG;
        GUID sid = vss_new_guid();
        {
            tt::SysvScopedLock lk(mu_);
            if (!has_snap_set_) return VSS_E_BAD_STATE_;
            VssSnapEntry e{};
            e.id = sid;
            e.set_id = cur_snap_set_id_;
            e.provider_id = ProviderId;
            e.volume = std::move(vol);
            char dev[96];
            unsigned next_seq = snap_seq_ + 1u;
            int dn = snprintf(dev, sizeof(dev), "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy%u", next_seq);
            size_t dlen = dn > 0 ? std::min<size_t>((size_t)dn, sizeof(dev) - 1u) : 0u;
            if (!tt::try_str_reserve(e.device_obj, dlen) ||
                !tt::try_vec_grow(snapshots_, snapshots_.size() + 1u))
                return E_OUTOFMEMORY;
            snap_seq_ = next_seq;
            for (size_t i = 0; i < dlen; ++i) e.device_obj.push_back((char16_t)(unsigned char)dev[i]);
            e.attrs = context_;
            e.created = (LONGLONG)tt_now_ft100();
            e.status = 1; /* VSS_SS_PREPARING */
            snapshots_.push_back(std::move(e));
        }
        if (!tt_probe_poke_copy(pidSnapshot, &sid, sizeof(sid))) {
            tt::SysvScopedLock lk(mu_);
            snapshots_.erase(std::remove_if(snapshots_.begin(), snapshots_.end(),
                [&](const VssSnapEntry &e) { return tt_guid_eq(e.id, sid); }), snapshots_.end());
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI DoSnapshotSet(void **ppAsync) override
    {
        if (!ppAsync || !tt::com_clear(ppAsync)) return E_INVALIDARG;
        {
            tt::SysvScopedLock lk(mu_);
            if (!has_snap_set_) return VSS_E_BAD_STATE_;
            for (auto &s : snapshots_) {
                if (tt_guid_eq(s.set_id, cur_snap_set_id_)) s.status = 12; /* VSS_SS_CREATED */
            }
            has_snap_set_ = false;
        }
        return vss_make_async(ppAsync);
    }
    HRESULT WINAPI DeleteSnapshots(GUID SourceObjectId, int eSourceObjectType, BOOL, LONG *plDeletedSnapshots, GUID *pNondeletedSnapshotID) override
    {
        if (!plDeletedSnapshots || !tt_mem_writable(plDeletedSnapshots, sizeof(LONG))) return E_INVALIDARG;
        if (!pNondeletedSnapshotID || !tt_mem_writable(pNondeletedSnapshotID, sizeof(GUID))) return E_INVALIDARG;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(plDeletedSnapshots), 0u) ||
            !tt_poke_zero(pNondeletedSnapshotID, sizeof(GUID)))
            return E_INVALIDARG;
        LONG deleted = 0;
        {
            tt::SysvScopedLock lk(mu_);
            size_t before = snapshots_.size();
            snapshots_.erase(std::remove_if(snapshots_.begin(), snapshots_.end(), [&](const VssSnapEntry &e) {
                return (eSourceObjectType == 3 /* VSS_OBJECT_SNAPSHOT */ && tt_guid_eq(e.id, SourceObjectId)) ||
                       (eSourceObjectType == 2 /* VSS_OBJECT_SNAPSHOT_SET */ && tt_guid_eq(e.set_id, SourceObjectId));
            }), snapshots_.end());
            deleted = (LONG)(before - snapshots_.size());
        }
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(plDeletedSnapshots), static_cast<uint32_t>(deleted)))
            return E_INVALIDARG;
        return deleted > 0 ? S_OK : VSS_E_OBJECT_NOT_FOUND_;
    }
    HRESULT WINAPI ImportSnapshots(void **ppAsync) override { return ppAsync ? vss_make_async(ppAsync) : E_INVALIDARG; }
    HRESULT WINAPI BreakSnapshotSet(GUID SnapshotSetId) override
    {
        tt::SysvScopedLock lk(mu_);
        size_t before = snapshots_.size();
        snapshots_.erase(std::remove_if(snapshots_.begin(), snapshots_.end(),
            [&](const VssSnapEntry &e) { return tt_guid_eq(e.set_id, SnapshotSetId); }), snapshots_.end());
        return snapshots_.size() < before ? S_OK : VSS_E_OBJECT_NOT_FOUND_;
    }
    HRESULT WINAPI GetSnapshotProperties(GUID SnapshotId, void *pProp) override
    {
        if (!pProp || !tt_mem_writable(pProp, sizeof(VSS_SNAPSHOT_PROP_))) return E_INVALIDARG;
        VssSnapEntry found{};
        LONG set_cnt = 0;
        bool ok = false;
        {
            tt::SysvScopedLock lk(mu_);
            for (const auto &s : snapshots_) {
                if (tt_guid_eq(s.id, SnapshotId)) {
                    if (!try_copy_vss_snap(s, found)) return E_OUTOFMEMORY;
                    ok = true;
                    break;
                }
            }
            if (ok) {
                for (const auto &s : snapshots_) {
                    if (tt_guid_eq(s.set_id, found.set_id)) ++set_cnt;
                }
            }
        }
        if (!ok) return VSS_E_OBJECT_NOT_FOUND_;
        VSS_SNAPSHOT_PROP_ prop{};
        HRESULT fhr = vss_fill_snap_prop(found, set_cnt, &prop);
        if (fhr < 0) return fhr;
        if (!tt_probe_poke_copy(pProp, &prop, sizeof(prop))) {
            vss_free_snap_prop_fields(&prop);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI Query(GUID QueriedObjectId, int eQueriedObjectType, int eReturnedObjectsType, void **ppEnum) override
    {
        if (!tt::com_clear(ppEnum)) return E_INVALIDARG;
        if (eReturnedObjectsType != 3 /* VSS_OBJECT_SNAPSHOT */) return S_FALSE;
        std::vector<VssSnapEntry> matched;
        {
            tt::SysvScopedLock lk(mu_);
            for (const auto &s : snapshots_) {
                bool hit = (eQueriedObjectType == 1 /* VSS_OBJECT_NONE */ && vss_guid_is_null(QueriedObjectId)) ||
                           (eQueriedObjectType == 2 && tt_guid_eq(s.set_id, QueriedObjectId)) ||
                           (eQueriedObjectType == 3 && tt_guid_eq(s.id, QueriedObjectId));
                if (hit) {
                    VssSnapEntry copy{};
                    if (!try_copy_vss_snap(s, copy) || !tt::try_vec_grow(matched, matched.size() + 1u))
                        return E_OUTOFMEMORY;
                    matched.push_back(std::move(copy));
                }
            }
        }
        if (matched.empty()) return S_FALSE;
        auto *en = new (std::nothrow) VssEnumObjectImpl(std::move(matched));
        if (!en) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(ppEnum, static_cast<IVssEnumObject_ *>(en))) {
            en->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI IsVolumeSupported(GUID, WCHAR *vol, BOOL *pb) override
    {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pb), 0u)) return E_INVALIDARG;
        std::u16string s;
        if (!copy_req_wstr(vol, s)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI DisableWriterClasses(const GUID *, UINT) override { return S_OK; }
    HRESULT WINAPI EnableWriterClasses(const GUID *, UINT) override { return S_OK; }
    HRESULT WINAPI DisableWriterInstances(const GUID *, UINT) override { return S_OK; }
    HRESULT WINAPI ExposeSnapshot(GUID SnapshotId, WCHAR *wszPathFromRoot, LONG lAttributes, WCHAR *wszExpose, WCHAR **pwszExposed) override
    {
        if (!tt::com_clear(pwszExposed)) return E_INVALIDARG;
        std::u16string path_root, exp_name;
        if (!copy_opt_wstr(wszPathFromRoot, path_root) || !copy_opt_wstr(wszExpose, exp_name)) return E_INVALIDARG;
        if (exp_name.empty()) exp_name = u"Z:\\";
        std::u16string exp_store;
        if (!tt::try_str_reserve(exp_store, exp_name.size())) return E_OUTOFMEMORY;
        exp_store = exp_name;
        {
            tt::SysvScopedLock lk(mu_);
            bool found = false;
            for (auto &s : snapshots_) {
                if (tt_guid_eq(s.id, SnapshotId)) {
                    s.exposed_name = std::move(exp_store);
                    s.exposed_path = std::move(path_root);
                    s.attrs |= lAttributes;
                    found = true;
                    break;
                }
            }
            if (!found) return VSS_E_OBJECT_NOT_FOUND_;
        }
        WCHAR *dup = tt_co_wcsdup_alloc(reinterpret_cast<const WCHAR *>(exp_name.c_str()));
        if (!dup) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pwszExposed), dup)) {
            tt_CoTaskMemFree(dup);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI RevertToSnapshot(GUID SnapshotId, BOOL) override
    {
        tt::ScopedLock lk(mu_);
        for (const auto &s : snapshots_) {
            if (tt_guid_eq(s.id, SnapshotId)) return S_OK;
        }
        return VSS_E_OBJECT_NOT_FOUND_;
    }
    HRESULT WINAPI QueryRevertStatus(WCHAR *pwszVolume, void **ppAsync) override
    {
        if (!tt::com_clear(ppAsync)) return E_INVALIDARG;
        std::u16string vol;
        if (!copy_req_wstr(pwszVolume, vol)) return E_INVALIDARG;
        return vss_make_async(ppAsync);
    }

private:
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    bool backup_init_ = false;
    bool restore_init_ = false;
    bool select_components_ = false;
    bool bootable_ = false;
    bool partial_ = false;
    int backup_type_ = 0;
    int restore_type_ = 0;
    LONG context_ = 0;
    std::u16string loaded_xml_;
    std::vector<CompEntry> components_;
    GUID cur_snap_set_id_{};
    bool has_snap_set_ = false;
    unsigned snap_seq_ = 0;
    std::vector<VssSnapEntry> snapshots_;
};

class VssSnapshotSetDescImpl final : public tt::Com<VssSnapshotSetDescImpl, IVssSnapshotSetDescription_> {
public:
    VssSnapshotSetDescImpl(GUID id, LONG ctx, std::u16string xml) : id_(id), ctx_(ctx), xml_(std::move(xml)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { return qi(iid, out, { &IID_IVssSnapshotSetDescription_ }); }
    HRESULT WINAPI GetSnapshotSetId(GUID *pid) override
    {
        if (!pid || !tt_probe_poke_copy(pid, &id_, sizeof(GUID))) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI GetDescription(const WCHAR **pwsz) override
    {
        static const WCHAR kEmpty[1] = { 0 };
        if (!pwsz || !tt::com_poke_ptr_ms(reinterpret_cast<void **>(const_cast<WCHAR **>(pwsz)), const_cast<WCHAR *>(kEmpty)))
            return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI GetContext(LONG *pl) override
    {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pl), static_cast<uint32_t>(ctx_))) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI GetSnapshotCount(UINT *pc) override
    {
        if (!pc || !tt_mem_writable(pc, sizeof(UINT))) return E_INVALIDARG;
        UINT n = 0;
        {
            tt::SysvScopedLock lk(mu_);
            n = (UINT)snaps_.size();
        }
        if (!tt::com_poke_u32_ms(pc, n)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI GetSnapshotDescription(UINT i, void **pp) override
    {
        if (!tt::com_clear(pp)) return E_INVALIDARG;
        tt::ScopedLock lk(mu_);
        if (i >= snaps_.size()) return E_INVALIDARG;
        return VSS_E_OBJECT_NOT_FOUND_;
    }
    HRESULT WINAPI AddSnapshotDescription(GUID idSnap, GUID idProv) override
    {
        tt::SysvScopedLock lk(mu_);
        if (!tt::try_vec_grow(snaps_, snaps_.size() + 1u)) return E_OUTOFMEMORY;
        snaps_.push_back({ idSnap, idProv });
        return S_OK;
    }
    HRESULT WINAPI DeleteSnapshotDescription(GUID idSnap) override
    {
        tt::ScopedLock lk(mu_);
        size_t before = snaps_.size();
        snaps_.erase(std::remove_if(snaps_.begin(), snaps_.end(),
            [&](const std::pair<GUID, GUID> &p) { return tt_guid_eq(p.first, idSnap); }), snaps_.end());
        return snaps_.size() < before ? S_OK : VSS_E_OBJECT_NOT_FOUND_;
    }
    HRESULT WINAPI SaveAsXML(WCHAR **pbstrXML) override
    {
        if (!tt::com_clear(pbstrXML)) return E_INVALIDARG;
        std::u16string out;
        GUID id_copy{};
        {
            tt::SysvScopedLock lk(mu_);
            id_copy = id_;
            if (!xml_.empty()) {
                if (!tt::try_str_reserve(out, xml_.size())) return E_OUTOFMEMORY;
                out = xml_;
            }
        }
        if (out.empty()) out = u"<SNAPSHOT_SET snapshotSetId=\"" + tt_guid_format_w(id_copy, false, true) + u"\"/>";
        WCHAR *b = vss_alloc_bstr(out);
        if (!b) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pbstrXML), b)) {
            tt_SysFreeString(b);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI GetOriginalSnapshotCount(LONG *pc) override
    {
        if (!pc || !tt_mem_writable(pc, sizeof(LONG))) return E_INVALIDARG;
        LONG c = 0;
        {
            tt::SysvScopedLock lk(mu_);
            c = orig_count_;
        }
        if (!tt_probe_poke_copy(pc, &c, sizeof(c))) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI SetOriginalSnapshotCount(LONG c) override
    {
        tt::ScopedLock lk(mu_);
        orig_count_ = c;
        return S_OK;
    }
    HRESULT WINAPI GetAttributes(LONG *pl) override
    {
        if (!pl || !tt_mem_writable(pl, sizeof(LONG))) return E_INVALIDARG;
        LONG a = 0;
        {
            tt::SysvScopedLock lk(mu_);
            a = attrs_;
        }
        if (!tt_probe_poke_copy(pl, &a, sizeof(a))) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI SetAttributes(LONG a) override
    {
        tt::ScopedLock lk(mu_);
        attrs_ = a;
        return S_OK;
    }
private:
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    GUID id_{};
    LONG ctx_ = 0;
    LONG orig_count_ = 0;
    LONG attrs_ = 0;
    std::u16string xml_;
    std::vector<std::pair<GUID, GUID>> snaps_;
};

class VssExamineWriterMetadataImpl final : public tt::Com<VssExamineWriterMetadataImpl, IVssExamineWriterMetadata_> {
public:
    explicit VssExamineWriterMetadataImpl(std::u16string xml) : xml_(std::move(xml)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { return qi(iid, out, { &IID_IVssExamineWriterMetadata_ }); }
    HRESULT WINAPI GetIdentity(GUID *pidInstance, GUID *pidWriter, WCHAR **pbstrWriterName, int *pUsage, int *pSource) override
    {
        if (!pidInstance || !tt_mem_writable(pidInstance, sizeof(GUID))) return E_INVALIDARG;
        if (!pidWriter || !tt_mem_writable(pidWriter, sizeof(GUID))) return E_INVALIDARG;
        if (!pUsage || !tt_mem_writable(pUsage, sizeof(int))) return E_INVALIDARG;
        if (!pSource || !tt_mem_writable(pSource, sizeof(int))) return E_INVALIDARG;
        if (!zero_out(pbstrWriterName)) return E_INVALIDARG;
        WCHAR *b = vss_alloc_bstr(name_);
        if (!b) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(pidInstance, &inst_id_, sizeof(GUID)) ||
            !tt_probe_poke_copy(pidWriter, &writer_id_, sizeof(GUID)) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pUsage), static_cast<uint32_t>(usage_)) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pSource), static_cast<uint32_t>(source_)) ||
            !tt::com_poke_ptr_ms(reinterpret_cast<void **>(pbstrWriterName), b)) {
            tt_SysFreeString(b);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI GetFileCounts(UINT *pcInc, UINT *pcExc, UINT *pcComp) override
    {
        if (!pcInc || !tt_mem_writable(pcInc, sizeof(UINT))) return E_INVALIDARG;
        if (!pcExc || !tt_mem_writable(pcExc, sizeof(UINT))) return E_INVALIDARG;
        if (!pcComp || !tt_mem_writable(pcComp, sizeof(UINT))) return E_INVALIDARG;
        if (!tt::com_poke_u32_ms(pcInc, 0u) || !tt::com_poke_u32_ms(pcExc, 0u) || !tt::com_poke_u32_ms(pcComp, 0u))
            return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI GetIncludeFile(UINT, void **pp) override { if (pp) (void)tt::com_clear(pp); return E_INVALIDARG; }
    HRESULT WINAPI GetExcludeFile(UINT, void **pp) override { if (pp) (void)tt::com_clear(pp); return E_INVALIDARG; }
    HRESULT WINAPI GetComponent(UINT, void **pp) override { if (pp) (void)tt::com_clear(pp); return E_INVALIDARG; }
    HRESULT WINAPI GetRestoreMethod(int *pMethod, WCHAR **pbstrSvc, WCHAR **pbstrProc, int *pWr, BOOLEAN *pbReb, UINT *pcMap) override
    {
        if (!pMethod || !tt_mem_writable(pMethod, sizeof(int))) return E_INVALIDARG;
        if (!pWr || !tt_mem_writable(pWr, sizeof(int))) return E_INVALIDARG;
        if (!pbReb || !tt_mem_writable(pbReb, sizeof(BOOLEAN))) return E_INVALIDARG;
        if (!pcMap || !tt_mem_writable(pcMap, sizeof(UINT))) return E_INVALIDARG;
        if (!pbstrSvc || !tt_mem_writable(pbstrSvc, sizeof(*pbstrSvc)) ||
            !pbstrProc || !tt_mem_writable(pbstrProc, sizeof(*pbstrProc)))
            return E_INVALIDARG;
        if (!zero_out(pbstrSvc) || !zero_out(pbstrProc) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pMethod), 1u /* VSS_RME_RESTORE_IF_NOT_THERE */) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pWr), 1u /* VSS_WRE_NEVER */) ||
            !tt_poke_zero(pbReb, sizeof(BOOLEAN)) ||
            !tt::com_poke_u32_ms(pcMap, 0u))
            return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI GetAlternateLocationMapping(UINT, void **pp) override { if (pp) (void)tt::com_clear(pp); return E_INVALIDARG; }
    HRESULT WINAPI GetBackupSchema(DWORD *pdw) override
    {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pdw), 0u)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI GetDocument(void **pDoc) override
    {
        if (!tt::com_clear(pDoc)) return E_INVALIDARG;
        return S_FALSE;
    }
    HRESULT WINAPI SaveAsXML(WCHAR **pbstrXML) override
    {
        if (!tt::com_clear(pbstrXML)) return E_INVALIDARG;
        std::u16string copy;
        {
            tt::SysvScopedLock lk(mu_);
            if (!tt::try_str_reserve(copy, xml_.size())) return E_OUTOFMEMORY;
            copy = xml_;
        }
        WCHAR *b = vss_alloc_bstr(copy);
        if (!b) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pbstrXML), b)) {
            tt_SysFreeString(b);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI LoadFromXML(WCHAR *bstrXML) override
    {
        std::u16string s;
        if (!bstrXML || !tt_peek_guest_wstr(bstrXML, s)) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        xml_ = std::move(s);
        return S_OK;
    }
private:
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    GUID inst_id_{};
    GUID writer_id_{};
    std::u16string name_;
    int usage_ = 0;
    int source_ = 0;
    std::u16string xml_;
};

class VssExpressWriterImpl final : public tt::Com<VssExpressWriterImpl, IVssExpressWriter_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { return qi(iid, out, { &IID_IVssExpressWriter_ }); }
    HRESULT WINAPI CreateMetadata(GUID writerId, const WCHAR *writerName, int, DWORD, DWORD, DWORD, void **ppMetadata) override
    {
        if (!tt::com_clear(ppMetadata)) return E_INVALIDARG;
        std::u16string name;
        if (!writerName || !tt_peek_guest_wstr(writerName, name) || name.empty()) return E_INVALIDARG;
        std::u16string xml = u"<WRITER_METADATA writerId=\"" + tt_guid_format_w(writerId, false, true) + u"\" name=\"" + name + u"\"/>";
        auto *m = new (std::nothrow) VssExamineWriterMetadataImpl(std::move(xml));
        if (!m) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(ppMetadata, static_cast<IVssExamineWriterMetadata_ *>(m))) {
            m->Release();
            return E_INVALIDARG;
        }
        { tt::SysvScopedLock lk(mu_); writer_id_ = writerId; }
        return S_OK;
    }
    HRESULT WINAPI LoadMetadata(const WCHAR *metadata, DWORD) override
    {
        std::u16string s;
        if (!metadata || !tt_peek_guest_wstr(metadata, s) || s.empty()) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        meta_xml_ = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI Register() override
    {
        tt::ScopedLock lk(mu_);
        registered_ = true;
        return S_OK;
    }
    HRESULT WINAPI Unregister(GUID writerId) override
    {
        tt::ScopedLock lk(mu_);
        if (registered_ && tt_guid_eq(writer_id_, writerId)) registered_ = false;
        return S_OK;
    }
private:
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    GUID writer_id_{};
    std::u16string meta_xml_;
    bool registered_ = false;
};

class VssInternalWriterImpl final : public tt::Com<VssInternalWriterImpl, tt::IUnknown> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { return qi(iid, out, {}); }
};

struct VssGuestVols {
    const WCHAR **ptrs = nullptr;
    UINT count = 0;
    VssGuestVols() = default;
    ~VssGuestVols() { clear(); }
    VssGuestVols(const VssGuestVols &) = delete;
    VssGuestVols &operator=(const VssGuestVols &) = delete;
    VssGuestVols(VssGuestVols &&o) noexcept : ptrs(o.ptrs), count(o.count) { o.ptrs = nullptr; o.count = 0; }
    VssGuestVols &operator=(VssGuestVols &&o) noexcept {
        if (this != &o) { clear(); ptrs = o.ptrs; count = o.count; o.ptrs = nullptr; o.count = 0; }
        return *this;
    }
    void clear() {
        if (ptrs) {
            for (UINT i = 0; i < count; i++) tt_heap_free(const_cast<WCHAR *>(ptrs[i]));
            tt_heap_free(ptrs);
            ptrs = nullptr;
        }
        count = 0;
    }
};

struct VssWriterState {
    GUID id = {};
    std::u16string name;
    DWORD usage = 0;
    DWORD source = 0;
    DWORD level = 0;
    LONG context = 0; /* VSS_CTX_BACKUP */
    int backup_type = 0; /* VSS_BT_UNDEFINED */
    int restore_type = 0; /* VSS_RTYPE_UNDEFINED */
    bool components_selected = false;
    bool bootable_system_state = false;
    bool partial_file_support = false;
    bool aborted = false;
    DWORD last_event = 0;
    GUID snapshot_set_id = {};
    std::vector<GUID> alt_writers;
    std::vector<std::u16string> volumes;
    VssGuestVols volume_ptrs;
    HRESULT last_failure = S_OK;
    bool initialized = false;
    bool subscribed = false;
};

pthread_mutex_t g_vss_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<void *, VssWriterState> g_vss_writers;

static VSS_THISCALL void vss_writer_dtor(void *self);
static pthread_mutex_t g_vss_vtbl_lock = PTHREAD_MUTEX_INITIALIZER;
static void *const *g_vss_writer_vtbl_guest = nullptr;

/* Lazily build a <2 GiB read-only vtable backed by vssapi's in-image PE export thunk for
 * CVssWriter::~CVssWriter (never leaks host ELF .rodata/.text >= 2 GiB on non-LAA i386). */
static void *const *vss_writer_guest_vtable()
{
    if (void *const *v = __atomic_load_n(&g_vss_writer_vtbl_guest, __ATOMIC_ACQUIRE))
        return v;
    void *dtor = nullptr;
    tt_module *m = tt::with_module_by_name("vssapi", [](tt_module *mod) { return mod && mod->builtin ? mod : nullptr; });
    if (m) dtor = tt_get_proc_address(m, TT_64 ? "??1CVssWriter@@UEAA@XZ" : "??1CVssWriter@@UAE@XZ", 0);
    if (!dtor) dtor = const_cast<void *>(tt_image_proc(reinterpret_cast<const void *>(vss_writer_dtor)));
#if !TT_64
    if (!dtor || (uintptr_t)dtor > tt_probe_user_max()) return nullptr;
#endif
    tt::SysvScopedLock lk(g_vss_vtbl_lock);
    if (void *const *v = __atomic_load_n(&g_vss_writer_vtbl_guest, __ATOMIC_RELAXED))
        return v;
    void *page = tt_vm_mmap_user(4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    void **vtbl = nullptr;
    bool is_mmap = false;
    if (page && page != MAP_FAILED) {
        vtbl = static_cast<void **>(page);
        is_mmap = true;
    } else {
        vtbl = static_cast<void **>(tt_heap_alloc(2 * sizeof(void *), false));
    }
    if (!vtbl) return nullptr;
    vtbl[0] = dtor;
    vtbl[1] = nullptr;
    if (is_mmap) mprotect(page, 4096, PROT_READ);
    __atomic_store_n(&g_vss_writer_vtbl_guest, vtbl, __ATOMIC_RELEASE);
    return vtbl;
}

static VSS_THISCALL void *vss_writer_ctor(void *self)
{
    if (self) {
        if (tt_mem_writable(self, sizeof(void *))) {
            void *const *vtbl = vss_writer_guest_vtable();
            (void)tt_probe_poke_copy(self, &vtbl, sizeof(vtbl));
        }
        tt::SysvScopedLock lk(g_vss_lock);
        auto it = g_vss_writers.find(self);
        if (it != g_vss_writers.end()) {
            it->second = VssWriterState{};
        } else if (tt::try_alloc_probe(sizeof(decltype(g_vss_writers)::value_type) + sizeof(void *) * 4u + 64u)) {
            g_vss_writers.emplace(self, VssWriterState{});
        }
    }
    return self;
}

static VSS_THISCALL void vss_writer_dtor(void *self)
{
    if (self) {
        tt::SysvScopedLock lk(g_vss_lock);
        g_vss_writers.erase(self);
    }
}

/* MSVC mangles CVssWriter/CVssJetWriter methods as @@QAG/@@UAG/@@IAG/@@IBG (STDMETHODCALLTYPE = __stdcall on i386) */
static WINAPI HRESULT vss_writer_initialize(void *self, GUID idWriter, const WCHAR *wszWriterName,
                                            DWORD ut, DWORD st, DWORD nLevel, DWORD dwTimeoutFreeze,
                                            DWORD aws, DWORD bIOThrottlingOnly, const WCHAR *wszWriterInstanceName)
{
    (void)dwTimeoutFreeze; (void)aws; (void)bIOThrottlingOnly; (void)wszWriterInstanceName;
    std::u16string name;
    if (!self || !wszWriterName || !tt_peek_guest_wstr(wszWriterName, name)) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(self);
    if (it == g_vss_writers.end()) {
        if (!tt::try_alloc_probe(sizeof(decltype(g_vss_writers)::value_type) + sizeof(void *) * 4u + 64u))
            return E_OUTOFMEMORY;
        it = g_vss_writers.emplace(self, VssWriterState{}).first;
    }
    auto &w = it->second;
    w.id = idWriter;
    w.name = std::move(name);
    w.usage = ut;
    w.source = st;
    w.level = nLevel;
    w.initialized = true;
    return S_OK;
}

static WINAPI HRESULT vss_jet_writer_initialize(void *self, GUID idWriter, const WCHAR *wszWriterName,
                                                bool bSystemService, bool bBootableSystemState,
                                                const WCHAR *wszFilesToInclude, const WCHAR *wszFilesToExclude,
                                                DWORD dwFlags)
{
    (void)bSystemService; (void)wszFilesToInclude; (void)wszFilesToExclude; (void)dwFlags;
    std::u16string name;
    if (!self || !wszWriterName || !tt_peek_guest_wstr(wszWriterName, name)) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(self);
    if (it == g_vss_writers.end()) {
        if (!tt::try_alloc_probe(sizeof(decltype(g_vss_writers)::value_type) + sizeof(void *) * 4u + 64u))
            return E_OUTOFMEMORY;
        it = g_vss_writers.emplace(self, VssWriterState{}).first;
    }
    auto &w = it->second;
    w.id = idWriter;
    w.name = std::move(name);
    w.bootable_system_state = bBootableSystemState;
    w.initialized = true;
    return S_OK;
}

static WINAPI void vss_jet_writer_uninitialize(void *self)
{
    if (!self) return;
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(self);
    if (it != g_vss_writers.end()) {
        it->second.initialized = false;
        it->second.subscribed = false;
    }
}

static WINAPI HRESULT vss_writer_subscribe(void *self, DWORD dwEventFlags)
{
    (void)dwEventFlags;
    if (!self) return E_INVALIDARG;
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(self);
    if (it == g_vss_writers.end() || !it->second.initialized) return E_FAIL;
    it->second.subscribed = true;
    return S_OK;
}

static WINAPI HRESULT vss_writer_unsubscribe(void *self)
{
    if (!self) return E_INVALIDARG;
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(self);
    if (it != g_vss_writers.end()) it->second.subscribed = false;
    return S_OK;
}

static WINAPI bool vss_writer_are_components_selected(const void *self)
{
    if (!self) return false;
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(const_cast<void *>(self));
    return (it != g_vss_writers.end()) && it->second.components_selected;
}
static WINAPI bool vss_writer_is_bootable_system_state(const void *self)
{
    if (!self) return false;
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(const_cast<void *>(self));
    return (it != g_vss_writers.end()) && it->second.bootable_system_state;
}
static WINAPI bool vss_writer_is_partial_file_support(const void *self)
{
    if (!self) return false;
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(const_cast<void *>(self));
    return (it != g_vss_writers.end()) && it->second.partial_file_support;
}
static WINAPI int vss_writer_get_backup_type(const void *self)
{
    if (!self) return 0;
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(const_cast<void *>(self));
    return (it != g_vss_writers.end()) ? it->second.backup_type : 0;
}
static WINAPI int vss_writer_get_restore_type(const void *self)
{
    if (!self) return 0;
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(const_cast<void *>(self));
    return (it != g_vss_writers.end()) ? it->second.restore_type : 0;
}
static WINAPI LONG vss_writer_get_context(const void *self)
{
    if (!self) return 0;
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(const_cast<void *>(self));
    return (it != g_vss_writers.end()) ? it->second.context : 0;
}
static WINAPI int vss_writer_get_current_level(const void *self)
{
    if (!self) return 0;
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(const_cast<void *>(self));
    return (it != g_vss_writers.end()) ? (int)it->second.level : 0;
}
/* MSVC member function returning 16B GUID by value: (this, GUID *sret) -> sret on both x64 & i386 */
static WINAPI TT_NOSP GUID *vss_writer_get_snapshot_set_id(const void *self, GUID *sret)
{
    if (sret && tt_mem_writable(sret, sizeof(GUID))) {
        GUID id = {};
        if (self) {
            tt::ScopedLock lk(g_vss_lock);
            auto it = g_vss_writers.find(const_cast<void *>(self));
            if (it != g_vss_writers.end()) id = it->second.snapshot_set_id;
        }
        (void)tt_probe_poke_copy(sret, &id, sizeof(id));
    }
    return sret;
}
static WINAPI const WCHAR *const *vss_writer_get_vol_array(const void *self)
{
    if (!self) return nullptr;
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(const_cast<void *>(self));
    if (it == g_vss_writers.end() || !it->second.volume_ptrs.count) return nullptr;
    return it->second.volume_ptrs.ptrs;
}
static WINAPI UINT vss_writer_get_vol_count(const void *self)
{
    if (!self) return 0;
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(const_cast<void *>(self));
    return (it != g_vss_writers.end()) ? it->second.volume_ptrs.count : 0u;
}
static WINAPI HRESULT vss_writer_get_snap_dev_name(const void *self, const WCHAR *orig, const WCHAR **snap)
{
    if (!self || !orig || !snap || !tt_mem_writable(snap, sizeof(*snap))) return E_INVALIDARG;
    size_t olen = 0;
    if (!tt_peek_len(orig, &olen) || olen == 0) return E_INVALIDARG;
    if (!snap || !tt::com_clear(const_cast<WCHAR **>(snap))) return E_INVALIDARG;
    return S_FALSE;
}
static WINAPI HRESULT vss_writer_install_alt(void *self, GUID idWriter, GUID idPersistentId)
{
    static const GUID zero_guid = {};
    if (!self || !memcmp(&idWriter, &zero_guid, sizeof(GUID)) || !memcmp(&idPersistentId, &zero_guid, sizeof(GUID)))
        return E_INVALIDARG;
    tt::SysvScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(self);
    if (it == g_vss_writers.end() || !it->second.initialized) return (HRESULT)0x80042301u /* VSS_E_BAD_STATE */;
    if (!tt::try_vec_grow(it->second.alt_writers, it->second.alt_writers.size() + 1u))
        return E_OUTOFMEMORY;
    it->second.alt_writers.push_back(idPersistentId);
    return S_OK;
}
static WINAPI bool vss_writer_is_path_affected(const void *self, const WCHAR *path)
{
    std::u16string pcopy;
    if (!self || !path || !tt_peek_guest_wstr(path, pcopy) || pcopy.empty()) return false;
    const size_t plen = pcopy.size();
    tt::SysvScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(const_cast<void *>(self));
    if (it == g_vss_writers.end()) return false;
    for (const auto &v : it->second.volumes) {
        if (v.empty() || plen < v.size()) continue;
        bool match = true;
        for (size_t i = 0; i < v.size(); i++) {
            WCHAR a = (WCHAR)pcopy[i], b = (WCHAR)v[i];
            if (a < 128 && b < 128) {
                if (tt_ascii_tolower((uint32_t)a) != tt_ascii_tolower((uint32_t)b)) { match = false; break; }
            } else if (a != b) { match = false; break; }
        }
        if (match) return true;
    }
    return false;
}
static WINAPI void vss_writer_on_abort_event(void *self)
{
    if (!self) return;
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(self);
    if (it != g_vss_writers.end()) {
        it->second.aborted = true;
        it->second.last_event = 1;
    }
}
static WINAPI bool vss_writer_on_io_vol(void *self, WCHAR *vol, GUID g1, GUID g2)
{
    (void)g1; (void)g2;
    if (!self) return false;
    if (vol) {
        size_t len = 0;
        if (!tt_peek_len(vol, &len)) return false;
    }
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(self);
    if (it != g_vss_writers.end()) it->second.last_event = 2;
    return true;
}
static WINAPI bool vss_writer_on_comp(void *self, void *comp)
{
    if (!self) return false;
    if (comp && !tt_mem_readable(comp, sizeof(void *))) return false;
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(self);
    if (it != g_vss_writers.end()) it->second.last_event = 3;
    return true;
}
static WINAPI bool vss_writer_on_comp_bool(void *self, void *comp, bool ok)
{
    if (!self) return false;
    if (comp && !tt_mem_readable(comp, sizeof(void *))) return false;
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(self);
    if (it != g_vss_writers.end()) {
        it->second.last_event = 4;
        if (!ok) it->second.aborted = true;
    }
    return true;
}
static WINAPI bool vss_writer_on_guid(void *self, GUID g)
{
    if (!self) return false;
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(self);
    if (it != g_vss_writers.end()) {
        it->second.snapshot_set_id = g;
        it->second.last_event = 5;
    }
    return true;
}
static WINAPI bool vss_writer_on_lifecycle(void *self)
{
    if (!self) return false;
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(self);
    if (it != g_vss_writers.end()) {
        it->second.aborted = false;
        it->second.last_event = 6;
    }
    return true;
}
static WINAPI bool vss_writer_on_bool(void *self, bool ok)
{
    if (!self) return false;
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(self);
    if (it != g_vss_writers.end()) {
        it->second.last_event = 7;
        if (!ok) it->second.aborted = true;
    }
    return true;
}
static WINAPI HRESULT vss_writer_set_failure(void *self, HRESULT hr)
{
    if (!self) return E_INVALIDARG;
    tt::ScopedLock lk(g_vss_lock);
    auto it = g_vss_writers.find(self);
    if (it != g_vss_writers.end()) it->second.last_failure = hr;
    return S_OK;
}

static WINAPI HRESULT vss_create_snapshot_set_desc(GUID id, LONG ctx, void **ppDesc)
{
    if (!tt::com_clear(ppDesc)) return E_POINTER;
    auto *d = new (std::nothrow) VssSnapshotSetDescImpl(id, ctx, {});
    return tt::com_publish_owned(ppDesc, static_cast<IVssSnapshotSetDescription_ *>(d), d);
}

static WINAPI HRESULT vss_load_snapshot_set_desc(const WCHAR *wszXML, void **ppDesc, GUID id)
{
    if (!tt::com_clear(ppDesc)) return E_POINTER;
    std::u16string xml;
    if (!wszXML || !tt_peek_guest_wstr(wszXML, xml) || xml.empty()) return E_INVALIDARG;
    auto *d = new (std::nothrow) VssSnapshotSetDescImpl(id, 0, std::move(xml));
    return tt::com_publish_owned(ppDesc, static_cast<IVssSnapshotSetDescription_ *>(d), d);
}

} /* anonymous namespace */

static WINAPI HRESULT tt_CreateVssBackupComponentsInternal(void **ppBackup)
{
    if (!ppBackup || !tt::com_clear(ppBackup)) return E_POINTER;
    auto *obj = new (std::nothrow) VssBackupComponentsImpl();
    return tt::com_publish_owned(ppBackup, static_cast<IVssBackupComponents_ *>(obj), obj);
}

static WINAPI HRESULT tt_CreateVssExamineWriterMetadataInternal(WCHAR *bstrXML, void **ppMetadata)
{
    if (!zero_out(ppMetadata)) return E_POINTER;
    std::u16string xml;
    if (!bstrXML || !tt_peek_guest_wstr(bstrXML, xml) || xml.empty()) return E_INVALIDARG;
    auto *m = new (std::nothrow) VssExamineWriterMetadataImpl(std::move(xml));
    return tt::com_publish_owned(ppMetadata, static_cast<IVssExamineWriterMetadata_ *>(m), m);
}

static WINAPI HRESULT tt_CreateVssExpressWriterInternal(void **ppWriter)
{
    if (!ppWriter || !tt::com_clear(ppWriter)) return E_POINTER;
    auto *w = new (std::nothrow) VssExpressWriterImpl();
    return tt::com_publish_owned(ppWriter, static_cast<IVssExpressWriter_ *>(w), w);
}

static WINAPI HRESULT tt_CreateWriter(void *a1, void **ppWriter)
{
    (void)a1;
    if (!ppWriter || !tt::com_clear(ppWriter)) return E_POINTER;
    auto *w = new (std::nothrow) VssInternalWriterImpl();
    return tt::com_publish_owned(ppWriter, static_cast<tt::IUnknown *>(w), w);
}

static WINAPI HRESULT tt_CreateWriterEx(void *a1, void **ppWriter)
{
    return tt_CreateWriter(a1, ppWriter);
}

static WINAPI HRESULT tt_GetProviderMgmtInterfaceInternal(GUID ProviderId, GUID InterfaceId, void **ppItf)
{
    (void)ProviderId; (void)InterfaceId;
    if (!tt::com_clear(ppItf)) return E_POINTER;
    return (HRESULT)0x80042308u /* VSS_E_OBJECT_NOT_FOUND */;
}

static WINAPI HRESULT tt_GetProviderMgmtInterface(GUID ProviderId, GUID InterfaceId, void **ppItf)
{
    return tt_GetProviderMgmtInterfaceInternal(ProviderId, InterfaceId, ppItf);
}

static WINAPI HRESULT tt_IsVolumeSnapshottedInternal(WCHAR *pwszVolumeName, BOOL *pbSnapshotsPresent, LONG *plSnapshotCapability)
{
    uint16_t ch = 0;
    if (!pwszVolumeName || !tt_peek_u16(pwszVolumeName, &ch) || !ch)
        return E_INVALIDARG;
    if (!pbSnapshotsPresent || !tt_mem_writable(pbSnapshotsPresent, sizeof(BOOL)))
        return E_INVALIDARG;
    if (!plSnapshotCapability || !tt_mem_writable(plSnapshotCapability, sizeof(LONG)))
        return E_INVALIDARG;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pbSnapshotsPresent), 0u) ||
        !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(plSnapshotCapability), 0u))
        return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_IsVolumeSnapshotted(WCHAR *pwszVolumeName, BOOL *pbSnapshotsPresent, LONG *plSnapshotCapability)
{
    return tt_IsVolumeSnapshottedInternal(pwszVolumeName, pbSnapshotsPresent, plSnapshotCapability);
}

static WINAPI HRESULT tt_ShouldBlockRevertInternal(const WCHAR *wszVolumeName, BOOLEAN *pbBlock)
{
    uint16_t ch = 0;
    if (!wszVolumeName || !tt_peek_u16(wszVolumeName, &ch) || !ch)
        return E_INVALIDARG;
    if (!pbBlock || !tt_poke_zero(pbBlock, sizeof(BOOLEAN)))
        return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_ShouldBlockRevert(const WCHAR *wszVolumeName, BOOLEAN *pbBlock)
{
    return tt_ShouldBlockRevertInternal(wszVolumeName, pbBlock);
}

static WINAPI TT_NOSP void tt_VssFreeSnapshotPropertiesInternal(VSS_SNAPSHOT_PROP_ *pProp)
{
    if (!pProp || !tt_mem_writable(pProp, sizeof(VSS_SNAPSHOT_PROP_))) return;
    VSS_SNAPSHOT_PROP_ snap;
    if (!tt_probe_peek_copy(&snap, pProp, sizeof(snap))) return;
    if (!tt_poke_zero(pProp, sizeof(snap))) return;
    vss_free_snap_prop_fields(&snap);
}

static WINAPI TT_NOSP void tt_VssFreeSnapshotProperties(VSS_SNAPSHOT_PROP_ *pProp)
{
    tt_VssFreeSnapshotPropertiesInternal(pProp);
}

static WINAPI HRESULT tt_vssapi_DllCanUnloadNow(void) { return S_FALSE; }

static WINAPI HRESULT tt_vssapi_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    (void)rclsid; (void)riid;
    if (!tt::com_clear(ppv)) return E_POINTER;
    return (HRESULT)0x80040111u /* CLASS_E_CLASSNOTAVAILABLE */;
}

TT_EXPORTS("vssapi", vssapi,
    TT_X(CreateVssBackupComponentsInternal),
    TT_X(CreateVssExamineWriterMetadataInternal),
    TT_X(CreateVssExpressWriterInternal),
    TT_X(CreateWriter),
    TT_X(CreateWriterEx),
    { "DllCanUnloadNow", (void *)tt_vssapi_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_vssapi_DllGetClassObject },
    TT_X(GetProviderMgmtInterface),
    TT_X(GetProviderMgmtInterfaceInternal),
    TT_X(IsVolumeSnapshotted),
    TT_X(IsVolumeSnapshottedInternal),
    TT_X(ShouldBlockRevert),
    TT_X(ShouldBlockRevertInternal),
    TT_X(VssFreeSnapshotProperties),
    TT_X(VssFreeSnapshotPropertiesInternal),
#if TT_64
    { "??0CVssJetWriter@@QEAA@XZ", (void *)vss_writer_ctor },
    { "??0CVssWriter@@QEAA@XZ", (void *)vss_writer_ctor },
    { "??1CVssJetWriter@@UEAA@XZ", (void *)vss_writer_dtor },
    { "??1CVssWriter@@UEAA@XZ", (void *)vss_writer_dtor },
    { "?AreComponentsSelected@CVssJetWriter@@IEBA_NXZ", (void *)vss_writer_are_components_selected },
    { "?AreComponentsSelected@CVssWriter@@IEBA_NXZ", (void *)vss_writer_are_components_selected },
    { "?CreateVssBackupComponents@@YAJPEAPEAVIVssBackupComponents@@@Z", (void *)tt_CreateVssBackupComponentsInternal },
    { "?CreateVssExamineWriterMetadata@@YAJPEAGPEAPEAVIVssExamineWriterMetadata@@@Z", (void *)tt_CreateVssExamineWriterMetadataInternal },
    { "?CreateVssSnapshotSetDescription@@YAJU_GUID@@JPEAPEAVIVssSnapshotSetDescription@@@Z", (void *)vss_create_snapshot_set_desc },
    { "?CreateVssSnapshotSetDescription@@YGJU_GUID@@JPAPAVIVssSnapshotSetDescription@@@Z", (void *)vss_create_snapshot_set_desc },
    { "?GetBackupType@CVssJetWriter@@IEBA?AW4_VSS_BACKUP_TYPE@@XZ", (void *)vss_writer_get_backup_type },
    { "?GetBackupType@CVssWriter@@IEBA?AW4_VSS_BACKUP_TYPE@@XZ", (void *)vss_writer_get_backup_type },
    { "?GetContext@CVssJetWriter@@IEBAJXZ", (void *)vss_writer_get_context },
    { "?GetContext@CVssWriter@@IEBAJXZ", (void *)vss_writer_get_context },
    { "?GetCurrentLevel@CVssJetWriter@@IEBA?AW4_VSS_APPLICATION_LEVEL@@XZ", (void *)vss_writer_get_current_level },
    { "?GetCurrentLevel@CVssWriter@@IEBA?AW4_VSS_APPLICATION_LEVEL@@XZ", (void *)vss_writer_get_current_level },
    { "?GetCurrentSnapshotSetId@CVssJetWriter@@IEBA?AU_GUID@@XZ", (void *)vss_writer_get_snapshot_set_id },
    { "?GetCurrentSnapshotSetId@CVssWriter@@IEBA?AU_GUID@@XZ", (void *)vss_writer_get_snapshot_set_id },
    { "?GetCurrentVolumeArray@CVssJetWriter@@IEBAPEAPEBGXZ", (void *)vss_writer_get_vol_array },
    { "?GetCurrentVolumeArray@CVssWriter@@IEBAPEAPEBGXZ", (void *)vss_writer_get_vol_array },
    { "?GetCurrentVolumeCount@CVssJetWriter@@IEBAIXZ", (void *)vss_writer_get_vol_count },
    { "?GetCurrentVolumeCount@CVssWriter@@IEBAIXZ", (void *)vss_writer_get_vol_count },
    { "?GetRestoreType@CVssJetWriter@@IEBA?AW4_VSS_RESTORE_TYPE@@XZ", (void *)vss_writer_get_restore_type },
    { "?GetRestoreType@CVssWriter@@IEBA?AW4_VSS_RESTORE_TYPE@@XZ", (void *)vss_writer_get_restore_type },
    { "?GetSnapshotDeviceName@CVssJetWriter@@IEBAJPEBGPEAPEBG@Z", (void *)vss_writer_get_snap_dev_name },
    { "?GetSnapshotDeviceName@CVssWriter@@IEBAJPEBGPEAPEBG@Z", (void *)vss_writer_get_snap_dev_name },
    { "?Initialize@CVssJetWriter@@QEAAJU_GUID@@PEBG_N211K@Z", (void *)vss_jet_writer_initialize },
    { "?Initialize@CVssWriter@@QEAAJU_GUID@@PEBGW4VSS_USAGE_TYPE@@W4VSS_SOURCE_TYPE@@W4_VSS_APPLICATION_LEVEL@@KW4VSS_ALTERNATE_WRITER_STATE@@_N1@Z", (void *)vss_writer_initialize },
    { "?InstallAlternateWriter@CVssWriter@@QEAAJU_GUID@@0@Z", (void *)vss_writer_install_alt },
    { "?IsBootableSystemStateBackedUp@CVssJetWriter@@IEBA_NXZ", (void *)vss_writer_is_bootable_system_state },
    { "?IsBootableSystemStateBackedUp@CVssWriter@@IEBA_NXZ", (void *)vss_writer_is_bootable_system_state },
    { "?IsPartialFileSupportEnabled@CVssJetWriter@@IEBA_NXZ", (void *)vss_writer_is_partial_file_support },
    { "?IsPartialFileSupportEnabled@CVssWriter@@IEBA_NXZ", (void *)vss_writer_is_partial_file_support },
    { "?IsPathAffected@CVssJetWriter@@IEBA_NPEBG@Z", (void *)vss_writer_is_path_affected },
    { "?IsPathAffected@CVssWriter@@IEBA_NPEBG@Z", (void *)vss_writer_is_path_affected },
    { "?LoadVssSnapshotSetDescription@@YAJPEBGPEAPEAVIVssSnapshotSetDescription@@U_GUID@@@Z", (void *)vss_load_snapshot_set_desc },
    { "?LoadVssSnapshotSetDescription@@YGJPBGPAPAVIVssSnapshotSetDescription@@U_GUID@@@Z", (void *)vss_load_snapshot_set_desc },
    { "?OnAbortBegin@CVssJetWriter@@UEAAXXZ", (void *)vss_writer_on_abort_event },
    { "?OnAbortEnd@CVssJetWriter@@UEAAXXZ", (void *)vss_writer_on_abort_event },
    { "?OnBackOffIOOnVolume@CVssWriter@@UEAA_NPEAGU_GUID@@1@Z", (void *)vss_writer_on_io_vol },
    { "?OnBackupComplete@CVssWriter@@UEAA_NPEAVIVssWriterComponents@@@Z", (void *)vss_writer_on_comp },
    { "?OnBackupCompleteBegin@CVssJetWriter@@UEAA_NPEAVIVssWriterComponents@@@Z", (void *)vss_writer_on_comp },
    { "?OnBackupCompleteEnd@CVssJetWriter@@UEAA_NPEAVIVssWriterComponents@@_N@Z", (void *)vss_writer_on_comp_bool },
    { "?OnBackupShutdown@CVssWriter@@UEAA_NU_GUID@@@Z", (void *)vss_writer_on_guid },
    { "?OnContinueIOOnVolume@CVssWriter@@UEAA_NPEAGU_GUID@@1@Z", (void *)vss_writer_on_io_vol },
    { "?OnFreezeBegin@CVssJetWriter@@UEAA_NXZ", (void *)vss_writer_on_lifecycle },
    { "?OnFreezeEnd@CVssJetWriter@@UEAA_N_N@Z", (void *)vss_writer_on_bool },
    { "?OnIdentify@CVssJetWriter@@UEAA_NPEAVIVssCreateWriterMetadata@@@Z", (void *)vss_writer_on_comp },
    { "?OnIdentify@CVssWriter@@UEAA_NPEAVIVssCreateWriterMetadata@@@Z", (void *)vss_writer_on_comp },
    { "?OnPostRestore@CVssWriter@@UEAA_NPEAVIVssWriterComponents@@@Z", (void *)vss_writer_on_comp },
    { "?OnPostRestoreBegin@CVssJetWriter@@UEAA_NPEAVIVssWriterComponents@@@Z", (void *)vss_writer_on_comp },
    { "?OnPostRestoreEnd@CVssJetWriter@@UEAA_NPEAVIVssWriterComponents@@_N@Z", (void *)vss_writer_on_comp_bool },
    { "?OnPostSnapshot@CVssJetWriter@@UEAA_NPEAVIVssWriterComponents@@@Z", (void *)vss_writer_on_comp },
    { "?OnPostSnapshot@CVssWriter@@UEAA_NPEAVIVssWriterComponents@@@Z", (void *)vss_writer_on_comp },
    { "?OnPreRestore@CVssWriter@@UEAA_NPEAVIVssWriterComponents@@@Z", (void *)vss_writer_on_comp },
    { "?OnPreRestoreBegin@CVssJetWriter@@UEAA_NPEAVIVssWriterComponents@@@Z", (void *)vss_writer_on_comp },
    { "?OnPreRestoreEnd@CVssJetWriter@@UEAA_NPEAVIVssWriterComponents@@_N@Z", (void *)vss_writer_on_comp_bool },
    { "?OnPrepareBackup@CVssWriter@@UEAA_NPEAVIVssWriterComponents@@@Z", (void *)vss_writer_on_comp },
    { "?OnPrepareBackupBegin@CVssJetWriter@@UEAA_NPEAVIVssWriterComponents@@@Z", (void *)vss_writer_on_comp },
    { "?OnPrepareBackupEnd@CVssJetWriter@@UEAA_NPEAVIVssWriterComponents@@_N@Z", (void *)vss_writer_on_comp_bool },
    { "?OnPrepareSnapshotBegin@CVssJetWriter@@UEAA_NXZ", (void *)vss_writer_on_lifecycle },
    { "?OnPrepareSnapshotEnd@CVssJetWriter@@UEAA_N_N@Z", (void *)vss_writer_on_bool },
    { "?OnThawBegin@CVssJetWriter@@UEAA_NXZ", (void *)vss_writer_on_lifecycle },
    { "?OnThawEnd@CVssJetWriter@@UEAA_N_N@Z", (void *)vss_writer_on_bool },
    { "?OnVSSApplicationStartup@CVssWriter@@UEAA_NXZ", (void *)vss_writer_on_lifecycle },
    { "?OnVSSShutdown@CVssWriter@@UEAA_NXZ", (void *)vss_writer_on_lifecycle },
    { "?SetWriterFailure@CVssJetWriter@@IEAAJJ@Z", (void *)vss_writer_set_failure },
    { "?SetWriterFailure@CVssWriter@@IEAAJJ@Z", (void *)vss_writer_set_failure },
    { "?Subscribe@CVssWriter@@QEAAJK@Z", (void *)vss_writer_subscribe },
    { "?Uninitialize@CVssJetWriter@@QEAAXXZ", (void *)vss_jet_writer_uninitialize },
    { "?Unsubscribe@CVssWriter@@QEAAJXZ", (void *)vss_writer_unsubscribe }
#else
    { "??0CVssJetWriter@@QAE@XZ", (void *)vss_writer_ctor },
    { "??0CVssWriter@@QAE@XZ", (void *)vss_writer_ctor },
    { "??1CVssJetWriter@@UAE@XZ", (void *)vss_writer_dtor },
    { "??1CVssWriter@@UAE@XZ", (void *)vss_writer_dtor },
    { "?AreComponentsSelected@CVssJetWriter@@IBG_NXZ", (void *)vss_writer_are_components_selected },
    { "?AreComponentsSelected@CVssWriter@@IBG_NXZ", (void *)vss_writer_are_components_selected },
    { "?CreateVssBackupComponents@@YGJPAPAVIVssBackupComponents@@@Z", (void *)tt_CreateVssBackupComponentsInternal },
    { "?CreateVssExamineWriterMetadata@@YGJPAGPAPAVIVssExamineWriterMetadata@@@Z", (void *)tt_CreateVssExamineWriterMetadataInternal },
    { "?CreateVssSnapshotSetDescription@@YGJU_GUID@@JPAPAVIVssSnapshotSetDescription@@@Z", (void *)vss_create_snapshot_set_desc },
    { "?GetBackupType@CVssJetWriter@@IBG?AW4_VSS_BACKUP_TYPE@@XZ", (void *)vss_writer_get_backup_type },
    { "?GetBackupType@CVssWriter@@IBG?AW4_VSS_BACKUP_TYPE@@XZ", (void *)vss_writer_get_backup_type },
    { "?GetContext@CVssJetWriter@@IBGJXZ", (void *)vss_writer_get_context },
    { "?GetContext@CVssWriter@@IBGJXZ", (void *)vss_writer_get_context },
    { "?GetCurrentLevel@CVssJetWriter@@IBG?AW4_VSS_APPLICATION_LEVEL@@XZ", (void *)vss_writer_get_current_level },
    { "?GetCurrentLevel@CVssWriter@@IBG?AW4_VSS_APPLICATION_LEVEL@@XZ", (void *)vss_writer_get_current_level },
    { "?GetCurrentSnapshotSetId@CVssJetWriter@@IBG?AU_GUID@@XZ", (void *)vss_writer_get_snapshot_set_id },
    { "?GetCurrentSnapshotSetId@CVssWriter@@IBG?AU_GUID@@XZ", (void *)vss_writer_get_snapshot_set_id },
    { "?GetCurrentVolumeArray@CVssJetWriter@@IBGPAPBGXZ", (void *)vss_writer_get_vol_array },
    { "?GetCurrentVolumeArray@CVssWriter@@IBGPAPBGXZ", (void *)vss_writer_get_vol_array },
    { "?GetCurrentVolumeCount@CVssJetWriter@@IBGIXZ", (void *)vss_writer_get_vol_count },
    { "?GetCurrentVolumeCount@CVssWriter@@IBGIXZ", (void *)vss_writer_get_vol_count },
    { "?GetRestoreType@CVssJetWriter@@IBG?AW4_VSS_RESTORE_TYPE@@XZ", (void *)vss_writer_get_restore_type },
    { "?GetRestoreType@CVssWriter@@IBG?AW4_VSS_RESTORE_TYPE@@XZ", (void *)vss_writer_get_restore_type },
    { "?GetSnapshotDeviceName@CVssJetWriter@@IBGJPBGPAPBG@Z", (void *)vss_writer_get_snap_dev_name },
    { "?GetSnapshotDeviceName@CVssWriter@@IBGJPBGPAPBG@Z", (void *)vss_writer_get_snap_dev_name },
    { "?Initialize@CVssJetWriter@@QAGJU_GUID@@PBG_N211K@Z", (void *)vss_jet_writer_initialize },
    { "?Initialize@CVssWriter@@QAGJU_GUID@@PBGW4VSS_USAGE_TYPE@@W4VSS_SOURCE_TYPE@@W4_VSS_APPLICATION_LEVEL@@KW4VSS_ALTERNATE_WRITER_STATE@@_N1@Z", (void *)vss_writer_initialize },
    { "?InstallAlternateWriter@CVssWriter@@QAGJU_GUID@@0@Z", (void *)vss_writer_install_alt },
    { "?IsBootableSystemStateBackedUp@CVssJetWriter@@IBG_NXZ", (void *)vss_writer_is_bootable_system_state },
    { "?IsBootableSystemStateBackedUp@CVssWriter@@IBG_NXZ", (void *)vss_writer_is_bootable_system_state },
    { "?IsPartialFileSupportEnabled@CVssJetWriter@@IBG_NXZ", (void *)vss_writer_is_partial_file_support },
    { "?IsPartialFileSupportEnabled@CVssWriter@@IBG_NXZ", (void *)vss_writer_is_partial_file_support },
    { "?IsPathAffected@CVssJetWriter@@IBG_NPBG@Z", (void *)vss_writer_is_path_affected },
    { "?IsPathAffected@CVssWriter@@IBG_NPBG@Z", (void *)vss_writer_is_path_affected },
    { "?LoadVssSnapshotSetDescription@@YGJPBGPAPAVIVssSnapshotSetDescription@@U_GUID@@@Z", (void *)vss_load_snapshot_set_desc },
    { "?OnAbortBegin@CVssJetWriter@@UAGXXZ", (void *)vss_writer_on_abort_event },
    { "?OnAbortEnd@CVssJetWriter@@UAGXXZ", (void *)vss_writer_on_abort_event },
    { "?OnBackOffIOOnVolume@CVssWriter@@UAG_NPAGU_GUID@@1@Z", (void *)vss_writer_on_io_vol },
    { "?OnBackupComplete@CVssWriter@@UAG_NPAVIVssWriterComponents@@@Z", (void *)vss_writer_on_comp },
    { "?OnBackupCompleteBegin@CVssJetWriter@@UAG_NPAVIVssWriterComponents@@@Z", (void *)vss_writer_on_comp },
    { "?OnBackupCompleteEnd@CVssJetWriter@@UAG_NPAVIVssWriterComponents@@_N@Z", (void *)vss_writer_on_comp_bool },
    { "?OnBackupShutdown@CVssWriter@@UAG_NU_GUID@@@Z", (void *)vss_writer_on_guid },
    { "?OnContinueIOOnVolume@CVssWriter@@UAG_NPAGU_GUID@@1@Z", (void *)vss_writer_on_io_vol },
    { "?OnFreezeBegin@CVssJetWriter@@UAG_NXZ", (void *)vss_writer_on_lifecycle },
    { "?OnFreezeEnd@CVssJetWriter@@UAG_N_N@Z", (void *)vss_writer_on_bool },
    { "?OnIdentify@CVssJetWriter@@UAG_NPAVIVssCreateWriterMetadata@@@Z", (void *)vss_writer_on_comp },
    { "?OnIdentify@CVssWriter@@UAG_NPAVIVssCreateWriterMetadata@@@Z", (void *)vss_writer_on_comp },
    { "?OnPostRestore@CVssWriter@@UAG_NPAVIVssWriterComponents@@@Z", (void *)vss_writer_on_comp },
    { "?OnPostRestoreBegin@CVssJetWriter@@UAG_NPAVIVssWriterComponents@@@Z", (void *)vss_writer_on_comp },
    { "?OnPostRestoreEnd@CVssJetWriter@@UAG_NPAVIVssWriterComponents@@_N@Z", (void *)vss_writer_on_comp_bool },
    { "?OnPostSnapshot@CVssJetWriter@@UAG_NPAVIVssWriterComponents@@@Z", (void *)vss_writer_on_comp },
    { "?OnPostSnapshot@CVssWriter@@UAG_NPAVIVssWriterComponents@@@Z", (void *)vss_writer_on_comp },
    { "?OnPreRestore@CVssWriter@@UAG_NPAVIVssWriterComponents@@@Z", (void *)vss_writer_on_comp },
    { "?OnPreRestoreBegin@CVssJetWriter@@UAG_NPAVIVssWriterComponents@@@Z", (void *)vss_writer_on_comp },
    { "?OnPreRestoreEnd@CVssJetWriter@@UAG_NPAVIVssWriterComponents@@_N@Z", (void *)vss_writer_on_comp_bool },
    { "?OnPrepareBackup@CVssWriter@@UAG_NPAVIVssWriterComponents@@@Z", (void *)vss_writer_on_comp },
    { "?OnPrepareBackupBegin@CVssJetWriter@@UAG_NPAVIVssWriterComponents@@@Z", (void *)vss_writer_on_comp },
    { "?OnPrepareBackupEnd@CVssJetWriter@@UAG_NPAVIVssWriterComponents@@_N@Z", (void *)vss_writer_on_comp_bool },
    { "?OnPrepareSnapshotBegin@CVssJetWriter@@UAG_NXZ", (void *)vss_writer_on_lifecycle },
    { "?OnPrepareSnapshotEnd@CVssJetWriter@@UAG_N_N@Z", (void *)vss_writer_on_bool },
    { "?OnThawBegin@CVssJetWriter@@UAG_NXZ", (void *)vss_writer_on_lifecycle },
    { "?OnThawEnd@CVssJetWriter@@UAG_N_N@Z", (void *)vss_writer_on_bool },
    { "?OnVSSApplicationStartup@CVssWriter@@UAG_NXZ", (void *)vss_writer_on_lifecycle },
    { "?OnVSSShutdown@CVssWriter@@UAG_NXZ", (void *)vss_writer_on_lifecycle },
    { "?SetWriterFailure@CVssJetWriter@@IAGJJ@Z", (void *)vss_writer_set_failure },
    { "?SetWriterFailure@CVssWriter@@IAGJJ@Z", (void *)vss_writer_set_failure },
    { "?Subscribe@CVssWriter@@QAGJK@Z", (void *)vss_writer_subscribe },
    { "?Uninitialize@CVssJetWriter@@QAGXXZ", (void *)vss_jet_writer_uninitialize },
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
struct TBS_CONTEXT_PARAMS2_ {
    UINT32 version;
    UINT32 flags;
};
struct TPM_DEVICE_INFO_ {
    UINT32 structVersion;
    UINT32 tpmVersion;
    UINT32 tpmInterfaceType;
    UINT32 tpmImpRevision;
};
pthread_mutex_t g_tbs_lock = PTHREAD_MUTEX_INITIALIZER;
std::set<void *> g_tbs_contexts;
uintptr_t g_tbs_next = 0x7B500001u;
bool tbs_valid_ctx(void *h)
{
    if (!h) return false;
    tt::SysvScopedLock l(g_tbs_lock);
    return g_tbs_contexts.find(h) != g_tbs_contexts.end();
}
}

static WINAPI UINT32 tt_Tbsi_Context_Create(const TBS_CONTEXT_PARAMS_ *pContextParams, void **phContext)
{
    if (!pContextParams || !tt_mem_readable(pContextParams, sizeof(*pContextParams)))
        return TBS_E_INVALID_CTX_PARAM_;
    UINT32 ver = 0;
    if (!tt_probe_peek_copy(&ver, &pContextParams->version, sizeof ver))
        return TBS_E_INVALID_CTX_PARAM_;
    UINT32 flags = 0;
    if (ver == 2) {
        TBS_CONTEXT_PARAMS2_ p2 = {};
        if (!tt_probe_peek_copy(&p2, pContextParams, sizeof p2))
            return TBS_E_INVALID_CTX_PARAM_;
        flags = p2.flags;
    } else if (ver != 1) {
        return TBS_E_INVALID_CTX_PARAM_;
    }
    void *null_ctx = nullptr;
    if (!phContext || !tt_probe_poke_copy(phContext, &null_ctx, sizeof null_ctx))
        return TBS_E_BAD_PARAMETER_;
    const tt_tpm_info &tpm = tt_host_tpm();
    if (!tpm.present) return TBS_E_TPM_NOT_FOUND_;
    /* Win11 TBS_CONTEXT_VERSION_TWO matches the host TPM generation via includeTpm12 (0x2) / includeTpm20 (0x4);
     * legacy TBS_CONTEXT_VERSION_ONE (ver == 1) is not exposed without a raw TPM 1.2 device. */
    if (ver != 2) return TBS_E_TPM_NOT_FOUND_;
    bool want_match = (tpm.version_major == 2 && (flags & 0x4u)) || (tpm.version_major == 1 && (flags & 0x2u));
    if (!want_match) return TBS_E_TPM_NOT_FOUND_;
    void *ctx = nullptr;
    {
        tt::SysvScopedLock l(g_tbs_lock);
        if (!tt::try_alloc_probe(sizeof(decltype(g_tbs_contexts)::value_type) + 64u)) return 0x80284001u /* TBS_E_INTERNAL_ERROR */;
        ctx = (void *)(g_tbs_next += 4u);
        g_tbs_contexts.insert(ctx);
    }
    if (!tt_probe_poke_copy(phContext, &ctx, sizeof ctx)) {
        tt::SysvScopedLock l(g_tbs_lock);
        g_tbs_contexts.erase(ctx);
        return TBS_E_BAD_PARAMETER_;
    }
    return TBS_SUCCESS_;
}

static WINAPI UINT32 tt_Tbsip_Context_Close(void *hContext)
{
    if (!hContext) return TBS_E_INVALID_CONTEXT_;
    tt::SysvScopedLock l(g_tbs_lock);
    auto it = g_tbs_contexts.find(hContext);
    if (it == g_tbs_contexts.end()) return TBS_E_INVALID_CONTEXT_;
    g_tbs_contexts.erase(it);
    return TBS_SUCCESS_;
}

static WINAPI TT_NOSP UINT32 tt_Tbsi_GetDeviceInfo(UINT32 Size, void *Info)
{
    if (!Info) return TBS_E_BAD_PARAMETER_;
    if (Size < sizeof(TPM_DEVICE_INFO_)) return TBS_E_BUFFER_TOO_SMALL_;
    if (!tt_mem_writable(Info, sizeof(TPM_DEVICE_INFO_))) return TBS_E_BAD_PARAMETER_;
    const tt_tpm_info &tpm = tt_host_tpm();
    if (!tpm.present) return TBS_E_TPM_NOT_FOUND_;
    TPM_DEVICE_INFO_ di = {
        1u,                                 /* structVersion */
        tpm.version_major == 2 ? 2u : 1u,   /* tpmVersion: TPM_VERSION_20 (2) / TPM_VERSION_12 (1) */
        1u,                                 /* tpmInterfaceType: TPM_IFTYPE_1 */
        0u                                  /* tpmImpRevision */
    };
    return tt_probe_poke_copy(Info, &di, sizeof(di)) ? TBS_SUCCESS_ : TBS_E_BAD_PARAMETER_;
}

static bool tbs_read_tcg_log(std::vector<BYTE> *out)
{
    out->clear();
    int fd;
    do { fd = open("/sys/kernel/security/tpm0/binary_bios_measurements", O_RDONLY | O_CLOEXEC | O_NONBLOCK); }
    while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    std::unique_ptr<BYTE[]> buf(new (std::nothrow) BYTE[65536]);
    if (!buf) { close(fd); return false; }
    for (;;) {
        ssize_t n = read(fd, buf.get(), 65536);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { close(fd); out->clear(); return false; }
        if (n == 0) break;
        size_t need = 0;
        if (!tt::checked_add(out->size(), (size_t)n, &need) || !tt::try_vec_grow(*out, need)) {
            close(fd); out->clear(); return false;
        }
        out->insert(out->end(), buf.get(), buf.get() + n);
    }
    close(fd);
    return !out->empty();
}

[[gnu::noinline]] static WINAPI UINT32 tbs_submit_cmd_slow(void *hContext, const BYTE *pabCommand, UINT32 cbCommand,
                                                           BYTE *pabResult, UINT32 *pcbResult, UINT32 rlen)
{
    if (!tbs_valid_ctx(hContext)) return TBS_E_INVALID_CONTEXT_;
    if (cbCommand < 10) return TBS_E_BAD_PARAMETER_;
    std::vector<BYTE> cmd;
    if (!tt::try_vec_grow(cmd, cbCommand)) return 0x80284001u /* TBS_E_INTERNAL_ERROR */;
    cmd.resize(cbCommand);
    if (!tt_probe_peek_copy(cmd.data(), pabCommand, cbCommand)) return TBS_E_BAD_PARAMETER_;
    int fd;
    do { fd = open("/dev/tpmrm0", O_RDWR | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        do { fd = open("/dev/tpm0", O_RDWR | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
    }
    if (fd < 0) return TBS_E_TPM_NOT_FOUND_;
    size_t woff = 0;
    while (woff < cmd.size()) {
        ssize_t wn = write(fd, cmd.data() + woff, cmd.size() - woff);
        if (wn < 0 && errno == EINTR) continue;
        if (wn < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (tt_poll_fd_eintr(fd, POLLOUT, 5000) <= 0) { close(fd); return 0x80284001u; }
            continue;
        }
        if (wn <= 0) { close(fd); return 0x80284001u; }
        woff += (size_t)wn;
    }
    size_t rbuf_sz = std::max<size_t>(4096u, (size_t)rlen);
    std::vector<BYTE> resp;
    if (!tt::try_vec_grow(resp, rbuf_sz)) { close(fd); return 0x80284001u; }
    resp.resize(rbuf_sz);
    ssize_t rn = -1;
    for (;;) {
        if (tt_poll_fd_eintr(fd, POLLIN, 5000) <= 0) { close(fd); return 0x80284001u; }
        rn = read(fd, resp.data(), resp.size());
        if (rn < 0 && errno == EINTR) continue;
        if (rn < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        break;
    }
    close(fd);
    if (rn < 10) return 0x80284001u;
    UINT32 resp_sz = tt_rd32_be(resp.data() + 2);
    if (resp_sz < 10 || resp_sz > (UINT32)rn) return 0x80284001u;
    if (!tt::com_poke_u32_ms(pcbResult, resp_sz)) return TBS_E_BAD_PARAMETER_;
    if (!pabResult || rlen < resp_sz) return TBS_E_BUFFER_TOO_SMALL_;
    return tt_probe_poke_copy(pabResult, resp.data(), resp_sz) ? TBS_SUCCESS_ : TBS_E_BAD_PARAMETER_;
}

static WINAPI TT_NOSP UINT32 tt_Tbsip_Submit_Command(void *hContext, UINT32 Locality, UINT32 Priority,
                                             const BYTE *pabCommand, UINT32 cbCommand,
                                             BYTE *pabResult, UINT32 *pcbResult)
{
    (void)Locality; (void)Priority;
    if (cbCommand > 0 && (!pabCommand || !tt_mem_readable(pabCommand, cbCommand)))
        return TBS_E_BAD_PARAMETER_;
    UINT32 rlen = 0;
    if (!pcbResult || !tt_mem_writable(pcbResult, sizeof(*pcbResult)) || !tt_peek_copy(&rlen, pcbResult, sizeof(rlen)))
        return TBS_E_BAD_PARAMETER_;
    if (rlen > 0 && (!pabResult || !tt_mem_writable(pabResult, rlen)))
        return TBS_E_BAD_PARAMETER_;
    return tbs_submit_cmd_slow(hContext, pabCommand, cbCommand, pabResult, pcbResult, rlen);
}

static WINAPI TT_NOSP UINT32 tt_Tbsip_Submit_Command_NonBlocking(void *hContext, UINT32 Locality, UINT32 Priority,
                                                         const BYTE *pabCommand, UINT32 cbCommand,
                                                         BYTE *pabResult, UINT32 *pcbResult)
{
    return tt_Tbsip_Submit_Command(hContext, Locality, Priority, pabCommand, cbCommand, pabResult, pcbResult);
}

static WINAPI UINT32 tt_Tbsip_Cancel_Commands(void *hContext)
{
    if (!hContext) return TBS_E_INVALID_CONTEXT_;
    tt::ScopedLock l(g_tbs_lock);
    if (g_tbs_contexts.find(hContext) == g_tbs_contexts.end()) return TBS_E_INVALID_CONTEXT_;
    return TBS_SUCCESS_;
}

[[gnu::noinline]] static WINAPI UINT32 tbs_get_tcg_log_slow(BYTE *pOutputBuf, UINT32 *pOutputBufLen, UINT32 len)
{
    std::vector<BYTE> log;
    if (!tbs_read_tcg_log(&log)) return TBS_E_TPM_NOT_FOUND_;
    if (log.size() > UINT32_MAX) return 0x80284001u;
    UINT32 need = (UINT32)log.size();
    if (!tt::com_poke_u32_ms(pOutputBufLen, need)) return TBS_E_BAD_PARAMETER_;
    if (!pOutputBuf || len < need) return TBS_E_BUFFER_TOO_SMALL_;
    return tt_probe_poke_copy(pOutputBuf, log.data(), need) ? TBS_SUCCESS_ : TBS_E_BAD_PARAMETER_;
}

static WINAPI TT_NOSP UINT32 tt_Tbsi_Get_TCG_Log(void *hContext, BYTE *pOutputBuf, UINT32 *pOutputBufLen)
{
    (void)hContext;
    UINT32 len = 0;
    if (!pOutputBufLen || !tt_mem_writable(pOutputBufLen, sizeof(*pOutputBufLen)) || !tt_peek_copy(&len, pOutputBufLen, sizeof(len)))
        return TBS_E_BAD_PARAMETER_;
    if (pOutputBuf && len > 0 && !tt_mem_writable(pOutputBuf, len))
        return TBS_E_BAD_PARAMETER_;
    return tbs_get_tcg_log_slow(pOutputBuf, pOutputBufLen, len);
}

static WINAPI TT_NOSP UINT32 tt_Tbsi_Get_TCG_Log_Ex(UINT32 logType, BYTE *pbOutput, UINT32 *pcbOutput)
{
    (void)logType;
    return tt_Tbsi_Get_TCG_Log(nullptr, pbOutput, pcbOutput);
}

static WINAPI TT_NOSP UINT32 tt_Tbsi_Get_TCG_Logs(UINT32 firstLog, UINT32 lastLog, BYTE *pbOutput,
                                          UINT32 *pcbOutput, UINT32 *pCount, UINT32 flags)
{
    (void)firstLog; (void)lastLog; (void)flags;
    if (!pcbOutput || !tt_mem_writable(pcbOutput, sizeof(*pcbOutput)))
        return TBS_E_BAD_PARAMETER_;
    if (pCount && !tt_mem_writable(pCount, sizeof(*pCount)))
        return TBS_E_BAD_PARAMETER_;
    UINT32 r = tt_Tbsi_Get_TCG_Log(nullptr, pbOutput, pcbOutput);
    if (pCount && !tt::com_poke_u32_ms(pCount, (r == TBS_SUCCESS_ || r == TBS_E_BUFFER_TOO_SMALL_) ? 1u : 0u))
        return TBS_E_BAD_PARAMETER_;
    return r;
}

static WINAPI UINT32 tt_Tbsi_Physical_Presence_Command(void *hContext, const BYTE *pabInput, UINT32 cbInput,
                                                       BYTE *pabOutput, UINT32 *pcbOutput)
{
    (void)hContext;
    if (cbInput > 0 && (!pabInput || !tt_mem_readable(pabInput, cbInput)))
        return TBS_E_BAD_PARAMETER_;
    UINT32 olen = 0;
    if (!pcbOutput || !tt_mem_writable(pcbOutput, sizeof(*pcbOutput)) || !tt_peek_u32(pcbOutput, &olen))
        return TBS_E_BAD_PARAMETER_;
    if (olen > 0 && (!pabOutput || !tt_mem_writable(pabOutput, olen)))
        return TBS_E_BAD_PARAMETER_;
    return TBS_E_INVALID_CONTEXT_;
}

static WINAPI TT_NOSP UINT32 tt_Tbsi_Get_OwnerAuth(void *hContext, UINT32 ownerauthType,
                                           BYTE *pOutputBuf, UINT32 *pOutputBufLen)
{
    (void)hContext; (void)ownerauthType;
    UINT32 len = 0;
    if (!pOutputBufLen || !tt_mem_writable(pOutputBufLen, sizeof(*pOutputBufLen)) || !tt_peek_copy(&len, pOutputBufLen, sizeof(len)))
        return TBS_E_BAD_PARAMETER_;
    if (pOutputBuf && len > 0 && !tt_mem_writable(pOutputBuf, len))
        return TBS_E_BAD_PARAMETER_;
    return TBS_E_INVALID_CONTEXT_;
}

static WINAPI UINT32 tt_Tbsi_Revoke_Attestation(void)
{
    return TBS_E_TPM_NOT_FOUND_;
}

static WINAPI BOOL tt_Tbsi_Is_Tpm_Present(void)
{
    return tt_host_tpm().present ? TRUE : FALSE;
}

static WINAPI UINT32 tt_Tbsi_Create_Windows_Key(UINT32 keyHandle)
{
    if (keyHandle != 0 && (keyHandle < 0x80000000u || keyHandle >= 0x82000000u))
        return TBS_E_BAD_PARAMETER_;
    /* Honest stub: no /dev/tpmrm0 command submission or key creation */
    return TBS_E_TPM_NOT_FOUND_;
}

static WINAPI HRESULT tt_GetDeviceID(BYTE *pbWindowsAIK, UINT32 cbWindowsAIK,
                                     UINT32 *pcbResult, BOOL *pfProtectedByTPM)
{
    if (!pcbResult || !tt_mem_writable(pcbResult, sizeof(*pcbResult)))
        return E_INVALIDARG;
    if (pfProtectedByTPM && !tt_mem_writable(pfProtectedByTPM, sizeof(*pfProtectedByTPM)))
        return E_INVALIDARG;
    if (pbWindowsAIK && cbWindowsAIK > 0 && !tt_mem_writable(pbWindowsAIK, cbWindowsAIK))
        return E_INVALIDARG;
    if ((pfProtectedByTPM && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfProtectedByTPM), 0u)) ||
        !tt::com_poke_u32_ms(pcbResult, 0u))
        return E_INVALIDARG;
    return (HRESULT)TBS_E_TPM_NOT_FOUND_;
}

static WINAPI HRESULT tt_GetDeviceIDString(WCHAR *pszWindowsAIK, ULONG cchWindowsAIK, ULONG *pcchResult, BOOL *pfProtectedByTPM)
{
    if (!pcchResult || !tt_mem_writable(pcchResult, sizeof(*pcchResult)))
        return E_INVALIDARG;
    if (pfProtectedByTPM && !tt_mem_writable(pfProtectedByTPM, sizeof(*pfProtectedByTPM)))
        return E_INVALIDARG;
    if (pszWindowsAIK && cchWindowsAIK > 0 && !tt_mem_writable(pszWindowsAIK, sizeof(WCHAR)))
        return E_INVALIDARG;
    if (pfProtectedByTPM && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfProtectedByTPM), 0u))
        return E_INVALIDARG;
    if (pszWindowsAIK && cchWindowsAIK > 0) (void)tt_poke_zero(pszWindowsAIK, sizeof(WCHAR));
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcchResult), 0u)) return E_INVALIDARG;
    return (HRESULT)TBS_E_TPM_NOT_FOUND_;
}

static WINAPI HRESULT tt_GetDeviceIDWithTimeout(BYTE *pbWindowsAIK, UINT32 cbWindowsAIK,
                                                UINT32 *pcbResult, BOOL *pfProtectedByTPM, UINT32 timeoutMs)
{
    (void)timeoutMs;
    return tt_GetDeviceID(pbWindowsAIK, cbWindowsAIK, pcbResult, pfProtectedByTPM);
}

static WINAPI UINT32 tt_Tbsi_Create_Attestation_From_Log(void *a1, void *a2, UINT32 a3, void *a4, UINT32 a5,
                                                         void *a6, UINT32 a7, void *a8, void *a9)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9;
    return TBS_E_TPM_NOT_FOUND_;
}

static WINAPI UINT32 tt_Tbsi_FilterLog(const BYTE *pabInLog, UINT32 cbInLog, UINT32 dwFilterFlags,
                                       BYTE *pabOutLog, UINT32 *pcbOutLog, UINT32 dwReserved)
{
    UINT32 cap = 0;
    if (dwReserved != 0 || !pcbOutLog || !tt_mem_writable(pcbOutLog, sizeof(*pcbOutLog)) || !tt_peek_u32(pcbOutLog, &cap))
        return TBS_E_BAD_PARAMETER_;
    if (cbInLog == 0 || !pabInLog || !tt_mem_readable(pabInLog, cbInLog))
        return TBS_E_BAD_PARAMETER_;
    (void)dwFilterFlags;
    if (!pabOutLog || cap < cbInLog) {
        if (!tt::com_poke_u32_ms(pcbOutLog, cbInLog)) return TBS_E_BAD_PARAMETER_;
        return TBS_E_BUFFER_TOO_SMALL_;
    }
    if (!tt_copy_guest(pabOutLog, pabInLog, cbInLog) || !tt::com_poke_u32_ms(pcbOutLog, cbInLog))
        return TBS_E_BAD_PARAMETER_;
    return TBS_SUCCESS_;
}

static WINAPI UINT32 tt_Tbsi_ShaHash(UINT32 a1, UINT32 a2, const BYTE *a3, UINT32 a4,
                                     BYTE *a5, UINT32 *a6, UINT32 a7, UINT32 a8)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8;
    return TBS_E_TPM_NOT_FOUND_;
}

static WINAPI UINT32 tt_Tbsip_TestInterruptInformation(void *hContext)
{
    if (!hContext) return TBS_E_INVALID_CONTEXT_;
    tt::ScopedLock l(g_tbs_lock);
    if (g_tbs_contexts.find(hContext) == g_tbs_contexts.end()) return TBS_E_INVALID_CONTEXT_;
    return TBS_E_TPM_NOT_FOUND_;
}

static WINAPI UINT32 tt_Tbsip_TestMorBit(void *hContext)
{
    if (!hContext) return TBS_E_INVALID_CONTEXT_;
    tt::ScopedLock l(g_tbs_lock);
    if (g_tbs_contexts.find(hContext) == g_tbs_contexts.end()) return TBS_E_INVALID_CONTEXT_;
    return TBS_E_TPM_NOT_FOUND_;
}

TT_EXPORTS("tbs", tbs,
    TT_X(GetDeviceID), TT_X(GetDeviceIDString), TT_X(GetDeviceIDWithTimeout),
    TT_X(Tbsi_Context_Create), TT_X(Tbsi_Create_Attestation_From_Log), TT_X(Tbsi_Create_Windows_Key),
    TT_X(Tbsi_FilterLog), TT_X(Tbsi_GetDeviceInfo), TT_X(Tbsi_Get_OwnerAuth),
    TT_X(Tbsi_Get_TCG_Log), TT_X(Tbsi_Get_TCG_Log_Ex), TT_X(Tbsi_Get_TCG_Logs),
    TT_X(Tbsi_Is_Tpm_Present), TT_X(Tbsi_Physical_Presence_Command), TT_X(Tbsi_Revoke_Attestation),
    TT_X(Tbsi_ShaHash), TT_X(Tbsip_Cancel_Commands), TT_X(Tbsip_Context_Close),
    TT_X(Tbsip_Submit_Command), TT_X(Tbsip_Submit_Command_NonBlocking),
    TT_X(Tbsip_TestInterruptInformation), TT_X(Tbsip_TestMorBit))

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

struct alignas(8) VIRTUAL_DISK_PROGRESS_ {
    DWORD OperationStatus;
    alignas(8) ULONGLONG CurrentValue;
    alignas(8) ULONGLONG CompletionValue;
};
static_assert(sizeof(VIRTUAL_DISK_PROGRESS_) == 24);

struct alignas(8) GET_VIRTUAL_DISK_INFO_HDR_ {
    DWORD Version;
    DWORD Reserved;
    VIRTUAL_STORAGE_TYPE_ VirtualStorageType;
    DWORD PadTail;
};
static_assert(offsetof(GET_VIRTUAL_DISK_INFO_HDR_, VirtualStorageType) == 8);
static_assert(sizeof(GET_VIRTUAL_DISK_INFO_HDR_) == 32);

struct alignas(8) GET_VIRTUAL_DISK_INFO_SIZE_ {
    DWORD Version;
    DWORD Reserved;
    alignas(8) ULONGLONG VirtualSize;
    alignas(8) ULONGLONG PhysicalSize;
    ULONG BlockSize;
    ULONG SectorSize;
};
static_assert(offsetof(GET_VIRTUAL_DISK_INFO_SIZE_, VirtualSize) == 8);
static_assert(sizeof(GET_VIRTUAL_DISK_INFO_SIZE_) == 32);

struct alignas(8) CREATE_VIRTUAL_DISK_PARAMS_V1_ {
    DWORD Version;
    DWORD Reserved;
    GUID UniqueId;
    alignas(8) ULONGLONG MaximumSize;
    ULONG BlockSizeInBytes;
    ULONG SectorSizeInBytes;
    const WCHAR *ParentPath;
    const WCHAR *SourcePath;
};
static_assert(offsetof(CREATE_VIRTUAL_DISK_PARAMS_V1_, UniqueId) == 8);
static_assert(offsetof(CREATE_VIRTUAL_DISK_PARAMS_V1_, MaximumSize) == 24);
static_assert(offsetof(CREATE_VIRTUAL_DISK_PARAMS_V1_, ParentPath) == 40);

struct alignas(8) EXPAND_RESIZE_VD_PARAMS_ {
    DWORD Version;
    DWORD Reserved;
    alignas(8) ULONGLONG NewSize;
};
static_assert(offsetof(EXPAND_RESIZE_VD_PARAMS_, NewSize) == 8);
static_assert(sizeof(EXPAND_RESIZE_VD_PARAMS_) == 16);

struct MERGE_VD_PARAMS_ {
    DWORD Version;
    ULONG MergeDepth;
};

struct MIRROR_VD_PARAMS_ {
    DWORD Version;
    const WCHAR *MirrorVirtualDiskPath;
};

struct GuidLess_ {
    bool operator()(const GUID &a, const GUID &b) const {
        return memcmp(&a, &b, sizeof(GUID)) < 0;
    }
};

constexpr uint32_t VIRTDISK_OBJ_KIND = 0x5644534Bu;

struct VirtDiskObj {
    VIRTUAL_STORAGE_TYPE_ type = {};
    std::u16string win_path;
    std::string unix_path;
    std::u16string parent_path;
    std::u16string mirror_path;
    std::u16string physical_path;
    GUID unique_id = {};
    ULONGLONG virtual_size = 0;
    ULONG block_size = 0;
    ULONG sector_size = 512;
    bool is_vhdx = false;
    bool attached = false;
    bool mirrored = false;
    std::map<GUID, std::vector<BYTE>, GuidLess_> metadata;
};

pthread_mutex_t g_vd_lock = PTHREAD_MUTEX_INITIALIZER;
std::set<VirtDiskObj *> g_vd_attached;
ULONG g_vd_next_drive_num = 100;

static uint32_t vd_crc32c(const BYTE *data, size_t len)
{
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++)
            crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
    }
    return ~crc;
}

static void vd_build_vhd_footer(BYTE ftr[512], ULONGLONG disk_size, const GUID &uid)
{
    memset(ftr, 0, 512);
    memcpy(ftr, "conectix", 8);
    tt_wr32_be(ftr + 8, 0x00000002u);             /* Features: Reserved */
    tt_wr32_be(ftr + 12, 0x00010000u);            /* File Format Version 1.0 */
    tt_wr64_be(ftr + 16, 0xFFFFFFFFFFFFFFFFull);  /* Data Offset: Fixed VHD */
    uint64_t now_s = (uint64_t)time(nullptr);
    uint32_t vhd_ts = now_s > 946684800ull ? (uint32_t)(now_s - 946684800ull) : 0u;
    tt_wr32_be(ftr + 24, vhd_ts);
    memcpy(ftr + 28, "tita", 4);                  /* Creator Application */
    tt_wr32_be(ftr + 32, 0x00010000u);            /* Creator Version */
    tt_wr32_be(ftr + 36, 0x5769326Bu);            /* Creator Host OS ("Wi2k") */
    tt_wr64_be(ftr + 40, disk_size);              /* Original Size */
    tt_wr64_be(ftr + 48, disk_size);              /* Current Size */
    uint64_t total_sec = disk_size / 512ull;
    if (total_sec > 65535ull * 16ull * 255ull) total_sec = 65535ull * 16ull * 255ull;
    uint32_t spt = 17, heads = 4, cyls = 1;
    if (total_sec >= 65535ull * 16ull * 63ull) {
        spt = 255; heads = 16;
        cyls = (uint32_t)(total_sec / (heads * spt));
    } else {
        spt = 17;
        uint64_t cth = total_sec / spt;
        heads = (uint32_t)((cth + 1023) / 1024);
        if (heads < 4) heads = 4;
        if (cth >= (uint64_t)heads * 1024ull || heads > 16) { spt = 31; heads = 16; cth = total_sec / spt; }
        if (cth >= (uint64_t)heads * 1024ull) { spt = 63; heads = 16; cth = total_sec / spt; }
        cyls = (uint32_t)(cth / heads);
    }
    if (cyls == 0) cyls = 1;
    if (cyls > 65535u) cyls = 65535u;
    tt_wr16_be(ftr + 56, (uint16_t)cyls);
    ftr[58] = (BYTE)heads;
    ftr[59] = (BYTE)spt;
    tt_wr32_be(ftr + 60, 2u);                     /* Disk Type: Fixed hard disk */
    memcpy(ftr + 68, &uid, 16);
    uint32_t sum = 0;
    for (int i = 0; i < 512; i++) sum += ftr[i];
    tt_wr32_be(ftr + 64, ~sum);
}

static bool vd_write_vhdx_headers(int fd, ULONGLONG disk_size, ULONG block_size, ULONG sector_size, const GUID &uid)
{
    constexpr uint64_t kMetaOff = 1048576ull; /* 1 MiB */
    constexpr uint32_t kMetaLen = 1048576u;
    constexpr uint64_t kLogOff = 2097152ull;  /* 2 MiB */
    constexpr uint32_t kLogLen = 1048576u;    /* 1 MiB */
    constexpr uint64_t kMinFileLen = kLogOff + kLogLen; /* 3 MiB */
    struct stat st{};
    if (fstat(fd, &st) != 0) return false;
    if ((uint64_t)st.st_size < kMinFileLen) {
        int tr;
        do { tr = ftruncate(fd, (off_t)kMinFileLen); } while (tr < 0 && errno == EINTR);
        if (tr != 0) return false;
    }
    std::unique_ptr<BYTE[]> page(new (std::nothrow) BYTE[65536]);
    if (!page) return false;
    /* 1. File Type Identifier at offset 0 */
    memset(page.get(), 0, 4096);
    memcpy(page.get(), "vhdxfile", 8);
    if (!tt_pwrite_all(fd, page.get(), 4096, 0)) return false;

    /* 2. Two 4 KiB VHDX Headers at 64 KiB and 128 KiB */
    for (int hi = 0; hi < 2; hi++) {
        memset(page.get(), 0, 4096);
        memcpy(page.get(), "head", 4);
        tt_wr64_le(page.get() + 8, (uint64_t)(hi + 1)); /* SequenceNumber */
        memcpy(page.get() + 16, &uid, 16);             /* FileWriteGuid */
        memcpy(page.get() + 32, &uid, 16);             /* DataWriteGuid */
        tt_wr16_le(page.get() + 66, 1u);               /* Version = 1 */
        tt_wr32_le(page.get() + 68, 1048576u);         /* LogLength */
        tt_wr64_le(page.get() + 72, 2097152ull);       /* LogOffset */
        uint32_t crc = vd_crc32c(page.get(), 4096);
        tt_wr32_le(page.get() + 4, crc);
        if (!tt_pwrite_all(fd, page.get(), 4096, hi == 0 ? 65536ull : 131072ull)) return false;
    }

    /* 3. Two 64 KiB Region Tables at 192 KiB and 256 KiB */
    static constexpr GUID kMetaRegionGuid = { 0x8B7CA206, 0x4790, 0x4B9A, { 0xB8,0xFE,0x57,0x5F,0x05,0x0F,0x88,0x6E } };
    memset(page.get(), 0, 65536);
    memcpy(page.get(), "regi", 4);
    tt_wr32_le(page.get() + 8, 1u);                    /* EntryCount = 1 */
    memcpy(page.get() + 16, &kMetaRegionGuid, 16);
    tt_wr64_le(page.get() + 32, kMetaOff);
    tt_wr32_le(page.get() + 40, kMetaLen);
    tt_wr32_le(page.get() + 44, 1u);                   /* Required = 1 */
    uint32_t rcrc = vd_crc32c(page.get(), 65536);
    tt_wr32_le(page.get() + 4, rcrc);
    if (!tt_pwrite_all(fd, page.get(), 65536, 196608ull)) return false;
    if (!tt_pwrite_all(fd, page.get(), 65536, 262144ull)) return false;

    /* 4. Metadata Table + items at 1 MiB (VirtualDiskSize, FileParameters, Logical/Physical Sector Size) */
    static constexpr GUID kFileParamsGuid = { 0xCAA16737, 0xFA36, 0x4D43, { 0xB3,0xB6,0x33,0xF0,0xAA,0x44,0xE7,0x6B } };
    static constexpr GUID kVirtSizeGuid   = { 0x2FA54224, 0xCD1B, 0x4876, { 0xB2,0x11,0x5D,0xBE,0xD8,0x3B,0xF4,0xB8 } };
    static constexpr GUID kLogSecGuid     = { 0x8141BF1D, 0xA96F, 0x4709, { 0xBA,0x47,0xF2,0x33,0xA8,0xFA,0xAB,0x5F } };
    static constexpr GUID kPhysSecGuid    = { 0xCDA348C7, 0x445D, 0x4471, { 0x9C,0xC9,0xE9,0x88,0x52,0x51,0xC5,0x56 } };
    memset(page.get(), 0, 65536);
    memcpy(page.get(), "metadata", 8);
    tt_wr16_le(page.get() + 10, 4u);                   /* EntryCount = 4 */
    auto put_meta_ent = [&](int idx, const GUID &g, uint32_t off, uint32_t len) {
        BYTE *e = page.get() + 32 + idx * 32;
        memcpy(e, &g, 16);
        tt_wr32_le(e + 16, off);
        tt_wr32_le(e + 20, len);
        tt_wr32_le(e + 24, 4u /* IsRequired */);
    };
    put_meta_ent(0, kFileParamsGuid, 65536u, 8u);
    put_meta_ent(1, kVirtSizeGuid,   65544u, 8u);
    put_meta_ent(2, kLogSecGuid,     65552u, 4u);
    put_meta_ent(3, kPhysSecGuid,    65556u, 4u);
    if (!tt_pwrite_all(fd, page.get(), 65536, kMetaOff)) return false;

    BYTE meta_vals[32] = {};
    tt_wr32_le(meta_vals + 0, block_size ? block_size : 33554432u);
    tt_wr32_le(meta_vals + 4, 0u);
    tt_wr64_le(meta_vals + 8, disk_size);
    tt_wr32_le(meta_vals + 16, sector_size ? sector_size : 512u);
    tt_wr32_le(meta_vals + 20, 4096u);
    return tt_pwrite_all(fd, meta_vals, sizeof meta_vals, kMetaOff + 65536ull);
}

static bool vd_probe_image(int fd, uint64_t file_sz, ULONGLONG *out_vsize, bool *out_vhdx, GUID *out_uid)
{
    BYTE hdr[8] = {};
    if (file_sz >= 8 && tt_pread_all(fd, hdr, 8, 0) && memcmp(hdr, "vhdxfile", 8) == 0) {
        if (out_vhdx) *out_vhdx = true;
        ULONGLONG vsz = file_sz;
        /* Read Metadata VirtualDiskSize if present at standard 1 MiB + 64 KiB + 8 offset */
        BYTE msig[8] = {};
        if (file_sz >= 1048576ull + 65536ull + 24ull && tt_pread_all(fd, msig, 8, 1048576ull) &&
            memcmp(msig, "metadata", 8) == 0) {
            BYTE vsb[8] = {};
            if (tt_pread_all(fd, vsb, 8, 1048576ull + 65536ull + 8ull)) {
                ULONGLONG v = tt_rd64_le(vsb);
                if (v >= 512) vsz = v;
            }
        }
        if (out_vsize) *out_vsize = vsz;
        if (out_uid && file_sz >= 65536ull + 32ull) tt_pread_all(fd, out_uid, 16, 65536ull + 16ull);
        return true;
    }
    if (file_sz >= 512) {
        BYTE ftr[512] = {};
        if (tt_pread_all(fd, ftr, 512, file_sz - 512) && memcmp(ftr, "conectix", 8) == 0) {
            uint32_t fmt_ver = tt_rd32_be(ftr + 12);
            uint64_t data_off = tt_rd64_be(ftr + 16);
            ULONGLONG vsize = tt_rd64_be(ftr + 48);
            uint32_t disk_type = tt_rd32_be(ftr + 60);
            uint32_t stored_cksum = tt_rd32_be(ftr + 64);
            uint32_t sum = 0;
            for (int i = 0; i < 512; i++) {
                if (i >= 64 && i < 68) continue;
                sum += ftr[i];
            }
            if (fmt_ver == 0x00010000u && (disk_type == 2u || disk_type == 3u || disk_type == 4u) &&
                vsize >= 512ull && (vsize % 512ull) == 0 && ~sum == stored_cksum &&
                (disk_type != 2u || data_off == 0xFFFFFFFFFFFFFFFFull)) {
                if (out_vhdx) *out_vhdx = false;
                if (out_vsize) *out_vsize = vsize;
                if (out_uid) memcpy(out_uid, ftr + 68, 16);
                return true;
            }
        }
    }
    return false;
}

static bool vd_copy_file_streaming(int src_fd, int dst_fd, uint64_t bytes)
{
    std::unique_ptr<BYTE[]> buf(new (std::nothrow) BYTE[65536]);
    if (!buf) return false;
    uint64_t off = 0;
    while (off < bytes) {
        size_t want = (size_t)std::min<uint64_t>(65536ull, bytes - off);
        if (!tt_pread_all(src_fd, buf.get(), want, off)) return false;
        if (!tt_pwrite_all(dst_fd, buf.get(), want, off)) return false;
        off += want;
    }
    return true;
}

static void virtdisk_destroy(void *p)
{
    auto *obj = (VirtDiskObj *)p;
    if (obj) {
        tt::SysvScopedLock lk(g_vd_lock);
        g_vd_attached.erase(obj);
    }
    delete obj;
}

static VirtDiskObj *virtdisk_get(HANDLE h, tt::Ref &ref)
{
    ref = tt::handle(h, TT_OBJ_CUSTOM);
    return (ref && ref->u.custom.kind == VIRTDISK_OBJ_KIND) ? (VirtDiskObj *)ref->u.custom.data : nullptr;
}

} /* anonymous namespace */

static WINAPI DWORD tt_OpenVirtualDisk(VIRTUAL_STORAGE_TYPE_ *vtype, const WCHAR *path, DWORD access_mask,
                                       DWORD flags, void *params, HANDLE *handle)
{
    (void)flags; (void)params;
    std::u16string wpath;
    bool oom = false;
    if (!vtype || !tt_mem_readable(vtype, sizeof(*vtype)) || !handle || !tt_mem_writable(handle, sizeof(*handle)) ||
        !tt_peek_guest_wstr(path, wpath, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    if (wpath.empty()) return ERROR_INVALID_PARAMETER;
    if (access_mask & ~0x003F0000u) return ERROR_INVALID_PARAMETER;
    VIRTUAL_STORAGE_TYPE_ vt{};
    if (!tt_probe_peek_copy(&vt, vtype, sizeof(vt))) return ERROR_NOACCESS;
    HANDLE inv = INVALID_HANDLE_VALUE;
    if (!tt_probe_poke_copy(handle, &inv, sizeof(inv))) return ERROR_NOACCESS;
    tt::U8 u(reinterpret_cast<const WCHAR *>(wpath.c_str()));
    if (!u.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
    std::unique_ptr<char, decltype(&free)> up(tt_win_to_unix(u.c_str()), &free);
    if (!up) return ERROR_FILE_NOT_FOUND;
    /* Inspect VHD ("conectix" at EOF-512) or VHDX ("vhdxfile" at offset 0) */
    int fd;
    do { fd = open(up.get(), O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
    int saved_errno = errno;
    if (fd < 0) return (saved_errno == ENOENT || saved_errno == ENOTDIR) ? ERROR_FILE_NOT_FOUND : ERROR_ACCESS_DENIED;
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return ERROR_FILE_NOT_FOUND;
    }
    ULONGLONG vsize = 0;
    bool is_vhdx = false;
    GUID uid = {};
    bool valid = vd_probe_image(fd, (uint64_t)st.st_size, &vsize, &is_vhdx, &uid);
    if (!valid && vt.DeviceId == 1 /* ISO */ && st.st_size >= 2048) {
        valid = true;
        vsize = (ULONGLONG)st.st_size;
    }
    close(fd);
    if (!valid) return 1392 /* ERROR_FILE_CORRUPT */;

    auto *obj = new (std::nothrow) VirtDiskObj();
    if (!obj) return ERROR_NOT_ENOUGH_MEMORY;
    size_t uplen = strlen(up.get());
    if (!tt::try_str_reserve(obj->unix_path, uplen)) { delete obj; return ERROR_NOT_ENOUGH_MEMORY; }
    obj->unix_path.assign(up.get(), uplen);
    obj->type = vt;
    if (obj->type.DeviceId == 0) obj->type.DeviceId = is_vhdx ? 3u : 2u;
    obj->win_path = std::move(wpath);
    obj->unique_id = uid;
    obj->virtual_size = vsize;
    obj->is_vhdx = is_vhdx;
    obj->attached = false;
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { delete obj; return ERROR_NOT_ENOUGH_MEMORY; }
    o->u.custom.kind = VIRTDISK_OBJ_KIND;
    o->u.custom.data = obj;
    o->u.custom.destroy = virtdisk_destroy;
    tt_object_try_ref(o);
    tt::Ref hold(o);
    HANDLE h = tt_handle_alloc(o);
    if (!h) { tt_object_release(o); return ERROR_NOT_ENOUGH_MEMORY; }
    if (!tt_probe_poke_copy(handle, &h, sizeof(h))) {
        tt_handle_close_if(h, hold.get());
        return ERROR_NOACCESS;
    }
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_CreateVirtualDisk(VIRTUAL_STORAGE_TYPE_ *vtype, const WCHAR *path, DWORD access_mask,
                                         void *sd, DWORD flags, ULONG provider_flags, void *params,
                                         void *overlapped, HANDLE *handle)
{
    (void)sd; (void)flags; (void)provider_flags; (void)overlapped;
    std::u16string wpath;
    if (!vtype || !tt_mem_readable(vtype, sizeof(*vtype)) || !handle || !tt_mem_writable(handle, sizeof(*handle)) ||
        !tt_read_guest_wstr(path, wpath) || wpath.empty())
        return ERROR_INVALID_PARAMETER;
    HANDLE inv = INVALID_HANDLE_VALUE;
    if (!tt_probe_poke_copy(handle, &inv, sizeof(inv))) return ERROR_NOACCESS;
    if (access_mask & ~0x003F0000u) return ERROR_INVALID_PARAMETER;
    if (!params) return ERROR_INVALID_PARAMETER;
    DWORD pver = 0;
    if (!tt_probe_peek_copy(&pver, params, sizeof pver))
        return ERROR_INVALID_PARAMETER;
    if (pver < 1 || pver > 4) return ERROR_INVALID_PARAMETER; /* S145-OPEN-6 */
    CREATE_VIRTUAL_DISK_PARAMS_V1_ p{};
    if (!tt_probe_peek_copy(&p, params, sizeof p))
        return ERROR_INVALID_PARAMETER;
    if (p.Version < 1 || p.Version > 4) return ERROR_INVALID_PARAMETER;
    ULONGLONG max_sz = p.MaximumSize;
    std::u16string parent_w, src_w;
    if (p.Version == 1) {
        if (p.ParentPath && !tt_read_guest_wstr(p.ParentPath, parent_w)) return ERROR_INVALID_PARAMETER;
        if (p.SourcePath && !tt_read_guest_wstr(p.SourcePath, src_w)) return ERROR_INVALID_PARAMETER;
    }
    std::string src_u8;
    if (!src_w.empty() && !tt_u16_to_utf8(src_w, src_u8))
        return ERROR_NOT_ENOUGH_MEMORY;
    if (max_sz == 0 && !src_u8.empty()) {
        char *sux = tt_win_to_unix(src_u8.c_str());
        if (sux) {
            struct stat sst{};
            if (stat(sux, &sst) == 0 && S_ISREG(sst.st_mode) && sst.st_size >= 512)
                max_sz = ((ULONGLONG)sst.st_size + 511ull) & ~511ull;
            free(sux);
        }
    }
    if (max_sz < 512ull || (max_sz % 512ull) != 0) return ERROR_INVALID_PARAMETER;
    VIRTUAL_STORAGE_TYPE_ vt{};
    if (!tt_probe_peek_copy(&vt, vtype, sizeof vt))
        return ERROR_INVALID_PARAMETER;
    bool is_vhdx = (vt.DeviceId == 3u);
    if (vt.DeviceId == 0) {
        if (wpath.size() >= 5 && tt_u16_ascii_ieq(wpath.substr(wpath.size() - 5), ".vhdx"))
            is_vhdx = true;
        vt.DeviceId = is_vhdx ? 3u : 2u;
    }
    GUID uid = p.UniqueId;
    bool zero_uid = true;
    for (size_t i = 0; i < sizeof(uid); i++) if (((const BYTE *)&uid)[i] != 0) { zero_uid = false; break; }
    if (zero_uid) tt_getrandom_full(&uid, sizeof uid);

    std::string u8;
    if (!tt_u16_to_utf8(wpath, u8)) return ERROR_NOT_ENOUGH_MEMORY;
    char *up = tt_win_to_unix(u8.c_str());
    if (!up) return ERROR_PATH_NOT_FOUND;
    int fd;
    do { fd = open(up, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0644); }
    while (fd < 0 && errno == EINTR);
    int se = errno;
    if (fd < 0) {
        free(up);
        if (se == EEXIST) return 80 /* ERROR_FILE_EXISTS */;
        if (se == ENOENT || se == ENOTDIR) return ERROR_PATH_NOT_FOUND;
        return ERROR_ACCESS_DENIED;
    }
    bool ok = false;
    if (is_vhdx) {
        ok = vd_write_vhdx_headers(fd, max_sz, p.BlockSizeInBytes, p.SectorSizeInBytes ? p.SectorSizeInBytes : 512u, uid);
    } else {
        /* Fixed VHD: sparse data region [0..max_sz) + 512-byte big-endian footer at max_sz */
        if (max_sz <= (ULONGLONG)INT64_MAX - 512ull) {
            int tr;
            do { tr = ftruncate(fd, (off_t)(max_sz + 512ull)); } while (tr < 0 && errno == EINTR);
            if (tr == 0) {
                BYTE ftr[512];
                vd_build_vhd_footer(ftr, max_sz, uid);
                ok = tt_pwrite_all(fd, ftr, 512, max_sz);
            }
        }
    }
    if (ok && !src_u8.empty()) {
        char *sux = tt_win_to_unix(src_u8.c_str());
        if (sux) {
            int sfd;
            do { sfd = open(sux, O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (sfd < 0 && errno == EINTR);
            free(sux);
            if (sfd >= 0) {
                struct stat sst{};
                if (fstat(sfd, &sst) == 0 && S_ISREG(sst.st_mode)) {
                    uint64_t copy_n = std::min<uint64_t>((uint64_t)sst.st_size, is_vhdx ? 0ull : max_sz);
                    if (copy_n > 0) ok = vd_copy_file_streaming(sfd, fd, copy_n);
                }
                close(sfd);
            }
        }
    }
    close(fd);
    if (!ok) {
        unlink(up);
        free(up);
        return 29u /* ERROR_WRITE_FAULT */;
    }
    auto *obj = new (std::nothrow) VirtDiskObj();
    if (!obj) { free(up); return ERROR_NOT_ENOUGH_MEMORY; }
    obj->type = vt;
    obj->win_path = std::move(wpath);
    obj->unix_path = up;
    free(up);
    obj->parent_path = std::move(parent_w);
    obj->unique_id = uid;
    obj->virtual_size = max_sz;
    obj->block_size = p.BlockSizeInBytes;
    obj->sector_size = p.SectorSizeInBytes ? p.SectorSizeInBytes : 512u;
    obj->is_vhdx = is_vhdx;
    obj->attached = false;
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { delete obj; return ERROR_NOT_ENOUGH_MEMORY; }
    o->u.custom.kind = VIRTDISK_OBJ_KIND;
    o->u.custom.data = obj;
    o->u.custom.destroy = virtdisk_destroy;
    tt_object_try_ref(o);
    tt::Ref hold(o);
    HANDLE h = tt_handle_alloc(o);
    if (!h) { tt_object_release(o); return ERROR_NOT_ENOUGH_MEMORY; }
    if (!tt_probe_poke_copy(handle, &h, sizeof(h))) {
        tt_handle_close_if(h, hold.get());
        return ERROR_NOACCESS;
    }
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_AttachVirtualDisk(HANDLE h, void *sd, DWORD flags, ULONG provider_flags, void *params, void *overlapped)
{
    (void)sd; (void)flags; (void)provider_flags; (void)params; (void)overlapped;
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref ref;
    VirtDiskObj *obj = virtdisk_get(h, ref);
    if (!obj) return ERROR_INVALID_HANDLE;
    tt::SysvScopedLock lk(g_vd_lock);
    if (obj->attached) return ERROR_SUCCESS;
    char pbuf[64];
    int nch = snprintf(pbuf, sizeof pbuf, "\\\\.\\PhysicalDrive%u", (unsigned)g_vd_next_drive_num);
    if (nch <= 0 || !tt::try_str_reserve(obj->physical_path, (size_t)nch) ||
        !tt::try_alloc_probe(sizeof(VirtDiskObj *) + 64u))
        return ERROR_NOT_ENOUGH_MEMORY;
    g_vd_next_drive_num++;
    obj->attached = true;
    obj->physical_path.clear();
    for (int i = 0; i < nch; i++) obj->physical_path.push_back((char16_t)(unsigned char)pbuf[i]);
    g_vd_attached.insert(obj);
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_DetachVirtualDisk(HANDLE h, DWORD flags, ULONG provider_flags)
{
    (void)flags; (void)provider_flags;
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref ref;
    VirtDiskObj *obj = virtdisk_get(h, ref);
    if (!obj) return ERROR_INVALID_HANDLE;
    tt::SysvScopedLock lk(g_vd_lock);
    if (!obj->attached) return 21 /* ERROR_NOT_READY */;
    obj->attached = false;
    obj->physical_path.clear();
    g_vd_attached.erase(obj);
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_GetStorageDependencyInformation(HANDLE obj, DWORD flags, ULONG size,
                                                       STORAGE_DEPENDENCY_INFO_ *info, ULONG *used)
{
    (void)flags;
    if (!obj || obj == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    if (!info || size == 0 || !tt_mem_writable(info, std::min<ULONG>(size, sizeof(*info)))) return ERROR_INVALID_PARAMETER;
    if (size < sizeof(STORAGE_DEPENDENCY_INFO_)) {
        if (used) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(used), (uint32_t)sizeof(STORAGE_DEPENDENCY_INFO_));
        return ERROR_INSUFFICIENT_BUFFER;
    }
    uint32_t ver = 0;
    if (!tt_peek_u32(&info->Version, &ver) || (ver != 1 && ver != 2)) return ERROR_INVALID_PARAMETER;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&info->NumberEntries), 0u)) return ERROR_INVALID_PARAMETER;
    if (used) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(used), (uint32_t)sizeof(STORAGE_DEPENDENCY_INFO_));
    tt::Ref ref;
    if (virtdisk_get(obj, ref)) return ERROR_SUCCESS;
    if (tt_is_pseudo_handle(obj) || !tt::handle(obj)) return ERROR_INVALID_HANDLE;
    return 0xC03A0015u /* ERROR_VIRTDISK_NOT_VIRTUAL_DISK */;
}

static WINAPI DWORD tt_AddVirtualDiskParent(HANDLE h, const WCHAR *parent_path)
{
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref ref;
    VirtDiskObj *obj = virtdisk_get(h, ref);
    if (!obj) return ERROR_INVALID_HANDLE;
    std::u16string wp;
    if (!tt_read_guest_wstr(parent_path, wp) || wp.empty()) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(g_vd_lock);
    obj->parent_path = std::move(wp);
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_BreakMirrorVirtualDisk(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref ref;
    VirtDiskObj *obj = virtdisk_get(h, ref);
    if (!obj) return ERROR_INVALID_HANDLE;
    tt::ScopedLock lk(g_vd_lock);
    if (!obj->mirrored) return 21 /* ERROR_NOT_READY */;
    obj->mirrored = false;
    obj->mirror_path.clear();
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_CompactVirtualDisk(HANDLE h, DWORD flags, void *params, void *overlapped)
{
    (void)flags; (void)overlapped;
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref ref;
    VirtDiskObj *obj = virtdisk_get(h, ref);
    if (!obj) return ERROR_INVALID_HANDLE;
    if (params) {
        uint32_t ver = 0;
        if (!tt_peek_u32(params, &ver) || ver != 1) return ERROR_INVALID_PARAMETER;
    }
    std::string ux;
    bool is_vhdx = false;
    {
        tt::SysvScopedLock lk(g_vd_lock);
        ux = obj->unix_path;
        is_vhdx = obj->is_vhdx;
    }
    int fd;
    do { fd = open(ux.c_str(), O_RDWR | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return ERROR_FILE_NOT_FOUND;
    struct stat st{};
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
        uint64_t start = is_vhdx ? 2097152ull : 0ull;
        uint64_t end = is_vhdx ? (uint64_t)st.st_size : ((uint64_t)st.st_size > 512ull ? (uint64_t)st.st_size - 512ull : 0ull);
        std::unique_ptr<BYTE[]> buf(new (std::nothrow) BYTE[65536]);
        if (buf) {
            for (uint64_t off = start; off + 4096 <= end;) {
                size_t chunk = (size_t)std::min<uint64_t>(65536ull, end - off);
                if (!tt_pread_all(fd, buf.get(), chunk, off)) break;
                bool all_zero = true;
                for (size_t i = 0; i < chunk; i++) { if (buf[i] != 0) { all_zero = false; break; } }
                if (all_zero) {
                    int fr;
                    do { fr = fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, (off_t)off, (off_t)chunk); }
                    while (fr < 0 && errno == EINTR);
                }
                off += chunk;
            }
        }
        if (int se = tt_fd_sync(fd, false)) {
            close(fd);
            return tt_errno_to_win(se);
        }
    }
    close(fd);
    return ERROR_SUCCESS;
}

static DWORD vd_resize_common(HANDLE h, void *params, bool expand_only)
{
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref ref;
    VirtDiskObj *obj = virtdisk_get(h, ref);
    if (!obj) return ERROR_INVALID_HANDLE;
    EXPAND_RESIZE_VD_PARAMS_ p{};
    if (!params || !tt_probe_peek_copy(&p, params, sizeof p)) return ERROR_INVALID_PARAMETER;
    if (p.Version != 1 || p.NewSize < 512ull || (p.NewSize % 512ull) != 0) return ERROR_INVALID_PARAMETER;
    std::string ux;
    bool is_vhdx = false;
    ULONGLONG old_sz = 0;
    ULONG blk_sz = 0, sec_sz = 512;
    GUID uid = {};
    {
        tt::SysvScopedLock lk(g_vd_lock);
        ux = obj->unix_path;
        is_vhdx = obj->is_vhdx;
        old_sz = obj->virtual_size;
        blk_sz = obj->block_size;
        sec_sz = obj->sector_size;
        uid = obj->unique_id;
    }
    if (expand_only && p.NewSize < old_sz) return ERROR_INVALID_PARAMETER;
    if (!is_vhdx && p.NewSize > (ULONGLONG)INT64_MAX - 512ull) return ERROR_INVALID_PARAMETER;
    int fd;
    do { fd = open(ux.c_str(), O_RDWR | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return ERROR_FILE_NOT_FOUND;
    bool ok = false;
    if (is_vhdx) {
        ok = vd_write_vhdx_headers(fd, p.NewSize, blk_sz, sec_sz, uid);
    } else {
        int tr;
        do { tr = ftruncate(fd, (off_t)(p.NewSize + 512ull)); } while (tr < 0 && errno == EINTR);
        if (tr == 0) {
            bool cleared = true;
            if (p.NewSize > old_sz) {
                BYTE zero[512] = {};
                cleared = tt_pwrite_all(fd, zero, sizeof zero, old_sz);
            }
            if (cleared) {
                BYTE ftr[512];
                vd_build_vhd_footer(ftr, p.NewSize, uid);
                ok = tt_pwrite_all(fd, ftr, 512, p.NewSize);
            }
        }
    }
    close(fd);
    if (!ok) return 29u /* ERROR_WRITE_FAULT */;
    tt::SysvScopedLock lk(g_vd_lock);
    obj->virtual_size = p.NewSize;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_ExpandVirtualDisk(HANDLE h, DWORD flags, void *params, void *overlapped)
{
    (void)flags; (void)overlapped;
    return vd_resize_common(h, params, true);
}

static WINAPI DWORD tt_MergeVirtualDisk(HANDLE h, DWORD flags, void *params, void *overlapped)
{
    (void)flags; (void)overlapped;
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref ref;
    VirtDiskObj *obj = virtdisk_get(h, ref);
    if (!obj) return ERROR_INVALID_HANDLE;
    MERGE_VD_PARAMS_ mp{};
    if (!params || !tt_probe_peek_copy(&mp, params, sizeof mp)) return ERROR_INVALID_PARAMETER;
    if ((mp.Version != 1 && mp.Version != 2) || mp.MergeDepth == 0) return ERROR_INVALID_PARAMETER;
    std::string ux;
    std::u16string par;
    {
        tt::SysvScopedLock lk(g_vd_lock);
        if (!tt::try_str_reserve(ux, obj->unix_path.size()) ||
            !tt::try_str_reserve(par, obj->parent_path.size()))
            return ERROR_NOT_ENOUGH_MEMORY;
        ux = obj->unix_path;
        par = obj->parent_path;
    }
    if (!par.empty()) {
        std::string p8;
        if (!tt_u16_to_utf8(par, p8)) return ERROR_NOT_ENOUGH_MEMORY;
        char *pux = tt_win_to_unix(p8.c_str());
        if (!pux) return ERROR_FILE_NOT_FOUND;
        int sfd, dfd;
        do { sfd = open(ux.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (sfd < 0 && errno == EINTR);
        do { dfd = open(pux, O_RDWR | O_CLOEXEC | O_NONBLOCK); } while (dfd < 0 && errno == EINTR);
        free(pux);
        if (sfd < 0 || dfd < 0) {
            if (sfd >= 0) close(sfd);
            if (dfd >= 0) close(dfd);
            return ERROR_FILE_NOT_FOUND;
        }
        struct stat sst{};
        bool ok = (fstat(sfd, &sst) == 0 && S_ISREG(sst.st_mode)) &&
                  vd_copy_file_streaming(sfd, dfd, (uint64_t)sst.st_size);
        if (ok) {
            int tr;
            do { tr = ftruncate(dfd, sst.st_size); } while (tr < 0 && errno == EINTR);
            ok = (tr == 0);
        }
        close(sfd);
        close(dfd);
        if (!ok) return 29u /* ERROR_WRITE_FAULT */;
    }
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_MirrorVirtualDisk(HANDLE h, DWORD flags, void *params, void *overlapped)
{
    (void)flags; (void)overlapped;
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref ref;
    VirtDiskObj *obj = virtdisk_get(h, ref);
    if (!obj) return ERROR_INVALID_HANDLE;
    MIRROR_VD_PARAMS_ mp{};
    if (!params || !tt_probe_peek_copy(&mp, params, sizeof mp)) return ERROR_INVALID_PARAMETER;
    std::u16string mpath;
    if (mp.Version != 1 || !mp.MirrorVirtualDiskPath || !tt_read_guest_wstr(mp.MirrorVirtualDiskPath, mpath) || mpath.empty())
        return ERROR_INVALID_PARAMETER;
    std::string ux;
    {
        tt::SysvScopedLock lk(g_vd_lock);
        if (!tt::try_str_reserve(ux, obj->unix_path.size())) return ERROR_NOT_ENOUGH_MEMORY;
        ux = obj->unix_path;
    }
    std::string m8;
    if (!tt_u16_to_utf8(mpath, m8)) return ERROR_NOT_ENOUGH_MEMORY;
    char *mux = tt_win_to_unix(m8.c_str());
    if (!mux) return ERROR_PATH_NOT_FOUND;
    int sfd, dfd;
    do { sfd = open(ux.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (sfd < 0 && errno == EINTR);
    do { dfd = open(mux, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0644); } while (dfd < 0 && errno == EINTR);
    free(mux);
    if (sfd < 0 || dfd < 0) {
        if (sfd >= 0) close(sfd);
        if (dfd >= 0) close(dfd);
        return ERROR_ACCESS_DENIED;
    }
    struct stat sst{};
    bool ok = (fstat(sfd, &sst) == 0 && S_ISREG(sst.st_mode)) &&
              vd_copy_file_streaming(sfd, dfd, (uint64_t)sst.st_size);
    close(sfd);
    close(dfd);
    if (!ok) return 29u /* ERROR_WRITE_FAULT */;
    tt::SysvScopedLock lk(g_vd_lock);
    obj->mirrored = true;
    obj->mirror_path = std::move(mpath);
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_ResizeVirtualDisk(HANDLE h, DWORD flags, void *params, void *overlapped)
{
    (void)flags; (void)overlapped;
    return vd_resize_common(h, params, false);
}

static WINAPI DWORD tt_GetAllAttachedVirtualDiskPhysicalPaths(ULONG *paths_buf_size, WCHAR *paths_buf)
{
    if (!paths_buf_size || !tt_mem_writable(paths_buf_size, sizeof(ULONG))) return ERROR_INVALID_PARAMETER;
    std::u16string multi;
    {
        tt::SysvScopedLock lk(g_vd_lock);
        size_t total = 1u;
        for (VirtDiskObj *o : g_vd_attached) {
            if (o && o->attached && !o->physical_path.empty()) {
                if (__builtin_add_overflow(total, o->physical_path.size(), &total) ||
                    __builtin_add_overflow(total, (size_t)1u, &total))
                    return ERROR_NOT_ENOUGH_MEMORY;
            }
        }
        if (!tt::try_str_reserve(multi, total)) return ERROR_NOT_ENOUGH_MEMORY;
        for (VirtDiskObj *o : g_vd_attached) {
            if (o && o->attached && !o->physical_path.empty()) {
                multi.append(o->physical_path);
                multi.push_back(0);
            }
        }
    }
    multi.push_back(0);
    ULONG need = (ULONG)(multi.size() * sizeof(WCHAR));
    uint32_t cap = 0;
    if (!tt_peek_u32(paths_buf_size, &cap)) return ERROR_INVALID_PARAMETER;
    if (!paths_buf || cap < need) {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(paths_buf_size), need)) return ERROR_INVALID_PARAMETER;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    if (!tt_probe_poke_copy(paths_buf, multi.data(), need) ||
        !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(paths_buf_size), need))
        return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_GetVirtualDiskInformation(HANDLE h, ULONG *info_size, void *info, ULONG *size_used)
{
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref ref;
    VirtDiskObj *obj = virtdisk_get(h, ref);
    if (!obj) return ERROR_INVALID_HANDLE;
    uint32_t cap = 0;
    if (!info_size || !tt_mem_writable(info_size, sizeof(ULONG)) || !tt_peek_u32(info_size, &cap))
        return ERROR_INVALID_PARAMETER;
    uint32_t ver = 0;
    if (!info || cap < sizeof(DWORD) || !tt_mem_writable(info, cap) || !tt_peek_u32(info, &ver))
        return ERROR_INVALID_PARAMETER;
    if (ver == 1 /* GET_VIRTUAL_DISK_INFO_SIZE */) {
        ULONG need = sizeof(GET_VIRTUAL_DISK_INFO_SIZE_);
        if (size_used) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(size_used), need);
        if (cap < need) {
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(info_size), need)) return ERROR_INVALID_PARAMETER;
            return ERROR_INSUFFICIENT_BUFFER;
        }
        GET_VIRTUAL_DISK_INFO_SIZE_ out = {};
        out.Version = 1;
        std::string ux;
        {
            tt::SysvScopedLock lk(g_vd_lock);
            out.VirtualSize = obj->virtual_size;
            out.BlockSize = obj->block_size;
            out.SectorSize = obj->sector_size;
            if (!tt::try_str_reserve(ux, obj->unix_path.size())) return ERROR_NOT_ENOUGH_MEMORY;
            ux = obj->unix_path;
        }
        struct stat st{};
        if (!ux.empty() && stat(ux.c_str(), &st) == 0) out.PhysicalSize = (ULONGLONG)st.st_size;
        if (!tt_probe_poke_copy(info, &out, sizeof out) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(info_size), need))
            return ERROR_INVALID_PARAMETER;
        return ERROR_SUCCESS;
    }
    if (ver == 6 /* GET_VIRTUAL_DISK_INFO_VIRTUAL_STORAGE_TYPE */) {
        ULONG need = sizeof(GET_VIRTUAL_DISK_INFO_HDR_);
        if (size_used) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(size_used), need);
        if (cap < need) {
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(info_size), need)) return ERROR_INVALID_PARAMETER;
            return ERROR_INSUFFICIENT_BUFFER;
        }
        GET_VIRTUAL_DISK_INFO_HDR_ out = {};
        out.Version = 6;
        out.VirtualStorageType = obj->type;
        if (!tt_probe_poke_copy(info, &out, sizeof(out)) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(info_size), need))
            return ERROR_INVALID_PARAMETER;
        return ERROR_SUCCESS;
    }
    return ERROR_NOT_SUPPORTED;
}

static WINAPI DWORD tt_SetVirtualDiskInformation(HANDLE h, void *info)
{
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref ref;
    if (!virtdisk_get(h, ref)) return ERROR_INVALID_HANDLE;
    if (!info || !tt_mem_readable(info, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_SUPPORTED;
}

static WINAPI DWORD tt_GetVirtualDiskPhysicalPath(HANDLE h, ULONG *disk_path_size, WCHAR *disk_path)
{
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref ref;
    VirtDiskObj *obj = virtdisk_get(h, ref);
    if (!obj) return ERROR_INVALID_HANDLE;
    uint32_t cap = 0;
    if (!disk_path_size || !tt_mem_writable(disk_path_size, sizeof(ULONG)) || !tt_peek_u32(disk_path_size, &cap))
        return ERROR_INVALID_PARAMETER;
    std::u16string p;
    bool att = false;
    {
        tt::SysvScopedLock lk(g_vd_lock);
        att = obj->attached;
        if (!tt::try_str_reserve(p, obj->physical_path.size())) return ERROR_NOT_ENOUGH_MEMORY;
        p = obj->physical_path;
    }
    if (!att || p.empty()) return 55 /* ERROR_DEV_NOT_EXIST */;
    ULONG need = (ULONG)((p.size() + 1) * sizeof(WCHAR));
    if (!disk_path || cap < need) {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(disk_path_size), need)) return ERROR_INVALID_PARAMETER;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    if (!tt_probe_poke_copy(disk_path, p.c_str(), need) ||
        !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(disk_path_size), need))
        return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_GetVirtualDiskOperationProgress(HANDLE h, void *overlapped, VIRTUAL_DISK_PROGRESS_ *progress)
{
    (void)overlapped;
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref ref;
    if (!virtdisk_get(h, ref)) return ERROR_INVALID_HANDLE;
    if (!progress || !tt_poke_zero(progress, sizeof(VIRTUAL_DISK_PROGRESS_))) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_SetVirtualDiskMetadata(HANDLE h, const GUID *item, ULONG meta_size, const void *meta_data)
{
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref ref;
    VirtDiskObj *obj = virtdisk_get(h, ref);
    if (!obj) return ERROR_INVALID_HANDLE;
    GUID g = {};
    if (!tt_probe_read_guid(item, &g)) return ERROR_INVALID_PARAMETER;
    if (meta_size > 0 && (!meta_data || !tt_mem_readable(meta_data, meta_size)))
        return ERROR_INVALID_PARAMETER;
    std::vector<uint8_t> data;
    if (meta_size) {
        if (!tt::try_vec_grow(data, meta_size)) return ERROR_NOT_ENOUGH_MEMORY;
        data.resize(meta_size);
        if (!tt_probe_peek_copy(data.data(), meta_data, meta_size)) return ERROR_INVALID_PARAMETER;
    }
    tt::SysvScopedLock lk(g_vd_lock);
    auto it = obj->metadata.find(g);
    if (it != obj->metadata.end()) {
        it->second = std::move(data);
    } else {
        if (!tt::try_alloc_probe(sizeof(decltype(obj->metadata)::value_type) + sizeof(void *) * 4u + 64u))
            return ERROR_NOT_ENOUGH_MEMORY;
        obj->metadata.emplace(g, std::move(data));
    }
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_GetVirtualDiskMetadata(HANDLE h, const GUID *item, ULONG *meta_size, void *meta_data)
{
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref ref;
    VirtDiskObj *obj = virtdisk_get(h, ref);
    if (!obj) return ERROR_INVALID_HANDLE;
    GUID g = {};
    uint32_t cap = 0;
    if (!tt_probe_read_guid(item, &g) || !meta_size || !tt_mem_writable(meta_size, sizeof(ULONG)) || !tt_peek_u32(meta_size, &cap))
        return ERROR_INVALID_PARAMETER;
    ULONG need = 0;
    std::vector<uint8_t> data;
    {
        tt::SysvScopedLock lk(g_vd_lock);
        auto it = obj->metadata.find(g);
        if (it == obj->metadata.end()) return ERROR_FILE_NOT_FOUND;
        need = (ULONG)it->second.size();
        if (meta_data && cap >= need && need > 0) {
            if (!tt::try_vec_grow(data, need)) return ERROR_NOT_ENOUGH_MEMORY;
            data = it->second;
        }
    }
    if (!meta_data || cap < need) {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(meta_size), need)) return ERROR_INVALID_PARAMETER;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    if ((need > 0 && !tt_probe_poke_copy(meta_data, data.data(), need)) ||
        !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(meta_size), need))
        return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_DeleteVirtualDiskMetadata(HANDLE h, const GUID *item)
{
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref ref;
    VirtDiskObj *obj = virtdisk_get(h, ref);
    if (!obj) return ERROR_INVALID_HANDLE;
    GUID g = {};
    if (!tt_probe_read_guid(item, &g)) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(g_vd_lock);
    return obj->metadata.erase(g) ? ERROR_SUCCESS : ERROR_FILE_NOT_FOUND;
}

static WINAPI TT_NOSP DWORD tt_EnumerateVirtualDiskMetadata(HANDLE h, ULONG *num_items, GUID *items)
{
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref ref;
    VirtDiskObj *obj = virtdisk_get(h, ref);
    if (!obj) return ERROR_INVALID_HANDLE;
    uint32_t cap = 0;
    if (!num_items || !tt_mem_writable(num_items, sizeof(ULONG)) || !tt_peek_copy(&cap, num_items, sizeof(cap)))
        return ERROR_INVALID_PARAMETER;
    ULONG count = 0;
    std::vector<GUID> keys;
    {
        tt::SysvScopedLock lk(g_vd_lock);
        count = (ULONG)obj->metadata.size();
        if (items && cap >= count && count > 0) {
            if (!tt::try_vec_grow(keys, count)) return ERROR_NOT_ENOUGH_MEMORY;
            for (const auto &kv : obj->metadata) keys.push_back(kv.first);
        }
    }
    if (!items || cap < count) {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(num_items), count)) return ERROR_INVALID_PARAMETER;
        return count ? ERROR_MORE_DATA : ERROR_SUCCESS;
    }
    if (count > 0) {
        size_t bytes = 0;
        if (__builtin_mul_overflow((size_t)count, sizeof(GUID), &bytes) || !tt_probe_poke_copy(items, keys.data(), bytes))
            return ERROR_INVALID_PARAMETER;
    }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(num_items), count)) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static DWORD vhdset_op_validate(HANDLE h, const void *params)
{
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref ref;
    if (!virtdisk_get(h, ref)) return ERROR_INVALID_HANDLE;
    if (!params || !tt_mem_readable(params, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_SUPPORTED;
}

static WINAPI DWORD tt_ApplySnapshotVhdSet(HANDLE h, const void *params, DWORD flags)
{
    (void)flags;
    return vhdset_op_validate(h, params);
}

static WINAPI DWORD tt_DeleteSnapshotVhdSet(HANDLE h, const void *params, DWORD flags)
{
    (void)flags;
    return vhdset_op_validate(h, params);
}

static WINAPI DWORD tt_ModifyVhdSet(HANDLE h, const void *params, DWORD flags)
{
    (void)flags;
    return vhdset_op_validate(h, params);
}

static WINAPI DWORD tt_TakeSnapshotVhdSet(HANDLE h, const void *params, DWORD flags)
{
    (void)flags;
    return vhdset_op_validate(h, params);
}

static WINAPI DWORD tt_QueryChangesVirtualDisk(HANDLE h, const WCHAR *change_tracking_id,
                                               ULONG64 byte_offset, ULONG64 byte_length,
                                               DWORD flags, void *ranges, ULONG *range_count,
                                               ULONG64 *processed_length)
{
    (void)byte_offset; (void)byte_length; (void)flags; (void)ranges;
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref ref;
    if (!virtdisk_get(h, ref)) return ERROR_INVALID_HANDLE;
    size_t id_len = 0;
    if (!change_tracking_id || !tt_peek_len(change_tracking_id, &id_len) || id_len == 0)
        return ERROR_INVALID_PARAMETER;
    if (!range_count || !tt_mem_writable(range_count, sizeof(ULONG)))
        return ERROR_INVALID_PARAMETER;
    if (!processed_length || !tt_mem_writable(processed_length, sizeof(ULONG64)))
        return ERROR_INVALID_PARAMETER;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(range_count), 0u) ||
        !tt_poke_zero(processed_length, sizeof(ULONG64)))
        return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_SUPPORTED;
}

static WINAPI DWORD tt_ForkVirtualDisk(HANDLE h, DWORD flags, const void *params, void *overlapped)
{
    (void)flags; (void)overlapped;
    return vhdset_op_validate(h, params);
}

static WINAPI DWORD tt_CompleteForkVirtualDisk(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref ref;
    if (!virtdisk_get(h, ref)) return ERROR_INVALID_HANDLE;
    return ERROR_NOT_SUPPORTED;
}

static WINAPI DWORD tt_RawSCSIVirtualDisk(HANDLE h, const void *params, DWORD flags, void *response)
{
    (void)flags;
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref ref;
    if (!virtdisk_get(h, ref)) return ERROR_INVALID_HANDLE;
    if (!params || !tt_mem_readable(params, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (!response || !tt_mem_writable(response, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_SUPPORTED;
}

TT_EXPORTS("virtdisk", virtdisk,
    TT_X(AddVirtualDiskParent), TT_X(AttachVirtualDisk), TT_X(BreakMirrorVirtualDisk),
    TT_X(CompactVirtualDisk), TT_X(CreateVirtualDisk), TT_X(DeleteVirtualDiskMetadata),
    TT_X(DetachVirtualDisk), TT_X(EnumerateVirtualDiskMetadata), TT_X(ExpandVirtualDisk),
    TT_X(GetAllAttachedVirtualDiskPhysicalPaths), TT_X(GetStorageDependencyInformation),
    TT_X(GetVirtualDiskInformation), TT_X(GetVirtualDiskMetadata),
    TT_X(GetVirtualDiskOperationProgress), TT_X(GetVirtualDiskPhysicalPath),
    TT_X(MergeVirtualDisk), TT_X(MirrorVirtualDisk), TT_X(OpenVirtualDisk),
    TT_X(ResizeVirtualDisk), TT_X(SetVirtualDiskInformation), TT_X(SetVirtualDiskMetadata),
    TT_X(ApplySnapshotVhdSet), TT_X(CompleteForkVirtualDisk), TT_X(DeleteSnapshotVhdSet),
    TT_X(ForkVirtualDisk), TT_X(ModifyVhdSet), TT_X(QueryChangesVirtualDisk),
    TT_X(RawSCSIVirtualDisk), TT_X(TakeSnapshotVhdSet))

/* ================================================================== 5. cldapi.dll */

namespace {
struct CF_PLATFORM_INFO_ {
    DWORD BuildNumber;
    DWORD RevisionNumber;
    DWORD IntegrationNumber;
};
constexpr HRESULT CF_HR_INVALID_HANDLE_     = (HRESULT)0x80070006u;
constexpr HRESULT CF_HR_NOT_SUPPORTED_      = (HRESULT)0x80070032u;
constexpr HRESULT CF_HR_NOT_A_CLOUD_FILE_   = (HRESULT)0x80070178u;
constexpr HRESULT CF_HR_INVALID_REQUEST_    = (HRESULT)0x8007017Cu;
constexpr HRESULT CF_HR_NOT_FOUND_          = (HRESULT)0x80070490u;

struct CfConnState {
    DWORD status = 0;
    LONGLONG last_total = 0;
    LONGLONG last_completed = 0;
};
pthread_mutex_t g_cf_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<HANDLE, LONG> g_cf_prot_refs;
std::map<int64_t, CfConnState> g_cf_conns;
std::set<HANDLE> g_cf_policies;
bool g_cf_sync_msg_wait = false;

struct CfPlaceholderMeta {
    bool dehydrated = false;
    DWORD pin_state = 0;
    DWORD in_sync = 1;
    std::vector<BYTE> identity;
};
std::map<std::pair<dev_t, ino_t>, CfPlaceholderMeta> g_cf_placeholders;

WINAPI __attribute__((no_stack_protector)) bool cf_valid_handle(HANDLE h)
{
    return h && !tt_is_pseudo_handle(h) && tt::handle(h);
}

bool cf_handle_file_key(HANDLE h, tt::Ref &out_ref, int *out_fd, std::pair<dev_t, ino_t> *out_key)
{
    if (!h || tt_is_pseudo_handle(h)) return false;
    tt::Ref ref = tt::handle(h, TT_OBJ_FILE);
    if (!ref || ref->u.file.fd < 0) return false;
    struct stat st{};
    if (fstat(ref->u.file.fd, &st) != 0) return false;
    if (out_fd) *out_fd = ref->u.file.fd;
    if (out_key) *out_key = { st.st_dev, st.st_ino };
    out_ref = std::move(ref);
    return true;
}

bool cf_load_placeholder(HANDLE h, CfPlaceholderMeta *out)
{
    tt::Ref ref;
    int fd = -1;
    std::pair<dev_t, ino_t> key{};
    if (!cf_handle_file_key(h, ref, &fd, &key)) return false;
    {
        tt::SysvScopedLock lk(g_cf_lock);
        auto it = g_cf_placeholders.find(key);
        if (it != g_cf_placeholders.end()) {
            if (out) {
                if (!tt::try_vec_grow(out->identity, it->second.identity.size())) return false;
                *out = it->second;
            }
            return true;
        }
    }
    BYTE hdr[12] = {};
    ssize_t xn = fgetxattr(fd, "user.titania.cf_placeholder", hdr, sizeof hdr);
    if (xn < 12) return false;
    CfPlaceholderMeta meta;
    meta.dehydrated = (tt_rd32_le(hdr + 0) != 0);
    meta.pin_state = tt_rd32_le(hdr + 4);
    meta.in_sync = tt_rd32_le(hdr + 8);
    ssize_t full = fgetxattr(fd, "user.titania.cf_placeholder", nullptr, 0);
    if (full > 12) {
        std::vector<BYTE> raw;
        if (tt::try_vec_grow(raw, (size_t)full)) {
            raw.resize((size_t)full);
            if (fgetxattr(fd, "user.titania.cf_placeholder", raw.data(), raw.size()) == full &&
                tt::try_vec_grow(meta.identity, (size_t)(full - 12)))
                meta.identity.assign(raw.begin() + 12, raw.end());
        }
    }
    if (out) *out = std::move(meta);
    return true;
}

bool cf_save_placeholder(HANDLE h, const CfPlaceholderMeta &meta)
{
    tt::Ref ref;
    int fd = -1;
    std::pair<dev_t, ino_t> key{};
    if (!cf_handle_file_key(h, ref, &fd, &key)) return false;
    size_t raw_sz = 0;
    std::vector<BYTE> raw;
    if (tt::checked_add((size_t)12u, meta.identity.size(), &raw_sz) && tt::try_vec_grow(raw, raw_sz)) {
        raw.resize(raw_sz);
        tt_wr32_le(raw.data() + 0, meta.dehydrated ? 1u : 0u);
        tt_wr32_le(raw.data() + 4, meta.pin_state);
        tt_wr32_le(raw.data() + 8, meta.in_sync);
        if (!meta.identity.empty()) memcpy(raw.data() + 12, meta.identity.data(), meta.identity.size());
        (void)fsetxattr(fd, "user.titania.cf_placeholder", raw.data(), raw.size(), 0);
    }
    CfPlaceholderMeta copy;
    copy.dehydrated = meta.dehydrated;
    copy.pin_state = meta.pin_state;
    copy.in_sync = meta.in_sync;
    if (!tt::try_vec_grow(copy.identity, meta.identity.size())) return false;
    copy.identity = meta.identity;
    tt::SysvScopedLock lk(g_cf_lock);
    auto it = g_cf_placeholders.find(key);
    if (it != g_cf_placeholders.end()) {
        it->second = std::move(copy);
    } else {
        if (!tt::try_alloc_probe(sizeof(decltype(g_cf_placeholders)::value_type) + sizeof(void *) * 4u + 64u))
            return false;
        g_cf_placeholders.emplace(key, std::move(copy));
    }
    return true;
}

void cf_erase_placeholder(HANDLE h)
{
    tt::Ref ref;
    int fd = -1;
    std::pair<dev_t, ino_t> key{};
    if (!cf_handle_file_key(h, ref, &fd, &key)) return;
    (void)fremovexattr(fd, "user.titania.cf_placeholder");
    tt::SysvScopedLock lk(g_cf_lock);
    g_cf_placeholders.erase(key);
}
}

static WINAPI TT_NOSP HRESULT tt_CfGetPlatformInfo(CF_PLATFORM_INFO_ *info)
{
    if (!info) return E_INVALIDARG;
    CF_PLATFORM_INFO_ out = { TT_WIN_BUILD, 0u, 1u };
    return tt_probe_poke_copy(info, &out, sizeof out) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_CfGetPlaceholderInfo(HANDLE file_handle, DWORD info_class, void *buf, DWORD len, DWORD *ret_len)
{
    if (ret_len && !tt_mem_writable(ret_len, sizeof(*ret_len))) return E_POINTER;
    if (!cf_valid_handle(file_handle)) return CF_HR_INVALID_HANDLE_;
    if (!buf || len == 0 || !tt_mem_writable(buf, len))
        return E_INVALIDARG;
    if (ret_len && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ret_len), 0u)) return E_POINTER;
    CfPlaceholderMeta meta;
    if (!cf_load_placeholder(file_handle, &meta))
        return (HRESULT)0x80070001u /* HRESULT_FROM_WIN32(ERROR_INVALID_FUNCTION) */;
    if (info_class > 1)
        return E_INVALIDARG;
    /* CF_PLACEHOLDER_BASIC_INFO: PinState(4), InSyncState(4), FileId(8), SyncRootFileId(8), FileIdentityLength(4), FileIdentity[...] */
    constexpr DWORD kBasicFixed = 28u;
    if (meta.identity.size() > (size_t)UINT32_MAX) return E_FAIL;
    DWORD need = 0;
    if (!tt::checked_add(kBasicFixed, (DWORD)meta.identity.size(), &need)) return E_FAIL;
    if (ret_len && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ret_len), need)) return E_POINTER;
    if (len < kBasicFixed) return (HRESULT)0x8007007Au /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */;
    BYTE hdr[kBasicFixed] = {};
    tt_wr32_le(hdr + 0, meta.pin_state);
    tt_wr32_le(hdr + 4, meta.in_sync);
    tt_wr32_le(hdr + 24, (DWORD)meta.identity.size());
    if (!tt_probe_poke_copy(buf, hdr, kBasicFixed)) return E_INVALIDARG;
    DWORD avail = len - kBasicFixed;
    DWORD cpy = std::min<DWORD>(avail, (DWORD)meta.identity.size());
    if (cpy > 0 && !tt_probe_poke_copy((BYTE *)buf + kBasicFixed, meta.identity.data(), cpy)) return E_INVALIDARG;
    return (len < need) ? (HRESULT)0x800700EAu /* ERROR_MORE_DATA */ : S_OK;
}

static WINAPI DWORD tt_CfGetPlaceholderStateFromAttributeTag(DWORD file_attrs, DWORD reparse_tag)
{
    if ((file_attrs & 0x00000400u /* FILE_ATTRIBUTE_REPARSE_POINT */) &&
        ((reparse_tag & 0xFFFF0FFFu) == 0x9000001Au /* IO_REPARSE_TAG_CLOUD* */))
        return 0x00000001u /* CF_PLACEHOLDER_STATE_PLACEHOLDER */;
    return 0u /* CF_PLACEHOLDER_STATE_NO_STATES */;
}

static WINAPI DWORD tt_CfGetPlaceholderStateFromFileInfo(const void *info_buf, int info_class)
{
    if (!info_buf || info_class < 0 || !tt_mem_readable(info_buf, sizeof(DWORD)))
        return 0xFFFFFFFFu /* CF_PLACEHOLDER_STATE_INVALID */;
    return 0u /* CF_PLACEHOLDER_STATE_NO_STATES */;
}

static WINAPI DWORD tt_CfGetPlaceholderStateFromFindData(const void *find_data)
{
    uint32_t attrs = 0, tag = 0;
    if (!find_data || !tt_mem_readable(find_data, 44) ||
        !tt_peek_u32(find_data, &attrs) || !tt_peek_u32((const BYTE *)find_data + 36, &tag))
        return 0xFFFFFFFFu /* CF_PLACEHOLDER_STATE_INVALID */;
    return tt_CfGetPlaceholderStateFromAttributeTag(attrs, tag);
}

static WINAPI void tt_CfCloseHandle(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) return;
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    static void *s_;
    auto ch = (ch_t)tt_cached_builtin(&s_, "kernel32", "CloseHandle");
    if (ch) ch(h);
}

static WINAPI HRESULT tt_CfOpenFileWithOplock(const WCHAR *file_path, DWORD flags, HANDLE *protected_handle)
{
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(protected_handle), INVALID_HANDLE_VALUE)) return E_INVALIDARG;
    std::u16string wpath;
    if (!file_path || !tt_read_guest_wstr(file_path, wpath) || wpath.empty())
        return (HRESULT)0x8007007Bu /* HRESULT_FROM_WIN32(ERROR_INVALID_NAME) */;
    if (flags & ~0x0Fu) return E_INVALIDARG;
    using cfw_t = HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    static void *cfw_slot_ = nullptr;
    auto pCreateFileW = (cfw_t)tt_cached_builtin(&cfw_slot_, "kernel32", "CreateFileW");
    if (!pCreateFileW) return CF_HR_NOT_SUPPORTED_;
    DWORD access = 0x80000000u /* GENERIC_READ */;
    if (flags & 0x02u /* CF_OPEN_FILE_FLAG_WRITE_ACCESS */) access |= 0x40000000u /* GENERIC_WRITE */;
    if (flags & 0x04u /* CF_OPEN_FILE_FLAG_DELETE_ACCESS */) access |= 0x00010000u /* DELETE */;
    DWORD share = (flags & 0x01u /* CF_OPEN_FILE_FLAG_EXCLUSIVE */) ? 0u : 7u /* FILE_SHARE_READ|WRITE|DELETE */;
    HANDLE h = pCreateFileW((const WCHAR *)wpath.c_str(), access, share, nullptr,
                            3u /* OPEN_EXISTING */, 0x02000000u /* FILE_FLAG_BACKUP_SEMANTICS */, nullptr);
    if (!h || h == INVALID_HANDLE_VALUE) {
        DWORD e = tt_get_last_error();
        return e ? (HRESULT)(0x80070000u | (e & 0xFFFFu)) : E_FAIL;
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(protected_handle), h)) {
        tt_CfCloseHandle(h);
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HANDLE tt_CfGetWin32HandleFromProtectedHandle(HANDLE protected_handle)
{
    return cf_valid_handle(protected_handle) ? protected_handle : INVALID_HANDLE_VALUE;
}

static WINAPI BOOLEAN tt_CfReferenceProtectedHandle(HANDLE protected_handle)
{
    if (!cf_valid_handle(protected_handle)) return FALSE;
    tt::SysvScopedLock lk(g_cf_lock);
    auto it = g_cf_prot_refs.find(protected_handle);
    if (it != g_cf_prot_refs.end()) {
        it->second++;
        return TRUE;
    }
    constexpr size_t kCfNodeBytes = sizeof(void *) * 6 + sizeof(std::pair<const HANDLE, LONG>);
    if (!tt::try_alloc_probe(kCfNodeBytes)) return FALSE;
    g_cf_prot_refs.emplace(protected_handle, 1L);
    return TRUE;
}

static WINAPI void tt_CfReleaseProtectedHandle(HANDLE protected_handle)
{
    if (!cf_valid_handle(protected_handle)) return;
    tt::SysvScopedLock lk(g_cf_lock);
    auto it = g_cf_prot_refs.find(protected_handle);
    if (it != g_cf_prot_refs.end()) {
        if (--it->second <= 0) g_cf_prot_refs.erase(it);
    }
}

static WINAPI HRESULT tt_CfConnectSyncRoot(const WCHAR *sync_root_path, const void *cb_table, const void *cb_ctx,
                                           DWORD flags, LONGLONG *conn_key)
{
    (void)cb_table; (void)cb_ctx; (void)flags;
    if (!conn_key || !tt_poke_zero(conn_key, sizeof(LONGLONG))) return E_INVALIDARG;
    uint16_t ch = 0;
    if (!sync_root_path || !tt_peek_u16(sync_root_path, &ch) || !ch)
        return E_INVALIDARG;
    return CF_HR_NOT_SUPPORTED_;
}

static WINAPI HRESULT tt_CfDisconnectSyncRoot(LONGLONG conn_key)
{
    if (conn_key == 0) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_cf_lock);
    auto it = g_cf_conns.find(conn_key);
    if (it == g_cf_conns.end()) return CF_HR_INVALID_REQUEST_;
    g_cf_conns.erase(it);
    return S_OK;
}

static WINAPI HRESULT tt_CfRegisterSyncRoot(const WCHAR *sync_root_path, const void *reg, const void *policies, DWORD flags)
{
    (void)reg; (void)policies; (void)flags;
    uint16_t ch = 0;
    if (!sync_root_path || !tt_peek_u16(sync_root_path, &ch) || !ch)
        return E_INVALIDARG;
    return CF_HR_NOT_SUPPORTED_;
}

static WINAPI HRESULT tt_CfUnregisterSyncRoot(const WCHAR *sync_root_path)
{
    uint16_t ch = 0;
    if (!sync_root_path || !tt_peek_u16(sync_root_path, &ch) || !ch)
        return E_INVALIDARG;
    return CF_HR_NOT_FOUND_;
}

static WINAPI HRESULT tt_CfCreatePlaceholders(const WCHAR *base_dir, void *ph_arr, DWORD ph_count, DWORD flags, DWORD *entries_processed)
{
    (void)ph_arr; (void)ph_count; (void)flags;
    if (entries_processed) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(entries_processed), 0u);
    uint16_t ch = 0;
    if (!base_dir || !tt_peek_u16(base_dir, &ch) || !ch) return E_INVALIDARG;
    return CF_HR_NOT_SUPPORTED_;
}

static WINAPI HRESULT tt_CfConvertToPlaceholder(HANDLE h, const void *id, DWORD id_len, DWORD flags, LONGLONG *usn, void *ov)
{
    (void)ov;
    if (usn && !tt_poke_zero(usn, sizeof(LONGLONG))) return E_POINTER;
    if (!cf_valid_handle(h)) return CF_HR_INVALID_HANDLE_;
    if (id_len > 0 && (!id || !tt_mem_readable(id, id_len))) return E_INVALIDARG;
    tt::Ref fref;
    int fd = -1;
    if (!cf_handle_file_key(h, fref, &fd, nullptr)) return CF_HR_NOT_A_CLOUD_FILE_;
    CfPlaceholderMeta meta;
    meta.dehydrated = (flags & 0x02u /* CF_CONVERT_FLAG_DEHYDRATE */) != 0;
    meta.in_sync = (flags & 0x01u /* CF_CONVERT_FLAG_MARK_IN_SYNC */) ? 1u : 0u;
    if (id_len > 0) {
        if (!tt::try_vec_grow(meta.identity, id_len)) return E_OUTOFMEMORY;
        meta.identity.resize(id_len);
        if (!tt_probe_peek_copy(meta.identity.data(), id, id_len)) return E_INVALIDARG;
    }
    cf_save_placeholder(h, meta);
    LONGLONG one = 1;
    if (usn && !tt_probe_poke_copy(usn, &one, sizeof one)) return E_POINTER;
    return S_OK;
}

static WINAPI HRESULT tt_CfRevertPlaceholder(HANDLE h, DWORD flags, void *ov)
{
    (void)flags; (void)ov;
    if (!cf_valid_handle(h)) return CF_HR_INVALID_HANDLE_;
    if (!cf_load_placeholder(h, nullptr)) return CF_HR_NOT_A_CLOUD_FILE_;
    cf_erase_placeholder(h);
    return S_OK;
}

static WINAPI HRESULT tt_CfHydratePlaceholder(HANDLE h, LONGLONG offset, LONGLONG len, DWORD flags, void *ov)
{
    (void)flags; (void)ov;
    if (!cf_valid_handle(h)) return CF_HR_INVALID_HANDLE_;
    if (offset < 0 || len < -1) return E_INVALIDARG;
    CfPlaceholderMeta meta;
    if (!cf_load_placeholder(h, &meta)) return CF_HR_NOT_A_CLOUD_FILE_;
    meta.dehydrated = false;
    cf_save_placeholder(h, meta);
    return S_OK;
}

static WINAPI HRESULT tt_CfDehydratePlaceholder(HANDLE h, LONGLONG offset, LONGLONG len, DWORD flags, void *ov)
{
    (void)flags; (void)ov;
    if (!cf_valid_handle(h)) return CF_HR_INVALID_HANDLE_;
    if (offset < 0 || len < -1) return E_INVALIDARG;
    CfPlaceholderMeta meta;
    if (!cf_load_placeholder(h, &meta)) return CF_HR_NOT_A_CLOUD_FILE_;
    tt::Ref fref;
    int fd = -1;
    if (cf_handle_file_key(h, fref, &fd, nullptr)) {
        struct stat st{};
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > offset) {
            off_t plen = (len < 0) ? (st.st_size - (off_t)offset)
                                   : std::min<off_t>((off_t)len, st.st_size - (off_t)offset);
            if (plen > 0) {
                int fr;
                do { fr = fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, (off_t)offset, plen); }
                while (fr < 0 && errno == EINTR);
            }
        }
    }
    meta.dehydrated = true;
    cf_save_placeholder(h, meta);
    return S_OK;
}

static WINAPI HRESULT tt_CfDehydratePlaceholderEx(HANDLE h, LONGLONG offset, LONGLONG len, DWORD flags, void *ov)
{
    return tt_CfDehydratePlaceholder(h, offset, len, flags, ov);
}

static WINAPI HRESULT tt_CfUpdatePlaceholder(HANDLE h, const void *fs_meta, const void *file_id, DWORD file_id_len,
                                             const void *dehydrate_arr, DWORD dehydrate_cnt, DWORD flags,
                                             LONGLONG *usn, void *ov)
{
    (void)fs_meta; (void)file_id; (void)file_id_len; (void)dehydrate_arr; (void)dehydrate_cnt; (void)flags; (void)ov;
    if (usn) (void)tt_poke_zero(usn, sizeof(LONGLONG));
    if (!cf_valid_handle(h)) return CF_HR_INVALID_HANDLE_;
    return CF_HR_NOT_A_CLOUD_FILE_;
}

static WINAPI HRESULT tt_CfSetPinState(HANDLE h, DWORD pin_state, DWORD flags, void *ov)
{
    (void)pin_state; (void)flags; (void)ov;
    if (!cf_valid_handle(h)) return CF_HR_INVALID_HANDLE_;
    return CF_HR_NOT_A_CLOUD_FILE_;
}

static WINAPI HRESULT tt_CfSetInSyncState(HANDLE h, DWORD state, DWORD flags, LONGLONG *usn)
{
    (void)state; (void)flags;
    if (usn) (void)tt_poke_zero(usn, sizeof(LONGLONG));
    if (!cf_valid_handle(h)) return CF_HR_INVALID_HANDLE_;
    return CF_HR_NOT_A_CLOUD_FILE_;
}

static WINAPI HRESULT tt_CfExecute(const void *op_info, void *op_params)
{
    if (!op_info || !op_params || !tt_mem_readable(op_info, sizeof(DWORD)) || !tt_mem_readable(op_params, sizeof(DWORD)))
        return E_INVALIDARG;
    return CF_HR_NOT_SUPPORTED_;
}

static WINAPI HRESULT tt_CfGetPlaceholderRangeInfo(HANDLE h, DWORD info_class, LONGLONG offset, LONGLONG len,
                                                   void *buf, DWORD buf_len, DWORD *ret_len)
{
    (void)info_class; (void)offset; (void)len; (void)buf; (void)buf_len;
    if (ret_len) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ret_len), 0u);
    if (!cf_valid_handle(h)) return CF_HR_INVALID_HANDLE_;
    return CF_HR_NOT_A_CLOUD_FILE_;
}

static WINAPI HRESULT tt_CfGetPlaceholderRangeInfoForHydration(LONGLONG conn_key, LONGLONG xfer_key, LONGLONG file_id,
                                                               DWORD info_class, LONGLONG offset, LONGLONG len,
                                                               void *buf, DWORD buf_len, DWORD *ret_len)
{
    (void)conn_key; (void)xfer_key; (void)file_id; (void)info_class; (void)offset; (void)len; (void)buf; (void)buf_len;
    if (ret_len) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ret_len), 0u);
    return CF_HR_NOT_A_CLOUD_FILE_;
}

static WINAPI HRESULT tt_CfGetSyncRootInfoByPath(const WCHAR *path, DWORD info_class, void *buf, DWORD buf_len, DWORD *ret_len)
{
    (void)info_class; (void)buf; (void)buf_len;
    if (ret_len) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ret_len), 0u);
    uint16_t ch = 0;
    if (!path || !tt_peek_u16(path, &ch) || !ch) return E_INVALIDARG;
    return CF_HR_NOT_A_CLOUD_FILE_;
}

static WINAPI HRESULT tt_CfGetSyncRootInfoByHandle(HANDLE h, DWORD info_class, void *buf, DWORD buf_len, DWORD *ret_len)
{
    (void)info_class; (void)buf; (void)buf_len;
    if (ret_len) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ret_len), 0u);
    if (!cf_valid_handle(h)) return CF_HR_INVALID_HANDLE_;
    return CF_HR_NOT_A_CLOUD_FILE_;
}

static WINAPI HRESULT tt_CfGetTransferKey(HANDLE h, LONGLONG *xfer_key)
{
    if (xfer_key) (void)tt_poke_zero(xfer_key, sizeof(LONGLONG));
    if (!cf_valid_handle(h)) return CF_HR_INVALID_HANDLE_;
    return CF_HR_NOT_A_CLOUD_FILE_;
}

static WINAPI void tt_CfReleaseTransferKey(HANDLE h, LONGLONG *xfer_key)
{
    if (!cf_valid_handle(h)) return;
    if (xfer_key) (void)tt_poke_zero(xfer_key, sizeof(LONGLONG));
}

static WINAPI HRESULT tt_CfReportProviderProgress(LONGLONG conn_key, LONGLONG xfer_key, LONGLONG total, LONGLONG completed)
{
    if (conn_key == 0 || xfer_key == 0 || total < 0 || completed < 0 || completed > total)
        return E_INVALIDARG;
    tt::ScopedLock lk(g_cf_lock);
    auto it = g_cf_conns.find(conn_key);
    if (it == g_cf_conns.end()) return CF_HR_INVALID_REQUEST_;
    it->second.last_total = total;
    it->second.last_completed = completed;
    return S_OK;
}

static WINAPI HRESULT tt_CfReportProviderProgress2(LONGLONG conn_key, LONGLONG xfer_key, LONGLONG req_key,
                                                   LONGLONG total, LONGLONG completed, DWORD target_session)
{
    (void)target_session;
    if (conn_key == 0 || xfer_key == 0 || req_key == 0 || total < 0 || completed < 0 || completed > total)
        return E_INVALIDARG;
    tt::ScopedLock lk(g_cf_lock);
    auto it = g_cf_conns.find(conn_key);
    if (it == g_cf_conns.end()) return CF_HR_INVALID_REQUEST_;
    it->second.last_total = total;
    it->second.last_completed = completed;
    return S_OK;
}

static WINAPI HRESULT tt_CfReportSyncStatus(const WCHAR *sync_root_path, const void *sync_status)
{
    (void)sync_status;
    uint16_t ch = 0;
    if (!sync_root_path || !tt_peek_u16(sync_root_path, &ch) || !ch) return E_INVALIDARG;
    return CF_HR_NOT_A_CLOUD_FILE_;
}

static WINAPI HRESULT tt_CfQuerySyncProviderStatus(LONGLONG conn_key, DWORD *provider_status)
{
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(provider_status), 0u)) return E_INVALIDARG;
    if (conn_key == 0) return E_INVALIDARG;
    DWORD st = 0;
    bool found = false;
    {
        tt::ScopedLock lk(g_cf_lock);
        auto it = g_cf_conns.find(conn_key);
        if (it != g_cf_conns.end()) {
            st = it->second.status;
            found = true;
        }
    }
    if (!found) return CF_HR_INVALID_REQUEST_;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(provider_status), st)) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_CfUpdateSyncProviderStatus(LONGLONG conn_key, DWORD provider_status)
{
    if (conn_key == 0) return E_INVALIDARG;
    tt::ScopedLock lk(g_cf_lock);
    auto it = g_cf_conns.find(conn_key);
    if (it == g_cf_conns.end()) return CF_HR_INVALID_REQUEST_;
    it->second.status = provider_status;
    return S_OK;
}

static WINAPI HRESULT tt_CfGetCorrelationVector(HANDLE h, void *cv)
{
    if (!cf_valid_handle(h)) return CF_HR_INVALID_HANDLE_;
    if (!cv || !tt_mem_writable(cv, 130)) return E_INVALIDARG;
    return CF_HR_NOT_A_CLOUD_FILE_;
}

static WINAPI HRESULT tt_CfSetCorrelationVector(HANDLE h, const void *cv)
{
    if (!cf_valid_handle(h)) return CF_HR_INVALID_HANDLE_;
    if (!cv || !tt_mem_readable(cv, 130)) return E_INVALIDARG;
    return CF_HR_NOT_A_CLOUD_FILE_;
}

static WINAPI HRESULT tt_CfAbortOperation(HANDLE h, LONGLONG req_key)
{
    if (!cf_valid_handle(h)) return CF_HR_INVALID_HANDLE_;
    if (req_key == 0) return E_INVALIDARG;
    return CF_HR_NOT_A_CLOUD_FILE_;
}
static WINAPI HRESULT tt_CfOpenAppPolicy(DWORD flags, HANDLE *policy_handle)
{
    (void)flags;
    if (!tt::com_clear(policy_handle)) return E_INVALIDARG;
    return CF_HR_NOT_SUPPORTED_;
}
static WINAPI HRESULT tt_CfCloseAppPolicy(HANDLE policy_handle)
{
    if (!policy_handle || policy_handle == INVALID_HANDLE_VALUE) return CF_HR_INVALID_HANDLE_;
    tt::SysvScopedLock lk(g_cf_lock);
    if (!g_cf_policies.erase(policy_handle)) return CF_HR_INVALID_HANDLE_;
    return S_OK;
}
static WINAPI HRESULT tt_CfEnumAppPolicy(HANDLE policy_handle, void *buf, DWORD len, DWORD *ret_len)
{
    if (ret_len) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ret_len), 0u);
    if (!policy_handle || policy_handle == INVALID_HANDLE_VALUE) return CF_HR_INVALID_HANDLE_;
    if (len && (!buf || !tt_mem_writable(buf, len))) return E_INVALIDARG;
    tt::ScopedLock lk(g_cf_lock);
    if (!g_cf_policies.count(policy_handle)) return CF_HR_INVALID_HANDLE_;
    return CF_HR_NOT_SUPPORTED_;
}
static WINAPI HRESULT tt_CfSetAppPolicy(HANDLE policy_handle, const void *policy)
{
    if (!policy_handle || policy_handle == INVALID_HANDLE_VALUE) return CF_HR_INVALID_HANDLE_;
    if (!policy || !tt_mem_readable(policy, sizeof(DWORD))) return E_INVALIDARG;
    tt::ScopedLock lk(g_cf_lock);
    if (!g_cf_policies.count(policy_handle)) return CF_HR_INVALID_HANDLE_;
    return CF_HR_NOT_SUPPORTED_;
}
static WINAPI HRESULT tt_CfGetLastSyncStatus(const WCHAR *path, void *buf, DWORD len, DWORD *ret_len)
{
    if (ret_len) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ret_len), 0u);
    uint16_t ch = 0;
    if (!path || !tt_peek_u16(path, &ch) || !ch) return E_INVALIDARG;
    if (len && (!buf || !tt_mem_writable(buf, len))) return E_INVALIDARG;
    return CF_HR_NOT_A_CLOUD_FILE_;
}
static WINAPI HRESULT tt_CfHydratePlaceholderWithAttributionPrivate(HANDLE h, LONGLONG off, LONGLONG len, DWORD flags, const void *attr, void *ov)
{
    (void)flags;
    if (!cf_valid_handle(h)) return CF_HR_INVALID_HANDLE_;
    if (off < 0 || (len < 0 && len != -1)) return E_INVALIDARG;
    if (attr && !tt_mem_readable(attr, sizeof(DWORD))) return E_INVALIDARG;
    if (ov && !tt_mem_writable(ov, sizeof(void *) * 4)) return E_INVALIDARG;
    return CF_HR_NOT_A_CLOUD_FILE_;
}
static WINAPI HRESULT tt_CfOpenProgressEvent(HANDLE h, HANDLE *evt)
{
    if (!tt::com_clear(evt)) return E_INVALIDARG;
    if (!cf_valid_handle(h)) return CF_HR_INVALID_HANDLE_;
    return CF_HR_NOT_A_CLOUD_FILE_;
}
static WINAPI HRESULT tt_CfQueryProgress(HANDLE h, LONGLONG *total, LONGLONG *completed)
{
    if (total) (void)tt_poke_zero(total, sizeof(LONGLONG));
    if (completed) (void)tt_poke_zero(completed, sizeof(LONGLONG));
    if (!cf_valid_handle(h)) return CF_HR_INVALID_HANDLE_;
    return CF_HR_NOT_A_CLOUD_FILE_;
}
static WINAPI HRESULT tt_CfLockProperties(HANDLE h, DWORD flags)
{
    if (!cf_valid_handle(h)) return CF_HR_INVALID_HANDLE_;
    if (flags & ~0xFFFFu) return E_INVALIDARG;
    return CF_HR_NOT_A_CLOUD_FILE_;
}
static WINAPI HRESULT tt_CfUnlockProperties(HANDLE h, DWORD flags)
{
    if (!cf_valid_handle(h)) return CF_HR_INVALID_HANDLE_;
    if (flags & ~0xFFFFu) return E_INVALIDARG;
    return CF_HR_NOT_A_CLOUD_FILE_;
}
static WINAPI HRESULT tt_CfRetrieveProperties(HANDLE h, void *props, DWORD count, DWORD *ret_count)
{
    if (ret_count) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ret_count), 0u);
    if (!cf_valid_handle(h)) return CF_HR_INVALID_HANDLE_;
    if (count > 0 && (!props || !tt_mem_writable(props, sizeof(DWORD)))) return E_INVALIDARG;
    return CF_HR_NOT_A_CLOUD_FILE_;
}
static WINAPI HRESULT tt_CfStoreProperties(HANDLE h, const void *props, DWORD count)
{
    if (!cf_valid_handle(h)) return CF_HR_INVALID_HANDLE_;
    if (count == 0 || !props || !tt_mem_readable(props, sizeof(DWORD))) return E_INVALIDARG;
    return CF_HR_NOT_A_CLOUD_FILE_;
}
static WINAPI HRESULT tt_CfTestToggleSyncMsgThreadWaitEvent(BOOL enable)
{
    if (enable != FALSE && enable != TRUE) return E_INVALIDARG;
    tt::ScopedLock lk(g_cf_lock);
    g_cf_sync_msg_wait = (enable != FALSE);
    return CF_HR_NOT_SUPPORTED_;
}

TT_EXPORTS("cldapi", cldapi,
    TT_X(CfAbortOperation), TT_X(CfCloseAppPolicy), TT_X(CfCloseHandle),
    TT_X(CfConnectSyncRoot), TT_X(CfConvertToPlaceholder), TT_X(CfCreatePlaceholders),
    TT_X(CfDehydratePlaceholder), TT_X(CfDehydratePlaceholderEx), TT_X(CfDisconnectSyncRoot),
    TT_X(CfEnumAppPolicy), TT_X(CfExecute), TT_X(CfGetCorrelationVector),
    TT_X(CfGetLastSyncStatus), TT_X(CfGetPlaceholderInfo), TT_X(CfGetPlaceholderRangeInfo),
    TT_X(CfGetPlaceholderRangeInfoForHydration), TT_X(CfGetPlaceholderStateFromAttributeTag),
    TT_X(CfGetPlaceholderStateFromFileInfo), TT_X(CfGetPlaceholderStateFromFindData),
    TT_X(CfGetPlatformInfo), TT_X(CfGetSyncRootInfoByHandle), TT_X(CfGetSyncRootInfoByPath),
    TT_X(CfGetTransferKey), TT_X(CfGetWin32HandleFromProtectedHandle),
    TT_X(CfHydratePlaceholder), TT_X(CfHydratePlaceholderWithAttributionPrivate),
    TT_X(CfLockProperties), TT_X(CfOpenAppPolicy), TT_X(CfOpenFileWithOplock),
    TT_X(CfOpenProgressEvent), TT_X(CfQueryProgress), TT_X(CfQuerySyncProviderStatus),
    TT_X(CfReferenceProtectedHandle), TT_X(CfRegisterSyncRoot), TT_X(CfReleaseProtectedHandle),
    TT_X(CfReleaseTransferKey), TT_X(CfReportProviderProgress), TT_X(CfReportProviderProgress2),
    TT_X(CfReportSyncStatus), TT_X(CfRetrieveProperties), TT_X(CfRevertPlaceholder),
    TT_X(CfSetAppPolicy), TT_X(CfSetCorrelationVector), TT_X(CfSetInSyncState),
    TT_X(CfSetPinState), TT_X(CfStoreProperties), TT_X(CfTestToggleSyncMsgThreadWaitEvent),
    TT_X(CfUnlockProperties), TT_X(CfUnregisterSyncRoot), TT_X(CfUpdatePlaceholder),
    TT_X(CfUpdateSyncProviderStatus))

/* ================================================================== 6. vdmdbg.dll */

static WINAPI INT tt_VDMEnumProcessWOW(void *fp, LPARAM lparam)
{
    (void)lparam;
    if (!fp || !tt_mem_readable(fp, 1)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    /* No 16-bit NTVDM/WOW16 subsystems are active on Win32/x64 */
    return 0;
}

static WINAPI INT tt_VDMEnumTaskWOW(DWORD pid, void *fp, LPARAM lparam)
{
    (void)lparam;
    if (pid == 0 || !fp || !tt_mem_readable(fp, 1)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    typedef HANDLE (WINAPI *op_t)(DWORD, BOOL, DWORD);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    static void *op_slot_ = nullptr, *ch_slot_ = nullptr;
    auto pOp = (op_t)tt_cached_builtin(&op_slot_, "kernel32", "OpenProcess");
    auto pCh = (ch_t)tt_cached_builtin(&ch_slot_, "kernel32", "CloseHandle");
    if (pOp) {
        HANDLE hp = pOp(0x1000u /* PROCESS_QUERY_LIMITED_INFORMATION */, FALSE, pid);
        if (!hp) return 0;
        if (pCh) pCh(hp);
    }
    return 0;
}

#pragma pack(push, 4)
struct VDM_MODULEENTRY_ {
    DWORD  dwSize;
    char   szModule[10];
    HANDLE hModule;
    WORD   wcUsage;
    char   szExePath[256];
    WORD   wNext;
};
struct VDM_GLOBALENTRY_ {
    DWORD  dwSize;
    DWORD  dwAddress;
    DWORD  dwBlockSize;
    HANDLE hBlock;
    WORD   wcLock;
    WORD   wcPageLock;
    WORD   wFlags;
    BOOL   wHeapPresent;
    HANDLE hOwner;
    WORD   wType;
    WORD   wData;
    DWORD  dwNext;
    DWORD  dwNextAlt;
};
#pragma pack(pop)

static bool vdm_valid_process(HANDLE hProcess)
{
    if (!hProcess) return false;
    typedef DWORD (WINAPI *gpid_t)(HANDLE);
    static void *s;
    auto fn = (gpid_t)tt_cached_builtin(&s, "kernel32", "GetProcessId");
    return fn && fn(hProcess) != 0;
}

static bool vdm_valid_thread(HANDLE hThread)
{
    if (!hThread) return false;
    typedef DWORD (WINAPI *gtid_t)(HANDLE);
    static void *s;
    auto fn = (gtid_t)tt_cached_builtin(&s, "kernel32", "GetThreadId");
    return fn && fn(hThread) != 0;
}

static bool vdm_valid_pid(DWORD pid)
{
    if (pid == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return false;
    }
    typedef HANDLE (WINAPI *op_t)(DWORD, BOOL, DWORD);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    static void *s1, *s2;
    auto pOp = (op_t)tt_cached_builtin(&s1, "kernel32", "OpenProcess");
    auto pCh = (ch_t)tt_cached_builtin(&s2, "kernel32", "CloseHandle");
    if (!pOp) return false;
    HANDLE hp = pOp(0x1000u /* PROCESS_QUERY_LIMITED_INFORMATION */, FALSE, pid);
    if (!hp) return false;
    if (pCh) pCh(hp);
    return true;
}

static WINAPI INT tt_VDMEnumTaskWOWEx(DWORD pid, void *fp, LPARAM lparam)
{
    (void)lparam;
    if (pid == 0 || !fp || !tt_mem_readable(fp, 1)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (!vdm_valid_pid(pid)) return 0;
    return 0;
}

static WINAPI BOOL tt_VDMBreakThread(HANDLE hProcess, HANDLE hThread)
{
    if (!vdm_valid_process(hProcess) || !vdm_valid_thread(hThread)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_VDMDetectWOW(void)
{ return FALSE; }
static WINAPI BOOL tt_VDMKillWOW(void)
{ tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
static WINAPI BOOL tt_VDMGetModuleSelector(HANDLE hProcess, HANDLE hThread, UINT wSeg, char *lpModName, WORD *lpSel)
{
    (void)hProcess; (void)hThread; (void)wSeg; (void)lpModName;
    if (lpSel) (void)tt_poke_zero(lpSel, sizeof(WORD));
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI ULONG tt_VDMGetPointer(HANDLE hProcess, HANDLE hThread, WORD wSel, DWORD dwOff, BOOL fProt)
{
    (void)wSel; (void)dwOff; (void)fProt;
    if (!vdm_valid_process(hProcess) || (hThread && !vdm_valid_thread(hThread))) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return 0;
}
static WINAPI BOOL tt_VDMGetSelectorModule(HANDLE hProcess, HANDLE hThread, WORD wSel, UINT *lpSeg, char *lpModName, UINT nNameSize, char *lpModPath, UINT nPathSize)
{
    (void)hProcess; (void)hThread; (void)wSel; (void)lpModName; (void)nNameSize; (void)lpModPath; (void)nPathSize;
    if (lpSeg) (void)tt::com_poke_u32_ms(lpSeg, 0u);
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_VDMGetThreadContext(HANDLE hThread, void *lpContext)
{
    if (!vdm_valid_thread(hThread)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!lpContext || !tt_mem_writable(lpContext, 204 /* sizeof(VDMCONTEXT) */)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_VDMSetThreadContext(HANDLE hThread, const void *lpContext)
{
    if (!vdm_valid_thread(hThread)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!lpContext || !tt_mem_readable(lpContext, 204 /* sizeof(VDMCONTEXT) */)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_VDMGetThreadSelectorEntry(HANDLE hProcess, HANDLE hThread, WORD wSel, void *lpSelEntry)
{
    (void)wSel;
    if (!vdm_valid_process(hProcess) || !vdm_valid_thread(hThread)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!lpSelEntry || !tt_poke_zero(lpSelEntry, 8 /* sizeof(VDMLDT_ENTRY) */)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static BOOL vdm_enum_global_validate(HANDLE hProcess, HANDLE hThread, void *lpGlobal, WORD wFlags, void *lpEventProc)
{
    if (!vdm_valid_process(hProcess) || !vdm_valid_thread(hThread)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    uint32_t sz = 0;
    if (!lpGlobal || !tt_mem_writable(lpGlobal, sizeof(VDM_GLOBALENTRY_)) || wFlags > 2 /* GLOBAL_FREE */
        || (lpEventProc && !tt_mem_readable(lpEventProc, 1)) || !tt_peek_u32(lpGlobal, &sz)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (sz < sizeof(VDM_GLOBALENTRY_)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NO_MORE_FILES);
    return FALSE;
}
static WINAPI BOOL tt_VDMGlobalFirst(HANDLE hProcess, HANDLE hThread, void *lpGlobal, WORD wFlags, void *lpEventProc, void *lpData)
{
    (void)lpData;
    return vdm_enum_global_validate(hProcess, hThread, lpGlobal, wFlags, lpEventProc);
}
static WINAPI BOOL tt_VDMGlobalNext(HANDLE hProcess, HANDLE hThread, void *lpGlobal, WORD wFlags, void *lpEventProc, void *lpData)
{
    (void)lpData;
    return vdm_enum_global_validate(hProcess, hThread, lpGlobal, wFlags, lpEventProc);
}
static BOOL vdm_enum_module_validate(HANDLE hProcess, HANDLE hThread, void *lpMod, void *lpEventProc)
{
    if (!vdm_valid_process(hProcess) || !vdm_valid_thread(hThread)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    uint32_t sz = 0;
    if (!lpMod || !tt_mem_writable(lpMod, sizeof(VDM_MODULEENTRY_))
        || (lpEventProc && !tt_mem_readable(lpEventProc, 1)) || !tt_peek_u32(lpMod, &sz)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (sz < sizeof(VDM_MODULEENTRY_)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NO_MORE_FILES);
    return FALSE;
}
static WINAPI BOOL tt_VDMModuleFirst(HANDLE hProcess, HANDLE hThread, void *lpMod, void *lpEventProc, void *lpData)
{
    (void)lpData;
    return vdm_enum_module_validate(hProcess, hThread, lpMod, lpEventProc);
}
static WINAPI BOOL tt_VDMModuleNext(HANDLE hProcess, HANDLE hThread, void *lpMod, void *lpEventProc, void *lpData)
{
    (void)lpData;
    return vdm_enum_module_validate(hProcess, hThread, lpMod, lpEventProc);
}
static WINAPI BOOL tt_VDMProcessException(void *lpDebugEvent)
{
    /* DEBUG_EVENT: dwDebugEventCode (0), dwProcessId (4), dwThreadId (8),
     * 4B pad on x64 before u.Exception.ExceptionRecord.ExceptionCode (x64: 16, i386: 12). */
    constexpr size_t kExcOff = TT_64 ? 16u : 12u;
    uint32_t dwCode = 0, dwExc = 0;
    if (!lpDebugEvent || !tt_mem_readable(lpDebugEvent, kExcOff + sizeof(DWORD)) ||
        !tt_peek_u32(lpDebugEvent, &dwCode) || !tt_peek_u32((const BYTE *)lpDebugEvent + kExcOff, &dwExc)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (dwCode == 1u /* EXCEPTION_DEBUG_EVENT */ && dwExc == 0x40000005u /* STATUS_VDM_EVENT */)
        tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_VDMStartTaskInWOW(DWORD pid, char *lpCmdLine, WORD wShow)
{
    (void)wShow;
    if (pid == 0 || !lpCmdLine || !tt_mem_readable(lpCmdLine, 1)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!vdm_valid_pid(pid)) return FALSE;
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_VDMTerminateTaskWOW(DWORD pid, WORD htask)
{
    if (pid == 0 || htask == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!vdm_valid_pid(pid)) return FALSE;
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

TT_EXPORTS("vdmdbg", vdmdbg,
    TT_X(VDMBreakThread), TT_X(VDMDetectWOW), TT_X(VDMEnumProcessWOW),
    TT_X(VDMEnumTaskWOW), TT_X(VDMEnumTaskWOWEx), TT_X(VDMGetModuleSelector),
    TT_X(VDMGetPointer), TT_X(VDMGetSelectorModule), TT_X(VDMGetThreadContext),
    TT_X(VDMGetThreadSelectorEntry), TT_X(VDMGlobalFirst), TT_X(VDMGlobalNext),
    TT_X(VDMKillWOW), TT_X(VDMModuleFirst), TT_X(VDMModuleNext),
    TT_X(VDMProcessException), TT_X(VDMSetThreadContext), TT_X(VDMStartTaskInWOW),
    TT_X(VDMTerminateTaskWOW))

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
std::set<DWORD> g_sr_points;
bool g_sr_globally_enabled = true;
std::map<char, bool> g_sr_drive_enabled;
DWORD g_sr_system_id_gen = 1;

DWORD sr_validate_drive(const WCHAR *pszDrive, char *out_drive)
{
    *out_drive = 0;
    if (!pszDrive) return ERROR_SUCCESS;
    std::u16string d;
    if (!tt_peek_guest_wstr(pszDrive, d)) return ERROR_INVALID_PARAMETER;
    const size_t len = d.size();
    if (len == 0) return ERROR_SUCCESS;
    WCHAR c = (WCHAR)d[0];
    if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) || len < 2 || d[1] != u':')
        return 15u /* ERROR_INVALID_DRIVE */;
    if (len > 3 || (len == 3 && d[2] != u'\\' && d[2] != u'/'))
        return 15u /* ERROR_INVALID_DRIVE */;
    WCHAR root[4] = { (WCHAR)tt_ascii_toupper((uint32_t)c), ':', '\\', 0 };
    typedef UINT (WINAPI *gdt_t)(const WCHAR *);
    static void *s_;
    auto gdt = (gdt_t)tt_cached_builtin(&s_, "kernel32", "GetDriveTypeW");
    if (gdt && gdt(root) <= 1u /* DRIVE_UNKNOWN / DRIVE_NO_ROOT_DIR */)
        return 15u /* ERROR_INVALID_DRIVE */;
    *out_drive = (char)tt_ascii_toupper((uint32_t)c);
    return ERROR_SUCCESS;
}

DWORD sr_set_enabled(const WCHAR *pszDrive, bool enable)
{
    char drv = 0;
    DWORD err = sr_validate_drive(pszDrive, &drv);
    if (err != ERROR_SUCCESS) return err;
    tt::SysvScopedLock lk(g_sr_lock);
    if (drv == 0) {
        g_sr_globally_enabled = enable;
        g_sr_drive_enabled.clear();
        if (!enable) g_sr_points.clear();
    } else {
        auto it = g_sr_drive_enabled.find(drv);
        if (it != g_sr_drive_enabled.end()) {
            it->second = enable;
        } else {
            if (!tt::try_alloc_probe(sizeof(decltype(g_sr_drive_enabled)::value_type) + sizeof(void *) * 4u + 64u))
                return ERROR_NOT_ENOUGH_MEMORY;
            g_sr_drive_enabled.emplace(drv, enable);
        }
        if (drv == 'C' && enable) g_sr_globally_enabled = true;
    }
    return ERROR_SUCCESS;
}

BOOL sr_set_restore_point(DWORD event_type, LONGLONG seq_in, STATEMGRSTATUS_ *status)
{
    if (!status || !tt_mem_writable(status, sizeof(*status))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (event_type < 100 || event_type > 103) {
        STATEMGRSTATUS_ out = { ERROR_INVALID_DATA, 0 };
        (void)tt_probe_poke_copy(status, &out, sizeof out);
        tt_set_last_error(ERROR_INVALID_DATA);
        return FALSE;
    }
    bool enabled = false;
    bool oom = false;
    LONGLONG seq_out = seq_in;
    {
        tt::SysvScopedLock lk(g_sr_lock);
        enabled = g_sr_globally_enabled;
        if (enabled && (event_type == 100 /* BEGIN_SYSTEM_CHANGE */ || event_type == 102 /* BEGIN_NESTED_SYSTEM_CHANGE */)) {
            if (!tt::try_alloc_probe(sizeof(decltype(g_sr_points)::value_type) + sizeof(void *) * 4u + 64u)) {
                oom = true;
            } else {
                seq_out = g_sr_next_seq++;
                g_sr_points.insert((DWORD)seq_out);
            }
        }
    }
    if (oom) {
        STATEMGRSTATUS_ out = { ERROR_NOT_ENOUGH_MEMORY, 0 };
        (void)tt_probe_poke_copy(status, &out, sizeof out);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!enabled) {
        STATEMGRSTATUS_ out = { 1058u /* ERROR_SERVICE_DISABLED */, 0 };
        (void)tt_probe_poke_copy(status, &out, sizeof out);
        tt_set_last_error(1058u);
        return FALSE;
    }
    STATEMGRSTATUS_ out = { ERROR_SUCCESS, seq_out };
    if (!tt_probe_poke_copy(status, &out, sizeof out)) {
        if (event_type == 100 || event_type == 102) {
            tt::SysvScopedLock lk(g_sr_lock);
            g_sr_points.erase((DWORD)seq_out);
        }
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}
} /* anonymous namespace */

static WINAPI BOOL tt_SRSetRestorePointW(RESTOREPOINTINFOW_ *spec, STATEMGRSTATUS_ *status)
{
    RESTOREPOINTINFOW_ snap{};
    if (!spec || !tt_probe_peek_copy(&snap, spec, sizeof(snap))) {
        if (status) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&status->nStatus), ERROR_INVALID_DATA);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return sr_set_restore_point(snap.dwEventType, snap.llSequenceNumber, status);
}

static WINAPI BOOL tt_SRSetRestorePointA(RESTOREPOINTINFOA_ *spec, STATEMGRSTATUS_ *status)
{
    RESTOREPOINTINFOA_ snap{};
    if (!spec || !tt_probe_peek_copy(&snap, spec, sizeof(snap))) {
        if (status) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&status->nStatus), ERROR_INVALID_DATA);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return sr_set_restore_point(snap.dwEventType, snap.llSequenceNumber, status);
}

static WINAPI BOOL tt_SRSetRestorePointInternal(RESTOREPOINTINFOW_ *spec, STATEMGRSTATUS_ *status, BOOL fForceSwitch)
{
    (void)fForceSwitch;
    return tt_SRSetRestorePointW(spec, status);
}

static WINAPI DWORD tt_SRRemoveRestorePoint(DWORD dwRPNum)
{
    tt::SysvScopedLock lk(g_sr_lock);
    return g_sr_points.erase(dwRPNum) ? ERROR_SUCCESS : ERROR_INVALID_DATA;
}

static WINAPI DWORD tt_EnableSR(const WCHAR *pszDrive)
{ return sr_set_enabled(pszDrive, true); }
static WINAPI DWORD tt_EnableSREx(const WCHAR *pszDrive, BOOL fWait)
{ (void)fWait; return sr_set_enabled(pszDrive, true); }
static WINAPI DWORD tt_EnableSRInternal(const WCHAR *pszDrive, BOOL fWait)
{ (void)fWait; return sr_set_enabled(pszDrive, true); }
static WINAPI DWORD tt_DisableSR(const WCHAR *pszDrive)
{ return sr_set_enabled(pszDrive, false); }
static WINAPI DWORD tt_DisableSRInternal(const WCHAR *pszDrive, BOOL fWait)
{ (void)fWait; return sr_set_enabled(pszDrive, false); }
static WINAPI DWORD tt_SRNewSystemId(void)
{
    tt::ScopedLock lk(g_sr_lock);
    g_sr_system_id_gen++;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_SetSRStateAfterSetup(const WCHAR *pszDrive)
{
    char drv = 0;
    DWORD err = sr_validate_drive(pszDrive, &drv);
    if (err != ERROR_SUCCESS) return err;
    tt::SysvScopedLock lk(g_sr_lock);
    if (drv) {
        auto it = g_sr_drive_enabled.find(drv);
        if (it != g_sr_drive_enabled.end()) {
            it->second = true;
        } else {
            if (!tt::try_alloc_probe(sizeof(decltype(g_sr_drive_enabled)::value_type) + sizeof(void *) * 4u + 64u))
                return ERROR_NOT_ENOUGH_MEMORY;
            g_sr_drive_enabled.emplace(drv, true);
        }
    }
    g_sr_globally_enabled = true;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_SysprepCleanup(void)
{
    tt::SysvScopedLock lk(g_sr_lock);
    g_sr_points.clear();
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_SysprepGeneralize(void)
{
    tt::SysvScopedLock lk(g_sr_lock);
    g_sr_points.clear();
    g_sr_system_id_gen++;
    return ERROR_SUCCESS;
}

TT_EXPORTS("srclient", srclient,
    TT_X(DisableSR), TT_X(DisableSRInternal), TT_X(EnableSR), TT_X(EnableSREx),
    TT_X(EnableSRInternal), TT_X(SRNewSystemId), TT_X(SRRemoveRestorePoint),
    TT_X(SRSetRestorePointA), TT_X(SRSetRestorePointInternal), TT_X(SRSetRestorePointW),
    TT_X(SetSRStateAfterSetup), TT_X(SysprepCleanup), TT_X(SysprepGeneralize))

/* ================================================================== 8. wofutil.dll */

namespace {
struct WofWimEntry {
    ULONGLONG id = 0;
    std::u16string volume;
    std::u16string wim_path;
    DWORD wim_type = 0;
    DWORD wim_index = 0;
    bool suspended = false;
};
struct WofFileMeta {
    ULONG provider = 0;
    std::vector<BYTE> info;
};
pthread_mutex_t g_wof_lock = PTHREAD_MUTEX_INITIALIZER;
ULONGLONG g_wof_next_id = 1;
std::map<uint64_t, WofWimEntry> g_wof_wims;
std::map<std::pair<dev_t, ino_t>, WofFileMeta> g_wof_files;

bool wof_load_file_meta(const char *up, const struct stat &st, WofFileMeta *out)
{
    std::pair<dev_t, ino_t> key{ st.st_dev, st.st_ino };
    {
        tt::SysvScopedLock lk(g_wof_lock);
        auto it = g_wof_files.find(key);
        if (it != g_wof_files.end()) {
            if (out) *out = it->second;
            return true;
        }
    }
    ssize_t sz = getxattr(up, "user.titania.wof", nullptr, 0);
    if (sz < 4) return false;
    std::vector<BYTE> raw((size_t)sz);
    if (getxattr(up, "user.titania.wof", raw.data(), raw.size()) != sz) return false;
    if (out) {
        out->provider = tt_rd32_le(raw.data());
        out->info.assign(raw.begin() + 4, raw.end());
    }
    return true;
}
}

static WINAPI HRESULT tt_WofIsExternalFile(const WCHAR *filepath, BOOL *is_external, ULONG *provider,
                                           void *ext_info, ULONG *buf_len)
{
    std::u16string wpath;
    if (!filepath || !tt_read_guest_wstr(filepath, wpath)) return E_INVALIDARG;
    if (wpath.empty()) return (HRESULT)0x80070003u; /* Win11 26100 S145-OPEN-7: ERROR_PATH_NOT_FOUND */
    if (is_external && !tt_mem_writable(is_external, sizeof(*is_external))) return E_POINTER;
    if (provider && !tt_mem_writable(provider, sizeof(*provider))) return E_POINTER;
    if (buf_len && !tt_mem_writable(buf_len, sizeof(*buf_len))) return E_POINTER;
    tt::U8 u(reinterpret_cast<const WCHAR *>(wpath.c_str()));
    if (!u.c_str()) return E_OUTOFMEMORY;
    char *up = tt_win_to_unix(u.c_str());
    if (!up) return (HRESULT)0x80070002u;
    struct stat st{};
    bool exists = (stat(up, &st) == 0);
    WofFileMeta meta;
    bool has_wof = exists && wof_load_file_meta(up, st, &meta);
    free(up);
    if (!exists) return (HRESULT)0x80070002u; /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
    if (!has_wof) {
        BOOL f = FALSE;
        ULONG z = 0;
        if (is_external && !tt_probe_poke_copy(is_external, &f, sizeof f)) return E_POINTER;
        if (provider && !tt_probe_poke_copy(provider, &z, sizeof z)) return E_POINTER;
        if (buf_len && !tt_probe_poke_copy(buf_len, &z, sizeof z)) return E_POINTER;
        return S_OK;
    }
    if (buf_len) {
        ULONG cap = 0;
        if (!tt_probe_peek_copy(&cap, buf_len, sizeof cap)) return E_POINTER;
        ULONG need = (ULONG)meta.info.size();
        if (ext_info && need > 0 && cap >= need && !tt_mem_writable(ext_info, need)) return E_POINTER;
        BOOL t = TRUE;
        if (is_external && !tt_probe_poke_copy(is_external, &t, sizeof t)) return E_POINTER;
        if (provider && !tt_probe_poke_copy(provider, &meta.provider, sizeof meta.provider)) return E_POINTER;
        if (!tt_probe_poke_copy(buf_len, &need, sizeof need)) return E_POINTER;
        if (ext_info && need > 0) {
            if (cap < need) return (HRESULT)0x8007007Au /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */;
            if (!tt_probe_poke_copy(ext_info, meta.info.data(), need)) return E_POINTER;
        }
        return S_OK;
    }
    BOOL t = TRUE;
    if (is_external && !tt_probe_poke_copy(is_external, &t, sizeof t)) return E_POINTER;
    if (provider && !tt_probe_poke_copy(provider, &meta.provider, sizeof meta.provider)) return E_POINTER;
    return S_OK;
}

static WINAPI BOOL tt_WofShouldCompressBinaries(const WCHAR *volume, ULONG *algorithm)
{
    /* Win11 26100 S145-OPEN-7: leaves LastError untouched on NULL/invalid params */
    WCHAR ch = 0;
    ULONG z = 0;
    if (!volume || !tt_probe_peek_copy(&ch, volume, sizeof ch) || !ch || !algorithm || !tt_probe_poke_copy(algorithm, &z, sizeof z))
        return FALSE;
    return FALSE;
}

static WINAPI HRESULT tt_WofEnumEntries(const WCHAR *volume, ULONG provider, void *enum_proc, void *user_data)
{
    (void)user_data;
    WCHAR ch = 0;
    if (!volume || !tt_probe_peek_copy(&ch, volume, sizeof ch) || !ch || !enum_proc) return E_INVALIDARG;
    if (provider != 1 && provider != 2) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_WofFileEnumFiles(const WCHAR *volume, ULONG algorithm, void *enum_proc, void *user_data)
{
    (void)algorithm; (void)user_data;
    WCHAR ch = 0;
    if (!volume || !tt_probe_peek_copy(&ch, volume, sizeof ch) || !ch || !enum_proc) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_WofGetDriverVersion(HANDLE file_or_volume, ULONG provider, ULONG *wof_version)
{
    if (!wof_version || !tt_mem_writable(wof_version, sizeof(ULONG))) return E_POINTER;
    if (!file_or_volume || tt_is_pseudo_handle(file_or_volume) || !tt::handle(file_or_volume))
        return (HRESULT)0x80070006u;
    if (provider != 1 && provider != 2) return E_INVALIDARG;
    ULONG ver = 1;
    if (!tt_probe_poke_copy(wof_version, &ver, sizeof ver)) return E_POINTER;
    return S_OK;
}

static WINAPI HRESULT tt_WofSetFileDataLocation(HANDLE file_handle, ULONG provider, void *ext_info, ULONG length)
{
    if (!file_handle || tt_is_pseudo_handle(file_handle)) return (HRESULT)0x80070006u;
    tt::Ref ref = tt::handle(file_handle, TT_OBJ_FILE);
    if (!ref || ref->u.file.fd < 0) return (HRESULT)0x80070006u;
    if ((provider != 1 && provider != 2) || !ext_info || !length)
        return E_INVALIDARG;
    struct stat st{};
    if (fstat(ref->u.file.fd, &st) != 0) return (HRESULT)0x80070006u;
    ULONG copy_len = length;
    if (provider == 2 /* WOF_PROVIDER_FILE */) {
        /* Win11 reads only the fixed 8-byte WOF_FILE_COMPRESSION_INFO_V1 and rejects <1-cluster files. */
        if (length < 8u || !tt_mem_readable(ext_info, 8u)) return E_INVALIDARG;
        if (st.st_size < 4096) return (HRESULT)0x80070158u /* ERROR_COMPRESSION_NOT_BENEFICIAL */;
        copy_len = 8u;
    } else {
        if (!tt_mem_readable(ext_info, length)) return E_INVALIDARG;
    }
    size_t raw_sz = 0;
    if (!tt::checked_add((size_t)copy_len, (size_t)4u, &raw_sz)) return E_INVALIDARG;
    WofFileMeta meta;
    meta.provider = provider;
    if (!tt::try_vec_grow(meta.info, copy_len)) return E_OUTOFMEMORY;
    meta.info.resize(copy_len);
    if (!tt_peek_copy(meta.info.data(), ext_info, copy_len)) return E_INVALIDARG;
    std::vector<BYTE> raw;
    if (!tt::try_vec_grow(raw, raw_sz)) return E_OUTOFMEMORY;
    raw.resize(raw_sz);
    tt_wr32_le(raw.data(), provider);
    memcpy(raw.data() + 4, meta.info.data(), copy_len);
    (void)fsetxattr(ref->u.file.fd, "user.titania.wof", raw.data(), raw.size(), 0);
    const std::pair<dev_t, ino_t> key{ st.st_dev, st.st_ino };
    tt::SysvScopedLock lk(g_wof_lock);
    auto it = g_wof_files.find(key);
    if (it != g_wof_files.end()) {
        it->second = std::move(meta);
    } else {
        constexpr size_t kWofNodeBytes = sizeof(void *) * 6 + sizeof(std::pair<const std::pair<dev_t, ino_t>, WofFileMeta>);
        if (!tt::try_alloc_probe(kWofNodeBytes)) return E_OUTOFMEMORY;
        g_wof_files.emplace(key, std::move(meta));
    }
    return S_OK;
}

static WINAPI HRESULT tt_WofWimAddEntry(const WCHAR *volume, const WCHAR *wim_path, DWORD wim_type, DWORD wim_index, ULONGLONG *data_source_id)
{
    ULONGLONG z = 0;
    if (!data_source_id || !tt_probe_poke_copy(data_source_id, &z, sizeof z)) return E_POINTER;
    std::u16string vol, wim;
    if (!tt_read_guest_wstr(volume, vol) || vol.empty() || !tt_read_guest_wstr(wim_path, wim) || wim.empty())
        return E_INVALIDARG;
    tt::U8 u(reinterpret_cast<const WCHAR *>(wim.c_str()));
    if (!u.c_str()) return E_OUTOFMEMORY;
    char *up = tt_win_to_unix(u.c_str());
    if (!up) return (HRESULT)0x80070002u;
    struct stat st{};
    bool exists = (stat(up, &st) == 0 && !S_ISDIR(st.st_mode));
    free(up);
    if (!exists) return (HRESULT)0x80070002u; /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
    ULONGLONG id = 0;
    {
        tt::SysvScopedLock lk(g_wof_lock);
        if (!tt::try_alloc_probe(sizeof(decltype(g_wof_wims)::value_type) + sizeof(void *) * 4u + 64u)) return E_OUTOFMEMORY;
        id = g_wof_next_id++;
        g_wof_wims[id] = WofWimEntry{ id, std::move(vol), std::move(wim), wim_type, wim_index, false };
    }
    if (!tt_probe_poke_copy(data_source_id, &id, sizeof id)) {
        tt::SysvScopedLock lk(g_wof_lock);
        g_wof_wims.erase(id);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_WofWimEnumFiles(const WCHAR *volume, ULONGLONG data_source_id, void *enum_proc, void *user_data)
{
    (void)data_source_id; (void)user_data;
    WCHAR ch = 0;
    if (!volume || !tt_probe_peek_copy(&ch, volume, sizeof ch) || !ch || !enum_proc) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_WofWimRemoveEntry(const WCHAR *volume, ULONGLONG data_source_id)
{
    std::u16string vol;
    if (!tt_read_guest_wstr(volume, vol) || vol.empty()) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_wof_lock);
    return g_wof_wims.erase(data_source_id) ? S_OK : (HRESULT)0x80070002u;
}

static WINAPI HRESULT tt_WofWimSuspendEntry(const WCHAR *volume, ULONGLONG data_source_id)
{
    std::u16string vol;
    if (!tt_read_guest_wstr(volume, vol) || vol.empty()) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_wof_lock);
    auto it = g_wof_wims.find(data_source_id);
    if (it == g_wof_wims.end()) return (HRESULT)0x80070002u;
    it->second.suspended = true;
    return S_OK;
}

static WINAPI HRESULT tt_WofWimUpdateEntry(const WCHAR *volume, ULONGLONG data_source_id, const WCHAR *new_wim_path)
{
    std::u16string vol, nw;
    if (!tt_read_guest_wstr(volume, vol) || vol.empty() || !tt_read_guest_wstr(new_wim_path, nw) || nw.empty())
        return E_INVALIDARG;
    tt::SysvScopedLock lk(g_wof_lock);
    auto it = g_wof_wims.find(data_source_id);
    if (it == g_wof_wims.end()) return (HRESULT)0x80070002u;
    it->second.wim_path = std::move(nw);
    return S_OK;
}

TT_EXPORTS("wofutil", wofutil,
    TT_X(WofEnumEntries), TT_X(WofFileEnumFiles), TT_X(WofGetDriverVersion),
    TT_X(WofIsExternalFile), TT_X(WofSetFileDataLocation), TT_X(WofShouldCompressBinaries),
    TT_X(WofWimAddEntry), TT_X(WofWimEnumFiles), TT_X(WofWimRemoveEntry),
    TT_X(WofWimSuspendEntry), TT_X(WofWimUpdateEntry))
