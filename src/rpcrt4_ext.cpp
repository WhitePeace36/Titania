/*
 * rpcrt4 runtime extensions:
 *  - DCE error text lookup (DceErrorInqTextA/W)
 *  - Asynchronous RPC call state management (RpcAsync* + legacy Rpc*Async* aliases, I_RpcAsync*)
 *  - Client/server authentication inquiry & registration (RpcBindingInqAuthInfo*, RpcBindingInqAuthClientEx*,
 *    RpcBindingServerFromClient, RpcServerInqDefaultPrincNameA/W, RpcServerRegisterAuthInfoA/W)
 *  - Extended error info enumeration & serialization (RpcError*)
 *  - RPC management, protocol sequences, object type mapping, server listening (RpcIfInqId, RpcMgmt*,
 *    RpcNetwork*, RpcProtseqVectorFree*, RpcObjectSetType, RpcServerUseProtseqEpEx*, RpcSsDontSerializeContext)
 *  - DCE 1.1 protocol tower construction & explosion (TowerConstruct, TowerExplode)
 *  - Low-level I_Rpc* transport/memory/async/status/window/UUID helpers
 */
#include "ndr.h"
#include <arpa/inet.h>
#include <pthread.h>
#include <string.h>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace ndr;

namespace {

template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

constexpr ULONG RPC_S_ASYNC_CALL_PENDING_ = 997;
constexpr ULONG RPC_S_CALL_CANCELLED_ = 1818;
constexpr ULONG RPC_S_OK_LOCAL = 0;
constexpr ULONG RPC_S_ENTRY_NOT_FOUND_ = 1761;
constexpr ULONG RPC_S_NOT_CANCELLED_ = 1826;
constexpr ULONG RPC_S_INVALID_TIMEOUT_ = 1709;
constexpr ULONG RPC_S_NO_MORE_ENTRIES_ = 1772;
constexpr ULONG RPC_S_OUT_OF_MEMORY_ = 14;

char *rpc_dup_a(const std::string &s)
{
    char *p = (char *)tt_heap_alloc(s.size() + 1, false);
    if (p) memcpy(p, s.c_str(), s.size() + 1);
    return p;
}
WCHAR *rpc_dup_w(const std::string &s)
{
    int n = tt_utf8_to_utf16(s.c_str(), -1, nullptr, 0);
    WCHAR *p = (WCHAR *)tt_heap_alloc((size_t)(n > 0 ? n : 1) * sizeof(WCHAR), false);
    if (p) { if (n > 0) tt_utf8_to_utf16(s.c_str(), -1, p, n); else p[0] = 0; }
    return p;
}
std::string rpc_from_w(const WCHAR *w)
{
    if (!w) return std::string();
    tt::U8 u(w);
    return u.c_str() ? std::string(u.c_str()) : std::string();
}
std::string rpc_lower(std::string s)
{
    for (char &c : s) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    return s;
}

/* ---- RPC_ASYNC_STATE ---- */
struct RPC_ASYNC_STATE_ {
    unsigned int Size;
    ULONG Signature;
    LONG Lock;
    ULONG Flags;
    void *StubInfo;
    void *UserInfo;
    void *RuntimeInfo;
    int Event;
    int NotificationType;
    union {
        struct { void *NotificationRoutine; HANDLE hThread; } APC;
        struct { HANDLE hIOPort; DWORD dwNumberOfBytesTransferred; DWORD_PTR dwCompletionKey; void *lpOverlapped; } IOC;
        struct { HWND hWnd; UINT Msg; } Hwnd;
        HANDLE hEvent;
        void *NotificationRoutine;
    } u;
    LONG_PTR Reserved[4];
};
constexpr ULONG RPC_ASYNC_SIG = 0x43595341u; /* 'ASYC' */
constexpr LONG_PTR ASYNC_ST_PENDING = (LONG_PTR)RPC_S_ASYNC_CALL_PENDING_;

void async_notify(RPC_ASYNC_STATE_ *as)
{
    if (!as) return;
    if (as->NotificationType == 1 /* RpcNotificationTypeEvent */ && as->u.hEvent) {
        api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")(as->u.hEvent);
    } else if (as->NotificationType == 4 /* RpcNotificationTypeHwnd */ && as->u.Hwnd.hWnd) {
        api<BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM)>("user32", "PostMessageW")(as->u.Hwnd.hWnd, as->u.Hwnd.Msg, 0, (LPARAM)as);
    } else if (as->NotificationType == 3 /* RpcNotificationTypeIoc */ && as->u.IOC.hIOPort) {
        api<BOOL (WINAPI *)(HANDLE, DWORD, ULONG_PTR, void *)>("kernel32", "PostQueuedCompletionStatus")(
            as->u.IOC.hIOPort, as->u.IOC.dwNumberOfBytesTransferred, as->u.IOC.dwCompletionKey, as->u.IOC.lpOverlapped);
    }
}

/* ---- Extended Error Info ---- */
struct RPC_ERROR_ENUM_HANDLE_ {
    ULONG Signature;
    void *CurrentPos;
    void *Head;
};
struct RPC_EE_INFO_PARAM_ {
    int ParameterType;
    union {
        char *AnsiString;
        WCHAR *UnicodeString;
        LONG LVal;
        SHORT SVal;
        ULONGLONG PVal;
        struct { void *Buffer; SHORT Size; } BVal;
    } u;
};
struct RPC_EXTENDED_ERROR_INFO_ {
    ULONG Version;
    WCHAR *ComputerName;
    ULONG ProcessID;
    union {
        struct { WORD y, m, dow, d, h, min, s, ms; } SystemTime;
        struct { DWORD lo, hi; } FileTime;
    } u;
    ULONG GeneratingComponent;
    ULONG Status;
    USHORT DetectionLocation;
    USHORT Flags;
    int NumberOfParameters;
    RPC_EE_INFO_PARAM_ Parameters[4];
};
struct EeRecord {
    ULONG process_id;
    ULONG component;
    ULONG status;
    USHORT location;
    USHORT flags;
    std::string computer;
};
struct EeChain {
    uint32_t magic;
    size_t idx;
    std::vector<EeRecord> recs;
};
constexpr uint32_t EE_MAGIC = 0x45455052u; /* 'RPEE' */
thread_local std::vector<EeRecord> t_ee_records;

/* ---- Server auth / object types / mgmt state ---- */
pthread_mutex_t g_rpc_ext_lock = PTHREAD_MUTEX_INITIALIZER;
struct GuidHash {
    size_t operator()(const GUID &g) const noexcept {
        uint64_t a, b;
        memcpy(&a, &g, 8);
        memcpy(&b, (const char *)&g + 8, 8);
        return (size_t)(a ^ (b * 0x9e3779b97f4a7c15ull));
    }
};
std::unordered_map<GUID, GUID, GuidHash> g_obj_types;
struct ServerAuthEntry { std::string princ; void *get_key_fn; void *arg; };
std::unordered_map<ULONG, ServerAuthEntry> g_server_auth;
void *g_authz_fn = nullptr;
LONG g_cancel_timeout = -1; /* RPC_C_CANCEL_INFINITE_TIMEOUT */
bool g_dont_serialize_ctx = false;
struct ThreadCancelState { LONG timeout; bool cancelled; };
std::unordered_map<void *, ThreadCancelState> g_thread_cancels;
std::unordered_map<void *, void *> g_async_bindings;
std::unordered_set<void *> g_live_ee;
void *g_rpc_listen_hwnd = nullptr;

/* ---- DCE Tower binary helpers ---- */
struct TWR_ { ULONG tower_length; uint8_t tower_octet_string[1]; };
void put_le16(std::vector<uint8_t> &v, uint16_t x) { v.push_back((uint8_t)(x & 0xFF)); v.push_back((uint8_t)(x >> 8)); }
bool rd_le16(const uint8_t *&p, const uint8_t *end, uint16_t *out)
{
    if ((size_t)(end - p) < 2) return false;
    *out = (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
    p += 2;
    return true;
}

void push_uuid_floor(std::vector<uint8_t> &v, const RPC_SYNTAX_IDENTIFIER_ &id)
{
    /* LHS: 1 byte proto (0x0D) + 16 byte UUID + 2 byte major ver = 19 bytes */
    put_le16(v, 19);
    v.push_back(0x0D);
    const uint8_t *g = (const uint8_t *)&id.guid;
    v.insert(v.end(), g, g + 16);
    put_le16(v, id.ver.major);
    /* RHS: 2 byte minor ver */
    put_le16(v, 2);
    put_le16(v, id.ver.minor);
}
void push_simple_floor(std::vector<uint8_t> &v, uint8_t proto, const void *rhs, uint16_t rhs_len)
{
    put_le16(v, 1);
    v.push_back(proto);
    put_le16(v, rhs_len);
    const uint8_t *r = (const uint8_t *)rhs;
    if (rhs_len) v.insert(v.end(), r, r + rhs_len);
}

const char *rpc_status_fallback(ULONG st)
{
    switch (st) {
    case 0: return "The operation completed successfully.";
    case 5: return "Access is denied.";
    case 14: return "Not enough storage is available to complete this operation.";
    case 87: return "The parameter is incorrect.";
    case 997: return "Overlapped I/O operation is in progress.";
    case 1700: return "The string binding is invalid.";
    case 1701: return "The binding handle is not the correct type.";
    case 1702: return "The binding handle is invalid.";
    case 1703: return "The RPC protocol sequence is not supported.";
    case 1704: return "The RPC protocol sequence is invalid.";
    case 1705: return "The string universal unique identifier (UUID) is invalid.";
    case 1706: return "The endpoint format is invalid.";
    case 1707: return "The network address is invalid.";
    case 1708: return "No endpoint was found.";
    case 1715: return "The RPC server is not listening.";
    case 1717: return "The interface is unknown.";
    case 1718: return "There are no bindings.";
    case 1722: return "The RPC server is unavailable.";
    case 1725: return "There is not a remote procedure call active in this thread.";
    case 1726: return "The remote procedure call failed.";
    case 1753: return "There are no more endpoints available from the endpoint mapper.";
    case 1764: return "The requested operation is not supported.";
    case 1780: return "A null reference pointer was passed to the stub.";
    case 1783: return "The stub received bad data.";
    case 1818: return "The remote procedure call was cancelled.";
    case 1914: return "Invalid asynchronous remote procedure call handle.";
    default: return nullptr;
    }
}

} // namespace

/* ================================================================== DceErrorInqTextA/W */

static WINAPI LONG tt_DceErrorInqTextW(ULONG status, WCHAR *out)
{
    if (!out) return RPC_S_INVALID_ARG;
    constexpr DWORD MAX_LEN = 256; /* DCE_C_ERROR_STRING_LEN */
    typedef DWORD (WINAPI *fmw_t)(DWORD, const void *, DWORD, DWORD, WCHAR *, DWORD, void *);
    DWORD n = api<fmw_t>("kernel32", "FormatMessageW")(0x1200 /* FROM_SYSTEM | IGNORE_INSERTS */, nullptr, status, 0, out, MAX_LEN - 1, nullptr);
    if (n > 0) {
        out[n < MAX_LEN ? n : MAX_LEN - 1] = 0;
        return RPC_S_OK_LOCAL;
    }
    const char *fb = rpc_status_fallback(status);
    char tmp[MAX_LEN];
    if (fb) snprintf(tmp, sizeof tmp, "%s", fb);
    else snprintf(tmp, sizeof tmp, "RPC error 0x%08lx (%lu)", (unsigned long)status, (unsigned long)status);
    tt_utf8_to_utf16(tmp, -1, out, (int)MAX_LEN);
    out[MAX_LEN - 1] = 0;
    return RPC_S_OK_LOCAL;
}

static WINAPI LONG tt_DceErrorInqTextA(ULONG status, unsigned char *out)
{
    if (!out) return RPC_S_INVALID_ARG;
    WCHAR w[256] = {};
    LONG st = tt_DceErrorInqTextW(status, w);
    if (st) return st;
    tt::U8 u(w);
    snprintf((char *)out, 256, "%s", u.c_str() ? u.c_str() : "");
    return RPC_S_OK_LOCAL;
}

/* ================================================================== RpcAsync* */

void tt_rpc_async_notify(void *as) { async_notify((RPC_ASYNC_STATE_ *)as); }

static WINAPI LONG tt_RpcAsyncInitializeHandle(RPC_ASYNC_STATE_ *as, unsigned int size)
{
    if (!as || size < sizeof(RPC_ASYNC_STATE_) || size > 4096u || !tt_mem_writable(as, size)) return RPC_S_INVALID_ARG;
    memset(as, 0, size);
    as->Size = size;
    as->Signature = RPC_ASYNC_SIG;
    as->Lock = 0;
    as->Reserved[1] = ASYNC_ST_PENDING;
    as->Reserved[2] = (LONG_PTR)sizeof(DWORD);
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcAsyncGetCallStatus(RPC_ASYNC_STATE_ *as)
{
    if (!as || !tt_mem_readable(as, sizeof(RPC_ASYNC_STATE_)) || as->Signature != RPC_ASYNC_SIG) return RPC_S_INVALID_ASYNC_HANDLE;
    return (LONG)as->Reserved[1];
}
static WINAPI LONG tt_RpcAsyncCompleteCall(RPC_ASYNC_STATE_ *as, void *reply)
{
    if (!as || !tt_mem_writable(as, sizeof(RPC_ASYNC_STATE_)) || as->Signature != RPC_ASYNC_SIG) return RPC_S_INVALID_ASYNC_HANDLE;
    LONG st = (LONG)as->Reserved[1];
    if (st == (LONG)RPC_S_ASYNC_CALL_PENDING_) return RPC_S_ASYNC_CALL_PENDING_;
    if (reply) {
        size_t rsz = (as->Reserved[2] == (LONG_PTR)sizeof(DWORD)) ? sizeof(DWORD) : sizeof(LONG_PTR);
        if (!tt_mem_writable(reply, rsz)) return RPC_S_INVALID_ARG;
        if (rsz == sizeof(DWORD)) {
            DWORD v = (DWORD)as->Reserved[0];
            memcpy(reply, &v, sizeof v);
        } else {
            LONG_PTR v = as->Reserved[0];
            memcpy(reply, &v, sizeof v);
        }
    }
    as->Signature = 0;
    return st;
}
static WINAPI LONG tt_RpcAsyncAbortCall(RPC_ASYNC_STATE_ *as, ULONG code)
{
    if (!as || !tt_mem_writable(as, sizeof(RPC_ASYNC_STATE_)) || as->Signature != RPC_ASYNC_SIG) return RPC_S_INVALID_ASYNC_HANDLE;
    as->Reserved[1] = (LONG_PTR)(code ? code : RPC_S_CALL_FAILED);
    async_notify(as);
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcAsyncCancelCall(RPC_ASYNC_STATE_ *as, BOOL abort_call)
{
    if (!as || !tt_mem_writable(as, sizeof(RPC_ASYNC_STATE_)) || as->Signature != RPC_ASYNC_SIG) return RPC_S_INVALID_ASYNC_HANDLE;
    as->Reserved[1] = (LONG_PTR)RPC_S_CALL_CANCELLED_;
    if (abort_call) async_notify(as);
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcInitializeAsyncHandle(RPC_ASYNC_STATE_ *as, unsigned int size) { return tt_RpcAsyncInitializeHandle(as, size); }
static WINAPI LONG tt_RpcGetAsyncCallStatus(RPC_ASYNC_STATE_ *as) { return tt_RpcAsyncGetCallStatus(as); }
static WINAPI LONG tt_RpcCompleteAsyncCall(RPC_ASYNC_STATE_ *as, void *reply) { return tt_RpcAsyncCompleteCall(as, reply); }
static WINAPI LONG tt_RpcAbortAsyncCall(RPC_ASYNC_STATE_ *as, ULONG code) { return tt_RpcAsyncAbortCall(as, code); }
static WINAPI LONG tt_RpcCancelAsyncCall(RPC_ASYNC_STATE_ *as, BOOL abort_call) { return tt_RpcAsyncCancelCall(as, abort_call); }

/* ================================================================== Binding Auth & Client/Server */

static WINAPI LONG tt_RpcBindingInqAuthClientExW(void *h, void **privs, WCHAR **princ, ULONG *level, ULONG *svc, ULONG *authz, ULONG flags)
{
    (void)flags;
    return api<LONG (WINAPI *)(void *, void **, WCHAR **, ULONG *, ULONG *, ULONG *)>("rpcrt4", "RpcBindingInqAuthClientW")(h, privs, princ, level, svc, authz);
}
static WINAPI LONG tt_RpcBindingInqAuthClientExA(void *h, void **privs, char **princ, ULONG *level, ULONG *svc, ULONG *authz, ULONG flags)
{
    (void)flags;
    return api<LONG (WINAPI *)(void *, void **, char **, ULONG *, ULONG *, ULONG *)>("rpcrt4", "RpcBindingInqAuthClientA")(h, privs, princ, level, svc, authz);
}

struct RPC_SECURITY_QOS_ { ULONG Version, Capabilities, IdentityTracking, ImpersonationType; };

static WINAPI LONG tt_RpcBindingInqAuthInfoExA(void *h, char **princ, ULONG *level, ULONG *svc, void **ident, ULONG *authz, ULONG qos_ver, RPC_SECURITY_QOS_ *qos)
{
    if (qos && (qos_ver < 1 || qos_ver > 5)) return RPC_S_INVALID_ARG;
    tt_rpc_auth_snapshot s = {};
    LONG st = tt_rpc_binding_inq_auth(h, &s);
    if (st) return st;
    if (princ) {
        *princ = rpc_dup_a(s.princ);
        if (!*princ) return RPC_S_OUT_OF_MEMORY_;
    }
    if (level) *level = s.level;
    if (svc) *svc = s.svc;
    if (ident) *ident = s.identity;
    if (authz) *authz = s.authz;
    if (qos) {
        qos->Version = s.qos_ver ? s.qos_ver : 1;
        qos->Capabilities = s.qos_caps;
        qos->IdentityTracking = s.qos_tracking;
        qos->ImpersonationType = s.qos_impersonation;
    }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcBindingInqAuthInfoExW(void *h, WCHAR **princ, ULONG *level, ULONG *svc, void **ident, ULONG *authz, ULONG qos_ver, RPC_SECURITY_QOS_ *qos)
{
    if (qos && (qos_ver < 1 || qos_ver > 5)) return RPC_S_INVALID_ARG;
    tt_rpc_auth_snapshot s = {};
    LONG st = tt_rpc_binding_inq_auth(h, &s);
    if (st) return st;
    if (princ) {
        *princ = rpc_dup_w(s.princ);
        if (!*princ) return RPC_S_OUT_OF_MEMORY_;
    }
    if (level) *level = s.level;
    if (svc) *svc = s.svc;
    if (ident) *ident = s.identity;
    if (authz) *authz = s.authz;
    if (qos) {
        qos->Version = s.qos_ver ? s.qos_ver : 1;
        qos->Capabilities = s.qos_caps;
        qos->IdentityTracking = s.qos_tracking;
        qos->ImpersonationType = s.qos_impersonation;
    }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcBindingInqAuthInfoA(void *h, char **princ, ULONG *level, ULONG *svc, void **ident, ULONG *authz)
{
    return tt_RpcBindingInqAuthInfoExA(h, princ, level, svc, ident, authz, 0, nullptr);
}
static WINAPI LONG tt_RpcBindingInqAuthInfoW(void *h, WCHAR **princ, ULONG *level, ULONG *svc, void **ident, ULONG *authz)
{
    return tt_RpcBindingInqAuthInfoExW(h, princ, level, svc, ident, authz, 0, nullptr);
}
static WINAPI LONG tt_RpcBindingServerFromClient(void *client, void **server)
{
    return tt_rpc_binding_server_from_client(client, server);
}

/* ================================================================== Thread Cancellation */

static WINAPI LONG tt_RpcCancelThreadEx(void *thread_handle, LONG timeout)
{
    if (!thread_handle) return RPC_S_INVALID_ARG;
    tt::ScopedLock l(g_rpc_ext_lock);
    g_thread_cancels[thread_handle] = { timeout, true };
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcCancelThread(void *thread_handle)
{
    return tt_RpcCancelThreadEx(thread_handle, 0);
}

/* ================================================================== Extended Error Info */

static WINAPI LONG tt_RpcErrorStartEnumeration(RPC_ERROR_ENUM_HANDLE_ *h)
{
    if (!h) return RPC_S_INVALID_ARG;
    if (t_ee_records.empty()) {
        memset(h, 0, sizeof *h);
        return RPC_S_ENTRY_NOT_FOUND_;
    }
    EeChain *c = new EeChain{ EE_MAGIC, 0, t_ee_records };
    {
        tt::ScopedLock l(g_rpc_ext_lock);
        g_live_ee.insert(c);
    }
    h->Signature = EE_MAGIC;
    h->CurrentPos = c;
    h->Head = c;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcErrorGetNextRecord(RPC_ERROR_ENUM_HANDLE_ *h, BOOL copy_strings, RPC_EXTENDED_ERROR_INFO_ *info)
{
    if (!h || !info || !tt_mem_readable(h, sizeof(*h)) || !tt_mem_writable(info, sizeof(*info)) || info->Version != 1)
        return RPC_S_INVALID_ARG;
    EeRecord r{};
    {
        tt::ScopedLock l(g_rpc_ext_lock);
        EeChain *c = (EeChain *)h->Head;
        if (!c || h->Signature != EE_MAGIC || g_live_ee.find(c) == g_live_ee.end() || c->magic != EE_MAGIC)
            return RPC_S_INVALID_ARG;
        if (c->idx >= c->recs.size()) return RPC_S_NO_MORE_ENTRIES_;
        r = c->recs[c->idx++];
    }
    memset(info, 0, sizeof *info);
    info->Version = 1;
    info->ProcessID = r.process_id;
    info->GeneratingComponent = r.component;
    info->Status = r.status;
    info->DetectionLocation = r.location;
    info->Flags = r.flags;
    if (copy_strings && !r.computer.empty()) {
        info->ComputerName = rpc_dup_w(r.computer);
        if (!info->ComputerName) return RPC_S_OUT_OF_MEMORY_;
    }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcErrorEndEnumeration(RPC_ERROR_ENUM_HANDLE_ *h)
{
    if (!h) return RPC_S_INVALID_ARG;
    EeChain *c = nullptr;
    if (h->Head && h->Signature == EE_MAGIC) {
        tt::ScopedLock l(g_rpc_ext_lock);
        auto it = g_live_ee.find(h->Head);
        if (it != g_live_ee.end()) {
            g_live_ee.erase(it);
            c = (EeChain *)h->Head;
            c->magic = 0;
        }
    }
    delete c;
    memset(h, 0, sizeof *h);
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcErrorSaveErrorInfo(RPC_ERROR_ENUM_HANDLE_ *h, void **blob, SIZE_T *blob_size)
{
    if (!h || !blob || !blob_size) return RPC_S_INVALID_ARG;
    *blob = nullptr; *blob_size = 0;
    std::vector<uint8_t> buf;
    auto push_u32 = [&](uint32_t v) { const uint8_t *p = (const uint8_t *)&v; buf.insert(buf.end(), p, p + 4); };
    auto push_u16 = [&](uint16_t v) { const uint8_t *p = (const uint8_t *)&v; buf.insert(buf.end(), p, p + 2); };
    {
        tt::ScopedLock l(g_rpc_ext_lock);
        EeChain *c = (EeChain *)h->Head;
        if (!c || h->Signature != EE_MAGIC || g_live_ee.find(c) == g_live_ee.end() || c->magic != EE_MAGIC)
            return RPC_S_INVALID_ARG;
        push_u32(EE_MAGIC);
        push_u32((uint32_t)c->recs.size());
        for (const EeRecord &r : c->recs) {
            push_u32(r.process_id);
            push_u32(r.component);
            push_u32(r.status);
            push_u16(r.location);
            push_u16(r.flags);
            uint32_t clen = (uint32_t)r.computer.size();
            push_u32(clen);
            if (clen) buf.insert(buf.end(), r.computer.begin(), r.computer.end());
        }
    }
    void *out = tt_heap_alloc(buf.size(), false);
    if (!out) return RPC_S_OUT_OF_MEMORY_;
    memcpy(out, buf.data(), buf.size());
    *blob = out;
    *blob_size = buf.size();
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcErrorLoadErrorInfo(void *blob, SIZE_T blob_size, RPC_ERROR_ENUM_HANDLE_ *h)
{
    if (!blob || blob_size < 8 || blob_size > (16u << 20) || !h ||
        !tt_mem_readable(blob, blob_size) || !tt_mem_writable(h, sizeof(*h)))
        return RPC_S_INVALID_ARG;
    const uint8_t *p = (const uint8_t *)blob, *end = p + blob_size;
    auto rd_u32 = [&](uint32_t *v) -> bool {
        if ((size_t)(end - p) < 4) return false;
        memcpy(v, p, 4); p += 4; return true;
    };
    auto rd_u16 = [&](uint16_t *v) -> bool {
        if ((size_t)(end - p) < 2) return false;
        memcpy(v, p, 2); p += 2; return true;
    };
    uint32_t magic = 0, count = 0;
    if (!rd_u32(&magic) || magic != EE_MAGIC || !rd_u32(&count) || count > 256) return RPC_S_INVALID_ARG;
    EeChain *c = new EeChain{ EE_MAGIC, 0, {} };
    c->recs.reserve(count);
    for (uint32_t i = 0; i < count; i++) {
        EeRecord r{};
        uint32_t clen = 0;
        if (!rd_u32(&r.process_id) || !rd_u32(&r.component) || !rd_u32(&r.status) ||
            !rd_u16(&r.location) || !rd_u16(&r.flags) || !rd_u32(&clen) || clen > (size_t)(end - p)) {
            delete c;
            return RPC_S_INVALID_ARG;
        }
        r.computer.assign((const char *)p, clen);
        p += clen;
        c->recs.push_back(std::move(r));
    }
    {
        tt::ScopedLock l(g_rpc_ext_lock);
        g_live_ee.insert(c);
    }
    h->Signature = EE_MAGIC;
    h->CurrentPos = c;
    h->Head = c;
    return RPC_S_OK_LOCAL;
}

/* ================================================================== Management / Network / Server */

struct RPC_IF_ID_ { GUID Uuid; USHORT VersMajor, VersMinor; };
struct RPC_STATS_VECTOR_ { ULONG Count; ULONG Stats[4]; };
struct RPC_PROTSEQ_VECTORA_ { ULONG Count; unsigned char *Protseq[2]; };
struct RPC_PROTSEQ_VECTORW_ { ULONG Count; WCHAR *Protseq[2]; };

static WINAPI LONG tt_RpcIfInqId(const RPC_INTERFACE_ *if_handle, RPC_IF_ID_ *if_id)
{
    if (!if_handle || !if_id) return RPC_S_INVALID_ARG;
    if_id->Uuid = if_handle->InterfaceId.guid;
    if_id->VersMajor = if_handle->InterfaceId.ver.major;
    if_id->VersMinor = if_handle->InterfaceId.ver.minor;
    return RPC_S_OK_LOCAL;
}

struct EpInqCtx { uint32_t magic; ULONG inquiry_type; ULONG vers_option; GUID obj; RPC_IF_ID_ ifid; bool has_ifid; };
static std::vector<EpInqCtx *> g_ep_inq_ctxs;
static WINAPI LONG tt_RpcMgmtEpEltInqBegin(void *ep_binding, ULONG inquiry_type, const RPC_IF_ID_ *if_id, ULONG vers_opt, const GUID *obj_uuid, void **ctx_out)
{
    if (!ctx_out || !tt_mem_writable(ctx_out, sizeof(void *))) return RPC_S_INVALID_ARG;
    *ctx_out = nullptr;
    if (ep_binding && tt_rpc_server_is_valid_binding(ep_binding) != 0) return RPC_S_INVALID_BINDING;
    if (inquiry_type > 3) return RPC_S_INVALID_ARG;
    EpInqCtx *c = new EpInqCtx{};
    c->magic = 0x51495045u;
    c->inquiry_type = inquiry_type;
    c->vers_option = vers_opt;
    if (obj_uuid) c->obj = *obj_uuid;
    if (if_id) { c->ifid = *if_id; c->has_ifid = true; }
    {
        tt::ScopedLock l(g_rpc_ext_lock);
        if (g_ep_inq_ctxs.size() >= 256) {
            delete g_ep_inq_ctxs.front();
            g_ep_inq_ctxs.erase(g_ep_inq_ctxs.begin());
        }
        g_ep_inq_ctxs.push_back(c);
    }
    *ctx_out = c;
    return RPC_S_OK_LOCAL;
}

static WINAPI LONG tt_RpcMgmtInqIfIds(void *binding, void **vec_out)
{
    if (!vec_out) return RPC_S_INVALID_ARG;
    if (binding && tt_rpc_server_is_valid_binding(binding) != 0) return RPC_S_INVALID_BINDING;
    return tt_rpc_server_inq_if_ids(vec_out);
}

static WINAPI LONG tt_RpcMgmtInqStats(void *binding, RPC_STATS_VECTOR_ **stats_out)
{
    if (!stats_out) return RPC_S_INVALID_ARG;
    *stats_out = nullptr;
    if (binding && tt_rpc_server_is_valid_binding(binding) != 0) return RPC_S_INVALID_BINDING;
    RPC_STATS_VECTOR_ *v = (RPC_STATS_VECTOR_ *)tt_heap_alloc(sizeof(RPC_STATS_VECTOR_), true);
    if (!v) return RPC_S_OUT_OF_MEMORY_;
    v->Count = 4; /* calls_in, calls_out, pkts_in, pkts_out */
    *stats_out = v;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcMgmtStatsVectorFree(RPC_STATS_VECTOR_ **stats)
{
    if (!stats) return RPC_S_INVALID_ARG;
    if (*stats) { tt_heap_free(*stats); *stats = nullptr; }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcMgmtSetAuthorizationFn(void *fn)
{
    tt::ScopedLock l(g_rpc_ext_lock);
    g_authz_fn = fn;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcMgmtSetCancelTimeout(LONG timeout)
{
    if (timeout < -1) return RPC_S_INVALID_TIMEOUT_;
    tt::ScopedLock l(g_rpc_ext_lock);
    g_cancel_timeout = timeout;
    return RPC_S_OK_LOCAL;
}

static WINAPI LONG tt_RpcNetworkIsProtseqValidA(const char *ps)
{
    if (!ps || !*ps) return RPC_S_INVALID_RPC_PROTSEQ;
    std::string l = rpc_lower(ps);
    if (l == "ncalrpc" || l == "ncacn_np") return RPC_S_OK_LOCAL;
    if (l == "ncacn_ip_tcp" || l == "ncadg_ip_udp" || l == "ncacn_http" || l == "ncacn_nb_tcp")
        return RPC_S_PROTSEQ_NOT_SUPPORTED;
    return RPC_S_INVALID_RPC_PROTSEQ;
}
static WINAPI LONG tt_RpcNetworkIsProtseqValidW(const WCHAR *ps)
{
    if (!ps || !*ps) return RPC_S_INVALID_RPC_PROTSEQ;
    return tt_RpcNetworkIsProtseqValidA(rpc_from_w(ps).c_str());
}
static WINAPI LONG tt_RpcNetworkInqProtseqsA(RPC_PROTSEQ_VECTORA_ **out)
{
    if (!out) return RPC_S_INVALID_ARG;
    *out = nullptr;
    RPC_PROTSEQ_VECTORA_ *v = (RPC_PROTSEQ_VECTORA_ *)tt_heap_alloc(sizeof(RPC_PROTSEQ_VECTORA_), true);
    if (!v) return RPC_S_OUT_OF_MEMORY_;
    v->Protseq[0] = (unsigned char *)rpc_dup_a("ncalrpc");
    v->Protseq[1] = (unsigned char *)rpc_dup_a("ncacn_np");
    if (!v->Protseq[0] || !v->Protseq[1]) {
        if (v->Protseq[0]) tt_heap_free(v->Protseq[0]);
        if (v->Protseq[1]) tt_heap_free(v->Protseq[1]);
        tt_heap_free(v);
        return RPC_S_OUT_OF_MEMORY_;
    }
    v->Count = 2;
    *out = v;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcNetworkInqProtseqsW(RPC_PROTSEQ_VECTORW_ **out)
{
    if (!out) return RPC_S_INVALID_ARG;
    *out = nullptr;
    RPC_PROTSEQ_VECTORW_ *v = (RPC_PROTSEQ_VECTORW_ *)tt_heap_alloc(sizeof(RPC_PROTSEQ_VECTORW_), true);
    if (!v) return RPC_S_OUT_OF_MEMORY_;
    v->Protseq[0] = rpc_dup_w("ncalrpc");
    v->Protseq[1] = rpc_dup_w("ncacn_np");
    if (!v->Protseq[0] || !v->Protseq[1]) {
        if (v->Protseq[0]) tt_heap_free(v->Protseq[0]);
        if (v->Protseq[1]) tt_heap_free(v->Protseq[1]);
        tt_heap_free(v);
        return RPC_S_OUT_OF_MEMORY_;
    }
    v->Count = 2;
    *out = v;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcProtseqVectorFreeA(RPC_PROTSEQ_VECTORA_ **vec)
{
    if (!vec) return RPC_S_INVALID_ARG;
    if (*vec) {
        for (ULONG i = 0; i < (*vec)->Count; i++) if ((*vec)->Protseq[i]) tt_heap_free((*vec)->Protseq[i]);
        tt_heap_free(*vec);
        *vec = nullptr;
    }
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcProtseqVectorFreeW(RPC_PROTSEQ_VECTORW_ **vec)
{
    if (!vec) return RPC_S_INVALID_ARG;
    if (*vec) {
        for (ULONG i = 0; i < (*vec)->Count; i++) if ((*vec)->Protseq[i]) tt_heap_free((*vec)->Protseq[i]);
        tt_heap_free(*vec);
        *vec = nullptr;
    }
    return RPC_S_OK_LOCAL;
}

static WINAPI LONG tt_RpcObjectSetType(const GUID *obj, const GUID *type)
{
    static const GUID nil_g = {};
    if (!obj || *obj == nil_g) return RPC_S_INVALID_OBJECT;
    tt::ScopedLock l(g_rpc_ext_lock);
    if (!type || *type == nil_g) {
        g_obj_types.erase(*obj);
    } else {
        g_obj_types[*obj] = *type;
    }
    return RPC_S_OK_LOCAL;
}

static WINAPI LONG tt_RpcServerInqDefaultPrincNameA(ULONG authn_svc, char **princ)
{
    if (!princ) return RPC_S_INVALID_ARG;
    *princ = nullptr;
    if (authn_svc == 0) return RPC_S_UNKNOWN_AUTHN_SERVICE;
    char user[256] = {};
    DWORD sz = sizeof user;
    if (!api<BOOL (WINAPI *)(char *, DWORD *)>("advapi32", "GetUserNameA")(user, &sz) || !user[0])
        snprintf(user, sizeof user, "titania");
    *princ = rpc_dup_a(user);
    return *princ ? RPC_S_OK_LOCAL : RPC_S_OUT_OF_MEMORY_;
}
static WINAPI LONG tt_RpcServerInqDefaultPrincNameW(ULONG authn_svc, WCHAR **princ)
{
    if (!princ) return RPC_S_INVALID_ARG;
    *princ = nullptr;
    if (authn_svc == 0) return RPC_S_UNKNOWN_AUTHN_SERVICE;
    char *a = nullptr;
    LONG st = tt_RpcServerInqDefaultPrincNameA(authn_svc, &a);
    if (st) return st;
    *princ = rpc_dup_w(a);
    tt_heap_free(a);
    return *princ ? RPC_S_OK_LOCAL : RPC_S_OUT_OF_MEMORY_;
}
static WINAPI LONG tt_RpcServerRegisterAuthInfoA(const char *princ, ULONG authn_svc, void *get_key_fn, void *arg)
{
    if (authn_svc == 0) return RPC_S_UNKNOWN_AUTHN_SERVICE;
    tt::ScopedLock l(g_rpc_ext_lock);
    g_server_auth[authn_svc] = { princ ? std::string(princ) : std::string(), get_key_fn, arg };
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_RpcServerRegisterAuthInfoW(const WCHAR *princ, ULONG authn_svc, void *get_key_fn, void *arg)
{
    std::string p = rpc_from_w(princ);
    return tt_RpcServerRegisterAuthInfoA(princ ? p.c_str() : nullptr, authn_svc, get_key_fn, arg);
}
static WINAPI LONG tt_RpcServerUseProtseqEpExA(const char *ps, unsigned max_calls, const char *ep, void *sd, void *policy)
{
    (void)max_calls; (void)sd; (void)policy;
    if (!ps) return RPC_S_INVALID_RPC_PROTSEQ;
    if (!ep) return RPC_S_INVALID_ENDPOINT_FORMAT;
    return tt_rpc_use_protseq_ep(ps, ep);
}
static WINAPI LONG tt_RpcServerUseProtseqEpExW(const WCHAR *ps, unsigned max_calls, const WCHAR *ep, void *sd, void *policy)
{
    (void)max_calls; (void)sd; (void)policy;
    if (!ps) return RPC_S_INVALID_RPC_PROTSEQ;
    if (!ep) return RPC_S_INVALID_ENDPOINT_FORMAT;
    std::string ps_u8 = rpc_from_w(ps), ep_u8 = rpc_from_w(ep);
    return tt_rpc_use_protseq_ep(ps_u8.c_str(), ep_u8.c_str());
}
static WINAPI void tt_RpcSsDontSerializeContext(void)
{
    tt::ScopedLock l(g_rpc_ext_lock);
    g_dont_serialize_ctx = true;
}

/* ================================================================== TowerConstruct / TowerExplode */

static WINAPI LONG tt_TowerConstruct(const RPC_SYNTAX_IDENTIFIER_ *object, const RPC_SYNTAX_IDENTIFIER_ *syntax,
                                     const char *protseq, const char *endpoint, const char *address, TWR_ **tower_out)
{
    if (!tower_out || !protseq) return RPC_S_INVALID_ARG;
    *tower_out = nullptr;
    static const RPC_SYNTAX_IDENTIFIER_ default_ndr = {
        { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } }, { 2, 0 }
    };
    static const RPC_SYNTAX_IDENTIFIER_ nil_id = {};
    const RPC_SYNTAX_IDENTIFIER_ &obj_id = object ? *object : nil_id;
    const RPC_SYNTAX_IDENTIFIER_ &syn_id = syntax ? *syntax : default_ndr;
    std::string ps = rpc_lower(protseq);
    std::vector<uint8_t> data;
    uint16_t floors = 0;
    if (ps == "ncalrpc") floors = 4;
    else if (ps == "ncacn_np" || ps == "ncacn_ip_tcp" || ps == "ncadg_ip_udp") floors = 5;
    else return RPC_S_PROTSEQ_NOT_SUPPORTED;
    put_le16(data, floors);
    push_uuid_floor(data, obj_id);
    push_uuid_floor(data, syn_id);
    uint16_t zero16 = 0;
    if (ps == "ncalrpc") {
        push_simple_floor(data, 0x0C /* EPM_PROTOCOL_NCALRPC */, &zero16, 2);
        const char *ep = endpoint ? endpoint : "";
        size_t eplen = strlen(ep) + 1;
        if (eplen > 0xFFFFu) return RPC_S_STRING_TOO_LONG;
        push_simple_floor(data, 0x10 /* EPM_PROTOCOL_LRPC */, ep, (uint16_t)eplen);
    } else if (ps == "ncacn_np") {
        push_simple_floor(data, 0x0B /* EPM_PROTOCOL_NCACN */, &zero16, 2);
        const char *ep = endpoint ? endpoint : "";
        const char *ad = address ? address : "";
        size_t eplen = strlen(ep) + 1, adlen = strlen(ad) + 1;
        if (eplen > 0xFFFFu || adlen > 0xFFFFu) return RPC_S_STRING_TOO_LONG;
        push_simple_floor(data, 0x0F /* EPM_PROTOCOL_SMB */, ep, (uint16_t)eplen);
        push_simple_floor(data, 0x11 /* EPM_PROTOCOL_NETBIOS */, ad, (uint16_t)adlen);
    } else if (ps == "ncacn_ip_tcp" || ps == "ncadg_ip_udp") {
        bool tcp = (ps == "ncacn_ip_tcp");
        push_simple_floor(data, tcp ? 0x0B : 0x0A, &zero16, 2);
        uint16_t port = (uint16_t)(endpoint ? atoi(endpoint) : 0);
        uint8_t pbe[2] = { (uint8_t)(port >> 8), (uint8_t)(port & 0xFF) };
        push_simple_floor(data, tcp ? 0x07 : 0x08, pbe, 2);
        struct in_addr ia{};
        if (address && *address) inet_pton(AF_INET, address, &ia);
        push_simple_floor(data, 0x09 /* EPM_PROTOCOL_IP */, &ia.s_addr, 4);
    }
    TWR_ *twr = (TWR_ *)tt_heap_alloc(sizeof(ULONG) + data.size(), false);
    if (!twr) return RPC_S_OUT_OF_MEMORY_;
    twr->tower_length = (ULONG)data.size();
    memcpy(twr->tower_octet_string, data.data(), data.size());
    *tower_out = twr;
    return RPC_S_OK_LOCAL;
}

static WINAPI LONG tt_TowerExplode(const TWR_ *tower, RPC_SYNTAX_IDENTIFIER_ *object, RPC_SYNTAX_IDENTIFIER_ *syntax,
                                   char **protseq, char **endpoint, char **address)
{
    if (protseq) *protseq = nullptr;
    if (endpoint) *endpoint = nullptr;
    if (address) *address = nullptr;
    if (!tower || !tt_mem_readable(tower, sizeof(ULONG)) ||
        tower->tower_length < 2 || tower->tower_length > (1u << 20) ||
        !tt_mem_readable(tower->tower_octet_string, tower->tower_length))
        return RPC_S_INVALID_ARG;
    const uint8_t *p = tower->tower_octet_string, *end = p + tower->tower_length;
    uint16_t floors = 0;
    if (!rd_le16(p, end, &floors) || floors < 4 || floors > 64) return RPC_S_INVALID_ARG;
    struct Floor { uint8_t proto; const uint8_t *lhs; uint16_t lhs_len; const uint8_t *rhs; uint16_t rhs_len; };
    std::vector<Floor> fl;
    for (uint16_t i = 0; i < floors; i++) {
        uint16_t ll = 0, rl = 0;
        if (!rd_le16(p, end, &ll) || ll < 1 || (size_t)(end - p) < ll) return RPC_S_INVALID_ARG;
        const uint8_t *lp = p; p += ll;
        if (!rd_le16(p, end, &rl) || (size_t)(end - p) < rl) return RPC_S_INVALID_ARG;
        const uint8_t *rp = p; p += rl;
        fl.push_back({ lp[0], lp, ll, rp, rl });
    }
    auto decode_uuid = [](const Floor &f, RPC_SYNTAX_IDENTIFIER_ *out) -> bool {
        if (f.proto != 0x0D || f.lhs_len < 19 || f.rhs_len < 2) return false;
        if (out) {
            memcpy(&out->guid, f.lhs + 1, 16);
            memcpy(&out->ver.major, f.lhs + 17, 2);
            memcpy(&out->ver.minor, f.rhs, 2);
        }
        return true;
    };
    if (!decode_uuid(fl[0], object) || !decode_uuid(fl[1], syntax)) return RPC_S_INVALID_ARG;
    std::string ps, ep, ad;
    if (fl[2].proto == 0x0C && fl[3].proto == 0x10) {
        ps = "ncalrpc";
        size_t n = strnlen((const char *)fl[3].rhs, fl[3].rhs_len);
        ep.assign((const char *)fl[3].rhs, n);
    } else if (fl[2].proto == 0x0B && fl[3].proto == 0x0F && floors >= 5) {
        ps = "ncacn_np";
        ep.assign((const char *)fl[3].rhs, strnlen((const char *)fl[3].rhs, fl[3].rhs_len));
        ad.assign((const char *)fl[4].rhs, strnlen((const char *)fl[4].rhs, fl[4].rhs_len));
    } else if ((fl[3].proto == 0x07 || fl[3].proto == 0x08) && fl[3].rhs_len >= 2 && floors >= 5 && fl[4].proto == 0x09 && fl[4].rhs_len >= 4) {
        ps = (fl[3].proto == 0x07) ? "ncacn_ip_tcp" : "ncadg_ip_udp";
        uint16_t port = (uint16_t)(((uint16_t)fl[3].rhs[0] << 8) | fl[3].rhs[1]);
        char pb[16], ab[64] = {};
        snprintf(pb, sizeof pb, "%u", (unsigned)port);
        ep = pb;
        struct in_addr ia{};
        memcpy(&ia.s_addr, fl[4].rhs, 4);
        inet_ntop(AF_INET, &ia, ab, sizeof ab);
        ad = ab;
    } else {
        return RPC_S_PROTSEQ_NOT_SUPPORTED;
    }
    char *ops = protseq ? rpc_dup_a(ps) : nullptr;
    char *oep = endpoint ? rpc_dup_a(ep) : nullptr;
    char *oad = address ? rpc_dup_a(ad) : nullptr;
    if ((protseq && !ops) || (endpoint && !oep) || (address && !oad)) {
        if (ops) tt_heap_free(ops);
        if (oep) tt_heap_free(oep);
        if (oad) tt_heap_free(oad);
        return RPC_S_OUT_OF_MEMORY_;
    }
    if (protseq) *protseq = ops;
    if (endpoint) *endpoint = oep;
    if (address) *address = oad;
    return RPC_S_OK_LOCAL;
}

/* ================================================================== I_Rpc* & I_UuidCreate */

static WINAPI void *tt_I_RpcAllocate(unsigned int size) { return tt_heap_alloc(size ? size : 1, false); }
static WINAPI void tt_I_RpcFree(void *p) { if (p) tt_heap_free(p); }
static WINAPI LONG tt_I_RpcAsyncAbortCall(RPC_ASYNC_STATE_ *as, ULONG code) { return tt_RpcAsyncAbortCall(as, code); }
static WINAPI LONG tt_I_RpcAbortAsyncCall(RPC_ASYNC_STATE_ *as, ULONG code) { return tt_RpcAsyncAbortCall(as, code); }
static WINAPI LONG tt_I_RpcAsyncSetHandle(RPC_MESSAGE_ *msg, RPC_ASYNC_STATE_ *as)
{
    if (!msg || !as || !tt_mem_writable(msg, sizeof(*msg)) ||
        !tt_mem_readable(as, sizeof(RPC_ASYNC_STATE_)) || as->Signature != RPC_ASYNC_SIG)
        return RPC_S_INVALID_ARG;
    msg->ReservedForRuntime = as;
    msg->RpcFlags |= 0x00008000u; /* RPC_BUFFER_ASYNC */
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcBindingInqTransportType(void *binding, unsigned int *type)
{
    return tt_rpc_binding_transport_type(binding, type);
}
static WINAPI LONG tt_I_RpcBindingSetAsync(void *binding, void *blocking_fn)
{
    if (!binding || tt_rpc_server_is_valid_binding(binding) != 0) return RPC_S_INVALID_BINDING;
    tt::ScopedLock l(g_rpc_ext_lock);
    g_async_bindings[binding] = blocking_fn;
    return RPC_S_OK_LOCAL;
}
static WINAPI void *tt_I_RpcGetCurrentCallHandle(void) { return tt_rpc_current_call_handle(); }
static WINAPI LONG tt_I_RpcMapWin32Status(LONG status) { return status; }
static WINAPI LONG tt_I_RpcNegotiateTransferSyntax(RPC_MESSAGE_ *msg)
{
    if (!msg) return RPC_S_INVALID_ARG;
    static RPC_SYNTAX_IDENTIFIER_ ndr20 = {
        { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } }, { 2, 0 }
    };
    msg->TransferSyntax = &ndr20;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcSendReceive(RPC_MESSAGE_ *msg)
{
    if (!msg) return RPC_S_INVALID_ARG;
    DWORD fault = 0;
    DWORD st = tt_rpc_send_receive(msg->Handle, msg, &fault);
    if (st) return (LONG)st;
    return (LONG)fault;
}
static WINAPI LONG tt_I_RpcSend(RPC_MESSAGE_ *msg) { return tt_I_RpcSendReceive(msg); }
static WINAPI LONG tt_I_RpcReceive(RPC_MESSAGE_ *msg)
{
    if (!msg) return RPC_S_INVALID_ARG;
    return msg->Buffer ? RPC_S_OK_LOCAL : RPC_S_NO_CALL_ACTIVE;
}
static WINAPI LONG tt_I_RpcServerStartListening(void *hwnd)
{
    tt::ScopedLock l(g_rpc_ext_lock);
    g_rpc_listen_hwnd = hwnd;
    return RPC_S_OK_LOCAL;
}
static WINAPI LONG tt_I_RpcServerStopListening(void)
{
    tt::ScopedLock l(g_rpc_ext_lock);
    g_rpc_listen_hwnd = nullptr;
    return RPC_S_OK_LOCAL;
}
static WINAPI UINT tt_I_RpcWindowProc(void *hwnd, UINT message, UINT wparam, ULONG lparam)
{
    return (UINT)api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM)>("user32", "DefWindowProcW")((HWND)hwnd, message, (WPARAM)wparam, (LPARAM)lparam);
}
static WINAPI LONG tt_I_UuidCreate(GUID *u)
{
    return api<LONG (WINAPI *)(GUID *)>("rpcrt4", "UuidCreateSequential")(u);
}

TT_EXPORTS("rpcrt4", rpcrt4_ext,
    TT_X(DceErrorInqTextA), TT_X(DceErrorInqTextW),
    TT_X(RpcAsyncInitializeHandle), TT_X(RpcAsyncGetCallStatus), TT_X(RpcAsyncCompleteCall), TT_X(RpcAsyncAbortCall), TT_X(RpcAsyncCancelCall),
    TT_X(RpcInitializeAsyncHandle), TT_X(RpcGetAsyncCallStatus), TT_X(RpcCompleteAsyncCall), TT_X(RpcAbortAsyncCall), TT_X(RpcCancelAsyncCall),
    TT_X(RpcBindingInqAuthClientExA), TT_X(RpcBindingInqAuthClientExW),
    TT_X(RpcBindingInqAuthInfoA), TT_X(RpcBindingInqAuthInfoW), TT_X(RpcBindingInqAuthInfoExA), TT_X(RpcBindingInqAuthInfoExW),
    TT_X(RpcBindingServerFromClient),
    TT_X(RpcCancelThread), TT_X(RpcCancelThreadEx),
    TT_X(RpcErrorStartEnumeration), TT_X(RpcErrorGetNextRecord), TT_X(RpcErrorEndEnumeration), TT_X(RpcErrorSaveErrorInfo), TT_X(RpcErrorLoadErrorInfo),
    TT_X(RpcIfInqId), TT_X(RpcMgmtEpEltInqBegin), TT_X(RpcMgmtInqIfIds), TT_X(RpcMgmtInqStats), TT_X(RpcMgmtStatsVectorFree),
    TT_X(RpcMgmtSetAuthorizationFn), TT_X(RpcMgmtSetCancelTimeout),
    TT_X(RpcNetworkIsProtseqValidA), TT_X(RpcNetworkIsProtseqValidW),
    TT_X(RpcNetworkInqProtseqsA), TT_X(RpcNetworkInqProtseqsW),
    TT_X(RpcProtseqVectorFreeA), TT_X(RpcProtseqVectorFreeW),
    TT_X(RpcObjectSetType),
    TT_X(RpcServerInqDefaultPrincNameA), TT_X(RpcServerInqDefaultPrincNameW),
    TT_X(RpcServerRegisterAuthInfoA), TT_X(RpcServerRegisterAuthInfoW),
    TT_X(RpcServerUseProtseqEpExA), TT_X(RpcServerUseProtseqEpExW),
    TT_X(RpcSsDontSerializeContext),
    TT_X(TowerConstruct), TT_X(TowerExplode),
    TT_X(I_RpcAllocate), TT_X(I_RpcFree),
    TT_X(I_RpcAsyncAbortCall), TT_X(I_RpcAbortAsyncCall), TT_X(I_RpcAsyncSetHandle),
    TT_X(I_RpcBindingInqTransportType), TT_X(I_RpcBindingSetAsync), TT_X(I_RpcGetCurrentCallHandle),
    TT_X(I_RpcMapWin32Status), TT_X(I_RpcNegotiateTransferSyntax),
    TT_X(I_RpcSend), TT_X(I_RpcReceive), TT_X(I_RpcSendReceive),
    TT_X(I_RpcServerStartListening), TT_X(I_RpcServerStopListening),
    TT_X(I_RpcWindowProc), TT_X(I_UuidCreate))
