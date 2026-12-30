/*
 * Internal shared definitions for LPC / ALPC port objects across
 * src/ntdll_syscalls_ext.cpp and src/ntdll_alpc_ext.cpp.
 */
#pragma once

#include "titania.h"
#include "util/nosuspend.h"
#include "util/unwind_undo.h"
#include <cstdint>
#include <deque>
#include <memory>
#include <pthread.h>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace tt_alpc {

constexpr int KIND_PORT_CONN     = 0x4C504343; /* 'LPCC' - LPC/ALPC listening connection port */
constexpr int KIND_PORT_COMM     = 0x4C50434D; /* 'LPCM' - LPC/ALPC communication port */
constexpr int KIND_PORT_WAITABLE = 0x4C504357; /* 'LPCW' - Waitable LPC connection port */

constexpr DWORD PORT_CONNECT     = 0x0001u;
constexpr DWORD PORT_ALL_ACCESS  = 0x001F0001u;

constexpr USHORT LPC_REQUEST            = 1;
constexpr USHORT LPC_REPLY              = 2;
constexpr USHORT LPC_DATAGRAM           = 3;
constexpr USHORT LPC_LOST_REPLY         = 4;
constexpr USHORT LPC_PORT_CLOSED        = 5;
constexpr USHORT LPC_CLIENT_DIED        = 6;
constexpr USHORT LPC_EXCEPTION          = 7;
constexpr USHORT LPC_DEBUG_EVENT        = 8;
constexpr USHORT LPC_ERROR_EVENT        = 9;
constexpr USHORT LPC_CONNECTION_REQUEST = 10;

struct OA_ {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
};
static_assert(sizeof(OA_) == (sizeof(void *) == 8 ? 48 : 24), "OBJECT_ATTRIBUTES size");

struct CLIENT_ID_ {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
};
static_assert(sizeof(CLIENT_ID_) == (sizeof(void *) == 8 ? 16 : 8), "CLIENT_ID size");

struct PORT_MESSAGE_ {
    union {
        struct { USHORT DataLength; USHORT TotalLength; } s1;
        ULONG Length;
    } u1;
    union {
        struct { USHORT Type; USHORT DataInfoOffset; } s2;
        ULONG ZeroInit;
    } u2;
    CLIENT_ID_ ClientId;
    ULONG MessageId;
    union {
        SIZE_T ClientViewSize;
        ULONG CallbackId;
    };
};
static_assert(sizeof(PORT_MESSAGE_) == (sizeof(void *) == 8 ? 40 : 24), "PORT_MESSAGE size");

struct ALPC_PORT_ATTRIBUTES_ {
    ULONG Flags;
    ULONG QosLength;
    ULONG QosImpersonationLevel;
    BYTE QosContextTrackingMode;
    BYTE QosEffectiveOnly;
    WORD QosPad;
    SIZE_T MaxMessageLength;
    SIZE_T MemoryBandwidth;
    SIZE_T MaxPoolUsage;
    SIZE_T MaxSectionSize;
    SIZE_T MaxViewSize;
    SIZE_T MaxTotalSectionSize;
    ULONG DupObjectTypes;
#ifdef __x86_64__
    ULONG Reserved;
#endif
};
static_assert(sizeof(ALPC_PORT_ATTRIBUTES_) == (sizeof(void *) == 8 ? 72 : 44), "ALPC_PORT_ATTRIBUTES size");

struct ALPC_DATA_VIEW_ATTR_ {
    ULONG Flags;
    HANDLE SectionHandle;
    void *ViewBase;
    SIZE_T ViewSize;
};
static_assert(sizeof(ALPC_DATA_VIEW_ATTR_) == (sizeof(void *) == 8 ? 32 : 16), "ALPC_DATA_VIEW_ATTR size");

struct ALPC_SECURITY_QOS_ {
    ULONG Length;
    ULONG ImpersonationLevel;
    BYTE ContextTrackingMode;
    BYTE EffectiveOnly;
    WORD Pad;
};
static_assert(sizeof(ALPC_SECURITY_QOS_) == 12, "SECURITY_QUALITY_OF_SERVICE size");

struct ALPC_SECURITY_ATTR_ {
    ULONG Flags;
    ALPC_SECURITY_QOS_ *SecurityQos;
    HANDLE ContextHandle;
};
static_assert(sizeof(ALPC_SECURITY_ATTR_) == (sizeof(void *) == 8 ? 24 : 12), "ALPC_SECURITY_ATTR size");

struct ALPC_CONTEXT_ATTR_ {
    void *PortContext;
    void *MessageContext;
    ULONG Sequence;
    ULONG MessageId;
    ULONG CallbackId;
};
static_assert(sizeof(ALPC_CONTEXT_ATTR_) == (sizeof(void *) == 8 ? 32 : 20), "ALPC_CONTEXT_ATTR size");

struct ALPC_BASIC_INFORMATION_ {
    ULONG Flags;
    ULONG SequenceNo;
    void *PortContext;
};
static_assert(sizeof(ALPC_BASIC_INFORMATION_) == (sizeof(void *) == 8 ? 16 : 12), "ALPC_BASIC_INFORMATION size");

struct ALPC_PORT_ASSOCIATE_COMPLETION_PORT_ {
    void *CompletionKey;
    HANDLE CompletionPort;
};
static_assert(sizeof(ALPC_PORT_ASSOCIATE_COMPLETION_PORT_) == (sizeof(void *) == 8 ? 16 : 8),
              "ALPC_PORT_ASSOCIATE_COMPLETION_PORT size");

struct ALPC_SERVER_INFORMATION_ {
    union {
        struct {
            HANDLE ThreadHandle;
        } In;
        struct {
            BOOLEAN ThreadBlocked;
            HANDLE ConnectedProcessId;
            UNICODE_STRING ConnectionPortName;
        } Out;
    };
};
static_assert(sizeof(ALPC_SERVER_INFORMATION_) == (sizeof(void *) == 8 ? 32 : 16), "ALPC_SERVER_INFORMATION size");

struct ALPC_SERVER_SESSION_INFORMATION_ {
    ULONG SessionId;
    ULONG ProcessId;
};
static_assert(sizeof(ALPC_SERVER_SESSION_INFORMATION_) == 8, "ALPC_SERVER_SESSION_INFORMATION size");

struct ALPC_MESSAGE_HANDLE_INFORMATION_ {
    ULONG Index;
    ULONG Flags;
    ULONG Handle;
    ULONG ObjectType;
    ULONG GrantedAccess;
};
static_assert(sizeof(ALPC_MESSAGE_HANDLE_INFORMATION_) == 20, "ALPC_MESSAGE_HANDLE_INFORMATION size");

struct PortSection {
    HANDLE handle = nullptr;
    int fd = -1;
    SIZE_T size = 0;
    ULONG flags = 0;
};

struct PortView {
    HANDLE section_handle = nullptr;
    void *view_base = nullptr;
    SIZE_T view_size = 0;
    ULONG flags = 0;
};

struct PortReserve {
    HANDLE handle = nullptr;
    SIZE_T msg_size = 0;
};

struct PortSecCtx {
    HANDLE handle = nullptr;
    ULONG flags = 0;
    bool revoked = false;
    ALPC_SECURITY_QOS_ qos{};
};

struct PortMsg {
    PORT_MESSAGE_ hdr{};
    std::vector<BYTE> payload;
    ULONG_PTR port_context = 0;
    bool is_msg64 = false;   /* i386 WoW64 legacy LPC 40-byte PORT_MESSAGE64 header */
    std::weak_ptr<struct PortChannel> reply_chan;
};

struct PortChannel {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    bool is_alpc = false;
    bool is_conn_port = false;
    bool is_waitable = false;
    bool disconnected = false;
    bool accepted = false;
    bool rejected = false;
    bool completed = false;
    ULONG port_flags = 0;
    ULONG seq_no = 0;
    SIZE_T max_msg_len = 65535;
    SIZE_T max_conn_info = 256;
    SIZE_T max_section_size = 0;
    SIZE_T max_view_size = 0;
    ULONG_PTR port_context = 0;
    std::u16string name;
    std::weak_ptr<PortChannel> peer;
    std::weak_ptr<PortChannel> server;
    std::deque<PortMsg> inbox;
    std::unordered_map<ULONG, PortMsg> replies;
    std::unordered_map<ULONG, std::weak_ptr<PortChannel>> pending_connects;
    std::unordered_map<ULONG, std::weak_ptr<PortChannel>> pending_replies;
    std::unordered_set<ULONG> aborted_replies;
    std::unordered_set<ULONG> waiting_replies;   /* message ids a thread waits on here for the reply */
    std::vector<BYTE> connect_reply_data;
    std::vector<BYTE> sd;   /* of a connection port: who may connect; empty: the default descriptor */

    /* Extended ALPC state (guarded by mu) */
    uintptr_t next_res_id = 1;
    std::unordered_map<HANDLE, PortSection> sections;
    std::unordered_map<void *, PortView> views;
    std::unordered_map<HANDLE, PortReserve> reserves;
    std::unordered_map<HANDLE, PortSecCtx> sec_contexts;
    tt_object *iocp_obj = nullptr;
    void *iocp_key = nullptr;
    bool has_completion_list = false;
    ULONG concurrency_count = 0;

    /* mu held: a reply is kept only for a thread still waiting for it; one that comes after a timeout or
     * for an id nobody sent would stay until the port closes (false: STATUS_REPLY_MESSAGE_MISMATCH) */
    bool put_reply(ULONG mid, PortMsg &&m)
    {
        if (!waiting_replies.count(mid)) return false;
        replies[mid] = std::move(m);
        return true;
    }
    /* mu held: the thread waiting for mid's reply leaves; what is left for it goes too */
    void stop_waiting(ULONG mid) { waiting_replies.erase(mid); replies.erase(mid); aborted_replies.erase(mid); }

    /* mu held: a message for whoever receives here */
    void queue(PortMsg &&m);

    ~PortChannel();
};

struct PortHandleData {
    std::shared_ptr<PortChannel> ch;
};

struct PortWaitState {
    PortWaitState *retire_next = nullptr;
    std::shared_ptr<PortChannel> ch;
    std::shared_ptr<PortChannel> peer;   /* srv / target / req_target */
    ULONG connect_mid = 0;               /* erase from peer->pending_connects */
    ULONG reply_mid = 0;                 /* ch->stop_waiting + erase from peer->pending_replies */
};

void port_wait_retire(void *p);
void port_drain_retired();
void *port_capture_for_channel(const PortChannel *cli);
bool port_record_msg_token(const PortChannel *target, ULONG mid, CLIENT_ID_ cid, void *tok);
void port_erase_msg_token(const PortChannel *target, ULONG mid);

class PortWaitGuard {
    PortWaitState *ws_ = nullptr;
    tt::UnwindUndo undo_;
public:
    __attribute__((always_inline)) explicit PortWaitGuard(PortWaitState *ws = nullptr)
        : ws_(ws), undo_(nullptr, port_wait_retire, /*at_end=*/true)
    {
        if (ws_) {
            tt::NoSuspend ns;
            undo_.held(ws_);
        }
    }
    __attribute__((always_inline)) void arm(PortWaitState *ws)
    {
        tt::NoSuspend ns;
        ws_ = ws;
        undo_.held(ws);
    }
    /* allocate+arm in one step, before any channel ref goes into it: a ref filled in at tt_nosuspend == 0 before arm()
     * leaked on TerminateThread (H48-TER-06). NULL: no memory. */
    __attribute__((always_inline)) PortWaitState *arm_new()
    {
        auto *ws = new (std::nothrow) PortWaitState();
        if (ws) {
            tt::NoSuspend ns;
            ws_ = ws;
            undo_.held(ws);
        }
        return ws;
    }
    __attribute__((always_inline)) ~PortWaitGuard()
    {
        if (ws_) {
            PortWaitState *ws = ws_;
            {
                tt::NoSuspend ns;
                ws_ = nullptr;
                undo_.end();
                port_wait_retire(ws);
            }
            port_drain_retired();
        }
    }
    PortWaitGuard(const PortWaitGuard &) = delete;
    PortWaitGuard &operator=(const PortWaitGuard &) = delete;
};

extern pthread_mutex_t g_port_reg_lock;
extern std::unordered_map<std::u16string, std::weak_ptr<PortChannel>> g_port_registry;
extern ULONG g_next_msg_id;

bool is_pseudo_handle(HANDLE h);
std::u16string fold_ci(const std::u16string &s);
bool read_us(const UNICODE_STRING *us_ptr, std::u16string &out, NTSTATUS *st);
bool read_oa_name(const OA_ *oa, OA_ &oa_copy, std::u16string &name, bool &has_name, NTSTATUS *st, bool check_header = true);
bool nt_timeout_to_mono(int64_t nt_val, struct timespec &ts);
int cond_wait_deadline(pthread_cond_t *cv, pthread_mutex_t *mu, const struct timespec *deadline);
CLIENT_ID_ current_cid();
void port_disconnect_channel(const std::shared_ptr<PortChannel> &ch);
NTSTATUS get_port_chan(HANDLE h, bool allow_conn, bool allow_comm, std::shared_ptr<PortChannel> &out, DWORD *rights = nullptr);   /* rights: of the same handle */
HANDLE alloc_port_handle(std::shared_ptr<PortChannel> ch, int kind, ULONG oa_attrs);
NTSTATUS copy_port_msg_in(const PORT_MESSAGE_ *src, SIZE_T max_len, PortMsg &out);
NTSTATUS copy_port_msg_out(const PortMsg &msg, PORT_MESSAGE_ *dst, SIZE_T *buf_sz_inout);
NTSTATUS create_port_common(HANDLE *out, const OA_ *oa, SIZE_T max_conn, SIZE_T max_msg,
                            bool is_alpc, bool is_waitable, ULONG port_flags);
NTSTATUS lookup_named_port(const std::u16string &name, std::shared_ptr<PortChannel> &out);
NTSTATUS alpc_connect_common(HANDLE *out, const std::u16string &name, const OA_ *client_oa,
                             const ALPC_PORT_ATTRIBUTES_ *port_attr, DWORD flags,
                             PORT_MESSAGE_ *conn_msg, SIZE_T *conn_msg_sz,
                             const int64_t *timeout);

} // namespace tt_alpc
