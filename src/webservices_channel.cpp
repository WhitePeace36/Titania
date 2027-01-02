/*
 * webservices_channel.cpp: SOAP Message, Channel (HTTP/HTTPS, NetTCP/MC-NMF,
 * SOAP-over-UDP, Custom), Listener, Service Proxy, Service Host, Operation Context,
 * Metadata & Policy, Security Token/Context, WsAsyncExecute, and all 193 exports
 * of webservices.dll.
 */
#include "webservices_internal.h"
#include "util/sysv_lock.h"
#include "util/ascii.h"
#include "util/base64.h"
#include "util/call_refs.h"
#include "util/code_ptr.h"
#include "util/fiber_tls.h"
#include "util/guest_copy.h"
#include "util/com_publish.h"
#include "util/keep_errno.h"
#include "util/unwind_undo.h"
#include "util/plain_lock.h"
#include "util/guid.h"
#include "util/io_threads.h"
#include "util/poll_eintr.h"
#include "util/random.h"
#include "util/retire_drain.h"
#include "util/tls_out.h"
#include "util/try_alloc.h"
#include "util/wipe.h"
#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <memory>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include "util/tls_certs.h"
#include <openssl/x509v3.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <utility>

bool tt_tls_has_disallowed(void);                                    /* src/crypt32.cpp */
bool tt_tls_is_disallowed_der(const unsigned char *der, size_t len); /* src/crypt32.cpp */
DWORD tt_tls_revocation(const std::vector<std::string> &ders);       /* src/crypt_chain.cpp */
void *tt_tls_get_x509_store(unsigned *out_gen);                      /* src/crypt32.cpp */
bool tt_pipe_cancel_conn(tt_object *o, void *ov, tt_thread *only, DWORD status); /* src/pipe.cpp */
namespace cr {
EVP_PKEY *capi_prov_key(ULONG_PTR hprov, DWORD keyspec, bool *exportable = nullptr);
EVP_PKEY *ncrypt_key_pkey(ULONG_PTR h);
}

namespace ws {

/* =========================================================================
 * SOAP / WS-Addressing Namespace Constants
 * ========================================================================= */
static const char kSoap11Ns[] = "http://schemas.xmlsoap.org/soap/envelope/";
static const char kSoap12Ns[] = "http://www.w3.org/2003/05/soap-envelope";
static const char kWsa09Ns[]  = "http://schemas.xmlsoap.org/ws/2004/08/addressing";
static const char kWsa10Ns[]  = "http://www.w3.org/2005/08/addressing";
static const char kWsaNoneNs[] = "http://schemas.microsoft.com/ws/2005/05/addressing/none";
static const char kWsa09Anon[] = "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous";

static const char *envelope_ns(WS_ENVELOPE_VERSION v) {
    if (v == WS_ENVELOPE_VERSION_SOAP_1_1) return kSoap11Ns;
    if (v == WS_ENVELOPE_VERSION_SOAP_1_2) return kSoap12Ns;
    return "";
}

static const char *addressing_ns(WS_ADDRESSING_VERSION v) {
    if (v == WS_ADDRESSING_VERSION_0_9) return kWsa09Ns;
    if (v == WS_ADDRESSING_VERSION_1_0) return kWsa10Ns;
    return "";
}

static const char *header_local_name(WS_HEADER_TYPE ht) {
    switch (ht) {
        case WS_ACTION_HEADER:     return "Action";
        case WS_TO_HEADER:         return "To";
        case WS_MESSAGE_ID_HEADER: return "MessageID";
        case WS_RELATES_TO_HEADER: return "RelatesTo";
        case WS_FROM_HEADER:       return "From";
        case WS_REPLY_TO_HEADER:   return "ReplyTo";
        case WS_FAULT_TO_HEADER:   return "FaultTo";
        default: return nullptr;
    }
}

/* =========================================================================
 * SOAP Message (WS_MESSAGE)
 * ========================================================================= */

struct MappedHeaderEntry {
    std::string name;
    std::string value;
};

struct WS_MESSAGE {
    uint32_t magic = MAGIC_MSG;
    WS_MESSAGE_STATE state = WS_MESSAGE_STATE_EMPTY;
    WS_ENVELOPE_VERSION envelopeVersion = WS_ENVELOPE_VERSION_SOAP_1_2;
    WS_ADDRESSING_VERSION addressingVersion = WS_ADDRESSING_VERSION_1_0;
    WS_HEAP *heap = nullptr;
    SIZE_T heapMaxSize = 4u * 1024u * 1024u;
    WS_XML_BUFFER *headerBuffer = nullptr;
    WS_XML_READER *bodyReader = nullptr;   /* non-owning when externally supplied */
    WS_XML_READER *ownedReader = nullptr;
    WS_XML_WRITER *bodyWriter = nullptr;   /* non-owning when externally supplied */
    WS_XML_WRITER *ownedWriter = nullptr;
    BOOL isAddressed = FALSE;
    BOOL isFault = FALSE;
    ULONG maxProcessedHeaders = 128;
    WS_PROTECTION_LEVEL protectionLevel = WS_PROTECTION_LEVEL_NONE;
    WS_MESSAGE_DONE_CALLBACK doneCallback = nullptr;
    void *doneCallbackState = nullptr;

    /* Transport-addressing / HTTP mapped headers */
    std::string transportAction;
    std::string transportTo;
    std::vector<MappedHeaderEntry> mappedHeaders;
    std::unordered_set<void *> understoodHeaders;
    WS_SECURITY_CONTEXT *securityContext = nullptr;
    WS_CHANNEL *startedOn = nullptr;       /* the channel of its last Start: only compared, that one may be gone */
    WS_CHANNEL *linked = nullptr;          /* WS_CHANNEL::msg has it, in linkDir (g_links) */
    int linkDir = 0;
    bool freed = false;                    /* WsFreeMessage came while a call used it: that call deletes it (g_links) */
    bool retired = false;                  /* owned by retired ChannelCall/MessageUse drain (g_links) */
    pid_t resetting = 0;                   /* the thread inside WsResetMessage (g_links) */
    uint64_t busyFid = 0;                  /* the fiber inside a WS_MESSAGE API call (g_links) */
    uint32_t busyDepth = 0;                /* reentrant nesting depth on busyFid (g_links) */

    ~WS_MESSAGE() {
        if (ownedReader) WsFreeReader(ownedReader);
        if (ownedWriter) WsFreeWriter(ownedWriter);
        if (heap) WsFreeHeap(heap);
    }
};

static bool valid_message(const WS_MESSAGE *m) {
    return ws_obj_valid(m, MAGIC_MSG);
}

/* Which message a channel or message API call is busy with, and the way back: WS_CHANNEL::msg and owner,
 * WS_MESSAGE::linked, linkDir, freed, startedOn, resetting, busyFid, and busyDepth. After WS_CHANNEL::lock, before nothing. */
static pthread_mutex_t g_links = PTHREAD_MUTEX_INITIALIZER;
static bool message_in_call_locked(const WS_MESSAGE *m);
static void message_unlink_locked(WS_MESSAGE *m);
static bool message_left_to_call_locked(WS_MESSAGE *m);
static pid_t message_channel_owner_locked(const WS_MESSAGE *m);
static WS_MESSAGE *message_reclaim_if_freed_locked(WS_MESSAGE *m, bool defer_unregister = false);
static void message_gone_locked(WS_MESSAGE *m) {   /* nobody finds it any more: to be deleted */
    ws_obj_unregister(m, MAGIC_MSG);
    m->magic = 0;
}

struct MessageUseToken {
    WS_MESSAGE *msg = nullptr;
    uint64_t fid = 0;
    WS_MESSAGE *retired_gone = nullptr;
    MessageUseToken *next_retired = nullptr;
};
static MessageUseToken *g_retired_msg_uses = nullptr;
static WINAPI __attribute__((noinline, cold)) void ws_drain_retired_msg_uses_slow(void);
static inline void ws_drain_retired_msg_uses(void) {
    if (__builtin_expect(__atomic_load_n(&g_retired_msg_uses, __ATOMIC_ACQUIRE) != nullptr, 0))
        ws_drain_retired_msg_uses_slow();
}
static void ws_drain_retired_msg_uses_hook(void) { ws_drain_retired_msg_uses(); }
TT_RETIRE_DRAIN_HOOK(g_ws_msg_use_drain_hook, ws_drain_retired_msg_uses_hook)

static void ws_repush_retired_msg_uses(void *p) {
    auto *rem = static_cast<MessageUseToken *>(p);
    if (!rem) return;
    MessageUseToken *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    MessageUseToken *head = __atomic_load_n(&g_retired_msg_uses, __ATOMIC_RELAXED);
    do { tail->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_msg_uses, &head, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_ws_msg_use_drain_hook);
}
static void ws_retire_msg_use(MessageUseToken *tok) {
    if (!tok) return;
    MessageUseToken *head = __atomic_load_n(&g_retired_msg_uses, __ATOMIC_RELAXED);
    do { tok->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_msg_uses, &head, tok, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_ws_msg_use_drain_hook);
}
static WINAPI __attribute__((noinline, cold)) void ws_drain_retired_msg_uses_slow(void) {
    if (__builtin_expect(!__atomic_load_n(&g_retired_msg_uses, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_ws_msg_use_drain_hook);
        return;
    }
    tt::UnwindUndo rest_u(nullptr, ws_repush_retired_msg_uses, /*at_end=*/true);
    MessageUseToken *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_msg_uses, (MessageUseToken *)nullptr, __ATOMIC_ACQ_REL);
        rest_u.held(list);
    }
    while (list) {
        MessageUseToken *tok = list;
        {
            tt::NoStop ns;
            list = tok->next_retired;
            tok->next_retired = nullptr;
            rest_u.held(list);
        }
        WS_MESSAGE *gone = tok->retired_gone;
        delete tok;
        if (gone) {
            {
                tt::SysvScopedLock l(g_links);
                message_gone_locked(gone);
            }
            delete gone;
        }
    }
    rest_u.end();
}

/* Guards a WS_MESSAGE against concurrent multi-thread/multi-fiber access while permitting same-fiber reentrancy
 * (e.g. WsAddressMessage -> WsSetHeader, or guest callbacks inside WsSendMessage/WsReceiveMessage). */
struct MessageUse {
    MessageUseToken *tok = nullptr;
    tt::UnwindUndo undo;

    static void unwind_release(void *p) {
        auto *t = static_cast<MessageUseToken *>(p);
        if (!t) return;
        if (WS_MESSAGE *msg = t->msg) {
            tt::PlainLock l(g_links);
            if (msg->busyFid == t->fid && msg->busyDepth > 0 && --msg->busyDepth == 0) {
                msg->busyFid = 0;
                t->retired_gone = message_reclaim_if_freed_locked(msg, /*defer_unregister=*/true);
            }
        }
        ws_retire_msg_use(t);
    }

    HRESULT enter(WS_MESSAGE *msg) {
        ws_drain_retired_msg_uses();
        if (!msg) return E_INVALIDARG;
        const uint64_t meFid = tt_fiber_id();
        const pid_t meTid = tt_current()->tid;
        MessageUseToken *cand = new (std::nothrow) MessageUseToken{ msg, meFid, nullptr, nullptr };
        if (!cand) return E_OUTOFMEMORY;
        WS_MESSAGE *gone = nullptr;
        HRESULT hr = S_OK;
        {
            tt::SysvScopedLock l(g_links);
            if (!valid_message(msg) || msg->retired) {
                hr = E_INVALIDARG;
            } else {
                const pid_t chOwner = message_channel_owner_locked(msg);
                if (msg->freed && chOwner != meTid && msg->busyFid != meFid) {
                    gone = message_reclaim_if_freed_locked(msg);
                    hr = E_INVALIDARG;
                } else if ((chOwner && chOwner != meTid && !tt_thread_tid_stopped(chOwner, false)) ||
                           (msg->resetting && msg->resetting != meTid && !tt_thread_tid_stopped(msg->resetting, false)) ||
                           (msg->busyFid && msg->busyFid != meFid)) {
                    hr = WS_E_INVALID_OPERATION;
                } else {
                    msg->busyFid = meFid;
                    msg->busyDepth++;
                    undo.held(cand);
                    tok = cand;
                    cand = nullptr;
                }
            }
        }
        delete cand;
        delete gone;
        return hr;
    }

    void release() {
        if (!tok) return;
        undo.back();
        MessageUseToken *t = tok;
        tok = nullptr;
        WS_MESSAGE *gone = nullptr;
        {
            tt::SysvScopedLock l(g_links);
            undo.end();
            if (WS_MESSAGE *msg = t->msg; msg && msg->busyFid == t->fid && msg->busyDepth > 0 && --msg->busyDepth == 0) {
                msg->busyFid = 0;
                gone = message_reclaim_if_freed_locked(msg);
            }
        }
        delete t;
        delete gone;
        ws_drain_retired_msg_uses();
    }

    ~MessageUse() { release(); }
    __attribute__((always_inline)) MessageUse() : undo((void *)nullptr, unwind_release, /*at_end=*/true) {}
    MessageUse(const MessageUse &) = delete;
    MessageUse &operator=(const MessageUse &) = delete;
};

static bool valid_heap(const WS_HEAP *h) {
    return ws_obj_valid(h, MAGIC_HEAP);
}

HRESULT WINAPI WsGetHeaderAttributes(WS_MESSAGE *message, WS_XML_READER *reader, ULONG *headerAttributes, WS_ERROR *error);
HRESULT WINAPI WsAbortServiceHost(WS_SERVICE_HOST *serviceHost, WS_ERROR *error);

struct PipeIoStage;
struct AcceptChannelGuard;
struct ServiceHostWorkerArg;
struct ChannelCall;
struct ChannelCloseBag;
static PipeIoStage *g_retired_pipe_stages = nullptr;
static AcceptChannelGuard *g_retired_accept_guards = nullptr;
static ServiceHostWorkerArg *g_retired_host_refs = nullptr;
static ChannelCall *g_retired_ws_calls = nullptr;
static ChannelCloseBag *g_retired_close_bags = nullptr;
static WINAPI __attribute__((noinline, cold)) void ws_drain_retired_pipe_stages_slow(void);
static WINAPI __attribute__((noinline, cold)) void ws_drain_retired_host_work_slow(void);
static WINAPI __attribute__((noinline, cold)) void ws_drain_retired_calls_slow(void);
static WINAPI __attribute__((noinline, cold)) void ws_drain_retired_close_bags_slow(void);
static inline void ws_drain_retired_pipe_stages(void) {
    if (__builtin_expect(__atomic_load_n(&g_retired_pipe_stages, __ATOMIC_ACQUIRE) != nullptr, 0))
        ws_drain_retired_pipe_stages_slow();
}
static inline void ws_drain_retired_host_work(void) {
    if (__builtin_expect(__atomic_load_n(&g_retired_accept_guards, __ATOMIC_ACQUIRE) != nullptr ||
                         __atomic_load_n(&g_retired_host_refs, __ATOMIC_ACQUIRE) != nullptr, 0))
        ws_drain_retired_host_work_slow();
}
static inline void ws_drain_retired_calls(void) {
    if (__builtin_expect(__atomic_load_n(&g_retired_ws_calls, __ATOMIC_ACQUIRE) != nullptr, 0))
        ws_drain_retired_calls_slow();
}
static inline void ws_drain_retired_close_bags(void) {
    if (__builtin_expect(__atomic_load_n(&g_retired_close_bags, __ATOMIC_ACQUIRE) != nullptr, 0))
        ws_drain_retired_close_bags_slow();
}
static inline void ws_drain_retired(void) {
    ws_drain_retired_pipe_stages();
    ws_drain_retired_host_work();
    ws_drain_retired_calls();
    ws_drain_retired_close_bags();
}

static HRESULT msg_ensure_header_buffer(WS_MESSAGE *m, WS_ERROR *error) {
    if (m->headerBuffer) return S_OK;
    if (!m->heap) {
        HRESULT hr = WsCreateHeap(m->heapMaxSize, 0, nullptr, 0, &m->heap, error);
        if (FAILED(hr)) return hr;
    }
    HRESULT hr = WsCreateXmlBuffer(m->heap, nullptr, 0, &m->headerBuffer, error);
    if (FAILED(hr)) return hr;
    /* Build full SOAP envelope skeleton: <s:Envelope [xmlns:a="..."] xmlns:s="..."><s:Header/><s:Body/></s:Envelope> */
    WS_XML_WRITER *w = nullptr;
    hr = WsCreateWriter(nullptr, 0, &w, error);
    if (SUCCEEDED(hr)) hr = WsSetOutputToBuffer(w, m->headerBuffer, nullptr, 0, error);
    const char *sNs = envelope_ns(m->envelopeVersion);
    const char *aNs = addressing_ns(m->addressingVersion);
    static const BYTE kS[] = "s", kEnv[] = "Envelope", kHdr[] = "Header", kBody[] = "Body";
    WS_XML_STRING pfx{ 1, (BYTE *)kS, nullptr, 0 };
    WS_XML_STRING envLoc{ 8, (BYTE *)kEnv, nullptr, 0 };
    WS_XML_STRING hdrLoc{ 6, (BYTE *)kHdr, nullptr, 0 };
    WS_XML_STRING bodyLoc{ 4, (BYTE *)kBody, nullptr, 0 };
    WS_XML_STRING ns{ (ULONG)strlen(sNs), (BYTE *)sNs, nullptr, 0 };
    const WS_XML_STRING *usePfx = sNs[0] ? &pfx : nullptr;
    if (SUCCEEDED(hr)) hr = WsWriteStartElement(w, usePfx, &envLoc, &ns, error);
    if (SUCCEEDED(hr) && sNs[0] && aNs[0]) {
        static const BYTE kA[] = "a";
        WS_XML_STRING pfxA{ 1, (BYTE *)kA, nullptr, 0 };
        WS_XML_STRING aNsWs{ (ULONG)strlen(aNs), (BYTE *)aNs, nullptr, 0 };
        hr = WsWriteXmlnsAttribute(w, &pfxA, &aNsWs, FALSE, error);
    }
    if (SUCCEEDED(hr)) hr = WsWriteStartElement(w, usePfx, &hdrLoc, &ns, error);
    if (SUCCEEDED(hr)) hr = WsWriteEndElement(w, error);
    if (SUCCEEDED(hr)) hr = WsWriteStartElement(w, usePfx, &bodyLoc, &ns, error);
    if (SUCCEEDED(hr)) hr = WsWriteEndElement(w, error);
    if (SUCCEEDED(hr)) hr = WsWriteEndElement(w, error);
    if (w) WsFreeWriter(w);
    return hr;
}

static XmlNode *msg_header_root(WS_MESSAGE *m) {
    if (!m->headerBuffer || !m->headerBuffer->bof) return nullptr;
    for (XmlNode *c = m->headerBuffer->bof->firstChild; c; c = c->nextSibling) {
        if (c->pub.base.nodeType != WS_XML_NODE_TYPE_ELEMENT) continue;
        if (c->localNameStr == "Envelope") {
            for (XmlNode *ch = c->firstChild; ch; ch = ch->nextSibling) {
                if (ch->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT && ch->localNameStr == "Header")
                    return ch;
            }
            return nullptr;
        }
        return c;
    }
    return nullptr;
}

static inline bool ws_peek_raw(void *dst, const void *src, size_t n) {
    return n == 0 || (src && tt_peek_copy(dst, src, n));
}
static inline bool ws_poke_raw(void *dst, const void *src, size_t n) {
    return n == 0 || (dst && tt_mem_writable(dst, n) && tt_poke_copy(dst, src, n));
}
static HRESULT ws_take_u16(const WS_STRING &s, std::u16string &out) {
    out.clear();
    if (s.length == 0) return S_OK;
    size_t bytes = 0;
    if (!s.chars || !tt::checked_mul((size_t)s.length, sizeof(WCHAR), &bytes))
        return E_INVALIDARG;
    if (!tt::try_str_reset_resize(out, s.length)) return E_OUTOFMEMORY;
    if (!tt_peek_copy(out.data(), s.chars, bytes)) {
        tt_wipe(out);
        out.clear();
        return E_INVALIDARG;
    }
    return S_OK;
}
static HRESULT ws_take_xml_bytes(const WS_XML_STRING &s, std::string &out) {
    out.clear();
    if (s.length == 0) return S_OK;
    if (!s.bytes) return E_INVALIDARG;
    if (!tt::try_str_reset_resize(out, s.length)) return E_OUTOFMEMORY;
    if (!tt_peek_copy(out.data(), s.bytes, s.length)) {
        out.clear();
        return E_INVALIDARG;
    }
    return S_OK;
}
static bool ws_copy_mapped_headers(const std::vector<MappedHeaderEntry> &src, std::vector<MappedHeaderEntry> &dst) {
    dst.clear();
    if (!tt::try_vec_grow(dst, src.size())) return false;
    for (const auto &e : src) {
        MappedHeaderEntry cp;
        if (!tt::try_str_reserve(cp.name, e.name.size()) || !tt::try_str_reserve(cp.value, e.value.size()))
            return false;
        cp.name = e.name;
        cp.value = e.value;
        dst.push_back(std::move(cp));
    }
    return true;
}

static HRESULT apply_message_properties(WS_MESSAGE *m, const WS_MESSAGE_PROPERTY *props, ULONG count) {
    if (count > 0 && (!props || !probe_read_t(props, count))) return E_INVALIDARG;
    for (ULONG i = 0; i < count; ++i) {
        WS_MESSAGE_PROPERTY p{};
        if (!ws_take(props + i, &p) || !p.value || !probe_read(p.value, p.valueSize)) return E_INVALIDARG;
        switch (p.id) {
            case WS_MESSAGE_PROPERTY_MAX_PROCESSED_HEADERS:
                if (p.valueSize != sizeof(ULONG) || !ws_peek_raw(&m->maxProcessedHeaders, p.value, sizeof(ULONG))) return E_INVALIDARG;
                break;
            case WS_MESSAGE_PROPERTY_IS_FAULT:
                if (p.valueSize != sizeof(BOOL) || !ws_peek_raw(&m->isFault, p.value, sizeof(BOOL))) return E_INVALIDARG;
                break;
            case WS_MESSAGE_PROPERTY_HEAP_PROPERTIES:
            case WS_MESSAGE_PROPERTY_XML_READER_PROPERTIES:
            case WS_MESSAGE_PROPERTY_XML_WRITER_PROPERTIES:
                break;
            default:
                return E_INVALIDARG;
        }
    }
    return S_OK;
}

HRESULT WINAPI WsCreateMessage(WS_ENVELOPE_VERSION envelopeVersion,
                               WS_ADDRESSING_VERSION addressingVersion,
                               const WS_MESSAGE_PROPERTY *properties, ULONG propertyCount,
                               WS_MESSAGE **message, WS_ERROR *error) {
    ws_drain_retired();
    if (!probe_write_t(message) || !tt::com_clear(message)) return E_INVALIDARG;
    if (envelopeVersion < WS_ENVELOPE_VERSION_SOAP_1_1 || envelopeVersion > WS_ENVELOPE_VERSION_NONE)
        return E_INVALIDARG;
    if (addressingVersion < WS_ADDRESSING_VERSION_0_9 || addressingVersion > WS_ADDRESSING_VERSION_TRANSPORT)
        return E_INVALIDARG;
    if (envelopeVersion == WS_ENVELOPE_VERSION_NONE && addressingVersion != WS_ADDRESSING_VERSION_TRANSPORT)
        return E_INVALIDARG;

    WS_MESSAGE *m = new (std::nothrow) WS_MESSAGE();
    if (!m) return E_OUTOFMEMORY;
    m->envelopeVersion = envelopeVersion;
    m->addressingVersion = addressingVersion;
    HRESULT hr = apply_message_properties(m, properties, propertyCount);
    if (FAILED(hr)) { delete m; return hr; }
    hr = WsCreateHeap(m->heapMaxSize, 0, nullptr, 0, &m->heap, error);
    if (FAILED(hr)) { delete m; return hr; }
    ws_obj_register(m, MAGIC_MSG);
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(message), m)) {
        ws_obj_unregister(m, MAGIC_MSG);
        delete m;
        return E_INVALIDARG;
    }
    return S_OK;
}

static void ws_free_message_nodrain(WS_MESSAGE *message) {
    ws_drain_retired_msg_uses();
    {
        tt::SysvScopedLock l(g_links);
        if (!valid_message(message) || message->freed || message->retired || message_left_to_call_locked(message)) return;
        message_unlink_locked(message);
        message_gone_locked(message);
    }
    delete message;
}

void WINAPI WsFreeMessage(WS_MESSAGE *message) {
    ws_free_message_nodrain(message);
    ws_drain_retired();
}

HRESULT WINAPI WsResetMessage(WS_MESSAGE *message, WS_ERROR *error) {
    ws_drain_retired_msg_uses();
    WS_MESSAGE *gone = nullptr;
    {
        tt::SysvScopedLock l(g_links);
        if (!valid_message(message) || message->retired) return E_INVALIDARG;
        if (message_in_call_locked(message)) return WS_E_INVALID_OPERATION;
        if (message->freed) {
            gone = message_reclaim_if_freed_locked(message);
        } else {
            message_unlink_locked(message);
            message->resetting = tt_current()->tid;
        }
    }
    if (gone) {
        delete gone;
        return E_INVALIDARG;
    }
    message->state = WS_MESSAGE_STATE_EMPTY;
    message->headerBuffer = nullptr;
    message->bodyReader = nullptr;
    message->bodyWriter = nullptr;
    message->isAddressed = FALSE;
    message->isFault = FALSE;
    message->protectionLevel = WS_PROTECTION_LEVEL_NONE;
    message->doneCallback = nullptr;
    message->doneCallbackState = nullptr;
    message->transportAction.clear();
    message->transportTo.clear();
    message->mappedHeaders.clear();
    message->understoodHeaders.clear();
    if (message->heap) WsResetHeap(message->heap, error);
    {
        tt::SysvScopedLock l(g_links);
        message->resetting = 0;
        gone = message_reclaim_if_freed_locked(message);
    }
    delete gone;
    return S_OK;
}

HRESULT WINAPI WsGetMessageProperty(WS_MESSAGE *message, WS_MESSAGE_PROPERTY_ID id,
                                    void *value, ULONG valueSize, WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    if (!value || !probe_write(value, valueSize)) return E_INVALIDARG;
    auto out_u32 = [&](uint32_t v) -> HRESULT {
        if (valueSize != sizeof(uint32_t)) return E_INVALIDARG;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(value), v) ? S_OK : E_INVALIDARG;
    };
    auto out_ptr = [&](void *p) -> HRESULT {
        if (valueSize != sizeof(void *)) return E_INVALIDARG;
        return tt::com_poke_ptr_ms(reinterpret_cast<void **>(value), p) ? S_OK : E_INVALIDARG;
    };
    switch (id) {
        case WS_MESSAGE_PROPERTY_STATE:
            return out_u32((uint32_t)message->state);
        case WS_MESSAGE_PROPERTY_HEAP:
            return out_ptr(message->heap);
        case WS_MESSAGE_PROPERTY_ENVELOPE_VERSION:
            return out_u32((uint32_t)message->envelopeVersion);
        case WS_MESSAGE_PROPERTY_ADDRESSING_VERSION:
            return out_u32((uint32_t)message->addressingVersion);
        case WS_MESSAGE_PROPERTY_HEADER_BUFFER:
            if (valueSize != sizeof(WS_XML_BUFFER *)) return E_INVALIDARG;
            if (message->state == WS_MESSAGE_STATE_EMPTY) return WS_E_INVALID_OPERATION;
            msg_ensure_header_buffer(message, error);
            return out_ptr(message->headerBuffer);
        case WS_MESSAGE_PROPERTY_BODY_READER:
            if (valueSize != sizeof(WS_XML_READER *)) return E_INVALIDARG;
            if (message->state != WS_MESSAGE_STATE_READING) return WS_E_INVALID_OPERATION;
            return out_ptr(message->bodyReader);
        case WS_MESSAGE_PROPERTY_BODY_WRITER:
            if (valueSize != sizeof(WS_XML_WRITER *)) return E_INVALIDARG;
            if (message->state != WS_MESSAGE_STATE_WRITING) return WS_E_INVALID_OPERATION;
            return out_ptr(message->bodyWriter);
        case WS_MESSAGE_PROPERTY_IS_ADDRESSED:
            if (valueSize != sizeof(BOOL)) return E_INVALIDARG;
            if (message->state == WS_MESSAGE_STATE_EMPTY) return WS_E_INVALID_OPERATION;
            return out_u32((uint32_t)message->isAddressed);
        case WS_MESSAGE_PROPERTY_IS_FAULT:
            return out_u32((uint32_t)message->isFault);
        case WS_MESSAGE_PROPERTY_MAX_PROCESSED_HEADERS:
            return out_u32((uint32_t)message->maxProcessedHeaders);
        case WS_MESSAGE_PROPERTY_PROTECTION_LEVEL:
            return out_u32((uint32_t)message->protectionLevel);
        case WS_MESSAGE_PROPERTY_SECURITY_CONTEXT:
            return out_ptr(message->securityContext);
        default:
            return E_INVALIDARG;
    }
}

HRESULT WINAPI WsSetMessageProperty(WS_MESSAGE *message, WS_MESSAGE_PROPERTY_ID id,
                                    const void *value, ULONG valueSize, WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    if (!value || !probe_read(value, valueSize)) return E_INVALIDARG;
    switch (id) {
        case WS_MESSAGE_PROPERTY_IS_FAULT:
            if (valueSize != sizeof(BOOL) || !ws_peek_raw(&message->isFault, value, sizeof(BOOL))) return E_INVALIDARG;
            return S_OK;
        case WS_MESSAGE_PROPERTY_MAX_PROCESSED_HEADERS:
            if (valueSize != sizeof(ULONG) || !ws_peek_raw(&message->maxProcessedHeaders, value, sizeof(ULONG))) return E_INVALIDARG;
            return S_OK;
        case WS_MESSAGE_PROPERTY_STATE:
        case WS_MESSAGE_PROPERTY_HEAP:
        case WS_MESSAGE_PROPERTY_ENVELOPE_VERSION:
        case WS_MESSAGE_PROPERTY_ADDRESSING_VERSION:
        case WS_MESSAGE_PROPERTY_HEADER_BUFFER:
        case WS_MESSAGE_PROPERTY_BODY_READER:
        case WS_MESSAGE_PROPERTY_BODY_WRITER:
        case WS_MESSAGE_PROPERTY_IS_ADDRESSED:
            return (message->state == WS_MESSAGE_STATE_EMPTY) ? WS_E_INVALID_OPERATION : E_INVALIDARG;
        default:
            return E_INVALIDARG;
    }
}

static HRESULT msg_remove_header_nodes(WS_MESSAGE *m, const WS_XML_STRING *localName, const WS_XML_STRING *ns) {
    XmlNode *root = msg_header_root(m);
    if (!root) return S_OK;
    XmlNode *c = root->firstChild;
    while (c) {
        XmlNode *next = c->nextSibling;
        if (c->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT &&
            xml_str_eq(c->pub.elem.localName, localName) &&
            xml_str_eq(c->pub.elem.ns, ns)) {
            if (m->headerBuffer) xmlbuf_unregister_subtree(m->headerBuffer, c);
            xmlnode_unlink(c);
            xmlnode_free_subtree(c);
        }
        c = next;
    }
    return S_OK;
}

static HRESULT msg_find_header_nodes(WS_MESSAGE *m, const WS_XML_STRING *localName, const WS_XML_STRING *ns,
                                     std::vector<XmlNode *> &out) {
    out.clear();
    XmlNode *root = msg_header_root(m);
    if (!root) return S_OK;
    for (XmlNode *c = root->firstChild; c; c = c->nextSibling) {
        if (c->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT &&
            xml_str_eq(c->pub.elem.localName, localName) &&
            xml_str_eq(c->pub.elem.ns, ns)) {
            out.push_back(c);
        }
    }
    return S_OK;
}

HRESULT WINAPI WsSetHeader(WS_MESSAGE *message, WS_HEADER_TYPE headerType, WS_TYPE valueType,
                           WS_WRITE_OPTION writeOption, const void *value, ULONG valueSize,
                           WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    const char *lname = header_local_name(headerType);
    if (!lname) return E_INVALIDARG;
    if (message->state != WS_MESSAGE_STATE_INITIALIZED && message->state != WS_MESSAGE_STATE_WRITING)
        return WS_E_INVALID_OPERATION;

    if (message->addressingVersion == WS_ADDRESSING_VERSION_TRANSPORT) {
        /* Transport addressing stores Action / To out-of-band AND in headerBuffer using addressing/none */
        if (headerType == WS_ACTION_HEADER || headerType == WS_TO_HEADER) {
            std::string valStr;
            if (valueType == WS_XML_STRING_TYPE) {
                const auto *xs = (const WS_XML_STRING *)value;
                WS_XML_STRING xsCopy{};
                if (valueSize != sizeof(WS_XML_STRING) || !take_xml_string(xs, xsCopy)) return E_INVALIDARG;
                HRESULT chr = ws_take_xml_bytes(xsCopy, valStr);
                if (FAILED(chr)) return chr;
            } else if (valueType == WS_STRING_TYPE) {
                WS_STRING ws{};
                std::u16string tmp;
                if (valueSize != sizeof(WS_STRING) || !ws_take((const WS_STRING *)value, &ws))
                    return E_INVALIDARG;
                HRESULT chr = ws_take_u16(ws, tmp);
                if (FAILED(chr)) return chr;
                if (!tmp.empty()) valStr = utf16_to_utf8((const WCHAR *)tmp.data(), tmp.size());
            } else if (valueType == WS_WSZ_TYPE) {
                const WCHAR *wsz = nullptr;
                if (!value || valueSize != sizeof(WCHAR *) || !ws_peek_raw(&wsz, value, sizeof(wsz)))
                    return E_INVALIDARG;
                if (!wsz) {
                    if (writeOption == WS_WRITE_REQUIRED_POINTER || writeOption == WS_WRITE_REQUIRED_VALUE)
                        return E_INVALIDARG;
                } else {
                    size_t wlen = 0;
                    if (!tt_safe_cwcsnlen(wsz, 1u << 20, &wlen)) return E_INVALIDARG;
                    std::u16string tmp;
                    WS_STRING ws{ (ULONG)wlen, (WCHAR *)wsz };
                    HRESULT chr = ws_take_u16(ws, tmp);
                    if (FAILED(chr)) return chr;
                    if (!tmp.empty()) valStr = utf16_to_utf8((const WCHAR *)tmp.data(), tmp.size());
                }
            } else {
                return E_INVALIDARG;
            }
            if (headerType == WS_ACTION_HEADER) message->transportAction = valStr;
            else message->transportTo = valStr;
            /* Also write into headerBuffer with addressing/none namespace */
            HRESULT hr = msg_ensure_header_buffer(message, error);
            if (FAILED(hr)) return hr;
            WS_XML_STRING locWs{ (ULONG)strlen(lname), (BYTE *)lname, nullptr, 0 };
            WS_XML_STRING nsWs{ (ULONG)strlen(kWsaNoneNs), (BYTE *)kWsaNoneNs, nullptr, 0 };
            msg_remove_header_nodes(message, &locWs, &nsWs);
            XmlNode *root = msg_header_root(message);
            if (root) {
                WS_XML_WRITER *w = nullptr;
                hr = WsCreateWriter(nullptr, 0, &w, error);
                if (SUCCEEDED(hr)) hr = WsSetOutputToBuffer(w, message->headerBuffer, nullptr, 0, error);
                WS_XML_NODE_POSITION pos{ message->headerBuffer, root };
                if (SUCCEEDED(hr)) hr = WsSetWriterPosition(w, &pos, error);
                if (SUCCEEDED(hr)) hr = WsWriteStartElement(w, nullptr, &locWs, &nsWs, error);
                /* Win11 emits mustUnderstand="1" in headerBuffer even for WS_ENVELOPE_VERSION_NONE */
                if (SUCCEEDED(hr)) {
                    const char *sNs = envelope_ns(message->envelopeVersion);
                    static const BYTE kS[] = "s", kMu[] = "mustUnderstand", kOne[] = "1";
                    WS_XML_STRING pfxS{ 1, (BYTE *)kS, nullptr, 0 };
                    WS_XML_STRING muWs{ 14, (BYTE *)kMu, nullptr, 0 };
                    WS_XML_STRING sNsWs{ (ULONG)strlen(sNs), (BYTE *)sNs, nullptr, 0 };
                    hr = WsWriteStartAttribute(w, sNs[0] ? &pfxS : nullptr, &muWs, &sNsWs, FALSE, error);
                    if (SUCCEEDED(hr)) hr = WsWriteCharsUtf8(w, kOne, 1, error);
                    if (SUCCEEDED(hr)) hr = WsWriteEndAttribute(w, error);
                }
                if (SUCCEEDED(hr) && !valStr.empty())
                    hr = WsWriteCharsUtf8(w, (const BYTE *)valStr.data(), (ULONG)valStr.size(), error);
                if (SUCCEEDED(hr)) hr = WsWriteEndElement(w, error);
                if (w) WsFreeWriter(w);
            }
            return hr;
        }
        return S_OK;
    }

    HRESULT hr = msg_ensure_header_buffer(message, error);
    if (FAILED(hr)) return hr;

    const char *nsStr = addressing_ns(message->addressingVersion);
    WS_XML_STRING locWs{ (ULONG)strlen(lname), (BYTE *)lname, nullptr, 0 };
    WS_XML_STRING nsWs{ (ULONG)strlen(nsStr), (BYTE *)nsStr, nullptr, 0 };

    msg_remove_header_nodes(message, &locWs, &nsWs);

    XmlNode *root = msg_header_root(message);
    if (!root) return E_FAIL;

    WS_XML_WRITER *w = nullptr;
    hr = WsCreateWriter(nullptr, 0, &w, error);
    if (SUCCEEDED(hr)) hr = WsSetOutputToBuffer(w, message->headerBuffer, nullptr, 0, error);
    WS_XML_NODE_POSITION pos{ message->headerBuffer, root };
    if (SUCCEEDED(hr)) hr = WsSetWriterPosition(w, &pos, error);
    static const BYTE kA[] = "a";
    WS_XML_STRING pfxA{ 1, (BYTE *)kA, nullptr, 0 };
    if (SUCCEEDED(hr)) hr = WsWriteStartElement(w, &pfxA, &locWs, &nsWs, error);
    if (SUCCEEDED(hr) && (headerType == WS_ACTION_HEADER || headerType == WS_TO_HEADER) &&
        message->envelopeVersion != WS_ENVELOPE_VERSION_NONE) {
        const char *sNs = envelope_ns(message->envelopeVersion);
        static const BYTE kS[] = "s", kMu[] = "mustUnderstand", kOne[] = "1";
        WS_XML_STRING pfxS{ 1, (BYTE *)kS, nullptr, 0 };
        WS_XML_STRING muWs{ 14, (BYTE *)kMu, nullptr, 0 };
        WS_XML_STRING sNsWs{ (ULONG)strlen(sNs), (BYTE *)sNs, nullptr, 0 };
        hr = WsWriteStartAttribute(w, &pfxS, &muWs, &sNsWs, FALSE, error);
        if (SUCCEEDED(hr)) hr = WsWriteCharsUtf8(w, kOne, 1, error);
        if (SUCCEEDED(hr)) hr = WsWriteEndAttribute(w, error);
    }
    if (SUCCEEDED(hr)) {
        if (valueType == WS_ENDPOINT_ADDRESS_TYPE && value && valueSize == sizeof(WS_ENDPOINT_ADDRESS)) {
            hr = xml_write_endpoint_address_internal(w, message->addressingVersion, (const WS_ENDPOINT_ADDRESS *)value, error);
        } else {
            hr = WsWriteType(w, WS_ELEMENT_CONTENT_TYPE_MAPPING, valueType, nullptr, writeOption, value, valueSize, error);
        }
    }
    if (SUCCEEDED(hr)) hr = WsWriteEndElement(w, error);
    if (w) WsFreeWriter(w);
    return hr;
}

HRESULT WINAPI WsGetHeader(WS_MESSAGE *message, WS_HEADER_TYPE headerType, WS_TYPE valueType,
                           WS_READ_OPTION readOption, WS_HEAP *heap, void *value,
                           ULONG valueSize, WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    const char *lname = header_local_name(headerType);
    if (!lname) return E_INVALIDARG;
    if (valueType == 0 || readOption < WS_READ_REQUIRED_VALUE || readOption > WS_READ_NILLABLE_POINTER)
        return E_INVALIDARG;
    if (readOption == WS_READ_NILLABLE_POINTER || readOption == WS_READ_NILLABLE_VALUE)
        return E_INVALIDARG;
    if (heap && !valid_heap(heap)) return E_INVALIDARG;
    if (message->state == WS_MESSAGE_STATE_EMPTY) return WS_E_INVALID_OPERATION;

    WS_HEAP *targetHeap = heap ? heap : message->heap;

    if (message->addressingVersion == WS_ADDRESSING_VERSION_TRANSPORT) {
        const std::string *src = (headerType == WS_ACTION_HEADER) ? &message->transportAction :
                                 (headerType == WS_TO_HEADER) ? &message->transportTo : nullptr;
        if (!src || src->empty()) {
            if (readOption == WS_READ_OPTIONAL_POINTER) {
                if (!value || valueSize != sizeof(void *) || !probe_write(value, valueSize)) return E_INVALIDARG;
                return tt::com_clear(reinterpret_cast<void **>(value)) ? S_OK : E_INVALIDARG;
            }
            return WS_E_INVALID_FORMAT;
        }
        if (!value || valueSize == 0 || !probe_write(value, valueSize)) return E_INVALIDARG;
        if (valueType == WS_XML_STRING_TYPE) {
            bool isPtr = (readOption == WS_READ_REQUIRED_POINTER || readOption == WS_READ_OPTIONAL_POINTER || readOption == WS_READ_NILLABLE_POINTER);
            if (valueSize != (isPtr ? sizeof(void *) : sizeof(WS_XML_STRING))) return E_INVALIDARG;
            WS_XML_STRING xs{};
            WS_XML_STRING view = make_xml_string_view(*src);
            HRESULT hr = heap_dup_xml_string(targetHeap, view, &xs);
            if (FAILED(hr)) return hr;
            if (isPtr) {
                void *p = heap_alloc_zero(targetHeap, sizeof(xs));
                if (!p) return WS_E_QUOTA_EXCEEDED;
                memcpy(p, &xs, sizeof(xs));
                return tt::com_poke_ptr_ms(reinterpret_cast<void **>(value), p) ? S_OK : E_INVALIDARG;
            }
            return ws_poke_raw(value, &xs, sizeof(xs)) ? S_OK : E_INVALIDARG;
        }
        if (valueType == WS_STRING_TYPE) {
            bool isPtr = (readOption == WS_READ_REQUIRED_POINTER || readOption == WS_READ_OPTIONAL_POINTER || readOption == WS_READ_NILLABLE_POINTER);
            if (valueSize != (isPtr ? sizeof(void *) : sizeof(WS_STRING))) return E_INVALIDARG;
            std::u16string u16 = utf8_to_utf16(src->data(), src->size());
            WS_STRING ws{};
            ws.length = (ULONG)u16.size();
            ws.chars = heap_dup_wstr(targetHeap, (const WCHAR *)u16.data(), ws.length, true);
            if (!ws.chars && ws.length > 0) return WS_E_QUOTA_EXCEEDED;
            if (isPtr) {
                void *p = heap_alloc_zero(targetHeap, sizeof(ws));
                if (!p) return WS_E_QUOTA_EXCEEDED;
                memcpy(p, &ws, sizeof(ws));
                return tt::com_poke_ptr_ms(reinterpret_cast<void **>(value), p) ? S_OK : E_INVALIDARG;
            }
            return ws_poke_raw(value, &ws, sizeof(ws)) ? S_OK : E_INVALIDARG;
        }
        if (valueType == WS_WSZ_TYPE) {
            if (valueSize != sizeof(WCHAR *)) return E_INVALIDARG;
            std::u16string u16 = utf8_to_utf16(src->data(), src->size());
            WCHAR *p = heap_dup_wstr(targetHeap, (const WCHAR *)u16.data(), (ULONG)u16.size(), true);
            if (!p) return WS_E_QUOTA_EXCEEDED;
            return tt::com_poke_ptr_ms(reinterpret_cast<void **>(value), p) ? S_OK : E_INVALIDARG;
        }
        return E_INVALIDARG;
    }

    const char *nsStr = addressing_ns(message->addressingVersion);
    WS_XML_STRING locWs{ (ULONG)strlen(lname), (BYTE *)lname, nullptr, 0 };
    WS_XML_STRING nsWs{ (ULONG)strlen(nsStr), (BYTE *)nsStr, nullptr, 0 };
    std::vector<XmlNode *> matches;
    msg_find_header_nodes(message, &locWs, &nsWs, matches);
    if (matches.empty()) {
        if (readOption == WS_READ_OPTIONAL_POINTER) {
            if (!value || valueSize != sizeof(void *) || !probe_write(value, valueSize)) return E_INVALIDARG;
            return tt::com_clear(reinterpret_cast<void **>(value)) ? S_OK : E_INVALIDARG;
        }
        return WS_E_INVALID_FORMAT;
    }
    if (!value || valueSize == 0 || !probe_write(value, valueSize)) return E_INVALIDARG;

    WS_XML_READER *r = nullptr;
    HRESULT hr = WsCreateReader(nullptr, 0, &r, error);
    if (SUCCEEDED(hr)) hr = WsSetInputToBuffer(r, message->headerBuffer, nullptr, 0, error);
    WS_XML_NODE_POSITION pos{ message->headerBuffer, matches[0] };
    if (SUCCEEDED(hr)) hr = WsSetReaderPosition(r, &pos, error);
    if (SUCCEEDED(hr)) {
        if (valueType == WS_ENDPOINT_ADDRESS_TYPE && readOption == WS_READ_REQUIRED_VALUE) {
            if (valueSize != sizeof(WS_ENDPOINT_ADDRESS)) {
                hr = E_INVALIDARG;
            } else {
                WS_ENDPOINT_ADDRESS tmp{};
                hr = WsReadStartElement(r, error);
                if (SUCCEEDED(hr)) hr = xml_read_endpoint_address_internal(r, message->addressingVersion, targetHeap, &tmp, error);
                if (SUCCEEDED(hr) && !ws_poke_raw(value, &tmp, sizeof(tmp))) hr = E_INVALIDARG;
            }
        } else {
            hr = WsReadType(r, WS_ELEMENT_TYPE_MAPPING, valueType, nullptr, readOption, targetHeap, value, valueSize, error);
        }
    }
    if (SUCCEEDED(hr)) message->understoodHeaders.insert(matches[0]);
    if (r) WsFreeReader(r);
    return hr;
}

HRESULT WINAPI WsRemoveHeader(WS_MESSAGE *message, WS_HEADER_TYPE headerType, WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    if (message->state != WS_MESSAGE_STATE_INITIALIZED) return WS_E_INVALID_OPERATION;
    const char *lname = header_local_name(headerType);
    if (!lname) return E_INVALIDARG;
    if (message->addressingVersion == WS_ADDRESSING_VERSION_TRANSPORT) {
        if (headerType == WS_ACTION_HEADER) message->transportAction.clear();
        else if (headerType == WS_TO_HEADER) message->transportTo.clear();
        if (headerType == WS_ACTION_HEADER || headerType == WS_TO_HEADER) {
            WS_XML_STRING locWs{ (ULONG)strlen(lname), (BYTE *)lname, nullptr, 0 };
            WS_XML_STRING nsWs{ (ULONG)strlen(kWsaNoneNs), (BYTE *)kWsaNoneNs, nullptr, 0 };
            return msg_remove_header_nodes(message, &locWs, &nsWs);
        }
        return S_OK;
    }
    const char *nsStr = addressing_ns(message->addressingVersion);
    WS_XML_STRING locWs{ (ULONG)strlen(lname), (BYTE *)lname, nullptr, 0 };
    WS_XML_STRING nsWs{ (ULONG)strlen(nsStr), (BYTE *)nsStr, nullptr, 0 };
    return msg_remove_header_nodes(message, &locWs, &nsWs);
}

HRESULT WINAPI WsAddCustomHeader(WS_MESSAGE *message, const WS_ELEMENT_DESCRIPTION *headerDescription,
                                 WS_WRITE_OPTION writeOption, const void *value, ULONG valueSize,
                                 ULONG headerAttributes, WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    WS_ELEMENT_DESCRIPTION hd{};
    if (!ws_take(headerDescription, &hd)) return E_INVALIDARG;
    if (message->state != WS_MESSAGE_STATE_INITIALIZED) return WS_E_INVALID_OPERATION;

    HRESULT hr = msg_ensure_header_buffer(message, error);
    if (FAILED(hr)) return hr;
    XmlNode *root = msg_header_root(message);
    if (!root) return E_FAIL;

    WS_XML_WRITER *w = nullptr;
    tt::UnwindUndo w_u((void *)nullptr, [](void *p) { if (p) WsFreeWriter((WS_XML_WRITER *)p); });
    hr = WsCreateWriter(nullptr, 0, &w, error);
    if (w) w_u.held(w);
    if (SUCCEEDED(hr)) hr = WsSetOutputToBuffer(w, message->headerBuffer, nullptr, 0, error);
    WS_XML_NODE_POSITION pos{ message->headerBuffer, root };
    if (SUCCEEDED(hr)) hr = WsSetWriterPosition(w, &pos, error);

    WS_XML_STRING emptyNs{ 0, nullptr, nullptr, 0 };
    const WS_XML_STRING *ns = hd.elementNs ? hd.elementNs : &emptyNs;
    if (SUCCEEDED(hr)) hr = WsWriteStartElement(w, nullptr, hd.elementLocalName, ns, error);
    if (SUCCEEDED(hr) && (headerAttributes & (WS_MUST_UNDERSTAND_HEADER_ATTRIBUTE | WS_RELAY_HEADER_ATTRIBUTE)) &&
        message->envelopeVersion != WS_ENVELOPE_VERSION_NONE) {
        const char *sNs = envelope_ns(message->envelopeVersion);
        static const BYTE kS[] = "s", kMu[] = "mustUnderstand", kRelay[] = "relay", kOne[] = "1", kTrue[] = "true";
        WS_XML_STRING pfxS{ 1, (BYTE *)kS, nullptr, 0 };
        WS_XML_STRING sNsWs{ (ULONG)strlen(sNs), (BYTE *)sNs, nullptr, 0 };
        if (headerAttributes & WS_MUST_UNDERSTAND_HEADER_ATTRIBUTE) {
            WS_XML_STRING muWs{ 14, (BYTE *)kMu, nullptr, 0 };
            WsWriteStartAttribute(w, &pfxS, &muWs, &sNsWs, FALSE, error);
            WsWriteCharsUtf8(w, kOne, 1, error);
            WsWriteEndAttribute(w, error);
        }
        if ((headerAttributes & WS_RELAY_HEADER_ATTRIBUTE) && message->envelopeVersion == WS_ENVELOPE_VERSION_SOAP_1_2) {
            WS_XML_STRING rWs{ 5, (BYTE *)kRelay, nullptr, 0 };
            WsWriteStartAttribute(w, &pfxS, &rWs, &sNsWs, FALSE, error);
            WsWriteCharsUtf8(w, kTrue, 4, error);
            WsWriteEndAttribute(w, error);
        }
    }
    if (SUCCEEDED(hr) && hd.type != WS_VOID_TYPE) {
        hr = WsWriteType(w, WS_ELEMENT_CONTENT_TYPE_MAPPING, hd.type,
                         hd.typeDescription, writeOption, value, valueSize, error);
    }
    if (SUCCEEDED(hr)) hr = WsWriteEndElement(w, error);
    w_u.end();
    if (w) WsFreeWriter(w);
    return hr;
}

HRESULT WINAPI WsGetCustomHeader(WS_MESSAGE *message, const WS_ELEMENT_DESCRIPTION *headerDescription,
                                 WS_REPEATING_HEADER_OPTION repeatingOption, ULONG headerIndex,
                                 WS_READ_OPTION readOption, WS_HEAP *heap, void *value, ULONG valueSize,
                                 ULONG *headerAttributes, WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    WS_ELEMENT_DESCRIPTION hd;
    WS_XML_STRING nameCopy, nsCopy;
    if (!ws_take(headerDescription, &hd) || !value || !probe_write(value, valueSize))
        return E_INVALIDARG;
    const WS_XML_STRING *name = hd.elementLocalName, *ns = hd.elementNs;
    if (!take_xml_string(name, nameCopy) || (ns && !take_xml_string(ns, nsCopy))) return E_INVALIDARG;
    if (headerAttributes && !probe_write_t(headerAttributes)) return E_INVALIDARG;
    if (message->state == WS_MESSAGE_STATE_EMPTY) return WS_E_INVALID_OPERATION;

    WS_XML_STRING emptyNs{ 0, nullptr, nullptr, 0 };
    std::vector<XmlNode *> matches;
    msg_find_header_nodes(message, name, ns ? ns : &emptyNs, matches);

    if (repeatingOption == WS_SINGLETON_HEADER) {
        if (headerIndex != 0) return E_INVALIDARG;
        if (matches.size() > 1) return WS_E_INVALID_FORMAT;
    }
    if (headerIndex >= matches.size()) {
        if (readOption == WS_READ_OPTIONAL_POINTER) {
            if (valueSize != sizeof(void *)) return E_INVALIDARG;
            if (!tt::com_clear(reinterpret_cast<void **>(value))) return E_INVALIDARG;
            if (headerAttributes && !tt::com_poke_u32_ms(headerAttributes, 0u)) return E_INVALIDARG;
            return S_OK;
        }
        return WS_E_INVALID_FORMAT;
    }

    XmlNode *hdrNode = matches[headerIndex];
    WS_XML_READER *r = nullptr;
    tt::UnwindUndo r_u((void *)nullptr, [](void *p) { if (p) WsFreeReader((WS_XML_READER *)p); });
    HRESULT hr = WsCreateReader(nullptr, 0, &r, error);
    if (r) r_u.held(r);
    if (SUCCEEDED(hr)) hr = WsSetInputToBuffer(r, message->headerBuffer, nullptr, 0, error);
    WS_XML_NODE_POSITION pos{ message->headerBuffer, hdrNode };
    if (SUCCEEDED(hr)) hr = WsSetReaderPosition(r, &pos, error);
    if (SUCCEEDED(hr) && headerAttributes) {
        WsGetHeaderAttributes(message, r, headerAttributes, error);
        /* an attribute that does not parse has faulted the reader */
        hr = WsSetInputToBuffer(r, message->headerBuffer, nullptr, 0, error);
        if (SUCCEEDED(hr)) hr = WsSetReaderPosition(r, &pos, error);
    }
    if (SUCCEEDED(hr)) {
        hr = WsReadElement(r, &hd, readOption, heap ? heap : message->heap, value, valueSize, error);
    }
    if (SUCCEEDED(hr)) message->understoodHeaders.insert(hdrNode);
    r_u.end();
    if (r) WsFreeReader(r);
    return hr;
}

HRESULT WINAPI WsRemoveCustomHeader(WS_MESSAGE *message, const WS_XML_STRING *headerName,
                                    const WS_XML_STRING *headerNs, WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    WS_XML_STRING nameCopy, nsCopy;
    if (!take_xml_string(headerName, nameCopy) || !take_xml_string(headerNs, nsCopy))
        return E_INVALIDARG;
    if (message->state != WS_MESSAGE_STATE_INITIALIZED) return WS_E_INVALID_OPERATION;
    return msg_remove_header_nodes(message, headerName, headerNs);
}

HRESULT WINAPI WsAddMappedHeader(WS_MESSAGE *message, const WS_XML_STRING *headerName,
                                 WS_TYPE valueType, WS_WRITE_OPTION writeOption,
                                 const void *value, ULONG valueSize, WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    WS_XML_STRING nameCopy;
    if (!take_xml_string(headerName, nameCopy))
        return E_INVALIDARG;
    if (message->state != WS_MESSAGE_STATE_INITIALIZED) return WS_E_INVALID_OPERATION;
    if (!value || !probe_read(value, valueSize)) return E_INVALIDARG;

    /* Serialize value to text string */
    WS_XML_WRITER *w = nullptr;
    HRESULT hr = WsCreateWriter(nullptr, 0, &w, error);
    if (FAILED(hr)) return hr;
    WS_XML_WRITER_TEXT_ENCODING enc{ { WS_XML_WRITER_ENCODING_TYPE_TEXT }, WS_CHARSET_UTF8 };
    WS_XML_WRITER_BUFFER_OUTPUT out{ { WS_XML_WRITER_OUTPUT_TYPE_BUFFER } };
    hr = WsSetOutput(w, &enc.encoding, &out.output, nullptr, 0, error);
    static const BYTE kR[] = "r";
    WS_XML_STRING rWs{ 1, (BYTE *)kR, nullptr, 0 };
    WS_XML_STRING eNs{ 0, nullptr, nullptr, 0 };
    if (SUCCEEDED(hr)) hr = WsWriteStartElement(w, nullptr, &rWs, &eNs, error);
    if (SUCCEEDED(hr)) hr = WsWriteType(w, WS_ELEMENT_CONTENT_TYPE_MAPPING, valueType, nullptr, writeOption, value, valueSize, error);
    if (SUCCEEDED(hr)) hr = WsWriteEndElement(w, error);
    std::string valStr;
    if (SUCCEEDED(hr)) {
        const BYTE *b = nullptr; ULONG blen = 0;
        hr = xml_writer_get_bytes(w, &b, &blen);
        if (SUCCEEDED(hr) && b && blen >= 7) {
            /* Strip <r> and </r> */
            std::string full((const char *)b, blen);
            size_t gt = full.find('>');
            size_t lt = full.rfind("</");
            if (gt != std::string::npos && lt != std::string::npos && lt > gt)
                valStr = full.substr(gt + 1, lt - gt - 1);
        }
    }
    WsFreeWriter(w);
    if (FAILED(hr)) return hr;

    std::string nameStr;
    if (HRESULT nhr = ws_take_xml_bytes(nameCopy, nameStr); FAILED(nhr)) return nhr;
    message->mappedHeaders.push_back({ std::move(nameStr), std::move(valStr) });
    return S_OK;
}

HRESULT WINAPI WsGetMappedHeader(WS_MESSAGE *message, const WS_XML_STRING *headerName,
                                 WS_REPEATING_HEADER_OPTION repeatingOption, ULONG headerIndex,
                                 WS_TYPE valueType, WS_READ_OPTION readOption, WS_HEAP *heap,
                                 void *value, ULONG valueSize, WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    WS_XML_STRING nameCopy;
    if (!take_xml_string(headerName, nameCopy) || !value || !probe_write(value, valueSize))
        return E_INVALIDARG;
    std::string target;
    if (HRESULT thr = ws_take_xml_bytes(nameCopy, target); FAILED(thr)) return thr;
    std::vector<const MappedHeaderEntry *> matches;
    for (const auto &e : message->mappedHeaders) {
        if (e.name.size() == target.size() && strncasecmp(e.name.c_str(), target.c_str(), target.size()) == 0)
            matches.push_back(&e);
    }
    if (repeatingOption == WS_SINGLETON_HEADER && matches.size() > 1) return WS_E_INVALID_FORMAT;
    if (headerIndex >= matches.size()) {
        if (readOption == WS_READ_OPTIONAL_POINTER) {
            if (valueSize != sizeof(void *)) return E_INVALIDARG;
            return tt::com_clear(reinterpret_cast<void **>(value)) ? S_OK : E_INVALIDARG;
        }
        return WS_E_INVALID_FORMAT;
    }

    /* Wrap text in <r>val</r> and deserialize via WsReadType */
    std::string xml = "<r>" + matches[headerIndex]->value + "</r>";
    WS_XML_READER *r = nullptr;
    HRESULT hr = WsCreateReader(nullptr, 0, &r, error);
    if (FAILED(hr)) return hr;
    WS_XML_READER_TEXT_ENCODING enc{ { WS_XML_READER_ENCODING_TYPE_TEXT }, WS_CHARSET_UTF8 };
    WS_XML_READER_BUFFER_INPUT in{ { WS_XML_READER_INPUT_TYPE_BUFFER }, (void *)xml.data(), (ULONG)xml.size() };
    hr = WsSetInput(r, &enc.encoding, &in.input, nullptr, 0, error);
    if (SUCCEEDED(hr)) hr = WsReadStartElement(r, error);
    if (SUCCEEDED(hr)) hr = WsReadType(r, WS_ELEMENT_CONTENT_TYPE_MAPPING, valueType, nullptr, readOption,
                                       heap ? heap : message->heap, value, valueSize, error);
    WsFreeReader(r);
    return hr;
}

HRESULT WINAPI WsRemoveMappedHeader(WS_MESSAGE *message, const WS_XML_STRING *headerName, WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    WS_XML_STRING nameCopy;
    if (!take_xml_string(headerName, nameCopy)) return E_INVALIDARG;
    if (message->state == WS_MESSAGE_STATE_EMPTY) return WS_E_INVALID_OPERATION;
    std::string target;
    if (HRESULT thr = ws_take_xml_bytes(nameCopy, target); FAILED(thr)) return thr;
    message->mappedHeaders.erase(
        std::remove_if(message->mappedHeaders.begin(), message->mappedHeaders.end(),
                       [&](const MappedHeaderEntry &e) {
                           return e.name.size() == target.size() &&
                                  strncasecmp(e.name.c_str(), target.c_str(), target.size()) == 0;
                       }),
        message->mappedHeaders.end());
    return S_OK;
}

HRESULT WINAPI WsGetHeaderAttributes(WS_MESSAGE *message, WS_XML_READER *reader,
                                     ULONG *headerAttributes, WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref || !probe_write_t(headerAttributes)) return E_INVALIDARG;
    ULONG attrs = 0;
    const char *sNs = envelope_ns(message->envelopeVersion);
    if (!sNs[0]) return tt::com_poke_u32_ms(headerAttributes, attrs) ? S_OK : E_INVALIDARG;

    WS_XML_STRING sNsWs{ (ULONG)strlen(sNs), (BYTE *)sNs, nullptr, 0 };
    static const BYTE kMu[] = "mustUnderstand", kRelay[] = "relay";
    WS_XML_STRING muWs{ 14, (BYTE *)kMu, nullptr, 0 };
    WS_XML_STRING rWs{ 5, (BYTE *)kRelay, nullptr, 0 };

    ULONG idx = 0;
    if (WsFindAttribute(reader, &muWs, &sNsWs, FALSE, &idx, nullptr) == S_OK) {
        if (SUCCEEDED(WsReadStartAttribute(reader, idx, nullptr))) {
            BOOL v = FALSE;
            if (SUCCEEDED(WsReadValue(reader, WS_BOOL_VALUE_TYPE, &v, sizeof(v), nullptr)) && v)
                attrs |= WS_MUST_UNDERSTAND_HEADER_ATTRIBUTE;
            WsReadEndAttribute(reader, nullptr);
        }
    }
    if (WsFindAttribute(reader, &rWs, &sNsWs, FALSE, &idx, nullptr) == S_OK) {
        if (SUCCEEDED(WsReadStartAttribute(reader, idx, nullptr))) {
            BOOL v = FALSE;
            if (SUCCEEDED(WsReadValue(reader, WS_BOOL_VALUE_TYPE, &v, sizeof(v), nullptr)) && v)
                attrs |= WS_RELAY_HEADER_ATTRIBUTE;
            WsReadEndAttribute(reader, nullptr);
        }
    }
    return tt::com_poke_u32_ms(headerAttributes, attrs) ? S_OK : E_INVALIDARG;
}

HRESULT WINAPI WsMarkHeaderAsUnderstood(WS_MESSAGE *message, const WS_XML_NODE_POSITION *headerPosition,
                                        WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    WS_XML_NODE_POSITION hp{};
    if (!ws_take(headerPosition, &hp)) return E_INVALIDARG;
    if (!message->headerBuffer || hp.buffer != message->headerBuffer || !hp.node ||
        !xmlbuf_owns_node(message->headerBuffer, (const XmlNode *)hp.node))
        return E_INVALIDARG;
    message->understoodHeaders.insert(hp.node);
    return S_OK;
}

HRESULT WINAPI WsCheckMustUnderstandHeaders(WS_MESSAGE *message, WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    XmlNode *root = msg_header_root(message);
    if (!root) return S_OK;

    WS_XML_READER *r = nullptr;
    HRESULT hr = WsCreateReader(nullptr, 0, &r, error);
    if (FAILED(hr)) return hr;
    const char *aNs = addressing_ns(message->addressingVersion);
    for (XmlNode *c = root->firstChild; c; c = c->nextSibling) {
        if (c->pub.base.nodeType != WS_XML_NODE_TYPE_ELEMENT) continue;
        if (message->understoodHeaders.count(c)) continue;
        /* Standard WS-Addressing headers (To, Action, etc.) are processed by WWSAPI */
        if (((aNs[0] && c->nsStr == aNs) ||
             (message->addressingVersion == WS_ADDRESSING_VERSION_TRANSPORT && c->nsStr == kWsaNoneNs)) &&
            (c->localNameStr == "To" || c->localNameStr == "Action" || c->localNameStr == "MessageID" ||
             c->localNameStr == "ReplyTo" || c->localNameStr == "RelatesTo" ||
             c->localNameStr == "FaultTo" || c->localNameStr == "From"))
            continue;
        /* once per header: an attribute that does not parse has faulted the reader */
        hr = WsSetInputToBuffer(r, message->headerBuffer, nullptr, 0, error);
        if (FAILED(hr)) break;
        WS_XML_NODE_POSITION pos{ message->headerBuffer, c };
        WsSetReaderPosition(r, &pos, nullptr);
        ULONG attrs = 0;
        WsGetHeaderAttributes(message, r, &attrs, nullptr);
        if (attrs & WS_MUST_UNDERSTAND_HEADER_ATTRIBUTE) {
            WsFreeReader(r);
            error_set_string_utf8(error, "SOAP mustUnderstand header was not understood.");
            return WS_E_INVALID_FORMAT;
        }
    }
    WsFreeReader(r);
    return hr;
}

HRESULT WINAPI WsInitializeMessage(WS_MESSAGE *message, WS_MESSAGE_INITIALIZATION initialization,
                                   WS_MESSAGE *sourceMessage, WS_ERROR *error) {
    MessageUse use, useSrc;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    if (message->state != WS_MESSAGE_STATE_EMPTY) return WS_E_INVALID_OPERATION;
    if (initialization > WS_FAULT_MESSAGE) return E_INVALIDARG;
    if ((initialization == WS_DUPLICATE_MESSAGE) && !sourceMessage) return E_INVALIDARG;
    if (sourceMessage) {
        if (HRESULT uhr = useSrc.enter(sourceMessage); FAILED(uhr)) return uhr;
    }

    HRESULT hr = msg_ensure_header_buffer(message, error);
    if (FAILED(hr)) return hr;
    message->state = WS_MESSAGE_STATE_INITIALIZED;

    if (initialization == WS_DUPLICATE_MESSAGE && sourceMessage) {
        if (sourceMessage->headerBuffer) {
            XmlNode *srcRoot = msg_header_root(sourceMessage);
            XmlNode *dstRoot = msg_header_root(message);
            if (srcRoot && dstRoot) {
                for (XmlNode *c = srcRoot->firstChild; c; c = c->nextSibling) {
                    XmlNode *cl = xmlnode_clone_subtree(c);
                    if (cl) {
                        xmlnode_append_child(dstRoot, cl);
                        xmlbuf_register_subtree(message->headerBuffer, cl);
                    }
                }
            }
        }
        message->transportAction = sourceMessage->transportAction;
        message->transportTo = sourceMessage->transportTo;
        message->mappedHeaders = sourceMessage->mappedHeaders;
        message->isFault = sourceMessage->isFault;
    } else if (initialization == WS_REQUEST_MESSAGE) {
        if (message->addressingVersion != WS_ADDRESSING_VERSION_TRANSPORT) {
            WS_UNIQUE_ID uid{};
            /* Generate pseudo-random v4 GUID */
            static std::atomic<uint64_t> sSeq{ 1 };
            uint64_t s = sSeq.fetch_add(1, std::memory_order_relaxed);
            uid.guid.d1 = (DWORD)(time(nullptr) ^ (s * 0x9E3779B9u));
            uid.guid.d2 = (WORD)(s & 0xFFFFu);
            uid.guid.d3 = (WORD)(0x4000u | ((s >> 16) & 0x0FFFu));
            uid.guid.d4[0] = 0x80;
            for (int i = 1; i < 8; ++i) uid.guid.d4[i] = (BYTE)((s + i * 37) & 0xFFu);
            WsSetHeader(message, WS_MESSAGE_ID_HEADER, WS_UNIQUE_ID_TYPE, WS_WRITE_REQUIRED_VALUE, &uid, sizeof(uid), error);
            if (message->addressingVersion == WS_ADDRESSING_VERSION_0_9) {
                WS_ENDPOINT_ADDRESS anon{};
                std::u16string u16 = utf8_to_utf16(kWsa09Anon, strlen(kWsa09Anon));
                anon.url.length = (ULONG)u16.size();
                anon.url.chars = (WCHAR *)u16.data();
                WsSetHeader(message, WS_REPLY_TO_HEADER, WS_ENDPOINT_ADDRESS_TYPE, WS_WRITE_REQUIRED_VALUE, &anon, sizeof(anon), error);
            }
        }
    } else if (initialization == WS_REPLY_MESSAGE || initialization == WS_FAULT_MESSAGE) {
        if (initialization == WS_FAULT_MESSAGE) message->isFault = TRUE;
        if (sourceMessage && message->addressingVersion != WS_ADDRESSING_VERSION_TRANSPORT) {
            WS_UNIQUE_ID reqId{};
            if (SUCCEEDED(WsGetHeader(sourceMessage, WS_MESSAGE_ID_HEADER, WS_UNIQUE_ID_TYPE,
                                      WS_READ_REQUIRED_VALUE, message->heap, &reqId, sizeof(reqId), nullptr))) {
                WsSetHeader(message, WS_RELATES_TO_HEADER, WS_UNIQUE_ID_TYPE, WS_WRITE_REQUIRED_VALUE,
                            &reqId, sizeof(reqId), error);
            }
        }
    }
    return S_OK;
}

HRESULT WINAPI WsAddressMessage(WS_MESSAGE *message, const WS_ENDPOINT_ADDRESS *address, WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    if (message->state != WS_MESSAGE_STATE_INITIALIZED) return WS_E_INVALID_OPERATION;
    if (!address) {
        message->isAddressed = TRUE;
        return S_OK;
    }
    WS_ENDPOINT_ADDRESS own;
    if (!ws_take(address, &own) || !probe_ws_string(&own.url))
        return E_INVALIDARG;
    address = &own;
    XmlBufRef hdrRef(address->headers);
    if (address->headers && !hdrRef) return E_INVALIDARG;

    HRESULT hr = WsSetHeader(message, WS_TO_HEADER, WS_STRING_TYPE, WS_WRITE_REQUIRED_VALUE,
                             &address->url, sizeof(WS_STRING), error);
    if (FAILED(hr)) return hr;
    if (address->headers && message->headerBuffer) {
        XmlNode *dstRoot = msg_header_root(message);
        if (dstRoot && address->headers->bof) {
            for (XmlNode *c = address->headers->bof->firstChild; c; c = c->nextSibling) {
                XmlNode *cl = xmlnode_clone_subtree(c);
                if (cl) {
                    xmlnode_append_child(dstRoot, cl);
                    xmlbuf_register_subtree(message->headerBuffer, cl);
                }
            }
        }
    }
    message->isAddressed = TRUE;
    return S_OK;
}

HRESULT WINAPI WsWriteEnvelopeStart(WS_MESSAGE *message, WS_XML_WRITER *writer,
                                    WS_MESSAGE_DONE_CALLBACK doneCallback, void *doneCallbackState,
                                    WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref) return E_INVALIDARG;
    if (doneCallback && !tt_code_callable((const void *)doneCallback)) return E_INVALIDARG;
    if (message->state != WS_MESSAGE_STATE_INITIALIZED) return WS_E_INVALID_OPERATION;

    message->bodyWriter = writer;
    message->doneCallback = doneCallback;
    message->doneCallbackState = doneCallbackState;

    if (message->envelopeVersion != WS_ENVELOPE_VERSION_NONE) {
        const char *sNs = envelope_ns(message->envelopeVersion);
        const char *aNs = addressing_ns(message->addressingVersion);
        static const BYTE kS[] = "s", kA[] = "a", kEnv[] = "Envelope", kHdr[] = "Header", kBody[] = "Body";
        WS_XML_STRING pfxS{ 1, (BYTE *)kS, nullptr, 0 };
        WS_XML_STRING pfxA{ 1, (BYTE *)kA, nullptr, 0 };
        WS_XML_STRING envWs{ 8, (BYTE *)kEnv, nullptr, 0 };
        WS_XML_STRING hdrWs{ 6, (BYTE *)kHdr, nullptr, 0 };
        WS_XML_STRING bodyWs{ 4, (BYTE *)kBody, nullptr, 0 };
        WS_XML_STRING sNsWs{ (ULONG)strlen(sNs), (BYTE *)sNs, nullptr, 0 };
        WS_XML_STRING aNsWs{ (ULONG)strlen(aNs), (BYTE *)aNs, nullptr, 0 };

        HRESULT hr = WsWriteStartElement(writer, &pfxS, &envWs, &sNsWs, error);
        if (FAILED(hr)) return hr;
        if (aNs[0]) {
            /* Explicit xmlns:a before deferred xmlns:s matches Win11 SOAP serialization */
            hr = WsWriteXmlnsAttribute(writer, &pfxA, &aNsWs, FALSE, error);
            if (FAILED(hr)) return hr;
        }
        XmlNode *hdrRoot = msg_header_root(message);
        bool hasWireHdr = false;
        if (hdrRoot) {
            for (XmlNode *c = hdrRoot->firstChild; c; c = c->nextSibling) {
                if (message->addressingVersion == WS_ADDRESSING_VERSION_TRANSPORT && c->nsStr == kWsaNoneNs)
                    continue;
                hasWireHdr = true;
                break;
            }
        }
        if (hasWireHdr) {
            hr = WsWriteStartElement(writer, &pfxS, &hdrWs, &sNsWs, error);
            if (FAILED(hr)) return hr;
            WS_XML_READER *hrRdr = nullptr;
            tt::UnwindUndo r_u((void *)nullptr, [](void *p) { if (p) WsFreeReader((WS_XML_READER *)p); });
            hr = WsCreateReader(nullptr, 0, &hrRdr, error);
            if (hrRdr) r_u.held(hrRdr);
            if (SUCCEEDED(hr)) hr = WsSetInputToBuffer(hrRdr, message->headerBuffer, nullptr, 0, error);
            if (SUCCEEDED(hr)) {
                for (XmlNode *c = hdrRoot->firstChild; c && SUCCEEDED(hr); c = c->nextSibling) {
                    if (message->addressingVersion == WS_ADDRESSING_VERSION_TRANSPORT && c->nsStr == kWsaNoneNs)
                        continue;
                    WS_XML_NODE_POSITION pos{ message->headerBuffer, c };
                    hr = WsSetReaderPosition(hrRdr, &pos, error);
                    if (SUCCEEDED(hr)) hr = WsCopyNode(writer, hrRdr, error);
                }
            }
            r_u.end();
            if (hrRdr) WsFreeReader(hrRdr);
            if (FAILED(hr)) return hr;
            hr = WsWriteEndElement(writer, error); /* </s:Header> */
            if (FAILED(hr)) return hr;
        }
        hr = WsWriteStartElement(writer, &pfxS, &bodyWs, &sNsWs, error);
        if (FAILED(hr)) return hr;
    }

    message->state = WS_MESSAGE_STATE_WRITING;
    return S_OK;
}

HRESULT WINAPI WsWriteEnvelopeEnd(WS_MESSAGE *message, WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    if (message->state != WS_MESSAGE_STATE_WRITING || !message->bodyWriter)
        return WS_E_INVALID_OPERATION;

    HRESULT hr = S_OK;
    if (message->envelopeVersion != WS_ENVELOPE_VERSION_NONE) {
        hr = WsWriteEndElement(message->bodyWriter, error); /* </s:Body> */
        if (SUCCEEDED(hr)) hr = WsWriteEndElement(message->bodyWriter, error); /* </s:Envelope> */
    }
    message->state = WS_MESSAGE_STATE_DONE;
    WS_MESSAGE_DONE_CALLBACK cb = message->doneCallback;
    void *cbState = message->doneCallbackState;
    message->doneCallback = nullptr;
    message->doneCallbackState = nullptr;
    use.release();
    if (cb && tt_code_callable((const void *)cb)) { tt::AppCall app; cb(cbState); }
    return hr;
}

HRESULT WINAPI WsWriteBody(WS_MESSAGE *message, const WS_ELEMENT_DESCRIPTION *bodyDescription,
                           WS_WRITE_OPTION writeOption, const void *value, ULONG valueSize,
                           WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    WS_ELEMENT_DESCRIPTION localDesc{};
    if (!ws_take(bodyDescription, &localDesc)) return E_INVALIDARG;
    if (message->state != WS_MESSAGE_STATE_WRITING || !message->bodyWriter)
        return WS_E_INVALID_OPERATION;
    WS_FAULT_DESCRIPTION faultDesc{};
    static const BYTE kFaultName[] = "Fault";
    WS_XML_STRING faultNameWs{ 5, (BYTE *)kFaultName, nullptr, 0 };
    static const BYTE kSoap11Ns[] = "http://schemas.xmlsoap.org/soap/envelope/";
    static const BYTE kSoap12Ns[] = "http://www.w3.org/2003/05/soap-envelope";
    WS_XML_STRING soapNsWs{};
    if (localDesc.type == WS_FAULT_TYPE) {
        WS_ENVELOPE_VERSION envVer = message->envelopeVersion;
        if (!localDesc.typeDescription) {
            faultDesc.envelopeVersion = envVer;
            localDesc.typeDescription = &faultDesc;
        } else if (ws_take((const WS_FAULT_DESCRIPTION *)localDesc.typeDescription, &faultDesc)) {
            envVer = faultDesc.envelopeVersion;
            localDesc.typeDescription = &faultDesc;
        }
        if (!localDesc.elementLocalName) localDesc.elementLocalName = &faultNameWs;
        if (!localDesc.elementNs) {
            const BYTE *ns = (envVer == WS_ENVELOPE_VERSION_SOAP_1_1) ? kSoap11Ns : kSoap12Ns;
            soapNsWs = { (ULONG)strlen((const char *)ns), (BYTE *)ns, nullptr, 0 };
            localDesc.elementNs = &soapNsWs;
        }
    }
    return WsWriteElement(message->bodyWriter, &localDesc, writeOption, value, valueSize, error);
}

HRESULT WINAPI WsFlushBody(WS_MESSAGE *message, ULONG minSize, const WS_ASYNC_CONTEXT *asyncContext,
                           WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    if (message->state != WS_MESSAGE_STATE_WRITING || !message->bodyWriter)
        return WS_E_INVALID_OPERATION;
    return WsFlushWriter(message->bodyWriter, minSize, asyncContext, error);
}

HRESULT WINAPI WsReadEnvelopeStart(WS_MESSAGE *message, WS_XML_READER *reader,
                                   WS_MESSAGE_DONE_CALLBACK doneCallback, void *doneCallbackState,
                                   WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref) return E_INVALIDARG;
    if (doneCallback && !tt_code_callable((const void *)doneCallback)) return E_INVALIDARG;
    if (message->state != WS_MESSAGE_STATE_EMPTY) return WS_E_INVALID_OPERATION;

    message->bodyReader = reader;
    message->doneCallback = doneCallback;
    message->doneCallbackState = doneCallbackState;
    message->isFault = FALSE;

    if (message->envelopeVersion != WS_ENVELOPE_VERSION_NONE) {
        const char *sNs = envelope_ns(message->envelopeVersion);
        static const BYTE kEnv[] = "Envelope", kHdr[] = "Header", kBody[] = "Body", kFault[] = "Fault";
        WS_XML_STRING envWs{ 8, (BYTE *)kEnv, nullptr, 0 };
        WS_XML_STRING hdrWs{ 6, (BYTE *)kHdr, nullptr, 0 };
        WS_XML_STRING bodyWs{ 4, (BYTE *)kBody, nullptr, 0 };
        WS_XML_STRING faultWs{ 5, (BYTE *)kFault, nullptr, 0 };
        WS_XML_STRING sNsWs{ (ULONG)strlen(sNs), (BYTE *)sNs, nullptr, 0 };

        HRESULT hr = WsReadToStartElement(reader, &envWs, &sNsWs, nullptr, error);
        if (FAILED(hr)) return hr;
        hr = WsReadStartElement(reader, error);
        if (FAILED(hr)) return hr;

        BOOL hasHdr = FALSE;
        hr = WsReadToStartElement(reader, &hdrWs, &sNsWs, &hasHdr, error);
        if (FAILED(hr)) return hr;
        if (hasHdr) {
            hr = xml_reader_read_header_into_buffer(reader, message->heap, &message->headerBuffer);
            if (FAILED(hr)) return hr;
        } else {
            hr = msg_ensure_header_buffer(message, error);
            if (FAILED(hr)) return hr;
        }

        hr = WsReadToStartElement(reader, &bodyWs, &sNsWs, nullptr, error);
        if (FAILED(hr)) return hr;
        hr = WsReadStartElement(reader, error);
        if (FAILED(hr)) return hr;

        /* Detect SOAP Fault element inside Body */
        BOOL isFaultElem = FALSE;
        if (SUCCEEDED(WsReadToStartElement(reader, &faultWs, &sNsWs, &isFaultElem, nullptr)) && isFaultElem) {
            message->isFault = TRUE;
        }
    } else {
        HRESULT hr = msg_ensure_header_buffer(message, error);
        if (FAILED(hr)) return hr;
    }

    message->state = WS_MESSAGE_STATE_READING;
    return S_OK;
}

HRESULT WINAPI WsReadEnvelopeEnd(WS_MESSAGE *message, WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    if (message->state != WS_MESSAGE_STATE_READING || !message->bodyReader)
        return WS_E_INVALID_OPERATION;

    HRESULT hr = S_OK;
    if (message->envelopeVersion != WS_ENVELOPE_VERSION_NONE) {
        /* Skip any unread body nodes until </s:Body> */
        while (true) {
            const WS_XML_NODE *node = nullptr;
            hr = WsGetReaderNode(message->bodyReader, &node, error);
            if (FAILED(hr) || node->nodeType == WS_XML_NODE_TYPE_END_ELEMENT || node->nodeType == WS_XML_NODE_TYPE_EOF)
                break;
            hr = WsSkipNode(message->bodyReader, error);
            if (FAILED(hr)) break;
        }
        if (SUCCEEDED(hr)) hr = WsReadEndElement(message->bodyReader, error); /* </s:Body> */
        if (SUCCEEDED(hr)) hr = WsReadEndElement(message->bodyReader, error); /* </s:Envelope> */
    }
    message->state = WS_MESSAGE_STATE_DONE;
    WS_MESSAGE_DONE_CALLBACK cb = message->doneCallback;
    void *cbState = message->doneCallbackState;
    message->doneCallback = nullptr;
    message->doneCallbackState = nullptr;
    use.release();
    if (cb && tt_code_callable((const void *)cb)) { tt::AppCall app; cb(cbState); }
    return hr;
}

HRESULT WINAPI WsReadBody(WS_MESSAGE *message, const WS_ELEMENT_DESCRIPTION *bodyDescription,
                          WS_READ_OPTION readOption, WS_HEAP *heap, void *value, ULONG valueSize,
                          WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    WS_ELEMENT_DESCRIPTION localDesc{};
    if (!ws_take(bodyDescription, &localDesc)) return E_INVALIDARG;
    if (message->state != WS_MESSAGE_STATE_READING || !message->bodyReader)
        return WS_E_INVALID_OPERATION;
    WS_FAULT_DESCRIPTION faultDesc{};
    static const BYTE kFaultName[] = "Fault";
    WS_XML_STRING faultNameWs{ 5, (BYTE *)kFaultName, nullptr, 0 };
    static const BYTE kSoap11Ns[] = "http://schemas.xmlsoap.org/soap/envelope/";
    static const BYTE kSoap12Ns[] = "http://www.w3.org/2003/05/soap-envelope";
    WS_XML_STRING soapNsWs{};
    if (localDesc.type == WS_FAULT_TYPE) {
        WS_ENVELOPE_VERSION envVer = message->envelopeVersion;
        if (!localDesc.typeDescription) {
            faultDesc.envelopeVersion = envVer;
            localDesc.typeDescription = &faultDesc;
        } else if (ws_take((const WS_FAULT_DESCRIPTION *)localDesc.typeDescription, &faultDesc)) {
            envVer = faultDesc.envelopeVersion;
            localDesc.typeDescription = &faultDesc;
        }
        if (!localDesc.elementLocalName) localDesc.elementLocalName = &faultNameWs;
        if (!localDesc.elementNs) {
            const BYTE *ns = (envVer == WS_ENVELOPE_VERSION_SOAP_1_1) ? kSoap11Ns : kSoap12Ns;
            soapNsWs = { (ULONG)strlen((const char *)ns), (BYTE *)ns, nullptr, 0 };
            localDesc.elementNs = &soapNsWs;
        }
    }
    return WsReadElement(message->bodyReader, &localDesc, readOption,
                         heap ? heap : message->heap, value, valueSize, error);
}

HRESULT WINAPI WsFillBody(WS_MESSAGE *message, ULONG minSize, const WS_ASYNC_CONTEXT *asyncContext,
                          WS_ERROR *error) {
    MessageUse use;
    if (HRESULT uhr = use.enter(message); FAILED(uhr)) return uhr;
    if (message->state != WS_MESSAGE_STATE_READING || !message->bodyReader)
        return WS_E_INVALID_OPERATION;
    return WsFillReader(message->bodyReader, minSize, asyncContext, error);
}

/* =========================================================================
 * Socket & MC-NMF / HTTP Transport Helpers
 * ========================================================================= */

static inline int ws_clamp_timeout(ULONG v) {
    if (v == 0xFFFFFFFFu) return -1;
    return v > (ULONG)INT_MAX ? INT_MAX : (int)v;
}

static inline int64_t ws_mono_now_ns() {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static inline int64_t ws_deadline_ns(int timeoutMs) {
    if (timeoutMs < 0) return -1;
    return ws_mono_now_ns() + (int64_t)timeoutMs * 1000000LL;
}

static inline int ws_remaining_ms(int64_t deadlineNs) {
    if (deadlineNs < 0) return -1;
    int64_t rem = deadlineNs - ws_mono_now_ns();
    if (rem <= 0) return 0;
    int64_t ms = (rem + 999999LL) / 1000000LL;
    return ms > INT_MAX ? INT_MAX : (int)ms;
}

static bool sock_wait_io(int fd, short events, int timeoutMs) {
    return tt_poll_fd_eintr(fd, events, timeoutMs) > 0;
}
/* the same for a loop whose every round may find the socket ready: the deadline ends it all the same */
static bool sock_wait_until(int fd, short events, int64_t deadline) {
    int left = ws_remaining_ms(deadline);
    return left != 0 && sock_wait_io(fd, events, left);
}

/* The TLS connection of a channel: one thread may read while another writes, but OpenSSL allows only one call on an SSL
 * at a time. The lock covers one SSL_* call with its SSL_get_error (the socket is non-blocking), never a wait: a peer
 * that does not read holds up no reader, one that does not send no writer. */
struct WsTls {
    SSL *ssl;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::atomic<bool> ended{ false };   /* aborted or shut down: what has already arrived does not count any more */
    explicit WsTls(SSL *s) : ssl(s) {}
    ~WsTls() { pthread_mutex_destroy(&lock); }
    static void destroy(WsTls *t) {
        if (!t) return;
        SSL *s = std::exchange(t->ssl, nullptr);
        delete t;
        if (s) {
            ERR_clear_error();
            SSL_shutdown(s);
            tt_tls_flush(s);
            SSL_free(s);
            ERR_clear_error();
        }
    }
    WsTls(const WsTls &) = delete;
    WsTls &operator=(const WsTls &) = delete;
};

/* Win32 kernel32 & secur32 dynamic lookups for NamedPipe + SSPI MC-NMF framing */
struct WsSecHandle { ULONG_PTR dwLower, dwUpper; };
struct WsSecBuf { DWORD cbBuffer, BufferType; void *pvBuffer; };
struct WsSecBufDesc { DWORD ulVersion, cBuffers; WsSecBuf *pBuffers; };
struct WsAuthIdW { const WCHAR *User; DWORD UserLength; const WCHAR *Domain; DWORD DomainLength; const WCHAR *Password; DWORD PasswordLength; DWORD Flags; };
struct WsSecPkgSizes { ULONG cbMaxToken, cbMaxSignature, cbBlockSize, cbSecurityTrailer; };

struct WsOverlapped { ULONG_PTR Internal, InternalHigh; DWORD Offset, OffsetHigh; HANDLE hEvent; };

struct WsK32PipeApi {
    HANDLE (WINAPI *CreateNamedPipeW)(const WCHAR *, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, void *);
    BOOL   (WINAPI *ConnectNamedPipe)(HANDLE, WsOverlapped *);
    BOOL   (WINAPI *WaitNamedPipeW)(const WCHAR *, DWORD);
    HANDLE (WINAPI *CreateFileW)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    BOOL   (WINAPI *ReadFile)(HANDLE, void *, DWORD, DWORD *, WsOverlapped *);
    BOOL   (WINAPI *WriteFile)(HANDLE, const void *, DWORD, DWORD *, WsOverlapped *);
    BOOL   (WINAPI *GetOverlappedResult)(HANDLE, WsOverlapped *, DWORD *, BOOL);
    BOOL   (WINAPI *CancelIoEx)(HANDLE, WsOverlapped *);
    HANDLE (WINAPI *CreateEventW)(void *, BOOL, BOOL, const WCHAR *);
    BOOL   (WINAPI *SetEvent)(HANDLE);
    BOOL   (WINAPI *ResetEvent)(HANDLE);
    DWORD  (WINAPI *WaitForMultipleObjects)(DWORD, const HANDLE *, BOOL, DWORD);
    BOOL   (WINAPI *CloseHandle)(HANDLE);
    DWORD  (WINAPI *GetLastError)(void);
};

#define WS_CACHED_BUILTIN(dll, name) ({ static void *tt_cached_slot_ = nullptr; tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); })

static WsK32PipeApi g_ws_k32_val = {};
static uint32_t g_ws_k32_ready = 0;
static pthread_mutex_t g_ws_k32_mu = PTHREAD_MUTEX_INITIALIZER;
static WINAPI __attribute__((noinline, cold)) const WsK32PipeApi *ws_k32_init_cold() {
    WsK32PipeApi tmp = {
        (decltype(tmp.CreateNamedPipeW))WS_CACHED_BUILTIN("kernel32", "CreateNamedPipeW"),
        (decltype(tmp.ConnectNamedPipe))WS_CACHED_BUILTIN("kernel32", "ConnectNamedPipe"),
        (decltype(tmp.WaitNamedPipeW))WS_CACHED_BUILTIN("kernel32", "WaitNamedPipeW"),
        (decltype(tmp.CreateFileW))WS_CACHED_BUILTIN("kernel32", "CreateFileW"),
        (decltype(tmp.ReadFile))WS_CACHED_BUILTIN("kernel32", "ReadFile"),
        (decltype(tmp.WriteFile))WS_CACHED_BUILTIN("kernel32", "WriteFile"),
        (decltype(tmp.GetOverlappedResult))WS_CACHED_BUILTIN("kernel32", "GetOverlappedResult"),
        (decltype(tmp.CancelIoEx))WS_CACHED_BUILTIN("kernel32", "CancelIoEx"),
        (decltype(tmp.CreateEventW))WS_CACHED_BUILTIN("kernel32", "CreateEventW"),
        (decltype(tmp.SetEvent))WS_CACHED_BUILTIN("kernel32", "SetEvent"),
        (decltype(tmp.ResetEvent))WS_CACHED_BUILTIN("kernel32", "ResetEvent"),
        (decltype(tmp.WaitForMultipleObjects))WS_CACHED_BUILTIN("kernel32", "WaitForMultipleObjects"),
        (decltype(tmp.CloseHandle))WS_CACHED_BUILTIN("kernel32", "CloseHandle"),
        (decltype(tmp.GetLastError))WS_CACHED_BUILTIN("kernel32", "GetLastError"),
    };
    tt::SysvScopedLock l(g_ws_k32_mu);
    if (!__atomic_load_n(&g_ws_k32_ready, __ATOMIC_RELAXED)) {
        g_ws_k32_val = tmp;
        __atomic_store_n(&g_ws_k32_ready, 1u, __ATOMIC_RELEASE);
    }
    return &g_ws_k32_val;
}
static inline __attribute__((always_inline)) const WsK32PipeApi &ws_k32() {
    if (__builtin_expect(__atomic_load_n(&g_ws_k32_ready, __ATOMIC_ACQUIRE) != 0u, 1))
        return g_ws_k32_val;
    return *ws_k32_init_cold();
}

struct WsSspiApi {
    LONG (WINAPI *AcquireCredentialsHandleW)(const WCHAR *, const WCHAR *, ULONG, void *, void *, void *, void *, WsSecHandle *, int64_t *);
    LONG (WINAPI *InitializeSecurityContextW)(WsSecHandle *, WsSecHandle *, const WCHAR *, ULONG, ULONG, ULONG, WsSecBufDesc *, ULONG, WsSecHandle *, WsSecBufDesc *, ULONG *, int64_t *);
    LONG (WINAPI *AcceptSecurityContext)(WsSecHandle *, WsSecHandle *, WsSecBufDesc *, ULONG, ULONG, WsSecHandle *, WsSecBufDesc *, ULONG *, int64_t *);
    LONG (WINAPI *EncryptMessage)(WsSecHandle *, ULONG, WsSecBufDesc *, ULONG);
    LONG (WINAPI *DecryptMessage)(WsSecHandle *, WsSecBufDesc *, ULONG, ULONG *);
    LONG (WINAPI *MakeSignature)(WsSecHandle *, ULONG, WsSecBufDesc *, ULONG);
    LONG (WINAPI *VerifySignature)(WsSecHandle *, WsSecBufDesc *, ULONG, ULONG *);
    LONG (WINAPI *QueryContextAttributesW)(WsSecHandle *, ULONG, void *);
    LONG (WINAPI *DeleteSecurityContext)(WsSecHandle *);
    LONG (WINAPI *FreeCredentialsHandle)(WsSecHandle *);
};

static WsSspiApi g_ws_sspi_val = {};
static uint32_t g_ws_sspi_ready = 0;
static pthread_mutex_t g_ws_sspi_mu = PTHREAD_MUTEX_INITIALIZER;
static WINAPI __attribute__((noinline, cold)) const WsSspiApi *ws_sspi_init_cold() {
    WsSspiApi tmp = {
        (decltype(tmp.AcquireCredentialsHandleW))WS_CACHED_BUILTIN("secur32", "AcquireCredentialsHandleW"),
        (decltype(tmp.InitializeSecurityContextW))WS_CACHED_BUILTIN("secur32", "InitializeSecurityContextW"),
        (decltype(tmp.AcceptSecurityContext))WS_CACHED_BUILTIN("secur32", "AcceptSecurityContext"),
        (decltype(tmp.EncryptMessage))WS_CACHED_BUILTIN("secur32", "EncryptMessage"),
        (decltype(tmp.DecryptMessage))WS_CACHED_BUILTIN("secur32", "DecryptMessage"),
        (decltype(tmp.MakeSignature))WS_CACHED_BUILTIN("secur32", "MakeSignature"),
        (decltype(tmp.VerifySignature))WS_CACHED_BUILTIN("secur32", "VerifySignature"),
        (decltype(tmp.QueryContextAttributesW))WS_CACHED_BUILTIN("secur32", "QueryContextAttributesW"),
        (decltype(tmp.DeleteSecurityContext))WS_CACHED_BUILTIN("secur32", "DeleteSecurityContext"),
        (decltype(tmp.FreeCredentialsHandle))WS_CACHED_BUILTIN("secur32", "FreeCredentialsHandle"),
    };
    tt::SysvScopedLock l(g_ws_sspi_mu);
    if (!__atomic_load_n(&g_ws_sspi_ready, __ATOMIC_RELAXED)) {
        g_ws_sspi_val = tmp;
        __atomic_store_n(&g_ws_sspi_ready, 1u, __ATOMIC_RELEASE);
    }
    return &g_ws_sspi_val;
}
static inline __attribute__((always_inline)) const WsSspiApi &ws_sspi_api() {
    if (__builtin_expect(__atomic_load_n(&g_ws_sspi_ready, __ATOMIC_ACQUIRE) != 0u, 1))
        return g_ws_sspi_val;
    return *ws_sspi_init_cold();
}

struct WsSspi {
    WsSecHandle cred{};
    WsSecHandle ctx{};
    bool haveCred = false;
    bool haveCtx = false;
    bool protect = false;
    bool encrypt = false;
    ULONG sigSize = 16;
    pthread_mutex_t writeLock = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_t readLock = PTHREAD_MUTEX_INITIALIZER;
    std::vector<BYTE> readBuf;
    size_t readOff = 0;

    ~WsSspi() {
        pthread_mutex_destroy(&writeLock);
        pthread_mutex_destroy(&readLock);
    }
    static void destroy(WsSspi *s) {
        if (!s) return;
        WsSecHandle c = s->ctx;
        WsSecHandle cr = s->cred;
        bool hctx = std::exchange(s->haveCtx, false);
        bool hcred = std::exchange(s->haveCred, false);
        delete s;
        const auto &api = ws_sspi_api();
        if (hctx && api.DeleteSecurityContext) api.DeleteSecurityContext(&c);
        if (hcred && api.FreeCredentialsHandle) api.FreeCredentialsHandle(&cr);
    }
    WsSspi() = default;
    WsSspi(const WsSspi &) = delete;
    WsSspi &operator=(const WsSspi &) = delete;
};
struct WsSspiDeleter { void operator()(WsSspi *s) const { WsSspi::destroy(s); } };
using WsSspiPtr = std::unique_ptr<WsSspi, WsSspiDeleter>;

static std::u16string netpipe_win32_name(const std::string &host, const std::string &path, bool isListener) {
    std::string cleanHost = host;
    if (cleanHost.size() >= 2 && cleanHost.front() == '[' && cleanHost.back() == ']')
        cleanHost = cleanHost.substr(1, cleanHost.size() - 2);
    std::string server = ".";
    if (!isListener && !cleanHost.empty() &&
        strcasecmp(cleanHost.c_str(), "localhost") != 0 &&
        cleanHost != "127.0.0.1" && cleanHost != "::1" &&
        cleanHost != "+" && cleanHost != "*" && cleanHost != ".") {
        server = cleanHost;
    }
    std::string sub;
    for (char c : path) {
        if (c == '?' || c == '#') break;
        if (c == '/' || c == '\\') {
            if (!sub.empty() && sub.back() != '_') sub.push_back('_');
        } else {
            sub.push_back((char)tolower((unsigned char)c));
        }
    }
    while (!sub.empty() && sub.back() == '_') sub.pop_back();
    if (sub.empty()) sub = "root";
    std::string full = "\\\\" + server + "\\pipe\\ws_netpipe_" + sub;
    return utf8_to_utf16(full.data(), full.size());
}

struct PipeIoStage {
    void *alloc_base;
    HANDLE hPipe;
    tt_object *pipeObj;
    tt_object *abandonPipeObj;
    WsOverlapped ov;
    DWORD done;
    bool pending;
    PipeIoStage *next_retired;
};

static PipeIoStage *pipe_io_stage_alloc(size_t buf_cap, BYTE **buf_out = nullptr) {
    const size_t meta_off = (buf_cap + 15u) & ~(size_t)15u;
    auto *base = static_cast<BYTE *>(tt_heap_alloc(meta_off + sizeof(PipeIoStage), false));
    if (!base) return nullptr;
    auto *st = reinterpret_cast<PipeIoStage *>(base + meta_off);
    st->alloc_base = base;
    st->pipeObj = nullptr;
    if (buf_out) *buf_out = base;
    return st;
}

static void pipe_io_stage_cleanup(void *raw) {
    auto *st = static_cast<PipeIoStage *>(raw);
    if (!st) return;
    if (st->pending) {
        if (st->pipeObj && st->pipeObj->type == TT_OBJ_FILE && st->pipeObj->u.file.pipe)
            tt_pipe_cancel_conn(st->pipeObj, &st->ov, nullptr, 0xC0000120u /* STATUS_CANCELLED */);
        bool same = false;
        if (st->pipeObj) {
            tt_object *cur = tt_handle_get(st->hPipe, TT_OBJ_FILE);
            if (cur) {
                same = (cur == st->pipeObj);
                tt_object_release(cur);
            }
        }
        if (same) {
            const auto &k = ws_k32();
            if (k.CancelIoEx) k.CancelIoEx(st->hPipe, &st->ov);
            if (k.GetOverlappedResult) k.GetOverlappedResult(st->hPipe, &st->ov, &st->done, TRUE);
        } else if (__atomic_load_n(&st->ov.Internal, __ATOMIC_ACQUIRE) == 0x103u /* STATUS_PENDING */) {
            PipeIoStage *head = __atomic_load_n(&g_retired_pipe_stages, __ATOMIC_RELAXED);
            do { st->next_retired = head; }
            while (!__atomic_compare_exchange_n(&g_retired_pipe_stages, &head, st, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
            return;
        }
        st->pending = false;
    }
    void *base = st->alloc_base;
    HANDLE hp = st->hPipe;
    tt_object *pobj = st->pipeObj;
    st->pipeObj = nullptr;
    tt_object *ab = st->abandonPipeObj;
    st->abandonPipeObj = nullptr;
    tt_heap_free(base);
    if (ab) {
        tt_handle_close_if(hp, ab);
        tt_object_release(ab);
    }
    if (pobj) tt_object_release(pobj);
}

static WINAPI __attribute__((noinline, cold)) void ws_drain_retired_pipe_stages_slow(void) {
    if (__builtin_expect(!__atomic_load_n(&g_retired_pipe_stages, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    tt::UnwindUndo repush(nullptr, [](void *p) {
        auto *rem = static_cast<PipeIoStage *>(p);
        if (!rem) return;
        PipeIoStage *tail = rem;
        while (tail->next_retired) tail = tail->next_retired;
        PipeIoStage *head = __atomic_load_n(&g_retired_pipe_stages, __ATOMIC_RELAXED);
        do { tail->next_retired = head; }
        while (!__atomic_compare_exchange_n(&g_retired_pipe_stages, &head, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    }, /*at_end=*/true);
    PipeIoStage *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_pipe_stages, (PipeIoStage *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        PipeIoStage *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        pipe_io_stage_cleanup(cur);
    }
    repush.end();
}

static void pipe_io_stage_retire_at_end(void *raw) {
    if (!tt_unwind_ending || !raw) return;
    auto *st = static_cast<PipeIoStage *>(raw);
    PipeIoStage *head = __atomic_load_n(&g_retired_pipe_stages, __ATOMIC_RELAXED);
    do { st->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_pipe_stages, &head, st, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}

static bool pipe_wait_ov(HANDLE hPipe, WsOverlapped *ov, HANDLE opEv, HANDLE wakeEv, int64_t deadline,
                         DWORD *xfer, bool *timedOut) {
    const auto &k = ws_k32();
    *xfer = 0;
    if (timedOut) *timedOut = false;
    HANDLE hs[2] = { opEv, wakeEv };
    DWORD n = wakeEv ? 2u : 1u;
    int left = ws_remaining_ms(deadline);
    DWORD waitMs = (left < 0) ? 0xFFFFFFFFu : (DWORD)left;
    DWORD wr = k.WaitForMultipleObjects(n, hs, FALSE, waitMs);
    if (wr == 0 /* WAIT_OBJECT_0 */) {
        if (k.GetOverlappedResult(hPipe, ov, xfer, FALSE) != FALSE) return true;
        DWORD gerr = k.GetLastError ? k.GetLastError() : 0;
        if (gerr != 996u /* ERROR_IO_INCOMPLETE */) return false;
    } else if (wr == 258u /* WAIT_TIMEOUT */ && timedOut) {
        *timedOut = true;
    }
    if (k.CancelIoEx) k.CancelIoEx(hPipe, ov);
    k.GetOverlappedResult(hPipe, ov, xfer, TRUE);
    return false;
}

static bool pipe_write_all(HANDLE hPipe, HANDLE wEv, HANDLE wakeEv, const BYTE *data, size_t len, int64_t deadline) {
    const auto &k = ws_k32();
    if (!hPipe || !wEv || !k.WriteFile || !k.ResetEvent || !k.WaitForMultipleObjects || !k.GetOverlappedResult)
        return false;
    if (len == 0) return true;
    const size_t stage_cap = std::min<size_t>(len, 65536u);
    BYTE *stage_buf = nullptr;
    auto *st = pipe_io_stage_alloc(stage_cap, &stage_buf);
    if (!st) return false;
    st->hPipe = hPipe;
    st->pipeObj = tt_handle_get(hPipe, TT_OBJ_FILE);
    st->abandonPipeObj = nullptr;
    st->pending = false;
    st->next_retired = nullptr;
    tt::UnwindUndo st_undo(st, pipe_io_stage_cleanup, /*at_end=*/false);
    tt::UnwindUndo st_end(st, pipe_io_stage_retire_at_end, /*at_end=*/true);
    size_t sent = 0;
    bool res = true;
    while (sent < len) {
        if (ws_remaining_ms(deadline) == 0) { res = false; break; }
        k.ResetEvent(wEv);
        st->ov = {};
        st->ov.hEvent = wEv;
        st->done = 0;
        DWORD chunk = (DWORD)std::min<size_t>(len - sent, stage_cap);
        memcpy(stage_buf, data + sent, chunk);
        st->pending = true;
        BOOL ok = k.WriteFile(hPipe, stage_buf, chunk, &st->done, &st->ov);
        if (!ok) {
            DWORD err = k.GetLastError ? k.GetLastError() : 0;
            if (err != 997u /* ERROR_IO_PENDING */) { st->pending = false; res = false; break; }
            bool wok = pipe_wait_ov(hPipe, &st->ov, wEv, wakeEv, deadline, &st->done, nullptr);
            st->pending = false;
            if (!wok) { res = false; break; }
        } else {
            st->pending = false;
        }
        DWORD done = st->done;
        if (done == 0 || done > chunk) { res = false; break; }
        sent += done;
    }
    tt_object *dropPipe = nullptr;
    {
        tt::NoStop ns;
        dropPipe = st->pipeObj;
        st->pipeObj = nullptr;
        st_end.end();
        st_undo.end();
    }
    tt_heap_free(st->alloc_base);
    if (dropPipe) tt_object_release(dropPipe);
    return res;
}

static ssize_t pipe_read_some(HANDLE hPipe, HANDLE rEv, HANDLE wakeEv, BYTE *buf, size_t maxLen, int64_t deadline) {
    const auto &k = ws_k32();
    if (!hPipe || !rEv || !k.ReadFile || !k.ResetEvent || !k.WaitForMultipleObjects || !k.GetOverlappedResult)
        return -1;
    if (ws_remaining_ms(deadline) == 0) return -2;
    DWORD chunk = (DWORD)std::min<size_t>(maxLen, 65536u);
    const size_t stage_cap = chunk ? (size_t)chunk : 1u;
    BYTE *stage_buf = nullptr;
    auto *st = pipe_io_stage_alloc(stage_cap, &stage_buf);
    if (!st) return -1;
    st->hPipe = hPipe;
    st->pipeObj = tt_handle_get(hPipe, TT_OBJ_FILE);
    st->abandonPipeObj = nullptr;
    st->pending = false;
    st->next_retired = nullptr;
    tt::UnwindUndo st_undo(st, pipe_io_stage_cleanup, /*at_end=*/false);
    tt::UnwindUndo st_end(st, pipe_io_stage_retire_at_end, /*at_end=*/true);
    k.ResetEvent(rEv);
    st->ov = {};
    st->ov.hEvent = rEv;
    st->done = 0;
    ssize_t ret = 0;
    st->pending = true;
    BOOL ok = k.ReadFile(hPipe, stage_buf, chunk, &st->done, &st->ov);
    if (!ok) {
        DWORD err = k.GetLastError ? k.GetLastError() : 0;
        if (err == 109u /* ERROR_BROKEN_PIPE */ || err == 38u /* ERROR_HANDLE_EOF */) {
            st->pending = false;
            ret = 0;
        } else if (err != 997u /* ERROR_IO_PENDING */) {
            st->pending = false;
            ret = -1;
        } else {
            bool to = false;
            bool rok = pipe_wait_ov(hPipe, &st->ov, rEv, wakeEv, deadline, &st->done, &to);
            st->pending = false;
            if (!rok) {
                if (to) ret = -2;
                else {
                    DWORD gerr = k.GetLastError ? k.GetLastError() : 0;
                    ret = (gerr == 109u || gerr == 38u) ? 0 : -1;
                }
            } else {
                DWORD done = st->done;
                if (done > chunk) done = chunk;
                if (done) memcpy(buf, stage_buf, done);
                ret = (ssize_t)done;
            }
        }
    } else {
        st->pending = false;
        DWORD done = st->done;
        if (done > chunk) done = chunk;
        if (done) memcpy(buf, stage_buf, done);
        ret = (ssize_t)done;
    }
    tt_object *dropPipe = nullptr;
    {
        tt::NoStop ns;
        dropPipe = st->pipeObj;
        st->pipeObj = nullptr;
        st_end.end();
        st_undo.end();
    }
    tt_heap_free(st->alloc_base);
    if (dropPipe) tt_object_release(dropPipe);
    return ret;
}

struct WsNmfIo {
    int fd = -1;
    WsTls *tls = nullptr;
    HANDLE pipe = nullptr;
    HANDLE rEv = nullptr;
    HANDLE wEv = nullptr;
    HANDLE wakeEv = nullptr;
    WsSspi *sspi = nullptr;
};

static bool ws_tls_write_all(int fd, WsTls *tls, const BYTE *data, size_t len, int64_t deadline) {
    tt::KeepErrno keep_errno;
    for (size_t sent = 0;;) {
        int out, err = SSL_ERROR_NONE;
        bool eintr = false;
        {
            tt::SysvScopedLock l(tls->lock);
            out = tt_tls_flush(tls->ssl);
            if (out > 0 && sent < len) {
                ERR_clear_error();
                errno = 0;
                int n = SSL_write(tls->ssl, data + sent, (int)std::min<size_t>(len - sent, 65536));
                int saved_errno = errno;
                if (n > 0) sent += (size_t)n;
                else err = SSL_get_error(tls->ssl, n);
                ERR_clear_error();
                out = tt_tls_flush(tls->ssl);
                if (err == SSL_ERROR_SYSCALL && n < 0 && saved_errno == EINTR && out >= 0) eintr = true;
            }
        }
        if (eintr) continue;
        if (out < 0 || (err != SSL_ERROR_NONE && err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)) return false;
        int left = ws_remaining_ms(deadline);
        if (out == 0 || err == SSL_ERROR_WANT_WRITE) {
            short ev = (err == SSL_ERROR_WANT_READ) ? (short)(POLLIN | POLLOUT) : POLLOUT;
            if (!sock_wait_io(fd, ev, left)) return false;
        } else if (err == SSL_ERROR_WANT_READ) {
            /* in slices: the reader may take the bytes this write waits for, and nothing more arrives */
            if (!sock_wait_io(fd, POLLIN, left < 0 ? 50 : std::min(left, 50)) && ws_remaining_ms(deadline) == 0) return false;
        } else if (sent == len) return true;
    }
}

static bool sock_write_all(int fd, WsTls *tls, const BYTE *data, size_t len, int64_t deadline) {
    tt::KeepErrno keep_errno;
    if (tls) return ws_tls_write_all(fd, tls, data, len, deadline);
    size_t sent = 0;
    while (sent < len) {
        if (!sock_wait_io(fd, POLLOUT, ws_remaining_ms(deadline))) return false;
        ssize_t n = send(fd, data + sent, len - sent, MSG_NOSIGNAL);
        if (n > 0) sent += (size_t)n;
        else if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;   /* (non-blocking: poll again) */
        else return false;
    }
    return true;
}

static ssize_t sock_read_some(int fd, WsTls *tls, BYTE *buf, size_t maxLen, int64_t deadline) {
    tt::KeepErrno keep_errno;
    while (tls) {
        if (tls->ended.load(std::memory_order_relaxed)) return -1;
        int n, out, err = SSL_ERROR_NONE;
        {
            tt::SysvScopedLock l(tls->lock);
            ERR_clear_error();
            errno = 0;
            n = SSL_read(tls->ssl, buf, (int)std::min<size_t>(maxLen, 65536));
            int saved_errno = errno;
            if (n <= 0) err = SSL_get_error(tls->ssl, n);
            ERR_clear_error();
            out = tt_tls_flush(tls->ssl);   /* the answer to a KeyUpdate, or what a writer has left there */
            if (err == SSL_ERROR_SYSCALL && n < 0 && saved_errno == EINTR) continue;
        }
        if (n > 0) return n;
        if (err == SSL_ERROR_ZERO_RETURN) return 0;
        if (err != SSL_ERROR_WANT_READ || out < 0) return -1;
        if (!sock_wait_until(fd, (short)(out ? POLLIN : POLLIN | POLLOUT), deadline)) return -2; /* timeout */
    }
    if (!sock_wait_io(fd, POLLIN, ws_remaining_ms(deadline))) return -2; /* timeout */
    while (true) {
        ssize_t n = recv(fd, buf, maxLen, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {   /* (non-blocking: a wakeup without data) */
            if (!sock_wait_io(fd, POLLIN, ws_remaining_ms(deadline))) return -2;
            continue;
        }
        return n;
    }
}

/* the TLS handshake on a non-blocking socket, each wait bounded by the timeout (bug: a blocking SSL_connect hung on a
 * silent server, and nothing could end it) */
static bool ssl_connect_nb(int fd, SSL *ssl, int64_t deadline) {
    tt::KeepErrno keep_errno;
    for (;;) {
        ERR_clear_error();
        errno = 0;
        int r = SSL_connect(ssl);
        int saved_errno = errno;
        if (r == 1) return true;
        int err = SSL_get_error(ssl, r);
        ERR_clear_error();
        if (err == SSL_ERROR_WANT_READ) { if (!sock_wait_until(fd, POLLIN, deadline)) return false; }
        else if (err == SSL_ERROR_WANT_WRITE) { if (!sock_wait_until(fd, POLLOUT, deadline)) return false; }
        else if (err == SSL_ERROR_SYSCALL && r < 0 && saved_errno == EINTR) continue;
        else return false;
    }
}

/* the socket a channel's connect waits on (-1: none), so an abort or close can shut it down at once, also with
 * timeouts disabled; false: the channel is aborted (nothing published) */
static bool channel_set_connect_fd(WS_CHANNEL *ch, int fd);
/* sockets stay non-blocking: every wait is a poll that an abort's shutdown() ends */
static int tcp_connect_host(WS_CHANNEL *ch, const std::string &host, USHORT port, int64_t deadline, WS_IP_VERSION ipVer) {
    tt::KeepErrno keep_errno;
    struct addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = (ipVer == WS_IP_VERSION_4) ? AF_INET : (ipVer == WS_IP_VERSION_6) ? AF_INET6 : AF_UNSPEC;
    char portStr[16];
    snprintf(portStr, sizeof(portStr), "%u", (unsigned)port);
    std::string cleanHost = host;
    if (cleanHost.size() >= 2 && cleanHost.front() == '[' && cleanHost.back() == ']')
        cleanHost = cleanHost.substr(1, cleanHost.size() - 2);

    struct addrinfo *res = nullptr;
    if (getaddrinfo(cleanHost.c_str(), portStr, &hints, &res) != 0 || !res) return -1;

    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        int s = socket(ai->ai_family, ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, ai->ai_protocol);
        if (s < 0) continue;
        if (!channel_set_connect_fd(ch, s)) { close(s); break; }
        int rc = connect(s, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0) {
            fd = s;
            break;
        }
        if (errno == EINPROGRESS || errno == EINTR) {
            if (sock_wait_io(s, POLLOUT, ws_remaining_ms(deadline))) {
                int soErr = 0; socklen_t slen = sizeof(soErr);
                if (getsockopt(s, SOL_SOCKET, SO_ERROR, &soErr, &slen) == 0 && soErr == 0) {
                    fd = s;
                    break;
                }
            }
        }
        channel_set_connect_fd(ch, -1);
        close(s);
    }
    freeaddrinfo(res);
    if (fd >= 0) {   /* (still published: the caller unpublishes it once the handshake is done) */
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }
    return fd;
}

/* MC-NMF framing helpers */
static void nmf_append_mbint31(std::vector<uint8_t> &out, uint32_t v) {
    while (v >= 0x80u) { out.push_back((uint8_t)((v & 0x7Fu) | 0x80u)); v >>= 7; }
    out.push_back((uint8_t)v);
}

static bool nmf_io_raw_write_all(const WsNmfIo &io, const BYTE *data, size_t len, int64_t deadline) {
    if (io.pipe) return pipe_write_all(io.pipe, io.wEv, io.wakeEv, data, len, deadline);
    return sock_write_all(io.fd, io.tls, data, len, deadline);
}

static ssize_t nmf_io_raw_read_some(const WsNmfIo &io, BYTE *buf, size_t maxLen, int64_t deadline) {
    if (io.pipe) return pipe_read_some(io.pipe, io.rEv, io.wakeEv, buf, maxLen, deadline);
    return sock_read_some(io.fd, io.tls, buf, maxLen, deadline);
}

static HRESULT nmf_io_raw_read_exact(const WsNmfIo &io, BYTE *buf, size_t len, int64_t deadline) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = nmf_io_raw_read_some(io, buf + got, len - got, deadline);
        if (n <= 0) return n == -2 ? WS_E_OPERATION_TIMED_OUT : WS_E_ENDPOINT_DISCONNECTED;
        got += (size_t)n;
    }
    return S_OK;
}

static bool nmf_io_write_all(const WsNmfIo &io, const BYTE *data, size_t len, int64_t deadline) {
    if (!io.sspi || !io.sspi->protect)
        return nmf_io_raw_write_all(io, data, len, deadline);
    const auto &api = ws_sspi_api();
    if (io.sspi->encrypt ? !api.EncryptMessage : !api.MakeSignature) return false;
    tt::SysvScopedLock l(io.sspi->writeLock);
    size_t sent = 0;
    std::vector<BYTE> frame;
    while (sent < len) {
        size_t chunk = std::min<size_t>(len - sent, 65536u);
        ULONG sigSz = io.sspi->sigSize ? io.sspi->sigSize : 16u;
        size_t total = 0;
        if (!tt::checked_add((size_t)4u + sigSz, chunk, &total) || !tt::try_vec_grow(frame, total))
            return false;
        frame.resize(total);
        memcpy(frame.data() + 4 + sigSz, data + sent, chunk);
        WsSecBuf bufs[2] = {
            { sigSz, 2u /* SECBUFFER_TOKEN */, frame.data() + 4 },
            { (DWORD)chunk, 1u /* SECBUFFER_DATA */, frame.data() + 4 + sigSz }
        };
        WsSecBufDesc desc{ 0, 2, bufs };
        LONG sst = io.sspi->encrypt
            ? api.EncryptMessage(&io.sspi->ctx, 0, &desc, 0)
            : api.MakeSignature(&io.sspi->ctx, 0, &desc, 0);
        if (sst != 0) return false;
        ULONG actualSig = bufs[0].cbBuffer;
        if (actualSig < sigSz) {
            memmove(frame.data() + 4 + actualSig, frame.data() + 4 + sigSz, chunk);
            total = 4u + actualSig + chunk;
        }
        uint32_t bodyLen = (uint32_t)(actualSig + chunk);
        frame[0] = (BYTE)(bodyLen & 0xFFu);
        frame[1] = (BYTE)((bodyLen >> 8) & 0xFFu);
        frame[2] = (BYTE)((bodyLen >> 16) & 0xFFu);
        frame[3] = (BYTE)((bodyLen >> 24) & 0xFFu);
        if (!nmf_io_raw_write_all(io, frame.data(), total, deadline)) return false;
        sent += chunk;
    }
    return true;
}

static ssize_t nmf_io_read_some(const WsNmfIo &io, BYTE *buf, size_t maxLen, int64_t deadline) {
    if (!io.sspi || !io.sspi->protect)
        return nmf_io_raw_read_some(io, buf, maxLen, deadline);
    const auto &api = ws_sspi_api();
    if (io.sspi->encrypt ? !api.DecryptMessage : !api.VerifySignature) return -1;
    tt::SysvScopedLock l(io.sspi->readLock);
    if (io.sspi->readOff < io.sspi->readBuf.size()) {
        size_t avail = io.sspi->readBuf.size() - io.sspi->readOff;
        size_t take = std::min(avail, maxLen);
        memcpy(buf, io.sspi->readBuf.data() + io.sspi->readOff, take);
        io.sspi->readOff += take;
        if (io.sspi->readOff == io.sspi->readBuf.size()) { io.sspi->readBuf.clear(); io.sspi->readOff = 0; }
        return (ssize_t)take;
    }
    BYTE hdr[4];
    ssize_t first = nmf_io_raw_read_some(io, hdr, 1, deadline);
    if (first <= 0) return first;
    HRESULT hr = nmf_io_raw_read_exact(io, hdr + 1, 3, deadline);
    if (FAILED(hr)) return hr == WS_E_OPERATION_TIMED_OUT ? -2 : -1;
    uint32_t bodyLen = (uint32_t)hdr[0] | ((uint32_t)hdr[1] << 8) | ((uint32_t)hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
    ULONG sigSz = io.sspi->sigSize ? io.sspi->sigSize : 16u;
    if (bodyLen <= sigSz) return -1;
    std::vector<BYTE> raw;
    BYTE chunk[4096];
    while (raw.size() < bodyLen) {
        size_t want = std::min<size_t>(bodyLen - raw.size(), sizeof(chunk));
        ssize_t n = nmf_io_raw_read_some(io, chunk, want, deadline);
        if (n <= 0) return n == -2 ? -2 : -1;
        size_t need = 0;
        if (!tt::checked_add(raw.size(), (size_t)n, &need) || !tt::try_vec_grow(raw, need))
            return -1;
        raw.insert(raw.end(), chunk, chunk + (size_t)n);
    }
    ULONG dataLen = bodyLen - sigSz;
    WsSecBuf bufs[2] = {
        { sigSz, 2u /* SECBUFFER_TOKEN */, raw.data() },
        { dataLen, 1u /* SECBUFFER_DATA */, raw.data() + sigSz }
    };
    WsSecBufDesc desc{ 0, 2, bufs };
    ULONG qop = 0;
    LONG sst = io.sspi->encrypt
        ? api.DecryptMessage(&io.sspi->ctx, &desc, 0, &qop)
        : api.VerifySignature(&io.sspi->ctx, &desc, 0, &qop);
    if (sst != 0) return -1;
    size_t take = std::min<size_t>(dataLen, maxLen);
    memcpy(buf, raw.data() + sigSz, take);
    if (take < dataLen) {
        if (!tt::try_vec_grow(io.sspi->readBuf, dataLen - take)) return -1;
        io.sspi->readBuf.resize(dataLen - take);
        memcpy(io.sspi->readBuf.data(), raw.data() + sigSz + take, dataLen - take);
        io.sspi->readOff = 0;
    }
    return (ssize_t)take;
}

static HRESULT nmf_io_read_exact(const WsNmfIo &io, BYTE *buf, size_t len, int64_t deadline) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = nmf_io_read_some(io, buf + got, len - got, deadline);
        if (n <= 0) return n == -2 ? WS_E_OPERATION_TIMED_OUT : WS_E_ENDPOINT_DISCONNECTED;
        got += (size_t)n;
    }
    return S_OK;
}

static HRESULT nmf_io_read_mbint31(const WsNmfIo &io, uint32_t *out, int64_t deadline) {
    uint32_t val = 0;
    for (int shift = 0; shift < 35; shift += 7) {
        BYTE b = 0;
        HRESULT hr = nmf_io_read_exact(io, &b, 1, deadline);
        if (FAILED(hr)) return hr;
        if (shift == 28 && (b & 0xF8u) != 0) return WS_E_ENDPOINT_DISCONNECTED;
        val |= (uint32_t)(b & 0x7Fu) << shift;
        if (!(b & 0x80u)) {
            if (val > 0x7FFFFFFFu) return WS_E_ENDPOINT_DISCONNECTED;
            *out = val;
            return S_OK;
        }
    }
    return WS_E_ENDPOINT_DISCONNECTED;
}

static size_t url_temp_heap_size_ch(ULONG charCount) {
    size_t need = 65536u;
    size_t est = 0;
    if (tt::checked_mul((size_t)charCount, (size_t)16, &est)) {
        size_t total = 0;
        if (tt::checked_add(est, (size_t)16384u, &total) && total > need) need = total;
    }
    return need;
}

static std::string strip_ipv6_brackets(const std::string &host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']')
        return host.substr(1, host.size() - 2);
    return host;
}

static BYTE nmf_known_encoding(WS_ENVELOPE_VERSION env, WS_ENCODING enc) {
    if (env == WS_ENVELOPE_VERSION_SOAP_1_1) {
        if (enc == WS_ENCODING_XML_UTF16LE) return 0x02;
        if (enc == WS_ENCODING_XML_UTF16BE) return 0x01;
        return 0x00;
    }
    switch (enc) {
        case WS_ENCODING_XML_UTF8:             return 0x03;
        case WS_ENCODING_XML_UTF16BE:          return 0x04;
        case WS_ENCODING_XML_UTF16LE:          return 0x05;
        case WS_ENCODING_XML_MTOM_UTF8:        return 0x06;
        case WS_ENCODING_XML_BINARY_1:         return 0x07;
        case WS_ENCODING_XML_BINARY_SESSION_1: return 0x08;
        default: return 0x03;
    }
}

static const char *http_content_type_for(WS_ENVELOPE_VERSION env, WS_ENCODING enc) {
    if (enc == WS_ENCODING_XML_BINARY_1 || enc == WS_ENCODING_XML_BINARY_SESSION_1)
        return "application/soap+msbin1";
    if (env == WS_ENVELOPE_VERSION_SOAP_1_1) return "text/xml; charset=utf-8";
    return "application/soap+xml; charset=utf-8";
}

/* =========================================================================
 * Security descriptions (WS_SECURITY_DESCRIPTION)
 * ========================================================================= */

/* Microsoft webservices.h credential & callback ABI types */
using WS_CERTIFICATE_VALIDATION_CALLBACK = HRESULT (WINAPI *)(const void *certContext, void *state);
struct WS_CERTIFICATE_VALIDATION_CALLBACK_CONTEXT {
    WS_CERTIFICATE_VALIDATION_CALLBACK callback;
    void *state;
};
using WS_GET_CERT_CALLBACK = HRESULT (WINAPI *)(void *state, const WS_ENDPOINT_ADDRESS *targetAddress,
                                                const WS_STRING *viaUri, const void **cert, WS_ERROR *error);
struct WS_STORE_CERT_CREDENTIAL {
    WS_CERT_CREDENTIAL credential; /* 1=subject name, 2=thumbprint */
    ULONG storeLocation;
    WS_STRING storeName;
    WS_STRING value;
};
struct WS_CUSTOM_CERT_CREDENTIAL {
    WS_CERT_CREDENTIAL credential; /* 3=custom */
    WS_GET_CERT_CALLBACK getCertCallback;
    void *getCertCallbackState;
    void *certIssuerListNotificationCallback;
    void *certIssuerListNotificationCallbackState;
};
struct WS_STRING_WINDOWS_INTEGRATED_AUTH_CREDENTIAL {
    ULONG credentialType; /* 1=string, 2=default, 3=opaque */
    WS_STRING username;
    WS_STRING password;
    WS_STRING domain;
};

/* what a channel has to do for its security description */
struct ChannelSecurity {
    struct HttpAuthCred {
        bool enabled = false;
        bool defaultCred = false;
        ULONG schemes = 0;
        std::u16string user, pass, domain;
        HttpAuthCred() = default;
        HttpAuthCred(const HttpAuthCred &) = default;
        HttpAuthCred &operator=(const HttpAuthCred &) = default;
        ~HttpAuthCred() { tt_wipe(pass); }
    };
    bool bound = false;           /* it has a binding: a client's channel, never one for WsAcceptChannel */
    bool ssl = false;             /* only over https */
    bool sspi = false;            /* net.tcp or net.pipe SSPI framing upgrade */
    bool missing = false;         /* it asks for something that is not there yet: does not open */
    bool noRevocation = false;    /* DISABLE_CERT_REVOCATION_CHECK */
    bool malformed = false;       /* (of a refused one) a service proxy refuses it at once, the others in WsCall */
    ULONG certIgnore = 16;        /* WS_CERT_FAILURE_*: 1 name, 2 date, 4 root, 8 usage, 16 a revocation list that cannot be had */
    ULONG tlsOff = 0;             /* WS_SECURE_PROTOCOL_*: 1 SSL 2, 2 SSL 3, 4 TLS 1.0, 8 1.1, 16 1.2 */
    WS_PROTECTION_LEVEL level = WS_PROTECTION_LEVEL_NONE;
    WS_CERTIFICATE_VALIDATION_CALLBACK certValCb = nullptr;
    void *certValState = nullptr;
    ULONG clientCertType = 0;     /* 0 none, 1 subject, 2 thumbprint, 3 custom */
    ULONG clientCertStoreLoc = 0;
    std::u16string clientCertStoreName, clientCertValue;
    WS_GET_CERT_CALLBACK getCertCb = nullptr;
    void *getCertState = nullptr;
    HttpAuthCred serviceAuth, proxyAuth, sspiCred;
};

template <typename P> static bool security_ulong(const P &p, ULONG *v) {
    return p.valueSize == sizeof(ULONG) && p.value && ws_take((const ULONG *)p.value, v);
}

/* Everything in a security description is either done or refused: no channel comes up without a protection that the program
 * asked for. S_OK or E_INVALIDARG as Windows 11 26100 says it (question 268, run 18 part AC); what is missing here is refused
 * when the channel is opened, with WS_E_NOT_SUPPORTED. */
static HRESULT read_security(const WS_SECURITY_DESCRIPTION *desc, WS_CHANNEL_BINDING channel, bool server, ChannelSecurity *out) {
    if (!desc) return S_OK;
    out->malformed = true;
    WS_SECURITY_DESCRIPTION d;
    if (!ws_take(desc, &d) || !d.securityBindingCount || !d.securityBindings) return E_INVALIDARG;
    bool bad = false;
    ULONG seen = 0, authTargets = 0, v = 0;
    for (ULONG i = 0; i < d.securityBindingCount; ++i) {
        WS_SECURITY_BINDING *at = nullptr;
        WS_SECURITY_BINDING b;
        if (!ws_take(d.securityBindings + i, &at) || !ws_take(at, &b)) return E_INVALIDARG;
        if (b.propertyCount && !b.properties) return E_INVALIDARG;
        const bool ssl = b.bindingType == WS_SSL_TRANSPORT_SECURITY_BINDING_TYPE, auth = b.bindingType == WS_HTTP_HEADER_AUTH_SECURITY_BINDING_TYPE;
        const bool sspi = b.bindingType == WS_TCP_SSPI_TRANSPORT_SECURITY_BINDING_TYPE;
        const bool pipeSspi = b.bindingType == WS_NAMEDPIPE_SSPI_TRANSPORT_SECURITY_BINDING_TYPE;
        if (!b.bindingType || b.bindingType > WS_NAMEDPIPE_SSPI_TRANSPORT_SECURITY_BINDING_TYPE ||
            (pipeSspi && channel != WS_NAMEDPIPE_CHANNEL_BINDING))
            return E_INVALIDARG;
        bad |= ssl || auth ? channel != WS_HTTP_CHANNEL_BINDING : sspi ? channel != WS_TCP_CHANNEL_BINDING :
               pipeSspi ? channel != WS_NAMEDPIPE_CHANNEL_BINDING :
               channel == WS_UDP_CHANNEL_BINDING || channel == WS_CUSTOM_CHANNEL_BINDING;
        bad |= !auth && (seen >> b.bindingType & 1);
        seen |= 1u << b.bindingType;
        out->bound = true;
        out->ssl |= ssl;
        out->sspi |= (sspi || pipeSspi);
        if (server ? !(sspi || pipeSspi) : !(ssl || auth || sspi || pipeSspi)) out->missing = true;
        WS_CERT_CREDENTIAL *credential = nullptr;
        if (ssl || auth || sspi || pipeSspi) {   /* (all four have this layout) */
            if (!ws_take(&((const WS_SSL_TRANSPORT_SECURITY_BINDING *)at)->localCertCredential, &credential)) return E_INVALIDARG;
            if (ssl) {
                if (credential && !server) {
                    WS_CERT_CREDENTIAL cc{};
                    if (!ws_take(credential, &cc)) return E_INVALIDARG;
                    if (cc.credentialType == 1 || cc.credentialType == 2) {
                        WS_STORE_CERT_CREDENTIAL sc{};
                        if (!ws_take((const WS_STORE_CERT_CREDENTIAL *)credential, &sc) ||
                            sc.storeName.length == 0 || sc.value.length == 0) {
                            bad = true;
                        } else {
                            std::u16string sname, sval;
                            HRESULT h1 = ws_take_u16(sc.storeName, sname);
                            if (h1 == E_OUTOFMEMORY) return E_OUTOFMEMORY;
                            HRESULT h2 = SUCCEEDED(h1) ? ws_take_u16(sc.value, sval) : h1;
                            if (h2 == E_OUTOFMEMORY) return E_OUTOFMEMORY;
                            if (FAILED(h2)) bad = true;
                            else {
                                out->clientCertType = cc.credentialType;
                                out->clientCertStoreLoc = sc.storeLocation;
                                out->clientCertStoreName = std::move(sname);
                                out->clientCertValue = std::move(sval);
                            }
                        }
                    } else if (cc.credentialType == 3) {
                        WS_CUSTOM_CERT_CREDENTIAL cust{};
                        if (!ws_take((const WS_CUSTOM_CERT_CREDENTIAL *)credential, &cust) ||
                            !tt_code_callable((const void *)cust.getCertCallback))
                            bad = true;
                        else {
                            out->clientCertType = 3;
                            out->getCertCb = cust.getCertCallback;
                            out->getCertState = cust.getCertCallbackState;
                        }
                    } else {
                        bad = true;
                    }
                }
            } else {
                bad |= server ? auth && credential : !credential;   /* (it is a client's) */
            }
        } else if (server && b.bindingType == WS_USERNAME_MESSAGE_SECURITY_BINDING_TYPE) {
            void *validator = nullptr;
            if (!ws_take(&((const WS_USERNAME_MESSAGE_SECURITY_BINDING *)at)->passwordValidator, &validator)) return E_INVALIDARG;
            bad |= !validator;
        }
        ULONG scheme = 16 /* WS_HTTP_HEADER_AUTH_SCHEME_NEGOTIATE */, target = 1 /* ..._TARGET_SERVICE */;   /* the defaults */
        for (ULONG k = 0; k < b.propertyCount; ++k) {
            WS_SECURITY_BINDING_PROPERTY p;
            if (!ws_take(b.properties + k, &p) || !p.id || p.id > WS_SECURITY_BINDING_PROPERTY_CERTIFICATE_VALIDATION_CALLBACK_CONTEXT) return E_INVALIDARG;
            if (server || !(ssl || auth)) continue;
            if (auth) {   /* (realms and the domain are a server's) */
                bad |= p.id == WS_SECURITY_BINDING_PROPERTY_HTTP_HEADER_AUTH_SCHEME ? !security_ulong(p, &scheme) :
                       p.id != WS_SECURITY_BINDING_PROPERTY_HTTP_HEADER_AUTH_TARGET || !security_ulong(p, &target);
                continue;
            }
            switch (p.id) {
                case WS_SECURITY_BINDING_PROPERTY_CERT_FAILURES_TO_IGNORE: bad |= !security_ulong(p, &out->certIgnore) || out->certIgnore > 31; break;
                case WS_SECURITY_BINDING_PROPERTY_DISALLOWED_SECURE_PROTOCOLS:   /* any bits; and with all of them off, all are on */
                    bad |= !security_ulong(p, &out->tlsOff);
                    if ((out->tlsOff & 31) == 31) out->tlsOff = 0;
                    break;
                case WS_SECURITY_BINDING_PROPERTY_DISABLE_CERT_REVOCATION_CHECK: bad |= !security_ulong(p, &v); out->noRevocation = v; break;
                case WS_SECURITY_BINDING_PROPERTY_CERTIFICATE_VALIDATION_CALLBACK_CONTEXT: {
                    WS_CERTIFICATE_VALIDATION_CALLBACK_CONTEXT cb{};
                    if (p.valueSize != sizeof(cb) || !p.value || !ws_take((const WS_CERTIFICATE_VALIDATION_CALLBACK_CONTEXT *)p.value, &cb) ||
                        (cb.callback && !tt_code_callable((const void *)cb.callback))) {
                        bad = true;
                        break;
                    }
                    out->certValCb = cb.callback;
                    out->certValState = cb.state;
                    break;
                }
                default: bad = true;   /* (a client certificate is a server's to require) */
            }
        }
        if ((sspi || pipeSspi) && !server && !bad && credential) {
            WS_CERT_CREDENTIAL base{};
            if (!ws_take(credential, &base)) return E_INVALIDARG;
            if (base.credentialType == 1 /* WS_STRING_WINDOWS_INTEGRATED_AUTH_CREDENTIAL_TYPE */) {
                WS_STRING_WINDOWS_INTEGRATED_AUTH_CREDENTIAL wc{};
                if (!ws_take((const WS_STRING_WINDOWS_INTEGRATED_AUTH_CREDENTIAL *)credential, &wc)) {
                    bad = true;
                } else {
                    std::u16string u, pw, dom;
                    HRESULT hu = ws_take_u16(wc.username, u);
                    if (hu == E_OUTOFMEMORY) return E_OUTOFMEMORY;
                    HRESULT hp = SUCCEEDED(hu) ? ws_take_u16(wc.password, pw) : hu;
                    if (hp == E_OUTOFMEMORY) { tt_wipe(pw); return E_OUTOFMEMORY; }
                    HRESULT hd = SUCCEEDED(hp) ? ws_take_u16(wc.domain, dom) : hp;
                    if (hd == E_OUTOFMEMORY) { tt_wipe(pw); return E_OUTOFMEMORY; }
                    if (FAILED(hd)) { tt_wipe(pw); bad = true; }
                    else {
                        out->sspiCred.enabled = true;
                        out->sspiCred.defaultCred = false;
                        out->sspiCred.user = std::move(u);
                        out->sspiCred.pass = std::move(pw);
                        out->sspiCred.domain = std::move(dom);
                    }
                }
            } else if (base.credentialType == 2 /* DEFAULT */ || base.credentialType == 3 /* OPAQUE */) {
                out->sspiCred.enabled = true;
                out->sspiCred.defaultCred = true;
            } else {
                bad = true;
            }
        }
        if (auth && !server) {   /* a server may be offered any schemes, PASSPORT (32) only alone; a proxy gets exactly one, not NONE (1) */
            const bool one = !(scheme & (scheme - 1)) && scheme != 1 && scheme != 32;
            bad |= !scheme || scheme > 32 || (target != 1 && (target != 2 || !one)) || (authTargets & target);
            authTargets |= target;
            if (!bad && credential) {
                ChannelSecurity::HttpAuthCred &dst = (target == 2) ? out->proxyAuth : out->serviceAuth;
                WS_CERT_CREDENTIAL base{};
                if (!ws_take(credential, &base)) return E_INVALIDARG;
                if (base.credentialType == 1 /* WS_STRING_WINDOWS_INTEGRATED_AUTH_CREDENTIAL_TYPE */) {
                    WS_STRING_WINDOWS_INTEGRATED_AUTH_CREDENTIAL wc{};
                    if (!ws_take((const WS_STRING_WINDOWS_INTEGRATED_AUTH_CREDENTIAL *)credential, &wc)) {
                        bad = true;
                    } else {
                        std::u16string u, pw, dom;
                        HRESULT hu = ws_take_u16(wc.username, u);
                        if (hu == E_OUTOFMEMORY) return E_OUTOFMEMORY;
                        HRESULT hp = SUCCEEDED(hu) ? ws_take_u16(wc.password, pw) : hu;
                        if (hp == E_OUTOFMEMORY) { tt_wipe(pw); return E_OUTOFMEMORY; }
                        HRESULT hd = SUCCEEDED(hp) ? ws_take_u16(wc.domain, dom) : hp;
                        if (hd == E_OUTOFMEMORY) { tt_wipe(pw); return E_OUTOFMEMORY; }
                        if (FAILED(hd)) { tt_wipe(pw); bad = true; }
                        else {
                            dst.enabled = true;
                            dst.defaultCred = false;
                            dst.schemes = scheme;
                            dst.user = std::move(u);
                            dst.pass = std::move(pw);
                            dst.domain = std::move(dom);
                        }
                    }
                } else if (base.credentialType == 2 /* DEFAULT */ || base.credentialType == 3 /* OPAQUE */) {
                    dst.enabled = true;
                    dst.defaultCred = true;
                    dst.schemes = scheme;
                } else {
                    bad = true;
                }
            }
        }
    }
    constexpr ULONG kTransport = 1u << WS_SSL_TRANSPORT_SECURITY_BINDING_TYPE | 1u << WS_TCP_SSPI_TRANSPORT_SECURITY_BINDING_TYPE |
                                 1u << WS_NAMEDPIPE_SSPI_TRANSPORT_SECURITY_BINDING_TYPE;
    const bool transport = seen & kTransport;
    if (transport) out->level = WS_PROTECTION_LEVEL_SIGN_AND_ENCRYPT;
    bool unprotected = false;   /* the program says so itself */
    const ULONG last = server ? WS_SECURITY_PROPERTY_SERVICE_IDENTITIES : WS_SECURITY_PROPERTY_TRANSPORT_PROTECTION_LEVEL;   /* a client has no other */
    if (d.propertyCount && !d.properties) return E_INVALIDARG;
    for (ULONG i = 0; i < d.propertyCount; ++i) {
        WS_SECURITY_PROPERTY p;
        if (!ws_take(d.properties + i, &p) || !p.id || (ULONG)p.id > WS_SECURITY_PROPERTY_SERVICE_IDENTITIES) return E_INVALIDARG;
        bad |= (ULONG)p.id > last;
        if (p.id == WS_SECURITY_PROPERTY_TRANSPORT_PROTECTION_LEVEL) {   /* SSL has only the highest, no transport security only the lowest */
            if (!security_ulong(p, &v) || v < WS_PROTECTION_LEVEL_NONE || v > WS_PROTECTION_LEVEL_SIGN_AND_ENCRYPT ||
                (transport ? out->ssl && v != WS_PROTECTION_LEVEL_SIGN_AND_ENCRYPT : v != WS_PROTECTION_LEVEL_NONE)) { bad = true; continue; }
            out->level = (WS_PROTECTION_LEVEL)v;
            unprotected = v == WS_PROTECTION_LEVEL_NONE;
        } else if (p.id == WS_SECURITY_PROPERTY_EXTENDED_PROTECTION_POLICY) {
            bad |= !security_ulong(p, &v);
            out->missing |= v == WS_EXTENDED_PROTECTION_POLICY_ALWAYS;
        }   /* the others say how messages are secured, or change no protection */
    }
    /* header authentication without SSL only for a program that asks for no protection in so many words; a user name needs SSL or SSPI */
    if (!transport && ((seen >> WS_HTTP_HEADER_AUTH_SECURITY_BINDING_TYPE & 1 && !unprotected) || seen >> WS_USERNAME_MESSAGE_SECURITY_BINDING_TYPE & 1)) bad = true;
    out->malformed = false;
    return bad ? E_INVALIDARG : S_OK;
}

/* =========================================================================
 * Channel (WS_CHANNEL) & Listener (WS_LISTENER)
 * ========================================================================= */

struct WS_CHANNEL {
    uint32_t magic = MAGIC_CHAN;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
    tt_io_threads io;                       /* the threads that use the connection or wait for their turn: none of them runs code of
                                             * the program, so WsCloseChannel and WsFreeChannel may wait for them */
    unsigned calls = 0;                     /* the calls inside, in their callbacks too (ChannelCall): nobody waits for those */
    unsigned ends = 0;                      /* how often it was closed or aborted: a call from before that sends nothing afterwards */
    bool freed = false;                     /* WsFreeChannel ran: no new messages, calls leave */
    bool objGone = false;                   /* last ChannelRef released: safe to delete once calls == 0 */
    bool aborted = false;
    pid_t owner[2] = { 0, 0 };              /* whose call reads, writes a message (with g_links too) */
    bool onWire[2] = { false, false };      /* it is inside a frame, or waits for one */
    pid_t opener = 0;                       /* whose WsOpenChannel, WsAcceptChannel */
    bool closeWhenIdle = false;             /* the connection is over: closed by its last I/O */
    bool readBroken = false;                /* given up inside a request: no next one can be found, an answer may still go out */
    WS_MESSAGE *msg[2] = { nullptr, nullptr };   /* read, written now: a call has it, or it is between its Start and its End */
    WS_CHANNEL_TYPE type = WS_CHANNEL_TYPE_REQUEST;
    WS_CHANNEL_BINDING binding = WS_HTTP_CHANNEL_BINDING;
    WS_CHANNEL_STATE state = WS_CHANNEL_STATE_CREATED;

    /* Properties */
    ULONG maxBufferedMsgSize = 65536;
    ULONG maxStreamedMsgSize = 65536;
    ULONG maxStreamedStartSize = 4096;
    ULONG maxStreamedFlushSize = 4096;
    WS_ENCODING encoding = WS_ENCODING_XML_UTF8;
    WS_ENVELOPE_VERSION envelopeVersion = WS_ENVELOPE_VERSION_SOAP_1_2;
    WS_ADDRESSING_VERSION addressingVersion = WS_ADDRESSING_VERSION_1_0;
    ULONG maxSessionDictSize = 2048;
    WS_CALLBACK_MODEL asyncCallbackModel = WS_SHORT_CALLBACK;
    WS_IP_VERSION ipVersion = WS_IP_VERSION_AUTO;
    ULONG resolveTimeout = 30000;
    ULONG connectTimeout = 30000;
    ULONG sendTimeout = 30000;
    ULONG recvRespTimeout = 30000;
    ULONG recvTimeout = 30000;
    ULONG closeTimeout = 30000;
    BOOL enableTimeouts = TRUE;
    WS_TRANSFER_MODE transferMode = WS_BUFFERED_TRANSFER_MODE;
    BOOL noDelay = TRUE;
    BOOL sendKeepAlives = FALSE;
    ULONG keepAliveTime = 30000;
    ULONG keepAliveInterval = 1000;
    BOOL isSessionShutDown = FALSE;
    BOOL faultsAsErrors = TRUE;
    BOOL allowUnsecuredFaults = FALSE;
    ChannelSecurity security;

    /* Endpoint & Transport socket state */
    bool isServerSide = false;
    std::string urlUtf8;
    std::u16string urlUtf16;
    WS_URL_SCHEME_TYPE scheme = WS_URL_HTTP_SCHEME_TYPE;
    std::string host;
    USHORT port = 80;
    std::string path = "/";
    int sockFd = -1;
    int wakeFd = -1;                   /* UDP and WsAcceptChannel: an abort signals this (the socket is the listener's too) */
    int connectFd = -1;                /* a connect or handshake in progress (channel_set_connect_fd) */
    HANDLE pipeHandle = nullptr;       /* WS_NAMEDPIPE_CHANNEL_BINDING */
    HANDLE pipeWakeEvent = nullptr;
    HANDLE pipeReadEv = nullptr;
    HANDLE pipeWriteEv = nullptr;
    SSL_CTX *sslCtx = nullptr;
    WsTls *tls = nullptr;
    WsSspi *sspi = nullptr;
    std::u16string targetSpn;
    X509 *clientCert = nullptr;
    EVP_PKEY *clientKey = nullptr;
    std::vector<X509 *> clientCertChain;
    struct sockaddr_storage udpPeer{};
    socklen_t udpPeerLen = 0;

    /* Buffered send/receive staging */
    tt::TryBuf recvPayload;                 /* used within a read turn only: reader and writer belong to the message */
    std::string recvRest;                   /* HTTP: what came in one piece with the last message, the start of the next */
    tt::TryBuf lastHttpPayload;             /* cached POST body for idle-close reconnect retry (WS-36) & 401 auth retry (CLR-22) */
    std::string lastHttpAction;
    std::vector<MappedHeaderEntry> lastHttpHeaders;
    bool lastHttpReused = false;
    bool httpBasicAuthorized = false;
    bool nmfPreambleDone = false;
    std::deque<std::string> sessionDictStorage;
    std::vector<WS_XML_STRING> sessionDictEntries;
    WS_XML_DICTIONARY sessionDict{};
    ULONG sessionDictBytes = 0;

    /* Custom channel support */
    bool isCustom = false;
    WS_CUSTOM_CHANNEL_CALLBACKS customCbs{};
    void *customParams = nullptr;
    ULONG customParamsSize = 0;
    void *customInstance = nullptr;

    static void close_handle_host(HANDLE h) {
        if (!h) return;
        if (tt::Ref o = tt::handle(h, 0)) tt_handle_close_if(h, o.get());
    }
    ~WS_CHANNEL() {
        if (sslCtx) SSL_CTX_free(sslCtx);
        if (clientCert) X509_free(clientCert);
        if (clientKey) EVP_PKEY_free(clientKey);
        for (X509 *ix : clientCertChain) X509_free(ix);
        if (sockFd >= 0) close(sockFd);
        if (wakeFd >= 0) close(wakeFd);
        close_handle_host(pipeHandle);
        close_handle_host(pipeReadEv);
        close_handle_host(pipeWriteEv);
        close_handle_host(pipeWakeEvent);
        pthread_cond_destroy(&cond);
        pthread_mutex_destroy(&lock);
    }
};

struct WS_LISTENER {
    uint32_t magic = MAGIC_LIST;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
    tt_io_threads acceptors;
    bool closing = false;
    WS_CHANNEL_TYPE channelType = WS_CHANNEL_TYPE_REPLY;
    WS_CHANNEL_BINDING channelBinding = WS_HTTP_CHANNEL_BINDING;
    WS_LISTENER_STATE state = WS_LISTENER_STATE_CREATED;

    ULONG listenBacklog = 128;
    WS_IP_VERSION ipVersion = WS_IP_VERSION_AUTO;
    WS_CALLBACK_MODEL asyncCallbackModel = WS_SHORT_CALLBACK;
    ULONG connectTimeout = 30000;
    ULONG closeTimeout = 30000;
    ChannelSecurity security;
    BOOL isMulticast = FALSE;
    BOOL multicastLoopback = FALSE;
    ULONG toHeaderMatchOpts = 0;
    ULONG transportUrlMatchOpts = 0;

    int listenFd = -1;
    int wakePipe[2] = { -1, -1 };
    std::u16string pipeName;
    HANDLE pipeFirst = nullptr;
    HANDLE pipeWakeEvent = nullptr;
    std::string bindHost;
    USHORT bindPort = 0;
    std::string bindPath = "/";
    WS_URL_SCHEME_TYPE scheme = WS_URL_HTTP_SCHEME_TYPE;

    /* Custom listener */
    bool isCustom = false;
    WS_CUSTOM_LISTENER_CALLBACKS customCbs{};
    void *customParams = nullptr;
    ULONG customParamsSize = 0;
    void *customInstance = nullptr;

    ~WS_LISTENER() {
        tt::KeepErrno keep_errno;
        if (listenFd >= 0) close(listenFd);
        if (wakePipe[0] >= 0) close(wakePipe[0]);
        if (wakePipe[1] >= 0) close(wakePipe[1]);
        WS_CHANNEL::close_handle_host(pipeFirst);
        WS_CHANNEL::close_handle_host(pipeWakeEvent);
        pthread_cond_destroy(&cond);
        pthread_mutex_destroy(&lock);
    }
};


static size_t channel_max_msg_bytes(const WS_CHANNEL *ch) {
    if (ch && ch->maxBufferedMsgSize > 0)
        return (size_t)ch->maxBufferedMsgSize;
    return SIZE_MAX;
}

struct ChannelCloseBag {
    WsTls *tls = nullptr;
    WsSspi *sspi = nullptr;
    SSL_CTX *sslCtx = nullptr;
    int sockFd = -1;
    int wakeFd = -1;
    HANDLE pipeHandle = nullptr;
    HANDLE pipeReadEv = nullptr;
    HANDLE pipeWriteEv = nullptr;
    HANDLE pipeWakeEvent = nullptr;
    ChannelCloseBag *next_retired = nullptr;
};

static void ws_retire_close_bag_list(ChannelCloseBag *list) {
    if (!list) return;
    ChannelCloseBag *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    ChannelCloseBag *head = __atomic_load_n(&g_retired_close_bags, __ATOMIC_RELAXED);
    do { tail->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_close_bags, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}

static void ws_retire_close_bag_unwind(void *p) {
    ws_retire_close_bag_list(static_cast<ChannelCloseBag *>(p));
}

static bool channel_has_open_socket_locked(const WS_CHANNEL *ch) {
    return ch->tls || ch->sspi || ch->sslCtx || ch->sockFd >= 0 || ch->wakeFd >= 0 ||
           ch->pipeHandle || ch->pipeReadEv || ch->pipeWriteEv || ch->pipeWakeEvent;
}

/* Caller MUST hold ch->lock (tt_nosuspend > 0) and ch->io.idle().
 * Detaches transport/TLS/SSPI/pipe handles into a heap ChannelCloseBag armed on `u`,
 * to be closed strictly outside ch->lock via channel_finish_close_list(). */
static void channel_detach_socket_locked(WS_CHANNEL *ch, ChannelCloseBag *&bags, tt::UnwindUndo &u) {
    if (channel_has_open_socket_locked(ch)) {
        if (auto *bag = new (std::nothrow) ChannelCloseBag()) {
            bag->tls = std::exchange(ch->tls, nullptr);
            bag->sspi = std::exchange(ch->sspi, nullptr);
            bag->sslCtx = std::exchange(ch->sslCtx, nullptr);
            bag->sockFd = std::exchange(ch->sockFd, -1);
            bag->wakeFd = std::exchange(ch->wakeFd, -1);
            bag->pipeHandle = std::exchange(ch->pipeHandle, nullptr);
            bag->pipeReadEv = std::exchange(ch->pipeReadEv, nullptr);
            bag->pipeWriteEv = std::exchange(ch->pipeWriteEv, nullptr);
            bag->pipeWakeEvent = std::exchange(ch->pipeWakeEvent, nullptr);
            bag->next_retired = bags;
            bags = bag;
            u.held(bags);
        } else {
            tt::KeepErrno keep_errno;
            if (ch->sockFd >= 0) { close(ch->sockFd); ch->sockFd = -1; }
            if (ch->wakeFd >= 0) { close(ch->wakeFd); ch->wakeFd = -1; }
        }
    }
    ch->nmfPreambleDone = false;
    ch->closeWhenIdle = false;
    ch->readBroken = false;
    ch->recvRest.clear();
}

/* Strictly unlocked (tt_nosuspend == 0) teardown of detached socket/TLS/SSPI/pipe handles. */
static void channel_finish_close_list(ChannelCloseBag *&bags, tt::UnwindUndo &u) {
    if (!bags) { u.end(); return; }
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt::NoStop ns;
        ChannelCloseBag *rem = std::exchange(bags, nullptr);
        u.held(nullptr);
        u.end();
        ws_retire_close_bag_list(rem);
        return;
    }
    tt::KeepErrno keep_errno;
    while (bags) {
        ChannelCloseBag *bag = bags;
        if (WsTls *t = std::exchange(bag->tls, nullptr)) { __atomic_signal_fence(__ATOMIC_SEQ_CST); WsTls::destroy(t); }
        if (WsSspi *s = std::exchange(bag->sspi, nullptr)) { __atomic_signal_fence(__ATOMIC_SEQ_CST); WsSspi::destroy(s); }
        if (SSL_CTX *ctx = std::exchange(bag->sslCtx, nullptr)) { __atomic_signal_fence(__ATOMIC_SEQ_CST); SSL_CTX_free(ctx); }
        if (int fd = std::exchange(bag->sockFd, -1); fd >= 0) close(fd);
        if (int fd = std::exchange(bag->wakeFd, -1); fd >= 0) close(fd);
        const auto &k = ws_k32();
        if (k.CloseHandle) {
            if (HANDLE h = std::exchange(bag->pipeHandle, nullptr)) k.CloseHandle(h);
            if (HANDLE h = std::exchange(bag->pipeReadEv, nullptr)) k.CloseHandle(h);
            if (HANDLE h = std::exchange(bag->pipeWriteEv, nullptr)) k.CloseHandle(h);
            if (HANDLE h = std::exchange(bag->pipeWakeEvent, nullptr)) k.CloseHandle(h);
        }
        {
            tt::NoStop ns;
            bags = bag->next_retired;
            bag->next_retired = nullptr;
            u.held(bags);
        }
        delete bag;
    }
    u.end();
}

static WINAPI __attribute__((noinline, cold)) void ws_drain_retired_close_bags_slow(void) {
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) return;
    tt::UnwindUndo bag_u((void *)nullptr, ws_retire_close_bag_unwind, /*at_end=*/true);
    ChannelCloseBag *bags = nullptr;
    {
        tt::NoStop ns;
        bags = __atomic_exchange_n(&g_retired_close_bags, (ChannelCloseBag *)nullptr, __ATOMIC_ACQ_REL);
        bag_u.held(bags);
    }
    channel_finish_close_list(bags, bag_u);
}

static void channel_shutdown_socket_locked(WS_CHANNEL *ch, bool ending = false) {
    tt::KeepErrno keep_errno;
    if (ch->tls) ch->tls->ended.store(true, std::memory_order_relaxed);
    if (ch->sockFd >= 0) shutdown(ch->sockFd, SHUT_RDWR);
    if (!ending && ch->pipeWakeEvent && ws_k32().SetEvent) ws_k32().SetEvent(ch->pipeWakeEvent);
}

/* ends every I/O of the channel (ch->lock held): what waits for the peer and what waits for its turn */
static void channel_wake_locked(WS_CHANNEL *ch, bool ending = false) {
    tt::KeepErrno keep_errno;
    ch->aborted = true;
    ch->ends++;
    if (!ending && ch->pipeWakeEvent && ws_k32().SetEvent) ws_k32().SetEvent(ch->pipeWakeEvent);
    if (ch->wakeFd >= 0) { uint64_t one = 1; ssize_t r; do { r = write(ch->wakeFd, &one, sizeof(one)); } while (r < 0 && errno == EINTR); (void)r; }
    else channel_shutdown_socket_locked(ch, ending);
    if (ch->connectFd >= 0) shutdown(ch->connectFd, SHUT_RDWR);
    pthread_cond_broadcast(&ch->cond);
}

static pid_t message_channel_owner_locked(const WS_MESSAGE *m) {
    return m->linked ? m->linked->owner[m->linkDir] : 0;
}
/* a call that is not over uses it (one that TerminateThread ended does not count) */
static bool message_in_call_locked(const WS_MESSAGE *m) {
    const pid_t tid = message_channel_owner_locked(m);
    return (tid && !tt_thread_tid_stopped(tid, false)) ||
           (m->resetting && !tt_thread_tid_stopped(m->resetting, false)) ||
           m->busyFid != 0;
}
/* freed while a call uses it: the end of the call (or whoever clears up behind its thread) deletes it */
static bool message_left_to_call_locked(WS_MESSAGE *m) {
    if (!message_channel_owner_locked(m) &&
        !(m->resetting && !tt_thread_tid_stopped(m->resetting, false)) &&
        !m->busyFid)
        return false;
    return m->freed = true;
}
static void message_unlink_locked(WS_MESSAGE *m) {
    if (m->linked) m->linked->msg[m->linkDir] = nullptr;
    m->linked = nullptr;
}
static WS_MESSAGE *message_reclaim_if_freed_locked(WS_MESSAGE *m, bool defer_unregister) {
    if (!m->freed || m->retired) return nullptr;
    if (defer_unregister) {
        if (message_channel_owner_locked(m) || m->resetting || m->busyFid) return nullptr;
        message_unlink_locked(m);
        m->retired = true;
        return m;
    }
    if (message_in_call_locked(m)) return nullptr;
    message_unlink_locked(m);
    message_gone_locked(m);
    return m;
}
/* The direction's message goes. The result, if any, is for the caller to delete: its WsFreeMessage came during the call. */
static WS_MESSAGE *channel_unlink_locked(WS_CHANNEL *ch, int dir, bool defer_unregister = false) {
    WS_MESSAGE *m = ch->msg[dir];
    if (m) message_unlink_locked(m);
    if (!m || !m->freed || m->retired) return nullptr;
    if (defer_unregister) {
        if (m->resetting || m->busyFid) return nullptr;
        m->retired = true;
        return m;
    }
    if ((m->resetting && !tt_thread_tid_stopped(m->resetting, false)) || m->busyFid)
        return nullptr;
    message_gone_locked(m);
    return m;
}

/* A thread is gone in the middle of its I/O. The socket it was connecting is nobody's now; a frame half read or half written leaves
 * a connection that is out of step: the channel is aborted. */
static void channel_io_lost_locked(WS_CHANNEL *ch, int dir, bool connects, bool ending = false) {
    if (connects && ch->connectFd >= 0) { close(ch->connectFd); ch->connectFd = -1; }
    if (dir >= 0 && ch->onWire[dir] && ch->binding != WS_UDP_CHANNEL_BINDING) {
        channel_wake_locked(ch, ending);
        ch->state = WS_CHANNEL_STATE_FAULTED;
    }
}

/* A thread that TerminateThread ended gives back by itself what its call has (ChannelIoScope). Whoever finds it before it has done
 * that does it here (ch->lock held). */
static void channel_drop_ended_locked(WS_CHANNEL *ch) {
    ch->io.drop_ended([ch](pid_t tid) {
        for (int d = 0; d < 2; d++) {
            if (ch->owner[d] != tid) continue;
            WS_MESSAGE *gone;
            {
                tt::SysvScopedLock l(g_links);
                ch->owner[d] = 0;
                gone = channel_unlink_locked(ch, d);
            }
            delete gone;
            channel_io_lost_locked(ch, d, d == 1);
            ch->onWire[d] = false;
        }
        if (ch->opener == tid) {
            channel_io_lost_locked(ch, -1, true);
            ch->opener = 0;
        }
        pthread_cond_broadcast(&ch->cond);
    });
}

static void channel_wait_idle_locked(WS_CHANNEL *ch) {
    for (;;) {
        channel_drop_ended_locked(ch);
        if (ch->io.idle()) return;
        tt_cond_wait_look(&ch->cond, &ch->lock);
    }
}

static void channel_forget_messages_locked(WS_CHANNEL *ch) {
    tt::SysvScopedLock l(g_links);
    for (int d = 0; d < 2; d++) if (!ch->owner[d]) channel_unlink_locked(ch, d);
}

static void channel_abort_native_collect(WS_CHANNEL *ch, ChannelCloseBag *&bags, tt::UnwindUndo &bag_u) {
    if (!ch) return;
    tt::SysvScopedLock l(ch->lock);
    channel_wake_locked(ch);
    ch->state = WS_CHANNEL_STATE_FAULTED;
    channel_drop_ended_locked(ch);
    if (ch->io.idle()) channel_detach_socket_locked(ch, bags, bag_u);
}

static void channel_abort_native(WS_CHANNEL *ch) {
    if (!ch) return;
    tt::UnwindUndo bag_u((void *)nullptr, ws_retire_close_bag_unwind, /*at_end=*/true);
    ChannelCloseBag *bags = nullptr;
    channel_abort_native_collect(ch, bags, bag_u);
    channel_finish_close_list(bags, bag_u);
}

static void channel_delete(WS_CHANNEL *ch) {
    auto freeCb = (!tt_unwind_ending && ch->isCustom) ? ch->customCbs.freeChannelCallback : nullptr;
    void *inst = ch->customInstance;
    WsTls *tls = std::exchange(ch->tls, nullptr);
    WsSspi *sspi = std::exchange(ch->sspi, nullptr);
    ch->magic = 0;
    delete ch;
    tt::UnwindUndo u_sspi(sspi, [](void *p) { if (p) WsSspi::destroy(static_cast<WsSspi *>(p)); });
    if (tls) WsTls::destroy(tls);
    u_sspi.end();
    if (sspi) WsSspi::destroy(sspi);
    if (freeCb && inst && tt_code_callable((const void *)freeCb)) { tt::AppCall app; freeCb(inst); }
}

static void channel_finish_free(WS_CHANNEL *channel) {
    bool last = false;
    {
        tt::SysvScopedLock l(channel->lock);
        channel->objGone = true;
        last = (channel->calls == 0);
    }
    if (last) channel_delete(channel);
}
using ChannelRef = WsObjRef<WS_CHANNEL, MAGIC_CHAN, channel_finish_free>;

static void destroy_listener(WS_LISTENER *listener);
using ListenerRef = WsObjRef<WS_LISTENER, MAGIC_LIST, destroy_listener>;

static bool validate_custom_channel_cbs(const WS_CUSTOM_CHANNEL_CALLBACKS &c) {
    auto ok = [](const void *fn) { return !fn || tt_code_callable(fn); };
    return ok((const void *)c.createChannelCallback) &&
           ok((const void *)c.freeChannelCallback) &&
           ok((const void *)c.resetChannelCallback) &&
           ok((const void *)c.openChannelCallback) &&
           ok((const void *)c.closeChannelCallback) &&
           ok((const void *)c.abortChannelCallback) &&
           ok((const void *)c.getChannelPropertyCallback) &&
           ok((const void *)c.setChannelPropertyCallback) &&
           ok((const void *)c.writeMessageStartCallback) &&
           ok((const void *)c.writeMessageEndCallback) &&
           ok((const void *)c.readMessageStartCallback) &&
           ok((const void *)c.readMessageEndCallback) &&
           ok((const void *)c.abandonMessageCallback) &&
           ok((const void *)c.shutdownSessionChannelCallback);
}

static bool validate_custom_listener_cbs(const WS_CUSTOM_LISTENER_CALLBACKS &c) {
    auto ok = [](const void *fn) { return !fn || tt_code_callable(fn); };
    return ok((const void *)c.createListenerCallback) &&
           ok((const void *)c.freeListenerCallback) &&
           ok((const void *)c.resetListenerCallback) &&
           ok((const void *)c.openListenerCallback) &&
           ok((const void *)c.closeListenerCallback) &&
           ok((const void *)c.abortListenerCallback) &&
           ok((const void *)c.getListenerPropertyCallback) &&
           ok((const void *)c.setListenerPropertyCallback) &&
           ok((const void *)c.createChannelForListenerCallback) &&
           ok((const void *)c.acceptChannelCallback);
}

/* One call inside the channel, whose memory stays there until end(). It may hold a turn, also while it runs code of the program (a
 * callback that reads or writes the body): one message at a time in each direction, a second call is refused with
 * WS_E_INVALID_OPERATION at once, and the message it brought stays as it was (recorded: q1440.ws.ws, second_message, two_threads,
 * during_a_bare_write). Reading and writing do not hinder each other. Only from io() to io_end() does it use the connection, and only
 * there others wait for it: no code of the program runs meanwhile. */
struct ChannelCall {
    enum Dir { READ, WRITE };
    enum What { START, END, WHOLE, SHUT };   /* SHUT: only the connection, not the turn, which a call in a callback may have */
    WS_CHANNEL *ch = nullptr;
    const pid_t tid = tt_current()->tid;
    unsigned ends = 0;        /* WS_CHANNEL::ends when it came */
    int dir = -1;
    bool active = false;
    bool inIo = false;
    bool ioPaused = false;
    bool connects = false;    /* WS_CHANNEL::connectFd is its own */
    bool opens = false;       /* ... and WS_CHANNEL::opener */
    bool owns = false;        /* ... and WS_CHANNEL::owner[dir] */
    bool closeAfter = false;  /* nothing more can follow on the connection */
    bool connected = false;   /* io() found a connection */
    bool keep = false;        /* the message stays the channel's: a Start that worked */
    WS_MESSAGE *retired_gone = nullptr;
    ChannelCall *next_retired = nullptr;

    void enter_locked(WS_CHANNEL *c) { ch = c; c->calls++; ends = c->ends; active = true; }
    void io_enter_locked() { ch->io.enter(); inIo = true; }
    /* no turn, any state: the channel only has to stay there */
    void stay(WS_CHANNEL *c) {
        tt::SysvScopedLock l(c->lock);
        enter_locked(c);
    }
    /* the same, for a connection that is being made */
    bool pin(WS_CHANNEL *c) {
        tt::SysvScopedLock l(c->lock);
        if (c->aborted) return false;
        enter_locked(c);
        io_enter_locked();
        return connects = true;
    }
    /* the one call that opens it */
    HRESULT open(WS_CHANNEL *c) {
        tt::SysvScopedLock l(c->lock);
        if (c->opener) channel_drop_ended_locked(c);
        if (c->state != WS_CHANNEL_STATE_CREATED || c->opener) return WS_E_INVALID_OPERATION;
        enter_locked(c);
        io_enter_locked();
        c->opener = tid;
        opens = true;
        return S_OK;
    }
    /* m: the message (null: none). wait: until then for another call to end, instead of being refused. since: the turn is for the
     * channel as that call found it */
    HRESULT claim(WS_CHANNEL *c, Dir d, What what, WS_MESSAGE *m, int64_t wait = 0, const ChannelCall *since = nullptr) {
        tt::UnwindUndo bag_u((void *)nullptr, ws_retire_close_bag_unwind, /*at_end=*/true);
        ChannelCloseBag *bags = nullptr;
        HRESULT hr = S_OK;
        {
            tt::SysvScopedLock l(c->lock);
            enter_locked(c);
            if (since) ends = since->ends;
            hr = wait_turn_locked(d, what, wait);
            if (inIo) io_leave_locked(false, false, &bags, &bag_u);
            if (SUCCEEDED(hr)) {
                if (what == SHUT) {
                    dir = d;
                    hr = io_locked(&bags, &bag_u);   /* (at once: nobody else sends in between) */
                } else {
                    tt::SysvScopedLock links(g_links);
                    if (m) {
                        if (!valid_message(m) || m->freed) hr = E_INVALIDARG;
                        /* (recorded: End(second), WsWriteMessageEnd.on_another_channel, WsReadMessageEnd.on_another_channel) */
                        else if (what == END && m->startedOn != c) hr = E_INVALIDARG;
                        else if (message_in_call_locked(m)) hr = WS_E_INVALID_OPERATION;
                        else if (what == END && d == WRITE && c->msg[d] != m) hr = WS_E_INVALID_OPERATION;
                    }
                    /* (a message that the program has brought to another state by itself is over) */
                    if (SUCCEEDED(hr)) {
                        if (WS_MESSAGE *now = c->msg[d]; now && m && (what != END || now != m) && now->state == (d == WRITE ? WS_MESSAGE_STATE_WRITING : WS_MESSAGE_STATE_READING)) {
                            hr = WS_E_INVALID_OPERATION;
                        } else {
                            dir = d;
                            c->owner[d] = tid;
                            owns = true;
                            if (m && c->msg[d] != m) {
                                channel_unlink_locked(c, d);   /* (no call has it: it is not freed) */
                                message_unlink_locked(m);
                                c->msg[d] = m;
                                m->linked = c;
                                m->linkDir = d;
                            }
                        }
                    }
                }
            }
        }
        channel_finish_close_list(bags, bag_u);
        return hr;
    }
    HRESULT wait_turn_locked(Dir d, What what, int64_t wait) {
        const bool any = what == END && d == READ;   /* (all of the message is here: the state of the channel does not matter) */
        for (;;) {
            if (ch->owner[d]) channel_drop_ended_locked(ch);
            if (ch->state == WS_CHANNEL_STATE_FAULTED && !any) return WS_E_OBJECT_FAULTED;
            if (ch->state != WS_CHANNEL_STATE_OPEN && !any) return WS_E_INVALID_OPERATION;
            if (ends != ch->ends) return WS_E_OPERATION_ABORTED;
            const pid_t writer = ch->owner[WRITE];
            /* RECORDED: q1440.ws.ws2.http.https_connect_waits.*, a receive while another call makes the connection */
            if (d == READ && what != END && writer && writer != tid && ch->sockFd < 0 && ch->binding == WS_HTTP_CHANNEL_BINDING && !ch->isServerSide) return WS_E_INVALID_OPERATION;
            if (what == SHUT ? !ch->onWire[d] : !ch->owner[d]) return S_OK;
            if (!wait || ch->owner[d] == tid) return WS_E_INVALID_OPERATION;
            if (ch->aborted) return WS_E_OPERATION_ABORTED;
            if (!inIo) io_enter_locked();
            if (!tt_cond_wait_look(&ch->cond, &ch->lock, wait)) return WS_E_OPERATION_TIMED_OUT;
        }
    }
    /* a frame begins, or the wait for one */
    HRESULT io() {
        tt::UnwindUndo bag_u((void *)nullptr, ws_retire_close_bag_unwind, /*at_end=*/true);
        ChannelCloseBag *bags = nullptr;
        HRESULT hr;
        { tt::SysvScopedLock l(ch->lock); hr = io_locked(&bags, &bag_u); }
        channel_finish_close_list(bags, bag_u);
        return hr;
    }
    HRESULT io_locked(ChannelCloseBag **bags = nullptr, tt::UnwindUndo *bag_u = nullptr) {
        if (ch->aborted || ends != ch->ends || ch->state != WS_CHANNEL_STATE_OPEN) return WS_E_OPERATION_ABORTED;
        if (ch->onWire[dir]) return WS_E_INVALID_OPERATION;   /* (WsShutdownSessionChannel ends the session) */
        /* (this call was waiting for its turn when the last one ended the connection: a request gets a new one) */
        if (ch->closeWhenIdle && !ch->onWire[READ] && !ch->onWire[WRITE] && bags && bag_u)
            channel_detach_socket_locked(ch, *bags, *bag_u);
        if (ch->closeWhenIdle || (dir == READ && ch->readBroken)) return WS_E_ENDPOINT_DISCONNECTED;
        io_enter_locked();
        ch->onWire[dir] = true;
        connected = ch->sockFd >= 0 || ch->pipeHandle != nullptr;
        return S_OK;
    }
    /* the frame is over. From here on the call may run code of the program */
    void io_end() {
        if (!inIo) return;
        tt::UnwindUndo bag_u((void *)nullptr, ws_retire_close_bag_unwind, /*at_end=*/true);
        ChannelCloseBag *bags = nullptr;
        { tt::SysvScopedLock l(ch->lock); io_leave_locked(false, false, &bags, &bag_u); }
        channel_finish_close_list(bags, bag_u);
    }
    void io_pause_locked(ChannelCloseBag *&bags, tt::UnwindUndo &bag_u) {
        if (std::exchange(inIo, false)) {
            ioPaused = true;
            ch->io.leave(tid);
            if (ch->io.idle() && (ch->aborted || ch->closeWhenIdle)) channel_detach_socket_locked(ch, bags, bag_u);
            pthread_cond_broadcast(&ch->cond);
        }
    }
    bool io_resume_locked() {
        if (!std::exchange(ioPaused, false)) return !ch->aborted && ends == ch->ends;
        if (ch->aborted || ends != ch->ends) {
            if (dir >= 0) ch->onWire[dir] = false;
            pthread_cond_broadcast(&ch->cond);
            return false;
        }
        io_enter_locked();
        return true;
    }
    void io_pause() {
        tt::UnwindUndo bag_u((void *)nullptr, ws_retire_close_bag_unwind, /*at_end=*/true);
        ChannelCloseBag *bags = nullptr;
        { tt::SysvScopedLock l(ch->lock); io_pause_locked(bags, bag_u); }
        channel_finish_close_list(bags, bag_u);
    }
    bool io_resume() { tt::SysvScopedLock l(ch->lock); return io_resume_locked(); }
    void io_leave_locked(bool left = false, bool ending = false, ChannelCloseBag **bags = nullptr, tt::UnwindUndo *bag_u = nullptr) {
        const bool wasInIo = std::exchange(inIo, false);
        const bool wasPaused = std::exchange(ioPaused, false);
        if ((wasInIo && ch->io.leave(tid)) || wasPaused) {
            if (left) channel_io_lost_locked(ch, dir, connects, ending);
            if (dir >= 0) ch->onWire[dir] = false;
        }
        if (std::exchange(closeAfter, false) && ends == ch->ends) {
            ch->closeWhenIdle = true;
            /* half a frame went out: nothing more can follow it, and no answer will come for the reader */
            if (dir == WRITE) channel_shutdown_socket_locked(ch, ending);
        }
        if (!ending && ch->io.idle() && (ch->aborted || ch->closeWhenIdle) && bags && bag_u)
            channel_detach_socket_locked(ch, *bags, *bag_u);
        pthread_cond_broadcast(&ch->cond);
    }
    static void retire_call(ChannelCall *c);
    /* left: an exception, a longjmp or the end of the thread leaves the call where it is */
    void end(bool left = false, bool defer_retire = false) {
        if (!active) {
            if (defer_retire) ch = nullptr;
            return;
        }
        if (defer_retire) {
            tt::PlainLock l(ch->lock);
            active = false;
            if (opens && ch->opener == tid) ch->opener = 0;
            if (owns && ch->owner[dir] == tid) {
                tt::PlainLock links(g_links);
                ch->owner[dir] = 0;
                if (!keep || ch->freed || (ch->msg[dir] && ch->msg[dir]->freed))
                    retired_gone = channel_unlink_locked(ch, dir, /*defer_unregister=*/true);
            }
            io_leave_locked(left, /*ending=*/true);
            /* Keep ch->calls pinned until ws_drain_retired_calls_slow() finishes off-unwind close/delete. */
            return;
        }
        WS_MESSAGE *gone = nullptr;
        bool last = false;
        tt::UnwindUndo bag_u((void *)nullptr, ws_retire_close_bag_unwind, /*at_end=*/true);
        ChannelCloseBag *bags = nullptr;
        {
            tt::SysvScopedLock l(ch->lock);
            active = false;
            if (opens && ch->opener == tid) ch->opener = 0;
            if (owns && ch->owner[dir] == tid) {
                tt::SysvScopedLock links(g_links);
                ch->owner[dir] = 0;
                if (!keep || ch->freed || (ch->msg[dir] && ch->msg[dir]->freed)) gone = channel_unlink_locked(ch, dir);
            }
            io_leave_locked(left, false, &bags, &bag_u);
            last = !--ch->calls && ch->objGone;
        }
        delete gone;
        channel_finish_close_list(bags, bag_u);
        if (last) channel_delete(ch);
        ws_drain_retired_calls();
        ws_drain_retired_close_bags();
    }
};
static void ws_repush_retired_calls(void *p) {
    auto *rem = static_cast<ChannelCall *>(p);
    if (!rem) return;
    ChannelCall *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    ChannelCall *head = __atomic_load_n(&g_retired_ws_calls, __ATOMIC_RELAXED);
    do { tail->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_ws_calls, &head, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
static WINAPI __attribute__((noinline, cold)) void ws_drain_retired_calls_slow(void) {
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    tt::UnwindUndo rest_u(nullptr, ws_repush_retired_calls, /*at_end=*/true);
    ChannelCall *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_ws_calls, (ChannelCall *)nullptr, __ATOMIC_ACQ_REL);
        rest_u.held(list);
    }
    while (list) {
        ChannelCall *c = list;
        {
            tt::NoStop ns;
            list = c->next_retired;
            c->next_retired = nullptr;
            rest_u.held(list);
        }
        if (c->retired_gone) {
            {
                tt::SysvScopedLock links(g_links);
                message_gone_locked(c->retired_gone);
            }
            delete c->retired_gone;
        }
        WS_CHANNEL *ch = c->ch;
        delete c;
        if (ch) {
            bool last = false;
            tt::UnwindUndo bag_u((void *)nullptr, ws_retire_close_bag_unwind, /*at_end=*/true);
            ChannelCloseBag *bags = nullptr;
            {
                tt::SysvScopedLock l(ch->lock);
                if (ch->aborted || ch->closeWhenIdle) {
                    if (ch->pipeWakeEvent) {
                        if (tt::Ref ev = tt::handle(ch->pipeWakeEvent, TT_OBJ_EVENT)) tt_event_set(ev.get());
                    }
                    if (ch->io.idle()) channel_detach_socket_locked(ch, bags, bag_u);
                }
                last = !--ch->calls && ch->objGone;
            }
            channel_finish_close_list(bags, bag_u);
            if (last) channel_delete(ch);
        }
    }
    rest_u.end();
}
void ChannelCall::retire_call(ChannelCall *c) {
    if (!c) return;
    ChannelCall *head = __atomic_load_n(&g_retired_ws_calls, __ATOMIC_RELAXED);
    do { c->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_ws_calls, &head, c, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
/* It ends with the function that has it, also when an exception or a longjmp leaves that function, or its thread ends in a callback
 * (then no destructor runs: the state is on the heap for on_unwind). */
struct ChannelIoScope {
    std::unique_ptr<ChannelCall> call{ new (std::nothrow) ChannelCall };
    tt::CallEntry on_unwind;
    __attribute__((always_inline)) ChannelIoScope() : on_unwind(left) { if (call) on_unwind.held(call.get()); }
    ~ChannelIoScope() { if (call) call->end(); on_unwind.pop(); }   /* (a second end() does nothing) */
    explicit operator bool() const { return call != nullptr; }
    ChannelCall *operator->() const { return call.get(); }
    ChannelCall &operator*() const { return *call; }
private:
    static void left(void *p) {
        if (!p) return;
        ChannelCall *c = (ChannelCall *)p;
        if (tt_unwind_ending || tt_nosuspend) {
            c->end(true, true);
            ChannelCall::retire_call(c);
        } else {
            std::unique_ptr<ChannelCall> own(c);
            own->end(true, false);
        }
    }
};

static bool is_session_channel_type(WS_CHANNEL_TYPE t) {
    return (t & WS_CHANNEL_TYPE_SESSION) != 0;
}

static uint32_t nmf_mbint31_len(uint32_t v) {
    uint32_t n = 1;
    while (v >= 0x80u) { v >>= 7; ++n; }
    return n;
}

static bool nmf_parse_mbint31_buf(const BYTE *buf, size_t len, size_t &pos, uint32_t *out) {
    uint32_t val = 0;
    for (int shift = 0; shift < 35; shift += 7) {
        if (pos >= len) return false;
        BYTE b = buf[pos++];
        if (shift == 28 && (b & 0xF8u) != 0) return false;
        val |= (uint32_t)(b & 0x7Fu) << shift;
        if (!(b & 0x80u)) {
            if (val > 0x7FFFFFFFu) return false;
            *out = val;
            return true;
        }
    }
    return false;
}

static HRESULT apply_channel_properties(WS_CHANNEL *ch, const WS_CHANNEL_PROPERTY *props, ULONG count, bool atCreate) {
    if (count > 0 && (!props || !probe_read_t(props, count))) return E_INVALIDARG;
    for (ULONG i = 0; i < count; ++i) {
        WS_CHANNEL_PROPERTY p{};
        if (!ws_take(props + i, &p) || !p.value || !probe_read(p.value, p.valueSize)) return E_INVALIDARG;
        switch (p.id) {
            case WS_CHANNEL_PROPERTY_MAX_BUFFERED_MESSAGE_SIZE: {
                ULONG v = 0;
                if (p.valueSize != sizeof(ULONG) || !ws_peek_raw(&v, p.value, sizeof(ULONG)) || v == 0) return E_INVALIDARG;
                ch->maxBufferedMsgSize = v;
                break;
            }
            case WS_CHANNEL_PROPERTY_MAX_STREAMED_MESSAGE_SIZE:
                if (p.valueSize != sizeof(ULONG) || !ws_peek_raw(&ch->maxStreamedMsgSize, p.value, sizeof(ULONG))) return E_INVALIDARG;
                break;
            case WS_CHANNEL_PROPERTY_ENCODING:
                if (!atCreate || p.valueSize != sizeof(WS_ENCODING) || !ws_peek_raw(&ch->encoding, p.value, sizeof(WS_ENCODING))) return E_INVALIDARG;
                break;
            case WS_CHANNEL_PROPERTY_ENVELOPE_VERSION:
                if (!atCreate || p.valueSize != sizeof(WS_ENVELOPE_VERSION) || !ws_peek_raw(&ch->envelopeVersion, p.value, sizeof(WS_ENVELOPE_VERSION))) return E_INVALIDARG;
                break;
            case WS_CHANNEL_PROPERTY_ADDRESSING_VERSION:
                if (!atCreate || p.valueSize != sizeof(WS_ADDRESSING_VERSION) || !ws_peek_raw(&ch->addressingVersion, p.value, sizeof(WS_ADDRESSING_VERSION))) return E_INVALIDARG;
                break;
            case WS_CHANNEL_PROPERTY_MAX_SESSION_DICTIONARY_SIZE:
                if (!atCreate || !is_session_channel_type(ch->type) || p.valueSize != sizeof(ULONG) ||
                    !ws_peek_raw(&ch->maxSessionDictSize, p.value, sizeof(ULONG))) return E_INVALIDARG;
                break;
            case WS_CHANNEL_PROPERTY_STATE:
            case WS_CHANNEL_PROPERTY_CHANNEL_TYPE:
            case WS_CHANNEL_PROPERTY_IS_SESSION_SHUT_DOWN:
                return E_INVALIDARG;
            case WS_CHANNEL_PROPERTY_ASYNC_CALLBACK_MODEL:
                if (p.valueSize != sizeof(WS_CALLBACK_MODEL) || !ws_peek_raw(&ch->asyncCallbackModel, p.value, sizeof(WS_CALLBACK_MODEL))) return E_INVALIDARG;
                break;
            case WS_CHANNEL_PROPERTY_IP_VERSION:
                if (p.valueSize != sizeof(WS_IP_VERSION) || !ws_peek_raw(&ch->ipVersion, p.value, sizeof(WS_IP_VERSION))) return E_INVALIDARG;
                break;
            case WS_CHANNEL_PROPERTY_RESOLVE_TIMEOUT:
                if (p.valueSize != sizeof(ULONG) || !ws_peek_raw(&ch->resolveTimeout, p.value, sizeof(ULONG))) return E_INVALIDARG;
                break;
            case WS_CHANNEL_PROPERTY_CONNECT_TIMEOUT:
                if (p.valueSize != sizeof(ULONG) || !ws_peek_raw(&ch->connectTimeout, p.value, sizeof(ULONG))) return E_INVALIDARG;
                break;
            case WS_CHANNEL_PROPERTY_SEND_TIMEOUT:
                if (p.valueSize != sizeof(ULONG) || !ws_peek_raw(&ch->sendTimeout, p.value, sizeof(ULONG))) return E_INVALIDARG;
                break;
            case WS_CHANNEL_PROPERTY_RECEIVE_RESPONSE_TIMEOUT:
                if (p.valueSize != sizeof(ULONG) || !ws_peek_raw(&ch->recvRespTimeout, p.value, sizeof(ULONG))) return E_INVALIDARG;
                break;
            case WS_CHANNEL_PROPERTY_RECEIVE_TIMEOUT:
                if (p.valueSize != sizeof(ULONG) || !ws_peek_raw(&ch->recvTimeout, p.value, sizeof(ULONG))) return E_INVALIDARG;
                break;
            case WS_CHANNEL_PROPERTY_CLOSE_TIMEOUT:
                if (p.valueSize != sizeof(ULONG) || !ws_peek_raw(&ch->closeTimeout, p.value, sizeof(ULONG))) return E_INVALIDARG;
                break;
            case WS_CHANNEL_PROPERTY_ENABLE_TIMEOUTS:
                if (p.valueSize != sizeof(BOOL) || !ws_peek_raw(&ch->enableTimeouts, p.value, sizeof(BOOL))) return E_INVALIDARG;
                break;
            case WS_CHANNEL_PROPERTY_TRANSFER_MODE:
                if (p.valueSize != sizeof(WS_TRANSFER_MODE) || !ws_peek_raw(&ch->transferMode, p.value, sizeof(WS_TRANSFER_MODE))) return E_INVALIDARG;
                break;
            case WS_CHANNEL_PROPERTY_NO_DELAY:
                if (p.valueSize != sizeof(BOOL) || !ws_peek_raw(&ch->noDelay, p.value, sizeof(BOOL))) return E_INVALIDARG;
                break;
            case WS_CHANNEL_PROPERTY_FAULTS_AS_ERRORS:
                if (p.valueSize != sizeof(BOOL) || !ws_peek_raw(&ch->faultsAsErrors, p.value, sizeof(BOOL))) return E_INVALIDARG;
                break;
            case WS_CHANNEL_PROPERTY_ALLOW_UNSECURED_FAULTS:
                if (p.valueSize != sizeof(BOOL) || !ws_peek_raw(&ch->allowUnsecuredFaults, p.value, sizeof(BOOL))) return E_INVALIDARG;
                break;
            case WS_CHANNEL_PROPERTY_CUSTOM_CHANNEL_CALLBACKS: {
                WS_CUSTOM_CHANNEL_CALLBACKS cbs{};
                if (!atCreate || p.valueSize != sizeof(WS_CUSTOM_CHANNEL_CALLBACKS) ||
                    !ws_peek_raw(&cbs, p.value, sizeof(cbs)) || !validate_custom_channel_cbs(cbs)) return E_INVALIDARG;
                ch->customCbs = cbs;
                ch->isCustom = true;
                break;
            }
            case WS_CHANNEL_PROPERTY_CUSTOM_CHANNEL_PARAMETERS:
                ch->customParams = p.value;
                ch->customParamsSize = p.valueSize;
                break;
            default:
                /* Accept remaining standard optional properties without failing */
                break;
        }
    }
    return S_OK;
}

HRESULT WINAPI WsCreateChannel(WS_CHANNEL_TYPE channelType, WS_CHANNEL_BINDING channelBinding,
                               const WS_CHANNEL_PROPERTY *properties, ULONG propertyCount,
                               const WS_SECURITY_DESCRIPTION *securityDescription,
                               WS_CHANNEL **channel, WS_ERROR *error) {
    ws_drain_retired();
    if (!probe_write_t(channel) || !tt::com_clear(channel)) return E_INVALIDARG;
    if (channelBinding > WS_NAMEDPIPE_CHANNEL_BINDING) return E_INVALIDARG;
    bool validPair = false;
    switch (channelBinding) {
        case WS_HTTP_CHANNEL_BINDING:
            validPair = channelType == WS_CHANNEL_TYPE_REQUEST;   /* (a server's comes from WsCreateChannelForListener) */
            break;
        case WS_TCP_CHANNEL_BINDING:
        case WS_NAMEDPIPE_CHANNEL_BINDING:
            validPair = (channelType == WS_CHANNEL_TYPE_DUPLEX_SESSION);
            break;
        case WS_UDP_CHANNEL_BINDING:
            validPair = (channelType == WS_CHANNEL_TYPE_DUPLEX);
            break;
        case WS_CUSTOM_CHANNEL_BINDING:
            validPair = (channelType != 0);
            break;
        default:
            break;
    }
    if (!validPair) return E_INVALIDARG;

    constexpr size_t wsc_probe = sizeof(WS_CHANNEL) + 512u + 32u * sizeof(void *);
    WS_CHANNEL *ch = tt::try_alloc_probe(wsc_probe) ? new (std::nothrow) WS_CHANNEL() : nullptr;
    if (!ch) return E_OUTOFMEMORY;
    ch->type = channelType;
    ch->binding = channelBinding;
    if (channelBinding == WS_TCP_CHANNEL_BINDING || channelBinding == WS_NAMEDPIPE_CHANNEL_BINDING)
        ch->encoding = WS_ENCODING_XML_BINARY_SESSION_1;
    else
        ch->encoding = WS_ENCODING_XML_UTF8;

    HRESULT hr = apply_channel_properties(ch, properties, propertyCount, true);
    if (SUCCEEDED(hr)) hr = read_security(securityDescription, channelBinding, false, &ch->security);
    if (FAILED(hr)) { delete ch; return hr; }

    if (channelBinding == WS_CUSTOM_CHANNEL_BINDING && ch->customCbs.createChannelCallback) {
        if (!tt_code_callable((const void *)ch->customCbs.createChannelCallback)) { delete ch; return E_INVALIDARG; }
        tt::GuestScratch<void *> inst_sc;
        if (!inst_sc) { delete ch; return E_OUTOFMEMORY; }
        *inst_sc.get() = nullptr;
        tt::UnwindUndo gs_undo(inst_sc.heap ? (void *)inst_sc.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        tt::UnwindUndo drop(ch, [](void *p) { delete (WS_CHANNEL *)p; });
        {
            tt::AppCall app;
            hr = ch->customCbs.createChannelCallback(channelType, ch->customParams, ch->customParamsSize,
                                                     inst_sc.get(), error);
        }
        drop.end();
        if (FAILED(hr)) { delete ch; return hr; }
        ch->customInstance = *inst_sc.get();
    }

    ws_obj_register(ch, MAGIC_CHAN);
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(channel), ch)) {
        ws_obj_unregister(ch, MAGIC_CHAN);
        channel_delete(ch);
        return E_INVALIDARG;
    }
    return S_OK;
}

HRESULT WINAPI WsCreateChannelForListener(WS_LISTENER *listener, const WS_CHANNEL_PROPERTY *properties,
                                          ULONG propertyCount, WS_CHANNEL **channel, WS_ERROR *error) {
    ws_drain_retired();
    if (!listener) return E_INVALIDARG;
    ListenerRef lref(listener);
    if (!lref || !probe_write_t(channel) || !tt::com_clear(channel)) return E_INVALIDARG;
    constexpr size_t wsc_probe = sizeof(WS_CHANNEL) + 512u + 32u * sizeof(void *);
    WS_CHANNEL *ch = tt::try_alloc_probe(wsc_probe) ? new (std::nothrow) WS_CHANNEL() : nullptr;
    if (!ch) return E_OUTOFMEMORY;
    ch->type = listener->channelType;
    ch->binding = listener->channelBinding;
    ch->isServerSide = true;
    ch->security = listener->security;
    ch->security.bound = false;
    if (ch->binding == WS_TCP_CHANNEL_BINDING || ch->binding == WS_NAMEDPIPE_CHANNEL_BINDING)
        ch->encoding = WS_ENCODING_XML_BINARY_SESSION_1;
    HRESULT hr = apply_channel_properties(ch, properties, propertyCount, true);
    if (FAILED(hr)) { delete ch; return hr; }
    if (listener->isCustom && listener->customCbs.createChannelForListenerCallback) {
        if (!tt_code_callable((const void *)listener->customCbs.createChannelForListenerCallback)) { delete ch; return E_INVALIDARG; }
        tt::GuestScratch<void *> inst_sc;
        if (!inst_sc) { delete ch; return E_OUTOFMEMORY; }
        *inst_sc.get() = nullptr;
        tt::UnwindUndo gs_undo(inst_sc.heap ? (void *)inst_sc.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        tt::UnwindUndo drop(ch, [](void *p) { delete (WS_CHANNEL *)p; });
        {
            tt::AppCall app;
            hr = listener->customCbs.createChannelForListenerCallback(
                listener->customInstance, ch->customParams, ch->customParamsSize, inst_sc.get(), error);
        }
        drop.end();
        if (FAILED(hr)) { delete ch; return hr; }
        ch->customInstance = *inst_sc.get();
        ch->isCustom = true;
    }
    ws_obj_register(ch, MAGIC_CHAN);
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(channel), ch)) {
        ws_obj_unregister(ch, MAGIC_CHAN);
        channel_delete(ch);
        return E_INVALIDARG;
    }
    return S_OK;
}

HRESULT WINAPI WsCreateMessageForChannel(WS_CHANNEL *channel, const WS_MESSAGE_PROPERTY *properties,
                                         ULONG propertyCount, WS_MESSAGE **message, WS_ERROR *error) {
    if (!channel) return E_INVALIDARG;
    ChannelRef cref(channel);
    if (!cref || !probe_write_t(message)) return E_INVALIDARG;
    return WsCreateMessage(channel->envelopeVersion, channel->addressingVersion, properties, propertyCount, message, error);
}

static void ws_free_channel_nodrain(WS_CHANNEL *channel) {
    ChannelRef pin(channel);
    if (!pin) return;
    bool destroyNow = false;
    if (!ws_obj_begin_free(channel, MAGIC_CHAN, &destroyNow)) return;
    tt::UnwindUndo bag_u((void *)nullptr, ws_retire_close_bag_unwind, /*at_end=*/true);
    ChannelCloseBag *bags = nullptr;
    {
        tt::SysvScopedLock l(channel->lock);
        channel_wake_locked(channel);
        channel_wait_idle_locked(channel);
        channel_detach_socket_locked(channel, bags, bag_u);
        channel_forget_messages_locked(channel);
        channel->freed = true;
    }
    channel_finish_close_list(bags, bag_u);
}

void WINAPI WsFreeChannel(WS_CHANNEL *channel) {
    ws_free_channel_nodrain(channel);
    ws_drain_retired();
}

HRESULT WINAPI WsResetChannel(WS_CHANNEL *channel, WS_ERROR *error) {
    ws_drain_retired();
    if (!channel) return E_INVALIDARG;
    ChannelRef cref(channel);
    if (!cref) return E_INVALIDARG;
    tt::UnwindUndo bag_u((void *)nullptr, ws_retire_close_bag_unwind, /*at_end=*/true);
    ChannelCloseBag *bags = nullptr;
    HRESULT stateHr = S_OK;
    {
        tt::SysvScopedLock l(channel->lock);
        if (channel->state != WS_CHANNEL_STATE_CREATED && channel->state != WS_CHANNEL_STATE_CLOSED) {
            stateHr = WS_E_INVALID_OPERATION;
        } else {
            channel_wait_idle_locked(channel);
            channel_detach_socket_locked(channel, bags, bag_u);
            channel->aborted = false;
            channel->state = WS_CHANNEL_STATE_CREATED;
            channel_forget_messages_locked(channel);
            channel->isSessionShutDown = FALSE;
            channel->recvPayload = tt::TryBuf();
            channel->lastHttpPayload = tt::TryBuf();
            channel->lastHttpAction.clear();
            channel->lastHttpHeaders.clear();
            channel->lastHttpReused = false;
            channel->httpBasicAuthorized = false;
            if (channel->clientCert) { X509_free(channel->clientCert); channel->clientCert = nullptr; }
            if (channel->clientKey) { EVP_PKEY_free(channel->clientKey); channel->clientKey = nullptr; }
            for (X509 *ix : channel->clientCertChain) X509_free(ix);
            channel->clientCertChain.clear();
            channel->sessionDictStorage.clear();
            channel->sessionDictEntries.clear();
            channel->sessionDict = {};
            channel->sessionDictBytes = 0;
        }
    }
    channel_finish_close_list(bags, bag_u);
    if (FAILED(stateHr)) return stateHr;
    if (channel->isCustom && channel->customCbs.resetChannelCallback && channel->customInstance) {
        if (!tt_code_callable((const void *)channel->customCbs.resetChannelCallback)) return E_INVALIDARG;
        tt::AppCall app;
        return channel->customCbs.resetChannelCallback(channel->customInstance, error);
    }
    return S_OK;
}

HRESULT WINAPI WsAbortChannel(WS_CHANNEL *channel, WS_ERROR *error) {
    ws_drain_retired();
    if (!channel) return E_INVALIDARG;
    ChannelRef cref(channel);
    if (!cref) return E_INVALIDARG;
    channel_abort_native(channel);
    if (channel->isCustom && channel->customCbs.abortChannelCallback && channel->customInstance) {
        if (!tt_code_callable((const void *)channel->customCbs.abortChannelCallback)) return E_INVALIDARG;
        tt::AppCall app;
        return channel->customCbs.abortChannelCallback(channel->customInstance, error);
    }
    return S_OK;
}

HRESULT WINAPI WsGetChannelProperty(WS_CHANNEL *channel, WS_CHANNEL_PROPERTY_ID id,
                                    void *value, ULONG valueSize, WS_ERROR *error) {
    if (!channel) return E_INVALIDARG;
    ChannelRef cref(channel);
    if (!cref || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    if (channel->isCustom && channel->customCbs.getChannelPropertyCallback && channel->customInstance &&
        id == WS_CHANNEL_PROPERTY_CUSTOM_CHANNEL_INSTANCE) {
        if (valueSize != sizeof(void *)) return E_INVALIDARG;
        return tt::com_poke_ptr_ms(reinterpret_cast<void **>(value), channel->customInstance) ? S_OK : E_INVALIDARG;
    }
    auto out_u32 = [&](uint32_t v) -> HRESULT {
        if (valueSize != sizeof(uint32_t)) return E_INVALIDARG;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(value), v) ? S_OK : E_INVALIDARG;
    };
    switch (id) {
        case WS_CHANNEL_PROPERTY_MAX_BUFFERED_MESSAGE_SIZE: return out_u32(channel->maxBufferedMsgSize);
        case WS_CHANNEL_PROPERTY_MAX_STREAMED_MESSAGE_SIZE: return out_u32(channel->maxStreamedMsgSize);
        case WS_CHANNEL_PROPERTY_ENCODING: return out_u32((uint32_t)channel->encoding);
        case WS_CHANNEL_PROPERTY_ENVELOPE_VERSION: return out_u32((uint32_t)channel->envelopeVersion);
        case WS_CHANNEL_PROPERTY_ADDRESSING_VERSION: return out_u32((uint32_t)channel->addressingVersion);
        case WS_CHANNEL_PROPERTY_MAX_SESSION_DICTIONARY_SIZE:
            if (!is_session_channel_type(channel->type)) return E_INVALIDARG;
            return out_u32(channel->maxSessionDictSize);
        case WS_CHANNEL_PROPERTY_STATE: return out_u32((uint32_t)channel->state);
        case WS_CHANNEL_PROPERTY_ASYNC_CALLBACK_MODEL: return out_u32((uint32_t)channel->asyncCallbackModel);
        case WS_CHANNEL_PROPERTY_IP_VERSION: return out_u32((uint32_t)channel->ipVersion);
        case WS_CHANNEL_PROPERTY_RESOLVE_TIMEOUT: return out_u32(channel->resolveTimeout);
        case WS_CHANNEL_PROPERTY_CONNECT_TIMEOUT: return out_u32(channel->connectTimeout);
        case WS_CHANNEL_PROPERTY_SEND_TIMEOUT: return out_u32(channel->sendTimeout);
        case WS_CHANNEL_PROPERTY_RECEIVE_RESPONSE_TIMEOUT: return out_u32(channel->recvRespTimeout);
        case WS_CHANNEL_PROPERTY_RECEIVE_TIMEOUT: return out_u32(channel->recvTimeout);
        case WS_CHANNEL_PROPERTY_CLOSE_TIMEOUT: return out_u32(channel->closeTimeout);
        case WS_CHANNEL_PROPERTY_ENABLE_TIMEOUTS: return out_u32((uint32_t)channel->enableTimeouts);
        case WS_CHANNEL_PROPERTY_TRANSFER_MODE: return out_u32((uint32_t)channel->transferMode);
        case WS_CHANNEL_PROPERTY_NO_DELAY: return out_u32((uint32_t)channel->noDelay);
        case WS_CHANNEL_PROPERTY_IS_SESSION_SHUT_DOWN: return out_u32((uint32_t)channel->isSessionShutDown);
        case WS_CHANNEL_PROPERTY_CHANNEL_TYPE: return out_u32((uint32_t)channel->type);
        case WS_CHANNEL_PROPERTY_FAULTS_AS_ERRORS: return out_u32((uint32_t)channel->faultsAsErrors);
        case WS_CHANNEL_PROPERTY_PROTECTION_LEVEL: return out_u32((uint32_t)channel->security.level);
        case WS_CHANNEL_PROPERTY_TRANSPORT_URL: {
            if (valueSize != sizeof(WS_STRING)) return E_INVALIDARG;
            WS_STRING s{ (ULONG)channel->urlUtf16.size(), channel->urlUtf16.empty() ? nullptr : (WCHAR *)channel->urlUtf16.data() };
            return ws_poke_raw(value, &s, sizeof(s)) ? S_OK : E_INVALIDARG;
        }
        default:
            if (channel->isCustom && channel->customCbs.getChannelPropertyCallback && channel->customInstance) {
                if (!tt_code_callable((const void *)channel->customCbs.getChannelPropertyCallback)) return E_INVALIDARG;
                tt::AppCall app;
                return channel->customCbs.getChannelPropertyCallback(channel->customInstance, id, value, valueSize, error);
            }
            return E_INVALIDARG;
    }
}

HRESULT WINAPI WsSetChannelProperty(WS_CHANNEL *channel, WS_CHANNEL_PROPERTY_ID id,
                                    const void *value, ULONG valueSize, WS_ERROR *error) {
    if (!channel) return E_INVALIDARG;
    ChannelRef cref(channel);
    if (!cref || !value || !probe_read(value, valueSize)) return E_INVALIDARG;
    WS_CHANNEL_PROPERTY prop{ id, (void *)value, valueSize };
    HRESULT hr = apply_channel_properties(channel, &prop, 1, false);
    if (SUCCEEDED(hr) && channel->isCustom && channel->customCbs.setChannelPropertyCallback && channel->customInstance) {
        if (!tt_code_callable((const void *)channel->customCbs.setChannelPropertyCallback)) return E_INVALIDARG;
        tt::AppCall app;
        return channel->customCbs.setChannelPropertyCallback(channel->customInstance, id, value, valueSize, error);
    }
    return hr;
}

static HRESULT channel_parse_url(WS_CHANNEL *ch, const WS_STRING &urlStr, WS_ERROR *error) {
    WS_HEAP *tmp = nullptr;
    HRESULT hr = WsCreateHeap(url_temp_heap_size_ch(urlStr.length), 0, nullptr, 0, &tmp, error);
    if (FAILED(hr)) return hr;
    WS_URL *decoded = nullptr;
    hr = WsDecodeUrl(&urlStr, 0, tmp, &decoded, error);
    if (SUCCEEDED(hr)) {
        const auto *u = (const WS_HTTP_URL *)decoded;
        ch->scheme = u->url.scheme;
        ch->host = utf16_to_utf8(u->host.chars, u->host.length);
        ch->port = u->port;
        ch->path = u->path.length > 0 ? utf16_to_utf8(u->path.chars, u->path.length) : "/";
        if (u->query.length > 0) {
            ch->path.push_back('?');
            ch->path += utf16_to_utf8(u->query.chars, u->query.length);
        }
        std::u16string url;
        hr = ws_take_u16(urlStr, url);
        if (SUCCEEDED(hr)) {
            ch->urlUtf8 = url.empty() ? std::string() : utf16_to_utf8((const WCHAR *)url.data(), (ULONG)url.size());
            tt::SysvScopedLock l(ch->lock);   /* (a call from before the last close may read it: send_message_body) */
            ch->urlUtf16.swap(url);
        }
    }
    WsFreeHeap(tmp);
    return hr;
}

/* a failed check of the server's certificate: its WS_CERT_FAILURE_*, and what the call that connects says. Recorded is the
 * unknown root (question 268), the other codes are those of the documentation */
struct CertFailure { ULONG ignore; HRESULT hr; };
static CertFailure cert_failure(long error) {
    switch (error) {
        case X509_V_ERR_HOSTNAME_MISMATCH: case X509_V_ERR_IP_ADDRESS_MISMATCH: return { 1, (HRESULT)0x800B010F /* CERT_E_CN_NO_MATCH */ };
        case X509_V_ERR_CERT_NOT_YET_VALID: case X509_V_ERR_CERT_HAS_EXPIRED: return { 2, (HRESULT)0x800B0101 /* CERT_E_EXPIRED */ };
        case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT: case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
        case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT: case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
        case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE: case X509_V_ERR_CERT_UNTRUSTED: return { 4, (HRESULT)0x800B0109 /* CERT_E_UNTRUSTEDROOT */ };
        case X509_V_ERR_INVALID_PURPOSE: return { 8, (HRESULT)0x800B0110 /* CERT_E_WRONG_USAGE */ };
    }
    return { 0, WS_E_SECURITY_VERIFICATION_FAILURE };
}

static int ws_tls_verify_cb(int ok, X509_STORE_CTX *xctx)
{
    X509 *cert = X509_STORE_CTX_get_current_cert(xctx);
    if (cert && tt_tls_has_disallowed()) {   /* (first: one of these is no unknown root, and nothing makes it pass) */
        unsigned char *der = nullptr;
        int n = i2d_X509(cert, &der);
        bool bad = n > 0 && tt_tls_is_disallowed_der(der, (size_t)n);
        OPENSSL_free(der);
        if (bad) {
            X509_STORE_CTX_set_error(xctx, X509_V_ERR_CERT_REJECTED);
            return 0;
        }
    }
    if (ok) return 1;
    auto *ssl = (SSL *)X509_STORE_CTX_get_ex_data(xctx, SSL_get_ex_data_X509_STORE_CTX_idx());
    const auto *ch = (const WS_CHANNEL *)(ssl ? SSL_get_app_data(ssl) : nullptr);
    if (!ch || !(ch->security.certIgnore & cert_failure(X509_STORE_CTX_get_error(xctx)).ignore)) return 0;
    X509_STORE_CTX_set_error(xctx, X509_V_OK);
    return 1;
}

/* The lists are asked unless the program turns that off. One that cannot be had is a failure only for a program that says itself what
 * to ignore and leaves it out (q1440.revoke.*.webservices.*). INFERRED (question 286): the code for a revoked certificate */
static HRESULT ws_tls_revocation(SSL *ssl, bool offlineOk) {
    std::vector<std::string> ders;
    STACK_OF(X509) *sent = SSL_get_peer_cert_chain(ssl);   /* its own first */
    for (int i = 0; i < sk_X509_num(sent); ++i) {
        unsigned char *der = nullptr;
        if (int n = i2d_X509(sk_X509_value(sent, i), &der); n > 0) ders.emplace_back((const char *)der, (size_t)n);
        OPENSSL_free(der);
    }
    const DWORD e = tt_tls_revocation(ders);
    return e == 0x80092010u /* CRYPT_E_REVOKED */ ? WS_E_SECURITY_VERIFICATION_FAILURE :
           e == 0x80092013u /* CRYPT_E_REVOCATION_OFFLINE */ && offlineOk ? S_OK : (HRESULT)e;
}

static bool channel_set_connect_fd(WS_CHANNEL *ch, int fd) {
    tt::SysvScopedLock l(ch->lock);
    bool ok = fd < 0 || !ch->aborted;
    if (ok) ch->connectFd = fd;
    return ok;
}

static HRESULT extract_endpoint_spn(const WS_ENDPOINT_IDENTITY *ident, const std::string &host, std::u16string *outSpn) {
    WS_ENDPOINT_IDENTITY base{};
    if (!ident || !ws_take(ident, &base)) return E_INVALIDARG;
    if (base.identityType == WS_SPN_ENDPOINT_IDENTITY_TYPE ||
        base.identityType == WS_UPN_ENDPOINT_IDENTITY_TYPE ||
        base.identityType == WS_DNS_ENDPOINT_IDENTITY_TYPE) {
        struct WsStrIdent { WS_ENDPOINT_IDENTITY id; WS_STRING val; };
        WsStrIdent si{};
        if (!ws_take((const WsStrIdent *)ident, &si)) return E_INVALIDARG;
        if (si.val.length) {
            std::u16string s;
            HRESULT hr = ws_take_u16(si.val, s);
            if (FAILED(hr)) return hr;
            *outSpn = (base.identityType == WS_DNS_ENDPOINT_IDENTITY_TYPE) ? (u"host/" + s) : std::move(s);
            return S_OK;
        }
    } else if (base.identityType < WS_DNS_ENDPOINT_IDENTITY_TYPE || base.identityType > WS_UNKNOWN_ENDPOINT_IDENTITY_TYPE) {
        return E_INVALIDARG;
    }
    std::string clean = strip_ipv6_brackets(host);
    *outSpn = u"host/" + utf8_to_utf16(clean.data(), clean.size());
    return S_OK;
}

static HRESULT ws_sspi_client_handshake(const WsNmfIo &rawIo, const ChannelSecurity &sec, const std::u16string &spn,
                                        int64_t deadline, WsSspiPtr &outSspi) {
    const auto &api = ws_sspi_api();
    if (!api.AcquireCredentialsHandleW || !api.InitializeSecurityContextW) return WS_E_SECURITY_SYSTEM_FAILURE;
    WsSspiPtr s(new (std::nothrow) WsSspi());
    if (!s) return E_OUTOFMEMORY;

    WsAuthIdW aid{};
    void *authPtr = nullptr;
    if (sec.sspiCred.enabled && !sec.sspiCred.defaultCred && !sec.sspiCred.user.empty()) {
        aid.User = (const WCHAR *)sec.sspiCred.user.c_str();
        aid.UserLength = (DWORD)sec.sspiCred.user.size();
        aid.Domain = (const WCHAR *)sec.sspiCred.domain.c_str();
        aid.DomainLength = (DWORD)sec.sspiCred.domain.size();
        aid.Password = (const WCHAR *)sec.sspiCred.pass.c_str();
        aid.PasswordLength = (DWORD)sec.sspiCred.pass.size();
        aid.Flags = 2u /* SEC_WINNT_AUTH_IDENTITY_UNICODE */;
        authPtr = &aid;
    }
    int64_t exp = 0;
    if (api.AcquireCredentialsHandleW(nullptr, (const WCHAR *)u"Negotiate", 2u /* SECPKG_CRED_OUTBOUND */,
                                      nullptr, authPtr, nullptr, nullptr, &s->cred, &exp) != 0)
        return WS_E_SECURITY_VERIFICATION_FAILURE;
    s->haveCred = true;

    ULONG reqFlags = 0x800u /* ISC_REQ_CONNECTION */ | 0x2u /* ISC_REQ_MUTUAL_AUTH */;
    if (sec.level == WS_PROTECTION_LEVEL_SIGN_AND_ENCRYPT) reqFlags |= 0x10u /* CONFIDENTIALITY */ | 0x10000u /* INTEGRITY */;
    else if (sec.level == WS_PROTECTION_LEVEL_SIGN) reqFlags |= 0x10000u /* INTEGRITY */;

    std::vector<BYTE> inTok;
    std::vector<BYTE> outTok;
    if (!tt::try_vec_grow(outTok, 16384u)) return E_OUTOFMEMORY;
    outTok.resize(16384u);
    bool clientDone = false;
    bool serverDone = false;

    for (int round = 0; round < 16 && (!clientDone || !serverDone); ++round) {
        if (!clientDone) {
            WsSecBuf inBuf{ (DWORD)inTok.size(), 2u /* SECBUFFER_TOKEN */, inTok.empty() ? nullptr : inTok.data() };
            WsSecBufDesc inDesc{ 0, 1, &inBuf };
            WsSecBuf outBuf{ (DWORD)outTok.size(), 2u /* SECBUFFER_TOKEN */, outTok.data() };
            WsSecBufDesc outDesc{ 0, 1, &outBuf };
            ULONG attr = 0;
            LONG sst = api.InitializeSecurityContextW(&s->cred, s->haveCtx ? &s->ctx : nullptr,
                                                      (const WCHAR *)spn.c_str(), reqFlags, 0,
                                                      0x10u /* SECURITY_NATIVE_DREP */,
                                                      s->haveCtx ? &inDesc : nullptr, 0,
                                                      &s->ctx, &outDesc, &attr, &exp);
            if (sst != 0 && sst != 0x00090312L /* SEC_I_CONTINUE_NEEDED */)
                return WS_E_SECURITY_VERIFICATION_FAILURE;
            s->haveCtx = true;
            clientDone = (sst == 0);
            if (outBuf.cbBuffer > 0xFFFFu) return WS_E_SECURITY_SYSTEM_FAILURE;
            BYTE hdr[5] = {
                (BYTE)(clientDone ? 0x14u : 0x16u), 0x01u, 0x00u,
                (BYTE)((outBuf.cbBuffer >> 8) & 0xFFu), (BYTE)(outBuf.cbBuffer & 0xFFu)
            };
            if (!nmf_io_raw_write_all(rawIo, hdr, 5, deadline) ||
                (outBuf.cbBuffer && !nmf_io_raw_write_all(rawIo, outTok.data(), outBuf.cbBuffer, deadline)))
                return WS_E_ENDPOINT_DISCONNECTED;
        }
        if (!serverDone) {
            BYTE hdr[5];
            HRESULT hr = nmf_io_raw_read_exact(rawIo, hdr, 5, deadline);
            if (FAILED(hr)) return hr == WS_E_OPERATION_TIMED_OUT ? hr : WS_E_SECURITY_VERIFICATION_FAILURE;
            if (hdr[0] == 0x15u) return WS_E_SECURITY_VERIFICATION_FAILURE;
            if (hdr[0] != 0x16u && hdr[0] != 0x14u) return WS_E_SECURITY_VERIFICATION_FAILURE;
            uint16_t srvLen = (uint16_t)(((uint16_t)hdr[3] << 8) | hdr[4]);
            inTok.clear();
            if (srvLen > 0) {
                if (!tt::try_vec_grow(inTok, srvLen)) return E_OUTOFMEMORY;
                inTok.resize(srvLen);
                hr = nmf_io_raw_read_exact(rawIo, inTok.data(), srvLen, deadline);
                if (FAILED(hr)) return hr == WS_E_OPERATION_TIMED_OUT ? hr : WS_E_SECURITY_VERIFICATION_FAILURE;
            }
            serverDone = (hdr[0] == 0x14u);
        }
    }
    if (!clientDone || !serverDone) return WS_E_SECURITY_VERIFICATION_FAILURE;
    WsSecPkgSizes sizes{};
    if (api.QueryContextAttributesW && api.QueryContextAttributesW(&s->ctx, 0u /* SECPKG_ATTR_SIZES */, &sizes) == 0) {
        ULONG sz = (sec.level == WS_PROTECTION_LEVEL_SIGN_AND_ENCRYPT) ? sizes.cbSecurityTrailer : sizes.cbMaxSignature;
        if (sz > 0) s->sigSize = sz;
    }
    s->protect = (sec.level >= WS_PROTECTION_LEVEL_SIGN);
    s->encrypt = (sec.level == WS_PROTECTION_LEVEL_SIGN_AND_ENCRYPT);
    outSspi = std::move(s);
    return S_OK;
}

static HRESULT ws_sspi_server_handshake(const WsNmfIo &rawIo, const ChannelSecurity &sec, int64_t deadline,
                                        WsSspiPtr &outSspi) {
    const auto &api = ws_sspi_api();
    if (!api.AcquireCredentialsHandleW || !api.AcceptSecurityContext) return WS_E_SECURITY_SYSTEM_FAILURE;
    WsSspiPtr s(new (std::nothrow) WsSspi());
    if (!s) return E_OUTOFMEMORY;

    int64_t exp = 0;
    if (api.AcquireCredentialsHandleW(nullptr, (const WCHAR *)u"Negotiate", 1u /* SECPKG_CRED_INBOUND */,
                                      nullptr, nullptr, nullptr, nullptr, &s->cred, &exp) != 0)
        return WS_E_SECURITY_VERIFICATION_FAILURE;
    s->haveCred = true;

    ULONG reqFlags = 0x800u /* ASC_REQ_CONNECTION */;
    if (sec.level == WS_PROTECTION_LEVEL_SIGN_AND_ENCRYPT) reqFlags |= 0x10u /* CONFIDENTIALITY */ | 0x20000u /* INTEGRITY */;
    else if (sec.level == WS_PROTECTION_LEVEL_SIGN) reqFlags |= 0x20000u /* INTEGRITY */;

    std::vector<BYTE> inTok, outTok;
    if (!tt::try_vec_grow(outTok, 16384u)) return E_OUTOFMEMORY;
    outTok.resize(16384u);
    bool done = false;
    for (int round = 0; round < 16 && !done; ++round) {
        BYTE hdr[5];
        HRESULT hr = nmf_io_raw_read_exact(rawIo, hdr, 5, deadline);
        if (FAILED(hr)) return hr == WS_E_OPERATION_TIMED_OUT ? hr : WS_E_SECURITY_VERIFICATION_FAILURE;
        if (hdr[0] != 0x16u && hdr[0] != 0x14u) return WS_E_SECURITY_VERIFICATION_FAILURE;
        uint16_t cliLen = (uint16_t)(((uint16_t)hdr[3] << 8) | hdr[4]);
        inTok.clear();
        if (cliLen > 0) {
            if (!tt::try_vec_grow(inTok, cliLen)) return E_OUTOFMEMORY;
            inTok.resize(cliLen);
            hr = nmf_io_raw_read_exact(rawIo, inTok.data(), cliLen, deadline);
            if (FAILED(hr)) return hr == WS_E_OPERATION_TIMED_OUT ? hr : WS_E_SECURITY_VERIFICATION_FAILURE;
        }
        WsSecBuf inBuf{ (DWORD)inTok.size(), 2u /* SECBUFFER_TOKEN */, inTok.empty() ? nullptr : inTok.data() };
        WsSecBufDesc inDesc{ 0, 1, &inBuf };
        WsSecBuf outBuf{ (DWORD)outTok.size(), 2u /* SECBUFFER_TOKEN */, outTok.data() };
        WsSecBufDesc outDesc{ 0, 1, &outBuf };
        ULONG attr = 0;
        LONG sst = api.AcceptSecurityContext(&s->cred, s->haveCtx ? &s->ctx : nullptr,
                                             &inDesc, reqFlags, 0x10u /* SECURITY_NATIVE_DREP */,
                                             &s->ctx, &outDesc, &attr, &exp);
        if (sst != 0 && sst != 0x00090312L /* SEC_I_CONTINUE_NEEDED */) {
            BYTE errHdr[5] = { 0x15u, 0x01u, 0x00u, 0x00u, 0x00u };
            nmf_io_raw_write_all(rawIo, errHdr, 5, deadline);
            return WS_E_SECURITY_VERIFICATION_FAILURE;
        }
        s->haveCtx = true;
        done = (sst == 0);
        if (outBuf.cbBuffer > 0xFFFFu) return WS_E_SECURITY_SYSTEM_FAILURE;
        BYTE replyHdr[5] = {
            (BYTE)(done ? 0x14u : 0x16u), 0x01u, 0x00u,
            (BYTE)((outBuf.cbBuffer >> 8) & 0xFFu), (BYTE)(outBuf.cbBuffer & 0xFFu)
        };
        if (!nmf_io_raw_write_all(rawIo, replyHdr, 5, deadline) ||
            (outBuf.cbBuffer && !nmf_io_raw_write_all(rawIo, outTok.data(), outBuf.cbBuffer, deadline)))
            return WS_E_ENDPOINT_DISCONNECTED;
    }
    if (!done) return WS_E_SECURITY_VERIFICATION_FAILURE;
    WsSecPkgSizes sizes{};
    if (api.QueryContextAttributesW && api.QueryContextAttributesW(&s->ctx, 0u /* SECPKG_ATTR_SIZES */, &sizes) == 0) {
        ULONG sz = (sec.level == WS_PROTECTION_LEVEL_SIGN_AND_ENCRYPT) ? sizes.cbSecurityTrailer : sizes.cbMaxSignature;
        if (sz > 0) s->sigSize = sz;
    }
    s->protect = (sec.level >= WS_PROTECTION_LEVEL_SIGN);
    s->encrypt = (sec.level == WS_PROTECTION_LEVEL_SIGN_AND_ENCRYPT);
    outSspi = std::move(s);
    return S_OK;
}

static HRESULT channel_nmf_client_preamble(WS_CHANNEL *ch, WsNmfIo &io, int64_t deadline, WsSspiPtr &outSspi) {
    /* Send MC-NMF Preamble: Version(1.0), Mode, Via, KnownEncoding */
    std::vector<uint8_t> pre;
    pre.push_back(0x00); pre.push_back(0x01); pre.push_back(0x00); /* Version 1.0 */
    BYTE mode = (ch->type & WS_CHANNEL_TYPE_SESSION) ? 0x02 : 0x01; /* Duplex=2, Singleton=1 */
    pre.push_back(0x01); pre.push_back(mode);
    pre.push_back(0x02); nmf_append_mbint31(pre, (uint32_t)ch->urlUtf8.size());
    pre.insert(pre.end(), (const uint8_t *)ch->urlUtf8.data(), (const uint8_t *)ch->urlUtf8.data() + ch->urlUtf8.size());
    pre.push_back(0x03); pre.push_back(nmf_known_encoding(ch->envelopeVersion, ch->encoding));
    if (ch->security.sspi) {
        /* UpgradeRequestRecord(0x09) + "application/negotiate" BEFORE PreambleEnd(0x0C) */
        static const char kNego[] = "application/negotiate";
        pre.push_back(0x09);
        nmf_append_mbint31(pre, (uint32_t)(sizeof(kNego) - 1));
        pre.insert(pre.end(), (const uint8_t *)kNego, (const uint8_t *)kNego + sizeof(kNego) - 1);
        if (!nmf_io_raw_write_all(io, pre.data(), pre.size(), deadline))
            return WS_E_ENDPOINT_DISCONNECTED;
        BYTE upgAck = 0;
        HRESULT hr = nmf_io_raw_read_exact(io, &upgAck, 1, deadline);
        if (FAILED(hr)) return hr == WS_E_OPERATION_TIMED_OUT ? hr : WS_E_SECURITY_VERIFICATION_FAILURE;
        if (upgAck != 0x0Au) return WS_E_SECURITY_VERIFICATION_FAILURE;
        hr = ws_sspi_client_handshake(io, ch->security, ch->targetSpn, deadline, outSspi);
        if (FAILED(hr)) return hr;
        io.sspi = outSspi.get();
        BYTE endRec = 0x0C;
        if (!nmf_io_write_all(io, &endRec, 1, deadline)) return WS_E_ENDPOINT_DISCONNECTED;
        BYTE ack = 0;
        hr = nmf_io_read_exact(io, &ack, 1, deadline);
        if (FAILED(hr) || ack != 0x0B)
            return hr == WS_E_OPERATION_TIMED_OUT ? hr : WS_E_ENDPOINT_FAILURE;
        return S_OK;
    }
    pre.push_back(0x0C); /* PreambleEnd */
    if (!nmf_io_raw_write_all(io, pre.data(), pre.size(), deadline))
        return WS_E_ENDPOINT_DISCONNECTED;
    BYTE ack = 0;
    HRESULT hr = nmf_io_raw_read_exact(io, &ack, 1, deadline);
    if (FAILED(hr) || ack != 0x0B)
        return hr == WS_E_OPERATION_TIMED_OUT ? hr : WS_E_ENDPOINT_FAILURE;
    return S_OK;
}

static HRESULT channel_pipe_connect_and_preamble(WS_CHANNEL *ch, WS_ERROR *error) {
    (void)error;
    const auto &k = ws_k32();
    if (!k.CreateFileW || !k.CreateEventW || !k.CloseHandle) return WS_E_NOT_SUPPORTED;
    ChannelIoScope connecting;
    if (!connecting) return E_OUTOFMEMORY;
    if (!connecting->pin(ch)) return WS_E_OPERATION_ABORTED;
    const int64_t deadline = ws_deadline_ns(ch->enableTimeouts ? ws_clamp_timeout(ch->connectTimeout) : -1);
    std::u16string pname = netpipe_win32_name(ch->host, ch->path, false);

    HANDLE hPipe = INVALID_HANDLE_VALUE;
    for (;;) {
        {
            tt::SysvScopedLock l(ch->lock);
            if (ch->aborted) return WS_E_OPERATION_ABORTED;
        }
        hPipe = k.CreateFileW((const WCHAR *)pname.c_str(),
                              0xC0000000u /* GENERIC_READ | GENERIC_WRITE */,
                              0, nullptr, 3u /* OPEN_EXISTING */,
                              0x40000000u /* FILE_FLAG_OVERLAPPED */, nullptr);
        if (hPipe != INVALID_HANDLE_VALUE && hPipe != nullptr) break;
        DWORD err = k.GetLastError ? k.GetLastError() : 0;
        if (err == 231u /* ERROR_PIPE_BUSY */) {
            int rem = ws_remaining_ms(deadline);
            if (rem == 0) return WS_E_OPERATION_TIMED_OUT;
            DWORD waitMs = (rem < 0) ? 100u : (DWORD)std::min(rem, 100);
            if (k.WaitNamedPipeW) k.WaitNamedPipeW((const WCHAR *)pname.c_str(), waitMs);
            else usleep(10000);
            continue;
        }
        return WS_E_ENDPOINT_UNREACHABLE;
    }

    HANDLE rEv = k.CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE wEv = k.CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE wakeEv = k.CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!rEv || !wEv || !wakeEv) {
        if (rEv) k.CloseHandle(rEv);
        if (wEv) k.CloseHandle(wEv);
        if (wakeEv) k.CloseHandle(wakeEv);
        k.CloseHandle(hPipe);
        return E_OUTOFMEMORY;
    }
    bool aborted = false;
    {
        tt::SysvScopedLock l(ch->lock);
        if (ch->aborted) aborted = true;
        else ch->pipeWakeEvent = wakeEv;
    }
    if (aborted) {
        k.CloseHandle(rEv); k.CloseHandle(wEv); k.CloseHandle(wakeEv); k.CloseHandle(hPipe);
        return WS_E_OPERATION_ABORTED;
    }

    WsNmfIo io{};
    io.pipe = hPipe;
    io.rEv = rEv;
    io.wEv = wEv;
    io.wakeEv = wakeEv;
    WsSspiPtr sspi;
    HRESULT hr = channel_nmf_client_preamble(ch, io, deadline, sspi);
    if (FAILED(hr)) {
        {
            tt::SysvScopedLock l(ch->lock);
            if (ch->pipeWakeEvent == wakeEv) ch->pipeWakeEvent = nullptr;
        }
        k.CloseHandle(rEv); k.CloseHandle(wEv); k.CloseHandle(wakeEv); k.CloseHandle(hPipe);
        return hr;
    }

    aborted = false;
    {
        tt::SysvScopedLock l(ch->lock);
        if (ch->aborted) {
            if (ch->pipeWakeEvent == wakeEv) ch->pipeWakeEvent = nullptr;
            aborted = true;
        } else {
            ch->pipeHandle = hPipe;
            ch->pipeReadEv = rEv;
            ch->pipeWriteEv = wEv;
            ch->sspi = sspi.release();
            ch->nmfPreambleDone = true;
        }
    }
    if (aborted) {
        k.CloseHandle(rEv); k.CloseHandle(wEv); k.CloseHandle(wakeEv); k.CloseHandle(hPipe);
        return WS_E_OPERATION_ABORTED;
    }
    return S_OK;
}

static HRESULT channel_tcp_connect_and_preamble(WS_CHANNEL *ch, WS_ERROR *error, ChannelCall *callerIo = nullptr) {
    /* counted as an I/O: WsCloseChannel / WsFreeChannel shut the connect down and wait for it to give up */
    ChannelIoScope connecting;
    if (!connecting) return E_OUTOFMEMORY;
    if (!connecting->pin(ch)) return WS_E_OPERATION_ABORTED;
    const int64_t deadline = ws_deadline_ns(ch->enableTimeouts ? ws_clamp_timeout(ch->connectTimeout) : -1);
    int fd = tcp_connect_host(ch, ch->host, ch->port, deadline, ch->ipVersion);
    if (fd < 0) {
        bool aborted = false;
        {
            tt::SysvScopedLock l(ch->lock);
            aborted = ch->aborted;
        }
        return aborted ? WS_E_OPERATION_ABORTED : WS_E_ENDPOINT_UNREACHABLE;
    }

    struct ConnectRes {
        WS_CHANNEL *ch;
        int fd;
        SSL_CTX *ctx = nullptr;
        WsTls *tls = nullptr;
    };
    tt::CallRefs resRefs;
    auto *res = new (std::nothrow) ConnectRes{ ch, fd, nullptr, nullptr };
    if (!res) { channel_set_connect_fd(ch, -1); close(fd); return E_OUTOFMEMORY; }
    resRefs.hold(res, [](void *p) {
        auto *r = (ConnectRes *)p;
        WsTls::destroy(r->tls);
        if (r->ctx) SSL_CTX_free(r->ctx);
        if (r->fd >= 0) { channel_set_connect_fd(r->ch, -1); close(r->fd); }
        delete r;
    });

    if (ch->binding == WS_HTTP_CHANNEL_BINDING && ch->scheme == WS_URL_HTTPS_SCHEME_TYPE) {
        ERR_clear_error();
        res->ctx = SSL_CTX_new(TLS_client_method());
        if (!res->ctx) { ERR_clear_error(); return WS_E_SECURITY_SYSTEM_FAILURE; }
        if (X509_STORE *store = (X509_STORE *)tt_tls_get_x509_store(nullptr))
            SSL_CTX_set_cert_store(res->ctx, store);
        else
            SSL_CTX_set_default_verify_paths(res->ctx);
        SSL_CTX_set_verify(res->ctx, SSL_VERIFY_PEER, ws_tls_verify_cb);
        SSL_CTX_set_mode(res->ctx, SSL_MODE_AUTO_RETRY | SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
        {
            X509 *cliCert = nullptr;
            EVP_PKEY *cliKey = nullptr;
            std::vector<X509 *> cliChain;
            bool chainOom = false;
            {
                tt::SysvScopedLock l(ch->lock);
                cliCert = ch->clientCert;
                cliKey = ch->clientKey;
                if (cliCert) X509_up_ref(cliCert);
                if (cliKey) EVP_PKEY_up_ref(cliKey);
                if (!tt::try_vec_grow(cliChain, ch->clientCertChain.size())) {
                    chainOom = true;
                } else {
                    for (X509 *ix : ch->clientCertChain) {
                        if (ix && X509_up_ref(ix) == 1) cliChain.push_back(ix);
                    }
                }
            }
            if (chainOom) {
                if (cliCert) X509_free(cliCert);
                if (cliKey) EVP_PKEY_free(cliKey);
                return E_OUTOFMEMORY;
            }
            if (cliCert && cliKey) {
                bool cok = (SSL_CTX_use_certificate(res->ctx, cliCert) == 1 &&
                            SSL_CTX_use_PrivateKey(res->ctx, cliKey) == 1);
                if (cok) {
                    for (X509 *ix : cliChain) SSL_CTX_add1_chain_cert(res->ctx, ix);
                }
                X509_free(cliCert);
                EVP_PKEY_free(cliKey);
                for (X509 *ix : cliChain) X509_free(ix);
                if (!cok) {
                    ERR_clear_error();
                    return WS_E_SECURITY_SYSTEM_FAILURE;
                }
            } else {
                if (cliCert) X509_free(cliCert);
                if (cliKey) EVP_PKEY_free(cliKey);
                for (X509 *ix : cliChain) X509_free(ix);
            }
        }
        static constexpr uint64_t kOff[] = { SSL_OP_NO_SSLv2, SSL_OP_NO_SSLv3, SSL_OP_NO_TLSv1, SSL_OP_NO_TLSv1_1, SSL_OP_NO_TLSv1_2 };
        for (unsigned i = 0; i < std::size(kOff); ++i)
            if (ch->security.tlsOff >> i & 1) SSL_CTX_set_options(res->ctx, kOff[i]);
        ERR_clear_error();
        SSL *ssl = SSL_new(res->ctx);
        if (!ssl) { ERR_clear_error(); return WS_E_SECURITY_SYSTEM_FAILURE; }
        res->tls = new (std::nothrow) WsTls(ssl);
        if (!res->tls) { SSL_free(ssl); return E_OUTOFMEMORY; }
        SSL_set_app_data(ssl, ch);   /* (for ws_tls_verify_cb; the channel outlives its connection) */
        {
            std::string cleanHost = strip_ipv6_brackets(ch->host);
            struct in_addr a4{};
            struct in6_addr a6{};
            if (inet_pton(AF_INET, cleanHost.c_str(), &a4) == 1 ||
                inet_pton(AF_INET6, cleanHost.c_str(), &a6) == 1) {
                if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), cleanHost.c_str()) != 1) {
                    ERR_clear_error(); return WS_E_SECURITY_SYSTEM_FAILURE;
                }
            } else {
                SSL_set_tlsext_host_name(ssl, cleanHost.c_str());
                if (X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl), cleanHost.c_str(), cleanHost.size()) != 1) {
                    ERR_clear_error(); return WS_E_SECURITY_SYSTEM_FAILURE;
                }
            }
        }
        SSL_set_fd(ssl, res->fd);
        if (!ssl_connect_nb(res->fd, ssl, deadline) || !tt_tls_out_init(ssl)) {
            return cert_failure(SSL_get_verify_result(ssl)).hr;
        }
        HRESULT hr = ch->security.noRevocation ? S_OK : ws_tls_revocation(ssl, ch->security.certIgnore & 16);
        if (FAILED(hr)) return hr;
        if (ch->security.certValCb) {
            if (!tt_code_callable((const void *)ch->security.certValCb)) return E_INVALIDARG;
            X509 *peer = SSL_get1_peer_certificate(ssl);
            if (!peer) return WS_E_SECURITY_VERIFICATION_FAILURE;
            const void *certCtx = tt_tls_cert_context_with_chain(peer, SSL_get_peer_cert_chain(ssl));
            X509_free(peer);
            if (!certCtx) return WS_E_SECURITY_SYSTEM_FAILURE;
            /* Leave ch->io before guest callback so WsCloseChannel(ch) inside certValCb never deadlocks */
            {
                tt::UnwindUndo bag_u((void *)nullptr, ws_retire_close_bag_unwind, /*at_end=*/true);
                ChannelCloseBag *bags = nullptr;
                {
                    tt::SysvScopedLock l(ch->lock);
                    ch->connectFd = -1;
                    connecting->io_pause_locked(bags, bag_u);
                    if (callerIo) callerIo->io_pause_locked(bags, bag_u);
                }
                channel_finish_close_list(bags, bag_u);
            }
            /* MSDN: WsCertificateValidationCallback owns certCtx and calls CertFreeCertificateContext */
            HRESULT cbHr;
            {
                tt::AppCall app;
                cbHr = ch->security.certValCb(certCtx, ch->security.certValState);
            }
            bool resumed = false;
            {
                tt::SysvScopedLock l(ch->lock);
                bool okCaller = !callerIo || callerIo->io_resume_locked();
                bool okConn = connecting->io_resume_locked();
                resumed = okCaller && okConn;
            }
            if (!resumed) return WS_E_OPERATION_ABORTED;
            if (FAILED(cbHr)) return cbHr;
        }
    }

    bool nmfDone = false;
    WsSspiPtr sspi;
    if (ch->binding == WS_TCP_CHANNEL_BINDING) {
        WsNmfIo io{};
        io.fd = res->fd;
        HRESULT hr = channel_nmf_client_preamble(ch, io, deadline, sspi);
        if (FAILED(hr)) return hr;
        nmfDone = true;
    }

    {
        tt::SysvScopedLock l(ch->lock);
        if (ch->aborted) return WS_E_OPERATION_ABORTED;
        ch->connectFd = -1;
        ch->sockFd = std::exchange(res->fd, -1);
        ch->sslCtx = std::exchange(res->ctx, nullptr);
        ch->tls = std::exchange(res->tls, nullptr);
        ch->sspi = sspi.release();
        ch->nmfPreambleDone = nmfDone;
    }
    return S_OK;
}

static HRESULT ws_extract_cert_and_key(const void *certCtx, X509 **outCert, EVP_PKEY **outKey,
                                       std::vector<X509 *> *outChain = nullptr) {
    struct CertCtxPrefix { DWORD enc; const BYTE *der; DWORD der_len; };
    CertCtxPrefix cp{};
    if (!certCtx || !ws_take((const CertCtxPrefix *)certCtx, &cp) ||
        !cp.der || !cp.der_len || !probe_read(cp.der, cp.der_len))
        return WS_E_SECURITY_SYSTEM_FAILURE;
    if constexpr (sizeof(long) <= sizeof(DWORD)) {
        if (cp.der_len > (DWORD)LONG_MAX) return WS_E_SECURITY_SYSTEM_FAILURE;
    }
    tt::TryBuf derBuf;
    if (!derBuf.resize(cp.der_len)) return E_OUTOFMEMORY;
    if (!tt_peek_copy(derBuf.bytes(), cp.der, cp.der_len)) return WS_E_SECURITY_SYSTEM_FAILURE;
    const unsigned char *p = derBuf.bytes();
    X509 *x = d2i_X509(nullptr, &p, (long)cp.der_len);
    if (!x) { ERR_clear_error(); return WS_E_SECURITY_SYSTEM_FAILURE; }
    auto acpk = (BOOL (WINAPI *)(const void *, DWORD, void *, ULONG_PTR *, DWORD *, BOOL *))
        WS_CACHED_BUILTIN("crypt32", "CryptAcquireCertificatePrivateKey");
    auto crc = (BOOL (WINAPI *)(ULONG_PTR, DWORD))WS_CACHED_BUILTIN("advapi32", "CryptReleaseContext");
    auto nfo = (LONG (WINAPI *)(ULONG_PTR))WS_CACHED_BUILTIN("ncrypt", "NCryptFreeObject");
    ULONG_PTR hkey = 0;
    DWORD key_spec = 0;
    BOOL free_key = FALSE;
    if (!acpk || !acpk(certCtx, 0x00010000u /* CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG */, nullptr, &hkey, &key_spec, &free_key)) {
        X509_free(x);
        return WS_E_SECURITY_SYSTEM_FAILURE;
    }
    EVP_PKEY *pk = (key_spec == 0xFFFFFFFFu /* CERT_NCRYPT_KEY_SPEC */)
        ? cr::ncrypt_key_pkey(hkey)
        : cr::capi_prov_key(hkey, key_spec ? key_spec : 1u);
    if (!pk && key_spec != 0xFFFFFFFFu && key_spec != 2u)
        pk = cr::capi_prov_key(hkey, 2u);
    if (free_key && hkey) {
        if (key_spec == 0xFFFFFFFFu) { if (nfo) nfo(hkey); }
        else { if (crc) crc(hkey, 0); }
    }
    if (!pk) { X509_free(x); return WS_E_SECURITY_SYSTEM_FAILURE; }
    if (outChain) *outChain = tt_cert_store_intermediates_x509(certCtx, x);
    *outCert = x;
    *outKey = pk;
    return S_OK;
}

static HRESULT ws_resolve_client_cert(WS_CHANNEL *ch, const WS_ENDPOINT_ADDRESS *ep, WS_ERROR *error) {
    if (!ch->security.clientCertType) return S_OK;
    auto freeCert = (BOOL (WINAPI *)(const void *))WS_CACHED_BUILTIN("crypt32", "CertFreeCertificateContext");
    const void *certCtx = nullptr;
    if (ch->security.clientCertType == 3 /* CUSTOM */) {
        if (!tt_code_callable((const void *)ch->security.getCertCb)) return E_INVALIDARG;
        HRESULT hr;
        {
            tt::AppCall app;
            hr = ch->security.getCertCb(ch->security.getCertState, ep, nullptr, &certCtx, error);
        }
        if (FAILED(hr)) return hr;
        if (!certCtx) return WS_E_SECURITY_SYSTEM_FAILURE;
    } else {
        auto openStore = (void *(WINAPI *)(const void *, DWORD, ULONG_PTR, DWORD, const void *))
            WS_CACHED_BUILTIN("crypt32", "CertOpenStore");
        auto findCert = (const void *(WINAPI *)(void *, DWORD, DWORD, DWORD, const void *, const void *))
            WS_CACHED_BUILTIN("crypt32", "CertFindCertificateInStore");
        auto closeStore = (BOOL (WINAPI *)(void *, DWORD))WS_CACHED_BUILTIN("crypt32", "CertCloseStore");
        if (!openStore || !findCert || !closeStore) return WS_E_SECURITY_SYSTEM_FAILURE;
        void *store = openStore((const void *)(uintptr_t)10 /* CERT_STORE_PROV_SYSTEM_W */, 0, 0,
                                ch->security.clientCertStoreLoc | 0x8000u /* CERT_STORE_READONLY_FLAG */,
                                ch->security.clientCertStoreName.c_str());
        if (!store) return WS_E_SECURITY_SYSTEM_FAILURE;
        if (ch->security.clientCertType == 1 /* SUBJECT_NAME */) {
            certCtx = findCert(store, 0x00010001u, 0, 0x00080007u /* CERT_FIND_SUBJECT_STR_W */,
                               ch->security.clientCertValue.c_str(), nullptr);
        } else {
            BYTE hash[64];
            DWORD hlen = 0;
            int hi = -1;
            for (char16_t c : ch->security.clientCertValue) {
                if (c == u' ' || c == u':' || c == u'-') continue;
                int v = (c < 128) ? tt_hex_val((unsigned char)c) : -1;
                if (v < 0 || hlen >= sizeof(hash)) { hlen = 0; break; }
                if (hi < 0) hi = v;
                else { hash[hlen++] = (BYTE)((hi << 4) | v); hi = -1; }
            }
            struct { DWORD cbData; BYTE *pbData; } blob{ hlen, hash };
            if (hlen > 0 && hi < 0)
                certCtx = findCert(store, 0x00010001u, 0, 0x00010000u /* CERT_FIND_SHA1_HASH */, &blob, nullptr);
        }
        closeStore(store, 0);
        if (!certCtx) return (HRESULT)0x80092004u /* CRYPT_E_NOT_FOUND */;
    }
    X509 *x = nullptr;
    EVP_PKEY *pk = nullptr;
    std::vector<X509 *> chain;
    HRESULT hr = ws_extract_cert_and_key(certCtx, &x, &pk, &chain);
    if (freeCert) freeCert(certCtx);
    if (FAILED(hr)) return hr;
    {
        tt::SysvScopedLock l(ch->lock);
        if (ch->aborted) {
            X509_free(x);
            EVP_PKEY_free(pk);
            for (X509 *ix : chain) X509_free(ix);
            return WS_E_OPERATION_ABORTED;
        }
        if (ch->clientCert) X509_free(ch->clientCert);
        if (ch->clientKey) EVP_PKEY_free(ch->clientKey);
        for (X509 *ix : ch->clientCertChain) X509_free(ix);
        ch->clientCert = x;
        ch->clientKey = pk;
        ch->clientCertChain = std::move(chain);
    }
    return S_OK;
}

/* The end of WsOpenChannel, WsAcceptChannel, unless an abort or a close came first */
static HRESULT channel_opened(WS_CHANNEL *ch) {
    tt::SysvScopedLock l(ch->lock);
    if (ch->aborted) return WS_E_OPERATION_ABORTED;
    ch->state = WS_CHANNEL_STATE_OPEN;
    return S_OK;
}

HRESULT WINAPI WsOpenChannel(WS_CHANNEL *channel, const WS_ENDPOINT_ADDRESS *endpointAddress,
                             const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    ws_drain_retired();
    if (!channel) return E_INVALIDARG;
    ChannelRef cref(channel);
    if (!cref) return E_INVALIDARG;
    if (channel->state != WS_CHANNEL_STATE_CREATED) return WS_E_INVALID_OPERATION;

    if (channel->isCustom && channel->customCbs.openChannelCallback && channel->customInstance) {
        if (!tt_code_callable((const void *)channel->customCbs.openChannelCallback)) return E_INVALIDARG;
        HRESULT hr;
        { tt::AppCall app; hr = channel->customCbs.openChannelCallback(channel->customInstance, endpointAddress, asyncContext, error); }
        if (SUCCEEDED(hr)) channel->state = WS_CHANNEL_STATE_OPEN;
        return hr;
    }

    WS_ENDPOINT_ADDRESS own;
    if (!ws_take(endpointAddress, &own) || !probe_ws_string(&own.url))
        return E_INVALIDARG;
    endpointAddress = &own;
    ChannelIoScope call;
    if (!call) return E_OUTOFMEMORY;
    HRESULT hr = call->open(channel);
    if (FAILED(hr)) return hr;
    if (call->active) cref.release();
    hr = channel_parse_url(channel, endpointAddress->url, error);
    if (FAILED(hr)) return WS_E_INVALID_ENDPOINT_URL;

    if (channel->binding == WS_HTTP_CHANNEL_BINDING) {
        if (channel->scheme != WS_URL_HTTP_SCHEME_TYPE && channel->scheme != WS_URL_HTTPS_SCHEME_TYPE)
            return WS_E_INVALID_ENDPOINT_URL;
        if (channel->security.ssl != (channel->scheme == WS_URL_HTTPS_SCHEME_TYPE)) return WS_E_INVALID_ENDPOINT_URL;
        if (channel->security.missing) return WS_E_NOT_SUPPORTED;
        call->io_pause();
        hr = ws_resolve_client_cert(channel, endpointAddress, error);
        if (!call->io_resume()) return WS_E_OPERATION_ABORTED;
        if (FAILED(hr)) return hr;
        /* HTTP connects lazily per request (or keeps socket open); validate host/port */
        return channel_opened(channel);
    }
    if (channel->binding == WS_TCP_CHANNEL_BINDING) {
        if (channel->scheme != WS_URL_NETTCP_SCHEME_TYPE) return WS_E_INVALID_ENDPOINT_URL;
        if ((channel->security.sspi || channel->security.missing) && !endpointAddress->identity) return E_INVALIDARG;
        if (channel->security.missing) return WS_E_NOT_SUPPORTED;
        if (channel->security.sspi) {
            hr = extract_endpoint_spn(endpointAddress->identity, channel->host, &channel->targetSpn);
            if (FAILED(hr)) return hr;
        }
        hr = channel_tcp_connect_and_preamble(channel, error, &*call);
        return FAILED(hr) ? hr : channel_opened(channel);
    }
    if (channel->binding == WS_NAMEDPIPE_CHANNEL_BINDING) {
        if (channel->scheme != WS_URL_NETPIPE_SCHEME_TYPE) return WS_E_INVALID_ENDPOINT_URL;
        if ((channel->security.sspi || channel->security.missing) && !endpointAddress->identity) return E_INVALIDARG;
        if (channel->security.missing) return WS_E_NOT_SUPPORTED;
        if (channel->security.sspi) {
            hr = extract_endpoint_spn(endpointAddress->identity, channel->host, &channel->targetSpn);
            if (FAILED(hr)) return hr;
        }
        hr = channel_pipe_connect_and_preamble(channel, error);
        return FAILED(hr) ? hr : channel_opened(channel);
    }
    if (channel->binding == WS_UDP_CHANNEL_BINDING) {
        tt::KeepErrno keep_errno;
        if (channel->scheme != WS_URL_SOAPUDP_SCHEME_TYPE) return WS_E_INVALID_ENDPOINT_URL;
        struct addrinfo hints{};
        hints.ai_socktype = SOCK_DGRAM;
        std::string cleanHost = strip_ipv6_brackets(channel->host);
        hints.ai_family = (channel->ipVersion == WS_IP_VERSION_4) ? AF_INET :
                          (channel->ipVersion == WS_IP_VERSION_6) ? AF_INET6 :
                          (cleanHost.find(':') != std::string::npos ? AF_INET6 : AF_INET);
        char pbuf[16]; snprintf(pbuf, sizeof(pbuf), "%u", (unsigned)channel->port);
        struct addrinfo *res = nullptr;
        if (getaddrinfo(cleanHost.c_str(), pbuf, &hints, &res) != 0 || !res)
            return WS_E_ENDPOINT_UNREACHABLE;
        int fd = socket(res->ai_family, SOCK_DGRAM | SOCK_CLOEXEC, res->ai_protocol);
        int wakeFd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        if (wakeFd < 0 && fd >= 0) { close(fd); fd = -1; }
        if (fd < 0 && wakeFd >= 0) { close(wakeFd); wakeFd = -1; }
        bool aborted = false;
        if (fd >= 0) {
            tt::SysvScopedLock l(channel->lock);
            if (channel->aborted) {
                aborted = true;
            } else {
                memcpy(&channel->udpPeer, res->ai_addr, res->ai_addrlen);
                channel->udpPeerLen = res->ai_addrlen;
                channel->sockFd = fd;
                channel->wakeFd = wakeFd;
                channel->state = WS_CHANNEL_STATE_OPEN;
            }
        }
        freeaddrinfo(res);
        if (aborted) { close(fd); close(wakeFd); return WS_E_OPERATION_ABORTED; }
        if (fd < 0) return WS_E_ENDPOINT_UNREACHABLE;
        return S_OK;
    }
    return WS_E_NOT_SUPPORTED;
}

static HRESULT ws_close_channel_nodrain(WS_CHANNEL *channel, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!channel) return E_INVALIDARG;
    ChannelRef cref(channel);
    if (!cref) return E_INVALIDARG;
    if (channel->isCustom && channel->customCbs.closeChannelCallback && channel->customInstance) {
        if (!tt_code_callable((const void *)channel->customCbs.closeChannelCallback)) return E_INVALIDARG;
        HRESULT hr;
        { tt::AppCall app; hr = channel->customCbs.closeChannelCallback(channel->customInstance, asyncContext, error); }
        channel->state = WS_CHANNEL_STATE_CLOSED;
        return hr;
    }
    tt::UnwindUndo bag_u((void *)nullptr, ws_retire_close_bag_unwind, /*at_end=*/true);
    ChannelCloseBag *bags = nullptr;
    {
        tt::SysvScopedLock l(channel->lock);
        channel_wake_locked(channel);
        channel_wait_idle_locked(channel);
        channel_detach_socket_locked(channel, bags, bag_u);
        channel->state = WS_CHANNEL_STATE_CLOSED;
    }
    channel_finish_close_list(bags, bag_u);
    return S_OK;
}

HRESULT WINAPI WsCloseChannel(WS_CHANNEL *channel, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    ws_drain_retired();
    return ws_close_channel_nodrain(channel, asyncContext, error);
}

/* test hook (test_ws_rows_1440.exe shutdown): time for another thread to send before the end record */
static int g_ws_test_shutdown_ms = -1;
static WINAPI __attribute__((noinline, cold)) void ws_test_shutdown_pause_slow() {
    int ms = __atomic_load_n(&g_ws_test_shutdown_ms, __ATOMIC_RELAXED);
    if (ms < 0) {
        const char *h = getenv("TITANIA_TEST_HOOKS"), *v = getenv("TITANIA_TEST_WS_SHUTDOWN_MS");
        ms = (h && h[0] == '1' && v) ? atoi(v) : 0;
        if (ms < 0) ms = 0;
        __atomic_store_n(&g_ws_test_shutdown_ms, ms, __ATOMIC_RELAXED);
    }
    if (ms > 0) usleep(ms * 1000);
}
static inline void ws_test_shutdown_pause() {
    int ms = __atomic_load_n(&g_ws_test_shutdown_ms, __ATOMIC_RELAXED);
    if (__builtin_expect(ms != 0, 0)) ws_test_shutdown_pause_slow();
}

HRESULT WINAPI WsShutdownSessionChannel(WS_CHANNEL *channel, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!channel) return E_INVALIDARG;
    ChannelRef cref(channel);
    if (!cref) return E_INVALIDARG;
    if (channel->state == WS_CHANNEL_STATE_FAULTED) return WS_E_OBJECT_FAULTED;
    if (channel->state != WS_CHANNEL_STATE_OPEN) return WS_E_INVALID_OPERATION;
    if (!is_session_channel_type(channel->type) || channel->isSessionShutDown) return WS_E_INVALID_OPERATION;
    if (channel->isCustom && channel->customCbs.shutdownSessionChannelCallback && channel->customInstance) {
        if (!tt_code_callable((const void *)channel->customCbs.shutdownSessionChannelCallback)) return E_INVALIDARG;
        HRESULT hr;
        { tt::AppCall app; hr = channel->customCbs.shutdownSessionChannelCallback(channel->customInstance, asyncContext, error); }
        if (SUCCEEDED(hr)) channel->isSessionShutDown = TRUE;
        return hr;
    }
    ChannelIoScope io;
    if (!io) return E_OUTOFMEMORY;
    if (SUCCEEDED(io->claim(channel, ChannelCall::WRITE, ChannelCall::SHUT, nullptr, ws_deadline_ns(5000)))) {
        if (io->active) cref.release();
        ws_test_shutdown_pause();
        if ((channel->binding == WS_TCP_CHANNEL_BINDING || channel->binding == WS_NAMEDPIPE_CHANNEL_BINDING) && io->connected) {
            WsNmfIo nio{ channel->sockFd, channel->tls, channel->pipeHandle, channel->pipeReadEv,
                         channel->pipeWriteEv, channel->pipeWakeEvent, channel->sspi };
            BYTE endRec = 0x07; /* MC-NMF EndRecord */
            nmf_io_write_all(nio, &endRec, 1, ws_deadline_ns(5000));
            if (channel->sockFd >= 0) shutdown(channel->sockFd, SHUT_WR);
        }
    }
    channel->isSessionShutDown = TRUE;
    return S_OK;
}

static HRESULT setup_writer_for_channel(WS_CHANNEL *ch, WS_XML_WRITER *writer, WS_ERROR *error) {
    WS_XML_WRITER_BUFFER_OUTPUT out{ { WS_XML_WRITER_OUTPUT_TYPE_BUFFER } };
    if (ch->encoding == WS_ENCODING_XML_BINARY_1 || ch->encoding == WS_ENCODING_XML_BINARY_SESSION_1) {
        WS_XML_WRITER_BINARY_ENCODING bin{};
        bin.encoding.encodingType = WS_XML_WRITER_ENCODING_TYPE_BINARY;
        bin.staticDictionary = get_static_dictionary();
        return WsSetOutput(writer, &bin.encoding, &out.output, nullptr, 0, error);
    }
    if (ch->encoding == WS_ENCODING_RAW) {
        WS_XML_WRITER_ENCODING raw{ WS_XML_WRITER_ENCODING_TYPE_RAW };
        return WsSetOutput(writer, &raw, &out.output, nullptr, 0, error);
    }
    WS_XML_WRITER_TEXT_ENCODING txt{};
    txt.encoding.encodingType = WS_XML_WRITER_ENCODING_TYPE_TEXT;
    txt.charSet = (ch->encoding == WS_ENCODING_XML_UTF16LE) ? WS_CHARSET_UTF16LE :
                  (ch->encoding == WS_ENCODING_XML_UTF16BE) ? WS_CHARSET_UTF16BE : WS_CHARSET_UTF8;
    return WsSetOutput(writer, &txt.encoding, &out.output, nullptr, 0, error);
}

static HRESULT setup_reader_for_channel(WS_CHANNEL *ch, WS_XML_READER *reader,
                                        const BYTE *data, ULONG len, WS_ERROR *error) {
    WS_XML_READER_BUFFER_INPUT in{ { WS_XML_READER_INPUT_TYPE_BUFFER }, (void *)data, len };
    if (ch->encoding == WS_ENCODING_XML_BINARY_1 || ch->encoding == WS_ENCODING_XML_BINARY_SESSION_1) {
        WS_XML_READER_BINARY_ENCODING bin{};
        bin.encoding.encodingType = WS_XML_READER_ENCODING_TYPE_BINARY;
        bin.staticDictionary = get_static_dictionary();
        if (ch->encoding == WS_ENCODING_XML_BINARY_SESSION_1 && ch->sessionDict.stringCount > 0)
            bin.dynamicDictionary = &ch->sessionDict;
        return WsSetInput(reader, &bin.encoding, &in.input, nullptr, 0, error);
    }
    if (ch->encoding == WS_ENCODING_RAW) {
        WS_XML_READER_ENCODING raw{ WS_XML_READER_ENCODING_TYPE_RAW };
        return WsSetInput(reader, &raw, &in.input, nullptr, 0, error);
    }
    WS_XML_READER_TEXT_ENCODING txt{};
    txt.encoding.encodingType = WS_XML_READER_ENCODING_TYPE_TEXT;
    txt.charSet = WS_CHARSET_AUTO;
    return WsSetInput(reader, &txt.encoding, &in.input, nullptr, 0, error);
}

/* the callbacks of a custom channel do the whole work, and nothing here is claimed */
static bool channel_is_foreign(const WS_CHANNEL *ch, const void *callback) {
    return ch->isCustom && callback && ch->customInstance;
}

/* In the call that has claimed channel and message */
static HRESULT write_message_start(WS_CHANNEL *channel, WS_MESSAGE *message, WS_ERROR *error) {
    if (message->state != WS_MESSAGE_STATE_INITIALIZED) return WS_E_INVALID_OPERATION;
    HRESULT hr = S_OK;
    if (!message->ownedWriter) {
        hr = WsCreateWriter(nullptr, 0, &message->ownedWriter, error);
        if (FAILED(hr)) return hr;
    }
    hr = setup_writer_for_channel(channel, message->ownedWriter, error);
    if (SUCCEEDED(hr)) hr = WsWriteEnvelopeStart(message, message->ownedWriter, nullptr, nullptr, error);
    if (SUCCEEDED(hr)) message->startedOn = channel;
    return hr;
}

HRESULT WINAPI WsWriteMessageStart(WS_CHANNEL *channel, WS_MESSAGE *message,
                                   const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!channel) return E_INVALIDARG;
    ChannelRef cref(channel);
    if (!cref || !valid_message(message)) return E_INVALIDARG;
    if (channel_is_foreign(channel, (const void *)channel->customCbs.writeMessageStartCallback)) {
        if (channel->state == WS_CHANNEL_STATE_FAULTED) return WS_E_OBJECT_FAULTED;
        if (channel->state != WS_CHANNEL_STATE_OPEN) return WS_E_INVALID_OPERATION;
        if (!tt_code_callable((const void *)channel->customCbs.writeMessageStartCallback)) return E_INVALIDARG;
        tt::AppCall app;
        return channel->customCbs.writeMessageStartCallback(channel->customInstance, message, asyncContext, error);
    }
    ChannelIoScope call;
    if (!call) return E_OUTOFMEMORY;
    HRESULT hr = call->claim(channel, ChannelCall::WRITE, ChannelCall::START, message);
    if (call->active) cref.release();
    if (SUCCEEDED(hr)) hr = write_message_start(channel, message, error);
    call->keep = SUCCEEDED(hr);
    return hr;
}

static HRESULT channel_http_read_message(WS_CHANNEL *ch, WS_MESSAGE *msg, bool isResponse,
                                         bool *closeAfterOut, WS_ERROR *error) {
    tt::KeepErrno keep_errno;
    *closeAfterOut = isResponse;   /* until all of the answer is here: one that comes late must not become the answer of the next request */
    int timeout = ch->enableTimeouts ? ws_clamp_timeout(isResponse ? ch->recvRespTimeout : ch->recvTimeout) : -1;
    const int64_t deadline = ws_deadline_ns(timeout);
    auto read_some = [&](BYTE *dst, size_t maxLen) -> ssize_t {
        if (timeout > 0 && ws_mono_now_ns() >= deadline) return -2;
        return sock_read_some(ch->sockFd, ch->tls, dst, maxLen, deadline);
    };
    size_t maxMsg = channel_max_msg_bytes(ch);
    tt::TryBuf raw;
    if (!ch->recvRest.empty() && !raw.append(ch->recvRest.data(), ch->recvRest.size()))
        return E_OUTOFMEMORY;
    ch->recvRest.clear();
    BYTE buf[2048];
    size_t scanFrom = 0;
    auto find_hdr_end = [&]() -> size_t {
        if (raw.size() < 4 || scanFrom >= raw.size()) return std::string::npos;
        const void *hit = memmem(raw.data() + scanFrom, raw.size() - scanFrom, "\r\n\r\n", 4);
        return hit ? (size_t)((const char *)hit - raw.data()) : std::string::npos;
    };
    size_t hdrEnd = find_hdr_end();
    while (hdrEnd == std::string::npos) {
        if (raw.size()) *closeAfterOut = true;   /* given up inside a message: the next one cannot be found */
        ssize_t n = read_some(buf, sizeof(buf));
        if (n == -2) return WS_E_OPERATION_TIMED_OUT;
        if (n <= 0) return raw.size() == 0 ? WS_S_END : WS_E_ENDPOINT_DISCONNECTED;
        size_t prev = raw.size();
        if (!raw.append(buf, (size_t)n)) return E_OUTOFMEMORY;
        scanFrom = prev >= 3 ? prev - 3 : 0;
        hdrEnd = find_hdr_end();
    }

    *closeAfterOut = true;

    /* Parse headers directly over raw[0..hdrEnd) without copying the full header block */
    const char *hdrPtr = raw.data();
    const char *firstEnd = (const char *)memmem(hdrPtr, hdrEnd, "\r\n", 2);
    size_t firstLen = firstEnd ? (size_t)(firstEnd - hdrPtr) : hdrEnd;
    int statusCode = 200;
    if (isResponse) {
        const char *sp = (const char *)memchr(hdrPtr, ' ', firstLen);
        if (sp && (size_t)(sp - hdrPtr) + 1 < firstLen) {
            char scBuf[16] = {};
            size_t scLen = std::min<size_t>(firstLen - (size_t)(sp - hdrPtr) - 1, sizeof(scBuf) - 1);
            memcpy(scBuf, sp + 1, scLen);
            statusCode = atoi(scBuf);
        }
    }

    bool hasContentLength = false;
    uint64_t contentLength = 0;
    bool chunked = false;
    bool connClose = false;
    size_t pos = firstEnd ? firstLen + 2 : hdrEnd;
    while (pos < hdrEnd) {
        const char *nl = (const char *)memmem(hdrPtr + pos, hdrEnd - pos, "\r\n", 2);
        size_t lineLen = nl ? (size_t)(nl - (hdrPtr + pos)) : (hdrEnd - pos);
        const char *linePtr = hdrPtr + pos;
        const char *colon = (const char *)memchr(linePtr, ':', lineLen);
        if (colon) {
            size_t klen = (size_t)(colon - linePtr);
            const char *vp = colon + 1;
            size_t vlen = lineLen - klen - 1;
            while (vlen && (*vp == ' ' || *vp == '\t')) { vp++; vlen--; }
            std::string k(linePtr, klen);
            std::string v(vp, vlen);
            msg->mappedHeaders.push_back({ k, v });
            if (klen == 14 && strncasecmp(linePtr, "Content-Length", 14) == 0) {
                size_t tvlen = vlen;
                while (tvlen && (vp[tvlen - 1] == ' ' || vp[tvlen - 1] == '\t')) tvlen--;
                if (!tvlen || tvlen > 32 || vp[0] < '0' || vp[0] > '9') return WS_E_INVALID_FORMAT;
                char clBuf[36] = {};
                memcpy(clBuf, vp, tvlen);
                errno = 0;
                char *ep = nullptr;
                unsigned long long parsed = strtoull(clBuf, &ep, 10);
                if (errno != 0 || !ep || *ep != '\0') return WS_E_INVALID_FORMAT;
                hasContentLength = true;
                contentLength = (uint64_t)parsed;
            } else if (klen == 17 && strncasecmp(linePtr, "Transfer-Encoding", 17) == 0 && strcasestr(v.c_str(), "chunked")) {
                chunked = true;
            } else if (klen == 10 && strncasecmp(linePtr, "Connection", 10) == 0 && strcasestr(v.c_str(), "close")) {
                connClose = true;
            } else if (klen == 10 && strncasecmp(linePtr, "SOAPAction", 10) == 0) {
                const char *ap = vp;
                size_t alen = vlen;
                if (alen >= 2 && ap[0] == '"' && ap[alen - 1] == '"') { ap++; alen -= 2; }
                msg->transportAction.assign(ap, alen);
            }
        }
        if (!nl) break;
        pos += lineLen + 2;
    }
    raw.drop_front(hdrEnd + 4);

    if (isResponse && (statusCode == 204 || statusCode == 304)) {
        ch->recvPayload = tt::TryBuf();
        if (raw.size()) ch->recvRest.assign(raw.data(), raw.size());
    } else if (chunked) {
        tt::TryBuf bodyBuf = std::move(raw);
        tt::TryBuf decoded;
        bool trailers = false;   /* after the last chunk: header lines up to an empty one */
        size_t bodyPos = 0;
        size_t lineScan = 0;
        auto find_crlf = [&]() -> size_t {
            if (lineScan < bodyPos) lineScan = bodyPos;
            if (lineScan >= bodyBuf.size()) return std::string::npos;
            const void *hit = memmem(bodyBuf.data() + lineScan, bodyBuf.size() - lineScan, "\r\n", 2);
            return hit ? (size_t)((const char *)hit - bodyBuf.data()) : std::string::npos;
        };
        auto compact_body = [&]() {
            if (bodyPos == bodyBuf.size()) { bodyBuf = tt::TryBuf(); bodyPos = 0; lineScan = 0; }
            else if (bodyPos >= 65536u && bodyPos >= bodyBuf.size() / 2) {
                bodyBuf.drop_front(bodyPos);
                lineScan = lineScan > bodyPos ? lineScan - bodyPos : 0;
                bodyPos = 0;
            }
        };
        while (true) {
            lineScan = bodyPos;
            size_t crlf = find_crlf();
            while (crlf == std::string::npos) {
                compact_body();
                size_t prevSz = bodyBuf.size();
                ssize_t n = read_some(buf, sizeof(buf));
                if (n == -2) return WS_E_OPERATION_TIMED_OUT;
                if (n <= 0) return WS_E_ENDPOINT_DISCONNECTED;
                if (!bodyBuf.append(buf, (size_t)n)) return E_OUTOFMEMORY;
                lineScan = prevSz > bodyPos ? prevSz - 1u : bodyPos;
                crlf = find_crlf();
            }
            size_t lineLen = crlf - bodyPos;
            if (trailers) {
                bodyPos = crlf + 2;
                if (lineLen == 0) break;
                continue;
            }
            if (lineLen == 0) return WS_E_INVALID_FORMAT;
            const char *lp = bodyBuf.data() + bodyPos;
            const char *semi = (const char *)memchr(lp, ';', lineLen);
            size_t szLen = semi ? (size_t)(semi - lp) : lineLen;
            while (szLen && (*lp == ' ' || *lp == '\t')) { ++lp; --szLen; }
            while (szLen && (lp[szLen - 1] == ' ' || lp[szLen - 1] == '\t')) --szLen;
            if (szLen == 0 || !isxdigit((unsigned char)lp[0])) return WS_E_INVALID_FORMAT;
            unsigned long long parsedLen = 0;
            for (size_t i = 0; i < szLen; ++i) {
                unsigned char c = (unsigned char)lp[i];
                unsigned digit;
                if (c >= '0' && c <= '9') digit = (unsigned)(c - '0');
                else if (c >= 'a' && c <= 'f') digit = (unsigned)(c - 'a' + 10);
                else if (c >= 'A' && c <= 'F') digit = (unsigned)(c - 'A' + 10);
                else return WS_E_INVALID_FORMAT;
                if (parsedLen > (ULLONG_MAX - digit) / 16u) return WS_E_INVALID_FORMAT;
                parsedLen = parsedLen * 16u + digit;
            }
            bodyPos = crlf + 2;
            if (parsedLen == 0) { trailers = true; continue; }
            if (parsedLen > (unsigned long long)maxMsg) return WS_E_QUOTA_EXCEEDED;
            size_t chunkLen = (size_t)parsedLen;
            size_t newDecodedSz = 0;
            if (!tt::checked_add(decoded.size(), chunkLen, &newDecodedSz) || newDecodedSz > maxMsg)
                return WS_E_QUOTA_EXCEEDED;
            size_t needBytes = 0;
            if (!tt::checked_add(chunkLen, (size_t)2, &needBytes))
                return WS_E_QUOTA_EXCEEDED;
            while (bodyBuf.size() - bodyPos < needBytes) {
                compact_body();
                ssize_t n = read_some(buf, sizeof(buf));
                if (n == -2) return WS_E_OPERATION_TIMED_OUT;
                if (n <= 0) return WS_E_ENDPOINT_DISCONNECTED;
                if (!bodyBuf.append(buf, (size_t)n)) return E_OUTOFMEMORY;
            }
            if (bodyBuf.data()[bodyPos + chunkLen] != '\r' || bodyBuf.data()[bodyPos + chunkLen + 1] != '\n')
                return WS_E_INVALID_FORMAT;
            if (!decoded.append(bodyBuf.data() + bodyPos, chunkLen)) return E_OUTOFMEMORY;
            bodyPos += needBytes;
        }
        ch->recvPayload.swap(decoded);
        if (bodyPos < bodyBuf.size()) ch->recvRest.assign(bodyBuf.data() + bodyPos, bodyBuf.size() - bodyPos);
    } else if (hasContentLength) {
        if (contentLength > (uint64_t)maxMsg)
            return WS_E_QUOTA_EXCEEDED;
        size_t need = (size_t)contentLength;
        tt::TryBuf bodyBuf = std::move(raw);
        while (bodyBuf.size() < need) {
            size_t rem = need - bodyBuf.size();
            size_t toRead = std::min(rem, sizeof(buf));
            ssize_t n = read_some(buf, toRead);
            if (n == -2) return WS_E_OPERATION_TIMED_OUT;
            if (n <= 0) return WS_E_ENDPOINT_DISCONNECTED;
            if (!bodyBuf.append(buf, (size_t)n)) return E_OUTOFMEMORY;
        }
        if (bodyBuf.size() > need) {
            ch->recvRest.assign(bodyBuf.data() + need, bodyBuf.size() - need);
            ch->recvPayload = tt::TryBuf();
            if (need && !ch->recvPayload.append(bodyBuf.data(), need)) return E_OUTOFMEMORY;
        } else {
            ch->recvPayload.swap(bodyBuf);
        }
    } else {
        /* Read until EOF */
        connClose = true;
        if (raw.size() > maxMsg) return WS_E_QUOTA_EXCEEDED;
        tt::TryBuf bodyBuf = std::move(raw);
        while (true) {
            ssize_t n = read_some(buf, sizeof(buf));
            if (n == -2) return WS_E_OPERATION_TIMED_OUT;
            if (n <= 0) break;
            size_t nextSz = 0;
            if (!tt::checked_add(bodyBuf.size(), (size_t)n, &nextSz) || nextSz > maxMsg)
                return WS_E_QUOTA_EXCEEDED;
            if (!bodyBuf.append(buf, (size_t)n)) return E_OUTOFMEMORY;
        }
        ch->recvPayload.swap(bodyBuf);
    }

    *closeAfterOut = connClose && isResponse;
    if (isResponse && statusCode == 404) return WS_E_ENDPOINT_NOT_FOUND;
    if (isResponse && statusCode == 401) {
        /* Parsed via quote-aware multi-scheme WWW-Authenticate scanner below */
        auto is_scheme_name = [](const std::string &t) -> ULONG {
            if (strcasecmp(t.c_str(), "Basic") == 0) return 2u;
            if (strcasecmp(t.c_str(), "Digest") == 0) return 4u;
            if (strcasecmp(t.c_str(), "NTLM") == 0) return 8u;
            if (strcasecmp(t.c_str(), "Negotiate") == 0) return 16u;
            return 0u;
        };
        ULONG offered = 0;
        for (const auto &mh : msg->mappedHeaders) {
            if (strcasecmp(mh.name.c_str(), "WWW-Authenticate") != 0) continue;
            const std::string &v = mh.value;
            bool inQ = false;
            size_t p = 0;
            while (p < v.size()) {
                while (p < v.size() && (v[p] == ' ' || v[p] == '\t' || v[p] == ',')) ++p;
                size_t s = p;
                while (p < v.size() && v[p] != ' ' && v[p] != '\t' && v[p] != ',' && v[p] != '=' && v[p] != '"') ++p;
                if (p > s && (p == v.size() || v[p] != '='))
                    offered |= is_scheme_name(v.substr(s, p - s));
                while (p < v.size()) {
                    if (v[p] == '\\' && inQ && p + 1 < v.size()) { p += 2; continue; }
                    if (v[p] == '"') inQ = !inQ;
                    else if (v[p] == ',' && !inQ) { ++p; break; }
                    ++p;
                }
            }
        }
        if (offered & 16u) return WS_E_SERVER_REQUIRES_NEGOTIATE_AUTH;
        if (offered & 8u)  return WS_E_SERVER_REQUIRES_NTLM_AUTH;
        if (offered & 4u)  return WS_E_SERVER_REQUIRES_DIGEST_AUTH;
        return WS_E_SERVER_REQUIRES_BASIC_AUTH;
    }
    if (isResponse && statusCode == 403) return WS_E_ENDPOINT_ACCESS_DENIED;
    if (isResponse && statusCode == 503) return WS_E_ENDPOINT_NOT_AVAILABLE;
    if (isResponse && statusCode >= 400 && statusCode != 500) return WS_E_ENDPOINT_FAILURE;
    return S_OK;
}

/* WS-36: check if a kept HTTP connection has already been closed by the peer (FIN / close_notify / error) */
static bool http_kept_conn_dead(WS_CHANNEL *ch) {
    tt::KeepErrno keep_errno;
    if (ch->sockFd < 0) return true;
    if (!ch->recvRest.empty()) return false;
    struct pollfd pfd{};
    pfd.fd = ch->sockFd;
    pfd.events = POLLIN | POLLHUP | POLLERR | POLLRDHUP;
    int rc = poll(&pfd, 1, 0);
    if (rc <= 0) return false;
    if (pfd.revents & (POLLERR | POLLHUP | POLLRDHUP)) {
        if (!ch->tls) {
            char b = 0;
            ssize_t r;
            do { r = recv(ch->sockFd, &b, 1, MSG_PEEK | MSG_DONTWAIT); } while (r < 0 && errno == EINTR);
            return r <= 0;
        }
    }
    if (ch->tls) {
        tt::SysvScopedLock l(ch->tls->lock);
        char b = 0;
        for (;;) {
            ERR_clear_error();
            errno = 0;
            int n = SSL_peek(ch->tls->ssl, &b, 1);
            if (n > 0) return false;
            int saved_errno = errno;
            int err = SSL_get_error(ch->tls->ssl, n);
            ERR_clear_error();
            if (err == SSL_ERROR_SYSCALL && n < 0 && saved_errno == EINTR) continue;
            return err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE;
        }
    }
    char b = 0;
    ssize_t r;
    do { r = recv(ch->sockFd, &b, 1, MSG_PEEK | MSG_DONTWAIT); } while (r < 0 && errno == EINTR);
    return r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK);
}

static bool http_has_ctl(const std::string &s) {
    for (unsigned char c : s)
        if (c == '\r' || c == '\n' || c == '\0') return true;
    return false;
}

static bool http_digest_val_safe(const std::string &s) {
    for (unsigned char c : s)
        if (c < 0x20 || c == 0x7F || c == '"' || c == '\\') return false;
    return true;
}

static bool http_is_framing_header(const std::string &name) {
    return tt_ascii_ieq(name, "Content-Length") ||
           tt_ascii_ieq(name, "Transfer-Encoding") ||
           tt_ascii_ieq(name, "Connection");
}

static bool http_send_post_raw(WS_CHANNEL *channel, const std::string &action,
                               const std::vector<MappedHeaderEntry> &mappedHdrs,
                               const BYTE *payload, ULONG payloadLen,
                               const std::string &authHeader, int64_t deadline) {
    if (!authHeader.empty() && http_has_ctl(authHeader)) return false;
    std::string req;
    if (!authHeader.empty())
        req.reserve(512 + channel->path.size() + channel->host.size() + action.size() + authHeader.size());
    req = "POST " + channel->path + " HTTP/1.1\r\n";
    req += "Host: " + channel->host;
    if ((channel->scheme == WS_URL_HTTP_SCHEME_TYPE && channel->port != 80) ||
        (channel->scheme == WS_URL_HTTPS_SCHEME_TYPE && channel->port != 443)) {
        char pbuf[16]; snprintf(pbuf, sizeof(pbuf), ":%u", (unsigned)channel->port);
        req += pbuf;
    }
    req += "\r\nContent-Type: ";
    req += http_content_type_for(channel->envelopeVersion, channel->encoding);
    req += "\r\n";
    if (!action.empty())
        req += "SOAPAction: \"" + action + "\"\r\n";
    if (!authHeader.empty())
        req += "Authorization: " + authHeader + "\r\n";
    for (const auto &mh : mappedHdrs) {
        if (http_is_framing_header(mh.name)) continue;
        req += mh.name + ": " + mh.value + "\r\n";
    }
    char clbuf[64];
    snprintf(clbuf, sizeof(clbuf), "Content-Length: %u\r\nConnection: keep-alive\r\n\r\n", (unsigned)payloadLen);
    req += clbuf;
    bool ok = sock_write_all(channel->sockFd, channel->tls, (const BYTE *)req.data(), req.size(), deadline) &&
              (payloadLen == 0 || sock_write_all(channel->sockFd, channel->tls, payload, payloadLen, deadline));
    if (!authHeader.empty()) tt_wipe(req);
    return ok;
}

static std::string http_basic_auth_header(const ChannelSecurity::HttpAuthCred &cred) {
    std::string user = utf16_to_utf8((const WCHAR *)cred.user.data(), (ULONG)cred.user.size());
    std::string pass = utf16_to_utf8((const WCHAR *)cred.pass.data(), (ULONG)cred.pass.size());
    tt_wipe_on_exit<std::string> wipePass{ pass };
    std::string dom = utf16_to_utf8((const WCHAR *)cred.domain.data(), (ULONG)cred.domain.size());
    std::string raw;
    raw.reserve(dom.size() + user.size() + pass.size() + 2);
    if (!dom.empty()) { raw += dom; raw += '\\'; }
    raw += user; raw += ':'; raw += pass;
    tt_wipe_on_exit<std::string> wipeRaw{ raw };
    std::string b64 = tt_base64_encode((const uint8_t *)raw.data(), raw.size());
    tt_wipe_on_exit<std::string> wipeB64{ b64 };
    std::string out;
    out.reserve(6 + b64.size());
    out = "Basic ";
    out += b64;
    return out;
}

static std::string http_md5_hex(const std::string &s) {
    unsigned char d[16];
    unsigned int dl = 0;
    if (!EVP_Digest(s.data(), s.size(), d, &dl, EVP_md5(), nullptr) || dl != 16) return {};
    static const char H[] = "0123456789abcdef";
    std::string out(32, '0');
    for (int i = 0; i < 16; ++i) { out[i * 2] = H[d[i] >> 4]; out[i * 2 + 1] = H[d[i] & 0xF]; }
    explicit_bzero(d, sizeof(d));
    return out;
}

static std::string http_digest_param(const std::string &hdr, const char *key) {
    size_t klen = strlen(key);
    bool inQ = false;
    for (size_t i = 0; i + klen + 1 < hdr.size(); ++i) {
        if (hdr[i] == '\\' && inQ && i + 1 < hdr.size()) { ++i; continue; }
        if (hdr[i] == '"') { inQ = !inQ; continue; }
        if (inQ) continue;
        if ((i == 0 || hdr[i - 1] == ' ' || hdr[i - 1] == ',' || hdr[i - 1] == '\t') &&
            strncasecmp(hdr.c_str() + i, key, klen) == 0 && hdr[i + klen] == '=') {
            size_t v = i + klen + 1;
            if (v < hdr.size() && hdr[v] == '"') {
                size_t e = hdr.find('"', v + 1);
                return e == std::string::npos ? hdr.substr(v + 1) : hdr.substr(v + 1, e - v - 1);
            }
            size_t e = hdr.find_first_of(", \t", v);
            return e == std::string::npos ? hdr.substr(v) : hdr.substr(v, e - v);
        }
    }
    return {};
}

static std::string http_digest_auth_header(const ChannelSecurity::HttpAuthCred &cred, const std::string &chal,
                                           const std::string &uri) {
    std::string realm = http_digest_param(chal, "realm");
    std::string nonce = http_digest_param(chal, "nonce");
    std::string qop = http_digest_param(chal, "qop");
    std::string opaque = http_digest_param(chal, "opaque");
    if (nonce.empty() || !http_digest_val_safe(realm) || !http_digest_val_safe(nonce) ||
        !http_digest_val_safe(opaque) || !http_digest_val_safe(uri))
        return {};
    std::string user = utf16_to_utf8((const WCHAR *)cred.user.data(), (ULONG)cred.user.size());
    std::string pass = utf16_to_utf8((const WCHAR *)cred.pass.data(), (ULONG)cred.pass.size());
    tt_wipe_on_exit<std::string> wipePass{ pass };
    if (!http_digest_val_safe(user)) return {};
    std::string ha1In;
    ha1In.reserve(user.size() + realm.size() + pass.size() + 2);
    ha1In += user; ha1In += ':'; ha1In += realm; ha1In += ':'; ha1In += pass;
    tt_wipe_on_exit<std::string> wipeHa1In{ ha1In };
    std::string ha1 = http_md5_hex(ha1In);
    tt_wipe_on_exit<std::string> wipeHa1{ ha1 };
    if (ha1.empty()) return {};
    std::string ha2 = http_md5_hex("POST:" + uri);
    std::string resp, extra;
    if (qop.find("auth") != std::string::npos) {
        uint8_t rnd[8];
        if (!tt_getrandom_full(rnd, sizeof(rnd), 0)) return {};
        static const char H[] = "0123456789abcdef";
        std::string cnonce(16, '0');
        for (int i = 0; i < 8; ++i) { cnonce[i * 2] = H[rnd[i] >> 4]; cnonce[i * 2 + 1] = H[rnd[i] & 0xF]; }
        explicit_bzero(rnd, sizeof(rnd));
        const std::string nc = "00000001";
        std::string respIn;
        respIn.reserve(ha1.size() + nonce.size() + nc.size() + cnonce.size() + ha2.size() + 10);
        respIn += ha1; respIn += ':'; respIn += nonce; respIn += ':'; respIn += nc;
        respIn += ':'; respIn += cnonce; respIn += ":auth:"; respIn += ha2;
        tt_wipe_on_exit<std::string> wipeRespIn{ respIn };
        resp = http_md5_hex(respIn);
        extra = ", qop=auth, nc=" + nc + ", cnonce=\"" + cnonce + "\"";
    } else {
        std::string respIn;
        respIn.reserve(ha1.size() + nonce.size() + ha2.size() + 2);
        respIn += ha1; respIn += ':'; respIn += nonce; respIn += ':'; respIn += ha2;
        tt_wipe_on_exit<std::string> wipeRespIn{ respIn };
        resp = http_md5_hex(respIn);
    }
    if (resp.empty()) return {};
    std::string out = "Digest username=\"" + user + "\", realm=\"" + realm + "\", nonce=\"" + nonce +
                      "\", uri=\"" + uri + "\", response=\"" + resp + "\"" + extra;
    if (!opaque.empty()) out += ", opaque=\"" + opaque + "\"";
    return out;
}

struct HttpWwwAuthSet {
    bool hasBasic = false, hasDigest = false, hasNtlm = false, hasNego = false;
    std::string basicChal, digestChal, ntlmTok, negoTok;
};

static void parse_www_authenticate_headers(const std::vector<MappedHeaderEntry> &hdrs, HttpWwwAuthSet &out) {
    auto scheme_id = [](const std::string &t) -> int {
        if (strcasecmp(t.c_str(), "Negotiate") == 0) return 16;
        if (strcasecmp(t.c_str(), "NTLM") == 0) return 8;
        if (strcasecmp(t.c_str(), "Digest") == 0) return 4;
        if (strcasecmp(t.c_str(), "Basic") == 0) return 2;
        return 0;
    };
    auto trim = [](std::string s) -> std::string {
        size_t a = 0, b = s.size();
        while (a < b && (s[a] == ' ' || s[a] == '\t')) ++a;
        while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t')) --b;
        return s.substr(a, b - a);
    };
    for (const auto &mh : hdrs) {
        if (strcasecmp(mh.name.c_str(), "WWW-Authenticate") != 0) continue;
        const std::string &v = mh.value;
        /* Split single or multi-scheme WWW-Authenticate header into individual challenges */
        std::vector<std::pair<int, size_t>> starts;
        bool inQ = false;
        size_t p = 0;
        while (p < v.size()) {
            while (p < v.size() && (v[p] == ' ' || v[p] == '\t' || v[p] == ',')) ++p;
            size_t s = p;
            while (p < v.size() && v[p] != ' ' && v[p] != '\t' && v[p] != ',' && v[p] != '=' && v[p] != '"') ++p;
            if (p > s && (p == v.size() || v[p] != '=')) {
                int sid = scheme_id(v.substr(s, p - s));
                if (sid) starts.push_back({ sid, s });
            }
            while (p < v.size()) {
                if (v[p] == '\\' && inQ && p + 1 < v.size()) { p += 2; continue; }
                if (v[p] == '"') inQ = !inQ;
                else if (v[p] == ',' && !inQ) { ++p; break; }
                ++p;
            }
        }
        for (size_t idx = 0; idx < starts.size(); ++idx) {
            int sid = starts[idx].first;
            size_t beg = starts[idx].second;
            size_t end = (idx + 1 < starts.size()) ? starts[idx + 1].second : v.size();
            while (end > beg && (v[end - 1] == ',' || v[end - 1] == ' ' || v[end - 1] == '\t')) --end;
            std::string seg = trim(v.substr(beg, end - beg));
            if (sid == 16) {
                out.hasNego = true;
                if (seg.size() > 10) out.negoTok = trim(seg.substr(10));
            } else if (sid == 8) {
                out.hasNtlm = true;
                if (seg.size() > 5) out.ntlmTok = trim(seg.substr(5));
            } else if (sid == 4) {
                out.hasDigest = true;
                out.digestChal = std::move(seg);
            } else if (sid == 2) {
                out.hasBasic = true;
                out.basicChal = std::move(seg);
            }
        }
    }
}

/* CLR-22 + WS-36: read HTTP response with idle-close retry and HTTP header auth challenge-response */
static HRESULT channel_http_read_with_auth_and_retry(WS_CHANNEL *ch, WS_MESSAGE *msg, bool *overOut, WS_ERROR *error,
                                                     ChannelCall *callerIo = nullptr) {
    *overOut = true;
    struct WritePin {
        WS_CHANNEL *ch;
        bool held = false;
        tt::UnwindUndo undo;
        static void unwind_release(void *p) {
            if (!p) return;
            WS_CHANNEL *c = (WS_CHANNEL *)p;
            tt::PlainLock l(c->lock);
            c->onWire[ChannelCall::WRITE] = false;
            pthread_cond_broadcast(&c->cond);
        }
        __attribute__((always_inline)) explicit WritePin(WS_CHANNEL *c)
            : ch(c), undo((void *)nullptr, unwind_release, /*at_end=*/true) {}
        bool acquire() {
            tt::SysvScopedLock l(ch->lock);
            if (ch->aborted || ch->closeWhenIdle || ch->state != WS_CHANNEL_STATE_OPEN ||
                ch->onWire[ChannelCall::WRITE] || ch->sockFd < 0)
                return false;
            ch->onWire[ChannelCall::WRITE] = true;
            undo.held(ch);
            held = true;
            return true;
        }
        void release() {
            if (!std::exchange(held, false)) return;
            tt::SysvScopedLock l(ch->lock);
            undo.end();
            ch->onWire[ChannelCall::WRITE] = false;
            pthread_cond_broadcast(&ch->cond);
        }
        __attribute__((always_inline)) ~WritePin() { release(); }
        WritePin(const WritePin &) = delete;
        WritePin &operator=(const WritePin &) = delete;
    };
    auto reconnect_locked_safe = [&](bool checkWrite) -> HRESULT {
        tt::UnwindUndo bag_u((void *)nullptr, ws_retire_close_bag_unwind, /*at_end=*/true);
        ChannelCloseBag *bags = nullptr;
        HRESULT discHr = S_OK;
        {
            tt::SysvScopedLock l(ch->lock);
            if (ch->aborted || ch->closeWhenIdle || ch->state != WS_CHANNEL_STATE_OPEN ||
                (checkWrite && ch->onWire[ChannelCall::WRITE]))
                discHr = WS_E_ENDPOINT_DISCONNECTED;
            else
                channel_detach_socket_locked(ch, bags, bag_u);
        }
        channel_finish_close_list(bags, bag_u);
        if (FAILED(discHr)) return discHr;
        return channel_tcp_connect_and_preamble(ch, error, callerIo);
    };

    bool over = false;
    HRESULT hr = channel_http_read_message(ch, msg, true, &over, error);

    /* Snapshot retry request data under ch->lock so duplex writes cannot race with us */
    bool wasReused = false;
    bool basicAuth = false;
    tt::TryBuf savedPayload;
    std::string savedAction;
    std::vector<MappedHeaderEntry> savedHeaders;
    auto is_401_hr = [](HRESULT h) {
        return h == WS_E_SERVER_REQUIRES_BASIC_AUTH || h == WS_E_SERVER_REQUIRES_DIGEST_AUTH ||
               h == WS_E_SERVER_REQUIRES_NTLM_AUTH || h == WS_E_SERVER_REQUIRES_NEGOTIATE_AUTH;
    };
    {
        tt::SysvScopedLock l(ch->lock);
        wasReused = std::exchange(ch->lastHttpReused, false);
        basicAuth = ch->httpBasicAuthorized;
        if (wasReused || (is_401_hr(hr) && ch->security.serviceAuth.enabled)) {
            if (ch->lastHttpPayload.size() &&
                !savedPayload.append(ch->lastHttpPayload.data(), ch->lastHttpPayload.size()))
                return E_OUTOFMEMORY;
            if (!tt::try_str_reserve(savedAction, ch->lastHttpAction.size()) ||
                !ws_copy_mapped_headers(ch->lastHttpHeaders, savedHeaders))
                return E_OUTOFMEMORY;
            savedAction = ch->lastHttpAction;
        }
    }

    /* WS-36: if server closed an idle kept connection right as we sent, reconnect once and resend */
    if ((hr == WS_S_END || hr == WS_E_ENDPOINT_DISCONNECTED) && wasReused && msg->mappedHeaders.empty()) {
        HRESULT rhr = reconnect_locked_safe(true);
        if (SUCCEEDED(rhr)) {
            int timeout = ch->enableTimeouts ? ws_clamp_timeout(ch->sendTimeout) : -1;
            std::string auth;
            tt_wipe_on_exit<std::string> wipeAuth{ auth };
            if (basicAuth && ch->security.serviceAuth.enabled && (ch->security.serviceAuth.schemes & 2u))
                auth = http_basic_auth_header(ch->security.serviceAuth);
            WritePin wpin(ch);
            if (wpin.acquire() &&
                http_send_post_raw(ch, savedAction, savedHeaders,
                                   (const BYTE *)savedPayload.data(), (ULONG)savedPayload.size(),
                                   auth, ws_deadline_ns(timeout))) {
                wpin.release();
                msg->mappedHeaders.clear();
                ch->recvPayload = tt::TryBuf();
                hr = channel_http_read_message(ch, msg, true, &over, error);
            } else {
                over = true;
                hr = WS_E_ENDPOINT_DISCONNECTED;
            }
        }
    }

    /* CLR-22: 401 challenge-response (Negotiate, NTLM, Digest, Basic) */
    if (is_401_hr(hr) && ch->security.serviceAuth.enabled) {
        struct SecHandle_ { ULONG_PTR dwLower, dwUpper; };
        struct SecBuf_ { DWORD cbBuffer, BufferType; void *pvBuffer; };
        struct SecBufDesc_ { DWORD ulVersion, cBuffers; SecBuf_ *pBuffers; };
        struct AuthIdW_ { const WCHAR *User; DWORD UserLength; const WCHAR *Domain; DWORD DomainLength; const WCHAR *Password; DWORD PasswordLength; DWORD Flags; };
        auto acq = (LONG (WINAPI *)(const WCHAR *, const WCHAR *, ULONG, void *, void *, void *, void *, SecHandle_ *, int64_t *))
            WS_CACHED_BUILTIN("secur32", "AcquireCredentialsHandleW");
        auto isc = (LONG (WINAPI *)(SecHandle_ *, SecHandle_ *, const WCHAR *, ULONG, ULONG, ULONG, SecBufDesc_ *, ULONG, SecHandle_ *, SecBufDesc_ *, ULONG *, int64_t *))
            WS_CACHED_BUILTIN("secur32", "InitializeSecurityContextW");
        auto delCtx = (LONG (WINAPI *)(SecHandle_ *))WS_CACHED_BUILTIN("secur32", "DeleteSecurityContext");
        auto freeCred = (LONG (WINAPI *)(SecHandle_ *))WS_CACHED_BUILTIN("secur32", "FreeCredentialsHandle");

        SecHandle_ sspiCred{}, sspiCtx{};
        bool haveCred = false, haveCtx = false;
        struct SspiGuard {
            SecHandle_ *c, *x; bool *hc, *hx;
            LONG (WINAPI *dc)(SecHandle_ *); LONG (WINAPI *fc)(SecHandle_ *);
            ~SspiGuard() { if (*hx && dc) dc(x); if (*hc && fc) fc(c); }
        } sspiGuard{ &sspiCred, &sspiCtx, &haveCred, &haveCtx, delCtx, freeCred };

        const auto &cred = ch->security.serviceAuth;
        ULONG triedMask = 0;
        ULONG activeSspi = 0; /* 8=NTLM, 16=Negotiate */
        std::u16string targetSpn = u"HTTP/" + utf8_to_utf16(ch->host.data(), ch->host.size());

        for (int round = 0; round < 6 && is_401_hr(hr); ++round) {
            HttpWwwAuthSet chals;
            parse_www_authenticate_headers(msg->mappedHeaders, chals);

            ULONG pick = 0;
            if (activeSspi == 16u && chals.hasNego && !chals.negoTok.empty()) pick = 16u;
            else if (activeSspi == 8u && chals.hasNtlm && !chals.ntlmTok.empty()) pick = 8u;
            else if (!activeSspi) {
                if (chals.hasNego && (cred.schemes & 16u) && !(triedMask & 16u)) pick = 16u;
                else if (chals.hasNtlm && (cred.schemes & 8u) && !(triedMask & 8u)) pick = 8u;
                else if (chals.hasDigest && (cred.schemes & 4u) && !(triedMask & 4u)) pick = 4u;
                else if (chals.hasBasic && (cred.schemes & 2u) && !(triedMask & 2u)) pick = 2u;
            }
            if (!pick) break;

            std::string authHdr;
            tt_wipe_on_exit<std::string> wipeAuthHdr{ authHdr };
            if (pick == 2u) {
                triedMask |= 2u;
                if (cred.defaultCred) break;
                authHdr = http_basic_auth_header(cred);
            } else if (pick == 4u) {
                triedMask |= 4u;
                if (cred.defaultCred) break;
                authHdr = http_digest_auth_header(cred, chals.digestChal, ch->path);
            } else if ((pick == 8u || pick == 16u) && acq && isc) {
                const char16_t *pkg = (pick == 16u) ? u"Negotiate" : u"NTLM";
                const char *prefix = (pick == 16u) ? "Negotiate " : "NTLM ";
                if (!haveCred) {
                    AuthIdW_ aid{};
                    void *authPtr = nullptr;
                    if (!cred.defaultCred && !cred.user.empty()) {
                        aid.User = (const WCHAR *)cred.user.c_str();
                        aid.UserLength = (DWORD)cred.user.size();
                        aid.Domain = (const WCHAR *)cred.domain.c_str();
                        aid.DomainLength = (DWORD)cred.domain.size();
                        aid.Password = (const WCHAR *)cred.pass.c_str();
                        aid.PasswordLength = (DWORD)cred.pass.size();
                        aid.Flags = 2 /* SEC_WINNT_AUTH_IDENTITY_UNICODE */;
                        authPtr = &aid;
                    }
                    int64_t exp = 0;
                    if (acq(nullptr, (const WCHAR *)pkg, 2 /* SECPKG_CRED_OUTBOUND */, nullptr, authPtr, nullptr, nullptr, &sspiCred, &exp) != 0)
                        break;
                    haveCred = true;
                    activeSspi = pick;
                }
                std::vector<uint8_t> inTok;
                const std::string &srvB64 = (pick == 16u) ? chals.negoTok : chals.ntlmTok;
                if (haveCtx) {
                    if (srvB64.empty() || !tt_base64_decode(srvB64.data(), srvB64.size(), inTok, TT_B64_SKIP_WS) || inTok.empty()) break;
                }
                SecBuf_ inBuf{ (DWORD)inTok.size(), 2 /* SECBUFFER_TOKEN */, inTok.empty() ? nullptr : inTok.data() };
                SecBufDesc_ inDesc{ 0 /* SECBUFFER_VERSION */, 1, &inBuf };
                std::vector<uint8_t> outTok(16384);
                SecBuf_ outBuf{ (DWORD)outTok.size(), 2 /* SECBUFFER_TOKEN */, outTok.data() };
                SecBufDesc_ outDesc{ 0, 1, &outBuf };
                ULONG attr = 0;
                int64_t exp = 0;
                LONG sst = isc(&sspiCred, haveCtx ? &sspiCtx : nullptr, (const WCHAR *)targetSpn.c_str(),
                               0x800u /* ISC_REQ_CONNECTION */, 0, 0x10u /* SECURITY_NATIVE_DREP */,
                               haveCtx ? &inDesc : nullptr, 0, &sspiCtx, &outDesc, &attr, &exp);
                if (sst != 0 && sst != 0x00090312L /* SEC_I_CONTINUE_NEEDED */) break;
                haveCtx = true;
                if (outBuf.cbBuffer == 0) break;
                authHdr = prefix + tt_base64_encode(outTok.data(), outBuf.cbBuffer);
                if (sst == 0) {
                    triedMask |= pick;
                    activeSspi = 0;
                    if (haveCtx && delCtx) delCtx(&sspiCtx);
                    if (haveCred && freeCred) freeCred(&sspiCred);
                    haveCtx = false;
                    haveCred = false;
                    sspiCtx = {};
                    sspiCred = {};
                }
            }
            if (authHdr.empty()) break;
            bool needConn = over;
            if (!needConn) {
                tt::SysvScopedLock l(ch->lock);
                if (ch->aborted || ch->closeWhenIdle || ch->state != WS_CHANNEL_STATE_OPEN || ch->onWire[ChannelCall::WRITE]) {
                    hr = WS_E_ENDPOINT_DISCONNECTED;
                    over = true;
                    break;
                }
                needConn = (ch->sockFd < 0);
            }
            if (!needConn && http_kept_conn_dead(ch)) needConn = true;
            if (needConn) {
                HRESULT rhr = reconnect_locked_safe(true);
                if (FAILED(rhr)) { hr = rhr; over = true; break; }
                over = false;
            }
            int timeout = ch->enableTimeouts ? ws_clamp_timeout(ch->sendTimeout) : -1;
            WritePin wpin(ch);
            if (!wpin.acquire() ||
                !http_send_post_raw(ch, savedAction, savedHeaders,
                                    (const BYTE *)savedPayload.data(), (ULONG)savedPayload.size(),
                                    authHdr, ws_deadline_ns(timeout))) {
                over = true;
                hr = WS_E_ENDPOINT_DISCONNECTED;
                break;
            }
            wpin.release();
            msg->mappedHeaders.clear();
            ch->recvPayload = tt::TryBuf();
            hr = channel_http_read_message(ch, msg, true, &over, error);
            if (SUCCEEDED(hr) && pick == 2u) {
                tt::SysvScopedLock l(ch->lock);
                ch->httpBasicAuthorized = true;
            }
        }
    }

    *overOut = over;
    return hr;
}

/* As write_message_start; io: that call */
static HRESULT write_message_end(ChannelCall &io, WS_CHANNEL *channel, WS_MESSAGE *message, WS_ERROR *error) {
    if (!message->ownedWriter || message->bodyWriter != message->ownedWriter) return WS_E_INVALID_OPERATION;
    HRESULT hr = WsWriteEnvelopeEnd(message, error);
    if (FAILED(hr)) return hr;

    const BYTE *payload = nullptr;
    ULONG payloadLen = 0;
    hr = xml_writer_get_bytes(message->ownedWriter, &payload, &payloadLen);
    if (FAILED(hr)) return hr;

    hr = io.io();
    if (FAILED(hr)) return hr;
    int timeout = channel->enableTimeouts ? ws_clamp_timeout(channel->sendTimeout) : -1;
    int64_t deadline = ws_deadline_ns(timeout);

    if (channel->binding == WS_HTTP_CHANNEL_BINDING) {
        if (!channel->isServerSide) {
            /* WS-36: only probe/replace a kept HTTP connection when no concurrent reader is active on it */
            bool hasReader = false;
            {
                tt::SysvScopedLock l(channel->lock);
                hasReader = channel->onWire[ChannelCall::READ];
            }
            if (io.connected && !hasReader && http_kept_conn_dead(channel)) {
                tt::UnwindUndo bag_u((void *)nullptr, ws_retire_close_bag_unwind, /*at_end=*/true);
                ChannelCloseBag *bags = nullptr;
                {
                    tt::SysvScopedLock l(channel->lock);
                    if (!channel->onWire[ChannelCall::READ]) {
                        channel_detach_socket_locked(channel, bags, bag_u);
                        io.connected = false;
                    }
                }
                channel_finish_close_list(bags, bag_u);
            }
            bool reused = io.connected && !hasReader;
            if (!io.connected) {
                hr = channel_tcp_connect_and_preamble(channel, error, &io);
                if (FAILED(hr)) return hr;
                deadline = ws_deadline_ns(timeout);
            }
            bool basicAuth = false;
            bool needSnapshot = (reused || channel->security.serviceAuth.enabled);
            tt::TryBuf snapPayload;
            std::string snapAction;
            std::vector<MappedHeaderEntry> snapHeaders;
            if (needSnapshot) {
                if ((payloadLen && !snapPayload.append(payload, payloadLen)) ||
                    !tt::try_str_reserve(snapAction, message->transportAction.size()) ||
                    !ws_copy_mapped_headers(message->mappedHeaders, snapHeaders))
                    return E_OUTOFMEMORY;
                snapAction = message->transportAction;
            }
            {
                tt::SysvScopedLock l(channel->lock);
                basicAuth = channel->httpBasicAuthorized;
                if (!channel->onWire[ChannelCall::READ] && needSnapshot) {
                    channel->lastHttpPayload.swap(snapPayload);
                    channel->lastHttpAction.swap(snapAction);
                    channel->lastHttpHeaders.swap(snapHeaders);
                    channel->lastHttpReused = reused;
                } else {
                    channel->lastHttpReused = false;
                }
            }
            std::string auth;
            tt_wipe_on_exit<std::string> wipeAuth{ auth };
            if (basicAuth && channel->security.serviceAuth.enabled &&
                (channel->security.serviceAuth.schemes & 2u))
                auth = http_basic_auth_header(channel->security.serviceAuth);
            if (!http_send_post_raw(channel, message->transportAction, message->mappedHeaders,
                                    payload, payloadLen, auth, deadline)) {
                if (reused && ws_remaining_ms(deadline) != 0) {
                    bool closed = false;
                    tt::UnwindUndo bag_u((void *)nullptr, ws_retire_close_bag_unwind, /*at_end=*/true);
                    ChannelCloseBag *bags = nullptr;
                    {
                        tt::SysvScopedLock l(channel->lock);
                        if (!channel->aborted && !channel->closeWhenIdle && !channel->onWire[ChannelCall::READ]) {
                            channel_detach_socket_locked(channel, bags, bag_u);
                            closed = true;
                        }
                    }
                    channel_finish_close_list(bags, bag_u);
                    if (closed) {
                        hr = channel_tcp_connect_and_preamble(channel, error, &io);
                        if (SUCCEEDED(hr)) {
                            {
                                tt::SysvScopedLock l(channel->lock);
                                channel->lastHttpReused = false;
                            }
                            deadline = ws_deadline_ns(timeout);
                            if (http_send_post_raw(channel, message->transportAction, message->mappedHeaders,
                                                   payload, payloadLen, auth, deadline))
                                return S_OK;
                        }
                    }
                }
                {
                    tt::SysvScopedLock l(channel->lock);
                    channel->lastHttpReused = false;
                }
                io.closeAfter = true;
                return WS_E_ENDPOINT_DISCONNECTED;
            }
            return S_OK;
        } else {
            /* Server-side HTTP response */
            const char *statusLine = message->isFault ? "HTTP/1.1 500 Internal Server Error\r\n" : "HTTP/1.1 200 OK\r\n";
            std::string resp = statusLine;
            resp += "Content-Type: ";
            resp += http_content_type_for(channel->envelopeVersion, channel->encoding);
            resp += "\r\n";
            for (const auto &mh : message->mappedHeaders) {
                if (http_is_framing_header(mh.name)) continue;
                resp += mh.name + ": " + mh.value + "\r\n";
            }
            char clbuf[64];
            snprintf(clbuf, sizeof(clbuf), "Content-Length: %u\r\nConnection: keep-alive\r\n\r\n", (unsigned)payloadLen);
            resp += clbuf;
            if (!sock_write_all(channel->sockFd, channel->tls, (const BYTE *)resp.data(), resp.size(), deadline) ||
                (payloadLen > 0 && !sock_write_all(channel->sockFd, channel->tls, payload, payloadLen, deadline))) {
                io.closeAfter = true;
                return WS_E_ENDPOINT_DISCONNECTED;
            }
            return S_OK;
        }
    }

    if (channel->binding == WS_TCP_CHANNEL_BINDING || channel->binding == WS_NAMEDPIPE_CHANNEL_BINDING) {
        if (!io.connected) return WS_E_ENDPOINT_DISCONNECTED;
        WsNmfIo nio{ channel->sockFd, channel->tls, channel->pipeHandle, channel->pipeReadEv,
                     channel->pipeWriteEv, channel->pipeWakeEvent, channel->sspi };
        bool hasSessionDictHdr = (channel->encoding == WS_ENCODING_XML_BINARY_SESSION_1);
        uint8_t hdr[8];
        size_t hdrLen = 0;
        hdr[hdrLen++] = 0x06; /* MC-NMF SizedEnvelopeRecord */
        uint32_t v = payloadLen + (hasSessionDictHdr ? 1u : 0u);
        while (v >= 0x80u) { hdr[hdrLen++] = (uint8_t)((v & 0x7Fu) | 0x80u); v >>= 7; }
        hdr[hdrLen++] = (uint8_t)v;
        if (hasSessionDictHdr) hdr[hdrLen++] = 0x00; /* 0 new session dictionary bytes */
        if (!nmf_io_write_all(nio, hdr, hdrLen, deadline) ||
            (payloadLen > 0 && payload && !nmf_io_write_all(nio, payload, payloadLen, deadline))) {
            io.closeAfter = true;
            return WS_E_ENDPOINT_DISCONNECTED;
        }
        return S_OK;
    }

    if (channel->binding == WS_UDP_CHANNEL_BINDING) {
        tt::KeepErrno keep_errno;
        if (!io.connected) return WS_E_ENDPOINT_DISCONNECTED;
        struct sockaddr_storage peer;
        socklen_t peerLen;
        { tt::SysvScopedLock l(channel->lock); peer = channel->udpPeer; peerLen = channel->udpPeerLen; }
        ssize_t n;
        do {
            n = sendto(channel->sockFd, payload ? (const void *)payload : (const void *)"", payloadLen, 0,
                       (const struct sockaddr *)&peer, peerLen);
        } while (n < 0 && errno == EINTR);
        if (n < 0 || (ULONG)n != payloadLen) return WS_E_ENDPOINT_FAILURE;
        return S_OK;
    }
    return WS_E_NOT_SUPPORTED;
}

HRESULT WINAPI WsWriteMessageEnd(WS_CHANNEL *channel, WS_MESSAGE *message,
                                 const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!channel) return E_INVALIDARG;
    ChannelRef cref(channel);
    if (!cref || !valid_message(message)) return E_INVALIDARG;
    if (channel_is_foreign(channel, (const void *)channel->customCbs.writeMessageEndCallback)) {
        if (channel->state != WS_CHANNEL_STATE_OPEN) return WS_E_INVALID_OPERATION;
        if (!tt_code_callable((const void *)channel->customCbs.writeMessageEndCallback)) return E_INVALIDARG;
        tt::AppCall app;
        return channel->customCbs.writeMessageEndCallback(channel->customInstance, message, asyncContext, error);
    }
    ChannelIoScope call;
    if (!call) return E_OUTOFMEMORY;
    HRESULT hr = call->claim(channel, ChannelCall::WRITE, ChannelCall::END, message);
    if (call->active) cref.release();
    return FAILED(hr) ? hr : write_message_end(*call, channel, message, error);
}

/* The time for a net.tcp message is over: the rest of it, or the next one, cannot be told from what comes late. RECORDED:
 * q1440.ws.ws, receive_timeout_500 and timeout_1000.receive.*. (Not recorded: HTTP, where the connection ends, and datagrams, where nothing does.) */
static HRESULT channel_receive_timed_out(ChannelCall &io) {
    tt::SysvScopedLock l(io.ch->lock);
    if (io.ch->state == WS_CHANNEL_STATE_OPEN) io.ch->state = WS_CHANNEL_STATE_FAULTED;
    io.closeAfter = true;
    return WS_E_OPERATION_TIMED_OUT;
}

/* In the call io, which has claimed channel and message */
static HRESULT read_message_start(ChannelCall &io, WS_CHANNEL *channel, WS_MESSAGE *message, WS_ERROR *error) {
    if (message->state != WS_MESSAGE_STATE_EMPTY) return WS_E_INVALID_OPERATION;
    {
        HRESULT turn = io.io();
        if (FAILED(turn)) return turn;
        int timeout = channel->enableTimeouts ? ws_clamp_timeout(channel->recvTimeout) : -1;
        const int64_t deadline = ws_deadline_ns(timeout);   /* (for all of the message, however it comes) */
        channel->recvPayload = tt::TryBuf();

        if (channel->binding == WS_HTTP_CHANNEL_BINDING) {
            if (!io.connected) return WS_E_ENDPOINT_DISCONNECTED;
            bool over = false;
            HRESULT hr = !channel->isServerSide
                ? channel_http_read_with_auth_and_retry(channel, message, &over, error, &io)
                : channel_http_read_message(channel, message, false, &over, error);
            if (!channel->isServerSide) io.closeAfter = over;
            else if (over) channel->readBroken = true;   /* (the program may still answer with an error) */
            if (hr == WS_S_END || FAILED(hr)) return hr;
        } else if (channel->binding == WS_TCP_CHANNEL_BINDING || channel->binding == WS_NAMEDPIPE_CHANNEL_BINDING) {
            if (!io.connected) return WS_E_ENDPOINT_DISCONNECTED;
            WsNmfIo nio{ channel->sockFd, channel->tls, channel->pipeHandle, channel->pipeReadEv,
                         channel->pipeWriteEv, channel->pipeWakeEvent, channel->sspi };
            BYTE recType = 0;
            ssize_t got = nmf_io_read_some(nio, &recType, 1, deadline);
            if (got == -2) return channel_receive_timed_out(io);
            if (got <= 0) return WS_S_END;
            if (recType == 0x07) { /* EndRecord */
                channel->isSessionShutDown = TRUE;
                return WS_S_END;
            }
            io.closeAfter = true;   /* given up inside a frame: the next one cannot be found */
            if (recType != 0x06) return WS_E_INVALID_FORMAT;
            uint32_t frameLen = 0;
            HRESULT hr = nmf_io_read_mbint31(nio, &frameLen, deadline);
            if (hr == WS_E_OPERATION_TIMED_OUT) return channel_receive_timed_out(io);
            if (FAILED(hr)) return hr;
            if (frameLen > channel_max_msg_bytes(channel))
                return WS_E_QUOTA_EXCEEDED;
            std::unique_ptr<BYTE[]> chunk(new (std::nothrow) BYTE[65536]);
            if (!chunk) return E_OUTOFMEMORY;
            uint32_t rem = frameLen;
            while (rem > 0) {
                uint32_t step = rem > 65536u ? 65536u : rem;
                hr = nmf_io_read_exact(nio, chunk.get(), step, deadline);
                if (hr == WS_E_OPERATION_TIMED_OUT) return channel_receive_timed_out(io);
                if (FAILED(hr)) return hr;
                if (!channel->recvPayload.append(chunk.get(), step)) return E_OUTOFMEMORY;
                rem -= step;
            }
            io.closeAfter = false;
        } else if (channel->binding == WS_UDP_CHANNEL_BINDING) {
            tt::KeepErrno keep_errno;
            if (!io.connected) return WS_E_ENDPOINT_DISCONNECTED;
            std::unique_ptr<BYTE[]> udpBuf(new (std::nothrow) BYTE[65535]);
            if (!udpBuf) return E_OUTOFMEMORY;
            struct sockaddr_storage peer{};
            socklen_t peerLen;
            ssize_t n;
            do {   /* (again when another channel of the listener took the datagram) */
                struct pollfd p[2] = { { channel->sockFd, POLLIN, 0 }, { channel->wakeFd, POLLIN, 0 } };
                int ready = tt_poll_eintr(p, 2, ws_remaining_ms(deadline));
                if (p[1].revents) return WS_E_OPERATION_ABORTED;
                if (ready <= 0) return WS_E_OPERATION_TIMED_OUT;
                peerLen = sizeof(peer);
                n = recvfrom(channel->sockFd, udpBuf.get(), 65535u, MSG_DONTWAIT,
                             (struct sockaddr *)&peer, &peerLen);
            } while (n < 0 && (errno == EAGAIN || errno == EINTR));
            if (n < 0) return WS_S_END;
            { tt::SysvScopedLock l(channel->lock); channel->udpPeer = peer; channel->udpPeerLen = peerLen; }
            if (n > 0 && !channel->recvPayload.append(udpBuf.get(), (size_t)n)) return E_OUTOFMEMORY;   /* (0 bytes: a message without an envelope, not the end) */
        } else {
            return WS_E_NOT_SUPPORTED;
        }

        const BYTE *xmlData = channel->recvPayload.size() ? (const BYTE *)channel->recvPayload.data() : nullptr;
        ULONG xmlLen = (ULONG)channel->recvPayload.size();
        if ((channel->binding == WS_TCP_CHANNEL_BINDING || channel->binding == WS_NAMEDPIPE_CHANNEL_BINDING) &&
            channel->encoding == WS_ENCODING_XML_BINARY_SESSION_1 && xmlData && xmlLen > 0) {
            /* MC-NBFSE: parse leading in-band session dictionary string table */
            size_t pos = 0;
            uint32_t dictBytes = 0;
            if (!nmf_parse_mbint31_buf(xmlData, xmlLen, pos, &dictBytes) || dictBytes > xmlLen - pos) {
                channel->state = WS_CHANNEL_STATE_FAULTED;
                return WS_E_INVALID_FORMAT;
            }
            size_t dictEnd = pos + dictBytes;
            while (pos < dictEnd) {
                uint32_t slen = 0;
                if (!nmf_parse_mbint31_buf(xmlData, dictEnd, pos, &slen) || slen > dictEnd - pos) {
                    channel->state = WS_CHANNEL_STATE_FAULTED;
                    return WS_E_INVALID_FORMAT;
                }
                uint32_t entryCost = nmf_mbint31_len(slen) + slen;
                if (entryCost > channel->maxSessionDictSize ||
                    channel->sessionDictBytes > channel->maxSessionDictSize - entryCost) {
                    channel->state = WS_CHANNEL_STATE_FAULTED;
                    return WS_E_QUOTA_EXCEEDED;
                }
                size_t nextEntries = 0, sbytes = 0, dmapBytes = 0, dneed = 0;
                const size_t dchunk = sizeof(std::string) > 512u ? sizeof(std::string) : 512u;
                const size_t dper = sizeof(std::string) < 512u ? (512u / sizeof(std::string)) : 1u;
                const size_t dchunks = channel->sessionDictStorage.size() / dper + 2u;
                if (!tt::checked_add(channel->sessionDictEntries.size(), (size_t)1u, &nextEntries) ||
                    !tt::checked_add((size_t)slen, (size_t)1u, &sbytes) ||
                    !tt::checked_add(dchunks, (size_t)8u, &dmapBytes) ||
                    !tt::checked_mul(dmapBytes, (size_t)4u * sizeof(void *), &dmapBytes) ||
                    !tt::checked_add(dchunk, dmapBytes, &dneed) ||
                    !tt::checked_add(dneed, sbytes, &dneed) ||
                    !tt::checked_add(dneed, (size_t)128u, &dneed) ||
                    !tt::try_vec_grow(channel->sessionDictEntries, nextEntries) ||
                    !tt::try_alloc_probe(dneed)) {
                    channel->state = WS_CHANNEL_STATE_FAULTED;
                    return E_OUTOFMEMORY;
                }
                channel->sessionDictStorage.emplace_back((const char *)xmlData + pos, slen);
                pos += slen;
                channel->sessionDictBytes += entryCost;
                const std::string &stored = channel->sessionDictStorage.back();
                WS_XML_STRING entry{};
                entry.length = (ULONG)stored.size();
                entry.bytes = (BYTE *)stored.data();
                entry.dictionary = &channel->sessionDict;
                entry.id = (ULONG)(channel->sessionDictEntries.size() * 2 + 1);
                channel->sessionDictEntries.push_back(entry);
            }
            channel->sessionDict.strings = channel->sessionDictEntries.empty() ? nullptr : channel->sessionDictEntries.data();
            channel->sessionDict.stringCount = (ULONG)channel->sessionDictEntries.size();
            xmlData += dictEnd;
            xmlLen -= (ULONG)dictEnd;
        }

        if (!message->ownedReader) {
            HRESULT hr = WsCreateReader(nullptr, 0, &message->ownedReader, error);
            if (FAILED(hr)) return hr;
        }
        HRESULT hr = setup_reader_for_channel(channel, message->ownedReader, xmlData, xmlLen, error);
        if (FAILED(hr)) return hr;
        hr = WsReadEnvelopeStart(message, message->ownedReader, nullptr, nullptr, error);
        if (SUCCEEDED(hr)) { message->startedOn = channel; message->protectionLevel = channel->security.level; }
        return hr;
    }
}

HRESULT WINAPI WsReadMessageStart(WS_CHANNEL *channel, WS_MESSAGE *message,
                                  const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!channel) return E_INVALIDARG;
    ChannelRef cref(channel);
    if (!cref || !valid_message(message)) return E_INVALIDARG;
    if (channel_is_foreign(channel, (const void *)channel->customCbs.readMessageStartCallback)) {
        if (channel->state == WS_CHANNEL_STATE_FAULTED) return WS_E_OBJECT_FAULTED;
        if (channel->state != WS_CHANNEL_STATE_OPEN) return WS_E_INVALID_OPERATION;
        if (!tt_code_callable((const void *)channel->customCbs.readMessageStartCallback)) return E_INVALIDARG;
        tt::AppCall app;
        return channel->customCbs.readMessageStartCallback(channel->customInstance, message, asyncContext, error);
    }
    ChannelIoScope call;
    if (!call) return E_OUTOFMEMORY;
    HRESULT hr = call->claim(channel, ChannelCall::READ, ChannelCall::START, message);
    if (call->active) cref.release();
    if (SUCCEEDED(hr)) hr = read_message_start(*call, channel, message, error);
    call->keep = hr == S_OK;   /* (WS_S_END: no message) */
    return hr;
}

/* An element of the body that nobody has read */
static bool message_body_unread(WS_MESSAGE *m) {
    const WS_XML_NODE *node = nullptr;
    return m->state == WS_MESSAGE_STATE_READING && m->bodyReader && m->envelopeVersion != WS_ENVELOPE_VERSION_NONE &&
           SUCCEEDED(WsGetReaderNode(m->bodyReader, &node, nullptr)) && node->nodeType == WS_XML_NODE_TYPE_ELEMENT;
}

HRESULT WINAPI WsReadMessageEnd(WS_CHANNEL *channel, WS_MESSAGE *message,
                                const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!channel) return E_INVALIDARG;
    ChannelRef cref(channel);
    if (!cref || !valid_message(message)) return E_INVALIDARG;
    if (channel_is_foreign(channel, (const void *)channel->customCbs.readMessageEndCallback)) {
        if (!tt_code_callable((const void *)channel->customCbs.readMessageEndCallback)) return E_INVALIDARG;
        tt::AppCall app;
        return channel->customCbs.readMessageEndCallback(channel->customInstance, message, asyncContext, error);
    }
    ChannelIoScope call;
    if (!call) return E_OUTOFMEMORY;
    HRESULT hr = call->claim(channel, ChannelCall::READ, ChannelCall::END, message);
    if (call->active) cref.release();
    if (FAILED(hr)) return hr;
    /* RECORDED: q1440.ws.ws, WsReadMessageStart.second_message.first_is_read, WsReadMessageEnd.on_another_channel; the message stays the
     * one that is being read: q1440.ws.ws2.WsReadMessageStart.refused_then_again_after_End_of_the_first */
    call->keep = message_body_unread(message);
    if (call->keep) return WS_E_INVALID_FORMAT;
    return WsReadEnvelopeEnd(message, error);
}

HRESULT WINAPI WsAbandonMessage(WS_CHANNEL *channel, WS_MESSAGE *message, WS_ERROR *error) {
    if (!channel) return E_INVALIDARG;
    ChannelRef cref(channel);
    if (!cref || !valid_message(message)) return E_INVALIDARG;
    if (channel_is_foreign(channel, (const void *)channel->customCbs.abandonMessageCallback)) {
        if (!tt_code_callable((const void *)channel->customCbs.abandonMessageCallback)) return E_INVALIDARG;
        tt::AppCall app;
        return channel->customCbs.abandonMessageCallback(channel->customInstance, message, error);
    }
    WS_MESSAGE *gone = nullptr;
    HRESULT hr = S_OK;
    {
        tt::SysvScopedLock l(g_links);
        if (!valid_message(message) || message->retired) return E_INVALIDARG;
        if (message_in_call_locked(message)) return WS_E_INVALID_OPERATION;
        if (message->freed) {
            gone = message_reclaim_if_freed_locked(message);
            hr = E_INVALIDARG;
        } else {
            if (message->linked == channel) message_unlink_locked(message);
            message->state = WS_MESSAGE_STATE_DONE;
        }
    }
    delete gone;
    return hr;
}

/* A whole message goes out in the call io. An empty one is initialized as `init` first. */
static HRESULT send_message_body(bool foreign, WS_CHANNEL *channel, WS_MESSAGE *message, WS_MESSAGE_INITIALIZATION init, WS_MESSAGE *request,
                                 const WS_MESSAGE_DESCRIPTION &desc, WS_WRITE_OPTION writeOption, const void *bodyValue, ULONG bodyValueSize,
                                 WS_ERROR *error) {
    HRESULT hr = S_OK;
    if (message->state == WS_MESSAGE_STATE_EMPTY) hr = WsInitializeMessage(message, init, request, error);
    if (SUCCEEDED(hr) && desc.action)
        hr = WsSetHeader(message, WS_ACTION_HEADER, WS_XML_STRING_TYPE, WS_WRITE_REQUIRED_VALUE, desc.action, sizeof(WS_XML_STRING), error);
    if (FAILED(hr)) return hr;
    std::u16string url;
    if (!message->isAddressed && message->addressingVersion != WS_ADDRESSING_VERSION_TRANSPORT) {
        tt::SysvScopedLock l(channel->lock);
        if (!tt::try_str_reserve(url, channel->urlUtf16.size())) return E_OUTOFMEMORY;
        url = channel->urlUtf16;
    }
    if (!url.empty()) {
        WS_ENDPOINT_ADDRESS ep{};
        ep.url.length = (ULONG)url.size();
        ep.url.chars = (WCHAR *)url.data();
        WsAddressMessage(message, &ep, error);
    }
    hr = foreign ? WsWriteMessageStart(channel, message, nullptr, error) : write_message_start(channel, message, error);
    if (SUCCEEDED(hr) && desc.bodyElementDescription)
        hr = WsWriteBody(message, desc.bodyElementDescription, writeOption, bodyValue, bodyValueSize, error);
    return hr;
}
static HRESULT send_message_end(ChannelCall &io, WS_CHANNEL *channel, WS_MESSAGE *message, WS_ERROR *error) {
    return io.active ? write_message_end(io, channel, message, error) : WsWriteMessageEnd(channel, message, nullptr, error);
}

static HRESULT send_message(ChannelCall &io, WS_CHANNEL *channel, WS_MESSAGE *message, WS_MESSAGE_INITIALIZATION init, WS_MESSAGE *request,
                            const WS_MESSAGE_DESCRIPTION &desc, WS_WRITE_OPTION writeOption, const void *bodyValue, ULONG bodyValueSize,
                            WS_ERROR *error) {
    HRESULT hr = send_message_body(!io.active, channel, message, init, request, desc, writeOption, bodyValue, bodyValueSize, error);
    return SUCCEEDED(hr) ? send_message_end(io, channel, message, error) : hr;
}

static bool does_whole_itself(const WS_CHANNEL *channel, ChannelCall::Dir dir) {
    const auto &cb = channel->customCbs;
    return channel->isCustom && channel->customInstance &&
           (dir == ChannelCall::WRITE ? cb.writeMessageStartCallback || cb.writeMessageEndCallback
                                         : cb.readMessageStartCallback || cb.readMessageEndCallback);
}
/* The start of a call that sends (or receives) a whole message. A custom channel does that itself: io stays inactive, and the
 * message goes through the functions of the API. */
static HRESULT claim_whole(ChannelCall &io, WS_CHANNEL *channel, ChannelCall::Dir dir, WS_MESSAGE *message, int64_t wait = 0,
                           const ChannelCall *since = nullptr) {
    if (!does_whole_itself(channel, dir)) return io.claim(channel, dir, ChannelCall::WHOLE, message, wait, since);
    return channel->state == WS_CHANNEL_STATE_FAULTED ? WS_E_OBJECT_FAULTED : S_OK;
}

HRESULT WINAPI WsSendMessage(WS_CHANNEL *channel, WS_MESSAGE *message,
                             const WS_MESSAGE_DESCRIPTION *messageDescription,
                             WS_WRITE_OPTION writeOption, const void *bodyValue, ULONG bodyValueSize,
                             const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    ws_drain_retired();
    WS_MESSAGE_DESCRIPTION desc;
    if (!channel) return E_INVALIDARG;
    ChannelRef cref(channel);
    if (!cref || !valid_message(message) || !ws_take(messageDescription, &desc))
        return E_INVALIDARG;
    ChannelIoScope io;
    if (!io) return E_OUTOFMEMORY;
    HRESULT hr = claim_whole(*io, channel, ChannelCall::WRITE, message);
    if (FAILED(hr)) return hr;
    if (io->active) cref.release();
    return send_message(*io, channel, message, WS_BLANK_MESSAGE, nullptr, desc, writeOption, bodyValue, bodyValueSize, error);
}

HRESULT WINAPI WsSendReplyMessage(WS_CHANNEL *channel, WS_MESSAGE *replyMessage,
                                  const WS_MESSAGE_DESCRIPTION *messageDescription,
                                  WS_WRITE_OPTION writeOption, const void *bodyValue, ULONG bodyValueSize,
                                  WS_MESSAGE *requestMessage, const WS_ASYNC_CONTEXT *asyncContext,
                                  WS_ERROR *error) {
    WS_MESSAGE_DESCRIPTION desc;
    if (!channel) return E_INVALIDARG;
    ChannelRef cref(channel);
    if (!cref || !valid_message(replyMessage) || !ws_take(messageDescription, &desc))
        return E_INVALIDARG;
    ChannelIoScope io;
    if (!io) return E_OUTOFMEMORY;
    HRESULT hr = claim_whole(*io, channel, ChannelCall::WRITE, replyMessage);
    if (FAILED(hr)) return hr;
    if (io->active) cref.release();
    return send_message(*io, channel, replyMessage, WS_REPLY_MESSAGE, requestMessage, desc, writeOption, bodyValue, bodyValueSize, error);
}

HRESULT WINAPI WsSendFaultMessageForError(WS_CHANNEL *channel, WS_MESSAGE *replyMessage,
                                          WS_ERROR *faultError, HRESULT faultErrorCode,
                                          WS_FAULT_DISCLOSURE faultDisclosure, WS_MESSAGE *requestMessage,
                                          const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!channel) return E_INVALIDARG;
    ChannelRef cref(channel);
    if (!cref || !valid_message(replyMessage)) return E_INVALIDARG;
    ChannelIoScope io;
    if (!io) return E_OUTOFMEMORY;
    HRESULT hr = claim_whole(*io, channel, ChannelCall::WRITE, replyMessage);
    if (FAILED(hr)) return hr;
    if (io->active) cref.release();
    WS_FAULT fault{};
    hr = WsCreateFaultFromError(faultError, faultErrorCode, faultDisclosure, replyMessage->heap, &fault);
    if (FAILED(hr)) return hr;

    const char *sNs = envelope_ns(replyMessage->envelopeVersion);
    if (replyMessage->envelopeVersion == WS_ENVELOPE_VERSION_SOAP_1_1 && fault.code && xml_str_eq_lit(&fault.code->value.ns, kSoap12Ns)) {
        WS_XML_STRING &name = fault.code->value.localName;   /* SOAP 1.1 has other names in a namespace of its own */
        if (xml_str_eq_lit(&name, "Receiver")) name = { 6, (BYTE *)"Server", nullptr, 0 };
        else if (xml_str_eq_lit(&name, "Sender")) name = { 6, (BYTE *)"Client", nullptr, 0 };
        fault.code->value.ns = { (ULONG)strlen(sNs), (BYTE *)sNs, nullptr, 0 };
    }
    static const BYTE kFault[] = "Fault";
    WS_XML_STRING faultLoc{ 5, (BYTE *)kFault, nullptr, 0 };
    WS_XML_STRING faultNs{ (ULONG)strlen(sNs), (BYTE *)sNs, nullptr, 0 };
    WS_FAULT_DESCRIPTION fdesc{ replyMessage->envelopeVersion };
    WS_ELEMENT_DESCRIPTION bodyDesc{ &faultLoc, &faultNs, WS_FAULT_TYPE, &fdesc };
    return send_message(*io, channel, replyMessage, WS_FAULT_MESSAGE, requestMessage, { nullptr, &bodyDesc }, WS_WRITE_REQUIRED_VALUE,
                        &fault, sizeof(fault), error);
}

/* The end of a message that the call itself has read, with whatever is left of it */
static HRESULT read_message_end(ChannelCall &io, WS_CHANNEL *channel, WS_MESSAGE *message, WS_ERROR *error) {
    return io.ch ? WsReadEnvelopeEnd(message, error) : WsReadMessageEnd(channel, message, nullptr, error);
}

static HRESULT handle_received_fault(ChannelCall &io, WS_CHANNEL *channel, WS_MESSAGE *message, WS_ERROR *error) {
    if (!message->isFault || !channel->faultsAsErrors) return S_OK;
    const char *sNs = envelope_ns(message->envelopeVersion);
    static const BYTE kFault[] = "Fault";
    WS_XML_STRING faultLoc{ 5, (BYTE *)kFault, nullptr, 0 };
    WS_XML_STRING faultNs{ (ULONG)strlen(sNs), (BYTE *)sNs, nullptr, 0 };
    WS_FAULT_DESCRIPTION fdesc{ message->envelopeVersion };
    WS_ELEMENT_DESCRIPTION bodyDesc{ &faultLoc, &faultNs, WS_FAULT_TYPE, &fdesc };
    WS_FAULT fault{};
    if (SUCCEEDED(WsReadBody(message, &bodyDesc, WS_READ_REQUIRED_VALUE, message->heap, &fault, sizeof(fault), nullptr)) && error) {
        WsSetFaultErrorProperty(error, WS_FAULT_ERROR_PROPERTY_FAULT, &fault, sizeof(fault));
        if (fault.reasonCount > 0 && fault.reasons) {
            WsAddErrorString(error, &fault.reasons[0].text);
        }
    }
    read_message_end(io, channel, message, nullptr);
    return WS_E_ENDPOINT_FAULT_RECEIVED;
}

/* A whole message comes in, in the call io (WsReceiveMessage). turns: other calls wait for this one (WsCall), and the next has its
 * turn as soon as the message is here: a callback of the program that reads the body may make a call itself */
static HRESULT receive_message(ChannelCall &io, WS_CHANNEL *channel, WS_MESSAGE *message,
                               const WS_MESSAGE_DESCRIPTION *const *messageDescriptions,
                               ULONG messageDescriptionCount, WS_RECEIVE_OPTION receiveOption,
                               WS_READ_OPTION readOption, WS_HEAP *heap, void *value, ULONG valueSize,
                               ULONG *index, WS_ERROR *error, bool turns = false) {
    HRESULT hr = io.ch ? read_message_start(io, channel, message, error) : WsReadMessageStart(channel, message, nullptr, error);
    if (turns) io.end(); else io.io_end();
    if (hr == WS_S_END) {
        return (receiveOption == WS_RECEIVE_OPTIONAL_MESSAGE) ? WS_S_END : WS_E_ENDPOINT_DISCONNECTED;
    }
    if (FAILED(hr)) return hr;

    if (message->isFault && channel->faultsAsErrors) {
        return handle_received_fault(io, channel, message, error);
    }

    /* Match incoming Action against messageDescriptions */
    WS_XML_STRING actionWs{};
    bool hasAction = SUCCEEDED(WsGetHeader(message, WS_ACTION_HEADER, WS_XML_STRING_TYPE,
                                           WS_READ_REQUIRED_VALUE, message->heap, &actionWs, sizeof(actionWs), nullptr));

    ULONG matchedIdx = 0;
    bool matched = false;
    WS_MESSAGE_DESCRIPTION md{};
    for (ULONG i = 0; i < messageDescriptionCount; ++i) {
        const WS_MESSAGE_DESCRIPTION *own = nullptr;
        WS_XML_STRING actionCopy;
        if (!ws_take(messageDescriptions + i, &own) || !ws_take(own, &md)) return E_INVALIDARG;
        const WS_XML_STRING *action = md.action;
        if (action && !take_xml_string(action, actionCopy)) return E_INVALIDARG;
        if (!action || (hasAction && xml_str_eq(&actionWs, action)) ||
            (!hasAction && channel->addressingVersion == WS_ADDRESSING_VERSION_TRANSPORT)) {
            matchedIdx = i;
            matched = true;
            break;
        }
    }
    if (messageDescriptionCount > 0 && !matched) {
        read_message_end(io, channel, message, nullptr);
        /* (RECORDED: q1440.ws.ws2.WsWriteMessageStart.refused_then_another_message_after_End, peer_receives: it has no action at all) */
        return hasAction ? WS_E_ENDPOINT_ACTION_NOT_SUPPORTED : WS_E_INVALID_FORMAT;
    }

    if (matched && md.bodyElementDescription && value)
        hr = WsReadBody(message, md.bodyElementDescription, readOption, heap, value, valueSize, error);
    if (SUCCEEDED(hr)) hr = read_message_end(io, channel, message, error);
    if (SUCCEEDED(hr) && index && !tt::com_poke_u32_ms(index, matchedIdx)) return E_INVALIDARG;
    return hr;
}

HRESULT WINAPI WsReceiveMessage(WS_CHANNEL *channel, WS_MESSAGE *message,
                                const WS_MESSAGE_DESCRIPTION **messageDescriptions,
                                ULONG messageDescriptionCount, WS_RECEIVE_OPTION receiveOption,
                                WS_READ_OPTION readOption, WS_HEAP *heap, void *value, ULONG valueSize,
                                ULONG *index, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    ws_drain_retired();
    if (!channel) return E_INVALIDARG;
    ChannelRef cref(channel);
    if (!cref || !valid_message(message)) return E_INVALIDARG;
    if (messageDescriptionCount > 0 && !probe_read_t(messageDescriptions, messageDescriptionCount))
        return E_INVALIDARG;
    if (index && !probe_write_t(index)) return E_INVALIDARG;
    ChannelIoScope io;
    if (!io) return E_OUTOFMEMORY;
    HRESULT hr = claim_whole(*io, channel, ChannelCall::READ, message);
    if (FAILED(hr)) return hr;
    if (io->active) cref.release();
    return receive_message(*io, channel, message, messageDescriptions, messageDescriptionCount, receiveOption, readOption, heap,
                           value, valueSize, index, error);
}

HRESULT WINAPI WsRequestReply(WS_CHANNEL *channel, WS_MESSAGE *requestMessage,
                              const WS_MESSAGE_DESCRIPTION *requestMessageDescription,
                              WS_WRITE_OPTION writeOption, const void *requestBodyValue,
                              ULONG requestBodyValueSize, WS_MESSAGE *replyMessage,
                              const WS_MESSAGE_DESCRIPTION *replyMessageDescription,
                              WS_READ_OPTION readOption, WS_HEAP *heap, void *value, ULONG valueSize,
                              const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    WS_MESSAGE_DESCRIPTION request, reply;
    if (!channel) return E_INVALIDARG;
    ChannelRef cref(channel);
    if (!cref || !valid_message(requestMessage) || !valid_message(replyMessage) ||
        !ws_take(requestMessageDescription, &request) || !ws_take(replyMessageDescription, &reply))
        return E_INVALIDARG;

    /* both ways at once: a request whose answer could not be read must not go out */
    ChannelIoScope in, out;
    if (!in || !out) return E_OUTOFMEMORY;
    HRESULT hr = claim_whole(*out, channel, ChannelCall::WRITE, requestMessage);
    if (SUCCEEDED(hr)) hr = claim_whole(*in, channel, ChannelCall::READ, replyMessage);
    if (SUCCEEDED(hr) && in->active) cref.release();
    if (SUCCEEDED(hr))
        hr = send_message(*out, channel, requestMessage, WS_REQUEST_MESSAGE, nullptr, request, writeOption, requestBodyValue,
                          requestBodyValueSize, error);
    if (FAILED(hr)) return hr;
    in->closeAfter = channel->binding != WS_UDP_CHANNEL_BINDING;   /* (until the answer is read, see WsCall) */
    out->end();
    const WS_MESSAGE_DESCRIPTION *descs[1] = { &reply };
    return receive_message(*in, channel, replyMessage, descs, 1, WS_RECEIVE_REQUIRED_MESSAGE, readOption, heap, value, valueSize,
                           nullptr, error);
}

/* =========================================================================
 * Listener Implementation
 * ========================================================================= */

static HRESULT apply_listener_properties(WS_LISTENER *l, const WS_LISTENER_PROPERTY *props, ULONG count, bool atCreate) {
    if (count > 0 && (!props || !probe_read_t(props, count))) return E_INVALIDARG;
    for (ULONG i = 0; i < count; ++i) {
        WS_LISTENER_PROPERTY p{};
        if (!ws_take(props + i, &p) || !p.value || !probe_read(p.value, p.valueSize)) return E_INVALIDARG;
        switch (p.id) {
            case WS_LISTENER_PROPERTY_LISTEN_BACKLOG:
                if (!atCreate || p.valueSize != sizeof(ULONG) || !ws_peek_raw(&l->listenBacklog, p.value, sizeof(ULONG))) return E_INVALIDARG;
                break;
            case WS_LISTENER_PROPERTY_IP_VERSION:
                if (!atCreate || p.valueSize != sizeof(WS_IP_VERSION) || !ws_peek_raw(&l->ipVersion, p.value, sizeof(WS_IP_VERSION))) return E_INVALIDARG;
                break;
            case WS_LISTENER_PROPERTY_STATE:
            case WS_LISTENER_PROPERTY_CHANNEL_TYPE:
            case WS_LISTENER_PROPERTY_CHANNEL_BINDING:
                return E_INVALIDARG;
            case WS_LISTENER_PROPERTY_ASYNC_CALLBACK_MODEL:
                if (p.valueSize != sizeof(WS_CALLBACK_MODEL) || !ws_peek_raw(&l->asyncCallbackModel, p.value, sizeof(WS_CALLBACK_MODEL))) return E_INVALIDARG;
                break;
            case WS_LISTENER_PROPERTY_CONNECT_TIMEOUT:
                if (p.valueSize != sizeof(ULONG) || !ws_peek_raw(&l->connectTimeout, p.value, sizeof(ULONG))) return E_INVALIDARG;
                break;
            case WS_LISTENER_PROPERTY_CLOSE_TIMEOUT:
                if (p.valueSize != sizeof(ULONG) || !ws_peek_raw(&l->closeTimeout, p.value, sizeof(ULONG))) return E_INVALIDARG;
                break;
            case WS_LISTENER_PROPERTY_CUSTOM_LISTENER_CALLBACKS: {
                WS_CUSTOM_LISTENER_CALLBACKS cbs{};
                if (!atCreate || p.valueSize != sizeof(WS_CUSTOM_LISTENER_CALLBACKS) ||
                    !ws_peek_raw(&cbs, p.value, sizeof(cbs)) || !validate_custom_listener_cbs(cbs)) return E_INVALIDARG;
                l->customCbs = cbs;
                l->isCustom = true;
                break;
            }
            case WS_LISTENER_PROPERTY_CUSTOM_LISTENER_PARAMETERS:
                l->customParams = p.value;
                l->customParamsSize = p.valueSize;
                break;
            default:
                break;
        }
    }
    return S_OK;
}

HRESULT WINAPI WsCreateListener(WS_CHANNEL_TYPE channelType, WS_CHANNEL_BINDING channelBinding,
                                const WS_LISTENER_PROPERTY *properties, ULONG propertyCount,
                                const WS_SECURITY_DESCRIPTION *securityDescription,
                                WS_LISTENER **listener, WS_ERROR *error) {
    ws_drain_retired();
    if (!probe_write_t(listener) || !tt::com_clear(listener)) return E_INVALIDARG;
    if (channelBinding > WS_NAMEDPIPE_CHANNEL_BINDING) return E_INVALIDARG;
    if ((channelBinding == WS_HTTP_CHANNEL_BINDING && channelType != WS_CHANNEL_TYPE_REPLY) ||
        ((channelBinding == WS_TCP_CHANNEL_BINDING || channelBinding == WS_NAMEDPIPE_CHANNEL_BINDING) &&
         channelType != WS_CHANNEL_TYPE_DUPLEX_SESSION)) return E_INVALIDARG;

    WS_LISTENER *l = new (std::nothrow) WS_LISTENER();
    if (!l) return E_OUTOFMEMORY;
    l->channelType = channelType;
    l->channelBinding = channelBinding;
    {
        tt::KeepErrno keep_errno;
        if (pipe2(l->wakePipe, O_NONBLOCK | O_CLOEXEC) != 0) {
            delete l;
            return E_OUTOFMEMORY;
        }
    }
    HRESULT hr = apply_listener_properties(l, properties, propertyCount, true);
    if (SUCCEEDED(hr)) hr = read_security(securityDescription, channelBinding, true, &l->security);
    if (FAILED(hr)) { delete l; return hr; }
    if (channelBinding == WS_CUSTOM_CHANNEL_BINDING && l->customCbs.createListenerCallback) {
        if (!tt_code_callable((const void *)l->customCbs.createListenerCallback)) { delete l; return E_INVALIDARG; }
        tt::GuestScratch<void *> inst_sc;
        if (!inst_sc) { delete l; return E_OUTOFMEMORY; }
        *inst_sc.get() = nullptr;
        tt::UnwindUndo gs_undo(inst_sc.heap ? (void *)inst_sc.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        tt::UnwindUndo drop(l, [](void *p) { delete (WS_LISTENER *)p; });
        tt::UnwindUndo wake_drop(l, [](void *p) {
            if (!tt_unwind_ending) return;
            auto *x = (WS_LISTENER *)p;
            if (x->wakePipe[0] >= 0) { close(x->wakePipe[0]); x->wakePipe[0] = -1; }
            if (x->wakePipe[1] >= 0) { close(x->wakePipe[1]); x->wakePipe[1] = -1; }
        }, true);
        {
            tt::AppCall app;
            hr = l->customCbs.createListenerCallback(channelType, l->customParams, l->customParamsSize,
                                                     inst_sc.get(), error);
        }
        wake_drop.end();
        drop.end();
        if (FAILED(hr)) { delete l; return hr; }
        l->customInstance = *inst_sc.get();
    }
    ws_obj_register(l, MAGIC_LIST);
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(listener), l)) {
        ws_obj_unregister(l, MAGIC_LIST);
        destroy_listener(l);
        return E_INVALIDARG;
    }
    return S_OK;
}

static void listener_wake(WS_LISTENER *l) {
    tt::KeepErrno keep_errno;
    if (l->wakePipe[1] >= 0) {
        BYTE b = 1;
        ssize_t r;
        do { r = write(l->wakePipe[1], &b, 1); } while (r < 0 && errno == EINTR);
        (void)r;
    }
    if (l->pipeWakeEvent && ws_k32().SetEvent) ws_k32().SetEvent(l->pipeWakeEvent);
}

static void listener_drain_wake_pipe(WS_LISTENER *l) {
    tt::KeepErrno keep_errno;
    if (l->wakePipe[0] < 0) return;
    BYTE drain[32];
    for (;;) {
        ssize_t r = read(l->wakePipe[0], drain, sizeof(drain));
        if (r > 0 || (r < 0 && errno == EINTR)) continue;
        break;
    }
}

static void listener_wait_idle_locked(WS_LISTENER *l) {
    for (;;) {
        l->acceptors.drop_ended([](pid_t) {});
        if (l->acceptors.idle()) return;
        tt_cond_wait_look(&l->cond, &l->lock);
    }
}

static void destroy_listener(WS_LISTENER *listener) {
    HANDLE pFirst = nullptr, pWake = nullptr;
    {
        tt::SysvScopedLock l(listener->lock);
        listener->closing = true;
        listener_wake(listener);
        listener_wait_idle_locked(listener);   /* freed without a close: an acceptor still uses it */
        pFirst = std::exchange(listener->pipeFirst, nullptr);
        pWake = std::exchange(listener->pipeWakeEvent, nullptr);
    }
    auto freeCb = listener->isCustom ? listener->customCbs.freeListenerCallback : nullptr;
    void *inst = listener->customInstance;
    listener->magic = 0;
    delete listener;
    WS_CHANNEL::close_handle_host(pFirst);
    WS_CHANNEL::close_handle_host(pWake);
    if (freeCb && inst && tt_code_callable((const void *)freeCb)) { tt::AppCall app; freeCb(inst); }
}

static void ws_free_listener_nodrain(WS_LISTENER *listener) {
    ListenerRef pin(listener);
    if (!pin) return;
    bool destroyNow = false;
    if (!ws_obj_begin_free(listener, MAGIC_LIST, &destroyNow)) return;
    tt::SysvScopedLock l(listener->lock);
    listener->closing = true;
    listener_wake(listener);
    listener_wait_idle_locked(listener);
}

void WINAPI WsFreeListener(WS_LISTENER *listener) {
    ws_free_listener_nodrain(listener);
    ws_drain_retired();
}

HRESULT WINAPI WsGetListenerProperty(WS_LISTENER *listener, WS_LISTENER_PROPERTY_ID id,
                                     void *value, ULONG valueSize, WS_ERROR *error) {
    if (!listener) return E_INVALIDARG;
    ListenerRef lref(listener);
    if (!lref || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    auto out_u32 = [&](uint32_t v) -> HRESULT {
        if (valueSize != sizeof(uint32_t)) return E_INVALIDARG;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(value), v) ? S_OK : E_INVALIDARG;
    };
    switch (id) {
        case WS_LISTENER_PROPERTY_LISTEN_BACKLOG: return out_u32(listener->listenBacklog);
        case WS_LISTENER_PROPERTY_IP_VERSION: return out_u32((uint32_t)listener->ipVersion);
        case WS_LISTENER_PROPERTY_STATE: return out_u32((uint32_t)listener->state);
        case WS_LISTENER_PROPERTY_ASYNC_CALLBACK_MODEL: return out_u32((uint32_t)listener->asyncCallbackModel);
        case WS_LISTENER_PROPERTY_CHANNEL_TYPE: return out_u32((uint32_t)listener->channelType);
        case WS_LISTENER_PROPERTY_CHANNEL_BINDING: return out_u32((uint32_t)listener->channelBinding);
        case WS_LISTENER_PROPERTY_CONNECT_TIMEOUT: return out_u32(listener->connectTimeout);
        case WS_LISTENER_PROPERTY_CLOSE_TIMEOUT: return out_u32(listener->closeTimeout);
        case WS_LISTENER_PROPERTY_IS_MULTICAST: return out_u32((uint32_t)listener->isMulticast);
        case WS_LISTENER_PROPERTY_MULTICAST_LOOPBACK: return out_u32((uint32_t)listener->multicastLoopback);
        case WS_LISTENER_PROPERTY_CUSTOM_LISTENER_INSTANCE:
            if (valueSize != sizeof(void *)) return E_INVALIDARG;
            return tt::com_poke_ptr_ms(reinterpret_cast<void **>(value), listener->customInstance) ? S_OK : E_INVALIDARG;
        default:
            if (listener->isCustom && listener->customCbs.getListenerPropertyCallback && listener->customInstance) {
                if (!tt_code_callable((const void *)listener->customCbs.getListenerPropertyCallback)) return E_INVALIDARG;
                tt::AppCall app;
                return listener->customCbs.getListenerPropertyCallback(listener->customInstance, id, value, valueSize, error);
            }
            return E_INVALIDARG;
    }
}

HRESULT WINAPI WsSetListenerProperty(WS_LISTENER *listener, WS_LISTENER_PROPERTY_ID id,
                                     const void *value, ULONG valueSize, WS_ERROR *error) {
    if (!listener) return E_INVALIDARG;
    ListenerRef lref(listener);
    if (!lref || !value || !probe_read(value, valueSize)) return E_INVALIDARG;
    WS_LISTENER_PROPERTY prop{ id, (void *)value, valueSize };
    HRESULT hr = apply_listener_properties(listener, &prop, 1, false);
    if (SUCCEEDED(hr) && listener->isCustom && listener->customCbs.setListenerPropertyCallback && listener->customInstance) {
        if (!tt_code_callable((const void *)listener->customCbs.setListenerPropertyCallback)) return E_INVALIDARG;
        tt::AppCall app;
        return listener->customCbs.setListenerPropertyCallback(listener->customInstance, id, value, valueSize, error);
    }
    return hr;
}

HRESULT WINAPI WsOpenListener(WS_LISTENER *listener, const WS_STRING *url,
                              const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    ws_drain_retired();
    if (!listener) return E_INVALIDARG;
    ListenerRef lref(listener);
    if (!lref || !probe_ws_string(url)) return E_INVALIDARG;
    if (listener->state != WS_LISTENER_STATE_CREATED) return WS_E_INVALID_OPERATION;

    if (listener->isCustom && listener->customCbs.openListenerCallback && listener->customInstance) {
        if (!tt_code_callable((const void *)listener->customCbs.openListenerCallback)) return E_INVALIDARG;
        HRESULT hr;
        { tt::AppCall app; hr = listener->customCbs.openListenerCallback(listener->customInstance, url, asyncContext, error); }
        if (SUCCEEDED(hr)) listener->state = WS_LISTENER_STATE_OPEN;
        return hr;
    }

    WS_HEAP *tmp = nullptr;
    HRESULT hr = WsCreateHeap(url_temp_heap_size_ch(url->length), 0, nullptr, 0, &tmp, error);
    if (FAILED(hr)) return hr;
    WS_URL *decoded = nullptr;
    hr = WsDecodeUrl(url, WS_URL_FLAGS_ALLOW_HOST_WILDCARDS, tmp, &decoded, error);
    if (FAILED(hr)) { WsFreeHeap(tmp); return WS_E_INVALID_ENDPOINT_URL; }
    const auto *u = (const WS_HTTP_URL *)decoded;
    listener->scheme = u->url.scheme;
    listener->bindHost = utf16_to_utf8(u->host.chars, u->host.length);
    listener->bindPort = u->port;
    listener->bindPath = u->path.length > 0 ? utf16_to_utf8(u->path.chars, u->path.length) : "/";
    WsFreeHeap(tmp);
    /* (bug: an https listener served its clients in clear text) */
    if (listener->channelBinding == WS_HTTP_CHANNEL_BINDING && listener->scheme != (listener->security.ssl ? WS_URL_HTTPS_SCHEME_TYPE : WS_URL_HTTP_SCHEME_TYPE))
        return E_INVALIDARG;
    if ((listener->channelBinding == WS_TCP_CHANNEL_BINDING && listener->scheme != WS_URL_NETTCP_SCHEME_TYPE) ||
        (listener->channelBinding == WS_UDP_CHANNEL_BINDING && listener->scheme != WS_URL_SOAPUDP_SCHEME_TYPE) ||
        (listener->channelBinding == WS_NAMEDPIPE_CHANNEL_BINDING && listener->scheme != WS_URL_NETPIPE_SCHEME_TYPE))
        return WS_E_INVALID_ENDPOINT_URL;
    if (listener->security.missing) return WS_E_NOT_SUPPORTED;
    if (listener->channelBinding == WS_NAMEDPIPE_CHANNEL_BINDING) {
        const auto &k = ws_k32();
        if (!k.CreateNamedPipeW || !k.CreateEventW || !k.CloseHandle) return WS_E_NOT_SUPPORTED;
        std::u16string pname = netpipe_win32_name(listener->bindHost, listener->bindPath, true);
        HANDLE wakeEv = k.CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!wakeEv) return E_OUTOFMEMORY;
        HANDLE hFirst = k.CreateNamedPipeW((const WCHAR *)pname.c_str(),
                                           0x00000003u /* PIPE_ACCESS_DUPLEX */ | 0x40000000u /* FILE_FLAG_OVERLAPPED */,
                                           0x00000000u /* PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT */,
                                           255u /* PIPE_UNLIMITED_INSTANCES */, 65536u, 65536u, 0, nullptr);
        if (hFirst == INVALID_HANDLE_VALUE || !hFirst) {
            k.CloseHandle(wakeEv);
            return WS_E_ADDRESS_NOT_AVAILABLE;
        }
        HANDLE oldWake = nullptr, oldFirst = nullptr;
        {
            tt::SysvScopedLock l(listener->lock);
            listener_drain_wake_pipe(listener);
            oldWake = std::exchange(listener->pipeWakeEvent, wakeEv);
            oldFirst = std::exchange(listener->pipeFirst, hFirst);
            listener->pipeName = std::move(pname);
            listener->closing = false;
            listener->state = WS_LISTENER_STATE_OPEN;
        }
        if (oldWake) k.CloseHandle(oldWake);
        if (oldFirst) k.CloseHandle(oldFirst);
        return S_OK;
    }

    tt::KeepErrno keep_errno;
    bool isUdp = (listener->channelBinding == WS_UDP_CHANNEL_BINDING);
    std::string cleanBindHost = strip_ipv6_brackets(listener->bindHost);
    struct addrinfo hints{};
    hints.ai_socktype = isUdp ? SOCK_DGRAM : SOCK_STREAM;
    hints.ai_family = (listener->ipVersion == WS_IP_VERSION_4) ? AF_INET :
                      (listener->ipVersion == WS_IP_VERSION_6) ? AF_INET6 :
                      (cleanBindHost.find(':') != std::string::npos ? AF_INET6 : AF_INET);
    hints.ai_flags = AI_PASSIVE;
    const char *node = (cleanBindHost == "+" || cleanBindHost == "*" || cleanBindHost == "0.0.0.0")
        ? nullptr : cleanBindHost.c_str();
    char pbuf[16]; snprintf(pbuf, sizeof(pbuf), "%u", (unsigned)listener->bindPort);
    struct addrinfo *res = nullptr;
    if (getaddrinfo(node, pbuf, &hints, &res) != 0 || !res) return WS_E_ADDRESS_NOT_AVAILABLE;

    /* TCP: non-blocking, so a second acceptor that lost the race for a connection polls again instead of blocking in
     * accept4 (WsCloseListener could not end it); UDP stays blocking (its dup shares the flag) */
    int fd = socket(res->ai_family, (isUdp ? SOCK_DGRAM : SOCK_STREAM | SOCK_NONBLOCK) | SOCK_CLOEXEC, res->ai_protocol);
    if (fd < 0) { freeaddrinfo(res); return WS_E_ADDRESS_NOT_AVAILABLE; }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(fd, res->ai_addr, res->ai_addrlen) != 0) {
        int err = errno;
        close(fd);
        freeaddrinfo(res);
        return (err == EADDRINUSE) ? WS_E_ADDRESS_IN_USE : WS_E_ADDRESS_NOT_AVAILABLE;
    }
    freeaddrinfo(res);

    if (!isUdp && listen(fd, (int)(listener->listenBacklog ? listener->listenBacklog : 128)) != 0) {
        close(fd);
        return WS_E_ADDRESS_NOT_AVAILABLE;
    }

    {
        tt::SysvScopedLock l(listener->lock);
        listener_drain_wake_pipe(listener);
        listener->closing = false;
        listener->listenFd = fd;
        listener->state = WS_LISTENER_STATE_OPEN;
    }
    return S_OK;
}


HRESULT WINAPI WsCloseListener(WS_LISTENER *listener, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    ws_drain_retired();
    if (!listener) return E_INVALIDARG;
    ListenerRef lref(listener);
    if (!lref) return E_INVALIDARG;
    if (listener->isCustom && listener->customCbs.closeListenerCallback && listener->customInstance) {
        if (!tt_code_callable((const void *)listener->customCbs.closeListenerCallback)) return E_INVALIDARG;
        listener_wake(listener);
        HRESULT hr;
        { tt::AppCall app; hr = listener->customCbs.closeListenerCallback(listener->customInstance, asyncContext, error); }
        listener->state = WS_LISTENER_STATE_CLOSED;
        return hr;
    }
    tt::KeepErrno keep_errno;
    HANDLE oldPipe = nullptr;
    {
        tt::SysvScopedLock l(listener->lock);
        listener->closing = true;
        listener->state = WS_LISTENER_STATE_CLOSED;
        listener_wake(listener);
        listener_wait_idle_locked(listener);
        if (listener->listenFd >= 0) { close(listener->listenFd); listener->listenFd = -1; }
        oldPipe = std::exchange(listener->pipeFirst, nullptr);
    }
    if (oldPipe && ws_k32().CloseHandle) ws_k32().CloseHandle(oldPipe);
    return S_OK;
}

HRESULT WINAPI WsAbortListener(WS_LISTENER *listener, WS_ERROR *error) {
    ws_drain_retired();
    if (!listener) return E_INVALIDARG;
    ListenerRef lref(listener);
    if (!lref) return E_INVALIDARG;
    if (listener->isCustom && listener->customCbs.abortListenerCallback && listener->customInstance) {
        if (!tt_code_callable((const void *)listener->customCbs.abortListenerCallback)) return E_INVALIDARG;
        listener_wake(listener);
        HRESULT hr;
        { tt::AppCall app; hr = listener->customCbs.abortListenerCallback(listener->customInstance, error); }
        listener->state = WS_LISTENER_STATE_FAULTED;
        return hr;
    }
    tt::KeepErrno keep_errno;
    HANDLE oldPipe = nullptr;
    {
        tt::SysvScopedLock l(listener->lock);
        listener->closing = true;
        listener->state = WS_LISTENER_STATE_FAULTED;
        listener_wake(listener);
        listener_wait_idle_locked(listener);
        if (listener->listenFd >= 0) { close(listener->listenFd); listener->listenFd = -1; }
        oldPipe = std::exchange(listener->pipeFirst, nullptr);
    }
    if (oldPipe && ws_k32().CloseHandle) ws_k32().CloseHandle(oldPipe);
    return S_OK;
}

HRESULT WINAPI WsResetListener(WS_LISTENER *listener, WS_ERROR *error) {
    ws_drain_retired();
    if (!listener) return E_INVALIDARG;
    ListenerRef lref(listener);
    if (!lref) return E_INVALIDARG;
    HANDLE oldPipe = nullptr;
    {
        tt::KeepErrno keep_errno;
        tt::SysvScopedLock l(listener->lock);
        if (listener->state != WS_LISTENER_STATE_CREATED && listener->state != WS_LISTENER_STATE_CLOSED &&
            listener->state != WS_LISTENER_STATE_FAULTED)
            return WS_E_INVALID_OPERATION;
        listener_wait_idle_locked(listener);
        if (listener->listenFd >= 0) { close(listener->listenFd); listener->listenFd = -1; }
        oldPipe = std::exchange(listener->pipeFirst, nullptr);
        if (listener->pipeWakeEvent && ws_k32().ResetEvent) ws_k32().ResetEvent(listener->pipeWakeEvent);
        listener->pipeName.clear();
        /* Drain wake pipe */
        listener_drain_wake_pipe(listener);
        listener->closing = false;
        listener->state = WS_LISTENER_STATE_CREATED;
    }
    if (oldPipe && ws_k32().CloseHandle) ws_k32().CloseHandle(oldPipe);
    if (listener->isCustom && listener->customCbs.resetListenerCallback && listener->customInstance) {
        if (!tt_code_callable((const void *)listener->customCbs.resetListenerCallback)) return E_INVALIDARG;
        tt::AppCall app;
        return listener->customCbs.resetListenerCallback(listener->customInstance, error);
    }
    return S_OK;
}

static HRESULT accept_nmf_server_preamble(WS_CHANNEL *ch, WS_ERROR *error) {
    (void)error;
    const int64_t deadline = ws_deadline_ns(ch->enableTimeouts ? ws_clamp_timeout(ch->connectTimeout) : 10000);
    WsNmfIo io{ ch->sockFd, ch->tls, ch->pipeHandle, ch->pipeReadEv, ch->pipeWriteEv, ch->pipeWakeEvent, nullptr };
    WsSspiPtr sspi;
    bool sspiUpgraded = false;
    while (true) {
        BYTE rec = 0;
        if (FAILED(nmf_io_read_exact(io, &rec, 1, deadline))) return WS_E_ENDPOINT_DISCONNECTED;
        if (rec == 0x00) { /* Version */
            BYTE ver[2];
            if (FAILED(nmf_io_read_exact(io, ver, 2, deadline))) return WS_E_INVALID_FORMAT;
        } else if (rec == 0x01) { /* Mode */
            BYTE mode = 0;
            if (FAILED(nmf_io_read_exact(io, &mode, 1, deadline))) return WS_E_INVALID_FORMAT;
        } else if (rec == 0x02) { /* Via */
            uint32_t ulen = 0;
            if (FAILED(nmf_io_read_mbint31(io, &ulen, deadline))) return WS_E_INVALID_FORMAT;
            std::string via;
            uint32_t rem = ulen;
            while (rem > 0) {
                uint32_t step = rem > 4096u ? 4096u : rem;
                size_t cur_sz = via.size(), next_sz = 0;
                if (__builtin_add_overflow(cur_sz, (size_t)step, &next_sz) || !tt::try_str_reserve(via, next_sz))
                    return E_OUTOFMEMORY;
                via.resize(next_sz);
                if (FAILED(nmf_io_read_exact(io, (BYTE *)via.data() + cur_sz, step, deadline)))
                    return WS_E_INVALID_FORMAT;
                rem -= step;
            }
            size_t u16_probe = 0;
            if (__builtin_mul_overflow(via.size(), sizeof(char16_t), &u16_probe) ||
                __builtin_add_overflow(u16_probe, (size_t)64u, &u16_probe) ||
                !tt::try_alloc_probe(u16_probe))
                return E_OUTOFMEMORY;
            std::u16string url = utf8_to_utf16(via.data(), via.size());
            ch->urlUtf8.swap(via);
            tt::SysvScopedLock l(ch->lock);   /* (as in channel_parse_url) */
            ch->urlUtf16.swap(url);
        } else if (rec == 0x03) { /* KnownEncoding */
            BYTE enc = 0;
            if (FAILED(nmf_io_read_exact(io, &enc, 1, deadline))) return WS_E_INVALID_FORMAT;
            if (enc == 0x00) { ch->envelopeVersion = WS_ENVELOPE_VERSION_SOAP_1_1; ch->encoding = WS_ENCODING_XML_UTF8; }
            else if (enc == 0x03) { ch->envelopeVersion = WS_ENVELOPE_VERSION_SOAP_1_2; ch->encoding = WS_ENCODING_XML_UTF8; }
            else if (enc == 0x07) { ch->envelopeVersion = WS_ENVELOPE_VERSION_SOAP_1_2; ch->encoding = WS_ENCODING_XML_BINARY_1; }
            else if (enc == 0x08) { ch->envelopeVersion = WS_ENVELOPE_VERSION_SOAP_1_2; ch->encoding = WS_ENCODING_XML_BINARY_SESSION_1; }
        } else if (rec == 0x09) { /* UpgradeRequestRecord */
            uint32_t plen = 0;
            if (FAILED(nmf_io_read_mbint31(io, &plen, deadline)) || plen > 256) return WS_E_INVALID_FORMAT;
            std::string proto(plen, '\0');
            if (plen && FAILED(nmf_io_read_exact(io, (BYTE *)proto.data(), plen, deadline))) return WS_E_INVALID_FORMAT;
            if (sspiUpgraded || !ch->security.sspi || proto != "application/negotiate")
                return WS_E_SECURITY_VERIFICATION_FAILURE;
            BYTE upgAck = 0x0Au; /* UpgradeResponseRecord */
            if (!nmf_io_raw_write_all(io, &upgAck, 1, deadline)) return WS_E_ENDPOINT_DISCONNECTED;
            HRESULT hr = ws_sspi_server_handshake(io, ch->security, deadline, sspi);
            if (FAILED(hr)) return hr;
            io.sspi = sspi.get();
            sspiUpgraded = true;
        } else if (rec == 0x0C) { /* PreambleEnd */
            if (ch->security.sspi && !sspiUpgraded) return WS_E_SECURITY_VERIFICATION_FAILURE;
            BYTE ack = 0x0B; /* PreambleAck */
            if (!nmf_io_write_all(io, &ack, 1, deadline)) return WS_E_ENDPOINT_DISCONNECTED;
            {
                tt::SysvScopedLock l(ch->lock);
                ch->sspi = sspi.release();
                ch->nmfPreambleDone = true;
            }
            return S_OK;
        } else {
            return WS_E_INVALID_FORMAT;
        }
    }
}

HRESULT WINAPI WsAcceptChannel(WS_LISTENER *listener, WS_CHANNEL *channel,
                               const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    ws_drain_retired();
    if (!listener) return E_INVALIDARG;
    ListenerRef lref(listener);
    if (!channel) return E_INVALIDARG;
    ChannelRef cref(channel);
    if (!lref || !cref) return E_INVALIDARG;
    if (channel->state != WS_CHANNEL_STATE_CREATED) return WS_E_INVALID_OPERATION;
    if (channel->security.bound) return E_INVALIDARG;   /* WsCreateChannel made it, for a client */

    if (listener->isCustom && listener->customCbs.acceptChannelCallback && listener->customInstance) {
        if (listener->state != WS_LISTENER_STATE_OPEN) return WS_E_INVALID_OPERATION;
        if (!tt_code_callable((const void *)listener->customCbs.acceptChannelCallback)) return E_INVALIDARG;
        HRESULT hr;
        { tt::AppCall app; hr = listener->customCbs.acceptChannelCallback(listener->customInstance, channel->customInstance, asyncContext, error); }
        if (SUCCEEDED(hr)) channel->state = WS_CHANNEL_STATE_OPEN;
        return hr;
    }

    /* the channel stays while it waits for a connection; an abort, a close or a free of it ends the wait */
    ChannelIoScope call;
    if (!call) return E_OUTOFMEMORY;
    HRESULT hr = call->open(channel);
    if (FAILED(hr)) return hr;
    if (call->active) cref.release();
    tt::KeepErrno keep_errno;
    {
        tt::SysvScopedLock l(channel->lock);
        if (channel->aborted) return WS_E_OPERATION_ABORTED;
        if (channel->wakeFd < 0) channel->wakeFd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        if (channel->wakeFd < 0) return WS_E_OTHER;
    }

    bool isPipe = false;
    pid_t self = 0;
    int lfd = -1;
    int wakeFd = -1;
    HANDLE hPipe = nullptr;
    HANDLE listPipeWake = nullptr;
    std::u16string pname;
    {
        tt::SysvScopedLock l(listener->lock);
        isPipe = (listener->channelBinding == WS_NAMEDPIPE_CHANNEL_BINDING);
        if (listener->closing || listener->state != WS_LISTENER_STATE_OPEN ||
            (isPipe ? listener->pipeName.empty() : listener->listenFd < 0))
            return listener->closing ? WS_E_OPERATION_ABORTED : WS_E_INVALID_OPERATION;
        if ((isPipe && !tt::try_str_reserve(pname, listener->pipeName.size())) ||
            !tt::try_vec_grow(listener->acceptors.tids, listener->acceptors.tids.size() + 1))
            return E_OUTOFMEMORY;
        listener->acceptors.enter();
        self = listener->acceptors.tids.back();
        lfd = listener->listenFd;
        wakeFd = listener->wakePipe[0];
        hPipe = isPipe ? std::exchange(listener->pipeFirst, nullptr) : nullptr;
        listPipeWake = listener->pipeWakeEvent;
        if (isPipe) pname = listener->pipeName;
    }

    auto release_acceptor = [&]() {
        tt::SysvScopedLock l(listener->lock);
        listener->acceptors.leave(self);
        if (listener->acceptors.idle()) pthread_cond_broadcast(&listener->cond);
    };

    if (isPipe) {
        const auto &k = ws_k32();
        if (!k.CreateNamedPipeW || !k.ConnectNamedPipe || !k.CreateEventW || !k.WaitForMultipleObjects || !k.GetOverlappedResult || !k.CloseHandle) {
            release_acceptor();
            return WS_E_NOT_SUPPORTED;
        }
        HANDLE chWake = k.CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE rEv = k.CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE wEv = k.CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE opEv = k.CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!chWake || !rEv || !wEv || !opEv) {
            if (hPipe) k.CloseHandle(hPipe);
            if (chWake) k.CloseHandle(chWake);
            if (rEv) k.CloseHandle(rEv);
            if (wEv) k.CloseHandle(wEv);
            if (opEv) k.CloseHandle(opEv);
            release_acceptor();
            return E_OUTOFMEMORY;
        }
        bool aborted = false;
        {
            tt::SysvScopedLock l(channel->lock);
            if (channel->aborted) aborted = true;
            else channel->pipeWakeEvent = chWake;
        }
        if (aborted) {
            if (hPipe) k.CloseHandle(hPipe);
            k.CloseHandle(chWake); k.CloseHandle(rEv); k.CloseHandle(wEv); k.CloseHandle(opEv);
            release_acceptor();
            return WS_E_OPERATION_ABORTED;
        }
        if (!hPipe) {
            hPipe = k.CreateNamedPipeW((const WCHAR *)pname.c_str(),
                                       0x00000003u | 0x40000000u, 0, 255u, 65536u, 65536u, 0, nullptr);
            if (hPipe == INVALID_HANDLE_VALUE) hPipe = nullptr;
        }
        HRESULT acceptHr = S_OK;
        if (!hPipe) {
            acceptHr = WS_E_OTHER;
        } else {
            auto *st = pipe_io_stage_alloc(0);
            if (!st) {
                acceptHr = E_OUTOFMEMORY;
            } else {
                st->hPipe = hPipe;
                st->pipeObj = tt_handle_get(hPipe, TT_OBJ_FILE);
                st->abandonPipeObj = tt_handle_get(hPipe, TT_OBJ_FILE);
                st->ov = {};
                st->ov.hEvent = opEv;
                st->done = 0;
                st->pending = false;
                st->next_retired = nullptr;
                tt::UnwindUndo st_undo(st, pipe_io_stage_cleanup, /*at_end=*/false);
                tt::UnwindUndo st_end(st, pipe_io_stage_retire_at_end, /*at_end=*/true);
                st->pending = true;
                BOOL ok = k.ConnectNamedPipe(hPipe, &st->ov);
                if (!ok) {
                    DWORD err = k.GetLastError ? k.GetLastError() : 0;
                    if (err == 535u /* ERROR_PIPE_CONNECTED */) {
                        st->pending = false;
                        ok = TRUE;
                    } else if (err == 997u /* ERROR_IO_PENDING */) {
                        HANDLE hs[3] = { opEv, listPipeWake, chWake };
                        DWORD wr = k.WaitForMultipleObjects(3, hs, FALSE, 0xFFFFFFFFu);
                        bool need_cancel = true;
                        if (wr == 0 /* WAIT_OBJECT_0 */) {
                            ok = k.GetOverlappedResult(hPipe, &st->ov, &st->done, FALSE);
                            if (ok) {
                                need_cancel = false;
                            } else {
                                DWORD gerr = k.GetLastError ? k.GetLastError() : 0;
                                if (gerr != 996u /* ERROR_IO_INCOMPLETE */) need_cancel = false;
                            }
                        }
                        if (need_cancel) {
                            if (k.CancelIoEx) k.CancelIoEx(hPipe, &st->ov);
                            k.GetOverlappedResult(hPipe, &st->ov, &st->done, TRUE);
                            ok = FALSE;
                            acceptHr = WS_E_OPERATION_ABORTED;
                        }
                        st->pending = false;
                    } else {
                        st->pending = false;
                        acceptHr = WS_E_OPERATION_ABORTED;
                    }
                } else {
                    st->pending = false;
                }
                if (!ok && SUCCEEDED(acceptHr)) acceptHr = WS_E_OPERATION_ABORTED;
                tt_object *dropPipe = nullptr;
                tt_object *dropPin = nullptr;
                {
                    tt::NoStop ns;
                    dropPipe = st->abandonPipeObj;
                    st->abandonPipeObj = nullptr;
                    dropPin = st->pipeObj;
                    st->pipeObj = nullptr;
                    st_end.end();
                    st_undo.end();
                }
                tt_heap_free(st->alloc_base);
                if (dropPipe) tt_object_release(dropPipe);
                if (dropPin) tt_object_release(dropPin);
            }
        }
        k.CloseHandle(opEv);
        if (SUCCEEDED(acceptHr)) {
            /* Pre-create next listening instance so back-to-back clients connect without racing */
            tt::SysvScopedLock l(listener->lock);
            if (!listener->closing && !listener->pipeFirst) {
                HANDLE hNext = k.CreateNamedPipeW((const WCHAR *)pname.c_str(),
                                                  0x00000003u | 0x40000000u, 0, 255u, 65536u, 65536u, 0, nullptr);
                if (hNext != INVALID_HANDLE_VALUE) listener->pipeFirst = hNext;
            }
        }
        release_acceptor();
        {
            tt::SysvScopedLock l(channel->lock);
            if (channel->wakeFd >= 0) { close(channel->wakeFd); channel->wakeFd = -1; }
            if (channel->aborted) acceptHr = WS_E_OPERATION_ABORTED;
            if (SUCCEEDED(acceptHr) && hPipe) {
                channel->pipeHandle = hPipe;
                channel->pipeReadEv = rEv;
                channel->pipeWriteEv = wEv;
                channel->isServerSide = true;
            } else {
                if (channel->pipeWakeEvent == chWake) channel->pipeWakeEvent = nullptr;
            }
        }
        if (FAILED(acceptHr) || !hPipe) {
            if (hPipe) k.CloseHandle(hPipe);
            k.CloseHandle(chWake); k.CloseHandle(rEv); k.CloseHandle(wEv);
            return FAILED(acceptHr) ? acceptHr : WS_E_OPERATION_ABORTED;
        }
        hr = accept_nmf_server_preamble(channel, error);
        if (FAILED(hr)) {
            call->closeAfter = true;
            return hr;
        }
        return channel_opened(channel);
    }

    if (listener->channelBinding == WS_UDP_CHANNEL_BINDING) {
        /* Share dup of UDP socket */
        int dupFd = fcntl(lfd, F_DUPFD_CLOEXEC, 0);
        release_acceptor();
        if (dupFd < 0) return WS_E_OTHER;
        {
            tt::SysvScopedLock l(channel->lock);
            channel->sockFd = dupFd;
            channel->isServerSide = true;
        }
        return channel_opened(channel);
    }

    struct pollfd pfds[3]{};
    pfds[0].fd = lfd;
    pfds[0].events = POLLIN;
    pfds[1].fd = wakeFd;
    pfds[1].events = POLLIN;
    pfds[2].fd = channel->wakeFd;
    pfds[2].events = POLLIN;

    int acceptedFd = -1;
    HRESULT acceptHr = S_OK;
    while (true) {
        int r = tt_poll_eintr(pfds, 3, -1);
        if (r < 0) {
            acceptHr = WS_E_OPERATION_ABORTED;
            break;
        }
        if ((pfds[1].revents | pfds[2].revents) & POLLIN) {
            acceptHr = WS_E_OPERATION_ABORTED;
            break;
        }
        if (pfds[0].revents & POLLIN) {
            int cfd = accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
            if (cfd < 0) {
                if (errno == EINTR || errno == EAGAIN) continue;
                acceptHr = WS_E_OPERATION_ABORTED;
                break;
            }
            acceptedFd = cfd;
            break;
        }
        if (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
            acceptHr = WS_E_OPERATION_ABORTED;
            break;
        }
    }
    release_acceptor();
    {   /* from here on an abort shuts the connection */
        tt::SysvScopedLock l(channel->lock);
        close(channel->wakeFd);
        channel->wakeFd = -1;
        if (channel->aborted) acceptHr = WS_E_OPERATION_ABORTED;
        else if (acceptedFd >= 0) {
            channel->sockFd = acceptedFd;
            channel->isServerSide = true;
        }
    }
    if (FAILED(acceptHr) && acceptedFd >= 0) close(acceptedFd);

    if (FAILED(acceptHr) || acceptedFd < 0) return FAILED(acceptHr) ? acceptHr : WS_E_OPERATION_ABORTED;

    int one = 1;
    setsockopt(acceptedFd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (channel->binding == WS_TCP_CHANNEL_BINDING) {
        hr = accept_nmf_server_preamble(channel, error);
        if (FAILED(hr)) {
            call->closeAfter = true;
            return hr;
        }
    }
    return channel_opened(channel);
}

/* =========================================================================
 * Service Proxy (WS_SERVICE_PROXY)
 * ========================================================================= */

struct WS_SERVICE_PROXY {
    uint32_t magic = MAGIC_PROXY;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    WS_SERVICE_PROXY_STATE state = WS_SERVICE_PROXY_STATE_CREATED;
    WS_CHANNEL *channel = nullptr;
    bool channelFreed = false;
    ULONG callTimeout = 30000;
    ULONG maxCallPoolSize = 16;
    ULONG maxPendingCalls = 16;
    ULONG maxCloseTimeout = 30000;
    WORD faultLangId = 0x0409;
    HRESULT badSecurity = S_OK, badAddress = S_OK;   /* what WsCall says about an http proxy: only there does Windows make its channel */
    std::unordered_set<ULONG> abandonedCalls;

    ~WS_SERVICE_PROXY() {
        if (channel && !channelFreed) ws_free_channel_nodrain(channel);
        pthread_mutex_destroy(&lock);
    }
};


static HRESULT apply_proxy_properties(WS_SERVICE_PROXY *p, const WS_PROXY_PROPERTY *props, ULONG count) {
    if (count > 0 && (!props || !probe_read_t(props, count))) return E_INVALIDARG;
    for (ULONG i = 0; i < count; ++i) {
        WS_PROXY_PROPERTY pr{};
        if (!ws_take(props + i, &pr) || !pr.value || !probe_read(pr.value, pr.valueSize)) return E_INVALIDARG;
        switch (pr.id) {
            case WS_PROXY_PROPERTY_CALL_TIMEOUT:
                if (pr.valueSize != sizeof(ULONG) || !ws_peek_raw(&p->callTimeout, pr.value, sizeof(ULONG))) return E_INVALIDARG;
                break;
            case WS_PROXY_PROPERTY_MAX_CALL_POOL_SIZE:
                if (pr.valueSize != sizeof(ULONG) || !ws_peek_raw(&p->maxCallPoolSize, pr.value, sizeof(ULONG))) return E_INVALIDARG;
                break;
            case WS_PROXY_PROPERTY_MAX_PENDING_CALLS:
                if (pr.valueSize != sizeof(ULONG) || !ws_peek_raw(&p->maxPendingCalls, pr.value, sizeof(ULONG))) return E_INVALIDARG;
                break;
            case WS_PROXY_PROPERTY_MAX_CLOSE_TIMEOUT:
                if (pr.valueSize != sizeof(ULONG) || !ws_peek_raw(&p->maxCloseTimeout, pr.value, sizeof(ULONG))) return E_INVALIDARG;
                break;
            case WS_PROXY_FAULT_LANG_ID:
                if (pr.valueSize != sizeof(WORD) || !ws_peek_raw(&p->faultLangId, pr.value, sizeof(WORD))) return E_INVALIDARG;
                break;
            case WS_PROXY_PROPERTY_MESSAGE_PROPERTIES:
                break;
            default:
                return E_INVALIDARG;
        }
    }
    return S_OK;
}

HRESULT WINAPI WsCreateServiceProxy(WS_CHANNEL_TYPE channelType, WS_CHANNEL_BINDING channelBinding,
                                    const WS_SECURITY_DESCRIPTION *securityDescription,
                                    const WS_PROXY_PROPERTY *proxyProperties, ULONG proxyPropertyCount,
                                    const WS_CHANNEL_PROPERTY *channelProperties, ULONG channelPropertyCount,
                                    WS_SERVICE_PROXY **serviceProxy, WS_ERROR *error) {
    if (!probe_write_t(serviceProxy) || !tt::com_clear(serviceProxy)) return E_INVALIDARG;

    WS_SERVICE_PROXY *p = new (std::nothrow) WS_SERVICE_PROXY();
    if (!p) return E_OUTOFMEMORY;
    HRESULT hr = apply_proxy_properties(p, proxyProperties, proxyPropertyCount);
    if (channelBinding == WS_HTTP_CHANNEL_BINDING) {
        ChannelSecurity s;
        p->badSecurity = read_security(securityDescription, channelBinding, false, &s);
        if (FAILED(p->badSecurity) && !s.malformed) securityDescription = nullptr;
    }
    if (SUCCEEDED(hr)) {
        hr = WsCreateChannel(channelType, channelBinding, channelProperties, channelPropertyCount,
                             securityDescription, &p->channel, error);
    }
    if (FAILED(hr)) { delete p; return hr; }
    ws_obj_register(p, MAGIC_PROXY);
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(serviceProxy), p)) {
        ws_obj_unregister(p, MAGIC_PROXY);
        delete p;
        return E_INVALIDARG;
    }
    return S_OK;
}

static WS_CHANNEL_BINDING binding_for_template(WS_BINDING_TEMPLATE_TYPE t) {
    switch (t) {
        case WS_TCP_BINDING_TEMPLATE_TYPE:
        case WS_TCP_SSPI_BINDING_TEMPLATE_TYPE:
        case WS_TCP_SSPI_USERNAME_BINDING_TEMPLATE_TYPE:
        case WS_TCP_SSPI_KERBEROS_APREQ_BINDING_TEMPLATE_TYPE:
        case WS_TCP_SSPI_USERNAME_SECURITY_CONTEXT_BINDING_TEMPLATE_TYPE:
        case WS_TCP_SSPI_KERBEROS_APREQ_SECURITY_CONTEXT_BINDING_TEMPLATE_TYPE:
            return WS_TCP_CHANNEL_BINDING;
        default:
            return WS_HTTP_CHANNEL_BINDING;
    }
}

/* A binding template (credentials included) and its policy description from wsutil, joined to what WsCreateServiceProxy
 * takes, on the heap. Both begin with the channel's properties; those with bindings go on with the security properties and,
 * for each binding, its properties and then words: credentials in the template, the usage in the description. */
static HRESULT read_template(WS_BINDING_TEMPLATE_TYPE type, const void *templ, ULONG templSize, const void *policy, ULONG policySize,
                             WS_HEAP *heap, WS_CHANNEL_PROPERTIES *channelProps, const WS_SECURITY_DESCRIPTION **security) {
    struct Props { void *p; ULONG count; };
    static_assert(sizeof(Props) == sizeof(WS_CHANNEL_PROPERTIES) && sizeof(Props) == sizeof(WS_SECURITY_PROPERTIES) &&
                  sizeof(Props) == sizeof(WS_SECURITY_BINDING_PROPERTIES) && sizeof(WS_CHANNEL_PROPERTY) == sizeof(WS_SECURITY_PROPERTY) &&
                  sizeof(WS_CHANNEL_PROPERTY) == sizeof(WS_SECURITY_BINDING_PROPERTY));
    *channelProps = {};
    *security = nullptr;
    auto join = [&](size_t off, size_t templOff, Props *out) -> HRESULT {
        Props a{}, b{};
        if (policy && !ws_peek_raw(&a, (const BYTE *)policy + off, sizeof a)) return E_INVALIDARG;
        if (templ && !ws_peek_raw(&b, (const BYTE *)templ + templOff, sizeof b)) return E_INVALIDARG;
        size_t bytes = 0;
        if (!a.count) a.p = nullptr;
        if (!b.count) b.p = nullptr;
        if (!tt::checked_mul((size_t)a.count + b.count, sizeof(WS_CHANNEL_PROPERTY), &bytes) || (a.count && !probe_read_t((const WS_CHANNEL_PROPERTY *)a.p, a.count)) ||
            (b.count && !probe_read_t((const WS_CHANNEL_PROPERTY *)b.p, b.count)))
            return E_INVALIDARG;
        if (!bytes) return S_OK;
        auto *all = (WS_CHANNEL_PROPERTY *)heap_alloc_zero(heap, bytes);
        if (!all) return WS_E_QUOTA_EXCEEDED;
        if (a.count && !ws_peek_raw(all, a.p, a.count * sizeof *all)) return E_INVALIDARG;
        if (b.count && !ws_peek_raw(all + a.count, b.p, b.count * sizeof *all)) return E_INVALIDARG;
        out->p = all;
        out->count = a.count + b.count;
        return S_OK;
    };
    if ((ULONG)type > WS_TCP_SSPI_KERBEROS_APREQ_SECURITY_CONTEXT_BINDING_TEMPLATE_TYPE) return E_INVALIDARG;
    /* Windows takes only the exact sizes (in pointers, for both arches) */
    static constexpr BYTE kTempl[] = { 2, 7, 7, 10, 12, 10, 2, 7, 12, 10, 16, 14, 16, 14 }, kPolicy[] = { 2, 6, 6, 8, 9, 9, 2, 6, 9, 9, 14, 14, 14, 14 };
    if (templ && (templSize != kTempl[type] * sizeof(void *) || !probe_read(templ, templSize))) return E_INVALIDARG;
    if (policy && (policySize != kPolicy[type] * sizeof(void *) || !probe_read(policy, policySize))) return E_INVALIDARG;
    ULONG bindings[2];
    size_t n = 0;
    switch (type) {
        case WS_HTTP_BINDING_TEMPLATE_TYPE: case WS_TCP_BINDING_TEMPLATE_TYPE: break;
        case WS_HTTP_SSL_BINDING_TEMPLATE_TYPE: case WS_HTTP_SSL_HEADER_AUTH_BINDING_TEMPLATE_TYPE:
            bindings[n++] = WS_SSL_TRANSPORT_SECURITY_BINDING_TYPE;
            if (type == WS_HTTP_SSL_BINDING_TEMPLATE_TYPE) break;
            [[fallthrough]];
        case WS_HTTP_HEADER_AUTH_BINDING_TEMPLATE_TYPE: bindings[n++] = WS_HTTP_HEADER_AUTH_SECURITY_BINDING_TYPE; break;
        case WS_TCP_SSPI_BINDING_TEMPLATE_TYPE: bindings[n++] = WS_TCP_SSPI_TRANSPORT_SECURITY_BINDING_TYPE; break;
        default: return WS_E_NOT_SUPPORTED;   /* (bug: went on without the security of the template) */
    }
    const size_t head = (n ? 2 : 1) * sizeof(Props), step = sizeof(Props) + sizeof(void *);
    HRESULT hr = join(0, 0, (Props *)channelProps);
    if (FAILED(hr) || !n) return hr;

    /* (WS_HTTP_HEADER_AUTH_ and WS_TCP_SSPI_TRANSPORT_SECURITY_BINDING have the same layout: the binding and a credential) */
    struct Desc { WS_SECURITY_DESCRIPTION d; WS_SECURITY_BINDING *list[2]; WS_SSL_TRANSPORT_SECURITY_BINDING b[2]; };
    auto *desc = (Desc *)heap_alloc_zero(heap, sizeof(Desc));
    if (!desc) return WS_E_QUOTA_EXCEEDED;
    Props sec{};
    hr = join(sizeof(Props), sizeof(Props), &sec);
    for (size_t i = 0; SUCCEEDED(hr) && i < n; ++i) {
        Props pr{};
        hr = join(head + i * sizeof(Props), head + i * step, &pr);
        desc->b[i].binding = { bindings[i], (WS_SECURITY_BINDING_PROPERTY *)pr.p, pr.count };
        if (templ && !ws_peek_raw(&desc->b[i].localCertCredential, (const BYTE *)templ + head + i * step + sizeof(Props), sizeof(void *)))
            return E_INVALIDARG;
        desc->list[i] = &desc->b[i].binding;
    }
    if (FAILED(hr)) return hr;
    desc->d = { desc->list, (ULONG)n, (WS_SECURITY_PROPERTY *)sec.p, sec.count };
    *security = &desc->d;
    return S_OK;
}

HRESULT WINAPI WsCreateServiceProxyFromTemplate(WS_CHANNEL_TYPE channelType,
                                                const WS_PROXY_PROPERTY *properties, ULONG propertyCount,
                                                WS_BINDING_TEMPLATE_TYPE templateType,
                                                void *templateValue, ULONG templateSize,
                                                const void *templateDescription, ULONG templateDescriptionSize,
                                                WS_SERVICE_PROXY **serviceProxy, WS_ERROR *error) {
    if (!probe_write_t(serviceProxy) || !tt::com_clear(serviceProxy)) return E_INVALIDARG;
    if (!templateDescription) return E_INVALIDARG;
    WS_HEAP *tmp = nullptr;
    WS_CHANNEL_PROPERTIES chProps{};
    const WS_SECURITY_DESCRIPTION *security = nullptr;
    HRESULT hr = WsCreateHeap(1024 * 1024, 0, nullptr, 0, &tmp, error);
    if (SUCCEEDED(hr)) hr = read_template(templateType, templateValue, templateSize, templateDescription, templateDescriptionSize, tmp, &chProps, &security);
    if (SUCCEEDED(hr)) hr = WsCreateServiceProxy(channelType, binding_for_template(templateType), security, properties, propertyCount,
                                                 chProps.properties, chProps.propertyCount, serviceProxy, error);
    if (tmp) WsFreeHeap(tmp);
    return hr;
}

static void destroy_proxy(WS_SERVICE_PROXY *serviceProxy) {
    serviceProxy->magic = 0;
    delete serviceProxy;
}
using ProxyRef = WsObjRef<WS_SERVICE_PROXY, MAGIC_PROXY, destroy_proxy>;

void WINAPI WsFreeServiceProxy(WS_SERVICE_PROXY *serviceProxy) {
    {
        ProxyRef pin(serviceProxy);
        if (pin) {
            bool destroyNow = false;
            if (ws_obj_begin_free(serviceProxy, MAGIC_PROXY, &destroyNow) && serviceProxy->channel) {
                serviceProxy->channelFreed = true;
                ws_free_channel_nodrain(serviceProxy->channel);
            }
        }
    }
    ws_drain_retired();
}

HRESULT WINAPI WsOpenServiceProxy(WS_SERVICE_PROXY *serviceProxy, const WS_ENDPOINT_ADDRESS *address,
                                  const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!serviceProxy) return E_INVALIDARG;
    ProxyRef pref(serviceProxy);
    if (!pref) return E_INVALIDARG;
    if (serviceProxy->state != WS_SERVICE_PROXY_STATE_CREATED) return WS_E_INVALID_OPERATION;
    WS_CHANNEL *ch = serviceProxy->channel;
    ChannelRef cref(ch);
    if (!cref) return WS_E_INVALID_OPERATION;
    HRESULT hr = WsOpenChannel(ch, address, asyncContext, error);
    const bool otherScheme = hr == WS_E_INVALID_ENDPOINT_URL && ch->binding == WS_HTTP_CHANNEL_BINDING &&
                             ch->scheme == (ch->security.ssl ? WS_URL_HTTP_SCHEME_TYPE : WS_URL_HTTPS_SCHEME_TYPE);
    serviceProxy->badAddress = otherScheme ? hr : S_OK;
    if (otherScheme) hr = S_OK;
    if (SUCCEEDED(hr)) serviceProxy->state = WS_SERVICE_PROXY_STATE_OPEN;
    return hr;
}

HRESULT WINAPI WsCloseServiceProxy(WS_SERVICE_PROXY *serviceProxy, const WS_ASYNC_CONTEXT *asyncContext,
                                   WS_ERROR *error) {
    if (!serviceProxy) return E_INVALIDARG;
    ProxyRef pref(serviceProxy);
    if (!pref) return E_INVALIDARG;
    HRESULT hr = WsCloseChannel(serviceProxy->channel, asyncContext, error);
    serviceProxy->state = WS_SERVICE_PROXY_STATE_CLOSED;
    return hr;
}

HRESULT WINAPI WsAbortServiceProxy(WS_SERVICE_PROXY *serviceProxy, WS_ERROR *error) {
    if (!serviceProxy) return E_INVALIDARG;
    ProxyRef pref(serviceProxy);
    if (!pref) return E_INVALIDARG;
    HRESULT hr = WsAbortChannel(serviceProxy->channel, error);
    serviceProxy->state = WS_SERVICE_PROXY_STATE_FAULTED;
    return hr;
}

HRESULT WINAPI WsResetServiceProxy(WS_SERVICE_PROXY *serviceProxy, WS_ERROR *error) {
    if (!serviceProxy) return E_INVALIDARG;
    ProxyRef pref(serviceProxy);
    if (!pref) return E_INVALIDARG;
    HRESULT hr = WsResetChannel(serviceProxy->channel, error);
    if (SUCCEEDED(hr)) {
        serviceProxy->state = WS_SERVICE_PROXY_STATE_CREATED;
        serviceProxy->abandonedCalls.clear();
    }
    return hr;
}

HRESULT WINAPI WsGetServiceProxyProperty(WS_SERVICE_PROXY *serviceProxy, WS_PROXY_PROPERTY_ID id,
                                         void *value, ULONG valueSize, WS_ERROR *error) {
    if (!serviceProxy) return E_INVALIDARG;
    ProxyRef pref(serviceProxy);
    if (!pref || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    switch (id) {
        case WS_PROXY_PROPERTY_CALL_TIMEOUT:
            return E_INVALIDARG; /* write-only on Windows */
        case WS_PROXY_PROPERTY_MAX_CALL_POOL_SIZE:
            if (valueSize != sizeof(ULONG)) return E_INVALIDARG;
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(value), serviceProxy->maxCallPoolSize) ? S_OK : E_INVALIDARG;
        case WS_PROXY_PROPERTY_STATE:
            if (valueSize != sizeof(WS_SERVICE_PROXY_STATE)) return E_INVALIDARG;
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(value), (uint32_t)serviceProxy->state) ? S_OK : E_INVALIDARG;
        case WS_PROXY_PROPERTY_MAX_PENDING_CALLS:
            if (valueSize != sizeof(ULONG)) return E_INVALIDARG;
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(value), serviceProxy->maxPendingCalls) ? S_OK : E_INVALIDARG;
        case WS_PROXY_PROPERTY_MAX_CLOSE_TIMEOUT:
            if (valueSize != sizeof(ULONG)) return E_INVALIDARG;
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(value), serviceProxy->maxCloseTimeout) ? S_OK : E_INVALIDARG;
        case WS_PROXY_FAULT_LANG_ID:
            if (valueSize != sizeof(WORD)) return E_INVALIDARG;
            return ws_poke_raw(value, &serviceProxy->faultLangId, sizeof(WORD)) ? S_OK : E_INVALIDARG;
        default:
            return E_INVALIDARG;
    }
}

HRESULT WINAPI WsAbandonCall(WS_SERVICE_PROXY *serviceProxy, ULONG callId, WS_ERROR *error) {
    if (!serviceProxy) return E_INVALIDARG;
    ProxyRef pref(serviceProxy);
    if (!pref) return E_INVALIDARG;
    tt::SysvScopedLock l(serviceProxy->lock);
    if (serviceProxy->abandonedCalls.count(callId)) return S_OK;
    if (!tt::try_hash_insert_probe(serviceProxy->abandonedCalls)) return E_OUTOFMEMORY;
    serviceProxy->abandonedCalls.insert(callId);
    return S_OK;
}

struct WsGuestBuf {
    uint8_t *p = nullptr;
    size_t n = 0;
    tt::UnwindUndo undo;
    static void free_guest(void *raw) { if (raw) tt_heap_free(raw); }
    __attribute__((always_inline)) WsGuestBuf() : undo((void *)nullptr, free_guest) {}
    __attribute__((always_inline)) ~WsGuestBuf() { undo.end(); if (p) tt_heap_free(p); }
    WsGuestBuf(const WsGuestBuf &) = delete;
    WsGuestBuf &operator=(const WsGuestBuf &) = delete;
    bool alloc_zero(size_t sz) {
        undo.held(nullptr);
        if (p) { tt_heap_free(p); p = nullptr; n = 0; }
        if (!sz) return true;
        p = (uint8_t *)tt_heap_alloc(sz, true);
        if (!p) return false;
        n = sz;
        undo.held(p);
        return true;
    }
    uint8_t *data() { return p; }
    size_t size() const { return n; }
    bool empty() const { return n == 0; }
};

struct WsFallibleBuf {
    uint8_t *p = nullptr;
    size_t n = 0;
    tt::UnwindUndo undo;
    static void free_raw(void *raw) { free(raw); }
    __attribute__((always_inline)) WsFallibleBuf() : undo((void *)nullptr, free_raw) {}
    __attribute__((always_inline)) ~WsFallibleBuf() { undo.end(); free(p); }
    WsFallibleBuf(const WsFallibleBuf &) = delete;
    WsFallibleBuf &operator=(const WsFallibleBuf &) = delete;
    bool alloc_zero(size_t sz) {
        undo.held(nullptr);
        free(p); p = nullptr; n = 0;
        if (!sz) return true;
        p = (uint8_t *)calloc(1, sz);
        if (!p) return false;
        n = sz;
        undo.held(p);
        return true;
    }
    uint8_t *data() { return p; }
    size_t size() const { return n; }
    bool empty() const { return n == 0; }
};

HRESULT WINAPI WsCall(WS_SERVICE_PROXY *serviceProxy, const WS_OPERATION_DESCRIPTION *operation,
                      const void **arguments, WS_HEAP *heap, const WS_CALL_PROPERTY *callProperties,
                      ULONG callPropertyCount, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    /* everything that describes the call is copied: other threads and the message callbacks may change it in the middle */
    WS_OPERATION_DESCRIPTION op;
    if (!serviceProxy) return E_INVALIDARG;
    ProxyRef pref(serviceProxy);
    if (!pref || !ws_take(operation, &op)) return E_INVALIDARG;
    operation = &op;
    if (serviceProxy->state != WS_SERVICE_PROXY_STATE_OPEN) return WS_E_INVALID_OPERATION;
    if (operation->parameterCount > 0 && (!arguments || !probe_read_t(arguments, operation->parameterCount)))
        return E_INVALIDARG;
    if (callPropertyCount > 0 && !probe_read_t(callProperties, callPropertyCount))
        return E_INVALIDARG;

    BOOL checkMu = TRUE;
    WS_PROXY_MESSAGE_CALLBACK_CONTEXT sendCb{}, recvCb{};
    ULONG callId = 0;
    for (ULONG i = 0; i < callPropertyCount; ++i) {
        WS_CALL_PROPERTY cp;
        if (!ws_take(&callProperties[i], &cp) || !cp.value || !probe_read(cp.value, cp.valueSize)) return E_INVALIDARG;
        if (cp.id == WS_CALL_PROPERTY_CHECK_MUST_UNDERSTAND && cp.valueSize == sizeof(BOOL)) {
            if (!ws_peek_raw(&checkMu, cp.value, sizeof(BOOL))) return E_INVALIDARG;
        } else if (cp.id == WS_CALL_PROPERTY_SEND_MESSAGE_CONTEXT && cp.valueSize == sizeof(sendCb)) {
            if (!ws_peek_raw(&sendCb, cp.value, sizeof(sendCb))) return E_INVALIDARG;
            if (sendCb.callback && !tt_code_callable((const void *)sendCb.callback)) return E_INVALIDARG;
        } else if (cp.id == WS_CALL_PROPERTY_RECEIVE_MESSAGE_CONTEXT && cp.valueSize == sizeof(recvCb)) {
            if (!ws_peek_raw(&recvCb, cp.value, sizeof(recvCb))) return E_INVALIDARG;
            if (recvCb.callback && !tt_code_callable((const void *)recvCb.callback)) return E_INVALIDARG;
        } else if (cp.id == WS_CALL_PROPERTY_CALL_ID && cp.valueSize == sizeof(ULONG)) {
            if (!ws_peek_raw(&callId, cp.value, sizeof(ULONG))) return E_INVALIDARG;
        }
    }

    if (callId != 0) {
        bool aband = false;
        {
            tt::SysvScopedLock l(serviceProxy->lock);
            aband = serviceProxy->abandonedCalls.count(callId) != 0;
        }
        if (aband) return WS_E_OPERATION_ABANDONED;
    }

    WS_MESSAGE_DESCRIPTION inDesc, outDesc;
    if (op.inputMessageDescription) {
        if (!ws_take(op.inputMessageDescription, &inDesc)) return E_INVALIDARG;
        op.inputMessageDescription = &inDesc;
    }
    if (op.outputMessageDescription) {
        if (!ws_take(op.outputMessageDescription, &outDesc)) return E_INVALIDARG;
        op.outputMessageDescription = &outDesc;
    }

    if (FAILED(serviceProxy->badSecurity)) return serviceProxy->badSecurity;
    if (FAILED(serviceProxy->badAddress)) return serviceProxy->badAddress;

    /* (any callback may free the proxy) */
    WS_CHANNEL *const channel = serviceProxy->channel;
    ChannelRef cref(channel);
    if (!cref) return WS_E_INVALID_OPERATION;
    const int callTimeout = ws_clamp_timeout(serviceProxy->callTimeout);
    ChannelIoScope stay;
    if (!stay) return E_OUTOFMEMORY;
    stay->stay(channel);
    tt::CallRefs messages;   /* (freed also when a callback leaves the call) */
    auto free_message = [](void *m) { WsFreeMessage((WS_MESSAGE *)m); };
    WS_MESSAGE *reqMsg = nullptr, *repMsg = nullptr;
    HRESULT hr = WsCreateMessageForChannel(channel, nullptr, 0, &reqMsg, error);
    if (FAILED(hr)) return hr;
    messages.hold(reqMsg, free_message);
    hr = WsInitializeMessage(reqMsg, WS_REQUEST_MESSAGE, nullptr, error);
    if (SUCCEEDED(hr) && operation->inputMessageDescription && operation->inputMessageDescription->action) {
        hr = WsSetHeader(reqMsg, WS_ACTION_HEADER, WS_XML_STRING_TYPE, WS_WRITE_REQUIRED_VALUE,
                         operation->inputMessageDescription->action, sizeof(WS_XML_STRING), error);
    }
    if (SUCCEEDED(hr) && sendCb.callback) {
        if (!tt_code_callable((const void *)sendCb.callback)) hr = E_INVALIDARG;
        else { tt::AppCall app; hr = sendCb.callback(reqMsg, heap ? heap : reqMsg->heap, sendCb.state, error); }
    }

    /* Marshal input parameters into a temporary struct buffer if input body is WS_STRUCT_TYPE */
    WsFallibleBuf inBodyBuf;
    uint8_t inZeroDummy = 0;
    const void *inBodyPtr = nullptr;
    ULONG inBodySz = 0;
    if (SUCCEEDED(hr) && operation->inputMessageDescription && operation->inputMessageDescription->bodyElementDescription) {
        WS_ELEMENT_DESCRIPTION bedCopy;
        WS_STRUCT_DESCRIPTION sdCopy;
        const auto *bed = &bedCopy;
        if (!ws_take(inDesc.bodyElementDescription, &bedCopy)) {
            hr = E_INVALIDARG;
        } else if (bed->type == WS_STRUCT_TYPE) {
            if (!ws_take((const WS_STRUCT_DESCRIPTION *)bed->typeDescription, &sdCopy)) {
                hr = E_INVALIDARG;
            } else {
                const auto *sd = &sdCopy;
                if (operation->parameterCount > 0 && (!operation->parameterDescription || !probe_read_t(operation->parameterDescription, operation->parameterCount)))
                    hr = E_INVALIDARG;
                if (SUCCEEDED(hr) && sd->fieldCount > 0 && !probe_read_t(sd->fields, sd->fieldCount))
                    hr = E_INVALIDARG;
                if (SUCCEEDED(hr) && !inBodyBuf.alloc_zero(sd->size)) hr = E_OUTOFMEMORY;
                if (SUCCEEDED(hr)) {
                    for (USHORT i = 0; i < operation->parameterCount; ++i) {
                        WS_PARAMETER_DESCRIPTION pd;
                        if (!ws_take(&operation->parameterDescription[i], &pd)) { hr = E_INVALIDARG; break; }
                        if (pd.inputMessageIndex != 0xFFFF && pd.inputMessageIndex < sd->fieldCount) {
                            WS_FIELD_DESCRIPTION field;
                            const auto *f = &field;
                            const void *argSrc = nullptr;
                            if (!ws_take_at(sd->fields, pd.inputMessageIndex, &field) || !ws_take(&arguments[i], &argSrc)) { hr = E_INVALIDARG; break; }
                            if (pd.outputMessageIndex != 0xFFFF && argSrc) {
                                if (!ws_peek_raw(&argSrc, argSrc, sizeof(void *))) { hr = E_INVALIDARG; break; }
                            }
                            size_t endOff = 0;
                            if (pd.parameterType == WS_PARAMETER_TYPE_ARRAY_COUNT) {
                                if (argSrc && tt::checked_add((size_t)f->countOffset, sizeof(ULONG), &endOff) &&
                                    endOff <= inBodyBuf.size() && probe_read(argSrc, sizeof(ULONG)) &&
                                    !ws_peek_raw(inBodyBuf.data() + f->countOffset, argSrc, sizeof(ULONG))) { hr = E_INVALIDARG; break; }
                            } else if (pd.parameterType == WS_PARAMETER_TYPE_ARRAY) {
                                if (argSrc && tt::checked_add((size_t)f->offset, sizeof(void *), &endOff) &&
                                    endOff <= inBodyBuf.size() && probe_read(argSrc, sizeof(void *)) &&
                                    !ws_peek_raw(inBodyBuf.data() + f->offset, argSrc, sizeof(void *))) { hr = E_INVALIDARG; break; }
                            } else {
                                ULONG sz = (f->options & WS_FIELD_POINTER) ? (ULONG)sizeof(void *) : ws_type_size(f->type, f->typeDescription);
                                if (sz > 0 && argSrc && tt::checked_add((size_t)f->offset, (size_t)sz, &endOff) &&
                                    endOff <= inBodyBuf.size() && probe_read(argSrc, sz) &&
                                    !ws_peek_raw(inBodyBuf.data() + f->offset, argSrc, sz)) { hr = E_INVALIDARG; break; }
                            }
                        }
                    }
                    inBodyPtr = inBodyBuf.empty() ? &inZeroDummy : inBodyBuf.data();
                    inBodySz = (ULONG)inBodyBuf.size();
                }
            }
        } else if (operation->parameterCount > 0 && ws_take(&arguments[0], &inBodyPtr) && inBodyPtr) {
            inBodySz = ws_type_size(bed->type, bed->typeDescription);
        }
    }

    WS_ELEMENT_DESCRIPTION outBed;
    WS_STRUCT_DESCRIPTION outSdSnap{};
    WsFallibleBuf outBodyBuf;   /* (made here: once the request is out, nothing may end the call without its answer) */
    uint8_t zeroBodyDummy = 0;
    void *outBodyPtr = nullptr;
    bool hasOutSd = false;
    if (SUCCEEDED(hr) && operation->outputMessageDescription && outDesc.bodyElementDescription) {
        if (!ws_take(outDesc.bodyElementDescription, &outBed) ||
            (outBed.type == WS_STRUCT_TYPE && !ws_take((const WS_STRUCT_DESCRIPTION *)outBed.typeDescription, &outSdSnap))) {
            hr = E_INVALIDARG;
        } else {
            hasOutSd = outBed.type == WS_STRUCT_TYPE;
            const ULONG size = hasOutSd ? outSdSnap.size : outBed.type == WS_VOID_TYPE ? 0 : ws_type_size(outBed.type, outBed.typeDescription);
            if (hasOutSd && outSdSnap.fieldCount > 0 && (!outSdSnap.fields || !probe_read_t(outSdSnap.fields, outSdSnap.fieldCount)))
                hr = E_INVALIDARG;
            else if (!outBodyBuf.alloc_zero(size))
                hr = E_OUTOFMEMORY;
            else {
                if (size > 0) outBodyPtr = outBodyBuf.data();
                else if (hasOutSd) outBodyPtr = &zeroBodyDummy;
            }
        }
    }

    /* shortcut: the calls of several threads take turns, each with its own answer; Windows has them under way at the same time.
     * More than one connection (or matching the answers by their RelatesTo) when a program needs that. */
    ChannelIoScope out, in;
    if (SUCCEEDED(hr) && (!out || !in)) hr = E_OUTOFMEMORY;
    const int64_t wait = ws_deadline_ns(callTimeout);
    const bool oneWayHttp = operation->inputMessageDescription && !operation->outputMessageDescription &&
                            !channel->isCustom && channel->binding == WS_HTTP_CHANNEL_BINDING && !channel->isServerSide;
    if (SUCCEEDED(hr) && (operation->outputMessageDescription || oneWayHttp))
        hr = WsCreateMessageForChannel(channel, nullptr, 0, &repMsg, error);
    if (repMsg) messages.hold(repMsg, free_message);
    /* (before its turn: a callback of the program that writes the body may make a call itself) */
    if (SUCCEEDED(hr) && operation->inputMessageDescription)
        hr = send_message_body(does_whole_itself(channel, ChannelCall::WRITE), channel, reqMsg, WS_BLANK_MESSAGE, nullptr, inDesc,
                               WS_WRITE_REQUIRED_VALUE, inBodyPtr, inBodySz, error);
    if (SUCCEEDED(hr) && operation->inputMessageDescription) hr = claim_whole(*out, channel, ChannelCall::WRITE, reqMsg, wait, &*stay);
    if (SUCCEEDED(hr) && (operation->outputMessageDescription || oneWayHttp)) hr = claim_whole(*in, channel, ChannelCall::READ, repMsg, wait, &*stay);
    if (SUCCEEDED(hr) && operation->inputMessageDescription) {
        hr = send_message_end(*out, channel, reqMsg, error);
        /* until read_message_start takes over: a call that ends here leaves an answer on its way, and the next one would get it */
        if (SUCCEEDED(hr) && channel->binding != WS_UDP_CHANNEL_BINDING) in->closeAfter = true;
        out->end();
    }

    /* WS-35: drain 202 Accepted / 204 No Content response on one-way HTTP WsCall so next call stays in sync */
    if (SUCCEEDED(hr) && oneWayHttp) {
        hr = in->io();
        if (SUCCEEDED(hr)) {
            if (!in->connected) {
                hr = WS_E_ENDPOINT_DISCONNECTED;
            } else {
                bool over = false;
                hr = channel_http_read_with_auth_and_retry(channel, repMsg, &over, error, &*in);
                in->closeAfter = over;
                if (hr == WS_S_END) hr = WS_E_ENDPOINT_DISCONNECTED;
            }
        }
        in->end();
    }

    if (SUCCEEDED(hr) && operation->outputMessageDescription) {
        const WS_MESSAGE_DESCRIPTION *descs[1] = { operation->outputMessageDescription };
        hr = receive_message(*in, channel, repMsg, descs, 1, WS_RECEIVE_REQUIRED_MESSAGE, WS_READ_REQUIRED_VALUE,
                             heap ? heap : repMsg->heap, outBodyPtr, (ULONG)outBodyBuf.size(), nullptr, error, true);
        if (SUCCEEDED(hr) && checkMu) hr = WsCheckMustUnderstandHeaders(repMsg, error);
        if (SUCCEEDED(hr) && recvCb.callback) {
            if (!tt_code_callable((const void *)recvCb.callback)) hr = E_INVALIDARG;
            else { tt::AppCall app; hr = recvCb.callback(repMsg, heap ? heap : repMsg->heap, recvCb.state, error); }
        }
        if (SUCCEEDED(hr) && hasOutSd && operation->parameterDescription &&
            probe_read_t(operation->parameterDescription, operation->parameterCount)) {
            for (USHORT i = 0; i < operation->parameterCount; ++i) {
                WS_PARAMETER_DESCRIPTION pd;
                const void *arg = nullptr;
                if (!ws_take(&operation->parameterDescription[i], &pd) || !ws_take(&arguments[i], &arg)) { hr = E_INVALIDARG; break; }
                if (pd.outputMessageIndex != 0xFFFF && pd.outputMessageIndex < outSdSnap.fieldCount && arg) {
                    WS_FIELD_DESCRIPTION field;
                    const auto *f = &field;
                    void *argDst = nullptr;
                    if (!ws_take_at(outSdSnap.fields, pd.outputMessageIndex, &field) || !ws_take((void *const *)arg, &argDst)) { hr = E_INVALIDARG; break; }
                    if (!argDst) continue;
                    size_t endOff = 0;
                    if (pd.parameterType == WS_PARAMETER_TYPE_ARRAY_COUNT) {
                        if (tt::checked_add((size_t)f->countOffset, sizeof(ULONG), &endOff) &&
                            endOff <= outBodyBuf.size() && probe_write(argDst, sizeof(ULONG)))
                            ws_poke_raw(argDst, outBodyBuf.data() + f->countOffset, sizeof(ULONG));
                    } else if (pd.parameterType == WS_PARAMETER_TYPE_ARRAY) {
                        if (tt::checked_add((size_t)f->offset, sizeof(void *), &endOff) &&
                            endOff <= outBodyBuf.size() && probe_write(argDst, sizeof(void *)))
                            ws_poke_raw(argDst, outBodyBuf.data() + f->offset, sizeof(void *));
                    } else {
                        ULONG sz = (f->options & WS_FIELD_POINTER) ? (ULONG)sizeof(void *) : ws_type_size(f->type, f->typeDescription);
                        if (sz > 0 && tt::checked_add((size_t)f->offset, (size_t)sz, &endOff) &&
                            endOff <= outBodyBuf.size() && probe_write(argDst, sz))
                            ws_poke_raw(argDst, outBodyBuf.data() + f->offset, sz);
                    }
                }
            }
        } else if (const void *arg = nullptr; SUCCEEDED(hr) && !hasOutSd && !outBodyBuf.empty() && operation->parameterCount >= 2 &&
                   ws_take(&arguments[1], &arg) && probe_write((void *)arg, outBodyBuf.size())) {
            ws_poke_raw((void *)arg, outBodyBuf.data(), outBodyBuf.size());
        }
    }

    return hr;
}

/* =========================================================================
 * Service Host, Endpoint & Operation Context
 * ========================================================================= */

struct WS_OPERATION_CONTEXT {
    uint32_t magic = MAGIC_OPCTX;
    WS_CHANNEL *channel = nullptr;
    const WS_CONTRACT_DESCRIPTION *contractDescription = nullptr;
    void *hostUserState = nullptr;
    void *channelUserState = nullptr;
    WS_MESSAGE *inputMessage = nullptr;
    WS_MESSAGE *outputMessage = nullptr;
    WS_HEAP *heap = nullptr;
    WS_LISTENER *listener = nullptr;
    WS_ENDPOINT_ADDRESS endpointAddress{};

    pthread_mutex_t cancelLock = PTHREAD_MUTEX_INITIALIZER;
    bool cancelRegistered = false;
    WS_OPERATION_CANCEL_CALLBACK cancelCb = nullptr;
    WS_OPERATION_FREE_STATE_CALLBACK freeStateCb = nullptr;
    void *cancelUserState = nullptr;
};

struct WS_SERVICE_HOST {
    uint32_t magic = MAGIC_HOST;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    WS_SERVICE_HOST_STATE state = WS_SERVICE_HOST_STATE_CREATED;
    void *hostUserState = nullptr;
    WS_FAULT_DISCLOSURE faultDisclosure = WS_MINIMAL_FAULT_DISCLOSURE;
    WORD faultLangId = 0x0409;
    ULONG closeTimeout = 30000;
    std::atomic<bool> stopFlag{ false };

    struct EndpointEntry {
        WS_SERVICE_ENDPOINT ep{};
        std::u16string urlCopy;
        bool hasContract = false;
        WS_SERVICE_CONTRACT contractCopy{};
        WS_LISTENER *listener = nullptr;
        WS_CHANNEL *activeChannel = nullptr;
        pthread_t thread{};
        pid_t threadTid = 0;
        bool threadRunning = false;
        bool threadKilled = false;
    };
    std::vector<EndpointEntry *> endpoints;

    ~WS_SERVICE_HOST() {
        for (auto *e : endpoints) {
            if (e->listener) ws_free_listener_nodrain(e->listener);
            delete e;
        }
        pthread_mutex_destroy(&lock);
    }
};


static bool valid_opctx(const WS_OPERATION_CONTEXT *c) {
    return c && probe_read_t(c) && c->magic == MAGIC_OPCTX;
}

HRESULT WINAPI WsCreateServiceEndpointFromTemplate(WS_CHANNEL_TYPE channelType,
                                                   const WS_SERVICE_ENDPOINT_PROPERTY *properties,
                                                   ULONG propertyCount, const WS_STRING *addressUrl,
                                                   const WS_SERVICE_CONTRACT *contract,
                                                   WS_SERVICE_SECURITY_CALLBACK authorizationCallback,
                                                   WS_HEAP *heap, WS_BINDING_TEMPLATE_TYPE templateType,
                                                   void *templateValue, ULONG templateSize,
                                                   const void *templateDescription, ULONG templateDescriptionSize,
                                                   WS_SERVICE_ENDPOINT **serviceEndpoint, WS_ERROR *error) {
    if (!ws_obj_valid(heap, MAGIC_HEAP) || !probe_write_t(serviceEndpoint) ||
        !tt::com_clear(serviceEndpoint))
        return E_INVALIDARG;
    if (authorizationCallback && !tt_code_callable((const void *)authorizationCallback))
        return E_INVALIDARG;

    auto *ep = (WS_SERVICE_ENDPOINT *)heap_alloc_zero(heap, sizeof(WS_SERVICE_ENDPOINT));
    if (!ep) return WS_E_QUOTA_EXCEEDED;
    ep->channelType = channelType;
    ep->channelBinding = binding_for_template(templateType);
    ep->contract = contract;
    ep->authorizationCallback = authorizationCallback;
    ep->properties = properties;
    ep->propertyCount = propertyCount;
    if (addressUrl) {
        WS_STRING addrCopy{};
        std::u16string u16;
        if (ws_take(addressUrl, &addrCopy)) {
            HRESULT uhr = ws_take_u16(addrCopy, u16);
            if (uhr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
            if (SUCCEEDED(uhr)) {
                WS_STRING local{ (ULONG)u16.size(), u16.empty() ? nullptr : (WCHAR *)u16.data() };
                HRESULT hr = heap_dup_ws_string(heap, local, &ep->address.url, true);
                if (FAILED(hr)) return hr;
            }
        }
    }
    HRESULT hr = read_template(templateType, templateValue, templateSize, templateDescription, templateDescriptionSize,
                               heap, &ep->channelProperties, &ep->securityDescription);
    if (FAILED(hr)) return hr;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(serviceEndpoint), ep) ? S_OK : E_INVALIDARG;
}

HRESULT WINAPI WsCreateServiceHost(const WS_SERVICE_ENDPOINT **endpoints, const USHORT endpointCount,
                                   const WS_SERVICE_PROPERTY *serviceProperties, ULONG servicePropertyCount,
                                   WS_SERVICE_HOST **serviceHost, WS_ERROR *error) {
    ws_drain_retired();
    if (!probe_write_t(serviceHost) || !tt::com_clear(serviceHost)) return E_INVALIDARG;
    if (endpointCount > 0 && (!endpoints || !probe_read_t(endpoints, endpointCount))) return E_INVALIDARG;
    if (servicePropertyCount > 0 && (!serviceProperties || !probe_read_t(serviceProperties, servicePropertyCount))) return E_INVALIDARG;

    auto *h = new (std::nothrow) WS_SERVICE_HOST();
    if (!h) return E_OUTOFMEMORY;

    for (ULONG i = 0; i < servicePropertyCount; ++i) {
        WS_SERVICE_PROPERTY p{};
        if (!ws_take(serviceProperties + i, &p) || !p.value || !probe_read(p.value, p.valueSize)) { delete h; return E_INVALIDARG; }
        switch (p.id) {
            case WS_SERVICE_PROPERTY_HOST_USER_STATE:
                if (p.valueSize != sizeof(void *) || !ws_peek_raw(&h->hostUserState, p.value, sizeof(void *))) { delete h; return E_INVALIDARG; }
                break;
            case WS_SERVICE_PROPERTY_FAULT_DISCLOSURE:
                if (p.valueSize != sizeof(WS_FAULT_DISCLOSURE) || !ws_peek_raw(&h->faultDisclosure, p.value, sizeof(WS_FAULT_DISCLOSURE))) { delete h; return E_INVALIDARG; }
                break;
            case WS_SERVICE_PROPERTY_FAULT_LANGID:
                if (p.valueSize != sizeof(WORD) || !ws_peek_raw(&h->faultLangId, p.value, sizeof(WORD))) { delete h; return E_INVALIDARG; }
                break;
            case WS_SERVICE_PROPERTY_CLOSE_TIMEOUT:
                if (p.valueSize != sizeof(ULONG) || !ws_peek_raw(&h->closeTimeout, p.value, sizeof(ULONG))) { delete h; return E_INVALIDARG; }
                break;
            default:
                break;
        }
    }

    for (USHORT i = 0; i < endpointCount; ++i) {
        auto *e = new (std::nothrow) WS_SERVICE_HOST::EndpointEntry();
        if (!e) { delete h; return E_OUTOFMEMORY; }
        const WS_SERVICE_ENDPOINT *from = nullptr;
        if (!ws_take(endpoints + i, &from) || !ws_take(from, &e->ep)) { delete e; delete h; return E_INVALIDARG; }
        if (e->ep.authorizationCallback && !tt_code_callable((const void *)e->ep.authorizationCallback)) {
            delete e; delete h; return E_INVALIDARG;
        }
        if (e->ep.contract) {
            if (!ws_take(e->ep.contract, &e->contractCopy)) { delete e; delete h; return E_INVALIDARG; }
            if (e->contractCopy.defaultMessageHandlerCallback &&
                !tt_code_callable((const void *)e->contractCopy.defaultMessageHandlerCallback)) {
                delete e; delete h; return E_INVALIDARG;
            }
            e->hasContract = true;
            e->ep.contract = &e->contractCopy;
        }
        if (e->ep.address.url.length > 0) {
            HRESULT uhr = ws_take_u16(e->ep.address.url, e->urlCopy);
            if (uhr == E_OUTOFMEMORY) { delete e; delete h; return E_OUTOFMEMORY; }
            if (SUCCEEDED(uhr)) e->ep.address.url.chars = (WCHAR *)e->urlCopy.data();
        }
        HRESULT hr = WsCreateListener(e->ep.channelType, e->ep.channelBinding, nullptr, 0,
                                      e->ep.securityDescription, &e->listener, error);
        if (FAILED(hr)) { delete e; delete h; return hr; }
        h->endpoints.push_back(e);
    }

    ws_obj_register(h, MAGIC_HOST);
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(serviceHost), h)) {
        ws_obj_unregister(h, MAGIC_HOST);
        delete h;
        return E_INVALIDARG;
    }
    return S_OK;
}

struct ServiceHostWorkerArg {
    WS_SERVICE_HOST *host;
    WS_SERVICE_HOST::EndpointEntry *entry;
    ServiceHostWorkerArg *next_retired = nullptr;
};

static HRESULT service_host_dispatch_contract(WS_SERVICE_HOST *host, WS_SERVICE_HOST::EndpointEntry *entry,
                                              WS_CHANNEL *ch, WS_MESSAGE *inMsg, WS_MESSAGE *outMsg,
                                              WS_HEAP *opHeap, WS_OPERATION_CONTEXT *ctx, bool *handled) {
    *handled = false;
    if (!entry->hasContract || !entry->contractCopy.contractDescription) return S_OK;
    WS_CONTRACT_DESCRIPTION cd{};
    if (!ws_take(entry->contractCopy.contractDescription, &cd) || !cd.operationCount || !cd.operations)
        return S_OK;
    if (cd.operationCount > 65536u || !probe_read_t(cd.operations, cd.operationCount)) {
        *handled = true;
        if (inMsg->state == WS_MESSAGE_STATE_READING)
            WsReadMessageEnd(ch, inMsg, nullptr, nullptr);
        WS_ERROR *opErr = nullptr;
        WsCreateError(nullptr, 0, &opErr);
        WsSendFaultMessageForError(ch, outMsg, opErr, E_INVALIDARG, host->faultDisclosure, inMsg, nullptr, nullptr);
        if (opErr) WsFreeError(opErr);
        return S_OK;
    }

    WS_XML_STRING actionWs{};
    bool hasAction = SUCCEEDED(WsGetHeader(inMsg, WS_ACTION_HEADER, WS_XML_STRING_TYPE,
                                           WS_READ_REQUIRED_VALUE, opHeap, &actionWs, sizeof(actionWs), nullptr));

    ULONG matchedIdx = 0;
    bool found = false;
    WS_OPERATION_DESCRIPTION op{};
    WS_MESSAGE_DESCRIPTION inDesc{}, outDesc{};
    for (ULONG i = 0; i < cd.operationCount; ++i) {
        WS_OPERATION_DESCRIPTION *opPtr = nullptr;
        WS_OPERATION_DESCRIPTION cand{};
        if (!ws_take(cd.operations + i, &opPtr) || !ws_take(opPtr, &cand)) continue;
        WS_MESSAGE_DESCRIPTION id{};
        if (cand.inputMessageDescription && ws_take(cand.inputMessageDescription, &id)) {
            WS_XML_STRING actCopy{};
            if (id.action && ws_take(id.action, &actCopy) &&
                (actCopy.length == 0 || (actCopy.bytes && probe_read(actCopy.bytes, actCopy.length)))) {
                if (hasAction && xml_str_eq(&actionWs, &actCopy)) {
                    matchedIdx = i;
                    op = cand;
                    inDesc = id;
                    found = true;
                    break;
                }
            } else if (!found && !id.action) {
                matchedIdx = i;
                op = cand;
                inDesc = id;
                found = true;
            }
        }
    }
    if (!found || !op.stubCallback) return S_OK;
    *handled = true;

    bool hasOutDesc = false;
    if (op.outputMessageDescription && ws_take(op.outputMessageDescription, &outDesc))
        hasOutDesc = true;

    WS_ERROR *opErr = nullptr;
    tt::UnwindUndo err_u((void *)nullptr, [](void *p) { if (p) WsFreeError((WS_ERROR *)p); });
    WsCreateError(nullptr, 0, &opErr);
    if (opErr) err_u.held(opErr);
    struct ErrGuard { WS_ERROR *e; tt::UnwindUndo &u; ~ErrGuard() { u.end(); if (e) WsFreeError(e); } } errGuard{ opErr, err_u };

    /* Unmarshal input body into guest heap (no host pointers exposed to guest stubCallback; SEH-safe at_end=false) */
    WS_ELEMENT_DESCRIPTION inBed{};
    WS_STRUCT_DESCRIPTION inSd{};
    bool hasInSd = false;
    WsGuestBuf inBodyBuf;
    uint8_t inZeroDummy = 0;
    void *inBodyPtr = nullptr;
    HRESULT hr = S_OK;
    if (inDesc.bodyElementDescription) {
        if (!ws_take(inDesc.bodyElementDescription, &inBed)) {
            hr = E_INVALIDARG;
        } else if (inBed.type == WS_STRUCT_TYPE) {
            if (!ws_take((const WS_STRUCT_DESCRIPTION *)inBed.typeDescription, &inSd))
                hr = E_INVALIDARG;
            else if (inSd.fieldCount > 0 && (!inSd.fields || !probe_read_t(inSd.fields, inSd.fieldCount)))
                hr = E_INVALIDARG;
            else if (!inBodyBuf.alloc_zero(inSd.size))
                hr = E_OUTOFMEMORY;
            else {
                hasInSd = true;
                inBodyPtr = inBodyBuf.empty() ? &inZeroDummy : inBodyBuf.data();
                hr = WsReadBody(inMsg, &inBed, WS_READ_REQUIRED_VALUE, opHeap, inBodyPtr, (ULONG)inBodyBuf.size(), opErr);
            }
        } else if (inBed.type != WS_VOID_TYPE) {
            ULONG sz = ws_type_size(inBed.type, inBed.typeDescription);
            if (!inBodyBuf.alloc_zero(sz)) hr = E_OUTOFMEMORY;
            else if (sz > 0) {
                inBodyPtr = inBodyBuf.data();
                hr = WsReadBody(inMsg, &inBed, WS_READ_REQUIRED_VALUE, opHeap, inBodyPtr, sz, opErr);
            }
        }
    }
    if (inMsg->state == WS_MESSAGE_STATE_READING)
        WsReadMessageEnd(ch, inMsg, nullptr, nullptr);

    /* Prepare output body buffer in guest heap */
    WS_ELEMENT_DESCRIPTION outBed{};
    WS_STRUCT_DESCRIPTION outSd{};
    bool hasOutSd = false;
    WsGuestBuf outBodyBuf;
    uint8_t outZeroDummy = 0;
    void *outBodyPtr = nullptr;
    ULONG outBodySz = 0;
    if (SUCCEEDED(hr) && hasOutDesc && outDesc.bodyElementDescription) {
        if (!ws_take(outDesc.bodyElementDescription, &outBed)) {
            hr = E_INVALIDARG;
        } else if (outBed.type == WS_STRUCT_TYPE) {
            if (!ws_take((const WS_STRUCT_DESCRIPTION *)outBed.typeDescription, &outSd))
                hr = E_INVALIDARG;
            else if (outSd.fieldCount > 0 && (!outSd.fields || !probe_read_t(outSd.fields, outSd.fieldCount)))
                hr = E_INVALIDARG;
            else if (!outBodyBuf.alloc_zero(outSd.size))
                hr = E_OUTOFMEMORY;
            else {
                hasOutSd = true;
                outBodyPtr = outBodyBuf.empty() ? &outZeroDummy : outBodyBuf.data();
                outBodySz = (ULONG)outBodyBuf.size();
            }
        } else if (outBed.type != WS_VOID_TYPE) {
            ULONG sz = ws_type_size(outBed.type, outBed.typeDescription);
            if (!outBodyBuf.alloc_zero(sz)) hr = E_OUTOFMEMORY;
            else if (sz > 0) {
                outBodyPtr = outBodyBuf.data();
                outBodySz = sz;
            }
        }
    }

    /* Build wsutil parameter frame in guest heap: array of pointers to each parameter slot */
    WsGuestBuf frameBuf;
    void **frame = nullptr;
    if (SUCCEEDED(hr) && op.parameterCount > 0) {
        if (!op.parameterDescription || !probe_read_t(op.parameterDescription, op.parameterCount)) {
            hr = E_INVALIDARG;
        } else if (!frameBuf.alloc_zero((size_t)op.parameterCount * sizeof(void *))) {
            hr = E_OUTOFMEMORY;
        } else {
            frame = reinterpret_cast<void **>(frameBuf.data());
            for (USHORT i = 0; i < op.parameterCount; ++i) {
                WS_PARAMETER_DESCRIPTION pd{};
                if (!ws_take(op.parameterDescription + i, &pd)) { hr = E_INVALIDARG; break; }
                if (pd.parameterType == WS_PARAMETER_TYPE_MESSAGES) {
                    frame[i] = (pd.inputMessageIndex != 0xFFFF) ? (void *)inMsg : (void *)outMsg;
                    continue;
                }
                const bool isIn = pd.inputMessageIndex != 0xFFFF;
                const bool isOut = pd.outputMessageIndex != 0xFFFF;
                auto field_slot_size = [](const WS_FIELD_DESCRIPTION &f, WS_PARAMETER_TYPE pt) -> ULONG {
                    if (pt == WS_PARAMETER_TYPE_ARRAY_COUNT) return (ULONG)sizeof(ULONG);
                    if (pt == WS_PARAMETER_TYPE_ARRAY || (f.options & WS_FIELD_POINTER)) return (ULONG)sizeof(void *);
                    return ws_type_size(f.type, f.typeDescription);
                };
                if (isOut && hasOutSd && pd.outputMessageIndex < outSd.fieldCount) {
                    WS_FIELD_DESCRIPTION of{};
                    if (!ws_take_at(outSd.fields, pd.outputMessageIndex, &of)) { hr = E_INVALIDARG; break; }
                    size_t off = (pd.parameterType == WS_PARAMETER_TYPE_ARRAY_COUNT) ? of.countOffset : of.offset;
                    ULONG osz = field_slot_size(of, pd.parameterType);
                    size_t oend = 0;
                    if (osz == 0 || !tt::checked_add(off, (size_t)osz, &oend) || oend > outBodyBuf.size()) {
                        hr = E_INVALIDARG;
                        break;
                    }
                    if (isIn && hasInSd && pd.inputMessageIndex < inSd.fieldCount) {
                        WS_FIELD_DESCRIPTION inf{};
                        if (!ws_take_at(inSd.fields, pd.inputMessageIndex, &inf)) { hr = E_INVALIDARG; break; }
                        size_t ioff = (pd.parameterType == WS_PARAMETER_TYPE_ARRAY_COUNT) ? inf.countOffset : inf.offset;
                        ULONG isz = field_slot_size(inf, pd.parameterType);
                        size_t iend = 0;
                        if (isz == 0 || !tt::checked_add(ioff, (size_t)isz, &iend) || iend > inBodyBuf.size() || isz != osz) {
                            hr = E_INVALIDARG;
                            break;
                        }
                        memcpy(outBodyBuf.data() + off, inBodyBuf.data() + ioff, isz);
                    }
                    frame[i] = outBodyBuf.data() + off;
                } else if (isIn && hasInSd && pd.inputMessageIndex < inSd.fieldCount) {
                    WS_FIELD_DESCRIPTION inf{};
                    if (!ws_take_at(inSd.fields, pd.inputMessageIndex, &inf)) { hr = E_INVALIDARG; break; }
                    size_t ioff = (pd.parameterType == WS_PARAMETER_TYPE_ARRAY_COUNT) ? inf.countOffset : inf.offset;
                    ULONG isz = field_slot_size(inf, pd.parameterType);
                    size_t iend = 0;
                    if (isz == 0 || !tt::checked_add(ioff, (size_t)isz, &iend) || iend > inBodyBuf.size()) {
                        hr = E_INVALIDARG;
                        break;
                    }
                    frame[i] = inBodyBuf.data() + ioff;
                } else if (isOut && !hasOutSd && !outBodyBuf.empty()) {
                    if (isIn && !hasInSd && inBodyBuf.size() == outBodyBuf.size())
                        memcpy(outBodyBuf.data(), inBodyBuf.data(), outBodyBuf.size());
                    frame[i] = outBodyBuf.data();
                } else if (isIn && !hasInSd && !inBodyBuf.empty()) {
                    frame[i] = inBodyBuf.data();
                }
            }
        }
    }

    const void *methodCb = nullptr;
    if (SUCCEEDED(hr) && entry->contractCopy.methodTable) {
        if (!ws_take((const void *const *)entry->contractCopy.methodTable + matchedIdx, &methodCb))
            hr = E_INVALIDARG;
    }

    if (SUCCEEDED(hr)) {
        if (!tt_code_callable((const void *)op.stubCallback)) {
            hr = E_INVALIDARG;
        } else {
            tt::AppCall app;
            hr = op.stubCallback(ctx, frame, methodCb, nullptr, opErr);
        }
    }

    if (SUCCEEDED(hr)) {
        if (hasOutDesc) {
            WsSendReplyMessage(ch, outMsg, &outDesc, WS_WRITE_REQUIRED_VALUE, outBodyPtr, outBodySz, inMsg, nullptr, nullptr);
        } else if (ch->binding == WS_HTTP_CHANNEL_BINDING) {
            /* One-way HTTP operation: send 202 Accepted so client proxy can reuse the connection */
            static const char k202[] = "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
            ChannelIoScope wio;
            if (wio && SUCCEEDED(wio->claim(ch, ChannelCall::WRITE, ChannelCall::SHUT, nullptr)) && wio->connected) {
                int timeout = ch->enableTimeouts ? ws_clamp_timeout(ch->sendTimeout) : -1;
                if (!sock_write_all(ch->sockFd, ch->tls, (const BYTE *)k202, sizeof(k202) - 1, ws_deadline_ns(timeout)))
                    wio->closeAfter = true;
            }
        }
    } else {
        WsSendFaultMessageForError(ch, outMsg, opErr, hr, host->faultDisclosure, inMsg, nullptr, nullptr);
    }
    return S_OK;
}

static void host_stop_all(WS_SERVICE_HOST *host, bool abortMode);

static void destroy_host(WS_SERVICE_HOST *serviceHost) {
    host_stop_all(serviceHost, true);
    serviceHost->magic = 0;
    delete serviceHost;
}
using HostRef = WsObjRef<WS_SERVICE_HOST, MAGIC_HOST, destroy_host>;

struct AcceptChannelGuard {
    WS_SERVICE_HOST *host;
    WS_SERVICE_HOST::EndpointEntry *entry;
    WS_CHANNEL *ch;
    WS_MESSAGE *inMsg = nullptr;
    WS_MESSAGE *outMsg = nullptr;
    WS_HEAP *opHeap = nullptr;
    bool ctxLive = false;
    WS_OPERATION_CONTEXT ctx{};
    AcceptChannelGuard *next_retired = nullptr;
};

static void ws_repush_accept_guards(void *p) {
    auto *rem = static_cast<AcceptChannelGuard *>(p);
    if (!rem) return;
    AcceptChannelGuard *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    AcceptChannelGuard *h = __atomic_load_n(&g_retired_accept_guards, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_accept_guards, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}

static void ws_repush_host_refs(void *p) {
    auto *rem = static_cast<ServiceHostWorkerArg *>(p);
    if (!rem) return;
    ServiceHostWorkerArg *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    ServiceHostWorkerArg *h = __atomic_load_n(&g_retired_host_refs, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_host_refs, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}

static void accept_channel_retire_at_end(void *p) {
    auto *g = static_cast<AcceptChannelGuard *>(p);
    if (!g) return;
    if (g->host && g->entry) {
        tt::PlainLock l(g->host->lock);
        if (g->entry->activeChannel == g->ch)
            g->entry->activeChannel = nullptr;
        g->host = nullptr;
        g->entry = nullptr;
    }
    AcceptChannelGuard *h = __atomic_load_n(&g_retired_accept_guards, __ATOMIC_RELAXED);
    do { g->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_accept_guards, &h, g, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}

static void host_ref_retire_at_end(void *p) {
    auto *wa = static_cast<ServiceHostWorkerArg *>(p);
    if (!wa) return;
    if (wa->host && wa->entry) {
        tt::PlainLock l(wa->host->lock);
        wa->entry->threadKilled = true;
        wa->entry = nullptr;
    }
    ServiceHostWorkerArg *h = __atomic_load_n(&g_retired_host_refs, __ATOMIC_RELAXED);
    do { wa->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_host_refs, &h, wa, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}

static void accept_channel_cleanup_fields(AcceptChannelGuard *g) {
    if (g->host && g->entry) {
        tt::SysvScopedLock l(g->host->lock);
        if (g->entry->activeChannel == g->ch)
            g->entry->activeChannel = nullptr;
        g->host = nullptr;
        g->entry = nullptr;
    }
    if (g->ctxLive) {
        g->ctxLive = false;
        pthread_mutex_destroy(&g->ctx.cancelLock);
    }
    if (g->opHeap) { auto *x = g->opHeap; g->opHeap = nullptr; WsFreeHeap(x); }
    if (g->outMsg) { auto *x = g->outMsg; g->outMsg = nullptr; ws_free_message_nodrain(x); }
    if (g->inMsg)  { auto *x = g->inMsg;  g->inMsg = nullptr;  ws_free_message_nodrain(x); }
    if (g->ch) {
        auto *x = g->ch;
        g->ch = nullptr;
        ws_close_channel_nodrain(x, nullptr, nullptr);
        ws_free_channel_nodrain(x);
    }
}

static WINAPI __attribute__((noinline, cold)) void ws_drain_retired_host_work_slow(void) {
    if (__builtin_expect(!__atomic_load_n(&g_retired_accept_guards, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&g_retired_host_refs, __ATOMIC_ACQUIRE), 1))
        return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    tt::UnwindUndo repush_g(nullptr, ws_repush_accept_guards, /*at_end=*/true);
    tt::UnwindUndo repush_h(nullptr, ws_repush_host_refs, /*at_end=*/true);
    AcceptChannelGuard *glist = nullptr;
    ServiceHostWorkerArg *hlist = nullptr;
    {
        tt::NoStop ns;
        glist = __atomic_exchange_n(&g_retired_accept_guards, (AcceptChannelGuard *)nullptr, __ATOMIC_ACQ_REL);
        repush_g.held(glist);
        hlist = __atomic_exchange_n(&g_retired_host_refs, (ServiceHostWorkerArg *)nullptr, __ATOMIC_ACQ_REL);
        repush_h.held(hlist);
    }
    while (glist) {
        AcceptChannelGuard *cur = glist;
        {
            tt::NoStop ns;
            glist = cur->next_retired;
            repush_g.held(glist);
            cur->next_retired = nullptr;
        }
        accept_channel_cleanup_fields(cur);
        delete cur;
    }
    repush_g.end();
    while (hlist) {
        ServiceHostWorkerArg *cur = hlist;
        {
            tt::NoStop ns;
            hlist = cur->next_retired;
            repush_h.held(hlist);
            cur->next_retired = nullptr;
        }
        WS_SERVICE_HOST *h = cur->host;
        delete cur;
        if (h && ws_obj_release(h, MAGIC_HOST)) destroy_host(h);
    }
    repush_h.end();
}

static void *service_host_accept_thread(void *arg) {
    ::tt_ensure_thread();
    auto *wa = (ServiceHostWorkerArg *)arg;
    WS_SERVICE_HOST *host = wa->host;
    auto *entry = wa->entry;
    wa->next_retired = nullptr;
    __atomic_store_n(&entry->threadTid, tt_current()->tid, __ATOMIC_RELEASE);

    /* Worker owns one host ref acquired in WsOpenServiceHost before pthread_create; at_end=true
     * retires wa safely off-thread-exit without locks/delete/COM inside tt_unwind_ending. */
    tt::UnwindUndo host_undo(wa, host_ref_retire_at_end, /*at_end=*/true);
    bool ep_pinned = tt_pin_add(entry);
    tt::UnwindUndo ep_pin_undo(ep_pinned ? (void *)entry : nullptr, [](void *p) {
        if (p) tt_pin_drop(p);
    }, /*at_end=*/true);

    while (!host->stopFlag.load(std::memory_order_acquire)) {
        ws_drain_retired_host_work();
        WS_CHANNEL *ch = nullptr;
        if (FAILED(WsCreateChannelForListener(entry->listener, entry->ep.channelProperties.properties,
                                              entry->ep.channelProperties.propertyCount, &ch, nullptr)))
            break;
        HRESULT hr = WsAcceptChannel(entry->listener, ch, nullptr, nullptr);
        if (FAILED(hr)) {
            WsFreeChannel(ch);
            if (host->stopFlag.load(std::memory_order_acquire)) break;
            continue;
        }
        auto *g = new (std::nothrow) AcceptChannelGuard{ host, entry, ch };
        if (!g) {
            WsCloseChannel(ch, nullptr, nullptr);
            WsFreeChannel(ch);
            break;
        }
        tt::UnwindUndo accept_undo(g, accept_channel_retire_at_end, /*at_end=*/true);
        bool stopped = false;
        {
            tt::SysvScopedLock l(host->lock);
            stopped = host->stopFlag.load(std::memory_order_acquire);
            if (!stopped) entry->activeChannel = ch;
        }
        if (stopped) {
            accept_channel_cleanup_fields(g);
            { tt::NoStop ns; accept_undo.end(); }
            delete g;
            break;
        }

        /* Handle request/reply loop on accepted channel (keep-alive HTTP and duplex session net.tcp) */
        WsCreateMessageForChannel(ch, nullptr, 0, &g->inMsg, nullptr);
        WsCreateMessageForChannel(ch, nullptr, 0, &g->outMsg, nullptr);
        WsCreateHeap(1024 * 1024, 0, nullptr, 0, &g->opHeap, nullptr);

        while (g->inMsg && g->outMsg && g->opHeap && !host->stopFlag.load(std::memory_order_acquire)) {
            if (WsReadMessageStart(ch, g->inMsg, nullptr, nullptr) != S_OK) break;

            new (&g->ctx) WS_OPERATION_CONTEXT();
            g->ctxLive = true;
            g->ctx.channel = ch;
            g->ctx.contractDescription = entry->hasContract ? entry->contractCopy.contractDescription : nullptr;
            g->ctx.hostUserState = host->hostUserState;
            g->ctx.inputMessage = g->inMsg;
            g->ctx.outputMessage = g->outMsg;
            g->ctx.heap = g->opHeap;
            g->ctx.listener = entry->listener;
            g->ctx.endpointAddress = entry->ep.address;

            /* asked for every message, and only S_OK with TRUE lets it through; else the client gets a fault (question 268) */
            BOOL authorized = !entry->ep.authorizationCallback;
            if (!authorized) {
                if (!tt_code_callable((const void *)entry->ep.authorizationCallback)) {
                    authorized = FALSE;
                } else {
                    HRESULT ahr;
                    { tt::AppCall app; ahr = entry->ep.authorizationCallback(&g->ctx, &authorized, nullptr); }
                    if (ahr != S_OK) authorized = FALSE;
                }
            }
            if (!authorized) {
                if (g->inMsg->state == WS_MESSAGE_STATE_READING) WsReadMessageEnd(ch, g->inMsg, nullptr, nullptr);
                WsSendFaultMessageForError(ch, g->outMsg, nullptr, (HRESULT)0x80070005 /* E_ACCESSDENIED */, WS_MINIMAL_FAULT_DISCLOSURE, g->inMsg, nullptr, nullptr);
            } else {
                bool handled = false;
                service_host_dispatch_contract(host, entry, ch, g->inMsg, g->outMsg, g->opHeap, &g->ctx, &handled);
                if (!handled && entry->hasContract && entry->contractCopy.defaultMessageHandlerCallback) {
                    if (tt_code_callable((const void *)entry->contractCopy.defaultMessageHandlerCallback)) {
                        tt::AppCall app;
                        entry->contractCopy.defaultMessageHandlerCallback(&g->ctx, nullptr, nullptr);
                    } else {
                        if (g->inMsg->state == WS_MESSAGE_STATE_READING) WsReadMessageEnd(ch, g->inMsg, nullptr, nullptr);
                        WsSendFaultMessageForError(ch, g->outMsg, nullptr, E_INVALIDARG, host->faultDisclosure, g->inMsg, nullptr, nullptr);
                    }
                } else if (!handled) {
                    if (g->inMsg->state == WS_MESSAGE_STATE_READING) WsReadMessageEnd(ch, g->inMsg, nullptr, nullptr);
                    WsSendFaultMessageForError(ch, g->outMsg, nullptr, WS_E_ENDPOINT_ACTION_NOT_SUPPORTED, host->faultDisclosure, g->inMsg, nullptr, nullptr);
                }
            }
            auto freeCb = g->ctx.freeStateCb;
            void *cancelState = g->ctx.cancelUserState;
            g->ctx.freeStateCb = nullptr;
            if (freeCb && tt_code_callable((const void *)freeCb)) { tt::AppCall app; freeCb(cancelState); }
            g->ctxLive = false;
            pthread_mutex_destroy(&g->ctx.cancelLock);

            if (g->inMsg->state == WS_MESSAGE_STATE_READING) WsReadMessageEnd(ch, g->inMsg, nullptr, nullptr);
            if (ch->readBroken || ch->state != WS_CHANNEL_STATE_OPEN) break;
            WsResetMessage(g->inMsg, nullptr);
            WsResetMessage(g->outMsg, nullptr);
            WsResetHeap(g->opHeap, nullptr);
        }

        accept_channel_cleanup_fields(g);
        { tt::NoStop ns; accept_undo.end(); }
        delete g;
    }

    ws_drain_retired_host_work();
    {
        tt::NoStop ns;
        ep_pin_undo.end();
        if (ep_pinned) tt_pin_drop(entry);
        host_undo.end();
        wa->entry = nullptr;
        ServiceHostWorkerArg *h = __atomic_load_n(&g_retired_host_refs, __ATOMIC_RELAXED);
        do { wa->next_retired = h; }
        while (!__atomic_compare_exchange_n(&g_retired_host_refs, &h, wa, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    }
    return nullptr;
}

HRESULT WINAPI WsOpenServiceHost(WS_SERVICE_HOST *serviceHost, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    ws_drain_retired();
    if (!serviceHost) return E_INVALIDARG;
    HostRef href(serviceHost);
    if (!href) return E_INVALIDARG;
    {
        tt::SysvScopedLock l(serviceHost->lock);
        if (serviceHost->state != WS_SERVICE_HOST_STATE_CREATED) return WS_E_INVALID_OPERATION;
        serviceHost->state = WS_SERVICE_HOST_STATE_OPENING;
        serviceHost->stopFlag.store(false, std::memory_order_release);
    }

    for (auto *e : serviceHost->endpoints) {
        if (serviceHost->stopFlag.load(std::memory_order_acquire)) {
            WsAbortServiceHost(serviceHost, nullptr);
            return WS_E_INVALID_OPERATION;
        }
        HRESULT hr = WsOpenListener(e->listener, &e->ep.address.url, nullptr, error);
        if (FAILED(hr)) {
            WsAbortServiceHost(serviceHost, nullptr);
            return hr;
        }
        if (!ws_obj_acquire(serviceHost, MAGIC_HOST)) {
            WsAbortServiceHost(serviceHost, nullptr);
            return WS_E_INVALID_OPERATION;
        }
        auto *wa = new (std::nothrow) ServiceHostWorkerArg{ serviceHost, e };
        if (!wa) {
            if (ws_obj_release(serviceHost, MAGIC_HOST)) destroy_host(serviceHost);
            WsAbortServiceHost(serviceHost, nullptr);
            return E_OUTOFMEMORY;
        }
        bool stopped = false;
        int prc = 0;
        {
            tt::SysvScopedLock l(serviceHost->lock);
            stopped = serviceHost->stopFlag.load(std::memory_order_acquire);
            if (!stopped) {
                e->threadTid = 0;
                e->threadKilled = false;
                pthread_t tid{};
                prc = pthread_create(&tid, nullptr, service_host_accept_thread, wa);
                if (prc == 0) {
                    e->thread = tid;
                    e->threadRunning = true;
                }
            }
        }
        if (stopped || prc != 0) {
            delete wa;
            if (ws_obj_release(serviceHost, MAGIC_HOST)) destroy_host(serviceHost);
            WsAbortServiceHost(serviceHost, nullptr);
            return stopped ? WS_E_INVALID_OPERATION : E_OUTOFMEMORY;
        }
    }
    {
        tt::SysvScopedLock l(serviceHost->lock);
        if (serviceHost->stopFlag.load(std::memory_order_acquire)) return WS_E_INVALID_OPERATION;
        serviceHost->state = WS_SERVICE_HOST_STATE_OPEN;
    }
    return S_OK;
}

static void host_stop_all(WS_SERVICE_HOST *h, bool abortMode) {
    h->stopFlag.store(true, std::memory_order_release);
    tt::UnwindUndo bag_u((void *)nullptr, ws_retire_close_bag_unwind, /*at_end=*/true);
    ChannelCloseBag *bags = nullptr;
    {
        tt::SysvScopedLock l(h->lock);
        for (auto *e : h->endpoints) {
            if (e->activeChannel) channel_abort_native_collect(e->activeChannel, bags, bag_u);
        }
    }
    channel_finish_close_list(bags, bag_u);

    for (auto *e : h->endpoints) {
        if (e->listener) {
            if (abortMode) WsAbortListener(e->listener, nullptr);
            else WsCloseListener(e->listener, nullptr, nullptr);
        }
    }
    for (auto *e : h->endpoints) {
        pthread_t t{};
        bool join = false;
        bool detach_self = false;
        {
            tt::SysvScopedLock l(h->lock);
            if (e->threadRunning) {
                t = e->thread;
                e->threadRunning = false;
                pid_t wtid = __atomic_load_n(&e->threadTid, __ATOMIC_ACQUIRE);
                if (e->threadKilled || (wtid && tt_thread_tid_stopped(wtid, false)) || tt_pin_count(e) || pthread_equal(t, pthread_self()))
                    detach_self = true;
                else
                    join = true;
            }
        }
        if (join) pthread_join(t, nullptr);
        else if (detach_self) pthread_detach(t);
    }
}

HRESULT WINAPI WsCloseServiceHost(WS_SERVICE_HOST *serviceHost, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    ws_drain_retired();
    if (!serviceHost) return E_INVALIDARG;
    HostRef href(serviceHost);
    if (!href) return E_INVALIDARG;
    host_stop_all(serviceHost, false);
    {
        tt::SysvScopedLock l(serviceHost->lock);
        serviceHost->state = WS_SERVICE_HOST_STATE_CLOSED;
    }
    return S_OK;
}

HRESULT WINAPI WsAbortServiceHost(WS_SERVICE_HOST *serviceHost, WS_ERROR *error) {
    if (!serviceHost) return E_INVALIDARG;
    HostRef href(serviceHost);
    if (!href) return E_INVALIDARG;
    host_stop_all(serviceHost, true);
    {
        tt::SysvScopedLock l(serviceHost->lock);
        serviceHost->state = WS_SERVICE_HOST_STATE_FAULTED;
    }
    return S_OK;
}

HRESULT WINAPI WsResetServiceHost(WS_SERVICE_HOST *serviceHost, WS_ERROR *error) {
    if (!serviceHost) return E_INVALIDARG;
    HostRef href(serviceHost);
    if (!href) return E_INVALIDARG;
    {
        tt::SysvScopedLock l(serviceHost->lock);
        if (serviceHost->state != WS_SERVICE_HOST_STATE_CREATED &&
            serviceHost->state != WS_SERVICE_HOST_STATE_CLOSED &&
            serviceHost->state != WS_SERVICE_HOST_STATE_FAULTED)
            return WS_E_INVALID_OPERATION;
    }
    for (auto *e : serviceHost->endpoints) {
        if (e->listener) WsResetListener(e->listener, error);
    }
    {
        tt::SysvScopedLock l(serviceHost->lock);
        serviceHost->state = WS_SERVICE_HOST_STATE_CREATED;
    }
    return S_OK;
}

void WINAPI WsFreeServiceHost(WS_SERVICE_HOST *serviceHost) {
    {
        HostRef pin(serviceHost);
        if (pin) {
            bool destroyNow = false;
            if (ws_obj_begin_free(serviceHost, MAGIC_HOST, &destroyNow))
                host_stop_all(serviceHost, true);
        }
    }
    ws_drain_retired();
}

HRESULT WINAPI WsGetServiceHostProperty(WS_SERVICE_HOST *serviceHost, WS_SERVICE_PROPERTY_ID id,
                                        void *value, ULONG valueSize, WS_ERROR *error) {
    if (!serviceHost) return E_INVALIDARG;
    HostRef href(serviceHost);
    if (!href || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    switch (id) {
        case WS_SERVICE_PROPERTY_HOST_USER_STATE:
            if (valueSize != sizeof(void *)) return E_INVALIDARG;
            return tt::com_poke_ptr_ms(reinterpret_cast<void **>(value), serviceHost->hostUserState) ? S_OK : E_INVALIDARG;
        case WS_SERVICE_PROPERTY_FAULT_DISCLOSURE:
            if (valueSize != sizeof(WS_FAULT_DISCLOSURE)) return E_INVALIDARG;
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(value), (uint32_t)serviceHost->faultDisclosure) ? S_OK : E_INVALIDARG;
        case WS_SERVICE_PROPERTY_FAULT_LANGID:
            if (valueSize != sizeof(WORD)) return E_INVALIDARG;
            return ws_poke_raw(value, &serviceHost->faultLangId, sizeof(WORD)) ? S_OK : E_INVALIDARG;
        case WS_SERVICE_PROPERTY_HOST_STATE:
            if (valueSize != sizeof(WS_SERVICE_HOST_STATE)) return E_INVALIDARG;
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(value), (uint32_t)serviceHost->state) ? S_OK : E_INVALIDARG;
        case WS_SERVICE_PROPERTY_CLOSE_TIMEOUT:
            if (valueSize != sizeof(ULONG)) return E_INVALIDARG;
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(value), serviceHost->closeTimeout) ? S_OK : E_INVALIDARG;
        default:
            return E_INVALIDARG;
    }
}

HRESULT WINAPI WsGetOperationContextProperty(const WS_OPERATION_CONTEXT *context,
                                             WS_OPERATION_CONTEXT_PROPERTY_ID id,
                                             void *value, ULONG valueSize, WS_ERROR *error) {
    if (!valid_opctx(context) || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    auto write_ptr = [&](const void *p) -> HRESULT {
        if (valueSize != sizeof(void *)) return E_INVALIDARG;
        return tt::com_poke_ptr_ms(reinterpret_cast<void **>(value), const_cast<void *>(p)) ? S_OK : E_INVALIDARG;
    };
    switch (id) {
        case WS_OPERATION_CONTEXT_PROPERTY_CHANNEL:              return write_ptr(context->channel);
        case WS_OPERATION_CONTEXT_PROPERTY_CONTRACT_DESCRIPTION: return write_ptr(context->contractDescription);
        case WS_OPERATION_CONTEXT_PROPERTY_HOST_USER_STATE:      return write_ptr(context->hostUserState);
        case WS_OPERATION_CONTEXT_PROPERTY_CHANNEL_USER_STATE:   return write_ptr(context->channelUserState);
        case WS_OPERATION_CONTEXT_PROPERTY_INPUT_MESSAGE:        return write_ptr(context->inputMessage);
        case WS_OPERATION_CONTEXT_PROPERTY_OUTPUT_MESSAGE:       return write_ptr(context->outputMessage);
        case WS_OPERATION_CONTEXT_PROPERTY_HEAP:                 return write_ptr(context->heap);
        case WS_OPERATION_CONTEXT_PROPERTY_LISTENER:             return write_ptr(context->listener);
        case WS_OPERATION_CONTEXT_PROPERTY_ENDPOINT_ADDRESS:
            if (valueSize != sizeof(WS_ENDPOINT_ADDRESS)) return E_INVALIDARG;
            return ws_poke_raw(value, &context->endpointAddress, sizeof(WS_ENDPOINT_ADDRESS)) ? S_OK : E_INVALIDARG;
        default:
            return E_INVALIDARG;
    }
}

HRESULT WINAPI WsRegisterOperationForCancel(const WS_OPERATION_CONTEXT *context,
                                            WS_OPERATION_CANCEL_CALLBACK cancelCallback,
                                            WS_OPERATION_FREE_STATE_CALLBACK freestateCallback,
                                            void *userState, WS_ERROR *error) {
    if (!valid_opctx(context) || !tt_code_callable((const void *)cancelCallback)) return E_INVALIDARG;
    if (freestateCallback && !tt_code_callable((const void *)freestateCallback)) return E_INVALIDARG;
    auto *ctx = const_cast<WS_OPERATION_CONTEXT *>(context);
    tt::ScopedLock l(ctx->cancelLock);
    if (ctx->cancelRegistered) return WS_E_INVALID_OPERATION;
    ctx->cancelRegistered = true;
    ctx->cancelCb = cancelCallback;
    ctx->freeStateCb = freestateCallback;
    ctx->cancelUserState = userState;
    return S_OK;
}

/* =========================================================================
 * Metadata & Policy (WS_METADATA / WS_POLICY)
 * ========================================================================= */

struct WS_POLICY {
    uint32_t magic = MAGIC_POLICY;
    WS_POLICY_STATE state = WS_POLICY_STATE_CREATED;
    ULONG maxAlternatives = 32;
    ULONG maxDepth = 32;
    ULONG maxExtensions = 32;
    struct Alternative {
        WS_CHANNEL_BINDING binding = WS_HTTP_CHANNEL_BINDING;
        WS_ENCODING encoding = WS_ENCODING_XML_UTF8;
        uint32_t securityBindingsMask = 0; /* bitmask of (1u << WS_SECURITY_BINDING_CONSTRAINT_TYPE) */
        ULONG httpAuthSchemes = 0;         /* bitmask: 2 Basic, 4 Digest, 8 NTLM, 16 Negotiate */
    };
    std::vector<Alternative> alternatives;
};

struct WS_METADATA {
    uint32_t magic = MAGIC_META;
    WS_METADATA_STATE state = WS_METADATA_STATE_CREATED;
    WS_HEAP *heap = nullptr;
    ULONG maxDocuments = 32;
    BOOL verifyHostNames = FALSE;
    std::vector<WS_METADATA_ENDPOINT> endpoints;
    std::vector<WS_POLICY *> policies;
    std::vector<WS_ENDPOINT_ADDRESS *> missingDocs;
    size_t missingDocIdx = 0;

    ~WS_METADATA() {
        for (auto *p : policies) delete p;
        if (heap) WsFreeHeap(heap);
    }
};


static bool valid_policy(const WS_POLICY *p) {
    return p && probe_read_t(p) && p->magic == MAGIC_POLICY;
}

HRESULT WINAPI WsCreateMetadata(const WS_METADATA_PROPERTY *properties, ULONG propertyCount,
                                WS_METADATA **metadata, WS_ERROR *error) {
    if (!probe_write_t(metadata) || !tt::com_clear(metadata)) return E_INVALIDARG;
    if (propertyCount > 0 && (!properties || !probe_read_t(properties, propertyCount))) return E_INVALIDARG;
    auto *m = new (std::nothrow) WS_METADATA();
    if (!m) return E_OUTOFMEMORY;
    HRESULT hr = WsCreateHeap(4u * 1024u * 1024u, 0, nullptr, 0, &m->heap, error);
    if (FAILED(hr)) { delete m; return hr; }
    for (ULONG i = 0; i < propertyCount; ++i) {
        WS_METADATA_PROPERTY p{};
        if (!ws_take(properties + i, &p) || !p.value || !probe_read(p.value, p.valueSize)) { delete m; return E_INVALIDARG; }
        if (p.id == WS_METADATA_PROPERTY_MAX_DOCUMENTS && p.valueSize == sizeof(ULONG)) {
            if (!ws_peek_raw(&m->maxDocuments, p.value, sizeof(ULONG))) { delete m; return E_INVALIDARG; }
        } else if (p.id == WS_METADATA_PROPERTY_VERIFY_HOST_NAMES && p.valueSize == sizeof(BOOL)) {
            if (!ws_peek_raw(&m->verifyHostNames, p.value, sizeof(BOOL))) { delete m; return E_INVALIDARG; }
        }
    }
    ws_obj_register(m, MAGIC_META);
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(metadata), m)) {
        ws_obj_unregister(m, MAGIC_META);
        delete m;
        return E_INVALIDARG;
    }
    return S_OK;
}

static void destroy_metadata(WS_METADATA *metadata) {
    metadata->magic = 0;
    delete metadata;
}
using MetadataRef = WsObjRef<WS_METADATA, MAGIC_META, destroy_metadata>;

void WINAPI WsFreeMetadata(WS_METADATA *metadata) {
    bool destroyNow = false;
    if (!ws_obj_begin_free(metadata, MAGIC_META, &destroyNow)) return;
    if (destroyNow) destroy_metadata(metadata);
}

HRESULT WINAPI WsResetMetadata(WS_METADATA *metadata, WS_ERROR *error) {
    if (!metadata) return E_INVALIDARG;
    MetadataRef mref(metadata);
    if (!mref) return E_INVALIDARG;
    for (auto *p : metadata->policies) delete p;
    metadata->policies.clear();
    metadata->endpoints.clear();
    metadata->missingDocs.clear();
    metadata->missingDocIdx = 0;
    metadata->state = WS_METADATA_STATE_CREATED;
    if (metadata->heap) WsResetHeap(metadata->heap, error);
    return S_OK;
}

HRESULT WINAPI WsGetMetadataProperty(WS_METADATA *metadata, WS_METADATA_PROPERTY_ID id,
                                     void *value, ULONG valueSize, WS_ERROR *error) {
    if (!metadata) return E_INVALIDARG;
    MetadataRef mref(metadata);
    if (!mref || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    switch (id) {
        case WS_METADATA_PROPERTY_STATE:
            if (valueSize != sizeof(WS_METADATA_STATE)) return E_INVALIDARG;
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(value), (uint32_t)metadata->state) ? S_OK : E_INVALIDARG;
        case WS_METADATA_PROPERTY_MAX_DOCUMENTS:
            if (valueSize != sizeof(ULONG)) return E_INVALIDARG;
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(value), metadata->maxDocuments) ? S_OK : E_INVALIDARG;
        case WS_METADATA_PROPERTY_VERIFY_HOST_NAMES:
            if (valueSize != sizeof(BOOL)) return E_INVALIDARG;
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(value), (uint32_t)metadata->verifyHostNames) ? S_OK : E_INVALIDARG;
        case WS_METADATA_PROPERTY_HEAP_REQUESTED_SIZE:
            return WsGetHeapProperty(metadata->heap, WS_HEAP_PROPERTY_REQUESTED_SIZE, value, valueSize, error);
        default:
            return E_INVALIDARG;
    }
}

HRESULT WINAPI WsReadMetadata(WS_METADATA *metadata, WS_XML_READER *reader,
                              const WS_STRING *url, WS_ERROR *error) {
    if (!metadata) return E_INVALIDARG;
    MetadataRef mref(metadata);
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!mref || !rref) return E_INVALIDARG;
    if (url && !probe_ws_string(url)) return E_INVALIDARG;

    struct PolAlt {
        uint32_t secMask = 0;
        ULONG httpSchemes = 0;
    };
    struct ParsedEndpoint {
        size_t epIdx = 0;
        std::string bindingName;
        std::vector<std::string> refs;
        std::vector<PolAlt> inlineAlts;
    };
    struct ElemCtx {
        int kind = 0; /* 1=Policy, 2=ExactlyOne, 3=All, 4=binding, 5=port */
        std::string name;
    };
    auto strip_prefix = [](const std::string &q) -> std::string {
        size_t c = q.find(':');
        return c == std::string::npos ? q : q.substr(c + 1);
    };

    std::unordered_map<std::string, std::vector<PolAlt>> namedPolicies;
    std::unordered_map<std::string, std::vector<std::string>> bindingRefs;
    std::unordered_map<std::string, std::vector<PolAlt>> bindingInline;
    std::vector<ParsedEndpoint> parsedEps;

    auto add_unique_alt = [](std::vector<PolAlt> &v, const PolAlt &pa) {
        for (const auto &x : v)
            if (x.secMask == pa.secMask && x.httpSchemes == pa.httpSchemes) return;
        v.push_back(pa);
    };
    auto add_unique_ref = [](std::vector<std::string> &v, const std::string &ref) {
        if (std::find(v.begin(), v.end(), ref) == v.end()) v.push_back(ref);
    };

    std::vector<ElemCtx> stack;
    std::string curService, curPort, curBinding, curDefBinding;
    int curPortEpIdx = -1;
    std::vector<std::string> curPortRefs;
    std::vector<PolAlt> curPortInline;
    int topPolicyDepth = -1;
    std::string topPolicyId;
    std::vector<PolAlt> curPolicyAlts;
    int exactlyOneDepth = -1;
    int allAltIndex = -1;

    auto finish_top_policy = [&]() {
        if (curPolicyAlts.empty()) curPolicyAlts.push_back(PolAlt{});
        std::vector<PolAlt> dedup;
        for (const auto &pa : curPolicyAlts) add_unique_alt(dedup, pa);
        if (!topPolicyId.empty()) {
            namedPolicies[topPolicyId] = std::move(dedup);
        } else if (!curPort.empty()) {
            for (const auto &pa : dedup) add_unique_alt(curPortInline, pa);
        } else if (!curDefBinding.empty()) {
            auto &v = bindingInline[curDefBinding];
            for (const auto &pa : dedup) add_unique_alt(v, pa);
        }
        topPolicyDepth = -1;
        topPolicyId.clear();
        curPolicyAlts.clear();
        exactlyOneDepth = -1;
        allAltIndex = -1;
    };

    while (true) {
        const WS_XML_NODE *node = nullptr;
        HRESULT hr = WsGetReaderNode(reader, &node, error);
        if (FAILED(hr)) return hr;
        if (node->nodeType == WS_XML_NODE_TYPE_EOF) break;
        if (node->nodeType == WS_XML_NODE_TYPE_ELEMENT) {
            const auto *el = (const WS_XML_ELEMENT_NODE *)node;
            auto get_attr = [&](const char *aname) -> std::string {
                for (ULONG ai = 0; ai < el->attributeCount; ++ai) {
                    const WS_XML_ATTRIBUTE *a = el->attributes[ai];
                    if (a && !a->isXmlNs && a->localName && xml_str_eq_lit(a->localName, aname)) {
                        if (SUCCEEDED(WsReadStartAttribute(reader, ai, nullptr))) {
                            BYTE buf[1024]; ULONG got = 0;
                            WsReadCharsUtf8(reader, buf, sizeof(buf), &got, nullptr);
                            WsReadEndAttribute(reader, nullptr);
                            return std::string((const char *)buf, got);
                        }
                    }
                }
                return {};
            };
            const int depth = (int)stack.size();
            ElemCtx ctx{};
            if (xml_str_eq_lit(el->localName, "Policy")) {
                ctx.kind = 1;
                if (topPolicyDepth < 0) {
                    topPolicyDepth = depth;
                    topPolicyId = get_attr("Id");
                    curPolicyAlts.clear();
                    exactlyOneDepth = -1;
                    allAltIndex = -1;
                }
            } else if (xml_str_eq_lit(el->localName, "ExactlyOne")) {
                ctx.kind = 2;
                if (topPolicyDepth >= 0 && exactlyOneDepth < 0) exactlyOneDepth = depth;
            } else if (xml_str_eq_lit(el->localName, "All")) {
                ctx.kind = 3;
                if (topPolicyDepth >= 0 && (exactlyOneDepth < 0 || depth == exactlyOneDepth + 1)) {
                    curPolicyAlts.push_back(PolAlt{});
                    allAltIndex = (int)curPolicyAlts.size() - 1;
                }
            } else if (xml_str_eq_lit(el->localName, "PolicyReference")) {
                std::string uri = get_attr("URI");
                if (!uri.empty() && uri[0] == '#') uri.erase(0, 1);
                if (!uri.empty()) {
                    if (!curPort.empty()) add_unique_ref(curPortRefs, uri);
                    else if (!curDefBinding.empty()) add_unique_ref(bindingRefs[curDefBinding], uri);
                }
            } else if (xml_str_eq_lit(el->localName, "binding")) {
                ctx.kind = 4;
                curDefBinding = get_attr("name");
            } else if (xml_str_eq_lit(el->localName, "service")) {
                curService = get_attr("name");
            } else if (xml_str_eq_lit(el->localName, "port")) {
                ctx.kind = 5;
                curPort = get_attr("name");
                curBinding = strip_prefix(get_attr("binding"));
                curPortEpIdx = -1;
                curPortRefs.clear();
                curPortInline.clear();
            } else if (xml_str_eq_lit(el->localName, "address")) {
                std::string loc = get_attr("location");
                if (!loc.empty()) {
                    WS_METADATA_ENDPOINT ep{};
                    std::u16string loc16 = utf8_to_utf16(loc.data(), loc.size());
                    ep.endpointAddress.url.length = (ULONG)loc16.size();
                    ep.endpointAddress.url.chars = heap_dup_wstr(metadata->heap, (const WCHAR *)loc16.data(), ep.endpointAddress.url.length, true);
                    if (ep.endpointAddress.url.length > 0 && !ep.endpointAddress.url.chars) return E_OUTOFMEMORY;
                    auto *pol = new (std::nothrow) WS_POLICY();
                    if (pol) {
                        WS_POLICY::Alternative alt{};
                        if (loc.rfind("net.tcp://", 0) == 0) alt.binding = WS_TCP_CHANNEL_BINDING;
                        else if (loc.rfind("soap.udp://", 0) == 0) alt.binding = WS_UDP_CHANNEL_BINDING;
                        else alt.binding = WS_HTTP_CHANNEL_BINDING;
                        pol->alternatives.push_back(alt);
                        metadata->policies.push_back(pol);
                        ep.endpointPolicy = pol;
                    }
                    if (!curPort.empty()) {
                        ep.portName = (WS_XML_STRING *)heap_alloc_zero(metadata->heap, sizeof(WS_XML_STRING));
                        if (ep.portName) { WS_XML_STRING v = make_xml_string_view(curPort); heap_dup_xml_string(metadata->heap, v, ep.portName); }
                    }
                    if (!curService.empty()) {
                        ep.serviceName = (WS_XML_STRING *)heap_alloc_zero(metadata->heap, sizeof(WS_XML_STRING));
                        if (ep.serviceName) { WS_XML_STRING v = make_xml_string_view(curService); heap_dup_xml_string(metadata->heap, v, ep.serviceName); }
                    }
                    ParsedEndpoint pe{};
                    pe.epIdx = metadata->endpoints.size();
                    pe.bindingName = curBinding;
                    pe.refs = curPortRefs;
                    pe.inlineAlts = curPortInline;
                    metadata->endpoints.push_back(ep);
                    curPortEpIdx = (int)parsedEps.size();
                    parsedEps.push_back(std::move(pe));
                }
            } else if (xml_str_eq_lit(el->localName, "import")) {
                std::string loc = get_attr("location");
                if (loc.empty()) loc = get_attr("schemaLocation");
                if (!loc.empty()) {
                    auto *addr = (WS_ENDPOINT_ADDRESS *)heap_alloc_zero(metadata->heap, sizeof(WS_ENDPOINT_ADDRESS));
                    if (addr) {
                        std::u16string loc16 = utf8_to_utf16(loc.data(), loc.size());
                        addr->url.length = (ULONG)loc16.size();
                        addr->url.chars = heap_dup_wstr(metadata->heap, (const WCHAR *)loc16.data(), addr->url.length, true);
                        if (addr->url.length > 0 && !addr->url.chars) return E_OUTOFMEMORY;
                        metadata->missingDocs.push_back(addr);
                    }
                }
            } else if (topPolicyDepth >= 0) {
                auto add_sec = [&](uint32_t bit, ULONG scheme = 0) {
                    if (curPolicyAlts.empty()) { curPolicyAlts.push_back(PolAlt{}); allAltIndex = 0; }
                    size_t idx = (allAltIndex >= 0 && (size_t)allAltIndex < curPolicyAlts.size()) ? (size_t)allAltIndex : 0;
                    curPolicyAlts[idx].secMask |= bit;
                    curPolicyAlts[idx].httpSchemes |= scheme;
                };
                if (xml_str_eq_lit(el->localName, "HttpsToken") || xml_str_eq_lit(el->localName, "SslTransportSecurity"))
                    add_sec(1u << WS_SSL_TRANSPORT_SECURITY_BINDING_TYPE);
                else if (xml_str_eq_lit(el->localName, "WindowsTransportSecurity"))
                    add_sec(1u << WS_TCP_SSPI_TRANSPORT_SECURITY_BINDING_TYPE);
                else if (xml_str_eq_lit(el->localName, "BasicAuthentication"))
                    add_sec(1u << WS_HTTP_HEADER_AUTH_SECURITY_BINDING_TYPE, 2u);
                else if (xml_str_eq_lit(el->localName, "DigestAuthentication"))
                    add_sec(1u << WS_HTTP_HEADER_AUTH_SECURITY_BINDING_TYPE, 4u);
                else if (xml_str_eq_lit(el->localName, "NtlmAuthentication"))
                    add_sec(1u << WS_HTTP_HEADER_AUTH_SECURITY_BINDING_TYPE, 8u);
                else if (xml_str_eq_lit(el->localName, "NegotiateAuthentication"))
                    add_sec(1u << WS_HTTP_HEADER_AUTH_SECURITY_BINDING_TYPE, 16u);
                else if (xml_str_eq_lit(el->localName, "UsernameToken"))
                    add_sec(1u << WS_USERNAME_MESSAGE_SECURITY_BINDING_TYPE);
                else if (xml_str_eq_lit(el->localName, "KerberosToken"))
                    add_sec(1u << WS_KERBEROS_APREQ_MESSAGE_SECURITY_BINDING_TYPE);
                else if (xml_str_eq_lit(el->localName, "IssuedToken"))
                    add_sec(1u << 6);
                else if (xml_str_eq_lit(el->localName, "X509Token"))
                    add_sec(1u << 7);
                else if (xml_str_eq_lit(el->localName, "SecureConversationToken"))
                    add_sec(1u << 8);
            }
            stack.push_back(std::move(ctx));
        } else if (node->nodeType == WS_XML_NODE_TYPE_END_ELEMENT && !stack.empty()) {
            const int depth = (int)stack.size() - 1;
            const int kind = stack.back().kind;
            stack.pop_back();
            if (kind == 1 && depth == topPolicyDepth) finish_top_policy();
            else if (kind == 2 && depth == exactlyOneDepth) exactlyOneDepth = -1;
            else if (kind == 4) curDefBinding.clear();
            else if (kind == 5) {
                /* attach port-level refs/inline policies that appeared after <soap:address> for this <port> only */
                if (curPortEpIdx >= 0 && (size_t)curPortEpIdx < parsedEps.size()) {
                    parsedEps[curPortEpIdx].refs = curPortRefs;
                    parsedEps[curPortEpIdx].inlineAlts = curPortInline;
                }
                curPortEpIdx = -1;
                curPort.clear();
                curBinding.clear();
                curPortRefs.clear();
                curPortInline.clear();
            }
        }
        hr = WsReadNode(reader, error);
        if (FAILED(hr)) return hr;
    }

    /* Resolve policy references from bindings & ports into endpoint WS_POLICY alternatives */
    auto merge_alts = [&](std::vector<PolAlt> &acc, const std::vector<PolAlt> &add) {
        if (add.empty()) return;
        std::vector<PolAlt> next;
        if (acc.empty()) {
            for (const auto &b : add) add_unique_alt(next, b);
        } else {
            for (const auto &a : acc) {
                for (const auto &b : add) {
                    add_unique_alt(next, PolAlt{ a.secMask | b.secMask, a.httpSchemes | b.httpSchemes });
                }
            }
        }
        acc = std::move(next);
    };
    for (const auto &pe : parsedEps) {
        if (pe.epIdx >= metadata->endpoints.size()) continue;
        WS_POLICY *pol = metadata->endpoints[pe.epIdx].endpointPolicy;
        if (!pol || pol->alternatives.empty()) continue;
        const WS_CHANNEL_BINDING chBind = pol->alternatives[0].binding;
        std::vector<PolAlt> combined;
        if (!pe.bindingName.empty()) {
            if (auto it = bindingRefs.find(pe.bindingName); it != bindingRefs.end())
                for (const auto &ref : it->second)
                    if (auto pit = namedPolicies.find(ref); pit != namedPolicies.end())
                        merge_alts(combined, pit->second);
            if (auto it = bindingInline.find(pe.bindingName); it != bindingInline.end())
                merge_alts(combined, it->second);
        }
        for (const auto &ref : pe.refs)
            if (auto pit = namedPolicies.find(ref); pit != namedPolicies.end())
                merge_alts(combined, pit->second);
        merge_alts(combined, pe.inlineAlts);
        if (!combined.empty()) {
            pol->alternatives.clear();
            for (const auto &pa : combined) {
                WS_POLICY::Alternative alt{};
                alt.binding = chBind;
                alt.securityBindingsMask = pa.secMask;
                alt.httpAuthSchemes = pa.httpSchemes;
                pol->alternatives.push_back(alt);
            }
        }
    }

    metadata->state = WS_METADATA_STATE_RESOLVED;
    return S_OK;
}

HRESULT WINAPI WsGetMetadataEndpoints(WS_METADATA *metadata, WS_METADATA_ENDPOINTS *endpoints, WS_ERROR *error) {
    if (!metadata) return E_INVALIDARG;
    MetadataRef mref(metadata);
    if (!mref || !probe_write_t(endpoints)) return E_INVALIDARG;
    WS_METADATA_ENDPOINTS out{};
    out.endpointCount = (ULONG)metadata->endpoints.size();
    out.endpoints = metadata->endpoints.empty() ? nullptr : metadata->endpoints.data();
    return ws_poke_raw(endpoints, &out, sizeof(out)) ? S_OK : E_INVALIDARG;
}

HRESULT WINAPI WsGetMissingMetadataDocumentAddress(WS_METADATA *metadata, WS_ENDPOINT_ADDRESS **address,
                                                   WS_ERROR *error) {
    if (!metadata) return E_INVALIDARG;
    MetadataRef mref(metadata);
    if (!mref || !probe_write_t(address)) return E_INVALIDARG;
    WS_ENDPOINT_ADDRESS *next = (metadata->missingDocIdx < metadata->missingDocs.size())
        ? metadata->missingDocs[metadata->missingDocIdx] : nullptr;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(address), next)) return E_INVALIDARG;
    if (next) metadata->missingDocIdx++;
    return S_OK;
}

HRESULT WINAPI WsGetPolicyAlternativeCount(WS_POLICY *policy, ULONG *count, WS_ERROR *error) {
    if (!valid_policy(policy) || !probe_write_t(count)) return E_INVALIDARG;
    ULONG n = (ULONG)policy->alternatives.size();
    return tt::com_poke_u32_ms(count, n) ? S_OK : E_INVALIDARG;
}

HRESULT WINAPI WsGetPolicyProperty(WS_POLICY *policy, WS_POLICY_PROPERTY_ID id,
                                   void *value, ULONG valueSize, WS_ERROR *error) {
    if (!valid_policy(policy) || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    switch (id) {
        case WS_POLICY_PROPERTY_STATE:
            if (valueSize != sizeof(WS_POLICY_STATE)) return E_INVALIDARG;
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(value), (uint32_t)policy->state) ? S_OK : E_INVALIDARG;
        case WS_POLICY_PROPERTY_MAX_ALTERNATIVES:
            if (valueSize != sizeof(ULONG)) return E_INVALIDARG;
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(value), policy->maxAlternatives) ? S_OK : E_INVALIDARG;
        case WS_POLICY_PROPERTY_MAX_DEPTH:
            if (valueSize != sizeof(ULONG)) return E_INVALIDARG;
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(value), policy->maxDepth) ? S_OK : E_INVALIDARG;
        case WS_POLICY_PROPERTY_MAX_EXTENSIONS:
            if (valueSize != sizeof(ULONG)) return E_INVALIDARG;
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(value), policy->maxExtensions) ? S_OK : E_INVALIDARG;
        default:
            return E_INVALIDARG;
    }
}

HRESULT WINAPI WsMatchPolicyAlternative(WS_POLICY *policy, ULONG alternativeIndex,
                                        WS_POLICY_CONSTRAINTS *policyConstraints, BOOL matchRequired,
                                        WS_HEAP *heap, WS_ERROR *error) {
    WS_POLICY_CONSTRAINTS pc{};
    if (!valid_policy(policy) || !ws_take(policyConstraints, &pc) || !ws_obj_valid(heap, MAGIC_HEAP))
        return E_INVALIDARG;
    if (alternativeIndex >= policy->alternatives.size()) return E_INVALIDARG;
    const auto &alt = policy->alternatives[alternativeIndex];

    struct SecBindConstraint {
        ULONG type;
        void *propertyConstraints;
        ULONG propertyConstraintCount;
    };
    uint32_t wantMask = 0;
    if (pc.securityConstraints) {
        WS_SECURITY_CONSTRAINTS sec{};
        if (!ws_take(pc.securityConstraints, &sec)) return E_INVALIDARG;
        if (sec.securityBindingConstraintCount > 0) {
            if (!sec.securityBindingConstraints || !probe_read_t(sec.securityBindingConstraints, sec.securityBindingConstraintCount))
                return E_INVALIDARG;
            for (ULONG i = 0; i < sec.securityBindingConstraintCount; ++i) {
                void *cptr = nullptr;
                SecBindConstraint bc{};
                if (!ws_take(sec.securityBindingConstraints + i, &cptr) || !ws_take((const SecBindConstraint *)cptr, &bc))
                    return E_INVALIDARG;
                if (!bc.type || bc.type > 9) return E_INVALIDARG;
                wantMask |= (1u << bc.type);
            }
        }
    }

    bool matched = (pc.channelBinding == alt.binding) && (wantMask == alt.securityBindingsMask);
    if (matched) return S_OK;
    return matchRequired ? WS_E_INVALID_FORMAT : S_FALSE;
}

/* =========================================================================
 * Security Token & Security Context
 * ========================================================================= */

struct WS_SECURITY_TOKEN {
    uint32_t magic = MAGIC_TOKEN;
    WS_HEAP *heap = nullptr;
    WS_XML_BUFFER *serializedXml = nullptr;
    WS_XML_BUFFER *attachedRefXml = nullptr;
    WS_XML_BUFFER *unattachedRefXml = nullptr;
    ULONG keyType = 0;
    WS_DATETIME validFrom{};
    WS_DATETIME validTill{};
    std::vector<uint8_t> symmetricKey;

    ~WS_SECURITY_TOKEN() {
        if (heap) WsFreeHeap(heap);
    }
};

struct WS_SECURITY_CONTEXT {
    uint32_t magic = MAGIC_SECCTX;
    bool revoked = false;
    WS_UNIQUE_ID identifier{};
    std::u16string username;
    WS_XML_BUFFER *samlAssertion = nullptr;
};


static bool valid_secctx(const WS_SECURITY_CONTEXT *c) {
    return c && probe_read_t(c) && c->magic == MAGIC_SECCTX;
}

static void destroy_token(WS_SECURITY_TOKEN *token) {
    token->magic = 0;
    delete token;
}
using TokenRef = WsObjRef<WS_SECURITY_TOKEN, MAGIC_TOKEN, destroy_token>;

HRESULT WINAPI WsCreateXmlSecurityToken(WS_XML_BUFFER *tokenXml, WS_SECURITY_KEY_HANDLE *tokenKey,
                                        const WS_XML_SECURITY_TOKEN_PROPERTY *properties,
                                        ULONG propertyCount, WS_SECURITY_TOKEN **token, WS_ERROR *error) {
    if (!tokenXml) return E_INVALIDARG;
    XmlBufRef bref(tokenXml);
    if (!bref || !probe_write_t(token) || !tt::com_clear(token))
        return E_INVALIDARG;
    if (propertyCount > 0 && !probe_read_t(properties, propertyCount)) return E_INVALIDARG;

    auto *t = new (std::nothrow) WS_SECURITY_TOKEN();
    if (!t) return E_OUTOFMEMORY;
    HRESULT hr = WsCreateHeap(1024 * 1024, 0, nullptr, 0, &t->heap, error);
    if (FAILED(hr)) { delete t; return hr; }
    hr = WsCreateXmlBuffer(t->heap, nullptr, 0, &t->serializedXml, error);
    if (SUCCEEDED(hr) && tokenXml->bof) {
        for (XmlNode *c = tokenXml->bof->firstChild; c; c = c->nextSibling) {
            XmlNode *cl = xmlnode_clone_subtree(c);
            if (cl) {
                xmlnode_append_child(t->serializedXml->bof, cl);
                xmlbuf_register_subtree(t->serializedXml, cl);
            }
        }
    }
    WS_SECURITY_KEY_HANDLE keySnap{};
    if (tokenKey && ws_take(tokenKey, &keySnap)) t->keyType = keySnap.keyHandleType;
    ws_obj_register(t, MAGIC_TOKEN);
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(token), t)) {
        ws_obj_unregister(t, MAGIC_TOKEN);
        delete t;
        return E_INVALIDARG;
    }
    return S_OK;
}

void WINAPI WsFreeSecurityToken(WS_SECURITY_TOKEN *token) {
    bool destroyNow = false;
    if (!ws_obj_begin_free(token, MAGIC_TOKEN, &destroyNow)) return;
    if (destroyNow) destroy_token(token);
}

HRESULT WINAPI WsGetSecurityTokenProperty(WS_SECURITY_TOKEN *securityToken,
                                          WS_SECURITY_TOKEN_PROPERTY_ID id,
                                          void *value, ULONG valueSize,
                                          WS_HEAP *heap, WS_ERROR *error) {
    if (!securityToken) return E_INVALIDARG;
    TokenRef tref(securityToken);
    if (!tref || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    if (heap && !ws_obj_valid(heap, MAGIC_HEAP)) return E_INVALIDARG;
    switch (id) {
        case WS_SECURITY_TOKEN_PROPERTY_KEY_TYPE:
            if (valueSize != sizeof(ULONG)) return E_INVALIDARG;
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(value), securityToken->keyType) ? S_OK : E_INVALIDARG;
        case WS_SECURITY_TOKEN_PROPERTY_VALID_FROM_TIME:
            if (valueSize != sizeof(WS_DATETIME)) return E_INVALIDARG;
            return ws_poke_raw(value, &securityToken->validFrom, sizeof(WS_DATETIME)) ? S_OK : E_INVALIDARG;
        case WS_SECURITY_TOKEN_PROPERTY_VALID_TILL_TIME:
            if (valueSize != sizeof(WS_DATETIME)) return E_INVALIDARG;
            return ws_poke_raw(value, &securityToken->validTill, sizeof(WS_DATETIME)) ? S_OK : E_INVALIDARG;
        case WS_SECURITY_TOKEN_PROPERTY_SERIALIZED_XML:
            if (valueSize != sizeof(WS_XML_BUFFER *)) return E_INVALIDARG;
            return tt::com_poke_ptr_ms(reinterpret_cast<void **>(value), securityToken->serializedXml) ? S_OK : E_INVALIDARG;
        case WS_SECURITY_TOKEN_PROPERTY_ATTACHED_REFERENCE_XML:
            if (valueSize != sizeof(WS_XML_BUFFER *)) return E_INVALIDARG;
            return tt::com_poke_ptr_ms(reinterpret_cast<void **>(value), securityToken->attachedRefXml) ? S_OK : E_INVALIDARG;
        case WS_SECURITY_TOKEN_PROPERTY_UNATTACHED_REFERENCE_XML:
            if (valueSize != sizeof(WS_XML_BUFFER *)) return E_INVALIDARG;
            return tt::com_poke_ptr_ms(reinterpret_cast<void **>(value), securityToken->unattachedRefXml) ? S_OK : E_INVALIDARG;
        case WS_SECURITY_TOKEN_PROPERTY_SYMMETRIC_KEY: {
            if (valueSize != sizeof(WS_BYTES)) return E_INVALIDARG;
            WS_BYTES b{ (ULONG)securityToken->symmetricKey.size(),
                        securityToken->symmetricKey.empty() ? nullptr : securityToken->symmetricKey.data() };
            return ws_poke_raw(value, &b, sizeof(b)) ? S_OK : E_INVALIDARG;
        }
        default:
            return E_INVALIDARG;
    }
}

HRESULT WINAPI WsGetSecurityContextProperty(WS_SECURITY_CONTEXT *securityContext,
                                            WS_SECURITY_CONTEXT_PROPERTY_ID id,
                                            void *value, ULONG valueSize, WS_ERROR *error) {
    if (!valid_secctx(securityContext) || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    if (securityContext->revoked) return WS_E_SECURITY_TOKEN_EXPIRED;
    switch (id) {
        case WS_SECURITY_CONTEXT_PROPERTY_IDENTIFIER:
            if (valueSize != sizeof(WS_UNIQUE_ID)) return E_INVALIDARG;
            return ws_poke_raw(value, &securityContext->identifier, sizeof(WS_UNIQUE_ID)) ? S_OK : E_INVALIDARG;
        case WS_SECURITY_CONTEXT_PROPERTY_USERNAME: {
            if (valueSize != sizeof(WS_STRING)) return E_INVALIDARG;
            WS_STRING s{ (ULONG)securityContext->username.size(),
                         securityContext->username.empty() ? nullptr : (WCHAR *)securityContext->username.data() };
            return ws_poke_raw(value, &s, sizeof(s)) ? S_OK : E_INVALIDARG;
        }
        case WS_SECURITY_CONTEXT_PROPERTY_SAML_ASSERTION:
            if (valueSize != sizeof(WS_XML_BUFFER *)) return E_INVALIDARG;
            return tt::com_poke_ptr_ms(reinterpret_cast<void **>(value), securityContext->samlAssertion) ? S_OK : E_INVALIDARG;
        default:
            return E_INVALIDARG;
    }
}

static bool ws_parse_iso8601_utc(const std::string &s, WS_DATETIME *out) {
    int y = 0, mo = 0, d = 0, h = 0, mi = 0, sec = 0;
    if (sscanf(s.c_str(), "%4d-%2d-%2dT%2d:%2d:%2d", &y, &mo, &d, &h, &mi, &sec) != 6) return false;
    if (y < 1601 || y > 9999 || mo < 1 || mo > 12 || d < 1 || d > 31 || h < 0 || h > 23 || mi < 0 || mi > 59 || sec < 0 || sec > 60)
        return false;
    /* 64-bit Howard Hinnant civil-to-days (exact on 32-bit i386 past Y2038 and pre-1970) */
    int64_t yr = (int64_t)y - (mo <= 2 ? 1 : 0);
    int64_t era = (yr >= 0 ? yr : yr - 399) / 400;
    int64_t yoe = yr - era * 400;
    int64_t doy = (153 * (mo + (mo > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    int64_t days_from_0001 = era * 146097 + doe - 306; /* 0001-01-01 = day 0 */
    if (days_from_0001 < 0) return false;
    uint64_t total_sec = (uint64_t)days_from_0001 * 86400ULL +
                         (uint64_t)h * 3600ULL + (uint64_t)mi * 60ULL + (uint64_t)sec;
    out->ticks = total_sec * 10000000ULL;
    out->format = WS_DATETIME_FORMAT_UTC;
    return true;
}

static XmlNode *xml_find_child_local(XmlNode *parent, const char *localName) {
    if (!parent) return nullptr;
    for (XmlNode *c = parent->firstChild; c; c = c->nextSibling) {
        if (c->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT && c->localNameStr == localName)
            return c;
    }
    return nullptr;
}

static std::string xml_collect_text(XmlNode *elem) {
    std::string out;
    if (!elem) return out;
    for (XmlNode *c = elem->firstChild; c; c = c->nextSibling) {
        if (c->pub.base.nodeType == WS_XML_NODE_TYPE_TEXT) out += c->textBytes;
    }
    return out;
}

static HRESULT clone_elem_into_xmlbuf(WS_HEAP *heap, XmlNode *src, WS_XML_BUFFER **outBuf, WS_ERROR *error) {
    *outBuf = nullptr;
    if (!src) return S_OK;
    WS_XML_BUFFER *buf = nullptr;
    HRESULT hr = WsCreateXmlBuffer(heap, nullptr, 0, &buf, error);
    if (FAILED(hr)) return hr;
    XmlNode *cl = xmlnode_clone_subtree(src);
    if (!cl) return E_OUTOFMEMORY;
    xmlnode_append_child(buf->bof, cl);
    xmlbuf_register_subtree(buf, cl);
    *outBuf = buf;
    return S_OK;
}

HRESULT WINAPI WsRequestSecurityToken(WS_CHANNEL *channel,
                                      const WS_REQUEST_SECURITY_TOKEN_PROPERTY *properties,
                                      ULONG propertyCount, WS_SECURITY_TOKEN **token,
                                      const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    (void)asyncContext;
    if (!channel) return E_INVALIDARG;
    ChannelRef cref(channel);
    if (!cref || !probe_write_t(token) || !tt::com_clear(token)) return E_INVALIDARG;
    {
        tt::SysvScopedLock l(channel->lock);
        if (channel->state != WS_CHANNEL_STATE_OPEN) return WS_E_INVALID_OPERATION;
    }
    if (propertyCount > 0 && (!properties || !probe_read_t(properties, propertyCount))) return E_INVALIDARG;

    ULONG trustVer = 1; /* 1=Feb2005, 2=1.3 */
    ULONG keyType = 1;  /* 1=Symmetric, 2=Asymmetric, 3=Bearer */
    ULONG keySize = 0;
    std::string appliesToUrl;
    std::string tokenType;
    std::string reqAction;
    std::vector<BYTE> entropy;

    for (ULONG i = 0; i < propertyCount; ++i) {
        WS_REQUEST_SECURITY_TOKEN_PROPERTY p{};
        if (!ws_take(properties + i, &p) || !p.value || !probe_read(p.value, p.valueSize))
            return E_INVALIDARG;
        switch (p.id) {
            case 1: { /* WS_REQUEST_SECURITY_TOKEN_PROPERTY_APPLIES_TO */
                WS_ENDPOINT_ADDRESS ea{};
                std::u16string tmp;
                if (p.valueSize != sizeof(ea) || !ws_take((const WS_ENDPOINT_ADDRESS *)p.value, &ea))
                    return E_INVALIDARG;
                HRESULT uhr = ws_take_u16(ea.url, tmp);
                if (FAILED(uhr)) return uhr;
                if (!tmp.empty()) appliesToUrl = utf16_to_utf8((const WCHAR *)tmp.data(), tmp.size());
                break;
            }
            case 2: /* WS_REQUEST_SECURITY_TOKEN_PROPERTY_TRUST_VERSION */
                if (p.valueSize != sizeof(ULONG) || !ws_peek_raw(&trustVer, p.value, sizeof(ULONG))) return E_INVALIDARG;
                break;
            case 4: { /* WS_REQUEST_SECURITY_TOKEN_PROPERTY_ISSUED_TOKEN_TYPE */
                WS_XML_STRING xs{};
                const WS_XML_STRING *xp = (const WS_XML_STRING *)p.value;
                if (p.valueSize != sizeof(xs) || !take_xml_string(xp, xs))
                    return E_INVALIDARG;
                if (HRESULT shr = ws_take_xml_bytes(xs, tokenType); FAILED(shr)) return shr;
                break;
            }
            case 5: { /* WS_REQUEST_SECURITY_TOKEN_PROPERTY_REQUEST_ACTION */
                WS_XML_STRING xs{};
                const WS_XML_STRING *xp = (const WS_XML_STRING *)p.value;
                if (p.valueSize != sizeof(xs) || !take_xml_string(xp, xs))
                    return E_INVALIDARG;
                if (HRESULT shr = ws_take_xml_bytes(xs, reqAction); FAILED(shr)) return shr;
                break;
            }
            case 7: /* WS_REQUEST_SECURITY_TOKEN_PROPERTY_ISSUED_TOKEN_KEY_TYPE */
                if (p.valueSize != sizeof(ULONG) || !ws_peek_raw(&keyType, p.value, sizeof(ULONG))) return E_INVALIDARG;
                break;
            case 8: /* WS_REQUEST_SECURITY_TOKEN_PROPERTY_ISSUED_TOKEN_KEY_SIZE */
                if (p.valueSize != sizeof(ULONG) || !ws_peek_raw(&keySize, p.value, sizeof(ULONG))) return E_INVALIDARG;
                break;
            case 9: { /* WS_REQUEST_SECURITY_TOKEN_PROPERTY_ISSUED_TOKEN_KEY_ENTROPY */
                WS_BYTES b{};
                if (p.valueSize != sizeof(b) || !ws_take((const WS_BYTES *)p.value, &b)) return E_INVALIDARG;
                if (b.length && (!b.bytes || !probe_read(b.bytes, b.length))) return E_INVALIDARG;
                if (b.length) {
                    if (!tt::try_vec_grow(entropy, b.length)) return E_OUTOFMEMORY;
                    entropy.resize(b.length);
                    if (!tt_peek_copy(entropy.data(), b.bytes, b.length)) return E_INVALIDARG;
                }
                break;
            }
            default:
                break;
        }
    }

    const char *trustNs = (trustVer == 2)
        ? "http://docs.oasis-open.org/ws-sx/ws-trust/200512"
        : "http://schemas.xmlsoap.org/ws/2005/02/trust";
    const char *reqTypeUri = (trustVer == 2)
        ? "http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue"
        : "http://schemas.xmlsoap.org/ws/2005/02/trust/Issue";
    const char *defaultAction = (trustVer == 2)
        ? "http://docs.oasis-open.org/ws-sx/ws-trust/200512/RST/Issue"
        : "http://schemas.xmlsoap.org/ws/2005/02/trust/RST/Issue";
    if (reqAction.empty()) reqAction = defaultAction;

    WS_MESSAGE *reqMsg = nullptr;
    WS_MESSAGE *repMsg = nullptr;
    auto cleanupMsgs = [&]() {
        if (repMsg) { WsFreeMessage(repMsg); repMsg = nullptr; }
        if (reqMsg) { WsFreeMessage(reqMsg); reqMsg = nullptr; }
    };

    HRESULT hr = WsCreateMessageForChannel(channel, nullptr, 0, &reqMsg, error);
    if (SUCCEEDED(hr)) hr = WsCreateMessageForChannel(channel, nullptr, 0, &repMsg, error);
    if (SUCCEEDED(hr)) hr = WsInitializeMessage(reqMsg, WS_BLANK_MESSAGE, nullptr, error);
    if (SUCCEEDED(hr)) {
        WS_XML_STRING actWs = make_xml_string_view(reqAction);
        hr = WsSetHeader(reqMsg, WS_ACTION_HEADER, WS_XML_STRING_TYPE, WS_WRITE_REQUIRED_VALUE, &actWs, sizeof(actWs), error);
    }
    if (SUCCEEDED(hr) && channel->addressingVersion != WS_ADDRESSING_VERSION_TRANSPORT && !channel->urlUtf16.empty()) {
        WS_ENDPOINT_ADDRESS ea{};
        ea.url = { (ULONG)channel->urlUtf16.size(), (WCHAR *)channel->urlUtf16.data() };
        hr = WsAddressMessage(reqMsg, &ea, error);
    }
    if (SUCCEEDED(hr)) hr = WsWriteMessageStart(channel, reqMsg, nullptr, error);
    if (SUCCEEDED(hr)) {
        WS_XML_WRITER *w = reqMsg->bodyWriter;
        static const BYTE kT[] = "t", kWsp[] = "wsp", kWsa[] = "wsa";
        static const BYTE kWspNs[] = "http://schemas.xmlsoap.org/ws/2004/09/policy";
        static const BYTE kWsaNs[] = "http://www.w3.org/2005/08/addressing";
        WS_XML_STRING pfxT{ 1, (BYTE *)kT, nullptr, 0 };
        WS_XML_STRING tNs{ (ULONG)strlen(trustNs), (BYTE *)trustNs, nullptr, 0 };
        auto mk = [](const char *s) -> WS_XML_STRING { return { (ULONG)strlen(s), (BYTE *)s, nullptr, 0 }; };
        auto writeTextElem = [&](const WS_XML_STRING *pfx, const char *loc, const WS_XML_STRING *ns, const std::string &val) -> HRESULT {
            WS_XML_STRING lws = mk(loc);
            HRESULT ehr = WsWriteStartElement(w, pfx, &lws, ns, error);
            if (SUCCEEDED(ehr) && !val.empty())
                ehr = WsWriteCharsUtf8(w, (const BYTE *)val.data(), (ULONG)val.size(), error);
            if (SUCCEEDED(ehr)) ehr = WsWriteEndElement(w, error);
            return ehr;
        };
        WS_XML_STRING rstLoc = mk("RequestSecurityToken");
        hr = WsWriteStartElement(w, &pfxT, &rstLoc, &tNs, error);
        if (SUCCEEDED(hr)) hr = writeTextElem(&pfxT, "RequestType", &tNs, reqTypeUri);
        if (SUCCEEDED(hr) && !tokenType.empty())
            hr = writeTextElem(&pfxT, "TokenType", &tNs, tokenType);
        if (SUCCEEDED(hr) && !appliesToUrl.empty()) {
            WS_XML_STRING pfxWsp{ 3, (BYTE *)kWsp, nullptr, 0 }, wspNs{ (ULONG)sizeof(kWspNs) - 1, (BYTE *)kWspNs, nullptr, 0 };
            WS_XML_STRING pfxWsa{ 3, (BYTE *)kWsa, nullptr, 0 }, wsaNs{ (ULONG)sizeof(kWsaNs) - 1, (BYTE *)kWsaNs, nullptr, 0 };
            WS_XML_STRING appLoc = mk("AppliesTo"), eprLoc = mk("EndpointReference");
            hr = WsWriteStartElement(w, &pfxWsp, &appLoc, &wspNs, error);
            if (SUCCEEDED(hr)) hr = WsWriteStartElement(w, &pfxWsa, &eprLoc, &wsaNs, error);
            if (SUCCEEDED(hr)) hr = writeTextElem(&pfxWsa, "Address", &wsaNs, appliesToUrl);
            if (SUCCEEDED(hr)) hr = WsWriteEndElement(w, error);
            if (SUCCEEDED(hr)) hr = WsWriteEndElement(w, error);
        }
        if (SUCCEEDED(hr) && keySize > 0)
            hr = writeTextElem(&pfxT, "KeySize", &tNs, std::to_string(keySize));
        if (SUCCEEDED(hr) && !entropy.empty()) {
            WS_XML_STRING entLoc = mk("Entropy");
            hr = WsWriteStartElement(w, &pfxT, &entLoc, &tNs, error);
            if (SUCCEEDED(hr)) hr = writeTextElem(&pfxT, "BinarySecret", &tNs, tt_base64_encode(entropy.data(), entropy.size()));
            if (SUCCEEDED(hr)) hr = WsWriteEndElement(w, error);
        }
        if (SUCCEEDED(hr)) hr = WsWriteEndElement(w, error);
    }
    if (SUCCEEDED(hr)) hr = WsWriteMessageEnd(channel, reqMsg, nullptr, error);
    if (FAILED(hr)) { cleanupMsgs(); return hr; }

    hr = WsReadMessageStart(channel, repMsg, nullptr, error);
    if (FAILED(hr) || hr == WS_S_END) {
        cleanupMsgs();
        return FAILED(hr) ? hr : WS_E_ENDPOINT_DISCONNECTED;
    }

    WS_XML_BUFFER *bodyBuf = nullptr;
    WS_XML_WRITER *copyW = nullptr;
    hr = WsCreateXmlBuffer(repMsg->heap, nullptr, 0, &bodyBuf, error);
    if (SUCCEEDED(hr)) hr = WsCreateWriter(nullptr, 0, &copyW, error);
    if (SUCCEEDED(hr)) hr = WsSetOutputToBuffer(copyW, bodyBuf, nullptr, 0, error);
    if (SUCCEEDED(hr) && repMsg->bodyReader) hr = WsCopyNode(copyW, repMsg->bodyReader, error);
    if (copyW) WsFreeWriter(copyW);
    WsReadMessageEnd(channel, repMsg, nullptr, error);
    if (FAILED(hr) || !bodyBuf || !bodyBuf->bof) {
        cleanupMsgs();
        return FAILED(hr) ? hr : WS_E_INVALID_FORMAT;
    }

    XmlNode *root = nullptr;
    for (XmlNode *c = bodyBuf->bof->firstChild; c; c = c->nextSibling) {
        if (c->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) { root = c; break; }
    }
    XmlNode *rstr = nullptr;
    if (root) {
        if (root->localNameStr == "RequestSecurityTokenResponse") rstr = root;
        else if (root->localNameStr == "RequestSecurityTokenResponseCollection")
            rstr = xml_find_child_local(root, "RequestSecurityTokenResponse");
    }
    XmlNode *rstTok = xml_find_child_local(rstr, "RequestedSecurityToken");
    if (!rstr || !rstTok) {
        cleanupMsgs();
        return WS_E_INVALID_FORMAT;
    }

    auto *t = new (std::nothrow) WS_SECURITY_TOKEN();
    if (!t) { cleanupMsgs(); return E_OUTOFMEMORY; }
    hr = WsCreateHeap(1024 * 1024, 0, nullptr, 0, &t->heap, error);
    if (SUCCEEDED(hr)) {
        XmlNode *tokElem = nullptr;
        for (XmlNode *c = rstTok->firstChild; c; c = c->nextSibling) {
            if (c->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) { tokElem = c; break; }
        }
        hr = clone_elem_into_xmlbuf(t->heap, tokElem ? tokElem : rstTok, &t->serializedXml, error);
    }
    if (SUCCEEDED(hr)) {
        if (XmlNode *att = xml_find_child_local(rstr, "RequestedAttachedReference")) {
            XmlNode *inner = nullptr;
            for (XmlNode *c = att->firstChild; c; c = c->nextSibling)
                if (c->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) { inner = c; break; }
            hr = clone_elem_into_xmlbuf(t->heap, inner ? inner : att, &t->attachedRefXml, error);
        }
    }
    if (SUCCEEDED(hr)) {
        if (XmlNode *unatt = xml_find_child_local(rstr, "RequestedUnattachedReference")) {
            XmlNode *inner = nullptr;
            for (XmlNode *c = unatt->firstChild; c; c = c->nextSibling)
                if (c->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) { inner = c; break; }
            hr = clone_elem_into_xmlbuf(t->heap, inner ? inner : unatt, &t->unattachedRefXml, error);
        }
    }
    if (SUCCEEDED(hr)) {
        t->keyType = keyType;
        if (XmlNode *proof = xml_find_child_local(rstr, "RequestedProofToken")) {
            if (XmlNode *bs = xml_find_child_local(proof, "BinarySecret")) {
                std::string b64 = xml_collect_text(bs);
                std::vector<uint8_t> dec;
                if (!b64.empty() && tt_base64_decode(b64.data(), b64.size(), dec, TT_B64_SKIP_WS)) {
                    t->symmetricKey = std::move(dec);
                    t->keyType = 1;
                }
            }
        }
        if (XmlNode *lt = xml_find_child_local(rstr, "Lifetime")) {
            if (XmlNode *cr = xml_find_child_local(lt, "Created"))
                ws_parse_iso8601_utc(xml_collect_text(cr), &t->validFrom);
            if (XmlNode *ex = xml_find_child_local(lt, "Expires"))
                ws_parse_iso8601_utc(xml_collect_text(ex), &t->validTill);
        }
    }
    cleanupMsgs();
    if (FAILED(hr)) { delete t; return hr; }
    ws_obj_register(t, MAGIC_TOKEN);
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(token), t)) {
        ws_obj_unregister(t, MAGIC_TOKEN);
        delete t;
        return E_INVALIDARG;
    }
    return S_OK;
}

HRESULT WINAPI WsRevokeSecurityContext(WS_SECURITY_CONTEXT *securityContext, WS_ERROR *error) {
    if (!valid_secctx(securityContext)) return E_INVALIDARG;
    securityContext->revoked = true;
    return S_OK;
}

/* =========================================================================
 * WsAsyncExecute State Machine Helper
 * ========================================================================= */

HRESULT WINAPI WsAsyncExecute(WS_ASYNC_STATE *asyncState, WS_ASYNC_FUNCTION operation,
                              WS_CALLBACK_MODEL callbackModel, void *callbackState,
                              const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!probe_write_t(asyncState)) return E_INVALIDARG;
    if (asyncContext && !probe_read_t(asyncContext)) return E_INVALIDARG;
    tt::GuestScratch<WS_ASYNC_OPERATION> next_sc;
    if (!next_sc) return E_OUTOFMEMORY;
    tt::UnwindUndo gs_undo(next_sc.heap ? (void *)next_sc.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    HRESULT hr = S_OK;
    WS_ASYNC_FUNCTION cur = operation;
    WS_CALLBACK_MODEL model = callbackModel;

    while (cur) {
        if (!tt_code_callable((const void *)cur)) return E_INVALIDARG;
        next_sc->function = nullptr;
        if (!tt::com_poke_ptr_ms(&asyncState->internal0, (void *)cur)) return E_INVALIDARG;
        { tt::AppCall app; hr = cur(hr, model, callbackState, next_sc.get(), asyncContext, error); }
        if (hr == WS_S_ASYNC) return WS_S_ASYNC;
        cur = next_sc->function;
        model = WS_SHORT_CALLBACK;
    }
    return hr;
}

} /* namespace ws */

/* =========================================================================
 * Builtin DLL Export Table: webservices.dll (ALL 193 exports — 0 stubs)
 * ========================================================================= */
TT_EXPORTS("webservices", webservices,
    { "WsAbandonCall", (void *)ws::WsAbandonCall },
    { "WsAbandonMessage", (void *)ws::WsAbandonMessage },
    { "WsAbortChannel", (void *)ws::WsAbortChannel },
    { "WsAbortListener", (void *)ws::WsAbortListener },
    { "WsAbortServiceHost", (void *)ws::WsAbortServiceHost },
    { "WsAbortServiceProxy", (void *)ws::WsAbortServiceProxy },
    { "WsAcceptChannel", (void *)ws::WsAcceptChannel },
    { "WsAddCustomHeader", (void *)ws::WsAddCustomHeader },
    { "WsAddErrorString", (void *)ws::WsAddErrorString },
    { "WsAddMappedHeader", (void *)ws::WsAddMappedHeader },
    { "WsAddressMessage", (void *)ws::WsAddressMessage },
    { "WsAlloc", (void *)ws::WsAlloc },
    { "WsAsyncExecute", (void *)ws::WsAsyncExecute },
    { "WsCall", (void *)ws::WsCall },
    { "WsCheckMustUnderstandHeaders", (void *)ws::WsCheckMustUnderstandHeaders },
    { "WsCloseChannel", (void *)ws::WsCloseChannel },
    { "WsCloseListener", (void *)ws::WsCloseListener },
    { "WsCloseServiceHost", (void *)ws::WsCloseServiceHost },
    { "WsCloseServiceProxy", (void *)ws::WsCloseServiceProxy },
    { "WsCombineUrl", (void *)ws::WsCombineUrl },
    { "WsCopyError", (void *)ws::WsCopyError },
    { "WsCopyNode", (void *)ws::WsCopyNode },
    { "WsCreateChannel", (void *)ws::WsCreateChannel },
    { "WsCreateChannelForListener", (void *)ws::WsCreateChannelForListener },
    { "WsCreateError", (void *)ws::WsCreateError },
    { "WsCreateFaultFromError", (void *)ws::WsCreateFaultFromError },
    { "WsCreateHeap", (void *)ws::WsCreateHeap },
    { "WsCreateListener", (void *)ws::WsCreateListener },
    { "WsCreateMessage", (void *)ws::WsCreateMessage },
    { "WsCreateMessageForChannel", (void *)ws::WsCreateMessageForChannel },
    { "WsCreateMetadata", (void *)ws::WsCreateMetadata },
    { "WsCreateReader", (void *)ws::WsCreateReader },
    { "WsCreateServiceEndpointFromTemplate", (void *)ws::WsCreateServiceEndpointFromTemplate },
    { "WsCreateServiceHost", (void *)ws::WsCreateServiceHost },
    { "WsCreateServiceProxy", (void *)ws::WsCreateServiceProxy },
    { "WsCreateServiceProxyFromTemplate", (void *)ws::WsCreateServiceProxyFromTemplate },
    { "WsCreateWriter", (void *)ws::WsCreateWriter },
    { "WsCreateXmlBuffer", (void *)ws::WsCreateXmlBuffer },
    { "WsCreateXmlSecurityToken", (void *)ws::WsCreateXmlSecurityToken },
    { "WsDateTimeToFileTime", (void *)ws::WsDateTimeToFileTime },
    { "WsDecodeUrl", (void *)ws::WsDecodeUrl },
    { "WsEncodeUrl", (void *)ws::WsEncodeUrl },
    { "WsEndReaderCanonicalization", (void *)ws::WsEndReaderCanonicalization },
    { "WsEndWriterCanonicalization", (void *)ws::WsEndWriterCanonicalization },
    { "WsFileTimeToDateTime", (void *)ws::WsFileTimeToDateTime },
    { "WsFillBody", (void *)ws::WsFillBody },
    { "WsFillReader", (void *)ws::WsFillReader },
    { "WsFindAttribute", (void *)ws::WsFindAttribute },
    { "WsFlushBody", (void *)ws::WsFlushBody },
    { "WsFlushWriter", (void *)ws::WsFlushWriter },
    { "WsFreeChannel", (void *)ws::WsFreeChannel },
    { "WsFreeError", (void *)ws::WsFreeError },
    { "WsFreeHeap", (void *)ws::WsFreeHeap },
    { "WsFreeListener", (void *)ws::WsFreeListener },
    { "WsFreeMessage", (void *)ws::WsFreeMessage },
    { "WsFreeMetadata", (void *)ws::WsFreeMetadata },
    { "WsFreeReader", (void *)ws::WsFreeReader },
    { "WsFreeSecurityToken", (void *)ws::WsFreeSecurityToken },
    { "WsFreeServiceHost", (void *)ws::WsFreeServiceHost },
    { "WsFreeServiceProxy", (void *)ws::WsFreeServiceProxy },
    { "WsFreeWriter", (void *)ws::WsFreeWriter },
    { "WsGetChannelProperty", (void *)ws::WsGetChannelProperty },
    { "WsGetCustomHeader", (void *)ws::WsGetCustomHeader },
    { "WsGetDictionary", (void *)ws::WsGetDictionary },
    { "WsGetErrorProperty", (void *)ws::WsGetErrorProperty },
    { "WsGetErrorString", (void *)ws::WsGetErrorString },
    { "WsGetFaultErrorDetail", (void *)ws::WsGetFaultErrorDetail },
    { "WsGetFaultErrorProperty", (void *)ws::WsGetFaultErrorProperty },
    { "WsGetHeader", (void *)ws::WsGetHeader },
    { "WsGetHeaderAttributes", (void *)ws::WsGetHeaderAttributes },
    { "WsGetHeapProperty", (void *)ws::WsGetHeapProperty },
    { "WsGetListenerProperty", (void *)ws::WsGetListenerProperty },
    { "WsGetMappedHeader", (void *)ws::WsGetMappedHeader },
    { "WsGetMessageProperty", (void *)ws::WsGetMessageProperty },
    { "WsGetMetadataEndpoints", (void *)ws::WsGetMetadataEndpoints },
    { "WsGetMetadataProperty", (void *)ws::WsGetMetadataProperty },
    { "WsGetMissingMetadataDocumentAddress", (void *)ws::WsGetMissingMetadataDocumentAddress },
    { "WsGetNamespaceFromPrefix", (void *)ws::WsGetNamespaceFromPrefix },
    { "WsGetOperationContextProperty", (void *)ws::WsGetOperationContextProperty },
    { "WsGetPolicyAlternativeCount", (void *)ws::WsGetPolicyAlternativeCount },
    { "WsGetPolicyProperty", (void *)ws::WsGetPolicyProperty },
    { "WsGetPrefixFromNamespace", (void *)ws::WsGetPrefixFromNamespace },
    { "WsGetReaderNode", (void *)ws::WsGetReaderNode },
    { "WsGetReaderPosition", (void *)ws::WsGetReaderPosition },
    { "WsGetReaderProperty", (void *)ws::WsGetReaderProperty },
    { "WsGetSecurityContextProperty", (void *)ws::WsGetSecurityContextProperty },
    { "WsGetSecurityTokenProperty", (void *)ws::WsGetSecurityTokenProperty },
    { "WsGetServiceHostProperty", (void *)ws::WsGetServiceHostProperty },
    { "WsGetServiceProxyProperty", (void *)ws::WsGetServiceProxyProperty },
    { "WsGetWriterPosition", (void *)ws::WsGetWriterPosition },
    { "WsGetWriterProperty", (void *)ws::WsGetWriterProperty },
    { "WsGetXmlAttribute", (void *)ws::WsGetXmlAttribute },
    { "WsInitializeMessage", (void *)ws::WsInitializeMessage },
    { "WsMarkHeaderAsUnderstood", (void *)ws::WsMarkHeaderAsUnderstood },
    { "WsMatchPolicyAlternative", (void *)ws::WsMatchPolicyAlternative },
    { "WsMoveReader", (void *)ws::WsMoveReader },
    { "WsMoveWriter", (void *)ws::WsMoveWriter },
    { "WsOpenChannel", (void *)ws::WsOpenChannel },
    { "WsOpenListener", (void *)ws::WsOpenListener },
    { "WsOpenServiceHost", (void *)ws::WsOpenServiceHost },
    { "WsOpenServiceProxy", (void *)ws::WsOpenServiceProxy },
    { "WsPullBytes", (void *)ws::WsPullBytes },
    { "WsPushBytes", (void *)ws::WsPushBytes },
    { "WsReadArray", (void *)ws::WsReadArray },
    { "WsReadAttribute", (void *)ws::WsReadAttribute },
    { "WsReadBody", (void *)ws::WsReadBody },
    { "WsReadBytes", (void *)ws::WsReadBytes },
    { "WsReadChars", (void *)ws::WsReadChars },
    { "WsReadCharsUtf8", (void *)ws::WsReadCharsUtf8 },
    { "WsReadElement", (void *)ws::WsReadElement },
    { "WsReadEndAttribute", (void *)ws::WsReadEndAttribute },
    { "WsReadEndElement", (void *)ws::WsReadEndElement },
    { "WsReadEndpointAddressExtension", (void *)ws::WsReadEndpointAddressExtension },
    { "WsReadEnvelopeEnd", (void *)ws::WsReadEnvelopeEnd },
    { "WsReadEnvelopeStart", (void *)ws::WsReadEnvelopeStart },
    { "WsReadMessageEnd", (void *)ws::WsReadMessageEnd },
    { "WsReadMessageStart", (void *)ws::WsReadMessageStart },
    { "WsReadMetadata", (void *)ws::WsReadMetadata },
    { "WsReadNode", (void *)ws::WsReadNode },
    { "WsReadQualifiedName", (void *)ws::WsReadQualifiedName },
    { "WsReadStartAttribute", (void *)ws::WsReadStartAttribute },
    { "WsReadStartElement", (void *)ws::WsReadStartElement },
    { "WsReadToStartElement", (void *)ws::WsReadToStartElement },
    { "WsReadType", (void *)ws::WsReadType },
    { "WsReadValue", (void *)ws::WsReadValue },
    { "WsReadXmlBuffer", (void *)ws::WsReadXmlBuffer },
    { "WsReadXmlBufferFromBytes", (void *)ws::WsReadXmlBufferFromBytes },
    { "WsReceiveMessage", (void *)ws::WsReceiveMessage },
    { "WsRegisterOperationForCancel", (void *)ws::WsRegisterOperationForCancel },
    { "WsRemoveCustomHeader", (void *)ws::WsRemoveCustomHeader },
    { "WsRemoveHeader", (void *)ws::WsRemoveHeader },
    { "WsRemoveMappedHeader", (void *)ws::WsRemoveMappedHeader },
    { "WsRemoveNode", (void *)ws::WsRemoveNode },
    { "WsRequestReply", (void *)ws::WsRequestReply },
    { "WsRequestSecurityToken", (void *)ws::WsRequestSecurityToken },
    { "WsResetChannel", (void *)ws::WsResetChannel },
    { "WsResetError", (void *)ws::WsResetError },
    { "WsResetHeap", (void *)ws::WsResetHeap },
    { "WsResetListener", (void *)ws::WsResetListener },
    { "WsResetMessage", (void *)ws::WsResetMessage },
    { "WsResetMetadata", (void *)ws::WsResetMetadata },
    { "WsResetServiceHost", (void *)ws::WsResetServiceHost },
    { "WsResetServiceProxy", (void *)ws::WsResetServiceProxy },
    { "WsRevokeSecurityContext", (void *)ws::WsRevokeSecurityContext },
    { "WsSendFaultMessageForError", (void *)ws::WsSendFaultMessageForError },
    { "WsSendMessage", (void *)ws::WsSendMessage },
    { "WsSendReplyMessage", (void *)ws::WsSendReplyMessage },
    { "WsSetChannelProperty", (void *)ws::WsSetChannelProperty },
    { "WsSetErrorProperty", (void *)ws::WsSetErrorProperty },
    { "WsSetFaultErrorDetail", (void *)ws::WsSetFaultErrorDetail },
    { "WsSetFaultErrorProperty", (void *)ws::WsSetFaultErrorProperty },
    { "WsSetHeader", (void *)ws::WsSetHeader },
    { "WsSetInput", (void *)ws::WsSetInput },
    { "WsSetInputToBuffer", (void *)ws::WsSetInputToBuffer },
    { "WsSetListenerProperty", (void *)ws::WsSetListenerProperty },
    { "WsSetMessageProperty", (void *)ws::WsSetMessageProperty },
    { "WsSetOutput", (void *)ws::WsSetOutput },
    { "WsSetOutputToBuffer", (void *)ws::WsSetOutputToBuffer },
    { "WsSetReaderPosition", (void *)ws::WsSetReaderPosition },
    { "WsSetWriterPosition", (void *)ws::WsSetWriterPosition },
    { "WsShutdownSessionChannel", (void *)ws::WsShutdownSessionChannel },
    { "WsSkipNode", (void *)ws::WsSkipNode },
    { "WsStartReaderCanonicalization", (void *)ws::WsStartReaderCanonicalization },
    { "WsStartWriterCanonicalization", (void *)ws::WsStartWriterCanonicalization },
    { "WsTrimXmlWhitespace", (void *)ws::WsTrimXmlWhitespace },
    { "WsVerifyXmlNCName", (void *)ws::WsVerifyXmlNCName },
    { "WsWriteArray", (void *)ws::WsWriteArray },
    { "WsWriteAttribute", (void *)ws::WsWriteAttribute },
    { "WsWriteBody", (void *)ws::WsWriteBody },
    { "WsWriteBytes", (void *)ws::WsWriteBytes },
    { "WsWriteChars", (void *)ws::WsWriteChars },
    { "WsWriteCharsUtf8", (void *)ws::WsWriteCharsUtf8 },
    { "WsWriteElement", (void *)ws::WsWriteElement },
    { "WsWriteEndAttribute", (void *)ws::WsWriteEndAttribute },
    { "WsWriteEndCData", (void *)ws::WsWriteEndCData },
    { "WsWriteEndElement", (void *)ws::WsWriteEndElement },
    { "WsWriteEndStartElement", (void *)ws::WsWriteEndStartElement },
    { "WsWriteEnvelopeEnd", (void *)ws::WsWriteEnvelopeEnd },
    { "WsWriteEnvelopeStart", (void *)ws::WsWriteEnvelopeStart },
    { "WsWriteMessageEnd", (void *)ws::WsWriteMessageEnd },
    { "WsWriteMessageStart", (void *)ws::WsWriteMessageStart },
    { "WsWriteNode", (void *)ws::WsWriteNode },
    { "WsWriteQualifiedName", (void *)ws::WsWriteQualifiedName },
    { "WsWriteStartAttribute", (void *)ws::WsWriteStartAttribute },
    { "WsWriteStartCData", (void *)ws::WsWriteStartCData },
    { "WsWriteStartElement", (void *)ws::WsWriteStartElement },
    { "WsWriteText", (void *)ws::WsWriteText },
    { "WsWriteType", (void *)ws::WsWriteType },
    { "WsWriteValue", (void *)ws::WsWriteValue },
    { "WsWriteXmlBuffer", (void *)ws::WsWriteXmlBuffer },
    { "WsWriteXmlBufferToBytes", (void *)ws::WsWriteXmlBufferToBytes },
    { "WsWriteXmlnsAttribute", (void *)ws::WsWriteXmlnsAttribute },
    { "WsXmlStringEquals", (void *)ws::WsXmlStringEquals }
)
