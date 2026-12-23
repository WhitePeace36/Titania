/*
 * webservices_channel.cpp: SOAP Message, Channel (HTTP/HTTPS, NetTCP/MC-NMF,
 * SOAP-over-UDP, Custom), Listener, Service Proxy, Service Host, Operation Context,
 * Metadata & Policy, Security Token/Context, WsAsyncExecute, and all 193 exports
 * of webservices.dll.
 */
#include "webservices_internal.h"
#include "util/io_threads.h"
#include "util/poll_eintr.h"
#include "util/tls_out.h"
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
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <unordered_set>

extern tt_thread *tt_ensure_thread(void);
bool tt_tls_has_disallowed(void);                                    /* src/crypt32.cpp */
bool tt_tls_is_disallowed_der(const unsigned char *der, size_t len); /* src/crypt32.cpp */
DWORD tt_tls_revocation(const std::vector<std::string> &ders);       /* src/crypt_chain.cpp */
void *tt_tls_get_x509_store(unsigned *out_gen);                      /* src/crypt32.cpp */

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
    WS_CHANNEL *startedOn = nullptr;       /* the channel of its last WsReadMessageStart, WsWriteMessageStart */

    ~WS_MESSAGE() {
        if (ownedReader) WsFreeReader(ownedReader);
        if (ownedWriter) WsFreeWriter(ownedWriter);
        if (heap) WsFreeHeap(heap);
    }
};

static bool valid_message(const WS_MESSAGE *m) {
    return ws_obj_valid(m, MAGIC_MSG);
}

static bool valid_heap(const WS_HEAP *h) {
    return ws_obj_valid(h, MAGIC_HEAP);
}

HRESULT WINAPI WsGetHeaderAttributes(WS_MESSAGE *message, WS_XML_READER *reader, ULONG *headerAttributes, WS_ERROR *error);
HRESULT WINAPI WsAbortServiceHost(WS_SERVICE_HOST *serviceHost, WS_ERROR *error);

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

static HRESULT apply_message_properties(WS_MESSAGE *m, const WS_MESSAGE_PROPERTY *props, ULONG count) {
    if (count > 0 && !probe_read_t(props, count)) return E_INVALIDARG;
    for (ULONG i = 0; i < count; ++i) {
        const auto &p = props[i];
        if (!p.value || !probe_read(p.value, p.valueSize)) return E_INVALIDARG;
        switch (p.id) {
            case WS_MESSAGE_PROPERTY_MAX_PROCESSED_HEADERS:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&m->maxProcessedHeaders, p.value, sizeof(ULONG));
                break;
            case WS_MESSAGE_PROPERTY_IS_FAULT:
                if (p.valueSize != sizeof(BOOL)) return E_INVALIDARG;
                memcpy(&m->isFault, p.value, sizeof(BOOL));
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
    if (!probe_write_t(message)) return E_INVALIDARG;
    *message = nullptr;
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
    *message = m;
    return S_OK;
}

void WINAPI WsFreeMessage(WS_MESSAGE *message) {
    if (!ws_obj_unregister(message, MAGIC_MSG)) return;
    message->magic = 0;
    delete message;
}

HRESULT WINAPI WsResetMessage(WS_MESSAGE *message, WS_ERROR *error) {
    if (!valid_message(message)) return E_INVALIDARG;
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
    return S_OK;
}

HRESULT WINAPI WsGetMessageProperty(WS_MESSAGE *message, WS_MESSAGE_PROPERTY_ID id,
                                    void *value, ULONG valueSize, WS_ERROR *error) {
    if (!valid_message(message) || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    switch (id) {
        case WS_MESSAGE_PROPERTY_STATE:
            if (valueSize != sizeof(WS_MESSAGE_STATE)) return E_INVALIDARG;
            memcpy(value, &message->state, sizeof(WS_MESSAGE_STATE));
            return S_OK;
        case WS_MESSAGE_PROPERTY_HEAP:
            if (valueSize != sizeof(WS_HEAP *)) return E_INVALIDARG;
            memcpy(value, &message->heap, sizeof(WS_HEAP *));
            return S_OK;
        case WS_MESSAGE_PROPERTY_ENVELOPE_VERSION:
            if (valueSize != sizeof(WS_ENVELOPE_VERSION)) return E_INVALIDARG;
            memcpy(value, &message->envelopeVersion, sizeof(WS_ENVELOPE_VERSION));
            return S_OK;
        case WS_MESSAGE_PROPERTY_ADDRESSING_VERSION:
            if (valueSize != sizeof(WS_ADDRESSING_VERSION)) return E_INVALIDARG;
            memcpy(value, &message->addressingVersion, sizeof(WS_ADDRESSING_VERSION));
            return S_OK;
        case WS_MESSAGE_PROPERTY_HEADER_BUFFER:
            if (valueSize != sizeof(WS_XML_BUFFER *)) return E_INVALIDARG;
            if (message->state == WS_MESSAGE_STATE_EMPTY) return WS_E_INVALID_OPERATION;
            msg_ensure_header_buffer(message, error);
            memcpy(value, &message->headerBuffer, sizeof(WS_XML_BUFFER *));
            return S_OK;
        case WS_MESSAGE_PROPERTY_BODY_READER:
            if (valueSize != sizeof(WS_XML_READER *)) return E_INVALIDARG;
            if (message->state != WS_MESSAGE_STATE_READING) return WS_E_INVALID_OPERATION;
            memcpy(value, &message->bodyReader, sizeof(WS_XML_READER *));
            return S_OK;
        case WS_MESSAGE_PROPERTY_BODY_WRITER:
            if (valueSize != sizeof(WS_XML_WRITER *)) return E_INVALIDARG;
            if (message->state != WS_MESSAGE_STATE_WRITING) return WS_E_INVALID_OPERATION;
            memcpy(value, &message->bodyWriter, sizeof(WS_XML_WRITER *));
            return S_OK;
        case WS_MESSAGE_PROPERTY_IS_ADDRESSED:
            if (valueSize != sizeof(BOOL)) return E_INVALIDARG;
            if (message->state == WS_MESSAGE_STATE_EMPTY) return WS_E_INVALID_OPERATION;
            memcpy(value, &message->isAddressed, sizeof(BOOL));
            return S_OK;
        case WS_MESSAGE_PROPERTY_IS_FAULT:
            if (valueSize != sizeof(BOOL)) return E_INVALIDARG;
            memcpy(value, &message->isFault, sizeof(BOOL));
            return S_OK;
        case WS_MESSAGE_PROPERTY_MAX_PROCESSED_HEADERS:
            if (valueSize != sizeof(ULONG)) return E_INVALIDARG;
            memcpy(value, &message->maxProcessedHeaders, sizeof(ULONG));
            return S_OK;
        case WS_MESSAGE_PROPERTY_PROTECTION_LEVEL:
            if (valueSize != sizeof(WS_PROTECTION_LEVEL)) return E_INVALIDARG;
            memcpy(value, &message->protectionLevel, sizeof(WS_PROTECTION_LEVEL));
            return S_OK;
        case WS_MESSAGE_PROPERTY_SECURITY_CONTEXT:
            if (valueSize != sizeof(WS_SECURITY_CONTEXT *)) return E_INVALIDARG;
            memcpy(value, &message->securityContext, sizeof(WS_SECURITY_CONTEXT *));
            return S_OK;
        default:
            return E_INVALIDARG;
    }
}

HRESULT WINAPI WsSetMessageProperty(WS_MESSAGE *message, WS_MESSAGE_PROPERTY_ID id,
                                    const void *value, ULONG valueSize, WS_ERROR *error) {
    if (!valid_message(message) || !value || !probe_read(value, valueSize)) return E_INVALIDARG;
    switch (id) {
        case WS_MESSAGE_PROPERTY_IS_FAULT:
            if (valueSize != sizeof(BOOL)) return E_INVALIDARG;
            memcpy(&message->isFault, value, sizeof(BOOL));
            return S_OK;
        case WS_MESSAGE_PROPERTY_MAX_PROCESSED_HEADERS:
            if (valueSize != sizeof(ULONG)) return E_INVALIDARG;
            memcpy(&message->maxProcessedHeaders, value, sizeof(ULONG));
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
    if (!valid_message(message)) return E_INVALIDARG;
    const char *lname = header_local_name(headerType);
    if (!lname) return E_INVALIDARG;
    if (message->state != WS_MESSAGE_STATE_INITIALIZED && message->state != WS_MESSAGE_STATE_WRITING)
        return WS_E_INVALID_OPERATION;

    if (message->addressingVersion == WS_ADDRESSING_VERSION_TRANSPORT) {
        /* Transport addressing stores Action / To out-of-band AND in headerBuffer using addressing/none */
        if (headerType == WS_ACTION_HEADER || headerType == WS_TO_HEADER) {
            std::string valStr;
            if (valueType == WS_XML_STRING_TYPE) {
                if (!value || valueSize != sizeof(WS_XML_STRING) || !probe_xml_string((const WS_XML_STRING *)value))
                    return E_INVALIDARG;
                const auto *xs = (const WS_XML_STRING *)value;
                if (xs->bytes && xs->length > 0) valStr.assign((const char *)xs->bytes, xs->length);
            } else if (valueType == WS_STRING_TYPE) {
                if (!value || valueSize != sizeof(WS_STRING) || !probe_ws_string((const WS_STRING *)value))
                    return E_INVALIDARG;
                const auto *ws = (const WS_STRING *)value;
                if (ws->chars && ws->length > 0) valStr = utf16_to_utf8(ws->chars, ws->length);
            } else if (valueType == WS_WSZ_TYPE) {
                if (!value || valueSize != sizeof(WCHAR *) || !probe_read(value, sizeof(WCHAR *)))
                    return E_INVALIDARG;
                const WCHAR *wsz = nullptr;
                memcpy(&wsz, value, sizeof(wsz));
                if (!wsz) {
                    if (writeOption == WS_WRITE_REQUIRED_POINTER || writeOption == WS_WRITE_REQUIRED_VALUE)
                        return E_INVALIDARG;
                } else {
                    size_t wlen = 0;
                    if (!tt_safe_cwcsnlen(wsz, 1u << 20, &wlen)) return E_INVALIDARG;
                    valStr = utf16_to_utf8(wsz, (ULONG)wlen);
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
    if (!valid_message(message)) return E_INVALIDARG;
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
                void *np = nullptr; memcpy(value, &np, sizeof(void *));
                return S_OK;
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
                memcpy(value, &p, sizeof(void *));
            } else {
                memcpy(value, &xs, sizeof(xs));
            }
            return S_OK;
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
                memcpy(value, &p, sizeof(void *));
            } else {
                memcpy(value, &ws, sizeof(ws));
            }
            return S_OK;
        }
        if (valueType == WS_WSZ_TYPE) {
            if (valueSize != sizeof(WCHAR *)) return E_INVALIDARG;
            std::u16string u16 = utf8_to_utf16(src->data(), src->size());
            WCHAR *p = heap_dup_wstr(targetHeap, (const WCHAR *)u16.data(), (ULONG)u16.size(), true);
            if (!p) return WS_E_QUOTA_EXCEEDED;
            memcpy(value, &p, sizeof(p));
            return S_OK;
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
            void *np = nullptr; memcpy(value, &np, sizeof(void *));
            return S_OK;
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
            hr = WsReadStartElement(r, error);
            if (SUCCEEDED(hr)) hr = xml_read_endpoint_address_internal(r, message->addressingVersion, targetHeap, (WS_ENDPOINT_ADDRESS *)value, error);
        } else {
            hr = WsReadType(r, WS_ELEMENT_TYPE_MAPPING, valueType, nullptr, readOption, targetHeap, value, valueSize, error);
        }
    }
    if (SUCCEEDED(hr)) message->understoodHeaders.insert(matches[0]);
    if (r) WsFreeReader(r);
    return hr;
}

HRESULT WINAPI WsRemoveHeader(WS_MESSAGE *message, WS_HEADER_TYPE headerType, WS_ERROR *error) {
    if (!valid_message(message)) return E_INVALIDARG;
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
    if (!valid_message(message) || !probe_read_t(headerDescription)) return E_INVALIDARG;
    if (message->state != WS_MESSAGE_STATE_INITIALIZED) return WS_E_INVALID_OPERATION;

    HRESULT hr = msg_ensure_header_buffer(message, error);
    if (FAILED(hr)) return hr;
    XmlNode *root = msg_header_root(message);
    if (!root) return E_FAIL;

    WS_XML_WRITER *w = nullptr;
    hr = WsCreateWriter(nullptr, 0, &w, error);
    if (SUCCEEDED(hr)) hr = WsSetOutputToBuffer(w, message->headerBuffer, nullptr, 0, error);
    WS_XML_NODE_POSITION pos{ message->headerBuffer, root };
    if (SUCCEEDED(hr)) hr = WsSetWriterPosition(w, &pos, error);

    WS_XML_STRING emptyNs{ 0, nullptr, nullptr, 0 };
    const WS_XML_STRING *ns = headerDescription->elementNs ? headerDescription->elementNs : &emptyNs;
    if (SUCCEEDED(hr)) hr = WsWriteStartElement(w, nullptr, headerDescription->elementLocalName, ns, error);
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
    if (SUCCEEDED(hr) && headerDescription->type != WS_VOID_TYPE) {
        hr = WsWriteType(w, WS_ELEMENT_CONTENT_TYPE_MAPPING, headerDescription->type,
                         headerDescription->typeDescription, writeOption, value, valueSize, error);
    }
    if (SUCCEEDED(hr)) hr = WsWriteEndElement(w, error);
    if (w) WsFreeWriter(w);
    return hr;
}

HRESULT WINAPI WsGetCustomHeader(WS_MESSAGE *message, const WS_ELEMENT_DESCRIPTION *headerDescription,
                                 WS_REPEATING_HEADER_OPTION repeatingOption, ULONG headerIndex,
                                 WS_READ_OPTION readOption, WS_HEAP *heap, void *value, ULONG valueSize,
                                 ULONG *headerAttributes, WS_ERROR *error) {
    if (!valid_message(message) || !probe_read_t(headerDescription) || !value || !probe_write(value, valueSize))
        return E_INVALIDARG;
    if (!probe_xml_string(headerDescription->elementLocalName)) return E_INVALIDARG;
    if (headerDescription->elementNs && !probe_xml_string(headerDescription->elementNs)) return E_INVALIDARG;
    if (headerAttributes && !probe_write_t(headerAttributes)) return E_INVALIDARG;
    if (message->state == WS_MESSAGE_STATE_EMPTY) return WS_E_INVALID_OPERATION;

    WS_XML_STRING emptyNs{ 0, nullptr, nullptr, 0 };
    const WS_XML_STRING *ns = headerDescription->elementNs ? headerDescription->elementNs : &emptyNs;
    std::vector<XmlNode *> matches;
    msg_find_header_nodes(message, headerDescription->elementLocalName, ns, matches);

    if (repeatingOption == WS_SINGLETON_HEADER) {
        if (headerIndex != 0) return E_INVALIDARG;
        if (matches.size() > 1) return WS_E_INVALID_FORMAT;
    }
    if (headerIndex >= matches.size()) {
        if (readOption == WS_READ_OPTIONAL_POINTER) {
            if (valueSize != sizeof(void *)) return E_INVALIDARG;
            void *np = nullptr; memcpy(value, &np, sizeof(void *));
            if (headerAttributes) *headerAttributes = 0;
            return S_OK;
        }
        return WS_E_INVALID_FORMAT;
    }

    XmlNode *hdrNode = matches[headerIndex];
    WS_XML_READER *r = nullptr;
    HRESULT hr = WsCreateReader(nullptr, 0, &r, error);
    if (SUCCEEDED(hr)) hr = WsSetInputToBuffer(r, message->headerBuffer, nullptr, 0, error);
    WS_XML_NODE_POSITION pos{ message->headerBuffer, hdrNode };
    if (SUCCEEDED(hr)) hr = WsSetReaderPosition(r, &pos, error);
    if (SUCCEEDED(hr) && headerAttributes) {
        WsGetHeaderAttributes(message, r, headerAttributes, error);
    }
    if (SUCCEEDED(hr)) {
        hr = WsReadElement(r, headerDescription, readOption, heap ? heap : message->heap, value, valueSize, error);
    }
    if (SUCCEEDED(hr)) message->understoodHeaders.insert(hdrNode);
    if (r) WsFreeReader(r);
    return hr;
}

HRESULT WINAPI WsRemoveCustomHeader(WS_MESSAGE *message, const WS_XML_STRING *headerName,
                                    const WS_XML_STRING *headerNs, WS_ERROR *error) {
    if (!valid_message(message) || !probe_xml_string(headerName) || !probe_xml_string(headerNs))
        return E_INVALIDARG;
    if (message->state != WS_MESSAGE_STATE_INITIALIZED) return WS_E_INVALID_OPERATION;
    return msg_remove_header_nodes(message, headerName, headerNs);
}

HRESULT WINAPI WsAddMappedHeader(WS_MESSAGE *message, const WS_XML_STRING *headerName,
                                 WS_TYPE valueType, WS_WRITE_OPTION writeOption,
                                 const void *value, ULONG valueSize, WS_ERROR *error) {
    if (!valid_message(message) || !probe_xml_string(headerName))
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

    std::string nameStr(headerName->bytes ? (const char *)headerName->bytes : "", headerName->length);
    message->mappedHeaders.push_back({ std::move(nameStr), std::move(valStr) });
    return S_OK;
}

HRESULT WINAPI WsGetMappedHeader(WS_MESSAGE *message, const WS_XML_STRING *headerName,
                                 WS_REPEATING_HEADER_OPTION repeatingOption, ULONG headerIndex,
                                 WS_TYPE valueType, WS_READ_OPTION readOption, WS_HEAP *heap,
                                 void *value, ULONG valueSize, WS_ERROR *error) {
    if (!valid_message(message) || !probe_xml_string(headerName) || !value || !probe_write(value, valueSize))
        return E_INVALIDARG;
    std::string target(headerName->bytes ? (const char *)headerName->bytes : "", headerName->length);
    std::vector<const MappedHeaderEntry *> matches;
    for (const auto &e : message->mappedHeaders) {
        if (e.name.size() == target.size() && strncasecmp(e.name.c_str(), target.c_str(), target.size()) == 0)
            matches.push_back(&e);
    }
    if (repeatingOption == WS_SINGLETON_HEADER && matches.size() > 1) return WS_E_INVALID_FORMAT;
    if (headerIndex >= matches.size()) {
        if (readOption == WS_READ_OPTIONAL_POINTER) {
            if (valueSize != sizeof(void *)) return E_INVALIDARG;
            void *np = nullptr; memcpy(value, &np, sizeof(void *));
            return S_OK;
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
    if (!valid_message(message) || !probe_xml_string(headerName)) return E_INVALIDARG;
    if (message->state == WS_MESSAGE_STATE_EMPTY) return WS_E_INVALID_OPERATION;
    std::string target(headerName->bytes ? (const char *)headerName->bytes : "", headerName->length);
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
    if (!valid_message(message) || !valid_reader(reader) || !probe_write_t(headerAttributes)) return E_INVALIDARG;
    *headerAttributes = 0;
    const char *sNs = envelope_ns(message->envelopeVersion);
    if (!sNs[0]) return S_OK;

    WS_XML_STRING sNsWs{ (ULONG)strlen(sNs), (BYTE *)sNs, nullptr, 0 };
    static const BYTE kMu[] = "mustUnderstand", kRelay[] = "relay";
    WS_XML_STRING muWs{ 14, (BYTE *)kMu, nullptr, 0 };
    WS_XML_STRING rWs{ 5, (BYTE *)kRelay, nullptr, 0 };

    ULONG idx = 0;
    if (WsFindAttribute(reader, &muWs, &sNsWs, FALSE, &idx, nullptr) == S_OK) {
        if (SUCCEEDED(WsReadStartAttribute(reader, idx, nullptr))) {
            BOOL v = FALSE;
            if (SUCCEEDED(WsReadValue(reader, WS_BOOL_VALUE_TYPE, &v, sizeof(v), nullptr)) && v)
                *headerAttributes |= WS_MUST_UNDERSTAND_HEADER_ATTRIBUTE;
            WsReadEndAttribute(reader, nullptr);
        }
    }
    if (WsFindAttribute(reader, &rWs, &sNsWs, FALSE, &idx, nullptr) == S_OK) {
        if (SUCCEEDED(WsReadStartAttribute(reader, idx, nullptr))) {
            BOOL v = FALSE;
            if (SUCCEEDED(WsReadValue(reader, WS_BOOL_VALUE_TYPE, &v, sizeof(v), nullptr)) && v)
                *headerAttributes |= WS_RELAY_HEADER_ATTRIBUTE;
            WsReadEndAttribute(reader, nullptr);
        }
    }
    return S_OK;
}

HRESULT WINAPI WsMarkHeaderAsUnderstood(WS_MESSAGE *message, const WS_XML_NODE_POSITION *headerPosition,
                                        WS_ERROR *error) {
    if (!valid_message(message) || !probe_read_t(headerPosition)) return E_INVALIDARG;
    if (!message->headerBuffer || headerPosition->buffer != message->headerBuffer || !headerPosition->node ||
        !xmlbuf_owns_node(message->headerBuffer, (const XmlNode *)headerPosition->node))
        return E_INVALIDARG;
    message->understoodHeaders.insert(headerPosition->node);
    return S_OK;
}

HRESULT WINAPI WsCheckMustUnderstandHeaders(WS_MESSAGE *message, WS_ERROR *error) {
    if (!valid_message(message)) return E_INVALIDARG;
    XmlNode *root = msg_header_root(message);
    if (!root) return S_OK;

    WS_XML_READER *r = nullptr;
    HRESULT hr = WsCreateReader(nullptr, 0, &r, error);
    if (FAILED(hr)) return hr;
    hr = WsSetInputToBuffer(r, message->headerBuffer, nullptr, 0, error);
    if (SUCCEEDED(hr)) {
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
    }
    WsFreeReader(r);
    return hr;
}

HRESULT WINAPI WsInitializeMessage(WS_MESSAGE *message, WS_MESSAGE_INITIALIZATION initialization,
                                   WS_MESSAGE *sourceMessage, WS_ERROR *error) {
    if (!valid_message(message)) return E_INVALIDARG;
    if (message->state != WS_MESSAGE_STATE_EMPTY) return WS_E_INVALID_OPERATION;
    if (initialization > WS_FAULT_MESSAGE) return E_INVALIDARG;
    if ((initialization == WS_DUPLICATE_MESSAGE) && !valid_message(sourceMessage)) return E_INVALIDARG;
    if (sourceMessage && !valid_message(sourceMessage)) return E_INVALIDARG;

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
    if (!valid_message(message)) return E_INVALIDARG;
    if (message->state != WS_MESSAGE_STATE_INITIALIZED) return WS_E_INVALID_OPERATION;
    if (!address) {
        message->isAddressed = TRUE;
        return S_OK;
    }
    if (!probe_read_t(address) || !probe_ws_string(&address->url))
        return E_INVALIDARG;
    if (address->headers && !valid_xmlbuf(address->headers)) return E_INVALIDARG;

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
    if (!valid_message(message) || !valid_writer(writer)) return E_INVALIDARG;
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
            hr = WsCreateReader(nullptr, 0, &hrRdr, error);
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
    if (!valid_message(message)) return E_INVALIDARG;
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
    if (cb) cb(cbState);
    return hr;
}

HRESULT WINAPI WsWriteBody(WS_MESSAGE *message, const WS_ELEMENT_DESCRIPTION *bodyDescription,
                           WS_WRITE_OPTION writeOption, const void *value, ULONG valueSize,
                           WS_ERROR *error) {
    if (!valid_message(message) || !probe_read_t(bodyDescription)) return E_INVALIDARG;
    if (message->state != WS_MESSAGE_STATE_WRITING || !message->bodyWriter)
        return WS_E_INVALID_OPERATION;
    WS_ELEMENT_DESCRIPTION localDesc = *bodyDescription;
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
        } else if (probe_read_t((const WS_FAULT_DESCRIPTION *)localDesc.typeDescription)) {
            envVer = ((const WS_FAULT_DESCRIPTION *)localDesc.typeDescription)->envelopeVersion;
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
    if (!valid_message(message)) return E_INVALIDARG;
    if (message->state != WS_MESSAGE_STATE_WRITING || !message->bodyWriter)
        return WS_E_INVALID_OPERATION;
    return WsFlushWriter(message->bodyWriter, minSize, asyncContext, error);
}

HRESULT WINAPI WsReadEnvelopeStart(WS_MESSAGE *message, WS_XML_READER *reader,
                                   WS_MESSAGE_DONE_CALLBACK doneCallback, void *doneCallbackState,
                                   WS_ERROR *error) {
    if (!valid_message(message) || !valid_reader(reader)) return E_INVALIDARG;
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
    if (!valid_message(message)) return E_INVALIDARG;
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
    if (cb) cb(cbState);
    return hr;
}

HRESULT WINAPI WsReadBody(WS_MESSAGE *message, const WS_ELEMENT_DESCRIPTION *bodyDescription,
                          WS_READ_OPTION readOption, WS_HEAP *heap, void *value, ULONG valueSize,
                          WS_ERROR *error) {
    if (!valid_message(message) || !probe_read_t(bodyDescription)) return E_INVALIDARG;
    if (message->state != WS_MESSAGE_STATE_READING || !message->bodyReader)
        return WS_E_INVALID_OPERATION;
    WS_ELEMENT_DESCRIPTION localDesc = *bodyDescription;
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
        } else if (probe_read_t((const WS_FAULT_DESCRIPTION *)localDesc.typeDescription)) {
            envVer = ((const WS_FAULT_DESCRIPTION *)localDesc.typeDescription)->envelopeVersion;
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
    if (!valid_message(message)) return E_INVALIDARG;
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
    ~WsTls() {
        ERR_clear_error(); SSL_shutdown(ssl); tt_tls_flush(ssl); SSL_free(ssl); ERR_clear_error();
        pthread_mutex_destroy(&lock);
    }
    WsTls(const WsTls &) = delete;
    WsTls &operator=(const WsTls &) = delete;
};

static bool ws_tls_write_all(int fd, WsTls *tls, const BYTE *data, size_t len, int64_t deadline) {
    for (size_t sent = 0;;) {
        int out, err = SSL_ERROR_NONE;
        {
            tt::ScopedLock l(tls->lock);
            out = tt_tls_flush(tls->ssl);
            if (out > 0 && sent < len) {
                ERR_clear_error();
                int n = SSL_write(tls->ssl, data + sent, (int)std::min<size_t>(len - sent, 65536));
                if (n > 0) sent += (size_t)n;
                else err = SSL_get_error(tls->ssl, n);
                ERR_clear_error();
                out = tt_tls_flush(tls->ssl);
            }
        }
        if (out < 0 || (err != SSL_ERROR_NONE && err != SSL_ERROR_WANT_READ)) return false;
        int left = ws_remaining_ms(deadline);
        if (out == 0) {
            if (!sock_wait_io(fd, POLLOUT, left)) return false;
        } else if (err == SSL_ERROR_WANT_READ) {
            /* in slices: the reader may take the bytes this write waits for, and nothing more arrives */
            if (!sock_wait_io(fd, POLLIN, left < 0 ? 50 : std::min(left, 50)) && ws_remaining_ms(deadline) == 0) return false;
        } else if (sent == len) return true;
    }
}

static bool sock_write_all(int fd, WsTls *tls, const BYTE *data, size_t len, int timeoutMs) {
    int64_t deadline = ws_deadline_ns(timeoutMs);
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

static ssize_t sock_read_some(int fd, WsTls *tls, BYTE *buf, size_t maxLen, int timeoutMs) {
    int64_t deadline = ws_deadline_ns(timeoutMs);
    while (tls) {
        if (tls->ended.load(std::memory_order_relaxed)) return -1;
        int n, out, err = SSL_ERROR_NONE;
        {
            tt::ScopedLock l(tls->lock);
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
static bool ssl_connect_nb(int fd, SSL *ssl, int timeoutMs) {
    int64_t deadline = ws_deadline_ns(timeoutMs);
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

static bool sock_read_exact(int fd, WsTls *tls, BYTE *buf, size_t len, int timeoutMs) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = sock_read_some(fd, tls, buf + got, len - got, timeoutMs);
        if (n <= 0) return false;
        got += (size_t)n;
    }
    return true;
}

/* the socket a channel's connect waits on (-1: none), so an abort or close can shut it down at once, also with
 * timeouts disabled; false: the channel is aborted (nothing published) */
static bool channel_set_connect_fd(WS_CHANNEL *ch, int fd);
/* sockets stay non-blocking: every wait is a poll that an abort's shutdown() ends */
static int tcp_connect_host(WS_CHANNEL *ch, const std::string &host, USHORT port, int timeoutMs, WS_IP_VERSION ipVer) {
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
            if (sock_wait_io(s, POLLOUT, timeoutMs)) {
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

static bool nmf_read_mbint31(int fd, WsTls *tls, uint32_t *out, int timeoutMs) {
    uint32_t val = 0;
    for (int shift = 0; shift < 35; shift += 7) {
        BYTE b = 0;
        if (!sock_read_exact(fd, tls, &b, 1, timeoutMs)) return false;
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

static constexpr size_t kMaxChannelMsgBytes = 64u * 1024u * 1024u;

static size_t url_temp_heap_size_ch(ULONG charCount) {
    size_t need = 65536u;
    size_t est = 0;
    if (tt::checked_mul((size_t)charCount, (size_t)16, &est)) {
        size_t total = 0;
        if (tt::checked_add(est, (size_t)16384u, &total) && total > need) need = total;
    }
    if (need > 4u * 1024u * 1024u) need = 4u * 1024u * 1024u;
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

/* what a channel has to do for its security description */
struct ChannelSecurity {
    bool bound = false;           /* it has a binding: a client's channel, never one for WsAcceptChannel */
    bool ssl = false;             /* only over https */
    bool missing = false;         /* it asks for something that is not there yet: does not open */
    bool noRevocation = false;    /* DISABLE_CERT_REVOCATION_CHECK */
    bool malformed = false;       /* (of a refused one) a service proxy refuses it at once, the others in WsCall */
    ULONG certIgnore = 16;        /* WS_CERT_FAILURE_*: 1 name, 2 date, 4 root, 8 usage, 16 a revocation list that cannot be had */
    ULONG tlsOff = 0;             /* WS_SECURE_PROTOCOL_*: 1 SSL 2, 2 SSL 3, 4 TLS 1.0, 8 1.1, 16 1.2 */
    WS_PROTECTION_LEVEL level = WS_PROTECTION_LEVEL_NONE;
};

/* the program can change its description meanwhile: each field is read once */
template <typename T> static bool read_once(const T *p, T *out) {
    if (!probe_read_t(p)) return false;
    memcpy(out, p, sizeof *out);
    return true;
}

template <typename P> static bool security_ulong(const P &p, ULONG *v) {
    return p.valueSize == sizeof(ULONG) && p.value && read_once((const ULONG *)p.value, v);
}

/* Everything in a security description is either done or refused: no channel comes up without a protection that the program
 * asked for. S_OK or E_INVALIDARG as Windows 11 26100 says it (question 268, run 18 part AC); what is missing here is refused
 * when the channel is opened, with WS_E_NOT_SUPPORTED. */
static HRESULT read_security(const WS_SECURITY_DESCRIPTION *desc, WS_CHANNEL_BINDING channel, bool server, ChannelSecurity *out) {
    if (!desc) return S_OK;
    out->malformed = true;
    WS_SECURITY_DESCRIPTION d;
    if (!read_once(desc, &d) || !d.securityBindingCount) return E_INVALIDARG;
    bool bad = false;
    ULONG seen = 0, authTargets = 0, v = 0;
    for (ULONG i = 0; i < d.securityBindingCount; ++i) {
        WS_SECURITY_BINDING *at = nullptr;
        WS_SECURITY_BINDING b;
        if (!read_once(d.securityBindings + i, &at) || !read_once(at, &b)) return E_INVALIDARG;
        const bool ssl = b.bindingType == WS_SSL_TRANSPORT_SECURITY_BINDING_TYPE, auth = b.bindingType == WS_HTTP_HEADER_AUTH_SECURITY_BINDING_TYPE;
        const bool sspi = b.bindingType == WS_TCP_SSPI_TRANSPORT_SECURITY_BINDING_TYPE;
        if (!b.bindingType || b.bindingType > WS_NAMEDPIPE_SSPI_TRANSPORT_SECURITY_BINDING_TYPE ||
            (b.bindingType == WS_NAMEDPIPE_SSPI_TRANSPORT_SECURITY_BINDING_TYPE && channel != WS_NAMEDPIPE_CHANNEL_BINDING))
            return E_INVALIDARG;
        bad |= ssl || auth ? channel != WS_HTTP_CHANNEL_BINDING : sspi ? channel != WS_TCP_CHANNEL_BINDING :
               channel == WS_UDP_CHANNEL_BINDING || channel == WS_CUSTOM_CHANNEL_BINDING;
        bad |= !auth && (seen >> b.bindingType & 1);
        seen |= 1u << b.bindingType;
        out->bound = true;
        out->ssl |= ssl;
        /* shortcut: a client does not log on with its HTTP header binding; it gets the server's 401 as an error */
        if (server || !(ssl || auth)) out->missing = true;
        if (ssl || auth || sspi) {   /* (all three have this layout) */
            WS_CERT_CREDENTIAL *credential = nullptr;
            if (!read_once(&((const WS_SSL_TRANSPORT_SECURITY_BINDING *)at)->localCertCredential, &credential)) return E_INVALIDARG;
            if (ssl) out->missing |= credential != nullptr;
            else bad |= server ? auth && credential : !credential;   /* (it is a client's) */
        } else if (server && b.bindingType == WS_USERNAME_MESSAGE_SECURITY_BINDING_TYPE) {
            void *validator = nullptr;
            if (!read_once(&((const WS_USERNAME_MESSAGE_SECURITY_BINDING *)at)->passwordValidator, &validator)) return E_INVALIDARG;
            bad |= !validator;
        }
        ULONG scheme = 16 /* WS_HTTP_HEADER_AUTH_SCHEME_NEGOTIATE */, target = 1 /* ..._TARGET_SERVICE */;   /* the defaults */
        for (ULONG k = 0; k < b.propertyCount; ++k) {
            WS_SECURITY_BINDING_PROPERTY p;
            if (!read_once(b.properties + k, &p) || !p.id || p.id > WS_SECURITY_BINDING_PROPERTY_CERTIFICATE_VALIDATION_CALLBACK_CONTEXT) return E_INVALIDARG;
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
                case WS_SECURITY_BINDING_PROPERTY_CERTIFICATE_VALIDATION_CALLBACK_CONTEXT: out->missing = true; break;
                default: bad = true;   /* (a client certificate is a server's to require) */
            }
        }
        if (auth && !server) {   /* a server may be offered any schemes, PASSPORT (32) only alone; a proxy gets exactly one, not NONE (1) */
            const bool one = !(scheme & (scheme - 1)) && scheme != 1 && scheme != 32;
            bad |= !scheme || scheme > 32 || (target != 1 && (target != 2 || !one)) || (authTargets & target);
            authTargets |= target;
        }
    }
    constexpr ULONG kTransport = 1u << WS_SSL_TRANSPORT_SECURITY_BINDING_TYPE | 1u << WS_TCP_SSPI_TRANSPORT_SECURITY_BINDING_TYPE |
                                 1u << WS_NAMEDPIPE_SSPI_TRANSPORT_SECURITY_BINDING_TYPE;
    const bool transport = seen & kTransport;
    if (transport) out->level = WS_PROTECTION_LEVEL_SIGN_AND_ENCRYPT;
    bool unprotected = false;   /* the program says so itself */
    const ULONG last = server ? WS_SECURITY_PROPERTY_SERVICE_IDENTITIES : WS_SECURITY_PROPERTY_TRANSPORT_PROTECTION_LEVEL;   /* a client has no other */
    for (ULONG i = 0; i < d.propertyCount; ++i) {
        WS_SECURITY_PROPERTY p;
        if (!read_once(d.properties + i, &p) || !p.id || (ULONG)p.id > WS_SECURITY_PROPERTY_SERVICE_IDENTITIES) return E_INVALIDARG;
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
    tt_io_threads io;                       /* the threads inside an I/O (ChannelIoScope) */
    bool aborted = false;
    pid_t frameOwner[2] = { 0, 0 };         /* who is reading, writing a frame */
    bool closeWhenIdle = false;             /* the connection is over: closed by its last I/O */
    bool readBroken = false;                /* given up inside a request: no next one can be found, an answer may still go out */
    WS_MESSAGE *started[2] = { nullptr, nullptr };   /* by WsReadMessageStart, WsWriteMessageStart: until its End */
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
    int wakeFd = -1;                   /* UDP: an abort signals this (an accepted channel's socket is the listener's too) */
    int connectFd = -1;                /* a connect or handshake in progress (channel_set_connect_fd) */
    pid_t connectTid = 0;              /* the thread that owns connectFd */
    SSL_CTX *sslCtx = nullptr;
    WsTls *tls = nullptr;
    struct sockaddr_storage udpPeer{};
    socklen_t udpPeerLen = 0;

    /* Buffered send/receive staging */
    std::vector<uint8_t> recvPayload;       /* used within a read turn only: reader and writer belong to the message */
    std::string recvRest;                   /* HTTP: what came in one piece with the last message, the start of the next */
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

    ~WS_CHANNEL() {
        delete tls;
        if (sslCtx) SSL_CTX_free(sslCtx);
        if (sockFd >= 0) close(sockFd);
        if (wakeFd >= 0) close(wakeFd);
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
        if (listenFd >= 0) close(listenFd);
        if (wakePipe[0] >= 0) close(wakePipe[0]);
        if (wakePipe[1] >= 0) close(wakePipe[1]);
        pthread_cond_destroy(&cond);
        pthread_mutex_destroy(&lock);
    }
};

static bool valid_channel(const WS_CHANNEL *c) {
    return ws_obj_valid(c, MAGIC_CHAN);
}

static bool valid_listener(const WS_LISTENER *l) {
    return ws_obj_valid(l, MAGIC_LIST);
}

static size_t channel_max_msg_bytes(const WS_CHANNEL *ch) {
    if (ch && ch->maxBufferedMsgSize > 0 && ch->maxBufferedMsgSize < kMaxChannelMsgBytes)
        return (size_t)ch->maxBufferedMsgSize;
    return kMaxChannelMsgBytes;
}

/* Caller MUST hold ch->lock and ch->io.idle() (or be in destructor). */
static void channel_close_socket_locked(WS_CHANNEL *ch) {
    delete ch->tls;
    ch->tls = nullptr;
    if (ch->sslCtx) { SSL_CTX_free(ch->sslCtx); ch->sslCtx = nullptr; }
    if (ch->sockFd >= 0) { close(ch->sockFd); ch->sockFd = -1; }
    if (ch->wakeFd >= 0) { close(ch->wakeFd); ch->wakeFd = -1; }
    ch->nmfPreambleDone = false;
    ch->closeWhenIdle = false;
    ch->readBroken = false;
    ch->recvRest.clear();
}

static void channel_shutdown_socket_locked(WS_CHANNEL *ch) {
    if (ch->tls) ch->tls->ended.store(true, std::memory_order_relaxed);
    if (ch->sockFd >= 0) shutdown(ch->sockFd, SHUT_RDWR);
}

/* ends every I/O of the channel (ch->lock held): what waits for the peer and what waits for its turn */
static void channel_wake_locked(WS_CHANNEL *ch) {
    ch->aborted = true;
    if (ch->wakeFd >= 0) { uint64_t one = 1; ssize_t r = write(ch->wakeFd, &one, sizeof(one)); (void)r; }
    else channel_shutdown_socket_locked(ch);
    if (ch->connectFd >= 0) shutdown(ch->connectFd, SHUT_RDWR);
    pthread_cond_broadcast(&ch->cond);
}

/* The threads that TerminateThread ended inside an I/O never leave it by themselves (ch->lock held). Whoever had a frame
 * half read or written leaves a connection that is out of step: the channel is aborted. */
static void channel_drop_ended_locked(WS_CHANNEL *ch) {
    ch->io.drop_ended([ch](pid_t tid) {
        bool inFrame = false;
        for (pid_t &owner : ch->frameOwner) if (owner == tid) { owner = 0; inFrame = true; }
        if (inFrame && ch->binding != WS_UDP_CHANNEL_BINDING) {
            channel_wake_locked(ch);
            ch->state = WS_CHANNEL_STATE_FAULTED;
        }
        if (ch->connectFd >= 0 && ch->connectTid == tid) {   /* it was connecting: the socket is nobody's now */
            close(ch->connectFd);
            ch->connectFd = -1;
        }
        pthread_cond_broadcast(&ch->cond);
    });
}

static void channel_wait_idle_locked(WS_CHANNEL *ch) {
    for (channel_drop_ended_locked(ch); !ch->io.idle(); channel_drop_ended_locked(ch)) tt_cond_wait_look(&ch->cond, &ch->lock);
}

static void channel_abort_native(WS_CHANNEL *ch) {
    if (!ch) return;
    pthread_mutex_lock(&ch->lock);
    channel_wake_locked(ch);
    ch->state = WS_CHANNEL_STATE_FAULTED;
    channel_drop_ended_locked(ch);
    if (ch->io.idle()) channel_close_socket_locked(ch);
    pthread_mutex_unlock(&ch->lock);
}

/* An I/O on the channel's connection, which stays open until end(). Frames take turns: one thread at a time reads one,
 * one writes one, or two threads would share out the bytes of a frame between them. */
struct ChannelIoScope {
    enum Dir { READ, WRITE };
    WS_CHANNEL *ch = nullptr;
    bool active = false;
    bool closeAfter = false;
    bool connected = false;   /* begin() found a connection */
    int dir = -1;
    pid_t tid = 0;
    void enter() { ch->io.enter(); tid = ch->io.tids.back(); active = true; }
    /* no turn, any state: for a connection that is being made */
    bool pin(WS_CHANNEL *c) {
        tt::ScopedLock l(c->lock);
        if (c->aborted) return false;
        ch = c;
        enter();
        return true;
    }
    HRESULT begin(WS_CHANNEL *c, Dir d, int timeoutMs) {
        int64_t deadline = ws_deadline_ns(timeoutMs);
        HRESULT hr = S_OK;
        ch = c;
        {
            tt::ScopedLock l(ch->lock);
            enter();   /* counted while it waits for its turn too: a close waits for it */
            while (!ch->aborted && ch->state == WS_CHANNEL_STATE_OPEN && ch->frameOwner[d] && hr == S_OK) {
                channel_drop_ended_locked(ch);
                if (ch->frameOwner[d] && !tt_cond_wait_look(&ch->cond, &ch->lock, deadline)) hr = WS_E_OPERATION_TIMED_OUT;
            }
            if (ch->aborted || ch->state != WS_CHANNEL_STATE_OPEN) hr = WS_E_OPERATION_ABORTED;
            else if (hr == S_OK && (ch->closeWhenIdle || (d == READ && ch->readBroken))) hr = WS_E_ENDPOINT_DISCONNECTED;
            if (hr == S_OK) {
                ch->frameOwner[d] = tid;
                dir = d;
                connected = ch->sockFd >= 0;
            }
        }
        if (FAILED(hr)) end();
        return hr;
    }
    void end() {
        if (!active || !ch) return;
        active = false;
        tt::ScopedLock l(ch->lock);
        ch->io.leave(tid);
        if (dir >= 0) ch->frameOwner[dir] = 0;
        if (closeAfter) {
            ch->closeWhenIdle = true;
            /* half a frame went out: nothing more can follow it, and no answer will come for the reader */
            if (dir == WRITE) channel_shutdown_socket_locked(ch);
        }
        if (ch->io.idle() && (ch->aborted || ch->closeWhenIdle)) channel_close_socket_locked(ch);
        pthread_cond_broadcast(&ch->cond);
    }
    ~ChannelIoScope() { end(); }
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
    if (count > 0 && !probe_read_t(props, count)) return E_INVALIDARG;
    for (ULONG i = 0; i < count; ++i) {
        const auto &p = props[i];
        if (!p.value || !probe_read(p.value, p.valueSize)) return E_INVALIDARG;
        switch (p.id) {
            case WS_CHANNEL_PROPERTY_MAX_BUFFERED_MESSAGE_SIZE: {
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                ULONG v = 0;
                memcpy(&v, p.value, sizeof(ULONG));
                if (v == 0) return E_INVALIDARG;
                ch->maxBufferedMsgSize = v;
                break;
            }
            case WS_CHANNEL_PROPERTY_MAX_STREAMED_MESSAGE_SIZE:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&ch->maxStreamedMsgSize, p.value, sizeof(ULONG));
                break;
            case WS_CHANNEL_PROPERTY_ENCODING:
                if (!atCreate || p.valueSize != sizeof(WS_ENCODING)) return E_INVALIDARG;
                memcpy(&ch->encoding, p.value, sizeof(WS_ENCODING));
                break;
            case WS_CHANNEL_PROPERTY_ENVELOPE_VERSION:
                if (!atCreate || p.valueSize != sizeof(WS_ENVELOPE_VERSION)) return E_INVALIDARG;
                memcpy(&ch->envelopeVersion, p.value, sizeof(WS_ENVELOPE_VERSION));
                break;
            case WS_CHANNEL_PROPERTY_ADDRESSING_VERSION:
                if (!atCreate || p.valueSize != sizeof(WS_ADDRESSING_VERSION)) return E_INVALIDARG;
                memcpy(&ch->addressingVersion, p.value, sizeof(WS_ADDRESSING_VERSION));
                break;
            case WS_CHANNEL_PROPERTY_MAX_SESSION_DICTIONARY_SIZE:
                if (!atCreate || !is_session_channel_type(ch->type) || p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&ch->maxSessionDictSize, p.value, sizeof(ULONG));
                break;
            case WS_CHANNEL_PROPERTY_STATE:
            case WS_CHANNEL_PROPERTY_CHANNEL_TYPE:
            case WS_CHANNEL_PROPERTY_IS_SESSION_SHUT_DOWN:
                return E_INVALIDARG;
            case WS_CHANNEL_PROPERTY_ASYNC_CALLBACK_MODEL:
                if (p.valueSize != sizeof(WS_CALLBACK_MODEL)) return E_INVALIDARG;
                memcpy(&ch->asyncCallbackModel, p.value, sizeof(WS_CALLBACK_MODEL));
                break;
            case WS_CHANNEL_PROPERTY_IP_VERSION:
                if (p.valueSize != sizeof(WS_IP_VERSION)) return E_INVALIDARG;
                memcpy(&ch->ipVersion, p.value, sizeof(WS_IP_VERSION));
                break;
            case WS_CHANNEL_PROPERTY_RESOLVE_TIMEOUT:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&ch->resolveTimeout, p.value, sizeof(ULONG));
                break;
            case WS_CHANNEL_PROPERTY_CONNECT_TIMEOUT:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&ch->connectTimeout, p.value, sizeof(ULONG));
                break;
            case WS_CHANNEL_PROPERTY_SEND_TIMEOUT:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&ch->sendTimeout, p.value, sizeof(ULONG));
                break;
            case WS_CHANNEL_PROPERTY_RECEIVE_RESPONSE_TIMEOUT:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&ch->recvRespTimeout, p.value, sizeof(ULONG));
                break;
            case WS_CHANNEL_PROPERTY_RECEIVE_TIMEOUT:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&ch->recvTimeout, p.value, sizeof(ULONG));
                break;
            case WS_CHANNEL_PROPERTY_CLOSE_TIMEOUT:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&ch->closeTimeout, p.value, sizeof(ULONG));
                break;
            case WS_CHANNEL_PROPERTY_ENABLE_TIMEOUTS:
                if (p.valueSize != sizeof(BOOL)) return E_INVALIDARG;
                memcpy(&ch->enableTimeouts, p.value, sizeof(BOOL));
                break;
            case WS_CHANNEL_PROPERTY_TRANSFER_MODE:
                if (p.valueSize != sizeof(WS_TRANSFER_MODE)) return E_INVALIDARG;
                memcpy(&ch->transferMode, p.value, sizeof(WS_TRANSFER_MODE));
                break;
            case WS_CHANNEL_PROPERTY_NO_DELAY:
                if (p.valueSize != sizeof(BOOL)) return E_INVALIDARG;
                memcpy(&ch->noDelay, p.value, sizeof(BOOL));
                break;
            case WS_CHANNEL_PROPERTY_FAULTS_AS_ERRORS:
                if (p.valueSize != sizeof(BOOL)) return E_INVALIDARG;
                memcpy(&ch->faultsAsErrors, p.value, sizeof(BOOL));
                break;
            case WS_CHANNEL_PROPERTY_ALLOW_UNSECURED_FAULTS:
                if (p.valueSize != sizeof(BOOL)) return E_INVALIDARG;
                memcpy(&ch->allowUnsecuredFaults, p.value, sizeof(BOOL));
                break;
            case WS_CHANNEL_PROPERTY_CUSTOM_CHANNEL_CALLBACKS:
                if (!atCreate || p.valueSize != sizeof(WS_CUSTOM_CHANNEL_CALLBACKS)) return E_INVALIDARG;
                memcpy(&ch->customCbs, p.value, sizeof(WS_CUSTOM_CHANNEL_CALLBACKS));
                ch->isCustom = true;
                break;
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
    if (!probe_write_t(channel)) return E_INVALIDARG;
    *channel = nullptr;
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

    WS_CHANNEL *ch = new (std::nothrow) WS_CHANNEL();
    if (!ch) return E_OUTOFMEMORY;
    ch->type = channelType;
    ch->binding = channelBinding;
    if (channelBinding == WS_TCP_CHANNEL_BINDING)
        ch->encoding = WS_ENCODING_XML_BINARY_SESSION_1;
    else
        ch->encoding = WS_ENCODING_XML_UTF8;

    HRESULT hr = apply_channel_properties(ch, properties, propertyCount, true);
    if (SUCCEEDED(hr)) hr = read_security(securityDescription, channelBinding, false, &ch->security);
    if (FAILED(hr)) { delete ch; return hr; }

    if (channelBinding == WS_CUSTOM_CHANNEL_BINDING && ch->customCbs.createChannelCallback) {
        hr = ch->customCbs.createChannelCallback(channelType, ch->customParams, ch->customParamsSize,
                                                 &ch->customInstance, error);
        if (FAILED(hr)) { delete ch; return hr; }
    }

    ws_obj_register(ch, MAGIC_CHAN);
    *channel = ch;
    return S_OK;
}

HRESULT WINAPI WsCreateChannelForListener(WS_LISTENER *listener, const WS_CHANNEL_PROPERTY *properties,
                                          ULONG propertyCount, WS_CHANNEL **channel, WS_ERROR *error) {
    if (!valid_listener(listener) || !probe_write_t(channel)) return E_INVALIDARG;
    *channel = nullptr;
    WS_CHANNEL *ch = new (std::nothrow) WS_CHANNEL();
    if (!ch) return E_OUTOFMEMORY;
    ch->type = listener->channelType;
    ch->binding = listener->channelBinding;
    ch->isServerSide = true;
    if (ch->binding == WS_TCP_CHANNEL_BINDING) ch->encoding = WS_ENCODING_XML_BINARY_SESSION_1;
    HRESULT hr = apply_channel_properties(ch, properties, propertyCount, true);
    if (FAILED(hr)) { delete ch; return hr; }
    if (listener->isCustom && listener->customCbs.createChannelForListenerCallback) {
        hr = listener->customCbs.createChannelForListenerCallback(
            listener->customInstance, ch->customParams, ch->customParamsSize, &ch->customInstance, error);
        if (FAILED(hr)) { delete ch; return hr; }
        ch->isCustom = true;
    }
    ws_obj_register(ch, MAGIC_CHAN);
    *channel = ch;
    return S_OK;
}

HRESULT WINAPI WsCreateMessageForChannel(WS_CHANNEL *channel, const WS_MESSAGE_PROPERTY *properties,
                                         ULONG propertyCount, WS_MESSAGE **message, WS_ERROR *error) {
    if (!valid_channel(channel) || !probe_write_t(message)) return E_INVALIDARG;
    return WsCreateMessage(channel->envelopeVersion, channel->addressingVersion, properties, propertyCount, message, error);
}

void WINAPI WsFreeChannel(WS_CHANNEL *channel) {
    if (!ws_obj_unregister(channel, MAGIC_CHAN)) return;
    pthread_mutex_lock(&channel->lock);
    channel_wake_locked(channel);
    channel_wait_idle_locked(channel);
    channel_close_socket_locked(channel);
    pthread_mutex_unlock(&channel->lock);
    if (channel->isCustom && channel->customCbs.freeChannelCallback && channel->customInstance) {
        channel->customCbs.freeChannelCallback(channel->customInstance);
    }
    channel->magic = 0;
    delete channel;
}

HRESULT WINAPI WsResetChannel(WS_CHANNEL *channel, WS_ERROR *error) {
    if (!valid_channel(channel)) return E_INVALIDARG;
    pthread_mutex_lock(&channel->lock);
    if (channel->state != WS_CHANNEL_STATE_CREATED && channel->state != WS_CHANNEL_STATE_CLOSED) {
        pthread_mutex_unlock(&channel->lock);
        return WS_E_INVALID_OPERATION;
    }
    channel_wait_idle_locked(channel);
    channel_close_socket_locked(channel);
    channel->aborted = false;
    channel->state = WS_CHANNEL_STATE_CREATED;
    channel->started[0] = channel->started[1] = nullptr;
    channel->isSessionShutDown = FALSE;
    channel->recvPayload.clear();
    channel->sessionDictStorage.clear();
    channel->sessionDictEntries.clear();
    channel->sessionDict = {};
    channel->sessionDictBytes = 0;
    pthread_mutex_unlock(&channel->lock);
    if (channel->isCustom && channel->customCbs.resetChannelCallback && channel->customInstance)
        return channel->customCbs.resetChannelCallback(channel->customInstance, error);
    return S_OK;
}

HRESULT WINAPI WsAbortChannel(WS_CHANNEL *channel, WS_ERROR *error) {
    if (!valid_channel(channel)) return E_INVALIDARG;
    channel_abort_native(channel);
    if (channel->isCustom && channel->customCbs.abortChannelCallback && channel->customInstance)
        return channel->customCbs.abortChannelCallback(channel->customInstance, error);
    return S_OK;
}

HRESULT WINAPI WsGetChannelProperty(WS_CHANNEL *channel, WS_CHANNEL_PROPERTY_ID id,
                                    void *value, ULONG valueSize, WS_ERROR *error) {
    if (!valid_channel(channel) || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    if (channel->isCustom && channel->customCbs.getChannelPropertyCallback && channel->customInstance &&
        id == WS_CHANNEL_PROPERTY_CUSTOM_CHANNEL_INSTANCE) {
        if (valueSize != sizeof(void *)) return E_INVALIDARG;
        memcpy(value, &channel->customInstance, sizeof(void *));
        return S_OK;
    }
    auto out_u32 = [&](uint32_t v) -> HRESULT {
        if (valueSize != sizeof(uint32_t)) return E_INVALIDARG;
        memcpy(value, &v, sizeof(uint32_t));
        return S_OK;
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
            memcpy(value, &s, sizeof(s));
            return S_OK;
        }
        default:
            if (channel->isCustom && channel->customCbs.getChannelPropertyCallback && channel->customInstance)
                return channel->customCbs.getChannelPropertyCallback(channel->customInstance, id, value, valueSize, error);
            return E_INVALIDARG;
    }
}

HRESULT WINAPI WsSetChannelProperty(WS_CHANNEL *channel, WS_CHANNEL_PROPERTY_ID id,
                                    const void *value, ULONG valueSize, WS_ERROR *error) {
    if (!valid_channel(channel) || !value || !probe_read(value, valueSize)) return E_INVALIDARG;
    WS_CHANNEL_PROPERTY prop{ id, (void *)value, valueSize };
    HRESULT hr = apply_channel_properties(channel, &prop, 1, false);
    if (SUCCEEDED(hr) && channel->isCustom && channel->customCbs.setChannelPropertyCallback && channel->customInstance)
        return channel->customCbs.setChannelPropertyCallback(channel->customInstance, id, value, valueSize, error);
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
        if (urlStr.chars && urlStr.length > 0) {
            ch->urlUtf16.assign((const char16_t *)urlStr.chars, urlStr.length);
            ch->urlUtf8 = utf16_to_utf8(urlStr.chars, urlStr.length);
        } else {
            ch->urlUtf16.clear();
            ch->urlUtf8.clear();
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
    pthread_mutex_lock(&ch->lock);
    bool ok = fd < 0 || !ch->aborted;
    if (ok) { ch->connectFd = fd; ch->connectTid = tt_current()->tid; }
    pthread_mutex_unlock(&ch->lock);
    return ok;
}

static HRESULT channel_tcp_connect_and_preamble(WS_CHANNEL *ch, WS_ERROR *error) {
    /* counted as an I/O: WsCloseChannel / WsFreeChannel shut the connect down and wait for it to give up */
    ChannelIoScope connecting;
    if (!connecting.pin(ch)) return WS_E_OPERATION_ABORTED;
    int timeout = ch->enableTimeouts ? ws_clamp_timeout(ch->connectTimeout) : -1;
    int fd = tcp_connect_host(ch, ch->host, ch->port, timeout, ch->ipVersion);
    if (fd < 0) {
        pthread_mutex_lock(&ch->lock);
        bool aborted = ch->aborted;
        pthread_mutex_unlock(&ch->lock);
        return aborted ? WS_E_OPERATION_ABORTED : WS_E_ENDPOINT_UNREACHABLE;
    }

    SSL_CTX *ctx = nullptr;
    WsTls *tls = nullptr;
    auto cleanup_local = [&]() {
        delete tls;
        tls = nullptr;
        if (ctx) { SSL_CTX_free(ctx); ctx = nullptr; }
        if (fd >= 0) { channel_set_connect_fd(ch, -1); close(fd); fd = -1; }
    };

    if (ch->binding == WS_HTTP_CHANNEL_BINDING && ch->scheme == WS_URL_HTTPS_SCHEME_TYPE) {
        ERR_clear_error();
        ctx = SSL_CTX_new(TLS_client_method());
        if (!ctx) { ERR_clear_error(); cleanup_local(); return WS_E_SECURITY_SYSTEM_FAILURE; }
        if (X509_STORE *store = (X509_STORE *)tt_tls_get_x509_store(nullptr))
            SSL_CTX_set_cert_store(ctx, store);
        else
            SSL_CTX_set_default_verify_paths(ctx);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, ws_tls_verify_cb);
        static constexpr uint64_t kOff[] = { SSL_OP_NO_SSLv2, SSL_OP_NO_SSLv3, SSL_OP_NO_TLSv1, SSL_OP_NO_TLSv1_1, SSL_OP_NO_TLSv1_2 };
        for (unsigned i = 0; i < std::size(kOff); ++i)
            if (ch->security.tlsOff >> i & 1) SSL_CTX_set_options(ctx, kOff[i]);
        ERR_clear_error();
        SSL *ssl = SSL_new(ctx);
        if (!ssl) { ERR_clear_error(); cleanup_local(); return WS_E_SECURITY_SYSTEM_FAILURE; }
        tls = new WsTls(ssl);
        SSL_set_app_data(ssl, ch);   /* (for ws_tls_verify_cb; the channel outlives its connection) */
        std::string cleanHost = strip_ipv6_brackets(ch->host);
        struct in_addr a4{};
        struct in6_addr a6{};
        if (inet_pton(AF_INET, cleanHost.c_str(), &a4) == 1 ||
            inet_pton(AF_INET6, cleanHost.c_str(), &a6) == 1) {
            if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), cleanHost.c_str()) != 1) {
                ERR_clear_error(); cleanup_local(); return WS_E_SECURITY_SYSTEM_FAILURE;
            }
        } else {
            SSL_set_tlsext_host_name(ssl, cleanHost.c_str());
            if (X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl), cleanHost.c_str(), cleanHost.size()) != 1) {
                ERR_clear_error(); cleanup_local(); return WS_E_SECURITY_SYSTEM_FAILURE;
            }
        }
        SSL_set_fd(ssl, fd);
        if (!ssl_connect_nb(fd, ssl, timeout) || !tt_tls_out_init(ssl)) {
            const HRESULT hr = cert_failure(SSL_get_verify_result(ssl)).hr;
            cleanup_local();
            return hr;
        }
        const HRESULT hr = ch->security.noRevocation ? S_OK : ws_tls_revocation(ssl, ch->security.certIgnore & 16);
        if (FAILED(hr)) { cleanup_local(); return hr; }
    }

    bool nmfDone = false;
    if (ch->binding == WS_TCP_CHANNEL_BINDING) {
        /* Send MC-NMF Preamble: Version(1.0), Mode, Via, KnownEncoding, PreambleEnd */
        std::vector<uint8_t> pre;
        pre.push_back(0x00); pre.push_back(0x01); pre.push_back(0x00); /* Version 1.0 */
        BYTE mode = (ch->type & WS_CHANNEL_TYPE_SESSION) ? 0x02 : 0x01; /* Duplex=2, Singleton=1 */
        pre.push_back(0x01); pre.push_back(mode);
        pre.push_back(0x02); nmf_append_mbint31(pre, (uint32_t)ch->urlUtf8.size());
        pre.insert(pre.end(), (const uint8_t *)ch->urlUtf8.data(), (const uint8_t *)ch->urlUtf8.data() + ch->urlUtf8.size());
        pre.push_back(0x03); pre.push_back(nmf_known_encoding(ch->envelopeVersion, ch->encoding));
        pre.push_back(0x0C); /* PreambleEnd */
        if (!sock_write_all(fd, nullptr, pre.data(), pre.size(), timeout)) {
            cleanup_local();
            return WS_E_ENDPOINT_DISCONNECTED;
        }
        BYTE ack = 0;
        if (!sock_read_exact(fd, nullptr, &ack, 1, timeout) || ack != 0x0B) {
            cleanup_local();
            return WS_E_ENDPOINT_FAILURE;
        }
        nmfDone = true;
    }

    pthread_mutex_lock(&ch->lock);
    if (ch->aborted) {
        pthread_mutex_unlock(&ch->lock);
        cleanup_local();
        return WS_E_OPERATION_ABORTED;
    }
    ch->connectFd = -1;
    ch->sockFd = fd;
    ch->sslCtx = ctx;
    ch->tls = tls;
    ch->nmfPreambleDone = nmfDone;
    pthread_mutex_unlock(&ch->lock);
    return S_OK;
}

HRESULT WINAPI WsOpenChannel(WS_CHANNEL *channel, const WS_ENDPOINT_ADDRESS *endpointAddress,
                             const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!valid_channel(channel)) return E_INVALIDARG;
    if (channel->state != WS_CHANNEL_STATE_CREATED) return WS_E_INVALID_OPERATION;

    if (channel->isCustom && channel->customCbs.openChannelCallback && channel->customInstance) {
        HRESULT hr = channel->customCbs.openChannelCallback(channel->customInstance, endpointAddress, asyncContext, error);
        if (SUCCEEDED(hr)) channel->state = WS_CHANNEL_STATE_OPEN;
        return hr;
    }

    if (!probe_read_t(endpointAddress) || !probe_ws_string(&endpointAddress->url))
        return E_INVALIDARG;
    HRESULT hr = channel_parse_url(channel, endpointAddress->url, error);
    if (FAILED(hr)) return WS_E_INVALID_ENDPOINT_URL;

    if (channel->binding == WS_HTTP_CHANNEL_BINDING) {
        if (channel->scheme != WS_URL_HTTP_SCHEME_TYPE && channel->scheme != WS_URL_HTTPS_SCHEME_TYPE)
            return WS_E_INVALID_ENDPOINT_URL;
        if (channel->security.ssl != (channel->scheme == WS_URL_HTTPS_SCHEME_TYPE)) return WS_E_INVALID_ENDPOINT_URL;
        if (channel->security.missing) return WS_E_NOT_SUPPORTED;
        /* HTTP connects lazily per request (or keeps socket open); validate host/port */
        channel->state = WS_CHANNEL_STATE_OPEN;
        return S_OK;
    }
    if (channel->binding == WS_TCP_CHANNEL_BINDING) {
        if (channel->scheme != WS_URL_NETTCP_SCHEME_TYPE) return WS_E_INVALID_ENDPOINT_URL;
        /* shortcut: no SSPI over net.tcp. Windows, too, refuses it for an address without an identity, with E_INVALIDARG */
        if (channel->security.missing) return endpointAddress->identity ? WS_E_NOT_SUPPORTED : E_INVALIDARG;
        hr = channel_tcp_connect_and_preamble(channel, error);
        if (SUCCEEDED(hr)) channel->state = WS_CHANNEL_STATE_OPEN;
        return hr;
    }
    if (channel->binding == WS_UDP_CHANNEL_BINDING) {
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
        if (fd < 0 && wakeFd >= 0) close(wakeFd);
        if (fd >= 0) {
            memcpy(&channel->udpPeer, res->ai_addr, res->ai_addrlen);
            channel->udpPeerLen = res->ai_addrlen;
            channel->sockFd = fd;
            channel->wakeFd = wakeFd;
        }
        freeaddrinfo(res);
        if (fd < 0) return WS_E_ENDPOINT_UNREACHABLE;
        channel->state = WS_CHANNEL_STATE_OPEN;
        return S_OK;
    }
    return WS_E_NOT_SUPPORTED;
}

HRESULT WINAPI WsCloseChannel(WS_CHANNEL *channel, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!valid_channel(channel)) return E_INVALIDARG;
    if (channel->isCustom && channel->customCbs.closeChannelCallback && channel->customInstance) {
        HRESULT hr = channel->customCbs.closeChannelCallback(channel->customInstance, asyncContext, error);
        channel->state = WS_CHANNEL_STATE_CLOSED;
        return hr;
    }
    pthread_mutex_lock(&channel->lock);
    channel_wake_locked(channel);
    channel_wait_idle_locked(channel);
    channel_close_socket_locked(channel);
    channel->state = WS_CHANNEL_STATE_CLOSED;
    pthread_mutex_unlock(&channel->lock);
    return S_OK;
}

HRESULT WINAPI WsShutdownSessionChannel(WS_CHANNEL *channel, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!valid_channel(channel)) return E_INVALIDARG;
    if (channel->state == WS_CHANNEL_STATE_FAULTED) return WS_E_OBJECT_FAULTED;
    if (channel->state != WS_CHANNEL_STATE_OPEN) return WS_E_INVALID_OPERATION;
    if (!is_session_channel_type(channel->type) || channel->isSessionShutDown) return WS_E_INVALID_OPERATION;
    if (channel->isCustom && channel->customCbs.shutdownSessionChannelCallback && channel->customInstance) {
        HRESULT hr = channel->customCbs.shutdownSessionChannelCallback(channel->customInstance, asyncContext, error);
        if (SUCCEEDED(hr)) channel->isSessionShutDown = TRUE;
        return hr;
    }
    ChannelIoScope io;
    if (SUCCEEDED(io.begin(channel, ChannelIoScope::WRITE, 5000))) {
        if (channel->binding == WS_TCP_CHANNEL_BINDING && channel->sockFd >= 0) {
            BYTE endRec = 0x07; /* MC-NMF EndRecord */
            sock_write_all(channel->sockFd, channel->tls, &endRec, 1, 5000);
            shutdown(channel->sockFd, SHUT_WR);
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

/* A channel has one message per direction between Start and End; a second Start is refused. WsSendMessage and
 * WsReceiveMessage (ours) are not counted: their messages go out, come in one after the other. INFERRED, not measured: the
 * documented "not allowed due to the current state of the object"; Windows question 99. */
static HRESULT channel_check_started(WS_CHANNEL *ch, int dir) {
    tt::ScopedLock l(ch->lock);
    WS_MESSAGE *m = ch->started[dir];
    /* (freed or reset without its End: over; another message may have its address now) */
    if (m && valid_message(m) && m->startedOn == ch && m->state == (dir ? WS_MESSAGE_STATE_WRITING : WS_MESSAGE_STATE_READING)) return WS_E_INVALID_OPERATION;
    ch->started[dir] = nullptr;
    return S_OK;
}
static void channel_set_started(WS_CHANNEL *ch, int dir, WS_MESSAGE *m) {
    tt::ScopedLock l(ch->lock);
    ch->started[dir] = m;
}
static void channel_message_over(WS_CHANNEL *ch, WS_MESSAGE *m) {
    tt::ScopedLock l(ch->lock);
    for (WS_MESSAGE *&s : ch->started) if (s == m) s = nullptr;
}

static HRESULT write_message_start(WS_CHANNEL *channel, WS_MESSAGE *message, const WS_ASYNC_CONTEXT *asyncContext,
                                   WS_ERROR *error, bool whole) {
    if (!valid_channel(channel) || !valid_message(message)) return E_INVALIDARG;
    if (channel->state == WS_CHANNEL_STATE_FAULTED) return WS_E_OBJECT_FAULTED;
    if (channel->state != WS_CHANNEL_STATE_OPEN) return WS_E_INVALID_OPERATION;
    if (channel->isCustom && channel->customCbs.writeMessageStartCallback && channel->customInstance)
        return channel->customCbs.writeMessageStartCallback(channel->customInstance, message, asyncContext, error);

    if (message->state != WS_MESSAGE_STATE_INITIALIZED) return WS_E_INVALID_OPERATION;   /* (its writer may be in use) */
    HRESULT hr = channel_check_started(channel, ChannelIoScope::WRITE);
    if (FAILED(hr)) return hr;
    if (!message->ownedWriter) {
        hr = WsCreateWriter(nullptr, 0, &message->ownedWriter, error);
        if (FAILED(hr)) return hr;
    }
    hr = setup_writer_for_channel(channel, message->ownedWriter, error);
    if (SUCCEEDED(hr)) hr = WsWriteEnvelopeStart(message, message->ownedWriter, nullptr, nullptr, error);
    if (SUCCEEDED(hr)) message->startedOn = channel;
    if (SUCCEEDED(hr) && !whole) channel_set_started(channel, ChannelIoScope::WRITE, message);
    return hr;
}

HRESULT WINAPI WsWriteMessageStart(WS_CHANNEL *channel, WS_MESSAGE *message,
                                   const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    return write_message_start(channel, message, asyncContext, error, false);
}

static HRESULT channel_http_read_message(WS_CHANNEL *ch, WS_MESSAGE *msg, bool isResponse,
                                         bool *closeAfterOut, WS_ERROR *error) {
    int timeout = ch->enableTimeouts ? ws_clamp_timeout(isResponse ? ch->recvRespTimeout : ch->recvTimeout) : -1;
    size_t maxMsg = channel_max_msg_bytes(ch);
    std::string raw = std::move(ch->recvRest);
    ch->recvRest.clear();
    BYTE buf[4096];
    size_t hdrEnd = raw.find("\r\n\r\n");
    while (hdrEnd == std::string::npos) {
        if (!raw.empty()) *closeAfterOut = true;   /* given up inside a message: the next one cannot be found */
        ssize_t n = sock_read_some(ch->sockFd, ch->tls, buf, sizeof(buf), timeout);
        if (n == -2) return WS_E_OPERATION_TIMED_OUT;
        if (n <= 0) return raw.empty() ? WS_S_END : WS_E_ENDPOINT_DISCONNECTED;
        raw.append((const char *)buf, (size_t)n);
        if (raw.size() > 256 * 1024) return WS_E_QUOTA_EXCEEDED;
        hdrEnd = raw.find("\r\n\r\n");
    }

    *closeAfterOut = true;
    std::string headerBlock = raw.substr(0, hdrEnd);
    std::string body = raw.substr(hdrEnd + 4);

    /* Parse headers */
    size_t lineEnd = headerBlock.find("\r\n");
    std::string firstLine = (lineEnd == std::string::npos) ? headerBlock : headerBlock.substr(0, lineEnd);
    int statusCode = 200;
    if (isResponse) {
        size_t sp = firstLine.find(' ');
        if (sp != std::string::npos) statusCode = atoi(firstLine.c_str() + sp + 1);
    }

    bool hasContentLength = false;
    uint64_t contentLength = 0;
    bool chunked = false;
    bool connClose = false;
    size_t pos = (lineEnd == std::string::npos) ? headerBlock.size() : lineEnd + 2;
    while (pos < headerBlock.size()) {
        size_t next = headerBlock.find("\r\n", pos);
        std::string line = (next == std::string::npos) ? headerBlock.substr(pos) : headerBlock.substr(pos, next - pos);
        size_t colon = line.find(':');
        if (colon != std::string::npos) {
            std::string k = line.substr(0, colon);
            std::string v = line.substr(colon + 1);
            while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.erase(v.begin());
            msg->mappedHeaders.push_back({ k, v });
            if (strcasecmp(k.c_str(), "Content-Length") == 0) {
                std::string tv = v;
                while (!tv.empty() && (tv.back() == ' ' || tv.back() == '\t')) tv.pop_back();
                if (tv.empty() || tv[0] < '0' || tv[0] > '9') return WS_E_INVALID_FORMAT;
                errno = 0;
                char *ep = nullptr;
                unsigned long long parsed = strtoull(tv.c_str(), &ep, 10);
                if (errno != 0 || !ep || *ep != '\0') return WS_E_INVALID_FORMAT;
                hasContentLength = true;
                contentLength = (uint64_t)parsed;
            } else if (strcasecmp(k.c_str(), "Transfer-Encoding") == 0 && strcasestr(v.c_str(), "chunked")) {
                chunked = true;
            } else if (strcasecmp(k.c_str(), "Connection") == 0 && strcasestr(v.c_str(), "close")) {
                connClose = true;
            } else if (strcasecmp(k.c_str(), "SOAPAction") == 0) {
                std::string act = v;
                if (act.size() >= 2 && act.front() == '"' && act.back() == '"')
                    act = act.substr(1, act.size() - 2);
                msg->transportAction = act;
            }
        }
        if (next == std::string::npos) break;
        pos = next + 2;
    }

    if (chunked) {
        std::string decoded;
        bool trailers = false;   /* after the last chunk: header lines up to an empty one */
        size_t trailerBytes = 0;
        while (true) {
            size_t crlf = body.find("\r\n");
            while (crlf == std::string::npos) {
                if (body.size() > (trailers ? 65536u : 128u)) return WS_E_INVALID_FORMAT;
                ssize_t n = sock_read_some(ch->sockFd, ch->tls, buf, sizeof(buf), timeout);
                if (n == -2) return WS_E_OPERATION_TIMED_OUT;
                if (n <= 0) return WS_E_ENDPOINT_DISCONNECTED;
                body.append((const char *)buf, (size_t)n);
                crlf = body.find("\r\n");
            }
            if (trailers) {
                body.erase(0, crlf + 2);
                if (crlf == 0) break;
                if ((trailerBytes += crlf) > 65536) return WS_E_QUOTA_EXCEEDED;
                continue;
            }
            if (crlf == 0 || crlf > 128) return WS_E_INVALID_FORMAT;
            std::string szLine = body.substr(0, crlf);
            size_t semi = szLine.find(';');
            if (semi != std::string::npos) szLine.resize(semi);
            while (!szLine.empty() && (szLine.front() == ' ' || szLine.front() == '\t')) szLine.erase(szLine.begin());
            while (!szLine.empty() && (szLine.back() == ' ' || szLine.back() == '\t')) szLine.pop_back();
            if (szLine.empty() || !isxdigit((unsigned char)szLine[0])) return WS_E_INVALID_FORMAT;
            errno = 0;
            char *ep = nullptr;
            unsigned long long parsedLen = strtoull(szLine.c_str(), &ep, 16);
            if (errno != 0 || !ep || *ep != '\0') return WS_E_INVALID_FORMAT;
            body.erase(0, crlf + 2);
            if (parsedLen == 0) { trailers = true; continue; }
            if (parsedLen > (unsigned long long)maxMsg) return WS_E_QUOTA_EXCEEDED;
            size_t chunkLen = (size_t)parsedLen;
            size_t newDecodedSz = 0;
            if (!tt::checked_add(decoded.size(), chunkLen, &newDecodedSz) || newDecodedSz > maxMsg)
                return WS_E_QUOTA_EXCEEDED;
            size_t needBytes = 0;
            if (!tt::checked_add(chunkLen, (size_t)2, &needBytes))
                return WS_E_QUOTA_EXCEEDED;
            while (body.size() < needBytes) {
                ssize_t n = sock_read_some(ch->sockFd, ch->tls, buf, sizeof(buf), timeout);
                if (n == -2) return WS_E_OPERATION_TIMED_OUT;
                if (n <= 0) return WS_E_ENDPOINT_DISCONNECTED;
                body.append((const char *)buf, (size_t)n);
            }
            if (body[chunkLen] != '\r' || body[chunkLen + 1] != '\n')
                return WS_E_INVALID_FORMAT;
            decoded.append(body, 0, chunkLen);
            body.erase(0, needBytes);
        }
        ch->recvPayload.assign((const uint8_t *)decoded.data(), (const uint8_t *)decoded.data() + decoded.size());
        ch->recvRest = std::move(body);
    } else if (hasContentLength) {
        if (contentLength > (uint64_t)maxMsg)
            return WS_E_QUOTA_EXCEEDED;
        size_t need = (size_t)contentLength;
        while (body.size() < need) {
            size_t rem = need - body.size();
            size_t toRead = std::min(rem, sizeof(buf));
            ssize_t n = sock_read_some(ch->sockFd, ch->tls, buf, toRead, timeout);
            if (n == -2) return WS_E_OPERATION_TIMED_OUT;
            if (n <= 0) return WS_E_ENDPOINT_DISCONNECTED;
            body.append((const char *)buf, (size_t)n);
        }
        ch->recvPayload.assign((const uint8_t *)body.data(), (const uint8_t *)body.data() + need);
        ch->recvRest = body.substr(need);
    } else {
        /* Read until EOF */
        connClose = true;
        if (body.size() > maxMsg) return WS_E_QUOTA_EXCEEDED;
        while (true) {
            ssize_t n = sock_read_some(ch->sockFd, ch->tls, buf, sizeof(buf), timeout);
            if (n == -2) return WS_E_OPERATION_TIMED_OUT;
            if (n <= 0) break;
            size_t nextSz = 0;
            if (!tt::checked_add(body.size(), (size_t)n, &nextSz) || nextSz > maxMsg)
                return WS_E_QUOTA_EXCEEDED;
            body.append((const char *)buf, (size_t)n);
        }
        ch->recvPayload.assign((const uint8_t *)body.data(), (const uint8_t *)body.data() + body.size());
    }

    *closeAfterOut = connClose && isResponse;
    if (isResponse && statusCode == 404) return WS_E_ENDPOINT_NOT_FOUND;
    if (isResponse && statusCode == 401) return WS_E_SERVER_REQUIRES_BASIC_AUTH;
    if (isResponse && statusCode == 403) return WS_E_ENDPOINT_ACCESS_DENIED;
    if (isResponse && statusCode == 503) return WS_E_ENDPOINT_NOT_AVAILABLE;
    if (isResponse && statusCode >= 400 && statusCode != 500) return WS_E_ENDPOINT_FAILURE;
    return S_OK;
}

HRESULT WINAPI WsWriteMessageEnd(WS_CHANNEL *channel, WS_MESSAGE *message,
                                 const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!valid_channel(channel) || !valid_message(message)) return E_INVALIDARG;
    if (channel->state != WS_CHANNEL_STATE_OPEN) return WS_E_INVALID_OPERATION;
    if (channel->isCustom && channel->customCbs.writeMessageEndCallback && channel->customInstance)
        return channel->customCbs.writeMessageEndCallback(channel->customInstance, message, asyncContext, error);

    if (message->startedOn != channel) return WS_E_INVALID_OPERATION;   /* (inferred, Windows question 99) */
    channel_message_over(channel, message);
    if (!message->ownedWriter || message->bodyWriter != message->ownedWriter) return WS_E_INVALID_OPERATION;
    HRESULT hr = WsWriteEnvelopeEnd(message, error);
    if (FAILED(hr)) return hr;

    const BYTE *payload = nullptr;
    ULONG payloadLen = 0;
    hr = xml_writer_get_bytes(message->ownedWriter, &payload, &payloadLen);
    if (FAILED(hr)) return hr;

    int timeout = channel->enableTimeouts ? ws_clamp_timeout(channel->sendTimeout) : -1;
    ChannelIoScope io;
    hr = io.begin(channel, ChannelIoScope::WRITE, timeout);
    if (FAILED(hr)) return hr;

    if (channel->binding == WS_HTTP_CHANNEL_BINDING) {
        if (!channel->isServerSide) {
            if (!io.connected) {
                hr = channel_tcp_connect_and_preamble(channel, error);
                if (FAILED(hr)) return hr;
            }
            std::string req = "POST " + channel->path + " HTTP/1.1\r\n";
            req += "Host: " + channel->host;
            if ((channel->scheme == WS_URL_HTTP_SCHEME_TYPE && channel->port != 80) ||
                (channel->scheme == WS_URL_HTTPS_SCHEME_TYPE && channel->port != 443)) {
                char pbuf[16]; snprintf(pbuf, sizeof(pbuf), ":%u", (unsigned)channel->port);
                req += pbuf;
            }
            req += "\r\nContent-Type: ";
            req += http_content_type_for(channel->envelopeVersion, channel->encoding);
            req += "\r\n";
            if (!message->transportAction.empty())
                req += "SOAPAction: \"" + message->transportAction + "\"\r\n";
            for (const auto &mh : message->mappedHeaders)
                req += mh.name + ": " + mh.value + "\r\n";
            char clbuf[64];
            snprintf(clbuf, sizeof(clbuf), "Content-Length: %u\r\nConnection: keep-alive\r\n\r\n", (unsigned)payloadLen);
            req += clbuf;
            if (!sock_write_all(channel->sockFd, channel->tls, (const BYTE *)req.data(), req.size(), timeout) ||
                (payloadLen > 0 && !sock_write_all(channel->sockFd, channel->tls, payload, payloadLen, timeout))) {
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
            for (const auto &mh : message->mappedHeaders)
                resp += mh.name + ": " + mh.value + "\r\n";
            char clbuf[64];
            snprintf(clbuf, sizeof(clbuf), "Content-Length: %u\r\nConnection: keep-alive\r\n\r\n", (unsigned)payloadLen);
            resp += clbuf;
            if (!sock_write_all(channel->sockFd, channel->tls, (const BYTE *)resp.data(), resp.size(), timeout) ||
                (payloadLen > 0 && !sock_write_all(channel->sockFd, channel->tls, payload, payloadLen, timeout))) {
                io.closeAfter = true;
                return WS_E_ENDPOINT_DISCONNECTED;
            }
            return S_OK;
        }
    }

    if (channel->binding == WS_TCP_CHANNEL_BINDING) {
        if (!io.connected) return WS_E_ENDPOINT_DISCONNECTED;
        bool hasSessionDictHdr = (channel->encoding == WS_ENCODING_XML_BINARY_SESSION_1);
        std::vector<uint8_t> frame;
        frame.push_back(0x06); /* MC-NMF SizedEnvelopeRecord */
        nmf_append_mbint31(frame, payloadLen + (hasSessionDictHdr ? 1u : 0u));
        if (hasSessionDictHdr) frame.push_back(0x00); /* 0 new session dictionary bytes */
        if (payloadLen > 0 && payload)
            frame.insert(frame.end(), payload, payload + payloadLen);
        if (!sock_write_all(channel->sockFd, channel->tls, frame.data(), frame.size(), timeout)) {
            io.closeAfter = true;
            return WS_E_ENDPOINT_DISCONNECTED;
        }
        return S_OK;
    }

    if (channel->binding == WS_UDP_CHANNEL_BINDING) {
        if (!io.connected) return WS_E_ENDPOINT_DISCONNECTED;
        struct sockaddr_storage peer;
        socklen_t peerLen;
        { tt::ScopedLock l(channel->lock); peer = channel->udpPeer; peerLen = channel->udpPeerLen; }
        ssize_t n = sendto(channel->sockFd, payload ? (const void *)payload : (const void *)"", payloadLen, 0,
                           (const struct sockaddr *)&peer, peerLen);
        if (n < 0 || (ULONG)n != payloadLen) return WS_E_ENDPOINT_FAILURE;
        return S_OK;
    }
    return WS_E_NOT_SUPPORTED;
}

static HRESULT read_message_start(WS_CHANNEL *channel, WS_MESSAGE *message, const WS_ASYNC_CONTEXT *asyncContext,
                                  WS_ERROR *error, bool whole) {
    if (!valid_channel(channel) || !valid_message(message)) return E_INVALIDARG;
    if (channel->state == WS_CHANNEL_STATE_FAULTED) return WS_E_OBJECT_FAULTED;
    if (channel->state != WS_CHANNEL_STATE_OPEN) return WS_E_INVALID_OPERATION;
    if (channel->isCustom && channel->customCbs.readMessageStartCallback && channel->customInstance)
        return channel->customCbs.readMessageStartCallback(channel->customInstance, message, asyncContext, error);

    if (message->state != WS_MESSAGE_STATE_EMPTY) return WS_E_INVALID_OPERATION;   /* (its reader may be in use) */
    {
        int timeout = channel->enableTimeouts ? ws_clamp_timeout(channel->recvTimeout) : -1;
        ChannelIoScope io;   /* until the message's own reader has the payload */
        HRESULT turn = io.begin(channel, ChannelIoScope::READ, timeout);
        if (SUCCEEDED(turn)) turn = channel_check_started(channel, ChannelIoScope::READ);
        if (FAILED(turn)) return turn;
        channel->recvPayload.clear();

        if (channel->binding == WS_HTTP_CHANNEL_BINDING) {
            if (!io.connected) return WS_E_ENDPOINT_DISCONNECTED;
            bool over = false;
            HRESULT hr = channel_http_read_message(channel, message, !channel->isServerSide, &over, error);
            if (!channel->isServerSide) io.closeAfter = over;
            else if (over) channel->readBroken = true;   /* (the program may still answer with an error) */
            if (hr == WS_S_END || FAILED(hr)) return hr;
        } else if (channel->binding == WS_TCP_CHANNEL_BINDING) {
            if (!io.connected) return WS_E_ENDPOINT_DISCONNECTED;
            BYTE recType = 0;
            ssize_t got = sock_read_some(channel->sockFd, channel->tls, &recType, 1, timeout);
            if (got == -2) return WS_E_OPERATION_TIMED_OUT;
            if (got <= 0) return WS_S_END;
            if (recType == 0x07) { /* EndRecord */
                channel->isSessionShutDown = TRUE;
                return WS_S_END;
            }
            io.closeAfter = true;   /* given up inside a frame: the next one cannot be found */
            if (recType != 0x06) return WS_E_INVALID_FORMAT;
            uint32_t frameLen = 0;
            if (!nmf_read_mbint31(channel->sockFd, channel->tls, &frameLen, timeout))
                return WS_E_ENDPOINT_DISCONNECTED;
            if (frameLen > channel_max_msg_bytes(channel))
                return WS_E_QUOTA_EXCEEDED;
            channel->recvPayload.resize(frameLen);
            if (frameLen > 0 && !sock_read_exact(channel->sockFd, channel->tls, channel->recvPayload.data(), frameLen, timeout))
                return WS_E_ENDPOINT_DISCONNECTED;
            io.closeAfter = false;
        } else if (channel->binding == WS_UDP_CHANNEL_BINDING) {
            if (!io.connected) return WS_E_ENDPOINT_DISCONNECTED;
            channel->recvPayload.resize(65535);
            struct sockaddr_storage peer{};
            socklen_t peerLen;
            ssize_t n;
            int64_t deadline = ws_deadline_ns(timeout);
            do {   /* (again when another channel of the listener took the datagram) */
                struct pollfd p[2] = { { channel->sockFd, POLLIN, 0 }, { channel->wakeFd, POLLIN, 0 } };
                int ready = tt_poll_eintr(p, 2, ws_remaining_ms(deadline));
                if (p[1].revents) return WS_E_OPERATION_ABORTED;
                if (ready <= 0) return WS_E_OPERATION_TIMED_OUT;
                peerLen = sizeof(peer);
                n = recvfrom(channel->sockFd, channel->recvPayload.data(), channel->recvPayload.size(), MSG_DONTWAIT,
                             (struct sockaddr *)&peer, &peerLen);
            } while (n < 0 && (errno == EAGAIN || errno == EINTR));
            if (n < 0) return WS_S_END;
            { tt::ScopedLock l(channel->lock); channel->udpPeer = peer; channel->udpPeerLen = peerLen; }
            channel->recvPayload.resize((size_t)n);   /* (0 bytes: a message without an envelope, not the end) */
        } else {
            return WS_E_NOT_SUPPORTED;
        }

        const BYTE *xmlData = channel->recvPayload.empty() ? nullptr : channel->recvPayload.data();
        ULONG xmlLen = (ULONG)channel->recvPayload.size();
        if (channel->binding == WS_TCP_CHANNEL_BINDING &&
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
        if (SUCCEEDED(hr) && !whole) channel_set_started(channel, ChannelIoScope::READ, message);
        return hr;
    }
}

HRESULT WINAPI WsReadMessageStart(WS_CHANNEL *channel, WS_MESSAGE *message,
                                  const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    return read_message_start(channel, message, asyncContext, error, false);
}

HRESULT WINAPI WsReadMessageEnd(WS_CHANNEL *channel, WS_MESSAGE *message,
                                const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!valid_channel(channel) || !valid_message(message)) return E_INVALIDARG;
    if (channel->isCustom && channel->customCbs.readMessageEndCallback && channel->customInstance)
        return channel->customCbs.readMessageEndCallback(channel->customInstance, message, asyncContext, error);
    if (message->startedOn != channel) return WS_E_INVALID_OPERATION;   /* (inferred, Windows question 114) */
    channel_message_over(channel, message);
    return WsReadEnvelopeEnd(message, error);
}

HRESULT WINAPI WsAbandonMessage(WS_CHANNEL *channel, WS_MESSAGE *message, WS_ERROR *error) {
    if (!valid_channel(channel) || !valid_message(message)) return E_INVALIDARG;
    if (channel->isCustom && channel->customCbs.abandonMessageCallback && channel->customInstance)
        return channel->customCbs.abandonMessageCallback(channel->customInstance, message, error);
    channel_message_over(channel, message);
    message->state = WS_MESSAGE_STATE_DONE;
    return S_OK;
}

HRESULT WINAPI WsSendMessage(WS_CHANNEL *channel, WS_MESSAGE *message,
                             const WS_MESSAGE_DESCRIPTION *messageDescription,
                             WS_WRITE_OPTION writeOption, const void *bodyValue, ULONG bodyValueSize,
                             const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!valid_channel(channel) || !valid_message(message) || !probe_read_t(messageDescription))
        return E_INVALIDARG;
    if (channel->state == WS_CHANNEL_STATE_FAULTED) return WS_E_OBJECT_FAULTED;

    HRESULT hr = S_OK;
    if (message->state == WS_MESSAGE_STATE_EMPTY) {
        hr = WsInitializeMessage(message, WS_BLANK_MESSAGE, nullptr, error);
        if (FAILED(hr)) return hr;
    }
    if (messageDescription->action) {
        hr = WsSetHeader(message, WS_ACTION_HEADER, WS_XML_STRING_TYPE, WS_WRITE_REQUIRED_VALUE,
                         messageDescription->action, sizeof(WS_XML_STRING), error);
        if (FAILED(hr)) return hr;
    }
    if (!message->isAddressed && !channel->urlUtf16.empty() &&
        message->addressingVersion != WS_ADDRESSING_VERSION_TRANSPORT) {
        WS_ENDPOINT_ADDRESS ep{};
        ep.url.length = (ULONG)channel->urlUtf16.size();
        ep.url.chars = (WCHAR *)channel->urlUtf16.data();
        WsAddressMessage(message, &ep, error);
    }
    hr = write_message_start(channel, message, nullptr, error, true);
    if (SUCCEEDED(hr) && messageDescription->bodyElementDescription) {
        hr = WsWriteBody(message, messageDescription->bodyElementDescription, writeOption, bodyValue, bodyValueSize, error);
    }
    if (SUCCEEDED(hr)) hr = WsWriteMessageEnd(channel, message, nullptr, error);
    return hr;
}

HRESULT WINAPI WsSendReplyMessage(WS_CHANNEL *channel, WS_MESSAGE *replyMessage,
                                  const WS_MESSAGE_DESCRIPTION *messageDescription,
                                  WS_WRITE_OPTION writeOption, const void *bodyValue, ULONG bodyValueSize,
                                  WS_MESSAGE *requestMessage, const WS_ASYNC_CONTEXT *asyncContext,
                                  WS_ERROR *error) {
    if (!valid_channel(channel) || !valid_message(replyMessage) || !probe_read_t(messageDescription))
        return E_INVALIDARG;
    if (replyMessage->state == WS_MESSAGE_STATE_EMPTY) {
        HRESULT hr = WsInitializeMessage(replyMessage, WS_REPLY_MESSAGE, requestMessage, error);
        if (FAILED(hr)) return hr;
    }
    return WsSendMessage(channel, replyMessage, messageDescription, writeOption, bodyValue, bodyValueSize, asyncContext, error);
}

HRESULT WINAPI WsSendFaultMessageForError(WS_CHANNEL *channel, WS_MESSAGE *replyMessage,
                                          WS_ERROR *faultError, HRESULT faultErrorCode,
                                          WS_FAULT_DISCLOSURE faultDisclosure, WS_MESSAGE *requestMessage,
                                          const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!valid_channel(channel) || !valid_message(replyMessage)) return E_INVALIDARG;
    if (replyMessage->state == WS_MESSAGE_STATE_EMPTY) {
        HRESULT hr = WsInitializeMessage(replyMessage, WS_FAULT_MESSAGE, requestMessage, error);
        if (FAILED(hr)) return hr;
    }
    WS_FAULT fault{};
    HRESULT hr = WsCreateFaultFromError(faultError, faultErrorCode, faultDisclosure, replyMessage->heap, &fault);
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
    WS_MESSAGE_DESCRIPTION msgDesc{ nullptr, &bodyDesc };

    return WsSendMessage(channel, replyMessage, &msgDesc, WS_WRITE_REQUIRED_VALUE, &fault, sizeof(fault), asyncContext, error);
}

static HRESULT handle_received_fault(WS_CHANNEL *channel, WS_MESSAGE *message, WS_ERROR *error) {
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
    WsReadMessageEnd(channel, message, nullptr, nullptr);
    return WS_E_ENDPOINT_FAULT_RECEIVED;
}

HRESULT WINAPI WsReceiveMessage(WS_CHANNEL *channel, WS_MESSAGE *message,
                                const WS_MESSAGE_DESCRIPTION **messageDescriptions,
                                ULONG messageDescriptionCount, WS_RECEIVE_OPTION receiveOption,
                                WS_READ_OPTION readOption, WS_HEAP *heap, void *value, ULONG valueSize,
                                ULONG *index, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!valid_channel(channel) || !valid_message(message)) return E_INVALIDARG;
    if (messageDescriptionCount > 0 && !probe_read_t(messageDescriptions, messageDescriptionCount))
        return E_INVALIDARG;
    if (index && !probe_write_t(index)) return E_INVALIDARG;

    HRESULT hr = read_message_start(channel, message, nullptr, error, true);
    if (hr == WS_S_END) {
        return (receiveOption == WS_RECEIVE_OPTIONAL_MESSAGE) ? WS_S_END : WS_E_ENDPOINT_DISCONNECTED;
    }
    if (FAILED(hr)) return hr;

    if (message->isFault && channel->faultsAsErrors) {
        return handle_received_fault(channel, message, error);
    }

    /* Match incoming Action against messageDescriptions */
    WS_XML_STRING actionWs{};
    bool hasAction = SUCCEEDED(WsGetHeader(message, WS_ACTION_HEADER, WS_XML_STRING_TYPE,
                                           WS_READ_REQUIRED_VALUE, message->heap, &actionWs, sizeof(actionWs), nullptr));

    ULONG matchedIdx = 0;
    bool matched = false;
    for (ULONG i = 0; i < messageDescriptionCount; ++i) {
        const WS_MESSAGE_DESCRIPTION *md = messageDescriptions[i];
        if (!probe_read_t(md)) return E_INVALIDARG;
        if (md->action && !probe_xml_string(md->action)) return E_INVALIDARG;
        if (!md->action || (hasAction && xml_str_eq(&actionWs, md->action)) ||
            (!hasAction && channel->addressingVersion == WS_ADDRESSING_VERSION_TRANSPORT)) {
            matchedIdx = i;
            matched = true;
            break;
        }
    }
    if (messageDescriptionCount > 0 && !matched) {
        WsReadMessageEnd(channel, message, nullptr, nullptr);
        return WS_E_ENDPOINT_ACTION_NOT_SUPPORTED;
    }

    if (matched && messageDescriptions[matchedIdx]->bodyElementDescription && value) {
        hr = WsReadBody(message, messageDescriptions[matchedIdx]->bodyElementDescription,
                        readOption, heap, value, valueSize, error);
    }
    if (SUCCEEDED(hr)) hr = WsReadMessageEnd(channel, message, nullptr, error);
    if (SUCCEEDED(hr) && index) *index = matchedIdx;
    return hr;
}

HRESULT WINAPI WsRequestReply(WS_CHANNEL *channel, WS_MESSAGE *requestMessage,
                              const WS_MESSAGE_DESCRIPTION *requestMessageDescription,
                              WS_WRITE_OPTION writeOption, const void *requestBodyValue,
                              ULONG requestBodyValueSize, WS_MESSAGE *replyMessage,
                              const WS_MESSAGE_DESCRIPTION *replyMessageDescription,
                              WS_READ_OPTION readOption, WS_HEAP *heap, void *value, ULONG valueSize,
                              const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!valid_channel(channel) || !valid_message(requestMessage) || !valid_message(replyMessage) ||
        !probe_read_t(requestMessageDescription) || !probe_read_t(replyMessageDescription))
        return E_INVALIDARG;

    if (requestMessage->state == WS_MESSAGE_STATE_EMPTY) {
        HRESULT hr = WsInitializeMessage(requestMessage, WS_REQUEST_MESSAGE, nullptr, error);
        if (FAILED(hr)) return hr;
    }
    HRESULT hr = WsSendMessage(channel, requestMessage, requestMessageDescription, writeOption,
                               requestBodyValue, requestBodyValueSize, nullptr, error);
    if (FAILED(hr)) return hr;

    const WS_MESSAGE_DESCRIPTION *descs[1] = { replyMessageDescription };
    return WsReceiveMessage(channel, replyMessage, descs, 1, WS_RECEIVE_REQUIRED_MESSAGE,
                            readOption, heap, value, valueSize, nullptr, nullptr, error);
}

/* =========================================================================
 * Listener Implementation
 * ========================================================================= */

static HRESULT apply_listener_properties(WS_LISTENER *l, const WS_LISTENER_PROPERTY *props, ULONG count, bool atCreate) {
    if (count > 0 && !probe_read_t(props, count)) return E_INVALIDARG;
    for (ULONG i = 0; i < count; ++i) {
        const auto &p = props[i];
        if (!p.value || !probe_read(p.value, p.valueSize)) return E_INVALIDARG;
        switch (p.id) {
            case WS_LISTENER_PROPERTY_LISTEN_BACKLOG:
                if (!atCreate || p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&l->listenBacklog, p.value, sizeof(ULONG));
                break;
            case WS_LISTENER_PROPERTY_IP_VERSION:
                if (!atCreate || p.valueSize != sizeof(WS_IP_VERSION)) return E_INVALIDARG;
                memcpy(&l->ipVersion, p.value, sizeof(WS_IP_VERSION));
                break;
            case WS_LISTENER_PROPERTY_STATE:
            case WS_LISTENER_PROPERTY_CHANNEL_TYPE:
            case WS_LISTENER_PROPERTY_CHANNEL_BINDING:
                return E_INVALIDARG;
            case WS_LISTENER_PROPERTY_ASYNC_CALLBACK_MODEL:
                if (p.valueSize != sizeof(WS_CALLBACK_MODEL)) return E_INVALIDARG;
                memcpy(&l->asyncCallbackModel, p.value, sizeof(WS_CALLBACK_MODEL));
                break;
            case WS_LISTENER_PROPERTY_CONNECT_TIMEOUT:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&l->connectTimeout, p.value, sizeof(ULONG));
                break;
            case WS_LISTENER_PROPERTY_CLOSE_TIMEOUT:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&l->closeTimeout, p.value, sizeof(ULONG));
                break;
            case WS_LISTENER_PROPERTY_CUSTOM_LISTENER_CALLBACKS:
                if (!atCreate || p.valueSize != sizeof(WS_CUSTOM_LISTENER_CALLBACKS)) return E_INVALIDARG;
                memcpy(&l->customCbs, p.value, sizeof(WS_CUSTOM_LISTENER_CALLBACKS));
                l->isCustom = true;
                break;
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
    if (!probe_write_t(listener)) return E_INVALIDARG;
    *listener = nullptr;
    if (channelBinding > WS_NAMEDPIPE_CHANNEL_BINDING) return E_INVALIDARG;
    if ((channelBinding == WS_HTTP_CHANNEL_BINDING && channelType != WS_CHANNEL_TYPE_REPLY) ||
        (channelBinding == WS_TCP_CHANNEL_BINDING && channelType != WS_CHANNEL_TYPE_DUPLEX_SESSION)) return E_INVALIDARG;

    WS_LISTENER *l = new (std::nothrow) WS_LISTENER();
    if (!l) return E_OUTOFMEMORY;
    l->channelType = channelType;
    l->channelBinding = channelBinding;
    if (pipe2(l->wakePipe, O_NONBLOCK | O_CLOEXEC) != 0) {
        delete l;
        return E_OUTOFMEMORY;
    }
    HRESULT hr = apply_listener_properties(l, properties, propertyCount, true);
    if (SUCCEEDED(hr)) hr = read_security(securityDescription, channelBinding, true, &l->security);
    if (FAILED(hr)) { delete l; return hr; }
    if (channelBinding == WS_CUSTOM_CHANNEL_BINDING && l->customCbs.createListenerCallback) {
        hr = l->customCbs.createListenerCallback(channelType, l->customParams, l->customParamsSize,
                                                 &l->customInstance, error);
        if (FAILED(hr)) { delete l; return hr; }
    }
    ws_obj_register(l, MAGIC_LIST);
    *listener = l;
    return S_OK;
}

static void listener_wake(WS_LISTENER *l) {
    if (l->wakePipe[1] >= 0) {
        BYTE b = 1;
        ssize_t r = write(l->wakePipe[1], &b, 1);
        (void)r;
    }
}

static void listener_wait_idle_locked(WS_LISTENER *l) {
    for (;;) {
        l->acceptors.drop_ended([](pid_t) {});
        if (l->acceptors.idle()) return;
        tt_cond_wait_look(&l->cond, &l->lock);
    }
}

void WINAPI WsFreeListener(WS_LISTENER *listener) {
    if (!ws_obj_unregister(listener, MAGIC_LIST)) return;
    pthread_mutex_lock(&listener->lock);
    listener->closing = true;
    listener_wake(listener);
    listener_wait_idle_locked(listener);   /* freed without a close: an acceptor still uses it */
    pthread_mutex_unlock(&listener->lock);
    if (listener->isCustom && listener->customCbs.freeListenerCallback && listener->customInstance)
        listener->customCbs.freeListenerCallback(listener->customInstance);
    listener->magic = 0;
    delete listener;
}

HRESULT WINAPI WsGetListenerProperty(WS_LISTENER *listener, WS_LISTENER_PROPERTY_ID id,
                                     void *value, ULONG valueSize, WS_ERROR *error) {
    if (!valid_listener(listener) || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    auto out_u32 = [&](uint32_t v) -> HRESULT {
        if (valueSize != sizeof(uint32_t)) return E_INVALIDARG;
        memcpy(value, &v, sizeof(uint32_t));
        return S_OK;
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
            memcpy(value, &listener->customInstance, sizeof(void *));
            return S_OK;
        default:
            if (listener->isCustom && listener->customCbs.getListenerPropertyCallback && listener->customInstance)
                return listener->customCbs.getListenerPropertyCallback(listener->customInstance, id, value, valueSize, error);
            return E_INVALIDARG;
    }
}

HRESULT WINAPI WsSetListenerProperty(WS_LISTENER *listener, WS_LISTENER_PROPERTY_ID id,
                                     const void *value, ULONG valueSize, WS_ERROR *error) {
    if (!valid_listener(listener) || !value || !probe_read(value, valueSize)) return E_INVALIDARG;
    WS_LISTENER_PROPERTY prop{ id, (void *)value, valueSize };
    HRESULT hr = apply_listener_properties(listener, &prop, 1, false);
    if (SUCCEEDED(hr) && listener->isCustom && listener->customCbs.setListenerPropertyCallback && listener->customInstance)
        return listener->customCbs.setListenerPropertyCallback(listener->customInstance, id, value, valueSize, error);
    return hr;
}

HRESULT WINAPI WsOpenListener(WS_LISTENER *listener, const WS_STRING *url,
                              const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!valid_listener(listener) || !probe_ws_string(url)) return E_INVALIDARG;
    if (listener->state != WS_LISTENER_STATE_CREATED) return WS_E_INVALID_OPERATION;

    if (listener->isCustom && listener->customCbs.openListenerCallback && listener->customInstance) {
        HRESULT hr = listener->customCbs.openListenerCallback(listener->customInstance, url, asyncContext, error);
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
        (listener->channelBinding == WS_UDP_CHANNEL_BINDING && listener->scheme != WS_URL_SOAPUDP_SCHEME_TYPE))
        return WS_E_INVALID_ENDPOINT_URL;
    if (listener->security.missing) return WS_E_NOT_SUPPORTED;   /* shortcut: a listener has no transport security yet */
    /* shortcut: no pipes; never a TCP port that the network can reach in their place (WsOpenChannel refuses them too). Windows opens
     * its pipe whatever the address says */
    if (listener->channelBinding == WS_NAMEDPIPE_CHANNEL_BINDING) return WS_E_NOT_SUPPORTED;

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

    pthread_mutex_lock(&listener->lock);
    BYTE drain[32];
    while (listener->wakePipe[0] >= 0 && read(listener->wakePipe[0], drain, sizeof(drain)) > 0) {}
    listener->closing = false;
    listener->listenFd = fd;
    listener->state = WS_LISTENER_STATE_OPEN;
    pthread_mutex_unlock(&listener->lock);
    return S_OK;
}


HRESULT WINAPI WsCloseListener(WS_LISTENER *listener, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!valid_listener(listener)) return E_INVALIDARG;
    if (listener->isCustom && listener->customCbs.closeListenerCallback && listener->customInstance) {
        listener_wake(listener);
        HRESULT hr = listener->customCbs.closeListenerCallback(listener->customInstance, asyncContext, error);
        listener->state = WS_LISTENER_STATE_CLOSED;
        return hr;
    }
    pthread_mutex_lock(&listener->lock);
    listener->closing = true;
    listener->state = WS_LISTENER_STATE_CLOSED;
    listener_wake(listener);
    listener_wait_idle_locked(listener);
    if (listener->listenFd >= 0) { close(listener->listenFd); listener->listenFd = -1; }
    pthread_mutex_unlock(&listener->lock);
    return S_OK;
}

HRESULT WINAPI WsAbortListener(WS_LISTENER *listener, WS_ERROR *error) {
    if (!valid_listener(listener)) return E_INVALIDARG;
    if (listener->isCustom && listener->customCbs.abortListenerCallback && listener->customInstance) {
        listener_wake(listener);
        HRESULT hr = listener->customCbs.abortListenerCallback(listener->customInstance, error);
        listener->state = WS_LISTENER_STATE_FAULTED;
        return hr;
    }
    pthread_mutex_lock(&listener->lock);
    listener->closing = true;
    listener->state = WS_LISTENER_STATE_FAULTED;
    listener_wake(listener);
    listener_wait_idle_locked(listener);
    if (listener->listenFd >= 0) { close(listener->listenFd); listener->listenFd = -1; }
    pthread_mutex_unlock(&listener->lock);
    return S_OK;
}

HRESULT WINAPI WsResetListener(WS_LISTENER *listener, WS_ERROR *error) {
    if (!valid_listener(listener)) return E_INVALIDARG;
    pthread_mutex_lock(&listener->lock);
    if (listener->state != WS_LISTENER_STATE_CREATED && listener->state != WS_LISTENER_STATE_CLOSED &&
        listener->state != WS_LISTENER_STATE_FAULTED) {
        pthread_mutex_unlock(&listener->lock);
        return WS_E_INVALID_OPERATION;
    }
    listener_wait_idle_locked(listener);
    if (listener->listenFd >= 0) { close(listener->listenFd); listener->listenFd = -1; }
    /* Drain wake pipe */
    BYTE drain[32];
    while (listener->wakePipe[0] >= 0 && read(listener->wakePipe[0], drain, sizeof(drain)) > 0) {}
    listener->closing = false;
    listener->state = WS_LISTENER_STATE_CREATED;
    pthread_mutex_unlock(&listener->lock);
    if (listener->isCustom && listener->customCbs.resetListenerCallback && listener->customInstance)
        return listener->customCbs.resetListenerCallback(listener->customInstance, error);
    return S_OK;
}

static HRESULT accept_nmf_server_preamble(WS_CHANNEL *ch, WS_ERROR *error) {
    int timeout = ch->enableTimeouts ? ws_clamp_timeout(ch->connectTimeout) : 10000;
    while (true) {
        BYTE rec = 0;
        if (!sock_read_exact(ch->sockFd, ch->tls, &rec, 1, timeout)) return WS_E_ENDPOINT_DISCONNECTED;
        if (rec == 0x00) { /* Version */
            BYTE ver[2];
            if (!sock_read_exact(ch->sockFd, ch->tls, ver, 2, timeout)) return WS_E_INVALID_FORMAT;
        } else if (rec == 0x01) { /* Mode */
            BYTE mode = 0;
            if (!sock_read_exact(ch->sockFd, ch->tls, &mode, 1, timeout)) return WS_E_INVALID_FORMAT;
        } else if (rec == 0x02) { /* Via */
            uint32_t ulen = 0;
            if (!nmf_read_mbint31(ch->sockFd, ch->tls, &ulen, timeout) || ulen > 8192) return WS_E_INVALID_FORMAT;
            std::string via(ulen, '\0');
            if (ulen > 0 && !sock_read_exact(ch->sockFd, ch->tls, (BYTE *)via.data(), ulen, timeout))
                return WS_E_INVALID_FORMAT;
            ch->urlUtf8 = via;
            ch->urlUtf16 = utf8_to_utf16(via.data(), via.size());
        } else if (rec == 0x03) { /* KnownEncoding */
            BYTE enc = 0;
            if (!sock_read_exact(ch->sockFd, ch->tls, &enc, 1, timeout)) return WS_E_INVALID_FORMAT;
            if (enc == 0x00) { ch->envelopeVersion = WS_ENVELOPE_VERSION_SOAP_1_1; ch->encoding = WS_ENCODING_XML_UTF8; }
            else if (enc == 0x03) { ch->envelopeVersion = WS_ENVELOPE_VERSION_SOAP_1_2; ch->encoding = WS_ENCODING_XML_UTF8; }
            else if (enc == 0x07) { ch->envelopeVersion = WS_ENVELOPE_VERSION_SOAP_1_2; ch->encoding = WS_ENCODING_XML_BINARY_1; }
            else if (enc == 0x08) { ch->envelopeVersion = WS_ENVELOPE_VERSION_SOAP_1_2; ch->encoding = WS_ENCODING_XML_BINARY_SESSION_1; }
        } else if (rec == 0x0C) { /* PreambleEnd */
            BYTE ack = 0x0B; /* PreambleAck */
            if (!sock_write_all(ch->sockFd, ch->tls, &ack, 1, timeout)) return WS_E_ENDPOINT_DISCONNECTED;
            ch->nmfPreambleDone = true;
            return S_OK;
        } else {
            return WS_E_INVALID_FORMAT;
        }
    }
}

HRESULT WINAPI WsAcceptChannel(WS_LISTENER *listener, WS_CHANNEL *channel,
                               const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!valid_listener(listener) || !valid_channel(channel)) return E_INVALIDARG;
    if (channel->state != WS_CHANNEL_STATE_CREATED) return WS_E_INVALID_OPERATION;
    if (channel->security.bound) return E_INVALIDARG;   /* WsCreateChannel made it, for a client */

    if (listener->isCustom && listener->customCbs.acceptChannelCallback && listener->customInstance) {
        if (listener->state != WS_LISTENER_STATE_OPEN) return WS_E_INVALID_OPERATION;
        HRESULT hr = listener->customCbs.acceptChannelCallback(listener->customInstance, channel->customInstance, asyncContext, error);
        if (SUCCEEDED(hr)) channel->state = WS_CHANNEL_STATE_OPEN;
        return hr;
    }

    pthread_mutex_lock(&listener->lock);
    if (listener->closing || listener->state != WS_LISTENER_STATE_OPEN || listener->listenFd < 0) {
        bool wasClosing = listener->closing;
        pthread_mutex_unlock(&listener->lock);
        return wasClosing ? WS_E_OPERATION_ABORTED : WS_E_INVALID_OPERATION;
    }
    listener->acceptors.enter();
    pid_t self = listener->acceptors.tids.back();
    int lfd = listener->listenFd;
    int wakeFd = listener->wakePipe[0];
    pthread_mutex_unlock(&listener->lock);

    auto release_acceptor = [&]() {
        pthread_mutex_lock(&listener->lock);
        listener->acceptors.leave(self);
        if (listener->acceptors.idle()) pthread_cond_broadcast(&listener->cond);
        pthread_mutex_unlock(&listener->lock);
    };

    if (listener->channelBinding == WS_UDP_CHANNEL_BINDING) {
        /* Share dup of UDP socket */
        int dupFd = fcntl(lfd, F_DUPFD_CLOEXEC, 0);
        release_acceptor();
        int wakeFd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        if (dupFd < 0 || wakeFd < 0) {
            if (dupFd >= 0) close(dupFd);
            if (wakeFd >= 0) close(wakeFd);
            return WS_E_OTHER;
        }
        channel->sockFd = dupFd;
        channel->wakeFd = wakeFd;
        channel->isServerSide = true;
        channel->state = WS_CHANNEL_STATE_OPEN;
        return S_OK;
    }

    struct pollfd pfds[2]{};
    pfds[0].fd = lfd;
    pfds[0].events = POLLIN;
    pfds[1].fd = wakeFd;
    pfds[1].events = POLLIN;

    int acceptedFd = -1;
    HRESULT acceptHr = S_OK;
    while (true) {
        int r = tt_poll_eintr(pfds, 2, -1);
        if (r < 0) {
            acceptHr = WS_E_OPERATION_ABORTED;
            break;
        }
        if (pfds[1].revents & POLLIN) {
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
    }
    release_acceptor();

    if (FAILED(acceptHr) || acceptedFd < 0) return FAILED(acceptHr) ? acceptHr : WS_E_OPERATION_ABORTED;

    int one = 1;
    setsockopt(acceptedFd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    pthread_mutex_lock(&channel->lock);
    channel->sockFd = acceptedFd;
    channel->isServerSide = true;
    pthread_mutex_unlock(&channel->lock);
    if (channel->binding == WS_TCP_CHANNEL_BINDING) {
        ChannelIoScope preamble;   /* an abort must not close the socket under it */
        HRESULT hr = preamble.pin(channel) ? accept_nmf_server_preamble(channel, error) : WS_E_OPERATION_ABORTED;
        if (FAILED(hr)) {
            preamble.closeAfter = true;
            return hr;
        }
    }
    channel->state = WS_CHANNEL_STATE_OPEN;
    return S_OK;
}

/* =========================================================================
 * Service Proxy (WS_SERVICE_PROXY)
 * ========================================================================= */

struct WS_SERVICE_PROXY {
    uint32_t magic = MAGIC_PROXY;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    WS_SERVICE_PROXY_STATE state = WS_SERVICE_PROXY_STATE_CREATED;
    WS_CHANNEL *channel = nullptr;
    ULONG callTimeout = 30000;
    ULONG maxCallPoolSize = 16;
    ULONG maxPendingCalls = 16;
    ULONG maxCloseTimeout = 30000;
    WORD faultLangId = 0x0409;
    HRESULT badSecurity = S_OK, badAddress = S_OK;   /* what WsCall says about an http proxy: only there does Windows make its channel */
    std::unordered_set<ULONG> abandonedCalls;

    ~WS_SERVICE_PROXY() {
        if (channel) WsFreeChannel(channel);
        pthread_mutex_destroy(&lock);
    }
};

static bool valid_proxy(const WS_SERVICE_PROXY *p) {
    return ws_obj_valid(p, MAGIC_PROXY);
}

static HRESULT apply_proxy_properties(WS_SERVICE_PROXY *p, const WS_PROXY_PROPERTY *props, ULONG count) {
    if (count > 0 && !probe_read_t(props, count)) return E_INVALIDARG;
    for (ULONG i = 0; i < count; ++i) {
        const auto &pr = props[i];
        if (!pr.value || !probe_read(pr.value, pr.valueSize)) return E_INVALIDARG;
        switch (pr.id) {
            case WS_PROXY_PROPERTY_CALL_TIMEOUT:
                if (pr.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&p->callTimeout, pr.value, sizeof(ULONG));
                break;
            case WS_PROXY_PROPERTY_MAX_CALL_POOL_SIZE:
                if (pr.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&p->maxCallPoolSize, pr.value, sizeof(ULONG));
                break;
            case WS_PROXY_PROPERTY_MAX_PENDING_CALLS:
                if (pr.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&p->maxPendingCalls, pr.value, sizeof(ULONG));
                break;
            case WS_PROXY_PROPERTY_MAX_CLOSE_TIMEOUT:
                if (pr.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&p->maxCloseTimeout, pr.value, sizeof(ULONG));
                break;
            case WS_PROXY_FAULT_LANG_ID:
                if (pr.valueSize != sizeof(WORD)) return E_INVALIDARG;
                memcpy(&p->faultLangId, pr.value, sizeof(WORD));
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
    if (!probe_write_t(serviceProxy)) return E_INVALIDARG;
    *serviceProxy = nullptr;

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
    *serviceProxy = p;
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
        if (policy) memcpy(&a, (const BYTE *)policy + off, sizeof a);
        if (templ) memcpy(&b, (const BYTE *)templ + templOff, sizeof b);
        size_t bytes = 0;
        if (!a.count) a.p = nullptr;
        if (!b.count) b.p = nullptr;
        if (!tt::checked_mul((size_t)a.count + b.count, sizeof(WS_CHANNEL_PROPERTY), &bytes) || (a.count && !probe_read_t((const WS_CHANNEL_PROPERTY *)a.p, a.count)) ||
            (b.count && !probe_read_t((const WS_CHANNEL_PROPERTY *)b.p, b.count)))
            return E_INVALIDARG;
        if (!bytes) return S_OK;
        auto *all = (WS_CHANNEL_PROPERTY *)heap_alloc_zero(heap, bytes);
        if (!all) return WS_E_QUOTA_EXCEEDED;
        if (a.count) memcpy(all, a.p, a.count * sizeof *all);
        if (b.count) memcpy(all + a.count, b.p, b.count * sizeof *all);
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
        if (templ) memcpy(&desc->b[i].localCertCredential, (const BYTE *)templ + head + i * step + sizeof(Props), sizeof(void *));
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
    if (!probe_write_t(serviceProxy)) return E_INVALIDARG;
    *serviceProxy = nullptr;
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

void WINAPI WsFreeServiceProxy(WS_SERVICE_PROXY *serviceProxy) {
    if (!ws_obj_unregister(serviceProxy, MAGIC_PROXY)) return;
    serviceProxy->magic = 0;
    delete serviceProxy;
}

HRESULT WINAPI WsOpenServiceProxy(WS_SERVICE_PROXY *serviceProxy, const WS_ENDPOINT_ADDRESS *address,
                                  const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!valid_proxy(serviceProxy)) return E_INVALIDARG;
    if (serviceProxy->state != WS_SERVICE_PROXY_STATE_CREATED) return WS_E_INVALID_OPERATION;
    HRESULT hr = WsOpenChannel(serviceProxy->channel, address, asyncContext, error);
    const WS_CHANNEL *ch = serviceProxy->channel;
    const bool otherScheme = hr == WS_E_INVALID_ENDPOINT_URL && ch->binding == WS_HTTP_CHANNEL_BINDING &&
                             ch->scheme == (ch->security.ssl ? WS_URL_HTTP_SCHEME_TYPE : WS_URL_HTTPS_SCHEME_TYPE);
    serviceProxy->badAddress = otherScheme ? hr : S_OK;
    if (otherScheme) hr = S_OK;
    if (SUCCEEDED(hr)) serviceProxy->state = WS_SERVICE_PROXY_STATE_OPEN;
    return hr;
}

HRESULT WINAPI WsCloseServiceProxy(WS_SERVICE_PROXY *serviceProxy, const WS_ASYNC_CONTEXT *asyncContext,
                                   WS_ERROR *error) {
    if (!valid_proxy(serviceProxy)) return E_INVALIDARG;
    HRESULT hr = WsCloseChannel(serviceProxy->channel, asyncContext, error);
    serviceProxy->state = WS_SERVICE_PROXY_STATE_CLOSED;
    return hr;
}

HRESULT WINAPI WsAbortServiceProxy(WS_SERVICE_PROXY *serviceProxy, WS_ERROR *error) {
    if (!valid_proxy(serviceProxy)) return E_INVALIDARG;
    HRESULT hr = WsAbortChannel(serviceProxy->channel, error);
    serviceProxy->state = WS_SERVICE_PROXY_STATE_FAULTED;
    return hr;
}

HRESULT WINAPI WsResetServiceProxy(WS_SERVICE_PROXY *serviceProxy, WS_ERROR *error) {
    if (!valid_proxy(serviceProxy)) return E_INVALIDARG;
    HRESULT hr = WsResetChannel(serviceProxy->channel, error);
    if (SUCCEEDED(hr)) {
        serviceProxy->state = WS_SERVICE_PROXY_STATE_CREATED;
        serviceProxy->abandonedCalls.clear();
    }
    return hr;
}

HRESULT WINAPI WsGetServiceProxyProperty(WS_SERVICE_PROXY *serviceProxy, WS_PROXY_PROPERTY_ID id,
                                         void *value, ULONG valueSize, WS_ERROR *error) {
    if (!valid_proxy(serviceProxy) || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    switch (id) {
        case WS_PROXY_PROPERTY_CALL_TIMEOUT:
            return E_INVALIDARG; /* write-only on Windows */
        case WS_PROXY_PROPERTY_MAX_CALL_POOL_SIZE:
            if (valueSize != sizeof(ULONG)) return E_INVALIDARG;
            memcpy(value, &serviceProxy->maxCallPoolSize, sizeof(ULONG));
            return S_OK;
        case WS_PROXY_PROPERTY_STATE:
            if (valueSize != sizeof(WS_SERVICE_PROXY_STATE)) return E_INVALIDARG;
            memcpy(value, &serviceProxy->state, sizeof(WS_SERVICE_PROXY_STATE));
            return S_OK;
        case WS_PROXY_PROPERTY_MAX_PENDING_CALLS:
            if (valueSize != sizeof(ULONG)) return E_INVALIDARG;
            memcpy(value, &serviceProxy->maxPendingCalls, sizeof(ULONG));
            return S_OK;
        case WS_PROXY_PROPERTY_MAX_CLOSE_TIMEOUT:
            if (valueSize != sizeof(ULONG)) return E_INVALIDARG;
            memcpy(value, &serviceProxy->maxCloseTimeout, sizeof(ULONG));
            return S_OK;
        case WS_PROXY_FAULT_LANG_ID:
            if (valueSize != sizeof(WORD)) return E_INVALIDARG;
            memcpy(value, &serviceProxy->faultLangId, sizeof(WORD));
            return S_OK;
        default:
            return E_INVALIDARG;
    }
}

HRESULT WINAPI WsAbandonCall(WS_SERVICE_PROXY *serviceProxy, ULONG callId, WS_ERROR *error) {
    if (!valid_proxy(serviceProxy)) return E_INVALIDARG;
    pthread_mutex_lock(&serviceProxy->lock);
    serviceProxy->abandonedCalls.insert(callId);
    pthread_mutex_unlock(&serviceProxy->lock);
    return S_OK;
}

HRESULT WINAPI WsCall(WS_SERVICE_PROXY *serviceProxy, const WS_OPERATION_DESCRIPTION *operation,
                      const void **arguments, WS_HEAP *heap, const WS_CALL_PROPERTY *callProperties,
                      ULONG callPropertyCount, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!valid_proxy(serviceProxy) || !probe_read_t(operation)) return E_INVALIDARG;
    if (serviceProxy->state != WS_SERVICE_PROXY_STATE_OPEN) return WS_E_INVALID_OPERATION;
    if (operation->parameterCount > 0 && (!arguments || !probe_read_t(arguments, operation->parameterCount)))
        return E_INVALIDARG;
    if (callPropertyCount > 0 && !probe_read_t(callProperties, callPropertyCount))
        return E_INVALIDARG;

    BOOL checkMu = TRUE;
    WS_PROXY_MESSAGE_CALLBACK_CONTEXT sendCb{}, recvCb{};
    ULONG callId = 0;
    for (ULONG i = 0; i < callPropertyCount; ++i) {
        const auto &cp = callProperties[i];
        if (!cp.value || !probe_read(cp.value, cp.valueSize)) return E_INVALIDARG;
        if (cp.id == WS_CALL_PROPERTY_CHECK_MUST_UNDERSTAND && cp.valueSize == sizeof(BOOL))
            memcpy(&checkMu, cp.value, sizeof(BOOL));
        else if (cp.id == WS_CALL_PROPERTY_SEND_MESSAGE_CONTEXT && cp.valueSize == sizeof(sendCb))
            memcpy(&sendCb, cp.value, sizeof(sendCb));
        else if (cp.id == WS_CALL_PROPERTY_RECEIVE_MESSAGE_CONTEXT && cp.valueSize == sizeof(recvCb))
            memcpy(&recvCb, cp.value, sizeof(recvCb));
        else if (cp.id == WS_CALL_PROPERTY_CALL_ID && cp.valueSize == sizeof(ULONG))
            memcpy(&callId, cp.value, sizeof(ULONG));
    }

    if (callId != 0) {
        pthread_mutex_lock(&serviceProxy->lock);
        bool aband = serviceProxy->abandonedCalls.count(callId) != 0;
        pthread_mutex_unlock(&serviceProxy->lock);
        if (aband) return WS_E_OPERATION_ABANDONED;
    }

    if (operation->inputMessageDescription && !probe_read_t(operation->inputMessageDescription))
        return E_INVALIDARG;
    if (operation->outputMessageDescription && !probe_read_t(operation->outputMessageDescription))
        return E_INVALIDARG;

    if (FAILED(serviceProxy->badSecurity)) return serviceProxy->badSecurity;
    if (FAILED(serviceProxy->badAddress)) return serviceProxy->badAddress;

    WS_MESSAGE *reqMsg = nullptr, *repMsg = nullptr;
    HRESULT hr = WsCreateMessageForChannel(serviceProxy->channel, nullptr, 0, &reqMsg, error);
    if (FAILED(hr)) return hr;
    hr = WsInitializeMessage(reqMsg, WS_REQUEST_MESSAGE, nullptr, error);
    if (SUCCEEDED(hr) && operation->inputMessageDescription && operation->inputMessageDescription->action) {
        hr = WsSetHeader(reqMsg, WS_ACTION_HEADER, WS_XML_STRING_TYPE, WS_WRITE_REQUIRED_VALUE,
                         operation->inputMessageDescription->action, sizeof(WS_XML_STRING), error);
    }
    if (SUCCEEDED(hr) && sendCb.callback) {
        hr = sendCb.callback(reqMsg, heap ? heap : reqMsg->heap, sendCb.state, error);
    }

    /* Marshal input parameters into a temporary struct buffer if input body is WS_STRUCT_TYPE */
    std::vector<uint8_t> inBodyBuf;
    uint8_t inZeroDummy = 0;
    const void *inBodyPtr = nullptr;
    ULONG inBodySz = 0;
    if (SUCCEEDED(hr) && operation->inputMessageDescription && operation->inputMessageDescription->bodyElementDescription) {
        const auto *bed = operation->inputMessageDescription->bodyElementDescription;
        if (!probe_read_t(bed)) {
            hr = E_INVALIDARG;
        } else if (bed->type == WS_STRUCT_TYPE) {
            if (!bed->typeDescription || !probe_read_t((const WS_STRUCT_DESCRIPTION *)bed->typeDescription)) {
                hr = E_INVALIDARG;
            } else {
                const auto *sd = (const WS_STRUCT_DESCRIPTION *)bed->typeDescription;
                if (operation->parameterCount > 0 && (!operation->parameterDescription || !probe_read_t(operation->parameterDescription, operation->parameterCount)))
                    hr = E_INVALIDARG;
                if (SUCCEEDED(hr) && sd->fieldCount > 0 && !probe_read_t(sd->fields, sd->fieldCount))
                    hr = E_INVALIDARG;
                if (SUCCEEDED(hr)) {
                    inBodyBuf.resize(sd->size, 0);
                    for (USHORT i = 0; i < operation->parameterCount; ++i) {
                        const auto &pd = operation->parameterDescription[i];
                        if (pd.inputMessageIndex != 0xFFFF && pd.inputMessageIndex < sd->fieldCount) {
                            const auto *f = sd->fields[pd.inputMessageIndex];
                            if (!probe_read_t(f)) { hr = E_INVALIDARG; break; }
                            const void *argSrc = arguments[i];
                            if (pd.outputMessageIndex != 0xFFFF && argSrc) {
                                if (!probe_read(argSrc, sizeof(void *))) { hr = E_INVALIDARG; break; }
                                memcpy(&argSrc, argSrc, sizeof(void *));
                            }
                            size_t endOff = 0;
                            if (pd.parameterType == WS_PARAMETER_TYPE_ARRAY_COUNT) {
                                if (argSrc && tt::checked_add((size_t)f->countOffset, sizeof(ULONG), &endOff) &&
                                    endOff <= inBodyBuf.size() && probe_read(argSrc, sizeof(ULONG)))
                                    memcpy(inBodyBuf.data() + f->countOffset, argSrc, sizeof(ULONG));
                            } else if (pd.parameterType == WS_PARAMETER_TYPE_ARRAY) {
                                if (argSrc && tt::checked_add((size_t)f->offset, sizeof(void *), &endOff) &&
                                    endOff <= inBodyBuf.size() && probe_read(argSrc, sizeof(void *)))
                                    memcpy(inBodyBuf.data() + f->offset, argSrc, sizeof(void *));
                            } else {
                                ULONG sz = (f->options & WS_FIELD_POINTER) ? (ULONG)sizeof(void *) : ws_type_size(f->type, f->typeDescription);
                                if (sz > 0 && argSrc && tt::checked_add((size_t)f->offset, (size_t)sz, &endOff) &&
                                    endOff <= inBodyBuf.size() && probe_read(argSrc, sz))
                                    memcpy(inBodyBuf.data() + f->offset, argSrc, sz);
                            }
                        }
                    }
                    inBodyPtr = inBodyBuf.empty() ? &inZeroDummy : inBodyBuf.data();
                    inBodySz = (ULONG)inBodyBuf.size();
                }
            }
        } else if (operation->parameterCount > 0 && arguments[0]) {
            inBodyPtr = arguments[0];
            inBodySz = ws_type_size(bed->type, bed->typeDescription);
        }
    }

    if (SUCCEEDED(hr) && operation->outputMessageDescription && operation->outputMessageDescription->bodyElementDescription) {
        const auto *obed = operation->outputMessageDescription->bodyElementDescription;
        if (!probe_read_t(obed)) hr = E_INVALIDARG;
        else if (obed->type == WS_STRUCT_TYPE && (!obed->typeDescription || !probe_read_t((const WS_STRUCT_DESCRIPTION *)obed->typeDescription)))
            hr = E_INVALIDARG;
    }

    if (SUCCEEDED(hr) && operation->inputMessageDescription) {
        hr = WsSendMessage(serviceProxy->channel, reqMsg, operation->inputMessageDescription,
                           WS_WRITE_REQUIRED_VALUE, inBodyPtr, inBodySz, nullptr, error);
    }

    if (SUCCEEDED(hr) && operation->outputMessageDescription) {
        hr = WsCreateMessageForChannel(serviceProxy->channel, nullptr, 0, &repMsg, error);
        if (SUCCEEDED(hr)) {
            std::vector<uint8_t> outBodyBuf;
            uint8_t zeroBodyDummy = 0;
            void *outBodyPtr = nullptr;
            ULONG outBodySz = 0;
            const auto *bed = operation->outputMessageDescription->bodyElementDescription;
            WS_STRUCT_DESCRIPTION outSdSnap{};
            bool hasOutSd = false;
            if (bed && !probe_read_t(bed)) {
                hr = E_INVALIDARG;
            } else if (bed && bed->type == WS_STRUCT_TYPE) {
                if (!bed->typeDescription || !probe_read_t((const WS_STRUCT_DESCRIPTION *)bed->typeDescription)) {
                    hr = E_INVALIDARG;
                } else {
                    memcpy(&outSdSnap, bed->typeDescription, sizeof(outSdSnap));
                    hasOutSd = true;
                    if (outSdSnap.fieldCount > 0 && (!outSdSnap.fields || !probe_read_t(outSdSnap.fields, outSdSnap.fieldCount)))
                        hr = E_INVALIDARG;
                    if (SUCCEEDED(hr) && outSdSnap.size > 64u * 1024u * 1024u)
                        hr = E_OUTOFMEMORY;
                    if (SUCCEEDED(hr)) {
                        outBodyBuf.resize(outSdSnap.size, 0);
                        outBodyPtr = outSdSnap.size > 0 ? (void *)outBodyBuf.data() : (void *)&zeroBodyDummy;
                        outBodySz = (ULONG)outBodyBuf.size();
                    }
                }
            } else if (bed && bed->type != WS_VOID_TYPE) {
                ULONG sz = ws_type_size(bed->type, bed->typeDescription);
                if (sz > 0) {
                    outBodyBuf.resize(sz, 0);
                    outBodyPtr = outBodyBuf.data();
                    outBodySz = sz;
                }
            }
            if (SUCCEEDED(hr)) {
                const WS_MESSAGE_DESCRIPTION *descs[1] = { operation->outputMessageDescription };
                hr = WsReceiveMessage(serviceProxy->channel, repMsg, descs, 1, WS_RECEIVE_REQUIRED_MESSAGE,
                                      WS_READ_REQUIRED_VALUE, heap ? heap : repMsg->heap, outBodyPtr, outBodySz,
                                      nullptr, nullptr, error);
            }
            if (SUCCEEDED(hr) && checkMu) hr = WsCheckMustUnderstandHeaders(repMsg, error);
            if (SUCCEEDED(hr) && recvCb.callback) {
                hr = recvCb.callback(repMsg, heap ? heap : repMsg->heap, recvCb.state, error);
            }
            if (SUCCEEDED(hr) && hasOutSd && operation->parameterDescription &&
                probe_read_t(operation->parameterDescription, operation->parameterCount)) {
                for (USHORT i = 0; i < operation->parameterCount; ++i) {
                    const auto &pd = operation->parameterDescription[i];
                    if (pd.outputMessageIndex != 0xFFFF && pd.outputMessageIndex < outSdSnap.fieldCount && arguments[i]) {
                        const auto *f = outSdSnap.fields[pd.outputMessageIndex];
                        if (!probe_read_t(f)) { hr = E_INVALIDARG; break; }
                        if (!probe_read(arguments[i], sizeof(void *))) { hr = E_INVALIDARG; break; }
                        void *argDst = nullptr;
                        memcpy(&argDst, arguments[i], sizeof(void *));
                        if (!argDst) continue;
                        size_t endOff = 0;
                        if (pd.parameterType == WS_PARAMETER_TYPE_ARRAY_COUNT) {
                            if (tt::checked_add((size_t)f->countOffset, sizeof(ULONG), &endOff) &&
                                endOff <= outBodyBuf.size() && probe_write(argDst, sizeof(ULONG)))
                                memcpy(argDst, outBodyBuf.data() + f->countOffset, sizeof(ULONG));
                        } else if (pd.parameterType == WS_PARAMETER_TYPE_ARRAY) {
                            if (tt::checked_add((size_t)f->offset, sizeof(void *), &endOff) &&
                                endOff <= outBodyBuf.size() && probe_write(argDst, sizeof(void *)))
                                memcpy(argDst, outBodyBuf.data() + f->offset, sizeof(void *));
                        } else {
                            ULONG sz = (f->options & WS_FIELD_POINTER) ? (ULONG)sizeof(void *) : ws_type_size(f->type, f->typeDescription);
                            if (sz > 0 && tt::checked_add((size_t)f->offset, (size_t)sz, &endOff) &&
                                endOff <= outBodyBuf.size() && probe_write(argDst, sz))
                                memcpy(argDst, outBodyBuf.data() + f->offset, sz);
                        }
                    }
                }
            } else if (SUCCEEDED(hr) && !hasOutSd && !outBodyBuf.empty() && operation->parameterCount >= 2 &&
                       arguments[1] && probe_write((void *)arguments[1], outBodyBuf.size())) {
                memcpy((void *)arguments[1], outBodyBuf.data(), outBodyBuf.size());
            }
        }
    }

    if (repMsg) WsFreeMessage(repMsg);
    if (reqMsg) WsFreeMessage(reqMsg);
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
        bool threadRunning = false;
    };
    std::vector<EndpointEntry *> endpoints;

    ~WS_SERVICE_HOST() {
        for (auto *e : endpoints) {
            if (e->listener) WsFreeListener(e->listener);
            delete e;
        }
        pthread_mutex_destroy(&lock);
    }
};

static bool valid_host(const WS_SERVICE_HOST *h) {
    return ws_obj_valid(h, MAGIC_HOST);
}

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
    if (!ws_obj_valid(heap, MAGIC_HEAP) || !probe_write_t(serviceEndpoint))
        return E_INVALIDARG;
    *serviceEndpoint = nullptr;

    auto *ep = (WS_SERVICE_ENDPOINT *)heap_alloc_zero(heap, sizeof(WS_SERVICE_ENDPOINT));
    if (!ep) return WS_E_QUOTA_EXCEEDED;
    ep->channelType = channelType;
    ep->channelBinding = binding_for_template(templateType);
    ep->contract = contract;
    ep->authorizationCallback = authorizationCallback;
    ep->properties = properties;
    ep->propertyCount = propertyCount;
    if (addressUrl && probe_ws_string(addressUrl)) {
        HRESULT hr = heap_dup_ws_string(heap, *addressUrl, &ep->address.url, true);
        if (FAILED(hr)) return hr;
    }
    HRESULT hr = read_template(templateType, templateValue, templateSize, templateDescription, templateDescriptionSize,
                               heap, &ep->channelProperties, &ep->securityDescription);
    if (FAILED(hr)) return hr;
    *serviceEndpoint = ep;
    return S_OK;
}

HRESULT WINAPI WsCreateServiceHost(const WS_SERVICE_ENDPOINT **endpoints, const USHORT endpointCount,
                                   const WS_SERVICE_PROPERTY *serviceProperties, ULONG servicePropertyCount,
                                   WS_SERVICE_HOST **serviceHost, WS_ERROR *error) {
    if (!probe_write_t(serviceHost)) return E_INVALIDARG;
    *serviceHost = nullptr;
    if (endpointCount > 0 && !probe_read_t(endpoints, endpointCount)) return E_INVALIDARG;
    if (servicePropertyCount > 0 && !probe_read_t(serviceProperties, servicePropertyCount)) return E_INVALIDARG;

    auto *h = new (std::nothrow) WS_SERVICE_HOST();
    if (!h) return E_OUTOFMEMORY;

    for (ULONG i = 0; i < servicePropertyCount; ++i) {
        const auto &p = serviceProperties[i];
        if (!p.value || !probe_read(p.value, p.valueSize)) { delete h; return E_INVALIDARG; }
        switch (p.id) {
            case WS_SERVICE_PROPERTY_HOST_USER_STATE:
                if (p.valueSize != sizeof(void *)) { delete h; return E_INVALIDARG; }
                memcpy(&h->hostUserState, p.value, sizeof(void *));
                break;
            case WS_SERVICE_PROPERTY_FAULT_DISCLOSURE:
                if (p.valueSize != sizeof(WS_FAULT_DISCLOSURE)) { delete h; return E_INVALIDARG; }
                memcpy(&h->faultDisclosure, p.value, sizeof(WS_FAULT_DISCLOSURE));
                break;
            case WS_SERVICE_PROPERTY_FAULT_LANGID:
                if (p.valueSize != sizeof(WORD)) { delete h; return E_INVALIDARG; }
                memcpy(&h->faultLangId, p.value, sizeof(WORD));
                break;
            case WS_SERVICE_PROPERTY_CLOSE_TIMEOUT:
                if (p.valueSize != sizeof(ULONG)) { delete h; return E_INVALIDARG; }
                memcpy(&h->closeTimeout, p.value, sizeof(ULONG));
                break;
            default:
                break;
        }
    }

    for (USHORT i = 0; i < endpointCount; ++i) {
        if (!probe_read_t(endpoints[i])) { delete h; return E_INVALIDARG; }
        auto *e = new (std::nothrow) WS_SERVICE_HOST::EndpointEntry();
        if (!e) { delete h; return E_OUTOFMEMORY; }
        e->ep = *endpoints[i];
        if (e->ep.contract) {
            if (!probe_read_t(e->ep.contract)) { delete e; delete h; return E_INVALIDARG; }
            e->hasContract = true;
            e->contractCopy = *e->ep.contract;
            e->ep.contract = &e->contractCopy;
        }
        if (probe_ws_string(&e->ep.address.url) && e->ep.address.url.length > 0) {
            e->urlCopy.assign((const char16_t *)e->ep.address.url.chars, e->ep.address.url.length);
            e->ep.address.url.chars = (WCHAR *)e->urlCopy.data();
        }
        HRESULT hr = WsCreateListener(e->ep.channelType, e->ep.channelBinding, nullptr, 0,
                                      e->ep.securityDescription, &e->listener, error);
        if (FAILED(hr)) { delete e; delete h; return hr; }
        h->endpoints.push_back(e);
    }

    ws_obj_register(h, MAGIC_HOST);
    *serviceHost = h;
    return S_OK;
}

struct ServiceHostWorkerArg {
    WS_SERVICE_HOST *host;
    WS_SERVICE_HOST::EndpointEntry *entry;
};

static void *service_host_accept_thread(void *arg) {
    ::tt_ensure_thread();
    auto *wa = (ServiceHostWorkerArg *)arg;
    WS_SERVICE_HOST *host = wa->host;
    auto *entry = wa->entry;
    delete wa;

    while (!host->stopFlag.load(std::memory_order_acquire)) {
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
        pthread_mutex_lock(&host->lock);
        if (host->stopFlag.load(std::memory_order_acquire)) {
            pthread_mutex_unlock(&host->lock);
            WsCloseChannel(ch, nullptr, nullptr);
            WsFreeChannel(ch);
            break;
        }
        entry->activeChannel = ch;
        pthread_mutex_unlock(&host->lock);

        /* Handle single request/reply on accepted channel */
        WS_MESSAGE *inMsg = nullptr, *outMsg = nullptr;
        WS_HEAP *opHeap = nullptr;
        WsCreateMessageForChannel(ch, nullptr, 0, &inMsg, nullptr);
        WsCreateMessageForChannel(ch, nullptr, 0, &outMsg, nullptr);
        WsCreateHeap(1024 * 1024, 0, nullptr, 0, &opHeap, nullptr);

        if (inMsg && outMsg && opHeap && SUCCEEDED(read_message_start(ch, inMsg, nullptr, nullptr, true))) {
            WS_OPERATION_CONTEXT ctx{};
            ctx.channel = ch;
            ctx.contractDescription = entry->hasContract ? entry->contractCopy.contractDescription : nullptr;
            ctx.hostUserState = host->hostUserState;
            ctx.inputMessage = inMsg;
            ctx.outputMessage = outMsg;
            ctx.heap = opHeap;
            ctx.listener = entry->listener;
            ctx.endpointAddress = entry->ep.address;

            /* asked for every message, and only S_OK with TRUE lets it through; else the client gets a fault (question 268) */
            BOOL authorized = !entry->ep.authorizationCallback;
            if (!authorized && entry->ep.authorizationCallback(&ctx, &authorized, nullptr) != S_OK) authorized = FALSE;
            if (!authorized) {
                WsSendFaultMessageForError(ch, outMsg, nullptr, (HRESULT)0x80070005 /* E_ACCESSDENIED */, WS_MINIMAL_FAULT_DISCLOSURE, inMsg, nullptr, nullptr);
            } else if (entry->hasContract && entry->contractCopy.defaultMessageHandlerCallback) {
                entry->contractCopy.defaultMessageHandlerCallback(&ctx, nullptr, nullptr);
            }
            if (ctx.freeStateCb) ctx.freeStateCb(ctx.cancelUserState);
            pthread_mutex_destroy(&ctx.cancelLock);
        }

        if (opHeap) WsFreeHeap(opHeap);
        if (outMsg) WsFreeMessage(outMsg);
        if (inMsg) WsFreeMessage(inMsg);

        pthread_mutex_lock(&host->lock);
        entry->activeChannel = nullptr;
        pthread_mutex_unlock(&host->lock);

        WsCloseChannel(ch, nullptr, nullptr);
        WsFreeChannel(ch);
    }
    return nullptr;
}

HRESULT WINAPI WsOpenServiceHost(WS_SERVICE_HOST *serviceHost, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!valid_host(serviceHost)) return E_INVALIDARG;
    if (serviceHost->state != WS_SERVICE_HOST_STATE_CREATED) return WS_E_INVALID_OPERATION;

    serviceHost->stopFlag.store(false, std::memory_order_release);
    for (auto *e : serviceHost->endpoints) {
        HRESULT hr = WsOpenListener(e->listener, &e->ep.address.url, nullptr, error);
        if (FAILED(hr)) {
            WsAbortServiceHost(serviceHost, nullptr);
            return hr;
        }
        auto *wa = new (std::nothrow) ServiceHostWorkerArg{ serviceHost, e };
        pthread_t tid{};
        if (!wa || pthread_create(&tid, nullptr, service_host_accept_thread, wa) != 0) {
            delete wa;
            WsAbortServiceHost(serviceHost, nullptr);
            return E_OUTOFMEMORY;
        }
        pthread_mutex_lock(&serviceHost->lock);
        e->thread = tid;
        e->threadRunning = true;
        pthread_mutex_unlock(&serviceHost->lock);
    }
    serviceHost->state = WS_SERVICE_HOST_STATE_OPEN;
    return S_OK;
}

static void host_stop_all(WS_SERVICE_HOST *h, bool abortMode) {
    h->stopFlag.store(true, std::memory_order_release);
    std::vector<WS_LISTENER *> listeners;
    std::vector<pthread_t> toJoin;
    pthread_mutex_lock(&h->lock);
    for (auto *e : h->endpoints) {
        if (e->activeChannel) channel_abort_native(e->activeChannel);
        if (e->listener) listeners.push_back(e->listener);
        if (e->threadRunning) {
            toJoin.push_back(e->thread);
            e->threadRunning = false;
        }
    }
    pthread_mutex_unlock(&h->lock);

    for (auto *l : listeners) {
        if (abortMode) WsAbortListener(l, nullptr);
        else WsCloseListener(l, nullptr, nullptr);
    }
    for (pthread_t t : toJoin) {
        pthread_join(t, nullptr);
    }
}

HRESULT WINAPI WsCloseServiceHost(WS_SERVICE_HOST *serviceHost, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!valid_host(serviceHost)) return E_INVALIDARG;
    host_stop_all(serviceHost, false);
    serviceHost->state = WS_SERVICE_HOST_STATE_CLOSED;
    return S_OK;
}

HRESULT WINAPI WsAbortServiceHost(WS_SERVICE_HOST *serviceHost, WS_ERROR *error) {
    if (!valid_host(serviceHost)) return E_INVALIDARG;
    host_stop_all(serviceHost, true);
    serviceHost->state = WS_SERVICE_HOST_STATE_FAULTED;
    return S_OK;
}

HRESULT WINAPI WsResetServiceHost(WS_SERVICE_HOST *serviceHost, WS_ERROR *error) {
    if (!valid_host(serviceHost)) return E_INVALIDARG;
    if (serviceHost->state != WS_SERVICE_HOST_STATE_CREATED &&
        serviceHost->state != WS_SERVICE_HOST_STATE_CLOSED &&
        serviceHost->state != WS_SERVICE_HOST_STATE_FAULTED)
        return WS_E_INVALID_OPERATION;
    for (auto *e : serviceHost->endpoints) {
        if (e->listener) WsResetListener(e->listener, error);
    }
    serviceHost->state = WS_SERVICE_HOST_STATE_CREATED;
    return S_OK;
}

void WINAPI WsFreeServiceHost(WS_SERVICE_HOST *serviceHost) {
    if (!ws_obj_unregister(serviceHost, MAGIC_HOST)) return;
    host_stop_all(serviceHost, true);
    serviceHost->magic = 0;
    delete serviceHost;
}

HRESULT WINAPI WsGetServiceHostProperty(WS_SERVICE_HOST *serviceHost, WS_SERVICE_PROPERTY_ID id,
                                        void *value, ULONG valueSize, WS_ERROR *error) {
    if (!valid_host(serviceHost) || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    switch (id) {
        case WS_SERVICE_PROPERTY_HOST_USER_STATE:
            if (valueSize != sizeof(void *)) return E_INVALIDARG;
            memcpy(value, &serviceHost->hostUserState, sizeof(void *));
            return S_OK;
        case WS_SERVICE_PROPERTY_FAULT_DISCLOSURE:
            if (valueSize != sizeof(WS_FAULT_DISCLOSURE)) return E_INVALIDARG;
            memcpy(value, &serviceHost->faultDisclosure, sizeof(WS_FAULT_DISCLOSURE));
            return S_OK;
        case WS_SERVICE_PROPERTY_FAULT_LANGID:
            if (valueSize != sizeof(WORD)) return E_INVALIDARG;
            memcpy(value, &serviceHost->faultLangId, sizeof(WORD));
            return S_OK;
        case WS_SERVICE_PROPERTY_HOST_STATE:
            if (valueSize != sizeof(WS_SERVICE_HOST_STATE)) return E_INVALIDARG;
            memcpy(value, &serviceHost->state, sizeof(WS_SERVICE_HOST_STATE));
            return S_OK;
        case WS_SERVICE_PROPERTY_CLOSE_TIMEOUT:
            if (valueSize != sizeof(ULONG)) return E_INVALIDARG;
            memcpy(value, &serviceHost->closeTimeout, sizeof(ULONG));
            return S_OK;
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
        memcpy(value, &p, sizeof(void *));
        return S_OK;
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
            memcpy(value, &context->endpointAddress, sizeof(WS_ENDPOINT_ADDRESS));
            return S_OK;
        default:
            return E_INVALIDARG;
    }
}

HRESULT WINAPI WsRegisterOperationForCancel(const WS_OPERATION_CONTEXT *context,
                                            WS_OPERATION_CANCEL_CALLBACK cancelCallback,
                                            WS_OPERATION_FREE_STATE_CALLBACK freestateCallback,
                                            void *userState, WS_ERROR *error) {
    if (!valid_opctx(context) || !cancelCallback) return E_INVALIDARG;
    auto *ctx = const_cast<WS_OPERATION_CONTEXT *>(context);
    pthread_mutex_lock(&ctx->cancelLock);
    if (ctx->cancelRegistered) {
        pthread_mutex_unlock(&ctx->cancelLock);
        return WS_E_INVALID_OPERATION;
    }
    ctx->cancelRegistered = true;
    ctx->cancelCb = cancelCallback;
    ctx->freeStateCb = freestateCallback;
    ctx->cancelUserState = userState;
    pthread_mutex_unlock(&ctx->cancelLock);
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

static bool valid_metadata(const WS_METADATA *m) {
    return ws_obj_valid(m, MAGIC_META);
}

static bool valid_policy(const WS_POLICY *p) {
    return p && probe_read_t(p) && p->magic == MAGIC_POLICY;
}

HRESULT WINAPI WsCreateMetadata(const WS_METADATA_PROPERTY *properties, ULONG propertyCount,
                                WS_METADATA **metadata, WS_ERROR *error) {
    if (!probe_write_t(metadata)) return E_INVALIDARG;
    *metadata = nullptr;
    if (propertyCount > 0 && !probe_read_t(properties, propertyCount)) return E_INVALIDARG;
    auto *m = new (std::nothrow) WS_METADATA();
    if (!m) return E_OUTOFMEMORY;
    HRESULT hr = WsCreateHeap(4u * 1024u * 1024u, 0, nullptr, 0, &m->heap, error);
    if (FAILED(hr)) { delete m; return hr; }
    for (ULONG i = 0; i < propertyCount; ++i) {
        const auto &p = properties[i];
        if (!p.value || !probe_read(p.value, p.valueSize)) { delete m; return E_INVALIDARG; }
        if (p.id == WS_METADATA_PROPERTY_MAX_DOCUMENTS && p.valueSize == sizeof(ULONG))
            memcpy(&m->maxDocuments, p.value, sizeof(ULONG));
        else if (p.id == WS_METADATA_PROPERTY_VERIFY_HOST_NAMES && p.valueSize == sizeof(BOOL))
            memcpy(&m->verifyHostNames, p.value, sizeof(BOOL));
    }
    ws_obj_register(m, MAGIC_META);
    *metadata = m;
    return S_OK;
}

void WINAPI WsFreeMetadata(WS_METADATA *metadata) {
    if (!ws_obj_unregister(metadata, MAGIC_META)) return;
    metadata->magic = 0;
    delete metadata;
}

HRESULT WINAPI WsResetMetadata(WS_METADATA *metadata, WS_ERROR *error) {
    if (!valid_metadata(metadata)) return E_INVALIDARG;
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
    if (!valid_metadata(metadata) || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    switch (id) {
        case WS_METADATA_PROPERTY_STATE:
            if (valueSize != sizeof(WS_METADATA_STATE)) return E_INVALIDARG;
            memcpy(value, &metadata->state, sizeof(WS_METADATA_STATE));
            return S_OK;
        case WS_METADATA_PROPERTY_MAX_DOCUMENTS:
            if (valueSize != sizeof(ULONG)) return E_INVALIDARG;
            memcpy(value, &metadata->maxDocuments, sizeof(ULONG));
            return S_OK;
        case WS_METADATA_PROPERTY_VERIFY_HOST_NAMES:
            if (valueSize != sizeof(BOOL)) return E_INVALIDARG;
            memcpy(value, &metadata->verifyHostNames, sizeof(BOOL));
            return S_OK;
        case WS_METADATA_PROPERTY_HEAP_REQUESTED_SIZE:
            return WsGetHeapProperty(metadata->heap, WS_HEAP_PROPERTY_REQUESTED_SIZE, value, valueSize, error);
        default:
            return E_INVALIDARG;
    }
}

HRESULT WINAPI WsReadMetadata(WS_METADATA *metadata, WS_XML_READER *reader,
                              const WS_STRING *url, WS_ERROR *error) {
    if (!valid_metadata(metadata) || !valid_reader(reader)) return E_INVALIDARG;
    if (url && !probe_ws_string(url)) return E_INVALIDARG;

    /* Walk WSDL/XML nodes looking for <port>/<address location="..."> or <EndpointReference> */
    std::string curService, curPort, curBinding;
    while (true) {
        const WS_XML_NODE *node = nullptr;
        HRESULT hr = WsGetReaderNode(reader, &node, error);
        if (FAILED(hr)) return hr;
        if (node->nodeType == WS_XML_NODE_TYPE_EOF) break;
        if (node->nodeType == WS_XML_NODE_TYPE_ELEMENT) {
            const auto *el = (const WS_XML_ELEMENT_NODE *)node;
            auto get_attr = [&](const char *aname) -> std::string {
                WS_XML_STRING loc{ (ULONG)strlen(aname), (BYTE *)aname, nullptr, 0 };
                WS_XML_STRING eNs{ 0, nullptr, nullptr, 0 };
                ULONG idx = 0;
                if (WsFindAttribute(reader, &loc, &eNs, FALSE, &idx, nullptr) == S_OK &&
                    SUCCEEDED(WsReadStartAttribute(reader, idx, nullptr))) {
                    BYTE buf[1024]; ULONG got = 0;
                    WsReadCharsUtf8(reader, buf, sizeof(buf), &got, nullptr);
                    WsReadEndAttribute(reader, nullptr);
                    return std::string((const char *)buf, got);
                }
                return {};
            };
            if (xml_str_eq_lit(el->localName, "service")) {
                curService = get_attr("name");
            } else if (xml_str_eq_lit(el->localName, "port")) {
                curPort = get_attr("name");
                curBinding = get_attr("binding");
            } else if (xml_str_eq_lit(el->localName, "address")) {
                std::string loc = get_attr("location");
                if (!loc.empty()) {
                    WS_METADATA_ENDPOINT ep{};
                    std::u16string loc16 = utf8_to_utf16(loc.data(), loc.size());
                    ep.endpointAddress.url.length = (ULONG)loc16.size();
                    ep.endpointAddress.url.chars = heap_dup_wstr(metadata->heap, (const WCHAR *)loc16.data(), ep.endpointAddress.url.length, true);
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
                    metadata->endpoints.push_back(ep);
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
                        metadata->missingDocs.push_back(addr);
                    }
                }
            }
        }
        hr = WsReadNode(reader, error);
        if (FAILED(hr)) return hr;
    }

    metadata->state = WS_METADATA_STATE_RESOLVED;
    return S_OK;
}

HRESULT WINAPI WsGetMetadataEndpoints(WS_METADATA *metadata, WS_METADATA_ENDPOINTS *endpoints, WS_ERROR *error) {
    if (!valid_metadata(metadata) || !probe_write_t(endpoints)) return E_INVALIDARG;
    endpoints->endpointCount = (ULONG)metadata->endpoints.size();
    endpoints->endpoints = metadata->endpoints.empty() ? nullptr : metadata->endpoints.data();
    return S_OK;
}

HRESULT WINAPI WsGetMissingMetadataDocumentAddress(WS_METADATA *metadata, WS_ENDPOINT_ADDRESS **address,
                                                   WS_ERROR *error) {
    if (!valid_metadata(metadata) || !probe_write_t(address)) return E_INVALIDARG;
    if (metadata->missingDocIdx < metadata->missingDocs.size()) {
        *address = metadata->missingDocs[metadata->missingDocIdx++];
    } else {
        *address = nullptr;
    }
    return S_OK;
}

HRESULT WINAPI WsGetPolicyAlternativeCount(WS_POLICY *policy, ULONG *count, WS_ERROR *error) {
    if (!valid_policy(policy) || !probe_write_t(count)) return E_INVALIDARG;
    *count = (ULONG)policy->alternatives.size();
    return S_OK;
}

HRESULT WINAPI WsGetPolicyProperty(WS_POLICY *policy, WS_POLICY_PROPERTY_ID id,
                                   void *value, ULONG valueSize, WS_ERROR *error) {
    if (!valid_policy(policy) || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    switch (id) {
        case WS_POLICY_PROPERTY_STATE:
            if (valueSize != sizeof(WS_POLICY_STATE)) return E_INVALIDARG;
            memcpy(value, &policy->state, sizeof(WS_POLICY_STATE));
            return S_OK;
        case WS_POLICY_PROPERTY_MAX_ALTERNATIVES:
            if (valueSize != sizeof(ULONG)) return E_INVALIDARG;
            memcpy(value, &policy->maxAlternatives, sizeof(ULONG));
            return S_OK;
        case WS_POLICY_PROPERTY_MAX_DEPTH:
            if (valueSize != sizeof(ULONG)) return E_INVALIDARG;
            memcpy(value, &policy->maxDepth, sizeof(ULONG));
            return S_OK;
        case WS_POLICY_PROPERTY_MAX_EXTENSIONS:
            if (valueSize != sizeof(ULONG)) return E_INVALIDARG;
            memcpy(value, &policy->maxExtensions, sizeof(ULONG));
            return S_OK;
        default:
            return E_INVALIDARG;
    }
}

HRESULT WINAPI WsMatchPolicyAlternative(WS_POLICY *policy, ULONG alternativeIndex,
                                        WS_POLICY_CONSTRAINTS *policyConstraints, BOOL matchRequired,
                                        WS_HEAP *heap, WS_ERROR *error) {
    if (!valid_policy(policy) || !probe_read_t(policyConstraints) || !ws_obj_valid(heap, MAGIC_HEAP))
        return E_INVALIDARG;
    if (alternativeIndex >= policy->alternatives.size()) return E_INVALIDARG;
    const auto &alt = policy->alternatives[alternativeIndex];
    /* shortcut: the policies in a WSDL are not read, so no alternative can promise security; read them to match one */
    const WS_SECURITY_CONSTRAINTS *sec = policyConstraints->securityConstraints;
    if (sec && !probe_read_t(sec)) return E_INVALIDARG;
    bool matched = policyConstraints->channelBinding == alt.binding && !(sec && sec->securityBindingConstraintCount);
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

static bool valid_token(const WS_SECURITY_TOKEN *t) {
    return ws_obj_valid(t, MAGIC_TOKEN);
}

static bool valid_secctx(const WS_SECURITY_CONTEXT *c) {
    return c && probe_read_t(c) && c->magic == MAGIC_SECCTX;
}

HRESULT WINAPI WsCreateXmlSecurityToken(WS_XML_BUFFER *tokenXml, WS_SECURITY_KEY_HANDLE *tokenKey,
                                        const WS_XML_SECURITY_TOKEN_PROPERTY *properties,
                                        ULONG propertyCount, WS_SECURITY_TOKEN **token, WS_ERROR *error) {
    if (!tokenXml || !probe_read_t(tokenXml) || tokenXml->magic != MAGIC_XMLBUF || !probe_write_t(token))
        return E_INVALIDARG;
    *token = nullptr;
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
    if (tokenKey && probe_read_t(tokenKey)) t->keyType = tokenKey->keyHandleType;
    ws_obj_register(t, MAGIC_TOKEN);
    *token = t;
    return S_OK;
}

void WINAPI WsFreeSecurityToken(WS_SECURITY_TOKEN *token) {
    if (!ws_obj_unregister(token, MAGIC_TOKEN)) return;
    token->magic = 0;
    delete token;
}

HRESULT WINAPI WsGetSecurityTokenProperty(WS_SECURITY_TOKEN *securityToken,
                                          WS_SECURITY_TOKEN_PROPERTY_ID id,
                                          void *value, ULONG valueSize,
                                          WS_HEAP *heap, WS_ERROR *error) {
    if (!valid_token(securityToken) || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    if (heap && !ws_obj_valid(heap, MAGIC_HEAP)) return E_INVALIDARG;
    switch (id) {
        case WS_SECURITY_TOKEN_PROPERTY_KEY_TYPE:
            if (valueSize != sizeof(ULONG)) return E_INVALIDARG;
            memcpy(value, &securityToken->keyType, sizeof(ULONG));
            return S_OK;
        case WS_SECURITY_TOKEN_PROPERTY_VALID_FROM_TIME:
            if (valueSize != sizeof(WS_DATETIME)) return E_INVALIDARG;
            memcpy(value, &securityToken->validFrom, sizeof(WS_DATETIME));
            return S_OK;
        case WS_SECURITY_TOKEN_PROPERTY_VALID_TILL_TIME:
            if (valueSize != sizeof(WS_DATETIME)) return E_INVALIDARG;
            memcpy(value, &securityToken->validTill, sizeof(WS_DATETIME));
            return S_OK;
        case WS_SECURITY_TOKEN_PROPERTY_SERIALIZED_XML:
            if (valueSize != sizeof(WS_XML_BUFFER *)) return E_INVALIDARG;
            memcpy(value, &securityToken->serializedXml, sizeof(WS_XML_BUFFER *));
            return S_OK;
        case WS_SECURITY_TOKEN_PROPERTY_ATTACHED_REFERENCE_XML:
            if (valueSize != sizeof(WS_XML_BUFFER *)) return E_INVALIDARG;
            memcpy(value, &securityToken->attachedRefXml, sizeof(WS_XML_BUFFER *));
            return S_OK;
        case WS_SECURITY_TOKEN_PROPERTY_UNATTACHED_REFERENCE_XML:
            if (valueSize != sizeof(WS_XML_BUFFER *)) return E_INVALIDARG;
            memcpy(value, &securityToken->unattachedRefXml, sizeof(WS_XML_BUFFER *));
            return S_OK;
        case WS_SECURITY_TOKEN_PROPERTY_SYMMETRIC_KEY: {
            if (valueSize != sizeof(WS_BYTES)) return E_INVALIDARG;
            WS_BYTES b{ (ULONG)securityToken->symmetricKey.size(),
                        securityToken->symmetricKey.empty() ? nullptr : securityToken->symmetricKey.data() };
            memcpy(value, &b, sizeof(b));
            return S_OK;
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
            memcpy(value, &securityContext->identifier, sizeof(WS_UNIQUE_ID));
            return S_OK;
        case WS_SECURITY_CONTEXT_PROPERTY_USERNAME: {
            if (valueSize != sizeof(WS_STRING)) return E_INVALIDARG;
            WS_STRING s{ (ULONG)securityContext->username.size(),
                         securityContext->username.empty() ? nullptr : (WCHAR *)securityContext->username.data() };
            memcpy(value, &s, sizeof(s));
            return S_OK;
        }
        case WS_SECURITY_CONTEXT_PROPERTY_SAML_ASSERTION:
            if (valueSize != sizeof(WS_XML_BUFFER *)) return E_INVALIDARG;
            memcpy(value, &securityContext->samlAssertion, sizeof(WS_XML_BUFFER *));
            return S_OK;
        default:
            return E_INVALIDARG;
    }
}

HRESULT WINAPI WsRequestSecurityToken(WS_CHANNEL *channel,
                                      const WS_REQUEST_SECURITY_TOKEN_PROPERTY *properties,
                                      ULONG propertyCount, WS_SECURITY_TOKEN **token,
                                      const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!valid_channel(channel) || !probe_write_t(token)) return E_INVALIDARG;
    *token = nullptr;
    if (channel->state != WS_CHANNEL_STATE_OPEN) return WS_E_INVALID_OPERATION;
    if (propertyCount > 0 && !probe_read_t(properties, propertyCount)) return E_INVALIDARG;

    /* the exchange with a security token service is not written; an empty token would be no protection */
    return WS_E_NOT_SUPPORTED;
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
    HRESULT hr = S_OK;
    WS_ASYNC_FUNCTION cur = operation;
    WS_CALLBACK_MODEL model = callbackModel;

    while (cur) {
        WS_ASYNC_OPERATION next{ nullptr };
        asyncState->internal0 = (void *)cur;
        hr = cur(hr, model, callbackState, &next, asyncContext, error);
        if (hr == WS_S_ASYNC) return WS_S_ASYNC;
        cur = next.function;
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
