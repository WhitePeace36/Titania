/*
 * webservices.cpp: Core WWSAPI runtime (heap, error/fault, DateTime/FileTime,
 * URL encode/decode/combine, XML string/NCName/whitespace helpers, and the
 * MC-NBFX 488-entry static binary XML dictionary).
 */
#include "webservices_internal.h"
#include "util/ascii.h"
#include "util/box_vec.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/url_pct.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <limits>
#include <string_view>

namespace ws {

/* =========================================================================
 * UTF-8 / UTF-16 & XML String Helpers
 * ========================================================================= */

std::string utf16_to_utf8(const WCHAR *src, size_t len) {
    return tt_u16_to_utf8(src, len);
}

std::u16string utf8_to_utf16(const char *src, size_t len) {
    return tt_utf8_to_u16(src, len);
}

bool xml_str_eq(const WS_XML_STRING *a, const WS_XML_STRING *b) {
    ULONG alen = a ? a->length : 0;
    ULONG blen = b ? b->length : 0;
    if (alen != blen) return false;
    if (alen == 0) return true;
    if (!a->bytes || !b->bytes) return false;
    return memcmp(a->bytes, b->bytes, alen) == 0;
}

bool xml_str_eq_lit(const WS_XML_STRING *a, const char *lit) {
    size_t llen = lit ? strlen(lit) : 0;
    ULONG alen = a ? a->length : 0;
    if (alen != llen) return false;
    if (alen == 0) return true;
    return a->bytes && memcmp(a->bytes, lit, llen) == 0;
}

WS_XML_STRING make_xml_string_view(const std::string &s) {
    WS_XML_STRING r{};
    r.length = (ULONG)s.size();
    r.bytes = s.empty() ? nullptr : (BYTE *)s.data();
    r.dictionary = nullptr;
    r.id = 0;
    return r;
}

void invoke_async_callback(const WS_ASYNC_CONTEXT *ctx, HRESULT hr, WS_CALLBACK_MODEL model) {
    if (!ctx) return;
    WS_ASYNC_CONTEXT copy{};
    if (!ws_take(ctx, &copy)) return;
    if (copy.callback && tt_code_callable((const void *)copy.callback)) {
        tt::AppCall app;
        copy.callback(hr, model, copy.callbackState);
    }
}

/* =========================================================================
 * Built-in MC-NBFX Static Dictionary (488 standard wire protocol strings)
 * ========================================================================= */

static const char *const kStaticDictEntries[488] = {
    "mustUnderstand", "Envelope", "http://www.w3.org/2003/05/soap-envelope", "http://www.w3.org/2005/08/addressing",
    "Header", "Action", "To", "Body",
    "Algorithm", "RelatesTo", "http://www.w3.org/2005/08/addressing/anonymous", "URI",
    "Reference", "MessageID", "Id", "Identifier",
    "http://schemas.xmlsoap.org/ws/2005/02/rm", "Transforms", "Transform", "DigestMethod",
    "DigestValue", "Address", "ReplyTo", "SequenceAcknowledgement",
    "AcknowledgementRange", "Upper", "Lower", "BufferRemaining",
    "http://schemas.microsoft.com/ws/2006/05/rm", "http://schemas.xmlsoap.org/ws/2005/02/rm/SequenceAcknowledgement", "SecurityTokenReference", "Sequence",
    "MessageNumber", "http://www.w3.org/2000/09/xmldsig#", "http://www.w3.org/2000/09/xmldsig#enveloped-signature", "KeyInfo",
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd", "http://www.w3.org/2001/04/xmlenc#", "http://schemas.xmlsoap.org/ws/2005/02/sc", "DerivedKeyToken",
    "Nonce", "Signature", "SignedInfo", "CanonicalizationMethod",
    "SignatureMethod", "SignatureValue", "DataReference", "EncryptedData",
    "EncryptionMethod", "CipherData", "CipherValue", "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd",
    "Security", "Timestamp", "Created", "Expires",
    "Length", "ReferenceList", "ValueType", "Type",
    "EncryptedHeader", "http://docs.oasis-open.org/wss/oasis-wss-wssecurity-secext-1.1.xsd", "RequestSecurityTokenResponseCollection", "http://schemas.xmlsoap.org/ws/2005/02/trust",
    "http://schemas.xmlsoap.org/ws/2005/02/trust#BinarySecret", "http://schemas.microsoft.com/ws/2006/02/transactions", "s", "Fault",
    "MustUnderstand", "role", "relay", "Code",
    "Reason", "Text", "Node", "Role",
    "Detail", "Value", "Subcode", "NotUnderstood",
    "qname", "", "From", "FaultTo",
    "EndpointReference", "PortType", "ServiceName", "PortName",
    "ReferenceProperties", "RelationshipType", "Reply", "a",
    "http://schemas.xmlsoap.org/ws/2006/02/addressingidentity", "Identity", "Spn", "Upn",
    "Rsa", "Dns", "X509v3Certificate", "http://www.w3.org/2005/08/addressing/fault",
    "ReferenceParameters", "IsReferenceParameter", "http://www.w3.org/2005/08/addressing/reply", "http://www.w3.org/2005/08/addressing/none",
    "Metadata", "http://schemas.xmlsoap.org/ws/2004/08/addressing", "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous", "http://schemas.xmlsoap.org/ws/2004/08/addressing/fault",
    "http://schemas.xmlsoap.org/ws/2004/06/addressingex", "RedirectTo", "Via", "http://www.w3.org/2001/10/xml-exc-c14n#",
    "PrefixList", "InclusiveNamespaces", "ec", "SecurityContextToken",
    "Generation", "Label", "Offset", "Properties",
    "Cookie", "wsc", "http://schemas.xmlsoap.org/ws/2004/04/sc", "http://schemas.xmlsoap.org/ws/2004/04/security/sc/dk",
    "http://schemas.xmlsoap.org/ws/2004/04/security/sc/sct", "http://schemas.xmlsoap.org/ws/2004/04/security/trust/RST/SCT", "http://schemas.xmlsoap.org/ws/2004/04/security/trust/RSTR/SCT", "RenewNeeded",
    "BadContextToken", "c", "http://schemas.xmlsoap.org/ws/2005/02/sc/dk", "http://schemas.xmlsoap.org/ws/2005/02/sc/sct",
    "http://schemas.xmlsoap.org/ws/2005/02/trust/RST/SCT", "http://schemas.xmlsoap.org/ws/2005/02/trust/RSTR/SCT", "http://schemas.xmlsoap.org/ws/2005/02/trust/RST/SCT/Renew", "http://schemas.xmlsoap.org/ws/2005/02/trust/RSTR/SCT/Renew",
    "http://schemas.xmlsoap.org/ws/2005/02/trust/RST/SCT/Cancel", "http://schemas.xmlsoap.org/ws/2005/02/trust/RSTR/SCT/Cancel", "http://www.w3.org/2001/04/xmlenc#aes128-cbc", "http://www.w3.org/2001/04/xmlenc#kw-aes128",
    "http://www.w3.org/2001/04/xmlenc#aes192-cbc", "http://www.w3.org/2001/04/xmlenc#kw-aes192", "http://www.w3.org/2001/04/xmlenc#aes256-cbc", "http://www.w3.org/2001/04/xmlenc#kw-aes256",
    "http://www.w3.org/2001/04/xmlenc#des-cbc", "http://www.w3.org/2000/09/xmldsig#dsa-sha1", "http://www.w3.org/2001/10/xml-exc-c14n#WithComments", "http://www.w3.org/2000/09/xmldsig#hmac-sha1",
    "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256", "http://schemas.xmlsoap.org/ws/2005/02/sc/dk/p_sha1", "http://www.w3.org/2001/04/xmlenc#ripemd160", "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
    "http://www.w3.org/2000/09/xmldsig#rsa-sha1", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", "http://www.w3.org/2001/04/xmlenc#rsa-1_5", "http://www.w3.org/2000/09/xmldsig#sha1",
    "http://www.w3.org/2001/04/xmlenc#sha256", "http://www.w3.org/2001/04/xmlenc#sha512", "http://www.w3.org/2001/04/xmlenc#tripledes-cbc", "http://www.w3.org/2001/04/xmlenc#kw-tripledes",
    "http://schemas.xmlsoap.org/ws/2005/02/trust/tlsnego#TLS_Wrap", "http://schemas.xmlsoap.org/ws/2005/02/trust/spnego#GSS_Wrap", "http://schemas.microsoft.com/ws/2006/05/security", "dnse",
    "o", "Password", "PasswordText", "Username",
    "UsernameToken", "BinarySecurityToken", "EncodingType", "KeyIdentifier",
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary", "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#HexBinary", "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Text", "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509SubjectKeyIdentifier",
    "http://docs.oasis-open.org/wss/oasis-wss-kerberos-token-profile-1.1#GSS_Kerberosv5_AP_REQ", "http://docs.oasis-open.org/wss/oasis-wss-kerberos-token-profile-1.1#GSS_Kerberosv5_AP_REQ1510", "http://docs.oasis-open.org/wss/oasis-wss-saml-token-profile-1.0#SAMLAssertionID", "Assertion",
    "urn:oasis:names:tc:SAML:1.0:assertion", "http://docs.oasis-open.org/wss/oasis-wss-rel-token-profile-1.0.pdf#license", "FailedAuthentication", "InvalidSecurityToken",
    "InvalidSecurity", "k", "SignatureConfirmation", "TokenType",
    "http://docs.oasis-open.org/wss/oasis-wss-soap-message-security-1.1#ThumbprintSHA1", "http://docs.oasis-open.org/wss/oasis-wss-soap-message-security-1.1#EncryptedKey", "http://docs.oasis-open.org/wss/oasis-wss-soap-message-security-1.1#EncryptedKeySHA1", "http://docs.oasis-open.org/wss/oasis-wss-saml-token-profile-1.1#SAMLV1.1",
    "http://docs.oasis-open.org/wss/oasis-wss-saml-token-profile-1.1#SAMLV2.0", "http://docs.oasis-open.org/wss/oasis-wss-saml-token-profile-1.1#SAMLID", "AUTH-HASH", "RequestSecurityTokenResponse",
    "KeySize", "RequestedTokenReference", "AppliesTo", "Authenticator",
    "CombinedHash", "BinaryExchange", "Lifetime", "RequestedSecurityToken",
    "Entropy", "RequestedProofToken", "ComputedKey", "RequestSecurityToken",
    "RequestType", "Context", "BinarySecret", "http://schemas.xmlsoap.org/ws/2005/02/trust/spnego",
    "http://schemas.xmlsoap.org/ws/2005/02/trust/tlsnego", "wst", "http://schemas.xmlsoap.org/ws/2004/04/trust", "http://schemas.xmlsoap.org/ws/2004/04/security/trust/RST/Issue",
    "http://schemas.xmlsoap.org/ws/2004/04/security/trust/RSTR/Issue", "http://schemas.xmlsoap.org/ws/2004/04/security/trust/Issue", "http://schemas.xmlsoap.org/ws/2004/04/security/trust/CK/PSHA1", "http://schemas.xmlsoap.org/ws/2004/04/security/trust/SymmetricKey",
    "http://schemas.xmlsoap.org/ws/2004/04/security/trust/Nonce", "KeyType", "http://schemas.xmlsoap.org/ws/2004/04/trust/SymmetricKey", "http://schemas.xmlsoap.org/ws/2004/04/trust/PublicKey",
    "Claims", "InvalidRequest", "RequestFailed", "SignWith",
    "EncryptWith", "EncryptionAlgorithm", "CanonicalizationAlgorithm", "ComputedKeyAlgorithm",
    "UseKey", "http://schemas.microsoft.com/net/2004/07/secext/WS-SPNego", "http://schemas.microsoft.com/net/2004/07/secext/TLSNego", "t",
    "http://schemas.xmlsoap.org/ws/2005/02/trust/RST/Issue", "http://schemas.xmlsoap.org/ws/2005/02/trust/RSTR/Issue", "http://schemas.xmlsoap.org/ws/2005/02/trust/Issue", "http://schemas.xmlsoap.org/ws/2005/02/trust/SymmetricKey",
    "http://schemas.xmlsoap.org/ws/2005/02/trust/CK/PSHA1", "http://schemas.xmlsoap.org/ws/2005/02/trust/Nonce", "RenewTarget", "CancelTarget",
    "RequestedTokenCancelled", "RequestedAttachedReference", "RequestedUnattachedReference", "IssuedTokens",
    "http://schemas.xmlsoap.org/ws/2005/02/trust/Renew", "http://schemas.xmlsoap.org/ws/2005/02/trust/Cancel", "http://schemas.xmlsoap.org/ws/2005/02/trust/PublicKey", "Access",
    "AccessDecision", "Advice", "AssertionID", "AssertionIDReference",
    "Attribute", "AttributeName", "AttributeNamespace", "AttributeStatement",
    "AttributeValue", "Audience", "AudienceRestrictionCondition", "AuthenticationInstant",
    "AuthenticationMethod", "AuthenticationStatement", "AuthorityBinding", "AuthorityKind",
    "AuthorizationDecisionStatement", "Binding", "Condition", "Conditions",
    "Decision", "DoNotCacheCondition", "Evidence", "IssueInstant",
    "Issuer", "Location", "MajorVersion", "MinorVersion",
    "NameIdentifier", "Format", "NameQualifier", "Namespace",
    "NotBefore", "NotOnOrAfter", "saml", "Statement",
    "Subject", "SubjectConfirmation", "SubjectConfirmationData", "ConfirmationMethod",
    "urn:oasis:names:tc:SAML:1.0:cm:holder-of-key", "urn:oasis:names:tc:SAML:1.0:cm:sender-vouches", "SubjectLocality", "DNSAddress",
    "IPAddress", "SubjectStatement", "urn:oasis:names:tc:SAML:1.0:am:unspecified", "xmlns",
    "Resource", "UserName", "urn:oasis:names:tc:SAML:1.1:nameid-format:WindowsDomainQualifiedName", "EmailName",
    "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress", "u", "ChannelInstance", "http://schemas.microsoft.com/ws/2005/02/duplex",
    "Encoding", "MimeType", "CarriedKeyName", "Recipient",
    "EncryptedKey", "KeyReference", "e", "http://www.w3.org/2001/04/xmlenc#Element",
    "http://www.w3.org/2001/04/xmlenc#Content", "KeyName", "MgmtData", "KeyValue",
    "RSAKeyValue", "Modulus", "Exponent", "X509Data",
    "X509IssuerSerial", "X509IssuerName", "X509SerialNumber", "X509Certificate",
    "AckRequested", "http://schemas.xmlsoap.org/ws/2005/02/rm/AckRequested", "AcksTo", "Accept",
    "CreateSequence", "http://schemas.xmlsoap.org/ws/2005/02/rm/CreateSequence", "CreateSequenceRefused", "CreateSequenceResponse",
    "http://schemas.xmlsoap.org/ws/2005/02/rm/CreateSequenceResponse", "FaultCode", "InvalidAcknowledgement", "LastMessage",
    "http://schemas.xmlsoap.org/ws/2005/02/rm/LastMessage", "LastMessageNumberExceeded", "MessageNumberRollover", "Nack",
    "netrm", "Offer", "r", "SequenceFault",
    "SequenceTerminated", "TerminateSequence", "http://schemas.xmlsoap.org/ws/2005/02/rm/TerminateSequence", "UnknownSequence",
    "http://schemas.microsoft.com/ws/2006/02/tx/oletx", "oletx", "OleTxTransaction", "PropagationToken",
    "http://schemas.xmlsoap.org/ws/2004/10/wscoor", "wscoor", "CreateCoordinationContext", "CreateCoordinationContextResponse",
    "CoordinationContext", "CurrentContext", "CoordinationType", "RegistrationService",
    "Register", "RegisterResponse", "ProtocolIdentifier", "CoordinatorProtocolService",
    "ParticipantProtocolService", "http://schemas.xmlsoap.org/ws/2004/10/wscoor/CreateCoordinationContext", "http://schemas.xmlsoap.org/ws/2004/10/wscoor/CreateCoordinationContextResponse", "http://schemas.xmlsoap.org/ws/2004/10/wscoor/Register",
    "http://schemas.xmlsoap.org/ws/2004/10/wscoor/RegisterResponse", "http://schemas.xmlsoap.org/ws/2004/10/wscoor/fault", "ActivationCoordinatorPortType", "RegistrationCoordinatorPortType",
    "InvalidState", "InvalidProtocol", "InvalidParameters", "NoActivity",
    "ContextRefused", "AlreadyRegistered", "http://schemas.xmlsoap.org/ws/2004/10/wsat", "wsat",
    "http://schemas.xmlsoap.org/ws/2004/10/wsat/Completion", "http://schemas.xmlsoap.org/ws/2004/10/wsat/Durable2PC", "http://schemas.xmlsoap.org/ws/2004/10/wsat/Volatile2PC", "Prepare",
    "Prepared", "ReadOnly", "Commit", "Rollback",
    "Committed", "Aborted", "Replay", "http://schemas.xmlsoap.org/ws/2004/10/wsat/Commit",
    "http://schemas.xmlsoap.org/ws/2004/10/wsat/Rollback", "http://schemas.xmlsoap.org/ws/2004/10/wsat/Committed", "http://schemas.xmlsoap.org/ws/2004/10/wsat/Aborted", "http://schemas.xmlsoap.org/ws/2004/10/wsat/Prepare",
    "http://schemas.xmlsoap.org/ws/2004/10/wsat/Prepared", "http://schemas.xmlsoap.org/ws/2004/10/wsat/ReadOnly", "http://schemas.xmlsoap.org/ws/2004/10/wsat/Replay", "http://schemas.xmlsoap.org/ws/2004/10/wsat/fault",
    "CompletionCoordinatorPortType", "CompletionParticipantPortType", "CoordinatorPortType", "ParticipantPortType",
    "InconsistentInternalState", "mstx", "Enlistment", "protocol",
    "LocalTransactionId", "IsolationLevel", "IsolationFlags", "Description",
    "Loopback", "RegisterInfo", "ContextId", "TokenId",
    "AccessDenied", "InvalidPolicy", "CoordinatorRegistrationFailed", "TooManyEnlistments",
    "Disabled", "ActivityId", "http://schemas.microsoft.com/2004/09/ServiceModel/Diagnostics", "http://docs.oasis-open.org/wss/oasis-wss-kerberos-token-profile-1.1#Kerberosv5APREQSHA1",
    "http://schemas.xmlsoap.org/ws/2002/12/policy", "FloodMessage", "LinkUtility", "Hops",
    "http://schemas.microsoft.com/net/2006/05/peer/HopCount", "PeerVia", "http://schemas.microsoft.com/net/2006/05/peer", "PeerFlooder",
    "PeerTo", "http://schemas.microsoft.com/ws/2005/05/routing", "PacketRoutable", "http://schemas.microsoft.com/ws/2005/05/addressing/none",
    "http://schemas.microsoft.com/ws/2005/05/envelope/none", "http://www.w3.org/2001/XMLSchema-instance", "http://www.w3.org/2001/XMLSchema", "nil",
    "type", "char", "boolean", "byte",
    "unsignedByte", "short", "unsignedShort", "int",
    "unsignedInt", "long", "unsignedLong", "float",
    "double", "decimal", "dateTime", "string",
    "base64Binary", "anyType", "duration", "guid",
    "anyURI", "QName", "time", "date",
    "hexBinary", "gYearMonth", "gYear", "gMonthDay",
    "gDay", "gMonth", "integer", "positiveInteger",
    "negativeInteger", "nonPositiveInteger", "nonNegativeInteger", "normalizedString",
    "ConnectionLimitReached", "http://schemas.xmlsoap.org/soap/envelope/", "actor", "faultcode",
    "faultstring", "faultactor", "detail", "urn:oasis:names:tc:SAML:1.0:cm:bearer",
};

struct StaticDictHolder {
    WS_XML_DICTIONARY dict{};
    WS_XML_STRING strings[488]{};
    std::unordered_map<std::string_view, ULONG> index;

    StaticDictHolder() {
        dict.guid = { 0xf93578f8u, 0x5852u, 0x4eb7u, { 0xa6, 0xfc, 0xe7, 0x2b, 0xb7, 0x1d, 0xb6, 0x22 } };
        dict.strings = strings;
        dict.stringCount = 488;
        dict.isConst = TRUE;
        index.reserve(600);
        for (ULONG i = 0; i < 488; ++i) {
            const char *s = kStaticDictEntries[i];
            ULONG len = (ULONG)strlen(s);
            strings[i].length = len;
            strings[i].bytes = (BYTE *)s;
            strings[i].dictionary = &dict;
            strings[i].id = i;
            index.emplace(std::string_view(s, len), i);
        }
    }
};

static StaticDictHolder &static_dict_holder() {
    static StaticDictHolder holder;
    return holder;
}

WS_XML_DICTIONARY *get_static_dictionary() {
    return &static_dict_holder().dict;
}

bool lookup_static_dict(const BYTE *bytes, ULONG len, ULONG *idOut) {
    auto &h = static_dict_holder();
    std::string_view sv(bytes ? (const char *)bytes : "", len);
    auto it = h.index.find(sv);
    if (it == h.index.end()) return false;
    if (idOut) *idOut = it->second;
    return true;
}

const WS_XML_STRING *lookup_static_dict_by_id(ULONG id) {
    auto &h = static_dict_holder();
    if (id >= 488) return nullptr;
    return &h.strings[id];
}

/* =========================================================================
 * Heap Management
 * ========================================================================= */

struct WsObjEntry {
    uint32_t magic;
    uint32_t refs;
    bool dying;
};
static pthread_mutex_t g_ws_obj_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<const void *, WsObjEntry> g_ws_objs;

static bool ws_obj_try_register(void *ptr, uint32_t magic) {
    if (!ptr) return false;
    tt::SysvScopedLock l(g_ws_obj_lock);
    if (!g_ws_objs.count(ptr) && !tt::try_hash_insert_probe(g_ws_objs)) return false;
    g_ws_objs[ptr] = { magic, 1u, false };
    return true;
}
void ws_obj_register(void *ptr, uint32_t magic) {
    (void)ws_obj_try_register(ptr, magic);
}

bool ws_obj_valid(const void *ptr, uint32_t magic) {
    if (!ptr) return false;
    tt::SysvScopedLock l(g_ws_obj_lock);
    auto it = g_ws_objs.find(ptr);
    return it != g_ws_objs.end() && !it->second.dying && it->second.magic == magic;
}

bool ws_obj_unregister(void *ptr, uint32_t magic) {
    if (!ptr) return false;
    tt::SysvScopedLock l(g_ws_obj_lock);
    auto it = g_ws_objs.find(ptr);
    if (it == g_ws_objs.end() || it->second.dying || it->second.magic != magic) return false;
    g_ws_objs.erase(it);
    return true;
}

static void destroy_heap(WS_HEAP *heap);
static void destroy_error(WS_ERROR *error);

bool WINAPI ws_obj_acquire(const void *ptr, uint32_t magic) {
    if (!ptr) return false;
    tt::ScopedLock l(g_ws_obj_lock);
    auto it = g_ws_objs.find(ptr);
    if (it == g_ws_objs.end() || it->second.dying || it->second.magic != magic) return false;
    it->second.refs++;
    return true;
}

bool WINAPI ws_obj_release(const void *ptr, uint32_t magic) {
    if (!ptr) return false;
    tt::SysvScopedLock l(g_ws_obj_lock);
    auto it = g_ws_objs.find(ptr);
    if (it == g_ws_objs.end() || it->second.magic != magic) return false;
    if (--it->second.refs == 0) {
        g_ws_objs.erase(it);
        return true;
    }
    return false;
}

bool ws_obj_begin_free(const void *ptr, uint32_t magic, bool *destroyNow) {
    *destroyNow = false;
    if (!ptr) return false;
    tt::ScopedLock l(g_ws_obj_lock);
    auto it = g_ws_objs.find(ptr);
    if (it == g_ws_objs.end() || it->second.dying || it->second.magic != magic) return false;
    it->second.dying = true;
    if (--it->second.refs == 0) {
        g_ws_objs.erase(it);
        *destroyNow = true;
    }
    return true;
}

static void destroy_heap(WS_HEAP *heap);
static void destroy_error(WS_ERROR *error);
using HeapRef = WsObjRef<WS_HEAP, MAGIC_HEAP, destroy_heap>;
using ErrorRef = WsObjRef<WS_ERROR, MAGIC_ERROR, destroy_error>;

bool ws_heap_add_xmlbuf(WS_HEAP *heap, WS_XML_BUFFER *buf) {
    HeapRef href(heap);
    if (!href) return false;
    pthread_mutex_lock(&heap->lock);
    if (!tt::try_vec_grow(heap->ownedBuffers, heap->ownedBuffers.size() + 1)) {
        pthread_mutex_unlock(&heap->lock);
        return false;
    }
    heap->ownedBuffers.push_back(buf);
    pthread_mutex_unlock(&heap->lock);
    return true;
}

static SIZE_T align_up_8(SIZE_T sz) {
    if (sz == 0) return 8;
    SIZE_T out = 0;
    if (!tt::checked_add(sz, (SIZE_T)7, &out)) return 0;
    return out & ~(SIZE_T)7;
}

void *heap_alloc(WS_HEAP *heap, SIZE_T size) {
    HeapRef href(heap);
    if (!href) return nullptr;
    pthread_mutex_lock(&heap->lock);
    if (size == 0) {
        /* Zero-size allocations return an aligned per-heap sentinel without consuming host RAM */
        void *p = &heap->zeroSentinel;
        pthread_mutex_unlock(&heap->lock);
        return p;
    }
    SIZE_T req = 0;
    if (!tt::checked_add(heap->requestedSize, size, &req) || req > heap->maxSize) {
        pthread_mutex_unlock(&heap->lock);
        return nullptr;
    }
    SIZE_T allocSz = align_up_8(size);
    if (allocSz == 0) {
        pthread_mutex_unlock(&heap->lock);
        return nullptr;
    }
    for (auto &blk : heap->blocks) {
        if (blk.size >= blk.used && blk.size - blk.used >= allocSz) {
            void *p = (BYTE *)blk.ptr + blk.used;
            blk.used += allocSz;
            heap->requestedSize = req;
            pthread_mutex_unlock(&heap->lock);
            return p;
        }
    }
    SIZE_T chunkSz = 128u;
    if (!heap->blocks.empty()) {
        SIZE_T prev = heap->blocks.back().size;
        chunkSz = (prev <= (SIZE_T)-1 / 2u) ? std::max<SIZE_T>(prev * 2u, 128u) : prev;
    }
    if (chunkSz < allocSz) chunkSz = allocSz;
    SIZE_T newActual = 0;
    if (!tt::checked_add(heap->actualSize, chunkSz, &newActual)) {
        pthread_mutex_unlock(&heap->lock);
        return nullptr;
    }
    void *p = nullptr;
    if (posix_memalign(&p, 16, chunkSz) != 0) {
        pthread_mutex_unlock(&heap->lock);
        return nullptr;
    }
    heap->blocks.push_back({ p, chunkSz, allocSz });
    heap->requestedSize = req;
    heap->actualSize = newActual;
    pthread_mutex_unlock(&heap->lock);
    return p;
}

void *heap_alloc_zero(WS_HEAP *heap, SIZE_T size) {
    void *p = heap_alloc(heap, size);
    if (p && size > 0) memset(p, 0, size);
    return p;
}

WCHAR *heap_dup_wstr(WS_HEAP *heap, const WCHAR *s, ULONG len, bool nullTerm) {
    size_t count = 0;
    size_t bytes = 0;
    if (!tt::checked_add((size_t)len, nullTerm ? (size_t)1 : (size_t)0, &count) ||
        !tt::checked_mul(count, sizeof(WCHAR), &bytes))
        return nullptr;
    WCHAR *dst = (WCHAR *)heap_alloc(heap, bytes);
    if (!dst) return nullptr;
    if (len > 0 && s) memcpy(dst, s, (size_t)len * sizeof(WCHAR));
    if (nullTerm) dst[len] = 0;
    return dst;
}

BYTE *heap_dup_bytes(WS_HEAP *heap, const void *data, ULONG len) {
    BYTE *dst = (BYTE *)heap_alloc(heap, len);
    if (!dst) return nullptr;
    if (len > 0 && data) memcpy(dst, data, len);
    return dst;
}

HRESULT heap_dup_ws_string(WS_HEAP *heap, const WS_STRING &src, WS_STRING *dst, bool nullTerm) {
    if (!dst) return E_INVALIDARG;
    dst->length = src.length;
    if (src.length == 0 && !nullTerm) {
        dst->chars = nullptr;
        return S_OK;
    }
    WCHAR *p = heap_dup_wstr(heap, src.chars, src.length, nullTerm);
    if (!p) return WS_E_QUOTA_EXCEEDED;
    dst->chars = p;
    return S_OK;
}

HRESULT heap_dup_xml_string(WS_HEAP *heap, const WS_XML_STRING &src, WS_XML_STRING *dst) {
    if (!dst) return E_INVALIDARG;
    dst->length = src.length;
    dst->dictionary = nullptr;
    dst->id = 0;
    if (src.length == 0) {
        dst->bytes = nullptr;
        return S_OK;
    }
    BYTE *p = heap_dup_bytes(heap, src.bytes, src.length);
    if (!p) return WS_E_QUOTA_EXCEEDED;
    dst->bytes = p;
    return S_OK;
}

HRESULT WINAPI WsCreateHeap(SIZE_T maxSize, SIZE_T trimSize, const WS_HEAP_PROPERTY *properties,
                            ULONG propertyCount, WS_HEAP **heap, WS_ERROR *error) {
    if (!heap || !tt_poke_zero(heap, sizeof *heap)) return E_INVALIDARG;
    if (propertyCount > 0) {
        if (!probe_read_t(properties, propertyCount)) return E_INVALIDARG;
        /* Windows defines no settable heap creation properties */
        return E_INVALIDARG;
    }
    WS_HEAP *h = new (std::nothrow) WS_HEAP();
    if (!h) return E_OUTOFMEMORY;
    h->maxSize = maxSize;
    h->trimSize = trimSize;
    if (!ws_obj_try_register(h, MAGIC_HEAP)) { destroy_heap(h); return E_OUTOFMEMORY; }
    HeapRef pin(h);
    if (!tt_probe_poke_copy(heap, &h, sizeof h)) {
        if (pin) WsFreeHeap(h);
        return E_INVALIDARG;
    }
    return S_OK;
}

static void heap_clear_locked(WS_HEAP *h) {
    for (WS_XML_BUFFER *b : h->ownedBuffers) {
        xmlbuf_destroy_internal(b);
    }
    h->ownedBuffers.clear();
    for (auto &blk : h->blocks) {
        free(blk.ptr);
    }
    h->blocks.clear();
    h->requestedSize = 0;
    h->actualSize = 0;
}

static void destroy_heap(WS_HEAP *heap) {
    pthread_mutex_lock(&heap->lock);
    heap_clear_locked(heap);
    heap->magic = 0;
    pthread_mutex_unlock(&heap->lock);
    pthread_mutex_destroy(&heap->lock);
    delete heap;
}

void WINAPI WsFreeHeap(WS_HEAP *heap) {
    bool destroyNow = false;
    if (!ws_obj_begin_free(heap, MAGIC_HEAP, &destroyNow)) return;
    if (destroyNow) destroy_heap(heap);
}

HRESULT WINAPI WsResetHeap(WS_HEAP *heap, WS_ERROR *error) {
    if (!heap) return E_INVALIDARG;
    HeapRef href(heap);
    if (!href) return E_INVALIDARG;
    pthread_mutex_lock(&heap->lock);
    for (WS_XML_BUFFER *b : heap->ownedBuffers) {
        xmlbuf_destroy_internal(b);
    }
    heap->ownedBuffers.clear();
    heap->requestedSize = 0;
    if (!heap->blocks.empty()) {
        /* Win11 26100 (sweep269:113-128): always retain initial <=128B chunk regardless of trimSize;
         * larger blocks are retained only while keptBytes + block.size <= trimSize. */
        SIZE_T keepLimit = std::max<SIZE_T>(heap->trimSize, (SIZE_T)128u);
        SIZE_T keptBytes = 0;
        size_t keepCount = 0;
        for (size_t i = 0; i < heap->blocks.size(); ++i) {
            if (keptBytes + heap->blocks[i].size <= keepLimit) {
                heap->blocks[i].used = 0;
                keptBytes += heap->blocks[i].size;
                keepCount = i + 1;
            } else {
                break;
            }
        }
        for (size_t i = keepCount; i < heap->blocks.size(); ++i) {
            free(heap->blocks[i].ptr);
        }
        heap->blocks.resize(keepCount);
        heap->actualSize = keptBytes;
    } else {
        heap->actualSize = 0;
    }
    pthread_mutex_unlock(&heap->lock);
    return S_OK;
}

HRESULT WINAPI WsGetHeapProperty(WS_HEAP *heap, WS_HEAP_PROPERTY_ID id, void *value,
                                 ULONG valueSize, WS_ERROR *error) {
    if (!heap || !value || valueSize != sizeof(SIZE_T) || !probe_write(value, valueSize))
        return E_INVALIDARG;
    HeapRef href(heap);
    if (!href) return E_INVALIDARG;
    pthread_mutex_lock(&heap->lock);
    SIZE_T v = 0;
    HRESULT hr = S_OK;
    switch (id) {
        case WS_HEAP_PROPERTY_MAX_SIZE:       v = heap->maxSize; break;
        case WS_HEAP_PROPERTY_TRIM_SIZE:      v = heap->trimSize; break;
        case WS_HEAP_PROPERTY_REQUESTED_SIZE: v = heap->requestedSize; break;
        case WS_HEAP_PROPERTY_ACTUAL_SIZE:    v = heap->actualSize; break;
        default: hr = E_INVALIDARG; break;
    }
    pthread_mutex_unlock(&heap->lock);
    if (SUCCEEDED(hr) && !tt_poke_copy(value, &v, sizeof(SIZE_T))) return E_INVALIDARG;
    return hr;
}

HRESULT WINAPI WsAlloc(WS_HEAP *heap, SIZE_T size, void **ptr, WS_ERROR *error) {
    HeapRef href(heap);
    if (!href || !probe_write_t(ptr)) return E_INVALIDARG;
    void *p = heap_alloc(heap, size);
    if (!p) return WS_E_QUOTA_EXCEEDED;
    return tt_poke_copy(ptr, &p, sizeof(p)) ? S_OK : E_INVALIDARG;
}

/* =========================================================================
 * Error & Fault Error Management
 * ========================================================================= */

void error_set_string_utf8(WS_ERROR *error, const char *msg) {
    ErrorRef eref(error);
    if (!eref || !msg) return;
    std::u16string u16 = utf8_to_utf16(msg, strlen(msg));
    if (u16.size() > UINT32_MAX) return;
    WsErrorString entry;
    if (!WsErrorString::make((const WCHAR *)u16.data(), (ULONG)u16.size(), entry)) return;
    pthread_mutex_lock(&error->lock);
    if (tt::try_deque_push_ok(error->strings))
        error->strings.push_back(std::move(entry));
    pthread_mutex_unlock(&error->lock);
}

void error_set_code(WS_ERROR *error, HRESULT hr) {
    ErrorRef eref(error);
    if (!eref) return;
    pthread_mutex_lock(&error->lock);
    if (error->originalErrorCode == S_OK)
        error->originalErrorCode = hr;
    pthread_mutex_unlock(&error->lock);
}

static void error_clear_locked(WS_ERROR *e) {
    e->originalErrorCode = S_OK;
    e->strings.clear();
    e->hasFault = false;
    memset(&e->fault, 0, sizeof(e->fault));
    e->faultAction = {};
    e->faultHeader = nullptr;
    if (e->faultHeap) {
        WsFreeHeap(e->faultHeap);
        e->faultHeap = nullptr;
    }
}

static bool ensure_fault_heap_locked(WS_ERROR *e) {
    if (e->faultHeap) return true;
    return SUCCEEDED(WsCreateHeap(SIZE_MAX, 0, nullptr, 0, &e->faultHeap, nullptr));
}

static bool snap_ws_string(const WS_STRING *s, WS_STRING &out) {
    if (!ws_take(s, &out)) return false;
    if (out.length == 0) return true;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)out.length, sizeof(WCHAR), &bytes)) return false;
    return probe_read(out.chars, bytes);
}

static bool snap_xml_string(const WS_XML_STRING *s, WS_XML_STRING &out) {
    if (!ws_take(s, &out)) return false;
    if (out.length == 0) return true;
    return probe_read(out.bytes, out.length);
}

static HRESULT try_copy_xml_bytes(const WS_XML_STRING &s, std::string &dst) {
    dst.clear();
    if (s.length == 0) return S_OK;
    if (!tt::try_str_reserve(dst, s.length)) return E_OUTOFMEMORY;
    dst.resize(s.length);
    if (!tt_peek_copy(&dst[0], s.bytes, s.length)) { dst.clear(); return E_INVALIDARG; }
    return S_OK;
}

static HRESULT try_copy_ws_chars(const WS_STRING &s, std::u16string &dst) {
    dst.clear();
    if (s.length == 0) return S_OK;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)s.length, sizeof(WCHAR), &bytes) ||
        !tt::try_str_reserve(dst, s.length))
        return E_OUTOFMEMORY;
    dst.resize(s.length);
    if (!tt_peek_copy(&dst[0], s.chars, bytes)) { dst.clear(); return E_INVALIDARG; }
    return S_OK;
}

static HRESULT deep_copy_fault_code(WS_HEAP *heap, const WS_FAULT_CODE *src, WS_FAULT_CODE **dst) {
    WS_FAULT_CODE *head = nullptr;
    WS_FAULT_CODE **outSlot = &head;
    std::unordered_set<const WS_FAULT_CODE *> seen;
    for (const WS_FAULT_CODE *cur = src; cur;) {
        if (seen.count(cur)) return WS_E_QUOTA_EXCEEDED;
        if (!tt::try_hash_insert_probe(seen)) return E_OUTOFMEMORY;
        seen.insert(cur);
        WS_FAULT_CODE snap{};
        if (!ws_take(cur, &snap)) return E_INVALIDARG;
        WS_XML_STRING localName{}, ns{};
        if (!snap_xml_string(&snap.value.localName, localName) || !snap_xml_string(&snap.value.ns, ns))
            return E_INVALIDARG;
        WS_FAULT_CODE *c = (WS_FAULT_CODE *)heap_alloc_zero(heap, sizeof(WS_FAULT_CODE));
        if (!c) return WS_E_QUOTA_EXCEEDED;
        HRESULT hr = heap_dup_xml_string(heap, localName, &c->value.localName);
        if (FAILED(hr)) return hr;
        hr = heap_dup_xml_string(heap, ns, &c->value.ns);
        if (FAILED(hr)) return hr;
        *outSlot = c;
        outSlot = &c->subCode;
        cur = snap.subCode;
    }
    *dst = head;
    return S_OK;
}

static HRESULT deep_copy_xml_buffer(WS_HEAP *heap, WS_XML_BUFFER *src, WS_XML_BUFFER **dst) {
    if (!src) { *dst = nullptr; return S_OK; }
    XmlBufRef bref(src);
    if (!bref) return E_INVALIDARG;
    WS_XML_BUFFER *nb = xmlbuf_create_internal(heap);
    if (!nb) return WS_E_QUOTA_EXCEEDED;
    if (src->bof) {
        for (XmlNode *c = src->bof->firstChild; c; c = c->nextSibling) {
            XmlNode *cl = xmlnode_clone_subtree(c);
            if (!cl) return E_OUTOFMEMORY;
            xmlnode_append_child(nb->bof, cl);
            xmlbuf_register_subtree(nb, cl);
        }
    }
    *dst = nb;
    return S_OK;
}

static HRESULT deep_copy_fault(WS_HEAP *heap, const WS_FAULT *src, WS_FAULT *dst) {
    WS_FAULT snap{};
    if (!ws_take(src, &snap) || !dst) return E_INVALIDARG;
    memset(dst, 0, sizeof(*dst));
    HRESULT hr = deep_copy_fault_code(heap, snap.code, &dst->code);
    if (FAILED(hr)) return hr;
    if (snap.reasonCount > 0) {
        if (!probe_read_t(snap.reasons, snap.reasonCount)) return E_INVALIDARG;
        size_t sz = 0;
        if (!tt::checked_mul((size_t)snap.reasonCount, sizeof(WS_FAULT_REASON), &sz))
            return E_INVALIDARG;
        dst->reasons = (WS_FAULT_REASON *)heap_alloc_zero(heap, sz);
        if (!dst->reasons) return WS_E_QUOTA_EXCEEDED;
        dst->reasonCount = snap.reasonCount;
        for (ULONG i = 0; i < snap.reasonCount; ++i) {
            WS_FAULT_REASON rsnap{};
            if (!ws_take(&snap.reasons[i], &rsnap)) return E_INVALIDARG;
            WS_STRING text{}, lang{};
            if (!snap_ws_string(&rsnap.text, text) || !snap_ws_string(&rsnap.lang, lang))
                return E_INVALIDARG;
            hr = heap_dup_ws_string(heap, text, &dst->reasons[i].text, true);
            if (FAILED(hr)) return hr;
            hr = heap_dup_ws_string(heap, lang, &dst->reasons[i].lang, true);
            if (FAILED(hr)) return hr;
        }
    }
    if (snap.actor.length > 0) {
        WS_STRING actor{};
        if (!snap_ws_string(&snap.actor, actor)) return E_INVALIDARG;
        hr = heap_dup_ws_string(heap, actor, &dst->actor, true);
        if (FAILED(hr)) return hr;
    }
    if (snap.node.length > 0) {
        WS_STRING node{};
        if (!snap_ws_string(&snap.node, node)) return E_INVALIDARG;
        hr = heap_dup_ws_string(heap, node, &dst->node, true);
        if (FAILED(hr)) return hr;
    }
    if (snap.detail) {
        hr = deep_copy_xml_buffer(heap, snap.detail, &dst->detail);
        if (FAILED(hr)) return hr;
    }
    return S_OK;
}

HRESULT WINAPI WsCreateError(const WS_ERROR_PROPERTY *properties, ULONG propertyCount, WS_ERROR **error) {
    if (!error || !tt_poke_zero(error, sizeof *error)) return E_INVALIDARG;
    if (propertyCount > 0 && !probe_read_t(properties, propertyCount))
        return E_INVALIDARG;

    WORD langId = 0x0409;
    for (ULONG i = 0; i < propertyCount; ++i) {
        const auto p = properties[i];
        switch (p.id) {
            case WS_ERROR_PROPERTY_LANGID:
                if (p.valueSize != sizeof(WORD) || !probe_read(p.value, sizeof(WORD)))
                    return E_INVALIDARG;
                memcpy(&langId, p.value, sizeof(WORD));
                break;
            case WS_ERROR_PROPERTY_ORIGINAL_ERROR_CODE:
            case WS_ERROR_PROPERTY_STRING_COUNT:
                return E_INVALIDARG;
            default:
                return E_INVALIDARG;
        }
    }

    constexpr size_t err_probe = sizeof(WS_ERROR) +
        (sizeof(WsErrorString) > 512u ? sizeof(WsErrorString) : 512u) + 32u * sizeof(void *);
    WS_ERROR *e = tt::try_alloc_probe(err_probe) ? new (std::nothrow) WS_ERROR() : nullptr;
    if (!e) return E_OUTOFMEMORY;
    e->langId = langId;
    if (!ws_obj_try_register(e, MAGIC_ERROR)) { destroy_error(e); return E_OUTOFMEMORY; }
    ErrorRef pin(e);
    if (!tt_probe_poke_copy(error, &e, sizeof e)) {
        if (pin) WsFreeError(e);
        return E_INVALIDARG;
    }
    return S_OK;
}

static void destroy_error(WS_ERROR *error) {
    pthread_mutex_lock(&error->lock);
    error_clear_locked(error);
    error->magic = 0;
    pthread_mutex_unlock(&error->lock);
    pthread_mutex_destroy(&error->lock);
    delete error;
}

void WINAPI WsFreeError(WS_ERROR *error) {
    bool destroyNow = false;
    if (!ws_obj_begin_free(error, MAGIC_ERROR, &destroyNow)) return;
    if (destroyNow) destroy_error(error);
}

HRESULT WINAPI WsResetError(WS_ERROR *error) {
    if (!error) return E_INVALIDARG;
    ErrorRef eref(error);
    if (!eref) return E_INVALIDARG;
    pthread_mutex_lock(&error->lock);
    error_clear_locked(error);
    pthread_mutex_unlock(&error->lock);
    return S_OK;
}

HRESULT WINAPI WsCopyError(WS_ERROR *source, WS_ERROR *target) {
    ErrorRef srcRef(source);
    ErrorRef dstRef(target);
    if (!srcRef || !dstRef) return E_INVALIDARG;
    if (source == target) return S_OK;

    /* Lock in pointer address order to prevent lock-order inversion */
    WS_ERROR *first = source < target ? source : target;
    WS_ERROR *second = source < target ? target : source;
    if (!tt::try_alloc_probe((sizeof(WsErrorString) > 512u ? sizeof(WsErrorString) : 512u) + 8u * sizeof(void *)))
        return E_OUTOFMEMORY;
    std::deque<WsErrorString> copied;
    tt::SysvScopedLock lk1(first->lock);
    tt::SysvScopedLock lk2(second->lock);

    HRESULT hr = S_OK;
    for (const auto &s : source->strings) {
        WsErrorString dup;
        if (!WsErrorString::make(s.chars, s.length, dup) || !tt::try_deque_push_ok(copied)) {
            hr = E_OUTOFMEMORY;
            break;
        }
        copied.push_back(std::move(dup));
    }
    if (SUCCEEDED(hr)) {
        error_clear_locked(target);
        target->originalErrorCode = source->originalErrorCode;
        target->langId = source->langId;
        target->strings.swap(copied);
    }

    if (SUCCEEDED(hr) && (source->hasFault || source->faultAction.length > 0 || source->faultHeader)) {
        if (!ensure_fault_heap_locked(target)) {
            hr = E_OUTOFMEMORY;
        } else {
            if (source->hasFault) {
                hr = deep_copy_fault(target->faultHeap, &source->fault, &target->fault);
                if (SUCCEEDED(hr)) target->hasFault = true;
            }
            if (SUCCEEDED(hr) && source->faultAction.length > 0) {
                hr = heap_dup_xml_string(target->faultHeap, source->faultAction, &target->faultAction);
            }
            if (SUCCEEDED(hr) && source->faultHeader) {
                hr = deep_copy_xml_buffer(target->faultHeap, source->faultHeader, &target->faultHeader);
            }
        }
    }

    return hr;
}

HRESULT WINAPI WsGetErrorProperty(WS_ERROR *error, WS_ERROR_PROPERTY_ID id, void *value, ULONG valueSize) {
    if (!error || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    ErrorRef eref(error);
    if (!eref) return E_INVALIDARG;
    ULONG strCount = 0;
    HRESULT origCode = S_OK;
    WORD langId = 0;
    HRESULT hr = S_OK;
    pthread_mutex_lock(&error->lock);
    switch (id) {
        case WS_ERROR_PROPERTY_STRING_COUNT:
            if (valueSize != sizeof(ULONG)) hr = E_INVALIDARG;
            else strCount = (ULONG)error->strings.size();
            break;
        case WS_ERROR_PROPERTY_ORIGINAL_ERROR_CODE:
            if (valueSize != sizeof(HRESULT)) hr = E_INVALIDARG;
            else origCode = error->originalErrorCode;
            break;
        case WS_ERROR_PROPERTY_LANGID:
            if (valueSize != sizeof(WORD)) hr = E_INVALIDARG;
            else langId = error->langId;
            break;
        default:
            hr = E_INVALIDARG;
            break;
    }
    pthread_mutex_unlock(&error->lock);
    if (FAILED(hr)) return hr;
    bool ok = true;
    if (id == WS_ERROR_PROPERTY_STRING_COUNT) ok = tt_poke_copy(value, &strCount, sizeof(ULONG));
    else if (id == WS_ERROR_PROPERTY_ORIGINAL_ERROR_CODE) ok = tt_poke_copy(value, &origCode, sizeof(HRESULT));
    else if (id == WS_ERROR_PROPERTY_LANGID) ok = tt_poke_copy(value, &langId, sizeof(WORD));
    return ok ? S_OK : E_INVALIDARG;
}

HRESULT WINAPI WsSetErrorProperty(WS_ERROR *error, WS_ERROR_PROPERTY_ID id, const void *value, ULONG valueSize) {
    if (!error) return E_INVALIDARG;
    ErrorRef eref(error);
    if (!eref) return E_INVALIDARG;
    if (id == WS_ERROR_PROPERTY_LANGID) return WS_E_INVALID_OPERATION;
    if (id == WS_ERROR_PROPERTY_STRING_COUNT) return E_INVALIDARG;
    if (!value || !probe_read(value, valueSize)) return E_INVALIDARG;
    if (id != WS_ERROR_PROPERTY_ORIGINAL_ERROR_CODE || valueSize != sizeof(HRESULT)) return E_INVALIDARG;
    HRESULT origCode = S_OK;
    if (!tt_peek_copy(&origCode, value, sizeof(HRESULT))) return E_INVALIDARG;
    pthread_mutex_lock(&error->lock);
    error->originalErrorCode = origCode;
    pthread_mutex_unlock(&error->lock);
    return S_OK;
}

HRESULT WINAPI WsGetErrorString(WS_ERROR *error, ULONG index, WS_STRING *string) {
    if (!error || !probe_write_t(string)) return E_INVALIDARG;
    ErrorRef eref(error);
    if (!eref) return E_INVALIDARG;
    WS_STRING out{};
    pthread_mutex_lock(&error->lock);
    if (index >= error->strings.size()) {
        pthread_mutex_unlock(&error->lock);
        return E_INVALIDARG;
    }
    auto &s = error->strings[error->strings.size() - 1 - index];
    out.length = s.length;
    out.chars = s.chars;
    pthread_mutex_unlock(&error->lock);
    return tt_poke_copy(string, &out, sizeof(out)) ? S_OK : E_INVALIDARG;
}

HRESULT WINAPI WsAddErrorString(WS_ERROR *error, const WS_STRING *string) {
    WS_STRING snap{};
    if (!error || !snap_ws_string(string, snap)) return E_INVALIDARG;
    ErrorRef eref(error);
    if (!eref) return E_INVALIDARG;
    size_t alloc_chars = 0, alloc_bytes = 0;
    if (!tt::checked_add((size_t)snap.length, (size_t)1u, &alloc_chars) ||
        !tt::checked_mul(alloc_chars, sizeof(WCHAR), &alloc_bytes))
        return E_OUTOFMEMORY;
    WCHAR *buf = (WCHAR *)tt_heap_alloc(alloc_bytes, false);
    if (!buf) return E_OUTOFMEMORY;
    if (snap.length && !tt_peek_copy(buf, snap.chars, (size_t)snap.length * sizeof(WCHAR))) {
        tt_heap_free(buf);
        return E_INVALIDARG;
    }
    buf[snap.length] = 0;
    WsErrorString entry;
    entry.chars = buf;
    entry.length = snap.length;
    pthread_mutex_lock(&error->lock);
    if (!tt::try_deque_push_ok(error->strings)) {
        pthread_mutex_unlock(&error->lock);
        return E_OUTOFMEMORY;
    }
    error->strings.push_back(std::move(entry));
    pthread_mutex_unlock(&error->lock);
    return S_OK;
}

HRESULT WINAPI WsGetFaultErrorProperty(WS_ERROR *error, WS_FAULT_ERROR_PROPERTY_ID id,
                                       void *value, ULONG valueSize) {
    if (!error || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    ErrorRef eref(error);
    if (!eref) return E_INVALIDARG;
    WS_FAULT *fp = nullptr;
    WS_XML_STRING action{};
    WS_XML_BUFFER *hdr = nullptr;
    HRESULT hr = S_OK;
    pthread_mutex_lock(&error->lock);
    switch (id) {
        case WS_FAULT_ERROR_PROPERTY_FAULT:
            if (valueSize != sizeof(WS_FAULT *)) hr = E_INVALIDARG;
            else fp = error->hasFault ? &error->fault : nullptr;
            break;
        case WS_FAULT_ERROR_PROPERTY_ACTION:
            if (valueSize != sizeof(WS_XML_STRING)) hr = E_INVALIDARG;
            else action = error->faultAction;
            break;
        case WS_FAULT_ERROR_PROPERTY_HEADER:
            if (valueSize != sizeof(WS_XML_BUFFER *)) hr = E_INVALIDARG;
            else hdr = error->faultHeader;
            break;
        default:
            hr = E_INVALIDARG;
            break;
    }
    pthread_mutex_unlock(&error->lock);
    if (FAILED(hr)) return hr;
    bool ok = true;
    if (id == WS_FAULT_ERROR_PROPERTY_FAULT) ok = tt_poke_copy(value, &fp, sizeof(WS_FAULT *));
    else if (id == WS_FAULT_ERROR_PROPERTY_ACTION) ok = tt_poke_copy(value, &action, sizeof(WS_XML_STRING));
    else if (id == WS_FAULT_ERROR_PROPERTY_HEADER) ok = tt_poke_copy(value, &hdr, sizeof(WS_XML_BUFFER *));
    return ok ? S_OK : E_INVALIDARG;
}

HRESULT WINAPI WsSetFaultErrorProperty(WS_ERROR *error, WS_FAULT_ERROR_PROPERTY_ID id,
                                       const void *value, ULONG valueSize) {
    if (!error || !value || !probe_read(value, valueSize)) return E_INVALIDARG;
    ErrorRef eref(error);
    if (!eref) return E_INVALIDARG;
    /* Snapshot guest descriptors off-lock before acquiring error->lock */
    WS_XML_STRING actionSnap{};
    std::string actionBytes;
    WS_XML_BUFFER *hdrSnap = nullptr;
    WS_HEAP *tmpFaultHeap = nullptr;
    WS_FAULT tmpFault{};
    if (id == WS_FAULT_ERROR_PROPERTY_FAULT) {
        if (valueSize != sizeof(WS_FAULT)) return E_INVALIDARG;
        HRESULT chr = WsCreateHeap(SIZE_MAX, 0, nullptr, 0, &tmpFaultHeap, nullptr);
        if (FAILED(chr)) return chr;
        chr = deep_copy_fault(tmpFaultHeap, (const WS_FAULT *)value, &tmpFault);
        if (FAILED(chr)) {
            WsFreeHeap(tmpFaultHeap);
            return chr;
        }
    } else if (id == WS_FAULT_ERROR_PROPERTY_ACTION) {
        if (valueSize != sizeof(WS_XML_STRING)) return E_INVALIDARG;
        if (!snap_xml_string((const WS_XML_STRING *)value, actionSnap)) return E_INVALIDARG;
        if (actionSnap.length > 0) {
            HRESULT chr = try_copy_xml_bytes(actionSnap, actionBytes);
            if (FAILED(chr)) return chr;
            actionSnap.bytes = (BYTE *)actionBytes.data();
        }
    } else if (id == WS_FAULT_ERROR_PROPERTY_HEADER) {
        if (valueSize != sizeof(WS_XML_BUFFER *)) return E_INVALIDARG;
        if (!tt_peek_copy(&hdrSnap, value, sizeof(hdrSnap))) return E_INVALIDARG;
    }

    pthread_mutex_lock(&error->lock);
    HRESULT hr = S_OK;
    if (!ensure_fault_heap_locked(error)) {
        pthread_mutex_unlock(&error->lock);
        if (tmpFaultHeap) WsFreeHeap(tmpFaultHeap);
        return E_OUTOFMEMORY;
    }
    switch (id) {
        case WS_FAULT_ERROR_PROPERTY_FAULT: {
            WS_FAULT staged{};
            hr = deep_copy_fault(error->faultHeap, &tmpFault, &staged);
            if (SUCCEEDED(hr)) {
                error->fault = staged;
                error->hasFault = true;
                if (error->fault.reasonCount > 0 && error->fault.reasons &&
                    error->fault.reasons[0].text.chars && error->fault.reasons[0].text.length > 0) {
                    static const char16_t kPre[] = u"The fault reason was: '";
                    static const char16_t kSuf[] = u"'.";
                    constexpr size_t kExtra = (sizeof(kPre) / sizeof(char16_t) - 1) + (sizeof(kSuf) / sizeof(char16_t) - 1);
                    size_t need = 0;
                    std::u16string msg;
                    if (tt::checked_add((size_t)error->fault.reasons[0].text.length, kExtra, &need) &&
                        need <= UINT32_MAX &&
                        tt::try_str_reserve(msg, need)) {
                        msg.assign(kPre);
                        msg.append((const char16_t *)error->fault.reasons[0].text.chars, error->fault.reasons[0].text.length);
                        msg += kSuf;
                        WsErrorString entry;
                        if (WsErrorString::make((const WCHAR *)msg.data(), (ULONG)msg.size(), entry) &&
                            tt::try_deque_push_ok(error->strings))
                            error->strings.push_back(std::move(entry));
                    }
                }
            }
            break;
        }
        case WS_FAULT_ERROR_PROPERTY_ACTION: {
            hr = heap_dup_xml_string(error->faultHeap, actionSnap, &error->faultAction);
            break;
        }
        case WS_FAULT_ERROR_PROPERTY_HEADER: {
            hr = deep_copy_xml_buffer(error->faultHeap, hdrSnap, &error->faultHeader);
            break;
        }
        default:
            hr = E_INVALIDARG;
            break;
    }
    pthread_mutex_unlock(&error->lock);
    if (tmpFaultHeap) WsFreeHeap(tmpFaultHeap);
    return hr;
}

HRESULT WINAPI WsGetFaultErrorDetail(WS_ERROR *error,
                                     const WS_FAULT_DETAIL_DESCRIPTION *faultDetailDescription,
                                     WS_READ_OPTION readOption, WS_HEAP *heap,
                                     void *value, ULONG valueSize) {
    if (!error || !value || !probe_write(value, valueSize))
        return E_INVALIDARG;
    ErrorRef eref(error);
    if (!eref) return E_INVALIDARG;
    WS_FAULT_DETAIL_DESCRIPTION descSnap{};
    if (!ws_take(faultDetailDescription, &descSnap))
        return E_INVALIDARG;
    WS_ELEMENT_DESCRIPTION edSnap{};
    if (!ws_take(descSnap.detailElementDescription, &edSnap))
        return E_INVALIDARG;
    WS_XML_STRING elemNameSnap{}, elemNsSnap{};
    struct DetailStrs { std::string elemName, elemNs; };
    tt::Box<DetailStrs> dstrs;
    if (!dstrs) return E_OUTOFMEMORY;
    if (edSnap.elementLocalName) {
        if (!snap_xml_string(edSnap.elementLocalName, elemNameSnap)) return E_INVALIDARG;
        if (elemNameSnap.length > 0) {
            HRESULT chr = try_copy_xml_bytes(elemNameSnap, dstrs->elemName);
            if (FAILED(chr)) return chr;
            elemNameSnap.bytes = (BYTE *)dstrs->elemName.data();
        }
        edSnap.elementLocalName = &elemNameSnap;
    }
    if (edSnap.elementNs) {
        if (!snap_xml_string(edSnap.elementNs, elemNsSnap)) return E_INVALIDARG;
        if (elemNsSnap.length > 0) {
            HRESULT chr = try_copy_xml_bytes(elemNsSnap, dstrs->elemNs);
            if (FAILED(chr)) return chr;
            elemNsSnap.bytes = (BYTE *)dstrs->elemNs.data();
        }
        edSnap.elementNs = &elemNsSnap;
    }
    /* Clone detail buffer under error->lock so concurrent reset/free cannot UAF during read */
    WS_HEAP *snapHeap = nullptr;
    WS_XML_BUFFER *detailClone = nullptr;
    HRESULT hr = S_OK;
    {
        WS_XML_STRING actionSnap{};
        std::string actionBytes;
        bool haveAction = false;
        if (descSnap.action && snap_xml_string(descSnap.action, actionSnap)) {
            haveAction = true;
            if (actionSnap.length > 0) {
                HRESULT chr = try_copy_xml_bytes(actionSnap, actionBytes);
                if (FAILED(chr)) return chr;
                actionSnap.bytes = (BYTE *)actionBytes.data();
            }
        }

        pthread_mutex_lock(&error->lock);
        if (!error->hasFault || !error->fault.detail) {
            pthread_mutex_unlock(&error->lock);
            if (readOption == WS_READ_OPTIONAL_POINTER || readOption == WS_READ_NILLABLE_POINTER) {
                if (valueSize < sizeof(void *)) return E_INVALIDARG;
                void *nullp = nullptr;
                return tt_poke_copy(value, &nullp, sizeof(void *)) ? S_OK : E_INVALIDARG;
            }
            return WS_E_INVALID_FORMAT;
        }
        /* Optional action check */
        if (haveAction) {
            if (error->faultAction.length > 0 && !xml_str_eq(&error->faultAction, &actionSnap)) {
                pthread_mutex_unlock(&error->lock);
                if (readOption == WS_READ_OPTIONAL_POINTER || readOption == WS_READ_NILLABLE_POINTER) {
                    if (valueSize < sizeof(void *)) return E_INVALIDARG;
                    void *nullp = nullptr;
                    return tt_poke_copy(value, &nullp, sizeof(void *)) ? S_OK : E_INVALIDARG;
                }
                return WS_E_INVALID_FORMAT;
            }
        }
        hr = WsCreateHeap(SIZE_MAX, 0, nullptr, 0, &snapHeap, nullptr);
        if (SUCCEEDED(hr)) hr = deep_copy_xml_buffer(snapHeap, error->fault.detail, &detailClone);
        pthread_mutex_unlock(&error->lock);
    }
    if (FAILED(hr)) {
        if (snapHeap) WsFreeHeap(snapHeap);
        return hr;
    }

    tt::UnwindUndo heap_u(snapHeap, [](void *p) { if (p) WsFreeHeap((WS_HEAP *)p); });
    WS_XML_READER *reader = nullptr;
    tt::UnwindUndo rdr_u((void *)nullptr, [](void *p) { if (p) WsFreeReader((WS_XML_READER *)p); });
    hr = WsCreateReader(nullptr, 0, &reader, nullptr);
    if (reader) rdr_u.held(reader);
    if (SUCCEEDED(hr)) hr = WsSetInputToBuffer(reader, detailClone, nullptr, 0, nullptr);
    if (SUCCEEDED(hr)) hr = WsMoveReader(reader, WS_MOVE_TO_ROOT_ELEMENT, nullptr, nullptr);
    if (SUCCEEDED(hr)) hr = WsReadStartElement(reader, nullptr);
    if (SUCCEEDED(hr)) {
        bool isPtrOpt = (readOption == WS_READ_OPTIONAL_POINTER || readOption == WS_READ_NILLABLE_POINTER);
        if (isPtrOpt && valueSize >= sizeof(void *)) {
            void *nullp = nullptr;
            if (!tt_poke_copy(value, &nullp, sizeof(void *))) hr = E_INVALIDARG;
        }
        if (SUCCEEDED(hr)) {
            /* Detail element name must match; even for OPTIONAL/NILLABLE, mismatched or malformed detail fails */
            BOOL found = FALSE;
            WS_XML_STRING emptyNs{ 0, nullptr, nullptr, 0 };
            hr = WsReadToStartElement(reader, edSnap.elementLocalName, edSnap.elementNs ? edSnap.elementNs : &emptyNs, &found, nullptr);
            if (SUCCEEDED(hr) && !found) hr = WS_E_INVALID_FORMAT;
            if (SUCCEEDED(hr)) {
                hr = WsReadElement(reader, &edSnap, readOption, heap, value, valueSize, nullptr);
            }
        }
    }
    rdr_u.end();
    if (reader) WsFreeReader(reader);
    heap_u.end();
    WsFreeHeap(snapHeap);
    return hr;
}

HRESULT WINAPI WsSetFaultErrorDetail(WS_ERROR *error,
                                     const WS_ELEMENT_DESCRIPTION *detailDescription,
                                     WS_WRITE_OPTION writeOption, const void *detailValue,
                                     ULONG detailValueSize) {
    WS_ELEMENT_DESCRIPTION ddSnap{};
    if (!error || !ws_take(detailDescription, &ddSnap)) return E_INVALIDARG;
    ErrorRef eref(error);
    if (!eref) return E_INVALIDARG;

    /* Serialize outside error->lock so guest WS_CUSTOM_TYPE callbacks never run under lock */
    WS_HEAP *tmpHeap = nullptr;
    HRESULT hr = WsCreateHeap(SIZE_MAX, 0, nullptr, 0, &tmpHeap, nullptr);
    if (FAILED(hr)) return hr;
    tt::UnwindUndo heap_u(tmpHeap, [](void *p) { if (p) WsFreeHeap((WS_HEAP *)p); });
    WS_XML_BUFFER *tmpBuf = nullptr;
    hr = WsCreateXmlBuffer(tmpHeap, nullptr, 0, &tmpBuf, nullptr);
    WS_XML_WRITER *writer = nullptr;
    tt::UnwindUndo w_u((void *)nullptr, [](void *p) { if (p) WsFreeWriter((WS_XML_WRITER *)p); });
    if (SUCCEEDED(hr)) hr = WsCreateWriter(nullptr, 0, &writer, nullptr);
    if (writer) w_u.held(writer);
    if (SUCCEEDED(hr)) hr = WsSetOutputToBuffer(writer, tmpBuf, nullptr, 0, nullptr);
    static const BYTE kDetail[] = "Detail";
    WS_XML_STRING detailName = { 6, (BYTE *)kDetail, nullptr, 0 };
    WS_XML_STRING emptyNs = { 0, nullptr, nullptr, 0 };
    if (SUCCEEDED(hr)) hr = WsWriteStartElement(writer, nullptr, &detailName, &emptyNs, nullptr);
    if (SUCCEEDED(hr)) hr = WsWriteElement(writer, &ddSnap, writeOption, detailValue, detailValueSize, nullptr);
    if (SUCCEEDED(hr)) hr = WsWriteEndElement(writer, nullptr);
    w_u.end();
    if (writer) WsFreeWriter(writer);

    if (SUCCEEDED(hr)) {
        pthread_mutex_lock(&error->lock);
        if (!ensure_fault_heap_locked(error)) {
            hr = E_OUTOFMEMORY;
        } else {
            WS_XML_BUFFER *cloned = nullptr;
            hr = deep_copy_xml_buffer(error->faultHeap, tmpBuf, &cloned);
            if (SUCCEEDED(hr)) {
                error->fault.detail = cloned;
                error->hasFault = true;
            }
        }
        pthread_mutex_unlock(&error->lock);
    }
    heap_u.end();
    WsFreeHeap(tmpHeap);
    return hr;
}

HRESULT WINAPI WsCreateFaultFromError(WS_ERROR *error, HRESULT faultErrorCode,
                                      WS_FAULT_DISCLOSURE faultDisclosure, WS_HEAP *heap,
                                      WS_FAULT *fault) {
    HeapRef href(heap);
    if (!href || !probe_write_t(fault)) return E_INVALIDARG;
    ErrorRef eref(error);
    if (error && !eref) return E_INVALIDARG;
    WS_FAULT outFault{};
    if (!tt_poke_copy(fault, &outFault, sizeof(outFault))) return E_INVALIDARG;

    std::u16string reasonText;
    bool haveErrStrings = false;
    if (error) {
        pthread_mutex_lock(&error->lock);
        if (error->hasFault) {
            HRESULT hr = deep_copy_fault(heap, &error->fault, &outFault);
            pthread_mutex_unlock(&error->lock);
            if (FAILED(hr)) return hr;
            return tt_poke_copy(fault, &outFault, sizeof(outFault)) ? S_OK : E_INVALIDARG;
        }
        if (faultDisclosure == WS_FULL_FAULT_DISCLOSURE && !error->strings.empty()) {
            haveErrStrings = true;
            for (size_t i = 0; i < error->strings.size(); ++i) {
                if (i > 0) reasonText.push_back(u' ');
                reasonText.append((const char16_t *)error->strings[i].chars, error->strings[i].length);
            }
        }
        pthread_mutex_unlock(&error->lock);
    }

    WS_FAULT_CODE *code = (WS_FAULT_CODE *)heap_alloc_zero(heap, sizeof(WS_FAULT_CODE));
    if (!code) return WS_E_QUOTA_EXCEEDED;
    const char *codeName = (faultErrorCode == WS_E_INVALID_FORMAT || faultErrorCode == E_INVALIDARG)
        ? "Sender" : "Receiver";
    const char *soapNs = "http://www.w3.org/2003/05/soap-envelope";
    code->value.localName.length = (ULONG)strlen(codeName);
    code->value.localName.bytes = heap_dup_bytes(heap, codeName, code->value.localName.length);
    code->value.ns.length = (ULONG)strlen(soapNs);
    code->value.ns.bytes = heap_dup_bytes(heap, soapNs, code->value.ns.length);
    if (!code->value.localName.bytes || !code->value.ns.bytes) return WS_E_QUOTA_EXCEEDED;
    outFault.code = code;

    if (!haveErrStrings) {
        if (faultDisclosure == WS_MINIMAL_FAULT_DISCLOSURE) {   /* the error code is not for the client (sweep242: q1440.raw_http.*, raw_tcp.*) */
            reasonText = u"The server was unable to process the request due to an internal error.";
        } else {
            char buf[128];
            snprintf(buf, sizeof(buf), "An error occurred processing the request (0x%08x).",
                     (unsigned)faultErrorCode);
            reasonText = utf8_to_utf16(buf, strlen(buf));
        }
    }

    WS_FAULT_REASON *r = (WS_FAULT_REASON *)heap_alloc_zero(heap, sizeof(WS_FAULT_REASON));
    if (!r) return WS_E_QUOTA_EXCEEDED;
    r->text.length = (ULONG)reasonText.size();
    r->text.chars = heap_dup_wstr(heap, (const WCHAR *)reasonText.data(), r->text.length, true);
    static const WCHAR kEnUs[] = { 'e', 'n', '-', 'U', 'S', 0 };
    r->lang.length = 5;
    r->lang.chars = heap_dup_wstr(heap, kEnUs, 5, true);
    if (!r->text.chars || !r->lang.chars) return WS_E_QUOTA_EXCEEDED;
    outFault.reasons = r;
    outFault.reasonCount = 1;
    return tt_poke_copy(fault, &outFault, sizeof(outFault)) ? S_OK : E_INVALIDARG;
}

/* =========================================================================
 * DateTime / FileTime
 * ========================================================================= */

constexpr uint64_t kFileTimeEpochTicks = 504911232000000000ULL; /* 1601-01-01 from 0001-01-01 */
constexpr uint64_t kMaxDateTimeTicks   = 3155378975999999999ULL; /* 9999-12-31T23:59:59.9999999 */

HRESULT WINAPI WsDateTimeToFileTime(const WS_DATETIME *dateTime, FILETIME *fileTime, WS_ERROR *error) {
    if (!probe_read_t(dateTime) || !probe_write_t(fileTime)) return E_INVALIDARG;
    if (dateTime->format > WS_DATETIME_FORMAT_NONE) return WS_E_INVALID_FORMAT;
    uint64_t ticks = dateTime->ticks;
    if (ticks < kFileTimeEpochTicks) return WS_E_INVALID_FORMAT;
    uint64_t ft = ticks - kFileTimeEpochTicks;
    fileTime->dwLowDateTime = (DWORD)(ft & 0xFFFFFFFFu);
    fileTime->dwHighDateTime = (DWORD)(ft >> 32);
    return S_OK;
}

HRESULT WINAPI WsFileTimeToDateTime(const FILETIME *fileTime, WS_DATETIME *dateTime, WS_ERROR *error) {
    if (!probe_read_t(fileTime) || !probe_write_t(dateTime)) return E_INVALIDARG;
    uint64_t ft = ((uint64_t)fileTime->dwHighDateTime << 32) | (uint64_t)fileTime->dwLowDateTime;
    if (ft > UINT64_MAX - kFileTimeEpochTicks) return WS_E_NUMERIC_OVERFLOW;
    if (ft > kMaxDateTimeTicks - kFileTimeEpochTicks) return WS_E_INVALID_FORMAT;
    dateTime->ticks = ft + kFileTimeEpochTicks;
    dateTime->format = WS_DATETIME_FORMAT_UTC;
    return S_OK;
}

/* =========================================================================
 * URL Encode / Decode / Combine
 * ========================================================================= */

static bool is_valid_url_flags(ULONG flags) {
    constexpr ULONG kKnown = WS_URL_FLAGS_ALLOW_HOST_WILDCARDS |
                             WS_URL_FLAGS_NO_PATH_COLLAPSE |
                             WS_URL_FLAGS_ZERO_TERMINATE;
    return (flags & ~kKnown) == 0;
}

static USHORT default_port_for_scheme(WS_URL_SCHEME_TYPE scheme) {
    switch (scheme) {
        case WS_URL_HTTP_SCHEME_TYPE:    return 80;
        case WS_URL_HTTPS_SCHEME_TYPE:   return 443;
        case WS_URL_NETTCP_SCHEME_TYPE:  return 808;
        case WS_URL_SOAPUDP_SCHEME_TYPE: return 65535;
        case WS_URL_NETPIPE_SCHEME_TYPE: return 65535;
        default: return 0;
    }
}

static std::u16string url_percent_decode_u16(const WCHAR *s, size_t len) {
    return tt_pct_decode_utf8_u16(s, len);
}

static bool url_percent_encode_u16(const WCHAR *s, size_t len, std::u16string &out) {
    out.clear();
    if (!tt::try_str_reserve(out, len)) return false;
    for (size_t i = 0; i < len; ++i) {
        WCHAR ch = s[i];
        if (ch <= 0x20 || ch >= 0x7F || ch == '<' || ch == '>' || ch == '"' || ch == '{' ||
            ch == '}' || ch == '|' || ch == '\\' || ch == '^' || ch == '`') {
            uint32_t cp = ch;
            if (ch >= 0xD800 && ch <= 0xDBFF && i + 1 < len && s[i + 1] >= 0xDC00 && s[i + 1] <= 0xDFFF) {
                cp = 0x10000u + (((uint32_t)(ch - 0xD800) << 10) | (uint32_t)(s[i + 1] - 0xDC00));
                ++i;
            }
            size_t need = 0;
            if (!tt::checked_add(out.size(), (size_t)12, &need) || !tt::try_str_reserve(out, need)) return false;
            tt_pct_append_utf8_cp(out, cp);
        } else {
            size_t need = 0;
            if (!tt::checked_add(out.size(), (size_t)1, &need) || !tt::try_str_reserve(out, need)) return false;
            out.push_back((char16_t)ch);
        }
    }
    return true;
}

static const char *scheme_prefix_str(WS_URL_SCHEME_TYPE scheme) {
    switch (scheme) {
        case WS_URL_HTTP_SCHEME_TYPE:    return "http";
        case WS_URL_HTTPS_SCHEME_TYPE:   return "https";
        case WS_URL_NETTCP_SCHEME_TYPE:  return "net.tcp";
        case WS_URL_SOAPUDP_SCHEME_TYPE: return "soap.udp";
        case WS_URL_NETPIPE_SCHEME_TYPE: return "net.pipe";
        default: return nullptr;
    }
}

static bool ascii_ieq(const WCHAR *a, size_t len, const char *lit) { return lit && tt_u16_ascii_ieq(a, len, lit); }

static std::u16string collapse_path_u16(const std::u16string &in) {
    if (in.empty()) return in;
    bool leadingSlash = (in[0] == u'/');
    bool trailingSlash = (in.size() > 1 && in.back() == u'/');
    std::vector<std::u16string> segs;
    size_t i = leadingSlash ? 1 : 0;
    while (i <= in.size()) {
        size_t slash = in.find(u'/', i);
        std::u16string seg = (slash == std::u16string::npos) ? in.substr(i) : in.substr(i, slash - i);
        if (seg == u".") {
            /* skip */
            if (slash == std::u16string::npos) trailingSlash = true;
        } else if (seg == u"..") {
            if (!segs.empty()) segs.pop_back();
            if (slash == std::u16string::npos) trailingSlash = true;
        } else if (!seg.empty()) {
            segs.push_back(std::move(seg));
        }
        if (slash == std::u16string::npos) break;
        i = slash + 1;
    }
    std::u16string out;
    if (leadingSlash) out.push_back(u'/');
    for (size_t k = 0; k < segs.size(); ++k) {
        if (k > 0) out.push_back(u'/');
        out += segs[k];
    }
    if (trailingSlash && !segs.empty() && out.back() != u'/') out.push_back(u'/');
    return out;
}

HRESULT WINAPI WsDecodeUrl(const WS_STRING *url, ULONG flags, WS_HEAP *heap,
                           WS_URL **outUrl, WS_ERROR *error) {
    WS_STRING urlSnap{};
    HeapRef href(heap);
    if (!snap_ws_string(url, urlSnap) || !href || !probe_write_t(outUrl))
        return E_INVALIDARG;
    *outUrl = nullptr;
    if (!is_valid_url_flags(flags) || (flags & WS_URL_FLAGS_ZERO_TERMINATE)) return E_INVALIDARG;
    if (urlSnap.length == 0 || !urlSnap.chars) return WS_E_INVALID_FORMAT;

    const WCHAR *p = urlSnap.chars;
    const WCHAR *end = p + urlSnap.length;

    /* Find "://" */
    const WCHAR *colon = nullptr;
    for (const WCHAR *q = p; q < end; ++q) {
        if (*q == ':') { colon = q; break; }
    }
    if (!colon || colon + 3 > end || colon[1] != '/' || colon[2] != '/')
        return WS_E_INVALID_FORMAT;

    size_t schemeLen = (size_t)(colon - p);
    WS_URL_SCHEME_TYPE scheme{};
    if (ascii_ieq(p, schemeLen, "http"))          scheme = WS_URL_HTTP_SCHEME_TYPE;
    else if (ascii_ieq(p, schemeLen, "https"))    scheme = WS_URL_HTTPS_SCHEME_TYPE;
    else if (ascii_ieq(p, schemeLen, "net.tcp"))  scheme = WS_URL_NETTCP_SCHEME_TYPE;
    else if (ascii_ieq(p, schemeLen, "soap.udp")) scheme = WS_URL_SOAPUDP_SCHEME_TYPE;
    else if (ascii_ieq(p, schemeLen, "net.pipe")) scheme = WS_URL_NETPIPE_SCHEME_TYPE;
    else return WS_E_INVALID_FORMAT;

    const WCHAR *hostStart = colon + 3;
    if (hostStart >= end) return WS_E_INVALID_FORMAT;

    /* Parse authority (host[:port]) up to '/', '?', '#' or end */
    const WCHAR *hostEnd = hostStart;
    const WCHAR *portStart = nullptr;
    const WCHAR *portEnd = nullptr;
    const WCHAR *afterAuth = hostStart;

    if (*hostStart == '[') {
        /* IPv6 literal */
        const WCHAR *close = hostStart + 1;
        while (close < end && *close != ']') ++close;
        if (close >= end) return WS_E_INVALID_FORMAT;
        hostEnd = close + 1;
        afterAuth = hostEnd;
        if (afterAuth < end && *afterAuth == ':') {
            portStart = afterAuth + 1;
            portEnd = portStart;
            while (portEnd < end && *portEnd != '/' && *portEnd != '?' && *portEnd != '#') ++portEnd;
            afterAuth = portEnd;
        }
    } else {
        const WCHAR *q = hostStart;
        while (q < end && *q != '/' && *q != '?' && *q != '#' && *q != ':') ++q;
        hostEnd = q;
        afterAuth = q;
        if (q < end && *q == ':') {
            portStart = q + 1;
            portEnd = portStart;
            while (portEnd < end && *portEnd != '/' && *portEnd != '?' && *portEnd != '#') ++portEnd;
            afterAuth = portEnd;
        }
    }

    size_t hostLen = (size_t)(hostEnd - hostStart);
    if (hostLen == 0) return WS_E_INVALID_FORMAT;

    /* Validate host characters */
    bool allowWild = (flags & WS_URL_FLAGS_ALLOW_HOST_WILDCARDS) != 0;
    for (const WCHAR *q = hostStart; q < hostEnd; ++q) {
        WCHAR ch = *q;
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '@')
            return WS_E_INVALID_FORMAT;
        if ((ch == '*' || ch == '+') && !(allowWild && hostLen == 1))
            return WS_E_INVALID_FORMAT;
    }

    USHORT port = default_port_for_scheme(scheme);
    if (portStart) {
        if (scheme == WS_URL_NETPIPE_SCHEME_TYPE) return WS_E_INVALID_FORMAT;
        size_t plen = (size_t)(portEnd - portStart);
        if (plen > 5) return WS_E_INVALID_FORMAT;
        if (plen > 0) {
            uint32_t v = 0;
            for (size_t i = 0; i < plen; ++i) {
                if (portStart[i] < '0' || portStart[i] > '9') return WS_E_INVALID_FORMAT;
                v = v * 10u + (uint32_t)(portStart[i] - '0');
                if (v > 65535u) return WS_E_INVALID_FORMAT;
            }
            port = (USHORT)v;
        }
    }

    /* Split path, query, fragment */
    const WCHAR *pathStart = afterAuth;
    const WCHAR *pathEnd = pathStart;
    while (pathEnd < end && *pathEnd != '?' && *pathEnd != '#') ++pathEnd;

    const WCHAR *queryStart = nullptr, *queryEnd = nullptr;
    const WCHAR *fragStart = nullptr, *fragEnd = nullptr;
    const WCHAR *cur = pathEnd;
    if (cur < end && *cur == '?') {
        queryStart = cur + 1;
        queryEnd = queryStart;
        while (queryEnd < end && *queryEnd != '#') ++queryEnd;
        cur = queryEnd;
    }
    if (cur < end && *cur == '#') {
        fragStart = cur + 1;
        fragEnd = end;
    }

    WS_HTTP_URL *res = (WS_HTTP_URL *)heap_alloc_zero(heap, sizeof(WS_HTTP_URL));
    if (!res) return WS_E_QUOTA_EXCEEDED;
    res->url.scheme = scheme;
    res->port = port;

    /* Copy host */
    std::u16string decHost = url_percent_decode_u16(hostStart, hostLen);
    res->host.length = (ULONG)decHost.size();
    res->host.chars = heap_dup_wstr(heap, (const WCHAR *)decHost.data(), res->host.length, false);
    if (!res->host.chars) return WS_E_QUOTA_EXCEEDED;

    /* Copy portAsString */
    if (portStart && portEnd > portStart) {
        ULONG plen = (ULONG)(portEnd - portStart);
        res->portAsString.length = plen;
        res->portAsString.chars = heap_dup_wstr(heap, portStart, plen, false);
        if (!res->portAsString.chars) return WS_E_QUOTA_EXCEEDED;
    }

    /* Copy path */
    if (pathEnd > pathStart) {
        std::u16string pathStr = url_percent_decode_u16(pathStart, (size_t)(pathEnd - pathStart));
        if (!(flags & WS_URL_FLAGS_NO_PATH_COLLAPSE))
            pathStr = collapse_path_u16(pathStr);
        res->path.length = (ULONG)pathStr.size();
        if (!pathStr.empty()) {
            res->path.chars = heap_dup_wstr(heap, (const WCHAR *)pathStr.data(), res->path.length, false);
            if (!res->path.chars) return WS_E_QUOTA_EXCEEDED;
        }
    }

    /* Copy query */
    if (queryStart && queryEnd >= queryStart) {
        std::u16string decQuery = url_percent_decode_u16(queryStart, (size_t)(queryEnd - queryStart));
        ULONG qlen = (ULONG)decQuery.size();
        res->query.length = qlen;
        if (qlen > 0) {
            res->query.chars = heap_dup_wstr(heap, (const WCHAR *)decQuery.data(), qlen, false);
            if (!res->query.chars) return WS_E_QUOTA_EXCEEDED;
        }
    }

    /* Copy fragment */
    if (fragStart && fragEnd >= fragStart) {
        std::u16string decFrag = url_percent_decode_u16(fragStart, (size_t)(fragEnd - fragStart));
        ULONG flen = (ULONG)decFrag.size();
        res->fragment.length = flen;
        if (flen > 0) {
            res->fragment.chars = heap_dup_wstr(heap, (const WCHAR *)decFrag.data(), flen, false);
            if (!res->fragment.chars) return WS_E_QUOTA_EXCEEDED;
        }
    }

    *outUrl = &res->url;
    return S_OK;
}

HRESULT WINAPI WsEncodeUrl(const WS_URL *url, ULONG flags, WS_HEAP *heap,
                           WS_STRING *outUrl, WS_ERROR *error) {
    HeapRef href(heap);
    if (!probe_read_t(url) || !href || !probe_write_t(outUrl))
        return E_INVALIDARG;
    if (!is_valid_url_flags(flags)) return E_INVALIDARG;

    const WS_HTTP_URL *u = (const WS_HTTP_URL *)url;
    if (!probe_read_t(u)) return E_INVALIDARG;
    WS_HTTP_URL usnap{};
    memcpy(&usnap, u, sizeof usnap);

    const char *schemeName = scheme_prefix_str(usnap.url.scheme);
    if (!schemeName) return E_INVALIDARG;

    WS_STRING host{}, portStr{}, path{}, query{}, fragment{};
    if (!snap_ws_string(&usnap.host, host) || !snap_ws_string(&usnap.portAsString, portStr) ||
        !snap_ws_string(&usnap.path, path) || !snap_ws_string(&usnap.query, query) ||
        !snap_ws_string(&usnap.fragment, fragment))
        return E_INVALIDARG;

    bool allowWild = (flags & WS_URL_FLAGS_ALLOW_HOST_WILDCARDS) != 0;
    for (ULONG i = 0; i < host.length; ++i) {
        WCHAR ch = host.chars[i];
        if ((ch == '*' || ch == '+') && !(allowWild && host.length == 1))
            return WS_E_INVALID_FORMAT;
    }

    std::u16string res = utf8_to_utf16(schemeName, strlen(schemeName));
    res += u"://";
    auto append_u16 = [](std::u16string &dst, const std::u16string &add) -> bool {
        size_t need = 0;
        if (!tt::checked_add(dst.size(), add.size(), &need) || !tt::try_str_reserve(dst, need)) return false;
        dst += add;
        return true;
    };
    if (host.length > 0) {
        std::u16string hstr;
        if (!url_percent_encode_u16(host.chars, host.length, hstr) || !append_u16(res, hstr)) return E_OUTOFMEMORY;
    }

    USHORT defPort = default_port_for_scheme(usnap.url.scheme);
    if (portStr.length > 0) {
        if (usnap.url.scheme == WS_URL_NETPIPE_SCHEME_TYPE) return WS_E_INVALID_FORMAT;
        if (portStr.length > 5) return WS_E_INVALID_FORMAT;
        uint32_t pv = 0;
        for (ULONG i = 0; i < portStr.length; ++i) {
            WCHAR ch = portStr.chars[i];
            if (ch < '0' || ch > '9') return WS_E_INVALID_FORMAT;
            pv = pv * 10u + (uint32_t)(ch - '0');
            if (pv > 65535u) return WS_E_INVALID_FORMAT;
        }
        if (usnap.port != 0 && usnap.port != (USHORT)pv) return E_INVALIDARG;
        res.push_back(u':');
        res.append((const char16_t *)portStr.chars, portStr.length);
    } else if (usnap.port != 0 && usnap.port != defPort) {
        if (usnap.url.scheme == WS_URL_NETPIPE_SCHEME_TYPE) return WS_E_INVALID_FORMAT;
        char pbuf[16];
        snprintf(pbuf, sizeof(pbuf), ":%u", (unsigned)usnap.port);
        res += utf8_to_utf16(pbuf, strlen(pbuf));
    }

    if (path.length > 0) {
        std::u16string pstr;
        if (!url_percent_encode_u16(path.chars, path.length, pstr)) return E_OUTOFMEMORY;
        if (pstr[0] != u'/') {
            size_t need = 0;
            if (!tt::checked_add(pstr.size(), (size_t)1, &need) || !tt::try_str_reserve(pstr, need)) return E_OUTOFMEMORY;
            pstr.insert(pstr.begin(), u'/');
        }
        if (!(flags & WS_URL_FLAGS_NO_PATH_COLLAPSE))
            pstr = collapse_path_u16(pstr);
        if (!append_u16(res, pstr)) return E_OUTOFMEMORY;
    }
    if (query.length > 0) {
        std::u16string qstr;
        size_t need = 0;
        if (!url_percent_encode_u16(query.chars, query.length, qstr) ||
            !tt::checked_add(res.size(), (size_t)1, &need) || !tt::try_str_reserve(res, need))
            return E_OUTOFMEMORY;
        res.push_back(u'?');
        if (!append_u16(res, qstr)) return E_OUTOFMEMORY;
    }
    if (fragment.length > 0) {
        std::u16string fstr;
        size_t need = 0;
        if (!url_percent_encode_u16(fragment.chars, fragment.length, fstr) ||
            !tt::checked_add(res.size(), (size_t)1, &need) || !tt::try_str_reserve(res, need))
            return E_OUTOFMEMORY;
        res.push_back(u'#');
        if (!append_u16(res, fstr)) return E_OUTOFMEMORY;
    }

    bool zterm = (flags & WS_URL_FLAGS_ZERO_TERMINATE) != 0;
    outUrl->length = (ULONG)res.size() + (zterm ? 1u : 0u);
    outUrl->chars = heap_dup_wstr(heap, (const WCHAR *)res.data(), (ULONG)res.size(), zterm);
    if (!outUrl->chars) return WS_E_QUOTA_EXCEEDED;
    return S_OK;
}

static SIZE_T url_temp_heap_size(ULONG lenA, ULONG lenB) {
    size_t sum = 0, scaled = 0, total = 0;
    if (!tt::checked_add((size_t)lenA, (size_t)lenB, &sum) ||
        !tt::checked_mul(sum, (size_t)16, &scaled) ||
        !tt::checked_add(scaled, (size_t)65536, &total))
        return SIZE_MAX;
    return (SIZE_T)total;
}

HRESULT WINAPI WsCombineUrl(const WS_STRING *baseUrl, const WS_STRING *referenceUrl,
                            ULONG flags, WS_HEAP *heap, WS_STRING *resultUrl, WS_ERROR *error) {
    WS_STRING baseSnap{}, refSnap{};
    HeapRef href(heap);
    if (!snap_ws_string(baseUrl, baseSnap) || !snap_ws_string(referenceUrl, refSnap) ||
        !href || !probe_write_t(resultUrl))
        return E_INVALIDARG;
    if (!is_valid_url_flags(flags)) return E_INVALIDARG;

    /* Check if referenceUrl is already absolute (contains "://") */
    std::u16string ref;
    if (refSnap.chars && refSnap.length > 0) {
        HRESULT chr = try_copy_ws_chars(refSnap, ref);
        if (FAILED(chr)) return chr;
    }
    SIZE_T tmpSz = url_temp_heap_size(baseSnap.length, refSnap.length);
    if (ref.find(u"://") != std::u16string::npos) {
        WS_URL *decoded = nullptr;
        WS_HEAP *tmp = nullptr;
        HRESULT hr = WsCreateHeap(tmpSz, 0, nullptr, 0, &tmp, nullptr);
        if (FAILED(hr)) return hr;
        hr = WsDecodeUrl(&refSnap, flags & ~WS_URL_FLAGS_ZERO_TERMINATE, tmp, &decoded, error);
        if (SUCCEEDED(hr)) hr = WsEncodeUrl(decoded, flags, heap, resultUrl, error);
        WsFreeHeap(tmp);
        return hr;
    }

    /* Decode baseUrl */
    WS_HEAP *tmp = nullptr;
    HRESULT hr = WsCreateHeap(tmpSz, 0, nullptr, 0, &tmp, nullptr);
    if (FAILED(hr)) return hr;
    WS_URL *decodedBase = nullptr;
    hr = WsDecodeUrl(&baseSnap, flags & ~WS_URL_FLAGS_ZERO_TERMINATE, tmp, &decodedBase, error);
    if (FAILED(hr)) {
        WsFreeHeap(tmp);
        return hr;
    }

    WS_HTTP_URL combined = *(WS_HTTP_URL *)decodedBase;
    if (ref.empty()) {
        hr = WsEncodeUrl(&combined.url, flags, heap, resultUrl, error);
        WsFreeHeap(tmp);
        return hr;
    }

    /* Split referenceUrl into path, query, fragment */
    size_t qpos = ref.find(u'?');
    size_t fpos = ref.find(u'#');
    if (qpos != std::u16string::npos && fpos != std::u16string::npos && fpos < qpos)
        qpos = std::u16string::npos;

    size_t pathEnd = (qpos != std::u16string::npos) ? qpos :
                     (fpos != std::u16string::npos) ? fpos : ref.size();
    std::u16string refPath = ref.substr(0, pathEnd);
    std::u16string refQuery;
    bool hasQuery = false;
    if (qpos != std::u16string::npos) {
        hasQuery = true;
        refQuery = (fpos != std::u16string::npos) ? ref.substr(qpos + 1, fpos - qpos - 1) : ref.substr(qpos + 1);
    }
    std::u16string refFrag;
    bool hasFrag = false;
    if (fpos != std::u16string::npos) {
        hasFrag = true;
        refFrag = ref.substr(fpos + 1);
    }

    std::u16string newPath;
    if (refPath.empty()) {
        if (combined.path.chars && combined.path.length > 0) {
            if (!tt::try_str_reserve(newPath, combined.path.length)) { WsFreeHeap(tmp); return E_OUTOFMEMORY; }
            newPath.assign((const char16_t *)combined.path.chars, combined.path.length);
        }
        if (hasQuery) {
            combined.query.length = (ULONG)refQuery.size();
            combined.query.chars = refQuery.empty() ? nullptr : (WCHAR *)refQuery.data();
        }
    } else if (refPath[0] == u'/') {
        newPath = std::move(refPath);
        combined.query.length = hasQuery ? (ULONG)refQuery.size() : 0;
        combined.query.chars = (hasQuery && !refQuery.empty()) ? (WCHAR *)refQuery.data() : nullptr;
    } else {
        std::u16string basePath;
        if (combined.path.chars && combined.path.length > 0) {
            if (!tt::try_str_reserve(basePath, combined.path.length)) { WsFreeHeap(tmp); return E_OUTOFMEMORY; }
            basePath.assign((const char16_t *)combined.path.chars, combined.path.length);
        }
        size_t lastSlash = basePath.rfind(u'/');
        size_t prefixLen = (lastSlash == std::u16string::npos) ? 1u : lastSlash + 1u;
        size_t need = 0;
        if (!tt::checked_add(prefixLen, refPath.size(), &need) || !tt::try_str_reserve(newPath, need)) {
            WsFreeHeap(tmp);
            return E_OUTOFMEMORY;
        }
        if (lastSlash == std::u16string::npos) { newPath.push_back(u'/'); newPath += refPath; }
        else { newPath.append(basePath, 0, lastSlash + 1); newPath += refPath; }
        combined.query.length = hasQuery ? (ULONG)refQuery.size() : 0;
        combined.query.chars = (hasQuery && !refQuery.empty()) ? (WCHAR *)refQuery.data() : nullptr;
    }

    combined.path.length = (ULONG)newPath.size();
    combined.path.chars = newPath.empty() ? nullptr : (WCHAR *)newPath.data();
    combined.fragment.length = hasFrag ? (ULONG)refFrag.size() : 0;
    combined.fragment.chars = hasFrag ? (WCHAR *)refFrag.data() : nullptr;

    hr = WsEncodeUrl(&combined.url, flags, heap, resultUrl, error);
    WsFreeHeap(tmp);
    return hr;
}

/* =========================================================================
 * XML String / Dictionary / Whitespace / NCName Helpers
 * ========================================================================= */

HRESULT WINAPI WsXmlStringEquals(const WS_XML_STRING *string1, const WS_XML_STRING *string2, WS_ERROR *error) {
    WS_XML_STRING s1{}, s2{};
    if (!snap_xml_string(string1, s1) || !snap_xml_string(string2, s2))
        return E_INVALIDARG;
    return xml_str_eq(&s1, &s2) ? S_OK : S_FALSE;
}

HRESULT WINAPI WsGetDictionary(WS_ENCODING encoding, WS_XML_DICTIONARY **dictionary, WS_ERROR *error) {
    if (!probe_write_t(dictionary)) return E_INVALIDARG;
    if (encoding == WS_ENCODING_XML_BINARY_1 || encoding == WS_ENCODING_XML_BINARY_SESSION_1) {
        *dictionary = get_static_dictionary();
    } else if (encoding <= WS_ENCODING_RAW) {
        *dictionary = nullptr;
    } else {
        *dictionary = nullptr;
        return E_INVALIDARG;
    }
    return S_OK;
}

static bool is_xml_whitespace(WCHAR c) {
    return c == 0x20 || c == 0x09 || c == 0x0A || c == 0x0D;
}

HRESULT WINAPI WsTrimXmlWhitespace(WCHAR *chars, ULONG charCount, WCHAR **trimmedChars,
                                   ULONG *trimmedCount, WS_ERROR *error) {
    if (!probe_write_t(trimmedChars) || !probe_write_t(trimmedCount)) return E_INVALIDARG;
    if (charCount > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)charCount, sizeof(WCHAR), &bytes) || !probe_read(chars, bytes))
            return E_INVALIDARG;
    }
    ULONG start = 0;
    ULONG end = charCount;
    while (start < end && is_xml_whitespace(chars[start])) ++start;
    while (end > start && is_xml_whitespace(chars[end - 1])) --end;
    *trimmedChars = chars ? (chars + start) : nullptr;
    *trimmedCount = end - start;
    return S_OK;
}

static bool is_ncname_start(uint32_t c) {
    return (c >= 'A' && c <= 'Z') || c == '_' || (c >= 'a' && c <= 'z') ||
           (c >= 0xC0u && c <= 0xD6u) || (c >= 0xD8u && c <= 0xF6u) ||
           (c >= 0xF8u && c <= 0x2FFu) || (c >= 0x370u && c <= 0x37Du) ||
           (c >= 0x37Fu && c <= 0x1FFFu) || (c >= 0x200Cu && c <= 0x200Du) ||
           (c >= 0x2070u && c <= 0x218Fu) || (c >= 0x2C00u && c <= 0x2FEFu) ||
           (c >= 0x3001u && c <= 0xD7FFu) || (c >= 0xF900u && c <= 0xFDCFu) ||
           (c >= 0xFDF0u && c <= 0xFFFDu) || (c >= 0x10000u && c <= 0xEFFFFu);
}

static bool is_ncname_char(uint32_t c) {
    return is_ncname_start(c) || c == '-' || c == '.' || (c >= '0' && c <= '9') ||
           c == 0xB7u || (c >= 0x0300u && c <= 0x036Fu) || (c >= 0x203Fu && c <= 0x2040u);
}

HRESULT WINAPI WsVerifyXmlNCName(const WCHAR *ncNameChars, ULONG ncNameCharCount, WS_ERROR *error) {
    if (ncNameCharCount == 0) return WS_E_INVALID_FORMAT;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)ncNameCharCount, sizeof(WCHAR), &bytes) || !probe_read(ncNameChars, bytes))
        return E_INVALIDARG;

    for (ULONG i = 0; i < ncNameCharCount; ++i) {
        uint32_t cp = ncNameChars[i];
        if (cp >= 0xD800u && cp <= 0xDBFFu) {
            if (i + 1 >= ncNameCharCount) return WS_E_INVALID_FORMAT;
            uint32_t lo = ncNameChars[i + 1];
            if (lo < 0xDC00u || lo > 0xDFFFu) return WS_E_INVALID_FORMAT;
            cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
            ++i;
            bool ok = (i == 1) ? is_ncname_start(cp) : is_ncname_char(cp);
            if (!ok) return WS_E_INVALID_FORMAT;
        } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
            return WS_E_INVALID_FORMAT;
        } else {
            bool ok = (i == 0) ? is_ncname_start(cp) : is_ncname_char(cp);
            if (!ok) return WS_E_INVALID_FORMAT;
        }
    }
    return S_OK;
}

} /* namespace ws */
