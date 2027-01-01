/*
 * webservices_internal.h: shared ABI types, constants, and internal runtime
 * structures for Titania's webservices.dll (Windows Web Services API / WWSAPI).
 */
#pragma once

#include "titania.h"
#include "com.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/unwind_undo.h"
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <pthread.h>
#include <string>
#include <vector>
#include <deque>
#include <unordered_map>
#include <unordered_set>
#include <atomic>

namespace ws {

#ifndef SUCCEEDED
static inline bool SUCCEEDED(HRESULT hr) { return (int32_t)hr >= 0; }
#endif
#ifndef FAILED
static inline bool FAILED(HRESULT hr) { return (int32_t)hr < 0; }
#endif

struct FILETIME {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
};
static_assert(sizeof(FILETIME) == 8);

/* ---- WWSAPI HRESULT error & success codes (FACILITY_WEBSERVICES = 61) ---- */
constexpr HRESULT WS_S_ASYNC                         = (HRESULT)0x003d0000u;
constexpr HRESULT WS_S_END                           = (HRESULT)0x003d0001u;
constexpr HRESULT WS_E_INVALID_FORMAT                = (HRESULT)0x803d0000u;
constexpr HRESULT WS_E_OBJECT_FAULTED                = (HRESULT)0x803d0001u;
constexpr HRESULT WS_E_NUMERIC_OVERFLOW              = (HRESULT)0x803d0002u;
constexpr HRESULT WS_E_INVALID_OPERATION             = (HRESULT)0x803d0003u;
constexpr HRESULT WS_E_OPERATION_ABORTED             = (HRESULT)0x803d0004u;
constexpr HRESULT WS_E_ENDPOINT_ACCESS_DENIED        = (HRESULT)0x803d0005u;
constexpr HRESULT WS_E_OPERATION_TIMED_OUT           = (HRESULT)0x803d0006u;
constexpr HRESULT WS_E_OPERATION_ABANDONED           = (HRESULT)0x803d0007u;
constexpr HRESULT WS_E_QUOTA_EXCEEDED                = (HRESULT)0x803d0008u;
constexpr HRESULT WS_E_NO_TRANSLATION_AVAILABLE      = (HRESULT)0x803d0009u;
constexpr HRESULT WS_E_SECURITY_VERIFICATION_FAILURE = (HRESULT)0x803d000au;
constexpr HRESULT WS_E_ADDRESS_IN_USE                = (HRESULT)0x803d000bu;
constexpr HRESULT WS_E_ADDRESS_NOT_AVAILABLE         = (HRESULT)0x803d000cu;
constexpr HRESULT WS_E_ENDPOINT_NOT_FOUND            = (HRESULT)0x803d000du;
constexpr HRESULT WS_E_ENDPOINT_NOT_AVAILABLE        = (HRESULT)0x803d000eu;
constexpr HRESULT WS_E_ENDPOINT_FAILURE              = (HRESULT)0x803d000fu;
constexpr HRESULT WS_E_ENDPOINT_UNREACHABLE          = (HRESULT)0x803d0010u;
constexpr HRESULT WS_E_ENDPOINT_ACTION_NOT_SUPPORTED = (HRESULT)0x803d0011u;
constexpr HRESULT WS_E_ENDPOINT_TOO_BUSY             = (HRESULT)0x803d0012u;
constexpr HRESULT WS_E_ENDPOINT_FAULT_RECEIVED       = (HRESULT)0x803d0013u;
constexpr HRESULT WS_E_ENDPOINT_DISCONNECTED         = (HRESULT)0x803d0014u;
constexpr HRESULT WS_E_PROXY_FAILURE                 = (HRESULT)0x803d0015u;
constexpr HRESULT WS_E_PROXY_ACCESS_DENIED           = (HRESULT)0x803d0016u;
constexpr HRESULT WS_E_NOT_SUPPORTED                 = (HRESULT)0x803d0017u;
constexpr HRESULT WS_E_PROXY_REQUIRES_BASIC_AUTH     = (HRESULT)0x803d0018u;
constexpr HRESULT WS_E_PROXY_REQUIRES_DIGEST_AUTH    = (HRESULT)0x803d0019u;
constexpr HRESULT WS_E_PROXY_REQUIRES_NTLM_AUTH      = (HRESULT)0x803d001au;
constexpr HRESULT WS_E_PROXY_REQUIRES_NEGOTIATE_AUTH = (HRESULT)0x803d001bu;
constexpr HRESULT WS_E_SERVER_REQUIRES_BASIC_AUTH    = (HRESULT)0x803d001cu;
constexpr HRESULT WS_E_SERVER_REQUIRES_DIGEST_AUTH   = (HRESULT)0x803d001du;
constexpr HRESULT WS_E_SERVER_REQUIRES_NTLM_AUTH     = (HRESULT)0x803d001eu;
constexpr HRESULT WS_E_SERVER_REQUIRES_NEGOTIATE_AUTH= (HRESULT)0x803d001fu;
constexpr HRESULT WS_E_INVALID_ENDPOINT_URL          = (HRESULT)0x803d0020u;
constexpr HRESULT WS_E_OTHER                         = (HRESULT)0x803d0021u;
constexpr HRESULT WS_E_SECURITY_TOKEN_EXPIRED        = (HRESULT)0x803d0022u;
constexpr HRESULT WS_E_SECURITY_SYSTEM_FAILURE       = (HRESULT)0x803d0023u;

/* ---- Forward declarations of opaque WWSAPI handle types ---- */
struct WS_ERROR;
struct WS_HEAP;
struct WS_XML_BUFFER;
struct WS_XML_READER;
struct WS_XML_WRITER;
struct WS_MESSAGE;
struct WS_CHANNEL;
struct WS_LISTENER;
struct WS_SERVICE_PROXY;
struct WS_SERVICE_HOST;
struct WS_OPERATION_CONTEXT;
struct WS_METADATA;
struct WS_POLICY;
struct WS_SECURITY_TOKEN;
struct WS_SECURITY_CONTEXT;

/* ---- Basic WWSAPI ABI structs ---- */
struct WS_BYTES {
    ULONG length;
    BYTE *bytes;
};

struct WS_BUFFERS {
    ULONG bufferCount;
    WS_BYTES *buffers;
};

struct WS_STRING {
    ULONG length;
    WCHAR *chars;
};

struct WS_XML_STRING;

struct WS_XML_DICTIONARY {
    GUID guid;
    WS_XML_STRING *strings;
    ULONG stringCount;
    BOOL isConst;
};

struct WS_XML_STRING {
    ULONG length;
    BYTE *bytes;
    WS_XML_DICTIONARY *dictionary;
    ULONG id;
};

struct WS_XML_QNAME {
    WS_XML_STRING localName;
    WS_XML_STRING ns;
};

struct WS_UNIQUE_ID {
    WS_STRING uri;
    GUID guid;
};

struct WS_DECIMAL {
    WORD wReserved;
    BYTE scale;
    BYTE sign;
    ULONG Hi32;
    alignas(8) uint64_t Lo64;
};

enum WS_DATETIME_FORMAT : uint32_t {
    WS_DATETIME_FORMAT_UTC   = 0,
    WS_DATETIME_FORMAT_LOCAL = 1,
    WS_DATETIME_FORMAT_NONE  = 2,
};

struct WS_DATETIME {
    alignas(8) uint64_t ticks;
    WS_DATETIME_FORMAT format;
};

struct WS_TIMESPAN {
    alignas(8) int64_t ns;
};

struct WS_DURATION {
    BOOL negative;
    ULONG years;
    ULONG months;
    ULONG days;
    ULONG hours;
    ULONG minutes;
    ULONG seconds;
    ULONG milliseconds;
    ULONG ticks;
};

/* ---- Callback & Async ABI types ---- */
enum WS_CALLBACK_MODEL : uint32_t {
    WS_SHORT_CALLBACK = 0,
    WS_LONG_CALLBACK  = 1,
};

using WS_ASYNC_CALLBACK = void (WINAPI *)(HRESULT errorCode, WS_CALLBACK_MODEL callbackModel, void *callbackState);

struct WS_ASYNC_CONTEXT {
    WS_ASYNC_CALLBACK callback;
    void *callbackState;
};

struct WS_ASYNC_STATE {
    void *internal0;
    void *internal1;
    void *internal2;
    void *internal3;
    void *internal4;
};

struct WS_ASYNC_OPERATION;
using WS_ASYNC_FUNCTION = HRESULT (WINAPI *)(HRESULT hr, WS_CALLBACK_MODEL callbackModel,
    void *callbackState, WS_ASYNC_OPERATION *next, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error);

struct WS_ASYNC_OPERATION {
    WS_ASYNC_FUNCTION function;
};

using WS_READ_CALLBACK = HRESULT (WINAPI *)(void *callbackState, void *bytes, ULONG maxSize,
    ULONG *actualSize, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error);
using WS_WRITE_CALLBACK = HRESULT (WINAPI *)(void *callbackState, const WS_BYTES *buffers, ULONG count,
    const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error);
using WS_PUSH_BYTES_CALLBACK = HRESULT (WINAPI *)(void *callbackState, WS_WRITE_CALLBACK writeCallback,
    void *writeCallbackState, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error);
using WS_PULL_BYTES_CALLBACK = HRESULT (WINAPI *)(void *callbackState, void *buffer, ULONG bufferSize,
    ULONG *actualSize, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error);
using WS_DYNAMIC_STRING_CALLBACK = HRESULT (WINAPI *)(void *callbackState, const WS_XML_STRING *string,
    BOOL *found, ULONG *id, WS_ERROR *error);
using WS_MESSAGE_DONE_CALLBACK = void (WINAPI *)(void *doneCallbackState);

/* ---- Error & Heap property enums/structs ---- */
enum WS_ERROR_PROPERTY_ID : uint32_t {
    WS_ERROR_PROPERTY_STRING_COUNT        = 0,
    WS_ERROR_PROPERTY_ORIGINAL_ERROR_CODE = 1,
    WS_ERROR_PROPERTY_LANGID              = 2,
};

struct WS_ERROR_PROPERTY {
    WS_ERROR_PROPERTY_ID id;
    void *value;
    ULONG valueSize;
};

enum WS_FAULT_ERROR_PROPERTY_ID : uint32_t {
    WS_FAULT_ERROR_PROPERTY_FAULT  = 0,
    WS_FAULT_ERROR_PROPERTY_ACTION = 1,
    WS_FAULT_ERROR_PROPERTY_HEADER = 2,
};

enum WS_FAULT_DISCLOSURE : uint32_t {
    WS_MINIMAL_FAULT_DISCLOSURE = 0,
    WS_FULL_FAULT_DISCLOSURE    = 1,
};

enum WS_HEAP_PROPERTY_ID : uint32_t {
    WS_HEAP_PROPERTY_MAX_SIZE       = 0,
    WS_HEAP_PROPERTY_TRIM_SIZE      = 1,
    WS_HEAP_PROPERTY_REQUESTED_SIZE = 2,
    WS_HEAP_PROPERTY_ACTUAL_SIZE    = 3,
};

struct WS_HEAP_PROPERTY {
    WS_HEAP_PROPERTY_ID id;
    void *value;
    ULONG valueSize;
};

struct WS_HEAP_PROPERTIES {
    WS_HEAP_PROPERTY *properties;
    ULONG propertyCount;
};

struct WS_XML_BUFFER_PROPERTY {
    ULONG id;
    void *value;
    ULONG valueSize;
};

/* ---- XML Reader / Writer property & encoding enums/structs ---- */
enum WS_XML_READER_PROPERTY_ID : uint32_t {
    WS_XML_READER_PROPERTY_MAX_DEPTH                           = 0,
    WS_XML_READER_PROPERTY_ALLOW_FRAGMENT                      = 1,
    WS_XML_READER_PROPERTY_MAX_ATTRIBUTES                      = 2,
    WS_XML_READER_PROPERTY_READ_DECLARATION                    = 3,
    WS_XML_READER_PROPERTY_CHARSET                             = 4,
    WS_XML_READER_PROPERTY_ROW                                 = 5,
    WS_XML_READER_PROPERTY_COLUMN                              = 6,
    WS_XML_READER_PROPERTY_UTF8_TRIM_SIZE                      = 7,
    WS_XML_READER_PROPERTY_STREAM_BUFFER_SIZE                  = 8,
    WS_XML_READER_PROPERTY_IN_ATTRIBUTE                        = 9,
    WS_XML_READER_PROPERTY_STREAM_MAX_ROOT_MIME_PART_SIZE      = 10,
    WS_XML_READER_PROPERTY_STREAM_MAX_MIME_HEADERS_SIZE        = 11,
    WS_XML_READER_PROPERTY_MAX_MIME_PARTS                      = 12,
    WS_XML_READER_PROPERTY_ALLOW_INVALID_CHARACTER_REFERENCES  = 13,
    WS_XML_READER_PROPERTY_MAX_NAMESPACES                      = 14,
};

struct WS_XML_READER_PROPERTY {
    WS_XML_READER_PROPERTY_ID id;
    void *value;
    ULONG valueSize;
};

struct WS_XML_READER_PROPERTIES {
    WS_XML_READER_PROPERTY *properties;
    ULONG propertyCount;
};

enum WS_XML_WRITER_PROPERTY_ID : uint32_t {
    WS_XML_WRITER_PROPERTY_MAX_DEPTH                           = 0,
    WS_XML_WRITER_PROPERTY_ALLOW_FRAGMENT                      = 1,
    WS_XML_WRITER_PROPERTY_MAX_ATTRIBUTES                      = 2,
    WS_XML_WRITER_PROPERTY_WRITE_DECLARATION                   = 3,
    WS_XML_WRITER_PROPERTY_INDENT                              = 4,
    WS_XML_WRITER_PROPERTY_BUFFER_TRIM_SIZE                    = 5,
    WS_XML_WRITER_PROPERTY_CHARSET                             = 6,
    WS_XML_WRITER_PROPERTY_BUFFERS                             = 7,
    WS_XML_WRITER_PROPERTY_BUFFER_MAX_SIZE                     = 8,
    WS_XML_WRITER_PROPERTY_BYTES                               = 9,
    WS_XML_WRITER_PROPERTY_IN_ATTRIBUTE                        = 10,
    WS_XML_WRITER_PROPERTY_MAX_MIME_PARTS_BUFFER_SIZE          = 11,
    WS_XML_WRITER_PROPERTY_INITIAL_BUFFER                      = 12,
    WS_XML_WRITER_PROPERTY_ALLOW_INVALID_CHARACTER_REFERENCES  = 13,
    WS_XML_WRITER_PROPERTY_MAX_NAMESPACES                      = 14,
    WS_XML_WRITER_PROPERTY_BYTES_WRITTEN                       = 15,
    WS_XML_WRITER_PROPERTY_BYTES_TO_CLOSE                      = 16,
    WS_XML_WRITER_PROPERTY_COMPRESS_EMPTY_ELEMENTS             = 17,
    WS_XML_WRITER_PROPERTY_EMIT_UNCOMPRESSED_EMPTY_ELEMENTS    = 18,
};

struct WS_XML_WRITER_PROPERTY {
    WS_XML_WRITER_PROPERTY_ID id;
    void *value;
    ULONG valueSize;
};

struct WS_XML_WRITER_PROPERTIES {
    WS_XML_WRITER_PROPERTY *properties;
    ULONG propertyCount;
};

enum WS_XML_READER_ENCODING_TYPE : uint32_t {
    WS_XML_READER_ENCODING_TYPE_TEXT   = 1,
    WS_XML_READER_ENCODING_TYPE_BINARY = 2,
    WS_XML_READER_ENCODING_TYPE_MTOM   = 3,
    WS_XML_READER_ENCODING_TYPE_RAW    = 4,
};

struct WS_XML_READER_ENCODING {
    WS_XML_READER_ENCODING_TYPE encodingType;
};

enum WS_XML_WRITER_ENCODING_TYPE : uint32_t {
    WS_XML_WRITER_ENCODING_TYPE_TEXT   = 1,
    WS_XML_WRITER_ENCODING_TYPE_BINARY = 2,
    WS_XML_WRITER_ENCODING_TYPE_MTOM   = 3,
    WS_XML_WRITER_ENCODING_TYPE_RAW    = 4,
};

struct WS_XML_WRITER_ENCODING {
    WS_XML_WRITER_ENCODING_TYPE encodingType;
};

enum WS_CHARSET : uint32_t {
    WS_CHARSET_AUTO    = 0,
    WS_CHARSET_UTF8    = 1,
    WS_CHARSET_UTF16LE = 2,
    WS_CHARSET_UTF16BE = 3,
};

struct WS_XML_READER_TEXT_ENCODING {
    WS_XML_READER_ENCODING encoding;
    WS_CHARSET charSet;
};

struct WS_XML_READER_BINARY_ENCODING {
    WS_XML_READER_ENCODING encoding;
    WS_XML_DICTIONARY *staticDictionary;
    WS_XML_DICTIONARY *dynamicDictionary;
};

struct WS_XML_READER_MTOM_ENCODING {
    WS_XML_READER_ENCODING encoding;
    WS_XML_READER_ENCODING *textEncoding;
    BOOL readMimeHeader;
    WS_STRING startInfo;
    WS_STRING boundary;
    WS_STRING startUri;
};

struct WS_XML_WRITER_TEXT_ENCODING {
    WS_XML_WRITER_ENCODING encoding;
    WS_CHARSET charSet;
};

struct WS_XML_WRITER_BINARY_ENCODING {
    WS_XML_WRITER_ENCODING encoding;
    WS_XML_DICTIONARY *staticDictionary;
    WS_DYNAMIC_STRING_CALLBACK dynamicStringCallback;
    void *dynamicStringCallbackState;
};

struct WS_XML_WRITER_MTOM_ENCODING {
    WS_XML_WRITER_ENCODING encoding;
    WS_XML_WRITER_ENCODING *textEncoding;
    BOOL writeMimeHeader;
    WS_STRING boundary;
    WS_STRING startInfo;
    WS_STRING startUri;
    ULONG maxInlineByteCount;
};

enum WS_XML_READER_INPUT_TYPE : uint32_t {
    WS_XML_READER_INPUT_TYPE_BUFFER = 1,
    WS_XML_READER_INPUT_TYPE_STREAM = 2,
};

enum WS_XML_WRITER_OUTPUT_TYPE : uint32_t {
    WS_XML_WRITER_OUTPUT_TYPE_BUFFER = 1,
    WS_XML_WRITER_OUTPUT_TYPE_STREAM = 2,
};

struct WS_XML_READER_INPUT {
    WS_XML_READER_INPUT_TYPE inputType;
};

struct WS_XML_WRITER_OUTPUT {
    WS_XML_WRITER_OUTPUT_TYPE outputType;
};

struct WS_XML_READER_BUFFER_INPUT {
    WS_XML_READER_INPUT input;
    void *encodedData;
    ULONG encodedDataSize;
};

struct WS_XML_READER_STREAM_INPUT {
    WS_XML_READER_INPUT input;
    WS_READ_CALLBACK readCallback;
    void *readCallbackState;
};

struct WS_XML_WRITER_BUFFER_OUTPUT {
    WS_XML_WRITER_OUTPUT output;
};

struct WS_XML_WRITER_STREAM_OUTPUT {
    WS_XML_WRITER_OUTPUT output;
    WS_WRITE_CALLBACK writeCallback;
    void *writeCallbackState;
};

/* ---- Canonicalization ---- */
enum WS_XML_CANONICALIZATION_ALGORITHM : uint32_t {
    WS_EXCLUSIVE_XML_CANONICALIZATION_ALGORITHM               = 0,
    WS_EXCLUSIVE_WITH_COMMENTS_XML_CANONICALIZATION_ALGORITHM = 1,
    WS_INCLUSIVE_XML_CANONICALIZATION_ALGORITHM               = 2,
    WS_INCLUSIVE_WITH_COMMENTS_XML_CANONICALIZATION_ALGORITHM = 3,
};

enum WS_XML_CANONICALIZATION_PROPERTY_ID : uint32_t {
    WS_XML_CANONICALIZATION_PROPERTY_ALGORITHM          = 0,
    WS_XML_CANONICALIZATION_PROPERTY_INCLUSIVE_PREFIXES = 1,
    WS_XML_CANONICALIZATION_PROPERTY_OMITTED_ELEMENT    = 2,
    WS_XML_CANONICALIZATION_PROPERTY_OUTPUT_BUFFER_SIZE = 3,
};

struct WS_XML_CANONICALIZATION_PROPERTY {
    WS_XML_CANONICALIZATION_PROPERTY_ID id;
    void *value;
    ULONG valueSize;
};

struct WS_XML_CANONICALIZATION_INCLUSIVE_PREFIXES {
    ULONG prefixCount;
    WS_XML_STRING *prefixes;
};

/* ---- XML Nodes & Text ---- */
enum WS_XML_NODE_TYPE : uint32_t {
    WS_XML_NODE_TYPE_ELEMENT     = 1,
    WS_XML_NODE_TYPE_TEXT        = 2,
    WS_XML_NODE_TYPE_END_ELEMENT = 3,
    WS_XML_NODE_TYPE_COMMENT     = 4,
    WS_XML_NODE_TYPE_CDATA       = 6,
    WS_XML_NODE_TYPE_END_CDATA   = 7,
    WS_XML_NODE_TYPE_EOF         = 8,
    WS_XML_NODE_TYPE_BOF         = 9,
};

struct WS_XML_NODE {
    WS_XML_NODE_TYPE nodeType;
};

enum WS_MOVE_TO : uint32_t {
    WS_MOVE_TO_ROOT_ELEMENT     = 0,
    WS_MOVE_TO_NEXT_ELEMENT     = 1,
    WS_MOVE_TO_PREVIOUS_ELEMENT = 2,
    WS_MOVE_TO_CHILD_ELEMENT    = 3,
    WS_MOVE_TO_END_ELEMENT      = 4,
    WS_MOVE_TO_PARENT_ELEMENT   = 5,
    WS_MOVE_TO_NEXT_NODE        = 6,
    WS_MOVE_TO_PREVIOUS_NODE    = 7,
    WS_MOVE_TO_FIRST_NODE       = 8,
    WS_MOVE_TO_BOF              = 9,
    WS_MOVE_TO_EOF              = 10,
    WS_MOVE_TO_CHILD_NODE       = 11,
};

enum WS_XML_TEXT_TYPE : uint32_t {
    WS_XML_TEXT_TYPE_UTF8      = 1,
    WS_XML_TEXT_TYPE_UTF16     = 2,
    WS_XML_TEXT_TYPE_BASE64    = 3,
    WS_XML_TEXT_TYPE_BOOL      = 4,
    WS_XML_TEXT_TYPE_INT32     = 5,
    WS_XML_TEXT_TYPE_INT64     = 6,
    WS_XML_TEXT_TYPE_UINT64    = 7,
    WS_XML_TEXT_TYPE_FLOAT     = 8,
    WS_XML_TEXT_TYPE_DOUBLE    = 9,
    WS_XML_TEXT_TYPE_DECIMAL   = 10,
    WS_XML_TEXT_TYPE_GUID      = 11,
    WS_XML_TEXT_TYPE_UNIQUE_ID = 12,
    WS_XML_TEXT_TYPE_DATETIME  = 13,
    WS_XML_TEXT_TYPE_TIMESPAN  = 14,
    WS_XML_TEXT_TYPE_QNAME     = 15,
    WS_XML_TEXT_TYPE_LIST      = 16,
};

struct WS_XML_TEXT {
    WS_XML_TEXT_TYPE textType;
};

struct WS_XML_UTF8_TEXT {
    WS_XML_TEXT text;
    WS_XML_STRING value;
};

struct WS_XML_UTF16_TEXT {
    WS_XML_TEXT text;
    BYTE *bytes;
    ULONG byteCount;
};

struct WS_XML_BASE64_TEXT {
    WS_XML_TEXT text;
    BYTE *bytes;
    ULONG length;
};

struct WS_XML_BOOL_TEXT {
    WS_XML_TEXT text;
    BOOL value;
};

struct WS_XML_INT32_TEXT {
    WS_XML_TEXT text;
    int32_t value;
};

struct WS_XML_INT64_TEXT {
    WS_XML_TEXT text;
    alignas(8) int64_t value;
};

struct WS_XML_UINT64_TEXT {
    WS_XML_TEXT text;
    alignas(8) uint64_t value;
};

struct WS_XML_FLOAT_TEXT {
    WS_XML_TEXT text;
    float value;
};

struct WS_XML_DOUBLE_TEXT {
    WS_XML_TEXT text;
    alignas(8) double value;
};

struct WS_XML_DECIMAL_TEXT {
    WS_XML_TEXT text;
    WS_DECIMAL value;
};

struct WS_XML_GUID_TEXT {
    WS_XML_TEXT text;
    GUID value;
};

struct WS_XML_UNIQUE_ID_TEXT {
    WS_XML_TEXT text;
    GUID value;
};

struct WS_XML_DATETIME_TEXT {
    WS_XML_TEXT text;
    WS_DATETIME value;
};

struct WS_XML_TIMESPAN_TEXT {
    WS_XML_TEXT text;
    WS_TIMESPAN value;
};

struct WS_XML_QNAME_TEXT {
    WS_XML_TEXT text;
    WS_XML_STRING *prefix;
    WS_XML_STRING *localName;
    WS_XML_STRING *ns;
};

struct WS_XML_LIST_TEXT {
    WS_XML_TEXT text;
    ULONG itemCount;
    WS_XML_TEXT **items;
};

struct WS_XML_ATTRIBUTE {
    BYTE singleQuote;
    BYTE isXmlNs;
    WS_XML_STRING *prefix;
    WS_XML_STRING *localName;
    WS_XML_STRING *ns;
    WS_XML_TEXT *value;
};

struct WS_XML_ELEMENT_NODE {
    WS_XML_NODE node;
    WS_XML_STRING *prefix;
    WS_XML_STRING *localName;
    WS_XML_STRING *ns;
    ULONG attributeCount;
    WS_XML_ATTRIBUTE **attributes;
    BOOL isEmpty;
};

struct WS_XML_TEXT_NODE {
    WS_XML_NODE node;
    WS_XML_TEXT *text;
};

struct WS_XML_COMMENT_NODE {
    WS_XML_NODE node;
    WS_XML_STRING value;
};

struct WS_XML_NODE_POSITION {
    WS_XML_BUFFER *buffer;
    void *node;
};

/* ---- Serialization descriptions ---- */
enum WS_TYPE_MAPPING : uint32_t {
    WS_ELEMENT_TYPE_MAPPING         = 1,
    WS_ATTRIBUTE_TYPE_MAPPING       = 2,
    WS_ELEMENT_CONTENT_TYPE_MAPPING = 3,
    WS_ANY_ELEMENT_TYPE_MAPPING     = 4,
};

enum WS_TYPE : uint32_t {
    WS_BOOL_TYPE             = 0,
    WS_INT8_TYPE             = 1,
    WS_INT16_TYPE            = 2,
    WS_INT32_TYPE            = 3,
    WS_INT64_TYPE            = 4,
    WS_UINT8_TYPE            = 5,
    WS_UINT16_TYPE           = 6,
    WS_UINT32_TYPE           = 7,
    WS_UINT64_TYPE           = 8,
    WS_FLOAT_TYPE            = 9,
    WS_DOUBLE_TYPE           = 10,
    WS_DECIMAL_TYPE          = 11,
    WS_DATETIME_TYPE         = 12,
    WS_TIMESPAN_TYPE         = 13,
    WS_GUID_TYPE             = 14,
    WS_UNIQUE_ID_TYPE        = 15,
    WS_STRING_TYPE           = 16,
    WS_WSZ_TYPE              = 17,
    WS_BYTES_TYPE            = 18,
    WS_XML_STRING_TYPE       = 19,
    WS_XML_QNAME_TYPE        = 20,
    WS_XML_BUFFER_TYPE       = 21,
    WS_CHAR_ARRAY_TYPE       = 22,
    WS_UTF8_ARRAY_TYPE       = 23,
    WS_BYTE_ARRAY_TYPE       = 24,
    WS_DESCRIPTION_TYPE      = 25,
    WS_STRUCT_TYPE           = 26,
    WS_CUSTOM_TYPE           = 27,
    WS_ENDPOINT_ADDRESS_TYPE = 28,
    WS_FAULT_TYPE            = 29,
    WS_VOID_TYPE             = 30,
    WS_ENUM_TYPE             = 31,
    WS_DURATION_TYPE         = 32,
    WS_UNION_TYPE            = 33,
    WS_ANY_ATTRIBUTES_TYPE   = 34,
};

enum WS_VALUE_TYPE : uint32_t {
    WS_BOOL_VALUE_TYPE     = 0,
    WS_INT8_VALUE_TYPE     = 1,
    WS_INT16_VALUE_TYPE    = 2,
    WS_INT32_VALUE_TYPE    = 3,
    WS_INT64_VALUE_TYPE    = 4,
    WS_UINT8_VALUE_TYPE    = 5,
    WS_UINT16_VALUE_TYPE   = 6,
    WS_UINT32_VALUE_TYPE   = 7,
    WS_UINT64_VALUE_TYPE   = 8,
    WS_FLOAT_VALUE_TYPE    = 9,
    WS_DOUBLE_VALUE_TYPE   = 10,
    WS_DECIMAL_VALUE_TYPE  = 11,
    WS_DATETIME_VALUE_TYPE = 12,
    WS_TIMESPAN_VALUE_TYPE = 13,
    WS_GUID_VALUE_TYPE     = 14,
    WS_DURATION_VALUE_TYPE = 15,
};

enum WS_READ_OPTION : uint32_t {
    WS_READ_REQUIRED_VALUE   = 1,
    WS_READ_REQUIRED_POINTER = 2,
    WS_READ_OPTIONAL_POINTER = 3,
    WS_READ_NILLABLE_POINTER = 4,
    WS_READ_NILLABLE_VALUE   = 5,
};

enum WS_WRITE_OPTION : uint32_t {
    WS_WRITE_REQUIRED_VALUE   = 1,
    WS_WRITE_REQUIRED_POINTER = 2,
    WS_WRITE_NILLABLE_VALUE   = 3,
    WS_WRITE_NILLABLE_POINTER = 4,
};

struct WS_BOOL_DESCRIPTION { BOOL value; };
struct WS_INT8_DESCRIPTION { int8_t minValue; int8_t maxValue; };
struct WS_INT16_DESCRIPTION { int16_t minValue; int16_t maxValue; };
struct WS_INT32_DESCRIPTION { int32_t minValue; int32_t maxValue; };
struct WS_INT64_DESCRIPTION { alignas(8) int64_t minValue; alignas(8) int64_t maxValue; };
struct WS_UINT8_DESCRIPTION { uint8_t minValue; uint8_t maxValue; };
struct WS_UINT16_DESCRIPTION { uint16_t minValue; uint16_t maxValue; };
struct WS_UINT32_DESCRIPTION { uint32_t minValue; uint32_t maxValue; };
struct WS_UINT64_DESCRIPTION { alignas(8) uint64_t minValue; alignas(8) uint64_t maxValue; };
struct WS_FLOAT_DESCRIPTION { float minValue; float maxValue; };
struct WS_DOUBLE_DESCRIPTION { alignas(8) double minValue; alignas(8) double maxValue; };
struct WS_DECIMAL_DESCRIPTION { WS_DECIMAL minValue; WS_DECIMAL maxValue; };
struct WS_DATETIME_DESCRIPTION { WS_DATETIME minValue; WS_DATETIME maxValue; };
struct WS_TIMESPAN_DESCRIPTION { WS_TIMESPAN minValue; WS_TIMESPAN maxValue; };
struct WS_DURATION_DESCRIPTION { WS_DURATION minValue; WS_DURATION maxValue; };
struct WS_GUID_DESCRIPTION { GUID value; };
struct WS_UNIQUE_ID_DESCRIPTION { ULONG minCharCount; ULONG maxCharCount; };
struct WS_STRING_DESCRIPTION { ULONG minCharCount; ULONG maxCharCount; };
struct WS_WSZ_DESCRIPTION { ULONG minCharCount; ULONG maxCharCount; };
struct WS_BYTES_DESCRIPTION { ULONG minByteCount; ULONG maxByteCount; };
struct WS_XML_STRING_DESCRIPTION { ULONG minByteCount; ULONG maxByteCount; };
struct WS_XML_QNAME_DESCRIPTION {
    ULONG minLocalNameByteCount;
    ULONG maxLocalNameByteCount;
    ULONG minNsByteCount;
    ULONG maxNsByteCount;
};
struct WS_CHAR_ARRAY_DESCRIPTION { ULONG minCharCount; ULONG maxCharCount; };
struct WS_UTF8_ARRAY_DESCRIPTION { ULONG minByteCount; ULONG maxByteCount; };
struct WS_BYTE_ARRAY_DESCRIPTION { ULONG minByteCount; ULONG maxByteCount; };

struct WS_ENUM_VALUE {
    int value;
    WS_XML_STRING *name;
};

struct WS_ENUM_DESCRIPTION {
    WS_ENUM_VALUE *values;
    ULONG valueCount;
    ULONG maxByteCount;
    ULONG *nameIndices;
};

enum WS_FIELD_MAPPING : uint32_t {
    WS_TYPE_ATTRIBUTE_FIELD_MAPPING            = 0,
    WS_ATTRIBUTE_FIELD_MAPPING                 = 1,
    WS_ELEMENT_FIELD_MAPPING                   = 2,
    WS_REPEATING_ELEMENT_FIELD_MAPPING         = 3,
    WS_TEXT_FIELD_MAPPING                      = 4,
    WS_NO_FIELD_MAPPING                        = 5,
    WS_XML_ATTRIBUTE_FIELD_MAPPING             = 6,
    WS_ELEMENT_CHOICE_FIELD_MAPPING            = 7,
    WS_REPEATING_ELEMENT_CHOICE_FIELD_MAPPING  = 8,
    WS_ANY_ELEMENT_FIELD_MAPPING               = 9,
    WS_REPEATING_ANY_ELEMENT_FIELD_MAPPING     = 10,
    WS_ANY_CONTENT_FIELD_MAPPING               = 11,
    WS_ANY_ATTRIBUTES_FIELD_MAPPING            = 12,
};

constexpr ULONG WS_FIELD_POINTER         = 0x01u;
constexpr ULONG WS_FIELD_OPTIONAL        = 0x02u;
constexpr ULONG WS_FIELD_NILLABLE        = 0x04u;
constexpr ULONG WS_FIELD_NILLABLE_ITEM   = 0x08u;
constexpr ULONG WS_FIELD_OTHER_NAMESPACE = 0x10u;

struct WS_DEFAULT_VALUE {
    void *value;
    ULONG valueSize;
};

struct WS_ITEM_RANGE {
    ULONG minItemCount;
    ULONG maxItemCount;
};

struct WS_FIELD_DESCRIPTION {
    WS_FIELD_MAPPING mapping;
    WS_XML_STRING *localName;
    WS_XML_STRING *ns;
    WS_TYPE type;
    void *typeDescription;
    ULONG offset;
    ULONG options;
    WS_DEFAULT_VALUE *defaultValue;
    ULONG countOffset;
    WS_XML_STRING *itemLocalName;
    WS_XML_STRING *itemNs;
    WS_ITEM_RANGE *itemRange;
};

constexpr ULONG WS_STRUCT_ABSTRACT                        = 0x01u;
constexpr ULONG WS_STRUCT_IGNORE_TRAILING_ELEMENT_CONTENT = 0x02u;
constexpr ULONG WS_STRUCT_IGNORE_UNHANDLED_ATTRIBUTES     = 0x04u;

struct WS_STRUCT_DESCRIPTION {
    ULONG size;
    ULONG alignment;
    WS_FIELD_DESCRIPTION **fields;
    ULONG fieldCount;
    WS_XML_STRING *typeLocalName;
    WS_XML_STRING *typeNs;
    WS_STRUCT_DESCRIPTION *parentType;
    WS_STRUCT_DESCRIPTION **subTypes;
    ULONG subTypeCount;
    ULONG structOptions;
};

struct WS_UNION_FIELD_DESCRIPTION {
    int value;
    WS_FIELD_DESCRIPTION field;
};

struct WS_UNION_DESCRIPTION {
    ULONG size;
    ULONG alignment;
    WS_UNION_FIELD_DESCRIPTION **fields;
    ULONG fieldCount;
    ULONG enumOffset;
    int noneEnumValue;
    ULONG *valueIndices;
};

using WS_READ_TYPE_CALLBACK = HRESULT (WINAPI *)(WS_XML_READER *reader, WS_TYPE_MAPPING typeMapping,
    const void *descriptionData, WS_HEAP *heap, void *value, ULONG valueSize, WS_ERROR *error);
using WS_WRITE_TYPE_CALLBACK = HRESULT (WINAPI *)(WS_XML_WRITER *writer, WS_TYPE_MAPPING typeMapping,
    const void *descriptionData, const void *value, ULONG valueSize, WS_ERROR *error);

using WS_IS_DEFAULT_VALUE_CALLBACK = HRESULT (WINAPI *)(const void *descriptionData, const void *value,
    const void *defaultValue, ULONG valueSize, BOOL *isDefault, WS_ERROR *error);

struct WS_CUSTOM_TYPE_DESCRIPTION {
    ULONG size;
    ULONG alignment;
    WS_READ_TYPE_CALLBACK readCallback;
    WS_WRITE_TYPE_CALLBACK writeCallback;
    void *descriptionData;
    WS_IS_DEFAULT_VALUE_CALLBACK isDefaultValueCallback;
};

struct WS_ATTRIBUTE_DESCRIPTION {
    WS_XML_STRING *attributeLocalName;
    WS_XML_STRING *attributeNs;
    WS_TYPE type;
    void *typeDescription;
};

struct WS_ELEMENT_DESCRIPTION {
    WS_XML_STRING *elementLocalName;
    WS_XML_STRING *elementNs;
    WS_TYPE type;
    void *typeDescription;
};

struct WS_ANY_ATTRIBUTE {
    WS_XML_STRING localName;
    WS_XML_STRING ns;
    WS_XML_TEXT *value;
};

struct WS_ANY_ATTRIBUTES {
    WS_ANY_ATTRIBUTE *attributes;
    ULONG attributeCount;
};

/* ---- URL ABI structs ---- */
enum WS_URL_SCHEME_TYPE : uint32_t {
    WS_URL_HTTP_SCHEME_TYPE    = 0,
    WS_URL_HTTPS_SCHEME_TYPE   = 1,
    WS_URL_NETTCP_SCHEME_TYPE  = 2,
    WS_URL_SOAPUDP_SCHEME_TYPE = 3,
    WS_URL_NETPIPE_SCHEME_TYPE = 4,
};

constexpr ULONG WS_URL_FLAGS_ALLOW_HOST_WILDCARDS = 0x1u;
constexpr ULONG WS_URL_FLAGS_NO_PATH_COLLAPSE     = 0x2u;
constexpr ULONG WS_URL_FLAGS_ZERO_TERMINATE       = 0x4u;

struct WS_URL {
    WS_URL_SCHEME_TYPE scheme;
};

struct WS_HTTP_URL {
    WS_URL url;
    WS_STRING host;
    USHORT port;
    WS_STRING portAsString;
    WS_STRING path;
    WS_STRING query;
    WS_STRING fragment;
};
using WS_HTTPS_URL   = WS_HTTP_URL;
using WS_NETTCP_URL  = WS_HTTP_URL;
using WS_SOAPUDP_URL = WS_HTTP_URL;
using WS_NETPIPE_URL = WS_HTTP_URL;

/* ---- Endpoint, Fault, Message, Channel, Listener, Proxy, Host, Metadata, Security ---- */
enum WS_ADDRESSING_VERSION : uint32_t {
    WS_ADDRESSING_VERSION_0_9       = 1,
    WS_ADDRESSING_VERSION_1_0       = 2,
    WS_ADDRESSING_VERSION_TRANSPORT = 3,
};

enum WS_ENVELOPE_VERSION : uint32_t {
    WS_ENVELOPE_VERSION_SOAP_1_1 = 1,
    WS_ENVELOPE_VERSION_SOAP_1_2 = 2,
    WS_ENVELOPE_VERSION_NONE     = 3,
};

constexpr ULONG WS_MUST_UNDERSTAND_HEADER_ATTRIBUTE = 0x1u;
constexpr ULONG WS_RELAY_HEADER_ATTRIBUTE           = 0x2u;

enum WS_ENDPOINT_IDENTITY_TYPE : uint32_t {
    WS_DNS_ENDPOINT_IDENTITY_TYPE     = 1,
    WS_UPN_ENDPOINT_IDENTITY_TYPE     = 2,
    WS_SPN_ENDPOINT_IDENTITY_TYPE     = 3,
    WS_RSA_ENDPOINT_IDENTITY_TYPE     = 4,
    WS_CERT_ENDPOINT_IDENTITY_TYPE    = 5,
    WS_UNKNOWN_ENDPOINT_IDENTITY_TYPE = 6,
};

struct WS_ENDPOINT_IDENTITY {
    WS_ENDPOINT_IDENTITY_TYPE identityType;
};

struct WS_ENDPOINT_ADDRESS {
    WS_STRING url;
    WS_XML_BUFFER *headers;
    WS_XML_BUFFER *extensions;
    WS_ENDPOINT_IDENTITY *identity;
};

enum WS_ENDPOINT_ADDRESS_EXTENSION_TYPE : uint32_t {
    WS_ENDPOINT_ADDRESS_EXTENSION_METADATA_ADDRESS = 1,
};

struct WS_FAULT_CODE {
    WS_XML_QNAME value;
    WS_FAULT_CODE *subCode;
};

struct WS_FAULT_REASON {
    WS_STRING text;
    WS_STRING lang;
};

struct WS_FAULT {
    WS_FAULT_CODE *code;
    WS_FAULT_REASON *reasons;
    ULONG reasonCount;
    WS_STRING actor;
    WS_STRING node;
    WS_XML_BUFFER *detail;
};

struct WS_FAULT_DESCRIPTION {
    WS_ENVELOPE_VERSION envelopeVersion;
};

struct WS_FAULT_DETAIL_DESCRIPTION {
    WS_XML_STRING *action;
    WS_ELEMENT_DESCRIPTION *detailElementDescription;
};

enum WS_MESSAGE_STATE : uint32_t {
    WS_MESSAGE_STATE_EMPTY       = 1,
    WS_MESSAGE_STATE_INITIALIZED = 2,
    WS_MESSAGE_STATE_READING     = 3,
    WS_MESSAGE_STATE_WRITING     = 4,
    WS_MESSAGE_STATE_DONE        = 5,
};

enum WS_MESSAGE_INITIALIZATION : uint32_t {
    WS_BLANK_MESSAGE     = 0,
    WS_DUPLICATE_MESSAGE = 1,
    WS_REQUEST_MESSAGE   = 2,
    WS_REPLY_MESSAGE     = 3,
    WS_FAULT_MESSAGE     = 4,
};

enum WS_HEADER_TYPE : uint32_t {
    WS_ACTION_HEADER     = 1,
    WS_TO_HEADER         = 2,
    WS_MESSAGE_ID_HEADER = 3,
    WS_RELATES_TO_HEADER = 4,
    WS_FROM_HEADER       = 5,
    WS_REPLY_TO_HEADER   = 6,
    WS_FAULT_TO_HEADER   = 7,
};

enum WS_REPEATING_HEADER_OPTION : uint32_t {
    WS_REPEATING_HEADER = 1,
    WS_SINGLETON_HEADER = 2,
};

enum WS_MESSAGE_PROPERTY_ID : uint32_t {
    WS_MESSAGE_PROPERTY_STATE                            = 0,
    WS_MESSAGE_PROPERTY_HEAP                             = 1,
    WS_MESSAGE_PROPERTY_ENVELOPE_VERSION                 = 2,
    WS_MESSAGE_PROPERTY_ADDRESSING_VERSION               = 3,
    WS_MESSAGE_PROPERTY_HEADER_BUFFER                    = 4,
    WS_MESSAGE_PROPERTY_HEADER_POSITION                  = 5,
    WS_MESSAGE_PROPERTY_BODY_READER                      = 6,
    WS_MESSAGE_PROPERTY_BODY_WRITER                      = 7,
    WS_MESSAGE_PROPERTY_IS_ADDRESSED                     = 8,
    WS_MESSAGE_PROPERTY_HEAP_PROPERTIES                  = 9,
    WS_MESSAGE_PROPERTY_XML_READER_PROPERTIES            = 10,
    WS_MESSAGE_PROPERTY_XML_WRITER_PROPERTIES            = 11,
    WS_MESSAGE_PROPERTY_IS_FAULT                         = 12,
    WS_MESSAGE_PROPERTY_MAX_PROCESSED_HEADERS            = 13,
    WS_MESSAGE_PROPERTY_USERNAME                         = 14,
    WS_MESSAGE_PROPERTY_ENCODED_CERT                     = 15,
    WS_MESSAGE_PROPERTY_TRANSPORT_SECURITY_WINDOWS_TOKEN = 16,
    WS_MESSAGE_PROPERTY_HTTP_HEADER_AUTH_WINDOWS_TOKEN   = 17,
    WS_MESSAGE_PROPERTY_MESSAGE_SECURITY_WINDOWS_TOKEN   = 18,
    WS_MESSAGE_PROPERTY_SAML_ASSERTION                   = 19,
    WS_MESSAGE_PROPERTY_SECURITY_CONTEXT                 = 20,
    WS_MESSAGE_PROPERTY_PROTECTION_LEVEL                 = 21,
};

struct WS_MESSAGE_PROPERTY {
    WS_MESSAGE_PROPERTY_ID id;
    void *value;
    ULONG valueSize;
};

struct WS_MESSAGE_PROPERTIES {
    WS_MESSAGE_PROPERTY *properties;
    ULONG propertyCount;
};

struct WS_MESSAGE_DESCRIPTION {
    WS_XML_STRING *action;
    WS_ELEMENT_DESCRIPTION *bodyElementDescription;
};

enum WS_CHANNEL_TYPE : uint32_t {
    WS_CHANNEL_TYPE_INPUT          = 0x01,
    WS_CHANNEL_TYPE_OUTPUT         = 0x02,
    WS_CHANNEL_TYPE_SESSION        = 0x04,
    WS_CHANNEL_TYPE_INPUT_SESSION  = 0x05,
    WS_CHANNEL_TYPE_OUTPUT_SESSION = 0x06,
    WS_CHANNEL_TYPE_DUPLEX         = 0x03,
    WS_CHANNEL_TYPE_DUPLEX_SESSION = 0x07,
    WS_CHANNEL_TYPE_REQUEST        = 0x08,
    WS_CHANNEL_TYPE_REPLY          = 0x10,
};

enum WS_ENCODING : uint32_t {
    WS_ENCODING_XML_BINARY_1         = 0,
    WS_ENCODING_XML_BINARY_SESSION_1 = 1,
    WS_ENCODING_XML_MTOM_UTF8        = 2,
    WS_ENCODING_XML_MTOM_UTF16BE     = 3,
    WS_ENCODING_XML_MTOM_UTF16LE     = 4,
    WS_ENCODING_XML_UTF8             = 5,
    WS_ENCODING_XML_UTF16BE          = 6,
    WS_ENCODING_XML_UTF16LE          = 7,
    WS_ENCODING_RAW                  = 8,
};

enum WS_CHANNEL_STATE : uint32_t {
    WS_CHANNEL_STATE_CREATED   = 0,
    WS_CHANNEL_STATE_OPENING   = 1,
    WS_CHANNEL_STATE_ACCEPTING = 2,
    WS_CHANNEL_STATE_OPEN      = 3,
    WS_CHANNEL_STATE_FAULTED   = 4,
    WS_CHANNEL_STATE_CLOSING   = 5,
    WS_CHANNEL_STATE_CLOSED    = 6,
};

enum WS_CHANNEL_BINDING : uint32_t {
    WS_HTTP_CHANNEL_BINDING      = 0,
    WS_TCP_CHANNEL_BINDING       = 1,
    WS_UDP_CHANNEL_BINDING       = 2,
    WS_CUSTOM_CHANNEL_BINDING    = 3,
    WS_NAMEDPIPE_CHANNEL_BINDING = 4,
};

enum WS_CHANNEL_PROPERTY_ID : uint32_t {
    WS_CHANNEL_PROPERTY_MAX_BUFFERED_MESSAGE_SIZE            = 0,
    WS_CHANNEL_PROPERTY_MAX_STREAMED_MESSAGE_SIZE            = 1,
    WS_CHANNEL_PROPERTY_MAX_STREAMED_START_SIZE              = 2,
    WS_CHANNEL_PROPERTY_MAX_STREAMED_FLUSH_SIZE              = 3,
    WS_CHANNEL_PROPERTY_ENCODING                             = 4,
    WS_CHANNEL_PROPERTY_ENVELOPE_VERSION                     = 5,
    WS_CHANNEL_PROPERTY_ADDRESSING_VERSION                   = 6,
    WS_CHANNEL_PROPERTY_MAX_SESSION_DICTIONARY_SIZE          = 7,
    WS_CHANNEL_PROPERTY_STATE                                = 8,
    WS_CHANNEL_PROPERTY_ASYNC_CALLBACK_MODEL                 = 9,
    WS_CHANNEL_PROPERTY_IP_VERSION                           = 10,
    WS_CHANNEL_PROPERTY_RESOLVE_TIMEOUT                      = 11,
    WS_CHANNEL_PROPERTY_CONNECT_TIMEOUT                      = 12,
    WS_CHANNEL_PROPERTY_SEND_TIMEOUT                         = 13,
    WS_CHANNEL_PROPERTY_RECEIVE_RESPONSE_TIMEOUT             = 14,
    WS_CHANNEL_PROPERTY_RECEIVE_TIMEOUT                      = 15,
    WS_CHANNEL_PROPERTY_CLOSE_TIMEOUT                        = 16,
    WS_CHANNEL_PROPERTY_ENABLE_TIMEOUTS                      = 17,
    WS_CHANNEL_PROPERTY_TRANSFER_MODE                        = 18,
    WS_CHANNEL_PROPERTY_MULTICAST_INTERFACE                  = 19,
    WS_CHANNEL_PROPERTY_MULTICAST_HOPS                       = 20,
    WS_CHANNEL_PROPERTY_REMOTE_ADDRESS                       = 21,
    WS_CHANNEL_PROPERTY_REMOTE_IP_ADDRESS                    = 22,
    WS_CHANNEL_PROPERTY_HTTP_CONNECTION_ID                   = 23,
    WS_CHANNEL_PROPERTY_CUSTOM_CHANNEL_CALLBACKS             = 24,
    WS_CHANNEL_PROPERTY_CUSTOM_CHANNEL_PARAMETERS            = 25,
    WS_CHANNEL_PROPERTY_CUSTOM_CHANNEL_INSTANCE              = 26,
    WS_CHANNEL_PROPERTY_TRANSPORT_URL                        = 27,
    WS_CHANNEL_PROPERTY_NO_DELAY                             = 28,
    WS_CHANNEL_PROPERTY_SEND_KEEP_ALIVES                     = 29,
    WS_CHANNEL_PROPERTY_KEEP_ALIVE_TIME                      = 30,
    WS_CHANNEL_PROPERTY_KEEP_ALIVE_INTERVAL                  = 31,
    WS_CHANNEL_PROPERTY_MAX_HTTP_SERVER_CONNECTIONS          = 32,
    WS_CHANNEL_PROPERTY_IS_SESSION_SHUT_DOWN                 = 33,
    WS_CHANNEL_PROPERTY_CHANNEL_TYPE                         = 34,
    WS_CHANNEL_PROPERTY_TRIM_BUFFERED_MESSAGE_SIZE           = 35,
    WS_CHANNEL_PROPERTY_ENCODER                              = 36,
    WS_CHANNEL_PROPERTY_DECODER                              = 37,
    WS_CHANNEL_PROPERTY_PROTECTION_LEVEL                     = 38,
    WS_CHANNEL_PROPERTY_COOKIE_MODE                          = 39,
    WS_CHANNEL_PROPERTY_HTTP_PROXY_SETTING_MODE              = 40,
    WS_CHANNEL_PROPERTY_CUSTOM_HTTP_PROXY                    = 41,
    WS_CHANNEL_PROPERTY_HTTP_MESSAGE_MAPPING                 = 42,
    WS_CHANNEL_PROPERTY_ENABLE_HTTP_REDIRECT                 = 43,
    WS_CHANNEL_PROPERTY_HTTP_REDIRECT_CALLBACK_CONTEXT       = 44,
    WS_CHANNEL_PROPERTY_FAULTS_AS_ERRORS                     = 45,
    WS_CHANNEL_PROPERTY_ALLOW_UNSECURED_FAULTS               = 46,
    WS_CHANNEL_PROPERTY_HTTP_SERVER_SPN                      = 47,
    WS_CHANNEL_PROPERTY_HTTP_PROXY_SPN                       = 48,
    WS_CHANNEL_PROPERTY_MAX_HTTP_REQUEST_HEADERS_BUFFER_SIZE = 49,
};

struct WS_CHANNEL_PROPERTY {
    WS_CHANNEL_PROPERTY_ID id;
    void *value;
    ULONG valueSize;
};

struct WS_CHANNEL_PROPERTIES {
    WS_CHANNEL_PROPERTY *properties;
    ULONG propertyCount;
};

enum WS_IP_VERSION : uint32_t {
    WS_IP_VERSION_4    = 1,
    WS_IP_VERSION_6    = 2,
    WS_IP_VERSION_AUTO = 3,
};

enum WS_TRANSFER_MODE : uint32_t {
    WS_BUFFERED_TRANSFER_MODE        = 0,
    WS_STREAMED_INPUT_TRANSFER_MODE  = 1,
    WS_STREAMED_OUTPUT_TRANSFER_MODE = 2,
    WS_STREAMED_TRANSFER_MODE        = 3,
};

enum WS_PROTECTION_LEVEL : uint32_t {
    WS_PROTECTION_LEVEL_NONE             = 1,
    WS_PROTECTION_LEVEL_SIGN             = 2,
    WS_PROTECTION_LEVEL_SIGN_AND_ENCRYPT = 3,
};

enum WS_RECEIVE_OPTION : uint32_t {
    WS_RECEIVE_REQUIRED_MESSAGE = 1,
    WS_RECEIVE_OPTIONAL_MESSAGE = 2,
};

struct WS_HTTP_HEADER_MAPPING {
    WS_XML_STRING headerName;
    ULONG headerMappingOptions;
};

struct WS_HTTP_MESSAGE_MAPPING {
    ULONG requestMappingOptions;
    ULONG responseMappingOptions;
    WS_HTTP_HEADER_MAPPING **requestHeaderMappings;
    ULONG requestHeaderMappingCount;
    WS_HTTP_HEADER_MAPPING **responseHeaderMappings;
    ULONG responseHeaderMappingCount;
};

using WS_CREATE_CHANNEL_CALLBACK = HRESULT (WINAPI *)(WS_CHANNEL_TYPE, const void *, ULONG, void **, WS_ERROR *);
using WS_FREE_CHANNEL_CALLBACK = void (WINAPI *)(void *);
using WS_RESET_CHANNEL_CALLBACK = HRESULT (WINAPI *)(void *, WS_ERROR *);
using WS_OPEN_CHANNEL_CALLBACK = HRESULT (WINAPI *)(void *, const WS_ENDPOINT_ADDRESS *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
using WS_CLOSE_CHANNEL_CALLBACK = HRESULT (WINAPI *)(void *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
using WS_ABORT_CHANNEL_CALLBACK = HRESULT (WINAPI *)(void *, WS_ERROR *);
using WS_GET_CHANNEL_PROPERTY_CALLBACK = HRESULT (WINAPI *)(void *, WS_CHANNEL_PROPERTY_ID, void *, ULONG, WS_ERROR *);
using WS_SET_CHANNEL_PROPERTY_CALLBACK = HRESULT (WINAPI *)(void *, WS_CHANNEL_PROPERTY_ID, const void *, ULONG, WS_ERROR *);
using WS_WRITE_MESSAGE_START_CALLBACK = HRESULT (WINAPI *)(void *, WS_MESSAGE *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
using WS_WRITE_MESSAGE_END_CALLBACK = HRESULT (WINAPI *)(void *, WS_MESSAGE *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
using WS_READ_MESSAGE_START_CALLBACK = HRESULT (WINAPI *)(void *, WS_MESSAGE *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
using WS_READ_MESSAGE_END_CALLBACK = HRESULT (WINAPI *)(void *, WS_MESSAGE *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
using WS_ABANDON_MESSAGE_CALLBACK = HRESULT (WINAPI *)(void *, WS_MESSAGE *, WS_ERROR *);
using WS_SHUTDOWN_SESSION_CHANNEL_CALLBACK = HRESULT (WINAPI *)(void *, const WS_ASYNC_CONTEXT *, WS_ERROR *);

struct WS_CUSTOM_CHANNEL_CALLBACKS {
    WS_CREATE_CHANNEL_CALLBACK createChannelCallback;
    WS_FREE_CHANNEL_CALLBACK freeChannelCallback;
    WS_RESET_CHANNEL_CALLBACK resetChannelCallback;
    WS_OPEN_CHANNEL_CALLBACK openChannelCallback;
    WS_CLOSE_CHANNEL_CALLBACK closeChannelCallback;
    WS_ABORT_CHANNEL_CALLBACK abortChannelCallback;
    WS_GET_CHANNEL_PROPERTY_CALLBACK getChannelPropertyCallback;
    WS_SET_CHANNEL_PROPERTY_CALLBACK setChannelPropertyCallback;
    WS_WRITE_MESSAGE_START_CALLBACK writeMessageStartCallback;
    WS_WRITE_MESSAGE_END_CALLBACK writeMessageEndCallback;
    WS_READ_MESSAGE_START_CALLBACK readMessageStartCallback;
    WS_READ_MESSAGE_END_CALLBACK readMessageEndCallback;
    WS_ABANDON_MESSAGE_CALLBACK abandonMessageCallback;
    WS_SHUTDOWN_SESSION_CHANNEL_CALLBACK shutdownSessionChannelCallback;
};

struct WS_SECURITY_BINDING_PROPERTY {
    ULONG id;
    void *value;
    ULONG valueSize;
};

struct WS_SECURITY_BINDING_PROPERTIES {
    WS_SECURITY_BINDING_PROPERTY *properties;
    ULONG propertyCount;
};

struct WS_SECURITY_BINDING {
    ULONG bindingType;
    WS_SECURITY_BINDING_PROPERTY *properties;
    ULONG propertyCount;
};

struct WS_SECURITY_PROPERTY {
    ULONG id;
    void *value;
    ULONG valueSize;
};

struct WS_SECURITY_PROPERTIES {
    WS_SECURITY_PROPERTY *properties;
    ULONG propertyCount;
};

struct WS_SECURITY_DESCRIPTION {
    WS_SECURITY_BINDING **securityBindings;
    ULONG securityBindingCount;
    WS_SECURITY_PROPERTY *properties;
    ULONG propertyCount;
};

enum WS_BINDING_TEMPLATE_TYPE : uint32_t {
    WS_HTTP_BINDING_TEMPLATE_TYPE                                   = 0,
    WS_HTTP_SSL_BINDING_TEMPLATE_TYPE                               = 1,
    WS_HTTP_HEADER_AUTH_BINDING_TEMPLATE_TYPE                       = 2,
    WS_HTTP_SSL_HEADER_AUTH_BINDING_TEMPLATE_TYPE                   = 3,
    WS_HTTP_SSL_USERNAME_BINDING_TEMPLATE_TYPE                      = 4,
    WS_HTTP_SSL_KERBEROS_APREQ_BINDING_TEMPLATE_TYPE                = 5,
    WS_TCP_BINDING_TEMPLATE_TYPE                                    = 6,
    WS_TCP_SSPI_BINDING_TEMPLATE_TYPE                               = 7,
    WS_TCP_SSPI_USERNAME_BINDING_TEMPLATE_TYPE                      = 8,
    WS_TCP_SSPI_KERBEROS_APREQ_BINDING_TEMPLATE_TYPE                = 9,
    WS_HTTP_SSL_USERNAME_SECURITY_CONTEXT_BINDING_TEMPLATE_TYPE     = 10,
    WS_HTTP_SSL_KERBEROS_APREQ_SECURITY_CONTEXT_BINDING_TEMPLATE_TYPE = 11,
    WS_TCP_SSPI_USERNAME_SECURITY_CONTEXT_BINDING_TEMPLATE_TYPE     = 12,
    WS_TCP_SSPI_KERBEROS_APREQ_SECURITY_CONTEXT_BINDING_TEMPLATE_TYPE = 13,
};

struct WS_HTTP_BINDING_TEMPLATE {
    WS_CHANNEL_PROPERTIES channelProperties;
};

struct WS_CERT_CREDENTIAL {
    ULONG credentialType;
};

struct WS_SSL_TRANSPORT_SECURITY_BINDING_TEMPLATE {
    WS_SECURITY_BINDING_PROPERTIES securityBindingProperties;
    WS_CERT_CREDENTIAL *localCertCredential;
};

struct WS_HTTP_SSL_BINDING_TEMPLATE {
    WS_CHANNEL_PROPERTIES channelProperties;
    WS_SECURITY_PROPERTIES securityProperties;
    WS_SSL_TRANSPORT_SECURITY_BINDING_TEMPLATE sslTransportSecurityBinding;
};

enum WS_SECURITY_BINDING_TYPE : uint32_t {   /* (from 1, as in Microsoft's header; MinGW's counts from 0) */
    WS_SSL_TRANSPORT_SECURITY_BINDING_TYPE            = 1,
    WS_TCP_SSPI_TRANSPORT_SECURITY_BINDING_TYPE       = 2,
    WS_HTTP_HEADER_AUTH_SECURITY_BINDING_TYPE         = 3,
    WS_USERNAME_MESSAGE_SECURITY_BINDING_TYPE         = 4,
    WS_KERBEROS_APREQ_MESSAGE_SECURITY_BINDING_TYPE   = 5,
    WS_XML_TOKEN_MESSAGE_SECURITY_BINDING_TYPE        = 6,
    WS_SAML_MESSAGE_SECURITY_BINDING_TYPE             = 7,
    WS_SECURITY_CONTEXT_MESSAGE_SECURITY_BINDING_TYPE = 8,
    WS_NAMEDPIPE_SSPI_TRANSPORT_SECURITY_BINDING_TYPE = 9,
};

struct WS_SSL_TRANSPORT_SECURITY_BINDING {
    WS_SECURITY_BINDING binding;
    WS_CERT_CREDENTIAL *localCertCredential;
};

struct WS_USERNAME_MESSAGE_SECURITY_BINDING {
    WS_SECURITY_BINDING binding;
    ULONG bindingUsage;
    void *clientCredential, *passwordValidator, *passwordValidatorCallbackState;
};

enum : ULONG {   /* WS_SECURITY_PROPERTY_ID and WS_SECURITY_BINDING_PROPERTY_ID, those that are read */
    WS_SECURITY_PROPERTY_TRANSPORT_PROTECTION_LEVEL            = 1,
    WS_SECURITY_PROPERTY_EXTENDED_PROTECTION_POLICY            = 10,
    WS_SECURITY_PROPERTY_SERVICE_IDENTITIES                    = 12,   /* (the last) */
    WS_SECURITY_BINDING_PROPERTY_HTTP_HEADER_AUTH_SCHEME       = 6,    /* 1 none, 2 basic, 4 digest, 8 NTLM, 16 negotiate, 32 passport */
    WS_SECURITY_BINDING_PROPERTY_HTTP_HEADER_AUTH_TARGET       = 7,    /* 1 service, 2 proxy */
    WS_SECURITY_BINDING_PROPERTY_CERT_FAILURES_TO_IGNORE       = 20,
    WS_SECURITY_BINDING_PROPERTY_DISABLE_CERT_REVOCATION_CHECK = 21,
    WS_SECURITY_BINDING_PROPERTY_DISALLOWED_SECURE_PROTOCOLS   = 22,
    WS_SECURITY_BINDING_PROPERTY_CERTIFICATE_VALIDATION_CALLBACK_CONTEXT = 23,
    WS_EXTENDED_PROTECTION_POLICY_ALWAYS                       = 3,
};

struct WS_HTTP_POLICY_DESCRIPTION {
    WS_CHANNEL_PROPERTIES channelProperties;
};

/* ---- Listener ---- */
enum WS_LISTENER_STATE : uint32_t {
    WS_LISTENER_STATE_CREATED = 0,
    WS_LISTENER_STATE_OPENING = 1,
    WS_LISTENER_STATE_OPEN    = 2,
    WS_LISTENER_STATE_FAULTED = 3,
    WS_LISTENER_STATE_CLOSING = 4,
    WS_LISTENER_STATE_CLOSED  = 5,
};

enum WS_LISTENER_PROPERTY_ID : uint32_t {
    WS_LISTENER_PROPERTY_LISTEN_BACKLOG                 = 0,
    WS_LISTENER_PROPERTY_IP_VERSION                     = 1,
    WS_LISTENER_PROPERTY_STATE                          = 2,
    WS_LISTENER_PROPERTY_ASYNC_CALLBACK_MODEL           = 3,
    WS_LISTENER_PROPERTY_CHANNEL_TYPE                   = 4,
    WS_LISTENER_PROPERTY_CHANNEL_BINDING                = 5,
    WS_LISTENER_PROPERTY_CONNECT_TIMEOUT                = 6,
    WS_LISTENER_PROPERTY_IS_MULTICAST                   = 7,
    WS_LISTENER_PROPERTY_MULTICAST_INTERFACES           = 8,
    WS_LISTENER_PROPERTY_MULTICAST_LOOPBACK             = 9,
    WS_LISTENER_PROPERTY_CLOSE_TIMEOUT                  = 10,
    WS_LISTENER_PROPERTY_TO_HEADER_MATCHING_OPTIONS     = 11,
    WS_LISTENER_PROPERTY_TRANSPORT_URL_MATCHING_OPTIONS = 12,
    WS_LISTENER_PROPERTY_CUSTOM_LISTENER_CALLBACKS      = 13,
    WS_LISTENER_PROPERTY_CUSTOM_LISTENER_PARAMETERS     = 14,
    WS_LISTENER_PROPERTY_CUSTOM_LISTENER_INSTANCE       = 15,
    WS_LISTENER_PROPERTY_DISALLOWED_USER_AGENT          = 16,
};

struct WS_LISTENER_PROPERTY {
    WS_LISTENER_PROPERTY_ID id;
    void *value;
    ULONG valueSize;
};

using WS_CREATE_LISTENER_CALLBACK = HRESULT (WINAPI *)(WS_CHANNEL_TYPE, const void *, ULONG, void **, WS_ERROR *);
using WS_FREE_LISTENER_CALLBACK = void (WINAPI *)(void *);
using WS_RESET_LISTENER_CALLBACK = HRESULT (WINAPI *)(void *, WS_ERROR *);
using WS_OPEN_LISTENER_CALLBACK = HRESULT (WINAPI *)(void *, const WS_STRING *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
using WS_CLOSE_LISTENER_CALLBACK = HRESULT (WINAPI *)(void *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
using WS_ABORT_LISTENER_CALLBACK = HRESULT (WINAPI *)(void *, WS_ERROR *);
using WS_GET_LISTENER_PROPERTY_CALLBACK = HRESULT (WINAPI *)(void *, WS_LISTENER_PROPERTY_ID, void *, ULONG, WS_ERROR *);
using WS_SET_LISTENER_PROPERTY_CALLBACK = HRESULT (WINAPI *)(void *, WS_LISTENER_PROPERTY_ID, const void *, ULONG, WS_ERROR *);
using WS_CREATE_CHANNEL_FOR_LISTENER_CALLBACK = HRESULT (WINAPI *)(void *, const void *, ULONG, void **, WS_ERROR *);
using WS_ACCEPT_CHANNEL_CALLBACK = HRESULT (WINAPI *)(void *, void *, const WS_ASYNC_CONTEXT *, WS_ERROR *);

struct WS_CUSTOM_LISTENER_CALLBACKS {
    WS_CREATE_LISTENER_CALLBACK createListenerCallback;
    WS_FREE_LISTENER_CALLBACK freeListenerCallback;
    WS_RESET_LISTENER_CALLBACK resetListenerCallback;
    WS_OPEN_LISTENER_CALLBACK openListenerCallback;
    WS_CLOSE_LISTENER_CALLBACK closeListenerCallback;
    WS_ABORT_LISTENER_CALLBACK abortListenerCallback;
    WS_GET_LISTENER_PROPERTY_CALLBACK getListenerPropertyCallback;
    WS_SET_LISTENER_PROPERTY_CALLBACK setListenerPropertyCallback;
    WS_CREATE_CHANNEL_FOR_LISTENER_CALLBACK createChannelForListenerCallback;
    WS_ACCEPT_CHANNEL_CALLBACK acceptChannelCallback;
};

/* ---- Service Proxy & Operation ---- */
enum WS_SERVICE_PROXY_STATE : uint32_t {
    WS_SERVICE_PROXY_STATE_CREATED = 0,
    WS_SERVICE_PROXY_STATE_OPENING = 1,
    WS_SERVICE_PROXY_STATE_OPEN    = 2,
    WS_SERVICE_PROXY_STATE_CLOSING = 3,
    WS_SERVICE_PROXY_STATE_CLOSED  = 4,
    WS_SERVICE_PROXY_STATE_FAULTED = 5,
};

enum WS_PROXY_PROPERTY_ID : uint32_t {
    WS_PROXY_PROPERTY_CALL_TIMEOUT       = 0,
    WS_PROXY_PROPERTY_MESSAGE_PROPERTIES = 1,
    WS_PROXY_PROPERTY_MAX_CALL_POOL_SIZE = 2,
    WS_PROXY_PROPERTY_STATE              = 3,
    WS_PROXY_PROPERTY_MAX_PENDING_CALLS  = 4,
    WS_PROXY_PROPERTY_MAX_CLOSE_TIMEOUT  = 5,
    WS_PROXY_FAULT_LANG_ID               = 6,
};

struct WS_PROXY_PROPERTY {
    WS_PROXY_PROPERTY_ID id;
    void *value;
    ULONG valueSize;
};

enum WS_PARAMETER_TYPE : uint32_t {
    WS_PARAMETER_TYPE_NORMAL      = 0,
    WS_PARAMETER_TYPE_ARRAY       = 1,
    WS_PARAMETER_TYPE_ARRAY_COUNT = 2,
    WS_PARAMETER_TYPE_MESSAGES    = 3,
};

struct WS_PARAMETER_DESCRIPTION {
    WS_PARAMETER_TYPE parameterType;
    USHORT inputMessageIndex;
    USHORT outputMessageIndex;
};

using WS_SERVICE_STUB_CALLBACK = HRESULT (WINAPI *)(const WS_OPERATION_CONTEXT *, void *, const void *,
    const WS_ASYNC_CONTEXT *, WS_ERROR *);

enum WS_OPERATION_STYLE : uint32_t {
    WS_NON_RPC_LITERAL_OPERATION = 0,
    WS_RPC_LITERAL_OPERATION     = 1,
};

struct WS_OPERATION_DESCRIPTION {
    ULONG versionInfo;
    WS_MESSAGE_DESCRIPTION *inputMessageDescription;
    WS_MESSAGE_DESCRIPTION *outputMessageDescription;
    ULONG inputMessageOptions;
    ULONG outputMessageOptions;
    USHORT parameterCount;
    WS_PARAMETER_DESCRIPTION *parameterDescription;
    WS_SERVICE_STUB_CALLBACK stubCallback;
    WS_OPERATION_STYLE style;
};

enum WS_CALL_PROPERTY_ID : uint32_t {
    WS_CALL_PROPERTY_CHECK_MUST_UNDERSTAND   = 0,
    WS_CALL_PROPERTY_SEND_MESSAGE_CONTEXT    = 1,
    WS_CALL_PROPERTY_RECEIVE_MESSAGE_CONTEXT = 2,
    WS_CALL_PROPERTY_CALL_ID                 = 3,
};

struct WS_CALL_PROPERTY {
    WS_CALL_PROPERTY_ID id;
    void *value;
    ULONG valueSize;
};

struct WS_PROXY_MESSAGE_CALLBACK_CONTEXT {
    HRESULT (WINAPI *callback)(WS_MESSAGE *, WS_HEAP *, void *, WS_ERROR *);
    void *state;
};

/* ---- Service Host & Endpoint & Operation Context ---- */
enum WS_SERVICE_HOST_STATE : uint32_t {
    WS_SERVICE_HOST_STATE_CREATED = 0,
    WS_SERVICE_HOST_STATE_OPENING = 1,
    WS_SERVICE_HOST_STATE_OPEN    = 2,
    WS_SERVICE_HOST_STATE_CLOSING = 3,
    WS_SERVICE_HOST_STATE_CLOSED  = 4,
    WS_SERVICE_HOST_STATE_FAULTED = 5,
};

enum WS_SERVICE_PROPERTY_ID : uint32_t {
    WS_SERVICE_PROPERTY_HOST_USER_STATE              = 0,
    WS_SERVICE_PROPERTY_FAULT_DISCLOSURE             = 1,
    WS_SERVICE_PROPERTY_FAULT_LANGID                 = 2,
    WS_SERVICE_PROPERTY_HOST_STATE                   = 3,
    WS_SERVICE_PROPERTY_METADATA                     = 4,
    WS_SERVICE_PROPERTY_CLOSE_TIMEOUT                = 5,
};

struct WS_SERVICE_PROPERTY {
    WS_SERVICE_PROPERTY_ID id;
    void *value;
    ULONG valueSize;
};

struct WS_SERVICE_ENDPOINT_PROPERTY {
    ULONG id;
    void *value;
    ULONG valueSize;
};

struct WS_CONTRACT_DESCRIPTION {
    ULONG operationCount;
    WS_OPERATION_DESCRIPTION **operations;
};

using WS_SERVICE_MESSAGE_RECEIVE_CALLBACK = HRESULT (WINAPI *)(const WS_OPERATION_CONTEXT *,
    const WS_ASYNC_CONTEXT *, WS_ERROR *);
using WS_SERVICE_SECURITY_CALLBACK = HRESULT (WINAPI *)(const WS_OPERATION_CONTEXT *, BOOL *, WS_ERROR *);

struct WS_SERVICE_CONTRACT {
    const WS_CONTRACT_DESCRIPTION *contractDescription;
    WS_SERVICE_MESSAGE_RECEIVE_CALLBACK defaultMessageHandlerCallback;
    const void *methodTable;
};

struct WS_SERVICE_ENDPOINT {
    WS_ENDPOINT_ADDRESS address;
    WS_CHANNEL_BINDING channelBinding;
    WS_CHANNEL_TYPE channelType;
    const WS_SECURITY_DESCRIPTION *securityDescription;
    const WS_SERVICE_CONTRACT *contract;
    WS_SERVICE_SECURITY_CALLBACK authorizationCallback;
    const WS_SERVICE_ENDPOINT_PROPERTY *properties;
    ULONG propertyCount;
    WS_CHANNEL_PROPERTIES channelProperties;
};

enum WS_OPERATION_CONTEXT_PROPERTY_ID : uint32_t {
    WS_OPERATION_CONTEXT_PROPERTY_CHANNEL               = 0,
    WS_OPERATION_CONTEXT_PROPERTY_CONTRACT_DESCRIPTION  = 1,
    WS_OPERATION_CONTEXT_PROPERTY_HOST_USER_STATE       = 2,
    WS_OPERATION_CONTEXT_PROPERTY_CHANNEL_USER_STATE    = 3,
    WS_OPERATION_CONTEXT_PROPERTY_INPUT_MESSAGE         = 4,
    WS_OPERATION_CONTEXT_PROPERTY_OUTPUT_MESSAGE        = 5,
    WS_OPERATION_CONTEXT_PROPERTY_HEAP                  = 6,
    WS_OPERATION_CONTEXT_PROPERTY_LISTENER              = 7,
    WS_OPERATION_CONTEXT_PROPERTY_ENDPOINT_ADDRESS      = 8,
};

enum WS_OPERATION_CANCEL_REASON : uint32_t {
    WS_OPERATION_CANCEL_REASON_HOST_ABORT    = 0,
    WS_OPERATION_CANCEL_REASON_CHANNEL_FAULT = 1,
};

using WS_OPERATION_CANCEL_CALLBACK = void (WINAPI *)(WS_OPERATION_CANCEL_REASON reason, void *state);
using WS_OPERATION_FREE_STATE_CALLBACK = void (WINAPI *)(void *state);

/* ---- Metadata & Policy ---- */
enum WS_METADATA_STATE : uint32_t {
    WS_METADATA_STATE_CREATED  = 1,
    WS_METADATA_STATE_RESOLVED = 2,
    WS_METADATA_STATE_FAULTED  = 3,
};

enum WS_METADATA_PROPERTY_ID : uint32_t {
    WS_METADATA_PROPERTY_STATE                 = 1,
    WS_METADATA_PROPERTY_HEAP_PROPERTIES       = 2,
    WS_METADATA_PROPERTY_POLICY_PROPERTIES     = 3,
    WS_METADATA_PROPERTY_HEAP_REQUESTED_SIZE   = 4,
    WS_METADATA_PROPERTY_MAX_DOCUMENTS         = 5,
    WS_METADATA_PROPERTY_HOST_NAMES            = 6,
    WS_METADATA_PROPERTY_VERIFY_HOST_NAMES     = 7,
};

struct WS_METADATA_PROPERTY {
    WS_METADATA_PROPERTY_ID id;
    void *value;
    ULONG valueSize;
};

struct WS_METADATA_ENDPOINT {
    WS_ENDPOINT_ADDRESS endpointAddress;
    WS_POLICY *endpointPolicy;
    WS_XML_STRING *portName;
    WS_XML_STRING *serviceName;
    WS_XML_STRING *serviceNs;
    WS_XML_STRING *bindingName;
    WS_XML_STRING *bindingNs;
    WS_XML_STRING *portTypeName;
    WS_XML_STRING *portTypeNs;
};

struct WS_METADATA_ENDPOINTS {
    WS_METADATA_ENDPOINT *endpoints;
    ULONG endpointCount;
};

enum WS_POLICY_STATE : uint32_t {
    WS_POLICY_STATE_CREATED = 1,
    WS_POLICY_STATE_FAULTED = 2,
};

enum WS_POLICY_PROPERTY_ID : uint32_t {
    WS_POLICY_PROPERTY_STATE            = 1,
    WS_POLICY_PROPERTY_MAX_ALTERNATIVES = 2,
    WS_POLICY_PROPERTY_MAX_DEPTH        = 3,
    WS_POLICY_PROPERTY_MAX_EXTENSIONS   = 4,
};

struct WS_POLICY_PROPERTY {
    WS_POLICY_PROPERTY_ID id;
    void *value;
    ULONG valueSize;
};

struct WS_SECURITY_CONSTRAINTS {
    void *securityPropertyConstraints;
    ULONG securityPropertyConstraintCount;
    void **securityBindingConstraints;
    ULONG securityBindingConstraintCount;
};

struct WS_POLICY_CONSTRAINTS {
    WS_CHANNEL_BINDING channelBinding;
    void *channelPropertyConstraints;
    ULONG channelPropertyConstraintCount;
    const WS_SECURITY_CONSTRAINTS *securityConstraints;
    void *policyExtensions;
    ULONG policyExtensionCount;
};

/* ---- Security Token & Context ---- */
enum WS_SECURITY_TOKEN_PROPERTY_ID : uint32_t {
    WS_SECURITY_TOKEN_PROPERTY_KEY_TYPE       = 1,
    WS_SECURITY_TOKEN_PROPERTY_VALID_FROM_TIME = 2,
    WS_SECURITY_TOKEN_PROPERTY_VALID_TILL_TIME = 3,
    WS_SECURITY_TOKEN_PROPERTY_SERIALIZED_XML = 4,
    WS_SECURITY_TOKEN_PROPERTY_ATTACHED_REFERENCE_XML = 5,
    WS_SECURITY_TOKEN_PROPERTY_UNATTACHED_REFERENCE_XML = 6,
    WS_SECURITY_TOKEN_PROPERTY_SYMMETRIC_KEY  = 7,
};

enum WS_SECURITY_CONTEXT_PROPERTY_ID : uint32_t {
    WS_SECURITY_CONTEXT_PROPERTY_IDENTIFIER           = 1,
    WS_SECURITY_CONTEXT_PROPERTY_USERNAME             = 2,
    WS_SECURITY_CONTEXT_PROPERTY_MESSAGE_SECURITY_WINDOWS_TOKEN = 3,
    WS_SECURITY_CONTEXT_PROPERTY_SAML_ASSERTION       = 4,
};

struct WS_SECURITY_KEY_HANDLE {
    ULONG keyHandleType;
};

struct WS_XML_SECURITY_TOKEN_PROPERTY {
    ULONG id;
    void *value;
    ULONG valueSize;
};

struct WS_REQUEST_SECURITY_TOKEN_PROPERTY {
    ULONG id;
    void *value;
    ULONG valueSize;
};

/* ---- ABI static_asserts verified against MinGW x86_64 & i686 webservices.h ---- */
static_assert(sizeof(WS_DATETIME) == 16);
static_assert(offsetof(WS_DATETIME, ticks) == 0);
static_assert(offsetof(WS_DATETIME, format) == 8);
static_assert(sizeof(WS_DATETIME_DESCRIPTION) == 32);
static_assert(offsetof(WS_DATETIME_DESCRIPTION, maxValue) == 16);
static_assert(sizeof(WS_XML_DATETIME_TEXT) == 24);
static_assert(offsetof(WS_XML_DATETIME_TEXT, value) == 8);
static_assert(sizeof(WS_XML_INT64_TEXT) == 16);
static_assert(offsetof(WS_XML_INT64_TEXT, value) == 8);
static_assert(sizeof(WS_XML_UINT64_TEXT) == 16);
static_assert(offsetof(WS_XML_UINT64_TEXT, value) == 8);
static_assert(sizeof(WS_XML_DOUBLE_TEXT) == 16);
static_assert(offsetof(WS_XML_DOUBLE_TEXT, value) == 8);
static_assert(sizeof(WS_XML_TIMESPAN_TEXT) == 16);
static_assert(offsetof(WS_XML_TIMESPAN_TEXT, value) == 8);
static_assert(sizeof(WS_DECIMAL) == 16);
static_assert(offsetof(WS_DECIMAL, Lo64) == 8);
static_assert(sizeof(WS_XML_DECIMAL_TEXT) == 24);
static_assert(offsetof(WS_XML_DECIMAL_TEXT, value) == 8);
static_assert(sizeof(WS_INT64_DESCRIPTION) == 16);
static_assert(sizeof(WS_UINT64_DESCRIPTION) == 16);
static_assert(sizeof(WS_DOUBLE_DESCRIPTION) == 16);
#ifdef __x86_64__
static_assert(sizeof(WS_XML_STRING) == 32);
static_assert(sizeof(WS_STRING) == 16);
static_assert(sizeof(WS_BYTES) == 16);
static_assert(sizeof(WS_XML_DICTIONARY) == 32);
static_assert(sizeof(WS_XML_ELEMENT_NODE) == 56);
static_assert(sizeof(WS_XML_ATTRIBUTE) == 40);
static_assert(sizeof(WS_XML_NODE_POSITION) == 16);
static_assert(sizeof(WS_FIELD_DESCRIPTION) == 88);
static_assert(sizeof(WS_STRUCT_DESCRIPTION) == 64);
static_assert(sizeof(WS_UNION_DESCRIPTION) == 40);
static_assert(sizeof(WS_ENDPOINT_ADDRESS) == 40);
static_assert(sizeof(WS_FAULT) == 64);
static_assert(sizeof(WS_HTTP_URL) == 96);
static_assert(sizeof(WS_OPERATION_DESCRIPTION) == 64);
static_assert(sizeof(WS_CHANNEL_PROPERTY) == 24);
static_assert(sizeof(WS_LISTENER_PROPERTY) == 24);
static_assert(sizeof(WS_MESSAGE_PROPERTY) == 24);
static_assert(sizeof(WS_HTTP_MESSAGE_MAPPING) == 40);
static_assert(sizeof(WS_CUSTOM_CHANNEL_CALLBACKS) == 112);
#else
static_assert(sizeof(WS_XML_STRING) == 16);
static_assert(sizeof(WS_STRING) == 8);
static_assert(sizeof(WS_BYTES) == 8);
static_assert(sizeof(WS_XML_DICTIONARY) == 28);
static_assert(sizeof(WS_XML_ELEMENT_NODE) == 28);
static_assert(sizeof(WS_XML_ATTRIBUTE) == 20);
static_assert(sizeof(WS_XML_NODE_POSITION) == 8);
static_assert(sizeof(WS_FIELD_DESCRIPTION) == 48);
static_assert(sizeof(WS_STRUCT_DESCRIPTION) == 40);
static_assert(sizeof(WS_UNION_DESCRIPTION) == 28);
static_assert(sizeof(WS_ENDPOINT_ADDRESS) == 20);
static_assert(sizeof(WS_FAULT) == 32);
static_assert(sizeof(WS_HTTP_URL) == 48);
static_assert(sizeof(WS_OPERATION_DESCRIPTION) == 36);
static_assert(sizeof(WS_CHANNEL_PROPERTY) == 12);
static_assert(sizeof(WS_LISTENER_PROPERTY) == 12);
static_assert(sizeof(WS_MESSAGE_PROPERTY) == 12);
static_assert(sizeof(WS_HTTP_MESSAGE_MAPPING) == 24);
static_assert(sizeof(WS_CUSTOM_CHANNEL_CALLBACKS) == 56);
#endif

/* ---- Safe guest pointer helpers ---- */
inline bool probe_read(const void *p, size_t n) {
    if (n == 0) return true;
    return p && tt_mem_readable(p, n);
}

inline bool probe_write(void *p, size_t n) {
    if (n == 0) return true;
    return p && tt_mem_writable(p, n);
}

template <typename T>
inline bool probe_read_t(const T *p, size_t count = 1) {
    size_t bytes = 0;
    if (!tt::checked_mul(sizeof(T), count, &bytes)) return false;
    return probe_read(p, bytes);
}

template <typename T>
inline bool probe_write_t(T *p, size_t count = 1) {
    size_t bytes = 0;
    if (!tt::checked_mul(sizeof(T), count, &bytes)) return false;
    return probe_write(p, bytes);
}

inline bool probe_ws_string(const WS_STRING *s) {
    if (!probe_read_t(s)) return false;
    if (s->length == 0) return true;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)s->length, sizeof(WCHAR), &bytes)) return false;
    return probe_read(s->chars, bytes);
}

inline bool probe_xml_string(const WS_XML_STRING *s) {
    if (!probe_read_t(s)) return false;
    if (s->length == 0) return true;
    return probe_read(s->bytes, s->length);
}

/* The program's structures can change at any moment, from another thread or inside one of its callbacks: one copy is taken,
 * that copy is checked, and only that copy is used. */
template <typename T>
inline bool ws_take(const T *p, T *out) {
    return p && tt_probe_peek_copy(out, p, sizeof(T));
}

/* What entry i of a list of pointers points to (the list was probed) */
template <typename T>
inline bool ws_take_at(T *const *list, size_t i, T *out) {
    T *p = nullptr;
    return ws_take(list + i, &p) && ws_take(p, out);
}

/* On success s points to the copy, and its characters were probed */
inline bool take_xml_string(const WS_XML_STRING *&s, WS_XML_STRING &copy) {
    if (!ws_take(s, &copy) || !probe_read(copy.bytes, copy.length)) return false;
    s = &copy;
    return true;
}

/* ---- Internal Magic tags for object validation ---- */
constexpr uint32_t MAGIC_HEAP    = 0x57534850u; /* WSHP */
constexpr uint32_t MAGIC_ERROR   = 0x57534552u; /* WSER */
constexpr uint32_t MAGIC_XMLBUF  = 0x57535842u; /* WSXB */
constexpr uint32_t MAGIC_READER  = 0x57535244u; /* WSRD */
constexpr uint32_t MAGIC_WRITER  = 0x57535752u; /* WSWR */
constexpr uint32_t MAGIC_MSG     = 0x57534D53u; /* WSMS */
constexpr uint32_t MAGIC_CHAN    = 0x57534348u; /* WSCH */
constexpr uint32_t MAGIC_LIST    = 0x57534C53u; /* WSLS */
constexpr uint32_t MAGIC_PROXY   = 0x57535058u; /* WSPX */
constexpr uint32_t MAGIC_HOST    = 0x57534853u; /* WSHS */
constexpr uint32_t MAGIC_OPCTX   = 0x57534F43u; /* WSOC */
constexpr uint32_t MAGIC_META    = 0x57534D54u; /* WSMT */
constexpr uint32_t MAGIC_POLICY  = 0x5753504Cu; /* WSPL */
constexpr uint32_t MAGIC_TOKEN   = 0x5753544Bu; /* WSTK */
constexpr uint32_t MAGIC_SECCTX  = 0x57535343u; /* WSSC */

void ws_obj_register(void *ptr, uint32_t magic);
bool ws_obj_valid(const void *ptr, uint32_t magic);
bool ws_obj_unregister(void *ptr, uint32_t magic);
bool WINAPI ws_obj_acquire(const void *ptr, uint32_t magic);
bool WINAPI ws_obj_release(const void *ptr, uint32_t magic);
bool ws_obj_begin_free(const void *ptr, uint32_t magic, bool *destroyNow);
bool ws_heap_add_xmlbuf(WS_HEAP *heap, WS_XML_BUFFER *buf);

template <typename T, uint32_t Magic, void (*Destroy)(T *)>
struct WsObjRef {
    T *p = nullptr;
    tt::UnwindUndo undo;
    static void release_raw(void *raw) {
        auto *obj = static_cast<T *>(raw);
        if (obj && ws_obj_release(obj, Magic)) Destroy(obj);
    }
    __attribute__((always_inline)) explicit WsObjRef(T *obj)
        : undo((void *)nullptr, release_raw, /*at_end=*/false) {
        if (ws_obj_acquire(obj, Magic)) {
            p = obj;
            undo.held(obj);
        }
    }
    __attribute__((always_inline)) ~WsObjRef() {
        undo.end();
        if (p && ws_obj_release(p, Magic)) Destroy(p);
    }
    void release() {
        if (!p) return;
        T *obj = p;
        bool destroy = false;
        tt_nosuspend_enter();
        p = nullptr;
        undo.end();
        destroy = ws_obj_release(obj, Magic);
        tt_nosuspend_leave();
        if (destroy) Destroy(obj);
    }
    explicit operator bool() const { return p != nullptr; }
    T *get() const { return p; }
    WsObjRef(const WsObjRef &) = delete;
    WsObjRef &operator=(const WsObjRef &) = delete;
};

/* ---- Internal Heap ---- */
struct WS_HEAP {
    uint32_t magic = MAGIC_HEAP;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    SIZE_T maxSize = 0;
    SIZE_T trimSize = 0;
    SIZE_T requestedSize = 0;
    SIZE_T actualSize = 0;
    alignas(16) uint64_t zeroSentinel = 0;
    struct Block {
        void *ptr;
        SIZE_T size;
        SIZE_T used;
    };
    std::vector<Block> blocks;
    std::vector<WS_XML_BUFFER *> ownedBuffers;
};

/* ---- Internal Error ---- */
struct WsErrorString {
    WCHAR *chars = nullptr;
    ULONG length = 0;
    WsErrorString() = default;
    WsErrorString(const WsErrorString &) = delete;
    WsErrorString &operator=(const WsErrorString &) = delete;
    WsErrorString(WsErrorString &&o) noexcept : chars(o.chars), length(o.length) { o.chars = nullptr; o.length = 0; }
    WsErrorString &operator=(WsErrorString &&o) noexcept {
        if (this != &o) { if (chars) tt_heap_free(chars); chars = o.chars; length = o.length; o.chars = nullptr; o.length = 0; }
        return *this;
    }
    ~WsErrorString() { if (chars) tt_heap_free(chars); }
    static bool make(const WCHAR *src, ULONG len, WsErrorString &out) {
        size_t n = 0, bytes = 0;
        if (!tt::checked_add((size_t)len, (size_t)1u, &n) ||
            !tt::checked_mul(n, sizeof(WCHAR), &bytes))
            return false;
        WCHAR *p = (WCHAR *)tt_heap_alloc(bytes, false);
        if (!p) return false;
        if (len) memcpy(p, src, (size_t)len * sizeof(WCHAR));
        p[len] = 0;
        if (out.chars) tt_heap_free(out.chars);
        out.chars = p;
        out.length = len;
        return true;
    }
};

struct WS_ERROR {
    uint32_t magic = MAGIC_ERROR;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    HRESULT originalErrorCode = S_OK;
    WORD langId = 0x0409; /* MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US) */
    std::deque<WsErrorString> strings;
    bool hasFault = false;
    WS_FAULT fault{};
    WS_HEAP *faultHeap = nullptr;
    WS_XML_STRING faultAction{};
    WS_XML_BUFFER *faultHeader = nullptr;
};

/* ---- Internal XML Tree Node (used in XML Buffer, Reader, Writer) ---- */
struct XmlNode {
    /* First member is WS_XML_ELEMENT_NODE so WS_XML_NODE* casts cleanly for all node types! */
    union {
        WS_XML_NODE base;
        WS_XML_ELEMENT_NODE elem;
        WS_XML_TEXT_NODE text;
        WS_XML_COMMENT_NODE comment;
    } pub{};

    /* Owned backing storage for strings/attributes/text */
    std::string prefixStr;
    std::string localNameStr;
    std::string nsStr;
    WS_XML_STRING prefixWs{};
    WS_XML_STRING localNameWs{};
    WS_XML_STRING nsWs{};
    const WS_XML_DICTIONARY *localNameDict = nullptr;
    ULONG localNameId = 0;
    bool hasLocalDictRaw = false;
    uint32_t localDictRaw = 0;
    bool hasNsDictRaw = false;
    uint32_t nsDictRaw = 0;
    bool explicitEndStart = false;
    WS_XML_NODE endPosMarker{ WS_XML_NODE_TYPE_END_ELEMENT };

    struct OwnedAttr {
        WS_XML_ATTRIBUTE pub{};
        std::string prefixStr;
        std::string localNameStr;
        std::string nsStr;
        std::string valStr;
        WS_XML_STRING prefixWs{};
        WS_XML_STRING localNameWs{};
        WS_XML_STRING nsWs{};
        const WS_XML_DICTIONARY *localNameDict = nullptr;
        const WS_XML_DICTIONARY *nsDict = nullptr;
        ULONG localNameId = 0;
        ULONG nsId = 0;
        bool hasLocalDictRaw = false;
        uint32_t localDictRaw = 0;
        bool hasNsDictRaw = false;
        uint32_t nsDictRaw = 0;
        WS_XML_UTF8_TEXT valText{};
        bool isBinaryVal = false;
        std::vector<uint8_t> binData;
        WS_XML_TEXT *customText = nullptr; /* points into one of the typed storage fields if non-utf8 */
        union {
            WS_XML_BOOL_TEXT b;
            WS_XML_INT32_TEXT i32;
            WS_XML_INT64_TEXT i64;
            WS_XML_UINT64_TEXT u64;
            WS_XML_FLOAT_TEXT f;
            WS_XML_DOUBLE_TEXT d;
            WS_XML_DECIMAL_TEXT dec;
            WS_XML_GUID_TEXT guid;
            WS_XML_UNIQUE_ID_TEXT uid;
            WS_XML_DATETIME_TEXT dt;
            WS_XML_TIMESPAN_TEXT ts;
            WS_XML_BASE64_TEXT b64;
            WS_XML_UTF16_TEXT u16;
            WS_XML_QNAME_TEXT qn;
        } typed{};
        std::string qnPrefixStr, qnLocalStr, qnNsStr;
        WS_XML_STRING qnPrefixWs{}, qnLocalWs{}, qnNsWs{};
    };
    std::vector<OwnedAttr *> attrs;
    std::vector<WS_XML_ATTRIBUTE *> attrPtrs;

    /* For text node */
    std::string textBytes;
    std::vector<uint8_t> binBytes;
    WS_XML_UTF8_TEXT utf8Text{};
    union {
        WS_XML_BOOL_TEXT b;
        WS_XML_INT32_TEXT i32;
        WS_XML_INT64_TEXT i64;
        WS_XML_UINT64_TEXT u64;
        WS_XML_FLOAT_TEXT f;
        WS_XML_DOUBLE_TEXT d;
        WS_XML_DECIMAL_TEXT dec;
        WS_XML_GUID_TEXT guid;
        WS_XML_UNIQUE_ID_TEXT uid;
        WS_XML_DATETIME_TEXT dt;
        WS_XML_TIMESPAN_TEXT ts;
        WS_XML_BASE64_TEXT b64;
        WS_XML_UTF16_TEXT u16;
        WS_XML_QNAME_TEXT qn;
    } typedText{};
    std::string qnPrefixStr, qnLocalStr, qnNsStr;
    WS_XML_STRING qnPrefixWs{}, qnLocalWs{}, qnNsWs{};
    bool implicitEndElement = false;

    /* Tree links */
    XmlNode *parent = nullptr;
    XmlNode *firstChild = nullptr;
    XmlNode *lastChild = nullptr;
    XmlNode *prevSibling = nullptr;
    XmlNode *nextSibling = nullptr;

    ~XmlNode() {
        for (OwnedAttr *a : attrs) delete a;
    }
};

struct WS_XML_BUFFER {
    uint32_t magic = MAGIC_XMLBUF;
    WS_HEAP *heap = nullptr; /* non-owning; heap frees buffer on reset/free */
    XmlNode *bof = nullptr;  /* root container node (WS_XML_NODE_TYPE_BOF) */
    XmlNode *eof = nullptr;  /* sentinel WS_XML_NODE_TYPE_EOF */
    std::unordered_set<XmlNode *> ownedNodes;
    std::unordered_map<WS_XML_NODE *, XmlNode *> endPosMap;
};

/* ---- Cross-file internal helpers ---- */
/* Heap */
void *heap_alloc(WS_HEAP *heap, SIZE_T size);
void *heap_alloc_zero(WS_HEAP *heap, SIZE_T size);
WCHAR *heap_dup_wstr(WS_HEAP *heap, const WCHAR *s, ULONG len, bool nullTerm = true);
BYTE *heap_dup_bytes(WS_HEAP *heap, const void *data, ULONG len);
HRESULT heap_dup_ws_string(WS_HEAP *heap, const WS_STRING &src, WS_STRING *dst, bool nullTerm = false);
HRESULT heap_dup_xml_string(WS_HEAP *heap, const WS_XML_STRING &src, WS_XML_STRING *dst);

/* Error helpers */
void error_set_string_utf8(WS_ERROR *error, const char *msg);
void error_set_code(WS_ERROR *error, HRESULT hr);

/* UTF-8 / UTF-16 helpers */
std::string utf16_to_utf8(const WCHAR *src, size_t len);
std::u16string utf8_to_utf16(const char *src, size_t len);
bool xml_str_eq(const WS_XML_STRING *a, const WS_XML_STRING *b);
bool xml_str_eq_lit(const WS_XML_STRING *a, const char *lit);
WS_XML_STRING make_xml_string_view(const std::string &s);

/* Built-in MC-NBFX Static Dictionary & MultiByteInt31 */
static inline bool ws_parse_mbint31_buf(const BYTE *buf, size_t len, size_t &pos, uint32_t *out) {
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
WS_XML_DICTIONARY *get_static_dictionary();
bool lookup_static_dict(const BYTE *bytes, ULONG len, ULONG *idOut);
const WS_XML_STRING *lookup_static_dict_by_id(ULONG id);

/* XML Buffer internal lifecycle & validation */
bool xmlbuf_owns_node(const WS_XML_BUFFER *buf, const XmlNode *n);
void xmlbuf_register_subtree(WS_XML_BUFFER *buf, XmlNode *n);
void xmlbuf_unregister_subtree(WS_XML_BUFFER *buf, XmlNode *n);
WS_XML_BUFFER *xmlbuf_create_internal(WS_HEAP *heap);
void xmlbuf_destroy_internal(WS_XML_BUFFER *buf);
void xmlbuf_delete_internal(WS_XML_BUFFER *buf);
void xmlreader_delete_internal(WS_XML_READER *r);
void xmlwriter_delete_internal(WS_XML_WRITER *w);
using XmlBufRef = WsObjRef<WS_XML_BUFFER, MAGIC_XMLBUF, xmlbuf_delete_internal>;
using ReaderRef = WsObjRef<WS_XML_READER, MAGIC_READER, xmlreader_delete_internal>;
using WriterRef = WsObjRef<WS_XML_WRITER, MAGIC_WRITER, xmlwriter_delete_internal>;
void xmlnode_free_subtree(XmlNode *n);
XmlNode *xmlnode_create(WS_XML_NODE_TYPE type);
void xmlnode_append_child(XmlNode *parent, XmlNode *child);
void xmlnode_insert_before(XmlNode *parent, XmlNode *ref, XmlNode *child);
void xmlnode_unlink(XmlNode *n);
void xmlnode_sync_pub(XmlNode *n);
void xmlnode_add_attr(XmlNode *elem, XmlNode::OwnedAttr *attr);
XmlNode *xmlnode_clone_subtree(const XmlNode *src);

/* Internal XML Reader/Writer helpers shared with channel/message */
ULONG ws_type_size(WS_TYPE type, const void *typeDesc);
HRESULT xml_writer_get_bytes(WS_XML_WRITER *writer, const BYTE **outBytes, ULONG *outLen);
HRESULT xml_writer_set_xml_header_mode(WS_XML_WRITER *writer, bool omitDecl);
HRESULT xml_reader_read_header_into_buffer(WS_XML_READER *reader, WS_HEAP *heap, WS_XML_BUFFER **outBuf);
HRESULT xml_reader_read_element_to_buffer(WS_XML_READER *reader, WS_HEAP *heap, WS_XML_BUFFER **outBuf);
HRESULT xml_read_type_internal(WS_XML_READER *reader, WS_TYPE_MAPPING mapping, WS_TYPE type,
    const void *typeDesc, WS_READ_OPTION readOpt, WS_HEAP *heap, void *value, ULONG valueSize, WS_ERROR *error);
HRESULT xml_write_type_internal(WS_XML_WRITER *writer, WS_TYPE_MAPPING mapping, WS_TYPE type,
    const void *typeDesc, WS_WRITE_OPTION writeOpt, const void *value, ULONG valueSize, WS_ERROR *error);
HRESULT xml_read_fault_internal(WS_XML_READER *reader, WS_ENVELOPE_VERSION envVer, WS_HEAP *heap,
    WS_FAULT *fault, WS_ERROR *error);
HRESULT xml_write_fault_internal(WS_XML_WRITER *writer, WS_ENVELOPE_VERSION envVer,
    const WS_FAULT *fault, WS_ERROR *error);
HRESULT xml_read_endpoint_address_internal(WS_XML_READER *reader, WS_ADDRESSING_VERSION addrVer,
    WS_HEAP *heap, WS_ENDPOINT_ADDRESS *ep, WS_ERROR *error);
HRESULT xml_write_endpoint_address_internal(WS_XML_WRITER *writer, WS_ADDRESSING_VERSION addrVer,
    const WS_ENDPOINT_ADDRESS *ep, WS_ERROR *error);

/* Async helper: invokes guest WS_ASYNC_CALLBACK safely with no locks held */
void invoke_async_callback(const WS_ASYNC_CONTEXT *ctx, HRESULT hr, WS_CALLBACK_MODEL model = WS_SHORT_CALLBACK);

/* Exported functions implemented across webservices.cpp, webservices_xml.cpp, webservices_channel.cpp */
/* --- webservices.cpp --- */
HRESULT WINAPI WsCreateHeap(SIZE_T maxSize, SIZE_T trimSize, const WS_HEAP_PROPERTY *properties, ULONG propertyCount, WS_HEAP **heap, WS_ERROR *error);
void WINAPI WsFreeHeap(WS_HEAP *heap);
HRESULT WINAPI WsResetHeap(WS_HEAP *heap, WS_ERROR *error);
HRESULT WINAPI WsGetHeapProperty(WS_HEAP *heap, WS_HEAP_PROPERTY_ID id, void *value, ULONG valueSize, WS_ERROR *error);
HRESULT WINAPI WsAlloc(WS_HEAP *heap, SIZE_T size, void **ptr, WS_ERROR *error);

HRESULT WINAPI WsCreateError(const WS_ERROR_PROPERTY *properties, ULONG propertyCount, WS_ERROR **error);
void WINAPI WsFreeError(WS_ERROR *error);
HRESULT WINAPI WsResetError(WS_ERROR *error);
HRESULT WINAPI WsCopyError(WS_ERROR *source, WS_ERROR *target);
HRESULT WINAPI WsGetErrorProperty(WS_ERROR *error, WS_ERROR_PROPERTY_ID id, void *value, ULONG valueSize);
HRESULT WINAPI WsSetErrorProperty(WS_ERROR *error, WS_ERROR_PROPERTY_ID id, const void *value, ULONG valueSize);
HRESULT WINAPI WsGetErrorString(WS_ERROR *error, ULONG index, WS_STRING *string);
HRESULT WINAPI WsAddErrorString(WS_ERROR *error, const WS_STRING *string);
HRESULT WINAPI WsGetFaultErrorProperty(WS_ERROR *error, WS_FAULT_ERROR_PROPERTY_ID id, void *value, ULONG valueSize);
HRESULT WINAPI WsSetFaultErrorProperty(WS_ERROR *error, WS_FAULT_ERROR_PROPERTY_ID id, const void *value, ULONG valueSize);
HRESULT WINAPI WsGetFaultErrorDetail(WS_ERROR *error, const WS_FAULT_DETAIL_DESCRIPTION *faultDetailDescription, WS_READ_OPTION readOption, WS_HEAP *heap, void *value, ULONG valueSize);
HRESULT WINAPI WsSetFaultErrorDetail(WS_ERROR *error, const WS_ELEMENT_DESCRIPTION *detailDescription, WS_WRITE_OPTION writeOption, const void *detailValue, ULONG detailValueSize);
HRESULT WINAPI WsCreateFaultFromError(WS_ERROR *error, HRESULT faultErrorCode, WS_FAULT_DISCLOSURE faultDisclosure, WS_HEAP *heap, WS_FAULT *fault);

HRESULT WINAPI WsDateTimeToFileTime(const WS_DATETIME *dateTime, FILETIME *fileTime, WS_ERROR *error);
HRESULT WINAPI WsFileTimeToDateTime(const FILETIME *fileTime, WS_DATETIME *dateTime, WS_ERROR *error);
HRESULT WINAPI WsEncodeUrl(const WS_URL *url, ULONG flags, WS_HEAP *heap, WS_STRING *outUrl, WS_ERROR *error);
HRESULT WINAPI WsDecodeUrl(const WS_STRING *url, ULONG flags, WS_HEAP *heap, WS_URL **outUrl, WS_ERROR *error);
HRESULT WINAPI WsCombineUrl(const WS_STRING *baseUrl, const WS_STRING *referenceUrl, ULONG flags, WS_HEAP *heap, WS_STRING *resultUrl, WS_ERROR *error);

HRESULT WINAPI WsXmlStringEquals(const WS_XML_STRING *string1, const WS_XML_STRING *string2, WS_ERROR *error);
HRESULT WINAPI WsGetDictionary(WS_ENCODING encoding, WS_XML_DICTIONARY **dictionary, WS_ERROR *error);
HRESULT WINAPI WsTrimXmlWhitespace(WCHAR *chars, ULONG charCount, WCHAR **trimmedChars, ULONG *trimmedCount, WS_ERROR *error);
HRESULT WINAPI WsVerifyXmlNCName(const WCHAR *ncNameChars, ULONG ncNameCharCount, WS_ERROR *error);

/* --- webservices_xml.cpp --- */
HRESULT WINAPI WsCreateXmlBuffer(WS_HEAP *heap, const WS_XML_BUFFER_PROPERTY *properties, ULONG propertyCount, WS_XML_BUFFER **buffer, WS_ERROR *error);
HRESULT WINAPI WsReadXmlBuffer(WS_XML_READER *reader, WS_HEAP *heap, WS_XML_BUFFER **xmlBuffer, WS_ERROR *error);
HRESULT WINAPI WsReadXmlBufferFromBytes(WS_XML_READER *reader, const WS_XML_READER_ENCODING *encoding, const WS_XML_READER_PROPERTY *properties, ULONG propertyCount, const void *bytes, ULONG byteCount, WS_HEAP *heap, WS_XML_BUFFER **xmlBuffer, WS_ERROR *error);
HRESULT WINAPI WsWriteXmlBuffer(WS_XML_WRITER *writer, WS_XML_BUFFER *xmlBuffer, WS_ERROR *error);
HRESULT WINAPI WsWriteXmlBufferToBytes(WS_XML_WRITER *writer, WS_XML_BUFFER *xmlBuffer, const WS_XML_WRITER_ENCODING *encoding, const WS_XML_WRITER_PROPERTY *properties, ULONG propertyCount, WS_HEAP *heap, void **bytes, ULONG *byteCount, WS_ERROR *error);
HRESULT WINAPI WsRemoveNode(const WS_XML_NODE_POSITION *nodePosition, WS_ERROR *error);

HRESULT WINAPI WsCreateReader(const WS_XML_READER_PROPERTY *properties, ULONG propertyCount, WS_XML_READER **reader, WS_ERROR *error);
void WINAPI WsFreeReader(WS_XML_READER *reader);
HRESULT WINAPI WsSetInput(WS_XML_READER *reader, const WS_XML_READER_ENCODING *encoding, const WS_XML_READER_INPUT *input, const WS_XML_READER_PROPERTY *properties, ULONG propertyCount, WS_ERROR *error);
HRESULT WINAPI WsSetInputToBuffer(WS_XML_READER *reader, WS_XML_BUFFER *buffer, const WS_XML_READER_PROPERTY *properties, ULONG propertyCount, WS_ERROR *error);
HRESULT WINAPI WsGetReaderProperty(WS_XML_READER *reader, WS_XML_READER_PROPERTY_ID id, void *value, ULONG valueSize, WS_ERROR *error);
HRESULT WINAPI WsGetReaderNode(WS_XML_READER *reader, const WS_XML_NODE **node, WS_ERROR *error);
HRESULT WINAPI WsGetReaderPosition(WS_XML_READER *reader, WS_XML_NODE_POSITION *nodePosition, WS_ERROR *error);
HRESULT WINAPI WsSetReaderPosition(WS_XML_READER *reader, const WS_XML_NODE_POSITION *nodePosition, WS_ERROR *error);
HRESULT WINAPI WsMoveReader(WS_XML_READER *reader, WS_MOVE_TO moveTo, BOOL *found, WS_ERROR *error);
HRESULT WINAPI WsReadNode(WS_XML_READER *reader, WS_ERROR *error);
HRESULT WINAPI WsSkipNode(WS_XML_READER *reader, WS_ERROR *error);
HRESULT WINAPI WsFillReader(WS_XML_READER *reader, ULONG minSize, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error);
HRESULT WINAPI WsFindAttribute(WS_XML_READER *reader, const WS_XML_STRING *localName, const WS_XML_STRING *ns, BOOL required, ULONG *attributeIndex, WS_ERROR *error);
HRESULT WINAPI WsGetXmlAttribute(WS_XML_READER *reader, const WS_XML_STRING *localName, WS_HEAP *heap, WCHAR **valueChars, ULONG *valueCharCount, WS_ERROR *error);
HRESULT WINAPI WsGetNamespaceFromPrefix(WS_XML_READER *reader, const WS_XML_STRING *prefix, BOOL required, const WS_XML_STRING **ns, WS_ERROR *error);
HRESULT WINAPI WsReadStartElement(WS_XML_READER *reader, WS_ERROR *error);
HRESULT WINAPI WsReadEndElement(WS_XML_READER *reader, WS_ERROR *error);
HRESULT WINAPI WsReadToStartElement(WS_XML_READER *reader, const WS_XML_STRING *localName, const WS_XML_STRING *ns, BOOL *found, WS_ERROR *error);
HRESULT WINAPI WsReadStartAttribute(WS_XML_READER *reader, ULONG attributeIndex, WS_ERROR *error);
HRESULT WINAPI WsReadEndAttribute(WS_XML_READER *reader, WS_ERROR *error);
HRESULT WINAPI WsReadChars(WS_XML_READER *reader, WCHAR *chars, ULONG maxCharCount, ULONG *actualCharCount, WS_ERROR *error);
HRESULT WINAPI WsReadCharsUtf8(WS_XML_READER *reader, BYTE *bytes, ULONG maxByteCount, ULONG *actualByteCount, WS_ERROR *error);
HRESULT WINAPI WsReadBytes(WS_XML_READER *reader, void *bytes, ULONG maxByteCount, ULONG *actualByteCount, WS_ERROR *error);
HRESULT WINAPI WsReadValue(WS_XML_READER *reader, WS_VALUE_TYPE valueType, void *value, ULONG valueSize, WS_ERROR *error);
HRESULT WINAPI WsReadQualifiedName(WS_XML_READER *reader, WS_HEAP *heap, WS_XML_STRING *prefix, WS_XML_STRING *localName, WS_XML_STRING *ns, WS_ERROR *error);
HRESULT WINAPI WsReadArray(WS_XML_READER *reader, const WS_XML_STRING *localName, const WS_XML_STRING *ns, WS_VALUE_TYPE valueType, void *array, ULONG arraySize, ULONG itemOffset, ULONG itemCount, ULONG *actualItemCount, WS_ERROR *error);
HRESULT WINAPI WsReadElement(WS_XML_READER *reader, const WS_ELEMENT_DESCRIPTION *elementDescription, WS_READ_OPTION readOption, WS_HEAP *heap, void *value, ULONG valueSize, WS_ERROR *error);
HRESULT WINAPI WsReadAttribute(WS_XML_READER *reader, const WS_ATTRIBUTE_DESCRIPTION *attributeDescription, WS_READ_OPTION readOption, WS_HEAP *heap, void *value, ULONG valueSize, WS_ERROR *error);
HRESULT WINAPI WsReadType(WS_XML_READER *reader, WS_TYPE_MAPPING typeMapping, WS_TYPE type, const void *typeDescription, WS_READ_OPTION readOption, WS_HEAP *heap, void *value, ULONG valueSize, WS_ERROR *error);
HRESULT WINAPI WsReadEndpointAddressExtension(WS_XML_READER *reader, WS_ENDPOINT_ADDRESS *endpointAddress, WS_ENDPOINT_ADDRESS_EXTENSION_TYPE extensionType, WS_READ_OPTION readOption, WS_HEAP *heap, void *value, ULONG valueSize, WS_ERROR *error);
HRESULT WINAPI WsStartReaderCanonicalization(WS_XML_READER *reader, WS_WRITE_CALLBACK writeCallback, void *writeCallbackState, const WS_XML_CANONICALIZATION_PROPERTY *properties, ULONG propertyCount, WS_ERROR *error);
HRESULT WINAPI WsEndReaderCanonicalization(WS_XML_READER *reader, WS_ERROR *error);

HRESULT WINAPI WsCreateWriter(const WS_XML_WRITER_PROPERTY *properties, ULONG propertyCount, WS_XML_WRITER **writer, WS_ERROR *error);
void WINAPI WsFreeWriter(WS_XML_WRITER *writer);
HRESULT WINAPI WsSetOutput(WS_XML_WRITER *writer, const WS_XML_WRITER_ENCODING *encoding, const WS_XML_WRITER_OUTPUT *output, const WS_XML_WRITER_PROPERTY *properties, ULONG propertyCount, WS_ERROR *error);
HRESULT WINAPI WsSetOutputToBuffer(WS_XML_WRITER *writer, WS_XML_BUFFER *buffer, const WS_XML_WRITER_PROPERTY *properties, ULONG propertyCount, WS_ERROR *error);
HRESULT WINAPI WsGetWriterProperty(WS_XML_WRITER *writer, WS_XML_WRITER_PROPERTY_ID id, void *value, ULONG valueSize, WS_ERROR *error);
HRESULT WINAPI WsGetWriterPosition(WS_XML_WRITER *writer, WS_XML_NODE_POSITION *nodePosition, WS_ERROR *error);
HRESULT WINAPI WsSetWriterPosition(WS_XML_WRITER *writer, const WS_XML_NODE_POSITION *nodePosition, WS_ERROR *error);
HRESULT WINAPI WsMoveWriter(WS_XML_WRITER *writer, WS_MOVE_TO moveTo, BOOL *found, WS_ERROR *error);
HRESULT WINAPI WsFlushWriter(WS_XML_WRITER *writer, ULONG minSize, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error);
HRESULT WINAPI WsGetPrefixFromNamespace(WS_XML_WRITER *writer, const WS_XML_STRING *ns, BOOL required, const WS_XML_STRING **prefix, WS_ERROR *error);
HRESULT WINAPI WsWriteStartElement(WS_XML_WRITER *writer, const WS_XML_STRING *prefix, const WS_XML_STRING *localName, const WS_XML_STRING *ns, WS_ERROR *error);
HRESULT WINAPI WsWriteEndStartElement(WS_XML_WRITER *writer, WS_ERROR *error);
HRESULT WINAPI WsWriteEndElement(WS_XML_WRITER *writer, WS_ERROR *error);
HRESULT WINAPI WsWriteStartAttribute(WS_XML_WRITER *writer, const WS_XML_STRING *prefix, const WS_XML_STRING *localName, const WS_XML_STRING *ns, BOOL singleQuote, WS_ERROR *error);
HRESULT WINAPI WsWriteEndAttribute(WS_XML_WRITER *writer, WS_ERROR *error);
HRESULT WINAPI WsWriteXmlnsAttribute(WS_XML_WRITER *writer, const WS_XML_STRING *prefix, const WS_XML_STRING *ns, BOOL singleQuote, WS_ERROR *error);
HRESULT WINAPI WsWriteStartCData(WS_XML_WRITER *writer, WS_ERROR *error);
HRESULT WINAPI WsWriteEndCData(WS_XML_WRITER *writer, WS_ERROR *error);
HRESULT WINAPI WsWriteText(WS_XML_WRITER *writer, const WS_XML_TEXT *text, WS_ERROR *error);
HRESULT WINAPI WsWriteChars(WS_XML_WRITER *writer, const WCHAR *chars, ULONG charCount, WS_ERROR *error);
HRESULT WINAPI WsWriteCharsUtf8(WS_XML_WRITER *writer, const BYTE *bytes, ULONG byteCount, WS_ERROR *error);
HRESULT WINAPI WsWriteBytes(WS_XML_WRITER *writer, const void *bytes, ULONG byteCount, WS_ERROR *error);
HRESULT WINAPI WsWriteValue(WS_XML_WRITER *writer, WS_VALUE_TYPE valueType, const void *value, ULONG valueSize, WS_ERROR *error);
HRESULT WINAPI WsWriteQualifiedName(WS_XML_WRITER *writer, const WS_XML_STRING *prefix, const WS_XML_STRING *localName, const WS_XML_STRING *ns, WS_ERROR *error);
HRESULT WINAPI WsWriteArray(WS_XML_WRITER *writer, const WS_XML_STRING *localName, const WS_XML_STRING *ns, WS_VALUE_TYPE valueType, const void *array, ULONG arraySize, ULONG itemOffset, ULONG itemCount, WS_ERROR *error);
HRESULT WINAPI WsWriteNode(WS_XML_WRITER *writer, const WS_XML_NODE *node, WS_ERROR *error);
HRESULT WINAPI WsCopyNode(WS_XML_WRITER *writer, WS_XML_READER *reader, WS_ERROR *error);
HRESULT WINAPI WsWriteElement(WS_XML_WRITER *writer, const WS_ELEMENT_DESCRIPTION *elementDescription, WS_WRITE_OPTION writeOption, const void *value, ULONG valueSize, WS_ERROR *error);
HRESULT WINAPI WsWriteAttribute(WS_XML_WRITER *writer, const WS_ATTRIBUTE_DESCRIPTION *attributeDescription, WS_WRITE_OPTION writeOption, const void *value, ULONG valueSize, WS_ERROR *error);
HRESULT WINAPI WsWriteType(WS_XML_WRITER *writer, WS_TYPE_MAPPING typeMapping, WS_TYPE type, const void *typeDescription, WS_WRITE_OPTION writeOption, const void *value, ULONG valueSize, WS_ERROR *error);
HRESULT WINAPI WsPullBytes(WS_XML_WRITER *writer, WS_PULL_BYTES_CALLBACK callback, void *callbackState, WS_ERROR *error);
HRESULT WINAPI WsPushBytes(WS_XML_WRITER *writer, WS_PUSH_BYTES_CALLBACK callback, void *callbackState, WS_ERROR *error);
HRESULT WINAPI WsStartWriterCanonicalization(WS_XML_WRITER *writer, WS_WRITE_CALLBACK writeCallback, void *writeCallbackState, const WS_XML_CANONICALIZATION_PROPERTY *properties, ULONG propertyCount, WS_ERROR *error);
HRESULT WINAPI WsEndWriterCanonicalization(WS_XML_WRITER *writer, WS_ERROR *error);

} /* namespace ws */
