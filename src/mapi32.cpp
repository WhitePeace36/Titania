/*
 * MAPI32 & MAPISTUB (src/mapi32.cpp):
 * Full MAPI 1.0 utility, memory allocator chain, property manipulation/validation,
 * FILETIME/hex/string helpers, IPropData COM implementation, LZFu compressed RTF
 * stream wrapper, OpenStreamOnFile, and Simple/Extended MAPI session & mail APIs.
 *
 * All guest-visible COM classes live in named namespace `tt_mapi` (never anonymous
 * namespace) so GCC -O2 cannot IPA-devirtualize guest vtable calls.
 */
#include "titania.h"
#include "util/base64.h"
#include "util/code_ptr.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/istream_read.h"
#include "util/random.h"
#include "util/call_refs.h"
#include "util/stream_copy.h"
#include "util/try_alloc.h"
#include "util/box_vec.h"
#include "util/unwind_undo.h"
#include "nls.h"
#include "com.h"
#include "oleauto.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#include "util/sysv_lock.h"
#include <ctype.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <wctype.h>
#include <algorithm>
#include <atomic>
#include <limits>
#include <map>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#define MAPI_CACHED_BUILTIN(dll, name) ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })

namespace tt_mapi {

/* Non-COMDAT, zero-stack-address by-value pokes over com_publish.h & tt_probe_poke_u*. */
template <class T>
__attribute__((always_inline)) static inline bool mapi_poke_ptr(T **dst, T *v)
{
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(dst), const_cast<void *>(static_cast<const void *>(v)));
}
template <class T>
__attribute__((always_inline)) static inline bool mapi_poke_u32(T *dst, T v)
{
    static_assert(sizeof(T) == sizeof(uint32_t));
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dst), static_cast<uint32_t>(v));
}
template <class T>
__attribute__((always_inline)) static inline bool mapi_poke_u16(T *dst, T v)
{
    static_assert(sizeof(T) == sizeof(uint16_t));
    uintptr_t a = (uintptr_t)dst;
    return a != 0u && a + sizeof(uint16_t) - 1u >= a && tt_probe_poke_u16(dst, static_cast<uint16_t>(v));
}
template <class T>
__attribute__((always_inline)) static inline bool mapi_poke_u64(T *dst, T v)
{
    static_assert(sizeof(T) == sizeof(uint64_t));
    uintptr_t a = (uintptr_t)dst;
    return a != 0u && a + sizeof(uint64_t) - 1u >= a && tt_probe_poke_u64(dst, static_cast<uint64_t>(v));
}
template <class T>
__attribute__((always_inline)) static inline bool mapi_poke_uptr(T *dst, T v)
{
    static_assert(sizeof(T) == sizeof(void *));
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(dst), reinterpret_cast<void *>(static_cast<uintptr_t>(v)));
}
template <typename T>
__attribute__((always_inline)) static inline bool mapi_poke(T *dst, T val)
{
    if constexpr (std::is_pointer_v<T>)
        return tt::com_poke_ptr_ms(reinterpret_cast<void **>(dst), const_cast<void *>(static_cast<const void *>(val)));
    else if constexpr (std::is_same_v<T, uint32_t> || std::is_same_v<T, int32_t> ||
                       std::is_same_v<T, ULONG> || std::is_same_v<T, LONG>)
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dst), static_cast<uint32_t>(val));
    else if constexpr (std::is_same_v<T, uint64_t> || std::is_same_v<T, int64_t> ||
                       std::is_same_v<T, unsigned long long> || std::is_same_v<T, long long>)
        return mapi_poke_u64(dst, val);
    else if constexpr (std::is_same_v<T, uint16_t> || std::is_same_v<T, int16_t> || std::is_same_v<T, WORD>)
        return mapi_poke_u16(dst, val);
    else if constexpr (std::is_same_v<T, ULONG_PTR> || std::is_same_v<T, uintptr_t>)
        return mapi_poke_uptr(dst, val);
    else
        return tt_probe_poke_copy(dst, &val, sizeof(val));
}

#ifndef SUCCEEDED
#define SUCCEEDED(hr) (((HRESULT)(hr)) >= 0)
#endif
#ifndef FAILED
#define FAILED(hr) (((HRESULT)(hr)) < 0)
#endif
struct MapiFileTime { DWORD dwLowDateTime; DWORD dwHighDateTime; };

/* ---- MAPI error / status codes ---- */
static constexpr ULONG MAPI_SUCCESS_SUCCESS       = 0;
static constexpr ULONG MAPI_USER_ABORT            = 1;
static constexpr ULONG MAPI_E_FAILURE_SIMPLE      = 2;
static constexpr ULONG MAPI_E_LOGIN_FAILURE       = 3;
static constexpr ULONG MAPI_E_INSUFFICIENT_MEMORY = 5;
static constexpr ULONG MAPI_E_TOO_MANY_SESSIONS   = 8;
static constexpr ULONG MAPI_E_INVALID_MESSAGE     = 17;
static constexpr ULONG MAPI_E_INVALID_SESSION     = 19;
static constexpr ULONG MAPI_E_NOT_SUPPORTED_S     = 26;
static constexpr ULONG MAPI_E_NO_MESSAGES_S       = 16;

static constexpr SCODE MAPI_E_NO_SUPPORT          = (SCODE)0x80040102;
static constexpr SCODE MAPI_E_BAD_CHARWIDTH       = (SCODE)0x80040103;
static constexpr SCODE MAPI_E_STRING_TOO_LONG     = (SCODE)0x80040105;
static constexpr SCODE MAPI_E_UNKNOWN_FLAGS       = (SCODE)0x80040106;
static constexpr SCODE MAPI_E_INVALID_ENTRYID     = (SCODE)0x80040107;
static constexpr SCODE MAPI_E_INVALID_OBJECT      = (SCODE)0x80040108;
static constexpr SCODE MAPI_E_NOT_FOUND           = (SCODE)0x8004010F;
static constexpr SCODE MAPI_E_NOT_ENOUGH_MEMORY   = (SCODE)0x8007000E;
static constexpr SCODE MAPI_E_INVALID_PARAMETER   = (SCODE)0x80070057;
static constexpr SCODE MAPI_E_NO_ACCESS           = (SCODE)0x80070005;
static constexpr SCODE MAPI_E_CORRUPT_DATA        = (SCODE)0x8004011B;
static constexpr SCODE MAPI_E_CALL_FAILED         = (SCODE)0x80004005;
static constexpr SCODE MAPI_E_LOGON_FAILED        = (SCODE)0x80040111;
static constexpr SCODE MAPI_E_NOT_INITIALIZED     = (SCODE)0x80040605;
static constexpr SCODE MAPI_E_TOO_BIG             = (SCODE)0x80040305;
static constexpr SCODE MAPI_E_DISK_ERROR          = (SCODE)0x80040116;
static constexpr SCODE MAPI_E_NOT_ENOUGH_DISK     = (SCODE)0x8004010D;
static constexpr SCODE MAPI_E_COLLISION           = (SCODE)0x80040604;
static constexpr SCODE MAPI_E_COMPUTED            = (SCODE)0x8004011A;
static constexpr SCODE MAPI_W_ERRORS_RETURNED     = (SCODE)0x00040380;

static constexpr ULONG CMC_SUCCESS_CODE           = 0;
static constexpr ULONG CMC_E_FAILURE_CODE         = 8;
static constexpr ULONG CMC_E_INSUFFICIENT_MEM     = 9;
static constexpr ULONG CMC_E_INVALID_MEMORY_CODE  = 13;
static constexpr ULONG CMC_E_INVALID_MSG_REF      = 15;
static constexpr ULONG CMC_E_INVALID_PARAM_CODE   = 16;
static constexpr ULONG CMC_E_INVALID_SESSION_CODE = 17;
static constexpr ULONG CMC_E_NOT_SUPPORTED        = 21;
static constexpr ULONG CMC_E_UNSUPPORTED_VERSION  = 35;

/* Property types */
static constexpr USHORT PT_UNSPECIFIED = 0;
static constexpr USHORT PT_NULL        = 1;
static constexpr USHORT PT_I2          = 2;
static constexpr USHORT PT_LONG        = 3;
static constexpr USHORT PT_R4          = 4;
static constexpr USHORT PT_DOUBLE      = 5;
static constexpr USHORT PT_CURRENCY    = 6;
static constexpr USHORT PT_APPTIME     = 7;
static constexpr USHORT PT_ERROR       = 10;
static constexpr USHORT PT_BOOLEAN     = 11;
static constexpr USHORT PT_OBJECT      = 13;
static constexpr USHORT PT_I8          = 20;
static constexpr USHORT PT_STRING8     = 30;
static constexpr USHORT PT_UNICODE     = 31;
static constexpr USHORT PT_SYSTIME     = 64;
static constexpr USHORT PT_CLSID       = 72;
static constexpr USHORT PT_BINARY      = 258;
static constexpr USHORT MV_FLAG        = 0x1000;
static constexpr USHORT MV_INSTANCE    = 0x2000;

static inline USHORT PROP_TYPE(ULONG tag) { return (USHORT)(tag & 0xFFFFu); }
static inline USHORT PROP_ID(ULONG tag) { return (USHORT)(tag >> 16); }
static inline ULONG CHANGE_PROP_TYPE(ULONG tag, USHORT pt) { return (tag & 0xFFFF0000u) | pt; }

/* Fuzzy / relational ops */
static constexpr ULONG FL_FULLSTRING  = 0x00000;
static constexpr ULONG FL_SUBSTRING   = 0x00001;
static constexpr ULONG FL_PREFIX      = 0x00002;
static constexpr ULONG FL_IGNORECASE  = 0x10000;
static constexpr ULONG FL_IGNORENONSPACE = 0x20000;
static constexpr ULONG FL_LOOSE       = 0x40000;

static constexpr ULONG RELOP_LT = 0;
static constexpr ULONG RELOP_LE = 1;
static constexpr ULONG RELOP_GT = 2;
static constexpr ULONG RELOP_GE = 3;
static constexpr ULONG RELOP_EQ = 4;
static constexpr ULONG RELOP_NE = 5;
static constexpr ULONG RELOP_RE = 6;

/* ---- MAPI structures (Windows LLP64/ILP32 ABI with 8-byte 64-bit alignment) ---- */
struct SBinary {
    ULONG cb;
    BYTE *lpb;
};
struct SShortArray { ULONG cValues; SHORT *lpi; };
struct SLongArray { ULONG cValues; LONG *lpl; };
struct SRealArray { ULONG cValues; float *lpflt; };
struct SDoubleArray { ULONG cValues; DOUBLE *lpdbl; };
struct SCurrencyArray { ULONG cValues; LONGLONG *lpcur; };
struct SAppTimeArray { ULONG cValues; DOUBLE *lpat; };
struct SDateTimeArray { ULONG cValues; MapiFileTime *lpft; };
struct SBinaryArray { ULONG cValues; SBinary *lpbin; };
struct SLPSTRArray { ULONG cValues; LPSTR *lppszA; };
struct SWStringArray { ULONG cValues; LPWSTR *lppszW; };
struct SGuidArray { ULONG cValues; GUID *lpguid; };
struct SLargeIntegerArray { ULONG cValues; LONGLONG *lpli; };

union PV {
    SHORT i;
    LONG l;
    ULONG ul;
    float flt;
    DOUBLE dbl;
    USHORT b;
    LONGLONG cur;
    DOUBLE at;
    MapiFileTime ft;
    LPSTR lpszA;
    SBinary bin;
    LPWSTR lpszW;
    GUID *lpguid;
    LONGLONG li;
    SShortArray MVi;
    SLongArray MVl;
    SRealArray MVflt;
    SDoubleArray MVdbl;
    SCurrencyArray MVcur;
    SAppTimeArray MVat;
    SDateTimeArray MVft;
    SBinaryArray MVbin;
    SLPSTRArray MVszA;
    SWStringArray MVszW;
    SGuidArray MVguid;
    SLargeIntegerArray MVli;
    SCODE err;
    LONG x;
};

struct SPropValue {
    ULONG ulPropTag;
    ULONG dwAlignPad;
    PV Value;
};
static_assert(offsetof(SPropValue, Value) == 8, "SPropValue alignment");

struct SRow {
    ULONG ulAdrEntryPad;
    ULONG cValues;
    SPropValue *lpProps;
};

struct SRowSet {
    ULONG cRows;
    SRow aRow[1];
};

struct SPropTagArray {
    ULONG cValues;
    ULONG aulPropTag[1];
};

struct SPropProblem {
    ULONG ulIndex;
    ULONG ulPropTag;
    SCODE scode;
};

struct SPropProblemArray {
    ULONG cProblem;
    SPropProblem aProblem[1];
};

struct MAPINAMEID {
    GUID *lpguid;
    ULONG ulKind; /* 0 = MNID_ID, 1 = MNID_STRING */
    union {
        LONG lID;
        LPWSTR lpwstrName;
    } Kind;
};

struct MapiRecipDescA {
    ULONG ulReserved;
    ULONG ulRecipClass;
    LPSTR lpszName;
    LPSTR lpszAddress;
    ULONG ulEIDSize;
    LPVOID lpEntryID;
};

struct MapiFileDescA {
    ULONG ulReserved;
    ULONG flFlags;
    ULONG nPosition;
    LPSTR lpszPathName;
    LPSTR lpszFileName;
    LPVOID lpFileType;
};

struct MapiMessageA {
    ULONG ulReserved;
    LPSTR lpszSubject;
    LPSTR lpszNoteText;
    LPSTR lpszMessageType;
    LPSTR lpszDateReceived;
    LPSTR lpszConversationID;
    ULONG flFlags;
    MapiRecipDescA *lpOriginator;
    ULONG nRecipCount;
    MapiRecipDescA *lpRecips;
    ULONG nFileCount;
    MapiFileDescA *lpFiles;
};

struct MapiRecipDescW {
    ULONG ulReserved;
    ULONG ulRecipClass;
    LPWSTR lpszName;
    LPWSTR lpszAddress;
    ULONG ulEIDSize;
    LPVOID lpEntryID;
};

struct MapiFileDescW {
    ULONG ulReserved;
    ULONG flFlags;
    ULONG nPosition;
    LPWSTR lpszPathName;
    LPWSTR lpszFileName;
    LPVOID lpFileType;
};

struct MapiMessageW {
    ULONG ulReserved;
    LPWSTR lpszSubject;
    LPWSTR lpszNoteText;
    LPWSTR lpszMessageType;
    LPWSTR lpszDateReceived;
    LPWSTR lpszConversationID;
    ULONG flFlags;
    MapiRecipDescW *lpOriginator;
    ULONG nRecipCount;
    MapiRecipDescW *lpRecips;
    ULONG nFileCount;
    MapiFileDescW *lpFiles;
};

typedef SCODE (WINAPI *PFN_ALLOCATEBUFFER)(ULONG cbSize, LPVOID *lppBuffer);
typedef SCODE (WINAPI *PFN_ALLOCATEMORE)(ULONG cbSize, LPVOID lpObject, LPVOID *lppBuffer);
typedef ULONG (WINAPI *PFN_FREEBUFFER)(LPVOID lpBuffer);

/* ---- MAPI GUIDs ---- */
TT_GUID(IID_IMAPIProp_,     0x00020303, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMAPIPropData_, 0x00020327, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMAPIProgress_, 0x0002031F, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMAPIAdviseSink_, 0x00020302, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMAPITable_,      0x00020301, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ITableData_,      0x00020316, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMessage_,        0x00020307, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ITnef_,           0x00020319, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IStorage_,        0x0000000B, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMalloc_,         0x00000002, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IStream_,         0x0000000C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ISequentialStream_, 0x0C733A30, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
TT_GUID(MUID_StoreWrap_,      0x38A1BB10, 0x05E5, 0x101A, 0xBB, 0x08, 0x08, 0x00, 0x2B, 0x2A, 0x56, 0xC2);

/* ==================================================================
 * 1. Linked MAPI Memory Allocator (MAPIAllocateBuffer/More/Free)
 * ================================================================== */
struct MapiAllocHdr {
    uint32_t magic;
    uint32_t size;
    MapiAllocHdr *next;
    uintptr_t is_root; /* 1 for MAPIAllocateBuffer root, 0 for MAPIAllocateMore child */
};
static_assert(sizeof(MapiAllocHdr) % 8 == 0, "MapiAllocHdr alignment");

static constexpr uint32_t MAPI_ALLOC_MAGIC = 0x4D415049u; /* 'MAPI' */
static pthread_mutex_t g_alloc_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<void *> g_live_allocs;

static inline bool checked_mul_sz(size_t a, size_t b, size_t *out)
{
    return !__builtin_mul_overflow(a, b, out);
}

static inline bool checked_add_align8_u32(size_t &cb, size_t add)
{
    if (add > UINT32_MAX - 7u) return false;
    size_t aligned = (add + 7u) & ~(size_t)7u;
    size_t sum = 0;
    if (__builtin_add_overflow(cb, aligned, &sum) || sum > UINT32_MAX) return false;
    cb = sum;
    return true;
}

static ULONG mapi_free_buffer(LPVOID lpBuffer);
static SCODE mapi_alloc_buffer(ULONG cbSize, LPVOID *lppBuffer)
{
    if (!tt::com_clear(lppBuffer))
        return MAPI_E_INVALID_PARAMETER;
    size_t total = 0;
    if (__builtin_add_overflow(sizeof(MapiAllocHdr), (size_t)cbSize, &total))
        return MAPI_E_NOT_ENOUGH_MEMORY;
    MapiAllocHdr *hdr = (MapiAllocHdr *)tt_heap_alloc(total, true);
    if (!hdr)
        return MAPI_E_NOT_ENOUGH_MEMORY;
    hdr->magic = MAPI_ALLOC_MAGIC;
    hdr->size = cbSize;
    hdr->next = nullptr;
    hdr->is_root = 1;
    void *user = (void *)(hdr + 1);
    {
        tt::ScopedLock lk(g_alloc_mu);
        if (!tt::try_hash_insert_probe(g_live_allocs)) {
            lk.unlock();
            tt_heap_free(hdr);
            return MAPI_E_NOT_ENOUGH_MEMORY;
        }
        g_live_allocs.insert(user);
    }
    if (!mapi_poke_ptr(lppBuffer, user)) {
        mapi_free_buffer(user);
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

static SCODE mapi_alloc_more(ULONG cbSize, LPVOID lpObject, LPVOID *lppBuffer)
{
    if (!tt::com_clear(lppBuffer))
        return MAPI_E_INVALID_PARAMETER;
    if (!lpObject)
        return MAPI_E_INVALID_PARAMETER;

    pthread_mutex_lock(&g_alloc_mu);
    bool valid_parent = g_live_allocs.count(lpObject) != 0;
    pthread_mutex_unlock(&g_alloc_mu);
    if (!valid_parent)
        return MAPI_E_INVALID_PARAMETER;

    size_t total = 0;
    if (__builtin_add_overflow(sizeof(MapiAllocHdr), (size_t)cbSize, &total))
        return MAPI_E_NOT_ENOUGH_MEMORY;
    MapiAllocHdr *hdr = (MapiAllocHdr *)tt_heap_alloc(total, true);
    if (!hdr)
        return MAPI_E_NOT_ENOUGH_MEMORY;
    hdr->magic = MAPI_ALLOC_MAGIC;
    hdr->size = cbSize;
    hdr->is_root = 0;

    pthread_mutex_lock(&g_alloc_mu);
    if (g_live_allocs.count(lpObject) == 0) {
        pthread_mutex_unlock(&g_alloc_mu);
        tt_heap_free(hdr);
        return MAPI_E_INVALID_PARAMETER;
    }
    if (!tt::try_hash_insert_probe(g_live_allocs)) {
        pthread_mutex_unlock(&g_alloc_mu);
        tt_heap_free(hdr);
        return MAPI_E_NOT_ENOUGH_MEMORY;
    }
    MapiAllocHdr *parent = ((MapiAllocHdr *)lpObject) - 1;
    hdr->next = parent->next;
    parent->next = hdr;
    void *user = (void *)(hdr + 1);
    g_live_allocs.insert(user);
    pthread_mutex_unlock(&g_alloc_mu);

    if (!mapi_poke_ptr(lppBuffer, user)) {
        bool owned = false;
        pthread_mutex_lock(&g_alloc_mu);
        if (g_live_allocs.count(lpObject) != 0 && g_live_allocs.count(user) != 0) {
            for (MapiAllocHdr **pp = &parent->next; *pp; pp = &(*pp)->next) {
                if (*pp == hdr) {
                    *pp = hdr->next;
                    g_live_allocs.erase(user);
                    hdr->magic = 0;
                    hdr->next = nullptr;
                    owned = true;
                    break;
                }
            }
        }
        pthread_mutex_unlock(&g_alloc_mu);
        if (owned) tt_heap_free(hdr);
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

static WINAPI SCODE mapi_alloc_more_cb(ULONG cbSize, LPVOID lpObject, LPVOID *lppBuffer)
{
    return mapi_alloc_more(cbSize, lpObject, lppBuffer);
}

static ULONG mapi_free_buffer(LPVOID lpBuffer)
{
    if (!lpBuffer)
        return S_OK;
    pthread_mutex_lock(&g_alloc_mu);
    auto it = g_live_allocs.find(lpBuffer);
    if (it == g_live_allocs.end()) {
        pthread_mutex_unlock(&g_alloc_mu);
        return (ULONG)MAPI_E_INVALID_PARAMETER;
    }
    MapiAllocHdr *cur = ((MapiAllocHdr *)lpBuffer) - 1;
    if (cur->magic != MAPI_ALLOC_MAGIC || cur->is_root != 1) {
        /* Reject freeing a MAPIAllocateMore child directly to prevent dangling parent->next UAF */
        pthread_mutex_unlock(&g_alloc_mu);
        return (ULONG)MAPI_E_INVALID_PARAMETER;
    }
    MapiAllocHdr *head = cur;
    while (cur && cur->magic == MAPI_ALLOC_MAGIC) {
        MapiAllocHdr *nxt = cur->next;
        cur->magic = 0;
        cur->is_root = 0;
        g_live_allocs.erase((void *)(cur + 1));
        if (nxt && nxt->magic != MAPI_ALLOC_MAGIC) cur->next = nullptr;
        cur = nxt;
    }
    pthread_mutex_unlock(&g_alloc_mu);
    for (MapiAllocHdr *p = head; p; ) {
        MapiAllocHdr *nxt = p->next;
        p->next = nullptr;
        tt_heap_free(p);
        p = nxt;
    }
    return S_OK;
}

/* ---- IMalloc for MAPIGetDefaultMalloc ---- */
struct IMalloc_ : tt::IUnknown {
    virtual LPVOID WINAPI Alloc(SIZE_T cb) = 0;
    virtual LPVOID WINAPI Realloc(LPVOID pv, SIZE_T cb) = 0;
    virtual void WINAPI Free(LPVOID pv) = 0;
    virtual SIZE_T WINAPI GetSize(LPVOID pv) = 0;
    virtual int WINAPI DidAlloc(LPVOID pv) = 0;
    virtual void WINAPI HeapMinimize() = 0;
};

struct MapiDefaultMalloc final : IMalloc_ {
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(riid);
        GUID g{};
        if (!p || !tt_probe_peek_copy(&g, p, sizeof g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IMalloc_)
            return tt::com_publish(ppv, static_cast<IMalloc_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return 1; }
    ULONG WINAPI Release() override { return 1; }
    LPVOID WINAPI Alloc(SIZE_T cb) override {
        LPVOID p = nullptr;
        if (cb > 0xFFFFFFFFu) return nullptr;
        return mapi_alloc_buffer((ULONG)cb, &p) == S_OK ? p : nullptr;
    }
    LPVOID WINAPI Realloc(LPVOID pv, SIZE_T cb) override {
        if (!pv) return Alloc(cb);
        if (cb == 0) { Free(pv); return nullptr; }
        pthread_mutex_lock(&g_alloc_mu);
        bool is_root = g_live_allocs.count(pv) != 0 && (((MapiAllocHdr *)pv) - 1)->is_root == 1;
        SIZE_T old_sz = is_root ? (SIZE_T)(((MapiAllocHdr *)pv) - 1)->size : (SIZE_T)-1;
        pthread_mutex_unlock(&g_alloc_mu);
        if (!is_root) return nullptr;
        LPVOID np = Alloc(cb);
        if (!np) return nullptr;
        memcpy(np, pv, std::min(old_sz, cb));
        Free(pv);
        return np;
    }
    void WINAPI Free(LPVOID pv) override { mapi_free_buffer(pv); }
    SIZE_T WINAPI GetSize(LPVOID pv) override {
        if (!pv) return (SIZE_T)-1;
        pthread_mutex_lock(&g_alloc_mu);
        bool ok = g_live_allocs.count(pv) != 0;
        SIZE_T sz = ok ? (SIZE_T)(((MapiAllocHdr *)pv) - 1)->size : (SIZE_T)-1;
        pthread_mutex_unlock(&g_alloc_mu);
        return sz;
    }
    int WINAPI DidAlloc(LPVOID pv) override {
        if (!pv) return -1;
        pthread_mutex_lock(&g_alloc_mu);
        bool ok = g_live_allocs.count(pv) != 0;
        pthread_mutex_unlock(&g_alloc_mu);
        return ok ? 1 : 0;
    }
    void WINAPI HeapMinimize() override {}
};

static MapiDefaultMalloc g_default_malloc;

/* ==================================================================
 * 2. Property Helpers, Validation, Copy/Count/Reloc/Dup, Compare
 * ================================================================== */
static bool is_valid_prop_type(USHORT pt)
{
    USHORT base = pt & (USHORT)~(MV_FLAG | MV_INSTANCE);
    if ((pt & MV_INSTANCE) && !(pt & MV_FLAG)) return false;
    switch (base) {
    case PT_UNSPECIFIED: case PT_NULL: case PT_ERROR: case PT_BOOLEAN: case PT_OBJECT:
        return (pt & MV_FLAG) == 0;
    case PT_I2: case PT_LONG: case PT_R4: case PT_DOUBLE: case PT_CURRENCY:
    case PT_APPTIME: case PT_I8: case PT_STRING8: case PT_UNICODE:
    case PT_SYSTIME: case PT_CLSID: case PT_BINARY:
        return true;
    default:
        return false;
    }
}

static size_t align8(size_t n) { return (n + 7u) & ~(size_t)7u; }

static ULONG prop_data_size(const SPropValue *p)
{
    SPropValue sv = {};
    if (!p || !tt_probe_peek_copy(&sv, p, sizeof sv)) return 0;
    USHORT pt = PROP_TYPE(sv.ulPropTag);
    switch (pt) {
    case PT_UNSPECIFIED: case PT_NULL: case PT_OBJECT: return 0;
    case PT_I2: case PT_BOOLEAN: return sizeof(SHORT);
    case PT_LONG: case PT_ERROR: return sizeof(LONG);
    case PT_R4: return sizeof(float);
    case PT_DOUBLE: case PT_APPTIME: return sizeof(DOUBLE);
    case PT_CURRENCY: case PT_I8: return sizeof(LONGLONG);
    case PT_SYSTIME: return sizeof(MapiFileTime);
    case PT_CLSID: return sv.Value.lpguid ? sizeof(GUID) : 0;
    case PT_STRING8: {
        if (!sv.Value.lpszA) return 0;
        size_t len = 0;
        if (!tt_safe_cstrnlen(sv.Value.lpszA, SIZE_MAX, &len) || len >= UINT32_MAX) return 0;
        return (ULONG)(len + 1);
    }
    case PT_UNICODE: {
        if (!sv.Value.lpszW) return 0;
        size_t len = 0, b = 0;
        if (!tt_safe_cwcsnlen(sv.Value.lpszW, SIZE_MAX / sizeof(WCHAR), &len) ||
            !checked_mul_sz(len + 1, sizeof(WCHAR), &b) || b > UINT32_MAX) return 0;
        return (ULONG)b;
    }
    case PT_BINARY: return sv.Value.bin.cb;
    default:
        if (pt & MV_FLAG) {
            USHORT base = pt & (USHORT)~(MV_FLAG | MV_INSTANCE);
            ULONG c = sv.Value.MVl.cValues;
            size_t bytes = 0;
            ULONG total = 0;
            switch (base) {
            case PT_I2: return checked_mul_sz(c, sizeof(SHORT), &bytes) && bytes <= UINT32_MAX ? (ULONG)bytes : 0;
            case PT_LONG: return checked_mul_sz(c, sizeof(LONG), &bytes) && bytes <= UINT32_MAX ? (ULONG)bytes : 0;
            case PT_R4: return checked_mul_sz(c, sizeof(float), &bytes) && bytes <= UINT32_MAX ? (ULONG)bytes : 0;
            case PT_DOUBLE: case PT_APPTIME: return checked_mul_sz(c, sizeof(DOUBLE), &bytes) && bytes <= UINT32_MAX ? (ULONG)bytes : 0;
            case PT_CURRENCY: case PT_I8: return checked_mul_sz(c, sizeof(LONGLONG), &bytes) && bytes <= UINT32_MAX ? (ULONG)bytes : 0;
            case PT_SYSTIME: return checked_mul_sz(c, sizeof(MapiFileTime), &bytes) && bytes <= UINT32_MAX ? (ULONG)bytes : 0;
            case PT_CLSID: return checked_mul_sz(c, sizeof(GUID), &bytes) && bytes <= UINT32_MAX ? (ULONG)bytes : 0;
            case PT_BINARY: {
                if (!c) return 0;
                const SBinary *lpbin = sv.Value.MVbin.lpbin;
                if (!lpbin || !checked_mul_sz(c, sizeof(SBinary), &bytes) || !tt_mem_readable(lpbin, bytes)) return 0;
                for (ULONG i = 0; i < c; i++) {
                    SBinary sb = {};
                    if (!tt_probe_peek_copy(&sb, lpbin + i, sizeof sb)) return 0;
                    if (__builtin_add_overflow(total, sb.cb, &total)) return 0;
                }
                return total;
            }
            case PT_STRING8: {
                if (!c) return 0;
                const LPSTR *arr = sv.Value.MVszA.lppszA;
                if (!arr || !checked_mul_sz(c, sizeof(LPSTR), &bytes) || !tt_mem_readable(arr, bytes)) return 0;
                for (ULONG i = 0; i < c; i++) {
                    LPSTR s = nullptr;
                    if (!tt_probe_peek_copy(&s, arr + i, sizeof s)) return 0;
                    if (s) {
                        size_t l = 0;
                        if (tt_safe_cstrnlen(s, SIZE_MAX, &l)) {
                            if (l >= UINT32_MAX || __builtin_add_overflow(total, (ULONG)(l + 1), &total)) return 0;
                        }
                    }
                }
                return total;
            }
            case PT_UNICODE: {
                if (!c) return 0;
                const LPWSTR *arr = sv.Value.MVszW.lppszW;
                if (!arr || !checked_mul_sz(c, sizeof(LPWSTR), &bytes) || !tt_mem_readable(arr, bytes)) return 0;
                for (ULONG i = 0; i < c; i++) {
                    LPWSTR s = nullptr;
                    if (!tt_probe_peek_copy(&s, arr + i, sizeof s)) return 0;
                    if (s) {
                        size_t l = 0, b = 0;
                        if (tt_safe_cwcsnlen(s, SIZE_MAX / sizeof(WCHAR), &l)) {
                            if (!checked_mul_sz(l + 1, sizeof(WCHAR), &b) || b > UINT32_MAX ||
                                __builtin_add_overflow(total, (ULONG)b, &total)) return 0;
                        }
                    }
                }
                return total;
            }
            default: return 0;
            }
        }
        return 0;
    }
}

static bool prop_bad_one(const SPropValue *p)
{
    SPropValue sv = {};
    if (!p || !tt_probe_peek_copy(&sv, p, sizeof sv)) return true;
    USHORT pt = PROP_TYPE(sv.ulPropTag);
    if (!is_valid_prop_type(pt)) return true;
    if (pt == PT_CLSID) return !sv.Value.lpguid || !tt_mem_readable(sv.Value.lpguid, sizeof(GUID));
    if (pt == PT_STRING8) {
        size_t len = 0;
        return !sv.Value.lpszA || !tt_safe_cstrnlen(sv.Value.lpszA, SIZE_MAX, &len);
    }
    if (pt == PT_UNICODE) {
        size_t len = 0;
        return !sv.Value.lpszW || !tt_safe_cwcsnlen(sv.Value.lpszW, SIZE_MAX / sizeof(WCHAR), &len);
    }
    if (pt == PT_BINARY) {
        if (sv.Value.bin.cb && (!sv.Value.bin.lpb || !tt_mem_readable(sv.Value.bin.lpb, sv.Value.bin.cb)))
            return true;
        return false;
    }
    if (pt & MV_FLAG) {
        ULONG c = sv.Value.MVl.cValues;
        if (c == 0) return false;
        USHORT base = pt & (USHORT)~(MV_FLAG | MV_INSTANCE);
        if (!sv.Value.MVl.lpl) return true;
        size_t bytes = 0;
        auto chk = [&](const void *ptr, size_t elem) -> bool {
            return !checked_mul_sz(c, elem, &bytes) || !tt_mem_readable(ptr, bytes);
        };
        switch (base) {
        case PT_I2: return chk(sv.Value.MVi.lpi, sizeof(SHORT));
        case PT_LONG: return chk(sv.Value.MVl.lpl, sizeof(LONG));
        case PT_R4: return chk(sv.Value.MVflt.lpflt, sizeof(float));
        case PT_DOUBLE: case PT_APPTIME: return chk(sv.Value.MVdbl.lpdbl, sizeof(DOUBLE));
        case PT_CURRENCY: case PT_I8: return chk(sv.Value.MVli.lpli, sizeof(LONGLONG));
        case PT_SYSTIME: return chk(sv.Value.MVft.lpft, sizeof(MapiFileTime));
        case PT_CLSID: return chk(sv.Value.MVguid.lpguid, sizeof(GUID));
        case PT_BINARY: {
            const SBinary *lpbin = sv.Value.MVbin.lpbin;
            if (chk(lpbin, sizeof(SBinary))) return true;
            for (ULONG i = 0; i < c; i++) {
                SBinary sb = {};
                if (!tt_probe_peek_copy(&sb, lpbin + i, sizeof sb)) return true;
                if (sb.cb && (!sb.lpb || !tt_mem_readable(sb.lpb, sb.cb)))
                    return true;
            }
            return false;
        }
        case PT_STRING8: {
            const LPSTR *arr = sv.Value.MVszA.lppszA;
            if (chk(arr, sizeof(LPSTR))) return true;
            for (ULONG i = 0; i < c; i++) {
                LPSTR s = nullptr;
                size_t l = 0;
                if (!tt_probe_peek_copy(&s, arr + i, sizeof s) || !s || !tt_safe_cstrnlen(s, SIZE_MAX, &l)) return true;
            }
            return false;
        }
        case PT_UNICODE: {
            const LPWSTR *arr = sv.Value.MVszW.lppszW;
            if (chk(arr, sizeof(LPWSTR))) return true;
            for (ULONG i = 0; i < c; i++) {
                LPWSTR s = nullptr;
                size_t l = 0;
                if (!tt_probe_peek_copy(&s, arr + i, sizeof s) || !s || !tt_safe_cwcsnlen(s, SIZE_MAX / sizeof(WCHAR), &l)) return true;
            }
            return false;
        }
        default: return true;
        }
    }
    return false;
}

static SCODE count_props_impl(INT cValues, const SPropValue *lpProps, ULONG *lpcb)
{
    if (cValues < 0) return MAPI_E_INVALID_PARAMETER;
    if (lpcb && !tt_mem_writable(lpcb, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
    size_t props_bytes = 0;
    if (!checked_mul_sz((size_t)cValues, sizeof(SPropValue), &props_bytes)) return MAPI_E_INVALID_PARAMETER;
    if (cValues > 0 && (!lpProps || !tt_mem_readable(lpProps, props_bytes)))
        return MAPI_E_INVALID_PARAMETER;
    size_t cb = 0;
    if (!checked_add_align8_u32(cb, props_bytes)) return MAPI_E_INVALID_PARAMETER;
    for (INT i = 0; i < cValues; i++) {
        const SPropValue &p = lpProps[i];
        USHORT pt = PROP_TYPE(p.ulPropTag);
        if (!is_valid_prop_type(pt)) return MAPI_E_INVALID_PARAMETER;
        switch (pt) {
        case PT_CLSID:
            if (p.Value.lpguid) {
                if (!tt_mem_readable(p.Value.lpguid, sizeof(GUID))) return MAPI_E_INVALID_PARAMETER;
                if (!checked_add_align8_u32(cb, sizeof(GUID))) return MAPI_E_INVALID_PARAMETER;
            }
            break;
        case PT_STRING8:
            if (p.Value.lpszA) {
                size_t l = 0, sb = 0;
                if (!tt_safe_cstrnlen(p.Value.lpszA, SIZE_MAX, &l) || !tt::checked_add(l, (size_t)1, &sb)) return MAPI_E_INVALID_PARAMETER;
                if (!checked_add_align8_u32(cb, sb)) return MAPI_E_INVALID_PARAMETER;
            }
            break;
        case PT_UNICODE:
            if (p.Value.lpszW) {
                size_t l = 0, sb = 0;
                if (!tt_safe_cwcsnlen(p.Value.lpszW, SIZE_MAX / sizeof(WCHAR), &l) || !checked_mul_sz(l + 1, sizeof(WCHAR), &sb)) return MAPI_E_INVALID_PARAMETER;
                if (!checked_add_align8_u32(cb, sb)) return MAPI_E_INVALID_PARAMETER;
            }
            break;
        case PT_BINARY:
            if (p.Value.bin.cb) {
                if (!p.Value.bin.lpb || !tt_mem_readable(p.Value.bin.lpb, p.Value.bin.cb)) return MAPI_E_INVALID_PARAMETER;
                if (!checked_add_align8_u32(cb, p.Value.bin.cb)) return MAPI_E_INVALID_PARAMETER;
            }
            break;
        default:
            if (pt & MV_FLAG) {
                ULONG c = p.Value.MVl.cValues;
                USHORT base = pt & (USHORT)~(MV_FLAG | MV_INSTANCE);
                if (c) {
                    size_t arr_bytes = 0;
                    auto chk_arr = [&](const void *ptr, size_t elem) -> bool {
                        if (!ptr || !checked_mul_sz(c, elem, &arr_bytes) || !tt_mem_readable(ptr, arr_bytes)) return false;
                        return checked_add_align8_u32(cb, arr_bytes);
                    };
                    switch (base) {
                    case PT_I2: if (!chk_arr(p.Value.MVi.lpi, sizeof(SHORT))) return MAPI_E_INVALID_PARAMETER; break;
                    case PT_LONG: if (!chk_arr(p.Value.MVl.lpl, sizeof(LONG))) return MAPI_E_INVALID_PARAMETER; break;
                    case PT_R4: if (!chk_arr(p.Value.MVflt.lpflt, sizeof(float))) return MAPI_E_INVALID_PARAMETER; break;
                    case PT_DOUBLE: case PT_APPTIME: if (!chk_arr(p.Value.MVdbl.lpdbl, sizeof(DOUBLE))) return MAPI_E_INVALID_PARAMETER; break;
                    case PT_CURRENCY: case PT_I8: if (!chk_arr(p.Value.MVli.lpli, sizeof(LONGLONG))) return MAPI_E_INVALID_PARAMETER; break;
                    case PT_SYSTIME: if (!chk_arr(p.Value.MVft.lpft, sizeof(MapiFileTime))) return MAPI_E_INVALID_PARAMETER; break;
                    case PT_CLSID: if (!chk_arr(p.Value.MVguid.lpguid, sizeof(GUID))) return MAPI_E_INVALID_PARAMETER; break;
                    case PT_BINARY:
                        if (!chk_arr(p.Value.MVbin.lpbin, sizeof(SBinary))) return MAPI_E_INVALID_PARAMETER;
                        for (ULONG j = 0; j < c; j++) {
                            if (p.Value.MVbin.lpbin[j].cb) {
                                if (!p.Value.MVbin.lpbin[j].lpb || !tt_mem_readable(p.Value.MVbin.lpbin[j].lpb, p.Value.MVbin.lpbin[j].cb))
                                    return MAPI_E_INVALID_PARAMETER;
                                if (!checked_add_align8_u32(cb, p.Value.MVbin.lpbin[j].cb)) return MAPI_E_INVALID_PARAMETER;
                            }
                        }
                        break;
                    case PT_STRING8:
                        if (!chk_arr(p.Value.MVszA.lppszA, sizeof(LPSTR))) return MAPI_E_INVALID_PARAMETER;
                        for (ULONG j = 0; j < c; j++) {
                            if (p.Value.MVszA.lppszA[j]) {
                                size_t l = 0, sb = 0;
                                if (!tt_safe_cstrnlen(p.Value.MVszA.lppszA[j], SIZE_MAX, &l) || !tt::checked_add(l, (size_t)1, &sb)) return MAPI_E_INVALID_PARAMETER;
                                if (!checked_add_align8_u32(cb, sb)) return MAPI_E_INVALID_PARAMETER;
                            }
                        }
                        break;
                    case PT_UNICODE:
                        if (!chk_arr(p.Value.MVszW.lppszW, sizeof(LPWSTR))) return MAPI_E_INVALID_PARAMETER;
                        for (ULONG j = 0; j < c; j++) {
                            if (p.Value.MVszW.lppszW[j]) {
                                size_t l = 0, sb = 0;
                                if (!tt_safe_cwcsnlen(p.Value.MVszW.lppszW[j], SIZE_MAX / sizeof(WCHAR), &l) || !checked_mul_sz(l + 1, sizeof(WCHAR), &sb)) return MAPI_E_INVALID_PARAMETER;
                                if (!checked_add_align8_u32(cb, sb)) return MAPI_E_INVALID_PARAMETER;
                            }
                        }
                        break;
                    default: return MAPI_E_INVALID_PARAMETER;
                    }
                }
            }
            break;
        }
    }
    if (lpcb && !mapi_poke_u32(lpcb, (ULONG)cb)) return MAPI_E_INVALID_PARAMETER;
    return S_OK;
}

/* room: the size of lpDst where the caller made it for an earlier count (the program may have changed the properties since) */
static SCODE copy_props_impl(INT cValues, const SPropValue *lpProps, LPVOID lpDst, ULONG *lpcb, size_t room)
{
    ULONG needed = 0;
    SCODE sc = count_props_impl(cValues, lpProps, &needed);
    if (sc != S_OK) return sc;
    if (needed > room) return MAPI_E_INVALID_PARAMETER;
    if (lpcb && !mapi_poke_u32(lpcb, needed)) return MAPI_E_INVALID_PARAMETER;
    if (cValues == 0) return S_OK;
    if (!lpDst || !tt_mem_writable(lpDst, needed)) return MAPI_E_INVALID_PARAMETER;

    tt::TryBuf scratch;
    if (!scratch.resize(needed)) return MAPI_E_NOT_ENOUGH_MEMORY;
    size_t head_bytes = (size_t)cValues * sizeof(SPropValue);
    if (!tt_probe_peek_copy(scratch.bytes(), lpProps, head_bytes)) return MAPI_E_INVALID_PARAMETER;
    SPropValue *dst = reinterpret_cast<SPropValue *>(scratch.bytes());
    size_t cur_off = align8(head_bytes);
    /* n bytes of p's data in the block; false: fault or more than was counted (concurrent guest mutation) */
    auto put_off = [&](const void *p, size_t n, size_t *out_off) -> bool {
        if (!p || n > needed - cur_off) return false;
        size_t off = cur_off;
        if (n && !tt_probe_peek_copy(scratch.bytes() + off, p, n)) return false;
        cur_off += std::min<size_t>(align8(n), needed - cur_off);
        *out_off = off;
        return true;
    };
    auto put_a = [&](LPSTR &str) {
        const char *p = str;
        size_t l = 0;
        if (!tt_safe_cstrnlen(p, needed - cur_off, &l)) return false;
        size_t off = 0;
        if (!put_off(p, l + 1, &off)) return false;
        scratch.bytes()[off + l] = 0;
        str = (LPSTR)((BYTE *)lpDst + off);
        return true;
    };
    auto put_w = [&](LPWSTR &str) {
        const WCHAR *p = str;
        size_t l = 0;
        if (!tt_safe_cwcsnlen(p, (needed - cur_off) / sizeof(WCHAR), &l)) return false;
        size_t off = 0;
        if (!put_off(p, (l + 1) * sizeof(WCHAR), &off)) return false;
        reinterpret_cast<WCHAR *>(scratch.bytes() + off)[l] = 0;
        str = (LPWSTR)((BYTE *)lpDst + off);
        return true;
    };
    auto put_bin = [&](SBinary &b) {
        const ULONG cb = b.cb;
        const BYTE *lpb = b.lpb;
        if (cb && lpb) {
            size_t off = 0;
            if (!put_off(lpb, cb, &off)) return false;
            b.lpb = (BYTE *)lpDst + off;
        } else {
            b.lpb = nullptr;
        }
        return true;
    };

    for (INT i = 0; i < cValues; i++) {
        SPropValue d = dst[i];
        USHORT pt = PROP_TYPE(d.ulPropTag);
        bool ok = true;
        switch (pt) {
        case PT_CLSID:
            if (d.Value.lpguid) {
                size_t off = 0;
                ok = put_off(d.Value.lpguid, sizeof(GUID), &off);
                if (ok) d.Value.lpguid = (GUID *)((BYTE *)lpDst + off);
            }
            break;
        case PT_STRING8: if (d.Value.lpszA) ok = put_a(d.Value.lpszA); break;
        case PT_UNICODE: if (d.Value.lpszW) ok = put_w(d.Value.lpszW); break;
        case PT_BINARY: ok = put_bin(d.Value.bin); break;
        default:
            if (pt & MV_FLAG) {
                const ULONG c = d.Value.MVl.cValues;
                USHORT base = pt & (USHORT)~(MV_FLAG | MV_INSTANCE);
                if (!c) { d.Value.MVl.lpl = nullptr; break; }
                size_t arr_off = 0;
                auto copy_arr = [&](size_t elem) {
                    size_t n = 0;
                    ok = checked_mul_sz(c, elem, &n) && put_off(d.Value.MVl.lpl, n, &arr_off);
                    if (ok) d.Value.MVl.lpl = (LONG *)((BYTE *)lpDst + arr_off);
                    return ok;
                };
                switch (base) {
                case PT_I2: copy_arr(sizeof(SHORT)); break;
                case PT_LONG: copy_arr(sizeof(LONG)); break;
                case PT_R4: copy_arr(sizeof(float)); break;
                case PT_DOUBLE: case PT_APPTIME: copy_arr(sizeof(DOUBLE)); break;
                case PT_CURRENCY: case PT_I8: copy_arr(sizeof(LONGLONG)); break;
                case PT_SYSTIME: copy_arr(sizeof(MapiFileTime)); break;
                case PT_CLSID: copy_arr(sizeof(GUID)); break;
                /* the array first, then each element's data in its copy */
                case PT_BINARY:
                    if (copy_arr(sizeof(SBinary))) {
                        auto *bins = reinterpret_cast<SBinary *>(scratch.bytes() + arr_off);
                        for (ULONG j = 0; ok && j < c; j++) ok = put_bin(bins[j]);
                    }
                    break;
                case PT_STRING8:
                    if (copy_arr(sizeof(LPSTR))) {
                        auto *strs = reinterpret_cast<LPSTR *>(scratch.bytes() + arr_off);
                        for (ULONG j = 0; ok && j < c; j++) ok = !strs[j] || put_a(strs[j]);
                    }
                    break;
                case PT_UNICODE:
                    if (copy_arr(sizeof(LPWSTR))) {
                        auto *strs = reinterpret_cast<LPWSTR *>(scratch.bytes() + arr_off);
                        for (ULONG j = 0; ok && j < c; j++) ok = !strs[j] || put_w(strs[j]);
                    }
                    break;
                default: break;
                }
            }
            break;
        }
        if (!ok) return MAPI_E_INVALID_PARAMETER;
        dst[i] = d;
    }
    return tt_probe_poke_copy(lpDst, scratch.data(), needed) ? S_OK : MAPI_E_INVALID_PARAMETER;
}

static SCODE prop_copy_more_impl(SPropValue *lpDest, const SPropValue *lpSrc, PFN_ALLOCATEMORE lpAllocMore, LPVOID lpObject)
{
    if (!lpDest || !lpSrc || !lpAllocMore) return MAPI_E_INVALID_PARAMETER;
    if (lpAllocMore != mapi_alloc_more_cb && !tt_code_callable((const void *)lpAllocMore))
        return MAPI_E_INVALID_PARAMETER;
    if (!tt_mem_writable(lpDest, sizeof(SPropValue)) || !tt_mem_readable(lpSrc, sizeof(SPropValue)))
        return MAPI_E_INVALID_PARAMETER;
    SPropValue src = *lpSrc;
    *lpDest = src;
    USHORT pt = PROP_TYPE(src.ulPropTag);
    if (!is_valid_prop_type(pt)) return MAPI_E_INVALID_PARAMETER;
    auto alloc = [&](ULONG cb, LPVOID *out) -> SCODE {
        *out = nullptr;
        SCODE sc;
        if (lpAllocMore == mapi_alloc_more_cb) sc = lpAllocMore(cb, lpObject, out);
        else {
            LPVOID *gout = (LPVOID *)tt_heap_alloc(sizeof(LPVOID), true);
            if (!gout) return MAPI_E_NOT_ENOUGH_MEMORY;
            tt::UnwindUndo gu(gout, tt_heap_free);
            { tt::AppCall app; sc = lpAllocMore(cb, lpObject, gout); }
            LPVOID res = *gout;
            gu.end();
            tt_heap_free(gout);
            *out = res;
        }
        if (sc != S_OK) return sc;
        if (!*out || (cb && !tt_mem_writable(*out, cb))) return MAPI_E_INVALID_PARAMETER;
        return S_OK;
    };
    switch (pt) {
    case PT_CLSID: {
        const GUID *g = src.Value.lpguid;
        if (g) {
            GUID tmp{};
            if (!tt_peek_copy(&tmp, g, sizeof(GUID))) return MAPI_E_INVALID_PARAMETER;
            LPVOID mem = nullptr;
            SCODE sc = alloc(sizeof(GUID), &mem);
            if (sc != S_OK) return sc;
            memcpy(mem, &tmp, sizeof(GUID));
            lpDest->Value.lpguid = (GUID *)mem;
        }
        break;
    }
    case PT_STRING8: {
        const char *s = src.Value.lpszA;
        if (s) {
            std::string snap;
            bool oom = false;
            if (!tt_peek_guest_astr(s, snap, false, &oom))
                return oom ? MAPI_E_NOT_ENOUGH_MEMORY : MAPI_E_INVALID_PARAMETER;
            if (snap.size() >= UINT32_MAX) return MAPI_E_NOT_ENOUGH_MEMORY;
            LPVOID mem = nullptr;
            SCODE sc = alloc((ULONG)(snap.size() + 1), &mem);
            if (sc != S_OK) return sc;
            memcpy(mem, snap.c_str(), snap.size() + 1);
            lpDest->Value.lpszA = (LPSTR)mem;
        }
        break;
    }
    case PT_UNICODE: {
        const WCHAR *w = src.Value.lpszW;
        if (w) {
            std::u16string snap;
            bool oom = false;
            if (!tt_peek_guest_wstr(w, snap, false, &oom))
                return oom ? MAPI_E_NOT_ENOUGH_MEMORY : MAPI_E_INVALID_PARAMETER;
            size_t bytes = 0;
            if (!checked_mul_sz(snap.size() + 1, sizeof(WCHAR), &bytes) || bytes > UINT32_MAX)
                return MAPI_E_NOT_ENOUGH_MEMORY;
            LPVOID mem = nullptr;
            SCODE sc = alloc((ULONG)bytes, &mem);
            if (sc != S_OK) return sc;
            memcpy(mem, snap.c_str(), bytes);
            lpDest->Value.lpszW = (LPWSTR)mem;
        }
        break;
    }
    case PT_BINARY: {
        ULONG cb = src.Value.bin.cb;
        const BYTE *lpb = src.Value.bin.lpb;
        if (cb) {
            if (!lpb || !tt_mem_readable(lpb, cb))
                return MAPI_E_INVALID_PARAMETER;
            LPVOID mem = nullptr;
            SCODE sc = alloc(cb, &mem);
            if (sc != S_OK) return sc;
            memcpy(mem, lpb, cb);
            lpDest->Value.bin.lpb = (BYTE *)mem;
        } else {
            lpDest->Value.bin.lpb = nullptr;
        }
        break;
    }
    default:
        if (pt & MV_FLAG) {
            ULONG c = src.Value.MVl.cValues;
            if (!c) { lpDest->Value.MVl.lpl = nullptr; break; }
            USHORT base = pt & (USHORT)~(MV_FLAG | MV_INSTANCE);
            auto copy_arr = [&](size_t elem) -> SCODE {
                const void *src_arr = src.Value.MVl.lpl;
                size_t bytes = 0;
                if (!src_arr || !checked_mul_sz(c, elem, &bytes) || bytes > UINT32_MAX ||
                    !tt_mem_readable(src_arr, bytes))
                    return MAPI_E_INVALID_PARAMETER;
                LPVOID mem = nullptr;
                SCODE sc = alloc((ULONG)bytes, &mem);
                if (sc != S_OK) return sc;
                memcpy(mem, src_arr, bytes);
                lpDest->Value.MVl.lpl = (LONG *)mem;
                return S_OK;
            };
            switch (base) {
            case PT_I2: return copy_arr(sizeof(SHORT));
            case PT_LONG: return copy_arr(sizeof(LONG));
            case PT_R4: return copy_arr(sizeof(float));
            case PT_DOUBLE: case PT_APPTIME: return copy_arr(sizeof(DOUBLE));
            case PT_CURRENCY: case PT_I8: return copy_arr(sizeof(LONGLONG));
            case PT_SYSTIME: return copy_arr(sizeof(MapiFileTime));
            case PT_CLSID: return copy_arr(sizeof(GUID));
            case PT_BINARY: {
                const SBinary *src_bin = src.Value.MVbin.lpbin;
                size_t bytes = 0;
                if (!src_bin || !checked_mul_sz(c, sizeof(SBinary), &bytes) || bytes > UINT32_MAX ||
                    !tt_mem_readable(src_bin, bytes))
                    return MAPI_E_INVALID_PARAMETER;
                LPVOID mem = nullptr;
                SCODE sc = alloc((ULONG)bytes, &mem);
                if (sc != S_OK) return sc;
                SBinary *arr = (SBinary *)mem;
                for (ULONG i = 0; i < c; i++) {
                    if (!tt_mem_readable(&src_bin[i], sizeof(SBinary)))
                        return MAPI_E_INVALID_PARAMETER;
                    SBinary elem = src_bin[i];
                    arr[i].cb = elem.cb;
                    if (elem.cb) {
                        if (!elem.lpb || !tt_mem_readable(elem.lpb, elem.cb))
                            return MAPI_E_INVALID_PARAMETER;
                        LPVOID b = nullptr;
                        sc = alloc(elem.cb, &b);
                        if (sc != S_OK) return sc;
                        memcpy(b, elem.lpb, elem.cb);
                        arr[i].lpb = (BYTE *)b;
                    } else arr[i].lpb = nullptr;
                }
                lpDest->Value.MVbin.lpbin = arr;
                break;
            }
            case PT_STRING8: {
                const LPSTR *src_a = src.Value.MVszA.lppszA;
                size_t bytes = 0;
                if (!src_a || !checked_mul_sz(c, sizeof(LPSTR), &bytes) || bytes > UINT32_MAX ||
                    !tt_mem_readable(src_a, bytes))
                    return MAPI_E_INVALID_PARAMETER;
                LPVOID mem = nullptr;
                SCODE sc = alloc((ULONG)bytes, &mem);
                if (sc != S_OK) return sc;
                LPSTR *arr = (LPSTR *)mem;
                for (ULONG i = 0; i < c; i++) {
                    const char *sp = nullptr;
                    if (!tt_peek_copy(&sp, &src_a[i], sizeof(LPSTR)))
                        return MAPI_E_INVALID_PARAMETER;
                    if (sp) {
                        std::string snap;
                        bool oom = false;
                        if (!tt_peek_guest_astr(sp, snap, false, &oom))
                            return oom ? MAPI_E_NOT_ENOUGH_MEMORY : MAPI_E_INVALID_PARAMETER;
                        if (snap.size() >= UINT32_MAX) return MAPI_E_NOT_ENOUGH_MEMORY;
                        LPVOID s = nullptr;
                        sc = alloc((ULONG)(snap.size() + 1), &s);
                        if (sc != S_OK) return sc;
                        memcpy(s, snap.c_str(), snap.size() + 1);
                        arr[i] = (LPSTR)s;
                    } else arr[i] = nullptr;
                }
                lpDest->Value.MVszA.lppszA = arr;
                break;
            }
            case PT_UNICODE: {
                const LPWSTR *src_w = src.Value.MVszW.lppszW;
                size_t bytes = 0;
                if (!src_w || !checked_mul_sz(c, sizeof(LPWSTR), &bytes) || bytes > UINT32_MAX ||
                    !tt_mem_readable(src_w, bytes))
                    return MAPI_E_INVALID_PARAMETER;
                LPVOID mem = nullptr;
                SCODE sc = alloc((ULONG)bytes, &mem);
                if (sc != S_OK) return sc;
                LPWSTR *arr = (LPWSTR *)mem;
                for (ULONG i = 0; i < c; i++) {
                    const WCHAR *wp = nullptr;
                    if (!tt_peek_copy(&wp, &src_w[i], sizeof(LPWSTR)))
                        return MAPI_E_INVALID_PARAMETER;
                    if (wp) {
                        std::u16string snap;
                        bool oom = false;
                        if (!tt_peek_guest_wstr(wp, snap, false, &oom))
                            return oom ? MAPI_E_NOT_ENOUGH_MEMORY : MAPI_E_INVALID_PARAMETER;
                        size_t sb = 0;
                        if (!checked_mul_sz(snap.size() + 1, sizeof(WCHAR), &sb) || sb > UINT32_MAX)
                            return MAPI_E_NOT_ENOUGH_MEMORY;
                        LPVOID s = nullptr;
                        sc = alloc((ULONG)sb, &s);
                        if (sc != S_OK) return sc;
                        memcpy(s, snap.c_str(), sb);
                        arr[i] = (LPWSTR)s;
                    } else arr[i] = nullptr;
                }
                lpDest->Value.MVszW.lppszW = arr;
                break;
            }
            default: return MAPI_E_INVALID_PARAMETER;
            }
        }
        break;
    }
    return S_OK;
}

static LONG compare_props_impl(const SPropValue *p1, const SPropValue *p2)
{
    if (!p1 || !p2) return p1 == p2 ? 0 : (p1 ? 1 : -1);
    SPropValue v1{}, v2{};
    bool ok1 = tt_peek_copy(&v1, p1, sizeof(v1));
    bool ok2 = tt_peek_copy(&v2, p2, sizeof(v2));
    if (!ok1 || !ok2) return ok1 == ok2 ? 0 : (ok1 ? 1 : -1);
    USHORT t1 = PROP_TYPE(v1.ulPropTag), t2 = PROP_TYPE(v2.ulPropTag);
    if (t1 != t2) return (t1 < t2) ? -1 : 1;
    switch (t1) {
    case PT_NULL: case PT_UNSPECIFIED: return 0;
    case PT_I2: return (v1.Value.i < v2.Value.i) ? -1 : (v1.Value.i > v2.Value.i) ? 1 : 0;
    case PT_LONG: return (v1.Value.l < v2.Value.l) ? -1 : (v1.Value.l > v2.Value.l) ? 1 : 0;
    case PT_ERROR: return (v1.Value.err < v2.Value.err) ? -1 : (v1.Value.err > v2.Value.err) ? 1 : 0;
    case PT_R4: return (v1.Value.flt < v2.Value.flt) ? -1 : (v1.Value.flt > v2.Value.flt) ? 1 : 0;
    case PT_DOUBLE: case PT_APPTIME:
        return (v1.Value.dbl < v2.Value.dbl) ? -1 : (v1.Value.dbl > v2.Value.dbl) ? 1 : 0;
    case PT_CURRENCY: case PT_I8:
        return (v1.Value.li < v2.Value.li) ? -1 : (v1.Value.li > v2.Value.li) ? 1 : 0;
    case PT_BOOLEAN: {
        int b1 = v1.Value.b ? 1 : 0, b2 = v2.Value.b ? 1 : 0;
        return b1 - b2;
    }
    case PT_SYSTIME: {
        uint64_t u1 = ((uint64_t)v1.Value.ft.dwHighDateTime << 32) | v1.Value.ft.dwLowDateTime;
        uint64_t u2 = ((uint64_t)v2.Value.ft.dwHighDateTime << 32) | v2.Value.ft.dwLowDateTime;
        return (u1 < u2) ? -1 : (u1 > u2) ? 1 : 0;
    }
    case PT_STRING8: {
        const char *s1 = v1.Value.lpszA ? v1.Value.lpszA : "";
        const char *s2 = v2.Value.lpszA ? v2.Value.lpszA : "";
        size_t l1 = 0, l2 = 0;
        if (!tt_safe_cstrnlen(s1, SIZE_MAX, &l1) || !tt_safe_cstrnlen(s2, SIZE_MAX, &l2)) return 0;
        size_t m = std::min(l1, l2);
        int c = m ? memcmp(s1, s2, m) : 0;
        if (c != 0) return c < 0 ? -1 : 1;
        return (l1 < l2) ? -1 : (l1 > l2) ? 1 : 0;
    }
    case PT_UNICODE: {
        static const WCHAR empty[1] = { 0 };
        const WCHAR *s1 = v1.Value.lpszW ? v1.Value.lpszW : empty;
        const WCHAR *s2 = v2.Value.lpszW ? v2.Value.lpszW : empty;
        size_t l1 = 0, l2 = 0;
        if (!tt_safe_cwcsnlen(s1, SIZE_MAX / sizeof(WCHAR), &l1) || !tt_safe_cwcsnlen(s2, SIZE_MAX / sizeof(WCHAR), &l2)) return 0;
        size_t m = std::min(l1, l2);
        for (size_t i = 0; i < m; i++) {
            if (s1[i] != s2[i]) return (s1[i] < s2[i]) ? -1 : 1;
        }
        return (l1 < l2) ? -1 : (l1 > l2) ? 1 : 0;
    }
    case PT_CLSID: {
        if (!v1.Value.lpguid || !v2.Value.lpguid)
            return v1.Value.lpguid == v2.Value.lpguid ? 0 : (v1.Value.lpguid ? 1 : -1);
        GUID g1{}, g2{};
        if (!tt_peek_copy(&g1, v1.Value.lpguid, sizeof(g1)) || !tt_peek_copy(&g2, v2.Value.lpguid, sizeof(g2)))
            return 0;
        int c = memcmp(&g1, &g2, sizeof(GUID));
        return c < 0 ? -1 : c > 0 ? 1 : 0;
    }
    case PT_BINARY: {
        ULONG m = std::min(v1.Value.bin.cb, v2.Value.bin.cb);
        if (m && v1.Value.bin.lpb && v2.Value.bin.lpb) {
            if (!tt_mem_readable(v1.Value.bin.lpb, m) || !tt_mem_readable(v2.Value.bin.lpb, m))
                return 0;
            int c = memcmp(v1.Value.bin.lpb, v2.Value.bin.lpb, m);
            if (c != 0) return c < 0 ? -1 : 1;
        }
        return (v1.Value.bin.cb < v2.Value.bin.cb) ? -1 : (v1.Value.bin.cb > v2.Value.bin.cb) ? 1 : 0;
    }
    default: return 0;
    }
}

/* ==================================================================
 * 3. COM Interfaces & Implementations (all in named namespace tt_mapi)
 * ================================================================== */
struct IMAPIProp_ : tt::IUnknown {
    virtual HRESULT WINAPI GetLastError(HRESULT hResult, ULONG ulFlags, void **lppMAPIError) = 0;
    virtual HRESULT WINAPI SaveChanges(ULONG ulFlags) = 0;
    virtual HRESULT WINAPI GetProps(SPropTagArray *lpPropTagArray, ULONG ulFlags, ULONG *lpcValues, SPropValue **lppPropArray) = 0;
    virtual HRESULT WINAPI GetPropList(ULONG ulFlags, SPropTagArray **lppPropTagArray) = 0;
    virtual HRESULT WINAPI OpenProperty(ULONG ulPropTag, const GUID *lpiid, ULONG ulInterfaceOptions, ULONG ulFlags, tt::IUnknown **lppUnk) = 0;
    virtual HRESULT WINAPI SetProps(ULONG cValues, SPropValue *lpPropArray, SPropProblemArray **lppProblems) = 0;
    virtual HRESULT WINAPI DeleteProps(SPropTagArray *lpPropTagArray, SPropProblemArray **lppProblems) = 0;
    virtual HRESULT WINAPI CopyTo(ULONG ciidExclude, const GUID *rgiidExclude, SPropTagArray *lpExcludeProps,
                                  ULONG_PTR ulUIParam, void *lpProgress, const GUID *lpInterface, LPVOID lpDestObj,
                                  ULONG ulFlags, SPropProblemArray **lppProblems) = 0;
    virtual HRESULT WINAPI CopyProps(SPropTagArray *lpIncludeProps, ULONG_PTR ulUIParam, void *lpProgress,
                                     const GUID *lpInterface, LPVOID lpDestObj, ULONG ulFlags,
                                     SPropProblemArray **lppProblems) = 0;
    virtual HRESULT WINAPI GetNamesFromIDs(SPropTagArray **lppPropTags, const GUID *lpPropSetGuid, ULONG ulFlags,
                                           ULONG *lpcPropNames, MAPINAMEID ***lpppPropNames) = 0;
    virtual HRESULT WINAPI GetIDsFromNames(ULONG cPropNames, MAPINAMEID **lppPropNames, ULONG ulFlags,
                                           SPropTagArray **lppPropTags) = 0;
};

struct IPropData_ : IMAPIProp_ {
    virtual HRESULT WINAPI HrSetObjAccess(ULONG ulAccess) = 0;
    virtual HRESULT WINAPI HrSetPropAccess(SPropTagArray *lpPropTagArray, ULONG *rgulAccess) = 0;
    virtual HRESULT WINAPI HrGetPropAccess(SPropTagArray **lppPropTagArray, ULONG **lprgulAccess) = 0;
    virtual HRESULT WINAPI HrAddObjProps(SPropTagArray *lppPropTagArray, SPropProblemArray **lppProblems) = 0;
};

struct IMAPITable_ : tt::IUnknown {
    virtual HRESULT WINAPI GetLastError(HRESULT hResult, ULONG ulFlags, void **lppMAPIError) = 0;
    virtual HRESULT WINAPI Advise(ULONG ulEventMask, void *lpAdviseSink, ULONG_PTR *lpulConnection) = 0;
    virtual HRESULT WINAPI Unadvise(ULONG_PTR ulConnection) = 0;
    virtual HRESULT WINAPI GetStatus(ULONG *lpulTableStatus, ULONG *lpulTableType) = 0;
    virtual HRESULT WINAPI SetColumns(SPropTagArray *lpPropTagArray, ULONG ulFlags) = 0;
    virtual HRESULT WINAPI QueryColumns(ULONG ulFlags, SPropTagArray **lpPropTagArray) = 0;
    virtual HRESULT WINAPI GetRowCount(ULONG ulFlags, ULONG *lpulCount) = 0;
    virtual HRESULT WINAPI SeekRow(ULONG bkOrigin, LONG lRowCount, LONG *lplRowsSought) = 0;
    virtual HRESULT WINAPI SeekRowApprox(ULONG ulNumerator, ULONG ulDenominator) = 0;
    virtual HRESULT WINAPI QueryPosition(ULONG *lpulRow, ULONG *lpulNumerator, ULONG *lpulDenominator) = 0;
    virtual HRESULT WINAPI FindRow(void *lpRestriction, ULONG bkOrigin, ULONG ulFlags) = 0;
    virtual HRESULT WINAPI Restrict(void *lpRestriction, ULONG ulFlags) = 0;
    virtual HRESULT WINAPI CreateBookmark(ULONG *lpbkPosition) = 0;
    virtual HRESULT WINAPI FreeBookmark(ULONG bkPosition) = 0;
    virtual HRESULT WINAPI SortTable(void *lpSortCriteria, ULONG ulFlags) = 0;
    virtual HRESULT WINAPI QuerySortOrder(void **lppSortCriteria) = 0;
    virtual HRESULT WINAPI QueryRows(LONG lRowCount, ULONG ulFlags, SRowSet **lppRows) = 0;
    virtual HRESULT WINAPI Abort() = 0;
    virtual HRESULT WINAPI ExpandRow(ULONG cbInstanceKey, BYTE *pbInstanceKey, ULONG ulRowCount, ULONG ulFlags, SRowSet **lppRows, ULONG *lpulMoreRows) = 0;
    virtual HRESULT WINAPI CollapseRow(ULONG cbInstanceKey, BYTE *pbInstanceKey, ULONG ulFlags, ULONG *lpulRowCount) = 0;
    virtual HRESULT WINAPI WaitForCompletion(ULONG ulFlags, ULONG ulTimeout, ULONG *lpulTableStatus) = 0;
    virtual HRESULT WINAPI GetCollapseState(ULONG ulFlags, ULONG cbInstanceKey, BYTE *lpbInstanceKey, ULONG *lpcbCollapseState, BYTE **lppbCollapseState) = 0;
    virtual HRESULT WINAPI SetCollapseState(ULONG ulFlags, ULONG cbCollapseState, BYTE *pbCollapseState, ULONG *lpbkLocation) = 0;
};

struct IPropDataImpl final : IPropData_ {
    struct Entry {
        SPropValue *val;
        ULONG access;
    };
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    PFN_ALLOCATEBUFFER alloc_;
    PFN_ALLOCATEMORE alloc_more_;
    PFN_FREEBUFFER free_;
    ULONG obj_access_ = 2; /* IPROP_READWRITE */
    std::atomic<HRESULT> last_err_{S_OK};
    std::vector<Entry> props_;

    IPropDataImpl(PFN_ALLOCATEBUFFER a, PFN_ALLOCATEMORE m, PFN_FREEBUFFER f)
        : alloc_(a), alloc_more_(m), free_(f) {}
    ~IPropDataImpl() {
        for (auto &e : props_)
            if (e.val) mapi_free_buffer(e.val);
        pthread_mutex_destroy(&mu_);
    }

    SCODE call_alloc_(ULONG cb, LPVOID *out) const {
        *out = nullptr;
        LPVOID *gout = (LPVOID *)tt_heap_alloc(sizeof(LPVOID), true);
        if (!gout) return MAPI_E_NOT_ENOUGH_MEMORY;
        tt::UnwindUndo gu(gout, tt_heap_free);
        SCODE sc;
        { tt::AppCall app; sc = alloc_(cb, gout); }
        LPVOID res = *gout;
        gu.end();
        tt_heap_free(gout);
        if (sc != S_OK) return sc;
        if (!res || (cb && !tt_mem_writable(res, cb))) return MAPI_E_INVALID_PARAMETER;
        *out = res;
        return S_OK;
    }
    ULONG call_free_(LPVOID p) const { tt::AppCall app; return free_(p); }

    static HRESULT read_tag_array(SPropTagArray *lpTags, std::vector<ULONG> &out) {
        if (!lpTags) return S_OK;
        if (!tt_mem_readable(lpTags, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
        ULONG c = lpTags->cValues;
        size_t bytes = 0;
        if (!checked_mul_sz(c, sizeof(ULONG), &bytes)) return MAPI_E_INVALID_PARAMETER;
        if (c && !tt_mem_readable(lpTags->aulPropTag, bytes)) return MAPI_E_INVALID_PARAMETER;
        if (bytes && !tt::try_alloc_probe(bytes)) return MAPI_E_NOT_ENOUGH_MEMORY;
        out.clear();
        if (c) {
            out.reserve(c);
            out.resize(c);
            if (!tt_probe_peek_copy(out.data(), lpTags->aulPropTag, bytes)) return MAPI_E_INVALID_PARAMETER;
        }
        return S_OK;
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(riid);
        GUID g{};
        if (!p || !tt_probe_peek_copy(&g, p, sizeof g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IMAPIProp_ || g == IID_IMAPIPropData_)
            return tt::com_publish(ppv, static_cast<IPropData_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_DELETE_THIS();
        return r;
    }
    HRESULT WINAPI GetLastError(HRESULT hResult, ULONG ulFlags, void **lppMAPIError) override {
        (void)ulFlags;
        if (!tt::com_clear(lppMAPIError)) return MAPI_E_INVALID_PARAMETER;
        if (SUCCEEDED(hResult) || last_err_.load(std::memory_order_acquire) != hResult) return S_OK;
        struct MapiError_ { ULONG ulVersion; char *lpszError; char *lpszComponent; ULONG ulLowLevelError; ULONG ulContext; };
        PFN_FREEBUFFER fn_free = free_;
        LPVOID mem = nullptr;
        SCODE sc = call_alloc_((ULONG)sizeof(MapiError_), &mem);
        if (sc != S_OK || !mem) return sc != S_OK ? sc : MAPI_E_NOT_ENOUGH_MEMORY;
        memset(mem, 0, sizeof(MapiError_));
        ((MapiError_ *)mem)->ulLowLevelError = (ULONG)hResult;
        if (!mapi_poke(lppMAPIError, mem)) {
            { tt::AppCall app; fn_free(mem); }
            return MAPI_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
    HRESULT WINAPI SaveChanges(ULONG) override { return S_OK; }

    HRESULT WINAPI GetProps(SPropTagArray *lpTags, ULONG ulFlags, ULONG *lpcValues, SPropValue **lppProps) override {
        (void)ulFlags;
        if (!lpcValues || !lppProps || !tt_mem_writable(lpcValues, sizeof(ULONG)) || !tt_mem_writable(lppProps, sizeof(void *)))
            return MAPI_E_INVALID_PARAMETER;
        if (!mapi_poke_u32(lpcValues, (ULONG)0) || !tt::com_clear(lppProps))
            return MAPI_E_INVALID_PARAMETER;
        struct GetPropsState {
            IPropDataImpl *self = nullptr;
            std::vector<SPropValue *> snap;
            std::vector<ULONG> tags_out;
            SPropValue *out = nullptr;
            static void drop(GetPropsState *s) {
                if (SPropValue *o = s->out) { s->out = nullptr; if (s->self) s->self->call_free_(o); }
            }
            ~GetPropsState() {
                for (SPropValue *p : snap) if (p) mapi_free_buffer(p);
                if (self) self->Release();
            }
        };
        tt::Box<GetPropsState, GetPropsState::drop> st;
        if (!st) return MAPI_E_NOT_ENOUGH_MEMORY;
        AddRef();
        st->self = this;
        {
            std::vector<ULONG> want_tags;
            if (HRESULT rhr = read_tag_array(lpTags, want_tags); rhr != S_OK) return rhr;

            /* Snapshot matching properties under mu_ using internal MAPI allocator (never call guest alloc_ under mu_) */
            tt::SysvScopedLock lk(mu_);
            if (!lpTags) {
                if (!tt::try_vec_grow(st->tags_out, props_.size()))
                    return MAPI_E_NOT_ENOUGH_MEMORY;
                for (const auto &e : props_) st->tags_out.push_back(e.val->ulPropTag);
            } else {
                st->tags_out = std::move(want_tags);
            }
            size_t cnt = st->tags_out.size();
            size_t out_bytes = 0;
            if (!checked_mul_sz(cnt, sizeof(SPropValue), &out_bytes) || out_bytes > UINT32_MAX ||
                !tt::try_vec_grow(st->snap, cnt)) {
                return MAPI_E_NOT_ENOUGH_MEMORY;
            }
            st->snap.resize(cnt, nullptr);
            for (size_t i = 0; i < st->tags_out.size(); i++) {
                ULONG wantTag = st->tags_out[i];
                for (const auto &e : props_) {
                    if (PROP_ID(e.val->ulPropTag) == PROP_ID(wantTag) &&
                        (PROP_TYPE(wantTag) == PT_UNSPECIFIED || PROP_TYPE(e.val->ulPropTag) == PROP_TYPE(wantTag))) {
                        LPVOID dup = nullptr;
                        if (mapi_alloc_buffer(sizeof(SPropValue), &dup) == S_OK) {
                            if (prop_copy_more_impl((SPropValue *)dup, e.val, mapi_alloc_more_cb, dup) == S_OK)
                                st->snap[i] = (SPropValue *)dup;
                            else
                                mapi_free_buffer(dup);
                        }
                        break;
                    }
                }
            }
        }

        ULONG count = (ULONG)st->tags_out.size();
        if (count == 0) return S_OK;
        size_t alloc_bytes = 0;
        if (!checked_mul_sz(count, sizeof(SPropValue), &alloc_bytes) || alloc_bytes > UINT32_MAX)
            return MAPI_E_NOT_ENOUGH_MEMORY;
        LPVOID buf = nullptr;
        SCODE sc = call_alloc_((ULONG)alloc_bytes, &buf);
        if (sc != S_OK || !buf)
            return sc != S_OK ? sc : MAPI_E_NOT_ENOUGH_MEMORY;
        st->out = (SPropValue *)buf;
        SPropValue *out = st->out;
        bool had_err = false;
        for (ULONG i = 0; i < count; i++) {
            if (st->snap[i]) {
                sc = prop_copy_more_impl(&out[i], st->snap[i], alloc_more_, out);
                if (sc != S_OK)
                    return sc;
            } else {
                SPropValue ev{};
                ev.ulPropTag = CHANGE_PROP_TYPE(st->tags_out[i], PT_ERROR);
                ev.dwAlignPad = 0;
                ev.Value.err = MAPI_E_NOT_FOUND;
                if (!tt_probe_poke_copy(&out[i], &ev, sizeof(ev)))
                    return MAPI_E_INVALID_PARAMETER;
                had_err = true;
            }
        }
        if (!mapi_poke(lpcValues, count))
            return MAPI_E_INVALID_PARAMETER;
        if (!mapi_poke(lppProps, out)) {
            (void)mapi_poke(lpcValues, (ULONG)0);
            return MAPI_E_INVALID_PARAMETER;
        }
        st->out = nullptr;
        return had_err ? MAPI_W_ERRORS_RETURNED : S_OK;
    }

    HRESULT WINAPI GetPropList(ULONG, SPropTagArray **lppTags) override {
        if (!tt::com_clear(lppTags)) return MAPI_E_INVALID_PARAMETER;
        struct ListState {
            IPropDataImpl *self = nullptr;
            std::vector<ULONG> tags;
            LPVOID mem = nullptr;
            static void drop(ListState *s) {
                if (LPVOID m = s->mem) { s->mem = nullptr; if (s->self) s->self->call_free_(m); }
            }
            ~ListState() { if (self) self->Release(); }
        };
        tt::Box<ListState, ListState::drop> st;
        if (!st) return MAPI_E_NOT_ENOUGH_MEMORY;
        AddRef();
        st->self = this;
        {
            tt::SysvScopedLock lk(mu_);
            if (!tt::try_vec_grow(st->tags, props_.size()))
                return MAPI_E_NOT_ENOUGH_MEMORY;
            for (const auto &e : props_) st->tags.push_back(e.val->ulPropTag);
        }
        size_t arr_bytes = 0, total = 0;
        if (!checked_mul_sz(st->tags.size(), sizeof(ULONG), &arr_bytes) ||
            __builtin_add_overflow(sizeof(ULONG), arr_bytes, &total) || total > UINT32_MAX)
            return MAPI_E_NOT_ENOUGH_MEMORY;
        SCODE sc = call_alloc_((ULONG)total, &st->mem);
        if (sc != S_OK || !st->mem) return sc != S_OK ? sc : MAPI_E_NOT_ENOUGH_MEMORY;
        SPropTagArray *arr = (SPropTagArray *)st->mem;
        arr->cValues = (ULONG)st->tags.size();
        for (size_t i = 0; i < st->tags.size(); i++) arr->aulPropTag[i] = st->tags[i];
        if (!mapi_poke(lppTags, arr)) return MAPI_E_INVALID_PARAMETER;
        st->mem = nullptr;
        return S_OK;
    }

    HRESULT WINAPI OpenProperty(ULONG, const GUID *, ULONG, ULONG, tt::IUnknown **lppUnk) override {
        if (lppUnk) (void)tt::com_clear(lppUnk);
        return MAPI_E_NO_SUPPORT;
    }

    HRESULT WINAPI SetProps(ULONG cValues, SPropValue *lpProps, SPropProblemArray **lppProblems) override {
        if (lppProblems && !tt::com_clear(lppProblems)) return MAPI_E_INVALID_PARAMETER;
        size_t pbytes = 0;
        if (!checked_mul_sz(cValues, sizeof(SPropValue), &pbytes)) return MAPI_E_INVALID_PARAMETER;
        if (cValues && (!lpProps || !tt_mem_readable(lpProps, pbytes))) return MAPI_E_INVALID_PARAMETER;
        size_t sbytes = 0;
        if (!checked_mul_sz(cValues, sizeof(SPropValue *), &sbytes) ||
            (sbytes && !tt::try_alloc_probe(sbytes)))
            return MAPI_E_NOT_ENOUGH_MEMORY;

        /* Clone incoming properties into internal MAPI buffers BEFORE acquiring mu_ */
        std::vector<SPropProblem> probs;
        {
            std::vector<SPropValue *> staged;
            staged.reserve(cValues);
            staged.assign(cValues, nullptr);
            auto push_prob = [&](SPropProblem pr) -> bool {
                if (!lppProblems) return true;
                if (probs.size() == probs.capacity()) {
                    size_t cap = probs.capacity();
                    size_t grow = cap ? (cap / 2u < 16u ? 16u : cap / 2u) : 16u;
                    size_t next_cap = 0, pb = 0;
                    if (__builtin_add_overflow(cap, grow, &next_cap) ||
                        !checked_mul_sz(next_cap, sizeof(SPropProblem), &pb) || !tt::try_alloc_probe(pb)) {
                        next_cap = cap + 1u;
                        if (!checked_mul_sz(next_cap, sizeof(SPropProblem), &pb) || !tt::try_alloc_probe(pb))
                            return false;
                    }
                    probs.reserve(next_cap);
                }
                probs.push_back(pr);
                return true;
            };
            size_t valid_cnt = 0;
            for (ULONG i = 0; i < cValues; i++) {
                USHORT pt = PROP_TYPE(lpProps[i].ulPropTag);
                if (pt == PT_ERROR || pt == PT_NULL || pt == PT_OBJECT || !is_valid_prop_type(pt)) {
                    if (!push_prob({ i, lpProps[i].ulPropTag, MAPI_E_INVALID_PARAMETER })) {
                        for (SPropValue *p : staged) if (p) mapi_free_buffer(p);
                        return MAPI_E_NOT_ENOUGH_MEMORY;
                    }
                    continue;
                }
                LPVOID mem = nullptr;
                SCODE sc = mapi_alloc_buffer(sizeof(SPropValue), &mem);
                if (sc != S_OK) {
                    for (SPropValue *p : staged) if (p) mapi_free_buffer(p);
                    return sc;
                }
                sc = prop_copy_more_impl((SPropValue *)mem, &lpProps[i], mapi_alloc_more_cb, mem);
                if (sc != S_OK) {
                    mapi_free_buffer(mem);
                    for (SPropValue *p : staged) if (p) mapi_free_buffer(p);
                    return sc;
                }
                staged[i] = (SPropValue *)mem;
                valid_cnt++;
            }

            std::vector<SPropValue *> to_free;
            if (valid_cnt) {
                if (!tt::try_vec_grow(to_free, valid_cnt)) {
                    for (SPropValue *p : staged) if (p) mapi_free_buffer(p);
                    return MAPI_E_NOT_ENOUGH_MEMORY;
                }
            }
            pthread_mutex_lock(&mu_);
            if (obj_access_ == 1) { /* IPROP_READONLY */
                pthread_mutex_unlock(&mu_);
                for (SPropValue *p : staged) if (p) mapi_free_buffer(p);
                return MAPI_E_NO_ACCESS;
            }
            if (valid_cnt) {
                size_t need_props = 0;
                if (__builtin_add_overflow(props_.size(), valid_cnt, &need_props) ||
                    !tt::try_vec_grow(props_, need_props)) {
                    pthread_mutex_unlock(&mu_);
                    for (SPropValue *p : staged) if (p) mapi_free_buffer(p);
                    return MAPI_E_NOT_ENOUGH_MEMORY;
                }
            }
            for (ULONG i = 0; i < cValues; i++) {
                SPropValue *copy = staged[i];
                if (!copy) continue;
                bool replaced = false;
                for (auto &e : props_) {
                    if (PROP_ID(e.val->ulPropTag) == PROP_ID(copy->ulPropTag)) {
                        if (e.access == 1) {
                            to_free.push_back(copy);
                            (void)push_prob({ i, copy->ulPropTag, MAPI_E_NO_ACCESS });
                        } else {
                            to_free.push_back(e.val);
                            e.val = copy;
                        }
                        replaced = true;
                        break;
                    }
                }
                if (!replaced) props_.push_back({ copy, 2 });
            }
            pthread_mutex_unlock(&mu_);
            for (SPropValue *p : to_free) mapi_free_buffer(p);
        }

        if (lppProblems && !probs.empty()) {
            size_t pb = 0, tot = 0;
            if (checked_mul_sz(probs.size(), sizeof(SPropProblem), &pb) &&
                !__builtin_add_overflow(sizeof(ULONG), pb, &tot) && tot <= UINT32_MAX) {
                PFN_FREEBUFFER fn_free = free_;
                auto *pvec = new (std::nothrow) std::vector<SPropProblem>(std::move(probs));
                if (pvec) {
                    tt::UnwindUndo p_undo(pvec, [](void *p) { delete static_cast<std::vector<SPropProblem> *>(p); });
                    LPVOID mem = nullptr;
                    if (call_alloc_((ULONG)tot, &mem) == S_OK && mem) {
                        SPropProblemArray *pa = (SPropProblemArray *)mem;
                        pa->cProblem = (ULONG)pvec->size();
                        memcpy(pa->aProblem, pvec->data(), pb);
                        if (!mapi_poke(lppProblems, pa)) { tt::AppCall app; fn_free(pa); }
                    }
                    p_undo.end();
                    delete pvec;
                }
            }
        }
        return S_OK;
    }

    HRESULT WINAPI DeleteProps(SPropTagArray *lpTags, SPropProblemArray **lppProblems) override {
        if (lppProblems && !tt::com_clear(lppProblems)) return MAPI_E_INVALID_PARAMETER;
        if (!lpTags) return MAPI_E_INVALID_PARAMETER;
        std::vector<SPropProblem> probs;
        {
            std::vector<ULONG> del_tags;
            if (HRESULT rhr = read_tag_array(lpTags, del_tags); rhr != S_OK) return rhr;

            std::vector<SPropValue *> to_free;
            if (!tt::try_vec_grow(probs, del_tags.size()) || !tt::try_vec_grow(to_free, del_tags.size()))
                return MAPI_E_NOT_ENOUGH_MEMORY;
            pthread_mutex_lock(&mu_);
            if (obj_access_ == 1) { pthread_mutex_unlock(&mu_); return MAPI_E_NO_ACCESS; }
            for (size_t i = 0; i < del_tags.size(); i++) {
                USHORT id = PROP_ID(del_tags[i]);
                for (auto it = props_.begin(); it != props_.end(); ++it) {
                    if (PROP_ID(it->val->ulPropTag) == id) {
                        if (it->access == 1) {
                            probs.push_back({ (ULONG)i, del_tags[i], MAPI_E_NO_ACCESS });
                        } else {
                            to_free.push_back(it->val);
                            props_.erase(it);
                        }
                        break;
                    }
                }
            }
            pthread_mutex_unlock(&mu_);
            for (SPropValue *p : to_free) mapi_free_buffer(p);
        }

        if (lppProblems && !probs.empty()) {
            size_t pb = 0, tot = 0;
            if (checked_mul_sz(probs.size(), sizeof(SPropProblem), &pb) &&
                !__builtin_add_overflow(sizeof(ULONG), pb, &tot) && tot <= UINT32_MAX) {
                PFN_FREEBUFFER fn_free = free_;
                auto *pvec = new (std::nothrow) std::vector<SPropProblem>(std::move(probs));
                if (pvec) {
                    tt::UnwindUndo p_undo(pvec, [](void *p) { delete static_cast<std::vector<SPropProblem> *>(p); });
                    LPVOID mem = nullptr;
                    if (call_alloc_((ULONG)tot, &mem) == S_OK && mem) {
                        SPropProblemArray *pa = (SPropProblemArray *)mem;
                        pa->cProblem = (ULONG)pvec->size();
                        memcpy(pa->aProblem, pvec->data(), pb);
                        if (!mapi_poke(lppProblems, pa)) { tt::AppCall app; fn_free(pa); }
                    }
                    p_undo.end();
                    delete pvec;
                }
            }
        }
        return S_OK;
    }

    HRESULT copy_to_dest_(SPropTagArray *lpTags, bool is_exclude, LPVOID lpDestObj, SPropProblemArray **lppProblems) {
        if (!lpDestObj || !tt_probe_com_slots(lpDestObj, {8}, false))
            return MAPI_E_INVALID_PARAMETER;
        if (lppProblems && !tt_mem_writable(lppProblems, sizeof(void *)))
            return MAPI_E_INVALID_PARAMETER;
        struct CopyState {
            IPropDataImpl *self = nullptr;
            std::vector<ULONG> excl_tags;
            SPropValue *vals = nullptr;
            SPropValue *staged = nullptr;
            static void drop(CopyState *s) {
                if (SPropValue *v = s->vals) { s->vals = nullptr; if (s->self) s->self->call_free_(v); }
            }
            ~CopyState() {
                if (staged) tt_heap_free(staged);
                if (self) self->Release();
            }
        };
        tt::Box<CopyState, CopyState::drop> cs;
        if (!cs) return MAPI_E_NOT_ENOUGH_MEMORY;
        AddRef();
        cs->self = this;

        if (is_exclude && lpTags) {
            if (HRESULT rhr = read_tag_array(lpTags, cs->excl_tags); rhr != S_OK) return rhr;
        }

        ULONG c = 0;
        SPropValue *vals = nullptr;
        HRESULT hr = GetProps(is_exclude ? nullptr : lpTags, 0, &c, &vals);
        cs->vals = vals;
        if (FAILED(hr) || !c || !cs->vals) return hr;

        ULONG kept = 0;
        size_t sbytes = 0;
        if (!checked_mul_sz(c, sizeof(SPropValue), &sbytes)) return MAPI_E_NOT_ENOUGH_MEMORY;
        cs->staged = (SPropValue *)tt_heap_alloc(sbytes, false);
        if (!cs->staged) return MAPI_E_NOT_ENOUGH_MEMORY;
        for (ULONG i = 0; i < c; i++) {
            if (is_exclude) {
                bool excl = false;
                for (ULONG t : cs->excl_tags)
                    if (PROP_ID(t) == PROP_ID(cs->vals[i].ulPropTag)) { excl = true; break; }
                if (!excl) cs->staged[kept++] = cs->vals[i];
            } else {
                if (PROP_TYPE(cs->vals[i].ulPropTag) != PT_ERROR) cs->staged[kept++] = cs->vals[i];
            }
        }
        if (kept == 0) return S_OK;
        IMAPIProp_ *dest = (IMAPIProp_ *)lpDestObj;
        { tt::AppCall app; hr = dest->SetProps(kept, cs->staged, lppProblems); }
        return hr;
    }

    HRESULT WINAPI CopyTo(ULONG, const GUID *, SPropTagArray *lpExclude, ULONG_PTR, void *, const GUID *, LPVOID lpDestObj, ULONG, SPropProblemArray **lppProblems) override {
        return copy_to_dest_(lpExclude, true, lpDestObj, lppProblems);
    }

    HRESULT WINAPI CopyProps(SPropTagArray *lpInclude, ULONG_PTR, void *, const GUID *, LPVOID lpDestObj, ULONG, SPropProblemArray **lppProblems) override {
        if (!lpInclude) return MAPI_E_INVALID_PARAMETER;
        return copy_to_dest_(lpInclude, false, lpDestObj, lppProblems);
    }

    HRESULT WINAPI GetNamesFromIDs(SPropTagArray **, const GUID *, ULONG, ULONG *lpc, MAPINAMEID ***lppp) override {
        if (lpc && !tt_mem_writable(lpc, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
        if (lppp && !tt_mem_writable(lppp, sizeof(void *))) return MAPI_E_INVALID_PARAMETER;
        if (lpc && !mapi_poke_u32(lpc, (ULONG)0)) return MAPI_E_INVALID_PARAMETER;
        if (lppp && !tt::com_clear(lppp)) return MAPI_E_INVALID_PARAMETER;
        return MAPI_E_NO_SUPPORT;
    }
    HRESULT WINAPI GetIDsFromNames(ULONG, MAPINAMEID **, ULONG, SPropTagArray **lpp) override {
        if (lpp && !tt::com_clear(lpp)) return MAPI_E_INVALID_PARAMETER;
        return MAPI_E_NO_SUPPORT;
    }

    HRESULT WINAPI HrSetObjAccess(ULONG ulAccess) override {
        if (ulAccess != 1 && ulAccess != 2) return MAPI_E_INVALID_PARAMETER;
        pthread_mutex_lock(&mu_);
        obj_access_ = ulAccess;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }

    HRESULT WINAPI HrSetPropAccess(SPropTagArray *lpTags, ULONG *rgulAccess) override {
        if (!lpTags || !rgulAccess) return MAPI_E_INVALID_PARAMETER;
        std::vector<ULONG> tags;
        if (HRESULT rhr = read_tag_array(lpTags, tags); rhr != S_OK) return rhr;
        size_t abytes = 0;
        if (!checked_mul_sz(tags.size(), sizeof(ULONG), &abytes)) return MAPI_E_INVALID_PARAMETER;
        if (!tags.empty() && !tt_mem_readable(rgulAccess, abytes)) return MAPI_E_INVALID_PARAMETER;
        if (abytes && !tt::try_alloc_probe(abytes)) return MAPI_E_NOT_ENOUGH_MEMORY;
        std::vector<ULONG> acc;
        if (!tags.empty()) {
            acc.reserve(tags.size());
            acc.resize(tags.size());
            if (!tt_probe_peek_copy(acc.data(), rgulAccess, abytes)) return MAPI_E_INVALID_PARAMETER;
        }
        pthread_mutex_lock(&mu_);
        for (size_t i = 0; i < tags.size(); i++) {
            for (auto &e : props_) {
                if (PROP_ID(e.val->ulPropTag) == PROP_ID(tags[i])) {
                    e.access = acc[i];
                    break;
                }
            }
        }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }

    HRESULT WINAPI HrGetPropAccess(SPropTagArray **lppTags, ULONG **lprgulAccess) override {
        if (!lppTags || !lprgulAccess || !tt_mem_writable(lppTags, sizeof(void *)) || !tt_mem_writable(lprgulAccess, sizeof(void *)))
            return MAPI_E_INVALID_PARAMETER;
        if (!tt::com_clear(lppTags) || !tt::com_clear(lprgulAccess))
            return MAPI_E_INVALID_PARAMETER;
        struct AccState {
            IPropDataImpl *self = nullptr;
            std::vector<ULONG> tags, acc;
            LPVOID tmem = nullptr;
            LPVOID amem = nullptr;
            static void drop(AccState *s) {
                if (LPVOID a = s->amem) { s->amem = nullptr; if (s->self) s->self->call_free_(a); }
                if (LPVOID t = s->tmem) { s->tmem = nullptr; if (s->self) s->self->call_free_(t); }
            }
            ~AccState() {
                if (self) self->Release();
            }
        };
        tt::Box<AccState, AccState::drop> st;
        if (!st) return MAPI_E_NOT_ENOUGH_MEMORY;
        AddRef();
        st->self = this;
        {
            tt::SysvScopedLock lk(mu_);
            if (!tt::try_vec_grow(st->tags, props_.size()) || !tt::try_vec_grow(st->acc, props_.size()))
                return MAPI_E_NOT_ENOUGH_MEMORY;
            for (const auto &e : props_) { st->tags.push_back(e.val->ulPropTag); st->acc.push_back(e.access); }
        }

        ULONG c = (ULONG)st->tags.size();
        size_t arr_b = 0, ttot = 0;
        if (!checked_mul_sz(c, sizeof(ULONG), &arr_b) || __builtin_add_overflow(sizeof(ULONG), arr_b, &ttot) || ttot > UINT32_MAX)
            return MAPI_E_NOT_ENOUGH_MEMORY;
        SCODE sc = call_alloc_((ULONG)ttot, &st->tmem);
        if (sc != S_OK || !st->tmem) return sc != S_OK ? sc : MAPI_E_NOT_ENOUGH_MEMORY;
        sc = call_alloc_(c ? (ULONG)arr_b : (ULONG)sizeof(ULONG), &st->amem);
        if (sc != S_OK || !st->amem) return sc != S_OK ? sc : MAPI_E_NOT_ENOUGH_MEMORY;
        SPropTagArray *ta = (SPropTagArray *)st->tmem;
        ULONG *aa = (ULONG *)st->amem;
        ta->cValues = c;
        for (ULONG i = 0; i < c; i++) {
            ta->aulPropTag[i] = st->tags[i];
            aa[i] = st->acc[i];
        }
        if (!mapi_poke(lppTags, ta)) return MAPI_E_INVALID_PARAMETER;
        if (!mapi_poke(lprgulAccess, aa)) {
            (void)mapi_poke(lppTags, (SPropTagArray *)nullptr);
            return MAPI_E_INVALID_PARAMETER;
        }
        st->tmem = nullptr;
        st->amem = nullptr;
        return S_OK;
    }

    HRESULT WINAPI HrAddObjProps(SPropTagArray *lpTags, SPropProblemArray **lppProblems) override {
        if (lppProblems && !tt::com_clear(lppProblems)) return MAPI_E_INVALID_PARAMETER;
        if (!lpTags) return MAPI_E_INVALID_PARAMETER;
        std::vector<ULONG> tags;
        if (HRESULT rhr = read_tag_array(lpTags, tags); rhr != S_OK) return rhr;
        pthread_mutex_lock(&mu_);
        if (obj_access_ == 1) { pthread_mutex_unlock(&mu_); return MAPI_E_NO_ACCESS; }
        for (ULONG tag : tags) {
            for (auto &e : props_) {
                if (PROP_ID(e.val->ulPropTag) == PROP_ID(tag) && e.access == 0) e.access = 2;
            }
        }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
};

/* ---- COM IStream (shared by OpenStreamOnFile & WrapCompressedRTFStream) ---- */
struct STATSTG_ {
    LPWSTR pwcsName;
    DWORD type;
    ULONGLONG cbSize;
    MapiFileTime mtime;
    MapiFileTime ctime;
    MapiFileTime atime;
    DWORD grfMode;
    DWORD grfLocksSupported;
    GUID clsid;
    DWORD grfStateBits;
    DWORD reserved;
};

struct IStream_ : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
    virtual HRESULT WINAPI Seek(LONGLONG dlibMove, DWORD dwOrigin, ULONGLONG *plibNewPosition) = 0;
    virtual HRESULT WINAPI SetSize(ULONGLONG libNewSize) = 0;
    virtual HRESULT WINAPI CopyTo(IStream_ *pstm, ULONGLONG cb, ULONGLONG *pcbRead, ULONGLONG *pcbWritten) = 0;
    virtual HRESULT WINAPI Commit(DWORD grfCommitFlags) = 0;
    virtual HRESULT WINAPI Revert() = 0;
    virtual HRESULT WINAPI LockRegion(ULONGLONG libOffset, ULONGLONG cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI UnlockRegion(ULONGLONG libOffset, ULONGLONG cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI Stat(STATSTG_ *pstatstg, DWORD grfStatFlag) = 0;
    virtual HRESULT WINAPI Clone(IStream_ **ppstm) = 0;
};

struct MapiMemoryStream final : IStream_ {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<uint8_t> data_;
    size_t pos_ = 0;
    int fd_ = -1;
    std::string path_;
    bool delete_on_close_ = false;
    bool writable_ = true;
    tt::ComBox<IStream_> rtf_backing_; /* non-null when opened with WrapCompressedRTFStream(MAPI_MODIFY) */
    bool rtf_dirty_ = false;
    uint64_t rtf_gen_ = 0;

    struct RtfFlushBuf {
        uint32_t hdr[4];
        ULONGLONG newp;
        ULONG wr;
        uint8_t data[1];
    };
    struct RtfFlushCtx {
        std::vector<uint8_t> copy;
        tt::ComBox<IStream_> back;
        RtfFlushBuf *gbuf = nullptr;
        ~RtfFlushCtx() {
            if (tt_unwind_ending) (void)back.detach();
            if (gbuf) tt_heap_free(gbuf);
        }
        static void drop_raw(void *p) {
            auto *c = static_cast<RtfFlushCtx *>(p);
            if (!c) return;
            if (!tt_unwind_ending) {
                tt::UnwindUndo retry(c, drop_raw, false, true);
                tt::ComBox<IStream_> b(std::move(c->back));
                b.reset();
                retry.end();
            } else {
                (void)c->back.detach();
            }
            delete c;
        }
    };

    static HRESULT flush_rtf_ctx(RtfFlushCtx *ctx) {
        tt::UnwindUndo undo(ctx, RtfFlushCtx::drop_raw);
        IStream_ *raw = ctx->back.get();
        HRESULT hr = S_OK;
        if (raw && ctx->copy.size() <= UINT32_MAX - 16u) {
            if (!tt_probe_com_slots(raw, {4, 5}, false)) {
                undo.end();
                RtfFlushCtx::drop_raw(ctx);
                return E_POINTER;
            }
            uint32_t raw_sz = (uint32_t)ctx->copy.size();
            size_t total_sz = 0;
            if (__builtin_add_overflow(offsetof(RtfFlushBuf, data), (size_t)raw_sz, &total_sz)) {
                undo.end();
                RtfFlushCtx::drop_raw(ctx);
                return E_OUTOFMEMORY;
            }
            ctx->gbuf = static_cast<RtfFlushBuf *>(tt_heap_alloc(total_sz, true));
            if (!ctx->gbuf) {
                undo.end();
                RtfFlushCtx::drop_raw(ctx);
                return E_OUTOFMEMORY;
            }
            ctx->gbuf->hdr[0] = raw_sz + 12u;
            ctx->gbuf->hdr[1] = raw_sz;
            ctx->gbuf->hdr[2] = 0x414C454Du; /* 'MELA' */
            ctx->gbuf->hdr[3] = 0u;
            if (raw_sz) memcpy(ctx->gbuf->data, ctx->copy.data(), raw_sz);
            std::vector<uint8_t>().swap(ctx->copy);
            { tt::AppCall app; hr = raw->Seek(0, 0, &ctx->gbuf->newp); }
            if (SUCCEEDED(hr)) { tt::AppCall app; hr = raw->Write(ctx->gbuf->hdr, sizeof(ctx->gbuf->hdr), &ctx->gbuf->wr); }
            if (SUCCEEDED(hr) && raw_sz) { tt::AppCall app; hr = raw->Write(ctx->gbuf->data, raw_sz, &ctx->gbuf->wr); }
            if (SUCCEEDED(hr) && tt_probe_com_slots(raw, {6}, false)) {
                tt::AppCall app;
                (void)raw->SetSize((ULONGLONG)sizeof(ctx->gbuf->hdr) + raw_sz);
            }
        }
        undo.end();
        RtfFlushCtx::drop_raw(ctx);
        return hr;
    }

    HRESULT flush_rtf() {
        RtfFlushCtx *ctx = nullptr;
        uint64_t snap_gen = 0;
        {
            tt::SysvScopedLock lk(mu_);
            if (!rtf_backing_ || !rtf_dirty_) return S_OK;
            ctx = new (std::nothrow) RtfFlushCtx();
            if (!ctx) return E_OUTOFMEMORY;
            if (!tt::try_vec_grow(ctx->copy, data_.size())) {
                lk.unlock();
                delete ctx;
                return E_OUTOFMEMORY;
            }
            ctx->copy.assign(data_.begin(), data_.end());
            ctx->back = rtf_backing_;
            snap_gen = rtf_gen_;
        }
        HRESULT hr = flush_rtf_ctx(ctx);
        if (SUCCEEDED(hr)) {
            tt::SysvScopedLock lk(mu_);
            if (rtf_gen_ == snap_gen) rtf_dirty_ = false;
        }
        return hr;
    }

    [[gnu::noinline, gnu::cold]] static void destroy(void *p) {
        auto *self = static_cast<MapiMemoryStream *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->rtf_backing_) {
            tt::UnwindUndo retry(self, destroy);
            RtfFlushCtx *flush_ctx = nullptr;
            tt::ComBoxNode<IStream_> *back_node = nullptr;
            if (self->rtf_dirty_) {
                self->rtf_dirty_ = false;
                flush_ctx = new (std::nothrow) RtfFlushCtx{ std::move(self->data_), std::move(self->rtf_backing_) };
                if (!flush_ctx) back_node = self->rtf_backing_.detach();
            } else {
                back_node = self->rtf_backing_.detach();
            }
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (flush_ctx) (void)flush_rtf_ctx(flush_ctx);
            else if (back_node) back_node->release();
            retry.end();
        }
        delete self;
    }

    ~MapiMemoryStream() {
        if (fd_ >= 0) close(fd_);
        if (delete_on_close_ && !path_.empty()) unlink(path_.c_str());
        pthread_mutex_destroy(&mu_);
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(riid);
        GUID g{};
        if (!p || !tt_probe_peek_copy(&g, p, sizeof g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_ISequentialStream_ || g == IID_IStream_)
            return tt::com_publish(ppv, static_cast<IStream_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return r;
    }
    HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override {
        if (pcbRead && !tt_mem_writable(pcbRead, sizeof(ULONG))) return E_POINTER;
        if (cb && (!pv || !tt_mem_writable(pv, cb))) return E_POINTER;
        ULONG got = 0;
        HRESULT hr = S_OK;
        if (fd_ >= 0) {
            int fd = fd_;
            size_t cur_pos = 0;
            pthread_mutex_lock(&mu_);
            cur_pos = pos_;
            pthread_mutex_unlock(&mu_);
            uint8_t *dst = (uint8_t *)pv;
            uint8_t chunk[2048];
            while (got < cb) {
#if TT_64
                if ((uint64_t)cur_pos > (uint64_t)INT64_MAX) {
                    hr = (HRESULT)0x8003001E; /* STG_E_READFAULT */
                    break;
                }
#endif
                size_t want = std::min<size_t>((size_t)(cb - got), sizeof(chunk));
                ssize_t r = pread(fd, chunk, want, (off_t)cur_pos);
                if (r < 0) {
                    if (errno == EINTR) continue;
                    hr = (HRESULT)0x8003001E; /* STG_E_READFAULT */
                    break;
                }
                if (r == 0) break;
                if (!tt_probe_poke_copy(dst + got, chunk, (size_t)r)) {
                    hr = E_POINTER;
                    break;
                }
                got += (ULONG)r;
                size_t next_pos = 0;
                if (__builtin_add_overflow(cur_pos, (size_t)r, &next_pos)) {
                    cur_pos = SIZE_MAX;
                    hr = (HRESULT)0x8003001E; /* STG_E_READFAULT */
                    break;
                }
                cur_pos = next_pos;
            }
            pthread_mutex_lock(&mu_);
            pos_ = cur_pos;
            pthread_mutex_unlock(&mu_);
        } else {
            uint8_t *dst = (uint8_t *)pv;
            uint8_t chunk[2048];
            while (got < cb) {
                size_t want = 0;
                pthread_mutex_lock(&mu_);
                size_t avail = pos_ < data_.size() ? data_.size() - pos_ : 0;
                want = std::min<size_t>(std::min<size_t>((size_t)(cb - got), avail), sizeof(chunk));
                if (want) {
                    memcpy(chunk, data_.data() + pos_, want);
                    pos_ += want;
                }
                pthread_mutex_unlock(&mu_);
                if (!want) break;
                if (!tt_probe_poke_copy(dst + got, chunk, want)) {
                    pthread_mutex_lock(&mu_);
                    if (pos_ >= want) pos_ -= want;
                    pthread_mutex_unlock(&mu_);
                    hr = E_POINTER;
                    break;
                }
                got += (ULONG)want;
            }
        }
        if (pcbRead) (void)mapi_poke(pcbRead, got);
        if (FAILED(hr)) return hr;
        return got < cb ? S_FALSE : S_OK;
    }
    HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) override {
        if (!writable_) return (HRESULT)0x80030005; /* STG_E_ACCESSDENIED */
        if (pcbWritten && !tt_mem_writable(pcbWritten, sizeof(ULONG))) return E_POINTER;
        if (cb && (!pv || !tt_mem_readable(pv, cb))) return E_POINTER;
        ULONG put = 0;
        HRESULT hr = S_OK;
        if (fd_ >= 0) {
            int fd = fd_;
            size_t cur_pos = 0;
            pthread_mutex_lock(&mu_);
            cur_pos = pos_;
            pthread_mutex_unlock(&mu_);
            const uint8_t *src = (const uint8_t *)pv;
            uint8_t chunk[2048];
            while (put < cb) {
#if TT_64
                if ((uint64_t)cur_pos > (uint64_t)INT64_MAX) {
                    hr = (HRESULT)0x80030070; /* STG_E_MEDIUMFULL */
                    break;
                }
#endif
                size_t want = std::min<size_t>((size_t)(cb - put), sizeof(chunk));
                if (!tt_probe_peek_copy(chunk, src + put, want)) {
                    hr = E_POINTER;
                    break;
                }
                size_t off = 0;
                while (off < want) {
                    ssize_t w = pwrite(fd, chunk + off, want - off, (off_t)cur_pos);
                    if (w < 0) {
                        if (errno == EINTR) continue;
                        hr = (errno == ENOSPC || errno == EDQUOT || errno == EFBIG)
                                 ? (HRESULT)0x80030070 /* STG_E_MEDIUMFULL */
                                 : (HRESULT)0x8003001D; /* STG_E_WRITEFAULT */
                        break;
                    }
                    if (w == 0) {
                        hr = (HRESULT)0x80030070; /* STG_E_MEDIUMFULL */
                        break;
                    }
                    off += (size_t)w;
                    put += (ULONG)w;
                    size_t next_pos = 0;
                    if (__builtin_add_overflow(cur_pos, (size_t)w, &next_pos)) {
                        cur_pos = SIZE_MAX;
                        hr = (HRESULT)0x80030070; /* STG_E_MEDIUMFULL */
                        break;
                    }
                    cur_pos = next_pos;
                }
                if (FAILED(hr)) break;
            }
            pthread_mutex_lock(&mu_);
            pos_ = cur_pos;
            pthread_mutex_unlock(&mu_);
            if (pcbWritten) (void)mapi_poke(pcbWritten, put);
            return hr;
        }
        uint8_t *bounce = nullptr;
        if (cb) {
            bounce = (uint8_t *)malloc(cb);
            if (!bounce) return E_OUTOFMEMORY;
            if (!tt_probe_peek_copy(bounce, pv, cb)) { free(bounce); return E_POINTER; }
        }
        pthread_mutex_lock(&mu_);
        {
            size_t end = 0;
            if (__builtin_add_overflow(pos_, (size_t)cb, &end)) {
                pthread_mutex_unlock(&mu_);
                free(bounce);
                return (HRESULT)0x80030070; /* STG_E_MEDIUMFULL */
            }
            if (end > data_.capacity()) {
                size_t cap = end, grown = 0;
                if (data_.capacity() &&
                    !__builtin_add_overflow(data_.capacity(), data_.capacity() / 2, &grown) &&
                    grown > cap)
                    cap = grown;
                if (!tt::try_alloc_probe(cap)) {
                    cap = end;
                    if (!tt::try_alloc_probe(cap)) {
                        pthread_mutex_unlock(&mu_);
                        free(bounce);
                        return E_OUTOFMEMORY;
                    }
                }
                data_.reserve(cap);
            }
            if (end > data_.size()) data_.resize(end);
            if (cb) memcpy(data_.data() + pos_, bounce, cb);
            pos_ = end;
            put = cb;
            rtf_dirty_ = true;
            rtf_gen_++;
        }
        pthread_mutex_unlock(&mu_);
        free(bounce);
        if (pcbWritten && !mapi_poke_u32(pcbWritten, put)) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI Seek(LONGLONG dlibMove, DWORD dwOrigin, ULONGLONG *plibNewPos) override {
        if (plibNewPos && !tt_mem_writable(plibNewPos, sizeof(ULONGLONG))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        int64_t sz = (int64_t)data_.size();
        if (fd_ >= 0) { struct stat st{}; if (!fstat(fd_, &st)) sz = (int64_t)st.st_size; }
        int64_t base = (dwOrigin == 0) ? 0 : (dwOrigin == 1) ? (int64_t)pos_ : (dwOrigin == 2) ? sz : -1;
        int64_t target = 0;
        const uint64_t max_pos = fd_ >= 0
            ? std::min<uint64_t>((uint64_t)std::numeric_limits<off_t>::max(), (uint64_t)SIZE_MAX)
            : (uint64_t)SIZE_MAX;
        if (base < 0 || __builtin_add_overflow(base, (int64_t)dlibMove, &target) || target < 0 ||
            (uint64_t)target > max_pos) {
            pthread_mutex_unlock(&mu_);
            return (HRESULT)0x80030019; /* STG_E_SEEKERROR */
        }
        pos_ = (size_t)target;
        ULONGLONG new_pos = pos_;
        pthread_mutex_unlock(&mu_);
        if (plibNewPos && !mapi_poke_u64(plibNewPos, new_pos)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetSize(ULONGLONG libNewSize) override {
        if (!writable_) return (HRESULT)0x80030005;
        pthread_mutex_lock(&mu_);
        HRESULT hr = S_OK;
        if (fd_ >= 0) {
            if (libNewSize > (ULONGLONG)std::numeric_limits<off_t>::max()) {
                pthread_mutex_unlock(&mu_);
                return (HRESULT)0x80030070;
            }
            int rc;
            do { rc = ftruncate(fd_, (off_t)libNewSize); } while (rc < 0 && errno == EINTR);
            if (rc < 0) hr = (HRESULT)0x8003001D;
        } else {
            if (libNewSize > (ULONGLONG)SIZE_MAX) {
                pthread_mutex_unlock(&mu_);
                return (HRESULT)0x80030070;
            }
            size_t nsz = (size_t)libNewSize;
            if (nsz > data_.capacity()) {
                if (nsz > data_.max_size() || !tt::try_alloc_probe(nsz)) {
                    pthread_mutex_unlock(&mu_);
                    return E_OUTOFMEMORY;
                }
                data_.reserve(nsz);
            }
            data_.resize(nsz);
            rtf_dirty_ = true;
            rtf_gen_++;
        }
        pthread_mutex_unlock(&mu_);
        return hr;
    }
    HRESULT WINAPI CopyTo(IStream_ *pstm, ULONGLONG cb, ULONGLONG *pcbRead, ULONGLONG *pcbWritten) override {
        if (!pstm) return E_POINTER;
        if (pstm == this)   /* Windows 11 never comes back from this (sweep218 stream2.OpenStreamOnFile); here every byte arrives */
            return tt_copy_in_stream<IStream_>(this, this, cb, tt_mem_writable(pcbRead, sizeof(ULONGLONG)) ? pcbRead : nullptr,
                                               tt_mem_writable(pcbWritten, sizeof(ULONGLONG)) ? pcbWritten : nullptr);
        if (!tt_probe_com_slots(pstm, {4}, false)) return E_POINTER;
        struct CopyBuf { uint8_t buf[4096]; ULONG w; };
        ULONGLONG tot_r = 0, tot_w = 0;
        HRESULT hr = S_OK;
        tt::CallRefs refs; AddRef(); refs.hold(this);   /* the target can drop the last reference */
        auto *cbuf = (CopyBuf *)tt_heap_alloc(sizeof(CopyBuf), false);
        if (!cbuf) return E_OUTOFMEMORY;
        refs.hold(cbuf, tt_heap_free);
        while (tot_r < cb) {
            ULONG chunk = (ULONG)std::min<ULONGLONG>(sizeof(cbuf->buf), cb - tot_r);
            ULONG r = 0;
            hr = Read(cbuf->buf, chunk, &r);
            if (FAILED(hr) || r == 0) break;
            tot_r += r;
            cbuf->w = 0;
            { tt::AppCall app; hr = pstm->Write(cbuf->buf, r, &cbuf->w); }
            ULONG w = cbuf->w;
            tot_w += w;
            if (FAILED(hr) || w < r) break;
        }
        if (pcbRead) (void)mapi_poke_u64(pcbRead, tot_r);
        if (pcbWritten) (void)mapi_poke_u64(pcbWritten, tot_w);
        return FAILED(hr) ? hr : S_OK;
    }
    HRESULT WINAPI Commit(DWORD) override {
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        return flush_rtf();
    }
    HRESULT WINAPI Revert() override { return S_OK; }
    HRESULT WINAPI LockRegion(ULONGLONG, ULONGLONG, DWORD) override { return (HRESULT)0x80030001; }
    HRESULT WINAPI UnlockRegion(ULONGLONG, ULONGLONG, DWORD) override { return (HRESULT)0x80030001; }
    HRESULT WINAPI Stat(STATSTG_ *pstat, DWORD) override {
        if (!pstat || !tt_mem_writable(pstat, sizeof(STATSTG_))) return E_POINTER;
        ULONGLONG sz = 0;
        pthread_mutex_lock(&mu_);
        if (fd_ >= 0) { struct stat st{}; if (!fstat(fd_, &st)) sz = (ULONGLONG)st.st_size; }
        else sz = data_.size();
        pthread_mutex_unlock(&mu_);
        STATSTG_ stg = {};
        stg.type = 2; /* STGTY_STREAM */
        stg.cbSize = sz;
        if (!tt_probe_poke_copy(pstat, &stg, sizeof stg)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI Clone(IStream_ **ppstm) override {
        if (!tt::com_clear(ppstm)) return E_POINTER;
        return E_NOTIMPL;
    }
};

/* MS-OXRTFCP LZFu initial dictionary (207 bytes) */
static const char LZFU_INIT_DICT[] =
    "{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}"
    "{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript \\fdecor MS Sans SerifSymbolArialTimes New RomanCourier"
    "{\\colortbl\\red0\\green0\\blue0\r\n\\par \\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx";

static bool decompress_lzfu(const uint8_t *in, size_t in_len, std::vector<uint8_t> &out)
{
    if (in_len < 16) return false;
    uint32_t comp_size, raw_size, magic, crc;
    memcpy(&comp_size, in + 0, 4);
    memcpy(&raw_size,  in + 4, 4);
    memcpy(&magic,     in + 8, 4);
    memcpy(&crc,       in + 12, 4);
    (void)crc;
    if (magic == 0x414C454Du) { /* 'MELA' uncompressed */
        size_t avail = std::min<size_t>((size_t)raw_size, in_len - 16);
        if (avail > out.capacity() && !tt::try_alloc_probe(avail)) return false;
        out.reserve(avail);
        out.assign(in + 16, in + 16 + avail);
        return true;
    }
    if (magic != 0x75465A4Cu) /* 'LZFu' */
        return false;
    std::unique_ptr<uint8_t[]> dict(new (std::nothrow) uint8_t[4096]());
    if (!dict) return false;
    size_t dpos = sizeof(LZFU_INIT_DICT) - 1; /* 207 */
    memcpy(dict.get(), LZFU_INIT_DICT, dpos);
    out.clear();
    size_t max_out = raw_size ? (size_t)raw_size : SIZE_MAX;
    tt::TryBuf tb;
    uint8_t batch[256];
    size_t bn = 0;
    auto flush_batch = [&]() -> bool {
        if (!bn) return true;
        bool ok = tb.append(batch, bn);
        bn = 0;
        return ok;
    };
    auto emit_byte = [&](uint8_t c) -> bool {
        batch[bn++] = c;
        return bn < sizeof(batch) || flush_batch();
    };
    size_t pos = 16;
    uint64_t comp_end = (uint64_t)comp_size + 4u;
    size_t limit = (comp_end < (uint64_t)in_len) ? (size_t)comp_end : in_len;
    bool done = false;
    while (pos < limit && tb.size() + bn < max_out && !done) {
        uint8_t ctrl = in[pos++];
        for (int bit = 0; bit < 8 && pos < limit && tb.size() + bn < max_out; bit++) {
            if (ctrl & (1u << bit)) {
                if (pos + 2 > limit) { done = true; break; }
                uint16_t ref = (uint16_t)((in[pos] << 8) | in[pos + 1]);
                pos += 2;
                size_t offset = (ref >> 4) & 0xFFFu;
                size_t len = (ref & 0xFu) + 2;
                if (offset == (dpos & 0xFFFu)) { done = true; break; } /* end marker */
                for (size_t k = 0; k < len && tb.size() + bn < max_out; k++) {
                    uint8_t c = dict[(offset + k) & 0xFFFu];
                    dict[dpos++ & 0xFFFu] = c;
                    if (!emit_byte(c)) return false;
                }
            } else {
                uint8_t c = in[pos++];
                dict[dpos++ & 0xFFFu] = c;
                if (!emit_byte(c)) return false;
            }
        }
    }
    if (!flush_batch()) return false;
    if (tb.size() > 0) {
        if (tb.size() > out.capacity() && !tt::try_alloc_probe(tb.size())) return false;
        out.reserve(tb.size());
        out.assign((const uint8_t *)tb.data(), (const uint8_t *)tb.data() + tb.size());
    }
    return true;
}

/* ---- IMAPIProgress / IMAPIAdviseSink wrappers ---- */
struct IMAPIProgress_ : tt::IUnknown {
    virtual HRESULT WINAPI Progress(ULONG ulValue, ULONG ulCount, ULONG ulTotal) = 0;
    virtual HRESULT WINAPI GetFlags(ULONG *lpulFlags) = 0;
    virtual HRESULT WINAPI GetMax(ULONG *lpulMax) = 0;
    virtual HRESULT WINAPI GetMin(ULONG *lpulMin) = 0;
    virtual HRESULT WINAPI SetLimits(ULONG *lpulMin, ULONG *lpulMax, ULONG *lpulFlags) = 0;
};

struct MapiProgressWrapper final : IMAPIProgress_ {
    std::atomic<ULONG> ref_{1};
    tt::ComBox<IMAPIProgress_> inner_;
    ULONG flags_, min_, max_;
    MapiProgressWrapper(ULONG fl, tt::ComBox<IMAPIProgress_> in, ULONG mn, ULONG mx)
        : inner_(std::move(in)), flags_(fl), min_(mn), max_(mx) {}
    ~MapiProgressWrapper() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p) {
        auto *self = static_cast<MapiProgressWrapper *>(p);
        if (!self || tt_unwind_ending) return;
        if (auto *n = self->inner_.detach()) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::UnwindUndo retry(self, destroy);
            n->release();
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(riid);
        GUID g{};
        if (!p || !tt_probe_peek_copy(&g, p, sizeof g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IMAPIProgress_)
            return tt::com_publish(ppv, static_cast<IMAPIProgress_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = ref_.fetch_sub(1) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return r;
    }
    HRESULT WINAPI Progress(ULONG v, ULONG c, ULONG t) override {
        if (!inner_) return S_OK;
        if (!tt_probe_com_slots(inner_.get(), {3}, false)) return E_POINTER;
        tt::AppCall app;
        return inner_->Progress(v, c, t);
    }
    HRESULT WINAPI GetFlags(ULONG *p) override { return mapi_poke_u32(p, flags_) ? S_OK : MAPI_E_INVALID_PARAMETER; }
    HRESULT WINAPI GetMax(ULONG *p) override { return mapi_poke_u32(p, max_) ? S_OK : MAPI_E_INVALID_PARAMETER; }
    HRESULT WINAPI GetMin(ULONG *p) override { return mapi_poke_u32(p, min_) ? S_OK : MAPI_E_INVALID_PARAMETER; }
    HRESULT WINAPI SetLimits(ULONG *mn, ULONG *mx, ULONG *fl) override {
        ULONG v = 0;
        if (mn) { if (!tt_probe_peek_copy(&v, mn, sizeof(v))) return MAPI_E_INVALID_PARAMETER; min_ = v; }
        if (mx) { if (!tt_probe_peek_copy(&v, mx, sizeof(v))) return MAPI_E_INVALID_PARAMETER; max_ = v; }
        if (fl) { if (!tt_probe_peek_copy(&v, fl, sizeof(v))) return MAPI_E_INVALID_PARAMETER; flags_ = v; }
        return S_OK;
    }
};

struct IMAPIAdviseSink_ : tt::IUnknown {
    virtual ULONG WINAPI OnNotify(ULONG cNotif, void *lpNotifications) = 0;
};

struct MapiAdviseSinkWrapper final : IMAPIAdviseSink_ {
    std::atomic<ULONG> ref_{1};
    tt::ComBox<IMAPIAdviseSink_> inner_;
    explicit MapiAdviseSinkWrapper(tt::ComBox<IMAPIAdviseSink_> in) : inner_(std::move(in)) {}
    ~MapiAdviseSinkWrapper() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p) {
        auto *self = static_cast<MapiAdviseSinkWrapper *>(p);
        if (!self || tt_unwind_ending) return;
        if (auto *n = self->inner_.detach()) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::UnwindUndo retry(self, destroy);
            n->release();
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(riid);
        GUID g{};
        if (!p || !tt_probe_peek_copy(&g, p, sizeof g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IMAPIAdviseSink_)
            return tt::com_publish(ppv, static_cast<IMAPIAdviseSink_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = ref_.fetch_sub(1) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return r;
    }
    ULONG WINAPI OnNotify(ULONG c, void *n) override {
        if (!inner_) return 0;
        if (!tt_probe_com_slots(inner_.get(), {3}, false)) return 0;
        tt::AppCall app;
        return inner_->OnNotify(c, n);
    }
};

/* ==================================================================
 * 4. Simple & Extended MAPI State (sessions + in-memory message store)
 * ================================================================== */
struct StoredMail {
    std::string id;
    std::string subject;
    std::string note;
    std::string msg_type;
    std::string date_recv;
    std::string orig_name;
    std::string orig_addr;
    ULONG flags = 0;
};

static bool try_copy_mail(StoredMail &dst, const StoredMail &src) noexcept
{
    if (!tt::try_str_reserve(dst.id, src.id.size()) ||
        !tt::try_str_reserve(dst.subject, src.subject.size()) ||
        !tt::try_str_reserve(dst.note, src.note.size()) ||
        !tt::try_str_reserve(dst.msg_type, src.msg_type.size()) ||
        !tt::try_str_reserve(dst.date_recv, src.date_recv.size()) ||
        !tt::try_str_reserve(dst.orig_name, src.orig_name.size()) ||
        !tt::try_str_reserve(dst.orig_addr, src.orig_addr.size()))
        return false;
    dst.id = src.id;
    dst.subject = src.subject;
    dst.note = src.note;
    dst.msg_type = src.msg_type;
    dst.date_recv = src.date_recv;
    dst.orig_name = src.orig_name;
    dst.orig_addr = src.orig_addr;
    dst.flags = src.flags;
    return true;
}

static pthread_mutex_t g_mapi_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_mapi_init_count = 0;
static int g_util_init_count = 0;
static ULONG_PTR g_next_session = 0x1001;
static std::unordered_set<ULONG_PTR> g_sessions;
static std::vector<StoredMail> g_mail_store;
static uint64_t g_next_mail_id = 1;

} // namespace tt_mapi

using namespace tt_mapi;

/* ==================================================================
 * 5. Exported MAPI32 Functions
 * ================================================================== */

static WINAPI SCODE tt_MAPIAllocateBuffer(ULONG cbSize, LPVOID *lppBuffer) { return mapi_alloc_buffer(cbSize, lppBuffer); }
static WINAPI SCODE tt_MAPIAllocateMore(ULONG cbSize, LPVOID lpObject, LPVOID *lppBuffer) { return mapi_alloc_more(cbSize, lpObject, lppBuffer); }
static WINAPI ULONG tt_MAPIFreeBuffer(LPVOID lpBuffer) { return mapi_free_buffer(lpBuffer); }
static WINAPI IMalloc_ *tt_MAPIGetDefaultMalloc(void) { return &g_default_malloc; }

static WINAPI HRESULT tt_MAPIInitialize(LPVOID lpMapiInit)
{
    (void)lpMapiInit;
    pthread_mutex_lock(&g_mapi_mu);
    g_mapi_init_count++;
    pthread_mutex_unlock(&g_mapi_mu);
    return S_OK;
}

static WINAPI void tt_MAPIUninitialize(void)
{
    pthread_mutex_lock(&g_mapi_mu);
    if (g_mapi_init_count > 0) g_mapi_init_count--;
    pthread_mutex_unlock(&g_mapi_mu);
}

static WINAPI SCODE tt_ScInitMapiUtil(ULONG ulReserved)
{
    if (ulReserved != 0) return MAPI_E_INVALID_PARAMETER;
    pthread_mutex_lock(&g_mapi_mu);
    g_util_init_count++;
    pthread_mutex_unlock(&g_mapi_mu);
    return S_OK;
}

static WINAPI void tt_DeinitMapiUtil(void)
{
    pthread_mutex_lock(&g_mapi_mu);
    if (g_util_init_count > 0) g_util_init_count--;
    pthread_mutex_unlock(&g_mapi_mu);
}

static WINAPI HRESULT tt_HrDispatchNotifications(ULONG ulFlags)
{
    if (ulFlags != 0) return MAPI_E_UNKNOWN_FLAGS;
    return S_OK;
}

static WINAPI HRESULT tt_MAPILogonEx(ULONG_PTR ulUIParam, LPWSTR lpszProfileName, LPWSTR lpszPassword, ULONG ulFlags, void **lppSession)
{
    (void)ulUIParam; (void)lpszPassword;
    if (!tt::com_clear(lppSession)) return MAPI_E_INVALID_PARAMETER;
    if (lpszProfileName) {
        size_t len = 0;
        bool ok = (ulFlags & 0x80000000u) ? tt_safe_cwcsnlen(lpszProfileName, SIZE_MAX / sizeof(WCHAR), &len)
                                          : tt_safe_cstrnlen((const char *)lpszProfileName, SIZE_MAX, &len);
        if (!ok) return MAPI_E_INVALID_PARAMETER;
    }
    pthread_mutex_lock(&g_mapi_mu);
    int inited = g_mapi_init_count;
    pthread_mutex_unlock(&g_mapi_mu);
    return inited > 0 ? MAPI_E_LOGON_FAILED : MAPI_E_NOT_INITIALIZED;
}

static WINAPI HRESULT tt_MAPIAdminProfiles(ULONG ulFlags, void **lppProfAdmin)
{
    if (!lppProfAdmin || !tt::com_clear(lppProfAdmin)) return MAPI_E_INVALID_PARAMETER;
    if (ulFlags & ~0x80000000u) return MAPI_E_UNKNOWN_FLAGS;
    pthread_mutex_lock(&g_mapi_mu);
    int inited = g_mapi_init_count;
    pthread_mutex_unlock(&g_mapi_mu);
    return inited > 0 ? MAPI_E_NO_SUPPORT : MAPI_E_NOT_INITIALIZED;
}

static WINAPI HRESULT tt_MAPIOpenLocalFormContainer(void **ppfcnt)
{
    if (!ppfcnt || !tt::com_clear(ppfcnt)) return MAPI_E_INVALID_PARAMETER;
    pthread_mutex_lock(&g_mapi_mu);
    int inited = g_mapi_init_count;
    pthread_mutex_unlock(&g_mapi_mu);
    return inited > 0 ? MAPI_E_NO_SUPPORT : MAPI_E_NOT_INITIALIZED;
}

static WINAPI SCODE tt_CreateIProp(const GUID *lpInterface, PFN_ALLOCATEBUFFER lpAlloc, PFN_ALLOCATEMORE lpMore,
                                   PFN_FREEBUFFER lpFree, LPVOID lpReserved, void **lppPropData)
{
    if (!tt::com_clear(lppPropData))
        return MAPI_E_INVALID_PARAMETER;
    if (lpReserved) return MAPI_E_INVALID_PARAMETER;
    if ((lpAlloc && !tt_code_callable((const void *)lpAlloc)) ||
        (lpMore && !tt_code_callable((const void *)lpMore)) ||
        (lpFree && !tt_code_callable((const void *)lpFree)))
        return MAPI_E_INVALID_PARAMETER;
    if (lpInterface) {
        GUID g{};
        if (!tt_probe_peek_copy(&g, lpInterface, sizeof g)) return MAPI_E_INVALID_PARAMETER;
        if (!(g == IID_IMAPIPropData_) && !(g == IID_IMAPIProp_) && !(g == IID_IUnknown))
            return E_NOINTERFACE;
    }
    PFN_ALLOCATEBUFFER a = lpAlloc ? lpAlloc : tt_MAPIAllocateBuffer;
    PFN_ALLOCATEMORE m = lpMore ? lpMore : mapi_alloc_more_cb;
    PFN_FREEBUFFER f = lpFree ? lpFree : tt_MAPIFreeBuffer;
    IPropDataImpl *obj = new (std::nothrow) IPropDataImpl(a, m, f);
    if (!obj) return MAPI_E_NOT_ENOUGH_MEMORY;
    if (!mapi_poke_ptr(lppPropData, static_cast<void *>(static_cast<IPropData_ *>(obj)))) {
        obj->Release();
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_WrapProgress(ULONG ulFlags, void *lpProgress, ULONG ulMin, ULONG ulMax, void **lppProgress)
{
    if (!tt::com_clear(lppProgress))
        return MAPI_E_INVALID_PARAMETER;
    if (!lpProgress) return MAPI_E_INVALID_PARAMETER;
    auto box = tt::ComBox<IMAPIProgress_>::retain((IMAPIProgress_ *)lpProgress);
    if (!box) return MAPI_E_INVALID_PARAMETER;
    MapiProgressWrapper *w = new (std::nothrow) MapiProgressWrapper(ulFlags, std::move(box), ulMin, ulMax);
    if (!w) return MAPI_E_NOT_ENOUGH_MEMORY;
    if (!mapi_poke_ptr(lppProgress, static_cast<void *>(static_cast<IMAPIProgress_ *>(w)))) {
        w->Release();
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_HrThisThreadAdviseSink(void *lpAdviseSink, void **lppAdviseSink)
{
    if (!lpAdviseSink || !tt::com_clear(lppAdviseSink))
        return MAPI_E_INVALID_PARAMETER;
    auto box = tt::ComBox<IMAPIAdviseSink_>::retain((IMAPIAdviseSink_ *)lpAdviseSink);
    if (!box) return MAPI_E_INVALID_PARAMETER;
    MapiAdviseSinkWrapper *w = new (std::nothrow) MapiAdviseSinkWrapper(std::move(box));
    if (!w) return MAPI_E_NOT_ENOUGH_MEMORY;
    if (!mapi_poke_ptr(lppAdviseSink, static_cast<void *>(static_cast<IMAPIAdviseSink_ *>(w)))) {
        w->Release();
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_OpenStreamOnFile(PFN_ALLOCATEBUFFER lpAlloc, PFN_FREEBUFFER lpFree, ULONG ulFlags,
                                          LPCSTR lpszFileName, LPCSTR lpszPrefix, void **lppStream)
{
    (void)lpAlloc; (void)lpFree; (void)lpszPrefix;
    if (!tt::com_clear(lppStream))
        return MAPI_E_INVALID_PARAMETER;
    bool create = (ulFlags & 0x00000002u) != 0; /* SOF_UNIQUEFILENAME or STGM_CREATE */
    bool unicode = (ulFlags & 0x80000000u) != 0; /* MAPI_UNICODE */
    std::string upath;
    if (lpszFileName) {
        if (unicode) {
            std::u16string wsnap;
            bool oom = false;
            if (!tt_peek_guest_wstr((const WCHAR *)lpszFileName, wsnap, false, &oom))
                return oom ? MAPI_E_NOT_ENOUGH_MEMORY : MAPI_E_INVALID_PARAMETER;
            if (wsnap.size() > (size_t)INT_MAX) return MAPI_E_INVALID_PARAMETER;
            char *utf8 = tt_w2u((const WCHAR *)wsnap.c_str(), (int)wsnap.size());
            if (utf8) {
                char *u = tt_win_to_unix(utf8);
                if (u) { upath = u; free(u); }
                free(utf8);
            }
        } else {
            std::string asnap;
            bool oom = false;
            if (!tt_peek_guest_astr(lpszFileName, asnap, false, &oom))
                return oom ? MAPI_E_NOT_ENOUGH_MEMORY : MAPI_E_INVALID_PARAMETER;
            tt::AU utf8(asnap.c_str());
            char *u = utf8.c_str() ? tt_win_to_unix(utf8.c_str()) : nullptr;
            if (u) { upath = u; free(u); }
        }
    }
    MapiMemoryStream *stm = new (std::nothrow) MapiMemoryStream();
    if (!stm) return MAPI_E_NOT_ENOUGH_MEMORY;
    if (!upath.empty()) {
        int oflags = O_RDWR | O_NONBLOCK | O_CLOEXEC;
        if (create || (ulFlags & 0x00001000u)) oflags |= O_CREAT;
        int fd;
        do { fd = open(upath.c_str(), oflags, 0644); } while (fd < 0 && errno == EINTR);
        int open_err = errno;
        if (fd < 0 && !(ulFlags & 0x00000001u) && open_err != EISDIR) {
            do { fd = open(upath.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
            open_err = errno;
            if (fd >= 0) stm->writable_ = false;
        }
        if (fd < 0) {
            delete stm;
            return (open_err == EACCES || open_err == EPERM || open_err == EISDIR) ? MAPI_E_NO_ACCESS : MAPI_E_NOT_FOUND;
        }
        struct stat st = {};
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            close(fd);
            delete stm;
            return MAPI_E_NO_ACCESS;
        }
        int fl = fcntl(fd, F_GETFL);
        if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
        stm->fd_ = fd;
        stm->path_ = upath;
        stm->delete_on_close_ = (ulFlags & 0x00000010u) != 0; /* STGM_DELETEONRELEASE */
    }
    if (!mapi_poke_ptr(lppStream, static_cast<void *>(static_cast<IStream_ *>(stm)))) {
        stm->Release();
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_WrapCompressedRTFStream(void *lpCompressed, ULONG ulFlags, void **lppUncompressed)
{
    if (!lpCompressed || !tt::com_clear(lppUncompressed))
        return MAPI_E_INVALID_PARAMETER;
    IStream_ *src = (IStream_ *)lpCompressed;
    bool modify = (ulFlags & 0x00000001u) != 0; /* MAPI_MODIFY */
    if (modify) {
        if (!tt_probe_com_slots(src, {4, 5}, true)) return MAPI_E_INVALID_PARAMETER;
    } else {
        if (!tt_probe_com_slots(src, {3}, false)) return MAPI_E_INVALID_PARAMETER;
    }
    auto *raw = new (std::nothrow) tt::TryBuf();
    if (!raw) return MAPI_E_NOT_ENOUGH_MEMORY;
    tt::UnwindUndo raw_undo(raw, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
    auto finish = [&](HRESULT hr) -> HRESULT { raw_undo.end(); delete raw; return hr; };
    if (!modify) {
        struct RtfReadBuf { uint8_t buf[4096]; ULONG got; };
        auto *rb = (RtfReadBuf *)tt_heap_alloc(sizeof(RtfReadBuf), false);
        if (!rb) return finish(MAPI_E_NOT_ENOUGH_MEMORY);
        tt::UnwindUndo rb_undo(rb, tt_heap_free);
        for (;;) {
            rb->got = 0;
            HRESULT hr;
            { tt::AppCall app; hr = src->Read(rb->buf, sizeof(rb->buf), &rb->got); }
            ULONG got = rb->got;
            if (got > sizeof(rb->buf)) got = sizeof(rb->buf);
            if (got && !raw->append(rb->buf, got)) {
                rb_undo.end();
                tt_heap_free(rb);
                return finish(MAPI_E_NOT_ENOUGH_MEMORY);
            }
            if (FAILED(hr) || got == 0) break;
        }
        rb_undo.end();
        tt_heap_free(rb);
    }
    tt::ComBox<IStream_> backing;
    if (modify) {
        backing = tt::ComBox<IStream_>::retain(src);
        if (!backing) return finish(MAPI_E_INVALID_PARAMETER);
    }
    MapiMemoryStream *out = new (std::nothrow) MapiMemoryStream();
    if (!out) return finish(MAPI_E_NOT_ENOUGH_MEMORY);
    if (modify) {
        out->rtf_backing_ = std::move(backing);
    } else if (raw->size() > 0) {
        if (!decompress_lzfu((const uint8_t *)raw->data(), raw->size(), out->data_)) {
            delete out;
            return finish(MAPI_E_CORRUPT_DATA);
        }
    }
    void *res = static_cast<IStream_ *>(out);
    if (!mapi_poke_ptr(lppUncompressed, res)) {
        out->Release();
        return finish(MAPI_E_INVALID_PARAMETER);
    }
    return finish(S_OK);
}

/* ---- Hex / Byte-swap / String / Numeric helpers ---- */
static WINAPI BOOL tt_FBinFromHex(LPSTR lpsz, BYTE *lpb)
{
    if (!lpsz) return FALSE;
    std::string snap;
    if (!tt_peek_guest_astr(lpsz, snap)) return FALSE;
    const size_t len = snap.size();
    if (len & 1u) return FALSE;
    auto hex_nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    const size_t out_n = len / 2;
    tt::TryBuf out;
    if (lpb && out_n > 0 && !out.resize(out_n)) return FALSE;
    for (size_t i = 0; i < len; i += 2) {
        int hi = hex_nibble(snap[i]), lo = hex_nibble(snap[i + 1]);
        if (hi < 0 || lo < 0) return FALSE;
        if (lpb) out.bytes()[i / 2] = (BYTE)((hi << 4) | lo);
    }
    if (lpb && out_n > 0 && !tt_probe_poke_copy(lpb, out.bytes(), out_n)) return FALSE;
    return TRUE;
}

static WINAPI void tt_HexFromBin(BYTE *lpb, int cb, LPSTR lpsz)
{
    static const char hex[] = "0123456789ABCDEF";
    if (!lpsz || cb < 0) return;
    size_t out_bytes = 0;
    if (!checked_mul_sz((size_t)cb, 2, &out_bytes) || out_bytes == SIZE_MAX) return;
    if (cb > 0 && (!lpb || !tt_mem_readable(lpb, (size_t)cb))) return;
    if (!tt_mem_writable(lpsz, out_bytes + 1)) return;
    for (size_t i = 0; i < (size_t)cb; i++) {
        lpsz[i * 2]     = hex[(lpb[i] >> 4) & 0xF];
        lpsz[i * 2 + 1] = hex[lpb[i] & 0xF];
    }
    lpsz[out_bytes] = '\0';
}

static WINAPI void tt_SwapPlong(ULONG *lpData, ULONG cLongs)
{
    size_t bytes = 0;
    if (!lpData || !cLongs || !checked_mul_sz(cLongs, sizeof(ULONG), &bytes) || !tt_mem_writable(lpData, bytes)) return;
    for (ULONG i = 0; i < cLongs; i++) lpData[i] = __builtin_bswap32(lpData[i]);
}

static WINAPI void tt_SwapPword(USHORT *lpData, ULONG cWords)
{
    size_t bytes = 0;
    if (!lpData || !cWords || !checked_mul_sz(cWords, sizeof(USHORT), &bytes) || !tt_mem_writable(lpData, bytes)) return;
    for (ULONG i = 0; i < cWords; i++) lpData[i] = __builtin_bswap16(lpData[i]);
}

static WINAPI ULONG tt_MNLS_lstrlenW(LPCWSTR s)
{
    if (!s) return 0;
    size_t len = 0;
    return tt_safe_cwcsnlen(s, SIZE_MAX / sizeof(WCHAR), &len) ? (ULONG)len : 0;
}

static WINAPI INT tt_MNLS_lstrcmpW(LPCWSTR s1, LPCWSTR s2)
{
    if (s1 == s2) return 0;
    if (!s1) return -1;
    if (!s2) return 1;
    size_t l1 = 0, l2 = 0;
    if (!tt_safe_cwcsnlen(s1, SIZE_MAX / sizeof(WCHAR), &l1) || !tt_safe_cwcsnlen(s2, SIZE_MAX / sizeof(WCHAR), &l2)) return 0;
    size_t m = std::min(l1, l2);
    for (size_t i = 0; i < m; i++) {
        if (s1[i] != s2[i]) return (INT)s1[i] - (INT)s2[i];
    }
    return (l1 < l2) ? -(INT)s2[m] : (l1 > l2) ? (INT)s1[m] : 0;
}

static WINAPI LPWSTR tt_MNLS_lstrcpyW(LPWSTR dst, LPCWSTR src)
{
    if (!dst || !src) return dst;
    size_t len = 0, bytes = 0;
    if (!tt_safe_cwcsnlen(src, SIZE_MAX / sizeof(WCHAR), &len)) return dst;
    if (!checked_mul_sz(len + 1, sizeof(WCHAR), &bytes) || !tt_mem_writable(dst, bytes)) return dst;
    if (len) (void)tt_poke_copy(dst, src, len * sizeof(WCHAR));
    WCHAR nul = 0;
    (void)tt_poke_copy(dst + len, &nul, sizeof(nul));
    return dst;
}

static WINAPI INT tt_MNLS_CompareStringW(LCID lcid, DWORD dwCmpFlags, LPCWSTR lpString1, int cchCount1, LPCWSTR lpString2, int cchCount2)
{
    typedef int (WINAPI *fn_t)(LCID, DWORD, LPCWSTR, int, LPCWSTR, int);
    auto fn = (fn_t)MAPI_CACHED_BUILTIN("kernel32", "CompareStringW");
    return fn ? fn(lcid, dwCmpFlags, lpString1, cchCount1, lpString2, cchCount2) : 0;
}

static WINAPI int tt_mapi_MultiByteToWideChar(UINT cp, DWORD flags, LPCSTR mb, int cb, LPWSTR wc, int cch)
{
    typedef int (WINAPI *fn_t)(UINT, DWORD, LPCSTR, int, LPWSTR, int);
    auto fn = (fn_t)MAPI_CACHED_BUILTIN("kernel32", "MultiByteToWideChar");
    return fn ? fn(cp, flags, mb, cb, wc, cch) : 0;
}

static WINAPI int tt_mapi_WideCharToMultiByte(UINT cp, DWORD flags, LPCWSTR wc, int cch, LPSTR mb, int cb, LPCSTR def, BOOL *used)
{
    typedef int (WINAPI *fn_t)(UINT, DWORD, LPCWSTR, int, LPSTR, int, LPCSTR, BOOL *);
    auto fn = (fn_t)MAPI_CACHED_BUILTIN("kernel32", "WideCharToMultiByte");
    return fn ? fn(cp, flags, wc, cch, mb, cb, def, used) : 0;
}

static WINAPI BOOL tt_mapi_IsBadStringPtrW(LPCWSTR lpsz, UINT_PTR ucchMax)
{
    typedef BOOL (WINAPI *fn_t)(LPCWSTR, UINT_PTR);
    auto fn = (fn_t)MAPI_CACHED_BUILTIN("kernel32", "IsBadStringPtrW");
    return fn ? fn(lpsz, ucchMax) : TRUE;
}

static WINAPI BOOL tt_FEqualNames(const MAPINAMEID *n1, const MAPINAMEID *n2)
{
    MAPINAMEID a{}, b{};
    if (!n1 || !n2 || !tt_peek_copy(&a, n1, sizeof(a)) || !tt_peek_copy(&b, n2, sizeof(b))) return FALSE;
    if (!a.lpguid || !b.lpguid) return FALSE;
    GUID g1{}, g2{};
    if (!tt_peek_copy(&g1, a.lpguid, sizeof(g1)) || !tt_peek_copy(&g2, b.lpguid, sizeof(g2))) return FALSE;
    if (!(g1 == g2)) return FALSE;
    if (a.ulKind != b.ulKind) return FALSE;
    if (a.ulKind == 0) return a.Kind.lID == b.Kind.lID;
    if (a.ulKind == 1) {
        if (!a.Kind.lpwstrName || !b.Kind.lpwstrName) return FALSE;
        size_t l1 = 0, l2 = 0;
        if (!tt_safe_cwcsnlen(a.Kind.lpwstrName, SIZE_MAX / sizeof(WCHAR), &l1) ||
            !tt_safe_cwcsnlen(b.Kind.lpwstrName, SIZE_MAX / sizeof(WCHAR), &l2)) return FALSE;
        return l1 == l2 && memcmp(a.Kind.lpwstrName, b.Kind.lpwstrName, l1 * sizeof(WCHAR)) == 0;
    }
    return FALSE;
}

static WINAPI BOOL tt_IsBadBoundedStringPtr(LPCSTR lpszA, ULONG ulLen)
{
    if (!lpszA) return TRUE;
    size_t len = 0;
    if (!tt_safe_strnlen(lpszA, 1, ulLen, &len)) return TRUE;
    return len >= ulLen ? TRUE : FALSE;
}

static WINAPI LPSTR tt_SzFindCh(LPCSTR lpsz, USHORT ch)
{
    if (!lpsz) return nullptr;
    size_t len = 0;
    if (!tt_safe_cstrnlen(lpsz, SIZE_MAX, &len)) return nullptr;
    unsigned char target = (unsigned char)ch;
    if (target == 0) return (LPSTR)(lpsz + len);
    for (size_t i = 0; i < len; i++)
        if ((unsigned char)lpsz[i] == target) return (LPSTR)(lpsz + i);
    return nullptr;
}

static WINAPI LPSTR tt_SzFindLastCh(LPCSTR lpsz, USHORT ch)
{
    if (!lpsz) return nullptr;
    size_t len = 0;
    if (!tt_safe_cstrnlen(lpsz, SIZE_MAX, &len)) return nullptr;
    unsigned char target = (unsigned char)ch;
    if (target == 0) return (LPSTR)(lpsz + len);
    LPSTR found = nullptr;
    for (size_t i = 0; i < len; i++)
        if ((unsigned char)lpsz[i] == target) found = (LPSTR)(lpsz + i);
    return found;
}

static WINAPI LPSTR tt_SzFindSz(LPCSTR lpsz, LPCSTR lpszKey)
{
    if (!lpsz || !lpszKey) return nullptr;
    size_t hlen = 0, nlen = 0;
    if (!tt_safe_cstrnlen(lpsz, SIZE_MAX, &hlen) || !tt_safe_cstrnlen(lpszKey, SIZE_MAX, &nlen))
        return nullptr;
    if (nlen == 0) return (LPSTR)lpsz;
    if (nlen > hlen) return nullptr;
    for (size_t i = 0; i + nlen <= hlen; i++)
        if (memcmp(lpsz + i, lpszKey, nlen) == 0) return (LPSTR)(lpsz + i);
    return nullptr;
}

static WINAPI UINT tt_UFromSz(LPCSTR lpsz)
{
    if (!lpsz) return 0;
    size_t len = 0;
    if (!tt_safe_cstrnlen(lpsz, SIZE_MAX, &len)) return 0;
    UINT val = 0;
    for (size_t i = 0; i < len && lpsz[i] >= '0' && lpsz[i] <= '9'; i++)
        val = val * 10u + (UINT)(lpsz[i] - '0');
    return val;
}

static WINAPI ULONG tt_UlFromSzHex(LPCWSTR lpsz)
{
    if (!lpsz) return 0;
    size_t len = 0;
    if (!tt_safe_cwcsnlen(lpsz, SIZE_MAX / sizeof(WCHAR), &len)) return 0;
    ULONG val = 0;
    for (size_t i = 0; i < len; i++) {
        WCHAR c = lpsz[i];
        ULONG d;
        if (c >= '0' && c <= '9') d = (ULONG)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (ULONG)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (ULONG)(c - 'A' + 10);
        else break;
        val = (val << 4) | d;
    }
    return val;
}

static WINAPI ULONG tt_CbOfEncoded(LPCSTR lpszEnc)
{
    if (!lpszEnc) return 0;
    size_t len = 0;
    if (!tt_safe_cstrnlen(lpszEnc, SIZE_MAX, &len)) return 0;
    return (ULONG)(((len >> 2) + 1u) * 3u);
}

/* ---- FILETIME 64-bit arithmetic (-ret64 in Wine spec) ---- */
static WINAPI uint64_t tt_FtAddFt(uint64_t ft1, uint64_t ft2) { return ft1 + ft2; }
static WINAPI uint64_t tt_FtSubFt(uint64_t ft1, uint64_t ft2) { return ft1 - ft2; }
static WINAPI uint64_t tt_FtMulDw(DWORD dw, uint64_t ft) { return (uint64_t)dw * ft; }
static WINAPI uint64_t tt_FtMulDwDw(DWORD dw1, DWORD dw2) { return (uint64_t)dw1 * (uint64_t)dw2; }
static WINAPI uint64_t tt_FtNegFt(uint64_t ft) { return (uint64_t)(-(int64_t)ft); }

static WINAPI ULONG tt_UlAddRef(void *punk)
{
    if (!punk || !tt_probe_com_iface(punk, 3, true)) return 0;
    tt::AppCall ac;
    return ((tt::IUnknown *)punk)->AddRef();
}
static WINAPI ULONG tt_UlRelease(void *punk)
{
    if (!punk || !tt_probe_com_iface(punk, 3, true)) return 0;
    tt::AppCall ac;
    return ((tt::IUnknown *)punk)->Release();
}

/* ---- Property helpers ---- */
static WINAPI ULONG tt_UlPropSize(const SPropValue *lpProp) { return prop_data_size(lpProp); }

static WINAPI SPropValue *tt_PpropFindProp(SPropValue *lpProps, ULONG cValues, ULONG ulPropTag)
{
    size_t bytes = 0;
    if (!lpProps || !cValues || !checked_mul_sz(cValues, sizeof(SPropValue), &bytes) ||
        !tt_mem_readable(lpProps, bytes))
        return nullptr;
    bool any_type = (PROP_TYPE(ulPropTag) == PT_UNSPECIFIED);
    for (ULONG i = 0; i < cValues; i++) {
        if (any_type ? (PROP_ID(lpProps[i].ulPropTag) == PROP_ID(ulPropTag))
                     : (lpProps[i].ulPropTag == ulPropTag))
            return &lpProps[i];
    }
    return nullptr;
}

static WINAPI SPropValue *tt_LpValFindProp(ULONG ulPropTag, ULONG cValues, SPropValue *lpProps)
{
    return tt_PpropFindProp(lpProps, cValues, ulPropTag);
}

static WINAPI SCODE tt_PropCopyMore(SPropValue *lpDest, const SPropValue *lpSrc, PFN_ALLOCATEMORE lpAllocMore, LPVOID lpObject)
{
    return prop_copy_more_impl(lpDest, lpSrc, lpAllocMore, lpObject);
}

static WINAPI LONG tt_LPropCompareProp(const SPropValue *p1, const SPropValue *p2) { return compare_props_impl(p1, p2); }

static WINAPI BOOL tt_FPropCompareProp(const SPropValue *p1, ULONG ulRelOp, const SPropValue *p2)
{
    LONG c = compare_props_impl(p1, p2);
    switch (ulRelOp) {
    case RELOP_LT: return c < 0;
    case RELOP_LE: return c <= 0;
    case RELOP_GT: return c > 0;
    case RELOP_GE: return c >= 0;
    case RELOP_EQ: return c == 0;
    case RELOP_NE: return c != 0;
    default: return FALSE;
    }
}

static WINAPI BOOL tt_FPropContainsProp(const SPropValue *lpDest, const SPropValue *lpSrc, ULONG ulFuzzyLevel)
{
    SPropValue dst{}, src{};
    if (!lpDest || !lpSrc || !tt_peek_copy(&dst, lpDest, sizeof(dst)) || !tt_peek_copy(&src, lpSrc, sizeof(src)))
        return FALSE;
    USHORT td = PROP_TYPE(dst.ulPropTag), ts = PROP_TYPE(src.ulPropTag);
    if (td != ts) return FALSE;
    ULONG mode = ulFuzzyLevel & 0xFFFFu;
    bool nocase = (ulFuzzyLevel & (FL_IGNORECASE | FL_LOOSE)) != 0;
    if (td == PT_STRING8) {
        const char *d = dst.Value.lpszA, *s = src.Value.lpszA;
        if (!d || !s) return FALSE;
        size_t dl = 0, sl = 0;
        if (!tt_safe_cstrnlen(d, SIZE_MAX, &dl) || !tt_safe_cstrnlen(s, SIZE_MAX, &sl)) return FALSE;
        auto eq_n = [&](const char *a, const char *b, size_t n) {
            for (size_t i = 0; i < n; i++) {
                int ca = nocase ? tolower((unsigned char)a[i]) : (unsigned char)a[i];
                int cb = nocase ? tolower((unsigned char)b[i]) : (unsigned char)b[i];
                if (ca != cb) return false;
            }
            return true;
        };
        if (mode == FL_FULLSTRING) return dl == sl && eq_n(d, s, dl);
        if (mode == FL_PREFIX) return dl >= sl && eq_n(d, s, sl);
        if (mode == FL_SUBSTRING) {
            if (sl == 0) return TRUE;
            if (sl > dl) return FALSE;
            for (size_t i = 0; sl <= dl && i <= dl - sl; i++) if (eq_n(d + i, s, sl)) return TRUE;
            return FALSE;
        }
        return FALSE;
    }
    if (td == PT_UNICODE) {
        const WCHAR *d = dst.Value.lpszW, *s = src.Value.lpszW;
        if (!d || !s) return FALSE;
        size_t dl = 0, sl = 0;
        if (!tt_safe_cwcsnlen(d, SIZE_MAX / sizeof(WCHAR), &dl) || !tt_safe_cwcsnlen(s, SIZE_MAX / sizeof(WCHAR), &sl)) return FALSE;
        auto eq_n = [&](const WCHAR *a, const WCHAR *b, size_t n) {
            for (size_t i = 0; i < n; i++) {
                wint_t ca = nocase ? tt_downcase16_hot(a[i]) : a[i];
                wint_t cb = nocase ? tt_downcase16_hot(b[i]) : b[i];
                if (ca != cb) return false;
            }
            return true;
        };
        if (mode == FL_FULLSTRING) return dl == sl && eq_n(d, s, dl);
        if (mode == FL_PREFIX) return dl >= sl && eq_n(d, s, sl);
        if (mode == FL_SUBSTRING) {
            if (sl == 0) return TRUE;
            if (sl > dl) return FALSE;
            for (size_t i = 0; sl <= dl && i <= dl - sl; i++) if (eq_n(d + i, s, sl)) return TRUE;
            return FALSE;
        }
        return FALSE;
    }
    if (td == PT_BINARY) {
        const BYTE *d = dst.Value.bin.lpb, *s = src.Value.bin.lpb;
        ULONG dl = dst.Value.bin.cb, sl = src.Value.bin.cb;
        if ((dl && (!d || !tt_mem_readable(d, dl))) || (sl && (!s || !tt_mem_readable(s, sl))))
            return FALSE;
        if (mode == FL_FULLSTRING) return dl == sl && (!sl || (d && s && memcmp(d, s, sl) == 0));
        if (mode == FL_PREFIX) return dl >= sl && (!sl || (d && s && memcmp(d, s, sl) == 0));
        if (mode == FL_SUBSTRING) {
            if (sl == 0) return TRUE;
            if (sl > dl || !d || !s) return FALSE;
            for (ULONG i = 0; sl <= dl && i <= dl - sl; i++) if (memcmp(d + i, s, sl) == 0) return TRUE;
            return FALSE;
        }
    }
    return FALSE;
}

static WINAPI HRESULT tt_HrGetOneProp(void *lpMapiProp, ULONG ulPropTag, SPropValue **lppProp)
{
    if (!lpMapiProp || !tt::com_clear(lppProp))
        return MAPI_E_INVALID_PARAMETER;
    if (!tt_probe_com_slots(lpMapiProp, {5}, false)) return MAPI_E_INVALID_PARAMETER;
    IMAPIProp_ *p = (IMAPIProp_ *)lpMapiProp;
    SPropTagArray tags = { 1, { ulPropTag } };
    ULONG c = 0;
    SPropValue *vals = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = p->GetProps(&tags, 0, &c, &vals); }
    if (FAILED(hr)) return hr;
    if (c == 0 || !vals) return MAPI_E_NOT_FOUND;
    SPropValue v0{};
    if (!tt_peek_copy(&v0, vals, sizeof(v0))) {
        mapi_free_buffer(vals);
        return MAPI_E_INVALID_PARAMETER;
    }
    if (PROP_TYPE(v0.ulPropTag) == PT_ERROR) {
        HRESULT err = v0.Value.err;
        mapi_free_buffer(vals);
        return err;
    }
    if (!mapi_poke_ptr(lppProp, vals)) {
        mapi_free_buffer(vals);
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_HrSetOneProp(void *lpMapiProp, SPropValue *lpProp)
{
    if (!lpMapiProp || !lpProp || !tt_mem_readable(lpProp, sizeof(SPropValue)))
        return MAPI_E_INVALID_PARAMETER;
    if (!tt_probe_com_slots(lpMapiProp, {8}, false)) return MAPI_E_INVALID_PARAMETER;
    IMAPIProp_ *p = (IMAPIProp_ *)lpMapiProp;
    SPropProblemArray *probs = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = p->SetProps(1, lpProp, &probs); }
    if (probs) {
        SPropProblemArray pa{};
        if (tt_peek_copy(&pa, probs, sizeof(pa)) && SUCCEEDED(hr) && pa.cProblem > 0)
            hr = pa.aProblem[0].scode;
        mapi_free_buffer(probs);
    }
    return hr;
}

static WINAPI BOOL tt_FPropExists(void *lpMapiProp, ULONG ulPropTag)
{
    SPropValue *v = nullptr;
    if (tt_HrGetOneProp(lpMapiProp, ulPropTag, &v) != S_OK) return FALSE;
    mapi_free_buffer(v);
    return TRUE;
}

static WINAPI void tt_FreeProws(SRowSet *lpRows)
{
    ULONG cRows = 0;
    if (!lpRows || !tt_probe_peek_copy(&cRows, &lpRows->cRows, sizeof cRows)) return;
    size_t rbytes = 0;
    if (cRows > 0 && checked_mul_sz(cRows, sizeof(SRow), &rbytes) && tt_mem_readable(lpRows->aRow, rbytes)) {
        for (ULONG i = 0; i < cRows; i++) {
            SRow row = {};
            if (!tt_probe_peek_copy(&row, lpRows->aRow + i, sizeof row)) break;
            if (row.lpProps) mapi_free_buffer(row.lpProps);
        }
    }
    mapi_free_buffer(lpRows);
}

static WINAPI void tt_FreePadrlist(SRowSet *lpAdrList) { tt_FreeProws(lpAdrList); }

static WINAPI HRESULT tt_HrQueryAllRows(void *lpTable, SPropTagArray *lpPropTags, void *lpRestriction,
                                        void *lpSortOrderSet, LONG crowMax, SRowSet **lppRows)
{
    if (!lpTable || !tt::com_clear(lppRows))
        return MAPI_E_INVALID_PARAMETER;
    if (!tt_probe_com_slots(lpTable, {19}, false)) return MAPI_E_INVALID_PARAMETER;
    if (lpPropTags && !tt_probe_com_slots(lpTable, {7}, false)) return MAPI_E_INVALID_PARAMETER;
    if (lpRestriction && !tt_probe_com_slots(lpTable, {14}, false)) return MAPI_E_INVALID_PARAMETER;
    if (lpSortOrderSet && !tt_probe_com_slots(lpTable, {17}, false)) return MAPI_E_INVALID_PARAMETER;
    IMAPITable_ *tbl = (IMAPITable_ *)lpTable;
    HRESULT hr = S_OK;
    if (lpPropTags) {
        { tt::AppCall app; hr = tbl->SetColumns(lpPropTags, 0); }
        if (FAILED(hr)) return hr;
    }
    if (lpRestriction) {
        { tt::AppCall app; hr = tbl->Restrict(lpRestriction, 0); }
        if (FAILED(hr)) return hr;
    }
    if (lpSortOrderSet) {
        { tt::AppCall app; hr = tbl->SortTable(lpSortOrderSet, 0); }
        if (FAILED(hr)) return hr;
    }
    LONG want = crowMax > 0 ? crowMax : 0x7FFFFFFF;
    SRowSet *rows = nullptr;
    { tt::AppCall app; hr = tbl->QueryRows(want, 0, &rows); }
    if (FAILED(hr)) return hr;
    if (!mapi_poke_ptr(lppRows, rows)) {
        if (rows) tt_FreeProws(rows);
        return MAPI_E_INVALID_PARAMETER;
    }
    return hr;
}

static WINAPI SCODE tt_ScCountProps(INT cValues, SPropValue *lpProps, ULONG *lpcb) { return count_props_impl(cValues, lpProps, lpcb); }
static WINAPI SCODE tt_ScCopyProps(INT cValues, SPropValue *lpProps, LPVOID lpDst, ULONG *lpcb) { return copy_props_impl(cValues, lpProps, lpDst, lpcb, SIZE_MAX); }

static WINAPI SCODE tt_ScRelocProps(INT cValues, SPropValue *lpProps, LPVOID lpBaseOld, LPVOID lpBaseNew, ULONG *lpcb)
{
    if (cValues < 0) return MAPI_E_INVALID_PARAMETER;
    size_t props_bytes = 0;
    if (!checked_mul_sz((size_t)cValues, sizeof(SPropValue), &props_bytes)) return MAPI_E_INVALID_PARAMETER;
    if (cValues > 0 && (!lpProps || !tt_mem_writable(lpProps, props_bytes))) return MAPI_E_INVALID_PARAMETER;
    ptrdiff_t delta = (BYTE *)lpBaseNew - (BYTE *)lpBaseOld;
    auto reloc = [&](void *&ptr) { if (ptr) ptr = (BYTE *)ptr + delta; };
    for (INT i = 0; i < cValues; i++) {
        SPropValue &p = lpProps[i];
        USHORT pt = PROP_TYPE(p.ulPropTag);
        if (!is_valid_prop_type(pt)) return MAPI_E_INVALID_PARAMETER;
        switch (pt) {
        case PT_CLSID: { void *q = p.Value.lpguid; reloc(q); p.Value.lpguid = (GUID *)q; break; }
        case PT_STRING8: { void *q = p.Value.lpszA; reloc(q); p.Value.lpszA = (LPSTR)q; break; }
        case PT_UNICODE: { void *q = p.Value.lpszW; reloc(q); p.Value.lpszW = (LPWSTR)q; break; }
        case PT_BINARY: { void *q = p.Value.bin.lpb; reloc(q); p.Value.bin.lpb = (BYTE *)q; break; }
        default:
            if (pt & MV_FLAG) {
                ULONG c = p.Value.MVl.cValues;
                USHORT base = pt & (USHORT)~(MV_FLAG | MV_INSTANCE);
                if (!c) break;
                void *q = p.Value.MVl.lpl;
                reloc(q);
                p.Value.MVl.lpl = (LONG *)q;
                if (!q) return MAPI_E_INVALID_PARAMETER;
                size_t arr_bytes = 0;
                if (base == PT_BINARY) {
                    if (!checked_mul_sz(c, sizeof(SBinary), &arr_bytes) || !tt_mem_writable(p.Value.MVbin.lpbin, arr_bytes))
                        return MAPI_E_INVALID_PARAMETER;
                    for (ULONG j = 0; j < c; j++) {
                        void *b = p.Value.MVbin.lpbin[j].lpb; reloc(b); p.Value.MVbin.lpbin[j].lpb = (BYTE *)b;
                    }
                } else if (base == PT_STRING8) {
                    if (!checked_mul_sz(c, sizeof(LPSTR), &arr_bytes) || !tt_mem_writable(p.Value.MVszA.lppszA, arr_bytes))
                        return MAPI_E_INVALID_PARAMETER;
                    for (ULONG j = 0; j < c; j++) {
                        void *s = p.Value.MVszA.lppszA[j]; reloc(s); p.Value.MVszA.lppszA[j] = (LPSTR)s;
                    }
                } else if (base == PT_UNICODE) {
                    if (!checked_mul_sz(c, sizeof(LPWSTR), &arr_bytes) || !tt_mem_writable(p.Value.MVszW.lppszW, arr_bytes))
                        return MAPI_E_INVALID_PARAMETER;
                    for (ULONG j = 0; j < c; j++) {
                        void *s = p.Value.MVszW.lppszW[j]; reloc(s); p.Value.MVszW.lppszW[j] = (LPWSTR)s;
                    }
                }
            }
            break;
        }
    }
    if (lpcb) return count_props_impl(cValues, lpProps, lpcb);
    return S_OK;
}

static WINAPI SCODE tt_ScDupPropset(INT cValues, SPropValue *lpProps, PFN_ALLOCATEBUFFER lpAlloc, SPropValue **lppNewProps)
{
    if (!lpAlloc || !tt_code_callable((const void *)lpAlloc) || !tt::com_clear(lppNewProps))
        return MAPI_E_INVALID_PARAMETER;
    ULONG cb = 0;
    SCODE sc = count_props_impl(cValues, lpProps, &cb);
    if (sc != S_OK) return sc;
    LPVOID dst = nullptr;
    { tt::AppCall app; sc = lpAlloc(cb ? cb : 8, &dst); }
    if (sc != S_OK) return sc;
    sc = copy_props_impl(cValues, lpProps, dst, &cb, cb ? cb : 8);
    if (sc != S_OK) {
        mapi_free_buffer(dst);
        return sc;
    }
    if (!mapi_poke_ptr(lppNewProps, (SPropValue *)dst)) {
        mapi_free_buffer(dst);
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

/* ---- FBad* validators (return TRUE if BAD, FALSE if VALID!) ---- */
static WINAPI ULONG tt_FBadPropTag(ULONG ulPropTag) { return is_valid_prop_type(PROP_TYPE(ulPropTag)) ? FALSE : TRUE; }
static WINAPI ULONG tt_FBadProp(SPropValue *lpProp) { return prop_bad_one(lpProp) ? TRUE : FALSE; }

static WINAPI ULONG tt_FBadRow(SRow *lpRow)
{
    SRow row = {};
    if (!lpRow || !tt_probe_peek_copy(&row, lpRow, sizeof row)) return TRUE;
    if (row.cValues == 0) return FALSE;
    size_t bytes = 0;
    if (!row.lpProps || !checked_mul_sz(row.cValues, sizeof(SPropValue), &bytes) || !tt_mem_readable(row.lpProps, bytes)) return TRUE;
    for (ULONG i = 0; i < row.cValues; i++)
        if (prop_bad_one(row.lpProps + i)) return TRUE;
    return FALSE;
}

static WINAPI ULONG tt_FBadRowSet(SRowSet *lpRowSet)
{
    ULONG cRows = 0;
    if (!lpRowSet || !tt_probe_peek_copy(&cRows, &lpRowSet->cRows, sizeof cRows)) return TRUE;
    if (cRows == 0) return FALSE;
    size_t bytes = 0;
    if (!checked_mul_sz(cRows, sizeof(SRow), &bytes) || !tt_mem_readable(lpRowSet->aRow, bytes)) return TRUE;
    for (ULONG i = 0; i < cRows; i++)
        if (tt_FBadRow(lpRowSet->aRow + i)) return TRUE;
    return FALSE;
}

static WINAPI ULONG tt_FBadColumnSet(SPropTagArray *lpCols)
{
    ULONG cValues = 0;
    if (!lpCols || !tt_probe_peek_copy(&cValues, &lpCols->cValues, sizeof cValues)) return TRUE;
    size_t bytes = 0;
    if (!checked_mul_sz(cValues, sizeof(ULONG), &bytes) || (bytes && !tt_mem_readable(lpCols->aulPropTag, bytes))) return TRUE;
    for (ULONG i = 0; i < cValues; i++) {
        ULONG tag = 0;
        if (!tt_probe_peek_copy(&tag, lpCols->aulPropTag + i, sizeof tag)) return TRUE;
        USHORT pt = PROP_TYPE(tag);
        if (pt == PT_ERROR || !is_valid_prop_type(pt)) return TRUE;
    }
    return FALSE;
}

static WINAPI ULONG tt_FBadEntryList(SBinaryArray *lpList)
{
    SBinaryArray arr = {};
    if (!lpList || !tt_probe_peek_copy(&arr, lpList, sizeof arr)) return TRUE;
    if (arr.cValues == 0) return FALSE;
    size_t bytes = 0;
    if (!arr.lpbin || !checked_mul_sz(arr.cValues, sizeof(SBinary), &bytes) || !tt_mem_readable(arr.lpbin, bytes)) return TRUE;
    for (ULONG i = 0; i < arr.cValues; i++) {
        SBinary sb = {};
        if (!tt_probe_peek_copy(&sb, arr.lpbin + i, sizeof sb)) return TRUE;
        if (sb.cb && (!sb.lpb || !tt_mem_readable(sb.lpb, sb.cb)))
            return TRUE;
    }
    return FALSE;
}

static WINAPI ULONG tt_FBadRglpszA(LPSTR *lppszA, ULONG cStrings)
{
    if (!cStrings) return FALSE;
    size_t bytes = 0;
    if (!lppszA || !checked_mul_sz(cStrings, sizeof(LPSTR), &bytes) || !tt_mem_readable(lppszA, bytes)) return TRUE;
    for (ULONG i = 0; i < cStrings; i++) {
        LPSTR s = nullptr;
        size_t len = 0;
        if (!tt_probe_peek_copy(&s, lppszA + i, sizeof s) || !s || !tt_safe_cstrnlen(s, SIZE_MAX, &len)) return TRUE;
    }
    return FALSE;
}

static WINAPI ULONG tt_FBadRglpszW(LPWSTR *lppszW, ULONG cStrings)
{
    if (!cStrings) return FALSE;
    size_t bytes = 0;
    if (!lppszW || !checked_mul_sz(cStrings, sizeof(LPWSTR), &bytes) || !tt_mem_readable(lppszW, bytes)) return TRUE;
    for (ULONG i = 0; i < cStrings; i++) {
        LPWSTR s = nullptr;
        size_t len = 0;
        if (!tt_probe_peek_copy(&s, lppszW + i, sizeof s) || !s || !tt_safe_cwcsnlen(s, SIZE_MAX / sizeof(WCHAR), &len)) return TRUE;
    }
    return FALSE;
}

/* ---- Simple MAPI session & mail APIs ---- */
static WINAPI ULONG tt_MAPILogon(ULONG_PTR ulUIParam, LPSTR lpszProfileName, LPSTR lpszPassword, ULONG flFlags, ULONG ulReserved, ULONG_PTR *lplhSession)
{
    (void)ulUIParam; (void)lpszProfileName; (void)lpszPassword; (void)flFlags; (void)ulReserved;
    if (!lplhSession || !tt_mem_writable(lplhSession, sizeof(ULONG_PTR)))
        return MAPI_E_FAILURE_SIMPLE;
    pthread_mutex_lock(&g_mapi_mu);
    if (!tt::try_hash_insert_probe(g_sessions)) {
        pthread_mutex_unlock(&g_mapi_mu);
        return MAPI_E_INSUFFICIENT_MEMORY;
    }
    ULONG_PTR s = g_next_session++;
    g_sessions.insert(s);
    pthread_mutex_unlock(&g_mapi_mu);
    if (!mapi_poke_uptr(lplhSession, s)) {
        pthread_mutex_lock(&g_mapi_mu);
        g_sessions.erase(s);
        pthread_mutex_unlock(&g_mapi_mu);
        return MAPI_E_FAILURE_SIMPLE;
    }
    return MAPI_SUCCESS_SUCCESS;
}

static WINAPI ULONG tt_MAPILogoff(ULONG_PTR lhSession, ULONG_PTR ulUIParam, ULONG flFlags, ULONG ulReserved)
{
    (void)ulUIParam; (void)flFlags; (void)ulReserved;
    if (!lhSession) return MAPI_SUCCESS_SUCCESS;
    pthread_mutex_lock(&g_mapi_mu);
    size_t erased = g_sessions.erase(lhSession);
    pthread_mutex_unlock(&g_mapi_mu);
    return erased ? MAPI_SUCCESS_SUCCESS : MAPI_E_INVALID_SESSION;
}

static WINAPI ULONG tt_MAPISendMail(ULONG_PTR lhSession, ULONG_PTR ulUIParam, MapiMessageA *lpMessage, ULONG flFlags, ULONG ulReserved)
{
    (void)lhSession; (void)ulUIParam; (void)flFlags; (void)ulReserved;
    if (!lpMessage || !tt_mem_readable(lpMessage, sizeof(MapiMessageA)))
        return MAPI_E_FAILURE_SIMPLE;
    return MAPI_E_NOT_SUPPORTED_S;
}

static WINAPI ULONG tt_MAPISendMailW(ULONG_PTR lhSession, ULONG_PTR ulUIParam, MapiMessageW *lpMessage, ULONG flFlags, ULONG ulReserved)
{
    (void)lhSession; (void)ulUIParam; (void)flFlags; (void)ulReserved;
    if (!lpMessage || !tt_mem_readable(lpMessage, sizeof(MapiMessageW)))
        return MAPI_E_FAILURE_SIMPLE;
    return MAPI_E_NOT_SUPPORTED_S;
}

static WINAPI ULONG tt_MAPISendDocuments(ULONG_PTR ulUIParam, LPSTR lpszDelimChar, LPSTR lpszFilePaths, LPSTR lpszFileNames, ULONG ulReserved)
{
    (void)ulUIParam; (void)lpszFileNames;
    if (ulReserved != 0) return MAPI_E_FAILURE_SIMPLE;
    if (lpszDelimChar) {
        size_t dl = 0;
        if (!tt_safe_cstrnlen(lpszDelimChar, SIZE_MAX, &dl)) return MAPI_E_FAILURE_SIMPLE;
    }
    if (lpszFilePaths) {
        size_t fl = 0;
        if (!tt_safe_cstrnlen(lpszFilePaths, SIZE_MAX, &fl)) return MAPI_E_FAILURE_SIMPLE;
    }
    return MAPI_E_NOT_SUPPORTED_S;
}

static bool read_safe_opt_str(LPCSTR p, std::string &out)
{
    return tt_peek_guest_astr(p, out, true);
}

static WINAPI ULONG tt_MAPISaveMail(ULONG_PTR lhSession, ULONG_PTR ulUIParam, MapiMessageA *lpMessage, ULONG flFlags, ULONG ulReserved, LPSTR lpszMessageID)
{
    (void)ulUIParam; (void)flFlags; (void)ulReserved;
    MapiMessageA msg{};
    if (!lpMessage || !tt_peek_copy(&msg, lpMessage, sizeof(msg)))
        return MAPI_E_INVALID_MESSAGE;
    if (!lpszMessageID || !tt_mem_writable(lpszMessageID, 64))
        return MAPI_E_FAILURE_SIMPLE;
    StoredMail m;
    if (!read_safe_opt_str(msg.lpszSubject, m.subject) ||
        !read_safe_opt_str(msg.lpszNoteText, m.note) ||
        !read_safe_opt_str(msg.lpszMessageType, m.msg_type) ||
        !read_safe_opt_str(msg.lpszDateReceived, m.date_recv))
        return MAPI_E_INVALID_MESSAGE;
    m.flags = msg.flFlags;
    pthread_mutex_lock(&g_mapi_mu);
    if (lhSession && !g_sessions.count(lhSession)) {
        pthread_mutex_unlock(&g_mapi_mu);
        return MAPI_E_INVALID_SESSION;
    }
    char idbuf[64];
    int idlen = snprintf(idbuf, sizeof(idbuf), "TTMAIL-%08llX", (unsigned long long)g_next_mail_id);
    if (idlen < 0 || !tt::try_str_reserve(m.id, (size_t)idlen) ||
        !tt::try_vec_grow(g_mail_store, g_mail_store.size() + 1u)) {
        pthread_mutex_unlock(&g_mapi_mu);
        return MAPI_E_INSUFFICIENT_MEMORY;
    }
    g_next_mail_id++;
    m.id.assign(idbuf, (size_t)idlen);
    g_mail_store.push_back(std::move(m));
    pthread_mutex_unlock(&g_mapi_mu);
    if (!tt_poke_copy(lpszMessageID, idbuf, strlen(idbuf) + 1)) {
        pthread_mutex_lock(&g_mapi_mu);
        for (size_t i = g_mail_store.size(); i-- > 0; ) {
            if (g_mail_store[i].id == idbuf) {
                g_mail_store.erase(g_mail_store.begin() + (ptrdiff_t)i);
                break;
            }
        }
        pthread_mutex_unlock(&g_mapi_mu);
        return MAPI_E_FAILURE_SIMPLE;
    }
    return MAPI_SUCCESS_SUCCESS;
}

static WINAPI ULONG tt_MAPIFindNext(ULONG_PTR lhSession, ULONG_PTR ulUIParam, LPSTR lpszMessageType, LPSTR lpszSeedMessageID, ULONG flFlags, ULONG ulReserved, LPSTR lpszMessageID)
{
    (void)ulUIParam; (void)flFlags; (void)ulReserved;
    if (!lpszMessageID || !tt_mem_writable(lpszMessageID, 64))
        return MAPI_E_FAILURE_SIMPLE;
    std::string mtype, seed;
    if (!read_safe_opt_str(lpszMessageType, mtype) || !read_safe_opt_str(lpszSeedMessageID, seed))
        return MAPI_E_FAILURE_SIMPLE;
    pthread_mutex_lock(&g_mapi_mu);
    if (lhSession && !g_sessions.count(lhSession)) {
        pthread_mutex_unlock(&g_mapi_mu);
        return MAPI_E_INVALID_SESSION;
    }
    size_t start = 0;
    if (!seed.empty()) {
        bool found_seed = false;
        for (size_t i = 0; i < g_mail_store.size(); i++) {
            if (g_mail_store[i].id == seed) { start = i + 1; found_seed = true; break; }
        }
        if (!found_seed) { pthread_mutex_unlock(&g_mapi_mu); return MAPI_E_NO_MESSAGES_S; }
    }
    char outbuf[64] = {};
    bool found = false;
    for (size_t i = start; i < g_mail_store.size(); i++) {
        if (!mtype.empty() && g_mail_store[i].msg_type != mtype)
            continue;
        snprintf(outbuf, sizeof(outbuf), "%s", g_mail_store[i].id.c_str());
        found = true;
        break;
    }
    pthread_mutex_unlock(&g_mapi_mu);
    if (!found) return MAPI_E_NO_MESSAGES_S;
    if (!tt_poke_copy(lpszMessageID, outbuf, strlen(outbuf) + 1))
        return MAPI_E_FAILURE_SIMPLE;
    return MAPI_SUCCESS_SUCCESS;
}

static WINAPI ULONG tt_MAPIReadMail(ULONG_PTR lhSession, ULONG_PTR ulUIParam, LPSTR lpszMessageID, ULONG flFlags, ULONG ulReserved, MapiMessageA **lppMessage)
{
    (void)ulUIParam; (void)flFlags; (void)ulReserved;
    if (!lpszMessageID || !lppMessage || !tt_mem_writable(lppMessage, sizeof(MapiMessageA *)))
        return MAPI_E_INVALID_MESSAGE;
    std::string msgid;
    if (!read_safe_opt_str(lpszMessageID, msgid))
        return MAPI_E_INVALID_MESSAGE;
    if (!tt::com_clear(lppMessage))
        return MAPI_E_INVALID_MESSAGE;
    pthread_mutex_lock(&g_mapi_mu);
    if (lhSession && !g_sessions.count(lhSession)) {
        pthread_mutex_unlock(&g_mapi_mu);
        return MAPI_E_INVALID_SESSION;
    }
    StoredMail copy;
    bool found = false, oom = false;
    for (const auto &m : g_mail_store) {
        if (m.id == msgid) {
            if (!try_copy_mail(copy, m)) oom = true;
            else found = true;
            break;
        }
    }
    pthread_mutex_unlock(&g_mapi_mu);
    if (oom) return MAPI_E_INSUFFICIENT_MEMORY;
    if (!found) return MAPI_E_INVALID_MESSAGE;
    LPVOID base = nullptr;
    if (mapi_alloc_buffer(sizeof(MapiMessageA), &base) != S_OK)
        return MAPI_E_INSUFFICIENT_MEMORY;
    MapiMessageA *out = (MapiMessageA *)base;
    auto dup_str = [&](const std::string &s) -> LPSTR {
        if (s.empty()) return nullptr;
        LPVOID p = nullptr;
        if (mapi_alloc_more((ULONG)(s.size() + 1), base, &p) != S_OK) return nullptr;
        memcpy(p, s.c_str(), s.size() + 1);
        return (LPSTR)p;
    };
    out->lpszSubject = dup_str(copy.subject);
    out->lpszNoteText = dup_str(copy.note);
    out->lpszMessageType = dup_str(copy.msg_type);
    out->lpszDateReceived = dup_str(copy.date_recv);
    out->flFlags = copy.flags;
    if (!mapi_poke_ptr(lppMessage, out)) {
        mapi_free_buffer(base);
        return MAPI_E_INVALID_MESSAGE;
    }
    return MAPI_SUCCESS_SUCCESS;
}

static WINAPI ULONG tt_MAPIDeleteMail(ULONG_PTR lhSession, ULONG_PTR ulUIParam, LPSTR lpszMessageID, ULONG flFlags, ULONG ulReserved)
{
    (void)ulUIParam; (void)flFlags; (void)ulReserved;
    std::string msgid;
    if (!lpszMessageID || !read_safe_opt_str(lpszMessageID, msgid)) return MAPI_E_INVALID_MESSAGE;
    pthread_mutex_lock(&g_mapi_mu);
    if (lhSession && !g_sessions.count(lhSession)) {
        pthread_mutex_unlock(&g_mapi_mu);
        return MAPI_E_INVALID_SESSION;
    }
    for (auto it = g_mail_store.begin(); it != g_mail_store.end(); ++it) {
        if (it->id == msgid) {
            g_mail_store.erase(it);
            pthread_mutex_unlock(&g_mapi_mu);
            return MAPI_SUCCESS_SUCCESS;
        }
    }
    pthread_mutex_unlock(&g_mapi_mu);
    return MAPI_E_INVALID_MESSAGE;
}

static WINAPI ULONG tt_MAPIResolveName(ULONG_PTR lhSession, ULONG_PTR ulUIParam, LPSTR lpszName, ULONG flFlags, ULONG ulReserved, MapiRecipDescA **lppRecip)
{
    (void)lhSession; (void)ulUIParam; (void)flFlags; (void)ulReserved;
    if (!lpszName || !lppRecip || !tt_mem_writable(lppRecip, sizeof(MapiRecipDescA *)))
        return MAPI_E_FAILURE_SIMPLE;
    std::string name;
    if (!read_safe_opt_str(lpszName, name))
        return MAPI_E_FAILURE_SIMPLE;
    if (!tt::com_clear(lppRecip))
        return MAPI_E_FAILURE_SIMPLE;
    LPVOID base = nullptr;
    if (mapi_alloc_buffer(sizeof(MapiRecipDescA), &base) != S_OK)
        return MAPI_E_INSUFFICIENT_MEMORY;
    MapiRecipDescA *r = (MapiRecipDescA *)base;
    r->ulRecipClass = 1; /* MAPI_TO */
    size_t len = name.size() + 1;
    LPVOID name_buf = nullptr, addr_buf = nullptr;
    if (mapi_alloc_more((ULONG)len, base, &name_buf) != S_OK ||
        mapi_alloc_more((ULONG)(len + 5), base, &addr_buf) != S_OK) {
        mapi_free_buffer(base);
        return MAPI_E_INSUFFICIENT_MEMORY;
    }
    memcpy(name_buf, name.c_str(), len);
    snprintf((char *)addr_buf, len + 5, "SMTP:%s", name.c_str());
    r->lpszName = (LPSTR)name_buf;
    r->lpszAddress = (LPSTR)addr_buf;
    if (!mapi_poke_ptr(lppRecip, r)) {
        mapi_free_buffer(base);
        return MAPI_E_FAILURE_SIMPLE;
    }
    return MAPI_SUCCESS_SUCCESS;
}

static WINAPI ULONG tt_MAPIAddress(ULONG_PTR lhSession, ULONG_PTR ulUIParam, LPSTR lpszCaption, ULONG nEditFields,
                                   LPSTR lpszLabels, ULONG nRecips, MapiRecipDescA *lpRecips, ULONG flFlags,
                                   ULONG ulReserved, ULONG *lpnNewRecips, MapiRecipDescA **lppNewRecips)
{
    (void)ulUIParam; (void)lpszCaption; (void)nEditFields; (void)lpszLabels; (void)flFlags;
    if (ulReserved != 0) return MAPI_E_FAILURE_SIMPLE;
    size_t rbytes = 0;
    if (nRecips && (!lpRecips || !checked_mul_sz(nRecips, sizeof(MapiRecipDescA), &rbytes) || !tt_mem_readable(lpRecips, rbytes)))
        return MAPI_E_FAILURE_SIMPLE;
    if (lhSession) {
        pthread_mutex_lock(&g_mapi_mu);
        bool ok = g_sessions.count(lhSession) != 0;
        pthread_mutex_unlock(&g_mapi_mu);
        if (!ok) return MAPI_E_INVALID_SESSION;
    }
    if (lpnNewRecips) (void)mapi_poke_u32(lpnNewRecips, (ULONG)0);
    if (lppNewRecips) (void)tt::com_clear(lppNewRecips);
    return MAPI_E_NOT_SUPPORTED_S;
}

static WINAPI ULONG tt_MAPIDetails(ULONG_PTR lhSession, ULONG_PTR ulUIParam, MapiRecipDescA *lpRecip, ULONG flFlags, ULONG ulReserved)
{
    (void)ulUIParam; (void)flFlags;
    if (ulReserved != 0 || !lpRecip || !tt_mem_readable(lpRecip, sizeof(MapiRecipDescA)))
        return MAPI_E_FAILURE_SIMPLE;
    if (lhSession) {
        pthread_mutex_lock(&g_mapi_mu);
        bool ok = g_sessions.count(lhSession) != 0;
        pthread_mutex_unlock(&g_mapi_mu);
        if (!ok) return MAPI_E_INVALID_SESSION;
    }
    return MAPI_E_NOT_SUPPORTED_S;
}

static WINAPI ULONG tt_cmc_query_configuration(ULONG_PTR session, ULONG item, LPVOID reference, LPVOID extensions)
{
    (void)session; (void)extensions;
    if (!reference) return CMC_E_INVALID_PARAM_CODE;
    switch (item) {
    case 1: /* CMC_CONFIG_CHARACTER_SET */
        return tt_poke_copy(reference, "1 2 840 113556 3 2 1252", 24) ? CMC_SUCCESS_CODE : CMC_E_INVALID_PARAM_CODE;
    case 2: /* CMC_CONFIG_LINE_TERM */
        return mapi_poke_u32((ULONG *)reference, (ULONG)0) ? CMC_SUCCESS_CODE : CMC_E_INVALID_PARAM_CODE; /* CRLF */
    case 3: /* CMC_CONFIG_DEFAULT_SERVICE */
    case 4: /* CMC_CONFIG_DEFAULT_USER */
        return tt_probe_poke_u8(reference, 0) ? CMC_SUCCESS_CODE : CMC_E_INVALID_PARAM_CODE;
    case 5: /* CMC_CONFIG_REQ_PASSWORD (also legacy UI_AVAIL probe) */
        return mapi_poke_u32((ULONG *)reference, (ULONG)0) ? CMC_SUCCESS_CODE : CMC_E_INVALID_PARAM_CODE;
    case 6: /* CMC_CONFIG_REQ_SERVICE (legacy VER_IMPLEM probe) */
    case 7: /* CMC_CONFIG_REQ_USER (legacy VER_SPEC probe) */
        return mapi_poke_u32((ULONG *)reference, (ULONG)100) ? CMC_SUCCESS_CODE : CMC_E_INVALID_PARAM_CODE;
    case 8: /* CMC_CONFIG_UI_AVAIL */
    case 9: /* CMC_CONFIG_SUP_NOMKMSGREAD */
    case 10: /* CMC_CONFIG_SUP_COUNTED_STR */
        return mapi_poke_u16((USHORT *)reference, (USHORT)(item == 8 ? 0 : 1)) ? CMC_SUCCESS_CODE : CMC_E_INVALID_PARAM_CODE;
    case 11: /* CMC_CONFIG_VER_IMPLEM */
    case 12: /* CMC_CONFIG_VER_SPEC */
        return mapi_poke_u16((USHORT *)reference, (USHORT)100) ? CMC_SUCCESS_CODE : CMC_E_INVALID_PARAM_CODE;
    default:
        return CMC_E_NOT_SUPPORTED;
    }
}

static WINAPI BOOL tt_FGetComponentPath(LPCSTR szComponent, LPCSTR szQualifier, LPSTR szDllPath, DWORD cchBufferSize, BOOL fInstall)
{
    (void)szQualifier; (void)fInstall;
    if (!szComponent || !szDllPath || cchBufferSize == 0) return FALSE;
    if (!tt_mem_writable(szDllPath, cchBufferSize)) return FALSE;
    (void)tt_probe_poke_u8(szDllPath, 0);
    return FALSE;
}

static WINAPI HRESULT tt_mapi_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    (void)rclsid; (void)riid;
    if (ppv) (void)tt::com_clear(ppv);
    return (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
}

static WINAPI HRESULT tt_mapi_DllCanUnloadNow(void) { return S_FALSE; }

/* ==================================================================
 * 6. Extended MAPI32 / MAPISTUB Surface (95 additional exports)
 * ================================================================== */
namespace tt_mapi {

/* ---- Restriction / SortOrder / Notification structures ---- */
struct SRestriction;
struct SAndRestriction { ULONG cRes; SRestriction *lpRes; };
struct SBitMaskRestriction { ULONG relBMR; ULONG ulPropTag; ULONG ulMask; };
struct SCommentRestriction { ULONG cValues; SRestriction *lpRes; SPropValue *lpProp; };
struct SComparePropsRestriction { ULONG relop; ULONG ulPropTag1; ULONG ulPropTag2; };
struct SContentRestriction { ULONG ulFuzzyLevel; ULONG ulPropTag; SPropValue *lpProp; };
struct SExistRestriction { ULONG ulReserved1; ULONG ulPropTag; ULONG ulReserved2; };
struct SNotRestriction { ULONG ulReserved; SRestriction *lpRes; };
struct SOrRestriction { ULONG cRes; SRestriction *lpRes; };
struct SPropertyRestriction { ULONG relop; ULONG ulPropTag; SPropValue *lpProp; };
struct SSizeRestriction { ULONG relop; ULONG ulPropTag; ULONG cb; };
struct SSubRestriction { ULONG ulSubObject; SRestriction *lpRes; };

static constexpr ULONG RES_AND_            = 0;
static constexpr ULONG RES_OR_             = 1;
static constexpr ULONG RES_NOT_            = 2;
static constexpr ULONG RES_CONTENT_        = 3;
static constexpr ULONG RES_PROPERTY_       = 4;
static constexpr ULONG RES_COMPAREPROPS_   = 5;
static constexpr ULONG RES_BITMASK_        = 6;
static constexpr ULONG RES_SIZE_           = 7;
static constexpr ULONG RES_EXIST_          = 8;
static constexpr ULONG RES_SUBRESTRICTION_ = 9;
static constexpr ULONG RES_COMMENT_        = 10;

struct SRestriction {
    ULONG rt;
    union {
        SAndRestriction resAnd;
        SBitMaskRestriction resBitMask;
        SCommentRestriction resComment;
        SComparePropsRestriction resCompareProps;
        SContentRestriction resContent;
        SExistRestriction resExist;
        SNotRestriction resNot;
        SOrRestriction resOr;
        SPropertyRestriction resProperty;
        SSizeRestriction resSize;
        SSubRestriction resSub;
    } res;
};

struct SSortOrder {
    ULONG ulPropTag;
    ULONG ulOrder;
};

struct SSortOrderSet {
    ULONG cSorts;
    ULONG cCategories;
    ULONG cExpanded;
    SSortOrder aSort[1];
};

struct MAPIERROR_ {
    ULONG ulVersion;
    LPSTR lpszError;
    LPSTR lpszComponent;
    ULONG ulLowLevelError;
    ULONG ulContext;
};

struct ERROR_NOTIFICATION_ {
    ULONG cbEntryID;
    BYTE *lpEntryID;
    SCODE scode;
    ULONG ulFlags;
    MAPIERROR_ *lpMAPIError;
};

struct NEWMAIL_NOTIFICATION_ {
    ULONG cbEntryID;
    BYTE *lpEntryID;
    ULONG cbParentID;
    BYTE *lpParentID;
    ULONG ulFlags;
    LPSTR lpszMessageClass;
    ULONG ulMessageFlags;
};

struct OBJECT_NOTIFICATION_ {
    ULONG cbEntryID;
    BYTE *lpEntryID;
    ULONG ulObjType;
    ULONG cbParentID;
    BYTE *lpParentID;
    ULONG cbOldID;
    BYTE *lpOldID;
    ULONG cbOldParentID;
    BYTE *lpOldParentID;
    SPropTagArray *lpPropTagArray;
};

struct TABLE_NOTIFICATION_ {
    ULONG ulTableEvent;
    HRESULT hResult;
    SPropValue propIndex;
    SPropValue propPrior;
    SRow row;
    ULONG ulPad;
};

struct EXTENDED_NOTIFICATION_ {
    ULONG ulEvent;
    ULONG cb;
    BYTE *pbEventParameters;
};

struct STATUS_OBJECT_NOTIFICATION_ {
    ULONG cbEntryID;
    BYTE *lpEntryID;
    ULONG cValues;
    SPropValue *lpPropVals;
};

struct NOTIFICATION_ {
    ULONG ulEventType;
    ULONG ulAlignPad;
    union {
        ERROR_NOTIFICATION_ err;
        NEWMAIL_NOTIFICATION_ newmail;
        OBJECT_NOTIFICATION_ obj;
        TABLE_NOTIFICATION_ tab;
        EXTENDED_NOTIFICATION_ ext;
        STATUS_OBJECT_NOTIFICATION_ statobj;
    } info;
};
static_assert(offsetof(NOTIFICATION_, info) == 8, "NOTIFICATION alignment");

static constexpr ULONG fnevCriticalError_        = 0x00000001u;
static constexpr ULONG fnevNewMail_              = 0x00000002u;
static constexpr ULONG fnevObjectCreated_        = 0x00000004u;
static constexpr ULONG fnevObjectDeleted_        = 0x00000008u;
static constexpr ULONG fnevObjectModified_       = 0x00000010u;
static constexpr ULONG fnevObjectMoved_          = 0x00000020u;
static constexpr ULONG fnevObjectCopied_         = 0x00000040u;
static constexpr ULONG fnevSearchComplete_       = 0x00000080u;
static constexpr ULONG fnevTableModified_        = 0x00000100u;
static constexpr ULONG fnevStatusObjectModified_ = 0x00000200u;
static constexpr ULONG fnevExtended_             = 0x80000000u;

typedef LONG (WINAPI *PFN_NOTIFCALLBACK)(LPVOID, ULONG, NOTIFICATION_ *);
typedef void (WINAPI *PFN_CALLERRELEASE)(ULONG, void *, void *);
typedef void (CDECL *PFN_FILTERCOLS)(SPropTagArray *);
typedef BOOL (WINAPI *PFN_IDLE)(LPVOID);
typedef void (WINAPI *PFN_MSGCALLRELEASE)(ULONG, void *);

/* ---- ITableData & IMAPITableView implementation ---- */
struct ITableData_ : tt::IUnknown {
    virtual HRESULT WINAPI HrGetView(SSortOrderSet *lpSort, PFN_CALLERRELEASE lpRel, ULONG ulData, void **lppTable) = 0;
    virtual HRESULT WINAPI HrModifyRow(SRow *lpRow) = 0;
    virtual HRESULT WINAPI HrDeleteRow(SPropValue *lpKey) = 0;
    virtual HRESULT WINAPI HrQueryRow(SPropValue *lpKey, SRow **lppRow, ULONG *lpRowNum) = 0;
    virtual HRESULT WINAPI HrEnumRow(ULONG ulRowNum, SRow **lppRow) = 0;
    virtual HRESULT WINAPI HrNotify(ULONG ulFlags, ULONG cValues, SPropValue *lpValues) = 0;
    virtual HRESULT WINAPI HrInsertRow(ULONG ulRow, SRow *lpRow) = 0;
    virtual HRESULT WINAPI HrModifyRows(ULONG ulFlags, SRowSet *lpRows) = 0;
    virtual HRESULT WINAPI HrDeleteRows(ULONG ulFlags, SRowSet *lpRows, ULONG *lpCount) = 0;
};

struct MapiTableDataImpl;

struct MapiTableViewImpl final : IMAPITable_ {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    MapiTableDataImpl *owner_;
    PFN_CALLERRELEASE rel_cb_;
    ULONG rel_data_;
    std::vector<ULONG> cols_;
    ULONG pos_ = 0;
    std::map<ULONG, ULONG> bookmarks_;
    ULONG next_bm_ = 3;
    std::map<ULONG_PTR, tt::ComBox<IMAPIAdviseSink_>> sinks_;
    ULONG_PTR next_cxn_ = 1;

    MapiTableViewImpl(MapiTableDataImpl *owner, std::vector<ULONG> &&cols, PFN_CALLERRELEASE cb, ULONG data);
    ~MapiTableViewImpl();
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(riid);
        GUID g{};
        if (!p || !tt_probe_peek_copy(&g, p, sizeof g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IMAPITable_)
            return tt::com_publish(ppv, static_cast<IMAPITable_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = ref_.fetch_sub(1) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return r;
    }
    HRESULT WINAPI GetLastError(HRESULT hRes, ULONG, void **lppErr) override {
        if (!tt::com_clear(lppErr)) return MAPI_E_INVALID_PARAMETER;
        if (FAILED(hRes)) {
            LPVOID buf = nullptr;
            if (mapi_alloc_buffer(sizeof(MAPIERROR_), &buf) != S_OK) return MAPI_E_NOT_ENOUGH_MEMORY;
            MAPIERROR_ *me = (MAPIERROR_ *)buf;
            me->ulVersion = 0;
            me->ulLowLevelError = (ULONG)hRes;
            if (!mapi_poke_ptr(lppErr, static_cast<void *>(me))) {
                mapi_free_buffer(buf);
                return MAPI_E_INVALID_PARAMETER;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI Advise(ULONG, void *lpSink, ULONG_PTR *lpCxn) override {
        if (!mapi_poke_uptr(lpCxn, (ULONG_PTR)0)) return MAPI_E_INVALID_PARAMETER;
        if (!tt_probe_com_iface(lpSink, 4, true)) return MAPI_E_INVALID_PARAMETER;
        tt::SelfPin<MapiTableViewImpl> self_pin(this);
        auto box = tt::ComBox<IMAPIAdviseSink_>::retain((IMAPIAdviseSink_ *)lpSink);
        if (!box) return MAPI_E_INVALID_PARAMETER;
        pthread_mutex_lock(&mu_);
        if (!tt::try_alloc_probe(sizeof(decltype(sinks_)::value_type) + 64u)) {
            pthread_mutex_unlock(&mu_);
            box.reset();
            return MAPI_E_NOT_ENOUGH_MEMORY;
        }
        ULONG_PTR id = next_cxn_++;
        sinks_.emplace(id, std::move(box));
        pthread_mutex_unlock(&mu_);
        if (!mapi_poke(lpCxn, id)) {
            tt::ComBox<IMAPIAdviseSink_> drop;
            pthread_mutex_lock(&mu_);
            auto it = sinks_.find(id);
            if (it != sinks_.end()) { drop = std::move(it->second); sinks_.erase(it); }
            pthread_mutex_unlock(&mu_);
            drop.reset();
            return MAPI_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
    HRESULT WINAPI Unadvise(ULONG_PTR cxn) override {
        tt::ComBox<IMAPIAdviseSink_> drop;
        pthread_mutex_lock(&mu_);
        auto it = sinks_.find(cxn);
        if (it != sinks_.end()) { drop = std::move(it->second); sinks_.erase(it); }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetStatus(ULONG *lpStatus, ULONG *lpType) override {
        if (lpStatus && !tt_mem_writable(lpStatus, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
        if (lpType && !tt_mem_writable(lpType, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
        if (lpStatus && !mapi_poke_u32(lpStatus, (ULONG)0)) return MAPI_E_INVALID_PARAMETER;
        if (lpType && !mapi_poke_u32(lpType, (ULONG)2)) return MAPI_E_INVALID_PARAMETER;
        return S_OK;
    }
    HRESULT WINAPI SetColumns(SPropTagArray *lpProps, ULONG) override {
        if (!lpProps || !tt_mem_readable(lpProps, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
        ULONG c = lpProps->cValues;
        size_t bytes = 0;
        if (!checked_mul_sz(c, sizeof(ULONG), &bytes) || (bytes && !tt_mem_readable(lpProps->aulPropTag, bytes)))
            return MAPI_E_INVALID_PARAMETER;
        if (bytes && !tt::try_alloc_probe(bytes)) return MAPI_E_NOT_ENOUGH_MEMORY;
        std::vector<ULONG> nc;
        if (c) {
            nc.reserve(c);
            nc.resize(c);
            if (!tt_probe_peek_copy(nc.data(), lpProps->aulPropTag, bytes)) return MAPI_E_INVALID_PARAMETER;
        }
        pthread_mutex_lock(&mu_);
        cols_ = std::move(nc);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI QueryColumns(ULONG, SPropTagArray **lppCols) override {
        if (!tt::com_clear(lppCols)) return MAPI_E_INVALID_PARAMETER;
        pthread_mutex_lock(&mu_);
        size_t sbytes = cols_.size() * sizeof(ULONG);
        if (sbytes && !tt::try_alloc_probe(sbytes)) {
            pthread_mutex_unlock(&mu_);
            return MAPI_E_NOT_ENOUGH_MEMORY;
        }
        std::vector<ULONG> snap;
        snap.reserve(cols_.size());
        snap.assign(cols_.begin(), cols_.end());
        pthread_mutex_unlock(&mu_);
        size_t elem_bytes = 0, total_cb = 0;
        if (!checked_mul_sz(snap.size(), sizeof(ULONG), &elem_bytes) ||
            __builtin_add_overflow(offsetof(SPropTagArray, aulPropTag), elem_bytes, &total_cb) ||
            total_cb > UINT32_MAX)
            return MAPI_E_NOT_ENOUGH_MEMORY;
        ULONG cb = (ULONG)total_cb;
        LPVOID buf = nullptr;
        SCODE sc = mapi_alloc_buffer(cb < sizeof(SPropTagArray) ? sizeof(SPropTagArray) : cb, &buf);
        if (sc != S_OK) return sc;
        SPropTagArray *arr = (SPropTagArray *)buf;
        arr->cValues = (ULONG)snap.size();
        for (size_t i = 0; i < snap.size(); i++) arr->aulPropTag[i] = snap[i];
        if (!mapi_poke_ptr(lppCols, arr)) {
            mapi_free_buffer(buf);
            return MAPI_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetRowCount(ULONG, ULONG *lpCount) override;
    HRESULT WINAPI SeekRow(ULONG bkOrigin, LONG lRowCount, LONG *lplRowsSought) override;
    HRESULT WINAPI SeekRowApprox(ULONG ulNum, ULONG ulDenom) override;
    HRESULT WINAPI QueryPosition(ULONG *lpRow, ULONG *lpNum, ULONG *lpDenom) override;
    HRESULT WINAPI FindRow(void *, ULONG, ULONG) override { return MAPI_E_NOT_FOUND; }
    HRESULT WINAPI Restrict(void *, ULONG) override { return S_OK; }
    HRESULT WINAPI CreateBookmark(ULONG *lpbk) override {
        if (!lpbk || !tt_mem_writable(lpbk, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
        pthread_mutex_lock(&mu_);
        if (!tt::try_alloc_probe(sizeof(decltype(bookmarks_)::value_type) + 64u)) {
            pthread_mutex_unlock(&mu_);
            return MAPI_E_NOT_ENOUGH_MEMORY;
        }
        ULONG bm = next_bm_++;
        bookmarks_[bm] = pos_;
        pthread_mutex_unlock(&mu_);
        if (!mapi_poke_u32(lpbk, bm)) {
            pthread_mutex_lock(&mu_);
            bookmarks_.erase(bm);
            pthread_mutex_unlock(&mu_);
            return MAPI_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
    HRESULT WINAPI FreeBookmark(ULONG bm) override {
        pthread_mutex_lock(&mu_);
        bookmarks_.erase(bm);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SortTable(void *, ULONG) override { return S_OK; }
    HRESULT WINAPI QuerySortOrder(void **lppSort) override {
        if (!tt::com_clear(lppSort)) return MAPI_E_INVALID_PARAMETER;
        LPVOID buf = nullptr;
        SCODE sc = mapi_alloc_buffer(sizeof(SSortOrderSet), &buf);
        if (sc != S_OK) return sc;
        if (!mapi_poke_ptr(lppSort, buf)) {
            mapi_free_buffer(buf);
            return MAPI_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
    HRESULT WINAPI QueryRows(LONG lRowCount, ULONG ulFlags, SRowSet **lppRows) override;
    HRESULT WINAPI Abort() override { return S_OK; }
    HRESULT WINAPI ExpandRow(ULONG, BYTE *, ULONG, ULONG, SRowSet **lppRows, ULONG *lpMore) override {
        if (lppRows) (void)tt::com_clear(lppRows);
        if (lpMore) (void)mapi_poke_u32(lpMore, (ULONG)0);
        return MAPI_E_NO_SUPPORT;
    }
    HRESULT WINAPI CollapseRow(ULONG, BYTE *, ULONG, ULONG *lpRows) override {
        if (lpRows) (void)mapi_poke_u32(lpRows, (ULONG)0);
        return MAPI_E_NO_SUPPORT;
    }
    HRESULT WINAPI WaitForCompletion(ULONG, ULONG, ULONG *lpState) override {
        if (lpState) (void)mapi_poke_u32(lpState, (ULONG)0);
        return S_OK;
    }
    HRESULT WINAPI GetCollapseState(ULONG, ULONG, BYTE *, ULONG *lpLen, BYTE **lppState) override {
        if (lpLen) (void)mapi_poke_u32(lpLen, (ULONG)0);
        if (lppState) (void)tt::com_clear(lppState);
        return MAPI_E_NO_SUPPORT;
    }
    HRESULT WINAPI SetCollapseState(ULONG, ULONG, BYTE *, ULONG *lpbk) override {
        if (lpbk) (void)mapi_poke_u32(lpbk, (ULONG)0);
        return MAPI_E_NO_SUPPORT;
    }
};

struct MapiTableDataImpl final : ITableData_ {
    struct StoredRow {
        ULONG cValues = 0;
        SPropValue *props = nullptr; /* allocated with mapi_alloc_buffer */
    };
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    ULONG index_col_;
    std::vector<ULONG> default_cols_;
    std::vector<StoredRow> rows_;

    MapiTableDataImpl(ULONG index_col, std::vector<ULONG> &&cols)
        : index_col_(index_col), default_cols_(std::move(cols)) {}
    ~MapiTableDataImpl() {
        for (auto &r : rows_) if (r.props) mapi_free_buffer(r.props);
        pthread_mutex_destroy(&mu_);
    }

    static bool dup_row_to_mapi(const SRow *src, StoredRow &out) {
        if (!src || !tt_mem_readable(src, sizeof(SRow))) return false;
        ULONG c = src->cValues;
        if (c == 0) { out.cValues = 0; out.props = nullptr; return true; }
        ULONG cb = 0;
        const SPropValue *props = src->lpProps;
        if (count_props_impl((INT)c, props, &cb) != S_OK) return false;
        LPVOID buf = nullptr;
        if (mapi_alloc_buffer(cb ? cb : 8, &buf) != S_OK) return false;
        if (copy_props_impl((INT)c, props, buf, &cb, cb) != S_OK) {
            mapi_free_buffer(buf);
            return false;
        }
        out.cValues = c;
        out.props = (SPropValue *)buf;
        return true;
    }

    static const SPropValue *find_in_row(const StoredRow &r, ULONG tag) {
        bool any = (PROP_TYPE(tag) == PT_UNSPECIFIED);
        for (ULONG i = 0; i < r.cValues; i++) {
            if (any ? (PROP_ID(r.props[i].ulPropTag) == PROP_ID(tag)) : (r.props[i].ulPropTag == tag))
                return &r.props[i];
        }
        return nullptr;
    }

    int find_row_by_key_locked(const SPropValue *key) const {
        if (!key) return -1;
        for (size_t i = 0; i < rows_.size(); i++) {
            const SPropValue *p = find_in_row(rows_[i], index_col_);
            if (p && compare_props_impl(p, key) == 0) return (int)i;
        }
        return -1;
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(riid);
        GUID g{};
        if (!p || !tt_probe_peek_copy(&g, p, sizeof g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_ITableData_)
            return tt::com_publish(ppv, static_cast<ITableData_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = ref_.fetch_sub(1) - 1;
        if (r == 0) TT_COM_DELETE_THIS();
        return r;
    }
    HRESULT WINAPI HrGetView(SSortOrderSet *, PFN_CALLERRELEASE lpRel, ULONG ulData, void **lppTable) override {
        if (!tt::com_clear(lppTable)) return MAPI_E_INVALID_PARAMETER;
        std::vector<ULONG> cols;
        pthread_mutex_lock(&mu_);
        if (!default_cols_.empty()) {
            size_t cbytes = 0;
            if (!checked_mul_sz(default_cols_.size(), sizeof(ULONG), &cbytes) || !tt::try_alloc_probe(cbytes)) {
                pthread_mutex_unlock(&mu_);
                return MAPI_E_NOT_ENOUGH_MEMORY;
            }
            cols.reserve(default_cols_.size());
            cols.assign(default_cols_.begin(), default_cols_.end());
        }
        pthread_mutex_unlock(&mu_);
        MapiTableViewImpl *v = new (std::nothrow) MapiTableViewImpl(this, std::move(cols), lpRel, ulData);
        if (!v) return MAPI_E_NOT_ENOUGH_MEMORY;
        if (!mapi_poke_ptr(lppTable, static_cast<void *>(static_cast<IMAPITable_ *>(v)))) {
            v->Release();
            return MAPI_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
    HRESULT WINAPI HrModifyRow(SRow *lpRow) override {
        StoredRow nr;
        if (!dup_row_to_mapi(lpRow, nr)) return MAPI_E_INVALID_PARAMETER;
        const SPropValue *key = find_in_row(nr, index_col_);
        pthread_mutex_lock(&mu_);
        int idx = key ? find_row_by_key_locked(key) : -1;
        SPropValue *old_props = nullptr;
        if (idx >= 0) {
            old_props = rows_[(size_t)idx].props;
            rows_[(size_t)idx] = nr;
        } else {
            if (!tt::try_vec_grow(rows_, rows_.size() + 1u)) {
                pthread_mutex_unlock(&mu_);
                if (nr.props) mapi_free_buffer(nr.props);
                return MAPI_E_NOT_ENOUGH_MEMORY;
            }
            rows_.push_back(nr);
        }
        pthread_mutex_unlock(&mu_);
        if (old_props) mapi_free_buffer(old_props);
        return S_OK;
    }
    static bool snapshot_key(const SPropValue *lpKey, std::vector<BYTE> &buf) {
        if (prop_bad_one(lpKey)) return false;
        ULONG cb = 0;
        if (count_props_impl(1, lpKey, &cb) != S_OK) return false;
        buf.resize(cb ? cb : sizeof(SPropValue));
        return copy_props_impl(1, lpKey, buf.data(), &cb, buf.size()) == S_OK;
    }

    static bool alloc_linked_row(const StoredRow &src, SRow **lppRow) {
        LPVOID rbuf = nullptr;
        if (mapi_alloc_buffer(sizeof(SRow), &rbuf) != S_OK) return false;
        SRow *r = (SRow *)rbuf;
        r->ulAdrEntryPad = 0;
        r->cValues = src.cValues;
        r->lpProps = nullptr;
        if (src.cValues > 0) {
            ULONG cb = 0;
            if (count_props_impl((INT)src.cValues, src.props, &cb) != S_OK) {
                mapi_free_buffer(rbuf);
                return false;
            }
            LPVOID pbuf = nullptr;
            if (mapi_alloc_more(cb ? cb : 8, rbuf, &pbuf) != S_OK ||
                copy_props_impl((INT)src.cValues, src.props, pbuf, &cb, cb) != S_OK) {
                mapi_free_buffer(rbuf);
                return false;
            }
            r->lpProps = (SPropValue *)pbuf;
        }
        *lppRow = r;
        return true;
    }

    HRESULT WINAPI HrDeleteRow(SPropValue *lpKey) override {
        std::vector<BYTE> kbuf;
        if (!snapshot_key(lpKey, kbuf)) return MAPI_E_INVALID_PARAMETER;
        const SPropValue *key = (const SPropValue *)kbuf.data();
        SPropValue *old_props = nullptr;
        pthread_mutex_lock(&mu_);
        int idx = find_row_by_key_locked(key);
        if (idx >= 0) {
            old_props = rows_[(size_t)idx].props;
            rows_.erase(rows_.begin() + idx);
        }
        pthread_mutex_unlock(&mu_);
        if (old_props) mapi_free_buffer(old_props);
        return idx >= 0 ? S_OK : MAPI_E_NOT_FOUND;
    }
    HRESULT WINAPI HrQueryRow(SPropValue *lpKey, SRow **lppRow, ULONG *lpRowNum) override {
        if (lppRow && !tt_mem_writable(lppRow, sizeof(void *))) return MAPI_E_INVALID_PARAMETER;
        if (lpRowNum && !tt_mem_writable(lpRowNum, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
        if (lppRow && !tt::com_clear(lppRow)) return MAPI_E_INVALID_PARAMETER;
        std::vector<BYTE> kbuf;
        if (!snapshot_key(lpKey, kbuf)) return MAPI_E_INVALID_PARAMETER;
        const SPropValue *key = (const SPropValue *)kbuf.data();
        StoredRow snap;
        int idx = -1;
        pthread_mutex_lock(&mu_);
        idx = find_row_by_key_locked(key);
        if (idx >= 0) {
            SRow tmp{ 0, rows_[(size_t)idx].cValues, rows_[(size_t)idx].props };
            if (!dup_row_to_mapi(&tmp, snap)) { pthread_mutex_unlock(&mu_); return MAPI_E_NOT_ENOUGH_MEMORY; }
        }
        pthread_mutex_unlock(&mu_);
        if (idx < 0) return MAPI_E_NOT_FOUND;
        SRow *out_row = nullptr;
        if (lppRow) {
            bool ok = alloc_linked_row(snap, &out_row);
            if (snap.props) mapi_free_buffer(snap.props);
            if (!ok) return MAPI_E_NOT_ENOUGH_MEMORY;
            if (!mapi_poke_ptr(lppRow, out_row)) {
                mapi_free_buffer(out_row);
                return MAPI_E_INVALID_PARAMETER;
            }
        } else if (snap.props) {
            mapi_free_buffer(snap.props);
        }
        if (lpRowNum && !mapi_poke_u32(lpRowNum, (ULONG)idx)) {
            if (out_row) { (void)tt::com_clear(lppRow); mapi_free_buffer(out_row); }
            return MAPI_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
    HRESULT WINAPI HrEnumRow(ULONG ulRowNum, SRow **lppRow) override {
        if (!tt::com_clear(lppRow)) return MAPI_E_INVALID_PARAMETER;
        StoredRow snap;
        bool found = false;
        pthread_mutex_lock(&mu_);
        if (ulRowNum < rows_.size()) {
            SRow tmp{ 0, rows_[ulRowNum].cValues, rows_[ulRowNum].props };
            found = dup_row_to_mapi(&tmp, snap);
        }
        pthread_mutex_unlock(&mu_);
        if (!found) return S_OK; /* MAPI HrEnumRow sets *lppRow=NULL & returns S_OK past end */
        SRow *out_row = nullptr;
        bool ok = alloc_linked_row(snap, &out_row);
        if (snap.props) mapi_free_buffer(snap.props);
        if (!ok) return MAPI_E_NOT_ENOUGH_MEMORY;
        if (!mapi_poke_ptr(lppRow, out_row)) {
            mapi_free_buffer(out_row);
            return MAPI_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
    HRESULT WINAPI HrNotify(ULONG, ULONG, SPropValue *) override { return S_OK; }
    HRESULT WINAPI HrInsertRow(ULONG ulRow, SRow *lpRow) override {
        StoredRow nr;
        if (!dup_row_to_mapi(lpRow, nr)) return MAPI_E_INVALID_PARAMETER;
        pthread_mutex_lock(&mu_);
        if (!tt::try_vec_grow(rows_, rows_.size() + 1u)) {
            pthread_mutex_unlock(&mu_);
            if (nr.props) mapi_free_buffer(nr.props);
            return MAPI_E_NOT_ENOUGH_MEMORY;
        }
        if (ulRow >= rows_.size()) rows_.push_back(nr);
        else rows_.insert(rows_.begin() + (ptrdiff_t)ulRow, nr);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI HrModifyRows(ULONG, SRowSet *lpRows) override {
        if (!lpRows || !tt_mem_readable(lpRows, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
        ULONG c = lpRows->cRows;
        size_t bytes = 0;
        if (!checked_mul_sz(c, sizeof(SRow), &bytes) || (bytes && !tt_mem_readable(lpRows->aRow, bytes)))
            return MAPI_E_INVALID_PARAMETER;
        for (ULONG i = 0; i < c; i++) {
            HRESULT hr = HrModifyRow(&lpRows->aRow[i]);
            if (FAILED(hr)) return hr;
        }
        return S_OK;
    }
    HRESULT WINAPI HrDeleteRows(ULONG ulFlags, SRowSet *lpRows, ULONG *lpCount) override {
        if (lpCount && !tt_mem_writable(lpCount, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
        ULONG deleted = 0;
        if (ulFlags & 1u) { /* TAD_ALL_ROWS */
            std::vector<StoredRow> old;
            pthread_mutex_lock(&mu_);
            old.swap(rows_);
            pthread_mutex_unlock(&mu_);
            deleted = (ULONG)old.size();
            for (auto &r : old) if (r.props) mapi_free_buffer(r.props);
        } else {
            if (!lpRows || !tt_mem_readable(lpRows, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
            ULONG c = lpRows->cRows;
            size_t bytes = 0;
            if (!checked_mul_sz(c, sizeof(SRow), &bytes) || (bytes && !tt_mem_readable(lpRows->aRow, bytes)))
                return MAPI_E_INVALID_PARAMETER;
            for (ULONG i = 0; i < c; i++) {
                if (lpRows->aRow[i].cValues > 0 && lpRows->aRow[i].lpProps &&
                    HrDeleteRow(&lpRows->aRow[i].lpProps[0]) == S_OK)
                    deleted++;
            }
        }
        if (lpCount && !mapi_poke_u32(lpCount, deleted)) return MAPI_E_INVALID_PARAMETER;
        return S_OK;
    }
};

MapiTableViewImpl::MapiTableViewImpl(MapiTableDataImpl *owner, std::vector<ULONG> &&cols, PFN_CALLERRELEASE cb, ULONG data)
    : owner_(owner), rel_cb_(cb), rel_data_(data), cols_(std::move(cols)) { if (owner_) owner_->AddRef(); }
MapiTableViewImpl::~MapiTableViewImpl() {
    pthread_mutex_destroy(&mu_);
}
[[gnu::noinline, gnu::cold]] void MapiTableViewImpl::destroy(void *p) {
    auto *self = static_cast<MapiTableViewImpl *>(p);
    if (!self || tt_unwind_ending) return;
    if (self->rel_cb_ || !self->sinks_.empty() || self->owner_) {
        tt::UnwindUndo retry(self, destroy);
        if (PFN_CALLERRELEASE cb = self->rel_cb_) {
            self->rel_cb_ = nullptr;
            ULONG data = self->rel_data_;
            MapiTableDataImpl *ow = self->owner_;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (tt_code_callable((const void *)cb)) {
                self->ref_.store(1, std::memory_order_release); /* pin across guest callback */
                tt::AppCall app;
                cb(data, ow, static_cast<IMAPITable_ *>(self));
            }
        }
        while (!self->sinks_.empty()) {
            auto it = self->sinks_.begin();
            auto *n = it->second.detach();
            self->sinks_.erase(it);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (n) n->release();
        }
        if (MapiTableDataImpl *ow = self->owner_) {
            self->owner_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            ow->Release();
        }
        retry.end();
    }
    delete self;
}
HRESULT WINAPI MapiTableViewImpl::GetRowCount(ULONG, ULONG *lpCount) {
    if (!lpCount || !tt_mem_writable(lpCount, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
    pthread_mutex_lock(&owner_->mu_);
    ULONG n = (ULONG)owner_->rows_.size();
    pthread_mutex_unlock(&owner_->mu_);
    return mapi_poke_u32(lpCount, n) ? S_OK : MAPI_E_INVALID_PARAMETER;
}
HRESULT WINAPI MapiTableViewImpl::SeekRow(ULONG bkOrigin, LONG lRowCount, LONG *lplRowsSought) {
    if (lplRowsSought && !tt_mem_writable(lplRowsSought, sizeof(LONG))) return MAPI_E_INVALID_PARAMETER;
    pthread_mutex_lock(&owner_->mu_);
    LONG total = (LONG)owner_->rows_.size();
    pthread_mutex_unlock(&owner_->mu_);
    pthread_mutex_lock(&mu_);
    LONG base = 0;
    if (bkOrigin == 0) base = 0; /* BOOKMARK_BEGINNING */
    else if (bkOrigin == 1) base = (LONG)pos_; /* BOOKMARK_CURRENT */
    else if (bkOrigin == 2) base = total; /* BOOKMARK_END */
    else {
        auto it = bookmarks_.find(bkOrigin);
        if (it == bookmarks_.end()) { pthread_mutex_unlock(&mu_); return MAPI_E_INVALID_PARAMETER; }
        base = (LONG)it->second;
    }
    int64_t target = (int64_t)base + (int64_t)lRowCount;
    if (target < 0) target = 0;
    if (target > (int64_t)total) target = (int64_t)total;
    LONG moved = (LONG)(target - (int64_t)base);
    pos_ = (ULONG)target;
    pthread_mutex_unlock(&mu_);
    if (lplRowsSought && !mapi_poke_u32(lplRowsSought, moved)) return MAPI_E_INVALID_PARAMETER;
    return S_OK;
}
HRESULT WINAPI MapiTableViewImpl::SeekRowApprox(ULONG ulNum, ULONG ulDenom) {
    if (ulDenom == 0) return MAPI_E_INVALID_PARAMETER;
    pthread_mutex_lock(&owner_->mu_);
    ULONG total = (ULONG)owner_->rows_.size();
    pthread_mutex_unlock(&owner_->mu_);
    ULONG target = ulNum >= ulDenom ? total : (ULONG)(((uint64_t)total * ulNum) / ulDenom);
    pthread_mutex_lock(&mu_);
    pos_ = target;
    pthread_mutex_unlock(&mu_);
    return S_OK;
}
HRESULT WINAPI MapiTableViewImpl::QueryPosition(ULONG *lpRow, ULONG *lpNum, ULONG *lpDenom) {
    if (lpRow && !tt_mem_writable(lpRow, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
    if (lpNum && !tt_mem_writable(lpNum, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
    if (lpDenom && !tt_mem_writable(lpDenom, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
    pthread_mutex_lock(&owner_->mu_);
    ULONG total = (ULONG)owner_->rows_.size();
    pthread_mutex_unlock(&owner_->mu_);
    pthread_mutex_lock(&mu_);
    ULONG cur = pos_ > total ? total : pos_;
    pthread_mutex_unlock(&mu_);
    if (lpRow && !mapi_poke_u32(lpRow, cur)) return MAPI_E_INVALID_PARAMETER;
    if (lpNum && !mapi_poke_u32(lpNum, cur)) return MAPI_E_INVALID_PARAMETER;
    if (lpDenom && !mapi_poke_u32(lpDenom, total)) return MAPI_E_INVALID_PARAMETER;
    return S_OK;
}
HRESULT WINAPI MapiTableViewImpl::QueryRows(LONG lRowCount, ULONG ulFlags, SRowSet **lppRows) {
    if (!tt::com_clear(lppRows)) return MAPI_E_INVALID_PARAMETER;
    bool advance = (ulFlags & 1u) == 0; /* TBL_NOADVANCE */
    pthread_mutex_lock(&mu_);
    ULONG cur = pos_;
    std::vector<ULONG> cols;
    if (!tt::try_vec_grow(cols, cols_.size())) {
        pthread_mutex_unlock(&mu_);
        return MAPI_E_NOT_ENOUGH_MEMORY;
    }
    cols.assign(cols_.begin(), cols_.end());
    pthread_mutex_unlock(&mu_);
    pthread_mutex_lock(&owner_->mu_);
    ULONG total = (ULONG)owner_->rows_.size();
    if (cur > total) cur = total;
    ULONG take = 0;
    ULONG start = cur;
    if (lRowCount > 0) {
        take = (ULONG)std::min<uint64_t>((uint64_t)lRowCount, (uint64_t)(total - cur));
    } else if (lRowCount < 0) {
        uint64_t back = (uint64_t)(-(int64_t)lRowCount);
        take = (ULONG)std::min<uint64_t>(back, (uint64_t)cur);
        start = cur - take;
    }
    std::vector<MapiTableDataImpl::StoredRow> snap;
    bool oom = !tt::try_vec_grow(snap, take);
    std::vector<SPropValue> projected;
    if (!oom && !cols.empty()) {
        if (!tt::try_vec_grow(projected, cols.size())) oom = true;
        else projected.resize(cols.size());
    }
    for (ULONG i = 0; !oom && i < take; i++) {
        const auto &r = owner_->rows_[start + i];
        MapiTableDataImpl::StoredRow nr;
        bool ok = false;
        if (!cols.empty()) {
            for (size_t c = 0; c < cols.size(); c++) {
                const SPropValue *p = MapiTableDataImpl::find_in_row(r, cols[c]);
                if (p) {
                    projected[c] = *p;
                } else {
                    projected[c].ulPropTag = CHANGE_PROP_TYPE(cols[c], PT_ERROR);
                    projected[c].dwAlignPad = 0;
                    projected[c].Value.err = MAPI_E_NOT_FOUND;
                }
            }
            SRow tmp{ 0, (ULONG)projected.size(), projected.data() };
            ok = MapiTableDataImpl::dup_row_to_mapi(&tmp, nr);
        } else {
            SRow tmp{ 0, r.cValues, r.props };
            ok = MapiTableDataImpl::dup_row_to_mapi(&tmp, nr);
        }
        if (!ok) { oom = true; break; }
        snap.push_back(nr);
    }
    pthread_mutex_unlock(&owner_->mu_);
    if (oom) {
        for (auto &s : snap) if (s.props) mapi_free_buffer(s.props);
        return MAPI_E_NOT_ENOUGH_MEMORY;
    }
    if (advance) {
        pthread_mutex_lock(&mu_);
        pos_ = lRowCount >= 0 ? (start + take) : start;
        pthread_mutex_unlock(&mu_);
    }
    size_t set_sz = offsetof(SRowSet, aRow) + (snap.size() ? snap.size() : 1) * sizeof(SRow);
    LPVOID rbuf = nullptr;
    if (mapi_alloc_buffer((ULONG)set_sz, &rbuf) != S_OK) {
        for (auto &s : snap) if (s.props) mapi_free_buffer(s.props);
        return MAPI_E_NOT_ENOUGH_MEMORY;
    }
    SRowSet *rs = (SRowSet *)rbuf;
    rs->cRows = (ULONG)snap.size();
    for (size_t i = 0; i < snap.size(); i++) {
        rs->aRow[i].ulAdrEntryPad = 0;
        rs->aRow[i].cValues = snap[i].cValues;
        rs->aRow[i].lpProps = snap[i].props;
    }
    if (!mapi_poke_ptr(lppRows, rs)) {
        tt_FreeProws(rs);
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

/* ---- Callback IMAPIAdviseSink for HrAllocAdviseSink ---- */
struct MapiCallbackAdviseSink final : IMAPIAdviseSink_ {
    std::atomic<ULONG> ref_{1};
    PFN_NOTIFCALLBACK cb_;
    LPVOID ctx_;
    MapiCallbackAdviseSink(PFN_NOTIFCALLBACK cb, LPVOID ctx) : cb_(cb), ctx_(ctx) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(riid);
        GUID g{};
        if (!p || !tt_probe_peek_copy(&g, p, sizeof g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IMAPIAdviseSink_)
            return tt::com_publish(ppv, static_cast<IMAPIAdviseSink_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = ref_.fetch_sub(1) - 1;
        if (r == 0) TT_COM_DELETE_THIS();
        return r;
    }
    ULONG WINAPI OnNotify(ULONG cNotif, void *lpNotif) override {
        if (!cb_ || !tt_code_callable((const void *)cb_)) return 0;
        tt::SelfPin<MapiCallbackAdviseSink> self_pin(this);
        ULONG ret;
        { tt::AppCall app; ret = (ULONG)cb_(ctx_, cNotif, (NOTIFICATION_ *)lpNotif); }
        return ret;
    }
};

/* ---- Idle Engine State ---- */
struct MapiIdleEntry {
    PFN_IDLE fn = nullptr;
    LPVOID pv = nullptr;
    short pri = 0;
    ULONG csec = 0;
    USHORT iro = 0;
    bool enabled = true;
};
static pthread_mutex_t g_idle_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_idle_init_count = 0;
static std::unordered_map<uintptr_t, MapiIdleEntry> g_idle_routines;
static uintptr_t g_next_ftg = 0x4001;
static LPVOID g_filter_hook = nullptr;
static std::atomic<DWORD> g_omi_flags{0};
static std::atomic<bool> g_omi_flags_valid{true};

/* ---- IMsgSession / IMsgOnIStg Attributes ---- */
struct MapiMsgSession {
    uint32_t magic = 0x4D534553u; /* 'MSES' */
};
static pthread_mutex_t g_imsg_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<MapiMsgSession *> g_imsg_sessions;
static std::unordered_map<void *, std::unordered_map<ULONG, ULONG>> g_imsg_attrs;

struct SPropAttrArray_ {
    ULONG cValues;
    ULONG aPropAttr[1];
};

/* ---- 22-slot IMessage COM interface & IMsgOnIStgImpl ---- */
struct IMessage_ : IMAPIProp_ {
    virtual HRESULT WINAPI GetAttachmentTable(ULONG ulFlags, void **lppTable) = 0;
    virtual HRESULT WINAPI OpenAttach(ULONG ulAttachmentNum, const GUID *lpInterface, ULONG ulFlags, void **lppAttach) = 0;
    virtual HRESULT WINAPI CreateAttach(const GUID *lpInterface, ULONG ulFlags, ULONG *lpulAttachmentNum, void **lppAttach) = 0;
    virtual HRESULT WINAPI DeleteAttach(ULONG ulAttachmentNum, ULONG_PTR ulUIParam, void *lpProgress, ULONG ulFlags) = 0;
    virtual HRESULT WINAPI GetRecipientTable(ULONG ulFlags, void **lppTable) = 0;
    virtual HRESULT WINAPI ModifyRecipients(ULONG ulFlags, SRowSet *lpMods) = 0;
    virtual HRESULT WINAPI SubmitMessage(ULONG ulFlags) = 0;
    virtual HRESULT WINAPI SetReadFlag(ULONG ulFlags) = 0;
};

struct IMsgOnIStgImpl final : IMessage_ {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    IPropDataImpl *props_;
    PFN_MSGCALLRELEASE rel_cb_;
    ULONG caller_data_;
    MapiTableDataImpl *att_tbl_;
    MapiTableDataImpl *recip_tbl_;
    std::map<ULONG, IPropDataImpl *> attaches_;
    ULONG next_att_ = 0;

    IMsgOnIStgImpl(PFN_ALLOCATEBUFFER a, PFN_ALLOCATEMORE m, PFN_FREEBUFFER f,
                   PFN_MSGCALLRELEASE rel_cb, ULONG caller_data)
        : props_(new (std::nothrow) IPropDataImpl(a, m, f)),
          rel_cb_(rel_cb), caller_data_(caller_data),
          att_tbl_(new (std::nothrow) MapiTableDataImpl(0x0E210003u /* PR_ATTACH_NUM */, {})),
          recip_tbl_(new (std::nothrow) MapiTableDataImpl(0x30000003u /* PR_ROWID */, {})) {}
    ~IMsgOnIStgImpl() {
        pthread_mutex_lock(&g_imsg_mu);
        g_imsg_attrs.erase(static_cast<IMessage_ *>(this));
        pthread_mutex_unlock(&g_imsg_mu);
        for (auto &kv : attaches_) if (kv.second) kv.second->Release();
        if (att_tbl_) att_tbl_->Release();
        if (recip_tbl_) recip_tbl_->Release();
        if (props_) props_->Release();
        pthread_mutex_destroy(&mu_);
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(riid);
        GUID g{};
        if (!p || !tt_probe_peek_copy(&g, p, sizeof g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IMAPIProp_ || g == IID_IMessage_)
            return tt::com_publish(ppv, static_cast<IMessage_ *>(this), this);
        return E_NOINTERFACE;
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p) {
        auto *self = static_cast<IMsgOnIStgImpl *>(p);
        if (!self || tt_unwind_ending) return;
        if (PFN_MSGCALLRELEASE cb = self->rel_cb_) {
            self->rel_cb_ = nullptr;
            ULONG cd = self->caller_data_;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (tt_code_callable((const void *)cb)) {
                self->ref_.store(1, std::memory_order_release);
                tt::UnwindUndo retry(self, destroy);
                { tt::AppCall app; cb(cd, static_cast<IMessage_ *>(self)); }
                retry.end();
            }
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = ref_.fetch_sub(1) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return r;
    }
    /* IMAPIProp delegation (slots 3..13) */
    HRESULT WINAPI GetLastError(HRESULT hr, ULONG fl, void **err) override { return props_ ? props_->GetLastError(hr, fl, err) : MAPI_E_CALL_FAILED; }
    HRESULT WINAPI SaveChanges(ULONG fl) override { return props_ ? props_->SaveChanges(fl) : S_OK; }
    HRESULT WINAPI GetProps(SPropTagArray *t, ULONG fl, ULONG *c, SPropValue **v) override { return props_ ? props_->GetProps(t, fl, c, v) : MAPI_E_CALL_FAILED; }
    HRESULT WINAPI GetPropList(ULONG fl, SPropTagArray **t) override { return props_ ? props_->GetPropList(fl, t) : MAPI_E_CALL_FAILED; }
    HRESULT WINAPI OpenProperty(ULONG tag, const GUID *iid, ULONG opts, ULONG fl, tt::IUnknown **u) override { return props_ ? props_->OpenProperty(tag, iid, opts, fl, u) : MAPI_E_CALL_FAILED; }
    HRESULT WINAPI SetProps(ULONG c, SPropValue *p, SPropProblemArray **pr) override { return props_ ? props_->SetProps(c, p, pr) : MAPI_E_CALL_FAILED; }
    HRESULT WINAPI DeleteProps(SPropTagArray *t, SPropProblemArray **pr) override { return props_ ? props_->DeleteProps(t, pr) : MAPI_E_CALL_FAILED; }
    HRESULT WINAPI CopyTo(ULONG ci, const GUID *ri, SPropTagArray *ex, ULONG_PTR ui, void *pg, const GUID *ifp, LPVOID dst, ULONG fl, SPropProblemArray **pr) override {
        return props_ ? props_->CopyTo(ci, ri, ex, ui, pg, ifp, dst, fl, pr) : MAPI_E_CALL_FAILED;
    }
    HRESULT WINAPI CopyProps(SPropTagArray *inc, ULONG_PTR ui, void *pg, const GUID *ifp, LPVOID dst, ULONG fl, SPropProblemArray **pr) override {
        return props_ ? props_->CopyProps(inc, ui, pg, ifp, dst, fl, pr) : MAPI_E_CALL_FAILED;
    }
    HRESULT WINAPI GetNamesFromIDs(SPropTagArray **t, const GUID *g, ULONG fl, ULONG *c, MAPINAMEID ***n) override {
        return props_ ? props_->GetNamesFromIDs(t, g, fl, c, n) : MAPI_E_CALL_FAILED;
    }
    HRESULT WINAPI GetIDsFromNames(ULONG c, MAPINAMEID **n, ULONG fl, SPropTagArray **t) override {
        return props_ ? props_->GetIDsFromNames(c, n, fl, t) : MAPI_E_CALL_FAILED;
    }
    /* IMessage methods (slots 14..21) */
    HRESULT WINAPI GetAttachmentTable(ULONG, void **lppTable) override {
        if (!tt::com_clear(lppTable)) return MAPI_E_INVALID_PARAMETER;
        return att_tbl_ ? att_tbl_->HrGetView(nullptr, nullptr, 0, lppTable) : MAPI_E_NOT_ENOUGH_MEMORY;
    }
    HRESULT WINAPI OpenAttach(ULONG num, const GUID *, ULONG, void **lppAttach) override {
        if (!tt::com_clear(lppAttach)) return MAPI_E_INVALID_PARAMETER;
        IPropDataImpl *att = nullptr;
        pthread_mutex_lock(&mu_);
        auto it = attaches_.find(num);
        if (it != attaches_.end()) { att = it->second; att->ref_.fetch_add(1); }
        pthread_mutex_unlock(&mu_);
        if (!att) return MAPI_E_NOT_FOUND;
        if (!mapi_poke_ptr(lppAttach, static_cast<void *>(static_cast<IMAPIProp_ *>(att)))) {
            att->Release();
            return MAPI_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
    HRESULT WINAPI CreateAttach(const GUID *, ULONG, ULONG *lpNum, void **lppAttach) override {
        if (!lppAttach || !tt_mem_writable(lppAttach, sizeof(void *))) return MAPI_E_INVALID_PARAMETER;
        if (lpNum && !tt_mem_writable(lpNum, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
        if (!tt::com_clear(lppAttach)) return MAPI_E_INVALID_PARAMETER;
        IPropDataImpl *att = new (std::nothrow) IPropDataImpl(
            props_ ? props_->alloc_ : tt_MAPIAllocateBuffer,
            props_ ? props_->alloc_more_ : mapi_alloc_more_cb,
            props_ ? props_->free_ : tt_MAPIFreeBuffer);
        if (!att) return MAPI_E_NOT_ENOUGH_MEMORY;
        pthread_mutex_lock(&mu_);
        if (!tt::try_alloc_probe(sizeof(decltype(attaches_)::value_type) + 64u)) {
            pthread_mutex_unlock(&mu_);
            att->Release();
            return MAPI_E_NOT_ENOUGH_MEMORY;
        }
        att->ref_.fetch_add(1); /* 1 ref for attaches_ map, 1 ref returned to caller */
        ULONG num = next_att_++;
        attaches_[num] = att;
        pthread_mutex_unlock(&mu_);
        if (att_tbl_) {
            SPropValue pv{}; pv.ulPropTag = 0x0E210003u; pv.Value.l = (LONG)num;
            SRow row{ 0, 1, &pv };
            att_tbl_->HrModifyRow(&row);
        }
        if (!mapi_poke_ptr(lppAttach, static_cast<void *>(static_cast<IMAPIProp_ *>(att))) ||
            (lpNum && !mapi_poke_u32(lpNum, num))) {
            (void)tt::com_clear(lppAttach);
            IPropDataImpl *drop = nullptr;
            pthread_mutex_lock(&mu_);
            auto it = attaches_.find(num);
            if (it != attaches_.end() && it->second == att) { drop = it->second; attaches_.erase(it); }
            pthread_mutex_unlock(&mu_);
            if (drop) {
                drop->Release();
                if (att_tbl_) {
                    SPropValue key{}; key.ulPropTag = 0x0E210003u; key.Value.l = (LONG)num;
                    att_tbl_->HrDeleteRow(&key);
                }
            }
            att->Release();
            return MAPI_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
    HRESULT WINAPI DeleteAttach(ULONG num, ULONG_PTR, void *, ULONG) override {
        IPropDataImpl *drop = nullptr;
        pthread_mutex_lock(&mu_);
        auto it = attaches_.find(num);
        if (it != attaches_.end()) { drop = it->second; attaches_.erase(it); }
        pthread_mutex_unlock(&mu_);
        if (!drop) return MAPI_E_NOT_FOUND;
        drop->Release();
        if (att_tbl_) {
            SPropValue key{}; key.ulPropTag = 0x0E210003u; key.Value.l = (LONG)num;
            att_tbl_->HrDeleteRow(&key);
        }
        return S_OK;
    }
    HRESULT WINAPI GetRecipientTable(ULONG, void **lppTable) override {
        if (!tt::com_clear(lppTable)) return MAPI_E_INVALID_PARAMETER;
        return recip_tbl_ ? recip_tbl_->HrGetView(nullptr, nullptr, 0, lppTable) : MAPI_E_NOT_ENOUGH_MEMORY;
    }
    HRESULT WINAPI ModifyRecipients(ULONG ulFlags, SRowSet *lpMods) override {
        if (!recip_tbl_) return MAPI_E_NOT_ENOUGH_MEMORY;
        if (ulFlags == 0) {
            recip_tbl_->HrDeleteRows(1u, nullptr, nullptr);
            if (!lpMods) return S_OK;
        }
        if (!lpMods) return MAPI_E_INVALID_PARAMETER;
        return recip_tbl_->HrModifyRows(0, lpMods);
    }
    HRESULT WINAPI SubmitMessage(ULONG) override { return S_OK; }
    HRESULT WINAPI SetReadFlag(ULONG ulFlags) override {
        if (!props_) return MAPI_E_CALL_FAILED;
        SPropValue pv{};
        pv.ulPropTag = 0x0E070003u; /* PR_MESSAGE_FLAGS */
        pv.Value.l = (ulFlags & 4u /* CLEAR_READ_FLAG */) ? 0 : 1;
        return props_->SetProps(1, &pv, nullptr);
    }
};

/* ---- ITnef COM Implementation ---- */
struct ITnef_ : tt::IUnknown {
    virtual HRESULT WINAPI AddProps(ULONG ulFlags, ULONG ulElemID, LPVOID lpvData, SPropTagArray *lpPropList) = 0;
    virtual HRESULT WINAPI ExtractProps(ULONG ulFlags, SPropTagArray *lpPropList, SPropProblemArray **lpProblems) = 0;
    virtual HRESULT WINAPI Finish(ULONG ulFlags, WORD *lpKey, SPropProblemArray **lpProblems) = 0;
    virtual HRESULT WINAPI OpenTaggedBody(void *lpMessage, ULONG ulFlags, void **lppStream) = 0;
    virtual HRESULT WINAPI SetProps(ULONG ulFlags, ULONG ulElemID, ULONG cValues, SPropValue *lpProps) = 0;
    virtual HRESULT WINAPI EncodeRecips(ULONG ulFlags, void *lpRecipientTable) = 0;
    virtual HRESULT WINAPI FinishComponent(ULONG ulFlags, ULONG ulComponentID, SPropTagArray *lpCustomPropList,
                                           SPropValue *lpCustomProps, SPropTagArray *lpPropList, SPropProblemArray **lpProblems) = 0;
};

struct MapiTnefImpl final : ITnef_ {
    std::atomic<ULONG> ref_{1};
    tt::ComBox<IStream_> stream_;
    tt::ComBox<IMAPIProp_> msg_;
    ULONG flags_;
    WORD key_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<ULONG> added_tags_;

    MapiTnefImpl(tt::ComBox<IStream_> s, tt::ComBox<IMAPIProp_> m, ULONG fl, WORD k)
        : stream_(std::move(s)), msg_(std::move(m)), flags_(fl), key_(k) {}
    ~MapiTnefImpl() { pthread_mutex_destroy(&mu_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p) {
        auto *self = static_cast<MapiTnefImpl *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->stream_ || self->msg_) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *sn = self->stream_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); sn->release(); }
            if (auto *mn = self->msg_.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); mn->release(); }
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(riid);
        GUID g{};
        if (!p || !tt_probe_peek_copy(&g, p, sizeof g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_ITnef_)
            return tt::com_publish(ppv, static_cast<ITnef_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = ref_.fetch_sub(1) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return r;
    }
    HRESULT WINAPI AddProps(ULONG, ULONG, LPVOID, SPropTagArray *lpPropList) override {
        if (lpPropList) {
            ULONG c = 0;
            if (!tt_probe_peek_copy(&c, &lpPropList->cValues, sizeof c)) return MAPI_E_INVALID_PARAMETER;
            if (c > 0) {
                size_t bytes = 0;
                if (!checked_mul_sz(c, sizeof(ULONG), &bytes) || !tt_mem_readable(lpPropList->aulPropTag, bytes))
                    return MAPI_E_INVALID_PARAMETER;
                tt::TryBuf snap;
                if (!snap.resize(bytes)) return MAPI_E_NOT_ENOUGH_MEMORY;
                if (!tt_probe_peek_copy(snap.data(), lpPropList->aulPropTag, bytes))
                    return MAPI_E_INVALID_PARAMETER;
                const ULONG *tags = reinterpret_cast<const ULONG *>(snap.data());
                tt::SysvScopedLock lk(mu_);
                size_t need = 0;
                if (__builtin_add_overflow(added_tags_.size(), (size_t)c, &need) ||
                    !tt::try_vec_grow(added_tags_, need))
                    return MAPI_E_NOT_ENOUGH_MEMORY;
                added_tags_.insert(added_tags_.end(), tags, tags + c);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI ExtractProps(ULONG, SPropTagArray *lpPropList, SPropProblemArray **lpProblems) override {
        if (lpProblems && !tt::com_clear(lpProblems))
            return MAPI_E_INVALID_PARAMETER;
        if (!stream_) return MAPI_E_INVALID_OBJECT;
        if (lpPropList) {
            ULONG c = 0;
            if (!tt_probe_peek_copy(&c, &lpPropList->cValues, sizeof c)) return MAPI_E_INVALID_PARAMETER;
            if (lpProblems && c > 0) {
                size_t bytes = 0;
                if (!checked_mul_sz(c, sizeof(ULONG), &bytes) || !tt_mem_readable(lpPropList->aulPropTag, bytes))
                    return MAPI_E_INVALID_PARAMETER;
                ULONG chunk[512];
                for (ULONG off = 0; off < c; ) {
                    ULONG n = (c - off) < 512u ? (c - off) : 512u;
                    if (!tt_probe_peek_copy(chunk, lpPropList->aulPropTag + off, (size_t)n * sizeof(ULONG)))
                        return MAPI_E_INVALID_PARAMETER;
                    for (ULONG j = 0; j < n; j++) {
                        ULONG tag = chunk[j];
                        if (!is_valid_prop_type(PROP_TYPE(tag))) {
                            LPVOID pbuf = nullptr;
                            if (mapi_alloc_buffer(sizeof(SPropProblemArray), &pbuf) == S_OK) {
                                SPropProblemArray *pa = (SPropProblemArray *)pbuf;
                                pa->cProblem = 1;
                                pa->aProblem[0] = { off + j, tag, MAPI_E_INVALID_PARAMETER };
                                if (!mapi_poke_ptr(lpProblems, pa)) {
                                    mapi_free_buffer(pa);
                                    return MAPI_E_INVALID_PARAMETER;
                                }
                            }
                            return MAPI_W_ERRORS_RETURNED;
                        }
                    }
                    off += n;
                }
            }
        }
        return S_OK;
    }
    HRESULT WINAPI Finish(ULONG, WORD *lpKey, SPropProblemArray **lpProblems) override {
        if (lpProblems) (void)tt::com_clear(lpProblems);
        tt::SelfPin<MapiTnefImpl> self_pin(this);
        WORD k_out = key_;
        if (stream_ && tt_probe_com_slots(stream_.get(), {4}, false)) {
            /* Write canonical TNEF signature (0x223E9F78) + 2-byte key + attOemCodepage (1252) */
            BYTE hdr[6 + 1 + 4 + 4 + 8 + 2] = {};
            uint32_t sig = 0x223E9F78u;
            uint16_t k = k_out ? k_out : 1u;
            memcpy(hdr, &sig, 4);
            memcpy(hdr + 4, &k, 2);
            hdr[6] = 1; /* LVL_MESSAGE */
            uint32_t att_id = 0x00069007u; /* attOemCodepage */
            uint32_t att_len = 8;
            uint32_t cp1 = 1252, cp2 = 0;
            memcpy(hdr + 7, &att_id, 4);
            memcpy(hdr + 11, &att_len, 4);
            memcpy(hdr + 15, &cp1, 4);
            memcpy(hdr + 19, &cp2, 4);
            uint16_t csum = 0;
            for (int i = 15; i < 23; i++) csum = (uint16_t)(csum + hdr[i]);
            memcpy(hdr + 23, &csum, 2);
            (void)tt_istream_write_exact(stream_.get(), hdr, sizeof(hdr));
        }
        if (lpKey) (void)mapi_poke_u16(lpKey, k_out);
        return S_OK;
    }
    HRESULT WINAPI OpenTaggedBody(void *, ULONG, void **lppStream) override {
        if (!lppStream || !tt::com_clear(lppStream)) return MAPI_E_INVALID_PARAMETER;
        MapiMemoryStream *s = new (std::nothrow) MapiMemoryStream();
        if (!s) return MAPI_E_NOT_ENOUGH_MEMORY;
        if (!mapi_poke_ptr(lppStream, static_cast<void *>(static_cast<IStream_ *>(s)))) {
            s->Release();
            return MAPI_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
    HRESULT WINAPI SetProps(ULONG, ULONG, ULONG, SPropValue *) override { return S_OK; }
    HRESULT WINAPI EncodeRecips(ULONG, void *) override { return S_OK; }
    HRESULT WINAPI FinishComponent(ULONG, ULONG, SPropTagArray *, SPropValue *, SPropTagArray *lpPropList, SPropProblemArray **lpProblems) override {
        return ExtractProps(0, lpPropList, lpProblems);
    }
};

/* ---- CMC structs ---- */
struct CMC_counted_string_ {
    ULONG length;
    char string[1];
};
struct CMC_time_ {
    int8_t second, minute, hour, day, month, year, isdst, unused1;
    int16_t tmzone, unused2;
};
struct CMC_recipient_ {
    LPSTR name;
    LONG name_type;
    LPSTR address;
    LONG role;
    ULONG recip_flags;
    LPVOID recip_extensions;
};
struct CMC_message_ {
    CMC_counted_string_ *message_reference;
    LPSTR message_type;
    LPSTR subject;
    CMC_time_ time_sent;
    LPSTR text_note;
    CMC_recipient_ *recipients;
    LPVOID attachments;
    ULONG message_flags;
    LPVOID message_extensions;
};
struct CMC_message_summary_ {
    CMC_counted_string_ *message_reference;
    LPSTR message_type;
    LPSTR subject;
    CMC_time_ time_sent;
    ULONG byte_length;
    CMC_recipient_ *originator;
    ULONG summary_flags;
    LPVOID message_summary_extensions;
};

/* ---- BMAPI pending read/address handle store ---- */
static std::unordered_map<ULONG_PTR, StoredMail> g_bmapi_reads;
static ULONG_PTR g_next_bmapi_handle = 0x8001;

/* ---- Iterative FBadRestriction helper (cycle-safe, no artificial depth cap) ---- */
static bool restriction_bad_rec(const SRestriction *root, int)
{
    if (!root) return true;
    struct Frame { const SRestriction *node; bool exiting; };
    std::vector<Frame> stack;
    std::unordered_set<uintptr_t> active;
    if (!tt::try_vec_grow(stack, 16u)) return true;
    stack.push_back({ root, false });
    while (!stack.empty()) {
        Frame f = stack.back();
        stack.pop_back();
        if (f.exiting) {
            active.erase((uintptr_t)f.node);
            continue;
        }
        if (!f.node) return true;
        if (active.count((uintptr_t)f.node)) return true;
        SRestriction cur = {};
        if (!tt_probe_peek_copy(&cur, f.node, sizeof cur)) return true;
        auto enter_node = [&]() -> bool {
            if (!tt::try_vec_grow(stack, stack.size() + 1u)) return false;
            if (!tt::try_hash_insert_probe(active)) return false;
            active.insert((uintptr_t)f.node);
            stack.push_back({ f.node, true });
            return true;
        };
        switch (cur.rt) {
        case RES_AND_:
        case RES_OR_: {
            ULONG c = cur.res.resAnd.cRes;
            if (c == 0) break;
            size_t bytes = 0;
            const SRestriction *children = cur.res.resAnd.lpRes;
            if (!children || !checked_mul_sz(c, sizeof(SRestriction), &bytes) ||
                !tt_mem_readable(children, bytes))
                return true;
            if (!enter_node()) return true;
            size_t need = 0;
            if (__builtin_add_overflow(stack.size(), (size_t)c, &need) || !tt::try_vec_grow(stack, need))
                return true;
            for (ULONG i = c; i-- > 0;)
                stack.push_back({ children + i, false });
            break;
        }
        case RES_NOT_:
            if (!enter_node()) return true;
            if (!tt::try_vec_grow(stack, stack.size() + 1u)) return true;
            stack.push_back({ cur.res.resNot.lpRes, false });
            break;
        case RES_CONTENT_:
            if (!is_valid_prop_type(PROP_TYPE(cur.res.resContent.ulPropTag))) return true;
            if (prop_bad_one(cur.res.resContent.lpProp)) return true;
            break;
        case RES_PROPERTY_:
            if (cur.res.resProperty.relop > RELOP_RE) return true;
            if (!is_valid_prop_type(PROP_TYPE(cur.res.resProperty.ulPropTag))) return true;
            if (prop_bad_one(cur.res.resProperty.lpProp)) return true;
            break;
        case RES_COMPAREPROPS_:
            if (cur.res.resCompareProps.relop > RELOP_RE) return true;
            if (!is_valid_prop_type(PROP_TYPE(cur.res.resCompareProps.ulPropTag1)) ||
                !is_valid_prop_type(PROP_TYPE(cur.res.resCompareProps.ulPropTag2))) return true;
            break;
        case RES_BITMASK_:
            if (cur.res.resBitMask.relBMR > 1u) return true;
            if (PROP_TYPE(cur.res.resBitMask.ulPropTag) != PT_LONG) return true;
            break;
        case RES_SIZE_:
            if (cur.res.resSize.relop > RELOP_RE) return true;
            if (!is_valid_prop_type(PROP_TYPE(cur.res.resSize.ulPropTag))) return true;
            break;
        case RES_EXIST_:
            if (!is_valid_prop_type(PROP_TYPE(cur.res.resExist.ulPropTag))) return true;
            break;
        case RES_SUBRESTRICTION_:
            if (!enter_node()) return true;
            if (!tt::try_vec_grow(stack, stack.size() + 1u)) return true;
            stack.push_back({ cur.res.resSub.lpRes, false });
            break;
        case RES_COMMENT_: {
            ULONG c = cur.res.resComment.cValues;
            if (c > 0) {
                size_t bytes = 0;
                const SPropValue *props = cur.res.resComment.lpProp;
                if (!props || !checked_mul_sz(c, sizeof(SPropValue), &bytes) ||
                    !tt_mem_readable(props, bytes))
                    return true;
                for (ULONG i = 0; i < c; i++)
                    if (prop_bad_one(props + i)) return true;
            }
            if (cur.res.resComment.lpRes) {
                if (!enter_node()) return true;
                if (!tt::try_vec_grow(stack, stack.size() + 1u)) return true;
                stack.push_back({ cur.res.resComment.lpRes, false });
            }
            break;
        }
        default:
            return true;
        }
    }
    return false;
}

/* ---- Notification count / copy / reloc helpers ---- */
static SCODE count_notifs_impl(INT cNotif, const NOTIFICATION_ *lpNotif, ULONG *lpcb)
{
    if (cNotif < 0) return MAPI_E_INVALID_PARAMETER;
    if (lpcb && !tt_mem_writable(lpcb, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
    size_t base_bytes = 0;
    if (!checked_mul_sz((size_t)cNotif, sizeof(NOTIFICATION_), &base_bytes)) return MAPI_E_INVALID_PARAMETER;
    if (cNotif > 0 && (!lpNotif || !tt_mem_readable(lpNotif, base_bytes))) return MAPI_E_INVALID_PARAMETER;
    size_t cb = 0;
    if (!checked_add_align8_u32(cb, base_bytes)) return MAPI_E_INVALID_PARAMETER;

    auto add_bin = [&](ULONG n, const void *p) -> bool {
        if (!n) return true;
        if (!p || !tt_mem_readable(p, n)) return false;
        return checked_add_align8_u32(cb, n);
    };
    auto add_str = [&](const char *s, bool unicode) -> bool {
        if (!s) return true;
        size_t l = 0, sb = 0;
        if (unicode) {
            if (!tt_safe_cwcsnlen((const WCHAR *)s, SIZE_MAX / sizeof(WCHAR), &l) ||
                !checked_mul_sz(l + 1, sizeof(WCHAR), &sb)) return false;
            return checked_add_align8_u32(cb, sb);
        }
        if (!tt_safe_cstrnlen(s, SIZE_MAX, &l) || !tt::checked_add(l, (size_t)1, &sb)) return false;
        return checked_add_align8_u32(cb, sb);
    };

    for (INT i = 0; i < cNotif; i++) {
        const NOTIFICATION_ &n = lpNotif[i];
        switch (n.ulEventType) {
        case fnevCriticalError_:
            if (!add_bin(n.info.err.cbEntryID, n.info.err.lpEntryID)) return MAPI_E_INVALID_PARAMETER;
            if (n.info.err.lpMAPIError) {
                if (!tt_mem_readable(n.info.err.lpMAPIError, sizeof(MAPIERROR_))) return MAPI_E_INVALID_PARAMETER;
                if (!checked_add_align8_u32(cb, sizeof(MAPIERROR_))) return MAPI_E_INVALID_PARAMETER;
                bool uni = (n.info.err.ulFlags & 0x80000000u) != 0;
                if (!add_str(n.info.err.lpMAPIError->lpszError, uni) ||
                    !add_str(n.info.err.lpMAPIError->lpszComponent, uni))
                    return MAPI_E_INVALID_PARAMETER;
            }
            break;
        case fnevNewMail_: {
            bool uni = (n.info.newmail.ulFlags & 0x80000000u) != 0;
            if (!add_bin(n.info.newmail.cbEntryID, n.info.newmail.lpEntryID) ||
                !add_bin(n.info.newmail.cbParentID, n.info.newmail.lpParentID) ||
                !add_str(n.info.newmail.lpszMessageClass, uni))
                return MAPI_E_INVALID_PARAMETER;
            break;
        }
        case fnevObjectCreated_: case fnevObjectDeleted_: case fnevObjectModified_:
        case fnevObjectMoved_: case fnevObjectCopied_: case fnevSearchComplete_:
            if (!add_bin(n.info.obj.cbEntryID, n.info.obj.lpEntryID) ||
                !add_bin(n.info.obj.cbParentID, n.info.obj.lpParentID) ||
                !add_bin(n.info.obj.cbOldID, n.info.obj.lpOldID) ||
                !add_bin(n.info.obj.cbOldParentID, n.info.obj.lpOldParentID))
                return MAPI_E_INVALID_PARAMETER;
            if (n.info.obj.lpPropTagArray) {
                if (!tt_mem_readable(n.info.obj.lpPropTagArray, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
                size_t tsz = 0;
                if (!checked_mul_sz(n.info.obj.lpPropTagArray->cValues, sizeof(ULONG), &tsz)) return MAPI_E_INVALID_PARAMETER;
                size_t full = offsetof(SPropTagArray, aulPropTag) + tsz;
                if (!tt_mem_readable(n.info.obj.lpPropTagArray, full)) return MAPI_E_INVALID_PARAMETER;
                if (!checked_add_align8_u32(cb, full)) return MAPI_E_INVALID_PARAMETER;
            }
            break;
        case fnevTableModified_: {
            ULONG p1 = 0, p2 = 0, pr = 0;
            if (count_props_impl(1, &n.info.tab.propIndex, &p1) != S_OK) return MAPI_E_INVALID_PARAMETER;
            if (count_props_impl(1, &n.info.tab.propPrior, &p2) != S_OK) return MAPI_E_INVALID_PARAMETER;
            if (p1 > align8(sizeof(SPropValue)) && !checked_add_align8_u32(cb, p1 - align8(sizeof(SPropValue)))) return MAPI_E_INVALID_PARAMETER;
            if (p2 > align8(sizeof(SPropValue)) && !checked_add_align8_u32(cb, p2 - align8(sizeof(SPropValue)))) return MAPI_E_INVALID_PARAMETER;
            if (n.info.tab.row.cValues) {
                if (count_props_impl((INT)n.info.tab.row.cValues, n.info.tab.row.lpProps, &pr) != S_OK)
                    return MAPI_E_INVALID_PARAMETER;
                if (!checked_add_align8_u32(cb, pr)) return MAPI_E_INVALID_PARAMETER;
            }
            break;
        }
        case fnevExtended_:
            if (!add_bin(n.info.ext.cb, n.info.ext.pbEventParameters)) return MAPI_E_INVALID_PARAMETER;
            break;
        case fnevStatusObjectModified_: {
            if (!add_bin(n.info.statobj.cbEntryID, n.info.statobj.lpEntryID)) return MAPI_E_INVALID_PARAMETER;
            if (n.info.statobj.cValues) {
                ULONG pr = 0;
                if (count_props_impl((INT)n.info.statobj.cValues, n.info.statobj.lpPropVals, &pr) != S_OK)
                    return MAPI_E_INVALID_PARAMETER;
                if (!checked_add_align8_u32(cb, pr)) return MAPI_E_INVALID_PARAMETER;
            }
            break;
        }
        default:
            return MAPI_E_INVALID_PARAMETER;
        }
    }
    if (lpcb && !mapi_poke_u32(lpcb, (ULONG)cb)) return MAPI_E_INVALID_PARAMETER;
    return S_OK;
}

} // namespace tt_mapi

/* ---- 1. FILETIME arithmetic ---- */
static WINAPI uint64_t tt_FtAdcFt(uint64_t ft1, uint64_t ft2, WORD *pwCarry)
{
    uint64_t cin = 0;
    uint16_t carry_in = 0;
    if (pwCarry && tt_peek_u16(pwCarry, &carry_in))
        cin = carry_in ? 1u : 0u;
    uint64_t s1 = ft1 + ft2;
    uint64_t c1 = (s1 < ft1) ? 1u : 0u;
    uint64_t s2 = s1 + cin;
    uint64_t c2 = (s2 < s1) ? 1u : 0u;
    if (pwCarry) (void)mapi_poke_u16(pwCarry, (WORD)(c1 + c2));
    return s2;
}

static WINAPI uint64_t tt_FtDivFtBogus(uint64_t ftDividend, uint64_t ftDivisor, WORD *pwRemainder)
{
    if (ftDivisor == 0) {
        if (pwRemainder) (void)mapi_poke_u16(pwRemainder, (WORD)0);
        return 0;
    }
    uint64_t q = ftDividend / ftDivisor;
    uint64_t r = ftDividend % ftDivisor;
    if (pwRemainder) (void)mapi_poke_u16(pwRemainder, (WORD)(r & 0xFFFFu));
    return q;
}

/* ---- 2. Hex, Base64 Encoding & EntryID helpers ---- */
static WINAPI SCODE tt_ScBinFromHexBounded(LPSTR lpsz, BYTE *lpb, ULONG cb)
{
    if (!lpsz) return MAPI_E_INVALID_PARAMETER;
    size_t len = 0;
    if (!tt_safe_cstrnlen(lpsz, SIZE_MAX, &len)) return MAPI_E_INVALID_PARAMETER;
    if ((len & 1u) != 0) return MAPI_E_INVALID_PARAMETER;
    size_t nbytes = len / 2;
    if (nbytes > cb) return MAPI_E_STRING_TOO_LONG;
    if (nbytes > 0 && (!lpb || !tt_mem_writable(lpb, nbytes))) return MAPI_E_INVALID_PARAMETER;
    return tt_FBinFromHex(lpsz, lpb) ? S_OK : MAPI_E_INVALID_PARAMETER;
}

static WINAPI ULONG tt_CchOfEncoding(ULONG cb)
{
    uint64_t n = (((uint64_t)cb + 2ull) / 3ull) * 4ull + 1ull;
    return n > UINT32_MAX ? 0u : (ULONG)n;
}

static WINAPI BOOL tt_EncodeID(ULONG cbEID, const BYTE *lpEID, LPSTR lpsz)
{
    if (!lpsz) return FALSE;
    if (cbEID > 0 && (!lpEID || !tt_mem_readable(lpEID, cbEID))) return FALSE;
    std::string enc = tt_base64_encode(lpEID, cbEID);
    return tt_poke_copy(lpsz, enc.c_str(), enc.size() + 1) ? TRUE : FALSE;
}

static WINAPI BOOL tt_FDecodeID(LPSTR lpsz, ULONG *lpcbEID, BYTE *lpEID)
{
    if (!lpsz || !lpcbEID || !tt_mem_writable(lpcbEID, sizeof(ULONG))) return FALSE;
    std::string snap;
    if (!tt_peek_guest_astr(lpsz, snap)) return FALSE;
    std::vector<uint8_t> dec;
    if (!tt_base64_decode(snap.data(), snap.size(), dec, TT_B64_STRICT)) return FALSE;
    if (dec.size() > UINT32_MAX) return FALSE;
    if (lpEID && !dec.empty() && !tt_poke_copy(lpEID, dec.data(), dec.size())) return FALSE;
    return mapi_poke_u32(lpcbEID, (ULONG)dec.size()) ? TRUE : FALSE;
}

static WINAPI HRESULT tt_HrSzFromEntryID(ULONG cbEntry, const BYTE *lpEntry, LPSTR *lpsz)
{
    if (!tt::com_clear(lpsz)) return MAPI_E_INVALID_PARAMETER;
    if (cbEntry > (UINT32_MAX - 1u) / 2u) return MAPI_E_NOT_ENOUGH_MEMORY;
    if (cbEntry > 0 && (!lpEntry || !tt_mem_readable(lpEntry, cbEntry))) return MAPI_E_INVALID_PARAMETER;
    LPVOID buf = nullptr;
    SCODE sc = mapi_alloc_buffer(cbEntry * 2u + 1u, &buf);
    if (sc != S_OK) return sc;
    tt_HexFromBin((BYTE *)lpEntry, (int)cbEntry, (LPSTR)buf);
    if (!mapi_poke_ptr(lpsz, (LPSTR)buf)) {
        mapi_free_buffer(buf);
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_HrEntryIDFromSz(LPSTR sz, ULONG *pcb, LPVOID *ppentry)
{
    if (!sz || !pcb || !ppentry || !tt_mem_writable(pcb, sizeof(ULONG)) || !tt_mem_writable(ppentry, sizeof(LPVOID)))
        return MAPI_E_INVALID_PARAMETER;
    if (!mapi_poke_u32(pcb, (ULONG)0) || !tt::com_clear(ppentry))
        return MAPI_E_INVALID_PARAMETER;
    size_t len = 0;
    if (!tt_safe_cstrnlen(sz, SIZE_MAX, &len) || (len & 1u) != 0) return MAPI_E_INVALID_ENTRYID;
    if (len / 2 > UINT32_MAX) return MAPI_E_NOT_ENOUGH_MEMORY;
    ULONG nbytes = (ULONG)(len / 2);
    LPVOID buf = nullptr;
    SCODE sc = mapi_alloc_buffer(nbytes ? nbytes : 1u, &buf);
    if (sc != S_OK) return sc;
    if (nbytes > 0 && !tt_FBinFromHex(sz, (BYTE *)buf)) {
        mapi_free_buffer(buf);
        return MAPI_E_INVALID_ENTRYID;
    }
    if (!mapi_poke_ptr(ppentry, buf)) {
        mapi_free_buffer(buf);
        return MAPI_E_INVALID_PARAMETER;
    }
    if (!mapi_poke_u32(pcb, nbytes)) {
        (void)tt::com_clear(ppentry);
        mapi_free_buffer(buf);
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_WrapStoreEntryID(ULONG ulFlags, LPSTR szDLLName, ULONG cbOrig, const BYTE *lpOrig,
                                          ULONG *lpcbWrapped, LPVOID *lppWrapped)
{
    if (!lpcbWrapped || !lppWrapped || !tt_mem_writable(lpcbWrapped, sizeof(ULONG)) || !tt_mem_writable(lppWrapped, sizeof(LPVOID)))
        return MAPI_E_INVALID_PARAMETER;
    if (!mapi_poke_u32(lpcbWrapped, (ULONG)0) || !tt::com_clear(lppWrapped))
        return MAPI_E_INVALID_PARAMETER;
    if (!szDLLName) return MAPI_E_INVALID_PARAMETER;
    if (cbOrig > 0 && (!lpOrig || !tt_mem_readable(lpOrig, cbOrig)))
        return MAPI_E_INVALID_PARAMETER;
    bool uni = (ulFlags & 0x80000000u) != 0; /* MAPI_UNICODE */
    size_t dll_bytes = 0;
    if (uni) {
        size_t wlen = 0;
        if (!tt_safe_cwcsnlen((const WCHAR *)szDLLName, SIZE_MAX / sizeof(WCHAR), &wlen) ||
            !checked_mul_sz(wlen + 1, sizeof(WCHAR), &dll_bytes)) return MAPI_E_INVALID_PARAMETER;
    } else {
        size_t alen = 0;
        if (!tt_safe_cstrnlen(szDLLName, SIZE_MAX, &alen) ||
            !tt::checked_add(alen, (size_t)1, &dll_bytes)) return MAPI_E_INVALID_PARAMETER;
    }
    /* Standard MAPI wrapped store EntryID: 4B flags + 16B MUID_StoreWrap + 1B ver + 1B flag + DLL name + orig EID */
    size_t total = 0;
    if (!tt::checked_add((size_t)(4 + sizeof(GUID) + 2), dll_bytes, &total) ||
        !tt::checked_add(total, (size_t)cbOrig, &total) ||
        total > UINT32_MAX)
        return MAPI_E_NOT_ENOUGH_MEMORY;
    LPVOID buf = nullptr;
    SCODE sc = mapi_alloc_buffer((ULONG)total, &buf);
    if (sc != S_OK) return sc;
    BYTE *p = (BYTE *)buf;
    memset(p, 0, 4);
    memcpy(p + 4, &MUID_StoreWrap_, sizeof(GUID));
    p[20] = 0; /* version */
    p[21] = uni ? 1 : 0;
    memcpy(p + 22, szDLLName, dll_bytes);
    if (cbOrig) memcpy(p + 22 + dll_bytes, lpOrig, cbOrig);
    if (!mapi_poke_ptr(lppWrapped, buf)) {
        mapi_free_buffer(buf);
        return MAPI_E_INVALID_PARAMETER;
    }
    if (!mapi_poke_u32(lpcbWrapped, (ULONG)total)) {
        (void)tt::com_clear(lppWrapped);
        mapi_free_buffer(buf);
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

static constexpr uint32_t TT_COMPOUND_EID_MAGIC = 0x43454944u; /* 'CEID' */

static WINAPI HRESULT tt_HrComposeEID(void *psession, ULONG cbStoreKey, const BYTE *pStoreKey,
                                      ULONG cbMsgEID, const BYTE *pMsgEID, ULONG *pcbEID, LPVOID *ppEID)
{
    (void)psession;
    if (!pcbEID || !ppEID || !tt_mem_writable(pcbEID, sizeof(ULONG)) || !tt_mem_writable(ppEID, sizeof(LPVOID)))
        return MAPI_E_INVALID_PARAMETER;
    if (!mapi_poke_u32(pcbEID, (ULONG)0) || !tt::com_clear(ppEID))
        return MAPI_E_INVALID_PARAMETER;
    if (cbStoreKey && (!pStoreKey || !tt_mem_readable(pStoreKey, cbStoreKey))) return MAPI_E_INVALID_PARAMETER;
    if (cbMsgEID && (!pMsgEID || !tt_mem_readable(pMsgEID, cbMsgEID))) return MAPI_E_INVALID_PARAMETER;
    uint64_t total64 = 12ull + (uint64_t)cbStoreKey + (uint64_t)cbMsgEID;
    if (total64 > UINT32_MAX) return MAPI_E_NOT_ENOUGH_MEMORY;
    ULONG total = (ULONG)total64;
    LPVOID buf = nullptr;
    SCODE sc = mapi_alloc_buffer(total, &buf);
    if (sc != S_OK) return sc;
    BYTE *p = (BYTE *)buf;
    uint32_t magic = TT_COMPOUND_EID_MAGIC;
    memcpy(p, &magic, 4);
    memcpy(p + 4, &cbStoreKey, 4);
    memcpy(p + 8, &cbMsgEID, 4);
    if (cbStoreKey) memcpy(p + 12, pStoreKey, cbStoreKey);
    if (cbMsgEID) memcpy(p + 12 + cbStoreKey, pMsgEID, cbMsgEID);
    if (!mapi_poke_ptr(ppEID, buf)) {
        mapi_free_buffer(buf);
        return MAPI_E_INVALID_PARAMETER;
    }
    if (!mapi_poke_u32(pcbEID, total)) {
        (void)tt::com_clear(ppEID);
        mapi_free_buffer(buf);
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_HrDecomposeEID(void *psession, ULONG cbEID, const BYTE *pEID,
                                        ULONG *pcbStoreEID, LPVOID *ppStoreEID,
                                        ULONG *pcbMsgEID, LPVOID *ppMsgEID)
{
    (void)psession;
    if (!pcbStoreEID || !ppStoreEID || !pcbMsgEID || !ppMsgEID ||
        !tt_mem_writable(pcbStoreEID, sizeof(ULONG)) || !tt_mem_writable(ppStoreEID, sizeof(LPVOID)) ||
        !tt_mem_writable(pcbMsgEID, sizeof(ULONG)) || !tt_mem_writable(ppMsgEID, sizeof(LPVOID)))
        return MAPI_E_INVALID_PARAMETER;
    if (!mapi_poke_u32(pcbStoreEID, (ULONG)0) || !tt::com_clear(ppStoreEID) ||
        !mapi_poke_u32(pcbMsgEID, (ULONG)0) || !tt::com_clear(ppMsgEID))
        return MAPI_E_INVALID_PARAMETER;
    if (cbEID < 12 || !pEID || !tt_mem_readable(pEID, cbEID)) return MAPI_E_INVALID_ENTRYID;
    uint32_t magic = 0, cb_s = 0, cb_m = 0;
    memcpy(&magic, pEID, 4);
    memcpy(&cb_s, pEID + 4, 4);
    memcpy(&cb_m, pEID + 8, 4);
    if (magic != TT_COMPOUND_EID_MAGIC || (uint64_t)12 + cb_s + cb_m > cbEID)
        return MAPI_E_INVALID_ENTRYID;
    LPVOID sbuf = nullptr, mbuf = nullptr;
    if (cb_s) {
        SCODE sc = mapi_alloc_buffer(cb_s, &sbuf);
        if (sc != S_OK) return sc;
        memcpy(sbuf, pEID + 12, cb_s);
    }
    if (cb_m) {
        SCODE sc = mapi_alloc_buffer(cb_m, &mbuf);
        if (sc != S_OK) { if (sbuf) mapi_free_buffer(sbuf); return sc; }
        memcpy(mbuf, pEID + 12 + cb_s, cb_m);
    }
    if (!mapi_poke_ptr(ppStoreEID, sbuf) || !mapi_poke_ptr(ppMsgEID, mbuf) ||
        !mapi_poke_u32(pcbStoreEID, cb_s) || !mapi_poke_u32(pcbMsgEID, cb_m)) {
        (void)tt::com_clear(ppStoreEID);
        (void)tt::com_clear(ppMsgEID);
        (void)mapi_poke_u32(pcbStoreEID, (ULONG)0);
        (void)mapi_poke_u32(pcbMsgEID, (ULONG)0);
        if (sbuf) mapi_free_buffer(sbuf);
        if (mbuf) mapi_free_buffer(mbuf);
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_HrComposeMsgID(void *psession, ULONG cbStoreKey, const BYTE *pStoreKey,
                                        ULONG cbMsgEID, const BYTE *pMsgEID, LPSTR *pszMsgID)
{
    if (!tt::com_clear(pszMsgID)) return MAPI_E_INVALID_PARAMETER;
    ULONG cb = 0;
    LPVOID eid = nullptr;
    HRESULT hr = tt_HrComposeEID(psession, cbStoreKey, pStoreKey, cbMsgEID, pMsgEID, &cb, &eid);
    if (FAILED(hr)) return hr;
    hr = tt_HrSzFromEntryID(cb, (const BYTE *)eid, pszMsgID);
    mapi_free_buffer(eid);
    return hr;
}

static WINAPI HRESULT tt_HrDecomposeMsgID(void *psession, LPSTR szMsgID,
                                          ULONG *pcbStoreEID, LPVOID *ppStoreEID,
                                          ULONG *pcbMsgEID, LPVOID *ppMsgEID)
{
    ULONG cb = 0;
    LPVOID eid = nullptr;
    HRESULT hr = tt_HrEntryIDFromSz(szMsgID, &cb, &eid);
    if (FAILED(hr)) {
        if (pcbStoreEID) (void)mapi_poke_u32(pcbStoreEID, (ULONG)0);
        if (ppStoreEID) (void)tt::com_clear(ppStoreEID);
        if (pcbMsgEID) (void)mapi_poke_u32(pcbMsgEID, (ULONG)0);
        if (ppMsgEID) (void)tt::com_clear(ppMsgEID);
        return hr;
    }
    hr = tt_HrDecomposeEID(psession, cb, (const BYTE *)eid, pcbStoreEID, ppStoreEID, pcbMsgEID, ppMsgEID);
    mapi_free_buffer(eid);
    return hr;
}

static WINAPI SCODE tt_ScGenerateMuid(GUID *pmuid)
{
    if (!pmuid || !tt_mem_writable(pmuid, sizeof(GUID))) return MAPI_E_INVALID_PARAMETER;
    BYTE rnd[16];
    if (!tt_getrandom_full(rnd, sizeof(rnd))) {
        uint64_t t = tt_now_ft100();
        memcpy(rnd, &t, 8);
        memcpy(rnd + 8, &t, 8);
    }
    rnd[6] = (BYTE)((rnd[6] & 0x0Fu) | 0x40u); /* UUID v4 */
    rnd[8] = (BYTE)((rnd[8] & 0x3Fu) | 0x80u);
    return tt_poke_copy(pmuid, rnd, sizeof(GUID)) ? S_OK : MAPI_E_INVALID_PARAMETER;
}

static WINAPI SCODE tt_ScCreateConversationIndex(ULONG cbParent, const BYTE *lpbParent,
                                                 ULONG *lpcbIndex, BYTE **lppbIndex)
{
    if (!lpcbIndex || !lppbIndex || !tt_mem_writable(lpcbIndex, sizeof(ULONG)) || !tt_mem_writable(lppbIndex, sizeof(BYTE *)))
        return MAPI_E_INVALID_PARAMETER;
    if (!mapi_poke_u32(lpcbIndex, (ULONG)0) || !tt::com_clear(lppbIndex))
        return MAPI_E_INVALID_PARAMETER;
    uint64_t now = tt_now_ft100();
    if (cbParent == 0 || !lpbParent) {
        /* Root conversation index: 0x01 + 5-byte big-endian FILETIME high 40 bits + 16-byte GUID = 22 bytes */
        LPVOID buf = nullptr;
        SCODE sc = mapi_alloc_buffer(22, &buf);
        if (sc != S_OK) return sc;
        BYTE *p = (BYTE *)buf;
        p[0] = 0x01;
        uint64_t ft_hi = now >> 16;
        p[1] = (BYTE)((ft_hi >> 32) & 0xFFu);
        p[2] = (BYTE)((ft_hi >> 24) & 0xFFu);
        p[3] = (BYTE)((ft_hi >> 16) & 0xFFu);
        p[4] = (BYTE)((ft_hi >> 8) & 0xFFu);
        p[5] = (BYTE)(ft_hi & 0xFFu);
        GUID g{};
        tt_ScGenerateMuid(&g);
        memcpy(p + 6, &g, 16);
        if (!mapi_poke_ptr(lppbIndex, p)) {
            mapi_free_buffer(buf);
            return MAPI_E_INVALID_PARAMETER;
        }
        if (!mapi_poke_u32(lpcbIndex, (ULONG)22)) {
            (void)tt::com_clear(lppbIndex);
            mapi_free_buffer(buf);
            return MAPI_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
    if (cbParent < 22 || !tt_mem_readable(lpbParent, cbParent))
        return MAPI_E_INVALID_PARAMETER;
    if (cbParent > UINT32_MAX - 5u) return MAPI_E_NOT_ENOUGH_MEMORY;
    LPVOID buf = nullptr;
    SCODE sc = mapi_alloc_buffer(cbParent + 5u, &buf);
    if (sc != S_OK) return sc;
    BYTE *p = (BYTE *)buf;
    memcpy(p, lpbParent, cbParent);
    uint64_t base_ft = ((uint64_t)lpbParent[1] << 48) | ((uint64_t)lpbParent[2] << 40) |
                       ((uint64_t)lpbParent[3] << 32) | ((uint64_t)lpbParent[4] << 24) |
                       ((uint64_t)lpbParent[5] << 16);
    uint64_t delta = now > base_ft ? (now - base_ft) : 0;
    uint32_t d31 = (uint32_t)((delta >> 18) & 0x7FFFFFFFu);
    BYTE rbyte = 0;
    tt_getrandom_full(&rbyte, 1);
    p[cbParent + 0] = (BYTE)((d31 >> 24) & 0x7Fu);
    p[cbParent + 1] = (BYTE)((d31 >> 16) & 0xFFu);
    p[cbParent + 2] = (BYTE)((d31 >> 8) & 0xFFu);
    p[cbParent + 3] = (BYTE)(d31 & 0xFFu);
    p[cbParent + 4] = (BYTE)(rbyte & 0xF0u);
    if (!mapi_poke_ptr(lppbIndex, p)) {
        mapi_free_buffer(buf);
        return MAPI_E_INVALID_PARAMETER;
    }
    if (!mapi_poke_u32(lpcbIndex, cbParent + 5u)) {
        (void)tt::com_clear(lppbIndex);
        mapi_free_buffer(buf);
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

/* ---- 3. Validators & Notification Serialization ---- */
static WINAPI BOOL tt_FBadRglpNameID(MAPINAMEID **lppNameId, ULONG cNames)
{
    if (cNames == 0) return FALSE;
    size_t bytes = 0;
    if (!lppNameId || !checked_mul_sz(cNames, sizeof(MAPINAMEID *), &bytes) || !tt_mem_readable(lppNameId, bytes))
        return TRUE;
    for (ULONG i = 0; i < cNames; i++) {
        MAPINAMEID *n = lppNameId[i];
        if (!n || !tt_mem_readable(n, sizeof(MAPINAMEID))) return TRUE;
        if (!n->lpguid || !tt_mem_readable(n->lpguid, sizeof(GUID))) return TRUE;
        if (n->ulKind == 1) { /* MNID_STRING */
            size_t len = 0;
            if (!n->Kind.lpwstrName || !tt_safe_cwcsnlen(n->Kind.lpwstrName, SIZE_MAX / sizeof(WCHAR), &len)) return TRUE;
        } else if (n->ulKind != 0) {
            return TRUE;
        }
    }
    return FALSE;
}

static WINAPI ULONG tt_FBadSortOrderSet(const SSortOrderSet *lpSort)
{
    if (!lpSort || !tt_mem_readable(lpSort, offsetof(SSortOrderSet, aSort))) return TRUE;
    if (lpSort->cCategories > lpSort->cSorts || lpSort->cExpanded > lpSort->cCategories) return TRUE;
    size_t bytes = 0;
    if (!checked_mul_sz(lpSort->cSorts, sizeof(SSortOrder), &bytes) ||
        (bytes && !tt_mem_readable(lpSort->aSort, bytes)))
        return TRUE;
    for (ULONG i = 0; i < lpSort->cSorts; i++) {
        USHORT pt = PROP_TYPE(lpSort->aSort[i].ulPropTag);
        if (pt == PT_ERROR || pt == PT_OBJECT || !is_valid_prop_type(pt)) return TRUE;
        if (lpSort->aSort[i].ulOrder > 2u) return TRUE;
    }
    return FALSE;
}

static WINAPI ULONG tt_FBadRestriction(const SRestriction *lpRes)
{
    return restriction_bad_rec(lpRes, 0) ? TRUE : FALSE;
}

static WINAPI SCODE tt_ScCountNotifications(INT cNotif, const NOTIFICATION_ *lpNotif, ULONG *lpcb)
{
    return count_notifs_impl(cNotif, lpNotif, lpcb);
}

static WINAPI SCODE tt_ScCopyNotifications(INT cNotif, const NOTIFICATION_ *lpNotif, LPVOID lpDst, ULONG *lpcb)
{
    if (lpcb && !tt_mem_writable(lpcb, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
    ULONG needed = 0;
    SCODE sc = count_notifs_impl(cNotif, lpNotif, &needed);
    if (sc != S_OK) return sc;
    if (lpcb && !mapi_poke_u32(lpcb, needed)) return MAPI_E_INVALID_PARAMETER;
    if (cNotif == 0) return S_OK;
    if (!lpDst || !tt_mem_writable(lpDst, needed)) return MAPI_E_INVALID_PARAMETER;

    NOTIFICATION_ *dst = (NOTIFICATION_ *)lpDst;
    size_t hdr_bytes = (size_t)cNotif * sizeof(NOTIFICATION_);
    memcpy(dst, lpNotif, hdr_bytes);
    BYTE *cur = (BYTE *)lpDst + align8(hdr_bytes);
    BYTE *end = (BYTE *)lpDst + needed;
    auto alloc_cur = [&](size_t n) -> BYTE * {
        size_t a = align8(n);
        if (a > (size_t)(end - cur)) return nullptr;
        BYTE *r = cur;
        cur += a;
        return r;
    };
    auto copy_bin = [&](ULONG cb, BYTE *&ptr) -> bool {
        if (!cb || !ptr) { ptr = nullptr; return true; }
        if (!tt_mem_readable(ptr, cb)) return false;
        BYTE *b = alloc_cur(cb);
        if (!b) return false;
        memcpy(b, ptr, cb);
        ptr = b;
        return true;
    };
    auto copy_str = [&](LPSTR &ptr, bool uni) -> bool {
        if (!ptr) return true;
        size_t max_chars = uni ? ((size_t)(end - cur) / sizeof(WCHAR)) : (size_t)(end - cur);
        if (uni) {
            std::u16string wsnap;
            if (tt_peek_cstr_u16((const WCHAR *)ptr, wsnap, max_chars, false) != TT_PROBE_STR_OK) return false;
            size_t n = (wsnap.size() + 1) * sizeof(WCHAR);
            BYTE *b = alloc_cur(n);
            if (!b || !tt_poke_copy(b, wsnap.c_str(), n)) return false;
            ptr = (LPSTR)b;
            return true;
        }
        std::string asnap;
        if (tt_peek_cstr_u8(ptr, asnap, max_chars, false) != TT_PROBE_STR_OK) return false;
        size_t n = asnap.size() + 1;
        BYTE *b = alloc_cur(n);
        if (!b || !tt_poke_copy(b, asnap.c_str(), n)) return false;
        ptr = (LPSTR)b;
        return true;
    };
    auto copy_inline_prop = [&](SPropValue &p) -> bool {
        USHORT pt = PROP_TYPE(p.ulPropTag);
        if (!is_valid_prop_type(pt)) return false;
        if (pt == PT_STRING8) return copy_str(p.Value.lpszA, false);
        if (pt == PT_UNICODE) { LPSTR q = (LPSTR)p.Value.lpszW; bool ok = copy_str(q, true); p.Value.lpszW = (LPWSTR)q; return ok; }
        if (pt == PT_BINARY) return copy_bin(p.Value.bin.cb, p.Value.bin.lpb);
        if (pt == PT_CLSID && p.Value.lpguid) {
            GUID tmp{};
            if (!tt_peek_copy(&tmp, p.Value.lpguid, sizeof(GUID))) return false;
            GUID *g = (GUID *)alloc_cur(sizeof(GUID));
            if (!g || !tt_poke_copy(g, &tmp, sizeof(GUID))) return false;
            p.Value.lpguid = g;
            return true;
        }
        if (pt & MV_FLAG) {
            ULONG c = p.Value.MVl.cValues;
            if (!c) { p.Value.MVl.lpl = nullptr; return true; }
            USHORT base = pt & (USHORT)~(MV_FLAG | MV_INSTANCE);
            size_t ab = 0;
            auto copy_arr = [&](void *&ptr, size_t elem) -> bool {
                if (!ptr || !checked_mul_sz(c, elem, &ab) || !tt_mem_readable(ptr, ab)) return false;
                BYTE *b = alloc_cur(ab);
                if (!b) return false;
                memcpy(b, ptr, ab);
                ptr = b;
                return true;
            };
            void *q = p.Value.MVl.lpl;
            switch (base) {
            case PT_I2: if (!copy_arr(q, sizeof(SHORT))) return false; p.Value.MVi.lpi = (SHORT *)q; return true;
            case PT_LONG: if (!copy_arr(q, sizeof(LONG))) return false; p.Value.MVl.lpl = (LONG *)q; return true;
            case PT_R4: if (!copy_arr(q, sizeof(float))) return false; p.Value.MVflt.lpflt = (float *)q; return true;
            case PT_DOUBLE: case PT_APPTIME: if (!copy_arr(q, sizeof(DOUBLE))) return false; p.Value.MVdbl.lpdbl = (DOUBLE *)q; return true;
            case PT_CURRENCY: case PT_I8: if (!copy_arr(q, sizeof(LONGLONG))) return false; p.Value.MVli.lpli = (LONGLONG *)q; return true;
            case PT_SYSTIME: if (!copy_arr(q, sizeof(MapiFileTime))) return false; p.Value.MVft.lpft = (MapiFileTime *)q; return true;
            case PT_CLSID: if (!copy_arr(q, sizeof(GUID))) return false; p.Value.MVguid.lpguid = (GUID *)q; return true;
            case PT_BINARY:
                if (!copy_arr(q, sizeof(SBinary))) return false;
                p.Value.MVbin.lpbin = (SBinary *)q;
                for (ULONG j = 0; j < c; j++)
                    if (!copy_bin(p.Value.MVbin.lpbin[j].cb, p.Value.MVbin.lpbin[j].lpb)) return false;
                return true;
            case PT_STRING8:
                if (!copy_arr(q, sizeof(LPSTR))) return false;
                p.Value.MVszA.lppszA = (LPSTR *)q;
                for (ULONG j = 0; j < c; j++)
                    if (!copy_str(p.Value.MVszA.lppszA[j], false)) return false;
                return true;
            case PT_UNICODE:
                if (!copy_arr(q, sizeof(LPWSTR))) return false;
                p.Value.MVszW.lppszW = (LPWSTR *)q;
                for (ULONG j = 0; j < c; j++) {
                    LPSTR s = (LPSTR)p.Value.MVszW.lppszW[j];
                    if (!copy_str(s, true)) return false;
                    p.Value.MVszW.lppszW[j] = (LPWSTR)s;
                }
                return true;
            default: return false;
            }
        }
        return true;
    };

    for (INT i = 0; i < cNotif; i++) {
        NOTIFICATION_ &d = dst[i];
        switch (d.ulEventType) {
        case fnevCriticalError_:
            if (!copy_bin(d.info.err.cbEntryID, d.info.err.lpEntryID)) return MAPI_E_INVALID_PARAMETER;
            if (d.info.err.lpMAPIError) {
                if (!tt_mem_readable(d.info.err.lpMAPIError, sizeof(MAPIERROR_))) return MAPI_E_INVALID_PARAMETER;
                MAPIERROR_ *me = (MAPIERROR_ *)alloc_cur(sizeof(MAPIERROR_));
                if (!me) return MAPI_E_INVALID_PARAMETER;
                *me = *d.info.err.lpMAPIError;
                bool uni = (d.info.err.ulFlags & 0x80000000u) != 0;
                if (!copy_str(me->lpszError, uni) || !copy_str(me->lpszComponent, uni)) return MAPI_E_INVALID_PARAMETER;
                d.info.err.lpMAPIError = me;
            }
            break;
        case fnevNewMail_: {
            bool uni = (d.info.newmail.ulFlags & 0x80000000u) != 0;
            if (!copy_bin(d.info.newmail.cbEntryID, d.info.newmail.lpEntryID) ||
                !copy_bin(d.info.newmail.cbParentID, d.info.newmail.lpParentID) ||
                !copy_str(d.info.newmail.lpszMessageClass, uni))
                return MAPI_E_INVALID_PARAMETER;
            break;
        }
        case fnevObjectCreated_: case fnevObjectDeleted_: case fnevObjectModified_:
        case fnevObjectMoved_: case fnevObjectCopied_: case fnevSearchComplete_:
            if (!copy_bin(d.info.obj.cbEntryID, d.info.obj.lpEntryID) ||
                !copy_bin(d.info.obj.cbParentID, d.info.obj.lpParentID) ||
                !copy_bin(d.info.obj.cbOldID, d.info.obj.lpOldID) ||
                !copy_bin(d.info.obj.cbOldParentID, d.info.obj.lpOldParentID))
                return MAPI_E_INVALID_PARAMETER;
            if (d.info.obj.lpPropTagArray) {
                if (!tt_mem_readable(d.info.obj.lpPropTagArray, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
                ULONG tc = d.info.obj.lpPropTagArray->cValues;
                size_t tsz = 0;
                if (!checked_mul_sz(tc, sizeof(ULONG), &tsz)) return MAPI_E_INVALID_PARAMETER;
                size_t full = offsetof(SPropTagArray, aulPropTag) + tsz;
                if (!tt_mem_readable(d.info.obj.lpPropTagArray, full)) return MAPI_E_INVALID_PARAMETER;
                SPropTagArray *ta = (SPropTagArray *)alloc_cur(full);
                if (!ta) return MAPI_E_INVALID_PARAMETER;
                memcpy(ta, d.info.obj.lpPropTagArray, full);
                ta->cValues = tc;
                d.info.obj.lpPropTagArray = ta;
            }
            break;
        case fnevTableModified_: {
            if (!copy_inline_prop(d.info.tab.propIndex) || !copy_inline_prop(d.info.tab.propPrior))
                return MAPI_E_INVALID_PARAMETER;
            if (d.info.tab.row.cValues && d.info.tab.row.lpProps) {
                ULONG pr = 0;
                if (count_props_impl((INT)d.info.tab.row.cValues, d.info.tab.row.lpProps, &pr) != S_OK)
                    return MAPI_E_INVALID_PARAMETER;
                BYTE *b = alloc_cur(pr);
                if (!b || copy_props_impl((INT)d.info.tab.row.cValues, d.info.tab.row.lpProps, b, nullptr, pr) != S_OK)
                    return MAPI_E_INVALID_PARAMETER;
                d.info.tab.row.lpProps = (SPropValue *)b;
            }
            break;
        }
        case fnevExtended_:
            if (!copy_bin(d.info.ext.cb, d.info.ext.pbEventParameters)) return MAPI_E_INVALID_PARAMETER;
            break;
        case fnevStatusObjectModified_:
            if (!copy_bin(d.info.statobj.cbEntryID, d.info.statobj.lpEntryID)) return MAPI_E_INVALID_PARAMETER;
            if (d.info.statobj.cValues && d.info.statobj.lpPropVals) {
                ULONG pr = 0;
                if (count_props_impl((INT)d.info.statobj.cValues, d.info.statobj.lpPropVals, &pr) != S_OK)
                    return MAPI_E_INVALID_PARAMETER;
                BYTE *b = alloc_cur(pr);
                if (!b || copy_props_impl((INT)d.info.statobj.cValues, d.info.statobj.lpPropVals, b, nullptr, pr) != S_OK)
                    return MAPI_E_INVALID_PARAMETER;
                d.info.statobj.lpPropVals = (SPropValue *)b;
            }
            break;
        default:
            return MAPI_E_INVALID_PARAMETER;
        }
    }
    return S_OK;
}

static WINAPI SCODE tt_ScRelocNotifications(INT cNotif, NOTIFICATION_ *lpNotif, LPVOID lpBaseOld, LPVOID lpBaseNew, ULONG *lpcb)
{
    if (cNotif < 0) return MAPI_E_INVALID_PARAMETER;
    if (lpcb && !tt_mem_writable(lpcb, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
    size_t base_bytes = 0;
    if (!checked_mul_sz((size_t)cNotif, sizeof(NOTIFICATION_), &base_bytes)) return MAPI_E_INVALID_PARAMETER;
    if (cNotif > 0 && (!lpNotif || !tt_mem_writable(lpNotif, base_bytes))) return MAPI_E_INVALID_PARAMETER;
    uintptr_t delta = (uintptr_t)lpBaseNew - (uintptr_t)lpBaseOld;
    auto reloc = [&](auto *&ptr) {
        using P = std::remove_reference_t<decltype(ptr)>;
        if (ptr) ptr = (P)((uintptr_t)ptr + delta);
    };
    for (INT i = 0; i < cNotif; i++) {
        NOTIFICATION_ &n = lpNotif[i];
        SCODE rsc = S_OK;
        switch (n.ulEventType) {
        case fnevCriticalError_:
            reloc(n.info.err.lpEntryID);
            reloc(n.info.err.lpMAPIError);
            if (n.info.err.lpMAPIError && tt_mem_writable(n.info.err.lpMAPIError, sizeof(MAPIERROR_))) {
                reloc(n.info.err.lpMAPIError->lpszError);
                reloc(n.info.err.lpMAPIError->lpszComponent);
            }
            break;
        case fnevNewMail_:
            reloc(n.info.newmail.lpEntryID);
            reloc(n.info.newmail.lpParentID);
            reloc(n.info.newmail.lpszMessageClass);
            break;
        case fnevObjectCreated_: case fnevObjectDeleted_: case fnevObjectModified_:
        case fnevObjectMoved_: case fnevObjectCopied_: case fnevSearchComplete_:
            reloc(n.info.obj.lpEntryID);
            reloc(n.info.obj.lpParentID);
            reloc(n.info.obj.lpOldID);
            reloc(n.info.obj.lpOldParentID);
            reloc(n.info.obj.lpPropTagArray);
            break;
        case fnevTableModified_:
            if ((rsc = tt_ScRelocProps(1, &n.info.tab.propIndex, lpBaseOld, lpBaseNew, nullptr)) != S_OK) return rsc;
            if ((rsc = tt_ScRelocProps(1, &n.info.tab.propPrior, lpBaseOld, lpBaseNew, nullptr)) != S_OK) return rsc;
            reloc(n.info.tab.row.lpProps);
            if (n.info.tab.row.cValues && n.info.tab.row.lpProps) {
                if ((rsc = tt_ScRelocProps((INT)n.info.tab.row.cValues, n.info.tab.row.lpProps, lpBaseOld, lpBaseNew, nullptr)) != S_OK)
                    return rsc;
            }
            break;
        case fnevExtended_:
            reloc(n.info.ext.pbEventParameters);
            break;
        case fnevStatusObjectModified_:
            reloc(n.info.statobj.lpEntryID);
            reloc(n.info.statobj.lpPropVals);
            if (n.info.statobj.cValues && n.info.statobj.lpPropVals) {
                if ((rsc = tt_ScRelocProps((INT)n.info.statobj.cValues, n.info.statobj.lpPropVals, lpBaseOld, lpBaseNew, nullptr)) != S_OK)
                    return rsc;
            }
            break;
        default:
            return MAPI_E_INVALID_PARAMETER;
        }
    }
    if (lpcb) return count_notifs_impl(cNotif, lpNotif, lpcb);
    return S_OK;
}

static WINAPI HRESULT tt_HrValidateParameters(ULONG eMethod, LPVOID ppvFirst)
{
    (void)eMethod;
    if (!ppvFirst || !tt_mem_readable(ppvFirst, sizeof(void *))) return MAPI_E_INVALID_PARAMETER;
    return S_OK;
}

static WINAPI HRESULT tt___ValidateParameters(ULONG eMethod, LPVOID ppvFirst)
{
    return tt_HrValidateParameters(eMethod, ppvFirst);
}

static WINAPI HRESULT tt___CPPValidateParameters(ULONG eMethod, LPVOID ppvFirst)
{
    return tt_HrValidateParameters(eMethod, ppvFirst);
}

/* ---- 4. Table, Columns & AdviseSink Utilities ---- */
static WINAPI SCODE tt_CreateTable(const GUID *lpInterface, PFN_ALLOCATEBUFFER lpAlloc, PFN_ALLOCATEMORE lpMore,
                                   PFN_FREEBUFFER lpFree, LPVOID lpvReserved, ULONG ulTableType,
                                   ULONG ulPropTagIndexColumn, SPropTagArray *lpSPTAView, void **lppTableData)
{
    (void)lpAlloc; (void)lpMore; (void)lpFree; (void)ulTableType;
    if (!tt::com_clear(lppTableData)) return MAPI_E_INVALID_PARAMETER;
    if (lpvReserved) return MAPI_E_INVALID_PARAMETER;
    if (lpInterface) {
        GUID g{};
        if (!tt_probe_peek_copy(&g, lpInterface, sizeof g)) return MAPI_E_INVALID_PARAMETER;
        if (!(g == IID_ITableData_) && !(g == IID_IUnknown)) return E_NOINTERFACE;
    }
    std::vector<ULONG> cols;
    if (lpSPTAView) {
        if (!tt_mem_readable(lpSPTAView, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
        ULONG c = lpSPTAView->cValues;
        size_t bytes = 0;
        if (!checked_mul_sz(c, sizeof(ULONG), &bytes) || (bytes && !tt_mem_readable(lpSPTAView->aulPropTag, bytes)))
            return MAPI_E_INVALID_PARAMETER;
        if (bytes && !tt::try_alloc_probe(bytes)) return MAPI_E_NOT_ENOUGH_MEMORY;
        if (c) {
            cols.reserve(c);
            cols.resize(c);
            if (!tt_peek_copy(cols.data(), lpSPTAView->aulPropTag, bytes)) return MAPI_E_INVALID_PARAMETER;
        }
    }
    MapiTableDataImpl *tbl = new (std::nothrow) MapiTableDataImpl(ulPropTagIndexColumn, std::move(cols));
    if (!tbl) return MAPI_E_NOT_ENOUGH_MEMORY;
    if (!mapi_poke_ptr(lppTableData, static_cast<void *>(static_cast<ITableData_ *>(tbl)))) {
        tbl->Release();
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_BuildDisplayTable(PFN_ALLOCATEBUFFER lpAlloc, PFN_ALLOCATEMORE lpMore, PFN_FREEBUFFER lpFree,
                                           void *lpMalloc, HINSTANCE hInstance, UINT cPages, LPVOID lpPage,
                                           ULONG ulFlags, void **lppTable, void **lppTblData)
{
    (void)lpMalloc; (void)hInstance; (void)ulFlags;
    if (lppTable && !tt_mem_writable(lppTable, sizeof(void *))) return MAPI_E_INVALID_PARAMETER;
    if (lppTblData && !tt_mem_writable(lppTblData, sizeof(void *))) return MAPI_E_INVALID_PARAMETER;
    if (lppTable && !tt::com_clear(lppTable)) return MAPI_E_INVALID_PARAMETER;
    if (lppTblData && !tt::com_clear(lppTblData)) return MAPI_E_INVALID_PARAMETER;
    if (cPages > 0 && (!lpPage || !tt_mem_readable(lpPage, sizeof(ULONG)))) return MAPI_E_INVALID_PARAMETER;
    void *td = nullptr;
    SCODE sc = tt_CreateTable(&IID_ITableData_, lpAlloc, lpMore, lpFree, nullptr, 2, 0x3E000003u /* PR_ROWID */, nullptr, &td);
    if (sc != S_OK) return sc;
    ITableData_ *tdata = (ITableData_ *)td;
    void *view = nullptr;
    if (lppTable) {
        HRESULT hr = tdata->HrGetView(nullptr, nullptr, 0, &view);
        if (FAILED(hr)) { tdata->Release(); return hr; }
        if (!mapi_poke_ptr(lppTable, view)) {
            ((IMAPITable_ *)view)->Release();
            tdata->Release();
            return MAPI_E_INVALID_PARAMETER;
        }
    }
    if (lppTblData) {
        if (!mapi_poke_ptr(lppTblData, td)) {
            if (view) { (void)tt::com_clear(lppTable); ((IMAPITable_ *)view)->Release(); }
            tdata->Release();
            return MAPI_E_INVALID_PARAMETER;
        }
    } else {
        tdata->Release();
    }
    return S_OK;
}

static WINAPI HRESULT tt_HrAddColumnsEx(void *lptbl, SPropTagArray *lpNewCols, PFN_ALLOCATEBUFFER lpAlloc,
                                        PFN_FREEBUFFER lpFree, PFN_FILTERCOLS lpfnFilter)
{
    if (!tt_probe_com_iface(lptbl, 9, true) || !lpNewCols || !tt_mem_readable(lpNewCols, sizeof(ULONG)))
        return MAPI_E_INVALID_PARAMETER;
    if (lpfnFilter && !tt_code_callable((const void *)lpfnFilter)) return MAPI_E_INVALID_PARAMETER;
    if ((lpAlloc && !tt_code_callable((const void *)lpAlloc)) || (lpFree && !tt_code_callable((const void *)lpFree)))
        return MAPI_E_INVALID_PARAMETER;
    ULONG nc = lpNewCols->cValues;
    size_t nbytes = 0;
    if (!checked_mul_sz(nc, sizeof(ULONG), &nbytes) || (nbytes && !tt_mem_readable(lpNewCols->aulPropTag, nbytes)))
        return MAPI_E_INVALID_PARAMETER;
    if (nbytes && !tt::try_alloc_probe(nbytes)) return MAPI_E_NOT_ENOUGH_MEMORY;
    PFN_ALLOCATEBUFFER alloc_fn = lpAlloc ? lpAlloc : tt_MAPIAllocateBuffer;
    PFN_FREEBUFFER free_fn = lpFree ? lpFree : tt_MAPIFreeBuffer;
    struct AddColsState {
        std::vector<ULONG> merged;
        SPropTagArray *cur = nullptr;
        SPropTagArray *arr = nullptr;
        LPVOID *gout = nullptr;
        PFN_FREEBUFFER free_fn = nullptr;
        static void drop(AddColsState *s) {
            if (!s->free_fn) return;
            if (SPropTagArray *c = s->cur) { s->cur = nullptr; tt::AppCall app; s->free_fn(c); }
            if (SPropTagArray *a = s->arr) { s->arr = nullptr; tt::AppCall app; s->free_fn(a); }
        }
        ~AddColsState() {
            if (gout) tt_heap_free(gout);
        }
    };
    tt::Box<AddColsState, AddColsState::drop> st;
    if (!st) return MAPI_E_NOT_ENOUGH_MEMORY;
    st->gout = (LPVOID *)tt_heap_alloc(sizeof(LPVOID), true);
    if (!st->gout) return MAPI_E_NOT_ENOUGH_MEMORY;
    st->free_fn = free_fn;
    if (nc) {
        if (!tt::try_vec_grow(st->merged, nc)) return MAPI_E_NOT_ENOUGH_MEMORY;
        st->merged.resize(nc);
        if (!tt_peek_copy(st->merged.data(), lpNewCols->aulPropTag, nbytes)) return MAPI_E_INVALID_PARAMETER;
    }

    IMAPITable_ *tbl = (IMAPITable_ *)lptbl;
    HRESULT hr;
    *st->gout = nullptr;
    { tt::AppCall app; hr = tbl->QueryColumns(0, (SPropTagArray **)st->gout); }
    st->cur = (SPropTagArray *)*st->gout;
    *st->gout = nullptr;
    if (FAILED(hr)) return hr;
    if (st->cur && tt_mem_readable(st->cur, sizeof(ULONG))) {
        ULONG oc = st->cur->cValues;
        size_t obytes = 0;
        if (checked_mul_sz(oc, sizeof(ULONG), &obytes) && (!obytes || tt_mem_readable(st->cur->aulPropTag, obytes))) {
            size_t need_cap = 0;
            if (__builtin_add_overflow(st->merged.size(), (size_t)oc, &need_cap) ||
                !tt::try_vec_grow(st->merged, need_cap))
                return MAPI_E_NOT_ENOUGH_MEMORY;
            for (ULONG i = 0; i < oc; i++) {
                ULONG tag = st->cur->aulPropTag[i];
                bool dup = false;
                for (ULONG m : st->merged) if (PROP_ID(m) == PROP_ID(tag)) { dup = true; break; }
                if (!dup) st->merged.push_back(tag);
            }
        }
        SPropTagArray *to_free = st->cur;
        st->cur = nullptr;
        { tt::AppCall app; free_fn(to_free); }
    }
    size_t elem_bytes = 0, total_sz = 0;
    size_t cnt = st->merged.size() ? st->merged.size() : 1;
    if (!checked_mul_sz(cnt, sizeof(ULONG), &elem_bytes) ||
        __builtin_add_overflow(offsetof(SPropTagArray, aulPropTag), elem_bytes, &total_sz) ||
        total_sz > UINT32_MAX)
        return MAPI_E_NOT_ENOUGH_MEMORY;
    *st->gout = nullptr;
    SCODE sc;
    { tt::AppCall app; sc = alloc_fn((ULONG)total_sz, st->gout); }
    LPVOID mbuf = *st->gout;
    *st->gout = nullptr;
    if (sc != S_OK || !mbuf) return sc != S_OK ? sc : MAPI_E_NOT_ENOUGH_MEMORY;
    st->arr = (SPropTagArray *)mbuf;
    if (!tt_mem_writable(mbuf, total_sz)) return MAPI_E_INVALID_PARAMETER;
    st->arr->cValues = (ULONG)st->merged.size();
    for (size_t i = 0; i < st->merged.size(); i++) st->arr->aulPropTag[i] = st->merged[i];
    if (lpfnFilter) { tt::AppCall app; lpfnFilter(st->arr); }
    { tt::AppCall app; hr = tbl->SetColumns(st->arr, 0); }
    return hr;
}

static WINAPI HRESULT tt_HrAddColumns(void *lptbl, SPropTagArray *lpNewCols, PFN_ALLOCATEBUFFER lpAlloc, PFN_FREEBUFFER lpFree)
{
    return tt_HrAddColumnsEx(lptbl, lpNewCols, lpAlloc, lpFree, nullptr);
}

static WINAPI HRESULT tt_HrAllocAdviseSink(PFN_NOTIFCALLBACK lpfnCallback, LPVOID lpvContext, void **lppAdviseSink)
{
    if (!lpfnCallback || !tt_code_callable((const void *)lpfnCallback) || !tt::com_clear(lppAdviseSink))
        return MAPI_E_INVALID_PARAMETER;
    MapiCallbackAdviseSink *s = new (std::nothrow) MapiCallbackAdviseSink(lpfnCallback, lpvContext);
    if (!s) return MAPI_E_NOT_ENOUGH_MEMORY;
    if (!mapi_poke_ptr(lppAdviseSink, static_cast<void *>(static_cast<IMAPIAdviseSink_ *>(s)))) {
        s->Release();
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

/* ---- 5. Idle Engine & Filter Hook ---- */
static WINAPI LONG tt_MAPIInitIdle(LPVOID lpvReserved)
{
    (void)lpvReserved;
    pthread_mutex_lock(&g_idle_mu);
    g_idle_init_count++;
    pthread_mutex_unlock(&g_idle_mu);
    return 0;
}

static WINAPI void tt_MAPIDeinitIdle(void)
{
    pthread_mutex_lock(&g_idle_mu);
    if (g_idle_init_count > 0 && --g_idle_init_count == 0)
        g_idle_routines.clear();
    pthread_mutex_unlock(&g_idle_mu);
}

static WINAPI LPVOID tt_FtgRegisterIdleRoutine(PFN_IDLE pfnIdle, LPVOID pvIdleParam, short priIdle, ULONG csecIdle, USHORT iroIdle)
{
    if (!pfnIdle) return nullptr;
    pthread_mutex_lock(&g_idle_mu);
    if (!tt::try_hash_insert_probe(g_idle_routines)) {
        pthread_mutex_unlock(&g_idle_mu);
        return nullptr;
    }
    uintptr_t ftg = g_next_ftg++;
    g_idle_routines.emplace(ftg, MapiIdleEntry{ pfnIdle, pvIdleParam, priIdle, csecIdle, iroIdle, (iroIdle & 0x0020u) == 0 });
    pthread_mutex_unlock(&g_idle_mu);
    return (LPVOID)ftg;
}

static WINAPI void tt_EnableIdleRoutine(LPVOID ftg, BOOL fEnable)
{
    pthread_mutex_lock(&g_idle_mu);
    auto it = g_idle_routines.find((uintptr_t)ftg);
    if (it != g_idle_routines.end()) it->second.enabled = (fEnable != 0);
    pthread_mutex_unlock(&g_idle_mu);
}

static WINAPI void tt_DeregisterIdleRoutine(LPVOID ftg)
{
    pthread_mutex_lock(&g_idle_mu);
    g_idle_routines.erase((uintptr_t)ftg);
    pthread_mutex_unlock(&g_idle_mu);
}

static WINAPI void tt_ChangeIdleRoutine(LPVOID ftg, PFN_IDLE pfnIdle, LPVOID pvIdleParam, short priIdle,
                                        ULONG csecIdle, USHORT iroIdle, USHORT ircIdle)
{
    pthread_mutex_lock(&g_idle_mu);
    auto it = g_idle_routines.find((uintptr_t)ftg);
    if (it != g_idle_routines.end()) {
        if (ircIdle & 0x0001u) it->second.fn = pfnIdle;
        if (ircIdle & 0x0002u) it->second.pv = pvIdleParam;
        if (ircIdle & 0x0004u) it->second.pri = priIdle;
        if (ircIdle & 0x0008u) it->second.csec = csecIdle;
        if (ircIdle & 0x0010u) it->second.iro = iroIdle;
    }
    pthread_mutex_unlock(&g_idle_mu);
}

static WINAPI SCODE tt_InstallFilterHook(LPVOID lpfnHook)
{
    pthread_mutex_lock(&g_idle_mu);
    g_filter_hook = lpfnHook;
    pthread_mutex_unlock(&g_idle_mu);
    return S_OK;
}

/* ---- 6. IMsgOnIStg / Storage / RTF / TNEF / Paths ---- */
static WINAPI SCODE tt_MapStorageSCode(SCODE stg_sc)
{
    switch ((uint32_t)stg_sc) {
    case 0x00000000u: return S_OK;
    case 0x80030001u: return MAPI_E_NO_SUPPORT;       /* STG_E_INVALIDFUNCTION */
    case 0x80030002u: return MAPI_E_NOT_FOUND;        /* STG_E_FILENOTFOUND */
    case 0x80030003u: return MAPI_E_NOT_FOUND;        /* STG_E_PATHNOTFOUND */
    case 0x80030004u: return MAPI_E_NOT_ENOUGH_MEMORY;/* STG_E_TOOMANYOPENFILES */
    case 0x80030005u: return MAPI_E_NO_ACCESS;        /* STG_E_ACCESSDENIED */
    case 0x80030006u: return MAPI_E_INVALID_OBJECT;   /* STG_E_INVALIDHANDLE */
    case 0x80030008u: return MAPI_E_NOT_ENOUGH_MEMORY;/* STG_E_INSUFFICIENTMEMORY */
    case 0x80030009u: return MAPI_E_INVALID_PARAMETER;/* STG_E_INVALIDPOINTER */
    case 0x80030012u: return MAPI_E_NOT_FOUND;        /* STG_E_NOMOREFILES */
    case 0x80030013u: return MAPI_E_NO_ACCESS;        /* STG_E_DISKISWRITEPROTECTED */
    case 0x80030019u: return MAPI_E_DISK_ERROR;       /* STG_E_SEEKERROR */
    case 0x8003001Du: return MAPI_E_DISK_ERROR;       /* STG_E_WRITEFAULT */
    case 0x8003001Eu: return MAPI_E_DISK_ERROR;       /* STG_E_READFAULT */
    case 0x80030020u: return MAPI_E_NO_ACCESS;        /* STG_E_SHAREVIOLATION */
    case 0x80030021u: return MAPI_E_NO_ACCESS;        /* STG_E_LOCKVIOLATION */
    case 0x80030050u: return MAPI_E_COLLISION;        /* STG_E_FILEALREADYEXISTS */
    case 0x80030057u: return MAPI_E_INVALID_PARAMETER;/* STG_E_INVALIDPARAMETER */
    case 0x80030070u: return MAPI_E_NOT_ENOUGH_DISK;  /* STG_E_MEDIUMFULL */
    case 0x800300FCu: return MAPI_E_INVALID_PARAMETER;/* STG_E_INVALIDNAME */
    case 0x800300FDu: return MAPI_E_CALL_FAILED;      /* STG_E_UNKNOWN */
    case 0x800300FEu: return MAPI_E_NO_SUPPORT;       /* STG_E_UNIMPLEMENTEDFUNCTION */
    case 0x800300FFu: return MAPI_E_UNKNOWN_FLAGS;    /* STG_E_INVALIDFLAG */
    case 0x80030109u: return MAPI_E_CORRUPT_DATA;     /* STG_E_DOCFILECORRUPT */
    default: return stg_sc;
    }
}

static WINAPI void tt_CloseIMsgSession(void *lpMsgSess);
static WINAPI SCODE tt_OpenIMsgSession(void *lpMalloc, ULONG ulFlags, void **lppMsgSess)
{
    (void)lpMalloc;
    if (!tt::com_clear(lppMsgSess)) return MAPI_E_INVALID_PARAMETER;
    if (ulFlags != 0) return MAPI_E_UNKNOWN_FLAGS;
    MapiMsgSession *s = new (std::nothrow) MapiMsgSession();
    if (!s) return MAPI_E_NOT_ENOUGH_MEMORY;
    bool tracked = false;
    {
        tt::SysvScopedLock lk(g_imsg_mu);
        if (tt::try_hash_insert_probe(g_imsg_sessions)) {
            g_imsg_sessions.insert(s);
            tracked = true;
        }
    }
    if (!tracked) { delete s; return MAPI_E_NOT_ENOUGH_MEMORY; }
    void *sout = s;
    if (!mapi_poke_ptr(lppMsgSess, sout)) {
        tt_CloseIMsgSession(sout);
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

static WINAPI void tt_CloseIMsgSession(void *lpMsgSess)
{
    if (!lpMsgSess) return;
    MapiMsgSession *s = (MapiMsgSession *)lpMsgSess;
    pthread_mutex_lock(&g_imsg_mu);
    bool owned = g_imsg_sessions.erase(s) != 0;
    pthread_mutex_unlock(&g_imsg_mu);
    if (owned) delete s;
}

static WINAPI SCODE tt_OpenIMsgOnIStg(void *lpMsgSess, PFN_ALLOCATEBUFFER lpAlloc, PFN_ALLOCATEMORE lpMore,
                                      PFN_FREEBUFFER lpFree, void *lpMalloc, LPVOID lpMapiSup, void *lpStg,
                                      PFN_MSGCALLRELEASE lpfRelease, ULONG ulCallerData, ULONG ulFlags, void **lppMsg)
{
    (void)lpMsgSess; (void)lpMalloc; (void)lpMapiSup; (void)ulFlags;
    if (!tt::com_clear(lppMsg)) return MAPI_E_INVALID_PARAMETER;
    if (!tt_probe_com_iface(lpStg, 3, true)) return MAPI_E_INVALID_PARAMETER;
    if (lpfRelease && !tt_code_callable((const void *)lpfRelease)) return MAPI_E_INVALID_PARAMETER;
    if ((lpAlloc && !tt_code_callable((const void *)lpAlloc)) ||
        (lpMore && !tt_code_callable((const void *)lpMore)) ||
        (lpFree && !tt_code_callable((const void *)lpFree)))
        return MAPI_E_INVALID_PARAMETER;
    PFN_ALLOCATEBUFFER a = lpAlloc ? lpAlloc : tt_MAPIAllocateBuffer;
    PFN_ALLOCATEMORE m = lpMore ? lpMore : mapi_alloc_more_cb;
    PFN_FREEBUFFER f = lpFree ? lpFree : tt_MAPIFreeBuffer;
    IMsgOnIStgImpl *obj = new (std::nothrow) IMsgOnIStgImpl(a, m, f, lpfRelease, ulCallerData);
    if (!obj || !obj->props_) { delete obj; return MAPI_E_NOT_ENOUGH_MEMORY; }
    if (!mapi_poke_ptr(lppMsg, static_cast<void *>(static_cast<IMessage_ *>(obj)))) {
        obj->Release();
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_SetAttribIMsgOnIStg(LPVOID lpObject, SPropTagArray *lpPropTags,
                                             SPropAttrArray_ *lpPropAttrs, void **lppMapiError)
{
    if (lppMapiError) (void)tt::com_clear(lppMapiError);
    if (!lpObject || !lpPropTags || !lpPropAttrs ||
        !tt_mem_readable(lpPropTags, sizeof(ULONG)) || !tt_mem_readable(lpPropAttrs, sizeof(ULONG)))
        return MAPI_E_INVALID_PARAMETER;
    ULONG c = lpPropTags->cValues;
    if (c != lpPropAttrs->cValues) return MAPI_E_INVALID_PARAMETER;
    size_t bytes = 0;
    if (!checked_mul_sz(c, sizeof(ULONG), &bytes)) return MAPI_E_INVALID_PARAMETER;
    if (bytes && (!tt_mem_readable(lpPropTags->aulPropTag, bytes) || !tt_mem_readable(lpPropAttrs->aPropAttr, bytes)))
        return MAPI_E_INVALID_PARAMETER;
    size_t both_bytes = 0;
    if (bytes && (__builtin_add_overflow(bytes, bytes, &both_bytes) || !tt::try_alloc_probe(both_bytes)))
        return MAPI_E_NOT_ENOUGH_MEMORY;
    std::vector<ULONG> tags, attrs;
    if (c) {
        tags.reserve(c); tags.resize(c);
        attrs.reserve(c); attrs.resize(c);
        if (!tt_peek_copy(tags.data(), lpPropTags->aulPropTag, bytes) ||
            !tt_peek_copy(attrs.data(), lpPropAttrs->aPropAttr, bytes))
            return MAPI_E_INVALID_PARAMETER;
    }
    {
        tt::SysvScopedLock lk(g_imsg_mu);
        auto oit = g_imsg_attrs.find(lpObject);
        bool created_outer = false;
        if (oit == g_imsg_attrs.end()) {
            if (!tt::try_hash_insert_probe(g_imsg_attrs)) return MAPI_E_NOT_ENOUGH_MEMORY;
            oit = g_imsg_attrs.emplace(lpObject, std::unordered_map<ULONG, ULONG>{}).first;
            created_outer = true;
        }
        auto &mp = oit->second;
        for (ULONG i = 0; i < c; i++) {
            ULONG id = PROP_ID(tags[i]);
            auto pit = mp.find(id);
            if (pit != mp.end()) {
                pit->second = attrs[i];
            } else {
                if (!tt::try_hash_insert_probe(mp)) {
                    if (created_outer && mp.empty()) g_imsg_attrs.erase(oit);
                    return MAPI_E_NOT_ENOUGH_MEMORY;
                }
                mp.emplace(id, attrs[i]);
            }
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_GetAttribIMsgOnIStg(LPVOID lpObject, SPropTagArray *lpPropTags,
                                             SPropAttrArray_ **lppPropAttrs)
{
    if (!lpObject || !lpPropTags || !tt::com_clear(lppPropAttrs))
        return MAPI_E_INVALID_PARAMETER;
    if (!tt_mem_readable(lpPropTags, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
    ULONG c = lpPropTags->cValues;
    size_t bytes = 0;
    if (!checked_mul_sz(c, sizeof(ULONG), &bytes) || (bytes && !tt_mem_readable(lpPropTags->aulPropTag, bytes)))
        return MAPI_E_INVALID_PARAMETER;
    size_t out_elem = 0, out_total = 0;
    if (!checked_mul_sz(c ? (size_t)c : (size_t)1u, sizeof(ULONG), &out_elem) ||
        __builtin_add_overflow(offsetof(SPropAttrArray_, aPropAttr), out_elem, &out_total) ||
        out_total > UINT32_MAX)
        return MAPI_E_NOT_ENOUGH_MEMORY;
    if (bytes && !tt::try_alloc_probe(bytes)) return MAPI_E_NOT_ENOUGH_MEMORY;
    std::vector<ULONG> tags;
    if (c) {
        tags.reserve(c);
        tags.resize(c);
        if (!tt_peek_copy(tags.data(), lpPropTags->aulPropTag, bytes)) return MAPI_E_INVALID_PARAMETER;
    }
    LPVOID buf = nullptr;
    ULONG alloc_sz = (ULONG)out_total;
    SCODE sc = mapi_alloc_buffer(alloc_sz, &buf);
    if (sc != S_OK) return sc;
    SPropAttrArray_ *out = (SPropAttrArray_ *)buf;
    out->cValues = c;
    pthread_mutex_lock(&g_imsg_mu);
    auto oit = g_imsg_attrs.find(lpObject);
    for (ULONG i = 0; i < c; i++) {
        ULONG a = 6u; /* PROPATTR_READABLE | PROPATTR_WRITEABLE */
        if (oit != g_imsg_attrs.end()) {
            auto pit = oit->second.find(PROP_ID(tags[i]));
            if (pit != oit->second.end()) a = pit->second;
        }
        out->aPropAttr[i] = a;
    }
    pthread_mutex_unlock(&g_imsg_mu);
    if (!mapi_poke_ptr(lppPropAttrs, out)) {
        mapi_free_buffer(buf);
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_HrIStorageFromStream(void *lpUnkIn, const GUID *lpInterface, ULONG ulFlags, void **lppStorageOut)
{
    (void)lpInterface; (void)ulFlags;
    if (!tt::com_clear(lppStorageOut)) return MAPI_E_INVALID_PARAMETER;
    if (!tt_probe_com_iface(lpUnkIn, 3, true)) return MAPI_E_INVALID_PARAMETER;
    typedef HRESULT (WINAPI *fn_stg_create_t)(void *, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *fn_ilb_create_t)(void *, BOOL, void **);
    auto fn_ilb = (fn_ilb_create_t)MAPI_CACHED_BUILTIN("ole32", "CreateILockBytesOnHGlobal");
    auto fn_stg = (fn_stg_create_t)MAPI_CACHED_BUILTIN("ole32", "StgCreateDocfileOnILockBytes");
    if (!fn_ilb || !fn_stg) return MAPI_E_NO_SUPPORT;
    void *ilb = nullptr;
    HRESULT hr = fn_ilb(nullptr, TRUE, &ilb);
    if (FAILED(hr) || !ilb) return tt_MapStorageSCode(hr);
    hr = fn_stg(ilb, 0x00001012u /* STGM_CREATE|STGM_READWRITE|STGM_SHARE_EXCLUSIVE */, 0, lppStorageOut);
    ((tt::IUnknown *)ilb)->Release();
    return FAILED(hr) ? tt_MapStorageSCode(hr) : S_OK;
}

static WINAPI HRESULT tt_HrValidateIPMSubtree(void *lpMDB, ULONG ulFlags, ULONG *lpcValues, SPropValue **lppProps, void **lppMapiError)
{
    (void)ulFlags;
    if (lpcValues) (void)mapi_poke_u32(lpcValues, (ULONG)0);
    if (lppProps) (void)tt::com_clear(lppProps);
    if (lppMapiError) (void)tt::com_clear(lppMapiError);
    if (!tt_probe_com_iface(lpMDB, 3, true)) return MAPI_E_INVALID_PARAMETER;
    return MAPI_E_NO_SUPPORT;
}

static WINAPI HRESULT tt_RTFSync(void *lpMessage, ULONG ulFlags, BOOL *lpfMessageUpdated)
{
    if (!tt_probe_com_iface(lpMessage, 14, true)) return MAPI_E_INVALID_PARAMETER;
    if (!mapi_poke_u32(lpfMessageUpdated, (BOOL)FALSE)) return MAPI_E_INVALID_PARAMETER;
    if ((ulFlags & 3u) == 0) return MAPI_E_INVALID_PARAMETER; /* RTF_SYNC_RTF_CHANGED | RTF_SYNC_BODY_CHANGED */
    IMAPIProp_ *msg = (IMAPIProp_ *)lpMessage;
    SPropValue in_sync{};
    in_sync.ulPropTag = 0x0E1F000Bu; /* PR_RTF_IN_SYNC (PT_BOOLEAN) */
    in_sync.Value.b = 1;
    SPropProblemArray *probs = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = msg->SetProps(1, &in_sync, &probs); }
    if (probs) {
        if (SUCCEEDED(hr) && tt_mem_readable(probs, sizeof(SPropProblemArray)) && probs->cProblem > 0)
            hr = probs->aProblem[0].scode;
        mapi_free_buffer(probs);
    }
    if (SUCCEEDED(hr) && !mapi_poke_u32(lpfMessageUpdated, (BOOL)TRUE))
        return MAPI_E_INVALID_PARAMETER;
    return hr;
}

static WINAPI HRESULT tt_OpenTnefStreamEx(LPVOID lpvSupport, void *lpStream, LPSTR lpszStreamName, ULONG ulFlags,
                                          void *lpMessage, WORD wKeyVal, void *lpAddressBook, void **lppTNEF)
{
    (void)lpvSupport; (void)lpszStreamName; (void)lpAddressBook;
    if (!tt::com_clear(lppTNEF)) return MAPI_E_INVALID_PARAMETER;
    if (!tt_probe_com_iface(lpStream, 6, true)) return MAPI_E_INVALID_PARAMETER;
    if (lpMessage && !tt_probe_com_iface(lpMessage, 14, true)) return MAPI_E_INVALID_PARAMETER;
    tt::ComBoxPin<IStream_> sbox_pin(tt::ComBox<IStream_>::retain((IStream_ *)lpStream));
    if (!sbox_pin) return MAPI_E_INVALID_PARAMETER;
    tt::ComBox<IMAPIProp_> mbox;
    if (lpMessage) {
        mbox = tt::ComBox<IMAPIProp_>::retain((IMAPIProp_ *)lpMessage);
        if (!mbox) return MAPI_E_INVALID_PARAMETER;
    }
    tt::ComBox<IStream_> sbox = sbox_pin.take();
    MapiTnefImpl *t = new (std::nothrow) MapiTnefImpl(std::move(sbox), std::move(mbox), ulFlags, wKeyVal);
    if (!t) return MAPI_E_NOT_ENOUGH_MEMORY;
    if (!mapi_poke_ptr(lppTNEF, static_cast<void *>(static_cast<ITnef_ *>(t)))) {
        t->Release();
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_OpenTnefStream(LPVOID lpvSupport, void *lpStream, LPSTR lpszStreamName, ULONG ulFlags,
                                        void *lpMessage, WORD wKeyVal, void **lppTNEF)
{
    return tt_OpenTnefStreamEx(lpvSupport, lpStream, lpszStreamName, ulFlags, lpMessage, wKeyVal, nullptr, lppTNEF);
}

static WINAPI HRESULT tt_GetTnefStreamCodepage(void *lpStream, ULONG *lpulCodepage, ULONG *lpulSubCodepage)
{
    if (!tt_probe_com_iface(lpStream, 6, true)) return MAPI_E_INVALID_PARAMETER;
    if (!lpulCodepage || !tt_mem_writable(lpulCodepage, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
    if (lpulSubCodepage && !tt_mem_writable(lpulSubCodepage, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
    if (!mapi_poke_u32(lpulCodepage, (ULONG)0) || (lpulSubCodepage && !mapi_poke_u32(lpulSubCodepage, (ULONG)0)))
        return MAPI_E_INVALID_PARAMETER;
    BYTE hdr[6] = {};
    if (FAILED(tt_istream_read_exact(lpStream, hdr, 6, nullptr, MAPI_E_CORRUPT_DATA)))
        return MAPI_E_CORRUPT_DATA;
    uint32_t sig = 0;
    memcpy(&sig, hdr, 4);
    if (sig != 0x223E9F78u) return MAPI_E_CORRUPT_DATA;
    ULONG cp = 1252, sub = 0;
    for (;;) {
        BYTE ah[9] = {};
        if (FAILED(tt_istream_read_exact(lpStream, ah, 9, nullptr, E_FAIL))) break;
        uint32_t att_id = 0, att_len = 0;
        memcpy(&att_id, ah + 1, 4);
        memcpy(&att_len, ah + 5, 4);
        if (att_id == 0x00069007u && att_len >= 4) { /* attOemCodepage */
            BYTE payload[8] = {};
            size_t rd = 0;
            size_t want = att_len >= 8 ? 8 : 4;
            HRESULT hr = tt_istream_read_exact(lpStream, payload, want, &rd, S_OK);
            if (SUCCEEDED(hr) && rd >= 4) {
                memcpy(&cp, payload, 4);
                if (rd >= 8) memcpy(&sub, payload + 4, 4);
            }
            break;
        }
        if (FAILED(tt_istream_seek(lpStream, (int64_t)att_len + 2, 1 /* STREAM_SEEK_CUR */))) break;
    }
    if (!mapi_poke_u32(lpulCodepage, cp)) return MAPI_E_INVALID_PARAMETER;
    if (lpulSubCodepage && !mapi_poke_u32(lpulSubCodepage, sub)) return MAPI_E_INVALID_PARAMETER;
    return S_OK;
}

static WINAPI SCODE tt_ScUNCFromLocalPath(LPSTR szLocal, LPSTR szUNC, UINT cchUNC)
{
    if (!szLocal || !szUNC || cchUNC == 0 || !tt_mem_writable(szUNC, cchUNC)) return MAPI_E_INVALID_PARAMETER;
    std::string snap;
    if (!tt_peek_guest_astr(szLocal, snap)) return MAPI_E_INVALID_PARAMETER;
    if (snap.size() >= cchUNC) return MAPI_E_TOO_BIG;
    return tt_poke_copy(szUNC, snap.c_str(), snap.size() + 1) ? S_OK : MAPI_E_INVALID_PARAMETER;
}

static WINAPI SCODE tt_ScLocalPathFromUNC(LPSTR szUNC, LPSTR szLocal, UINT cchLocal)
{
    if (!szUNC || !szLocal || cchLocal == 0 || !tt_mem_writable(szLocal, cchLocal)) return MAPI_E_INVALID_PARAMETER;
    std::string snap;
    if (!tt_peek_guest_astr(szUNC, snap)) return MAPI_E_INVALID_PARAMETER;
    if (snap.size() >= cchLocal) return MAPI_E_TOO_BIG;
    return tt_poke_copy(szLocal, snap.c_str(), snap.size() + 1) ? S_OK : MAPI_E_INVALID_PARAMETER;
}

/* ---- 7. UNKOBJ_* Allocator Helpers ---- */
static WINAPI SCODE tt_UNKOBJ_ScAllocate(LPVOID lpUnkObj, ULONG cb, LPVOID *lppv)
{
    (void)lpUnkObj;
    return mapi_alloc_buffer(cb, lppv);
}

static WINAPI SCODE tt_UNKOBJ_ScAllocateMore(LPVOID lpUnkObj, ULONG cb, LPVOID lpObj, LPVOID *lppv)
{
    (void)lpUnkObj;
    return mapi_alloc_more(cb, lpObj, lppv);
}

static WINAPI void tt_UNKOBJ_Free(LPVOID lpUnkObj, LPVOID lpv)
{
    (void)lpUnkObj;
    if (lpv) mapi_free_buffer(lpv);
}

static WINAPI void tt_UNKOBJ_FreeRows(LPVOID lpUnkObj, SRowSet *lpRows)
{
    (void)lpUnkObj;
    tt_FreeProws(lpRows);
}

static WINAPI SCODE tt_UNKOBJ_ScCOAllocate(LPVOID lpUnkObj, ULONG cb, LPVOID *lppv)
{
    (void)lpUnkObj;
    if (!tt::com_clear(lppv)) return MAPI_E_INVALID_PARAMETER;
    LPVOID p = tt_CoTaskMemAlloc(cb ? cb : 1u);
    if (!p) return MAPI_E_NOT_ENOUGH_MEMORY;
    if (!mapi_poke_ptr(lppv, p)) {
        tt_CoTaskMemFree(p);
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

static WINAPI SCODE tt_UNKOBJ_ScCOReallocate(LPVOID lpUnkObj, ULONG cb, LPVOID *lppv)
{
    (void)lpUnkObj;
    void *old_p = nullptr;
    if (!lppv || !tt_mem_writable(lppv, sizeof(LPVOID)) || !tt_peek_ptr(lppv, &old_p))
        return MAPI_E_INVALID_PARAMETER;
    LPVOID p = tt_CoTaskMemRealloc(old_p, cb);
    if (cb && !p) return MAPI_E_NOT_ENOUGH_MEMORY;
    if (!mapi_poke_ptr(lppv, p)) {
        if (p) tt_CoTaskMemFree(p);
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

static WINAPI void tt_UNKOBJ_COFree(LPVOID lpUnkObj, LPVOID lpv)
{
    (void)lpUnkObj;
    if (lpv) tt_CoTaskMemFree(lpv);
}

static WINAPI SCODE tt_UNKOBJ_ScSzFromIdsAlloc(LPVOID lpUnkObj, HINSTANCE hInst, ULONG ulIds, LPSTR *lppSz, ULONG ulFlags)
{
    (void)lpUnkObj;
    if (!tt::com_clear(lppSz)) return MAPI_E_INVALID_PARAMETER;
    bool uni = (ulFlags & 0x80000000u) != 0;
    if (uni) {
        typedef int (WINAPI *fn_ls_w_t)(HINSTANCE, UINT, LPWSTR, int);
        auto fn = (fn_ls_w_t)MAPI_CACHED_BUILTIN("user32", "LoadStringW");
        WCHAR tmp[512] = {};
        int n = (fn && hInst) ? fn(hInst, (UINT)ulIds, tmp, 512) : 0;
        if (n <= 0) return MAPI_E_NOT_FOUND;
        LPVOID buf = nullptr;
        SCODE sc = mapi_alloc_buffer((ULONG)((n + 1) * sizeof(WCHAR)), &buf);
        if (sc != S_OK) return sc;
        memcpy(buf, tmp, (size_t)(n + 1) * sizeof(WCHAR));
        if (!mapi_poke_ptr(lppSz, (LPSTR)buf)) {
            mapi_free_buffer(buf);
            return MAPI_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
    typedef int (WINAPI *fn_ls_a_t)(HINSTANCE, UINT, LPSTR, int);
    auto fn = (fn_ls_a_t)MAPI_CACHED_BUILTIN("user32", "LoadStringA");
    char tmp[512] = {};
    int n = (fn && hInst) ? fn(hInst, (UINT)ulIds, tmp, 512) : 0;
    if (n <= 0) return MAPI_E_NOT_FOUND;
    LPVOID buf = nullptr;
    SCODE sc = mapi_alloc_buffer((ULONG)(n + 1), &buf);
    if (sc != S_OK) return sc;
    memcpy(buf, tmp, (size_t)(n + 1));
    if (!mapi_poke_ptr(lppSz, (LPSTR)buf)) {
        mapi_free_buffer(buf);
        return MAPI_E_INVALID_PARAMETER;
    }
    return S_OK;
}

/* ---- 8. BMAPI* Visual Basic Simple MAPI Helpers ---- */
static WINAPI ULONG tt_BMAPISendMail(ULONG_PTR lhSession, ULONG_PTR ulUIParam, MapiMessageA *lpMessage,
                                     LPVOID lpRecips, LPVOID lpFiles, ULONG flFlags, ULONG ulReserved)
{
    (void)lpRecips; (void)lpFiles;
    return tt_MAPISendMail(lhSession, ulUIParam, lpMessage, flFlags, ulReserved);
}

static WINAPI ULONG tt_BMAPISaveMail(ULONG_PTR lhSession, ULONG_PTR ulUIParam, MapiMessageA *lpMessage,
                                     LPVOID lpRecips, LPVOID lpFiles, ULONG flFlags, ULONG ulReserved, LPSTR lpszMessageID)
{
    (void)lpRecips; (void)lpFiles;
    return tt_MAPISaveMail(lhSession, ulUIParam, lpMessage, flFlags, ulReserved, lpszMessageID);
}

static WINAPI ULONG tt_BMAPIReadMail(ULONG_PTR *lplMsg, ULONG *lpnRecips, ULONG *lpnFiles,
                                     ULONG_PTR lhSession, ULONG_PTR ulUIParam, LPSTR lpszMessageID,
                                     ULONG flFlags, ULONG ulReserved)
{
    (void)ulUIParam; (void)flFlags; (void)ulReserved;
    if (!mapi_poke_uptr(lplMsg, (ULONG_PTR)0)) return MAPI_E_FAILURE_SIMPLE;
    if (lpnRecips) (void)mapi_poke_u32(lpnRecips, (ULONG)0);
    if (lpnFiles) (void)mapi_poke_u32(lpnFiles, (ULONG)0);
    std::string msgid;
    if (!lpszMessageID || !read_safe_opt_str(lpszMessageID, msgid)) return MAPI_E_INVALID_MESSAGE;
    pthread_mutex_lock(&g_mapi_mu);
    if (lhSession && !g_sessions.count(lhSession)) {
        pthread_mutex_unlock(&g_mapi_mu);
        return MAPI_E_INVALID_SESSION;
    }
    StoredMail copy;
    bool found = false, oom = false;
    for (const auto &m : g_mail_store) {
        if (m.id == msgid) {
            if (!try_copy_mail(copy, m)) oom = true;
            else found = true;
            break;
        }
    }
    ULONG_PTR h = 0;
    if (found) {
        if (!tt::try_hash_insert_probe(g_bmapi_reads)) {
            oom = true;
        } else {
            h = g_next_bmapi_handle++;
            g_bmapi_reads.emplace(h, std::move(copy));
        }
    }
    pthread_mutex_unlock(&g_mapi_mu);
    if (oom) return MAPI_E_INSUFFICIENT_MEMORY;
    if (!found) return MAPI_E_INVALID_MESSAGE;
    if (!mapi_poke_uptr(lplMsg, h)) {
        pthread_mutex_lock(&g_mapi_mu);
        g_bmapi_reads.erase(h);
        pthread_mutex_unlock(&g_mapi_mu);
        return MAPI_E_FAILURE_SIMPLE;
    }
    return MAPI_SUCCESS_SUCCESS;
}

static WINAPI ULONG tt_BMAPIGetReadMail(ULONG_PTR lMsg, MapiMessageA *lpMessage, LPVOID lpRecips,
                                        LPVOID lpFiles, MapiRecipDescA *lpOriginator)
{
    (void)lpRecips; (void)lpFiles; (void)lpOriginator;
    if (!lMsg || !lpMessage || !tt_mem_writable(lpMessage, sizeof(MapiMessageA)))
        return MAPI_E_INVALID_MESSAGE;
    StoredMail copy;
    pthread_mutex_lock(&g_mapi_mu);
    auto it = g_bmapi_reads.find(lMsg);
    if (it == g_bmapi_reads.end()) { pthread_mutex_unlock(&g_mapi_mu); return MAPI_E_INVALID_MESSAGE; }
    copy = std::move(it->second);
    g_bmapi_reads.erase(it);
    pthread_mutex_unlock(&g_mapi_mu);
    if (!mapi_poke_u32(&lpMessage->flFlags, copy.flags) ||
        !mapi_poke_u32(&lpMessage->nRecipCount, (ULONG)0) ||
        !mapi_poke_u32(&lpMessage->nFileCount, (ULONG)0))
        return MAPI_E_INVALID_MESSAGE;
    return MAPI_SUCCESS_SUCCESS;
}

static WINAPI ULONG tt_BMAPIFindNext(ULONG_PTR lhSession, ULONG_PTR ulUIParam, LPSTR lpszMessageType,
                                     LPSTR lpszSeedMessageID, ULONG flFlags, ULONG ulReserved, LPSTR lpszMessageID)
{
    return tt_MAPIFindNext(lhSession, ulUIParam, lpszMessageType, lpszSeedMessageID, flFlags, ulReserved, lpszMessageID);
}

static WINAPI ULONG tt_BMAPIAddress(ULONG_PTR *lplInfo, ULONG_PTR lhSession, ULONG_PTR ulUIParam,
                                    LPSTR lpszCaption, ULONG nEditFields, LPSTR lpszLabels,
                                    ULONG *lpnRecips, LPVOID lpRecips, ULONG flFlags, ULONG ulReserved)
{
    (void)lpszCaption; (void)nEditFields; (void)lpszLabels; (void)lpRecips; (void)flFlags; (void)ulUIParam;
    if (lplInfo) (void)mapi_poke_uptr(lplInfo, (ULONG_PTR)0);
    if (ulReserved != 0) return MAPI_E_FAILURE_SIMPLE;
    if (lhSession) {
        pthread_mutex_lock(&g_mapi_mu);
        bool ok = g_sessions.count(lhSession) != 0;
        pthread_mutex_unlock(&g_mapi_mu);
        if (!ok) return MAPI_E_INVALID_SESSION;
    }
    if (lpnRecips) (void)mapi_poke_u32(lpnRecips, (ULONG)0);
    return MAPI_E_NOT_SUPPORTED_S;
}

static WINAPI ULONG tt_BMAPIGetAddress(ULONG_PTR lInfo, ULONG nRecips, LPVOID lpRecips)
{
    (void)lpRecips;
    if (!lInfo && nRecips > 0) return MAPI_E_FAILURE_SIMPLE;
    return MAPI_E_NOT_SUPPORTED_S;
}

static WINAPI ULONG tt_BMAPIDetails(ULONG_PTR lhSession, ULONG_PTR ulUIParam, MapiRecipDescA *lpRecip,
                                    ULONG flFlags, ULONG ulReserved)
{
    return tt_MAPIDetails(lhSession, ulUIParam, lpRecip, flFlags, ulReserved);
}

static WINAPI ULONG tt_BMAPIResolveName(ULONG_PTR lhSession, ULONG_PTR ulUIParam, LPSTR lpszName,
                                        ULONG flFlags, ULONG ulReserved, MapiRecipDescA **lppRecip)
{
    return tt_MAPIResolveName(lhSession, ulUIParam, lpszName, flFlags, ulReserved, lppRecip);
}

/* ---- 9. CMC 1.0 APIs ---- */
static WINAPI ULONG tt_cmc_logon(LPSTR service, LPSTR user, LPSTR password, LPSTR charset,
                                 ULONG ui_id, USHORT version, ULONG flags, ULONG *session, LPVOID ext)
{
    (void)service; (void)user; (void)password; (void)charset; (void)ui_id; (void)flags; (void)ext;
    if (!mapi_poke_u32(session, (ULONG)0)) return CMC_E_INVALID_PARAM_CODE;
    if (version > 100u) return CMC_E_UNSUPPORTED_VERSION;
    pthread_mutex_lock(&g_mapi_mu);
    if (!tt::try_hash_insert_probe(g_sessions)) {
        pthread_mutex_unlock(&g_mapi_mu);
        return CMC_E_INSUFFICIENT_MEM;
    }
    ULONG_PTR s = g_next_session++;
    g_sessions.insert(s);
    pthread_mutex_unlock(&g_mapi_mu);
    if (!mapi_poke_u32(session, (ULONG)s)) {
        pthread_mutex_lock(&g_mapi_mu);
        g_sessions.erase(s);
        pthread_mutex_unlock(&g_mapi_mu);
        return CMC_E_INVALID_PARAM_CODE;
    }
    return CMC_SUCCESS_CODE;
}

static WINAPI ULONG tt_cmc_logoff(ULONG session, ULONG ui_id, ULONG flags, LPVOID ext)
{
    (void)ui_id; (void)flags; (void)ext;
    if (!session) return CMC_E_INVALID_SESSION_CODE;
    pthread_mutex_lock(&g_mapi_mu);
    size_t erased = g_sessions.erase((ULONG_PTR)session);
    pthread_mutex_unlock(&g_mapi_mu);
    return erased ? CMC_SUCCESS_CODE : CMC_E_INVALID_SESSION_CODE;
}

static WINAPI ULONG tt_cmc_free(LPVOID memory)
{
    if (!memory) return CMC_SUCCESS_CODE;
    return mapi_free_buffer(memory) == S_OK ? CMC_SUCCESS_CODE : CMC_E_INVALID_MEMORY_CODE;
}

static WINAPI ULONG tt_cmc_list(ULONG session, LPSTR msg_type, ULONG flags, CMC_counted_string_ *seed,
                                ULONG *count, ULONG ui_id, CMC_message_summary_ **result, LPVOID ext)
{
    (void)seed; (void)ui_id; (void)ext;
    if (!count || !tt_mem_writable(count, sizeof(ULONG))) return CMC_E_INVALID_PARAM_CODE;
    bool count_only = (flags & 4u) != 0; /* CMC_LIST_COUNT_ONLY */
    if (!count_only && (!result || !tt_mem_writable(result, sizeof(void *)))) return CMC_E_INVALID_PARAM_CODE;
    uint32_t req_count = 0;
    if (!tt_peek_u32(count, &req_count)) return CMC_E_INVALID_PARAM_CODE;
    if (result) (void)tt::com_clear(result);
    std::string mtype;
    if (!read_safe_opt_str(msg_type, mtype)) return CMC_E_INVALID_PARAM_CODE;
    std::vector<StoredMail> matches;
    pthread_mutex_lock(&g_mapi_mu);
    if (!g_sessions.count((ULONG_PTR)session)) { pthread_mutex_unlock(&g_mapi_mu); return CMC_E_INVALID_SESSION_CODE; }
    bool oom = false;
    for (const auto &m : g_mail_store) {
        if (!mtype.empty() && m.msg_type != mtype) continue;
        StoredMail copy;
        if (!try_copy_mail(copy, m) || !tt::try_vec_grow(matches, matches.size() + 1u)) {
            oom = true;
            break;
        }
        matches.push_back(std::move(copy));
    }
    pthread_mutex_unlock(&g_mapi_mu);
    if (oom) return CMC_E_INSUFFICIENT_MEM;
    ULONG want = (req_count && req_count < matches.size()) ? req_count : (ULONG)matches.size();
    if (!mapi_poke_u32(count, want)) return CMC_E_INVALID_PARAM_CODE;
    if (count_only || want == 0) return CMC_SUCCESS_CODE;
    LPVOID base = nullptr;
    if (mapi_alloc_buffer((ULONG)(want * sizeof(CMC_message_summary_)), &base) != S_OK)
        return CMC_E_INSUFFICIENT_MEM;
    CMC_message_summary_ *arr = (CMC_message_summary_ *)base;
    for (ULONG i = 0; i < want; i++) {
        LPVOID refp = nullptr, subp = nullptr;
        size_t idlen = matches[i].id.size();
        if (mapi_alloc_more((ULONG)(sizeof(ULONG) + idlen + 1), base, &refp) == S_OK) {
            CMC_counted_string_ *cs = (CMC_counted_string_ *)refp;
            cs->length = (ULONG)idlen;
            memcpy(cs->string, matches[i].id.c_str(), idlen + 1);
            arr[i].message_reference = cs;
        }
        if (!matches[i].subject.empty() &&
            mapi_alloc_more((ULONG)(matches[i].subject.size() + 1), base, &subp) == S_OK) {
            memcpy(subp, matches[i].subject.c_str(), matches[i].subject.size() + 1);
            arr[i].subject = (LPSTR)subp;
        }
        arr[i].byte_length = (ULONG)matches[i].note.size();
        arr[i].summary_flags = (i + 1 == want) ? 0x80000000u : 0u; /* CMC_SUM_LAST_ELEMENT */
    }
    if (!mapi_poke_ptr(result, arr)) {
        mapi_free_buffer(base);
        return CMC_E_INVALID_PARAM_CODE;
    }
    return CMC_SUCCESS_CODE;
}

static WINAPI ULONG tt_cmc_read(ULONG session, CMC_counted_string_ *msg_ref, ULONG flags,
                                CMC_message_ **message, ULONG ui_id, LPVOID ext)
{
    (void)flags; (void)ui_id; (void)ext;
    if (!msg_ref || !tt::com_clear(message)) return CMC_E_INVALID_PARAM_CODE;
    if (!tt_mem_readable(msg_ref, sizeof(ULONG))) return CMC_E_INVALID_MSG_REF;
    ULONG idlen = msg_ref->length;
    if (idlen == 0 || idlen > 256 || !tt_mem_readable(msg_ref->string, idlen)) return CMC_E_INVALID_MSG_REF;
    std::string id(msg_ref->string, idlen);
    StoredMail copy;
    bool found = false, oom = false;
    pthread_mutex_lock(&g_mapi_mu);
    if (!g_sessions.count((ULONG_PTR)session)) { pthread_mutex_unlock(&g_mapi_mu); return CMC_E_INVALID_SESSION_CODE; }
    for (const auto &m : g_mail_store) {
        if (m.id == id) {
            if (!try_copy_mail(copy, m)) oom = true;
            else found = true;
            break;
        }
    }
    pthread_mutex_unlock(&g_mapi_mu);
    if (oom) return CMC_E_INSUFFICIENT_MEM;
    if (!found) return CMC_E_INVALID_MSG_REF;
    LPVOID base = nullptr;
    if (mapi_alloc_buffer(sizeof(CMC_message_), &base) != S_OK) return CMC_E_INSUFFICIENT_MEM;
    CMC_message_ *out = (CMC_message_ *)base;
    auto dup_s = [&](const std::string &s) -> LPSTR {
        if (s.empty()) return nullptr;
        LPVOID p = nullptr;
        if (mapi_alloc_more((ULONG)(s.size() + 1), base, &p) != S_OK) return nullptr;
        memcpy(p, s.c_str(), s.size() + 1);
        return (LPSTR)p;
    };
    out->subject = dup_s(copy.subject);
    out->text_note = dup_s(copy.note);
    out->message_type = dup_s(copy.msg_type);
    out->message_flags = 0x80000000u;
    if (!mapi_poke_ptr(message, out)) {
        mapi_free_buffer(base);
        return CMC_E_INVALID_PARAM_CODE;
    }
    return CMC_SUCCESS_CODE;
}

static WINAPI ULONG tt_cmc_act_on(ULONG session, CMC_counted_string_ *msg_ref, LONG operation,
                                  ULONG flags, ULONG ui_id, LPVOID ext)
{
    (void)flags; (void)ui_id; (void)ext;
    if (!msg_ref || !tt_mem_readable(msg_ref, sizeof(ULONG))) return CMC_E_INVALID_MSG_REF;
    ULONG idlen = msg_ref->length;
    if (idlen == 0 || idlen > 256 || !tt_mem_readable(msg_ref->string, idlen)) return CMC_E_INVALID_MSG_REF;
    std::string id(msg_ref->string, idlen);
    pthread_mutex_lock(&g_mapi_mu);
    if (!g_sessions.count((ULONG_PTR)session)) { pthread_mutex_unlock(&g_mapi_mu); return CMC_E_INVALID_SESSION_CODE; }
    if (operation == 1) { /* CMC_ACT_ON_DELETE */
        for (auto it = g_mail_store.begin(); it != g_mail_store.end(); ++it) {
            if (it->id == id) { g_mail_store.erase(it); pthread_mutex_unlock(&g_mapi_mu); return CMC_SUCCESS_CODE; }
        }
        pthread_mutex_unlock(&g_mapi_mu);
        return CMC_E_INVALID_MSG_REF;
    }
    pthread_mutex_unlock(&g_mapi_mu);
    return 30; /* CMC_E_UNSUPPORTED_ACTION */
}

static WINAPI ULONG tt_cmc_look_up(ULONG session, CMC_recipient_ *recip_in, ULONG flags, ULONG ui_id,
                                   ULONG *count, CMC_recipient_ **recip_out, LPVOID ext)
{
    (void)flags; (void)ui_id; (void)ext;
    if (!recip_in || !count || !recip_out || !tt_mem_readable(recip_in, sizeof(CMC_recipient_)) ||
        !tt_mem_writable(count, sizeof(ULONG)) || !tt_mem_writable(recip_out, sizeof(void *)))
        return CMC_E_INVALID_PARAM_CODE;
    if (!mapi_poke_u32(count, (ULONG)0) || !tt::com_clear(recip_out))
        return CMC_E_INVALID_PARAM_CODE;
    std::string name;
    if (!recip_in->name || !read_safe_opt_str(recip_in->name, name)) return CMC_E_INVALID_PARAM_CODE;
    pthread_mutex_lock(&g_mapi_mu);
    bool ok = g_sessions.count((ULONG_PTR)session) != 0;
    pthread_mutex_unlock(&g_mapi_mu);
    if (!ok) return CMC_E_INVALID_SESSION_CODE;
    LPVOID base = nullptr;
    if (mapi_alloc_buffer(sizeof(CMC_recipient_), &base) != S_OK) return CMC_E_INSUFFICIENT_MEM;
    CMC_recipient_ *r = (CMC_recipient_ *)base;
    LPVOID nbuf = nullptr, abuf = nullptr;
    if (mapi_alloc_more((ULONG)(name.size() + 1), base, &nbuf) != S_OK ||
        mapi_alloc_more((ULONG)(name.size() + 6), base, &abuf) != S_OK) {
        mapi_free_buffer(base);
        return CMC_E_INSUFFICIENT_MEM;
    }
    memcpy(nbuf, name.c_str(), name.size() + 1);
    snprintf((char *)abuf, name.size() + 6, "SMTP:%s", name.c_str());
    r->name = (LPSTR)nbuf;
    r->name_type = 1; /* CMC_TYPE_INDIVIDUAL */
    r->address = (LPSTR)abuf;
    r->role = recip_in->role;
    r->recip_flags = 0x80000000u; /* CMC_RECIP_LAST_ELEMENT */
    if (!mapi_poke_ptr(recip_out, r)) {
        mapi_free_buffer(base);
        return CMC_E_INVALID_PARAM_CODE;
    }
    if (!mapi_poke_u32(count, (ULONG)1)) {
        (void)tt::com_clear(recip_out);
        mapi_free_buffer(base);
        return CMC_E_INVALID_PARAM_CODE;
    }
    return CMC_SUCCESS_CODE;
}

static WINAPI ULONG tt_cmc_send(ULONG session, CMC_message_ *message, ULONG send_flags, ULONG ui_id, LPVOID ext)
{
    (void)send_flags; (void)ui_id; (void)ext;
    if (!message || !tt_mem_readable(message, sizeof(CMC_message_))) return CMC_E_INVALID_PARAM_CODE;
    pthread_mutex_lock(&g_mapi_mu);
    bool ok = g_sessions.count((ULONG_PTR)session) != 0;
    pthread_mutex_unlock(&g_mapi_mu);
    if (!ok) return CMC_E_INVALID_SESSION_CODE;
    return CMC_E_NOT_SUPPORTED;
}

static WINAPI ULONG tt_cmc_send_documents(LPSTR recips, LPSTR subject, LPSTR text_note, ULONG flags,
                                          LPSTR file_paths, LPSTR file_names, LPSTR delim, ULONG ui_id)
{
    (void)flags; (void)ui_id;
    std::string s;
    if (!read_safe_opt_str(recips, s) || !read_safe_opt_str(subject, s) ||
        !read_safe_opt_str(text_note, s) || !read_safe_opt_str(file_paths, s) ||
        !read_safe_opt_str(file_names, s) || !read_safe_opt_str(delim, s))
        return CMC_E_INVALID_PARAM_CODE;
    return CMC_E_NOT_SUPPORTED;
}

/* ---- 10. Misc MAPI Form / Wizard / Provider / Outlook Exports ---- */
static WINAPI HRESULT tt_MAPIOpenFormMgr(void *pSession, void **ppmgr)
{
    if (!tt::com_clear(ppmgr)) return MAPI_E_INVALID_PARAMETER;
    if (!tt_probe_com_iface(pSession, 3, true)) return MAPI_E_INVALID_PARAMETER;
    return MAPI_E_NO_SUPPORT;
}

static WINAPI HRESULT tt_LaunchWizard(HWND hParentWnd, ULONG ulFlags, LPCSTR *lppszServices,
                                      ULONG cchBufMax, LPSTR lpszNewProfile)
{
    (void)hParentWnd; (void)ulFlags; (void)lppszServices;
    if (lpszNewProfile && cchBufMax > 0) {
        if (!tt_mem_writable(lpszNewProfile, cchBufMax) || !tt_probe_poke_u8(lpszNewProfile, 0))
            return MAPI_E_INVALID_PARAMETER;
    }
    return MAPI_E_NO_SUPPORT;
}

static WINAPI HRESULT tt_PRProviderInit(HINSTANCE hInst, void *lpMalloc, PFN_ALLOCATEBUFFER lpAlloc,
                                        PFN_ALLOCATEMORE lpMore, PFN_FREEBUFFER lpFree, ULONG ulFlags,
                                        ULONG ulMapiVer, ULONG *lpulProvVer, void **lppProvider)
{
    (void)hInst; (void)lpMalloc; (void)lpAlloc; (void)lpMore; (void)lpFree; (void)ulFlags; (void)ulMapiVer;
    if (!lppProvider || !tt_mem_writable(lppProvider, sizeof(void *))) return MAPI_E_INVALID_PARAMETER;
    if (lpulProvVer && !tt_mem_writable(lpulProvVer, sizeof(ULONG))) return MAPI_E_INVALID_PARAMETER;
    if (!tt::com_clear(lppProvider)) return MAPI_E_INVALID_PARAMETER;
    if (lpulProvVer && !mapi_poke_u32(lpulProvVer, (ULONG)0x00010010u)) return MAPI_E_INVALID_PARAMETER;
    return MAPI_E_NO_SUPPORT;
}

static WINAPI SCODE tt_ScMAPIXFromSMAPI(ULONG_PTR lhSimpleSession, ULONG ulFlags, const GUID *lpInterface, void **lppSession)
{
    (void)ulFlags; (void)lpInterface;
    if (!lppSession || !tt::com_clear(lppSession)) return MAPI_E_INVALID_PARAMETER;
    if (!lhSimpleSession) return MAPI_E_INVALID_PARAMETER;
    pthread_mutex_lock(&g_mapi_mu);
    bool ok = g_sessions.count(lhSimpleSession) != 0;
    pthread_mutex_unlock(&g_mapi_mu);
    return ok ? MAPI_E_NO_SUPPORT : MAPI_E_INVALID_OBJECT;
}

static WINAPI SCODE tt_ScMAPIXFromCMC(ULONG ulSessionId, ULONG ulFlags, const GUID *lpInterface, void **lppSession)
{
    return tt_ScMAPIXFromSMAPI((ULONG_PTR)ulSessionId, ulFlags, lpInterface, lppSession);
}

static WINAPI HRESULT tt_HrGetOmiProvidersFlags(DWORD dwFlags, DWORD *lpdwProviderFlags)
{
    (void)dwFlags;
    DWORD v = g_omi_flags_valid.load(std::memory_order_acquire) ? g_omi_flags.load(std::memory_order_acquire) : 0;
    return mapi_poke_u32(lpdwProviderFlags, v) ? S_OK : MAPI_E_INVALID_PARAMETER;
}

static WINAPI HRESULT tt_HrSetOmiProvidersFlagsInvalid(DWORD dwFlags)
{
    g_omi_flags.store(dwFlags, std::memory_order_release);
    g_omi_flags_valid.store(false, std::memory_order_release);
    return S_OK;
}

static WINAPI ULONG tt_GetOutlookVersion(void)
{
    return g_mapi_init_count > 0 ? 0 : 0;
}

static WINAPI HRESULT tt_FixMAPI(void)
{
    pthread_mutex_lock(&g_mapi_mu);
    int inited = g_mapi_init_count;
    pthread_mutex_unlock(&g_mapi_mu);
    return inited >= 0 ? S_OK : MAPI_E_CALL_FAILED;
}

/* ---- Shared export list macro (shared cleanly between mapi32 and mapistub) ---- */
#define MAPI_COMMON_EXPORTS \
    TT_X(MAPILogonEx), { "MAPILogonEx@20", (void *)tt_MAPILogonEx }, \
    TT_X(MAPIAllocateBuffer), { "MAPIAllocateBuffer@8", (void *)tt_MAPIAllocateBuffer }, \
    TT_X(MAPIAllocateMore), { "MAPIAllocateMore@12", (void *)tt_MAPIAllocateMore }, \
    TT_X(MAPIFreeBuffer), { "MAPIFreeBuffer@4", (void *)tt_MAPIFreeBuffer }, \
    TT_X(MAPIAdminProfiles), { "MAPIAdminProfiles@8", (void *)tt_MAPIAdminProfiles }, \
    TT_X(MAPIInitialize), { "MAPIInitialize@4", (void *)tt_MAPIInitialize }, \
    TT_X(MAPIUninitialize), { "MAPIUninitialize@0", (void *)tt_MAPIUninitialize }, \
    TT_X(PRProviderInit), \
    { "LAUNCHWIZARD", (void *)tt_LaunchWizard }, { "LaunchWizard@20", (void *)tt_LaunchWizard }, \
    { "DllCanUnloadNow", (void *)tt_mapi_DllCanUnloadNow }, \
    TT_X(MAPIOpenFormMgr), { "MAPIOpenFormMgr@8", (void *)tt_MAPIOpenFormMgr }, \
    TT_X(MAPIOpenLocalFormContainer), { "MAPIOpenLocalFormContainer@4", (void *)tt_MAPIOpenLocalFormContainer }, \
    { "ScInitMapiUtil@4", (void *)tt_ScInitMapiUtil }, \
    { "DeinitMapiUtil@0", (void *)tt_DeinitMapiUtil }, \
    { "ScGenerateMuid@4", (void *)tt_ScGenerateMuid }, \
    { "HrAllocAdviseSink@12", (void *)tt_HrAllocAdviseSink }, \
    { "WrapProgress@20", (void *)tt_WrapProgress }, \
    { "HrThisThreadAdviseSink@8", (void *)tt_HrThisThreadAdviseSink }, \
    { "ScBinFromHexBounded@12", (void *)tt_ScBinFromHexBounded }, \
    { "FBinFromHex@8", (void *)tt_FBinFromHex }, \
    { "HexFromBin@12", (void *)tt_HexFromBin }, \
    { "BuildDisplayTable@40", (void *)tt_BuildDisplayTable }, \
    { "SwapPlong@8", (void *)tt_SwapPlong }, \
    { "SwapPword@8", (void *)tt_SwapPword }, \
    { "MAPIInitIdle@4", (void *)tt_MAPIInitIdle }, \
    { "MAPIDeinitIdle@0", (void *)tt_MAPIDeinitIdle }, \
    { "InstallFilterHook@4", (void *)tt_InstallFilterHook }, \
    { "FtgRegisterIdleRoutine@20", (void *)tt_FtgRegisterIdleRoutine }, \
    { "EnableIdleRoutine@8", (void *)tt_EnableIdleRoutine }, \
    { "DeregisterIdleRoutine@4", (void *)tt_DeregisterIdleRoutine }, \
    { "ChangeIdleRoutine@28", (void *)tt_ChangeIdleRoutine }, \
    { "MAPIGetDefaultMalloc@0", (void *)tt_MAPIGetDefaultMalloc }, \
    { "CreateIProp@24", (void *)tt_CreateIProp }, \
    { "CreateTable@36", (void *)tt_CreateTable }, \
    { "MNLS_lstrlenW@4", (void *)tt_MNLS_lstrlenW }, \
    { "MNLS_lstrcmpW@8", (void *)tt_MNLS_lstrcmpW }, \
    { "MNLS_lstrcpyW@8", (void *)tt_MNLS_lstrcpyW }, \
    { "MNLS_CompareStringW@24", (void *)tt_MNLS_CompareStringW }, \
    { "MNLS_MultiByteToWideChar@24", (void *)tt_mapi_MultiByteToWideChar }, \
    { "MNLS_WideCharToMultiByte@32", (void *)tt_mapi_WideCharToMultiByte }, \
    { "MNLS_IsBadStringPtrW@8", (void *)tt_mapi_IsBadStringPtrW }, \
    { "FEqualNames@8", (void *)tt_FEqualNames }, \
    { "WrapStoreEntryID@24", (void *)tt_WrapStoreEntryID }, \
    { "IsBadBoundedStringPtr@8", (void *)tt_IsBadBoundedStringPtr }, \
    { "HrQueryAllRows@24", (void *)tt_HrQueryAllRows }, \
    { "PropCopyMore@16", (void *)tt_PropCopyMore }, \
    { "UlPropSize@4", (void *)tt_UlPropSize }, \
    { "FPropContainsProp@12", (void *)tt_FPropContainsProp }, \
    { "FPropCompareProp@12", (void *)tt_FPropCompareProp }, \
    { "LPropCompareProp@8", (void *)tt_LPropCompareProp }, \
    { "HrAddColumns@16", (void *)tt_HrAddColumns }, \
    { "HrAddColumnsEx@20", (void *)tt_HrAddColumnsEx }, \
    { "FtAddFt@16", (void *)tt_FtAddFt }, \
    { "FtAdcFt@20", (void *)tt_FtAdcFt }, \
    { "FtSubFt@16", (void *)tt_FtSubFt }, \
    { "FtMulDw@12", (void *)tt_FtMulDw }, \
    { "FtMulDwDw@8", (void *)tt_FtMulDwDw }, \
    { "FtNegFt@8", (void *)tt_FtNegFt }, \
    { "FtDivFtBogus@20", (void *)tt_FtDivFtBogus }, \
    { "UlAddRef@4", (void *)tt_UlAddRef }, \
    { "UlRelease@4", (void *)tt_UlRelease }, \
    { "SzFindCh@8", (void *)tt_SzFindCh }, \
    { "SzFindLastCh@8", (void *)tt_SzFindLastCh }, \
    { "SzFindSz@8", (void *)tt_SzFindSz }, \
    { "UFromSz@4", (void *)tt_UFromSz }, \
    { "HrGetOneProp@12", (void *)tt_HrGetOneProp }, \
    { "HrSetOneProp@8", (void *)tt_HrSetOneProp }, \
    { "FPropExists@8", (void *)tt_FPropExists }, \
    { "PpropFindProp@12", (void *)tt_PpropFindProp }, \
    { "FreePadrlist@4", (void *)tt_FreePadrlist }, \
    { "FreeProws@4", (void *)tt_FreeProws }, \
    { "HrSzFromEntryID@12", (void *)tt_HrSzFromEntryID }, \
    { "HrEntryIDFromSz@12", (void *)tt_HrEntryIDFromSz }, \
    { "HrComposeEID@28", (void *)tt_HrComposeEID }, \
    { "HrDecomposeEID@28", (void *)tt_HrDecomposeEID }, \
    { "HrComposeMsgID@24", (void *)tt_HrComposeMsgID }, \
    { "HrDecomposeMsgID@24", (void *)tt_HrDecomposeMsgID }, \
    TT_X(OpenStreamOnFile), { "OpenStreamOnFile@24", (void *)tt_OpenStreamOnFile }, \
    TT_X(OpenTnefStream), { "OpenTnefStream@28", (void *)tt_OpenTnefStream }, \
    TT_X(OpenTnefStreamEx), { "OpenTnefStreamEx@32", (void *)tt_OpenTnefStreamEx }, \
    TT_X(GetTnefStreamCodepage), { "GetTnefStreamCodepage@12", (void *)tt_GetTnefStreamCodepage }, \
    { "UlFromSzHex@4", (void *)tt_UlFromSzHex }, \
    { "UNKOBJ_ScAllocate@12", (void *)tt_UNKOBJ_ScAllocate }, \
    { "UNKOBJ_ScAllocateMore@16", (void *)tt_UNKOBJ_ScAllocateMore }, \
    { "UNKOBJ_Free@8", (void *)tt_UNKOBJ_Free }, \
    { "UNKOBJ_FreeRows@8", (void *)tt_UNKOBJ_FreeRows }, \
    { "UNKOBJ_ScCOAllocate@12", (void *)tt_UNKOBJ_ScCOAllocate }, \
    { "UNKOBJ_ScCOReallocate@12", (void *)tt_UNKOBJ_ScCOReallocate }, \
    { "UNKOBJ_COFree@8", (void *)tt_UNKOBJ_COFree }, \
    { "UNKOBJ_ScSzFromIdsAlloc@20", (void *)tt_UNKOBJ_ScSzFromIdsAlloc }, \
    { "ScCountNotifications@12", (void *)tt_ScCountNotifications }, \
    { "ScCopyNotifications@16", (void *)tt_ScCopyNotifications }, \
    { "ScRelocNotifications@20", (void *)tt_ScRelocNotifications }, \
    { "ScCountProps@12", (void *)tt_ScCountProps }, \
    { "ScCopyProps@16", (void *)tt_ScCopyProps }, \
    { "ScRelocProps@20", (void *)tt_ScRelocProps }, \
    { "LpValFindProp@12", (void *)tt_LpValFindProp }, \
    { "ScDupPropset@16", (void *)tt_ScDupPropset }, \
    { "FBadRglpszA@8", (void *)tt_FBadRglpszA }, \
    { "FBadRglpszW@8", (void *)tt_FBadRglpszW }, \
    { "FBadRowSet@4", (void *)tt_FBadRowSet }, \
    { "FBadRglpNameID@8", (void *)tt_FBadRglpNameID }, \
    { "FBadPropTag@4", (void *)tt_FBadPropTag }, \
    { "FBadRow@4", (void *)tt_FBadRow }, \
    { "FBadProp@4", (void *)tt_FBadProp }, \
    { "FBadColumnSet@4", (void *)tt_FBadColumnSet }, \
    TT_X(RTFSync), { "RTFSync@12", (void *)tt_RTFSync }, \
    TT_X(WrapCompressedRTFStream), { "WrapCompressedRTFStream@12", (void *)tt_WrapCompressedRTFStream }, \
    { "__ValidateParameters@8", (void *)tt___ValidateParameters }, \
    { "__CPPValidateParameters@8", (void *)tt___CPPValidateParameters }, \
    { "FBadSortOrderSet@4", (void *)tt_FBadSortOrderSet }, \
    { "FBadEntryList@4", (void *)tt_FBadEntryList }, \
    { "FBadRestriction@4", (void *)tt_FBadRestriction }, \
    { "ScUNCFromLocalPath@12", (void *)tt_ScUNCFromLocalPath }, \
    { "ScLocalPathFromUNC@12", (void *)tt_ScLocalPathFromUNC }, \
    { "HrIStorageFromStream@16", (void *)tt_HrIStorageFromStream }, \
    { "HrValidateIPMSubtree@20", (void *)tt_HrValidateIPMSubtree }, \
    { "OpenIMsgSession@12", (void *)tt_OpenIMsgSession }, \
    { "CloseIMsgSession@4", (void *)tt_CloseIMsgSession }, \
    { "OpenIMsgOnIStg@44", (void *)tt_OpenIMsgOnIStg }, \
    { "SetAttribIMsgOnIStg@16", (void *)tt_SetAttribIMsgOnIStg }, \
    { "GetAttribIMsgOnIStg@12", (void *)tt_GetAttribIMsgOnIStg }, \
    { "MapStorageSCode@4", (void *)tt_MapStorageSCode }, \
    TT_X(ScMAPIXFromCMC), TT_X(ScMAPIXFromSMAPI), \
    { "EncodeID@12", (void *)tt_EncodeID }, \
    { "FDecodeID@12", (void *)tt_FDecodeID }, \
    { "CchOfEncoding@4", (void *)tt_CchOfEncoding }, \
    { "CbOfEncoded@4", (void *)tt_CbOfEncoded }, \
    TT_X(MAPISendDocuments), TT_X(MAPILogon), TT_X(MAPILogoff), \
    TT_X(MAPISendMail), TT_X(MAPISaveMail), TT_X(MAPIReadMail), \
    TT_X(MAPIFindNext), TT_X(MAPIDeleteMail), TT_X(MAPIAddress), \
    TT_X(MAPIDetails), TT_X(MAPIResolveName), \
    TT_X(BMAPISendMail), TT_X(BMAPISaveMail), TT_X(BMAPIReadMail), \
    TT_X(BMAPIGetReadMail), TT_X(BMAPIFindNext), TT_X(BMAPIAddress), \
    TT_X(BMAPIGetAddress), TT_X(BMAPIDetails), TT_X(BMAPIResolveName), \
    TT_X(cmc_act_on), TT_X(cmc_free), TT_X(cmc_list), \
    TT_X(cmc_logoff), TT_X(cmc_logon), TT_X(cmc_look_up), \
    TT_X(cmc_query_configuration), TT_X(cmc_read), TT_X(cmc_send), \
    TT_X(cmc_send_documents), \
    { "HrDispatchNotifications@4", (void *)tt_HrDispatchNotifications }, \
    { "HrValidateParameters@8", (void *)tt_HrValidateParameters }, \
    { "ScCreateConversationIndex@16", (void *)tt_ScCreateConversationIndex }, \
    TT_X(HrGetOmiProvidersFlags), { "HrGetOmiProvidersFlags@8", (void *)tt_HrGetOmiProvidersFlags }, \
    TT_X(HrSetOmiProvidersFlagsInvalid), { "HrSetOmiProvidersFlagsInvalid@4", (void *)tt_HrSetOmiProvidersFlagsInvalid }, \
    TT_X(GetOutlookVersion), { "GetOutlookVersion@0", (void *)tt_GetOutlookVersion }, \
    TT_X(FixMAPI), { "FixMAPI@0", (void *)tt_FixMAPI }, \
    TT_X(FGetComponentPath), { "FGetComponentPath@20", (void *)tt_FGetComponentPath }, \
    TT_X(MAPISendMailW)

TT_EXPORTS("mapi32", mapi32,
    MAPI_COMMON_EXPORTS,
    { "DllGetClassObject", (void *)tt_mapi_DllGetClassObject })

TT_EXPORTS("mapistub", mapistub,
    MAPI_COMMON_EXPORTS)
