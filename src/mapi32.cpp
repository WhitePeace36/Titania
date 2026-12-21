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
#include "util/guest_probe.h"
#include "nls.h"
#include "com.h"
#include "oleauto.h"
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
#include <map>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

/* Resolve kernel32 NLS helpers via tt_builtin_lookup */
template <class F> static inline F mapi_k32(const char *n) { return (F)tt_builtin_lookup("kernel32", n); }

namespace tt_mapi {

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
static constexpr SCODE MAPI_W_ERRORS_RETURNED     = (SCODE)0x00040380;

static constexpr ULONG CMC_E_NOT_SUPPORTED        = 21;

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
TT_GUID(IID_IMalloc_,       0x00000002, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IStream_,       0x0000000C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ISequentialStream_, 0x0C733A30, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);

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
static constexpr size_t MAX_MAPI_STREAM_BYTES = 64u << 20; /* 64 MiB safety cap */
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

static SCODE mapi_alloc_buffer(ULONG cbSize, LPVOID *lppBuffer)
{
    if (!lppBuffer || !tt_mem_writable(lppBuffer, sizeof(LPVOID)))
        return MAPI_E_INVALID_PARAMETER;
    *lppBuffer = nullptr;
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
    pthread_mutex_lock(&g_alloc_mu);
    g_live_allocs.insert(user);
    pthread_mutex_unlock(&g_alloc_mu);
    *lppBuffer = user;
    return S_OK;
}

static SCODE mapi_alloc_more(ULONG cbSize, LPVOID lpObject, LPVOID *lppBuffer)
{
    if (!lppBuffer || !tt_mem_writable(lppBuffer, sizeof(LPVOID)))
        return MAPI_E_INVALID_PARAMETER;
    *lppBuffer = nullptr;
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
    MapiAllocHdr *parent = ((MapiAllocHdr *)lpObject) - 1;
    hdr->next = parent->next;
    parent->next = hdr;
    void *user = (void *)(hdr + 1);
    g_live_allocs.insert(user);
    pthread_mutex_unlock(&g_alloc_mu);

    *lppBuffer = user;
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
    std::vector<MapiAllocHdr *> to_free;
    while (cur && cur->magic == MAPI_ALLOC_MAGIC) {
        MapiAllocHdr *nxt = cur->next;
        cur->magic = 0;
        cur->next = nullptr;
        cur->is_root = 0;
        g_live_allocs.erase((void *)(cur + 1));
        to_free.push_back(cur);
        cur = nxt;
    }
    pthread_mutex_unlock(&g_alloc_mu);
    for (MapiAllocHdr *p : to_free)
        tt_heap_free(p);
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
        if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        const GUID *p = tt_refiid_ptr(riid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
        GUID g; memcpy(&g, p, sizeof g);
        if (g == IID_IUnknown || g == IID_IMalloc_) {
            *ppv = static_cast<IMalloc_ *>(this);
            return S_OK;
        }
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
    if (!p || !tt_mem_readable(p, sizeof(SPropValue))) return 0;
    USHORT pt = PROP_TYPE(p->ulPropTag);
    switch (pt) {
    case PT_UNSPECIFIED: case PT_NULL: case PT_OBJECT: return 0;
    case PT_I2: case PT_BOOLEAN: return sizeof(SHORT);
    case PT_LONG: case PT_ERROR: return sizeof(LONG);
    case PT_R4: return sizeof(float);
    case PT_DOUBLE: case PT_APPTIME: return sizeof(DOUBLE);
    case PT_CURRENCY: case PT_I8: return sizeof(LONGLONG);
    case PT_SYSTIME: return sizeof(MapiFileTime);
    case PT_CLSID: return p->Value.lpguid ? sizeof(GUID) : 0;
    case PT_STRING8: {
        if (!p->Value.lpszA) return 0;
        size_t len = 0;
        if (!tt_safe_cstrnlen(p->Value.lpszA, 1u << 20, &len)) return 0;
        return (ULONG)(len + 1);
    }
    case PT_UNICODE: {
        if (!p->Value.lpszW) return 0;
        size_t len = 0;
        if (!tt_safe_cwcsnlen(p->Value.lpszW, 1u << 20, &len)) return 0;
        return (ULONG)((len + 1) * sizeof(WCHAR));
    }
    case PT_BINARY: return p->Value.bin.cb;
    default:
        if (pt & MV_FLAG) {
            USHORT base = pt & (USHORT)~(MV_FLAG | MV_INSTANCE);
            ULONG c = p->Value.MVl.cValues;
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
            case PT_BINARY:
                if (!c) return 0;
                if (!p->Value.MVbin.lpbin || !checked_mul_sz(c, sizeof(SBinary), &bytes) || !tt_mem_readable(p->Value.MVbin.lpbin, bytes)) return 0;
                for (ULONG i = 0; i < c; i++) {
                    if (__builtin_add_overflow(total, p->Value.MVbin.lpbin[i].cb, &total)) return 0;
                }
                return total;
            case PT_STRING8:
                if (!c) return 0;
                if (!p->Value.MVszA.lppszA || !checked_mul_sz(c, sizeof(LPSTR), &bytes) || !tt_mem_readable(p->Value.MVszA.lppszA, bytes)) return 0;
                for (ULONG i = 0; i < c; i++) {
                    if (p->Value.MVszA.lppszA[i]) {
                        size_t l = 0;
                        if (tt_safe_cstrnlen(p->Value.MVszA.lppszA[i], 1u << 20, &l)) {
                            if (__builtin_add_overflow(total, (ULONG)(l + 1), &total)) return 0;
                        }
                    }
                }
                return total;
            case PT_UNICODE:
                if (!c) return 0;
                if (!p->Value.MVszW.lppszW || !checked_mul_sz(c, sizeof(LPWSTR), &bytes) || !tt_mem_readable(p->Value.MVszW.lppszW, bytes)) return 0;
                for (ULONG i = 0; i < c; i++) {
                    if (p->Value.MVszW.lppszW[i]) {
                        size_t l = 0;
                        if (tt_safe_cwcsnlen(p->Value.MVszW.lppszW[i], 1u << 20, &l)) {
                            if (__builtin_add_overflow(total, (ULONG)((l + 1) * sizeof(WCHAR)), &total)) return 0;
                        }
                    }
                }
                return total;
            default: return 0;
            }
        }
        return 0;
    }
}

static bool prop_bad_one(const SPropValue *p)
{
    if (!p || !tt_mem_readable(p, sizeof(SPropValue))) return true;
    USHORT pt = PROP_TYPE(p->ulPropTag);
    if (!is_valid_prop_type(pt)) return true;
    if (pt == PT_CLSID) return !p->Value.lpguid || !tt_mem_readable(p->Value.lpguid, sizeof(GUID));
    if (pt == PT_STRING8) {
        size_t len = 0;
        return !p->Value.lpszA || !tt_safe_cstrnlen(p->Value.lpszA, 1u << 20, &len);
    }
    if (pt == PT_UNICODE) {
        size_t len = 0;
        return !p->Value.lpszW || !tt_safe_cwcsnlen(p->Value.lpszW, 1u << 20, &len);
    }
    if (pt == PT_BINARY) {
        if (p->Value.bin.cb && (!p->Value.bin.lpb || !tt_mem_readable(p->Value.bin.lpb, p->Value.bin.cb)))
            return true;
        return false;
    }
    if (pt & MV_FLAG) {
        ULONG c = p->Value.MVl.cValues;
        if (c == 0) return false;
        USHORT base = pt & (USHORT)~(MV_FLAG | MV_INSTANCE);
        if (!p->Value.MVl.lpl) return true;
        size_t bytes = 0;
        auto chk = [&](const void *ptr, size_t elem) -> bool {
            return !checked_mul_sz(c, elem, &bytes) || !tt_mem_readable(ptr, bytes);
        };
        switch (base) {
        case PT_I2: return chk(p->Value.MVi.lpi, sizeof(SHORT));
        case PT_LONG: return chk(p->Value.MVl.lpl, sizeof(LONG));
        case PT_R4: return chk(p->Value.MVflt.lpflt, sizeof(float));
        case PT_DOUBLE: case PT_APPTIME: return chk(p->Value.MVdbl.lpdbl, sizeof(DOUBLE));
        case PT_CURRENCY: case PT_I8: return chk(p->Value.MVli.lpli, sizeof(LONGLONG));
        case PT_SYSTIME: return chk(p->Value.MVft.lpft, sizeof(MapiFileTime));
        case PT_CLSID: return chk(p->Value.MVguid.lpguid, sizeof(GUID));
        case PT_BINARY:
            if (chk(p->Value.MVbin.lpbin, sizeof(SBinary))) return true;
            for (ULONG i = 0; i < c; i++)
                if (p->Value.MVbin.lpbin[i].cb && (!p->Value.MVbin.lpbin[i].lpb || !tt_mem_readable(p->Value.MVbin.lpbin[i].lpb, p->Value.MVbin.lpbin[i].cb)))
                    return true;
            return false;
        case PT_STRING8:
            if (chk(p->Value.MVszA.lppszA, sizeof(LPSTR))) return true;
            for (ULONG i = 0; i < c; i++) {
                size_t l = 0;
                if (!p->Value.MVszA.lppszA[i] || !tt_safe_cstrnlen(p->Value.MVszA.lppszA[i], 1u << 20, &l)) return true;
            }
            return false;
        case PT_UNICODE:
            if (chk(p->Value.MVszW.lppszW, sizeof(LPWSTR))) return true;
            for (ULONG i = 0; i < c; i++) {
                size_t l = 0;
                if (!p->Value.MVszW.lppszW[i] || !tt_safe_cwcsnlen(p->Value.MVszW.lppszW[i], 1u << 20, &l)) return true;
            }
            return false;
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
                size_t l = 0;
                if (!tt_safe_cstrnlen(p.Value.lpszA, 1u << 20, &l)) return MAPI_E_INVALID_PARAMETER;
                if (!checked_add_align8_u32(cb, l + 1)) return MAPI_E_INVALID_PARAMETER;
            }
            break;
        case PT_UNICODE:
            if (p.Value.lpszW) {
                size_t l = 0;
                if (!tt_safe_cwcsnlen(p.Value.lpszW, 1u << 20, &l)) return MAPI_E_INVALID_PARAMETER;
                if (!checked_add_align8_u32(cb, (l + 1) * sizeof(WCHAR))) return MAPI_E_INVALID_PARAMETER;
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
                                size_t l = 0;
                                if (!tt_safe_cstrnlen(p.Value.MVszA.lppszA[j], 1u << 20, &l)) return MAPI_E_INVALID_PARAMETER;
                                if (!checked_add_align8_u32(cb, l + 1)) return MAPI_E_INVALID_PARAMETER;
                            }
                        }
                        break;
                    case PT_UNICODE:
                        if (!chk_arr(p.Value.MVszW.lppszW, sizeof(LPWSTR))) return MAPI_E_INVALID_PARAMETER;
                        for (ULONG j = 0; j < c; j++) {
                            if (p.Value.MVszW.lppszW[j]) {
                                size_t l = 0;
                                if (!tt_safe_cwcsnlen(p.Value.MVszW.lppszW[j], 1u << 20, &l)) return MAPI_E_INVALID_PARAMETER;
                                if (!checked_add_align8_u32(cb, (l + 1) * sizeof(WCHAR))) return MAPI_E_INVALID_PARAMETER;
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
    if (lpcb) *lpcb = (ULONG)cb;
    return S_OK;
}

static SCODE copy_props_impl(INT cValues, const SPropValue *lpProps, LPVOID lpDst, ULONG *lpcb)
{
    ULONG needed = 0;
    SCODE sc = count_props_impl(cValues, lpProps, &needed);
    if (sc != S_OK) return sc;
    if (lpcb) *lpcb = needed;
    if (cValues == 0) return S_OK;
    if (!lpDst || !tt_mem_writable(lpDst, needed)) return MAPI_E_INVALID_PARAMETER;

    SPropValue *dst = (SPropValue *)lpDst;
    memcpy(dst, lpProps, (size_t)cValues * sizeof(SPropValue));
    BYTE *cur = (BYTE *)lpDst + align8((size_t)cValues * sizeof(SPropValue));
    auto alloc_cur = [&](size_t n) -> BYTE * {
        BYTE *r = cur;
        cur += align8(n);
        return r;
    };

    for (INT i = 0; i < cValues; i++) {
        SPropValue &d = dst[i];
        USHORT pt = PROP_TYPE(d.ulPropTag);
        switch (pt) {
        case PT_CLSID:
            if (d.Value.lpguid) {
                GUID *g = (GUID *)alloc_cur(sizeof(GUID));
                *g = *d.Value.lpguid;
                d.Value.lpguid = g;
            }
            break;
        case PT_STRING8:
            if (d.Value.lpszA) {
                size_t l = strlen(d.Value.lpszA) + 1;
                char *s = (char *)alloc_cur(l);
                memcpy(s, d.Value.lpszA, l);
                d.Value.lpszA = s;
            }
            break;
        case PT_UNICODE:
            if (d.Value.lpszW) {
                size_t l = (tt_wcslen(d.Value.lpszW) + 1) * sizeof(WCHAR);
                WCHAR *s = (WCHAR *)alloc_cur(l);
                memcpy(s, d.Value.lpszW, l);
                d.Value.lpszW = s;
            }
            break;
        case PT_BINARY:
            if (d.Value.bin.cb && d.Value.bin.lpb) {
                BYTE *b = alloc_cur(d.Value.bin.cb);
                memcpy(b, d.Value.bin.lpb, d.Value.bin.cb);
                d.Value.bin.lpb = b;
            } else {
                d.Value.bin.lpb = nullptr;
            }
            break;
        default:
            if (pt & MV_FLAG) {
                ULONG c = d.Value.MVl.cValues;
                USHORT base = pt & (USHORT)~(MV_FLAG | MV_INSTANCE);
                if (!c) { d.Value.MVl.lpl = nullptr; break; }
                auto copy_arr = [&](size_t elem) {
                    BYTE *b = alloc_cur(c * elem);
                    memcpy(b, d.Value.MVl.lpl, c * elem);
                    d.Value.MVl.lpl = (LONG *)b;
                };
                switch (base) {
                case PT_I2: copy_arr(sizeof(SHORT)); break;
                case PT_LONG: copy_arr(sizeof(LONG)); break;
                case PT_R4: copy_arr(sizeof(float)); break;
                case PT_DOUBLE: case PT_APPTIME: copy_arr(sizeof(DOUBLE)); break;
                case PT_CURRENCY: case PT_I8: copy_arr(sizeof(LONGLONG)); break;
                case PT_SYSTIME: copy_arr(sizeof(MapiFileTime)); break;
                case PT_CLSID: copy_arr(sizeof(GUID)); break;
                case PT_BINARY: {
                    const SBinary *src_b = d.Value.MVbin.lpbin;
                    SBinary *dst_b = (SBinary *)alloc_cur(c * sizeof(SBinary));
                    for (ULONG j = 0; j < c; j++) {
                        dst_b[j].cb = src_b[j].cb;
                        if (src_b[j].cb && src_b[j].lpb) {
                            BYTE *b = alloc_cur(src_b[j].cb);
                            memcpy(b, src_b[j].lpb, src_b[j].cb);
                            dst_b[j].lpb = b;
                        } else {
                            dst_b[j].lpb = nullptr;
                        }
                    }
                    d.Value.MVbin.lpbin = dst_b;
                    break;
                }
                case PT_STRING8: {
                    LPSTR *src_s = d.Value.MVszA.lppszA;
                    LPSTR *dst_s = (LPSTR *)alloc_cur(c * sizeof(LPSTR));
                    for (ULONG j = 0; j < c; j++) {
                        if (src_s[j]) {
                            size_t l = strlen(src_s[j]) + 1;
                            char *s = (char *)alloc_cur(l);
                            memcpy(s, src_s[j], l);
                            dst_s[j] = s;
                        } else {
                            dst_s[j] = nullptr;
                        }
                    }
                    d.Value.MVszA.lppszA = dst_s;
                    break;
                }
                case PT_UNICODE: {
                    LPWSTR *src_s = d.Value.MVszW.lppszW;
                    LPWSTR *dst_s = (LPWSTR *)alloc_cur(c * sizeof(LPWSTR));
                    for (ULONG j = 0; j < c; j++) {
                        if (src_s[j]) {
                            size_t l = (tt_wcslen(src_s[j]) + 1) * sizeof(WCHAR);
                            WCHAR *s = (WCHAR *)alloc_cur(l);
                            memcpy(s, src_s[j], l);
                            dst_s[j] = s;
                        } else {
                            dst_s[j] = nullptr;
                        }
                    }
                    d.Value.MVszW.lppszW = dst_s;
                    break;
                }
                default: break;
                }
            }
            break;
        }
    }
    return S_OK;
}

static SCODE prop_copy_more_impl(SPropValue *lpDest, const SPropValue *lpSrc, PFN_ALLOCATEMORE lpAllocMore, LPVOID lpObject)
{
    if (!lpDest || !lpSrc || !lpAllocMore) return MAPI_E_INVALID_PARAMETER;
    if (!tt_mem_writable(lpDest, sizeof(SPropValue)) || !tt_mem_readable(lpSrc, sizeof(SPropValue)))
        return MAPI_E_INVALID_PARAMETER;
    SPropValue src = *lpSrc;
    *lpDest = src;
    USHORT pt = PROP_TYPE(src.ulPropTag);
    if (!is_valid_prop_type(pt)) return MAPI_E_INVALID_PARAMETER;
    auto alloc = [&](ULONG cb, LPVOID *out) -> SCODE {
        if (lpAllocMore == mapi_alloc_more_cb) return lpAllocMore(cb, lpObject, out);
        tt::AppCall app;
        return lpAllocMore(cb, lpObject, out);
    };
    switch (pt) {
    case PT_CLSID: {
        const GUID *g = src.Value.lpguid;
        if (g) {
            if (!tt_mem_readable(g, sizeof(GUID))) return MAPI_E_INVALID_PARAMETER;
            LPVOID mem = nullptr;
            SCODE sc = alloc(sizeof(GUID), &mem);
            if (sc != S_OK) return sc;
            memcpy(mem, g, sizeof(GUID));
            lpDest->Value.lpguid = (GUID *)mem;
        }
        break;
    }
    case PT_STRING8: {
        const char *s = src.Value.lpszA;
        if (s) {
            size_t l = 0;
            if (!tt_safe_cstrnlen(s, 1u << 20, &l)) return MAPI_E_INVALID_PARAMETER;
            LPVOID mem = nullptr;
            SCODE sc = alloc((ULONG)(l + 1), &mem);
            if (sc != S_OK) return sc;
            memcpy(mem, s, l + 1);
            lpDest->Value.lpszA = (LPSTR)mem;
        }
        break;
    }
    case PT_UNICODE: {
        const WCHAR *w = src.Value.lpszW;
        if (w) {
            size_t l = 0;
            if (!tt_safe_cwcsnlen(w, 1u << 20, &l)) return MAPI_E_INVALID_PARAMETER;
            size_t bytes = (l + 1) * sizeof(WCHAR);
            LPVOID mem = nullptr;
            SCODE sc = alloc((ULONG)bytes, &mem);
            if (sc != S_OK) return sc;
            memcpy(mem, w, bytes);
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
                    if (!tt_mem_readable(&src_a[i], sizeof(LPSTR)))
                        return MAPI_E_INVALID_PARAMETER;
                    const char *sp = src_a[i];
                    if (sp) {
                        size_t l = 0;
                        if (!tt_safe_cstrnlen(sp, 1u << 20, &l)) return MAPI_E_INVALID_PARAMETER;
                        LPVOID s = nullptr;
                        sc = alloc((ULONG)(l + 1), &s);
                        if (sc != S_OK) return sc;
                        memcpy(s, sp, l + 1);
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
                    if (!tt_mem_readable(&src_w[i], sizeof(LPWSTR)))
                        return MAPI_E_INVALID_PARAMETER;
                    const WCHAR *wp = src_w[i];
                    if (wp) {
                        size_t l = 0;
                        if (!tt_safe_cwcsnlen(wp, 1u << 20, &l)) return MAPI_E_INVALID_PARAMETER;
                        size_t sb = (l + 1) * sizeof(WCHAR);
                        LPVOID s = nullptr;
                        sc = alloc((ULONG)sb, &s);
                        if (sc != S_OK) return sc;
                        memcpy(s, wp, sb);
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
    USHORT t1 = PROP_TYPE(p1->ulPropTag), t2 = PROP_TYPE(p2->ulPropTag);
    if (t1 != t2) return (t1 < t2) ? -1 : 1;
    switch (t1) {
    case PT_NULL: case PT_UNSPECIFIED: return 0;
    case PT_I2: return (p1->Value.i < p2->Value.i) ? -1 : (p1->Value.i > p2->Value.i) ? 1 : 0;
    case PT_LONG: return (p1->Value.l < p2->Value.l) ? -1 : (p1->Value.l > p2->Value.l) ? 1 : 0;
    case PT_ERROR: return (p1->Value.err < p2->Value.err) ? -1 : (p1->Value.err > p2->Value.err) ? 1 : 0;
    case PT_R4: return (p1->Value.flt < p2->Value.flt) ? -1 : (p1->Value.flt > p2->Value.flt) ? 1 : 0;
    case PT_DOUBLE: case PT_APPTIME:
        return (p1->Value.dbl < p2->Value.dbl) ? -1 : (p1->Value.dbl > p2->Value.dbl) ? 1 : 0;
    case PT_CURRENCY: case PT_I8:
        return (p1->Value.li < p2->Value.li) ? -1 : (p1->Value.li > p2->Value.li) ? 1 : 0;
    case PT_BOOLEAN: {
        int b1 = p1->Value.b ? 1 : 0, b2 = p2->Value.b ? 1 : 0;
        return b1 - b2;
    }
    case PT_SYSTIME: {
        uint64_t u1 = ((uint64_t)p1->Value.ft.dwHighDateTime << 32) | p1->Value.ft.dwLowDateTime;
        uint64_t u2 = ((uint64_t)p2->Value.ft.dwHighDateTime << 32) | p2->Value.ft.dwLowDateTime;
        return (u1 < u2) ? -1 : (u1 > u2) ? 1 : 0;
    }
    case PT_STRING8: {
        const char *s1 = p1->Value.lpszA ? p1->Value.lpszA : "";
        const char *s2 = p2->Value.lpszA ? p2->Value.lpszA : "";
        int c = strcmp(s1, s2);
        return c < 0 ? -1 : c > 0 ? 1 : 0;
    }
    case PT_UNICODE: {
        const WCHAR *s1 = p1->Value.lpszW, *s2 = p2->Value.lpszW;
        static const WCHAR empty[1] = { 0 };
        if (!s1) s1 = empty;
        if (!s2) s2 = empty;
        while (*s1 && *s1 == *s2) { s1++; s2++; }
        return (*s1 < *s2) ? -1 : (*s1 > *s2) ? 1 : 0;
    }
    case PT_CLSID: {
        if (!p1->Value.lpguid || !p2->Value.lpguid)
            return p1->Value.lpguid == p2->Value.lpguid ? 0 : (p1->Value.lpguid ? 1 : -1);
        int c = memcmp(p1->Value.lpguid, p2->Value.lpguid, sizeof(GUID));
        return c < 0 ? -1 : c > 0 ? 1 : 0;
    }
    case PT_BINARY: {
        ULONG m = std::min(p1->Value.bin.cb, p2->Value.bin.cb);
        if (m && p1->Value.bin.lpb && p2->Value.bin.lpb) {
            int c = memcmp(p1->Value.bin.lpb, p2->Value.bin.lpb, m);
            if (c != 0) return c < 0 ? -1 : 1;
        }
        return (p1->Value.bin.cb < p2->Value.bin.cb) ? -1 : (p1->Value.bin.cb > p2->Value.bin.cb) ? 1 : 0;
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

    SCODE call_alloc_(ULONG cb, LPVOID *out) const { tt::AppCall app; return alloc_(cb, out); }
    ULONG call_free_(LPVOID p) const { tt::AppCall app; return free_(p); }

    static bool read_tag_array(SPropTagArray *lpTags, std::vector<ULONG> &out) {
        if (!lpTags) return true;
        if (!tt_mem_readable(lpTags, sizeof(ULONG))) return false;
        ULONG c = lpTags->cValues;
        size_t bytes = 0;
        if (!checked_mul_sz(c, sizeof(ULONG), &bytes)) return false;
        if (c && !tt_mem_readable(lpTags->aulPropTag, bytes)) return false;
        out.assign(lpTags->aulPropTag, lpTags->aulPropTag + c);
        return true;
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        const GUID *p = tt_refiid_ptr(riid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
        GUID g; memcpy(&g, p, sizeof g);
        if (g == IID_IUnknown || g == IID_IMAPIProp_ || g == IID_IMAPIPropData_) {
            AddRef();
            *ppv = static_cast<IPropData_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }
    HRESULT WINAPI GetLastError(HRESULT hResult, ULONG ulFlags, void **lppMAPIError) override {
        (void)ulFlags;
        if (!lppMAPIError || !tt_mem_writable(lppMAPIError, sizeof(void *))) return MAPI_E_INVALID_PARAMETER;
        *lppMAPIError = nullptr;
        if (SUCCEEDED(hResult) || last_err_.load(std::memory_order_acquire) != hResult) return S_OK;
        struct MapiError_ { ULONG ulVersion; char *lpszError; char *lpszComponent; ULONG ulLowLevelError; ULONG ulContext; };
        LPVOID mem = nullptr;
        SCODE sc = call_alloc_((ULONG)sizeof(MapiError_), &mem);
        if (sc != S_OK || !mem) return MAPI_E_NOT_ENOUGH_MEMORY;
        memset(mem, 0, sizeof(MapiError_));
        ((MapiError_ *)mem)->ulLowLevelError = (ULONG)hResult;
        *lppMAPIError = mem;
        return S_OK;
    }
    HRESULT WINAPI SaveChanges(ULONG) override { return S_OK; }

    HRESULT WINAPI GetProps(SPropTagArray *lpTags, ULONG ulFlags, ULONG *lpcValues, SPropValue **lppProps) override {
        (void)ulFlags;
        if (!lpcValues || !lppProps || !tt_mem_writable(lpcValues, sizeof(ULONG)) || !tt_mem_writable(lppProps, sizeof(void *)))
            return MAPI_E_INVALID_PARAMETER;
        *lpcValues = 0;
        *lppProps = nullptr;
        std::vector<ULONG> want_tags;
        if (!read_tag_array(lpTags, want_tags)) return MAPI_E_INVALID_PARAMETER;

        /* Snapshot matching properties under mu_ using internal MAPI allocator (never call guest alloc_ under mu_) */
        std::vector<SPropValue *> snap;
        std::vector<ULONG> tags_out;
        pthread_mutex_lock(&mu_);
        if (!lpTags) {
            for (const auto &e : props_) tags_out.push_back(e.val->ulPropTag);
        } else {
            tags_out = want_tags;
        }
        snap.resize(tags_out.size(), nullptr);
        for (size_t i = 0; i < tags_out.size(); i++) {
            ULONG wantTag = tags_out[i];
            for (const auto &e : props_) {
                if (PROP_ID(e.val->ulPropTag) == PROP_ID(wantTag) &&
                    (PROP_TYPE(wantTag) == PT_UNSPECIFIED || PROP_TYPE(e.val->ulPropTag) == PROP_TYPE(wantTag))) {
                    LPVOID dup = nullptr;
                    if (mapi_alloc_buffer(sizeof(SPropValue), &dup) == S_OK) {
                        if (prop_copy_more_impl((SPropValue *)dup, e.val, mapi_alloc_more_cb, dup) == S_OK)
                            snap[i] = (SPropValue *)dup;
                        else
                            mapi_free_buffer(dup);
                    }
                    break;
                }
            }
        }
        pthread_mutex_unlock(&mu_);

        ULONG count = (ULONG)tags_out.size();
        if (count == 0) return S_OK;
        size_t alloc_bytes = 0;
        if (!checked_mul_sz(count, sizeof(SPropValue), &alloc_bytes) || alloc_bytes > UINT32_MAX) {
            for (SPropValue *p : snap) if (p) mapi_free_buffer(p);
            return MAPI_E_NOT_ENOUGH_MEMORY;
        }
        LPVOID buf = nullptr;
        SCODE sc = call_alloc_((ULONG)alloc_bytes, &buf);
        if (sc != S_OK || !buf) {
            for (SPropValue *p : snap) if (p) mapi_free_buffer(p);
            return sc != S_OK ? sc : MAPI_E_NOT_ENOUGH_MEMORY;
        }
        SPropValue *out = (SPropValue *)buf;
        bool had_err = false;
        for (ULONG i = 0; i < count; i++) {
            if (snap[i]) {
                sc = prop_copy_more_impl(&out[i], snap[i], alloc_more_, out);
                if (sc != S_OK) {
                    for (SPropValue *p : snap) if (p) mapi_free_buffer(p);
                    call_free_(out);
                    return sc;
                }
            } else {
                out[i].ulPropTag = CHANGE_PROP_TYPE(tags_out[i], PT_ERROR);
                out[i].dwAlignPad = 0;
                out[i].Value.err = MAPI_E_NOT_FOUND;
                had_err = true;
            }
        }
        for (SPropValue *p : snap) if (p) mapi_free_buffer(p);
        *lpcValues = count;
        *lppProps = out;
        return had_err ? MAPI_W_ERRORS_RETURNED : S_OK;
    }

    HRESULT WINAPI GetPropList(ULONG, SPropTagArray **lppTags) override {
        if (!lppTags || !tt_mem_writable(lppTags, sizeof(void *))) return MAPI_E_INVALID_PARAMETER;
        *lppTags = nullptr;
        std::vector<ULONG> tags;
        pthread_mutex_lock(&mu_);
        tags.reserve(props_.size());
        for (const auto &e : props_) tags.push_back(e.val->ulPropTag);
        pthread_mutex_unlock(&mu_);
        size_t arr_bytes = 0, total = 0;
        if (!checked_mul_sz(tags.size(), sizeof(ULONG), &arr_bytes) ||
            __builtin_add_overflow(sizeof(ULONG), arr_bytes, &total) || total > UINT32_MAX)
            return MAPI_E_NOT_ENOUGH_MEMORY;
        LPVOID mem = nullptr;
        SCODE sc = call_alloc_((ULONG)total, &mem);
        if (sc != S_OK || !mem) return sc != S_OK ? sc : MAPI_E_NOT_ENOUGH_MEMORY;
        SPropTagArray *arr = (SPropTagArray *)mem;
        arr->cValues = (ULONG)tags.size();
        for (size_t i = 0; i < tags.size(); i++) arr->aulPropTag[i] = tags[i];
        *lppTags = arr;
        return S_OK;
    }

    HRESULT WINAPI OpenProperty(ULONG, const GUID *, ULONG, ULONG, tt::IUnknown **lppUnk) override {
        if (lppUnk && tt_mem_writable(lppUnk, sizeof(void *))) *lppUnk = nullptr;
        return MAPI_E_NO_SUPPORT;
    }

    HRESULT WINAPI SetProps(ULONG cValues, SPropValue *lpProps, SPropProblemArray **lppProblems) override {
        if (lppProblems) {
            if (!tt_mem_writable(lppProblems, sizeof(void *))) return MAPI_E_INVALID_PARAMETER;
            *lppProblems = nullptr;
        }
        size_t pbytes = 0;
        if (!checked_mul_sz(cValues, sizeof(SPropValue), &pbytes)) return MAPI_E_INVALID_PARAMETER;
        if (cValues && (!lpProps || !tt_mem_readable(lpProps, pbytes))) return MAPI_E_INVALID_PARAMETER;

        /* Clone incoming properties into internal MAPI buffers BEFORE acquiring mu_ */
        std::vector<SPropValue *> staged(cValues, nullptr);
        std::vector<SPropProblem> probs;
        for (ULONG i = 0; i < cValues; i++) {
            USHORT pt = PROP_TYPE(lpProps[i].ulPropTag);
            if (pt == PT_ERROR || pt == PT_NULL || pt == PT_OBJECT || !is_valid_prop_type(pt)) {
                probs.push_back({ i, lpProps[i].ulPropTag, MAPI_E_INVALID_PARAMETER });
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
        }

        std::vector<SPropValue *> to_free;
        pthread_mutex_lock(&mu_);
        if (obj_access_ == 1) { /* IPROP_READONLY */
            pthread_mutex_unlock(&mu_);
            for (SPropValue *p : staged) if (p) mapi_free_buffer(p);
            return MAPI_E_NO_ACCESS;
        }
        for (ULONG i = 0; i < cValues; i++) {
            SPropValue *copy = staged[i];
            if (!copy) continue;
            bool replaced = false;
            for (auto &e : props_) {
                if (PROP_ID(e.val->ulPropTag) == PROP_ID(copy->ulPropTag)) {
                    if (e.access == 1) {
                        to_free.push_back(copy);
                        probs.push_back({ i, copy->ulPropTag, MAPI_E_NO_ACCESS });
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

        if (lppProblems && !probs.empty()) {
            size_t pb = 0, tot = 0;
            if (checked_mul_sz(probs.size(), sizeof(SPropProblem), &pb) &&
                !__builtin_add_overflow(sizeof(ULONG), pb, &tot) && tot <= UINT32_MAX) {
                LPVOID mem = nullptr;
                if (call_alloc_((ULONG)tot, &mem) == S_OK && mem) {
                    SPropProblemArray *pa = (SPropProblemArray *)mem;
                    pa->cProblem = (ULONG)probs.size();
                    memcpy(pa->aProblem, probs.data(), pb);
                    *lppProblems = pa;
                }
            }
        }
        return S_OK;
    }

    HRESULT WINAPI DeleteProps(SPropTagArray *lpTags, SPropProblemArray **lppProblems) override {
        if (lppProblems) {
            if (!tt_mem_writable(lppProblems, sizeof(void *))) return MAPI_E_INVALID_PARAMETER;
            *lppProblems = nullptr;
        }
        if (!lpTags) return MAPI_E_INVALID_PARAMETER;
        std::vector<ULONG> del_tags;
        if (!read_tag_array(lpTags, del_tags)) return MAPI_E_INVALID_PARAMETER;

        std::vector<SPropProblem> probs;
        std::vector<SPropValue *> to_free;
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

        if (lppProblems && !probs.empty()) {
            size_t pb = 0, tot = 0;
            if (checked_mul_sz(probs.size(), sizeof(SPropProblem), &pb) &&
                !__builtin_add_overflow(sizeof(ULONG), pb, &tot) && tot <= UINT32_MAX) {
                LPVOID mem = nullptr;
                if (call_alloc_((ULONG)tot, &mem) == S_OK && mem) {
                    SPropProblemArray *pa = (SPropProblemArray *)mem;
                    pa->cProblem = (ULONG)probs.size();
                    memcpy(pa->aProblem, probs.data(), pb);
                    *lppProblems = pa;
                }
            }
        }
        return S_OK;
    }

    HRESULT WINAPI CopyTo(ULONG, const GUID *, SPropTagArray *lpExclude, ULONG_PTR, void *, const GUID *, LPVOID lpDestObj, ULONG, SPropProblemArray **lppProblems) override {
        if (!lpDestObj) return MAPI_E_INVALID_PARAMETER;
        IMAPIProp_ *dest = (IMAPIProp_ *)lpDestObj;
        ULONG c = 0;
        SPropValue *vals = nullptr;
        HRESULT hr = GetProps(nullptr, 0, &c, &vals);
        if (FAILED(hr) || !c) { if (vals) call_free_(vals); return hr; }
        std::vector<SPropValue> filtered;
        for (ULONG i = 0; i < c; i++) {
            bool excl = false;
            if (lpExclude) {
                for (ULONG j = 0; j < lpExclude->cValues; j++)
                    if (PROP_ID(lpExclude->aulPropTag[j]) == PROP_ID(vals[i].ulPropTag)) { excl = true; break; }
            }
            if (!excl) filtered.push_back(vals[i]);
        }
        if (filtered.empty()) hr = S_OK;
        else { tt::AppCall app; hr = dest->SetProps((ULONG)filtered.size(), filtered.data(), lppProblems); }
        call_free_(vals);
        return hr;
    }

    HRESULT WINAPI CopyProps(SPropTagArray *lpInclude, ULONG_PTR, void *, const GUID *, LPVOID lpDestObj, ULONG, SPropProblemArray **lppProblems) override {
        if (!lpInclude || !lpDestObj) return MAPI_E_INVALID_PARAMETER;
        IMAPIProp_ *dest = (IMAPIProp_ *)lpDestObj;
        ULONG c = 0;
        SPropValue *vals = nullptr;
        HRESULT hr = GetProps(lpInclude, 0, &c, &vals);
        if (FAILED(hr) || !c) { if (vals) call_free_(vals); return hr; }
        std::vector<SPropValue> okv;
        for (ULONG i = 0; i < c; i++)
            if (PROP_TYPE(vals[i].ulPropTag) != PT_ERROR) okv.push_back(vals[i]);
        if (okv.empty()) hr = S_OK;
        else { tt::AppCall app; hr = dest->SetProps((ULONG)okv.size(), okv.data(), lppProblems); }
        call_free_(vals);
        return hr;
    }

    HRESULT WINAPI GetNamesFromIDs(SPropTagArray **, const GUID *, ULONG, ULONG *lpc, MAPINAMEID ***lppp) override {
        if (lpc) *lpc = 0;
        if (lppp) *lppp = nullptr;
        return MAPI_E_NO_SUPPORT;
    }
    HRESULT WINAPI GetIDsFromNames(ULONG, MAPINAMEID **, ULONG, SPropTagArray **lpp) override {
        if (lpp) *lpp = nullptr;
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
        if (!read_tag_array(lpTags, tags)) return MAPI_E_INVALID_PARAMETER;
        size_t abytes = 0;
        if (!checked_mul_sz(tags.size(), sizeof(ULONG), &abytes)) return MAPI_E_INVALID_PARAMETER;
        if (!tags.empty() && !tt_mem_readable(rgulAccess, abytes)) return MAPI_E_INVALID_PARAMETER;
        std::vector<ULONG> acc(rgulAccess, rgulAccess + tags.size());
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
        *lppTags = nullptr;
        *lprgulAccess = nullptr;
        std::vector<ULONG> tags, acc;
        pthread_mutex_lock(&mu_);
        tags.reserve(props_.size());
        acc.reserve(props_.size());
        for (const auto &e : props_) { tags.push_back(e.val->ulPropTag); acc.push_back(e.access); }
        pthread_mutex_unlock(&mu_);

        ULONG c = (ULONG)tags.size();
        size_t arr_b = 0, ttot = 0;
        if (!checked_mul_sz(c, sizeof(ULONG), &arr_b) || __builtin_add_overflow(sizeof(ULONG), arr_b, &ttot) || ttot > UINT32_MAX)
            return MAPI_E_NOT_ENOUGH_MEMORY;
        LPVOID tmem = nullptr, amem = nullptr;
        SCODE sc = call_alloc_((ULONG)ttot, &tmem);
        if (sc != S_OK || !tmem) return sc != S_OK ? sc : MAPI_E_NOT_ENOUGH_MEMORY;
        sc = call_alloc_(c ? (ULONG)arr_b : (ULONG)sizeof(ULONG), &amem);
        if (sc != S_OK || !amem) { call_free_(tmem); return sc != S_OK ? sc : MAPI_E_NOT_ENOUGH_MEMORY; }
        SPropTagArray *ta = (SPropTagArray *)tmem;
        ULONG *aa = (ULONG *)amem;
        ta->cValues = c;
        for (ULONG i = 0; i < c; i++) {
            ta->aulPropTag[i] = tags[i];
            aa[i] = acc[i];
        }
        *lppTags = ta;
        *lprgulAccess = aa;
        return S_OK;
    }

    HRESULT WINAPI HrAddObjProps(SPropTagArray *lpTags, SPropProblemArray **lppProblems) override {
        if (lppProblems) {
            if (!tt_mem_writable(lppProblems, sizeof(void *))) return MAPI_E_INVALID_PARAMETER;
            *lppProblems = nullptr;
        }
        if (!lpTags) return MAPI_E_INVALID_PARAMETER;
        std::vector<ULONG> tags;
        if (!read_tag_array(lpTags, tags)) return MAPI_E_INVALID_PARAMETER;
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
    std::shared_ptr<IStream_> rtf_backing_; /* non-null when opened with WrapCompressedRTFStream(MAPI_MODIFY) */
    bool rtf_dirty_ = false;

    HRESULT flush_rtf_locked() {
        if (!rtf_backing_ || !rtf_dirty_) return S_OK;
        std::vector<uint8_t> copy = data_;
        std::shared_ptr<IStream_> back = rtf_backing_;
        rtf_dirty_ = false;
        pthread_mutex_unlock(&mu_);
        HRESULT hr = S_OK;
        if (copy.size() <= UINT32_MAX - 16u) {
            uint32_t raw_sz = (uint32_t)copy.size();
            uint32_t hdr[4] = { raw_sz + 12u, raw_sz, 0x414C454Du /* 'MELA' */, 0u };
            ULONGLONG newp = 0;
            back->Seek(0, 0, &newp);
            ULONG wr = 0;
            hr = back->Write(hdr, sizeof(hdr), &wr);
            if (SUCCEEDED(hr) && raw_sz) hr = back->Write(copy.data(), raw_sz, &wr);
            if (SUCCEEDED(hr)) back->SetSize((ULONGLONG)sizeof(hdr) + raw_sz);
        }
        back.reset();
        pthread_mutex_lock(&mu_);
        return hr;
    }

    ~MapiMemoryStream() {
        std::shared_ptr<IStream_> drop_back;
        pthread_mutex_lock(&mu_);
        if (rtf_backing_) {
            (void)flush_rtf_locked();
            drop_back = std::move(rtf_backing_);
        }
        pthread_mutex_unlock(&mu_);
        drop_back.reset();
        if (fd_ >= 0) close(fd_);
        if (delete_on_close_ && !path_.empty()) unlink(path_.c_str());
        pthread_mutex_destroy(&mu_);
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        const GUID *p = tt_refiid_ptr(riid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
        GUID g; memcpy(&g, p, sizeof g);
        if (g == IID_IUnknown || g == IID_ISequentialStream_ || g == IID_IStream_) {
            AddRef();
            *ppv = static_cast<IStream_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }
    HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override {
        if (pcbRead && !tt_mem_writable(pcbRead, sizeof(ULONG))) return E_POINTER;
        if (cb && (!pv || !tt_mem_writable(pv, cb))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        ULONG got = 0;
        HRESULT hr = S_OK;
        if (fd_ >= 0) {
            uint8_t *dst = (uint8_t *)pv;
            while (got < cb) {
#if TT_64
                if ((uint64_t)pos_ > (uint64_t)INT64_MAX) {
                    hr = (HRESULT)0x8003001E; /* STG_E_READFAULT */
                    break;
                }
#endif
                ssize_t r = pread(fd_, dst + got, (size_t)(cb - got), (off_t)pos_);
                if (r < 0) {
                    if (errno == EINTR) continue;
                    hr = (HRESULT)0x8003001E; /* STG_E_READFAULT */
                    break;
                }
                if (r == 0) break;
                got += (ULONG)r;
                size_t next_pos = 0;
                if (__builtin_add_overflow(pos_, (size_t)r, &next_pos)) {
                    pos_ = SIZE_MAX;
                    hr = (HRESULT)0x8003001E; /* STG_E_READFAULT */
                    break;
                }
                pos_ = next_pos;
            }
        } else {
            size_t avail = pos_ < data_.size() ? data_.size() - pos_ : 0;
            size_t n = std::min<size_t>(cb, avail);
            if (n) { memcpy(pv, data_.data() + pos_, n); pos_ += n; }
            got = (ULONG)n;
        }
        pthread_mutex_unlock(&mu_);
        if (pcbRead) *pcbRead = got;
        if (FAILED(hr)) return hr;
        return got < cb ? S_FALSE : S_OK;
    }
    HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) override {
        if (!writable_) return (HRESULT)0x80030005; /* STG_E_ACCESSDENIED */
        if (pcbWritten && !tt_mem_writable(pcbWritten, sizeof(ULONG))) return E_POINTER;
        if (cb && (!pv || !tt_mem_readable(pv, cb))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        ULONG put = 0;
        HRESULT hr = S_OK;
        if (fd_ >= 0) {
            const uint8_t *src = (const uint8_t *)pv;
            while (put < cb) {
#if TT_64
                if ((uint64_t)pos_ > (uint64_t)INT64_MAX) {
                    hr = (HRESULT)0x80030070; /* STG_E_MEDIUMFULL */
                    break;
                }
#endif
                ssize_t w = pwrite(fd_, src + put, (size_t)(cb - put), (off_t)pos_);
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
                put += (ULONG)w;
                size_t next_pos = 0;
                if (__builtin_add_overflow(pos_, (size_t)w, &next_pos)) {
                    pos_ = SIZE_MAX;
                    hr = (HRESULT)0x80030070; /* STG_E_MEDIUMFULL */
                    break;
                }
                pos_ = next_pos;
            }
        } else {
            size_t end = 0;
            if (__builtin_add_overflow(pos_, (size_t)cb, &end) || end > MAX_MAPI_STREAM_BYTES) {
                pthread_mutex_unlock(&mu_);
                return (HRESULT)0x80030070; /* STG_E_MEDIUMFULL */
            }
            if (end > data_.size()) data_.resize(end);
            if (cb) memcpy(data_.data() + pos_, pv, cb);
            pos_ = end;
            put = cb;
            rtf_dirty_ = true;
        }
        pthread_mutex_unlock(&mu_);
        if (pcbWritten) *pcbWritten = put;
        return hr;
    }
    HRESULT WINAPI Seek(LONGLONG dlibMove, DWORD dwOrigin, ULONGLONG *plibNewPos) override {
        if (plibNewPos && !tt_mem_writable(plibNewPos, sizeof(ULONGLONG))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        size_t sz = data_.size();
        if (fd_ >= 0) { struct stat st{}; if (!fstat(fd_, &st)) sz = (size_t)st.st_size; }
        int64_t base = (dwOrigin == 0) ? 0 : (dwOrigin == 1) ? (int64_t)pos_ : (dwOrigin == 2) ? (int64_t)sz : -1;
        int64_t target = 0;
        if (base < 0 || __builtin_add_overflow(base, (int64_t)dlibMove, &target) || target < 0 ||
            (uint64_t)target > (uint64_t)MAX_MAPI_STREAM_BYTES) {
            pthread_mutex_unlock(&mu_);
            return (HRESULT)0x80030019; /* STG_E_SEEKERROR */
        }
        pos_ = (size_t)target;
        if (plibNewPos) *plibNewPos = pos_;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetSize(ULONGLONG libNewSize) override {
        if (!writable_) return (HRESULT)0x80030005;
        if (libNewSize > MAX_MAPI_STREAM_BYTES) return (HRESULT)0x80030070;
        pthread_mutex_lock(&mu_);
        HRESULT hr = S_OK;
        if (fd_ >= 0) {
            if (ftruncate(fd_, (off_t)libNewSize) < 0) hr = (HRESULT)0x8003001D;
        } else {
            data_.resize((size_t)libNewSize);
            rtf_dirty_ = true;
        }
        pthread_mutex_unlock(&mu_);
        return hr;
    }
    HRESULT WINAPI CopyTo(IStream_ *pstm, ULONGLONG cb, ULONGLONG *pcbRead, ULONGLONG *pcbWritten) override {
        if (!pstm) return E_POINTER;
        uint8_t buf[4096];
        ULONGLONG tot_r = 0, tot_w = 0;
        while (tot_r < cb) {
            ULONG chunk = (ULONG)std::min<ULONGLONG>(sizeof(buf), cb - tot_r);
            ULONG r = 0, w = 0;
            HRESULT hr = Read(buf, chunk, &r);
            if (FAILED(hr) || r == 0) break;
            tot_r += r;
            hr = pstm->Write(buf, r, &w);
            tot_w += w;
            if (FAILED(hr)) break;
        }
        if (pcbRead && tt_mem_writable(pcbRead, sizeof(ULONGLONG))) *pcbRead = tot_r;
        if (pcbWritten && tt_mem_writable(pcbWritten, sizeof(ULONGLONG))) *pcbWritten = tot_w;
        return S_OK;
    }
    HRESULT WINAPI Commit(DWORD) override {
        pthread_mutex_lock(&mu_);
        HRESULT hr = flush_rtf_locked();
        pthread_mutex_unlock(&mu_);
        return hr;
    }
    HRESULT WINAPI Revert() override { return S_OK; }
    HRESULT WINAPI LockRegion(ULONGLONG, ULONGLONG, DWORD) override { return (HRESULT)0x80030001; }
    HRESULT WINAPI UnlockRegion(ULONGLONG, ULONGLONG, DWORD) override { return (HRESULT)0x80030001; }
    HRESULT WINAPI Stat(STATSTG_ *pstat, DWORD) override {
        if (!pstat || !tt_mem_writable(pstat, sizeof(STATSTG_))) return E_POINTER;
        memset(pstat, 0, sizeof(*pstat));
        pstat->type = 2; /* STGTY_STREAM */
        pthread_mutex_lock(&mu_);
        if (fd_ >= 0) { struct stat st{}; if (!fstat(fd_, &st)) pstat->cbSize = (ULONGLONG)st.st_size; }
        else pstat->cbSize = data_.size();
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Clone(IStream_ **ppstm) override {
        if (!ppstm || !tt_mem_writable(ppstm, sizeof(void *))) return E_POINTER;
        *ppstm = nullptr;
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
    if (raw_size > MAX_MAPI_STREAM_BYTES) return false;
    if (magic == 0x414C454Du) { /* 'MELA' uncompressed */
        size_t avail = std::min<size_t>(raw_size, in_len - 16);
        out.assign(in + 16, in + 16 + avail);
        return true;
    }
    if (magic != 0x75465A4Cu) /* 'LZFu' */
        return false;
    uint8_t dict[4096];
    memset(dict, 0, sizeof(dict));
    size_t dpos = sizeof(LZFU_INIT_DICT) - 1; /* 207 */
    memcpy(dict, LZFU_INIT_DICT, dpos);
    out.clear();
    size_t max_out = std::min<size_t>(raw_size ? (size_t)raw_size : MAX_MAPI_STREAM_BYTES, MAX_MAPI_STREAM_BYTES);
    out.reserve(std::min<size_t>(max_out, 1u << 20));
    size_t pos = 16;
    uint64_t comp_end = (uint64_t)comp_size + 4u;
    size_t limit = (comp_end < (uint64_t)in_len) ? (size_t)comp_end : in_len;
    while (pos < limit && out.size() < max_out) {
        uint8_t ctrl = in[pos++];
        for (int bit = 0; bit < 8 && pos < limit && out.size() < max_out; bit++) {
            if (ctrl & (1u << bit)) {
                if (pos + 2 > limit) return true;
                uint16_t ref = (uint16_t)((in[pos] << 8) | in[pos + 1]);
                pos += 2;
                size_t offset = (ref >> 4) & 0xFFFu;
                size_t len = (ref & 0xFu) + 2;
                if (offset == (dpos & 0xFFFu)) return true; /* end marker */
                for (size_t k = 0; k < len && out.size() < max_out; k++) {
                    uint8_t c = dict[(offset + k) & 0xFFFu];
                    dict[dpos++ & 0xFFFu] = c;
                    out.push_back(c);
                }
            } else {
                uint8_t c = in[pos++];
                dict[dpos++ & 0xFFFu] = c;
                out.push_back(c);
            }
        }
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
    IMAPIProgress_ *inner_;
    ULONG flags_, min_, max_;
    MapiProgressWrapper(ULONG fl, IMAPIProgress_ *in, ULONG mn, ULONG mx)
        : inner_(in), flags_(fl), min_(mn), max_(mx) {
        if (inner_) inner_->AddRef();
    }
    ~MapiProgressWrapper() { if (inner_) inner_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        const GUID *p = tt_refiid_ptr(riid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
        GUID g; memcpy(&g, p, sizeof g);
        if (g == IID_IUnknown || g == IID_IMAPIProgress_) {
            AddRef(); *ppv = static_cast<IMAPIProgress_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = ref_.fetch_sub(1) - 1;
        if (r == 0) delete this;
        return r;
    }
    HRESULT WINAPI Progress(ULONG v, ULONG c, ULONG t) override {
        return inner_ ? inner_->Progress(v, c, t) : S_OK;
    }
    HRESULT WINAPI GetFlags(ULONG *p) override { if (!p) return MAPI_E_INVALID_PARAMETER; *p = flags_; return S_OK; }
    HRESULT WINAPI GetMax(ULONG *p) override { if (!p) return MAPI_E_INVALID_PARAMETER; *p = max_; return S_OK; }
    HRESULT WINAPI GetMin(ULONG *p) override { if (!p) return MAPI_E_INVALID_PARAMETER; *p = min_; return S_OK; }
    HRESULT WINAPI SetLimits(ULONG *mn, ULONG *mx, ULONG *fl) override {
        if (mn) min_ = *mn;
        if (mx) max_ = *mx;
        if (fl) flags_ = *fl;
        return S_OK;
    }
};

struct IMAPIAdviseSink_ : tt::IUnknown {
    virtual ULONG WINAPI OnNotify(ULONG cNotif, void *lpNotifications) = 0;
};

struct MapiAdviseSinkWrapper final : IMAPIAdviseSink_ {
    std::atomic<ULONG> ref_{1};
    IMAPIAdviseSink_ *inner_;
    explicit MapiAdviseSinkWrapper(IMAPIAdviseSink_ *in) : inner_(in) { if (inner_) inner_->AddRef(); }
    ~MapiAdviseSinkWrapper() { if (inner_) inner_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        const GUID *p = tt_refiid_ptr(riid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
        GUID g; memcpy(&g, p, sizeof g);
        if (g == IID_IUnknown || g == IID_IMAPIAdviseSink_) {
            AddRef(); *ppv = static_cast<IMAPIAdviseSink_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = ref_.fetch_sub(1) - 1;
        if (r == 0) delete this;
        return r;
    }
    ULONG WINAPI OnNotify(ULONG c, void *n) override { return inner_ ? inner_->OnNotify(c, n) : 0; }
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
    if (!lppSession || !tt_mem_writable(lppSession, sizeof(void *))) return MAPI_E_INVALID_PARAMETER;
    *lppSession = nullptr;
    if (lpszProfileName) {
        size_t len = 0;
        bool ok = (ulFlags & 0x80000000u) ? tt_safe_wcsnlen(lpszProfileName, 1024, &len)
                                          : tt_safe_strnlen((const char *)lpszProfileName, 1, 1024, &len);
        if (!ok) return MAPI_E_INVALID_PARAMETER;
    }
    pthread_mutex_lock(&g_mapi_mu);
    int inited = g_mapi_init_count;
    pthread_mutex_unlock(&g_mapi_mu);
    return inited > 0 ? MAPI_E_LOGON_FAILED : MAPI_E_NOT_INITIALIZED;
}

static WINAPI HRESULT tt_MAPIAdminProfiles(ULONG ulFlags, void **lppProfAdmin)
{
    if (!lppProfAdmin || !tt_mem_writable(lppProfAdmin, sizeof(void *))) return MAPI_E_INVALID_PARAMETER;
    *lppProfAdmin = nullptr;
    if (ulFlags & ~0x80000000u) return MAPI_E_UNKNOWN_FLAGS;
    pthread_mutex_lock(&g_mapi_mu);
    int inited = g_mapi_init_count;
    pthread_mutex_unlock(&g_mapi_mu);
    return inited > 0 ? MAPI_E_NO_SUPPORT : MAPI_E_NOT_INITIALIZED;
}

static WINAPI HRESULT tt_MAPIOpenLocalFormContainer(void **ppfcnt)
{
    if (!ppfcnt || !tt_mem_writable(ppfcnt, sizeof(void *))) return MAPI_E_INVALID_PARAMETER;
    *ppfcnt = nullptr;
    pthread_mutex_lock(&g_mapi_mu);
    int inited = g_mapi_init_count;
    pthread_mutex_unlock(&g_mapi_mu);
    return inited > 0 ? MAPI_E_NO_SUPPORT : MAPI_E_NOT_INITIALIZED;
}

static WINAPI SCODE tt_CreateIProp(const GUID *lpInterface, PFN_ALLOCATEBUFFER lpAlloc, PFN_ALLOCATEMORE lpMore,
                                   PFN_FREEBUFFER lpFree, LPVOID lpReserved, void **lppPropData)
{
    if (!lppPropData || !tt_mem_writable(lppPropData, sizeof(void *)))
        return MAPI_E_INVALID_PARAMETER;
    *lppPropData = nullptr;
    if (lpReserved) return MAPI_E_INVALID_PARAMETER;
    if (lpInterface && !(*lpInterface == IID_IMAPIPropData_) && !(*lpInterface == IID_IMAPIProp_) && !(*lpInterface == IID_IUnknown))
        return E_NOINTERFACE;
    PFN_ALLOCATEBUFFER a = lpAlloc ? lpAlloc : tt_MAPIAllocateBuffer;
    PFN_ALLOCATEMORE m = lpMore ? lpMore : mapi_alloc_more_cb;
    PFN_FREEBUFFER f = lpFree ? lpFree : tt_MAPIFreeBuffer;
    IPropDataImpl *obj = new (std::nothrow) IPropDataImpl(a, m, f);
    if (!obj) return MAPI_E_NOT_ENOUGH_MEMORY;
    *lppPropData = static_cast<IPropData_ *>(obj);
    return S_OK;
}

static WINAPI HRESULT tt_WrapProgress(ULONG ulFlags, void *lpProgress, ULONG ulMin, ULONG ulMax, void **lppProgress)
{
    if (!lppProgress || !tt_mem_writable(lppProgress, sizeof(void *)))
        return MAPI_E_INVALID_PARAMETER;
    *lppProgress = nullptr;
    if (!lpProgress) return MAPI_E_INVALID_PARAMETER;
    MapiProgressWrapper *w = new (std::nothrow) MapiProgressWrapper(ulFlags, (IMAPIProgress_ *)lpProgress, ulMin, ulMax);
    if (!w) return MAPI_E_NOT_ENOUGH_MEMORY;
    *lppProgress = static_cast<IMAPIProgress_ *>(w);
    return S_OK;
}

static WINAPI HRESULT tt_HrThisThreadAdviseSink(void *lpAdviseSink, void **lppAdviseSink)
{
    if (!lpAdviseSink || !lppAdviseSink || !tt_mem_writable(lppAdviseSink, sizeof(void *)))
        return MAPI_E_INVALID_PARAMETER;
    *lppAdviseSink = nullptr;
    MapiAdviseSinkWrapper *w = new (std::nothrow) MapiAdviseSinkWrapper((IMAPIAdviseSink_ *)lpAdviseSink);
    if (!w) return MAPI_E_NOT_ENOUGH_MEMORY;
    *lppAdviseSink = static_cast<IMAPIAdviseSink_ *>(w);
    return S_OK;
}

static WINAPI HRESULT tt_OpenStreamOnFile(PFN_ALLOCATEBUFFER lpAlloc, PFN_FREEBUFFER lpFree, ULONG ulFlags,
                                          LPCSTR lpszFileName, LPCSTR lpszPrefix, void **lppStream)
{
    (void)lpAlloc; (void)lpFree; (void)lpszPrefix;
    if (!lppStream || !tt_mem_writable(lppStream, sizeof(void *)))
        return MAPI_E_INVALID_PARAMETER;
    *lppStream = nullptr;
    bool create = (ulFlags & 0x00000002u) != 0; /* SOF_UNIQUEFILENAME or STGM_CREATE */
    bool unicode = (ulFlags & 0x80000000u) != 0; /* MAPI_UNICODE */
    std::string upath;
    if (lpszFileName) {
        if (unicode) {
            WCHAR *wp = (WCHAR *)lpszFileName;
            size_t len = 0;
            if (!tt_safe_wcsnlen(wp, 32768, &len)) return MAPI_E_INVALID_PARAMETER;
            char *utf8 = tt_w2u(wp, (int)len);
            if (utf8) {
                char *u = tt_win_to_unix(utf8);
                if (u) { upath = u; free(u); }
                free(utf8);
            }
        } else {
            size_t len = 0;
            if (!tt_safe_cstrnlen(lpszFileName, 32768, &len)) return MAPI_E_INVALID_PARAMETER;
            tt::AU utf8(lpszFileName);
            char *u = utf8.c_str() ? tt_win_to_unix(utf8.c_str()) : nullptr;
            if (u) { upath = u; free(u); }
        }
    }
    MapiMemoryStream *stm = new (std::nothrow) MapiMemoryStream();
    if (!stm) return MAPI_E_NOT_ENOUGH_MEMORY;
    if (!upath.empty()) {
        int oflags = O_RDWR | O_CLOEXEC;
        if (create || (ulFlags & 0x00001000u)) oflags |= O_CREAT;
        int fd = open(upath.c_str(), oflags, 0644);
        if (fd < 0 && !(ulFlags & 0x00000001u)) {
            fd = open(upath.c_str(), O_RDONLY | O_CLOEXEC);
            if (fd >= 0) stm->writable_ = false;
        }
        if (fd < 0) {
            delete stm;
            return MAPI_E_NOT_FOUND;
        }
        stm->fd_ = fd;
        stm->path_ = upath;
        stm->delete_on_close_ = (ulFlags & 0x00000010u) != 0; /* STGM_DELETEONRELEASE */
    }
    *lppStream = static_cast<IStream_ *>(stm);
    return S_OK;
}

static WINAPI HRESULT tt_WrapCompressedRTFStream(void *lpCompressed, ULONG ulFlags, void **lppUncompressed)
{
    if (!lpCompressed || !lppUncompressed || !tt_mem_writable(lppUncompressed, sizeof(void *)))
        return MAPI_E_INVALID_PARAMETER;
    if (!tt_mem_readable(lpCompressed, sizeof(void *))) return MAPI_E_INVALID_PARAMETER;
    *lppUncompressed = nullptr;
    IStream_ *src = (IStream_ *)lpCompressed;
    std::vector<uint8_t> raw;
    bool modify = (ulFlags & 0x00000001u) != 0; /* MAPI_MODIFY */
    if (!modify) {
        uint8_t buf[4096];
        for (;;) {
            ULONG got = 0;
            HRESULT hr = src->Read(buf, sizeof(buf), &got);
            if (got) {
                if (raw.size() + got > MAX_MAPI_STREAM_BYTES) return MAPI_E_NOT_ENOUGH_MEMORY;
                raw.insert(raw.end(), buf, buf + got);
            }
            if (FAILED(hr) || got == 0) break;
        }
    }
    MapiMemoryStream *out = new (std::nothrow) MapiMemoryStream();
    if (!out) return MAPI_E_NOT_ENOUGH_MEMORY;
    if (modify) {
        src->AddRef();
        out->rtf_backing_ = std::shared_ptr<IStream_>(src, [](IStream_ *s) { if (s) s->Release(); });
    } else if (!raw.empty()) {
        if (!decompress_lzfu(raw.data(), raw.size(), out->data_)) {
            delete out;
            return MAPI_E_CORRUPT_DATA;
        }
    }
    *lppUncompressed = static_cast<IStream_ *>(out);
    return S_OK;
}

/* ---- Hex / Byte-swap / String / Numeric helpers ---- */
static WINAPI BOOL tt_FBinFromHex(LPSTR lpsz, BYTE *lpb)
{
    if (!lpsz) return FALSE;
    size_t len = 0;
    if (!tt_safe_strnlen(lpsz, 1, 1u << 20, &len)) return FALSE;
    if (len & 1u) return FALSE;
    if (lpb && len > 0 && !tt_mem_writable(lpb, len / 2)) return FALSE;
    auto hex_nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < len; i += 2) {
        int hi = hex_nibble(lpsz[i]), lo = hex_nibble(lpsz[i + 1]);
        if (hi < 0 || lo < 0) return FALSE;
        if (lpb) lpb[i / 2] = (BYTE)((hi << 4) | lo);
    }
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
    for (int i = 0; i < cb; i++) {
        lpsz[i * 2]     = hex[(lpb[i] >> 4) & 0xF];
        lpsz[i * 2 + 1] = hex[lpb[i] & 0xF];
    }
    lpsz[cb * 2] = '\0';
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
    return tt_safe_wcsnlen(s, 1u << 24, &len) ? (ULONG)len : 0;
}

static WINAPI INT tt_MNLS_lstrcmpW(LPCWSTR s1, LPCWSTR s2)
{
    if (s1 == s2) return 0;
    if (!s1) return -1;
    if (!s2) return 1;
    while (*s1 && *s1 == *s2) { s1++; s2++; }
    return (INT)*s1 - (INT)*s2;
}

static WINAPI LPWSTR tt_MNLS_lstrcpyW(LPWSTR dst, LPCWSTR src)
{
    if (!dst || !src) return dst;
    LPWSTR p = dst;
    while ((*p++ = *src++) != 0) {}
    return dst;
}

static WINAPI INT tt_MNLS_CompareStringW(DWORD dwCp, LPCWSTR lpszLeft, LPCWSTR lpszRight)
{
    (void)dwCp;
    INT r = tt_MNLS_lstrcmpW(lpszLeft, lpszRight);
    return r < 0 ? 1 : r > 0 ? 3 : 2; /* CSTR_LESS_THAN=1, CSTR_EQUAL=2, CSTR_GREATER_THAN=3 */
}

static WINAPI int tt_mapi_MultiByteToWideChar(UINT cp, DWORD flags, LPCSTR mb, int cb, LPWSTR wc, int cch)
{
    typedef int (WINAPI *fn_t)(UINT, DWORD, LPCSTR, int, LPWSTR, int);
    auto fn = mapi_k32<fn_t>("MultiByteToWideChar");
    return fn ? fn(cp, flags, mb, cb, wc, cch) : 0;
}

static WINAPI int tt_mapi_WideCharToMultiByte(UINT cp, DWORD flags, LPCWSTR wc, int cch, LPSTR mb, int cb, LPCSTR def, BOOL *used)
{
    typedef int (WINAPI *fn_t)(UINT, DWORD, LPCWSTR, int, LPSTR, int, LPCSTR, BOOL *);
    auto fn = mapi_k32<fn_t>("WideCharToMultiByte");
    return fn ? fn(cp, flags, wc, cch, mb, cb, def, used) : 0;
}

static WINAPI BOOL tt_mapi_IsBadStringPtrW(LPCWSTR lpsz, UINT_PTR ucchMax)
{
    typedef BOOL (WINAPI *fn_t)(LPCWSTR, UINT_PTR);
    auto fn = mapi_k32<fn_t>("IsBadStringPtrW");
    return fn ? fn(lpsz, ucchMax) : TRUE;
}

static WINAPI BOOL tt_FEqualNames(const MAPINAMEID *n1, const MAPINAMEID *n2)
{
    if (!n1 || !n2) return FALSE;
    if (!n1->lpguid || !n2->lpguid) return FALSE;
    if (!(*n1->lpguid == *n2->lpguid)) return FALSE;
    if (n1->ulKind != n2->ulKind) return FALSE;
    if (n1->ulKind == 0) return n1->Kind.lID == n2->Kind.lID;
    if (n1->ulKind == 1) {
        if (!n1->Kind.lpwstrName || !n2->Kind.lpwstrName) return FALSE;
        return tt_MNLS_lstrcmpW(n1->Kind.lpwstrName, n2->Kind.lpwstrName) == 0;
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
    return (LPSTR)strchr(lpsz, (int)(unsigned char)ch);
}

/* Matches Wine mapi32.spec: 131 stdcall SzFindLastCh@8(str str long) shlwapi.StrRChrA */
static WINAPI LPSTR tt_SzFindLastCh(LPCSTR lpStart, LPCSTR lpEnd, USHORT wMatch)
{
    if (!lpStart) return nullptr;
    if (!lpEnd) lpEnd = lpStart + strlen(lpStart);
    LPSTR found = nullptr;
    for (LPCSTR p = lpStart; p < lpEnd && *p; p++)
        if ((unsigned char)*p == (unsigned char)wMatch) found = (LPSTR)p;
    return found;
}

static WINAPI LPSTR tt_SzFindSz(LPCSTR lpsz, LPCSTR lpszKey)
{
    if (!lpsz || !lpszKey) return nullptr;
    return (LPSTR)strstr(lpsz, lpszKey);
}

static WINAPI UINT tt_UFromSz(LPCSTR lpsz)
{
    if (!lpsz) return 0;
    UINT val = 0;
    while (*lpsz >= '0' && *lpsz <= '9') {
        val = val * 10u + (UINT)(*lpsz - '0');
        lpsz++;
    }
    return val;
}

static WINAPI ULONG tt_UlFromSzHex(LPCWSTR lpsz)
{
    if (!lpsz) return 0;
    ULONG val = 0;
    while (*lpsz) {
        WCHAR c = *lpsz++;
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
    if (!tt_safe_strnlen(lpszEnc, 1, 1u << 24, &len)) return 0;
    return (ULONG)((((len | 3u) >> 2) + 1u) * 3u);
}

/* ---- FILETIME 64-bit arithmetic (-ret64 in Wine spec) ---- */
static WINAPI uint64_t tt_FtAddFt(uint64_t ft1, uint64_t ft2) { return ft1 + ft2; }
static WINAPI uint64_t tt_FtSubFt(uint64_t ft1, uint64_t ft2) { return ft1 - ft2; }
static WINAPI uint64_t tt_FtMulDw(DWORD dw, uint64_t ft) { return (uint64_t)dw * ft; }
static WINAPI uint64_t tt_FtMulDwDw(DWORD dw1, DWORD dw2) { return (uint64_t)dw1 * (uint64_t)dw2; }
static WINAPI uint64_t tt_FtNegFt(uint64_t ft) { return (uint64_t)(-(int64_t)ft); }

static WINAPI ULONG tt_UlAddRef(void *punk) { return punk ? ((tt::IUnknown *)punk)->AddRef() : 0; }
static WINAPI ULONG tt_UlRelease(void *punk) { return punk ? ((tt::IUnknown *)punk)->Release() : 0; }

/* ---- Property helpers ---- */
static WINAPI ULONG tt_UlPropSize(const SPropValue *lpProp) { return prop_data_size(lpProp); }

static WINAPI SPropValue *tt_PpropFindProp(SPropValue *lpProps, ULONG cValues, ULONG ulPropTag)
{
    if (!lpProps || !cValues) return nullptr;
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
    if (!lpDest || !lpSrc) return FALSE;
    USHORT td = PROP_TYPE(lpDest->ulPropTag), ts = PROP_TYPE(lpSrc->ulPropTag);
    if (td != ts) return FALSE;
    ULONG mode = ulFuzzyLevel & 0xFFFFu;
    bool nocase = (ulFuzzyLevel & (FL_IGNORECASE | FL_LOOSE)) != 0;
    if (td == PT_STRING8) {
        const char *d = lpDest->Value.lpszA, *s = lpSrc->Value.lpszA;
        if (!d || !s) return FALSE;
        size_t dl = strlen(d), sl = strlen(s);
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
            for (size_t i = 0; i + sl <= dl; i++) if (eq_n(d + i, s, sl)) return TRUE;
            return FALSE;
        }
        return FALSE;
    }
    if (td == PT_UNICODE) {
        const WCHAR *d = lpDest->Value.lpszW, *s = lpSrc->Value.lpszW;
        if (!d || !s) return FALSE;
        size_t dl = tt_wcslen(d), sl = tt_wcslen(s);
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
            for (size_t i = 0; i + sl <= dl; i++) if (eq_n(d + i, s, sl)) return TRUE;
            return FALSE;
        }
        return FALSE;
    }
    if (td == PT_BINARY) {
        const BYTE *d = lpDest->Value.bin.lpb, *s = lpSrc->Value.bin.lpb;
        ULONG dl = lpDest->Value.bin.cb, sl = lpSrc->Value.bin.cb;
        if (mode == FL_FULLSTRING) return dl == sl && (!sl || (d && s && memcmp(d, s, sl) == 0));
        if (mode == FL_PREFIX) return dl >= sl && (!sl || (d && s && memcmp(d, s, sl) == 0));
        if (mode == FL_SUBSTRING) {
            if (sl == 0) return TRUE;
            if (sl > dl || !d || !s) return FALSE;
            for (ULONG i = 0; i + sl <= dl; i++) if (memcmp(d + i, s, sl) == 0) return TRUE;
            return FALSE;
        }
    }
    return FALSE;
}

static WINAPI HRESULT tt_HrGetOneProp(void *lpMapiProp, ULONG ulPropTag, SPropValue **lppProp)
{
    if (!lpMapiProp || !lppProp) return MAPI_E_INVALID_PARAMETER;
    *lppProp = nullptr;
    IMAPIProp_ *p = (IMAPIProp_ *)lpMapiProp;
    SPropTagArray tags = { 1, { ulPropTag } };
    ULONG c = 0;
    SPropValue *vals = nullptr;
    HRESULT hr = p->GetProps(&tags, 0, &c, &vals);
    if (FAILED(hr)) return hr;
    if (c == 0 || !vals) return MAPI_E_NOT_FOUND;
    if (PROP_TYPE(vals[0].ulPropTag) == PT_ERROR) {
        HRESULT err = vals[0].Value.err;
        mapi_free_buffer(vals);
        return err;
    }
    *lppProp = vals;
    return S_OK;
}

static WINAPI HRESULT tt_HrSetOneProp(void *lpMapiProp, SPropValue *lpProp)
{
    if (!lpMapiProp || !lpProp) return MAPI_E_INVALID_PARAMETER;
    IMAPIProp_ *p = (IMAPIProp_ *)lpMapiProp;
    SPropProblemArray *probs = nullptr;
    HRESULT hr = p->SetProps(1, lpProp, &probs);
    if (probs) {
        if (SUCCEEDED(hr) && probs->cProblem > 0) hr = probs->aProblem[0].scode;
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
    if (!lpRows) return;
    for (ULONG i = 0; i < lpRows->cRows; i++)
        if (lpRows->aRow[i].lpProps) mapi_free_buffer(lpRows->aRow[i].lpProps);
    mapi_free_buffer(lpRows);
}

static WINAPI void tt_FreePadrlist(SRowSet *lpAdrList) { tt_FreeProws(lpAdrList); }

static WINAPI HRESULT tt_HrQueryAllRows(void *lpTable, SPropTagArray *lpPropTags, void *lpRestriction,
                                        void *lpSortOrderSet, LONG crowMax, SRowSet **lppRows)
{
    if (!lpTable || !lppRows) return MAPI_E_INVALID_PARAMETER;
    *lppRows = nullptr;
    IMAPITable_ *tbl = (IMAPITable_ *)lpTable;
    HRESULT hr = S_OK;
    if (lpPropTags && FAILED(hr = tbl->SetColumns(lpPropTags, 0))) return hr;
    if (lpRestriction && FAILED(hr = tbl->Restrict(lpRestriction, 0))) return hr;
    if (lpSortOrderSet && FAILED(hr = tbl->SortTable(lpSortOrderSet, 0))) return hr;
    LONG want = crowMax > 0 ? crowMax : 0x7FFFFFFF;
    return tbl->QueryRows(want, 0, lppRows);
}

static WINAPI SCODE tt_ScCountProps(INT cValues, SPropValue *lpProps, ULONG *lpcb) { return count_props_impl(cValues, lpProps, lpcb); }
static WINAPI SCODE tt_ScCopyProps(INT cValues, SPropValue *lpProps, LPVOID lpDst, ULONG *lpcb) { return copy_props_impl(cValues, lpProps, lpDst, lpcb); }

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
    if (!lpAlloc || !lppNewProps || !tt_mem_writable(lppNewProps, sizeof(void *))) return MAPI_E_INVALID_PARAMETER;
    *lppNewProps = nullptr;
    ULONG cb = 0;
    SCODE sc = count_props_impl(cValues, lpProps, &cb);
    if (sc != S_OK) return sc;
    LPVOID dst = nullptr;
    { tt::AppCall app; sc = lpAlloc(cb ? cb : 8, &dst); }
    if (sc != S_OK) return sc;
    sc = copy_props_impl(cValues, lpProps, dst, &cb);
    if (sc != S_OK) return sc;
    *lppNewProps = (SPropValue *)dst;
    return S_OK;
}

/* ---- FBad* validators (return TRUE if BAD, FALSE if VALID!) ---- */
static WINAPI ULONG tt_FBadPropTag(ULONG ulPropTag) { return is_valid_prop_type(PROP_TYPE(ulPropTag)) ? FALSE : TRUE; }
static WINAPI ULONG tt_FBadProp(SPropValue *lpProp) { return prop_bad_one(lpProp) ? TRUE : FALSE; }

static WINAPI ULONG tt_FBadRow(SRow *lpRow)
{
    if (!lpRow || !tt_mem_readable(lpRow, sizeof(SRow))) return TRUE;
    if (lpRow->cValues == 0) return FALSE;
    size_t bytes = 0;
    if (!lpRow->lpProps || !checked_mul_sz(lpRow->cValues, sizeof(SPropValue), &bytes) || !tt_mem_readable(lpRow->lpProps, bytes)) return TRUE;
    for (ULONG i = 0; i < lpRow->cValues; i++)
        if (prop_bad_one(&lpRow->lpProps[i])) return TRUE;
    return FALSE;
}

static WINAPI ULONG tt_FBadRowSet(SRowSet *lpRowSet)
{
    if (!lpRowSet || !tt_mem_readable(lpRowSet, sizeof(ULONG))) return TRUE;
    if (lpRowSet->cRows == 0) return FALSE;
    size_t bytes = 0;
    if (!checked_mul_sz(lpRowSet->cRows, sizeof(SRow), &bytes) || !tt_mem_readable(lpRowSet->aRow, bytes)) return TRUE;
    for (ULONG i = 0; i < lpRowSet->cRows; i++)
        if (tt_FBadRow(&lpRowSet->aRow[i])) return TRUE;
    return FALSE;
}

static WINAPI ULONG tt_FBadColumnSet(SPropTagArray *lpCols)
{
    if (!lpCols || !tt_mem_readable(lpCols, sizeof(ULONG))) return TRUE;
    size_t bytes = 0;
    if (!checked_mul_sz(lpCols->cValues, sizeof(ULONG), &bytes) || (bytes && !tt_mem_readable(lpCols->aulPropTag, bytes))) return TRUE;
    for (ULONG i = 0; i < lpCols->cValues; i++) {
        USHORT pt = PROP_TYPE(lpCols->aulPropTag[i]);
        if (pt == PT_ERROR || !is_valid_prop_type(pt)) return TRUE;
    }
    return FALSE;
}

static WINAPI ULONG tt_FBadEntryList(SBinaryArray *lpList)
{
    if (!lpList || !tt_mem_readable(lpList, sizeof(SBinaryArray))) return TRUE;
    if (lpList->cValues == 0) return FALSE;
    size_t bytes = 0;
    if (!lpList->lpbin || !checked_mul_sz(lpList->cValues, sizeof(SBinary), &bytes) || !tt_mem_readable(lpList->lpbin, bytes)) return TRUE;
    for (ULONG i = 0; i < lpList->cValues; i++)
        if (lpList->lpbin[i].cb && (!lpList->lpbin[i].lpb || !tt_mem_readable(lpList->lpbin[i].lpb, lpList->lpbin[i].cb)))
            return TRUE;
    return FALSE;
}

static WINAPI ULONG tt_FBadRglpszA(LPSTR *lppszA, ULONG cStrings)
{
    if (!cStrings) return FALSE;
    size_t bytes = 0;
    if (!lppszA || !checked_mul_sz(cStrings, sizeof(LPSTR), &bytes) || !tt_mem_readable(lppszA, bytes)) return TRUE;
    for (ULONG i = 0; i < cStrings; i++) {
        size_t len = 0;
        if (!lppszA[i] || !tt_safe_cstrnlen(lppszA[i], 1u << 20, &len)) return TRUE;
    }
    return FALSE;
}

static WINAPI ULONG tt_FBadRglpszW(LPWSTR *lppszW, ULONG cStrings)
{
    if (!cStrings) return FALSE;
    size_t bytes = 0;
    if (!lppszW || !checked_mul_sz(cStrings, sizeof(LPWSTR), &bytes) || !tt_mem_readable(lppszW, bytes)) return TRUE;
    for (ULONG i = 0; i < cStrings; i++) {
        size_t len = 0;
        if (!lppszW[i] || !tt_safe_cwcsnlen(lppszW[i], 1u << 20, &len)) return TRUE;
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
    ULONG_PTR s = g_next_session++;
    g_sessions.insert(s);
    pthread_mutex_unlock(&g_mapi_mu);
    *lplhSession = s;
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
        if (!tt_safe_strnlen(lpszDelimChar, 1, 16, &dl)) return MAPI_E_FAILURE_SIMPLE;
    }
    if (lpszFilePaths) {
        size_t fl = 0;
        if (!tt_safe_strnlen(lpszFilePaths, 1, 32768, &fl)) return MAPI_E_FAILURE_SIMPLE;
    }
    return MAPI_E_NOT_SUPPORTED_S;
}

static bool read_safe_opt_str(LPCSTR p, size_t max_len, std::string &out)
{
    return tt_read_guest_astr(p, out, max_len, true);
}

static WINAPI ULONG tt_MAPISaveMail(ULONG_PTR lhSession, ULONG_PTR ulUIParam, MapiMessageA *lpMessage, ULONG flFlags, ULONG ulReserved, LPSTR lpszMessageID)
{
    (void)ulUIParam; (void)flFlags; (void)ulReserved;
    if (!lpMessage || !tt_mem_readable(lpMessage, sizeof(MapiMessageA)))
        return MAPI_E_INVALID_MESSAGE;
    if (!lpszMessageID || !tt_mem_writable(lpszMessageID, 64))
        return MAPI_E_FAILURE_SIMPLE;
    StoredMail m;
    if (!read_safe_opt_str(lpMessage->lpszSubject, 1u << 16, m.subject) ||
        !read_safe_opt_str(lpMessage->lpszNoteText, 1u << 20, m.note) ||
        !read_safe_opt_str(lpMessage->lpszMessageType, 256, m.msg_type) ||
        !read_safe_opt_str(lpMessage->lpszDateReceived, 128, m.date_recv))
        return MAPI_E_INVALID_MESSAGE;
    m.flags = lpMessage->flFlags;
    pthread_mutex_lock(&g_mapi_mu);
    if (lhSession && !g_sessions.count(lhSession)) {
        pthread_mutex_unlock(&g_mapi_mu);
        return MAPI_E_INVALID_SESSION;
    }
    char idbuf[64];
    snprintf(idbuf, sizeof(idbuf), "TTMAIL-%08llX", (unsigned long long)g_next_mail_id++);
    m.id = idbuf;
    g_mail_store.push_back(std::move(m));
    strcpy(lpszMessageID, idbuf);
    pthread_mutex_unlock(&g_mapi_mu);
    return MAPI_SUCCESS_SUCCESS;
}

static WINAPI ULONG tt_MAPIFindNext(ULONG_PTR lhSession, ULONG_PTR ulUIParam, LPSTR lpszMessageType, LPSTR lpszSeedMessageID, ULONG flFlags, ULONG ulReserved, LPSTR lpszMessageID)
{
    (void)ulUIParam; (void)flFlags; (void)ulReserved;
    if (!lpszMessageID || !tt_mem_writable(lpszMessageID, 64))
        return MAPI_E_FAILURE_SIMPLE;
    std::string mtype, seed;
    if (!read_safe_opt_str(lpszMessageType, 256, mtype) || !read_safe_opt_str(lpszSeedMessageID, 256, seed))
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
    for (size_t i = start; i < g_mail_store.size(); i++) {
        if (!mtype.empty() && g_mail_store[i].msg_type != mtype)
            continue;
        strcpy(lpszMessageID, g_mail_store[i].id.c_str());
        pthread_mutex_unlock(&g_mapi_mu);
        return MAPI_SUCCESS_SUCCESS;
    }
    pthread_mutex_unlock(&g_mapi_mu);
    return MAPI_E_NO_MESSAGES_S;
}

static WINAPI ULONG tt_MAPIReadMail(ULONG_PTR lhSession, ULONG_PTR ulUIParam, LPSTR lpszMessageID, ULONG flFlags, ULONG ulReserved, MapiMessageA **lppMessage)
{
    (void)ulUIParam; (void)flFlags; (void)ulReserved;
    if (!lpszMessageID || !lppMessage || !tt_mem_writable(lppMessage, sizeof(MapiMessageA *)))
        return MAPI_E_INVALID_MESSAGE;
    std::string msgid;
    if (!read_safe_opt_str(lpszMessageID, 256, msgid))
        return MAPI_E_INVALID_MESSAGE;
    *lppMessage = nullptr;
    pthread_mutex_lock(&g_mapi_mu);
    if (lhSession && !g_sessions.count(lhSession)) {
        pthread_mutex_unlock(&g_mapi_mu);
        return MAPI_E_INVALID_SESSION;
    }
    StoredMail copy;
    bool found = false;
    for (const auto &m : g_mail_store) {
        if (m.id == msgid) { copy = m; found = true; break; }
    }
    pthread_mutex_unlock(&g_mapi_mu);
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
    *lppMessage = out;
    return MAPI_SUCCESS_SUCCESS;
}

static WINAPI ULONG tt_MAPIDeleteMail(ULONG_PTR lhSession, ULONG_PTR ulUIParam, LPSTR lpszMessageID, ULONG flFlags, ULONG ulReserved)
{
    (void)ulUIParam; (void)flFlags; (void)ulReserved;
    std::string msgid;
    if (!lpszMessageID || !read_safe_opt_str(lpszMessageID, 256, msgid)) return MAPI_E_INVALID_MESSAGE;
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
    if (!read_safe_opt_str(lpszName, 4096, name))
        return MAPI_E_FAILURE_SIMPLE;
    *lppRecip = nullptr;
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
    *lppRecip = r;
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
    if (lpnNewRecips && tt_mem_writable(lpnNewRecips, sizeof(ULONG))) *lpnNewRecips = 0;
    if (lppNewRecips && tt_mem_writable(lppNewRecips, sizeof(void *))) *lppNewRecips = nullptr;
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
    if (!reference) return 11; /* CMC_E_INVALID_PARAMETER */
    switch (item) {
    case 5: /* CMC_CONFIG_UI_AVAIL */
        if (tt_mem_writable(reference, sizeof(ULONG))) *(ULONG *)reference = 0;
        return 0;
    case 6: /* CMC_CONFIG_VER_IMPLEM */
    case 7: /* CMC_CONFIG_VER_SPEC */
        if (tt_mem_writable(reference, sizeof(ULONG))) *(ULONG *)reference = 100;
        return 0;
    default:
        return CMC_E_NOT_SUPPORTED;
    }
}

static WINAPI BOOL tt_FGetComponentPath(LPCSTR szComponent, LPCSTR szQualifier, LPSTR szDllPath, DWORD cchBufferSize, BOOL fInstall)
{
    (void)szQualifier; (void)fInstall;
    if (!szComponent || !szDllPath || cchBufferSize == 0) return FALSE;
    if (!tt_mem_writable(szDllPath, cchBufferSize)) return FALSE;
    szDllPath[0] = '\0';
    return FALSE;
}

static WINAPI HRESULT tt_mapi_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    (void)rclsid; (void)riid;
    if (ppv && tt_mem_writable(ppv, sizeof(void *))) *ppv = nullptr;
    return (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
}

static WINAPI HRESULT tt_mapi_DllCanUnloadNow(void) { return S_FALSE; }

/* ---- Shared export list macro (shared cleanly between mapi32 and mapistub) ---- */
#define MAPI_COMMON_EXPORTS \
    TT_X(MAPILogonEx), { "MAPILogonEx@20", (void *)tt_MAPILogonEx }, \
    TT_X(MAPIAllocateBuffer), { "MAPIAllocateBuffer@8", (void *)tt_MAPIAllocateBuffer }, \
    TT_X(MAPIAllocateMore), { "MAPIAllocateMore@12", (void *)tt_MAPIAllocateMore }, \
    TT_X(MAPIFreeBuffer), { "MAPIFreeBuffer@4", (void *)tt_MAPIFreeBuffer }, \
    TT_X(MAPIAdminProfiles), { "MAPIAdminProfiles@8", (void *)tt_MAPIAdminProfiles }, \
    TT_X(MAPIInitialize), { "MAPIInitialize@4", (void *)tt_MAPIInitialize }, \
    TT_X(MAPIUninitialize), { "MAPIUninitialize@0", (void *)tt_MAPIUninitialize }, \
    { "DllCanUnloadNow", (void *)tt_mapi_DllCanUnloadNow }, \
    TT_X(MAPIOpenLocalFormContainer), { "MAPIOpenLocalFormContainer@4", (void *)tt_MAPIOpenLocalFormContainer }, \
    { "ScInitMapiUtil@4", (void *)tt_ScInitMapiUtil }, \
    { "DeinitMapiUtil@0", (void *)tt_DeinitMapiUtil }, \
    { "WrapProgress@20", (void *)tt_WrapProgress }, \
    { "HrThisThreadAdviseSink@8", (void *)tt_HrThisThreadAdviseSink }, \
    { "FBinFromHex@8", (void *)tt_FBinFromHex }, \
    { "HexFromBin@12", (void *)tt_HexFromBin }, \
    { "SwapPlong@8", (void *)tt_SwapPlong }, \
    { "SwapPword@8", (void *)tt_SwapPword }, \
    { "MAPIGetDefaultMalloc@0", (void *)tt_MAPIGetDefaultMalloc }, \
    { "CreateIProp@24", (void *)tt_CreateIProp }, \
    { "MNLS_lstrlenW@4", (void *)tt_MNLS_lstrlenW }, \
    { "MNLS_lstrcmpW@8", (void *)tt_MNLS_lstrcmpW }, \
    { "MNLS_lstrcpyW@8", (void *)tt_MNLS_lstrcpyW }, \
    { "MNLS_CompareStringW@24", (void *)tt_MNLS_CompareStringW }, \
    { "MNLS_MultiByteToWideChar@24", (void *)tt_mapi_MultiByteToWideChar }, \
    { "MNLS_WideCharToMultiByte@32", (void *)tt_mapi_WideCharToMultiByte }, \
    { "MNLS_IsBadStringPtrW@8", (void *)tt_mapi_IsBadStringPtrW }, \
    { "FEqualNames@8", (void *)tt_FEqualNames }, \
    { "IsBadBoundedStringPtr@8", (void *)tt_IsBadBoundedStringPtr }, \
    { "HrQueryAllRows@24", (void *)tt_HrQueryAllRows }, \
    { "PropCopyMore@16", (void *)tt_PropCopyMore }, \
    { "UlPropSize@4", (void *)tt_UlPropSize }, \
    { "FPropContainsProp@12", (void *)tt_FPropContainsProp }, \
    { "FPropCompareProp@12", (void *)tt_FPropCompareProp }, \
    { "LPropCompareProp@8", (void *)tt_LPropCompareProp }, \
    { "FtAddFt@16", (void *)tt_FtAddFt }, \
    { "FtSubFt@16", (void *)tt_FtSubFt }, \
    { "FtMulDw@12", (void *)tt_FtMulDw }, \
    { "FtMulDwDw@8", (void *)tt_FtMulDwDw }, \
    { "FtNegFt@8", (void *)tt_FtNegFt }, \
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
    TT_X(OpenStreamOnFile), { "OpenStreamOnFile@24", (void *)tt_OpenStreamOnFile }, \
    { "UlFromSzHex@4", (void *)tt_UlFromSzHex }, \
    { "ScCountProps@12", (void *)tt_ScCountProps }, \
    { "ScCopyProps@16", (void *)tt_ScCopyProps }, \
    { "ScRelocProps@20", (void *)tt_ScRelocProps }, \
    { "LpValFindProp@12", (void *)tt_LpValFindProp }, \
    { "ScDupPropset@16", (void *)tt_ScDupPropset }, \
    { "FBadRglpszA@8", (void *)tt_FBadRglpszA }, \
    { "FBadRglpszW@8", (void *)tt_FBadRglpszW }, \
    { "FBadRowSet@4", (void *)tt_FBadRowSet }, \
    { "FBadPropTag@4", (void *)tt_FBadPropTag }, \
    { "FBadRow@4", (void *)tt_FBadRow }, \
    { "FBadProp@4", (void *)tt_FBadProp }, \
    { "FBadColumnSet@4", (void *)tt_FBadColumnSet }, \
    { "FBadEntryList@4", (void *)tt_FBadEntryList }, \
    { "CbOfEncoded@4", (void *)tt_CbOfEncoded }, \
    TT_X(MAPISendDocuments), TT_X(MAPILogon), TT_X(MAPILogoff), \
    TT_X(MAPISendMail), TT_X(MAPISaveMail), TT_X(MAPIReadMail), \
    TT_X(MAPIFindNext), TT_X(MAPIDeleteMail), TT_X(MAPIAddress), \
    TT_X(MAPIDetails), TT_X(MAPIResolveName), TT_X(cmc_query_configuration), \
    TT_X(FGetComponentPath), { "FGetComponentPath@20", (void *)tt_FGetComponentPath }, \
    TT_X(MAPISendMailW)

TT_EXPORTS("mapi32", mapi32,
    MAPI_COMMON_EXPORTS,
    { "DllGetClassObject", (void *)tt_mapi_DllGetClassObject },
    TT_X(WrapCompressedRTFStream), { "WrapCompressedRTFStream@12", (void *)tt_WrapCompressedRTFStream },
    { "HrDispatchNotifications@4", (void *)tt_HrDispatchNotifications })

TT_EXPORTS("mapistub", mapistub,
    MAPI_COMMON_EXPORTS)
